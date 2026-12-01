use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cookie::{Cookie, SameSite};
use hyper::{header, Body, Request, Response};
use log::{error, info, warn};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::{LazyLock, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use uuid::Uuid;
use wreq::Client as WreqClient;

const SESSION_COOKIE_NAME: &str = "redlib_oidc_session";
const STATE_COOKIE_NAME: &str = "redlib_oidc_state";
const DEFAULT_SESSION_TTL_SECS: u64 = 86_400; // 24 hours
const STATE_TTL_SECS: u64 = 600; // 10 minutes

tokio::task_local! {
	pub static CURRENT_OIDC_USER: Option<String>;
}

#[derive(Clone, Debug)]
pub struct OidcConfig {
	pub client_id: String,
	pub client_secret: String,
	pub metadata_url: String,
	pub session_secret: Vec<u8>,
	pub session_ttl_secs: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct OidcDiscovery {
	pub authorization_endpoint: String,
	pub token_endpoint: String,
	pub userinfo_endpoint: Option<String>,
	pub end_session_endpoint: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct StatePayload {
	state: String,
	nonce: String,
	next: String,
	exp: u64,
}

#[derive(Serialize, Deserialize)]
struct SessionPayload {
	sub: String,
	user: String,
	exp: u64,
}

static OIDC_CONFIG: OnceLock<Option<OidcConfig>> = OnceLock::new();
static OIDC_DISCOVERY: LazyLock<RwLock<Option<OidcDiscovery>>> = LazyLock::new(|| RwLock::new(None));
static OIDC_HTTP: LazyLock<WreqClient> = LazyLock::new(|| {
	WreqClient::builder()
		.timeout(Duration::from_secs(15))
		.build()
		.unwrap_or_else(|_| WreqClient::new())
});

fn non_empty_env(name: &str) -> Option<String> {
	std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

pub fn config() -> Option<&'static OidcConfig> {
	OIDC_CONFIG
		.get_or_init(|| {
			let client_id = non_empty_env("OIDC_CLIENT_ID");
			let client_secret = non_empty_env("OIDC_CLIENT_SECRET");
			let metadata_url = non_empty_env("OIDC_METADATA_URL");

			match (client_id, client_secret, metadata_url) {
				(Some(client_id), Some(client_secret), Some(metadata_url)) => {
					let session_secret = if let Some(secret) = non_empty_env("SESSION_SECRET").or_else(|| non_empty_env("FLASK_SECRET_KEY")) {
						secret.into_bytes()
					} else {
						warn!("OIDC is enabled without SESSION_SECRET; generating ephemeral session key (sessions will reset on restart).");
						let mut bytes = Vec::with_capacity(32);
						for _ in 0..32 {
							bytes.push(fastrand::u8(..));
						}
						bytes
					};

					let session_ttl_secs = non_empty_env("OIDC_SESSION_TTL")
						.and_then(|v| v.parse::<u64>().ok())
						.filter(|&v| v > 0)
						.unwrap_or(DEFAULT_SESSION_TTL_SECS);

					info!("OIDC authentication enabled (metadata: {metadata_url})");
					Some(OidcConfig {
						client_id,
						client_secret,
						metadata_url,
						session_secret,
						session_ttl_secs,
					})
				}
				(None, None, None) => None,
				_ => {
					warn!("Partial OIDC configuration detected; set OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, and OIDC_METADATA_URL to enable OIDC.");
					None
				}
			}
		})
		.as_ref()
}

pub fn is_enabled() -> bool {
	config().is_some()
}

pub fn current_user() -> Option<String> {
	CURRENT_OIDC_USER.try_with(|u| u.clone()).ok().flatten()
}

fn now_secs() -> u64 {
	SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn is_https_request(req: &Request<Body>) -> bool {
	req.headers()
		.get("x-forwarded-proto")
		.and_then(|v| v.to_str().ok())
		.map(|v| v.split(',').next().unwrap_or("").trim().eq_ignore_ascii_case("https"))
		.unwrap_or(false)
}

fn build_redirect_uri(req: &Request<Body>) -> Result<String, String> {
	let host = req
		.headers()
		.get("x-forwarded-host")
		.or_else(|| req.headers().get(header::HOST))
		.and_then(|v| v.to_str().ok())
		.map(|v| v.split(',').next().unwrap_or("").trim())
		.filter(|v| !v.is_empty())
		.ok_or_else(|| "Missing Host header to construct OIDC redirect_uri".to_string())?;

	let scheme = if is_https_request(req) { "https" } else { "http" };
	Ok(format!("{scheme}://{host}/callback"))
}

fn sanitize_next_url(next: &str) -> String {
	if next.starts_with('/') && !next.starts_with("//") && !next.starts_with("/oidc/") && next != "/callback" && next != "/logout" {
		next.to_string()
	} else {
		"/".to_string()
	}
}

fn get_cookie_value(req: &Request<Body>, name: &str) -> Option<String> {
	let cookie_header = req.headers().get(header::COOKIE)?.to_str().ok()?;
	for part in cookie_header.split(';') {
		if let Ok(c) = Cookie::parse_encoded(part.trim()) {
			if c.name() == name {
				return Some(c.value().to_string());
			}
		}
	}
	None
}

fn sign_token<T: Serialize>(payload: &T, secret: &[u8]) -> Result<String, String> {
	let json = serde_json::to_vec(payload).map_err(|e| format!("Failed to serialize token: {e}"))?;
	let encoded = URL_SAFE_NO_PAD.encode(json);
	let sig = hmac_sha256(secret, encoded.as_bytes());
	let sig_encoded = URL_SAFE_NO_PAD.encode(sig);
	Ok(format!("{encoded}.{sig_encoded}"))
}

fn verify_token<T: for<'de> Deserialize<'de>>(token: &str, secret: &[u8]) -> Option<T> {
	let (encoded, sig_encoded) = token.split_once('.')?;
	let expected_sig = hmac_sha256(secret, encoded.as_bytes());
	let provided_sig = URL_SAFE_NO_PAD.decode(sig_encoded).ok()?;
	if !constant_time_eq(&expected_sig, &provided_sig) {
		return None;
	}
	let json = URL_SAFE_NO_PAD.decode(encoded).ok()?;
	serde_json::from_slice(&json).ok()
}

pub fn verify_session(req: &Request<Body>) -> Option<String> {
	let cfg = config()?;
	let token = get_cookie_value(req, SESSION_COOKIE_NAME)?;
	let payload: SessionPayload = verify_token(&token, &cfg.session_secret)?;
	if payload.exp <= now_secs() {
		return None;
	}
	Some(payload.user)
}

pub fn is_public_path(path: &str) -> bool {
	if path == "/health" || path.ends_with(".rss") || path == "/info.json" || path == "/instances.json" || path == "/commits.atom" {
		return true;
	}
	matches!(
		path,
		"/style.css"
			| "/manifest.json"
			| "/robots.txt"
			| "/favicon.ico"
			| "/logo.png"
			| "/Inter.var.woff2"
			| "/touch-icon-iphone.png"
			| "/apple-touch-icon.png"
			| "/opensearch.xml"
			| "/playHLSVideo.js"
			| "/hls.min.js"
			| "/highlighted.js"
			| "/check_update.js"
			| "/copy.js"
	)
}

async fn get_discovery(cfg: &OidcConfig) -> Result<OidcDiscovery, String> {
	{
		let guard = OIDC_DISCOVERY.read().await;
		if let Some(ref disc) = *guard {
			return Ok(disc.clone());
		}
	}

	let resp = OIDC_HTTP
		.get(&cfg.metadata_url)
		.send()
		.await
		.map_err(|e| format!("Failed to fetch OIDC metadata from {}: {e}", cfg.metadata_url))?;

	if !resp.status().is_success() {
		return Err(format!("OIDC metadata endpoint returned HTTP {}", resp.status()));
	}

	let disc: OidcDiscovery = resp
		.json()
		.await
		.map_err(|e| format!("Failed to parse OIDC metadata JSON: {e}"))?;

	let mut guard = OIDC_DISCOVERY.write().await;
	*guard = Some(disc.clone());
	Ok(disc)
}

pub async fn handle_login(req: &Request<Body>) -> Result<Response<Body>, String> {
	let Some(cfg) = config() else {
		return Ok(Response::builder().status(404).body(Body::from("OIDC not configured")).unwrap_or_default());
	};

	let disc = get_discovery(cfg).await?;
	let redirect_uri = build_redirect_uri(req)?;

	let next_raw = if req.uri().path() == "/oidc/login" {
		req.uri()
			.query()
			.and_then(|q| {
				url::form_urlencoded::parse(q.as_bytes())
					.find(|(k, _)| k == "next")
					.map(|(_, v)| v.into_owned())
			})
			.unwrap_or_else(|| "/".to_string())
	} else {
		req.uri().to_string()
	};
	let next = sanitize_next_url(&next_raw);

	let state = Uuid::new_v4().to_string();
	let nonce = Uuid::new_v4().to_string();
	let state_payload = StatePayload {
		state: state.clone(),
		nonce: nonce.clone(),
		next,
		exp: now_secs() + STATE_TTL_SECS,
	};
	let signed_state = sign_token(&state_payload, &cfg.session_secret)?;

	let sep = if disc.authorization_endpoint.contains('?') { '&' } else { '?' };
	let auth_url = format!(
		"{}{}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}",
		disc.authorization_endpoint,
		sep,
		utf8_percent_encode(&cfg.client_id, NON_ALPHANUMERIC),
		utf8_percent_encode(&redirect_uri, NON_ALPHANUMERIC),
		utf8_percent_encode("openid profile email", NON_ALPHANUMERIC),
		utf8_percent_encode(&state, NON_ALPHANUMERIC),
		utf8_percent_encode(&nonce, NON_ALPHANUMERIC),
	);

	let state_cookie = Cookie::build((STATE_COOKIE_NAME, signed_state))
		.path("/")
		.http_only(true)
		.same_site(SameSite::Lax)
		.max_age(cookie::time::Duration::seconds(STATE_TTL_SECS as i64))
		.secure(is_https_request(req))
		.build()
		.to_string();

	Response::builder()
		.status(302)
		.header(header::LOCATION, auth_url)
		.header(header::SET_COOKIE, state_cookie)
		.header(header::CACHE_CONTROL, "no-store")
		.body(Body::empty())
		.map_err(|e| e.to_string())
}

pub async fn handle_callback(req: &Request<Body>) -> Result<Response<Body>, String> {
	let Some(cfg) = config() else {
		return Ok(Response::builder().status(404).body(Body::from("OIDC not configured")).unwrap_or_default());
	};

	let query = req.uri().query().unwrap_or("");
	let params: std::collections::HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes()).into_owned().collect();

	if let Some(err) = params.get("error") {
		let desc = params.get("error_description").cloned().unwrap_or_default();
		return Ok(Response::builder()
			.status(401)
			.header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
			.body(Body::from(format!("OIDC authentication error: {err} {desc}")))
			.unwrap_or_default());
	}

	let code = match params.get("code") {
		Some(c) if !c.is_empty() => c,
		_ => {
			return Ok(Response::builder()
				.status(400)
				.body(Body::from("Missing authorization code"))
				.unwrap_or_default())
		}
	};

	let state_param = match params.get("state") {
		Some(s) if !s.is_empty() => s,
		_ => return Ok(Response::builder().status(400).body(Body::from("Missing OIDC state")).unwrap_or_default()),
	};

	let state_cookie_val = match get_cookie_value(req, STATE_COOKIE_NAME) {
		Some(v) => v,
		None => {
			return Ok(Response::builder()
				.status(400)
				.body(Body::from("Missing OIDC state cookie"))
				.unwrap_or_default())
		}
	};

	let state_payload: StatePayload = match verify_token(&state_cookie_val, &cfg.session_secret) {
		Some(p) if p.exp > now_secs() && constant_time_eq(p.state.as_bytes(), state_param.as_bytes()) => p,
		_ => {
			return Ok(Response::builder()
				.status(403)
				.body(Body::from("Invalid or expired OIDC state"))
				.unwrap_or_default())
		}
	};

	let disc = get_discovery(cfg).await?;
	let redirect_uri = build_redirect_uri(req)?;

	let form_body = url::form_urlencoded::Serializer::new(String::new())
		.append_pair("grant_type", "authorization_code")
		.append_pair("code", code)
		.append_pair("redirect_uri", &redirect_uri)
		.append_pair("client_id", &cfg.client_id)
		.append_pair("client_secret", &cfg.client_secret)
		.finish();

	let token_resp = OIDC_HTTP
		.post(&disc.token_endpoint)
		.header("Content-Type", "application/x-www-form-urlencoded")
		.body(form_body)
		.send()
		.await
		.map_err(|e| format!("Failed to exchange OIDC code at token endpoint: {e}"))?;

	if !token_resp.status().is_success() {
		let status = token_resp.status();
		let body_text = token_resp.text().await.unwrap_or_default();
		error!("OIDC token exchange failed ({status}): {body_text}");
		return Ok(Response::builder()
			.status(502)
			.body(Body::from(format!("OIDC token exchange failed ({status})")))
			.unwrap_or_default());
	}

	let token_json: Value = token_resp
		.json()
		.await
		.map_err(|e| format!("Failed to parse OIDC token response: {e}"))?;

	let mut claims = token_json
		.get("id_token")
		.and_then(|v| v.as_str())
		.and_then(decode_jwt_payload)
		.unwrap_or(Value::Null);

	if let Some(id_nonce) = claims.get("nonce").and_then(|v| v.as_str()) {
		if !constant_time_eq(id_nonce.as_bytes(), state_payload.nonce.as_bytes()) {
			return Ok(Response::builder()
				.status(403)
				.body(Body::from("Invalid OIDC nonce"))
				.unwrap_or_default());
		}
	}

	if claims.get("preferred_username").is_none() && claims.get("name").is_none() {
		if let (Some(userinfo_ep), Some(access_token)) = (
			disc.userinfo_endpoint.as_deref(),
			token_json.get("access_token").and_then(|v| v.as_str()),
		) {
			if let Ok(ui_resp) = OIDC_HTTP.get(userinfo_ep).bearer_auth(access_token).send().await {
				if ui_resp.status().is_success() {
					if let Ok(ui_json) = ui_resp.json::<Value>().await {
						claims = ui_json;
					}
				}
			}
		}
	}

	let sub = claims.get("sub").and_then(|v| v.as_str()).unwrap_or("unknown").to_string();
	let user = claims
		.get("preferred_username")
		.or_else(|| claims.get("name"))
		.or_else(|| claims.get("email"))
		.or_else(|| claims.get("sub"))
		.and_then(|v| v.as_str())
		.filter(|s| !s.is_empty())
		.unwrap_or("user")
		.to_string();

	let session_payload = SessionPayload {
		sub,
		user: user.clone(),
		exp: now_secs() + cfg.session_ttl_secs,
	};
	let signed_session = sign_token(&session_payload, &cfg.session_secret)?;

	let secure = is_https_request(req);
	let session_cookie = Cookie::build((SESSION_COOKIE_NAME, signed_session))
		.path("/")
		.http_only(true)
		.same_site(SameSite::Lax)
		.max_age(cookie::time::Duration::seconds(cfg.session_ttl_secs as i64))
		.secure(secure)
		.build()
		.to_string();

	let clear_state_cookie = Cookie::build((STATE_COOKIE_NAME, ""))
		.path("/")
		.http_only(true)
		.same_site(SameSite::Lax)
		.max_age(cookie::time::Duration::seconds(0))
		.secure(secure)
		.build()
		.to_string();

	info!("OIDC login succeeded for user '{user}'");

	Response::builder()
		.status(302)
		.header(header::LOCATION, sanitize_next_url(&state_payload.next))
		.header(header::SET_COOKIE, session_cookie)
		.header(header::SET_COOKIE, clear_state_cookie)
		.header(header::CACHE_CONTROL, "no-store")
		.body(Body::empty())
		.map_err(|e| e.to_string())
}

pub async fn handle_logout(req: &Request<Body>) -> Result<Response<Body>, String> {
	let Some(cfg) = config() else {
		return Ok(Response::builder().status(302).header(header::LOCATION, "/").body(Body::empty()).unwrap_or_default());
	};

	let clear_session_cookie = Cookie::build((SESSION_COOKIE_NAME, ""))
		.path("/")
		.http_only(true)
		.same_site(SameSite::Lax)
		.max_age(cookie::time::Duration::seconds(0))
		.secure(is_https_request(req))
		.build()
		.to_string();

	let location = match get_discovery(cfg).await {
		Ok(disc) => disc.end_session_endpoint.unwrap_or_else(|| "/oidc/login".to_string()),
		Err(_) => "/oidc/login".to_string(),
	};

	Response::builder()
		.status(302)
		.header(header::LOCATION, location)
		.header(header::SET_COOKIE, clear_session_cookie)
		.header(header::CACHE_CONTROL, "no-store")
		.body(Body::empty())
		.map_err(|e| e.to_string())
}

fn decode_jwt_payload(jwt: &str) -> Option<Value> {
	let mut parts = jwt.split('.');
	let _header = parts.next()?;
	let payload = parts.next()?;
	let decoded = URL_SAFE_NO_PAD.decode(payload).ok()?;
	serde_json::from_slice(&decoded).ok()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
	if a.len() != b.len() {
		return false;
	}
	let mut diff: u8 = 0;
	for (&x, &y) in a.iter().zip(b.iter()) {
		diff |= x ^ y;
	}
	diff == 0
}

// Pure-Rust SHA-256 and HMAC-SHA256 (RFC 6234 / RFC 2104) to avoid Cargo.lock changes.
fn sha256(data: &[u8]) -> [u8; 32] {
	const K: [u32; 64] = [
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
	];

	let mut h: [u32; 8] = [
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
	];

	let bit_len = (data.len() as u64) * 8;
	let mut padded = data.to_vec();
	padded.push(0x80);
	while (padded.len() % 64) != 56 {
		padded.push(0);
	}
	padded.extend_from_slice(&bit_len.to_be_bytes());

	for chunk in padded.chunks_exact(64) {
		let mut w = [0u32; 64];
		for i in 0..16 {
			w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
		}
		for i in 16..64 {
			let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
			let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
			w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
		}

		let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
		for i in 0..64 {
			let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
			let ch = (e & f) ^ ((!e) & g);
			let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
			let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
			let maj = (a & b) ^ (a & c) ^ (b & c);
			let temp2 = s0.wrapping_add(maj);

			hh = g;
			g = f;
			f = e;
			e = d.wrapping_add(temp1);
			d = c;
			c = b;
			b = a;
			a = temp1.wrapping_add(temp2);
		}

		h[0] = h[0].wrapping_add(a);
		h[1] = h[1].wrapping_add(b);
		h[2] = h[2].wrapping_add(c);
		h[3] = h[3].wrapping_add(d);
		h[4] = h[4].wrapping_add(e);
		h[5] = h[5].wrapping_add(f);
		h[6] = h[6].wrapping_add(g);
		h[7] = h[7].wrapping_add(hh);
	}

	let mut out = [0u8; 32];
	for (i, word) in h.iter().enumerate() {
		out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
	}
	out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
	let mut key_block = [0u8; 64];
	if key.len() > 64 {
		let hashed = sha256(key);
		key_block[..32].copy_from_slice(&hashed);
	} else {
		key_block[..key.len()].copy_from_slice(key);
	}

	let mut o_key_pad = [0x5cu8; 64];
	let mut i_key_pad = [0x36u8; 64];
	for i in 0..64 {
		o_key_pad[i] ^= key_block[i];
		i_key_pad[i] ^= key_block[i];
	}

	let mut inner = Vec::with_capacity(64 + data.len());
	inner.extend_from_slice(&i_key_pad);
	inner.extend_from_slice(data);
	let inner_hash = sha256(&inner);

	let mut outer = Vec::with_capacity(64 + 32);
	outer.extend_from_slice(&o_key_pad);
	outer.extend_from_slice(&inner_hash);
	sha256(&outer)
}
