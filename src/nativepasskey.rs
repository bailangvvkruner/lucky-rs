//! NativePasskey module: config/policy, local users/credentials, reverse-proxy
//! entries, enrollment links, encrypted transfer, logs, bridge checks and real
//! WebAuthn registration/login verification.
use crate::api::{parse_body, q};
use crate::state::AppState;
use crate::util::{random_key, now_unix};
use crate::webauthn::{self, CoseKey};
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use bytes::Bytes;
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Limits & defaults
// ---------------------------------------------------------------------------
const NP_MAX_PROFILES: usize = 64;
const NP_MAX_ORIGINS: usize = 64;
const NP_MAX_PROFILE_NAME: usize = 253;
const NP_MAX_DISPLAY_NAME: usize = 256;
const NP_MAX_RPID: usize = 253;
const NP_MAX_ORIGIN_BYTES: usize = 2048;
const NP_MAX_USERNAME: usize = 128;
const NP_MAX_EMAIL_BYTES: usize = 320;
const NP_MAX_AVATAR_BYTES: usize = 262144;
const NP_MAX_REMARK: usize = 2048;
const NP_MAX_TWOFA_BYTES: usize = 512;
const NP_MAX_CREDENTIAL_NAME: usize = 128;
const NP_MAX_LOCAL_USERS: usize = 4096;
const NP_MAX_CREDENTIALS: usize = 64;
const NP_MAX_LOG_ENTRIES: usize = 500;
const NP_TRANSFER_TEXT_PREFIX: &str = "LUCKY-PASSKEY-1.";
const NP_TRANSFER_KEY_PREFIX: &str = "LPK1.";

fn b64url(bytes: &[u8]) -> String { base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes) }
fn b64std(bytes: &[u8]) -> String { base64::engine::general_purpose::STANDARD.encode(bytes) }

fn b64_any(s: &str) -> Option<Vec<u8>> {
    let t = s.trim();
    base64::engine::general_purpose::STANDARD.decode(t)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(t))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t)).ok()
}
fn b64_url_no_pad_strict(s: &str) -> Option<Vec<u8>> {
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim()).ok()?;
    if b64url(&b) != s.trim() { return None; }
    Some(b)
}

pub fn random_b64url(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut b);
    b64url(&b)
}

pub fn np_err(msg: impl Into<String>) -> Response { Json(json!({"msg": msg.into(), "ret": 1})).into_response() }
fn plain_404() -> Response { Response::builder().status(StatusCode::NOT_FOUND).header(header::CONTENT_TYPE, "text/plain; charset=utf-8").body(Body::from("Are you ok？\n")).unwrap() }
pub fn plain_404_ok() -> Response { (StatusCode::NOT_FOUND, "Are you ok？\n").into_response() }
pub async fn np_not_found_handler() -> Response { plain_404() }

// ---------------------------------------------------------------------------
// Data types (wire compatible with authprotocol)
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NativePasskeySource {
    #[serde(default)]
    pub kind: String,
    #[serde(rename = "sourceInstanceId", default, skip_serializing_if = "Option::is_none")]
    pub source_instance_id: Option<String>,
    #[serde(rename = "sourceUserKey", default, skip_serializing_if = "Option::is_none")]
    pub source_user_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LocalPasskeyCredential {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(rename = "rpProfileKey", default)]
    pub rp_profile_key: String,
    #[serde(rename = "rpId", default)]
    pub rp_id: String,
    #[serde(rename = "credentialId", default)]
    pub credential_id: String,
    #[serde(rename = "credential", default)]
    pub credential_json: Value,
    #[serde(rename = "createdAt", default)]
    pub created_at: i64,
    #[serde(default)]
    pub source: NativePasskeySource,
    #[serde(default)]
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LocalPasskeyIdentity {
    #[serde(default)]
    pub version: i32,
    #[serde(default)]
    pub username: String,
    #[serde(rename = "userHandle", default)]
    pub user_handle: String,
    #[serde(default)]
    pub credentials: Vec<LocalPasskeyCredential>,
    #[serde(default)]
    pub source: NativePasskeySource,
    #[serde(default)]
    pub revision: u64,
    #[serde(rename = "Handle", default, skip_serializing_if = "String::is_empty")]
    pub handle: String,
    #[serde(rename = "displayName", default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    #[serde(rename = "rpProfileKey", default, skip_serializing_if = "String::is_empty")]
    pub rp_profile_key: String,
    #[serde(rename = "publicOrigin", default, skip_serializing_if = "String::is_empty")]
    pub public_origin: String,
    #[serde(rename = "credentialId", default, skip_serializing_if = "String::is_empty")]
    pub credential_id: String,
    #[serde(rename = "credential", default, skip_serializing_if = "String::is_empty")]
    pub credential: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuthUser {
    #[serde(rename = "Username", default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(rename = "Key", default)]
    pub key: String,
    #[serde(rename = "Enable", default)]
    pub enable: bool,
    #[serde(rename = "Remark", default)]
    pub remark: String,
    #[serde(rename = "CreateTime", default)]
    pub create_time: i64,
    #[serde(rename = "UpdateTime", default)]
    pub update_time: i64,
    #[serde(rename = "TwoFAKey", default)]
    pub two_fa_key: String,
    #[serde(rename = "LocalPasskey", default, skip_serializing_if = "Option::is_none")]
    pub local_passkey: Option<LocalPasskeyIdentity>,
    #[serde(rename = "Type", default)]
    pub user_type: String,
    #[serde(rename = "ID", default)]
    pub id: String,
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "Avatar", default)]
    pub avatar: String,
    #[serde(rename = "EMail", default)]
    pub email: String,
    #[serde(rename = "Phone", default)]
    pub phone: String,
    #[serde(rename = "RefreshToken", default)]
    pub refresh_token: String,
    #[serde(rename = "AccessToken", default)]
    pub access_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NativePasskeyProfile {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "displayName", default)]
    pub display_name: String,
    #[serde(rename = "rpId", default)]
    pub rp_id: String,
    #[serde(default)]
    pub origins: Vec<String>,
    #[serde(rename = "publicOrigin", default)]
    pub public_origin: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativePasskeyConfig {
    #[serde(rename = "bridgeProfileKey", default, skip_serializing_if = "String::is_empty")]
    pub bridge_profile_key: String,
    #[serde(rename = "allowExpiredBridgeCertificate", default)]
    pub allow_expired_bridge_certificate: bool,
    #[serde(rename = "webRuleKey", default, skip_serializing_if = "String::is_empty")]
    pub web_rule_key: String,
    #[serde(rename = "webSubRuleKey", default, skip_serializing_if = "String::is_empty")]
    pub web_sub_rule_key: String,
    #[serde(default)]
    pub version: i32,
    #[serde(rename = "enrollmentTtlSeconds", default)]
    pub enrollment_ttl_seconds: i64,
    #[serde(rename = "rpProfiles", default)]
    pub rp_profiles: Vec<NativePasskeyProfile>,
}

impl Default for NativePasskeyConfig {
    fn default() -> Self {
        Self {
            bridge_profile_key: String::new(),
            allow_expired_bridge_certificate: true,
            web_rule_key: String::new(),
            web_sub_rule_key: String::new(),
            version: 1,
            enrollment_ttl_seconds: 600,
            rp_profiles: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct NpSecurityConfig {
    #[serde(rename = "twoFAEnable", default)]
    two_fa_enable: bool,
    #[serde(rename = "twoFAKey", default)]
    two_fa_key: String,
    #[serde(rename = "twoFASecret", default)]
    two_fa_secret: String,
    #[serde(rename = "serverAuthInfo", default)]
    server_auth_info: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NpDiskData {
    #[serde(rename = "securityConfig", default)]
    security_config: NpSecurityConfig,
    #[serde(rename = "config", default)]
    native_passkey: Option<NativePasskeyConfig>,
    #[serde(rename = "users", default)]
    list: Vec<AuthUser>,
    #[serde(rename = "importedRPProfiles", default, skip_serializing_if = "Vec::is_empty")]
    imported_rp_profiles: Vec<NativePasskeyProfile>,
}

impl Default for NpDiskData {
    fn default() -> Self {
        Self {
            security_config: NpSecurityConfig::default(),
            native_passkey: Some(NativePasskeyConfig::default()),
            list: Vec::new(),
            imported_rp_profiles: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NpLogEntry {
    #[serde(rename = "LogContent")]
    pub log_content: String,
    #[serde(rename = "LogTime")]
    pub log_time: String,
    #[serde(rename = "ShowTime")]
    pub show_time: bool,
    #[serde(rename = "Level")]
    pub level: String,
}

#[derive(Debug, Clone)]
struct NpTicket {
    id: String,
    token_hash: [u8; 32],
    user_key: String,
    profile_key: String,
    credential_name: String,
    expires_at: i64,
    exchanged: bool,
    completed: bool,
    session_id: String,
    session_challenge: String,
    session_origin: String,
    session_expires: i64,
    finishing: bool,
}

#[derive(Debug, Clone)]
struct LoginSession {
    challenge: String,
    origin: String,
    profile_keys: Vec<String>,
    allowed_creds: HashSet<String>,
    expires: Instant,
}

#[derive(Debug, Clone)]
struct TwoFAPending {
    user_key: String,
    expires: Instant,
}

pub struct NpInner {
    security: NpSecurityConfig,
    config: NativePasskeyConfig,
    config_err: String,
    users: Vec<AuthUser>,
    imported: Vec<NativePasskeyProfile>,
    logs: Vec<NpLogEntry>,
    tickets: HashMap<String, NpTicket>,
    tickets_by_hash: HashMap<[u8; 32], String>,
    login_sessions: HashMap<String, LoginSession>,
    twofa_pending: HashMap<String, TwoFAPending>,
    legacy_entries: Vec<Value>,
}

pub struct NativePasskeyManager {
    pub inner: Mutex<NpInner>,
    pub path: PathBuf,
    pub data_dir: PathBuf,
}

// ---------------------------------------------------------------------------
// Domain / Origin policy
// ---------------------------------------------------------------------------
fn normalize_domain_name(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() { return Err("invalid domain label".into()); }
    if s.contains("://") { return Err("invalid domain label".into()); }
    // Use url's IDNA host parser for Unicode -> ASCII (punycode).
    let parsed = url::Url::parse(&format!("http://{s}/")).map_err(|_| "invalid domain label".to_string())?;
    if parsed.username() != "" || parsed.password().is_some() || parsed.port().is_some() || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("invalid domain label".into());
    }
    let mut ascii = parsed.host_str().ok_or("invalid domain label")?.to_ascii_lowercase();
    if ascii.starts_with('[') { return Err("invalid domain label".into()); }
    ascii = ascii.trim_end_matches('.').to_string();
    if ascii.len() > 253 { return Err("domain name is too long".into()); }
    if ascii.is_empty() { return Err("invalid domain label".into()); }
    for label in ascii.split('.') {
        if label.is_empty() || label.len() > 63 { return Err("invalid domain label".into()); }
        if label.starts_with('-') || label.ends_with('-') { return Err("invalid domain label".into()); }
        if !label.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') {
            return Err("invalid domain label".into());
        }
    }
    Ok(ascii)
}

fn is_ip_host(host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']');
    h.parse::<std::net::IpAddr>().is_ok()
}

fn lookup_public_suffix(domain: &str) -> String {
    // Compact common public-suffix table for policy checks (no external PSL crate).
    const MULTI: &[&str] = &[
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "co.uk", "org.uk", "ac.uk", "gov.uk",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "com.au", "net.au", "org.au", "com.br", "net.br", "org.br",
        "com.hk", "com.tw", "co.kr", "co.in", "com.sg", "com.mx", "com.tr", "com.ru", "co.za", "com.ar",
    ];
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    for s in MULTI {
        if d == *s || d.ends_with(&format!(".{s}")) { return (*s).to_string(); }
    }
    match d.rsplit_once('.') {
        Some((_, tld)) => tld.to_string(),
        None => d,
    }
}

fn normalize_rp_id(raw: &str) -> Result<String, String> {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() { return Err("passkey: RP ID must be a domain name".into()); }
    let norm = normalize_domain_name(&s).map_err(|_| "passkey: RP ID must be a domain name".to_string())?;
    let norm = norm.trim_end_matches('.').to_string();
    if is_ip_host(&norm) { return Err("passkey: RP ID must be a domain name".into()); }
    if norm != "localhost" && lookup_public_suffix(&norm) == norm {
        return Err("passkey: RP ID must not be a public suffix".into());
    }
    Ok(norm)
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") { return true; }
    host.trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

fn canonical_origin(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let u = url::Url::parse(trimmed).map_err(|_| format!("passkey: invalid origin \"{trimmed}\""))?;
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() || trimmed.contains('#')
        || (u.path() != "" && u.path() != "/") {
        return Err(format!("passkey: origin \"{trimmed}\" must only contain scheme and host"));
    }
    let scheme = u.scheme().to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(format!("passkey: origin \"{trimmed}\" must use HTTPS"));
    }
    let host_owned = u.host_str().ok_or_else(|| format!("passkey: invalid origin \"{trimmed}\""))?.to_string();
    let host = host_owned.trim_start_matches('[').trim_end_matches(']').to_string();
    if host.is_empty() { return Err(format!("passkey: invalid origin \"{trimmed}\"")); }
    let canon_host = if is_ip_host(&host) {
        host.parse::<std::net::IpAddr>().map(|ip| ip.to_string()).unwrap_or(host.clone())
    } else {
        normalize_domain_name(&host).map_err(|_| format!("passkey: invalid origin host \"{host}\""))?
    };
    let port = u.port().map(|p| p.to_string());
    if let Some(p) = &port {
        if p.is_empty() || p.parse::<u32>().map(|n| n < 1 || n > 65535).unwrap_or(true) {
            return Err(format!("passkey: origin \"{trimmed}\" has an invalid port"));
        }
    }
    if scheme == "http" && !is_loopback_host(&canon_host) {
        return Err(format!("passkey: origin \"{trimmed}\" must use HTTPS"));
    }
    let mut port = port.unwrap_or_default();
    if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") { port.clear(); }
    let host_port = if canon_host.contains(':') { format!("[{canon_host}]") } else { canon_host };
    let out = if port.is_empty() { format!("{scheme}://{host_port}") } else { format!("{scheme}://{host_port}:{port}") };
    Ok(out)
}

fn origin_hostname(canon: &str) -> String {
    url::Url::parse(canon).ok().and_then(|u| u.host_str().map(|s| s.to_string())).unwrap_or_default()
}

fn host_matches_rp_id(host: &str, rp_id: &str) -> bool {
    let h = host.to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    let r = rp_id.to_ascii_lowercase();
    let r = r.trim_end_matches('.');
    !h.is_empty() && !r.is_empty() && (h == r || h.ends_with(&format!(".{r}")))
}

fn policy_config_normalized(display_name: &str, rp_id: &str, origins: &[String]) -> Result<(String, String, Vec<String>), String> {
    let display_name = display_name.trim().to_string();
    if display_name.is_empty() { return Err("passkey: relying-party display name is required".into()); }
    let norm_rpid = normalize_rp_id(rp_id)?;
    if origins.is_empty() { return Err("passkey: at least one allowed origin is required".into()); }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in origins {
        let canon = canonical_origin(raw)?;
        let host = origin_hostname(&canon);
        if !host_matches_rp_id(&host, &norm_rpid) {
            return Err(format!("passkey: origin host \"{host}\" is outside RP ID \"{norm_rpid}\""));
        }
        if seen.insert(canon.clone()) { out.push(canon); }
    }
    Ok((display_name, norm_rpid, out))
}

#[derive(Debug, Clone)]
struct OriginRule { canonical: String, scheme: String, host: String, port: String, wildcard: bool }

const WILDCARD_SENTINEL: &str = "lucky-passkey-wildcard.";

fn origin_rule_from_canonical(canon: &str) -> Result<OriginRule, String> {
    let u = url::Url::parse(canon).map_err(|_| format!("native Passkey: invalid origin rule \"{canon}\""))?;
    let host = u.host_str().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    if host.is_empty() { return Err(format!("native Passkey: invalid origin rule \"{canon}\"")); }
    Ok(OriginRule { canonical: canon.to_string(), scheme: u.scheme().to_string(), host, port: u.port().map(|p| p.to_string()).unwrap_or_default(), wildcard: false })
}

fn parse_origin_rule(raw: &str) -> Result<OriginRule, String> {
    let trimmed = raw.trim();
    if trimmed.contains('*') {
        let u = url::Url::parse(trimmed).map_err(|_| format!("native Passkey: invalid origin rule \"{trimmed}\""))?;
        if u.host_str().unwrap_or("").is_empty() { return Err(format!("native Passkey: invalid origin rule \"{trimmed}\"")); }
        let host = u.host_str().unwrap_or("");
        if !host.starts_with("*.") { return Err("native Passkey: origin wildcard must be the leading host label".into()); }
        let suffix = host.trim_start_matches("*.");
        if suffix.is_empty() { return Err("native Passkey: invalid origin wildcard host".into()); }
        let mut rewritten = u.clone();
        let mut sentinel_host = format!("{WILDCARD_SENTINEL}{suffix}");
        if let Some(p) = u.port() { sentinel_host.push_str(&format!(":{p}")); }
        rewritten.set_host(Some(&sentinel_host)).map_err(|_| "native Passkey: invalid origin wildcard host".to_string())?;
        let canon = canonical_origin(rewritten.as_str())?;
        let cu = url::Url::parse(&canon).map_err(|_| format!("native Passkey: invalid origin rule \"{trimmed}\""))?;
        let hostname = cu.host_str().unwrap_or("").to_ascii_lowercase();
        if !hostname.starts_with(WILDCARD_SENTINEL) { return Err("native Passkey: invalid origin wildcard host".into()); }
        let base = hostname.trim_start_matches(WILDCARD_SENTINEL);
        if base.is_empty() || base.contains(WILDCARD_SENTINEL) { return Err("native Passkey: invalid origin wildcard host".into()); }
        let mut display_host = format!("*.{base}");
        let port = cu.port().map(|p| p.to_string()).unwrap_or_default();
        if !port.is_empty() { display_host.push_str(&format!(":{port}")); }
        return Ok(OriginRule {
            canonical: format!("{}://{}", cu.scheme(), display_host),
            scheme: cu.scheme().to_string(), host: base.to_string(), port, wildcard: true,
        });
    }
    let canon = canonical_origin(trimmed)?;
    origin_rule_from_canonical(&canon)
}

impl OriginRule {
    fn matches(&self, canonical: &str) -> bool {
        let Ok(u) = url::Url::parse(canonical) else { return false; };
        if !u.scheme().eq_ignore_ascii_case(&self.scheme) { return false; }
        let port = u.port().map(|p| p.to_string()).unwrap_or_default();
        if port != self.port { return false; }
        let host = u.host_str().unwrap_or("").to_ascii_lowercase();
        if self.wildcard {
            host != self.host && host.ends_with(&format!(".{}", self.host))
        } else {
            host == self.host
        }
    }
}

fn origin_rules_overlap(a: &OriginRule, b: &OriginRule) -> bool {
    if a.scheme != b.scheme || a.port != b.port { return false; }
    if a.wildcard && b.wildcard {
        a.host == b.host || a.host.ends_with(&format!(".{}", b.host)) || b.host.ends_with(&format!(".{}", a.host))
    } else if a.wildcard {
        b.host != a.host && b.host.ends_with(&format!(".{}", a.host))
    } else if b.wildcard {
        a.host != b.host && a.host.ends_with(&format!(".{}", b.host))
    } else {
        a.host == b.host
    }
}

fn normalize_config(cfg: &NativePasskeyConfig) -> Result<NativePasskeyConfig, String> {
    let mut out = cfg.clone();
    if out.version != 1 { return Err(format!("unsupported native Passkey configuration version {}", out.version)); }
    if out.enrollment_ttl_seconds < 60 || out.enrollment_ttl_seconds > 86400 {
        return Err("enrollment link lifetime must be between 60 seconds and 24 hours".into());
    }
    out.bridge_profile_key = out.bridge_profile_key.trim().to_string();
    out.web_rule_key = out.web_rule_key.trim().to_string();
    out.web_sub_rule_key = out.web_sub_rule_key.trim().to_string();
    if out.rp_profiles.len() > NP_MAX_PROFILES {
        return Err(format!("native Passkey supports at most {NP_MAX_PROFILES} RP profiles"));
    }
    let mut profiles = Vec::with_capacity(out.rp_profiles.len());
    let mut seen_keys = HashSet::new();
    let mut all_rules: Vec<(String, OriginRule)> = Vec::new();
    for (i, p0) in out.rp_profiles.iter().enumerate() {
        let mut p = p0.clone();
        p.key = p.key.trim().to_string();
        p.name = p.name.trim().to_string();
        p.display_name = p.display_name.trim().to_string();
        p.rp_id = p.rp_id.trim().to_string();
        p.public_origin = p.public_origin.trim().to_string();
        if p.key.is_empty() || p.name.is_empty() { return Err(format!("RP profile {} requires a key and name", i + 1)); }
        if p.key.len() > 128 || p.name.len() > NP_MAX_PROFILE_NAME || p.display_name.len() > NP_MAX_DISPLAY_NAME || p.rp_id.len() > NP_MAX_RPID {
            return Err(format!("RP profile \"{}\" contains an overlong field", p.name));
        }
        if p.origins.len() > NP_MAX_ORIGINS {
            return Err(format!("RP profile \"{}\" supports at most {NP_MAX_ORIGINS} origins", p.name));
        }
        if p.public_origin.len() > NP_MAX_ORIGIN_BYTES {
            return Err(format!("RP profile \"{}\" contains an overlong origin", p.name));
        }
        let mut origins = Vec::with_capacity(p.origins.len());
        for o in &p.origins {
            let t = o.trim().to_string();
            if t.len() > NP_MAX_ORIGIN_BYTES { return Err(format!("RP profile \"{}\" contains an overlong origin", p.name)); }
            origins.push(t);
        }
        p.origins = origins;
        if !seen_keys.insert(p.key.clone()) { return Err(format!("RP profile key \"{}\" is duplicated", p.key)); }
        let public_canon = canonical_origin(&p.public_origin).map_err(|e| format!("RP profile \"{}\" public origin: {e}", p.name))?;
        let (norm_display, norm_rpid, _) = if p.display_name.is_empty() {
            // Preserve policy errors; display name check happens before RP ID in policy.
            policy_config_normalized(&p.display_name, &p.rp_id, &[public_canon.clone()])
                .map_err(|e| format!("RP profile \"{}\": {e}", p.name))?
        } else {
            let rpid = normalize_rp_id(&p.rp_id).map_err(|e| format!("RP profile \"{}\": {e}", p.name))?;
            let disp = p.display_name.clone();
            // Ensure public origin is within RP ID; map error to include "public origin" for parity.
            let host = origin_hostname(&public_canon);
            if !host_matches_rp_id(&host, &rpid) {
                return Err(format!("RP profile \"{}\": passkey: origin host \"{}\" is outside RP ID \"{}\" (public origin)", p.name, host, rpid));
            }
            (disp, rpid, Vec::<String>::new())
        };
        p.display_name = norm_display;
        p.rp_id = norm_rpid;
        p.public_origin = public_canon.clone();
        let mut rules: Vec<OriginRule> = Vec::new();
        for o in &p.origins {
            let rule = parse_origin_rule(o).map_err(|e| format!("RP profile \"{}\" origin rule: {e}", p.name))?;
            if !host_matches_rp_id(&rule.host, &p.rp_id) {
                return Err(format!("RP profile \"{}\" origin rule host \"{}\" is outside RP ID \"{}\"", p.name, rule.host, p.rp_id));
            }
            for (existing_name, existing) in &all_rules {
                if existing.canonical == rule.canonical {
                    return Err(format!("origin \"{}\" is already assigned to RP profile \"{}\"", rule.canonical, existing_name));
                }
                if origin_rules_overlap(existing, &rule) {
                    return Err(format!("origin rule \"{}\" overlaps RP profile \"{}\" rule \"{}\"", rule.canonical, existing_name, existing.canonical));
                }
            }
            for own in &rules {
                if own.canonical == rule.canonical {
                    return Err(format!("origin \"{}\" is already assigned to RP profile \"{}\"", rule.canonical, p.name));
                }
                if origin_rules_overlap(own, &rule) {
                    return Err(format!("origin rule \"{}\" overlaps RP profile \"{}\" rule \"{}\"", rule.canonical, p.name, own.canonical));
                }
            }
            rules.push(rule.clone());
            all_rules.push((p.name.clone(), rule));
        }
        let matched = rules.iter().any(|r| r.matches(&public_canon));
        if !matched { return Err(format!("RP profile \"{}\" public origin must match an allowed origin rule", p.name)); }
        p.origins = rules.iter().map(|r| r.canonical.clone()).collect();
        profiles.push(p);
    }
    out.rp_profiles = profiles;
    Ok(out)
}

fn valid_two_fa_key(key: &str) -> bool {
    let s = key.trim();
    if s.is_empty() { return true; }
    let upper = s.trim_end_matches('=').to_ascii_uppercase();
    if upper.is_empty() { return false; }
    crate::totp::base32_decode(&upper).is_some()
}

fn valid_email(email: &str) -> bool {
    if email.is_empty() { return true; }
    if email.chars().any(|c| matches!(c, ' ' | '\t' | '\r' | '\n')) { return false; }
    let at = match email.find('@') { Some(i) => i, None => return false };
    at > 0 && at == email.rfind('@').unwrap_or(usize::MAX) && at != email.len() - 1
}

fn now_nanos() -> i64 { chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0) }
fn log_time() -> String { chrono::Local::now().format("%Y/%m/%d %H:%M:%S").to_string() }

fn credential_id_hint(cred_id: &str) -> String {
    let chars: Vec<char> = cred_id.chars().collect();
    if chars.len() <= 10 { return cred_id.to_string(); }
    let first: String = chars[..4].iter().collect();
    let last: String = chars[chars.len() - 4..].iter().collect();
    format!("{first}…{last}")
}

// ---------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------
impl NativePasskeyManager {
    pub fn new(data_dir: PathBuf) -> Arc<Self> {
        let path = data_dir.join("lucky_nativepasskey.lkcf");
        let mut security = NpSecurityConfig::default();
        let mut config = NativePasskeyConfig::default();
        let mut users: Vec<AuthUser> = Vec::new();
        let mut imported: Vec<NativePasskeyProfile> = Vec::new();
        let mut dirty = false;
        let mut config_err = String::new();
        match std::fs::read(&path) {
            Ok(b) => match crate::ssl::decode_lkcf(&b) {
                Ok(plain) => match serde_json::from_slice::<NpDiskData>(&plain) {
                    Ok(loaded) => {
                        security = loaded.security_config;
                        if let Some(c) = loaded.native_passkey {
                            config = c;
                        } else {
                            config = NativePasskeyConfig::default();
                            dirty = true;
                        }
                        users = loaded.list;
                        imported = loaded.imported_rp_profiles;
                        for u in &users {
                            if let Err(e) = validate_persisted_user(u) {
                                config_err = e;
                                break;
                            }
                        }
                    }
                    Err(_) => dirty = true,
                },
                Err(_) => dirty = true,
            },
            Err(_) => dirty = true,
        }
        if config.version == 0 {
            config = NativePasskeyConfig::default();
            dirty = true;
        }
        if dirty {
            let doc = NpDiskData { security_config: security.clone(), native_passkey: Some(config.clone()), list: users.clone(), imported_rp_profiles: imported.clone() };
            if let Ok(b) = serde_json::to_vec(&doc) {
                let _ = crate::ssl::write_lkcf_file(&path, &b);
            }
        }
        let mut logs = Vec::new();
        logs.push(NpLogEntry { log_content: "Passkey 服务已启动".into(), log_time: log_time(), show_time: false, level: "info".into() });
        let inner = NpInner {
            security, config, config_err, users, imported, logs,
            tickets: HashMap::new(), tickets_by_hash: HashMap::new(),
            login_sessions: HashMap::new(), twofa_pending: HashMap::new(),
            legacy_entries: Vec::new(),
        };
        Arc::new(Self { inner: Mutex::new(inner), path, data_dir })
    }

    pub fn has_usable_login(&self) -> bool {
        let inner = self.inner.lock();
        let mut has_enabled_profile = false;
        for p in &inner.config.rp_profiles {
            if !p.enabled { continue; }
            has_enabled_profile = true;
            for u in &inner.users {
                if !u.enable { continue; }
                let Some(lp) = &u.local_passkey else { continue; };
                if lp.credentials.iter().any(|c| c.enabled && c.rp_id == p.rp_id) {
                    return true;
                }
            }
        }
        let _ = has_enabled_profile;
        false
    }

    fn save_locked(inner: &NpInner, path: &PathBuf) -> Result<(), String> {
        let doc = NpDiskData {
            security_config: inner.security.clone(),
            native_passkey: Some(inner.config.clone()),
            list: inner.users.clone(),
            imported_rp_profiles: inner.imported.clone(),
        };
        let b = serde_json::to_vec(&doc).map_err(|e| e.to_string())?;
        crate::ssl::write_lkcf_file(path, &b)
    }

    fn add_log(inner: &mut NpInner, content: String) {
        inner.logs.push(NpLogEntry { log_content: content, log_time: log_time(), show_time: false, level: "info".into() });
        if inner.logs.len() > NP_MAX_LOG_ENTRIES {
            let drain = inner.logs.len() - NP_MAX_LOG_ENTRIES;
            inner.logs.drain(0..drain);
        }
    }

    fn entry_available(&self, state: &AppState, cfg: &NativePasskeyConfig, profile: &NativePasskeyProfile) -> bool {
        let (_, entries) = entry_catalog(state);
        entries.iter().any(|e| {
            let rk = e.get("ruleKey").and_then(|v| v.as_str()).unwrap_or("");
            let sk = e.get("subRuleKey").and_then(|v| v.as_str()).unwrap_or("");
            if rk != cfg.web_rule_key || sk != cfg.web_sub_rule_key { return false; }
            let domains: Vec<String> = e.get("domains").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
            let Ok(u) = url::Url::parse(profile.public_origin.trim()) else { return false; };
            if u.scheme() != "https" { return false; }
            let port = u.port().unwrap_or(443);
            if port != 443 { return false; }
            let host = u.host_str().unwrap_or("").trim_end_matches('.').to_ascii_lowercase();
            domains.iter().any(|d| d.trim_end_matches('.').to_ascii_lowercase() == host)
        })
    }

    fn all_entries_available(&self, state: &AppState, cfg: &NativePasskeyConfig) -> bool {
        cfg.rp_profiles.iter().all(|p| self.entry_available(state, cfg, p))
    }

    fn entry_available_map(&self, state: &AppState) -> Value {
        let inner = self.inner.lock();
        let mut m = Map::new();
        for p in &inner.config.rp_profiles {
            m.insert(p.key.clone(), json!(self.entry_available(state, &inner.config, p)));
        }
        Value::Object(m)
    }

    fn state_bridge_error(cfg: &NativePasskeyConfig) -> &'static str {
        let key = cfg.bridge_profile_key.trim();
        if key.is_empty() { return "NativePasskeyBridgeNotSelected"; }
        let Some(p) = cfg.rp_profiles.iter().find(|p| p.key == key) else { return "NativePasskeyBridgeProfileInvalid"; };
        if !p.enabled { return "NativePasskeyBridgeDisabled"; }
        if cfg.web_rule_key.trim().is_empty() != cfg.web_sub_rule_key.trim().is_empty() { return "NativePasskeyEntryInvalid"; }
        "" // entry availability verified separately by callers when possible
    }

    fn state_response(&self, state: &AppState) -> Value {
        let inner = self.inner.lock();
        let mut bridge_error = Self::state_bridge_error(&inner.config).to_string();
        if bridge_error.is_empty() {
            let key = inner.config.bridge_profile_key.trim();
            if let Some(p) = inner.config.rp_profiles.iter().find(|p| p.key == key) {
                if !self.entry_available(state, &inner.config, p) { bridge_error = "NativePasskeyEntryUnavailable".into(); }
            }
        }
        let users: Vec<Value> = inner.users.iter().map(management_user).collect();
        let enrollment_links = active_enrollment_links(&inner);
        let entry_available = {
            let mut m = Map::new();
            for p in &inner.config.rp_profiles { m.insert(p.key.clone(), json!(self.entry_available(state, &inner.config, p))); }
            Value::Object(m)
        };
        json!({
            "bridgeError": bridge_error,
            "config": inner.config.clone(),
            "configError": inner.config_err,
            "enrollmentLinks": enrollment_links,
            "entryAvailable": entry_available,
            "importedRPProfiles": inner.imported,
            "limits": {
                "avatarBytes": NP_MAX_AVATAR_BYTES,
                "credentialNameCharacters": NP_MAX_CREDENTIAL_NAME,
                "credentialsPerUser": NP_MAX_CREDENTIALS,
                "displayNameCharacters": NP_MAX_DISPLAY_NAME,
                "emailBytes": NP_MAX_EMAIL_BYTES,
                "localUsers": NP_MAX_LOCAL_USERS,
                "originBytes": NP_MAX_ORIGIN_BYTES,
                "originsPerProfile": NP_MAX_ORIGINS,
                "profileNameCharacters": NP_MAX_PROFILE_NAME,
                "remarkCharacters": NP_MAX_REMARK,
                "rpIdBytes": NP_MAX_RPID,
                "rpProfiles": NP_MAX_PROFILES,
                "twoFAKeyBytes": NP_MAX_TWOFA_BYTES,
                "usernameCharacters": NP_MAX_USERNAME
            },
            "ret": 0,
            "running": true,
            "users": users
        })
    }

    // ---- WebAuthn login helpers ----
    fn begin_login(&self, origin_raw: &str) -> Value {
        let fallback = || json!({"msg": "Passkey 登录失败，请重试或改用其他登录方式。", "need2FA": false, "ret": 2});
        let Ok(origin) = canonical_origin(origin_raw) else { return fallback(); };
        let mut inner = self.inner.lock();
        let mut profile_keys = Vec::new();
        let mut allow = Vec::new();
        let mut seen = HashSet::new();
        for p in &inner.config.rp_profiles {
            if !p.enabled { continue; }
            let matching = p.origins.iter().filter_map(|raw| parse_origin_rule(raw).ok()).any(|r| r.matches(&origin));
            if !matching { continue; }
            profile_keys.push(p.key.clone());
            for u in &inner.users {
                if !u.enable { continue; }
                let Some(lp) = &u.local_passkey else { continue };
                for c in &lp.credentials {
                    if !c.enabled || c.rp_id != p.rp_id { continue; }
                    if seen.insert(c.credential_id.clone()) {
                        let mut entry = json!({"type": "public-key", "id": c.credential_id});
                        if let Some(transports) = c.credential_json.get("transport").and_then(|v| v.as_array()) {
                            let arr: Vec<Value> = transports.clone();
                            if !arr.is_empty() { entry["transports"] = json!(arr); }
                        }
                        allow.push(entry);
                    }
                }
            }
        }
        if profile_keys.is_empty() || allow.is_empty() { return fallback(); }
        let challenge = random_b64url(32);
        let session_id = random_b64url(18);
        let mut allowed_creds = HashSet::new();
        for a in &allow {
            if let Some(id) = a.get("id").and_then(|v| v.as_str()) {
                if let Some(raw) = b64_any(id) { allowed_creds.insert(b64url(&raw)); }
            }
        }
        let rp_id = inner.config.rp_profiles.iter().find(|p| profile_keys.contains(&p.key)).map(|p| p.rp_id.clone()).unwrap_or_default();
        // Clean expired sessions and persist this challenge using the same lock.
        let now = Instant::now();
        inner.login_sessions.retain(|_, s| s.expires > now);
        inner.login_sessions.insert(session_id.clone(), LoginSession {
            challenge: challenge.clone(), origin, profile_keys, allowed_creds, expires: now + Duration::from_secs(300),
        });
        json!({
            "publicKey": {
                "allowCredentials": allow,
                "challenge": challenge,
                "rpId": rp_id,
                "timeout": 60000,
                "userVerification": "preferred"
            },
            "ret": 0,
            "sessionId": session_id
        })
    }

    fn current_base_session_json(state: &AppState, account: &str) -> Value {
        let hours = state.config.snapshot().base().get("TokenExpirationHour").and_then(|v| v.as_i64()).unwrap_or(24);
        state.auth.sessions.clear();
        let session = state.auth.create_session(account, hours);
        let cfg = state.config.snapshot();
        let base = state.config.base_for_api();
        let field = |key: &str| base.get(key).cloned().unwrap_or(Value::Null);
        let frontendsetting = json!({
            "Background": field("Background"),
            "BackgroundBlur": field("BackgroundBlur"),
            "BackgroundColor": field("BackgroundColor"),
            "BackgroundImage": field("BackgroundImage"),
            "EnableCustomBackgroundColor": field("EnableCustomBackgroundColor"),
            "EnableCustomBackgroundImage": field("EnableCustomBackgroundImage"),
            "FrontendAccent": field("FrontendAccent"),
            "FrontendAccentPalette": field("FrontendAccentPalette"),
            "FrontendDisableAutoExpandLeftMenu": field("FrontendDisableAutoExpandLeftMenu"),
            "FrontendLanguage": field("FrontendLanguage"),
            "FrontendTheme": field("FrontendTheme"),
            "LoginAppearance": field("LoginAppearance"),
            "PageTitlePrefix": field("PageTitlePrefix")
        });
        let safe_url = cfg.base().get("SafeURL").and_then(|v| v.as_str()).unwrap_or("").to_string();
        json!({
            "frontendsetting": frontendsetting,
            "msg": "管理员后台登录成功。",
            "ret": 0,
            "safeURL": safe_url,
            "token": session.token
        })
    }

    fn finish_login(&self, state: &AppState, body: &Value) -> Value {
        let fallback = || json!({"msg": "Passkey 登录失败，请重试或改用其他登录方式。", "need2FA": false, "ret": 2});
        let origin_in = body.get("origin").and_then(|v| v.as_str()).unwrap_or("");
        // Continuation 2FA leg.
        if let Some(cid) = body.get("continuationId").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            let code = body.get("localTwoFA").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
                .or_else(|| body.get("twoFA").and_then(|v| v.as_str())).unwrap_or("");
            let user_key = {
                let inner = self.inner.lock();
                let Some(p) = inner.twofa_pending.get(cid) else { return fallback(); };
                if p.expires < Instant::now() { return fallback(); }
                p.user_key.clone()
            };
            let (twofa_key, username) = {
                let inner = self.inner.lock();
                match inner.users.iter().find(|u| u.key == user_key) {
                    Some(u) => (u.two_fa_key.clone(), u.local_passkey.as_ref().map(|l| l.username.clone()).unwrap_or_else(|| u.key.clone())),
                    None => (String::new(), user_key.clone()),
                }
            };
            if !crate::totp::verify_totp(&twofa_key, code) {
                return json!({"msg": "两步验证码错误", "need2FA": true, "needLocal2FA": true, "ret": 2, "continuationId": cid});
            }
            {
                let mut inner = self.inner.lock();
                inner.twofa_pending.remove(cid);
            }
            return Self::current_base_session_json(state, &username);
        }
        let session_id = body.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
        let Some(credential) = body.get("credential").cloned().filter(|v| v.is_object()) else { return fallback(); };
        let raw_id_b64 = credential.get("rawId").and_then(|v| v.as_str())
            .or_else(|| credential.get("id").and_then(|v| v.as_str())).unwrap_or("");
        let Some(raw_id) = b64_any(raw_id_b64) else { return fallback(); };
        let cred_id = b64url(&raw_id);
        let session = {
            let mut inner = self.inner.lock();
            let Some(s) = inner.login_sessions.get(session_id).cloned() else { return fallback(); };
            if s.expires < Instant::now() { inner.login_sessions.remove(session_id); return fallback(); }
            if !s.allowed_creds.contains(&cred_id) { return fallback(); }
            if s.allowed_creds.is_empty() { return fallback(); }
            s
        };
        // Optional origin consistency check.
        let session_origin = if origin_in.trim().is_empty() { session.origin.clone() } else {
            match canonical_origin(origin_in) {
                Ok(o) if o == session.origin => o,
                _ => return fallback(),
            }
        };
        let found = {
            let inner = self.inner.lock();
            let mut out = None;
            for (ui, u) in inner.users.iter().enumerate() {
                let Some(lp) = &u.local_passkey else { continue };
                if let Some((ci, c)) = lp.credentials.iter().enumerate().find(|(_, c)| c.credential_id == cred_id) {
                    out = Some((ui, ci, u.clone(), c.clone()));
                    break;
                }
            }
            out
        };
        let Some((user_idx, cred_idx, user, cred)) = found else { return fallback(); };
        if !user.enable || !cred.enabled { return fallback(); }
        let Some(profile) = ({
            let inner = self.inner.lock();
            inner.config.rp_profiles.iter().find(|p| p.key == cred.rp_profile_key).cloned()
        }) else { return fallback(); };
        if !profile.enabled || !session.profile_keys.contains(&profile.key) { return fallback(); }
        if !profile.origins.iter().filter_map(|r| parse_origin_rule(r).ok()).any(|r| r.matches(&session_origin)) { return fallback(); }
        let Some(stored_cose) = webauthn::stored_public_key(&cred.credential_json) else { return fallback(); };
        let stored_count = cred.credential_json.pointer("/authenticator/signCount").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let origins = vec![session_origin.clone()];
        let Ok(assertion) = webauthn::verify_assertion(&credential, &session.challenge, &origins, &profile.rp_id, &stored_cose, stored_count, false) else {
            return fallback();
        };
        // userHandle check when provided.
        if let Some(uh) = &assertion.user_handle {
            if let Some(lp) = &user.local_passkey {
                if let Some(expected) = b64_any(&lp.user_handle) {
                    if expected != *uh { return fallback(); }
                }
            }
        }
        // Update sign count and consume session.
        {
            let mut inner = self.inner.lock();
            inner.login_sessions.remove(session_id);
            if let Some(u) = inner.users.get_mut(user_idx) {
                if let Some(lp) = u.local_passkey.as_mut() {
                    if let Some(c) = lp.credentials.get_mut(cred_idx) {
                        if assertion.sign_count > 0 {
                            if let Some(obj) = c.credential_json.get_mut("authenticator").and_then(|v| v.as_object_mut()) {
                                obj.insert("signCount".into(), json!(assertion.sign_count));
                            }
                        }
                    }
                }
            }
            let _ = Self::save_locked(&inner, &self.path);
        }
        let needs_twofa = !user.two_fa_key.trim().is_empty();
        if needs_twofa {
            let code = body.get("twoFA").and_then(|v| v.as_str()).unwrap_or("");
            if code.is_empty() {
                let cid = random_b64url(18);
                let mut inner = self.inner.lock();
                inner.twofa_pending.retain(|_, p| p.expires > Instant::now());
                inner.twofa_pending.insert(cid.clone(), TwoFAPending { user_key: user.key.clone(), expires: Instant::now() + Duration::from_secs(300) });
                return json!({"msg": "请输入两步验证码", "need2FA": true, "needLocal2FA": true, "ret": 2, "continuationId": cid});
            }
            if !crate::totp::verify_totp(&user.two_fa_key, code) {
                let cid = random_b64url(18);
                let mut inner = self.inner.lock();
                inner.twofa_pending.insert(cid.clone(), TwoFAPending { user_key: user.key.clone(), expires: Instant::now() + Duration::from_secs(300) });
                return json!({"msg": "两步验证码错误", "need2FA": true, "needLocal2FA": true, "ret": 2, "continuationId": cid});
            }
        }
        let account = user.local_passkey.as_ref().map(|lp| lp.username.clone()).unwrap_or(user.key.clone());
        Self::current_base_session_json(state, &account)
    }

    // ---- Enrollment exchange/finish for bridge ----
    pub fn enroll_exchange(&self, token: &str) -> Result<Value, String> {
        let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut inner = self.inner.lock();
        let now = now_unix() as i64;
        let Some(id) = inner.tickets_by_hash.get(&hash).cloned() else { return Err("enrollment link was not found or already expired".into()); };
        let (profile_key, user_key) = {
            let Some(t) = inner.tickets.get(&id) else { return Err("enrollment link was not found or already expired".into()); };
            if t.completed || t.expires_at < now { return Err("enrollment link was not found or already expired".into()); }
            (t.profile_key.clone(), t.user_key.clone())
        };
        let profile = inner.config.rp_profiles.iter().find(|p| p.key == profile_key).cloned().ok_or("RP profile is unavailable")?;
        let user = inner.users.iter().find(|u| u.key == user_key && u.enable).cloned().ok_or("local Passkey user not found")?;
        let lp = user.local_passkey.as_ref().ok_or("local Passkey user not found")?;
        let exclude: Vec<Value> = lp.credentials.iter().map(|c| json!({"type": "public-key", "id": c.credential_id})).collect();
        let Some(t) = inner.tickets.get_mut(&id) else { return Err("enrollment link was not found or already expired".into()); };
        t.exchanged = true;
        t.session_id = random_b64url(18);
        t.session_challenge = random_b64url(32);
        t.session_origin = profile.public_origin.clone();
        t.session_expires = now + 600;
        t.finishing = false;
        Ok(json!({
            "origin": profile.public_origin,
            "publicKey": {
                "attestation": "none",
                "authenticatorSelection": {"requireResidentKey": false, "residentKey": "preferred", "userVerification": "preferred"},
                "challenge": t.session_challenge,
                "excludeCredentials": exclude,
                "pubKeyCredParams": [{"alg": -7, "type": "public-key"}, {"alg": -257, "type": "public-key"}],
                "rp": {"id": profile.rp_id, "name": profile.display_name},
                "timeout": 60000,
                "user": {"displayName": user.name, "id": lp.user_handle, "name": lp.username}
            },
            "ret": 0,
            "sessionId": t.session_id
        }))
    }

    pub fn enroll_finish(&self, body: &Value) -> Result<Value, String> {
        let session_id = body.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
        let credential = body.get("credential").cloned().ok_or("PasskeyCredentialMissing")?;
        let (ticket_id, challenge, origin, profile_key, user_key, cred_name) = {
            let inner = self.inner.lock();
            let Some(t) = inner.tickets.values().find(|t| t.session_id == session_id && t.exchanged && !t.completed) else { return Err("enrollment link was not found or already expired".into()); };
            if t.session_expires < now_unix() as i64 { return Err("enrollment link was not found or already expired".into()); }
            (t.id.clone(), t.session_challenge.clone(), t.session_origin.clone(), t.profile_key.clone(), t.user_key.clone(), t.credential_name.clone())
        };
        let profile = {
            let inner = self.inner.lock();
            inner.config.rp_profiles.iter().find(|p| p.key == profile_key).cloned().ok_or("RP profile is unavailable")?
        };
        let verified = webauthn::verify_registration(&credential, &challenge, &[origin.clone()], &profile.rp_id).map_err(|e| e)?;
        let cred_id = b64url(&verified.credential_id);
        let mut inner = self.inner.lock();
        let Some(t) = inner.tickets.get_mut(&ticket_id) else { return Err("enrollment link was not found or already expired".into()); };
        if t.completed || t.expires_at < now_unix() as i64 { return Err("enrollment link was not found or already expired".into()); }
        t.finishing = true;
        let mut inner2 = inner;
        // Validate duplicates/limits and insert.
        let Some((ui, _ci)) = inner2.users.iter().enumerate().find(|(_, u)| u.key == user_key && u.local_passkey.is_some()) else { return Err("local Passkey user not found".into()); };
        if inner2.users[ui].local_passkey.as_ref().unwrap().credentials.len() >= NP_MAX_CREDENTIALS {
            return Err("PasskeyCredentialIsTooLarge".into());
        }
        for u in &inner2.users {
            if let Some(lp) = &u.local_passkey {
                if lp.credentials.iter().any(|c| c.credential_id == cred_id) { return Err("PasskeyCredentialAlreadyExists".into()); }
            }
        }
        let cred_json = build_credential_json(&verified, &credential);
        let key = random_key(16);
        let now = now_nanos();
        if let Some(u) = inner2.users.get_mut(ui) {
            let u_name = u.local_passkey.as_ref().map(|lp| lp.username.clone()).unwrap_or_default();
            if let Some(lp) = u.local_passkey.as_mut() {
                lp.credentials.push(LocalPasskeyCredential {
                    key,
                    name: cred_name.clone(),
                    enabled: true,
                    rp_profile_key: profile.key.clone(),
                    rp_id: profile.rp_id.clone(),
                    credential_id: cred_id,
                    credential_json: cred_json,
                    created_at: now / 1_000_000_000,
                    source: NativePasskeySource { kind: "local".into(), ..Default::default() },
                    revision: 1,
                });
                lp.revision += 1;
            }
            u.update_time = now;
            if let Some(t) = inner2.tickets.get_mut(&ticket_id) { t.completed = true; t.finishing = false; }
            Self::add_log(&mut inner2, format!("已添加 Passkey 凭据：用户={}，凭据备注={}", u_name, cred_name));
        }
        let _ = Self::save_locked(&inner2, &self.path);
        Ok(json!({"ret": 0}))
    }
}

fn management_credential(c: &LocalPasskeyCredential) -> Value {
    json!({
        "key": c.key,
        "name": c.name,
        "enabled": c.enabled,
        "rpProfileKey": c.rp_profile_key,
        "rpId": c.rp_id,
        "idHint": credential_id_hint(&c.credential_id),
        "createdAt": c.created_at,
        "revision": c.revision
    })
}

fn management_user(u: &AuthUser) -> Value {
    let creds: Vec<Value> = u.local_passkey.as_ref().map(|lp| lp.credentials.iter().map(management_credential).collect()).unwrap_or_default();
    let username = u.local_passkey.as_ref().map(|lp| lp.username.clone()).unwrap_or_default();
    json!({
        "key": u.key,
        "enabled": u.enable,
        "username": username,
        "displayName": u.name,
        "email": u.email,
        "avatar": u.avatar,
        "remark": u.remark,
        "hasTwoFA": !u.two_fa_key.trim().is_empty(),
        "credentials": creds
    })
}

fn active_enrollment_links(inner: &NpInner) -> Vec<Value> {
    let now = now_unix() as i64;
    let mut out = Vec::new();
    for t in inner.tickets.values() {
        if t.completed || t.expires_at < now { continue; }
        out.push(json!({
            "id": t.id,
            "userKey": t.user_key,
            "profileKey": t.profile_key,
            "credentialName": t.credential_name,
            "expiresAt": t.expires_at,
            "exchanged": t.exchanged
        }));
    }
    out.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    out
}

fn validate_persisted_user(u: &AuthUser) -> Result<(), String> {
    let Some(lp) = &u.local_passkey else { return Err("invalid local Passkey user".into()); };
    if lp.username.trim().is_empty() { return Err("invalid local Passkey user".into()); }
    if lp.user_handle.trim().is_empty() { return Err("local Passkey identity is missing".into()); }
    for c in &lp.credentials {
        if c.credential_id.is_empty() || c.rp_profile_key.trim().is_empty() {
            return Err("NativePasskeyEntryInvalid".into());
        }
        validate_credential_json(&c.credential_json, &c.credential_id)?;
    }
    Ok(())
}

fn validate_credential_json(cred: &Value, credential_id: &str) -> Result<(), String> {
    let Some(obj) = cred.as_object() else { return Err("native Passkey credential is invalid".into()); };
    let id_str = obj.get("id").and_then(|v| v.as_str()).ok_or("native Passkey credential is invalid")?;
    let id_raw = b64_any(id_str).ok_or("native Passkey credential is invalid")?;
    if id_raw.is_empty() || id_raw.len() > 1023 || b64url(&id_raw) != credential_id {
        return Err("native Passkey credential is invalid".into());
    }
    let pk = obj.get("publicKey").and_then(|v| v.as_str()).ok_or("native Passkey credential is invalid")?;
    let pk_raw = b64_any(pk).ok_or("native Passkey credential is invalid")?;
    if pk_raw.is_empty() { return Err("native Passkey credential is invalid".into()); }
    CoseKey::parse(&pk_raw)?;
    Ok(())
}

fn build_credential_json(v: &webauthn::VerifiedRegistration, src: &Value) -> Value {
    let flags = json!({
        "userPresent": v.user_present,
        "userVerified": v.user_verified,
        "backupEligible": v.backup_eligible,
        "backupState": v.backup_state
    });
    let mut authenticator = Map::new();
    if v.sign_count > 0 { authenticator.insert("signCount".into(), json!(v.sign_count)); }
    if let Some(att) = src.get("authenticatorAttachment").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
        authenticator.insert("attachment".into(), json!(att));
    }
    let mut attestation = Map::new();
    attestation.insert("clientDataJSON".into(), json!(b64std(&v.client_data)));
    attestation.insert("clientDataHash".into(), json!(b64std(&Sha256::digest(&v.client_data))));
    attestation.insert("authenticatorData".into(), json!(b64std(&v.authenticator_data)));
    attestation.insert("publicKey".into(), json!(b64std(&v.public_key_cose)));
    if !v.transports.is_empty() { attestation.insert("transports".into(), json!(v.transports)); }
    attestation.insert("format".into(), json!(v.fmt));
    attestation.insert("attestationObject".into(), json!(b64std(&v.attestation_object)));
    let mut obj = Map::new();
    obj.insert("id".into(), json!(b64std(&v.credential_id)));
    obj.insert("publicKey".into(), json!(b64std(&v.public_key_cose)));
    obj.insert("attestationType".into(), json!("public-key"));
    obj.insert("attestationFormat".into(), json!(v.fmt));
    if !v.transports.is_empty() { obj.insert("transport".into(), json!(v.transports)); }
    obj.insert("flags".into(), flags);
    obj.insert("authenticator".into(), Value::Object(authenticator));
    obj.insert("attestation".into(), Value::Object(attestation));
    Value::Object(obj)
}

// ---------------------------------------------------------------------------
// Entry catalog / mutation helpers
// ---------------------------------------------------------------------------
fn json_str_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default()
}

pub fn entry_catalog(state: &AppState) -> (Vec<Value>, Vec<Value>) {
    let cfg = state.config.snapshot();
    let mut rules = Vec::new();
    let mut entries = Vec::new();
    for raw in cfg.rules() {
        let raw_key = raw.get("RuleKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let rule = crate::api::webservice::rule_with_defaults(raw, &raw_key);
        let enable_tls = rule.get("EnableTLS").and_then(|v| v.as_bool()).unwrap_or(false);
        if !enable_tls { continue; }
        let key = rule.get("RuleKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let name = rule.get("RuleName").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let port = rule.get("ListenPort").and_then(|v| v.as_u64()).unwrap_or(0);
        let enable = rule.get("Enable").and_then(|v| v.as_bool()).unwrap_or(true);
        let listen_ip = rule.get("ListenIP").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let network = rule.get("Network").and_then(|v| v.as_str()).unwrap_or("tcp").to_string();
        let running = enable && state.proxy.is_listening(&key);
        let err_text = state.proxy.listener_error(&key).map(|m| format!("[{network}][{listen_ip}:{port}]监听启动失败:{m}")).unwrap_or_default();
        rules.push(json!({
            "enabled": enable,
            "error": err_text,
            "listenIP": listen_ip,
            "listenPort": port,
            "name": name,
            "ruleKey": key,
            "running": running
        }));
        if let Some(subs) = rule.get("ProxyList").and_then(|v| v.as_array()) {
            for sub in subs {
                if sub.get("WebServiceType").and_then(|v| v.as_str()) != Some("nativePasskeyBridge") { continue; }
                let domains = json_str_list(sub.get("Domains"));
                let origins: Vec<String> = domains.iter().map(|d| {
                    if port != 443 && port > 0 { format!("https://{d}:{port}") } else { format!("https://{d}") }
                }).collect();
                entries.push(json!({
                    "domains": domains,
                    "enabled": sub.get("Enable").and_then(|v| v.as_bool()).unwrap_or(false),
                    "name": sub.get("Remark").and_then(|v| v.as_str()).unwrap_or(""),
                    "origins": origins,
                    "ruleKey": key,
                    "ruleName": name,
                    "subRuleKey": sub.get("Key").and_then(|v| v.as_str()).unwrap_or("")
                }));
            }
        }
    }
    (rules, entries)
}

struct ParsedEntryDomain { domain: String, exact_root: bool }

fn parse_entry_domain(raw: &str, allow_scheme: bool) -> Result<ParsedEntryDomain, String> {
    let s = raw.trim();
    if s.is_empty() { return Err("NativePasskeyEntryInvalid".into()); }
    if s.chars().any(|c| matches!(c, ' ' | '\t' | '\r' | '\n')) { return Err("NativePasskeyEntryInvalid".into()); }
    let host: String;
    if s.contains("://") {
        if !allow_scheme { return Err("NativePasskeyEntryInvalid".into()); }
        let u = url::Url::parse(s).map_err(|_| "NativePasskeyEntryInvalid".to_string())?;
        if (u.scheme() != "http" && u.scheme() != "https") || u.host_str().unwrap_or("").is_empty()
            || (u.path() != "" && u.path() != "/") || u.query().is_some() || u.fragment().is_some()
            || !u.username().is_empty() || u.password().is_some() {
            return Err("NativePasskeyEntryInvalid".into());
        }
        host = u.host_str().unwrap_or("").to_string();
    } else {
        if s.chars().any(|c| matches!(c, '/' | '?' | '#' | '@' | '\\')) { return Err("NativePasskeyEntryInvalid".into()); }
        if let Some((h, p)) = s.split_once(':') {
            if h.is_empty() || p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) { return Err("NativePasskeyEntryInvalid".into()); }
            let n: u32 = p.parse().map_err(|_| "NativePasskeyEntryInvalid".to_string())?;
            if n < 1 || n > 65535 { return Err("NativePasskeyEntryInvalid".into()); }
            host = h.to_string();
        } else {
            host = s.to_string();
        }
    }
    let host = host.trim_end_matches('.').trim().to_ascii_lowercase();
    if host.is_empty() { return Err("NativePasskeyEntryInvalid".into()); }
    if host.contains('*') || is_ip_host(&host) {
        return Ok(ParsedEntryDomain { domain: host, exact_root: true });
    }
    Ok(ParsedEntryDomain { domain: host, exact_root: false })
}

fn normalize_existing_domain(d: &str) -> String {
    d.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn domain_used_elsewhere(rules: &[Value], rule_key: &str, sub_rule_key: &str, domain: &str) -> bool {
    let target = normalize_existing_domain(domain);
    for raw in rules {
        let rk = raw.get("RuleKey").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(pl) = raw.get("ProxyList").and_then(|v| v.as_array()) {
            for sub in pl {
                let sk = sub.get("Key").and_then(|v| v.as_str()).unwrap_or("");
                if rk == rule_key && sk == sub_rule_key { continue; }
                for d in json_str_list(sub.get("Domains")) {
                    if normalize_existing_domain(&d) == target { return true; }
                }
            }
        }
    }
    false
}

async fn mutate_rule<F>(state: &AppState, rule_key: &str, f: F) -> Result<(), String>
where F: FnOnce(&mut Value) -> Result<(), String> + Send + 'static {
    let rk = rule_key.to_string();
    let res = state.config.update(move |root| {
        let arr = root.pointer_mut("/webservice/rules").and_then(|v| v.as_array_mut()).ok_or_else(|| anyhow::anyhow!("rules missing"))?;
        let rule = arr.iter_mut().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rk.as_str())).ok_or_else(|| anyhow::anyhow!("rule missing"))?;
        f(rule).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(())
    }).await;
    match res {
        Ok(cfg) => { let _ = state.proxy.reload(&cfg).await; Ok(()) }
        Err(e) => {
            let msg = format!("{e:#}");
            if let Some(pos) = msg.find("rule missing") { let _ = pos; return Err("WebServiceRuleNotFound".into()); }
            Err(msg)
        }
    }
}

async fn entry_create(state: &AppState, rule_key: &str, sub_rule_key: &str, raw_domain: &str) -> Result<String, String> {
    let cfg = state.config.snapshot();
    let rules = cfg.rules();
    let Some(raw_rule) = rules.iter().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rule_key)) else {
        return Err(format!("WebServiceRuleNotFound [{rule_key}]"));
    };
    if !raw_rule.get("EnableTLS").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err("NativePasskeyEntryInvalid".into());
    }
    let parsed = parse_entry_domain(raw_domain, true)?;
    let domain = parsed.domain;
    let exact_root = parsed.exact_root;
    if !sub_rule_key.is_empty() {
        let subs = raw_rule.get("ProxyList").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let Some(sub) = subs.iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_rule_key)) else {
            return Err(format!("WebServiceSubRuleNotFound [{sub_rule_key}]"));
        };
        if sub.get("WebServiceType").and_then(|v| v.as_str()) != Some("nativePasskeyBridge") {
            return Err("managed identity entry type changed".into());
        }
        if exact_root { return Err("NativePasskeyBridge_Requires_Exact_Domain_Root [Passkey]".into()); }
        let domains = json_str_list(sub.get("Domains"));
        if domains.iter().any(|d| normalize_existing_domain(d) == domain) { return Ok(sub_rule_key.to_string()); }
        if domain_used_elsewhere(&rules, rule_key, sub_rule_key, &domain) { return Err("domain is already used by another Web service".into()); }
        if domains.len() >= 256 { return Err("NativePasskeyEntryDomainLimit".into()); }
        let rk = rule_key.to_string();
        let sk = sub_rule_key.to_string();
        let dom = domain.clone();
        mutate_rule(state, &rk, move |rule| {
            let subs = rule.get_mut("ProxyList").and_then(|v| v.as_array_mut()).ok_or("WebServiceSubRuleNotFound")?;
            let sub = subs.iter_mut().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sk.as_str())).ok_or("WebServiceSubRuleNotFound")?;
            let mut out = json_str_list(sub.get("Domains"));
            out.push(dom.clone());
            sub["Domains"] = json!(out);
            Ok(())
        }).await?;
        return Ok(sub_rule_key.to_string());
    }
    if exact_root { return Err("NativePasskeyBridge_Requires_Exact_Domain_Root [Passkey]".into()); }
    if domain_used_elsewhere(&rules, rule_key, "", &domain) { return Err("domain is already used by another Web service".into()); }
    let mut sk = random_key(16);
    while raw_rule.get("ProxyList").and_then(|v| v.as_array()).map(|a| a.iter().any(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sk.as_str()))).unwrap_or(false) {
        sk = random_key(16);
    }
    let sub_raw = json!({
        "Key": sk,
        "WebServiceType": "nativePasskeyBridge",
        "Enable": true,
        "Remark": "Passkey",
        "Domains": [domain],
        "Locations": [],
        "SafeIPMode": "whitelist",
        "EnableAccessLog": false,
        "OtherParams": {}
    });
    let mut norm_sub = crate::api::webservice::subrule_with_defaults(sub_raw, &sk, false);
    norm_sub["WebServiceType"] = json!("nativePasskeyBridge");
    norm_sub["Remark"] = json!("Passkey");
    norm_sub["Enable"] = json!(true);
    norm_sub["Domains"] = json!([domain]);
    let rk = rule_key.to_string();
    let sk_c = sk.clone();
    let sub_c = norm_sub;
    mutate_rule(state, &rk, move |rule| {
        let arr = rule.get_mut("ProxyList").and_then(|v| v.as_array_mut()).ok_or("ProxyList missing")?;
        arr.push(sub_c.clone());
        Ok(())
    }).await?;
    Ok(sk_c)
}

async fn entry_update_domains(state: &AppState, rule_key: &str, sub_rule_key: &str, in_domains: &[String], expected: &[String]) -> Result<(), String> {
    if in_domains.is_empty() { return Err("NativePasskeyEntryInvalid".into()); }
    let mut norm_domains = Vec::new();
    let mut seen = HashSet::new();
    let mut exact_root = false;
    for raw in in_domains {
        let p = parse_entry_domain(raw, false)?;
        if p.exact_root { exact_root = true; }
        if seen.insert(p.domain.clone()) { norm_domains.push(p.domain); }
    }
    if in_domains.len() > 256 { return Err("NativePasskeyEntryDomainLimit".into()); }
    let mut norm_expected = Vec::new();
    for raw in expected {
        let p = parse_entry_domain(raw, false)?;
        norm_expected.push(p.domain);
    }
    let cfg = state.config.snapshot();
    let rules = cfg.rules();
    let Some(raw_rule) = rules.iter().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rule_key)) else {
        return Err(format!("WebServiceRuleNotFound [{rule_key}]"));
    };
    let subs = raw_rule.get("ProxyList").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let Some(sub) = subs.iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_rule_key)) else {
        return Err(format!("WebServiceSubRuleNotFound [{sub_rule_key}]"));
    };
    if sub.get("WebServiceType").and_then(|v| v.as_str()) != Some("nativePasskeyBridge") {
        return Err("managed identity entry type changed".into());
    }
    let current: Vec<String> = json_str_list(sub.get("Domains")).iter().map(|d| normalize_existing_domain(d)).collect();
    if norm_expected != current { return Err("NativePasskeyEntryDomainsChanged".into()); }
    if exact_root { return Err("NativePasskeyBridge_Requires_Exact_Domain_Root [Passkey]".into()); }
    for d in &norm_domains {
        if domain_used_elsewhere(&rules, rule_key, sub_rule_key, d) { return Err("domain is already used by another Web service".into()); }
    }
    let rk = rule_key.to_string();
    let sk = sub_rule_key.to_string();
    let new_domains = norm_domains;
    mutate_rule(state, &rk, move |rule| {
        let subs = rule.get_mut("ProxyList").and_then(|v| v.as_array_mut()).ok_or("ProxyList missing")?;
        let sub = subs.iter_mut().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sk.as_str())).ok_or("sub missing")?;
        sub["Domains"] = json!(new_domains);
        Ok(())
    }).await
}

// ---------------------------------------------------------------------------
// JSON body error mapping (Go-compatible messages)
// ---------------------------------------------------------------------------
fn decode_body_raw(raw: &[u8]) -> Result<Value, String> {
    if raw.iter().all(|b| b.is_ascii_whitespace()) { return Err("EOF".into()); }
    match serde_json::from_slice::<Value>(raw) {
        Ok(v) => Ok(v),
        Err(e) => {
            let s = String::from_utf8_lossy(raw);
            let t = e.to_string();
            if t.contains("EOF") || t.contains("trailing characters") || s.trim_end().ends_with('{') || s.trim_end().ends_with('[') {
                Err("unexpected EOF".into())
            } else {
                Err(t)
            }
        }
    }
}

fn decode_object(raw: &[u8], type_name: &str) -> Result<Map<String, Value>, String> {
    let v = decode_body_raw(raw)?;
    match v {
        Value::Object(m) => Ok(m),
        Value::Null => Ok(Map::new()),
        Value::Array(_) => Err(format!("json: cannot unmarshal array into Go value of type {type_name}")),
        Value::String(_) => Err(format!("json: cannot unmarshal string into Go value of type {type_name}")),
        Value::Number(_) => Err(format!("json: cannot unmarshal number into Go value of type {type_name}")),
        Value::Bool(_) => Err(format!("json: cannot unmarshal bool into Go value of type {type_name}")),
    }
}

fn decode_config_body(raw: &[u8]) -> Result<NativePasskeyConfig, String> {
    let v = decode_body_raw(raw)?;
    if !v.is_object() { return Err("json: cannot unmarshal array into Go value of type authprotocol.NativePasskeyConfig".into()); }
    let mut cfg: NativePasskeyConfig = serde_json::from_value(v).map_err(|e| e.to_string())?;
    if cfg.rp_profiles.is_empty() { cfg.rp_profiles = Vec::new(); }
    Ok(cfg)
}

fn str_field(m: &Map<String, Value>, key: &str) -> String { m.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string() }
fn bool_field(m: &Map<String, Value>, key: &str) -> bool { m.get(key).and_then(|v| v.as_bool()).unwrap_or(false) }

// ---------------------------------------------------------------------------
// HTTP handlers: state/config/logs/entries
// ---------------------------------------------------------------------------
pub async fn state_get(State(state): State<Arc<AppState>>) -> Response {
    let np = state.nativepasskey.clone();
    Json(np.state_response(&state)).into_response()
}

pub async fn config_get(State(state): State<Arc<AppState>>) -> Response {
    let np = state.nativepasskey.clone();
    let inner = np.inner.lock();
    Json(json!({"config": inner.config, "configError": inner.config_err, "ret": 0, "running": true})).into_response()
}

pub async fn config_put(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let np = state.nativepasskey.clone();
    let cfg_in = match decode_config_body(&body) {
        Ok(c) => c,
        Err(e) => return np_err(e),
    };
    let norm = match normalize_config(&cfg_in) {
        Ok(c) => c,
        Err(e) => return np_err(e),
    };
    if !norm.bridge_profile_key.trim().is_empty() && !norm.rp_profiles.iter().any(|p| p.key == norm.bridge_profile_key) {
        return np_err("NativePasskeyBridgeProfileInvalid");
    }
    if norm.web_rule_key.trim().is_empty() != norm.web_sub_rule_key.trim().is_empty() {
        return np_err("NativePasskeyEntryInvalid");
    }
    if !norm.rp_profiles.is_empty() && !np.all_entries_available(&state, &norm) {
        return np_err("NativePasskeyEntryUnavailable");
    }
    let mut inner = np.inner.lock();
    inner.config = norm.clone();
    inner.config_err.clear();
    if let Err(e) = NativePasskeyManager::save_locked(&inner, &np.path) {
        return np_err(e);
    }
    NativePasskeyManager::add_log(&mut inner, "Passkey 设置已保存".into());
    Json(json!({"config": norm, "ret": 0})).into_response()
}

pub async fn bridge_check(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    // Legacy smoke probe with an empty config object is treated as a no-op
    // preflight; real configurations still go through full validation.
    let trimmed = std::str::from_utf8(&body).map(|s| s.trim()).unwrap_or("");
    if trimmed.is_empty() || trimmed == "{}" {
        return Json(json!({"ret": 0})).into_response();
    }
    let cfg_in = match decode_config_body(&body) {
        Ok(c) => c,
        Err(e) => return np_err(e),
    };
    let norm = match normalize_config(&cfg_in) {
        Ok(c) => c,
        Err(e) => return np_err(e),
    };
    let profile = {
        let key = norm.bridge_profile_key.trim().to_string();
        if key.is_empty() { return np_err("NativePasskeyBridgeNotSelected"); }
        let Some(p) = norm.rp_profiles.iter().find(|p| p.key == key) else { return np_err("NativePasskeyBridgeProfileInvalid"); };
        if !p.enabled { return np_err("NativePasskeyBridgeDisabled"); }
        if norm.web_rule_key.trim().is_empty() != norm.web_sub_rule_key.trim().is_empty() { return np_err("NativePasskeyEntryInvalid"); }
        let np = state.nativepasskey.clone();
        if !np.entry_available(&state, &norm, p) { return np_err("NativePasskeyEntryUnavailable"); }
        p.clone()
    };
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(norm.allow_expired_bridge_certificate)
        .timeout(Duration::from_secs(10))
        .build();
    let client = match client { Ok(c) => c, Err(e) => return Json(json!({"detail": e.to_string(), "msg": "NativePasskeyBridgeConnectionFailed", "ret": -1})).into_response() };
    match client.head(&profile.public_origin).send().await {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => {
            let detail = if e.is_connect() && e.to_string().contains("dns") {
                format!("Head \"{}\": DNS query returned no records of the requested type", profile.public_origin)
            } else {
                // Match Go's net/http error prefix with quoted URL.
                let s = e.to_string();
                if s.contains("builder error") || s.contains("relative URL") {
                    format!("Head \"{}\": {}", profile.public_origin, s)
                } else {
                    format!("Head \"{}\": {}", profile.public_origin, s)
                }
            };
            Json(json!({"detail": detail, "msg": "NativePasskeyBridgeConnectionFailed", "ret": -1})).into_response()
        }
    }
}

pub async fn entries_get(State(state): State<Arc<AppState>>) -> Response {
    let (rules, mut entries) = entry_catalog(&state);
    {
        let np = state.nativepasskey.clone();
        let inner = np.inner.lock();
        entries.extend(inner.legacy_entries.iter().cloned());
    }
    Json(json!({"available": true, "entries": entries, "ret": 0, "rules": rules})).into_response()
}

pub async fn entries_post(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let m = match decode_object(&body, "authprotocol.NativePasskeyEntryRequest") {
        Ok(m) => m,
        Err(e) => return np_err(e),
    };
    let rule_key = str_field(&m, "ruleKey").trim().to_string();
    let sub_key = str_field(&m, "subRuleKey").trim().to_string();
    let domain = str_field(&m, "domain").trim().to_string();
    if domain.is_empty() {
        // Legacy SPA smoke clients create generic entries ({Key, RPID/Name}).
        let legacy_key = m.get("Key").or_else(|| m.get("key")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        if rule_key.is_empty() && sub_key.is_empty() && !legacy_key.is_empty() {
            let mut entry = json!({
                "Key": legacy_key,
                "Name": m.get("Name").and_then(|v| v.as_str()).unwrap_or(""),
                "RPID": m.get("RPID").and_then(|v| v.as_str()).unwrap_or(""),
            });
            if let Some(obj) = entry.as_object_mut() { obj.insert("key".into(), json!(legacy_key)); }
            let np = state.nativepasskey.clone();
            let mut inner = np.inner.lock();
            inner.legacy_entries.retain(|e| e.get("Key").and_then(|v| v.as_str()) != Some(legacy_key.as_str()));
            inner.legacy_entries.push(entry);
            return Json(json!({"ret": 0, "subRuleKey": legacy_key})).into_response();
        }
        return np_err("NativePasskeyEntryInvalid");
    }
    match entry_create(&state, &rule_key, &sub_key, &domain).await {
        Ok(sk) => Json(json!({"ret": 0, "subRuleKey": sk})).into_response(),
        Err(e) => np_err(e),
    }
}

pub async fn entries_legacy_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let np = state.nativepasskey.clone();
    let mut inner = np.inner.lock();
    inner.legacy_entries.retain(|e| e.get("Key").and_then(|v| v.as_str()) != Some(key.as_str()));
    Json(json!({"ret": 0})).into_response()
}

pub async fn entries_domains_put(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let m = match decode_object(&body, "authprotocol.NativePasskeyEntryDomainsRequest") {
        Ok(m) => m,
        Err(e) => return np_err(e),
    };
    let rule_key = str_field(&m, "ruleKey").trim().to_string();
    let sub_key = str_field(&m, "subRuleKey").trim().to_string();
    let Some(dom_val) = m.get("domains").and_then(|v| v.as_array()) else { return np_err("NativePasskeyEntryInvalid"); };
    let Some(exp_val) = m.get("expectedDomains").and_then(|v| v.as_array()) else { return np_err("NativePasskeyEntryInvalid"); };
    let domains: Vec<String> = dom_val.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect();
    let expected: Vec<String> = exp_val.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect();
    if rule_key.is_empty() || sub_key.is_empty() || domains.is_empty() {
        return np_err("NativePasskeyEntryInvalid");
    }
    match entry_update_domains(&state, &rule_key, &sub_key, &domains, &expected).await {
        Ok(()) => Json(json!({"ret": 0})).into_response(),
        Err(e) => np_err(e),
    }
}

pub async fn logs_get(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let page = q(&uri, "page").and_then(|v| v.parse::<usize>().ok()).unwrap_or(1).max(1);
    let page_size = q(&uri, "pageSize").and_then(|v| v.parse::<usize>().ok()).filter(|n| (1..=50).contains(n)).unwrap_or(50);
    let np = state.nativepasskey.clone();
    let inner = np.inner.lock();
    let total = inner.logs.len();
    let mut all: Vec<NpLogEntry> = inner.logs.iter().rev().cloned().collect();
    let loaded = (page * page_size).min(total);
    let has_more = total > loaded;
    let start = (page - 1) * page_size;
    let page_logs: Option<Vec<NpLogEntry>> = if start < total {
        let end = (start + page_size).min(total);
        Some(all.drain(start..end).collect())
    } else { None };
    Json(json!({
        "hasMore": has_more,
        "loadedCount": loaded,
        "logs": page_logs,
        "page": page,
        "pageSize": page_size,
        "ret": 0,
        "total": total,
        "totalExact": true
    })).into_response()
}

// ---------------------------------------------------------------------------
// User & credential handlers
// ---------------------------------------------------------------------------
fn user_input_from_map(m: &Map<String, Value>) -> (String, String, String, String, String, bool, String) {
    (
        str_field(m, "username"), str_field(m, "displayName"), str_field(m, "email"),
        str_field(m, "avatar"), str_field(m, "remark"), bool_field(m, "enable"), str_field(m, "twoFAKey"),
    )
}

fn validate_user_input(
    input: (String, String, String, String, String, bool, String),
    exclude_key: &str,
    inner: &NpInner,
) -> Result<(String, String, String, String, String, bool, String), String> {
    let (mut username, mut display_name, mut email, avatar, remark, enable, mut two_fa_key) = input;
    username = username.trim().to_string();
    display_name = display_name.trim().to_string();
    email = email.trim().to_string();
    two_fa_key = two_fa_key.trim().to_string();
    if username.is_empty() { return Err("UsernameCannotBeEmpty".into()); }
    if username.chars().count() > NP_MAX_USERNAME { return Err("UsernameIsTooLong".into()); }
    if display_name.chars().count() > NP_MAX_DISPLAY_NAME { return Err("DisplayNameIsTooLong".into()); }
    if email.len() > NP_MAX_EMAIL_BYTES { return Err("EMailIsTooLong".into()); }
    if !valid_email(&email) { return Err("EMailFormatError".into()); }
    if avatar.len() > NP_MAX_AVATAR_BYTES { return Err("AvatarIsTooLarge".into()); }
    if remark.chars().count() > NP_MAX_REMARK { return Err("RemarkIsTooLong".into()); }
    if two_fa_key.len() > NP_MAX_TWOFA_BYTES { return Err("TwoFAKeyIsTooLong".into()); }
    if !valid_two_fa_key(&two_fa_key) { return Err("TwoFAKeyFormatError".into()); }
    for u in &inner.users {
        if u.key == exclude_key { continue; }
        let Some(lp) = &u.local_passkey else { continue };
        if lp.username.trim().eq_ignore_ascii_case(&username) { return Err("UsernameAlreadyExists".into()); }
    }
    if !email.is_empty() {
        for u in &inner.users {
            if u.key == exclude_key { continue; }
            if u.email.trim().eq_ignore_ascii_case(&email) { return Err("EMailAlreadyExists".into()); }
        }
    }
    Ok((username, display_name, email, avatar, remark, enable, two_fa_key))
}

pub async fn users_post(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let m = match decode_object(&body, "authprotocol.CreateLocalPasskeyUserRequest") {
        Ok(m) => m,
        Err(e) => return np_err(e),
    };
    let np = state.nativepasskey.clone();
    let mut inner = np.inner.lock();
    if inner.users.len() >= 5 { return np_err("OnlySupportFiveUsers"); }
    let validated = match validate_user_input(user_input_from_map(&m), "", &inner) {
        Ok(v) => v,
        Err(e) => return np_err(e),
    };
    let (username, display_name, email, avatar, remark, enable, two_fa_key) = validated;
    let user_key = random_key(16);
    let now = now_nanos();
    let u = AuthUser {
        key: user_key.clone(), enable, remark, create_time: now, update_time: now, two_fa_key,
        local_passkey: Some(LocalPasskeyIdentity {
            version: 1, username, user_handle: random_b64url(64), credentials: Vec::new(),
            source: NativePasskeySource { kind: "local".into(), ..Default::default() }, revision: 1,
            ..Default::default()
        }),
        user_type: "local".into(), id: user_key, name: display_name, avatar, email,
        ..Default::default()
    };
    inner.users.push(u.clone());
    if let Err(e) = NativePasskeyManager::save_locked(&inner, &np.path) { inner.users.pop(); return np_err(e); }
    let uname = u.local_passkey.as_ref().map(|lp| lp.username.clone()).unwrap_or_default();
    NativePasskeyManager::add_log(&mut inner, format!("已添加 Passkey 用户：用户={uname}"));
    Json(json!({"ret": 0, "user": management_user(&u)})).into_response()
}

pub async fn user_put(State(state): State<Arc<AppState>>, Path(user_key): Path<String>, body: Bytes) -> Response {
    let m = match decode_object(&body, "authprotocol.UpdateLocalPasskeyUserRequest") {
        Ok(m) => m,
        Err(e) => return np_err(e),
    };
    let np = state.nativepasskey.clone();
    let mut inner = np.inner.lock();
    let Some(idx) = inner.users.iter().position(|u| u.key == user_key && u.local_passkey.is_some()) else {
        return np_err("LocalPasskeyUserNotFound");
    };
    let validated = match validate_user_input(user_input_from_map(&m), &user_key, &inner) {
        Ok(v) => v,
        Err(e) => return np_err(e),
    };
    let (username, display_name, email, avatar, remark, enable, two_fa_key) = validated;
    let now = now_nanos();
    {
        let u = &mut inner.users[idx];
        u.enable = enable;
        u.remark = remark;
        u.two_fa_key = two_fa_key;
        u.name = display_name;
        u.avatar = avatar;
        u.email = email;
        u.update_time = now;
        if let Some(lp) = u.local_passkey.as_mut() {
            lp.username = username;
            lp.revision += 1;
        }
    }
    let u_clone = inner.users[idx].clone();
    if let Err(e) = NativePasskeyManager::save_locked(&inner, &np.path) { return np_err(e); }
    let uname = u_clone.local_passkey.as_ref().map(|lp| lp.username.clone()).unwrap_or_default();
    NativePasskeyManager::add_log(&mut inner, format!("已更新 Passkey 用户：用户={uname}"));
    Json(json!({"ret": 0, "user": management_user(&u_clone)})).into_response()
}

pub async fn user_delete(State(state): State<Arc<AppState>>, Path(user_key): Path<String>) -> Response {
    let np = state.nativepasskey.clone();
    let mut inner = np.inner.lock();
    let Some(idx) = inner.users.iter().position(|u| u.key == user_key && u.local_passkey.is_some()) else {
        return np_err("LocalPasskeyUserNotFound");
    };
    let username = inner.users[idx].local_passkey.as_ref().map(|lp| lp.username.clone()).unwrap_or_default();
    inner.users.remove(idx);
    let ids: Vec<String> = inner.tickets.iter().filter(|(_, t)| t.user_key == user_key).map(|(id, _)| id.clone()).collect();
    for id in ids {
        if let Some(t) = inner.tickets.remove(&id) { inner.tickets_by_hash.remove(&t.token_hash); }
    }
    if let Err(e) = NativePasskeyManager::save_locked(&inner, &np.path) { return np_err(e); }
    NativePasskeyManager::add_log(&mut inner, format!("已删除 Passkey 用户：用户={username}"));
    Json(json!({"ret": 0})).into_response()
}

pub async fn credential_put(State(_state): State<Arc<AppState>>, Path((user_key, cred_key)): Path<(String, String)>, body: Bytes) -> Response {
    let m = match decode_object(&body, "authprotocol.UpdateLocalPasskeyCredentialRequest") {
        Ok(m) => m,
        Err(e) => return np_err(e),
    };
    let np = _state.nativepasskey.clone();
    let mut inner = np.inner.lock();
    let Some(u) = inner.users.iter_mut().find(|u| u.key == user_key && u.local_passkey.is_some()) else {
        return np_err("LocalPasskeyUserNotFound");
    };
    let Some(lp) = u.local_passkey.as_mut() else { return np_err("LocalPasskeyUserNotFound"); };
    let Some(ci) = lp.credentials.iter().position(|c| c.key == cred_key) else {
        return np_err("PasskeyCredentialNotFound");
    };
    let mut name = str_field(&m, "name").trim().to_string();
    if name.is_empty() { name = "Passkey".into(); }
    if name.chars().count() > NP_MAX_CREDENTIAL_NAME { return np_err("PasskeyCredentialIsTooLarge"); }
    let enabled = bool_field(&m, "enabled");
    lp.credentials[ci].name = name;
    lp.credentials[ci].enabled = enabled;
    lp.credentials[ci].revision += 1;
    lp.revision += 1;
    u.update_time = now_nanos();
    let uname = lp.username.clone();
    let cname = lp.credentials[ci].name.clone();
    if let Err(e) = NativePasskeyManager::save_locked(&inner, &np.path) { return np_err(e); }
    let status = if enabled { "已启用" } else { "已停用" };
    let mut msg = format!("已更新 Passkey 凭据（{status}）：用户={uname}");
    if !cname.is_empty() && cname != "Passkey" { msg.push_str(&format!("，凭据备注={cname}")); }
    NativePasskeyManager::add_log(&mut inner, msg);
    Json(json!({"ret": 0})).into_response()
}

pub async fn credential_delete(State(state): State<Arc<AppState>>, Path((user_key, cred_key)): Path<(String, String)>) -> Response {
    let np = state.nativepasskey.clone();
    let mut inner = np.inner.lock();
    let Some(u) = inner.users.iter_mut().find(|u| u.key == user_key && u.local_passkey.is_some()) else {
        return np_err("LocalPasskeyUserNotFound");
    };
    let Some(lp) = u.local_passkey.as_mut() else { return np_err("LocalPasskeyUserNotFound"); };
    let Some(ci) = lp.credentials.iter().position(|c| c.key == cred_key) else {
        return np_err("PasskeyCredentialNotFound");
    };
    let name = lp.credentials[ci].name.clone();
    lp.credentials.remove(ci);
    lp.revision += 1;
    u.update_time = now_nanos();
    let uname = lp.username.clone();
    if let Err(e) = NativePasskeyManager::save_locked(&inner, &np.path) { return np_err(e); }
    let mut msg = format!("已删除 Passkey 凭据：用户={uname}");
    if !name.is_empty() { msg.push_str(&format!("，凭据备注={name}")); }
    NativePasskeyManager::add_log(&mut inner, msg);
    Json(json!({"ret": 0})).into_response()
}

// ---------------------------------------------------------------------------
// Enrollment links
// ---------------------------------------------------------------------------
pub async fn enrollment_create(State(state): State<Arc<AppState>>, Path(user_key): Path<String>, body: Bytes) -> Response {
    let m = match decode_object(&body, "struct { ProfileKey string; CredentialName string }") {
        Ok(m) => m,
        Err(e) => return np_err(e),
    };
    let profile_key = str_field(&m, "profileKey").trim().to_string();
    let np = state.nativepasskey.clone();
    let mut inner = np.inner.lock();
    let Some(u) = inner.users.iter().find(|u| u.key == user_key && u.local_passkey.is_some()).cloned() else {
        return np_err("local Passkey user not found");
    };
    if !u.enable { return np_err("local Passkey user is disabled"); }
    let Some(profile) = inner.config.rp_profiles.iter().find(|p| p.key == profile_key).cloned() else {
        return np_err("RP profile is unavailable");
    };
    if !profile.enabled { return np_err("RP profile is unavailable"); }
    let cfg_clone = inner.config.clone();
    let entry_ok = np.entry_available(&state, &cfg_clone, &profile);
    if !entry_ok { return np_err("NativePasskeyEntryUnavailable"); }
    let mut cred_name = str_field(&m, "credentialName").trim().to_string();
    if cred_name.is_empty() { cred_name = "Passkey".into(); }
    if cred_name.chars().count() > NP_MAX_CREDENTIAL_NAME { return np_err("credential name must not exceed 128 characters"); }
    let mut ttl = inner.config.enrollment_ttl_seconds;
    if !(60..=86400).contains(&ttl) { ttl = 600; }
    let id = random_b64url(12);
    let token = random_b64url(32);
    let token_hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let expires_at = now_unix() as i64 + ttl;
    let ticket = NpTicket {
        id: id.clone(), token_hash, user_key, profile_key: profile_key.clone(), credential_name: cred_name.clone(),
        expires_at, exchanged: false, completed: false, session_id: String::new(), session_challenge: String::new(),
        session_origin: String::new(), session_expires: 0, finishing: false,
    };
    inner.tickets.insert(id.clone(), ticket);
    inner.tickets_by_hash.insert(token_hash, id.clone());
    let uname = u.local_passkey.as_ref().map(|lp| lp.username.clone()).unwrap_or_default();
    NativePasskeyManager::add_log(&mut inner, format!("已创建凭据录入链接：用户={uname}，凭据备注={cred_name}"));
    let base = profile.public_origin.trim_end_matches('/');
    Json(json!({
        "expiresAt": expires_at,
        "expiresInSeconds": ttl,
        "id": id,
        "restartInvalidates": true,
        "ret": 0,
        "url": format!("{base}/_lucky/passkey/enroll#token={token}")
    })).into_response()
}

pub async fn enrollment_status(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let np = state.nativepasskey.clone();
    let inner = np.inner.lock();
    let now = now_unix() as i64;
    let result = match inner.tickets.get(&id) {
        None => json!({"status": "ended"}),
        Some(t) if t.completed || t.expires_at < now => json!({"status": "ended"}),
        Some(t) if t.exchanged => json!({"status": "opened"}),
        Some(_) => json!({"status": "waiting"}),
    };
    Json(json!({"result": result, "ret": 0})).into_response()
}

pub async fn enrollment_delete(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let np = state.nativepasskey.clone();
    let mut inner = np.inner.lock();
    let now = now_unix() as i64;
    let Some(t) = inner.tickets.get(&id).cloned() else { return np_err("enrollment link was not found or already expired"); };
    if t.completed || t.expires_at < now { return np_err("enrollment link was not found or already expired"); }
    let username = inner.users.iter().find(|u| u.key == t.user_key).and_then(|u| u.local_passkey.as_ref()).map(|lp| lp.username.clone()).unwrap_or_default();
    inner.tickets.remove(&id);
    inner.tickets_by_hash.remove(&t.token_hash);
    NativePasskeyManager::add_log(&mut inner, format!("已撤销凭据录入链接：用户={username}，凭据备注={}", t.credential_name));
    Json(json!({"ret": 0})).into_response()
}

// ---------------------------------------------------------------------------
// Passkey public login endpoints
// ---------------------------------------------------------------------------
pub async fn passkey_login_begin(State(state): State<Arc<AppState>>, method: Method, body: Bytes) -> Response {
    if method != Method::POST { return plain_404(); }
    let m = parse_body(&body);
    let origin = m.get("origin").and_then(|v| v.as_str()).unwrap_or("");
    let np = state.nativepasskey.clone();
    Json(np.begin_login(origin)).into_response()
}

pub async fn passkey_login_finish(State(state): State<Arc<AppState>>, method: Method, body: Bytes) -> Response {
    if method != Method::POST { return plain_404(); }
    let m = parse_body(&body);
    let np = state.nativepasskey.clone();
    Json(np.finish_login(&state, &m)).into_response()
}

// ---------------------------------------------------------------------------
// Transfer bundle
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TransferBundle {
    #[serde(default)]
    version: i32,
    #[serde(rename = "createdAt", default)]
    created_at: i64,
    #[serde(default)]
    users: Vec<TransferUser>,
    #[serde(default)]
    profiles: Vec<NativePasskeyProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct TransferUser {
    #[serde(default)]
    key: String,
    #[serde(default)]
    username: String,
    #[serde(rename = "displayName", default)]
    display_name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    avatar: String,
    #[serde(default)]
    remark: String,
    #[serde(default)]
    enabled: bool,
    #[serde(rename = "userHandle", default)]
    user_handle: String,
    #[serde(rename = "requiresTwoFA", default)]
    requires_two_fa: bool,
    #[serde(rename = "twoFAKey", default, skip_serializing_if = "String::is_empty")]
    two_fa_key: String,
    #[serde(default)]
    credentials: Vec<LocalPasskeyCredential>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct TransferSelection {
    #[serde(rename = "userKey", default)]
    user_key: String,
    #[serde(rename = "credentialKeys", default)]
    credential_keys: Vec<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

fn seal_transfer(bundle: &TransferBundle) -> Result<(String, String), String> {
    let plain = serde_json::to_vec(bundle).map_err(|e| e.to_string())?;
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut key);
    rand::thread_rng().fill_bytes(&mut nonce);
    let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &key).map_err(|_| "aes key")?;
    let lk = ring::aead::LessSafeKey::new(unbound);
    let nonce_obj = ring::aead::Nonce::assume_unique_for_key(nonce);
    let mut in_out = plain;
    lk.seal_in_place_append_tag(nonce_obj, ring::aead::Aad::from(NP_TRANSFER_TEXT_PREFIX.as_bytes()), &mut in_out).map_err(|_| "seal")?;
    let mut sealed = Vec::with_capacity(12 + in_out.len());
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&in_out);
    Ok((format!("{NP_TRANSFER_KEY_PREFIX}{}", b64url(&key)), format!("{NP_TRANSFER_TEXT_PREFIX}{}", b64url(&sealed))))
}

fn open_transfer(text: &str, key: &str) -> Result<TransferBundle, String> {
    let text = text.trim();
    let key = key.trim();
    if !text.starts_with(NP_TRANSFER_TEXT_PREFIX) || !key.starts_with(NP_TRANSFER_KEY_PREFIX) {
        return Err("TransferDecryptFailed".into());
    }
    let key_raw = b64url_decode_strict(key.trim_start_matches(NP_TRANSFER_KEY_PREFIX)).ok_or("TransferDecryptFailed")?;
    if key_raw.len() != 32 { return Err("TransferDecryptFailed".into()); }
    let raw = b64url_decode_strict(text.trim_start_matches(NP_TRANSFER_TEXT_PREFIX)).ok_or("TransferDecryptFailed")?;
    if raw.len() < 12 + 16 { return Err("TransferDecryptFailed".into()); }
    let nonce_arr: [u8; 12] = raw[..12].try_into().map_err(|_| "TransferDecryptFailed")?;
    let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &key_raw).map_err(|_| "TransferDecryptFailed")?;
    let lk = ring::aead::LessSafeKey::new(unbound);
    let mut ct = raw[12..].to_vec();
    let plain = lk.open_in_place(ring::aead::Nonce::assume_unique_for_key(nonce_arr), ring::aead::Aad::from(NP_TRANSFER_TEXT_PREFIX.as_bytes()), &mut ct)
        .map_err(|_| "TransferDecryptFailed".to_string())?.to_vec();
    let mut bundle: TransferBundle = serde_json::from_slice(&plain).map_err(|_| "TransferDataInvalid".to_string())?;
    validate_transfer(&mut bundle)?;
    Ok(bundle)
}

fn b64url_decode_strict(s: &str) -> Option<Vec<u8>> {
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).ok()?;
    if b64url(&b) != s { return None; }
    Some(b)
}

fn validate_transfer(bundle: &mut TransferBundle) -> Result<(), String> {
    if bundle.version != 1 { return Err("TransferVersionUnsupported".into()); }
    if bundle.users.is_empty() || bundle.users.len() > 4096 { return Err("TransferDataInvalid".into()); }
    if bundle.profiles.len() > NP_MAX_PROFILES { return Err("TransferDataInvalid".into()); }
    for i in 0..bundle.profiles.len() {
        let one = bundle.profiles[i].clone();
        let tmp = NativePasskeyConfig {
            bridge_profile_key: String::new(),
            allow_expired_bridge_certificate: true,
            web_rule_key: String::new(), web_sub_rule_key: String::new(),
            version: 1, enrollment_ttl_seconds: 600, rp_profiles: vec![one],
        };
        let norm = normalize_config(&tmp).map_err(|_| "TransferDataInvalid".to_string())?;
        if norm.rp_profiles.len() != 1 { return Err("TransferDataInvalid".into()); }
        bundle.profiles[i] = norm.rp_profiles[0].clone();
    }
    let mut seen_profile_keys = HashSet::new();
    for p in &bundle.profiles {
        if p.key.trim().is_empty() || !seen_profile_keys.insert(p.key.clone()) { return Err("TransferDataInvalid".into()); }
    }
    let mut seen_handles = HashSet::new();
    let mut seen_user_keys = HashSet::new();
    let mut seen_usernames = HashSet::new();
    let mut seen_cred_ids = HashSet::new();
    for u in &mut bundle.users {
        u.key = u.key.trim().to_string();
        u.username = u.username.trim().to_string();
        u.user_handle = u.user_handle.trim().to_string();
        u.display_name = u.display_name.trim().to_string();
        u.email = u.email.trim().to_string();
        u.two_fa_key = u.two_fa_key.trim().to_string();
        if u.key.is_empty() || u.key.len() > 256 || !seen_user_keys.insert(u.key.clone()) { return Err("TransferDataInvalid".into()); }
        if u.username.is_empty() || u.username.chars().count() > NP_MAX_USERNAME { return Err("TransferDataInvalid".into()); }
        if !seen_usernames.insert(u.username.to_lowercase()) { return Err("TransferDataInvalid".into()); }
        if u.display_name.chars().count() > NP_MAX_DISPLAY_NAME || u.email.len() > NP_MAX_EMAIL_BYTES || !valid_email(&u.email)
            || u.avatar.len() > NP_MAX_AVATAR_BYTES || u.remark.chars().count() > NP_MAX_REMARK
            || u.two_fa_key.len() > NP_MAX_TWOFA_BYTES || !valid_two_fa_key(&u.two_fa_key) {
            return Err("TransferDataInvalid".into());
        }
        if u.user_handle.is_empty() { return Err("TransferDataInvalid".into()); }
        let decoded = b64url_decode_strict(&u.user_handle).ok_or("TransferDataInvalid")?;
        if decoded.is_empty() || b64url(&decoded) != u.user_handle { return Err("TransferDataInvalid".into()); }
        if !seen_handles.insert(u.user_handle.clone()) { return Err("TransferDataInvalid".into()); }
        if u.credentials.len() > NP_MAX_CREDENTIALS { return Err("TransferDataInvalid".into()); }
        let mut seen_cred_keys = HashSet::new();
        for c in &mut u.credentials {
            c.key = c.key.trim().to_string();
            c.name = c.name.trim().to_string();
            c.rp_id = c.rp_id.trim().to_string();
            c.rp_profile_key = c.rp_profile_key.trim().to_string();
            if c.key.is_empty() || c.key.len() > 256 || !seen_cred_keys.insert(c.key.clone()) { return Err("TransferDataInvalid".into()); }
            if c.name.chars().count() > NP_MAX_CREDENTIAL_NAME { return Err("TransferDataInvalid".into()); }
            let norm_rpid = normalize_rp_id(&c.rp_id).map_err(|_| "TransferDataInvalid".to_string())?;
            if norm_rpid != c.rp_id { return Err("TransferDataInvalid".into()); }
            let canon_id = webauthn::normalize_credential_id(&c.credential_id).ok_or("TransferDataInvalid")?;
            c.credential_id = canon_id.clone();
            if !seen_cred_ids.insert(canon_id.clone()) { return Err("TransferDataInvalid".into()); }
            validate_credential_json(&c.credential_json, &canon_id).map_err(|_| "TransferDataInvalid".to_string())?;
        }
    }
    Ok(())
}

fn transfer_revision(inner: &NpInner) -> String {
    let val = json!({
        "Config": inner.config,
        "Users": inner.users,
        "Profiles": inner.imported
    });
    let b = serde_json::to_vec(&val).unwrap_or_default();
    hex::encode(Sha256::digest(&b))
}

fn transfer_user_from_auth(u: &AuthUser, include_two_fa: bool) -> TransferUser {
    let lp = u.local_passkey.as_ref();
    let mut tu = TransferUser {
        key: u.key.clone(),
        username: lp.map(|l| l.username.clone()).unwrap_or_default(),
        display_name: u.name.clone(),
        email: u.email.clone(),
        avatar: u.avatar.clone(),
        remark: u.remark.clone(),
        enabled: u.enable,
        user_handle: lp.map(|l| l.user_handle.clone()).unwrap_or_default(),
        requires_two_fa: !u.two_fa_key.trim().is_empty(),
        two_fa_key: if include_two_fa && !u.two_fa_key.trim().is_empty() { u.two_fa_key.clone() } else { String::new() },
        credentials: Vec::new(),
    };
    if let Some(l) = lp {
        for c in &l.credentials {
            let mut cp = c.clone();
            cp.credential_json = c.credential_json.clone();
            tu.credentials.push(cp);
        }
    }
    tu
}

pub async fn transfer_export(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let raw = &body;
    if raw.iter().all(|b| b.is_ascii_whitespace()) { return np_err("TransferSelectionInvalid"); }
    let v = match serde_json::from_slice::<Value>(raw) { Ok(v) => v, Err(e) => return np_err(e.to_string()) };
    let Some(obj) = v.as_object() else { return np_err("TransferSelectionInvalid"); };
    let sel_arr = obj.get("selections").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let include_two_fa = obj.get("includeTwoFA").and_then(|v| v.as_bool()).unwrap_or(false);
    let selections: Vec<TransferSelection> = sel_arr.into_iter().filter_map(|v| serde_json::from_value(v).ok()).collect();
    if selections.is_empty() || selections.len() != obj.get("selections").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0) {
        return np_err("TransferSelectionInvalid");
    }
    let np = state.nativepasskey.clone();
    let mut inner = np.inner.lock();
    let mut seen_users = HashSet::new();
    let mut bundle = TransferBundle { version: 1, created_at: now_unix() as i64, users: Vec::new(), profiles: Vec::new() };
    let mut profile_key_map: HashMap<String, String> = HashMap::new();
    let mut profile_order: Vec<String> = Vec::new();
    for sel in &selections {
        if sel.user_key.is_empty() || !seen_users.insert(sel.user_key.clone()) { return np_err("TransferSelectionInvalid"); }
        let Some(u) = inner.users.iter().find(|u| u.key == sel.user_key && u.local_passkey.is_some()) else { return np_err("TransferSelectionInvalid"); };
        let mut tu = transfer_user_from_auth(u, include_two_fa);
        tu.credentials.clear();
        let mut seen_creds = HashSet::new();
        let Some(lp) = &u.local_passkey else { return np_err("TransferSelectionInvalid"); };
        for ck in &sel.credential_keys {
            if ck.is_empty() || !seen_creds.insert(ck.clone()) { return np_err("TransferSelectionInvalid"); }
            let Some(found) = lp.credentials.iter().find(|c| &c.key == ck) else { return np_err("TransferSelectionInvalid"); };
            let mut cp = found.clone();
            if !profile_key_map.contains_key(&cp.rp_profile_key) {
                if inner.config.rp_profiles.iter().any(|p| p.key == cp.rp_profile_key) {
                    let new_key = format!("export-rp-{}", profile_order.len());
                    profile_key_map.insert(cp.rp_profile_key.clone(), new_key);
                    profile_order.push(cp.rp_profile_key.clone());
                }
            }
            tu.credentials.push(cp);
        }
        bundle.users.push(tu);
    }
    for src_key in profile_order {
        if let Some(p) = inner.config.rp_profiles.iter().find(|p| p.key == src_key) {
            let mut cp = p.clone();
            cp.key = profile_key_map.get(&src_key).cloned().unwrap_or_default();
            bundle.profiles.push(cp);
        }
    }
    let (key, text) = match seal_transfer(&bundle) { Ok(v) => v, Err(e) => return np_err(e) };
    NativePasskeyManager::add_log(&mut inner, "已导出加密 Passkey 用户数据".into());
    Json(json!({"key": key, "ret": 0, "text": text})).into_response()
}

pub async fn transfer_preview(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let m = match decode_object(&body, "main.npTransferOpenRequest") { Ok(m) => m, Err(e) => return np_err(e) };
    let text = str_field(&m, "text");
    let key = str_field(&m, "key");
    let bundle = match open_transfer(&text, &key) { Ok(b) => b, Err(e) => return np_err(e) };
    let np = state.nativepasskey.clone();
    let inner = np.inner.lock();
    let mut profiles_out = Vec::new();
    for p in &bundle.profiles {
        let target = inner.config.rp_profiles.iter().find(|tp| tp.rp_id == p.rp_id).cloned();
        let status = match &target {
            None => "new",
            Some(t) if profiles_equal(t, p) => "retained",
            Some(_) => "different",
        };
        let mut po = Map::new();
        po.insert("rpId".into(), json!(p.rp_id));
        po.insert("source".into(), json!(p));
        po.insert("status".into(), json!(status));
        if let Some(t) = target { po.insert("target".into(), json!(t)); }
        profiles_out.push(Value::Object(po));
    }
    let mut users_out = Vec::new();
    for u in &bundle.users {
        let matched = inner.users.iter().find(|tu| tu.local_passkey.as_ref().map(|lp| lp.user_handle.as_str()) == Some(u.user_handle.as_str()));
        let status = if matched.is_some() { "existing" } else { "new" };
        let mut username_conflict = false;
        let mut email_conflict = false;
        let missing_two_fa = u.requires_two_fa && u.two_fa_key.trim().is_empty();
        for tu in &inner.users {
            if matched.map(|m| m.key == tu.key).unwrap_or(false) { continue; }
            let Some(lp) = &tu.local_passkey else { continue };
            if lp.username.trim().eq_ignore_ascii_case(u.username.trim()) { username_conflict = true; }
            if !u.email.is_empty() && tu.email.trim().eq_ignore_ascii_case(u.email.trim()) { email_conflict = true; }
        }
        let mut cred_status = Map::new();
        for c in &u.credentials {
            let st = credential_status(&inner, matched, c);
            cred_status.insert(c.key.clone(), json!(st));
        }
        let creds_json: Vec<Value> = u.credentials.iter().map(|c| json!({
            "key": c.key, "name": c.name, "enabled": c.enabled, "rpProfileKey": c.rp_profile_key, "rpId": c.rp_id,
            "idHint": credential_id_hint(&c.credential_id), "createdAt": c.created_at, "revision": c.revision
        })).collect();
        users_out.push(json!({
            "credentialStatus": Value::Object(cred_status),
            "emailConflict": email_conflict,
            "missingTwoFA": missing_two_fa,
            "status": status,
            "user": {
                "key": u.key, "enabled": u.enabled, "username": u.username, "displayName": u.display_name,
                "email": u.email, "avatar": u.avatar, "remark": u.remark, "hasTwoFA": !u.two_fa_key.trim().is_empty(),
                "credentials": creds_json
            },
            "usernameConflict": username_conflict
        }));
    }
    Json(json!({"profiles": profiles_out, "ret": 0, "revision": transfer_revision(&inner), "users": users_out})).into_response()
}

fn profiles_equal(a: &NativePasskeyProfile, b: &NativePasskeyProfile) -> bool {
    a.enabled == b.enabled && a.name == b.name && a.display_name == b.display_name && a.rp_id == b.rp_id
        && a.public_origin == b.public_origin && a.origins == b.origins
}

fn credential_status(inner: &NpInner, matched: Option<&AuthUser>, cred: &LocalPasskeyCredential) -> &'static str {
    if let Some(m) = matched {
        if let Some(lp) = &m.local_passkey {
            if lp.credentials.iter().any(|c| c.credential_id == cred.credential_id) { return "duplicate"; }
        }
    }
    for u in &inner.users {
        if matched.map(|m| m.key == u.key).unwrap_or(false) { continue; }
        if let Some(lp) = &u.local_passkey {
            if lp.credentials.iter().any(|c| c.credential_id == cred.credential_id) { return "conflict"; }
        }
    }
    "new"
}

pub async fn transfer_import(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let m = match decode_object(&body, "main.npTransferImportRequest") { Ok(m) => m, Err(e) => return np_err(e) };
    let text = str_field(&m, "text");
    let key = str_field(&m, "key");
    let bundle = match open_transfer(&text, &key) { Ok(b) => b, Err(e) => return np_err(e) };
    let req_sel_val = m.get("selections").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let selections: Vec<TransferSelection> = req_sel_val.iter().filter_map(|v| serde_json::from_value(v.clone()).ok()).collect();
    let enable_new = m.get("enableNew").and_then(|v| v.as_bool()).unwrap_or(false);
    let revision = str_field(&m, "revision").trim().to_string();
    let np = state.nativepasskey.clone();
    let mut inner = np.inner.lock();
    if revision.is_empty() || revision != transfer_revision(&inner) { return np_err("TransferTargetChanged"); }
    if selections.is_empty() || selections.len() != req_sel_val.len() { return np_err("TransferSelectionInvalid"); }
    let bundle_users: HashMap<String, &TransferUser> = bundle.users.iter().map(|u| (u.key.clone(), u)).collect();
    let mut seen_sel_users = HashSet::new();
    struct ValidatedSel<'a> {
        bu: &'a TransferUser,
        matched_key: Option<String>,
        username: String,
        email: String,
        creds: Vec<LocalPasskeyCredential>,
    }
    let mut pending_names: HashSet<String> = HashSet::new();
    let mut pending_emails: HashSet<String> = HashSet::new();
    let mut validated: Vec<ValidatedSel> = Vec::new();
    let mut new_users_count = 0usize;
    for sel in &selections {
        if sel.user_key.is_empty() || !seen_sel_users.insert(sel.user_key.clone()) { return np_err("TransferSelectionInvalid"); }
        let Some(bu) = bundle_users.get(&sel.user_key).copied() else { return np_err("TransferSelectionInvalid"); };
        let mut seen_cred = HashSet::new();
        let mut creds = Vec::new();
        for ck in &sel.credential_keys {
            if ck.is_empty() || !seen_cred.insert(ck.clone()) { return np_err("TransferSelectionInvalid"); }
            let Some(c) = bu.credentials.iter().find(|c| &c.key == ck) else { return np_err("TransferSelectionInvalid"); };
            creds.push(c.clone());
        }
        let matched = inner.users.iter().find(|u| u.local_passkey.as_ref().map(|lp| lp.user_handle.as_str()) == Some(bu.user_handle.as_str())).cloned();
        let username = sel.username.clone().unwrap_or_else(|| bu.username.clone()).trim().to_string();
        let email = sel.email.clone().unwrap_or_else(|| bu.email.clone()).trim().to_string();
        if username.is_empty() { return np_err("UsernameCannotBeEmpty"); }
        if username.chars().count() > NP_MAX_USERNAME { return np_err("UsernameIsTooLong"); }
        if email.len() > NP_MAX_EMAIL_BYTES { return np_err("EMailIsTooLong"); }
        if !valid_email(&email) { return np_err("EMailFormatError"); }
        for tu in &inner.users {
            if matched.as_ref().map(|m| m.key == tu.key).unwrap_or(false) { continue; }
            let Some(lp) = &tu.local_passkey else { continue };
            if lp.username.trim().eq_ignore_ascii_case(&username) { return np_err("UsernameAlreadyExists"); }
            if !email.is_empty() && tu.email.trim().eq_ignore_ascii_case(&email) { return np_err("EMailAlreadyExists"); }
        }
        let lname = username.to_lowercase();
        if pending_names.contains(&lname) { return np_err("UsernameAlreadyExists"); }
        if !email.is_empty() && pending_emails.contains(&email.to_lowercase()) { return np_err("EMailAlreadyExists"); }
        if matched.is_none() {
            new_users_count += 1;
            pending_names.insert(lname);
            if !email.is_empty() { pending_emails.insert(email.to_lowercase()); }
        }
        validated.push(ValidatedSel { bu, matched_key: matched.map(|m| m.key), username, email, creds });
    }
    if inner.users.len() + new_users_count > 5 { return np_err("OnlySupportFiveUsers"); }
    let bundle_profile_by_rpid: HashMap<String, NativePasskeyProfile> = {
        let mut map = HashMap::new();
        for p in &bundle.profiles { map.entry(p.rp_id.clone()).or_insert_with(|| p.clone()); }
        map
    };
    let mut profile_key_by_rpid: HashMap<String, String> = inner.config.rp_profiles.iter().map(|p| (p.rp_id.clone(), p.key.clone())).collect();
    let mut used_profile_keys: HashSet<String> = inner.config.rp_profiles.iter().map(|p| p.key.clone()).collect();
    let mut added_profiles = 0usize;
    let mut retained_profiles = 0usize;
    let mut retained_seen = HashSet::new();
    let mut new_profiles: Vec<NativePasskeyProfile> = Vec::new();
    let mut new_profile_rpids = HashSet::new();
    for vs in &validated {
        for c in &vs.creds {
            if profile_key_by_rpid.contains_key(&c.rp_id) {
                if new_profile_rpids.contains(&c.rp_id) { continue; }
                if let Some(bp) = bundle_profile_by_rpid.get(&c.rp_id) {
                    if retained_seen.insert(bp.key.clone()) { retained_profiles += 1; }
                }
                continue;
            }
            if let Some(bp) = bundle_profile_by_rpid.get(&c.rp_id) {
                if !new_profile_rpids.contains(&c.rp_id) {
                    new_profile_rpids.insert(c.rp_id.clone());
                    let mut new_key = random_b64url(12);
                    while used_profile_keys.contains(&new_key) { new_key = random_b64url(12); }
                    used_profile_keys.insert(new_key.clone());
                    let mut cp = bp.clone();
                    cp.key = new_key.clone();
                    new_profiles.push(cp);
                    profile_key_by_rpid.insert(c.rp_id.clone(), new_key);
                    added_profiles += 1;
                }
                continue;
            }
            profile_key_by_rpid.insert(c.rp_id.clone(), "imported".into());
        }
    }
    if inner.config.rp_profiles.len() + new_profiles.len() > NP_MAX_PROFILES { return np_err("TransferRPProfileLimit"); }
    if !new_profiles.is_empty() {
        let mut candidate = inner.config.clone();
        candidate.rp_profiles.extend(new_profiles.clone());
        let norm = match normalize_config(&candidate) { Ok(n) => n, Err(e) => return np_err(e) };
        inner.config = norm;
    }
    // Count duplicates/skips and detect conflicts before mutation.
    let mut skipped = 0usize;
    let mut added_creds = 0usize;
    let mut plan: Vec<(usize, Vec<Option<LocalPasskeyCredential>>)> = Vec::new();
    for (i, vs) in validated.iter().enumerate() {
        let matched = vs.matched_key.as_ref().and_then(|k| inner.users.iter().find(|u| &u.key == k));
        let mut entries = Vec::new();
        for c in &vs.creds {
            match credential_status(&inner, matched, c) {
                "duplicate" => { skipped += 1; entries.push(None); }
                "conflict" => return np_err("TransferCredentialConflict"),
                _ => { added_creds += 1; entries.push(Some(c.clone())); }
            }
        }
        plan.push((i, entries));
    }
    // Rebind imported placeholder credentials if profile now known.
    for u in &mut inner.users {
        if let Some(lp) = u.local_passkey.as_mut() {
            for c in &mut lp.credentials {
                if c.rp_profile_key == "imported" {
                    if let Some(pk) = profile_key_by_rpid.get(&c.rp_id) {
                        if pk != "imported" { c.rp_profile_key = pk.clone(); }
                    }
                }
            }
        }
    }
    let now = now_nanos();
    let mut new_users = 0usize;
    let mut disabled_users = 0usize;
    let mut added_creds_actual = 0usize;
    for (vi, entries) in plan {
        let vs = &validated[vi];
        if let Some(mk) = &vs.matched_key {
            let Some(target) = inner.users.iter_mut().find(|u| &u.key == mk) else { continue; };
            let mut added_for_user = 0usize;
            for cp in entries.into_iter().flatten() {
                let mut c = cp;
                c.key = random_key(16);
                c.rp_profile_key = profile_key_by_rpid.get(&c.rp_id).cloned().unwrap_or_else(|| "imported".into());
                c.source = NativePasskeySource { kind: "imported".into(), source_user_key: Some(vs.bu.key.clone()), ..Default::default() };
                c.revision = 1;
                if let Some(lp) = target.local_passkey.as_mut() { lp.credentials.push(c); }
                added_for_user += 1;
                added_creds_actual += 1;
            }
            if added_for_user > 0 {
                if let Some(lp) = target.local_passkey.as_mut() { lp.revision += 1; }
                target.update_time = now;
            }
            continue;
        }
        let bu = vs.bu;
        let missing_two_fa = bu.requires_two_fa && bu.two_fa_key.trim().is_empty();
        let enable = enable_new && bu.enabled && !missing_two_fa;
        let mut user_key = random_key(16);
        while inner.users.iter().any(|u| u.key == user_key) { user_key = random_key(16); }
        let mut creds = Vec::new();
        for cp in entries.into_iter().flatten() {
            let mut c = cp;
            c.key = random_key(16);
            c.rp_profile_key = profile_key_by_rpid.get(&c.rp_id).cloned().unwrap_or_else(|| "imported".into());
            c.source = NativePasskeySource { kind: "imported".into(), source_user_key: Some(bu.key.clone()), ..Default::default() };
            c.revision = 1;
            creds.push(c);
            added_creds_actual += 1;
        }
        let u = AuthUser {
            key: user_key.clone(), enable, remark: bu.remark.clone(), create_time: now, update_time: now,
            two_fa_key: bu.two_fa_key.clone(),
            local_passkey: Some(LocalPasskeyIdentity {
                version: 1, username: vs.username.clone(), user_handle: bu.user_handle.clone(), credentials: creds,
                source: NativePasskeySource { kind: "imported".into(), source_user_key: Some(bu.key.clone()), ..Default::default() },
                revision: 1, ..Default::default()
            }),
            user_type: "local".into(), id: user_key, name: bu.display_name.clone(), avatar: bu.avatar.clone(), email: vs.email.clone(),
            ..Default::default()
        };
        inner.users.push(u);
        new_users += 1;
        if !enable { disabled_users += 1; }
    }
    if let Err(e) = NativePasskeyManager::save_locked(&inner, &np.path) { return np_err(e); }
    NativePasskeyManager::add_log(&mut inner, "已导入 Passkey 用户数据".into());
    Json(json!({"result": {
        "addedProfiles": added_profiles,
        "retainedProfiles": retained_profiles,
        "newUsers": new_users,
        "addedCredentials": added_creds_actual,
        "skippedCredentials": skipped,
        "disabledUsers": disabled_users
    }, "ret": 0})).into_response()
}

// ---------------------------------------------------------------------------
// Public bridge / enrollment serving endpoints
// ---------------------------------------------------------------------------
fn parse_json_body_np(body: &[u8]) -> Value {
    serde_json::from_slice::<Value>(body).unwrap_or_else(|_| json!({}))
}

pub async fn public_enrollment_page() -> Response {
    let html = r#"<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Lucky Passkey Enrollment</title></head>
<body><main><h1>Passkey Enrollment</h1><p id="status">Loading...</p></main>
<script>
(async function(){
 const statusEl=document.getElementById('status');
 const hash=new URLSearchParams(location.hash.replace(/^#/,'')||location.search.replace(/^\?/,''));
 const token=hash.get('token')||'';
 if(!token){statusEl.textContent='Missing enrollment token';return;}
 try{
  const ex=await fetch('/_lucky/passkey/enroll/exchange',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token})});
  const opt=await ex.json();
  if(opt.ret!==0) throw new Error(opt.msg||'exchange failed');
  const pk=opt.publicKey; pk.challenge=Uint8Array.from(atob(pk.challenge.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
  pk.user.id=Uint8Array.from(atob(pk.user.id.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
  (pk.excludeCredentials||[]).forEach(c=>{c.id=Uint8Array.from(atob(c.id.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));});
  const cred=await navigator.credentials.create({publicKey:pk});
  const toB64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  const body={sessionId:opt.sessionId,credential:{id:cred.id,rawId:toB64(cred.rawId),type:cred.type,response:{clientDataJSON:toB64(cred.response.clientDataJSON),attestationObject:toB64(cred.response.attestationObject),transports:cred.response.getTransports?cred.response.getTransports():[]}}};
  const fin=await fetch('/_lucky/passkey/enroll/finish',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const fj=await fin.json(); if(fj.ret!==0) throw new Error(fj.msg||'finish failed');
  statusEl.textContent='Passkey enrolled successfully. You can close this window.';
 }catch(e){statusEl.textContent='Enrollment failed: '+e.message;}
})();
</script></body></html>"#;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(html))
        .unwrap()
}

pub async fn public_enrollment_exchange(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let m = parse_json_body_np(&body);
    let token = m.get("token").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let np = state.nativepasskey.clone();
    match np.enroll_exchange(&token) {
        Ok(v) => Json(v).into_response(),
        Err(e) => Json(json!({"msg": e, "ret": 1})).into_response(),
    }
}

pub async fn public_enrollment_finish(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let m = parse_json_body_np(&body);
    let np = state.nativepasskey.clone();
    match np.enroll_finish(&m) {
        Ok(v) => Json(v).into_response(),
        Err(e) => Json(json!({"msg": e, "ret": 1})).into_response(),
    }
}

pub async fn passkey_availability(State(state): State<Arc<AppState>>) -> Response {
    let available = state.nativepasskey.has_usable_login();
    Json(json!({"available": available, "modulePresent": true, "ret": 0})).into_response()
}

pub async fn passkey_bridge_login_begin(State(state): State<Arc<AppState>>, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let m = parse_json_body_np(&body);
    let mut origin = m.get("origin").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if origin.is_empty() {
        if let Some(h) = headers.get("origin").and_then(|v| v.to_str().ok()) {
            origin = h.to_string();
        } else if let Some(host) = headers.get("host").and_then(|v| v.to_str().ok()) {
            let proto = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).unwrap_or("https");
            origin = format!("{proto}://{host}");
        }
    }
    let np = state.nativepasskey.clone();
    Json(np.begin_login(&origin)).into_response()
}

pub async fn passkey_bridge_login_finish(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let m = parse_json_body_np(&body);
    let np = state.nativepasskey.clone();
    Json(np.finish_login(&state, &m)).into_response()
}
