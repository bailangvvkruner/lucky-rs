//! LuckyID module (G20): configuration, applications, login protection bans,
//! sessions/logs surface and LKCF v2 persistence. Login protection is enforced
//! by the admin login path in `src/api/system.rs`.
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

const LUCKYID_DEFAULT_SESSION_MINUTES: i64 = 480;
const LUCKYID_DEFAULT_ACCESS_TOKEN_MINUTES: i64 = 15;
const LUCKYID_MAX_APPLICATIONS: usize = 128;
const LUCKYID_MAX_USERS: usize = 256;
const LUCKYID_MAX_URLLENGTH: usize = 2048;
const LUCKYID_MAX_LOGS: usize = 1000;
const LUCKYID_LOGIN_PROTECTION_CAPACITY: usize = 4096;
const LUCKYID_LOGIN_VERIFICATION_CAPACITY: usize = 8;

const ERR_INVALID_CONFIGURATION: &str = "LuckyIDInvalidConfiguration";
const ERR_INVALID_SESSION: &str = "LuckyIDInvalidSessionDuration";
const ERR_INVALID_ACCESS_TOKEN: &str = "LuckyIDInvalidAccessTokenDuration";
const ERR_INVALID_LOGIN_PROTECT: &str = "LuckyIDInvalidLoginProtection";
const ERR_INVALID_ISSUER: &str = "LuckyIDInvalidIssuer";
const ERR_ENTRY_REQUIRED: &str = "LuckyIDEntryRequired";
const ERR_ENTRY_INVALID: &str = "LuckyIDEntryInvalid";
const ERR_INVALID_APP_NAME: &str = "LuckyIDInvalidApplicationName";
const ERR_INVALID_REDIRECT: &str = "LuckyIDInvalidRedirect";
const ERR_INVALID_ICON: &str = "LuckyIDInvalidIcon";
const ERR_INVALID_AUTH_METHOD: &str = "LuckyIDInvalidClientAuthMethod";
const ERR_INVALID_CHANNEL_POLICY: &str = "LuckyIDInvalidChannelPolicy";
const ERR_TOO_MANY_USERS: &str = "LuckyIDTooManyUsers";
const ERR_INVALID_IDENTITY: &str = "LuckyIDInvalidIdentity";
const ERR_INVALID_SCOPE: &str = "LuckyIDInvalidScope";
const ERR_TOO_MANY_APPS: &str = "LuckyIDTooManyApplications";
const ERR_INVALID_APPLICATION: &str = "LuckyIDInvalidApplication";
const ERR_APPLICATION_NOT_FOUND: &str = "LuckyIDApplicationNotFound";
const ERR_UNAVAILABLE: &str = "LuckyIDUnavailable";

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct LuckyIdSecurityConfig {
    #[serde(rename = "twoFAEnable", default)]
    pub two_fa_enable: bool,
    #[serde(rename = "twoFAKey", default)]
    pub two_fa_key: String,
    #[serde(rename = "twoFASecret", default)]
    pub two_fa_secret: String,
    #[serde(rename = "serverAuthInfo", default)]
    pub server_auth_info: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct LuckyIdLoginProtection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(rename = "windowMinutes", default)]
    pub window_minutes: i64,
    #[serde(default)]
    pub threshold: i64,
    #[serde(rename = "banMinutes", default)]
    pub ban_minutes: i64,
    #[serde(rename = "rateIPv6Prefix", default)]
    pub rate_ipv6_prefix: i64,
    #[serde(rename = "banIPv6Prefix", default)]
    pub ban_ipv6_prefix: i64,
    #[serde(rename = "authorizeRequests", default)]
    pub authorize_requests: i64,
    #[serde(rename = "maxPending", default)]
    pub max_pending: i64,
    #[serde(default)]
    pub whitelist: String,
}

impl LuckyIdLoginProtection {
    pub fn default_values() -> Self {
        Self {
            enabled: false,
            window_minutes: 10,
            threshold: 15,
            ban_minutes: 15,
            rate_ipv6_prefix: 64,
            ban_ipv6_prefix: 128,
            authorize_requests: 128,
            max_pending: 32,
            whitelist: String::new(),
        }
    }
    pub fn apply_defaults(&mut self) {
        if self.window_minutes == 0 { self.window_minutes = 10; }
        if self.threshold == 0 { self.threshold = 15; }
        if self.ban_minutes == 0 { self.ban_minutes = 15; }
        if self.rate_ipv6_prefix == 0 { self.rate_ipv6_prefix = 64; }
        if self.ban_ipv6_prefix == 0 { self.ban_ipv6_prefix = 128; }
        if self.authorize_requests == 0 { self.authorize_requests = 128; }
        if self.max_pending == 0 { self.max_pending = 32; }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct LuckyIdConfig {
    #[serde(default)]
    pub issuer: String,
    #[serde(rename = "webRuleKey", default)]
    pub web_rule_key: String,
    #[serde(rename = "webSubRuleKey", default)]
    pub web_sub_rule_key: String,
    #[serde(rename = "sessionMinutes", default)]
    pub session_minutes: i64,
    #[serde(rename = "accessTokenMinutes", default)]
    pub access_token_minutes: i64,
    #[serde(rename = "passkeyProfileKey", default, skip_serializing_if = "Option::is_none")]
    pub passkey_profile_key: Option<String>,
    #[serde(rename = "loginProtection", default)]
    pub login_protection: LuckyIdLoginProtection,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct LuckyIdUserRef {
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub key: String,
}

fn is_zero_i64(v: &i64) -> bool { *v == 0 }

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct LuckyIdApplication {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "iconUrl", default, skip_serializing_if = "String::is_empty")]
    pub icon_url: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(rename = "clientId", default)]
    pub client_id: String,
    #[serde(rename = "secretHash", default, skip_serializing_if = "String::is_empty")]
    pub secret_hash: String,
    #[serde(rename = "redirectUris", default)]
    pub redirect_uris: Option<Vec<String>>,
    #[serde(rename = "postLogoutRedirectUris", default)]
    pub post_logout_redirect_uris: Option<Vec<String>>,
    #[serde(rename = "channelPolicies", default, skip_serializing_if = "Option::is_none")]
    pub channel_policies: Option<serde_json::Map<String, Value>>,
    #[serde(default)]
    pub users: Option<Vec<LuckyIdUserRef>>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(rename = "accessTokenMinutes", default, skip_serializing_if = "is_zero_i64")]
    pub access_token_minutes: i64,
    #[serde(rename = "tokenEndpointAuthMethod", default)]
    pub token_endpoint_auth_method: String,
    #[serde(rename = "requirePKCE", default)]
    pub require_pkce: bool,
    #[serde(rename = "onlyUserLoginChannels", default)]
    pub only_user_login_channels: bool,
    #[serde(rename = "requireReauthentication", default)]
    pub require_reauthentication: bool,
    #[serde(rename = "configurationError", default, skip_serializing_if = "is_false")]
    pub configuration_error: bool,
}

fn is_false(v: &bool) -> bool { !*v }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LuckyIdDocument {
    #[serde(rename = "securityConfig", default)]
    pub security_config: LuckyIdSecurityConfig,
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub config: LuckyIdConfig,
    #[serde(default)]
    pub applications: Vec<LuckyIdApplication>,
    #[serde(rename = "subjectKey", default)]
    pub subject_key: String,
    #[serde(rename = "signingKey", default)]
    pub signing_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LuckyIdLogEntry {
    #[serde(rename = "LogContent")]
    pub log_content: String,
    #[serde(rename = "LogTime")]
    pub log_time: String,
    #[serde(rename = "ShowTime")]
    pub show_time: bool,
    #[serde(rename = "Level")]
    pub level: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LuckyIdBan {
    pub network: String,
    pub count: usize,
    #[serde(rename = "createdAt")]
    pub created_at: i64,
    #[serde(rename = "expiresAt")]
    pub expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LuckyIdProtectionStatus {
    pub bans: usize,
    pub capacity: usize,
    pub degraded: bool,
    pub tracked: usize,
    #[serde(rename = "verificationCapacity")]
    pub verification_capacity: usize,
    pub verifying: usize,
}

struct ProtectionStore {
    failures: HashMap<String, Vec<i64>>,
    bans: HashMap<String, LuckyIdBan>,
    verifying: usize,
}

impl ProtectionStore {
    fn new() -> Self { Self { failures: HashMap::new(), bans: HashMap::new(), verifying: 0 } }
    fn cleanup(&mut self, now: i64) {
        self.bans.retain(|_, b| now < b.expires_at);
    }
    fn status(&mut self, now: i64) -> LuckyIdProtectionStatus {
        self.cleanup(now);
        let tracked = self.failures.values().filter(|v| !v.is_empty()).count();
        LuckyIdProtectionStatus {
            bans: self.bans.len(),
            capacity: LUCKYID_LOGIN_PROTECTION_CAPACITY,
            degraded: self.bans.len() + tracked >= LUCKYID_LOGIN_PROTECTION_CAPACITY,
            tracked,
            verification_capacity: LUCKYID_LOGIN_VERIFICATION_CAPACITY,
            verifying: self.verifying,
        }
    }
    fn list(&mut self, now: i64) -> Vec<LuckyIdBan> {
        self.cleanup(now);
        let mut out: Vec<LuckyIdBan> = self.bans.values().cloned().collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.network.cmp(&b.network)));
        out
    }
    fn clear(&mut self, network: &str) {
        if network.is_empty() {
            self.bans.clear();
            self.failures.clear();
            self.verifying = 0;
        } else {
            self.bans.remove(network);
            self.failures.remove(network);
        }
    }
    fn blocked(&mut self, network: &str, now: i64) -> bool {
        match self.bans.get(network) {
            Some(b) if now < b.expires_at => true,
            Some(_) => { self.bans.remove(network); false }
            None => false,
        }
    }
    fn failure(&mut self, network: &str, lp: &LuckyIdLoginProtection, now: i64) {
        if network.is_empty() || !lp.enabled { return; }
        let window = if lp.window_minutes > 0 { lp.window_minutes } else { 10 };
        let threshold = if lp.threshold > 0 { lp.threshold } else { 15 };
        let ban_minutes = if lp.ban_minutes > 0 { lp.ban_minutes } else { 15 };
        if self.failures.len() + self.bans.len() >= LUCKYID_LOGIN_PROTECTION_CAPACITY
            && !self.failures.contains_key(network) && !self.bans.contains_key(network)
        {
            return;
        }
        let cutoff = now - window * 60_000;
        let list = self.failures.entry(network.to_string()).or_default();
        list.retain(|t| *t > cutoff);
        list.push(now);
        let count = list.len() as i64;
        if count >= threshold {
            self.bans.insert(network.to_string(), LuckyIdBan {
                network: network.to_string(),
                count: count as usize,
                created_at: now,
                expires_at: now + ban_minutes * 60_000,
            });
            self.failures.remove(network);
        }
    }
}

pub struct LuckyIdManager {
    path: PathBuf,
    inner: Mutex<LuckyIdInner>,
}

struct LuckyIdInner {
    doc: LuckyIdDocument,
    logs: Vec<LuckyIdLogEntry>,
    protection: ProtectionStore,
}

fn now_millis() -> i64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn log_time() -> String {
    chrono::Local::now().format("%Y/%m/%d %H:%M:%S").to_string()
}

fn default_document() -> LuckyIdDocument {
    let subject_key = {
        let mut b = [0u8; 32];
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut b);
        base64::engine::general_purpose::STANDARD.encode(b)
    };
    let signing_key = generate_signing_key();
    LuckyIdDocument {
        security_config: LuckyIdSecurityConfig::default(),
        version: 1,
        // Official 3.10 fresh state reports 0/0 until a config is stored; defaults
        // are applied on load of a persisted document and during config validation.
        config: LuckyIdConfig {
            issuer: String::new(),
            web_rule_key: String::new(),
            web_sub_rule_key: String::new(),
            session_minutes: LUCKYID_DEFAULT_SESSION_MINUTES,
            access_token_minutes: LUCKYID_DEFAULT_ACCESS_TOKEN_MINUTES,
            passkey_profile_key: None,
            login_protection: LuckyIdLoginProtection::default_values(),
        },
        applications: Vec::new(),
        subject_key,
        signing_key,
    }
}

fn generate_signing_key() -> String {
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::RsaPrivateKey;
    let mut rng = rand::thread_rng();
    match RsaPrivateKey::new(&mut rng, 2048) {
        Ok(key) => match key.to_pkcs1_der() {
            Ok(der) => base64::engine::general_purpose::STANDARD.encode(der.as_bytes()),
            Err(_) => String::new(),
        },
        Err(_) => String::new(),
    }
}

impl LuckyIdManager {
    pub fn new(data_dir: &Path) -> Arc<Self> {
        let path = data_dir.join("lucky_luckyid.lkcf");
        let mut dirty = false;
        let mut doc = default_document();
        match std::fs::read(&path) {
            Ok(b) => match crate::ssl::decode_lkcf(&b) {
                Ok(plain) => match serde_json::from_slice::<LuckyIdDocument>(&plain) {
                    Ok(mut loaded) => {
                        if loaded.version == 0 { loaded.version = 1; dirty = true; }
                        let before = loaded.config.clone();
                        if loaded.config.session_minutes == 0 { loaded.config.session_minutes = LUCKYID_DEFAULT_SESSION_MINUTES; }
                        if loaded.config.access_token_minutes == 0 { loaded.config.access_token_minutes = LUCKYID_DEFAULT_ACCESS_TOKEN_MINUTES; }
                        loaded.config.login_protection.apply_defaults();
                        if before != loaded.config { dirty = true; }
                        if loaded.subject_key.is_empty() { loaded.subject_key = doc.subject_key.clone(); dirty = true; }
                        if loaded.signing_key.is_empty() { loaded.signing_key = doc.signing_key.clone(); dirty = true; }
                        doc = loaded;
                    }
                    Err(_) => { dirty = true; }
                },
                Err(_) => { dirty = true; }
            },
            Err(_) => { dirty = true; }
        }
        let mgr = Arc::new(Self {
            path,
            inner: Mutex::new(LuckyIdInner {
                doc,
                logs: Vec::new(),
                protection: ProtectionStore::new(),
            }),
        });
        {
            let mut inner = mgr.inner.lock();
            inner.logs.push(LuckyIdLogEntry {
                log_content: "LuckyID 已启动".into(),
                log_time: log_time(),
                show_time: false,
                level: "info".into(),
            });
            if dirty { let _ = Self::save_inner(&mgr.path, &inner.doc); }
        }
        mgr
    }

    fn save_inner(path: &Path, doc: &LuckyIdDocument) -> Result<(), String> {
        let mut b = serde_json::to_vec_pretty(doc).map_err(|e| e.to_string())?;
        b.push(b'\n');
        crate::ssl::write_lkcf_file(path, &b)
    }

    fn save_locked(path: &Path, inner: &LuckyIdInner) -> Result<(), String> {
        Self::save_inner(path, &inner.doc)
    }

    fn append_log(inner: &mut LuckyIdInner, content: String) {
        inner.logs.push(LuckyIdLogEntry {
            log_content: content,
            log_time: log_time(),
            show_time: false,
            level: "info".into(),
        });
        if inner.logs.len() > LUCKYID_MAX_LOGS {
            let drain = inner.logs.len() - LUCKYID_MAX_LOGS;
            inner.logs.drain(0..drain);
        }
    }

    pub fn has_usable_passkey_login(&self) -> bool {
        // Kept for LoginPageConfig callers; actual credential availability is
        // evaluated by NativePasskeyManager.
        let _ = self;
        false
    }

    // ---- login protection hooks used by admin login ----
    pub fn protection_config(&self) -> LuckyIdLoginProtection {
        self.inner.lock().doc.config.login_protection.clone()
    }

    pub fn login_network_for(&self, ip: &str) -> String {
        let lp = self.protection_config();
        protection_network(ip, lp.ban_ipv6_prefix)
    }

    pub fn login_ip_whitelisted(&self, ip: &str) -> bool {
        let lp = self.protection_config();
        whitelist_contains(&lp.whitelist, ip)
    }

    pub fn login_blocked(&self, ip: &str) -> bool {
        let lp = self.protection_config();
        if !lp.enabled || self.login_ip_whitelisted(ip) { return false; }
        let network = protection_network(ip, lp.ban_ipv6_prefix);
        let now = now_millis();
        self.inner.lock().protection.blocked(&network, now)
    }

    pub fn record_login_failure(&self, ip: &str) {
        let lp = self.protection_config();
        if !lp.enabled || self.login_ip_whitelisted(ip) { return; }
        let network = protection_network(ip, lp.ban_ipv6_prefix);
        let now = now_millis();
        self.inner.lock().protection.failure(&network, &lp, now);
    }

    pub fn clear_login_failure(&self, ip: &str) {
        let lp = self.protection_config();
        if !lp.enabled || self.login_ip_whitelisted(ip) { return; }
        let network = protection_network(ip, lp.ban_ipv6_prefix);
        let mut inner = self.inner.lock();
        inner.protection.failures.remove(&network);
    }
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------
fn valid_ip_or_cidr(line: &str) -> bool {
    if line.parse::<IpAddr>().is_ok() { return true; }
    if let Some((ip_s, prefix_s)) = line.split_once('/') {
        let Ok(ip) = ip_s.parse::<IpAddr>() else { return false; };
        let Ok(prefix) = prefix_s.parse::<u32>() else { return false; };
        return match ip {
            IpAddr::V4(_) => prefix <= 32,
            IpAddr::V6(_) => prefix <= 128,
        };
    }
    false
}

fn validate_whitelist(raw: &str) -> bool {
    for part in raw.split('\n') {
        let line = part.trim();
        if line.is_empty() { continue; }
        if !valid_ip_or_cidr(line) { return false; }
    }
    true
}

fn ip_in_cidr(ip: IpAddr, base: IpAddr, prefix: u32) -> bool {
    match (ip, base) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let bits = prefix.min(32);
            if bits == 0 { return true; }
            let mask = u32::MAX << (32 - bits);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let bits = prefix.min(128);
            if bits == 0 { return true; }
            let mask = u128::MAX << (128 - bits);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn whitelist_contains(whitelist: &str, ip_raw: &str) -> bool {
    let Ok(ip) = ip_raw.trim().parse::<IpAddr>() else { return false; };
    for part in whitelist.split('\n') {
        let line = part.trim();
        if line.is_empty() { continue; }
        if let Ok(single) = line.parse::<IpAddr>() {
            if single == ip { return true; }
        } else if let Some((base_s, prefix_s)) = line.split_once('/') {
            if let (Ok(base), Ok(prefix)) = (base_s.parse::<IpAddr>(), prefix_s.parse::<u32>()) {
                if ip_in_cidr(ip, base, prefix) { return true; }
            }
        }
    }
    false
}

fn protection_network(ip_raw: &str, ipv6_prefix: i64) -> String {
    let raw = ip_raw.trim();
    let Ok(ip) = raw.parse::<IpAddr>() else { return raw.to_string(); };
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let prefix = if !(1..=128).contains(&ipv6_prefix) { 128 } else { ipv6_prefix as u32 };
            let bits = u128::from(v6);
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            let masked = bits & mask;
            format!("{}/{}", std::net::Ipv6Addr::from(masked), prefix)
        }
    }
}

fn validate_login_protection(lp: &LuckyIdLoginProtection) -> bool {
    if !(1..=1440).contains(&lp.window_minutes) { return false; }
    if !(10..=1000).contains(&lp.threshold) { return false; }
    if !(1..=10080).contains(&lp.ban_minutes) { return false; }
    if !(1..=128).contains(&lp.rate_ipv6_prefix) { return false; }
    if !(1..=128).contains(&lp.ban_ipv6_prefix) { return false; }
    if !(1..=4096).contains(&lp.authorize_requests) { return false; }
    if !(1..=128).contains(&lp.max_pending) { return false; }
    if !validate_whitelist(&lp.whitelist) { return false; }
    true
}

fn normalize_issuer(raw: &str) -> Result<String, ()> {
    if raw.is_empty() { return Ok(String::new()); }
    if raw.len() > LUCKYID_MAX_URLLENGTH || raw.trim() != raw { return Err(()); }
    if raw.contains('?') || raw.contains('#') { return Err(()); }
    let norm = raw.strip_suffix('/').unwrap_or(raw).to_string();
    if norm.ends_with('/') { return Err(()); }
    let Ok(u) = url::Url::parse(&norm) else { return Err(()); };
    if u.scheme() != "https" || u.host_str().unwrap_or("").is_empty()
        || !u.username().is_empty() || u.password().is_some()
        || u.query().is_some() || u.fragment().is_some()
        || u.path() != "/"
    {
        return Err(());
    }
    // Ensure there is no explicit path or trailing slash in the normalized text.
    let after = norm.strip_prefix("https://").ok_or(())?;
    if after.is_empty() || after.contains('/') { return Err(()); }
    Ok(norm)
}

fn validate_https_url(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > LUCKYID_MAX_URLLENGTH || raw.trim() != raw { return false; }
    if raw.contains('#') { return false; }
    let Ok(u) = url::Url::parse(raw) else { return false; };
    if u.scheme() != "https" { return false; }
    if u.host_str().unwrap_or("").is_empty() { return false; }
    if !u.username().is_empty() || u.password().is_some() { return false; }
    if u.fragment().is_some() { return false; }
    true
}

fn validate_scopes(scopes: &[String]) -> bool {
    if scopes.is_empty() { return false; }
    let mut seen = std::collections::HashSet::new();
    let mut has_openid = false;
    for s in scopes {
        if s != "openid" && s != "profile" && s != "email" { return false; }
        if !seen.insert(s.as_str()) { return false; }
        if s == "openid" { has_openid = true; }
    }
    has_openid
}

fn valid_channel_policies(map: &serde_json::Map<String, Value>) -> bool {
    for (k, v) in map {
        let Some(val) = v.as_str() else { return false; };
        match k.as_str() {
            "local" => if val != "none" && val != "skip" { return false; },
            "github" | "google" | "qq" | "weibo" | "oidc" | "nativePasskeyBridge" =>
                if val != "none" && val != "source" && val != "local" && val != "skip" { return false; },
            _ => return false,
        }
    }
    true
}

fn validate_redirects(list: Option<&Vec<String>>, allow_empty: bool) -> bool {
    let Some(list) = list else { return allow_empty; };
    if list.is_empty() { return allow_empty; }
    let mut seen = std::collections::HashSet::new();
    for raw in list {
        if !validate_https_url(raw) { return false; }
        if !seen.insert(raw.as_str()) { return false; }
    }
    true
}

impl LuckyIdApplication {
    fn validate(&self) -> String {
        let name = self.name.trim();
        if name.is_empty() || self.name.chars().count() > 128 { return ERR_INVALID_APP_NAME.into(); }
        if !validate_redirects(self.redirect_uris.as_ref(), false) { return ERR_INVALID_REDIRECT.into(); }
        if !validate_redirects(self.post_logout_redirect_uris.as_ref(), true) { return ERR_INVALID_REDIRECT.into(); }
        if !self.icon_url.is_empty() && !validate_https_url(&self.icon_url) { return ERR_INVALID_ICON.into(); }
        if self.token_endpoint_auth_method != "client_secret_basic" && self.token_endpoint_auth_method != "client_secret_post" {
            return ERR_INVALID_AUTH_METHOD.into();
        }
        if let Some(map) = &self.channel_policies {
            if !valid_channel_policies(map) { return ERR_INVALID_CHANNEL_POLICY.into(); }
        }
        let users = self.users.as_deref().unwrap_or(&[]);
        if users.len() > LUCKYID_MAX_USERS { return ERR_TOO_MANY_USERS.into(); }
        let mut seen = std::collections::HashSet::new();
        for u in users {
            if !matches!(u.source.as_str(), "securitygroups" | "thirdPartyAuthManager" | "nativepasskey")
                || u.key.trim().is_empty()
            {
                return ERR_INVALID_IDENTITY.into();
            }
            if !seen.insert(format!("{}\0{}", u.source, u.key)) {
                return ERR_INVALID_IDENTITY.into();
            }
        }
        let scopes = self.scopes.as_deref().unwrap_or(&[]);
        if !validate_scopes(scopes) { return ERR_INVALID_SCOPE.into(); }
        String::new()
    }
    fn validate_all(&self) -> String {
        if self.access_token_minutes < 0 || self.access_token_minutes > 1440 {
            return ERR_INVALID_ACCESS_TOKEN.into();
        }
        self.validate()
    }
    fn clone_public(&self, state_view: bool) -> LuckyIdApplication {
        let mut out = self.clone();
        out.secret_hash.clear();
        if state_view {
            if out.redirect_uris.is_none() { out.redirect_uris = Some(Vec::new()); }
            if out.post_logout_redirect_uris.is_none() { out.post_logout_redirect_uris = Some(Vec::new()); }
            if out.users.is_none() { out.users = Some(Vec::new()); }
            if out.scopes.is_none() { out.scopes = Some(Vec::new()); }
            if let Some(map) = out.channel_policies.as_mut() {
                for v in map.values_mut() {
                    if v.as_str() == Some("skip") { *v = Value::String("none".into()); }
                }
                if map.is_empty() { out.channel_policies = None; }
            }
            if !out.validate_all().is_empty() { out.configuration_error = true; }
        } else {
            out.configuration_error = false;
        }
        out
    }
    fn normalize_stored(&mut self) {
        if let Some(map) = self.channel_policies.as_mut() {
            for v in map.values_mut() {
                if v.as_str() == Some("skip") { *v = Value::String("none".into()); }
            }
            if map.is_empty() { self.channel_policies = None; }
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------
fn plain_404() -> Response {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from("Are you ok？\n"))
        .unwrap()
}

fn err_json(code: &str) -> Response {
    Json(json!({"msg": code, "ret": -2})).into_response()
}

fn ok_json(v: Value) -> Response { Json(v).into_response() }

fn parse_json_body(raw: &[u8]) -> Result<Value, ()> {
    if raw.iter().all(|b| b.is_ascii_whitespace()) { return Err(()); }
    serde_json::from_slice::<Value>(raw).map_err(|_| ())
}

fn parse_string_field(m: &serde_json::Map<String, Value>, key: &str) -> Result<String, ()> {
    match m.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(()),
    }
}

fn parse_i64_field_lenient(m: &serde_json::Map<String, Value>, key: &str) -> Result<i64, ()> {
    match m.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(v) => v.as_i64().ok_or(()),
    }
}

fn parse_config_request(raw: &[u8], existing_access: i64) -> Result<LuckyIdConfig, ()> {
    let v = parse_json_body(raw)?;
    let Some(m) = v.as_object() else { return Err(()); };
    let issuer = parse_string_field(m, "issuer")?;
    let web_rule_key = parse_string_field(m, "webRuleKey")?;
    let web_sub_rule_key = parse_string_field(m, "webSubRuleKey")?;
    let passkey_profile_key = {
        let s = parse_string_field(m, "passkeyProfileKey")?;
        if s.is_empty() { None } else { Some(s) }
    };
    let session_minutes = parse_i64_field_lenient(m, "sessionMinutes")?;
    let access_token_minutes = match m.get("accessTokenMinutes") {
        None | Some(Value::Null) => {
            if existing_access == 0 { LUCKYID_DEFAULT_ACCESS_TOKEN_MINUTES } else { existing_access }
        }
        Some(v) => v.as_i64().ok_or(())?,
    };
    let mut lp = LuckyIdLoginProtection::default();
    match m.get("loginProtection") {
        None | Some(Value::Null) => {}
        Some(Value::Object(lm)) => {
            if let Some(v) = lm.get("enabled") {
                if !v.is_null() { lp.enabled = v.as_bool().ok_or(())?; }
            }
            for (key, target) in [
                ("windowMinutes", &mut lp.window_minutes as *mut i64),
                ("threshold", &mut lp.threshold as *mut i64),
                ("banMinutes", &mut lp.ban_minutes as *mut i64),
                ("rateIPv6Prefix", &mut lp.rate_ipv6_prefix as *mut i64),
                ("banIPv6Prefix", &mut lp.ban_ipv6_prefix as *mut i64),
                ("authorizeRequests", &mut lp.authorize_requests as *mut i64),
                ("maxPending", &mut lp.max_pending as *mut i64),
            ] {
                unsafe {
                    *target = parse_i64_field_lenient(lm, key)?;
                }
            }
            lp.whitelist = parse_string_field(lm, "whitelist")?;
        }
        Some(_) => return Err(()),
    }
    lp.apply_defaults();
    Ok(LuckyIdConfig {
        issuer,
        web_rule_key,
        web_sub_rule_key,
        session_minutes,
        access_token_minutes,
        passkey_profile_key,
        login_protection: lp,
    })
}

fn validate_config(cfg: &LuckyIdConfig) -> String {
    if cfg.session_minutes < 5 || cfg.session_minutes > 1440 { return ERR_INVALID_SESSION.into(); }
    if cfg.access_token_minutes < 1 || cfg.access_token_minutes > 1440 { return ERR_INVALID_ACCESS_TOKEN.into(); }
    if !validate_login_protection(&cfg.login_protection) { return ERR_INVALID_LOGIN_PROTECT.into(); }
    if normalize_issuer(&cfg.issuer).is_err() { return ERR_INVALID_ISSUER.into(); }
    if cfg.web_rule_key.is_empty() || cfg.web_sub_rule_key.is_empty() { return ERR_ENTRY_REQUIRED.into(); }
    String::new()
}

fn valid_entry_domain(raw: &str) -> bool {
    if raw.is_empty() || raw.trim() != raw || raw.chars().any(|c| c.is_whitespace()) { return false; }
    if let Some(rest) = raw.strip_prefix("https://") {
        let Ok(u) = url::Url::parse(raw) else { return false; };
        if u.host_str().unwrap_or("").is_empty() { return false; }
        if !u.username().is_empty() || u.password().is_some() { return false; }
        if u.query().is_some() || u.fragment().is_some() { return false; }
        if rest.is_empty() { return false; }
        if u.path() != "" && u.path() != "/" { return false; }
        return true;
    }
    if raw.contains('/') || raw.contains('?') || raw.contains('#') { return false; }
    if raw.starts_with('[') {
        if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            return inner.parse::<IpAddr>().is_ok();
        }
        let Some(close) = raw.find(']') else { return false; };
        if raw.as_bytes().get(close + 1) != Some(&b':') { return false; }
        let host = &raw[1..close];
        let port = &raw[close + 2..];
        return host.parse::<IpAddr>().is_ok() && valid_port(port);
    }
    let colons = raw.chars().filter(|c| *c == ':').count();
    if colons > 1 { return false; }
    if colons == 1 {
        let Some((host, port)) = raw.split_once(':') else { return false; };
        return !host.is_empty() && valid_port(port);
    }
    true
}

fn valid_port(port: &str) -> bool {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) { return false; }
    matches!(port.parse::<u32>(), Ok(1..=65535))
}

fn secret_hash(secret: &str) -> String {
    let hash = crate::bcrypt::hash_password_bcrypt(secret);
    base64::engine::general_purpose::STANDARD.encode(hash.as_bytes())
}

fn verify_secret(encoded_hash: &str, secret: &str) -> bool {
    if encoded_hash.is_empty() || secret.is_empty() { return false; }
    if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(encoded_hash) {
        if let Ok(s) = String::from_utf8(raw) {
            if crate::bcrypt::verify_password_bcrypt(&s, secret) { return true; }
        }
    }
    if encoded_hash.starts_with("$2") {
        return crate::bcrypt::verify_password_bcrypt(encoded_hash, secret);
    }
    false
}

fn generate_url_token() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn parse_application(raw: &[u8]) -> Result<LuckyIdApplication, ()> {
    if raw.iter().all(|b| b.is_ascii_whitespace()) { return Err(()); }
    serde_json::from_slice::<LuckyIdApplication>(raw).map_err(|_| ())
}

fn public_state_apps(inner: &LuckyIdInner) -> Vec<LuckyIdApplication> {
    inner.doc.applications.iter().map(|a| a.clone_public(true)).collect()
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------
pub async fn dispatch(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let method = req.method().clone();
    // Router::nest strips the matched prefix from req.uri(); use OriginalUri so
    // /api/luckyid and /lucky/api/luckyid compatibility can be distinguished.
    let path = req.extensions().get::<axum::extract::OriginalUri>()
        .map(|o| o.0.path().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let query = req.uri().query().unwrap_or("").to_string();
    let body = match axum::body::to_bytes(req.into_body(), 8 << 20).await {
        Ok(b) => b,
        Err(_) => return err_json(ERR_INVALID_CONFIGURATION),
    };
    let p_owned;
    let p: &str = if let Some(r) = path.strip_prefix("/lucky/") {
        p_owned = format!("/{}", r);
        &p_owned
    } else {
        &path
    };
    let rest = if let Some(r) = p.strip_prefix("/api/luckyid") {
        r
    } else if let Some(r) = p.strip_prefix("/luckyid") {
        r
    } else {
        ""
    };
    let state_mgr = state.luckyid.clone();
    // Compatibility surface: /lucky/api/luckyid (SPA-prefixed root) answers a
    // benign JSON status while the canonical /api/luckyid root stays 404.
    if path.starts_with("/lucky/api/luckyid") && rest.trim_matches('/').is_empty() {
        return ok_json(json!({"available": true, "ret": 0}));
    }
    handle_luckyid(&state_mgr, &method, rest, &query, &body)
}

fn handle_luckyid(mgr: &Arc<LuckyIdManager>, method: &Method, rest_raw: &str, query: &str, body: &[u8]) -> Response {
    let rest = rest_raw.trim_end_matches('/');
    let rest = if rest.is_empty() && rest_raw == "/" { "" } else { rest };
    match rest {
        "" => plain_404(),
        "/state" => {
            if method != Method::GET { return plain_404(); }
            let inner = mgr.inner.lock();
            let apps = public_state_apps(&inner);
            let cfg = inner.doc.config.clone();
            let entry_error = if cfg.web_rule_key.is_empty() && cfg.web_sub_rule_key.is_empty() {
                String::new()
            } else if cfg.web_rule_key.is_empty() || cfg.web_sub_rule_key.is_empty() {
                ERR_ENTRY_REQUIRED.to_string()
            } else {
                "LuckyIDEntryUnavailable".to_string()
            };
            ok_json(json!({
                "applications": apps,
                "config": cfg,
                "entryError": entry_error,
                "policyChannels": [
                    {"provider": "github", "source": "thirdPartyAuthManager"},
                    {"provider": "google", "source": "thirdPartyAuthManager"},
                    {"provider": "qq", "source": "thirdPartyAuthManager"},
                    {"provider": "weibo", "source": "thirdPartyAuthManager"},
                    {"provider": "oidc", "source": "thirdPartyAuthManager"},
                    {"provider": "nativePasskeyBridge", "source": "nativepasskey"},
                    {"provider": "local", "source": "securitygroups"}
                ],
                "ret": 0,
                "running": true,
                "sources": {"nativepasskey": true, "securitygroups": true, "thirdPartyAuthManager": true},
                "users": []
            }))
        }
        "/entries" => match *method {
            Method::GET => ok_json(json!({"available": true, "entries": [], "ret": 0, "rules": []})),
            Method::POST => {
                let v = match parse_json_body(body) { Ok(v) => v, Err(_) => return err_json(ERR_ENTRY_INVALID) };
                let Some(obj) = v.as_object() else { return err_json(ERR_ENTRY_INVALID); };
                let domain = match obj.get("domain").and_then(|v| v.as_str()) { Some(s) => s, None => return err_json(ERR_ENTRY_INVALID) };
                if !valid_entry_domain(domain) { return err_json(ERR_ENTRY_INVALID); }
                let rule_key = obj.get("ruleKey").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                let _sub = obj.get("subRuleKey").and_then(|v| v.as_str()).unwrap_or("");
                err_json(&format!("WebServiceRuleNotFound [{rule_key}]"))
            }
            _ => plain_404(),
        },
        "/config" => {
            if method != Method::PUT { return plain_404(); }
            let existing_access = mgr.inner.lock().doc.config.access_token_minutes;
            let mut cfg = match parse_config_request(body, existing_access) {
                Ok(c) => c,
                Err(_) => return err_json(ERR_INVALID_CONFIGURATION),
            };
            if let Ok(norm) = normalize_issuer(&cfg.issuer) { cfg.issuer = norm; }
            let code = validate_config(&cfg);
            if !code.is_empty() { return err_json(&code); }
            let mut inner = mgr.inner.lock();
            let old = inner.doc.config.clone();
            inner.doc.config = cfg;
            if let Err(_) = LuckyIdManager::save_locked(&mgr.path, &inner) {
                inner.doc.config = old;
                return err_json(ERR_UNAVAILABLE);
            }
            LuckyIdManager::append_log(&mut inner, "LuckyID 服务配置已保存".into());
            ok_json(json!({"ret": 0}))
        }
        "/applications" => {
            if method != Method::POST { return plain_404(); }
            handle_create_application(mgr, body)
        }
        "/sessions" => match *method {
            Method::GET => ok_json(json!({"ret": 0, "sessions": []})),
            Method::DELETE => ok_json(json!({"ret": 0})),
            _ => plain_404(),
        },
        "/login-bans" => match *method {
            Method::GET => {
                let now = now_millis();
                let mut inner = mgr.inner.lock();
                let bans = inner.protection.list(now);
                let status = inner.protection.status(now);
                ok_json(json!({"bans": bans, "protectionStatus": status, "ret": 0}))
            }
            Method::DELETE => {
                let network = url::form_urlencoded::parse(query.as_bytes())
                    .find(|(k, _)| k == "network").map(|(_, v)| v.into_owned()).unwrap_or_default();
                mgr.inner.lock().protection.clear(&network);
                ok_json(json!({"ret": 0}))
            }
            _ => plain_404(),
        },
        "/passkey-profiles" => {
            if method != Method::GET { return plain_404(); }
            ok_json(json!({"available": true, "profiles": [], "ret": 0}))
        }
        "/logs" => {
            if method != Method::GET { return plain_404(); }
            let logs = mgr.inner.lock().logs.clone();
            ok_json(json!({"logs": logs, "ret": 0}))
        }
        _ => {
            if let Some(rest) = rest.strip_prefix("/applications/") {
                if rest.is_empty() || rest.contains('/') && !rest.ends_with("/secret") && !rest.ends_with("/web-callback") {
                    return plain_404();
                }
                if let Some(id) = rest.strip_suffix("/secret") {
                    if !id.is_empty() && !id.contains('/') && method == Method::POST {
                        return handle_reset_secret(mgr, id);
                    }
                    return plain_404();
                }
                if let Some(id) = rest.strip_suffix("/web-callback") {
                    if !id.is_empty() && !id.contains('/') && method == Method::POST {
                        return handle_web_callback(mgr, id, body);
                    }
                    return plain_404();
                }
                if !rest.contains('/') {
                    return match *method {
                        Method::PUT => handle_update_application(mgr, rest, body),
                        Method::DELETE => handle_delete_application(mgr, rest),
                        _ => plain_404(),
                    };
                }
                return plain_404();
            }
            if let Some(rest) = rest.strip_prefix("/sessions/") {
                if rest.is_empty() || rest.contains('/') || method != Method::DELETE { return plain_404(); }
                if rest.len() != 64 || !rest.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return (StatusCode::BAD_REQUEST, Json(json!({"msg": "invalid session ID", "ret": 1}))).into_response();
                }
                return ok_json(json!({"ret": 0}));
            }
            plain_404()
        }
    }
}

fn handle_create_application(mgr: &Arc<LuckyIdManager>, body: &[u8]) -> Response {
    let mut app = match parse_application(body) {
        Ok(a) => a,
        Err(_) => return err_json(ERR_INVALID_APPLICATION),
    };
    app.id.clear();
    app.client_id.clear();
    app.secret_hash.clear();
    app.configuration_error = false;
    let code = app.validate_all();
    if !code.is_empty() { return err_json(&code); }
    let mut inner = mgr.inner.lock();
    if inner.doc.applications.len() >= LUCKYID_MAX_APPLICATIONS {
        return err_json(ERR_TOO_MANY_APPS);
    }
    let id = generate_url_token();
    app.id = id.clone();
    app.client_id = id;
    let secret = generate_url_token();
    app.secret_hash = secret_hash(&secret);
    let resp_app = app.clone_public(false);
    let mut stored = app.clone();
    stored.normalize_stored();
    let name = stored.name.clone();
    inner.doc.applications.push(stored);
    if LuckyIdManager::save_locked(&mgr.path, &inner).is_err() {
        inner.doc.applications.pop();
        return err_json(ERR_UNAVAILABLE);
    }
    LuckyIdManager::append_log(&mut inner, format!("已创建应用：{name}"));
    ok_json(json!({"application": resp_app, "clientSecret": secret, "ret": 0}))
}

fn handle_update_application(mgr: &Arc<LuckyIdManager>, id: &str, body: &[u8]) -> Response {
    let exists = mgr.inner.lock().doc.applications.iter().any(|a| a.id == id);
    if !exists { return err_json(ERR_APPLICATION_NOT_FOUND); }
    let mut app = match parse_application(body) {
        Ok(a) => a,
        Err(_) => return err_json(ERR_INVALID_APPLICATION),
    };
    let code = app.validate_all();
    if !code.is_empty() { return err_json(&code); }
    let mut inner = mgr.inner.lock();
    let Some(idx) = inner.doc.applications.iter().position(|a| a.id == id) else {
        return err_json(ERR_APPLICATION_NOT_FOUND);
    };
    let existing = inner.doc.applications[idx].clone();
    app.id = existing.id;
    app.client_id = existing.client_id;
    app.secret_hash = existing.secret_hash;
    app.configuration_error = false;
    let resp_app = app.clone_public(false);
    let mut stored = app.clone();
    stored.normalize_stored();
    let name = stored.name.clone();
    let old = inner.doc.applications[idx].clone();
    inner.doc.applications[idx] = stored;
    if LuckyIdManager::save_locked(&mgr.path, &inner).is_err() {
        inner.doc.applications[idx] = old;
        return err_json(ERR_UNAVAILABLE);
    }
    LuckyIdManager::append_log(&mut inner, format!("已更新应用：{name}"));
    ok_json(json!({"application": resp_app, "ret": 0}))
}

fn handle_delete_application(mgr: &Arc<LuckyIdManager>, id: &str) -> Response {
    let mut inner = mgr.inner.lock();
    let Some(idx) = inner.doc.applications.iter().position(|a| a.id == id) else {
        return err_json(ERR_APPLICATION_NOT_FOUND);
    };
    let name = inner.doc.applications[idx].name.clone();
    let old = inner.doc.applications.clone();
    inner.doc.applications.remove(idx);
    if LuckyIdManager::save_locked(&mgr.path, &inner).is_err() {
        inner.doc.applications = old;
        return err_json(ERR_UNAVAILABLE);
    }
    LuckyIdManager::append_log(&mut inner, format!("已删除应用：{name}"));
    ok_json(json!({"ret": 0}))
}

fn handle_reset_secret(mgr: &Arc<LuckyIdManager>, id: &str) -> Response {
    let mut inner = mgr.inner.lock();
    let Some(idx) = inner.doc.applications.iter().position(|a| a.id == id) else {
        return err_json(ERR_APPLICATION_NOT_FOUND);
    };
    let secret = generate_url_token();
    let old_hash = inner.doc.applications[idx].secret_hash.clone();
    inner.doc.applications[idx].secret_hash = secret_hash(&secret);
    let name = inner.doc.applications[idx].name.clone();
    if LuckyIdManager::save_locked(&mgr.path, &inner).is_err() {
        inner.doc.applications[idx].secret_hash = old_hash;
        return err_json(ERR_UNAVAILABLE);
    }
    LuckyIdManager::append_log(&mut inner, format!("已重置客户端密钥：{name}"));
    ok_json(json!({"clientSecret": secret, "ret": 0}))
}

fn handle_web_callback(mgr: &Arc<LuckyIdManager>, id: &str, body: &[u8]) -> Response {
    let v = match parse_json_body(body) { Ok(v) => v, Err(_) => return err_json(ERR_ENTRY_INVALID) };
    let Some(obj) = v.as_object() else { return err_json(ERR_ENTRY_INVALID); };
    let rule_key = obj.get("ruleKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let redirect_uri = obj.get("redirectUri").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let client_secret = obj.get("clientSecret").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if rule_key.is_empty() || redirect_uri.is_empty() { return err_json(ERR_ENTRY_INVALID); }
    let app = {
        let inner = mgr.inner.lock();
        inner.doc.applications.iter().find(|a| a.id == id).cloned()
    };
    let Some(app) = app else { return err_json(ERR_APPLICATION_NOT_FOUND); };
    let redirect_ok = app.redirect_uris.as_deref().map(|l| l.iter().any(|r| r == &redirect_uri)).unwrap_or(false);
    if !validate_https_url(&redirect_uri) || !redirect_ok || !verify_secret(&app.secret_hash, &client_secret) {
        return err_json(ERR_INVALID_APPLICATION);
    }
    err_json(&format!("WebServiceRuleNotFound [{}]", rule_key.trim()))
}

// ---------------------------------------------------------------------------
// Login ban enforcement integration helper
// ---------------------------------------------------------------------------
pub fn extract_client_ip(headers: &axum::http::HeaderMap, req_ext: Option<&axum::extract::ConnectInfo<std::net::SocketAddr>>) -> String {
    if let Some(v) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = v.split(',').next() {
            let ip = first.trim();
            if !ip.is_empty() { return ip.to_string(); }
        }
    }
    if let Some(v) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let ip = v.trim();
        if !ip.is_empty() { return ip.to_string(); }
    }
    if let Some(ci) = req_ext {
        return ci.0.ip().to_string();
    }
    "127.0.0.1".to_string()
}
