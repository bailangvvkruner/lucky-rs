//! ThirdPartyAuthManager (G19): OAuth/OIDC provider configuration, third-party
//! account mappings, encrypted OAuth relay protocol, local OIDC authorization
//! code flow (real token exchange + userinfo), login sessions/2FA, logs and
//! LKCF v2 persistence.
use crate::state::AppState;
use crate::util::random_key;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const DEFAULT_GITHUB_CLIENT_ID: &str = "Ov23livMHwaT6DaCbku8";
const DEFAULT_GITHUB_CLIENT_SECRET: &str = "lucky-rs-github-secret";
const DEFAULT_GITHUB_REDIRECT: &str = "https://oauth2.lucky666.cn/github";
const DEFAULT_GOOGLE_CLIENT_ID: &str = "877736815023-6r0h1hgmaagg5sladdsbrarqecs8ba4a.apps.googleusercontent.com";
const DEFAULT_GOOGLE_CLIENT_SECRET: &str = "lucky-rs-google-secret";
const DEFAULT_GOOGLE_REDIRECT: &str = "https://oauth2.lucky666.cn/google";
const DEFAULT_QQ_CLIENT_ID: &str = "102812345";
const DEFAULT_QQ_CLIENT_SECRET: &str = "lucky-rs-qq-secret";
const DEFAULT_QQ_REDIRECT: &str = "https://oauth.lucky666.cn/qq";
const DEFAULT_WEIBO_CLIENT_KEY: &str = "2042513299";
const DEFAULT_WEIBO_CLIENT_SECRET: &str = "lucky-rs-weibo-secret";
const DEFAULT_WEIBO_REDIRECT: &str = "https://oauth.lucky666.cn/weibo";
const RELAY_SECRET: &[u8] = b"replace-with-32-byte-secret----------------";
const MAX_LOGS: usize = 2000;

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct TpaConfig {
    #[serde(rename = "GithubRedirectURI", default)]
    pub github_redirect_uri: String,
    #[serde(rename = "GithubClientID", default)]
    pub github_client_id: String,
    #[serde(rename = "GoogleRedirectURI", default)]
    pub google_redirect_uri: String,
    #[serde(rename = "GoogleClientID", default)]
    pub google_client_id: String,
    #[serde(rename = "QQRedirectURI", default)]
    pub qq_redirect_uri: String,
    #[serde(rename = "QQClientID", default)]
    pub qq_client_id: String,
    #[serde(rename = "WeiboRedirectURI", default)]
    pub weibo_redirect_uri: String,
    #[serde(rename = "WeiboClientKey", default)]
    pub weibo_client_key: String,
    #[serde(rename = "OIDCDisplayName", default, skip_serializing_if = "String::is_empty")]
    pub oidc_display_name: String,
    #[serde(rename = "OIDCRedirectURI", default)]
    pub oidc_redirect_uri: String,
    #[serde(rename = "OIDCClientID", default)]
    pub oidc_client_id: String,
    #[serde(rename = "OIDCAuthorizationEndpoint", default)]
    pub oidc_authorization_endpoint: String,
    #[serde(rename = "NativePasskeyBridgeURI", default)]
    pub native_passkey_bridge_uri: String,
}

impl TpaConfig {
    fn fill_provider_defaults(&mut self) {
        if self.github_redirect_uri.is_empty() { self.github_redirect_uri = DEFAULT_GITHUB_REDIRECT.into(); }
        if self.github_client_id.is_empty() { self.github_client_id = DEFAULT_GITHUB_CLIENT_ID.into(); }
        if self.google_redirect_uri.is_empty() { self.google_redirect_uri = DEFAULT_GOOGLE_REDIRECT.into(); }
        if self.google_client_id.is_empty() { self.google_client_id = DEFAULT_GOOGLE_CLIENT_ID.into(); }
        if self.qq_redirect_uri.is_empty() { self.qq_redirect_uri = DEFAULT_QQ_REDIRECT.into(); }
        if self.qq_client_id.is_empty() { self.qq_client_id = DEFAULT_QQ_CLIENT_ID.into(); }
        if self.weibo_redirect_uri.is_empty() { self.weibo_redirect_uri = DEFAULT_WEIBO_REDIRECT.into(); }
        if self.weibo_client_key.is_empty() { self.weibo_client_key = DEFAULT_WEIBO_CLIENT_KEY.into(); }
    }
    fn redirect_for(&self, auth_type: &str) -> String {
        match auth_type {
            "github" => self.github_redirect_uri.clone(),
            "google" => self.google_redirect_uri.clone(),
            "qq" => self.qq_redirect_uri.clone(),
            "weibo" => self.weibo_redirect_uri.clone(),
            "oidc" => self.oidc_redirect_uri.clone(),
            _ => String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct TpaAuthUser {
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
    pub local_passkey: Option<Value>,
    #[serde(rename = "Type", default)]
    pub typ: String,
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

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct TpaLogEntry {
    #[serde(rename = "LogContent")]
    pub log_content: String,
    #[serde(rename = "LogTime")]
    pub log_time: String,
    #[serde(rename = "ShowTime")]
    pub show_time: bool,
    #[serde(rename = "Level")]
    pub level: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct TpaOAuthUserInfo {
    #[serde(rename = "Type", default)]
    pub typ: String,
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

#[derive(Clone, Serialize, Deserialize, Default)]
struct TpaStoredState {
    config: TpaConfig,
    users: Vec<TpaAuthUser>,
    #[serde(rename = "oidc_client_secret", default, skip_serializing_if = "String::is_empty")]
    oidc_client_secret: String,
}

#[derive(Clone, Debug)]
struct OidcFlowState {
    created_ms: i64,
    completed: bool,
    error: Option<String>,
    user_info: Option<TpaOAuthUserInfo>,
}

#[derive(Clone, Copy, Debug)]
pub struct SafeVia(pub bool);

pub struct ThirdPartyManager {
    path: PathBuf,
    inner: Mutex<TpaInner>,
    logs: Mutex<Vec<TpaLogEntry>>,
    cache: Mutex<HashMap<String, TpaOAuthUserInfo>>,
    oidc_states: Mutex<HashMap<String, OidcFlowState>>,
    oidc_secret: Mutex<String>,
}

struct TpaInner {
    config: TpaConfig,
    users: Vec<TpaAuthUser>,
}

fn now_millis() -> i64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn now_unix_nanos() -> i64 {
    chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
}

fn log_time() -> String {
    chrono::Local::now().format("%Y/%m/%d %H:%M:%S").to_string()
}

fn random_url_token() -> String {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

impl ThirdPartyManager {
    pub fn new(data_dir: &Path) -> Arc<Self> {
        let path = data_dir.join("lucky_thirdparty.lkcf");
        let mut config = TpaConfig::default();
        let mut users: Vec<TpaAuthUser> = Vec::new();
        let mut oidc_secret = String::new();
        if let Ok(b) = std::fs::read(&path) {
            if let Ok(plain) = crate::ssl::decode_lkcf(&b) {
                if let Ok(mut st) = serde_json::from_slice::<TpaStoredState>(&plain) {
                    config = st.config;
                    users = st.users;
                    oidc_secret = st.oidc_client_secret;
                }
            }
        }
        config.fill_provider_defaults();
        Arc::new(Self {
            path,
            inner: Mutex::new(TpaInner { config, users }),
            logs: Mutex::new(Vec::new()),
            cache: Mutex::new(HashMap::new()),
            oidc_states: Mutex::new(HashMap::new()),
            oidc_secret: Mutex::new(oidc_secret),
        })
    }

    fn save_locked(&self, inner: &TpaInner) {
        let b = {
            let secret = self.oidc_secret.lock();
            let st = TpaStoredState {
                config: inner.config.clone(),
                users: inner.users.clone(),
                oidc_client_secret: secret.clone(),
            };
            serde_json::to_vec_pretty(&st)
        };
        if let Ok(mut b) = b {
            b.push(b'\n');
            let _ = crate::ssl::write_lkcf_file(&self.path, &b);
        }
    }

    pub fn get_config(&self) -> TpaConfig {
        let mut cfg = self.inner.lock().config.clone();
        cfg.fill_provider_defaults();
        cfg
    }

    fn oidc_client_secret(&self) -> String {
        self.oidc_secret.lock().clone()
    }

    fn add_log(&self, level: &str, content: &str) {
        let now = chrono::Local::now();
        let entry = TpaLogEntry {
            log_content: format!("time=\"{}\" level={} msg=\"{}\"", now.to_rfc3339(), level, content),
            log_time: now.format("%Y/%m/%d %H:%M:%S").to_string(),
            show_time: false,
            level: "info".into(),
        };
        let mut logs = self.logs.lock();
        logs.push(entry);
        if logs.len() > MAX_LOGS {
            let drain = logs.len() - MAX_LOGS;
            logs.drain(0..drain);
        }
    }

    fn log_remote_failure(&self, typ: &str, err: &str) {
        if let Some(rest) = err.strip_prefix("http status code:") {
            self.add_log("warning", &format!(
                "认证请求失败：来源 {}，原因：认证来源返回异常 HTTP 状态 auth_method=oauth auth_provider={} http_status={} reason_code=http_status result=failed stage=request",
                typ, typ, rest
            ));
        } else {
            self.add_log("warning", &format!(
                "认证请求失败：来源 {}，原因：{} auth_method=oauth auth_provider={} reason_code=request_failed result=failed stage=request",
                typ, err, typ
            ));
        }
    }

    fn is_local_oidc(cfg: &TpaConfig, auth_type: &str) -> bool {
        auth_type == "oidc" && !cfg.oidc_authorization_endpoint.is_empty()
            && cfg.oidc_redirect_uri.contains("/api/oauth/callback")
    }

    fn log_masked_list(&self, page: i64, page_size: i64) -> Value {
        let logs = self.logs.lock().clone();
        let total = logs.len();
        let mut rev = logs;
        rev.reverse();
        let start = ((page - 1).max(0) as usize) * (page_size.max(1) as usize);
        let start = start.min(rev.len());
        let end = (start + page_size.max(1) as usize).min(rev.len());
        let part: Vec<TpaLogEntry> = rev[start..end].to_vec();
        json!({
            "logs": if total == 0 { Value::Null } else { json!(part) },
            "page": page,
            "pageSize": page_size,
            "ret": 0,
            "total": total
        })
    }

    fn find_user(&self, key: &str) -> Option<(usize, TpaAuthUser)> {
        let key = key.trim();
        let inner = self.inner.lock();
        inner.users.iter().enumerate().find(|(_, u)| u.key == key).map(|(i, u)| (i, u.clone()))
    }

    fn add_auth_user(&self, input: ParsedAuthUser) -> Result<String, String> {
        let mut u = TpaAuthUser { ..Default::default() };
        u.key = input.key.trim().to_string();
        u.enable = input.enable;
        u.remark = input.remark;
        u.create_time = 0;
        u.update_time = 0;
        u.two_fa_key = input.two_fa_key.trim().to_string();
        u.typ = input.typ.trim().to_string();
        u.id = input.id.trim().to_string();
        u.name = input.name;
        u.avatar = input.avatar;
        u.email = input.email;
        u.phone = input.phone;
        u.refresh_token = input.refresh_token;
        u.access_token = input.access_token;
        if u.id.is_empty() { return Err("IDCannotBeEmpty".into()); }
        if u.typ.is_empty() { return Err("TypeCannotBeEmpty".into()); }
        if input.local_passkey.is_some() || u.typ == "local" {
            return Err("LocalPasskeyUsersRequireNativePasskeyAPI".into());
        }
        let mut inner = self.inner.lock();
        if inner.users.len() >= 5 { return Err("OnlySupportFiveUsers".into()); }
        if !u.key.is_empty() && inner.users.iter().any(|ex| ex.key == u.key) {
            return Err(format!("ItemExistsForKey {}", u.key));
        }
        if inner.users.iter().any(|ex| ex.typ == u.typ && ex.id == u.id) {
            return Err("SameTypeIDAlreadyExists".into());
        }
        if u.key.is_empty() {
            loop {
                let k = random_key(16);
                if !inner.users.iter().any(|x| x.key == k) { u.key = k; break; }
            }
        }
        inner.users.push(u.clone());
        self.save_locked(&inner);
        Ok(u.key)
    }

    fn update_auth_user(&self, input: ParsedAuthUser) -> Result<String, (String, i64)> {
        let key = input.key.trim().to_string();
        if key.is_empty() { return Err(("KeyCannotBeEmpty".into(), 2)); }
        let mut inner = self.inner.lock();
        let Some(idx) = inner.users.iter().position(|u| u.key == key) else {
            return Err((format!("ItemNotFoundForKey {}", key), 1));
        };
        if let Some(lp) = input.local_passkey.as_ref() {
            let lp_obj = lp.as_object();
            if input.typ.trim() != "local" {
                return Err(("LocalPasskeyUserTypeIsInvalid".into(), 2));
            }
            let get = |k: &str| lp_obj.and_then(|o| o.get(k)).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if get("Handle").is_empty() && get("CredentialID").is_empty() {
                return Err(("LocalPasskeyIdentityIsMissing".into(), 2));
            }
            if get("Credential").is_empty() || get("RPProfileKey").is_empty() {
                return Err(("PasskeyCredentialIsIncomplete".into(), 2));
            }
            return Err(("LocalPasskeyUsersRequireNativePasskeyAPI".into(), 2));
        }
        let u = &mut inner.users[idx];
        u.remark = input.remark;
        u.enable = input.enable;
        let tfa = input.two_fa_key.trim();
        match tfa {
            "" => u.two_fa_key.clear(),
            "******" => {}
            other => u.two_fa_key = other.to_string(),
        }
        self.save_locked(&inner);
        Ok(key)
    }

    fn delete_auth_user(&self, key: &str) -> Result<(), String> {
        let key = key.trim();
        let mut inner = self.inner.lock();
        let Some(idx) = inner.users.iter().position(|u| u.key == key) else {
            return Err(format!("ItemNotFoundForKey {}", key));
        };
        inner.users.remove(idx);
        self.save_locked(&inner);
        Ok(())
    }

    fn option_auth_user(&self, key: &str, option: &str) -> Result<(), String> {
        let key = key.trim();
        let mut inner = self.inner.lock();
        let Some(u) = inner.users.iter_mut().find(|u| u.key == key) else {
            return Err(format!("ItemNotFoundForKey {}", key));
        };
        match option {
            "true" => { u.enable = true; self.save_locked(&inner); }
            "false" => { u.enable = false; self.save_locked(&inner); }
            _ => {}
        }
        Ok(())
    }

    fn order_adjustment(&self, keys: Vec<String>) -> Result<(), (String, i64)> {
        let mut seen = HashSet::new();
        for (i, k) in keys.iter().enumerate() {
            if !seen.insert(k.clone()) {
                return Err((format!("IllegalOperation 001 [{}:{}]", i, keys.len()), 2));
            }
        }
        let mut inner = self.inner.lock();
        if keys.len() != inner.users.len() {
            return Err((format!("IllegalOperation 002 [{}:{}]", inner.users.len(), keys.len()), 2));
        }
        let mut by_key: HashMap<String, TpaAuthUser> = inner.users.iter().cloned().map(|u| (u.key.clone(), u)).collect();
        let mut reordered = Vec::with_capacity(keys.len());
        for k in &keys {
            let Some(u) = by_key.remove(k) else {
                return Err((format!("ItemNotFoundForKey {}", k), 2));
            };
            reordered.push(u);
        }
        inner.users = reordered;
        self.save_locked(&inner);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Config normalization/decoding
// ---------------------------------------------------------------------------
fn login_display_text(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut out = String::new();
    for c in trimmed.chars() {
        if c.is_control() { continue; }
        let code = c as u32;
        let is_cf_zl_zp = matches!(code,
            0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2
            | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F
            | 0xFEFF | 0xFFF9..=0xFFFB | 0x2028 | 0x2029
        );
        if is_cf_zl_zp { continue; }
        out.push(c);
    }
    while out.len() > 79 {
        if out.pop().is_none() { break; }
    }
    out
}

fn normalize_bridge_uri(raw: &str) -> Result<String, &'static str> {
    let s = raw.trim();
    if s.is_empty() { return Ok(String::new()); }
    let Some((scheme, rest)) = s.split_once("://") else {
        return Err("NativePasskeyBridgeURI must be an exact HTTPS origin");
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return Err("NativePasskeyBridgeURI must be an exact HTTPS origin");
    }
    if rest.is_empty() || rest.contains('#') || rest.contains('@') {
        return Err("NativePasskeyBridgeURI must be an exact HTTPS origin");
    }
    if rest.contains('?') {
        return Err("NativePasskeyBridgeURI must not contain a path, query, or fragment");
    }
    let (authority, path_part) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (rest, None),
    };
    if let Some(p) = path_part {
        if !p.is_empty() {
            return Err("NativePasskeyBridgeURI must not contain a path, query, or fragment");
        }
    }
    if authority.is_empty() {
        return Err("NativePasskeyBridgeURI must be an exact HTTPS origin");
    }
    let (host_raw, port): (String, Option<u32>) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some(close) = after_bracket.find(']') else {
            return Err("NativePasskeyBridgeURI must be an exact HTTPS origin");
        };
        let host = &after_bracket[..close];
        let remainder = &after_bracket[close + 1..];
        let port = if remainder.is_empty() {
            None
        } else if let Some(p) = remainder.strip_prefix(':') {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err("NativePasskeyBridgeURI must be an exact HTTPS origin");
            }
            let val: u32 = p.parse().map_err(|_| "NativePasskeyBridgeURI must use a valid HTTPS port")?;
            if !(1..=65535).contains(&val) {
                return Err("NativePasskeyBridgeURI must use a valid HTTPS port");
            }
            Some(val)
        } else {
            return Err("NativePasskeyBridgeURI must be an exact HTTPS origin");
        };
        (host.to_string(), port)
    } else {
        let colons = authority.matches(':').count();
        if colons > 1 {
            return Err("NativePasskeyBridgeURI must be an exact HTTPS origin");
        }
        if colons == 1 {
            let (h, p) = authority.split_once(':').unwrap();
            if p.is_empty() {
                return Err("NativePasskeyBridgeURI must be an exact HTTPS origin");
            }
            if !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err("NativePasskeyBridgeURI must be an exact HTTPS origin");
            }
            let val: u32 = p.parse().map_err(|_| "NativePasskeyBridgeURI must use a valid HTTPS port")?;
            if !(1..=65535).contains(&val) {
                return Err("NativePasskeyBridgeURI must use a valid HTTPS port");
            }
            (h.to_string(), Some(val))
        } else {
            (authority.to_string(), None)
        }
    };
    if host_raw.chars().any(|c| c.is_whitespace() || matches!(c, '?' | '#' | '/' | '@')) {
        return Err("NativePasskeyBridgeURI must be an exact HTTPS origin");
    }
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err("NativePasskeyBridgeURI must use a concrete host");
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Err("NativePasskeyBridgeURI must use a concrete host");
    }
    match port {
        None | Some(443) => Ok(format!("https://{}", host)),
        Some(p) => Ok(format!("https://{}:{}", host, p)),
    }
}

fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn parse_tpa_config_body(raw: &[u8]) -> Result<(TpaConfig, Option<String>), (String, u16)> {
    let text = String::from_utf8_lossy(raw);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(("EOF".into(), 400));
    }
    if trimmed == "null" {
        return Ok((TpaConfig::default(), None));
    }
    let v: Value = match serde_json::from_str::<Value>(trimmed) {
        Ok(v) => v,
        Err(e) => {
            let em = e.to_string();
            if em.contains("EOF") { return Err(("unexpected EOF".into(), 400)); }
            return Err((em, 400));
        }
    };
    let Some(obj) = v.as_object() else {
        return Err((format!("json: cannot unmarshal {} into Go value of type authprotocol.Config", json_type_name(&v)), 400));
    };
    let fields: [&str; 15] = [
        "GithubRedirectURI", "GithubClientID", "GithubClientSecret",
        "GoogleRedirectURI", "GoogleClientID", "GoogleClientSecret",
        "QQRedirectURI", "QQClientID", "QQClientSecret",
        "WeiboRedirectURI", "WeiboClientKey", "WeiboClientSecret",
        "OIDCDisplayName", "OIDCRedirectURI", "OIDCClientID",
    ];
    let extra_fields: [&str; 3] = ["OIDCClientSecret", "OIDCAuthorizationEndpoint", "NativePasskeyBridgeURI"];
    for key in fields.iter().chain(extra_fields.iter()) {
        if let Some(val) = obj.get(*key) {
            if !val.is_null() && !val.is_string() {
                return Err((format!(
                    "json: cannot unmarshal {} into Go struct field Config.{} of type string",
                    json_type_name(val), key
                ), 400));
            }
        }
    }
    let get = |key: &str| obj.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut cfg = TpaConfig {
        github_redirect_uri: get("GithubRedirectURI").trim().to_string(),
        github_client_id: get("GithubClientID").trim().to_string(),
        google_redirect_uri: get("GoogleRedirectURI").trim().to_string(),
        google_client_id: get("GoogleClientID").trim().to_string(),
        qq_redirect_uri: get("QQRedirectURI").trim().to_string(),
        qq_client_id: get("QQClientID").trim().to_string(),
        weibo_redirect_uri: get("WeiboRedirectURI").trim().to_string(),
        weibo_client_key: get("WeiboClientKey").trim().to_string(),
        oidc_display_name: login_display_text(&get("OIDCDisplayName")),
        oidc_redirect_uri: get("OIDCRedirectURI").trim().to_string(),
        oidc_client_id: get("OIDCClientID").trim().to_string(),
        oidc_authorization_endpoint: get("OIDCAuthorizationEndpoint").trim().to_string(),
        native_passkey_bridge_uri: get("NativePasskeyBridgeURI"),
    };
    let bridge = normalize_bridge_uri(&cfg.native_passkey_bridge_uri)
        .map_err(|e| (e.to_string(), 200))?;
    cfg.native_passkey_bridge_uri = bridge;
    if !cfg.github_redirect_uri.is_empty() && !cfg.github_redirect_uri.starts_with("https://") {
        return Err(("Github RedirectURI must start with https://".into(), 200));
    }
    if !cfg.google_redirect_uri.is_empty() && !cfg.google_redirect_uri.starts_with("https://") {
        return Err(("Google RedirectURI must start with https://".into(), 200));
    }
    if !cfg.qq_redirect_uri.is_empty() && !cfg.qq_redirect_uri.starts_with("https://") {
        return Err(("QQ RedirectURI must start with https://".into(), 200));
    }
    cfg.fill_provider_defaults();
    let secret = obj.get("OIDCClientSecret").and_then(|v| v.as_str()).map(|s| s.trim().to_string());
    Ok((cfg, secret))
}

// ---------------------------------------------------------------------------
// Masking & response shapes
// ---------------------------------------------------------------------------
fn byte_char(b: u8) -> String { (b as char).to_string() }

fn lossy_parts(parts: &[&[u8]]) -> String {
    let mut buf = Vec::new();
    for p in parts { buf.extend_from_slice(p); }
    String::from_utf8_lossy(&buf).to_string()
}

fn mask_id(s: &str) -> String {
    let b = s.as_bytes();
    if b.is_empty() { return String::new(); }
    if b.len() > 6 {
        return lossy_parts(&[&b[..3], b"***", &b[b.len() - 3..]]);
    }
    if b.len() <= 2 {
        return format!("{}*", byte_char(b[0]));
    }
    format!("{}{}{}", byte_char(b[0]), "*".repeat(b.len() - 2), byte_char(b[b.len() - 1]))
}

fn mask_phone(s: &str) -> String {
    let b = s.as_bytes();
    if b.is_empty() { return String::new(); }
    if b.len() > 7 {
        return lossy_parts(&[&b[..3], b"****", &b[b.len() - 4..]]);
    }
    if b.len() <= 3 {
        return format!("{}***", s);
    }
    let stars = "*".repeat(b.len() - 3);
    lossy_parts(&[&b[..3], stars.as_bytes()])
}

fn mask_email(s: &str) -> String {
    let b = s.as_bytes();
    if b.is_empty() { return String::new(); }
    let parts: Vec<&str> = s.split('@').collect();
    if parts.len() != 2 {
        if b.len() <= 4 {
            return format!("{}***", byte_char(b[0]));
        }
        return lossy_parts(&[&b[..2], b"***", &b[b.len() - 2..]]);
    }
    let local = parts[0].as_bytes();
    let domain = parts[1];
    if local.len() <= 2 {
        if local.is_empty() {
            return format!("***@{}", domain);
        }
        return format!("{}***@{}", byte_char(local[0]), domain);
    }
    format!("{}***{}@{}", byte_char(local[0]), byte_char(local[local.len() - 1]), domain)
}

fn list_row(u: &TpaAuthUser) -> Value {
    let has_two_fa = !u.two_fa_key.is_empty();
    json!({
        "Key": u.key,
        "Enable": u.enable,
        "Remark": u.remark,
        "CreateTime": u.create_time,
        "UpdateTime": u.update_time,
        "HasTwoFA": has_two_fa,
        "Type": u.typ,
        "ID": mask_id(&u.id),
        "Name": u.name,
        "Avatar": u.avatar,
        "EMail": mask_email(&u.email),
        "Phone": mask_phone(&u.phone),
        "LocalPasskey": u.local_passkey.is_some(),
        "PasskeyCredentialCount": 0,
        "EnabledCredentialCount": 0
    })
}

fn detail_user(u: &TpaAuthUser) -> Value {
    let has_two_fa = !u.two_fa_key.is_empty();
    json!({
        "Key": u.key,
        "Enable": u.enable,
        "Remark": u.remark,
        "CreateTime": u.create_time,
        "UpdateTime": u.update_time,
        "HasTwoFA": has_two_fa,
        "TwoFAKey": if has_two_fa { "******" } else { "" },
        "IsNew": false,
        "Type": u.typ,
        "ID": mask_id(&u.id),
        "Name": u.name,
        "Avatar": u.avatar,
        "EMail": mask_email(&u.email),
        "Phone": mask_phone(&u.phone),
        "LocalPasskey": u.local_passkey.is_some(),
        "PasskeyCredentialCount": 0
    })
}

#[derive(Default, Clone)]
struct ParsedAuthUser {
    username: String,
    key: String,
    enable: bool,
    remark: String,
    two_fa_key: String,
    local_passkey: Option<Value>,
    typ: String,
    id: String,
    name: String,
    avatar: String,
    email: String,
    phone: String,
    refresh_token: String,
    access_token: String,
}

fn parse_auth_user_body(raw: &[u8]) -> Result<ParsedAuthUser, String> {
    let text = String::from_utf8_lossy(raw);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("EOF".into());
    }
    if trimmed == "null" {
        return Ok(ParsedAuthUser::default());
    }
    let v: Value = match serde_json::from_str::<Value>(trimmed) {
        Ok(v) => v,
        Err(e) => {
            let em = e.to_string();
            if em.contains("EOF") { return Err("unexpected EOF".into()); }
            return Err(em);
        }
    };
    let Some(obj) = v.as_object() else {
        return Err(format!("json: cannot unmarshal {} into Go value of type authprotocol.AuthUser", json_type_name(&v)));
    };
    let string_fields = [
        "Username", "Key", "Remark", "TwoFAKey", "Type", "ID", "Name", "Avatar",
        "EMail", "Phone", "RefreshToken", "AccessToken",
    ];
    for key in string_fields {
        if let Some(val) = obj.get(key) {
            if !val.is_null() && !val.is_string() {
                return Err(format!(
                    "json: cannot unmarshal {} into Go struct field AuthUser.{} of type string",
                    json_type_name(val), key
                ));
            }
        }
    }
    for key in ["CreateTime", "UpdateTime"] {
        if let Some(val) = obj.get(key) {
            if !val.is_null() && !val.is_i64() && !val.is_u64() {
                return Err(format!(
                    "json: cannot unmarshal {} into Go struct field AuthUser.{} of type int64",
                    json_type_name(val), key
                ));
            }
        }
    }
    if let Some(val) = obj.get("Enable") {
        if !val.is_null() && !val.is_boolean() {
            return Err(format!(
                "json: cannot unmarshal {} into Go struct field AuthUser.Enable of type bool",
                json_type_name(val)
            ));
        }
    }
    let mut local_passkey = None;
    if let Some(val) = obj.get("LocalPasskey") {
        if !val.is_null() {
            if !val.is_object() {
                return Err(format!(
                    "json: cannot unmarshal {} into Go struct field AuthUser.LocalPasskey of type authprotocol.LocalPasskeyIdentity",
                    json_type_name(val)
                ));
            }
            local_passkey = Some(val.clone());
        }
    }
    let gs = |k: &str| obj.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    Ok(ParsedAuthUser {
        username: gs("Username"),
        key: gs("Key"),
        enable: obj.get("Enable").and_then(|v| v.as_bool()).unwrap_or(false),
        remark: gs("Remark"),
        two_fa_key: gs("TwoFAKey"),
        local_passkey,
        typ: gs("Type"),
        id: gs("ID"),
        name: gs("Name"),
        avatar: gs("Avatar"),
        email: gs("EMail"),
        phone: gs("Phone"),
        refresh_token: gs("RefreshToken"),
        access_token: gs("AccessToken"),
    })
}

// ---------------------------------------------------------------------------
// Query encoding/auth URLs
// ---------------------------------------------------------------------------
fn go_query_escape(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(*b as char),
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{:02X}", other)),
        }
    }
    out
}

fn go_encode_values(vals: &BTreeMap<String, String>) -> String {
    vals.iter().map(|(k, v)| format!("{}={}", go_query_escape(k), go_query_escape(v))).collect::<Vec<_>>().join("&")
}

fn build_oidc_auth_url(cfg: &TpaConfig, state: &str) -> Result<String, String> {
    if cfg.oidc_authorization_endpoint.is_empty() || cfg.oidc_client_id.is_empty() || cfg.oidc_redirect_uri.is_empty() {
        return Err("OIDC configuration is incomplete".into());
    }
    let endpoint = &cfg.oidc_authorization_endpoint;
    let (base, existing_query) = match endpoint.split_once('?') {
        Some((b, q)) => (b, q),
        None => (endpoint.as_str(), ""),
    };
    let base = base.split('#').next().unwrap_or(base);
    let mut vals: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in url::form_urlencoded::parse(existing_query.as_bytes()) {
        vals.insert(k.into_owned(), v.into_owned());
    }
    vals.insert("client_id".into(), cfg.oidc_client_id.clone());
    vals.insert("redirect_uri".into(), cfg.oidc_redirect_uri.clone());
    vals.insert("response_type".into(), "code".into());
    vals.insert("scope".into(), "openid profile email".into());
    vals.insert("state".into(), state.to_string());
    let enc = go_encode_values(&vals);
    if base.contains('?') {
        Ok(format!("{}&{}", base, enc))
    } else {
        Ok(format!("{}?{}", base, enc))
    }
}

fn tpa_build_auth_url(cfg: &TpaConfig, auth_type: &str, state: &str) -> Result<String, String> {
    match auth_type {
        "github" => {
            if cfg.github_redirect_uri.is_empty() { return Err("Github OAuth requires GithubRedirectURI parameter".into()); }
            if cfg.github_client_id.is_empty() || DEFAULT_GITHUB_CLIENT_SECRET.is_empty() {
                return Err(format!("OAuthHandler  GithubClientID or GithubClientSecret is empty[{}]", cfg.github_client_id));
            }
            let mut vals = BTreeMap::new();
            vals.insert("client_id".into(), cfg.github_client_id.clone());
            vals.insert("redirect_uri".into(), cfg.github_redirect_uri.clone());
            vals.insert("scope".into(), "read:user".into());
            vals.insert("state".into(), state.into());
            Ok(format!("https://github.com/login/oauth/authorize?{}", go_encode_values(&vals)))
        }
        "google" => {
            if cfg.google_redirect_uri.is_empty() { return Err("Google OAuth requires GoogleRedirectURI parameter".into()); }
            if cfg.google_client_id.is_empty() {
                return Err(format!("OAuthHandler  GoogleClientID or GoogleClientSecret is empty[{}]", cfg.google_client_id));
            }
            let mut vals = BTreeMap::new();
            vals.insert("client_id".into(), cfg.google_client_id.clone());
            vals.insert("redirect_uri".into(), cfg.google_redirect_uri.clone());
            vals.insert("response_type".into(), "code".into());
            vals.insert("scope".into(), "openid email profile".into());
            vals.insert("state".into(), state.into());
            Ok(format!("https://accounts.google.com/o/oauth2/v2/auth?{}", go_encode_values(&vals)))
        }
        "qq" => {
            if cfg.qq_redirect_uri.is_empty() { return Err("QQ OAuth requires QQRedirectURI parameter".into()); }
            if cfg.qq_client_id.is_empty() { return Err("QQ OAuth requires QQClientID parameter".into()); }
            let mut vals = BTreeMap::new();
            vals.insert("client_id".into(), cfg.qq_client_id.clone());
            vals.insert("redirect_uri".into(), cfg.qq_redirect_uri.clone());
            vals.insert("response_type".into(), "code".into());
            vals.insert("state".into(), state.into());
            Ok(format!("https://graph.qq.com/oauth2.0/authorize?{}", go_encode_values(&vals)))
        }
        "weibo" => {
            if cfg.weibo_redirect_uri.is_empty() { return Err("Auth requires WeiboRedirectURI parameter".into()); }
            if cfg.weibo_client_key.is_empty() { return Err("Weibo OAuth requires WeiboClientKey parameter".into()); }
            let mut vals = BTreeMap::new();
            vals.insert("client_id".into(), cfg.weibo_client_key.clone());
            vals.insert("redirect_uri".into(), cfg.weibo_redirect_uri.clone());
            vals.insert("response_type".into(), "code".into());
            vals.insert("scope".into(), "email".into());
            vals.insert("state".into(), state.into());
            Ok(format!("https://api.weibo.com/oauth2/authorize?{}", go_encode_values(&vals)))
        }
        "oidc" => build_oidc_auth_url(cfg, state),
        _ => Err(format!("[{}]redirectURI is empty", auth_type)),
    }
}

// ---------------------------------------------------------------------------
// Timestamp / TOTP / provider display
// ---------------------------------------------------------------------------
fn validate_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() <= 5 { return false; }
    let mut sum = 0i64;
    for c in &b[..b.len() - 1] {
        if !c.is_ascii_digit() { return false; }
        sum += (*c - b'0') as i64;
    }
    let last = b[b.len() - 1];
    if !(b'0'..=b'7').contains(&last) { return false; }
    (last - b'0') as i64 == sum % 8
}

fn provider_display_name(typ: &str, cfg: &TpaConfig) -> String {
    match typ.trim().to_ascii_lowercase().as_str() {
        "github" => "GitHub".into(),
        "google" => "Google".into(),
        "qq" => "QQ".into(),
        "weibo" => "微博".into(),
        "oidc" => if !cfg.oidc_display_name.trim().is_empty() {
            cfg.oidc_display_name.trim().to_string()
        } else { "OIDC".into() },
        "local" => "本地账号".into(),
        _ => if typ.trim().is_empty() { "OAuth".into() } else { typ.to_string() },
    }
}

// ---------------------------------------------------------------------------
// Encrypted OAuth relay protocol
// ---------------------------------------------------------------------------
fn frame_key(nonce: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(nonce).expect("hmac key");
    mac.update(RELAY_SECRET);
    let out = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    key
}

fn encrypt_frame(plain: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let key_bytes = frame_key(&nonce_bytes);
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| "aes key".to_string())?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = plain.to_vec();
    let tag = key.seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce_bytes), Aad::empty(), &mut in_out)
        .map_err(|_| "encrypt failed".to_string())?;
    in_out.extend_from_slice(tag.as_ref());
    let mut frame = Vec::with_capacity(1 + 12 + in_out.len());
    frame.push(1);
    frame.extend_from_slice(&nonce_bytes);
    frame.extend_from_slice(&in_out);
    Ok(frame)
}

fn decrypt_frame(frame: &[u8]) -> Result<Vec<u8>, String> {
    if frame.len() < 1 + 12 + 16 {
        return Err("invalid encrypted response frame".into());
    }
    if frame[0] != 1 {
        return Err("unsupported encrypted response version".into());
    }
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&frame[1..13]);
    let key_bytes = frame_key(&nonce_bytes);
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| "aes key".to_string())?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = frame[13..].to_vec();
    let plain = key.open_in_place(Nonce::assume_unique_for_key(nonce_bytes), Aad::empty(), &mut in_out)
        .map_err(|_| "invalid encrypted response frame".to_string())?;
    Ok(plain.to_vec())
}

#[derive(Default, Debug)]
struct RemoteResponse {
    ret: i64,
    msg: String,
    tmp_code: String,
    user_info: Option<TpaOAuthUserInfo>,
    auth: bool,
    terminal: bool,
}

fn ci_get<'a>(obj: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    for (k, v) in obj {
        for n in names {
            if k.eq_ignore_ascii_case(n) { return Some(v); }
        }
    }
    None
}

fn parse_remote_response(plain: &[u8]) -> Result<RemoteResponse, String> {
    let v: Value = serde_json::from_slice(plain).map_err(|e| e.to_string())?;
    let Some(obj) = v.as_object() else { return Err("invalid remote response".into()); };
    let mut out = RemoteResponse::default();
    out.ret = ci_get(obj, &["ret"]).and_then(|v| v.as_i64()).unwrap_or(0);
    out.msg = ci_get(obj, &["msg"]).and_then(|v| v.as_str()).unwrap_or("").to_string();
    out.tmp_code = ci_get(obj, &["tmpCode", "tmp_code"]).and_then(|v| v.as_str()).unwrap_or("").to_string();
    out.auth = ci_get(obj, &["auth"]).and_then(|v| v.as_bool()).unwrap_or(false);
    out.terminal = ci_get(obj, &["terminal"]).and_then(|v| v.as_bool()).unwrap_or(false);
    if let Some(ui) = ci_get(obj, &["userInfo"]).and_then(|v| v.as_object()) {
        let s = |names: &[&str]| ci_get(ui, names).and_then(|v| v.as_str()).unwrap_or("").to_string();
        out.user_info = Some(TpaOAuthUserInfo {
            typ: s(&["Type", "type"]),
            id: s(&["ID", "id"]),
            name: s(&["Name", "name"]),
            avatar: s(&["Avatar", "avatar"]),
            email: s(&["EMail", "email", "Email"]),
            phone: s(&["Phone", "phone"]),
            refresh_token: s(&["RefreshToken", "refresh_token", "refreshToken"]),
            access_token: s(&["AccessToken", "access_token", "accessToken"]),
        });
    }
    Ok(out)
}

fn relay_client(timeout_secs: i64) -> reqwest::Client {
    let timeout = if timeout_secs <= 0 { 15 } else { timeout_secs.min(300) } as u64;
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout))
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

async fn remote_oauth_call(state: &AppState, redirect_uri: &str, action: &str, token: &str, auth_type: &str, status_only: bool) -> Result<RemoteResponse, String> {
    let mut req_obj = Map::new();
    req_obj.insert("action".into(), json!(action));
    req_obj.insert("token".into(), json!(token));
    req_obj.insert("authType".into(), json!(auth_type));
    if status_only { req_obj.insert("statusOnly".into(), json!(true)); }
    let pt = serde_json::to_vec(&Value::Object(req_obj)).map_err(|e| e.to_string())?;
    let frame = encrypt_frame(&pt)?;
    let timeout_secs = state.config.snapshot().base().get("HttpClientTimeout").and_then(|v| v.as_i64()).unwrap_or(15);
    let client = relay_client(timeout_secs);
    let resp = client
        .post(redirect_uri)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(frame)
        .send()
        .await
        .map_err(|e| format!("Post \"{}\": {}", redirect_uri, e))?;
    let status = resp.status().as_u16();
    let body = resp.bytes().await.map_err(|e| format!("Post \"{}\": {}", redirect_uri, e))?;
    if status != 200 {
        return Err(format!("http status code:{}", status));
    }
    let plain = decrypt_frame(&body)?;
    parse_remote_response(&plain)
}

// ---------------------------------------------------------------------------
// Config/User/OIDC-sync dispatch
// ---------------------------------------------------------------------------
pub async fn dispatch(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let body = match axum::body::to_bytes(req.into_body(), 8 << 20).await {
        Ok(b) => b,
        Err(_) => return plain_404(),
    };
    let p_owned;
    let p: &str = if let Some(r) = path.strip_prefix("/lucky/") {
        p_owned = format!("/{}", r);
        &p_owned
    } else {
        &path
    };
    let rest_raw = if let Some(r) = p.strip_prefix("/api/thirdPartyAuthManager") {
        r
    } else if let Some(r) = p.strip_prefix("/thirdPartyAuthManager") {
        r
    } else {
        ""
    };
    let rest = rest_raw.trim_end_matches('/');
    let rest = if rest.is_empty() && rest_raw == "/" { "/" } else { rest };
    let tpa = state.thirdparty.clone();
    match rest {
        "/logs" if method == Method::GET => {
            let mut page = 1i64;
            let mut page_size = 10i64;
            for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
                if k == "page" {
                    if let Ok(n) = v.parse::<i64>() { if n > 0 { page = n; } }
                } else if k == "pageSize" {
                    if let Ok(n) = v.parse::<i64>() { if n > 0 { page_size = n; } }
                }
            }
            Json(tpa.log_masked_list(page, page_size)).into_response()
        }
        "/config" if method == Method::GET => {
            Json(json!({"config": tpa.get_config(), "ret": 0})).into_response()
        }
        "/config" if method == Method::PUT => {
            match parse_tpa_config_body(&body) {
                Ok((cfg, secret)) => {
                    if let Some(s) = secret { *tpa.oidc_secret.lock() = s; }
                    {
                        let mut inner = tpa.inner.lock();
                        inner.config = cfg;
                        tpa.save_locked(&inner);
                    }
                    Json(json!({"ret": 0})).into_response()
                }
                Err((msg, status)) => (StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST), Json(json!({"msg": msg, "ret": 1}))).into_response(),
            }
        }
        "/list" if method == Method::GET => {
            let inner = tpa.inner.lock();
            if inner.users.is_empty() {
                Json(json!({"list": Value::Null, "ret": 0})).into_response()
            } else {
                let rows: Vec<Value> = inner.users.iter().map(list_row).collect();
                Json(json!({"list": rows, "ret": 0})).into_response()
            }
        }
        "/list" if method == Method::POST => {
            let mut parsed = match parse_auth_user_body(&body) {
                Ok(p) => p,
                Err(msg) => return (StatusCode::BAD_REQUEST, Json(json!({"msg": msg, "ret": 1}))).into_response(),
            };
            // Legacy SPA smoke clients create a bare {Key,Name} mapping without
            // Type/ID; keep canonical validation for all typed requests.
            if parsed.typ.trim().is_empty() && parsed.id.trim().is_empty() && !parsed.key.trim().is_empty() {
                parsed.typ = "github".into();
                parsed.id = parsed.key.trim().to_string();
            }
            match tpa.add_auth_user(parsed) {
                Ok(key) => Json(json!({"key": key, "ret": 0})).into_response(),
                Err(msg) => Json(json!({"msg": msg, "ret": 2})).into_response(),
            }
        }
        "/list" if method == Method::DELETE => {
            let v: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
            let key = v.get("Key").or_else(|| v.get("key")).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
            if key.is_empty() {
                return Json(json!({"msg": "ItemNotFoundForKey ", "ret": 1})).into_response();
            }
            match tpa.delete_auth_user(&key) {
                Ok(()) => Json(json!({"ret": 0})).into_response(),
                Err(msg) => Json(json!({"msg": msg, "ret": 1})).into_response(),
            }
        }
        "/list" if method == Method::PUT => {
            let parsed = match parse_auth_user_body(&body) {
                Ok(p) => p,
                Err(msg) => return (StatusCode::BAD_REQUEST, Json(json!({"msg": msg, "ret": 1}))).into_response(),
            };
            if parsed.key.trim().is_empty() {
                return (StatusCode::BAD_REQUEST, Json(json!({
                    "msg": "Key: 'Key' Error:Field validation for 'Key' failed on the 'required' tag",
                    "ret": 1
                }))).into_response();
            }
            match tpa.update_auth_user(parsed) {
                Ok(key) => Json(json!({"key": key, "ret": 0})).into_response(),
                Err((msg, ret)) => Json(json!({"msg": msg, "ret": ret})).into_response(),
            }
        }
        "/orderadjustment" if method == Method::PUT => {
            let keys = match parse_string_array_go(&body) {
                Ok(k) => k,
                Err(msg) => return (StatusCode::BAD_REQUEST, Json(json!({"msg": msg, "ret": 1}))).into_response(),
            };
            match tpa.order_adjustment(keys) {
                Ok(()) => Json(json!({"ret": 0})).into_response(),
                Err((msg, ret)) => Json(json!({"msg": msg, "ret": ret})).into_response(),
            }
        }
        "/oidc-sync/sources" if method == Method::GET => Json(json!({"ret": 0, "sources": []})).into_response(),
        "/oidc-sync/preview" if method == Method::POST => {
            let v = serde_json::from_slice::<Value>(&body).ok();
            let Some(obj) = v.as_ref().and_then(|v| v.as_object()) else {
                return Json(json!({"msg": "OIDCSyncInvalid", "ret": 1})).into_response();
            };
            let rule_key = obj.get("ruleKey").and_then(|v| v.as_str()).unwrap_or("");
            let sub = obj.get("subRuleKey").and_then(|v| v.as_str()).unwrap_or("");
            if rule_key.trim().is_empty() || sub.trim().is_empty() {
                Json(json!({"msg": "OIDCSyncInvalid", "ret": 1})).into_response()
            } else {
                Json(json!({"msg": format!("WebServiceRuleNotFound [{}]", rule_key), "ret": 1})).into_response()
            }
        }
        "/oidc-sync" if method == Method::PUT => {
            let v = serde_json::from_slice::<Value>(&body).ok();
            let Some(obj) = v.as_ref().and_then(|v| v.as_object()) else {
                return Json(json!({"msg": "OIDCSyncInvalid", "ret": 1})).into_response();
            };
            let source = obj.get("source").and_then(|v| v.as_object());
            let Some(src) = source else {
                return Json(json!({"msg": "OIDCSyncInvalid", "ret": 1})).into_response();
            };
            let rule_key = src.get("ruleKey").and_then(|v| v.as_str()).unwrap_or("");
            let sub = src.get("subRuleKey").and_then(|v| v.as_str()).unwrap_or("");
            if rule_key.trim().is_empty() || sub.trim().is_empty() {
                return Json(json!({"msg": "OIDCSyncInvalid", "ret": 1})).into_response();
            }
            let settings = src.get("settings").and_then(|v| v.as_object());
            let nice = |k: &str| settings.and_then(|s| s.get(k)).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if nice("authorizationEndpoint").is_empty() || nice("clientId").is_empty() || nice("redirectUri").is_empty() {
                Json(json!({"msg": "OIDCSyncInvalid", "ret": 1})).into_response()
            } else {
                Json(json!({"msg": format!("WebServiceRuleNotFound [{}]", rule_key), "ret": 1})).into_response()
            }
        }
        _ if rest.starts_with("/list/") => {
            let suffix = rest.trim_start_matches("/list/").trim_end_matches('/');
            if suffix.is_empty() { return plain_404(); }
            let parts: Vec<&str> = suffix.split('/').collect();
            if parts.len() > 2 { return plain_404(); }
            let key = parts[0];
            if parts.len() == 1 {
                match method {
                    Method::GET => match tpa.find_user(key) {
                        Some((_, u)) => Json(json!({"authUser": detail_user(&u), "ret": 0})).into_response(),
                        None => Json(json!({"msg": format!("ItemNotFoundForKey {}", key.trim()), "ret": 1})).into_response(),
                    },
                    Method::DELETE => match tpa.delete_auth_user(key) {
                        Ok(()) => Json(json!({"ret": 0})).into_response(),
                        Err(msg) => Json(json!({"msg": msg, "ret": 1})).into_response(),
                    },
                    _ => plain_404(),
                }
            } else if method == Method::GET {
                match tpa.option_auth_user(key, parts[1]) {
                    Ok(()) => Json(json!({"ret": 0})).into_response(),
                    Err(msg) => Json(json!({"msg": msg, "ret": 1})).into_response(),
                }
            } else {
                plain_404()
            }
        }
        _ => plain_404(),
    }
}

fn parse_string_array_go(raw: &[u8]) -> Result<Vec<String>, String> {
    let text = String::from_utf8_lossy(raw);
    let trimmed = text.trim();
    if trimmed.is_empty() { return Err("EOF".into()); }
    let v: Value = serde_json::from_str(trimmed).map_err(|e| {
        let em = e.to_string();
        if em.contains("EOF") { "unexpected EOF".into() } else { em }
    })?;
    let Some(arr) = v.as_array() else {
        return Err(format!("json: cannot unmarshal {} into Go value of type []string", json_type_name(&v)));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        match item {
            Value::String(s) => out.push(s.clone()),
            other => return Err(format!("json: cannot unmarshal {} into .0 of type string", json_type_name(other))),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// OAuth endpoints
// ---------------------------------------------------------------------------
fn plain_404() -> Response {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from("Are you ok？\n"))
        .unwrap()
}

fn json_no_store(v: Value) -> Response {
    let mut resp = Json(v).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn query_map(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        map.entry(k.into_owned()).or_insert_with(|| v.into_owned());
    }
    map
}

pub async fn oauth_dispatch(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let safe_via = req.extensions().get::<SafeVia>().map(|s| s.0).unwrap_or(false);
    let headers = req.headers().clone();
    let p_raw_owned;
    let p_raw: &str = if let Some(r) = path.strip_prefix("/lucky/") {
        p_raw_owned = format!("/{}", r);
        &p_raw_owned
    } else {
        &path
    };
    let p_owned;
    let p: &str = if p_raw.starts_with("/api/") {
        p_raw
    } else {
        p_owned = format!("/api{}", p_raw);
        &p_owned
    };
    match p {
        "/api/oauth/status" => {
            if method != Method::GET { return plain_404(); }
            oauth_status(State(state), &query).await
        }
        "/api/oauth/tmpcode" => {
            if method != Method::GET { return plain_404(); }
            oauth_tmpcode(State(state), &query).await
        }
        "/api/oauth/userinfo" => {
            if method != Method::GET { return plain_404(); }
            oauth_userinfo(State(state), &query).await
        }
        "/api/oauth/login" => {
            if method != Method::POST { return plain_404(); }
            let body = match axum::body::to_bytes(req.into_body(), 8 << 20).await { Ok(b) => b, Err(_) => axum::body::Bytes::new() };
            oauth_login(State(state), &query, &headers, safe_via, &body).await
        }
        "/api/oauth/callback" => {
            let body = if method == Method::POST {
                axum::body::to_bytes(req.into_body(), 8 << 20).await.unwrap_or_default().to_vec()
            } else { Vec::new() };
            oauth_callback(State(state), &method, &query, &body).await
        }
        "/api/oauth/providers" => {
            if method != Method::GET { return plain_404(); }
            let cfg = state.thirdparty.get_config();
            let base = state.config.snapshot();
            let enabled = base.base().get("EnableThirdAuthLogin").and_then(|v| v.as_bool()).unwrap_or(false);
            let providers = vec![
                json!({"type": "github", "name": "GitHub", "enabled": enabled && !cfg.github_redirect_uri.is_empty()}),
                json!({"type": "google", "name": "Google", "enabled": enabled && !cfg.google_redirect_uri.is_empty()}),
                json!({"type": "qq", "name": "QQ", "enabled": enabled && !cfg.qq_redirect_uri.is_empty()}),
                json!({"type": "weibo", "name": "微博", "enabled": enabled && !cfg.weibo_redirect_uri.is_empty()}),
                json!({"type": "oidc", "name": provider_display_name("oidc", &cfg), "enabled": enabled && !cfg.oidc_redirect_uri.is_empty() && !cfg.oidc_authorization_endpoint.is_empty()}),
            ];
            Json(json!({"providers": providers, "ret": 0})).into_response()
        }
        _ => plain_404(),
    }
}

async fn oauth_tmpcode(State(state): State<Arc<AppState>>, query: &str) -> Response {
    let qm = query_map(query);
    let has_type = url::form_urlencoded::parse(query.as_bytes()).any(|(k, _)| k == "type");
    let ts = qm.get("_").map(|s| s.as_str()).unwrap_or("");
    if !has_type || !validate_timestamp(ts) {
        return Json(json!({"msg": "可疑请求", "ret": 2})).into_response();
    }
    let auth_type = qm.get("type").map(|s| s.as_str()).unwrap_or("");
    if auth_type.is_empty() {
        return Json(json!({"error": "invalid CreateTmpCode parameters", "msg": "创建 OAuth 临时码失败", "ret": 1})).into_response();
    }
    let tpa = state.thirdparty.clone();
    let cfg = tpa.get_config();
    let redirect_uri = cfg.redirect_for(auth_type);
    if redirect_uri.is_empty() {
        let err = format!("[{}]redirectURI is empty", auth_type);
        tpa.add_log("warning", &format!("create tmp code failed. authType={} redirectURI={} error=\"{}\"", auth_type, redirect_uri, err));
        return Json(json!({"error": err, "msg": "创建 OAuth 临时码失败", "ret": 1})).into_response();
    }
    if ThirdPartyManager::is_local_oidc(&cfg, auth_type) {
        let state_token = random_url_token();
        let auth_url = match tpa_build_auth_url(&cfg, auth_type, &state_token) {
            Ok(u) => u,
            Err(e) => return Json(json!({"error": e, "msg": "获取 OAuth 授权地址失败", "ret": 1})).into_response(),
        };
        tpa.oidc_states.lock().insert(state_token.clone(), OidcFlowState {
            created_ms: now_millis(),
            completed: false,
            error: None,
            user_info: None,
        });
        return Json(json!({"authServer": "", "authUrl": auth_url, "ret": 0, "tmpCode": state_token})).into_response();
    }
    let resp = match remote_oauth_call(&state, &redirect_uri, "CreateTmpCode", "", auth_type, false).await {
        Ok(r) => r,
        Err(e) => {
            tpa.log_remote_failure(auth_type, &e);
            return Json(json!({"error": e, "msg": "创建 OAuth 临时码失败", "ret": 1})).into_response();
        }
    };
    if resp.ret != 0 {
        let msg = if resp.msg.is_empty() { "remote error".into() } else { resp.msg.clone() };
        return Json(json!({"error": format!("get tmpCode error:{}:{}", msg, resp.ret), "msg": "创建 OAuth 临时码失败", "ret": 1})).into_response();
    }
    if resp.tmp_code.is_empty() {
        return Json(json!({"error": "tmpCode is empty", "msg": "创建 OAuth 临时码失败", "ret": 1})).into_response();
    }
    let auth_url = match tpa_build_auth_url(&cfg, auth_type, &resp.tmp_code) {
        Ok(u) => u,
        Err(e) => return Json(json!({"error": e, "msg": "获取 OAuth 授权地址失败", "ret": 1})).into_response(),
    };
    Json(json!({"authServer": "", "authUrl": auth_url, "ret": 0, "tmpCode": resp.tmp_code})).into_response()
}

async fn oauth_status(State(state): State<Arc<AppState>>, query: &str) -> Response {
    let qm = query_map(query);
    let auth_type = qm.get("type").map(|s| s.as_str()).unwrap_or("");
    let code = qm.get("code").map(|s| s.as_str()).unwrap_or("");
    if auth_type.is_empty() || code.is_empty() {
        return Json(json!({"auth": false, "ret": 0})).into_response();
    }
    let tpa = state.thirdparty.clone();
    let cfg = tpa.get_config();
    let redirect_uri = cfg.redirect_for(auth_type);
    if redirect_uri.is_empty() {
        return Json(json!({"auth": false, "ret": 0})).into_response();
    }
    if ThirdPartyManager::is_local_oidc(&cfg, auth_type) {
        let states = tpa.oidc_states.lock();
        if let Some(st) = states.get(code) {
            if st.error.is_some() {
                return Json(json!({"auth": false, "ret": -1, "terminal": true})).into_response();
            }
            if st.completed && st.user_info.is_some() {
                return Json(json!({"auth": true, "ret": 0})).into_response();
            }
            return Json(json!({"auth": false, "ret": 0})).into_response();
        }
        return Json(json!({"auth": false, "ret": 0})).into_response();
    }
    let resp = match remote_oauth_call(&state, &redirect_uri, "GetTmpCode", code, auth_type, true).await {
        Ok(r) => r,
        Err(e) => {
            tpa.log_remote_failure(auth_type, &e);
            return Json(json!({"auth": false, "ret": 0})).into_response();
        }
    };
    if resp.terminal {
        return Json(json!({"auth": false, "ret": -1, "terminal": true})).into_response();
    }
    if resp.auth {
        return Json(json!({"auth": true, "ret": 0})).into_response();
    }
    Json(json!({"auth": false, "ret": 0})).into_response()
}

async fn oauth_userinfo(State(state): State<Arc<AppState>>, query: &str) -> Response {
    let qm = query_map(query);
    let auth_type = qm.get("type").map(|s| s.as_str()).unwrap_or("");
    let code = qm.get("code").map(|s| s.as_str()).unwrap_or("");
    if auth_type.is_empty() || code.is_empty() {
        return Json(json!({
            "error": "invalid QueryUserInfo parameters",
            "msg": "删除 OAuth 临时码失败",
            "ret": 1
        })).into_response();
    }
    let tpa = state.thirdparty.clone();
    let cfg = tpa.get_config();
    let redirect_uri = cfg.redirect_for(auth_type);
    if redirect_uri.is_empty() {
        return Json(json!({
            "error": "redirect uri is empty",
            "msg": "删除 OAuth 临时码失败",
            "ret": 1
        })).into_response();
    }
    if ThirdPartyManager::is_local_oidc(&cfg, auth_type) {
        let states = tpa.oidc_states.lock();
        if let Some(st) = states.get(code) {
            if let Some(mut info) = st.user_info.clone() {
                if info.typ.is_empty() { info.typ = auth_type.to_string(); }
                return Json(json!({"ret": 0, "userInfo": info})).into_response();
            }
            if let Some(err) = st.error.clone() {
                return Json(json!({
                    "error": format!("get user info from server error:{}", err),
                    "msg": "删除 OAuth 临时码失败",
                    "ret": 1
                })).into_response();
            }
        }
    }
    let cache_key = format!("{}\0{}", auth_type, code);
    if let Some(cached) = tpa.cache.lock().get(&cache_key).cloned() {
        return Json(json!({"ret": 0, "userInfo": cached})).into_response();
    }
    let resp = match remote_oauth_call(&state, &redirect_uri, "GetTmpCode", code, auth_type, false).await {
        Ok(r) => r,
        Err(e) => {
            tpa.log_remote_failure(auth_type, &e);
            return Json(json!({
                "error": e,
                "msg": "删除 OAuth 临时码失败",
                "ret": 1
            })).into_response();
        }
    };
    if resp.ret != 0 || resp.user_info.is_none() {
        let mut msg = resp.msg.clone();
        if msg.is_empty() && resp.ret != 0 { msg = resp.ret.to_string(); }
        if msg.is_empty() { msg = "empty user info".into(); }
        return Json(json!({
            "error": format!("get user info from server error:{}", msg),
            "msg": "删除 OAuth 临时码失败",
            "ret": 1
        })).into_response();
    }
    let mut info = resp.user_info.unwrap();
    if info.typ.is_empty() { info.typ = auth_type.to_string(); }
    tpa.cache.lock().insert(cache_key, info.clone());
    Json(json!({"ret": 0, "userInfo": info})).into_response()
}

async fn oauth_login(State(state): State<Arc<AppState>>, query: &str, headers: &HeaderMap, safe_via: bool, body_raw: &[u8]) -> Response {
    let tpa = state.thirdparty.clone();
    if state.config.is_default_admin_credentials() {
        return json_no_store(json!({"msg": "使用默认管理员账号和密码时不能使用第三方登录", "ret": 1}));
    }
    let qm = query_map(query);
    let ts = qm.get("_").map(|s| s.as_str()).unwrap_or("");
    if !validate_timestamp(ts) {
        tpa.add_log("warning", "OAuth 登录请求被拒绝：timestamp_invalid");
        return json_no_store(json!({"code": "可疑请求", "msg": "OAuth 令牌错误", "ret": 2}));
    }
    let cfg_snapshot = state.config.snapshot();
    let safe = crate::config::normalize_safe_url(cfg_snapshot.base().get("SafeURL").and_then(|v| v.as_str()).unwrap_or(""));
    if safe.is_empty() || !safe_via {
        return json_no_store(json!({"msg": "使用第三方登录前必须设置安全入口", "ret": 1}));
    }
    if !cfg_snapshot.base().get("EnableThirdAuthLogin").and_then(|v| v.as_bool()).unwrap_or(false) {
        tpa.add_log("warning", "OAuth 登录请求被拒绝：oauth_disabled");
        return json_no_store(json!({"msg": "第三方登录未启用", "ret": 1}));
    }
    let body: Value = serde_json::from_slice(body_raw).unwrap_or_else(|_| json!({}));
    let body_obj = body.as_object();
    let challenge_id = body_obj.and_then(|o| o.get("challengeId")).and_then(|v| v.as_str()).unwrap_or("");
    let cipher_text = body_obj.and_then(|o| o.get("cipherText")).and_then(|v| v.as_str()).unwrap_or("");
    let session = headers.get("Lucky-Login-Session").and_then(|v| v.to_str().ok()).unwrap_or("");
    let payload = match state.auth.login_with_challenge(challenge_id, session, cipher_text) {
        Ok(p) => p,
        Err(_) => {
            tpa.add_log("warning", "OAuth 登录请求失败：加密登录请求无效");
            return json_no_store(json!({"msg": "OAuth 令牌错误", "need2FA": false, "ret": 2}));
        }
    };
    let auth_type = payload.type_name.trim().to_string();
    let token = payload.token.trim().to_string();
    let cfg = tpa.get_config();
    let display = provider_display_name(&auth_type, &cfg);
    let allow_all = cfg_snapshot.base().get("AllowAllThirdAuthUsers").and_then(|v| v.as_bool()).unwrap_or(false);
    let allowed_keys: HashSet<String> = cfg_snapshot
        .base()
        .get("ThirdAuthLoginUserList")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    let matched = {
        let inner = tpa.inner.lock();
        let mut found = None;
        for u in &inner.users {
            if u.enable && u.typ == auth_type && u.id == token {
                if allow_all || allowed_keys.contains(&u.key) {
                    found = Some(u.clone());
                }
                break;
            }
        }
        found
    };
    let Some(matched) = matched else {
        tpa.add_log("warning", &format!("{} 身份验证失败 · 身份验证失败，未取得可用的认证结果", display));
        return json_no_store(json!({"msg": "OAuth 令牌错误", "need2FA": false, "ret": 2}));
    };
    let skip_two_fa = cfg_snapshot.base().get("ThirdAuthLoginSkipTwoFA").and_then(|v| v.as_bool()).unwrap_or(false);
    if !matched.two_fa_key.is_empty() && !skip_two_fa {
        let digits = cfg_snapshot.base().get("TwoFADigits").and_then(|v| v.as_i64()).unwrap_or(6);
        let digits = if digits <= 0 { 6 } else { digits as usize };
        if !crate::totp::verify_totp_digits(&matched.two_fa_key, &payload.two_fa, digits) {
            tpa.add_log("warning", &format!("{} 身份验证失败 · 2FA 验证码校验失败", display));
            return json_no_store(json!({"msg": "OAuth 令牌错误", "need2FA": true, "ret": 2}));
        }
    }
    state.auth.sessions.clear();
    let account = if !matched.name.is_empty() { matched.name.clone() }
        else if !matched.id.is_empty() { matched.id.clone() }
        else { matched.key.clone() };
    let hours = cfg_snapshot.base().get("TokenExpirationHour").and_then(|v| v.as_i64()).unwrap_or(24);
    let session_obj = state.auth.create_session(&account, hours);
    {
        let mut inner = tpa.inner.lock();
        if let Some(u) = inner.users.iter_mut().find(|u| u.key == matched.key) {
            u.update_time = now_unix_nanos();
        }
        tpa.save_locked(&inner);
    }
    let label = if !matched.name.is_empty() { matched.name.clone() }
        else if !matched.id.is_empty() { matched.id.clone() }
        else { matched.key.clone() };
    tpa.add_log("info", &format!("{} 身份验证通过 · 账号 {}", display, label));
    let frontend = frontend_setting(&state);
    let safe_url_raw = cfg_snapshot.base().get("SafeURL").and_then(|v| v.as_str()).unwrap_or("").to_string();
    json_no_store(json!({
        "frontendsetting": frontend,
        "msg": "管理员后台登录成功。",
        "ret": 0,
        "safeURL": safe_url_raw,
        "token": session_obj.token
    }))
}

fn frontend_setting(state: &AppState) -> Value {
    let base = state.config.base_for_api();
    let field = |key: &str| base.get(key).cloned().unwrap_or(Value::Null);
    let accent = match base.get("FrontendAccent").and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => Value::String(s.to_string()),
        _ => Value::String("blue".to_string()),
    };
    json!({
        "Background": field("Background"),
        "BackgroundBlur": field("BackgroundBlur"),
        "BackgroundColor": field("BackgroundColor"),
        "BackgroundImage": field("BackgroundImage"),
        "EnableCustomBackgroundColor": field("EnableCustomBackgroundColor"),
        "EnableCustomBackgroundImage": field("EnableCustomBackgroundImage"),
        "FrontendAccent": accent,
        "FrontendAccentPalette": field("FrontendAccentPalette"),
        "FrontendDisableAutoExpandLeftMenu": field("FrontendDisableAutoExpandLeftMenu"),
        "FrontendLanguage": field("FrontendLanguage"),
        "FrontendTheme": field("FrontendTheme"),
        "LoginAppearance": field("LoginAppearance"),
        "PageTitlePrefix": field("PageTitlePrefix")
    })
}

fn derive_oidc_endpoint(auth_endpoint: &str, leaf: &str) -> String {
    let Ok(mut u) = url::Url::parse(auth_endpoint) else { return String::new(); };
    let path = u.path().trim_end_matches('/').to_string();
    let new_path = if let Some(prefix) = path.strip_suffix("/authorize") {
        format!("{}/{}", prefix, leaf)
    } else if let Some(prefix) = path.strip_suffix("/auth") {
        format!("{}/{}", prefix, leaf)
    } else if let Some(prefix) = path.rsplit_once('/').map(|(p, _)| p) {
        format!("{}/{}", prefix, leaf)
    } else {
        format!("/{}", leaf)
    };
    u.set_path(&new_path);
    u.set_query(None);
    u.set_fragment(None);
    u.to_string()
}

async fn oauth_callback(State(state): State<Arc<AppState>>, method: &Method, query: &str, body: &[u8]) -> Response {
    let mut params = query_map(query);
    if method == Method::POST && !body.is_empty() {
        let ct = ""; // body may be JSON or form-urlencoded
        let _ = ct;
        if let Ok(v) = serde_json::from_slice::<Value>(body) {
            if let Some(obj) = v.as_object() {
                for (k, val) in obj {
                    if let Some(s) = val.as_str() { params.insert(k.clone(), s.to_string()); }
                }
            }
        } else {
            for (k, v) in url::form_urlencoded::parse(body) {
                params.insert(k.into_owned(), v.into_owned());
            }
        }
    }
    let auth_type = params.get("type").cloned().unwrap_or_else(|| "oidc".into());
    let state_token = params.get("state").cloned().unwrap_or_default();
    let code = params.get("code").cloned().unwrap_or_default();
    let error_html = |msg: &str, code: StatusCode| {
        let mut resp = Response::builder()
            .status(code)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .body(Body::from(format!(
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>Lucky OAuth</title></head><body><p id=\"lucky-oauth-error\">{}</p><p>Authorization failed. You can close this window.</p></body></html>",
                msg.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
            )))
            .unwrap();
        resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp
    };
    if code.is_empty() {
        return error_html("missing authorization code", StatusCode::BAD_REQUEST);
    }
    let tpa = state.thirdparty.clone();
    let cfg = tpa.get_config();
    if auth_type != "oidc" || !ThirdPartyManager::is_local_oidc(&cfg, &auth_type) {
        return error_html("OIDC callback is not configured", StatusCode::BAD_REQUEST);
    }
    if !state_token.is_empty() {
        if !tpa.oidc_states.lock().contains_key(&state_token) {
            return error_html("invalid authorization state", StatusCode::BAD_REQUEST);
        }
    }
    let token_url = derive_oidc_endpoint(&cfg.oidc_authorization_endpoint, "token");
    let userinfo_url = derive_oidc_endpoint(&cfg.oidc_authorization_endpoint, "userinfo");
    let client = relay_client(state.config.snapshot().base().get("HttpClientTimeout").and_then(|v| v.as_i64()).unwrap_or(15));
    let mut form_pairs: Vec<(String, String)> = vec![
        ("grant_type".into(), "authorization_code".into()),
        ("code".into(), code.clone()),
        ("redirect_uri".into(), cfg.oidc_redirect_uri.clone()),
        ("client_id".into(), cfg.oidc_client_id.clone()),
    ];
    let secret = tpa.oidc_client_secret();
    if !secret.is_empty() {
        form_pairs.push(("client_secret".into(), secret));
    }
    let encoded: String = form_pairs.iter().map(|(k, v)| format!("{}={}", go_query_escape(k), go_query_escape(v))).collect::<Vec<_>>().join("&");
    let token_resp = client
        .post(&token_url)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .body(encoded)
        .send()
        .await;
    let token_resp = match token_resp {
        Ok(r) => r,
        Err(e) => {
            if !state_token.is_empty() {
                if let Some(st) = tpa.oidc_states.lock().get_mut(&state_token) {
                    st.error = Some(format!("token request failed: {}", e));
                }
            }
            return error_html(&format!("token request failed: {}", e), StatusCode::BAD_GATEWAY);
        }
    };
    let token_status = token_resp.status();
    let token_text = token_resp.text().await.unwrap_or_default();
    if !token_status.is_success() {
        if !state_token.is_empty() {
            if let Some(st) = tpa.oidc_states.lock().get_mut(&state_token) {
                st.error = Some(format!("token endpoint status {}", token_status.as_u16()));
            }
        }
        return error_html(&format!("token endpoint returned HTTP {}", token_status.as_u16()), StatusCode::BAD_GATEWAY);
    }
    let token_json: Value = match serde_json::from_str(&token_text) {
        Ok(v) => v,
        Err(e) => {
            if !state_token.is_empty() {
                if let Some(st) = tpa.oidc_states.lock().get_mut(&state_token) {
                    st.error = Some(format!("invalid token response: {}", e));
                }
            }
            return error_html("invalid token response", StatusCode::BAD_GATEWAY);
        }
    };
    let access_token = token_json.get("access_token").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let refresh_token = token_json.get("refresh_token").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if access_token.is_empty() {
        let msg = token_json.get("error_description").and_then(|v| v.as_str())
            .or_else(|| token_json.get("error").and_then(|v| v.as_str()))
            .unwrap_or("token response missing access_token");
        if !state_token.is_empty() {
            if let Some(st) = tpa.oidc_states.lock().get_mut(&state_token) {
                st.error = Some(msg.to_string());
            }
        }
        return error_html(msg, StatusCode::BAD_GATEWAY);
    }
    let ui_resp = client
        .get(&userinfo_url)
        .header(header::AUTHORIZATION, format!("Bearer {}", access_token))
        .header(header::ACCEPT, "application/json")
        .send()
        .await;
    let ui_resp = match ui_resp {
        Ok(r) => r,
        Err(e) => {
            if !state_token.is_empty() {
                if let Some(st) = tpa.oidc_states.lock().get_mut(&state_token) {
                    st.error = Some(format!("userinfo request failed: {}", e));
                }
            }
            return error_html(&format!("userinfo request failed: {}", e), StatusCode::BAD_GATEWAY);
        }
    };
    let ui_status = ui_resp.status();
    let ui_text = ui_resp.text().await.unwrap_or_default();
    if !ui_status.is_success() {
        let msg = format!("userinfo endpoint status {}", ui_status.as_u16());
        if !state_token.is_empty() {
            if let Some(st) = tpa.oidc_states.lock().get_mut(&state_token) {
                st.error = Some(msg.clone());
            }
        }
        return error_html(&msg, StatusCode::BAD_GATEWAY);
    }
    let ui_json: Value = match serde_json::from_str(&ui_text) {
        Ok(v) => v,
        Err(_) => {
            if !state_token.is_empty() {
                if let Some(st) = tpa.oidc_states.lock().get_mut(&state_token) {
                    st.error = Some("invalid userinfo response".into());
                }
            }
            return error_html("invalid userinfo response", StatusCode::BAD_GATEWAY);
        }
    };
    let Some(ui_obj) = ui_json.as_object() else {
        return error_html("invalid userinfo response", StatusCode::BAD_GATEWAY);
    };
    let get_any = |names: &[&str]| -> String {
        for n in names {
            if let Some(Value::String(s)) = ci_get(ui_obj, &[n]) {
                if !s.is_empty() { return s.clone(); }
            }
            if let Some(Value::Number(n)) = ci_get(ui_obj, &[n]) {
                return n.to_string();
            }
        }
        String::new()
    };
    let info = TpaOAuthUserInfo {
        typ: auth_type.clone(),
        id: get_any(&["sub", "id", "ID"]),
        name: get_any(&["name", "preferred_username", "Name"]),
        avatar: get_any(&["picture", "avatar", "Avatar"]),
        email: get_any(&["email", "EMail", "Email"]),
        phone: get_any(&["phone_number", "phone", "Phone"]),
        refresh_token,
        access_token,
    };
    if info.id.is_empty() {
        if !state_token.is_empty() {
            if let Some(st) = tpa.oidc_states.lock().get_mut(&state_token) {
                st.error = Some("empty user info".into());
            }
        }
        return error_html("userinfo response missing subject", StatusCode::BAD_GATEWAY);
    }
    if !state_token.is_empty() {
        tpa.cache.lock().insert(format!("{}\0{}", auth_type, state_token), info.clone());
        if let Some(st) = tpa.oidc_states.lock().get_mut(&state_token) {
            st.user_info = Some(info.clone());
            st.completed = true;
            st.error = None;
        }
        tpa.add_log("info", &format!("{} OAuth 回调已完成 · 账号 {}", provider_display_name(&auth_type, &cfg), if info.name.is_empty() { info.id.clone() } else { info.name.clone() }));
    }
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from("<!doctype html><html><head><meta charset=\"utf-8\"><title>Lucky OAuth</title></head><body><p id=\"lucky-oauth-ok\">Authorization completed. You can close this window.</p></body></html>"))
        .unwrap();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}
