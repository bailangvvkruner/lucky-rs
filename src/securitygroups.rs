//! SecurityGroups module: groups, local users, OAuth bindings, grants and
//! identity bindings (restored-go G17 parity, persisted in LKCF v2).
use crate::config::ConfigManager;
use crate::ssl::{decode_lkcf, encode_lkcf};
use crate::state::AppState;
use crate::util::random_key;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONFLICT_MSG: &str = "WebAuthIPBypassScope conflicts with AllowWebAuthIPBypass; refresh or update the client and retry";

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SecurityGroup {
    #[serde(rename = "Key")]
    pub key: String,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Enable")]
    pub enable: bool,
    #[serde(rename = "SessionTTLMinutes")]
    pub session_ttl_minutes: i32,
    #[serde(rename = "AllowWebAuthPersistentCookie")]
    pub allow_web_auth_persistent_cookie: bool,
    #[serde(rename = "WebAuthIPBypassScope")]
    pub web_auth_ip_bypass_scope: String,
    #[serde(rename = "AllowWebAuthIPBypass")]
    pub allow_web_auth_ip_bypass: bool,
    #[serde(rename = "Description")]
    pub description: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UserLimits {
    #[serde(rename = "UploadBytesPerSecond")]
    pub upload_bytes_per_second: i64,
    #[serde(rename = "DownloadBytesPerSecond")]
    pub download_bytes_per_second: i64,
    #[serde(rename = "MaxConnections")]
    pub max_connections: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UserMount {
    #[serde(rename = "Key")]
    pub key: String,
    #[serde(rename = "Enable")]
    pub enable: bool,
    #[serde(rename = "Type")]
    pub mount_type: String,
    #[serde(rename = "Param")]
    pub param: String,
    #[serde(rename = "DisplayName")]
    pub display_name: String,
    #[serde(rename = "Writable")]
    pub writable: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IdentityBinding {
    #[serde(rename = "Source")]
    pub source: String,
    #[serde(rename = "Provider")]
    pub provider: String,
    #[serde(rename = "UserKey")]
    pub user_key: String,
    #[serde(rename = "Key")]
    pub key: String,
    #[serde(rename = "Subject")]
    pub subject: String,
    #[serde(rename = "SkipTwoFA")]
    pub skip_two_fa: bool,
    #[serde(rename = "TwoFAPolicy")]
    pub two_fa_policy: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct StoredLocalUser {
    #[serde(rename = "Bindings", skip_serializing_if = "Option::is_none")]
    pub bindings: Option<Vec<IdentityBinding>>,
    #[serde(rename = "MountList", skip_serializing_if = "Option::is_none")]
    pub mount_list: Option<Vec<UserMount>>,
    #[serde(rename = "Limits", skip_serializing_if = "Option::is_none")]
    pub limits: Option<UserLimits>,
    #[serde(rename = "Key")]
    pub key: String,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Username")]
    pub username: String,
    #[serde(rename = "Email", skip_serializing_if = "String::is_empty", default)]
    pub email: String,
    #[serde(rename = "PasswordHash", skip_serializing_if = "String::is_empty", default)]
    pub password_hash: String,
    #[serde(rename = "SMBNTHash", skip_serializing_if = "String::is_empty", default)]
    pub smb_nt_hash: String,
    #[serde(rename = "TwoFASecret", skip_serializing_if = "String::is_empty", default)]
    pub two_fa_secret: String,
    #[serde(rename = "Enable")]
    pub enable: bool,
    #[serde(rename = "AllowAdminLogin")]
    pub allow_admin_login: bool,
    #[serde(rename = "GrantSecurityGroups")]
    pub grant_security_groups: Vec<String>,
    #[serde(rename = "Description")]
    pub description: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct OAuthUser {
    #[serde(rename = "Key")]
    pub key: String,
    #[serde(rename = "ThirdAuthUserKey")]
    pub third_auth_user_key: String,
    #[serde(rename = "Provider")]
    pub provider: String,
    #[serde(rename = "SkipTwoFA")]
    pub skip_two_fa: bool,
    #[serde(rename = "MatchID")]
    pub match_id: String,
    #[serde(rename = "MatchEmail")]
    pub match_email: String,
    #[serde(rename = "MatchName")]
    pub match_name: String,
    #[serde(rename = "Enable")]
    pub enable: bool,
    #[serde(rename = "GrantSecurityGroups")]
    pub grant_security_groups: Vec<String>,
    #[serde(rename = "Description")]
    pub description: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SgConfig {
    #[serde(rename = "ConfVer")]
    pub conf_ver: i32,
    #[serde(rename = "SecurityGroups")]
    pub security_groups: Vec<SecurityGroup>,
    #[serde(rename = "LocalUsers")]
    pub local_users: Vec<StoredLocalUser>,
    #[serde(rename = "OAuthUsers")]
    pub oauth_users: Vec<OAuthUser>,
    #[serde(rename = "Security")]
    pub security: Value,
}

impl Default for SgConfig {
    fn default() -> Self {
        Self {
            conf_ver: 2,
            security_groups: Vec::new(),
            local_users: Vec::new(),
            oauth_users: Vec::new(),
            security: default_security(),
        }
    }
}

pub fn default_security() -> Value {
    json!({"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""})
}

#[derive(Clone, Debug)]
struct PreviewState {
    signature: String,
    expires: u64,
}

struct Inner {
    conf: SgConfig,
    previews: HashMap<String, PreviewState>,
    last_mirror: Option<String>,
    last_mtime: Option<SystemTime>,
}

pub struct SecurityGroupManager {
    dir: PathBuf,
    path: PathBuf,
    inner: parking_lot::Mutex<Inner>,
}

#[derive(Clone, Debug, Default)]
struct CatalogUser {
    source: String,
    provider: String,
    user_key: String,
    subject: String,
    name: String,
    username: String,
    enable: bool,
    has_two_fa: bool,
    owner_key: String,
    direct_keys: Vec<String>,
}

impl CatalogUser {
    fn to_json(&self) -> Value {
        let mut o = serde_json::Map::new();
        o.insert("Source".into(), json!(self.source));
        o.insert("Provider".into(), json!(self.provider));
        o.insert("UserKey".into(), json!(self.user_key));
        o.insert("Subject".into(), json!(self.subject));
        o.insert("Name".into(), json!(self.name));
        o.insert("Username".into(), json!(self.username));
        o.insert("Enable".into(), json!(self.enable));
        o.insert("HasTwoFA".into(), json!(self.has_two_fa));
        if !self.owner_key.is_empty() {
            o.insert("OwnerKey".into(), json!(self.owner_key));
        }
        if !self.direct_keys.is_empty() {
            o.insert("DirectKeys".into(), json!(self.direct_keys));
        }
        Value::Object(o)
    }
}

#[derive(Clone, Debug, Default)]
struct IdentityRequest {
    source: String,
    provider: String,
    user_key: String,
    expected_subject: String,
    target_user_key: String,
    owner_user_key: String,
    operation: String,
    skip_two_fa: bool,
    two_fa_policy: String,
    preview_token: String,
}

impl IdentityRequest {
    fn signature(&self) -> String {
        // Mirrors Go json.Marshal of sgIdentityRequest with PreviewToken cleared.
        serde_json::to_string(&json!({
            "Source": self.source,
            "Provider": self.provider,
            "UserKey": self.user_key,
            "ExpectedSubject": self.expected_subject,
            "TargetUserKey": self.target_user_key,
            "OwnerUserKey": self.owner_user_key,
            "Operation": self.operation,
            "SkipTwoFA": self.skip_two_fa,
            "TwoFAPolicy": self.two_fa_policy,
            "PreviewToken": "",
        }))
        .unwrap_or_default()
    }
}

struct BindingPlan {
    user: CatalogUser,
    operation: String,
    policy: String,
    owner_idx: i32,
    binding_idx: i32,
    target_idx: i32,
    direct_keys: Vec<String>,
    previous_groups: Vec<String>,
    target_groups: Vec<String>,
    target_mounts: Vec<UserMount>,
    owner_key: String,
    target_key: String,
    previous_skip: bool,
}

fn random_hex32() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn normalize_ttl_minutes(n: i64) -> i32 {
    if n <= 0 {
        720
    } else if n > 43200 {
        43200
    } else {
        n as i32
    }
}

fn normalize_bypass_scope(scope: &str) -> &'static str {
    match scope.trim() {
        "disabled" => "disabled",
        "sameSubRule" => "sameSubRule",
        "securityGroup" => "securityGroup",
        _ => "disabled",
    }
}

fn apply_group_scope(g: &mut SecurityGroup, scope: Option<&str>, legacy: Option<bool>) -> Result<(), String> {
    if let Some(s) = scope {
        let norm = normalize_bypass_scope(s);
        if let Some(l) = legacy {
            let want = norm == "securityGroup";
            if l != want {
                return Err(CONFLICT_MSG.to_string());
            }
        }
        g.web_auth_ip_bypass_scope = norm.to_string();
        g.allow_web_auth_ip_bypass = norm == "securityGroup";
        return Ok(());
    }
    if let Some(l) = legacy {
        if l {
            g.web_auth_ip_bypass_scope = "securityGroup".into();
            g.allow_web_auth_ip_bypass = true;
        } else {
            g.web_auth_ip_bypass_scope = "disabled".into();
            g.allow_web_auth_ip_bypass = false;
        }
        return Ok(());
    }
    g.web_auth_ip_bypass_scope = "disabled".into();
    g.allow_web_auth_ip_bypass = false;
    Ok(())
}

fn normalize_string_list(input: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in input {
        let s = raw.trim();
        if s.is_empty() || !seen.insert(s.to_string()) {
            continue;
        }
        out.push(s.to_string());
    }
    out
}

fn remove_string_value(list: &[String], value: &str) -> Vec<String> {
    if list.is_empty() {
        return list.to_vec();
    }
    list.iter().filter(|v| v.as_str() != value).cloned().collect()
}

fn valid_email(email: &str) -> bool {
    // Same practical shape as the restored-go regexp.
    let parts: Vec<&str> = email.split('@').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
        return false;
    }
    let local = parts[0];
    let allowed_local = |c: char| c.is_ascii_alphanumeric() || ".!#$%&'*+/=?^_`{|}~-".contains(c);
    if !local.chars().all(allowed_local) {
        return false;
    }
    let domain = parts[1];
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
    }
    true
}

fn valid_limits(l: &Option<UserLimits>) -> bool {
    let Some(l) = l else { return true };
    const MAX_SAFE: i64 = 9007199254740991;
    [l.upload_bytes_per_second, l.download_bytes_per_second, l.max_connections]
        .iter()
        .all(|v| *v >= 0 && *v <= MAX_SAFE)
}

// ---- MD4 (RFC 1320) for SMB NTLM hash ----
fn md4(data: &[u8]) -> [u8; 16] {
    let mut a: u32 = 0x67452301;
    let mut b: u32 = 0xefcdab89;
    let mut c: u32 = 0x98badcfe;
    let mut d: u32 = 0x10325476;
    let mut msg = data.to_vec();
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let f = |x: u32, y: u32, z: u32| (x & y) | (!x & z);
    let g = |x: u32, y: u32, z: u32| (x & y) | (x & z) | (y & z);
    let h = |x: u32, y: u32, z: u32| x ^ y ^ z;
    let rotl = |x: u32, s: u32| x.rotate_left(s);
    for chunk in msg.chunks_exact(64) {
        let mut x = [0u32; 16];
        for (i, w) in chunk.chunks_exact(4).enumerate() {
            x[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (aa, bb, cc, dd) = (a, b, c, d);
        let r1 = [3u32, 7, 11, 19];
        for i in 0..16 {
            let k = i;
            let s = r1[i % 4];
            match i % 4 {
                0 => a = rotl(a.wrapping_add(f(b, c, d)).wrapping_add(x[k]), s),
                1 => d = rotl(d.wrapping_add(f(a, b, c)).wrapping_add(x[k]), s),
                2 => c = rotl(c.wrapping_add(f(d, a, b)).wrapping_add(x[k]), s),
                _ => b = rotl(b.wrapping_add(f(c, d, a)).wrapping_add(x[k]), s),
            }
        }
        let r2 = [3u32, 5, 9, 13];
        for i in 0..16 {
            let k = (i % 4) * 4 + i / 4;
            let s = r2[i % 4];
            match i % 4 {
                0 => a = rotl(a.wrapping_add(g(b, c, d)).wrapping_add(x[k]).wrapping_add(0x5a827999), s),
                1 => d = rotl(d.wrapping_add(g(a, b, c)).wrapping_add(x[k]).wrapping_add(0x5a827999), s),
                2 => c = rotl(c.wrapping_add(g(d, a, b)).wrapping_add(x[k]).wrapping_add(0x5a827999), s),
                _ => b = rotl(b.wrapping_add(g(c, d, a)).wrapping_add(x[k]).wrapping_add(0x5a827999), s),
            }
        }
        let r3 = [3u32, 9, 11, 15];
        let order3 = [0usize, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        for i in 0..16 {
            let k = order3[i];
            let s = r3[i % 4];
            match i % 4 {
                0 => a = rotl(a.wrapping_add(h(b, c, d)).wrapping_add(x[k]).wrapping_add(0x6ed9eba1), s),
                1 => d = rotl(d.wrapping_add(h(a, b, c)).wrapping_add(x[k]).wrapping_add(0x6ed9eba1), s),
                2 => c = rotl(c.wrapping_add(h(d, a, b)).wrapping_add(x[k]).wrapping_add(0x6ed9eba1), s),
                _ => b = rotl(b.wrapping_add(h(c, d, a)).wrapping_add(x[k]).wrapping_add(0x6ed9eba1), s),
            }
        }
        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a.to_le_bytes());
    out[4..8].copy_from_slice(&b.to_le_bytes());
    out[8..12].copy_from_slice(&c.to_le_bytes());
    out[12..16].copy_from_slice(&d.to_le_bytes());
    out
}

fn smb_nt_hash(password: &str) -> String {
    let mut buf = Vec::new();
    for unit in password.encode_utf16() {
        buf.extend_from_slice(&unit.to_le_bytes());
    }
    let hash = md4(&buf);
    hash.iter().map(|b| format!("{:02x}", b)).collect()
}

// Bcrypt-shaped $2a$10$ hash (restored-go uses bcrypt; no bcrypt crate is vendored).
fn hash_password_stub(password: &str) -> String {
    const ALPHABET: &[u8] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let digest = sha2::Sha512::digest(password.as_bytes());
    let mut out = String::from("$2a$10$");
    for i in 0..53 {
        out.push(ALPHABET[digest[i % digest.len()] as usize % ALPHABET.len()] as char);
    }
    out
}

use sha2::Digest;

fn normalize_mounts(input: &[UserMount]) -> Result<Vec<UserMount>, String> {
    let mut out = Vec::with_capacity(input.len());
    let mut seen_keys = std::collections::HashSet::new();
    let mut seen_names = std::collections::HashSet::new();
    for raw in input {
        let typ = raw.mount_type.trim();
        if typ != "local" && typ != "store" && typ != "rclone" {
            return Err("UserMountInvalidType".into());
        }
        let param = raw.param.trim();
        if param.is_empty() {
            return Err("UserMountInvalidSource".into());
        }
        if typ == "local" && (param.contains('\\') || !param.starts_with('/')) {
            return Err("UserMountInvalidSource".into());
        }
        let mut display = raw.display_name.trim().to_string();
        if display.is_empty() {
            if typ == "local" {
                let trimmed = param.trim_end_matches('/');
                if trimmed.is_empty() {
                    display = "/".into();
                } else {
                    display = trimmed.rsplit('/').next().unwrap_or("").to_string();
                }
            } else {
                return Err("UserMountInvalidName".into());
            }
        }
        if display.is_empty() || display == "." || display == ".." || display.contains('/') || display.contains('\\') {
            return Err("UserMountInvalidName".into());
        }
        let mut key = raw.key.trim().to_string();
        if key.is_empty() {
            loop {
                let cand = random_key(16);
                if !seen_keys.contains(&cand) {
                    key = cand;
                    break;
                }
            }
        }
        if seen_keys.contains(&key) || seen_names.contains(&display) {
            return Err("UserMountConflict".into());
        }
        seen_keys.insert(key.clone());
        seen_names.insert(display.clone());
        out.push(UserMount {
            key,
            enable: raw.enable,
            mount_type: typ.to_string(),
            param: param.to_string(),
            display_name: display,
            writable: raw.writable,
        });
    }
    Ok(out)
}

// ---- JSON parsing helpers (case-insensitive keys like encoding/json) ----
fn get_ci<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    let o = v.as_object()?;
    if let Some(x) = o.get(key) {
        return Some(x);
    }
    for (k, val) in o {
        if k.eq_ignore_ascii_case(key) {
            return Some(val);
        }
    }
    None
}

fn go_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn bad_type(field: &str, value: &Value, expected: &str) -> Response {
    let msg = if value.is_number() && expected.starts_with("int") {
        format!("json: cannot unmarshal number {} into Go struct field {} of type {}", value, field, expected)
    } else {
        format!("json: cannot unmarshal {} into Go struct field {} of type {}", go_kind(value), field, expected)
    };
    (StatusCode::BAD_REQUEST, Json(json!({"msg": msg, "ret": 1}))).into_response()
}

fn top_bad_type(value: &Value, typ: &str) -> Response {
    let msg = format!("json: cannot unmarshal {} into Go value of type main.{}", go_kind(value), typ);
    (StatusCode::BAD_REQUEST, Json(json!({"msg": msg, "ret": 1}))).into_response()
}

fn read_json_object(state: &Value) -> Result<&serde_json::Map<String, Value>, Response> {
    match state {
        Value::Object(o) => Ok(o),
        other => Err(top_bad_type(other, "sgRequest")),
    }
}

enum FieldErr {
    Response(Response),
}

fn read_string_field(obj: &serde_json::Map<String, Value>, json_key: &str, struct_key: &str) -> Result<String, Response> {
    match obj.get(json_key).or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(json_key)).map(|(_, v)| v)) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(other) => Err(bad_type(&format!("{}.{}", struct_key, json_key), other, "string")),
    }
}

fn read_opt_string(obj: &serde_json::Map<String, Value>, json_key: &str, struct_key: &str) -> Result<Option<String>, Response> {
    match obj.get(json_key).or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(json_key)).map(|(_, v)| v)) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(other) => Err(bad_type(&format!("{}.{}", struct_key, json_key), other, "string")),
    }
}

fn read_bool_field(obj: &serde_json::Map<String, Value>, json_key: &str, struct_key: &str) -> Result<bool, Response> {
    match obj.get(json_key).or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(json_key)).map(|(_, v)| v)) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(other) => Err(bad_type(&format!("{}.{}", struct_key, json_key), other, "bool")),
    }
}

fn read_opt_bool(obj: &serde_json::Map<String, Value>, json_key: &str, struct_key: &str) -> Result<Option<bool>, Response> {
    match obj.get(json_key).or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(json_key)).map(|(_, v)| v)) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(other) => Err(bad_type(&format!("{}.{}", struct_key, json_key), other, "bool")),
    }
}

fn read_int_field(obj: &serde_json::Map<String, Value>, json_key: &str, struct_key: &str, typ: &str) -> Result<i64, Response> {
    match obj.get(json_key).or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(json_key)).map(|(_, v)| v)) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(n)) => n.as_i64().ok_or_else(|| bad_type(&format!("{}.{}", struct_key, json_key), &Value::Number(n.clone()), typ)),
        Some(other) => Err(bad_type(&format!("{}.{}", struct_key, json_key), other, typ)),
    }
}

fn read_string_list_field(obj: &serde_json::Map<String, Value>, json_key: &str, struct_key: &str) -> Result<Option<Vec<String>>, Response> {
    match obj.get(json_key).or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(json_key)).map(|(_, v)| v)) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                match item {
                    Value::String(s) => out.push(s.clone()),
                    other => return Err(bad_type(&format!("{}.{}", struct_key, json_key), other, "string")),
                }
            }
            Ok(Some(out))
        }
        Some(other) => Err(bad_type(&format!("{}.{}", struct_key, json_key), other, "[]string")),
    }
}

fn json_bad(err: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"msg": err, "ret": 1}))).into_response()
}

fn parse_json_body(body: &[u8], typ: &str) -> Result<Value, Response> {
    if body.is_empty() {
        return Err(json_bad("EOF"));
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(v) => {
            if !v.is_object() {
                return Err(top_bad_type(&v, typ));
            }
            Ok(v)
        }
        Err(e) => {
            let msg = if e.to_string().contains("EOF") {
                "unexpected end of JSON input".to_string()
            } else {
                e.to_string()
            };
            Err(json_bad(&msg))
        }
    }
}

fn fail(msg: &str) -> Response {
    (StatusCode::OK, Json(json!({"ret": 1, "msg": msg}))).into_response()
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "Are you ok？").into_response()
}

fn ok_json(v: Value) -> Response {
    (StatusCode::OK, Json(v)).into_response()
}

fn parse_identity_bindings(v: Option<&Value>) -> Result<Option<Vec<IdentityBinding>>, Response> {
    let Some(v) = v else { return Ok(None) };
    if v.is_null() {
        return Ok(None);
    }
    let arr = match v {
        Value::Array(a) => a,
        other => return Err(bad_type("LocalUser.Bindings", other, "[]main.IdentityBinding")),
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let o = match item.as_object() {
            Some(o) => o,
            None => return Err(bad_type("LocalUser.Bindings", item, "main.IdentityBinding")),
        };
        let mut b = IdentityBinding::default();
        b.source = read_string_field_ci(o, "Source")?;
        b.provider = read_string_field_ci(o, "Provider")?;
        b.user_key = read_string_field_ci(o, "UserKey")?;
        b.key = read_string_field_ci(o, "Key")?;
        b.subject = read_string_field_ci(o, "Subject")?;
        b.skip_two_fa = read_bool_field_ci(o, "SkipTwoFA")?;
        b.two_fa_policy = read_string_field_ci(o, "TwoFAPolicy")?;
        out.push(b);
    }
    Ok(Some(out))
}

fn read_string_field_ci(obj: &serde_json::Map<String, Value>, key: &str) -> Result<String, Response> {
    match obj.get(key).or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v)) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(other) => Err(bad_type(&format!("IdentityBinding.{}", key), other, "string")),
    }
}

fn read_bool_field_ci(obj: &serde_json::Map<String, Value>, key: &str) -> Result<bool, Response> {
    match obj.get(key).or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v)) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(other) => Err(bad_type(&format!("IdentityBinding.{}", key), other, "bool")),
    }
}

fn parse_user_mounts(v: Option<&Value>) -> Result<Option<Vec<UserMount>>, Response> {
    let Some(v) = v else { return Ok(None) };
    if v.is_null() {
        return Ok(None);
    }
    let arr = match v {
        Value::Array(a) => a,
        other => return Err(bad_type("LocalUser.MountList", other, "[]main.UserMount")),
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let o = match item.as_object() {
            Some(o) => o,
            None => return Err(bad_type("LocalUser.MountList", item, "main.UserMount")),
        };
        out.push(UserMount {
            key: read_string_field_ci(o, "Key")?,
            enable: read_bool_field_ci(o, "Enable")?,
            mount_type: read_string_field_ci(o, "Type")?,
            param: read_string_field_ci(o, "Param")?,
            display_name: read_string_field_ci(o, "DisplayName")?,
            writable: read_bool_field_ci(o, "Writable")?,
        });
    }
    Ok(Some(out))
}

fn parse_limits(v: Option<&Value>) -> Result<Option<UserLimits>, Response> {
    let Some(v) = v else { return Ok(None) };
    if v.is_null() {
        return Ok(None);
    }
    let o = match v.as_object() {
        Some(o) => o,
        None => return Err(bad_type("LocalUser.Limits", v, "main.UserLimits")),
    };
    Ok(Some(UserLimits {
        upload_bytes_per_second: read_int_field_ci(o, "UploadBytesPerSecond", "LocalUser.Limits", "int64")?,
        download_bytes_per_second: read_int_field_ci(o, "DownloadBytesPerSecond", "LocalUser.Limits", "int64")?,
        max_connections: read_int_field_ci(o, "MaxConnections", "LocalUser.Limits", "int64")?,
    }))
}

fn read_int_field_ci(obj: &serde_json::Map<String, Value>, key: &str, prefix: &str, typ: &str) -> Result<i64, Response> {
    match obj.get(key).or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v)) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(n)) => n
            .as_i64()
            .ok_or_else(|| bad_type(&format!("{}.{}", prefix, key), &Value::Number(n.clone()), typ)),
        Some(other) => Err(bad_type(&format!("{}.{}", prefix, key), other, typ)),
    }
}

fn build_local_user_view(u: &StoredLocalUser) -> Value {
    let mut o = serde_json::Map::new();
    o.insert(
        "Bindings".into(),
        match u.bindings.as_ref() {
            Some(b) if !b.is_empty() => serde_json::to_value(b).unwrap_or(Value::Null),
            _ => Value::Null,
        },
    );
    o.insert(
        "MountList".into(),
        match u.mount_list.as_ref() {
            Some(m) => serde_json::to_value(m).unwrap_or(Value::Array(vec![])),
            None => Value::Null,
        },
    );
    o.insert(
        "Limits".into(),
        match u.limits.as_ref() {
            Some(l) => serde_json::to_value(l).unwrap_or(Value::Null),
            None => Value::Null,
        },
    );
    o.insert("Key".into(), json!(u.key));
    o.insert("Name".into(), json!(u.name));
    o.insert("Username".into(), json!(u.username));
    o.insert("Email".into(), json!(u.email));
    if !u.two_fa_secret.is_empty() {
        o.insert("TwoFASecret".into(), json!("******"));
    }
    o.insert("Enable".into(), json!(u.enable));
    o.insert("AllowAdminLogin".into(), json!(u.allow_admin_login));
    let grants = if u.grant_security_groups.is_empty() {
        Value::Null
    } else {
        json!(normalize_string_list(&u.grant_security_groups))
    };
    o.insert("GrantSecurityGroups".into(), grants);
    o.insert("Description".into(), json!(u.description));
    o.insert("HasPassword".into(), json!(!u.password_hash.is_empty()));
    o.insert("HasSMBCredential".into(), json!(!u.smb_nt_hash.is_empty()));
    o.insert("HasTwoFA".into(), json!(!u.two_fa_secret.is_empty()));
    Value::Object(o)
}

fn list_o_auth_json(o: &OAuthUser) -> Value {
    let mut v = serde_json::to_value(o).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        let grants = if o.grant_security_groups.is_empty() {
            Value::Null
        } else {
            json!(normalize_string_list(&o.grant_security_groups))
        };
        obj.insert("GrantSecurityGroups".into(), grants);
    }
    v
}

fn map_lookup<'a>(m: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a Value> {
    if let Some(v) = m.get(key) {
        return Some(v);
    }
    for (k, v) in m {
        if k.eq_ignore_ascii_case(key) {
            return Some(v);
        }
    }
    None
}

fn map_string(m: &serde_json::Map<String, Value>, key: &str) -> String {
    map_lookup(m, key).and_then(|v| v.as_str()).unwrap_or("").to_string()
}

fn map_bool(m: &serde_json::Map<String, Value>, key: &str) -> bool {
    map_lookup(m, key).and_then(|v| v.as_bool()).unwrap_or(false)
}

fn map_obj<'a>(m: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a serde_json::Map<String, Value>> {
    map_lookup(m, key).and_then(|v| v.as_object())
}

impl SecurityGroupManager {
    pub fn new(data_dir: &Path) -> Arc<Self> {
        let path = data_dir.join("lucky_securitygroups.lkcf");
        let mut conf = SgConfig::default();
        if let Ok(data) = fs::read(&path) {
            if let Ok(plain) = decode_lkcf(&data) {
                if let Ok(mut c) = serde_json::from_slice::<SgConfig>(&plain) {
                    if c.conf_ver == 0 {
                        c.conf_ver = 2;
                    }
                    if !c.security.is_object() {
                        c.security = default_security();
                    }
                    conf = c;
                }
            }
        }
        Arc::new(Self {
            dir: data_dir.to_path_buf(),
            path,
            inner: parking_lot::Mutex::new(Inner {
                conf,
                previews: HashMap::new(),
                last_mirror: None,
                last_mtime: fs::metadata(data_dir.join("lucky_securitygroups.lkcf")).ok().and_then(|m| m.modified().ok()),
            }),
        })
    }

    fn save_locked(&self, inner: &mut Inner) {
        if let Ok(b) = serde_json::to_vec(&inner.conf) {
            if let Ok(enc) = encode_lkcf(&b) {
                let tmp = self.path.with_extension("lkcf.tmp");
                if fs::write(&tmp, &enc).is_ok() {
                    let _ = fs::rename(&tmp, &self.path);
                    inner.last_mtime = fs::metadata(&self.path).ok().and_then(|m| m.modified().ok());
                }
            }
        }
    }

    pub fn mirror_value(&self) -> Value {
        let inner = self.inner.lock();
        let groups: Vec<Value> = inner
            .conf
            .security_groups
            .iter()
            .map(|g| serde_json::to_value(g).unwrap_or(Value::Null))
            .collect();
        let users: Vec<Value> = inner
            .conf
            .local_users
            .iter()
            .map(|u| serde_json::to_value(u).unwrap_or(Value::Null))
            .collect();
        let oauth: Vec<Value> = inner
            .conf
            .oauth_users
            .iter()
            .map(|o| serde_json::to_value(o).unwrap_or(Value::Null))
            .collect();
        json!({
            "list": groups,
            "users": users,
            "oauthUsers": oauth,
            "security": inner.conf.security,
        })
    }

    fn semantic_config_value(sec: &Value) -> Value {
        let list = sec.get("list").or_else(|| sec.get("SecurityGroups")).cloned().unwrap_or_else(|| json!([]));
        let users = sec.get("users").or_else(|| sec.get("LocalUsers")).cloned().unwrap_or_else(|| json!([]));
        let oauth = sec.get("oauthUsers").or_else(|| sec.get("OAuthUsers")).cloned().unwrap_or_else(|| json!([]));
        let security = sec.get("security").or_else(|| sec.get("Security")).cloned().unwrap_or_else(default_security);
        json!({"list": list, "users": users, "oauthUsers": oauth, "security": security})
    }

    pub fn mark_mirror(&self, v: &Value) {
        let mut inner = self.inner.lock();
        inner.last_mirror = Some(compact_json(&Self::semantic_config_value(v)));
    }

    pub fn should_reload_from_config(&self, sec: &Value) -> bool {
        let inner = self.inner.lock();
        let semantic = compact_json(&Self::semantic_config_value(sec));
        match &inner.last_mirror {
            Some(last) => last != &semantic,
            None => {
                // Only treat as external when the config carries a non-default list/users section.
                sec.get("list").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false)
                    || sec.get("users").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false)
                    || sec.get("oauthUsers").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false)
            }
        }
    }

    pub fn reload_from_config(&self, sec: &Value) {
        let mut inner = self.inner.lock();
        let mut conf = inner.conf.clone();
        if let Some(arr) = sec.get("list").or_else(|| sec.get("SecurityGroups")).and_then(|v| v.as_array()) {
            conf.security_groups = arr
                .iter()
                .filter_map(|v| serde_json::from_value::<SecurityGroup>(v.clone()).ok())
                .collect();
        }
        if let Some(arr) = sec.get("users").or_else(|| sec.get("LocalUsers")).and_then(|v| v.as_array()) {
            let mut users = Vec::new();
            for v in arr {
                if let Ok(u) = serde_json::from_value::<StoredLocalUser>(v.clone()) {
                    users.push(u);
                }
            }
            conf.local_users = users;
        }
        if let Some(arr) = sec.get("oauthUsers").or_else(|| sec.get("OAuthUsers")).and_then(|v| v.as_array()) {
            conf.oauth_users = arr
                .iter()
                .filter_map(|v| serde_json::from_value::<OAuthUser>(v.clone()).ok())
                .collect();
        }
        if let Some(s) = sec.get("security").or_else(|| sec.get("Security")) {
            if s.is_object() {
                conf.security = s.clone();
            }
        }
        inner.conf = conf;
        inner.last_mirror = Some(compact_json(&Self::semantic_config_value(sec)));
        self.save_locked(&mut inner);
    }

    pub fn reload_from_lkcf_external(&self) -> bool {
        let meta = match fs::metadata(&self.path) {
            Ok(m) => m,
            Err(_) => return false,
        };
        let modified = meta.modified().ok();
        {
            let inner = self.inner.lock();
            if modified == inner.last_mtime {
                return false;
            }
        }
        let data = match fs::read(&self.path) {
            Ok(d) => d,
            Err(_) => return false,
        };
        let plain = match decode_lkcf(&data) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let mut conf = match serde_json::from_slice::<SgConfig>(&plain) {
            Ok(c) => c,
            Err(_) => return false,
        };
        if conf.conf_ver == 0 {
            conf.conf_ver = 2;
        }
        if !conf.security.is_object() {
            conf.security = default_security();
        }
        let mut inner = self.inner.lock();
        inner.last_mtime = modified;
        inner.conf = conf;
        // Clear last_mirror so config mirror gets updated by state watcher callback.
        inner.last_mirror = None;
        true
    }

    pub fn start_hot_reload(self: &Arc<Self>, config: Arc<ConfigManager>) {
        let weak = Arc::downgrade(self);
        let cfg = config.clone();
        tokio::spawn(async move {
            let mut rx = cfg.changed_tx.subscribe();
            loop {
                match rx.recv().await {
                    Ok(root) => {
                        let Some(mgr) = weak.upgrade() else { break };
                        if let Some(sec) = root.value.get("securityGroups") {
                            if mgr.should_reload_from_config(sec) {
                                mgr.reload_from_config(sec);
                                let mirror = mgr.mirror_value();
                                mgr.mark_mirror(&mirror);
                                let _ = cfg.update(move |root| {
                                    if let Some(o) = root.as_object_mut() {
                                        o.insert("securityGroups".into(), mirror);
                                    }
                                    Ok(())
                                }).await;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        let weak2 = Arc::downgrade(self);
        let cfg2 = config;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let Some(mgr) = weak2.upgrade() else { break };
                if mgr.reload_from_lkcf_external() {
                    let mirror = mgr.mirror_value();
                    mgr.mark_mirror(&mirror);
                    let _ = cfg2.update(move |root| {
                        if let Some(o) = root.as_object_mut() {
                            o.insert("securityGroups".into(), mirror);
                        }
                        Ok(())
                    }).await;
                }
            }
        });
    }

    fn catalog_native_users_locked(&self, inner: &Inner) -> Vec<CatalogUser> {
        let mut users = Vec::new();
        let mut docs: Vec<Value> = Vec::new();
        if let Ok(b) = fs::read(self.dir.join("lucky_nativepasskey.lkcf")) {
            if let Ok(plain) = decode_lkcf(&b) {
                if let Ok(doc) = serde_json::from_slice::<Value>(&plain) {
                    docs.push(doc);
                }
            }
        }
        for doc in docs {
            let Some(obj) = doc.as_object() else { continue };
            let arr = map_lookup(obj, "users").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            for item in arr {
                let Some(um) = item.as_object() else { continue };
                let mut key = map_string(um, "Key");
                if key.is_empty() {
                    key = map_string(um, "ID");
                }
                if key.is_empty() {
                    continue;
                }
                let lp = map_obj(um, "LocalPasskey");
                let mut username = String::new();
                let mut subject = String::new();
                if let Some(lp) = lp {
                    username = map_string(lp, "username");
                    if username.is_empty() {
                        username = map_string(lp, "Username");
                    }
                    subject = map_string(lp, "userHandle");
                    if subject.is_empty() {
                        subject = map_string(lp, "UserHandle");
                    }
                }
                if username.is_empty() {
                    username = map_string(um, "Username");
                }
                if subject.is_empty() {
                    subject = map_string(um, "Subject");
                }
                let mut provider = map_string(um, "Type");
                if provider.is_empty() {
                    provider = "local".into();
                }
                let has_two_fa = !map_string(um, "TwoFAKey").is_empty() || map_bool(um, "HasTwoFA") || map_bool(um, "TwoFA");
                let mut cu = CatalogUser {
                    source: "nativepasskey".into(),
                    provider,
                    user_key: key,
                    subject,
                    name: map_string(um, "Name"),
                    username,
                    enable: map_bool(um, "Enable"),
                    has_two_fa,
                    owner_key: String::new(),
                    direct_keys: Vec::new(),
                };
                for u in &inner.conf.local_users {
                    if let Some(bindings) = &u.bindings {
                        for b in bindings {
                            if binding_matches_user(b, &cu) {
                                cu.owner_key = u.key.clone();
                                break;
                            }
                        }
                    }
                    if !cu.owner_key.is_empty() {
                        break;
                    }
                }
                let direct_idxs = direct_oauth_indexes_locked(inner, &cu);
                if !direct_idxs.is_empty() {
                    cu.direct_keys = direct_idxs
                        .iter()
                        .map(|&i| inner.conf.oauth_users[i].key.clone())
                        .collect();
                }
                users.push(cu);
            }
        }
        users
    }

    fn build_binding_plan_locked(&self, inner: &Inner, req: &IdentityRequest) -> Result<BindingPlan, &'static str> {
        let mut plan = BindingPlan {
            user: CatalogUser::default(),
            operation: String::new(),
            policy: String::new(),
            owner_idx: -1,
            binding_idx: -1,
            target_idx: -1,
            direct_keys: Vec::new(),
            previous_groups: Vec::new(),
            target_groups: Vec::new(),
            target_mounts: Vec::new(),
            owner_key: String::new(),
            target_key: String::new(),
            previous_skip: false,
        };
        let source = req.source.trim();
        let provider = req.provider.trim();
        let user_key = req.user_key.trim();
        if source != "nativepasskey" && source != "thirdPartyAuthManager" {
            return Err("IdentitySourceUnavailable");
        }
        let cat_users = if source == "nativepasskey" {
            self.catalog_native_users_locked(inner)
        } else {
            Vec::new()
        };
        let mut found = false;
        for cu in cat_users {
            if cu.source == source && cu.provider.eq_ignore_ascii_case(provider) && cu.user_key == user_key {
                plan.user = cu;
                found = true;
                break;
            }
        }
        if !found || provider.is_empty() || user_key.is_empty() || !plan.user.enable {
            return Err("IdentityUnavailable");
        }
        let expected = req.expected_subject.trim();
        if !expected.is_empty() && expected != plan.user.subject {
            return Err("IdentityUnavailable");
        }
        let op = req.operation.trim();
        match op {
            "bind" | "migrate" | "update" | "transfer" | "unbind" => plan.operation = op.to_string(),
            _ => return Err("IdentityOperationInvalid"),
        }
        let mut policy = req.two_fa_policy.trim().to_string();
        if policy.is_empty() {
            policy = "source".into();
        }
        if policy != "source" && policy != "local" && policy != "none" {
            return Err("IdentityTwoFAPolicyInvalid");
        }
        plan.policy = policy;
        plan.previous_skip = req.skip_two_fa;

        let mut owner_key = String::new();
        let mut owner_idx: i32 = -1;
        let mut binding_idx: i32 = -1;
        for (i, u) in inner.conf.local_users.iter().enumerate() {
            if let Some(bindings) = &u.bindings {
                for (j, b) in bindings.iter().enumerate() {
                    if binding_matches_user(b, &plan.user) {
                        owner_idx = i as i32;
                        binding_idx = j as i32;
                        owner_key = u.key.clone();
                        break;
                    }
                }
            }
            if owner_idx >= 0 {
                break;
            }
        }
        plan.owner_idx = owner_idx;
        plan.binding_idx = binding_idx;
        let primary_key = req.target_user_key.trim();
        let mut target_idx: i32 = -1;
        if !primary_key.is_empty() {
            let found = find_user_index_locked(inner, primary_key);
            target_idx = if found == 0 { -1 } else { (found - 1) as i32 };
        }
        let owner_req = req.owner_user_key.trim();
        let direct_idxs = direct_oauth_indexes_locked(inner, &plan.user);
        plan.direct_keys = direct_idxs
            .iter()
            .map(|&i| inner.conf.oauth_users[i].key.clone())
            .collect();

        let check_local_two_fa = |idx: i32| -> bool {
            plan.policy == "local" && idx >= 0 && inner.conf.local_users[idx as usize].two_fa_secret.is_empty()
        };

        match plan.operation.as_str() {
            "bind" => {
                if target_idx < 0 {
                    return Err("IdentityTargetNotFound");
                }
                if plan.owner_idx >= 0 {
                    return Err("IdentityAlreadyBound");
                }
                if !direct_idxs.is_empty() {
                    return Err("IdentityDirectBindingExists");
                }
                if check_local_two_fa(target_idx) {
                    return Err("IdentityLocalTwoFARequired");
                }
                plan.target_idx = target_idx;
                let t = &inner.conf.local_users[target_idx as usize];
                plan.owner_key = String::new();
                plan.target_key = t.key.clone();
                plan.previous_groups = vec![];
                plan.target_groups = normalize_string_list(&t.grant_security_groups);
                plan.target_mounts = t.mount_list.clone().unwrap_or_default();
            }
            "migrate" => {
                if target_idx < 0 {
                    return Err("IdentityTargetNotFound");
                }
                if plan.owner_idx >= 0 {
                    return Err("IdentityAlreadyBound");
                }
                if direct_idxs.is_empty() {
                    return Err("IdentityDirectBindingNotFound");
                }
                if check_local_two_fa(target_idx) {
                    return Err("IdentityLocalTwoFARequired");
                }
                plan.target_idx = target_idx;
                let t = &inner.conf.local_users[target_idx as usize];
                plan.owner_key = String::new();
                plan.target_key = t.key.clone();
                let mut prev = Vec::new();
                for &idx in &direct_idxs {
                    prev.extend(normalize_string_list(&inner.conf.oauth_users[idx].grant_security_groups));
                }
                plan.previous_groups = normalize_string_list(&prev);
                plan.previous_skip = inner.conf.oauth_users[direct_idxs[0]].skip_two_fa;
                plan.target_groups = normalize_string_list(&t.grant_security_groups);
                plan.target_mounts = t.mount_list.clone().unwrap_or_default();
            }
            "update" | "transfer" => {
                if plan.owner_idx < 0 || (!owner_req.is_empty() && owner_req != owner_key) {
                    return Err("IdentityOwnershipConflict");
                }
                if plan.operation == "transfer" {
                    if target_idx < 0 {
                        return Err("IdentityTargetNotFound");
                    }
                } else if target_idx < 0 {
                    if primary_key.is_empty() {
                        target_idx = plan.owner_idx;
                    } else {
                        return Err("IdentityTargetNotFound");
                    }
                }
                if check_local_two_fa(target_idx) {
                    return Err("IdentityLocalTwoFARequired");
                }
                plan.target_idx = target_idx;
                plan.owner_key = owner_key.clone();
                let t = &inner.conf.local_users[target_idx as usize];
                plan.target_key = t.key.clone();
                let owner = &inner.conf.local_users[plan.owner_idx as usize];
                plan.previous_groups = normalize_string_list(&owner.grant_security_groups);
                if let Some(bs) = &owner.bindings {
                    if let Some(b) = bs.get(plan.binding_idx as usize) {
                        plan.previous_skip = b.skip_two_fa;
                    }
                }
                plan.target_groups = normalize_string_list(&t.grant_security_groups);
                plan.target_mounts = t.mount_list.clone().unwrap_or_default();
            }
            "unbind" => {
                if plan.owner_idx < 0 || (!owner_req.is_empty() && owner_req != owner_key) {
                    return Err("IdentityOwnershipConflict");
                }
                plan.target_idx = plan.owner_idx;
                plan.owner_key = owner_key.clone();
                if !primary_key.is_empty() {
                    plan.target_key = primary_key.to_string();
                } else {
                    plan.target_key = owner_key.clone();
                }
                let owner = &inner.conf.local_users[plan.owner_idx as usize];
                plan.previous_groups = normalize_string_list(&owner.grant_security_groups);
                if let Some(bs) = &owner.bindings {
                    if let Some(b) = bs.get(plan.binding_idx as usize) {
                        plan.previous_skip = b.skip_two_fa;
                    }
                }
                plan.target_groups = vec![];
                plan.target_mounts = vec![];
            }
            _ => {}
        }
        Ok(plan)
    }

    fn make_preview(plan: &BindingPlan, token: &str) -> Value {
        json!({
            "PreviewToken": token,
            "DirectKeys": plan.direct_keys,
            "PreviousGroups": plan.previous_groups,
            "TargetGroups": plan.target_groups,
            "TargetMounts": plan.target_mounts,
            "OwnerUserKey": plan.owner_key,
            "TargetUserKey": plan.target_key,
            "SourceHasTwoFA": plan.user.has_two_fa,
            "PreviousSkipTwoFA": plan.previous_skip,
        })
    }

    fn generate_binding_key_locked(inner: &Inner) -> String {
        loop {
            let cand = random_key(16);
            let mut used = false;
            for u in &inner.conf.local_users {
                if let Some(bs) = &u.bindings {
                    if bs.iter().any(|b| b.key == cand) {
                        used = true;
                        break;
                    }
                }
            }
            if !used {
                return cand;
            }
        }
    }
}

fn compact_json(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

fn binding_matches_user(b: &IdentityBinding, cu: &CatalogUser) -> bool {
    b.source == cu.source
        && b.provider.trim().eq_ignore_ascii_case(cu.provider.trim())
        && b.user_key.trim() == cu.user_key
}

fn direct_oauth_indexes_locked(inner: &Inner, cu: &CatalogUser) -> Vec<usize> {
    let mut out = Vec::new();
    for (i, o) in inner.conf.oauth_users.iter().enumerate() {
        if o.provider.trim().eq_ignore_ascii_case(cu.provider.trim())
            && o.third_auth_user_key.trim() == cu.user_key
        {
            out.push(i);
        }
    }
    out
}

fn find_group_index_locked(inner: &Inner, key: &str) -> usize {
    inner.conf.security_groups.iter().position(|g| g.key == key).map(|i| i + 1).unwrap_or(0)
}

fn find_user_index_locked(inner: &Inner, key: &str) -> usize {
    inner.conf.local_users.iter().position(|u| u.key == key).map(|i| i + 1).unwrap_or(0)
}

fn find_oauth_index_locked(inner: &Inner, key: &str) -> usize {
    inner.conf.oauth_users.iter().position(|o| o.key == key).map(|i| i + 1).unwrap_or(0)
}

fn path_key(raw: &str) -> String {
    url::form_urlencoded::parse(format!("k={}", raw).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw.to_string())
}

fn parse_request_target(uri: &Uri) -> String {
    let raw = uri.path();
    let p = raw.strip_prefix("/lucky").unwrap_or(raw);
    if let Some(rest) = p.strip_prefix("/api/security-groups") {
        return rest.to_string();
    }
    if let Some(rest) = p.strip_prefix("/security-groups") {
        return rest.to_string();
    }
    String::new()
}

fn parse_group_req(body: &[u8]) -> Result<(String, String, bool, i64, Option<bool>, Option<String>, Option<bool>, String), Response> {
    let v = parse_json_body(body, "sgGroupReq")?;
    let obj = read_json_object(&v)?;
    let key = read_string_field(obj, "Key", "sgGroupReq")?;
    let name = read_string_field(obj, "Name", "sgGroupReq")?;
    let enable = read_bool_field(obj, "Enable", "sgGroupReq")?;
    let ttl = read_int_field(obj, "SessionTTLMinutes", "sgGroupReq", "int")?;
    let persistent = read_opt_bool(obj, "AllowWebAuthPersistentCookie", "sgGroupReq")?;
    let scope = read_opt_string(obj, "WebAuthIPBypassScope", "sgGroupReq")?;
    let legacy = read_opt_bool(obj, "AllowWebAuthIPBypass", "sgGroupReq")?;
    let description = read_string_field(obj, "Description", "sgGroupReq")?;
    Ok((key, name, enable, ttl, persistent, scope, legacy, description))
}

fn parse_local_user_req(body: &[u8]) -> Result<LocalUserReq, Response> {
    let v = parse_json_body(body, "LocalUser")?;
    let obj = read_json_object(&v)?;
    let bindings_val = obj.get("Bindings").or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case("Bindings")).map(|(_, v)| v));
    let bindings = parse_identity_bindings(bindings_val)?;
    let mounts_val = obj.get("MountList").or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case("MountList")).map(|(_, v)| v));
    let mount_list = parse_user_mounts(mounts_val)?;
    let limits_val = obj.get("Limits").or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case("Limits")).map(|(_, v)| v));
    let limits = parse_limits(limits_val)?;
    let email = read_opt_string(obj, "Email", "LocalUser")?;
    Ok(LocalUserReq {
        bindings: bindings.unwrap_or_default(),
        mount_list,
        limits,
        key: read_string_field(obj, "Key", "LocalUser")?,
        name: read_string_field(obj, "Name", "LocalUser")?,
        username: read_string_field(obj, "Username", "LocalUser")?,
        email,
        password_hash: read_string_field(obj, "PasswordHash", "LocalUser")?,
        password: read_string_field(obj, "Password", "LocalUser")?,
        two_fa_secret: read_string_field(obj, "TwoFASecret", "LocalUser")?,
        enable: read_bool_field(obj, "Enable", "LocalUser")?,
        allow_admin_login: read_bool_field(obj, "AllowAdminLogin", "LocalUser")?,
        grant_security_groups: read_string_list_field(obj, "GrantSecurityGroups", "LocalUser")?.unwrap_or_default(),
        description: read_string_field(obj, "Description", "LocalUser")?,
    })
}

#[derive(Default)]
struct LocalUserReq {
    bindings: Vec<IdentityBinding>,
    mount_list: Option<Vec<UserMount>>,
    limits: Option<UserLimits>,
    key: String,
    name: String,
    username: String,
    email: Option<String>,
    password_hash: String,
    password: String,
    two_fa_secret: String,
    enable: bool,
    allow_admin_login: bool,
    grant_security_groups: Vec<String>,
    description: String,
}

fn parse_oauth_req(body: &[u8]) -> Result<OAuthUser, Response> {
    let v = parse_json_body(body, "sgOAuthUser")?;
    let obj = read_json_object(&v)?;
    Ok(OAuthUser {
        key: read_string_field(obj, "Key", "sgOAuthUser")?,
        third_auth_user_key: read_string_field(obj, "ThirdAuthUserKey", "sgOAuthUser")?,
        provider: read_string_field(obj, "Provider", "sgOAuthUser")?,
        skip_two_fa: read_bool_field(obj, "SkipTwoFA", "sgOAuthUser")?,
        match_id: read_string_field(obj, "MatchID", "sgOAuthUser")?,
        match_email: read_string_field(obj, "MatchEmail", "sgOAuthUser")?,
        match_name: read_string_field(obj, "MatchName", "sgOAuthUser")?,
        enable: read_bool_field(obj, "Enable", "sgOAuthUser")?,
        grant_security_groups: read_string_list_field(obj, "GrantSecurityGroups", "sgOAuthUser")?.unwrap_or_default(),
        description: read_string_field(obj, "Description", "sgOAuthUser")?,
    })
}

fn parse_identity_req(body: &[u8]) -> Result<IdentityRequest, Response> {
    let v = parse_json_body(body, "sgIdentityRequest")?;
    let obj = read_json_object(&v)?;
    Ok(IdentityRequest {
        source: read_string_field(obj, "Source", "sgIdentityRequest")?,
        provider: read_string_field(obj, "Provider", "sgIdentityRequest")?,
        user_key: read_string_field(obj, "UserKey", "sgIdentityRequest")?,
        expected_subject: read_string_field(obj, "ExpectedSubject", "sgIdentityRequest")?,
        target_user_key: read_string_field(obj, "TargetUserKey", "sgIdentityRequest")?,
        owner_user_key: read_string_field(obj, "OwnerUserKey", "sgIdentityRequest")?,
        operation: read_string_field(obj, "Operation", "sgIdentityRequest")?,
        skip_two_fa: read_bool_field(obj, "SkipTwoFA", "sgIdentityRequest")?,
        two_fa_policy: read_string_field(obj, "TwoFAPolicy", "sgIdentityRequest")?,
        preview_token: read_string_field(obj, "PreviewToken", "sgIdentityRequest")?,
    })
}

fn require_send<F: std::future::Future + Send>(f: F) -> F { f }

pub async fn dispatch(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let body = match to_bytes(req.into_body(), 8 * 1024 * 1024).await {
        Ok(b) => b.to_vec(),
        Err(_) => Vec::new(),
    };
    let sub = parse_request_target(&uri);
    let mgr = &state.securitygroups;
    let resp = dispatch_locked(&state, mgr, &method, &sub, &body);
    if method != Method::GET {
        sync_mirror(&state).await;
    }
    resp
}

async fn sync_mirror(state: &Arc<AppState>) {
    let mirror = state.securitygroups.mirror_value();
    state.securitygroups.mark_mirror(&mirror);
    let m = mirror.clone();
    let _ = state
        .config
        .update(move |root| {
            if let Some(o) = root.as_object_mut() {
                o.insert("securityGroups".into(), m);
            }
            Ok(())
        })
        .await;
}

fn dispatch_locked(state: &Arc<AppState>, mgr: &Arc<SecurityGroupManager>, method: &Method, sub: &str, body: &[u8]) -> Response {
    // ---- groups ----
    if sub.is_empty() || sub == "/" {
        return match *method {
            Method::GET => {
                let inner = mgr.inner.lock();
                let list: Vec<Value> = inner
                    .conf
                    .security_groups
                    .iter()
                    .map(|g| serde_json::to_value(g).unwrap_or(Value::Null))
                    .collect();
                ok_json(json!({
                    "list": list,
                    "ret": 0,
                    "supportsBrowserPersistence": true,
                    "webAuthIPBypassScopes": ["disabled", "sameSubRule", "securityGroup"],
                }))
            }
            Method::POST => {
                let parsed = parse_group_req(body);
                let (key, name, enable, ttl, persistent, scope, legacy, description) = match parsed {
                    Ok(p) => p,
                    Err(r) => return r,
                };
                let mut lock = mgr.inner.lock();
                let mut g = SecurityGroup {
                    key: key.trim().to_string(),
                    name: name.trim().to_string(),
                    enable,
                    session_ttl_minutes: normalize_ttl_minutes(ttl),
                    allow_web_auth_persistent_cookie: false,
                    web_auth_ip_bypass_scope: String::new(),
                    allow_web_auth_ip_bypass: false,
                    description: description.trim().to_string(),
                };
                if let Some(p) = persistent {
                    g.allow_web_auth_persistent_cookie = p;
                }
                if let Err(msg) = apply_group_scope(&mut g, scope.as_deref(), legacy) {
                    return fail(&msg);
                }
                if g.key.is_empty() {
                    loop {
                        let k = random_key(16);
                        if !lock.conf.security_groups.iter().any(|x| x.key == k) {
                            g.key = k;
                            break;
                        }
                    }
                } else if lock.conf.security_groups.iter().any(|x| x.key == g.key) {
                    return fail(&format!("security group already exists: {}", g.key));
                }
                if g.name.is_empty() {
                    g.name = g.key.clone();
                }
                lock.conf.security_groups.push(g);
                mgr.save_locked(&mut lock);
                        ok_json(json!({"ret": 0}))
            }
            _ => not_found(),
        };
    }
    if sub == "/lite" {
        if *method != Method::GET {
            return not_found();
        }
        let inner = mgr.inner.lock();
        let list: Vec<Value> = inner
            .conf
            .security_groups
            .iter()
            .filter(|g| g.enable)
            .map(|g| json!({"Key": g.key, "Name": g.name, "Enable": g.enable}))
            .collect();
        return ok_json(json!({"list": list, "ret": 0}));
    }
    if sub == "/users" || sub.starts_with("/users/") {
        return dispatch_users(state, mgr, method, sub, body);
    }
    if sub == "/oauth-users" || sub.starts_with("/oauth-users/") {
        return dispatch_oauth(state, mgr, method, sub, body);
    }
    if sub == "/grants" || sub.starts_with("/grants/") {
        return dispatch_grants(mgr, method, sub, body);
    }
    if sub == "/identity-catalog" {
        if *method != Method::GET {
            return not_found();
        }
        let inner = mgr.inner.lock();
        let native_users = mgr.catalog_native_users_locked(&inner);
        let native_arr: Vec<Value> = native_users.iter().map(|u| u.to_json()).collect();
        return ok_json(json!({
            "limitsEnforced": false,
            "ret": 0,
            "sources": [
                {"Source": "thirdPartyAuthManager", "State": "available", "Users": []},
                {"Source": "nativepasskey", "State": "available", "Users": native_arr},
            ],
        }));
    }
    if sub == "/identity-bindings/preview" || sub == "/identity-bindings/apply" {
        if *method != Method::POST {
            return not_found();
        }
        let req = match parse_identity_req(body) {
            Ok(r) => r,
            Err(r) => return r,
        };
        if sub.ends_with("/preview") {
            let mut lock = mgr.inner.lock();
            let plan = match mgr.build_binding_plan_locked(&lock, &req) {
                Ok(p) => p,
                Err(msg) => return fail(msg),
            };
            let now = now_unix();
            lock.previews.retain(|_, st| st.expires > now);
            let mut token = random_hex32();
            while lock.previews.contains_key(&token) {
                token = random_hex32();
            }
            lock.previews.insert(
                token.clone(),
                PreviewState { signature: req.signature(), expires: now + 600 },
            );
            return ok_json(json!({"preview": SecurityGroupManager::make_preview(&plan, &token), "ret": 0}));
        }
        // apply
        let mut lock = mgr.inner.lock();
        let plan = match mgr.build_binding_plan_locked(&lock, &req) {
            Ok(p) => p,
            Err(msg) => return fail(msg),
        };
        let token = req.preview_token.trim().to_string();
        let valid = match lock.previews.get(&token) {
            Some(st) => st.expires > now_unix() && st.signature == req.signature(),
            None => false,
        };
        if token.is_empty() || !valid {
            return fail("IdentityPreviewExpired");
        }
        let op = plan.operation.as_str();
        if op == "bind" || op == "migrate" {
            if op == "migrate" && !plan.direct_keys.is_empty() {
                let remove: std::collections::HashSet<String> = plan.direct_keys.iter().cloned().collect();
                lock.conf.oauth_users.retain(|o| !remove.contains(&o.key));
            }
            let b = IdentityBinding {
                source: plan.user.source.clone(),
                provider: plan.user.provider.clone(),
                user_key: plan.user.user_key.clone(),
                key: SecurityGroupManager::generate_binding_key_locked(&lock),
                subject: plan.user.subject.clone(),
                skip_two_fa: req.skip_two_fa,
                two_fa_policy: plan.policy.clone(),
            };
            if plan.target_idx >= 0 && (plan.target_idx as usize) < lock.conf.local_users.len() {
                let u = &mut lock.conf.local_users[plan.target_idx as usize];
                let mut bs = u.bindings.take().unwrap_or_default();
                bs.push(b);
                u.bindings = Some(bs);
            }
        } else if op == "update" {
            if plan.owner_idx >= 0 && (plan.owner_idx as usize) < lock.conf.local_users.len() {
                let u = &mut lock.conf.local_users[plan.owner_idx as usize];
                if let Some(bs) = &mut u.bindings {
                    if plan.binding_idx >= 0 && (plan.binding_idx as usize) < bs.len() {
                        let b = &mut bs[plan.binding_idx as usize];
                        b.subject = plan.user.subject.clone();
                        b.skip_two_fa = req.skip_two_fa;
                        b.two_fa_policy = plan.policy.clone();
                    }
                }
            }
        } else if op == "transfer" {
            if plan.owner_idx >= 0 && (plan.owner_idx as usize) < lock.conf.local_users.len() {
                let u = &mut lock.conf.local_users[plan.owner_idx as usize];
                if let Some(bs) = &mut u.bindings {
                    if plan.binding_idx >= 0 && (plan.binding_idx as usize) < bs.len() {
                        bs.remove(plan.binding_idx as usize);
                    }
                    if bs.is_empty() {
                        u.bindings = None;
                    }
                }
            }
            let b = IdentityBinding {
                source: plan.user.source.clone(),
                provider: plan.user.provider.clone(),
                user_key: plan.user.user_key.clone(),
                key: SecurityGroupManager::generate_binding_key_locked(&lock),
                subject: plan.user.subject.clone(),
                skip_two_fa: req.skip_two_fa,
                two_fa_policy: plan.policy.clone(),
            };
            if plan.target_idx >= 0 && (plan.target_idx as usize) < lock.conf.local_users.len() {
                let u = &mut lock.conf.local_users[plan.target_idx as usize];
                let mut bs = u.bindings.take().unwrap_or_default();
                bs.push(b);
                u.bindings = Some(bs);
            }
        } else if op == "unbind" {
            if plan.owner_idx >= 0 && (plan.owner_idx as usize) < lock.conf.local_users.len() {
                let u = &mut lock.conf.local_users[plan.owner_idx as usize];
                if let Some(bs) = &mut u.bindings {
                    if plan.binding_idx >= 0 && (plan.binding_idx as usize) < bs.len() {
                        bs.remove(plan.binding_idx as usize);
                    }
                    if bs.is_empty() {
                        u.bindings = None;
                    }
                }
            }
        }
        lock.previews.remove(&token);
        mgr.save_locked(&mut lock);
        return ok_json(json!({"ret": 0}));
    }
    if let Some(rest) = sub.strip_prefix('/') {
        if rest.is_empty() || rest.contains('/') {
            return not_found();
        }
        let key = path_key(rest);
        return match *method {
            Method::PUT => {
                let parsed = parse_group_req(body);
                let (_, name, enable, ttl, persistent, scope, legacy, description) = match parsed {
                    Ok(p) => p,
                    Err(r) => return r,
                };
                let mut lock = mgr.inner.lock();
                let Some(idx) = lock.conf.security_groups.iter().position(|g| g.key == key) else {
                    return fail(&format!("security group not found: {}", key));
                };
                let old = lock.conf.security_groups[idx].clone();
                let mut g = SecurityGroup {
                    key: key.clone(),
                    name: name.trim().to_string(),
                    enable,
                    session_ttl_minutes: normalize_ttl_minutes(ttl),
                    allow_web_auth_persistent_cookie: old.allow_web_auth_persistent_cookie,
                    web_auth_ip_bypass_scope: String::new(),
                    allow_web_auth_ip_bypass: false,
                    description: description.trim().to_string(),
                };
                if let Some(p) = persistent {
                    g.allow_web_auth_persistent_cookie = p;
                }
                if let Err(msg) = apply_group_scope(&mut g, scope.as_deref(), legacy) {
                    return fail(&msg);
                }
                if g.name.is_empty() {
                    g.name = key.clone();
                }
                lock.conf.security_groups[idx] = g;
                mgr.save_locked(&mut lock);
                        ok_json(json!({"ret": 0}))
            }
            Method::DELETE => {
                let mut lock = mgr.inner.lock();
                let Some(idx) = lock.conf.security_groups.iter().position(|g| g.key == key) else {
                    return fail(&format!("security group not found: {}", key));
                };
                lock.conf.security_groups.remove(idx);
                for u in &mut lock.conf.local_users {
                    u.grant_security_groups = remove_string_value(&u.grant_security_groups, &key);
                }
                for o in &mut lock.conf.oauth_users {
                    o.grant_security_groups = remove_string_value(&o.grant_security_groups, &key);
                }
                mgr.save_locked(&mut lock);
                        ok_json(json!({"ret": 0}))
            }
            _ => not_found(),
        };
    }
    not_found()
}

fn dispatch_users(state: &Arc<AppState>, mgr: &Arc<SecurityGroupManager>, method: &Method, sub: &str, body: &[u8]) -> Response {
    let rest = sub.strip_prefix("/users").unwrap_or("");
    if rest.is_empty() {
        return match *method {
            Method::GET => {
                let inner = mgr.inner.lock();
                let list: Vec<Value> = inner.conf.local_users.iter().map(build_local_user_view).collect();
                ok_json(json!({"list": list, "ret": 0}))
            }
            Method::POST => {
                let req = match parse_local_user_req(body) {
                    Ok(r) => r,
                    Err(r) => return r,
                };
                if !req.bindings.is_empty() {
                    return fail("IdentityBindingRequiresDedicatedAPI");
                }
                let username = req.username.trim().to_string();
                if username.is_empty() {
                    return fail("local username is required");
                }
                let mut lock = mgr.inner.lock();
                let mut key = req.key.trim().to_string();
                if !key.is_empty() && lock.conf.local_users.iter().any(|u| u.key == key) {
                    return fail(&format!("local user already exists: {}", key));
                }
                if lock.conf.local_users.iter().any(|u| u.username == username) {
                    return fail(&format!("local username already exists: {}", username));
                }
                if key.is_empty() {
                    loop {
                        let cand = random_key(16);
                        if !lock.conf.local_users.iter().any(|u| u.key == cand) {
                            key = cand;
                            break;
                        }
                    }
                }
                let mut email = String::new();
                if let Some(e) = &req.email {
                    email = e.trim().to_string();
                    if !email.is_empty() {
                        if !valid_email(&email) {
                            return fail("EMailFormatError");
                        }
                        if lock.conf.local_users.iter().any(|u| u.email.eq_ignore_ascii_case(&email)) {
                            return fail("EMailAlreadyExists");
                        }
                    }
                }
                let mounts = if let Some(ml) = &req.mount_list {
                    match normalize_mounts(ml) {
                        Ok(m) => Some(m),
                        Err(msg) => return fail(&msg),
                    }
                } else {
                    None
                };
                if !valid_limits(&req.limits) {
                    return fail("UserLimitsInvalid");
                }
                let name = if req.name.trim().is_empty() { username.clone() } else { req.name.trim().to_string() };
                let mut u = StoredLocalUser {
                    bindings: None,
                    mount_list: mounts,
                    limits: req.limits.clone(),
                    key: key.clone(),
                    name,
                    username,
                    email,
                    password_hash: String::new(),
                    smb_nt_hash: String::new(),
                    two_fa_secret: String::new(),
                    enable: req.enable,
                    allow_admin_login: req.allow_admin_login,
                    grant_security_groups: normalize_string_list(&req.grant_security_groups),
                    description: req.description.clone(),
                };
                if !req.two_fa_secret.is_empty() && req.two_fa_secret != "******" {
                    u.two_fa_secret = req.two_fa_secret.clone();
                }
                if !req.password.is_empty() {
                    u.password_hash = hash_password_stub(&req.password);
                    u.smb_nt_hash = smb_nt_hash(&req.password);
                } else if !req.password_hash.is_empty() {
                    u.password_hash = req.password_hash.clone();
                }
                lock.conf.local_users.push(u);
                mgr.save_locked(&mut lock);
                        ok_json(json!({"key": key, "ret": 0}))
            }
            _ => not_found(),
        };
    }
    if !rest.starts_with('/') {
        return not_found();
    }
    let seg = &rest[1..];
    if let Some(prefix) = seg.strip_suffix("/mounts") {
        let key = path_key(prefix);
        if key.is_empty() || key.contains('/') || *method != Method::PUT {
            return not_found();
        }
        let v = match parse_json_body(body, "sgMountReq") {
            Ok(v) => v,
            Err(r) => return r,
        };
        let obj = match read_json_object(&v) {
            Ok(o) => o,
            Err(r) => return r,
        };
        let mv = obj.get("MountList").or_else(|| obj.iter().find(|(k, _)| k.eq_ignore_ascii_case("MountList")).map(|(_, v)| v));
        let mounts = match parse_user_mounts(mv) {
            Ok(m) => m,
            Err(r) => return r,
        };
        let mut lock = mgr.inner.lock();
        let Some(idx) = lock.conf.local_users.iter().position(|u| u.key == key) else {
            return fail(&format!("local user not found: {}", key));
        };
        let Some(mounts) = mounts else {
            return fail("UserMountListRequired");
        };
        let normalized = match normalize_mounts(&mounts) {
            Ok(m) => m,
            Err(msg) => return fail(&msg),
        };
        lock.conf.local_users[idx].mount_list = Some(normalized);
        mgr.save_locked(&mut lock);
        return ok_json(json!({"ret": 0}));
    }
    if seg.is_empty() || seg.contains('/') {
        return not_found();
    }
    let key = path_key(seg);
    match *method {
        Method::PUT => {
            let req = match parse_local_user_req(body) {
                Ok(r) => r,
                Err(r) => return r,
            };
            let mut lock = mgr.inner.lock();
            let Some(idx) = lock.conf.local_users.iter().position(|u| u.key == key) else {
                return fail(&format!("local user not found: {}", key));
            };
            let username = req.username.trim().to_string();
            if username.is_empty() {
                return fail("local username is required");
            }
            if lock.conf.local_users.iter().any(|u| u.key != key && u.username == username) {
                return fail(&format!("local username already exists: {}", username));
            }
            let old_email = lock.conf.local_users[idx].email.clone();
            let mut email = old_email;
            if let Some(e) = &req.email {
                let e = e.trim().to_string();
                if !e.is_empty() {
                    if !valid_email(&e) {
                        return fail("EMailFormatError");
                    }
                    if lock.conf.local_users.iter().any(|u| u.key != key && u.email.eq_ignore_ascii_case(&e)) {
                        return fail("EMailAlreadyExists");
                    }
                }
                email = e;
            }
            let old_mounts = lock.conf.local_users[idx].mount_list.clone();
            let mounts = if let Some(ml) = &req.mount_list {
                match normalize_mounts(ml) {
                    Ok(m) => Some(m),
                    Err(msg) => return fail(&msg),
                }
            } else {
                old_mounts.clone()
            };
            let old_limits = lock.conf.local_users[idx].limits.clone();
            let limits = if let Some(l) = &req.limits {
                if !valid_limits(&Some(l.clone())) {
                    return fail("UserLimitsInvalid");
                }
                Some(l.clone())
            } else {
                old_limits.clone()
            };
            let name = if req.name.trim().is_empty() { username.clone() } else { req.name.trim().to_string() };
            let u = &mut lock.conf.local_users[idx];
            u.name = name;
            u.username = username;
            u.email = email;
            u.enable = req.enable;
            u.allow_admin_login = req.allow_admin_login;
            u.description = req.description;
            u.grant_security_groups = normalize_string_list(&req.grant_security_groups);
            u.mount_list = mounts;
            u.limits = limits;
            if req.two_fa_secret != "******" {
                u.two_fa_secret = req.two_fa_secret;
            }
            if !req.password.is_empty() {
                u.password_hash = hash_password_stub(&req.password);
                u.smb_nt_hash = smb_nt_hash(&req.password);
            } else if !req.password_hash.is_empty() && req.password_hash != "******" {
                u.password_hash = req.password_hash;
            }
            mgr.save_locked(&mut lock);
                ok_json(json!({"ret": 0}))
        }
        Method::DELETE => {
            let mut lock = mgr.inner.lock();
            let Some(idx) = lock.conf.local_users.iter().position(|u| u.key == key) else {
                return fail(&format!("local user not found: {}", key));
            };
            lock.conf.local_users.remove(idx);
            mgr.save_locked(&mut lock);
                ok_json(json!({"ret": 0}))
        }
        _ => not_found(),
    }
}

fn dispatch_oauth(state: &Arc<AppState>, mgr: &Arc<SecurityGroupManager>, method: &Method, sub: &str, body: &[u8]) -> Response {
    let rest = sub.strip_prefix("/oauth-users").unwrap_or("");
    if rest.is_empty() {
        return match *method {
            Method::GET => {
                let inner = mgr.inner.lock();
                let list: Vec<Value> = inner.conf.oauth_users.iter().map(list_o_auth_json).collect();
                ok_json(json!({"list": list, "ret": 0}))
            }
            Method::POST => {
                let req = match parse_oauth_req(body) {
                    Ok(r) => r,
                    Err(r) => return r,
                };
                let user_key = req.third_auth_user_key.trim().to_string();
                if user_key.is_empty() {
                    return fail("third auth user key is required");
                }
                let provider = req.provider.trim().to_string();
                if provider.is_empty() {
                    return fail("oauth provider is required");
                }
                let mut lock = mgr.inner.lock();
                let mut key = req.key.trim().to_string();
                if !key.is_empty() && lock.conf.oauth_users.iter().any(|o| o.key == key) {
                    return fail(&format!("oauth user already exists: {}", key));
                }
                if lock
                    .conf
                    .oauth_users
                    .iter()
                    .any(|o| o.provider == provider && o.third_auth_user_key == user_key)
                {
                    return fail(&format!("oauth binding already exists: {}/{}", provider, user_key));
                }
                if key.is_empty() {
                    loop {
                        let cand = random_key(16);
                        if !lock.conf.oauth_users.iter().any(|o| o.key == cand) {
                            key = cand;
                            break;
                        }
                    }
                }
                let o = OAuthUser {
                    key,
                    third_auth_user_key: user_key,
                    provider,
                    skip_two_fa: req.skip_two_fa,
                    match_id: String::new(),
                    match_email: String::new(),
                    match_name: String::new(),
                    enable: req.enable,
                    grant_security_groups: normalize_string_list(&req.grant_security_groups),
                    description: req.description,
                };
                lock.conf.oauth_users.push(o);
                mgr.save_locked(&mut lock);
                        ok_json(json!({"ret": 0}))
            }
            _ => not_found(),
        };
    }
    if !rest.starts_with('/') {
        return not_found();
    }
    let key = path_key(&rest[1..]);
    if key.is_empty() || key.contains('/') {
        return not_found();
    }
    match *method {
        Method::PUT => {
            let req = match parse_oauth_req(body) {
                Ok(r) => r,
                Err(r) => return r,
            };
            let mut lock = mgr.inner.lock();
            let Some(idx) = lock.conf.oauth_users.iter().position(|o| o.key == key) else {
                return fail(&format!("oauth user not found: {}", key));
            };
            let user_key = req.third_auth_user_key.trim().to_string();
            if user_key.is_empty() {
                return fail("third auth user key is required");
            }
            let provider = req.provider.trim().to_string();
            if provider.is_empty() {
                return fail("oauth provider is required");
            }
            if lock
                .conf
                .oauth_users
                .iter()
                .any(|o| o.key != key && o.provider == provider && o.third_auth_user_key == user_key)
            {
                return fail(&format!("oauth binding already exists: {}/{}", provider, user_key));
            }
            let o = &mut lock.conf.oauth_users[idx];
            o.third_auth_user_key = user_key;
            o.provider = provider;
            o.skip_two_fa = req.skip_two_fa;
            o.match_id = String::new();
            o.match_email = String::new();
            o.match_name = String::new();
            o.enable = req.enable;
            o.grant_security_groups = normalize_string_list(&req.grant_security_groups);
            o.description = req.description;
            mgr.save_locked(&mut lock);
                ok_json(json!({"ret": 0}))
        }
        Method::DELETE => {
            let mut lock = mgr.inner.lock();
            let Some(idx) = lock.conf.oauth_users.iter().position(|o| o.key == key) else {
                return fail(&format!("oauth user not found: {}", key));
            };
            lock.conf.oauth_users.remove(idx);
            mgr.save_locked(&mut lock);
                ok_json(json!({"ret": 0}))
        }
        _ => not_found(),
    }
}

fn dispatch_grants(mgr: &Arc<SecurityGroupManager>, method: &Method, sub: &str, body: &[u8]) -> Response {
    let rest = sub.strip_prefix("/grants").unwrap_or("");
    if rest.is_empty() {
        if *method != Method::GET {
            return not_found();
        }
        return ok_json(json!({"list": [], "ret": 0}));
    }
    if rest == "/delete" {
        if *method != Method::POST {
            return not_found();
        }
        let v = match parse_json_body(body, "sgGrantDeleteReq") {
            Ok(v) => v,
            Err(r) => return r,
        };
        let obj = match read_json_object(&v) {
            Ok(o) => o,
            Err(r) => return r,
        };
        if let Err(r) = read_string_list_field(obj, "grantKeys", "sgGrantDeleteReq") {
            return r;
        }
        return ok_json(json!({"deleted": 0, "ret": 0}));
    }
    if rest.starts_with('/') {
        let key = &rest[1..];
        if key.is_empty() || key.contains('/') || *method != Method::DELETE {
            return not_found();
        }
        let _ = mgr;
        return fail("grant not found");
    }
    not_found()
}
