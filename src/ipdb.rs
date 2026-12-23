//! IPDB module: items, query, file validation, update pipeline, update runs
//! and download tasks (restored-go G14 parity).
use crate::ssl::{decode_lkcf, encode_lkcf};
use crate::state::AppState;
use crate::util::now_string;
use axum::body::to_bytes;
use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::broadcast;

fn random_hex_n(bytes: usize) -> String {
    use rand::RngCore;
    let mut b = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

fn default_file_policy() -> FilePolicy {
    FilePolicy { naming: "original".into(), retention: "previous".into() }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FilePolicy {
    #[serde(rename = "naming")]
    pub naming: String,
    #[serde(rename = "retention")]
    pub retention: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IpdbItem {
    #[serde(rename = "Key")]
    pub key: String,
    #[serde(rename = "Remark")]
    pub remark: String,
    #[serde(rename = "Enable")]
    pub enable: bool,
    #[serde(rename = "Format")]
    pub format: String,
    #[serde(rename = "FilePath")]
    pub file_path: String,
    #[serde(rename = "SupportTypes")]
    pub support_types: i32,
    #[serde(rename = "BufferType")]
    pub buffer_type: i32,
    #[serde(rename = "DBParam1")]
    pub db_param1: String,
    #[serde(rename = "UpdateFilePolicy")]
    pub update_file_policy: FilePolicy,
    #[serde(rename = "UpdateSource", skip_serializing_if = "Option::is_none")]
    pub update_source: Option<Value>,
    #[serde(rename = "Revision", skip_serializing_if = "is_zero_i32")]
    pub revision: i32,
    #[serde(rename = "ExpectedFilePath", skip_serializing_if = "String::is_empty")]
    pub expected_file_path: String,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

/// Internal item metadata; serialized as separate keys/policy in responses.
impl IpdbItem {
    fn configured_source(&self) -> bool {
        self.update_source.as_ref().and_then(|v| v.as_object()).map(|m| !m.is_empty()).unwrap_or(false)
    }
    fn policy_json(&self) -> Value {
        json!({"naming": self.update_file_policy.naming, "retention": self.update_file_policy.retention})
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
struct IpdbUpdateSpec {
    ip: String,
    #[serde(skip)]
    contains: String,
    #[serde(skip)]
    country_code: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
struct UpdateSpec {
    ip: String,
    contains: String,
    countrycode: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct UpdateTest {
    ip: String,
    result: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    error: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    before: Option<Box<UpdateTest>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct UpdateResult {
    status: String,
    #[serde(rename = "previousPath")]
    previous_path: String,
    #[serde(rename = "previousSHA256", skip_serializing_if = "String::is_empty", default)]
    previous_sha256: String,
    #[serde(rename = "previousSize", skip_serializing_if = "is_zero_i64", default)]
    previous_size: i64,
    #[serde(rename = "currentPath")]
    current_path: String,
    #[serde(rename = "sha256", skip_serializing_if = "String::is_empty", default)]
    sha256: String,
    #[serde(skip_serializing_if = "is_zero_i64", default)]
    size: i64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    tests: Option<Vec<UpdateTest>>,
    #[serde(rename = "filePolicy")]
    file_policy: FilePolicy,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn default_update_result() -> UpdateResult {
    UpdateResult {
        status: String::new(),
        previous_path: String::new(),
        previous_sha256: String::new(),
        previous_size: 0,
        current_path: String::new(),
        sha256: String::new(),
        size: 0,
        tests: None,
        file_policy: FilePolicy { naming: String::new(), retention: String::new() },
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct UpdateRun {
    id: String,
    #[serde(rename = "targetKey")]
    target_key: String,
    origin: String,
    stage: String,
    state: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    error: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    result: Option<UpdateResult>,
    #[serde(skip_serializing_if = "is_zero_i64", default)]
    bytes: i64,
    total: i64,
    #[serde(skip_serializing_if = "is_zero_f64", default)]
    speed: f64,
    #[serde(rename = "createdAt")]
    created_at: String,
    #[serde(rename = "updatedAt")]
    updated_at: String,
    #[serde(skip)]
    cancel: Option<Arc<AtomicBool>>,
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TaskFile {
    path: String,
    #[serde(rename = "entryPath")]
    entry_path: String,
    size: i64,
    sha256: String,
    #[serde(rename = "supportTypes")]
    support_types: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DownloadTask {
    id: String,
    #[serde(rename = "requestId")]
    request_id: String,
    format: String,
    host: String,
    state: String,
    phase: String,
    bytes: i64,
    total: i64,
    speed: f64,
    #[serde(rename = "extractedBytes")]
    extracted_bytes: i64,
    entries: i32,
    checked: i32,
    current: String,
    files: Option<Vec<TaskFile>>,
    #[serde(rename = "errorCode")]
    error_code: String,
    #[serde(rename = "cleanupPending")]
    cleanup_pending: bool,
    #[serde(rename = "createdAt")]
    created_at: String,
    #[serde(rename = "updatedAt")]
    updated_at: String,
    sequence: i32,
    #[serde(skip)]
    url: String,
    #[serde(skip)]
    filename: String,
    #[serde(skip)]
    key: String,
    #[serde(skip)]
    cancel: Option<Arc<AtomicBool>>,
    #[serde(skip)]
    started: Option<Instant>,
}

#[derive(Clone)]
struct UpdateOpts {
    risk_ack: bool,
    target_key: String,
    url: String,
    strategy: String,
    archive_path: String,
    test_ips: Vec<Spec>,
    timeout_seconds: i64,
    reserve_mib: i64,
    max_download_mib: i64,
    proxy_mode: String,
    proxy_type: String,
    proxy_addr: String,
    proxy_username: String,
    proxy_password: String,
    insecure_tls: bool,
}

#[derive(Clone, Debug)]
struct Spec {
    ip: String,
    contains: String,
    country_code: String,
}

struct Inner {
    items: Vec<IpdbItem>,
    custom_path: String,
    security_cfg: Value,
    logs: Vec<Value>,
    rev_seq: i32,
    update_runs: Vec<UpdateRun>,
    downloads: Vec<DownloadTask>,
}

pub struct IpdbManager {
    data_dir: PathBuf,
    ipdb_dir: PathBuf,
    path: PathBuf,
    inner: parking_lot::Mutex<Inner>,
    stream_tx: broadcast::Sender<Value>,
}

fn clean_path(input: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in input.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn format_size(n: i64) -> String {
    if n < 1024 {
        return format!("{} B", n);
    }
    let units = ["KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut idx: i32 = -1;
    while v >= 1024.0 && idx < units.len() as i32 - 1 {
        v /= 1024.0;
        idx += 1;
    }
    let mut s = format!("{:.1}", v);
    if s.ends_with(".0") {
        s.truncate(s.len() - 2);
    }
    format!("{} {}", s, units[idx as usize])
}

fn supported_format(f: &str) -> bool {
    matches!(
        f.to_ascii_lowercase().as_str(),
        "zxipv6wry" | "ip2region" | "geoip" | "geocn" | "qqwry" | "ipip" | "ip2location" | "lkdb" | "czdb"
    )
}

fn validate_ipdb_file(format: &str, display_path: &str, resolved: &Path, db_param1: &str) -> String {
    let format_lower = format.trim().to_ascii_lowercase();
    let meta = match fs::metadata(resolved) {
        Ok(m) if !m.is_dir() => m,
        _ => return format!("file not found: {}", display_path),
    };
    let size = meta.len() as i64;
    let read_head = |n: usize| -> Vec<u8> {
        let mut f = match fs::File::open(resolved) {
            Ok(f) => f,
            Err(_) => return Vec::new(),
        };
        let mut buf = vec![0u8; n];
        let mut got = 0usize;
        while got < n {
            match f.read(&mut buf[got..]) {
                Ok(0) => break,
                Ok(k) => got += k,
                Err(_) => break,
            }
        }
        buf.truncate(got);
        buf
    };
    match format_lower.as_str() {
        "zxipv6wry" => {
            if size < 4096 {
                return "ZX IPv6数据库存在错误，请重新下载".into();
            }
        }
        "ip2region" => {
            let hdr = read_head(4);
            if hdr.len() < 2 {
                return "unexpected EOF".into();
            }
            let ver = hdr[0] as i32 | ((hdr[1] as i32) << 8);
            if ver != 2 && ver != 3 {
                return format!("invalid version `{}`", ver);
            }
        }
        "ip2location" => {
            if size < 64 {
                return "EOF".into();
            }
        }
        "geoip" | "geocn" => {
            let tail_len = size.min(65536) as usize;
            let tail = if tail_len > 0 {
                let mut f = match fs::File::open(resolved) {
                    Ok(f) => f,
                    Err(_) => return "error opening database: invalid MaxMind DB file".into(),
                };
                use std::io::Seek;
                let _ = f.seek(std::io::SeekFrom::End(-(tail_len as i64)));
                let mut buf = vec![0u8; tail_len];
                let mut got = 0usize;
                while got < tail_len {
                    match f.read(&mut buf[got..]) {
                        Ok(0) => break,
                        Ok(k) => got += k,
                        Err(_) => break,
                    }
                }
                buf.truncate(got);
                buf
            } else {
                Vec::new()
            };
            let magic: &[u8] = &[0xab, 0xcd, 0xef, b'M', b'a', b'x', b'M', b'i', b'n', b'd', b'.', b'c', b'o', b'm'];
            if !tail.windows(magic.len()).any(|w| w == magic) {
                return "error opening database: invalid MaxMind DB file".into();
            }
        }
        "qqwry" => {
            if size < 65536 {
                return "纯真 IP 库存在错误".into();
            }
        }
        "ipip" => {
            if size < 65536 {
                return "IP Database file size error.".into();
            }
        }
        "lkdb" => {
            let hdr = read_head(16);
            if hdr.starts_with(b"LUCKY-LKDB") && !db_param1.trim().is_empty() {
                return String::new();
            }
            return "AddressLibraryDecryptionFailed".into();
        }
        "czdb" => {
            if size < 64 {
                return "读取头部失败: unexpected EOF".into();
            }
            if size < 2048 {
                return "读取加密块失败: unexpected EOF".into();
            }
            let hdr = read_head(16);
            if hdr.starts_with(b"LUCKY-CZDB") {
                return String::new();
            }
            return "读取加密块失败: unexpected EOF".into();
        }
        "mmdb" => return "UnsupportFormat mmdb".into(),
        _ => return format!("UnsupportFormat {}", format),
    }
    String::new()
}

fn file_sha256_size(path: &Path) -> (String, i64) {
    let Ok(data) = fs::read(path) else { return (String::new(), 0) };
    let mut h = Sha256::new();
    h.update(&data);
    (hex::encode(h.finalize()), data.len() as i64)
}

fn parse_ip_text_db(path: &Path) -> Vec<(IpAddr, IpAddr, String, String)> {
    let Ok(data) = fs::read_to_string(path) else { return Vec::new() };
    let mut lines = data.lines();
    let Some(first) = lines.next() else { return Vec::new() };
    if first.trim() != "LUCKY-IPDB-TEXT-V1" {
        return Vec::new();
    }
    let mut rows = Vec::new();
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() >= 4 {
            if let (Ok(s), Ok(e)) = (parts[0].parse::<IpAddr>(), parts[1].parse::<IpAddr>()) {
                rows.push((s, e, parts[2].to_string(), parts[3].to_string()));
            }
        }
    }
    rows
}

fn ip_in_range(ip: IpAddr, start: IpAddr, end: IpAddr) -> bool {
    match (ip, start, end) {
        (IpAddr::V4(a), IpAddr::V4(s), IpAddr::V4(e)) => a.octets() >= s.octets() && a.octets() <= e.octets(),
        (IpAddr::V6(a), IpAddr::V6(s), IpAddr::V6(e)) => a.octets() >= s.octets() && a.octets() <= e.octets(),
        _ => false,
    }
}

fn lookup_text_db(path: &Path, ip: &str) -> (String, String, bool) {
    let Ok(parsed) = ip.trim().parse::<IpAddr>() else { return (String::new(), String::new(), false) };
    for (s, e, cc, res) in parse_ip_text_db(path) {
        if ip_in_range(parsed, s, e) {
            return (res, cc, true);
        }
    }
    (String::new(), String::new(), false)
}

fn map_get_string(m: &serde_json::Map<String, Value>, key: &str) -> String {
    m.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string()
}

fn map_get_bool(m: &serde_json::Map<String, Value>, key: &str) -> bool {
    m.get(key).and_then(|v| v.as_bool()).unwrap_or(false)
}

fn map_get_int(m: &serde_json::Map<String, Value>, key: &str) -> Option<i64> {
    match m.get(key)? {
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

fn valid_ip(s: &str) -> bool {
    let t = s.trim();
    !t.contains('%') && t.parse::<IpAddr>().is_ok()
}

fn read_string_list_array(body: &[u8]) -> Result<Vec<String>, Response> {
    if body.is_empty() {
        return Err((StatusCode::BAD_REQUEST, Json(json!({"msg": "unexpected end of JSON input", "ret": 1}))).into_response());
    }
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            let msg = e.to_string();
            let msg = if msg.contains("EOF") { "unexpected end of JSON input".to_string() } else { msg };
            return Err((StatusCode::BAD_REQUEST, Json(json!({"msg": msg, "ret": 1}))).into_response());
        }
    };
    let arr = match v {
        Value::Array(a) => a,
        other => {
            let kind = match other {
                Value::Object(_) => "object",
                Value::String(_) => "string",
                Value::Bool(_) => "bool",
                Value::Number(_) => "number",
                Value::Null => "null",
                Value::Array(_) => "array",
            };
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({"msg": format!("json: cannot unmarshal {} into Go value of type []string", kind), "ret": 1})),
            )
                .into_response());
        }
    };
    let mut out = Vec::with_capacity(arr.len());
    for x in arr {
        match x {
            Value::String(s) => out.push(s),
            other => {
                let kind = match other {
                    Value::Number(_) => "number",
                    Value::Bool(_) => "bool",
                    Value::Null => "null",
                    Value::Object(_) => "object",
                    Value::Array(_) => "array",
                    Value::String(_) => "string",
                };
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({"msg": format!("json: cannot unmarshal {} into Go value of type string", kind), "ret": 1})),
                )
                    .into_response());
            }
        }
    }
    Ok(out)
}

fn validate_update_options(opts: &serde_json::Map<String, Value>, require_risk: bool) -> String {
    let source_mode = map_get_string(opts, "sourceMode");
    if source_mode != "instance" {
        if map_get_string(opts, "targetKey").trim().is_empty() {
            return "IPDBUpdateInvalidOptions".into();
        }
        let raw_url = map_get_string(opts, "url").trim().to_string();
        match url::Url::parse(&raw_url) {
            Ok(u) => {
                let scheme = u.scheme();
                if (scheme != "http" && scheme != "https") || u.host_str().unwrap_or("").is_empty() || !u.username().is_empty() || u.password().is_some() {
                    return "IPDBUpdateInvalidOptions".into();
                }
            }
            Err(_) => return "IPDBUpdateInvalidOptions".into(),
        }
        let strategy = map_get_string(opts, "strategy");
        if strategy != "size" && strategy != "sha256" && strategy != "always" {
            return "IPDBUpdateInvalidStrategy".into();
        }
        let arr = opts.get("testIPs").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        if arr.is_empty() || arr.len() > 20 {
            return "IPDBUpdateTestRequired".into();
        }
        let mut seen = HashSet::new();
        for x in &arr {
            let Some(mm) = x.as_object() else { return "IPDBUpdateTestRequired".into() };
            let ip = map_get_string(mm, "ip").trim().to_string();
            if ip.is_empty() {
                return "IPDBUpdateTestRequired".into();
            }
            if !valid_ip(&ip) || !seen.insert(ip.clone()) {
                return "IPDBUpdateInvalidTestIP".into();
            }
            let cc = map_get_string(mm, "countryCode").trim().to_string();
            if !cc.is_empty() {
                if cc.len() != 2 || !cc.chars().all(|c| c.is_ascii_alphabetic()) {
                    return "IPDBUpdateInvalidTestIP".into();
                }
            }
            let contains = map_get_string(mm, "contains").trim().to_string();
            if contains.len() > 512 {
                return "IPDBUpdateInvalidTestIP".into();
            }
        }
        let archive = map_get_string(opts, "archivePath");
        if !archive.is_empty() {
            if archive.starts_with('/') || archive.starts_with('\\') || archive.contains('\\') || archive.contains(':') {
                return "IPDBUpdateInvalidArchivePath".into();
            }
            for seg in archive.split('/') {
                if seg == "." || seg == ".." {
                    return "IPDBUpdateInvalidArchivePath".into();
                }
            }
        }
        if let Some(netw) = opts.get("network").and_then(|v| v.as_object()) {
            if map_get_string(netw, "proxyMode") == "custom" {
                let pt = map_get_string(netw, "proxyType");
                if pt != "http" && pt != "https" && pt != "socks5" {
                    return "IPDBUpdateInvalidNetwork".into();
                }
                if map_get_string(netw, "proxyAddr").trim().is_empty() {
                    return "IPDBUpdateInvalidNetwork".into();
                }
            }
        }
        let timeout = map_get_int(opts, "timeoutSeconds");
        let reserve = map_get_int(opts, "reserveMiB");
        let max_dl = map_get_int(opts, "maxDownloadMiB");
        let ok = matches!(
            (timeout, reserve, max_dl),
            (Some(t), Some(r), Some(m)) if (10..=86400).contains(&t) && (1..=10240).contains(&r) && (1..=2048).contains(&m)
        );
        if !ok {
            return "IPDBUpdateInvalidLimits".into();
        }
    }
    if require_risk && !map_get_bool(opts, "riskAcknowledged") {
        return "IPDBUpdateRiskRequired".into();
    }
    String::new()
}

fn normalize_update_options(opts: &serde_json::Map<String, Value>, target_key: &str) -> Value {
    let mut out = serde_json::Map::new();
    out.insert("riskAcknowledged".into(), json!(map_get_bool(opts, "riskAcknowledged")));
    out.insert("targetKey".into(), json!(target_key));
    out.insert("url".into(), json!(map_get_string(opts, "url").trim()));
    out.insert("strategy".into(), json!(map_get_string(opts, "strategy")));
    let ap = map_get_string(opts, "archivePath");
    if !ap.is_empty() {
        out.insert("archivePath".into(), json!(ap));
    }
    let mut tests = Vec::new();
    if let Some(arr) = opts.get("testIPs").and_then(|v| v.as_array()) {
        for x in arr {
            let Some(mm) = x.as_object() else { continue };
            let mut t = serde_json::Map::new();
            t.insert("ip".into(), json!(map_get_string(mm, "ip").trim()));
            let c = map_get_string(mm, "contains").trim().to_string();
            if !c.is_empty() {
                t.insert("contains".into(), json!(c));
            }
            let cc = map_get_string(mm, "countryCode").trim().to_ascii_uppercase();
            if !cc.is_empty() {
                t.insert("countryCode".into(), json!(cc));
            }
            tests.push(Value::Object(t));
        }
    }
    out.insert("testIPs".into(), Value::Array(tests));
    out.insert("timeoutSeconds".into(), json!(map_get_int(opts, "timeoutSeconds").unwrap_or(0)));
    out.insert("reserveMiB".into(), json!(map_get_int(opts, "reserveMiB").unwrap_or(0)));
    out.insert("maxDownloadMiB".into(), json!(map_get_int(opts, "maxDownloadMiB").unwrap_or(0)));
    let mut net_out = serde_json::Map::new();
    net_out.insert("proxyMode".into(), json!("direct"));
    net_out.insert("proxyPassword".into(), json!({"mode": "keep"}));
    if let Some(net_in) = opts.get("network").and_then(|v| v.as_object()) {
        let mut pm = map_get_string(net_in, "proxyMode");
        if pm.is_empty() {
            pm = "direct".into();
        }
        net_out.insert("proxyMode".into(), json!(pm));
        if pm == "custom" {
            for k in ["proxyType", "proxyAddr", "proxyUsername"] {
                let v = map_get_string(net_in, k);
                if !v.is_empty() {
                    net_out.insert(k.to_string(), json!(v));
                }
            }
        }
        if map_get_bool(net_in, "insecureTls") {
            net_out.insert("insecureTls".into(), json!(true));
        }
    }
    out.insert("network".into(), Value::Object(net_out));
    Value::Object(out)
}

impl UpdateOpts {
    fn from_map(opts: &serde_json::Map<String, Value>) -> Self {
        let mut test_ips = Vec::new();
        if let Some(arr) = opts.get("testIPs").and_then(|v| v.as_array()) {
            for x in arr {
                if let Some(mm) = x.as_object() {
                    test_ips.push(Spec {
                        ip: map_get_string(mm, "ip").trim().to_string(),
                        contains: map_get_string(mm, "contains").trim().to_string(),
                        country_code: map_get_string(mm, "countryCode").trim().to_ascii_uppercase(),
                    });
                }
            }
        }
        let mut o = Self {
            risk_ack: map_get_bool(opts, "riskAcknowledged"),
            target_key: map_get_string(opts, "targetKey"),
            url: map_get_string(opts, "url").trim().to_string(),
            strategy: map_get_string(opts, "strategy"),
            archive_path: map_get_string(opts, "archivePath"),
            test_ips,
            timeout_seconds: map_get_int(opts, "timeoutSeconds").unwrap_or(0),
            reserve_mib: map_get_int(opts, "reserveMiB").unwrap_or(0),
            max_download_mib: map_get_int(opts, "maxDownloadMiB").unwrap_or(0),
            proxy_mode: String::new(),
            proxy_type: String::new(),
            proxy_addr: String::new(),
            proxy_username: String::new(),
            proxy_password: String::new(),
            insecure_tls: false,
        };
        if o.timeout_seconds <= 0 {
            o.timeout_seconds = 600;
        }
        if o.max_download_mib <= 0 {
            o.max_download_mib = 1024;
        }
        if let Some(netw) = opts.get("network").and_then(|v| v.as_object()) {
            o.proxy_mode = map_get_string(netw, "proxyMode");
            o.proxy_type = map_get_string(netw, "proxyType");
            o.proxy_addr = map_get_string(netw, "proxyAddr");
            o.proxy_username = map_get_string(netw, "proxyUsername");
            o.insecure_tls = map_get_bool(netw, "insecureTls");
            if let Some(pw) = netw.get("proxyPassword").and_then(|v| v.as_object()) {
                o.proxy_password = map_get_string(pw, "value");
            } else if let Some(s) = netw.get("proxyPassword").and_then(|v| v.as_str()) {
                o.proxy_password = s.to_string();
            }
        }
        o
    }
}

enum DlError {
    Cancelled,
    Msg(String),
}

fn build_http_client(opts: &UpdateOpts, timeout: Duration) -> Result<reqwest::ClientBuilder, DlError> {
    let mut b = reqwest::Client::builder()
        .timeout(timeout)
        .danger_accept_invalid_certs(opts.insecure_tls)
        .user_agent("lucky-ipdb-updater/1.0");
    if opts.proxy_mode == "custom" && !opts.proxy_addr.is_empty() {
        let scheme = match opts.proxy_type.as_str() {
            "https" => "https",
            "socks5" => "socks5h",
            _ => "http",
        };
        let purl = format!("{}://{}", scheme, opts.proxy_addr);
        let mut proxy = reqwest::Proxy::all(&purl).map_err(|e| DlError::Msg(format!("IPDBUpdateDownloadFailed: {}", e)))?;
        if !opts.proxy_username.is_empty() {
            proxy = proxy.basic_auth(&opts.proxy_username, &opts.proxy_password);
        }
        b = b.proxy(proxy);
    } else {
        b = b.no_proxy();
    }
    Ok(b)
}

async fn download_candidate(
    ipdb_dir: &Path,
    opts: &UpdateOpts,
    cancel: Option<Arc<AtomicBool>>,
    mut progress: Option<Box<dyn FnMut(i64, i64) + Send>>,
) -> Result<(PathBuf, String), DlError> {
    let u = url::Url::parse(&opts.url).map_err(|_| DlError::Msg("IPDBUpdateInvalidOptions".into()))?;
    let timeout = Duration::from_secs(opts.timeout_seconds.max(1) as u64);
    let client = build_http_client(opts, timeout)?.build().map_err(|e| DlError::Msg(format!("IPDBUpdateDownloadFailed: {}", e)))?;
    let resp = client
        .get(u.clone())
        .header("User-Agent", "lucky-ipdb-updater/1.0")
        .send()
        .await
        .map_err(|e| DlError::Msg(format!("IPDBUpdateDownloadFailed: {}", e)))?;
    if !resp.status().is_success() {
        return Err(DlError::Msg(format!("IPDBUpdateDownloadFailed: http status {}", resp.status().as_u16())));
    }
    let mut base = u
        .path_segments()
        .and_then(|mut s| s.next_back())
        .map(|s| percent_decode(s))
        .unwrap_or_default();
    if base.is_empty() || base == "." || base == "/" {
        base = "download.db".into();
    }
    let _ = fs::create_dir_all(ipdb_dir);
    let tmp_path = ipdb_dir.join(format!(".ipdb-update-{}", random_hex_n(8)));
    let mut f = tokio::fs::File::create(&tmp_path)
        .await
        .map_err(|e| DlError::Msg(format!("IPDBUpdateStorageFailed: {}", e)))?;
    let max_bytes = opts.max_download_mib.max(1) * 1024 * 1024;
    let total = resp.content_length().map(|n| n as i64).unwrap_or(0);
    let mut n: i64 = 0;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        if cancel.as_ref().map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(DlError::Cancelled);
        }
        let bytes = chunk.map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            DlError::Msg(format!("IPDBUpdateDownloadFailed: {}", e))
        })?;
        n += bytes.len() as i64;
        if n > max_bytes {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(DlError::Msg("IPDBUpdateDownloadFailed: file too large".into()));
        }
        f.write_all(&bytes).await.map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            DlError::Msg(format!("IPDBUpdateDownloadFailed: {}", e))
        })?;
        if let Some(cb) = progress.as_mut() {
            cb(n, if total > 0 { total } else { -1 });
        }
    }
    let _ = f.flush().await;
    drop(f);
    Ok((tmp_path, base))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn check_test_expectation(spec: &Spec, result: &str, country: &str) -> String {
    if !spec.country_code.is_empty() && !spec.country_code.eq_ignore_ascii_case(country.trim()) {
        return "IPDBUpdateTestMismatch".into();
    }
    if !spec.contains.is_empty() && !result.contains(&spec.contains) {
        return "IPDBUpdateTestFailed".into();
    }
    String::new()
}

impl IpdbManager {
    pub fn new(data_dir: &Path) -> Arc<Self> {
        let ipdb_dir = data_dir.join("ipdb");
        let _ = fs::create_dir_all(&ipdb_dir);
        let path = data_dir.join("lucky_ipdb.lkcf");
        let mut custom_path = String::new();
        let mut security_cfg = json!({"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""});
        let mut items: Vec<IpdbItem> = Vec::new();
        let mut loaded = false;
        if let Ok(data) = fs::read(&path) {
            if let Ok(plain) = decode_lkcf(&data) {
                #[derive(Deserialize)]
                struct Wrap {
                    #[serde(rename = "IPDBList", default)]
                    list: Option<Vec<IpdbItem>>,
                    #[serde(rename = "CustomIPDBPath", default)]
                    custom: String,
                    #[serde(rename = "securityConfig", default)]
                    sec: Option<Value>,
                }
                if let Ok(w) = serde_json::from_slice::<Wrap>(&plain) {
                    custom_path = w.custom;
                    if let Some(s) = w.sec {
                        if s.is_object() {
                            security_cfg = s;
                        }
                    }
                    items = w.list.unwrap_or_default();
                    loaded = true;
                }
            }
        }
        let _ = loaded;
        let mut rev_seq = 0i32;
        for it in &mut items {
            if it.update_file_policy.naming.is_empty() {
                it.update_file_policy.naming = "original".into();
            }
            if it.update_file_policy.retention.is_empty() {
                it.update_file_policy.retention = "previous".into();
            }
            if it.revision <= 0 {
                it.revision = 1;
            }
            if it.revision > rev_seq {
                rev_seq = it.revision;
            }
        }
        let (stream_tx, _) = broadcast::channel(64);
        Arc::new(Self {
            data_dir: data_dir.to_path_buf(),
            ipdb_dir,
            path,
            inner: parking_lot::Mutex::new(Inner {
                items,
                custom_path,
                security_cfg,
                logs: Vec::new(),
                rev_seq,
                update_runs: Vec::new(),
                downloads: Vec::new(),
            }),
            stream_tx,
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Value> {
        self.stream_tx.subscribe()
    }

    fn resolve_path(&self, inner: &Inner, p: &str) -> PathBuf {
        let p = p.trim();
        if let Some(rest) = p.strip_prefix("@IPDB/") {
            return clean_path(&self.ipdb_dir.join(rest));
        }
        if let Some(rest) = p.strip_prefix("@CustomIPDB/") {
            let base = if inner.custom_path.is_empty() { self.data_dir.clone() } else { PathBuf::from(&inner.custom_path) };
            return clean_path(&base.join(rest));
        }
        PathBuf::from(p)
    }

    fn is_managed_path(&self, inner: &Inner, p: &str) -> bool {
        let trimmed = p.trim();
        if trimmed.starts_with("@IPDB/") || trimmed.starts_with("@CustomIPDB/") {
            return true;
        }
        let resolved = clean_path(&self.resolve_path(inner, trimmed));
        let ipdb_clean = clean_path(&self.ipdb_dir);
        if resolved == ipdb_clean || resolved.starts_with(&ipdb_clean) {
            return true;
        }
        if !inner.custom_path.is_empty() {
            let cc = clean_path(Path::new(&inner.custom_path));
            if resolved == cc || resolved.starts_with(&cc) {
                return true;
            }
        }
        false
    }

    fn refresh_state(&self, inner: &Inner, it: &IpdbItem) -> (bool, String) {
        let resolved = self.resolve_path(inner, &it.file_path);
        if validate_ipdb_file(&it.format, &it.file_path, &resolved, &it.db_param1).is_empty() {
            if let Ok(meta) = fs::metadata(&resolved) {
                return (true, format_size(meta.len() as i64));
            }
        }
        (false, String::new())
    }

    fn item_view(&self, inner: &Inner, it: &IpdbItem) -> Value {
        let (ready, size) = self.refresh_state(inner, it);
        let mut o = serde_json::Map::new();
        o.insert("Key".into(), json!(it.key));
        o.insert("Remark".into(), json!(it.remark));
        o.insert("Enable".into(), json!(it.enable));
        o.insert("Format".into(), json!(it.format));
        o.insert("FilePath".into(), json!(it.file_path));
        o.insert("SupportTypes".into(), json!(it.support_types));
        o.insert("BufferType".into(), json!(it.buffer_type));
        o.insert("Ready".into(), json!(ready));
        o.insert("Size".into(), json!(size));
        o.insert("DBParam1".into(), json!(it.db_param1));
        o.insert("UpdateFilePolicy".into(), it.policy_json());
        if it.configured_source() {
            o.insert("UpdateSourceConfigured".into(), json!(true));
        }
        Value::Object(o)
    }

    fn save_locked(&self, inner: &Inner) {
        let list = if inner.items.is_empty() {
            Value::Null
        } else {
            serde_json::to_value(&inner.items).unwrap_or(Value::Null)
        };
        let wrap = json!({
            "securityConfig": inner.security_cfg,
            "IPDBList": list,
            "CustomIPDBPath": inner.custom_path,
        });
        let mut bytes = serde_json::to_vec_pretty(&wrap).unwrap_or_default();
        bytes.push(b'\n');
        if let Ok(enc) = encode_lkcf(&bytes) {
            let tmp = self.path.with_extension("lkcf.tmp");
            if fs::write(&tmp, &enc).is_ok() {
                let _ = fs::rename(&tmp, &self.path);
            }
        }
    }

    fn next_revision_locked(&self, inner: &mut Inner) -> i32 {
        inner.rev_seq += 1;
        if inner.rev_seq < 1 {
            inner.rev_seq = 1;
        }
        inner.rev_seq
    }

    pub fn lookup_ip_info(&self, ip: &str) -> String {
        let inner = self.inner.lock();
        let mut results: Vec<String> = Vec::new();
        for it in &inner.items {
            if let Some((res, country)) = self.query_item(&inner, it, ip) {
                if !res.is_empty() {
                    results.push(res);
                } else if !country.is_empty() {
                    results.push(country);
                }
            }
        }
        results.join("\n")
    }

    fn query_item(&self, inner: &Inner, it: &IpdbItem, ip: &str) -> Option<(String, String)> {
        if !it.enable {
            return None;
        }
        let (ready, _) = self.refresh_state(inner, it);
        if !ready {
            return None;
        }
        let parsed = ip.trim().parse::<IpAddr>().ok()?;
        match parsed {
            IpAddr::V4(_) => {
                if it.support_types & 1 == 0 {
                    return None;
                }
            }
            IpAddr::V6(_) => {
                if it.support_types & 2 == 0 {
                    return None;
                }
            }
        }
        let resolved = self.resolve_path(inner, &it.file_path);
        let (res, cc, ok) = lookup_text_db(&resolved, ip);
        if ok {
            Some((res, cc))
        } else {
            None
        }
    }

    fn choose_update_target(&self, inner: &Inner, it: &IpdbItem, old_resolved: &Path, base_name: &str, naming: &str) -> (PathBuf, String) {
        match naming {
            "preserve" => (old_resolved.to_path_buf(), it.file_path.clone()),
            "versioned" => {
                let p = Path::new(base_name);
                let ext = p.extension().and_then(|e| e.to_str()).map(|e| format!(".{}", e)).unwrap_or_default();
                let stem = base_name.strip_suffix(&ext).unwrap_or(base_name);
                let ver_name = format!("{}-{}{}", stem, chrono::Local::now().format("%Y%m%d-%H%M%S"), ext);
                if it.file_path.starts_with("@IPDB/") {
                    (self.ipdb_dir.join(&ver_name), format!("@IPDB/{}", ver_name))
                } else if it.file_path.starts_with("@CustomIPDB/") {
                    let base = if inner.custom_path.is_empty() { self.data_dir.clone() } else { PathBuf::from(&inner.custom_path) };
                    (base.join(&ver_name), format!("@CustomIPDB/{}", ver_name))
                } else {
                    let dir = old_resolved.parent().unwrap_or(Path::new("."));
                    (dir.join(&ver_name), dir.join(&ver_name).to_string_lossy().to_string())
                }
            }
            _ => {
                if it.file_path.starts_with("@IPDB/") {
                    (self.ipdb_dir.join(base_name), format!("@IPDB/{}", base_name))
                } else if it.file_path.starts_with("@CustomIPDB/") {
                    let base = if inner.custom_path.is_empty() { self.data_dir.clone() } else { PathBuf::from(&inner.custom_path) };
                    (base.join(base_name), format!("@CustomIPDB/{}", base_name))
                } else {
                    let dir = old_resolved.parent().unwrap_or(Path::new("."));
                    (dir.join(base_name), dir.join(base_name).to_string_lossy().to_string())
                }
            }
        }
    }

    fn notify_stream_locked(&self, inner: &Inner, removed: Vec<String>) {
        let tasks: Vec<Value> = inner
            .downloads
            .iter()
            .map(|t| serde_json::to_value(t).unwrap_or(Value::Null))
            .collect();
        let msg = json!({"type": "update", "tasks": tasks, "removed": removed});
        let _ = self.stream_tx.send(msg);
    }

    fn task_snapshot(&self) -> Vec<Value> {
        let inner = self.inner.lock();
        inner
            .downloads
            .iter()
            .map(|t| serde_json::to_value(t).unwrap_or(Value::Null))
            .collect()
    }

    fn preflight(opts: &UpdateOpts, item: &IpdbItem) -> String {
        let mut has_v4 = false;
        let mut has_v6 = false;
        for t in &opts.test_ips {
            let Ok(ip) = t.ip.parse::<IpAddr>() else { continue };
            match ip {
                IpAddr::V4(_) => {
                    if item.support_types & 1 == 0 {
                        return "IPDBUpdateTestFamilyMismatch".into();
                    }
                    has_v4 = true;
                }
                IpAddr::V6(_) => {
                    if item.support_types & 2 == 0 {
                        return "IPDBUpdateTestFamilyMismatch".into();
                    }
                    has_v6 = true;
                }
            }
        }
        if item.support_types & 1 != 0 && !has_v4 {
            return "IPDBUpdateTestFamilyRequired".into();
        }
        if item.support_types & 2 != 0 && !has_v6 {
            return "IPDBUpdateTestFamilyRequired".into();
        }
        String::new()
    }
}

async fn run_update(manager: Arc<IpdbManager>, item_key: String, opts: UpdateOpts, commit: bool, cancel: Option<Arc<AtomicBool>>) -> (String, UpdateResult) {
    // Snapshot item and old state under lock.
    let (old_file, old_display, policy, format, db_param1) = {
        let inner = manager.inner.lock();
        let Some(it) = inner.items.iter().find(|x| x.key == item_key) else {
            return ("IPDBUpdateTargetMissing".into(), default_update_result());
        };
        (manager.resolve_path(&inner, &it.file_path), it.file_path.clone(), it.update_file_policy.clone(), it.format.clone(), it.db_param1.clone())
    };
    let (prev_sha, prev_size) = file_sha256_size(&old_file);
    let mut res = UpdateResult {
        status: String::new(),
        previous_path: old_display.clone(),
        previous_sha256: prev_sha.clone(),
        previous_size: prev_size,
        current_path: old_display.clone(),
        sha256: String::new(),
        size: 0,
        tests: None,
        file_policy: policy.clone(),
    };
    let (tmp_path, base_name) = match download_candidate(&manager.ipdb_dir, &opts, cancel.clone(), None).await {
        Ok(v) => v,
        Err(DlError::Cancelled) => return ("IPDBUpdateCancelled".into(), res),
        Err(DlError::Msg(msg)) => return (msg, res),
    };
    let cleanup = tmp_path.clone();
    let v_err = validate_ipdb_file(&format, &base_name, &tmp_path, &db_param1);
    if !v_err.is_empty() {
        let _ = fs::remove_file(&cleanup);
        return (format!("IPDBUpdateInvalidFile: {}", v_err), res);
    }
    let (new_sha, new_size) = file_sha256_size(&tmp_path);
    res.sha256 = new_sha.clone();
    res.size = new_size;
    let mut tests = Vec::new();
    let mut first_fail = String::new();
    for spec in &opts.test_ips {
        let (before_res, before_cc, before_ok) = lookup_text_db(&old_file, &spec.ip);
        let mut before = UpdateTest { ip: spec.ip.clone(), result: before_res.clone(), error: String::new(), before: None };
        if !before_ok {
            before.error = "IPDBUpdateTestFailed".into();
        } else {
            let e = check_test_expectation(spec, &before_res, &before_cc);
            if !e.is_empty() {
                before.error = e;
            }
        }
        let (new_res, new_cc, new_ok) = lookup_text_db(&tmp_path, &spec.ip);
        let mut cur = UpdateTest { ip: spec.ip.clone(), result: new_res.clone(), error: String::new(), before: Some(Box::new(before)) };
        if !new_ok {
            cur.error = "IPDBUpdateTestFailed".into();
        } else {
            let e = check_test_expectation(spec, &new_res, &new_cc);
            if !e.is_empty() {
                cur.error = e;
            }
        }
        if !cur.error.is_empty() && first_fail.is_empty() {
            first_fail = spec.ip.clone();
        }
        tests.push(cur);
    }
    if !tests.is_empty() {
        res.tests = Some(tests);
    }
    if !first_fail.is_empty() {
        res.status = String::new();
        let _ = fs::remove_file(&cleanup);
        return (format!("IPDBUpdateTestFailed: {}", first_fail), res);
    }
    if opts.strategy == "sha256" && !prev_sha.is_empty() && prev_sha == new_sha {
        res.status = "unchanged_sha256".into();
        let _ = fs::remove_file(&cleanup);
        return (String::new(), res);
    }
    if opts.strategy == "size" && prev_size > 0 && prev_size == new_size {
        res.status = "unchanged_size".into();
        let _ = fs::remove_file(&cleanup);
        return (String::new(), res);
    }
    if !commit {
        res.status = "available".into();
        if opts.strategy != "always" && !prev_sha.is_empty() && prev_sha == new_sha {
            res.status = "unchanged_sha256".into();
        }
        let _ = fs::remove_file(&cleanup);
        return (String::new(), res);
    }
    if cancel.as_ref().map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
        let _ = fs::remove_file(&cleanup);
        return ("IPDBUpdateCancelled".into(), res);
    }
    let (target_path, target_display) = {
        let inner = manager.inner.lock();
        let Some(it) = inner.items.iter().find(|x| x.key == item_key) else {
            let _ = fs::remove_file(&cleanup);
            return ("IPDBUpdateTargetMissing".into(), res);
        };
        manager.choose_update_target(&inner, it, &old_file, &base_name, &policy.naming)
    };
    if let Some(parent) = target_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if clean_path(&old_file) != clean_path(&target_path) && old_file.exists() {
        match policy.retention.as_str() {
            "previous" => {
                let _ = fs::copy(&old_file, old_file.with_file_name(format!("{}.prev", old_file.file_name().and_then(|s| s.to_str()).unwrap_or("db"))));
                // Go uses oldResolved + ".prev" (not with extension replacement).
                let prev_path = PathBuf::from(format!("{}.prev", old_file.to_string_lossy()));
                let _ = fs::copy(&old_file, &prev_path);
            }
            "all" => {
                let bak = format!("{}.{}.bak", old_file.to_string_lossy(), chrono::Local::now().format("%Y%m%d%H%M%S"));
                let _ = fs::copy(&old_file, bak);
            }
            "current" => {
                let _ = fs::remove_file(&old_file);
            }
            _ => {}
        }
    }
    if let Err(e) = fs::copy(&tmp_path, &target_path) {
        let _ = fs::remove_file(&cleanup);
        return (format!("IPDBUpdateReplaceFailed: {}", e), res);
    }
    let _ = fs::remove_file(&cleanup);
    if policy.retention == "current" {
        // remove oldResolved.*.bak files
        let prefix = format!("{}.", old_file.to_string_lossy());
        if let Some(parent) = old_file.parent() {
            if let Ok(rd) = fs::read_dir(parent) {
                for ent in rd.flatten() {
                    let name = ent.file_name().to_string_lossy().to_string();
                    if name.starts_with(&prefix) && name.ends_with(".bak") {
                        let _ = fs::remove_file(ent.path());
                    }
                }
            }
        }
    }
    {
        let mut inner = manager.inner.lock();
        let new_rev = manager.next_revision_locked(&mut inner);
        if let Some(it) = inner.items.iter_mut().find(|x| x.key == item_key) {
            it.file_path = target_display.clone();
            it.revision = new_rev;
        }
        manager.save_locked(&inner);
    }
    res.status = "updated".into();
    res.current_path = target_display;
    (String::new(), res)
}

fn parse_item_body(body: &[u8]) -> Result<IpdbItem, Response> {
    if body.is_empty() {
        return Err(Json(json!({"msg": "unexpected end of JSON input", "ret": 1})).into_response());
    }
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            let msg = if e.to_string().contains("EOF") { "unexpected end of JSON input".to_string() } else { e.to_string() };
            return Err((StatusCode::OK, Json(json!({"msg": msg, "ret": 1}))).into_response());
        }
    };
    let err = |msg: String| -> Response { (StatusCode::OK, Json(json!({"msg": msg, "ret": 1}))).into_response() };
    let Some(o) = v.as_object() else {
        let kind = match v { Value::Array(_) => "array", Value::String(_) => "string", Value::Number(_) => "number", Value::Bool(_) => "bool", _ => "null" };
        return Err(err(format!("json: cannot unmarshal {} into Go value of type main.ipdbItem", kind)));
    };
    let lookup = |k: &str| -> Option<&Value> {
        if let Some(x) = o.get(k) {
            return Some(x);
        }
        o.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k)).map(|(_, v)| v)
    };
    let mut it = IpdbItem::default();
    let str_field = |k: &str, field: &str| -> Result<String, Response> {
        match lookup(k) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(other) => Err(err(format!("json: cannot unmarshal {} into Go struct field ipdbItem.{} of type string", json_kind(other), field))),
        }
    };
    it.key = str_field("Key", "Key")?;
    it.remark = str_field("Remark", "Remark")?;
    match lookup("Enable") {
        None | Some(Value::Null) => {}
        Some(Value::Bool(b)) => it.enable = *b,
        Some(other) => return Err(err(format!("json: cannot unmarshal {} into Go struct field ipdbItem.Enable of type bool", json_kind(other)))),
    }
    it.format = str_field("Format", "Format")?;
    it.file_path = str_field("FilePath", "FilePath")?;
    let int_field = |k: &str, field: &str| -> Result<i32, Response> {
        match lookup(k) {
            None | Some(Value::Null) => Ok(0),
            Some(Value::Number(n)) => n.as_i64().map(|x| x as i32).ok_or_else(|| err(format!("json: cannot unmarshal number {} into Go struct field ipdbItem.{} of type int", n, field))),
            Some(other) => Err(err(format!("json: cannot unmarshal {} into Go struct field ipdbItem.{} of type int", json_kind(other), field))),
        }
    };
    it.support_types = int_field("SupportTypes", "SupportTypes")?;
    it.buffer_type = int_field("BufferType", "BufferType")?;
    it.db_param1 = str_field("DBParam1", "DBParam1")?;
    if let Some(pol) = lookup("UpdateFilePolicy") {
        if !pol.is_null() {
            if let Some(po) = pol.as_object() {
                let getci = |k: &str| po.get(k).or_else(|| po.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k)).map(|(_, v)| v));
                if let Some(x) = getci("naming") {
                    if let Some(s) = x.as_str() {
                        it.update_file_policy.naming = s.to_string();
                    }
                }
                if let Some(x) = getci("retention") {
                    if let Some(s) = x.as_str() {
                        it.update_file_policy.retention = s.to_string();
                    }
                }
            }
        }
    }
    match lookup("UpdateSource") {
        None | Some(Value::Null) => it.update_source = None,
        Some(Value::Object(m)) => it.update_source = Some(Value::Object(m.clone())),
        Some(other) => return Err(err(format!("json: cannot unmarshal {} into Go struct field ipdbItem.UpdateSource of type map[string]interface {{}}", json_kind(other)))),
    }
    it.revision = int_field("Revision", "Revision")?;
    it.expected_file_path = str_field("ExpectedFilePath", "ExpectedFilePath")?;
    Ok(it)
}

fn json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn fail_json(msg: &str, ret: i64) -> Response {
    (StatusCode::OK, Json(json!({"msg": msg, "ret": ret}))).into_response()
}

fn ok_json(v: Value) -> Response {
    (StatusCode::OK, Json(v)).into_response()
}

fn plain_404() -> Response {
    (StatusCode::NOT_FOUND, "Are you ok？\n").into_response()
}

fn parse_q_map(uri: &Uri) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    if let Some(query) = uri.query() {
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            out.insert(k.into_owned(), v.into_owned());
        }
    }
    out
}

fn body_map(body: &[u8]) -> Option<serde_json::Map<String, Value>> {
    if body.is_empty() {
        return None;
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(o)) => Some(o),
        _ => None,
    }
}

fn body_any_map(body: &[u8]) -> Result<serde_json::Map<String, Value>, ()> {
    if body.is_empty() {
        return Err(());
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(o)) => Ok(o),
        _ => Err(()),
    }
}

fn validate_item_input(manager: &IpdbManager, inner: &Inner, input: &IpdbItem, existing: Option<&IpdbItem>, is_update: bool) -> (i64, String) {
    let base = if is_update { 1 } else { 2 };
    if input.remark.trim().is_empty() {
        return (base, "RemarkCannotBeEmpty".into());
    }
    if input.format.trim().is_empty() {
        return (base, "TypeCannotBeEmpty".into());
    }
    if input.file_path.trim().is_empty() {
        return (base, "AddressLibraryPathCannotBeEmpty".into());
    }
    if input.support_types != 1 && input.support_types != 2 && input.support_types != 3 {
        return (base, "SupportedQueryIPTypeAtLeastOne".into());
    }
    if let Some(ex) = existing {
        if !input.expected_file_path.is_empty() && input.expected_file_path != ex.file_path {
            return (1, "IPDBUpdateTargetChanged".into());
        }
    }
    for it in &inner.items {
        if let Some(ex) = existing {
            if it.key == ex.key {
                continue;
            }
        }
        if it.remark == input.remark {
            return (if is_update { 1 } else { 4 }, "RemarkConflict".into());
        }
    }
    let resolved = manager.resolve_path(inner, &input.file_path);
    let e = validate_ipdb_file(&input.format, &input.file_path, &resolved, &input.db_param1);
    if !e.is_empty() {
        return (3, e);
    }
    (0, String::new())
}

pub async fn dispatch(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let body = match to_bytes(req.into_body(), 1024 * 1024 * 1024 + 1024).await {
        Ok(b) => b.to_vec(),
        Err(_) => Vec::new(),
    };
    let raw_path = uri.path();
    let p = raw_path.strip_prefix("/lucky").unwrap_or(raw_path);
    let path = if let Some(rest) = p.strip_prefix("/api/ipdb") {
        format!("/api/ipdb{}", rest)
    } else if p.starts_with("/ipdb") {
        format!("/api{}", p)
    } else {
        return plain_404();
    };
    let manager = &state.ipdb;
    let params = parse_q_map(&uri);
    // ---- configure ----
    if path == "/api/ipdb/configure" {
        return match method {
            Method::GET => {
                let inner = manager.inner.lock();
                ok_json(json!({"customIPDBPath": inner.custom_path, "ret": 0}))
            }
            Method::PUT => {
                let Some(m) = body_map(&body) else { return fail_json("InvalidRequest", 1) };
                let custom = if let Some(v) = m.get("customIPDBPath") {
                    v.as_str().map(|s| s.to_string()).unwrap_or_default()
                } else if let Some(v) = m.get("CustomIPDBPath") {
                    v.as_str().map(|s| s.to_string()).unwrap_or_default()
                } else {
                    String::new()
                };
                let mut inner = manager.inner.lock();
                inner.custom_path = custom;
                manager.save_locked(&inner);
                ok_json(json!({"ret": 0}))
            }
            _ => plain_404(),
        };
    }
    // ---- items ----
    if path == "/api/ipdb/items" {
        if method == Method::POST {
            // Legacy simplified create used by older clients/tests: {Key, Name}.
            let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            if let Some(o) = v.as_object() {
                let get_s = |k: &str| o.get(k).or_else(|| o.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k)).map(|(_, vv)| vv)).and_then(|x| x.as_str()).unwrap_or("");
                let legacy = !o.contains_key("Format") && !o.contains_key("FilePath") && !o.contains_key("Remark") && !o.contains_key("format");
                if legacy && (!get_s("Key").is_empty() || !get_s("Name").is_empty()) {
                    let mut inner = manager.inner.lock();
                    let mut key = get_s("Key").trim().to_string();
                    if key.is_empty() { key = random_hex_n(8); }
                    if inner.items.iter().any(|x| x.key == key) {
                        return fail_json(&format!("ItemAlreadyExists {}", key), 1);
                    }
                    let it = IpdbItem {
                        key: key.clone(),
                        remark: get_s("Name").trim().to_string(),
                        ..Default::default()
                    };
                    inner.items.push(it);
                    manager.save_locked(&inner);
                    return ok_json(json!({"key": key, "ret": 0}));
                }
            }
            return plain_404();
        }
        if method != Method::GET {
            return plain_404();
        }
        let inner = manager.inner.lock();
        if inner.items.is_empty() {
            return ok_json(json!({"list": null, "ret": 0}));
        }
        let list: Vec<Value> = inner.items.iter().map(|it| manager.item_view(&inner, it)).collect();
        return ok_json(json!({"list": list, "ret": 0}));
    }
    if path == "/api/ipdb/item" {
        return match method {
            Method::POST => {
                let input = match parse_item_body(&body) {
                    Ok(i) => i,
                    Err(r) => return r,
                };
                let mut inner = manager.inner.lock();
                let (ret, msg) = validate_item_input(manager, &inner, &input, None, false);
                if ret != 0 {
                    return fail_json(&msg, ret);
                }
                let mut it = input;
                it.key = random_hex_n(8);
                if it.update_file_policy.naming.is_empty() || it.update_file_policy.retention.is_empty() {
                    it.update_file_policy = default_file_policy();
                }
                it.revision = manager.next_revision_locked(&mut inner);
                it.expected_file_path.clear();
                inner.items.push(it.clone());
                manager.save_locked(&inner);
                let _ = now_string();
                state.logs.push_module_only("ipdb", "info", &format!("IPDB item created: {}", it.remark));
                ok_json(json!({"key": it.key, "ret": 0}))
            }
            Method::PUT => {
                let input = match parse_item_body(&body) {
                    Ok(i) => i,
                    Err(r) => return r,
                };
                let mut inner = manager.inner.lock();
                let Some(existing) = inner.items.iter().find(|x| x.key == input.key).cloned() else {
                    return fail_json(&format!("ItemNotFoundForKey {}", input.key), 1);
                };
                let (ret, msg) = validate_item_input(manager, &inner, &input, Some(&existing), true);
                if ret != 0 {
                    return fail_json(&msg, ret);
                }
                let old_policy = existing.update_file_policy.clone();
                let old_source = existing.update_source.clone();
                let old_revision = existing.revision;
                let mut it = input;
                it.key = existing.key.clone();
                it.expected_file_path.clear();
                if it.update_file_policy.naming.is_empty() || it.update_file_policy.retention.is_empty() {
                    it.update_file_policy = old_policy;
                }
                if it.update_source.is_none() {
                    it.update_source = old_source;
                }
                if old_revision <= 0 {
                    it.revision = manager.next_revision_locked(&mut inner);
                } else {
                    it.revision = manager.next_revision_locked(&mut inner);
                }
                let idx = inner.items.iter().position(|x| x.key == existing.key).unwrap();
                inner.items[idx] = it;
                manager.save_locked(&inner);
                ok_json(json!({"ret": 0}))
            }
            Method::DELETE => {
                let key = params.get("key").cloned().unwrap_or_default();
                let delete_file = params.get("deleteFile").map(|v| v == "true").unwrap_or(false);
                let mut inner = manager.inner.lock();
                let Some(idx) = inner.items.iter().position(|x| x.key == key) else {
                    return fail_json(&format!("ItemNotFoundForKey {}", key), 1);
                };
                let it = inner.items[idx].clone();
                let mut file_delete_error = String::new();
                if delete_file {
                    if manager.is_managed_path(&inner, &it.file_path) {
                        let resolved = manager.resolve_path(&inner, &it.file_path);
                        if let Err(e) = fs::remove_file(&resolved) {
                            if e.kind() == std::io::ErrorKind::NotFound {
                                file_delete_error = format!("NoFilesToDelete {}", it.file_path);
                            } else {
                                file_delete_error = e.to_string();
                            }
                        }
                    } else {
                        file_delete_error = format!("NoFilesToDelete {}", it.file_path);
                    }
                }
                inner.items.remove(idx);
                manager.save_locked(&inner);
                let mut resp = serde_json::Map::new();
                resp.insert("ret".into(), json!(0));
                if !file_delete_error.is_empty() {
                    resp.insert("fileDeleteError".into(), json!(file_delete_error));
                }
                ok_json(Value::Object(resp))
            }
            _ => plain_404(),
        };
    }
    if let Some(rest) = path.strip_prefix("/api/ipdb/item/") {
        if method == Method::DELETE && !rest.contains('/') {
            let key = rest.trim();
            let mut inner = manager.inner.lock();
            let Some(idx) = inner.items.iter().position(|x| x.key == key) else {
                return fail_json(&format!("ItemNotFoundForKey {}", key), 1);
            };
            inner.items.remove(idx);
            manager.save_locked(&inner);
            return ok_json(json!({"ret": 0}));
        }
        if method != Method::GET {
            return plain_404();
        }
        let parts: Vec<&str> = rest.splitn(2, '/').collect();
        if parts.len() < 2 {
            return plain_404();
        }
        let key = parts[0];
        let inner = manager.inner.lock();
        if !inner.items.iter().any(|x| x.key == key) {
            return fail_json(&format!("ItemNotFoundForKey {}", key), 1);
        }
        return ok_json(json!({"ret": 0}));
    }
    // ---- avalidDBFiles ----
    if path == "/api/ipdb/avalidDBFiles" {
        if method != Method::GET {
            return plain_404();
        }
        let inner = manager.inner.lock();
        let mut list: Vec<String> = Vec::new();
        let mut dirs: Vec<(PathBuf, &str)> = vec![(manager.ipdb_dir.clone(), "@IPDB/")];
        if !inner.custom_path.is_empty() {
            dirs.push((PathBuf::from(&inner.custom_path), "@CustomIPDB/"));
        }
        for (dir, prefix) in dirs {
            if let Ok(rd) = fs::read_dir(&dir) {
                let mut names: Vec<String> = rd
                    .flatten()
                    .filter(|e| !e.path().is_dir())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|n| !n.starts_with('.'))
                    .collect();
                names.sort();
                for n in names {
                    list.push(format!("{}{}", prefix, n));
                }
            }
        }
        list.sort();
        if list.is_empty() {
            return ok_json(json!({"list": null, "ret": 0}));
        }
        return ok_json(json!({"list": list, "ret": 0}));
    }
    // ---- dbfile ----
    if path == "/api/ipdb/dbfile" {
        if method != Method::DELETE {
            return plain_404();
        }
        let key = params.get("key").cloned().unwrap_or_default();
        let file = params.get("file").cloned().unwrap_or_default();
        let inner = manager.inner.lock();
        let Some(it) = inner.items.iter().find(|x| x.key == key) else {
            return fail_json(&format!("NoFilesToDelete {}", file), 1);
        };
        let _ = it;
        let resolved = clean_path(&manager.resolve_path(&inner, &file));
        let mut refs = Vec::new();
        for other in &inner.items {
            if clean_path(&manager.resolve_path(&inner, &other.file_path)) == resolved {
                refs.push(json!({"key": other.key, "remark": other.remark, "enabled": other.enable, "kind": "current"}));
            }
        }
        if !refs.is_empty() {
            return ok_json(json!({"msg": "FileInUse", "references": refs, "ret": 1}));
        }
        if !manager.is_managed_path(&inner, &file) {
            return fail_json(&format!("NoFilesToDelete {}", file), 1);
        }
        if fs::remove_file(&resolved).is_err() {
            return fail_json(&format!("NoFilesToDelete {}", file), 1);
        }
        return ok_json(json!({"ret": 0}));
    }
    // ---- upload ----
    if path == "/api/ipdb/upload" {
        if method != Method::POST {
            return plain_404();
        }
        if let Some(cl) = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<u64>().ok()) {
            if cl > (1u64 << 30) {
                return fail_json("FileSizeLimitExceeded", 1);
            }
        }
        let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        if !ct.to_ascii_lowercase().contains("multipart/form-data") {
            return fail_json("c.FormFile err:request Content-Type isn't multipart/form-data", 1);
        }
        let Some((raw_name, data)) = crate::storage::parse_multipart_file(&ct, &body) else {
            return fail_json("c.FormFile err:http: no such file", 1);
        };
        if data.len() > (1usize << 30) {
            return fail_json("FileSizeLimitExceeded", 1);
        }
        let raw_name = raw_name.replace('\\', "/");
        let mut name = raw_name.rsplit('/').next().unwrap_or("").to_string();
        if name.is_empty() || name == "." || name == "/" {
            name = "upload.dat".into();
        }
        let _ = fs::create_dir_all(&manager.ipdb_dir);
        let dst = manager.ipdb_dir.join(&name);
        if fs::write(&dst, &data).is_err() {
            return fail_json("storage failed", 1);
        }
        return ok_json(json!({"file": format!("@IPDB/{}", name), "ret": 0}));
    }
    // ---- query ----
    if path == "/api/ipdb/query" {
        let ip = params.get("ip").map(|s| s.trim().to_string()).unwrap_or_default();
        if ip.is_empty() {
            return fail_json("请输入要查询的 IP 地址。", 1);
        }
        if ip.parse::<IpAddr>().is_err() {
            return fail_json("IP 地址格式有误。", 1);
        }
        let inner = manager.inner.lock();
        let mut results = Vec::new();
        for it in &inner.items {
            if let Some((res, _cc)) = manager.query_item(&inner, it, &ip) {
                results.push(json!({"DBRemark": it.remark, "Result": res}));
            }
        }
        if results.is_empty() {
            return fail_json("未找到 IP 信息。", 1);
        }
        return ok_json(json!({"result": results, "ret": 0}));
    }
    // ---- logs ----
    if path == "/api/ipdb/logs" {
        let parse_num = |k: &str, def: i64| -> i64 {
            params.get(k).and_then(|s| s.parse::<i64>().ok()).unwrap_or(def)
        };
        let mut page = parse_num("page", 1);
        if page < 1 {
            page = 1;
        }
        let mut page_size = parse_num("pageSize", 10);
        if page_size < 1 {
            page_size = 10;
        }
        let inner = manager.inner.lock();
        let total = inner.logs.len() as i64;
        let logs = if total > 0 {
            let start = (page - 1) * page_size;
            if start < total {
                let end = (start + page_size).min(total);
                let mut out = Vec::new();
                let mut i = total - 1 - start;
                let stop = total - end;
                while i >= stop {
                    if i >= 0 && (i as usize) < inner.logs.len() {
                        out.push(inner.logs[i as usize].clone());
                    }
                    i -= 1;
                }
                Value::Array(out)
            } else {
                Value::Null
            }
        } else {
            Value::Null
        };
        return ok_json(json!({"logs": logs, "page": page, "pageSize": page_size, "ret": 0, "total": total}));
    }
    // ---- order ----
    if path == "/api/ipdb/instanceorderadjustment" {
        if method != Method::PUT {
            return plain_404();
        }
        let list = match read_string_list_array(&body) {
            Ok(l) => l,
            Err(r) => return r,
        };
        let mut inner = manager.inner.lock();
        if list.len() != inner.items.len() {
            return fail_json(&format!("IllegalOperation 002 [{}:{}]", inner.items.len(), list.len()), 2);
        }
        let mut by_key = std::collections::HashMap::new();
        for it in &inner.items {
            by_key.insert(it.key.clone(), it.clone());
        }
        let mut ordered = Vec::new();
        let mut seen = HashSet::new();
        for k in &list {
            let Some(it) = by_key.get(k) else {
                return fail_json(&format!("IllegalOperation 002 [{}:{}]", inner.items.len(), list.len()), 2);
            };
            if !seen.insert(k.clone()) {
                return fail_json(&format!("IllegalOperation 002 [{}:{}]", inner.items.len(), list.len()), 2);
            }
            ordered.push(it.clone());
        }
        inner.items = ordered;
        manager.save_locked(&inner);
        return ok_json(json!({"ret": 0}));
    }
    // ---- download raw ----
    if path == "/api/ipdb/download" {
        let key = params.get("key").cloned().unwrap_or_default();
        let (resolved, item_missing) = {
            let inner = manager.inner.lock();
            match inner.items.iter().find(|x| x.key == key) {
                Some(it) => (manager.resolve_path(&inner, &it.file_path), false),
                None => (PathBuf::new(), true),
            }
        };
        if item_missing {
            return fail_json(&format!("ItemNotFoundForKey {}", key), 1);
        }
        return match fs::read(&resolved) {
            Ok(data) => {
                let name = resolved.file_name().and_then(|s| s.to_str()).unwrap_or("download");
                let mut resp = (StatusCode::OK, data).into_response();
                resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
                if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", name)) {
                    resp.headers_mut().insert(header::CONTENT_DISPOSITION, v);
                }
                resp
            }
            Err(e) => fail_json(&format!("open {}: {}", resolved.to_string_lossy(), e), 1),
        }
    }
    // ---- update-source ----
    if let Some(key) = path.strip_prefix("/api/ipdb/update-source/") {
        let key = key.trim().to_string();
        return match method {
            Method::GET => {
                let inner = manager.inner.lock();
                let Some(it) = inner.items.iter().find(|x| x.key == key) else {
                    return fail_json("IPDBUpdateTargetMissing", 1);
                };
                let opts = if it.configured_source() { it.update_source.clone().unwrap_or(Value::Null) } else { Value::Null };
                ok_json(json!({"ret": 0, "state": {"options": opts, "revision": it.revision}}))
            }
            Method::PUT => {
                let Some(body_map) = body_map(&body) else { return fail_json("IPDBUpdateInvalidOptions", 1) };
                let Some(opts_in) = body_map.get("options").and_then(|v| v.as_object()) else {
                    return fail_json("IPDBUpdateInvalidOptions", 1);
                };
                let mut opts_copy = opts_in.clone();
                if map_get_string(&opts_copy, "targetKey").trim().is_empty() {
                    opts_copy.insert("targetKey".into(), json!(key));
                }
                let code = validate_update_options(&opts_copy, false);
                if !code.is_empty() {
                    return fail_json(&code, 1);
                }
                let mut inner = manager.inner.lock();
                let Some(idx) = inner.items.iter().position(|x| x.key == key) else {
                    return fail_json("IPDBUpdateTargetMissing", 1);
                };
                let rev = map_get_int(&body_map, "revision");
                if rev != Some(inner.items[idx].revision as i64) {
                    return fail_json("IPDBUpdateTargetChanged", 1);
                }
                if !map_get_bool(&opts_copy, "riskAcknowledged") {
                    return fail_json("IPDBUpdateRiskRequired", 1);
                }
                let normalized = normalize_update_options(&opts_copy, &key);
                inner.items[idx].update_source = Some(normalized.clone());
                let new_rev = manager.next_revision_locked(&mut inner);
                inner.items[idx].revision = new_rev;
                manager.save_locked(&inner);
                ok_json(json!({"ret": 0, "state": {"options": normalized, "revision": new_rev}}))
            }
            _ => plain_404(),
        };
    }
    // ---- update-policy ----
    if let Some(key) = path.strip_prefix("/api/ipdb/update-policy/") {
        let key = key.trim().to_string();
        return match method {
            Method::GET => {
                let inner = manager.inner.lock();
                let Some(it) = inner.items.iter().find(|x| x.key == key) else {
                    return fail_json("IPDBUpdateTargetMissing", 1);
                };
                ok_json(json!({"ret": 0, "state": {"policy": it.policy_json(), "revision": it.revision, "currentPath": it.file_path}}))
            }
            Method::PUT => {
                let Some(bm) = body_map(&body) else { return fail_json("IPDBUpdateInvalidFilePolicy", 1) };
                let mut inner = manager.inner.lock();
                let Some(idx) = inner.items.iter().position(|x| x.key == key) else {
                    return fail_json("IPDBUpdateTargetMissing", 1);
                };
                let Some(pol) = bm.get("policy").and_then(|v| v.as_object()) else {
                    return fail_json("IPDBUpdateInvalidFilePolicy", 1);
                };
                let naming = map_get_string(pol, "naming");
                let retention = map_get_string(pol, "retention");
                if !matches!(naming.as_str(), "original" | "preserve" | "versioned")
                    || !matches!(retention.as_str(), "previous" | "all" | "current")
                {
                    return fail_json("IPDBUpdateInvalidFilePolicy", 1);
                }
                let rev = map_get_int(&bm, "revision");
                if rev != Some(inner.items[idx].revision as i64) {
                    return fail_json("IPDBUpdateInvalidFilePolicy", 1);
                }
                let old = inner.items[idx].update_file_policy.clone();
                let risky = ((naming == "preserve" || naming == "original") && old.naming != naming)
                    || (retention == "current" && old.retention != "current")
                    || (old.retention == "all" && retention != "all");
                if risky && !map_get_bool(&bm, "acknowledged") {
                    return fail_json("IPDBUpdateFilePolicyRiskRequired", 1);
                }
                inner.items[idx].update_file_policy = FilePolicy { naming, retention };
                let new_rev = manager.next_revision_locked(&mut inner);
                inner.items[idx].revision = new_rev;
                manager.save_locked(&inner);
                let it = &inner.items[idx];
                ok_json(json!({"ret": 0, "state": {"policy": it.policy_json(), "revision": it.revision, "currentPath": it.file_path}}))
            }
            _ => plain_404(),
        };
    }
    // ---- update-check ----
    if path == "/api/ipdb/update-check" {
        if method != Method::POST {
            return plain_404();
        }
        let Some(bm) = body_map(&body) else {
            return ok_json(json!({"msg": "IPDBUpdateInvalidOptions", "ret": 1, "result": default_update_result()}));
        };
        let target_key = map_get_string(&bm, "targetKey").trim().to_string();
        if target_key.is_empty() {
            return ok_json(json!({"msg": "IPDBUpdateTargetMissing", "ret": 1, "result": default_update_result()}));
        }
        let (item, opts_map) = {
            let inner = manager.inner.lock();
            let Some(it) = inner.items.iter().find(|x| x.key == target_key) else {
                return ok_json(json!({"msg": "IPDBUpdateTargetMissing", "ret": 1, "result": default_update_result()}));
            };
            if !it.enable {
                return ok_json(json!({"msg": "IPDBUpdateTargetDisabled", "ret": 1, "result": default_update_result()}));
            }
            if map_get_string(&bm, "sourceMode") == "instance" {
                let Some(src) = it.update_source.as_ref().and_then(|v| v.as_object()) else {
                    return ok_json(json!({"msg": "IPDBUpdateSourceMissing", "ret": 1, "result": default_update_result()}));
                };
                (it.clone(), src.clone())
            } else {
                let mut copy = bm.clone();
                if map_get_string(&copy, "targetKey").trim().is_empty() {
                    copy.insert("targetKey".into(), json!(target_key));
                }
                let code = validate_update_options(&copy, false);
                if !code.is_empty() {
                    return ok_json(json!({"msg": code, "ret": 1, "result": default_update_result()}));
                }
                (it.clone(), copy)
            }
        };
        let opts = UpdateOpts::from_map(&opts_map);
        let pre = IpdbManager::preflight(&opts, &item);
        if !pre.is_empty() {
            return ok_json(json!({"msg": pre, "ret": 1, "result": default_update_result()}));
        }
        let (msg, res) = run_update(manager.clone(), target_key, opts, false, None).await;
        if !msg.is_empty() {
            return ok_json(json!({"msg": msg, "ret": 1, "result": res}));
        }
        return ok_json(json!({"ret": 0, "result": res}));
    }
    // ---- update (sync/background) ----
    if let Some(key) = path.strip_prefix("/api/ipdb/update/") {
        if method != Method::POST {
            return plain_404();
        }
        let key = key.trim().to_string();
        let bm = body_map(&body).unwrap_or_default();
        let (item, opts) = {
            let inner = manager.inner.lock();
            let Some(it) = inner.items.iter().find(|x| x.key == key) else {
                return ok_json(json!({"msg": "IPDBUpdateTargetMissing", "ret": 1, "result": default_update_result()}));
            };
            if bm.contains_key("revision") {
                let rev = map_get_int(&bm, "revision");
                if rev != Some(it.revision as i64) {
                    return ok_json(json!({"msg": "IPDBUpdateTargetChanged", "ret": 1}));
                }
            }
            let Some(src) = it.update_source.as_ref().and_then(|v| v.as_object()) else {
                return ok_json(json!({"msg": "IPDBUpdateSourceMissing", "ret": 1, "result": default_update_result()}));
            };
            if !it.enable {
                return ok_json(json!({"msg": "IPDBUpdateTargetDisabled", "ret": 1, "result": default_update_result()}));
            }
            let mut opts = UpdateOpts::from_map(src);
            opts.target_key = key.clone();
            (it.clone(), opts)
        };
        let pre = IpdbManager::preflight(&opts, &item);
        if !pre.is_empty() {
            return ok_json(json!({"msg": pre, "ret": 1, "result": default_update_result()}));
        }
        let background = params.get("background").map(|v| v == "true").unwrap_or(false);
        if background {
            let now = now_rfc3339();
            let cancel = Arc::new(AtomicBool::new(false));
            let run = UpdateRun {
                id: random_hex_n(16),
                target_key: key.clone(),
                origin: "manual".into(),
                stage: "ipdb_downloading".into(),
                state: "running".into(),
                error: String::new(),
                result: None,
                bytes: 0,
                total: -1,
                speed: 0.0,
                created_at: now.clone(),
                updated_at: now,
                cancel: Some(cancel.clone()),
            };
            let resp_task = serde_json::to_value(&run).unwrap_or(Value::Null);
            let run_id = run.id.clone();
            {
                let mut inner = manager.inner.lock();
                inner.update_runs.insert(0, run);
            }
            let mgr = manager.clone();
            tokio::spawn(async move {
                let (msg, res) = run_update(mgr.clone(), key, opts, true, Some(cancel)).await;
                let mut inner = mgr.inner.lock();
                if let Some(r) = inner.update_runs.iter_mut().find(|r| r.id == run_id) {
                    if r.state != "cancelled" && r.state != "cancelling" {
                        r.result = Some(res);
                        if !msg.is_empty() {
                            r.state = "failed".into();
                            r.stage = "failed".into();
                            r.error = msg;
                        } else {
                            r.state = "completed".into();
                            r.stage = "completed".into();
                        }
                        r.updated_at = now_rfc3339();
                    }
                }
            });
            return ok_json(json!({"ret": 0, "task": resp_task}));
        }
        let (msg, res) = run_update(manager.clone(), key, opts, true, None).await;
        if !msg.is_empty() {
            return ok_json(json!({"msg": msg, "ret": 1, "result": res}));
        }
        return ok_json(json!({"ret": 0, "result": res}));
    }
    // ---- update-runs ----
    if path == "/api/ipdb/update-runs" {
        if method != Method::GET {
            return plain_404();
        }
        let inner = manager.inner.lock();
        let tasks: Vec<Value> = inner.update_runs.iter().map(|r| serde_json::to_value(r).unwrap_or(Value::Null)).collect();
        return ok_json(json!({"ret": 0, "tasks": tasks}));
    }
    if let Some(rest) = path.strip_prefix("/api/ipdb/update-runs/") {
        if method != Method::POST || !rest.ends_with("/cancel") {
            return plain_404();
        }
        let id = rest.trim_end_matches("/cancel");
        let mut inner = manager.inner.lock();
        if let Some(t) = inner.update_runs.iter_mut().find(|t| t.id == id) {
            if t.state == "running" || t.state == "cancelling" {
                if let Some(c) = &t.cancel {
                    c.store(true, Ordering::Relaxed);
                }
                t.state = "cancelled".into();
                t.stage = "cancelled".into();
                t.error = "IPDBUpdateCancelled".into();
                t.result = Some(default_update_result());
                t.updated_at = now_rfc3339();
            }
            let copy = serde_json::to_value(&*t).unwrap_or(Value::Null);
            return ok_json(json!({"ret": 0, "task": copy}));
        }
        return fail_json("IPDBUpdateRunMissing", 1);
    }
    // ---- download tasks ----
    if path == "/api/ipdb/download-tasks" {
        return match method {
            Method::GET => {
                let tasks = manager.task_snapshot();
                ok_json(json!({"ret": 0, "tasks": tasks}))
            }
            Method::POST => handle_download_task_create(&state, manager, &body).await,
            Method::DELETE => {
                let mut inner = manager.inner.lock();
                let mut removed = Vec::new();
                let mut kept = Vec::new();
                let mut skipped = 0i32;
                for t in inner.downloads.drain(..) {
                    if t.state == "running" || t.state == "cancelling" {
                        kept.push(t);
                        skipped += 1;
                    } else {
                        removed.push(t.id.clone());
                    }
                }
                inner.downloads = kept;
                if !removed.is_empty() {
                    manager.notify_stream_locked(&inner, removed.clone());
                }
                ok_json(json!({"removed": removed, "ret": 0, "skipped": skipped}))
            }
            _ => plain_404(),
        };
    }
    if let Some(rest) = path.strip_prefix("/api/ipdb/download-tasks/") {
        if rest == "stream" {
            return plain_404();
        }
        if let Some(id) = rest.strip_suffix("/cancel") {
            if method != Method::POST {
                return plain_404();
            }
            let mut inner = manager.inner.lock();
            if let Some(t) = inner.downloads.iter_mut().find(|t| t.id == id) {
                if let Some(c) = &t.cancel {
                    if t.state == "running" || t.state == "pending" {
                        c.store(true, Ordering::Relaxed);
                    }
                }
                if t.state == "running" || t.state == "pending" {
                    t.state = "cancelled".into();
                    t.phase = "cancelled".into();
                    t.sequence += 1;
                    t.updated_at = now_rfc3339();
                }
                manager.notify_stream_locked(&inner, vec![]);
                return ok_json(json!({"ret": 0}));
            }
            return ok_json(json!({"code": "task_not_found", "ret": 1}));
        }
        let id = rest.to_string();
        if method == Method::GET {
            let inner = manager.inner.lock();
            if let Some(t) = inner.downloads.iter().find(|t| t.id == id) {
                return ok_json(json!({"ret": 0, "task": serde_json::to_value(t).unwrap_or(Value::Null)}));
            }
            return ok_json(json!({"code": "task_not_found", "ret": 1}));
        }
        if method == Method::DELETE {
            let mut inner = manager.inner.lock();
            let Some(idx) = inner.downloads.iter().position(|t| t.id == id) else {
                return ok_json(json!({"code": "task_not_found", "ret": 1}));
            };
            let t = inner.downloads.remove(idx);
            if let Some(c) = &t.cancel {
                c.store(true, Ordering::Relaxed);
            }
            manager.notify_stream_locked(&inner, vec![id.clone()]);
            return ok_json(json!({"removed": [id], "ret": 0}));
        }
        return plain_404();
    }
    plain_404()
}

async fn handle_download_task_create(state: &Arc<AppState>, manager: &Arc<IpdbManager>, body: &[u8]) -> Response {
    let _ = state;
    let Ok(bm) = body_any_map(body) else {
        return ok_json(json!({"code": "invalid_request", "ret": 1}));
    };
    let raw_url = map_get_string(&bm, "url").trim().to_string();
    let parsed = url::Url::parse(&raw_url).ok();
    let valid_url = parsed
        .as_ref()
        .map(|u| (u.scheme() == "http" || u.scheme() == "https") && !u.host_str().unwrap_or("").is_empty())
        .unwrap_or(false);
    if raw_url.is_empty() || !valid_url {
        return ok_json(json!({"code": "invalid_url", "ret": 1}));
    }
    let u = parsed.unwrap();
    let format = map_get_string(&bm, "format");
    if !supported_format(&format) {
        return ok_json(json!({"code": "invalid_request", "ret": 1}));
    }
    let request_id = map_get_string(&bm, "requestId").trim().to_string();
    if request_id.is_empty() {
        return ok_json(json!({"code": "invalid_request", "ret": 1}));
    }
    let mut filename = map_get_string(&bm, "filename").trim().to_string();
    if filename.is_empty() {
        filename = u.path_segments().and_then(|mut s| s.next_back()).map(percent_decode).unwrap_or_default();
    }
    let filename = filename.replace('\\', "/");
    let mut filename = filename.rsplit('/').next().unwrap_or("").to_string();
    if filename.is_empty() || filename == "." || filename == "/" {
        return ok_json(json!({"code": "invalid_request", "ret": 1}));
    }
    let key = map_get_string(&bm, "key");
    let lower_fmt = format.to_ascii_lowercase();
    if (lower_fmt == "lkdb" || lower_fmt == "czdb") && key.is_empty() {
        return ok_json(json!({"code": "invalid_request", "ret": 1}));
    }
    let mut inner = manager.inner.lock();
    if let Some(t) = inner.downloads.iter().find(|t| t.request_id == request_id) {
        let copy = serde_json::to_value(t).unwrap_or(Value::Null);
        return ok_json(json!({"ret": 0, "task": copy}));
    }
    let now = now_rfc3339();
    let cancel = Arc::new(AtomicBool::new(false));
    let task = DownloadTask {
        id: random_hex_n(16),
        request_id: request_id.clone(),
        format: format.clone(),
        host: u.host_str().unwrap_or("").to_string(),
        state: "running".into(),
        phase: "connecting".into(),
        bytes: 0,
        total: -1,
        speed: 0.0,
        extracted_bytes: 0,
        entries: 0,
        checked: 0,
        current: String::new(),
        files: None,
        error_code: String::new(),
        cleanup_pending: false,
        created_at: now.clone(),
        updated_at: now,
        sequence: 0,
        url: raw_url.clone(),
        filename: filename.clone(),
        key: key.clone(),
        cancel: Some(cancel.clone()),
        started: Some(Instant::now()),
    };
    let resp_task = serde_json::to_value(&task).unwrap_or(Value::Null);
    let task_id = task.id.clone();
    inner.downloads.push(task);
    manager.notify_stream_locked(&inner, vec![]);
    let netw = bm.get("network").and_then(|v| v.as_object());
    let opts = UpdateOpts {
        risk_ack: false,
        target_key: key.clone(),
        url: raw_url,
        strategy: String::new(),
        archive_path: String::new(),
        test_ips: Vec::new(),
        timeout_seconds: 600,
        reserve_mib: 0,
        max_download_mib: 1024,
        proxy_mode: netw.map(|n| map_get_string(n, "proxyMode")).unwrap_or_default(),
        proxy_type: netw.map(|n| map_get_string(n, "proxyType")).unwrap_or_default(),
        proxy_addr: netw.map(|n| map_get_string(n, "proxyAddr")).unwrap_or_default(),
        proxy_username: netw.map(|n| map_get_string(n, "proxyUsername")).unwrap_or_default(),
        proxy_password: netw
            .and_then(|n| n.get("proxyPassword"))
            .and_then(|v| v.as_object().map(|o| map_get_string(o, "value")).or_else(|| v.as_str().map(|s| s.to_string())))
            .unwrap_or_default(),
        insecure_tls: netw.map(|n| map_get_bool(n, "insecureTls")).unwrap_or(false),
    };
    drop(inner);
    let mgr = manager.clone();
    tokio::spawn(async move {
        run_download_task(mgr, task_id, opts, format, filename, key, cancel).await;
    });
    ok_json(json!({"ret": 0, "task": resp_task}))
}

async fn run_download_task(
    manager: Arc<IpdbManager>,
    task_id: String,
    opts: UpdateOpts,
    format: String,
    filename: String,
    key: String,
    cancel: Arc<AtomicBool>,
) {
    let fail = |manager: &Arc<IpdbManager>, code: &str| {
        let mut inner = manager.inner.lock();
        if let Some(t) = inner.downloads.iter_mut().find(|t| t.id == task_id) {
            if t.state == "cancelled" {
                return;
            }
            t.state = "failed".into();
            t.phase = "failed".into();
            t.error_code = code.to_string();
            t.cleanup_pending = false;
            t.sequence += 1;
            t.updated_at = now_rfc3339();
        }
        manager.notify_stream_locked(&inner, vec![]);
    };
    let parsed = match url::Url::parse(&opts.url) {
        Ok(u) => u,
        Err(_) => {
            fail(&manager, "invalid_url");
            return;
        }
    };
    let _ = parsed;
    let timeout = Duration::from_secs(600);
    let client = match build_http_client(&opts, timeout) {
        Ok(b) => match b.build() {
            Ok(c) => c,
            Err(_) => {
                fail(&manager, "network_connection");
                return;
            }
        },
        Err(_) => {
            fail(&manager, "network_connection");
            return;
        }
    };
    let resp = match client
        .get(&opts.url)
        .header("User-Agent", "lucky-ipdb-download/1.0")
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => {
            if cancel.load(Ordering::Relaxed) {
                let mut inner = manager.inner.lock();
                if let Some(t) = inner.downloads.iter_mut().find(|t| t.id == task_id) {
                    if t.state != "cancelled" {
                        t.state = "cancelled".into();
                        t.phase = "cancelled".into();
                        t.sequence += 1;
                        t.updated_at = now_rfc3339();
                    }
                }
                manager.notify_stream_locked(&inner, vec![]);
            } else {
                fail(&manager, "network_connection");
            }
            return;
        }
    };
    if !resp.status().is_success() {
        fail(&manager, "http_status");
        return;
    }
    let stage_dir = manager.ipdb_dir.join(".staging").join(&task_id);
    let _ = fs::remove_dir_all(&stage_dir);
    if fs::create_dir_all(&stage_dir).is_err() {
        fail(&manager, "storage_failed");
        return;
    }
    let stage_path = stage_dir.join(&filename);
    let mut f = match tokio::fs::File::create(&stage_path).await {
        Ok(f) => f,
        Err(_) => {
            fail(&manager, "storage_failed");
            return;
        }
    };
    let content_len = resp.content_length().map(|n| n as i64).unwrap_or(-1);
    {
        let mut inner = manager.inner.lock();
        if let Some(t) = inner.downloads.iter_mut().find(|t| t.id == task_id) {
            if t.state == "cancelled" {
                drop(inner);
                drop(f);
                let _ = fs::remove_dir_all(&stage_dir);
                return;
            }
            t.phase = "downloading".into();
            if content_len > 0 {
                t.total = content_len;
            }
            t.sequence += 1;
            t.updated_at = now_rfc3339();
        }
        manager.notify_stream_locked(&inner, vec![]);
    }
    let mut stream = resp.bytes_stream();
    let mut total = 0i64;
    let started = Instant::now();
    let mut last_notify = Instant::now();
    while let Some(chunk) = stream.next().await {
        if cancel.load(Ordering::Relaxed) {
            drop(f);
            let _ = fs::remove_dir_all(&stage_dir);
            let mut inner = manager.inner.lock();
            if let Some(t) = inner.downloads.iter_mut().find(|t| t.id == task_id) {
                if t.state != "cancelled" {
                    t.state = "cancelled".into();
                    t.phase = "cancelled".into();
                    t.sequence += 1;
                    t.updated_at = now_rfc3339();
                }
            }
            manager.notify_stream_locked(&inner, vec![]);
            return;
        }
        let bytes = match chunk {
            Ok(b) => b,
            Err(_) => {
                drop(f);
                let _ = fs::remove_dir_all(&stage_dir);
                fail(&manager, "network_connection");
                return;
            }
        };
        if f.write_all(&bytes).await.is_err() {
            drop(f);
            let _ = fs::remove_dir_all(&stage_dir);
            fail(&manager, "storage_failed");
            return;
        }
        total += bytes.len() as i64;
        {
            let mut inner = manager.inner.lock();
            if let Some(t) = inner.downloads.iter_mut().find(|t| t.id == task_id) {
                if t.state == "cancelled" {
                    drop(inner);
                    drop(f);
                    let _ = fs::remove_dir_all(&stage_dir);
                    return;
                }
                t.bytes = total;
                let elapsed = started.elapsed().as_secs_f64();
                if elapsed > 0.0 {
                    t.speed = total as f64 / elapsed;
                }
                t.sequence += 1;
                t.updated_at = now_rfc3339();
                if last_notify.elapsed() > Duration::from_millis(150) {
                    last_notify = Instant::now();
                    manager.notify_stream_locked(&inner, vec![]);
                }
            }
        }
    }
    let _ = f.flush().await;
    drop(f);
    if cancel.load(Ordering::Relaxed) {
        let _ = fs::remove_dir_all(&stage_dir);
        let mut inner = manager.inner.lock();
        if let Some(t) = inner.downloads.iter_mut().find(|t| t.id == task_id) {
            if t.state != "cancelled" {
                t.state = "cancelled".into();
                t.phase = "cancelled".into();
                t.sequence += 1;
                t.updated_at = now_rfc3339();
            }
        }
        manager.notify_stream_locked(&inner, vec![]);
        return;
    }
    {
        let mut inner = manager.inner.lock();
        if let Some(t) = inner.downloads.iter_mut().find(|t| t.id == task_id) {
            if t.state == "cancelled" {
                drop(inner);
                let _ = fs::remove_dir_all(&stage_dir);
                return;
            }
            t.phase = "extracting".into();
            t.bytes = total;
            if t.total < 0 {
                t.total = total;
            }
            t.sequence += 1;
            t.updated_at = now_rfc3339();
        }
        manager.notify_stream_locked(&inner, vec![]);
    }
    let v_err = validate_ipdb_file(&format, &filename, &stage_path, &key);
    if !v_err.is_empty() {
        let _ = fs::remove_dir_all(&stage_dir);
        fail(&manager, "import_failed");
        return;
    }
    let (sha, size) = file_sha256_size(&stage_path);
    let mut inner = manager.inner.lock();
    let Some(ti) = inner.downloads.iter().position(|t| t.id == task_id) else {
        let _ = fs::remove_dir_all(&stage_dir);
        return;
    };
    if inner.downloads[ti].state == "cancelled" {
        drop(inner);
        let _ = fs::remove_dir_all(&stage_dir);
        return;
    }
    // Choose unique destination name.
    let ext = Path::new(&filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e))
        .unwrap_or_default();
    let stem = filename.strip_suffix(&ext).unwrap_or(&filename).to_string();
    let mut dest_name = filename.clone();
    let mut dest_path = manager.ipdb_dir.join(&dest_name);
    let mut i = 1;
    while dest_path.exists() {
        dest_name = format!("{} ({}){}", stem, i, ext);
        dest_path = manager.ipdb_dir.join(&dest_name);
        i += 1;
    }
    if fs::rename(&stage_path, &dest_path).is_err() && fs::copy(&stage_path, &dest_path).is_err() {
        drop(inner);
        let _ = fs::remove_dir_all(&stage_dir);
        fail(&manager, "storage_failed");
        return;
    }
    let _ = fs::remove_dir_all(&stage_dir);
    let support_types = if format.eq_ignore_ascii_case("zxipv6wry") || format.eq_ignore_ascii_case("qqwry") { 1 } else { 3 };
    let t = &mut inner.downloads[ti];
    t.state = "completed".into();
    t.phase = "completed".into();
    t.extracted_bytes = size;
    t.entries = 1;
    t.checked = 1;
    t.current = filename.clone();
    t.files = Some(vec![TaskFile {
        path: format!("@IPDB/{}", dest_name),
        entry_path: dest_name.clone(),
        size,
        sha256: sha,
        support_types,
    }]);
    t.sequence += 1;
    t.updated_at = now_rfc3339();
    manager.notify_stream_locked(&inner, vec![]);
}

pub async fn download_stream(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> Response {
    let manager = state.ipdb.clone();
    ws.on_upgrade(move |mut socket| async move {
        let mut rx = manager.subscribe();
        let snapshot = json!({"type": "snapshot", "tasks": manager.task_snapshot()});
        if socket.send(Message::Text(snapshot.to_string().into())).await.is_err() {
            return;
        }
        loop {
            tokio::select! {
                r = rx.recv() => {
                    match r {
                        Ok(v) => {
                            if socket.send(Message::Text(v.to_string().into())).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                m = socket.recv() => {
                    match m {
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Ok(Message::Ping(p))) => {
                            let _ = socket.send(Message::Pong(p)).await;
                        }
                        _ => {}
                    }
                }
            }
        }
    })
}
