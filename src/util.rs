use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand::Rng;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn ok(mut v: Value) -> Response {
    if let Some(o) = v.as_object_mut() {
        o.insert("ret".into(), json!(0));
    } else {
        v = json!({"ret":0,"data":v});
    }
    Json(v).into_response()
}

pub fn ok_ret(mut v: Value, ret: i64, msg: &str) -> Response {
    if let Some(o) = v.as_object_mut() {
        o.insert("ret".into(), json!(ret));
        if !msg.is_empty() {
            o.insert("msg".into(), json!(msg));
        }
    }
    Json(v).into_response()
}

pub fn fail(msg: impl Into<String>) -> Response {
    (StatusCode::OK, Json(json!({"ret": 1, "msg": msg.into()}))).into_response()
}

pub fn unauthorized(msg: impl Into<String>) -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({"ret": -1, "msg": msg.into()}))).into_response()
}

pub fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "Are you ok？\n").into_response()
}

const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

pub fn random_key(len: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..len).map(|_| ALNUM[rng.gen_range(0..ALNUM.len())] as char).collect()
}

pub fn now_string() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub fn client_ip_from_headers(headers: &axum::http::HeaderMap, peer: Option<IpAddr>) -> String {
    for h in ["cf-connecting-ip", "ali-real-client-ip", "eo-connecting-ip", "x-real-ip", "x-forwarded-for"] {
        if let Some(v) = headers.get(h).and_then(|v| v.to_str().ok()) {
            let first = v.split(',').next().unwrap_or("").trim();
            if !first.is_empty() {
                return first.to_string();
            }
        }
    }
    peer.map(|p| p.to_string()).unwrap_or_else(|| "127.0.0.1".into())
}

pub fn parse_bool(v: Option<&Value>, default: bool) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        Some(Value::String(s)) => matches!(s.to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"),
        _ => default,
    }
}

pub fn json_str<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("")
}

pub fn json_u64(v: &Value, key: &str) -> u64 {
    v.get(key).and_then(|x| x.as_u64()).or_else(|| v.get(key).and_then(|x| x.as_i64()).map(|n| n.max(0) as u64)).unwrap_or(0)
}

pub fn json_i64(v: &Value, key: &str) -> i64 {
    v.get(key).and_then(|x| x.as_i64()).or_else(|| v.get(key).and_then(|x| x.as_u64()).map(|n| n as i64)).unwrap_or(0)
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let s = input.trim();
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
        .map_err(|e| e.to_string())
}

pub fn local_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

pub fn normalize_path(path: &str) -> String {
    let trailing = path.ends_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut out = String::from("/");
    out.push_str(&parts.join("/"));
    if trailing && out != "/" {
        out.push('/');
    }
    out
}
