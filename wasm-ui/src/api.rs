use base64::Engine;
use gloo_net::http::Request;
use rsa::pkcs1v15::Pkcs1v15Encrypt;
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::RsaPublicKey;
use serde_json::{json, Value};
use wasm_bindgen::JsValue;

const TOKEN_KEY: &str = "lucky_rs_token";

#[derive(Clone, Debug, PartialEq)]
pub struct ApiError {
    pub message: String,
    pub auth: bool,
}

impl ApiError {
    fn new(message: impl Into<String>) -> Self {
        Self { message: message.into(), auth: false }
    }
    fn auth(message: impl Into<String>) -> Self {
        Self { message: message.into(), auth: true }
    }
}

fn storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok().flatten()
}

pub fn token() -> Option<String> {
    storage()
        .and_then(|s| s.get_item(TOKEN_KEY).ok().flatten())
        .filter(|s| !s.is_empty())
}

pub fn set_token(t: &str) {
    if let Some(s) = storage() {
        let _ = s.set_item(TOKEN_KEY, t);
    }
}

pub fn clear_token() {
    if let Some(s) = storage() {
        let _ = s.remove_item(TOKEN_KEY);
    }
}

pub fn enc(s: &str) -> String {
    js_sys::encode_uri_component(s)
        .as_string()
        .unwrap_or_else(|| s.to_string())
}

async fn parse_response(resp: gloo_net::http::Response) -> Result<Value, ApiError> {
    let status = resp.status();
    let text = resp.text().await.map_err(|e| ApiError::new(format!("读取响应失败: {e}")))?;
    let value: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text}));
    if value.get("ret").and_then(|v| v.as_i64()) == Some(-1) {
        let msg = value.get("msg").and_then(|v| v.as_str()).unwrap_or("未登录或会话已过期").to_string();
        if msg.contains("login invalid") {
            clear_token();
            if let Some(w) = web_sys::window() {
                if let Ok(ev) = web_sys::Event::new("lucky-rs-auth-expired") {
                    let _ = w.dispatch_event(&ev);
                }
            }
            return Err(ApiError::auth("登录已过期，请重新登录"));
        }
        return Err(ApiError::new(msg));
    }
    if status == 403 {
        return Err(ApiError::new(value.get("msg").and_then(|v| v.as_str()).unwrap_or("Forbidden").to_string()));
    }
    if status >= 400 {
        return Err(ApiError::new(format!("HTTP {status}: {}", value.get("msg").and_then(|v| v.as_str()).unwrap_or(&text))));
    }
    Ok(value)
}

pub async fn get(path: &str) -> Result<Value, ApiError> {
    let mut req = Request::get(&format!("/lucky/api{path}"));
    if let Some(t) = token() {
        req = req.header("Lucky-Admin-Token", &t);
    }
    let resp = req.send().await.map_err(|e| ApiError::new(format!("网络请求失败: {e}")))?;
    parse_response(resp).await
}

pub async fn send(method: &str, path: &str, body: Option<Value>) -> Result<Value, ApiError> {
    let url = format!("/lucky/api{path}");
    let mut req = match method.to_ascii_uppercase().as_str() {
        "POST" => Request::post(&url),
        "PUT" => Request::put(&url),
        "DELETE" => Request::delete(&url),
        "PATCH" => Request::patch(&url),
        _ => Request::get(&url),
    };
    if let Some(t) = token() {
        req = req.header("Lucky-Admin-Token", &t);
    }
    let resp = if let Some(b) = body {
        let built = req.json(&b).map_err(|e| ApiError::new(format!("请求序列化失败: {e}")))?;
        built.send().await.map_err(|e| ApiError::new(format!("网络请求失败: {e}")))?
    } else {
        req.send().await.map_err(|e| ApiError::new(format!("网络请求失败: {e}")))?
    };
    parse_response(resp).await
}

async fn public_get(path: &str) -> Result<Value, ApiError> {
    let resp = Request::get(&format!("/lucky/api{path}"))
        .send()
        .await
        .map_err(|e| ApiError::new(format!("网络请求失败: {e}")))?;
    parse_response(resp).await
}

fn encrypt_payload(public_pem: &str, plain: &[u8]) -> Result<String, ApiError> {
    let pubkey = RsaPublicKey::from_public_key_pem(public_pem)
        .map_err(|e| ApiError::new(format!("公钥解析失败: {e}")))?;
    let key_bytes = (pubkey.n().bits() + 7) / 8;
    let max_chunk = key_bytes.saturating_sub(11).max(32);
    let mut rng = rand::rngs::OsRng;
    let mut out: Vec<String> = Vec::new();
    for chunk in plain.chunks(max_chunk) {
        let enc = pubkey
            .encrypt(&mut rng, Pkcs1v15Encrypt, chunk)
            .map_err(|e| ApiError::new(format!("RSA 加密失败: {e}")))?;
        out.push(base64::engine::general_purpose::STANDARD.encode(enc));
    }
    Ok(out.join("."))
}

pub async fn login(account: &str, password: &str) -> Result<String, ApiError> {
    let session = "a".repeat(64);
    let ch_resp = Request::get("/lucky/api/login/challenge")
        .header("Lucky-Login-Session", &session)
        .send()
        .await
        .map_err(|e| ApiError::new(format!("网络请求失败: {e}")))?;
    let ch = parse_response(ch_resp).await?;
    let cid = ch.get("challengeId").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let nonce = ch.get("nonce").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let pem = ch.get("publicKey").and_then(|v| v.as_str()).unwrap_or("");
    if cid.is_empty() || pem.is_empty() {
        return Err(ApiError::new("登录挑战响应异常"));
    }
    let payload = json!({
        "account": account,
        "password": password,
        "challengeId": cid,
        "nonce": nonce,
        "twoFA": ""
    });
    let cipher = encrypt_payload(pem, payload.to_string().as_bytes())?;
    let resp = Request::post("/lucky/api/login")
        .header("Lucky-Login-Session", &session)
        .json(&json!({"challengeId": cid, "cipherText": cipher}))
        .map_err(|e| ApiError::new(format!("请求序列化失败: {e}")))?
        .send()
        .await
        .map_err(|e| ApiError::new(format!("网络请求失败: {e}")))?;
    let v = parse_response(resp).await?;
    if v.get("ret").and_then(|x| x.as_i64()) == Some(0) {
        if let Some(t) = v.get("token").and_then(|x| x.as_str()) {
            set_token(t);
            return Ok(t.to_string());
        }
    }
    Err(ApiError::new(v.get("msg").and_then(|x| x.as_str()).unwrap_or("登录失败").to_string()))
}

pub async fn logout() {
    let _ = send("PUT", "/logout", Some(json!({}))).await;
    clear_token();
}

pub fn js_error(e: ApiError) -> String {
    e.message
}

pub fn from_js_err(e: JsValue) -> String {
    format!("{e:?}")
}
