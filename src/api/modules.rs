use super::{page_params, parse_body, q};
use crate::config::RootConfig;
use crate::state::AppState;
use crate::util::{fail, now_string, now_unix, random_key};
use axum::body::Body;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Path, State};
use axum::http::{header, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use bytes::Bytes;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use http_body_util::{BodyExt, Full};
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, UNIX_EPOCH};

fn json_resp(v: Value) -> Response {
    Json(v).into_response()
}

pub async fn generic_ok() -> Response {
    json_resp(json!({"ret": 0}))
}

pub async fn generic_list_ok() -> Response {
    json_resp(json!({"ret": 0, "list": []}))
}

fn key_of(v: &Value) -> Option<String> {
    for k in ["Key", "TaskKey", "key", "id", "ID", "TaskID"] {
        if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn normalize_item(section: &str, mut body: Value, path_key: Option<&str>) -> (String, Value) {
    let mut key = path_key.map(|s| s.to_string()).or_else(|| key_of(&body)).unwrap_or_else(|| random_key(16));
    if body.is_object() {
        let o = body.as_object_mut().unwrap();
        match section {
            "ddns" => {
                o.insert("TaskKey".into(), json!(key));
            }
            _ => {
                o.entry("Key").or_insert_with(|| json!(key));
                if let Some(k) = o.get("Key").and_then(|v| v.as_str()) {
                    key = k.to_string();
                }
            }
        }
    } else {
        body = json!({"Key": key, "Value": body});
    }
    (key, body)
}

async fn list_section(state: &Arc<AppState>, section: &str, list_key: &str) -> Vec<Value> {
    let cfg = state.config.snapshot();
    cfg.value
        .get(section)
        .and_then(|s| s.get(list_key))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
}

async fn upsert_section(state: Arc<AppState>, section: &str, list_key: &str, path_key: Option<String>, body: Bytes, module_label: &str) -> Response {
    let b = parse_body(&body);
    let (key, item) = normalize_item(section, b, path_key.as_deref());
    let existed_storage = if section == "storage" {
        let cfg = state.config.snapshot();
        cfg.value
            .get(section)
            .and_then(|s| s.get(list_key))
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().any(|x| key_of(x).as_deref() == Some(key.as_str())))
            .unwrap_or(false)
    } else {
        false
    };
    let section_c = section.to_string();
    let list_c = list_key.to_string();
    let key_c = key.clone();
    let item_c = item.clone();
    let res = state
        .config
        .update(move |root| {
            let root_o = root.as_object_mut().ok_or_else(|| anyhow::anyhow!("bad root"))?;
            let sec = root_o.entry(section_c.clone()).or_insert_with(|| json!({}));
            if !sec.is_object() {
                *sec = json!({});
            }
            let arr = sec
                .as_object_mut()
                .unwrap()
                .entry(list_c.clone())
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or_else(|| anyhow::anyhow!("bad list"))?;
            if let Some(pos) = arr.iter().position(|x| key_of(x).as_deref() == Some(key_c.as_str())) {
                arr[pos] = item_c.clone();
            } else {
                arr.push(item_c.clone());
            }
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            state.logs.info(module_label, format!("saved item {key}"));
            if section == "storage" {
                state.ftp.log_store_callback(if existed_storage { "update" } else { "add" }, &key);
            }
            state.emit(json!({"type":"module_changed","module":section,"revision":cfg.revision}));
            json_resp(json!({"ret": 0, "Key": key, "key": key, "TaskKey": key, "item": item}))
        }
        Err(e) => fail(format!("save failed: {e:#}")),
    }
}

async fn delete_section(state: Arc<AppState>, section: &str, list_key: &str, path_key: Option<String>, uri: &Uri, body: &Bytes, module_label: &str) -> Response {
    let b = parse_body(body);
    let key = path_key
        .or_else(|| key_of(&b))
        .or_else(|| q(uri, "key"))
        .or_else(|| q(uri, "Key"))
        .or_else(|| q(uri, "taskKey"))
        .or_else(|| q(uri, "TaskKey"))
        .unwrap_or_default();
    if key.is_empty() && !b.is_object() {
        return fail("missing key");
    }
    let keys: Vec<String> = if key.is_empty() {
        b.get("Keys").or_else(|| b.get("keys")).and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default()
    } else {
        vec![key.clone()]
    };
    let existed_storage_keys: Vec<String> = if section == "storage" {
        let cfg = state.config.snapshot();
        let arr = cfg.value.get(section).and_then(|s| s.get(list_key)).and_then(|v| v.as_array()).cloned().unwrap_or_default();
        keys.iter().filter(|k| arr.iter().any(|x| key_of(x).as_deref() == Some(k.as_str()))).cloned().collect()
    } else {
        Vec::new()
    };
    let section_c = section.to_string();
    let list_c = list_key.to_string();
    let keys_c = keys.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root
                .get_mut(&section_c)
                .and_then(|s| s.get_mut(&list_c))
                .and_then(|v| v.as_array_mut())
            {
                arr.retain(|x| {
                    let k = key_of(x).unwrap_or_default();
                    !keys_c.iter().any(|kk| kk == &k)
                });
            }
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            state.logs.info(module_label, format!("deleted item(s) {keys:?}"));
            if section == "storage" {
                for k in &existed_storage_keys {
                    state.ftp.log_store_callback("delete", k);
                }
            }
            state.emit(json!({"type":"module_changed","module":section,"revision":cfg.revision}));
            json_resp(json!({"ret": 0}))
        }
        Err(e) => fail(format!("delete failed: {e:#}")),
    }
}

fn find_section_item(cfg: &RootConfig, section: &str, list_key: &str, key: &str) -> Option<Value> {
    cfg.value
        .get(section)
        .and_then(|s| s.get(list_key))
        .and_then(|v| v.as_array())
        .and_then(|a| a.iter().find(|x| key_of(x).as_deref() == Some(key)).cloned())
}

async fn save_section(state: Arc<AppState>, section: &str, value: Value, module_label: &str) -> Response {
    let section_c = section.to_string();
    let val_c = value.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(o) = root.as_object_mut() {
                o.insert(section_c, val_c);
            }
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            state.emit(json!({"type":"module_changed","module":section,"revision":cfg.revision}));
            let _ = module_label;
            json_resp(json!({"ret": 0}))
        }
        Err(e) => fail(format!("save failed: {e:#}")),
    }
}

async fn save_section_field(state: Arc<AppState>, section: &str, field: &str, value: Value) -> Response {
    let section_c = section.to_string();
    let field_c = field.to_string();
    let res = state
        .config
        .update(move |root| {
            let root_o = root.as_object_mut().ok_or_else(|| anyhow::anyhow!("bad root"))?;
            let sec = root_o.entry(section_c.clone()).or_insert_with(|| json!({}));
            if let Some(o) = sec.as_object_mut() {
                o.insert(field_c.clone(), value);
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => json_resp(json!({"ret": 0})),
        Err(e) => fail(format!("save failed: {e:#}")),
    }
}

fn module_logs_value(state: &Arc<AppState>, module: &str) -> Value {
    let entries = state.logs.list_module(module, 1000);
    let logs: Vec<Value> = entries
        .iter()
        .map(|e| json!({"LogContent": e.message, "LogTime": e.time, "ShowTime": false, "Level": e.level}))
        .collect();
    json!({"ret": 0, "logs": logs, "loadedCount": logs.len(), "hasMore": false})
}

pub async fn module_logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let path = uri.path();
    let seg = path
        .strip_prefix("/lucky/api/")
        .or_else(|| path.strip_prefix("/api/"))
        .unwrap_or(path)
        .split('/')
        .next()
        .unwrap_or("system");
    let module = match seg {
        "ipfliter" => "ipfilter",
        "thirdPartyAuthManager" => "thirdparty",
        "storagemanagement" => "storage",
        other => other,
    };
    json_resp(module_logs_value(&state, module))
}

pub async fn module_get(Path(key): Path<String>, State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let path = uri.path();
    let section = path
        .strip_prefix("/lucky/api/")
        .or_else(|| path.strip_prefix("/api/"))
        .unwrap_or(path)
        .split('/')
        .next()
        .unwrap_or("");
    let (section, list_key) = match section {
        "thirdPartyAuthManager" => ("thirdparty", "list"),
        "message-channels" => ("messageChannels", "list"),
        "ddns" => ("ddns", "tasks"),
        _ => (section, "list"),
    };
    let cfg = state.config.snapshot();
    match find_section_item(&cfg, section, list_key, &key) {
        Some(item) => json_resp(json!({"ret": 0, "item": item, "Key": key, "key": key})),
        None => fail("item not found"),
    }
}

// ---------------- DDNS ----------------
pub async fn ddns_list(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let tasks: Vec<Value> = cfg
        .value
        .pointer("/ddns/tasks")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().map(|t| state.ddns.merged_task(&cfg, t.clone())).collect())
        .unwrap_or_default();
    json_resp(json!({"ret": 0, "list": tasks, "tasks": tasks, "ddnslist": tasks}))
}

pub async fn ddns_upsert(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let path_key = uri.path().rsplit('/').next().filter(|s| *s != "ddns" && *s != "task" && *s != "ddnstasklist").map(|s| s.to_string());
    upsert_section(state, "ddns", "tasks", path_key, body, "ddns").await
}

pub async fn ddns_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "ddns", "tasks", Some(key), &uri, &body, "ddns").await
}

pub async fn ddns_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let cfg = state.config.snapshot();
    match find_section_item(&cfg, "ddns", "tasks", &key) {
        Some(t) => json_resp(json!({"ret": 0, "task": state.ddns.merged_task(&cfg, t)})),
        None => fail("DDNS task not found"),
    }
}

pub async fn ddns_configure(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let v = b.get("ddnsconfigure").or_else(|| b.get("configure")).cloned().unwrap_or(b);
        let res = state
            .config
            .update(move |root| {
                if let Some(o) = root.get_mut("ddns").and_then(|v| v.as_object_mut()) {
                    o.insert("configure".into(), v);
                }
                Ok(())
            })
            .await;
        return match res {
            Ok(_) => json_resp(json!({"ret": 0})),
            Err(e) => fail(format!("{e:#}")),
        };
    }
    let cfg = state.config.snapshot();
    let conf = cfg.value.pointer("/ddns/configure").cloned().unwrap_or_else(|| json!({}));
    json_resp(json!({"ret": 0, "ddnsconfigure": conf}))
}

pub async fn ddns_credentials() -> Response {
    json_resp(json!({"ret": 0, "list": [], "providers": [], "credentialSources": []}))
}

pub async fn ddns_enable() -> Response {
    json_resp(json!({"ret": 0, "enable": true}))
}

pub async fn ddns_expanded() -> Response {
    json_resp(json!({"ret": 0, "expanded": []}))
}

pub async fn ddns_logs(State(state): State<Arc<AppState>>) -> Response {
    json_resp(module_logs_value(&state, "ddns"))
}

pub async fn ddns_manual_sync(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let cfg = state.config.snapshot();
    if let Some(t) = find_section_item(&cfg, "ddns", "tasks", &key) {
        let res = state.ddns.sync_task(&key, &t, true).await;
        json_resp(json!({"ret": 0, "result": res}))
    } else {
        fail("DDNS task not found")
    }
}

pub async fn ddns_ip_test(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let v6 = b.get("type").or_else(|| b.get("taskType")).and_then(|v| v.as_str()).map(|s| s.eq_ignore_ascii_case("ipv6")).unwrap_or(false);
    let r = state.ddns.ip_source_test(&b, v6).await;
    json_resp(r)
}

pub async fn ddns_ip_defaults() -> Response {
    json_resp(json!({"ret": 0, "ipv4": ["url", "netInterface", "script"], "ipv6": ["netInterface", "url", "script"], "urls": []}))
}

pub async fn ddns_router_providers() -> Response {
    json_resp(json!({"ret": 0, "providers": []}))
}

pub async fn ddns_odhcpd() -> Response {
    json_resp(json!({"ret": 0, "clients": []}))
}

// ---------------- SSL ----------------
pub async fn ssl_list(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.ssl.list())
}

pub async fn ssl_create(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.ssl.create(&b))
}

pub async fn ssl_update(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.ssl.update(&b))
}

pub async fn ssl_save(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let path_key = uri.path().split('/').nth(4).filter(|s| !s.is_empty() && *s != "ssl" && *s != "list").map(|s| s.to_string());
    if let Some(k) = path_key {
        let mut b = parse_body(&body);
        if let Some(o) = b.as_object_mut() {
            o.insert("Key".into(), json!(k));
        }
        json_resp(state.ssl.update(&b))
    } else {
        json_resp(state.ssl.create(&parse_body(&body)))
    }
}

pub async fn ssl_update_enable(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    if let Some(e) = q(&uri, "enable") {
        let enabled = e == "true" || e == "1";
        return json_resp(state.ssl.toggle(&key, Some(enabled)));
    }
    let b = parse_body(&body);
    if b.is_object() && !b.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        if b.get("Key").is_none() {
            let mut b = b;
            if let Some(o) = b.as_object_mut() {
                o.insert("Key".into(), json!(key));
            }
            return json_resp(state.ssl.update(&b));
        }
    }
    json_resp(state.ssl.toggle(&key, None))
}

pub async fn ssl_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    json_resp(state.ssl.get(&key))
}

pub async fn ssl_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    json_resp(state.ssl.delete(&key))
}

pub async fn ssl_delete_body(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").or_else(|| q(&uri, "Key")).unwrap_or_default();
    json_resp(state.ssl.delete(&key))
}

pub async fn ssl_setting_get(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.ssl.setting_get())
}

pub async fn ssl_setting_put(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.ssl.setting_put(&b))
}

pub async fn ssl_setting(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if body.is_empty() {
        ssl_setting_get(State(state)).await
    } else {
        ssl_setting_put(State(state), body).await
    }
}

pub async fn ssl_generate(body: Bytes) -> Response {
    let b = parse_body(&body);
    let mut domains: Vec<String> = b
        .get("domains")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if domains.is_empty() {
        if let Some(raw) = b.get("domains").and_then(|v| v.as_str()) {
            domains = raw.split(|c| c == ',' || c == '\n' || c == ' ').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
    }
    if domains.is_empty() {
        domains.push("localhost".into());
    }
    match rcgen::generate_simple_self_signed(domains.clone()) {
        Ok(ck) => json_resp(json!({
            "ret": 0,
            "domains": domains,
            "certPem": ck.cert.pem(),
            "keyPem": ck.key_pair.serialize_pem(),
            "notBefore": "now",
            "note": "self-signed certificate generated in Rust with rcgen"
        })),
        Err(e) => fail(format!("generate certificate failed: {e:#}")),
    }
}

pub async fn ssl_ip_check(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    json_resp(state.ssl.ip_check(&key))
}

pub async fn ssl_acme_cancel(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    json_resp(state.ssl.acme_cancel(&key))
}

pub async fn ssl_download(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").unwrap_or_default();
    match state.ssl.download_zip(&key) {
        Ok((name, bytes)) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/zip")
            .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}.zip\""))
            .body(Body::from(bytes))
            .unwrap_or_else(|_| fail("zip build failed")),
        Err(v) => json_resp(v),
    }
}

pub async fn ssl_flush(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").unwrap_or_default();
    let resp = state.ssl.flush(&key);
    state.refresh_ssl_tls();
    json_resp(resp)
}

pub async fn ssl_logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").unwrap_or_default();
    let page = q(&uri, "page").and_then(|v| v.parse::<i64>().ok()).unwrap_or(1);
    let page_size = q(&uri, "pageSize").and_then(|v| v.parse::<i64>().ok()).unwrap_or(10);
    json_resp(state.ssl.logs_page(&key, page, page_size))
}

pub async fn ssl_lastlogs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").unwrap_or_default();
    json_resp(state.ssl.lastlogs(&key))
}

pub async fn ssl_manual_sync(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    json_resp(state.ssl.manual_sync(&key))
}

pub async fn ssl_syncclients(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.ssl.syncclients())
}

pub async fn ssl_credentials() -> Response {
    json_resp(json!({"data": [], "ret": 0}))
}

pub async fn ssl_ip_source_capabilities() -> Response {
    json_resp(json!({"data": {"maxAddresses": 1, "supported": true}, "ret": 0}))
}

pub async fn ssl_ip_source_preview(body: Bytes) -> Response {
    let _b = parse_body(&body);
    json_resp(json!({"ret": 0, "addresses": [], "preview": ""}))
}

pub async fn platform_capabilities() -> Response {
    json_resp(json!({
        "capabilities": {
            "supported": false, "canList": false, "canRead": false, "canWatch": false,
            "canWrite": false, "canUpdateDatabase": false, "canReloadServices": false
        },
        "ret": 0, "supported": false
    }))
}

pub async fn platform_certificates() -> Response {
    json_resp(json!({
        "capabilities": {
            "supported": false, "canList": false, "canRead": false, "canWatch": false,
            "canWrite": false, "canUpdateDatabase": false, "canReloadServices": false
        },
        "certificates": null, "ret": 0, "supported": false
    }))
}

pub async fn platform_deploy(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    json_resp(state.ssl.platform_deploy(&key))
}

pub async fn platform_deploy_status(State(state): State<Arc<AppState>>, Path((key, rid)): Path<(String, String)>) -> Response {
    json_resp(state.ssl.platform_deploy_status(&key, &rid))
}

pub async fn platform_deployment_get(State(_state): State<Arc<AppState>>, Path(_key): Path<String>) -> Response {
    (StatusCode::NOT_FOUND, "Are you ok？").into_response()
}

pub async fn platform_deployment_put(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.ssl.platform_deployment_put(&key, &b))
}

pub async fn ssl_order_adjustment(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let mut keys: Vec<String> = Vec::new();
    if let Some(arr) = b.as_array() {
        for v in arr {
            if let Some(s) = v.as_str() { keys.push(s.to_string()); }
        }
    } else if let Some(o) = b.as_object() {
        for field in ["Keys", "KeyList", "Order", "SSLCertficateList"] {
            if let Some(arr) = o.get(field).and_then(|v| v.as_array()) {
                for v in arr {
                    if let Some(s) = v.as_str() {
                        keys.push(s.to_string());
                    } else if let Some(k) = v.get("Key").and_then(|x| x.as_str()) {
                        keys.push(k.to_string());
                    }
                }
                if !keys.is_empty() { break; }
            }
        }
    }
    let resp = state.ssl.order_adjust(&keys);
    state.refresh_ssl_tls();
    json_resp(resp)
}

pub async fn ssl_not_found() -> Response {
    (StatusCode::NOT_FOUND, "Are you ok？").into_response()
}

pub async fn ssl_client_auth_change() -> Response {
    json_resp(json!({"msg": "unknown client certificate operation", "ret": 1}))
}

pub async fn ssl_client_auth_record(Path(rest): Path<String>) -> Response {
    if rest.split('/').count() >= 2 {
        json_resp(json!({"msg": "client certificate not found", "ret": 1}))
    } else {
        ssl_not_found().await
    }
}

pub async fn ssl_client_auth(State(_state): State<Arc<AppState>>, uri: Uri, method: axum::http::Method) -> Response {
    let path = uri.path();
    let rest = path
        .split_once("/client-auth")
        .map(|(_, r)| r.trim_start_matches('/'))
        .unwrap_or("");
    if rest.is_empty() {
        return json_resp(json!({"msg": "ItemNotFoundForKey client-auth", "ret": 2}));
    }
    if rest == "directory" {
        if method != axum::http::Method::GET {
            return ssl_not_found().await;
        }
        return json_resp(json!({
            "directory": {
                "default": {"mode": "off"},
                "domains": [],
                "revision": 0,
                "cas": [],
                "devices": [],
                "denied": []
            },
            "ret": 0
        }));
    }
    if rest == "change" {
        if method == axum::http::Method::POST {
            return json_resp(json!({"msg": "unknown client certificate operation", "ret": 1}));
        }
        return ssl_not_found().await;
    }
    if let Some(tail) = rest.strip_prefix("record/") {
        if method == axum::http::Method::GET && tail.split('/').count() >= 2 {
            return json_resp(json!({"msg": "client certificate not found", "ret": 1}));
        }
    }
    ssl_not_found().await
}

// ---------------- CRON ----------------
pub async fn enable_toggle() -> Response {
    json_resp(json!({"ret": 0, "enable": true}))
}

// ---------------- IP FILTER ----------------
pub async fn ipfilter_list(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "ipfilter", "list").await;
    let enriched: Vec<Value> = list
        .into_iter()
        .map(|x| {
            let mut x = x;
            let key = key_of(&x).unwrap_or_default();
            if let Some(o) = x.as_object_mut() {
                if o.get("LogStream").is_none() {
                    let stream = format!("ipfilter_rule_{}", crate::config::hash_password(&key, "stream"));
                    o.insert("LogStream".into(), json!(stream));
                }
            }
            x
        })
        .collect();
    json_resp(json!({"ret": 0, "list": enriched}))
}

pub async fn ipfilter_list_lite(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "ipfilter", "list").await;
    let lite: Vec<Value> = list
        .iter()
        .map(|x| json!({"Key": key_of(x).unwrap_or_default(), "Name": x.get("Name").cloned().unwrap_or(json!("")), "SubRuleList": x.get("SubRuleList").cloned().unwrap_or(json!(null))}))
        .collect();
    json_resp(json!({"ret": 0, "list": lite}))
}

pub async fn ipfilter_save(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let segs: Vec<&str> = uri.path().split('/').collect();
    let path_key = if let Some(k) = segs.iter().position(|s| *s == "list" || *s == "rules" || *s == "collections") {
        segs.get(k + 1).filter(|s| !s.is_empty()).map(|s| s.to_string())
    } else {
        None
    };
    upsert_section(state, "ipfilter", "list", path_key, body, "ipfilter").await
}

pub async fn ipfilter_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let cfg = state.config.snapshot();
    match find_section_item(&cfg, "ipfilter", "list", &key) {
        Some(item) => json_resp(json!({"ret": 0, "item": item, "list": item})),
        None => fail("ipfilter rule not found"),
    }
}

pub async fn ipfilter_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "ipfilter", "list", Some(key), &uri, &body, "ipfilter").await
}

pub async fn ipfilter_sublist(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let cfg = state.config.snapshot();
    let item = find_section_item(&cfg, "ipfilter", "list", &key);
    let subs = item.and_then(|x| x.get("SubRuleList").cloned()).unwrap_or_else(|| json!([]));
    json_resp(json!({"ret": 0, "list": subs, "subRuleList": subs}))
}

pub async fn ipfilter_porttrapconf(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let conf = b.get("configure").cloned().unwrap_or(b);
        return save_section_field(state, "ipfilter", "porttrapconf", conf).await;
    }
    let cfg = state.config.snapshot();
    let conf = cfg.value.pointer("/ipfilter/porttrapconf").cloned().unwrap_or_else(|| json!({}));
    json_resp(json!({"ret": 0, "configure": conf}))
}

pub async fn ipfilter_autorecord(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let conf = b.get("configure").cloned().unwrap_or(b);
        return save_section_field(state, "ipfilter", "autorecordipconf", conf).await;
    }
    let cfg = state.config.snapshot();
    let conf = cfg.value.pointer("/ipfilter/autorecordipconf").cloned().unwrap_or_else(|| json!({}));
    json_resp(json!({"ret": 0, "configure": conf}))
}

pub async fn ipfilter_members(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let cfg = state.config.snapshot();
    let item = find_section_item(&cfg, "ipfilter", "list", &key);
    let members = item.and_then(|x| x.get("Members").cloned()).unwrap_or_else(|| json!([]));
    json_resp(json!({"ret": 0, "members": members, "list": members, "total": members.as_array().map(|a| a.len()).unwrap_or(0)}))
}

pub async fn ipfilter_member_remove() -> Response {
    json_resp(json!({"ret": 0}))
}

pub async fn ipfilter_bans(State(state): State<Arc<AppState>>, method: Method, uri: Uri, body: Bytes) -> Response {
    if method == Method::DELETE || method == Method::POST && q(&uri, "action").as_deref() == Some("remove") {
        let b = parse_body(&body);
        let key = b.get("Key").or_else(|| b.get("ip")).or_else(|| b.get("IP")).and_then(|v| v.as_str()).map(|s| s.to_string()).or_else(|| q(&uri, "key")).or_else(|| q(&uri, "ip"));
        if let Some(k) = key {
            let key_c = k;
            let _ = state.config.update(move |root| {
                if let Some(arr) = root.pointer_mut("/ipfilter/bans").and_then(|v| v.as_array_mut()) {
                    arr.retain(|b| b.get("IP").and_then(|v| v.as_str()) != Some(key_c.as_str()) && b.get("Key").and_then(|v| v.as_str()) != Some(key_c.as_str()));
                }
                Ok(())
            }).await;
        }
        return json_resp(json!({"ret": 0}));
    }
    if method == Method::POST {
        let b = parse_body(&body);
        let ip = b.get("IP").or_else(|| b.get("ip")).and_then(|v| v.as_str()).unwrap_or("");
        if ip.is_empty() {
            return fail("missing IP");
        }
        let entry = json!({"Key": random_key(16), "IP": ip, "Reason": b.get("Reason").cloned().unwrap_or(json!("manual")), "CreatedAt": now_unix()});
        let e = entry.clone();
        let _ = state.config.update(move |root| {
            if let Some(o) = root.get_mut("ipfilter").and_then(|v| v.as_object_mut()) {
                let arr = o.entry("bans").or_insert_with(|| json!([])).as_array_mut();
                if let Some(arr) = arr { arr.push(e); }
            }
            Ok(())
        }).await;
        return json_resp(json!({"ret": 0, "ban": entry}));
    }
    let bans = list_section(&state, "ipfilter", "bans").await;
    json_resp(json!({"ret": 0, "list": bans, "bans": bans}))
}

pub async fn ipfilter_ban(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    ipfilter_bans(State(state), Method::POST, Uri::from_static("/api/ipfliter/bans"), body).await
}

pub async fn ipfilter_ban_remove(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let key_c = key.clone();
    let _ = state.config.update(move |root| {
        if let Some(arr) = root.pointer_mut("/ipfilter/bans").and_then(|v| v.as_array_mut()) {
            arr.retain(|b| b.get("IP").and_then(|v| v.as_str()) != Some(key_c.as_str()) && b.get("Key").and_then(|v| v.as_str()) != Some(key_c.as_str()));
        }
        Ok(())
    }).await;
    let _ = body;
    json_resp(json!({"ret": 0}))
}

pub async fn ipfilter_ban_history(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "ipfilter", "banHistory").await;
    json_resp(json!({"ret": 0, "list": list, "history": list}))
}

pub async fn ipfilter_rule_log() -> Response {
    json_resp(json!({"ret": 0, "logs": [], "list": []}))
}
pub async fn ipfilter_diagnose() -> Response {
    json_resp(json!({"ret": 0, "ok": true, "issues": []}))
}
pub async fn ipfilter_portal() -> Response {
    json_resp(json!({"ret": 0, "target": null, "url": ""}))
}
pub async fn ipfilter_porttrap_items() -> Response {
    json_resp(json!({"ret": 0, "list": [], "total": 0}))
}
pub async fn ipfilter_porttrap_clear() -> Response {
    json_resp(json!({"ret": 0}))
}
pub async fn ipfilter_porttrap_batch_delete() -> Response {
    json_resp(json!({"ret": 0, "removed": 0}))
}
pub async fn ipfilter_porttrap_export() -> Response {
    json_resp(json!({"ret": 0, "list": []}))
}
pub async fn ipfilter_porttrap_stats() -> Response {
    json_resp(json!({"ret": 0, "stats": {"blocked": 0, "total": 0}}))
}

// ---------------- PORT FORWARD ----------------
fn req_string_array(body: &Bytes) -> Result<Vec<String>, Response> {
    let b = parse_body(body);
    match b {
        serde_json::Value::Array(arr) => {
            let mut out = Vec::new();
            for x in arr {
                if let Some(s) = x.as_str() {
                    out.push(s.to_string());
                } else {
                    return Err((StatusCode::BAD_REQUEST, Json(json!({"msg": "json: cannot unmarshal number into Go value of type string", "ret": 1}))).into_response());
                }
            }
            Ok(out)
        }
        serde_json::Value::Object(_) => Err((StatusCode::BAD_REQUEST, Json(json!({"msg": "json: cannot unmarshal object into Go value of type []string", "ret": 1}))).into_response()),
        _ => Err((StatusCode::BAD_REQUEST, Json(json!({"msg": "json: cannot unmarshal value into Go value of type []string", "ret": 1}))).into_response()),
    }
}

pub async fn portforward_list(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.portforward.list_payload())
}
pub async fn portforward_list_lite(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.portforward.lite_payload())
}
pub async fn portforward_create(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.portforward.add_rule(&b, None))
}
pub async fn portforward_update_body(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.portforward.update_rule(&b))
}
pub async fn portforward_upsert(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let mut b = parse_body(&body);
    if let Some(o) = b.as_object_mut() {
        o.insert("Key".into(), json!(key));
    }
    json_resp(state.portforward.update_rule(&b))
}
pub async fn portforward_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    json_resp(state.portforward.detail(&key))
}
fn pf_delete_key(path_key: &str, uri: &Uri, body: &Bytes) -> String {
    if !path_key.is_empty() { return path_key.to_string(); }
    if let Some(k) = q(uri, "key").or_else(|| q(uri, "Key")) { return k; }
    let b = parse_body(body);
    b.get("Key").or_else(|| b.get("key")).and_then(|v| v.as_str()).unwrap_or("").to_string()
}
pub async fn portforward_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    let key = pf_delete_key(&key, &uri, &body);
    json_resp(state.portforward.delete_rule(&key))
}
pub async fn portforward_delete_body(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let key = pf_delete_key("", &uri, &body);
    json_resp(state.portforward.delete_rule(&key))
}
pub async fn portforward_configure(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let raw_unwrap = if b.get("configure").is_some() && b.get("Enable").is_none() && b.get("PortForwardsLimit").is_none() {
            b.get("configure").cloned().unwrap_or_else(|| json!({}))
        } else {
            b
        };
        return json_resp(state.portforward.configure_put(&raw_unwrap));
    }
    json_resp(state.portforward.configure_get())
}
pub async fn portforward_enable(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").or_else(|| q(&uri, "Key")).unwrap_or_default();
    let enable = q(&uri, "enable").map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "1")).unwrap_or(false);
    json_resp(state.portforward.enable_rule(&key, enable))
}
pub async fn portforward_logs(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let page = q(&uri, "page").and_then(|v| v.parse::<i64>().ok()).unwrap_or(1);
    let page_size = q(&uri, "pageSize").and_then(|v| v.parse::<i64>().ok()).unwrap_or(20);
    let decision = q(&uri, "accessDecision").unwrap_or_default();
    json_resp(state.portforward.logs_page(&key, page, page_size, &decision))
}
pub async fn portforward_order(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    match req_string_array(&body) {
        Ok(keys) => json_resp(state.portforward.reorder(&keys)),
        Err(r) => r,
    }
}

// ---------------- STUN ----------------
pub async fn stun_list(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.stun.list_payload())
}
pub async fn stun_root_legacy(State(state): State<Arc<AppState>>) -> Response {
    let mut v = state.stun.list_payload();
    if let Some(o) = v.as_object_mut() {
        if !o.get("list").map(|x| x.is_array()).unwrap_or(false) {
            o.insert("list".into(), json!([]));
        }
    }
    json_resp(v)
}
pub async fn stun_list_lite(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.stun.lite_payload())
}
pub async fn stun_results(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.stun.results_payload())
}
pub async fn stun_logs(State(state): State<Arc<AppState>>) -> Response {
    json_resp(module_logs_value(&state, "stun"))
}
pub async fn stun_create(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.stun.add_rule(&b))
}
pub async fn stun_update_body(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.stun.update_rule(&b, None))
}
pub async fn stun_upsert(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.stun.update_rule(&b, Some(&key)))
}
pub async fn stun_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    json_resp(state.stun.detail(&key))
}
fn stun_delete_key(path_key: &str, uri: &Uri, body: &Bytes) -> String {
    if !path_key.is_empty() { return path_key.to_string(); }
    if let Some(k) = q(uri, "key").or_else(|| q(uri, "Key")) { return k; }
    let b = parse_body(body);
    b.get("Key").or_else(|| b.get("key")).and_then(|v| v.as_str()).unwrap_or("").to_string()
}
pub async fn stun_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    let key = stun_delete_key(&key, &uri, &body);
    json_resp(state.stun.delete_rule(&key))
}
pub async fn stun_delete_body(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let key = stun_delete_key("", &uri, &body);
    json_resp(state.stun.delete_rule(&key))
}
pub async fn stun_configure(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let conf = if b.get("configure").is_some() && b.get("EnableModule").is_none() && b.get("ConfVer").is_none() {
            b.get("configure").cloned().unwrap_or_else(|| json!({}))
        } else {
            b
        };
        return json_resp(state.stun.configure_put(&conf));
    }
    json_resp(state.stun.configure_get())
}
pub async fn stun_enable(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").or_else(|| q(&uri, "Key")).unwrap_or_default();
    let enable = q(&uri, "enable").map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "1")).unwrap_or(false);
    json_resp(state.stun.enable_rule(&key, enable))
}
pub async fn stun_rule_logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").or_else(|| q(&uri, "Key")).unwrap_or_default();
    let page = q(&uri, "page").and_then(|v| v.parse::<i64>().ok()).unwrap_or(1);
    let page_size = q(&uri, "pageSize").and_then(|v| v.parse::<i64>().ok()).unwrap_or(20);
    let decision = q(&uri, "accessDecision").unwrap_or_default();
    json_resp(state.stun.logs_page(&key, page, page_size, &decision))
}
pub async fn stun_rule_logs_path(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let page = q(&uri, "page").and_then(|v| v.parse::<i64>().ok()).unwrap_or(1);
    let page_size = q(&uri, "pageSize").and_then(|v| v.parse::<i64>().ok()).unwrap_or(20);
    let decision = q(&uri, "accessDecision").unwrap_or_default();
    json_resp(state.stun.logs_page(&key, page, page_size, &decision))
}
pub async fn stun_order(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    match req_string_array(&body) {
        Ok(keys) => json_resp(state.stun.reorder(&keys)),
        Err(r) => r,
    }
}
pub async fn stun_order_get() -> Response {
    json_resp(json!({"msg": "ItemNotFoundForKey ruleorderadjustment", "ret": 1}))
}
pub async fn stun_webhook_test(body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(crate::proxy::stun::webhook_test(&b).await)
}

// ---------------- SECURITY GROUPS ----------------
pub async fn sg_list(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "securityGroups", "list").await;
    json_resp(json!({
        "ret": 0,
        "list": list,
        "supportsBrowserPersistence": true,
        "webAuthIPBypassScopes": ["disabled", "sameSubRule", "securityGroup"]
    }))
}
pub async fn sg_upsert(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let segs: Vec<&str> = uri.path().split('/').collect();
    let path_key = segs.last().filter(|s| !s.is_empty() && **s != "security-groups" && **s != "users" && **s != "oauth-users" && **s != "grants" && **s != "apply" && **s != "preview").map(|s| s.to_string());
    upsert_section(state, "securityGroups", "list", path_key, body, "securitygroups").await
}
pub async fn sg_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "securityGroups", "list", Some(key), &uri, &body, "securitygroups").await
}
pub async fn sg_users(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "securityGroups", "users").await;
    json_resp(json!({"ret": 0, "list": list}))
}
pub async fn sg_user_upsert(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let segs: Vec<&str> = uri.path().split('/').collect();
    let path_key = segs.iter().position(|s| *s == "users").and_then(|i| segs.get(i + 1)).filter(|s| !s.is_empty() && **s != "mounts").map(|s| s.to_string());
    upsert_section(state, "securityGroups", "users", path_key, body, "securitygroups").await
}
pub async fn sg_user_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "securityGroups", "users", Some(key), &uri, &body, "securitygroups").await
}
pub async fn sg_oauth_users(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "securityGroups", "oauthUsers").await;
    json_resp(json!({"ret": 0, "list": list}))
}
pub async fn sg_oauth_upsert(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let p = if key.is_empty() { None } else { Some(key) };
    upsert_section(state, "securityGroups", "oauthUsers", p, body, "securitygroups").await
}
pub async fn sg_grants(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "securityGroups", "grants").await;
    json_resp(json!({"ret": 0, "list": list}))
}
pub async fn sg_grant_upsert(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    upsert_section(state, "securityGroups", "grants", None, body, "securitygroups").await
}
pub async fn sg_grant_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "securityGroups", "grants", Some(key), &uri, &body, "securitygroups").await
}
pub async fn sg_identity_catalog() -> Response {
    json_resp(json!({"ret": 0, "providers": [], "identities": [], "catalog": []}))
}
pub async fn sg_identity_preview() -> Response {
    json_resp(json!({"ret": 0, "preview": [], "applied": 0}))
}

// ---------------- THIRD PARTY AUTH ----------------
pub async fn thirdparty_list(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "thirdparty", "list").await;
    json_resp(json!({"ret": 0, "list": if list.is_empty() { json!(null) } else { json!(list) }}))
}
pub async fn thirdparty_upsert(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let segs: Vec<&str> = uri.path().split('/').collect();
    let path_key = segs.iter().position(|s| *s == "list").and_then(|i| segs.get(i + 1)).filter(|s| !s.is_empty()).map(|s| s.to_string());
    upsert_section(state, "thirdparty", "list", path_key, body, "thirdparty").await
}
pub async fn thirdparty_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "thirdparty", "list", Some(key), &uri, &body, "thirdparty").await
}
pub async fn thirdparty_config(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let conf = b.get("config").cloned().unwrap_or(b);
        return save_section_field(state, "thirdparty", "config", conf).await;
    }
    let cfg = state.config.snapshot();
    let conf = cfg.value.pointer("/thirdparty/config").cloned().unwrap_or_else(|| json!({}));
    json_resp(json!({"ret": 0, "config": conf}))
}

// ---------------- MESSAGE CHANNELS ----------------
pub async fn message_list(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "messageChannels", "list").await;
    json_resp(json!({"ret": 0, "list": list}))
}
pub async fn message_upsert(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let path_key = uri.path().split('/').nth(4).filter(|s| !s.is_empty() && *s != "message-channels").map(|s| s.to_string());
    upsert_section(state, "messageChannels", "list", path_key, body, "messagechannels").await
}
pub async fn message_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "messageChannels", "list", Some(key), &uri, &body, "messagechannels").await
}
pub async fn message_queue_settings(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let conf = b.get("settings").or_else(|| b.get("configure")).cloned().unwrap_or(b);
        let res = state.config.update(move |root| {
            if let Some(o) = root.pointer_mut("/messageChannels").and_then(|v| v.as_object_mut()) {
                o.insert("queueSettings".into(), conf);
            }
            Ok(())
        }).await;
        return match res { Ok(_) => json_resp(json!({"ret": 0})), Err(e) => fail(format!("{e:#}")) };
    }
    let cfg = state.config.snapshot();
    let s = cfg.value.pointer("/messageChannels/queueSettings").cloned().unwrap_or_else(|| json!({"Enable": false, "MaxQueueSize": 1000}));
    json_resp(json!({"ret": 0, "settings": s, "configure": s}))
}
pub async fn message_queue_storage() -> Response {
    json_resp(json!({"ret": 0, "total": 0, "waiting": 0, "sizeBytes": 0, "list": []}))
}
pub async fn message_queue_clear() -> Response {
    json_resp(json!({"ret": 0, "cleared": 0}))
}
pub async fn message_channel_types() -> Response {
    json_resp(json!({
        "ret": 0,
        "types": [
            {"type":"email","name":"Email"},
            {"type":"webhook","name":"Webhook"},
            {"type":"telegram","name":"Telegram"},
            {"type":"dingtalk","name":"DingTalk"},
            {"type":"wecom","name":"WeCom"},
            {"type":"feishu","name":"Feishu"},
            {"type":"serverchan","name":"ServerChan"},
            {"type":"bark","name":"Bark"}
        ]
    }))
}

// ---------------- EVENT CENTER ----------------
pub async fn eventcenter_state(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let sec = cfg.value.get("eventcenter").cloned().unwrap_or_else(|| json!({}));
    json_resp(json!({"ret": 0, "state": sec, "entries": sec.get("entries").cloned().unwrap_or(json!([]))}))
}
pub async fn eventcenter_automation(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "eventcenter", "automationRules").await;
    let tz = state.config.snapshot().base().get("TimeZone").and_then(|v| v.as_str()).unwrap_or("Asia/Shanghai").to_string();
    json_resp(json!({
        "ret": 0,
        "list": list,
        "timeZone": tz,
        "capabilities": {
            "notificationDelivery": {"state": "ready"},
            "automationActions": {"state": "disabled", "reasonCode": "module_disabled"}
        }
    }))
}
pub async fn eventcenter_upsert(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let list_key = if uri.path().contains("automation-rules") { "automationRules" } else { "actions" };
    upsert_section(state, "eventcenter", list_key, None, body, "eventcenter").await
}
pub async fn eventcenter_delete(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let list_key = if uri.path().contains("automation-rules") { "automationRules" } else { "actions" };
    delete_section(state, "eventcenter", list_key, None, &uri, &body, "eventcenter").await
}
pub async fn eventcenter_objects() -> Response {
    json_resp(json!({"ret": 0, "list": [], "objects": []}))
}
pub async fn eventcenter_samples() -> Response {
    json_resp(json!({"ret": 0, "samples": [], "list": []}))
}
pub async fn eventcenter_executions() -> Response {
    json_resp(json!({"ret": 0, "list": [], "executions": []}))
}
pub async fn eventcenter_actions(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "eventcenter", "actions").await;
    json_resp(json!({"ret": 0, "list": list, "actions": list}))
}
pub async fn eventcenter_outbox() -> Response {
    json_resp(json!({"ret": 0, "list": [], "outbox": []}))
}
pub async fn eventcenter_definitions() -> Response {
    json_resp(json!({"ret": 0, "definitions": [], "actions": []}))
}
pub async fn eventcenter_targets() -> Response {
    json_resp(json!({"ret": 0, "targets": [], "list": []}))
}
pub async fn eventcenter_storage_cleanup() -> Response {
    json_resp(json!({"ret": 0, "removed": 0}))
}
pub async fn eventcenter_event(Path(key): Path<String>) -> Response {
    json_resp(json!({"ret": 0, "event": {"Key": key}}))
}

// ---------------- STORAGE ----------------
async fn mirror_storage_config(state: &Arc<AppState>) {
    let items = state.storage.items_raw();
    let res = state
        .config
        .update(move |root| {
            if let Some(o) = root.as_object_mut() {
                let sec = o.entry("storage".to_string()).or_insert_with(|| json!({}));
                if let Some(so) = sec.as_object_mut() {
                    so.insert("list".to_string(), Value::Array(items));
                }
            }
            Ok(())
        })
        .await;
    if let Ok(cfg) = res {
        state.emit(json!({"type":"module_changed","module":"storage","revision":cfg.revision}));
    }
}

pub async fn storage_list(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.storage.list_response())
}

pub async fn storage_litelist(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.storage.litelist_response())
}

pub async fn storage_upsert(State(state): State<Arc<AppState>>, method: Method, body: Bytes) -> Response {
    if method != Method::POST && method != Method::PUT {
        return (StatusCode::NOT_FOUND, "Are you ok？").into_response();
    }
    let parsed: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"msg": format!("请求解析出错:{e}"), "ret": 1})),
            )
                .into_response();
        }
    };
    if !parsed.is_object() {
        return json_resp(json!({"msg": "无效的配置数据", "ret": 1}));
    }
    if method == Method::POST {
        match state.storage.create_item(&parsed) {
            Ok(key) => {
                mirror_storage_config(&state).await;
                state.ftp.log_store_callback("add", &key);
                state.logs.info("storagemanagement", format!("saved item {key}"));
                json_resp(json!({"key": key, "ret": 0, "warning": ""}))
            }
            Err(msg) => json_resp(json!({"msg": msg, "ret": 1})),
        }
    } else {
        match state.storage.update_item(&parsed) {
            Ok(key) => {
                mirror_storage_config(&state).await;
                state.ftp.log_store_callback("update", &key);
                state.logs.info("storagemanagement", format!("updated item {key}"));
                json_resp(json!({"key": key, "ret": 0, "warning": ""}))
            }
            Err(msg) => json_resp(json!({"msg": msg, "ret": 1})),
        }
    }
}

pub async fn storage_delete(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let b = parse_body(&body);
    let key = q(&uri, "key")
        .or_else(|| b.get("Key").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .or_else(|| b.get("key").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .unwrap_or_default();
    let deleted = state.storage.delete_item(&key);
    if deleted {
        mirror_storage_config(&state).await;
        state.ftp.log_store_callback("delete", &key);
        state.logs.info("storagemanagement", format!("deleted item {key}"));
    }
    json_resp(json!({"ret": 0}))
}

pub async fn storage_enable(State(state): State<Arc<AppState>>, method: Method, uri: Uri, body: Bytes) -> Response {
    if method == Method::GET || method == Method::PUT || method == Method::POST {
        let b = if body.is_empty() { json!({}) } else { parse_body(&body) };
        let key = q(&uri, "key")
            .or_else(|| b.get("key").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .or_else(|| b.get("Key").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .unwrap_or_default();
        let en = q(&uri, "enable")
            .or_else(|| b.get("enable").map(|v| match v {
                Value::Bool(x) => if *x { "true".into() } else { "false".into() },
                Value::String(s) => s.clone(),
                _ => "false".into(),
            }))
            .unwrap_or_default();
        match state.storage.enable_item(&key, &en) {
            Ok(_) => {
                mirror_storage_config(&state).await;
                state.ftp.log_store_callback("enable", &key);
                json_resp(json!({"ret": 0, "warning": ""}))
            }
            Err(msg) => json_resp(json!({"msg": msg, "ret": 1})),
        }
    } else {
        (StatusCode::NOT_FOUND, "Are you ok？").into_response()
    }
}

pub async fn storage_logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let page = q(&uri, "page").and_then(|v| v.parse::<i64>().ok()).unwrap_or(1);
    let page_size = q(&uri, "pageSize").and_then(|v| v.parse::<i64>().ok()).unwrap_or(10);
    json_resp(state.storage.logs_page(page, page_size))
}

pub async fn storage_lastlogs(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.storage.last_log())
}

pub async fn storage_order(State(state): State<Arc<AppState>>, method: Method, body: Bytes) -> Response {
    if method != Method::PUT && method != Method::POST {
        return (StatusCode::NOT_FOUND, "Are you ok？").into_response();
    }
    let parsed: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(v) => v,
        Err(e) => {
            let msg = if body.is_empty() { "unexpected end of JSON input".to_string() } else { e.to_string() };
            return (StatusCode::BAD_REQUEST, Json(json!({"msg": msg, "ret": 1}))).into_response();
        }
    };
    let mut keys = Vec::new();
    match &parsed {
        Value::Array(arr) => {
            for v in arr {
                if let Some(s) = v.as_str() {
                    keys.push(s.to_string());
                } else {
                    return (StatusCode::BAD_REQUEST, Json(json!({"msg": "json: cannot unmarshal into Go value of type []string", "ret": 1}))).into_response();
                }
            }
        }
        Value::Object(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"msg": "json: cannot unmarshal object into Go value of type []string", "ret": 1})),
            )
                .into_response();
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"msg": "json: cannot unmarshal value into Go value of type []string", "ret": 1})),
            )
                .into_response();
        }
    }
    if let Err(e) = state.storage.reorder(&keys) {
        return json_resp(json!({"msg": e, "ret": 1}));
    }
    mirror_storage_config(&state).await;
    json_resp(json!({"ret": 0}))
}

pub async fn storage_aliyunpan_auth(State(state): State<Arc<AppState>>, method: Method, uri: Uri) -> Response {
    if method != Method::GET {
        return (StatusCode::NOT_FOUND, "Are you ok？").into_response();
    }
    let cb = q(&uri, "cburl");
    json_resp(state.storage.aliyunpan_auth(cb))
}

pub async fn storage_aliyunpan_auth_check(State(state): State<Arc<AppState>>, key: Option<Path<String>>, uri: Uri) -> Response {
    let key = key
        .map(|p| p.0)
        .or_else(|| q(&uri, "key"))
        .unwrap_or_default();
    json_resp(state.storage.aliyunpan_auth_check(&key))
}

pub async fn storage_aliyunpan_auth_post(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let code = q(&uri, "code");
    json_resp(state.storage.aliyunpan_auth_post(&key, code))
}

pub async fn storage_mountlistcheck(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let parsed: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"msg": "Bind error:json: cannot unmarshal object into Go value of type []common.Mount", "ret": 1})),
            )
                .into_response();
        }
    };
    let Some(arr) = parsed.as_array() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"msg": "Bind error:json: cannot unmarshal object into Go value of type []common.Mount", "ret": 1})),
        )
            .into_response();
    };
    for (i, raw_item) in arr.iter().enumerate() {
        let item = crate::storage::normalize_storage_item(raw_item, None);
        if let Err(err) = crate::storage::validate_storage_item(&item) {
            let msg = format!(
                "第 {} 条挂载设置检测失败：{}",
                i + 1,
                err.strip_prefix("UnsupportedStorageType ").unwrap_or(&err)
            );
            return json_resp(json!({"msg": msg, "ret": 2}));
        }
    }
    let _ = state;
    json_resp(json!({"ret": 0}))
}

// ---- root-confined local storage file operations ----
fn rel_from_body(b: &Value, field: &str) -> String {
    b.get(field)
        .or_else(|| match field {
            "path" => b.get("Path"),
            "from" => b.get("oldPath").or_else(|| b.get("source")),
            "to" => b.get("newPath").or_else(|| b.get("destination")).or_else(|| b.get("target")),
            _ => None,
        })
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

pub async fn storage_root_op(
    State(state): State<Arc<AppState>>,
    Path((key, op)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    let b = if body.is_empty() { json!({}) } else { parse_body(&body) };
    match (method.as_str(), op.as_str()) {
        ("GET", "browse") | ("GET", "list") => {
            let rel = q(&uri, "path").unwrap_or_default();
            let show = q(&uri, "showFiles").map(|v| v != "false" && v != "0").unwrap_or(true);
            json_resp(state.storage.root_browse(&key, &rel, show))
        }
        ("GET", "stat") => {
            let rel = q(&uri, "path").unwrap_or_default();
            json_resp(state.storage.root_stat(&key, &rel))
        }
        ("GET", "read") => {
            let rel = q(&uri, "path").unwrap_or_default();
            let max = q(&uri, "maxSize").and_then(|v| v.parse::<usize>().ok());
            json_resp(state.storage.root_read(&key, &rel, max))
        }
        ("GET", "download") => {
            let rel = q(&uri, "path").unwrap_or_default();
            match state.storage.root_download(&key, &rel) {
                Ok((path, data)) => {
                    let name = path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "download".into());
                    let ct = mime_guess::from_path(&path).first_or_octet_stream().to_string();
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, ct)
                        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))
                        .body(Body::from(data))
                        .unwrap_or_else(|_| fail("download failed"))
                }
                Err(e) => json_resp(json!({"ret": 1, "msg": e})),
            }
        }
        ("PUT", "write") | ("POST", "write") => {
            let rel = q(&uri, "path")
                .or_else(|| b.get("path").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .or_else(|| b.get("Path").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .unwrap_or_default();
            let data: Vec<u8> = if let Some(content) = b.get("content").and_then(|v| v.as_str()) {
                content.as_bytes().to_vec()
            } else if let Some(b64) = b.get("contentBase64").and_then(|v| v.as_str()) {
                crate::util::decode_base64(b64).unwrap_or_default()
            } else {
                body.to_vec()
            };
            json_resp(state.storage.root_write(&key, &rel, &data))
        }
        ("POST", "upload") => {
            let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let (file_name, data) = if ct.to_ascii_lowercase().starts_with("multipart/form-data") {
                match crate::storage::parse_multipart_file(&ct, &body) {
                    Some(v) => v,
                    None => return json_resp(json!({"ret": 1, "msg": "missing upload file"})),
                }
            } else {
                let name = q(&uri, "name").or_else(|| b.get("name").and_then(|v| v.as_str()).map(|s| s.to_string())).unwrap_or_default();
                (name, body.to_vec())
            };
            let mut rel = q(&uri, "path").or_else(|| b.get("path").and_then(|v| v.as_str()).map(|s| s.to_string())).unwrap_or_default();
            if rel.is_empty() {
                rel = file_name.clone();
            } else if !rel.ends_with('/') && !rel.ends_with(&format!("/{file_name}")) && !file_name.is_empty() && std::path::Path::new(&rel).extension().is_none() && !std::path::Path::new(&rel).is_absolute() && q(&uri, "path").is_some() && q(&uri, "name").is_some() {
                rel = format!("{}/{}", rel.trim_end_matches('/'), file_name);
            } else if !file_name.is_empty() && q(&uri, "path").is_none() && q(&uri, "name").is_some() {
                rel = file_name.clone();
            }
            json_resp(state.storage.root_upload(&key, &rel, &data))
        }
        ("POST", "mkdir") => {
            let rel = q(&uri, "path").unwrap_or_else(|| rel_from_body(&b, "path"));
            json_resp(state.storage.root_mkdir(&key, &rel))
        }
        ("POST", "rename") | ("PUT", "rename") => {
            let from = q(&uri, "from").unwrap_or_else(|| rel_from_body(&b, "path"));
            let new_name = b.get("newName").and_then(|v| v.as_str()).map(|s| s.to_string());
            let to = rel_from_body(&b, "to");
            let res = if new_name.is_some() {
                state.storage.root_rename(&key, &from, "", new_name.as_deref())
            } else {
                state.storage.root_rename(&key, &from, &to, None)
            };
            let mut res = res;
            if let Some(o) = res.as_object_mut() {
                if new_name.is_some() {
                    if let Some(nn) = new_name.as_deref() {
                        let parent = std::path::Path::new(&from).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
                        o.insert("path".into(), json!(if parent.is_empty() { nn.to_string() } else { format!("{parent}/{nn}") }));
                    }
                }
            }
            json_resp(res)
        }
        ("POST", "copy") | ("PUT", "copy") => {
            let from = rel_from_body(&b, "from");
            let to = rel_from_body(&b, "to");
            json_resp(state.storage.root_copy(&key, &from, &to))
        }
        ("POST", "move") | ("PUT", "move") => {
            let from = rel_from_body(&b, "from");
            let to = rel_from_body(&b, "to");
            json_resp(state.storage.root_move(&key, &from, &to))
        }
        ("DELETE", "delete") | ("POST", "delete") | ("DELETE", "path") => {
            let rel = q(&uri, "path")
                .unwrap_or_else(|| rel_from_body(&b, "path"));
            json_resp(state.storage.root_delete(&key, &rel))
        }
        _ => (StatusCode::NOT_FOUND, "Are you ok？").into_response(),
    }
}

// ---- Local path browser ----
fn parse_show_files(uri: &Uri) -> bool {
    match q(uri, "showFiles") {
        Some(v) if !v.is_empty() => v != "false" && v != "0",
        _ => true,
    }
}

pub async fn local_fs_list(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let p = q(&uri, "path").or_else(|| q(&uri, "Path"));
    json_resp(crate::storage::local_path_list(&state.data_dir, p, parse_show_files(&uri)))
}
pub async fn local_fs_read(uri: Uri) -> Response {
    let p = q(&uri, "path").or_else(|| q(&uri, "Path")).unwrap_or_else(|| "/".into());
    let max = q(&uri, "maxSize").and_then(|v| v.parse::<usize>().ok()).unwrap_or(1024 * 1024);
    match tokio::fs::read(&p).await {
        Ok(data) => {
            let truncated = data.len() > max;
            let slice = &data[..data.len().min(max)];
            let text = String::from_utf8_lossy(slice).to_string();
            json_resp(json!({"ret": 0, "content": text, "text": text, "truncated": truncated, "size": data.len(), "path": p}))
        }
        Err(e) => json_resp(json!({"ret": 1, "msg": format!("{e}")})),
    }
}
pub async fn local_fs_stat(uri: Uri) -> Response {
    let p = q(&uri, "path").or_else(|| q(&uri, "Path")).unwrap_or_else(|| "/".into());
    match tokio::fs::metadata(&p).await {
        Ok(md) => json_resp(json!({
            "ret": 0, "exists": true, "isDir": md.is_dir(), "size": md.len(),
            "path": p, "name": std::path::Path::new(&p).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(),
            "modTime": md.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
        })),
        Err(_) => json_resp(json!({"ret": 0, "exists": false, "isDir": false, "size": 0})),
    }
}
pub async fn local_fs_roots(State(state): State<Arc<AppState>>) -> Response {
    json_resp(crate::storage::local_path_roots(&state.data_dir))
}
pub async fn local_fs_info(uri: Uri) -> Response {
    let p = q(&uri, "path").or_else(|| q(&uri, "Path")).unwrap_or_else(|| "/".into());
    json_resp(json!({"ret": 0, "path": p, "exists": std::path::Path::new(&p).exists(), "separator": "/"}))
}
pub async fn local_fs_mkdir(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let resp = crate::storage::local_path_mkdir(&state.data_dir, &b);
    json_resp(resp)
}
pub async fn local_fs_rename(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let resp = crate::storage::local_path_rename(&state.data_dir, &b);
    json_resp(resp)
}
pub async fn local_fs_delete(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let resp = crate::storage::local_path_delete(&state.data_dir, &b);
    json_resp(resp)
}

// Local path browser extra file operations (scoped to absolute paths, admin only).
pub async fn local_fs_write(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let p = q(&uri, "path").unwrap_or_default();
    if p.trim().is_empty() {
        return json_resp(json!({"ret": 1, "msg": "path is required"}));
    }
    let b = parse_body(&body);
    let data = if let Some(c) = b.get("content").and_then(|v| v.as_str()) {
        c.as_bytes().to_vec()
    } else if let Some(b64) = b.get("contentBase64").and_then(|v| v.as_str()) {
        crate::util::decode_base64(b64).unwrap_or_default()
    } else {
        body.to_vec()
    };
    let abs = if std::path::Path::new(&p).is_absolute() {
        crate::storage::lexical_clean(std::path::Path::new(&p))
    } else {
        std::env::current_dir().unwrap_or_default().join(&p)
    };
    if let Some(parent) = abs.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    match tokio::fs::write(&abs, &data).await {
        Ok(_) => {
            state.storage.add_log("info", format!("local path write {}", abs.display()));
            json_resp(json!({"ret": 0, "path": abs.to_string_lossy(), "size": data.len()}))
        }
        Err(e) => json_resp(json!({"ret": 1, "msg": format!("write failed: {e}")})),
    }
}
pub async fn local_fs_download(uri: Uri) -> Response {
    let p = q(&uri, "path").unwrap_or_default();
    if p.trim().is_empty() {
        return json_resp(json!({"ret": 1, "msg": "path is required"}));
    }
    let path = std::path::PathBuf::from(&p);
    match tokio::fs::read(&path).await {
        Ok(data) => {
            let name = path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "download".into());
            let ct = mime_guess::from_path(&path).first_or_octet_stream().to_string();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, ct)
                .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))
                .body(Body::from(data))
                .unwrap_or_else(|_| fail("download failed"))
        }
        Err(e) => json_resp(json!({"ret": 1, "msg": format!("{e}")})),
    }
}
pub async fn local_fs_copy_move(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let b = parse_body(&body);
    let from = b.get("from").or_else(|| b.get("oldPath")).or_else(|| b.get("source")).or_else(|| b.get("path")).and_then(|v| v.as_str()).unwrap_or("");
    let to = b.get("to").or_else(|| b.get("newPath")).or_else(|| b.get("destination")).or_else(|| b.get("target")).and_then(|v| v.as_str()).unwrap_or("");
    if from.trim().is_empty() || to.trim().is_empty() {
        return json_resp(json!({"ret": 1, "msg": "from and to are required"}));
    }
    let is_move = uri.path().ends_with("/move");
    let src = std::path::PathBuf::from(from);
    let dst = std::path::PathBuf::from(to);
    if let Some(parent) = dst.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let res = if is_move {
        tokio::fs::rename(&src, &dst).await.map(|_| ())
    } else {
        let md = tokio::fs::metadata(&src).await;
        match md {
            Ok(m) if m.is_dir() => {
                let mut stack = vec![(src.clone(), dst.clone())];
                let mut r = Ok(());
                while let Some((s, d)) = stack.pop() {
                    if let Err(e) = tokio::fs::create_dir_all(&d).await { r = Err(e); break; }
                    let mut rd = match tokio::fs::read_dir(&s).await { Ok(x) => x, Err(e) => { r = Err(e); break; } };
                    while let Ok(Some(ent)) = rd.next_entry().await {
                        let p = ent.path();
                        let t = d.join(ent.file_name());
                        if let Ok(m) = tokio::fs::metadata(&p).await {
                            if m.is_dir() { stack.push((p, t)); }
                            else if let Err(e) = tokio::fs::copy(&p, &t).await { r = Err(e); break; }
                        }
                    }
                }
                r
            }
            Ok(_) => tokio::fs::copy(&src, &dst).await.map(|_| ()),
            Err(e) => Err(e),
        }
    };
    match res {
        Ok(_) => {
            state.storage.add_log("info", format!("local path {} {} -> {}", if is_move { "move" } else { "copy" }, from, to));
            json_resp(json!({"ret": 0, "from": from, "path": to}))
        }
        Err(e) => json_resp(json!({"ret": 1, "msg": format!("{} failed: {e}", if is_move { "move" } else { "copy" })})),
    }
}

// ---------------- WEBDAV / FTP ----------------
pub async fn webdav_configure(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.iter().all(|b| b.is_ascii_whitespace()) {
        let parsed: Value = match serde_json::from_slice::<Value>(&body) {
            Ok(v) if v.is_object() => v,
            _ => return json_resp(json!({"msg": "无效的配置数据", "ret": 1})),
        };
        let conf_in = match parsed.get("configure") {
            Some(inner) if inner.is_object() => inner.clone(),
            _ => parsed,
        };
        let mut conf = crate::webdav::normalize_config(conf_in);
        if let Err(msg) = crate::webdav::validate_config(&mut conf) {
            return json_resp(json!({"msg": msg, "ret": 1}));
        }
        let conf_c = conf.clone();
        let res = state
            .config
            .update(move |root| {
                let root_o = root.as_object_mut().ok_or_else(|| anyhow::anyhow!("bad root"))?;
                let sec = root_o.entry("webdav".to_string()).or_insert_with(|| json!({}));
                if !sec.is_object() {
                    *sec = json!({});
                }
                sec.as_object_mut()
                    .unwrap()
                    .insert("configure".into(), conf_c);
                Ok(())
            })
            .await;
        return match res {
            Ok(cfg) => {
                if let Ok(plain) = serde_json::to_vec_pretty(&conf) {
                    let _ = crate::ssl::write_lkcf_file(&state.data_dir.join("lucky_webdav.lkcf"), &plain);
                }
                state.webdav.reload_from_config().await;
                state.emit(json!({"type":"module_changed","module":"webdav","revision":cfg.revision}));
                json_resp(json!({"ret": 0}))
            }
            Err(e) => json_resp(json!({"msg": format!("save failed: {e:#}"), "ret": 1})),
        };
    }
    let cfg = state.config.snapshot();
    let conf = crate::webdav::normalize_config(
        cfg.value.pointer("/webdav/configure").cloned().unwrap_or_else(|| json!({})),
    );
    json_resp(json!({"ret": 0, "configure": conf}))
}
pub async fn webdav_status(State(state): State<Arc<AppState>>) -> Response {
    let (status, err_msg) = state.webdav.status();
    json_resp(json!({"errMsg": err_msg, "ret": 0, "status": status}))
}
pub async fn webdav_logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let page = q(&uri, "page").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    let page_size = q(&uri, "pageSize").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    let page = if page < 1 { 1 } else { page };
    let page_size = if page_size < 1 { 10 } else { page_size };
    json_resp(state.webdav.logs_page(page, page_size))
}
pub async fn ftp_configure(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let conf = b.get("configure").cloned().unwrap_or(b);
        return save_section_field(state, "ftpserver", "configure", conf).await;
    }
    let cfg = state.config.snapshot();
    let conf = cfg.value.pointer("/ftpserver/configure").cloned().unwrap_or_else(|| json!({}));
    json_resp(json!({"ret": 0, "configure": conf}))
}
pub async fn service_status(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let cfg = state.config.snapshot();
    let sec = if uri.path().contains("webdav") { "webdav" } else { "ftpserver" };
    let on = cfg.value.pointer(&format!("/{sec}/configure/Enable")).and_then(|v| v.as_bool()).unwrap_or(false);
    json_resp(json!({"ret": 0, "status": on, "errMsg": ""}))
}

// ---------------- WOL ----------------
pub async fn wol_devices(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.wol.devices_payload())
}
pub async fn wol_devices_lite(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.wol.devices_lite_payload())
}
pub async fn wol_device_get(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").or_else(|| q(&uri, "Key")).unwrap_or_default();
    json_resp(state.wol.device_get(&key))
}
pub async fn wol_device_add(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.wol.add_device(&b))
}
pub async fn wol_device_update(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.wol.update_device(&b))
}
pub async fn wol_device_delete(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let key = q(&uri, "key").or_else(|| q(&uri, "Key")).unwrap_or_else(|| {
        let b = parse_body(&body);
        b.get("Key").or_else(|| b.get("key")).and_then(|v| v.as_str()).unwrap_or("").to_string()
    });
    json_resp(state.wol.delete_device(&key))
}
pub async fn wol_wakeup(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let b = parse_body(&body);
    let key = q(&uri, "key").or_else(|| q(&uri, "Key")).unwrap_or_default();
    json_resp(state.wol.wakeup_device(&key, &b).await)
}
pub async fn wol_shutdown(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let b = parse_body(&body);
    let key = q(&uri, "key").or_else(|| q(&uri, "Key"))
        .or_else(|| b.get("Key").or_else(|| b.get("key")).and_then(|v| v.as_str()).map(|s| s.to_string()))
        .unwrap_or_default();
    json_resp(state.wol.shutdown_device(&key).await)
}
pub async fn wol_groups_get(State(state): State<Arc<AppState>>) -> Response {
    if state.wol.legacy_groups_get_enabled() {
        return json_resp(state.wol.legacy_groups_payload());
    }
    (StatusCode::NOT_FOUND, "Are you ok？").into_response()
}
pub async fn wol_groups_get_404() -> Response {
    (StatusCode::NOT_FOUND, "Are you ok？").into_response()
}
pub async fn wol_groups_save(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.wol.groups_put(&b))
}
pub async fn wol_group_collapsed(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.wol.group_collapsed(&b))
}
pub async fn wol_management(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.wol.management_payload())
}
pub async fn wol_layout_save(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.wol.layout_put(&b))
}
pub async fn wol_device_order(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    match req_string_array(&body) {
        Ok(keys) => json_resp(state.wol.device_order(&keys)),
        Err(r) => r,
    }
}
pub async fn wol_service(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        return json_resp(state.wol.service_put(&b));
    }
    json_resp(state.wol.service_payload())
}
pub async fn wol_service_empty_get() -> Response {
    (StatusCode::OK, "").into_response()
}
pub async fn wol_client_state(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.wol.client_state_payload())
}
pub async fn wol_ipv4interfaces(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.wol.ipv4_interfaces_payload())
}
pub async fn wol_ssh_connection_put(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.wol.ssh_connection_put(&b))
}
pub async fn wol_ssh_connection_delete(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let id = q(&uri, "id").or_else(|| q(&uri, "ID")).unwrap_or_default();
    json_resp(state.wol.ssh_connection_delete(&id))
}
pub async fn wol_ssh_test(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.wol.ssh_test(&b).await)
}
pub async fn wol_webhook_test(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(state.wol.webhook_test(&b).await)
}
pub async fn wol_logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let page = q(&uri, "page").and_then(|v| v.parse::<i64>().ok()).unwrap_or(1);
    let page_size = q(&uri, "pageSize").and_then(|v| v.parse::<i64>().ok()).unwrap_or(10);
    json_resp(state.wol.logs_page(page, page_size))
}
pub async fn wol_lastlogs(State(state): State<Arc<AppState>>) -> Response {
    json_resp(state.wol.last_logs_payload())
}
pub async fn wol_quickcontrol() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({"code": "unsupported", "msg": "quick control requires a configured WOL service", "ret": 1}))).into_response()
}

// ---------------- IPDB ----------------
pub async fn ipdb_items(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "ipdb", "items").await;
    json_resp(json!({"ret": 0, "list": if list.is_empty() { json!(null) } else { json!(list) }}))
}
pub async fn ipdb_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let cfg = state.config.snapshot();
    match find_section_item(&cfg, "ipdb", "items", &key) {
        Some(item) => json_resp(json!({"ret": 0, "item": item})),
        None => fail("ipdb item not found"),
    }
}
pub async fn ipdb_upsert(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let path_key = uri.path().split('/').nth(4).filter(|s| !s.is_empty() && *s != "items" && *s != "item").map(|s| s.to_string());
    upsert_section(state, "ipdb", "items", path_key, body, "ipdb").await
}
pub async fn ipdb_delete(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let path_key = uri
        .path()
        .split('/')
        .filter(|s| !s.is_empty())
        .last()
        .filter(|s| !matches!(*s, "items" | "item" | "ipdb" | "api" | "lucky"))
        .map(|s| s.to_string());
    delete_section(state, "ipdb", "items", path_key, &uri, &body, "ipdb").await
}
pub async fn ipdb_configure(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let conf = b.get("configure").cloned().unwrap_or(b);
        let res = state.config.update(move |root| {
            if let Some(o) = root.pointer_mut("/ipdb/configure").and_then(|v| v.as_object_mut()) {
                if let Some(bo) = conf.as_object() {
                    for (k, v) in bo { o.insert(k.clone(), v.clone()); }
                }
            }
            Ok(())
        }).await;
        return match res { Ok(_) => json_resp(json!({"ret": 0})), Err(e) => fail(format!("{e:#}")) };
    }
    let cfg = state.config.snapshot();
    let path = cfg.value.pointer("/ipdb/configure/customIPDBPath").and_then(|v| v.as_str()).unwrap_or("").to_string();
    json_resp(json!({"ret": 0, "customIPDBPath": path}))
}
pub async fn ipdb_query(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let b = parse_body(&body);
    let ip = b.get("ip").or_else(|| b.get("IP")).and_then(|v| v.as_str()).map(|s| s.to_string()).or_else(|| q(&uri, "ip")).unwrap_or_default();
    let valid = ip.parse::<std::net::IpAddr>().is_ok();
    let _ = state;
    json_resp(json!({"ret": 0, "ip": ip, "valid": valid, "result": {"ip": ip, "country": "", "province": "", "city": "", "isp": "", "source": ""}}))
}

// ---------------- INGRESS ----------------
fn ingress_caps_value() -> Value {
    json!({
        "available": true,
        "provider": "lucky-rs/ingressguard",
        "contractVersion": 1,
        "policyManagement": true,
        "runtimeMetrics": true,
        "connectionControl": true,
        "ipGrouping": true,
        "peerIPGrouping": true,
        "sourceBlocking": true,
        "moduleHooks": true
    })
}
fn ingress_default_config() -> Value {
    let work_runtimes = [
        "outbound_tcp", "tls_handshake", "http_request", "authentication", "waf", "parser",
        "decompression", "task", "file", "storage", "process", "transfer"
    ];
    let mut work = Map::new();
    for rt in work_runtimes {
        work.insert(rt.to_string(), json!({
            "maxActive": 128, "ratePerSecond": 0, "burst": 0,
            "reserved": {"public": 0, "adminClassify": 0, "adminSession": 0, "core": 0, "tunnelControl": 0}
        }));
    }
    let class = |max: u64| json!({"maxActive": max, "ratePerSecond": 0, "burst": 0, "reserved": {}});
    json!({
        "Enable": false,
        "mode": "observe",
        "preset": "balanced",
        "version": 1,
        "totalTCP": class(4096),
        "totalUDP": class(2048),
        "classes": {
            "public": class(4096),
            "adminClassify": class(128),
            "adminSession": class(128),
            "core": class(128),
            "tunnelControl": class(128)
        },
        "state": {
            "maxUDPSessions": 512,
            "maxRecentDecisions": 1000,
            "maxRecentDecisionTimestamps": 1000,
            "maxIdentityEntries": 10000
        },
        "client": {"transport": class(128), "work": class(128)},
        "work": Value::Object(work),
        "history": {"enabled": true, "maxEntries": 1000},
        "pressure": {"publicCPUPercent": 90, "lifelineCPUPercent": 98, "publicMemoryPercent": 90, "lifelineMemoryPercent": 98},
        "ipGroups": [],
        "exemptions": [],
        "blocks": []
    })
}
fn merge_defaults(mut base: Value, over: &Value) -> Value {
    match (&mut base, over) {
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                if let Some(existing) = b.get_mut(k) {
                    *existing = merge_defaults(existing.clone(), v);
                } else {
                    b.insert(k.clone(), v.clone());
                }
            }
            base
        }
        (_, _) => over.clone(),
    }
}

pub async fn ingress_config(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let conf = b.get("config").cloned().unwrap_or(b);
        let res = state.config.update(move |root| {
            if let Some(o) = root.pointer_mut("/ingress/config").and_then(|v| v.as_object_mut()) {
                if let Some(bo) = conf.as_object() {
                    for (k, v) in bo { o.insert(k.clone(), v.clone()); }
                }
            }
            Ok(())
        }).await;
        return match res { Ok(_) => json_resp(json!({"ret": 0})), Err(e) => fail(format!("{e:#}")) };
    }
    let cfg = state.config.snapshot();
    let stored = cfg.value.pointer("/ingress/config").cloned().unwrap_or_else(|| json!({}));
    let conf = merge_defaults(ingress_default_config(), &stored);
    json_resp(json!({"ret": 0, "config": conf, "capabilities": ingress_caps_value()}))
}
pub async fn ingress_capabilities(State(_state): State<Arc<AppState>>) -> Response {
    json_resp(json!({"ret": 0, "capabilities": ingress_caps_value()}))
}
pub async fn ingress_runtime() -> Response {
    json_resp(json!({"ret": 0, "runtime": {
        "earlyCloses": {"beforeProtocol": 0, "beforeHTTPRequest": 0},
        "mode": "observe", "preset": "balanced",
        "totalTCPActive": 0, "totalProtocolActive": 0, "totalUDPActive": 0,
        "classTCPActive": {"public": 0, "admin_classify": 0, "admin_session": 0},
        "classUDPActive": {"public": 0, "admin_classify": 0, "admin_session": 0},
        "workActive": {},
        "blockedTotal": 0, "rejectedTotal": 0,
        "blockedPrefixes": [], "externalBlockSources": [], "endpoints": [],
        "identityEntries": 0, "identityOverflowBuckets": 0,
        "incidentEventsDropped": 0, "reasonCounts": {}, "recentDecisions": [],
        "platformResource": {"kind": "unsupported", "supported": false, "current": 0, "publicEmergency": false, "lifelineEmergency": false},
        "processPressure": {"kind": "unsupported", "supported": false, "cpuPercent": 0, "memoryPercent": 0, "publicEmergency": false, "lifelineEmergency": false}
    }}))
}
pub async fn ingress_blocks(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let ip = b.get("ip").or_else(|| b.get("IP")).and_then(|v| v.as_str()).unwrap_or("").to_string();
        if ip.is_empty() { return fail("missing ip"); }
        let entry = json!({"id": random_key(12), "ip": ip, "reason": b.get("reason").cloned().unwrap_or(json!("manual")), "createdAt": now_unix()});
        let e = entry.clone();
        let _ = state.config.update(move |root| {
            if let Some(o) = root.pointer_mut("/ingress").and_then(|v| v.as_object_mut()) {
                let arr = o.entry("blocks").or_insert_with(|| json!([])).as_array_mut();
                if let Some(arr) = arr { arr.push(e); }
            }
            Ok(())
        }).await;
        return json_resp(json!({"ret": 0, "block": entry}));
    }
    let blocks = list_section(&state, "ingress", "blocks").await;
    json_resp(json!({"ret": 0, "blocks": blocks, "list": blocks}))
}
pub async fn ingress_unblock(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let ip = b.get("ip").or_else(|| b.get("IP")).or_else(|| b.get("id")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let ip_c = ip.clone();
    let _ = state.config.update(move |root| {
        if let Some(arr) = root.pointer_mut("/ingress/blocks").and_then(|v| v.as_array_mut()) {
            arr.retain(|x| x.get("ip").and_then(|v| v.as_str()) != Some(ip_c.as_str()) && x.get("id").and_then(|v| v.as_str()) != Some(ip_c.as_str()));
        }
        Ok(())
    }).await;
    json_resp(json!({"ret": 0}))
}
pub async fn ingress_connections() -> Response {
    json_resp(json!({"ret": 0, "list": [], "connections": []}))
}
pub async fn ingress_close() -> Response {
    json_resp(json!({"ret": 0, "closed": 0}))
}
pub async fn ingress_history(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "ingress", "history").await;
    json_resp(json!({"ret": 0, "list": list, "history": list}))
}
pub async fn ingress_history_clear(State(state): State<Arc<AppState>>) -> Response {
    let _ = save_section_field(state, "ingress", "history", json!([])).await;
    json_resp(json!({"ret": 0}))
}
pub async fn ingress_udp_sessions() -> Response {
    json_resp(json!({"ret": 0, "list": [], "sessions": []}))
}

// ---------------- NATIVEPASSKEY ----------------
pub async fn nativepasskey_state(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let config = cfg.value.pointer("/nativepasskey/config").cloned().unwrap_or_else(|| json!({}));
    let entries = cfg.value.pointer("/nativepasskey/entries").cloned().unwrap_or_else(|| json!([]));
    let users = cfg.value.pointer("/nativepasskey/users").cloned().unwrap_or_else(|| json!([]));
    json_resp(json!({
        "ret": 0,
        "running": true,
        "bridgeError": "NativePasskeyBridgeNotSelected",
        "config": config,
        "configError": "",
        "entryAvailable": entries,
        "enrollmentLinks": [],
        "importedRPProfiles": [],
        "users": users,
        "limits": {
            "rpProfiles": 64, "originsPerProfile": 64, "localUsers": 4096,
            "credentialsPerUser": 64, "profileNameCharacters": 253, "displayNameCharacters": 256,
            "rpIdBytes": 253, "originBytes": 2048, "usernameCharacters": 128,
            "emailBytes": 320, "avatarBytes": 262144, "remarkCharacters": 2048,
            "twoFAKeyBytes": 512, "credentialNameCharacters": 128
        }
    }))
}
pub async fn nativepasskey_config(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let conf = b.get("config").cloned().unwrap_or(b);
        let res = state.config.update(move |root| {
            if let Some(o) = root.pointer_mut("/nativepasskey").and_then(|v| v.as_object_mut()) {
                o.insert("config".into(), conf);
            }
            Ok(())
        }).await;
        return match res { Ok(_) => json_resp(json!({"ret": 0})), Err(e) => fail(format!("{e:#}")) };
    }
    let cfg = state.config.snapshot();
    let conf = cfg.value.pointer("/nativepasskey/config").cloned().unwrap_or_else(|| json!({}));
    json_resp(json!({"ret": 0, "config": conf}))
}
pub async fn nativepasskey_entries(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "nativepasskey", "entries").await;
    json_resp(json!({"ret": 0, "list": list, "entries": list}))
}
pub async fn nativepasskey_users(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "nativepasskey", "users").await;
    json_resp(json!({"ret": 0, "list": list, "users": list}))
}
pub async fn nativepasskey_upsert(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let list_key = if uri.path().contains("entries") || uri.path().ends_with("/domains") { "entries" } else { "users" };
    let segs: Vec<&str> = uri.path().split('/').collect();
    let path_key = segs.iter().position(|s| *s == "users" || *s == "entries").and_then(|i| segs.get(i + 1)).filter(|s| !s.is_empty()).map(|s| s.to_string());
    upsert_section(state, "nativepasskey", list_key, path_key, body, "nativepasskey").await
}
pub async fn nativepasskey_delete(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let list_key = if uri.path().contains("users") || uri.path().contains("enrollment-links") { "users" } else { "entries" };
    let path_key = uri
        .path()
        .split('/')
        .filter(|s| !s.is_empty())
        .last()
        .filter(|s| !matches!(*s, "users" | "entries" | "enrollment-links" | "nativepasskey" | "api" | "lucky"))
        .map(|s| s.to_string());
    delete_section(state, "nativepasskey", list_key, path_key, &uri, &body, "nativepasskey").await
}
pub async fn nativepasskey_export() -> Response {
    json_resp(json!({"ret": 0, "entries": [], "users": [], "preview": {}}))
}
pub async fn passkey_bridge() -> Response {
    json_resp(json!({"ret": 0, "available": false, "selected": false, "modulePresent": false}))
}

// ---------------- LUCKYID ----------------
pub async fn luckyid_state(State(state): State<Arc<AppState>>, method: Method, body: Bytes) -> Response {
    if method == Method::POST || method == Method::PUT || !body.is_empty() {
        if !body.is_empty() {
            let b = parse_body(&body);
            let conf = b.get("config").cloned().unwrap_or(b);
            let res = state.config.update(move |root| {
                if let Some(o) = root.pointer_mut("/luckyid").and_then(|v| v.as_object_mut()) {
                    o.insert("config".into(), conf);
                }
                Ok(())
            }).await;
            return match res { Ok(_) => json_resp(json!({"ret": 0})), Err(e) => fail(format!("{e:#}")) };
        }
    }
    let cfg = state.config.snapshot();
    let conf = cfg.value.pointer("/luckyid/config").cloned().unwrap_or_else(|| json!({}));
    json_resp(json!({"ret": 0, "config": conf, "enabled": false, "state": "disabled"}))
}
pub async fn luckyid_bans(State(state): State<Arc<AppState>>, method: Method) -> Response {
    if method == Method::DELETE {
        state.auth.login_bans.clear();
    }
    let list: Vec<Value> = state.auth.login_bans.iter().map(|e| json!({"ip": e.key(), "until": e.value().to_rfc3339()})).collect();
    json_resp(json!({"ret": 0, "list": list}))
}

// ---------------- DOCKER ----------------
fn docker_socket(state: &Arc<AppState>) -> String {
    state
        .config
        .snapshot()
        .value
        .pointer("/docker/config/socket")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/var/run/docker.sock".to_string())
}

fn docker_unavailable_with(error: impl Into<String>) -> Value {
    let error = error.into();
    json!({
        "ret": 0,
        "available": false,
        "connected": false,
        "error": error,
        "containers": [],
        "list": [],
        "images": [],
        "networks": [],
        "volumes": [],
        "summary": {
            "containers": {"total": 0, "running": 0, "stopped": 0, "paused": 0},
            "images": {"total": 0, "used": 0, "updates": 0},
            "compose": {"total": 0, "running": 0, "stopped": 0, "partial": 0},
            "networks": {"total": 0},
            "volumes": {"total": 0},
            "tasks": {"total": 0, "running": 0},
            "errors": {}
        }
    })
}

async fn docker_http(state: &Arc<AppState>, method: Method, path: &str, body: Option<Value>) -> Result<(u16, Vec<u8>), String> {
    let socket = docker_socket(state);
    let connect = tokio::time::timeout(std::time::Duration::from_secs(3), tokio::net::UnixStream::connect(&socket))
        .await
        .map_err(|_| format!("docker socket connect timeout: {socket}"))?
        .map_err(|e| format!("docker socket {socket}: {e}"))?;
    let io = hyper_util::rt::TokioIo::new(connect);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| format!("docker http handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let payload = body.map(|v| Bytes::from(v.to_string())).unwrap_or_default();
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header(hyper::header::HOST, "localhost")
        .header(hyper::header::CONNECTION, "close");
    if !payload.is_empty() {
        builder = builder.header(hyper::header::CONTENT_TYPE, "application/json");
    }
    let req = builder
        .body(Full::new(payload))
        .map_err(|e| format!("docker request build: {e}"))?;
    let resp = tokio::time::timeout(std::time::Duration::from_secs(20), sender.send_request(req))
        .await
        .map_err(|_| "docker request timeout".to_string())?
        .map_err(|e| format!("docker request: {e}"))?;
    let status = resp.status().as_u16();
    let collected = tokio::time::timeout(std::time::Duration::from_secs(20), resp.into_body().collect())
        .await
        .map_err(|_| "docker response timeout".to_string())?
        .map_err(|e| format!("docker response body: {e}"))?;
    Ok((status, collected.to_bytes().to_vec()))
}

fn docker_json_body(status: u16, bytes: &[u8]) -> Result<Value, String> {
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    match serde_json::from_slice::<Value>(bytes) {
        Ok(v) => {
            if status >= 400 {
                let msg = v.get("message").and_then(|x| x.as_str()).unwrap_or("docker api error").to_string();
                Err(format!("{msg} (HTTP {status})"))
            } else {
                Ok(v)
            }
        }
        Err(_) => {
            let text = String::from_utf8_lossy(bytes).to_string();
            if status >= 400 {
                Err(format!("{text} (HTTP {status})"))
            } else {
                Ok(json!({"raw": text}))
            }
        }
    }
}

fn docker_enc(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

fn docker_decode_logs(bytes: &[u8]) -> String {
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0usize;
    let mut framed = 0usize;
    while i + 8 <= bytes.len() {
        let stream = bytes[i];
        let l = u32::from_be_bytes([bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]]) as usize;
        if stream <= 2 && bytes[i + 1] == 0 && bytes[i + 2] == 0 && bytes[i + 3] == 0 && i + 8 + l <= bytes.len() {
            out.extend_from_slice(&bytes[i + 8..i + 8 + l]);
            i += 8 + l;
            framed += 1;
        } else {
            break;
        }
    }
    if framed > 0 && i == bytes.len() {
        String::from_utf8_lossy(&out).to_string()
    } else {
        String::from_utf8_lossy(bytes).to_string()
    }
}

fn docker_container_view(mut c: Value) -> Value {
    if let Some(o) = c.as_object_mut() {
        let id = o.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let name = o
            .get("Names")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim_start_matches('/')
            .to_string();
        o.insert("name".into(), json!(name));
        o.insert("shortId".into(), json!(id.chars().take(12).collect::<String>()));
        if let Some(labels) = o.get("Labels").and_then(|v| v.as_object()) {
            let project = labels
                .get("com.docker.compose.project")
                .or_else(|| labels.get("io.podman.compose.project"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let service = labels
                .get("com.docker.compose.service")
                .or_else(|| labels.get("io.podman.compose.service"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            o.insert("compose_project".into(), json!(project));
            o.insert("compose_service".into(), json!(service));
        } else {
            o.insert("compose_project".into(), json!(""));
            o.insert("compose_service".into(), json!(""));
        }
    }
    c
}

fn docker_config_map(cfg: &RootConfig) -> Map<String, Value> {
    let mut m = cfg
        .value
        .pointer("/docker/config")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    m.entry("socket".to_string()).or_insert_with(|| json!("/var/run/docker.sock"));
    m.entry("center_only".to_string()).or_insert_with(|| json!(false));
    m.entry("quick_access_host".to_string()).or_insert_with(|| json!(""));
    m.entry("container_view_mode".to_string()).or_insert_with(|| json!("compose"));
    m.entry("container_show_stopped".to_string()).or_insert_with(|| json!(true));
    m.entry("container_selected_custom_group".to_string()).or_insert_with(|| json!("__all__"));
    m.entry("compose_discover_path".to_string()).or_insert_with(|| json!(""));
    m.entry("work_data_path".to_string()).or_insert_with(|| json!(""));
    m.entry("temp_operation_path".to_string()).or_insert_with(|| json!(""));
    m.entry("registry_mirrors".to_string()).or_insert_with(|| json!([]));
    m.entry("volume_backup_path".to_string()).or_insert_with(|| json!(""));
    m.entry("volume_backup_default_max".to_string()).or_insert_with(|| json!(5));
    m.entry("volume_backup_max_per_volume".to_string()).or_insert_with(|| json!({}));
    m.entry("volume_backup_stop_containers".to_string()).or_insert_with(|| json!(false));
    m.entry("volume_backup_stop_containers_per_volume".to_string()).or_insert_with(|| json!({}));
    m.entry("compose_backup_path".to_string()).or_insert_with(|| json!(""));
    m.entry("compose_backup_default_max".to_string()).or_insert_with(|| json!(5));
    m.entry("compose_backup_max_per_project".to_string()).or_insert_with(|| json!({}));
    m
}

async fn docker_runtime_probe(state: &Arc<AppState>) -> Result<(), String> {
    match docker_http(state, Method::GET, "/version", None).await {
        Ok((status, bytes)) if status < 400 => {
            let _ = docker_json_body(status, &bytes)?;
            Ok(())
        }
        Ok((status, bytes)) => Err(format!("docker runtime HTTP {status}: {}", String::from_utf8_lossy(&bytes))),
        Err(e) => Err(e),
    }
}

fn docker_groups_from_config(cfg: &RootConfig) -> Vec<Value> {
    cfg.value
        .pointer("/docker/groups")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|g| {
            if let Some(name) = g.as_str() {
                if name.is_empty() {
                    return None;
                }
                return Some(json!({"key": name, "name": name}));
            }
            let key = g
                .get("key")
                .or_else(|| g.get("Key"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let name = g
                .get("name")
                .or_else(|| g.get("Name"))
                .and_then(|v| v.as_str())
                .unwrap_or(key);
            if key.is_empty() {
                None
            } else {
                Some(json!({"key": key, "name": name}))
            }
        })
        .collect()
}

fn docker_container_group_map(cfg: &RootConfig) -> Map<String, Value> {
    cfg.value
        .pointer("/docker/container_groups")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default()
}

fn docker_sort_config_from_config(cfg: &RootConfig) -> Value {
    let sort = cfg
        .value
        .pointer("/docker/sort")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let arr = |key: &str| sort.get(key).cloned().unwrap_or_else(|| json!([]));
    let obj = |key: &str| sort.get(key).cloned().unwrap_or_else(|| json!({}));
    json!({
        "flat_order": arr("flat_order"),
        "compose_group_order": arr("compose_group_order"),
        "compose_container_orders": obj("compose_container_orders"),
        "custom_group_order": arr("custom_group_order"),
        "custom_container_orders": obj("custom_container_orders")
    })
}

fn docker_collapsed_states(cfg: &RootConfig) -> Map<String, Value> {
    cfg.value
        .pointer("/docker/collapsed_states")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default()
}

async fn docker_update_docker_field<F>(state: &Arc<AppState>, f: F) -> Result<(), String>
where
    F: FnOnce(&mut Map<String, Value>) + Send + 'static,
{
    state
        .config
        .update(move |root| {
            let root_o = root.as_object_mut().ok_or_else(|| anyhow::anyhow!("bad root"))?;
            let docker = root_o.entry("docker").or_insert_with(|| json!({}));
            let docker_o = docker.as_object_mut().ok_or_else(|| anyhow::anyhow!("bad docker"))?;
            f(docker_o);
            Ok(())
        })
        .await
        .map_err(|e| format!("{e:#}"))
        .map(|_| ())
}

async fn docker_update_config_merged<F>(state: &Arc<AppState>, f: F) -> Result<(), String>
where
    F: FnOnce(&mut Map<String, Value>) + Send + 'static,
{
    state
        .config
        .update(move |root| {
            let root_o = root.as_object_mut().ok_or_else(|| anyhow::anyhow!("bad root"))?;
            let docker = root_o.entry("docker").or_insert_with(|| json!({}));
            let docker_o = docker.as_object_mut().ok_or_else(|| anyhow::anyhow!("bad docker"))?;
            let current = docker_o
                .get("config")
                .and_then(|v| v.as_object())
                .cloned()
                .unwrap_or_default();
            let mut current = current;
            current.entry("socket".to_string()).or_insert_with(|| json!("/var/run/docker.sock"));
            f(&mut current);
            docker_o.insert("config".to_string(), Value::Object(current));
            Ok(())
        })
        .await
        .map_err(|e| format!("{e:#}"))
        .map(|_| ())
}

fn docker_edit_results() -> &'static Mutex<HashMap<String, Value>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Value>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn docker_rollback_old(state: &Arc<AppState>, old_id: &str, old_name: &str, old_running: bool, old_paused: bool) {
    let _ = docker_http(state, Method::POST, &format!("/containers/{}/rename?name={}", docker_enc(old_id), docker_enc(old_name)), None).await;
    if old_paused {
        let _ = docker_http(state, Method::POST, &format!("/containers/{}/unpause", docker_enc(old_id)), Some(json!({}))).await;
    }
    if old_running {
        let _ = docker_http(state, Method::POST, &format!("/containers/{}/start", docker_enc(old_id)), Some(json!({}))).await;
    }
}

async fn docker_inspect_container(state: &Arc<AppState>, key: &str) -> Result<Value, String> {
    let path = format!("/containers/{}/json", docker_enc(key));
    docker_http(state, Method::GET, &path, None)
        .await
        .and_then(|(s, b)| docker_json_body(s, &b))
}

async fn docker_edit_container(state: &Arc<AppState>, key: &str, body: &Bytes) -> Value {
    let req = parse_body(body);
    let request_key = req
        .get("request_key")
        .or_else(|| req.get("requestKey"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if !request_key.is_empty() {
        if let Some(cached) = docker_edit_results().lock().get(&request_key).cloned() {
            return cached;
        }
    }
    let old = match docker_inspect_container(state, key).await {
        Ok(v) => v,
        Err(e) => return json!({"ret": 1, "msg": e, "key": key}),
    };
    let old_id = old.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if old_id.is_empty() {
        return json!({"ret": 1, "msg": "container id is empty", "key": key});
    }
    let old_name = old
        .get("Name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim_start_matches('/')
        .to_string();
    let old_name = if old_name.is_empty() { old_id.chars().take(12).collect() } else { old_name };
    let old_running = old
        .pointer("/State/Running")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let old_paused = old
        .pointer("/State/Paused")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let old_labels = old
        .pointer("/Config/Labels")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let is_compose = old_labels.contains_key("com.docker.compose.project")
        || old_labels.contains_key("io.podman.compose.project");
    let acknowledge = req
        .get("acknowledge_compose_drift")
        .or_else(|| req.get("acknowledgeComposeDrift"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if is_compose && !acknowledge {
        let resp = json!({
            "ret": 1,
            "code": "compose_drift_unacknowledged",
            "msg": "compose-managed container change requires acknowledge_compose_drift"
        });
        return resp;
    }
    let new_name_raw = req
        .get("name")
        .or_else(|| req.get("Name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let new_name = if new_name_raw.is_empty() { old_name.clone() } else { new_name_raw };
    let config = match req.get("config").or_else(|| req.get("Config")).and_then(|v| v.as_object()).cloned() {
        Some(c) => c,
        None => return json!({"ret": 1, "msg": "missing container config"}),
    };
    let host_config = req
        .get("hostConfig")
        .or_else(|| req.get("HostConfig"))
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let auto_start = req
        .get("auto_start")
        .or_else(|| req.get("autoStart"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let remove_old = req
        .get("remove_old")
        .or_else(|| req.get("removeOld"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let old_image = old
        .pointer("/Config/Image")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut create_payload = config;
    if !create_payload.contains_key("Image") || create_payload.get("Image").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
        create_payload.insert("Image".to_string(), json!(old_image));
    }
    if create_payload.get("Image").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
        return json!({"ret": 1, "msg": "container image is required"});
    }
    // "换底层镜像": if the requested image is not present locally, pull it before we
    // touch the existing container, so a failed pull leaves the old container intact.
    let target_image = create_payload.get("Image").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if !target_image.is_empty() && target_image != old_image {
        if docker_inspect_image(state, &target_image).await.is_none() {
            let (repo, tag) = docker_split_image_tag(&target_image);
            let pull_tag = tag.unwrap_or_else(|| "latest".to_string());
            if let Err(e) = docker_pull_stream(state, &repo, Some(pull_tag.as_str())).await {
                return json!({
                    "ret": 1,
                    "code": "image_pull_failed",
                    "msg": format!("pull image {target_image} failed: {e}"),
                    "key": key
                });
            }
        }
    }
    let new_network_mode = host_config
        .get("NetworkMode")
        .and_then(|v| v.as_str())
        .unwrap_or("bridge")
        .to_string();
    let old_network_mode = old
        .pointer("/HostConfig/NetworkMode")
        .and_then(|v| v.as_str())
        .unwrap_or("bridge")
        .to_string();
    let mut create_payload = Value::Object(create_payload);
    if let Some(o) = create_payload.as_object_mut() {
        o.insert("HostConfig".to_string(), Value::Object(host_config));
        // Preserve explicit endpoint configuration for user defined networks when
        // the network mode is unchanged. Without this, static IPs and aliases are lost
        // on recreate.
        if !matches!(new_network_mode.as_str(), "host" | "none")
            && !new_network_mode.starts_with("container:")
        {
            let mut endpoints = Map::new();
            if let Some(nets) = old.pointer("/NetworkSettings/Networks").and_then(|v| v.as_object()) {
                for (net_name, net) in nets {
                    // Never copy the implicit default bridge; keep user-defined networks when the
                    // mode is unchanged or when Docker normalised NetworkMode (e.g. "bridge") while
                    // the container was attached through NetworkingConfig.EndpointsConfig.
                    if matches!(net_name.as_str(), "bridge" | "host" | "none") {
                        continue;
                    }
                    let keep = old_network_mode == new_network_mode
                        || matches!(new_network_mode.as_str(), "bridge" | "default")
                        || new_network_mode == *net_name;
                    if !keep {
                        continue;
                    }
                    let mut ep = Map::new();
                    if let Some(ipam) = net.get("IPAMConfig") {
                        if ipam.is_object() {
                            ep.insert("IPAMConfig".to_string(), ipam.clone());
                        }
                    }
                    if let Some(aliases) = net.get("Aliases").and_then(|v| v.as_array()) {
                        let filtered: Vec<Value> = aliases
                            .iter()
                            .filter(|a| {
                                let s = a.as_str().unwrap_or("");
                                !s.is_empty()
                                    && !old_id.starts_with(s)
                                    && !s.starts_with(old_id.chars().take(12).collect::<String>().as_str())
                                    && s != old_name
                            })
                            .cloned()
                            .collect();
                        if !filtered.is_empty() {
                            ep.insert("Aliases".to_string(), Value::Array(filtered));
                        }
                    }
                    if let Some(v) = net.get("Links") {
                        if v.as_array().map(|a| !a.is_empty()).unwrap_or(false) {
                            ep.insert("Links".to_string(), v.clone());
                        }
                    }
                    if let Some(v) = net.get("DriverOpts") {
                        if v.as_object().map(|o| !o.is_empty()).unwrap_or(false) {
                            ep.insert("DriverOpts".to_string(), v.clone());
                        }
                    }
                    if let Some(v) = net.get("GwPriority") {
                        if !v.is_null() {
                            ep.insert("GwPriority".to_string(), v.clone());
                        }
                    }
                    endpoints.insert(net_name.clone(), Value::Object(ep));
                }
            }
            if !endpoints.is_empty() {
                o.insert("NetworkingConfig".to_string(), json!({"EndpointsConfig": endpoints}));
            }
        }
    }
    let temp_name = format!("lucky-edit-old-{}-{}", old_id.chars().take(12).collect::<String>(), random_key(8));
    // Rename the old container first so the target name is free and rollback is clean.
    let rename_path = format!("/containers/{}/rename?name={}", docker_enc(&old_id), docker_enc(&temp_name));
    match docker_http(state, Method::POST, &rename_path, None).await {
        Ok((status, bytes)) if (200..300).contains(&status) => {}
        Ok((status, bytes)) => {
            return json!({"ret": 1, "msg": format!("docker rename old HTTP {status}: {}", String::from_utf8_lossy(&bytes)), "key": key});
        }
        Err(e) => return json!({"ret": 1, "msg": e, "key": key}),
    }
    if old_paused {
        match docker_http(state, Method::POST, &format!("/containers/{}/unpause", docker_enc(&old_id)), Some(json!({}))).await {
            Ok((status, _)) if (200..300).contains(&status) => {}
            Ok((status, bytes)) => {
                docker_rollback_old(state, &old_id, &old_name, old_running, old_paused).await;
                return json!({"ret": 1, "msg": format!("docker unpause old HTTP {status}: {}", String::from_utf8_lossy(&bytes)), "key": key});
            }
            Err(e) => {
                docker_rollback_old(state, &old_id, &old_name, old_running, old_paused).await;
                return json!({"ret": 1, "msg": e, "key": key});
            }
        }
    }
    if old_running {
        let stop_path = format!("/containers/{}/stop?t=10", docker_enc(&old_id));
        match docker_http(state, Method::POST, &stop_path, Some(json!({}))).await {
            Ok((status, _)) if (200..300).contains(&status) || status == 304 => {}
            Ok((status, bytes)) => {
                docker_rollback_old(state, &old_id, &old_name, old_running, old_paused).await;
                return json!({"ret": 1, "msg": format!("docker stop old HTTP {status}: {}", String::from_utf8_lossy(&bytes)), "key": key});
            }
            Err(e) => {
                docker_rollback_old(state, &old_id, &old_name, old_running, old_paused).await;
                return json!({"ret": 1, "msg": e, "key": key});
            }
        }
    }
    let create_path = format!("/containers/create?name={}", docker_enc(&new_name));
    let created = match docker_http(state, Method::POST, &create_path, Some(create_payload)).await {
        Ok((status, bytes)) if (200..300).contains(&status) => docker_json_body(status, &bytes),
        Ok((status, bytes)) => Err(format!("docker create HTTP {status}: {}", String::from_utf8_lossy(&bytes))),
        Err(e) => Err(e),
    };
    let created = match created {
        Ok(v) => v,
        Err(e) => {
            docker_rollback_old(state, &old_id, &old_name, old_running, old_paused).await;
            return json!({"ret": 1, "msg": e, "key": key});
        }
    };
    let new_id = created.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if new_id.is_empty() {
        docker_rollback_old(state, &old_id, &old_name, old_running, old_paused).await;
        return json!({"ret": 1, "msg": "docker create returned no container id", "key": key});
    }
    let should_start = old_running || auto_start;
    let mut warnings: Vec<String> = created
        .get("Warnings")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    if should_start {
        let start_path = format!("/containers/{}/start", docker_enc(&new_id));
        match docker_http(state, Method::POST, &start_path, Some(json!({}))).await {
            Ok((status, _)) if (200..300).contains(&status) || status == 304 => {}
            Ok((status, bytes)) => {
                let _ = docker_http(state, Method::DELETE, &format!("/containers/{}?force=true&v=0", docker_enc(&new_id)), None).await;
                docker_rollback_old(state, &old_id, &old_name, old_running, old_paused).await;
                return json!({"ret": 1, "msg": format!("docker start new HTTP {status}: {}", String::from_utf8_lossy(&bytes)), "key": key, "new_container_id": new_id});
            }
            Err(e) => {
                let _ = docker_http(state, Method::DELETE, &format!("/containers/{}?force=true&v=0", docker_enc(&new_id)), None).await;
                docker_rollback_old(state, &old_id, &old_name, old_running, old_paused).await;
                return json!({"ret": 1, "msg": e, "key": key, "new_container_id": new_id});
            }
        }
    }
    let mut cleanup_errors: Vec<String> = Vec::new();
    if remove_old {
        let del_path = format!("/containers/{}?force=true&v=0", docker_enc(&old_id));
        match docker_http(state, Method::DELETE, &del_path, None).await {
            Ok((status, _)) if (200..300).contains(&status) || status == 404 => {}
            Ok((status, bytes)) => cleanup_errors.push(format!("docker remove old HTTP {status}: {}", String::from_utf8_lossy(&bytes))),
            Err(e) => cleanup_errors.push(e),
        }
    }
    let cleanup_pending = !cleanup_errors.is_empty();
    let status_text = if cleanup_pending {
        "success_with_warnings"
    } else if !warnings.is_empty() {
        "success_with_warnings"
    } else {
        "success"
    };
    let mut resp = json!({
        "ret": 0,
        "status": status_text,
        "container_id": new_id,
        "id": new_id,
        "name": new_name,
        "old_container_id": old_id,
        "old_name": old_name,
        "warnings": warnings,
        "cleanup": {
            "status": if cleanup_pending { "pending" } else { "completed" },
            "pending_old_container_ids": if cleanup_pending { json!([old_id]) } else { json!([]) },
            "errors": cleanup_errors
        }
    });
    if let Some(w) = created.get("Warnings") {
        if w.as_array().map(|a| !a.is_empty()).unwrap_or(false) {
            resp["warnings"] = w.clone();
        }
    }
    if !request_key.is_empty() {
        docker_edit_results().lock().insert(request_key, resp.clone());
    }
    resp
}

pub async fn docker_config(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let incoming = if let Some(c) = b.get("config").and_then(|v| v.as_object()) {
            c.clone()
        } else if let Some(o) = b.as_object() {
            o.clone()
        } else {
            Map::new()
        };
        let res = docker_update_config_merged(&state, move |current| {
            for (k, v) in incoming {
                if k == "runtime" {
                    continue;
                }
                current.insert(k, v);
            }
        }).await;
        if let Err(e) = res {
            return fail(format!("save failed: {e}"));
        }
    }
    let cfg = state.config.snapshot();
    let mut conf = Value::Object(docker_config_map(&cfg));
    if let Some(o) = conf.as_object_mut() {
        let root = state.data_dir.join("docker-data");
        let default_paths = [
            ("work_data_path", root.join("work")),
            ("temp_operation_path", root.join("tmp")),
            ("volume_backup_path", root.join("backups").join("volumes")),
            ("compose_backup_path", root.join("backups").join("compose")),
        ];
        for (k, p) in default_paths {
            let empty = o.get(k).and_then(|v| v.as_str()).map(|s| s.trim().is_empty()).unwrap_or(true);
            if empty {
                o.insert(k.to_string(), json!(p.to_string_lossy()));
            }
        }
        o.entry("volume_backup_default_max".to_string()).or_insert_with(|| json!(5));
        o.entry("compose_backup_default_max".to_string()).or_insert_with(|| json!(5));
        o.entry("volume_backup_stop_containers".to_string()).or_insert_with(|| json!(false));
        o.entry("compose_discover_path".to_string()).or_insert_with(|| json!(""));
    }
    let probe = docker_runtime_probe(&state).await;
    let available = probe.is_ok();
    let runtime = match probe {
        Ok(_) => json!({"engine_available": true, "engine_error": ""}),
        Err(e) => json!({"engine_available": false, "engine_error": e}),
    };
    if let Some(o) = conf.as_object_mut() {
        o.insert("runtime".into(), runtime);
    }
    json_resp(json!({"ret": 0, "config": conf, "socket": docker_socket(&state), "available": available}))
}
pub async fn docker_summary(State(state): State<Arc<AppState>>) -> Response {
    let containers = match docker_http(&state, Method::GET, "/containers/json?all=1", None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => v,
        Err(e) => return json_resp(docker_unavailable_with(e)),
    };
    let images = docker_http(&state, Method::GET, "/images/json", None).await.and_then(|(s, b)| docker_json_body(s, &b)).unwrap_or_else(|_| json!([]));
    let networks = docker_http(&state, Method::GET, "/networks", None).await.and_then(|(s, b)| docker_json_body(s, &b)).unwrap_or_else(|_| json!([]));
    let volumes = docker_http(&state, Method::GET, "/volumes", None).await.and_then(|(s, b)| docker_json_body(s, &b)).unwrap_or_else(|_| json!({"Volumes": []}));
    let cont_arr = containers.as_array().cloned().unwrap_or_default();
    let running = cont_arr.iter().filter(|c| c.get("State").and_then(|v| v.as_str()) == Some("running")).count();
    let paused = cont_arr.iter().filter(|c| c.get("State").and_then(|v| v.as_str()) == Some("paused")).count();
    let total = cont_arr.len();
    let img_count = images.as_array().map(|a| a.len()).unwrap_or(0);
    let net_count = networks.as_array().map(|a| a.len()).unwrap_or(0);
    let vol_count = volumes.get("Volumes").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
    let mut compose_projects: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut compose_running: std::collections::HashSet<String> = std::collections::HashSet::new();
    for c in &cont_arr {
        let project = c.pointer("/Labels/com.docker.compose.project").and_then(|v| v.as_str()).unwrap_or("");
        if !project.is_empty() {
            compose_projects.insert(project.to_string());
            if c.get("State").and_then(|v| v.as_str()) == Some("running") {
                compose_running.insert(project.to_string());
            }
        }
    }
    let compose_total = compose_projects.len();
    let compose_running_count = compose_running.len();
    json_resp(json!({
        "ret": 0,
        "available": true,
        "connected": true,
        "socket": docker_socket(&state),
        "containers": total,
        "running": running,
        "stopped": total.saturating_sub(running),
        "images": img_count,
        "networks": net_count,
        "volumes": vol_count,
        "summary": {
            "containers": {"total": total, "running": running, "stopped": total.saturating_sub(running), "paused": paused},
            "images": {"total": img_count, "used": 0, "updates": 0},
            "compose": {"total": compose_total, "running": compose_running_count, "stopped": compose_total.saturating_sub(compose_running_count), "partial": 0},
            "networks": {"total": net_count},
            "volumes": {"total": vol_count},
            "tasks": {"total": 0, "running": 0},
            "errors": {}
        }
    }))
}
pub async fn docker_info(State(state): State<Arc<AppState>>) -> Response {
    let info = docker_http(&state, Method::GET, "/info", None).await.and_then(|(s, b)| docker_json_body(s, &b));
    let version = docker_http(&state, Method::GET, "/version", None).await.and_then(|(s, b)| docker_json_body(s, &b));
    match (info, version) {
        (Ok(info), Ok(version)) => json_resp(json!({"ret": 0, "available": true, "connected": true, "info": info, "version": version})),
        (Err(e), _) | (_, Err(e)) => json_resp(json!({"ret": 0, "available": false, "connected": false, "error": e, "info": {}, "version": {}})),
    }
}
pub async fn docker_disk_usage(State(state): State<Arc<AppState>>) -> Response {
    match docker_http(&state, Method::GET, "/system/df", None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(mut v) => {
            if let Some(o) = v.as_object_mut() {
                o.insert("ret".into(), json!(0));
                o.insert("available".into(), json!(true));
            }
            json_resp(v)
        }
        Err(e) => json_resp(json!({"ret": 0, "available": false, "error": e, "LayersSize": 0, "Images": [], "Containers": [], "Volumes": [], "BuildCache": []})),
    }
}
pub async fn docker_containers(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let all = q(&uri, "all")
        .map(|v| !matches!(v.as_str(), "false" | "0" | "no"))
        .unwrap_or(true);
    let include_network_mode = q(&uri, "includeNetworkMode")
        .map(|v| matches!(v.as_str(), "true" | "1" | "yes"))
        .unwrap_or(false);
    let path = if all { "/containers/json?all=1" } else { "/containers/json?all=0" };
    match docker_http(&state, Method::GET, path, None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => {
            let mut list: Vec<Value> = v.as_array().cloned().unwrap_or_default().into_iter().map(docker_container_view).collect();
            if include_network_mode {
                for c in list.iter_mut() {
                    let id = c.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    if id.is_empty() {
                        continue;
                    }
                    if let Ok(inspect) = docker_inspect_container(&state, &id).await {
                        let mode = inspect
                            .pointer("/HostConfig/NetworkMode")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        if let Some(o) = c.as_object_mut() {
                            o.insert("network_mode".into(), json!(mode));
                        }
                    }
                }
            }
            json_resp(json!({"ret": 0, "available": true, "connected": true, "containers": list, "list": list}))
        }
        Err(e) => json_resp(docker_unavailable_with(e)),
    }
}
pub async fn docker_container_create(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let config = b.get("config").cloned().unwrap_or_else(|| b.clone());
    let host_config = b
        .get("hostConfig")
        .or_else(|| b.get("HostConfig"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !config.is_object() {
        return fail("invalid container config");
    }
    let name = b
        .get("name")
        .or_else(|| b.get("Name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let mut payload = config;
    if let Some(o) = payload.as_object_mut() {
        if !o.contains_key("HostConfig") {
            o.insert("HostConfig".into(), host_config);
        }
        if let Some(net) = b.get("networkingConfig") {
            if net.as_object().map(|n| !n.is_empty()).unwrap_or(false) {
                o.insert("NetworkingConfig".into(), net.clone());
            }
        }
    }
    let path = if name.is_empty() {
        "/containers/create".to_string()
    } else {
        format!("/containers/create?name={}", docker_enc(&name))
    };
    match docker_http(&state, Method::POST, &path, Some(payload)).await {
        Ok((status, bytes)) if (200..300).contains(&status) => match docker_json_body(status, &bytes) {
            Ok(v) => {
                let id = v.get("Id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                json_resp(json!({"ret": 0, "container_id": id, "id": id, "name": name, "warnings": v.get("Warnings").cloned().unwrap_or(json!([]))}))
            }
            Err(e) => json_resp(json!({"ret": 1, "msg": e})),
        },
        Ok((status, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker create HTTP {status}: {}", String::from_utf8_lossy(&bytes))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}
pub async fn docker_stats_cached(State(state): State<Arc<AppState>>) -> Response {
    let v = match docker_http(&state, Method::GET, "/containers/json?all=1", None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => v,
        Err(e) => return json_resp(docker_unavailable_with(e)),
    };
    let raw_list = v.as_array().cloned().unwrap_or_default();
    let list: Vec<Value> = raw_list.clone().into_iter().map(docker_container_view).collect();
    let ids: Vec<String> = raw_list
        .iter()
        .filter(|c| c.get("State").and_then(|x| x.as_str()) == Some("running"))
        .filter_map(|c| c.get("Id").and_then(|x| x.as_str()).map(|s| s.to_string()))
        .collect();
    let futs = ids.iter().map(|id| {
        let st = state.clone();
        let id = id.clone();
        async move {
            let stats = docker_fetch_stats(&st, &id).await;
            (id, stats)
        }
    });
    let results = futures::future::join_all(futs).await;
    let mut data = Map::new();
    for (id, stats) in results {
        if let Some(v) = stats {
            data.insert(id, v);
        }
    }
    let data_val = Value::Object(data);
    json_resp(json!({"ret": 0, "available": true, "data": data_val.clone(), "stats": data_val, "list": list.clone(), "containers": list}))
}

pub async fn docker_container_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    match docker_inspect_container(&state, &key).await {
        Ok(v) => json_resp(json!({"ret": 0, "available": true, "data": {"container": v.clone()}, "container": v.clone(), "info": v})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "key": key})),
    }
}
pub async fn docker_container_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let force = q(&uri, "force").map(|v| !matches!(v.as_str(), "false" | "0" | "no")).unwrap_or(true);
    let remove_volumes = q(&uri, "remove_volumes")
        .or_else(|| q(&uri, "v"))
        .map(|v| matches!(v.as_str(), "true" | "1" | "yes"))
        .unwrap_or(false);
    let path = format!(
        "/containers/{}?force={}&v={}",
        docker_enc(&key),
        if force { "true" } else { "false" },
        if remove_volumes { "1" } else { "0" }
    );
    match docker_http(&state, Method::DELETE, &path, None).await {
        Ok((status, _)) if (200..300).contains(&status) || status == 404 => json_resp(json!({"ret": 0, "action": "remove", "status": status, "key": key})),
        Ok((status, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker remove HTTP {status}: {}", String::from_utf8_lossy(&bytes)), "key": key})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "key": key})),
    }
}
pub async fn docker_container_action(
    State(state): State<Arc<AppState>>,
    Path((key, action)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let id = docker_enc(&key);
    let act = action.to_ascii_lowercase();
    if act == "edit" {
        return json_resp(docker_edit_container(&state, &key, &body).await);
    }
    let result: Result<Value, String> = match act.as_str() {
        "logs" | "log" => {
            let tail = q(&uri, "tail")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(300)
                .min(5000);
            let timestamps = q(&uri, "timestamps")
                .map(|v| !matches!(v.as_str(), "false" | "0" | "no"))
                .unwrap_or(true);
            let path = format!(
                "/containers/{id}/logs?stdout=1&stderr=1&tail={tail}&timestamps={}",
                if timestamps { "1" } else { "0" }
            );
            match docker_http(&state, Method::GET, &path, None).await {
                Ok((status, bytes)) if status < 400 => {
                    let logs = docker_decode_logs(&bytes);
                    Ok(json!({"ret": 0, "logs": logs, "text": logs}))
                }
                Ok((status, bytes)) => Err(format!("docker logs HTTP {status}: {}", String::from_utf8_lossy(&bytes))),
                Err(e) => Err(e),
            }
        }
        "rename" => {
            let b = parse_body(&body);
            let name = b.get("name").or_else(|| b.get("Name")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if name.is_empty() {
                Err("container name is required".to_string())
            } else {
                let path = format!("/containers/{id}/rename?name={}", docker_enc(&name));
                match docker_http(&state, Method::POST, &path, None).await {
                    Ok((status, _)) if (200..300).contains(&status) || status == 204 => Ok(json!({"ret": 0, "action": "rename", "name": name, "status": status})),
                    Ok((status, bytes)) => Err(format!("docker rename HTTP {status}: {}", String::from_utf8_lossy(&bytes))),
                    Err(e) => Err(e),
                }
            }
        }
        "start" | "stop" | "restart" | "kill" | "pause" | "unpause" => {
            let path = if act == "stop" || act == "restart" {
                format!("/containers/{id}/{act}?t=10")
            } else {
                format!("/containers/{id}/{act}")
            };
            match docker_http(&state, Method::POST, &path, Some(json!({}))).await {
                Ok((status, _)) if (200..300).contains(&status) || status == 304 || status == 204 => Ok(json!({"ret": 0, "action": act, "status": status})),
                Ok((status, bytes)) => Err(format!("docker {act} HTTP {status}: {}", String::from_utf8_lossy(&bytes))),
                Err(e) => Err(e),
            }
        }
        "remove" | "delete" | "rm" => {
            let path = format!("/containers/{id}?force=true&v=0");
            match docker_http(&state, Method::DELETE, &path, None).await {
                Ok((status, _)) if (200..300).contains(&status) => Ok(json!({"ret": 0, "action": "remove", "status": status})),
                Ok((status, bytes)) => Err(format!("docker remove HTTP {status}: {}", String::from_utf8_lossy(&bytes))),
                Err(e) => Err(e),
            }
        }
        "inspect" => {
            docker_inspect_container(&state, &key).await.map(|v| json!({"ret": 0, "available": true, "data": {"container": v.clone()}, "container": v.clone(), "info": v}))
        }
        "stats" => {
            match docker_fetch_stats(&state, &key).await {
                Some(v) => Ok(json!({"ret": 0, "data": v})),
                None => Ok(json!({"ret": 0, "data": {}})),
            }
        }
        "processes" => {
            let mut last_err = String::new();
            let mut found: Option<Value> = None;
            for ps_args in ["aux", "w"] {
                let path = format!("/containers/{id}/top?ps_args={ps_args}");
                match docker_http(&state, Method::GET, &path, None).await {
                    Ok((s, b)) if s < 400 => {
                        if let Ok(v) = docker_json_body(s, &b) {
                            found = Some(v);
                            break;
                        }
                    }
                    Ok((s, b)) => last_err = format!("docker top HTTP {s}: {}", String::from_utf8_lossy(&b)),
                    Err(e) => last_err = e,
                }
            }
            match found {
                Some(v) => {
                    let titles = v.get("Titles").cloned().unwrap_or_else(|| json!([]));
                    let procs = v.get("Processes").cloned().unwrap_or_else(|| json!([]));
                    let nested = json!({"Titles": titles.clone(), "Processes": procs.clone()});
                    Ok(json!({"ret": 0, "processes": nested.clone(), "titles": titles, "data": {"processes": nested, "titles": titles}}))
                }
                None => Err(last_err),
            }
        }
        _ => Err(format!("unsupported docker action: {action} (method {method})")),
    };
    match result {
        Ok(v) => json_resp(v),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "action": act, "key": key})),
    }
}

pub async fn docker_nodes_list() -> Response {
    json_resp(json!({
        "ret": 0,
        "capabilities": {
            "workspace_target_binding": true,
            "node_management": true,
            "invitations": true,
            "proxy": true
        },
        "peers": [],
        "nodes": [],
        "center": {
            "node_id": "",
            "endpoint_id": "",
            "name": "本机引擎"
        },
        "identity": {
            "node_id": "",
            "endpoint_id": ""
        },
        "local": {
            "node_id": "",
            "endpoint_id": "",
            "name": "本机引擎",
            "access_host": ""
        }
    }))
}

pub async fn docker_self_container(State(state): State<Arc<AppState>>) -> Response {
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap_or_default()
        .trim()
        .to_string();
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let mut candidates: Vec<String> = Vec::new();
    if !hostname.is_empty() {
        candidates.push(hostname.clone());
    }
    for part in cgroup.split(|c: char| !c.is_ascii_hexdigit()) {
        if part.len() >= 12 && part.len() <= 64 {
            candidates.push(part.to_string());
        }
    }
    let mut found_id = String::new();
    let mut found_name = String::new();
    if let Ok(list) = docker_http(&state, Method::GET, "/containers/json?all=1", None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        if let Some(arr) = list.as_array() {
            for c in arr {
                let id = c.get("Id").and_then(|v| v.as_str()).unwrap_or("");
                let name = c
                    .get("Names")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim_start_matches('/')
                    .to_string();
                if candidates.iter().any(|cand| !cand.is_empty() && (id.starts_with(cand.as_str()) || cand.starts_with(id))) {
                    found_id = id.to_string();
                    found_name = name;
                    break;
                }
            }
        }
    }
    json_resp(json!({
        "ret": 0,
        "running_in_container": !found_id.is_empty(),
        "self_container_id": found_id,
        "self_container_name": found_name
    }))
}

fn docker_split_image_tag(key: &str) -> (String, Option<String>) {
    if let Some((repo, digest)) = key.split_once('@') {
        return (format!("{repo}@{digest}"), None);
    }
    let slash = key.rfind('/').map(|i| i as isize).unwrap_or(-1);
    match key.rfind(':') {
        Some(i) if (i as isize) > slash => (key[..i].to_string(), Some(key[i + 1..].to_string())),
        _ => (key.to_string(), None),
    }
}
pub async fn docker_image_pull(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let image = b.get("image").or_else(|| b.get("Image")).or_else(|| b.get("name")).or_else(|| b.get("Name")).or_else(|| b.get("fromImage")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if image.is_empty() {
        return fail("missing image name");
    }
    let (from_image, tag) = docker_split_image_tag(&image);
    let mut path = format!("/images/create?fromImage={}", docker_enc(&from_image));
    if let Some(t) = tag {
        path.push_str(&format!("&tag={}", docker_enc(&t)));
    }
    match docker_http(&state, Method::POST, &path, None).await {
        Ok((status, bytes)) if (200..300).contains(&status) => {
            let output = String::from_utf8_lossy(&bytes);
            let tail: String = output.lines().rev().take(20).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n");
            json_resp(json!({"ret": 0, "action": "pull", "image": image, "output": tail}))
        }
        Ok((status, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker image pull HTTP {status}: {}", String::from_utf8_lossy(&bytes)), "image": image})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "image": image})),
    }
}
pub async fn docker_network_create(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let name = b.get("Name").or_else(|| b.get("name")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if name.is_empty() {
        return fail("missing network name");
    }
    let driver = b.get("Driver").or_else(|| b.get("driver")).and_then(|v| v.as_str()).unwrap_or("bridge").to_string();
    let payload = json!({"Name": name, "Driver": driver, "CheckDuplicate": true});
    match docker_http(&state, Method::POST, "/networks/create", Some(payload)).await {
        Ok((status, bytes)) if (200..300).contains(&status) => match docker_json_body(status, &bytes) {
            Ok(v) => json_resp(json!({"ret": 0, "action": "create", "name": name, "network": v, "id": v.get("Id").cloned().unwrap_or(json!(""))})),
            Err(e) => json_resp(json!({"ret": 1, "msg": e, "name": name})),
        },
        Ok((status, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker network create HTTP {status}: {}", String::from_utf8_lossy(&bytes))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}
pub async fn docker_volume_create(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let name = b.get("Name").or_else(|| b.get("name")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if name.is_empty() {
        return fail("missing volume name");
    }
    let driver = b.get("Driver").or_else(|| b.get("driver")).and_then(|v| v.as_str()).unwrap_or("local").to_string();
    let payload = json!({"Name": name, "Driver": driver});
    match docker_http(&state, Method::POST, "/volumes/create", Some(payload)).await {
        Ok((status, bytes)) if (200..300).contains(&status) => match docker_json_body(status, &bytes) {
            Ok(v) => json_resp(json!({"ret": 0, "action": "create", "name": name, "volume": v})),
            Err(e) => json_resp(json!({"ret": 1, "msg": e, "name": name})),
        },
        Ok((status, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker volume create HTTP {status}: {}", String::from_utf8_lossy(&bytes))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}
pub async fn docker_image_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let path = format!("/images/{}/json", docker_enc(&key));
    match docker_http(&state, Method::GET, &path, None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => json_resp(json!({"ret": 0, "available": true, "image": v, "info": v})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "key": key})),
    }
}
pub async fn docker_image_action(State(state): State<Arc<AppState>>, Path((key, action)): Path<(String, String)>) -> Response {
    let img = docker_enc(&key);
    let act = action.to_ascii_lowercase();
    let result: Result<Value, String> = match act.as_str() {
        "remove" | "delete" | "rm" | "delete-by-id" => {
            let path = format!("/images/{img}?force=true");
            match docker_http(&state, Method::DELETE, &path, None).await {
                Ok((status, _)) if (200..300).contains(&status) => Ok(json!({"ret": 0, "action": "remove", "key": key})),
                Ok((status, bytes)) => Err(format!("docker image remove HTTP {status}: {}", String::from_utf8_lossy(&bytes))),
                Err(e) => Err(e),
            }
        }
        "pull" => {
            let (from_image, tag) = docker_split_image_tag(&key);
            let mut path = format!("/images/create?fromImage={}", docker_enc(&from_image));
            if let Some(t) = tag {
                path.push_str(&format!("&tag={}", docker_enc(&t)));
            }
            match docker_http(&state, Method::POST, &path, None).await {
                Ok((status, bytes)) if (200..300).contains(&status) => Ok(json!({"ret": 0, "action": "pull", "output": String::from_utf8_lossy(&bytes)})),
                Ok((status, bytes)) => Err(format!("docker image pull HTTP {status}: {}", String::from_utf8_lossy(&bytes))),
                Err(e) => Err(e),
            }
        }
        "inspect" => docker_http(&state, Method::GET, &format!("/images/{img}/json"), None).await.and_then(|(s, b)| docker_json_body(s, &b)).map(|v| json!({"ret": 0, "image": v, "info": v})),
        _ => Err(format!("unsupported docker image action: {action}")),
    };
    match result {
        Ok(v) => json_resp(v),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "key": key, "action": act})),
    }
}
pub async fn docker_images(State(state): State<Arc<AppState>>) -> Response {
    match docker_http(&state, Method::GET, "/images/json", None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => {
            let list = v.as_array().cloned().unwrap_or_default();
            json_resp(json!({"ret": 0, "available": true, "list": list, "images": list}))
        }
        Err(e) => json_resp(docker_unavailable_with(e)),
    }
}
pub async fn docker_network_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let path = format!("/networks/{}", docker_enc(&key));
    match docker_http(&state, Method::GET, &path, None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => json_resp(json!({"ret": 0, "available": true, "network": v, "info": v})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "key": key})),
    }
}
pub async fn docker_network_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    docker_network_action(State(state), Path((key, "remove".to_string()))).await
}
pub async fn docker_network_action(State(state): State<Arc<AppState>>, Path((key, action)): Path<(String, String)>) -> Response {
    let path = format!("/networks/{}", docker_enc(&key));
    let _ = action;
    match docker_http(&state, Method::DELETE, &path, None).await {
        Ok((status, _)) if (200..300).contains(&status) => json_resp(json!({"ret": 0, "action": "remove", "key": key})),
        Ok((status, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker network remove HTTP {status}: {}", String::from_utf8_lossy(&bytes))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "key": key})),
    }
}
pub async fn docker_networks(State(state): State<Arc<AppState>>) -> Response {
    match docker_http(&state, Method::GET, "/networks", None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => {
            let list = v.as_array().cloned().unwrap_or_default();
            json_resp(json!({"ret": 0, "available": true, "list": list, "networks": list}))
        }
        Err(e) => json_resp(docker_unavailable_with(e)),
    }
}
pub async fn docker_volume_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let path = format!("/volumes/{}", docker_enc(&key));
    match docker_http(&state, Method::GET, &path, None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => json_resp(json!({"ret": 0, "available": true, "volume": v, "info": v})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "key": key})),
    }
}
pub async fn docker_volume_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    docker_volume_action(State(state), Path((key, "remove".to_string()))).await
}
pub async fn docker_volume_action(State(state): State<Arc<AppState>>, Path((key, action)): Path<(String, String)>) -> Response {
    let path = format!("/volumes/{}?force=true", docker_enc(&key));
    let _ = action;
    match docker_http(&state, Method::DELETE, &path, None).await {
        Ok((status, _)) if (200..300).contains(&status) => json_resp(json!({"ret": 0, "action": "remove", "key": key})),
        Ok((status, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker volume remove HTTP {status}: {}", String::from_utf8_lossy(&bytes))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "key": key})),
    }
}
pub async fn docker_volumes(State(state): State<Arc<AppState>>) -> Response {
    match docker_http(&state, Method::GET, "/volumes", None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => {
            let list = v.get("Volumes").and_then(|x| x.as_array()).cloned().unwrap_or_default();
            json_resp(json!({"ret": 0, "available": true, "list": list, "volumes": list}))
        }
        Err(e) => json_resp(docker_unavailable_with(e)),
    }
}
pub async fn docker_groups(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let list = docker_groups_from_config(&cfg);
    json_resp(json!({"ret": 0, "list": list.clone(), "groups": list, "counts": {}}))
}
pub async fn docker_group_add(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let name = b
        .get("Name")
        .or_else(|| b.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if name.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "group name is required"}));
    }
    let cfg = state.config.snapshot();
    let existing = docker_groups_from_config(&cfg);
    if existing.iter().any(|g| g.get("name").and_then(|v| v.as_str()) == Some(name.as_str())) {
        return json_resp(json!({"ret": 1, "msg": "group name already exists"}));
    }
    let key = format!("g{}", random_key(12));
    let key_c = key.clone();
    let name_c = name.clone();
    let res = docker_update_docker_field(&state, move |docker| {
        let arr = docker
            .entry("groups")
            .or_insert_with(|| json!([]))
            .as_array_mut();
        if let Some(arr) = arr {
            arr.push(json!({"key": key_c, "name": name_c}));
        }
    }).await;
    match res {
        Ok(_) => json_resp(json!({"ret": 0, "key": key, "name": name, "group": {"key": key, "name": name}})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}
pub async fn docker_group_update(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let key = b
        .get("Key")
        .or_else(|| b.get("key"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let name = b
        .get("Name")
        .or_else(|| b.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if key == "default" {
        return json_resp(json!({"ret": 1, "msg": "DefaultGroupCannotBeRenamed"}));
    }
    if key.is_empty() || name.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "group key and name are required"}));
    }
    let key_c = key.clone();
    let name_c = name.clone();
    let res = docker_update_docker_field(&state, move |docker| {
        if let Some(arr) = docker.get_mut("groups").and_then(|v| v.as_array_mut()) {
            for g in arr.iter_mut() {
                let gk = g.get("key").or_else(|| g.get("Key")).and_then(|v| v.as_str()).unwrap_or("");
                if gk == key_c {
                    if let Some(o) = g.as_object_mut() {
                        o.insert("key".into(), json!(key_c));
                        o.insert("name".into(), json!(name_c));
                    }
                    break;
                }
            }
        }
    }).await;
    match res {
        Ok(_) => {
            let cfg = state.config.snapshot();
            let found = docker_groups_from_config(&cfg)
                .iter()
                .any(|g| g.get("key").and_then(|v| v.as_str()) == Some(key.as_str()));
            if found {
                json_resp(json!({"ret": 0, "key": key, "name": name}))
            } else {
                json_resp(json!({"ret": 1, "msg": "group not found"}))
            }
        }
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}
pub async fn docker_group_delete(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key")
        .or_else(|| q(&uri, "groupKey"))
        .unwrap_or_default();
    if key == "default" {
        return json_resp(json!({"ret": 1, "msg": "DefaultGroupCannotBeDeleted"}));
    }
    if key.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "group key is required"}));
    }
    let key_c = key.clone();
    let res = docker_update_docker_field(&state, move |docker| {
        if let Some(arr) = docker.get_mut("groups").and_then(|v| v.as_array_mut()) {
            arr.retain(|g| {
                let gk = g.get("key").or_else(|| g.get("Key")).and_then(|v| v.as_str()).unwrap_or("");
                gk != key_c
            });
        }
        if let Some(map) = docker.get_mut("container_groups").and_then(|v| v.as_object_mut()) {
            map.retain(|_, v| v.as_str() != Some(key_c.as_str()));
        }
        if let Some(sort) = docker.get_mut("sort").and_then(|v| v.as_object_mut()) {
            if let Some(arr) = sort.get_mut("custom_group_order").and_then(|v| v.as_array_mut()) {
                arr.retain(|v| v.as_str() != Some(key_c.as_str()));
            }
            if let Some(orders) = sort.get_mut("custom_container_orders").and_then(|v| v.as_object_mut()) {
                orders.remove(&key_c);
            }
        }
        if let Some(states) = docker.get_mut("collapsed_states").and_then(|v| v.as_object_mut()) {
            states.remove(&format!("custom:{}", key_c));
        }
    }).await;
    match res {
        Ok(_) => json_resp(json!({"ret": 0, "key": key})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}
pub async fn docker_group_count(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let group_key = q(&uri, "groupKey")
        .or_else(|| q(&uri, "key"))
        .unwrap_or_else(|| "default".to_string());
    let cfg = state.config.snapshot();
    let map = docker_container_group_map(&cfg);
    let container_names: Vec<String> = match docker_http(&state, Method::GET, "/containers/json?all=1", None)
        .await
        .and_then(|(s, b)| docker_json_body(s, &b))
    {
        Ok(v) => v
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|c| docker_container_view(c))
            .filter_map(|c| c.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .collect(),
        Err(_) => Vec::new(),
    };
    let count = if container_names.is_empty() {
        if group_key == "default" {
            0
        } else {
            map.values().filter(|v| v.as_str() == Some(group_key.as_str())).count()
        }
    } else if group_key == "default" {
        container_names
            .iter()
            .filter(|name| !map.contains_key(name.as_str()))
            .count()
    } else {
        container_names
            .iter()
            .filter(|name| map.get(name.as_str()).and_then(|v| v.as_str()) == Some(group_key.as_str()))
            .count()
    };
    json_resp(json!({"ret": 0, "count": count, "groupKey": group_key}))
}
pub async fn docker_group_collapsed_get(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let states = docker_collapsed_states(&cfg);
    json_resp(json!({"ret": 0, "states": states, "list": []}))
}
pub async fn docker_group_collapsed_update(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let key = b.get("key").or_else(|| b.get("Key")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let collapsed = b.get("collapsed").and_then(|v| v.as_bool()).unwrap_or(false);
    if key.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "collapsed key is required"}));
    }
    let key_c = key.clone();
    let res = docker_update_docker_field(&state, move |docker| {
        let states = docker
            .entry("collapsed_states")
            .or_insert_with(|| json!({}))
            .as_object_mut();
        if let Some(states) = states {
            if collapsed {
                states.insert(key_c, json!(true));
            } else {
                states.remove(&key_c);
            }
        }
    }).await;
    match res {
        Ok(_) => json_resp(json!({"ret": 0, "key": key, "collapsed": collapsed})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}
pub async fn docker_group_set(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let container = b
        .get("containerName")
        .or_else(|| b.get("container_name"))
        .or_else(|| b.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let group = b
        .get("groupKey")
        .or_else(|| b.get("group_key"))
        .and_then(|v| v.as_str())
        .unwrap_or("default")
        .trim()
        .to_string();
    if container.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "container name is required"}));
    }
    let container_c = container.clone();
    let group_c = group.clone();
    let res = docker_update_docker_field(&state, move |docker| {
        let map = docker
            .entry("container_groups")
            .or_insert_with(|| json!({}))
            .as_object_mut();
        if let Some(map) = map {
            if group_c.is_empty() || group_c == "default" {
                map.remove(&container_c);
            } else {
                map.insert(container_c, json!(group_c));
            }
        }
    }).await;
    match res {
        Ok(_) => json_resp(json!({"ret": 0, "containerName": container, "groupKey": group})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}
pub async fn docker_sort_config(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let sort = docker_sort_config_from_config(&cfg);
    let mapping = docker_container_group_map(&cfg);
    json_resp(json!({"ret": 0, "sort": sort, "mapping": mapping}))
}
pub async fn docker_sort_update(State(state): State<Arc<AppState>>, Path(kind): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let kind = kind.to_ascii_lowercase();
    let kind_c = kind.clone();
    let res = docker_update_docker_field(&state, move |docker| {
        let cg_updates = b.get("containerGroupMap").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        {
            let sort = docker.entry("sort").or_insert_with(|| json!({})).as_object_mut();
            if let Some(sort) = sort {
                match kind_c.as_str() {
                    "flat" => {
                        let order = b
                            .get("orderList")
                            .or_else(|| b.get("order_list"))
                            .cloned()
                            .unwrap_or_else(|| json!([]));
                        sort.insert("flat_order".into(), order);
                    }
                    "compose" => {
                        let group_order = b
                            .get("groupOrder")
                            .or_else(|| b.get("group_order"))
                            .cloned()
                            .unwrap_or_else(|| json!([]));
                        let container_orders = b
                            .get("containerOrders")
                            .or_else(|| b.get("container_orders"))
                            .cloned()
                            .unwrap_or_else(|| json!({}));
                        sort.insert("compose_group_order".into(), group_order);
                        sort.insert("compose_container_orders".into(), container_orders);
                    }
                    "custom" => {
                        let group_order = b
                            .get("groupOrder")
                            .or_else(|| b.get("group_order"))
                            .cloned()
                            .unwrap_or_else(|| json!([]));
                        let container_orders = b
                            .get("containerOrders")
                            .or_else(|| b.get("container_orders"))
                            .cloned()
                            .unwrap_or_else(|| json!({}));
                        sort.insert("custom_group_order".into(), group_order);
                        sort.insert("custom_container_orders".into(), container_orders);
                    }
                    _ => {}
                }
            }
        }
        if !cg_updates.is_empty() {
            let cg = docker
                .entry("container_groups")
                .or_insert_with(|| json!({}))
                .as_object_mut();
            if let Some(cg) = cg {
                for (k, v) in cg_updates {
                    if v.as_str().map(|s| s.is_empty() || s == "default").unwrap_or(true) {
                        cg.remove(&k);
                    } else {
                        cg.insert(k, v);
                    }
                }
            }
        }
    }).await;
    match res {
        Ok(_) => json_resp(json!({"ret": 0, "kind": kind})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}
pub async fn docker_runtime_reconnect(State(state): State<Arc<AppState>>) -> Response {
    match docker_runtime_probe(&state).await {
        Ok(_) => json_resp(json!({"ret": 0, "available": true, "connected": true})),
        Err(e) => json_resp(json!({"ret": 1, "available": false, "connected": false, "msg": e, "error": e})),
    }
}
pub async fn docker_labels(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "docker", "labels").await;
    json_resp(json!({"ret": 0, "list": list, "labels": list}))
}
pub async fn docker_registry_mirrors(State(state): State<Arc<AppState>>, method: Method, body: Bytes) -> Response {
    if method == Method::GET {
        let cfg = state.config.snapshot();
        let mut mirrors = cfg
            .value
            .pointer("/docker/config/registry_mirrors")
            .or_else(|| cfg.value.pointer("/docker/registryMirrors"))
            .cloned()
            .unwrap_or_else(|| json!([]));
        if !mirrors.is_array() {
            mirrors = json!([]);
        }
        return json_resp(json!({"ret": 0, "mirrors": mirrors, "registryMirrors": mirrors}));
    }
    let b = parse_body(&body);
    let mirror = b.get("mirror").or_else(|| b.get("url")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let add = method == Method::POST || method == Method::PUT;
    if mirror.is_empty() {
        if let Some(arr) = b.get("mirrors").and_then(|v| v.as_array()) {
            let list = Value::Array(arr.clone());
            let res = docker_update_config_merged(&state, move |current| {
                current.insert("registry_mirrors".into(), list.clone());
            }).await;
            return match res { Ok(_) => json_resp(json!({"ret": 0, "mirrors": arr})), Err(e) => json_resp(json!({"ret": 1, "msg": e})) };
        }
        return json_resp(json!({"ret": 1, "msg": "mirror is required"}));
    }
    let mirror_c = mirror.clone();
    let res = docker_update_config_merged(&state, move |current| {
        let mut arr = current.get("registry_mirrors").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        if add {
            if !arr.iter().any(|v| v.as_str() == Some(mirror_c.as_str())) {
                arr.push(json!(mirror_c));
            }
        } else {
            arr.retain(|v| v.as_str() != Some(mirror_c.as_str()));
        }
        current.insert("registry_mirrors".into(), Value::Array(arr));
    }).await;
    match res {
        Ok(_) => {
            let cfg = state.config.snapshot();
            let mirrors = cfg.value.pointer("/docker/config/registry_mirrors").cloned().unwrap_or_else(|| json!([]));
            json_resp(json!({"ret": 0, "mirrors": mirrors, "registryMirrors": mirrors}))
        }
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}
pub async fn docker_registry_credentials(State(state): State<Arc<AppState>>, method: Method, body: Bytes) -> Response {
    if method == Method::GET {
        let list = list_section(&state, "docker", "registryCredentials").await;
        return json_resp(json!({"ret": 0, "list": list, "credentials": list}));
    }
    if method == Method::POST {
        return upsert_section(state, "docker", "registryCredentials", None, body, "docker").await;
    }
    delete_section(state, "docker", "registryCredentials", None, &Uri::from_static("/api/docker/registry/credentials"), &body, "docker").await
}
async fn docker_http_bytes(state: &Arc<AppState>, method: Method, path: &str, body: Option<Vec<u8>>, content_type: Option<&str>) -> Result<(u16, Vec<u8>), String> {
    let socket = docker_socket(state);
    let connect = tokio::time::timeout(std::time::Duration::from_secs(3), tokio::net::UnixStream::connect(&socket))
        .await
        .map_err(|_| format!("docker socket connect timeout: {socket}"))?
        .map_err(|e| format!("docker socket {socket}: {e}"))?;
    let io = hyper_util::rt::TokioIo::new(connect);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| format!("docker http handshake: {e}"))?;
    tokio::spawn(async move { let _ = conn.await; });
    let payload = body.map(Bytes::from).unwrap_or_default();
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header(hyper::header::HOST, "localhost")
        .header(hyper::header::CONNECTION, "close");
    if !payload.is_empty() {
        builder = builder.header(hyper::header::CONTENT_TYPE, content_type.unwrap_or("application/octet-stream"));
    }
    let req = builder.body(Full::new(payload)).map_err(|e| format!("docker request build: {e}"))?;
    let resp = tokio::time::timeout(std::time::Duration::from_secs(45), sender.send_request(req))
        .await
        .map_err(|_| "docker request timeout".to_string())?
        .map_err(|e| format!("docker request: {e}"))?;
    let status = resp.status().as_u16();
    let collected = tokio::time::timeout(std::time::Duration::from_secs(45), resp.into_body().collect())
        .await
        .map_err(|_| "docker response timeout".to_string())?
        .map_err(|e| format!("docker response body: {e}"))?;
    Ok((status, collected.to_bytes().to_vec()))
}

fn docker_tasks_store() -> &'static Mutex<Vec<Value>> {
    static TASKS: OnceLock<Mutex<Vec<Value>>> = OnceLock::new();
    TASKS.get_or_init(|| Mutex::new(Vec::new()))
}

fn docker_now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn docker_new_task(kind: &str, message: &str) -> Value {
    let now = docker_now_rfc3339();
    json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "type": kind,
        "status": "running",
        "progress": 0,
        "message": message,
        "created_at": now,
        "started_at": now,
        "updated_at": now,
        "finished_at": Value::Null,
        "cancel_requested": false,
        "can_cancel": true,
        "can_recover": false,
        "output": "",
        "error": "",
        "result": {}
    })
}

fn docker_task_push(task: Value) -> String {
    let id = task.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut store = docker_tasks_store().lock();
    store.insert(0, task);
    if store.len() > 200 {
        let overflow = store.len() - 200;
        store.truncate(200);
        let _ = overflow;
    }
    id
}

fn docker_task_update(id: &str, status: &str, progress: u64, message: &str, result: Option<Value>) {
    let now = docker_now_rfc3339();
    let mut store = docker_tasks_store().lock();
    if let Some(t) = store.iter_mut().find(|t| t.get("id").and_then(|v| v.as_str()) == Some(id)) {
        if let Some(o) = t.as_object_mut() {
            o.insert("status".into(), json!(status));
            o.insert("progress".into(), json!(progress));
            o.insert("message".into(), json!(message));
            o.insert("updated_at".into(), json!(now));
            if status != "running" && status != "pending" {
                o.insert("finished_at".into(), json!(now));
                o.insert("can_cancel".into(), json!(false));
            }
            if let Some(r) = result {
                o.insert("result".into(), r);
            }
        }
    }
}

fn docker_task_append_output(id: &str, line: &str) {
    let now = docker_now_rfc3339();
    let mut store = docker_tasks_store().lock();
    if let Some(t) = store.iter_mut().find(|t| t.get("id").and_then(|v| v.as_str()) == Some(id)) {
        if let Some(o) = t.as_object_mut() {
            let prev = o.get("output").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let next = if prev.is_empty() { format!("{line}\n") } else { format!("{prev}\n{line}") };
            o.insert("output".into(), json!(next));
            o.insert("updated_at".into(), json!(now));
        }
    }
}

fn docker_task_set_progress(id: &str, progress: u64, message: &str) {
    let now = docker_now_rfc3339();
    let mut store = docker_tasks_store().lock();
    if let Some(t) = store.iter_mut().find(|t| t.get("id").and_then(|v| v.as_str()) == Some(id)) {
        if let Some(o) = t.as_object_mut() {
            o.insert("progress".into(), json!(progress));
            o.insert("message".into(), json!(message));
            o.insert("updated_at".into(), json!(now));
        }
    }
}

fn docker_task_fail(id: &str, message: &str, result: Option<Value>) {
    let now = docker_now_rfc3339();
    let mut store = docker_tasks_store().lock();
    if let Some(t) = store.iter_mut().find(|t| t.get("id").and_then(|v| v.as_str()) == Some(id)) {
        if let Some(o) = t.as_object_mut() {
            o.insert("status".into(), json!("failed"));
            o.insert("progress".into(), json!(100));
            o.insert("message".into(), json!(message));
            o.insert("error".into(), json!(message));
            o.insert("updated_at".into(), json!(now));
            o.insert("finished_at".into(), json!(now));
            o.insert("can_cancel".into(), json!(false));
            if let Some(r) = result {
                o.insert("result".into(), r);
            }
        }
    }
}

fn docker_task_snapshot(id: &str) -> Option<Value> {
    docker_tasks_store().lock().iter().find(|t| t.get("id").and_then(|v| v.as_str()) == Some(id)).cloned()
}

fn docker_task_completed(kind: &str, message: &str, result: Value) -> String {
    let now = docker_now_rfc3339();
    let id = uuid::Uuid::new_v4().to_string();
    let task = json!({
        "id": id,
        "type": kind,
        "status": "success",
        "progress": 100,
        "message": message,
        "created_at": now,
        "started_at": now,
        "updated_at": now,
        "finished_at": now,
        "cancel_requested": false,
        "can_cancel": false,
        "can_recover": false,
        "result": result
    });
    docker_task_push(task)
}

pub async fn docker_tasks_list(State(state): State<Arc<AppState>>) -> Response {
    let _ = state;
    let tasks = docker_tasks_store().lock().clone();
    json_resp(json!({"ret": 0, "tasks": tasks, "list": tasks, "can_clear_history": true}))
}

pub async fn docker_task_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let _ = state;
    let tasks = docker_tasks_store().lock().clone();
    match tasks.into_iter().find(|t| t.get("id").and_then(|v| v.as_str()) == Some(key.as_str())) {
        Some(t) => json_resp(json!({"ret": 0, "task": t})),
        None => json_resp(json!({"ret": 1, "msg": "task not found", "key": key})),
    }
}

pub async fn docker_task_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let _ = state;
    let mut store = docker_tasks_store().lock();
    let before = store.len();
    store.retain(|t| t.get("id").and_then(|v| v.as_str()) != Some(key.as_str()));
    if store.len() == before {
        return json_resp(json!({"ret": 1, "msg": "task not found", "key": key}));
    }
    json_resp(json!({"ret": 0, "action": "cancel", "key": key}))
}

pub async fn docker_tasks_clear(State(state): State<Arc<AppState>>) -> Response {
    let _ = state;
    let mut store = docker_tasks_store().lock();
    store.retain(|t| matches!(t.get("status").and_then(|v| v.as_str()), Some("running") | Some("pending")));
    json_resp(json!({"ret": 0, "cleared": true}))
}

pub async fn docker_task_action(State(state): State<Arc<AppState>>, Path((key, action)): Path<(String, String)>, body: Bytes) -> Response {
    let _ = (state, body);
    json_resp(json!({"ret": 1, "msg": format!("task action not supported: {action}"), "key": key}))
}

pub async fn docker_task_image_pull_active(State(state): State<Arc<AppState>>) -> Response {
    let _ = state;
    let tasks = docker_tasks_store().lock().clone();
    if let Some(t) = tasks.into_iter().find(|t| t.get("type").and_then(|v| v.as_str()) == Some("image_pull") && matches!(t.get("status").and_then(|v| v.as_str()), Some("running") | Some("pending"))) {
        let id = t.get("id").cloned().unwrap_or(Value::Null);
        return json_resp(json!({"ret": 0, "task": t, "task_id": id, "active": t}));
    }
    json_resp(json!({"ret": 0, "task": null, "task_id": "", "active": null}))
}

fn docker_delta_metrics(id: &str, net_rx: f64, net_tx: f64, block_read: f64, block_write: f64) -> (f64, f64, f64, f64) {
    static PREV: OnceLock<Mutex<HashMap<String, (f64, f64, f64, f64, u64)>>> = OnceLock::new();
    let now = std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
    let mut prev = PREV.get_or_init(|| Mutex::new(HashMap::new())).lock();
    let speeds = if let Some((prx, ptx, pbw, pbr, pt)) = prev.get(id).copied() {
        let dt = ((now.saturating_sub(pt)) as f64) / 1000.0;
        if dt > 0.05 {
            (
                ((net_rx - prx).max(0.0) / dt).max(0.0),
                ((net_tx - ptx).max(0.0) / dt).max(0.0),
                ((block_read - pbr).max(0.0) / dt).max(0.0),
                ((block_write - pbw).max(0.0) / dt).max(0.0),
            )
        } else {
            (0.0, 0.0, 0.0, 0.0)
        }
    } else {
        (0.0, 0.0, 0.0, 0.0)
    };
    prev.insert(id.to_string(), (net_rx, net_tx, block_write, block_read, now));
    (speeds.0, speeds.1, speeds.2, speeds.3)
}

fn docker_metric_ok(value: f64, unit: &str) -> Value {
    let v = if value.is_finite() && value >= 0.0 { value } else { 0.0 };
    json!({"state": "ok", "unit": unit, "value": v})
}

fn docker_stats_normalized(id: &str, raw: &Value) -> Value {
    let cpu_stats = raw.get("cpu_stats").cloned().unwrap_or(Value::Null);
    let pre_cpu = raw.get("precpu_stats").cloned().unwrap_or(Value::Null);
    let total_cpu = cpu_stats.pointer("/cpu_usage/total_usage").and_then(|v| v.as_u64()).unwrap_or(0);
    let pre_cpu_total = pre_cpu.pointer("/cpu_usage/total_usage").and_then(|v| v.as_u64()).unwrap_or(0);
    let sys_cpu = cpu_stats.get("system_cpu_usage").and_then(|v| v.as_u64()).unwrap_or(0);
    let pre_sys = pre_cpu.get("system_cpu_usage").and_then(|v| v.as_u64()).unwrap_or(0);
    let online = cpu_stats.get("online_cpus").and_then(|v| v.as_u64()).or_else(|| cpu_stats.pointer("/cpu_usage/percpu_usage").and_then(|v| v.as_array()).map(|a| a.len() as u64)).unwrap_or(1).max(1);
    let cpu_delta = total_cpu as f64 - pre_cpu_total as f64;
    let sys_delta = sys_cpu as f64 - pre_sys as f64;
    let cpu_percent = if sys_delta > 0.0 && cpu_delta > 0.0 { (cpu_delta / sys_delta) * online as f64 * 100.0 } else { 0.0 };
    let mem_usage_raw = raw.pointer("/memory_stats/usage").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let cache = raw.pointer("/memory_stats/stats/cache").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let mem_usage = if cache > 0.0 && cache < mem_usage_raw { mem_usage_raw - cache } else { mem_usage_raw };
    let mem_limit = raw.pointer("/memory_stats/limit").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let mem_percent = if mem_limit > 0.0 { (mem_usage / mem_limit) * 100.0 } else { 0.0 };
    let mut net_rx = 0.0f64;
    let mut net_tx = 0.0f64;
    if let Some(nets) = raw.get("networks").and_then(|v| v.as_object()) {
        for (_, n) in nets {
            net_rx += n.get("rx_bytes").and_then(|v| v.as_f64()).unwrap_or(0.0);
            net_tx += n.get("tx_bytes").and_then(|v| v.as_f64()).unwrap_or(0.0);
        }
    }
    let mut block_read = 0.0f64;
    let mut block_write = 0.0f64;
    if let Some(items) = raw.pointer("/blkio_stats/io_service_bytes_recursive").and_then(|v| v.as_array()) {
        for it in items {
            let op = it.get("op").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
            let val = it.get("value").and_then(|v| v.as_f64()).unwrap_or(0.0);
            if op == "read" { block_read += val; } else if op == "write" { block_write += val; }
        }
    }
    let (rx_speed, tx_speed, dr_speed, dw_speed) = docker_delta_metrics(id, net_rx, net_tx, block_read, block_write);
    json!({
        "id": id,
        "stats_stale": false,
        "metrics_schema_version": 1,
        "metrics": {
            "cpu_percent": docker_metric_ok(cpu_percent, "percent"),
            "memory_usage": docker_metric_ok(mem_usage, "bytes"),
            "memory_percent": docker_metric_ok(mem_percent, "percent"),
            "memory_limit": docker_metric_ok(mem_limit, "bytes"),
            "network_rx": docker_metric_ok(net_rx, "bytes"),
            "network_tx": docker_metric_ok(net_tx, "bytes"),
            "block_read": docker_metric_ok(block_read, "bytes"),
            "block_write": docker_metric_ok(block_write, "bytes"),
            "network_rx_speed": docker_metric_ok(rx_speed, "bytes_per_second"),
            "network_tx_speed": docker_metric_ok(tx_speed, "bytes_per_second"),
            "disk_read_speed": docker_metric_ok(dr_speed, "bytes_per_second"),
            "disk_write_speed": docker_metric_ok(dw_speed, "bytes_per_second")
        },
        "cpu_percent": cpu_percent,
        "memory_usage": mem_usage,
        "memory_percent": mem_percent,
        "memory_limit": mem_limit,
        "network_rx": net_rx,
        "network_tx": net_tx,
        "block_read": block_read,
        "block_write": block_write,
        "network_rx_speed": rx_speed,
        "network_tx_speed": tx_speed,
        "disk_read_speed": dr_speed,
        "disk_write_speed": dw_speed
    })
}

async fn docker_fetch_stats(state: &Arc<AppState>, id: &str) -> Option<Value> {
    let path = format!("/containers/{}/stats?stream=false", docker_enc(id));
    match docker_http(state, Method::GET, &path, None).await {
        Ok((status, bytes)) if status < 400 => docker_json_body(status, &bytes).ok().map(|raw| docker_stats_normalized(id, &raw)),
        _ => None,
    }
}

pub async fn docker_system_info(State(state): State<Arc<AppState>>) -> Response {
    let info = docker_http(&state, Method::GET, "/info", None).await.and_then(|(s, b)| docker_json_body(s, &b));
    let version = docker_http(&state, Method::GET, "/version", None).await.and_then(|(s, b)| docker_json_body(s, &b));
    match (info, version) {
        (Ok(mut info), Ok(version)) => {
            if let Some(o) = info.as_object_mut() {
                o.insert("version".into(), version.clone());
                for k in ["ServerVersion", "ApiVersion", "MinAPIVersion", "Os", "Arch", "KernelVersion", "GitCommit"] {
                    if let Some(v) = version.get(k) {
                        o.entry(k.to_string()).or_insert_with(|| v.clone());
                    }
                }
            }
            json_resp(json!({"ret": 0, "available": true, "connected": true, "system_info": info.clone(), "info": info, "version": version}))
        }
        (Err(e), _) | (_, Err(e)) => json_resp(json!({"ret": 0, "available": false, "connected": false, "error": e, "system_info": {}, "info": {}, "version": {}})),
    }
}

async fn docker_pull_ref(state: &Arc<AppState>, from_image: &str, tag: Option<&str>) -> Result<Value, String> {
    let mut path = format!("/images/create?fromImage={}", docker_enc(from_image));
    if let Some(t) = tag {
        if !t.is_empty() {
            path.push_str(&format!("&tag={}", docker_enc(t)));
        }
    }
    match docker_http(state, Method::POST, &path, None).await {
        Ok((status, bytes)) if (200..300).contains(&status) => {
            let output = String::from_utf8_lossy(&bytes).to_string();
            let mut errors: Vec<String> = Vec::new();
            let mut last_status = String::new();
            for line in output.lines() {
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    if let Some(e) = v.get("errorDetail").and_then(|x| x.get("message")).or_else(|| v.get("error")).and_then(|x| x.as_str()) {
                        errors.push(e.to_string());
                    }
                    if let Some(st) = v.get("status").and_then(|x| x.as_str()) {
                        last_status = st.to_string();
                    }
                }
            }
            if !errors.is_empty() {
                return Err(errors.join("; "));
            }
            let tail: String = output.lines().rev().take(20).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n");
            Ok(json!({"status": "success", "image": from_image, "tag": tag.unwrap_or(""), "message": last_status, "output": tail}))
        }
        Ok((status, bytes)) => Err(format!("docker image pull HTTP {status}: {}", String::from_utf8_lossy(&bytes))),
        Err(e) => Err(e),
    }
}

pub async fn docker_image_pull_async(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let raw_image = b.get("image").or_else(|| b.get("image_ref")).or_else(|| b.get("fromImage")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if raw_image.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "missing image name"}));
    }
    let explicit_tag = b.get("tag").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let (from_image, tag) = if explicit_tag.is_empty() {
        let (repo, t) = docker_split_image_tag(&raw_image);
        (repo, t.unwrap_or_else(|| "latest".to_string()))
    } else if raw_image.contains('@') {
        (raw_image.clone(), explicit_tag.clone())
    } else {
        (raw_image.clone(), explicit_tag.clone())
    };
    let task = docker_new_task("image_pull", &format!("pulling {from_image}:{tag}"));
    let task_id = docker_task_push(task.clone());
    let state2 = state.clone();
    let fi = from_image.clone();
    let tg = tag.clone();
    let res = docker_pull_ref(&state2, &fi, Some(&tg)).await;
    let resp = match res {
        Ok(r) => {
            docker_task_update(&task_id, "success", 100, "image pulled", Some(r.clone()));
            let t = docker_tasks_store().lock().iter().find(|t| t.get("id").and_then(|v| v.as_str()) == Some(task_id.as_str())).cloned().unwrap_or(task);
            json!({"ret": 0, "task_id": task_id, "task": t, "result": r, "image": from_image, "tag": tag})
        }
        Err(e) => {
            docker_task_update(&task_id, "failed", 100, &e, Some(json!({"error": e})));
            let t = docker_tasks_store().lock().iter().find(|t| t.get("id").and_then(|v| v.as_str()) == Some(task_id.as_str())).cloned().unwrap_or(task);
            json!({"ret": 1, "msg": e, "task_id": task_id, "task": t})
        }
    };
    json_resp(resp)
}

pub async fn docker_image_pull_with_backup(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let image_ref = b.get("image_ref").or_else(|| b.get("image")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if image_ref.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "missing image_ref"}));
    }
    let backup = b.get("backup_tag").and_then(|v| v.as_bool()).unwrap_or(true);
    let mut backup_tag = String::new();
    if backup {
        let path = format!("/images/{}/json", docker_enc(&image_ref));
        if let Ok((s, bytes)) = docker_http(&state, Method::GET, &path, None).await {
            if s < 400 {
                let info = docker_json_body(s, &bytes).unwrap_or(json!({}));
                let id = info.get("Id").and_then(|v| v.as_str()).unwrap_or("");
                if !id.is_empty() {
                    let (repo, tag) = docker_split_image_tag(&image_ref);
                    let t = tag.unwrap_or_else(|| "latest".to_string());
                    backup_tag = format!(
                        "{repo}:{t}_{}_{}_luckydocker",
                        chrono::Local::now().format("%Y%m%d"),
                        random_key(8).to_ascii_lowercase()
                    );
                    let tag_path = format!("/images/{}/tag?repo={}&tag={}", docker_enc(id), docker_enc(&repo), docker_enc(&backup_tag[repo.len() + 1..]));
                    let _ = docker_http(&state, Method::POST, &tag_path, Some(json!({}))).await;
                }
            }
        }
    }
    let (from_image, tag) = docker_split_image_tag(&image_ref);
    match docker_pull_ref(&state, &from_image, tag.as_deref()).await {
        Ok(r) => json_resp(json!({"ret": 0, "status": "success", "image_ref": image_ref, "backup_tag": backup_tag, "backup_image_ref": backup_tag, "result": r})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "image_ref": image_ref, "backup_tag": backup_tag, "backup_image_ref": backup_tag})),
    }
}

fn docker_parse_force(uri: &Uri) -> bool {
    q(uri, "force").map(|v| !matches!(v.as_str(), "false" | "0" | "no")).unwrap_or(false)
}

pub async fn docker_image_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let force = docker_parse_force(&uri);
    let noprune = q(&uri, "noprune").map(|v| matches!(v.as_str(), "true" | "1" | "yes")).unwrap_or(false);
    let path = format!("/images/{}?force={}&noprune={}", docker_enc(&key), if force { "true" } else { "false" }, if noprune { "true" } else { "false" });
    match docker_http(&state, Method::DELETE, &path, None).await {
        Ok((status, _)) if (200..300).contains(&status) => json_resp(json!({"ret": 0, "action": "remove", "key": key, "deleted": []})),
        Ok((status, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker image remove HTTP {status}: {}", String::from_utf8_lossy(&bytes)), "key": key})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "key": key})),
    }
}

pub async fn docker_image_remove_query(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let tag = q(&uri, "tag").or_else(|| q(&uri, "key")).or_else(|| q(&uri, "id")).unwrap_or_default();
    if tag.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "tag is required"}));
    }
    let force = docker_parse_force(&uri);
    let noprune = q(&uri, "noprune").map(|v| matches!(v.as_str(), "true" | "1" | "yes")).unwrap_or(false);
    let path = format!("/images/{}?force={}&noprune={}", docker_enc(&tag), if force { "true" } else { "false" }, if noprune { "true" } else { "false" });
    match docker_http(&state, Method::DELETE, &path, None).await {
        Ok((status, _)) if (200..300).contains(&status) => json_resp(json!({"ret": 0, "action": "remove", "key": tag})),
        Ok((status, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker image remove HTTP {status}: {}", String::from_utf8_lossy(&bytes)), "key": tag})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "key": tag})),
    }
}

pub async fn docker_image_tag(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let repo = b.get("repository").or_else(|| b.get("repo")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let tag = b.get("tag").and_then(|v| v.as_str()).unwrap_or("latest").trim().to_string();
    if repo.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "repository is required"}));
    }
    let path = format!("/images/{}/tag?repo={}&tag={}", docker_enc(&key), docker_enc(&repo), docker_enc(&tag));
    match docker_http(&state, Method::POST, &path, Some(json!({}))).await {
        Ok((status, _)) if (200..300).contains(&status) => json_resp(json!({"ret": 0, "action": "tag", "repository": repo, "tag": tag})),
        Ok((status, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker image tag HTTP {status}: {}", String::from_utf8_lossy(&bytes))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_image_history(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let path = format!("/images/{}/history", docker_enc(&key));
    match docker_http(&state, Method::GET, &path, None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => {
            let list = v.as_array().cloned().unwrap_or_default();
            json_resp(json!({"ret": 0, "history": list, "list": list}))
        }
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "key": key})),
    }
}

pub async fn docker_image_tags(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let path = format!("/images/{}/json", docker_enc(&key));
    match docker_http(&state, Method::GET, &path, None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => {
            let tags = v.get("RepoTags").cloned().unwrap_or_else(|| json!([]));
            json_resp(json!({"ret": 0, "tags": tags, "repo_tags": tags}))
        }
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "key": key})),
    }
}

pub async fn docker_image_containers(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let image_ref = q(&uri, "image_ref").or_else(|| q(&uri, "image")).unwrap_or_default();
    let reference_filter = q(&uri, "reference_filter").unwrap_or_default();
    let tracked_only = q(&uri, "tracked_ref_only").map(|v| matches!(v.as_str(), "true" | "1" | "yes")).unwrap_or(false);
    let image_id = docker_inspect_image(&state, &image_ref)
        .await
        .and_then(|v| v.get("Id").and_then(|x| x.as_str()).map(|s| s.to_string()))
        .unwrap_or_default();
    let mut out = docker_containers_using_image(&state, &image_ref, &image_id).await;
    if tracked_only || !reference_filter.is_empty() {
        let wanted = if reference_filter.is_empty() { image_ref.clone() } else { reference_filter.clone() };
        let mut kept: Vec<Value> = Vec::new();
        for c in out.into_iter() {
            let cid = c.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let img = c.get("Image").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut ok = !wanted.is_empty() && img == wanted;
            if !ok && !cid.is_empty() {
                if let Ok(insp) = docker_inspect_container(&state, &cid).await {
                    if let Some(cfg_img) = insp.pointer("/Config/Image").and_then(|v| v.as_str()) {
                        ok = docker_ref_equivalent(cfg_img, &wanted);
                    }
                }
            }
            if !tracked_only && !reference_filter.is_empty() {
                ok = true;
            }
            if ok {
                kept.push(c);
            }
        }
        out = kept;
    }
    json_resp(json!({"ret": 0, "containers": out.clone(), "list": out}))
}

pub async fn docker_image_backup_tag(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let image_ref = b.get("image_ref").or_else(|| b.get("image")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if image_ref.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "image_ref is required"}));
    }
    let mut image_id = String::new();
    if let Ok((s, bytes)) = docker_http(&state, Method::GET, &format!("/images/{}/json", docker_enc(&image_ref)), None).await {
        if s < 400 {
            if let Ok(v) = docker_json_body(s, &bytes) {
                image_id = v.get("Id").and_then(|x| x.as_str()).unwrap_or("").to_string();
            }
        }
    }
    if image_id.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "image not found", "image_ref": image_ref}));
    }
    let (repo, tag) = docker_split_image_tag(&image_ref);
    let original_tag = tag.unwrap_or_else(|| "latest".to_string());
    let backup_tag = format!(
        "{repo}:{original_tag}_{}_{}_luckydocker",
        chrono::Local::now().format("%Y%m%d"),
        random_key(8).to_ascii_lowercase()
    );
    let suffix = backup_tag[repo.len() + 1..].to_string();
    let path = format!("/images/{}/tag?repo={}&tag={}", docker_enc(&image_id), docker_enc(&repo), docker_enc(&suffix));
    match docker_http(&state, Method::POST, &path, Some(json!({}))).await {
        Ok((s, _)) if (200..300).contains(&s) => json_resp(json!({
            "ret": 0,
            "backup_tag": suffix,
            "backup_image_ref": backup_tag,
            "image_ref": image_ref,
            "image_id": image_id
        })),
        Ok((s, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker tag HTTP {s}: {}", String::from_utf8_lossy(&bytes))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_image_search(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let _ = (state, body);
    json_resp(json!({"ret": 1, "msg": "image search requires registry network access which is not enabled", "results": []}))
}

// ================= Docker image upgrade ("换底层镜像") & advanced image ops =================

fn docker_image_status_store() -> &'static Mutex<HashMap<String, Value>> {
    static S: OnceLock<Mutex<HashMap<String, Value>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

fn docker_check_time_secs() -> f64 {
    std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

fn docker_norm_digest(s: &str) -> String {
    s.trim().trim_start_matches("sha256:").to_ascii_lowercase()
}

fn docker_digest_matches(a: &str, b: &str) -> bool {
    let (a, b) = (docker_norm_digest(a), docker_norm_digest(b));
    if a.is_empty() || b.is_empty() {
        return false;
    }
    a == b || (a.len() >= 12 && b.starts_with(&a)) || (b.len() >= 12 && a.starts_with(&b))
}

fn docker_ref_parts(image_ref: &str) -> (String, String) {
    if let Some((repo, _)) = image_ref.split_once('@') {
        return (repo.to_string(), String::new());
    }
    match docker_split_image_tag(image_ref) {
        (repo, Some(tag)) => (repo, tag),
        (repo, None) => (repo, "latest".to_string()),
    }
}

fn docker_image_local_digest(inspect: &Value, repo: &str) -> String {
    let want = format!("{repo}@");
    if let Some(arr) = inspect.get("RepoDigests").and_then(|v| v.as_array()) {
        for d in arr {
            if let Some(s) = d.as_str() {
                if s.starts_with(&want) {
                    if let Some((_, dig)) = s.split_once('@') {
                        return dig.to_string();
                    }
                }
            }
        }
        if let Some(first) = arr.first().and_then(|v| v.as_str()) {
            if let Some((_, dig)) = first.split_once('@') {
                return dig.to_string();
            }
        }
    }
    inspect.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string()
}

async fn docker_inspect_image(state: &Arc<AppState>, key: &str) -> Option<Value> {
    if key.trim().is_empty() {
        return None;
    }
    let path = format!("/images/{}/json", docker_enc(key));
    match docker_http(state, Method::GET, &path, None).await {
        Ok((s, b)) if (200..300).contains(&s) => docker_json_body(s, &b).ok(),
        _ => None,
    }
}

fn docker_registry_failure_cache() -> &'static Mutex<Option<(String, std::time::Instant)>> {
    static C: OnceLock<Mutex<Option<(String, std::time::Instant)>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(None))
}

fn docker_registry_failure_get() -> Option<String> {
    let g = docker_registry_failure_cache().lock();
    if let Some((msg, at)) = g.as_ref() {
        if at.elapsed() < Duration::from_secs(60) {
            return Some(msg.clone());
        }
    }
    None
}

fn docker_registry_failure_set(msg: &str) {
    *docker_registry_failure_cache().lock() = Some((msg.to_string(), std::time::Instant::now()));
}

async fn docker_distribution_digest(state: &Arc<AppState>, repo: &str, tag: &str) -> Result<String, String> {
    if let Some(msg) = docker_registry_failure_get() {
        return Err(msg);
    }
    let mut path = format!("/distribution/{}/json", docker_enc(repo));
    if !tag.is_empty() {
        path.push_str(&format!("?tag={}", docker_enc(tag)));
    }
    let res = tokio::time::timeout(Duration::from_secs(10), docker_http(state, Method::GET, &path, None)).await;
    match res {
        Err(_) => {
            let m = "registry lookup timed out".to_string();
            docker_registry_failure_set(&m);
            Err(m)
        }
        Ok(Ok((s, b))) if (200..300).contains(&s) => {
            docker_registry_failure_clear_cache_slot();
            match docker_json_body(s, &b).ok().and_then(|v| v.pointer("/Descriptor/digest").and_then(|x| x.as_str()).map(|x| x.to_string())) {
                Some(d) => Ok(d),
                None => Err("distribution response missing digest".to_string()),
            }
        }
        Ok(Ok((s, b))) => {
            let m = format!("docker distribution HTTP {s}: {}", String::from_utf8_lossy(&b).trim().to_string());
            docker_registry_failure_set(&m);
            Err(m)
        }
        Ok(Err(e)) => {
            docker_registry_failure_set(&e);
            Err(e)
        }
    }
}

fn docker_registry_failure_clear_cache_slot() {
    *docker_registry_failure_cache().lock() = None;
}

type DockerChunks = tokio::sync::mpsc::UnboundedReceiver<Result<Bytes, String>>;

async fn docker_stream(state: &Arc<AppState>, method: Method, path: &str, content_type: Option<&str>, payload: Bytes) -> Result<(u16, DockerChunks), String> {
    let socket = docker_socket(state);
    let connect = tokio::time::timeout(Duration::from_secs(3), tokio::net::UnixStream::connect(&socket))
        .await
        .map_err(|_| format!("docker socket connect timeout: {socket}"))?
        .map_err(|e| format!("docker socket {socket}: {e}"))?;
    let io = hyper_util::rt::TokioIo::new(connect);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.map_err(|e| format!("docker http handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "localhost")
        .header(header::CONNECTION, "close");
    if let Some(ct) = content_type {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    let req = builder.body(Full::new(payload)).map_err(|e| format!("docker request build: {e}"))?;
    let resp = tokio::time::timeout(Duration::from_secs(60), sender.send_request(req))
        .await
        .map_err(|_| "docker request timeout".to_string())?
        .map_err(|e| format!("docker request: {e}"))?;
    let status = resp.status().as_u16();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut body = resp.into_body();
        loop {
            match tokio::time::timeout(Duration::from_secs(600), body.frame()).await {
                Err(_) => {
                    let _ = tx.send(Err("docker response idle timeout".to_string()));
                    break;
                }
                Ok(None) => break,
                Ok(Some(Ok(frame))) => {
                    if let Some(data) = frame.data_ref() {
                        if tx.send(Ok(Bytes::copy_from_slice(data))).is_err() {
                            break;
                        }
                    }
                }
                Ok(Some(Err(e))) => {
                    let _ = tx.send(Err(format!("docker response body: {e}")));
                    break;
                }
            }
        }
    });
    Ok((status, rx))
}

async fn docker_stream_collect(rx: &mut DockerChunks, cap: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = rx.recv().await {
        let chunk = chunk?;
        if out.len() < cap {
            let take = (cap - out.len()).min(chunk.len());
            out.extend_from_slice(&chunk[..take]);
        }
    }
    Ok(out)
}

fn docker_stream_lines(bytes: &[u8]) -> (Vec<String>, Vec<String>) {
    let text = String::from_utf8_lossy(bytes).to_string();
    let mut lines: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(line) {
            if let Some(err) = v
                .get("errorDetail")
                .and_then(|x| x.get("message"))
                .or_else(|| v.get("error"))
                .and_then(|x| x.as_str())
            {
                errors.push(err.to_string());
                continue;
            }
            if let Some(st) = v.get("stream").and_then(|x| x.as_str()) {
                for l in st.lines() {
                    let l = l.trim_end();
                    if !l.trim().is_empty() {
                        lines.push(l.to_string());
                    }
                }
                continue;
            }
            if let Some(st) = v.get("status").and_then(|x| x.as_str()) {
                lines.push(format!("[{st}]"));
                continue;
            }
            continue;
        }
        lines.push(line.to_string());
    }
    (lines, errors)
}

async fn docker_pull_stream(state: &Arc<AppState>, from_image: &str, tag: Option<&str>) -> Result<Vec<String>, String> {
    let mut path = format!("/images/create?fromImage={}", docker_enc(from_image));
    if let Some(t) = tag {
        if !t.is_empty() {
            path.push_str(&format!("&tag={}", docker_enc(t)));
        }
    }
    let (status, mut rx) = docker_stream(state, Method::POST, &path, None, Bytes::new()).await?;
    let bytes = docker_stream_collect(&mut rx, 4 * 1024 * 1024).await?;
    let (lines, errors) = docker_stream_lines(&bytes);
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    if !(200..300).contains(&status) {
        let tail: String = lines.iter().rev().take(8).cloned().collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" | ");
        return Err(format!("docker pull HTTP {status}: {}", if tail.is_empty() { String::from_utf8_lossy(&bytes).trim().to_string() } else { tail }));
    }
    Ok(lines)
}

fn docker_ref_equivalent(a: &str, b: &str) -> bool {
    fn norm(s: &str) -> String {
        let s = s.trim();
        let s = s.strip_prefix("docker.io/").unwrap_or(s);
        let s = s.strip_prefix("index.docker.io/").unwrap_or(s);
        let s = s.strip_prefix("library/").unwrap_or(s);
        s.to_string()
    }
    !a.trim().is_empty() && !b.trim().is_empty() && norm(a) == norm(b)
}

// Docker rewrites `Container.Image` to the image ID once the repo:tag moves to a
// newer image, so the authoritative reference is `Config.Image` from inspect.
async fn docker_containers_using_image(state: &Arc<AppState>, image_ref: &str, image_id: &str) -> Vec<Value> {
    let list = match docker_http(state, Method::GET, "/containers/json?all=1", None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => v.as_array().cloned().unwrap_or_default(),
        Err(_) => return Vec::new(),
    };
    let mut out: Vec<Value> = Vec::new();
    for c in list {
        let img = c.get("Image").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let iid = c.get("ImageID").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let cid = c.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let mut matched = (!image_id.is_empty() && iid == image_id) || (!image_ref.is_empty() && img == image_ref);
        if !matched && !image_ref.is_empty() && !cid.is_empty() {
            if let Ok(insp) = docker_inspect_container(state, &cid).await {
                if let Some(cfg_img) = insp.pointer("/Config/Image").and_then(|v| v.as_str()) {
                    matched = docker_ref_equivalent(cfg_img, image_ref);
                }
            }
        }
        if matched {
            out.push(docker_container_view(c));
        }
    }
    out
}

fn docker_self_container_candidates() -> Vec<String> {
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string();
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    if !hostname.is_empty() {
        out.push(hostname);
    }
    for part in cgroup.split(|c: char| !c.is_ascii_hexdigit()) {
        if part.len() >= 12 && part.len() <= 64 {
            out.push(part.to_string());
        }
    }
    out
}

async fn docker_self_container_ids(state: &Arc<AppState>) -> Vec<String> {
    let candidates = docker_self_container_candidates();
    let list = match docker_http(state, Method::GET, "/containers/json?all=1", None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => v.as_array().cloned().unwrap_or_default(),
        Err(_) => return Vec::new(),
    };
    list.iter()
        .filter_map(|c| {
            let id = c.get("Id").and_then(|v| v.as_str()).unwrap_or("");
            if id.is_empty() {
                return None;
            }
            if candidates.iter().any(|cand| !cand.is_empty() && (id.starts_with(cand.as_str()) || cand.starts_with(id))) {
                Some(id.to_string())
            } else {
                None
            }
        })
        .collect()
}

async fn docker_check_image_update(state: &Arc<AppState>, image_ref: &str, image_id_hint: &str, pull_if_missing: bool) -> Value {
    let (repo, tag) = docker_ref_parts(image_ref);
    let mut local = docker_inspect_image(state, image_ref).await;
    let mut local_id = local.as_ref().and_then(|v| v.get("Id")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    if local.is_none() && !image_id_hint.is_empty() {
        local = docker_inspect_image(state, image_id_hint).await;
        local_id = local.as_ref().and_then(|v| v.get("Id")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    }
    if local_id.is_empty() {
        local_id = image_id_hint.to_string();
    }
    let mut local_digest = local.as_ref().map(|v| docker_image_local_digest(v, &repo)).unwrap_or_default();
    let mut has_update = false;
    let mut method = "skipped".to_string();
    let mut remote_digest = String::new();
    let mut reason = String::new();
    let mut error = String::new();
    let mut image_pulled = false;
    let old_image_id = local_id.clone();
    let mut new_image_id = local_id.clone();
    if local.is_none() {
        method = "error".to_string();
        error = format!("image not found: {image_ref}");
    } else if tag.is_empty() && image_ref.contains('@') {
        method = "skipped".to_string();
    } else {
        match docker_distribution_digest(state, &repo, &tag).await {
            Ok(d) => {
                remote_digest = d;
                method = "digest".to_string();
                has_update = !local_digest.is_empty() && !docker_digest_matches(&remote_digest, &local_digest);
            }
            Err(e) => {
                if pull_if_missing {
                    match docker_pull_stream(state, &repo, Some(tag.as_str())).await {
                        Ok(_) => {
                            image_pulled = true;
                            if let Some(insp) = docker_inspect_image(state, image_ref).await {
                                new_image_id = insp.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                local_digest = docker_image_local_digest(&insp, &repo);
                            }
                            if let Ok(d) = docker_distribution_digest(state, &repo, &tag).await {
                                remote_digest = d;
                                method = "digest".to_string();
                                has_update = !local_digest.is_empty() && !docker_digest_matches(&remote_digest, &local_digest);
                            } else {
                                method = "pull".to_string();
                                has_update = !new_image_id.is_empty() && new_image_id != old_image_id;
                                if !has_update {
                                    remote_digest = local_digest.clone();
                                }
                            }
                        }
                        Err(pe) => {
                            method = "pull_required".to_string();
                            reason = "registry_unavailable".to_string();
                            error = if e.is_empty() { pe } else { e };
                        }
                    }
                } else {
                    method = "pull_required".to_string();
                    reason = "registry_unavailable".to_string();
                    error = e;
                }
            }
        }
    }
    let containers = docker_containers_using_image(state, image_ref, &local_id).await;
    let mut outdated: Vec<String> = Vec::new();
    for c in &containers {
        let cid = c.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let cimg = c.get("ImageID").and_then(|v| v.as_str()).unwrap_or("");
        if !local_id.is_empty() && !cimg.is_empty() && cimg != local_id {
            outdated.push(cid);
        }
    }
    if !outdated.is_empty() {
        has_update = true;
        if method == "pull_required" || method == "skipped" {
            method = "digest".to_string();
            if reason.is_empty() {
                reason = "container_image_drift".to_string();
            }
        }
        // The tag already points at the newer image (it is on disk); only the
        // containers are stale, so the panel can go straight to the upgrade step.
        if local.is_some() && !method.is_empty() && method != "error" {
            image_pulled = true;
        }
    }
    if method == "error" {
        has_update = false;
    }
    if new_image_id.is_empty() {
        new_image_id = local_id.clone();
    }
    let mut data = json!({
        "image_id": local_id,
        "image_ref": image_ref,
        "has_update": has_update,
        "check_method": method,
        "check_time": docker_check_time_secs(),
        "local_digest": local_digest,
        "remote_digest": remote_digest,
        "original_image_ref": image_ref,
        "target_image_ref": image_ref,
        "pull_image_ref": image_ref,
        "old_image_id": old_image_id,
        "new_image_id": new_image_id,
        "image_pulled": image_pulled,
        "reason": reason,
        "error": error,
        "container_count": containers.len(),
        "containers_outdated": outdated.len()
    });
    if let Some(o) = data.as_object_mut() {
        let is_backup = o
            .get("image_ref")
            .and_then(|v| v.as_str())
            .map(|r| {
                let (_, t) = docker_ref_parts(r);
                let re_like = t.ends_with("_luckydocker");
                re_like
            })
            .unwrap_or(false);
        o.insert("is_backup".to_string(), json!(is_backup));
    }
    data
}

fn docker_status_upsert(data: &Value) {
    let image_id = data.get("image_id").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if image_id.is_empty() {
        return;
    }
    let image_ref = data.get("image_ref").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut store = docker_image_status_store().lock();
    let entry = store.entry(image_id.clone()).or_insert_with(|| {
        json!({
            "image_id": image_id,
            "image_refs": [],
            "has_update": false,
            "check_method": "",
            "check_time": 0.0,
            "local_digest": "",
            "remote_digest": "",
            "dismissed": false,
            "reference_checks": {}
        })
    });
    let prev_update = entry.get("has_update").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut refs: Vec<String> = entry
        .get("image_refs")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    if !image_ref.is_empty() && !refs.iter().any(|r| r == &image_ref) {
        refs.push(image_ref.clone());
    }
    let new_update = data.get("has_update").and_then(|v| v.as_bool()).unwrap_or(false);
    if let Some(o) = entry.as_object_mut() {
        o.insert("image_refs".to_string(), json!(refs));
        for k in [
            "has_update",
            "check_method",
            "check_time",
            "local_digest",
            "remote_digest",
            "new_image_id",
            "old_image_id",
            "image_pulled",
            "reason",
            "error",
        ] {
            if let Some(v) = data.get(k) {
                o.insert(k.to_string(), v.clone());
            }
        }
        if new_update && !prev_update {
            o.insert("dismissed".to_string(), json!(false));
        }
    }
    if !image_ref.is_empty() {
        let rc_ready = entry.get("reference_checks").and_then(|v| v.as_object()).is_some();
        if !rc_ready {
            if let Some(o) = entry.as_object_mut() {
                o.insert("reference_checks".to_string(), json!({}));
            }
        }
        if let Some(rc) = entry.get_mut("reference_checks").and_then(|v| v.as_object_mut()) {
            rc.insert(image_ref, data.clone());
        }
    }
}

pub async fn docker_image_upgrade_status(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let _ = state;
    let filter = q(&uri, "image_ref").unwrap_or_default();
    let store = docker_image_status_store().lock().clone();
    let mut data = Map::new();
    for (k, v) in store.iter() {
        if !filter.is_empty() {
            let refs = v.get("image_refs").and_then(|x| x.as_array()).cloned().unwrap_or_default();
            if !refs.iter().any(|r| r.as_str() == Some(filter.as_str())) {
                continue;
            }
        }
        data.insert(k.clone(), v.clone());
    }
    json_resp(json!({
        "ret": 0,
        "data": data,
        "status": data,
        "upgrades": data,
        "active": false,
        "tasks": {},
        "items": []
    }))
}

pub async fn docker_image_upgrade_status_clear(State(state): State<Arc<AppState>>) -> Response {
    let _ = state;
    docker_image_status_store().lock().clear();
    json_resp(json!({"ret": 0, "cleared": true}))
}

pub async fn docker_image_upgrade_check(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let image_ref = b
        .get("image_ref")
        .or_else(|| b.get("image"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let image_id_hint = b.get("image_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if image_ref.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "image_ref is required"}));
    }
    let pull_if_missing = b
        .get("pull_if_missing_digest")
        .or_else(|| b.get("pull_if_missing"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let data = docker_check_image_update(&state, &image_ref, &image_id_hint, pull_if_missing).await;
    docker_status_upsert(&data);
    if data.get("check_method").and_then(|v| v.as_str()) == Some("error") {
        let msg = data.get("error").and_then(|v| v.as_str()).unwrap_or("image check failed").to_string();
        return json_resp(json!({"ret": 1, "msg": msg, "data": data}));
    }
    let mut out = data.clone();
    if let Some(o) = out.as_object_mut() {
        o.insert("ret".to_string(), json!(0));
        o.insert("data".to_string(), data.clone());
    }
    json_resp(out)
}

pub async fn docker_image_upgrade_check_metadata(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let image_ref = b
        .get("image_ref")
        .or_else(|| b.get("image"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let image_id_hint = b.get("image_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if image_ref.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "image_ref is required"}));
    }
    let pull_if_missing = b.get("pull_if_missing_digest").and_then(|v| v.as_bool()).unwrap_or(false);
    let data = docker_check_image_update(&state, &image_ref, &image_id_hint, pull_if_missing).await;
    docker_status_upsert(&data);
    let method = data.get("check_method").and_then(|v| v.as_str()).unwrap_or("");
    if method == "error" {
        return json_resp(json!({"ret": 1, "msg": data.get("error").cloned().unwrap_or(json!("image check failed")), "data": data}));
    }
    json_resp(json!({"ret": 0, "data": data}))
}

pub async fn docker_image_upgrade_dismiss(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let _ = state;
    let b = parse_body(&body);
    let image_id = b.get("image_id").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let image_ref = b.get("image_ref").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let mut store = docker_image_status_store().lock();
    let mut dismissed = 0usize;
    if !image_id.is_empty() {
        if let Some(entry) = store.get_mut(&image_id) {
            if let Some(o) = entry.as_object_mut() {
                o.insert("dismissed".to_string(), json!(true));
                if !image_ref.is_empty() {
                    if let Some(rc) = o.get_mut("reference_checks").and_then(|v| v.as_object_mut()) {
                        if let Some(r) = rc.get_mut(&image_ref).and_then(|v| v.as_object_mut()) {
                            r.insert("dismissed".to_string(), json!(true));
                        }
                    }
                }
            }
            dismissed += 1;
        }
    } else if !image_ref.is_empty() {
        for entry in store.values_mut() {
            let refs = entry.get("image_refs").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            if refs.iter().any(|r| r.as_str() == Some(image_ref.as_str())) {
                if let Some(o) = entry.as_object_mut() {
                    o.insert("dismissed".to_string(), json!(true));
                }
                dismissed += 1;
            }
        }
    }
    json_resp(json!({"ret": 0, "dismissed": dismissed, "image_id": image_id, "image_ref": image_ref}))
}

pub async fn docker_image_upgrade_check_ws(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let image_ref = q(&uri, "image_ref").or_else(|| q(&uri, "image")).unwrap_or_default();
    let container_id = q(&uri, "container_id").unwrap_or_default();
    if image_ref.trim().is_empty() {
        return json_resp(json!({"ret": 1, "msg": "image_ref is required"}));
    }
    ws.on_upgrade(move |socket| docker_image_upgrade_check_loop(socket, state, image_ref, container_id))
}

async fn docker_image_upgrade_check_loop(socket: axum::extract::ws::WebSocket, state: Arc<AppState>, image_ref: String, container_id: String) {
    use futures_util::SinkExt;
    use futures_util::StreamExt;
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
    {
        let state = state.clone();
        let tx = tx.clone();
        let image_ref = image_ref.clone();
        let container_id = container_id.clone();
        tokio::spawn(async move {
            let image_ref = image_ref;
            let _ = tx.send(json!({"type": "progress", "progress": 4, "step": "init", "message": "开始检查镜像更新"}));
            let _ = tx.send(json!({"type": "progress", "progress": 18, "step": "inspect", "message": "读取本地镜像信息"}));
            let data = docker_check_image_update(&state, &image_ref, &container_id, true).await;
            let method = data.get("check_method").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let _ = tx.send(json!({"type": "progress", "progress": 72, "step": "compare", "message": "比较镜像版本"}));
            docker_status_upsert(&data);
            if method != "error" {
                let _ = tx.send(json!({"type": "progress", "progress": 96, "step": "finalize", "message": "检测完成"}));
            }
            let _ = tx.send(json!({"type": "complete", "data": data}));
        });
    }
    drop(tx);
    loop {
        tokio::select! {
            next = rx.recv() => {
                match next {
                    Some(v) => {
                        if sink.send(axum::extract::ws::Message::Text(v.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            msg = stream.next() => {
                match msg {
                    Some(Ok(axum::extract::ws::Message::Text(t))) => {
                        let v: Value = serde_json::from_str(&t).unwrap_or(json!({}));
                        match v.get("type").and_then(|x| x.as_str()).unwrap_or("") {
                            "ping" => {
                                let _ = sink
                                    .send(axum::extract::ws::Message::Text(json!({"type": "pong"}).to_string().into()))
                                    .await;
                            }
                            "cancel" => {
                                let _ = sink
                                    .send(axum::extract::ws::Message::Text(json!({"type": "cancelled"}).to_string().into()))
                                    .await;
                                break;
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(axum::extract::ws::Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

pub async fn docker_image_upgrade_cleanup(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let action = b.get("action").and_then(|v| v.as_str()).unwrap_or("retry").to_string();
    let mut ids: Vec<String> = Vec::new();
    for key in ["image_ids", "old_image_ids"] {
        if let Some(arr) = b.get(key).and_then(|v| v.as_array()) {
            for v in arr {
                if let Some(s) = v.as_str() {
                    if !s.is_empty() {
                        ids.push(s.to_string());
                    }
                }
            }
        }
    }
    if let Some(s) = b.get("image_id").and_then(|v| v.as_str()) {
        if !s.is_empty() {
            ids.push(s.to_string());
        }
    }
    ids.sort();
    ids.dedup();
    let mut removed: Vec<String> = Vec::new();
    let mut failed: Vec<Value> = Vec::new();
    for id in ids {
        let path = format!("/images/{}?force=false&noprune=false", docker_enc(&id));
        match docker_http(&state, Method::DELETE, &path, None).await {
            Ok((s, _)) if (200..300).contains(&s) => removed.push(id),
            Ok((s, bytes)) => failed.push(json!({"image_id": id, "error": format!("HTTP {s}: {}", String::from_utf8_lossy(&bytes).trim())})),
            Err(e) => failed.push(json!({"image_id": id, "error": e})),
        }
    }
    json_resp(json!({
        "ret": 0,
        "action": action,
        "cleaned": true,
        "removed": removed,
        "failed": failed,
        "removed_count": removed.len()
    }))
}

pub async fn docker_image_remove_saved_digest(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let _ = state;
    let b = parse_body(&body);
    let id = b
        .get("image_id")
        .or_else(|| b.get("image_ref"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if id.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "image_id is required"}));
    }
    let mut store = docker_image_status_store().lock();
    let mut removed: Vec<String> = Vec::new();
    if store.remove(&id).is_some() {
        removed.push(id.clone());
    }
    let keys: Vec<String> = store
        .iter()
        .filter(|(_, v)| {
            v.get("image_refs")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().any(|r| r.as_str() == Some(id.as_str())))
                .unwrap_or(false)
        })
        .map(|(k, _)| k.clone())
        .collect();
    for k in keys {
        store.remove(&k);
        removed.push(k);
    }
    json_resp(json!({"ret": 0, "removed": removed, "image_id": id}))
}

fn docker_plan_revision(rows: &[Value], request: &Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(serde_json::to_vec(rows).unwrap_or_default());
    hasher.update(b"|");
    let mut keys: Vec<&String> = request.as_object().map(|o| o.keys().collect()).unwrap_or_default();
    keys.sort();
    for k in keys {
        if k == "plan_revision" || k == "request_key" {
            continue;
        }
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(serde_json::to_vec(request.get(k).unwrap_or(&Value::Null)).unwrap_or_default());
        hasher.update(b";");
    }
    format!("{:x}", hasher.finalize())
}

pub async fn docker_image_upgrade_plan(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let req = parse_body(&body);
    let image_ref = req
        .get("image_ref")
        .or_else(|| req.get("image"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if image_ref.is_empty() {
        return json_resp(json!({"ret": 1, "code": "image_upgrade_target_missing", "msg": "image_ref is required"}));
    }
    let mut local = docker_inspect_image(&state, &image_ref).await;
    if local.is_none() {
        let (repo, tag) = docker_ref_parts(&image_ref);
        if docker_pull_stream(&state, &repo, Some(tag.as_str())).await.is_ok() {
            local = docker_inspect_image(&state, &image_ref).await;
        }
    }
    let Some(local) = local else {
        return json_resp(json!({"ret": 1, "code": "image_upgrade_target_missing", "msg": format!("image not found: {image_ref}")}));
    };
    let target_id = local.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let requested: Vec<String> = req
        .get("container_ids")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    let containers = docker_containers_using_image(&state, &image_ref, &target_id).await;
    let self_ids = docker_self_container_ids(&state).await;
    let mut rows: Vec<Value> = Vec::new();
    for c in containers {
        let cid = c.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if cid.is_empty() {
            continue;
        }
        if !requested.is_empty() && !requested.iter().any(|r| cid.starts_with(r.as_str()) || r.starts_with(&cid)) {
            continue;
        }
        let project = c.get("compose_project").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let service = c.get("compose_service").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let state_txt = c.get("State").and_then(|v| v.as_str()).unwrap_or("unknown").to_string();
        let cur_image_id = c.get("ImageID").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let name = c
            .get("Names")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim_start_matches('/')
            .to_string();
        rows.push(json!({
            "container_id": cid,
            "name": name,
            "project": project,
            "service": service,
            "compose_project": project,
            "state": state_txt,
            "image_id": cur_image_id,
            "target_image_id": target_id,
            "action": if project.is_empty() { "upgrade" } else { "rebuild" },
            "needs_recreate": cur_image_id != target_id,
            "self_container": self_ids.iter().any(|s| s == &cid)
        }));
    }
    if rows.is_empty() {
        return json_resp(json!({
            "ret": 1,
            "code": "image_upgrade_no_containers",
            "msg": format!("no containers use image {image_ref}"),
            "plan": {"rows": [], "revision": "", "request": req}
        }));
    }
    let self_update = rows.iter().any(|r| r.get("self_container").and_then(|v| v.as_bool()).unwrap_or(false));
    let counts = json!({
        "upgrade": rows.iter().filter(|r| r.get("action").and_then(|v| v.as_str()) == Some("upgrade")).count(),
        "rebuild": rows.iter().filter(|r| r.get("action").and_then(|v| v.as_str()) == Some("rebuild")).count(),
        "total": rows.len()
    });
    let revision = docker_plan_revision(&rows, &req);
    let mut plan_request = req.clone();
    if let Some(o) = plan_request.as_object_mut() {
        o.insert("plan_revision".to_string(), json!(revision));
        o.insert("image_ref".to_string(), json!(image_ref));
        if o.get("container_ids").and_then(|v| v.as_array()).map(|a| a.is_empty()).unwrap_or(true) {
            let ids: Vec<String> = rows
                .iter()
                .filter_map(|r| r.get("container_id").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .collect();
            o.insert("container_ids".to_string(), json!(ids));
        }
    }
    json_resp(json!({
        "ret": 0,
        "schema_version": 1,
        "plan": {
            "revision": revision,
            "request": plan_request,
            "rows": rows,
            "counts": counts,
            "self_update": self_update,
            "image_ref": image_ref,
            "target_image_id": target_id
        },
        "rows": rows,
        "self_update": self_update,
        "counts": counts
    }))
}

async fn docker_upgrade_one_container(state: &Arc<AppState>, container_id: &str, image_ref: &str) -> Value {
    let insp = match docker_inspect_container(state, container_id).await {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "container_id": container_id,
                "container_name": "",
                "status": "failed",
                "error": e
            })
        }
    };
    let name = insp.get("Name").and_then(|v| v.as_str()).unwrap_or("").trim_start_matches('/').to_string();
    let labels = insp.pointer("/Config/Labels").cloned().unwrap_or(json!({}));
    let project = labels.get("com.docker.compose.project").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let old_image_id = insp.get("Image").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut config = insp.get("Config").cloned().unwrap_or(json!({}));
    if let Some(o) = config.as_object_mut() {
        o.insert("Image".to_string(), json!(image_ref));
    }
    let host_config = insp.get("HostConfig").cloned().unwrap_or(json!({}));
    let request_key = format!("upgrade:{}:{}:{}", container_id, image_ref, docker_check_time_secs());
    let payload = json!({
        "name": name,
        "config": config,
        "hostConfig": host_config,
        "acknowledge_compose_drift": true,
        "auto_start": true,
        "remove_old": true,
        "request_key": request_key
    });
    let resp = docker_edit_container(state, container_id, &Bytes::from(payload.to_string())).await;
    let ok = resp.get("ret").and_then(|v| v.as_i64()) == Some(0);
    let status = if ok {
        if project.is_empty() {
            "upgraded"
        } else {
            "rebuilt"
        }
    } else {
        "failed"
    };
    json!({
        "container_id": container_id,
        "container_name": name,
        "compose_project": project,
        "status": status,
        "error": if ok { Value::Null } else { resp.get("msg").cloned().unwrap_or(json!("upgrade failed")) },
        "warnings": resp.get("warnings").cloned().unwrap_or(json!([])),
        "cleanup": resp.get("cleanup").cloned().unwrap_or(json!({"status": "completed"})),
        "old_image_id": old_image_id,
        "new_container_id": resp.get("container_id").cloned().unwrap_or(Value::Null)
    })
}

pub async fn docker_image_upgrade_containers_async(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let req = parse_body(&body);
    let image_ref = req
        .get("image_ref")
        .or_else(|| req.get("image"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if image_ref.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "image_ref is required"}));
    }
    let ids: Vec<String> = req
        .get("container_ids")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    let task = docker_new_task("image_upgrade", &format!("upgrading containers to {image_ref}"));
    let task_id = docker_task_push(task.clone());
    let state2 = state.clone();
    let image_ref2 = image_ref.clone();
    let task_id2 = task_id.clone();
    tokio::spawn(async move {
        docker_task_set_progress(&task_id2, 4, "preparing image upgrade");
        let (repo, tag) = docker_ref_parts(&image_ref2);
        let mut pull_error = String::new();
        if let Err(e) = docker_pull_stream(&state2, &repo, Some(tag.as_str())).await {
            pull_error = e;
        }
        let local = docker_inspect_image(&state2, &image_ref2).await;
        if local.is_none() {
            let msg = if pull_error.is_empty() {
                format!("image not available: {image_ref2}")
            } else {
                format!("image pull failed: {pull_error}")
            };
            docker_task_update(&task_id2, "failed", 100, &msg, Some(json!({"error": msg, "results": [], "summary": {}})));
            return;
        }
        let target_id = local
            .as_ref()
            .and_then(|v| v.get("Id"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        docker_task_set_progress(&task_id2, 12, "image ready");
        let mut container_ids = ids.clone();
        if container_ids.is_empty() {
            let found = docker_containers_using_image(&state2, &image_ref2, &target_id).await;
            container_ids = found
                .iter()
                .filter_map(|c| c.get("Id").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .collect();
        }
        let self_ids = docker_self_container_ids(&state2).await;
        let total = container_ids.len().max(1);
        let mut results: Vec<Value> = Vec::new();
        let mut old_images: Vec<String> = Vec::new();
        for (idx, cid) in container_ids.iter().enumerate() {
            let progress = 15 + (((idx as u64) * 80) / total as u64);
            docker_task_set_progress(&task_id2, progress, &format!("upgrading container {cid}"));
            if self_ids.iter().any(|s| s == cid) {
                docker_task_append_output(&task_id2, &format!("skip self container {cid}"));
                results.push(json!({
                    "container_id": cid,
                    "container_name": "",
                    "status": "skipped",
                    "error": Value::Null,
                    "warnings": ["self_container_requires_manual_restart"],
                    "cleanup": {"status": "completed"}
                }));
                continue;
            }
            let row = docker_upgrade_one_container(&state2, cid, &image_ref2).await;
            if let Some(old) = row.get("old_image_id").and_then(|v| v.as_str()) {
                if !old.is_empty() && old != target_id {
                    old_images.push(old.to_string());
                }
            }
            let ok = row.get("status").and_then(|v| v.as_str()).map(|s| s != "failed").unwrap_or(false);
            docker_task_append_output(
                &task_id2,
                &format!(
                    "{} {}: {}",
                    if ok { "ok" } else { "failed" },
                    cid,
                    row.get("error").and_then(|v| v.as_str()).unwrap_or("")
                ),
            );
            results.push(row);
        }
        let failed = results.iter().filter(|r| r.get("status").and_then(|v| v.as_str()) == Some("failed")).count();
        let skipped = results.iter().filter(|r| r.get("status").and_then(|v| v.as_str()) == Some("skipped")).count();
        let upgraded = results.iter().filter(|r| r.get("status").and_then(|v| v.as_str()) == Some("upgraded")).count();
        let rebuilt = results.iter().filter(|r| r.get("status").and_then(|v| v.as_str()) == Some("rebuilt")).count();
        old_images.sort();
        old_images.dedup();
        let summary = json!({
            "total": results.len(),
            "upgraded": upgraded,
            "rebuilt": rebuilt,
            "skipped": skipped,
            "failed": failed
        });
        let status = if failed == 0 { "success" } else if failed < results.len() { "partial" } else { "failed" };
        let message = format!("upgrade finished: {upgraded} upgraded, {rebuilt} rebuilt, {skipped} skipped, {failed} failed");
        docker_task_update(
            &task_id2,
            status,
            100,
            &message,
            Some(json!({
                "results": results,
                "summary": summary,
                "old_image_ids": old_images,
                "image_ref": image_ref2,
                "target_image_id": target_id,
                "pull_error": pull_error
            })),
        );
    });
    let t = docker_tasks_store()
        .lock()
        .iter()
        .find(|t| t.get("id").and_then(|v| v.as_str()) == Some(task_id.as_str()))
        .cloned()
        .unwrap_or(task);
    json_resp(json!({"ret": 0, "task_id": task_id, "task": t}))
}

// ---- advanced image operations: build / import / load / push / save / filesystem ----

fn docker_build_context_from_request(b: &Value) -> Result<(Vec<(String, Vec<u8>)>, String), String> {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut dockerfile_name = b
        .get("dockerfile_name")
        .or_else(|| b.get("dockerfile"))
        .and_then(|v| v.as_str())
        .filter(|s| s.contains("Dockerfile") || s.contains('/'))
        .unwrap_or("Dockerfile")
        .to_string();
    if let Some(obj) = b.get("files").or_else(|| b.get("context_files")).and_then(|v| v.as_object()) {
        for (name, content) in obj {
            let data = match content {
                Value::String(s) => {
                    if let Some(rest) = s.strip_prefix("base64:") {
                        base64::engine::general_purpose::STANDARD.decode(rest).map_err(|e| format!("invalid base64 in {name}: {e}"))?
                    } else {
                        s.as_bytes().to_vec()
                    }
                }
                _ => content.to_string().into_bytes(),
            };
            files.push((name.trim_start_matches('/').to_string(), data));
        }
    }
    let dockerfile_text = b.get("dockerfile_content").or_else(|| b.get("dockerfile_text")).and_then(|v| v.as_str());
    if let Some(text) = dockerfile_text {
        if !files.iter().any(|(n, _)| n == &dockerfile_name) {
            files.push((dockerfile_name.clone(), text.as_bytes().to_vec()));
        }
    }
    if files.is_empty() {
        if let Some(text) = b.get("dockerfile").and_then(|v| v.as_str()) {
            if text.contains('\n') {
                files.push(("Dockerfile".to_string(), text.as_bytes().to_vec()));
                dockerfile_name = "Dockerfile".to_string();
            }
        }
    }
    if files.is_empty() {
        return Err("build requires files or dockerfile content".to_string());
    }
    Ok((files, dockerfile_name))
}

pub async fn docker_image_build(State(state): State<Arc<AppState>>, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let mut tag = String::new();
    let mut dockerfile_name = "Dockerfile".to_string();
    let mut nocache = false;
    let mut pull = false;
    let mut buildargs = Value::Null;
    let mut labels = Value::Null;
    let mut target = String::new();
    let mut networkmode = String::new();
    let context: Vec<u8>;
    if ct.contains("multipart/form-data") {
        let parsed = docker_parse_multipart_fields(&ct, &body);
        let Some(file) = parsed.file else {
            return json_resp(json!({"ret": 1, "msg": "missing build context archive"}));
        };
        context = file;
        tag = parsed.fields.get("tag").cloned().unwrap_or_default();
        if let Some(v) = parsed.fields.get("dockerfile") {
            dockerfile_name = v.clone();
        }
        nocache = parsed.fields.get("nocache").map(|v| v == "true" || v == "1").unwrap_or(false);
        pull = parsed.fields.get("pull").map(|v| v == "true" || v == "1").unwrap_or(false);
        if let Some(v) = parsed.fields.get("buildargs") {
            buildargs = serde_json::from_str(v).unwrap_or(Value::Null);
        }
        if let Some(v) = parsed.fields.get("labels") {
            labels = serde_json::from_str(v).unwrap_or(Value::Null);
        }
        if let Some(v) = parsed.fields.get("target") {
            target = v.clone();
        }
        if let Some(v) = parsed.fields.get("networkmode") {
            networkmode = v.clone();
        }
    } else {
        let b = parse_body(&body);
        tag = b
            .get("tag")
            .or_else(|| b.get("image"))
            .or_else(|| b.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if let (true, Some(repo),) = (tag.is_empty(), b.get("repository").and_then(|v| v.as_str())) {
            let t = b.get("version").or_else(|| b.get("image_tag")).and_then(|v| v.as_str()).unwrap_or("latest");
            tag = format!("{repo}:{t}");
        }
        nocache = b.get("nocache").and_then(|v| v.as_bool()).unwrap_or(false);
        pull = b.get("pull").and_then(|v| v.as_bool()).unwrap_or(false);
        buildargs = b.get("buildargs").or_else(|| b.get("build_args")).cloned().unwrap_or(Value::Null);
        labels = b.get("labels").cloned().unwrap_or(Value::Null);
        target = b.get("target").and_then(|v| v.as_str()).unwrap_or("").to_string();
        networkmode = b.get("networkmode").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if let Some(b64) = b
            .get("context_tar_base64")
            .or_else(|| b.get("context_tar"))
            .or_else(|| b.get("tar_base64"))
            .and_then(|v| v.as_str())
        {
            let payload = b64.split_once("base64,").map(|(_, r)| r).unwrap_or(b64);
            match base64::engine::general_purpose::STANDARD.decode(payload.trim()) {
                Ok(v) => context = v,
                Err(e) => return json_resp(json!({"ret": 1, "msg": format!("invalid context_tar_base64: {e}")})),
            }
        } else {
            match docker_build_context_from_request(&b) {
                Ok((files, name)) => {
                    dockerfile_name = name;
                    context = docker_tar_build(&files);
                }
                Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
            }
        }
    }
    if tag.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "tag is required"}));
    }
    let mut path = format!("/build?t={}&dockerfile={}&rm=1&forcerm=1&q=0", docker_enc(&tag), docker_enc(&dockerfile_name));
    if nocache {
        path.push_str("&nocache=1");
    }
    if pull {
        path.push_str("&pull=1");
    }
    if !target.is_empty() {
        path.push_str(&format!("&target={}", docker_enc(&target)));
    }
    if !networkmode.is_empty() {
        path.push_str(&format!("&networkmode={}", docker_enc(&networkmode)));
    }
    if buildargs.is_object() {
        path.push_str(&format!("&buildargs={}", docker_enc(&buildargs.to_string())));
    }
    if labels.is_object() {
        path.push_str(&format!("&labels={}", docker_enc(&labels.to_string())));
    }
    docker_build_run(&state, &tag, &dockerfile_name, context, nocache, pull, buildargs, labels, target, networkmode).await
}

async fn docker_build_run(
    state: &Arc<AppState>,
    tag: &str,
    dockerfile_name: &str,
    context: Vec<u8>,
    nocache: bool,
    pull: bool,
    buildargs: Value,
    labels: Value,
    target: String,
    networkmode: String,
) -> Response {
    let mut path = format!("/build?t={}&dockerfile={}&rm=1&forcerm=1&q=0", docker_enc(tag), docker_enc(dockerfile_name));
    if nocache {
        path.push_str("&nocache=1");
    }
    if pull {
        path.push_str("&pull=1");
    }
    if !target.is_empty() {
        path.push_str(&format!("&target={}", docker_enc(&target)));
    }
    if !networkmode.is_empty() {
        path.push_str(&format!("&networkmode={}", docker_enc(&networkmode)));
    }
    if buildargs.is_object() {
        path.push_str(&format!("&buildargs={}", docker_enc(&buildargs.to_string())));
    }
    if labels.is_object() {
        path.push_str(&format!("&labels={}", docker_enc(&labels.to_string())));
    }
    docker_build_execute(state, &path, tag, context).await
}

async fn docker_build_execute(state: &Arc<AppState>, path: &str, tag: &str, context: Vec<u8>) -> Response {
    let task = docker_new_task("image_build", &format!("building {tag}"));
    let task_id = docker_task_push(task);
    let (status, mut rx) = match docker_stream(state, Method::POST, path, Some("application/x-tar"), Bytes::from(context)).await {
        Ok(v) => v,
        Err(e) => {
            docker_task_update(&task_id, "failed", 100, &e, Some(json!({"error": e})));
            return json_resp(json!({"ret": 1, "msg": e, "task_id": task_id}));
        }
    };
    let bytes = match docker_stream_collect(&mut rx, 16 * 1024 * 1024).await {
        Ok(v) => v,
        Err(e) => {
            docker_task_update(&task_id, "failed", 100, &e, Some(json!({"error": e})));
            return json_resp(json!({"ret": 1, "msg": e, "task_id": task_id}));
        }
    };
    let (lines, errors) = docker_stream_lines(&bytes);
    let output = lines.join("\n");
    let mut image_id = String::new();
    let text = String::from_utf8_lossy(&bytes).to_string();
    for line in text.lines() {
        if let Ok(v) = serde_json::from_str::<Value>(line) {
            if let Some(id) = v.pointer("/aux/ID").and_then(|x| x.as_str()) {
                image_id = id.to_string();
            }
        }
    }
    if !errors.is_empty() || !(200..300).contains(&status) {
        let msg = if !errors.is_empty() {
            errors.join("; ")
        } else {
            let tail: String = lines.iter().rev().take(6).cloned().collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" | ");
            format!("docker build HTTP {status}: {tail}")
        };
        docker_task_update(&task_id, "failed", 100, &msg, Some(json!({"error": msg, "output": output})));
        return json_resp(json!({"ret": 1, "msg": msg, "tag": tag, "output": output, "task_id": task_id}));
    }
    if image_id.is_empty() {
        if let Some(insp) = docker_inspect_image(state, tag).await {
            image_id = insp.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        }
    }
    let result = json!({"status": "success", "tag": tag, "image_id": image_id, "output": output});
    docker_task_update(&task_id, "success", 100, "image built", Some(result.clone()));
    json_resp(json!({"ret": 0, "tag": tag, "image_id": image_id, "output": output, "result": result, "task_id": task_id}))
}

fn docker_zip_extract(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    if bytes.len() < 22 || &bytes[..4] != b"PK\x03\x04" {
        if bytes.len() < 4 || &bytes[..2] != b"PK" {
            return Err("not a zip archive".to_string());
        }
    }
    let mut eocd = None;
    let min = bytes.len().saturating_sub(66000);
    let mut i = bytes.len().saturating_sub(22);
    while i > min {
        if &bytes[i..i + 4] == b"PK\x05\x06" {
            eocd = Some(i);
            break;
        }
        i -= 1;
    }
    let Some(eocd) = eocd else {
        return Err("zip end of central directory not found".to_string());
    };
    let count = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
    let cd_off = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut pos = cd_off;
    for _ in 0..count {
        if pos + 46 > bytes.len() || &bytes[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes([bytes[pos + 10], bytes[pos + 11]]);
        let comp_size = u32::from_le_bytes([bytes[pos + 20], bytes[pos + 21], bytes[pos + 22], bytes[pos + 23]]) as usize;
        let name_len = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[pos + 30], bytes[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[pos + 32], bytes[pos + 33]]) as usize;
        let local_off = u32::from_le_bytes([bytes[pos + 42], bytes[pos + 43], bytes[pos + 44], bytes[pos + 45]]) as usize;
        let name = String::from_utf8_lossy(&bytes[pos + 46..pos + 46 + name_len]).to_string();
        pos += 46 + name_len + extra_len + comment_len;
        if name.ends_with('/') {
            continue;
        }
        if local_off + 30 > bytes.len() || &bytes[local_off..local_off + 4] != b"PK\x03\x04" {
            continue;
        }
        let l_name = u16::from_le_bytes([bytes[local_off + 26], bytes[local_off + 27]]) as usize;
        let l_extra = u16::from_le_bytes([bytes[local_off + 28], bytes[local_off + 29]]) as usize;
        let data_start = local_off + 30 + l_name + l_extra;
        if data_start + comp_size > bytes.len() {
            continue;
        }
        let raw = &bytes[data_start..data_start + comp_size];
        let data = match method {
            0 => raw.to_vec(),
            8 => {
                let mut d = flate2::read::DeflateDecoder::new(raw);
                let mut v = Vec::new();
                match d.read_to_end(&mut v) {
                    Ok(_) => v,
                    Err(e) => return Err(format!("zip deflate entry {name}: {e}")),
                }
            }
            other => return Err(format!("unsupported zip compression method {other} for {name}")),
        };
        let clean = name.trim_start_matches("./").trim_start_matches('/').to_string();
        if clean.is_empty() || clean.split('/').any(|s| s == "..") {
            continue;
        }
        out.push((clean, data));
    }
    if out.is_empty() {
        return Err("zip archive contains no files".to_string());
    }
    Ok(out)
}

pub async fn docker_image_build_from_zip(State(state): State<Arc<AppState>>, headers: axum::http::HeaderMap, uri: Uri, body: Bytes) -> Response {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let mut tag = String::new();
    let mut dockerfile_name = "Dockerfile".to_string();
    let mut nocache = false;
    let mut pull = false;
    let mut buildargs = Value::Null;
    let mut labels = Value::Null;
    let mut target = String::new();
    let mut networkmode = String::new();
    let zip_bytes: Vec<u8>;
    if ct.contains("multipart/form-data") {
        let parsed = docker_parse_multipart_fields(&ct, &body);
        let Some(f) = parsed.file else {
            return json_resp(json!({"ret": 1, "msg": "missing zip archive"}));
        };
        zip_bytes = f;
        tag = parsed.fields.get("tag").cloned().unwrap_or_default();
        if let Some(v) = parsed.fields.get("dockerfile") {
            dockerfile_name = v.clone();
        }
        nocache = parsed.fields.get("nocache").map(|v| v == "true" || v == "1").unwrap_or(false);
        pull = parsed.fields.get("pull").map(|v| v == "true" || v == "1").unwrap_or(false);
        if let Some(v) = parsed.fields.get("buildargs") {
            buildargs = serde_json::from_str(v).unwrap_or(Value::Null);
        }
        if let Some(v) = parsed.fields.get("labels") {
            labels = serde_json::from_str(v).unwrap_or(Value::Null);
        }
    } else if ct.contains("json") || body.first() == Some(&b'{') {
        let b = parse_body(&body);
        tag = b.get("tag").or_else(|| b.get("image")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        nocache = b.get("nocache").and_then(|v| v.as_bool()).unwrap_or(false);
        pull = b.get("pull").and_then(|v| v.as_bool()).unwrap_or(false);
        buildargs = b.get("buildargs").cloned().unwrap_or(Value::Null);
        labels = b.get("labels").cloned().unwrap_or(Value::Null);
        target = b.get("target").and_then(|v| v.as_str()).unwrap_or("").to_string();
        networkmode = b.get("networkmode").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if let Some(name) = b.get("dockerfile").and_then(|v| v.as_str()) {
            if !name.contains('\n') {
                dockerfile_name = name.to_string();
            }
        }
        let b64 = b
            .get("file_base64")
            .or_else(|| b.get("zip_base64"))
            .or_else(|| b.get("data_base64"))
            .and_then(|v| v.as_str());
        let Some(b64) = b64 else {
            return json_resp(json!({"ret": 1, "msg": "file_base64 (zip archive) is required"}));
        };
        match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
            Ok(v) => zip_bytes = v,
            Err(e) => return json_resp(json!({"ret": 1, "msg": format!("invalid file_base64: {e}")})),
        }
    } else {
        // Raw zip upload: tag/dockerfile come from the query string.
        tag = q(&uri, "tag").or_else(|| q(&uri, "image")).unwrap_or_default();
        if let Some(v) = q(&uri, "dockerfile") {
            dockerfile_name = v;
        }
        nocache = q(&uri, "nocache").map(|v| matches!(v.as_str(), "1" | "true" | "yes")).unwrap_or(false);
        pull = q(&uri, "pull").map(|v| matches!(v.as_str(), "1" | "true" | "yes")).unwrap_or(false);
        zip_bytes = body.to_vec();
    }
    if tag.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "tag is required"}));
    }
    let files = match docker_zip_extract(&zip_bytes) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let context = docker_tar_build(&files);
    docker_build_run(&state, &tag, &dockerfile_name, context, nocache, pull, buildargs, labels, target, networkmode).await
}

pub async fn docker_image_build_from_git(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let repo_url = b
        .get("repo")
        .or_else(|| b.get("url"))
        .or_else(|| b.get("git"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if repo_url.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "repo url is required"}));
    }
    let tag = b.get("tag").or_else(|| b.get("image")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if tag.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "tag is required"}));
    }
    let git_ref = b.get("ref").or_else(|| b.get("branch")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let subdir = b.get("context_dir").or_else(|| b.get("subdir")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let dockerfile_name = b.get("dockerfile").and_then(|v| v.as_str()).unwrap_or("Dockerfile").to_string();
    let nocache = b.get("nocache").and_then(|v| v.as_bool()).unwrap_or(false);
    let pull = b.get("pull").and_then(|v| v.as_bool()).unwrap_or(false);
    let buildargs = b.get("buildargs").cloned().unwrap_or(Value::Null);
    let labels = b.get("labels").cloned().unwrap_or(Value::Null);
    let mut remote = repo_url.clone();
    if !git_ref.is_empty() || !subdir.is_empty() {
        remote.push('#');
        if !git_ref.is_empty() {
            remote.push_str(&git_ref);
        }
        if !subdir.is_empty() {
            remote.push(':');
            remote.push_str(&subdir);
        }
    }
    let mut path = format!("/build?remote={}&t={}&dockerfile={}&rm=1&forcerm=1", docker_enc(&remote), docker_enc(&tag), docker_enc(&dockerfile_name));
    if nocache {
        path.push_str("&nocache=1");
    }
    if pull {
        path.push_str("&pull=1");
    }
    if buildargs.is_object() {
        path.push_str(&format!("&buildargs={}", docker_enc(&buildargs.to_string())));
    }
    if labels.is_object() {
        path.push_str(&format!("&labels={}", docker_enc(&labels.to_string())));
    }
    docker_build_execute(&state, &path, &tag, Vec::new()).await
}

pub async fn docker_image_import(State(state): State<Arc<AppState>>, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let mut repository = String::new();
    let mut tag = "latest".to_string();
    let tar: Vec<u8>;
    if ct.contains("multipart/form-data") {
        let parsed = docker_parse_multipart_fields(&ct, &body);
        let Some(file) = parsed.file else {
            return json_resp(json!({"ret": 1, "msg": "missing image archive"}));
        };
        tar = file;
        repository = parsed.fields.get("repository").or_else(|| parsed.fields.get("repo")).cloned().unwrap_or_default();
        if let Some(t) = parsed.fields.get("tag") {
            tag = t.clone();
        }
    } else if ct.contains("json") {
        let b = parse_body(&body);
        repository = b.get("repository").or_else(|| b.get("repo")).and_then(|v| v.as_str()).unwrap_or("").to_string();
        if let Some(t) = b.get("tag").and_then(|v| v.as_str()) {
            tag = t.to_string();
        }
        let Some(b64) = b.get("file_base64").or_else(|| b.get("data_base64")).and_then(|v| v.as_str()) else {
            return json_resp(json!({"ret": 1, "msg": "file_base64 is required for JSON import"}));
        };
        match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
            Ok(v) => tar = v,
            Err(e) => return json_resp(json!({"ret": 1, "msg": format!("invalid file_base64: {e}")})),
        }
    } else {
        tar = body.to_vec();
    }
    if tar.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "empty image archive"}));
    }
    let mut path = String::from("/images/create?fromSrc=-");
    if !repository.is_empty() {
        path.push_str(&format!("&repo={}", docker_enc(&repository)));
        if !tag.is_empty() {
            path.push_str(&format!("&tag={}", docker_enc(&tag)));
        }
    }
    let (status, mut rx) = match docker_stream(&state, Method::POST, &path, Some("application/x-tar"), Bytes::from(tar)).await {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let bytes = match docker_stream_collect(&mut rx, 8 * 1024 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let (lines, errors) = docker_stream_lines(&bytes);
    if !errors.is_empty() || !(200..300).contains(&status) {
        let msg = if !errors.is_empty() { errors.join("; ") } else { format!("docker import HTTP {status}: {}", String::from_utf8_lossy(&bytes).trim()) };
        return json_resp(json!({"ret": 1, "msg": msg, "output": lines.join("\n")}));
    }
    let mut image_id = String::new();
    let reference = if repository.is_empty() { String::new() } else { format!("{repository}:{tag}") };
    if !reference.is_empty() {
        if let Some(insp) = docker_inspect_image(&state, &reference).await {
            image_id = insp.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        }
    }
    json_resp(json!({
        "ret": 0,
        "repository": repository,
        "tag": tag,
        "image_ref": reference,
        "image_id": image_id,
        "output": lines.join("\n")
    }))
}

pub async fn docker_image_load(State(state): State<Arc<AppState>>, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let tar = if ct.contains("multipart/form-data") {
        let parsed = docker_parse_multipart_fields(&ct, &body);
        match parsed.file {
            Some(f) => f,
            None => return json_resp(json!({"ret": 1, "msg": "missing image archive"})),
        }
    } else {
        body.to_vec()
    };
    if tar.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "empty image archive"}));
    }
    let quiet = ct.contains("quiet");
    let path = format!("/images/load?quiet={}", if quiet { 1 } else { 0 });
    let (status, mut rx) = match docker_stream(&state, Method::POST, &path, Some("application/x-tar"), Bytes::from(tar)).await {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let bytes = match docker_stream_collect(&mut rx, 8 * 1024 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let (lines, errors) = docker_stream_lines(&bytes);
    if !errors.is_empty() || !(200..300).contains(&status) {
        let msg = if !errors.is_empty() { errors.join("; ") } else { format!("docker load HTTP {status}: {}", String::from_utf8_lossy(&bytes).trim()) };
        return json_resp(json!({"ret": 1, "msg": msg, "output": lines.join("\n")}));
    }
    let loaded: Vec<String> = lines
        .iter()
        .filter_map(|l| l.strip_prefix("Loaded image: ").map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .collect();
    json_resp(json!({"ret": 0, "loaded": loaded, "output": lines.join("\n")}))
}

pub async fn docker_image_push(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let image = b
        .get("image")
        .or_else(|| b.get("image_ref"))
        .or_else(|| b.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if image.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "image is required"}));
    }
    let (repo, ref_tag) = docker_ref_parts(&image);
    let tag = b
        .get("tag")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(ref_tag);
    let asked_ref = format!("{repo}:{tag}");
    let path = format!("/images/{}/push?tag={}", docker_enc(&repo), docker_enc(&tag));
    let mut auth_header: Option<String> = None;
    let username = b.get("username").and_then(|v| v.as_str()).unwrap_or("");
    let password = b.get("password").and_then(|v| v.as_str()).unwrap_or("");
    if !username.is_empty() {
        let raw = json!({"username": username, "password": password, "serveraddress": repo.split('/').next().unwrap_or("")});
        auth_header = Some(base64::engine::general_purpose::STANDARD.encode(raw.to_string()));
    }
    let (status, mut rx) = {
        let builder_path = path.clone();
        match auth_header {
            Some(a) => {
                let socket = docker_socket(&state);
                let connect = match tokio::time::timeout(Duration::from_secs(3), tokio::net::UnixStream::connect(&socket)).await {
                    Ok(Ok(c)) => c,
                    Ok(Err(e)) => return json_resp(json!({"ret": 1, "msg": format!("docker socket {socket}: {e}")})),
                    Err(_) => return json_resp(json!({"ret": 1, "msg": format!("docker socket connect timeout: {socket}")})),
                };
                let io = hyper_util::rt::TokioIo::new(connect);
                let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
                    Ok(v) => v,
                    Err(e) => return json_resp(json!({"ret": 1, "msg": format!("docker http handshake: {e}")})),
                };
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let req = match hyper::Request::builder()
                    .method(Method::POST)
                    .uri(&builder_path)
                    .header(header::HOST, "localhost")
                    .header(header::CONNECTION, "close")
                    .header("X-Registry-Auth", a)
                    .body(Full::new(Bytes::new()))
                {
                    Ok(r) => r,
                    Err(e) => return json_resp(json!({"ret": 1, "msg": format!("docker request build: {e}")})),
                };
                let resp = match tokio::time::timeout(Duration::from_secs(60), sender.send_request(req)).await {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => return json_resp(json!({"ret": 1, "msg": format!("docker request: {e}")})),
                    Err(_) => return json_resp(json!({"ret": 1, "msg": "docker push request timeout"})),
                };
                let st = resp.status().as_u16();
                let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                tokio::spawn(async move {
                    let mut body = resp.into_body();
                    loop {
                        match tokio::time::timeout(Duration::from_secs(300), body.frame()).await {
                            Err(_) => {
                                let _ = tx.send(Err("docker response idle timeout".to_string()));
                                break;
                            }
                            Ok(None) => break,
                            Ok(Some(Ok(frame))) => {
                                if let Some(data) = frame.data_ref() {
                                    if tx.send(Ok(Bytes::copy_from_slice(data))).is_err() {
                                        break;
                                    }
                                }
                            }
                            Ok(Some(Err(e))) => {
                                let _ = tx.send(Err(format!("docker response body: {e}")));
                                break;
                            }
                        }
                    }
                });
                (st, rx)
            }
            None => match docker_stream(&state, Method::POST, &path, None, Bytes::new()).await {
                Ok(v) => v,
                Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
            },
        }
    };
    let bytes = match docker_stream_collect(&mut rx, 8 * 1024 * 1024).await {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let (lines, errors) = docker_stream_lines(&bytes);
    let mut digest = String::new();
    for line in String::from_utf8_lossy(&bytes).lines() {
        if let Ok(v) = serde_json::from_str::<Value>(line) {
            if let Some(d) = v.pointer("/aux/Digest").and_then(|x| x.as_str()) {
                digest = d.to_string();
            }
        }
    }
    if !errors.is_empty() || !(200..300).contains(&status) {
        let msg = if !errors.is_empty() { errors.join("; ") } else { format!("docker push HTTP {status}: {}", String::from_utf8_lossy(&bytes).trim()) };
        return json_resp(json!({"ret": 1, "msg": msg, "image": image, "output": lines.join("\n")}));
    }
    json_resp(json!({"ret": 0, "image": image, "reference": asked_ref, "digest": digest, "output": lines.join("\n")}))
}

fn docker_tar_entries(bytes: &[u8], base: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let base_trim = base.trim_matches('/');
    while i + 512 <= bytes.len() {
        let h = &bytes[i..i + 512];
        if h.iter().all(|b| *b == 0) {
            break;
        }
        let mut name = String::from_utf8_lossy(&h[0..100]).trim_end_matches('\0').to_string();
        let prefix = String::from_utf8_lossy(&h[345..500]).trim_end_matches('\0').trim().to_string();
        if !prefix.is_empty() {
            name = format!("{prefix}/{name}");
        }
        let size_str = String::from_utf8_lossy(&h[124..136]).trim_matches('\0').trim().to_string();
        let size = usize::from_str_radix(&size_str, 8).unwrap_or(0);
        let mode_str = String::from_utf8_lossy(&h[100..108]).trim_matches('\0').trim().to_string();
        let mode = u64::from_str_radix(&mode_str, 8).unwrap_or(0o644);
        let mtime_str = String::from_utf8_lossy(&h[136..148]).trim_matches('\0').trim().to_string();
        let mtime = u64::from_str_radix(&mtime_str, 8).unwrap_or(0);
        let typeflag = h[156];
        let linkname = String::from_utf8_lossy(&h[157..257]).trim_end_matches('\0').trim().to_string();
        let clean = name.trim_start_matches("./").trim_start_matches('/');
        let rel = if !base_trim.is_empty() && clean.starts_with(base_trim) {
            clean.trim_start_matches(base_trim).trim_start_matches('/')
        } else {
            clean
        };
        if !rel.is_empty() {
            let kind = match typeflag {
                b'5' => "directory",
                b'2' => "symlink",
                b'1' => "hardlink",
                _ => "file",
            };
            out.push(json!({
                "name": rel,
                "path": format!("/{}", rel),
                "type": kind,
                "size": size,
                "mode": format!("{:o}", mode),
                "mtime": mtime,
                "link": linkname
            }));
        }
        let data_start = i + 512;
        i = data_start + ((size + 511) / 512) * 512;
    }
    out
}

pub async fn docker_image_filesystem(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let want_path = q(&uri, "path").unwrap_or_else(|| "/".to_string());
    let want_download = q(&uri, "download")
        .or_else(|| q(&uri, "export"))
        .map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    if want_download {
        let (status, mut rx) = match docker_stream(&state, Method::GET, &format!("/images/{}/get", docker_enc(&key)), None, Bytes::new()).await {
            Ok(v) => v,
            Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
        };
        if !(200..300).contains(&status) {
            let bytes = docker_stream_collect(&mut rx, 64 * 1024).await.unwrap_or_default();
            return json_resp(json!({"ret": 1, "msg": format!("docker image save HTTP {status}: {}", String::from_utf8_lossy(&bytes).trim())}));
        }
        let mut rx_opt = Some(rx);
        let mut done = false;
        let stream = futures_util::stream::poll_fn(move |cx| {
            use std::task::Poll;
            if done {
                return Poll::Ready(None);
            }
            let Some(rx) = rx_opt.as_mut() else {
                return Poll::Ready(None);
            };
            match rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(b))) => Poll::Ready(Some(Ok::<Bytes, std::io::Error>(b))),
                Poll::Ready(Some(Err(e))) => {
                    done = true;
                    Poll::Ready(Some(Err(std::io::Error::new(std::io::ErrorKind::Other, e))))
                }
                Poll::Ready(None) => {
                    done = true;
                    rx_opt = None;
                    Poll::Ready(None)
                }
                Poll::Pending => Poll::Pending,
            }
        });
        let filename = format!("{}.tar", key.replace(['/', ':'], "_"));
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/x-tar")
            .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{filename}\""))
            .body(Body::from_stream(stream))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    let temp_name = format!("lucky-imgfs-{}", random_key(10));
    let create_body = json!({"Image": key, "Cmd": ["true"], "Tty": false, "NetworkDisabled": true});
    let created = match docker_http(&state, Method::POST, &format!("/containers/create?name={}", docker_enc(&temp_name)), Some(create_body)).await {
        Ok((s, b)) if (200..300).contains(&s) => docker_json_body(s, &b),
        Ok((s, b)) => Err(format!("docker create HTTP {s}: {}", String::from_utf8_lossy(&b))),
        Err(e) => Err(e),
    };
    let cid = match created {
        Ok(v) => v.get("Id").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        Err(e) => return json_resp(json!({"ret": 1, "msg": e, "image": key})),
    };
    let archive_path = format!("/containers/{}/archive?path={}", docker_enc(&cid), docker_enc(&want_path));
    let archive = docker_http(&state, Method::GET, &archive_path, None).await;
    let _ = docker_http(&state, Method::DELETE, &format!("/containers/{}?force=true&v=0", docker_enc(&cid)), None).await;
    match archive {
        Ok((s, bytes)) if (200..300).contains(&s) => {
            let entries = docker_tar_entries(&bytes, &want_path);
            json_resp(json!({"ret": 0, "image": key, "path": want_path, "entries": entries, "files": entries}))
        }
        Ok((s, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker archive HTTP {s}: {}", String::from_utf8_lossy(&bytes).trim()), "image": key, "path": want_path})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "image": key, "path": want_path})),
    }
}


pub async fn docker_unsupported(uri: Uri) -> Response {
    json_resp(json!({"ret": 1, "msg": format!("docker endpoint is not available in this build: {}", uri.path()), "path": uri.path()}))
}

pub async fn docker_container_edit(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    json_resp(docker_edit_container(&state, &key, &body).await)
}

pub async fn docker_container_compose_config(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let insp = match docker_inspect_container(&state, &key).await {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e, "key": key})),
    };
    let name = insp.get("Name").and_then(|v| v.as_str()).unwrap_or("").trim_start_matches('/').to_string();
    let image = insp.pointer("/Config/Image").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let restart = insp.pointer("/HostConfig/RestartPolicy/Name").and_then(|v| v.as_str()).unwrap_or("no").to_string();
    let mut yaml = String::new();
    yaml.push_str("services:\n");
    yaml.push_str(&format!("  {}:\n", if name.is_empty() { "container" } else { &name }));
    yaml.push_str(&format!("    image: {}\n", image));
    if !name.is_empty() {
        yaml.push_str(&format!("    container_name: {}\n", name));
    }
    if restart != "no" {
        yaml.push_str(&format!("    restart: {}\n", restart));
    }
    if let Some(envs) = insp.pointer("/Config/Env").and_then(|v| v.as_array()) {
        if !envs.is_empty() {
            yaml.push_str("    environment:\n");
            for e in envs {
                if let Some(s) = e.as_str() {
                    if let Some((k, v)) = s.split_once('=') {
                        yaml.push_str(&format!("      {}: \"{}\"\n", k, v.replace('"', "\\\"")));
                    } else {
                        yaml.push_str(&format!("      {}: \"\"\n", s));
                    }
                }
            }
        }
    }
    if let Some(ports) = insp.pointer("/HostConfig/PortBindings").and_then(|v| v.as_object()) {
        if !ports.is_empty() {
            yaml.push_str("    ports:\n");
            for (cp, binds) in ports {
                if let Some(arr) = binds.as_array() {
                    for b in arr {
                        let hp = b.get("HostPort").and_then(|v| v.as_str()).unwrap_or("");
                        let cport = cp.split('/').next().unwrap_or(cp);
                        if !hp.is_empty() {
                            yaml.push_str(&format!("      - \"{}:{}\"\n", hp, cport));
                        } else {
                            yaml.push_str(&format!("      - \"{}\"\n", cport));
                        }
                    }
                }
            }
        }
    }
    json_resp(json!({"ret": 0, "content": yaml, "config": yaml, "yaml": yaml, "name": name}))
}

pub async fn docker_container_copy(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let new_name = b.get("name").or_else(|| b.get("Name")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if new_name.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "name is required"}));
    }
    let old = match docker_inspect_container(&state, &key).await {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e, "key": key})),
    };
    let config = old.get("Config").cloned().unwrap_or(json!({}));
    let host_config = old.get("HostConfig").cloned().unwrap_or(json!({}));
    let mut payload = config;
    if let Some(o) = payload.as_object_mut() {
        o.insert("HostConfig".into(), host_config);
        o.remove("Domainname");
    }
    let path = format!("/containers/create?name={}", docker_enc(&new_name));
    match docker_http(&state, Method::POST, &path, Some(payload)).await {
        Ok((status, bytes)) if (200..300).contains(&status) => match docker_json_body(status, &bytes) {
            Ok(v) => {
                let id = v.get("Id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                json_resp(json!({"ret": 0, "container_id": id, "id": id, "name": new_name, "warnings": v.get("Warnings").cloned().unwrap_or(json!([]))}))
            }
            Err(e) => json_resp(json!({"ret": 1, "msg": e})),
        },
        Ok((status, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker create HTTP {status}: {}", String::from_utf8_lossy(&bytes))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_container_commit(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let repo = b.get("repo").or_else(|| b.get("repository")).or_else(|| b.get("image")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let tag = b.get("tag").and_then(|v| v.as_str()).unwrap_or("latest").trim().to_string();
    let mut path = format!("/commit?container={}", docker_enc(&key));
    if !repo.is_empty() {
        path.push_str(&format!("&repo={}", docker_enc(&repo)));
        if !tag.is_empty() {
            path.push_str(&format!("&tag={}", docker_enc(&tag)));
        }
    }
    match docker_http(&state, Method::POST, &path, Some(json!({}))).await {
        Ok((status, bytes)) if (200..300).contains(&status) => match docker_json_body(status, &bytes) {
            Ok(v) => {
                let id = v.get("Id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                json_resp(json!({"ret": 0, "action": "commit", "image_id": id, "id": id, "repository": repo, "tag": tag}))
            }
            Err(e) => json_resp(json!({"ret": 1, "msg": e})),
        },
        Ok((status, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker commit HTTP {status}: {}", String::from_utf8_lossy(&bytes))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_container_export(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let path = format!("/containers/{}/export", docker_enc(&key));
    match docker_http(&state, Method::GET, &path, None).await {
        Ok((status, bytes)) if (200..300).contains(&status) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/x-tar")
            .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}.tar\"", key.chars().take(12).collect::<String>()))
            .body(Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Ok((status, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker export HTTP {status}: {}", String::from_utf8_lossy(&bytes))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_container_label(State(state): State<Arc<AppState>>, Path(key): Path<String>, method: Method, body: Bytes) -> Response {
    let _ = (state, body);
    let action = if method == Method::DELETE { "remove label" } else { "set label" };
    json_resp(json!({"ret": 1, "msg": format!("cannot {action} on container {key}: Docker container labels are immutable; use edit/recreate"), "key": key}))
}

fn docker_sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn docker_demux_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut framed = 0usize;
    while i + 8 <= bytes.len() {
        let stream = bytes[i];
        let l = u32::from_be_bytes([bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]]) as usize;
        if stream <= 2 && bytes[i + 1] == 0 && bytes[i + 2] == 0 && bytes[i + 3] == 0 && i + 8 + l <= bytes.len() {
            out.extend_from_slice(&bytes[i + 8..i + 8 + l]);
            i += 8 + l;
            framed += 1;
        } else {
            break;
        }
    }
    if framed > 0 && i == bytes.len() {
        out
    } else {
        bytes.to_vec()
    }
}

async fn docker_exec_bytes(state: &Arc<AppState>, id: &str, cmd: &str) -> Result<(i64, Vec<u8>), String> {
    let create_path = format!("/containers/{}/exec", docker_enc(id));
    let payload = json!({"AttachStdout": true, "AttachStderr": true, "Cmd": ["sh", "-c", cmd]});
    let (status, bytes) = docker_http(state, Method::POST, &create_path, Some(payload)).await?;
    let created = docker_json_body(status, &bytes)?;
    let exec_id = created.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if exec_id.is_empty() {
        return Err("docker exec create returned no id".to_string());
    }
    let start_path = format!("/exec/{}/start", docker_enc(&exec_id));
    let (status, bytes) = docker_http(state, Method::POST, &start_path, Some(json!({"Detach": false, "Tty": false}))).await?;
    if status >= 400 {
        return Err(format!("docker exec start HTTP {status}: {}", String::from_utf8_lossy(&bytes)));
    }
    let output = docker_demux_bytes(&bytes);
    let mut exit_code = 0i64;
    for _ in 0..200 {
        let ipath = format!("/exec/{}/json", docker_enc(&exec_id));
        if let Ok((s, b)) = docker_http(state, Method::GET, &ipath, None).await {
            if s < 400 {
                if let Ok(v) = docker_json_body(s, &b) {
                    let running = v.get("Running").and_then(|x| x.as_bool()).unwrap_or(false);
                    if !running {
                        exit_code = v.get("ExitCode").and_then(|x| x.as_i64()).unwrap_or(0);
                        break;
                    }
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    Ok((exit_code, output))
}

fn docker_tar_octal(field: &mut [u8], value: u64) {
    let s = format!("{:0width$o}\0", value, width = field.len() - 1);
    let src = s.as_bytes();
    let dst_len = field.len();
    field.fill(0);
    let take = src.len().min(dst_len);
    field[dst_len - take..].copy_from_slice(&src[src.len() - take..]);
}

fn docker_tar_header(name: &str, size: usize, mode: u32, typeflag: u8) -> [u8; 512] {
    let mut h = [0u8; 512];
    let name_bytes = name.as_bytes();
    let n = name_bytes.len().min(100);
    h[..n].copy_from_slice(&name_bytes[..n]);
    docker_tar_octal(&mut h[100..108], mode as u64);
    docker_tar_octal(&mut h[108..116], 0);
    docker_tar_octal(&mut h[116..124], 0);
    docker_tar_octal(&mut h[124..136], size as u64);
    let mtime = std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    docker_tar_octal(&mut h[136..148], mtime);
    h[148..156].iter_mut().for_each(|b| *b = b' ');
    h[156] = typeflag;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let sum: u32 = h.iter().map(|b| *b as u32).sum();
    let chk = format!("{:06o}\0 ", sum);
    h[148..156].copy_from_slice(chk.as_bytes());
    h
}

fn docker_tar_single_file(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(512 + ((data.len() + 511) / 512) * 512 + 1024);
    out.extend_from_slice(&docker_tar_header(name, data.len(), 0o644, b'0'));
    out.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

fn docker_tar_extract_file(bytes: &[u8], wanted_name: &str) -> Option<Vec<u8>> {
    let mut i = 0usize;
    while i + 512 <= bytes.len() {
        let h = &bytes[i..i + 512];
        if h.iter().all(|b| *b == 0) {
            break;
        }
        let raw_name = String::from_utf8_lossy(&h[0..100]).trim_end_matches('\0').to_string();
        let size_str = String::from_utf8_lossy(&h[124..136]).trim_matches('\0').trim().to_string();
        let size = usize::from_str_radix(&size_str, 8).unwrap_or(0);
        let typeflag = h[156];
        let data_start = i + 512;
        let data_end = data_start.saturating_add(size).min(bytes.len());
        let name = raw_name.trim_start_matches("./").trim_end_matches('/');
        let wanted = wanted_name.trim_start_matches("./").trim_end_matches('/');
        if (typeflag == b'0' || typeflag == 0) && (name == wanted || name.ends_with(&format!("/{wanted}"))) {
            return Some(bytes[data_start..data_end].to_vec());
        }
        i = data_start + ((size + 511) / 512) * 512;
    }
    None
}

fn docker_path_parent(path: &str) -> String {
    let p = path.trim_end_matches('/');
    if p.is_empty() {
        return "/".to_string();
    }
    match p.rfind('/') {
        Some(0) => "/".to_string(),
        Some(i) => p[..i].to_string(),
        None => "/".to_string(),
    }
}

fn docker_path_basename(path: &str) -> String {
    let p = path.trim_end_matches('/');
    p.rsplit('/').next().unwrap_or("").to_string()
}

fn docker_normalize_container_path(path: &str) -> Result<String, String> {
    let p = path.trim();
    if p.is_empty() {
        return Ok("/".to_string());
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.pop().is_none() {
                return Err("path escapes container root".to_string());
            }
        } else {
            parts.push(seg);
        }
    }
    Ok(format!("/{}", parts.join("/")))
}

async fn docker_container_upload_file(state: &Arc<AppState>, id: &str, full_path: &str, data: &[u8]) -> Result<(), String> {
    let path = docker_normalize_container_path(full_path)?;
    if path == "/" {
        return Err("invalid target file path".to_string());
    }
    let parent = docker_path_parent(&path);
    let name = docker_path_basename(&path);
    if name.is_empty() {
        return Err("invalid target file name".to_string());
    }
    let _ = docker_exec_bytes(state, id, &format!("mkdir -p {}", docker_sh_quote(&parent))).await;
    let tar = docker_tar_single_file(&name, data);
    let put_path = format!("/containers/{}/archive?path={}", docker_enc(id), docker_enc(&parent));
    let (status, bytes) = docker_http_bytes(state, Method::PUT, &put_path, Some(tar), Some("application/x-tar")).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("docker archive upload HTTP {status}: {}", String::from_utf8_lossy(&bytes)))
    }
}

fn docker_parse_stat_line(line: &str, dir: &str, path: &str) -> Option<Value> {
    let parts: Vec<&str> = line.splitn(7, '|').collect();
    if parts.len() < 7 {
        return None;
    }
    let mut name = parts[0].trim().trim_start_matches("./").to_string();
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    if name.contains('/') {
        name = name.rsplit('/').next().unwrap_or("").to_string();
    }
    let size = parts[1].trim().to_string();
    let perms_octal = parts[2].trim().to_string();
    let perms = parts[3].trim().to_string();
    let ftype = parts[4].trim().to_lowercase();
    let is_dir = ftype.contains("directory");
    let is_link = ftype.contains("link");
    let mod_time = parts[5].trim().split('.').next().unwrap_or(parts[5].trim()).to_string();
    let mut link_target = String::new();
    let raw_n = parts[6].trim();
    if let Some((_, rhs)) = raw_n.split_once(" -> ") {
        link_target = rhs.trim().trim_matches('\'').trim_matches('"').to_string();
    }
    let full_path = if path == "/" { format!("/{name}") } else { format!("{}/{}", path.trim_end_matches('/'), name) };
    let _ = (dir, perms_octal);
    Some(json!({
        "name": name,
        "path": full_path,
        "isDir": is_dir,
        "isLink": is_link,
        "linkTarget": link_target,
        "permissions": perms,
        "size": size,
        "modTime": mod_time
    }))
}

async fn docker_files_list_impl(state: &Arc<AppState>, id: &str, path: &str) -> Result<Vec<Value>, String> {
    let norm = docker_normalize_container_path(path)?;
    let cmd = format!(
        "cd {} 2>/dev/null || exit 2\nfor f in * .[!.]* ..?*; do\n  if [ -e \"$f\" ] || [ -L \"$f\" ]; then\n    stat -c '%n|%s|%a|%A|%F|%y|%N' \"./$f\" 2>/dev/null\n  fi\ndone",
        docker_sh_quote(&norm)
    );
    let (code, out) = docker_exec_bytes(state, id, &cmd).await?;
    if code != 0 {
        return Err(format!("list directory failed (exit {code}): {}", String::from_utf8_lossy(&out)));
    }
    let text = String::from_utf8_lossy(&out);
    let mut entries = Vec::new();
    for line in text.lines() {
        if let Some(e) = docker_parse_stat_line(line, &norm, &norm) {
            entries.push(e);
        }
    }
    entries.sort_by(|a, b| {
        let ad = a.get("isDir").and_then(|v| v.as_bool()).unwrap_or(false);
        let bd = b.get("isDir").and_then(|v| v.as_bool()).unwrap_or(false);
        bd.cmp(&ad).then_with(|| a.get("name").and_then(|v| v.as_str()).unwrap_or("").to_lowercase().cmp(&b.get("name").and_then(|v| v.as_str()).unwrap_or("").to_lowercase()))
    });
    Ok(entries)
}

pub async fn docker_container_files_list(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let path = q(&uri, "path").filter(|s| !s.is_empty()).unwrap_or_else(|| "/".to_string());
    match docker_files_list_impl(&state, &key, &path).await {
        Ok(entries) => json_resp(json!({"ret": 0, "path": path, "entries": entries, "list": entries})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "path": path})),
    }
}

pub async fn docker_container_files_read(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let path = q(&uri, "path").unwrap_or_default();
    let norm = match docker_normalize_container_path(&path) {
        Ok(p) => p,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e, "path": path})),
    };
    let cmd = format!("cat {}", docker_sh_quote(&norm));
    match docker_exec_bytes(&state, &key, &cmd).await {
        Ok((code, out)) if code == 0 => {
            let content = String::from_utf8_lossy(&out).to_string();
            json_resp(json!({"ret": 0, "path": norm, "content": content, "size": content.len()}))
        }
        Ok((code, out)) => json_resp(json!({"ret": 1, "msg": format!("read file failed (exit {code}): {}", String::from_utf8_lossy(&out)), "path": norm})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "path": norm})),
    }
}

pub async fn docker_container_files_download(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let path = q(&uri, "path").unwrap_or_default();
    let norm = match docker_normalize_container_path(&path) {
        Ok(p) => p,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e, "path": path})),
    };
    let archive_path = format!("/containers/{}/archive?path={}", docker_enc(&key), docker_enc(&norm));
    match docker_http(&state, Method::GET, &archive_path, None).await {
        Ok((status, bytes)) if (200..300).contains(&status) => {
            let base = docker_path_basename(&norm);
            let data = docker_tar_extract_file(&bytes, &base).unwrap_or_default();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", base.replace('"', "")))
                .body(Body::from(data))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Ok((status, bytes)) => json_resp(json!({"ret": 1, "msg": format!("docker archive HTTP {status}: {}", String::from_utf8_lossy(&bytes)), "path": norm})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "path": norm})),
    }
}

pub async fn docker_container_files_write(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let path = b.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let content = b.get("content").and_then(|v| v.as_str()).unwrap_or("");
    match docker_container_upload_file(&state, &key, path, content.as_bytes()).await {
        Ok(_) => json_resp(json!({"ret": 0, "path": path, "saved": true, "size": content.len()})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "path": path})),
    }
}

struct DockerMultipart {
    file: Option<Vec<u8>>,
    file_name: String,
    fields: HashMap<String, String>,
}

fn docker_parse_multipart_fields(content_type: &str, body: &[u8]) -> DockerMultipart {
    let mut out = DockerMultipart { file: None, file_name: String::new(), fields: HashMap::new() };
    let boundary = content_type
        .split(';')
        .find_map(|p| p.trim().strip_prefix("boundary="))
        .map(|s| s.trim_matches('"').to_string())
        .unwrap_or_default();
    if boundary.is_empty() {
        return out;
    }
    let delim = format!("--{boundary}").into_bytes();
    let mut pos = 0usize;
    while let Some(rel) = body[pos..].windows(delim.len()).position(|w| w == delim.as_slice()) {
        let start = pos + rel + delim.len();
        if start + 2 <= body.len() && &body[start..start + 2] == b"--" {
            break;
        }
        let headers_start = if start + 2 <= body.len() && &body[start..start + 2] == b"\r\n" { start + 2 } else { start };
        let Some(hrel) = body[headers_start..].windows(4).position(|w| w == b"\r\n\r\n") else { break };
        let hdr_end = headers_start + hrel;
        let headers = String::from_utf8_lossy(&body[headers_start..hdr_end]).to_string();
        let lower = headers.to_ascii_lowercase();
        let data_start = hdr_end + 4;
        let Some(nrel) = body[data_start..].windows(delim.len() + 2).position(|w| w == [b"\r\n".as_slice(), delim.as_slice()].concat().as_slice()) else { break };
        let data_end = data_start + nrel;
        let data = &body[data_start..data_end];
        let name = lower
            .split("name=\"")
            .nth(1)
            .and_then(|x| x.split('"').next())
            .map(|x| x.to_string())
            .unwrap_or_default();
        let is_file = lower.contains("filename=");
        let mut fname = String::new();
        if is_file {
            if let Some(fp) = headers.find("filename=") {
                let after = &headers[fp + 9..];
                let v = after.split('\r').next().unwrap_or("").split(';').next().unwrap_or("").trim();
                fname = v.trim_matches('"').to_string();
            }
        }
        if name == "file" || is_file {
            out.file = Some(data.to_vec());
            if out.file_name.is_empty() && !fname.is_empty() {
                out.file_name = fname;
            }
        }
        if !name.is_empty() && name != "file" {
            out.fields.insert(name, String::from_utf8_lossy(data).to_string());
        }
        pos = data_end + 2;
    }
    out
}

fn docker_parse_multipart<'a>(content_type: &str, body: &'a [u8]) -> (Option<Vec<u8>>, Option<String>, String) {
    let parsed = docker_parse_multipart_fields(content_type, body);
    let path_val = parsed.fields.get("path").cloned();
    (parsed.file, path_val, parsed.file_name)
}

pub async fn docker_container_files_upload(State(state): State<Arc<AppState>>, Path(key): Path<String>, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let (file_data, path_opt, upload_name) = docker_parse_multipart(&ct, &body);
    let Some(data) = file_data else {
        return json_resp(json!({"ret": 1, "msg": "missing uploaded file"}));
    };
    let Some(mut path) = path_opt else {
        return json_resp(json!({"ret": 1, "msg": "missing target path"}));
    };
    path = path.trim().to_string();
    if path.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "missing target path"}));
    }
    let fname = if upload_name.is_empty() {
        headers.get("x-file-name").and_then(|v| v.to_str().ok()).unwrap_or("upload.bin").to_string()
    } else {
        upload_name
    };
    if path.ends_with('/') {
        path = format!("{}{}", path, fname);
    } else {
        let base = docker_path_basename(&path);
        if base != fname {
            path = format!("{}/{}", path.trim_end_matches('/'), fname);
        }
    }
    match docker_container_upload_file(&state, &key, &path, &data).await {
        Ok(_) => json_resp(json!({"ret": 0, "path": path, "size": data.len(), "uploaded": true})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "path": path})),
    }
}

pub async fn docker_container_files_mkdir(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let path = b.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let norm = match docker_normalize_container_path(path) { Ok(p) => p, Err(e) => return json_resp(json!({"ret": 1, "msg": e})) };
    let cmd = format!("mkdir -p {}", docker_sh_quote(&norm));
    match docker_exec_bytes(&state, &key, &cmd).await {
        Ok((0, _)) => json_resp(json!({"ret": 0, "path": norm})),
        Ok((code, out)) => json_resp(json!({"ret": 1, "msg": format!("mkdir failed (exit {code}): {}", String::from_utf8_lossy(&out)), "path": norm})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_container_files_touch(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let path = b.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let norm = match docker_normalize_container_path(path) { Ok(p) => p, Err(e) => return json_resp(json!({"ret": 1, "msg": e})) };
    let parent = docker_path_parent(&norm);
    let cmd = format!("mkdir -p {} && touch {}", docker_sh_quote(&parent), docker_sh_quote(&norm));
    match docker_exec_bytes(&state, &key, &cmd).await {
        Ok((0, _)) => json_resp(json!({"ret": 0, "path": norm})),
        Ok((code, out)) => json_resp(json!({"ret": 1, "msg": format!("touch failed (exit {code}): {}", String::from_utf8_lossy(&out)), "path": norm})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_container_files_rename(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let old_path = b.get("old_path").or_else(|| b.get("src_path")).and_then(|v| v.as_str()).unwrap_or("");
    let new_path = b.get("new_path").or_else(|| b.get("dst_path")).and_then(|v| v.as_str()).unwrap_or("");
    let old_norm = match docker_normalize_container_path(old_path) { Ok(p) => p, Err(e) => return json_resp(json!({"ret": 1, "msg": e})) };
    let new_norm = match docker_normalize_container_path(new_path) { Ok(p) => p, Err(e) => return json_resp(json!({"ret": 1, "msg": e})) };
    if old_norm == "/" || new_norm == "/" {
        return json_resp(json!({"ret": 1, "msg": "invalid path"}));
    }
    let cmd = format!("mv {} {}", docker_sh_quote(&old_norm), docker_sh_quote(&new_norm));
    match docker_exec_bytes(&state, &key, &cmd).await {
        Ok((0, _)) => json_resp(json!({"ret": 0, "old_path": old_norm, "new_path": new_norm})),
        Ok((code, out)) => json_resp(json!({"ret": 1, "msg": format!("rename failed (exit {code}): {}", String::from_utf8_lossy(&out))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_container_files_chmod(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let path = b.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let perms = b.get("permissions").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if perms.is_empty() || !perms.chars().all(|c| c.is_ascii_digit() || c == 'u' || c == 'g' || c == 'o' || c == 'a' || c == '+' || c == '-' || c == '=' || c == 'r' || c == 'w' || c == 'x' || c == 'X' || c == 's' || c == 't' || c == ',') {
        return json_resp(json!({"ret": 1, "msg": "invalid permissions"}));
    }
    let norm = match docker_normalize_container_path(path) { Ok(p) => p, Err(e) => return json_resp(json!({"ret": 1, "msg": e})) };
    let cmd = format!("chmod {} {}", docker_sh_quote(&perms), docker_sh_quote(&norm));
    match docker_exec_bytes(&state, &key, &cmd).await {
        Ok((0, _)) => json_resp(json!({"ret": 0, "path": norm, "permissions": perms})),
        Ok((code, out)) => json_resp(json!({"ret": 1, "msg": format!("chmod failed (exit {code}): {}", String::from_utf8_lossy(&out))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_container_files_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let path = b.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let norm = match docker_normalize_container_path(path) { Ok(p) => p, Err(e) => return json_resp(json!({"ret": 1, "msg": e})) };
    if norm == "/" || norm.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "refusing to delete container root"}));
    }
    let recursive = b.get("recursive").and_then(|v| v.as_bool()).unwrap_or(true);
    let cmd = if recursive {
        format!("rm -rf {}", docker_sh_quote(&norm))
    } else {
        format!("rm -f {} 2>/dev/null || rmdir {}", docker_sh_quote(&norm), docker_sh_quote(&norm))
    };
    match docker_exec_bytes(&state, &key, &cmd).await {
        Ok((0, _)) => json_resp(json!({"ret": 0, "path": norm, "deleted": true})),
        Ok((code, out)) => json_resp(json!({"ret": 1, "msg": format!("delete failed (exit {code}): {}", String::from_utf8_lossy(&out)), "path": norm})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_container_files_copy(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let src = b.get("src_path").and_then(|v| v.as_str()).unwrap_or("");
    let dst = b.get("dst_path").and_then(|v| v.as_str()).unwrap_or("");
    let src_norm = match docker_normalize_container_path(src) { Ok(p) => p, Err(e) => return json_resp(json!({"ret": 1, "msg": e})) };
    let dst_norm = match docker_normalize_container_path(dst) { Ok(p) => p, Err(e) => return json_resp(json!({"ret": 1, "msg": e})) };
    let cmd = format!("cp -a {} {}", docker_sh_quote(&src_norm), docker_sh_quote(&dst_norm));
    match docker_exec_bytes(&state, &key, &cmd).await {
        Ok((0, _)) => json_resp(json!({"ret": 0, "src_path": src_norm, "dst_path": dst_norm})),
        Ok((code, out)) => json_resp(json!({"ret": 1, "msg": format!("copy failed (exit {code}): {}", String::from_utf8_lossy(&out))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_container_files_search(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let keyword = b.get("keyword").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let base = b.get("path").and_then(|v| v.as_str()).unwrap_or("/").trim().to_string();
    let depth = b.get("max_depth").and_then(|v| v.as_u64()).unwrap_or(3).min(16);
    let max_result = b.get("max_result").and_then(|v| v.as_u64()).unwrap_or(200).min(1000);
    let ftype = b.get("file_type").and_then(|v| v.as_str()).unwrap_or("all");
    let norm = match docker_normalize_container_path(&base) { Ok(p) => p, Err(e) => return json_resp(json!({"ret": 1, "msg": e})) };
    if keyword.is_empty() {
        return json_resp(json!({"ret": 0, "entries": [], "list": [], "path": norm, "keyword": keyword}));
    }
    let _ = depth;
    let mut find = format!("find {}", docker_sh_quote(&norm));
    if ftype == "file" { find.push_str(" -type f"); } else if ftype == "directory" || ftype == "dir" { find.push_str(" -type d"); } else if ftype == "link" { find.push_str(" -type l"); }
    find.push_str(&format!(" -name {}", docker_sh_quote(&format!("*{}*", keyword))));
    find.push_str(&format!(" 2>/dev/null | head -n {}", max_result));
    match docker_exec_bytes(&state, &key, &find).await {
        Ok((0, out)) => {
            let text = String::from_utf8_lossy(&out);
            let entries: Vec<Value> = text
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty())
                .map(|p| {
                    let name = docker_path_basename(p);
                    json!({"name": name, "path": p, "isDir": false, "isLink": false, "linkTarget": "", "permissions": "", "size": "0", "modTime": ""})
                })
                .collect();
            json_resp(json!({"ret": 0, "entries": entries.clone(), "list": entries, "path": norm, "keyword": keyword}))
        }
        Ok((code, out)) => json_resp(json!({"ret": 1, "msg": format!("search failed (exit {code}): {}", String::from_utf8_lossy(&out))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_container_files_resolve(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let path = q(&uri, "path").unwrap_or_default();
    let norm = match docker_normalize_container_path(&path) { Ok(p) => p, Err(e) => return json_resp(json!({"ret": 1, "msg": e})) };
    let cmd = format!("readlink -f {}", docker_sh_quote(&norm));
    match docker_exec_bytes(&state, &key, &cmd).await {
        Ok((0, out)) => {
            let target = String::from_utf8_lossy(&out).trim().to_string();
            json_resp(json!({"ret": 0, "path": norm, "target": target, "resolved": target}))
        }
        Ok((code, out)) => json_resp(json!({"ret": 1, "msg": format!("resolve link failed (exit {code}): {}", String::from_utf8_lossy(&out))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_container_files_preview(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let path = q(&uri, "path").unwrap_or_default();
    let norm = match docker_normalize_container_path(&path) { Ok(p) => p, Err(e) => return json_resp(json!({"ret": 1, "msg": e})) };
    let cmd = format!("tar -tf {}", docker_sh_quote(&norm));
    match docker_exec_bytes(&state, &key, &cmd).await {
        Ok((0, out)) => {
            let content = String::from_utf8_lossy(&out).to_string();
            let entries: Vec<String> = content.lines().map(|s| s.to_string()).collect();
            json_resp(json!({"ret": 0, "path": norm, "content": content, "entries": entries.clone(), "files": entries}))
        }
        Ok((code, out)) => json_resp(json!({"ret": 1, "msg": format!("preview archive failed (exit {code}): {}", String::from_utf8_lossy(&out))})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

async fn docker_files_compress_impl(state: &Arc<AppState>, key: &str, body: &Bytes) -> Result<Value, String> {
    let b = parse_body(body);
    let paths: Vec<String> = b.get("paths").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    if paths.is_empty() {
        return Err("paths is required".to_string());
    }
    let output_dir = b.get("output_path").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let output_name = b.get("output_name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let name = if output_name.is_empty() { format!("archive_{}.tar.gz", chrono::Local::now().format("%Y%m%d%H%M%S")) } else { output_name };
    let out_dir = if output_dir.is_empty() {
        docker_path_parent(&docker_normalize_container_path(&paths[0])?)
    } else {
        docker_normalize_container_path(&output_dir)?
    };
    let out_file = if name.starts_with('/') { name.clone() } else { format!("{}/{}", out_dir.trim_end_matches('/'), name) };
    let quoted_paths: Vec<String> = paths.iter().map(|p| docker_sh_quote(p)).collect();
    let cmd = format!("mkdir -p {} && tar -czf {} {}", docker_sh_quote(&out_dir), docker_sh_quote(&out_file), quoted_paths.join(" "));
    match docker_exec_bytes(state, key, &cmd).await {
        Ok((0, _)) => Ok(json!({"ret": 0, "output_path": out_file, "output": out_file, "paths": paths, "name": name})),
        Ok((code, out)) => Err(format!("compress failed (exit {code}): {}", String::from_utf8_lossy(&out))),
        Err(e) => Err(e),
    }
}

pub async fn docker_container_files_compress(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    match docker_files_compress_impl(&state, &key, &body).await {
        Ok(v) => json_resp(v),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_container_files_compress_async(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let res = docker_files_compress_impl(&state, &key, &body).await;
    let task = docker_new_task("file_compress", "compressing files");
    let task_id = docker_task_push(task.clone());
    match res {
        Ok(v) => {
            docker_task_update(&task_id, "success", 100, "compressed", Some(v.clone()));
            let t = docker_tasks_store().lock().iter().find(|t| t.get("id").and_then(|v| v.as_str()) == Some(task_id.as_str())).cloned().unwrap_or(task);
            json_resp(json!({"ret": 0, "task_id": task_id, "task": t, "result": v, "output_path": v.get("output_path").cloned().unwrap_or(Value::Null)}))
        }
        Err(e) => {
            docker_task_update(&task_id, "failed", 100, &e, Some(json!({"error": e})));
            json_resp(json!({"ret": 1, "msg": e, "task_id": task_id}))
        }
    }
}

async fn docker_files_decompress_impl(state: &Arc<AppState>, key: &str, body: &Bytes) -> Result<Value, String> {
    let b = parse_body(body);
    let file = b.get("file_path").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let output_dir = b.get("output_path").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if file.is_empty() {
        return Err("file_path is required".to_string());
    }
    let norm_file = docker_normalize_container_path(&file)?;
    let out_dir = if output_dir.is_empty() { docker_path_parent(&norm_file) } else { docker_normalize_container_path(&output_dir)? };
    let cmd = format!("mkdir -p {} && tar -xzf {} -C {}", docker_sh_quote(&out_dir), docker_sh_quote(&norm_file), docker_sh_quote(&out_dir));
    match docker_exec_bytes(state, key, &cmd).await {
        Ok((0, _)) => Ok(json!({"ret": 0, "file_path": norm_file, "output_path": out_dir})),
        Ok((code, out)) => Err(format!("decompress failed (exit {code}): {}", String::from_utf8_lossy(&out))),
        Err(e) => Err(e),
    }
}

pub async fn docker_container_files_decompress(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    match docker_files_decompress_impl(&state, &key, &body).await {
        Ok(v) => json_resp(v),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_container_files_decompress_async(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let res = docker_files_decompress_impl(&state, &key, &body).await;
    let task = docker_new_task("file_decompress", "decompressing file");
    let task_id = docker_task_push(task.clone());
    match res {
        Ok(v) => {
            docker_task_update(&task_id, "success", 100, "decompressed", Some(v.clone()));
            let t = docker_tasks_store().lock().iter().find(|t| t.get("id").and_then(|v| v.as_str()) == Some(task_id.as_str())).cloned().unwrap_or(task);
            json_resp(json!({"ret": 0, "task_id": task_id, "task": t, "result": v, "output_path": v.get("output_path").cloned().unwrap_or(Value::Null)}))
        }
        Err(e) => {
            docker_task_update(&task_id, "failed", 100, &e, Some(json!({"error": e})));
            json_resp(json!({"ret": 1, "msg": e, "task_id": task_id}))
        }
    }
}

pub async fn docker_label_containers(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let path = format!("/containers/json?all=1&filters={}", docker_enc(&json!({"label": [key]}).to_string()));
    match docker_http(&state, Method::GET, &path, None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => {
            let list: Vec<Value> = v.as_array().cloned().unwrap_or_default().into_iter().map(docker_container_view).collect();
            json_resp(json!({"ret": 0, "list": list.clone(), "containers": list}))
        }
        Err(e) => json_resp(docker_unavailable_with(e)),
    }
}

// ---------------- Docker volume export/import/backup helpers ----------------

fn docker_data_root(state: &Arc<AppState>) -> PathBuf {
    state.data_dir.join("docker-data")
}

fn docker_configured_path(state: &Arc<AppState>, key: &str, default_sub: &str) -> PathBuf {
    let cfg = state.config.snapshot();
    let v = cfg.value.pointer(&format!("/docker/config/{key}")).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let p = if v.is_empty() { docker_data_root(state).join(default_sub) } else { PathBuf::from(v) };
    let _ = std::fs::create_dir_all(&p);
    p
}

fn docker_safe_component(s: &str) -> Result<String, String> {
    let t = s.trim();
    if t.is_empty() || t == "." || t == ".." || t.contains('/') || t.contains('\\') || t.contains('\0') {
        return Err(format!("invalid name: {s}"));
    }
    Ok(t.to_string())
}

fn docker_gzip_bytes(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).map_err(|e| format!("gzip encode failed: {e}"))?;
    enc.finish().map_err(|e| format!("gzip finish failed: {e}"))
}

fn docker_gunzip_bytes(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 2 || data[0] != 0x1f || data[1] != 0x8b {
        return Err("Invalid gzip file format: expected .tar.gz archive".to_string());
    }
    let mut dec = GzDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out).map_err(|e| format!("corrupted data: {e}"))?;
    Ok(out)
}

fn docker_demux_streams(bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut i = 0usize;
    let mut framed = 0usize;
    while i + 8 <= bytes.len() {
        let stream = bytes[i];
        let l = u32::from_be_bytes([bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]]) as usize;
        if stream <= 2 && bytes[i + 1] == 0 && bytes[i + 2] == 0 && bytes[i + 3] == 0 && i + 8 + l <= bytes.len() {
            if stream == 2 {
                err.extend_from_slice(&bytes[i + 8..i + 8 + l]);
            } else {
                out.extend_from_slice(&bytes[i + 8..i + 8 + l]);
            }
            i += 8 + l;
            framed += 1;
        } else {
            break;
        }
    }
    if framed == 0 {
        return (bytes.to_vec(), Vec::new());
    }
    if i < bytes.len() {
        out.extend_from_slice(&bytes[i..]);
    }
    (out, err)
}

async fn docker_helper_image(state: &Arc<AppState>) -> Result<String, String> {
    for cand in ["alpine:3.20", "alpine:latest"] {
        let path = format!("/images/{}/json", docker_enc(cand));
        if let Ok((s, _)) = docker_http(state, Method::GET, &path, None).await {
            if s < 400 {
                return Ok(cand.to_string());
            }
        }
    }
    match docker_pull_ref(state, "alpine", Some("latest")).await {
        Ok(_) => Ok("alpine:latest".to_string()),
        Err(e) => Err(format!("no helper image available (alpine:3.20 / alpine:latest): {e}")),
    }
}

async fn docker_helper_create_start(state: &Arc<AppState>, image: &str, cmd: Value, binds: Vec<String>, label_kind: &str) -> Result<String, String> {
    let name = format!("lucky-rs-helper-{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
    let mut host = serde_json::Map::new();
    if !binds.is_empty() {
        host.insert("Binds".into(), json!(binds));
    }
    let payload = json!({
        "Image": image,
        "Cmd": cmd,
        "Labels": {"io.lucky.helper": label_kind},
        "HostConfig": Value::Object(host)
    });
    let create_path = format!("/containers/create?name={}", docker_enc(&name));
    let id = match docker_http(state, Method::POST, &create_path, Some(payload)).await {
        Ok((s, b)) if (200..300).contains(&s) => docker_json_body(s, &b).ok().and_then(|v| v.get("Id").and_then(|x| x.as_str()).map(|x| x.to_string())).unwrap_or_default(),
        Ok((s, b)) => return Err(format!("helper container create HTTP {s}: {}", String::from_utf8_lossy(&b))),
        Err(e) => return Err(e),
    };
    if id.is_empty() {
        return Err("helper container create returned no id".to_string());
    }
    let start_path = format!("/containers/{}/start", docker_enc(&id));
    match docker_http(state, Method::POST, &start_path, Some(json!({}))).await {
        Ok((s, b)) if (200..300).contains(&s) || s == 304 => Ok(id),
        Ok((s, b)) => {
            let _ = docker_helper_remove(state, &id).await;
            Err(format!("helper container start HTTP {s}: {}", String::from_utf8_lossy(&b)))
        }
        Err(e) => {
            let _ = docker_helper_remove(state, &id).await;
            Err(e)
        }
    }
}

async fn docker_helper_remove(state: &Arc<AppState>, id: &str) {
    let path = format!("/containers/{}?force=true&v=false", docker_enc(id));
    let _ = docker_http(state, Method::DELETE, &path, None).await;
}

async fn docker_helper_wait(state: &Arc<AppState>, id: &str) -> Result<i64, String> {
    let path = format!("/containers/{}/wait", docker_enc(id));
    match docker_http(state, Method::POST, &path, None).await {
        Ok((s, b)) if (200..300).contains(&s) => {
            let v = docker_json_body(s, &b).unwrap_or(json!({}));
            Ok(v.get("StatusCode").and_then(|x| x.as_i64()).unwrap_or(-1))
        }
        Ok((s, b)) => Err(format!("helper wait HTTP {s}: {}", String::from_utf8_lossy(&b))),
        Err(e) => Err(e),
    }
}

async fn docker_helper_logs_streams(state: &Arc<AppState>, id: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    let path = format!("/containers/{}/logs?stdout=1&stderr=1", docker_enc(id));
    match docker_http(state, Method::GET, &path, None).await {
        Ok((s, b)) if (200..300).contains(&s) => Ok(docker_demux_streams(&b)),
        Ok((s, b)) => Err(format!("helper logs HTTP {s}: {}", String::from_utf8_lossy(&b))),
        Err(e) => Err(e),
    }
}

async fn docker_export_volume_gz(state: &Arc<AppState>, vol: &str) -> Result<Vec<u8>, String> {
    let image = docker_helper_image(state).await?;
    let tmp_vol = format!("lucky-rs-export-{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
    match docker_http(state, Method::POST, "/volumes/create", Some(json!({"Name": tmp_vol, "Driver": "local"}))).await {
        Ok((s, _)) if (200..300).contains(&s) => {}
        Ok((s, b)) => return Err(format!("create temp volume HTTP {s}: {}", String::from_utf8_lossy(&b))),
        Err(e) => return Err(e),
    }
    let binds = vec![format!("{vol}:/vol:ro"), format!("{tmp_vol}:/out")];
    let id = match docker_helper_create_start(state, &image, json!(["sh", "-c", "tar -czf /out/volume-export.tar.gz -C /vol ."]), binds, "volume-export").await {
        Ok(id) => id,
        Err(e) => {
            let _ = docker_http(state, Method::DELETE, &format!("/volumes/{}?force=1", docker_enc(&tmp_vol)), None).await;
            return Err(e);
        }
    };
    let res = async {
        let code = docker_helper_wait(state, &id).await?;
        if code != 0 {
            let (_, stderr) = docker_helper_logs_streams(state, &id).await.unwrap_or((Vec::new(), Vec::new()));
            return Err(format!("volume export failed (exit {code}): {}", String::from_utf8_lossy(&stderr).trim()));
        }
        let path = format!("/containers/{}/archive?path=/out/volume-export.tar.gz", docker_enc(&id));
        match docker_http(state, Method::GET, &path, None).await {
            Ok((s, b)) if (200..300).contains(&s) => docker_tar_extract_file(&b, "volume-export.tar.gz")
                .ok_or_else(|| "volume export file missing from helper archive".to_string()),
            Ok((s, b)) => Err(format!("volume export archive HTTP {s}: {}", String::from_utf8_lossy(&b))),
            Err(e) => Err(e),
        }
    }.await;
    docker_helper_remove(state, &id).await;
    let _ = docker_http(state, Method::DELETE, &format!("/volumes/{}?force=1", docker_enc(&tmp_vol)), None).await;
    let gz = res?;
    if gz.len() < 2 || gz[0] != 0x1f || gz[1] != 0x8b {
        return Err(format!("volume export produced invalid gzip archive ({} bytes)", gz.len()));
    }
    Ok(gz)
}

async fn docker_ensure_volume(state: &Arc<AppState>, name: &str, driver: &str) -> Result<(), String> {
    let path = format!("/volumes/{}", docker_enc(name));
    if let Ok((s, _)) = docker_http(state, Method::GET, &path, None).await {
        if s < 400 {
            return Ok(());
        }
    }
    let payload = json!({"Name": name, "Driver": if driver.is_empty() { "local" } else { driver }});
    match docker_http(state, Method::POST, "/volumes/create", Some(payload)).await {
        Ok((s, b)) if (200..300).contains(&s) => Ok(()),
        Ok((s, b)) => Err(format!("volume create HTTP {s}: {}", String::from_utf8_lossy(&b))),
        Err(e) => Err(e),
    }
}

async fn docker_import_volume_tar(state: &Arc<AppState>, vol: &str, driver: &str, tar: &[u8]) -> Result<(), String> {
    docker_ensure_volume(state, vol, driver).await?;
    let image = docker_helper_image(state).await?;
    let binds = vec![format!("{vol}:/vol")];
    let id = docker_helper_create_start(state, &image, json!(["sh", "-c", "sleep 600"]), binds, "volume-import").await?;
    let res = async {
        let path = format!("/containers/{}/archive?path=/vol", docker_enc(&id));
        match docker_http_bytes(state, Method::PUT, &path, Some(tar.to_vec()), Some("application/x-tar")).await {
            Ok((s, b)) if (200..300).contains(&s) => Ok(()),
            Ok((s, b)) => {
                let text = String::from_utf8_lossy(&b).to_string();
                if text.contains("invalid tar header") || text.contains("archive/tar") {
                    Err(format!("corrupted data: {text}"))
                } else {
                    Err(format!("volume import HTTP {s}: {text}"))
                }
            }
            Err(e) => Err(e),
        }
    }.await;
    docker_helper_remove(state, &id).await;
    res
}

fn docker_backup_entries(dir: &std::path::Path) -> Vec<Value> {
    let mut items: Vec<(String, Value)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !(name.ends_with(".tar.gz") || name.ends_with(".tgz")) {
                continue;
            }
            let meta = e.metadata().ok();
            let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let modified = meta.as_ref().and_then(|m| m.modified().ok()).map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339()).unwrap_or_default();
            items.push((name.clone(), json!({
                "name": name,
                "size": size,
                "created_at": modified,
                "createdAt": modified,
                "modified": modified,
                "path": e.path().to_string_lossy()
            })));
        }
    }
    items.sort_by(|a, b| b.0.cmp(&a.0));
    items.into_iter().map(|(_, v)| v).collect()
}

fn docker_backup_jobs() -> &'static Mutex<Vec<Value>> {
    static JOBS: OnceLock<Mutex<Vec<Value>>> = OnceLock::new();
    JOBS.get_or_init(|| Mutex::new(Vec::new()))
}

fn docker_backup_job_add(kind: &str, target: &str, message: &str) -> String {
    let now = docker_now_rfc3339();
    let id = uuid::Uuid::new_v4().to_string();
    let job = json!({
        "id": id,
        "kind": kind,
        "type": kind,
        "volumeName": target,
        "volume_name": target,
        "projectName": target,
        "project_name": target,
        "name": target,
        "status": "running",
        "message": message,
        "progress": 0,
        "created_at": now,
        "started_at": now
    });
    let mut jobs = docker_backup_jobs().lock();
    jobs.insert(0, job);
    if jobs.len() > 50 {
        jobs.truncate(50);
    }
    id
}

fn docker_backup_job_update(id: &str, status: &str, progress: u64, message: &str) {
    let mut jobs = docker_backup_jobs().lock();
    if let Some(j) = jobs.iter_mut().find(|j| j.get("id").and_then(|v| v.as_str()) == Some(id)) {
        if let Some(o) = j.as_object_mut() {
            o.insert("status".into(), json!(status));
            o.insert("progress".into(), json!(progress));
            o.insert("message".into(), json!(message));
        }
    }
    if status != "running" && status != "queued" {
        jobs.retain(|j| j.get("id").and_then(|v| v.as_str()) != Some(id));
    }
}

fn docker_parse_backup_name(body: &Value, field: &str) -> String {
    body.get(field)
        .or_else(|| body.get("backup"))
        .or_else(|| body.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string()
}

pub async fn docker_volume_export(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let name = q(&uri, "name").or_else(|| q(&uri, "volume")).unwrap_or_default().trim().to_string();
    if name.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "volume name is required"}));
    }
    match docker_export_volume_gz(&state, &name).await {
        Ok(gz) => {
            let fname = format!("{}.tar.gz", name.replace('"', "_"));
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/gzip")
                .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\""))
                .header(header::CONTENT_LENGTH, gz.len().to_string())
                .body(Body::from(gz))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "volume": name})),
    }
}

pub async fn docker_volume_import(State(state): State<Arc<AppState>>, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let parsed = docker_parse_multipart_fields(&ct, &body);
    let Some(file) = parsed.file else {
        return json_resp(json!({"ret": 1, "msg": "missing uploaded archive file"}));
    };
    let mut volume_name = parsed.fields.get("volume_name").or_else(|| parsed.fields.get("name")).cloned().unwrap_or_default().trim().to_string();
    if volume_name.is_empty() {
        let mut n = parsed.file_name.trim().to_string();
        for suffix in [".tar.gz", ".tgz"] {
            if n.to_ascii_lowercase().ends_with(suffix) {
                n.truncate(n.len() - suffix.len());
                break;
            }
        }
        if let Some(idx) = n.rfind("-backup-") {
            let tail = &n[idx + 8..];
            if tail.len() == 15 && tail.as_bytes().get(8) == Some(&b'-') {
                n.truncate(idx);
            }
        }
        volume_name = n;
    }
    let volume_name = match docker_safe_component(&volume_name) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let driver = parsed.fields.get("driver").cloned().unwrap_or_else(|| "local".to_string());
    let tar = match docker_gunzip_bytes(&file) {
        Ok(t) => t,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e, "volume": volume_name})),
    };
    match docker_import_volume_tar(&state, &volume_name, &driver, &tar).await {
        Ok(_) => json_resp(json!({"ret": 0, "volume": volume_name, "imported": true, "size": file.len()})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "volume": volume_name})),
    }
}

async fn docker_volume_backup_do(state: Arc<AppState>, job_id: String, volume: String, backup_dir: std::path::PathBuf) -> Result<Value, String> {
    docker_backup_job_update(&job_id, "running", 10, "exporting volume");
    let gz = docker_export_volume_gz(&state, &volume).await?;
    let vdir = backup_dir.join(&volume);
    std::fs::create_dir_all(&vdir).map_err(|e| format!("create backup directory failed: {e}"))?;
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let mut fname = format!("{volume}-backup-{stamp}.tar.gz");
    let mut fpath = vdir.join(&fname);
    if fpath.exists() {
        fname = format!("{volume}-backup-{stamp}-{}.tar.gz", &uuid::Uuid::new_v4().simple().to_string()[..4]);
        fpath = vdir.join(&fname);
    }
    std::fs::write(&fpath, &gz).map_err(|e| format!("write backup failed: {e}"))?;
    // prune by configured max
    let cfg = state.config.snapshot();
    let max = cfg.value.pointer("/docker/config/volume_backup_max_per_volume").and_then(|v| v.get(&volume)).and_then(|v| v.as_u64())
        .or_else(|| cfg.value.pointer("/docker/config/volume_backup_default_max").and_then(|v| v.as_u64()))
        .unwrap_or(5).max(1) as usize;
    let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(&vdir).ok().map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect()).unwrap_or_default();
    entries.sort();
    while entries.len() > max {
        let old = entries.remove(0);
        let _ = std::fs::remove_file(old);
    }
    docker_backup_job_update(&job_id, "success", 100, "volume backup completed");
    Ok(json!({"name": fname, "volume": volume, "size": gz.len(), "path": fpath.to_string_lossy()}))
}

pub async fn docker_volume_backup_download(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let vol = match docker_safe_component(&key) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let backup = match docker_safe_component(&q(&uri, "backup").unwrap_or_default()) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let dir = docker_configured_path(&state, "volume_backup_path", "backups/volumes").join(&vol);
    let path = dir.join(&backup);
    if !path.exists() {
        return json_resp(json!({"ret": 1, "msg": format!("backup not found: {backup}"), "volume": vol, "backup": backup}));
    }
    match std::fs::read(&path) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/gzip")
            .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", backup.replace('"', "_")))
            .header(header::CONTENT_LENGTH, bytes.len().to_string())
            .body(Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(e) => json_resp(json!({"ret": 1, "msg": format!("read backup failed: {e}")})),
    }
}

pub async fn docker_volume_backup_upload(State(state): State<Arc<AppState>>, Path(key): Path<String>, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let vol = match docker_safe_component(&key) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let parsed = docker_parse_multipart_fields(&ct, &body);
    let Some(file) = parsed.file else {
        return json_resp(json!({"ret": 1, "msg": "missing uploaded backup file"}));
    };
    let mut fname = parsed.file_name.trim().to_string();
    if fname.is_empty() {
        fname = format!("{vol}-backup-{}.tar.gz", chrono::Local::now().format("%Y%m%d-%H%M%S"));
    }
    if !(fname.to_ascii_lowercase().ends_with(".tar.gz") || fname.to_ascii_lowercase().ends_with(".tgz")) {
        return json_resp(json!({"ret": 1, "msg": "backup file must be .tar.gz or .tgz"}));
    }
    let fname = match docker_safe_component(&fname) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let dir = docker_configured_path(&state, "volume_backup_path", "backups/volumes").join(&vol);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return json_resp(json!({"ret": 1, "msg": format!("create backup directory failed: {e}")}));
    }
    match std::fs::write(dir.join(&fname), &file) {
        Ok(_) => json_resp(json!({"ret": 0, "volume": vol, "uploaded": true, "backup": {"name": fname, "size": file.len()}, "name": fname, "size": file.len()})),
        Err(e) => json_resp(json!({"ret": 1, "msg": format!("write backup failed: {e}")})),
    }
}

pub async fn docker_volume_backups_list(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let vol = match docker_safe_component(&key) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e, "backups": [], "list": []})),
    };
    let dir = docker_configured_path(&state, "volume_backup_path", "backups/volumes").join(&vol);
    let backups = docker_backup_entries(&dir);
    json_resp(json!({"ret": 0, "volume": vol, "backups": backups, "list": backups}))
}

pub async fn docker_volume_backup_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let vol = match docker_safe_component(&key) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let b = parse_body(&body);
    let backup = docker_parse_backup_name(&b, "backup");
    let dir = docker_configured_path(&state, "volume_backup_path", "backups/volumes").join(&vol);
    if backup.is_empty() || backup == "all" {
        let mut removed = 0usize;
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                if std::fs::remove_file(e.path()).is_ok() {
                    removed += 1;
                }
            }
        }
        return json_resp(json!({"ret": 0, "deleted": true, "removed": removed, "volume": vol}));
    }
    let backup = match docker_safe_component(&backup) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    match std::fs::remove_file(dir.join(&backup)) {
        Ok(_) => json_resp(json!({"ret": 0, "deleted": true, "backup": backup, "volume": vol})),
        Err(e) => json_resp(json!({"ret": 1, "msg": format!("delete backup failed: {e}"), "backup": backup})),
    }
}

pub async fn docker_volume_backup(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let vol = match docker_safe_component(&key) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let backup_dir = docker_configured_path(&state, "volume_backup_path", "backups/volumes");
    let job_id = docker_backup_job_add("volume_backup", &vol, "volume backup queued");
    let response_job_id = job_id.clone();
    let state2 = state.clone();
    let vol2 = vol.clone();
    let job2 = job_id.clone();
    tokio::spawn(async move {
        if let Err(e) = docker_volume_backup_do(state2, job2, vol2, backup_dir).await {
            docker_backup_job_update(&job_id, "failed", 100, &format!("backup failed: {e}"));
        }
    });
    json_resp(json!({"ret": 0, "status": "queued", "queued": true, "volume": vol, "job_id": response_job_id, "task_id": response_job_id}))
}

pub async fn docker_volume_backup_restore(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let vol = match docker_safe_component(&key) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let b = parse_body(&body);
    let backup = docker_parse_backup_name(&b, "backup");
    let backup = match docker_safe_component(&backup) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let path = docker_configured_path(&state, "volume_backup_path", "backups/volumes").join(&vol).join(&backup);
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) => return json_resp(json!({"ret": 1, "msg": format!("read backup failed: {e}"), "volume": vol, "backup": backup})),
    };
    let tar = match docker_gunzip_bytes(&data) {
        Ok(t) => t,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e, "volume": vol, "backup": backup})),
    };
    match docker_import_volume_tar(&state, &vol, "local", &tar).await {
        Ok(_) => json_resp(json!({"ret": 0, "restored": true, "volume": vol, "backup": backup})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "volume": vol, "backup": backup})),
    }
}

pub async fn docker_backup_status(State(state): State<Arc<AppState>>) -> Response {
    let _ = state;
    let jobs = docker_backup_jobs().lock().clone();
    let in_progress: Vec<Value> = jobs.iter().filter(|j| j.get("status").and_then(|v| v.as_str()) == Some("running")).cloned().collect();
    let queue: Vec<Value> = jobs.iter().filter(|j| j.get("status").and_then(|v| v.as_str()) == Some("queued")).cloned().collect();
    let active = !in_progress.is_empty() || !queue.is_empty();
    let current = in_progress.first().cloned().or_else(|| queue.first().cloned()).unwrap_or(Value::Null);
    json_resp(json!({
        "ret": 0,
        "active": active,
        "running": !in_progress.is_empty(),
        "busy": active,
        "status": if active { "running" } else { "idle" },
        "progress": current.get("progress").cloned().unwrap_or(json!(0)),
        "message": current.get("message").cloned().unwrap_or(json!("")),
        "current": current,
        "can_cancel": active,
        "queue": queue,
        "in_progress": in_progress,
        "operations": jobs,
        "jobs": jobs,
        "backups": []
    }))
}

pub async fn docker_backup_cancel(State(state): State<Arc<AppState>>) -> Response {
    let _ = state;
    json_resp(json!({"ret": 0, "cancelled": true, "status": "idle"}))
}

async fn docker_list_view_containers(state: &Arc<AppState>) -> Result<Vec<Value>, String> {
    let v = docker_http(state, Method::GET, "/containers/json?all=1", None).await.and_then(|(s, b)| docker_json_body(s, &b))?;
    Ok(v.as_array().cloned().unwrap_or_default().into_iter().map(docker_container_view).collect())
}

fn docker_compose_project_name(v: &Value) -> String {
    for k in ["project_name", "projectName", "name", "Name", "project"] {
        if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
            if !s.trim().is_empty() {
                return s.trim().to_string();
            }
        }
    }
    for k in ["project_path", "projectPath", "working_dir", "workingDir", "path"] {
        if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
            let p = s.trim().trim_end_matches('/');
            if let Some(name) = p.rsplit('/').next() {
                if !name.is_empty() {
                    return name.to_string();
                }
            }
        }
    }
    String::new()
}

// ---------------- Docker Compose support (parser, store, preflight, up/down, backups) ----------------

#[derive(Debug, Clone, Default)]
struct ComposeService {
    name: String,
    image: String,
    container_name: String,
    command: Vec<String>,
    command_shell: bool,
    entrypoint: Vec<String>,
    environment: Vec<String>,
    ports: Vec<(String, String, String, String)>,
    volumes: Vec<String>,
    networks: Vec<String>,
    network_mode: String,
    restart: String,
    labels: Vec<(String, String)>,
    hostname: String,
    user: String,
    working_dir: String,
    privileged: bool,
    read_only: bool,
    tty: bool,
    stdin_open: bool,
    cap_add: Vec<String>,
    cap_drop: Vec<String>,
    depends_on: Vec<String>,
    extra_hosts: Vec<String>,
    mem_limit: Option<u64>,
    cpus: Option<f64>,
    has_build: bool,
}

#[derive(Debug, Clone, Default)]
struct ComposeDoc {
    project: String,
    services: Vec<ComposeService>,
    networks: Vec<(String, bool)>,
    volumes: Vec<(String, bool)>,
}

fn compose_scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn compose_list_strings(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().map(compose_scalar).collect(),
        Value::String(s) if !s.is_empty() => vec![s.clone()],
        Value::Null => Vec::new(),
        other => vec![compose_scalar(other)],
    }
}

fn compose_env_list(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().map(compose_scalar).filter(|s| s.contains('=')).collect(),
        Value::Object(m) => m.iter().map(|(k, v)| format!("{k}={}", compose_scalar(v))).collect(),
        _ => Vec::new(),
    }
}

fn compose_labels(v: &Value) -> Vec<(String, String)> {
    match v {
        Value::Array(a) => a
            .iter()
            .map(compose_scalar)
            .filter_map(|s| {
                let idx = s.find('=')?;
                Some((s[..idx].to_string(), s[idx + 1..].to_string()))
            })
            .collect(),
        Value::Object(m) => m.iter().map(|(k, v)| (k.clone(), compose_scalar(v))).collect(),
        _ => Vec::new(),
    }
}

fn compose_ports(v: &Value) -> Vec<(String, String, String, String)> {
    fn add_port_str(s: &str, out: &mut Vec<(String, String, String, String)>) {
        let s = s.trim();
        if s.is_empty() {
            return;
        }
        let (rest, proto) = match s.split_once('/') {
            Some((r, p)) => (r, p.trim().to_string()),
            None => (s, "tcp".to_string()),
        };
        let parts: Vec<&str> = rest.split(':').collect();
        match parts.len() {
            1 => out.push((String::new(), String::new(), parts[0].trim().to_string(), proto)),
            2 => out.push((String::new(), parts[0].trim().to_string(), parts[1].trim().to_string(), proto)),
            3 => out.push((parts[0].trim().to_string(), parts[1].trim().to_string(), parts[2].trim().to_string(), proto)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    match v {
        Value::Array(a) => {
            for item in a {
                match item {
                    Value::Object(m) => {
                        let target = m.get("target").map(compose_scalar).unwrap_or_default();
                        let published = m.get("published").map(compose_scalar).unwrap_or_default();
                        let proto = m.get("protocol").map(compose_scalar).unwrap_or_else(|| "tcp".to_string());
                        let host_ip = m.get("host_ip").map(compose_scalar).unwrap_or_default();
                        if !target.is_empty() {
                            out.push((host_ip, published, target, proto));
                        }
                    }
                    other => add_port_str(&compose_scalar(other), &mut out),
                }
            }
        }
        Value::String(s) => add_port_str(s, &mut out),
        _ => {}
    }
    out
}

fn compose_volumes(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    match v {
        Value::Array(a) => {
            for item in a {
                match item {
                    Value::Object(m) => {
                        let ty = m.get("type").map(compose_scalar).unwrap_or_else(|| "volume".to_string());
                        let source = m.get("source").map(compose_scalar).unwrap_or_default();
                        let target = m.get("target").map(compose_scalar).unwrap_or_default();
                        let ro = m.get("read_only").and_then(|x| x.as_bool()).unwrap_or(false);
                        if target.is_empty() {
                            continue;
                        }
                        let mut spec = if ty == "tmpfs" {
                            target
                        } else if source.is_empty() {
                            target
                        } else {
                            format!("{source}:{target}")
                        };
                        if ro {
                            spec.push_str(":ro");
                        }
                        out.push(spec);
                    }
                    other => out.push(compose_scalar(other)),
                }
            }
        }
        Value::String(s) => out.push(s.clone()),
        _ => {}
    }
    out
}

fn compose_parse_bytes(s: &str) -> Option<u64> {
    let t = s.trim().to_ascii_lowercase();
    if t.is_empty() {
        return None;
    }
    let (num, mult) = if let Some(v) = t.strip_suffix("gb").or_else(|| t.strip_suffix('g')) {
        (v, 1024u64 * 1024 * 1024)
    } else if let Some(v) = t.strip_suffix("mb").or_else(|| t.strip_suffix('m')) {
        (v, 1024u64 * 1024)
    } else if let Some(v) = t.strip_suffix("kb").or_else(|| t.strip_suffix('k')) {
        (v, 1024u64)
    } else {
        (t.as_str(), 1u64)
    };
    num.trim().parse::<f64>().ok().map(|v| (v * mult as f64) as u64)
}

fn compose_restart_policy(s: &str) -> Value {
    let t = s.trim();
    if t == "always" {
        json!({"Name": "always", "MaximumRetryCount": 0})
    } else if t == "unless-stopped" {
        json!({"Name": "unless-stopped", "MaximumRetryCount": 0})
    } else if t == "on-failure" {
        json!({"Name": "on-failure", "MaximumRetryCount": 0})
    } else if let Some(rest) = t.strip_prefix("on-failure:") {
        let n = rest.trim().parse::<u64>().unwrap_or(0);
        json!({"Name": "on-failure", "MaximumRetryCount": n})
    } else {
        json!({"Name": "no", "MaximumRetryCount": 0})
    }
}

fn compose_parse_service(name: &str, v: &Value) -> ComposeService {
    let mut s = ComposeService { name: name.to_string(), ..Default::default() };
    let Some(m) = v.as_object() else { return s };
    if let Some(x) = m.get("image") {
        s.image = compose_scalar(x).trim().to_string();
    }
    if let Some(x) = m.get("container_name") {
        s.container_name = compose_scalar(x).trim().to_string();
    }
    if let Some(x) = m.get("command") {
        match x {
            Value::Array(a) => s.command = a.iter().map(compose_scalar).collect(),
            Value::String(t) if !t.is_empty() => {
                s.command = vec!["sh".to_string(), "-c".to_string(), t.clone()];
                s.command_shell = true;
            }
            _ => {}
        }
    }
    if let Some(x) = m.get("entrypoint") {
        match x {
            Value::Array(a) => s.entrypoint = a.iter().map(compose_scalar).collect(),
            Value::String(t) if !t.is_empty() => s.entrypoint = vec!["sh".to_string(), "-c".to_string(), t.clone()],
            _ => {}
        }
    }
    if let Some(x) = m.get("environment") {
        s.environment = compose_env_list(x);
    }
    if let Some(x) = m.get("ports") {
        s.ports = compose_ports(x);
    }
    if let Some(x) = m.get("volumes") {
        s.volumes = compose_volumes(x);
    }
    if let Some(x) = m.get("networks") {
        match x {
            Value::Array(a) => s.networks = a.iter().map(compose_scalar).collect(),
            Value::Object(o) => s.networks = o.keys().cloned().collect(),
            _ => {}
        }
    }
    if let Some(x) = m.get("network_mode") {
        s.network_mode = compose_scalar(x).trim().to_string();
    }
    if let Some(x) = m.get("restart") {
        s.restart = compose_scalar(x).trim().to_string();
    }
    if let Some(x) = m.get("labels") {
        s.labels = compose_labels(x);
    }
    if let Some(x) = m.get("hostname") {
        s.hostname = compose_scalar(x).trim().to_string();
    }
    if let Some(x) = m.get("user") {
        s.user = compose_scalar(x).trim().to_string();
    }
    for key in ["working_dir", "workdir"] {
        if let Some(x) = m.get(key) {
            s.working_dir = compose_scalar(x).trim().to_string();
        }
    }
    if let Some(b) = m.get("privileged").and_then(|x| x.as_bool()) {
        s.privileged = b;
    }
    if let Some(b) = m.get("read_only").and_then(|x| x.as_bool()) {
        s.read_only = b;
    }
    if let Some(b) = m.get("tty").and_then(|x| x.as_bool()) {
        s.tty = b;
    }
    if let Some(b) = m.get("stdin_open").and_then(|x| x.as_bool()) {
        s.stdin_open = b;
    }
    if let Some(x) = m.get("cap_add") {
        s.cap_add = compose_list_strings(x);
    }
    if let Some(x) = m.get("cap_drop") {
        s.cap_drop = compose_list_strings(x);
    }
    if let Some(x) = m.get("depends_on") {
        match x {
            Value::Array(a) => s.depends_on = a.iter().map(compose_scalar).collect(),
            Value::Object(o) => s.depends_on = o.keys().cloned().collect(),
            _ => {}
        }
    }
    if let Some(x) = m.get("extra_hosts") {
        s.extra_hosts = match x {
            Value::Array(a) => a.iter().map(compose_scalar).collect(),
            Value::Object(o) => o.iter().map(|(k, v)| format!("{k}:{}", compose_scalar(v))).collect(),
            _ => Vec::new(),
        };
    }
    if let Some(x) = m.get("mem_limit") {
        s.mem_limit = compose_parse_bytes(&compose_scalar(x));
    }
    if let Some(x) = m.get("cpus") {
        s.cpus = compose_scalar(x).parse::<f64>().ok();
    }
    if let Some(deploy) = m.get("deploy").and_then(|x| x.get("resources")).and_then(|x| x.get("limits")) {
        if s.mem_limit.is_none() {
            if let Some(x) = deploy.get("memory") {
                s.mem_limit = compose_parse_bytes(&compose_scalar(x));
            }
        }
        if s.cpus.is_none() {
            if let Some(x) = deploy.get("cpus") {
                s.cpus = compose_scalar(x).parse::<f64>().ok();
            }
        }
    }
    s.has_build = m.get("build").map(|x| !x.is_null()).unwrap_or(false);
    s
}

fn docker_compose_parse_yaml(project: &str, content: &str) -> Result<ComposeDoc, String> {
    let root: Value = serde_yaml::from_str(content).map_err(|e| format!("invalid compose YAML: {e}"))?;
    let Some(map) = root.as_object() else {
        return Err("invalid compose YAML: top-level mapping expected".to_string());
    };
    let mut doc = ComposeDoc { project: project.to_string(), ..Default::default() };
    if let Some(name) = map.get("name").map(compose_scalar) {
        if !name.trim().is_empty() {
            doc.project = name.trim().to_string();
        }
    }
    let Some(services) = map.get("services").and_then(|x| x.as_object()) else {
        return Err("invalid compose file: missing services mapping".to_string());
    };
    if services.is_empty() {
        return Err("invalid compose file: no services defined".to_string());
    }
    for (name, sv) in services {
        doc.services.push(compose_parse_service(name, sv));
    }
    if let Some(nets) = map.get("networks").and_then(|x| x.as_object()) {
        for (name, v) in nets {
            let external = v.get("external").and_then(|x| x.as_bool()).unwrap_or(false);
            doc.networks.push((name.clone(), external));
        }
    }
    if let Some(vols) = map.get("volumes").and_then(|x| x.as_object()) {
        for (name, v) in vols {
            let external = v.get("external").map(|e| e.as_bool().unwrap_or_else(|| e.as_str() == Some(name.as_str()))).unwrap_or(false);
            doc.volumes.push((name.clone(), external));
        }
    }
    Ok(doc)
}

fn docker_compose_doc_errors(doc: &ComposeDoc) -> Option<Value> {
    for s in &doc.services {
        if s.has_build && s.image.is_empty() {
            return Some(json!({
                "state": "unsupported",
                "reason_code": "compose_build_unsupported",
                "service": s.name,
                "message": format!("compose build is not supported without a prebuilt image (service {})", s.name)
            }));
        }
        if s.image.is_empty() {
            return Some(json!({
                "state": "failed",
                "reason_code": "compose_image_required",
                "service": s.name,
                "message": format!("service {} has no image", s.name)
            }));
        }
    }
    None
}

fn docker_compose_store_root(state: &Arc<AppState>) -> PathBuf {
    let p = docker_data_root(state).join("compose");
    let _ = std::fs::create_dir_all(&p);
    p
}

fn docker_compose_store_dirname(project: &str) -> String {
    let s: String = project
        .trim()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' })
        .collect();
    let s = s.trim_matches('.').to_string();
    if s.is_empty() { "project".to_string() } else { s }
}

fn docker_compose_store_project_dir(state: &Arc<AppState>, project: &str) -> PathBuf {
    docker_compose_store_root(state).join(docker_compose_store_dirname(project))
}

fn docker_compose_sha256_hex(content: &str) -> String {
    let mut h = Sha256::new();
    h.update(content.as_bytes());
    hex::encode(h.finalize())
}

fn docker_compose_meta_write(state: &Arc<AppState>, project: &str, working_dir: &str, filename: &str, files: &[String]) {
    let dir = docker_compose_store_project_dir(state, project);
    let _ = std::fs::create_dir_all(&dir);
    let meta = json!({
        "project_name": project,
        "working_dir": working_dir,
        "config_file_name": filename,
        "files": files
    });
    let _ = std::fs::write(dir.join("meta.json"), serde_json::to_vec_pretty(&meta).unwrap_or_default());
}

fn docker_compose_meta_read(state: &Arc<AppState>, project: &str) -> Option<Value> {
    let p = docker_compose_store_project_dir(state, project).join("meta.json");
    std::fs::read_to_string(p).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok())
}

fn docker_compose_filename_of(v: &Value, fallback: &str) -> String {
    for k in ["config_file_name", "filename", "file", "compose_file"] {
        if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
            let t = s.trim();
            if !t.is_empty() {
                return docker_path_basename(t);
            }
        }
    }
    fallback.to_string()
}

fn docker_compose_working_dir_of(v: &Value) -> String {
    for k in ["working_dir", "workingDir", "project_path", "projectPath", "path"] {
        if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
            let t = s.trim().trim_end_matches('/');
            if !t.is_empty() {
                return t.to_string();
            }
        }
    }
    String::new()
}

fn docker_compose_host_read(working_dir: &str, filename: &str) -> Option<String> {
    if working_dir.is_empty() || filename.is_empty() {
        return None;
    }
    let path = std::path::Path::new(working_dir).join(filename);
    std::fs::read_to_string(path).ok()
}

fn docker_compose_host_write(working_dir: &str, filename: &str, content: &str) -> bool {
    if working_dir.is_empty() || filename.is_empty() || !working_dir.starts_with('/') {
        return false;
    }
    let dir = std::path::Path::new(working_dir);
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    std::fs::write(dir.join(filename), content.as_bytes()).is_ok()
}

fn docker_compose_store_find(state: &Arc<AppState>, project_hint: &str, working_dir_hint: &str, filename: &str) -> Option<String> {
    let root = docker_compose_store_root(state);
    let fname = if filename.is_empty() { "docker-compose.yml" } else { filename };
    let mut candidates: Vec<PathBuf> = Vec::new();
    if !project_hint.is_empty() {
        candidates.push(docker_compose_store_root(state).join(docker_compose_store_dirname(project_hint)).join(fname));
    }
    if let Ok(rd) = std::fs::read_dir(&root) {
        for e in rd.flatten() {
            let dir = e.path();
            if !dir.is_dir() {
                continue;
            }
            if !candidates.contains(&dir.join(fname)) {
                candidates.push(dir.join(fname));
            }
        }
    }
    for c in &candidates {
        if !c.exists() {
            continue;
        }
        if !project_hint.is_empty() && docker_compose_store_dirname(project_hint) == c.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()).unwrap_or("") {
            if let Ok(s) = std::fs::read_to_string(c) {
                return Some(s);
            }
        }
        let parent = c.parent().unwrap_or(&root);
        let meta = std::fs::read_to_string(parent.join("meta.json")).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()).unwrap_or(json!({}));
        let meta_project = meta.get("project_name").and_then(|v| v.as_str()).unwrap_or("");
        let meta_wd = meta.get("working_dir").and_then(|v| v.as_str()).unwrap_or("").trim_end_matches('/');
        let meta_file = meta.get("config_file_name").and_then(|v| v.as_str()).unwrap_or("");
        let dir_name = parent.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let name_hit = !project_hint.is_empty() && (meta_project == project_hint || dir_name == docker_compose_store_dirname(project_hint));
        let wd_hit = !working_dir_hint.is_empty() && meta_wd == working_dir_hint.trim_end_matches('/');
        let file_hit = filename.is_empty() || meta_file == filename || meta_file.is_empty();
        if name_hit || (wd_hit && file_hit) || (wd_hit && c.exists()) {
            if let Ok(s) = std::fs::read_to_string(c) {
                return Some(s);
            }
        }
    }
    None
}

fn docker_compose_store_save(state: &Arc<AppState>, project: &str, working_dir: &str, filename: &str, content: &str) -> Result<(), String> {
    let project = docker_safe_component(project).map_err(|e| e)?;
    let filename = docker_safe_component(if filename.is_empty() { "docker-compose.yml" } else { filename })?;
    let dir = docker_compose_store_project_dir(state, &project);
    std::fs::create_dir_all(&dir).map_err(|e| format!("create compose store directory failed: {e}"))?;
    std::fs::write(dir.join(&filename), content.as_bytes()).map_err(|e| format!("write compose store file failed: {e}"))?;
    let mut files = vec![filename.clone()];
    if let Some(old) = docker_compose_meta_read(state, &project) {
        if let Some(arr) = old.get("files").and_then(|v| v.as_array()) {
            for f in arr.iter().filter_map(|x| x.as_str()) {
                if !files.iter().any(|x| x == f) {
                    files.push(f.to_string());
                }
            }
        }
    }
    let meta_wd = docker_compose_meta_read(state, &project).and_then(|m| m.get("working_dir").and_then(|v| v.as_str()).map(|s| s.to_string())).unwrap_or_default();
    let use_wd = if !working_dir.is_empty() { working_dir.to_string() } else { meta_wd };
    docker_compose_meta_write(state, &project, &use_wd, &filename, &files);
    if !use_wd.is_empty() {
        let _ = docker_compose_host_write(&use_wd, &filename, content);
    }
    Ok(())
}

fn docker_compose_read_content(state: &Arc<AppState>, project_hint: &str, working_dir: &str, filename: &str) -> Option<String> {
    if let Some(c) = docker_compose_host_read(working_dir, filename) {
        return Some(c);
    }
    docker_compose_store_find(state, project_hint, working_dir, filename)
}

fn docker_compose_resolve_project(state: &Arc<AppState>, body: &Value, fallback_key: &str) -> (String, String, String) {
    let working_dir = docker_compose_working_dir_of(body);
    let mut project = docker_compose_project_name(body);
    if project.is_empty() {
        project = working_dir.trim_end_matches('/').rsplit('/').next().unwrap_or("").to_string();
    }
    if project.is_empty() {
        project = fallback_key.to_string();
    }
    let meta = docker_compose_meta_read(state, &project);
    let meta_wd = meta.as_ref().map(|m| m.get("working_dir").and_then(|v| v.as_str()).unwrap_or("").to_string()).unwrap_or_default();
    let wd = if working_dir.is_empty() { meta_wd } else { working_dir };
    let mut filename = docker_compose_filename_of(body, "");
    if filename.is_empty() {
        if let Some(files) = body.get("files").and_then(|v| v.as_array()) {
            if let Some(first) = files.first().and_then(|v| v.as_str()) {
                filename = docker_path_basename(first);
            }
        }
    }
    if filename.is_empty() {
        filename = meta.as_ref().and_then(|m| m.get("config_file_name").and_then(|v| v.as_str()).map(|s| s.to_string())).unwrap_or_default();
    }
    if filename.is_empty() {
        filename = "docker-compose.yml".to_string();
    }
    (project, wd, filename)
}

fn docker_compose_resolve_content(state: &Arc<AppState>, body: &Value, project: &str, working_dir: &str, filename: &str) -> Option<String> {
    for k in ["compose_content", "composeContent", "content", "yaml", "compose"] {
        if let Some(s) = body.get(k).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                return Some(s.to_string());
            }
        }
    }
    if let Some(files) = body.get("files").and_then(|v| v.as_array()) {
        for f in files.iter().filter_map(|x| x.as_str()) {
            if let Ok(s) = std::fs::read_to_string(f) {
                if !s.trim().is_empty() {
                    return Some(s);
                }
            }
            let fname = docker_path_basename(f);
            if let Some(s) = docker_compose_store_find(state, project, working_dir, &fname) {
                if !s.trim().is_empty() {
                    return Some(s);
                }
            }
        }
    }
    docker_compose_read_content(state, project, working_dir, filename).filter(|s| !s.trim().is_empty())
}

async fn docker_compose_ensure_image(state: &Arc<AppState>, image: &str) -> Result<(), String> {
    let path = format!("/images/{}/json", docker_enc(image));
    match docker_http(state, Method::GET, &path, None).await {
        Ok((s, _)) if s < 400 => return Ok(()),
        Ok((s, _)) if s == 404 => {}
        Ok((s, b)) => return Err(format!("image inspect HTTP {s}: {}", String::from_utf8_lossy(&b))),
        Err(e) => return Err(e),
    }
    let (repo, tag) = docker_split_image_tag(image);
    let mut p = format!("/images/create?fromImage={}", docker_enc(&repo));
    if let Some(t) = tag {
        p.push_str(&format!("&tag={}", docker_enc(&t)));
    }
    match docker_http(state, Method::POST, &p, None).await {
        Ok((s, b)) if (200..300).contains(&s) => {
            let text = String::from_utf8_lossy(&b);
            for line in text.lines() {
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    if let Some(e) = v.get("errorDetail").and_then(|x| x.get("message")).or_else(|| v.get("error")).and_then(|x| x.as_str()) {
                        return Err(format!("pull {image} failed: {e}"));
                    }
                }
            }
            Ok(())
        }
        Ok((s, b)) => Err(format!("pull {image} HTTP {s}: {}", String::from_utf8_lossy(&b))),
        Err(e) => Err(e),
    }
}

async fn docker_compose_ensure_network(state: &Arc<AppState>, name: &str, project: &str, compose_name: &str, external: bool) -> Result<String, String> {
    let path = format!("/networks/{}", docker_enc(name));
    if let Ok((s, b)) = docker_http(state, Method::GET, &path, None).await {
        if s < 400 {
            if let Ok(v) = docker_json_body(s, &b) {
                if let Some(id) = v.get("Id").and_then(|x| x.as_str()) {
                    return Ok(id.to_string());
                }
            }
        }
    }
    if external {
        return Err(format!("external network not found: {name}"));
    }
    let payload = json!({
        "Name": name,
        "Driver": "bridge",
        "CheckDuplicate": true,
        "Labels": {"com.docker.compose.project": project, "com.docker.compose.network": compose_name}
    });
    match docker_http(state, Method::POST, "/networks/create", Some(payload)).await {
        Ok((s, b)) if (200..300).contains(&s) => docker_json_body(s, &b).ok().and_then(|v| v.get("Id").and_then(|x| x.as_str()).map(|x| x.to_string())).ok_or_else(|| "network create returned no id".to_string()),
        Ok((s, b)) => Err(format!("network create {name} HTTP {s}: {}", String::from_utf8_lossy(&b))),
        Err(e) => Err(e),
    }
}

async fn docker_compose_ensure_volume(state: &Arc<AppState>, name: &str, project: &str, compose_name: &str, external: bool) -> Result<(), String> {
    let path = format!("/volumes/{}", docker_enc(name));
    if let Ok((s, _)) = docker_http(state, Method::GET, &path, None).await {
        if s < 400 {
            return Ok(());
        }
    }
    if external {
        return Err(format!("external volume not found: {name}"));
    }
    let payload = json!({
        "Name": name,
        "Driver": "local",
        "Labels": {"com.docker.compose.project": project, "com.docker.compose.volume": compose_name}
    });
    match docker_http(state, Method::POST, "/volumes/create", Some(payload)).await {
        Ok((s, _)) if (200..300).contains(&s) => Ok(()),
        Ok((s, b)) => Err(format!("volume create {name} HTTP {s}: {}", String::from_utf8_lossy(&b))),
        Err(e) => Err(e),
    }
}

fn docker_compose_network_resolved(doc: &ComposeDoc, net: &str) -> (String, String, bool) {
    if let Some((_, ext)) = doc.networks.iter().find(|(n, _)| n == net) {
        if *ext {
            (net.to_string(), net.to_string(), true)
        } else {
            (format!("{}_{}", doc.project, net), net.to_string(), false)
        }
    } else {
        (format!("{}_{}", doc.project, net), net.to_string(), false)
    }
}

fn docker_compose_volume_resolved(doc: &ComposeDoc, vol: &str) -> (String, String, bool) {
    if let Some((_, ext)) = doc.volumes.iter().find(|(n, _)| n == vol) {
        if *ext {
            (vol.to_string(), vol.to_string(), true)
        } else {
            (format!("{}_{}", doc.project, vol), vol.to_string(), false)
        }
    } else {
        (format!("{}_{}", doc.project, vol), vol.to_string(), false)
    }
}

fn docker_compose_ports_maps(ports: &[(String, String, String, String)]) -> (Value, Value) {
    let mut exposed = Map::new();
    let mut bindings = Map::new();
    for (host_ip, host_port, cont_port, proto) in ports {
        if cont_port.is_empty() || cont_port.contains('-') {
            continue;
        }
        let key = format!("{cont_port}/{}", if proto.is_empty() { "tcp" } else { proto });
        exposed.insert(key.clone(), json!({}));
        if !host_port.is_empty() && !host_port.contains('-') {
            let mut b = vec![];
            if let Some(Value::Array(arr)) = bindings.get(&key) {
                b = arr.clone();
            }
            b.push(json!({"HostIp": host_ip, "HostPort": host_port}));
            bindings.insert(key, Value::Array(b));
        }
    }
    (Value::Object(exposed), Value::Object(bindings))
}

fn docker_compose_service_payload(
    state: &Arc<AppState>,
    doc: &ComposeDoc,
    s: &ComposeService,
    working_dir: &str,
    filename: &str,
    image: &str,
    networks: &[String],
) -> Value {
    let mut labels = Map::new();
    labels.insert("com.docker.compose.project".into(), json!(doc.project));
    labels.insert("com.docker.compose.service".into(), json!(s.name));
    labels.insert("com.docker.compose.container-number".into(), json!("1"));
    labels.insert("com.docker.compose.oneoff".into(), json!("False"));
    labels.insert("com.docker.compose.version".into(), json!("2.0.0-rs"));
    if !working_dir.is_empty() {
        labels.insert("com.docker.compose.project.working_dir".into(), json!(working_dir));
        labels.insert("com.docker.compose.project.config_files".into(), json!(format!("{}/{}", working_dir.trim_end_matches('/'), filename)));
    }
    for (k, v) in &s.labels {
        labels.insert(k.clone(), json!(v));
    }
    let (exposed, port_bindings) = docker_compose_ports_maps(&s.ports);
    let mut env = s.environment.clone();
    env.retain(|e| !e.is_empty());
    let mut config = Map::new();
    config.insert("Image".into(), json!(image));
    config.insert("Labels".into(), Value::Object(labels));
    if !env.is_empty() {
        config.insert("Env".into(), json!(env));
    }
    if !s.command.is_empty() {
        config.insert("Cmd".into(), json!(s.command));
    }
    if !s.entrypoint.is_empty() {
        config.insert("Entrypoint".into(), json!(s.entrypoint));
    }
    if !s.working_dir.is_empty() {
        config.insert("WorkingDir".into(), json!(s.working_dir));
    }
    if !s.hostname.is_empty() {
        config.insert("Hostname".into(), json!(s.hostname));
    }
    if !s.user.is_empty() {
        config.insert("User".into(), json!(s.user));
    }
    if s.tty {
        config.insert("Tty".into(), json!(true));
    }
    if s.stdin_open {
        config.insert("OpenStdin".into(), json!(true));
    }
    if exposed.as_object().map(|m| !m.is_empty()).unwrap_or(false) {
        config.insert("ExposedPorts".into(), exposed);
    }
    let mut binds: Vec<String> = Vec::new();
    let mut mounts: Vec<Value> = Vec::new();
    for spec in &s.volumes {
        let mut parts = spec.split(':');
        let first = parts.next().unwrap_or("").trim();
        let second = parts.next().map(|x| x.trim().to_string());
        let mode = parts.next().map(|x| format!(":{x}")).unwrap_or_default();
        if let Some(target) = second {
            let target_s = target.trim_end_matches('/').to_string();
            if target.is_empty() {
                continue;
            }
            if first.is_empty() {
                mounts.push(json!({"Type": "volume", "Target": target}));
            } else if first.starts_with('/') || first.starts_with('.') || first.starts_with('~') {
                let src = if first.starts_with('.') && !working_dir.is_empty() {
                    format!("{}/{}", working_dir.trim_end_matches('/'), first.trim_start_matches("./"))
                } else {
                    first.to_string()
                };
                binds.push(format!("{src}:{target}{mode}"));
            } else {
                let (resolved, _, _) = docker_compose_volume_resolved(doc, first);
                binds.push(format!("{resolved}:{target}{mode}"));
            }
        } else if !first.is_empty() {
            // anonymous volume target only
            mounts.push(json!({"Type": "volume", "Target": first}));
        }
    }
    let mut host = Map::new();
    if !binds.is_empty() {
        host.insert("Binds".into(), json!(binds));
    }
    if !mounts.is_empty() {
        host.insert("Mounts".into(), Value::Array(mounts));
    }
    if port_bindings.as_object().map(|m| !m.is_empty()).unwrap_or(false) {
        host.insert("PortBindings".into(), port_bindings);
    }
    host.insert("RestartPolicy".into(), compose_restart_policy(&s.restart));
    let net_mode = if !s.network_mode.is_empty() {
        s.network_mode.clone()
    } else if let Some(first) = networks.first() {
        first.clone()
    } else {
        "bridge".to_string()
    };
    host.insert("NetworkMode".into(), json!(net_mode));
    if s.privileged {
        host.insert("Privileged".into(), json!(true));
    }
    if s.read_only {
        host.insert("ReadonlyRootfs".into(), json!(true));
    }
    if !s.cap_add.is_empty() {
        host.insert("CapAdd".into(), json!(s.cap_add));
    }
    if !s.cap_drop.is_empty() {
        host.insert("CapDrop".into(), json!(s.cap_drop));
    }
    if let Some(m) = s.mem_limit {
        if m > 0 {
            host.insert("Memory".into(), json!(m));
        }
    }
    if let Some(c) = s.cpus {
        if c > 0.0 {
            host.insert("NanoCpus".into(), json!((c * 1_000_000_000.0) as u64));
        }
    }
    if !s.extra_hosts.is_empty() {
        host.insert("ExtraHosts".into(), json!(s.extra_hosts));
    }
    let mut payload = Map::new();
    for (k, v) in config {
        payload.insert(k, v);
    }
    payload.insert("HostConfig".into(), Value::Object(host));
    let _ = state;
    Value::Object(payload)
}

fn docker_tar_build(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in files {
        out.extend_from_slice(&docker_tar_header(name, data.len(), 0o644, b'0'));
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }
    out.resize(out.len() + 1024, 0);
    out
}

fn docker_tar_extract_all(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 512 <= bytes.len() {
        let h = &bytes[i..i + 512];
        if h.iter().all(|b| *b == 0) {
            break;
        }
        let mut name = String::from_utf8_lossy(&h[0..100]).trim_end_matches('\0').trim().to_string();
        let prefix = String::from_utf8_lossy(&h[345..500]).trim_end_matches('\0').trim().to_string();
        if !prefix.is_empty() {
            name = format!("{prefix}/{name}");
        }
        let size_str = String::from_utf8_lossy(&h[124..136]).trim_matches('\0').trim().to_string();
        let size = usize::from_str_radix(&size_str, 8).unwrap_or(0);
        let typeflag = h[156];
        let data_start = i + 512;
        let data_end = data_start.saturating_add(size).min(bytes.len());
        let clean = name.trim_start_matches("./").trim_start_matches('/').to_string();
        let rel_safe = !clean.split('/').any(|seg| seg == ".." || seg.is_empty());
        if (typeflag == b'0' || typeflag == 0) && rel_safe && !clean.is_empty() {
            out.push((clean, bytes[data_start..data_end].to_vec()));
        }
        i = data_start + ((size + 511) / 512) * 512;
    }
    out
}

async fn docker_compose_project_containers(state: &Arc<AppState>, project: &str) -> Result<Vec<Value>, String> {
    let list = docker_list_view_containers(state).await?;
    Ok(list
        .into_iter()
        .filter(|c| c.get("compose_project").and_then(|v| v.as_str()) == Some(project))
        .collect())
}

async fn docker_compose_remove_container(state: &Arc<AppState>, id: &str) -> Result<(), String> {
    let inspect = docker_http(state, Method::GET, &format!("/containers/{}/json", docker_enc(id)), None).await.and_then(|(s, b)| docker_json_body(s, &b)).ok();
    if let Some(v) = inspect {
        let running = v.pointer("/State/Running").and_then(|x| x.as_bool()).unwrap_or(false);
        let paused = v.pointer("/State/Paused").and_then(|x| x.as_bool()).unwrap_or(false);
        if paused {
            let _ = docker_http(state, Method::POST, &format!("/containers/{}/unpause", docker_enc(id)), Some(json!({}))).await;
        }
        if running || paused {
            let _ = docker_http(state, Method::POST, &format!("/containers/{}/stop?t=5", docker_enc(id)), Some(json!({}))).await;
        }
    }
    match docker_http(state, Method::DELETE, &format!("/containers/{}?force=true&v=false", docker_enc(id)), None).await {
        Ok((s, b)) if (200..300).contains(&s) || s == 404 => Ok(()),
        Ok((s, b)) => Err(format!("remove container {id} HTTP {s}: {}", String::from_utf8_lossy(&b))),
        Err(e) => Err(e),
    }
}

async fn docker_compose_apply(
    state: &Arc<AppState>,
    project: &str,
    working_dir: &str,
    filename: &str,
    content: &str,
    force_recreate: bool,
    no_start: bool,
    task_id: Option<&str>,
) -> Result<Value, String> {
    let log = |line: &str| {
        if let Some(t) = task_id {
            docker_task_append_output(t, line);
        }
    };
    log(&format!("Parsing compose configuration for project {project}"));
    let doc = docker_compose_parse_yaml(project, content)?;
    if let Some(err) = docker_compose_doc_errors(&doc) {
        let msg = err.get("message").and_then(|v| v.as_str()).unwrap_or("compose configuration invalid").to_string();
        return Err(msg);
    }
    let proj = doc.project.clone();
    let existing_all = docker_list_view_containers(state).await?;
    let mut existing_by_service: HashMap<String, Value> = HashMap::new();
    for c in existing_all.iter().filter(|c| c.get("compose_project").and_then(|v| v.as_str()) == Some(proj.as_str())) {
        if let Some(svc) = c.get("compose_service").and_then(|v| v.as_str()) {
            existing_by_service.entry(svc.to_string()).or_insert_with(|| c.clone());
        }
    }
    if force_recreate {
        let ids: Vec<String> = existing_by_service.values().filter_map(|c| c.get("Id").and_then(|v| v.as_str()).map(|s| s.to_string())).collect();
        for (idx, id) in ids.iter().enumerate() {
            log(&format!("Removing existing container {id}"));
            docker_compose_remove_container(state, id).await?;
            if let Some(t) = task_id {
                docker_task_set_progress(t, 5 + idx as u64, "removing old containers");
            }
        }
        existing_by_service.clear();
    }

    // Determine networks required by services and ensure they exist.
    let mut service_nets: HashMap<String, Vec<String>> = HashMap::new();
    let mut ensured_nets: HashMap<String, String> = HashMap::new();
    let mut need_default = false;
    for s in &doc.services {
        if !s.network_mode.is_empty() {
            service_nets.insert(s.name.clone(), Vec::new());
            continue;
        }
        if s.networks.is_empty() {
            need_default = true;
            let (resolved, compose_name, ext) = docker_compose_network_resolved(&doc, "default");
            if !ensured_nets.contains_key(&resolved) {
                let id = docker_compose_ensure_network(state, &resolved, &proj, &compose_name, ext).await?;
                ensured_nets.insert(resolved.clone(), id);
                log(&format!("Network ready: {resolved}"));
            }
            service_nets.insert(s.name.clone(), vec![resolved]);
        } else {
            let mut names = Vec::new();
            for n in &s.networks {
                let (resolved, compose_name, ext) = docker_compose_network_resolved(&doc, n);
                if !ensured_nets.contains_key(&resolved) {
                    let id = docker_compose_ensure_network(state, &resolved, &proj, &compose_name, ext).await?;
                    ensured_nets.insert(resolved.clone(), id);
                    log(&format!("Network ready: {resolved}"));
                }
                names.push(resolved);
            }
            service_nets.insert(s.name.clone(), names);
        }
    }
    let _ = need_default;

    // Ensure named volumes declared/used by services exist.
    for s in &doc.services {
        for spec in &s.volumes {
            let mut parts = spec.split(':');
            let first = parts.next().unwrap_or("").trim();
            let second = parts.next();
            if second.is_none() {
                continue;
            }
            let src = first;
            if src.is_empty() || src.starts_with('/') || src.starts_with('.') || src.starts_with('~') {
                continue;
            }
            let (resolved, compose_name, ext) = docker_compose_volume_resolved(&doc, src);
            let marker = format!("vol:{resolved}");
            if !ensured_nets.contains_key(&marker) {
                docker_compose_ensure_volume(state, &resolved, &proj, &compose_name, ext).await?;
                ensured_nets.insert(marker, resolved.clone());
                log(&format!("Volume ready: {resolved}"));
            }
        }
    }

    // Ensure images exist.
    for s in &doc.services {
        if existing_by_service.contains_key(&s.name) {
            continue;
        }
        log(&format!("Ensuring image: {}", s.image));
        docker_compose_ensure_image(state, &s.image).await?;
    }

    let mut results: Vec<Value> = Vec::new();
    for (idx, s) in doc.services.iter().enumerate() {
        if let Some(existing) = existing_by_service.get(&s.name) {
            let id = existing.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let name = existing.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let state_str = existing.get("State").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut action = "reused";
            if !no_start && state_str != "running" {
                match docker_http(state, Method::POST, &format!("/containers/{}/start", docker_enc(&id)), Some(json!({}))).await {
                    Ok((st, b)) if (200..300).contains(&st) || st == 304 => {
                        action = "started";
                    }
                    Ok((st, b)) => return Err(format!("start container {name} HTTP {st}: {}", String::from_utf8_lossy(&b))),
                    Err(e) => return Err(e),
                }
            }
            log(&format!("Service {}: {action} container {name}", s.name));
            results.push(json!({"service": s.name, "name": name, "id": id, "action": action, "status": "ok"}));
            continue;
        }
        let nets = service_nets.get(&s.name).cloned().unwrap_or_default();
        let payload = docker_compose_service_payload(state, &doc, s, working_dir, filename, &s.image, &nets);
        let container_name = if s.container_name.is_empty() { format!("{proj}-{}-1", s.name) } else { s.container_name.clone() };
        let create_path = format!("/containers/create?name={}", docker_enc(&container_name));
        let id = match docker_http(state, Method::POST, &create_path, Some(payload)).await {
            Ok((st, b)) if (200..300).contains(&st) => docker_json_body(st, &b).ok().and_then(|v| v.get("Id").and_then(|x| x.as_str()).map(|x| x.to_string())).unwrap_or_default(),
            Ok((st, b)) => return Err(format!("create container {container_name} HTTP {st}: {}", String::from_utf8_lossy(&b))),
            Err(e) => return Err(e),
        };
        if id.is_empty() {
            return Err(format!("create container {container_name} returned no id"));
        }
        log(&format!("Service {}: created container {container_name}", s.name));
        if nets.len() > 1 {
            for net in &nets[1..] {
                let path = format!("/networks/{}/connect", docker_enc(net));
                match docker_http(state, Method::POST, &path, Some(json!({"Container": id, "EndpointConfig": {}}))).await {
                    Ok((st, b)) if (200..300).contains(&st) => {}
                    Ok((st, b)) => return Err(format!("connect container to network {net} HTTP {st}: {}", String::from_utf8_lossy(&b))),
                    Err(e) => return Err(e),
                }
            }
        }
        let mut started = false;
        if !no_start {
            match docker_http(state, Method::POST, &format!("/containers/{}/start", docker_enc(&id)), Some(json!({}))).await {
                Ok((st, b)) if (200..300).contains(&st) || st == 304 => started = true,
                Ok((st, b)) => return Err(format!("start container {container_name} HTTP {st}: {}", String::from_utf8_lossy(&b))),
                Err(e) => return Err(e),
            }
            log(&format!("Service {}: started container {container_name}", s.name));
        }
        if let Some(t) = task_id {
            let pct = ((idx + 1) as u64 * 90 / doc.services.len().max(1) as u64).min(95);
            docker_task_set_progress(t, pct.max(10), &format!("service {} ready", s.name));
        }
        results.push(json!({
            "service": s.name,
            "name": container_name,
            "id": id,
            "action": if started { "created_and_started" } else { "created" },
            "status": "ok",
            "state": if started { "running" } else { "created" }
        }));
    }
    log(&format!("Compose project {proj} deployed ({} services)", doc.services.len()));
    Ok(json!({
        "status": "success",
        "action": "up",
        "project": proj,
        "services": doc.services.iter().map(|s| s.name.clone()).collect::<Vec<_>>(),
        "containers": results,
        "networks": ensured_nets.keys().filter(|k| !k.starts_with("vol:")).cloned().collect::<Vec<_>>()
    }))
}

fn docker_compose_spawn_apply(
    state: Arc<AppState>,
    kind: &str,
    project: String,
    working_dir: String,
    filename: String,
    content: String,
    force_recreate: bool,
    no_start: bool,
) -> (String, Value) {
    let task = docker_new_task(kind, &format!("starting compose project {project}"));
    let task_id = docker_task_push(task.clone());
    let task_id_in = task_id.clone();
    tokio::spawn(async move {
        match docker_compose_apply(&state, &project, &working_dir, &filename, &content, force_recreate, no_start, Some(&task_id_in)).await {
            Ok(result) => {
                docker_task_update(&task_id_in, "success", 100, &format!("compose project {project} deployed"), Some(result));
            }
            Err(e) => {
                docker_task_fail(&task_id_in, &e, Some(json!({"error": e})));
            }
        }
    });
    (task_id.clone(), docker_task_snapshot(&task_id).unwrap_or(task))
}

async fn docker_compose_remove_project_networks(state: &Arc<AppState>, project: &str) -> Vec<String> {
    let mut removed = Vec::new();
    if let Ok((s, b)) = docker_http(state, Method::GET, "/networks", None).await {
        if s < 400 {
            if let Ok(v) = docker_json_body(s, &b) {
                if let Some(arr) = v.as_array() {
                    for n in arr {
                        let labels = n.get("Labels").and_then(|l| l.as_object());
                        let p = labels.and_then(|l| l.get("com.docker.compose.project")).and_then(|x| x.as_str()).unwrap_or("");
                        if p != project {
                            continue;
                        }
                        let id = n.get("Id").and_then(|x| x.as_str()).unwrap_or("");
                        if id.is_empty() {
                            continue;
                        }
                        if let Ok((st, _)) = docker_http(state, Method::DELETE, &format!("/networks/{}", docker_enc(id)), None).await {
                            if (200..300).contains(&st) {
                                removed.push(n.get("Name").and_then(|x| x.as_str()).unwrap_or("").to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    removed
}

async fn docker_compose_do(state: &Arc<AppState>, action: &str, project: &str, body: &Value) -> Value {
    let base_action = action.trim_end_matches("-async");
    let is_async = action.ends_with("-async");
    let project = {
        let pn = docker_compose_project_name(body);
        if pn.is_empty() { project.to_string() } else { pn }
    };
    if matches!(base_action, "start" | "stop" | "restart" | "up" | "down") {
        let containers = match docker_compose_project_containers(state, &project).await {
            Ok(v) => v,
            Err(e) => return json!({"ret": 1, "msg": e, "action": action, "project": project}),
        };
        let explicit_content = ["compose_content", "composeContent", "content"].iter().any(|k| body.get(*k).and_then(|v| v.as_str()).map(|s| !s.trim().is_empty()).unwrap_or(false));
        let force_recreate = body.get("force_recreate").and_then(|v| v.as_bool()).unwrap_or(false);
        let no_start = body.get("no_start").and_then(|v| v.as_bool()).unwrap_or(false) || body.get("preserve_lifecycle").and_then(|v| v.as_bool()).unwrap_or(false);
        if matches!(base_action, "up" | "start") && (force_recreate || containers.is_empty() || explicit_content) {
            let (resolved_project, working_dir, filename) = docker_compose_resolve_project(state, body, &project);
            let content = docker_compose_resolve_content(state, body, &resolved_project, &working_dir, &filename);
            if let Some(content) = content {
                if let Err(e) = docker_compose_store_save(state, &resolved_project, &working_dir, &filename, &content) {
                    return json!({"ret": 1, "msg": e, "action": action, "project": resolved_project});
                }
                if is_async {
                    let kind = if base_action == "start" { "compose_start" } else { "compose_create" };
                    let (task_id, task) = docker_compose_spawn_apply(state.clone(), kind, resolved_project.clone(), working_dir, filename, content, force_recreate, no_start);
                    return json!({"ret": 0, "task_id": task_id, "task": task, "project": resolved_project});
                }
                return match docker_compose_apply(state, &resolved_project, &working_dir, &filename, &content, force_recreate, no_start, None).await {
                    Ok(result) => json!({"ret": 0, "action": base_action, "project": resolved_project, "status": "success", "result": result, "containers": result.get("containers").cloned().unwrap_or(json!([]))}),
                    Err(e) => json!({"ret": 1, "msg": e, "action": base_action, "project": resolved_project}),
                };
            }
            if containers.is_empty() {
                return json!({"ret": 1, "msg": format!("compose config not found for project: {project}"), "action": action, "project": project});
            }
        }
        if containers.is_empty() {
            return json!({"ret": 1, "msg": format!("compose project not found: {project}"), "action": action, "project": project});
        }
        let kind = match base_action { "start" | "up" => "compose_start", "stop" => "compose_stop", "restart" => "compose_restart", "down" => "compose_down", _ => "compose" };
        let task = docker_new_task(kind, &format!("{base_action} compose project {project}"));
        let task_id = docker_task_push(task.clone());
        let mut results = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        for c in containers {
            let id = c.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let state_str = c.get("State").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut ok = true;
            let mut message = String::new();
            if base_action == "start" || base_action == "up" {
                if state_str != "running" {
                    let path = format!("/containers/{}/start", docker_enc(&id));
                    match docker_http(state, Method::POST, &path, Some(json!({}))).await {
                        Ok((s, _)) if (200..300).contains(&s) || s == 304 => {}
                        Ok((s, bytes)) => { ok = false; message = format!("HTTP {s}: {}", String::from_utf8_lossy(&bytes)); }
                        Err(e) => { ok = false; message = e; }
                    }
                }
            } else if base_action == "stop" || base_action == "down" {
                if state_str == "running" || state_str == "paused" {
                    if state_str == "paused" {
                        let _ = docker_http(state, Method::POST, &format!("/containers/{}/unpause", docker_enc(&id)), Some(json!({}))).await;
                    }
                    let path = format!("/containers/{}/stop?t=10", docker_enc(&id));
                    match docker_http(state, Method::POST, &path, Some(json!({}))).await {
                        Ok((s, _)) if (200..300).contains(&s) || s == 304 => {}
                        Ok((s, bytes)) => { ok = false; message = format!("HTTP {s}: {}", String::from_utf8_lossy(&bytes)); }
                        Err(e) => { ok = false; message = e; }
                    }
                }
                if base_action == "down" && ok {
                    match docker_compose_remove_container(state, &id).await {
                        Ok(_) => {}
                        Err(e) => { ok = false; message = e; }
                    }
                }
            } else if base_action == "restart" {
                let path = format!("/containers/{}/restart?t=10", docker_enc(&id));
                match docker_http(state, Method::POST, &path, Some(json!({}))).await {
                    Ok((s, _)) if (200..300).contains(&s) || s == 304 => {}
                    Ok((s, bytes)) => { ok = false; message = format!("HTTP {s}: {}", String::from_utf8_lossy(&bytes)); }
                    Err(e) => { ok = false; message = e; }
                }
            }
            if !ok {
                errors.push(format!("{name}: {message}"));
            }
            results.push(json!({"id": id, "name": name, "ok": ok, "status": if ok { base_action } else { "failed" }, "message": message}));
        }
        if base_action == "down" && errors.is_empty() {
            let removed = docker_compose_remove_project_networks(state, &project).await;
            if !removed.is_empty() {
                docker_task_append_output(&task_id, &format!("Removed project networks: {}", removed.join(", ")));
            }
        }
        let status = if errors.is_empty() { "success" } else if results.iter().any(|r| r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)) { "success_with_warnings" } else { "failed" };
        let result = json!({"status": status, "action": base_action, "project": project, "containers": results, "errors": errors});
        docker_task_update(&task_id, if status == "failed" { "failed" } else { "success" }, 100, &format!("{base_action} compose project {project}"), Some(result.clone()));
        if is_async {
            let t = docker_task_snapshot(&task_id).unwrap_or(task);
            return json!({"ret": if status == "failed" { 1 } else { 0 }, "task_id": task_id, "task": t, "status": status, "result": result});
        }
        if status == "failed" {
            return json!({"ret": 1, "msg": errors.first().cloned().unwrap_or_else(|| "compose action failed".to_string()), "action": base_action, "project": project, "result": result});
        }
        return json!({"ret": 0, "action": base_action, "project": project, "status": status, "result": result, "containers": results});
    }
    json!({"ret": 1, "msg": format!("compose action not available: {action}"), "action": action, "project": project})
}

pub async fn docker_compose_action(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let action = uri.path().trim_end_matches('/').rsplit('/').next().unwrap_or("").to_string();
    let b = parse_body(&body);
    let project = docker_compose_project_name(&b);
    json_resp(docker_compose_do(&state, &action, &project, &b).await)
}

pub async fn docker_compose_project_action(State(state): State<Arc<AppState>>, Path((key, action)): Path<(String, String)>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let pn = docker_compose_project_name(&b);
    let project = if pn.is_empty() { key } else { pn };
    json_resp(docker_compose_do(&state, &action, &project, &b).await)
}

pub async fn docker_compose_ps(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let name = q(&uri, "name").filter(|s| !s.is_empty()).unwrap_or(key);
    let project = if name.is_empty() { q(&uri, "path").unwrap_or_default() } else { name };
    match docker_compose_project_containers(&state, &project).await {
        Ok(list) => json_resp(json!({"ret": 0, "project": project, "containers": list.clone(), "list": list})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e})),
    }
}

pub async fn docker_compose_logs(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let project = {
        let pn = docker_compose_project_name(&b);
        if pn.is_empty() { key } else { pn }
    };
    let tail = b.get("tail").and_then(|v| v.as_u64()).unwrap_or(200).min(5000);
    let containers = match docker_compose_project_containers(&state, &project).await {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    if containers.is_empty() {
        return json_resp(json!({"ret": 1, "msg": format!("compose project not found: {project}")}));
    }
    let mut combined = String::new();
    let mut items = Vec::new();
    for c in containers {
        let id = c.get("Id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let path = format!("/containers/{}/logs?stdout=1&stderr=1&tail={tail}&timestamps=1", docker_enc(&id));
        let logs = match docker_http(&state, Method::GET, &path, None).await {
            Ok((s, bytes)) if s < 400 => docker_decode_logs(&bytes),
            _ => String::new(),
        };
        if !logs.is_empty() {
            combined.push_str(&format!("==> {name} <==\n{logs}\n"));
        }
        items.push(json!({"id": id, "name": name, "logs": logs}));
    }
    json_resp(json!({"ret": 0, "project": project, "logs": combined, "containers": items, "list": items}))
}

pub async fn docker_compose_projects(State(state): State<Arc<AppState>>) -> Response {
    let containers = match docker_list_view_containers(&state).await {
        Ok(v) => v,
        Err(e) => return json_resp(docker_unavailable_with(e)),
    };
    let mut projects: HashMap<String, Vec<Value>> = HashMap::new();
    for c in containers {
        let project = c.get("compose_project").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if project.is_empty() {
            continue;
        }
        projects.entry(project).or_default().push(c);
    }
    let mut out: Vec<Value> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (name, list) in &projects {
        seen.insert(name.clone());
        let total = list.len();
        let running = list.iter().filter(|c| c.get("State").and_then(|v| v.as_str()) == Some("running")).count();
        let stopped = total.saturating_sub(running);
        let status = if total > 0 && running == total { "running" } else if running == 0 { "stopped" } else { "partial" };
        let mut services: Vec<String> = Vec::new();
        let mut names: Vec<String> = Vec::new();
        let mut details: Vec<Value> = Vec::new();
        let mut working_dir = String::new();
        let mut config_files: Vec<String> = Vec::new();
        for c in list {
            let service = c.get("compose_service").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if !service.is_empty() && !services.contains(&service) {
                services.push(service.clone());
            }
            let cname = c.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            names.push(cname.clone());
            if working_dir.is_empty() {
                if let Some(labels) = c.get("Labels").and_then(|v| v.as_object()) {
                    if let Some(wd) = labels.get("com.docker.compose.project.working_dir").and_then(|v| v.as_str()) {
                        working_dir = wd.to_string();
                    }
                    if let Some(cf) = labels.get("com.docker.compose.project.config_files").and_then(|v| v.as_str()) {
                        config_files = cf.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                    }
                }
            }
            details.push(json!({
                "id": c.get("Id").cloned().unwrap_or(Value::Null),
                "name": cname,
                "service": service,
                "state": c.get("State").cloned().unwrap_or(Value::Null),
                "status": c.get("Status").cloned().unwrap_or(Value::Null),
                "image": c.get("Image").cloned().unwrap_or(Value::Null)
            }));
        }
        let meta = docker_compose_meta_read(&state, name);
        if working_dir.is_empty() {
            working_dir = meta.as_ref().map(|m| m.get("working_dir").and_then(|v| v.as_str()).unwrap_or("").to_string()).unwrap_or_default();
        }
        let first_cfg = config_files.first().cloned().unwrap_or_default();
        let mut cfg_name = if first_cfg.is_empty() { "docker-compose.yml".to_string() } else { first_cfg.rsplit('/').next().unwrap_or("docker-compose.yml").to_string() };
        if first_cfg.is_empty() {
            if let Some(mf) = meta.as_ref().and_then(|m| m.get("config_file_name").and_then(|v| v.as_str())) {
                cfg_name = mf.to_string();
            }
        }
        let project_path = if working_dir.is_empty() {
            if first_cfg.is_empty() {
                meta.as_ref().map(|m| m.get("working_dir").and_then(|v| v.as_str()).unwrap_or("").to_string()).unwrap_or_default()
            } else {
                std::path::Path::new(&first_cfg).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default()
            }
        } else {
            working_dir.clone()
        };
        let file_exists = (!first_cfg.is_empty() && std::path::Path::new(&first_cfg).exists())
            || docker_compose_store_find(&state, name, &project_path, &cfg_name).is_some();
        let config_access = if file_exists {
            json!("ok")
        } else {
            json!({"available": false, "code": "compose_config_missing", "path": if first_cfg.is_empty() { format!("{}/{}", project_path, cfg_name) } else { first_cfg.clone() }})
        };
        out.push(json!({
            "name": name,
            "Name": name,
            "path": project_path,
            "Path": project_path,
            "working_dir": working_dir,
            "configFileName": cfg_name,
            "configFiles": config_files,
            "compose_files": config_files,
            "compose_file": first_cfg,
            "configAccess": config_access,
            "status": status,
            "Status": status,
            "services": services,
            "Services": services,
            "containers": total,
            "Containers": total,
            "runningContainers": running,
            "stoppedContainers": stopped,
            "containerNames": names,
            "containerDetails": details
        }));
    }
    // Include stored compose projects that currently have no containers (for example after `down`).
    let root = docker_compose_store_root(&state);
    if let Ok(rd) = std::fs::read_dir(&root) {
        for e in rd.flatten() {
            let dir = e.path();
            if !dir.is_dir() {
                continue;
            }
            let meta = std::fs::read_to_string(dir.join("meta.json")).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()).unwrap_or(json!({}));
            let name = meta.get("project_name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let name = if name.is_empty() { dir.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string() } else { name };
            if name.is_empty() || seen.contains(&name) {
                continue;
            }
            let working_dir = meta.get("working_dir").and_then(|v| v.as_str()).unwrap_or("").trim_end_matches('/').to_string();
            let cfg_name = meta.get("config_file_name").and_then(|v| v.as_str()).unwrap_or("docker-compose.yml").to_string();
            let cfg_path = if working_dir.is_empty() { dir.join(&cfg_name).to_string_lossy().to_string() } else { format!("{working_dir}/{cfg_name}") };
            let mut services: Vec<String> = Vec::new();
            let mut status = "stopped";
            let _ = status;
            if let Some(content) = docker_compose_store_find(&state, &name, &working_dir, &cfg_name) {
                if let Ok(doc) = docker_compose_parse_yaml(&name, &content) {
                    services = doc.services.iter().map(|s| s.name.clone()).collect();
                }
            }
            status = "stopped";
            out.push(json!({
                "name": name,
                "Name": name,
                "path": if working_dir.is_empty() { dir.to_string_lossy().to_string() } else { working_dir.clone() },
                "Path": if working_dir.is_empty() { dir.to_string_lossy().to_string() } else { working_dir.clone() },
                "working_dir": working_dir,
                "configFileName": cfg_name,
                "configFiles": [cfg_path.clone()],
                "compose_files": [cfg_path.clone()],
                "compose_file": cfg_path,
                "configAccess": "ok",
                "status": status,
                "Status": status,
                "services": services,
                "Services": services,
                "containers": 0,
                "Containers": 0,
                "runningContainers": 0,
                "stoppedContainers": 0,
                "containerNames": [],
                "containerDetails": []
            }));
        }
    }
    out.sort_by(|a, b| a.get("name").and_then(|v| v.as_str()).unwrap_or("").cmp(b.get("name").and_then(|v| v.as_str()).unwrap_or("")));
    json_resp(json!({"ret": 0, "projects": out.clone(), "list": out}))
}

pub async fn docker_compose_containers_for_cron(State(state): State<Arc<AppState>>) -> Response {
    match docker_list_view_containers(&state).await {
        Ok(list) => {
            let filtered: Vec<Value> = list.into_iter().filter(|c| c.get("compose_project").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false)).collect();
            json_resp(json!({"ret": 0, "list": filtered.clone(), "containers": filtered}))
        }
        Err(e) => json_resp(docker_unavailable_with(e)),
    }
}

pub async fn docker_compose_config(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let (project, working_dir, filename) = docker_compose_resolve_project(&state, &b, "");
    let content = docker_compose_resolve_content(&state, &b, &project, &working_dir, &filename).or_else(|| docker_compose_read_content(&state, &project, &working_dir, &filename));
    match content {
        Some(content) => {
            let rev = docker_compose_sha256_hex(&content);
            let path = if working_dir.is_empty() { filename.clone() } else { format!("{}/{}", working_dir.trim_end_matches('/'), filename) };
            json_resp(json!({"ret": 0, "path": path, "filename": filename, "content": content, "config": content, "revision": rev, "project": {"name": project, "path": working_dir}}))
        }
        None => json_resp(json!({"ret": 1, "msg": format!("read compose file failed: not found (project {project})"), "filename": filename})),
    }
}

pub async fn docker_compose_read_file(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    docker_compose_config(State(state), body).await
}

pub async fn docker_compose_update_config(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let (project, working_dir, filename) = docker_compose_resolve_project(&state, &b, "");
    let content = match b.get("content").and_then(|v| v.as_str()) {
        Some(c) => c.to_string(),
        None => return json_resp(json!({"ret": 1, "msg": "content is required"})),
    };
    let new_rev = docker_compose_sha256_hex(&content);
    let expected = b.get("expected_revision").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if !expected.is_empty() {
        if let Some(cur) = docker_compose_read_content(&state, &project, &working_dir, &filename) {
            let cur_rev = docker_compose_sha256_hex(&cur);
            if cur_rev != expected {
                return json_resp(json!({"ret": 1, "code": "compose_config_conflict", "msg": "compose config changed since it was loaded", "revision": cur_rev}));
            }
        }
    }
    match docker_compose_store_save(&state, &project, &working_dir, &filename, &content) {
        Ok(_) => {
            let path = if working_dir.is_empty() { filename.clone() } else { format!("{}/{}", working_dir.trim_end_matches('/'), filename) };
            json_resp(json!({"ret": 0, "path": path, "filename": filename, "revision": new_rev, "saved": true, "project": project}))
        }
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "project": project})),
    }
}

pub async fn docker_compose_read_dockerfile(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let (project, working_dir, _) = docker_compose_resolve_project(&state, &b, "");
    let wd = if !working_dir.is_empty() { working_dir } else { docker_compose_working_dir_of(&b) };
    let content = docker_compose_read_content(&state, &project, &wd, "Dockerfile");
    match content {
        Some(c) => json_resp(json!({"ret": 0, "path": format!("{}/Dockerfile", wd.trim_end_matches('/')), "content": c, "revision": docker_compose_sha256_hex(&c)})),
        None => json_resp(json!({"ret": 1, "msg": "Dockerfile not found"})),
    }
}

pub async fn docker_compose_update_dockerfile(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let (project, working_dir, _) = docker_compose_resolve_project(&state, &b, "");
    let wd = if !working_dir.is_empty() { working_dir } else { docker_compose_working_dir_of(&b) };
    if wd.is_empty() && project.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "project_path is required"}));
    }
    let content = b.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let _ = docker_compose_host_write(&wd, "Dockerfile", &content);
    let dir = docker_compose_store_project_dir(&state, if project.is_empty() { "project" } else { &project });
    let _ = std::fs::create_dir_all(&dir);
    let ok = std::fs::write(dir.join("Dockerfile"), content.as_bytes()).is_ok();
    if ok {
        json_resp(json!({"ret": 0, "path": format!("{}/Dockerfile", wd.trim_end_matches('/')), "saved": true}))
    } else {
        json_resp(json!({"ret": 1, "msg": "write Dockerfile failed"}))
    }
}

pub async fn docker_compose_preflight(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let (project, working_dir, mut filename) = docker_compose_resolve_project(&state, &b, "");
    if let Some(f) = b.get("filename").and_then(|v| v.as_str()) {
        if !f.trim().is_empty() {
            filename = docker_path_basename(f);
        }
    }
    let content = match docker_compose_resolve_content(&state, &b, &project, &working_dir, &filename) {
        Some(c) => c,
        None => {
            return json_resp(json!({
                "ret": 1,
                "code": "compose_config_missing",
                "msg": format!("compose file not found: {}/{}", working_dir.trim_end_matches('/'), filename),
                "project": project
            }))
        }
    };
    let mut h = Sha256::new();
    h.update(content.as_bytes());
    let rev = hex::encode(h.finalize());
    let input_revision = format!("v2:{rev}");
    let expected_rev = b.get("expected_revision").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if !expected_rev.is_empty() && expected_rev != rev {
        return json_resp(json!({"ret": 1, "code": "compose_config_conflict", "msg": "compose config changed since it was loaded", "revision": rev}));
    }
    let expected_input = b.get("expected_input_revision").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if !expected_input.is_empty() && expected_input != input_revision {
        return json_resp(json!({"ret": 1, "code": "compose_config_conflict", "msg": "compose config changed since preflight", "input_revision": input_revision}));
    }
    let doc = match docker_compose_parse_yaml(&project, &content) {
        Ok(d) => d,
        Err(e) => return json_resp(json!({"ret": 1, "code": "compose_config_invalid", "msg": e, "project": project, "revision": rev})),
    };
    if let Some(err) = docker_compose_doc_errors(&doc) {
        let mut check = err.clone();
        if let Some(o) = check.as_object_mut() {
            o.insert("provider".into(), json!("builtin"));
            o.insert("input_revision".into(), json!(input_revision));
            o.insert("input_hash".into(), json!(rev));
            o.insert("build_runtime".into(), json!({"builder": "none", "reason_code": "compose_build_unsupported"}));
            o.insert("network_renames".into(), json!([]));
            o.insert("network_changes".into(), json!([]));
            o.insert("project_name".into(), json!(doc.project));
            o.insert("config_files".into(), json!([format!("{}/{}", working_dir.trim_end_matches('/'), filename)]));
        }
        return json_resp(json!({"ret": 0, "schema_version": 1, "check": check}));
    }
    let services: Vec<String> = doc.services.iter().map(|s| s.name.clone()).collect();
    let build_services: Vec<String> = doc.services.iter().filter(|s| s.has_build).map(|s| s.name.clone()).collect();
    let build_runtime = if build_services.is_empty() {
        json!({"builder": "none", "reason_code": "not_required"})
    } else if doc.services.iter().all(|s| s.has_build && !s.image.is_empty()) {
        // build is ignored when a prebuilt image is supplied
        json!({"builder": "none", "reason_code": "image_prebuilt"})
    } else {
        json!({"builder": "none", "reason_code": "compose_build_unsupported"})
    };
    let file_path = if working_dir.is_empty() { filename.clone() } else { format!("{}/{}", working_dir.trim_end_matches('/'), filename) };
    let check = json!({
        "state": "validated",
        "provider": "builtin",
        "input_revision": input_revision,
        "input_hash": rev,
        "project_name": doc.project,
        "config_file_name": filename,
        "config_files": [file_path],
        "services": services,
        "build_runtime": build_runtime,
        "network_renames": [],
        "network_changes": [],
        "errors": [],
        "warnings": []
    });
    json_resp(json!({"ret": 0, "schema_version": 1, "check": check, "project": doc.project, "revision": rev}))
}

fn docker_project_scan_files(root: &std::path::Path, depth: usize, out: &mut Vec<(String, Vec<String>)>) {
    if depth > 3 || out.len() > 200 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(root) else { return };
    let mut entries: Vec<std::path::PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    let mut compose_files = Vec::new();
    for p in &entries {
        if p.is_file() {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if matches!(name, "docker-compose.yml" | "docker-compose.yaml" | "compose.yml" | "compose.yaml") {
                    compose_files.push(p.to_string_lossy().to_string());
                }
            }
        }
    }
    if !compose_files.is_empty() {
        let name = root.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
        out.push((name, compose_files));
    }
    for p in entries {
        if p.is_dir() {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if matches!(name, ".git" | "node_modules" | ".cache") { continue; }
            }
            docker_project_scan_files(&p, depth + 1, out);
        }
    }
}

pub async fn docker_compose_discover(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let cfg = state.config.snapshot();
    let configured = cfg.value.pointer("/docker/config/compose_discover_path").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let scan_path = b.get("scan_path").or_else(|| b.get("path")).and_then(|v| v.as_str()).unwrap_or(&configured).trim().to_string();
    if scan_path.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "scan_path is required"}));
    }
    let root = std::path::Path::new(&scan_path);
    if !root.exists() {
        return json_resp(json!({"ret": 1, "msg": format!("path does not exist: {scan_path}")}));
    }
    let mut found = Vec::new();
    docker_project_scan_files(root, 0, &mut found);
    let projects: Vec<Value> = found.into_iter().map(|(name, files)| {
        let first = files.first().cloned().unwrap_or_default();
        let dir = std::path::Path::new(&first).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
        let mut services: Vec<String> = Vec::new();
        if let Ok(content) = std::fs::read_to_string(&first) {
            if let Ok(doc) = docker_compose_parse_yaml(&name, &content) {
                services = doc.services.iter().map(|s| s.name.clone()).collect();
            }
        }
        json!({
            "name": name,
            "path": dir,
            "compose_file": first,
            "compose_files": files,
            "working_dir": dir,
            "selected_compose_file": first,
            "services": services
        })
    }).collect();
    json_resp(json!({"ret": 0, "projects": projects.clone(), "list": projects}))
}

// ---- Compose backups ----

fn docker_compose_backup_dir(state: &Arc<AppState>, project: &str) -> PathBuf {
    let dir = docker_configured_path(state, "compose_backup_path", "backups/compose").join(docker_compose_store_dirname(project));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn docker_compose_collect_files(state: &Arc<AppState>, project: &str, working_dir: &str, filename: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let meta = docker_compose_meta_read(state, project);
    let mut names: Vec<String> = Vec::new();
    if let Some(m) = &meta {
        if let Some(arr) = m.get("files").and_then(|v| v.as_array()) {
            for f in arr.iter().filter_map(|x| x.as_str()) {
                if !names.contains(&f.to_string()) {
                    names.push(f.to_string());
                }
            }
        }
        if let Some(cf) = m.get("config_file_name").and_then(|v| v.as_str()) {
            if !cf.is_empty() && !names.contains(&cf.to_string()) {
                names.push(cf.to_string());
            }
        }
    }
    let wd = if working_dir.is_empty() {
        meta.as_ref().map(|m| m.get("working_dir").and_then(|v| v.as_str()).unwrap_or("").to_string()).unwrap_or_default()
    } else {
        working_dir.to_string()
    };
    if names.is_empty() {
        names.push(if filename.is_empty() { "docker-compose.yml".to_string() } else { filename.to_string() });
    }
    let fname = if filename.is_empty() { names.first().cloned().unwrap_or_else(|| "docker-compose.yml".to_string()) } else { filename.to_string() };
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for name in &names {
        if let Some(content) = docker_compose_read_content(state, project, &wd, name) {
            files.push((name.clone(), content.into_bytes()));
        }
    }
    if files.is_empty() {
        if let Some(content) = docker_compose_read_content(state, project, &wd, &fname) {
            files.push((fname, content.into_bytes()));
        }
    }
    if files.is_empty() {
        return Err(format!("compose config not found for project {project}"));
    }
    let manifest = json!({
        "project_name": project,
        "working_dir": wd,
        "config_file_name": if filename.is_empty() { files[0].0.clone() } else { filename.to_string() },
        "files": files.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>()
    });
    files.push(("lucky-compose-manifest.json".to_string(), serde_json::to_vec_pretty(&manifest).unwrap_or_default()));
    Ok(files)
}

pub async fn docker_compose_backup(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let (project, working_dir, filename) = docker_compose_resolve_project(&state, &b, "");
    if project.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "project_name is required"}));
    }
    let files = match docker_compose_collect_files(&state, &project, &working_dir, &filename) {
        Ok(f) => f,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e, "project": project})),
    };
    let tar = docker_tar_build(&files);
    let gz = match docker_gzip_bytes(&tar) {
        Ok(g) => g,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e, "project": project})),
    };
    let dir = docker_compose_backup_dir(&state, &project);
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let mut fname = format!("{}-backup-{}.tar.gz", docker_compose_store_dirname(&project), stamp);
    if dir.join(&fname).exists() {
        fname = format!("{}-backup-{}-{}.tar.gz", docker_compose_store_dirname(&project), stamp, &uuid::Uuid::new_v4().simple().to_string()[..4]);
    }
    if let Err(e) = std::fs::write(dir.join(&fname), &gz) {
        return json_resp(json!({"ret": 1, "msg": format!("write compose backup failed: {e}"), "project": project}));
    }
    let cfg = state.config.snapshot();
    let max = cfg.value.pointer("/docker/config/compose_backup_max_per_project").and_then(|v| v.get(&project)).and_then(|v| v.as_u64())
        .or_else(|| cfg.value.pointer("/docker/config/compose_backup_default_max").and_then(|v| v.as_u64()))
        .unwrap_or(5).max(1) as usize;
    let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(&dir).ok().map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect()).unwrap_or_default();
    entries.sort();
    while entries.len() > max {
        let old = entries.remove(0);
        let _ = std::fs::remove_file(old);
    }
    let now = docker_now_rfc3339();
    json_resp(json!({
        "ret": 0,
        "status": "queued",
        "queued": true,
        "project": project,
        "project_name": project,
        "backup": {"name": fname, "size": gz.len(), "created_at": now},
        "name": fname,
        "size": gz.len()
    }))
}

pub async fn docker_compose_backups_list(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let project = docker_safe_component(&key).unwrap_or_else(|_| key.clone());
    let dir = docker_compose_backup_dir(&state, &project);
    let backups = docker_backup_entries(&dir);
    json_resp(json!({"ret": 0, "project": project, "project_name": project, "backups": backups, "list": backups}))
}

pub async fn docker_compose_backup_delete_all(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let project = docker_safe_component(&key).unwrap_or_else(|_| key.clone());
    let dir = docker_compose_backup_dir(&state, &project);
    let mut removed = 0usize;
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            if std::fs::remove_file(e.path()).is_ok() {
                removed += 1;
            }
        }
    }
    json_resp(json!({"ret": 0, "deleted": true, "removed": removed, "project": project}))
}

pub async fn docker_compose_backup_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    if key == "all" {
        // not expected here; path param is project key
    }
    let project = docker_safe_component(&key).unwrap_or_else(|_| key.clone());
    let b = parse_body(&body);
    let backup = docker_parse_backup_name(&b, "backup");
    let dir = docker_compose_backup_dir(&state, &project);
    if backup.is_empty() || backup == "all" {
        let mut removed = 0usize;
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                if std::fs::remove_file(e.path()).is_ok() {
                    removed += 1;
                }
            }
        }
        return json_resp(json!({"ret": 0, "deleted": true, "removed": removed, "project": project}));
    }
    let backup = match docker_safe_component(&backup) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    match std::fs::remove_file(dir.join(&backup)) {
        Ok(_) => json_resp(json!({"ret": 0, "deleted": true, "backup": backup, "project": project})),
        Err(e) => json_resp(json!({"ret": 1, "msg": format!("delete backup failed: {e}"), "backup": backup})),
    }
}

pub async fn docker_compose_backup_download(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let project = docker_safe_component(&key).unwrap_or_else(|_| key.clone());
    let backup = match docker_safe_component(&q(&uri, "backup").unwrap_or_default()) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let path = docker_compose_backup_dir(&state, &project).join(&backup);
    match std::fs::read(&path) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/gzip")
            .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", backup.replace('"', "_")))
            .header(header::CONTENT_LENGTH, bytes.len().to_string())
            .body(Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(e) => json_resp(json!({"ret": 1, "msg": format!("read backup failed: {e}"), "project": project, "backup": backup})),
    }
}

pub async fn docker_compose_backup_upload(State(state): State<Arc<AppState>>, Path(key): Path<String>, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let project = docker_safe_component(&key).unwrap_or_else(|_| key.clone());
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let parsed = docker_parse_multipart_fields(&ct, &body);
    let Some(file) = parsed.file else {
        return json_resp(json!({"ret": 1, "msg": "missing uploaded backup file"}));
    };
    let mut fname = parsed.file_name.trim().to_string();
    if fname.is_empty() {
        fname = format!("{}-backup-{}.tar.gz", docker_compose_store_dirname(&project), chrono::Local::now().format("%Y%m%d-%H%M%S"));
    }
    if !(fname.to_ascii_lowercase().ends_with(".tar.gz") || fname.to_ascii_lowercase().ends_with(".tgz")) {
        return json_resp(json!({"ret": 1, "msg": "backup file must be .tar.gz or .tgz"}));
    }
    let fname = match docker_safe_component(&fname) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let dir = docker_compose_backup_dir(&state, &project);
    match std::fs::write(dir.join(&fname), &file) {
        Ok(_) => json_resp(json!({"ret": 0, "project": project, "uploaded": true, "name": fname, "size": file.len(), "backup": {"name": fname, "size": file.len()}})),
        Err(e) => json_resp(json!({"ret": 1, "msg": format!("write backup failed: {e}")})),
    }
}

fn docker_compose_extract_archive(state: &Arc<AppState>, project: &str, target_working_dir: &str, archive: &[u8]) -> Result<(String, String), String> {
    let tar = docker_gunzip_bytes(archive)?;
    let entries = docker_tar_extract_all(&tar);
    if entries.is_empty() {
        return Err("corrupted data: archive contains no files".to_string());
    }
    let mut manifest = json!({});
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, data) in entries {
        if name == "lucky-compose-manifest.json" {
            if let Ok(v) = serde_json::from_slice::<Value>(&data) {
                manifest = v;
            }
        } else {
            files.push((name, data));
        }
    }
    if files.is_empty() {
        return Err("corrupted data: no compose files in archive".to_string());
    }
    let meta_wd = manifest.get("working_dir").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let wd = if !target_working_dir.is_empty() { target_working_dir.to_string() } else { meta_wd };
    let main_file = manifest
        .get("config_file_name")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| files.iter().find(|(n, _)| matches!(n.as_str(), "docker-compose.yml" | "docker-compose.yaml" | "compose.yml" | "compose.yaml")).map(|(n, _)| n.clone()))
        .unwrap_or_else(|| files[0].0.clone());
    for (name, data) in &files {
        let clean = docker_safe_component(name)?;
        if let Err(e) = docker_compose_store_save(state, project, &wd, &clean, &String::from_utf8_lossy(data)) {
            return Err(e);
        }
    }
    Ok((main_file, wd))
}

pub async fn docker_compose_backup_restore(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let project = docker_safe_component(&key).unwrap_or_else(|_| key.clone());
    let b = parse_body(&body);
    let backup = match docker_safe_component(&docker_parse_backup_name(&b, "backup")) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let path = docker_compose_backup_dir(&state, &project).join(&backup);
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) => return json_resp(json!({"ret": 1, "msg": format!("read backup failed: {e}"), "project": project, "backup": backup})),
    };
    let meta = docker_compose_meta_read(&state, &project);
    let wd = meta.as_ref().map(|m| m.get("working_dir").and_then(|v| v.as_str()).unwrap_or("").to_string()).unwrap_or_default();
    match docker_compose_extract_archive(&state, &project, &wd, &data) {
        Ok((file, _)) => json_resp(json!({"ret": 0, "restored": true, "project": project, "backup": backup, "config_file_name": file})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "project": project, "backup": backup})),
    }
}

pub async fn docker_compose_restore(State(state): State<Arc<AppState>>, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let parsed = docker_parse_multipart_fields(&ct, &body);
    let Some(file) = parsed.file else {
        return json_resp(json!({"ret": 1, "msg": "missing uploaded archive file"}));
    };
    let target_path = parsed.fields.get("target_path").cloned().unwrap_or_default().trim().trim_end_matches('/').to_string();
    if target_path.is_empty() {
        return json_resp(json!({"ret": 1, "msg": "target_path is required"}));
    }
    let mut project = parsed.fields.get("project_name").cloned().unwrap_or_default().trim().to_string();
    if project.is_empty() {
        project = target_path.rsplit('/').next().unwrap_or("").to_string();
    }
    let project = match docker_safe_component(&project) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let (file_name, wd) = match docker_compose_extract_archive(&state, &project, &target_path, &file) {
        Ok(v) => v,
        Err(e) => return json_resp(json!({"ret": 1, "msg": e})),
    };
    let mut config_file_name = parsed.fields.get("config_file_name").cloned().unwrap_or_default().trim().to_string();
    if config_file_name.is_empty() {
        config_file_name = file_name.clone();
    }
    let auto_start = parsed.fields.get("auto_start").map(|v| matches!(v.trim(), "true" | "1" | "yes")).unwrap_or(true);
    let content = docker_compose_store_find(&state, &project, &wd, &config_file_name).unwrap_or_default();
    if auto_start {
        let (task_id, task) = docker_compose_spawn_apply(state.clone(), "compose_restore", project.clone(), wd, config_file_name, content, false, false);
        return json_resp(json!({"ret": 0, "task_id": task_id, "task": task, "project": project}));
    }
    let task = docker_task_completed("compose_restore", "compose project imported", json!({"status": "success", "project": project, "config_file_name": config_file_name}));
    let task_v = docker_task_snapshot(&task).unwrap_or(json!({"id": task, "status": "success"}));
    json_resp(json!({"ret": 0, "restored": true, "project": project, "config_file_name": config_file_name, "task_id": task, "task": task_v}))
}

pub async fn docker_monitor_status(State(state): State<Arc<AppState>>) -> Response {
    let probe = docker_runtime_probe(&state).await;
    let available = probe.is_ok();
    json_resp(json!({
        "ret": 0,
        "available": available,
        "engine_available": available,
        "running": available,
        "enabled": available,
        "monitoring": available,
        "stats_schema_version": 1,
        "error": probe.err().unwrap_or_default(),
        "interval_ms": 5000
    }))
}

pub async fn docker_monitor_diagnostics(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let container_id = q(&uri, "container_id").unwrap_or_default();
    let probe = docker_runtime_probe(&state).await;
    let available = probe.is_ok();
    json_resp(json!({
        "ret": 0,
        "available": available,
        "container_id": container_id,
        "samples": 0,
        "errors": [],
        "diagnostics": {"available": available, "stats_schema_version": 1, "error": probe.err().unwrap_or_default()}
    }))
}

pub async fn docker_prune(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let flag = |names: &[&str]| -> bool {
        for n in names {
            if let Some(v) = b.get(*n) {
                if v.as_bool() == Some(true) { return true; }
            }
        }
        false
    };
    let do_containers = flag(&["containers", "container"]);
    let do_images = flag(&["images", "image"]);
    let do_networks = flag(&["networks", "network"]);
    let do_volumes = flag(&["volumes", "volume"]);
    let do_build = flag(&["build_cache", "buildCache", "build"]);
    let all = !do_containers && !do_images && !do_networks && !do_volumes && !do_build;
    let mut results = Map::new();
    let mut errors: Vec<String> = Vec::new();
    async fn prune_one(state: &Arc<AppState>, path: &str, results: &mut Map<String, Value>, key: &str, errors: &mut Vec<String>) {
        match docker_http(state, Method::POST, path, Some(json!({}))).await {
            Ok((s, bytes)) if (200..300).contains(&s) => {
                if let Ok(v) = docker_json_body(s, &bytes) {
                    results.insert(key.to_string(), v);
                }
            }
            Ok((s, bytes)) => errors.push(format!("{key}: HTTP {s}: {}", String::from_utf8_lossy(&bytes))),
            Err(e) => errors.push(format!("{key}: {e}")),
        }
    }
    if all || do_containers { prune_one(&state, "/containers/prune", &mut results, "containers", &mut errors).await; }
    if all || do_images { prune_one(&state, "/images/prune", &mut results, "images", &mut errors).await; }
    if all || do_networks { prune_one(&state, "/networks/prune", &mut results, "networks", &mut errors).await; }
    if all || do_volumes { prune_one(&state, "/volumes/prune", &mut results, "volumes", &mut errors).await; }
    if all || do_build { prune_one(&state, "/build/prune", &mut results, "build_cache", &mut errors).await; }
    json_resp(json!({"ret": 0, "results": results, "errors": errors}))
}

pub async fn docker_registry_check(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let registry = b.get("registry").and_then(|v| v.as_str()).unwrap_or("https://index.docker.io/v1/").to_string();
    let image = b.get("image").and_then(|v| v.as_str()).unwrap_or("");
    let auth = json!({"username": "", "password": "", "serveraddress": registry});
    match docker_http(&state, Method::POST, "/auth", Some(auth)).await {
        Ok((s, bytes)) if (200..300).contains(&s) => json_resp(json!({"ret": 0, "valid": true, "registry": registry, "image": image})),
        Ok((s, bytes)) => json_resp(json!({"ret": 1, "valid": false, "msg": format!("registry check HTTP {s}: {}", String::from_utf8_lossy(&bytes)), "error": String::from_utf8_lossy(&bytes)})),
        Err(e) => json_resp(json!({"ret": 1, "valid": false, "msg": e, "error": e})),
    }
}

fn docker_settings_dir_entries(path: &str) -> Result<Vec<Value>, String> {
    let rd = std::fs::read_dir(path).map_err(|e| format!("read directory failed: {e}"))?;
    let mut out = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        let meta = e.metadata().ok();
        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let modified = meta.as_ref().and_then(|m| m.modified().ok()).map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339()).unwrap_or_default();
        out.push(json!({"name": name, "path": p.to_string_lossy(), "is_dir": is_dir, "isDir": is_dir, "dir": is_dir, "size": size, "modified": modified}));
    }
    out.sort_by(|a, b| {
        let ad = a.get("is_dir").and_then(|v| v.as_bool()).unwrap_or(false);
        let bd = b.get("is_dir").and_then(|v| v.as_bool()).unwrap_or(false);
        bd.cmp(&ad).then_with(|| a.get("name").and_then(|v| v.as_str()).unwrap_or("").to_lowercase().cmp(&b.get("name").and_then(|v| v.as_str()).unwrap_or("").to_lowercase()))
    });
    Ok(out)
}

pub async fn docker_settings_roots(State(state): State<Arc<AppState>>) -> Response {
    let data_root = state.data_dir.join("docker-data");
    let data_root_s = data_root.to_string_lossy().to_string();
    let mut paths: Vec<String> = vec!["/".to_string(), "/tmp".to_string(), "/data".to_string()];
    if !paths.iter().any(|p| p == &data_root_s) {
        paths.push(data_root_s.clone());
    }
    let mut roots = Vec::new();
    let mut list = Vec::new();
    for p in &paths {
        if std::path::Path::new(p).exists() {
            roots.push(json!({"name": p, "path": p, "label": p}));
            list.push(json!({"name": p, "path": p, "label": p}));
        }
    }
    json_resp(json!({"ret": 0, "roots": roots, "list": list}))
}

pub async fn docker_settings_list(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let default_path = state.data_dir.join("docker-data").to_string_lossy().to_string();
    let _ = std::fs::create_dir_all(&default_path);
    let path = q(&uri, "path").filter(|s| !s.is_empty()).unwrap_or(default_path);
    match docker_settings_dir_entries(&path) {
        Ok(entries) => json_resp(json!({"ret": 0, "path": path, "list": entries.clone(), "entries": entries})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "path": path, "list": [], "entries": []})),
    }
}



pub async fn docker_logs(State(state): State<Arc<AppState>>) -> Response {
    json_resp(module_logs_value(&state, "docker"))
}
pub async fn docker_fallback(State(state): State<Arc<AppState>>, Path(rest): Path<String>) -> Response {
    let _ = state;
    json_resp(json!({"ret": 0, "available": false, "msg": "unsupported docker endpoint", "path": rest}))
}

// ---------------- LOGCENTER ----------------
pub async fn logs_center(State(state): State<Arc<AppState>>) -> Response {
    let entries = state.logs.list_global(None, 1000);
    let logs: Vec<Value> = entries.iter().map(|e| json!({"time": e.time, "level": e.level, "module": e.module, "log": e.message, "LogContent": e.message, "LogTime": e.time})).collect();
    json_resp(json!({"ret": 0, "logs": logs, "total": logs.len(), "files": [], "hasMore": false}))
}
pub async fn logs_center_query(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let (ps, page) = page_params(&uri);
    let entries = state.logs.list_global(None, 1000);
    let total = entries.len();
    let logs: Vec<Value> = entries.into_iter().skip(page * ps).take(ps).map(|e| json!({
        "seq": e.seq,
        "time": e.time,
        "level": e.level,
        "module": e.module,
        "log": e.message,
        "LogContent": e.message,
        "LogTime": e.time
    })).collect();
    json_resp(json!({
        "ret": 0, "logs": logs, "msg": "", "hasMore": (page + 1) * ps < total,
        "nextBeforeSeq": "0", "partial": false, "scannedFiles": 0,
        "total": total, "totalExact": true
    }))
}


pub async fn ddns_delete_body(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "ddns", "tasks", None, &uri, &body, "ddns").await
}
pub async fn ipfilter_delete_body(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "ipfilter", "list", None, &uri, &body, "ipfilter").await
}
pub async fn message_delete_body(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "messageChannels", "list", None, &uri, &body, "messagechannels").await
}
pub async fn thirdparty_delete_body(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "thirdparty", "list", None, &uri, &body, "thirdparty").await
}
pub async fn sg_delete_body(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "securityGroups", "list", None, &uri, &body, "securitygroups").await
}
pub async fn sg_oauth_upsert_body(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    upsert_section(state, "securityGroups", "oauthUsers", None, body, "securitygroups").await
}
pub async fn sg_grant_delete_body(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "securityGroups", "grants", None, &uri, &body, "securitygroups").await
}
pub async fn webterminal_connections_delete(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "webterminal", "connections", None, &uri, &body, "webterminal").await
}

// ---------------- EXTRA ADMIN HELPERS ----------------

// ---------------- compatibility shapes for UI explorers ----------------
pub async fn logscenter_config(body: Bytes) -> Response {
    let defaults = json!({
        "enabled": true,
        "retentionDays": 7,
        "defaultLocation": "",
        "includeDataInBackup": true,
        "compression": "none"
    });
    if !body.is_empty() {
        let b = parse_body(&body);
        return json_resp(json!({"ret": 0, "config": b}));
    }
    json_resp(json!({"ret": 0, "config": defaults}))
}
pub async fn logscenter_locations() -> Response {
    json_resp(json!({"ret": 0, "locations": [], "items": [], "defaultLocation": ""}))
}
pub async fn logscenter_streams() -> Response {
    json_resp(json!({"ret": 0, "streams": [], "items": [], "catalog": [], "total": 0, "page": 1, "pageSize": 200, "hasMore": false}))
}
pub async fn logscenter_stream() -> Response {
    json_resp(json!({"ret": 0, "stream": null, "logs": [], "entries": [], "total": 0}))
}
pub async fn logscenter_storage() -> Response {
    json_resp(json!({"ret": 0, "items": [], "locations": [], "jobs": [], "operations": []}))
}
pub async fn logscenter_fallback() -> Response {
    json_resp(json!({"ret": 0, "items": [], "locations": [], "streams": [], "jobs": [], "logs": [], "entries": [], "total": 0}))
}

pub async fn ipfilter_member_summary(Path(key): Path<String>) -> Response {
    json_resp(json!({
        "ret": 0, "ruleKey": key, "key": key,
        "total": 0, "count": 0, "members": 0,
        "summary": {"total": 0, "count": 0, "active": 0, "expired": 0}
    }))
}

pub async fn eventcenter_config(body: Bytes) -> Response {
    let cfg = json!({
        "master": {"enabled": false},
        "instanceName": "Lucky",
        "includeDataInBackup": true,
        "intakeCapacity": 10000,
        "shutdownTimeoutSeconds": 10,
        "runtime": {"workers": 0}
    });
    if !body.is_empty() {
        let b = parse_body(&body);
        return json_resp(json!({"ret": 0, "config": b}));
    }
    json_resp(json!({"ret": 0, "config": cfg}))
}
pub async fn eventcenter_config_save(body: Bytes) -> Response {
    let b = parse_body(&body);
    json_resp(json!({"ret": 0, "config": b.get("config").cloned().unwrap_or(b)}))
}
pub async fn eventcenter_overview() -> Response {
    json_resp(json!({
        "ret": 0, "running": false, "health": {}, "storage": {},
        "actionOutbox": {"pending": 0, "retryWait": 0, "processing": 0, "blocked": 0, "abandoned": 0}
    }))
}
pub async fn eventcenter_recent_events() -> Response {
    json_resp(json!({"ret": 0, "list": [], "events": [], "total": 0}))
}
pub async fn eventcenter_health() -> Response {
    json_resp(json!({"ret": 0, "healthy": false, "state": "disabled", "components": {}, "storage": {}, "actionOutbox": {"pending": 0, "retryWait": 0, "processing": 0, "blocked": 0, "abandoned": 0}}))
}
pub async fn eventcenter_specs() -> Response {
    json_resp(json!({"ret": 0, "specs": [], "eventSpecs": [], "list": []}))
}
pub async fn eventcenter_fallback() -> Response {
    json_resp(json!({"ret": 0, "list": [], "items": [], "events": [], "processors": [], "detectors": [], "incidents": [], "results": []}))
}

pub async fn lightpanel_panels() -> Response {
    json_resp(json!({"ret": 0, "panels": [], "list": [], "items": [], "data": {"panels": []}}))
}
pub async fn lightpanel_settings() -> Response {
    json_resp(json!({"ret": 0, "settings": {}, "sources": [], "data": {"settings": {}}}))
}
pub async fn lightpanel_fallback() -> Response {
    json_resp(json!({"ret": 0, "panels": [], "list": [], "items": [], "settings": {}, "data": {}}))
}

