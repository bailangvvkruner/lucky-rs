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
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde_json::{json, Map, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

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
pub async fn cron_list(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let m = uri_method_hint(&body);
    if !body.is_empty() && (m == "POST" || m == "PUT") {
        let path_key = uri.path().rsplit('/').next().filter(|s| *s != "list").map(|s| s.to_string());
        let resp = upsert_section(state.clone(), "cron", "list", path_key, body, "cron").await;
        let _ = resp;
        let cfg = state.config.snapshot();
        return json_resp(json!({"ret": 0, "list": state.cron.merged_list(&cfg)}));
    }
    if uri.query().map(|qq| qq.contains("delete=1") || qq.contains("action=delete")).unwrap_or(false) {
        return delete_section(state, "cron", "list", None, &uri, &body, "cron").await;
    }
    let cfg = state.config.snapshot();
    json_resp(json!({"ret": 0, "list": state.cron.merged_list(&cfg)}))
}

fn uri_method_hint(_body: &Bytes) -> &'static str {
    "POST"
}

pub async fn cron_upsert(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let b = parse_body(&body);
    let _ = &b;
    let key = uri.path().split('/').nth(4).filter(|s| !s.is_empty() && *s != "list").map(|s| s.to_string());
    upsert_section(state, "cron", "list", key, body, "cron").await
}

pub async fn cron_delete(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let cfg = state.config.snapshot();
    let b = parse_body(&body);
    let key = key_of(&b).or_else(|| q(&uri, "key")).or_else(|| q(&uri, "Key"));
    match key {
        Some(k) => delete_section(state, "cron", "list", Some(k), &uri, &body, "cron").await,
        None => {
            let _ = cfg;
            fail("missing cron key")
        }
    }
}

pub async fn cron_groups(State(state): State<Arc<AppState>>, method: Method, uri: Uri, body: Bytes) -> Response {
    if method == Method::POST || method == Method::PUT {
        return upsert_section(state, "cron", "groups", None, body, "cron").await;
    }
    if method == Method::DELETE {
        return delete_section(state, "cron", "groups", None, &uri, &body, "cron").await;
    }
    let list = list_section(&state, "cron", "groups").await;
    json_resp(json!({"ret": 0, "list": list}))
}

pub async fn cron_boot_status() -> Response {
    json_resp(json!({"ret": 0, "status": {"available": true, "reason": "ready"}}))
}

pub async fn enable_toggle() -> Response {
    json_resp(json!({"ret": 0, "enable": true}))
}

pub async fn cron_dojobs(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let b = parse_body(&body);
    let key = b
        .get("cronKey")
        .or_else(|| b.get("Key"))
        .or_else(|| b.get("key"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| q(&uri, "key"))
        .or_else(|| q(&uri, "cronKey"))
        .unwrap_or_default();
    let idx = b.get("jobIndex").or_else(|| b.get("JobIndex")).and_then(|v| v.as_i64()).unwrap_or(0);
    match state.cron.trigger(&key, idx).await {
        v => json_resp(v),
    }
}

pub async fn cron_trigger(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let key = b.get("cronKey").or_else(|| b.get("CronKey")).or_else(|| b.get("Key")).or_else(|| b.get("key")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let idx = b.get("jobIndex").or_else(|| b.get("JobIndex")).and_then(|v| v.as_i64()).unwrap_or(0);
    json_resp(state.cron.trigger(&key, idx).await)
}

pub async fn cron_logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let (ps, page) = page_params(&uri);
    json_resp(state.cron.logs(ps, page))
}

pub async fn cron_expressioncheck(uri: Uri, State(state): State<Arc<AppState>>) -> Response {
    let expr = q(&uri, "expression").or_else(|| q(&uri, "cron")).unwrap_or_default();
    let fields: Vec<&str> = expr.split_whitespace().collect();
    let valid = fields.len() == 5 || fields.len() == 6;
    let _ = state;
    json_resp(json!({"ret": 0, "valid": valid, "nextRuns": [], "desc": if valid { "valid cron expression" } else { "invalid cron expression" }}))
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
pub async fn portforward_list(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "portforward", "list").await;
    let lite = Json(json!({"ret": 0, "list": list, "forwardlist": list})).into_response();
    lite
}
pub async fn portforward_list_lite(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "portforward", "list").await;
    json_resp(json!({"ret": 0, "list": list}))
}
pub async fn portforward_upsert(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    match key.as_str() {
        "" => {
            let path_key = uri.path().rsplit('/').next().filter(|s| *s != "portforward" && *s != "portforwards").map(|s| s.to_string());
            upsert_section(state, "portforward", "list", path_key, body, "portforward").await
        }
        _ => upsert_section(state, "portforward", "list", Some(key), body, "portforward").await,
    }
}
pub async fn portforward_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let cfg = state.config.snapshot();
    match find_section_item(&cfg, "portforward", "list", &key) {
        Some(item) => json_resp(json!({"ret": 0, "item": item, "rule": item})),
        None => fail("portforward rule not found"),
    }
}
pub async fn portforward_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "portforward", "list", Some(key), &uri, &body, "portforward").await
}
pub async fn portforward_configure(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let conf = b.get("configure").cloned().unwrap_or(b);
        return save_section_field(state, "portforward", "configure", conf).await;
    }
    let cfg = state.config.snapshot();
    let conf = cfg.value.pointer("/portforward/configure").cloned().unwrap_or_else(|| json!({}));
    json_resp(json!({"ret": 0, "configure": conf}))
}

// ---------------- STUN ----------------
pub async fn stun_list(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "stun", "list").await;
    let results = state.stun.results.lock().clone();
    let enriched: Vec<Value> = list
        .into_iter()
        .map(|mut item| {
            let key = key_of(&item).unwrap_or_default();
            if let Some(o) = item.as_object_mut() {
                if let Some(r) = results.get(&key) {
                    o.insert("StunResult".into(), r.clone());
                }
            }
            item
        })
        .collect();
    json_resp(json!({"ret": 0, "list": enriched}))
}
pub async fn stun_results(State(state): State<Arc<AppState>>) -> Response {
    let results = state.stun.results.lock().clone();
    json_resp(json!({"ret": 0, "results": results}))
}
pub async fn stun_logs(State(state): State<Arc<AppState>>) -> Response {
    json_resp(module_logs_value(&state, "stun"))
}
pub async fn stun_list_lite(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "stun", "list").await;
    json_resp(json!({"ret": 0, "list": list}))
}
pub async fn stun_upsert(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    if key.is_empty() {
        let path_key = uri.path().rsplit('/').next().filter(|s| *s != "stunrule" && *s != "stun").map(|s| s.to_string());
        upsert_section(state, "stun", "list", path_key, body, "stun").await
    } else {
        upsert_section(state, "stun", "list", Some(key), body, "stun").await
    }
}
pub async fn stun_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let cfg = state.config.snapshot();
    match find_section_item(&cfg, "stun", "list", &key) {
        Some(item) => json_resp(json!({"ret": 0, "item": item, "rule": item})),
        None => fail("stun rule not found"),
    }
}
pub async fn stun_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "stun", "list", Some(key), &uri, &body, "stun").await
}
pub async fn stun_configure(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let conf = b.get("configure").cloned().unwrap_or(b);
        return save_section_field(state, "stun", "configure", conf).await;
    }
    let cfg = state.config.snapshot();
    let conf = cfg.value.pointer("/stun/configure").cloned().unwrap_or_else(|| json!({}));
    json_resp(json!({"ret": 0, "configure": conf}))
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
            let r = state.storage.root_browse(&key, &rel, true);
            if r.get("ret").and_then(|v| v.as_i64()) != Some(0) {
                return json_resp(r);
            }
            let parent_rel = std::path::Path::new(&rel).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
            let name = std::path::Path::new(&rel).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            let browse = state.storage.root_browse(&key, &parent_rel, true);
            let entry = browse
                .get("entries")
                .and_then(|v| v.as_array())
                .and_then(|a| a.iter().find(|e| e.get("name").and_then(|v| v.as_str()) == Some(name.as_str())))
                .cloned()
                .unwrap_or_else(|| json!({"name": name, "path": rel, "isDir": false}));
            let mut out = entry;
            if let Some(o) = out.as_object_mut() {
                o.insert("ret".into(), json!(0));
            }
            json_resp(out)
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
    if resp.get("ret").and_then(|v| v.as_i64()) == Some(0) {
        state.storage.add_log("info", format!("local path mkdir {}", resp.get("path").and_then(|v| v.as_str()).unwrap_or("")));
    }
    json_resp(resp)
}
pub async fn local_fs_rename(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let resp = crate::storage::local_path_rename(&state.data_dir, &b);
    if resp.get("ret").and_then(|v| v.as_i64()) == Some(0) {
        state.storage.add_log("info", format!("local path rename {}", resp.get("path").and_then(|v| v.as_str()).unwrap_or("")));
    }
    json_resp(resp)
}
pub async fn local_fs_delete(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let resp = crate::storage::local_path_delete(&state.data_dir, &b);
    if resp.get("ret").and_then(|v| v.as_i64()) == Some(0) {
        state.storage.add_log("info", "local path delete");
    }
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

// ---------------- WEBTERMINAL ----------------
pub async fn webterminal_config(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let conf = b.get("config").cloned().unwrap_or(b);
        let res = state.config.update(move |root| {
            if let Some(o) = root.pointer_mut("/webterminal").and_then(|v| v.as_object_mut()) {
                o.insert("config".into(), conf);
            }
            Ok(())
        }).await;
        return match res { Ok(_) => json_resp(json!({"ret": 0})), Err(e) => fail(format!("{e:#}")) };
    }
    let cfg = state.config.snapshot();
    let conf = cfg.value.pointer("/webterminal/config").cloned().unwrap_or_else(|| json!({}));
    json_resp(json!({"ret": 0, "config": conf}))
}

pub async fn webterminal_connections(State(state): State<Arc<AppState>>, method: Method, uri: Uri, body: Bytes) -> Response {
    if method == Method::POST || method == Method::PUT {
        let path_key = uri.path().split('/').nth(4).filter(|s| !s.is_empty() && *s != "connections").map(|s| s.to_string());
        return upsert_section(state, "webterminal", "connections", path_key, body, "webterminal").await;
    }
    if method == Method::DELETE {
        return delete_section(state, "webterminal", "connections", None, &uri, &body, "webterminal").await;
    }
    let list = list_section(&state, "webterminal", "connections").await;
    json_resp(json!({"ret": 0, "list": list, "connections": list}))
}

pub async fn webterminal_conn_upsert(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    upsert_section(state, "webterminal", "connections", Some(key), body, "webterminal").await
}
pub async fn webterminal_conn_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let cfg = state.config.snapshot();
    match find_section_item(&cfg, "webterminal", "connections", &key) {
        Some(item) => json_resp(json!({"ret": 0, "connection": item, "item": item})),
        None => fail("connection not found"),
    }
}
pub async fn webterminal_conn_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "webterminal", "connections", Some(key), &uri, &body, "webterminal").await
}
pub async fn webterminal_conn_test(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let host = b.get("Host").or_else(|| b.get("host")).and_then(|v| v.as_str()).unwrap_or("");
    let port = b.get("Port").or_else(|| b.get("port")).and_then(|v| v.as_u64()).unwrap_or(22);
    let addr = format!("{host}:{port}");
    let ok = tokio::time::timeout(std::time::Duration::from_secs(3), tokio::net::TcpStream::connect(&addr)).await.map(|r| r.is_ok()).unwrap_or(false);
    let _ = state;
    json_resp(json!({"ret": 0, "success": ok, "ok": ok, "msg": if ok { "connection ok" } else { "connection failed" }}))
}

pub async fn webterminal_connect(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    crate::terminal::ws_connect(ws, State(state.terminal.clone()), Path(key)).await
}
pub async fn webterminal_attach(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    crate::terminal::ws_attach(ws, State(state.terminal.clone()), Path(key)).await
}
pub async fn webterminal_sessions(State(state): State<Arc<AppState>>) -> Response {
    let list = state.terminal.list_sessions().await;
    json_resp(json!({"ret": 0, "list": list, "sessions": list}))
}
pub async fn webterminal_session_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let list = state.terminal.list_sessions().await;
    match list.into_iter().find(|s| s.get("id").and_then(|v| v.as_str()) == Some(key.as_str())) {
        Some(s) => json_resp(json!({"ret": 0, "session": s})),
        None => fail("session not found"),
    }
}
pub async fn webterminal_session_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let closed = state.terminal.close_session(&key).await;
    json_resp(json!({"ret": 0, "closed": closed}))
}
pub async fn webterminal_shells() -> Response {
    let candidates = [("Bash", "/bin/bash"), ("Sh", "/bin/sh"), ("Zsh", "/bin/zsh"), ("Fish", "/usr/bin/fish"), ("Ash", "/bin/ash")];
    let shells: Vec<Value> = candidates
        .iter()
        .filter(|(_, p)| std::path::Path::new(p).exists())
        .map(|(n, p)| json!({"name": n, "path": p, "platform": "unix"}))
        .collect();
    json_resp(json!({"ret": 0, "platform": "linux", "shells": shells}))
}
pub async fn webterminal_splitlayout(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let layout = b.get("layout").cloned().unwrap_or(b);
        let res = state.config.update(move |root| {
            if let Some(o) = root.pointer_mut("/webterminal").and_then(|v| v.as_object_mut()) {
                o.insert("splitlayout".into(), layout);
            }
            Ok(())
        }).await;
        return match res { Ok(_) => json_resp(json!({"ret": 0})), Err(e) => fail(format!("{e:#}")) };
    }
    let cfg = state.config.snapshot();
    let layout = cfg.value.pointer("/webterminal/splitlayout").cloned().unwrap_or(json!(null));
    json_resp(json!({"ret": 0, "exists": !layout.is_null(), "layout": layout}))
}
pub async fn webterminal_sftp(Path(key): Path<String>) -> Response {
    json_resp(json!({"ret": 0, "key": key, "files": [], "list": []}))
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
    let list = list_section(&state, "wol", "devices").await;
    let groups = list_section(&state, "wol", "groups").await;
    json_resp(json!({
        "ret": 0,
        "list": if list.is_empty() { json!(null) } else { json!(list) },
        "devices": list,
        "groups": groups,
        "groupRevision": 0,
        "lastLogs": null,
        "logsError": "",
        "logsPartial": false
    }))
}
pub async fn wol_devices_lite(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "wol", "devices").await;
    json_resp(json!({"ret": 0, "list": list}))
}
pub async fn wol_device_get(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").or_else(|| q(&uri, "Key")).unwrap_or_default();
    let cfg = state.config.snapshot();
    match find_section_item(&cfg, "wol", "devices", &key) {
        Some(item) => json_resp(json!({"ret": 0, "device": item, "item": item})),
        None => fail("device not found"),
    }
}
pub async fn wol_device_upsert(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let b = parse_body(&body);
    let path_key = b.get("Key").and_then(|v| v.as_str()).map(|s| s.to_string()).or_else(|| q(&uri, "key"));
    upsert_section(state, "wol", "devices", path_key, body, "wol").await
}
pub async fn wol_device_delete(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "wol", "devices", None, &uri, &body, "wol").await
}
fn mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = mac.split(|c| c == ':' || c == '-' || c == '.').filter(|s| !s.is_empty()).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}
fn magic_packet(mac: [u8; 6]) -> Vec<u8> {
    let mut p = vec![0xffu8; 6];
    for _ in 0..16 {
        p.extend_from_slice(&mac);
    }
    p
}
pub async fn wol_wakeup(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let b = parse_body(&body);
    let cfg = state.config.snapshot();
    let key = b.get("Key").or_else(|| b.get("key")).and_then(|v| v.as_str()).map(|s| s.to_string()).or_else(|| q(&uri, "key")).unwrap_or_default();
    let device = find_section_item(&cfg, "wol", "devices", &key).unwrap_or_else(|| b.clone());
    let mac = ["Mac", "MAC", "MacAddress", "MACAddress", "mac"].iter().find_map(|k| device.get(*k).and_then(|v| v.as_str())).unwrap_or("");
    let Some(mb) = mac_bytes(mac) else {
        return fail("invalid MAC address");
    };
    let packet = magic_packet(mb);
    let port = device.get("Port").and_then(|v| v.as_u64()).unwrap_or(9) as u16;
    let broadcast = ["Broadcast", "BroadcastIP", "BroadcastAddr"].iter().find_map(|k| device.get(*k).and_then(|v| v.as_str())).unwrap_or("255.255.255.255");
    match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
        Ok(sock) => {
            let _ = sock.set_broadcast(true);
            let addr = format!("{broadcast}:{port}");
            match sock.send_to(&packet, &addr).await {
                Ok(_) => {
                    state.logs.info("wol", format!("sent magic packet to {mac} via {addr}"));
                    json_resp(json!({"ret": 0, "msg": "magic packet sent", "key": key, "mac": mac}))
                }
                Err(e) => fail(format!("send failed: {e}")),
            }
        }
        Err(e) => fail(format!("socket failed: {e}")),
    }
}
pub async fn wol_shutdown() -> Response {
    json_resp(json!({"ret": 1, "msg": "shutdown requires SSH connection configuration"}))
}
pub async fn wol_groups(State(state): State<Arc<AppState>>) -> Response {
    let groups = list_section(&state, "wol", "groups").await;
    json_resp(json!({"ret": 0, "list": groups, "groups": groups}))
}
pub async fn wol_management(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let groups = cfg.value.pointer("/wol/groups").cloned().unwrap_or_else(|| json!([]));
    json_resp(json!({
        "ret": 0,
        "connections": null,
        "groupRevision": 0,
        "groups": groups,
        "references": {},
        "webTerminalAvailable": true,
        "webTerminalConnections": []
    }))
}
pub async fn wol_service(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let conf = b.get("configure").cloned().unwrap_or(b);
        return save_section_field(state, "wol", "service", conf).await;
    }
    let cfg = state.config.snapshot();
    let mut conf = cfg.value.pointer("/wol/service").cloned().unwrap_or_else(|| json!({}));
    if let Some(o) = conf.as_object_mut() {
        o.entry("Server").or_insert_with(|| json!({"Enable": false, "Token": "666666"}));
    }
    json_resp(json!({"ret": 0, "configure": conf, "ClientState": "", "ClientStateMsg": ""}))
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
        "volumes": []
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
    }
    c
}

pub async fn docker_config(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let conf = b.get("config").cloned().unwrap_or(b);
        let res = state.config.update(move |root| {
            if let Some(o) = root.pointer_mut("/docker").and_then(|v| v.as_object_mut()) {
                o.insert("config".into(), conf);
            }
            Ok(())
        }).await;
        return match res { Ok(_) => json_resp(json!({"ret": 0})), Err(e) => fail(format!("{e:#}")) };
    }
    let cfg = state.config.snapshot();
    let conf = cfg.value.pointer("/docker/config").cloned().unwrap_or_else(|| json!({"socket": "/var/run/docker.sock"}));
    json_resp(json!({"ret": 0, "config": conf, "socket": docker_socket(&state), "available": true}))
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
    let total = cont_arr.len();
    let img_count = images.as_array().map(|a| a.len()).unwrap_or(0);
    let net_count = networks.as_array().map(|a| a.len()).unwrap_or(0);
    let vol_count = volumes.get("Volumes").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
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
pub async fn docker_containers(State(state): State<Arc<AppState>>) -> Response {
    match docker_http(&state, Method::GET, "/containers/json?all=1", None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => {
            let list: Vec<Value> = v.as_array().cloned().unwrap_or_default().into_iter().map(docker_container_view).collect();
            json_resp(json!({"ret": 0, "available": true, "connected": true, "containers": list, "list": list}))
        }
        Err(e) => json_resp(docker_unavailable_with(e)),
    }
}
pub async fn docker_stats_cached(State(state): State<Arc<AppState>>) -> Response {
    match docker_http(&state, Method::GET, "/containers/json?all=1", None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => {
            let list: Vec<Value> = v.as_array().cloned().unwrap_or_default().into_iter().map(docker_container_view).collect();
            json_resp(json!({"ret": 0, "available": true, "stats": {}, "list": list, "containers": list}))
        }
        Err(e) => json_resp(docker_unavailable_with(e)),
    }
}
pub async fn docker_container_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let path = format!("/containers/{}/json", docker_enc(&key));
    match docker_http(&state, Method::GET, &path, None).await.and_then(|(s, b)| docker_json_body(s, &b)) {
        Ok(v) => json_resp(json!({"ret": 0, "available": true, "container": v, "info": v})),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "key": key})),
    }
}
pub async fn docker_container_action(State(state): State<Arc<AppState>>, Path((key, action)): Path<(String, String)>, method: Method) -> Response {
    let id = docker_enc(&key);
    let act = action.to_ascii_lowercase();
    let result: Result<Value, String> = match act.as_str() {
        "logs" | "log" => {
            let path = format!("/containers/{id}/logs?stdout=1&stderr=1&tail=300&timestamps=1");
            match docker_http(&state, Method::GET, &path, None).await {
                Ok((status, bytes)) if status < 400 => {
                    let logs = docker_decode_logs(&bytes);
                    Ok(json!({"ret": 0, "logs": logs, "text": logs}))
                }
                Ok((status, bytes)) => Err(format!("docker logs HTTP {status}: {}", String::from_utf8_lossy(&bytes))),
                Err(e) => Err(e),
            }
        }
        "start" | "stop" | "restart" | "kill" | "pause" | "unpause" => {
            let path = format!("/containers/{id}/{act}");
            match docker_http(&state, Method::POST, &path, Some(json!({}))).await {
                Ok((status, bytes)) if (200..300).contains(&status) || status == 304 => Ok(json!({"ret": 0, "action": act, "status": status})),
                Ok((status, bytes)) => Err(format!("docker {act} HTTP {status}: {}", String::from_utf8_lossy(&bytes))),
                Err(e) => Err(e),
            }
        }
        "remove" | "delete" | "rm" => {
            let path = format!("/containers/{id}?force=true");
            match docker_http(&state, Method::DELETE, &path, None).await {
                Ok((status, bytes)) if (200..300).contains(&status) => Ok(json!({"ret": 0, "action": "remove", "status": status})),
                Ok((status, bytes)) => Err(format!("docker remove HTTP {status}: {}", String::from_utf8_lossy(&bytes))),
                Err(e) => Err(e),
            }
        }
        "inspect" => {
            let path = format!("/containers/{id}/json");
            docker_http(&state, Method::GET, &path, None).await.and_then(|(s, b)| docker_json_body(s, &b)).map(|v| json!({"ret": 0, "container": v, "info": v}))
        }
        _ => Err(format!("unsupported docker action: {action} (method {method})")),
    };
    match result {
        Ok(v) => json_resp(v),
        Err(e) => json_resp(json!({"ret": 1, "msg": e, "action": act, "key": key})),
    }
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
    let list = list_section(&state, "docker", "groups").await;
    json_resp(json!({"ret": 0, "list": list, "groups": list, "counts": {}}))
}
pub async fn docker_labels(State(state): State<Arc<AppState>>) -> Response {
    let list = list_section(&state, "docker", "labels").await;
    json_resp(json!({"ret": 0, "list": list, "labels": list}))
}
pub async fn docker_registry_mirrors(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let mirrors = b.get("mirrors").or_else(|| b.get("registryMirrors")).cloned().unwrap_or(b);
        return save_section_field(state, "docker", "registryMirrors", mirrors).await;
    }
    let cfg = state.config.snapshot();
    let mirrors = cfg.value.pointer("/docker/registryMirrors").cloned().unwrap_or_else(|| json!([]));
    json_resp(json!({"ret": 0, "mirrors": mirrors, "registryMirrors": mirrors}))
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
pub async fn docker_compose_projects() -> Response {
    json_resp(json!({"ret": 0, "list": [], "projects": []}))
}
pub async fn docker_compose_action(Path(action): Path<String>) -> Response {
    json_resp(json!({"ret": 1, "msg": format!("docker compose unavailable: {action}")}))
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


pub async fn portforward_create(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    upsert_section(state, "portforward", "list", None, body, "portforward").await
}
pub async fn portforward_delete_body(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "portforward", "list", None, &uri, &body, "portforward").await
}
pub async fn stun_create(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    upsert_section(state, "stun", "list", None, body, "stun").await
}
pub async fn stun_delete_body(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    delete_section(state, "stun", "list", None, &uri, &body, "stun").await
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
pub async fn wol_groups_save(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let b = parse_body(&body);
    if uri.path().contains("collapsed") && b.get("groups").is_none() {
        let key = b.get("key").or_else(|| b.get("Key")).or_else(|| b.get("groupKey")).or_else(|| b.get("group")).and_then(|v| v.as_str()).map(|s| s.to_string()).unwrap_or_default();
        let collapsed = b.get("collapsed").or_else(|| b.get("Collapsed")).and_then(|v| v.as_bool()).unwrap_or(true);
        let res = state.config.update(move |root| {
            if let Some(arr) = root.pointer_mut("/wol/groups").and_then(|v| v.as_array_mut()) {
                for g in arr.iter_mut() {
                    if g.get("Key").and_then(|v| v.as_str()) == Some(key.as_str()) {
                        if let Some(o) = g.as_object_mut() { o.insert("Collapsed".into(), json!(collapsed)); }
                    }
                }
            }
            Ok(())
        }).await;
        return match res { Ok(_) => json_resp(json!({"ret": 0})), Err(e) => fail(format!("{e:#}")) };
    }
    let groups = b.get("groups").cloned().unwrap_or_else(|| if b.is_array() { b.clone() } else { json!([]) });
    let res = state.config.update(move |root| {
        if let Some(o) = root.get_mut("wol").and_then(|v| v.as_object_mut()) {
            o.insert("groups".into(), groups);
        }
        Ok(())
    }).await;
    match res { Ok(_) => json_resp(json!({"ret": 0})), Err(e) => fail(format!("{e:#}")) }
}

pub async fn wol_layout_save(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let res = state.config.update(move |root| {
        if let Some(o) = root.get_mut("wol").and_then(|v| v.as_object_mut()) {
            o.insert("layout".into(), b);
        }
        Ok(())
    }).await;
    match res { Ok(_) => json_resp(json!({"ret": 0})), Err(e) => fail(format!("{e:#}")) }
}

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
