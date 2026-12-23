use super::q;
use crate::ddns::{
    default_ipv6_interface, first_command_ip, inspect_router, query_ip_source, router_catalog,
    router_validate_connection, select_local_ipv6_address, valid_ip_source_string, webhook_do,
    webhook_test_vars,
};
use crate::state::AppState;
use crate::util::fail;
use axum::extract::{Path, State};
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use serde_json::{json, Value};
use std::sync::Arc;

fn resp(v: Value) -> Response {
    Json(v).into_response()
}
fn resp_status(status: u16, v: Value) -> Response {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    (code, Json(v)).into_response()
}
fn parse_json_bytes(body: &Bytes) -> Result<Value, String> {
    if body.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice::<Value>(body).map_err(|e| e.to_string())
}
fn get_ci<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    let obj = v.as_object()?;
    if let Some(x) = obj.get(key) { return Some(x); }
    obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, x)| x)
}
fn str_ci(v: &Value, key: &str) -> String {
    get_ci(v, key).and_then(|x| x.as_str()).unwrap_or("").to_string()
}
fn bool_ci(v: &Value, key: &str) -> bool {
    get_ci(v, key).and_then(|x| x.as_bool()).unwrap_or(false)
}
fn int_ci(v: &Value, key: &str) -> i64 {
    match get_ci(v, key) {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}
fn parse_query_bool(v: Option<String>) -> bool {
    matches!(v.unwrap_or_default().trim().to_ascii_lowercase().as_str(), "true" | "1" | "t")
}
fn parse_query_i64(v: Option<String>, def: i64) -> i64 {
    match v {
        Some(s) if !s.trim().is_empty() => s.trim().parse::<i64>().unwrap_or(def),
        _ => def,
    }
}
fn parse_keys_body(body: &Bytes) -> Result<Vec<String>, String> {
    let v: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    match v {
        Value::Array(a) => {
            let mut out = Vec::new();
            for x in a {
                match x {
                    Value::String(s) => out.push(s),
                    _ => return Err("json: cannot unmarshal non-string into Go value of type string".into()),
                }
            }
            Ok(out)
        }
        Value::Object(_) => Err("json: cannot unmarshal object into Go value of type []string".into()),
        Value::String(_) => Err("json: cannot unmarshal string into Go value of type []string".into()),
        Value::Number(_) => Err("json: cannot unmarshal number into Go value of type []string".into()),
        Value::Bool(_) => Err("json: cannot unmarshal bool into Go value of type []string".into()),
        Value::Null => Ok(Vec::new()),
    }
}

pub async fn tasklist(State(state): State<Arc<AppState>>) -> Response {
    resp(state.ddns.task_list_json())
}

// Pure-Rust WASM console compatibility: its overview and DDNS pages still read
// the task list via GET /ddns (before the official /ddnstasklist migration) and
// expect the legacy "list" field. Official clients use /ddnstasklist.
pub async fn legacy_get_tasks(State(state): State<Arc<AppState>>) -> Response {
    let mut v = state.ddns.task_list_json();
    if let Some(o) = v.as_object_mut() {
        let data = o.get("data").cloned().unwrap_or(Value::Null);
        o.insert("list".into(), data);
    }
    resp(v)
}

pub async fn configure_get(State(state): State<Arc<AppState>>) -> Response {
    resp(state.ddns.config_json())
}

pub async fn configure_put(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let text = String::from_utf8_lossy(&body);
    let cfg = if text.trim().is_empty() {
        Value::Null
    } else {
        let v: Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => return resp(json!({"msg": e.to_string(), "ret": 1})),
        };
        if !v.is_object() {
            return resp(json!({"msg": "json: cannot unmarshal into Go value of type main.ddnsConfigure", "ret": 1}));
        }
        if let Some(w) = v.get("ddnsconfigure") {
            if w.is_object() { w.clone() } else { v.clone() }
        } else {
            v
        }
    };
    state.ddns.put_configure(&cfg);
    resp(json!({"ret": 0}))
}

pub async fn add(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let input = match parse_json_bytes(&body) {
        Ok(v) => v,
        Err(e) => return resp(json!({"msg": e, "ret": 1})),
    };
    match state.ddns.add_task(&input) {
        Ok(key) => resp(json!({"msg": "", "ret": 0, "taskKey": key, "warning": ""})),
        Err(e) => resp(json!({"msg": e, "ret": 2})),
    }
}

pub async fn legacy_add(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let input = match parse_json_bytes(&body) {
        Ok(v) => v,
        Err(e) => return resp(json!({"msg": e, "ret": 1})),
    };
    match state.ddns.add_task_legacy(&input) {
        Ok(key) => resp(json!({"msg": "", "ret": 0, "taskKey": key, "TaskKey": key, "warning": ""})),
        Err(e) => resp(json!({"msg": e, "ret": 2})),
    }
}

pub async fn alter(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let key = q(&uri, "key").unwrap_or_default();
    if key.is_empty() || state.ddns.query_task(&key).is_none() {
        return resp(json!({"msg": "DDNS task not found", "ret": 1}));
    }
    let input = match parse_json_bytes(&body) {
        Ok(v) => v,
        Err(e) => return resp(json!({"msg": e, "ret": 1})),
    };
    match state.ddns.update_task(&key, &input) {
        Ok(()) => resp(json!({"msg": "", "ret": 0, "warning": ""})),
        Err(e) => resp(json!({"msg": e, "ret": 2})),
    }
}

pub async fn legacy_task(State(state): State<Arc<AppState>>, method: Method, uri: Uri, body: Bytes) -> Response {
    if method == Method::POST {
        return legacy_add(State(state), body).await;
    }
    if method == Method::PUT {
        return legacy_alter(State(state), uri, body).await;
    }
    (StatusCode::NOT_FOUND, "Are you ok？\n").into_response()
}

pub async fn legacy_alter(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let input = match parse_json_bytes(&body) {
        Ok(v) => v,
        Err(e) => return resp(json!({"msg": e, "ret": 1})),
    };
    let key = q(&uri, "key").or_else(|| get_ci(&input, "TaskKey").and_then(|v| v.as_str()).map(|s| s.to_string())).unwrap_or_default();
    if key.is_empty() || state.ddns.query_task(&key).is_none() {
        return resp(json!({"msg": "DDNS task not found", "ret": 1}));
    }
    match state.ddns.update_task(&key, &input) {
        Ok(()) => resp(json!({"msg": "", "ret": 0, "warning": ""})),
        Err(e) => resp(json!({"msg": e, "ret": 2})),
    }
}

pub async fn delete_task(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").unwrap_or_default();
    if key.is_empty() || !state.ddns.delete_task(&key) {
        return resp(json!({"msg": {}, "ret": 1}));
    }
    resp(json!({"msg": "", "ret": 0}))
}

pub async fn delete_task_path(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    if !state.ddns.delete_task(&key) {
        return resp(json!({"msg": {}, "ret": 1}));
    }
    resp(json!({"msg": "", "ret": 0}))
}

pub async fn enable(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").unwrap_or_default();
    let enable = parse_query_bool(q(&uri, "enable"));
    match state.ddns.set_enabled(&key, enable) {
        Ok(()) => resp(json!({"msg": "", "ret": 0, "warning": ""})),
        Err(e) => resp(json!({"msg": format!("开关DDNS任务出错:{e}"), "ret": 1})),
    }
}

pub async fn expanded(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").unwrap_or_default();
    let exp = parse_query_bool(q(&uri, "expanded"));
    match state.ddns.set_expanded(&key, exp, false) {
        Ok(()) => resp(json!({"msg": "", "ret": 0})),
        Err(e) => resp(json!({"msg": e, "ret": 1})),
    }
}

pub async fn ipsection_expanded(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").unwrap_or_default();
    let exp = parse_query_bool(q(&uri, "expanded"));
    match state.ddns.set_expanded(&key, exp, true) {
        Ok(()) => resp(json!({"msg": "", "ret": 0})),
        Err(e) => resp(json!({"msg": e, "ret": 1})),
    }
}

pub async fn query_task(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    if key.is_empty() {
        return (StatusCode::NOT_FOUND, "Are you ok？\n").into_response();
    }
    match state.ddns.query_task(&key) {
        Some(task) => resp(json!({"ret": 0, "task": task})),
        None => resp(json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 11})),
    }
}

pub async fn manual_sync(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    match state.ddns.manual_sync(&key) {
        Ok(()) => resp(json!({"ret": 0})),
        Err((msg, ret)) => resp(json!({"msg": msg, "ret": ret})),
    }
}

pub async fn manual_sync_legacy(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    resp(state.ddns.manual_sync_legacy(&key).await)
}

pub async fn record_option(State(state): State<Arc<AppState>>, Path((task, rec, op)): Path<(String, String, String)>) -> Response {
    match state.ddns.record_option(&task, &rec, &op) {
        Ok(()) => resp(json!({"ret": 0})),
        Err((msg, ret)) => resp(json!({"msg": msg, "ret": ret})),
    }
}

pub async fn delete_record(State(state): State<Arc<AppState>>, Path((task, rec)): Path<(String, String)>, body: Bytes) -> Response {
    let empty_body = String::from_utf8_lossy(&body).trim().is_empty();
    let mut delete_from_provider = false;
    if !empty_body {
        if let Ok(v) = serde_json::from_slice::<Value>(&body) {
            delete_from_provider = bool_ci(&v, "deleteFromProvider");
        }
    }
    let (status, v) = state.ddns.delete_record(&task, &rec, delete_from_provider, empty_body);
    resp_status(status, v)
}

pub async fn task_order(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let keys = match parse_keys_body(&body) {
        Ok(k) => k,
        Err(e) => return resp_status(400, json!({"msg": e, "ret": 1})),
    };
    match state.ddns.task_order(keys) {
        Ok(()) => resp(json!({"ret": 0})),
        Err((msg, ret)) => resp(json!({"msg": msg, "ret": ret})),
    }
}

pub async fn record_order(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let keys = match parse_keys_body(&body) {
        Ok(k) => k,
        Err(e) => return resp_status(400, json!({"msg": e, "ret": 22})),
    };
    match state.ddns.record_order(&key, keys) {
        Ok(()) => resp(json!({"ret": 0})),
        Err((msg, ret)) => resp(json!({"msg": msg, "ret": ret})),
    }
}

pub async fn logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let page = parse_query_i64(q(&uri, "page"), 0);
    let mut page_size = parse_query_i64(q(&uri, "pageSize"), 10);
    if page_size <= 0 { page_size = 10; }
    resp(state.ddns.logs_json(page, page_size))
}

pub async fn last_logs(State(state): State<Arc<AppState>>) -> Response {
    resp(state.ddns.last_logs_json())
}

pub async fn credentials(State(state): State<Arc<AppState>>) -> Response {
    resp(state.ddns.credentials_json())
}

pub async fn odhcpd_clients(State(state): State<Arc<AppState>>) -> Response {
    resp(state.ddns.odhcpd_json())
}

pub async fn webhook_test(State(_state): State<Arc<AppState>>, body: Bytes) -> Response {
    let wc = if String::from_utf8_lossy(&body).trim().is_empty() {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(&body) {
            Ok(v) => v,
            Err(e) => return resp(json!({"Response": "", "msg": e.to_string(), "ret": 0})),
        }
    };
    let vars = webhook_test_vars();
    let res = webhook_do(&wc, &vars, 30).await;
    let msg = if res.err_msg.is_empty() { "Webhook接口调用成功".to_string() } else { res.err_msg };
    resp(json!({"Response": res.response, "msg": msg, "ret": 0}))
}

pub async fn get_ip_from_cmd_test(State(_state): State<Arc<AppState>>, uri: Uri) -> Response {
    let iptype = q(&uri, "iptype").unwrap_or_default();
    let command = q(&uri, "command").unwrap_or_default();
    let family = match iptype.as_str() {
        "IPv4" => 4,
        "IPv6" => 6,
        _ => return resp(json!({"msg": "runcommand error:IP类型有误", "ret": 1})),
    };
    let fut = async move {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.arg("-c").arg(&command);
        cmd.kill_on_drop(true);
        let out = cmd.output().await.map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("exit status {}", out.status.code().unwrap_or(-1)));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    match tokio::time::timeout(std::time::Duration::from_secs(15), fut).await {
        Ok(Ok(out)) => {
            let ip = first_command_ip(&out, family);
            resp(json!({"output": ip, "ret": 0}))
        }
        Ok(Err(e)) => resp(json!({"msg": format!("runcommand error:{e}"), "ret": 1})),
        Err(_) => resp(json!({"msg": "runcommand error:context deadline exceeded", "ret": 1})),
    }
}

pub async fn ip_source_defaults(State(_state): State<Arc<AppState>>) -> Response {
    resp(json!({"data": {"ipv6Interface": default_ipv6_interface()}, "ret": 0}))
}

pub async fn ip_source_test(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let req = match serde_json::from_slice::<Value>(&body) {
        Ok(v) => v,
        Err(_) => return resp_status(400, json!({"msg": "IPSourceInvalidConfig", "ret": 1})),
    };
    let family = int_ci(&req, "family") as i32;
    let sources: Vec<String> = match get_ci(&req, "sources").and_then(|v| v.as_array()) {
        Some(a) => a.iter().map(|v| v.as_str().unwrap_or("").to_string()).collect(),
        None => Vec::new(),
    };
    if (family != 4 && family != 6) || sources.is_empty() || sources.iter().any(|s| !valid_ip_source_string(s)) {
        return resp_status(400, json!({"msg": "IPSourceInvalidConfig", "ret": 1}));
    }
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let synthetic = json!({"TaskName": "IP source preview", "HttpClientTimeout": 15, "InsecureSkipVerify": false, "DNS": {}});
    let fam_label = if family == 6 { "IPv6" } else { "IPv4" };
    let mut errs = String::new();
    for src in &sources {
        let trimmed = src.trim();
        match query_ip_source(&client, &synthetic, family, "url", trimmed).await {
            Ok(ip) if !ip.is_empty() => return resp(json!({"ip": ip, "ret": 0})),
            Ok(_) => {
                errs.push_str(&format!("[IP source preview][Interface_access_failed [{trimmed}][Failed_to_obtain_IP_from_interface [{trimmed}][{fam_label}][]\n]\n"));
            }
            Err(e) => {
                errs.push_str(&format!("[IP source preview][Interface_access_failed [{trimmed}][{e}\n]\n"));
            }
        }
    }
    errs.push_str(&format!("All_interfaces_querying_the_public_network_failed [{fam_label}][IP source preview]"));
    state.ddns.add_log(&format!("所有 {fam_label} 公网 IP 查询接口均失败，任务：IP source preview"), "warn");
    resp(json!({"msg": errs, "ret": 1}))
}

pub async fn ipv6_selection_test(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let text = String::from_utf8_lossy(&body);
    let req = if text.trim().is_empty() {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(&body) {
            Ok(v) => v,
            Err(_) => return resp(json!({"msg": "invalid IPv6 selection options", "ret": 1})),
        }
    };
    let task_key = str_ci(&req, "taskKey");
    if !task_key.is_empty() && state.ddns.query_task(&task_key).is_none() {
        return resp(json!({"msg": "找不到指定的 DDNS 任务。", "ret": 1}));
    }
    let current_ip = str_ci(&req, "currentIP");
    let res = select_local_ipv6_address(&req, &current_ip);
    let data = json!({
        "ip": res.get("ip").cloned().unwrap_or(json!("")),
        "addresses": res.get("addresses").cloned().unwrap_or(json!([])),
    });
    let ip = res.get("ip").and_then(|v| v.as_str()).unwrap_or("");
    if ip.is_empty() {
        let msg = res.get("msg").and_then(|v| v.as_str()).or_else(|| res.get("err").and_then(|v| v.as_str())).unwrap_or("没有符合筛选条件且处于首选状态的公网 IPv6 地址。");
        return resp(json!({"data": data, "msg": msg, "ret": 1}));
    }
    resp(json!({"data": data, "ret": 0}))
}

pub async fn router_providers(State(_state): State<Arc<AppState>>) -> Response {
    resp(json!({"data": router_catalog(), "ret": 0}))
}

pub async fn router_test(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let req = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => return resp_status(400, json!({"msg": "RouterInvalidConfig", "ret": 1})),
    };
    let source = match get_ci(&req, "source").filter(|v| v.is_object()) {
        Some(v) => v.clone(),
        None => return resp_status(400, json!({"msg": "RouterInvalidConfig", "ret": 1})),
    };
    let task_key = str_ci(&req, "taskKey");
    if !task_key.is_empty() && state.ddns.query_task(&task_key).is_none() {
        return resp(json!({"msg": "DDNS task not found", "ret": 1}));
    }
    let family = int_ci(&req, "family") as i32;
    if family != 4 && family != 6 {
        return resp_status(400, json!({"msg": "RouterInvalidConfig", "ret": 1}));
    }
    let conn = get_ci(&source, "connection").cloned().unwrap_or_else(|| json!({}));
    if let Err(e) = router_validate_connection(&conn, family) {
        return resp(json!({"msg": e, "ret": 1}));
    }
    match inspect_router(&conn).await {
        Ok(data) => resp(json!({"data": data, "msg": "", "ret": 0})),
        Err(e) => resp(json!({"msg": e, "ret": 1})),
    }
}

pub async fn router_ssh_host_key(State(_state): State<Arc<AppState>>, body: Bytes) -> Response {
    let conn = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => return resp_status(400, json!({"msg": "RouterInvalidConfig", "ret": 1})),
    };
    let provider = str_ci(&conn, "provider");
    let protocol = str_ci(&conn, "protocol");
    let endpoint = str_ci(&conn, "endpoint");
    let valid_provider = router_catalog().as_array().map(|a| a.iter().any(|p| p.get("id").and_then(|v| v.as_str()) == Some(provider.as_str()))).unwrap_or(false);
    if provider.is_empty() || protocol != "ssh" || endpoint.is_empty() || !valid_provider {
        return resp_status(400, json!({"msg": "RouterInvalidConfig", "ret": 1}));
    }
    resp(json!({"msg": "RouterUnavailable", "ret": 1}))
}

pub async fn not_found() -> Response {
    fail("not found")
}
