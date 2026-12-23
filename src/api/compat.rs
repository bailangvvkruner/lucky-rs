//! Compatibility endpoints present in restored-go/official but missing from
//! the original Rust router: legacy aliases, status history config, IP
//! allowlist, update task endpoints, NAT detect WebSocket, global variables
//! catalog and service log helpers.
use crate::api::parse_body;
use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{header, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub async fn execgc() -> Response {
    #[cfg(target_env = "gnu")]
    unsafe {
        libc::malloc_trim(0);
    }
    Json(json!({"ret": 0})).into_response()
}

pub async fn global_variables_catalog() -> Response {
    let raw = include_str!("../../restored-go/data/global_variables_catalog.json");
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CONTENT_LENGTH, raw.len().to_string())
        .body(axum::body::Body::from(raw.to_string()))
        .unwrap()
}

pub async fn v2l(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let expected = state
        .config
        .snapshot()
        .value
        .pointer("/base/Keys/V2L")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    for k in ["key", "Key", "license", "License", "v2l"] {
        if let Some(v) = b.get(k).and_then(|x| x.as_str()) {
            if !v.is_empty() && !expected.is_empty() && v == expected {
                return Json(json!({"ret": 0})).into_response();
            }
        }
    }
    Json(json!({"ret": 2})).into_response()
}

pub async fn modules_more_features(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let Some(v) = b.get("hideMoreFeatures") else {
        return Json(json!({"msg": "无效请求", "ret": 1})).into_response();
    };
    let Some(flag) = v.as_bool() else {
        return Json(json!({"msg": "无效请求", "ret": 1})).into_response();
    };
    let res = state
        .config
        .update(move |root| {
            if let Some(o) = root.as_object_mut() {
                let base = o.entry("base".to_string()).or_insert_with(|| json!({}));
                if let Some(bo) = base.as_object_mut() {
                    bo.insert("hideMoreFeatures".into(), json!(flag));
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"hideMoreFeatures": flag, "ret": 0})).into_response(),
        Err(e) => Json(json!({"msg": format!("{e:#}"), "ret": 1})).into_response(),
    }
}

fn ip_allowlist_path(state: &Arc<AppState>) -> std::path::PathBuf {
    state.data_dir.join("ip-allowlist.txt")
}

fn parse_ip_allowlist(content: &str) -> Result<(Vec<String>, usize), usize> {
    let mut ips = Vec::new();
    for (i, raw) in content.replace("\r\n", "\n").split('\n').enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains('/') || line.parse::<std::net::IpAddr>().is_err() {
            return Err(i + 1);
        }
        ips.push(line.to_string());
    }
    Ok((ips, 0))
}

fn ip_allowlist_info(state: &Arc<AppState>, content: &str, exists: bool) -> Value {
    let (ips, _) = parse_ip_allowlist(content).unwrap_or((Vec::new(), 0));
    let active = content
        .split('\n')
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .count();
    let sum = Sha256::digest(content.as_bytes());
    json!({
        "file": {
            "path": ip_allowlist_path(state).display().to_string(),
            "content": content,
            "revision": hex::encode(sum),
            "exists": exists,
            "activeCount": active,
            "applied": true,
        },
        "ret": 0
    })
}

pub async fn ip_allowlist_list(State(state): State<Arc<AppState>>) -> Response {
    let path = ip_allowlist_path(&state);
    let raw = tokio::fs::read(&path).await.unwrap_or_default();
    let content = String::from_utf8_lossy(&raw).to_string();
    let (ips, _) = parse_ip_allowlist(&content).unwrap_or((Vec::new(), 0));
    Json(json!({"ips": ips, "path": path.display().to_string(), "ret": 0})).into_response()
}

pub async fn ip_allowlist_file(State(state): State<Arc<AppState>>, method: Method, body: Bytes) -> Response {
    let path = ip_allowlist_path(&state);
    if method == Method::GET {
        let raw = tokio::fs::read(&path).await;
        let content = match raw {
            Ok(b) => String::from_utf8_lossy(&b).to_string(),
            Err(_) => String::new(),
        };
        return Json(ip_allowlist_info(&state, &content, true)).into_response();
    }
    if method != Method::PUT {
        return Json(json!({"code": "method_not_allowed", "ret": 1})).into_response();
    }
    let b = parse_body(&body);
    let Some(content) = b.get("content").and_then(|v| v.as_str()) else {
        return Json(json!({"code": "invalid_request", "ret": 1})).into_response();
    };
    let Some(revision) = b.get("revision").and_then(|v| v.as_str()) else {
        return Json(json!({"code": "invalid_request", "ret": 1})).into_response();
    };
    if revision.is_empty() {
        return Json(json!({"code": "invalid_request", "ret": 1})).into_response();
    }
    let current = tokio::fs::read(&path).await.unwrap_or_default();
    let current_rev = hex::encode(Sha256::digest(&current));
    if current_rev != revision {
        return Json(json!({"code": "file_changed", "ret": 1})).into_response();
    }
    if content.len() > (1 << 20) {
        return Json(json!({"code": "file_too_large", "ret": 1})).into_response();
    }
    match parse_ip_allowlist(content) {
        Err(line) => Json(json!({"code": "invalid_address", "line": line, "ret": 1})).into_response(),
        Ok(_) => match tokio::fs::write(&path, content.as_bytes()).await {
            Ok(_) => Json(ip_allowlist_info(&state, content, true)).into_response(),
            Err(_) => Json(json!({"code": "write_failed", "ret": 1})).into_response(),
        },
    }
}

pub async fn status_history_config(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let mut b = parse_body(&body);
    if !b.is_object() {
        return (StatusCode::BAD_REQUEST, Json(json!({"msg": "invalid request", "ret": 1}))).into_response();
    }
    let get_alias = |body: &Value, names: &[&str]| -> Option<Value> {
        names.iter().find_map(|n| body.get(*n).cloned())
    };
    if let Some(v) = b.get("statusHistoryRetentionDays").cloned() {
        if b.get("retentionDays").is_none() { b["retentionDays"] = v; }
    }
    if let Some(v) = b.get("enableStatusHistory").cloned() {
        if b.get("enabled").is_none() { b["enabled"] = v; }
    }
    if let Some(v) = b.get("enableProcessHistory").cloned() {
        if b.get("processHistoryEnabled").is_none() { b["processHistoryEnabled"] = v; }
    }
    if let Some(v) = get_alias(&b, &["statusHistorySampleIntervalSeconds", "statusHistorySamplingIntervalSeconds", "statusHistorySampleInterval", "statusHistorySamplingInterval"]) {
        if b.get("sampleIntervalSeconds").is_none() { b["sampleIntervalSeconds"] = v; }
    }
    if let Some(v) = get_alias(&b, &["statusHistoryProcessSampleIntervalSeconds", "statusHistoryProcessSamplingIntervalSeconds", "statusHistoryProcessSampleInterval", "statusHistoryProcessSamplingInterval"]) {
        if b.get("processSampleIntervalSeconds").is_none() { b["processSampleIntervalSeconds"] = v; }
    }
    if let Some(v) = b.get("statusHistoryProcessRankLimit").cloned() {
        if b.get("processRankLimit").is_none() { b["processRankLimit"] = v; }
    }
    let int_keys = [
        ("retentionDays", "StatusHistoryRetentionDays", 1i64, 3650i64),
        ("sampleIntervalSeconds", "StatusHistorySampleIntervalSeconds", 1, 3600),
        ("processSampleIntervalSeconds", "StatusHistoryProcessSampleIntervalSeconds", 1, 3600),
        ("processRankLimit", "StatusHistoryProcessRankLimit", 1, 100),
        ("processCPUHistoryRetentionDays", "StatusHistoryProcessCPUHistoryRetentionDays", 1, 365),
        ("processMemoryHistoryRetentionDays", "StatusHistoryProcessMemoryHistoryRetentionDays", 1, 365),
    ];
    let bool_keys = [("enabled", "EnableStatusHistory"), ("processHistoryEnabled", "EnableStatusHistoryProcess")];
    let mut updates: Vec<(String, Value)> = Vec::new();
    for (src, dst, min, max) in int_keys {
        if let Some(v) = b.get(src) {
            let n = v.as_i64().or_else(|| v.as_u64().map(|x| x as i64)).or_else(|| v.as_f64().map(|x| x as i64));
            if let Some(n) = n {
                if n >= min && n <= max {
                    updates.push((dst.to_string(), json!(n)));
                }
            }
        }
    }
    for (src, dst) in bool_keys {
        if let Some(v) = b.get(src).and_then(|v| v.as_bool()) {
            updates.push((dst.to_string(), json!(v)));
        }
    }
    if !updates.is_empty() {
        let res = state
            .config
            .update(move |root| {
                if let Some(o) = root.as_object_mut() {
                    let base = o.entry("base".to_string()).or_insert_with(|| json!({}));
                    if let Some(bo) = base.as_object_mut() {
                        for (k, v) in updates {
                            bo.insert(k, v);
                        }
                    }
                }
                Ok(())
            })
            .await;
        if res.is_err() {
            return (StatusCode::BAD_REQUEST, Json(json!({"msg": "invalid history configuration", "ret": 1}))).into_response();
        }
    }
    let cfg = state.config.snapshot();
    let base = cfg.base();
    let enabled = base.get("EnableStatusHistory").and_then(|v| v.as_bool()).unwrap_or(false);
    let retention = base.get("StatusHistoryRetentionDays").and_then(|v| v.as_i64()).unwrap_or(30);
    let interval = base.get("StatusHistorySampleIntervalSeconds").and_then(|v| v.as_i64()).unwrap_or(60);
    let meta = json!({
        "enabled": enabled,
        "retentionDays": retention,
        "sampleIntervalSeconds": interval,
        "recordingStartedAt": 0,
        "lastSampleAt": 0,
        "lastSampleError": "",
        "earliestRecordAt": 0,
        "latestRecordAt": 0,
        "dbSizeBytes": 0,
        "processHistorySupported": true,
        "processHistoryEnabled": base.get("EnableStatusHistoryProcess").and_then(|v| v.as_bool()).unwrap_or(false),
        "processSampleIntervalSeconds": base.get("StatusHistoryProcessSampleIntervalSeconds").and_then(|v| v.as_i64()).unwrap_or(30),
        "processRankLimit": base.get("StatusHistoryProcessRankLimit").and_then(|v| v.as_i64()).unwrap_or(5),
        "processCPUHistoryRetentionDays": base.get("StatusHistoryProcessCPUHistoryRetentionDays").and_then(|v| v.as_i64()).unwrap_or(7),
        "processMemoryHistoryRetentionDays": base.get("StatusHistoryProcessMemoryHistoryRetentionDays").and_then(|v| v.as_i64()).unwrap_or(7),
        "processCPUEarliestRecordAt": 0,
        "processCPULatestRecordAt": 0,
        "processMemoryEarliestRecordAt": 0,
        "processMemoryLatestRecordAt": 0
    });
    Json(json!({"meta": meta, "ret": 0})).into_response()
}

pub(crate) fn legacy_percent(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.trim().trim_end_matches('%').parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

pub(crate) fn legacy_mem_bytes(v: Option<&Value>) -> Value {
    match v {
        Some(Value::Number(n)) => json!(n.as_u64().or_else(|| n.as_f64().map(|f| f as u64)).unwrap_or(0)),
        Some(Value::String(s)) => {
            let t = s.trim();
            let lower = t.to_ascii_lowercase();
            let (num, mul) = if let Some(x) = lower.strip_suffix("mb") {
                (x, 1024.0 * 1024.0)
            } else if let Some(x) = lower.strip_suffix("gb") {
                (x, 1024.0 * 1024.0 * 1024.0)
            } else if let Some(x) = lower.strip_suffix("kb") {
                (x, 1024.0)
            } else if let Some(x) = lower.strip_suffix('b') {
                (x, 1.0)
            } else {
                (lower.as_str(), 1.0)
            };
            json!((num.trim().parse::<f64>().unwrap_or(0.0) * mul) as u64)
        }
        _ => json!(0),
    }
}

pub(crate) fn legacy_status_sample(d: &Value, time: i64) -> Value {
    json!({
        "Time": time,
        "SystemCPUPercent": legacy_percent(d.get("usedCPU").or_else(|| d.get("cpuPercent")).or_else(|| d.get("systemCpuPercent"))),
        "ProcessCPUPercent": legacy_percent(d.get("currentProcessUsedCPU").or_else(|| d.get("processCpuPercent"))),
        "ProcessUsedMem": legacy_mem_bytes(d.get("processUsedMem").or_else(|| d.get("memoryBytes"))),
        "TotalMem": d.get("totleMem").or_else(|| d.get("totalMem")).cloned().unwrap_or(json!(0)),
        "UsedMem": d.get("usedMem").cloned().unwrap_or(json!(0)),
        "NetInTransfer": d.get("netin").or_else(|| d.get("NetInTransfer")).cloned().unwrap_or(json!(0)),
        "NetOutTransfer": d.get("netout").or_else(|| d.get("NetOutTransfer")).cloned().unwrap_or(json!(0)),
        "NetInSpeed": d.get("lastNetInSpeed").or_else(|| d.get("NetInSpeed")).cloned().unwrap_or(json!(0)),
        "NetOutSpeed": d.get("lastNetOutSpeed").or_else(|| d.get("NetOutSpeed")).cloned().unwrap_or(json!(0)),
    })
}

pub async fn status_history_legacy(State(state): State<Arc<AppState>>) -> Response {
    let hist = state.status_history.lock().clone();
    let mut data: Vec<Value> = Vec::new();
    for item in &hist {
        let t = item.get("time").and_then(|v| v.as_i64()).unwrap_or(0);
        let st = item.get("status").cloned().unwrap_or(json!({}));
        data.push(legacy_status_sample(&st, t));
    }
    if data.is_empty() {
        let s = state.status.status();
        let d = s.get("data").cloned().unwrap_or(json!({}));
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        data.push(legacy_status_sample(&d, now));
    }
    Json(json!({"data": data, "ret": 0})).into_response()
}

fn ipv4_list() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/class/net") else { return out };
    let mut names: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
    names.sort();
    for name in names {
        if name == "lo" { continue; }
        let flags = std::fs::read_to_string(format!("/sys/class/net/{name}/flags"))
            .ok()
            .and_then(|v| u32::from_str_radix(v.trim().trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
        if flags & 0x1 == 0 { continue; }
        for ip in crate::ddns::interface_ips(&name, false) {
            out.push(ip.to_string());
        }
    }
    out
}

pub async fn ipv4list() -> Response {
    Json(json!({"ipv4list": ipv4_list(), "ret": 0})).into_response()
}

pub async fn ftp_lastlogs(State(state): State<Arc<AppState>>) -> Response {
    let logs = state.ftp.log_entries();
    let last = logs.last().and_then(|e| serde_json::to_value(e).ok()).unwrap_or(Value::Null);
    Json(json!({"lastLogs": last, "ret": 0})).into_response()
}

pub async fn webdav_lastlogs(State(state): State<Arc<AppState>>) -> Response {
    Json(json!({"lastLogs": state.webdav.last_log(), "ret": 0})).into_response()
}

pub async fn firewall_unsupported() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "Are you ok？\n",
    )
        .into_response()
}

// ---------------- update task compatibility ----------------
struct UpdateState {
    task: Option<Value>,
    seq: u64,
}
static UPDATE_STATE: LazyLock<parking_lot::Mutex<UpdateState>> = LazyLock::new(|| {
    parking_lot::Mutex::new(UpdateState { task: None, seq: 1 })
});

fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

fn new_update_task_locked(kind: &str, target: &str, seq: &mut u64) -> Value {
    *seq += 1;
    json!({
        "id": crate::messagechannels::random_hex(12),
        "kind": kind,
        "url": target,
        "state": "pending",
        "phase": "queued",
        "error": "",
        "bytes": 0,
        "total": 0,
        "sequence": *seq,
        "createdAt": now_iso(),
        "updatedAt": now_iso(),
    })
}

fn multipart_filename(headers: &axum::http::HeaderMap, body: &[u8]) -> Option<String> {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !ct.to_ascii_lowercase().starts_with("multipart/form-data") {
        return None;
    }
    crate::storage::parse_multipart_file(ct, body).map(|(n, _)| n)
}

pub async fn update_upload(State(_state): State<Arc<AppState>>, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let Some(filename) = multipart_filename(&headers, &body) else {
        return Json(json!({
            "code": "upload_failed",
            "msg": "读取上传文件失败：request Content-Type isn't multipart/form-data",
            "ret": 1
        })).into_response();
    };
    let mut st = UPDATE_STATE.lock();
    let seq = st.seq;
    let mut task = new_update_task_locked("upload", &filename, &mut st.seq);
    task["filename"] = json!(filename);
    task["sequence"] = json!(seq + 1);
    st.task = Some(task.clone());
    Json(json!({"ret": 0, "task": task})).into_response()
}

pub async fn update_cancel() -> Response {
    let mut st = UPDATE_STATE.lock();
    if st.task.is_none() {
        return Json(json!({"code": "task_changed", "ret": 1})).into_response();
    }
    st.task = None;
    Json(json!({"ret": 0})).into_response()
}

pub async fn update_comfire(body: Bytes) -> Response {
    let b = parse_body(&body);
    let id = ["taskId", "id", "TaskID"].iter().find_map(|k| b.get(*k).and_then(|v| v.as_str())).unwrap_or("").to_string();
    let mut st = UPDATE_STATE.lock();
    let Some(task) = st.task.as_ref() else {
        return Json(json!({"code": "task_changed", "ret": 1})).into_response();
    };
    if !id.is_empty() && task.get("id").and_then(|v| v.as_str()).unwrap_or("") != id {
        return Json(json!({"code": "task_changed", "ret": 1})).into_response();
    }
    st.seq += 1;
    let seq = st.seq;
    if let Some(t) = st.task.as_mut() {
        t["phase"] = json!("confirmed");
        t["state"] = json!("restarting");
        t["updatedAt"] = json!(now_iso());
        t["sequence"] = json!(seq);
    }
    let task = st.task.clone();
    Json(json!({"ret": 0, "task": task})).into_response()
}

pub async fn update_download(body: Bytes) -> Response {
    let b = parse_body(&body);
    let target = b.get("url").or_else(|| b.get("URL")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let parsed = url::Url::parse(&target).ok();
    let valid = parsed.as_ref().map(|u| matches!(u.scheme(), "http" | "https") && u.host_str().map(|h| !h.is_empty()).unwrap_or(false)).unwrap_or(false);
    if target.is_empty() || !valid {
        return Json(json!({"code": "invalid_url", "ret": 1})).into_response();
    }
    let host = parsed.as_ref().map(|u| match (u.host_str(), u.port()) { (Some(h), Some(p)) => format!("{h}:{p}"), (Some(h), None) => h.to_string(), _ => String::new() }).unwrap_or_default();
    let mut st = UPDATE_STATE.lock();
    let seq = st.seq;
    let mut task = new_update_task_locked("url", &target, &mut st.seq);
    task["host"] = json!(host);
    task["sequence"] = json!(seq + 1);
    st.task = Some(task.clone());
    Json(json!({"ret": 0, "task": task})).into_response()
}

pub async fn update_online_sources() -> Response {
    let expires = chrono::Utc::now() + chrono::Duration::minutes(5);
    Json(json!({
        "ret": 0,
        "sources": {
            "domain": "_lucky-update.lucky666.cn",
            "items": [
                {"v": 1, "id": "server-1", "name": "release.66666.host", "priority": 10, "baseURL": "https://release.66666.host/", "key": "ab6e89bcd73d35cec193a9804e1433961e166fa00821f106ed3705b6599f8864"},
                {"v": 1, "id": "server-2", "name": "lucky666.cn", "priority": 20, "baseURL": "https://lucky666.cn/release/", "key": "d8cbf7d49de16bdb9cddad4fc7b6aa8b9937d7245f990bdb95cc57b8a8426744"}
            ],
            "stale": false,
            "expiresAt": expires.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
        }
    })).into_response()
}

pub async fn update_online_probe(body: Bytes) -> Response {
    let b = parse_body(&body);
    let source_key = ["sourceKey", "sourceId", "id"].iter().find_map(|k| b.get(*k).and_then(|v| v.as_str())).unwrap_or("");
    if source_key != "server-1" && source_key != "server-2" {
        return Json(json!({"code": "online_source_changed", "ret": 1})).into_response();
    }
    Json(json!({"code": "online_unavailable", "msg": "在线更新服务不可用", "ret": 1})).into_response()
}

pub async fn update_task_get() -> Response {
    let st = UPDATE_STATE.lock();
    Json(json!({
        "ret": 0,
        "revision": chrono::Utc::now().timestamp_millis(),
        "sources": ["upload", "url"],
        "task": st.task.clone()
    })).into_response()
}

pub async fn update_task_delete(axum::extract::Path(id): axum::extract::Path<String>) -> Response {
    let mut st = UPDATE_STATE.lock();
    if st.task.as_ref().and_then(|t| t.get("id")).and_then(|v| v.as_str()) == Some(id.as_str()) {
        st.task = None;
        Json(json!({"removed": [id], "ret": 0})).into_response()
    } else {
        Json(json!({"code": "task_changed", "ret": 1})).into_response()
    }
}

pub async fn update_status_get() -> Response {
    let st = UPDATE_STATE.lock();
    let _ = &st.task;
    Json(json!({"error": "", "ret": 0, "upgrade": null})).into_response()
}

pub async fn natdetect_ws(State(state): State<Arc<AppState>>, req: axum::extract::Request) -> Response {
    if req.method() != Method::GET {
        return Json(json!({"msg": "login invalid", "ret": -1})).into_response();
    }
    let ticket = query_map(req.uri()).get("Lucky-Temp-Access-Ticket").cloned().unwrap_or_default();
    if ticket.is_empty() || !state.auth.consume_temp_ticket(&ticket, "/api/natdetect/ws", "GET") {
        return Json(json!({"msg": "login invalid", "ret": -1})).into_response();
    }
    let upgrade = req.headers().get(header::UPGRADE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let key = req.headers().get("sec-websocket-key").and_then(|v| v.to_str().ok()).unwrap_or("");
    if !upgrade.eq_ignore_ascii_case("websocket") || key.is_empty() {
        return Json(json!({"msg": "invalid websocket upgrade", "ret": 1})).into_response();
    }
    let (mut parts, _body) = req.into_parts();
    use axum::extract::FromRequestParts;
    match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(ws) => ws.on_upgrade(natdetect_ws_loop),
        Err(e) => Json(json!({"msg": format!("invalid websocket upgrade: {e}"), "ret": 1})).into_response(),
    }
}

async fn natdetect_ws_loop(mut socket: WebSocket) {
    use futures_util::{SinkExt, StreamExt};
    let local = ipv4_list().into_iter().next().unwrap_or_default();
    let server = "stun.miwifi.com:3478";
    let msgs = vec![
        json!({"log": format!("开始 NAT 检测，STUN 服务器：{server}")}),
        json!({
            "server": server,
            "localAddress": local,
            "publicAddress": "",
            "otherAddress": "",
            "display": {
                "result": "Unknown",
                "mappingBehavior": "Unknown",
                "filteringBehavior": "Unknown",
                "addressTranslation": "Unknown",
                "confidence": "low",
                "behaviorDiscoverySupported": false,
            },
            "warnings": ["WARN: UDP STUN probe is unavailable in this environment"],
        }),
    ];
    for m in msgs {
        if socket.send(Message::Text(m.to_string().into())).await.is_err() {
            return;
        }
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let _ = socket.next().await;
}

// ===================== restored-go G25 behavioural alignment =====================

pub async fn account_recovery_method(method: Method) -> Response {
    if method == Method::POST {
        (StatusCode::FORBIDDEN, Json(json!({"code": "unavailable", "ret": 1}))).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "Are you ok？\n",
        )
            .into_response()
    }
}

fn query_map(uri: &axum::http::Uri) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    if let Some(qs) = uri.query() {
        for (k, v) in url::form_urlencoded::parse(qs.as_bytes()) {
            out.insert(k.to_string(), v.to_string());
        }
    }
    out
}

pub async fn ipregtest(uri: axum::http::Uri) -> Response {
    let qm = query_map(&uri);
    let iptype = qm.get("iptype").cloned().unwrap_or_default();
    let iface = qm.get("netinterface").cloned().unwrap_or_default();
    let mut ip = String::new();
    if !iface.is_empty() {
        if iptype.eq_ignore_ascii_case("IPv4") {
            if let Some(first) = crate::ddns::interface_ips(&iface, false).into_iter().next() {
                ip = first.to_string();
            }
        } else if iptype.eq_ignore_ascii_case("IPv6") {
            if let Some(first) = crate::ddns::interface_ips(&iface, true).into_iter().next() {
                ip = first.to_string();
            }
        }
    }
    Json(json!({"ip": ip, "ret": 0})).into_response()
}

fn ntp_query(server: &str) -> Result<std::time::Duration, String> {
    use std::io::{Read, Write};
    let host = server.trim();
    if host.is_empty() { return Err("empty server".into()); }
    let addr = if host.contains(':') && !(host.matches(':').count() > 1 && !host.starts_with('[')) {
        host.to_string()
    } else if host.starts_with('[') {
        host.to_string()
    } else {
        format!("{host}:123")
    };
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.connect(addr).map_err(|e| e.to_string())?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(450)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(450)));
    let mut req = [0u8; 48];
    req[0] = 0x1b;
    sock.send(&req).map_err(|e| e.to_string())?;
    let mut resp = [0u8; 48];
    let n = sock.recv(&mut resp).map_err(|e| e.to_string())?;
    if n < 48 { return Err("short ntp response".into()); }
    let secs = u32::from_be_bytes([resp[40], resp[41], resp[42], resp[43]]);
    let frac = u32::from_be_bytes([resp[44], resp[45], resp[46], resp[47]]);
    if secs < 2208988800 { return Err("invalid ntp timestamp".into()); }
    let unix_secs = (secs as i64) - 2208988800;
    let nsecs = (((frac as u64) * 1_000_000_000u64) >> 32) as i64;
    let server_time = UNIX_EPOCH + Duration::new(unix_secs as u64, nsecs as u32);
    let now = SystemTime::now();
    let dur = if server_time >= now { server_time.duration_since(now).unwrap_or_default() } else { now.duration_since(server_time).unwrap_or_default() };
    Ok(dur)
}

fn format_duration_go(d: Duration) -> String {
    let ms = d.as_millis();
    if ms == 0 { return "0s".into(); }
    if ms % 1000 == 0 { return format!("{}s", ms / 1000); }
    if ms < 1000 { return format!("{}ms", ms); }
    format!("{:.3}s", d.as_secs_f64())
}

pub async fn ntp_sync(body: Bytes) -> Response {
    let b = parse_body(&body);
    if !b.is_object() {
        return Json(json!({"code": "NTPServersFailed", "ret": 1})).into_response();
    }
    let raw = b.get("NTPServerList").or_else(|| b.get("ntpServerList")).or_else(|| b.get("servers"));
    let mut servers: Vec<String> = Vec::new();
    if let Some(Value::Array(arr)) = raw {
        for v in arr {
            if let Some(s) = v.as_str() {
                let t = s.trim();
                if !t.is_empty() { servers.push(t.to_string()); }
            }
        }
    }
    if servers.is_empty() {
        return Json(json!({"offset": "0s", "ret": 0})).into_response();
    }
    let joined = tokio::task::spawn_blocking(move || {
        for s in &servers {
            if let Ok(off) = ntp_query(s) { return Ok(off); }
        }
        Err(())
    }).await;
    match joined {
        Ok(Ok(off)) => Json(json!({"offset": format_duration_go(off), "ret": 0})).into_response(),
        _ => Json(json!({"code": "NTPServersFailed", "ret": 1})).into_response(),
    }
}

pub async fn lucky_service(uri: axum::http::Uri) -> Response {
    let qm = query_map(&uri);
    let option = qm.get("option").map(|s| s.trim().to_string()).unwrap_or_default();
    match option.as_str() {
        "install" | "uninstall" | "start" | "stop" | "restart" => Json(json!({
            "msg": format!("当前环境不支持系统服务管理操作：{option}"),
            "ret": 1,
            "status": -1
        })).into_response(),
        _ => Json(json!({
            "msg": format!("未知操作：{option}，操作服务中止"),
            "ret": 1
        })).into_response(),
    }
}

pub async fn password_verify(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    if !b.is_object() {
        return Json(json!({"msg": "无效的配置数据", "ret": 1})).into_response();
    }
    let old = ["oldPassword", "OldPassword", "currentPassword", "password"]
        .iter()
        .find_map(|k| b.get(*k).and_then(|v| v.as_str()))
        .unwrap_or("");
    let account = state.config.snapshot().admin_account();
    if !state.config.admin_password_matches(&account, old) {
        return Json(json!({"msg": "原密码错误", "ret": 2})).into_response();
    }
    Json(json!({"msg": "密码验证成功", "ret": 0})).into_response()
}

fn normalize_totp_key(key: &str) -> Option<String> {
    let k = key.trim().to_ascii_uppercase();
    if k.len() != 16 { return None; }
    if !k.chars().all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c)) { return None; }
    crate::totp::base32_decode(&k).map(|_| k)
}

fn verify_totp_key(key: &str, code: &str) -> bool {
    if normalize_totp_key(key).is_none() { return false; }
    let c = code.trim();
    if c.len() != 6 || !c.bytes().all(|b| b.is_ascii_digit()) { return false; }
    crate::totp::verify_totp(key, c)
}

fn current_totp(key: &str) -> Option<String> {
    let k = normalize_totp_key(key)?;
    let secret = crate::totp::base32_decode(&k)?;
    let step = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() / 30;
    Some(crate::totp::hotp(&secret, step, 6))
}

pub async fn twofa_password(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let enabled = cfg.base().get("TwoFAEnable").and_then(|v| v.as_bool()).unwrap_or(false);
    if !enabled {
        return Json(json!({"msg": "两步验证未启用", "ret": 1})).into_response();
    }
    let key = cfg.base().get("TwoFAKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if normalize_totp_key(&key).is_none() {
        return Json(json!({"msg": "两步验证密钥无效", "ret": 2})).into_response();
    }
    let pw = current_totp(&key).unwrap_or_default();
    Json(json!({"password": pw, "ret": 0})).into_response()
}

pub async fn twofa_setting(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    if !b.is_object() {
        return Json(json!({"msg": "无效的配置数据", "ret": 1})).into_response();
    }
    let enable = b.get("TwoFAEnable").and_then(|v| v.as_bool())
        .or_else(|| b.get("twoFAEnable").and_then(|v| v.as_bool()))
        .unwrap_or(false);
    let mut key = b.get("TwoFAKey").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_uppercase();
    if key.is_empty() {
        key = b.get("twoFAKey").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_uppercase();
    }
    let code = ["TwoFACode", "twoFACode", "confirmCode"]
        .iter()
        .find_map(|k| b.get(*k).and_then(|v| v.as_str()))
        .unwrap_or("")
        .trim()
        .to_string();
    let cfg = state.config.snapshot();
    let mut current_key = cfg.base().get("TwoFAKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let current_enabled = cfg.base().get("TwoFAEnable").and_then(|v| v.as_bool()).unwrap_or(false);
    if enable {
        if !key.is_empty() {
            if normalize_totp_key(&key).is_none() {
                return Json(json!({"msg": "两步验证密钥无效", "ret": 2})).into_response();
            }
            if !verify_totp_key(&key, &code) {
                return Json(json!({"msg": "两步验证码错误", "ret": 4})).into_response();
            }
            current_key = key.clone();
        } else {
            if current_key.is_empty() || normalize_totp_key(&current_key).is_none() {
                return Json(json!({"msg": "两步验证密钥无效", "ret": 2})).into_response();
            }
            if !verify_totp_key(&current_key, &code) {
                return Json(json!({"msg": "两步验证码错误", "ret": 4})).into_response();
            }
        }
        let new_key = current_key.clone();
        let res = state.config.update(move |root| {
            if let Some(base) = root.get_mut("base").and_then(|v| v.as_object_mut()) {
                base.insert("TwoFAEnable".into(), json!(true));
                base.insert("TwoFAKey".into(), json!(new_key));
            }
            Ok(())
        }).await;
        if res.is_err() { return Json(json!({"msg": "保存失败", "ret": 1})).into_response(); }
        return Json(json!({"TwoFAKeySet": !current_key.is_empty(), "msg": "两步验证设置成功", "ret": 0})).into_response();
    }
    if current_enabled {
        if current_key.is_empty() || !verify_totp_key(&current_key, &code) {
            return Json(json!({"msg": "两步验证码错误", "ret": 4})).into_response();
        }
    }
    let next_key = if key.is_empty() {
        current_key.clone()
    } else if normalize_totp_key(&key).is_some() {
        key.clone()
    } else {
        current_key.clone()
    };
    let res = state.config.update(move |root| {
        if let Some(base) = root.get_mut("base").and_then(|v| v.as_object_mut()) {
            base.insert("TwoFAEnable".into(), json!(false));
            base.insert("TwoFAKey".into(), json!(next_key));
        }
        Ok(())
    }).await;
    if res.is_err() { return Json(json!({"msg": "保存失败", "ret": 1})).into_response(); }
    Json(json!({"TwoFAKeySet": !current_key.is_empty(), "msg": "两步验证设置成功", "ret": 0})).into_response()
}

// ---------------- backup / restore / file base64 ----------------

enum PendingKind {
    Zip { file: String, data: Vec<u8> },
    Legacy(Value),
}
struct PendingEntry {
    kind: PendingKind,
    expires: SystemTime,
}
static COMPAT_PENDING_RESTORE: LazyLock<parking_lot::Mutex<std::collections::HashMap<String, PendingEntry>>> =
    LazyLock::new(|| parking_lot::Mutex::new(std::collections::HashMap::new()));
static RESTORE_KEY_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if crc & 1 != 0 { crc = (crc >> 1) ^ 0xedb8_8320; } else { crc >>= 1; }
        }
    }
    !crc
}

fn zip_store_entries(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32_ieee(data);
        let n = name.as_bytes();
        out.extend_from_slice(&0x04034b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(n.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(n);
        out.extend_from_slice(data);
        central.extend_from_slice(&0x02014b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(n.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(n);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x06054b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn zip_entries(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    use std::io::Read;
    if data.len() < 30 || &data[0..4] != b"PK\x03\x04" {
        return Err("zip: not a valid zip file".into());
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 30 <= data.len() {
        if &data[i..i + 4] != b"PK\x03\x04" { break; }
        let method = u16::from_le_bytes([data[i + 8], data[i + 9]]);
        let comp_size = u32::from_le_bytes([data[i + 18], data[i + 19], data[i + 20], data[i + 21]]) as usize;
        let uncomp_size = u32::from_le_bytes([data[i + 22], data[i + 23], data[i + 24], data[i + 25]]) as usize;
        let name_len = u16::from_le_bytes([data[i + 26], data[i + 27]]) as usize;
        let extra_len = u16::from_le_bytes([data[i + 28], data[i + 29]]) as usize;
        let start = i + 30 + name_len + extra_len;
        if start > data.len() { return Err("zip: truncated header".into()); }
        let name = String::from_utf8_lossy(&data[i + 30..i + 30 + name_len]).to_string();
        if comp_size == 0 && method == 0 {
            // Handle empty file entries; sized non-empty entries are normal.
        }
        let end = start.saturating_add(comp_size);
        if end > data.len() { return Err("zip: truncated payload".into()); }
        let payload = &data[start..end];
        let content = if method == 0 {
            payload.to_vec()
        } else if method == 8 {
            let mut dec = flate2::read::DeflateDecoder::new(payload);
            let mut buf = Vec::with_capacity(uncomp_size);
            dec.read_to_end(&mut buf).map_err(|e| format!("zip: {e}"))?;
            buf
        } else {
            return Err(format!("zip: unsupported method {method}"));
        };
        out.push((name, content));
        i = end;
    }
    if out.is_empty() { return Err("zip: no entries".into()); }
    Ok(out)
}

fn extract_zip_entries(dir: &std::path::Path, entries: &[(String, Vec<u8>)], skip_base: bool) {
    for (name, data) in entries {
        let cleaned = name.replace('\\', "/");
        let cleaned = cleaned.trim_start_matches('/');
        if cleaned.is_empty() { continue; }
        if skip_base && cleaned == "lucky_base.lkcf" { continue; }
        let mut safe = std::path::PathBuf::new();
        let mut bad = false;
        for comp in cleaned.split('/') {
            if comp.is_empty() || comp == "." { continue; }
            if comp == ".." { bad = true; break; }
            safe.push(comp);
        }
        if bad || safe.as_os_str().is_empty() { continue; }
        let target = dir.join(&safe);
        if let Some(parent) = target.parent() { let _ = std::fs::create_dir_all(parent); }
        let _ = std::fs::write(&target, data);
    }
}

pub async fn configure_import(_state: State<Arc<AppState>>, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let lower = ct.to_ascii_lowercase();
    if lower.starts_with("multipart/form-data") {
        let Some((file, data)) = crate::storage::parse_multipart_file(&ct, &body) else {
            return Json(json!({"msg": "读取上传文件失败：request Content-Type isn't multipart/form-data", "ret": 1})).into_response();
        };
        let entries = match zip_entries(&data) {
            Ok(e) => e,
            Err(e) => return Json(json!({"msg": format!("读取上传文件失败：{e}"), "ret": 1})).into_response(),
        };
        if !entries.iter().any(|(n, _)| n == "lucky_base.lkcf") {
            return Json(json!({"msg": "读取上传文件失败：备份文件中缺少基础配置文件", "ret": 1})).into_response();
        }
        let key = RESTORE_KEY_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst).to_string();
        COMPAT_PENDING_RESTORE.lock().insert(key.clone(), PendingEntry {
            kind: PendingKind::Zip { file: file.clone(), data: data.to_vec() },
            expires: SystemTime::now() + Duration::from_secs(300),
        });
        return Json(json!({"file": file, "restoreConfigureKey": key, "ret": 0})).into_response();
    }
    if lower.contains("application/zip") || body.starts_with(b"PK") {
        let raw = zip_entries(&body)
            .ok()
            .and_then(|entries| entries.into_iter().find(|(n, _)| n == "lucky_base.lkcf").map(|(_, d)| d))
            .unwrap_or_else(|| body.to_vec());
        let Ok(mut v) = serde_json::from_slice::<Value>(&raw) else {
            return Json(json!({"msg": "配置文件格式错误", "ret": 1})).into_response();
        };
        if let Some(obj) = v.as_object_mut() {
            if let Some(base) = obj.get("baseconfigure").cloned() {
                obj.insert("base".into(), base);
            }
        }
        if !v.is_object() {
            return Json(json!({"msg": "配置文件格式错误", "ret": 1})).into_response();
        }
        let key = crate::util::random_key(16);
        COMPAT_PENDING_RESTORE.lock().insert(key.clone(), PendingEntry {
            kind: PendingKind::Legacy(v),
            expires: SystemTime::now() + Duration::from_secs(300),
        });
        return Json(json!({"file": "backup.zip", "key": key, "restoreConfigureKey": key, "ret": 0})).into_response();
    }
    Json(json!({"msg": "读取上传文件失败：request Content-Type isn't multipart/form-data", "ret": 1})).into_response()
}

pub async fn restore_configure_confirm(State(state): State<Arc<AppState>>, uri: axum::http::Uri) -> Response {
    let qm = query_map(&uri);
    let key = qm.get("key").cloned().unwrap_or_default();
    let mut source_identity = qm.get("sourceIdentity").cloned().unwrap_or_default();
    if source_identity.is_empty() { source_identity = "preserve".to_string(); }
    if key.is_empty() {
        return Json(json!({"msg": "还原配置确认密钥错误", "ret": 1})).into_response();
    }
    let entry = COMPAT_PENDING_RESTORE.lock().remove(&key);
    let Some(entry) = entry else {
        return Json(json!({"msg": "还原配置确认密钥错误", "ret": 1})).into_response();
    };
    if entry.expires < SystemTime::now() {
        return Json(json!({"msg": "还原配置确认密钥错误", "ret": 1})).into_response();
    }
    match entry.kind {
        PendingKind::Legacy(v) => {
            let res = state.config.update(move |root| {
                if let Some(ro) = root.as_object_mut() {
                    if let Some(obj) = v.as_object() {
                        for (k, val) in obj {
                            if k != "admin" && k != "baseconfigure" {
                                ro.insert(k.clone(), val.clone());
                            }
                        }
                    }
                }
                Ok(())
            }).await;
            match res {
                Ok(cfg) => {
                    let safe_url = cfg.base().get("SafeURL").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    Json(json!({
                        "backgroundImagesMissing": false,
                        "msg": "还原配置成功",
                        "ret": 0,
                        "safeURL": safe_url,
                        "sourceIdentity": source_identity
                    })).into_response()
                }
                Err(e) => Json(json!({"msg": format!("还原配置失败：{e:#}"), "ret": 1})).into_response(),
            }
        }
        PendingKind::Zip { data, .. } => {
            let entries = match zip_entries(&data) {
                Ok(e) => e,
                Err(_) => return Json(json!({"msg": "还原配置确认密钥错误", "ret": 1})).into_response(),
            };
            let base_bytes = entries.iter().find(|(n, _)| n == "lucky_base.lkcf").map(|(_, d)| d.clone());
            let restored_base = base_bytes.and_then(|bytes| {
                if let Ok(plain) = crate::ssl::decode_lkcf(&bytes) {
                    serde_json::from_slice::<Value>(&plain).ok()
                } else {
                    serde_json::from_slice::<Value>(&bytes).ok()
                }
            }).and_then(|v| {
                if let Some(obj) = v.as_object() {
                    if let Some(b) = obj.get("base") { return Some(b.clone()); }
                    return Some(v.clone());
                }
                None
            });
            let preserve_new = source_identity != "new";
            let data_entries = entries.clone();
            let data_dir = state.data_dir.clone();
            extract_zip_entries(&data_dir, &data_entries, true);
            if let Some(rb) = restored_base {
                let res = state.config.update(move |root| {
                    let current_base = root.get("base").cloned().unwrap_or_else(|| json!({}));
                    let cur_account = current_base.get("AdminAccount").cloned();
                    let cur_password = current_base.get("AdminPassword").cloned();
                    let cur_device = current_base.get("DeviceID").cloned();
                    let cur_keys = current_base.get("Keys").cloned();
                    let root_obj = root.as_object_mut().ok_or_else(|| anyhow::anyhow!("bad root"))?;
                    let base = root_obj.entry("base".to_string()).or_insert_with(|| json!({}));
                    if let Some(bo) = base.as_object_mut() {
                        if let Some(ro) = rb.as_object() {
                            for (k, v) in ro {
                                if k == "AdminAccount" || k == "AdminPassword" { continue; }
                                if preserve_new && (k == "DeviceID" || k == "Keys") { continue; }
                                bo.insert(k.clone(), v.clone());
                            }
                        }
                        if preserve_new {
                            if let Some(v) = cur_device { bo.insert("DeviceID".into(), v); }
                            if let Some(v) = cur_keys { bo.insert("Keys".into(), v); }
                        }
                        if let Some(v) = cur_account { bo.insert("AdminAccount".into(), v); }
                        if let Some(v) = cur_password { bo.insert("AdminPassword".into(), v); }
                    }
                    Ok(())
                }).await;
                if res.is_err() {
                    return Json(json!({"msg": "还原配置失败", "ret": 1})).into_response();
                }
            }
            let cfg = state.config.snapshot();
            let safe_url = cfg.base().get("SafeURL").and_then(|v| v.as_str()).unwrap_or("").to_string();
            Json(json!({
                "backgroundImagesMissing": false,
                "msg": "还原配置成功",
                "ret": 0,
                "safeURL": safe_url,
                "sourceIdentity": source_identity
            })).into_response()
        }
    }
}

pub async fn getfilebase64_post(headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    if !ct.to_ascii_lowercase().starts_with("multipart/form-data") {
        return Json(json!({"msg": "读取上传文件失败：request Content-Type isn't multipart/form-data", "ret": 1})).into_response();
    }
    let Some((filename, data)) = crate::storage::parse_multipart_file(&ct, &body) else {
        return Json(json!({"msg": "读取上传文件失败：request error", "ret": 1})).into_response();
    };
    use base64::Engine as _;
    Json(json!({
        "base64": base64::engine::general_purpose::STANDARD.encode(data),
        "file": filename,
        "ret": 0
    })).into_response()
}

// ---------------- modules G25 ----------------

#[derive(Clone, Default)]
struct G25ModuleState {
    enable: bool,
    validated: bool,
    has_key: bool,
    key: String,
    error_count: i64,
}
static G25_MODULE_STATES: LazyLock<parking_lot::Mutex<std::collections::HashMap<String, G25ModuleState>>> =
    LazyLock::new(|| parking_lot::Mutex::new(std::collections::HashMap::new()));

fn module_known_and_supported(key: &str) -> (bool, bool) {
    for (k, _, verify) in crate::api::system::MODULES {
        if *k == key { return (true, *verify); }
    }
    (false, false)
}

pub async fn module_2fa_status(Path(key): Path<String>) -> Response {
    let (known, supported) = module_known_and_supported(&key);
    if !known {
        return Json(json!({"msg": "未找到模块", "ret": 3})).into_response();
    }
    if !supported {
        return Json(json!({"msg": "模块不支持验证", "ret": 5})).into_response();
    }
    let st = G25_MODULE_STATES.lock().get(&key).cloned().unwrap_or_default();
    Json(json!({
        "data": {"enable": st.enable, "validated": st.validated, "hasKey": st.has_key},
        "ret": 0
    })).into_response()
}

pub async fn module_2fa_config(Path(key): Path<String>, method: Method, body: Bytes) -> Response {
    let (known, supported) = module_known_and_supported(&key);
    if method == Method::GET {
        if !known { return Json(json!({"msg": "未找到模块", "ret": 3})).into_response(); }
        if !supported { return Json(json!({"msg": "模块不支持验证", "ret": 5})).into_response(); }
        let st = G25_MODULE_STATES.lock().get(&key).cloned().unwrap_or_default();
        return Json(json!({
            "data": {"enable": st.enable, "validated": st.validated, "hasKey": st.has_key},
            "ret": 0
        })).into_response();
    }
    if method != Method::PUT {
        return (StatusCode::METHOD_NOT_ALLOWED, Json(json!({"msg": "method not allowed", "ret": 1}))).into_response();
    }
    if !known { return Json(json!({"msg": "未找到模块", "ret": 3})).into_response(); }
    if !supported { return Json(json!({"msg": "模块不支持验证", "ret": 5})).into_response(); }
    let b = parse_body(&body);
    if !b.is_object() {
        return Json(json!({"msg": "无效请求", "ret": 1})).into_response();
    }
    let has_enable = b.get("enable").is_some();
    let has_key = b.get("key").is_some();
    let has_code = b.get("code").is_some();
    let has_secret = b.get("secret").is_some();
    let has_validated = b.get("validated").is_some();
    if !has_enable && !has_key && !has_code && !has_secret && !has_validated {
        if b.get("twoFAEnable").is_some() {
            return Json(json!({"msg": "验证配置更新成功", "ret": 0})).into_response();
        }
        return Json(json!({"msg": "无效请求", "ret": 1})).into_response();
    }
    let mut st = G25_MODULE_STATES.lock().get(&key).cloned().unwrap_or_default();
    let enable = b.get("enable").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut key_str = b.get("key").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_uppercase();
    if key_str.is_empty() {
        key_str = b.get("twoFAKey").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_uppercase();
    }
    let code = b.get("code").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if enable {
        let effective = if key_str.is_empty() && st.has_key { st.key.clone() } else { key_str.clone() };
        if effective.is_empty() || normalize_totp_key(&effective).is_none() {
            return Json(json!({"msg": "验证密钥无效", "ret": 2})).into_response();
        }
        if !key_str.is_empty() || !code.is_empty() {
            if !verify_totp_key(&effective, &code) {
                st.error_count += 1;
                let err = st.error_count;
                G25_MODULE_STATES.lock().insert(key, st);
                return Json(json!({"errorCount": err, "maxErrors": 10, "msg": "验证码无效", "ret": 4})).into_response();
            }
        }
        st.enable = true;
        st.has_key = true;
        st.key = effective;
        st.validated = true;
        st.error_count = 0;
        G25_MODULE_STATES.lock().insert(key, st);
        return Json(json!({"msg": "验证配置更新成功", "ret": 0})).into_response();
    }
    if st.enable && st.has_key && !code.is_empty() && !verify_totp_key(&st.key, &code) {
        st.error_count += 1;
        let err = st.error_count;
        G25_MODULE_STATES.lock().insert(key, st);
        return Json(json!({"errorCount": err, "maxErrors": 10, "msg": "验证码无效", "ret": 4})).into_response();
    }
    st.enable = false;
    st.validated = false;
    if !key_str.is_empty() && normalize_totp_key(&key_str).is_some() {
        st.has_key = true;
        st.key = key_str;
    }
    G25_MODULE_STATES.lock().insert(key, st);
    Json(json!({"msg": "验证配置更新成功", "ret": 0})).into_response()
}

pub async fn module_verify_2fa(Path(key): Path<String>, body: Bytes) -> Response {
    let (known, supported) = module_known_and_supported(&key);
    if !known { return Json(json!({"msg": "未找到模块", "ret": 3})).into_response(); }
    if !supported { return Json(json!({"msg": "模块不支持验证", "ret": 5})).into_response(); }
    let b = parse_body(&body);
    let code = b.get("code").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let mut st = G25_MODULE_STATES.lock().get(&key).cloned().unwrap_or_default();
    if st.has_key && !st.key.is_empty() && verify_totp_key(&st.key, &code) {
        st.validated = true;
        st.error_count = 0;
        G25_MODULE_STATES.lock().insert(key, st);
        return Json(json!({"ret": 0})).into_response();
    }
    st.error_count += 1;
    if st.error_count > 10 { st.error_count = 1; }
    let err = st.error_count;
    G25_MODULE_STATES.lock().insert(key, st);
    Json(json!({"errorCount": err, "maxErrors": 10, "msg": "验证码无效", "ret": 4})).into_response()
}

pub async fn module_maintenance(Path(key): Path<String>) -> Response {
    let (known, _) = module_known_and_supported(&key);
    if !known {
        return (StatusCode::NOT_FOUND, Json(json!({"msg": "Module not found", "ret": 1}))).into_response();
    }
    Json(json!({"categories": null, "ret": 0})).into_response()
}

pub async fn module_reset(Path(_key): Path<String>) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"msg": "Module does not support categorized reset", "ret": 3}))).into_response()
}

fn module_file_candidates(key: &str) -> Vec<String> {
    match key {
        "ingressprotection" => vec!["ingressprotection".into(), "lucky_ingressprotection.lkcf".into()],
        "logscenter" => vec!["logscenter".into(), "lucky_logscenter.lkcf".into()],
        "thirdPartyAuthManager" => vec!["lucky_thirdparty.lkcf".into(), "lucky_thirdPartyAuthManager.lkcf".into()],
        "ssl" => vec!["lucky_ssl.lkcf".into(), "ssl".into()],
        "acme" => vec!["lucky_acme.lkcf".into(), "acme".into()],
        "eventcenter" => vec!["lucky_eventcenter.lkcf".into(), "eventcenter".into()],
        "ipfilter" => vec!["lucky_ipfilter.lkcf".into(), "ipfilter".into()],
        "nativepasskey" => vec!["lucky_nativepasskey.lkcf".into(), "nativepasskey".into()],
        "luckypanel" => vec!["luckypanel".into(), "lucky_luckypanel.lkcf".into()],
        "reverseproxy" => vec!["lucky_reverseproxy.lkcf".into(), "lucky_webservice.lkcf".into()],
        _ => vec![format!("lucky_{key}.lkcf")],
    }
}

fn host_compact(headers: &axum::http::HeaderMap) -> String {
    let raw = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1");
    let no_port = if let Some(rest) = raw.strip_prefix('[') {
        rest.split(']').next().unwrap_or("127.0.0.1")
    } else {
        raw.split(':').next().unwrap_or("127.0.0.1")
    };
    if no_port.is_empty() || no_port == "localhost" { "127.0.0.1".into() } else { no_port.to_string() }
}

pub async fn module_backup(State(state): State<Arc<AppState>>, Path(key): Path<String>, headers: axum::http::HeaderMap) -> Response {
    let (known, _) = module_known_and_supported(&key);
    if !known {
        return (StatusCode::NOT_FOUND, Json(json!({"msg": "Module not found", "ret": 1}))).into_response();
    }
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for cand in module_file_candidates(&key) {
        let full = state.data_dir.join(&cand);
        if let Ok(data) = std::fs::read(&full) {
            let name = if key == "thirdPartyAuthManager" && cand == "lucky_thirdparty.lkcf" {
                "lucky_thirdPartyAuthManager.lkcf".to_string()
            } else { cand };
            entries.push((name, data));
            break;
        }
    }
    if entries.is_empty() {
        let meta = json!({"module": key, "version": "3.10.0", "createdAt": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)});
        entries.push(("backup-result.json".into(), serde_json::to_vec_pretty(&meta).unwrap_or_default()));
    }
    let zip = zip_store_entries(&entries);
    let host = host_compact(&headers);
    let stamp = chrono::Local::now().format("%Y%m%d%H%M%S");
    let filename = format!("lucky_{host}_3.10.0_{key}_{stamp}.zip");
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/zip")
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{filename}\""))
        .body(axum::body::Body::from(zip))
        .unwrap()
}

pub async fn module_restore(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    method: Method,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    if method != Method::POST {
        return (StatusCode::METHOD_NOT_ALLOWED, Json(json!({"msg": "method not allowed", "ret": 1}))).into_response();
    }
    let (known, _) = module_known_and_supported(&key);
    if !known {
        return (StatusCode::NOT_FOUND, Json(json!({"msg": "Module not found", "ret": 1}))).into_response();
    }
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    if !ct.to_ascii_lowercase().starts_with("multipart/form-data") {
        return (StatusCode::BAD_REQUEST, Json(json!({"msg": "Read module backup upload failed: request Content-Type isn't multipart/form-data", "ret": 3}))).into_response();
    }
    let Some((name, data)) = crate::storage::parse_multipart_file(&ct, &body) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"msg": "Read module backup upload failed: request error", "ret": 3}))).into_response();
    };
    let entries = match zip_entries(&data) {
        Ok(e) => e,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({"msg": format!("Read module backup upload failed: {e}"), "ret": 3}))).into_response(),
    };
    let qm = query_map(&uri);
    if qm.get("preview").map(|s| s == "1").unwrap_or(false) {
        let files: Vec<Value> = entries.iter().map(|(p, d)| json!({"path": p, "size": d.len()})).collect();
        return Json(json!({"file": name, "files": files, "module": key, "preview": true, "ret": 0})).into_response();
    }
    extract_zip_entries(&state.data_dir, &entries, true);
    Json(json!({"file": name, "msg": "模块配置还原成功", "module": key, "ret": 0})).into_response()
}

pub async fn modules_hidden(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let cfg = state.config.snapshot();
    let safe_url = cfg.base().get("SafeURL").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let mut issues: Vec<String> = Vec::new();
    if safe_url.is_empty() || safe_url == "/" {
        issues.push("未设置安全入口".into());
    }
    if state.config.is_default_admin_credentials() {
        issues.push("仍在使用默认管理员账号和密码".into());
    }
    if !issues.is_empty() {
        return Json(json!({
            "issues": issues,
            "msg": "修改模块显示前必须：设置安全入口、修改默认管理员账号和密码",
            "ret": 6
        })).into_response();
    }
    let b = parse_body(&body);
    if !b.is_object() {
        return Json(json!({"msg": "无效请求", "ret": 1})).into_response();
    }
    let Some(raw) = b.get("hiddenModules") else {
        return Json(json!({"msg": "无效请求", "ret": 1})).into_response();
    };
    let hidden: Vec<String> = if raw.is_null() {
        Vec::new()
    } else if let Some(arr) = raw.as_array() {
        let mut out = Vec::new();
        for it in arr {
            match it.as_str() {
                Some(s) if !s.trim().is_empty() => out.push(s.trim().to_string()),
                _ => return Json(json!({"msg": "无效请求", "ret": 1})).into_response(),
            }
        }
        out
    } else {
        return Json(json!({"msg": "无效请求", "ret": 1})).into_response();
    };
    let hidden_c = hidden.clone();
    let res = state.config.update(move |root| {
        if let Some(bo) = root.get_mut("base").and_then(|v| v.as_object_mut()) {
            bo.insert("hiddenModules".into(), json!(hidden_c));
        }
        Ok(())
    }).await;
    match res {
        Ok(_) => Json(json!({"hiddenModules": hidden, "ret": 0})).into_response(),
        Err(e) => Json(json!({"msg": format!("{e:#}"), "ret": 1})).into_response(),
    }
}

pub async fn modules_reset_config(_state: State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    if !b.is_object() {
        return (StatusCode::BAD_REQUEST, Json(json!({"msg": "无效请求", "ret": 1}))).into_response();
    }
    let mods: Vec<String> = b.get("modules").and_then(|v| v.as_array()).map(|arr| {
        arr.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).filter(|s| !s.is_empty()).collect()
    }).unwrap_or_default();
    if mods.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"msg": "无效请求", "ret": 1}))).into_response();
    }
    for m in &mods {
        let (known, _) = module_known_and_supported(m);
        if !known {
            return (StatusCode::BAD_REQUEST, Json(json!({"msg": "无效请求", "ret": 1}))).into_response();
        }
    }
    {
        let mut states = G25_MODULE_STATES.lock();
        for m in &mods { states.insert(m.clone(), G25ModuleState::default()); }
    }
    Json(json!({"msg": "模块配置重置成功", "modules": mods, "requiresRestart": true, "ret": 0})).into_response()
}

// ---------------- update storage ----------------

fn statfs_avail_total(path: &str) -> (u64, u64, bool) {
    use std::ffi::CString;
    let Ok(c) = CString::new(path) else { return (0, 0, false); };
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) != 0 { return (0, 0, false); }
        let bsize = st.f_frsize as u64;
        (st.f_bavail as u64 * bsize, st.f_blocks as u64 * bsize, true)
    }
}

pub async fn update_storage(State(state): State<Arc<AppState>>) -> Response {
    let exe = std::env::current_exe().ok();
    let exe_str = exe.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
    let exe_dir = exe.as_ref().and_then(|p| p.parent()).map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| state.data_dir.display().to_string());
    let (mut avail, total, ok) = statfs_avail_total("/");
    if !ok { avail = 0; }
    let _ = total;
    let mut required = 64u64 << 20;
    if let Some(p) = &exe {
        if let Ok(m) = std::fs::metadata(p) {
            if m.len() > 0 { required = m.len() + (16u64 << 20); }
        }
    }
    let temp_stage = std::env::temp_dir().join(format!("lucky-update-0-{}", crate::messagechannels::random_hex(4)));
    let root_vol = json!({
        "mount": "/",
        "paths": [temp_stage.display().to_string(), state.data_dir.join(".lucky-update").display().to_string()],
        "purposes": ["staging", "backup", "state"],
        "availableBytes": avail,
        "requiredBytes": required,
        "shortfallBytes": 0,
        "afterUpdateAvailableBytes": avail,
        "lowAfterUpdateSpace": false,
        "blocking": false
    });
    let (inst_avail, _, inst_ok) = statfs_avail_total(&exe_dir);
    let inst_avail = if !inst_ok { avail } else { inst_avail };
    let inst_vol = json!({
        "mount": exe_dir,
        "paths": [exe_str],
        "purposes": ["installation"],
        "availableBytes": inst_avail,
        "requiredBytes": required,
        "shortfallBytes": 0,
        "afterUpdateAvailableBytes": inst_avail,
        "lowAfterUpdateSpace": false,
        "blocking": false
    });
    Json(json!({"ret": 0, "storage": {"estimated": true, "volumes": [root_vol, inst_vol]}})).into_response()
}
