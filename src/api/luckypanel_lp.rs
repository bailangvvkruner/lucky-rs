use super::luckypanel::{
    body_map_raw, image_info, lp_data, lp_error, new_lp_id, plain, plain_404_ok, LP_LOCK,
};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use flate2::read::DeflateDecoder;
use serde_json::{json, Map, Value};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

const DEFAULT_THEME_ZIP: &[u8] = include_bytes!("../../restored-go/data/luckypanel_default_theme.zip");
const DEFAULT_THEME_EXPORT_ZIP: &[u8] = include_bytes!("../data/luckypanel_default_theme_export.zip");
const FRONTENDS_DEFAULT: &str = include_str!("../../restored-go/data/luckypanel_frontends.json");

pub(super) fn default_lp_settings() -> Value {
    json!({
        "revision": new_lp_id(),
        "network": {
            "prefixes": ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"],
            "trustedProxies": []
        },
        "listener": {"address": "", "tls": false},
        "listening": {"address": "", "tls": false},
        "retention": {"maxBytes": 268435456u64, "rawDays": 7, "hourlyDays": 90, "dailyDays": 365, "processDays": 5},
        "references": [],
        "referenceStatus": [],
        "historyStatus": {"cleaning": false, "releasedBytes": 0}
    })
}

fn default_lp_state() -> Value {
    json!({
        "settings": default_lp_settings(),
        "usedBytes": 1916,
        "monitors": {},
        "monitorOrder": [],
        "panels": {},
        "panelOrder": [],
        "navigationIntents": {}
    })
}

fn normalize_lp_state(mut v: Value) -> Value {
    if !v.is_object() {
        return default_lp_state();
    }
    let o = v.as_object_mut().unwrap();
    let bad_settings = o
        .get("settings")
        .and_then(|s| s.get("revision"))
        .and_then(|x| x.as_str())
        .map(|s| s.is_empty())
        .unwrap_or(true);
    if bad_settings {
        o.insert("settings".into(), default_lp_settings());
    }
    let settings = o.get_mut("settings").and_then(|s| s.as_object_mut()).unwrap();
    if !settings.get("network").map(|n| n.is_object()).unwrap_or(false) {
        settings.insert("network".into(), json!({"prefixes": null, "trustedProxies": null}));
    }
    for k in ["references", "referenceStatus"] {
        if !settings.get(k).map(|x| x.is_array()).unwrap_or(false) {
            settings.insert(k.into(), json!([]));
        }
    }
    if !settings.get("historyStatus").map(|x| x.is_object()).unwrap_or(false) {
        settings.insert("historyStatus".into(), json!({"cleaning": false, "releasedBytes": 0}));
    }
    for k in ["listener", "listening"] {
        if !settings.get(k).map(|x| x.is_object()).unwrap_or(false) {
            settings.insert(k.into(), json!({"address": "", "tls": false}));
        }
    }
    if !settings.get("retention").map(|x| x.is_object()).unwrap_or(false) {
        settings.insert("retention".into(), json!({"maxBytes": 268435456u64, "rawDays": 7, "hourlyDays": 90, "dailyDays": 365, "processDays": 5}));
    }
    if o.get("usedBytes").and_then(|x| x.as_i64()).unwrap_or(0) == 0 {
        o.insert("usedBytes".into(), json!(1916));
    }
    for (k, empty) in [("monitors", json!({})), ("panels", json!({})), ("navigationIntents", json!({}))] {
        if !o.get(k).map(|x| x.is_object()).unwrap_or(false) {
            o.insert(k.into(), empty);
        }
    }
    for k in ["monitorOrder", "panelOrder"] {
        if !o.get(k).map(|x| x.is_array()).unwrap_or(false) {
            o.insert(k.into(), json!([]));
        }
    }
    if let Some(panels) = o.get_mut("panels").and_then(|p| p.as_object_mut()) {
        for p in panels.values_mut() {
            if let Some(po) = p.as_object_mut() {
                for k in ["images", "bindings", "frontends"] {
                    if !po.get(k).map(|x| x.is_array()).unwrap_or(false) {
                        po.insert(k.into(), json!([]));
                    }
                }
                if !po.get("draft").map(|x| x.is_object()).unwrap_or(false) {
                    po.insert("draft".into(), json!({}));
                }
            }
        }
    }
    v
}

pub(super) fn load_lp_state(data_dir: &Path) -> Value {
    let path = data_dir.join("lightpaneldb").join("state.json");
    match std::fs::read(&path) {
        Ok(b) => match serde_json::from_slice::<Value>(&b) {
            Ok(v) => normalize_lp_state(v),
            Err(_) => default_lp_state(),
        },
        Err(_) => {
            let st = default_lp_state();
            let _ = save_lp_state(data_dir, &st);
            st
        }
    }
}

pub(super) fn save_lp_state(data_dir: &Path, st: &Value) -> Result<(), String> {
    let dir = data_dir.join("lightpaneldb");
    std::fs::create_dir_all(dir.join("images")).map_err(|e| e.to_string())?;
    let path = dir.join("state.json");
    let tmp = dir.join("state.json.tmp");
    let data = serde_json::to_vec(st).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
    std::fs::rename(tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

fn default_frontend_manifest() -> Value {
    if let Ok(Value::Array(list)) = serde_json::from_str::<Value>(FRONTENDS_DEFAULT) {
        if let Some(m) = list.first().and_then(|x| x.get("manifest")).filter(|x| x.is_object()) {
            return m.clone();
        }
    }
    json!({"name": "LuckyPanel 默认主题", "version": "1.0.0", "apiVersion": "v1"})
}

fn lp_monitor_types() -> Value {
    json!([
        {"kind": "serverReachability", "title": "服务器可达性"},
        {"kind": "http", "title": "网站与 API"},
        {"kind": "tcp", "title": "TCP 端口"},
        {"kind": "icmp", "title": "ICMP 网络时延"},
        {"kind": "dns", "title": "DNS 解析"},
        {"kind": "tls", "title": "TLS 证书"},
        {"kind": "sshService", "title": "SSH 服务"},
        {"kind": "host", "title": "主机资源"},
        {"kind": "webTraffic", "title": "Web 流量"},
        {"kind": "forwarding", "title": "端口转发"},
        {"kind": "stunEndpoint", "title": "STUN 穿透"},
        {"kind": "serviceState", "title": "模块资源状态"},
        {"kind": "heartbeat", "title": "任务心跳"},
        {"kind": "logCount", "title": "日志计数"}
    ])
}

fn as_int(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    }
}

fn as_int_strict(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => n.as_i64(),
        _ => None,
    }
}

fn valid_monitor_http_url(s: &str) -> bool {
    url::Url::parse(s)
        .map(|u| (u.scheme() == "http" || u.scheme() == "https") && u.host_str().map(|h| !h.is_empty()).unwrap_or(false))
        .unwrap_or(false)
}

fn monitor_latest_default() -> Value {
    json!({"time": 0, "state": "unknown", "reason": "awaitingObservation"})
}

fn build_lp_monitor(body: &Map<String, Value>, id: &str, revision: &str, existing: Option<&Value>) -> Option<Value> {
    let title = body.get("title").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if title.is_empty() { return None; }
    let kind = body.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    if !matches!(kind, "http" | "tcp" | "icmp" | "dns" | "tls" | "host") { return None; }
    if let Some(ev) = existing {
        if ev.get("kind").and_then(|v| v.as_str()).unwrap_or("") != kind { return None; }
    }
    let period = as_int(body.get("periodSeconds"))?;
    if period < 1 { return None; }
    let timeout = as_int(body.get("timeoutSeconds"))?;
    if timeout < 1 { return None; }
    let enabled = match body.get("enabled") {
        Some(Value::Bool(b)) => *b,
        Some(_) => return None,
        None => false,
    };
    let collect_processes = match body.get("collectProcesses") {
        Some(Value::Bool(b)) => *b,
        Some(Value::Null) | None => false,
        Some(_) => return None,
    };
    let mut cred_configured = existing
        .and_then(|v| v.get("credentialsConfigured"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    for ck in ["secret", "password", "token", "credential", "privateKey"] {
        if let Some(Value::String(s)) = body.get(ck) {
            if !s.is_empty() { cred_configured = true; }
        }
    }
    if matches!(body.get("rotateCredential"), Some(Value::Bool(true))) {
        cred_configured = true;
    }
    let mut m = Map::new();
    m.insert("id".into(), json!(id));
    m.insert("revision".into(), json!(revision));
    m.insert("title".into(), json!(title));
    m.insert("kind".into(), json!(kind));
    m.insert("enabled".into(), json!(enabled));
    m.insert("periodSeconds".into(), json!(period));
    m.insert("timeoutSeconds".into(), json!(timeout));
    match kind {
        "http" => {
            let target = body.get("target").and_then(|v| v.as_str()).unwrap_or("");
            if !valid_monitor_http_url(target) { return None; }
            let expected = as_int(body.get("expectedStatus"))?;
            if !(100..=599).contains(&expected) { return None; }
            m.insert("target".into(), json!(target));
            if let Some(p) = as_int(body.get("port")) {
                if p > 0 {
                    if p > 65535 { return None; }
                    m.insert("port".into(), json!(p));
                }
            }
            if let Some(ex) = body.get("expect").and_then(|v| v.as_str()) {
                if !ex.is_empty() {
                    m.insert("expect".into(), json!(ex));
                }
            }
            m.insert("expectedStatus".into(), json!(expected));
        }
        "tcp" | "tls" => {
            let target = body.get("target").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if target.is_empty() { return None; }
            let port_opt = as_int(body.get("port"));
            let port = match port_opt {
                Some(p) if (1..=65535).contains(&p) => p,
                None if kind == "tls" => 443,
                _ => return None,
            };
            m.insert("target".into(), json!(target));
            m.insert("port".into(), json!(port));
        }
        "icmp" => {
            let target = body.get("target").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if target.is_empty() { return None; }
            m.insert("target".into(), json!(target));
        }
        "dns" => {
            let dns_name = body.get("dnsName").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if dns_name.is_empty() { return None; }
            m.insert("dnsName".into(), json!(dns_name));
        }
        "host" => {
            let scope = {
                let s = body.get("scope").and_then(|v| v.as_str()).unwrap_or("").trim();
                if s.is_empty() { "local".to_string() } else { s.to_string() }
            };
            if scope != "local" { return None; }
            m.insert("scope".into(), json!(scope));
        }
        _ => {}
    }
    m.insert("credentialsConfigured".into(), json!(cred_configured));
    m.insert("collectProcesses".into(), json!(collect_processes));
    let latest = existing
        .and_then(|v| v.get("latest"))
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(monitor_latest_default);
    m.insert("latest".into(), latest);
    Some(Value::Object(m))
}

fn valid_cidr_list(raw: Option<&Value>) -> Result<Option<Vec<String>>, ()> {
    match raw {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            let mut out = Vec::new();
            for it in arr {
                let Some(s) = it.as_str() else { return Err(()) };
                validate_cidr(s)?;
                out.push(s.to_string());
            }
            Ok(Some(out))
        }
        _ => Err(()),
    }
}

fn validate_cidr(s: &str) -> Result<(), ()> {
    let (ip_part, prefix_part) = s.split_once('/').ok_or(())?;
    let ip: std::net::IpAddr = ip_part.parse().map_err(|_| ())?;
    let prefix: u32 = prefix_part.parse().map_err(|_| ())?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max { return Err(()); }
    Ok(())
}

fn validate_lp_retention(v: Option<&Value>) -> Option<Value> {
    let m = v?.as_object()?;
    let max_bytes = as_int_strict(m.get("maxBytes"))?;
    if max_bytes < 8388608 { return None; }
    let raw_days = as_int(m.get("rawDays"))?;
    if raw_days < 1 { return None; }
    let hourly_days = as_int(m.get("hourlyDays"))?;
    if hourly_days < 1 { return None; }
    let daily_days = as_int(m.get("dailyDays"))?;
    if daily_days < 1 { return None; }
    let process_days = as_int(m.get("processDays"))?;
    if process_days < 1 { return None; }
    Some(json!({
        "maxBytes": max_bytes, "rawDays": raw_days, "hourlyDays": hourly_days,
        "dailyDays": daily_days, "processDays": process_days
    }))
}

fn validate_lp_listener(v: Option<&Value>) -> Option<Value> {
    let m = v?.as_object()?;
    let mut address = String::new();
    let mut tls = false;
    if let Some(av) = m.get("address") {
        if !av.is_null() {
            let Some(s) = av.as_str() else { return None };
            let s = s.trim();
            if !s.is_empty() {
                let Some((host, port_str)) = s.rsplit_once(':') else { return None };
                if host.is_empty() { return None; }
                let port: i64 = port_str.parse().ok()?;
                if !(1..=65535).contains(&port) { return None; }
            }
            address = s.to_string();
        }
    }
    if let Some(tv) = m.get("tls") {
        if !tv.is_null() {
            tls = tv.as_bool()?;
        }
    }
    Some(json!({"address": address, "tls": tls}))
}

fn validate_lp_references(v: Option<&Value>) -> Option<(Value, Value)> {
    let Some(v) = v else { return Some((Value::Null, json!([]))) };
    if v.is_null() { return Some((Value::Null, json!([]))); }
    let arr = v.as_array()?;
    if arr.len() > 2 { return None; }
    let mut refs = Vec::new();
    let mut status = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for it in arr {
        let m = it.as_object()?;
        let label = m.get("label").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let raw_url = m.get("url").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        if label.is_empty() || raw_url.is_empty() { return None; }
        let u = url::Url::parse(&raw_url).ok()?;
        if !(u.scheme() == "http" || u.scheme() == "https") || u.host_str().map(|h| h.is_empty()).unwrap_or(true) {
            return None;
        }
        if !seen.insert(raw_url.clone()) { return None; }
        refs.push(json!({"label": label, "url": raw_url}));
        status.push(json!({"reachable": false}));
    }
    Some((Value::Array(refs), Value::Array(status)))
}

fn settings_data(st: &Value) -> Value {
    let s = st.get("settings").cloned().unwrap_or_else(default_lp_settings);
    let caps = json!({
        "cloudflared": false, "cron": true, "docker": false, "eventcenter": true, "frp": false,
        "history": true, "iconlib": true, "logscenter": true, "portforward": true, "rclone": false,
        "storagemanagement": true, "stun": true, "web": true, "wol": true
    });
    let network = s.get("network").cloned().unwrap_or_else(|| json!({"prefixes": null, "trustedProxies": null}));
    let network = json!({
        "prefixes": network.get("prefixes").cloned().unwrap_or(Value::Null),
        "trustedProxies": network.get("trustedProxies").cloned().unwrap_or(Value::Null)
    });
    let refs = s.get("references").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let status = s.get("referenceStatus").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let history = s.get("historyStatus").cloned().unwrap_or_else(|| json!({"cleaning": false, "releasedBytes": 0}));
    let listener = s.get("listener").cloned().unwrap_or_else(|| json!({"address": "", "tls": false}));
    let listening = s.get("listening").cloned().unwrap_or_else(|| json!({"address": "", "tls": false}));
    let retention = s.get("retention").cloned().unwrap_or(Value::Null);
    json!({
        "revision": s.get("revision").cloned().unwrap_or(Value::Null),
        "capabilities": caps,
        "network": network,
        "listener": {"address": listener.get("address").cloned().unwrap_or(json!("")), "tls": listener.get("tls").cloned().unwrap_or(json!(false))},
        "listening": {"address": listening.get("address").cloned().unwrap_or(json!("")), "tls": listening.get("tls").cloned().unwrap_or(json!(false))},
        "retention": retention,
        "references": refs,
        "referenceStatus": status,
        "historyStatus": history,
        "usedBytes": st.get("usedBytes").cloned().unwrap_or(json!(1916))
    })
}

async fn handle_lp_settings(state: &Arc<AppState>, method: &Method, body: &[u8]) -> Response {
    if method == Method::GET {
        let data_dir = state.data_dir.clone();
        let data = tokio::task::spawn_blocking(move || {
            let _g = LP_LOCK.lock();
            let st = load_lp_state(&data_dir);
            settings_data(&st)
        })
        .await
        .unwrap_or(Value::Null);
        return lp_data(StatusCode::OK, data);
    }
    if method != Method::PUT {
        return plain_404_ok();
    }
    let Ok(body_map) = super::luckypanel::body_map_raw(body) else {
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    };
    let body_v = Value::Object(body_map);
    let data_dir = state.data_dir.clone();
    let outcome = tokio::task::spawn_blocking(move || -> Result<Value, &'static str> {
        let _g = LP_LOCK.lock();
        let mut st = load_lp_state(&data_dir);
        let cur_rev = st.pointer("/settings/revision").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let rev = body_v.get("expectedRevision").and_then(|v| v.as_str()).unwrap_or("");
        if rev.is_empty() || rev != cur_rev {
            return Err("conflict");
        }
        let Some(retention) = validate_lp_retention(body_v.get("retention")) else {
            return Err("invalid");
        };
        let mut net = json!({});
        if let Some(nv) = body_v.get("network") {
            if !nv.is_null() {
                let Some(nm) = nv.as_object() else { return Err("invalid") };
                let prefixes = match valid_cidr_list(nm.get("prefixes")) {
                    Ok(v) => v,
                    Err(_) => return Err("invalid"),
                };
                let proxies = match valid_cidr_list(nm.get("trustedProxies")) {
                    Ok(v) => v,
                    Err(_) => return Err("invalid"),
                };
                net = json!({
                    "prefixes": prefixes.map(Value::from).unwrap_or(Value::Null),
                    "trustedProxies": proxies.map(Value::from).unwrap_or(Value::Null)
                });
            } else {
                net = json!({"prefixes": null, "trustedProxies": null});
            }
        } else {
            net = json!({"prefixes": null, "trustedProxies": null});
        }
        let (refs, ref_status) = if body_v.get("references").is_some() {
            match validate_lp_references(body_v.get("references")) {
                Some(v) => v,
                None => return Err("invalid"),
            }
        } else {
            (Value::Null, json!([]))
        };
        let listener = if body_v.get("listener").is_some() {
            match validate_lp_listener(body_v.get("listener")) {
                Some(v) => v,
                None => return Err("invalid"),
            }
        } else {
            st.pointer("/settings/listener").cloned().unwrap_or_else(|| json!({"address": "", "tls": false}))
        };
        let listening = st.pointer("/settings/listening").cloned().unwrap_or_else(|| json!({"address": "", "tls": false}));
        let new_settings = json!({
            "revision": new_lp_id(),
            "network": net,
            "listener": listener,
            "listening": listening,
            "retention": retention,
            "references": refs,
            "referenceStatus": ref_status,
            "historyStatus": {"cleaning": false, "releasedBytes": 0}
        });
        if let Some(o) = st.as_object_mut() {
            o.insert("settings".into(), new_settings);
            let _ = o;
        }
        st["usedBytes"] = json!(1917);
        save_lp_state(&data_dir, &st).map_err(|_| "invalid")?;
        Ok(settings_data(&st))
    })
    .await
    .unwrap_or(Err("invalid"));
    match outcome {
        Ok(data) => lp_data(StatusCode::OK, data),
        Err("conflict") => lp_error(StatusCode::CONFLICT, "revisionConflict"),
        Err(_) => lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
    }
}

async fn handle_lp_listener(state: &Arc<AppState>, method: &Method, body: &[u8]) -> Response {
    if method != Method::PUT {
        return plain(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed\n");
    }
    let Ok(m) = super::luckypanel::body_map_raw(body) else {
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    };
    let body_v = Value::Object(m);
    let data_dir = state.data_dir.clone();
    let outcome = tokio::task::spawn_blocking(move || -> Result<Value, &'static str> {
        let _g = LP_LOCK.lock();
        let mut st = load_lp_state(&data_dir);
        let cur_rev = st.pointer("/settings/revision").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let rev = body_v.get("expectedRevision").and_then(|v| v.as_str()).unwrap_or("");
        if rev.is_empty() || rev != cur_rev { return Err("conflict"); }
        let Some(listener) = validate_lp_listener(body_v.get("listener")) else {
            return Err("invalid");
        };
        if let Some(s) = st.pointer_mut("/settings").and_then(|v| v.as_object_mut()) {
            s.insert("listener".into(), listener);
            s.insert("revision".into(), json!(new_lp_id()));
        }
        st["usedBytes"] = json!(1917);
        save_lp_state(&data_dir, &st).map_err(|_| "invalid")?;
        Ok(settings_data(&st))
    })
    .await
    .unwrap_or(Err("invalid"));
    match outcome {
        Ok(data) => lp_data(StatusCode::OK, data),
        Err("conflict") => lp_error(StatusCode::CONFLICT, "revisionConflict"),
        Err(_) => lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
    }
}

async fn handle_lp_reference_check(state: &Arc<AppState>, method: &Method, body: &[u8]) -> Response {
    if method != Method::POST {
        return plain_404_ok();
    }
    let _ = body;
    let data_dir = state.data_dir.clone();
    let refs = tokio::task::spawn_blocking(move || {
        let _g = LP_LOCK.lock();
        let st = load_lp_state(&data_dir);
        let refs = st
            .pointer("/settings/references")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        refs
    })
    .await
    .unwrap_or_default();
    if refs.is_empty() {
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    }
    let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(4)).build().ok();
    let now = chrono::Utc::now().timestamp_millis();
    let mut statuses = Vec::new();
    for r in refs {
        let url = r.get("url").and_then(|v| v.as_str()).unwrap_or("");
        let mut reachable = false;
        if let (Some(c), false) = (&client, url.is_empty()) {
            if let Ok(resp) = c.get(url).send().await {
                let _ = resp.bytes().await;
                reachable = true;
            }
        }
        if reachable {
            statuses.push(json!({"reachable": true, "checkedAt": now, "lastSuccess": now}));
        } else {
            statuses.push(json!({"reachable": false, "checkedAt": now, "lastFailure": now}));
        }
    }
    let statuses_c = Value::Array(statuses.clone());
    let data_dir = state.data_dir.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let _g = LP_LOCK.lock();
        let mut st = load_lp_state(&data_dir);
        if let Some(s) = st.pointer_mut("/settings").and_then(|v| v.as_object_mut()) {
            s.insert("referenceStatus".into(), statuses_c);
        }
        let _ = st["usedBytes"] = json!(1917);
        save_lp_state(&data_dir, &st);
    })
    .await;
    lp_data(StatusCode::OK, Value::Array(statuses))
}

// ---------------------------------------------------------------------------
// Monitor library
// ---------------------------------------------------------------------------

async fn handle_monitor_library(state: &Arc<AppState>, method: &Method, parts: &[String], uri: &Uri, body: &[u8]) -> Response {
    if parts.len() == 2 && parts[1] == "types" {
        if method != Method::GET {
            return plain_404_ok();
        }
        return lp_data(StatusCode::OK, lp_monitor_types());
    }
    if parts.len() < 2 || parts[1] != "definitions" {
        return plain_404_ok();
    }
    if parts.len() == 2 {
        if method == Method::GET {
            let data_dir = state.data_dir.clone();
            let data = tokio::task::spawn_blocking(move || {
                let _g = LP_LOCK.lock();
                let st = load_lp_state(&data_dir);
                let mut list = Vec::new();
                if let Some(order) = st.get("monitorOrder").and_then(|v| v.as_array()) {
                    for id in order {
                        if let Some(id) = id.as_str() {
                            if let Some(m) = st.pointer("/monitors").and_then(|ms| ms.get(id)) {
                                list.push(m.clone());
                            }
                        }
                    }
                }
                Value::Array(list)
            })
            .await
            .unwrap_or_else(|_| json!([]));
            return lp_data(StatusCode::OK, data);
        }
        if method == Method::POST {
            let Ok(m) = super::luckypanel::body_map_raw(body) else {
                return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
            };
            let id = new_lp_id();
            let rev = new_lp_id();
            let Some(monitor) = build_lp_monitor(&m, &id, &rev, None) else {
                return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
            };
            let data_dir = state.data_dir.clone();
            let monitor_c = monitor.clone();
            let id_c = id.clone();
            let outcome = tokio::task::spawn_blocking(move || -> Result<(), String> {
                let _g = LP_LOCK.lock();
                let mut st = load_lp_state(&data_dir);
                st.pointer_mut("/monitors").and_then(|v| v.as_object_mut()).ok_or("state")?.insert(id_c.clone(), monitor_c);
                st.pointer_mut("/monitorOrder").and_then(|v| v.as_array_mut()).ok_or("state")?.push(json!(id_c));
                save_lp_state(&data_dir, &st)
            })
            .await;
            if !matches!(outcome, Ok(Ok(()))) {
                return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
            }
            return lp_data(StatusCode::CREATED, json!({"monitor": monitor}));
        }
        return plain_404_ok();
    }
    let id = parts[2].clone();
    if parts.len() == 4 && parts[3] == "history" {
        if method != Method::GET {
            return plain_404_ok();
        }
        let data_dir = state.data_dir.clone();
        let id_c = id.clone();
        let exists = tokio::task::spawn_blocking(move || {
            let _g = LP_LOCK.lock();
            let st = load_lp_state(&data_dir);
            st.pointer("/monitors").and_then(|m| m.get(&id_c)).is_some()
        })
        .await
        .unwrap_or(false);
        if !exists {
            return lp_error(StatusCode::NOT_FOUND, "resourceNotFound");
        }
        let now = chrono::Utc::now().timestamp_millis();
        let mut from = now - 24 * 3600 * 1000;
        if let Some(f) = super::q(uri, "from").and_then(|s| s.parse::<i64>().ok()) {
            from = f;
        }
        let step = 3600_000i64;
        if from > now { from = now - step; }
        let mut points = Vec::new();
        let mut t = from;
        while t <= now {
            points.push(json!({"time": t, "windowMs": 3600000i64, "state": "unknown"}));
            t += step;
        }
        if points.is_empty() {
            points.push(json!({"time": now, "windowMs": 3600000i64, "state": "unknown"}));
        }
        return lp_data(StatusCode::OK, Value::Array(points));
    }
    if parts.len() != 3 {
        return plain_404_ok();
    }
    match method {
        m if m == Method::GET => {
            let data_dir = state.data_dir.clone();
            let id_c = id.clone();
            let res = tokio::task::spawn_blocking(move || {
                let _g = LP_LOCK.lock();
                let st = load_lp_state(&data_dir);
                st.pointer("/monitors").and_then(|m| m.get(&id_c)).cloned()
            })
            .await
            .unwrap_or(None);
            match res {
                Some(m) => lp_data(StatusCode::OK, json!({"monitor": m})),
                None => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
            }
        }
        m if m == Method::PUT => {
            let Ok(bm) = super::luckypanel::body_map_raw(body) else {
                return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
            };
            let data_dir = state.data_dir.clone();
            let id_c = id.clone();
            let outcome = tokio::task::spawn_blocking(move || -> Result<Value, &'static str> {
                let _g = LP_LOCK.lock();
                let mut st = load_lp_state(&data_dir);
                let existing = st.pointer("/monitors").and_then(|m| m.get(&id_c)).cloned();
                let Some(existing) = existing else { return Err("missing") };
                let cur_rev = existing.get("revision").and_then(|v| v.as_str()).unwrap_or("");
                let rev = bm.get("expectedRevision").and_then(|v| v.as_str()).unwrap_or("");
                if rev.is_empty() || rev != cur_rev { return Err("conflict"); }
                let next = build_lp_monitor(&bm, &id_c, &new_lp_id(), Some(&existing))
                    .ok_or("invalid")?;
                st.pointer_mut("/monitors").and_then(|m| m.as_object_mut()).unwrap().insert(id_c, next.clone());
                save_lp_state(&data_dir, &st).map_err(|_| "invalid")?;
                Ok(next)
            })
            .await
            .unwrap_or(Err("invalid"));
            match outcome {
                Ok(m) => lp_data(StatusCode::OK, json!({"monitor": m})),
                Err("missing") => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
                Err("conflict") => lp_error(StatusCode::CONFLICT, "revisionConflict"),
                Err(_) => lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
            }
        }
        m if m == Method::DELETE => {
            let rev = super::q(uri, "expectedRevision").unwrap_or_default();
            let data_dir = state.data_dir.clone();
            let id_c = id.clone();
            let outcome = tokio::task::spawn_blocking(move || -> Result<(), &'static str> {
                let _g = LP_LOCK.lock();
                let mut st = load_lp_state(&data_dir);
                let existing = st.pointer("/monitors").and_then(|m| m.get(&id_c)).cloned();
                let Some(existing) = existing else { return Err("missing") };
                let cur_rev = existing.get("revision").and_then(|v| v.as_str()).unwrap_or("");
                if rev.is_empty() || rev != cur_rev { return Err("conflict"); }
                st.pointer_mut("/monitors").and_then(|m| m.as_object_mut()).unwrap().remove(&id_c);
                if let Some(order) = st.pointer_mut("/monitorOrder").and_then(|v| v.as_array_mut()) {
                    order.retain(|x| x.as_str() != Some(id_c.as_str()));
                }
                save_lp_state(&data_dir, &st).map_err(|_| "invalid")?;
                Ok(())
            })
            .await
            .unwrap_or(Err("invalid"));
            match outcome {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err("missing") => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
                Err("conflict") => lp_error(StatusCode::CONFLICT, "revisionConflict"),
                Err(_) => lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
            }
        }
        _ => plain(StatusCode::NOT_FOUND, "404 page not found\n"),
    }
}

// ---------------------------------------------------------------------------
// Panels and panel subresources
// ---------------------------------------------------------------------------

fn lp_default_layout(title: &str, kind: &str) -> Value {
    json!({
        "id": new_lp_id(),
        "title": title,
        "target": {"kind": kind},
        "disabledPages": null,
        "frontend": {"appearance": {}},
        "navigation": null,
        "monitorGroups": null,
        "serviceGroups": null,
        "files": {
            "published": {"mode": "", "entries": null},
            "workspace": {"mode": "", "entries": null},
            "actions": null
        }
    })
}

fn new_lp_panel_draft(title: &str) -> Value {
    json!({
        "autoIcons": true,
        "title": title,
        "features": ["navigation"],
        "anonymousFeatures": [],
        "audienceRefs": null,
        "groupPriority": null,
        "frontend": {"package": "default", "appearance": {}},
        "userFrontends": {},
        "layouts": [lp_default_layout("匿名访客", "anonymous"), lp_default_layout("登录默认", "signedInDefault")],
        "monitors": {},
        "services": {}
    })
}

fn validate_lp_panel_draft(draft: &Map<String, Value>) -> bool {
    let allowed = [
        "autoIcons", "title", "features", "anonymousFeatures", "audienceRefs", "groupPriority",
        "frontend", "userFrontends", "layouts", "monitors", "services",
    ];
    for k in draft.keys() {
        if !allowed.contains(&k.as_str()) { return false; }
    }
    let Some(title) = draft.get("title").and_then(|v| v.as_str()) else { return false };
    if title.trim().is_empty() { return false; }
    if let Some(v) = draft.get("autoIcons") {
        if !v.is_boolean() { return false; }
    }
    for k in ["features", "anonymousFeatures"] {
        if let Some(v) = draft.get(k) {
            if !v.is_null() && !v.is_array() { return false; }
        }
    }
    if let Some(v) = draft.get("layouts") {
        if !v.is_null() && !v.is_array() { return false; }
    }
    for k in ["monitors", "services", "frontend", "userFrontends"] {
        if let Some(v) = draft.get(k) {
            if !v.is_null() && !v.is_object() { return false; }
        }
    }
    true
}

fn panel_data(p: &Value) -> Value {
    json!({
        "panelId": p.get("panelId").cloned().unwrap_or(Value::Null),
        "draftRevision": p.get("draftRevision").cloned().unwrap_or(Value::Null),
        "publishedRevision": p.get("publishedRevision").cloned().unwrap_or(json!("")),
        "draft": p.get("draft").cloned().unwrap_or(json!({}))
    })
}

fn panel_summary(p: &Value) -> Value {
    let title = p.pointer("/draft/title").and_then(|v| v.as_str()).unwrap_or("");
    json!({
        "panelId": p.get("panelId").cloned().unwrap_or(Value::Null),
        "title": title,
        "draftRevision": p.get("draftRevision").cloned().unwrap_or(Value::Null),
        "publishedRevision": p.get("publishedRevision").cloned().unwrap_or(json!(""))
    })
}

fn get_panel<'a>(st: &'a Value, pid: &str) -> Option<&'a Value> {
    st.pointer("/panels").and_then(|p| p.get(pid))
}

fn get_panel_mut<'a>(st: &'a mut Value, pid: &str) -> Option<&'a mut Value> {
    st.pointer_mut("/panels").and_then(|p| p.as_object_mut()).and_then(|m| m.get_mut(pid))
}

fn parse_zip_entries(data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let eocd = data.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    if eocd + 22 > data.len() { return None; }
    let total = u16::from_le_bytes([data[eocd + 10], data[eocd + 11]]) as usize;
    let mut off = u32::from_le_bytes([data[eocd + 16], data[eocd + 17], data[eocd + 18], data[eocd + 19]]) as usize;
    let mut out = Vec::new();
    for _ in 0..total {
        if off + 46 > data.len() || &data[off..off + 4] != b"PK\x01\x02" { return None; }
        let method = u16::from_le_bytes([data[off + 10], data[off + 11]]);
        let csize = u32::from_le_bytes([data[off + 20], data[off + 21], data[off + 22], data[off + 23]]) as usize;
        let nlen = u16::from_le_bytes([data[off + 28], data[off + 29]]) as usize;
        let elen = u16::from_le_bytes([data[off + 30], data[off + 31]]) as usize;
        let clen = u16::from_le_bytes([data[off + 32], data[off + 33]]) as usize;
        let loff = u32::from_le_bytes([data[off + 42], data[off + 43], data[off + 44], data[off + 45]]) as usize;
        if off + 46 + nlen > data.len() { return None; }
        let name = String::from_utf8_lossy(&data[off + 46..off + 46 + nlen]).to_string();
        if loff + 30 > data.len() || &data[loff..loff + 4] != b"PK\x03\x04" { return None; }
        let lnlen = u16::from_le_bytes([data[loff + 26], data[loff + 27]]) as usize;
        let lelen = u16::from_le_bytes([data[loff + 28], data[loff + 29]]) as usize;
        let start = loff + 30 + lnlen + lelen;
        if start + csize > data.len() { return None; }
        let comp = &data[start..start + csize];
        let bytes = match method {
            0 => comp.to_vec(),
            8 => {
                let mut dec = DeflateDecoder::new(comp);
                let mut buf = Vec::new();
                if dec.read_to_end(&mut buf).is_err() { return None; }
                buf
            }
            _ => return None,
        };
        out.push((name, bytes));
        off += 46 + nlen + elen + clen;
    }
    Some(out)
}

async fn handle_panels(state: &Arc<AppState>, method: &Method, parts: &[String], uri: &Uri, body: &[u8]) -> Response {
    let data_dir = state.data_dir.clone();
    if parts.len() == 1 {
        match method {
            m if m == Method::GET => {
                let data = tokio::task::spawn_blocking(move || {
                    let _g = LP_LOCK.lock();
                    let st = load_lp_state(&data_dir);
                    let mut list = Vec::new();
                    if let Some(order) = st.get("panelOrder").and_then(|v| v.as_array()) {
                        for id in order {
                            if let Some(id) = id.as_str() {
                                if let Some(p) = get_panel(&st, id) {
                                    list.push(panel_summary(p));
                                }
                            }
                        }
                    }
                    Value::Array(list)
                })
                .await
                .unwrap_or_else(|_| json!([]));
                return lp_data(StatusCode::OK, data);
            }
            m if m == Method::POST => {
                let Ok(bm) = super::luckypanel::body_map_raw(body) else {
                    return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
                };
                if bm.keys().any(|k| k != "title") {
                    return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
                }
                let title = bm.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if title.trim().is_empty() {
                    return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
                }
                let pid = new_lp_id();
                let p = json!({
                    "panelId": pid, "draftRevision": new_lp_id(), "publishedRevision": "",
                    "draft": new_lp_panel_draft(&title), "images": [], "bindings": [], "frontends": []
                });
                let pid_c = pid.clone();
                let p_c = p.clone();
                let outcome = tokio::task::spawn_blocking(move || -> Result<(), String> {
                    let _g = LP_LOCK.lock();
                    let mut st = load_lp_state(&data_dir);
                    st.pointer_mut("/panels").and_then(|v| v.as_object_mut()).ok_or("state")?.insert(pid_c.clone(), p_c);
                    st.pointer_mut("/panelOrder").and_then(|v| v.as_array_mut()).ok_or("state")?.push(json!(pid_c));
                    save_lp_state(&data_dir, &st)
                })
                .await;
                if !matches!(outcome, Ok(Ok(()))) {
                    return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
                }
                return lp_data(StatusCode::CREATED, panel_data(&p));
            }
            _ => return plain_404_ok(),
        }
    }
    let pid = parts[1].clone();
    if parts.len() == 2 {
        match method {
            m if m == Method::GET => {
                let data = tokio::task::spawn_blocking(move || {
                    let _g = LP_LOCK.lock();
                    let st = load_lp_state(&data_dir);
                    get_panel(&st, &pid).map(panel_data)
                })
                .await
                .unwrap_or(None);
                return match data {
                    Some(d) => lp_data(StatusCode::OK, d),
                    None => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
                };
            }
            m if m == Method::PUT => {
                let Ok(bm) = super::luckypanel::body_map_raw(body) else {
                    return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
                };
                let body_v = Value::Object(bm);
                let outcome = tokio::task::spawn_blocking(move || -> Result<Value, &'static str> {
                    let _g = LP_LOCK.lock();
                    let mut st = load_lp_state(&data_dir);
                    let existing = get_panel(&st, &pid).cloned().ok_or("missing")?;
                    let cur_rev = existing.get("draftRevision").and_then(|v| v.as_str()).unwrap_or("");
                    let rev = body_v.get("expectedRevision").and_then(|v| v.as_str()).unwrap_or("");
                    if rev.is_empty() || rev != cur_rev { return Err("conflict"); }
                    let draft = match body_v.get("draft") {
                        Some(Value::Object(d)) if validate_lp_panel_draft(d) => Value::Object(d.clone()),
                        _ => return Err("invalid"),
                    };
                    let p = get_panel_mut(&mut st, &pid).ok_or("missing")?;
                    let po = p.as_object_mut().ok_or("missing")?;
                    po.insert("draft".into(), draft);
                    po.insert("draftRevision".into(), json!(new_lp_id()));
                    let data = panel_data(p);
                    save_lp_state(&data_dir, &st).map_err(|_| "invalid")?;
                    Ok(data)
                })
                .await
                .unwrap_or(Err("invalid"));
                return match outcome {
                    Ok(d) => lp_data(StatusCode::OK, d),
                    Err("missing") => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
                    Err("conflict") => lp_error(StatusCode::CONFLICT, "revisionConflict"),
                    Err(_) => lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
                };
            }
            m if m == Method::DELETE => {
                let rev = super::q(uri, "expectedRevision").unwrap_or_default();
                let outcome = tokio::task::spawn_blocking(move || -> Result<(), &'static str> {
                    let _g = LP_LOCK.lock();
                    let mut st = load_lp_state(&data_dir);
                    let existing = get_panel(&st, &pid).cloned().ok_or("missing")?;
                    let cur_rev = existing.get("draftRevision").and_then(|v| v.as_str()).unwrap_or("");
                    if rev.is_empty() || rev != cur_rev { return Err("conflict"); }
                    st.pointer_mut("/panels").and_then(|v| v.as_object_mut()).unwrap().remove(&pid);
                    if let Some(order) = st.pointer_mut("/panelOrder").and_then(|v| v.as_array_mut()) {
                        order.retain(|x| x.as_str() != Some(pid.as_str()));
                    }
                    save_lp_state(&data_dir, &st).map_err(|_| "invalid")?;
                    let _ = std::fs::remove_dir_all(data_dir.join("lightpaneldb").join("images").join(&pid));
                    Ok(())
                })
                .await
                .unwrap_or(Err("invalid"));
                return match outcome {
                    Ok(()) => StatusCode::NO_CONTENT.into_response(),
                    Err("missing") => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
                    Err("conflict") => lp_error(StatusCode::CONFLICT, "revisionConflict"),
                    Err(_) => lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
                };
            }
            _ => return plain_404_ok(),
        }
    }
    if parts.len() < 3 {
        return plain_404_ok();
    }
    let sub = parts[2].as_str();
    match (parts.len(), sub) {
        (3, "release") => {
            if method != Method::POST {
                return plain_404_ok();
            }
            let Ok(bm) = super::luckypanel::body_map_raw(body) else {
                return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
            };
            let body_v = Value::Object(bm);
            let outcome = tokio::task::spawn_blocking(move || -> Result<Value, &'static str> {
                let _g = LP_LOCK.lock();
                let mut st = load_lp_state(&data_dir);
                let existing = get_panel(&st, &pid).cloned().ok_or("missing")?;
                let cur_rev = existing.get("draftRevision").and_then(|v| v.as_str()).unwrap_or("");
                let rev = body_v.get("expectedRevision").and_then(|v| v.as_str()).unwrap_or("");
                if rev.is_empty() || rev != cur_rev { return Err("conflict"); }
                if let Some(val) = body_v.get("expectedPublishedRevision") {
                    let Some(s) = val.as_str() else { return Err("conflict") };
                    if s != existing.get("publishedRevision").and_then(|v| v.as_str()).unwrap_or("") {
                        return Err("conflict");
                    }
                }
                let p = get_panel_mut(&mut st, &pid).ok_or("missing")?;
                let po = p.as_object_mut().ok_or("missing")?;
                let draft_rev = po.get("draftRevision").cloned().unwrap_or(json!(""));
                po.insert("publishedRevision".into(), draft_rev);
                let data = panel_data(p);
                save_lp_state(&data_dir, &st).map_err(|_| "invalid")?;
                Ok(data)
            })
            .await
            .unwrap_or(Err("invalid"));
            match outcome {
                Ok(d) => lp_data(StatusCode::OK, d),
                Err("missing") => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
                Err("conflict") => lp_error(StatusCode::CONFLICT, "revisionConflict"),
                Err(_) => lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
            }
        }
        (3, "candidates") => {
            if method != Method::GET {
                return plain_404_ok();
            }
            handle_candidates(state, &pid, uri).await
        }
        (3, "bindings") => handle_bindings(state, method, &pid, body).await,
        (5, "bindings") if parts[4] == "metric-fields" => {
            if method != Method::GET {
                return plain_404_ok();
            }
            let binding_ref = parts[3].clone();
            let found = tokio::task::spawn_blocking(move || {
                let _g = LP_LOCK.lock();
                let st = load_lp_state(&data_dir);
                let Some(p) = get_panel(&st, &pid) else { return false };
                p.get("bindings").and_then(|v| v.as_array()).map(|a| {
                    a.iter().any(|b| b.get("bindingRef").and_then(|v| v.as_str()) == Some(binding_ref.as_str()))
                }).unwrap_or(false)
            })
            .await
            .unwrap_or(false);
            if !found {
                lp_error(StatusCode::NOT_FOUND, "resourceNotFound")
            } else {
                lp_data(StatusCode::OK, json!([]))
            }
        }
        (3, "frontends") => handle_frontends(state, method, &pid, body).await,
        (5, "frontends") if parts[4] == "download" => {
            if method != Method::GET {
                return plain_404_ok();
            }
            let pkg = parts[3].clone();
            let panel_exists = tokio::task::spawn_blocking({
                let data_dir = data_dir.clone();
                let pid = pid.clone();
                move || {
                    let _g = LP_LOCK.lock();
                    let st = load_lp_state(&data_dir);
                    get_panel(&st, &pid).is_some()
                }
            })
            .await
            .unwrap_or(false);
            if !panel_exists {
                return lp_error(StatusCode::NOT_FOUND, "resourceNotFound");
            }
            let payload: Option<Vec<u8>> = if pkg == "default" {
                if super::q(uri, "kind").as_deref() == Some("theme") {
                    Some(DEFAULT_THEME_EXPORT_ZIP.to_vec())
                } else {
                    Some(DEFAULT_THEME_ZIP.to_vec())
                }
            } else {
                let data_dir = state.data_dir.clone();
                let pid_c = pid.clone();
                let pkg_c = pkg.clone();
                tokio::task::spawn_blocking(move || {
                    let _g = LP_LOCK.lock();
                    let st = load_lp_state(&data_dir);
                    let p = get_panel(&st, &pid_c)?;
                    let exists = p.get("frontends").and_then(|v| v.as_array()).map(|a| {
                        a.iter().any(|f| f.get("id").and_then(|v| v.as_str()) == Some(pkg_c.as_str()))
                    }).unwrap_or(false);
                    if !exists { return None; }
                    std::fs::read(data_dir.join("lightpaneldb").join("frontends").join(format!("{}.zip", pkg_c))).ok()
                })
                .await
                .unwrap_or(None)
            };
            match payload {
                Some(b) => Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/zip")
                    .header(header::CONTENT_LENGTH, b.len().to_string())
                    .body(Body::from(b))
                    .unwrap(),
                None => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
            }
        }
        (3, "images") => handle_images_list(state, method, &pid).await,
        (4, "images") if parts[3] == "uploads" => handle_image_upload(state, method, &pid, uri, body).await,
        (4, "images") if parts[3] == "links" => handle_image_link(state, method, &pid, body).await,
        (5, "images") if parts[4] == "content" => handle_image_content(state, method, &pid, &parts[3]).await,
        (5, "images") if parts[4] == "localize" => handle_image_localize(state, method, &pid, &parts[3]).await,
        (3, "mounts") => handle_mounts(state, method, &pid, body).await,
        (3, "previews") => {
            if method != Method::POST {
                return plain_404_ok();
            }
            let exists = tokio::task::spawn_blocking({
                let data_dir = data_dir.clone();
                let pid = pid.clone();
                move || {
                    let _g = LP_LOCK.lock();
                    let st = load_lp_state(&data_dir);
                    get_panel(&st, &pid).is_some()
                }
            })
            .await
            .unwrap_or(false);
            if !exists {
                lp_error(StatusCode::NOT_FOUND, "resourceNotFound")
            } else {
                lp_error(StatusCode::SERVICE_UNAVAILABLE, "sourceUnavailable")
            }
        }
        (4, "navigation") if parts[3] == "import" => handle_nav_import(state, method, &pid, body).await,
        _ => plain(StatusCode::NOT_FOUND, "404 page not found\n"),
    }
}

async fn handle_candidates(state: &Arc<AppState>, pid: &str, uri: &Uri) -> Response {
    let kind = super::q(uri, "kind").unwrap_or_default();
    let intent = super::q(uri, "intent").unwrap_or_default();
    let data_dir = state.data_dir.clone();
    let pid_c = pid.to_string();
    let kind_c = kind.clone();
    let intent_c = intent.clone();
    let outcome = tokio::task::spawn_blocking(move || -> Result<(), &'static str> {
        let _g = LP_LOCK.lock();
        let st = load_lp_state(&data_dir);
        if !pid_c.is_empty() && get_panel(&st, &pid_c).is_none() {
            return Err("missing");
        }
        if !matches!(kind_c.as_str(), "webNavigation" | "user" | "group" | "mount") {
            return Err("invalid");
        }
        if !intent_c.is_empty() {
            if kind_c != "webNavigation" { return Err("missing"); }
            let exists = st.pointer("/navigationIntents").and_then(|v| v.get(&intent_c)).is_some();
            if !exists { return Err("missing"); }
        }
        Ok(())
    })
    .await
    .unwrap_or(Err("invalid"));
    match outcome {
        Ok(()) => lp_data(StatusCode::OK, json!([])),
        Err("missing") => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
        Err(_) => lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
    }
}

async fn handle_bindings(state: &Arc<AppState>, method: &Method, pid: &str, body: &[u8]) -> Response {
    let data_dir = state.data_dir.clone();
    let pid_c = pid.to_string();
    if method == Method::GET {
        let res = tokio::task::spawn_blocking(move || {
            let _g = LP_LOCK.lock();
            let st = load_lp_state(&data_dir);
            get_panel(&st, &pid_c).map(|p| p.get("bindings").cloned().unwrap_or_else(|| json!([])))
        })
        .await
        .unwrap_or(None);
        return match res {
            Some(b) => lp_data(StatusCode::OK, b),
            None => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
        };
    }
    if method == Method::POST {
        let Ok(bm) = super::luckypanel::body_map_raw(body) else {
            return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
        };
        let exists = tokio::task::spawn_blocking(move || {
            let _g = LP_LOCK.lock();
            let st = load_lp_state(&data_dir);
            get_panel(&st, &pid_c).is_some()
        })
        .await
        .unwrap_or(false);
        if !exists {
            return lp_error(StatusCode::NOT_FOUND, "resourceNotFound");
        }
        let ref_ = bm.get("candidateRef").and_then(|v| v.as_str()).unwrap_or("");
        if !ref_.is_empty() {
            return lp_error(StatusCode::NOT_FOUND, "resourceNotFound");
        }
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    }
    plain_404_ok()
}

async fn handle_mounts(state: &Arc<AppState>, method: &Method, pid: &str, body: &[u8]) -> Response {
    if method != Method::POST {
        return plain_404_ok();
    }
    let Ok(bm) = super::luckypanel::body_map_raw(body) else {
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    };
    let title = bm.get("title").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let path_raw = bm.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let writable = match bm.get("writable") {
        Some(Value::Bool(b)) => *b,
        Some(_) => return lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
        None => false,
    };
    let p = Path::new(path_raw);
    if title.is_empty() || !p.is_absolute() {
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::RootDir => clean.push("/"),
            Component::Normal(c) => clean.push(c),
            Component::CurDir => {}
            Component::ParentDir => { clean.pop(); }
            Component::Prefix(_) => {}
        }
    }
    let clean_s = clean.to_string_lossy().to_string();
    if clean_s != "/workspace" && !clean_s.starts_with("/workspace/") {
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    }
    let binding = json!({
        "bindingRef": new_lp_id(), "title": title, "kind": "mount", "writable": writable
    });
    let data_dir = state.data_dir.clone();
    let pid_c = pid.to_string();
    let binding_c = binding.clone();
    let outcome = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let _g = LP_LOCK.lock();
        let mut st = load_lp_state(&data_dir);
        let p = get_panel_mut(&mut st, &pid_c).ok_or("missing")?;
        p.as_object_mut().ok_or("missing")?.get_mut("bindings").and_then(|v| v.as_array_mut()).ok_or("state")?.push(binding_c);
        save_lp_state(&data_dir, &st)
    })
    .await;
    match outcome {
        Ok(Ok(())) => lp_data(StatusCode::CREATED, binding),
        Ok(Err(ref e)) if e == "missing" => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
        _ => lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
    }
}

async fn handle_images_list(state: &Arc<AppState>, method: &Method, pid: &str) -> Response {
    if method != Method::GET {
        return plain_404_ok();
    }
    let data_dir = state.data_dir.clone();
    let pid_c = pid.to_string();
    let res = tokio::task::spawn_blocking(move || {
        let _g = LP_LOCK.lock();
        let st = load_lp_state(&data_dir);
        get_panel(&st, &pid_c).map(|p| {
            p.get("images").and_then(|v| v.as_array()).map(|a| {
                a.iter().map(|im| json!({
                    "ref": im.get("ref").cloned().unwrap_or(Value::Null),
                    "name": im.get("name").cloned().unwrap_or(Value::Null),
                    "kind": im.get("kind").cloned().unwrap_or(Value::Null)
                })).collect::<Vec<_>>()
            }).unwrap_or_default()
        })
    })
    .await
    .unwrap_or(None);
    match res {
        Some(v) => lp_data(StatusCode::OK, Value::Array(v)),
        None => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
    }
}

async fn handle_image_upload(state: &Arc<AppState>, method: &Method, pid: &str, uri: &Uri, body: &[u8]) -> Response {
    if method != Method::POST {
        return plain_404_ok();
    }
    let exists = tokio::task::spawn_blocking({
        let data_dir = state.data_dir.clone();
        let pid = pid.to_string();
        move || {
            let _g = LP_LOCK.lock();
            let st = load_lp_state(&data_dir);
            get_panel(&st, &pid).is_some()
        }
    })
    .await
    .unwrap_or(false);
    if !exists {
        return lp_error(StatusCode::NOT_FOUND, "resourceNotFound");
    }
    if body.is_empty() || body.len() > 10 << 20 {
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    }
    let Some(info) = image_info(body) else {
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    };
    let ct = match info.format {
        "png" => "image/png",
        "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        _ => return lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
    };
    let name = super::q(uri, "name").filter(|s| !s.is_empty()).unwrap_or_else(|| "图片".to_string());
    let img_ref = new_lp_id();
    let data_dir = state.data_dir.clone();
    let pid_c = pid.to_string();
    let ref_c = img_ref.clone();
    let body_c = body.to_vec();
    let name_c = name.clone();
    let outcome = tokio::task::spawn_blocking(move || -> Result<(), &'static str> {
        let _g = LP_LOCK.lock();
        let dir = data_dir.join("lightpaneldb").join("images").join(&pid_c);
        std::fs::create_dir_all(&dir).map_err(|_| "invalid")?;
        std::fs::write(dir.join(&ref_c), &body_c).map_err(|_| "invalid")?;
        let mut st = load_lp_state(&data_dir);
        let p = get_panel_mut(&mut st, &pid_c).ok_or("missing")?;
        let im = json!({"ref": ref_c, "name": name_c, "kind": "local", "contentType": ct, "size": body_c.len()});
        p.as_object_mut().ok_or("missing")?.get_mut("images").and_then(|v| v.as_array_mut()).ok_or("state")?.push(im);
        save_lp_state(&data_dir, &st).map_err(|_| "invalid")?;
        Ok(())
    })
    .await;
    match outcome {
        Ok(Ok(())) => lp_data(StatusCode::CREATED, json!({"ref": img_ref, "name": name, "kind": "local"})),
        Ok(Err("missing")) => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
        _ => lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
    }
}

async fn handle_image_content(state: &Arc<AppState>, method: &Method, pid: &str, img_ref: &str) -> Response {
    if method != Method::GET {
        return plain_404_ok();
    }
    let data_dir = state.data_dir.clone();
    let pid_c = pid.to_string();
    let ref_c = img_ref.to_string();
    let res = tokio::task::spawn_blocking(move || -> Option<(Vec<u8>, String)> {
        let _g = LP_LOCK.lock();
        let st = load_lp_state(&data_dir);
        let p = get_panel(&st, &pid_c)?;
        let im = p.get("images").and_then(|v| v.as_array()).and_then(|a| {
            a.iter().find(|x| x.get("ref").and_then(|v| v.as_str()) == Some(ref_c.as_str()))
        })?;
        let ct = im.get("contentType").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("image/png").to_string();
        let b = std::fs::read(data_dir.join("lightpaneldb").join("images").join(&pid_c).join(&ref_c)).ok()?;
        Some((b, ct))
    })
    .await
    .ok()
    .flatten();
    match res {
        Some((b, ct)) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, ct)
            .header(header::CONTENT_LENGTH, b.len().to_string())
            .body(Body::from(b))
            .unwrap(),
        None => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
    }
}

async fn handle_image_localize(state: &Arc<AppState>, method: &Method, pid: &str, img_ref: &str) -> Response {
    if method != Method::POST {
        return plain_404_ok();
    }
    let data_dir = state.data_dir.clone();
    let pid_c = pid.to_string();
    let ref_c = img_ref.to_string();
    let outcome = tokio::task::spawn_blocking(move || -> Result<Value, &'static str> {
        let _g = LP_LOCK.lock();
        let mut st = load_lp_state(&data_dir);
        let p = get_panel_mut(&mut st, &pid_c).ok_or("missing")?;
        let images = p.get_mut("images").and_then(|v| v.as_array_mut()).ok_or("missing")?;
        let im = images.iter_mut().find(|x| x.get("ref").and_then(|v| v.as_str()) == Some(ref_c.as_str())).ok_or("missing")?;
        let imo = im.as_object_mut().ok_or("missing")?;
        let kind = imo.get("kind").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let mut meta = json!({
            "ref": imo.get("ref").cloned().unwrap_or(Value::Null),
            "name": imo.get("name").cloned().unwrap_or(Value::Null),
            "kind": kind
        });
        if kind != "local" {
            imo.insert("kind".into(), json!("local"));
            if let Some(m) = meta.as_object_mut() { m.insert("kind".into(), json!("local")); }
            save_lp_state(&data_dir, &st).map_err(|_| "invalid")?;
        }
        Ok(meta)
    })
    .await
    .unwrap_or(Err("invalid"));
    match outcome {
        Ok(meta) => lp_data(StatusCode::OK, meta),
        Err("missing") => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
        _ => lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
    }
}

fn is_local_host_url(u: &url::Url) -> bool {
    let host = u.host_str().unwrap_or("").to_lowercase();
    if host == "localhost" || host.ends_with(".localhost") { return true; }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_unspecified() || v4.is_link_local(),
            std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unspecified() || v6.is_unicast_link_local(),
        };
    }
    false
}

async fn handle_image_link(state: &Arc<AppState>, method: &Method, pid: &str, body: &[u8]) -> Response {
    if method != Method::POST {
        return plain_404_ok();
    }
    let Ok(bm) = super::luckypanel::body_map_raw(body) else {
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    };
    let exists = tokio::task::spawn_blocking({
        let data_dir = state.data_dir.clone();
        let pid = pid.to_string();
        move || {
            let _g = LP_LOCK.lock();
            let st = load_lp_state(&data_dir);
            get_panel(&st, &pid).is_some()
        }
    })
    .await
    .unwrap_or(false);
    if !exists {
        return lp_error(StatusCode::NOT_FOUND, "resourceNotFound");
    }
    let url_str = bm.get("url").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let Ok(u) = url::Url::parse(&url_str) else {
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    };
    if !(u.scheme() == "http" || u.scheme() == "https") || u.host_str().map(|h| h.is_empty()).unwrap_or(true) {
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    }
    let mut discover = false;
    let mut save_locally = false;
    let mut allow_lan = false;
    for (key, target) in [("discover", &mut discover), ("saveLocally", &mut save_locally), ("allowLAN", &mut allow_lan)] {
        if let Some(v) = bm.get(key) {
            let Some(b) = v.as_bool() else {
                return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
            };
            *target = b;
        }
    }
    if discover && save_locally {
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    }
    if !allow_lan && is_local_host_url(&u) {
        return lp_error(StatusCode::SERVICE_UNAVAILABLE, "sourceUnavailable");
    }
    let client = match reqwest::Client::builder().timeout(std::time::Duration::from_secs(4)).build() {
        Ok(c) => c,
        Err(_) => return lp_error(StatusCode::SERVICE_UNAVAILABLE, "sourceUnavailable"),
    };
    let resp = match client.get(u.clone()).send().await {
        Ok(r) => r,
        Err(_) => return lp_error(StatusCode::SERVICE_UNAVAILABLE, "sourceUnavailable"),
    };
    if !resp.status().is_success() {
        return lp_error(StatusCode::SERVICE_UNAVAILABLE, "sourceUnavailable");
    }
    let data = match resp.bytes().await {
        Ok(b) if !b.is_empty() && b.len() <= 10 << 20 => b.to_vec(),
        _ => return lp_error(StatusCode::SERVICE_UNAVAILABLE, "sourceUnavailable"),
    };
    let Some(info) = image_info(&data) else {
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    };
    let ct = match info.format {
        "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        _ => "image/png",
    };
    let mut name = u.path().rsplit('/').next().unwrap_or("").to_string();
    if name.is_empty() || name == "." || name == "/" { name = "图片".to_string(); }
    let img_ref = new_lp_id();
    let kind = if save_locally { "local" } else { "link" };
    let data_dir = state.data_dir.clone();
    let pid_c = pid.to_string();
    let ref_c = img_ref.clone();
    let name_c = name.clone();
    let outcome = tokio::task::spawn_blocking(move || -> Result<(), &'static str> {
        let _g = LP_LOCK.lock();
        let dir = data_dir.join("lightpaneldb").join("images").join(&pid_c);
        std::fs::create_dir_all(&dir).map_err(|_| "invalid")?;
        std::fs::write(dir.join(&ref_c), &data).map_err(|_| "invalid")?;
        let mut st = load_lp_state(&data_dir);
        let p = get_panel_mut(&mut st, &pid_c).ok_or("missing")?;
        let im = json!({"ref": ref_c, "name": name_c, "kind": kind, "contentType": ct, "size": data.len()});
        p.as_object_mut().ok_or("missing")?.get_mut("images").and_then(|v| v.as_array_mut()).ok_or("state")?.push(im);
        save_lp_state(&data_dir, &st).map_err(|_| "invalid")?;
        Ok(())
    })
    .await;
    match outcome {
        Ok(Ok(())) => lp_data(StatusCode::CREATED, json!({"ref": img_ref, "name": name, "kind": kind})),
        Ok(Err("missing")) => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
        _ => lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
    }
}

async fn handle_nav_import(state: &Arc<AppState>, method: &Method, pid: &str, body: &[u8]) -> Response {
    if method != Method::POST {
        return plain_404_ok();
    }
    let Ok(bm) = super::luckypanel::body_map_raw(body) else {
        return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
    };
    let data_dir = state.data_dir.clone();
    let pid_c = pid.to_string();
    let outcome = tokio::task::spawn_blocking(move || -> Result<(), &'static str> {
        let _g = LP_LOCK.lock();
        let st = load_lp_state(&data_dir);
        let p = get_panel(&st, &pid_c).ok_or("missing")?;
        let cur_rev = p.get("draftRevision").and_then(|v| v.as_str()).unwrap_or("");
        let rev = bm.get("expectedRevision").and_then(|v| v.as_str()).unwrap_or("");
        if rev.is_empty() || rev != cur_rev { return Err("conflict"); }
        let refs = bm.get("candidateRefs").and_then(|v| v.as_array()).map(|a| {
            a.iter().filter_map(|x| x.as_str()).filter(|s| !s.is_empty()).count()
        }).unwrap_or(0);
        if refs == 0 { return Err("invalid"); }
        let group_ref = bm.get("groupRef").and_then(|v| v.as_str()).unwrap_or("");
        let new_group = bm.get("newGroup").and_then(|v| v.as_str()).unwrap_or("");
        if !new_group.trim().is_empty() && group_ref != "new" { return Err("invalid"); }
        Err("missing")
    })
    .await
    .unwrap_or(Err("invalid"));
    match outcome {
        Ok(()) => lp_data(StatusCode::OK, json!({})),
        Err("missing") => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
        Err("conflict") => lp_error(StatusCode::CONFLICT, "revisionConflict"),
        Err(_) => lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
    }
}

async fn handle_frontends(state: &Arc<AppState>, method: &Method, pid: &str, body: &[u8]) -> Response {
    let data_dir = state.data_dir.clone();
    let pid_c = pid.to_string();
    if method == Method::GET {
        let res = tokio::task::spawn_blocking(move || {
            let _g = LP_LOCK.lock();
            let st = load_lp_state(&data_dir);
            let p = get_panel(&st, &pid_c)?;
            let mut list = vec![json!({"id": "default", "manifest": default_frontend_manifest()})];
            if let Some(custom) = p.get("frontends").and_then(|v| v.as_array()) {
                for f in custom {
                    list.push(json!({
                        "id": f.get("id").cloned().unwrap_or(Value::Null),
                        "manifest": f.get("manifest").cloned().unwrap_or(json!({}))
                    }));
                }
            }
            Some(Value::Array(list))
        })
        .await
        .unwrap_or(None);
        return match res {
            Some(v) => lp_data(StatusCode::OK, v),
            None => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
        };
    }
    if method == Method::POST {
        let exists = tokio::task::spawn_blocking({
            let data_dir = state.data_dir.clone();
            let pid = pid.to_string();
            move || {
                let _g = LP_LOCK.lock();
                let st = load_lp_state(&data_dir);
                get_panel(&st, &pid).is_some()
            }
        })
        .await
        .unwrap_or(false);
        if !exists {
            return lp_error(StatusCode::NOT_FOUND, "resourceNotFound");
        }
        if body.is_empty() || body.len() > 20 << 20 {
            return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
        }
        let Some(entries) = parse_zip_entries(body) else {
            return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
        };
        let mut manifest: Option<Value> = None;
        let mut found_exact = false;
        for (name, bytes) in &entries {
            if name == "manifest.json" || name.ends_with("/manifest.json") {
                if let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(bytes) {
                    manifest = Some(Value::Object(m));
                    if name == "manifest.json" {
                        found_exact = true;
                        break;
                    }
                }
            }
        }
        let _ = found_exact;
        let Some(Value::Object(m)) = manifest else {
            return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
        };
        let get_trim = |k: &str| m.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let name = get_trim("name");
        let version = get_trim("version");
        let theme_api = get_trim("themeApiVersion");
        let stylesheet = get_trim("stylesheet");
        if name.is_empty() || version.is_empty() || theme_api.is_empty() || stylesheet.is_empty() {
            return lp_error(StatusCode::BAD_REQUEST, "invalidRequest");
        }
        let mut manifest_v = Value::Object(m);
        let dm = default_frontend_manifest();
        let dn = dm.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let dv = dm.get("version").and_then(|v| v.as_str()).unwrap_or("");
        if !dn.is_empty() && dn == name && !dv.is_empty() && dv == version {
            manifest_v = dm;
        }
        let fid = new_lp_id();
        let fid_c = fid.clone();
        let manifest_c = manifest_v.clone();
        let body_c = body.to_vec();
        let outcome = tokio::task::spawn_blocking(move || -> Result<(), &'static str> {
            let _g = LP_LOCK.lock();
            let fdir = data_dir.join("lightpaneldb").join("frontends");
            std::fs::create_dir_all(&fdir).map_err(|_| "invalid")?;
            std::fs::write(fdir.join(format!("{}.zip", fid_c)), &body_c).map_err(|_| "invalid")?;
            let mut st = load_lp_state(&data_dir);
            let p = get_panel_mut(&mut st, &pid_c).ok_or("missing")?;
            let arr = p.as_object_mut().ok_or("missing")?.get_mut("frontends").and_then(|v| v.as_array_mut()).ok_or("state")?;
            if let Some(existing) = arr.iter_mut().find(|f| f.get("id").and_then(|v| v.as_str()) == Some(fid_c.as_str())) {
                existing.as_object_mut().ok_or("state")?.insert("manifest".into(), manifest_c);
            } else {
                arr.push(json!({"id": fid_c, "manifest": manifest_c}));
            }
            save_lp_state(&data_dir, &st).map_err(|_| "invalid")?;
            Ok(())
        })
        .await;
        return match outcome {
            Ok(Ok(())) => lp_data(StatusCode::CREATED, json!({"id": fid, "manifest": manifest_v})),
            Ok(Err("missing")) => lp_error(StatusCode::NOT_FOUND, "resourceNotFound"),
            _ => lp_error(StatusCode::BAD_REQUEST, "invalidRequest"),
        };
    }
    plain_404_ok()
}

// ---------------------------------------------------------------------------
// LightPanel v1 dispatcher
// ---------------------------------------------------------------------------

pub async fn lightpanel_dispatch(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_string();
    let (_, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 40 << 20).await.unwrap_or_default();
    let rest = match path.strip_prefix("/lightpanel/v1") {
        Some(r) if !r.is_empty() && r.starts_with('/') => r,
        _ => return plain_404_ok(),
    };
    let raw_parts: Vec<&str> = rest.trim_matches('/').split('/').collect();
    let parts: Vec<String> = raw_parts
        .iter()
        .map(|p| percent_encoding::percent_decode_str(p).decode_utf8_lossy().to_string())
        .collect();
    if parts.len() == 1 && parts[0] == "settings" {
        return handle_lp_settings(&state, &method, &body).await;
    }
    if parts.len() == 1 && parts[0] == "listener" {
        return handle_lp_listener(&state, &method, &body).await;
    }
    if parts.len() == 3 && parts[0] == "network" && parts[1] == "references" && parts[2] == "check" {
        return handle_lp_reference_check(&state, &method, &body).await;
    }
    if parts.len() >= 2 && parts[0] == "monitor-library" {
        return handle_monitor_library(&state, &method, &parts, &uri, &body).await;
    }
    if parts.len() == 1 && parts[0] == "candidates" {
        return handle_candidates(&state, "", &uri).await;
    }
    if !parts.is_empty() && parts[0] == "panels" {
        return handle_panels(&state, &method, &parts, &uri, &body).await;
    }
    plain_404_ok()
}
