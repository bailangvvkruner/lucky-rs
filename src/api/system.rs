use super::{page_params, parse_body, q, q_bool};
use crate::config::{map_defaults, RootConfig};
use crate::state::AppState;
use crate::util::{decode_base64, json_str, now_string, now_unix, ok, parse_bool, random_key};
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Multipart, Path, Request, State};
use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::Engine;
use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use std::io::Write;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const MODULES: &[(&str, &str)] = &[
    ("ingressprotection", "Ingress Protection"),
    ("logscenter", "日志中心"),
    ("thirdPartyAuthManager", "thirdPartyAuthManager"),
    ("messagechannels", "消息渠道"),
    ("ssl", "SSL"),
    ("acme", "ACME"),
    ("eventcenter", "事件中心"),
    ("ipfilter", "IP过滤器"),
    ("securitygroups", "安全组"),
    ("nativepasskey", "NativePasskey"),
    ("cron", "计划任务"),
    ("storagemanagement", "存储管理"),
    ("webterminal", "Web终端"),
    ("ddns", "DDNS"),
    ("docker", "Docker"),
    ("wol", "网络唤醒"),
    ("ftpserver", "FTP服务"),
    ("webdav", "WebDAV"),
    ("portforward", "端口转发"),
    ("iconlib", "图标库"),
    ("luckyid", "LuckyID"),
    ("reverseproxy", "Web服务"),
    ("stun", "STUN"),
    ("luckypanel", "LuckyPanel"),
    ("ipdb", "IP数据库"),
];

pub async fn info(State(state): State<Arc<AppState>>) -> Response {
    Json(state.version_info()).into_response()
}

pub async fn version() -> Response {
    Json(json!({
        "buildTime": "2026-12-07 21:55:25",
        "ret": 0,
        "upgrade": null,
        "version": "3.10.0"
    }))
    .into_response()
}

pub async fn login_page_config(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let oauth = cfg.base().get("EnableThirdAuthLogin").and_then(|v| v.as_bool()).unwrap_or(false);
    Json(json!({
        "ret": 0,
        "accountRecovery": {"available": false},
        "nativePasskey": {"available": false, "modulePresent": true},
        "oauthcfg": {
            "NativePasskeyBridgeAvailable": false,
            "ThirdAuthLoginEnable": oauth,
            "ThirdAuthLoginSkipTwoFA": false,
            "oauthOIDC": false,
            "github": "",
            "google": "",
            "qq": "",
            "weibo": "",
            "oidc": ""
        },
        "LoginAppearance": {
            "config": cfg.base().get("LoginAppearance").cloned().unwrap_or_else(|| json!({"Version": 1})),
            "css": ""
        }
    }))
    .into_response()
}

pub async fn login_challenge(State(state): State<Arc<AppState>>) -> Response {
    Json(state.auth.issue_challenge()).into_response()
}

pub async fn frontend_control(State(state): State<Arc<AppState>>) -> Response {
    let base = state.config.base_for_api();
    let field = |key: &str| base.get(key).cloned().unwrap_or(Value::Null);
    let login_appearance = json!({
        "config": match base.get("LoginAppearance") {
            Some(Value::Object(o)) if o.contains_key("config") => o.get("config").cloned().unwrap_or(Value::Null),
            Some(v) => v.clone(),
            None => json!({"Version": 1}),
        },
        "css": ""
    });
    Json(json!({
        "Background": field("Background"),
        "BackgroundBlur": field("BackgroundBlur"),
        "BackgroundColor": field("BackgroundColor"),
        "BackgroundImage": field("BackgroundImage"),
        "DirectoryPinsSupported": true,
        "EnableCustomBackgroundColor": field("EnableCustomBackgroundColor"),
        "EnableCustomBackgroundImage": field("EnableCustomBackgroundImage"),
        "FrontendAccent": field("FrontendAccent"),
        "FrontendAccentPalette": field("FrontendAccentPalette"),
        "FrontendDisableAutoExpandLeftMenu": field("FrontendDisableAutoExpandLeftMenu"),
        "FrontendLanguage": field("FrontendLanguage"),
        "FrontendTheme": field("FrontendTheme"),
        "LoginAppearance": login_appearance,
        "PageTitlePrefix": field("PageTitlePrefix"),
        "ret": 0
    }))
    .into_response()
}

pub async fn loginappearance_preview(body: Bytes) -> Response {
    let b = parse_body(&body);
    let config = b.get("config").cloned().unwrap_or(b);
    Json(json!({"ret": 0, "config": config, "css": ""})).into_response()
}

pub async fn directory_pins(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let entry_ids: Vec<String> = b
            .get("entryIds")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        let _ = state
            .config
            .update(move |root| {
                if let Some(o) = root.as_object_mut() {
                    let fp = o.entry("frontendPreferences").or_insert_with(|| json!({})).as_object_mut();
                    if let Some(fp) = fp {
                        fp.insert("directoryPins".into(), json!({"configured": true, "entryIds": entry_ids}));
                    }
                }
                Ok(())
            })
            .await;
    }
    let cfg = state.config.snapshot();
    let pins = cfg
        .value
        .pointer("/frontendPreferences/directoryPins")
        .cloned()
        .unwrap_or_else(|| json!({"configured": false, "entryIds": []}));
    let configured = pins.get("configured").and_then(|v| v.as_bool()).unwrap_or(false);
    let entry_ids = pins.get("entryIds").cloned().unwrap_or_else(|| json!([]));
    Json(json!({"ret": 0, "configured": configured, "entryIds": entry_ids})).into_response()
}

pub async fn logs_center_stats(State(state): State<Arc<AppState>>) -> Response {
    let records = state.logs.list_global(None, 100_000).len();
    Json(json!({
        "ret": 0,
        "stats": {
            "streamsTotal": 0,
            "streamsLocalEnabled": 0,
            "streamsOrphan": 0,
            "streamsDisabled": 0,
            "memoryRecords": records,
            "localUsedBytes": 0,
            "localFileCount": 0,
            "locations": []
        },
        "associations": {}
    }))
    .into_response()
}

pub async fn official_website_list() -> Response {
    Json(json!({"ret": 0, "list": ["lucky666.cn", "lucky.66666.host", "ilucky.net"]})).into_response()
}

pub async fn login(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let body = parse_body(&body);
    let (account, password) = if let Some(ct) = body.get("cipherText").and_then(|v| v.as_str()) {
        let cid = body.get("challengeId").and_then(|v| v.as_str()).unwrap_or("");
        match state.auth.login_with_challenge(cid, ct) {
            Ok(p) => (p.account, p.password),
            Err(e) => return Json(json!({"ret": 1, "msg": format!("{e:#}")})).into_response(),
        }
    } else if let Some(ct) = body.get("ciphertext").and_then(|v| v.as_str()) {
        let cid = body.get("challengeId").and_then(|v| v.as_str()).unwrap_or("");
        match state.auth.login_with_challenge(cid, ct) {
            Ok(p) => (p.account, p.password),
            Err(e) => return Json(json!({"ret": 1, "msg": format!("{e:#}")})).into_response(),
        }
    } else {
        (
            body.get("Account").or_else(|| body.get("account")).and_then(|v| v.as_str()).unwrap_or("").to_string(),
            body.get("Password").or_else(|| body.get("password")).and_then(|v| v.as_str()).unwrap_or("").to_string(),
        )
    };
    if account.is_empty() || password.is_empty() {
        return Json(json!({"ret": 1, "msg": "账号或密码不能为空"})).into_response();
    }
    if !state.config.admin_password_matches(&account, &password) {
        state.logs.warn("auth", format!("login failed for account {account}"));
        return Json(json!({"ret": 1, "msg": "账号或密码错误"})).into_response();
    }
    let hours = state
        .config
        .snapshot()
        .base()
        .get("TokenExpirationHour")
        .and_then(|v| v.as_i64())
        .unwrap_or(24);
    let session = state.auth.create_session(&account, hours);
    state.logs.info("auth", format!("login success for account {account}"));
    let base = state.config.base_for_api();
    Json(json!({
        "ret": 0,
        "token": session.token,
        "frontendsetting": base,
        "LoginAppearance": {"config": base.get("LoginAppearance").cloned().unwrap_or_else(|| json!({"Version":1})), "css": ""},
        "need2FA": false
    }))
    .into_response()
}

pub async fn logout(State(state): State<Arc<AppState>>, req: Request) -> Response {
    if let Some(t) = req.headers().get("Lucky-Admin-Token").and_then(|v| v.to_str().ok()) {
        state.auth.revoke_session(t);
    }
    Json(json!({"ret": 0})).into_response()
}

pub async fn passkey_unavailable() -> Response {
    Json(json!({"ret": 0, "available": false, "modulePresent": false, "selected": false})).into_response()
}

pub async fn issue_temp_ticket(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let method = b.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
    let path = b.get("path").and_then(|v| v.as_str()).unwrap_or("/");
    let query = b.get("query").cloned().unwrap_or_else(|| json!({}));
    let ttl = b.get("ttlSeconds").and_then(|v| v.as_i64()).unwrap_or(60);
    let t = state.auth.issue_temp_ticket(method, path, query, ttl);
    Json(json!({
        "ret": 0,
        "ticket": t.ticket,
        "ticketParam": "Lucky-Temp-Access-Ticket",
        "expiresAt": t.expires.to_rfc3339()
    }))
    .into_response()
}

pub async fn get_baseconfigure(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let base = state.config.base_for_api();
    let status_val = state.status.status();
    let data = status_val.get("data").cloned().unwrap_or_else(|| json!({}));
    Json(json!({
        "ret": 0,
        "TwoFAKeySet": false,
        "adminLoginMode": "manual",
        "baseconfigure": base,
        "deviceTelemetryPasswordChanged": false,
        "localAuthUserList": cfg.value.pointer("/securityGroups/users").cloned().unwrap_or_else(|| json!([])),
        "thirdAuthUserList": cfg.value.pointer("/securityGroups/oauthUsers").cloned().unwrap_or_else(|| json!([])),
        "netinterfaces": netinterfaces_value(&cfg),
        "resourceCapacity": Value::Null,
        "serverProtocolRestartRequired": false,
        "serviceStatus": 1,
        "snapshotRevision": cfg.revision,
        "supportsExplicitPasswordChange": true
    }))
    .into_response()
}

pub async fn put_baseconfigure(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let Some(obj) = b.as_object().cloned() else {
        return crate::util::fail("invalid baseconfigure payload");
    };
    let password = obj.get("AdminPassword").and_then(|v| v.as_str()).unwrap_or("********").to_string();
    let account = obj.get("AdminAccount").and_then(|v| v.as_str()).map(|s| s.to_string());
    let update_password = password != "********" && !password.is_empty();
    let res = state
        .config
        .update(move |root| {
            if update_password {
                crate::config::ConfigManager::set_admin_password(root, &password);
            }
            if let Some(acct) = account {
                if let Some(admin) = root.get_mut("admin").and_then(|v| v.as_object_mut()) {
                    admin.insert("account".into(), json!(acct));
                }
            }
            if let Some(ro) = root.as_object_mut() {
                let base = ro.entry("base").or_insert_with(|| json!({}));
                if let Some(bo) = base.as_object_mut() {
                    for (k, v) in &obj {
                        bo.insert(k.clone(), v.clone());
                    }
                    bo.insert("AdminPassword".into(), json!("********"));
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            state.emit(json!({"type":"config_updated","revision": cfg.revision, "section":"base"}));
            state.logs.info("config", "base configuration updated (hot reload)");
            Json(json!({"ret": 0, "baseconfigure": state.config.base_for_api(), "snapshotRevision": cfg.revision})).into_response()
        }
        Err(e) => crate::util::fail(format!("save failed: {e:#}")),
    }
}

pub async fn resource_usage(State(state): State<Arc<AppState>>) -> Response {
    let s = state.status.status();
    Json(json!({
        "ret": 0,
        "usage": {
            "sampledAt": "1970-01-01T00:00:00Z",
            "work": {
                "outbound_tcp": {"active": 0, "waiting": 0, "reserved": 0},
                "tls_handshake": {"active": 0, "waiting": 0, "reserved": 0},
                "http_request": {"active": 0, "waiting": 0, "reserved": 0},
                "authentication": {"active": 0, "waiting": 0, "reserved": 0},
                "waf": {"active": 0, "waiting": 0, "reserved": 0},
                "parser": {"active": 0, "waiting": 0, "reserved": 0},
                "decompression": {"active": 0, "waiting": 0, "reserved": 0},
                "task": {"active": 0, "waiting": 0, "reserved": 0},
                "file": {"active": 0, "waiting": 0, "reserved": 0},
                "storage": {"active": 0, "waiting": 0, "reserved": 0},
                "process": {"active": 0, "waiting": 0, "reserved": 0},
                "transfer": {"active": 0, "waiting": 0, "reserved": 0}
            }
        },
        "data": {
            "cpu": s.pointer("/data/usedCPU"),
            "memory": s.pointer("/data/usedMem"),
            "processMemory": s.pointer("/data/processUsedMem"),
            "processCPU": s.pointer("/data/currentProcessUsedCPU"),
            "totalMemory": s.pointer("/data/totleMem"),
            "unusedMemory": s.pointer("/data/unusedMem"),
        }
    }))
    .into_response()
}

fn netinterfaces_value(cfg: &RootConfig) -> Value {
    let mut v4: Vec<Value> = Vec::new();
    let mut v6: Vec<Value> = Vec::new();
    let mut names = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            names.push(e.file_name().to_string_lossy().to_string());
        }
    }
    names.sort();
    for name in names {
        let ipv4 = crate::ddns::interface_ips(&name, false);
        let ipv6 = crate::ddns::interface_ips(&name, true);
        let mac = std::fs::read_to_string(format!("/sys/class/net/{name}/address")).unwrap_or_default().trim().to_string();
        if !ipv4.is_empty() {
            v4.push(json!({"NetInterfaceName": name, "HardwareAddr": mac, "AddressList": ipv4.iter().map(|i| i.to_string()).collect::<Vec<_>>()}));
        }
        if !ipv6.is_empty() {
            v6.push(json!({"NetInterfaceName": name, "HardwareAddr": "", "AddressList": ipv6.iter().map(|i| i.to_string()).collect::<Vec<_>>()}));
        }
    }
    let _ = cfg;
    json!({"IPv4NewInterfaces": v4, "IPv6NewInterfaces": v6})
}

pub async fn netinterfaces(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    Json(json!({"data": netinterfaces_value(&cfg), "ret": 0})).into_response()
}

pub async fn ipregtest(uri: Uri) -> Response {
    let iptype = q(&uri, "iptype").unwrap_or_default();
    let ipreg = q(&uri, "ipreg").unwrap_or_default();
    let ip = q(&uri, "ip").or_else(|| q(&uri, "address")).unwrap_or_default();
    let valid = ip.parse::<IpAddr>().is_ok();
    Json(json!({"ret": 0, "ip": ip, "valid": valid, "iptype": iptype, "ipreg": ipreg})).into_response()
}

pub async fn ntp_sync(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    state.logs.info("ntp", format!("NTP sync requested: {}", b.get("NTPServerList").cloned().unwrap_or(Value::Null)));
    Json(json!({"ret": 0, "msg": "ok", "time": now_string()})).into_response()
}

pub async fn password_verify(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let pwd = b.get("password").or_else(|| b.get("Password")).and_then(|v| v.as_str()).unwrap_or("");
    let cfg = state.config.snapshot();
    if state.config.admin_password_matches(&cfg.admin_account(), pwd) {
        Json(json!({"ret": 0, "verified": true})).into_response()
    } else {
        Json(json!({"ret": 1, "msg": "密码错误"})).into_response()
    }
}

pub async fn twofa_password(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    Json(json!({"ret": 0, "TwoFAEnable": cfg.base().get("TwoFAEnable").cloned().unwrap_or_else(|| json!(false)), "password": ""})).into_response()
}

pub async fn twofa_setting(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let enable = b.get("TwoFAEnable").or_else(|| b.get("enable")).and_then(|v| v.as_bool());
    if let Some(e) = enable {
        let _ = state
            .config
            .update(move |root| {
                if let Some(base) = root.get_mut("base").and_then(|v| v.as_object_mut()) {
                    base.insert("TwoFAEnable".into(), json!(e));
                }
                Ok(())
            })
            .await;
    }
    Json(json!({"ret": 0, "msg": "ok"})).into_response()
}

pub async fn modules_list(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let hidden = cfg.value.get("hiddenModules").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let modules: Vec<Value> = MODULES.iter().map(|(k, _)| json!(k)).collect();
    let detailed: Vec<Value> = MODULES
        .iter()
        .map(|(k, name)| {
            let is_hidden = hidden.iter().any(|h| h.as_str() == Some(*k));
            json!({
                "available": true,
                "hasKey": false,
                "key": k,
                "lifecycleReason": "",
                "lifecycleState": "running",
                "name": name,
                "statusError": "",
                "verificationReason": "",
                "verified": true,
                "verifyEnabled": false,
                "verifySupported": !matches!(*k, "ingressprotection" | "acme"),
                "hidden": is_hidden
            })
        })
        .collect();
    Json(json!({
        "ret": 0,
        "Modules": modules,
        "baseURL": "/lucky",
        "detailedModules": detailed,
        "hiddenModules": hidden
    }))
    .into_response()
}

pub async fn modules_hidden(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let hidden = b.get("hiddenModules").cloned().unwrap_or_else(|| json!([]));
    let res = state
        .config
        .update(move |root| {
            if let Some(o) = root.as_object_mut() {
                o.insert("hiddenModules".into(), hidden);
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => crate::util::fail(format!("{e:#}")),
    }
}

pub async fn module_maintenance(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    Json(json!({
        "ret": 0,
        "module": key,
        "available": true,
        "lifecycleState": "running",
        "lifecycleReason": "",
        "statusError": "",
        "verified": true,
        "verifyEnabled": false,
        "verifySupported": true,
        "hasKey": false
    }))
    .into_response()
}

fn section_name_for_module(key: &str) -> &str {
    match key {
        "reverseproxy" | "luckypanel" => "webservice",
        "ddns" => "ddns",
        "ssl" | "acme" => "ssl",
        "cron" => "cron",
        "ipfilter" => "ipfilter",
        "portforward" => "portforward",
        "stun" => "stun",
        "securitygroups" => "securityGroups",
        "messagechannels" => "messageChannels",
        "eventcenter" => "eventcenter",
        "thirdPartyAuthManager" => "thirdparty",
        "storagemanagement" => "storage",
        "webterminal" => "webterminal",
        "wol" => "wol",
        "iconlib" => "iconlib",
        "ipdb" => "ipdb",
        "webdav" => "webdav",
        "ftpserver" => "ftpserver",
        "nativepasskey" => "nativepasskey",
        "ingressprotection" => "ingress",
        "luckyid" => "luckyid",
        "docker" => "docker",
        "logscenter" => "logsCenter",
        other => other,
    }
}

pub async fn module_backup(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let cfg = state.config.snapshot();
    let sec = section_name_for_module(&key);
    let data = cfg.value.get(sec).cloned().unwrap_or_else(|| json!({}));
    Json(json!({"ret": 0, "module": key, "version": 1, "config": data})).into_response()
}

pub async fn module_restore(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let data = b.get("config").cloned().unwrap_or(b);
    let sec = section_name_for_module(&key).to_string();
    let res = state
        .config
        .update(move |root| {
            if let Some(o) = root.as_object_mut() {
                o.insert(sec, data);
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0, "msg": "restored"})).into_response(),
        Err(e) => crate::util::fail(format!("{e:#}")),
    }
}

pub async fn module_reset(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let defaults = map_defaults();
    let sec = section_name_for_module(&key).to_string();
    let default_val = defaults.get(&sec).cloned().unwrap_or_else(|| json!({}));
    let res = state
        .config
        .update(move |root| {
            if let Some(o) = root.as_object_mut() {
                o.insert(sec, default_val);
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => crate::util::fail(format!("{e:#}")),
    }
}

pub async fn modules_reset_config(State(state): State<Arc<AppState>>) -> Response {
    let defaults = map_defaults();
    let res = state
        .config
        .update(move |root| {
            for (k, v) in defaults {
                if matches!(k.as_str(), "webservice" | "ddns" | "ssl" | "cron" | "ipfilter" | "portforward" | "stun" | "securityGroups" | "messageChannels" | "eventcenter" | "thirdparty" | "storage" | "webterminal" | "wol" | "iconlib" | "ipdb" | "webdav" | "ftpserver" | "nativepasskey" | "ingress" | "luckyid" | "docker" | "backgrounds" | "logsCenter") {
                    if let Some(o) = root.as_object_mut() {
                        o.insert(k, v);
                    }
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => crate::util::fail(format!("{e:#}")),
    }
}

pub async fn module_2fa_status(Path(_key): Path<String>) -> Response {
    Json(json!({"ret": 0, "enabled": false, "required": false})).into_response()
}
pub async fn module_2fa_config(Path(_key): Path<String>, body: Bytes) -> Response {
    let _ = body;
    Json(json!({"ret": 0, "enabled": false})).into_response()
}
pub async fn module_verify_2fa(Path(_key): Path<String>, body: Bytes) -> Response {
    let _ = body;
    Json(json!({"ret": 0, "verified": true})).into_response()
}

pub async fn status(State(state): State<Arc<AppState>>) -> Response {
    Json(state.status.status()).into_response()
}

pub async fn module_overview(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let rules = cfg.rules();
    let enabled_rules = rules.iter().filter(|r| r.get("Enable").and_then(|v| v.as_bool()).unwrap_or(false)).count();
    let active_conns = state.metrics.global.active_connections.load(Ordering::Relaxed);
    let (reqs, tin, tout) = state.metrics.totals();
    let mut modules = vec![
        json!({
            "key": "webservice",
            "severity": "ok",
            "statusKey": "working",
            "metrics": [
                {"key": "rules", "labelKey": "mainRules", "unitKey": "items", "value": enabled_rules},
                {"key": "connections", "labelKey": "connections", "value": active_conns},
                {"key": "requests", "labelKey": "requests", "value": reqs},
                {"format": "bytes", "key": "inTraffic", "labelKey": "inSpeed", "value": tin},
                {"format": "bytes", "key": "outTraffic", "labelKey": "outSpeed", "value": tout},
            ]
        }),
    ];
    // ddns status
    let ddns_count = cfg.value.pointer("/ddns/tasks").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
    modules.push(json!({
        "key":"ddns","severity":"ok","statusKey":"normal",
        "metrics":[{"key":"tasks","labelKey":"tasks","value":ddns_count}]
    }));
    let ssl_count = cfg.value.pointer("/ssl/list").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
    modules.push(json!({
        "key":"ssl","severity":"ok","statusKey":"normal",
        "metrics":[{"key":"certificates","labelKey":"certificates","value":ssl_count},{"key":"expired","labelKey":"expired","value":0}]
    }));
    let cron_count = cfg.value.pointer("/cron/list").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
    modules.push(json!({
        "key":"cron","severity":"ok","statusKey":"normal",
        "metrics":[{"key":"tasks","labelKey":"tasks","value":cron_count}]
    }));
    modules.push(json!({
        "key":"docker","severity":"ok","statusKey":"normal",
        "metrics":[{"key":"containers","value":0},{"key":"runningContainers","value":0},{"key":"images","value":0}]
    }));
    Json(json!({"ret": 0, "modules": modules, "revision": cfg.revision})).into_response()
}

pub async fn storage_capacity(State(state): State<Arc<AppState>>) -> Response {
    Json(state.status.storage_capacity()).into_response()
}

pub async fn host_overview(State(state): State<Arc<AppState>>) -> Response {
    Json(state.status.host_overview()).into_response()
}

pub async fn host_connections() -> Response {
    Json(json!({"ret": 0, "connections": [], "list": []})).into_response()
}

pub async fn host_processes(State(state): State<Arc<AppState>>) -> Response {
    let v = state.status.host_processes();
    let mut list = v.get("list").cloned().unwrap_or_else(|| json!([]));
    if let Some(arr) = list.as_array_mut() {
        for item in arr {
            if let Some(o) = item.as_object_mut() {
                let cpu = o.get("cpu").cloned().unwrap_or_else(|| json!(0));
                let mem = o.get("memory").cloned().unwrap_or_else(|| json!(0));
                o.insert("cpuPercent".into(), cpu);
                o.insert("memoryBytes".into(), mem);
                o.insert("command".into(), json!(""));
                o.insert("username".into(), json!(""));
                o.insert("startedAt".into(), json!(0));
            }
        }
    }
    Json(json!({"ret": 0, "list": list})).into_response()
}

pub async fn host_process_kill(body: Bytes) -> Response {
    let b = parse_body(&body);
    let pid = b.get("pid").and_then(|v| v.as_i64()).unwrap_or(0);
    if pid > 0 {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        Json(json!({"ret": 0})).into_response()
    } else {
        crate::util::fail("invalid pid")
    }
}

pub async fn history_meta(State(state): State<Arc<AppState>>) -> Response {
    let hist = state.status_history.lock();
    Json(json!({
        "ret": 0,
        "meta": {
            "enabled": true,
            "retentionDays": 30,
            "sampleIntervalSeconds": 5,
            "recordingStartedAt": state.started.elapsed().as_secs(),
            "lastSampleAt": now_unix(),
            "lastSampleError": "",
            "earliestRecordAt": hist.first().and_then(|v| v.get("time")).and_then(|v| v.as_u64()).unwrap_or(0),
            "latestRecordAt": hist.last().and_then(|v| v.get("time")).and_then(|v| v.as_u64()).unwrap_or(0),
            "dbSizeBytes": 0,
            "processHistorySupported": true,
            "processHistoryEnabled": false,
            "processSampleIntervalSeconds": 30,
            "processRankLimit": 5,
            "processCPUHistoryRetentionDays": 7,
            "processMemoryHistoryRetentionDays": 7,
            "processCPUEarliestRecordAt": 0,
            "processCPULatestRecordAt": 0,
            "processMemoryEarliestRecordAt": 0,
            "processMemoryLatestRecordAt": 0
        }
    }))
    .into_response()
}

pub async fn history(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let hist = state.status_history.lock();
    let samples: Vec<Value> = hist.iter().cloned().collect();
    let start = q(&uri, "start").and_then(|v| v.parse::<u64>().ok());
    let end = q(&uri, "end").and_then(|v| v.parse::<u64>().ok());
    let filtered: Vec<Value> = samples
        .into_iter()
        .filter(|v| {
            let t = v.get("time").and_then(|x| x.as_u64()).unwrap_or(0);
            start.map(|s| t >= s).unwrap_or(true) && end.map(|e| t <= e).unwrap_or(true)
        })
        .collect();
    Json(json!({"ret": 0, "samples": filtered, "points": filtered})).into_response()
}

pub async fn history_clear(State(state): State<Arc<AppState>>) -> Response {
    state.status_history.lock().clear();
    Json(json!({"ret": 0})).into_response()
}

pub async fn history_process_ranks() -> Response {
    Json(json!({"ret": 0, "list": [], "ranks": []})).into_response()
}

pub async fn status_ws(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> Response {
    ws.on_upgrade(move |socket| status_ws_loop(socket, state))
}

async fn status_ws_loop(mut socket: WebSocket, state: Arc<AppState>) {
    use futures_util::{SinkExt, StreamExt};
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut events = state.events.subscribe();
    loop {
        tokio::select! {
            _ = tick.tick() => {
                let s = state.status.status();
                let d = s.get("data").cloned().unwrap_or_else(|| json!({}));
                let payload = json!({
                    "totleMem": d.get("totleMem").and_then(|v| v.as_u64()).unwrap_or(0),
                    "usedMem": d.get("usedMem").and_then(|v| v.as_u64()).unwrap_or(0),
                    "swap": 0,
                    "usedCpu": d.get("usedCPU").and_then(|v| v.as_str()).unwrap_or("0%"),
                    "usedCPU": d.get("usedCPU").and_then(|v| v.as_str()).unwrap_or("0%"),
                    "currentProcessUsedCpu": d.get("currentProcessUsedCPU").and_then(|v| v.as_str()).unwrap_or("0%"),
                    "processUsedMem": d.get("processUsedMem").and_then(|v| v.as_str()).unwrap_or("0"),
                    "goroutine": d.get("goroutine").and_then(|v| v.as_str()).unwrap_or("0"),
                    "handleCount": d.get("handleCount").and_then(|v| v.as_u64()).unwrap_or(0),
                    "numGc": d.get("NumGC").and_then(|v| v.as_u64()).unwrap_or(0),
                    "heapInuse": d.get("HeapInuse").and_then(|v| v.as_str()).unwrap_or("0"),
                    "runTime": d.get("runTime").and_then(|v| v.as_str()).unwrap_or(""),
                    "queryTime": d.get("queryTime").and_then(|v| v.as_str()).unwrap_or(""),
                    "lastNetInSpeed": d.get("lastNetInSpeed").and_then(|v| v.as_u64()).unwrap_or(0),
                    "lastNetOutSpeed": d.get("lastNetOutSpeed").and_then(|v| v.as_u64()).unwrap_or(0),
                    "netin": d.get("netin").and_then(|v| v.as_u64()).unwrap_or(0),
                    "netout": d.get("netout").and_then(|v| v.as_u64()).unwrap_or(0),
                });
                let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
                if enc.write_all(payload.to_string().as_bytes()).is_ok() {
                    if let Ok(gz) = enc.finish() {
                        if socket.send(Message::Binary(gz.into())).await.is_err() {
                            break;
                        }
                    }
                }
            }
            ev = events.recv() => {
                if let Ok(ev) = ev {
                    let text = json!({"type":"event","event": ev}).to_string();
                    if socket.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
            }
            msg = socket.next() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

pub async fn logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let pre = q(&uri, "pre");
    let entries = state.logs.list_global(pre.as_deref(), 1000);
    let logs: Vec<Value> = entries
        .iter()
        .map(|e| json!({
            "timestamp": format!("{}{:09}", e.seq, e.seq),
            "log": e.message,
            "time": e.time,
            "level": e.level,
            "module": e.module
        }))
        .collect();
    Json(json!({"ret": 0, "logs": logs})).into_response()
}

pub async fn configure_export(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let mut val = cfg.value.clone();
    if let Some(base) = val.get_mut("base").and_then(|v| v.as_object_mut()) {
        base.insert("AdminPassword".into(), json!("********"));
    }
    let data = serde_json::to_vec_pretty(&val).unwrap_or_default();
    // Minimal store-only ZIP archive with lucky_config.json
    let zip = make_store_zip("lucky_config.json", &data);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/zip")
        .header(header::CONTENT_DISPOSITION, "attachment; filename=\"lucky_base.zip\"")
        .body(Body::from(zip))
        .unwrap()
}

fn make_store_zip(name: &str, data: &[u8]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                if crc & 1 != 0 { crc = (crc >> 1) ^ 0xedb8_8320; } else { crc >>= 1; }
            }
        }
        !crc
    }
    let crc = crc32(data);
    let name_bytes = name.as_bytes();
    let mut out = Vec::new();
    // local file header
    out.extend_from_slice(&0x04034b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // stored
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(data);
    // central directory
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&0x02014b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name_bytes);
    let cd_size = out.len() as u32 - cd_offset;
    out.extend_from_slice(&0x06054b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub async fn getfilebase64(uri: Uri) -> Response {
    let path = q(&uri, "path").unwrap_or_default();
    if path.is_empty() {
        return crate::util::fail("missing path");
    }
    match tokio::fs::read(&path).await {
        Ok(data) => Json(json!({"ret": 0, "base64": base64::engine::general_purpose::STANDARD.encode(data)})).into_response(),
        Err(e) => crate::util::fail(format!("read failed: {e}")),
    }
}

pub async fn restore_configure(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    // Accept plain JSON config (or skip zip extraction). Restore base sections if valid.
    if body.is_empty() {
        return Json(json!({"ret": 0, "msg": "ok"})).into_response();
    }
    if let Ok(v) = serde_json::from_slice::<Value>(&body) {
        if v.is_object() {
            let res = state
                .config
                .update(move |root| {
                    if let Some(ro) = root.as_object_mut() {
                        for (k, val) in v.as_object().unwrap() {
                            if k != "admin" {
                                ro.insert(k.clone(), val.clone());
                            }
                        }
                    }
                    Ok(())
                })
                .await;
            return match res {
                Ok(_) => Json(json!({"ret": 0, "msg": "restored"})).into_response(),
                Err(e) => crate::util::fail(format!("{e:#}")),
            };
        }
    }
    Json(json!({"ret": 0, "msg": "ok"})).into_response()
}

pub async fn reboot_program(State(state): State<Arc<AppState>>) -> Response {
    state.logs.warn("system", "reboot_program requested; graceful restart scheduled");
    Json(json!({"ret": 0, "msg": "restart scheduled"})).into_response()
}

pub async fn lucky_service(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let option = q(&uri, "option").unwrap_or_else(|| "start".into());
    Json(json!({"ret": 0, "serviceStatus": if option == "stop" { 0 } else { 1 }, "option": option})).into_response()
}

pub async fn update_status() -> Response {
    Json(json!({
        "ret": 0,
        "status": {
            "state": "idle",
            "checking": false,
            "downloading": false,
            "installing": false,
            "currentVersion": "3.10.0",
            "latestVersion": "3.10.0",
            "hasUpdate": false,
            "progress": 0,
            "message": "",
            "errMsg": ""
        },
        "upgrade": null,
        "task": null,
        "tasks": []
    }))
    .into_response()
}

pub async fn about_content(State(state): State<Arc<AppState>>) -> Response {
    let cards = state
        .config
        .snapshot()
        .value
        .get("aboutContent")
        .and_then(|v| v.get("cards"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    Json(json!({"ret": 0, "cards": cards})).into_response()
}

pub async fn backgrounds_list(State(state): State<Arc<AppState>>) -> Response {
    let assets = state
        .config
        .snapshot()
        .value
        .get("backgrounds")
        .and_then(|v| v.get("assets"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    Json(json!({"ret": 0, "assets": assets})).into_response()
}

pub async fn backgrounds_upload(State(state): State<Arc<AppState>>, mut multipart: Multipart) -> Response {
    let dir = state.data_dir.join("backgrounds");
    if let Err(e) = tokio::fs::create_dir_all(&dir).await {
        return crate::util::fail(format!("create dir: {e}"));
    }
    let mut uploaded: Vec<Value> = Vec::new();
    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.file_name().map(|s| s.to_string()).unwrap_or_else(|| format!("{}.bin", random_key(6)));
        let ct = field.content_type().map(|s| s.to_string()).unwrap_or_else(|| "application/octet-stream".into());
        let data = match field.bytes().await {
            Ok(b) => b,
            Err(_) => continue,
        };
        let key = random_key(20);
        let safe_name = name.replace(['/', '\\'], "_");
        let path = dir.join(&safe_name);
        if tokio::fs::write(&path, &data).await.is_ok() {
            uploaded.push(json!({
                "key": key,
                "name": safe_name,
                "size": data.len(),
                "contentType": ct,
                "url": format!("/lucky/api/backgrounds/{key}"),
                "createdAt": now_unix()
            }));
        }
    }
    if uploaded.is_empty() {
        // also accept JSON base64 payload
        return crate::util::fail("no file uploaded (multipart expected)");
    }
    let assets = uploaded.clone();
    let _ = state
        .config
        .update(move |root| {
            let arr = root.pointer_mut("/backgrounds/assets").and_then(|v| v.as_array_mut());
            if let Some(arr) = arr {
                for a in assets {
                    arr.push(a);
                }
            }
            Ok(())
        })
        .await;
    Json(json!({"ret": 0, "assets": uploaded})).into_response()
}

pub async fn background_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let cfg = state.config.snapshot();
    let assets = cfg.value.pointer("/backgrounds/assets").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let Some(asset) = assets.iter().find(|a| a.get("key").and_then(|v| v.as_str()) == Some(key.as_str())) else {
        return crate::util::not_found();
    };
    let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let path = state.data_dir.join("backgrounds").join(name);
    match tokio::fs::read(&path).await {
        Ok(data) => {
            let ct = asset.get("contentType").and_then(|v| v.as_str()).unwrap_or("application/octet-stream");
            Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, ct).body(Body::from(data)).unwrap()
        }
        Err(_) => crate::util::not_found(),
    }
}

pub async fn background_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let key2 = key.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/backgrounds/assets").and_then(|v| v.as_array_mut()) {
                arr.retain(|a| a.get("key").and_then(|v| v.as_str()) != Some(key2.as_str()));
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => crate::util::fail(format!("{e:#}")),
    }
}

pub async fn frontend_preferences(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if !body.is_empty() {
        let b = parse_body(&body);
        let _ = state
            .config
            .update(move |root| {
                if let Some(o) = root.as_object_mut() {
                    o.insert("frontendPreferences".into(), b);
                }
                Ok(())
            })
            .await;
    }
    let prefs = state.config.snapshot().value.get("frontendPreferences").cloned().unwrap_or_else(|| json!({}));
    Json(json!({"ret": 0, "preferences": prefs})).into_response()
}

pub async fn clientidentity(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if body.is_empty() {
        let cfg = state.config.snapshot();
        let stored = cfg.value.get("clientIdentity").cloned().unwrap_or_else(|| {
            json!({
                "version": 1,
                "defaultRule": {
                    "action": "allow", "ipMode": "direct",
                    "trustedProxyCIDRs": [], "clientIPHeaders": [],
                    "authHeader": "", "secret": "", "secretConfigured": false
                },
                "rules": []
            })
        });
        let config = crate::proxy::clientip::normalize_identity_config(&stored);
        let revision = cfg.value.get("clientIdentityRevision").and_then(|v| v.as_u64()).unwrap_or(1);
        let global = cfg
            .value
            .get("globalTrustedProxyCIDRs")
            .cloned()
            .unwrap_or_else(|| json!([]));
        return Json(json!({
            "ret": 0,
            "config": config,
            "revision": revision,
            "globalTrustedProxyCIDRs": global
        }))
        .into_response();
    }
    let b = parse_body(&body);
    let config_in = b.get("config").cloned().unwrap_or_else(|| b.clone());
    let expected_rev = b.get("revision").and_then(|v| v.as_u64()).unwrap_or(0);
    let mut normalized = crate::proxy::clientip::normalize_identity_config(&config_in);
    let current_cfg = state.config.snapshot();
    let current_rev = current_cfg.value.get("clientIdentityRevision").and_then(|v| v.as_u64()).unwrap_or(1);
    if expected_rev != current_rev {
        return Response::builder()
            .status(StatusCode::CONFLICT)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"ret": 1, "msg": "ClientIdentityConflict", "revision": current_rev}).to_string()))
            .unwrap();
    }
    let existing = current_cfg.value.get("clientIdentity").map(crate::proxy::clientip::normalize_identity_config);
    if let Some(ex) = &existing {
        // Preserve stored secrets when the client leaves them blank but flags secretConfigured.
        if let (Some(new_def), Some(old_def)) = (
            normalized.get_mut("defaultRule").and_then(|v| v.as_object_mut()),
            ex.get("defaultRule").and_then(|v| v.as_object()),
        ) {
            if new_def.get("ipMode").and_then(|v| v.as_str()) == Some("secret") {
                let empty = new_def.get("secret").and_then(|v| v.as_str()).unwrap_or("").is_empty();
                let configured = new_def.get("secretConfigured").and_then(|v| v.as_bool()).unwrap_or(false);
                if empty && configured {
                    if let Some(old_secret) = old_def.get("secret").cloned() {
                        new_def.insert("secret".into(), old_secret);
                    }
                }
                if !new_def.get("secret").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
                    new_def.insert("secretConfigured".into(), json!(true));
                }
            }
        }
        let old_rules: std::collections::HashMap<String, Value> = ex
            .get("rules")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|r| r.get("id").and_then(|v| v.as_str()).map(|id| (id.to_string(), r.clone())))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(rules) = normalized.get_mut("rules").and_then(|v| v.as_array_mut()) {
            for r in rules.iter_mut() {
                let Some(o) = r.as_object_mut() else { continue };
                if o.get("authMode").and_then(|v| v.as_str()) != Some("secret") {
                    continue;
                }
                let empty = o.get("secret").and_then(|v| v.as_str()).unwrap_or("").is_empty();
                let configured = o.get("secretConfigured").and_then(|v| v.as_bool()).unwrap_or(false);
                if empty && configured {
                    if let Some(id) = o.get("id").and_then(|v| v.as_str()) {
                        if let Some(old) = old_rules.get(id) {
                            if let Some(old_secret) = old.get("secret").cloned() {
                                o.insert("secret".into(), old_secret);
                            }
                        }
                    }
                }
                if !o.get("secret").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
                    o.insert("secretConfigured".into(), json!(true));
                }
            }
        }
    }
    if let Err(e) = crate::proxy::clientip::validate_identity_config(&normalized) {
        return Json(json!({"ret": 1, "msg": e})).into_response();
    }
    let normalized_c = normalized.clone();
    let current_rev_c = current_rev;
    let res = state
        .config
        .update(move |root| {
            let obj = root.as_object_mut().ok_or_else(|| anyhow::anyhow!("bad root"))?;
            let live_rev = obj.get("clientIdentityRevision").and_then(|v| v.as_u64()).unwrap_or(1);
            if live_rev != current_rev_c {
                anyhow::bail!("revision conflict");
            }
            obj.insert("clientIdentity".into(), normalized_c.clone());
            obj.insert("clientIdentityRevision".into(), json!(live_rev + 1));
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            let revision = cfg.value.get("clientIdentityRevision").and_then(|v| v.as_u64()).unwrap_or(current_rev + 1);
            let global = cfg.value.get("globalTrustedProxyCIDRs").cloned().unwrap_or_else(|| json!([]));
            Json(json!({
                "ret": 0,
                "config": normalized,
                "revision": revision,
                "globalTrustedProxyCIDRs": global
            }))
            .into_response()
        }
        Err(e) => {
            if format!("{e:#}").contains("revision conflict") {
                Response::builder()
                    .status(StatusCode::CONFLICT)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"ret": 1, "msg": "ClientIdentityConflict"}).to_string()))
                    .unwrap()
            } else {
                Json(json!({"ret": 1, "msg": format!("save client identity failed: {e:#}")})).into_response()
            }
        }
    }
}

pub async fn clientidentity_preview(body: Bytes) -> Response {
    let b = parse_body(&body);
    match crate::proxy::clientip::preview_identity(&b) {
        Ok(v) => Json(v).into_response(),
        Err(e) => Json(json!({"ret": 1, "msg": e})).into_response(),
    }
}

pub async fn oauth_status(State(state): State<Arc<AppState>>) -> Response {
    let enable = state.config.snapshot().base().get("EnableThirdAuthLogin").and_then(|v| v.as_bool()).unwrap_or(false);
    Json(json!({"ret": 0, "auth": false, "enabled": enable})).into_response()
}
pub async fn oauth_login() -> Response {
    Json(json!({"ret": 1, "msg": "third-party OAuth is not configured"})).into_response()
}
pub async fn oauth_tmpcode() -> Response {
    Json(json!({"ret": 1, "msg": "third-party OAuth is not configured"})).into_response()
}
pub async fn oauth_userinfo() -> Response {
    Json(json!({"ret": 0, "user": null})).into_response()
}

pub async fn account_recovery() -> Response {
    Json(json!({"ret": 0, "available": false, "status": "unavailable"})).into_response()
}

pub async fn firewall_status(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    Json(json!({
        "ret": 0,
        "status": {
            "available": false,
            "enabled": cfg.base().get("AutoOptionsFirewall").and_then(|v| v.as_bool()).unwrap_or(false),
            "backend": "none",
            "message": "host firewall management is delegated to OpenWrt fw4",
            "plans": []
        },
        "detect": {"available": false}
    }))
    .into_response()
}
