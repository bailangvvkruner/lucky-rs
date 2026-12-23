use super::{compat, page_params, parse_body, q, q_bool};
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

pub(crate) const MODULES: &[(&str, &str, bool)] = &[
    ("ingressprotection", "Ingress Protection", false),
    ("logscenter", "日志中心", true),
    ("thirdPartyAuthManager", "thirdPartyAuthManager", true),
    ("messagechannels", "消息渠道", true),
    ("ssl", "SSL", true),
    ("acme", "ACME", false),
    ("eventcenter", "事件中心", true),
    ("ipfilter", "IP过滤器", true),
    ("securitygroups", "安全组", true),
    ("nativepasskey", "Native Passkey", true),
    ("cron", "计划任务", true),
    ("storagemanagement", "存储管理", true),
    ("webterminal", "Web终端", true),
    ("ddns", "动态域名", true),
    ("wol", "网络唤醒", true),
    ("ftpserver", "FTP服务", true),
    ("webdav", "WebDAV", true),
    ("portforward", "端口转发", true),
    ("iconlib", "IconLib", true),
    ("luckyid", "LuckyID", true),
    ("reverseproxy", "Web服务", true),
    ("stun", "STUN内网穿透", true),
    ("luckypanel", "LuckyPanel", false),
    ("ipdb", "IP地址库", true),
    ("docker", "Docker管理", true),
];

const RESOURCE_CAPACITY: &str = include_str!("../../config/defaults/resource_capacity.json");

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

fn effective_frontend_accent(base: &Value) -> Value {
    match base.get("FrontendAccent").and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => Value::String(s.to_string()),
        _ => Value::String("blue".to_string()),
    }
}

pub async fn login_page_config(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let oauth = cfg.base().get("EnableThirdAuthLogin").and_then(|v| v.as_bool()).unwrap_or(false);
    let skip_two_fa = cfg.base().get("ThirdAuthLoginSkipTwoFA").and_then(|v| v.as_bool()).unwrap_or(false);
    let tpa_cfg = state.thirdparty.get_config();
    let oauth_oidc = !tpa_cfg.oidc_redirect_uri.is_empty() && !tpa_cfg.oidc_authorization_endpoint.is_empty();
    let passkey_available = state.nativepasskey.has_usable_login();
    let mut resp = Json(json!({
        "ret": 0,
        "accountRecovery": {"available": false},
        "nativePasskey": {"available": passkey_available, "modulePresent": true},
        "oauthcfg": {
            "NativePasskeyBridgeAvailable": false,
            "ThirdAuthLoginEnable": oauth,
            "ThirdAuthLoginSkipTwoFA": skip_two_fa,
            "oauthOIDC": oauth_oidc
        }
    }))
    .into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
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
        "FrontendAccent": effective_frontend_accent(&base),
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

fn valid_login_session(headers: &axum::http::HeaderMap) -> Option<String> {
    let v = headers.get("Lucky-Login-Session")?.to_str().ok()?;
    if v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()) { Some(v.to_string()) } else { None }
}

pub async fn login_challenge(State(state): State<Arc<AppState>>, headers: axum::http::HeaderMap) -> Response {
    let Some(session) = valid_login_session(&headers) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"msg": "登录会话无效，请刷新登录页面后重试。", "ret": 1}))).into_response();
    };
    Json(state.auth.issue_challenge(&session)).into_response()
}

fn effective_admin_login_mode(base: &Value) -> String {
    if let Some(s) = base.get("AdminLoginMode").and_then(|v| v.as_str()) {
        if !s.trim().is_empty() { return s.trim().to_string(); }
    }
    if base.get("AllowAllThirdAuthUsers").and_then(|v| v.as_bool()).unwrap_or(false) {
        return "all".into();
    }
    "manual".into()
}

pub async fn login(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let headers = req.headers().clone();
    let connect_info = req.extensions().get::<axum::extract::ConnectInfo<std::net::SocketAddr>>().cloned();
    let body = axum::body::to_bytes(req.into_body(), 8 << 20).await.unwrap_or_default();
    let bad_credentials = || Json(json!({"msg": "账号或密码错误", "need2FA": false, "ret": 2})).into_response();
    let client_ip = crate::luckyid::extract_client_ip(&headers, connect_info.as_ref());
    if state.luckyid.login_blocked(&client_ip) {
        return Json(json!({
            "msg": "登录失败次数过多，请稍后重试",
            "need2FA": false,
            "ret": 2,
            "loginBanned": true
        })).into_response();
    }
    let client_ua = headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let body = parse_body(&body);
    let Some(session) = valid_login_session(&headers) else { return bad_credentials(); };
    let ct = body
        .get("cipherText")
        .or_else(|| body.get("ciphertext"))
        .and_then(|v| v.as_str());
    let Some(ct) = ct else { return bad_credentials(); };
    let cid = body.get("challengeId").and_then(|v| v.as_str()).unwrap_or("");
    let payload = match state.auth.login_with_challenge(cid, &session, ct) {
        Ok(p) => p,
        Err(_) => return bad_credentials(),
    };
    let (account, password) = (payload.account, payload.password);
    if account.is_empty() || password.is_empty() || !state.config.admin_password_matches(&account, &password) {
        state.logs.warn("auth", format!("login failed for account {account}"));
        state.eventcenter.ingest_login_failed(&account, &client_ip, &client_ua);
        state.luckyid.record_login_failure(&client_ip);
        return bad_credentials();
    }
    state.luckyid.clear_login_failure(&client_ip);
    let hours = state
        .config
        .snapshot()
        .base()
        .get("TokenExpirationHour")
        .and_then(|v| v.as_i64())
        .unwrap_or(24);
    let session_obj = state.auth.create_session(&account, hours);
    state.logs.info("auth", format!("管理员 {account} 登录成功"));
    state.eventcenter.ingest_login_succeeded(&account, &client_ip, &client_ua);
    let cfg = state.config.snapshot();
    let base = state.config.base_for_api();
    let field = |key: &str| base.get(key).cloned().unwrap_or(Value::Null);
    let frontendsetting = json!({
        "Background": field("Background"),
        "BackgroundBlur": field("BackgroundBlur"),
        "BackgroundColor": field("BackgroundColor"),
        "BackgroundImage": field("BackgroundImage"),
        "EnableCustomBackgroundColor": field("EnableCustomBackgroundColor"),
        "EnableCustomBackgroundImage": field("EnableCustomBackgroundImage"),
        "FrontendAccent": effective_frontend_accent(&base),
        "FrontendAccentPalette": field("FrontendAccentPalette"),
        "FrontendDisableAutoExpandLeftMenu": field("FrontendDisableAutoExpandLeftMenu"),
        "FrontendLanguage": field("FrontendLanguage"),
        "FrontendTheme": field("FrontendTheme"),
        "LoginAppearance": field("LoginAppearance"),
        "PageTitlePrefix": field("PageTitlePrefix")
    });
    let safe_url = cfg.base().get("SafeURL").and_then(|v| v.as_str()).unwrap_or("").to_string();
    Json(json!({
        "frontendsetting": frontendsetting,
        "msg": "管理员后台登录成功。",
        "ret": 0,
        "safeURL": safe_url,
        "token": session_obj.token
    }))
    .into_response()
}

pub async fn logout(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let mut tok: Option<String> = None;
    if let Some(t) = req.headers().get("Lucky-Admin-Token").and_then(|v| v.to_str().ok()) {
        tok = Some(t.to_string());
    }
    if tok.is_none() {
        if let Some(qs) = req.uri().query() {
            for (k, v) in url::form_urlencoded::parse(qs.as_bytes()) {
                if k == "Lucky-Admin-Token" { tok = Some(v.to_string()); break; }
            }
        }
    }
    if tok.is_none() {
        if let Some(c) = req.headers().get(header::COOKIE).and_then(|v| v.to_str().ok()) {
            for part in c.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k == "Lucky-Admin-Token" || k == "lucky_admin_token" { tok = Some(v.to_string()); break; }
                }
            }
        }
    }
    if let Some(t) = tok {
        state.auth.revoke_session(&t);
    }
    Json(json!({"msg": "已退出登录", "ret": 0})).into_response()
}

pub async fn passkey_unavailable() -> Response {
    Json(json!({"ret": 0, "available": false, "modulePresent": false, "selected": false})).into_response()
}

pub async fn issue_temp_ticket(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    if !b.is_object() {
        return Json(json!({"msg": "无效的请求", "ret": 1})).into_response();
    }
    let method_raw = b.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
    let method = if method_raw.is_empty() { "GET".to_string() } else { method_raw.to_string() };
    let path = b.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if path.is_empty() || !path.starts_with('/') {
        return Json(json!({"msg": "无效的临时访问路径", "ret": 1})).into_response();
    }
    let query = b.get("query").cloned().unwrap_or_else(|| json!({}));
    let raw_ttl = b.get("ttlSeconds").and_then(|v| v.as_i64()).or_else(|| b.get("ttlSeconds").and_then(|v| v.as_f64()).map(|v| v as i64)).unwrap_or(300);
    let ttl = if raw_ttl <= 0 { 300 } else if raw_ttl > 3600 { 3600 } else { raw_ttl };
    let t = state.auth.issue_temp_ticket(&method, &path, query, ttl);
    Json(json!({
        "expiresIn": ttl,
        "ret": 0,
        "ticket": t.ticket,
        "ticketParam": "Lucky-Temp-Access-Ticket"
    }))
    .into_response()
}

pub async fn get_baseconfigure(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let mut base = state.config.base_for_api();
    crate::api::luckypanel::enrich_base_snapshot(&mut base);
    let third = cfg.value.pointer("/securityGroups/oauthUsers").cloned().unwrap_or(Value::Null);
    let third = match third {
        Value::Array(a) if a.is_empty() => Value::Null,
        other => other,
    };
    let resource_capacity: Value = serde_json::from_str(RESOURCE_CAPACITY).unwrap_or(Value::Null);
    Json(json!({
        "ret": 0,
        "TwoFAKeySet": true,
        "adminLoginMode": effective_admin_login_mode(cfg.base()),
        "baseconfigure": base,
        "deviceTelemetryPasswordChanged": false,
        "localAuthUserList": cfg.value.pointer("/securityGroups/users").cloned().unwrap_or_else(|| json!([])),
        "thirdAuthUserList": third,
        "netinterfaces": netinterfaces_value(),
        "resourceCapacity": resource_capacity,
        "serverProtocolRestartRequired": false,
        "serviceStatus": -1,
        "snapshotRevision": cfg.revision,
        "supportsExplicitPasswordChange": true
    }))
    .into_response()
}

pub async fn put_baseconfigure(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let Some(obj) = b.as_object().cloned() else {
        return Json(json!({"ret": 1, "msg": "无效的配置数据"})).into_response();
    };
    let mut updates = match obj.get("baseconfigure").and_then(|v| v.as_object()) {
        Some(inner) => inner.clone(),
        None => obj.clone(),
    };
    updates.remove("Keys");
    let mut updates_v = Value::Object(updates.clone());
    if let Some(err) = crate::api::luckypanel::validate_base_configure_updates(&mut updates_v) {
        return Json(err).into_response();
    }
    updates = updates_v.as_object().cloned().unwrap_or_default();
    if let Some(v) = updates.get_mut("SafeURL") {
        let normalized = crate::config::normalize_safe_url(v.as_str().unwrap_or(""));
        *v = json!(normalized);
    }
    let _cfg_snap = state.config.snapshot();
    let current_base = state.config.base_for_api();
    let safe_old = current_base.get("SafeURL").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let safe_new = updates.get("SafeURL").and_then(|v| v.as_str()).unwrap_or(&safe_old).to_string();
    let password = updates.get("AdminPassword").and_then(|v| v.as_str()).unwrap_or("********").to_string();
    let account = updates.get("AdminAccount").and_then(|v| v.as_str()).map(|s| s.to_string());
    let update_password = password != "********" && !password.is_empty();
    let updates_for_update = updates.clone();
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
                    for (k, v) in &updates_for_update {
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
            let mut snap = state.config.base_for_api();
            crate::api::luckypanel::enrich_base_snapshot(&mut snap);
            let delay = if crate::config::normalize_safe_url(&safe_old) != crate::config::normalize_safe_url(&safe_new) { 3000 } else { 0 };
            Json(json!({
                "ret": 0,
                "msg": "配置保存成功",
                "baseconfigure": snap,
                "snapshotRevision": cfg.revision,
                "serverProtocolRestartRequired": false,
                "adminReloadDelayMs": delay,
                "TwoFAKeySet": false,
                "adminLoginMode": effective_admin_login_mode(cfg.base())
            })).into_response()
        }
        Err(e) => crate::util::fail(format!("save failed: {e:#}")),
    }
}

pub async fn resource_usage(State(_state): State<Arc<AppState>>) -> Response {
    let entries: [(&str, u64, u64); 12] = [
        ("authentication", 64, 24),
        ("decompression", 64, 48),
        ("file", 256, 208),
        ("http_request", 1024, 768),
        ("outbound_tcp", 1024, 816),
        ("parser", 256, 184),
        ("process", 32, 16),
        ("storage", 96, 72),
        ("task", 64, 8),
        ("tls_handshake", 64, 48),
        ("transfer", 256, 192),
        ("waf", 129, 128),
    ];
    let mut work = Map::new();
    for (k, max, avail) in entries {
        work.insert(k.to_string(), json!({
            "active": 0,
            "maxActive": max,
            "publicActive": 0,
            "publicAvailable": avail
        }));
    }
    Json(json!({
        "ret": 0,
        "usage": {
            "work": work,
            "loginChallenges": {"active": 0, "maxActive": 4096},
            "sampledAt": chrono::Utc::now().timestamp_millis()
        }
    }))
    .into_response()
}

fn iface_addrs(name: &str) -> Vec<(IpAddr, u8)> {
    let mut out: Vec<(IpAddr, u8)> = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let item = &*cur;
            if !item.ifa_name.is_null() {
                let nm = std::ffi::CStr::from_ptr(item.ifa_name).to_string_lossy();
                if nm == name && !item.ifa_addr.is_null() {
                    let family = (*item.ifa_addr).sa_family as i32;
                    if family == libc::AF_INET && !item.ifa_netmask.is_null() {
                        let sin = &*(item.ifa_addr as *const libc::sockaddr_in);
                        let mask = &*(item.ifa_netmask as *const libc::sockaddr_in);
                        let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        let prefix = u32::from_be(mask.sin_addr.s_addr).count_ones() as u8;
                        out.push((IpAddr::V4(ip), prefix));
                    } else if family == libc::AF_INET6 && !item.ifa_netmask.is_null() {
                        let sin6 = &*(item.ifa_addr as *const libc::sockaddr_in6);
                        let mask = &*(item.ifa_netmask as *const libc::sockaddr_in6);
                        let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        let mut prefix: u8 = 0;
                        for b in mask.sin6_addr.s6_addr {
                            if b == 0xff { prefix += 8; } else { prefix += b.leading_ones() as u8; break; }
                        }
                        out.push((IpAddr::V6(ip), prefix));
                    }
                }
            }
            cur = item.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out.sort_by(|a, b| {
        let va = a.0.is_ipv4();
        let vb = b.0.is_ipv4();
        if va != vb { return vb.cmp(&va); }
        a.0.to_string().cmp(&b.0.to_string())
    });
    out.dedup();
    out
}

fn netinterfaces_value() -> Value {
    let mut names: Vec<(i32, String)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let idx = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
                .ok()
                .and_then(|v| v.trim().parse::<i32>().ok())
                .unwrap_or(0);
            names.push((idx, name));
        }
    }
    names.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let mut out: Vec<Value> = Vec::new();
    for (idx, name) in names {
        let mac = std::fs::read_to_string(format!("/sys/class/net/{name}/address"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let hardware = if name == "lo" || mac == "00:00:00:00:00:00" { String::new() } else { mac };
        let mtu = std::fs::read_to_string(format!("/sys/class/net/{name}/mtu"))
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let flags_raw = std::fs::read_to_string(format!("/sys/class/net/{name}/flags"))
            .ok()
            .and_then(|v| u32::from_str_radix(v.trim().trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
        let mut flags: Vec<&str> = Vec::new();
        if flags_raw & 0x1 != 0 { flags.push("up"); }
        if flags_raw & 0x2 != 0 { flags.push("broadcast"); }
        if flags_raw & 0x8 != 0 { flags.push("loopback"); }
        if flags_raw & 0x10 != 0 { flags.push("pointtopoint"); }
        if flags_raw & 0x1000 != 0 { flags.push("multicast"); }
        let addrs: Vec<Value> = iface_addrs(&name)
            .into_iter()
            .map(|(ip, prefix)| json!({"addr": format!("{ip}/{prefix}")}))
            .collect();
        out.push(json!({
            "addrs": addrs,
            "flags": flags,
            "hardwareAddr": hardware,
            "index": idx,
            "mtu": mtu,
            "name": name
        }));
    }
    Value::Array(out)
}

fn netinterfaces_legacy_value() -> Value {
    let mut names = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            names.push(e.file_name().to_string_lossy().to_string());
        }
    }
    names.sort();
    let mut v4: Vec<Value> = Vec::new();
    let mut v6: Vec<Value> = Vec::new();
    for name in names {
        let mac = std::fs::read_to_string(format!("/sys/class/net/{name}/address")).unwrap_or_default().trim().to_string();
        let ipv4 = crate::ddns::interface_ips(&name, false);
        let mut ipv6 = crate::ddns::interface_ips(&name, true);
        ipv6.sort_by(|a, b| b.to_string().cmp(&a.to_string()));
        if !ipv4.is_empty() {
            v4.push(json!({"NetInterfaceName": name, "HardwareAddr": mac, "AddressList": ipv4.iter().map(|i| i.to_string()).collect::<Vec<_>>()}));
        }
        if !ipv6.is_empty() {
            v6.push(json!({"NetInterfaceName": name, "HardwareAddr": "", "AddressList": ipv6.iter().map(|i| i.to_string()).collect::<Vec<_>>()}));
        }
    }
    json!({"IPv4NewInterfaces": v4, "IPv6NewInterfaces": v6})
}

pub async fn netinterfaces(State(_state): State<Arc<AppState>>) -> Response {
    Json(json!({"data": netinterfaces_legacy_value(), "ret": 0})).into_response()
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
    let enabled = cfg.base().get("TwoFAEnable").and_then(|v| v.as_bool()).unwrap_or(false);
    if !enabled {
        return Json(json!({"msg": "两步验证未启用", "ret": 1})).into_response();
    }
    Json(json!({"ret": 0, "TwoFAEnable": true, "password": ""})).into_response()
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
    let hidden = cfg.value.get("hiddenModules").cloned().unwrap_or(Value::Null);
    let modules: Vec<Value> = MODULES.iter().map(|(k, _, _)| json!(k)).collect();
    let detailed: Vec<Value> = MODULES
        .iter()
        .map(|(k, name, verify_supported)| {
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
                "verifySupported": verify_supported
            })
        })
        .collect();
    let mut verify_status = Map::new();
    for (k, _, _) in MODULES {
        verify_status.insert((*k).to_string(), json!(false));
    }
    let hide_more = cfg.base().get("hideMoreFeatures").and_then(|v| v.as_bool()).unwrap_or(false);
    Json(json!({
        "Modules": modules,
        "baseURL": "",
        "detailedModules": detailed,
        "extraModules": ["web_ech", "web_snirouting"],
        "hiddenModules": hidden,
        "hideMoreFeatures": hide_more,
        "isDefaultAuthInfo": false,
        "modulesVerifyStatus": verify_status,
        "noSetSafeURL": true,
        "ret": 0,
        "u": 0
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

pub async fn module_overview() -> Response {
    Json(json!({"modules": [], "ret": 0})).into_response()
}

pub async fn storage_capacity(State(state): State<Arc<AppState>>) -> Response {
    Json(state.status.storage_capacity()).into_response()
}

pub async fn host_overview(State(state): State<Arc<AppState>>) -> Response {
    Json(state.status.host_overview()).into_response()
}

fn decode_proc_ip(hex: &str) -> String {
    if hex.len() == 8 {
        let mut b = [0u8; 4];
        for i in 0..4 {
            b[3 - i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
        }
        return std::net::Ipv4Addr::from(b).to_string();
    }
    if hex.len() == 32 {
        let mut b = [0u8; 16];
        for chunk in 0..4 {
            for i in 0..4 {
                let idx = chunk * 8 + i * 2;
                b[chunk * 4 + (3 - i)] = u8::from_str_radix(&hex[idx..idx + 2], 16).unwrap_or(0);
            }
        }
        return std::net::Ipv6Addr::from(b).to_string();
    }
    hex.to_string()
}

fn scope_for(remote_ip: &str) -> &'static str {
    let Ok(ip) = remote_ip.parse::<IpAddr>() else { return "local"; };
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() || v4.is_private() || v4.is_link_local() { "local" } else { "external" }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local() { "local" } else { "external" }
        }
    }
}

pub async fn host_connections(uri: Uri) -> Response {
    let page = q(&uri, "page").and_then(|v| v.parse::<usize>().ok()).unwrap_or(1).max(1);
    let page_size = q(&uri, "pageSize").and_then(|v| v.parse::<usize>().ok()).unwrap_or(20).clamp(1, 200);
    let mut list: Vec<Value> = Vec::new();
    for (path, proto) in [("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp"), ("/proc/net/udp", "udp"), ("/proc/net/udp6", "udp")] {
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 { continue; }
            let (lh, lp) = cols[1].split_once(':').unwrap_or(("", "0"));
            let (rh, rp) = cols[2].split_once(':').unwrap_or(("", "0"));
            let local_ip = decode_proc_ip(lh);
            let remote_ip = decode_proc_ip(rh);
            let local_port = u16::from_str_radix(lp, 16).unwrap_or(0);
            let remote_port = u16::from_str_radix(rp, 16).unwrap_or(0);
            let st = cols[3];
            let state = if proto == "udp" {
                "ESTABLISHED"
            } else {
                match st {
                    "01" => "ESTABLISHED",
                    "02" => "SYN_SENT",
                    "03" => "SYN_RECV",
                    "04" => "FIN_WAIT1",
                    "05" => "FIN_WAIT2",
                    "06" => "TIME_WAIT",
                    "07" => "CLOSE",
                    "08" => "CLOSE_WAIT",
                    "09" => "LAST_ACK",
                    "0A" => "LISTEN",
                    "0B" => "CLOSING",
                    "0C" => "NEW_SYN_RECV",
                    _ => "UNKNOWN",
                }
            };
            let scope = if state == "LISTEN" { "local" } else { scope_for(&remote_ip) };
            list.push(json!({
                "protocol": proto,
                "state": state,
                "localIP": local_ip,
                "localPort": local_port,
                "remoteIP": remote_ip,
                "remotePort": remote_port,
                "scope": scope,
                "pid": 0,
                "processName": "",
                "ipLocation": ""
            }));
        }
    }
    let total = list.len();
    let established_count = list.iter().filter(|x| x.get("state").and_then(|v| v.as_str()) == Some("ESTABLISHED")).count();
    let external_count = list.iter().filter(|x| x.get("scope").and_then(|v| v.as_str()) == Some("external")).count();
    let listening_count = list.iter().filter(|x| x.get("state").and_then(|v| v.as_str()) == Some("LISTEN")).count();
    let start = (page - 1).saturating_mul(page_size);
    let page_list: Vec<Value> = list.into_iter().skip(start).take(page_size).collect();
    Json(json!({
        "list": page_list,
        "page": page,
        "pageSize": page_size,
        "ret": 0,
        "summary": {
            "establishedCount": established_count,
            "externalCount": external_count,
            "listeningCount": listening_count,
            "total": total
        },
        "total": total
    })).into_response()
}

pub async fn host_processes(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let page = q(&uri, "page").and_then(|v| v.parse::<usize>().ok()).unwrap_or(1).max(1);
    let page_size = q(&uri, "pageSize").and_then(|v| v.parse::<usize>().ok()).unwrap_or(20).clamp(1, 200);
    let v = state.status.host_processes();
    let list = v.get("list").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    let total = list.len();
    let top_cpu = list.first().cloned();
    let top_memory = list.iter().max_by_key(|x| x.get("memoryBytes").and_then(|v| v.as_u64()).unwrap_or(0)).cloned();
    let listening_count = list.iter().filter(|x| x.get("listeningPorts").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false)).count();
    let start = (page - 1).saturating_mul(page_size);
    let page_list: Vec<Value> = list.into_iter().skip(start).take(page_size).collect();
    Json(json!({
        "list": page_list,
        "page": page,
        "pageSize": page_size,
        "ret": 0,
        "summary": {
            "listeningCount": listening_count,
            "topCPU": top_cpu,
            "topMemory": top_memory,
            "total": total
        },
        "total": total
    })).into_response()
}

pub async fn host_process_kill(body: Bytes) -> Response {
    let b = parse_body(&body);
    let mut pid = b.get("pid").and_then(|v| v.as_i64()).unwrap_or(0);
    if pid == 0 { pid = b.get("Pid").and_then(|v| v.as_i64()).unwrap_or(0); }
    if pid <= 1 {
        return Json(json!({"msg": "终止进程失败：无效的进程 PID", "ret": 1})).into_response();
    }
    if pid == std::process::id() as i64 {
        return Json(json!({"msg": "终止进程失败：不能终止当前服务进程", "ret": 1})).into_response();
    }
    if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
        return Json(json!({"msg": "终止进程失败：process does not exist", "ret": 1})).into_response();
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    if rc != 0 {
        return Json(json!({"msg": "终止进程失败：operation failed", "ret": 1})).into_response();
    }
    Json(json!({"msg": "ok", "pid": pid, "ret": 0})).into_response()
}

pub async fn history_meta(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let base = cfg.base();
    let enabled = base.get("EnableStatusHistory").and_then(|v| v.as_bool()).unwrap_or(false);
    let retention = base.get("StatusHistoryRetentionDays").and_then(|v| v.as_i64()).unwrap_or(30);
    let interval = base.get("StatusHistorySampleIntervalSeconds").and_then(|v| v.as_i64()).unwrap_or(60);
    let hist = state.status_history.lock();
    let (recording_started, last_sample, earliest, latest) = if enabled {
        let first = hist.first().and_then(|v| v.get("time")).and_then(|v| v.as_u64()).unwrap_or(0);
        let last = hist.last().and_then(|v| v.get("time")).and_then(|v| v.as_u64()).unwrap_or(0);
        (state.started_at_unix(), last, first, last)
    } else {
        (0, 0, 0, 0)
    };
    Json(json!({
        "ret": 0,
        "meta": {
            "enabled": enabled,
            "retentionDays": retention,
            "sampleIntervalSeconds": interval,
            "recordingStartedAt": recording_started,
            "lastSampleAt": last_sample,
            "lastSampleError": "",
            "earliestRecordAt": earliest,
            "latestRecordAt": latest,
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
    let start_s = q(&uri, "start");
    let end_s = q(&uri, "end");
    let (Some(start), Some(end)) = (
        start_s.as_deref().and_then(|s| s.parse::<i64>().ok()),
        end_s.as_deref().and_then(|s| s.parse::<i64>().ok()),
    ) else {
        return Json(json!({"msg": "invalid time range", "ret": 1})).into_response();
    };
    if start < 0 || end < 0 || start > end {
        return Json(json!({"msg": "invalid time range", "ret": 1})).into_response();
    }
    let hist = state.status_history.lock().clone();
    let legacy_sample = |item: &Value| -> Value {
        let t = item.get("time").and_then(|v| v.as_i64()).unwrap_or(0);
        let st = item.get("status").cloned().unwrap_or(json!({}));
        compat::legacy_status_sample(&st, t)
    };
    if start == 0 {
        let samples: Vec<Value> = hist.iter().map(&legacy_sample).collect();
        return Json(json!({"ret": 0, "samples": samples})).into_response();
    }
    let span = end - start;
    if span > 93 * 86400 {
        if span > 3650 * 86400 {
            return Json(json!({"msg": "invalid time range", "ret": 1})).into_response();
        }
        return Json(json!({"msg": "query range exceeds 93 days", "ret": 1})).into_response();
    }
    let bucket_req = q(&uri, "bucket").unwrap_or_default();
    let bucket = match bucket_req.as_str() {
        "1m" | "5m" | "1h" | "1d" => bucket_req.clone(),
        _ => if span <= 6 * 3600 { "1m".to_string() } else if span <= 3 * 86400 { "5m".to_string() } else if span <= 45 * 86400 { "1h".to_string() } else { "1d".to_string() },
    };
    let cfg = state.config.snapshot();
    let base = cfg.base();
    let enabled = base.get("EnableStatusHistory").and_then(|v| v.as_bool()).unwrap_or(false);
    let retention_days = base.get("StatusHistoryRetentionDays").and_then(|v| v.as_i64()).unwrap_or(30);
    let mut series: Vec<Value> = Vec::new();
    let mut legacy_samples: Vec<Value> = Vec::new();
    if enabled {
        for item in &hist {
            let t = item.get("time").and_then(|v| v.as_i64()).unwrap_or(0);
            if t < start || t > end { continue; }
            let s = legacy_sample(item);
            let mut entry = s.clone();
            if let Some(o) = entry.as_object_mut() {
                o.insert("Coverage".into(), json!({"expected": 1, "actual": 1, "gaps": []}));
            }
            series.push(entry);
            legacy_samples.push(s);
        }
    }
    let recording_started = if enabled { hist.first().and_then(|v| v.get("time")).and_then(|v| v.as_i64()).unwrap_or(0) } else { 0 };
    let point_count = series.len();
    Json(json!({
        "bucket": bucket,
        "enabled": enabled,
        "pointCount": point_count,
        "recordingStartedAt": recording_started,
        "ret": 0,
        "retentionDays": retention_days,
        "samples": legacy_samples,
        "series": series,
    })).into_response()
}

pub async fn history_clear(State(state): State<Arc<AppState>>) -> Response {
    state.status_history.lock().clear();
    Json(json!({"msg": "ok", "ret": 0})).into_response()
}

pub async fn history_process_ranks(uri: Uri) -> Response {
    let start = q(&uri, "start").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    let end = q(&uri, "end").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    if start <= 0 || end <= 0 || end < start {
        return Json(json!({"msg": "invalid time range", "ret": 1})).into_response();
    }
    if end - start > 8_027_008_i64 {
        return Json(json!({"msg": "query range exceeds 93 days", "ret": 1})).into_response();
    }
    Json(json!({"available": false, "cpuPeak": null, "memoryPeak": null, "ret": 0})).into_response()
}

pub async fn status_ws(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> Response {
    ws.on_upgrade(move |socket| status_ws_loop(socket, state))
}

fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn pb_key(out: &mut Vec<u8>, field: u32, wire: u32) {
    pb_varint(out, ((field as u64) << 3) | wire as u64);
}

fn pb_u64(out: &mut Vec<u8>, field: u32, v: u64) {
    pb_key(out, field, 0);
    pb_varint(out, v);
}

fn pb_bool(out: &mut Vec<u8>, field: u32, v: bool) {
    pb_u64(out, field, if v { 1 } else { 0 });
}

fn pb_float(out: &mut Vec<u8>, field: u32, v: f32) {
    pb_key(out, field, 5);
    out.extend_from_slice(&v.to_le_bytes());
}

fn pb_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    pb_key(out, field, 2);
    pb_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn pb_string(out: &mut Vec<u8>, field: u32, s: &str) {
    pb_bytes(out, field, s.as_bytes());
}

fn parse_percent(v: Option<&Value>) -> f32 {
    let s = v.and_then(|x| x.as_str()).unwrap_or("0");
    s.trim().trim_end_matches('%').trim().parse::<f32>().unwrap_or(0.0)
}

fn parse_mb_bytes(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => {
            let t = s.trim();
            let num = t.trim_end_matches("MB").trim_end_matches("mb").trim();
            num.parse::<f64>().map(|n| (n * 1024.0 * 1024.0) as u64).unwrap_or(0)
        }
        _ => 0,
    }
}

fn parse_u64_value(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

fn status_protobuf_payload(d: &Value) -> Vec<u8> {
    let total_mem = d.get("totleMem").and_then(|v| v.as_u64()).unwrap_or(0);
    let used_mem = d.get("usedMem").and_then(|v| v.as_u64()).unwrap_or(0);
    let used_cpu = parse_percent(d.get("usedCPU"));
    let proc_cpu = parse_percent(d.get("currentProcessUsedCPU"));
    let goroutine = parse_u64_value(d.get("goroutine"));
    let proc_mem = parse_mb_bytes(d.get("processUsedMem"));
    let heap_inuse = parse_mb_bytes(d.get("HeapInuse"));
    let handle_count = d.get("handleCount").and_then(|v| v.as_u64()).unwrap_or(0);
    let num_gc = d.get("NumGC").and_then(|v| v.as_u64()).unwrap_or(0);
    let net_in = d.get("netin").and_then(|v| v.as_u64()).unwrap_or(0);
    let net_out = d.get("netout").and_then(|v| v.as_u64()).unwrap_or(0);
    let net_in_speed = d.get("lastNetInSpeed").and_then(|v| v.as_u64()).unwrap_or(0);
    let net_out_speed = d.get("lastNetOutSpeed").and_then(|v| v.as_u64()).unwrap_or(0);
    let run_time = d.get("runTime").and_then(|v| v.as_str()).unwrap_or("");
    let query_time = d.get("queryTime").and_then(|v| v.as_str()).unwrap_or("");

    let mut out = Vec::with_capacity(256);
    pb_bool(&mut out, 1, true);
    pb_u64(&mut out, 3, total_mem);
    pb_u64(&mut out, 4, used_mem);
    pb_float(&mut out, 5, used_cpu);
    pb_float(&mut out, 6, proc_cpu);
    pb_u64(&mut out, 7, goroutine);
    pb_u64(&mut out, 8, proc_mem);
    pb_u64(&mut out, 9, net_in);
    pb_u64(&mut out, 10, net_out);
    pb_u64(&mut out, 11, net_in_speed);
    pb_u64(&mut out, 12, net_out_speed);
    pb_u64(&mut out, 13, handle_count);
    pb_u64(&mut out, 14, num_gc);
    pb_u64(&mut out, 15, heap_inuse);
    pb_string(&mut out, 16, run_time);
    pb_string(&mut out, 17, query_time);
    pb_string(&mut out, 18, "inactive");
    pb_string(&mut out, 19, "swap");
    pb_u64(&mut out, 20, 0);
    pb_u64(&mut out, 21, 0);

    let mut sample = Vec::with_capacity(96);
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    pb_u64(&mut sample, 1, now_secs);
    pb_float(&mut sample, 2, used_cpu);
    pb_float(&mut sample, 3, proc_cpu);
    pb_u64(&mut sample, 4, total_mem);
    pb_u64(&mut sample, 5, used_mem);
    pb_u64(&mut sample, 6, net_in);
    pb_u64(&mut sample, 7, net_out);
    pb_u64(&mut sample, 8, net_in_speed);
    pb_u64(&mut sample, 9, net_out_speed);
    pb_u64(&mut sample, 10, proc_mem);
    pb_bytes(&mut out, 50, &sample);
    out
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
                let payload = status_protobuf_payload(&d);
                let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
                if enc.write_all(&payload).is_ok() {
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
    let count = entries.len();
    let logs: Vec<Value> = entries
        .iter()
        .map(|e| json!({
            "log": e.message,
            "time": e.time,
            "timestamp": format!("{}{:09}", e.seq, e.seq)
        }))
        .collect();
    Json(json!({"logs": logs, "logsCount": count, "ret": 0})).into_response()
}

pub async fn configure_export(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let mut val = cfg.value.clone();
    if let Some(base) = val.get_mut("base").and_then(|v| v.as_object_mut()) {
        base.insert("AdminPassword".into(), json!("********"));
    }
    let data = serde_json::to_vec_pretty(&val).unwrap_or_default();
    // Store-only ZIP archive with the official backup entry name.
    let zip = make_store_zip("lucky_base.lkcf", &data);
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

static PENDING_RESTORE: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashMap<String, Value>>> = std::sync::OnceLock::new();

fn pending_restore() -> &'static parking_lot::Mutex<std::collections::HashMap<String, Value>> {
    PENDING_RESTORE.get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()))
}

fn extract_store_zip_entry(body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < 30 || body[0..4] != [0x50, 0x4b, 0x03, 0x04] {
        return None;
    }
    let method = u16::from_le_bytes([body[8], body[9]]);
    let size = u32::from_le_bytes([body[18], body[19], body[20], body[21]]) as usize;
    let name_len = u16::from_le_bytes([body[26], body[27]]) as usize;
    let extra_len = u16::from_le_bytes([body[28], body[29]]) as usize;
    let start = 30usize.checked_add(name_len)?.checked_add(extra_len)?;
    let end = start.checked_add(size)?;
    if end <= body.len() && method == 0 {
        return Some(body[start..end].to_vec());
    }
    None
}

pub async fn configure_import(_state: State<Arc<AppState>>, body: Bytes) -> Response {
    let raw = extract_store_zip_entry(&body).unwrap_or_else(|| body.to_vec());
    let Ok(mut v) = serde_json::from_slice::<Value>(&raw) else {
        return Json(json!({"msg": "配置文件格式错误", "ret": 1})).into_response();
    };
    // Accept either a full root config or a base-only snapshot.
    if let Some(obj) = v.as_object_mut() {
        if obj.contains_key("baseconfigure") || obj.contains_key("base") {
            if let Some(base) = obj.get("baseconfigure").cloned() {
                obj.insert("base".into(), base);
            }
        }
    }
    if !v.is_object() {
        return Json(json!({"msg": "配置文件格式错误", "ret": 1})).into_response();
    }
    let key = crate::util::random_key(16);
    pending_restore().lock().insert(key.clone(), v);
    Json(json!({"ret": 0, "key": key})).into_response()
}

pub async fn restore_configure(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").unwrap_or_default();
    let pending = pending_restore().lock().remove(&key);
    let Some(v) = pending else {
        return Json(json!({"msg": "还原配置确认密钥错误", "ret": 1})).into_response();
    };
    let res = state
        .config
        .update(move |root| {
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
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0, "msg": "ok"})).into_response(),
        Err(e) => crate::util::fail(format!("{e:#}")),
    }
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

fn client_identity_public(normalized: &Value, rules_null: bool) -> Value {
    let default_rule = normalized.get("defaultRule").cloned().unwrap_or_else(|| json!({}));
    let mut dr = serde_json::Map::new();
    if let Some(o) = default_rule.as_object() {
        for k in ["action", "ipMode", "trustedProxyCIDRs", "clientIPHeaders", "authHeader"] {
            if let Some(v) = o.get(k) { dr.insert(k.to_string(), v.clone()); }
        }
    }
    let rules = if rules_null { Value::Null } else { normalized.get("rules").cloned().unwrap_or_else(|| json!([])) };
    json!({
        "version": normalized.get("version").cloned().unwrap_or_else(|| json!(1)),
        "rules": rules,
        "defaultRule": Value::Object(dr)
    })
}

pub async fn clientidentity(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if body.is_empty() {
        let cfg = state.config.snapshot();
        let stored_raw = cfg.value.get("clientIdentity").filter(|v| v.is_object()).cloned();
        let rules_null = stored_raw.as_ref().and_then(|v| v.get("rules")).map(|v| v.is_null()).unwrap_or(true);
        let stored = stored_raw.unwrap_or_else(|| {
            json!({
                "version": 1,
                "defaultRule": {
                    "action": "allow", "ipMode": "proxy",
                    "trustedProxyCIDRs": [], "clientIPHeaders": ["X-Forwarded-For"],
                    "authHeader": "", "secret": "", "secretConfigured": false
                },
                "rules": []
            })
        });
        let normalized = crate::proxy::clientip::normalize_identity_config(&stored);
        let config = client_identity_public(&normalized, rules_null);
        let revision = cfg.value.get("clientIdentityRevision").and_then(|v| v.as_u64()).unwrap_or(2);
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
    let config_val = b.get("config").filter(|v| v.is_object()).cloned();
    let rev_val = b.get("revision");
    if config_val.is_none() || rev_val.is_none() {
        return (StatusCode::BAD_REQUEST, Json(json!({"msg": "configuration and revision are required", "ret": 1}))).into_response();
    }
    let expected_rev = match rev_val.and_then(|v| v.as_u64().or_else(|| v.as_i64().filter(|n| *n >= 0).map(|n| n as u64))) {
        Some(n) => n,
        None => return (StatusCode::BAD_REQUEST, Json(json!({"msg": "configuration and revision are required", "ret": 1}))).into_response(),
    };
    let config_in = config_val.unwrap();
    let mut normalized = crate::proxy::clientip::normalize_identity_config(&config_in);
    let current_cfg = state.config.snapshot();
    let current_rev = current_cfg.value.get("clientIdentityRevision").and_then(|v| v.as_u64()).unwrap_or(2);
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
    let rules_null = config_in.get("rules").map(|v| v.is_null()).unwrap_or(true);
    let mut stored = normalized.clone();
    if rules_null { stored["rules"] = Value::Null; }
    let normalized_c = stored.clone();
    let current_rev_c = current_rev;
    let res = state
        .config
        .update(move |root| {
            let obj = root.as_object_mut().ok_or_else(|| anyhow::anyhow!("bad root"))?;
            let live_rev = obj.get("clientIdentityRevision").and_then(|v| v.as_u64()).unwrap_or(2);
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
                "config": client_identity_public(&stored, rules_null),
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
    let peer = b.get("peerIP").and_then(|v| v.as_str()).unwrap_or("").trim();
    if peer.is_empty() || peer.parse::<std::net::IpAddr>().is_err() {
        return (StatusCode::BAD_REQUEST, Json(json!({"msg": "invalid preview source", "ret": 1}))).into_response();
    }
    match crate::proxy::clientip::preview_identity(&b) {
        Ok(v) => Json(v).into_response(),
        Err(e) => Json(json!({"ret": 1, "msg": e})).into_response(),
    }
}

pub async fn oauth_status() -> Response {
    Json(json!({"auth": false, "ret": 0})).into_response()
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

pub async fn firewall_status() -> Response {
    let now = chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, false);
    let mut tools = Vec::new();
    for name in ["iptables", "ip6tables"] {
        if let Ok(out) = std::process::Command::new(name).arg("--version").output() {
            if out.status.success() {
                let ver = String::from_utf8_lossy(&out.stdout).lines().next().unwrap_or("").trim().to_string();
                if !ver.is_empty() { tools.push(json!({"name": name, "version": ver})); }
            }
        }
    }
    let backend = if tools.iter().any(|t| t.get("name").and_then(|v| v.as_str()) == Some("iptables")) { "iptables" } else { "" };
    let state = if backend.is_empty() { "unavailable" } else { "ready" };
    let mut status = json!({
        "backend": backend,
        "tools": tools,
        "detectedAt": now,
        "lastChecked": now,
        "state": state
    });
    if backend.is_empty() { status["tools"] = json!([]); }
    Json(json!({"ret": 0, "status": status})).into_response()
}
