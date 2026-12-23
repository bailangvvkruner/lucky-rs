//! T14 WebTerminal official API handlers.

use super::{parse_body, q};
use crate::state::AppState;
use crate::terminal::{
    go_error, normalize_connection, WtConnection, WtLocalConfig, WtSessionConfig, WtShortcut, WtSplitLayout, WtTelnetConfig,
    WebTerminalManager, WsOut,
};
use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path as FsPath, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::Mutex as AsyncMutex;

fn j(v: Value) -> Response {
    Json(v).into_response()
}

fn parse_error() -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"msg": "RequestParseError", "ret": 1}))).into_response()
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "Are you ok？\n").into_response()
}

pub async fn sftp_root() -> Response {
    not_found()
}

fn parse_strict(body: &Bytes) -> Result<Value, ()> {
    serde_json::from_slice::<Value>(body).map_err(|_| ())
}

fn str_field(v: &Value, key: &str) -> Result<String, ()> {
    let Some(o) = v.as_object() else { return Err(()) };
    match o.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        _ => Err(()),
    }
}

fn opt_str_field(v: &Value, key: &str) -> Result<Option<String>, ()> {
    let Some(o) = v.as_object() else { return Err(()) };
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        _ => Err(()),
    }
}

fn int_field(v: &Value, key: &str) -> Result<i64, ()> {
    let Some(o) = v.as_object() else { return Err(()) };
    match o.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(n)) => n.as_i64().ok_or(()),
        _ => Err(()),
    }
}

fn bool_field(v: &Value, key: &str) -> Result<bool, ()> {
    let Some(o) = v.as_object() else { return Err(()) };
    match o.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(()),
    }
}

// ---------------------------------------------------------------------------
// Config / shells / logs / shortcuts / split layout
// ---------------------------------------------------------------------------

pub async fn config(State(state): State<Arc<AppState>>, method: Method, body: Bytes) -> Response {
    match method {
        Method::GET => j(json!({"config": state.terminal.session_config(), "ret": 0})),
        Method::PUT => {
            let Ok(v) = parse_strict(&body) else { return parse_error() };
            let inner = if v.get("config").map(|x| x.is_object()).unwrap_or(false) {
                v.get("config").unwrap().clone()
            } else {
                v
            };
            if !inner.is_object() {
                return parse_error();
            }
            let parse_i = |k: &str| -> Result<i64, ()> { int_field(&inner, k) };
            let cfg = match (parse_i("idleTimeout"), parse_i("bufferSize"), parse_i("heartbeatInterval"), parse_i("maxSessions"), parse_i("sessionKeepAlive")) {
                (Ok(a), Ok(b), Ok(c), Ok(d), Ok(e)) => WtSessionConfig {
                    idle_timeout: a,
                    buffer_size: b,
                    heartbeat_interval: c,
                    max_sessions: d,
                    session_keep_alive: e,
                },
                _ => return parse_error(),
            };
            state.terminal.set_session_config(cfg);
            j(json!({"ret": 0}))
        }
        _ => not_found(),
    }
}

pub async fn shells(method: Method) -> Response {
    if method != Method::GET {
        return not_found();
    }
    j(json!({
        "platform": "linux",
        "shells": [
            {"name": "Bash", "path": "/bin/bash", "platform": "unix"},
            {"name": "Sh", "path": "/bin/sh", "platform": "unix"},
            {"name": "Zsh", "path": "/bin/zsh", "platform": "unix"},
            {"name": "Fish", "path": "/usr/bin/fish", "platform": "unix"}
        ],
        "ret": 0
    }))
}

pub async fn logs(State(state): State<Arc<AppState>>, method: Method, uri: Uri) -> Response {
    if method != Method::GET {
        return not_found();
    }
    let page = q(&uri, "page").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    let page_size = q(&uri, "pageSize").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    j(state.terminal.logs_page(page, page_size))
}

pub async fn global_shortcuts(State(state): State<Arc<AppState>>, method: Method, body: Bytes) -> Response {
    match method {
        Method::GET => j(json!({"ret": 0, "shortcuts": state.terminal.global_shortcuts()})),
        Method::PUT => {
            let Ok(v) = parse_strict(&body) else { return parse_error() };
            if !v.is_array() {
                return parse_error();
            }
            let shortcuts: Vec<WtShortcut> = match serde_json::from_value(v) {
                Ok(s) => s,
                Err(_) => return parse_error(),
            };
            state.terminal.set_global_shortcuts(shortcuts);
            j(json!({"ret": 0}))
        }
        _ => not_found(),
    }
}

pub async fn split_layout(State(state): State<Arc<AppState>>, method: Method, body: Bytes) -> Response {
    match method {
        Method::GET => {
            let (exists, layout) = state.terminal.split_layout();
            j(json!({"exists": exists, "layout": layout, "ret": 0}))
        }
        Method::PUT => {
            let Ok(v) = parse_strict(&body) else { return parse_error() };
            let layout: WtSplitLayout = match serde_json::from_value(v) {
                Ok(l) => l,
                Err(_) => return parse_error(),
            };
            state.terminal.set_split_layout(layout);
            j(json!({"ret": 0}))
        }
        Method::DELETE => {
            state.terminal.clear_split_layout();
            j(json!({"ret": 0}))
        }
        _ => not_found(),
    }
}

// ---------------------------------------------------------------------------
// Connections
// ---------------------------------------------------------------------------

fn preprocess_connection(mut v: Value) -> Value {
    if let Some(o) = v.as_object_mut() {
        let aliases = [
            ("Key", "key"),
            ("Name", "name"),
            ("Type", "type"),
            ("Remark", "remark"),
            ("LocalConfig", "localConfig"),
            ("SSHConfig", "sshConfig"),
            ("TelnetConfig", "telnetConfig"),
            ("Shortcuts", "shortcuts"),
            ("QuickAccessDirs", "quickAccessDirs"),
        ];
        for (up, lo) in aliases {
            if !o.contains_key(lo) {
                if let Some(val) = o.get(up).cloned() {
                    o.insert(lo.to_string(), val);
                }
            }
        }
        // Legacy core E2E used top-level { Key, Name, Type, Shell }.
        let is_local = o.get("type").and_then(|x| x.as_str()) == Some("local");
        if is_local && !o.contains_key("localConfig") {
            let shell = o.get("Shell").or_else(|| o.get("shell")).cloned();
            if let Some(shell) = shell {
                let mut lc = Map::new();
                lc.insert("shell".into(), shell);
                if let Some(wd) = o.get("WorkingDir").or_else(|| o.get("WorkDir")).cloned() {
                    lc.insert("workDir".into(), wd);
                }
                if let Some(env) = o.get("Env").cloned() {
                    lc.insert("env".into(), env);
                }
                o.insert("localConfig".into(), Value::Object(lc));
            }
        }
        // Legacy localConfig may itself use capitalized keys.
        if let Some(lc) = o.get_mut("localConfig").and_then(|x| x.as_object_mut()) {
            for (up, lo) in [("Shell", "shell"), ("WorkDir", "workDir"), ("Env", "env")] {
                if !lc.contains_key(lo) {
                    if let Some(val) = lc.get(up).cloned() {
                        lc.insert(lo.to_string(), val);
                    }
                }
            }
        }
        if let Some(sc) = o.get_mut("sshConfig").and_then(|x| x.as_object_mut()) {
            for (up, lo) in [("Host", "host"), ("Port", "port"), ("Username", "username"), ("Password", "password"), ("AuthType", "authType")] {
                if !sc.contains_key(lo) {
                    if let Some(val) = sc.get(up).cloned() {
                        sc.insert(lo.to_string(), val);
                    }
                }
            }
        }
    }
    v
}

fn make_connection(body: &Bytes) -> Result<WtConnection, ()> {
    let v = parse_strict(body)?;
    let v = preprocess_connection(v);
    serde_json::from_value::<WtConnection>(v).map_err(|_| ())
}

pub async fn connections(State(state): State<Arc<AppState>>, method: Method, uri: Uri, body: Bytes) -> Response {
    match method {
        Method::GET => {
            let list = state.terminal.connections_summary();
            j(json!({"list": list, "ret": 0}))
        }
        Method::POST => {
            let Ok(c) = make_connection(&body) else { return parse_error() };
            match state.terminal.add_connection(c) {
                Ok(()) => j(json!({"ret": 0})),
                Err((ret, msg)) => j(json!({"msg": msg, "ret": ret})),
            }
        }
        Method::PUT => {
            let Ok(c) = make_connection(&body) else { return parse_error() };
            match state.terminal.update_connection(c) {
                Ok(()) => j(json!({"ret": 0})),
                Err((ret, msg)) => j(json!({"msg": msg, "ret": ret})),
            }
        }
        Method::DELETE => {
            let b = parse_body(&body);
            let key = b
                .get("key")
                .or_else(|| b.get("Key"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| q(&uri, "key"))
                .or_else(|| q(&uri, "Key"))
                .unwrap_or_default();
            if key.is_empty() {
                return not_found();
            }
            if state.terminal.delete_connection(&key) {
                j(json!({"ret": 0}))
            } else {
                j(json!({"msg": format!("connection not found: {key}"), "ret": 1}))
            }
        }
        _ => not_found(),
    }
}

pub async fn connection_item(State(state): State<Arc<AppState>>, Path(key): Path<String>, method: Method, body: Bytes) -> Response {
    match method {
        Method::GET => match state.terminal.get_masked_connection(&key) {
            Some(c) => j(json!({"connection": serde_json::to_value(c).unwrap_or(Value::Null), "ret": 0})),
            None => j(json!({"msg": format!("connection not found: {key}"), "ret": 1})),
        },
        Method::DELETE => {
            if state.terminal.delete_connection(&key) {
                j(json!({"ret": 0}))
            } else {
                j(json!({"msg": format!("connection not found: {key}"), "ret": 1}))
            }
        }
        Method::PUT => {
            let Ok(mut c) = make_connection(&body) else { return parse_error() };
            if c.key.is_empty() {
                c.key = key;
            }
            match state.terminal.update_connection(c) {
                Ok(()) => j(json!({"ret": 0})),
                Err((ret, msg)) => j(json!({"msg": msg, "ret": ret})),
            }
        }
        _ => not_found(),
    }
}

pub async fn connection_quickaccess(State(state): State<Arc<AppState>>, Path(key): Path<String>, method: Method, body: Bytes) -> Response {
    if method != Method::PUT {
        return not_found();
    }
    let Ok(v) = parse_strict(&body) else { return parse_error() };
    let dirs = match v.as_object().and_then(|o| o.get("quickAccessDirs")) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => {
            let mut out = Vec::new();
            for item in a {
                match item.as_str() {
                    Some(s) => out.push(s.to_string()),
                    None => return parse_error(),
                }
            }
            out
        }
        _ => return parse_error(),
    };
    match state.terminal.set_quick_access(&key, dirs) {
        Ok(()) => j(json!({"ret": 0})),
        Err((ret, msg)) => j(json!({"msg": msg, "ret": ret})),
    }
}

pub async fn connection_ssh_host_key(State(state): State<Arc<AppState>>, Path(key): Path<String>, method: Method, body: Bytes) -> Response {
    match method {
        Method::PUT => {
            let Ok(v) = parse_strict(&body) else { return parse_error() };
            let (host, port, host_key, fp) = match (str_field(&v, "host"), int_field(&v, "port"), str_field(&v, "hostKey"), str_field(&v, "hostKeyFingerprint")) {
                (Ok(a), Ok(b), Ok(c), Ok(d)) => (a, b, c, d),
                _ => return parse_error(),
            };
            match state.terminal.trust_ssh_host_key(&key, &host, port, host_key, fp) {
                Ok(()) => j(json!({"ret": 0})),
                Err((ret, msg)) => j(json!({"msg": msg, "ret": ret})),
            }
        }
        Method::DELETE => match state.terminal.reset_ssh_host_key(&key) {
            Ok(()) => j(json!({"ret": 0})),
            Err((ret, msg)) => j(json!({"msg": msg, "ret": ret})),
        },
        _ => not_found(),
    }
}

pub async fn connection_order(State(state): State<Arc<AppState>>, method: Method, body: Bytes) -> Response {
    if method != Method::PUT {
        return not_found();
    }
    let Ok(v) = parse_strict(&body) else { return parse_error() };
    let Some(arr) = v.as_array() else { return parse_error() };
    let mut keys = Vec::new();
    for item in arr {
        match item.as_str() {
            Some(s) => keys.push(s.to_string()),
            None => return parse_error(),
        }
    }
    state.terminal.reorder_connections(&keys);
    j(json!({"ret": 0}))
}

pub async fn connection_test(State(state): State<Arc<AppState>>, method: Method, body: Bytes) -> Response {
    if method != Method::POST {
        return not_found();
    }
    let Ok(c) = make_connection(&body) else { return parse_error() };
    let (ret, msg, extra) = state.terminal.test_connection(c);
    let mut out = json!({"msg": msg, "ret": ret});
    if let (Some(extra), Some(o)) = (extra, out.as_object_mut()) {
        if let Some(eo) = extra.as_object() {
            for (k, v) in eo {
                o.insert(k.clone(), v.clone());
            }
        }
    }
    j(out)
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

pub async fn sessions(State(state): State<Arc<AppState>>, method: Method) -> Response {
    if method != Method::GET {
        return not_found();
    }
    let list = state.terminal.session_list();
    j(json!({"list": list, "ret": 0}))
}

pub async fn session_item(State(state): State<Arc<AppState>>, Path(id): Path<String>, method: Method) -> Response {
    match method {
        Method::GET => match state.terminal.session_detail(&id) {
            Some(s) => j(json!({"ret": 0, "session": s})),
            None => j(json!({"msg": format!("session not found: {id}"), "ret": 1})),
        },
        Method::DELETE => {
            if state.terminal.close_session_by_id(&id) {
                j(json!({"ret": 0}))
            } else {
                j(json!({"msg": format!("session not found: {id}"), "ret": 1}))
            }
        }
        _ => not_found(),
    }
}

pub async fn session_remark(State(state): State<Arc<AppState>>, Path(id): Path<String>, method: Method, body: Bytes) -> Response {
    if method != Method::PUT {
        return not_found();
    }
    if state.terminal.get_session(&id).is_none() {
        return j(json!({"msg": format!("session not found: {id}"), "ret": 2}));
    }
    let Ok(v) = parse_strict(&body) else { return parse_error() };
    let remark = match str_field(&v, "remark") {
        Ok(r) => r,
        Err(_) => return parse_error(),
    };
    state.terminal.set_session_remark(&id, remark);
    j(json!({"ret": 0}))
}

pub async fn session_stats(State(state): State<Arc<AppState>>, Path(id): Path<String>, method: Method) -> Response {
    if method != Method::GET {
        return not_found();
    }
    match state.terminal.session_stats(&id) {
        Some(v) => j(v),
        None => j(json!({"msg": format!("session not found: {id}"), "ret": 1})),
    }
}

pub async fn filebrowser_support(State(state): State<Arc<AppState>>, Path(id): Path<String>, method: Method) -> Response {
    if method != Method::GET {
        return not_found();
    }
    match state.terminal.filebrowser_support(&id) {
        Some(v) => j(v),
        None => j(json!({"msg": format!("session not found: {id}"), "ret": 1})),
    }
}

// ---------------------------------------------------------------------------
// WebSocket terminal
// ---------------------------------------------------------------------------

fn request_client_ip(req: &Request) -> String {
    if let Some(ci) = req.extensions().get::<axum::extract::ConnectInfo<SocketAddr>>() {
        return ci.0.ip().to_string();
    }
    for h in ["x-forwarded-for", "x-real-ip"] {
        if let Some(v) = req.headers().get(h).and_then(|v| v.to_str().ok()) {
            let first = v.split(',').next().unwrap_or("").trim();
            if !first.is_empty() {
                return first.to_string();
            }
        }
    }
    "127.0.0.1".to_string()
}

async fn ws_session_loop(
    sink: &mut SplitSink<WebSocket, Message>,
    stream: &mut SplitStream<WebSocket>,
    rx: &mut UnboundedReceiver<WsOut>,
    mgr: &Arc<WebTerminalManager>,
    session: &Arc<crate::terminal::WtSession>,
    client_id: u64,
) {
    loop {
        tokio::select! {
            out = rx.recv() => {
                match out {
                    Some(WsOut::Text(t)) => {
                        if sink.send(Message::Text(t.into())).await.is_err() { break; }
                    }
                    Some(WsOut::Binary(b)) => {
                        if sink.send(Message::Binary(b.into())).await.is_err() { break; }
                    }
                    Some(WsOut::Close) => {
                        let _ = sink.send(Message::Close(None)).await;
                        break;
                    }
                    None => break,
                }
            }
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let s = text.as_str();
                        if s.starts_with('{') {
                            if let Ok(v) = serde_json::from_str::<Value>(s) {
                                if v.get("type").and_then(|x| x.as_str()) == Some("resize") {
                                    let cols = v.get("cols").and_then(|x| x.as_u64()).unwrap_or(0) as u16;
                                    let rows = v.get("rows").and_then(|x| x.as_u64()).unwrap_or(0) as u16;
                                    mgr.session_resize(session, cols, rows);
                                }
                                continue;
                            }
                        }
                        mgr.session_input(session, s.as_bytes());
                    }
                    Some(Ok(Message::Binary(data))) => mgr.session_input(session, &data),
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
    let _ = client_id;
}

pub async fn connect_ws(State(state): State<Arc<AppState>>, Path(key): Path<String>, req: Request) -> Response {
    if req.method() != Method::GET {
        return not_found();
    }
    let Some(conn) = state.terminal.get_connection(&key) else {
        return j(json!({"msg": format!("connection not found: {key}"), "ret": 1}));
    };
    let client_ip = request_client_ip(&req);
    let (mut parts, _body) = req.into_parts();
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(ws) => ws,
        Err(_) => return j(json!({"msg": "invalid websocket upgrade", "ret": 1})),
    };
    let mgr = state.terminal.clone();
    ws.on_upgrade(move |socket| async move {
        let (mut sink, mut stream) = socket.split();
        let summary = crate::terminal::connection_summary_value(&conn);
        let connecting = json!({"conn": summary, "msg": "Establishing connection...", "type": "connecting"});
        if sink.send(Message::Text(connecting.to_string().into())).await.is_err() {
            return;
        }
        let session = match mgr.create_session(&conn, &client_ip, 120, 30) {
            Ok(s) => s,
            Err(e) => {
                let err = json!({"error": format!("connection failed: {e}"), "type": "error"});
                let _ = sink.send(Message::Text(err.to_string().into())).await;
                let _ = sink.send(Message::Close(None)).await;
                return;
            }
        };
        let client_id = mgr.next_client_id();
        let (tx, mut rx) = unbounded_channel();
        let connected = json!({
            "conn": summary,
            "msg": "Terminal connected",
            "sessionId": session.id,
            "type": "connected"
        });
        if mgr.designate_connected(&session, client_id, tx, connected, &conn.name, &conn.conn_type, &client_ip) {
            ws_session_loop(&mut sink, &mut stream, &mut rx, &mgr, &session, client_id).await;
        }
        mgr.detach_client(&session, client_id);
    })
}

pub async fn attach_ws(State(state): State<Arc<AppState>>, Path(id): Path<String>, req: Request) -> Response {
    if req.method() != Method::GET {
        return not_found();
    }
    let Some(session) = state.terminal.get_session(&id) else {
        return j(json!({"msg": format!("session not found: {id}"), "ret": 1}));
    };
    let client_ip = request_client_ip(&req);
    let (mut parts, _body) = req.into_parts();
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(ws) => ws,
        Err(_) => return j(json!({"msg": "invalid websocket upgrade", "ret": 1})),
    };
    let mgr = state.terminal.clone();
    ws.on_upgrade(move |socket| async move {
        let (mut sink, mut stream) = socket.split();
        let client_id = mgr.next_client_id();
        let (tx, mut rx) = unbounded_channel();
        if mgr.designate_attach(&session, client_id, tx, &client_ip) {
            ws_session_loop(&mut sink, &mut stream, &mut rx, &mgr, &session, client_id).await;
        }
        mgr.detach_client(&session, client_id);
    })
}

// ---------------------------------------------------------------------------
// SFTP file operations
// ---------------------------------------------------------------------------

fn wt_clean_path(p: &str) -> String {
    if p.is_empty() {
        return "/".to_string();
    }
    let is_abs = p.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(last) = stack.last() {
                    if *last != ".." {
                        stack.pop();
                        continue;
                    }
                }
                if !is_abs {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    if is_abs {
        format!("/{}", stack.join("/"))
    } else if stack.is_empty() {
        ".".to_string()
    } else {
        stack.join("/")
    }
}

fn join_path(a: &str, b: &str) -> String {
    if a.is_empty() {
        return wt_clean_path(b);
    }
    if b.is_empty() {
        return wt_clean_path(a);
    }
    wt_clean_path(&format!("{}/{}", a.trim_end_matches('/'), b))
}

fn dir_name_of(p: &str) -> String {
    let clean = wt_clean_path(p);
    match clean.rfind('/') {
        Some(0) => "/".to_string(),
        Some(i) => clean[..i].to_string(),
        None => ".".to_string(),
    }
}

fn base_name_of(p: &str) -> String {
    let clean = wt_clean_path(p);
    match clean.rfind('/') {
        Some(i) => clean[i + 1..].to_string(),
        None => clean,
    }
}

fn ext_of(p: &str) -> String {
    let base = base_name_of(p);
    match base.rfind('.') {
        Some(i) => base[i..].to_string(),
        None => String::new(),
    }
}

fn go_io_msg(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "no such file or directory".into(),
        std::io::ErrorKind::PermissionDenied => "permission denied".into(),
        std::io::ErrorKind::AlreadyExists => "file exists".into(),
        _ => e.to_string(),
    }
}

fn wt_mode_string(meta: &std::fs::Metadata) -> String {
    let ft = meta.file_type();
    let mut s = String::new();
    s.push(if ft.is_symlink() {
        'l'
    } else if ft.is_dir() {
        'd'
    } else {
        '-'
    });
    let perm = meta.permissions().mode() & 0o777;
    let bits = [0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001];
    let chars = ['r', 'w', 'x', 'r', 'w', 'x', 'r', 'w', 'x'];
    for (i, bit) in bits.iter().enumerate() {
        if perm & bit != 0 {
            s.push(chars[i]);
        } else {
            s.push('-');
        }
    }
    s
}

fn safe_join(base: &str, name: &str) -> PathBuf {
    let clean = wt_clean_path(name);
    let clean = clean.trim_start_matches('/');
    let base_path = PathBuf::from(base);
    let candidate = base_path.join(clean);
    // Normalize lexically and ensure it stays under base.
    let mut norm = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::ParentDir => {
                norm.pop();
            }
            Component::CurDir => {}
            other => norm.push(other.as_os_str()),
        }
    }
    let abs_base = std::fs::canonicalize(&base_path).unwrap_or(base_path.clone());
    if norm.starts_with(&base_path) || norm.starts_with(&abs_base) {
        norm
    } else {
        base_path.join(base_name_of(name))
    }
}

fn parse_multipart(content_type: &str, body: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let lower = content_type.to_ascii_lowercase();
    if !lower.starts_with("multipart/form-data") {
        return Err("request Content-Type isn't multipart/form-data".into());
    }
    let boundary = content_type
        .split(';')
        .find_map(|part| {
            let p = part.trim();
            p.strip_prefix("boundary=").map(|b| b.trim_matches('"').to_string())
        })
        .ok_or_else(|| "no multipart boundary param in Content-Type".to_string())?;
    let delim = format!("--{boundary}");
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(i) = find_sub(&body[pos..], delim.as_bytes()) {
        let after = pos + i + delim.len();
        if body[after..].starts_with(b"--") {
            break;
        }
        let start = if body[after..].starts_with(b"\r\n") { after + 2 } else { after };
        let marker = format!("\r\n--{boundary}");
        let rest = &body[start..];
        let Some(j) = find_sub(rest, marker.as_bytes()) else { break };
        let part = &rest[..j];
        let mut name = String::new();
        if let Some(hsep) = find_sub(part, b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&part[..hsep]);
            for line in headers.lines() {
                if line.to_ascii_lowercase().starts_with("content-disposition:") {
                    if let Some(ni) = line.find("name=\"") {
                        let r = &line[ni + 6..];
                        if let Some(end) = r.find('"') {
                            name = r[..end].to_string();
                        }
                    }
                }
            }
            let data = part[hsep + 4..].to_vec();
            out.push((name, data));
        }
        pos = start + j + 2;
    }
    Ok(out)
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn copy_path(src: &FsPath, dst: &FsPath) -> Result<(), String> {
    let st = std::fs::metadata(src).map_err(|e| go_io_msg(&e))?;
    if st.is_dir() {
        std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
        let mut entries: Vec<_> = std::fs::read_dir(src)
            .map_err(|e| e.to_string())?
            .filter_map(|e| e.ok())
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            copy_path(&e.path(), &dst.join(e.file_name()))?;
        }
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::copy(src, dst).map_err(|e| e.to_string())?;
    Ok(())
}

fn remove_path(path: &FsPath) -> std::io::Result<()> {
    let md = std::fs::symlink_metadata(path)?;
    if md.file_type().is_symlink() || !md.is_dir() {
        std::fs::remove_file(path)
    } else {
        std::fs::remove_dir_all(path)
    }
}

fn touch_times(path: &str) {
    let _ = std::fs::OpenOptions::new().create(true).append(true).open(path);
    use std::ffi::CString;
    if let Ok(c) = CString::new(path) {
        let times = [
            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_NOW },
            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_NOW },
        ];
        unsafe {
            libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0);
        }
    }
}

fn read_tar_entries(data: &[u8], mut cb: impl FnMut(&str, &[u8], u8, u32) -> Result<(), String>) -> Result<(), String> {
    let mut off = 0usize;
    while off + 512 <= data.len() {
        let hdr = &data[off..off + 512];
        if hdr.iter().all(|b| *b == 0) {
            break;
        }
        let name_raw = &hdr[0..100];
        let name = cstr_field(name_raw);
        let prefix = cstr_field(&hdr[345..500]);
        let full_name = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
        let mode_str = cstr_field(&hdr[100..108]);
        let mode = u32::from_str_radix(mode_str.trim(), 8).unwrap_or(0o644);
        let size_str = cstr_field(&hdr[124..136]);
        let size = u64::from_str_radix(size_str.trim(), 8).unwrap_or(0);
        let typeflag = hdr[156];
        off += 512;
        let size_usize = size as usize;
        if off + size_usize > data.len() {
            return Err("unexpected EOF".into());
        }
        let content = &data[off..off + size_usize];
        cb(&full_name, content, typeflag, mode)?;
        let pad = (512 - (size_usize % 512)) % 512;
        off += size_usize + pad;
    }
    Ok(())
}

fn cstr_field(b: &[u8]) -> String {
    let end = b.iter().position(|x| *x == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_string()
}

fn archive_format(p: &str) -> &'static str {
    let l = p.to_ascii_lowercase();
    if l.ends_with(".tar.gz") || l.ends_with(".tgz") {
        "tar.gz"
    } else if l.ends_with(".tar") {
        "tar"
    } else if l.ends_with(".zip") {
        "zip"
    } else {
        ""
    }
}

fn write_tar_header(out: &mut Vec<u8>, name: &str, mode: u32, size: u64, mtime: i64, typeflag: u8) {
    let mut h = [0u8; 512];
    let nb = name.as_bytes();
    let nlen = nb.len().min(100);
    h[..nlen].copy_from_slice(&nb[..nlen]);
    let write_oct = |buf: &mut [u8], val: u64| {
        let width = buf.len().saturating_sub(1);
        let s = format!("{:0width$o}", val, width = width);
        let bytes = s.as_bytes();
        let start = width.saturating_sub(bytes.len());
        for b in &mut buf[..width] {
            *b = b'0';
        }
        buf[start..width].copy_from_slice(&bytes[bytes.len().saturating_sub(width)..]);
        buf[width] = 0;
    };
    write_oct(&mut h[100..108], mode as u64);
    write_oct(&mut h[108..116], 0);
    write_oct(&mut h[116..124], 0);
    write_oct(&mut h[124..136], size);
    write_oct(&mut h[136..148], mtime.max(0) as u64);
    for b in &mut h[148..156] {
        *b = b' ';
    }
    h[156] = typeflag;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let sum: u32 = h.iter().map(|b| *b as u32).sum();
    let s = format!("{:06o}\0 ", sum);
    h[148..156].copy_from_slice(s.as_bytes());
    out.extend_from_slice(&h);
}

fn tar_add_path(tw: &mut Vec<u8>, abs: &FsPath, rel: &str) -> Result<(), String> {
    let md = std::fs::metadata(abs).map_err(|e| go_io_msg(&e))?;
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mode = md.permissions().mode() & 0o7777;
    if md.is_dir() {
        let mut name = rel.trim_end_matches('/').to_string();
        name.push('/');
        write_tar_header(tw, &name, mode, 0, mtime, b'5');
        let mut entries: Vec<_> = std::fs::read_dir(abs)
            .map_err(|e| go_io_msg(&e))?
            .filter_map(|e| e.ok())
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let child_rel = format!("{}/{}", rel.trim_end_matches('/'), e.file_name().to_string_lossy());
            tar_add_path(tw, &e.path(), &child_rel)?;
        }
        return Ok(());
    }
    let data = std::fs::read(abs).map_err(|e| go_io_msg(&e))?;
    write_tar_header(tw, rel, mode, data.len() as u64, mtime, b'0');
    tw.extend_from_slice(&data);
    let pad = (512 - (data.len() % 512)) % 512;
    tw.extend(std::iter::repeat(0u8).take(pad));
    Ok(())
}

fn create_tar_gz(dst: &str, paths: &[String]) -> Result<(), String> {
    let dst_path = FsPath::new(dst);
    if let Some(parent) = dst_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut tar = Vec::new();
    for p in paths {
        let abs = wt_clean_path(p);
        let base = base_name_of(&abs);
        tar_add_path(&mut tar, FsPath::new(&abs), &base)?;
    }
    tar.extend(std::iter::repeat(0u8).take(1024));
    let file = std::fs::File::create(dst_path).map_err(|e| go_io_msg(&e))?;
    let mut gz = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    gz.write_all(&tar).map_err(|e| e.to_string())?;
    gz.finish().map_err(|e| e.to_string())?;
    Ok(())
}

fn read_archive_list(path: &str, format: &str) -> Result<Vec<String>, String> {
    let bytes = std::fs::read(path).map_err(|e| go_io_msg(&e))?;
    match format {
        "tar.gz" | "tgz" => {
            let mut dec = flate2::read::GzDecoder::new(&bytes[..]);
            let mut plain = Vec::new();
            dec.read_to_end(&mut plain).map_err(|e| e.to_string())?;
            let mut names = Vec::new();
            read_tar_entries(&plain, |name, _, _, _| {
                names.push(name.to_string());
                Ok(())
            })?;
            Ok(names)
        }
        "tar" => {
            let mut names = Vec::new();
            read_tar_entries(&bytes, |name, _, _, _| {
                names.push(name.to_string());
                Ok(())
            })?;
            Ok(names)
        }
        "zip" => {
            let entries = read_zip_entries(&bytes)?;
            Ok(entries.into_iter().map(|e| e.name).collect())
        }
        _ => Err("unsupported archive format".into()),
    }
}

fn extract_archive(path: &str, out_dir: &str, format: &str) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| go_io_msg(&e))?;
    std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    match format {
        "tar.gz" | "tgz" => {
            let mut dec = flate2::read::GzDecoder::new(&bytes[..]);
            let mut plain = Vec::new();
            dec.read_to_end(&mut plain).map_err(|e| e.to_string())?;
            read_tar_entries(&plain, |name, content, typeflag, mode| {
                let target = safe_join(out_dir, name);
                if typeflag == b'5' || name.ends_with('/') {
                    std::fs::create_dir_all(&target).map_err(|e| e.to_string())?;
                } else if typeflag == b'0' || typeflag == 0 {
                    if let Some(parent) = target.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    std::fs::write(&target, content).map_err(|e| e.to_string())?;
                    let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode & 0o777));
                }
                Ok(())
            })?;
        }
        "tar" => {
            read_tar_entries(&bytes, |name, content, typeflag, mode| {
                let target = safe_join(out_dir, name);
                if typeflag == b'5' || name.ends_with('/') {
                    std::fs::create_dir_all(&target).map_err(|e| e.to_string())?;
                } else if typeflag == b'0' || typeflag == 0 {
                    if let Some(parent) = target.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    std::fs::write(&target, content).map_err(|e| e.to_string())?;
                    let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode & 0o777));
                }
                Ok(())
            })?;
        }
        "zip" => {
            for e in read_zip_entries(&bytes)? {
                let target = safe_join(out_dir, &e.name);
                if e.name.ends_with('/') {
                    std::fs::create_dir_all(&target).map_err(|e| e.to_string())?;
                    continue;
                }
                if let Some(parent) = target.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let data = zip_entry_data(&bytes, &e)?;
                std::fs::write(&target, data).map_err(|e| e.to_string())?;
            }
        }
        _ => return Err("unsupported archive format".into()),
    }
    Ok(())
}

struct ZipEntry {
    name: String,
    method: u16,
    comp_size: usize,
    uncomp_size: usize,
    local_off: usize,
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn read_zip_entries(data: &[u8]) -> Result<Vec<ZipEntry>, String> {
    if data.len() < 22 {
        return Err("zip: not a valid zip file".into());
    }
    let mut eocd = None;
    let start = data.len().saturating_sub(65557);
    for i in (start..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            eocd = Some(i);
            break;
        }
    }
    let eocd = eocd.ok_or_else(|| "zip: not a valid zip file".to_string())?;
    let count = le16(data, eocd + 10) as usize;
    let cd_off = le32(data, eocd + 16) as usize;
    let mut off = cd_off;
    let mut entries = Vec::new();
    for _ in 0..count {
        if off + 46 > data.len() || &data[off..off + 4] != b"PK\x01\x02" {
            break;
        }
        let method = le16(data, off + 10);
        let comp_size = le32(data, off + 20) as usize;
        let uncomp_size = le32(data, off + 24) as usize;
        let name_len = le16(data, off + 28) as usize;
        let extra_len = le16(data, off + 30) as usize;
        let comment_len = le16(data, off + 32) as usize;
        let local_off = le32(data, off + 42) as usize;
        if off + 46 + name_len > data.len() {
            break;
        }
        let name = String::from_utf8_lossy(&data[off + 46..off + 46 + name_len]).to_string();
        entries.push(ZipEntry { name, method, comp_size, uncomp_size, local_off });
        off += 46 + name_len + extra_len + comment_len;
    }
    Ok(entries)
}

fn zip_entry_data(data: &[u8], e: &ZipEntry) -> Result<Vec<u8>, String> {
    let lo = e.local_off;
    if lo + 30 > data.len() || &data[lo..lo + 4] != b"PK\x03\x04" {
        return Err("zip: bad local header".into());
    }
    let name_len = le16(data, lo + 26) as usize;
    let extra_len = le16(data, lo + 28) as usize;
    let start = lo + 30 + name_len + extra_len;
    let end = start + e.comp_size;
    if end > data.len() {
        return Err("zip: unexpected EOF".into());
    }
    let raw = &data[start..end];
    match e.method {
        0 => Ok(raw.to_vec()),
        8 => {
            let mut dec = flate2::read::DeflateDecoder::new(raw);
            let mut out = Vec::with_capacity(e.uncomp_size);
            dec.read_to_end(&mut out).map_err(|e| e.to_string())?;
            Ok(out)
        }
        _ => Err(format!("zip: unsupported method {}", e.method)),
    }
}

fn download_response(uri: &Uri, session_type: &str) -> Response {
    let p = q(uri, "path").unwrap_or_default();
    if p.is_empty() {
        return j(json!({"msg": "path is required", "ret": 1}));
    }
    if session_type == "ssh" {
        return j(json!({"msg": "SFTP not supported", "ret": 5}));
    }
    let target = wt_clean_path(&p);
    let st = match std::fs::metadata(&target) {
        Ok(m) => m,
        Err(e) => return j(json!({"msg": format!("failed to stat: {}", go_error("stat", &target, &e)), "ret": 4})),
    };
    if st.is_dir() {
        return j(json!({"msg": "cannot download directory", "ret": 5}));
    }
    let data = match std::fs::read(&target) {
        Ok(d) => d,
        Err(e) => return j(json!({"msg": e.to_string(), "ret": 4})),
    };
    let name = base_name_of(&target);
    let escaped = name.replace('"', "\\\"");
    let encoded = percent_encoding::utf8_percent_encode(&name, percent_encoding::NON_ALPHANUMERIC).to_string();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{escaped}\"; filename*=UTF-8''{encoded}"),
        )
        .header(header::CONTENT_LENGTH, data.len().to_string())
        .body(Body::from(data))
        .unwrap_or_else(|_| not_found())
}

pub async fn sftp_download(State(state): State<Arc<AppState>>, Path(key): Path<String>, method: Method, uri: Uri) -> Response {
    if method != Method::GET {
        return not_found();
    }
    let Some(session) = state.terminal.get_session(&key) else {
        return j(json!({"msg": format!("session not found: {key}"), "ret": 1}));
    };
    download_response(&uri, &session.connection_type)
}

pub async fn sftp_op(
    State(state): State<Arc<AppState>>,
    Path((key, op)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(session) = state.terminal.get_session(&key) else {
        return j(json!({"msg": format!("session not found: {key}"), "ret": 1}));
    };
    if session.connection_type == "ssh" {
        return sftp_ssh(&op, &method);
    }
    if session.connection_type != "local" {
        return j(json!({"msg": "SFTP not supported", "ret": 5}));
    }
    match op.as_str() {
        "list" => {
            if method != Method::GET {
                return not_found();
            }
            let target = wt_clean_path(&q(&uri, "path").unwrap_or_default());
            let rd = match std::fs::read_dir(&target) {
                Ok(rd) => rd,
                Err(e) => {
                    return j(json!({
                        "msg": format!("failed to read directory: {}", go_error("open", &target, &e)),
                        "ret": 3
                    }))
                }
            };
            let mut names: Vec<(String, PathBuf)> = rd
                .filter_map(|e| e.ok())
                .map(|e| (e.file_name().to_string_lossy().to_string(), e.path()))
                .collect();
            names.sort_by(|a, b| a.0.cmp(&b.0));
            let mut files: Vec<Value> = Vec::new();
            for (name, path) in names {
                let Ok(md) = std::fs::symlink_metadata(&path) else { continue };
                let is_symlink = md.file_type().is_symlink();
                let mut obj = Map::new();
                if is_symlink {
                    obj.insert("isSymlink".into(), json!(true));
                    if let Ok(lt) = std::fs::read_link(&path) {
                        obj.insert("linkTarget".into(), json!(lt.to_string_lossy()));
                    }
                    obj.insert("linkStatus".into(), json!("unresolved"));
                }
                obj.insert("name".into(), json!(name));
                obj.insert("path".into(), json!(join_path(&target, &name)));
                obj.insert("size".into(), json!(md.len()));
                obj.insert("mode".into(), json!(wt_mode_string(&md)));
                let mtime = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                obj.insert("modTime".into(), json!(mtime));
                obj.insert("isDir".into(), json!(md.is_dir()));
                files.push(Value::Object(obj));
            }
            j(json!({"files": files, "mode": "sftp", "path": target, "ret": 0}))
        }
        "resolve-link" => {
            if method != Method::GET {
                return not_found();
            }
            let p = q(&uri, "path").unwrap_or_default();
            if p.is_empty() {
                return j(json!({"msg": "Invalid path", "ret": 1}));
            }
            let target = wt_clean_path(&p);
            let link = match std::fs::symlink_metadata(&target) {
                Err(_) => json!({"isSymlink": true, "linkStatus": "missing"}),
                Ok(md) if !md.file_type().is_symlink() => json!({"isSymlink": true, "linkStatus": "not_symlink"}),
                Ok(_) => match std::fs::read_link(&target) {
                    Err(_) => json!({"isSymlink": true, "linkStatus": "missing"}),
                    Ok(lt) => {
                        let lts = lt.to_string_lossy().to_string();
                        let resolved = if lts.starts_with('/') {
                            wt_clean_path(&lts)
                        } else {
                            join_path(&dir_name_of(&target), &lts)
                        };
                        let mut link = Map::new();
                        link.insert("isSymlink".into(), json!(true));
                        link.insert("linkTarget".into(), json!(lts));
                        match std::fs::metadata(&resolved) {
                            Err(_) => {
                                link.insert("linkStatus".into(), json!("missing"));
                            }
                            Ok(st) => {
                                link.insert("linkStatus".into(), json!("ok"));
                                link.insert("resolvedPath".into(), json!(resolved));
                                if st.is_dir() {
                                    link.insert("targetIsDir".into(), json!(true));
                                }
                            }
                        }
                        Value::Object(link)
                    }
                },
            };
            j(json!({"link": link, "ret": 0}))
        }
        "read" => {
            if method != Method::GET {
                return not_found();
            }
            let p = q(&uri, "path").unwrap_or_default();
            if p.is_empty() {
                return j(json!({"msg": "path is required", "ret": 1}));
            }
            let target = wt_clean_path(&p);
            if let Ok(st) = std::fs::metadata(&target) {
                if st.is_dir() {
                    return j(json!({"msg": format!("read {target}: is a directory"), "ret": 5}));
                }
            }
            match std::fs::read(&target) {
                Ok(data) => j(json!({"content": String::from_utf8_lossy(&data), "path": target, "ret": 0})),
                Err(e) => j(json!({"msg": format!("failed to open file: {}", go_error("open", &target, &e)), "ret": 4})),
            }
        }
        "write" => {
            if method != Method::POST {
                return not_found();
            }
            let Ok(v) = parse_strict(&body) else { return parse_error() };
            let (path, content) = match (str_field(&v, "path"), str_field(&v, "content")) {
                (Ok(a), Ok(b)) => (a, b),
                _ => return parse_error(),
            };
            if path.is_empty() {
                return j(json!({"msg": "path is required", "ret": 1}));
            }
            let target = wt_clean_path(&path);
            let _ = std::fs::create_dir_all(dir_name_of(&target));
            match std::fs::write(&target, content.as_bytes()) {
                Ok(_) => j(json!({"path": target, "ret": 0})),
                Err(e) => j(json!({"msg": e.to_string(), "ret": 4})),
            }
        }
        "mkdir" => {
            if method != Method::POST {
                return not_found();
            }
            let Ok(v) = parse_strict(&body) else { return parse_error() };
            let path = match str_field(&v, "path") {
                Ok(p) => p,
                Err(_) => return parse_error(),
            };
            if !path.is_empty() {
                if let Err(e) = std::fs::create_dir_all(wt_clean_path(&path)) {
                    return j(json!({"msg": e.to_string(), "ret": 4}));
                }
            }
            j(json!({"ret": 0}))
        }
        "touch" => {
            if method != Method::POST {
                return not_found();
            }
            let Ok(v) = parse_strict(&body) else { return parse_error() };
            let path = match str_field(&v, "path") {
                Ok(p) => p,
                Err(_) => return parse_error(),
            };
            if path.is_empty() {
                return j(json!({"msg": "path is required", "ret": 1}));
            }
            let target = wt_clean_path(&path);
            let _ = std::fs::create_dir_all(dir_name_of(&target));
            match std::fs::OpenOptions::new().create(true).read(true).write(true).open(&target) {
                Ok(_) => {
                    touch_times(&target);
                    j(json!({"ret": 0}))
                }
                Err(e) => j(json!({"msg": e.to_string(), "ret": 4})),
            }
        }
        "remove" => {
            if method != Method::DELETE {
                return not_found();
            }
            let p = q(&uri, "path").unwrap_or_default();
            if p.is_empty() {
                return j(json!({"msg": "path is required", "ret": 1}));
            }
            let target = wt_clean_path(&p);
            if let Err(e) = std::fs::symlink_metadata(&target) {
                return j(json!({"msg": format!("failed to stat: {}", go_error("lstat", &target, &e)), "ret": 4}));
            }
            match remove_path(FsPath::new(&target)) {
                Ok(_) => j(json!({"ret": 0})),
                Err(e) => j(json!({"msg": go_error("remove", &target, &e), "ret": 4})),
            }
        }
        "rename" => {
            if method != Method::POST {
                return not_found();
            }
            let Ok(v) = parse_strict(&body) else { return parse_error() };
            let (oldp, newp) = match (str_field(&v, "oldPath"), str_field(&v, "newPath")) {
                (Ok(a), Ok(b)) => (wt_clean_path(&a), wt_clean_path(&b)),
                _ => return parse_error(),
            };
            match std::fs::rename(&oldp, &newp) {
                Ok(_) => j(json!({"ret": 0})),
                Err(e) => j(json!({"msg": format!("rename {} {}: {}", oldp, newp, go_io_msg(&e)), "ret": 4})),
            }
        }
        "copy" => {
            if method != Method::POST {
                return not_found();
            }
            let Ok(v) = parse_strict(&body) else { return parse_error() };
            let (src, dst) = match (str_field(&v, "src_path"), str_field(&v, "dst_path")) {
                (Ok(a), Ok(b)) => (a, b),
                _ => return parse_error(),
            };
            if src.is_empty() || dst.is_empty() {
                return j(json!({"msg": "src_path and dst_path are required", "ret": 1}));
            }
            let srcp = wt_clean_path(&src);
            let dstp = wt_clean_path(&dst);
            if let Err(e) = std::fs::metadata(&srcp) {
                return j(json!({"msg": format!("source not found: {}", go_error("stat", &srcp, &e)), "ret": 4}));
            }
            match copy_path(FsPath::new(&srcp), FsPath::new(&dstp)) {
                Ok(_) => j(json!({"ret": 0})),
                Err(e) => j(json!({"msg": e, "ret": 4})),
            }
        }
        "chmod" => {
            if method != Method::POST {
                return not_found();
            }
            let Ok(v) = parse_strict(&body) else { return parse_error() };
            let (path, perms) = match (str_field(&v, "path"), str_field(&v, "permissions")) {
                (Ok(a), Ok(b)) => (a, b),
                _ => return parse_error(),
            };
            if path.is_empty() || perms.is_empty() {
                return j(json!({"msg": "path and permissions are required", "ret": 1}));
            }
            let raw = perms.strip_prefix("0o").unwrap_or(&perms);
            let mode = match u32::from_str_radix(raw, 8) {
                Ok(m) => m,
                Err(_) => return j(json!({"msg": format!("invalid permissions: {perms}"), "ret": 4})),
            };
            match std::fs::set_permissions(wt_clean_path(&path), std::fs::Permissions::from_mode(mode)) {
                Ok(_) => j(json!({"ret": 0})),
                Err(e) => j(json!({"msg": e.to_string(), "ret": 4})),
            }
        }
        "compress" => {
            if method != Method::POST {
                return not_found();
            }
            let Ok(v) = parse_strict(&body) else { return parse_error() };
            let paths: Vec<String> = match v.as_object().and_then(|o| o.get("paths")) {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(a)) => {
                    let mut out = Vec::new();
                    for item in a {
                        match item.as_str() {
                            Some(s) => out.push(s.to_string()),
                            None => return parse_error(),
                        }
                    }
                    out
                }
                _ => return parse_error(),
            };
            if paths.is_empty() {
                return j(json!({"msg": "paths are required", "ret": 1}));
            }
            let output_path = match str_field(&v, "output_path") {
                Ok(s) => s,
                Err(_) => return parse_error(),
            };
            let output_name = match str_field(&v, "output_name") {
                Ok(s) => s,
                Err(_) => return parse_error(),
            };
            let out_path = if output_path.is_empty() {
                dir_name_of(&wt_clean_path(&paths[0]))
            } else {
                wt_clean_path(&output_path)
            };
            let mut name = if output_name.is_empty() {
                format!("archive_{}.tar.gz", chrono::Local::now().format("%Y%m%d_%H%M%S"))
            } else {
                output_name
            };
            if !name.to_ascii_lowercase().ends_with(".tar.gz") {
                name.push_str(".tar.gz");
            }
            let full = join_path(&out_path, &name);
            match create_tar_gz(&full, &paths) {
                Ok(_) => j(json!({"output": full, "ret": 0})),
                Err(e) => j(json!({"msg": e, "ret": 4})),
            }
        }
        "decompress" => {
            if method != Method::POST {
                return not_found();
            }
            let Ok(v) = parse_strict(&body) else { return parse_error() };
            let (file_path, output_path) = match (str_field(&v, "file_path"), str_field(&v, "output_path")) {
                (Ok(a), Ok(b)) => (a, b),
                _ => return parse_error(),
            };
            if file_path.is_empty() {
                return j(json!({"msg": "file_path is required", "ret": 1}));
            }
            let archive = wt_clean_path(&file_path);
            let format = archive_format(&archive);
            if format.is_empty() {
                return j(json!({"msg": format!("unsupported archive format: {}", ext_of(&archive)), "ret": 4}));
            }
            let out = if output_path.is_empty() { dir_name_of(&archive) } else { wt_clean_path(&output_path) };
            match extract_archive(&archive, &out, format) {
                Ok(_) => j(json!({"ret": 0})),
                Err(e) => j(json!({"msg": e, "ret": 4})),
            }
        }
        "preview-archive" => {
            if method != Method::GET {
                return not_found();
            }
            let p = q(&uri, "path").unwrap_or_default();
            if p.is_empty() {
                return j(json!({"msg": "path is required", "ret": 1}));
            }
            let archive = wt_clean_path(&p);
            let format = archive_format(&archive);
            if format.is_empty() {
                return j(json!({"msg": format!("unsupported archive format: {}", ext_of(&archive)), "ret": 4}));
            }
            match read_archive_list(&archive, format) {
                Ok(names) => {
                    let content = if names.is_empty() {
                        String::new()
                    } else {
                        format!("{}\n", names.join("\n"))
                    };
                    j(json!({"content": content, "path": archive, "ret": 0}))
                }
                Err(e) => j(json!({"msg": e, "ret": 4})),
            }
        }
        "download.withoutcompression" => {
            if method != Method::GET {
                return not_found();
            }
            download_response(&uri, &session.connection_type)
        }
        "upload" => {
            if method != Method::POST {
                return not_found();
            }
            let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
            let parts = match parse_multipart(ct, &body) {
                Ok(p) => p,
                Err(e) => return j(json!({"msg": format!("parse form failed: {e}"), "ret": 1})),
            };
            let mut target = String::new();
            let mut file_data: Vec<u8> = Vec::new();
            for (name, data) in parts {
                if name == "path" {
                    target = String::from_utf8_lossy(&data).to_string();
                } else if name == "file" {
                    file_data = data;
                }
            }
            if target.is_empty() {
                return j(json!({"msg": "path is required", "ret": 1}));
            }
            let target = wt_clean_path(&target);
            match std::fs::File::create(&target) {
                Ok(mut f) => {
                    if let Err(e) = f.write_all(&file_data) {
                        return j(json!({"msg": format!("failed to write file: {}", e), "ret": 5}));
                    }
                    j(json!({"mode": "sftp", "path": target, "ret": 0}))
                }
                Err(e) => j(json!({"msg": format!("failed to create file: {}", go_error("open", &target, &e)), "ret": 5})),
            }
        }
        "upload-streaming" => {
            if method != Method::POST {
                return not_found();
            }
            let filename = q(&uri, "filename").unwrap_or_default();
            if filename.is_empty() {
                return j(json!({"msg": "filename is required", "ret": 1}));
            }
            let target = wt_clean_path(&q(&uri, "path").unwrap_or_default());
            match std::fs::File::create(&target) {
                Ok(mut f) => {
                    let n = body.len();
                    if let Err(e) = f.write_all(&body) {
                        return j(json!({"msg": format!("copy data error: {e}"), "ret": 4}));
                    }
                    j(json!({"path": target, "ret": 0, "size": n}))
                }
                Err(e) => j(json!({
                    "msg": format!("copy data error: failed to create file: {}", go_error("open", &target, &e)),
                    "ret": 4
                })),
            }
        }
        _ => not_found(),
    }
}

fn sftp_ssh(op: &str, method: &Method) -> Response {
    match op {
        "list" => {
            if *method != Method::GET {
                return not_found();
            }
            j(json!({"files": [], "mode": "scp", "path": "/", "ret": 0}))
        }
        _ => j(json!({"msg": "SFTP not supported", "ret": 5})),
    }
}

// ---------------------------------------------------------------------------
// Search WebSocket
// ---------------------------------------------------------------------------

fn parse_go_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

struct SearchState {
    tx: UnboundedSender<String>,
    kw: String,
    recursive: bool,
    max_depth: i32,
    count: usize,
    scanned_dirs: usize,
    scanned_entries: usize,
    truncated: bool,
}

impl SearchState {
    fn walk(&mut self, dir: &str, depth: i32) {
        if self.truncated || self.tx.is_closed() {
            return;
        }
        let _ = self.tx.send(json!({"path": dir, "type": "scanning"}).to_string());
        self.scanned_dirs += 1;
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            if self.truncated || self.tx.is_closed() {
                return;
            }
            self.scanned_entries += 1;
            let Ok(md) = e.metadata().or_else(|_| std::fs::symlink_metadata(e.path())) else { continue };
            let name = e.file_name().to_string_lossy().to_string();
            let matched = self.kw.is_empty() || name.to_lowercase().contains(&self.kw);
            if matched {
                self.count += 1;
                if self.count > 5000 {
                    self.count = 5000;
                    self.truncated = true;
                    return;
                }
                let mtime = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let file = json!({
                    "isDir": md.is_dir(),
                    "modTime": mtime,
                    "mode": wt_mode_string(&md),
                    "name": name,
                    "path": join_path(dir, &name),
                    "searchDir": dir,
                    "size": md.len()
                });
                let _ = self.tx.send(json!({"file": file, "type": "result"}).to_string());
            }
            if self.recursive && md.is_dir() && depth < self.max_depth {
                self.walk(&join_path(dir, &name), depth + 1);
            }
        }
    }
}

pub async fn sftp_search_ws(State(state): State<Arc<AppState>>, Path(key): Path<String>, req: Request) -> Response {
    if req.method() != Method::GET {
        return not_found();
    }
    if state.terminal.get_session(&key).is_none() {
        return j(json!({"msg": format!("session not found: {key}"), "ret": 1}));
    }
    let uri = req.uri().clone();
    let base = wt_clean_path(&q(&uri, "path").unwrap_or_default());
    let keyword = q(&uri, "keyword").unwrap_or_default();
    let recursive = q(&uri, "recursive").and_then(|v| parse_go_bool(&v)).unwrap_or(true);
    let max_depth = q(&uri, "maxDepth").and_then(|v| v.parse::<i32>().ok()).filter(|n| *n >= 0).unwrap_or(5);
    let (mut parts, _body) = req.into_parts();
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(ws) => ws,
        Err(_) => return j(json!({"msg": "invalid websocket upgrade", "ret": 1})),
    };
    ws.on_upgrade(move |socket| async move {
        let (mut sink, mut stream) = socket.split();
        let (tx, mut rx) = unbounded_channel::<String>();
        let kw_lower = keyword.to_lowercase();
        let start = json!({"keyword": keyword, "path": base, "type": "start"}).to_string();
        let _ = tx.send(start);
        let base_c = base.clone();
        tokio::task::spawn_blocking(move || {
            let mut st = SearchState {
                tx,
                kw: kw_lower,
                recursive,
                max_depth,
                count: 0,
                scanned_dirs: 0,
                scanned_entries: 0,
                truncated: false,
            };
            if let Ok(md) = std::fs::metadata(&base_c) {
                if md.is_dir() {
                    st.walk(&base_c, 0);
                }
            }
            let complete = json!({
                "count": st.count,
                "scannedDirs": st.scanned_dirs,
                "scannedEntries": st.scanned_entries,
                "truncated": st.truncated,
                "type": "complete"
            });
            let _ = st.tx.send(complete.to_string());
        });
        loop {
            tokio::select! {
                msg = rx.recv() => {
                    match msg {
                        Some(s) => {
                            if sink.send(Message::Text(s.into())).await.is_err() { break; }
                        }
                        None => {
                            let _ = sink.send(Message::Close(None)).await;
                            break;
                        }
                    }
                }
                inc = stream.next() => {
                    match inc {
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Err(_)) => break,
                        _ => {}
                    }
                }
            }
        }
    })
}

// keep imports used even if helper paths change
#[allow(dead_code)]
fn _unused(_: &AsyncMutex<()>, _: &WtLocalConfig, _: &WtTelnetConfig) {}
