//! Real FTP / FTPS server implementation (parity with official Lucky 3.10.0).
use crate::config::{ConfigManager, RootConfig};
use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::Uri;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FtpLogEntry {
    #[serde(rename = "LogContent")]
    pub content: String,
    #[serde(rename = "LogTime")]
    pub time: String,
    #[serde(rename = "ShowTime")]
    pub show_time: bool,
    #[serde(rename = "Level")]
    pub level: String,
}

fn default_conf_map() -> Map<String, Value> {
    let v = json!({
        "Enable": false,
        "Network": "tcp",
        "Port": 12121,
        "PassivePortStart": 12122,
        "PassivePortEnd": 12132,
        "Users": null,
        "AutoFireWall": true,
        "AdvancedParametersShow": false,
        "TLSRequired": 0,
        "ActiveTransferPortNon20": false,
        "IdleTimeout": 1800,
        "ConnectionTimeout": 15,
        "DisableMLSD": true,
        "DisableMLST": true,
        "DisableMFMT": false,
        "DisableLISTArgs ": false,
        "DisableSite": false,
        "DisableActiveMode": false,
        "DisableSTAT": false,
        "DisableSYST": false,
        "EnableHASH": false,
        "EnableCOMB": false,
        "DefaultTransferType": 1,
        "ActiveConnectionsCheck": 0,
        "PasvConnectionsCheck": 0,
        "ConfVersion": 2
    });
    v.as_object().cloned().unwrap_or_default()
}

pub fn default_conf() -> Value {
    Value::Object(default_conf_map())
}

fn string_field(v: &Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn bool_field(v: &Value, key: &str) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(false)
}

pub fn num_field(v: &Value, key: &str, def: i64) -> i64 {
    match v.get(key) {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_u64().map(|u| u as i64))
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(def),
        Some(Value::String(s)) => s.parse::<i64>().unwrap_or(def),
        _ => def,
    }
}

fn merge_ftp_conf(input: &Value) -> Map<String, Value> {
    let mut out = default_conf_map();
    let def = default_conf_map();
    if let Some(obj) = input.as_object() {
        let had_plain = obj.get("DisableLISTArgs").is_some();
        let plain_val = obj.get("DisableLISTArgs").cloned();
        for (k, v) in obj {
            if k == "DisableLISTArgs" {
                continue;
            }
            out.insert(k.clone(), v.clone());
        }
        if had_plain {
            out.insert("DisableLISTArgs ".to_string(), plain_val.unwrap_or(Value::Bool(false)));
        }
    }
    // Ensure all default keys exist.
    for (k, v) in def {
        out.entry(k).or_insert(v);
    }
    out
}

fn normalize_mount_list(raw: Option<&Value>) -> Value {
    let Some(Value::Array(arr)) = raw else {
        return Value::Null;
    };
    let mut out = Vec::new();
    for x in arr {
        let Some(mm) = x.as_object() else { continue };
        let mut typ = mm.get("Type").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if typ.is_empty() {
            typ = "local".into();
        }
        let param = mm.get("Param").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let display = mm.get("DisplayName").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let mut writable = true;
        if let Some(v) = mm.get("Writable") {
            if let Some(b) = v.as_bool() {
                writable = b;
            }
        }
        let mut invalid = String::new();
        if typ == "local" && !param.is_empty() {
            match std::fs::metadata(&param) {
                Ok(md) if md.is_dir() => {}
                _ => invalid = "本地路径不可用".into(),
            }
        }
        let mut entry = Map::new();
        entry.insert("Type".into(), json!(typ));
        entry.insert("Param".into(), json!(param));
        entry.insert("DisplayName".into(), json!(display));
        entry.insert("Writable".into(), json!(writable));
        entry.insert("IsLocalDir".into(), json!(typ == "local"));
        entry.insert("InvalidMsg".into(), json!(invalid));
        for (k, v) in mm {
            match k.as_str() {
                "Type" | "Param" | "DisplayName" | "Writable" | "IsLocalDir" | "InvalidMsg" => {}
                _ => {
                    entry.insert(k.clone(), v.clone());
                }
            }
        }
        out.push(Value::Object(entry));
    }
    if out.is_empty() {
        Value::Null
    } else {
        Value::Array(out)
    }
}

fn normalize_users(raw: Option<&Value>) -> Value {
    let Some(Value::Array(arr)) = raw else {
        return Value::Null;
    };
    let mut out = Vec::new();
    for x in arr {
        let Some(um) = x.as_object() else { continue };
        let mut read_only = false;
        if let Some(v) = um.get("ReadOnly") {
            if let Some(b) = v.as_bool() {
                read_only = b;
            }
        } else if let Some(v) = um.get("Modify") {
            if let Some(b) = v.as_bool() {
                read_only = !b;
            }
        }
        let mut user = Map::new();
        user.insert("Username".into(), json!(um.get("Username").and_then(|v| v.as_str()).unwrap_or("")));
        user.insert("Password".into(), json!(um.get("Password").and_then(|v| v.as_str()).unwrap_or("")));
        user.insert("Dirs".into(), json!(um.get("Dirs").and_then(|v| v.as_str()).unwrap_or("")));
        user.insert("MountList".into(), normalize_mount_list(um.get("MountList")));
        user.insert("ReadOnly".into(), json!(read_only));
        if let Some(v) = um.get("Prefix") {
            user.insert("Prefix".into(), v.clone());
        }
        out.push(Value::Object(user));
    }
    if out.is_empty() {
        Value::Null
    } else {
        Value::Array(out)
    }
}

pub fn normalize_ftp_conf(input: Value) -> Value {
    let mut out = merge_ftp_conf(&input);
    let def = default_conf_map();
    for key in [
        "Port",
        "PassivePortStart",
        "PassivePortEnd",
        "TLSRequired",
        "IdleTimeout",
        "ConnectionTimeout",
        "DefaultTransferType",
        "ActiveConnectionsCheck",
        "PasvConnectionsCheck",
        "ConfVersion",
    ] {
        let d = def.get(key).and_then(|v| v.as_i64()).unwrap_or(0);
        let tmp = Value::Object(out.clone());
        let n = num_field(&tmp, key, d);
        out.insert(key.to_string(), json!(n));
    }
    let users = out.get("Users").cloned();
    out.insert("Users".into(), normalize_users(users.as_ref()));
    out.remove("DisableLISTArgs");
    let tmp = Value::Object(out.clone());
    for key in [
        "Enable",
        "Network",
        "AutoFireWall",
        "AdvancedParametersShow",
        "ActiveTransferPortNon20",
        "DisableMLSD",
        "DisableMLST",
        "DisableMFMT",
        "DisableLISTArgs ",
        "DisableSite",
        "DisableActiveMode",
        "DisableSTAT",
        "DisableSYST",
        "EnableHASH",
        "EnableCOMB",
    ] {
        if !out.contains_key(key) {
            if let Some(v) = def.get(key) {
                out.insert(key.to_string(), v.clone());
            }
        }
    }
    if string_field(&tmp, "Network").is_empty() {
        out.insert("Network".into(), json!("tcp"));
    }
    Value::Object(out)
}

struct FtpRuntime {
    conf: Value,
    status: bool,
    err_msg: String,
    stop_tx: Option<watch::Sender<bool>>,
    listener_task: Option<JoinHandle<()>>,
    initialized: bool,
    last_revision: Option<u64>,
}

pub struct FtpManager {
    config: Arc<ConfigManager>,
    logs: parking_lot::Mutex<VecDeque<FtpLogEntry>>,
    status_cache: parking_lot::Mutex<(bool, String)>,
    runtime: Mutex<FtpRuntime>,
    tls: OnceLock<Option<Arc<rustls::ServerConfig>>>,
}

impl FtpManager {
    pub fn new(config: Arc<ConfigManager>) -> Arc<Self> {
        Arc::new(Self {
            config,
            logs: parking_lot::Mutex::new(VecDeque::new()),
            status_cache: parking_lot::Mutex::new((false, String::new())),
            runtime: Mutex::new(FtpRuntime {
                conf: default_conf(),
                status: false,
                err_msg: String::new(),
                stop_tx: None,
                listener_task: None,
                initialized: false,
                last_revision: None,
            }),
            tls: OnceLock::new(),
        })
    }

    pub fn log(&self, level: &str, content: impl Into<String>) {
        let entry = FtpLogEntry {
            content: content.into(),
            time: chrono::Local::now().format("%Y/%m/%d %H:%M:%S").to_string(),
            show_time: false,
            level: level.to_string(),
        };
        let mut logs = self.logs.lock();
        logs.push_back(entry);
        while logs.len() > 2000 {
            logs.pop_front();
        }
    }

    pub fn log_store_callback(&self, action: &str, key: &str) {
        self.log("info", format!("FTP storeItemChangeCallback[{action}][{key}]"));
    }

    pub fn status_snapshot(&self) -> (bool, String) {
        self.status_cache.lock().clone()
    }

    fn update_status_cache(&self, status: bool, err_msg: &str) {
        *self.status_cache.lock() = (status, err_msg.to_string());
    }

    pub fn log_entries(&self) -> Vec<FtpLogEntry> {
        self.logs.lock().iter().cloned().collect()
    }

    fn tls_config(&self) -> Option<Arc<rustls::ServerConfig>> {
        self.tls
            .get_or_init(|| {
                let cert = rcgen::generate_simple_self_signed(vec![
                    "localhost".into(),
                    "127.0.0.1".into(),
                    "::1".into(),
                ])
                .ok()?;
                let cert_pem = cert.cert.pem();
                let key_pem = cert.key_pair.serialize_pem();
                let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
                    rustls_pemfile::certs(&mut cert_pem.as_bytes())
                        .collect::<Result<Vec<_>, _>>()
                        .ok()?;
                let key = rustls_pemfile::private_key(&mut key_pem.as_bytes()).ok()??;
                let provider = Arc::new(rustls::crypto::ring::default_provider());
                let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .ok()?
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .ok()?;
                cfg.alpn_protocols = Vec::new();
                Some(Arc::new(cfg))
            })
            .clone()
    }

    pub async fn apply_initial(self: &Arc<Self>, cfg: &RootConfig) {
        let raw = cfg
            .value
            .pointer("/ftpserver/configure")
            .cloned()
            .unwrap_or_else(|| json!({}));
        self.apply_change(raw, cfg.revision, true).await;
    }

    pub async fn apply_change(self: &Arc<Self>, conf_raw: Value, revision: u64, force: bool) {
        let new_conf = normalize_ftp_conf(conf_raw);
        let mut rt = self.runtime.lock().await;
        if rt.last_revision == Some(revision) {
            return;
        }
        let changed = !rt.initialized || rt.conf != new_conf;
        if !changed && !force {
            rt.last_revision = Some(revision);
            return;
        }
        rt.last_revision = Some(revision);
        self.apply_locked(&mut rt, new_conf).await;
    }

    async fn apply_locked(self: &Arc<Self>, rt: &mut FtpRuntime, new_conf: Value) {
        let was_running = rt.status || rt.listener_task.is_some();
        if let Some(tx) = rt.stop_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = rt.listener_task.take() {
            handle.abort();
            let _ = handle.await;
        }
        rt.status = false;
        rt.err_msg.clear();
        self.update_status_cache(false, "");
        if was_running {
            let network = {
                let s = string_field(&new_conf, "Network");
                if s.is_empty() { "tcp".to_string() } else { s }
            };
            let port = num_field(&new_conf, "Port", 12121);
            self.log("info", format!("FtpServiceDisabled [{network}][:{port}]"));
        }
        rt.conf = new_conf.clone();
        rt.initialized = true;
        if !bool_field(&new_conf, "Enable") {
            return;
        }
        let network = {
            let s = string_field(&new_conf, "Network");
            if s.is_empty() { "tcp".to_string() } else { s }
        };
        let port_i = num_field(&new_conf, "Port", 12121);
        if !(0..=65535).contains(&port_i) {
            let msg = format!("invalid port {port_i}");
            rt.status = false;
            rt.err_msg = msg.clone();
            self.update_status_cache(false, &msg);
            self.log("error", msg);
            return;
        }
        let port = port_i as u16;
        let std_listener = match bind_tcp_v4(port) {
            Ok(l) => l,
            Err(e) => {
                let msg = e.to_string();
                rt.status = false;
                rt.err_msg = msg.clone();
                self.update_status_cache(false, &msg);
                self.log("error", msg);
                return;
            }
        };
        let listener = match TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                let msg = e.to_string();
                rt.status = false;
                rt.err_msg = msg.clone();
                self.update_status_cache(false, &msg);
                self.log("error", msg);
                return;
            }
        };
        let addr = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| format!("0.0.0.0:{port}"));
        self.log("info", format!("ListeningAddress {addr}"));
        self.log("info", format!("FtpServiceEnabled [{network}][:{port}]"));
        let (tx, rx) = watch::channel(false);
        rt.stop_tx = Some(tx);
        let mgr = self.clone();
        let conf = new_conf;
        rt.listener_task = Some(tokio::spawn(async move {
            accept_loop(mgr, listener, rx, conf).await;
        }));
        rt.status = true;
        self.update_status_cache(true, "");
    }

    pub async fn reload_from_config(self: &Arc<Self>, cfg: &RootConfig, force: bool) {
        let raw = cfg
            .value
            .pointer("/ftpserver/configure")
            .cloned()
            .unwrap_or_else(|| json!({}));
        self.apply_change(raw, cfg.revision, force).await;
    }
}

fn bind_tcp_v4(port: u16) -> std::io::Result<std::net::TcpListener> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    let addr: SocketAddr = SocketAddr::from(([0, 0, 0, 0], port));
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    Ok(sock.into())
}

async fn wait_stop(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn accept_loop(
    mgr: Arc<FtpManager>,
    listener: TcpListener,
    mut stop_rx: watch::Receiver<bool>,
    cfg: Value,
) {
    loop {
        if *stop_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = wait_stop(&mut stop_rx) => break,
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        let _ = stream.set_nodelay(true);
                        mgr.log("info", format!("ClientConnected {peer}"));
                        let mgr2 = mgr.clone();
                        let cfg2 = cfg.clone();
                        let rx2 = stop_rx.clone();
                        tokio::spawn(async move {
                            mgr2.serve_conn(stream, peer, cfg2, rx2).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

impl FtpManager {
    async fn serve_conn(
        self: Arc<Self>,
        tcp: TcpStream,
        peer: SocketAddr,
        cfg: Value,
        stop_rx: watch::Receiver<bool>,
    ) {
        let local_ip = match tcp.local_addr().ok().map(|a| a.ip()) {
            Some(IpAddr::V4(ip)) => ip.to_string(),
            Some(IpAddr::V6(ip)) => ip.to_string(),
            _ => "127.0.0.1".to_string(),
        };
        let remote = peer.to_string();
        let tls_required = num_field(&cfg, "TLSRequired", 0);
        let (stream, tls_on) = if tls_required == 2 {
            let Some(tls_cfg) = self.tls_config() else {
                self.log("info", format!("ClientDisconnected {remote}"));
                return;
            };
            let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg);
            match tokio::time::timeout(Duration::from_secs(15), acceptor.accept(tcp)).await {
                Ok(Ok(tls)) => (FtpStream::Tls(Box::new(tls)), true),
                _ => {
                    self.log("info", format!("ClientDisconnected {remote}"));
                    return;
                }
            }
        } else {
            (FtpStream::Plain(tcp), false)
        };
        let mut session = FtpSession::new(
            self.clone(),
            stream,
            peer,
            local_ip,
            cfg,
            tls_on,
            stop_rx,
        );
        session.reply(220, "ftpserver").await;
        session.run().await;
        session.cleanup();
        self.log("info", format!("ClientDisconnected {remote}"));
    }
}

enum FtpStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl AsyncRead for FtpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            FtpStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            FtpStream::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for FtpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            FtpStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            FtpStream::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            FtpStream::Plain(s) => Pin::new(s).poll_flush(cx),
            FtpStream::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            FtpStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            FtpStream::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            FtpStream::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            FtpStream::Tls(s) => Pin::new(&mut **s).poll_write_vectored(cx, bufs),
        }
    }
    fn is_write_vectored(&self) -> bool {
        match self {
            FtpStream::Plain(s) => s.is_write_vectored(),
            FtpStream::Tls(s) => s.is_write_vectored(),
        }
    }
}

#[derive(Clone)]
struct FtpMount {
    name: String,
    local_path: PathBuf,
    writable: bool,
}

struct PasvState {
    listener: TcpListener,
    #[allow(dead_code)]
    port: u16,
}

struct ListEntry {
    name: String,
    is_dir: bool,
    size: i64,
    mod_time: SystemTime,
}

enum Resolution {
    Virtual,
    Local(PathBuf, usize),
    Err(String),
}

struct FtpSession {
    m: Arc<FtpManager>,
    stream: Option<FtpStream>,
    read_buf: Vec<u8>,
    remote: SocketAddr,
    local_ip: String,
    cfg: Value,
    tls_on: bool,
    tls_prot_p: bool,
    stop_rx: watch::Receiver<bool>,
    #[allow(dead_code)]
    user: Option<Value>,
    username: String,
    pending_user: String,
    mounts: Vec<FtpMount>,
    cwd: String,
    transfer_type: String,
    epsv: bool,
    pasv: Option<PasvState>,
    active_addr: Option<(String, u16)>,
    rename_from: String,
    rest: u64,
}

impl FtpSession {
    fn new(
        m: Arc<FtpManager>,
        stream: FtpStream,
        remote: SocketAddr,
        local_ip: String,
        cfg: Value,
        tls_on: bool,
        stop_rx: watch::Receiver<bool>,
    ) -> Self {
        let transfer_type = if num_field(&cfg, "DefaultTransferType", 1) == 0 {
            "ascii".to_string()
        } else {
            "binary".to_string()
        };
        Self {
            m,
            stream: Some(stream),
            read_buf: Vec::new(),
            remote,
            local_ip,
            cfg,
            tls_on,
            tls_prot_p: false,
            stop_rx,
            user: None,
            username: String::new(),
            pending_user: String::new(),
            mounts: Vec::new(),
            cwd: "/".into(),
            transfer_type,
            epsv: false,
            pasv: None,
            active_addr: None,
            rename_from: String::new(),
            rest: 0,
        }
    }

    async fn write_raw(&mut self, data: &[u8]) -> bool {
        let Some(stream) = self.stream.as_mut() else { return false };
        if stream.write_all(data).await.is_err() {
            return false;
        }
        stream.flush().await.is_ok()
    }

    async fn reply(&mut self, code: u16, msg: &str) {
        let line = format!("{code} {msg}\r\n");
        let _ = self.write_raw(line.as_bytes()).await;
    }

    async fn reply_lines(&mut self, code: u16, header: &str, lines: &[String], footer: &str) {
        let mut buf = String::new();
        buf.push_str(&format!("{code}-{header}\r\n"));
        for l in lines {
            buf.push_str(&format!(" {l}\r\n"));
        }
        buf.push_str(&format!("{code} {footer}\r\n"));
        let _ = self.write_raw(buf.as_bytes()).await;
    }

    fn log(&self, level: &str, content: impl Into<String>) {
        self.m.log(level, content);
    }

    async fn read_line(&mut self, idle: u64) -> Option<String> {
        loop {
            if let Some(pos) = self.read_buf.iter().position(|&b| b == b'\n') {
                let mut line_bytes: Vec<u8> = self.read_buf.drain(..=pos).collect();
                line_bytes.pop();
                if line_bytes.last() == Some(&b'\r') {
                    line_bytes.pop();
                }
                return Some(String::from_utf8_lossy(&line_bytes).into_owned());
            }
            let mut buf = [0u8; 4096];
            let dur = Duration::from_secs(if idle > 0 { idle } else { 1800 });
            let read_result: Option<std::io::Result<usize>> = {
                let Some(stream) = self.stream.as_mut() else { return None };
                let stop = &mut self.stop_rx;
                tokio::select! {
                    _ = wait_stop(stop) => None,
                    r = tokio::time::timeout(dur, stream.read(&mut buf)) => match r {
                        Ok(Ok(n)) => Some(Ok(n)),
                        Ok(Err(e)) => Some(Err(e)),
                        Err(_) => Some(Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout"))),
                    }
                }
            };
            match read_result {
                Some(Ok(0)) | None => return None,
                Some(Ok(n)) => self.read_buf.extend_from_slice(&buf[..n]),
                Some(Err(_)) => return None,
            }
        }
    }

    async fn run(&mut self) {
        loop {
            let idle_i = {
                let v = num_field(&self.cfg, "IdleTimeout", 1800);
                if v <= 0 { 1800 } else { v }
            };
            let Some(line) = self.read_line(idle_i as u64).await else { break };
            if line.is_empty() {
                continue;
            }
            let (cmd, arg) = match line.find(|c| c == ' ' || c == '\t') {
                Some(i) => (
                    line[..i].to_string(),
                    line[i + 1..].trim_start_matches([' ', '\t']).to_string(),
                ),
                None => (line.clone(), String::new()),
            };
            let up = cmd.to_ascii_uppercase();
            let mut quit = false;
            match up.as_str() {
                "USER" => {
                    self.pending_user = arg;
                    self.reply(331, "OK").await;
                }
                "PASS" => self.handle_pass(&arg).await,
                "QUIT" => {
                    self.reply(221, "Goodbye").await;
                    quit = true;
                }
                "NOOP" => self.reply(200, "OK").await,
                "SYST" => {
                    if bool_field(&self.cfg, "DisableSYST") {
                        self.reply(502, "Command not implemented").await;
                    } else {
                        self.reply(215, "UNIX Type: L8").await;
                    }
                }
                "FEAT" => self.handle_feat().await,
                "OPTS" => {
                    if arg.trim().to_ascii_uppercase().starts_with("UTF8") {
                        self.reply(200, "Always in UTF8 mode").await;
                    } else {
                        self.reply(200, "OK").await;
                    }
                }
                "CLNT" => self.reply(200, "OK").await,
                "AUTH" => {
                    if !self.handle_auth(&arg).await {
                        quit = true;
                    }
                }
                "PBSZ" => self.reply(200, "PBSZ=0").await,
                "PROT" => {
                    if arg.eq_ignore_ascii_case("P") {
                        if !self.tls_on {
                            self.reply(503, "PBSZ required").await;
                        } else {
                            self.tls_prot_p = true;
                            self.reply(200, "Protection set to Private").await;
                        }
                    } else {
                        self.tls_prot_p = false;
                        self.reply(200, "Protection set to Clear").await;
                    }
                }
                "TYPE" => self.handle_type(&arg).await,
                "MODE" => {
                    if arg.eq_ignore_ascii_case("S") {
                        self.reply(200, "Mode set to S").await;
                    } else {
                        self.reply(504, "Mode not implemented").await;
                    }
                }
                "STRU" => {
                    if arg.eq_ignore_ascii_case("F") {
                        self.reply(200, "Structure set to F").await;
                    } else {
                        self.reply(504, "Structure not implemented").await;
                    }
                }
                "PWD" | "XPWD" => {
                    let msg = format!("\"{}\" is the current directory", self.cwd);
                    self.reply(257, &msg).await;
                }
                "CWD" | "XCWD" => self.handle_cwd(&arg).await,
                "CDUP" | "XCUP" => self.handle_cwd("..").await,
                "PASV" => self.handle_pasv(false).await,
                "EPSV" => self.handle_pasv(true).await,
                "PORT" => self.handle_port(&arg).await,
                "EPRT" => self.handle_eprt(&arg).await,
                "LIST" => self.handle_list(&arg, "list").await,
                "NLST" => self.handle_list(&arg, "nlst").await,
                "MLSD" => self.handle_mlsd(&arg).await,
                "MLST" => self.handle_mlst(&arg).await,
                "SIZE" => self.handle_size(&arg).await,
                "MDTM" => self.handle_mdtm(&arg).await,
                "MFMT" => self.handle_mfmt(&arg).await,
                "REST" => match arg.trim().parse::<i64>() {
                    Ok(n) if n >= 0 => {
                        self.rest = n as u64;
                        let msg = format!(
                            "Restarting at {n}. Send STORE or RETRIEVE to initiate transfer"
                        );
                        self.reply(350, &msg).await;
                    }
                    _ => self.reply(501, "Invalid REST parameter").await,
                },
                "RETR" => self.handle_retr(&arg).await,
                "STOR" => self.handle_stor(&arg, false).await,
                "APPE" => self.handle_stor(&arg, true).await,
                "DELE" => self.handle_dele(&arg).await,
                "MKD" | "XMKD" => self.handle_mkd(&arg).await,
                "RMD" | "XRMD" => self.handle_rmd(&arg).await,
                "RNFR" => self.handle_rnfr(&arg).await,
                "RNTO" => self.handle_rnto(&arg).await,
                "STAT" => self.handle_stat(&arg).await,
                "SITE" => self.handle_site(&arg).await,
                "HASH" => self.handle_hash(&arg).await,
                "HELP" => self.reply(214, "The following commands are recognized.").await,
                "ALLO" | "ACCT" => {
                    self.reply(202, "Command not implemented, superfluous at this site.")
                        .await;
                }
                "ABOR" => self.reply(226, "Close").await,
                _ => {
                    let text = format!("Unknown command \"{}\"", cmd);
                    self.log("info", text.clone());
                    self.reply(500, &text).await;
                }
            }
            if quit {
                break;
            }
        }
    }

    fn cleanup(&mut self) {
        self.pasv = None;
    }

    async fn handle_pass(&mut self, arg: &str) {
        let tls_req = num_field(&self.cfg, "TLSRequired", 0);
        if tls_req == 1 && !self.tls_on {
            self.reply(534, "Policy requires SSL").await;
            return;
        }
        if self.pending_user.is_empty() {
            self.reply(503, "Login with USER first").await;
            return;
        }
        let found = self
            .cfg
            .get("Users")
            .and_then(|v| v.as_array())
            .and_then(|arr| {
                arr.iter().find(|u| {
                    u.get("Username").and_then(|v| v.as_str()) == Some(self.pending_user.as_str())
                })
            })
            .cloned();
        let Some(found) = found else {
            self.reply(530, "Permission denied").await;
            return;
        };
        let expected = found.get("Password").and_then(|v| v.as_str()).unwrap_or("");
        if self.pending_user != "anonymous" && arg != expected {
            self.reply(530, "Permission denied").await;
            return;
        }
        self.user = Some(found.clone());
        self.username = self.pending_user.clone();
        self.cwd = "/".into();
        self.resolve_mounts(&found);
        self.reply(230, "Password ok, continue").await;
    }

    fn resolve_mounts(&mut self, user: &Value) {
        let mut read_only = user
            .get("ReadOnly")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if let Some(v) = user.get("Modify") {
            if v.as_bool() == Some(false) {
                read_only = true;
            }
        }
        let ml = user
            .get("MountList")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let snap = self.m.config.snapshot();
        let storage_list = snap
            .value
            .pointer("/storage/list")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        self.mounts.clear();
        for x in ml {
            let Some(mm) = x.as_object() else { continue };
            let mut typ = mm
                .get("Type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if typ.is_empty() {
                typ = "local".into();
            }
            let param = mm
                .get("Param")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let local_str = match typ.as_str() {
                "local" => param.clone(),
                "store" => {
                    let mut found = String::new();
                    for item in &storage_list {
                        let key = item
                            .get("Key")
                            .or_else(|| item.get("key"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if key == param {
                            let item_type = item
                                .get("Type")
                                .and_then(|v| v.as_str())
                                .unwrap_or("local");
                            if item_type == "local" {
                                found = item
                                    .get("Params")
                                    .and_then(|p| p.get("LocalPath"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string();
                            }
                            break;
                        }
                    }
                    found
                }
                _ => continue,
            };
            if local_str.is_empty() {
                continue;
            }
            let local_path = PathBuf::from(&local_str);
            match std::fs::metadata(&local_path) {
                Ok(md) if md.is_dir() => {}
                _ => continue,
            }
            let mut writable = mm
                .get("Writable")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if read_only {
                writable = false;
            }
            let display = mm
                .get("DisplayName")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let mut name = display.trim_matches('/').to_string();
            if name.is_empty() {
                name = local_path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| local_str.clone());
            }
            self.mounts.push(FtpMount {
                name,
                local_path,
                writable,
            });
        }
    }

    async fn handle_feat(&mut self) {
        let mut lines = vec![
            "CLNT".to_string(),
            "UTF8".to_string(),
            "SIZE".to_string(),
            "MDTM".to_string(),
            "REST STREAM".to_string(),
            "EPRT".to_string(),
            "EPSV".to_string(),
        ];
        if !bool_field(&self.cfg, "DisableMFMT") {
            lines.push("MFMT".into());
        }
        if !bool_field(&self.cfg, "DisableMLST") {
            lines.push("MLST".into());
        }
        if !bool_field(&self.cfg, "DisableMLSD") {
            lines.push("MLSD".into());
        }
        if bool_field(&self.cfg, "EnableHASH") {
            lines.push("HASH".into());
        }
        if num_field(&self.cfg, "TLSRequired", 0) != 2 {
            lines.push("AUTH TLS".into());
            lines.push("PBSZ".into());
            lines.push("PROT".into());
        }
        self.reply_lines(211, " These are my features", &lines, "end")
            .await;
    }

    async fn handle_auth(&mut self, arg: &str) -> bool {
        let t = arg.trim();
        if !t.eq_ignore_ascii_case("TLS") && !t.eq_ignore_ascii_case("SSL") {
            self.reply(504, "Unsupported auth type").await;
            return true;
        }
        if self.tls_on {
            self.reply(503, "Already using TLS").await;
            return true;
        }
        if num_field(&self.cfg, "TLSRequired", 0) == 2 {
            self.reply(503, "Implicit TLS mode").await;
            return true;
        }
        let Some(tls_cfg) = self.m.tls_config() else {
            self.reply(431, "TLS unavailable").await;
            return true;
        };
        self.reply(234, "Proceed with negotiation").await;
        let Some(old) = self.stream.take() else { return false };
        match old {
            FtpStream::Plain(tcp) => {
                let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg);
                match tokio::time::timeout(Duration::from_secs(15), acceptor.accept(tcp)).await {
                    Ok(Ok(tls)) => {
                        self.stream = Some(FtpStream::Tls(Box::new(tls)));
                        self.tls_on = true;
                        self.read_buf.clear();
                        true
                    }
                    _ => false,
                }
            }
            other => {
                self.stream = Some(other);
                false
            }
        }
    }

    async fn handle_type(&mut self, arg: &str) {
        match arg.trim().to_ascii_uppercase().as_str() {
            "I" | "L 8" | "L8" => {
                self.transfer_type = "binary".into();
                self.reply(200, "Type set to binary").await;
            }
            "A" | "A N" => {
                self.transfer_type = "ascii".into();
                self.reply(200, "Type set to ASCII").await;
            }
            _ => self.reply(504, "Type not implemented").await,
        }
    }

    fn clean_virtual(&self, p: &str) -> String {
        if p.is_empty() {
            return self.cwd.clone();
        }
        let cleaned = if p.starts_with('/') {
            posix_clean(p)
        } else {
            let joined = if self.cwd == "/" {
                format!("/{p}")
            } else {
                format!("{}/{}", self.cwd, p)
            };
            posix_clean(&joined)
        };
        if cleaned.starts_with('/') {
            cleaned
        } else {
            format!("/{cleaned}")
        }
    }

    fn find_mount(&self, name: &str) -> Option<usize> {
        if let Some(i) = self.mounts.iter().position(|m| m.name == name) {
            return Some(i);
        }
        self.mounts
            .iter()
            .position(|m| m.name.eq_ignore_ascii_case(name))
    }

    fn resolve_path(&self, vp: &str) -> Resolution {
        let vp = self.clean_virtual(vp);
        if self.mounts.is_empty() {
            if vp == "/" {
                return Resolution::Virtual;
            }
            return Resolution::Err("file does not exist".into());
        }
        if self.mounts.len() == 1 {
            let rel = vp.strip_prefix('/').unwrap_or(&vp);
            let local = if rel.is_empty() {
                self.mounts[0].local_path.clone()
            } else {
                self.mounts[0].local_path.join(Path::new(rel))
            };
            return Resolution::Local(local, 0);
        }
        if vp == "/" {
            return Resolution::Virtual;
        }
        let trimmed = vp.trim_start_matches('/');
        let (first, rest) = match trimmed.split_once('/') {
            Some((a, b)) => (a, b),
            None => (trimmed, ""),
        };
        let Some(idx) = self.find_mount(first) else {
            return Resolution::Err("file does not exist".into());
        };
        let mut local = self.mounts[idx].local_path.clone();
        if !rest.is_empty() {
            local = local.join(Path::new(rest));
        }
        Resolution::Local(local, idx)
    }

    async fn handle_cwd(&mut self, arg: &str) {
        let target = self.clean_virtual(arg.trim());
        match self.resolve_path(&target) {
            Resolution::Virtual => {
                self.cwd = "/".into();
                self.reply(250, "CD worked on /").await;
            }
            Resolution::Err(e) => {
                self.reply(550, &format!("CD issue: {e}")).await;
            }
            Resolution::Local(local, _) => match tokio::fs::metadata(&local).await {
                Ok(md) if md.is_dir() => {
                    self.cwd = target.clone();
                    let msg = format!("CD worked on {target}");
                    self.reply(250, &msg).await;
                }
                Ok(_) => {
                    self.reply(550, "CD issue: not a directory").await;
                }
                Err(e) => {
                    self.reply(550, &format!("CD issue: {e}")).await;
                }
            },
        }
    }

    async fn handle_pasv(&mut self, extended: bool) {
        self.cleanup();
        self.active_addr = None;
        let start = num_field(&self.cfg, "PassivePortStart", 0);
        let end = num_field(&self.cfg, "PassivePortEnd", 0);
        let mut listener: Option<(TcpListener, u16)> = None;
        if start > 0 && end >= start && end - start < 2000 {
            for p in start..=end {
                if !(0..=65535).contains(&p) {
                    continue;
                }
                if let Ok(std_ln) = bind_tcp_v4(p as u16) {
                    if let Ok(ln) = TcpListener::from_std(std_ln) {
                        listener = Some((ln, p as u16));
                        break;
                    }
                }
            }
        }
        if listener.is_none() {
            match bind_tcp_v4(0).and_then(TcpListener::from_std) {
                Ok(ln) => {
                    let port = ln.local_addr().map(|a| a.port()).unwrap_or(0);
                    listener = Some((ln, port));
                }
                Err(_) => {
                    self.reply(425, "Can't open passive connection").await;
                    return;
                }
            }
        }
        let (ln, port) = listener.unwrap();
        self.pasv = Some(PasvState {
            listener: ln,
            port,
        });
        if extended {
            self.epsv = true;
            let msg = format!("Entering Extended Passive Mode (|||{port}|)");
            self.reply(229, &msg).await;
            return;
        }
        self.epsv = false;
        let ip = self
            .local_ip
            .parse::<Ipv4Addr>()
            .unwrap_or(Ipv4Addr::new(127, 0, 0, 1));
        let o = ip.octets();
        let msg = format!(
            "Entering Passive Mode ({},{},{},{},{},{})",
            o[0],
            o[1],
            o[2],
            o[3],
            port / 256,
            port % 256
        );
        self.reply(227, &msg).await;
    }

    async fn handle_port(&mut self, arg: &str) {
        if bool_field(&self.cfg, "DisableActiveMode") {
            self.reply(502, "Active mode disabled").await;
            return;
        }
        let parts: Vec<&str> = arg.trim().split(',').collect();
        if parts.len() != 6 {
            self.reply(501, "Invalid PORT").await;
            return;
        }
        let mut nums = [0i64; 6];
        for (i, p) in parts.iter().enumerate() {
            match p.trim().parse::<i64>() {
                Ok(n) if (0..=255).contains(&n) => nums[i] = n,
                _ => {
                    self.reply(501, "Invalid PORT").await;
                    return;
                }
            }
        }
        let host = format!("{}.{}.{}.{}", nums[0], nums[1], nums[2], nums[3]);
        let port = (nums[4] * 256 + nums[5]) as u16;
        self.cleanup();
        self.epsv = false;
        self.active_addr = Some((host, port));
        self.reply(200, "PORT command successful").await;
    }

    async fn handle_eprt(&mut self, arg: &str) {
        if bool_field(&self.cfg, "DisableActiveMode") {
            self.reply(502, "Active mode disabled").await;
            return;
        }
        let a = arg.trim();
        if a.is_empty() {
            self.reply(501, "Invalid EPRT").await;
            return;
        }
        let delim = a.chars().next().unwrap().to_string();
        let parts: Vec<&str> = a.split(&delim).collect();
        if parts.len() < 4 {
            self.reply(501, "Invalid EPRT").await;
            return;
        }
        let proto = parts[1];
        let host = parts[2].to_string();
        let port = match parts[3].parse::<u16>() {
            Ok(p) if p >= 1 && (proto == "1" || proto == "2") => p,
            _ => {
                self.reply(501, "Invalid EPRT").await;
                return;
            }
        };
        self.cleanup();
        self.epsv = false;
        self.active_addr = Some((host, port));
        self.reply(200, "EPRT command successful").await;
    }

    fn has_data_target(&self) -> bool {
        self.pasv.is_some() || self.active_addr.is_some()
    }

    async fn open_data(&mut self) -> Result<FtpStream, String> {
        let timeout_i = {
            let v = num_field(&self.cfg, "ConnectionTimeout", 15);
            if v <= 0 { 15 } else { v }
        };
        let timeout = Duration::from_secs(timeout_i as u64);
        let mut tcp: Option<TcpStream> = None;
        if let Some(p) = self.pasv.take() {
            let ln = p.listener;
            let res = tokio::time::timeout(timeout, ln.accept()).await;
            match res {
                Ok(Ok((stream, peer))) => {
                    drop(ln);
                    if num_field(&self.cfg, "PasvConnectionsCheck", 0) == 0 {
                        if !same_ip(peer.ip(), self.remote.ip()) {
                            drop(stream);
                            return Err("data connection IP mismatch".into());
                        }
                    }
                    tcp = Some(stream);
                }
                Ok(Err(e)) => {
                    drop(ln);
                    return Err(e.to_string());
                }
                Err(_) => {
                    drop(ln);
                    return Err("i/o timeout".into());
                }
            }
        } else if let Some((host, port)) = self.active_addr.take() {
            if num_field(&self.cfg, "ActiveConnectionsCheck", 0) == 0 {
                if !same_ip_host(&host, self.remote.ip()) {
                    return Err("data connection IP mismatch".into());
                }
            }
            match tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port))).await {
                Ok(Ok(s)) => tcp = Some(s),
                Ok(Err(e)) => return Err(e.to_string()),
                Err(_) => return Err("i/o timeout".into()),
            }
        } else {
            return Err("no transfer connection".into());
        }
        let stream = tcp.unwrap();
        if self.tls_on && self.tls_prot_p {
            let Some(cfg_tls) = self.m.tls_config() else {
                return Err("TLS unavailable".into());
            };
            let acceptor = tokio_rustls::TlsAcceptor::from(cfg_tls);
            match tokio::time::timeout(timeout, acceptor.accept(stream)).await {
                Ok(Ok(tls)) => Ok(FtpStream::Tls(Box::new(tls))),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("i/o timeout".into()),
            }
        } else {
            Ok(FtpStream::Plain(stream))
        }
    }

    fn virtual_root_entries(&self) -> Vec<ListEntry> {
        let now = SystemTime::now();
        let mut out: Vec<ListEntry> = self
            .mounts
            .iter()
            .map(|m| ListEntry {
                name: m.name.clone(),
                is_dir: true,
                size: 4096,
                mod_time: now,
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    async fn handle_list(&mut self, arg: &str, kind: &str) {
        let tokens: Vec<&str> = arg.split_whitespace().collect();
        let mut target_arg = "";
        for t in tokens {
            if t.starts_with('-') {
                if bool_field(&self.cfg, "DisableLISTArgs")
                    || bool_field(&self.cfg, "DisableLISTArgs ")
                {
                    self.reply(502, "Command not implemented").await;
                    return;
                }
                continue;
            }
            target_arg = t;
        }
        let target = self.clean_virtual(target_arg);
        if !self.has_data_target() {
            self.reply(550, "unable to open transfer: no transfer connection")
                .await;
            return;
        }
        let entries: Vec<ListEntry> = match self.resolve_path(&target) {
            Resolution::Err(e) => {
                self.reply(550, &format!("LIST issue: {e}")).await;
                return;
            }
            Resolution::Virtual => self.virtual_root_entries(),
            Resolution::Local(local, _) => match tokio::fs::metadata(&local).await {
                Err(e) => {
                    self.reply(550, &format!("LIST issue: {e}")).await;
                    return;
                }
                Ok(md) if !md.is_dir() => {
                    let name = local
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default();
                    vec![ListEntry {
                        name,
                        is_dir: false,
                        size: md.len() as i64,
                        mod_time: md.modified().unwrap_or(SystemTime::now()),
                    }]
                }
                Ok(_) => {
                    let mut rd = match tokio::fs::read_dir(&local).await {
                        Ok(r) => r,
                        Err(e) => {
                            self.reply(550, &format!("LIST issue: {e}")).await;
                            return;
                        }
                    };
                    let mut out = Vec::new();
                    while let Ok(Some(de)) = rd.next_entry().await {
                        let md = match de.metadata().await {
                            Ok(m) => m,
                            Err(_) => continue,
                        };
                        out.push(ListEntry {
                            name: de.file_name().to_string_lossy().to_string(),
                            is_dir: md.is_dir(),
                            size: md.len() as i64,
                            mod_time: md.modified().unwrap_or(UNIX_EPOCH),
                        });
                    }
                    out.sort_by(|a, b| {
                        if a.is_dir != b.is_dir {
                            b.is_dir.cmp(&a.is_dir)
                        } else {
                            a.name.cmp(&b.name)
                        }
                    });
                    out
                }
            },
        };
        let data = format_ftp_list(&entries, kind);
        self.reply(150, "Using transfer connection").await;
        let mut dc = match self.open_data().await {
            Ok(d) => d,
            Err(e) => {
                self.reply(550, &format!("unable to open transfer: {e}")).await;
                return;
            }
        };
        let _ = dc.write_all(data.as_bytes()).await;
        let _ = dc.flush().await;
        let _ = dc.shutdown().await;
        drop(dc);
        self.reply(226, "Closing transfer connection").await;
    }

    async fn handle_mlsd(&mut self, arg: &str) {
        if bool_field(&self.cfg, "DisableMLSD") {
            self.reply(502, "Command not implemented").await;
            return;
        }
        if !self.has_data_target() {
            self.reply(550, "unable to open transfer: no transfer connection")
                .await;
            return;
        }
        let target = self.clean_virtual(arg.trim());
        let mut b = String::new();
        match self.resolve_path(&target) {
            Resolution::Err(e) => {
                self.reply(550, &format!("MLSD issue: {e}")).await;
                return;
            }
            Resolution::Virtual => {
                for e in self.virtual_root_entries() {
                    let dt: chrono::DateTime<Utc> = e.mod_time.into();
                    b.push_str(&format!(
                        "type=dir;size=4096;modify={}; {}\r\n",
                        dt.format("%Y%m%d%H%M%S"),
                        e.name
                    ));
                }
            }
            Resolution::Local(local, _) => {
                let md = match tokio::fs::metadata(&local).await {
                    Ok(m) => m,
                    Err(e) => {
                        self.reply(550, &format!("MLSD issue: {e}")).await;
                        return;
                    }
                };
                if !md.is_dir() {
                    self.reply(550, "MLSD issue: not a directory").await;
                    return;
                }
                let mut rd = match tokio::fs::read_dir(&local).await {
                    Ok(r) => r,
                    Err(e) => {
                        self.reply(550, &format!("MLSD issue: {e}")).await;
                        return;
                    }
                };
                let mut list: Vec<(String, bool, i64, SystemTime)> = Vec::new();
                while let Ok(Some(de)) = rd.next_entry().await {
                    let md = match de.metadata().await {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
                    list.push((
                        de.file_name().to_string_lossy().to_string(),
                        md.is_dir(),
                        md.len() as i64,
                        md.modified().unwrap_or(UNIX_EPOCH),
                    ));
                }
                list.sort_by(|a, b| {
                    if a.1 != b.1 {
                        b.1.cmp(&a.1)
                    } else {
                        a.0.cmp(&b.0)
                    }
                });
                for (name, dir, size, mod_time) in list {
                    let typ = if dir { "dir" } else { "file" };
                    let dt: chrono::DateTime<Utc> = mod_time.into();
                    b.push_str(&format!(
                        "type={typ};size={size};modify={}; {name}\r\n",
                        dt.format("%Y%m%d%H%M%S")
                    ));
                }
            }
        }
        self.reply(150, "Using transfer connection").await;
        let mut dc = match self.open_data().await {
            Ok(d) => d,
            Err(e) => {
                self.reply(550, &format!("unable to open transfer: {e}")).await;
                return;
            }
        };
        let _ = dc.write_all(b.as_bytes()).await;
        let _ = dc.flush().await;
        let _ = dc.shutdown().await;
        drop(dc);
        self.reply(226, "Closing transfer connection").await;
    }

    async fn handle_mlst(&mut self, arg: &str) {
        if bool_field(&self.cfg, "DisableMLST") {
            self.reply(502, "Command not implemented").await;
            return;
        }
        let target = self.clean_virtual(arg.trim());
        let (typ, size, mod_time) = match self.resolve_path(&target) {
            Resolution::Err(e) => {
                self.reply(550, &format!("MLST issue: {e}")).await;
                return;
            }
            Resolution::Virtual => ("dir", 0i64, SystemTime::now()),
            Resolution::Local(local, _) => match tokio::fs::metadata(&local).await {
                Err(e) => {
                    self.reply(550, &format!("MLST issue: {e}")).await;
                    return;
                }
                Ok(md) => (
                    if md.is_dir() { "dir" } else { "file" },
                    md.len() as i64,
                    md.modified().unwrap_or(SystemTime::now()),
                ),
            },
        };
        let dt: chrono::DateTime<Utc> = mod_time.into();
        let out = format!(
            "250-Listing {target}\r\n type={typ};size={size};modify={}; {target}\r\n250 End\r\n",
            dt.format("%Y%m%d%H%M%S")
        );
        let _ = self.write_raw(out.as_bytes()).await;
    }

    async fn handle_size(&mut self, arg: &str) {
        match self.resolve_path(arg.trim()) {
            Resolution::Local(local, _) => match tokio::fs::metadata(&local).await {
                Ok(md) if md.is_file() => {
                    self.reply(213, &md.len().to_string()).await;
                }
                _ => self.reply(550, "Could not get file size").await,
            },
            _ => self.reply(550, "Could not get file size").await,
        }
    }

    async fn handle_mdtm(&mut self, arg: &str) {
        match self.resolve_path(arg.trim()) {
            Resolution::Local(local, _) => match tokio::fs::metadata(&local).await {
                Ok(md) => {
                    let dt: chrono::DateTime<Utc> =
                        md.modified().unwrap_or(UNIX_EPOCH).into();
                    self.reply(213, &dt.format("%Y%m%d%H%M%S").to_string()).await;
                }
                Err(_) => {
                    self.reply(550, "Could not get file modification time").await;
                }
            },
            _ => {
                self.reply(550, "Could not get file modification time").await;
            }
        }
    }

    async fn handle_mfmt(&mut self, arg: &str) {
        if bool_field(&self.cfg, "DisableMFMT") {
            self.reply(502, "Command not implemented").await;
            return;
        }
        let trimmed = arg.trim();
        let parts: Vec<&str> = trimmed.splitn(2, ' ').collect();
        if parts.len() != 2 {
            self.reply(501, "Invalid MFMT").await;
            return;
        }
        let ts = match chrono::NaiveDateTime::parse_from_str(parts[0].trim(), "%Y%m%d%H%M%S")
        {
            Ok(t) => t,
            Err(_) => {
                self.reply(501, "Invalid time").await;
                return;
            }
        };
        let target = self.clean_virtual(parts[1].trim());
        match self.resolve_path(&target) {
            Resolution::Local(local, idx) => {
                if !self.mounts.get(idx).map(|m| m.writable).unwrap_or(false) {
                    self.reply(550, "Could not access file: operation not permitted")
                        .await;
                    return;
                }
                let dt = Utc.from_utc_datetime(&ts);
                let secs = dt.timestamp();
                let nanos = dt.timestamp_subsec_nanos() as i64;
                match set_file_mtime(&local, secs, nanos) {
                    Ok(_) => {
                        let msg = format!("Modify={}; {}", parts[0], target);
                        self.reply(213, &msg).await;
                    }
                    Err(e) => self.reply(550, &e.to_string()).await,
                }
            }
            _ => self.reply(550, "Could not modify time").await,
        }
    }

    async fn handle_retr(&mut self, arg: &str) {
        let target = self.clean_virtual(arg.trim());
        let (local, _) = match self.resolve_path(&target) {
            Resolution::Local(local, idx) => (local, idx),
            _ => {
                self.reply(550, "Could not access file").await;
                return;
            }
        };
        let mut f = match tokio::fs::File::open(&local).await {
            Ok(f) => f,
            Err(e) => {
                self.reply(550, &format!("Could not access file: {e}")).await;
                return;
            }
        };
        match f.metadata().await {
            Ok(md) if !md.is_dir() => {}
            _ => {
                self.reply(550, "Could not access file: is a directory").await;
                return;
            }
        }
        let rest = self.rest;
        self.rest = 0;
        if rest > 0 {
            if let Err(e) = tokio::io::AsyncSeekExt::seek(&mut f, std::io::SeekFrom::Start(rest)).await {
                self.reply(550, &format!("Could not access file: {e}")).await;
                return;
            }
        }
        if !self.has_data_target() {
            self.reply(550, "unable to open transfer: no transfer connection")
                .await;
            return;
        }
        self.reply(150, "Using transfer connection").await;
        let mut dc = match self.open_data().await {
            Ok(d) => d,
            Err(e) => {
                self.reply(550, &format!("unable to open transfer: {e}")).await;
                return;
            }
        };
        let mut n: u64 = 0;
        let mut buf = [0u8; 65536];
        let mut copy_err = None;
        loop {
            match f.read(&mut buf).await {
                Ok(0) => break,
                Ok(k) => {
                    if let Err(e) = dc.write_all(&buf[..k]).await {
                        copy_err = Some(e.to_string());
                        break;
                    }
                    n += k as u64;
                }
                Err(e) => {
                    copy_err = Some(e.to_string());
                    break;
                }
            }
        }
        let _ = dc.flush().await;
        let _ = dc.shutdown().await;
        drop(dc);
        if let Some(e) = copy_err {
            self.reply(426, &format!("Transfer aborted: {e}")).await;
            return;
        }
        self.reply(226, "Closing transfer connection").await;
        self.log(
            "info",
            format!("StreamReplicationCompleted [{} B] {}", n, self.remote),
        );
    }

    async fn handle_stor(&mut self, arg: &str, append_mode: bool) {
        let target = self.clean_virtual(arg.trim());
        let local = match self.resolve_path(&target) {
            Resolution::Local(local, idx) => {
                if !self.mounts.get(idx).map(|m| m.writable).unwrap_or(false) {
                    self.reply(550, "Could not access file: operation not permitted")
                        .await;
                    return;
                }
                local
            }
            _ => {
                self.reply(550, "Could not access file").await;
                return;
            }
        };
        let mut opts = tokio::fs::OpenOptions::new();
        opts.create(true).write(true);
        if append_mode {
            opts.append(true);
        } else {
            opts.truncate(true);
        }
        let mut f = match opts.open(&local).await {
            Ok(f) => f,
            Err(e) => {
                self.reply(550, &format!("Could not access file: {e}")).await;
                return;
            }
        };
        let rest = self.rest;
        self.rest = 0;
        if rest > 0 && !append_mode {
            if let Err(e) = tokio::io::AsyncSeekExt::seek(&mut f, std::io::SeekFrom::Start(rest)).await {
                let _ = f.flush().await;
                self.reply(550, &format!("Could not access file: {e}")).await;
                return;
            }
        }
        if !self.has_data_target() {
            let _ = f.flush().await;
            self.reply(550, "unable to open transfer: no transfer connection")
                .await;
            return;
        }
        self.reply(150, "Using transfer connection").await;
        let mut dc = match self.open_data().await {
            Ok(d) => d,
            Err(e) => {
                let _ = f.flush().await;
                self.reply(550, &format!("unable to open transfer: {e}")).await;
                return;
            }
        };
        let mut n: u64 = 0;
        let mut buf = [0u8; 65536];
        let mut copy_err = None;
        loop {
            match dc.read(&mut buf).await {
                Ok(0) => break,
                Ok(k) => {
                    if let Err(e) = f.write_all(&buf[..k]).await {
                        copy_err = Some(e.to_string());
                        break;
                    }
                    n += k as u64;
                }
                Err(e) => {
                    copy_err = Some(e.to_string());
                    break;
                }
            }
        }
        let _ = dc.shutdown().await;
        drop(dc);
        let flush_res = f.flush().await;
        drop(f);
        if let Some(e) = copy_err {
            self.reply(426, &format!("Transfer aborted: {e}")).await;
            return;
        }
        if let Err(e) = flush_res {
            self.reply(550, &format!("Could not access file: {e}")).await;
            return;
        }
        self.reply(226, "Closing transfer connection").await;
        self.log(
            "info",
            format!("StreamReplicationCompleted [{} B] {}", n, self.remote),
        );
    }

    async fn handle_dele(&mut self, arg: &str) {
        let target = self.clean_virtual(arg.trim());
        match self.resolve_path(&target) {
            Resolution::Local(local, idx) => {
                if !self.mounts.get(idx).map(|m| m.writable).unwrap_or(false) {
                    self.reply(550, "Could not access file: operation not permitted")
                        .await;
                    return;
                }
                let res = match tokio::fs::metadata(&local).await {
                    Ok(md) if md.is_dir() => tokio::fs::remove_dir(&local).await,
                    _ => tokio::fs::remove_file(&local).await,
                };
                match res {
                    Ok(_) => self.reply(250, "Delete operation successful").await,
                    Err(e) => self.reply(550, &format!("Could not delete file: {e}")).await,
                }
            }
            _ => self.reply(550, "Could not access file").await,
        }
    }

    async fn handle_mkd(&mut self, arg: &str) {
        let target = self.clean_virtual(arg.trim());
        match self.resolve_path(&target) {
            Resolution::Local(local, idx) => {
                if !self.mounts.get(idx).map(|m| m.writable).unwrap_or(false) {
                    self.reply(550, "Could not access file: operation not permitted")
                        .await;
                    return;
                }
                match tokio::fs::create_dir(&local).await {
                    Ok(_) => {
                        let msg = format!("\"{target}\" created");
                        self.reply(257, &msg).await;
                    }
                    Err(e) => {
                        self.reply(550, &format!("Could not create directory: {e}"))
                            .await
                    }
                }
            }
            _ => self.reply(550, "Could not create directory").await,
        }
    }

    async fn handle_rmd(&mut self, arg: &str) {
        let target = self.clean_virtual(arg.trim());
        match self.resolve_path(&target) {
            Resolution::Local(local, idx) => {
                if !self.mounts.get(idx).map(|m| m.writable).unwrap_or(false) {
                    self.reply(550, "Could not access file: operation not permitted")
                        .await;
                    return;
                }
                let res = match tokio::fs::metadata(&local).await {
                    Ok(md) if md.is_dir() => tokio::fs::remove_dir(&local).await,
                    _ => tokio::fs::remove_file(&local).await,
                };
                match res {
                    Ok(_) => self.reply(250, "Remove directory operation successful").await,
                    Err(e) => {
                        self.reply(550, &format!("Could not remove directory: {e}"))
                            .await
                    }
                }
            }
            _ => self.reply(550, "Could not remove directory").await,
        }
    }

    async fn handle_rnfr(&mut self, arg: &str) {
        let target = self.clean_virtual(arg.trim());
        match self.resolve_path(&target) {
            Resolution::Local(local, idx) => {
                if !self.mounts.get(idx).map(|m| m.writable).unwrap_or(false) {
                    self.reply(550, "Could not access file: operation not permitted")
                        .await;
                    return;
                }
                if let Err(e) = tokio::fs::metadata(&local).await {
                    self.reply(550, &format!("Could not access file: {e}")).await;
                    return;
                }
                self.rename_from = target;
                self.reply(350, "Ready for RNTO").await;
            }
            _ => self.reply(550, "Could not access file").await,
        }
    }

    async fn handle_rnto(&mut self, arg: &str) {
        if self.rename_from.is_empty() {
            self.reply(503, "RNFR required first").await;
            return;
        }
        let from = self.rename_from.clone();
        self.rename_from.clear();
        let target = self.clean_virtual(arg.trim());
        let (local_from, idx_from) = match self.resolve_path(&from) {
            Resolution::Local(l, i) => (l, i),
            _ => {
                self.reply(550, "Could not rename").await;
                return;
            }
        };
        let (local_to, idx_to) = match self.resolve_path(&target) {
            Resolution::Local(l, i) => (l, i),
            _ => {
                self.reply(550, "Could not rename").await;
                return;
            }
        };
        let ok_from = self.mounts.get(idx_from).map(|m| m.writable).unwrap_or(false);
        let ok_to = self.mounts.get(idx_to).map(|m| m.writable).unwrap_or(false);
        if !ok_from || !ok_to {
            self.reply(550, "Could not access file: operation not permitted")
                .await;
            return;
        }
        match tokio::fs::rename(&local_from, &local_to).await {
            Ok(_) => self.reply(250, "Rename successful").await,
            Err(e) => self.reply(550, &format!("Could not rename: {e}")).await,
        }
    }

    async fn handle_stat(&mut self, arg: &str) {
        if bool_field(&self.cfg, "DisableSTAT") {
            self.reply(502, "Command not implemented").await;
            return;
        }
        let a = arg.trim();
        if a.is_empty() {
            let lines = vec![
                format!("Connected to {}", self.local_ip),
                format!("Logged in as {}", self.username),
                format!("TYPE: {}", self.transfer_type),
                format!("CWD: {}", self.cwd),
            ];
            self.reply_lines(211, "FTP server status", &lines, "End of status")
                .await;
            return;
        }
        let target = self.clean_virtual(a);
        let entries: Vec<ListEntry> = match self.resolve_path(&target) {
            Resolution::Err(e) => {
                self.reply(550, &format!("STAT issue: {e}")).await;
                return;
            }
            Resolution::Virtual => self.virtual_root_entries(),
            Resolution::Local(local, _) => match tokio::fs::metadata(&local).await {
                Err(e) => {
                    self.reply(550, &format!("STAT issue: {e}")).await;
                    return;
                }
                Ok(md) if !md.is_dir() => {
                    let name = local
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default();
                    vec![ListEntry {
                        name,
                        is_dir: false,
                        size: md.len() as i64,
                        mod_time: md.modified().unwrap_or(UNIX_EPOCH),
                    }]
                }
                Ok(_) => {
                    let mut out = Vec::new();
                    if let Ok(mut rd) = tokio::fs::read_dir(&local).await {
                        while let Ok(Some(de)) = rd.next_entry().await {
                            let md = match de.metadata().await {
                                Ok(m) => m,
                                Err(_) => continue,
                            };
                            out.push(ListEntry {
                                name: de.file_name().to_string_lossy().to_string(),
                                is_dir: md.is_dir(),
                                size: md.len() as i64,
                                mod_time: md.modified().unwrap_or(UNIX_EPOCH),
                            });
                        }
                    }
                    out.sort_by(|a, b| a.name.cmp(&b.name));
                    out
                }
            },
        };
        let lines: Vec<String> = entries
            .iter()
            .map(|e| format_ftp_list(std::slice::from_ref(e), "list"))
            .map(|s| s.trim_end_matches("\r\n").to_string())
            .collect();
        self.reply_lines(211, &format!("Status of {target}"), &lines, "End of status")
            .await;
    }

    async fn handle_site(&mut self, arg: &str) {
        if bool_field(&self.cfg, "DisableSite") {
            self.reply(502, "Command not implemented").await;
            return;
        }
        let fields: Vec<&str> = arg.split_whitespace().collect();
        if fields.len() >= 3 && fields[0].eq_ignore_ascii_case("CHMOD") {
            let mode = match u32::from_str_radix(fields[1], 8) {
                Ok(m) => m,
                Err(_) => {
                    self.reply(501, "Invalid mode").await;
                    return;
                }
            };
            let target_arg = fields[2..].join(" ");
            let target = self.clean_virtual(&target_arg);
            match self.resolve_path(&target) {
                Resolution::Local(local, idx)
                    if self.mounts.get(idx).map(|m| m.writable).unwrap_or(false) =>
                {
                    use std::os::unix::fs::PermissionsExt;
                    match tokio::fs::set_permissions(
                        &local,
                        std::fs::Permissions::from_mode(mode),
                    )
                    .await
                    {
                        Ok(_) => self.reply(200, "SITE CHMOD command successful").await,
                        Err(e) => self.reply(550, &e.to_string()).await,
                    }
                }
                _ => {
                    self.reply(550, "Could not access file: operation not permitted")
                        .await
                }
            }
            return;
        }
        self.reply(200, "SITE command successful").await;
    }

    async fn handle_hash(&mut self, arg: &str) {
        if !bool_field(&self.cfg, "EnableHASH") {
            self.reply(502, "Command not implemented").await;
            return;
        }
        let target = self.clean_virtual(arg.trim());
        let local = match self.resolve_path(&target) {
            Resolution::Local(local, _) => local,
            _ => {
                self.reply(550, "Could not access file").await;
                return;
            }
        };
        let mut f = match tokio::fs::File::open(&local).await {
            Ok(f) => f,
            Err(e) => {
                self.reply(550, &format!("Could not access file: {e}")).await;
                return;
            }
        };
        let size = f.metadata().await.map(|m| m.len()).unwrap_or(0);
        let mut h = Sha256::new();
        let mut buf = [0u8; 65536];
        loop {
            match f.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => h.update(&buf[..n]),
                Err(e) => {
                    self.reply(550, &format!("Could not read file: {e}")).await;
                    return;
                }
            }
        }
        let digest = hex::encode(h.finalize());
        let msg = format!("SHA-256 0-{size} {digest} {target}");
        self.reply(213, &msg).await;
    }
}

fn posix_clean(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let rooted = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(last) = parts.last() {
                    if *last != ".." {
                        parts.pop();
                    } else if !rooted {
                        parts.push("..");
                    }
                } else if !rooted {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    let mut out = if rooted {
        "/".to_string()
    } else {
        String::new()
    };
    out.push_str(&parts.join("/"));
    if out.is_empty() {
        ".".into()
    } else {
        out
    }
}

fn format_ftp_list(entries: &[ListEntry], kind: &str) -> String {
    let mut out = String::new();
    for e in entries {
        if kind == "nlst" {
            out.push_str(&e.name);
            out.push_str("\r\n");
            continue;
        }
        let perm = if e.is_dir {
            "drwxr-xr-x"
        } else {
            "-rw-r--r--"
        };
        let date = format_ftp_date(e.mod_time);
        out.push_str(&format!(
            "{} 1 ftp ftp {:>12} {} {}\r\n",
            perm, e.size, date, e.name
        ));
    }
    out
}

fn format_ftp_date(t: SystemTime) -> String {
    let now = chrono::Local::now();
    let dt: chrono::DateTime<chrono::Local> = t.into();
    let diff = now.signed_duration_since(dt);
    if diff < chrono::Duration::days(180) && diff > chrono::Duration::hours(-24) {
        dt.format("%b %e %H:%M").to_string()
    } else {
        dt.format("%b %e  %Y").to_string()
    }
}

fn norm_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

fn same_ip(a: IpAddr, b: IpAddr) -> bool {
    norm_ip(a) == norm_ip(b)
}

fn same_ip_host(host: &str, remote: IpAddr) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']');
    match h.parse::<IpAddr>() {
        Ok(ip) => same_ip(ip, remote),
        Err(_) => h.eq_ignore_ascii_case(&remote.to_string()),
    }
}

fn set_file_mtime(path: &Path, secs: i64, nanos: i64) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid path"))?;
    let times = [
        libc::timespec {
            tv_sec: secs as libc::time_t,
            tv_nsec: nanos as libc::c_long,
        },
        libc::timespec {
            tv_sec: secs as libc::time_t,
            tv_nsec: nanos as libc::c_long,
        },
    ];
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

// ---- HTTP API handlers ----

pub async fn api_configure(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if body.is_empty() {
        let cfg = state.config.snapshot();
        let raw = cfg
            .value
            .pointer("/ftpserver/configure")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let conf = normalize_ftp_conf(raw);
        return Json(json!({"configure": conf, "ret": 0})).into_response();
    }
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return Json(json!({"msg": "无效的配置数据", "ret": 1})).into_response();
        }
    };
    if !parsed.is_object() {
        return Json(json!({"msg": "无效的配置数据", "ret": 1})).into_response();
    }
    let input = parsed
        .get("configure")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or(parsed);
    let conf = normalize_ftp_conf(input);
    let start = num_field(&conf, "PassivePortStart", 0);
    let end = num_field(&conf, "PassivePortEnd", 0);
    if start > end {
        return Json(json!({
            "msg": "PassiveModeStartPortCannotBeGreaterThanEndPort",
            "ret": 2
        }))
        .into_response();
    }
    let conf_c = conf.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(o) = root.as_object_mut() {
                let sec = o
                    .entry("ftpserver".to_string())
                    .or_insert_with(|| json!({}));
                if let Some(so) = sec.as_object_mut() {
                    so.insert("configure".to_string(), conf_c);
                } else {
                    *sec = json!({"configure": conf_c});
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            state.ftp.reload_from_config(&cfg, true).await;
            Json(json!({"ret": 0})).into_response()
        }
        Err(e) => Json(json!({"msg": format!("save failed: {e:#}"), "ret": 1})).into_response(),
    }
}

pub async fn api_status(State(state): State<Arc<AppState>>) -> Response {
    let (status, err_msg) = state.ftp.status_snapshot();
    Json(json!({"errMsg": err_msg, "ret": 0, "status": status})).into_response()
}

pub async fn api_logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let page_i = crate::api::q(&uri, "page")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(1);
    let page = if page_i < 1 { 1u64 } else { page_i as u64 };
    let size_i = crate::api::q(&uri, "pageSize")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(10);
    let page_size = if size_i < 1 { 10u64 } else { size_i as u64 };
    let all = state.ftp.log_entries();
    let total = all.len();
    let logs = if total > 0 {
        let mut rev = all;
        rev.reverse();
        let start = (page.saturating_sub(1)).saturating_mul(page_size);
        let start = if start > total as u64 {
            total
        } else {
            start as usize
        };
        let end = start.saturating_add(page_size as usize).min(total);
        if end > start {
            json!(rev[start..end])
        } else {
            Value::Null
        }
    } else {
        Value::Null
    };
    Json(json!({
        "logs": logs,
        "page": page,
        "pageSize": page_size,
        "ret": 0,
        "total": total
    }))
    .into_response()
}
