//! WebTerminal module manager (T14).
//!
//! Implements the restored-go G21 WebTerminal behavior: LKCF persistence
//! (`lucky_webterminal.lkcf`), connection/shortcut/split-layout CRUD, local PTY
//! and telnet session drivers, session buffering/replay, connection stats and
//! the module-local log ring.

use crate::config::ConfigManager;
use crate::logs::LogStore;
use crate::ssl::{decode_lkcf, encode_lkcf};
use parking_lot::Mutex;
use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, MasterPty, PtySize};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::os::unix::prelude::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedSender;

pub const WT_PASSWORD_MASK: &str = "******";

// ---------------------------------------------------------------------------
// Persisted config shapes
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WtSessionConfig {
    #[serde(rename = "idleTimeout", default = "d30")]
    pub idle_timeout: i64,
    #[serde(rename = "bufferSize", default = "d1024")]
    pub buffer_size: i64,
    #[serde(rename = "heartbeatInterval", default = "d30")]
    pub heartbeat_interval: i64,
    #[serde(rename = "maxSessions", default)]
    pub max_sessions: i64,
    #[serde(rename = "sessionKeepAlive", default)]
    pub session_keep_alive: i64,
}

fn d30() -> i64 {
    30
}
fn d1024() -> i64 {
    1024
}

impl Default for WtSessionConfig {
    fn default() -> Self {
        Self {
            idle_timeout: 30,
            buffer_size: 1024,
            heartbeat_interval: 30,
            max_sessions: 20,
            session_keep_alive: 60,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WtSecurityConfig {
    #[serde(rename = "twoFAEnable", default)]
    pub two_fa_enable: bool,
    #[serde(rename = "twoFAKey", default)]
    pub two_fa_key: String,
    #[serde(rename = "twoFASecret", default)]
    pub two_fa_secret: String,
    #[serde(rename = "serverAuthInfo", default)]
    pub server_auth_info: String,
}

impl Default for WtSecurityConfig {
    fn default() -> Self {
        Self { two_fa_enable: false, two_fa_key: String::new(), two_fa_secret: String::new(), server_auth_info: String::new() }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct WtProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: i64,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct WtShortcutStep {
    #[serde(default)]
    pub command: String,
    #[serde(rename = "autoExecute", default)]
    pub auto_execute: bool,
    #[serde(default)]
    pub delay: i64,
    #[serde(default)]
    pub description: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct WtShortcut {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub hotkey: String,
    #[serde(rename = "autoExecute", default)]
    pub auto_execute: bool,
    #[serde(default)]
    pub steps: Option<Vec<WtShortcutStep>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct WtLocalConfig {
    #[serde(default)]
    pub shell: String,
    #[serde(rename = "workDir", default)]
    pub work_dir: String,
    #[serde(default)]
    pub env: Option<HashMap<String, String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct WtSSHConfig {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: i64,
    #[serde(default)]
    pub username: String,
    #[serde(rename = "authType", default)]
    pub auth_type: String,
    #[serde(default)]
    pub password: String,
    #[serde(rename = "privateKey", default)]
    pub private_key: String,
    #[serde(rename = "keyFile", default)]
    pub key_file: String,
    #[serde(default)]
    pub passphrase: String,
    #[serde(rename = "workDir", default)]
    pub work_dir: String,
    #[serde(default)]
    pub timeout: i64,
    #[serde(rename = "keepAlive", default)]
    pub keep_alive: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<WtProxyConfig>,
    #[serde(rename = "hostKey", default, skip_serializing_if = "String::is_empty")]
    pub host_key: String,
    #[serde(rename = "hostKeyFingerprint", default, skip_serializing_if = "String::is_empty")]
    pub host_key_fingerprint: String,
    #[serde(rename = "hostKeyTrustedAt", default, skip_serializing_if = "String::is_empty")]
    pub host_key_trusted_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct WtTelnetConfig {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: i64,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub timeout: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<WtProxyConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct WtConnection {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type", default)]
    pub conn_type: String,
    #[serde(default)]
    pub remark: String,
    #[serde(rename = "localConfig", default, skip_serializing_if = "Option::is_none")]
    pub local_config: Option<WtLocalConfig>,
    #[serde(rename = "sshConfig", default, skip_serializing_if = "Option::is_none")]
    pub ssh_config: Option<WtSSHConfig>,
    #[serde(rename = "telnetConfig", default, skip_serializing_if = "Option::is_none")]
    pub telnet_config: Option<WtTelnetConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shortcuts: Vec<WtShortcut>,
    #[serde(rename = "quickAccessDirs", default, skip_serializing_if = "Vec::is_empty")]
    pub quick_access_dirs: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct WtSplitPane {
    #[serde(rename = "paneId", default)]
    pub pane_id: String,
    #[serde(rename = "sessionId", default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    #[serde(rename = "connectionKey", default, skip_serializing_if = "String::is_empty")]
    pub connection_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct WtSplitLayout {
    #[serde(default)]
    pub direction: String,
    #[serde(rename = "isQuadLayout", default)]
    pub is_quad_layout: bool,
    #[serde(default)]
    pub panes: Option<Vec<WtSplitPane>>,
    #[serde(rename = "savedAt", default)]
    pub saved_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WtLogEntry {
    #[serde(rename = "LogContent")]
    pub log_content: String,
    #[serde(rename = "LogTime")]
    pub log_time: String,
    #[serde(rename = "ShowTime")]
    pub show_time: bool,
    #[serde(rename = "Level")]
    pub level: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WtPersistData {
    #[serde(rename = "confVer", default = "conf_ver_one")]
    pub conf_ver: i64,
    #[serde(default)]
    pub connections: Option<Vec<WtConnection>>,
    #[serde(rename = "sessionConfig", default)]
    pub session_config: WtSessionConfig,
    #[serde(rename = "globalShortcuts", default)]
    pub global_shortcuts: Option<Value>,
    #[serde(rename = "securityConfig", default)]
    pub security_config: WtSecurityConfig,
    #[serde(rename = "splitLayout", default, skip_serializing_if = "Option::is_none")]
    pub split_layout: Option<Value>,
}

fn conf_ver_one() -> i64 {
    1
}

impl Default for WtPersistData {
    fn default() -> Self {
        Self {
            conf_ver: 1,
            connections: None,
            session_config: WtSessionConfig::default(),
            global_shortcuts: None,
            security_config: WtSecurityConfig::default(),
            split_layout: None,
        }
    }
}

fn merge_json(dst: &mut Value, src: Value) {
    match (dst, src) {
        (Value::Object(d), Value::Object(s)) => {
            for (k, v) in s {
                match d.get_mut(&k) {
                    Some(existing) => merge_json(existing, v),
                    None => {
                        d.insert(k, v);
                    }
                }
            }
        }
        (d, s) => *d = s,
    }
}

// ---------------------------------------------------------------------------
// Session / WebSocket output types
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum WsOut {
    Text(String),
    Binary(Vec<u8>),
    Close,
}

#[derive(Clone, Debug, Serialize)]
pub struct WtTermSize {
    pub cols: u16,
    pub rows: u16,
}

// ---------------------------------------------------------------------------
// Drivers
// ---------------------------------------------------------------------------

pub trait WtDriver: Send + Sync {
    fn read(&self, buf: &mut [u8]) -> std::io::Result<usize>;
    fn write(&self, data: &[u8]) -> std::io::Result<()>;
    fn resize(&self, cols: u16, rows: u16) -> std::io::Result<()>;
    fn close(&self);
}

struct LocalDriver {
    master: Mutex<Box<dyn MasterPty + Send>>,
    reader: Mutex<Box<dyn Read + Send>>,
    writer: Mutex<Box<dyn Write + Send>>,
    killer: Mutex<Box<dyn ChildKiller + Send + Sync>>,
    pid: Option<u32>,
    closed: AtomicBool,
}

impl WtDriver for LocalDriver {
    fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut r = self.reader.lock();
        r.read(buf)
    }
    fn write(&self, data: &[u8]) -> std::io::Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"));
        }
        let mut w = self.writer.lock();
        w.write_all(data)?;
        w.flush()
    }
    fn resize(&self, cols: u16, rows: u16) -> std::io::Result<()> {
        let m = self.master.lock();
        m.resize(PtySize { rows: rows.max(1), cols: cols.max(1), pixel_width: 0, pixel_height: 0 })
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
    }
    fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(pid) = self.pid {
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
                libc::kill(pid as i32, libc::SIGKILL);
            }
        }
        let mut k = self.killer.lock();
        let _ = k.kill();
    }
}

fn new_local_driver(cfg: Option<&WtLocalConfig>, cols: u16, rows: u16) -> Result<Arc<dyn WtDriver>, String> {
    let Some(cfg) = cfg else {
        return Err("local config is required for local connection".into());
    };
    if cfg.shell.is_empty() {
        return Err("shell is required for local connection".into());
    }
    let shell_path = Path::new(&cfg.shell);
    let ok = match std::fs::metadata(shell_path) {
        Ok(m) => !m.is_dir() && (m.permissions().mode() & 0o111) != 0,
        Err(_) => false,
    };
    if !ok {
        return Err(format!("shell not found: {}", cfg.shell));
    }
    let cols = if cols == 0 { 120 } else { cols };
    let rows = if rows == 0 { 30 } else { rows };
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize { rows, cols, pixel_width: 0, pixel_height: 0 })
        .map_err(|e| e.to_string())?;
    let mut cmd = CommandBuilder::new(&cfg.shell);
    if !cfg.work_dir.is_empty() {
        cmd.cwd(&cfg.work_dir);
    }
    let has_term = std::env::var_os("TERM").is_some() || cfg.env.as_ref().map(|e| e.contains_key("TERM")).unwrap_or(false);
    if !has_term {
        cmd.env("TERM", "xterm-256color");
    }
    if let Some(env) = &cfg.env {
        for (k, v) in env {
            cmd.env(k, v);
        }
    }
    let mut child = pair.slave.spawn_command(cmd).map_err(|e| e.to_string())?;
    drop(pair.slave);
    let reader = pair.master.try_clone_reader().map_err(|e| e.to_string())?;
    let writer = pair.master.take_writer().map_err(|e| e.to_string())?;
    let pid = child.process_id();
    let killer = child.clone_killer();
    let master = pair.master;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(Arc::new(LocalDriver {
        master: Mutex::new(master),
        reader: Mutex::new(reader),
        writer: Mutex::new(writer),
        killer: Mutex::new(killer),
        pid,
        closed: AtomicBool::new(false),
    }))
}

// ---- telnet driver ----

struct TelnetDriver {
    reader: Mutex<UnixStream>,
    writer: Mutex<TcpStream>,
    closed: Arc<AtomicBool>,
}

fn telnet_escape(p: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(p.len() + 4);
    for &c in p {
        out.push(c);
        if c == 0xff {
            out.push(0xff);
        }
    }
    out
}

impl TelnetDriver {
    fn write_raw(&self, p: &[u8]) -> std::io::Result<()> {
        let mut w = self.writer.lock();
        let _ = w.set_write_timeout(Some(Duration::from_secs(5)));
        let res = w.write_all(p).and_then(|_| w.flush());
        let _ = w.set_write_timeout(None);
        res
    }
    fn send_naws(&self, cols: u16, rows: u16) {
        let cols = if cols == 0 { 120 } else { cols };
        let rows = if rows == 0 { 30 } else { rows };
        let b = [
            255u8, 250, 31, (cols >> 8) as u8, cols as u8, (rows >> 8) as u8, rows as u8, 255, 240,
        ];
        let _ = self.write_raw(&b);
    }
}

impl WtDriver for TelnetDriver {
    fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut r = self.reader.lock();
        r.read(buf)
    }
    fn write(&self, data: &[u8]) -> std::io::Result<()> {
        self.write_raw(&telnet_escape(data))
    }
    fn resize(&self, cols: u16, rows: u16) -> std::io::Result<()> {
        self.send_naws(cols, rows);
        Ok(())
    }
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Ok(w) = self.writer.lock().try_clone() {
            let _ = w.shutdown(Shutdown::Both);
        }
        // Wake the reader side too.
        if let Ok(r) = self.reader.lock().try_clone() {
            let _ = r.shutdown(Shutdown::Both);
        }
    }
}

fn new_telnet_driver(cfg: Option<&WtTelnetConfig>, cols: u16, rows: u16) -> Result<Arc<dyn WtDriver>, String> {
    let Some(cfg) = cfg else {
        return Err("telnet config is required for telnet connection".into());
    };
    let timeout = if cfg.timeout <= 0 { 10 } else { cfg.timeout };
    let port = if cfg.port <= 0 { 23 } else { cfg.port as u16 };
    let conn = dial_proxy(cfg.proxy.as_ref(), &cfg.host, port, Duration::from_secs(timeout as u64))
        .map_err(|e| format!("dial tcp {}:{}: {}", cfg.host, port, e))?;
    let conn_reader = conn.try_clone().map_err(|e| e.to_string())?;
    let (r, w) = UnixStream::pair().map_err(|e| e.to_string())?;
    let closed = Arc::new(AtomicBool::new(false));
    let drv = Arc::new(TelnetDriver { reader: Mutex::new(r), writer: Mutex::new(conn), closed: closed.clone() });

    let init: [u8; 12] = [255, 251, 24, 255, 251, 31, 255, 253, 3, 255, 251, 1];
    let _ = drv.write_raw(&init);
    drv.send_naws(cols, rows);

    // Socket parse thread (mirrors restored-go wtTelnetDriver.readLoop).
    {
        let drv2 = drv.clone();
        let mut sock = conn_reader;
        std::thread::spawn(move || {
            let mut pipe_w = w;
            let mut buf = [0u8; 8192];
            let mut out: Vec<u8> = Vec::new();
            let (st_data, st_iac, st_verb, st_sb, st_sbiac) = (0u8, 1u8, 2u8, 3u8, 4u8);
            let mut state = st_data;
            let mut verb = 0u8;
            loop {
                match sock.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        for &b in &buf[..n] {
                            match state {
                                st_data => {
                                    if b == 255 {
                                        state = st_iac;
                                    } else {
                                        out.push(b);
                                    }
                                }
                                st_iac => match b {
                                    255 => {
                                        out.push(255);
                                        state = st_data;
                                    }
                                    250 => state = st_sb,
                                    251 | 252 | 253 | 254 => {
                                        verb = b;
                                        state = st_verb;
                                    }
                                    _ => state = st_data,
                                },
                                st_verb => {
                                    let opt = b;
                                    if verb == 253 {
                                        let _ = drv2.write_raw(&[255, 251, opt]);
                                    } else if verb == 251 {
                                        let _ = drv2.write_raw(&[255, 253, opt]);
                                    }
                                    state = st_data;
                                }
                                st_sb => {
                                    if b == 255 {
                                        state = st_sbiac;
                                    }
                                }
                                st_sbiac => {
                                    if b == 240 {
                                        state = st_data;
                                    } else if b == 255 {
                                        state = st_sb;
                                    } else {
                                        state = st_sb;
                                    }
                                }
                                _ => state = st_data,
                            }
                        }
                        if !out.is_empty() {
                            if pipe_w.write_all(&out).is_err() {
                                break;
                            }
                            let _ = pipe_w.flush();
                            out.clear();
                        }
                    }
                    Err(_) => break,
                }
                if drv2.closed.load(Ordering::Relaxed) {
                    break;
                }
            }
            // Dropping pipe_w closes the session read side.
            drop(pipe_w);
        });
    }

    if !cfg.username.is_empty() || !cfg.password.is_empty() {
        let drv2 = drv.clone();
        let username = cfg.username.clone();
        let password = cfg.password.clone();
        std::thread::spawn(move || {
            if !username.is_empty() {
                std::thread::sleep(Duration::from_millis(500));
                if drv2.closed.load(Ordering::Relaxed) {
                    return;
                }
                let _ = drv2.write(format!("{username}\r\n").as_bytes());
            }
            if !password.is_empty() {
                std::thread::sleep(Duration::from_millis(300));
                if drv2.closed.load(Ordering::Relaxed) {
                    return;
                }
                let _ = drv2.write(format!("{password}\r\n").as_bytes());
            }
        });
    }
    Ok(drv)
}

// ---- SSH placeholder (real SSH transport is not available in this build) ----

fn new_ssh_driver(cfg: Option<&WtSSHConfig>, _cols: u16, _rows: u16, _check_host_key: bool) -> Result<Arc<dyn WtDriver>, String> {
    let Some(cfg) = cfg else {
        return Err("ssh config is required for ssh connection".into());
    };
    let timeout = if cfg.timeout <= 0 { 10 } else { cfg.timeout };
    let port = if cfg.port <= 0 { 22 } else { cfg.port as u16 };
    // Attempt the dial so unreachable hosts fail with the same generic error.
    let _ = dial_proxy(cfg.proxy.as_ref(), &cfg.host, port, Duration::from_secs(timeout as u64));
    Err("SSH connection failed".into())
}

// ---- proxy dialing (HTTP CONNECT / SOCKS5) ----

fn dial_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .collect();
    let mut last = "no address".to_string();
    for a in addrs {
        match TcpStream::connect_timeout(&a, timeout) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                return Ok(s);
            }
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

fn dial_proxy(proxy: Option<&WtProxyConfig>, host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let Some(p) = proxy else {
        return dial_tcp(host, port, timeout);
    };
    if !p.enabled || p.host.is_empty() {
        return dial_tcp(host, port, timeout);
    }
    let is_http = p.kind.eq_ignore_ascii_case("http");
    let pport = if p.port > 0 { p.port as u16 } else if is_http { 8080 } else { 1080 };
    let mut conn = dial_tcp(&p.host, pport, timeout)?;
    if is_http {
        let target = format!("{host}:{port}");
        let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
        if !p.username.is_empty() || !p.password.is_empty() {
            use base64::Engine;
            let auth = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", p.username, p.password));
            req.push_str(&format!("Proxy-Authorization: Basic {auth}\r\n"));
        }
        req.push_str("\r\n");
        conn.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut br = std::io::BufReader::new(conn.try_clone().map_err(|e| e.to_string())?);
        let mut line = String::new();
        use std::io::BufRead;
        br.read_line(&mut line).map_err(|e| e.to_string())?;
        if !line.contains(" 200") {
            return Err(format!("proxy connect failed: {}", line.trim()));
        }
        loop {
            line.clear();
            br.read_line(&mut line).map_err(|e| e.to_string())?;
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
        }
    } else {
        // SOCKS5
        let methods: Vec<u8> = if !p.username.is_empty() || !p.password.is_empty() { vec![0, 2] } else { vec![0] };
        let mut greet = vec![5u8, methods.len() as u8];
        greet.extend_from_slice(&methods);
        conn.write_all(&greet).map_err(|e| e.to_string())?;
        let mut rep = [0u8; 2];
        conn.read_exact(&mut rep).map_err(|e| e.to_string())?;
        if rep[0] != 5 {
            return Err("socks5 invalid version".into());
        }
        if rep[1] == 2 {
            let u = p.username.as_bytes();
            let pw = p.password.as_bytes();
            let mut buf = vec![1u8, u.len() as u8];
            buf.extend_from_slice(u);
            buf.push(pw.len() as u8);
            buf.extend_from_slice(pw);
            conn.write_all(&buf).map_err(|e| e.to_string())?;
            conn.read_exact(&mut rep).map_err(|e| e.to_string())?;
            if rep[1] != 0 {
                return Err("socks5 auth failed".into());
            }
        } else if rep[1] != 0 {
            return Err("socks5 no acceptable auth".into());
        }
        let hb = host.as_bytes();
        let mut req = vec![5u8, 1, 0, 3, hb.len() as u8];
        req.extend_from_slice(hb);
        req.push((port >> 8) as u8);
        req.push(port as u8);
        conn.write_all(&req).map_err(|e| e.to_string())?;
        let mut hdr = [0u8; 4];
        conn.read_exact(&mut hdr).map_err(|e| e.to_string())?;
        if hdr[1] != 0 {
            return Err(format!("socks5 connect failed: {}", hdr[1]));
        }
        let skip = match hdr[3] {
            1 => 4,
            3 => {
                let mut l = [0u8; 1];
                conn.read_exact(&mut l).map_err(|e| e.to_string())?;
                l[0] as usize
            }
            4 => 16,
            _ => return Err("socks5 bad address type".into()),
        };
        let mut tmp = vec![0u8; skip + 2];
        conn.read_exact(&mut tmp).map_err(|e| e.to_string())?;
    }
    let _ = conn.set_read_timeout(None);
    let _ = conn.set_write_timeout(None);
    Ok(conn)
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

struct SessionInner {
    state: String,
    term_size: WtTermSize,
    created_at: String,
    last_active_at: String,
    client_ip: String,
    remark: String,
    driver: Option<Arc<dyn WtDriver>>,
    buffer: Vec<u8>,
    max_buffer: usize,
    attached: Option<(u64, UnboundedSender<WsOut>)>,
    closed: bool,
}

pub struct WtSession {
    pub id: String,
    pub connection_key: String,
    pub connection_name: String,
    pub connection_type: String,
    pub target: String,
    inner: Mutex<SessionInner>,
}

impl WtSession {
    fn detail_locked(inner: &SessionInner) -> Value {
        json!({
            "id": "",
            "connectionKey": "",
            "connectionName": "",
            "connectionType": "",
            "target": "",
            "state": inner.state,
            "termSize": {"cols": inner.term_size.cols, "rows": inner.term_size.rows},
            "createdAt": inner.created_at,
            "lastActiveAt": inner.last_active_at,
            "clientIP": inner.client_ip,
            "remark": inner.remark,
        })
    }

    fn detail(&self) -> Value {
        let inner = self.inner.lock();
        let mut v = Self::detail_locked(&inner);
        if let Some(o) = v.as_object_mut() {
            o.insert("id".into(), json!(self.id));
            o.insert("connectionKey".into(), json!(self.connection_key));
            o.insert("connectionName".into(), json!(self.connection_name));
            o.insert("connectionType".into(), json!(self.connection_type));
            o.insert("target".into(), json!(self.target));
        }
        v
    }
}

// ---------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------

struct SessionRegistry {
    sessions: HashMap<String, Arc<WtSession>>,
    order: Vec<String>,
}

pub struct WebTerminalManager {
    #[allow(dead_code)]
    pub config: Arc<ConfigManager>,
    #[allow(dead_code)]
    pub logs: Arc<LogStore>,
    dir: PathBuf,
    path: PathBuf,
    data: Mutex<WtPersistData>,
    wlogs: Mutex<Vec<WtLogEntry>>,
    reg: Mutex<SessionRegistry>,
    client_seq: AtomicU64,
}

pub type TerminalManager = WebTerminalManager;

fn rfc3339_now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

fn short_id(id: &str) -> String {
    id.chars().take(8).collect()
}

pub fn connection_summary_value(c: &WtConnection) -> Value {
    let mut target = String::new();
    match c.conn_type.as_str() {
        "local" => {
            if let Some(lc) = &c.local_config {
                target = lc.shell.clone();
            }
        }
        "ssh" => {
            if let Some(sc) = &c.ssh_config {
                target = format!("{}@{}:{}", sc.username, sc.host, sc.port);
            }
        }
        "telnet" => {
            if let Some(tc) = &c.telnet_config {
                target = format!("{}:{}", tc.host, tc.port);
            }
        }
        _ => {}
    }
    json!({
        "key": c.key,
        "name": c.name,
        "type": c.conn_type,
        "remark": c.remark,
        "target": target,
        // Legacy compatibility alias used by the older Rust core E2E suite.
        "Key": c.key,
    })
}

fn mask_connection(c: &WtConnection) -> WtConnection {
    let mut out = c.clone();
    if let Some(sc) = out.ssh_config.as_mut() {
        if !sc.password.is_empty() {
            sc.password = WT_PASSWORD_MASK.into();
        }
        if !sc.private_key.is_empty() {
            sc.private_key = WT_PASSWORD_MASK.into();
        }
        if !sc.passphrase.is_empty() {
            sc.passphrase = WT_PASSWORD_MASK.into();
        }
        if let Some(px) = sc.proxy.as_mut() {
            if !px.password.is_empty() {
                px.password = WT_PASSWORD_MASK.into();
            }
        }
    }
    if let Some(tc) = out.telnet_config.as_mut() {
        if !tc.password.is_empty() {
            tc.password = WT_PASSWORD_MASK.into();
        }
        if let Some(px) = tc.proxy.as_mut() {
            if !px.password.is_empty() {
                px.password = WT_PASSWORD_MASK.into();
            }
        }
    }
    out
}

fn preserve_secrets(new_c: &mut WtConnection, old_c: &WtConnection) {
    if let Some(sc) = new_c.ssh_config.as_mut() {
        if let Some(old) = old_c.ssh_config.as_ref() {
            if sc.password.is_empty() {
                sc.password = old.password.clone();
            }
            if sc.private_key.is_empty() {
                sc.private_key = old.private_key.clone();
            }
            if sc.passphrase.is_empty() {
                sc.passphrase = old.passphrase.clone();
            }
            if let (Some(px), Some(old_px)) = (sc.proxy.as_mut(), old.proxy.as_ref()) {
                if px.password.is_empty() {
                    px.password = old_px.password.clone();
                }
            }
        }
    }
    if let Some(tc) = new_c.telnet_config.as_mut() {
        if let Some(old) = old_c.telnet_config.as_ref() {
            if tc.password.is_empty() {
                tc.password = old.password.clone();
            }
            if let (Some(px), Some(old_px)) = (tc.proxy.as_mut(), old.proxy.as_ref()) {
                if px.password.is_empty() {
                    px.password = old_px.password.clone();
                }
            }
        }
    }
}

pub fn normalize_connection(c: &mut WtConnection) -> Result<(), String> {
    if c.name.is_empty() {
        return Err("connection name is required".into());
    }
    match c.conn_type.as_str() {
        "local" => {
            let Some(lc) = c.local_config.as_ref() else {
                return Err("local config is required for local connection".into());
            };
            if lc.shell.is_empty() {
                return Err("shell is required for local connection".into());
            }
        }
        "ssh" => {
            let Some(sc) = c.ssh_config.as_mut() else {
                return Err("ssh config is required for ssh connection".into());
            };
            if sc.host.is_empty() {
                return Err("host is required for ssh connection".into());
            }
            if sc.username.is_empty() {
                return Err("username is required for ssh connection".into());
            }
            if sc.port <= 0 {
                sc.port = 22;
            }
            if sc.timeout <= 0 {
                sc.timeout = 10;
            }
            if sc.keep_alive <= 0 {
                sc.keep_alive = 60;
            }
        }
        "telnet" => {
            let Some(tc) = c.telnet_config.as_mut() else {
                return Err("telnet config is required for telnet connection".into());
            };
            if tc.host.is_empty() {
                return Err("host is required for telnet connection".into());
            }
            if tc.port <= 0 {
                tc.port = 23;
            }
            if tc.timeout <= 0 {
                tc.timeout = 10;
            }
        }
        other => return Err(format!("unsupported connection type: {other}")),
    }
    Ok(())
}

fn go_io_msg(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "no such file or directory".into(),
        std::io::ErrorKind::PermissionDenied => "permission denied".into(),
        std::io::ErrorKind::AlreadyExists => "file exists".into(),
        std::io::ErrorKind::BrokenPipe => "broken pipe".into(),
        _ => e.to_string(),
    }
}

impl WebTerminalManager {
    pub fn new(data_dir: PathBuf, config: Arc<ConfigManager>, logs: Arc<LogStore>) -> Arc<Self> {
        let path = data_dir.join("lucky_webterminal.lkcf");
        let mut data = WtPersistData::default();
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(plain) = decode_lkcf(&bytes) {
                if let Ok(parsed) = serde_json::from_slice::<Value>(&plain) {
                    if let Ok(mut base) = serde_json::to_value(WtPersistData::default()) {
                        merge_json(&mut base, parsed);
                        if let Ok(loaded) = serde_json::from_value::<WtPersistData>(base) {
                            data = loaded;
                        }
                    }
                }
            }
        }
        if data.conf_ver == 0 {
            data.conf_ver = 1;
        }
        let mgr = Arc::new(Self {
            config,
            logs,
            dir: data_dir,
            path,
            data: Mutex::new(data),
            wlogs: Mutex::new(Vec::new()),
            reg: Mutex::new(SessionRegistry { sessions: HashMap::new(), order: Vec::new() }),
            client_seq: AtomicU64::new(1),
        });
        let count = mgr.data.lock().connections.as_ref().map(|v| v.len()).unwrap_or(0);
        mgr.add_log(&format!("WebTerminal module started, {count} connections loaded"));
        mgr
    }

    fn add_log(&self, content: &str) {
        let entry = WtLogEntry {
            log_content: content.to_string(),
            log_time: chrono::Local::now().format("%Y/%m/%d %H:%M:%S").to_string(),
            show_time: false,
            level: "info".into(),
        };
        let mut logs = self.wlogs.lock();
        logs.push(entry);
        if logs.len() > 5000 {
            let excess = logs.len() - 5000;
            logs.drain(0..excess);
        }
    }

    pub fn logf(&self, content: impl Into<String>) {
        self.add_log(&content.into());
    }

    fn save_locked(&self, data: &WtPersistData) -> Result<(), String> {
        let plain = serde_json::to_vec(data).map_err(|e| e.to_string())?;
        let enc = encode_lkcf(&plain)?;
        let _ = std::fs::create_dir_all(&self.dir);
        let tmp = self.path.with_extension(format!("tmp.{}", std::process::id()));
        std::fs::write(&tmp, &enc).map_err(|e| e.to_string())?;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())
    }

    fn save_data(&self) -> Result<(), String> {
        let data = self.data.lock().clone();
        self.save_locked(&data)
    }

    pub fn session_config(&self) -> WtSessionConfig {
        self.data.lock().session_config.clone()
    }

    pub fn set_session_config(&self, cfg: WtSessionConfig) {
        self.data.lock().session_config = cfg;
        let _ = self.save_data();
    }

    pub fn connections_summary(&self) -> Option<Vec<Value>> {
        let data = self.data.lock();
        let list = data.connections.as_ref()?;
        if list.is_empty() {
            return None;
        }
        Some(list.iter().filter(|c| !c.key.is_empty() || !c.name.is_empty()).map(connection_summary_value).collect())
    }

    pub fn connection_exists(&self, key: &str) -> bool {
        self.find_connection_idx(key).is_some()
    }

    fn find_connection_idx(&self, key: &str) -> Option<usize> {
        let data = self.data.lock();
        data.connections.as_ref()?.iter().position(|c| c.key == key)
    }

    pub fn get_connection(&self, key: &str) -> Option<WtConnection> {
        let data = self.data.lock();
        data.connections.as_ref()?.iter().find(|c| c.key == key).cloned()
    }

    pub fn get_masked_connection(&self, key: &str) -> Option<WtConnection> {
        self.get_connection(key).map(|c| mask_connection(&c))
    }

    pub fn add_connection(&self, mut c: WtConnection) -> Result<(), (i64, String)> {
        normalize_connection(&mut c).map_err(|m| (2, m))?;
        let mut data = self.data.lock();
        if data.connections.as_ref().map(|v| v.iter().any(|x| x.key == c.key)).unwrap_or(false) {
            return Err((3, format!("connection already exists: {}", c.key)));
        }
        let name = c.name.clone();
        let ctype = c.conn_type.clone();
        data.connections.get_or_insert_with(Vec::new).push(c);
        let _ = self.save_locked(&data);
        drop(data);
        self.add_log(&format!("ConnectionAddSuccess [{name}] type:{ctype}"));
        Ok(())
    }

    pub fn update_connection(&self, mut c: WtConnection) -> Result<(), (i64, String)> {
        let mut data = self.data.lock();
        let Some(arr) = data.connections.as_mut() else {
            return Err((3, format!("connection not found: {}", c.key)));
        };
        let Some(idx) = arr.iter().position(|x| x.key == c.key) else {
            return Err((3, format!("connection not found: {}", c.key)));
        };
        preserve_secrets(&mut c, &arr[idx]);
        normalize_connection(&mut c).map_err(|m| (2, m))?;
        let name = c.name.clone();
        arr[idx] = c;
        let _ = self.save_locked(&data);
        drop(data);
        self.add_log(&format!("ConnectionUpdateSuccess [{name}]"));
        Ok(())
    }

    pub fn delete_connection(&self, key: &str) -> bool {
        let removed = {
            let mut data = self.data.lock();
            let mut found = false;
            if let Some(arr) = data.connections.as_mut() {
                if let Some(idx) = arr.iter().position(|x| x.key == key) {
                    arr.remove(idx);
                    found = true;
                }
            }
            if found {
                let _ = self.save_locked(&data);
            }
            found
        };
        if removed {
            self.add_log(&format!("ConnectionDeleteSuccess [{key}]"));
            self.close_sessions_by_connection_key(key);
        }
        removed
    }

    pub fn set_quick_access(&self, key: &str, dirs: Vec<String>) -> Result<(), (i64, String)> {
        let mut data = self.data.lock();
        let Some(c) = data.connections.as_mut().and_then(|arr| arr.iter_mut().find(|x| x.key == key)) else {
            return Err((2, format!("connection not found: {key}")));
        };
        c.quick_access_dirs = dirs;
        let _ = self.save_locked(&data);
        Ok(())
    }

    pub fn trust_ssh_host_key(&self, key: &str, host: &str, port: i64, host_key: String, fingerprint: String) -> Result<(), (i64, String)> {
        let mut data = self.data.lock();
        let Some(c) = data.connections.as_mut().and_then(|arr| arr.iter_mut().find(|x| x.key == key)) else {
            return Err((3, format!("connection not found: {key}")));
        };
        let Some(sc) = c.ssh_config.as_mut() else {
            return Err((2, "SSHHostKeyRequired".into()));
        };
        if host_key.is_empty() || fingerprint.is_empty() {
            return Err((2, "SSHHostKeyRequired".into()));
        }
        if host != sc.host || port != sc.port {
            return Err((3, format!("connection target changed while saving SSH host key: {key}")));
        }
        sc.host_key = host_key;
        sc.host_key_fingerprint = fingerprint.clone();
        sc.host_key_trusted_at = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let _ = self.save_locked(&data);
        drop(data);
        self.add_log(&format!("ConnectionSSHHostKeyTrusted [{key}] fingerprint:{fingerprint}"));
        Ok(())
    }

    pub fn reset_ssh_host_key(&self, key: &str) -> Result<(), (i64, String)> {
        let mut data = self.data.lock();
        let Some(c) = data.connections.as_mut().and_then(|arr| arr.iter_mut().find(|x| x.key == key)) else {
            return Err((1, format!("connection not found: {key}")));
        };
        if let Some(sc) = c.ssh_config.as_mut() {
            sc.host_key.clear();
            sc.host_key_fingerprint.clear();
            sc.host_key_trusted_at.clear();
        }
        let _ = self.save_locked(&data);
        drop(data);
        self.add_log(&format!("ConnectionSSHHostKeyReset [{key}]"));
        Ok(())
    }

    pub fn reorder_connections(&self, keys: &[String]) {
        let mut data = self.data.lock();
        let Some(old) = data.connections.take() else {
            return;
        };
        let mut used = std::collections::HashSet::new();
        let mut new_list = Vec::new();
        for k in keys {
            if used.contains(k) {
                continue;
            }
            if let Some(c) = old.iter().find(|c| &c.key == k) {
                new_list.push(c.clone());
                used.insert(k.clone());
            }
        }
        for c in old {
            if !used.contains(&c.key) {
                new_list.push(c.clone());
                used.insert(c.key.clone());
            }
        }
        data.connections = Some(new_list);
        let _ = self.save_locked(&data);
    }

    pub fn global_shortcuts(&self) -> Value {
        self.data.lock().global_shortcuts.clone().unwrap_or(Value::Null)
    }

    pub fn set_global_shortcuts(&self, shortcuts: Vec<WtShortcut>) {
        let val = serde_json::to_value(&shortcuts).unwrap_or(Value::Array(vec![]));
        let count = shortcuts.len();
        {
            let mut data = self.data.lock();
            data.global_shortcuts = Some(val);
            let _ = self.save_locked(&data);
        }
        self.add_log(&format!("GlobalShortcutsUpdated count:{count}"));
    }

    pub fn split_layout(&self) -> (bool, Value) {
        let layout = self.data.lock().split_layout.clone();
        match layout {
            Some(v) => {
                let mut v = v;
                if let Some(o) = v.as_object_mut() {
                    if !matches!(o.get("panes"), Some(Value::Array(_))) {
                        o.insert("panes".into(), json!([]));
                    }
                }
                (true, v)
            }
            None => (false, Value::Null),
        }
    }

    pub fn set_split_layout(&self, mut layout: WtSplitLayout) {
        layout.saved_at = rfc3339_now();
        let panes = layout.panes.take().unwrap_or_default();
        layout.panes = Some(panes.clone());
        let val = serde_json::to_value(&layout).unwrap_or(Value::Null);
        {
            let mut data = self.data.lock();
            data.split_layout = Some(val);
            let _ = self.save_locked(&data);
        }
        self.add_log(&format!("SplitLayout saved: {} panes", panes.len()));
        self.add_log(&format!(
            "SplitLayout saved: {} panes, direction: {}, quad: {}",
            panes.len(),
            layout.direction,
            layout.is_quad_layout
        ));
    }

    pub fn clear_split_layout(&self) {
        {
            let mut data = self.data.lock();
            data.split_layout = None;
            let _ = self.save_locked(&data);
        }
        self.add_log("SplitLayout cleared");
        self.add_log("SplitLayout cleared");
    }

    pub fn logs_page(&self, page: i64, page_size: i64) -> Value {
        let page = if page <= 0 { 1 } else { page };
        let page_size = if page_size <= 0 { 10 } else { page_size };
        let logs = self.wlogs.lock();
        let total = logs.len();
        let start = (page - 1).saturating_mul(page_size);
        let mut out: Vec<WtLogEntry> = Vec::new();
        if start >= 0 && (start as usize) < total {
            let start = start as usize;
            let end = (start + page_size as usize).min(total);
            for i in start..end {
                let idx = total - 1 - i;
                if idx < total {
                    out.push(logs[idx].clone());
                }
            }
        }
        let logs_val = if out.is_empty() { Value::Null } else { serde_json::to_value(&out).unwrap_or(Value::Null) };
        json!({"logs": logs_val, "page": page, "pageSize": page_size, "ret": 0, "total": total})
    }

    // ---- connection test ----

    pub fn test_connection(&self, mut c: WtConnection) -> (i64, String, Option<Value>) {
        if let Err(m) = normalize_connection(&mut c) {
            return (2, m, None);
        }
        match c.conn_type.as_str() {
            "local" => match new_local_driver(c.local_config.as_ref(), 120, 30) {
                Ok(d) => d.close(),
                Err(e) => return (4, format!("connection failed: {e}"), None),
            },
            "ssh" => match new_ssh_driver(c.ssh_config.as_ref(), 120, 30, true) {
                Ok(d) => d.close(),
                Err(e) => return (4, format!("connection failed: {e}"), None),
            },
            "telnet" => {
                let tc = c.telnet_config.as_ref().unwrap();
                let timeout = if tc.timeout <= 0 { 10 } else { tc.timeout };
                let port = if tc.port <= 0 { 23 } else { tc.port as u16 };
                match dial_proxy(tc.proxy.as_ref(), &tc.host, port, Duration::from_secs(timeout as u64)) {
                    Ok(conn) => {
                        let _ = conn.shutdown(Shutdown::Both);
                    }
                    Err(e) => return (4, format!("connection failed: {e}"), None),
                }
            }
            _ => {}
        }
        self.add_log(&format!("ConnectionTestSuccess [{}] type:{}", c.name, c.conn_type));
        (0, "ConnectionTestSuccess".into(), None)
    }

    // ---- sessions ----

    pub fn create_session(self: &Arc<Self>, c: &WtConnection, client_ip: &str, cols: u16, rows: u16) -> Result<Arc<WtSession>, String> {
        let max_sessions = self.data.lock().session_config.max_sessions;
        if max_sessions > 0 {
            let active = self.reg.lock().sessions.len();
            if active >= max_sessions as usize {
                return Err(format!("max sessions reached: {max_sessions}"));
            }
        }
        let driver: Arc<dyn WtDriver> = match c.conn_type.as_str() {
            "local" => new_local_driver(c.local_config.as_ref(), cols, rows)?,
            "ssh" => new_ssh_driver(c.ssh_config.as_ref(), cols, rows, true)?,
            "telnet" => new_telnet_driver(c.telnet_config.as_ref(), cols, rows)?,
            other => return Err(format!("unsupported connection type: {other}")),
        };
        let id = uuid::Uuid::new_v4().to_string();
        let now = rfc3339_now();
        let buf_size = {
            let b = self.data.lock().session_config.buffer_size;
            if b <= 0 { 1024 } else { b }
        };
        let max_buf = ((buf_size as usize).saturating_mul(1024)).clamp(64 * 1024, 8 * 1024 * 1024);
        let target = connection_summary_value(c).get("target").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let cols = if cols == 0 { 120 } else { cols };
        let rows = if rows == 0 { 30 } else { rows };
        let session = Arc::new(WtSession {
            id: id.clone(),
            connection_key: c.key.clone(),
            connection_name: c.name.clone(),
            connection_type: c.conn_type.clone(),
            target,
            inner: Mutex::new(SessionInner {
                state: "active".into(),
                term_size: WtTermSize { cols, rows },
                created_at: now.clone(),
                last_active_at: now,
                client_ip: client_ip.to_string(),
                remark: String::new(),
                driver: Some(driver),
                buffer: Vec::new(),
                max_buffer: max_buf,
                attached: None,
                closed: false,
            }),
        });
        {
            let mut reg = self.reg.lock();
            reg.sessions.insert(id.clone(), session.clone());
            reg.order.push(id.clone());
        }
        self.add_log(&format!(
            "SessionCreated [{}] connection:{} type:{} client:{}",
            short_id(&id),
            c.name,
            c.conn_type,
            client_ip
        ));
        // Spawn reader loop.
        let mgr = self.clone();
        let sess2 = session.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 32 * 1024];
            loop {
                let drv = { sess2.inner.lock().driver.clone() };
                let Some(drv) = drv else { break };
                match drv.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => mgr.session_output(&sess2, &buf[..n]),
                    Err(_) => break,
                }
                if sess2.inner.lock().closed {
                    return;
                }
            }
            mgr.on_driver_exit(&sess2);
        });
        Ok(session)
    }

    fn session_output(&self, s: &Arc<WtSession>, data: &[u8]) {
        let tx = {
            let mut inner = s.inner.lock();
            if inner.closed {
                return;
            }
            inner.buffer.extend_from_slice(data);
            if inner.buffer.len() > inner.max_buffer {
                let cut = inner.buffer.len() - inner.max_buffer;
                inner.buffer.drain(0..cut);
            }
            inner.last_active_at = rfc3339_now();
            inner.attached.as_ref().map(|(_, tx)| tx.clone())
        };
        if let Some(tx) = tx {
            if tx.send(WsOut::Binary(data.to_vec())).is_err() {
                self.detach_any(s);
            }
        }
    }

    fn detach_any(&self, s: &Arc<WtSession>) {
        let mut inner = s.inner.lock();
        inner.attached = None;
        if !inner.closed && inner.state == "active" {
            inner.state = "detached".into();
            inner.last_active_at = rfc3339_now();
        }
    }

    fn remove_from_registry(&self, id: &str) {
        let mut reg = self.reg.lock();
        reg.sessions.remove(id);
        if let Some(pos) = reg.order.iter().position(|x| x == id) {
            reg.order.remove(pos);
        }
    }

    fn on_driver_exit(&self, s: &Arc<WtSession>) {
        let (tx, id, already_closed) = {
            let mut inner = s.inner.lock();
            if inner.closed {
                return;
            }
            inner.closed = true;
            inner.state = "closed".into();
            let tx = inner.attached.take().map(|(_, tx)| tx);
            (tx, s.id.clone(), false)
        };
        let _ = already_closed;
        if let Some(tx) = tx {
            let _ = tx.send(WsOut::Close);
        }
        self.remove_from_registry(&id);
        self.add_log(&format!("SessionClosed [{}]", short_id(&id)));
    }

    pub fn get_session(&self, id: &str) -> Option<Arc<WtSession>> {
        self.reg.lock().sessions.get(id).cloned()
    }

    pub fn session_list(&self) -> Option<Vec<Value>> {
        let reg = self.reg.lock();
        let mut out = Vec::new();
        for id in &reg.order {
            if let Some(s) = reg.sessions.get(id) {
                let closed = s.inner.lock().closed;
                if !closed {
                    out.push(s.detail());
                }
            }
        }
        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }

    pub fn session_detail(&self, id: &str) -> Option<Value> {
        let s = self.get_session(id)?;
        let closed = s.inner.lock().closed;
        if closed {
            None
        } else {
            Some(s.detail())
        }
    }

    pub fn close_session_by_id(&self, id: &str) -> bool {
        let session = {
            let mut reg = self.reg.lock();
            let Some(s) = reg.sessions.remove(id) else {
                return false;
            };
            if let Some(pos) = reg.order.iter().position(|x| x == id) {
                reg.order.remove(pos);
            }
            s
        };
        self.add_log(&format!("SessionClosed [{}]", short_id(id)));
        let (tx, drv, was_closed) = {
            let mut inner = session.inner.lock();
            if inner.closed {
                (None, None, true)
            } else {
                inner.closed = true;
                inner.state = "closed".into();
                let tx = inner.attached.take().map(|(_, tx)| tx);
                let drv = inner.driver.clone();
                (tx, drv, false)
            }
        };
        if was_closed {
            return true;
        }
        if let Some(tx) = tx {
            let _ = tx.send(WsOut::Close);
        }
        if let Some(d) = drv {
            d.close();
        }
        true
    }

    fn close_sessions_by_connection_key(&self, key: &str) {
        let ids: Vec<String> = {
            let reg = self.reg.lock();
            reg.order
                .iter()
                .filter(|id| reg.sessions.get(*id).map(|s| s.connection_key == key).unwrap_or(false))
                .cloned()
                .collect()
        };
        for id in ids {
            self.close_session_by_id(&id);
        }
    }

    pub fn set_session_remark(&self, id: &str, remark: String) -> bool {
        let Some(s) = self.get_session(id) else {
            return false;
        };
        let mut inner = s.inner.lock();
        inner.remark = remark;
        true
    }

    pub fn session_stats(&self, id: &str) -> Option<Value> {
        let s = self.get_session(id)?;
        match s.connection_type.as_str() {
            "telnet" => Some(json!({"msg": "System stats not supported", "ret": 2})),
            "ssh" => Some(json!({
                "ret": 0,
                "stats": {
                    "cpuUsage": 0.0,
                    "memTotal": 0, "memUsed": 0, "memFree": 0, "memUsage": 0.0,
                    "swapTotal": 0, "swapUsed": 0,
                    "diskTotal": 0, "diskUsed": 0, "diskUsage": 0.0,
                    "uptime": "", "loadAverage": ""
                }
            })),
            _ => Some(json!({"ret": 0, "stats": local_stats()})),
        }
    }

    pub fn next_client_id(&self) -> u64 {
        self.client_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn designate_connected(
        &self,
        s: &Arc<WtSession>,
        client_id: u64,
        tx: UnboundedSender<WsOut>,
        connected_msg: Value,
        conn_name: &str,
        conn_type: &str,
        client_ip: &str,
    ) -> bool {
        let old_tx = {
            let mut inner = s.inner.lock();
            if inner.closed {
                return false;
            }
            let old = inner.attached.replace((client_id, tx.clone()));
            inner.state = "active".into();
            inner.last_active_at = rfc3339_now();
            let _ = tx.send(WsOut::Text(connected_msg.to_string()));
            if !inner.buffer.is_empty() {
                let _ = tx.send(WsOut::Binary(inner.buffer.clone()));
            }
            old.map(|(_, tx)| tx)
        };
        if let Some(old) = old_tx {
            let _ = old.send(WsOut::Close);
        }
        drop(tx);
        self.add_log(&format!(
            "TerminalConnected [{}] type:{} session:{} from:{}",
            conn_name,
            conn_type,
            short_id(&s.id),
            client_ip
        ));
        true
    }

    pub fn designate_attach(&self, s: &Arc<WtSession>, client_id: u64, tx: UnboundedSender<WsOut>, client_ip: &str) -> bool {
        let old_tx = {
            let mut inner = s.inner.lock();
            if inner.closed {
                return false;
            }
            let old = inner.attached.replace((client_id, tx.clone()));
            inner.state = "active".into();
            inner.last_active_at = rfc3339_now();
            let detail = {
                let mut v = WtSession::detail_locked(&inner);
                if let Some(o) = v.as_object_mut() {
                    o.insert("id".into(), json!(s.id));
                    o.insert("connectionKey".into(), json!(s.connection_key));
                    o.insert("connectionName".into(), json!(s.connection_name));
                    o.insert("connectionType".into(), json!(s.connection_type));
                    o.insert("target".into(), json!(s.target));
                }
                v
            };
            if !inner.buffer.is_empty() {
                let _ = tx.send(WsOut::Binary(inner.buffer.clone()));
            }
            let attached = json!({"msg": "Session attached", "session": detail, "sessionId": s.id, "type": "attached"});
            let _ = tx.send(WsOut::Text(attached.to_string()));
            old.map(|(_, tx)| tx)
        };
        if let Some(old) = old_tx {
            let _ = old.send(WsOut::Close);
        }
        self.add_log(&format!("SessionAttached [{}] from:{}", short_id(&s.id), client_ip));
        true
    }

    pub fn detach_client(&self, s: &Arc<WtSession>, client_id: u64) {
        let mut inner = s.inner.lock();
        if inner.attached.as_ref().map(|(id, _)| *id) == Some(client_id) {
            inner.attached = None;
            if !inner.closed && inner.state == "active" {
                inner.state = "detached".into();
                inner.last_active_at = rfc3339_now();
            }
        }
    }

    pub fn session_input(&self, s: &Arc<WtSession>, data: &[u8]) {
        let drv = {
            let mut inner = s.inner.lock();
            if inner.closed {
                return;
            }
            inner.last_active_at = rfc3339_now();
            inner.driver.clone()
        };
        if let Some(d) = drv {
            let _ = d.write(data);
        }
    }

    pub fn session_resize(&self, s: &Arc<WtSession>, cols: u16, rows: u16) {
        if cols == 0 || rows == 0 {
            return;
        }
        let drv = {
            let mut inner = s.inner.lock();
            if inner.closed {
                return;
            }
            inner.term_size = WtTermSize { cols, rows };
            inner.driver.clone()
        };
        if let Some(d) = drv {
            let _ = d.resize(cols, rows);
        }
    }

    pub fn filebrowser_support(&self, id: &str) -> Option<Value> {
        let s = self.get_session(id)?;
        let v = match s.connection_type.as_str() {
            "local" => json!({"canDownload": true, "canUpload": true, "mode": "sftp", "ret": 0, "scp": true, "sftp": true, "supported": true}),
            "ssh" => json!({"canDownload": true, "canUpload": true, "mode": "scp", "ret": 0, "scp": true, "sftp": false, "supported": true}),
            _ => json!({"canDownload": false, "canUpload": false, "mode": "", "ret": 0, "scp": false, "sftp": false, "supported": false}),
        };
        Some(v)
    }
}

// ---------------------------------------------------------------------------
// Local stats
// ---------------------------------------------------------------------------

fn read_meminfo() -> (i64, i64, i64, i64, i64, i64, i64) {
    let (mut total, mut free, mut avail, mut buffers, mut cached, mut swap_total, mut swap_free) = (0, 0, 0, 0, 0, 0, 0);
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return (total, free, avail, buffers, cached, swap_total, swap_free);
    };
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let Ok(v) = fields[1].parse::<i64>() else { continue };
        match fields[0].trim_end_matches(':') {
            "MemTotal" => total = v,
            "MemFree" => free = v,
            "MemAvailable" => avail = v,
            "Buffers" => buffers = v,
            "Cached" => cached = v,
            "SwapTotal" => swap_total = v,
            "SwapFree" => swap_free = v,
            _ => {}
        }
    }
    (total, free, avail, buffers, cached, swap_total, swap_free)
}

fn cpu_usage() -> f64 {
    let Ok(text) = std::fs::read_to_string("/proc/stat") else { return 0.0 };
    let first = text.lines().next().unwrap_or("");
    let fields: Vec<&str> = first.split_whitespace().collect();
    if fields.len() < 5 {
        return 0.0;
    }
    let vals: Vec<f64> = fields[1..].iter().map(|f| f.parse::<f64>().unwrap_or(0.0)).collect();
    let total: f64 = vals.iter().sum();
    if total <= 0.0 || vals.len() < 4 {
        return 0.0;
    }
    let mut idle = vals[3];
    if vals.len() > 4 {
        idle += vals[4];
    }
    let usage = (100.0 - idle * 100.0 / total).clamp(0.0, 100.0);
    (usage * 10.0).round() / 10.0
}

fn local_stats() -> Value {
    let (total_kb, free_kb, avail_kb, buffers_kb, cached_kb, swap_total_kb, swap_free_kb) = read_meminfo();
    let mem_total = total_kb * 1024;
    let mem_free = free_kb * 1024;
    let mem_used = if avail_kb > 0 {
        ((total_kb - avail_kb) * 1024).max(0)
    } else {
        (total_kb - free_kb - buffers_kb - cached_kb).max(0) * 1024
    };
    let mem_usage = if mem_total > 0 { mem_used as f64 / mem_total as f64 * 100.0 } else { 0.0 };
    let swap_total = swap_total_kb * 1024;
    let swap_used = ((swap_total_kb - swap_free_kb) * 1024).max(0);
    let (mut disk_total, mut disk_used, mut disk_usage) = (0i64, 0i64, 0.0f64);
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        let path = b"/\0";
        if libc::statvfs(path.as_ptr() as *const libc::c_char, &mut st) == 0 {
            disk_total = (st.f_blocks as i64).saturating_mul(st.f_bsize as i64);
            disk_used = (st.f_blocks.saturating_sub(st.f_bfree) as i64).saturating_mul(st.f_bsize as i64);
            if disk_total > 0 {
                disk_usage = disk_used as f64 / disk_total as f64 * 100.0;
            }
        }
    }
    let load = std::fs::read_to_string("/proc/loadavg")
        .map(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
        .unwrap_or_default();
    json!({
        "cpuUsage": cpu_usage(),
        "memTotal": mem_total,
        "memUsed": mem_used,
        "memFree": mem_free,
        "memUsage": mem_usage,
        "swapTotal": swap_total,
        "swapUsed": swap_used,
        "diskTotal": disk_total,
        "diskUsed": disk_used,
        "diskUsage": disk_usage,
        "uptime": "",
        "loadAverage": load
    })
}

pub fn go_error(op: &str, path: &str, e: &std::io::Error) -> String {
    format!("{op} {path}: {}", go_io_msg(e))
}
