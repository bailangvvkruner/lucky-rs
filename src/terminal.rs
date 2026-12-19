use crate::config::ConfigManager;
use crate::logs::LogStore;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, Mutex};
use tracing::{debug, info, warn};

pub struct TerminalManager {
    pub config: Arc<ConfigManager>,
    pub logs: Arc<LogStore>,
    pub sessions: Mutex<HashMap<String, Arc<TerminalSession>>>,
}

pub struct TerminalSession {
    pub id: String,
    pub connection_key: String,
    pub connection_type: String,
    pub title: String,
    pub created_at: u64,
    pub output_tx: broadcast::Sender<Vec<u8>>,
    pub input_tx: mpsc::UnboundedSender<TerminalInput>,
    pub stop_tx: broadcast::Sender<()>,
    pub pty: Arc<std::sync::Mutex<Box<dyn MasterPty + Send>>>,
}

pub enum TerminalInput {
    Data(Vec<u8>),
    Resize(u16, u16),
    Close,
}

impl TerminalManager {
    pub fn new(config: Arc<ConfigManager>, logs: Arc<LogStore>) -> Arc<Self> {
        Arc::new(Self { config, logs, sessions: Mutex::new(HashMap::new()) })
    }

    pub async fn create_session(&self, connection_key: &str) -> Result<Arc<TerminalSession>, String> {
        let cfg = self.config.snapshot();
        let conn = cfg
            .value
            .pointer("/webterminal/connections")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.iter().find(|c| c.get("Key").and_then(|v| v.as_str()) == Some(connection_key)))
            .cloned();
        let (conn_type, shell, cwd) = match conn {
            Some(c) => {
                let t = c.get("Type").and_then(|v| v.as_str()).unwrap_or("local").to_string();
                let shell = c.get("Shell").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let cwd = c.get("WorkingDir").and_then(|v| v.as_str()).unwrap_or("").to_string();
                (t, shell, cwd)
            }
            None => ("local".to_string(), String::new(), String::new()),
        };
        if conn_type == "ssh" || conn_type == "telnet" {
            return Err(format!("{conn_type} terminal is not supported in this build; use local shell"));
        }
        let shell = if shell.is_empty() {
            if std::path::Path::new("/bin/bash").exists() { "/bin/bash".into() } else { "/bin/sh".into() }
        } else {
            shell
        };
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize { rows: 30, cols: 120, pixel_width: 0, pixel_height: 0 })
            .map_err(|e| e.to_string())?;
        let mut cmd = CommandBuilder::new(&shell);
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        if !cwd.is_empty() {
            cmd.cwd(&cwd);
        }
        let mut child = pair.slave.spawn_command(cmd).map_err(|e| e.to_string())?;
        drop(pair.slave);
        let mut reader = pair.master.try_clone_reader().map_err(|e| e.to_string())?;
        let mut writer = pair.master.take_writer().map_err(|e| e.to_string())?;
        let id = crate::util::random_key(24);
        let (output_tx, _) = broadcast::channel::<Vec<u8>>(1024);
        let (input_tx, mut input_rx) = mpsc::unbounded_channel::<TerminalInput>();
        let (stop_tx, _) = broadcast::channel::<()>(8);
        let pty = Arc::new(std::sync::Mutex::new(pair.master));

        // reader thread
        let out_tx = output_tx.clone();
        let stop_tx_reader = stop_tx.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if out_tx.send(buf[..n].to_vec()).is_err() {
                            // no subscriber currently; still keep draining until session ends
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = stop_tx_reader.send(());
        });

        // input/writer thread
        let pty_writer = pty.clone();
        std::thread::spawn(move || {
            while let Some(msg) = input_rx.blocking_recv() {
                match msg {
                    TerminalInput::Data(data) => {
                        if writer.write_all(&data).is_err() {
                            break;
                        }
                        let _ = writer.flush();
                    }
                    TerminalInput::Resize(cols, rows) => {
                        if let Ok(guard) = pty_writer.lock() {
                            let _ = guard.resize(PtySize { rows: rows.max(1), cols: cols.max(1), pixel_width: 0, pixel_height: 0 });
                        }
                    }
                    TerminalInput::Close => break,
                }
            }
            let _ = child.kill();
        });

        let session = Arc::new(TerminalSession {
            id: id.clone(),
            connection_key: connection_key.to_string(),
            connection_type: conn_type.clone(),
            title: format!("{conn_type} session"),
            created_at: crate::util::now_unix(),
            output_tx,
            input_tx,
            stop_tx,
            pty,
        });
        self.sessions.lock().await.insert(id.clone(), session.clone());
        self.logs.info("webterminal", format!("terminal session {id} started ({conn_type}, {shell})"));
        Ok(session)
    }

    pub async fn list_sessions(&self) -> Vec<Value> {
        let mut list = Vec::new();
        let map = self.sessions.lock().await;
        for (id, s) in map.iter() {
            list.push(json!({
                "id": id,
                "idShort": id.chars().take(8).collect::<String>(),
                "connectionKey": s.connection_key,
                "connectionType": s.connection_type,
                "title": s.title,
                "createdAt": s.created_at,
                "subscribers": s.output_tx.receiver_count(),
                "running": true,
            }));
        }
        list
    }

    pub async fn close_session(&self, id: &str) -> bool {
        let map = self.sessions.lock().await;
        if let Some(s) = map.get(id) {
            let _ = s.input_tx.send(TerminalInput::Close);
            let _ = s.stop_tx.send(());
            true
        } else {
            false
        }
    }
}

pub async fn ws_connect(
    ws: WebSocketUpgrade,
    State(mgr): State<Arc<TerminalManager>>,
    Path(key): Path<String>,
) -> Response {
    let mgr2 = mgr.clone();
    let key2 = key.clone();
    let session = match mgr.create_session(&key2).await {
        Ok(s) => s,
        Err(e) => return (StatusCode::BAD_REQUEST, json!({"ret": 1, "msg": e}).to_string()).into_response(),
    };
    let mgr3 = mgr.clone();
    ws.on_upgrade(move |socket| terminal_ws(socket, session, mgr3, key, false))
}

pub async fn ws_attach(
    ws: WebSocketUpgrade,
    State(mgr): State<Arc<TerminalManager>>,
    Path(id): Path<String>,
) -> Response {
    let session = mgr.sessions.lock().await.get(&id).cloned();
    let Some(session) = session else {
        return (StatusCode::NOT_FOUND, json!({"ret": 1, "msg": "session not found"}).to_string()).into_response();
    };
    let mgr2 = mgr.clone();
    ws.on_upgrade(move |socket| terminal_ws(socket, session, mgr2, id, true))
}

fn pty_from_session(session: &TerminalSession) -> Arc<std::sync::Mutex<Box<dyn MasterPty + Send>>> {
    session.pty.clone()
}

async fn terminal_ws(socket: WebSocket, session: Arc<TerminalSession>, mgr: Arc<TerminalManager>, key: String, attached: bool) {
    let (mut sink, mut stream) = socket.split();
    let _ = sink
        .send(Message::Text(
            if attached {
                json!({"type":"attached","sessionId": session.id}).to_string()
            } else {
                json!({"type":"connected","sessionId": session.id}).to_string()
            }
            .into(),
        ))
        .await;
    let mut out_rx = session.output_tx.subscribe();
    let input_tx = session.input_tx.clone();
    let session_id = session.id.clone();
    let stop_tx = session.stop_tx.clone();
    let _pty = pty_from_session(&session);
    let send_task = tokio::spawn(async move {
        let mut stop_rx = stop_tx.subscribe();
        loop {
            tokio::select! {
                _ = stop_rx.recv() => {
                    let _ = sink.send(Message::Text(json!({"type":"exit"}).to_string().into())).await;
                    break;
                }
                res = out_rx.recv() => {
                    match res {
                        Ok(data) => {
                            if sink.send(Message::Binary(data.into())).await.is_err() { break; }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(30)) => {
                    if sink.send(Message::Ping(Vec::new().into())).await.is_err() { break; }
                }
            }
        }
    });
    loop {
        match stream.next().await {
            Some(Ok(Message::Text(text))) => {
                let s = text.as_str();
                if s.starts_with('{') {
                    if let Ok(v) = serde_json::from_str::<Value>(s) {
                        if v.get("type").and_then(|x| x.as_str()) == Some("resize") {
                            let cols = v.get("cols").and_then(|x| x.as_u64()).unwrap_or(120) as u16;
                            let rows = v.get("rows").and_then(|x| x.as_u64()).unwrap_or(30) as u16;
                            let _ = input_tx.send(TerminalInput::Resize(cols, rows));
                            continue;
                        }
                        if v.get("type").and_then(|x| x.as_str()) == Some("close") {
                            let _ = input_tx.send(TerminalInput::Close);
                            break;
                        }
                    }
                }
                let _ = input_tx.send(TerminalInput::Data(s.as_bytes().to_vec()));
            }
            Some(Ok(Message::Binary(data))) => {
                let _ = input_tx.send(TerminalInput::Data(data.to_vec()));
            }
            Some(Ok(Message::Close(_))) | None => break,
            Some(Ok(_)) => {}
            Some(Err(e)) => {
                debug!("terminal ws error: {e}");
                break;
            }
        }
    }
    let _ = input_tx.send(TerminalInput::Close);
    send_task.abort();
    if !attached {
        mgr.sessions.lock().await.remove(&session_id);
    }
    info!("terminal websocket closed: {key}");
}
