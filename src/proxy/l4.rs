use crate::config::{ConfigManager, RootConfig};
use crate::logs::LogStore;
use crate::proxy::bind_tcp_listener;
use crate::util::{json_str, parse_bool, random_key};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tracing::{debug, info, warn};

#[derive(Clone, Debug)]
pub struct ForwardRule {
    pub key: String,
    pub name: String,
    pub listen_ip: String,
    pub listen_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub protocols: Vec<String>,
    pub enable: bool,
}

impl ForwardRule {
    pub fn from_value(v: &Value) -> Self {
        let key = v.get("Key").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(|| random_key(16));
        let name = v.get("Name").and_then(|x| x.as_str()).or_else(|| v.get("Remark").and_then(|x| x.as_str())).unwrap_or("").to_string();
        let listen_ip = ["ListenIP", "LocalIP", "ListenAddr", "BindIP"]
            .iter()
            .find_map(|k| v.get(*k).and_then(|x| x.as_str()))
            .unwrap_or("")
            .to_string();
        let listen_port = ["ListenPort", "LocalPort", "Port"]
            .iter()
            .find_map(|k| v.get(*k).and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok()))))
            .unwrap_or(0) as u16;
        let mut target_host = ["TargetIP", "RemoteIP", "DestIP", "TargetHost", "RemoteHost", "TargetAddr", "RemoteAddr"]
            .iter()
            .find_map(|k| v.get(*k).and_then(|x| x.as_str()))
            .unwrap_or("")
            .to_string();
        let mut target_port = ["TargetPort", "RemotePort", "DestPort"]
            .iter()
            .find_map(|k| v.get(*k).and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok()))))
            .unwrap_or(0) as u16;
        if target_port == 0 && target_host.contains(':') {
            if let Ok(addr) = target_host.parse::<SocketAddr>() {
                target_host = addr.ip().to_string();
                target_port = addr.port();
            }
        }
        let proto_raw = ["Network", "Protocol", "ProxyType", "Type"]
            .iter()
            .find_map(|k| v.get(*k).and_then(|x| x.as_str()))
            .unwrap_or("tcp");
        let proto_lower = proto_raw.to_lowercase();
        let protocols: Vec<String> = if proto_lower.contains("both") || proto_lower.contains("all") || proto_lower.contains("+") {
            vec!["tcp".into(), "udp".into()]
        } else if proto_lower.contains("udp") && proto_lower.contains("tcp") {
            vec!["tcp".into(), "udp".into()]
        } else if proto_lower.contains("udp") {
            vec!["udp".into()]
        } else {
            vec!["tcp".into()]
        };
        Self {
            key,
            name,
            listen_ip,
            listen_port,
            target_host,
            target_port,
            protocols,
            enable: parse_bool(v.get("Enable"), true),
        }
    }

    fn sig(&self, proto: &str) -> String {
        format!("{}|{}|{}|{}|{}", proto, self.listen_ip, self.listen_port, self.target_host, self.target_port)
    }
}

struct Active {
    sig: String,
    shutdown: watch::Sender<bool>,
}

pub struct PortForwardManager {
    config: Arc<ConfigManager>,
    logs: Arc<LogStore>,
    active: Mutex<HashMap<String, Active>>,
    pub last_error: Mutex<HashMap<String, String>>,
}

impl PortForwardManager {
    pub fn new(config: Arc<ConfigManager>, logs: Arc<LogStore>) -> Arc<Self> {
        let mgr = Arc::new(Self {
            config,
            logs,
            active: Mutex::new(HashMap::new()),
            last_error: Mutex::new(HashMap::new()),
        });
        let this = Arc::clone(&mgr);
        let cm = mgr.config.clone();
        tokio::spawn(async move {
            let _ = this.reload(&cm.snapshot()).await;
            let mut rx = cm.changed_tx.subscribe();
            while rx.recv().await.is_ok() {
                let snap = cm.snapshot();
                let _ = this.reload(&snap).await;
            }
        });
        mgr
    }

    pub async fn reload(&self, cfg: &RootConfig) -> anyhow::Result<()> {
        let section = cfg.section_ref("portforward");
        let module_enable = section.pointer("/configure/Enable").and_then(|v| v.as_bool()).unwrap_or(true);
        let list = section.get("list").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let mut desired: Vec<(String, ForwardRule, String)> = Vec::new();
        if module_enable {
            for v in list {
                let r = ForwardRule::from_value(&v);
                if !r.enable || r.listen_port == 0 || r.target_port == 0 || r.target_host.is_empty() {
                    continue;
                }
                for proto in &r.protocols {
                    let id = format!("{}:{}", r.key, proto);
                    let sig = r.sig(proto);
                    desired.push((id, r.clone(), sig));
                }
            }
        }
        let desired_ids: std::collections::HashSet<String> = desired.iter().map(|(id, _, _)| id.clone()).collect();
        {
            let mut active = self.active.lock();
            let keys: Vec<String> = active.keys().cloned().collect();
            for k in keys {
                if !desired_ids.contains(&k) {
                    if let Some(a) = active.remove(&k) {
                        let _ = a.shutdown.send(true);
                    }
                }
            }
        }
        for (id, rule, sig) in desired {
            let already = {
                let active = self.active.lock();
                active.get(&id).map(|a| a.sig == sig).unwrap_or(false)
            };
            if already {
                continue;
            }
            {
                let mut active = self.active.lock();
                if let Some(old) = active.remove(&id) {
                    let _ = old.shutdown.send(true);
                }
            }
            let is_udp = id.ends_with(":udp");
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let ok = if is_udp {
                self.spawn_udp(&rule).await
            } else {
                self.spawn_tcp(&rule, shutdown_rx.clone())
            };
            if ok {
                self.active.lock().insert(id.clone(), Active { sig, shutdown: shutdown_tx });
                self.last_error.lock().remove(&id);
                info!("portforward {} ready {}:{} -> {}:{}", rule.name, rule.listen_ip, rule.listen_port, rule.target_host, rule.target_port);
                self.logs.info("portforward", format!("forward {}:{} -> {}:{} started", rule.listen_ip, rule.listen_port, rule.target_host, rule.target_port));
            } else {
                let msg = format!("portforward bind {}:{} failed", rule.listen_ip, rule.listen_port);
                self.last_error.lock().insert(id, msg.clone());
                self.logs.error("portforward", msg);
            }
        }
        Ok(())
    }

    fn spawn_tcp(&self, rule: &ForwardRule, mut shutdown: watch::Receiver<bool>) -> bool {
        let std_listener = match bind_tcp_listener("tcp", &rule.listen_ip, rule.listen_port) {
            Ok(l) => l,
            Err(e) => {
                warn!("portforward tcp bind error {}:{}: {e}", rule.listen_ip, rule.listen_port);
                return false;
            }
        };
        let listener = match TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(_) => return false,
        };
        let target_host = rule.target_host.clone();
        let target_port = rule.target_port;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.changed() => { if *shutdown.borrow() { break; } }
                    res = listener.accept() => {
                        let Ok((client, _peer)) = res else { continue };
                        let _ = client.set_nodelay(true);
                        let host = target_host.clone();
                        tokio::spawn(async move {
                            let target = format!("{}:{}", host, target_port);
                            match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&target)).await {
                                Ok(Ok(mut upstream)) => {
                                    let _ = upstream.set_nodelay(true);
                                    let mut client = client;
                                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                                }
                                _ => {
                                    debug!("portforward connect target {target} failed");
                                }
                            }
                        });
                    }
                }
            }
        });
        true
    }

    async fn spawn_udp(&self, rule: &ForwardRule) -> bool {
        let is_v6 = rule.listen_ip.contains(':');
        let ip: IpAddr = if rule.listen_ip.is_empty() {
            if is_v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) }
        } else {
            rule.listen_ip.parse().unwrap_or(if is_v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) })
        };
        let bind = SocketAddr::new(ip, rule.listen_port);
        let socket = match UdpSocket::bind(bind).await {
            Ok(s) => Arc::new(s),
            Err(_) => return false,
        };
        let target_host = rule.target_host.clone();
        let target_port = rule.target_port;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else { continue };
                let data = buf[..n].to_vec();
                let host = target_host.clone();
                let sock = socket.clone();
                tokio::spawn(async move {
                    let Ok(mut targets) = tokio::net::lookup_host(format!("{host}:{target_port}")).await else { return };
                    let Some(target) = targets.next() else { return };
                    let Ok(up) = UdpSocket::bind("0.0.0.0:0").await else { return };
                    if up.connect(target).await.is_err() { return; }
                    let _ = up.send(&data).await;
                    let mut rb = vec![0u8; 65535];
                    if let Ok(Ok(m)) = tokio::time::timeout(Duration::from_secs(10), up.recv(&mut rb)).await {
                        let _ = sock.send_to(&rb[..m], peer).await;
                    }
                });
            }
        });
        true
    }

    pub fn status(&self) -> Value {
        let active: Vec<String> = self.active.lock().keys().cloned().collect();
        json!({"active": active, "errors": self.last_error.lock().clone()})
    }
}

// ---------------- UDP / STUN helper -----------------
const STUN_MAGIC: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

#[derive(Clone)]
struct ActiveStun {
    sig: String,
    shutdown: watch::Sender<bool>,
}

pub struct StunRuntime {
    config: Arc<ConfigManager>,
    logs: Arc<LogStore>,
    active: Mutex<HashMap<String, ActiveStun>>,
    pub results: Arc<Mutex<HashMap<String, Value>>>,
}

fn stun_binding_response(peer: SocketAddr, txid: &[u8]) -> Vec<u8> {
    let (family, ip_bytes): (u8, Vec<u8>) = match peer.ip() {
        IpAddr::V4(v4) => (1, v4.octets().to_vec()),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => (1, v4.octets().to_vec()),
            None => (2, v6.octets().to_vec()),
        },
    };
    let attr_len: u16 = if family == 1 { 8 } else { 20 };
    let mut resp = Vec::with_capacity(20 + 4 + attr_len as usize);
    resp.extend_from_slice(&0x0101u16.to_be_bytes());
    resp.extend_from_slice(&attr_len.to_be_bytes());
    resp.extend_from_slice(&STUN_MAGIC);
    resp.extend_from_slice(txid);
    resp.extend_from_slice(&0x0020u16.to_be_bytes());
    resp.extend_from_slice(&attr_len.to_be_bytes());
    resp.push(0);
    resp.push(family);
    resp.extend_from_slice(&(peer.port() ^ 0x2112).to_be_bytes());
    let mut mask = [0u8; 16];
    mask[..4].copy_from_slice(&STUN_MAGIC);
    if txid.len() >= 12 {
        mask[4..16].copy_from_slice(&txid[..12]);
    }
    for (i, b) in ip_bytes.iter().enumerate() {
        resp.push(b ^ mask[i]);
    }
    resp
}

fn stun_parse_mapped(msg: &[u8]) -> Option<(String, u16)> {
    if msg.len() < 20 {
        return None;
    }
    let total = u16::from_be_bytes([msg[2], msg[3]]) as usize + 20;
    let end = total.min(msg.len());
    let mut pos = 20usize;
    while pos + 4 <= end {
        let atype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let alen = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]) as usize;
        let vstart = pos + 4;
        let vend = vstart.saturating_add(alen);
        if vend > end {
            break;
        }
        if (atype == 0x0020 || atype == 0x0001) && alen >= 8 {
            let val = &msg[vstart..vend];
            let family = val[1];
            let raw_port = u16::from_be_bytes([val[2], val[3]]);
            let port = if atype == 0x0020 { raw_port ^ 0x2112 } else { raw_port };
            if family == 1 && alen >= 8 {
                let mut ip = [val[4], val[5], val[6], val[7]];
                if atype == 0x0020 {
                    for i in 0..4 { ip[i] ^= STUN_MAGIC[i]; }
                }
                return Some((IpAddr::V4(Ipv4Addr::from(ip)).to_string(), port));
            }
            if family == 2 && alen >= 20 {
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&val[4..20]);
                if atype == 0x0020 {
                    let mut mask = [0u8; 16];
                    mask[..4].copy_from_slice(&STUN_MAGIC);
                    if msg.len() >= 20 {
                        mask[4..16].copy_from_slice(&msg[8..20]);
                    }
                    for i in 0..16 { ip[i] ^= mask[i]; }
                }
                return Some((IpAddr::V6(std::net::Ipv6Addr::from(ip)).to_string(), port));
            }
        }
        pos = vstart + ((alen + 3) & !3);
    }
    None
}

async fn stun_probe_servers(socket: Arc<UdpSocket>, servers: Arc<Vec<String>>, pending: Arc<Mutex<HashMap<[u8; 12], String>>>) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    for (i, server) in servers.iter().enumerate() {
        let server = server.trim();
        if server.is_empty() {
            continue;
        }
        let target = match tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host(server)).await {
            Ok(Ok(addrs)) => addrs.into_iter().next(),
            _ => None,
        };
        let Some(target) = target else { continue };
        let mut txid = [0u8; 12];
        txid[0..8].copy_from_slice(&nanos.wrapping_add(i as u64).to_be_bytes());
        txid[8..12].copy_from_slice(&(i as u32).to_be_bytes());
        pending.lock().insert(txid, server.to_string());
        let mut req = Vec::with_capacity(20);
        req.extend_from_slice(&0x0001u16.to_be_bytes());
        req.extend_from_slice(&0u16.to_be_bytes());
        req.extend_from_slice(&STUN_MAGIC);
        req.extend_from_slice(&txid);
        let _ = socket.send_to(&req, target).await;
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
}

impl StunRuntime {
    pub fn new(config: Arc<ConfigManager>, logs: Arc<LogStore>) -> Arc<Self> {
        let mgr = Arc::new(Self {
            config,
            logs,
            active: Mutex::new(HashMap::new()),
            results: Arc::new(Mutex::new(HashMap::new())),
        });
        let this = Arc::clone(&mgr);
        let cm = mgr.config.clone();
        tokio::spawn(async move {
            let _ = this.reload(&cm.snapshot()).await;
            let mut rx = cm.changed_tx.subscribe();
            while rx.recv().await.is_ok() {
                let snap = cm.snapshot();
                let _ = this.reload(&snap).await;
            }
        });
        mgr
    }

    pub async fn reload(&self, cfg: &RootConfig) -> anyhow::Result<()> {
        let section = cfg.section_ref("stun");
        let enable = section.pointer("/configure/EnableModule").and_then(|v| v.as_bool()).unwrap_or(true);
        let global_servers: Vec<String> = section
            .pointer("/configure/GlobalStunServerList")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_else(|| vec!["stun.l.google.com:19302".to_string(), "stun.cloudflare.com:3478".to_string()]);
        let list = section.get("list").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let mut desired: Vec<(String, ForwardRule, String)> = Vec::new();
        if enable {
            for v in list {
                let r = ForwardRule::from_value(&v);
                if r.enable && r.listen_port > 0 {
                    let servers = if let Some(arr) = v.get("StunServerList").and_then(|x| x.as_array()) {
                        let list: Vec<String> = arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).filter(|s| !s.trim().is_empty()).collect();
                        if list.is_empty() { global_servers.clone() } else { list }
                    } else {
                        global_servers.clone()
                    };
                    let sig = format!("{}|{}|{}|{}|{}", r.listen_ip, r.listen_port, r.target_host, r.target_port, servers.join(","));
                    desired.push((r.key.clone(), r, sig));
                }
            }
        }
        let ids: std::collections::HashSet<String> = desired.iter().map(|(k, _, _)| k.clone()).collect();
        {
            let mut active = self.active.lock();
            let keys: Vec<String> = active.keys().cloned().collect();
            for k in keys {
                let keep = desired.iter().find(|(dk, _, _)| *dk == k).map(|(_, _, sig)| active.get(&k).map(|a| a.sig == *sig).unwrap_or(false)).unwrap_or(false);
                if !keep {
                    if let Some(a) = active.remove(&k) {
                        let _ = a.shutdown.send(true);
                    }
                }
            }
        }
        for (key, rule, sig) in desired {
            if self.active.lock().contains_key(&key) {
                continue;
            }
            let is_v6 = rule.listen_ip.contains(':');
            let ip: IpAddr = if rule.listen_ip.is_empty() {
                if is_v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) }
            } else {
                rule.listen_ip.parse().unwrap_or(if is_v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) })
            };
            let bind = SocketAddr::new(ip, rule.listen_port);
            let socket = match UdpSocket::bind(bind).await {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    self.logs.error("stun", format!("STUN bind {bind} failed: {e}"));
                    continue;
                }
            };
            let servers: Vec<String> = {
                // recompute the rule-specific server list consistently with the signature above
                let list = section.get("list").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                let raw = list.iter().find(|v| v.get("Key").and_then(|x| x.as_str()).map(|k| k == key).unwrap_or(false)).cloned().unwrap_or_else(|| json!({}));
                if let Some(arr) = raw.get("StunServerList").and_then(|x| x.as_array()) {
                    let l: Vec<String> = arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).filter(|s| !s.trim().is_empty()).collect();
                    if l.is_empty() { global_servers.clone() } else { l }
                } else {
                    global_servers.clone()
                }
            };
            let servers = Arc::new(servers);
            let target: Option<SocketAddr> = if !rule.target_host.trim().is_empty() && rule.target_port > 0 {
                tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host((rule.target_host.as_str(), rule.target_port)))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .and_then(|mut it| it.next())
            } else {
                None
            };
            let target_socket = if target.is_some() {
                let bind_addr: SocketAddr = if is_v6 { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
                UdpSocket::bind(bind_addr).await.ok().map(Arc::new)
            } else {
                None
            };
            let (tx, rx) = watch::channel(false);
            self.active.lock().insert(key.clone(), ActiveStun { sig, shutdown: tx });
            let this_results = self.results.clone();
            let logs = self.logs.clone();
            let key2 = key.clone();
            let rule_name = if rule.name.is_empty() { key.clone() } else { rule.name.clone() };
            let socket2 = Arc::clone(&socket);
            let pending: Arc<Mutex<HashMap<[u8; 12], String>>> = Arc::new(Mutex::new(HashMap::new()));
            let pending2 = pending.clone();
            let servers2 = servers.clone();
            let mut rx_probe = rx.clone();
            let last_client: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
            let last_client_main = last_client.clone();
            let ts_for_main = target_socket.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(30));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut buf = vec![0u8; 65535];
                loop {
                    tokio::select! {
                        _ = rx_probe.changed() => { if *rx_probe.borrow() { break; } }
                        _ = ticker.tick() => {
                            if !servers2.is_empty() {
                                let sock = Arc::clone(&socket2);
                                let srv = Arc::clone(&servers2);
                                let pend = pending2.clone();
                                tokio::spawn(async move { stun_probe_servers(sock, srv, pend).await; });
                            }
                        }
                        res = socket2.recv_from(&mut buf) => {
                            let Ok((n, peer)) = res else { continue };
                            let req = &buf[..n];
                            if req.len() >= 20 && req[4..8] == STUN_MAGIC {
                                let mtype = u16::from_be_bytes([req[0], req[1]]);
                                if mtype == 0x0001 {
                                    let txid = req[8..20].to_vec();
                                    let resp = stun_binding_response(peer, &txid);
                                    let _ = socket2.send_to(&resp, peer).await;
                                    let mut map = this_results.lock();
                                    let entry = map.entry(key2.clone()).or_insert_with(|| json!({}));
                                    if let Some(o) = entry.as_object_mut() {
                                        if !o.contains_key("source") {
                                            o.insert("ip".into(), json!(peer.ip().to_string()));
                                            o.insert("port".into(), json!(peer.port()));
                                            o.insert("source".into(), json!("client"));
                                            o.insert("updated".into(), json!(chrono::Local::now().to_rfc3339()));
                                        }
                                    }
                                    continue;
                                }
                                if mtype == 0x0101 || mtype == 0x0111 {
                                    let mut txid = [0u8; 12];
                                    txid.copy_from_slice(&req[8..20]);
                                    if let Some(server) = pending.lock().remove(&txid) {
                                        if let Some((mapped_ip, mapped_port)) = stun_parse_mapped(req) {
                                            let entry = json!({"ip": mapped_ip, "port": mapped_port, "source": "stun", "server": server, "updated": chrono::Local::now().to_rfc3339()});
                                            this_results.lock().insert(key2.clone(), entry);
                                            logs.info("stun", format!("STUN rule {} public mapping {}:{} via {}", rule_name, mapped_ip, mapped_port, server));
                                        }
                                    }
                                    continue;
                                }
                            }
                            if let (Some(ts), Some(addr)) = (&ts_for_main, target) {
                                *last_client_main.lock() = Some(peer);
                                let _ = ts.send_to(req, addr).await;
                            }
                        }
                    }
                }
            });
            // Target-side receiver: forward replies from the target back to the most recent client.
            if let Some(ts) = target_socket {
                let socket_back = Arc::clone(&socket);
                let mut rx_target = rx.clone();
                tokio::spawn(async move {
                    let mut tbuf = vec![0u8; 65535];
                    loop {
                        tokio::select! {
                            _ = rx_target.changed() => { if *rx_target.borrow() { break; } }
                            res = ts.recv_from(&mut tbuf) => {
                                let Ok((n, _from)) = res else { continue };
                                let client = *last_client.lock();
                                if let Some(client) = client {
                                    let _ = socket_back.send_to(&tbuf[..n], client).await;
                                }
                            }
                        }
                    }
                });
            }
            self.logs.info("stun", format!("STUN relay listening {}:{} (rule {})", rule.listen_ip, rule.listen_port, key));
        }
        Ok(())
    }
}
