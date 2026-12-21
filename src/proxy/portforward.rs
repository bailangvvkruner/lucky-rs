use crate::logs::LogStore;
use crate::proxy::bind_tcp_listener;
use crate::ssl::{decode_lkcf, encode_lkcf};
use crate::util::random_key;
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;
use tracing::warn;

pub const EMPTY_GROUP_REVISION: &str = "3a906cc8eb5921f510b9cbb60d848ab046274beac45e04457aa6bcc96742e976";

pub fn now_slash() -> String {
    chrono::Local::now().format("%Y/%m/%d %H:%M:%S").to_string()
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub fn join_host_port(host: &str, port: impl std::fmt::Display) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub fn val_str(v: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(x) = v.get(*k) {
            if let Some(s) = x.as_str() {
                return s.to_string();
            }
            if x.is_number() {
                return x.to_string();
            }
        }
    }
    String::new()
}

pub fn val_int(v: &Value, keys: &[&str], def: i64) -> i64 {
    for k in keys {
        if let Some(x) = v.get(*k) {
            if let Some(n) = x.as_i64() {
                return n;
            }
            if let Some(n) = x.as_u64() {
                return n as i64;
            }
            if let Some(f) = x.as_f64() {
                return f as i64;
            }
            if let Some(s) = x.as_str() {
                if let Ok(n) = s.trim().parse::<i64>() {
                    return n;
                }
            }
        }
    }
    def
}

pub fn val_bool(v: &Value, keys: &[&str], def: bool) -> bool {
    for k in keys {
        if let Some(x) = v.get(*k) {
            if let Some(b) = x.as_bool() {
                return b;
            }
            if let Some(n) = x.as_i64() {
                return n != 0;
            }
            if let Some(s) = x.as_str() {
                return matches!(s.to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on");
            }
        }
    }
    def
}

pub fn str_array(v: &Value, keys: &[&str]) -> Vec<String> {
    for k in keys {
        if let Some(x) = v.get(*k) {
            if let Some(arr) = x.as_array() {
                return arr
                    .iter()
                    .filter_map(|e| e.as_str().map(|s| s.to_string()))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            if let Some(s) = x.as_str() {
                return s
                    .split('\n')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect();
            }
        }
    }
    Vec::new()
}

pub fn normalize_options(input: &Value, stun: bool) -> Value {
    let mut timeout = val_int(input, &["UDPSessionTimeout"], 0);
    let mut packet = val_int(input, &["UDPPacketSize"], 0);
    if stun {
        if packet <= 10 {
            packet = 1500;
        }
    } else {
        if timeout == 0 {
            timeout = 30;
        }
        if packet == 0 {
            packet = 1500;
        }
    }
    let mut mode = val_str(input, &["SecurityGroupAccessMode"]);
    if mode.is_empty() {
        mode = "disabled".into();
    }
    json!({
        "DisableSelfForwardingCheck": val_bool(input, &["DisableSelfForwardingCheck"], false),
        "SingleProxyMaxTCPConnections": val_int(input, &["SingleProxyMaxTCPConnections"], 0),
        "SingleProxyMaxUDPReadTargetDatagoroutineCount": val_int(input, &["SingleProxyMaxUDPReadTargetDatagoroutineCount"], 0),
        "UDPSessionTimeout": timeout,
        "TCPListenTLS": val_bool(input, &["TCPListenTLS"], false),
        "TCPRelayTLS": val_bool(input, &["TCPRelayTLS"], false),
        "TCPRelayTLSServerName": val_str(input, &["TCPRelayTLSServerName"]),
        "TCPRelayTLSInsecureSkipVerify": val_bool(input, &["TCPRelayTLSInsecureSkipVerify"], false),
        "TCPStreamEncryptionSource": val_bool(input, &["TCPStreamEncryptionSource"], false),
        "TCPStreamEncryptionAccept": val_bool(input, &["TCPStreamEncryptionAccept"], false),
        "TCPStreamEncryptionKey": val_str(input, &["TCPStreamEncryptionKey"]),
        "SinglePortSpeedLimit": val_bool(input, &["SinglePortSpeedLimit"], false),
        "SinglePortSendSpeedLimit": val_int(input, &["SinglePortSendSpeedLimit"], 0),
        "SinglePortReceSpeedLimit": val_int(input, &["SinglePortReceSpeedLimit"], 0),
        "RuleSpeedLimit": val_bool(input, &["RuleSpeedLimit"], false),
        "RuleSendSpeedLimit": val_int(input, &["RuleSendSpeedLimit"], 0),
        "RuleReceSpeedLimit": val_int(input, &["RuleReceSpeedLimit"], 0),
        "UDPPacketSize": packet,
        "UDPPacketSourceEncryption": val_bool(input, &["UDPPacketSourceEncryption"], false),
        "UDPPacketAcceptEncryption": val_bool(input, &["UDPPacketAcceptEncryption"], false),
        "UDPPacketEncryptionKey": val_str(input, &["UDPPacketEncryptionKey"]),
        "SecurityGroupAccessMode": mode
    })
}

#[derive(Clone, Debug)]
pub struct PfOptions {
    pub udp_timeout: i64,
    pub udp_packet_size: i64,
    pub max_tcp: i64,
    pub max_udp: i64,
    pub disable_self_check: bool,
}

pub fn options_parsed(v: &Value) -> PfOptions {
    PfOptions {
        udp_timeout: val_int(v, &["UDPSessionTimeout"], 0),
        udp_packet_size: val_int(v, &["UDPPacketSize"], 1500),
        max_tcp: val_int(v, &["SingleProxyMaxTCPConnections"], 0),
        max_udp: val_int(v, &["SingleProxyMaxUDPReadTargetDatagoroutineCount"], 0),
        disable_self_check: val_bool(v, &["DisableSelfForwardingCheck"], false),
    }
}

#[derive(Clone, Debug)]
pub struct PfRule {
    pub value: Value,
    pub key: String,
    pub name: String,
    pub enable: bool,
    pub forward_types: Vec<String>,
    pub listen_address: String,
    pub listen_ports: String,
    pub target_addresses: Vec<String>,
    pub target_ports: Vec<String>,
    pub options: PfOptions,
    pub log_level: i64,
    pub access_log_max: i64,
    pub state: String,
    pub runtime_status: String,
    pub runtime_reason: String,
    pub runtime_since: u64,
}

fn parse_target_ports(s: &str, targets: &[String], idx: usize) -> String {
    let tp: String = s.chars().filter(|c| *c != ' ').collect();
    if tp.is_empty() {
        return String::new();
    }
    let parts: Vec<&str> = tp.split(',').collect();
    if parts.len() == 1 {
        return parts[0].to_string();
    }
    if targets.len() > 1 && parts.len() == targets.len() {
        return parts[idx % parts.len()].to_string();
    }
    parts[0].to_string()
}

impl PfRule {
    pub fn from_value(v: &Value) -> Self {
        let mut value = v.clone();
        if !value.is_object() {
            value = json!({});
        }
        let key = val_str(&value, &["Key"]);
        let name = val_str(&value, &["Name"]);
        let enable = val_bool(&value, &["Enable"], false);
        let forward_types: Vec<String> = str_array(&value, &["ForwardTypes"])
            .into_iter()
            .map(|s| s.to_string())
            .collect();
        let listen_address = val_str(&value, &["ListenAddress"]);
        let listen_ports = val_str(&value, &["ListenPorts"]);
        let target_addresses = str_array(&value, &["TargetAddressList"]);
        let target_ports_raw = val_str(&value, &["TargetPorts"]);
        let target_ports: Vec<String> = target_ports_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let options_v = value.get("Options").cloned().unwrap_or_else(|| json!({}));
        let options = options_parsed(&options_v);
        let log_level = val_int(&value, &["LogLevel"], 0);
        let access_log_max = val_int(&value, &["AccessLogMaxNum"], 0);
        let state = val_str(&value, &["State"]);
        let runtime_status = val_str(&value, &["RuntimeStatus"]);
        let runtime_reason = val_str(&value, &["RuntimeReason"]);
        let runtime_since = val_int(&value, &["RuntimeSince"], 0).max(0) as u64;
        Self {
            value,
            key,
            name,
            enable,
            forward_types,
            listen_address,
            listen_ports,
            target_addresses,
            target_ports: if target_ports_raw.trim().is_empty() { Vec::new() } else { vec![target_ports_raw] },
            options,
            log_level,
            access_log_max,
            state,
            runtime_status,
            runtime_reason,
            runtime_since,
        }
    }

    fn target_label(&self, idx: usize) -> String {
        if self.target_addresses.is_empty() {
            return "[]:".into();
        }
        let ti = idx % self.target_addresses.len();
        let addr = &self.target_addresses[ti];
        let port = parse_target_ports(&self.target_ports.first().map(|s| s.as_str()).unwrap_or(""), &self.target_addresses, ti);
        format!("[{}]:{}", addr, port)
    }

    fn pick_target(&self, rr: usize) -> (String, String) {
        if self.target_addresses.is_empty() {
            return (String::new(), String::new());
        }
        let ti = rr % self.target_addresses.len();
        let raw = self.target_ports.first().map(|s| s.as_str()).unwrap_or("");
        let port = parse_target_ports(raw, &self.target_addresses, ti);
        (self.target_addresses[ti].clone(), port)
    }

    fn listen_addr_str(&self, port: u16) -> String {
        if self.listen_address.is_empty() {
            format!(":{port}")
        } else {
            join_host_port(&self.listen_address, port)
        }
    }

    fn update_state_in_value(value: &mut Value, state: &str, status: &str, reason: &str, since: u64) {
        if let Some(o) = value.as_object_mut() {
            o.insert("State".into(), json!(state));
            o.insert("RuntimeStatus".into(), json!(status));
            o.insert("RuntimeReason".into(), json!(reason));
            o.insert("RuntimeSince".into(), json!(since));
        }
    }
}

#[derive(Clone)]
struct PfRuntime {
    token: CancellationToken,
    tcp_conns: Arc<AtomicI64>,
    udp_conns: Arc<AtomicI64>,
    byte_in: Arc<AtomicI64>,
    byte_out: Arc<AtomicI64>,
    udp_drops: Arc<AtomicI64>,
}

struct PfInner {
    cfg: Value,
    rules: Vec<Value>,
    logs: HashMap<String, Vec<Value>>,
    runtimes: HashMap<String, PfRuntime>,
}

pub struct PortForwardManager {
    data_dir: PathBuf,
    path: PathBuf,
    pub logs: Arc<LogStore>,
    me: OnceLock<Weak<Self>>,
    inner: Mutex<PfInner>,
}

pub fn pf_default_config() -> Value {
    json!({
        "Enable": true,
        "PortForwardsLimit": 128,
        "TCPPortforwardMaxConnections": 1024,
        "UDPReadTargetDataMaxgoroutineCount": 1024,
        "Nolimit": false,
        "IPUploadRateLimitEnabled": false,
        "IPUploadRateLimit": 0,
        "IPDownloadRateLimitEnabled": false,
        "IPDownloadRateLimit": 0,
        "ConnectionUploadRateLimitEnabled": false,
        "ConnectionUploadRateLimit": 0,
        "ConnectionDownloadRateLimitEnabled": false,
        "ConnectionDownloadRateLimit": 0,
        "IPConnectionsLimit": false,
        "IPMaxConnections": 0,
        "ConfVer": 3
    })
}

pub fn pf_config_from_input(v: &Value) -> Value {
    json!({
        "Enable": val_bool(v, &["Enable"], false),
        "PortForwardsLimit": val_int(v, &["PortForwardsLimit"], 0),
        "TCPPortforwardMaxConnections": val_int(v, &["TCPPortforwardMaxConnections"], 0),
        "UDPReadTargetDataMaxgoroutineCount": val_int(v, &["UDPReadTargetDataMaxgoroutineCount"], 0),
        "Nolimit": val_bool(v, &["Nolimit"], false),
        "IPUploadRateLimitEnabled": val_bool(v, &["IPUploadRateLimitEnabled"], false),
        "IPUploadRateLimit": val_int(v, &["IPUploadRateLimit"], 0),
        "IPDownloadRateLimitEnabled": val_bool(v, &["IPDownloadRateLimitEnabled"], false),
        "IPDownloadRateLimit": val_int(v, &["IPDownloadRateLimit"], 0),
        "ConnectionUploadRateLimitEnabled": val_bool(v, &["ConnectionUploadRateLimitEnabled"], false),
        "ConnectionUploadRateLimit": val_int(v, &["ConnectionUploadRateLimit"], 0),
        "ConnectionDownloadRateLimitEnabled": val_bool(v, &["ConnectionDownloadRateLimitEnabled"], false),
        "ConnectionDownloadRateLimit": val_int(v, &["ConnectionDownloadRateLimit"], 0),
        "IPConnectionsLimit": val_bool(v, &["IPConnectionsLimit"], false),
        "IPMaxConnections": val_int(v, &["IPMaxConnections"], 0),
        "ConfVer": val_int(v, &["ConfVer"], 0)
    })
}

pub fn normalize_pf_rule(input: &Value, old: Option<&Value>) -> (Value, String) {
    let mut b = input.clone();
    if !b.is_object() {
        b = json!({});
    }
    let mut listen_address = val_str(&b, &["ListenAddress"]);
    if listen_address.is_empty() {
        listen_address = val_str(&b, &["ListenIP", "LocalIP", "ListenAddr", "BindIP"]);
    }
    let mut listen_ports = val_str(&b, &["ListenPorts"]);
    if listen_ports.is_empty() {
        let lp = val_int(&b, &["ListenPort", "LocalPort", "Port"], -1);
        if lp >= 0 {
            listen_ports = lp.to_string();
        }
    }
    let mut targets = str_array(&b, &["TargetAddressList"]);
    if targets.is_empty() {
        let t = val_str(&b, &["TargetIP", "RemoteIP", "DestIP", "TargetHost", "RemoteHost", "TargetAddr", "RemoteAddr"]);
        if !t.is_empty() {
            targets.push(t);
        }
    }
    let mut target_ports = val_str(&b, &["TargetPorts"]);
    if target_ports.is_empty() {
        let tp = val_int(&b, &["TargetPort", "RemotePort", "DestPort"], -1);
        if tp >= 0 {
            target_ports = tp.to_string();
        } else if let Some(first) = targets.first() {
            if let Ok(addr) = first.parse::<SocketAddr>() {
                target_ports = addr.port().to_string();
                let ip = addr.ip().to_string();
                targets = vec![ip];
            }
        }
    }
    let mut forward_types = str_array(&b, &["ForwardTypes"]);
    if forward_types.is_empty() {
        let raw = val_str(&b, &["Network", "Protocol", "ProxyType", "Type"]).to_ascii_lowercase();
        if !raw.is_empty() {
            if raw.contains("both") || raw.contains("all") || raw.contains('+') || (raw.contains("udp") && raw.contains("tcp")) {
                forward_types = vec!["tcp".into(), "udp".into()];
            } else if raw.contains("udp") {
                forward_types = vec!["udp".into()];
            } else {
                forward_types = vec!["tcp".into()];
            }
        }
    }
    let legacy_flat = b.get("Options").is_none()
        && (b.get("Network").is_some() || b.get("ListenIP").is_some() || b.get("TargetIP").is_some()
            || b.get("ListenPort").is_some() || b.get("TargetPort").is_some());
    let options_in = b.get("Options").cloned().unwrap_or_else(|| json!({}));
    let mut options = normalize_options(&options_in, false);
    if legacy_flat {
        if let Some(o) = options.as_object_mut() {
            if o.get("SingleProxyMaxTCPConnections").and_then(|v| v.as_i64()).unwrap_or(0) <= 0 {
                o.insert("SingleProxyMaxTCPConnections".into(), json!(1024));
            }
            if o.get("SingleProxyMaxUDPReadTargetDatagoroutineCount").and_then(|v| v.as_i64()).unwrap_or(0) <= 0 {
                o.insert("SingleProxyMaxUDPReadTargetDatagoroutineCount".into(), json!(1024));
            }
        }
    }
    let mut key = val_str(&b, &["Key"]);
    let mut group_key = val_str(&b, &["GroupKey"]);
    if group_key.is_empty() {
        group_key = "default".into();
    }
    if let Some(o) = old {
        let ok = val_str(o, &["Key"]);
        if !ok.is_empty() {
            key = ok;
        }
        let og = val_str(o, &["GroupKey"]);
        if !og.is_empty() {
            group_key = og;
        }
    }
    let forward_types_v = if forward_types.is_empty() {
        Value::Null
    } else {
        json!(forward_types)
    };
    let targets_v = if targets.is_empty() { Value::Null } else { json!(targets) };
    let out = json!({
        "GroupKey": group_key,
        "Key": key,
        "Name": val_str(&b, &["Name", "Remark"]),
        "ForwardTypes": forward_types_v,
        "Enable": val_bool(&b, &["Enable"], false),
        "ListenAddress": listen_address,
        "ListenPorts": listen_ports,
        "TargetAddressList": targets_v,
        "TargetPorts": target_ports,
        "Options": options,
        "DiaglogShowMode": val_str(&b, &["DiaglogShowMode"]),
        "OpenFirewallPorts": val_bool(&b, &["OpenFirewallPorts"], false),
        "LogLevel": val_int(&b, &["LogLevel"], 0),
        "AccessLogMaxNum": val_int(&b, &["AccessLogMaxNum"], 0),
        "WebListShowLastLogMaxCount": val_int(&b, &["WebListShowLastLogMaxCount"], 0),
        "State": "",
        "RuntimeStatus": "",
        "RuntimeReason": "",
        "RuntimeSince": 0
    });
    (out, key)
}

pub fn parse_ports(s: &str) -> Result<Vec<i64>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for raw in s.split(',') {
        let part = raw.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(idx) = part.find('-') {
            if idx > 0 {
                let a_s = &part[..idx];
                let b_s = &part[idx + 1..];
                let a = a_s.parse::<i64>().map_err(|_| format!("port format is wrong :strconv.Atoi: parsing \"{a_s}\": invalid syntax"))?;
                let b = b_s.parse::<i64>().map_err(|_| format!("port format is wrong :strconv.Atoi: parsing \"{b_s}\": invalid syntax"))?;
                if a < 0 || b > 65535 || a > b {
                    return Err(format!("port format is wrong :invalid range {part}"));
                }
                for p in a..=b {
                    out.push(p);
                }
                continue;
            }
        }
        let n = part.parse::<i64>().map_err(|_| format!("port format is wrong :strconv.Atoi: parsing \"{part}\": invalid syntax"))?;
        if n < 0 || n > 65535 {
            return Err(format!("port format is wrong :port out of range {n}"));
        }
        out.push(n);
    }
    Ok(out)
}

impl PortForwardManager {
    pub fn new(data_dir: PathBuf, logs: Arc<LogStore>) -> Arc<Self> {
        let path = data_dir.join("lucky_portforward.lkcf");
        let mut cfg = pf_default_config();
        let mut rules: Vec<Value> = Vec::new();
        if let Ok(bytes) = fs::read(&path) {
            if let Ok(plain) = decode_lkcf(&bytes) {
                if let Ok(v) = serde_json::from_slice::<Value>(&plain) {
                    if let Some(c) = v.get("PortForwardsConfigure") {
                        cfg = pf_config_from_input(c);
                        // preserve default if the stored object has all keys; pf_config_from_input already reads all
                    }
                    if let Some(arr) = v.get("PortForwardsRuleList").and_then(|x| x.as_array()) {
                        for r in arr {
                            let (mut nr, _) = normalize_pf_rule(r, None);
                            if let Some(o) = nr.as_object_mut() {
                                o.insert("Key".into(), json!(val_str(r, &["Key"])));
                            }
                            rules.push(nr);
                        }
                    }
                }
            }
        }
        let mgr = Arc::new(Self {
            data_dir: data_dir.clone(),
            path,
            logs,
            me: OnceLock::new(),
            inner: Mutex::new(PfInner {
                cfg,
                rules,
                logs: HashMap::new(),
                runtimes: HashMap::new(),
            }),
        });
        let _ = mgr.me.set(Arc::downgrade(&mgr));
        {
            let mut inner = mgr.inner.lock();
            let n = inner.rules.len();
            for i in 0..n {
                mgr.start_rule_locked(&mut inner, i);
            }
        }
        mgr
    }

    fn add_log_locked(inner: &mut PfInner, logs: &LogStore, key: &str, level: &str, decision: &str, content: &str) {
        let Some(rule_v) = inner.rules.iter().find(|r| val_str(r, &["Key"]) == key) else { return };
        let log_level = val_int(rule_v, &["LogLevel"], 0);
        if log_level <= 0 {
            return;
        }
        if level == "info" && log_level < 3 {
            return;
        }
        if level == "warn" && log_level < 2 {
            return;
        }
        let max = val_int(rule_v, &["AccessLogMaxNum"], 0).max(1) as usize;
        // restored-go defaults to 256 when AccessLogMaxNum<=0 but only reaches here when LogLevel>0
        let max = if val_int(rule_v, &["AccessLogMaxNum"], 0) <= 0 { 256 } else { max };
        let entry = json!({
            "LogContent": content,
            "LogTime": now_slash(),
            "ShowTime": false,
            "Level": level,
            "_decision": decision
        });
        let q = inner.logs.entry(key.to_string()).or_default();
        q.insert(0, entry);
        if q.len() > max {
            q.truncate(max);
        }
        match level {
            "warn" => logs.warn("portforward", content),
            "error" => logs.error("portforward", content),
            _ => logs.info("portforward", content),
        }
    }

    pub fn add_log(&self, key: &str, level: &str, decision: &str, content: &str) {
        let mut inner = self.inner.lock();
        Self::add_log_locked(&mut inner, &self.logs, key, level, decision, content);
    }

    fn save_locked(&self, inner: &PfInner) {
        let mut list = Vec::new();
        for r in &inner.rules {
            let mut c = r.clone();
            if let Some(o) = c.as_object_mut() {
                o.insert("State".into(), json!(""));
                o.insert("RuntimeStatus".into(), json!(""));
                o.insert("RuntimeReason".into(), json!(""));
                o.insert("RuntimeSince".into(), json!(0));
            }
            list.push(c);
        }
        let rule_list = if list.is_empty() { Value::Null } else { json!(list) };
        let wrap = json!({
            "PortForwardsRuleList": rule_list,
            "PortForwardsConfigure": inner.cfg,
            "securityConfig": {"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""}
        });
        let bytes = match serde_json::to_vec_pretty(&wrap) {
            Ok(mut b) => { b.push(b'\n'); b }
            Err(e) => { warn!("portforward serialize failed: {e}"); return; }
        };
        if let Err(e) = write_lkcf(&self.path, &bytes) {
            warn!("portforward save failed: {e}");
        }
    }

    fn stop_rule_locked(&self, inner: &mut PfInner, key: &str) {
        if let Some(rt) = inner.runtimes.remove(key) {
            rt.token.cancel();
        }
    }

    fn start_rule_locked(&self, inner: &mut PfInner, idx: usize) {
        let me = self.me.get().and_then(|w| w.upgrade()).expect("PortForwardManager arc");
        let rule_v = inner.rules[idx].clone();
        let rule = PfRule::from_value(&rule_v);
        let key = rule.key.clone();
        Self::stop_rule_locked(self, inner, &key);
        let module_enable = val_bool(&inner.cfg, &["Enable"], false);
        if !module_enable || !rule.enable {
            if let Some(o) = inner.rules[idx].as_object_mut() {
                o.insert("State".into(), json!(""));
                o.insert("RuntimeStatus".into(), json!("stopped"));
                o.insert("RuntimeReason".into(), json!(""));
                o.insert("RuntimeSince".into(), json!(0));
            }
            return;
        }
        // Validate forwarding types first.
        for ft in &rule.forward_types {
            if ft != "tcp" && ft != "udp" {
                let msg = format!("InitProxyList error:unsupport proxyType:{ft}");
                if let Some(o) = inner.rules[idx].as_object_mut() {
                    o.insert("State".into(), json!(msg));
                    o.insert("RuntimeStatus".into(), json!("failed"));
                    o.insert("RuntimeReason".into(), json!("configuration_invalid"));
                    o.insert("RuntimeSince".into(), json!(now_unix()));
                }
                return;
            }
        }
        let ports = match parse_ports(&rule.listen_ports) {
            Ok(p) => p,
            Err(e) => {
                let msg = format!("GetListenPorts err:{e}");
                if let Some(o) = inner.rules[idx].as_object_mut() {
                    o.insert("State".into(), json!(msg));
                    o.insert("RuntimeStatus".into(), json!("failed"));
                    o.insert("RuntimeReason".into(), json!("configuration_invalid"));
                    o.insert("RuntimeSince".into(), json!(now_unix()));
                }
                return;
            }
        };
        if rule.forward_types.is_empty() {
            if let Some(o) = inner.rules[idx].as_object_mut() {
                o.insert("State".into(), json!(""));
                o.insert("RuntimeStatus".into(), json!("running"));
                o.insert("RuntimeReason".into(), json!(""));
                o.insert("RuntimeSince".into(), json!(now_unix()));
            }
            return;
        }
        let token = CancellationToken::new();
        let rt = PfRuntime {
            token: token.clone(),
            tcp_conns: Arc::new(AtomicI64::new(0)),
            udp_conns: Arc::new(AtomicI64::new(0)),
            byte_in: Arc::new(AtomicI64::new(0)),
            byte_out: Arc::new(AtomicI64::new(0)),
            udp_drops: Arc::new(AtomicI64::new(0)),
        };
        let mut failed: Vec<String> = Vec::new();
        let mut spawned: Vec<(String, String)> = Vec::new();
        for ft in &rule.forward_types {
            for port in &ports {
                let port_u = (*port).clamp(0, 65535) as u16;
                let addr_str = rule.listen_addr_str(port_u);
                if ft == "tcp" {
                    match bind_tcp_listener("tcp", &rule.listen_address, port_u) {
                        Ok(std_l) => match TcpListener::from_std(std_l) {
                            Ok(listener) => {
                                spawned.push((ft.clone(), addr_str.clone()));
                                me.spawn_tcp(listener, rule.clone(), rt.clone(), addr_str.clone());
                            }
                            Err(_) => failed.push(format!("tcp:{port}")),
                        },
                        Err(_) => failed.push(format!("tcp:{port}")),
                    }
                } else {
                    let ip: IpAddr = if rule.listen_address.is_empty() {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    } else {
                        rule.listen_address.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                    };
                    let bind = SocketAddr::new(ip, port_u);
                    match std::net::UdpSocket::bind(bind) {
                        Ok(std_s) => {
                            let _ = std_s.set_nonblocking(true);
                            match UdpSocket::from_std(std_s) {
                                Ok(sock) => {
                                    spawned.push((ft.clone(), addr_str.clone()));
                                    me.spawn_udp(Arc::new(sock), rule.clone(), rt.clone(), addr_str.clone());
                                }
                                Err(_) => failed.push(format!("udp:{port}")),
                            }
                        }
                        Err(_) => failed.push(format!("udp:{port}")),
                    }
                }
            }
        }
        if !failed.is_empty() {
            token.cancel();
            let detail = failed.join(", ");
            let state = format!("以下{}个端口监听失败，请更换端口  [{}] ", failed.len(), detail);
            if let Some(o) = inner.rules[idx].as_object_mut() {
                o.insert("State".into(), json!(state));
                o.insert("RuntimeStatus".into(), json!("failed"));
                o.insert("RuntimeReason".into(), json!("listen_failed"));
                o.insert("RuntimeSince".into(), json!(now_unix()));
            }
            return;
        }
        for (ft, addr_str) in spawned {
            let content = format!("转发服务已启动：{}@{} ===> {}", ft, addr_str, rule.target_label(0));
            Self::add_log_locked(inner, &self.logs, &key, "info", "", &content);
        }
        inner.runtimes.insert(key.clone(), rt);
        if let Some(o) = inner.rules[idx].as_object_mut() {
            o.insert("State".into(), json!(""));
            o.insert("RuntimeStatus".into(), json!("running"));
            o.insert("RuntimeReason".into(), json!(""));
            o.insert("RuntimeSince".into(), json!(now_unix()));
        }
    }

    fn spawn_tcp(self: &Arc<Self>, listener: TcpListener, rule: PfRule, rt: PfRuntime, addr: String) {
        let mgr = Arc::clone(self);
        let token = rt.token.clone();
        tokio::spawn(async move {
            let mut rr: usize = 0;
            loop {
                tokio::select! {
                    biased;
                    _ = token.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((client, peer)) = res else { continue };
                        let idx = rr;
                        rr = rr.wrapping_add(1);
                        let _ = client.set_nodelay(true);
                        let mgr2 = Arc::clone(&mgr);
                        let rule2 = rule.clone();
                        let rt2 = rt.clone();
                        let addr2 = addr.clone();
                        let token2 = token.clone();
                        tokio::spawn(async move {
                            mgr2.handle_tcp_conn(rule2, rt2, client, peer, addr2, idx, token2).await;
                        });
                    }
                }
            }
        });
    }

    async fn handle_tcp_conn(
        self: Arc<Self>,
        rule: PfRule,
        rt: PfRuntime,
        mut client: TcpStream,
        peer: SocketAddr,
        addr: String,
        rr: usize,
        token: CancellationToken,
    ) {
        if token.is_cancelled() {
            return;
        }
        let max = rule.options.max_tcp;
        let cur = rt.tcp_conns.load(Ordering::SeqCst);
        if max <= 0 || cur >= max {
            self.add_log(
                &rule.key,
                "warn",
                "blocked",
                &format!("tcp@{addr} 已达到连接数限制：maximum number of single-port TCP connections exceeded [{max}]"),
            );
            let mut drain = [0u8; 4096];
            let _ = tokio::time::timeout(Duration::from_millis(20), tokio::io::AsyncReadExt::read(&mut client, &mut drain)).await;
            return;
        }
        rt.tcp_conns.fetch_add(1, Ordering::SeqCst);
        struct Guard(Arc<AtomicI64>);
        impl Drop for Guard {
            fn drop(&mut self) { self.0.fetch_sub(1, Ordering::SeqCst); }
        }
        let _guard = Guard(rt.tcp_conns.clone());
        let (target_addr, target_port) = rule.pick_target(rr);
        if target_addr.is_empty() || target_port.is_empty() {
            self.add_log(
                &rule.key,
                "warn",
                "blocked",
                &format!("tcp@{addr} 的客户端 {peer} 转发失败：目标地址未配置"),
            );
            return;
        }
        let dst = join_host_port(&target_addr, &target_port);
        let mut upstream = match tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(&dst)).await {
            Ok(Ok(mut u)) => {
                let _ = u.set_nodelay(true);
                u
            }
            Ok(Err(e)) => {
                self.add_log(
                    &rule.key,
                    "warn",
                    "blocked",
                    &format!("tcp@{addr} 的客户端 {peer} 连接目标 {dst} 失败：{e}"),
                );
                return;
            }
            Err(_) => {
                self.add_log(
                    &rule.key,
                    "warn",
                    "blocked",
                    &format!("tcp@{addr} 的客户端 {peer} 连接目标 {dst} 失败：i/o timeout"),
                );
                return;
            }
        };
        self.add_log(
            &rule.key,
            "info",
            "allowed",
            &format!("tcp@{addr} 的客户端 {peer} 连接到 {dst}"),
        );
        let (mut cr, mut cw) = tokio::io::split(client);
        let (mut ur, mut uw) = tokio::io::split(upstream);
        let rt_in = rt.clone();
        let rt_out = rt.clone();
        let tok2 = token.clone();
        let mut in_task = tokio::spawn(async move {
            let mut buf = [0u8; 32768];
            loop {
                tokio::select! {
                    _ = tok2.cancelled() => break,
                    r = cr.read(&mut buf) => {
                        match r {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if uw.write_all(&buf[..n]).await.is_err() { break; }
                                rt_in.byte_in.fetch_add(n as i64, Ordering::SeqCst);
                            }
                        }
                    }
                }
            }
            let _ = uw.shutdown().await;
        });
        let tok3 = token.clone();
        let mut out_task = tokio::spawn(async move {
            let mut buf = [0u8; 32768];
            loop {
                tokio::select! {
                    _ = tok3.cancelled() => break,
                    r = ur.read(&mut buf) => {
                        match r {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if cw.write_all(&buf[..n]).await.is_err() { break; }
                                rt_out.byte_out.fetch_add(n as i64, Ordering::SeqCst);
                            }
                        }
                    }
                }
            }
            let _ = cw.shutdown().await;
        });
        tokio::select! {
            _ = token.cancelled() => {
                in_task.abort();
                out_task.abort();
            }
            _ = &mut in_task => {
                out_task.abort();
            }
            _ = &mut out_task => {
                in_task.abort();
            }
        }
    }

    fn spawn_udp(self: &Arc<Self>, socket: Arc<UdpSocket>, rule: PfRule, rt: PfRuntime, addr: String) {
        let mgr = Arc::clone(self);
        let token = rt.token.clone();
        tokio::spawn(async move {
            struct Session {
                up: Arc<UdpSocket>,
                remote: SocketAddr,
            }
            let sessions: Arc<Mutex<HashMap<String, Arc<Session>>>> = Arc::new(Mutex::new(HashMap::new()));
            let mut buf = vec![0u8; 65535];
            let mut rr: usize = 0;
            loop {
                let (n, peer) = tokio::select! {
                    biased;
                    _ = token.cancelled() => break,
                    r = socket.recv_from(&mut buf) => match r { Ok(v) => v, Err(_) => continue },
                };
                let key = peer.to_string();
                let existing = sessions.lock().get(&key).cloned();
                let sess = if let Some(s) = existing {
                    Some(s)
                } else {
                    let max = rule.options.max_udp;
                    let cur = sessions.lock().len();
                    if max <= 0 || cur >= max as usize {
                        rt.udp_drops.fetch_add(1, Ordering::SeqCst);
                        mgr.add_log(
                            &rule.key,
                            "warn",
                            "blocked",
                            &format!("udp@{addr} 已达到会话限制：maximum number of single-port UDP sessions exceeded [{max}]"),
                        );
                        continue;
                    }
                    let (target_addr, target_port) = rule.pick_target(rr);
                    rr = rr.wrapping_add(1);
                    if target_addr.is_empty() || target_port.is_empty() {
                        mgr.add_log(
                            &rule.key,
                            "warn",
                            "blocked",
                            &format!("udp@{addr} 的客户端 {key} 转发失败：目标地址未配置"),
                        );
                        continue;
                    }
                    let dst = join_host_port(&target_addr, &target_port);
                    let target_sa = match tokio::net::lookup_host(&dst).await {
                        Ok(mut it) => match it.next() { Some(a) => a, None => continue },
                        Err(_) => continue,
                    };
                    let bind_addr: SocketAddr = if target_sa.is_ipv6() {
                        "[::]:0".parse().unwrap()
                    } else {
                        "0.0.0.0:0".parse().unwrap()
                    };
                    let up = match UdpSocket::bind(bind_addr).await {
                        Ok(u) => Arc::new(u),
                        Err(_) => continue,
                    };
                    if up.connect(target_sa).await.is_err() {
                        continue;
                    }
                    let s = Arc::new(Session { up: up.clone(), remote: peer });
                    sessions.lock().insert(key.clone(), s.clone());
                    rt.udp_conns.fetch_add(1, Ordering::SeqCst);
                    mgr.add_log(
                        &rule.key,
                        "info",
                        "allowed",
                        &format!("udp@{addr} 的客户端 {key} 连接到 [{}]:{}", target_addr, target_port),
                    );
                    // session reader
                    let sess_reader = s.clone();
                    let sessions_reader = sessions.clone();
                    let socket_send = socket.clone();
                    let token_r = token.clone();
                    let rt_r = rt.clone();
                    let key_r = key.clone();
                    let timeout_s = if rule.options.udp_timeout > 0 { rule.options.udp_timeout as u64 } else { 30 };
                    tokio::spawn(async move {
                        let mut rb = vec![0u8; 65535];
                        loop {
                            let wait = Duration::from_secs(timeout_s);
                            let res = tokio::select! {
                                _ = token_r.cancelled() => break,
                                r = tokio::time::timeout(wait, sess_reader.up.recv(&mut rb)) => r,
                            };
                            match res {
                                Ok(Ok(m)) => {
                                    rt_r.byte_in.fetch_add(m as i64, Ordering::SeqCst);
                                    if socket_send.send_to(&rb[..m], sess_reader.remote).await.is_err() { break; }
                                }
                                _ => break,
                            }
                        }
                        let removed = {
                            let mut map = sessions_reader.lock();
                            if map.get(&key_r).map(|x| Arc::ptr_eq(x, &sess_reader)).unwrap_or(false) {
                                map.remove(&key_r);
                                true
                            } else { false }
                        };
                        if removed {
                            rt_r.udp_conns.fetch_sub(1, Ordering::SeqCst);
                        }
                    });
                    Some(s)
                };
                if let Some(s) = sess {
                    if let Ok(m) = s.up.send(&buf[..n]).await {
                        rt.byte_out.fetch_add(m as i64, Ordering::SeqCst);
                    }
                }
            }
        });
    }

    pub fn reload_rule_at(&self, idx: usize) -> String {
        let mut inner = self.inner.lock();
        self.start_rule_locked(&mut inner, idx);
        val_str(&inner.rules[idx], &["State"])
    }

    pub fn list_payload(&self) -> Value {
        let inner = self.inner.lock();
        let disabled = !val_bool(&inner.cfg, &["Enable"], false);
        let mut items = Vec::new();
        let mut stats = Map::new();
        for r in &inner.rules {
            let rule = PfRule::from_value(r);
            let mut list_item = json!({
                "GroupKey": val_str(r, &["GroupKey"]),
                "Key": rule.key,
                "Name": rule.name,
                "ForwardTypes": r.get("ForwardTypes").cloned().unwrap_or(Value::Null),
                "Enable": rule.enable,
                "ListenAddress": rule.listen_address,
                "ListenPorts": rule.listen_ports,
                "TargetAddressList": r.get("TargetAddressList").cloned().unwrap_or(Value::Null),
                "TargetPorts": val_str(r, &["TargetPorts"]),
                "Options": r.get("Options").cloned().unwrap_or_else(|| json!({})),
                "State": rule.state,
                "RuntimeStatus": rule.runtime_status,
                "RuntimeReason": rule.runtime_reason,
                "RuntimeSince": rule.runtime_since
            });
            if !list_item.get("GroupKey").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false) {
                list_item.as_object_mut().unwrap().insert("GroupKey".into(), json!("default"));
            }
            items.push(list_item);
            let (ti, to, tc, uc, drops) = if let Some(rt) = inner.runtimes.get(&rule.key) {
                (
                    rt.byte_in.load(Ordering::SeqCst),
                    rt.byte_out.load(Ordering::SeqCst),
                    rt.tcp_conns.load(Ordering::SeqCst),
                    rt.udp_conns.load(Ordering::SeqCst),
                    rt.udp_drops.load(Ordering::SeqCst),
                )
            } else { (0, 0, 0, 0, 0) };
            stats.insert(rule.key.clone(), json!({
                "DownloadBytesPerSecond": 0,
                "UploadBytesPerSecond": 0,
                "SpeedReady": false,
                "UDPQueueDrops": drops,
                "TrafficIn": ti,
                "TrafficOut": to,
                "TCPCurrentConnections": tc,
                "UDPCurrentConnections": uc
            }));
        }
        let rev = pf_group_revision(&inner.rules);
        let list = if items.is_empty() { Value::Null } else { json!(items) };
        json!({
            "Moduledisable": disabled,
            "groupError": "",
            "groupRevision": rev,
            "groups": [{"Key": "default", "Name": "", "Collapsed": false}],
            "list": list,
            "ret": 0,
            "statistics": Value::Object(stats)
        })
    }

    pub fn lite_payload(&self) -> Value {
        let inner = self.inner.lock();
        let disabled = !val_bool(&inner.cfg, &["Enable"], false);
        let items: Vec<Value> = inner.rules.iter().map(|r| json!({"Name": val_str(r, &["Name"]), "Key": val_str(r, &["Key"])})).collect();
        let list = if items.is_empty() { Value::Null } else { json!(items) };
        json!({"Moduledisable": disabled, "list": list, "ret": 0})
    }

    pub fn configure_get(&self) -> Value {
        json!({"configure": self.inner.lock().cfg.clone(), "ret": 0})
    }

    pub fn configure_put(&self, body: &Value) -> Value {
        let cfg = pf_config_from_input(body);
        let mut inner = self.inner.lock();
        inner.cfg = cfg;
        let n = inner.rules.len();
        for i in 0..n {
            self.start_rule_locked(&mut inner, i);
        }
        self.save_locked(&inner);
        json!({"ret": 0})
    }

    pub fn detail(&self, key: &str) -> Value {
        let inner = self.inner.lock();
        let Some(r) = inner.rules.iter().find(|r| val_str(r, &["Key"]) == key) else {
            return json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 1});
        };
        json!({
            "ret": 0,
            "rule": {
                "Name": val_str(r, &["Name"]),
                "Key": val_str(r, &["Key"]),
                "Enable": val_bool(r, &["Enable"], false),
                "DiaglogShowMode": val_str(r, &["DiaglogShowMode"]),
                "ForwardTypes": r.get("ForwardTypes").cloned().unwrap_or(Value::Null),
                "ListenAddress": val_str(r, &["ListenAddress"]),
                "ListenPorts": val_str(r, &["ListenPorts"]),
                "TargetAddressList": r.get("TargetAddressList").cloned().unwrap_or(Value::Null),
                "TargetPorts": val_str(r, &["TargetPorts"]),
                "Options": r.get("Options").cloned().unwrap_or_else(|| json!({})),
                "OpenFirewallPorts": val_bool(r, &["OpenFirewallPorts"], false),
                "LogLevel": val_int(r, &["LogLevel"], 0),
                "AccessLogMaxNum": val_int(r, &["AccessLogMaxNum"], 0),
                "WebListShowLastLogMaxCount": val_int(r, &["WebListShowLastLogMaxCount"], 0)
            }
        })
    }

    pub fn add_rule(&self, body: &Value, supplied_key: Option<&str>) -> Value {
        let listen_ports = val_str(body, &["ListenPorts"]);
        let listen_ports = if listen_ports.is_empty() {
            let lp = val_int(body, &["ListenPort", "LocalPort", "Port"], -1);
            if lp >= 0 { lp.to_string() } else { listen_ports }
        } else { listen_ports };
        if let Err(e) = parse_ports(&listen_ports) {
            return json!({"msg": format!("GetListenPorts err:{e}"), "ret": 4});
        }
        let mut inner = self.inner.lock();
        let name = val_str(body, &["Name", "Remark"]);
        if !name.is_empty() && inner.rules.iter().any(|r| val_str(r, &["Name"]) == name) {
            return json!({"msg": "RuleNameExists", "ret": 4});
        }
        let (mut rule, _) = normalize_pf_rule(body, None);
        let key = supplied_key
            .filter(|k| !k.is_empty())
            .map(|k| k.to_string())
            .unwrap_or_else(|| random_key(16));
        if let Some(o) = rule.as_object_mut() {
            o.insert("Key".into(), json!(key));
        }
        inner.logs.insert(key.clone(), Vec::new());
        inner.rules.push(rule);
        let idx = inner.rules.len() - 1;
        self.start_rule_locked(&mut inner, idx);
        let warning = val_str(&inner.rules[idx], &["State"]);
        self.save_locked(&inner);
        let access_max = val_int(&inner.rules[idx], &["AccessLogMaxNum"], 0);
        let mem = if access_max <= 0 { 256 } else { access_max };
        let mut resp = json!({
            "key": key,
            "logSettingsExpected": {
                "localEnabled": false,
                "locationKey": "",
                "memoryMaxEntries": mem,
                "retentionDays": 0,
                "archiveEnabled": false,
                "status": "active"
            },
            "ret": 0
        });
        if !warning.is_empty() {
            resp.as_object_mut().unwrap().insert("warning".into(), json!(warning));
        }
        resp
    }

    pub fn update_rule(&self, body: &Value) -> Value {
        let listen_ports = val_str(body, &["ListenPorts"]);
        if let Err(e) = parse_ports(&listen_ports) {
            return json!({"msg": format!("GetListenPorts err:{e}"), "ret": 4});
        }
        let key = val_str(body, &["Key"]);
        let mut inner = self.inner.lock();
        let Some(idx) = inner.rules.iter().position(|r| val_str(r, &["Key"]) == key) else {
            return json!({"msg": format!("option rule error:ItemNotFoundForKey {key}"), "ret": 1});
        };
        let name = val_str(body, &["Name", "Remark"]);
        if !name.is_empty() {
            for (i, r) in inner.rules.iter().enumerate() {
                if i != idx && val_str(r, &["Name"]) == name {
                    return json!({"msg": "RuleNameExists", "ret": 4});
                }
            }
        }
        let old = inner.rules[idx].clone();
        let (mut rule, _) = normalize_pf_rule(body, Some(&old));
        if let Some(o) = rule.as_object_mut() {
            o.insert("Key".into(), json!(key));
        }
        inner.rules[idx] = rule;
        self.start_rule_locked(&mut inner, idx);
        let warning = val_str(&inner.rules[idx], &["State"]);
        self.save_locked(&inner);
        let mut resp = json!({"key": key, "ret": 0});
        if !warning.is_empty() {
            resp.as_object_mut().unwrap().insert("warning".into(), json!(warning));
        }
        resp
    }

    pub fn delete_rule(&self, key: &str) -> Value {
        let mut inner = self.inner.lock();
        let Some(idx) = inner.rules.iter().position(|r| val_str(r, &["Key"]) == key) else {
            return json!({"msg": format!("delete rule error:ItemNotFoundForKey {key}"), "ret": 1});
        };
        self.stop_rule_locked(&mut inner, key);
        inner.rules.remove(idx);
        inner.logs.remove(key);
        self.save_locked(&inner);
        json!({"ret": 0})
    }

    pub fn enable_rule(&self, key: &str, enable: bool) -> Value {
        let mut inner = self.inner.lock();
        let Some(idx) = inner.rules.iter().position(|r| val_str(r, &["Key"]) == key) else {
            return json!({"msg": format!("option rule error:ItemNotFoundForKey {key}"), "ret": 1});
        };
        if let Some(o) = inner.rules[idx].as_object_mut() {
            o.insert("Enable".into(), json!(enable));
        }
        self.start_rule_locked(&mut inner, idx);
        let warning = val_str(&inner.rules[idx], &["State"]);
        self.save_locked(&inner);
        json!({"ret": 0, "warning": warning})
    }

    pub fn reorder(&self, keys: &[String]) -> Value {
        let mut inner = self.inner.lock();
        if keys.len() != inner.rules.len() {
            return json!({"msg": format!("IllegalOperation 002 [{}:{}]", inner.rules.len(), keys.len()), "ret": 2});
        }
        let mut seen = HashSet::new();
        for k in keys {
            if !seen.insert(k.clone()) {
                return json!({"msg": format!("IllegalOperation duplicate key {k}"), "ret": 2});
            }
            if !inner.rules.iter().any(|r| val_str(r, &["Key"]) == *k) {
                return json!({"msg": format!("ItemNotFoundForKey {k}"), "ret": 2});
            }
        }
        let mut old = std::mem::take(&mut inner.rules);
        let mut new_rules = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some(pos) = old.iter().position(|r| val_str(r, &["Key"]) == *k) {
                new_rules.push(old.remove(pos));
            }
        }
        inner.rules = new_rules;
        self.save_locked(&inner);
        json!({"ret": 0})
    }
    pub fn logs_page(&self, key: &str, page: i64, page_size: i64, decision: &str) -> Value {
        let page = if page < 1 { 1 } else { page };
        let page_size = if page_size < 1 { 20 } else { page_size };
        let decision = if decision.is_empty() { "all" } else { decision };
        if decision != "all" && decision != "blocked" && decision != "allowed" {
            return json!({"msg": "invalid accessDecision", "ret": 1});
        }
        let inner = self.inner.lock();
        if !inner.rules.iter().any(|r| val_str(r, &["Key"]) == key) {
            return json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 1});
        }
        let all = inner.logs.get(key).cloned().unwrap_or_default();
        let filtered: Vec<Value> = all
            .into_iter()
            .filter(|e| decision == "all" || e.get("_decision").and_then(|v| v.as_str()).unwrap_or("") == decision)
            .map(|mut e| {
                if let Some(o) = e.as_object_mut() {
                    o.remove("_decision");
                }
                e
            })
            .collect();
        let total = filtered.len() as i64;
        let start = (page - 1) * page_size;
        let end = (start + page_size).min(total);
        let page_logs = if start >= 0 && start < total && end > start {
            json!(filtered[start as usize..end as usize])
        } else {
            Value::Null
        };
        let loaded = (page * page_size).min(total);
        json!({
            "accessDecision": decision,
            "hasMore": page * page_size < total,
            "loadedCount": loaded,
            "logs": page_logs,
            "msg": "",
            "page": page,
            "pageSize": page_size,
            "partial": false,
            "ret": 0,
            "total": total,
            "totalExact": true
        })
    }
}

pub fn pf_group_revision(rules: &[Value]) -> String {
    if rules.is_empty() {
        return EMPTY_GROUP_REVISION.to_string();
    }
    let mut h = Sha256::new();
    for r in rules {
        let mut c = r.clone();
        if let Some(o) = c.as_object_mut() {
            o.insert("State".into(), json!(""));
            o.insert("RuntimeStatus".into(), json!(""));
            o.insert("RuntimeReason".into(), json!(""));
            o.insert("RuntimeSince".into(), json!(0));
        }
        h.update(serde_json::to_vec(&c).unwrap_or_default());
    }
    hex::encode(h.finalize())
}

pub fn write_lkcf(path: &PathBuf, plain: &[u8]) -> Result<(), String> {
    let enc = encode_lkcf(plain)?;
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, &enc).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}
