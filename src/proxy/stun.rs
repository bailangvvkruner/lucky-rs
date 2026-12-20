use crate::logs::LogStore;
use crate::proxy::bind_tcp_listener;
use crate::proxy::portforward::{
    join_host_port, now_slash, now_unix, normalize_options, options_parsed, str_array, val_bool,
    val_int, val_str, write_lkcf, EMPTY_GROUP_REVISION,
};
use crate::ssl::decode_lkcf;
use crate::util::random_key;
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;
use tracing::warn;

const STUN_MAGIC: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

pub fn stun_default_config() -> Value {
    let txt = include_str!("../../restored-go/data/stun_config.json");
    let v: Value = serde_json::from_str(txt).unwrap_or_else(|_| json!({}));
    let mut c = v.get("StunConfigure").cloned().unwrap_or_else(|| json!({}));
    if !c.is_object() {
        c = json!({});
    }
    let defaults = json!({
        "EnableModule": true,
        "WebhookEnable": false,
        "WebhookOnlyAddrChange": false,
        "ConfVer": 1,
        "WebhookURL": "",
        "WebhookMethod": "",
        "WebhookHeaders": null,
        "WebhookRequestBody": "",
        "WebhookDisableCallbackSuccessContentCheck": false,
        "WebhookSuccessContent": null,
        "WebhookNetworkType": "",
        "WebhookLocalAddr": "",
        "WebhookProxy": "",
        "WebhookProxyAddr": "",
        "WebhookProxyUser": "",
        "WebhookProxyPassword": "",
        "WebhookInsecureSkipVerify": false,
        "WebHookTimeout": 0,
        "RetryCount": 0,
        "RetryInterval": 0,
        "GlobalStunServerList": []
    });
    let mut out = Map::new();
    if let (Some(o), Some(d)) = (c.as_object(), defaults.as_object()) {
        for (k, dv) in d {
            out.insert(k.clone(), c.get(k).cloned().unwrap_or_else(|| dv.clone()));
        }
    }
    Value::Object(out)
}

pub fn stun_config_from_input(v: &Value) -> Value {
    let arr_or_null = |key: &str| -> Value {
        match v.get(key) {
            Some(Value::Array(a)) if !a.is_empty() => json!(a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect::<Vec<_>>()),
            _ => Value::Null,
        }
    };
    let global = match v.get("GlobalStunServerList") {
        Some(Value::Array(a)) => json!(a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect::<Vec<_>>()),
        _ => Value::Null,
    };
    json!({
        "EnableModule": val_bool(v, &["EnableModule"], false),
        "WebhookEnable": val_bool(v, &["WebhookEnable"], false),
        "WebhookOnlyAddrChange": val_bool(v, &["WebhookOnlyAddrChange"], false),
        "ConfVer": val_int(v, &["ConfVer"], 0),
        "WebhookURL": val_str(v, &["WebhookURL"]),
        "WebhookMethod": val_str(v, &["WebhookMethod"]),
        "WebhookHeaders": arr_or_null("WebhookHeaders"),
        "WebhookRequestBody": val_str(v, &["WebhookRequestBody"]),
        "WebhookDisableCallbackSuccessContentCheck": val_bool(v, &["WebhookDisableCallbackSuccessContentCheck"], false),
        "WebhookSuccessContent": arr_or_null("WebhookSuccessContent"),
        "WebhookNetworkType": val_str(v, &["WebhookNetworkType"]),
        "WebhookLocalAddr": val_str(v, &["WebhookLocalAddr"]),
        "WebhookProxy": val_str(v, &["WebhookProxy"]),
        "WebhookProxyAddr": val_str(v, &["WebhookProxyAddr"]),
        "WebhookProxyUser": val_str(v, &["WebhookProxyUser"]),
        "WebhookProxyPassword": val_str(v, &["WebhookProxyPassword"]),
        "WebhookInsecureSkipVerify": val_bool(v, &["WebhookInsecureSkipVerify"], false),
        "WebHookTimeout": val_int(v, &["WebHookTimeout"], 0),
        "RetryCount": val_int(v, &["RetryCount"], 0),
        "RetryInterval": val_int(v, &["RetryInterval"], 0),
        "GlobalStunServerList": global
    })
}

#[derive(Clone)]
struct StunRule {
    value: Value,
    key: String,
    name: String,
    enable: bool,
    stun_type: String,
    stun_listen_type: String,
    specify_interface: String,
    interface_reg: String,
    listen_ip: String,
    listen_port: i64,
    disable_port_forward: bool,
    targets: Vec<String>,
    target_port: i64,
    use_global_servers: bool,
    servers: Vec<String>,
    options: crate::proxy::portforward::PfOptions,
    log_level: i64,
    access_log_max: i64,
    stun_timeout: i64,
    heartbeat: i64,
    retry: i64,
    global_webhook: bool,
    webhook_enable: bool,
    webhook_url: String,
    webhook_method: String,
    webhook_headers: Vec<String>,
    webhook_body: String,
    webhook_disable_check: bool,
    webhook_success: Vec<String>,
    webhook_timeout: i64,
}

impl StunRule {
    fn from_value(v: &Value) -> Self {
        let options_v = v.get("Options").cloned().unwrap_or_else(|| json!({}));
        Self {
            value: v.clone(),
            key: val_str(v, &["Key"]),
            name: val_str(v, &["Name"]),
            enable: val_bool(v, &["Enable"], false),
            stun_type: val_str(v, &["StunType"]),
            stun_listen_type: val_str(v, &["StunListenType"]),
            specify_interface: val_str(v, &["SpecifyNetworkInterface"]),
            interface_reg: val_str(v, &["NetworkInterfaceReg"]),
            listen_ip: val_str(v, &["ListenIP"]),
            listen_port: val_int(v, &["ListenPort"], 0),
            disable_port_forward: val_bool(v, &["DisablePortForward"], false),
            targets: str_array(v, &["TargetAddressList"]),
            target_port: val_int(v, &["TargetPort"], 0),
            use_global_servers: val_bool(v, &["UseGlobalStunServerList"], false),
            servers: str_array(v, &["StunServerList"]),
            options: options_parsed(&options_v),
            log_level: val_int(v, &["LogLevel"], 0),
            access_log_max: val_int(v, &["AccessLogMaxNum"], 0),
            stun_timeout: val_int(v, &["StunTimeout"], 0),
            heartbeat: val_int(v, &["StunHeartbeatInterval"], 0),
            retry: val_int(v, &["StunRetryInterval"], 0),
            global_webhook: val_bool(v, &["GlobalWebhook"], false),
            webhook_enable: val_bool(v, &["WebhookEnable"], false),
            webhook_url: val_str(v, &["WebhookURL"]),
            webhook_method: val_str(v, &["WebhookMethod"]),
            webhook_headers: str_array(v, &["WebhookHeaders"]),
            webhook_body: val_str(v, &["WebhookRequestBody"]),
            webhook_disable_check: val_bool(v, &["WebhookDisableCallbackSuccessContentCheck"], false),
            webhook_success: str_array(v, &["WebhookSuccessContent"]),
            webhook_timeout: val_int(v, &["WebHookTimeout"], 0),
        }
    }

    fn label(&self) -> String {
        let addr = join_host_port(&self.listen_ip, self.listen_port);
        let target = if let Some(t) = self.targets.first() {
            format!("[{}]:{}", t, self.target_port)
        } else {
            format!("[]:{}", self.target_port)
        };
        format!("{}@{} ===> {}", self.stun_type, addr, target)
    }

    fn pick_target(&self, rr: usize) -> (String, String) {
        if self.targets.is_empty() || self.target_port == 0 {
            return (String::new(), String::new());
        }
        let a = self.targets[rr % self.targets.len()].trim();
        if a.is_empty() {
            return (String::new(), String::new());
        }
        (a.to_string(), self.target_port.to_string())
    }

    fn listen_addr_str(&self, port: i64) -> String {
        if self.listen_ip.is_empty() {
            format!(":{port}")
        } else {
            join_host_port(&self.listen_ip, port)
        }
    }
}

fn arr_or_null(values: &[String]) -> Value {
    if values.is_empty() {
        Value::Null
    } else {
        json!(values)
    }
}

pub fn normalize_stun_rule(input: &Value, old: Option<&Value>) -> (Value, String, bool) {
    let mut b = input.clone();
    if !b.is_object() {
        b = json!({});
    }
    // Legacy alias (old lucky-rs shape): Key/ListenIP/ListenPort/TargetIP/TargetPort.
    let legacy = val_str(&b, &["StunListenType"]).is_empty()
        && val_str(&b, &["StunType"]).is_empty()
        && (b.get("TargetIP").is_some() || b.get("ListenPort").is_some() || b.get("Network").is_some());
    let mut stun_type = val_str(&b, &["StunType"]);
    let mut listen_type = val_str(&b, &["StunListenType"]);
    let mut listen_ip = val_str(&b, &["ListenIP", "LocalIP"]);
    let mut listen_port = val_int(&b, &["ListenPort", "LocalPort", "Port"], 0);
    let mut targets = str_array(&b, &["TargetAddressList"]);
    let mut target_port = val_int(&b, &["TargetPort"], 0);
    if legacy {
        if stun_type.is_empty() {
            let raw = val_str(&b, &["Network", "Protocol", "ProxyType", "Type"]).to_ascii_lowercase();
            stun_type = if raw.contains("tcp") { "tcp4".into() } else { "udp4".into() };
        }
        if listen_type.is_empty() {
            listen_type = "ip".into();
        }
        if targets.is_empty() {
            let t = val_str(&b, &["TargetIP", "RemoteIP", "DestIP"]);
            if !t.is_empty() {
                targets.push(t);
            }
        }
        if target_port == 0 {
            let tp = val_int(&b, &["TargetPort", "RemotePort", "DestPort"], 0);
            target_port = tp;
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
        group_key = "default".into();
    }
    let options_in = b.get("Options").cloned().unwrap_or_else(|| json!({}));
    let options = normalize_options(&options_in, true);
    let enable = if legacy { val_bool(&b, &["Enable"], true) } else { val_bool(&b, &["Enable"], false) };
    let slice_null = |v: Value| -> Value {
        match v {
            Value::Array(a) if a.is_empty() => Value::Null,
            other => other,
        }
    };
    let out = json!({
        "GroupKey": group_key,
        "Name": val_str(&b, &["Name", "Remark"]),
        "Key": key,
        "Enable": enable,
        "DiaglogShowMode": val_str(&b, &["DiaglogShowMode"]),
        "StunType": stun_type,
        "UseGlobalStunServerList": val_bool(&b, &["UseGlobalStunServerList"], false),
        "StunServerList": slice_null(json!(str_array(&b, &["StunServerList"]))),
        "TcpKeepAliveServerList": slice_null(json!(str_array(&b, &["TcpKeepAliveServerList"]))),
        "StunListenType": listen_type,
        "SpecifyNetworkInterface": val_str(&b, &["SpecifyNetworkInterface"]),
        "NetworkInterfaceReg": val_str(&b, &["NetworkInterfaceReg"]),
        "ListenIP": listen_ip.clone(),
        "ListenPort": listen_port,
        "AutoOptionsFirewall": val_bool(&b, &["AutoOptionsFirewall"], false),
        "DisableStunAvalidCheck": val_bool(&b, &["DisableStunAvalidCheck"], false),
        "DisablePortForward": val_bool(&b, &["DisablePortForward"], false),
        "TargetAddressList": slice_null(json!(targets.clone())),
        "TargetPort": target_port,
        "NatPMP": val_bool(&b, &["NatPMP"], false),
        "UPnP": val_bool(&b, &["UPnP"], false),
        "UPnPGawayIP": val_str(&b, &["UPnPGawayIP"]),
        "UPnPLocalPort": val_int(&b, &["UPnPLocalPort"], 0),
        "UPnpLocalHost": val_str(&b, &["UPnpLocalHost"]),
        "UPnPInternalClientIP": val_str(&b, &["UPnPInternalClientIP"]),
        "UpnPDiyControlAPIUrl": val_str(&b, &["UpnPDiyControlAPIUrl"]),
        "NatPMPGateway": val_str(&b, &["NatPMPGateway"]),
        "StunHeartbeatInterval": val_int(&b, &["StunHeartbeatInterval"], 0),
        "StunTimeout": val_int(&b, &["StunTimeout"], 0),
        "StunRetryInterval": val_int(&b, &["StunRetryInterval"], 0),
        "StunAutoRetry": val_bool(&b, &["StunAutoRetry"], false),
        "GlobalWebhook": val_bool(&b, &["GlobalWebhook"], false),
        "WebhookEnable": val_bool(&b, &["WebhookEnable"], false),
        "WebhookOnlyAddrChange": val_bool(&b, &["WebhookOnlyAddrChange"], false),
        "WebhookURL": val_str(&b, &["WebhookURL"]),
        "WebhookMethod": val_str(&b, &["WebhookMethod"]),
        "WebhookHeaders": slice_null(json!(str_array(&b, &["WebhookHeaders"]))),
        "WebhookRequestBody": val_str(&b, &["WebhookRequestBody"]),
        "WebhookDisableCallbackSuccessContentCheck": val_bool(&b, &["WebhookDisableCallbackSuccessContentCheck"], false),
        "WebhookSuccessContent": slice_null(json!(str_array(&b, &["WebhookSuccessContent"]))),
        "WebhookNetworkType": val_str(&b, &["WebhookNetworkType"]),
        "WebhookLocalAddr": val_str(&b, &["WebhookLocalAddr"]),
        "WebhookProxy": val_str(&b, &["WebhookProxy"]),
        "WebhookProxyAddr": val_str(&b, &["WebhookProxyAddr"]),
        "WebhookProxyUser": val_str(&b, &["WebhookProxyUser"]),
        "WebhookProxyPassword": val_str(&b, &["WebhookProxyPassword"]),
        "WebhookInsecureSkipVerify": val_bool(&b, &["WebhookInsecureSkipVerify"], false),
        "WebHookTimeout": val_int(&b, &["WebHookTimeout"], 0),
        "RetryCount": val_int(&b, &["RetryCount"], 0),
        "RetryInterval": val_int(&b, &["RetryInterval"], 0),
        "AutoAddPubAddrWhiteList": val_bool(&b, &["AutoAddPubAddrWhiteList"], false),
        "Options": options,
        "LogLevel": val_int(&b, &["LogLevel"], 0),
        "AccessLogMaxNum": val_int(&b, &["AccessLogMaxNum"], 0),
        "WebListShowLastLogMaxCount": val_int(&b, &["WebListShowLastLogMaxCount"], 0),
        "CallScript": val_bool(&b, &["CallScript"], false),
        "CallScriptContent": val_str(&b, &["CallScriptContent"])
    });
    (out, key, legacy)
}

pub fn resolve_interface_ipv4(name: &str, pattern: &str) -> Result<String, String> {
    let iface_name = name.trim();
    let pattern = pattern.trim();
    let re = if pattern.is_empty() {
        None
    } else {
        match regex::Regex::new(pattern) {
            Ok(r) => Some(r),
            Err(_) => return Err(format!("指定网卡[{name}]的 IP 匹配规则[{pattern}]没有选出可用的 IPv4 地址")),
        }
    };
    // Verify interface exists.
    let exists = std::path::Path::new(&format!("/sys/class/net/{}", iface_name)).exists();
    if exists {
        let addrs = crate::ddns::interface_ips(iface_name, false);
        for ip in addrs {
            if ip.is_loopback() {
                continue;
            }
            if let Some(r) = &re {
                if !r.is_match(&ip.to_string()) {
                    continue;
                }
            }
            return Ok(ip.to_string());
        }
    }
    Err(format!("指定网卡[{name}]的 IP 匹配规则[{pattern}]没有选出可用的 IPv4 地址"))
}

#[derive(Clone, Default)]
struct PublicState {
    addr: String,
    info: String,
    hist: Vec<Value>,
    webhook_time: String,
    webhook_ok: bool,
    webhook_err: String,
    webhook_hist: Vec<Value>,
    global_time: String,
    global_ok: bool,
    global_err: String,
    global_hist: Vec<Value>,
}

#[derive(Clone)]
struct StunRuntime {
    token: CancellationToken,
    tcp_conns: Arc<AtomicI64>,
    udp_conns: Arc<AtomicI64>,
    byte_in: Arc<AtomicI64>,
    byte_out: Arc<AtomicI64>,
    udp_drops: Arc<AtomicI64>,
    active: Arc<AtomicBool>,
    public: Arc<Mutex<PublicState>>,
}

struct StunInner {
    cfg: Value,
    rules: Vec<Value>,
    logs: HashMap<String, Vec<Value>>,
    runtimes: HashMap<String, StunRuntime>,
}

pub struct StunRuntimeManager {
    path: PathBuf,
    pub logs: Arc<LogStore>,
    me: OnceLock<Weak<Self>>,
    inner: Mutex<StunInner>,
}

pub fn stun_group_revision(rules: &[Value]) -> String {
    if rules.is_empty() {
        return EMPTY_GROUP_REVISION.to_string();
    }
    let mut h = Sha256::new();
    for r in rules {
        h.update(serde_json::to_vec(r).unwrap_or_default());
    }
    hex::encode(h.finalize())
}

impl StunRuntimeManager {
    pub fn new(data_dir: PathBuf, logs: Arc<LogStore>) -> Arc<Self> {
        let path = data_dir.join("lucky_stun.lkcf");
        let mut cfg = stun_default_config();
        let mut rules: Vec<Value> = Vec::new();
        if let Ok(bytes) = fs::read(&path) {
            if let Ok(plain) = decode_lkcf(&bytes) {
                if let Ok(v) = serde_json::from_slice::<Value>(&plain) {
                    if let Some(c) = v.get("StunConfigure") {
                        cfg = stun_config_from_input(c);
                        // preserve arrays/keys from stored config, not just zero defaults
                        if let Some(o) = c.as_object() {
                            if let Some(co) = cfg.as_object_mut() {
                                for (k, val) in o {
                                    co.insert(k.clone(), val.clone());
                                }
                            }
                        }
                    }
                    if let Some(arr) = v.get("StunRuleList").and_then(|x| x.as_array()) {
                        for r in arr {
                            let (mut nr, _, _) = normalize_stun_rule(r, None);
                            if let Some(o) = nr.as_object_mut() {
                                o.insert("Key".into(), json!(val_str(r, &["Key"])));
                                // preserve stored values like Enable and fields that normalize might zero
                                if let Some(ro) = r.as_object() {
                                    for (k, val) in ro {
                                        if k != "Key" && k != "GroupKey" && k != "Options" {
                                            if !matches!(k.as_str(), "StunServerList" | "TargetAddressList" | "WebhookHeaders" | "WebhookSuccessContent" | "TcpKeepAliveServerList") {
                                                o.insert(k.clone(), val.clone());
                                            }
                                        }
                                    }
                                }
                            }
                            rules.push(nr);
                        }
                    }
                }
            }
        }
        let mgr = Arc::new(Self {
            path,
            logs,
            me: OnceLock::new(),
            inner: Mutex::new(StunInner {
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

    fn add_log_locked(inner: &mut StunInner, logs: &LogStore, key: &str, level: &str, decision: &str, content: &str) {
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
        let raw_max = val_int(rule_v, &["AccessLogMaxNum"], 0);
        let max = if raw_max <= 0 { 256 } else { raw_max } as usize;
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
            "warn" => logs.warn("stun", content),
            "error" => logs.error("stun", content),
            _ => logs.info("stun", content),
        }
    }

    pub fn add_log(&self, key: &str, level: &str, decision: &str, content: &str) {
        let mut inner = self.inner.lock();
        Self::add_log_locked(&mut inner, &self.logs, key, level, decision, content);
    }

    fn save_locked(&self, inner: &StunInner) {
        let rule_list = if inner.rules.is_empty() { Value::Null } else { json!(inner.rules) };
        let wrap = json!({
            "StunRuleList": rule_list,
            "StunConfigure": inner.cfg,
            "securityConfig": {"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""}
        });
        let bytes = match serde_json::to_vec_pretty(&wrap) {
            Ok(mut b) => { b.push(b'\n'); b }
            Err(e) => { warn!("stun serialize failed: {e}"); return; }
        };
        if let Err(e) = write_lkcf(&self.path, &bytes) {
            warn!("stun save failed: {e}");
        }
    }

    fn stop_rule_locked(&self, inner: &mut StunInner, key: &str) -> bool {
        if let Some(rt) = inner.runtimes.remove(key) {
            let was_active = rt.active.load(Ordering::SeqCst);
            rt.token.cancel();
            was_active
        } else {
            false
        }
    }

    fn start_rule_locked(&self, inner: &mut StunInner, idx: usize) {
        let me = self.me.get().and_then(|w| w.upgrade()).expect("StunRuntimeManager arc");
        let rule_v = inner.rules[idx].clone();
        let rule = StunRule::from_value(&rule_v);
        let key = rule.key.clone();
        let stop_label = rule.label();
        let was_active = self.stop_rule_locked(inner, &key);
        if was_active {
            Self::add_log_locked(inner, &self.logs, &key, "info", "", &format!("ForwardingServiceStopped [{stop_label}]"));
        }
        let module_enable = val_bool(&inner.cfg, &["EnableModule"], false);
        if !module_enable || !rule.enable {
            return;
        }
        let rt = StunRuntime {
            token: CancellationToken::new(),
            tcp_conns: Arc::new(AtomicI64::new(0)),
            udp_conns: Arc::new(AtomicI64::new(0)),
            byte_in: Arc::new(AtomicI64::new(0)),
            byte_out: Arc::new(AtomicI64::new(0)),
            udp_drops: Arc::new(AtomicI64::new(0)),
            active: Arc::new(AtomicBool::new(false)),
            public: Arc::new(Mutex::new(PublicState::default())),
        };
        let mut listen_ip = rule.listen_ip.clone();
        if rule.stun_listen_type == "networkInterface" {
            if let Ok(ip) = resolve_interface_ipv4(&rule.specify_interface, &rule.interface_reg) {
                listen_ip = ip;
            }
        }
        if !rule.disable_port_forward && rule.listen_port > 0 {
            let addr_str = if listen_ip.is_empty() {
                format!(":{}", rule.listen_port)
            } else {
                join_host_port(&listen_ip, rule.listen_port)
            };
            let tcp_types = ["tcp4", "tcp6", "tcp"];
            let udp_types = ["udp4", "udp6", "udp"];
            if tcp_types.contains(&rule.stun_type.as_str()) {
                let net = if rule.stun_type == "tcp4" { "tcp4" } else if rule.stun_type == "tcp6" { "tcp6" } else { "tcp" };
                match bind_tcp_listener(net, &listen_ip, rule.listen_port as u16).and_then(TcpListener::from_std) {
                    Ok(listener) => {
                        rt.active.store(true, Ordering::SeqCst);
                        Self::add_log_locked(inner, &self.logs, &key, "info", "", &format!("ForwardingServiceEnabled [{}]", rule.label()));
                        me.spawn_tcp(listener, rule.clone(), rt.clone(), addr_str.clone());
                    }
                    Err(e) => {
                        Self::add_log_locked(inner, &self.logs, &key, "error", "", &format!("ForwardingServiceEnabled failed: {e}"));
                    }
                }
            } else if udp_types.contains(&rule.stun_type.as_str()) {
                let ip: IpAddr = if listen_ip.is_empty() {
                    if rule.stun_type == "udp6" { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) }
                } else {
                    listen_ip.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                };
                let bind = SocketAddr::new(ip, rule.listen_port.clamp(0, 65535) as u16);
                match std::net::UdpSocket::bind(bind) {
                    Ok(std_s) => {
                        let _ = std_s.set_nonblocking(true);
                        match UdpSocket::from_std(std_s) {
                            Ok(sock) => {
                                rt.active.store(true, Ordering::SeqCst);
                                Self::add_log_locked(inner, &self.logs, &key, "info", "", &format!("ForwardingServiceEnabled [{}]", rule.label()));
                                me.spawn_udp(Arc::new(sock), rule.clone(), rt.clone(), addr_str.clone());
                            }
                            Err(e) => {
                                Self::add_log_locked(inner, &self.logs, &key, "error", "", &format!("ForwardingServiceEnabled failed: {e}"));
                            }
                        }
                    }
                    Err(e) => {
                        Self::add_log_locked(inner, &self.logs, &key, "error", "", &format!("ForwardingServiceEnabled failed: {e}"));
                    }
                }
            } else {
                Self::add_log_locked(inner, &self.logs, &key, "error", "", &format!("不支持的穿透通道方式[{}]", rule.stun_type));
            }
        }
        inner.runtimes.insert(key.clone(), rt.clone());
        me.spawn_discovery(rule, rt);
    }

    fn spawn_discovery(self: &Arc<Self>, rule: StunRule, rt: StunRuntime) {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let timeout_ms = if rule.stun_timeout < 100 { 3000 } else { rule.stun_timeout } as u64;
            let heartbeat_ms = if rule.heartbeat < 100 { 2300 } else { rule.heartbeat } as u64;
            let retry_ms = if rule.retry < 100 { 3000 } else { rule.retry } as u64;
            let mut first = true;
            loop {
                if rt.token.is_cancelled() {
                    return;
                }
                let servers: Vec<String> = {
                    let inner = mgr.inner.lock();
                    let mut list: Vec<String> = if rule.use_global_servers {
                        let mut l = Vec::new();
                        if let Some(arr) = inner.cfg.get("GlobalStunServerList").and_then(|v| v.as_array()) {
                            for x in arr {
                                if let Some(s) = x.as_str() {
                                    l.push(s.trim().to_string());
                                }
                            }
                        }
                        l
                    } else {
                        rule.servers.clone()
                    };
                    list.retain(|s| !s.trim().is_empty());
                    // If rule requests global config, use current cfg at each iteration
                    list
                };
                if servers.is_empty() {
                    tokio::select! {
                        _ = rt.token.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_millis(heartbeat_ms)) => {}
                    }
                    continue;
                }
                let server = servers[0].clone();
                if first {
                    let mut inner = mgr.inner.lock();
                    StunRuntimeManager::add_log_locked(&mut inner, &mgr.logs, &rule.key, "info", "", &format!("当前 STUN 服务器：{server}"));
                    first = false;
                }
                match stun_query(&server, &rule.stun_type, Duration::from_millis(timeout_ms)).await {
                    Ok(addr) => {
                        let old = {
                            let mut p = rt.public.lock();
                            let old = p.addr.clone();
                            let changed = old != addr;
                            p.addr = addr.clone();
                            p.info = rule.label();
                            if changed {
                                p.hist.insert(0, json!({"Time": now_slash(), "PublicAddr": addr}));
                                p.hist.truncate(20);
                            }
                            old
                        };
                        if old != addr {
                            {
                                let mut inner = mgr.inner.lock();
                                StunRuntimeManager::add_log_locked(&mut inner, &mgr.logs, &rule.key, "info", "", &format!("STUN 公网地址更新：{addr}"));
                            }
                            let mgr2 = Arc::clone(&mgr);
                            let rule2 = rule.clone();
                            let rt2 = rt.clone();
                            tokio::spawn(async move {
                                invoke_webhook(&mgr2, &rule2, &rt2, addr, old).await;
                            });
                        }
                    }
                    Err(e) => {
                        let msg = if e.contains("timeout") {
                            "STUN 公网地址查询失败：stun get publicAddr timeout".to_string()
                        } else {
                            format!("STUN 公网地址查询失败：{e}")
                        };
                        {
                            let mut inner = mgr.inner.lock();
                            StunRuntimeManager::add_log_locked(&mut inner, &mgr.logs, &rule.key, "error", "", &msg);
                        }
                        tokio::select! {
                            _ = rt.token.cancelled() => return,
                            _ = tokio::time::sleep(Duration::from_millis(retry_ms)) => {}
                        }
                        continue;
                    }
                }
                tokio::select! {
                    _ = rt.token.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(heartbeat_ms)) => {}
                }
            }
        });
    }

    fn spawn_tcp(self: &Arc<Self>, listener: TcpListener, rule: StunRule, rt: StunRuntime, addr: String) {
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
        rule: StunRule,
        rt: StunRuntime,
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
            return;
        }
        rt.tcp_conns.fetch_add(1, Ordering::SeqCst);
        struct Guard(Arc<AtomicI64>);
        impl Drop for Guard {
            fn drop(&mut self) { self.0.fetch_sub(1, Ordering::SeqCst); }
        }
        let _guard = Guard(rt.tcp_conns.clone());
        let (target_addr, target_port) = rule.pick_target(rr);
        if target_addr.is_empty() {
            return;
        }
        let dst = join_host_port(&target_addr, &target_port);
        // STUN server binding request on TCP: peek/read first bytes only if it looks like STUN.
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
                    r = cr.read(&mut buf) => match r {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if uw.write_all(&buf[..n]).await.is_err() { break; }
                            rt_in.byte_in.fetch_add(n as i64, Ordering::SeqCst);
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
                    r = ur.read(&mut buf) => match r {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if cw.write_all(&buf[..n]).await.is_err() { break; }
                            rt_out.byte_out.fetch_add(n as i64, Ordering::SeqCst);
                        }
                    }
                }
            }
            let _ = cw.shutdown().await;
        });
        tokio::select! {
            _ = token.cancelled() => { in_task.abort(); out_task.abort(); }
            _ = &mut in_task => { out_task.abort(); }
            _ = &mut out_task => { in_task.abort(); }
        }
    }

    fn spawn_udp(self: &Arc<Self>, socket: Arc<UdpSocket>, rule: StunRule, rt: StunRuntime, addr: String) {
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
                // STUN server binding response for incoming binding requests.
                if n >= 20 && buf[4..8] == STUN_MAGIC && u16::from_be_bytes([buf[0], buf[1]]) == 0x0001 {
                    let txid = &buf[8..20];
                    let resp = stun_binding_response(peer, txid);
                    let _ = socket.send_to(&resp, peer).await;
                    continue;
                }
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
                    if target_addr.is_empty() {
                        continue;
                    }
                    let dst = join_host_port(&target_addr, &target_port);
                    let target_sa = match tokio::net::lookup_host(&dst).await {
                        Ok(mut it) => match it.next() { Some(a) => a, None => continue },
                        Err(_) => continue,
                    };
                    let bind_addr: SocketAddr = if target_sa.is_ipv6() { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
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
                    let sess_reader = s.clone();
                    let sessions_reader = sessions.clone();
                    let socket_send = socket.clone();
                    let token_r = token.clone();
                    let rt_r = rt.clone();
                    let key_r = key.clone();
                    let timeout_ms = if rule.options.udp_timeout > 0 { rule.options.udp_timeout as u64 } else { 30000 };
                    tokio::spawn(async move {
                        let mut rb = vec![0u8; 65535];
                        loop {
                            let res = tokio::select! {
                                _ = token_r.cancelled() => break,
                                r = tokio::time::timeout(Duration::from_millis(timeout_ms), sess_reader.up.recv(&mut rb)) => r,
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

    pub fn validate_new(&self, body: &Value, is_update: bool) -> Result<(Value, String, bool), (i64, String)> {
        let (rule, key, legacy) = normalize_stun_rule(body, None);
        if rule.get("Name").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty() {
            return Err((1, "规则名称不能为空".into()));
        }
        let listen_type = rule.get("StunListenType").and_then(|v| v.as_str()).unwrap_or("");
        if !legacy && listen_type != "ip" && listen_type != "networkInterface" {
            return Err((1, format!("不支持的穿透通道方式[{listen_type}]")));
        }
        let upnp = val_bool(&rule, &["UPnP"], false);
        let natpmp = val_bool(&rule, &["NatPMP"], false);
        if upnp && natpmp {
            return Err((1, "UPnP 和 NAT-PMP 不能同时启用".into()));
        }
        if listen_type == "networkInterface" {
            let nif = val_str(&rule, &["SpecifyNetworkInterface"]);
            if nif.trim().is_empty() {
                return Err((1, "指定网卡不能为空".into()));
            }
            let reg = val_str(&rule, &["NetworkInterfaceReg"]);
            if let Err(e) = resolve_interface_ipv4(&nif, &reg) {
                return Err((1, e));
            }
        }
        if is_update {
            let inner = self.inner.lock();
            if !inner.rules.iter().any(|r| val_str(r, &["Key"]) == key) {
                return Err((4, format!("ItemNotFoundForKey {key}")));
            }
            let name = val_str(&rule, &["Name"]);
            if inner.rules.iter().any(|r| val_str(r, &["Key"]) != key && val_str(r, &["Name"]) == name) {
                return Err((4, "RuleNameExists".into()));
            }
        } else {
            let inner = self.inner.lock();
            let name = val_str(&rule, &["Name"]);
            if inner.rules.iter().any(|r| val_str(r, &["Name"]) == name) {
                return Err((4, "RuleNameExists".into()));
            }
        }
        Ok((rule, key, legacy))
    }

    pub fn add_rule(&self, body: &Value) -> Value {
        let (mut rule, key, legacy) = match self.validate_new(body, false) {
            Ok(v) => v,
            Err((ret, msg)) => return json!({"msg": msg, "ret": ret}),
        };
        let supplied = val_str(body, &["Key"]);
        let key = if legacy && !supplied.is_empty() { supplied } else { random_key(16) };
        if let Some(o) = rule.as_object_mut() {
            o.insert("Key".into(), json!(key));
            o.insert("GroupKey".into(), json!("default"));
            if !legacy {
                o.insert("Enable".into(), json!(true));
            }
        }
        let mut inner = self.inner.lock();
        inner.logs.insert(key.clone(), Vec::new());
        inner.rules.push(rule);
        let idx = inner.rules.len() - 1;
        self.start_rule_locked(&mut inner, idx);
        self.save_locked(&inner);
        let mem_max = val_int(&inner.rules[idx], &["AccessLogMaxNum"], 0);
        let mem_max = if mem_max <= 0 { 1 } else { mem_max };
        json!({
            "key": key,
            "logSettingsExpected": {
                "localEnabled": false,
                "locationKey": "",
                "memoryMaxEntries": mem_max,
                "retentionDays": 0,
                "archiveEnabled": false,
                "status": "active"
            },
            "ret": 0
        })
    }

    pub fn update_rule(&self, body: &Value, path_key: Option<&str>) -> Value {
        let mut b = body.clone();
        if let Some(pk) = path_key {
            if !pk.is_empty() {
                if let Some(o) = b.as_object_mut() {
                    o.insert("Key".into(), json!(pk));
                }
            }
        }
        let key_in = val_str(&b, &["Key"]);
        // validate_new normalizes; ensure update key existence check happens even if legacy.
        let (mut rule, key, _legacy) = match self.validate_new(&b, true) {
            Ok(v) => v,
            Err((ret, msg)) => return json!({"msg": msg, "ret": ret}),
        };
        let key = if key.is_empty() { key_in } else { key };
        let mut inner = self.inner.lock();
        let Some(idx) = inner.rules.iter().position(|r| val_str(r, &["Key"]) == key) else {
            return json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 4});
        };
        let old = inner.rules[idx].clone();
        let (mut nr, _, _) = normalize_stun_rule(&b, Some(&old));
        if let Some(o) = nr.as_object_mut() {
            o.insert("Key".into(), json!(key));
            o.insert("GroupKey".into(), json!("default"));
        }
        // Keep original enable unless provided explicitly in body.
        if b.get("Enable").is_none() {
            if let Some(o) = nr.as_object_mut() {
                o.insert("Enable".into(), old.get("Enable").cloned().unwrap_or(json!(false)));
            }
        }
        rule = nr;
        inner.rules[idx] = rule;
        self.start_rule_locked(&mut inner, idx);
        self.save_locked(&inner);
        json!({"key": key, "ret": 0})
    }

    pub fn delete_rule(&self, key: &str) -> Value {
        let mut inner = self.inner.lock();
        let Some(idx) = inner.rules.iter().position(|r| val_str(r, &["Key"]) == key) else {
            return json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 1});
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
            return json!({"msg": format!("开关穿透规则出错:ItemNotFoundForKey {key}"), "ret": 1});
        };
        if let Some(o) = inner.rules[idx].as_object_mut() {
            o.insert("Enable".into(), json!(enable));
        }
        self.start_rule_locked(&mut inner, idx);
        self.save_locked(&inner);
        json!({"ret": 0})
    }

    pub fn configure_get(&self) -> Value {
        json!({"configure": self.inner.lock().cfg.clone(), "ret": 0})
    }

    pub fn configure_put(&self, body: &Value) -> Value {
        let cfg = stun_config_from_input(body);
        let mut inner = self.inner.lock();
        inner.cfg = cfg;
        let n = inner.rules.len();
        for i in 0..n {
            self.start_rule_locked(&mut inner, i);
        }
        self.save_locked(&inner);
        json!({"ret": 0})
    }

    fn target_addr_list(rule: &Value) -> Value {
        let targets = str_array(rule, &["TargetAddressList"]);
        let tp = val_int(rule, &["TargetPort"], 0);
        if targets.is_empty() {
            return Value::Null;
        }
        let out: Vec<String> = targets.into_iter().filter(|t| !t.is_empty()).map(|t| join_host_port(&t, tp)).collect();
        if out.is_empty() { Value::Null } else { json!(out) }
    }

    pub fn list_payload(&self) -> Value {
        let inner = self.inner.lock();
        let module_enable = val_bool(&inner.cfg, &["EnableModule"], false);
        let mut items = Vec::new();
        let mut stats = Map::new();
        for r in &inner.rules {
            let key = val_str(r, &["Key"]);
            let disable_pf = val_bool(r, &["DisablePortForward"], false);
            let listen_ip = val_str(r, &["ListenIP"]);
            let listen_port = val_int(r, &["ListenPort"], 0);
            let local_addr = if disable_pf {
                String::new()
            } else if listen_ip.is_empty() {
                format!(":{listen_port}")
            } else {
                join_host_port(&listen_ip, listen_port)
            };
            let mut pub_addr = String::new();
            let mut pub_info = String::new();
            let mut pub_hist = Value::Null;
            let mut w_time = String::new();
            let mut w_ok = false;
            let mut w_err = String::new();
            let mut w_hist = Value::Null;
            let mut g_time = String::new();
            let mut g_ok = false;
            let mut g_err = String::new();
            let mut g_hist = Value::Null;
            if let Some(rt) = inner.runtimes.get(&key) {
                let p = rt.public.lock();
                if !p.addr.is_empty() { pub_addr = p.addr.clone(); }
                pub_info = p.info.clone();
                if !p.hist.is_empty() { pub_hist = json!(p.hist); }
                w_time = p.webhook_time.clone();
                w_ok = p.webhook_ok;
                w_err = p.webhook_err.clone();
                if !p.webhook_hist.is_empty() { w_hist = json!(p.webhook_hist); }
                g_time = p.global_time.clone();
                g_ok = p.global_ok;
                g_err = p.global_err.clone();
                if !p.global_hist.is_empty() { g_hist = json!(p.global_hist); }
            }
            items.push(json!({
                "GroupKey": "default",
                "Key": key,
                "Name": val_str(r, &["Name"]),
                "StunType": val_str(r, &["StunType"]),
                "Enable": val_bool(r, &["Enable"], false),
                "DisablePortForward": disable_pf,
                "LastLogs": Value::Null,
                "StunLocalAddr": local_addr,
                "StunLocalPort": listen_port.to_string(),
                "TargetAddrList": Self::target_addr_list(r),
                "PublicAddr": pub_addr,
                "PublicAddrInfo": pub_info,
                "PublicAddrHistroy": pub_hist,
                "WebhookEnable": val_bool(r, &["WebhookEnable"], false),
                "WebhookProxy": val_str(r, &["WebhookProxy"]),
                "WebhookCallTime": w_time,
                "WebhookCallResult": w_ok,
                "WebhookCallErrorMsg": w_err,
                "WebhookCallHistroy": w_hist,
                "GlobalWebhook": val_bool(r, &["GlobalWebhook"], false),
                "GlobalWebhookCallTime": g_time,
                "GlobalWebhookCallResult": g_ok,
                "GlobalWebhookCallErrorMsg": g_err,
                "GlobalWebhookCallHistroy": g_hist,
                "Options": r.get("Options").cloned().unwrap_or_else(|| json!({}))
            }));
            let (ti, to, tc, uc, active) = if let Some(rt) = inner.runtimes.get(&key) {
                (
                    rt.byte_in.load(Ordering::SeqCst),
                    rt.byte_out.load(Ordering::SeqCst),
                    rt.tcp_conns.load(Ordering::SeqCst),
                    rt.udp_conns.load(Ordering::SeqCst),
                    rt.active.load(Ordering::SeqCst),
                )
            } else { (0, 0, 0, 0, false) };
            stats.insert(key, json!({
                "TrafficIn": ti,
                "TrafficOut": to,
                "TCPCurrentConnections": tc,
                "UDPCurrentConnections": uc,
                "DownloadBytesPerSecond": 0,
                "UploadBytesPerSecond": 0,
                "SpeedReady": false,
                "ForwardingActive": active
            }));
        }
        let list = if items.is_empty() { Value::Null } else { json!(items) };
        json!({
            "ModuleEnable": module_enable,
            "groupError": "",
            "groupRevision": stun_group_revision(&inner.rules),
            "groups": [{"Key": "default", "Name": "", "Collapsed": false}],
            "list": list,
            "ret": 0,
            "statistics": Value::Object(stats)
        })
    }

    pub fn lite_payload(&self) -> Value {
        let inner = self.inner.lock();
        let module_enable = val_bool(&inner.cfg, &["EnableModule"], false);
        let items: Vec<Value> = inner.rules.iter().map(|r| json!({"Name": val_str(r, &["Name"]), "Key": val_str(r, &["Key"])})).collect();
        let list = if items.is_empty() { Value::Null } else { json!(items) };
        json!({"ModuleEnable": module_enable, "list": list, "ret": 0})
    }

    pub fn detail(&self, key: &str) -> Value {
        let inner = self.inner.lock();
        let Some(r) = inner.rules.iter().find(|r| val_str(r, &["Key"]) == key) else {
            return json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 1});
        };
        let mut obj = Map::new();
        obj.insert("Name".into(), json!(val_str(r, &["Name"])));
        obj.insert("Key".into(), json!(val_str(r, &["Key"])));
        obj.insert("Enable".into(), json!(val_bool(r, &["Enable"], false)));
        for k in [
            "DiaglogShowMode", "StunType", "UseGlobalStunServerList", "StunServerList",
            "TcpKeepAliveServerList", "StunListenType", "SpecifyNetworkInterface",
            "NetworkInterfaceReg", "ListenIP", "ListenPort", "AutoOptionsFirewall",
            "DisableStunAvalidCheck", "DisablePortForward", "TargetAddressList", "TargetPort",
            "NatPMP", "UPnP", "UPnPGawayIP", "UPnPLocalPort", "UPnpLocalHost",
            "UPnPInternalClientIP", "UpnPDiyControlAPIUrl", "NatPMPGateway",
            "StunHeartbeatInterval", "StunTimeout", "StunRetryInterval", "StunAutoRetry",
            "GlobalWebhook", "WebhookEnable", "WebhookOnlyAddrChange", "WebhookURL",
            "WebhookMethod", "WebhookHeaders", "WebhookRequestBody",
            "WebhookDisableCallbackSuccessContentCheck", "WebhookSuccessContent",
            "WebhookNetworkType", "WebhookLocalAddr", "WebhookProxy", "WebhookProxyAddr",
            "WebhookProxyUser", "WebhookProxyPassword", "WebhookInsecureSkipVerify",
            "WebHookTimeout", "RetryCount", "RetryInterval", "AutoAddPubAddrWhiteList",
            "Options", "LogLevel", "AccessLogMaxNum", "WebListShowLastLogMaxCount",
            "CallScript", "CallScriptContent",
        ] {
            obj.insert(k.into(), r.get(k).cloned().unwrap_or(Value::Null));
        }
        json!({"ret": 0, "rule": Value::Object(obj)})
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

    pub fn results_payload(&self) -> Value {
        let inner = self.inner.lock();
        let mut results = Map::new();
        for r in &inner.rules {
            let key = val_str(r, &["Key"]);
            if let Some(rt) = inner.runtimes.get(&key) {
                let p = rt.public.lock();
                if !p.addr.is_empty() {
                    let addr = p.addr.clone();
                    let (ip, port) = if let Some(rest) = addr.strip_prefix('[') {
                        if let Some(idx) = rest.find("]:") {
                            (rest[..idx].to_string(), rest[idx + 2..].parse::<u16>().unwrap_or(0))
                        } else { (addr.clone(), 0) }
                    } else if let Some((a, b)) = addr.rsplit_once(':') {
                        (a.to_string(), b.parse::<u16>().unwrap_or(0))
                    } else { (addr.clone(), 0) };
                    results.insert(key.clone(), json!({
                        "ip": ip,
                        "port": port,
                        "source": "stun",
                        "updated": chrono::Local::now().to_rfc3339()
                    }));
                }
            }
        }
        json!({"ret": 0, "results": Value::Object(results)})
    }
}

async fn invoke_webhook(mgr: &Arc<StunRuntimeManager>, rule: &StunRule, rt: &StunRuntime, new_addr: String, _old_addr: String) {
    let (use_global, method0, url0, headers0, body0, disable_check, success0, timeout0) = {
        let inner = mgr.inner.lock();
        let cfg = &inner.cfg;
        let use_global = rule.global_webhook;
        if use_global {
            (
                true,
                val_str(cfg, &["WebhookMethod"]),
                val_str(cfg, &["WebhookURL"]),
                str_array(cfg, &["WebhookHeaders"]),
                val_str(cfg, &["WebhookRequestBody"]),
                val_bool(cfg, &["WebhookDisableCallbackSuccessContentCheck"], false),
                str_array(cfg, &["WebhookSuccessContent"]),
                val_int(cfg, &["WebHookTimeout"], 0),
            )
        } else {
            (
                false,
                rule.webhook_method.clone(),
                rule.webhook_url.clone(),
                rule.webhook_headers.clone(),
                rule.webhook_body.clone(),
                rule.webhook_disable_check,
                rule.webhook_success.clone(),
                rule.webhook_timeout,
            )
        }
    };
    let enabled = if use_global {
        val_bool(&mgr.inner.lock().cfg, &["WebhookEnable"], false)
    } else {
        rule.webhook_enable
    };
    let method = method0.trim().to_ascii_uppercase();
    let url = url0.trim().to_string();
    if !enabled || method.is_empty() || url.is_empty() {
        return;
    }
    let body = body0.replace("{publicAddr}", &new_addr).replace("{PublicAddr}", &new_addr);
    let ts = now_slash();
    let mut ok = false;
    let mut err_msg = String::new();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(if timeout0 > 0 { timeout0 as u64 } else { 5 }))
        .build();
    match client {
        Ok(client) => {
            let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap_or(reqwest::Method::POST);
            let mut req = client.request(m, &url);
            for h in headers0 {
                if let Some((k, v)) = h.split_once(':') {
                    req = req.header(k.trim(), v.trim());
                }
            }
            if !body.is_empty() {
                req = req.header("Content-Type", "application/json").body(body);
            }
            match req.send().await {
                Ok(resp) => {
                    let text = resp.text().await.unwrap_or_default();
                    ok = true;
                    if !disable_check && !success0.is_empty() {
                        if !success0.iter().any(|w| text.contains(w)) {
                            ok = false;
                            err_msg = "success content check failed".into();
                        }
                    }
                }
                Err(e) => err_msg = e.to_string(),
            }
        }
        Err(e) => err_msg = e.to_string(),
    }
    let mut p = rt.public.lock();
    p.webhook_time = ts.clone();
    p.webhook_ok = ok;
    p.webhook_err = err_msg.clone();
    p.webhook_hist.insert(0, json!({
        "Time": ts,
        "PublicAddr": new_addr,
        "Result": ok,
        "ErrorMsg": err_msg
    }));
    p.webhook_hist.truncate(20);
}

// ---- STUN wire protocol ----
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

fn stun_parse_mapped(hdr: &[u8], body: &[u8]) -> Result<String, String> {
    if hdr.len() < 20 {
        return Err("invalid stun response".into());
    }
    let magic = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let txid = &hdr[8..20];
    let mut off = 0usize;
    while off + 4 <= body.len() {
        let atyp = u16::from_be_bytes([body[off], body[off + 1]]);
        let alen = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
        off += 4;
        if off + alen > body.len() {
            break;
        }
        let val = &body[off..off + alen];
        off += alen;
        if off % 4 != 0 {
            off += 4 - off % 4;
        }
        if (atyp == 0x0020 || atyp == 0x0001) && val.len() >= 8 {
            let family = val[1];
            let mut port = u16::from_be_bytes([val[2], val[3]]);
            if atyp == 0x0020 {
                port ^= (magic >> 16) as u16;
            }
            if family == 0x01 && val.len() >= 8 {
                let mut ip = [val[4], val[5], val[6], val[7]];
                if atyp == 0x0020 {
                    let mc = magic.to_be_bytes();
                    for i in 0..4 { ip[i] ^= mc[i]; }
                }
                return Ok(format!("{}:{}", IpAddr::V4(Ipv4Addr::from(ip)), port));
            }
            if family == 0x02 && val.len() >= 20 {
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&val[4..20]);
                if atyp == 0x0020 {
                    let mut mc = [0u8; 16];
                    mc[..4].copy_from_slice(&magic.to_be_bytes());
                    mc[4..].copy_from_slice(txid);
                    for i in 0..16 { ip[i] ^= mc[i]; }
                }
                return Ok(format!("[{}]:{}", Ipv6Addr::from(ip), port));
            }
        }
    }
    Err("no mapped address in stun response".into())
}

async fn stun_query(server: &str, stun_type: &str, timeout: Duration) -> Result<String, String> {
    let use_tcp = stun_type.starts_with("tcp");
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    req[4..8].copy_from_slice(&STUN_MAGIC);
    let txid: [u8; 12] = rand::random();
    req[8..20].copy_from_slice(&txid);
    if use_tcp {
        let stream = match tokio::time::timeout(timeout, TcpStream::connect(server)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("timeout".into()),
        };
        let mut stream = stream;
        let fut = async {
            stream.write_all(&req).await.map_err(|e| e.to_string())?;
            let mut hdr = [0u8; 20];
            stream.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
            if u16::from_be_bytes([hdr[0], hdr[1]]) != 0x0101 {
                return Err("invalid stun response".to_string());
            }
            let mlen = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
            let mut body = vec![0u8; mlen];
            if mlen > 0 {
                stream.read_exact(&mut body).await.map_err(|e| e.to_string())?;
            }
            stun_parse_mapped(&hdr, &body)
        };
        return match tokio::time::timeout(timeout, fut).await {
            Ok(r) => r,
            Err(_) => Err("timeout".into()),
        };
    }
    let target = match tokio::time::timeout(timeout, tokio::net::lookup_host(server)).await {
        Ok(Ok(mut it)) => match it.next() { Some(a) => a, None => return Err("no address".into()) },
        Ok(Err(e)) => return Err(e.to_string()),
        Err(_) => return Err("timeout".into()),
    };
    let bind_addr: SocketAddr = if target.is_ipv6() { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
    let sock = UdpSocket::bind(bind_addr).await.map_err(|e| e.to_string())?;
    sock.connect(target).await.map_err(|e| e.to_string())?;
    sock.send(&req).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 1500];
    let n = match tokio::time::timeout(timeout, sock.recv(&mut buf)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(e.to_string()),
        Err(_) => return Err("timeout".into()),
    };
    if n < 20 {
        return Err("invalid stun response".into());
    }
    if u16::from_be_bytes([buf[0], buf[1]]) != 0x0101 {
        return Err("invalid stun response".into());
    }
    let mut mlen = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if 20 + mlen > n {
        mlen = n - 20;
    }
    stun_parse_mapped(&buf[0..20], &buf[20..20 + mlen])
}

pub async fn webhook_test(body: &Value) -> Value {
    let method = val_str(body, &["WebhookMethod"]).trim().to_ascii_uppercase();
    if method.is_empty() {
        return json!({"Response": "", "msg": "UnsupportMethod ", "ret": 0});
    }
    let url = val_str(body, &["WebhookURL", "WebhookUrl"]).trim().to_string();
    if url.is_empty() {
        return json!({"Response": "", "msg": "WebhookURL 不能为空", "ret": 1});
    }
    let req_body = val_str(body, &["WebhookRequestBody"]);
    let m = match reqwest::Method::from_bytes(method.as_bytes()) {
        Ok(m) => m,
        Err(e) => return json!({"Response": "", "msg": e.to_string(), "ret": 0}),
    };
    let timeout_s = {
        let v = val_int(body, &["WebHookTimeout"], 0);
        if v > 0 && v <= 120 { v as u64 } else { 5 }
    };
    let client = match reqwest::Client::builder().timeout(Duration::from_secs(timeout_s)).build() {
        Ok(c) => c,
        Err(e) => return json!({"Response": "", "msg": format!("NetworkCallApiFailure {e}"), "ret": 0}),
    };
    let mut req = client.request(m, &url);
    if let Some(h) = body.get("WebhookHeaders") {
        match h {
            Value::Array(arr) => {
                for line in arr {
                    let s = match line {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    if let Some((k, v)) = s.split_once(':') {
                        req = req.header(k.trim(), v.trim());
                    }
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    let vs = match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    req = req.header(k.as_str(), vs);
                }
            }
            _ => {}
        }
    }
    if !req_body.is_empty() {
        req = req.header("Content-Type", "application/json").body(req_body);
    }
    match req.send().await {
        Ok(resp) => {
            let text = resp.text().await.unwrap_or_default();
            let text: String = text.chars().take(64 * 1024).collect();
            json!({"Response": text, "msg": "", "ret": 0})
        }
        Err(e) => json!({"Response": "", "msg": format!("NetworkCallApiFailure {e}"), "ret": 0}),
    }
}
