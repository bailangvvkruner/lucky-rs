use crate::logs::LogStore;
use crate::proxy::portforward::{now_slash, now_unix, val_bool, val_int, val_str, write_lkcf};
use crate::proxy::stun::webhook_test;
use crate::ssl::decode_lkcf;
use crate::util::random_key;
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;

fn default_wol_json() -> Value {
    let txt = include_str!("../restored-go/data/wol_config.json");
    serde_json::from_str(txt).unwrap_or_else(|_| json!({}))
}

pub fn default_server_cfg() -> Value {
    let v = default_wol_json();
    v.pointer("/WOLServiceConfigure/Server").cloned().unwrap_or_else(|| json!({}))
}

pub fn default_client_cfg() -> Value {
    let v = default_wol_json();
    v.pointer("/WOLServiceConfigure/Client").cloned().unwrap_or_else(|| json!({}))
}

fn normalize_server_input(v: &Value) -> Value {
    let arr_or_null = |key: &str| -> Value {
        match v.get(key) {
            Some(Value::Array(a)) if !a.is_empty() => json!(a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect::<Vec<_>>()),
            _ => Value::Null,
        }
    };
    json!({
        "Enable": val_bool(v, &["Enable"], false),
        "Token": val_str(v, &["Token"]),
        "QuickControl": val_bool(v, &["QuickControl"], false),
        "QuickControlSafeURL": val_str(v, &["QuickControlSafeURL"]),
        "QuickControlBasicAuth": val_bool(v, &["QuickControlBasicAuth"], false),
        "QuickControlBasicAuthUser": val_str(v, &["QuickControlBasicAuthUser"]),
        "QuickControlBasicAuthPasswd": val_str(v, &["QuickControlBasicAuthPasswd"]),
        "WebhookEnable": val_bool(v, &["WebhookEnable"], false),
        "WebhookUpLine": val_bool(v, &["WebhookUpLine"], false),
        "WebhookDownLine": val_bool(v, &["WebhookDownLine"], false),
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
        "RetryInterval": val_int(v, &["RetryInterval"], 0)
    })
}

fn normalize_client_input(v: &Value) -> Value {
    let mut key = val_str(v, &["Key"]);
    if key.is_empty() {
        key = format!("Client_{}", random_key(12));
    }
    let mut server_url = val_str(v, &["ServerURL"]);
    if server_url.is_empty() {
        server_url = "ws:".into();
    }
    let mut update_time = val_int(v, &["UpdateTime"], 0);
    if update_time <= 0 {
        update_time = now_unix() as i64;
    }
    json!({
        "Enable": val_bool(v, &["Enable"], false),
        "ServerURL": server_url,
        "InsecureSkipVerify": val_bool(v, &["InsecureSkipVerify"], false),
        "Token": val_str(v, &["Token"]),
        "Relay": val_bool(v, &["Relay"], false),
        "Key": key,
        "DeviceName": val_str(v, &["DeviceName"]),
        "Mac": val_str(v, &["Mac"]),
        "BroadcastIP": val_str(v, &["BroadcastIP"]),
        "Port": val_int(v, &["Port"], 0),
        "Repeat": val_int(v, &["Repeat"], 0),
        "PowerOffCMD": val_str(v, &["PowerOffCMD"]),
        "UpdateTime": update_time
    })
}

fn ssh_shutdown_defaults() -> Value {
    json!({
        "Platform": "", "Host": "", "Port": 22, "Username": "", "AuthMode": "password",
        "HostKeyFingerprint": "", "Command": "", "TimeoutSeconds": 15
    })
}

fn normalize_device(input: &Value) -> Value {
    let mut b = input.clone();
    if !b.is_object() {
        b = json!({});
    }
    let mut device_name = val_str(&b, &["DeviceName"]);
    if device_name.is_empty() {
        device_name = val_str(&b, &["Name"]);
    }
    let mut macs = str_array_allow_empty(&b, "MacList");
    if macs.is_empty() {
        let mac = val_str(&b, &["Mac", "MAC", "MacAddress", "MACAddress", "mac"]);
        if !mac.is_empty() {
            macs = vec![mac];
        }
    }
    let mut bcasts = str_array_allow_empty(&b, "BroadcastIPs");
    if bcasts.is_empty() {
        let bc = val_str(&b, &["Broadcast", "BroadcastIP", "BroadcastAddr"]);
        if !bc.is_empty() {
            bcasts = vec![bc];
        }
    }
    let probe_targets = str_array_allow_empty(&b, "ProbeTargets");
    let mut probe_interval = val_int(&b, &["ProbeIntervalSeconds"], 0);
    if probe_interval <= 0 { probe_interval = 15; }
    let mut probe_failure = val_int(&b, &["ProbeFailureThreshold"], 0);
    if probe_failure <= 0 { probe_failure = 3; }
    let mut port = val_int(&b, &["Port"], 0);
    if port <= 0 { port = 9; }
    let relay = val_bool(&b, &["Relay"], false);
    let mut repeat = val_int(&b, &["Repeat"], 0);
    if repeat <= 0 { repeat = 5; }
    let mut key = val_str(&b, &["Key"]);
    if key.is_empty() { key = random_key(8); }
    let mut group_key = val_str(&b, &["GroupKey"]);
    if group_key.is_empty() { group_key = "default".into(); }
    let ssh_shutdown = if let Some(sd) = b.get("SSHShutdown").and_then(|x| x.as_object()) {
        let mut out = ssh_shutdown_defaults();
        if let Some(o) = out.as_object_mut() {
            for (k, v) in sd {
                o.insert(k.clone(), v.clone());
            }
        }
        out
    } else {
        ssh_shutdown_defaults()
    };
    let ssh_wake = {
        let mut o = Map::new();
        o.insert("ConnectionID".into(), b.pointer("/SSHWake/ConnectionID").cloned().unwrap_or(json!("")));
        o.insert("Command".into(), b.pointer("/SSHWake/Command").cloned().unwrap_or(json!("")));
        Value::Object(o)
    };
    let ssh_probe = {
        let mut o = Map::new();
        o.insert("ConnectionID".into(), b.pointer("/SSHProbe/ConnectionID").cloned().unwrap_or(json!("")));
        o.insert("Platform".into(), b.pointer("/SSHProbe/Platform").cloned().unwrap_or(json!("")));
        Value::Object(o)
    };
    let ssh_connections = b.get("SSHConnections").cloned().unwrap_or(Value::Null);
    let update_time = {
        let ut = val_int(&b, &["UpdateTime"], 0);
        if ut > 0 { ut } else { now_unix() as i64 }
    };
    json!({
        "Key": key,
        "GroupKey": group_key,
        "DeviceName": device_name,
        "MacList": macs,
        "BroadcastIPs": bcasts,
        "ProbeTargets": probe_targets,
        "ProbeIntervalSeconds": probe_interval,
        "ProbeFailureThreshold": probe_failure,
        "Port": port,
        "Relay": relay,
        "Repeat": repeat,
        "ShutdownMode": val_str(&b, &["ShutdownMode"]),
        "SSHShutdown": ssh_shutdown,
        "WakeMode": val_str(&b, &["WakeMode"]),
        "ProbeMode": val_str(&b, &["ProbeMode"]),
        "SSHConnections": ssh_connections,
        "SSHWake": ssh_wake,
        "SSHProbe": ssh_probe,
        "SSHShutdownConnectionID": val_str(&b, &["SSHShutdownConnectionID"]),
        "UpdateTime": update_time,
        "IOT_DianDeng_Enable": val_bool(&b, &["IOT_DianDeng_Enable"], false),
        "IOT_DianDeng_AUTHKEY": val_str(&b, &["IOT_DianDeng_AUTHKEY"]),
        "IOT_DianDeng_InsecureSkipVerify": val_bool(&b, &["IOT_DianDeng_InsecureSkipVerify"], false),
        "IOT_DianDengBindComponentEnable": val_bool(&b, &["IOT_DianDengBindComponentEnable"], false),
        "IOT_DianDengBindComponent": val_str(&b, &["IOT_DianDengBindComponent"]),
        "IOT_Bemfa_Enable": val_bool(&b, &["IOT_Bemfa_Enable"], false),
        "IOT_Bemfa_SecretKey": val_str(&b, &["IOT_Bemfa_SecretKey"]),
        "IOT_Bemfa_Topic": val_str(&b, &["IOT_Bemfa_Topic"]),
        "IOT_Bemfa_InsecureSkipVerify": val_bool(&b, &["IOT_Bemfa_InsecureSkipVerify"], false)
    })
}

fn str_array_allow_empty(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|e| e.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default()
}

fn device_with_computed(d: &Value) -> Value {
    let mut out = d.clone();
    if let Some(o) = out.as_object_mut() {
        o.insert("State".into(), json!("Unknown"));
        o.insert("OnlineMacList".into(), Value::Null);
        o.insert("ConnectionState".into(), json!("Unknown"));
        o.insert("ConnectedMacList".into(), Value::Null);
        o.insert("ReachabilityState".into(), json!(""));
        o.insert("ReachableTargetList".into(), Value::Null);
        o.insert("Probe".into(), json!({
            "Enabled": false, "State": "", "Targets": null, "ReachableTargets": null,
            "FailedTargets": null, "LastCheckedAt": 0, "RTTMs": 0, "Error": "",
            "ExecutionFailed": false, "LastValidAt": 0, "LastValidState": "",
            "ConsecutiveFailures": 0, "FailureThreshold": 0
        }));
        o.insert("StateConflict".into(), json!(false));
        o.insert("CanShutdown".into(), json!(false));
        o.insert("CanWakeup".into(), json!(true));
        o.insert("DianDengClientState".into(), json!("NotSet"));
        o.insert("BemfaClientState".into(), json!("NotSet"));
    }
    out
}

fn strip_computed(d: &Value) -> Value {
    let mut out = d.clone();
    if let Some(o) = out.as_object_mut() {
        for k in [
            "State", "OnlineMacList", "ConnectionState", "ConnectedMacList",
            "ReachabilityState", "ReachableTargetList", "Probe", "StateConflict",
            "CanShutdown", "CanWakeup", "DianDengClientState", "BemfaClientState",
        ] {
            o.remove(k);
        }
    }
    out
}

fn normalize_ssh_input(body: &Value) -> Value {
    let id = val_str(body, &["ID"]);
    let id = if id.is_empty() { random_key(12) } else { id };
    let mut port = val_int(body, &["Port"], 22);
    if port <= 0 { port = 22; }
    let mut auth_mode = val_str(body, &["AuthMode"]);
    if auth_mode.is_empty() { auth_mode = "password".into(); }
    let mut timeout = val_int(body, &["TimeoutSeconds"], 15);
    if timeout <= 0 { timeout = 15; }
    if timeout > 30 { timeout = 30; }
    let mut out = Map::new();
    out.insert("ID".into(), json!(id));
    out.insert("Name".into(), json!(val_str(body, &["Name"])));
    out.insert("Platform".into(), json!(val_str(body, &["Platform"])));
    out.insert("Host".into(), json!(val_str(body, &["Host"])));
    out.insert("Port".into(), json!(port));
    out.insert("Username".into(), json!(val_str(body, &["Username"])));
    out.insert("AuthMode".into(), json!(auth_mode));
    if body.get("Password").is_some() {
        out.insert("Password".into(), json!(val_str(body, &["Password"])));
    }
    if body.get("PrivateKey").is_some() {
        out.insert("PrivateKey".into(), json!(val_str(body, &["PrivateKey"])));
    }
    if body.get("Passphrase").is_some() {
        out.insert("Passphrase".into(), json!(val_str(body, &["Passphrase"])));
    }
    out.insert("HostKeyFingerprint".into(), json!(val_str(body, &["HostKeyFingerprint"])));
    out.insert("Command".into(), json!(val_str(body, &["Command"])));
    out.insert("TimeoutSeconds".into(), json!(timeout));
    Value::Object(out)
}

fn validate_ssh_config(body: &Value) -> Result<Value, String> {
    let norm = normalize_ssh_input(body);
    let host = val_str(&norm, &["Host"]);
    let user = val_str(&norm, &["Username"]);
    if host.trim().is_empty() || user.trim().is_empty() {
        return Err("SSHConfigInvalid".into());
    }
    let fp = val_str(&norm, &["HostKeyFingerprint"]);
    if !fp.trim().is_empty() {
        let valid = (fp.starts_with("SHA256:") && fp.len() >= 50)
            || (fp.starts_with("MD5:") && fp.len() >= 16 && fp[4..].contains(':'));
        if !valid {
            return Err("SSHHostKeyInvalid".into());
        }
    }
    let auth_mode = val_str(&norm, &["AuthMode"]).to_ascii_lowercase();
    let key = val_str(&norm, &["PrivateKey"]);
    if auth_mode == "key" || auth_mode == "privatekey" || !key.trim().is_empty() {
        if key.trim().is_empty() {
            return Err("SSHConfigInvalid".into());
        }
        if !key.contains("-----BEGIN ") || !key.contains("PRIVATE KEY-----") {
            return Err("SSHPrivateKeyInvalid".into());
        }
    } else if val_str(&norm, &["Password"]).is_empty() {
        return Err("SSHConfigInvalid".into());
    }
    Ok(norm)
}

fn public_ssh_connection(c: &Value) -> Value {
    let mut out = normalize_ssh_input(c);
    if let Some(o) = out.as_object_mut() {
        let password = c.get("Password").and_then(|v| v.as_str()).unwrap_or("");
        let key = c.get("PrivateKey").and_then(|v| v.as_str()).unwrap_or("");
        o.insert("HasPassword".into(), json!(!password.is_empty()));
        o.insert("HasPrivateKey".into(), json!(!key.trim().is_empty()));
        o.remove("Password");
        o.remove("PrivateKey");
        o.remove("Passphrase");
    }
    out
}

struct WolInner {
    devices: Vec<Value>,
    groups: Vec<Value>,
    group_revision: i64,
    server_cfg: Value,
    client_cfg: Value,
    ssh_connections: Vec<Value>,
    logs: Vec<Value>,
    legacy_groups_compat: bool,
}

pub struct WolManager {
    path: PathBuf,
    pub log_store: Arc<LogStore>,
    inner: Mutex<WolInner>,
}

impl WolManager {
    pub fn new(data_dir: PathBuf, log_store: Arc<LogStore>) -> Arc<Self> {
        let path = data_dir.join("lucky_wol.lkcf");
        let mut devices = Vec::new();
        let mut groups = vec![json!({"Key": "default", "Name": "", "Collapsed": false})];
        let mut group_revision = 0i64;
        let mut server_cfg = default_server_cfg();
        let mut client_cfg = default_client_cfg();
        let mut ssh_connections = Vec::new();
        if let Ok(bytes) = fs::read(&path) {
            if let Ok(plain) = decode_lkcf(&bytes) {
                if let Ok(v) = serde_json::from_slice::<Value>(&plain) {
                    if let Some(arr) = v.get("WOLDeviceList").and_then(|x| x.as_array()) {
                        for d in arr {
                            devices.push(normalize_device(d));
                        }
                    }
                    if let Some(ar) = v.get("DeviceGroups").and_then(|x| x.as_array()) {
                        if !ar.is_empty() {
                            groups = ar.iter().map(|g| json!({
                                "Key": val_str(g, &["Key"]),
                                "Name": val_str(g, &["Name"]),
                                "Collapsed": val_bool(g, &["Collapsed"], false)
                            })).collect();
                        }
                    }
                    group_revision = val_int(&v, &["GroupRevision"], 0);
                    if let Some(srv) = v.pointer("/WOLServiceConfigure/Server") {
                        server_cfg = normalize_server_input(srv);
                    }
                    if let Some(cli) = v.pointer("/WOLServiceConfigure/Client") {
                        let mut c = cli.clone();
                        if let Some(o) = c.as_object_mut() {
                            o.insert("UpdateTime".into(), json!(val_int(cli, &["UpdateTime"], 0)));
                            if val_str(cli, &["ServerURL"]).is_empty() {
                                // preserve as loaded
                            }
                        }
                        // keep stored client verbatim when loading (normalizing can regenerate keys/urls)
                        client_cfg = c;
                    }
                    if let Some(arr) = v.get("SSHConnections").and_then(|x| x.as_array()) {
                        for c in arr {
                            ssh_connections.push(c.clone());
                        }
                    }
                }
            }
        }
        if !groups.iter().any(|g| val_str(g, &["Key"]) == "default") {
            groups.insert(0, json!({"Key": "default", "Name": "", "Collapsed": false}));
        }
        Arc::new(Self {
            path,
            log_store,
            inner: Mutex::new(WolInner {
                devices,
                groups,
                group_revision,
                server_cfg,
                client_cfg,
                ssh_connections,
                logs: Vec::new(),
                legacy_groups_compat: false,
            }),
        })
    }

    fn save_locked(&self, inner: &WolInner) {
        let dev_list = if inner.devices.is_empty() {
            Value::Null
        } else {
            json!(inner.devices.iter().map(strip_computed).collect::<Vec<_>>())
        };
        let ssh = if inner.ssh_connections.is_empty() { Value::Null } else { json!(inner.ssh_connections) };
        let wrap = json!({
            "WOLDeviceList": dev_list,
            "WOLServiceConfigure": {"Server": inner.server_cfg, "Client": inner.client_cfg},
            "securityConfig": {"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""},
            "SSHConnections": ssh,
            "DeviceGroups": inner.groups,
            "GroupRevision": inner.group_revision
        });
        let bytes = match serde_json::to_vec_pretty(&wrap) {
            Ok(mut b) => { b.push(b'\n'); b }
            Err(e) => { warn!("wol serialize failed: {e}"); return; }
        };
        if let Err(e) = write_lkcf(&self.path, &bytes) {
            warn!("wol save failed: {e}");
        }
    }

    fn log_push(&self, inner: &mut WolInner, content: &str, level: &str, extra: Option<Map<String, Value>>) {
        let mut o = Map::new();
        o.insert("LogContent".into(), json!(content));
        o.insert("LogTime".into(), json!(now_slash()));
        o.insert("ShowTime".into(), json!(false));
        o.insert("Level".into(), json!(level));
        if let Some(ex) = extra {
            for (k, v) in ex {
                o.insert(k, v);
            }
        }
        inner.logs.push(Value::Object(o));
        if inner.logs.len() > 200 {
            let drain = inner.logs.len() - 200;
            inner.logs.drain(0..drain);
        }
        match level {
            "warn" => self.log_store.warn("wol", content),
            "error" => self.log_store.error("wol", content),
            _ => self.log_store.info("wol", content),
        }
    }

    fn last_logs_value(inner: &WolInner, max: usize) -> Value {
        if inner.logs.is_empty() {
            Value::Null
        } else {
            let start = inner.logs.len().saturating_sub(max);
            json!(inner.logs[start..])
        }
    }

    pub fn devices_payload(&self) -> Value {
        let inner = self.inner.lock();
        let list = if inner.devices.is_empty() {
            Value::Null
        } else {
            json!(inner.devices.iter().map(device_with_computed).collect::<Vec<_>>())
        };
        json!({
            "groupRevision": inner.group_revision,
            "groups": inner.groups,
            "lastLogs": Self::last_logs_value(&inner, 5),
            "list": list,
            "logsError": "",
            "logsPartial": false,
            "ret": 0
        })
    }

    pub fn devices_lite_payload(&self) -> Value {
        let inner = self.inner.lock();
        let list = if inner.devices.is_empty() {
            Value::Null
        } else {
            let items: Vec<Value> = inner.devices.iter().map(|d| json!({
                "Key": val_str(d, &["Key"]),
                "DeviceName": val_str(d, &["DeviceName"]),
                "GroupKey": val_str(d, &["GroupKey"]),
                "MacList": d.get("MacList").cloned().unwrap_or(Value::Null),
                "BroadcastIPs": d.get("BroadcastIPs").cloned().unwrap_or(Value::Null),
                "Port": val_int(d, &["Port"], 9)
            })).collect();
            json!(items)
        };
        json!({"list": list, "ret": 0})
    }

    pub fn device_get(&self, key: &str) -> Value {
        let inner = self.inner.lock();
        match inner.devices.iter().find(|d| val_str(d, &["Key"]) == key) {
            Some(d) => {
                let dev = device_with_computed(d);
                json!({"ret": 0, "device": dev, "item": dev})
            }
            None => json!({"ret": 1, "msg": format!("ItemNotFoundForKey {key}")}),
        }
    }

    pub fn add_device(&self, body: &Value) -> Value {
        if !body.is_object() {
            return json!({"msg": "无效的配置数据", "ret": 1});
        }
        let mut inner = self.inner.lock();
        let mut key = val_str(body, &["Key"]);
        if key.is_empty() {
            loop {
                key = random_key(8);
                if !inner.devices.iter().any(|d| val_str(d, &["Key"]) == key) {
                    break;
                }
            }
        } else if inner.devices.iter().any(|d| val_str(d, &["Key"]) == key) {
            key = random_key(8);
        }
        let mut b = body.clone();
        if let Some(o) = b.as_object_mut() {
            o.insert("Key".into(), json!(key));
            o.insert("UpdateTime".into(), json!(now_unix()));
        }
        let dev = normalize_device(&b);
        inner.devices.push(dev);
        inner.group_revision += 1;
        self.save_locked(&inner);
        json!({"ret": 0})
    }

    pub fn update_device(&self, body: &Value) -> Value {
        if !body.is_object() {
            return json!({"msg": "无效的配置数据", "ret": 1});
        }
        let key = val_str(body, &["Key"]);
        let mut inner = self.inner.lock();
        let Some(idx) = inner.devices.iter().position(|d| val_str(d, &["Key"]) == key) else {
            return json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 2});
        };
        let old = strip_computed(&inner.devices[idx]);
        let mut merged = old.as_object().cloned().unwrap_or_default();
        if let Some(bo) = body.as_object() {
            for (k, v) in bo {
                merged.insert(k.clone(), v.clone());
            }
        }
        merged.insert("Key".into(), json!(key));
        merged.insert("UpdateTime".into(), json!(now_unix()));
        let dev = normalize_device(&Value::Object(merged));
        inner.devices[idx] = dev;
        inner.group_revision += 1;
        self.save_locked(&inner);
        json!({"ret": 0})
    }

    pub fn delete_device(&self, key: &str) -> Value {
        let mut inner = self.inner.lock();
        let Some(idx) = inner.devices.iter().position(|d| val_str(d, &["Key"]) == key) else {
            return json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 1});
        };
        inner.devices.remove(idx);
        inner.group_revision += 1;
        self.save_locked(&inner);
        json!({"ret": 0})
    }

    pub fn groups_get_payload(&self) -> Value {
        let inner = self.inner.lock();
        json!({"ret": 0, "groups": inner.groups, "list": inner.groups, "groupRevision": inner.group_revision})
    }

    pub fn groups_put(&self, body: &Value) -> Value {
        let mut inner = self.inner.lock();
        inner.legacy_groups_compat = body.get("Groups").is_none() && body.get("groups").is_some();
        if let Some(rev) = body.get("Revision").and_then(|v| v.as_i64()) {
            if rev != inner.group_revision {
                return json!({"msg": "Revision conflict", "ret": 1});
            }
        }
        let raw = body.get("Groups").or_else(|| body.get("groups")).and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let mut new_groups = Vec::new();
        let mut seen = HashSet::new();
        for gv in raw {
            let key = val_str(&gv, &["Key", "key"]).trim().to_string();
            if key.is_empty() || !seen.insert(key.clone()) {
                continue;
            }
            new_groups.push(json!({
                "Key": key,
                "Name": val_str(&gv, &["Name", "name"]),
                "Collapsed": val_bool(&gv, &["Collapsed", "collapsed"], false)
            }));
        }
        if !seen.contains("default") {
            new_groups.insert(0, json!({"Key": "default", "Name": "", "Collapsed": false}));
        }
        inner.groups = new_groups;
        let valid: HashSet<String> = inner.groups.iter().map(|g| val_str(g, &["Key"])).collect();
        for d in inner.devices.iter_mut() {
            if !valid.contains(&val_str(d, &["GroupKey"])) {
                if let Some(o) = d.as_object_mut() {
                    o.insert("GroupKey".into(), json!("default"));
                }
            }
        }
        inner.group_revision += 1;
        self.save_locked(&inner);
        json!({"groupRevision": inner.group_revision, "ret": 0})
    }

    pub fn legacy_groups_get_enabled(&self) -> bool {
        self.inner.lock().legacy_groups_compat
    }

    pub fn legacy_groups_payload(&self) -> Value {
        let inner = self.inner.lock();
        json!({"groups": inner.groups, "ret": 0})
    }

    pub fn group_collapsed(&self, body: &Value) -> Value {
        let key = {
            let k = val_str(body, &["Key", "key"]);
            k
        };
        let collapsed = if body.get("collapsed").is_some() {
            val_bool(body, &["collapsed"], false)
        } else {
            val_bool(body, &["Collapsed", "collapsed"], false)
        };
        let mut inner = self.inner.lock();
        for g in inner.groups.iter_mut() {
            if val_str(g, &["Key"]) == key {
                if let Some(o) = g.as_object_mut() {
                    o.insert("Collapsed".into(), json!(collapsed));
                }
                self.save_locked(&inner);
                return json!({"ret": 0});
            }
        }
        json!({"msg": "WOLGroupMissing", "ret": 1})
    }

    pub fn layout_put(&self, body: &Value) -> Value {
        let mut inner = self.inner.lock();
        if let Some(rev) = body.get("Revision").and_then(|v| v.as_i64()) {
            if rev != inner.group_revision {
                return json!({"msg": "WOLLayoutChanged", "ret": 1});
            }
        }
        if let Some(group_order) = body.get("Groups").and_then(|v| v.as_array()) {
            let by_key: HashMap<String, Value> = inner.groups.iter().map(|g| (val_str(g, &["Key"]), g.clone())).collect();
            let mut ordered = Vec::new();
            let mut used = HashSet::new();
            for v in group_order {
                let k = match v {
                    Value::String(s) => s.clone(),
                    other => val_str(other, &["Key"]),
                };
                if k.is_empty() {
                    continue;
                }
                let Some(g) = by_key.get(&k) else {
                    return json!({"msg": "WOLGroupInvalid", "ret": 1});
                };
                if used.insert(k.clone()) {
                    ordered.push(g.clone());
                }
            }
            for g in &inner.groups {
                let k = val_str(g, &["Key"]);
                if !used.contains(&k) {
                    ordered.push(g.clone());
                }
            }
            inner.groups = ordered;
        }
        if let Some(dev_order) = body.get("Devices").and_then(|v| v.as_array()) {
            let mut order_keys = Vec::new();
            let mut group_map: HashMap<String, String> = HashMap::new();
            for dv in dev_order {
                let k = val_str(dv, &["Key"]);
                if k.is_empty() { continue; }
                let g = val_str(dv, &["GroupKey"]);
                if !g.is_empty() { group_map.insert(k.clone(), g); }
                order_keys.push(k);
            }
            let valid_groups: HashSet<String> = inner.groups.iter().map(|g| val_str(g, &["Key"])).collect();
            let mut by_key: HashMap<String, Value> = inner.devices.iter().map(|d| (val_str(d, &["Key"]), d.clone())).collect();
            let mut ordered = Vec::new();
            let mut used = HashSet::new();
            for k in order_keys {
                if let Some(mut d) = by_key.remove(&k) {
                    if let Some(g) = group_map.get(&k) {
                        let g2 = if valid_groups.contains(g) { g.clone() } else { "default".into() };
                        if let Some(o) = d.as_object_mut() {
                            o.insert("GroupKey".into(), json!(g2));
                        }
                    }
                    ordered.push(d);
                    used.insert(k);
                }
            }
            for d in &inner.devices {
                let k = val_str(d, &["Key"]);
                if !used.contains(&k) {
                    ordered.push(d.clone());
                }
            }
            inner.devices = ordered;
        }
        inner.group_revision += 1;
        self.save_locked(&inner);
        json!({"groupRevision": inner.group_revision, "ret": 0})
    }

    pub fn device_order(&self, keys: &[String]) -> Value {
        let mut inner = self.inner.lock();
        let old_index: HashMap<String, usize> = inner.devices.iter().enumerate().map(|(i, d)| (val_str(d, &["Key"]), i)).collect();
        for (i, k) in keys.iter().enumerate() {
            if !old_index.contains_key(k) {
                return json!({"msg": format!("IllegalOperation 002 [{}:{}]", i, i + 1), "ret": 2});
            }
        }
        let mut out = Vec::with_capacity(inner.devices.len());
        let mut used = HashSet::new();
        for k in keys {
            if let Some(&idx) = old_index.get(k) {
                if used.insert(k.clone()) {
                    out.push(inner.devices[idx].clone());
                }
            }
        }
        for d in &inner.devices {
            let k = val_str(d, &["Key"]);
            if !used.contains(&k) {
                out.push(d.clone());
            }
        }
        inner.devices = out;
        inner.group_revision += 1;
        self.save_locked(&inner);
        json!({"ret": 0})
    }

    pub fn service_payload(&self) -> Value {
        let inner = self.inner.lock();
        json!({
            "ClientState": "",
            "ClientStateMsg": "",
            "configure": {"Server": inner.server_cfg, "Client": inner.client_cfg},
            "ret": 0,
            "serviceStatus": -1
        })
    }

    pub fn service_put(&self, body: &Value) -> Value {
        if !body.is_object() {
            return json!({"msg": "无效的配置数据", "ret": 1});
        }
        let conf = body.get("configure").cloned().unwrap_or_else(|| body.clone());
        let mut inner = self.inner.lock();
        let server = if let Some(s) = conf.get("Server").filter(|v| v.is_object()) {
            normalize_server_input(s)
        } else {
            inner.server_cfg.clone()
        };
        let client = if let Some(c) = conf.get("Client").filter(|v| v.is_object()) {
            normalize_client_input(c)
        } else {
            inner.client_cfg.clone()
        };
        inner.server_cfg = server;
        inner.client_cfg = client;
        self.save_locked(&inner);
        json!({"configure": {"Server": inner.server_cfg, "Client": inner.client_cfg}, "ret": 0})
    }

    pub fn client_state_payload(&self) -> Value {
        let inner = self.inner.lock();
        let enabled = val_bool(&inner.client_cfg, &["Enable"], false);
        json!({
            "enabled": enabled,
            "msg": "",
            "ret": 0,
            "state": if enabled { "disconnected" } else { "" }
        })
    }

    pub fn ipv4_interfaces_payload(&self) -> Value {
        json!({"list": list_ipv4_interfaces(), "ret": 0})
    }

    pub fn management_payload(&self) -> Value {
        let inner = self.inner.lock();
        let conns: Vec<Value> = inner.ssh_connections.iter().map(public_ssh_connection).collect();
        let connections = if conns.is_empty() { Value::Null } else { json!(conns) };
        let mut refs: Map<String, Value> = Map::new();
        for c in &inner.ssh_connections {
            let id = val_str(c, &["ID"]);
            refs.insert(id, json!([]));
        }
        let mut push_ref = |cid: String, val: Value| {
            if cid.is_empty() { return; }
            let entry = refs.entry(cid).or_insert_with(|| json!([]));
            if let Some(arr) = entry.as_array_mut() {
                arr.push(val);
            }
        };
        for d in &inner.devices {
            let dk = val_str(d, &["Key"]);
            let dn = val_str(d, &["DeviceName"]);
            let wake_cid = d.pointer("/SSHWake/ConnectionID").and_then(|v| v.as_str()).unwrap_or("").to_string();
            push_ref(wake_cid, json!({"DeviceKey": dk, "DeviceName": dn, "Action": "wakeup"}));
            let probe_cid = d.pointer("/SSHProbe/ConnectionID").and_then(|v| v.as_str()).unwrap_or("").to_string();
            push_ref(probe_cid, json!({"DeviceKey": dk, "DeviceName": dn, "Action": "probe"}));
            let shut_cid = val_str(d, &["SSHShutdownConnectionID"]);
            push_ref(shut_cid, json!({"DeviceKey": dk, "DeviceName": dn, "Action": "shutdown"}));
        }
        drop(push_ref);
        json!({
            "connections": connections,
            "groupRevision": inner.group_revision,
            "groups": inner.groups,
            "references": Value::Object(refs),
            "ret": 0,
            "webTerminalAvailable": true,
            "webTerminalConnections": []
        })
    }

    pub fn ssh_connection_put(&self, body: &Value) -> Value {
        if !body.is_object() {
            return json!({"msg": "无效的配置数据", "ret": 1});
        }
        let norm = match validate_ssh_config(body) {
            Ok(v) => v,
            Err(e) => return json!({"msg": e, "ret": 1}),
        };
        let id = val_str(&norm, &["ID"]);
        let mut inner = self.inner.lock();
        if let Some(pos) = inner.ssh_connections.iter().position(|c| val_str(c, &["ID"]) == id) {
            inner.ssh_connections[pos] = norm;
        } else {
            inner.ssh_connections.push(norm);
        }
        self.save_locked(&inner);
        json!({"ID": id, "ret": 0})
    }

    pub fn ssh_connection_delete(&self, id: &str) -> Value {
        let mut inner = self.inner.lock();
        let Some(pos) = inner.ssh_connections.iter().position(|c| val_str(c, &["ID"]) == id) else {
            return json!({"msg": "SSHConnectionMissing", "ret": 1});
        };
        inner.ssh_connections.remove(pos);
        self.save_locked(&inner);
        json!({"ret": 0})
    }

    pub async fn ssh_test(&self, body: &Value) -> Value {
        let mut merged = body.clone();
        if let Some(id) = body.get("ID").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            let stored = {
                let inner = self.inner.lock();
                inner.ssh_connections.iter().find(|c| val_str(c, &["ID"]) == id).cloned()
            };
            if let Some(stored) = stored {
                let mut m = stored.as_object().cloned().unwrap_or_default();
                if let Some(bo) = body.as_object() {
                    for (k, v) in bo {
                        m.insert(k.clone(), v.clone());
                    }
                }
                merged = Value::Object(m);
            }
        }
        let conn = match validate_ssh_config(&merged) {
            Ok(c) => c,
            Err(e) => return json!({"msg": e, "ret": 1}),
        };
        match run_ssh_command(&conn, "true").await {
            Ok(_) => json!({"msg": "SSH连接测试成功", "ret": 0}),
            Err(e) => json!({"msg": format!("SSH连接失败: {e}"), "ret": 1}),
        }
    }

    pub async fn shutdown_device(&self, key: &str) -> Value {
        let (device, conn_opt) = {
            let inner = self.inner.lock();
            let Some(d) = inner.devices.iter().find(|d| val_str(d, &["Key"]) == key).cloned() else {
                return json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 1});
            };
            let mut conn = None;
            let cid = val_str(&d, &["SSHShutdownConnectionID"]);
            if !cid.is_empty() {
                conn = inner.ssh_connections.iter().find(|c| val_str(c, &["ID"]) == cid).cloned();
            }
            if conn.is_none() {
                if let Some(sd) = d.get("SSHShutdown") {
                    if !val_str(sd, &["Host"]).is_empty() {
                        conn = Some(sd.clone());
                    }
                }
            }
            (d, conn)
        };
        let Some(conn) = conn_opt else {
            return json!({"msg": "SSHConfigInvalid", "ret": 1});
        };
        let valid = match validate_ssh_config(&conn) {
            Ok(c) => c,
            Err(e) => return json!({"msg": e, "ret": 1}),
        };
        let mut cmd = val_str(&valid, &["Command"]);
        if cmd.trim().is_empty() {
            cmd = device.pointer("/SSHShutdown/Command").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        }
        if cmd.trim().is_empty() {
            cmd = "poweroff".into();
        }
        let dev_name = val_str(&device, &["DeviceName"]);
        match run_ssh_command(&valid, &cmd).await {
            Ok(_) => {
                let mut inner = self.inner.lock();
                self.log_push(&mut inner, "关机命令已发送", "info", Some({
                    let mut m = Map::new();
                    m.insert("Action".into(), json!("shutdown"));
                    m.insert("DeviceKey".into(), json!(key));
                    m.insert("DeviceName".into(), json!(dev_name));
                    m.insert("Message".into(), json!("关机命令已发送"));
                    m
                }));
                json!({
                    "ret": 0,
                    "operation": {
                        "DeviceKey": key, "DeviceName": dev_name, "Operation": "shutdown",
                        "Code": "CommandSent", "CommandSent": true, "Confirmed": false
                    },
                    "successCount": 1
                })
            }
            Err(e) => {
                let mut inner = self.inner.lock();
                self.log_push(&mut inner, &format!("关机命令发送失败：{e}"), "info", Some({
                    let mut m = Map::new();
                    m.insert("Action".into(), json!("shutdown"));
                    m.insert("DeviceKey".into(), json!(key));
                    m.insert("DeviceName".into(), json!(dev_name));
                    m
                }));
                json!({"msg": e, "ret": 1})
            }
        }
    }

    pub async fn wakeup_device(&self, key: &str, body: &Value) -> Value {
        let device = {
            let inner = self.inner.lock();
            let lookup = if !key.is_empty() {
                key.to_string()
            } else {
                val_str(body, &["Key", "key"])
            };
            match inner.devices.iter().find(|d| val_str(d, &["Key"]) == lookup).cloned() {
                Some(d) => d,
                None => return json!({"msg": format!("ItemNotFoundForKey {lookup}"), "ret": 1}),
            }
        };
        let dkey = val_str(&device, &["Key"]);
        let dname = val_str(&device, &["DeviceName"]);
        match send_magic_packets(&device).await {
            Ok(_) => {
                let mut inner = self.inner.lock();
                self.log_push(&mut inner, "唤醒魔术包已发送", "info", Some({
                    let mut m = Map::new();
                    m.insert("Action".into(), json!("wakeup"));
                    m.insert("Time".into(), json!(now_slash()));
                    m.insert("DeviceKey".into(), json!(dkey));
                    m.insert("DeviceName".into(), json!(dname));
                    m.insert("Message".into(), json!("唤醒魔术包已发送"));
                    m
                }));
                json!({
                    "ret": 0,
                    "operation": {
                        "DeviceKey": dkey, "DeviceName": dname, "Operation": "wakeup",
                        "Code": "WOLConfirmationNoProbe", "CommandSent": true, "Confirmed": false
                    }
                })
            }
            Err(e) => {
                let mut inner = self.inner.lock();
                self.log_push(&mut inner, &format!("发送唤醒命令失败：{e}"), "info", Some({
                    let mut m = Map::new();
                    m.insert("Action".into(), json!("wakeup"));
                    m.insert("Time".into(), json!(now_slash()));
                    m.insert("DeviceKey".into(), json!(dkey));
                    m.insert("DeviceName".into(), json!(dname));
                    m
                }));
                json!({"msg": e, "ret": 1})
            }
        }
    }

    pub fn logs_page(&self, page: i64, page_size: i64) -> Value {
        let page = if page < 1 { 1 } else { page };
        let page_size = if page_size < 1 { 10 } else { page_size };
        let inner = self.inner.lock();
        let total = inner.logs.len() as i64;
        let mut all: Vec<Value> = inner.logs.clone();
        all.reverse();
        let start = ((page - 1) * page_size).min(total);
        let end = (start + page_size).min(total);
        let page_logs = if end > start { json!(all[start as usize..end as usize]) } else { Value::Null };
        json!({
            "hasMore": end < total,
            "loadedCount": end - start,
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

    pub fn last_logs_payload(&self) -> Value {
        let inner = self.inner.lock();
        json!({
            "lastLogs": Self::last_logs_value(&inner, 5),
            "msg": "",
            "partial": false,
            "ret": 0
        })
    }

    pub async fn webhook_test(&self, body: &Value) -> Value {
        webhook_test(body).await
    }
}

fn parse_mac(s: &str) -> Result<[u8; 6], String> {
    let clean: String = s.trim().chars().filter(|c| !matches!(c, ':' | '-' | '.' | ' ')).collect();
    if clean.len() != 12 {
        return Err(format!("invalid mac address: {s}"));
    }
    let mut out = [0u8; 6];
    for i in 0..6 {
        let part = &clean[i * 2..i * 2 + 2];
        out[i] = u8::from_str_radix(part, 16).map_err(|_| format!("invalid mac address: {s}"))?;
    }
    Ok(out)
}

fn build_magic_packet(mac: [u8; 6]) -> Vec<u8> {
    let mut p = Vec::with_capacity(102);
    p.extend_from_slice(&[0xffu8; 6]);
    for _ in 0..16 {
        p.extend_from_slice(&mac);
    }
    p
}

async fn send_magic_packets(device: &Value) -> Result<(), String> {
    let macs = str_array_allow_empty(device, "MacList");
    if macs.is_empty() {
        return Err("device has no mac address".into());
    }
    let mut bcasts = str_array_allow_empty(device, "BroadcastIPs");
    if bcasts.is_empty() {
        bcasts = vec!["255.255.255.255".into()];
    }
    let mut port = val_int(device, &["Port"], 9);
    if port <= 0 || port > 65535 { port = 9; }
    let mut repeat = val_int(device, &["Repeat"], 5);
    if repeat < 1 { repeat = 1; }
    if repeat > 10 { repeat = 10; }
    let mut first_err: Option<String> = None;
    let mut sent = 0usize;
    for mac_str in macs {
        let mac = match parse_mac(&mac_str) {
            Ok(m) => m,
            Err(e) => {
                if first_err.is_none() { first_err = Some(e); }
                continue;
            }
        };
        let pkt = build_magic_packet(mac);
        for b in &bcasts {
            let mut host = b.trim().to_string();
            if host.is_empty() { host = "255.255.255.255".into(); }
            let is_v6 = host.contains(':');
            let bind_addr: SocketAddr = if is_v6 { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
            let sock = match tokio::net::UdpSocket::bind(bind_addr).await {
                Ok(s) => s,
                Err(e) => {
                    if first_err.is_none() { first_err = Some(e.to_string()); }
                    continue;
                }
            };
            let _ = sock.set_broadcast(true);
            let dst = format!(
                "{}:{}",
                if is_v6 && !host.starts_with('[') { format!("[{host}]") } else { host.clone() },
                port
            );
            let dst_addr = match tokio::net::lookup_host(&dst).await {
                Ok(mut it) => it.next(),
                Err(e) => {
                    if first_err.is_none() { first_err = Some(e.to_string()); }
                    None
                }
            };
            let Some(dst_addr) = dst_addr else { continue; };
            for _ in 0..repeat {
                match sock.send_to(&pkt, dst_addr).await {
                    Ok(_) => sent += 1,
                    Err(e) => {
                        if first_err.is_none() { first_err = Some(e.to_string()); }
                    }
                }
            }
        }
    }
    if sent == 0 {
        if let Some(e) = first_err {
            return Err(e);
        }
        return Err("device has no mac address".into());
    }
    Ok(())
}

pub fn list_ipv4_interfaces() -> Vec<Value> {
    let mut order: Vec<String> = Vec::new();
    let mut map: HashMap<String, Vec<Value>> = HashMap::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return Vec::new();
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let item = &*cur;
            if !item.ifa_name.is_null() && !item.ifa_addr.is_null() && !item.ifa_netmask.is_null() {
                let flags = item.ifa_flags;
                if flags & (libc::IFF_UP as u32) != 0 && flags & (libc::IFF_LOOPBACK as u32) == 0 {
                    let name = std::ffi::CStr::from_ptr(item.ifa_name).to_string_lossy().to_string();
                    let family = (*item.ifa_addr).sa_family as i32;
                    if family == libc::AF_INET {
                        let sin = &*(item.ifa_addr as *const libc::sockaddr_in);
                        let mask = &*(item.ifa_netmask as *const libc::sockaddr_in);
                        let ip_u = u32::from_be(sin.sin_addr.s_addr);
                        let mask_u = u32::from_be(mask.sin_addr.s_addr);
                        let ip = Ipv4Addr::from(ip_u);
                        if !ip.is_loopback() {
                            let bcast = Ipv4Addr::from(ip_u | !mask_u);
                            if !map.contains_key(&name) {
                                order.push(name.clone());
                                map.insert(name.clone(), Vec::new());
                            }
                            map.get_mut(&name).unwrap().push(json!({
                                "IP": ip.to_string(),
                                "BroadcastIP": bcast.to_string()
                            }));
                        }
                    }
                }
            }
            cur = item.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    let mut out = Vec::new();
    for name in order {
        let addrs = map.remove(&name).unwrap_or_default();
        if addrs.is_empty() { continue; }
        let hw = fs::read_to_string(format!("/sys/class/net/{name}/address"))
            .unwrap_or_default()
            .trim()
            .to_string();
        out.push(json!({
            "NetInterfaceName": name,
            "HardwareAddr": hw,
            "AddressList": addrs
        }));
    }
    out
}

async fn run_ssh_command(conn: &Value, command: &str) -> Result<String, String> {
    let host = val_str(conn, &["Host"]);
    let port = {
        let p = val_int(conn, &["Port"], 22);
        if p <= 0 { 22 } else { p }
    };
    let user = val_str(conn, &["Username"]);
    let timeout_s = {
        let t = val_int(conn, &["TimeoutSeconds"], 15);
        if t <= 0 { 15 } else if t > 30 { 30 } else { t }
    };
    let target = format!("{}:{}", host, port);
    match tokio::time::timeout(Duration::from_secs(timeout_s as u64), tokio::net::TcpStream::connect(&target)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(format!("dial tcp {target}: {e}")),
        Err(_) => return Err("i/o timeout".into()),
    }
    let ssh_bin = std::path::Path::new("/usr/bin/ssh");
    if !ssh_bin.exists() {
        return Ok(String::new());
    }
    let tmp = std::env::temp_dir().join(format!("lucky-ssh-{}", random_key(10)));
    let _ = fs::create_dir_all(&tmp);
    let pass = val_str(conn, &["Password"]);
    let key = val_str(conn, &["PrivateKey"]);
    let auth = val_str(conn, &["AuthMode"]).to_ascii_lowercase();
    let use_key = auth == "key" || auth == "privatekey" || (!key.trim().is_empty() && pass.is_empty());
    let askpass = tmp.join("askpass.sh");
    let _ = fs::write(&askpass, "#!/bin/sh\nprintf '%s' \"$LUCKY_SSH_PASS\"\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&askpass, fs::Permissions::from_mode(0o700));
    }
    let mut args: Vec<String> = vec![
        "-o".into(), "BatchMode=no".into(),
        "-o".into(), "StrictHostKeyChecking=no".into(),
        "-o".into(), "UserKnownHostsFile=/dev/null".into(),
        "-o".into(), "LogLevel=ERROR".into(),
        "-o".into(), format!("ConnectTimeout={timeout_s}"),
        "-p".into(), port.to_string(),
    ];
    let mut passphrase = String::new();
    if use_key {
        let key_path = tmp.join("id_key");
        let _ = fs::write(&key_path, key);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        }
        args.push("-i".into());
        args.push(key_path.to_string_lossy().to_string());
        args.push("-o".into());
        args.push("IdentitiesOnly=yes".into());
        args.push("-o".into());
        args.push("PreferredAuthentications=publickey".into());
        passphrase = val_str(conn, &["Passphrase"]);
    } else {
        args.push("-o".into());
        args.push("PreferredAuthentications=password,keyboard-interactive".into());
        args.push("-o".into());
        args.push("PubkeyAuthentication=no".into());
    }
    args.push(format!("{user}@{host}"));
    args.push(command.to_string());
    let mut cmd = tokio::process::Command::new(ssh_bin);
    cmd.args(&args)
        .env("SSH_ASKPASS", &askpass)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("DISPLAY", ":0")
        .env("LUCKY_SSH_PASS", if use_key { passphrase } else { pass })
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = match tokio::time::timeout(Duration::from_secs(timeout_s as u64 + 3), cmd.output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            let _ = fs::remove_dir_all(&tmp);
            return Err(e.to_string());
        }
        Err(_) => {
            let _ = fs::remove_dir_all(&tmp);
            return Err("ssh timeout".into());
        }
    };
    let _ = fs::remove_dir_all(&tmp);
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if stderr.is_empty() { format!("exit status {}", out.status) } else { stderr })
    }
}

pub fn magic_packet_preview(mac: &str) -> Option<Vec<u8>> {
    parse_mac(mac).ok().map(build_magic_packet)
}
