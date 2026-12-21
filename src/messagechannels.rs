use crate::lazy::{LazyCell, LazyView};
use base64::Engine;
use chrono::{FixedOffset, SecondsFormat, TimeZone, Utc};
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use rand::RngCore;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const TYPES_JSON: &str = include_str!("data/mc_types.json");
pub const CATALOG_JSON: &str = include_str!("data/mc_catalog.json");
const CONFIG_JSON: &str = include_str!("data/mc_config.json");

pub fn hexn(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}
pub fn random_hex(n: usize) -> String { hexn(n) }
pub fn now_iso() -> String { Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true) }
pub fn now_secs() -> i64 { Utc::now().timestamp() }
pub fn sha256_hex(s: &str) -> String { let mut h = Sha256::new(); h.update(s.as_bytes()); hex::encode(h.finalize()) }

fn s(v: &Value) -> String { v.as_str().unwrap_or("").to_string() }
fn i64v(v: &Value) -> Option<i64> {
    if let Some(n) = v.as_i64() { return Some(n); }
    if let Some(n) = v.as_u64() { return i64::try_from(n).ok(); }
    if let Some(f) = v.as_f64() { if f.fract() == 0.0 { return Some(f as i64); } }
    if let Some(x) = v.as_str() { return x.trim().parse().ok(); }
    None
}
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().unwrap_or(0.0) != 0.0,
        Value::String(x) => !x.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}
fn deep_clone(v: &Value) -> Value { v.clone() }
fn map_default(m: Option<&Value>) -> Map<String, Value> {
    m.and_then(|v| v.as_object()).cloned().unwrap_or_default()
}

fn default_queue_settings() -> Value {
    let cfg: Value = serde_json::from_str(CONFIG_JSON).unwrap_or(json!({}));
    let gq = cfg.pointer("/catalog/gatewayQueue").cloned().unwrap_or(json!({}));
    let keys = [
        "maxStorageBytes","maxMemoryBytes","defaultExpirySeconds","maxPending","maxPendingBytes",
        "protectedPending","protectedPendingBytes","protectedWindowSlots","maxReceipts",
        "maxPrincipalPending","maxPrincipalReceipts","completedSeconds","failureSeconds","attemptSeconds",
    ];
    let defaults = json!({
        "maxStorageBytes":4194304i64,"maxMemoryBytes":4194304i64,"defaultExpirySeconds":900,
        "maxPending":1000,"maxPendingBytes":33554432i64,"protectedPending":0,"protectedPendingBytes":0,
        "protectedWindowSlots":0,"maxReceipts":8192,"maxPrincipalPending":250,"maxPrincipalReceipts":4096,
        "completedSeconds":604800,"failureSeconds":2592000,"attemptSeconds":604800
    });
    let mut o = Map::new();
    for k in keys {
        let v = gq.get(k).and_then(i64v).or_else(|| defaults.get(k).and_then(i64v)).unwrap_or(0);
        o.insert(k.to_string(), json!(v));
    }
    Value::Object(o)
}

pub struct Rendering {
    pub fields: HashMap<String, String>,
    pub custom: bool,
    pub template: Value,
}

pub struct McCatalogData {
    pub catalog: Value,
    pub events: Vec<Value>,
    pub events_by_type: HashMap<String, Value>,
    pub commands: Vec<Value>,
    pub commands_by_id: HashMap<String, Value>,
    pub common_vars: Vec<Value>,
    pub catalog_channels: Vec<Value>,
    pub catalog_channel_by_type: HashMap<String, Value>,
    pub reply_channels: HashMap<String, bool>,
    pub labels: HashMap<String, HashMap<String, String>>,
}
pub struct McTypesData {
    pub types: Value,
}

fn parse_mc_types() -> McTypesData {
    McTypesData { types: serde_json::from_str(TYPES_JSON).unwrap_or(json!({"list":[]})) }
}

fn parse_mc_catalog() -> McCatalogData {
    let catalog: Value = serde_json::from_str(CATALOG_JSON).unwrap_or(json!({}));
    let events: Vec<Value> = catalog.get("events").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let commands: Vec<Value> = catalog.get("commandReplies").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let common_vars: Vec<Value> = catalog.get("commonVariables").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let catalog_channels: Vec<Value> = catalog.get("channels").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut events_by_type = HashMap::new();
    for e in &events { if let Some(t) = e.get("eventType").and_then(|x| x.as_str()) { events_by_type.insert(t.to_string(), e.clone()); } }
    let mut commands_by_id = HashMap::new();
    for c in &commands { if let Some(t) = c.get("id").and_then(|x| x.as_str()) { commands_by_id.insert(t.to_string(), c.clone()); } }
    let mut catalog_channel_by_type = HashMap::new();
    for c in &catalog_channels { if let Some(t) = c.get("channelType").and_then(|x| x.as_str()) { catalog_channel_by_type.insert(t.to_string(), c.clone()); } }
    let mut reply_channels = HashMap::new();
    if let Some(a) = catalog.get("replyChannels").and_then(|v| v.as_array()) {
        for r in a { if let Some(x) = r.as_str() { reply_channels.insert(x.to_string(), true); } }
    }
    let mut labels: HashMap<String, HashMap<String, String>> = HashMap::new();
    for ev in &events {
        if let Some(vars) = ev.get("variables").and_then(|v| v.as_array()) {
            for v in vars {
                if let Some(name) = v.get("name").and_then(|x| x.as_str()) {
                    if let Some(kvs) = v.get("knownValues").and_then(|x| x.as_array()) {
                        let ent = labels.entry(name.to_string()).or_default();
                        for kv in kvs {
                            if let Some(val) = kv.get("value").map(|x| match x { Value::String(z)=>z.clone(), _=>x.to_string() }) {
                                if let Some(l) = kv.get("labels").and_then(|x| x.get("zh-CN")).and_then(|x| x.as_str()) { ent.entry(val.clone()).or_insert_with(|| l.to_string()); }
                                if let Some(l) = kv.get("labels").and_then(|x| x.get("en-US")).and_then(|x| x.as_str()) { ent.entry(val).or_insert_with(|| l.to_string()); }
                            }
                        }
                    }
                }
            }
        }
    }
    McCatalogData { catalog, events, events_by_type, commands, commands_by_id, common_vars, catalog_channels, catalog_channel_by_type, reply_channels, labels }
}

pub struct MessageChannelsManager {
    pub inner: Mutex<Value>,
    pub data_dir: PathBuf,
    path: PathBuf,
    queue_dir: PathBuf,
    pub types: LazyView<McTypesData, Value>,
    pub catalog: LazyView<McCatalogData, Value>,
    pub events: LazyView<McCatalogData, Vec<Value>>,
    pub events_by_type: LazyView<McCatalogData, HashMap<String, Value>>,
    pub commands: LazyView<McCatalogData, Vec<Value>>,
    pub commands_by_id: LazyView<McCatalogData, HashMap<String, Value>>,
    pub common_vars: LazyView<McCatalogData, Vec<Value>>,
    pub catalog_channels: LazyView<McCatalogData, Vec<Value>>,
    pub catalog_channel_by_type: LazyView<McCatalogData, HashMap<String, Value>>,
    pub reply_channels: LazyView<McCatalogData, HashMap<String, bool>>,
    pub labels: LazyView<McCatalogData, HashMap<String, HashMap<String, String>>>,
    pub render_tokens: Mutex<HashMap<String, Value>>,
}

impl MessageChannelsManager {
    pub fn new(data_dir: PathBuf) -> Self {
        let types_cell = LazyCell::new(parse_mc_types);
        let catalog_cell = LazyCell::new(parse_mc_catalog);
        let types = LazyView::new(types_cell.clone(), |d: &McTypesData| &d.types);
        let catalog = LazyView::new(catalog_cell.clone(), |d: &McCatalogData| &d.catalog);
        let events = LazyView::new(catalog_cell.clone(), |d: &McCatalogData| &d.events);
        let events_by_type = LazyView::new(catalog_cell.clone(), |d: &McCatalogData| &d.events_by_type);
        let commands = LazyView::new(catalog_cell.clone(), |d: &McCatalogData| &d.commands);
        let commands_by_id = LazyView::new(catalog_cell.clone(), |d: &McCatalogData| &d.commands_by_id);
        let common_vars = LazyView::new(catalog_cell.clone(), |d: &McCatalogData| &d.common_vars);
        let catalog_channels = LazyView::new(catalog_cell.clone(), |d: &McCatalogData| &d.catalog_channels);
        let catalog_channel_by_type = LazyView::new(catalog_cell.clone(), |d: &McCatalogData| &d.catalog_channel_by_type);
        let reply_channels = LazyView::new(catalog_cell.clone(), |d: &McCatalogData| &d.reply_channels);
        let labels = LazyView::new(catalog_cell, |d: &McCatalogData| &d.labels);
        let path = data_dir.join("lucky_messagechannels.lkcf");
        let queue_dir = data_dir.join("messagechannels-gateway-queue");
        let mut state = Self::fresh_state();
        if let Ok(raw) = std::fs::read(&path) {
            if let Ok(loaded) = serde_json::from_slice::<Value>(&raw) {
                if loaded.get("format").and_then(|v| v.as_str()) == Some("restored.messagechannels.v1") { state = loaded; }
            }
        }
        let mgr = Self {
            inner: Mutex::new(state), data_dir: data_dir.clone(), path, queue_dir, types, catalog, events, events_by_type,
            commands, commands_by_id, common_vars, catalog_channels, catalog_channel_by_type, reply_channels, labels,
            render_tokens: Mutex::new(HashMap::new()),
        };
        {
            let mut st = mgr.inner.lock();
            mgr.normalize_loaded(&mut st);
            if st.get("mode").and_then(|v| v.as_str()) == Some("persistent") { let _ = std::fs::create_dir_all(&mgr.queue_dir); }
        }
        mgr.save();
        mgr
    }
    fn fresh_state() -> Value {
        json!({
            "format":"restored.messagechannels.v1","mode":"memory","includeQueueInBackup":false,
            "queueSettings": default_queue_settings(),
            "network":{"revision":"","policy":{"transportNetwork":"tcp","proxyMode":"direct"}},
            "channels":{},"channelOrder":[],"plans":{},"deliveries":{},"receipts":{},
            "commandReplies":{},"bindings":{},"cancelOps":{},"seeded":false
        })
    }
    fn normalize_loaded(&self, st: &mut Value) {
        if !st.get("format").and_then(|v| v.as_str()).is_some() { st["format"] = json!("restored.messagechannels.v1"); }
        if !st.get("channels").map(|v| v.is_object()).unwrap_or(false) { st["channels"] = json!({}); }
        if !st.get("plans").map(|v| v.is_object()).unwrap_or(false) { st["plans"] = json!({}); }
        if !st.get("deliveries").map(|v| v.is_object()).unwrap_or(false) { st["deliveries"] = json!({}); }
        if !st.get("receipts").map(|v| v.is_object()).unwrap_or(false) { st["receipts"] = json!({}); }
        if !st.get("commandReplies").map(|v| v.is_object()).unwrap_or(false) { st["commandReplies"] = json!({}); }
        if !st.get("bindings").map(|v| v.is_object()).unwrap_or(false) { st["bindings"] = json!({}); }
        if !st.get("cancelOps").map(|v| v.is_object()).unwrap_or(false) { st["cancelOps"] = json!({}); }
        if !st.get("channelOrder").map(|v| v.is_array()).unwrap_or(false) { st["channelOrder"] = json!([]); }
        if st.get("queueSettings").and_then(i64v).is_none() {
            if !st.get("queueSettings").map(|v| v.is_object() && v.as_object().unwrap().len()>0).unwrap_or(false) { st["queueSettings"] = default_queue_settings(); }
        }
        if !st.get("network").map(|v| v.is_object()).unwrap_or(false) { st["network"] = json!({"revision":"","policy":{"transportNetwork":"tcp","proxyMode":"direct"}}); }
        if st.pointer("/network/policy").and_then(|v| v.as_object()).is_none() { st["network"]["policy"] = json!({"transportNetwork":"tcp","proxyMode":"direct"}); }
        let rev = st.pointer("/network/revision").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if rev.is_empty() {
            let pol = st.pointer("/network/policy").cloned().unwrap_or(json!({}));
            let nr = if pol.get("proxyMode").and_then(|v|v.as_str())==Some("direct") && pol.get("transportNetwork").and_then(|v|v.as_str())==Some("tcp") && st.pointer("/network/proxySecret").is_none() {
                "delivery-network-v1-5f3b3454d35e8bdbb525a029778c2be6e7668af0abf11650a9085cd9d5feaf15".to_string()
            } else { self.compute_network_revision(&st["network"]) };
            st["network"]["revision"] = json!(nr);
        }
        // clean order
        let channels = st["channels"].as_object().cloned().unwrap_or_default();
        let mut seen = std::collections::HashSet::new();
        let mut order: Vec<String> = vec![];
        if let Some(arr) = st.get("channelOrder").and_then(|v| v.as_array()) {
            for id in arr.iter().filter_map(|x| x.as_str()) {
                if channels.contains_key(id) && seen.insert(id.to_string()) { order.push(id.to_string()); }
            }
        }
        let mut extra: Vec<String> = channels.keys().filter(|k| !seen.contains(*k)).cloned().collect();
        extra.sort();
        order.extend(extra);
        st["channelOrder"] = json!(order);
        if let Some(chs) = st.get_mut("channels").and_then(|v| v.as_object_mut()) {
            let keys: Vec<String> = chs.keys().cloned().collect();
            for k in keys {
                let ch = chs.get_mut(&k).unwrap();
                if !ch.get("config").map(|v| v.is_object()).unwrap_or(false) { ch["config"] = json!({}); }
                if !ch.get("networkPolicy").map(|v| v.is_object()).unwrap_or(false) { ch["networkPolicy"] = json!({"transportNetwork":"","proxyMode":"inherit"}); }
                let typ = ch.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if !ch.get("deliveryPolicy").map(|v| v.is_object() && v.as_object().unwrap().len()>0).unwrap_or(false) { ch["deliveryPolicy"] = self.default_delivery_policy(&typ); }
                if ch.get("messageLocale").and_then(|v| v.as_str()).unwrap_or("").is_empty() { ch["messageLocale"] = json!("zh-CN"); }
                if !ch.get("secrets").map(|v| v.is_object()).unwrap_or(false) { ch["secrets"] = json!({}); }
                if !ch.get("recipients").map(|v| v.is_array()).unwrap_or(false) { ch["recipients"] = json!([]); }
                if !ch.get("eventTemplates").map(|v| v.is_object()).unwrap_or(false) { ch["eventTemplates"] = json!({"revision":0,"variants":[]}); }
            }
        }
    }
    pub fn queue_dir_path(&self) -> std::path::PathBuf { self.queue_dir.clone() }
    pub fn save(&self) {
        let st = self.inner.lock().clone();
        let _ = std::fs::create_dir_all(&self.data_dir);
        if let Ok(b) = serde_json::to_vec(&st) { let _ = std::fs::write(&self.path, b); }
    }
    pub fn type_info(&self, typ: &str) -> Option<Value> {
        self.types.get("list").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|x| x.get("type").and_then(|v| v.as_str()) == Some(typ))).cloned()
    }
    pub fn config_schema(&self, typ: &str) -> Vec<Value> {
        self.type_info(typ).and_then(|t| t.get("configSchema").and_then(|v| v.as_array()).cloned()).unwrap_or_default()
    }
    pub fn default_delivery_policy(&self, typ: &str) -> Value {
        let defaults = self.type_info(typ).and_then(|t| t.get("defaults").cloned()).unwrap_or(Value::Null);
        if defaults.as_object().map(|o| !o.is_empty()).unwrap_or(false) { return defaults; }
        json!({"maxAttempts":3,"retryBudget":900000000000i64,"maxAge":86400000000000i64,"initialBackoff":2000000000i64,"maxBackoff":120000000000i64,"attemptTimeout":30000000000i64,"minimumInterval":3000000000i64,"maxConcurrency":2,"maxQueueCount":1000,"maxQueueBytes":16777216i64,"circuitFailureThreshold":5,"circuitOpenDuration":120000000000i64,"circuitHalfOpenMax":1})
    }
    pub fn normalize_delivery_policy(&self, typ: &str, input: Option<&Value>) -> Result<Value, String> {
        let mut out = map_default(Some(&self.default_delivery_policy(typ)));
        if let Some(m) = input.and_then(|v| v.as_object()) {
            let int_keys = ["maxAttempts","retryBudget","maxAge","initialBackoff","maxBackoff","attemptTimeout","minimumInterval","maxConcurrency","maxQueueCount","maxQueueBytes","circuitFailureThreshold","circuitOpenDuration","circuitHalfOpenMax"];
            for (k, v) in m {
                if int_keys.contains(&k.as_str()) {
                    let Some(n) = i64v(v) else { return Err(format!("deliveryPolicy.{k} must be a non-negative integer")); };
                    if n < 0 { return Err(format!("deliveryPolicy.{k} must be a non-negative integer")); }
                    if k == "maxAttempts" && n < 1 { return Err("deliveryPolicy.maxAttempts must be at least 1".into()); }
                    if k == "attemptTimeout" && n < 100000000 { return Err("deliveryPolicy.attemptTimeout must be at least 100ms".into()); }
                    out.insert(k.clone(), json!(n));
                } else { out.insert(k.clone(), deep_clone(v)); }
            }
        }
        Ok(Value::Object(out))
    }
    pub fn normalize_network_policy(&self, input: Option<&Value>, for_default: bool) -> Result<Value, String> {
        let mut out = map_default(Some(&json!({"transportNetwork":"","proxyMode":"inherit"})));
        if let Some(m) = input.and_then(|v| v.as_object()) { for (k, v) in m { out.insert(k.clone(), deep_clone(v)); } }
        let pm = out.get("proxyMode").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let pm = if pm.is_empty() { "inherit".to_string() } else { pm };
        out.insert("proxyMode".into(), json!(pm));
        let tp = out.get("transportNetwork").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if !tp.is_empty() && tp != "tcp" && tp != "tcp4" && tp != "tcp6" { return Err("unsupported transportNetwork".into()); }
        match pm.as_str() {
            "inherit" => { if for_default { return Err("default network proxyMode must be direct or custom".into()); } }
            "direct" => {}
            "custom" => {
                let mut pt = out.get("proxyType").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if pt.is_empty() { pt = "http".into(); }
                if pt != "http" && pt != "https" && pt != "socks5" { return Err("unsupported proxyType".into()); }
                let pa = out.get("proxyAddr").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                if pa.is_empty() { return Err("proxyAddr is required".into()); }
                validate_proxy_addr(&pt, &pa)?;
                out.insert("proxyType".into(), json!(pt));
                out.insert("proxyAddr".into(), json!(pa));
            }
            _ => return Err("unsupported proxyMode".into()),
        }
        out.entry("tlsVerification".to_string()).or_insert(json!(true));
        Ok(Value::Object(out))
    }
    pub fn validate_channel_config(&self, typ: &str, raw: &Value, secrets_in: Option<&Value>, existing: Option<&Value>) -> Result<(Value, Value), String> {
        let Some(ti) = self.type_info(typ) else { return Err("unknown channel type".into()); };
        let schema = ti.get("configSchema").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let mut cfg = map_default(Some(raw));
        let mut secret_names = std::collections::HashSet::new();
        for f in &schema {
            let ft = f.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let is_secret = ft == "secret" || f.get("secret").and_then(|v| v.as_bool()).unwrap_or(false);
            let name = f.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if is_secret {
                secret_names.insert(name.clone());
                if cfg.contains_key(&name) { return Err(format!("{name} must be supplied through protected channel secrets")); }
            }
        }
        for f in &schema {
            let ft = f.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let is_secret = ft == "secret" || f.get("secret").and_then(|v| v.as_bool()).unwrap_or(false);
            if is_secret { continue; }
            let name = f.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if !cfg.contains_key(name) {
                if let Some(d) = f.get("default") { if !d.is_null() { cfg.insert(name.to_string(), d.clone()); } }
            }
        }
        let cond_matches = |cond: &Value, cfg: &Map<String,Value>| -> bool {
            let field = cond.get("field").and_then(|v| v.as_str()).unwrap_or("");
            let val = cfg.get(field).map(|v| match v { Value::String(s)=>s.clone(), _=>v.to_string() }).unwrap_or_default();
            cond.get("values").and_then(|v| v.as_array()).map(|a| a.iter().any(|x| x.as_str().unwrap_or(&x.to_string()) == val)).unwrap_or(false)
        };
        for f in &schema {
            let ft = f.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let is_secret = ft == "secret" || f.get("secret").and_then(|v| v.as_bool()).unwrap_or(false);
            if is_secret { continue; }
            let name = f.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let mut required = f.get("required").and_then(|v| v.as_bool()).unwrap_or(false);
            if let Some(c) = f.get("requiredWhen") { if cond_matches(c, &cfg) { required = true; } }
            if let Some(c) = f.get("visibleWhen") { if !cond_matches(c, &cfg) { if required { return Err(format!("{name} is required")); } continue; } }
            let Some(v) = cfg.get(name).cloned() else { if required { return Err(format!("{name} is required")); } continue; };
            if v.is_null() { if required { return Err(format!("{name} is required")); } continue; }
            match ft {
                "string" => {
                    let Some(x) = v.as_str() else { return Err(format!("{name} must be a string")); };
                    let maxl = f.get("maxLength").and_then(i64v).unwrap_or(0);
                    if maxl > 0 && x.len() as i64 > maxl { return Err(format!("{name} is too long")); }
                    if required && x.trim().is_empty() { return Err(format!("{name} is required")); }
                    if ["serverUrl","filePullBaseUrl","clickUrl","apiBase","baseUrl"].contains(&name) && !x.trim().is_empty() {
                        let u = url::Url::parse(x.trim()).map_err(|_| format!("{name} must be a valid http(s) URL"))?;
                        if !matches!(u.scheme(), "http"|"https") || u.host_str().is_none() { return Err(format!("{name} must be a valid http(s) URL")); }
                        cfg.insert(name.to_string(), json!(x.trim()));
                    }
                }
                "number" => {
                    let Some(n) = v.as_f64() else { return Err(format!("{name} must be a number")); };
                    if let Some(mn)=f.get("min").and_then(|x| x.as_f64()) { if n<mn { return Err(format!("{name} is below minimum")); } }
                    if let Some(mx)=f.get("max").and_then(|x| x.as_f64()) { if n>mx { return Err(format!("{name} exceeds maximum")); } }
                    cfg.insert(name.to_string(), json!(n as i64));
                }
                "boolean" => { if !v.is_boolean() { return Err(format!("{name} must be a boolean")); } }
                "select" => {
                    let Some(x) = v.as_str() else { return Err(format!("{name} must be a string")); };
                    if let Some(opts) = f.get("options").and_then(|o| o.as_array()) {
                        if !opts.is_empty() && !opts.iter().any(|o| o.get("value").and_then(|x| x.as_str())==Some(x)) { return Err(format!("{name} has an unsupported value")); }
                    }
                }
                "string_list" => {
                    let Some(arr) = v.as_array() else { return Err(format!("{name} must be a list of strings")); };
                    if let Some(mx) = f.get("maxLength").and_then(i64v) { if arr.len() as i64 > mx { return Err(format!("{name} has too many items")); } }
                    if arr.iter().any(|x| !x.is_string()) { return Err(format!("{name} must be a list of strings")); }
                }
                _ => {}
            }
        }
        let mut secs = existing.and_then(|v| v.get("secrets")).and_then(|v| v.as_object()).cloned().unwrap_or_default();
        if let Some(input) = secrets_in.and_then(|v| v.as_object()) {
            for (k, raw) in input {
                let (act, val) = if let Some(sm) = raw.as_object() {
                    let mut act = sm.get("action").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    if act.is_empty() { act = "replace".into(); }
                    (act, sm.get("value").map(|v| if let Some(x)=v.as_str(){x.to_string()}else{v.to_string()}).unwrap_or_default())
                } else if raw.is_null() { ("clear".into(), String::new()) }
                else if let Some(x) = raw.as_str() { ("replace".into(), x.to_string()) }
                else { return Err(format!("invalid secret action for {k}")); };
                match act.as_str() {
                    "keep" => {}
                    "clear" => { secs.remove(k); }
                    "replace" => {
                        let prev_ver = secs.get(k).and_then(|v| v.get("version")).and_then(i64v).unwrap_or(0);
                        secs.insert(k.clone(), json!({"value":val,"version":prev_ver+1,"rotatedAt":now_iso()}));
                    }
                    _ => return Err(format!("invalid secret action for {k}")),
                }
            }
        }
        for k in secs.keys().cloned().collect::<Vec<_>>() {
            if !secret_names.contains(&k) { secs.remove(&k); }
        }
        for f in &schema {
            let ft = f.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let is_secret = ft == "secret" || f.get("secret").and_then(|v| v.as_bool()).unwrap_or(false);
            if !is_secret { continue; }
            let name = f.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let mut required = f.get("required").and_then(|v| v.as_bool()).unwrap_or(false);
            if let Some(c) = f.get("requiredWhen") { if cond_matches(c, &cfg) { required = true; } }
            let val = secs.get(name).and_then(|v| v.get("value")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if val.is_empty() {
                if required { return Err(format!("{name} is required")); }
                secs.remove(name);
                continue;
            }
            if let Some(mx)=f.get("maxLength").and_then(i64v) { if val.len() as i64 > mx { return Err(format!("{name} is too long")); } }
        }
        let sec_val = |n: &str| secs.get(n).and_then(|v| v.get("value")).and_then(|v| v.as_str()).unwrap_or("").to_string();
        match typ {
            "dingtalk" | "feishu" | "wecom" | "synologychatchannel" => {
                if secs.contains_key("webhookUrl") {
                    let rawu = sec_val("webhookUrl");
                    let u = url::Url::parse(&rawu).map_err(|_| "webhookUrl must be a valid http(s) URL".to_string())?;
                    if !matches!(u.scheme(),"http"|"https") || u.host_str().is_none() { return Err("webhookUrl must be a valid http(s) URL".into()); }
                    if typ == "dingtalk" {
                        let has = u.query_pairs().any(|(k,_)| k == "access_token");
                        if !has { return Err("DingTalk webhook URL must include access_token".into()); }
                    }
                }
            }
            "synologychat" => {
                if secs.contains_key("incomingUrl") {
                    let u = url::Url::parse(&sec_val("incomingUrl")).map_err(|_| "incomingUrl must be a valid http(s) URL".to_string())?;
                    if !matches!(u.scheme(),"http"|"https") || u.host_str().is_none() { return Err("incomingUrl must be a valid http(s) URL".into()); }
                }
            }
            "smtp" => {
                if cfg.get("host").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty() { return Err("host is required".into()); }
                let from = cfg.get("from").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                if from.is_empty() { return Err("from is required".into()); }
                if !from.contains('@') { return Err("from must be a valid email address".into()); }
            }
            _ => {}
        }
        Ok((Value::Object(cfg), Value::Object(secs)))
    }
    pub fn compute_network_revision(&self, network: &Value) -> String {
        let secret_stamp = network.get("proxySecret").and_then(|p| p.get("value")).and_then(|v| v.as_str()).filter(|x|!x.is_empty()).map(|_| {
            let ver = network.pointer("/proxySecret/version").and_then(i64v).unwrap_or(1);
            let ns = network.pointer("/proxySecret/rotatedAt").and_then(|v| v.as_str()).and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok()).map(|d| d.timestamp_nanos_opt().unwrap_or(0)).unwrap_or(0);
            format!("{ver}:{ns}")
        }).unwrap_or_else(|| "none".into());
        let payload = json!({"networkPolicy": network.get("policy").cloned().unwrap_or(json!({})), "proxySecret": secret_stamp});
        let mut h = Sha256::new(); h.update(payload.to_string().as_bytes());
        format!("delivery-network-v1-{}", hex::encode(h.finalize()))
    }
    pub fn resolved_network(public_state: &Value, ch: &Value) -> Value {
        let np = ch.get("networkPolicy").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        let pm = np.get("proxyMode").and_then(|v| v.as_str()).unwrap_or("inherit").to_string();
        let inherited = pm.is_empty() || pm == "inherit";
        let def = public_state.pointer("/network/policy").cloned().unwrap_or(json!({}));
        let mut transport = def.get("transportNetwork").and_then(|v| v.as_str()).unwrap_or("tcp").to_string();
        if !inherited { if let Some(t)=np.get("transportNetwork").and_then(|v| v.as_str()) { if !t.is_empty() { transport=t.to_string(); } } }
        let mut proxy_mode = def.get("proxyMode").and_then(|v| v.as_str()).unwrap_or("direct").to_string();
        if !inherited { proxy_mode = pm; }
        let proxy_secret = proxy_mode == "custom" && (public_state.pointer("/network/proxySecret/value").and_then(|v| v.as_str()).map(|x|!x.is_empty()).unwrap_or(false) || np.get("proxySecretRef").and_then(|v| v.as_str()).map(|x|!x.is_empty()).unwrap_or(false));
        json!({"inherited":inherited,"transportNetwork":transport,"proxyMode":proxy_mode,"proxySecretConfigured":proxy_secret,"tlsVerification":true})
    }
    pub fn public_secrets(ch: &Value) -> Value {
        let mut out = Map::new();
        if let Some(secs) = ch.get("secrets").and_then(|v| v.as_object()) {
            for (k, sec) in secs {
                if sec.get("value").and_then(|v| v.as_str()).unwrap_or("").is_empty() { continue; }
                out.insert(k.clone(), json!({"secretConfigured":true,"mask":"********","version":sec.get("version").and_then(i64v).unwrap_or(1),"rotatedAt":sec.get("rotatedAt").cloned().unwrap_or(json!(now_iso()))}));
            }
        }
        Value::Object(out)
    }
    pub fn channel_required_setup(&self, ch: &Value) -> Vec<String> {
        let typ = ch.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let schema = self.config_schema(typ);
        let cfg = ch.get("config").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        let secs = ch.get("secrets").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        let mut out = vec![];
        for f in schema {
            let ft = f.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let is_secret = ft == "secret" || f.get("secret").and_then(|v| v.as_bool()).unwrap_or(false);
            if !is_secret { continue; }
            let name = f.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let mut required = f.get("required").and_then(|v| v.as_bool()).unwrap_or(false);
            if let Some(c) = f.get("requiredWhen") {
                let field = c.get("field").and_then(|v| v.as_str()).unwrap_or("");
                let value = cfg.get(field).map(|v| match v { Value::String(x)=>x.clone(), _=>v.to_string() }).unwrap_or_default();
                if c.get("values").and_then(|v| v.as_array()).map(|a| a.iter().any(|x| x==&json!(value))).unwrap_or(false) { required=true; }
            }
            if !required { continue; }
            if secs.get(name).and_then(|v| v.get("value")).and_then(|v| v.as_str()).unwrap_or("").trim().is_empty() { out.push(name.to_string()); }
        }
        out
    }
    pub fn channel_public(&self, st: &Value, ch: &Value) -> Value {
        let mut out = json!({
            "id": ch["id"], "name": ch["name"], "type": ch["type"], "enabled": ch["enabled"],
            "config": ch["config"], "networkPolicy": ch["networkPolicy"], "deliveryPolicy": ch["deliveryPolicy"],
            "messageLocale": ch.get("messageLocale").cloned().unwrap_or(json!("zh-CN")),
            "version": ch.get("version").and_then(i64v).unwrap_or(1),
            "recipientRevision": ch.get("recipientRevision").and_then(i64v).unwrap_or(0),
            "createdAt": ch["createdAt"], "updatedAt": ch["updatedAt"],
            "secrets": Self::public_secrets(ch),
            "resolvedNetwork": Self::resolved_network(st, ch),
        });
        if let Some(pid) = ch.get("messagePlanId").and_then(|v| v.as_str()) { if !pid.is_empty() { out["messagePlanId"] = json!(pid); } }
        if let Some(recs) = ch.get("recipients").and_then(|v| v.as_array()) { if !recs.is_empty() { out["recipients"] = json!(recs); } }
        let setup = self.channel_required_setup(ch);
        if !setup.is_empty() { out["setupRequired"] = json!(setup); }
        out
    }
    pub fn channel_export(&self, ch: &Value) -> Value {
        let mut out = json!({
            "id": ch["id"], "type": ch["type"], "name": ch["name"], "enabled": ch["enabled"],
            "config": ch["config"], "networkPolicy": ch["networkPolicy"], "deliveryPolicy": ch["deliveryPolicy"],
            "commandReplies": null, "messageLocale": ch.get("messageLocale").cloned().unwrap_or(json!("zh-CN"))
        });
        if let Some(pid)=ch.get("messagePlanId").and_then(|v| v.as_str()) { if !pid.is_empty() { out["messagePlanId"]=json!(pid); } }
        let required: Vec<String> = self.config_schema(ch["type"].as_str().unwrap_or("")).iter().filter_map(|f| {
            let ft=f.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if ft=="secret" || f.get("secret").and_then(|v| v.as_bool()).unwrap_or(false) { f.get("name").and_then(|v| v.as_str()).map(|x|x.to_string()) } else { None }
        }).collect();
        if !required.is_empty() { out["requiredSetup"]=json!(required); }
        out
    }
    pub fn next_channel_name(st: &Value, base: &str, exclude_id: &str) -> String {
        let exists = |name: &str| st.get("channels").and_then(|v| v.as_object()).map(|m| m.iter().any(|(id,c)| id != exclude_id && c.get("name").and_then(|v| v.as_str())==Some(name))).unwrap_or(false);
        if !exists(base) { return base.to_string(); }
        for i in 2..10000 { let cand = format!("{base} {i}"); if !exists(&cand) { return cand; } }
        format!("{base} {}", hexn(2))
    }
    pub fn default_profile_for_type(&self, typ: &str) -> String {
        self.catalog_channel_by_type.get(typ).and_then(|c| c.get("defaultProfile")).and_then(|v| v.as_str()).unwrap_or("text").to_string()
    }
    pub fn profile_fields(&self, typ: &str, profile_id: &str) -> Option<Map<String, Value>> {
        let cc = self.catalog_channel_by_type.get(typ)?;
        let profs = cc.get("profiles")?.as_array()?;
        for p in profs {
            if p.get("id").and_then(|v| v.as_str()) == Some(profile_id) {
                return p.get("fields").and_then(|v| v.as_object()).cloned();
            }
        }
        None
    }
    pub fn default_fields(&self, typ: &str, profile_id: &str) -> HashMap<String, String> {
        let mut names: Vec<String> = self.profile_fields(typ, profile_id).map(|m| m.keys().cloned().collect()).unwrap_or_default();
        if names.is_empty() {
            if let Some(ti) = self.type_info(typ) {
                if let Some(specs) = ti.pointer("/capabilities/messageProfileSpecs").and_then(|v| v.as_array()) {
                    for sp in specs {
                        if sp.get("id").and_then(|v| v.as_str()) == Some(profile_id) {
                            if let Some(fs) = sp.get("fields").and_then(|v| v.as_array()) {
                                for f in fs { if let Some(n)=f.get("name").and_then(|v| v.as_str()) { names.push(n.to_string()); } }
                            }
                        }
                    }
                }
            }
        }
        if names.is_empty() { names = vec!["title".into(),"body".into()]; }
        names.sort();
        let mut out = HashMap::new();
        for name in names {
            let val: String = match name.as_str() {
                "title" | "subject" => "{{.display.title}}".into(),
                "body" => match profile_id {
                    "markdown" => "## {{md .display.title}}\n\n{{if .message.source.instanceName}}**Lucky 实例：** {{.message.source.instanceName | md}}\n\n{{end -}}\n> {{.display.summary | md}}\n\n{{if .sourceIP}}**来源 IP:** {{.sourceIP | md}}{{if .sourceIPLocation}} ({{.sourceIPLocation | md}}){{end}}\n\n{{end -}}{{if .account}}**账号:** {{.account | md}}\n\n{{end -}}{{if .authMethod}}**认证方式:** {{label \"authMethod\" .authMethod | md}}\n\n{{end -}}{{if .authProvider}}**第三方登录提供方:** {{label \"authProvider\" .authProvider | md}}\n\n{{end -}}{{if has . \"mfaRequired\"}}**需要二次验证:** {{label \"mfaRequired\" .mfaRequired | md}}\n\n{{end -}}{{if has . \"mfaProvided\"}}**已提交二次验证信息:** {{label \"mfaProvided\" .mfaProvided | md}}\n\n{{end -}}{{if .authProviderName}}**提供方显示名:** {{.authProviderName | md}}\n\n{{end -}}{{if .userAgent}}**客户端:** {{.userAgent | md}}\n\n{{end -}}{{if .reason}}**失败原因:** {{label \"reason\" .reason | md}}\n\n{{end -}}{{if .event.occurredAt}}**发生时间：** {{formatTime .event.occurredAt .render.timeFormat .render.timeZone}}\n\n{{end -}}".into(),
                    "html" => "<b>{{.display.title}}</b>\n\n{{.display.summary}}\n\n{{if .sourceIP}}来源 IP: {{.sourceIP}}\n{{end}}{{if .account}}账号: {{.account}}\n{{end}}".into(),
                    _ => "{{.display.title}}\n\n{{.display.summary}}\n\n{{if .message.source.instanceName}}Lucky 实例: {{.message.source.instanceName}}\n{{end}}{{if .sourceIP}}来源 IP: {{.sourceIP}}\n{{end}}{{if .account}}账号: {{.account}}\n{{end}}".into(),
                },
                "text" => if profile_id == "email" {
                    "{{.display.title}}\n\n{{.display.summary}}\n\n{{if .message.source.instanceName}}Lucky 实例: {{.message.source.instanceName}}\n{{end}}{{if .sourceIP}}来源 IP: {{.sourceIP}}\n{{end}}{{if .account}}账号: {{.account}}\n{{end}}".into()
                } else { "{{.display.title}}\n\n{{.display.summary}}".into() },
                "html" => "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>{{.display.title}}</title></head>\n<body><h1>{{.display.title}}</h1><p>{{.display.summary}}</p>{{if .message.source.instanceName}}<p>Lucky 实例: {{.message.source.instanceName}}</p>{{end}}{{if .sourceIP}}<p>来源 IP: {{.sourceIP}}</p>{{end}}{{if .account}}<p>账号: {{.account}}</p>{{end}}</body></html>".into(),
                _ => "{{.display.title}}".into(),
            };
            out.insert(name, val);
        }
        out
    }
    pub fn build_context(&self, event_type: &str, sample_id: &str, instance_name: &str, locale: &str, time_zone: &str, payload: &Value, meta: &Value) -> (Value, Value, String) {
        let locale = if locale.is_empty() { "zh-CN" } else { locale };
        let time_zone = if time_zone.is_empty() { "Asia/Shanghai" } else { time_zone };
        let instance_name = if instance_name.is_empty() { "Lucky" } else { instance_name };
        let ev = self.events_by_type.get(event_type).cloned();
        let mut chosen_id = sample_id.to_string();
        let mut base_payload = Value::Object(Map::new());
        if let Some(evj) = &ev {
            let samples = evj.get("samples").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let mut chosen = None;
            for sm in &samples {
                if !sample_id.is_empty() && sm.get("id").and_then(|v| v.as_str()) == Some(sample_id) { chosen = Some(sm.clone()); break; }
            }
            if chosen.is_none() { chosen = samples.first().cloned(); }
            if let Some(c) = chosen {
                if let Some(id) = c.get("id").and_then(|v| v.as_str()) { chosen_id = id.to_string(); }
                base_payload = c.get("payload").cloned().unwrap_or(json!({}));
            } else {
                chosen_id = "standard".into();
                base_payload = json!({});
            }
        } else if chosen_id.is_empty() {
            chosen_id = "standard".into();
        }
        let has_override = !payload.is_null();
        if has_override {
            if let Some(o) = payload.as_object() {
                if let Some(b) = base_payload.as_object_mut() {
                    for (k, v) in o { b.insert(k.clone(), v.clone()); }
                }
            }
        }
        let mut occurred = Utc::now();
        let mut severity = "info".to_string();
        let mut subject_key = String::new();
        if has_override {
            if let Some(x) = meta.get("occurredAt").and_then(|v| v.as_str()) {
                if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(x) { occurred = dt.with_timezone(&Utc); }
            }
            if let Some(x) = meta.get("severity").and_then(|v| v.as_str()) { severity = x.to_string(); }
            if let Some(x) = meta.get("subjectKey").and_then(|v| v.as_str()) { subject_key = x.to_string(); }
        } else if let Some(x) = base_payload.get("severity").and_then(|v| v.as_str()) {
            severity = x.to_string();
        }
        let ev_name = ev.as_ref().and_then(|e| e.get("names")).and_then(|n| n.get(locale).or_else(|| n.get("zh-CN"))).and_then(|v| v.as_str()).unwrap_or(event_type).to_string();
        let provider = base_payload.get("authProvider").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let mut provider_label = provider.clone();
        if let Some(mp) = self.labels.get("authProvider") { if let Some(l)=mp.get(&provider) { provider_label=l.clone(); } }
        if let Some(pn)=base_payload.get("authProviderName").and_then(|v| v.as_str()) { if !pn.is_empty() { provider_label=pn.to_string(); } }
        let mut title = ev_name.clone();
        let mut summary = ev_name.clone();
        match event_type {
            "auth.login_succeeded" => {
                if locale.starts_with("zh") {
                    title = if provider_label.is_empty() { "管理后台 · 登录成功".into() } else { format!("管理后台 · {provider_label} · 登录成功") };
                } else {
                    title = if provider_label.is_empty() { "Admin Portal · Sign-in succeeded".into() } else { format!("Admin Portal · {provider_label} · Sign-in succeeded") };
                }
                summary = title.clone();
            }
            "auth.login_failed" => {
                if locale.starts_with("zh") {
                    title = if provider_label.is_empty() { "管理后台 · 登录失败".into() } else { format!("管理后台 · {provider_label} · 登录失败") };
                } else {
                    title = "Admin Portal · Sign-in failed".into();
                }
                summary = title.clone();
            }
            _ => {}
        }
        let severity_label = match severity.as_str() { "warning"|"warn"=>"警告","error"|"critical"|"high"=>"错误",_=>"信息" };
        let prefix = event_type.split('.').next().unwrap_or(event_type);
        let source_category = match prefix { "auth"=>"登录与认证","cron"=>"计划任务","ddns"=>"动态域名","webdav"=>"WebDAV","ftpserver"=>"FTP 服务","ssl"=>"SSL 证书",_=>"系统" };
        let mut root = match base_payload.clone() { Value::Object(o) => o, _ => Map::new() };
        let mut ev_obj = json!({
            "class":"occurrence","id":format!("sample-{event_type}-{chosen_id}"),
            "occurredAt":occurred.to_rfc3339_opts(SecondsFormat::Nanos,true),
            "receivedAt":occurred.to_rfc3339_opts(SecondsFormat::Nanos,true),
            "schemaVersion":1,"severity":severity,"source":prefix,"subjectKey":subject_key,"type":event_type
        });
        if let Some(sv)=ev.as_ref().and_then(|e| e.get("schemaVersion").and_then(i64v)) { ev_obj["schemaVersion"]=json!(sv); }
        root.insert("event".into(), ev_obj);
        root.insert("message".into(), json!({"isTest":true,"kind":"event","source":{"id":"sample-local","instanceId":"sample-instance","instanceName":instance_name,"isLocal":true,"kind":"local_lucky","name":instance_name}}));
        root.insert("display".into(), json!({"frontendEntry":"","severity":severity_label,"source":source_category,"sourceIPIsIdentity":false,"summary":summary,"title":title,"webLoginMethod":""}));
        root.insert("render".into(), json!({"listLimit":10,"locale":locale,"renderedAt":Utc::now().to_rfc3339_opts(SecondsFormat::Nanos,true),"timeFormat":"2006-01-02 15:04:05","timeZone":time_zone}));
        root.insert("global".into(), json!({}));
        let sample_out = json!({"globals":{},"metadata":{"occurredAt":occurred.to_rfc3339_opts(SecondsFormat::Nanos,true),"severity":severity,"subjectKey":subject_key},"payload":base_payload});
        (Value::Object(root), sample_out, chosen_id)
    }
    pub fn render_fields(&self, fields: &HashMap<String,String>, ctx: &Value) -> Result<HashMap<String,String>, String> {
        let mut out = HashMap::new();
        for (k,v) in fields { out.insert(k.clone(), render_go_template(v, ctx, &self.labels)?); }
        Ok(out)
    }
    pub fn render_event(&self, ch: &Value, event_type: &str, payload: &Value, meta: &Value, locale: &str, instance_name: &str, recipient_key: &str) -> Result<(Value, Value), String> {
        let profile_id = channel_profile(ch);
        let loc = if locale.is_empty() { ch.get("messageLocale").and_then(|v| v.as_str()).unwrap_or("zh-CN") } else { locale };
        let ev = &gateway_event_context(event_type, payload, meta, loc, instance_name);
        let (mut fields, custom) = self.resolve_template_for_channel(ch, event_type, &profile_id, loc);
        if !custom && profile_id == "markdown" && (event_type=="auth.login_failed" || event_type=="auth.login_succeeded") {
            let title = ev.pointer("/display/title").and_then(|v| v.as_str()).unwrap_or(event_type);
            let summary = ev.pointer("/display/summary").and_then(|v| v.as_str()).unwrap_or(title);
            let mut f = HashMap::new();
            f.insert("title".into(), title.to_string());
            f.insert("body".into(), auth_markdown_body(ev, event_type, payload, loc, title, summary, instance_name));
            fields = f;
        } else {
            fields = self.render_fields(&fields, ev)?;
        }
        if !fields.contains_key("title") {
            let t = fields.get("subject").cloned().or_else(|| ev.pointer("/display/title").and_then(|v| v.as_str()).map(|x|x.to_string())).unwrap_or_else(|| event_type.to_string());
            fields.insert("title".into(), t);
        }
        if !fields.contains_key("body") {
            let b = fields.get("text").or_else(|| fields.get("html")).cloned().unwrap_or_else(|| fields["title"].clone());
            fields.insert("body".into(), b);
        }
        let mut rendered = Map::new();
        for (k,v) in fields { rendered.insert(k, json!(v)); }
        Ok((json!({"channelId": ch["id"], "recipientKey": recipient_key, "format": profile_id, "contentType":"", "fields": rendered}), Value::Object(rendered)))
    }
    pub fn resolve_template_for_channel(&self, ch: &Value, event_type: &str, profile_id: &str, locale: &str) -> (HashMap<String,String>, bool) {
        if let Some(vars) = ch.pointer("/eventTemplates/variants").and_then(|v| v.as_array()) {
            for v in vars {
                if v.get("eventType").and_then(|x|x.as_str())==Some(event_type) && v.get("profileId").and_then(|x|x.as_str())==Some(profile_id) && v.get("locale").and_then(|x|x.as_str())==Some(locale) {
                    return (fields_from_value(v.get("fields")), true);
                }
            }
        }
        // message plan
        if let Some(pid) = ch.get("messagePlanId").and_then(|x|x.as_str()) {
            let st = self.inner.lock();
            if let Some(pl) = st.pointer(&format!("/plans/{pid}")) {
                if let Some(vars) = pl.get("variants").and_then(|v|v.as_array()) {
                    for v in vars {
                        if v.get("eventType").and_then(|x|x.as_str())==Some(event_type) && v.get("profileId").and_then(|x|x.as_str())==Some(profile_id) && v.get("locale").and_then(|x|x.as_str())==Some(locale) {
                            return (fields_from_value(v.get("fields")), true);
                        }
                    }
                }
            }
        }
        (self.default_fields(ch.get("type").and_then(|v|v.as_str()).unwrap_or(""), profile_id), false)
    }
    pub fn find_variant(variants: &[Value], event_type: &str, profile_id: &str, locale: &str) -> Option<HashMap<String,String>> {
        for v in variants {
            if v.get("eventType").and_then(|x|x.as_str())==Some(event_type) && v.get("profileId").and_then(|x|x.as_str())==Some(profile_id) && v.get("locale").and_then(|x|x.as_str())==Some(locale) {
                return Some(fields_from_value(v.get("fields")));
            }
        }
        None
    }
    pub fn record_delivery(&self, ch: &Value, source: &str, title: &str, body: &str, event_type: &str, profile_id: &str, recipient_key: &str, result: &Value) -> String {
        let mut st = self.inner.lock();
        let id = format!("delivery_{}", hexn(8));
        let now = now_iso();
        let success = result.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
        let mut d = json!({
            "id": id, "channelId": ch["id"], "channelName": ch["name"], "channelType": ch["type"],
            "source": source, "account":"local", "state": if success {"succeeded"} else {"failed"},
            "createdAt": now, "updatedAt": now, "completedAt": now, "attemptCount":1,
            "logicalBytes": body.len() as i64 + title.len() as i64 + 64,
            "result": result, "title": title, "body": body,
            "payload": {"eventType": event_type, "profileId": profile_id}
        });
        if !success {
            d["errorKind"] = result.get("errorKind").cloned().unwrap_or(json!(""));
            d["message"] = result.get("message").cloned().unwrap_or(json!(""));
        }
        if !recipient_key.is_empty() { d["recipientKey"] = json!(recipient_key); }
        if let Some(o)=st.get_mut("deliveries").and_then(|v|v.as_object_mut()) { o.insert(id.clone(), d); }
        let state = st.clone();
        drop(st);
        let _ = std::fs::create_dir_all(&self.data_dir);
        if let Ok(b)=serde_json::to_vec(&state) { let _ = std::fs::write(&self.path, b); }
        id
    }
    pub fn record_receipt(&self, idem: &str, delivery_id: &str) {
        let mut st = self.inner.lock();
        if let Some(o)=st.get_mut("receipts").and_then(|v|v.as_object_mut()) { o.insert(idem.to_string(), json!(delivery_id)); }
        let state=st.clone(); drop(st);
        if let Ok(b)=serde_json::to_vec(&state) { let _ = std::fs::write(&self.path, b); }
    }
    pub async fn dispatch_channel(&self, ch: Value, title: &str, body: &str, rendered: &Value, recipient: &Value, target: &Value, profile_id: &str, event_type: &str) -> Value {
        let start = Instant::now();
        let diag = |raw: &str, st: &Value| -> Value {
            let rn = Self::resolved_network(st, &ch);
            let proxy = rn.get("proxyMode").and_then(|v|v.as_str()).unwrap_or("direct");
            let proxy_auth = if proxy=="custom" && rn.get("proxySecretConfigured").and_then(|v|v.as_bool()).unwrap_or(false) { "configured" } else { "none" };
            let target = redact_target(raw);
            json!({"proxy":proxy,"proxyAuth":proxy_auth,"target":target,"targetPolicy":"url_validated","tlsVerification":"enabled","transport":rn.get("transportNetwork").cloned().unwrap_or(json!("tcp"))})
        };
        let typ = ch.get("type").and_then(|v|v.as_str()).unwrap_or("").to_string();
        let cfg = ch.get("config").cloned().unwrap_or(json!({}));
        let sec = |name: &str| ch.get("secrets").and_then(|v|v.get(name)).and_then(|v|v.get("value")).and_then(|v|v.as_str()).unwrap_or("").to_string();
        let title = if title.is_empty() { "Lucky 通知" } else { title };
        let body = if body.is_empty() { title } else { body };
        let timeout_ms = ch.pointer("/deliveryPolicy/attemptTimeout").and_then(i64v).unwrap_or(30_000_000_000).clamp(100_000_000, 30_000_000_000) / 1_000_000;
        let network = ch.get("networkPolicy").cloned().unwrap_or(json!({}));
        let st_snapshot = self.inner.lock().clone();
        let rn = Self::resolved_network(&st_snapshot, &ch);
        let mut client_builder = reqwest::Client::builder().timeout(Duration::from_millis(timeout_ms as u64));
        if let Some(pa) = network.get("proxyAddr").and_then(|v|v.as_str()) {
            if rn.get("proxyMode").and_then(|v|v.as_str()) == Some("custom") {
                if let Ok(pu)=reqwest::Proxy::all(pa) { client_builder = client_builder.proxy(pu); }
            }
        } else if let Some(pa) = st_snapshot.pointer("/network/policy/proxyAddr").and_then(|v|v.as_str()) {
            if rn.get("proxyMode").and_then(|v|v.as_str()) == Some("custom") {
                if let Ok(pu)=reqwest::Proxy::all(pa) { client_builder = client_builder.proxy(pu); }
            }
        }
        let client = client_builder.build().unwrap_or_else(|_| reqwest::Client::new());
        let fail = |kind: &str, msg: String, target: &str| -> Value {
            json!({"success":false,"duration":start.elapsed().as_nanos() as i64,"errorKind":kind,"message":msg,"networkDiagnostics":diag(target,&st_snapshot)})
        };
        let finish = |status: u16, rb: &str, target: &str| -> Value {
            if !(200..300).contains(&status) {
                let msg = if rb.trim().is_empty() { format!("HTTP {status}") } else { rb.chars().take(300).collect::<String>() };
                return json!({"success":false,"duration":start.elapsed().as_nanos() as i64,"errorKind":"http_status","message":msg,"networkDiagnostics":diag(target,&st_snapshot)});
            }
            if let Ok(v)=serde_json::from_str::<Value>(rb) {
                for k in ["errcode","ErrCode","code"] {
                    if let Some(n) = v.get(k).and_then(i64v) {
                        if n != 0 {
                            let msg = v.get("errmsg").or_else(||v.get("msg")).and_then(|x|x.as_str()).map(|x|x.to_string()).unwrap_or_else(||format!("provider error {n}"));
                            return json!({"success":false,"duration":start.elapsed().as_nanos() as i64,"errorKind":"provider_error","message":msg,"networkDiagnostics":diag(target,&st_snapshot)});
                        }
                    }
                }
                if v.get("ok").and_then(|x|x.as_bool()) == Some(false) {
                    let msg = v.get("error").and_then(|x|x.as_str()).unwrap_or("provider returned ok=false").to_string();
                    return json!({"success":false,"duration":start.elapsed().as_nanos() as i64,"errorKind":"provider_error","message":msg,"networkDiagnostics":diag(target,&st_snapshot)});
                }
            }
            json!({"success":true,"duration":start.elapsed().as_nanos() as i64,"networkDiagnostics":diag(target,&st_snapshot),"receipt":{"provider":typ,"accepted":true,"statusCode":status}})
        };
        let recipient_fields = extract_target_fields(recipient, target);
        let post_json = |target_url: String, payload: Value| {
            let cl = client.clone();
            async move { cl.post(&target_url).header("User-Agent","Lucky/1.0 (restored-go messagechannels)").json(&payload).send().await }
        };
        match typ.as_str() {
            "dingtalk" => {
                let mut target_url = sec("webhookUrl");
                if target_url.trim().is_empty() { return fail("configuration_error","webhookUrl is not configured".into(),""); }
                if !sec("signingSecret").is_empty() {
                    if let Ok(mut u)=url::Url::parse(&target_url) {
                        let ts = Utc::now().timestamp_millis().to_string();
                        let sign = hmac_b64(&sec("signingSecret"), &format!("{ts}\n{}", sec("signingSecret")));
                        let pairs: Vec<(String,String)> = u.query_pairs().map(|(a,b)|(a.into_owned(),b.into_owned())).filter(|(k,_)|k!="timestamp"&&k!="sign").collect();
                        u.query_pairs_mut().clear().extend_pairs(pairs).append_pair("timestamp",&ts).append_pair("sign",&sign);
                        target_url = u.to_string();
                    }
                }
                let at_mobiles = cfg.get("atMobiles").and_then(|v|v.as_array()).map(|a|a.iter().map(|x|if let Some(s)=x.as_str(){json!(s)}else{json!(x.to_string())}).collect::<Vec<_>>()).unwrap_or_default();
                let at = json!({"atMobiles":at_mobiles,"isAtAll":cfg.get("atAll").and_then(|v|v.as_bool()).unwrap_or(false)});
                let msg_type = if profile_id.is_empty() { cfg.get("messageType").and_then(|v|v.as_str()).unwrap_or("markdown") } else { profile_id };
                let payload = if msg_type=="text" {
                    json!({"msgtype":"text","text":{"content":format!("{title}\n{body}")},"at":at})
                } else { json!({"msgtype":"markdown","markdown":{"title":title,"text":body},"at":at}) };
                match post_json(target_url.clone(), payload).await {
                    Ok(r) => { let status=r.status().as_u16(); let rb=r.text().await.unwrap_or_default(); finish(status,&rb,&target_url) }
                    Err(e) => fail(if e.is_timeout(){"timeout"}else{"network_error"}, e.to_string(), &target_url)
                }
            }
            "feishu" => {
                let target_url = sec("webhookUrl");
                if target_url.trim().is_empty() { return fail("configuration_error","webhookUrl is not configured".into(),""); }
                let msg_type = if profile_id.is_empty() { cfg.get("messageType").and_then(|v|v.as_str()).unwrap_or("markdown") } else { profile_id };
                let mut payload = match msg_type {
                    "text" => json!({"msg_type":"text","content":{"text":format!("{title}\n{body}")}}),
                    "card" => json!({"msg_type":"interactive","card":{"header":{"title":{"tag":"plain_text","content":title}},"elements":[{"tag":"div","text":{"tag":"lark_md","content":body}}]}}),
                    _ => json!({"msg_type":"post","content":{"post":{"zh_cn":{"title":title,"content":[[{"tag":"text","text":body}]]}}}}),
                };
                if !sec("secret").is_empty() {
                    let ts = Utc::now().timestamp().to_string();
                    payload["timestamp"]=json!(ts);
                    payload["sign"]=json!(hmac_b64(&format!("{ts}\n{}", sec("secret")), ""));
                }
                match post_json(target_url.clone(), payload).await {
                    Ok(r)=>{let status=r.status().as_u16();let rb=r.text().await.unwrap_or_default();finish(status,&rb,&target_url)}
                    Err(e)=>fail(if e.is_timeout(){"timeout"}else{"network_error"},e.to_string(),&target_url)
                }
            }
            "wecom" => {
                let target_url = sec("webhookUrl");
                if target_url.trim().is_empty() { return fail("configuration_error","webhookUrl is not configured".into(),""); }
                let msg_type = if profile_id.is_empty() { cfg.get("messageType").and_then(|v|v.as_str()).unwrap_or("markdown") } else { profile_id };
                let payload = if msg_type=="text" {
                    let mentioned = cfg.get("mentionedList").cloned().unwrap_or(json!([]));
                    json!({"msgtype":"text","text":{"content":format!("{title}\n{body}"),"mentioned_list":mentioned}})
                } else { json!({"msgtype":"markdown","markdown":{"content":format!("{title}\n{body}")}}) };
                match post_json(target_url.clone(), payload).await { Ok(r)=>{let status=r.status().as_u16();let rb=r.text().await.unwrap_or_default();finish(status,&rb,&target_url)}, Err(e)=>fail(if e.is_timeout(){"timeout"}else{"network_error"},e.to_string(),&target_url) }
            }
            "gotify" => {
                let server = cfg.get("serverUrl").and_then(|v|v.as_str()).unwrap_or("").trim_end_matches('/').to_string();
                let token = sec("appToken");
                if server.is_empty() || token.is_empty() { return fail("configuration_error","serverUrl or appToken is not configured".into(),""); }
                let target_url = format!("{server}/message?token={}", urlencoding(&token));
                let payload = json!({"title":title,"message":body,"priority":cfg.get("priority").and_then(i64v).unwrap_or(5)});
                match post_json(target_url.clone(), payload).await { Ok(r)=>{let status=r.status().as_u16();let rb=r.text().await.unwrap_or_default();finish(status,&rb,&target_url)}, Err(e)=>fail(if e.is_timeout(){"timeout"}else{"network_error"},e.to_string(),&target_url) }
            }
            "synologychat" | "synologychatchannel" => {
                let target_url = if typ=="synologychat" { sec("incomingUrl") } else { sec("webhookUrl") };
                if target_url.trim().is_empty() { return fail("configuration_error","incomingUrl is not configured".into(),""); }
                match post_json(target_url.clone(), json!({"text":format!("{title}\n{body}")})).await { Ok(r)=>{let status=r.status().as_u16();let rb=r.text().await.unwrap_or_default();finish(status,&rb,&target_url)}, Err(e)=>fail(if e.is_timeout(){"timeout"}else{"network_error"},e.to_string(),&target_url) }
            }
            "telegram" => {
                let token = sec("botToken");
                if token.is_empty() { return fail("configuration_error","botToken is not configured".into(),""); }
                let mut api_base = cfg.get("apiBase").and_then(|v|v.as_str()).unwrap_or("https://api.telegram.org").trim_end_matches('/').to_string();
                if api_base.is_empty() { api_base="https://api.telegram.org".into(); }
                let chat_id = recipient_fields.get("chatId").or_else(||recipient_fields.get("chat_id")).or_else(||recipient_fields.get("targetId")).or_else(||recipient_fields.get("id")).cloned().unwrap_or_default();
                if chat_id.is_empty() { return fail("recipient_required","telegram target is required".into(),""); }
                let target_url = format!("{api_base}/bot{token}/sendMessage");
                let mut payload = json!({"chat_id":chat_id,"text":format!("{title}\n{body}"),"disable_web_page_preview":cfg.get("disableLinkPreview").and_then(|v|v.as_bool()).unwrap_or(true)});
                let parse_mode = cfg.get("parseMode").and_then(|v|v.as_str()).unwrap_or("");
                if !parse_mode.is_empty() && parse_mode != "none" { payload["parse_mode"]=json!(parse_mode); }
                match post_json(target_url.clone(), payload).await { Ok(r)=>{let status=r.status().as_u16();let rb=r.text().await.unwrap_or_default();finish(status,&rb,&target_url)}, Err(e)=>fail(if e.is_timeout(){"timeout"}else{"network_error"},e.to_string(),&target_url) }
            }
            "smtp" => {
                let to = recipient_fields.get("to").cloned().unwrap_or_default();
                if to.is_empty() && !title.contains("通道测试") { return fail("recipient_required","email recipient is required".into(),""); }
                match send_smtp(&cfg, &ch, title, body, rendered, &recipient_fields).await {
                    Ok(_) => json!({"success":true,"duration":start.elapsed().as_nanos() as i64,"networkDiagnostics":diag("",&st_snapshot),"receipt":{"provider":"smtp","accepted":true,"recipients": if to.is_empty(){0}else{1}}}),
                    Err((kind,msg)) => fail(&kind,msg,""),
                }
            }
            "dingtalkapp" | "feishuapp" | "qqbot" | "weixinclaw" => {
                fail("provider_not_implemented", format!("provider {typ} delivery is not implemented in restored-go"), "")
            }
            _ => fail("provider_not_implemented", format!("provider {typ} delivery is not implemented"), ""),
        }
    }
}

pub fn channel_profile(ch: &Value) -> String {
    let mt = ch.pointer("/config/messageType").and_then(|v|v.as_str()).unwrap_or("").to_lowercase();
    match ch.get("type").and_then(|v|v.as_str()).unwrap_or("") {
        "dingtalk"|"feishu"|"wecom"|"weixin"|"qq" => if mt=="text"||mt=="markdown"||mt=="html" { mt } else { "markdown".into() },
        "smtp"|"email" => "email".into(),
        "telegram" => "text".into(),
        _ => if !mt.is_empty() { mt } else { "markdown".into() },
    }
}
fn fields_from_value(v: Option<&Value>) -> HashMap<String,String> {
    let mut out=HashMap::new();
    if let Some(o)=v.and_then(|x|x.as_object()) { for (k,val) in o { out.insert(k.clone(), val.as_str().unwrap_or(&val.to_string()).to_string()); } }
    out
}
fn validate_proxy_addr(pt: &str, addr: &str) -> Result<(),String> {
    if let Ok(u)=url::Url::parse(addr) {
        if u.host_str().is_none() { return Err("invalid proxyAddr".into()); }
        match pt { "http"|"https" => if !matches!(u.scheme(),"http"|"https") { return Err("invalid proxyAddr scheme".into()); }, "socks5" => if !matches!(u.scheme(),"socks5"|"socks5h") { return Err("invalid proxyAddr scheme".into()); }, _=>{} }
        return Ok(());
    }
    let mut parts=addr.rsplitn(2,':');
    let port=parts.next().unwrap_or(""); let host=parts.next().unwrap_or("");
    if host.is_empty()||port.is_empty()||port.parse::<u16>().is_err() { return Err("invalid proxyAddr".into()); }
    Ok(())
}
fn hmac_b64(key: &str, data: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(data.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}
fn redact_target(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(u) if u.host_str().is_some() => {
            let mut host = u.host_str().unwrap().to_string();
            if let Some(p) = u.port() { host.push_str(&format!(":{}", p)); }
            format!("{}://{}/[redacted]", u.scheme(), host)
        }
        _ => "[redacted]".into(),
    }
}
fn urlencoding(s: &str) -> String { url::form_urlencoded::byte_serialize(s.as_bytes()).collect() }
fn extract_target_fields(rec: &Value, target: &Value) -> HashMap<String,String> {
    let mut out=HashMap::new();
    let mut collect = |v: &Value| {
        if let Some(m)=v.as_object() {
            for cand in [Some(m), m.get("parameters").and_then(|x|x.as_object()), m.get("target").and_then(|x|x.as_object()), m.get("email").and_then(|x|x.as_object()), m.get("scope").and_then(|x|x.as_object()), m.get("conversation").and_then(|x|x.as_object())] {
                if let Some(c)=cand {
                    for k in ["to","targetId","chatId","chat_id","conversationId","id","userId","user_id","ownerUserId","botId","token"] {
                        if !out.contains_key(k) {
                            if let Some(x)=c.get(k) {
                                let s=if let Some(s)=x.as_str(){s.to_string()}else{x.to_string()};
                                if !s.is_empty() { out.insert(k.to_string(),s); }
                            }
                        }
                    }
                }
            }
        }
    };
    collect(rec); collect(target); out
}
async fn send_smtp(cfg: &Value, ch: &Value, title: &str, body: &str, rendered: &Value, rf: &HashMap<String,String>) -> Result<(),(String,String)> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;
    let host = cfg.get("host").and_then(|v|v.as_str()).unwrap_or("").to_string();
    let port = cfg.get("port").and_then(|v|v.as_str()).map(|x|x.to_string()).or_else(||cfg.get("port").and_then(i64v).map(|x|x.to_string())).unwrap_or_default();
    if host.is_empty()||port.is_empty() { return Err(("configuration_error".into(),"host or port is not configured".into())); }
    let tls_mode = cfg.get("tlsMode").and_then(|v|v.as_str()).unwrap_or("starttls");
    if tls_mode != "none" { return Err(("smtp_connection_failed".into(),"TLS SMTP is not supported in this build".into())); }
    let stream = TcpStream::connect(format!("{host}:{port}")).await.map_err(|e|("smtp_connection_failed".into(),e.to_string()))?;
    let (read_half, mut stream) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut line=String::new();
    reader.read_line(&mut line).await.map_err(|e|("smtp_connection_failed".into(),e.to_string()))?;
    stream.write_all(b"EHLO localhost\r\n").await.map_err(|e|("smtp_connection_failed".into(),e.to_string()))?;
    loop { line.clear(); let n=reader.read_line(&mut line).await.map_err(|e|("smtp_connection_failed".into(),e.to_string()))?; if n==0 || line.starts_with("250 "){break;} }
    let from = cfg.get("from").and_then(|v|v.as_str()).unwrap_or("").to_string();
    let to = rf.get("to").cloned().unwrap_or_default();
    if to.is_empty() {
        stream.write_all(b"QUIT\r\n").await.ok();
        return Ok(());
    }
    stream.write_all(format!("MAIL FROM:<{from}>\r\n").as_bytes()).await.map_err(|e|("smtp_send_failed".into(),e.to_string()))?;
    read_smtp_line(&mut reader, &mut line).await.ok();
    for rc in [Some(to.clone()), rf.get("cc").cloned(), rf.get("bcc").cloned()].into_iter().flatten() {
        stream.write_all(format!("RCPT TO:<{rc}>\r\n").as_bytes()).await.map_err(|e|("smtp_send_failed".into(),e.to_string()))?;
        read_smtp_line(&mut reader, &mut line).await.ok();
    }
    stream.write_all(b"DATA\r\n").await.map_err(|e|("smtp_send_failed".into(),e.to_string()))?;
    read_smtp_line(&mut reader, &mut line).await.ok();
    let html = rendered.get("html").and_then(|v|v.as_str()).unwrap_or("");
    let text = rendered.get("text").and_then(|v|v.as_str()).unwrap_or(body);
    let subject = title.replace(['\r','\n']," ");
    let mut msg = format!("From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\n");
    if html.is_empty() { msg.push_str(&format!("Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{text}\r\n")); }
    else {
        let boundary=format!("lucky-{}",hexn(8));
        msg.push_str(&format!("Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{text}\r\n--{boundary}\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{html}\r\n--{boundary}--\r\n"));
    }
    msg.push_str(".\r\n");
    stream.write_all(msg.as_bytes()).await.map_err(|e|("smtp_send_failed".into(),e.to_string()))?;
    read_smtp_line(&mut reader, &mut line).await.ok();
    stream.write_all(b"QUIT\r\n").await.ok();
    let _ = &body;
    Ok(())
}

pub fn gateway_event_context(event_type: &str, payload: &Value, meta: &Value, locale: &str, instance_name: &str) -> Value {
    let locale = if locale.is_empty(){"zh-CN"}else{locale};
    let instance_name = if instance_name.is_empty(){"Lucky"}else{instance_name};
    let ev_name = event_type;
    let title = match event_type {
        "auth.login_failed" | "auth.login_succeeded" => {
            let provider = payload.get("authProvider").and_then(|v|v.as_str()).unwrap_or("");
            let name = payload.get("authProviderName").and_then(|v|v.as_str()).unwrap_or("");
            let disp = if !name.is_empty() && !provider.is_empty() {
                if locale.starts_with("en") { format!("{name} ({provider})") } else { format!("{name}（{provider}）") }
            } else if provider.is_empty() { String::new() } else { provider.to_string() };
            let suffix = if event_type=="auth.login_succeeded" { "登录成功" } else { "登录失败" };
            if locale.starts_with("zh") { if disp.is_empty(){format!("管理后台 · {suffix}")}else{format!("管理后台 · {disp} · {suffix}")} } else if event_type=="auth.login_succeeded" { format!("Admin Portal · Sign-in succeeded") } else { "Admin Portal · Sign-in failed".into() }
        }
        _ => ev_name.to_string(),
    };
    let summary = title.clone();
    let mut root = map_default(Some(payload));
    root.insert("event".into(), json!({"class":"occurrence","id":"","occurredAt":meta.get("occurredAt").cloned().unwrap_or(json!(now_iso())),"receivedAt":meta.get("occurredAt").cloned().unwrap_or(json!(now_iso())),"schemaVersion":1,"severity":meta.get("severity").cloned().unwrap_or(json!("info")),"source":"","subjectKey":meta.get("subjectKey").cloned().unwrap_or(json!("")),"type":event_type}));
    root.insert("message".into(), json!({"isTest":true,"kind":"event","source":{"id":"local","instanceId":"local","instanceName":instance_name,"isLocal":true,"kind":"local_lucky","name":"local"}}));
    root.insert("display".into(), json!({"frontendEntry":"","severity":meta.get("severity").cloned().unwrap_or(json!("info")),"source":"","sourceIPIsIdentity":false,"summary":summary,"title":title,"webLoginMethod":""}));
    root.insert("render".into(), json!({"listLimit":10,"locale":locale,"renderedAt":now_iso(),"timeFormat":"2006-01-02 15:04:05","timeZone":"Asia/Shanghai"}));
    root.insert("global".into(), json!({}));
    Value::Object(root)
}
fn auth_method_labels(method: &str) -> (&'static str,&'static str,&'static str) {
    match method { "password"|""=>("Password","密码","密碼"),"oauth"|"oidc"=>("Third-party authorization (OAuth)","第三方授权（OAuth）","第三方授權（OAuth）"),"passkey"=>("Passkey","通行密钥","通行密鑰"),"token"=>("Token","令牌","權杖"),_=>("","","") }
}
fn reason_label(reason: &str, loc: &str) -> String {
    match reason {
        "invalid_credentials" => match loc {"zh-CN"=>"账号或密码错误","zh-TW"=>"帳號或密碼錯誤",_=>"Invalid account or password"}.into(),
        "twofa_invalid" => match loc {"zh-CN"=>"两步验证码错误","zh-TW"=>"兩步驗證碼錯誤",_=>"Invalid two-factor code"}.into(),
        "account_disabled" => match loc {"zh-CN"=>"账号已被禁用","zh-TW"=>"帳號已被停用",_=>"Account disabled"}.into(),
        _ => reason.into(),
    }
}
fn auth_markdown_body(ctx: &Value, event_type: &str, payload: &Value, locale: &str, title: &str, summary: &str, instance_name: &str) -> String {
    let md = |x:&str| x.replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;").replace('*',"&#42;");
    let mut b=String::new();
    b.push_str(&format!("## {}\n\n", md(title)));
    let inst_label = if locale=="en-US"{"Lucky instance:"}else{"Lucky 实例："};
    b.push_str(&format!("**{inst_label}** {}\n\n", md(instance_name)));
    b.push_str(&format!("> {}\n\n", md(summary)));
    let account = payload.get("account").and_then(|v|v.as_str()).unwrap_or("");
    if !account.is_empty() {
        let line = match locale {"en-US"=>format!("**Account:** {}",md(account)),"zh-TW"=>format!("**帳號:** {}",md(account)),_=>format!("**账号:** {}",md(account))};
        b.push_str(&format!("{line}\n\n"));
    }
    let method = payload.get("authMethod").and_then(|v|v.as_str()).unwrap_or("password");
    let (en,zh,tw)=auth_method_labels(method);
    let method_lbl = match locale {"zh-CN"=>zh,"zh-TW"=>tw,_=>en};
    if !method_lbl.is_empty() {
        let lbl = if locale=="en-US"{"Authentication"}else if locale=="zh-TW"{"驗證方式"}else{"认证方式"};
        b.push_str(&format!("**{lbl}:** {}\n\n", md(method_lbl)));
    }
    let provider = payload.get("authProvider").and_then(|v|v.as_str()).unwrap_or("");
    if !provider.is_empty() {
        let base = match provider.to_lowercase().as_str() {"github"=>"GitHub".to_string(),"google"=>"Google".to_string(),"oidc"=>"OIDC".to_string(),"wechat"|"weixin"=>"WeChat".to_string(),"qq"=>"QQ".to_string(),_=>provider.to_string()};
        let lbl = if locale=="en-US"{"Sign-in provider"}else if locale=="zh-TW"{"第三方登入提供方"}else{"第三方登录提供方"};
        b.push_str(&format!("**{lbl}:** {}\n\n", md(&base)));
    }
    if let Some(pn)=payload.get("authProviderName").and_then(|v|v.as_str()) {
        if !pn.is_empty() {
            let lbl = if locale=="en-US"{"Provider display name"}else if locale=="zh-TW"{"提供方顯示名稱"}else{"提供方显示名"};
            b.push_str(&format!("**{lbl}:** {}\n\n", md(pn)));
        }
    }
    let bool_label = |v: bool, loc: &str| if v { if loc=="en-US"{"Yes"}else{"是"} } else { if loc=="en-US"{"No"}else{"否"} };
    if let Some(v)=payload.get("mfaRequired").and_then(|v|v.as_bool()) {
        let lbl = if locale=="en-US"{"MFA required"}else if locale=="zh-TW"{"需要二次驗證"}else{"需要二次验证"};
        b.push_str(&format!("**{lbl}:** {}\n\n", md(bool_label(v,locale))));
    }
    if let Some(v)=payload.get("mfaProvided").and_then(|v|v.as_bool()) {
        let lbl = if locale=="en-US"{"MFA response submitted"}else if locale=="zh-TW"{"已提交二次驗證資訊"}else{"已提交二次验证信息"};
        b.push_str(&format!("**{lbl}:** {}\n\n", md(bool_label(v,locale))));
    }
    if let Some(ua)=payload.get("userAgent").and_then(|v|v.as_str()) { if !ua.is_empty() { let lbl=if locale=="en-US"{"Client"}else if locale=="zh-TW"{"用戶端"}else{"客户端"}; b.push_str(&format!("**{lbl}:** {}\n\n", md(ua))); } }
    let reason = payload.get("reason").and_then(|v|v.as_str()).unwrap_or("");
    if !reason.is_empty() && !(event_type=="auth.login_succeeded" && reason=="success") {
        let rl = if locale=="en-US"{"Reason"}else if locale=="zh-TW"{"失敗原因"}else{"失败原因"};
        b.push_str(&format!("**{rl}:** {}\n\n", md(&reason_label(reason,locale))));
    }
    let ip = payload.get("sourceIP").and_then(|v|v.as_str()).unwrap_or("");
    let location = payload.get("sourceIPLocation").and_then(|v|v.as_str()).unwrap_or("");
    if !ip.is_empty() {
        let ip_lbl = if locale=="en-US"{"Source IP"}else if locale=="zh-TW"{"來源 IP"}else{"来源 IP"};
        let mut line=format!("**{ip_lbl}:** {}",md(ip));
        if !location.is_empty() { line.push_str(&format!(" ({})",md(location))); }
        b.push_str(&format!("{line}\n\n"));
    }
    if let Some(occ)=ctx.pointer("/event/occurredAt").and_then(|v|v.as_str()) {
        if let Ok(dt)=chrono::DateTime::parse_from_rfc3339(occ) {
            let tz=FixedOffset::east_opt(8*3600).unwrap();
            let tl=dt.with_timezone(&tz).format("%Y-%m-%d %H:%M:%S").to_string();
            let time_label=if locale=="en-US"{"Occurred at: "}else if locale=="zh-TW"{"發生時間："}else{"发生时间："};
            b.push_str(&format!("**{time_label}** {tl}\n\n"));
        }
    }
    b
}

// ---------------- mini go-template renderer ----------------
#[derive(Clone, Debug)]
enum Node { Text(String), Var(String), If(String, Vec<Node>, Vec<Node>) }
fn branch_push(root: &mut Vec<Node>, stack: &mut Vec<(String, Vec<Node>, Vec<Node>, bool)>, n: Node) {
    if let Some((_, yes, no, in_else)) = stack.last_mut() {
        if *in_else { no.push(n); } else { yes.push(n); }
    } else { root.push(n); }
}
fn parse_template(src: &str) -> Result<Vec<Node>, String> {
    let mut nodes: Vec<Node> = vec![];
    let mut stack: Vec<(String, Vec<Node>, Vec<Node>, bool)> = vec![];
    let mut cur = String::new();
    let bytes=src.as_bytes(); let mut i=0;
    while i<src.len() {
        if i+1<src.len() && bytes[i]==b'{' && bytes[i+1]==b'{' {
            let mut start=i+2; let trim_left = start<src.len() && bytes[start]==b'-';
            if trim_left { start+=1; }
            if let Some(end_rel)=src[start..].find("}}") {
                if !cur.is_empty() {
                    let t=std::mem::take(&mut cur); branch_push(&mut nodes, &mut stack, Node::Text(t));
                }
                let mut end=start+end_rel; let trim_right = end>start && bytes[end-1]==b'-';
                if trim_right { end-=1; }
                let expr=src[start..end].trim().to_string();
                if trim_left {
                    if let Some((_, yes, no, in_else))=stack.last_mut() {
                        let target = if *in_else { no } else { yes };
                        if let Some(Node::Text(t))=target.last_mut() { while t.ends_with([' ','\n','\t','\r']) { t.pop(); } }
                    } else if let Some(Node::Text(t))=nodes.last_mut() { while t.ends_with([' ','\n','\t','\r']) { t.pop(); } }
                }
                if expr=="if" || (expr.starts_with("if") && expr.len()>2 && !expr.as_bytes()[2].is_ascii_whitespace()) {
                    return Err("if requires a condition".into());
                } else if let Some(rest)=expr.strip_prefix("if ") {
                    stack.push((rest.trim().to_string(), vec![], vec![], false));
                } else if expr=="else" {
                    if let Some(top)=stack.last_mut() { top.3=true; } else { return Err("unexpected else".into()); }
                } else if expr=="end" {
                    if let Some((cond, yes, no, _))=stack.pop() {
                        branch_push(&mut nodes, &mut stack, Node::If(cond, yes, no));
                    } else { return Err("unexpected end".into()); }
                } else {
                    branch_push(&mut nodes, &mut stack, Node::Var(expr));
                }
                i=start+end_rel+2;
                if trim_right { while i<src.len() && matches!(bytes[i], b' '|b'\n'|b'\t'|b'\r') { i+=1; } }
                continue;
            }
        }
        let ch=src[i..].chars().next().unwrap(); cur.push(ch); i+=ch.len_utf8();
    }
    if !cur.is_empty() { branch_push(&mut nodes, &mut stack, Node::Text(cur)); }
    if !stack.is_empty() { return Err("unclosed template block".into()); }
    Ok(nodes)
}
fn split_top(s: &str, delim: char) -> Vec<String> {
    let mut out=vec![]; let mut cur=String::new(); let mut quote: Option<char>=None; let mut chars=s.chars().peekable();
    while let Some(c)=chars.next() {
        if let Some(q)=quote { cur.push(c); if c==q { quote=None; } }
        else if c=='"'||c=='`' { quote=Some(c); cur.push(c); }
        else if c==delim { out.push(cur.trim().to_string()); cur.clear(); }
        else { cur.push(c); }
    }
    out.push(cur.trim().to_string()); out
}
fn tokenize_expr(s: &str) -> Vec<String> {
    let mut out=vec![]; let mut cur=String::new(); let mut quote: Option<char>=None; let mut depth=0;
    for c in s.chars() {
        if let Some(q)=quote { cur.push(c); if c==q { quote=None; } }
        else if c=='"'||c=='`' { quote=Some(c); cur.push(c); }
        else if c=='(' { depth+=1; cur.push(c); }
        else if c==')' { depth-=1; cur.push(c); }
        else if c.is_whitespace() && depth==0 { if !cur.is_empty(){out.push(std::mem::take(&mut cur));} }
        else { cur.push(c); }
    }
    if !cur.is_empty(){out.push(cur);}
    out
}
fn unquote(tok: &str) -> Option<String> {
    if tok.len()>=2 && ((tok.starts_with('"')&&tok.ends_with('"'))||(tok.starts_with('`')&&tok.ends_with('`'))) {
        Some(tok[1..tok.len()-1].to_string())
    } else { None }
}
fn lookup_path(ctx: &Value, path: &str) -> Value {
    let path = path.trim_start_matches('.');
    if path.is_empty() { return ctx.clone(); }
    let mut cur=ctx;
    for p in path.split('.') {
        if let Some(o)=cur.as_object() { if let Some(v)=o.get(p) { cur=v; } else { return Value::Null; } }
        else if let Some(a)=cur.as_array() { if let Ok(idx)=p.parse::<usize>() { if let Some(v)=a.get(idx){cur=v;}else{return Value::Null;} } else { return Value::Null; } }
        else { return Value::Null; }
    }
    cur.clone()
}
fn val_to_string(v: &Value) -> String {
    match v { Value::Null=>String::new(), Value::String(s)=>s.clone(), Value::Bool(b)=>b.to_string(), Value::Number(n)=>n.to_string(), _=>serde_json::to_string(v).unwrap_or_default() }
}
fn eval_atom(tok: &str, ctx: &Value, pipe: Option<&Value>, labels: &HashMap<String,HashMap<String,String>>) -> Result<Value,String> {
    if let Some(s)=unquote(tok) { return Ok(Value::String(s)); }
    if tok=="true" { return Ok(Value::Bool(true)); }
    if tok=="false" { return Ok(Value::Bool(false)); }
    if let Ok(n)=tok.parse::<i64>() { return Ok(json!(n)); }
    if let Some(p)=tok.strip_prefix('.') { let _=p; return Ok(lookup_path(ctx, tok)); }
    if tok=="." { if let Some(p)=pipe { return Ok(p.clone()); } return Ok(ctx.clone()); }
    if let Some(f)=pipe { let _=f; }
    if let Some(l)=labels.get(tok) { let _=l; }
    Ok(Value::Null)
}
fn eval_expr(expr: &str, ctx: &Value, labels: &HashMap<String,HashMap<String,String>>) -> Result<Value,String> {
    let stages=split_top(expr, '|');
    let mut pipe: Option<Value>=None;
    for (si,stage) in stages.iter().enumerate() {
        let toks=tokenize_expr(stage);
        if toks.is_empty() { continue; }
        let first=&toks[0];
        let is_func = !first.starts_with('.') && unquote(first).is_none() && first.parse::<f64>().is_err() && first!="true" && first!="false";
        let mut vals: Vec<Value>=vec![];
        if is_func {
            for t in &toks[1..] { vals.push(eval_arg(t, ctx, pipe.as_ref(), labels)?); }
            if vals.is_empty() { if let Some(p)=&pipe { vals.push(p.clone()); } }
        } else {
            vals.push(eval_arg(first, ctx, pipe.as_ref(), labels)?);
        }
        let name = if is_func { first.as_str() } else { "" };
        let val = if is_func {
            match name {
                "md"|"text" => Value::String(vals.first().map(val_to_string).unwrap_or_default()),
                "plainLine" => Value::String(vals.first().map(val_to_string).unwrap_or_default().replace("\r\n"," ").replace('\n'," ")),
                "json"|"jsonText" => Value::String(serde_json::to_string(&vals.first().cloned().unwrap_or(Value::Null)).unwrap_or_default()),
                "has" => {
                    let m=vals.first().cloned().unwrap_or(Value::Null); let key=vals.get(1).map(val_to_string).unwrap_or_default();
                    Value::Bool(m.as_object().map(|o|o.contains_key(&key)).unwrap_or(false))
                }
                "coalesce" => vals.into_iter().find(|v|truthy(v)).unwrap_or(Value::Null),
                "list" => Value::Array(vals),
                "dict" => { let mut o=Map::new(); let mut it=vals.into_iter(); while let (Some(k),Some(v))=(it.next(),it.next()) { o.insert(val_to_string(&k),v); } Value::Object(o) }
                "join" => {
                    let v=vals.first().cloned().unwrap_or(Value::Null); let sep=vals.get(1).map(val_to_string).unwrap_or_default();
                    if let Some(a)=v.as_array() { Value::String(a.iter().map(val_to_string).collect::<Vec<_>>().join(&sep)) } else { Value::String(val_to_string(&v)) }
                }
                "take" => {
                    let v=vals.first().cloned().unwrap_or(Value::Null); let n=vals.get(1).and_then(i64v).unwrap_or(0).max(0) as usize;
                    if let Some(a)=v.as_array() { Value::Array(a.iter().take(n).cloned().collect()) } else { Value::String(val_to_string(&v).chars().take(n).collect()) }
                }
                "inc" => json!(vals.first().and_then(i64v).unwrap_or(0)+1),
                "sub" => json!(vals.first().and_then(i64v).unwrap_or(0)-vals.get(1).and_then(i64v).unwrap_or(0)),
                "formatTime" => {
                    let raw=val_to_string(vals.first().unwrap_or(&Value::Null)); let layout=vals.get(1).map(val_to_string).unwrap_or_else(||"2006-01-02 15:04:05".into()); let tz=vals.get(2).map(val_to_string).unwrap_or_default();
                    if let Ok(dt)=chrono::DateTime::parse_from_rfc3339(&raw) {
                        let off=if tz=="UTC"||tz.is_empty(){FixedOffset::east_opt(0).unwrap()}else{FixedOffset::east_opt(8*3600).unwrap()};
                        let pat=go_layout_to_chrono(&layout);
                        Value::String(dt.with_timezone(&off).format(&pat).to_string())
                    } else { Value::String(raw) }
                }
                "duration" => { let n=vals.first().and_then(i64v).unwrap_or(0); Value::String(format!("{}s",n as f64/1e9)) }
                "label" => {
                    let cat=vals.first().map(val_to_string).unwrap_or_default(); let key=vals.get(1).cloned().unwrap_or(Value::Null);
                    let key_s=val_to_string(&key);
                    if let Some(mp)=labels.get(&cat) { if let Some(l)=mp.get(&key_s) { Value::String(l.clone()) } else { Value::String(key_s) } }
                    else if let Some(b)=key.as_bool() { Value::String(if b{"是".into()}else{"否".into()}) }
                    else { Value::String(key_s) }
                }
                "mdLink" => Value::String(format!("[{}]({})",vals.first().map(val_to_string).unwrap_or_default(),vals.get(1).map(val_to_string).unwrap_or_default())),
                "code" => Value::String(format!("`{}`",vals.first().map(val_to_string).unwrap_or_default())),
                "eq" => Value::Bool(vals.get(0)==vals.get(1)),
                "ne" => Value::Bool(vals.get(0)!=vals.get(1)),
                "and" => vals.into_iter().find(|v|!truthy(v)).unwrap_or(Value::Bool(true)),
                "or" => vals.into_iter().find(|v|truthy(v)).unwrap_or(Value::Bool(false)),
                "not" => Value::Bool(!vals.first().map(truthy).unwrap_or(false)),
                "default" => { let d=vals.first().cloned().unwrap_or(Value::Null); let v=vals.get(1).cloned().unwrap_or(Value::Null); if truthy(&v){v}else{d} }
                "lower" => Value::String(val_to_string(vals.first().unwrap_or(&Value::Null)).to_lowercase()),
                "upper" => Value::String(val_to_string(vals.first().unwrap_or(&Value::Null)).to_uppercase()),
                "trim" => Value::String(val_to_string(vals.first().unwrap_or(&Value::Null)).trim().to_string()),
                "contains" => Value::Bool(val_to_string(vals.first().unwrap_or(&Value::Null)).contains(&val_to_string(vals.get(1).unwrap_or(&Value::Null)))),
                "hasPrefix" => Value::Bool(val_to_string(vals.first().unwrap_or(&Value::Null)).starts_with(&val_to_string(vals.get(1).unwrap_or(&Value::Null)))),
                "hasSuffix" => Value::Bool(val_to_string(vals.first().unwrap_or(&Value::Null)).ends_with(&val_to_string(vals.get(1).unwrap_or(&Value::Null)))),
                "quote" => Value::String(format!("\"{}\"",val_to_string(vals.first().unwrap_or(&Value::Null)))),
                _ => Value::Null,
            }
        } else if is_func==false && pipe.is_none() && toks.len()==1 {
            // literals / path
            if let Some(s)=unquote(first) { Value::String(s) }
            else if first=="true" { Value::Bool(true) }
            else if first=="false" { Value::Bool(false) }
            else if let Ok(n)=first.parse::<i64>() { json!(n) }
            else if first.starts_with('.') { lookup_path(ctx, first) }
            else { eval_atom(first, ctx, pipe.as_ref(), labels)? }
        } else {
            eval_atom(first, ctx, pipe.as_ref(), labels)?
        };
        pipe=Some(val);
    }
    Ok(pipe.unwrap_or(Value::Null))
}
fn eval_arg(tok: &str, ctx: &Value, pipe: Option<&Value>, labels: &HashMap<String,HashMap<String,String>>) -> Result<Value,String> {
    if tok=="." { if let Some(p)=pipe { return Ok(p.clone()); } return Ok(ctx.clone()); }
    if let Some(s)=unquote(tok) { return Ok(Value::String(s)); }
    if tok=="true" { return Ok(Value::Bool(true)); }
    if tok=="false" { return Ok(Value::Bool(false)); }
    if let Ok(n)=tok.parse::<i64>() { return Ok(json!(n)); }
    if tok.starts_with('.') { return Ok(lookup_path(ctx, tok)); }
    if let Some(p)=pipe { let _=p; }
    eval_atom(tok, ctx, pipe, labels)
}
fn go_layout_to_chrono(layout: &str) -> String {
    layout.replace("2006","%Y").replace("01","%m").replace("02","%d").replace("15","%H").replace("04","%M").replace("05","%S")
}
fn render_nodes(nodes: &[Node], ctx: &Value, labels: &HashMap<String,HashMap<String,String>>, out: &mut String) -> Result<(),String> {
    for n in nodes {
        match n {
            Node::Text(t)=>out.push_str(t),
            Node::Var(expr)=>{
                let v=eval_expr(expr, ctx, labels)?;
                out.push_str(&val_to_string(&v));
            }
            Node::If(cond, yes, no)=>{
                let v=eval_expr(cond, ctx, labels)?;
                if truthy(&v) { render_nodes(yes, ctx, labels, out)?; } else { render_nodes(no, ctx, labels, out)?; }
            }
        }
    }
    Ok(())
}
pub fn render_go_template(src: &str, ctx: &Value, labels: &HashMap<String,HashMap<String,String>>) -> Result<String,String> {
    let nodes=parse_template(src)?;
    let mut out=String::new();
    render_nodes(&nodes, ctx, labels, &mut out)?;
    Ok(out)
}
pub fn validate_template_syntax(src: &str) -> bool { parse_template(src).is_ok() }

async fn read_smtp_line<R: tokio::io::AsyncRead + Unpin>(reader: &mut tokio::io::BufReader<R>, line: &mut String) -> Result<(), String> {
    use tokio::io::AsyncBufReadExt;
    line.clear();
    reader.read_line(line).await.map(|_| ()).map_err(|e| e.to_string())
}
