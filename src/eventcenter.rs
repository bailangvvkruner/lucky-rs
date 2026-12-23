use crate::lazy::{LazyCell, LazyView};
use crate::messagechannels::{self, MessageChannelsManager};
use chrono::{DateTime, FixedOffset, SecondsFormat, TimeZone, Utc};
use parking_lot::Mutex;
use rand::RngCore;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub const SPECS_JSON: &str = include_str!("data/ec_event_specs.json");
pub const DETECTORS_JSON: &str = include_str!("data/ec_detector_specs.json");
pub const ACTION_TYPES_JSON: &str = include_str!("data/ec_actions_types.json");
pub const CATALOG_JSON: &str = include_str!("data/ec_action_catalog.json");
pub const MODULE_DEFS_JSON: &str = include_str!("data/ec_module_defs.json");
pub const MODULE_TARGETS_JSON: &str = include_str!("data/ec_module_targets.json");

pub const DEFAULT_CONFIG_REVISION: &str = "event-settings-v1-4ffbd50305d319f2a24a728baa169df9794c45544367e7b246a8f454428f4696";
pub const DEFAULT_PROCESSORS_REVISION: &str = "processors-v2-ce5b4bcff894757acf7ed00797c7f335d67c10927621ec87e556f509af1e605b";
pub const DEFAULT_GENERATION: &str = "N3W3HFBAK7XR3HUKPRGTDAGZ7A";

pub struct EcErr {
    pub code: String,
    pub ret: i64,
    pub msg: Option<String>,
    pub args: Value,
}
impl EcErr {
    pub fn new(code: &str, ret: i64) -> Self {
        Self { code: code.into(), ret, msg: None, args: json!({}) }
    }
    pub fn msg(code: &str, ret: i64, msg: &str) -> Self {
        Self { code: code.into(), ret, msg: Some(msg.into()), args: json!({}) }
    }
    pub fn args(mut self, v: Value) -> Self { self.args = v; self }
}

pub fn ec_error_message(code: &str) -> String {
    match code {
        "invalid_config" => "渠道配置无效，请检查连接地址、认证信息和其他配置项。",
        "invalid_request" | "invalid_query" | "invalid_event_id" | "invalid_incident_id" | "invalid_batch_size" | "invalid_job_id" => "部分输入或选择无效，请检查后重试。",
        "invalid_processor" => "事件订阅配置无效，请检查后重试。",
        "invalid_automation_rule" => "自动化规则的配置无效，请检查触发条件和执行步骤。",
        "automation_rule_version_conflict" | "automation_rule_not_found" | "delete_automation_rule_failed" | "invalid_automation_step" => "操作失败，请检查配置后重试。",
        "action_draft_invalid" => "草稿配置无效或原操作已变化，请检查地址、脚本、变量、凭据和字段限制。",
        "action_instance_not_found" => "找不到此操作。",
        "action_version_conflict" => "操作或规则引用已变化，请刷新后重试。",
        "action_instance_referenced" => "仍有规则引用此操作，请先解除引用。",
        "action_sample_invalid" => "测试数据与所选事件不匹配，请检查字段类型、必填值和时间，或恢复自动测试数据。",
        "action_test_confirmation_required" => "请确认本次草稿将真实执行。",
        "action_draft_expired" => "草稿预览已过期、原操作已变化或结果已清理，请更新预览。查询不到结果不代表操作没有执行。",
        "invalid_preview_token" | "action_intent_preview_invalid" => "预览不存在、已过期或与当前数据不一致，请重新生成预览。",
        "action_intent_conflict" => "数据已被其他操作更新，请刷新后重试。",
        "preview_test_event_failed" | "delivery_push_prepare_failed" | "delivery_push_unavailable" | "gateway_connection_failed" | "gateway_connection_invalid" | "storage_capacity_failed" => "操作失败，请检查配置后重试。",
        "migration_preview_failed" => "无法生成存储迁移预览，请检查设置。",
        "confirmation_required" => "请先确认本次操作再继续。",
        "invalid_event" => "事件数据无效，请检查后重试。",
        "event_cleanup_preview_expired" | "event_cleanup_not_started" | "cleanup_failed" => "操作失败，请检查配置后重试。",
        "runtime_storage_reset_failed" => "可靠运行数据未能清空并重新同步。",
        "automation_delivery_destination_invalid" => "第 1 步的通知渠道或接收对象无效。请刷新渠道列表并重新选择。",
        _ => "操作失败，请检查配置后重试。",
    }.to_string()
}

pub fn ec_err_response(e: &EcErr) -> Value {
    let msg = e.msg.clone().unwrap_or_else(|| ec_error_message(&e.code));
    json!({
        "args": e.args,
        "code": e.code,
        "messageKey": format!("eventcenter.errors.{}", e.code),
        "msg": msg,
        "ret": e.ret,
        "traceId": messagechannels::random_hex(16),
    })
}

pub fn ec_now() -> DateTime<Utc> { Utc::now() }

fn trim_rfc3339(s: String) -> String {
    let Some(dot) = s.find('.') else { return s; };
    let rest = &s[dot + 1..];
    let (frac, tail) = match rest.find(|c: char| !c.is_ascii_digit()) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let trimmed = frac.trim_end_matches('0');
    if trimmed.is_empty() { format!("{}{}", &s[..dot], tail) } else { format!("{}.{}{}", &s[..dot], trimmed, tail) }
}

pub fn ec_fmt(dt: DateTime<Utc>) -> String {
    trim_rfc3339(dt.to_rfc3339_opts(SecondsFormat::Nanos, true))
}
pub fn ec_now_iso() -> String { ec_fmt(ec_now()) }
pub fn ec_fmt_cst(dt: DateTime<Utc>) -> String {
    let off = FixedOffset::east_opt(8 * 3600).unwrap();
    trim_rfc3339(dt.with_timezone(&off).to_rfc3339_opts(SecondsFormat::Nanos, false))
}
pub fn ec_parse_time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s).ok().map(|d| d.with_timezone(&Utc))
}

fn base32_upper(bytes: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for b in bytes {
        buf = (buf << 8) | (*b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 { out.push(A[((buf << (5 - bits)) & 31) as usize] as char); }
    out
}
pub fn new_generation() -> String {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    base32_upper(&b)
}
pub fn sha256_hex_bytes(b: &[u8]) -> String {
    let mut h = Sha256::new(); h.update(b); hex::encode(h.finalize())
}
fn ec_str(v: &Value) -> String { v.as_str().unwrap_or("").to_string() }
fn ec_i64(v: &Value) -> Option<i64> {
    if let Some(n) = v.as_i64() { return Some(n); }
    if let Some(n) = v.as_u64() { return i64::try_from(n).ok(); }
    if let Some(f) = v.as_f64() { if f.fract() == 0.0 { return Some(f as i64); } }
    if let Some(s) = v.as_str() { return s.trim().parse().ok(); }
    None
}
fn ec_bool(v: &Value) -> bool { v.as_bool().unwrap_or(false) }
fn clone_map(v: &Value) -> Map<String, Value> { v.as_object().cloned().unwrap_or_default() }
pub fn ec_severity_rank(s: &str) -> i32 {
    match s { "info" => 0, "warning" => 1, "error" => 2, "critical" => 3, _ => -1 }
}
pub fn ec_valid_severity(s: &str) -> bool { ec_severity_rank(s) >= 0 }
pub fn ec_allowed_locale(loc: &str) -> bool {
    if loc.is_empty() { return true; }
    matches!(loc.trim().to_ascii_lowercase().as_str(), "en-us" | "zh-cn" | "zh-tw" | "en" | "zh" | "zh-hans" | "zh-hant")
}
fn contains_str(list: &[String], v: &str) -> bool { list.iter().any(|x| x == v) }
fn unique_append(list: &mut Vec<String>, v: &str) {
    if !v.is_empty() && !list.iter().any(|x| x == v) { list.push(v.to_string()); }
}
fn sorted_unique(mut list: Vec<String>) -> Vec<String> {
    list.sort();
    list.dedup();
    list
}

const EVENT_TYPES: &[&str] = &["auth.login_failed","auth.login_succeeded","ddns.address_changed","ddns.update_failed","ddns.update_recovered","host.connection_location_unknown","host.cpu_high","host.cpu_recovered","host.foreign_connection","host.memory_high","host.memory_recovered","host.ssh_login_failed","host.ssh_login_failure_burst","host.ssh_login_succeeded","host.storage_low","host.storage_recovered","host.wan_high","host.wan_recovered","ingress.connection_capacity_limited","ingress.protocol_anomaly","ingress.resource_emergency","ingress.safe_entry_probe","ingress.source_limit_reached","ingress.work_capacity_limited","ipfilter.port_trap_auto_block","ipfilter.port_trap_first_capture","ipfilter.port_trap_threshold","ipfilter.subnet_threshold","luckypanel.monitor_recovered","luckypanel.monitor_unavailable","ssl.acme_issue_failed","ssl.acme_issue_succeeded","ssl.acme_renew_failed","ssl.acme_renew_succeeded","ssl.certificate_expiry_threshold","stun.mapping_changed","stun.validity_failed","stun.validity_failure_continued","stun.validity_recovered","web.auth_login_failed","web.auth_login_succeeded","wol.device_offline","wol.device_online","wol.wake_result"];

pub struct EcSpecsData {
    pub specs: Vec<Value>,
    pub specs_by_type: HashMap<String, Value>,
    pub detectors: Vec<Value>,
    pub actions_types: Vec<Value>,
    pub actions_types_by_id: HashMap<String, Value>,
}
pub struct EcCatalogData {
    pub catalog: Value,
    pub common_vars: HashMap<String, Value>,
    pub common_required: HashMap<String, bool>,
    pub sample_ids: HashMap<String, HashMap<String, bool>>,
}
pub struct EcModulesData {
    pub module_defs: Value,
    pub module_target_ids: HashMap<String, Value>,
    pub module_targets: Value,
}

fn parse_ec_specs() -> EcSpecsData {
    let specs_val: Value = serde_json::from_str(SPECS_JSON).unwrap_or(json!({"list":[]}));
    let specs = specs_val.get("list").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut specs_by_type = HashMap::new();
    for sp in &specs {
        if let Some(t) = sp.get("type").and_then(|v| v.as_str()) { specs_by_type.insert(t.to_string(), sp.clone()); }
    }
    let detectors_val: Value = serde_json::from_str(DETECTORS_JSON).unwrap_or(json!({"list":[]}));
    let detectors = detectors_val.get("list").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let at_val: Value = serde_json::from_str(ACTION_TYPES_JSON).unwrap_or(json!({"list":[]}));
    let actions_types = at_val.get("list").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut actions_types_by_id = HashMap::new();
    for a in &actions_types {
        if let Some(id) = a.get("id").and_then(|v| v.as_str()) { actions_types_by_id.insert(id.to_string(), a.clone()); }
    }
    EcSpecsData { specs, specs_by_type, detectors, actions_types, actions_types_by_id }
}

fn parse_ec_catalog() -> EcCatalogData {
    let catalog: Value = serde_json::from_str(CATALOG_JSON).unwrap_or(json!({}));
    let mut common_vars = HashMap::new();
    let mut common_required = HashMap::new();
    if let Some(arr) = catalog.get("commonVariables").and_then(|v| v.as_array()) {
        for cv in arr {
            if let Some(name) = cv.get("name").and_then(|v| v.as_str()) {
                common_vars.insert(name.to_string(), cv.clone());
                if cv.get("required").and_then(|v| v.as_bool()).unwrap_or(false) { common_required.insert(name.to_string(), true); }
            }
        }
    }
    let mut sample_ids: HashMap<String, HashMap<String, bool>> = HashMap::new();
    if let Some(arr) = catalog.get("events").and_then(|v| v.as_array()) {
        for ce in arr {
            if let Some(et) = ce.get("eventType").and_then(|v| v.as_str()) {
                let mut ids = HashMap::new();
                if let Some(covs) = ce.get("coverage").and_then(|v| v.as_array()) {
                    for c in covs { if let Some(id) = c.get("sampleId").and_then(|v| v.as_str()) { if !id.is_empty() { ids.insert(id.to_string(), true); } } }
                }
                sample_ids.insert(et.to_string(), ids);
            }
        }
    }
    EcCatalogData { catalog, common_vars, common_required, sample_ids }
}

fn parse_ec_modules() -> EcModulesData {
    let module_defs: Value = serde_json::from_str(MODULE_DEFS_JSON).unwrap_or(json!({"list":[]}));
    let mut module_target_ids = HashMap::new();
    if let Some(arr) = module_defs.get("list").and_then(|v| v.as_array()) {
        for it in arr {
            if let Some(id) = it.pointer("/definition/id").and_then(|v| v.as_str()) { module_target_ids.insert(id.to_string(), it.clone()); }
        }
    }
    let module_targets: Value = serde_json::from_str(MODULE_TARGETS_JSON).unwrap_or(json!({}));
    EcModulesData { module_defs, module_target_ids, module_targets }
}

pub struct EventCenterManager {
    pub inner: Mutex<Value>,
    pub data_dir: PathBuf,
    pub path: PathBuf,
    pub specs: LazyView<EcSpecsData, Vec<Value>>,
    pub specs_by_type: LazyView<EcSpecsData, HashMap<String, Value>>,
    pub detectors: LazyView<EcSpecsData, Vec<Value>>,
    pub actions_types: LazyView<EcSpecsData, Vec<Value>>,
    pub actions_types_by_id: LazyView<EcSpecsData, HashMap<String, Value>>,
    pub catalog: LazyView<EcCatalogData, Value>,
    pub common_vars: LazyView<EcCatalogData, HashMap<String, Value>>,
    pub common_required: LazyView<EcCatalogData, HashMap<String, bool>>,
    pub sample_ids: LazyView<EcCatalogData, HashMap<String, HashMap<String, bool>>>,
    pub module_defs: LazyView<EcModulesData, Value>,
    pub module_target_ids: LazyView<EcModulesData, HashMap<String, Value>>,
    pub module_targets: LazyView<EcModulesData, Value>,
    pub previews: Mutex<HashMap<String, Value>>,
    pub draft_tickets: Mutex<HashMap<String, Value>>,
    pub outbox_previews: Mutex<HashMap<String, Value>>,
    pub storage_previews: Mutex<HashMap<String, Value>>,
    pub mc: Arc<MessageChannelsManager>,
}

impl EventCenterManager {
    pub fn new(data_dir: PathBuf, mc: Arc<MessageChannelsManager>) -> Self {
        let specs_cell = LazyCell::new(parse_ec_specs);
        let catalog_cell = LazyCell::new(parse_ec_catalog);
        let modules_cell = LazyCell::new(parse_ec_modules);
        let specs = LazyView::new(specs_cell.clone(), |d: &EcSpecsData| &d.specs);
        let specs_by_type = LazyView::new(specs_cell.clone(), |d: &EcSpecsData| &d.specs_by_type);
        let detectors = LazyView::new(specs_cell.clone(), |d: &EcSpecsData| &d.detectors);
        let actions_types = LazyView::new(specs_cell.clone(), |d: &EcSpecsData| &d.actions_types);
        let actions_types_by_id = LazyView::new(specs_cell, |d: &EcSpecsData| &d.actions_types_by_id);
        let catalog = LazyView::new(catalog_cell.clone(), |d: &EcCatalogData| &d.catalog);
        let common_vars = LazyView::new(catalog_cell.clone(), |d: &EcCatalogData| &d.common_vars);
        let common_required = LazyView::new(catalog_cell.clone(), |d: &EcCatalogData| &d.common_required);
        let sample_ids = LazyView::new(catalog_cell, |d: &EcCatalogData| &d.sample_ids);
        let module_defs = LazyView::new(modules_cell.clone(), |d: &EcModulesData| &d.module_defs);
        let module_target_ids = LazyView::new(modules_cell.clone(), |d: &EcModulesData| &d.module_target_ids);
        let module_targets = LazyView::new(modules_cell, |d: &EcModulesData| &d.module_targets);
        let path = data_dir.join("lucky_eventcenter.lkcf");
        let mut state = Self::fresh_state();
        if let Ok(raw) = std::fs::read(&path) {
            if let Ok(loaded) = serde_json::from_slice::<Value>(&raw) {
                if loaded.get("ConVer").is_some() {
                    state = loaded;
                }
            }
        }
        let mgr = Self {
            inner: Mutex::new(state), data_dir: data_dir.clone(), path, specs, specs_by_type, detectors, actions_types,
            actions_types_by_id, catalog, common_vars, common_required, sample_ids, module_defs, module_target_ids,
            module_targets, previews: Mutex::new(HashMap::new()), draft_tickets: Mutex::new(HashMap::new()),
            outbox_previews: Mutex::new(HashMap::new()), storage_previews: Mutex::new(HashMap::new()), mc,
        };
        {
            let mut st = mgr.inner.lock();
            mgr.normalize_loaded(&mut st);
            if st.pointer("/Storage/mode").and_then(|v| v.as_str()) == Some("persistent") {
                let _ = std::fs::create_dir_all(mgr.data_dir.join("eventcenter"));
            }
        }
        mgr.persist();
        mgr
    }

    fn fresh_state() -> Value {
        let mut procs = Map::new();
        for t in EVENT_TYPES {
            let t = *t;
            if t.is_empty() { continue; }
            let mode = if t == "ingress.safe_entry_probe" { "record" } else { "disabled" };
            procs.insert(t.to_string(), json!({"eventType": t, "mode": mode}));
        }
        json!({
            "ConVer": 4,
            "Master": {"enabled": false, "intakeCapacity": 256, "shutdownTimeout": 10000000000i64},
            "Storage": {"mode": "memory", "maxBytes": 4194304i64, "memoryBytes": 4194304i64},
            "Retention": {
                "events": {"maxCount": 10000i64, "maxAge": 2592000000000000i64},
                "incidents": {"maxCount": 2000i64, "maxAge": 7776000000000000i64},
                "maxEventLogicalBytes": 67108864i64,
                "maxIncidentLogicalBytes": 16777216i64
            },
            "Processors": Value::Object(procs),
            "Detectors": {},
            "AutomationRules": [],
            "IncludeDataInBackup": true,
            "Onboarding": {"quickStartAcknowledgedVersion": 0},
            "LocalActions": {"version": 0, "instances": [], "secretValues": {}},
            "InstanceName": "",
            "MaxStorageBytes": 4194304i64,
            "MaxMemoryBytes": 4194304i64,
            "Events": [],
            "Incidents": [],
            "Executions": [],
            "Outbox": [],
            "AuditRecords": [],
            "Stats": {"accepted": 0, "rejected": 0, "intakeFull": 0, "storedEvents": 0, "processingErrors": 0},
            "Prefix": messagechannels::random_hex(8),
            "DeliveryPrefix": messagechannels::random_hex(8),
            "Generation": DEFAULT_GENERATION,
            "EventSeq": 0,
            "StoreSeq": 0,
            "JobSeq": 0,
            "DeliverySeq": 0,
            "Jobs": [],
            "CleanupJobs": {},
            "GatewayConnections": [],
            "ReceiverSourceID": format!("eventsource_{}", messagechannels::random_hex(8)),
            "GatewayReceipts": {}
        })
    }

    fn normalize_loaded(&self, st: &mut Value) {
        if !st.get("Master").map(|v| v.is_object()).unwrap_or(false) { st["Master"] = json!({"enabled":false,"intakeCapacity":256,"shutdownTimeout":10000000000i64}); }
        if st.pointer("/Master/intakeCapacity").and_then(ec_i64).unwrap_or(0) == 0 { st["Master"]["intakeCapacity"] = json!(256); }
        if st.pointer("/Master/shutdownTimeout").and_then(ec_i64).unwrap_or(0) == 0 { st["Master"]["shutdownTimeout"] = json!(10000000000i64); }
        if st.pointer("/Storage/mode").and_then(|v| v.as_str()).unwrap_or("").is_empty() { st["Storage"]["mode"] = json!("memory"); }
        if st.pointer("/Storage/maxBytes").and_then(ec_i64).unwrap_or(0) == 0 { st["Storage"]["maxBytes"] = json!(4194304i64); }
        if st.pointer("/Storage/memoryBytes").and_then(ec_i64).unwrap_or(0) == 0 { st["Storage"]["memoryBytes"] = json!(4194304i64); }
        if !st.get("Retention").map(|v| v.is_object()).unwrap_or(false) {
            st["Retention"] = json!({"events":{"maxCount":10000i64,"maxAge":2592000000000000i64},"incidents":{"maxCount":2000i64,"maxAge":7776000000000000i64},"maxEventLogicalBytes":67108864i64,"maxIncidentLogicalBytes":16777216i64});
        }
        if st.pointer("/Retention/events/maxCount").and_then(ec_i64).unwrap_or(0) == 0 { st["Retention"]["events"]["maxCount"] = json!(10000); }
        if st.pointer("/Retention/events/maxAge").and_then(ec_i64).unwrap_or(0) == 0 { st["Retention"]["events"]["maxAge"] = json!(2592000000000000i64); }
        if st.pointer("/Retention/incidents/maxCount").and_then(ec_i64).unwrap_or(0) == 0 { st["Retention"]["incidents"]["maxCount"] = json!(2000); }
        if st.pointer("/Retention/incidents/maxAge").and_then(ec_i64).unwrap_or(0) == 0 { st["Retention"]["incidents"]["maxAge"] = json!(7776000000000000i64); }
        if st.pointer("/Retention/maxEventLogicalBytes").and_then(ec_i64).unwrap_or(0) == 0 { st["Retention"]["maxEventLogicalBytes"] = json!(67108864i64); }
        if st.pointer("/Retention/maxIncidentLogicalBytes").and_then(ec_i64).unwrap_or(0) == 0 { st["Retention"]["maxIncidentLogicalBytes"] = json!(16777216i64); }
        if st.get("MaxStorageBytes").and_then(ec_i64).unwrap_or(0) == 0 { st["MaxStorageBytes"] = json!(4194304i64); }
        if st.get("MaxMemoryBytes").and_then(ec_i64).unwrap_or(0) == 0 { st["MaxMemoryBytes"] = json!(4194304i64); }
        if !st.get("Processors").map(|v| v.is_object()).unwrap_or(false) { st["Processors"] = json!({}); }
        for t in EVENT_TYPES {
            let t = *t;
            if !st.pointer(&format!("/Processors/{}", t.replace('~', "~0").replace('/', "~1"))).is_some() {
                st["Processors"][t] = json!({"eventType": t, "mode": "disabled"});
            }
        }
        if st.get("Prefix").and_then(|v| v.as_str()).unwrap_or("").is_empty() { st["Prefix"] = json!(messagechannels::random_hex(8)); }
        if st.get("DeliveryPrefix").and_then(|v| v.as_str()).unwrap_or("").is_empty() { st["DeliveryPrefix"] = json!(messagechannels::random_hex(8)); }
        if st.get("Generation").and_then(|v| v.as_str()).unwrap_or("").is_empty() { st["Generation"] = json!(new_generation()); }
        if st.get("ReceiverSourceID").and_then(|v| v.as_str()).unwrap_or("").is_empty() { st["ReceiverSourceID"] = json!(format!("eventsource_{}", messagechannels::random_hex(8))); }
        for k in ["Events","Incidents","Executions","Outbox","AuditRecords","AutomationRules","Jobs","GatewayConnections"] {
            if !st.get(k).map(|v| v.is_array()).unwrap_or(false) { st[k] = json!([]); }
        }
        if !st.get("LocalActions").map(|v| v.is_object()).unwrap_or(false) { st["LocalActions"] = json!({"version":0,"instances":[],"secretValues":{}}); }
        if !st.pointer("/LocalActions/instances").map(|v| v.is_array()).unwrap_or(false) { st["LocalActions"]["instances"] = json!([]); }
        if !st.pointer("/LocalActions/secretValues").map(|v| v.is_object()).unwrap_or(false) { st["LocalActions"]["secretValues"] = json!({}); }
        if !st.get("CleanupJobs").map(|v| v.is_object()).unwrap_or(false) { st["CleanupJobs"] = json!({}); }
        if !st.get("GatewayReceipts").map(|v| v.is_object()).unwrap_or(false) { st["GatewayReceipts"] = json!({}); }
        if !st.get("Stats").map(|v| v.is_object()).unwrap_or(false) { st["Stats"] = json!({"accepted":0,"rejected":0,"intakeFull":0,"storedEvents":0,"processingErrors":0}); }
    }

    pub fn save_locked(&self, st: &Value) {
        let _ = std::fs::create_dir_all(&self.data_dir);
        if let Ok(b) = serde_json::to_vec(st) {
            let tmp = self.path.with_extension("lkcf.tmp");
            if std::fs::write(&tmp, b).is_ok() { let _ = std::fs::rename(&tmp, &self.path); }
        }
    }
    pub fn persist_locked(&self, st: &Value) {
        self.save_locked(st);
        if st.pointer("/Storage/mode").and_then(|v| v.as_str()) == Some("persistent") {
            let dir = self.data_dir.join("eventcenter");
            let _ = std::fs::create_dir_all(&dir);
            let evb = Self::event_logical_bytes(st);
            let incb = Self::incident_logical_bytes(st);
            let hc = st.get("AuditRecords").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0) + st.get("Executions").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
            let snap = json!({
                "updatedAt": ec_now_iso(),
                "eventCount": st.get("Events").and_then(|v|v.as_array()).map(|a|a.len()).unwrap_or(0),
                "pendingEventCount": Self::pending_event_count(st),
                "incidentCount": st.get("Incidents").and_then(|v|v.as_array()).map(|a|a.len()).unwrap_or(0),
                "healthCount": hc,
                "logicalBytes": 482 + evb + incb + (hc as i64)*256,
                "eventLogicalBytes": evb,
                "incidentLogicalBytes": incb
            });
            let _ = std::fs::write(dir.join("store.json"), snap.to_string());
        }
    }
    pub fn persist(&self) {
        let st = self.inner.lock().clone();
        self.persist_locked(&st);
    }

    // ---------------- revisions / config ----------------
    fn default_config_state(st: &Value) -> bool {
        let m = st.get("Master").cloned().unwrap_or(json!({}));
        let r = st.get("Retention").cloned().unwrap_or(json!({}));
        ec_bool(&m["enabled"]) == false && ec_i64(&m["intakeCapacity"]) == Some(256) && ec_i64(&m["shutdownTimeout"]) == Some(10000000000)
            && ec_i64(&r["events"]["maxCount"]) == Some(10000) && ec_i64(&r["events"]["maxAge"]) == Some(2592000000000000)
            && ec_i64(&r["incidents"]["maxCount"]) == Some(2000) && ec_i64(&r["incidents"]["maxAge"]) == Some(7776000000000000)
            && ec_i64(&r["maxEventLogicalBytes"]) == Some(67108864) && ec_i64(&r["maxIncidentLogicalBytes"]) == Some(16777216)
            && st.get("IncludeDataInBackup").and_then(|v| v.as_bool()) == Some(true)
            && st.get("InstanceName").and_then(|v| v.as_str()).unwrap_or("").is_empty()
            && st.pointer("/Storage/mode").and_then(|v| v.as_str()) == Some("memory")
            && st.get("MaxStorageBytes").and_then(ec_i64) == Some(4194304)
            && st.get("MaxMemoryBytes").and_then(ec_i64) == Some(4194304)
    }
    fn retention_bucket(b: &Value) -> Value {
        let mut o = Map::new();
        if ec_i64(&b["maxCount"]).unwrap_or(0) > 0 { o.insert("maxCount".into(), b["maxCount"].clone()); }
        if ec_i64(&b["maxAge"]).unwrap_or(0) > 0 { o.insert("maxAge".into(), b["maxAge"].clone()); }
        Value::Object(o)
    }
    pub fn config_revision(st: &Value) -> String {
        if Self::default_config_state(st) { return DEFAULT_CONFIG_REVISION.into(); }
        let payload = json!({
            "master": st.get("Master").cloned().unwrap_or(json!({})),
            "retention": {
                "events": Self::retention_bucket(&st["Retention"]["events"]),
                "incidents": Self::retention_bucket(&st["Retention"]["incidents"]),
                "maxEventLogicalBytes": st.pointer("/Retention/maxEventLogicalBytes").cloned().unwrap_or(json!(0)),
                "maxIncidentLogicalBytes": st.pointer("/Retention/maxIncidentLogicalBytes").cloned().unwrap_or(json!(0))
            },
            "includeDataInBackup": st.get("IncludeDataInBackup").cloned().unwrap_or(json!(false)),
            "instanceName": st.get("InstanceName").cloned().unwrap_or(json!("")),
            "storageMode": st.pointer("/Storage/mode").cloned().unwrap_or(json!("memory")),
            "maxStorageBytes": st.get("MaxStorageBytes").cloned().unwrap_or(json!(0)),
            "maxMemoryBytes": st.get("MaxMemoryBytes").cloned().unwrap_or(json!(0))
        });
        format!("event-settings-v1-{}", sha256_hex_bytes(payload.to_string().as_bytes()))
    }
    pub fn config_dto(st: &Value) -> Value {
        let mut out = json!({
            "master": st.get("Master").cloned().unwrap_or(json!({})),
            "retention": {
                "events": Self::retention_bucket(&st["Retention"]["events"]),
                "incidents": Self::retention_bucket(&st["Retention"]["incidents"]),
                "maxEventLogicalBytes": st.pointer("/Retention/maxEventLogicalBytes").cloned().unwrap_or(json!(0)),
                "maxIncidentLogicalBytes": st.pointer("/Retention/maxIncidentLogicalBytes").cloned().unwrap_or(json!(0))
            },
            "includeDataInBackup": st.get("IncludeDataInBackup").cloned().unwrap_or(json!(true)),
            "maxStorageBytes": st.get("MaxStorageBytes").cloned().unwrap_or(json!(4194304)),
            "maxMemoryBytes": st.get("MaxMemoryBytes").cloned().unwrap_or(json!(4194304)),
            "storageMode": st.pointer("/Storage/mode").cloned().unwrap_or(json!("memory")),
            "maxIntakeCapacity": 4096,
            "revision": Self::config_revision(st)
        });
        if let Some(inst) = st.get("InstanceName").and_then(|v| v.as_str()) { if !inst.is_empty() { out["instanceName"] = json!(inst); } }
        out
    }
    pub fn default_processors_state(&self, st: &Value) -> bool {
        let procs = match st.get("Processors").and_then(|v| v.as_object()) { Some(p) => p, None => return false };
        for sp in self.specs.iter() {
            let t = sp.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let expected = if t == "ingress.safe_entry_probe" { "record" } else { "disabled" };
            let Some(pr) = procs.get(t) else { return false; };
            if pr.get("mode").and_then(|v| v.as_str()) != Some(expected) { return false; }
            if pr.get("options").and_then(|v| v.as_object()).map(|o| !o.is_empty()).unwrap_or(false) { return false; }
        }
        true
    }
    pub fn processors_revision(&self, st: &Value) -> String {
        if self.default_processors_state(st) { return DEFAULT_PROCESSORS_REVISION.into(); }
        let procs = st.get("Processors").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        let mut keys: Vec<String> = procs.keys().cloned().collect();
        keys.sort();
        let mut parts = vec![];
        for k in keys {
            let pr = &procs[&k];
            let mut val = format!("{}:{}", k, pr.get("mode").and_then(|v| v.as_str()).unwrap_or(""));
            if let Some(o) = pr.get("options").and_then(|v| v.as_object()) { if !o.is_empty() { val.push(':'); val.push_str(&Value::Object(o.clone()).to_string()); } }
            parts.push(val);
        }
        format!("processors-v2-{}", sha256_hex_bytes(parts.join("|").as_bytes()))
    }
    pub fn processor_list(&self, st: &Value) -> Vec<Value> {
        let mut types: Vec<String> = self.specs.iter().filter_map(|s| s.get("type").and_then(|v| v.as_str()).map(|x| x.to_string())).collect();
        types.sort();
        let mut list = vec![];
        for t in types {
            let pr = st.pointer(&format!("/Processors/{}", t.replace('~', "~0").replace('/', "~1")));
            let mode = pr.and_then(|p| p.get("mode")).and_then(|v| v.as_str()).filter(|x| !x.is_empty()).unwrap_or("disabled");
            let mut item = json!({"eventType": t, "mode": mode});
            if let Some(opts) = pr.and_then(|p| p.get("options")).and_then(|v| v.as_object()) {
                if !opts.is_empty() { item["options"] = Value::Object(opts.clone()); }
            }
            list.push(item);
        }
        list
    }
    pub fn capabilities(st: &Value) -> Value {
        let actions = if ec_bool(&st["Master"]["enabled"]) { json!({"state":"ready"}) } else { json!({"state":"disabled","reasonCode":"module_disabled"}) };
        json!({"notificationDelivery":{"state":"ready"},"automationActions":actions})
    }
    pub fn health_intake(st: &Value) -> Value {
        let stats = st.get("Stats").cloned().unwrap_or(json!({}));
        let strv = |k: &str| stats.get(k).and_then(ec_i64).unwrap_or(0).to_string();
        json!({
            "accepted": strv("accepted"), "rejected": strv("rejected"), "intakeFull": strv("intakeFull"),
            "storedEvents": strv("storedEvents"), "processingErrors": strv("processingErrors"),
            "activeWorkers": if ec_bool(&st["Master"]["enabled"]) { "1" } else { "0" }
        })
    }
    fn runtime_storage() -> Value { json!({"state":"ready","encrypted":false,"canReset":false}) }
    pub fn event_logical_bytes(st: &Value) -> i64 {
        match st.get("Events").and_then(|v| v.as_array()) {
            Some(a) if !a.is_empty() => serde_json::to_string(&Value::Array(a.clone())).map(|s| s.len() as i64).unwrap_or(0),
            _ => 0,
        }
    }
    pub fn incident_logical_bytes(st: &Value) -> i64 {
        match st.get("Incidents").and_then(|v| v.as_array()) {
            Some(a) if !a.is_empty() => serde_json::to_string(&Value::Array(a.clone())).map(|s| s.len() as i64).unwrap_or(0),
            _ => 0,
        }
    }
    pub fn pending_event_count(st: &Value) -> i64 {
        let mut seen = HashSet::new();
        if let Some(arr) = st.get("Outbox").and_then(|v| v.as_array()) {
            for it in arr {
                let state = it.get("state").and_then(|v| v.as_str()).unwrap_or("");
                if matches!(state, "pending" | "processing" | "retry_wait" | "retryWait" | "blocked") {
                    if let Some(id) = it.get("eventId").and_then(|v| v.as_str()) { seen.insert(id.to_string()); }
                }
            }
        }
        seen.len() as i64
    }
    pub fn physical_bytes(&self, st: &Value) -> i64 {
        if st.pointer("/Storage/mode").and_then(|v| v.as_str()) != Some("persistent") { return 0; }
        let dir = self.data_dir.join("eventcenter");
        let mut total = 0i64;
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for ent in rd.flatten() {
                if let Ok(md) = ent.metadata() { if md.is_file() { total += md.len() as i64; } }
            }
        }
        total
    }
    pub fn store_status(&self, st: &Value) -> Value {
        let evb = Self::event_logical_bytes(st);
        let incb = Self::incident_logical_bytes(st);
        let hc = st.get("AuditRecords").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0) + st.get("Executions").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        let logical = 482 + evb + incb + (hc as i64) * 256;
        let physical = self.physical_bytes(st);
        let mode = st.pointer("/Storage/mode").and_then(|v| v.as_str()).unwrap_or("memory");
        let used = if mode == "persistent" && physical > 0 { physical } else { logical };
        let mut limit = st.get("MaxStorageBytes").and_then(ec_i64).unwrap_or(4194304);
        if mode == "memory" {
            let mm = st.get("MaxMemoryBytes").and_then(ec_i64).unwrap_or(0);
            if mm > 0 { limit = mm; }
        }
        let state_str = if limit > 0 {
            if used >= limit { "full" } else if used * 10 >= limit * 8 { "near_full" } else { "ready" }
        } else { "ready" };
        let mut out = json!({
            "mode": mode,
            "eventCount": st.get("Events").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0).to_string(),
            "pendingEventCount": Self::pending_event_count(st).to_string(),
            "incidentCount": st.get("Incidents").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0).to_string(),
            "healthCount": hc.to_string(),
            "logicalBytes": logical.to_string(),
            "eventLogicalBytes": evb.to_string(),
            "incidentLogicalBytes": incb.to_string(),
            "physicalBytes": physical.to_string(),
            "capacity": {"usedBytes": used, "limitBytes": limit, "state": state_str}
        });
        if mode == "persistent" { out["path"] = json!(self.data_dir.join("eventcenter").to_string_lossy().to_string()); }
        out
    }
    pub fn outbox_stats(items: &[Value]) -> Value {
        let mut pending = 0; let mut retry = 0; let mut processing = 0; let mut blocked = 0; let mut abandoned = 0;
        for it in items {
            match it.get("state").and_then(|v| v.as_str()).unwrap_or("") {
                "pending" => pending += 1,
                "retry_wait" | "retryWait" => retry += 1,
                "processing" => processing += 1,
                "blocked" => blocked += 1,
                "abandoned" => abandoned += 1,
                _ => {}
            }
        }
        json!({"pending":pending,"retryWait":retry,"processing":processing,"blocked":blocked,"abandoned":abandoned})
    }
    pub fn all_outbox_stats(st: &Value) -> Value {
        Self::outbox_stats(st.get("Outbox").and_then(|v| v.as_array()).map(|a| a.as_slice()).unwrap_or(&[]))
    }
    pub fn health_dto(&self, st: &Value) -> Value {
        json!({
            "actionOutbox": Self::all_outbox_stats(st),
            "capabilities": Self::capabilities(st),
            "ingressObservationDrops": "0",
            "intake": Self::health_intake(st),
            "ret": 0,
            "running": ec_bool(&st["Master"]["enabled"]),
            "runtimeStorage": Self::runtime_storage(),
            "storage": self.store_status(st)
        })
    }
    pub fn overview_dto(&self, st: &Value) -> Value {
        let mut enabled_proc = 0;
        for sp in self.specs.iter() {
            let t = sp.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let pr = st.pointer(&format!("/Processors/{}", t.replace('~', "~0").replace('/', "~1")));
            let mode = pr.and_then(|p| p.get("mode")).and_then(|v| v.as_str()).unwrap_or("");
            if !mode.is_empty() && mode != "disabled" { enabled_proc += 1; }
        }
        let mut enabled_rules = 0; let mut notif = 0; let mut action = 0;
        if let Some(rules) = st.get("AutomationRules").and_then(|v| v.as_array()) {
            for r in rules {
                if !ec_bool(&r["enabled"]) { continue; }
                enabled_rules += 1;
                if let Some(steps) = r.get("steps").and_then(|v| v.as_array()) {
                    for s in steps {
                        match s.get("kind").and_then(|v| v.as_str()) {
                            Some("deliveryPush") => notif += 1,
                            Some("action") => action += 1,
                            _ => {}
                        }
                    }
                }
            }
        }
        json!({
            "actionOutbox": Self::all_outbox_stats(st),
            "capabilities": Self::capabilities(st),
            "enabled": ec_bool(&st["Master"]["enabled"]),
            "health": Self::health_intake(st),
            "ret": 0,
            "running": ec_bool(&st["Master"]["enabled"]),
            "runtimeStorage": Self::runtime_storage(),
            "setup": {
                "enabledProcessorCount": enabled_proc,
                "enabledAutomationRuleCount": enabled_rules,
                "notificationStepCount": notif,
                "actionStepCount": action
            },
            "storage": self.store_status(st)
        })
    }

    // ---------------- presentation ----------------
    pub fn normalize_names(spec: Option<&Value>, event_type: &str, descriptions: bool) -> Value {
        let mut out = Map::new();
        for loc in ["en-US", "zh-CN", "zh-TW"] {
            let mut val = None;
            if let Some(sp) = spec {
                if descriptions {
                    if let Some(d) = sp.get("descriptions").and_then(|v| v.get(loc)).and_then(|v| v.as_str()) { if !d.is_empty() { val = Some(d.to_string()); } }
                }
                if val.is_none() {
                    if let Some(n) = sp.get("names").and_then(|v| v.get(loc)).and_then(|v| v.as_str()) { if !n.is_empty() { val = Some(n.to_string()); } }
                }
            }
            out.insert(loc.to_string(), json!(val.unwrap_or_else(|| event_type.to_string())));
        }
        Value::Object(out)
    }
    pub fn auth_method_labels(method: &str) -> (String, String, String) {
        match method {
            "password" | "" => ("Password".into(), "密码".into(), "密碼".into()),
            "oauth" | "oidc" => ("Third-party authorization (OAuth)".into(), "第三方授权（OAuth）".into(), "第三方授權（OAuth）".into()),
            "passkey" => ("Passkey".into(), "通行密钥".into(), "通行密鑰".into()),
            "token" => ("Token".into(), "令牌".into(), "權杖".into()),
            other => (other.to_string(), other.to_string(), other.to_string()),
        }
    }
    pub fn auth_provider_display(payload: &Value, loc: &str) -> String {
        let provider = ec_str(&payload["authProvider"]);
        let name = ec_str(&payload["authProviderName"]);
        let mut base = provider.clone();
        match provider.to_ascii_lowercase().as_str() {
            "github" => base = "GitHub".into(),
            "google" => base = "Google".into(),
            "oidc" => base = "OIDC".into(),
            "wechat" | "weixin" => base = "WeChat".into(),
            "qq" => base = "QQ".into(),
            _ => {}
        }
        if provider.is_empty() {
            if !name.is_empty() { return name; }
            return match loc {
                "en-US" => "Third-party sign-in (unknown method)".into(),
                "zh-TW" => "第三方登入（方式未知）".into(),
                _ => "第三方登录（方式未知）".into(),
            };
        }
        if !name.is_empty() && !base.is_empty() {
            if loc.starts_with("en") { return format!("{} ({})", name, base); }
            return format!("{}（{}）", name, base);
        }
        if base.is_empty() { base = provider; }
        base
    }
    pub fn reason_label(reason: &str, loc: &str) -> String {
        match reason {
            "invalid_credentials" => match loc { "zh-CN" => "账号或密码错误", "zh-TW" => "帳號或密碼錯誤", _ => "Invalid account or password" }.into(),
            "twofa_invalid" => match loc { "zh-CN" => "两步验证码错误", "zh-TW" => "兩步驗證碼錯誤", _ => "Invalid two-factor code" }.into(),
            "account_disabled" => match loc { "zh-CN" => "账号已被禁用", "zh-TW" => "帳號已被停用", _ => "Account disabled" }.into(),
            "" => "".into(),
            other => other.into(),
        }
    }
    pub fn bool_label(v: bool, loc: &str) -> String {
        if v { if loc == "en-US" { "Yes".into() } else { "是".into() } } else if loc == "en-US" { "No".into() } else { "否".into() }
    }
    pub fn detail_label(name: &str, loc: &str) -> String {
        let pick = |en: &str, zh: &str, tw: &str| match loc { "zh-CN" => zh.to_string(), "zh-TW" => tw.to_string(), _ => en.to_string() };
        match name {
            "account" => pick("Account", "账号", "帳號"),
            "authMethod" => pick("Authentication", "认证方式", "驗證方式"),
            "mfaRequired" => pick("MFA required", "需要二次验证", "需要二次驗證"),
            "mfaProvided" => pick("MFA response submitted", "已提交二次验证信息", "已提交二次驗證資訊"),
            "reason" => pick("Reason", "失败原因", "失敗原因"),
            "sourceIP" => pick("Source IP", "来源 IP", "來源 IP"),
            "sourceIPLocation" => pick("Source IP location", "来源 IP 归属地", "來源 IP 歸屬地"),
            "authProvider" => pick("Sign-in provider", "第三方登录提供方", "第三方登入提供方"),
            "authProviderName" => pick("Provider display name", "提供方显示名", "提供方顯示名稱"),
            "userAgent" => pick("User agent", "客户端", "用戶端"),
            other => other.to_string(),
        }
    }
    fn generic_detail_value(v: &Value) -> String {
        match v {
            Value::Null => "".into(),
            Value::String(s) => s.clone(),
            Value::Bool(b) => if *b { "true".into() } else { "false".into() },
            Value::Number(n) => n.to_string(),
            other => other.to_string(),
        }
    }
    pub fn build_presentation(&self, ev: &mut Value) {
        let event_type = ev.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let spec = self.specs_by_type.get(&event_type);
        let payload = ev.get("payload").cloned().unwrap_or(json!({}));
        let empty_names = ev.get("names").and_then(|v| v.as_object()).map(|o| o.is_empty()).unwrap_or(true);
        if empty_names {
            let names = Self::normalize_names(spec, &event_type, false);
            ev["names"] = names;
        }
        if event_type == "auth.login_failed" || event_type == "auth.login_succeeded" {
            let mut method = ec_str(&payload["authMethod"]);
            if method.is_empty() { method = "password".into(); }
            let (mp_en, mp_zh, mp_tw) = Self::auth_method_labels(&method);
            let mut service = HashMap::new();
            service.insert("en-US".to_string(), mp_en.clone());
            service.insert("zh-CN".to_string(), mp_zh.clone());
            service.insert("zh-TW".to_string(), mp_tw.clone());
            if method == "oauth" || method == "oidc" {
                for loc in ["en-US", "zh-CN", "zh-TW"] { service.insert(loc.to_string(), Self::auth_provider_display(&payload, loc)); }
            }
            let prefix = match event_type.as_str() { _ => true }.then(|| ()).map(|_| ()).is_some();
            let _ = prefix;
            let mut titles = Map::new();
            for loc in ["en-US", "zh-CN", "zh-TW"] {
                let pre = match loc { "en-US" => "Admin console", "zh-TW" => "管理後台", _ => "管理后台" };
                let suf = if event_type == "auth.login_succeeded" {
                    match loc { "en-US" => "Sign-in succeeded", "zh-TW" => "登入成功", _ => "登录成功" }
                } else {
                    match loc { "en-US" => "Sign-in failed", "zh-TW" => "登入失敗", _ => "登录失败" }
                };
                titles.insert(loc.to_string(), json!(format!("{} · {} · {}", pre, service[loc], suf)));
            }
            let account = ec_str(&payload["account"]);
            let reason = ec_str(&payload["reason"]);
            let source_ip = ec_str(&payload["sourceIP"]);
            let location = ec_str(&payload["sourceIPLocation"]);
            let mut summaries = Map::new();
            for loc in ["en-US", "zh-CN", "zh-TW"] {
                let title = titles[loc].as_str().unwrap_or("").to_string();
                let mut parts = vec![title];
                if !account.is_empty() {
                    let acct = match loc { "en-US" => format!("Account {}", account), "zh-TW" => format!("帳號 {}", account), _ => format!("账号 {}", account) };
                    parts.push(acct);
                }
                if !(event_type == "auth.login_succeeded" && reason == "success") {
                    let rl = Self::reason_label(&reason, loc);
                    if !rl.is_empty() { parts.push(rl); }
                }
                if !source_ip.is_empty() {
                    let mut ip_part = source_ip.clone();
                    if !location.is_empty() { ip_part = format!("{} ({})", ip_part, location); }
                    let ip = match loc { "en-US" => format!("Source IP: {}", ip_part), "zh-TW" => format!("來源 IP: {}", ip_part), _ => format!("来源 IP: {}", ip_part) };
                    parts.push(ip);
                }
                summaries.insert(loc.to_string(), json!(parts.join(" · ")));
            }
            let mut details = Map::new();
            for loc in ["en-US", "zh-CN", "zh-TW"] {
                let mut fields: Vec<Value> = vec![];
                if !account.is_empty() {
                    fields.push(json!({"name":"account","label":Self::detail_label("account", loc),"value":account}));
                }
                if payload.as_object().map(|o| o.contains_key("authMethod")).unwrap_or(false) {
                    let lbl = match loc { "zh-CN" => &mp_zh, "zh-TW" => &mp_tw, _ => &mp_en };
                    fields.push(json!({"name":"authMethod","label":Self::detail_label("authMethod", loc),"value":lbl}));
                }
                if !ec_str(&payload["authProvider"]).is_empty() {
                    fields.push(json!({"name":"authProvider","label":Self::detail_label("authProvider", loc),"value":Self::auth_provider_display(&payload, loc)}));
                }
                if let Some(v) = payload.get("mfaRequired").and_then(|v| v.as_bool()) {
                    fields.push(json!({"name":"mfaRequired","label":Self::detail_label("mfaRequired", loc),"value":Self::bool_label(v, loc)}));
                }
                if let Some(v) = payload.get("mfaProvided").and_then(|v| v.as_bool()) {
                    fields.push(json!({"name":"mfaProvided","label":Self::detail_label("mfaProvided", loc),"value":Self::bool_label(v, loc)}));
                }
                if !reason.is_empty() && !(event_type == "auth.login_succeeded" && reason == "success") {
                    fields.push(json!({"name":"reason","label":Self::detail_label("reason", loc),"value":Self::reason_label(&reason, loc)}));
                }
                if !source_ip.is_empty() {
                    fields.push(json!({"name":"sourceIP","label":Self::detail_label("sourceIP", loc),"value":source_ip}));
                }
                if !location.is_empty() {
                    fields.push(json!({"name":"sourceIPLocation","label":Self::detail_label("sourceIPLocation", loc),"value":location}));
                }
                details.insert(loc.to_string(), Value::Array(fields));
            }
            ev["titles"] = Value::Object(titles);
            ev["summaries"] = Value::Object(summaries);
            ev["details"] = Value::Object(details);
            return;
        }
        let names = Self::normalize_names(spec, &event_type, false);
        let descs = Self::normalize_names(spec, &event_type, true);
        let mut titles = Map::new();
        let mut summaries = Map::new();
        for loc in ["en-US", "zh-CN", "zh-TW"] {
            let name = names.get(loc).and_then(|v| v.as_str()).unwrap_or(&event_type).to_string();
            let desc = descs.get(loc).and_then(|v| v.as_str()).unwrap_or("");
            titles.insert(loc.to_string(), json!(name));
            if !desc.is_empty() && desc != event_type {
                summaries.insert(loc.to_string(), json!(format!("{} · {}", name, desc)));
            } else {
                summaries.insert(loc.to_string(), json!(name));
            }
        }
        ev["titles"] = Value::Object(titles);
        ev["summaries"] = Value::Object(summaries);
        let mut keys: Vec<String> = payload.as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default();
        keys.sort();
        let mut details = Map::new();
        for loc in ["en-US", "zh-CN", "zh-TW"] {
            let mut fields = vec![];
            for k in &keys {
                fields.push(json!({"name": k, "label": k, "value": Self::generic_detail_value(&payload[k])}));
            }
            details.insert(loc.to_string(), Value::Array(fields));
        }
        ev["details"] = Value::Object(details);
    }
    pub fn event_dto(ev: &Value, full: bool) -> Value {
        let mut out = json!({
            "seq": ec_i64(&ev["seq"]).unwrap_or(0).to_string(),
            "id": ev["id"], "type": ev["type"], "source": ev["source"],
            "schemaVersion": ev["schemaVersion"], "class": ev["class"], "severity": ev["severity"],
            "subjectKey": ev["subjectKey"], "occurredAt": ev["occurredAt"], "receivedAt": ev["receivedAt"]
        });
        if let Some(labels) = ev.get("labels").and_then(|v| v.as_object()) { if !labels.is_empty() { out["labels"] = Value::Object(labels.clone()); } }
        if let Some(x) = ev.get("relatedFaultId").and_then(|v| v.as_str()) { if !x.is_empty() { out["relatedFaultId"] = json!(x); } }
        if let Some(x) = ev.get("loginGroupKey").and_then(|v| v.as_str()) { if !x.is_empty() { out["loginGroupKey"] = json!(x); } }
        if full { out["payload"] = ev.get("payload").cloned().unwrap_or(json!({})); }
        if let Some(x) = ev.get("names") { if !x.is_null() { out["names"] = x.clone(); } }
        if let Some(x) = ev.get("titles") { if !x.is_null() { out["titles"] = x.clone(); } }
        if let Some(x) = ev.get("summaries") { if !x.is_null() { out["summaries"] = x.clone(); } }
        if full { if let Some(x) = ev.get("details") { if !x.is_null() { out["details"] = x.clone(); } } }
        if let Some(x) = ev.get("automationObject") { if !x.is_null() { out["automationObject"] = x.clone(); } }
        if let Some(x) = ev.get("automationLabels").and_then(|v| v.as_object()) { if !x.is_empty() { out["automationLabels"] = Value::Object(x.clone()); } }
        out
    }
    pub fn event_meta(ev: &Value) -> Value {
        json!({
            "occurredAt": ev.get("occurredAt").cloned().unwrap_or(json!(ec_now_iso())),
            "severity": ev.get("severity").cloned().unwrap_or(json!("info")),
            "subjectKey": ev.get("subjectKey").cloned().unwrap_or(json!(""))
        })
    }
    pub fn message_title_summary(&self, event_type: &str, payload: &Value, locale: &str) -> (String, String) {
        let mut ev = json!({"type": event_type, "payload": payload});
        self.build_presentation(&mut ev);
        let loc = if locale.is_empty() { "zh-CN" } else { locale };
        let mut title = ec_str(&ev["titles"][loc]);
        if title.is_empty() { title = ec_str(&ev["titles"]["zh-CN"]); }
        if title.is_empty() { title = event_type.to_string(); }
        let mut summary = ec_str(&ev["summaries"][loc]);
        if summary.is_empty() { summary = ec_str(&ev["summaries"]["zh-CN"]); }
        if summary.is_empty() { summary = title.clone(); }
        (title, summary)
    }
    pub fn md_escape(s: &str) -> String {
        s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('*', "&#42;")
    }
    pub fn auth_markdown_body(&self, ctx: &Value, event_type: &str, payload: &Value, locale: &str, title: &str, summary: &str, instance_name: &str) -> String {
        let mut b = String::new();
        b.push_str(&format!("## {}\n\n", Self::md_escape(title)));
        let inst_label = if locale == "en-US" { "Lucky instance:" } else { "Lucky 实例：" };
        b.push_str(&format!("**{}** {}\n\n", inst_label, Self::md_escape(instance_name)));
        b.push_str(&format!("> {}\n\n", Self::md_escape(summary)));
        let account = ec_str(&payload["account"]);
        if !account.is_empty() {
            let esc = Self::md_escape(&account);
            let line = match locale { "en-US" => format!("**Account:** {}", esc), "zh-TW" => format!("**帳號:** {}", esc), _ => format!("**账号:** {}", esc) };
            b.push_str(&format!("{}\n\n", line));
        }
        let source_ip = ec_str(&payload["sourceIP"]);
        let location = ec_str(&payload["sourceIPLocation"]);
        if !source_ip.is_empty() {
            let ip_label = match locale { "zh-CN" => "来源 IP", "zh-TW" => "來源 IP", _ => "Source IP" };
            let mut line = format!("**{}:** {}", ip_label, Self::md_escape(&source_ip));
            if !location.is_empty() { line.push_str(&format!(" ({})", Self::md_escape(&location))); }
            b.push_str(&format!("{}\n\n", line));
        }
        let mut method = ec_str(&payload["authMethod"]);
        if method.is_empty() { method = "password".into(); }
        let (mp_en, mp_zh, mp_tw) = Self::auth_method_labels(&method);
        let method_label = match locale { "zh-CN" => mp_zh, "zh-TW" => mp_tw, _ => mp_en };
        if !method_label.is_empty() {
            let lbl = match locale { "zh-CN" => "认证方式", "zh-TW" => "驗證方式", _ => "Authentication" };
            b.push_str(&format!("**{}:** {}\n\n", lbl, Self::md_escape(&method_label)));
        }
        let provider = ec_str(&payload["authProvider"]);
        if !provider.is_empty() {
            let disp = match provider.to_ascii_lowercase().as_str() { "github" => "GitHub".to_string(), "google" => "Google".to_string(), "oidc" => "OIDC".to_string(), "wechat" | "weixin" => "WeChat".to_string(), "qq" => "QQ".to_string(), _ => provider.clone() };
            let lbl = match locale { "zh-CN" => "第三方登录提供方", "zh-TW" => "第三方登入提供方", _ => "Sign-in provider" };
            b.push_str(&format!("**{}:** {}\n\n", lbl, Self::md_escape(&disp)));
        }
        let pn = ec_str(&payload["authProviderName"]);
        if !pn.is_empty() {
            let lbl = match locale { "zh-CN" => "提供方显示名", "zh-TW" => "提供方顯示名稱", _ => "Provider display name" };
            b.push_str(&format!("**{}:** {}\n\n", lbl, Self::md_escape(&pn)));
        }
        if let Some(v) = payload.get("mfaRequired").and_then(|v| v.as_bool()) {
            let lbl = Self::detail_label("mfaRequired", if locale == "en-US" { "en-US" } else if locale == "zh-TW" { "zh-TW" } else { "zh-CN" });
            b.push_str(&format!("**{}:** {}\n\n", lbl, Self::md_escape(&Self::bool_label(v, locale))));
        }
        if let Some(v) = payload.get("mfaProvided").and_then(|v| v.as_bool()) {
            let lbl = Self::detail_label("mfaProvided", if locale == "en-US" { "en-US" } else if locale == "zh-TW" { "zh-TW" } else { "zh-CN" });
            b.push_str(&format!("**{}:** {}\n\n", lbl, Self::md_escape(&Self::bool_label(v, locale))));
        }
        let ua = ec_str(&payload["userAgent"]);
        if !ua.is_empty() {
            let lbl = match locale { "en-US" => "Client", "zh-TW" => "用戶端", _ => "客户端" };
            b.push_str(&format!("**{}:** {}\n\n", lbl, Self::md_escape(&ua)));
        }
        let reason = ec_str(&payload["reason"]);
        if !reason.is_empty() && !(event_type == "auth.login_succeeded" && reason == "success") {
            let lbl = match locale { "en-US" => "Reason", "zh-TW" => "失敗原因", _ => "失败原因" };
            b.push_str(&format!("**{}:** {}\n\n", lbl, Self::md_escape(&Self::reason_label(&reason, locale))));
        }
        if let Some(occ) = ctx.pointer("/event/occurredAt").and_then(|v| v.as_str()) {
            if let Some(dt) = ec_parse_time(occ) {
                let tl = ec_fmt_cst(dt);
                let tl = tl.split('.').next().map(|s| s.split('+').next().unwrap_or(s)).unwrap_or("").to_string();
                // cst format is YYYY-MM-DDTHH:MM:SS+08:00; convert T to space
                let tl = tl.replace('T', " ");
                let label = match locale { "en-US" => "**Occurred at: ** ", "zh-TW" => "**發生時間：** ", _ => "**发生时间：** " };
                b.push_str(&format!("{}{}\n\n", label, tl));
            }
        }
        b
    }
    pub fn render_prepared(&self, ch: &Value, event_type: &str, payload: &Value, meta: &Value, locale: &str, instance_name: &str, recipient_key: &str) -> Result<Value, String> {
        if ch.is_null() { return Err("channel not found".into()); }
        let mut loc = locale.to_string();
        if loc.is_empty() { loc = ch.get("messageLocale").and_then(|v| v.as_str()).unwrap_or("").to_string(); }
        if loc.is_empty() { loc = "zh-CN".into(); }
        let mut inst = instance_name.to_string();
        if inst.is_empty() { inst = "Lucky".into(); }
        let meta_occ = meta.get("occurredAt").and_then(|v| v.as_str()).filter(|x| !x.is_empty()).map(|x| x.to_string()).unwrap_or_else(ec_now_iso);
        let meta_sev = meta.get("severity").and_then(|v| v.as_str()).filter(|x| !x.is_empty()).unwrap_or("info").to_string();
        let meta_subj = meta.get("subjectKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let (mut ctx, _, _) = self.mc.build_context(event_type, "", &inst, &loc, "Asia/Shanghai", payload, meta);
        if let Some(spec) = self.specs_by_type.get(event_type) {
            if let Some(vars) = spec.get("variables").and_then(|v| v.as_array()) {
                if let Some(o) = ctx.as_object_mut() {
                    for v in vars { if let Some(n) = v.get("name").and_then(|v| v.as_str()) { o.remove(n); } }
                }
            }
        }
        if let Some(o) = ctx.as_object_mut() {
            if let Some(p) = payload.as_object() { for (k, v) in p { o.insert(k.clone(), v.clone()); } }
        }
        let (title, summary) = self.message_title_summary(event_type, payload, &loc);
        ctx["display"] = json!({"frontendEntry":"","severity":meta_sev,"source":"","sourceIPIsIdentity":false,"summary":summary,"title":title,"webLoginMethod":""});
        ctx["event"] = json!({"class":"","id":"","occurredAt":meta_occ,"receivedAt":meta_occ,"schemaVersion":1,"severity":meta_sev,"source":"","subjectKey":meta_subj,"type":event_type});
        ctx["message"] = json!({"isTest":true,"kind":"event","source":{"id":"local","instanceId":"local","instanceName":inst,"isLocal":true,"kind":"local_lucky","name":"local"}});
        if let Some(r) = ctx.get_mut("render").and_then(|v| v.as_object_mut()) {
            r.insert("timeZone".into(), json!("Asia/Shanghai"));
            r.insert("locale".into(), json!(loc));
        }
        let profile_id = messagechannels::channel_profile(ch);
        let (raw_fields, custom) = self.mc.resolve_template_for_channel(ch, event_type, &profile_id, &loc);
        let mut rendered: HashMap<String, String> = if !custom && profile_id == "markdown" && (event_type == "auth.login_failed" || event_type == "auth.login_succeeded") {
            let mut m = HashMap::new();
            m.insert("title".into(), title.clone());
            m.insert("body".into(), self.auth_markdown_body(&ctx, event_type, payload, &loc, &title, &summary, &inst));
            m
        } else {
            self.mc.render_fields(&raw_fields, &ctx)?
        };
        if rendered.is_empty() {
            rendered.insert("title".into(), event_type.into());
            rendered.insert("body".into(), event_type.into());
        }
        if !rendered.contains_key("title") {
            let t = rendered.get("subject").cloned().or_else(|| ec_str(&ctx["display"]["title"]).into()).unwrap_or_else(|| event_type.to_string());
            rendered.insert("title".into(), if t.is_empty() { event_type.to_string() } else { t });
        }
        if !rendered.contains_key("body") {
            let b = rendered.get("text").cloned().or_else(|| rendered.get("html").cloned()).unwrap_or_else(|| rendered["title"].clone());
            rendered.insert("body".into(), b);
        }
        let fields: Map<String, Value> = rendered.into_iter().map(|(k, v)| (k, json!(v))).collect();
        Ok(json!({
            "channelId": ch.get("id").cloned().unwrap_or(json!("")),
            "recipientKey": recipient_key,
            "format": profile_id,
            "contentType": "",
            "fields": Value::Object(fields)
        }))
    }
    pub fn prepare_destinations(&self, event_type: &str, payload: &Value, meta: &Value, dests: &[Value]) -> Result<Vec<Value>, String> {
        let instance_name = self.inner.lock().get("InstanceName").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let mut out = vec![];
        for d in dests {
            let locale = d.get("locale").and_then(|v| v.as_str()).unwrap_or("");
            if !ec_allowed_locale(locale) { return Err("invalid locale".into()); }
            let ch_id = d.get("channelId").and_then(|v| v.as_str()).unwrap_or("");
            let recipient_key = d.get("recipientKey").and_then(|v| v.as_str()).unwrap_or("");
            let ch = {
                let st = self.mc.inner.lock();
                st.pointer(&format!("/channels/{}", ch_id.replace('~', "~0").replace('/', "~1"))).cloned()
            };
            let Some(ch) = ch else { return Err("channel not found".into()); };
            let p = self.render_prepared(&ch, event_type, payload, meta, locale, &instance_name, recipient_key)?;
            out.push(p);
        }
        Ok(out)
    }
    pub async fn deliver_prepared(&self, ch_id: &str, event_type: &str, preview: &Value, source: &str) -> Value {
        let ch = {
            let st = self.mc.inner.lock();
            st.pointer(&format!("/channels/{}", ch_id.replace('~', "~0").replace('/', "~1"))).cloned()
        };
        let Some(ch) = ch else {
            return json!({"success":false,"errorKind":"not_found","message":"channel not found"});
        };
        let fields = preview.get("fields").cloned().unwrap_or(json!({}));
        let title = fields.get("title").and_then(|v| v.as_str()).unwrap_or("");
        let body = fields.get("body").and_then(|v| v.as_str()).unwrap_or("");
        let profile = preview.get("format").and_then(|v| v.as_str()).unwrap_or("");
        let res = self.mc.dispatch_channel(ch.clone(), title, body, &fields, &Value::Null, &Value::Null, profile, event_type).await;
        self.mc.record_delivery(&ch, source, title, body, event_type, profile, "", &res);
        res
    }
    pub fn http_status_of(res: &Value) -> i64 {
        if let Some(n) = res.pointer("/receipt/statusCode").and_then(ec_i64) { return n; }
        if res.get("success").and_then(|v| v.as_bool()).unwrap_or(false) { return 200; }
        0
    }

    // ---------------- audit / event helpers ----------------
    pub fn audit_locked(st: &mut Value, actor: &str, ip: &str, ua: &str, action: &str, resource_type: &str, outcome: &str, data: Option<Value>) {
        let now = ec_now_iso();
        let seq = st.get("StoreSeq").and_then(ec_i64).unwrap_or(0) + 1;
        st["StoreSeq"] = json!(seq);
        let prefix = st.get("Prefix").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let mut rec = json!({
            "seq": seq.to_string(),
            "id": format!("au_{}_{}", prefix, seq),
            "createdAt": now, "updatedAt": now,
            "actor": if actor.is_empty() { "system" } else { actor },
            "ip": ip, "userAgent": ua, "action": action, "actionKey": action,
            "resourceKey": format!("eventcenter.{}", resource_type), "resourceType": resource_type,
            "outcome": if outcome.is_empty() { "success" } else { outcome }
        });
        if let Some(d) = data { if d.as_object().map(|o| !o.is_empty()).unwrap_or(false) { rec["data"] = d; } }
        if let Some(arr) = st.get_mut("AuditRecords").and_then(|v| v.as_array_mut()) { arr.push(rec); }
    }
    pub fn find_event_index(st: &Value, id: &str) -> Option<usize> {
        st.get("Events").and_then(|v| v.as_array()).and_then(|a| a.iter().position(|e| e.get("id").and_then(|v| v.as_str()) == Some(id)))
    }
    pub fn next_delivery_id(st: &mut Value) -> String {
        let seq = st.get("DeliverySeq").and_then(ec_i64).unwrap_or(0) + 1;
        st["DeliverySeq"] = json!(seq);
        let prefix = st.get("DeliveryPrefix").and_then(|v| v.as_str()).unwrap_or("").to_string();
        format!("dl_{}_{}", prefix, seq)
    }
    pub fn add_execution(st: &mut Value, mut ex: Value) -> Value {
        let seq = st.get("StoreSeq").and_then(ec_i64).unwrap_or(0) + 1;
        st["StoreSeq"] = json!(seq);
        let prefix = st.get("Prefix").and_then(|v| v.as_str()).unwrap_or("").to_string();
        ex["id"] = json!(format!("au_{}_{}", prefix, seq));
        ex["seq"] = json!(seq.to_string());
        if ex.get("recordedAt").and_then(|v| v.as_str()).map(|s| s.is_empty()).unwrap_or(true) { ex["recordedAt"] = json!(ec_now_iso()); }
        let ret = ex.clone();
        if let Some(arr) = st.get_mut("Executions").and_then(|v| v.as_array_mut()) { arr.push(ex); }
        ret
    }
    pub fn record_trace(st: &mut Value, event_id: &str, rule_id: &str, step_id: &str, delivery_id: &str, invocation_id: &str) {
        if let Some(idx) = Self::find_event_index(st, event_id) {
            if let Some(ev) = st.get_mut("Events").and_then(|v| v.as_array_mut()).and_then(|a| a.get_mut(idx)) {
                for (key, val) in [("traceRuleIds", rule_id), ("traceStepIds", step_id), ("traceDeliveryIds", delivery_id), ("traceInvocationIds", invocation_id)] {
                    if val.is_empty() { continue; }
                    let mut list: Vec<String> = ev.get(key).and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
                    unique_append(&mut list, val);
                    ev[key] = json!(list);
                }
            }
        }
    }
    pub fn trim_events_locked(&self, st: &mut Value) {
        let max_age = st.pointer("/Retention/events/maxAge").and_then(ec_i64).unwrap_or(0);
        let max_count = st.pointer("/Retention/events/maxCount").and_then(ec_i64).unwrap_or(0);
        let now = ec_now();
        let pending_ids: HashSet<String> = st.get("Outbox").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|it| {
            let state = it.get("state").and_then(|v| v.as_str()).unwrap_or("");
            if matches!(state, "pending"|"processing"|"retry_wait"|"retryWait"|"blocked") { it.get("eventId").and_then(|v| v.as_str()).map(|s| s.to_string()) } else { None }
        }).collect()).unwrap_or_default();
        let mut events = st.get("Events").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        if events.is_empty() { return; }
        if max_age > 0 {
            events.retain(|ev| {
                let id = ev.get("id").and_then(|v| v.as_str()).unwrap_or("");
                if pending_ids.contains(id) { return true; }
                match ev.get("occurredAt").and_then(|v| v.as_str()).and_then(ec_parse_time) {
                    Some(t) => (now - t).num_nanoseconds().unwrap_or(0) <= max_age,
                    None => true,
                }
            });
        }
        if max_count > 0 && events.len() as i64 > max_count {
            let mut excess = events.len() as i64 - max_count;
            let mut kept = vec![];
            for ev in events {
                let id = ev.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if excess > 0 && !pending_ids.contains(&id) { excess -= 1; continue; }
                kept.push(ev);
            }
            events = kept;
        }
        st["Events"] = Value::Array(events);
    }
    pub fn validate_payload(&self, event_type: &str, payload: &Value) -> Result<(), String> {
        let Some(spec) = self.specs_by_type.get(event_type) else { return Err("unknown event".into()); };
        let mut vars: HashMap<String, Value> = HashMap::new();
        if let Some(arr) = spec.get("variables").and_then(|v| v.as_array()) {
            for v in arr { if let Some(n) = v.get("name").and_then(|v| v.as_str()) { vars.insert(n.to_string(), v.clone()); } }
        }
        for (k, val) in clone_map(payload) {
            let Some(v) = vars.get(&k) else { return Err(format!("unknown field {}", k)); };
            if val.is_null() {
                if v.get("required").and_then(|v| v.as_bool()).unwrap_or(false) && !v.get("nullable").and_then(|v| v.as_bool()).unwrap_or(false) { return Err(format!("field {} required", k)); }
                continue;
            }
            let typ = v.get("type").and_then(|v| v.as_str()).unwrap_or("");
            match typ {
                "string" | "time" => {
                    let Some(s) = val.as_str() else { return Err(format!("field {} must be string", k)); };
                    let ml = v.get("maxLength").and_then(ec_i64).unwrap_or(0);
                    if ml > 0 && s.len() as i64 > ml { return Err(format!("field {} too long", k)); }
                }
                "boolean" => if !val.is_boolean() { return Err(format!("field {} must be boolean", k)); },
                "number" => if !val.is_number() { return Err(format!("field {} must be number", k)); },
                "array" => if !val.is_array() { return Err(format!("field {} must be array", k)); },
                _ => {}
            }
        }
        Ok(())
    }
    pub fn test_event_envelope(&self, event_type: &str, example: &str, payload_input: Option<&Value>, severity: &str, subject_key: &str, labels: &Value, occurred_at: Option<&str>) -> Result<Value, EcErr> {
        let Some(spec) = self.specs_by_type.get(event_type) else { return Err(EcErr::new("invalid_event", 2)); };
        let examples = spec.get("examplePayloads").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        let mut ex = example.to_string();
        if ex.is_empty() {
            if examples.contains_key("default") { ex = "default".into(); }
            else { let mut keys: Vec<String> = examples.keys().cloned().collect(); keys.sort(); if let Some(k) = keys.first() { ex = k.clone(); } }
        }
        let ex_payload = examples.get(&ex).cloned();
        if ex_payload.is_none() && payload_input.is_none() { return Err(EcErr::new("invalid_event", 2)); }
        let payload = if let Some(p) = payload_input {
            p.clone()
        } else {
            ex_payload.unwrap()
        };
        if self.validate_payload(event_type, &payload).is_err() { return Err(EcErr::new("invalid_event", 3)); }
        let mut sev = severity.to_string();
        if sev.is_empty() { sev = spec.get("defaultSeverity").and_then(|v| v.as_str()).unwrap_or("").to_string(); }
        if sev.is_empty() { sev = "info".into(); }
        if !ec_valid_severity(&sev) { return Err(EcErr::new("invalid_event", 3)); }
        let now = ec_now();
        let occ = occurred_at.and_then(ec_parse_time).unwrap_or(now);
        let mut ev = json!({
            "seq": 0, "id": format!("test_{}", messagechannels::random_hex(12)),
            "type": event_type,
            "source": spec.get("source").cloned().unwrap_or(json!("")),
            "schemaVersion": spec.get("schemaVersion").cloned().unwrap_or(json!(1)),
            "class": spec.get("class").cloned().unwrap_or(json!("")),
            "severity": sev, "subjectKey": subject_key,
            "occurredAt": ec_fmt(occ), "receivedAt": ec_fmt(now),
            "labels": if labels.is_object() { labels.clone() } else { json!({}) },
            "payload": payload
        });
        self.build_presentation(&mut ev);
        Ok(ev)
    }
    pub fn editor_sample(&self, event_type: &str, sample_id: &str) -> Option<Value> {
        if sample_id.is_empty() { return None; }
        let spec = self.specs_by_type.get(event_type)?;
        if let Some(ids) = self.sample_ids.get(event_type) {
            if !ids.is_empty() && !ids.contains_key(sample_id) { return None; }
        } else if sample_id != "standard" { return None; }
        let payload = if event_type == "auth.login_failed" {
            let mut p = json!({
                "account":"sample-user","authMethod":"oauth","authProvider":"github",
                "mfaProvided":true,"mfaRequired":true,"reason":"twofa_invalid",
                "sourceIP":"203.0.113.8","sourceIPLocation":"Example region · Example ISP","userAgent":"Example browser"
            });
            match sample_id {
                "oidc" => { p["authProvider"] = json!("oidc"); p["authProviderName"] = json!("Company SSO"); }
                "password" => { p["authMethod"] = json!("password"); p["authProvider"] = Value::Null; }
                "optional_empty" => { p = json!({"account":null,"authMethod":"oauth","authProvider":null,"mfaProvided":false,"mfaRequired":false,"reason":"twofa_invalid","userAgent":null}); }
                "special_text" => { p["userAgent"] = json!("<script>alert(1)</script> & **text** {{.account}}"); }
                _ => {}
            }
            p
        } else {
            let ex = spec.get("examplePayloads").and_then(|v| v.as_object()).cloned().unwrap_or_default();
            if let Some(d) = ex.get("default") { d.clone() }
            else if let Some((_, v)) = ex.iter().next() { v.clone() }
            else { json!({}) }
        };
        let now = ec_now_iso();
        let ev = json!({
            "class": spec.get("class").cloned().unwrap_or(json!("")),
            "id": format!("sample-{}-{}", event_type, sample_id),
            "labels": {},
            "occurredAt": now, "receivedAt": now,
            "payload": payload,
            "schemaVersion": spec.get("schemaVersion").cloned().unwrap_or(json!(1)),
            "severity": spec.get("defaultSeverity").cloned().unwrap_or(json!("info")),
            "source": spec.get("source").cloned().unwrap_or(json!("")),
            "subjectKey": "",
            "type": event_type
        });
        Some(json!({"event": ev}))
    }
    fn extract_event_from_sample(sample: &Value) -> Option<Value> {
        let ev = sample.get("event")?.as_object()?.clone();
        if ec_str(&Value::Object(ev.clone()).get("type").cloned().unwrap_or(Value::Null)).is_empty() { return None; }
        if ev.get("id").and_then(|v| v.as_str()).map(|s| s.is_empty()).unwrap_or(true) { return None; }
        if !ev.get("payload").map(|v| v.is_object()).unwrap_or(false) { return None; }
        for k in ["occurredAt", "receivedAt"] {
            let s = ev.get(k).and_then(|v| v.as_str()).unwrap_or("");
            if s.is_empty() || ec_parse_time(s).is_none() { return None; }
        }
        if !ev.contains_key("schemaVersion") { return None; }
        Some(Value::Object(ev))
    }
    pub fn parse_test_event_input(&self, ev_map: &Value) -> Result<Value, EcErr> {
        let event_type = ev_map.get("eventType").and_then(|v| v.as_str()).unwrap_or("");
        if self.specs_by_type.get(event_type).is_none() { return Err(EcErr::new("invalid_event", 2)); }
        let payload_input = ev_map.get("payload").cloned();
        let payload = match payload_input {
            Some(Value::Object(_)) => payload_input.unwrap(),
            _ => return Err(EcErr::new("invalid_event", 2)),
        };
        let example = ev_map.get("example").and_then(|v| v.as_str()).unwrap_or("");
        let severity = ev_map.get("severity").and_then(|v| v.as_str()).unwrap_or("");
        let subject_key = ev_map.get("subjectKey").and_then(|v| v.as_str()).unwrap_or("");
        let labels = ev_map.get("labels").cloned().unwrap_or(json!({}));
        let occurred = ev_map.get("occurredAt").and_then(|v| v.as_str());
        let mut ev = self.test_event_envelope(event_type, example, Some(&payload), severity, subject_key, &labels, occurred)?;
        if let Some(rec) = ev_map.get("receivedAt").and_then(|v| v.as_str()) {
            if let Some(_t) = ec_parse_time(rec) { ev["receivedAt"] = json!(rec); }
        }
        Ok(ev)
    }

    // ---------------- ingestion ----------------
    pub fn ingest_event(self: &Arc<Self>, event_type: &str, source: &str, schema_version: i64, class: &str, severity: &str, subject_key: &str, occurred_at: Option<&str>, received_at: Option<&str>, labels: Value, payload: Value) -> Option<Value> {
        let mut st_guard = self.inner.lock();
        if !ec_bool(&st_guard["Master"]["enabled"]) { return None; }
        let pr = st_guard.pointer(&format!("/Processors/{}", event_type.replace('~', "~0").replace('/', "~1")));
        let mode = pr.and_then(|p| p.get("mode")).and_then(|v| v.as_str()).filter(|x| !x.is_empty()).unwrap_or("disabled").to_string();
        if mode == "disabled" {
            let rej = st_guard.pointer("/Stats/rejected").and_then(ec_i64).unwrap_or(0) + 1;
            st_guard["Stats"]["rejected"] = json!(rej);
            return None;
        }
        let spec = self.specs_by_type.get(event_type).cloned();
        let mut src = source.to_string();
        let mut schema = schema_version;
        let mut cls = class.to_string();
        let mut sev = severity.to_string();
        if let Some(sp) = &spec {
            if src.is_empty() { src = sp.get("source").and_then(|v| v.as_str()).unwrap_or("").to_string(); }
            if schema == 0 { schema = sp.get("schemaVersion").and_then(|v| ec_i64(v)).unwrap_or(0); }
            if cls.is_empty() { cls = sp.get("class").and_then(|v| v.as_str()).unwrap_or("").to_string(); }
            if sev.is_empty() { sev = sp.get("defaultSeverity").and_then(|v| v.as_str()).unwrap_or("").to_string(); }
        }
        let now = ec_now();
        let occ_dt = occurred_at.and_then(ec_parse_time).unwrap_or(now);
        let rec_dt = received_at.and_then(ec_parse_time).unwrap_or(now);
        let seq = st_guard.get("EventSeq").and_then(ec_i64).unwrap_or(0) + 1;
        st_guard["EventSeq"] = json!(seq);
        let prefix = st_guard.get("Prefix").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let mut ev = json!({
            "seq": seq, "id": format!("ev_{}_{}", prefix, seq),
            "type": event_type, "source": src, "schemaVersion": schema,
            "class": cls, "severity": sev, "subjectKey": subject_key,
            "occurredAt": ec_fmt(occ_dt), "receivedAt": ec_fmt(rec_dt),
            "labels": if labels.is_object() && !labels.as_object().unwrap().is_empty() { labels } else { json!({}) },
            "payload": payload
        });
        self.build_presentation(&mut ev);
        if let Some(arr) = st_guard.get_mut("Events").and_then(|v| v.as_array_mut()) { arr.push(ev.clone()); }
        for (k, _) in [("accepted", 1), ("storedEvents", 1)] {
            let n = st_guard.pointer(&format!("/Stats/{}", k)).and_then(ec_i64).unwrap_or(0) + 1;
            st_guard["Stats"][k] = json!(n);
        }
        self.trim_events_locked(&mut st_guard);
        let mut match_rules = vec![];
        if mode == "automate" {
            if let Some(rules) = st_guard.get("AutomationRules").and_then(|v| v.as_array()) {
                for r in rules {
                    if self.rule_matches(&ev, r) { match_rules.push(r.clone()); }
                }
            }
        }
        self.persist_locked(&st_guard);
        drop(st_guard);
        if mode == "automate" && !match_rules.is_empty() {
            let ec = self.clone();
            let evc = ev.clone();
            tokio::spawn(async move { ec.run_automations(evc, match_rules).await; });
        }
        Some(ev)
    }
    pub fn ingest_login_failed(self: &Arc<Self>, _account: &str, ip: &str, ua: &str) {
        let now = ec_now_iso();
        let payload = json!({
            "authMethod":"password","mfaProvided":false,"mfaRequired":false,
            "reason":"invalid_credentials","sourceIP":ip,"userAgent":ua
        });
        let _ = self.ingest_event("auth.login_failed", "auth", 1, "aggregate", "warning", &format!("{}:password", ip), Some(&now), Some(&now), json!({}), payload);
    }
    pub fn ingest_login_succeeded(self: &Arc<Self>, account: &str, ip: &str, ua: &str) {
        let now = ec_now_iso();
        let payload = json!({
            "account":account,"authMethod":"password","mfaProvided":false,"mfaRequired":false,
            "sourceIP":ip,"userAgent":ua
        });
        let ev = self.ingest_event("auth.login_succeeded", "auth", 1, "occurrence", "info", &format!("{}:password:[redacted]", ip), Some(&now), Some(&now), json!({}), payload);
        if let Some(ev) = ev {
            let id = ev.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let group_key = sha256_hex_bytes(format!("{}|{}|password", account, ip).as_bytes())[..32].to_string();
            let mut st = self.inner.lock();
            if let Some(idx) = Self::find_event_index(&st, &id) {
                if let Some(obj) = st.get_mut("Events").and_then(|v| v.as_array_mut()).and_then(|a| a.get_mut(idx)) {
                    obj["loginGroupKey"] = json!(group_key);
                }
                self.persist_locked(&st);
            }
        }
    }

    // ---------------- events api helpers ----------------
    pub fn events_list(&self, query: &[(String,String)]) -> Result<Value, EcErr> {
        let mut map: HashMap<String, String> = HashMap::new();
        for (k, v) in query {
            if !["limit","beforeSeq","type","source","severity","minimumSeverity","subjectKey","from","to"].contains(&k.as_str()) || map.contains_key(k) {
                return Err(EcErr::new("invalid_query", 1));
            }
            map.insert(k.clone(), v.clone());
        }
        let limit: i64 = match map.get("limit") {
            Some(s) => match s.parse::<i64>() { Ok(n) if (1..=500).contains(&n) => n, _ => return Err(EcErr::new("invalid_query", 1)) },
            None => 50,
        };
        let before: Option<i64> = match map.get("beforeSeq") {
            Some(s) => match s.parse::<i64>() { Ok(n) if n >= 0 => Some(n), _ => return Err(EcErr::new("invalid_query", 1)) },
            None => None,
        };
        let sev = map.get("severity").cloned().unwrap_or_default();
        if !sev.is_empty() && !ec_valid_severity(&sev) { return Err(EcErr::new("invalid_query", 1)); }
        let min_sev = map.get("minimumSeverity").cloned().unwrap_or_default();
        if !min_sev.is_empty() && !ec_valid_severity(&min_sev) { return Err(EcErr::new("invalid_query", 1)); }
        let from_t = match map.get("from") { Some(s) if !s.is_empty() => Some(ec_parse_time(s).ok_or_else(|| EcErr::new("invalid_query", 1))?), _ => None };
        let to_t = match map.get("to") { Some(s) if !s.is_empty() => Some(ec_parse_time(s).ok_or_else(|| EcErr::new("invalid_query", 1))?), _ => None };
        let typ = map.get("type").cloned().unwrap_or_default();
        let source = map.get("source").cloned().unwrap_or_default();
        let subject = map.get("subjectKey").cloned().unwrap_or_default();
        let st = self.inner.lock();
        let events = st.get("Events").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let mut max_seq = 0i64;
        for ev in &events { let s = ev.get("seq").and_then(ec_i64).unwrap_or(0); if s > max_seq { max_seq = s; } }
        let watermark = if max_seq > 0 { max_seq.to_string() } else { "0".into() };
        let cursor = json!({"generation": st.get("Generation").cloned().unwrap_or(json!("")), "watermark": watermark});
        let mut filtered: Vec<Value> = vec![];
        for ev in events.iter().rev() {
            let seq = ev.get("seq").and_then(ec_i64).unwrap_or(0);
            if let Some(b) = before { if seq >= b { continue; } }
            if !typ.is_empty() && ev.get("type").and_then(|v| v.as_str()) != Some(&typ) { continue; }
            if !source.is_empty() && ev.get("source").and_then(|v| v.as_str()) != Some(&source) { continue; }
            if !sev.is_empty() && ev.get("severity").and_then(|v| v.as_str()) != Some(&sev) { continue; }
            if !min_sev.is_empty() && ec_severity_rank(ev.get("severity").and_then(|v| v.as_str()).unwrap_or("")) < ec_severity_rank(&min_sev) { continue; }
            if !subject.is_empty() && ev.get("subjectKey").and_then(|v| v.as_str()) != Some(&subject) { continue; }
            if let Some(ft) = from_t { if let Some(t) = ev.get("occurredAt").and_then(|v| v.as_str()).and_then(ec_parse_time) { if t < ft { continue; } } }
            if let Some(tt) = to_t { if let Some(t) = ev.get("occurredAt").and_then(|v| v.as_str()).and_then(ec_parse_time) { if t > tt { continue; } } }
            filtered.push(ev.clone());
        }
        let mut next = String::new();
        if filtered.len() as i64 > limit {
            next = filtered[(limit - 1) as usize].get("seq").and_then(ec_i64).unwrap_or(0).to_string();
            filtered.truncate(limit as usize);
        }
        let list: Vec<Value> = filtered.iter().map(|ev| Self::event_dto(ev, true)).collect();
        Ok(json!({"cursor": cursor, "list": list, "nextBeforeSeq": next, "ret": 0}))
    }
    pub fn events_marker(&self, query: &[(String,String)]) -> Result<Value, EcErr> {
        let mut map: HashMap<String,String> = HashMap::new();
        for (k,v) in query {
            if !["afterSeq","type"].contains(&k.as_str()) || map.contains_key(k) { return Err(EcErr::new("invalid_query", 1)); }
            map.insert(k.clone(), v.clone());
        }
        let Some(after_s) = map.get("afterSeq") else { return Err(EcErr::new("invalid_query", 1)); };
        if after_s.is_empty() { return Err(EcErr::new("invalid_query", 1)); }
        let after: i64 = after_s.parse().map_err(|_| EcErr::new("invalid_query", 1))?;
        let typ = map.get("type").cloned().unwrap_or_default();
        let st = self.inner.lock();
        let events = st.get("Events").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let mut max_seq = 0i64; for ev in &events { let s=ev.get("seq").and_then(ec_i64).unwrap_or(0); if s>max_seq{max_seq=s;} }
        let watermark = if max_seq>0 { max_seq.to_string() } else { "0".into() };
        let mut count=0i64; let mut newest=0i64;
        for ev in &events {
            let s=ev.get("seq").and_then(ec_i64).unwrap_or(0);
            if s<=after { continue; }
            if !typ.is_empty() && ev.get("type").and_then(|v|v.as_str())!=Some(&typ) { continue; }
            count+=1; if s>newest { newest=s; }
        }
        Ok(json!({
            "cursor": {"generation": st.get("Generation").cloned().unwrap_or(json!("")), "watermark": watermark},
            "newCount": count.to_string(), "newestSeq": if newest>0 { newest.to_string() } else { String::new() }, "ret":0
        }))
    }
    pub fn event_detail(&self, id: &str) -> Result<Value, EcErr> {
        let st = self.inner.lock();
        let Some(idx) = Self::find_event_index(&st, id) else { return Err(EcErr::new("invalid_event_id", 1)); };
        let ev = &st["Events"][idx];
        let trace = json!({
            "automationRuleIds": sorted_unique(ev.get("traceRuleIds").and_then(|v|v.as_array()).map(|a|a.iter().filter_map(|x|x.as_str().map(|s|s.to_string())).collect()).unwrap_or_default()),
            "automationStepIds": sorted_unique(ev.get("traceStepIds").and_then(|v|v.as_array()).map(|a|a.iter().filter_map(|x|x.as_str().map(|s|s.to_string())).collect()).unwrap_or_default()),
            "deliveryIds": sorted_unique(ev.get("traceDeliveryIds").and_then(|v|v.as_array()).map(|a|a.iter().filter_map(|x|x.as_str().map(|s|s.to_string())).collect()).unwrap_or_default()),
            "invocationIds": sorted_unique(ev.get("traceInvocationIds").and_then(|v|v.as_array()).map(|a|a.iter().filter_map(|x|x.as_str().map(|s|s.to_string())).collect()).unwrap_or_default())
        });
        Ok(json!({"event": Self::event_dto(ev, true), "ret": 0, "trace": trace}))
    }
    pub fn overview_recent(&self) -> Value {
        let st = self.inner.lock();
        let events = st.get("Events").and_then(|v|v.as_array()).cloned().unwrap_or_default();
        let list: Vec<Value> = events.iter().rev().take(8).map(|ev| Self::event_dto(ev, false)).collect();
        json!({"list": list, "ret": 0})
    }
    pub fn events_delete_selected(&self, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let ids: Vec<String> = body.get("ids").and_then(|v|v.as_array()).map(|a|a.iter().filter_map(|x|x.as_str().map(|s|s.to_string())).collect()).unwrap_or_default();
        if ids.is_empty() { return Err(EcErr::new("invalid_request", 1)); }
        if ec_str(&body["confirm"]) != "DELETE SELECTED EVENTS" { return Err(EcErr::new("confirmation_required", 2)); }
        let mut st = self.inner.lock();
        let mut deleted: Vec<String> = vec![]; let mut missing: Vec<String> = vec![]; let pending: Vec<String> = vec![];
        let mut remove = HashSet::new();
        for id in ids {
            if Self::find_event_index(&st, &id).is_some() { remove.insert(id.clone()); deleted.push(id); } else { missing.push(id); }
        }
        if !remove.is_empty() {
            let kept: Vec<Value> = st.get("Events").and_then(|v|v.as_array()).cloned().unwrap_or_default().into_iter().filter(|e| !remove.contains(e.get("id").and_then(|v|v.as_str()).unwrap_or(""))).collect();
            st["Events"] = Value::Array(kept);
        }
        st["Generation"] = json!(new_generation());
        Self::audit_locked(&mut st, actor, ip, ua, "eventcenter.event.delete", "event", "success", Some(json!({"deletedIds":deleted,"missingIds":missing,"pendingIds":pending})));
        self.persist_locked(&st);
        Ok(json!({"deletedIds":deleted,"missingIds":missing,"pendingIds":pending,"ret":0}))
    }
    pub fn event_delete_one(&self, id: &str, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let mut st = self.inner.lock();
        let Some(idx) = Self::find_event_index(&st, id) else { return Err(EcErr::new("invalid_event_id", 1)); };
        if ec_str(&body["confirm"]) != id { return Err(EcErr::new("confirmation_required", 2)); }
        if let Some(arr) = st.get_mut("Events").and_then(|v|v.as_array_mut()) { arr.remove(idx); }
        st["Generation"] = json!(new_generation());
        Self::audit_locked(&mut st, actor, ip, ua, "eventcenter.event.delete", "event", "success", Some(json!({"eventId": id})));
        self.persist_locked(&st);
        Ok(json!({"ret":0}))
    }
    pub fn test_event_preview(&self, body: &Value) -> Result<Value, EcErr> {
        let ev_map = body.get("event").filter(|v| v.is_object()).ok_or_else(|| EcErr::new("invalid_request", 2))?;
        let dests = Self::parse_destinations(body.get("destinations")).ok_or_else(|| EcErr::new("invalid_request", 2))?;
        if dests.is_empty() { return Err(EcErr::new("invalid_request", 2)); }
        let ev = self.parse_test_event_input(ev_map).map_err(|mut e| { if e.ret == 2 { e.ret = 3; e } else { e } })?;
        let ev_type = ec_str(&ev["type"]);
        let payload = ev["payload"].clone();
        let previews = self.prepare_destinations(&ev_type, &payload, &Self::event_meta(&ev), &dests).map_err(|_| EcErr::new("preview_test_event_failed", 5))?;
        let preview_list: Vec<Value> = previews.iter().map(|p| json!({
            "channelId": p["channelId"], "contentType": p["contentType"], "format": p["format"],
            "publicFields": p["fields"], "recipientKey": p["recipientKey"]
        })).collect();
        let token = messagechannels::random_hex(24);
        let expires = ec_now() + chrono::Duration::minutes(5);
        self.previews.lock().insert(token.clone(), json!({
            "token": token, "expires": ec_fmt(expires), "event": Self::event_dto(&ev, true),
            "eventType": ev_type, "previews": previews, "destinations": dests, "consumed": false
        }));
        Ok(json!({
            "event": Self::event_dto(&ev, true), "expiresAt": ec_fmt(expires),
            "previewToken": token, "previews": preview_list, "ret": 0
        }))
    }
    pub fn parse_destinations(v: Option<&Value>) -> Option<Vec<Value>> {
        let arr = v?.as_array()?;
        let mut out = vec![];
        for it in arr {
            let m = it.as_object()?;
            let ch = m.get("channelId").and_then(|v| v.as_str()).unwrap_or("");
            if ch.is_empty() { return None; }
            out.push(json!({
                "channelId": ch,
                "recipientKey": m.get("recipientKey").and_then(|v|v.as_str()).unwrap_or(""),
                "locale": m.get("locale").and_then(|v|v.as_str()).unwrap_or(""),
                "failurePolicy": m.get("failurePolicy").and_then(|v|v.as_str()).unwrap_or("")
            }));
        }
        Some(out)
    }
    pub async fn test_event_send(&self, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let token = ec_str(&body["previewToken"]);
        if token.is_empty() { return Err(EcErr::new("invalid_request", 1)); }
        let ticket = {
            let mut map = self.previews.lock();
            let Some(t) = map.get_mut(&token) else { return Err(EcErr::new("invalid_preview_token", 2)); };
            if ec_bool(&t["consumed"]) || ec_parse_time(t.get("expires").and_then(|v|v.as_str()).unwrap_or("")).map(|e| ec_now() > e).unwrap_or(true) {
                return Err(EcErr::new("invalid_preview_token", 2));
            }
            t["consumed"] = json!(true);
            t.clone()
        };
        let previews = ticket.get("previews").and_then(|v|v.as_array()).cloned().unwrap_or_default();
        let dests = ticket.get("destinations").and_then(|v|v.as_array()).cloned().unwrap_or_default();
        let ev_type = ticket.get("eventType").and_then(|v|v.as_str()).unwrap_or("").to_string();
        let mut receipts = vec![];
        for (i, d) in dests.iter().enumerate() {
            let ch_id = d.get("channelId").and_then(|v|v.as_str()).unwrap_or("");
            let res = if let Some(p) = previews.get(i) {
                self.deliver_prepared(ch_id, &ev_type, p, "test_event").await
            } else {
                json!({"success":false,"errorKind":"prepare_failed","message":"prepare failed"})
            };
            let code = if res.get("success").and_then(|v|v.as_bool()).unwrap_or(false) { "".to_string() } else { res.get("errorKind").and_then(|v|v.as_str()).filter(|s|!s.is_empty()).unwrap_or("dispatch_failed").to_string() };
            receipts.push(json!({"channelId":ch_id,"code":code,"recipientKey":d.get("recipientKey").cloned().unwrap_or(json!("")),"success":ec_bool(&res["success"])}));
        }
        let mut st = self.inner.lock();
        Self::audit_locked(&mut st, actor, ip, ua, "eventcenter.test_event.send", "test_event", "success", None);
        self.persist_locked(&st);
        Ok(json!({"receipts": receipts, "ret": 0}))
    }
    pub async fn delivery_push_test(&self, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let Some(ev_map) = body.get("event").filter(|v| v.is_object()) else { return Err(EcErr::new("invalid_event", 2)); };
        let ev = self.parse_test_event_input(ev_map).map_err(|_| EcErr::new("invalid_event", 2))?;
        let Some(push) = body.get("push").filter(|v| v.is_object()) else { return Err(EcErr::new("delivery_push_prepare_failed", 2)); };
        let ch_id = ec_str(&push["channelId"]);
        if ch_id.is_empty() { return Err(EcErr::new("delivery_push_prepare_failed", 2)); }
        let loc = ec_str(&push["locale"]);
        if !ec_allowed_locale(&loc) { return Err(EcErr::new("delivery_push_prepare_failed", 2)); }
        let dests = vec![json!({"channelId":ch_id,"locale":loc,"recipientKey":ec_str(&push["recipientKey"])})];
        let ev_type = ec_str(&ev["type"]);
        let previews = self.prepare_destinations(&ev_type, &ev["payload"], &Self::event_meta(&ev), &dests).map_err(|_| EcErr::new("delivery_push_prepare_failed", 2))?;
        let enabled = { ec_bool(&self.inner.lock()["Master"]["enabled"]) };
        if !enabled { return Err(EcErr::new("delivery_push_unavailable", 2)); }
        let res = self.deliver_prepared(&ch_id, &ev_type, &previews[0], "delivery_push_test").await;
        let mut status = Self::http_status_of(&res);
        if status == 0 && ec_bool(&res["success"]) { status = 200; }
        let reason = if ec_bool(&res["success"]) { String::new() } else { ec_str(&res["message"]) };
        let mut st = self.inner.lock();
        Self::audit_locked(&mut st, actor, ip, ua, "eventcenter.delivery_push.test", "delivery_push", "success", None);
        self.persist_locked(&st);
        Ok(json!({"reason": reason, "ret": 0, "status": status, "success": ec_bool(&res["success"])}))
    }
    pub async fn event_send(&self, id: &str, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let ev = {
            let st = self.inner.lock();
            let Some(idx) = Self::find_event_index(&st, id) else { return Err(EcErr::new("invalid_event_id", 1)); };
            st["Events"][idx].clone()
        };
        let dests = Self::parse_destinations(body.get("destinations")).ok_or_else(|| EcErr::new("invalid_request", 1))?;
        if dests.is_empty() { return Err(EcErr::new("invalid_request", 1)); }
        let ev_type = ec_str(&ev["type"]);
        let previews = self.prepare_destinations(&ev_type, &ev["payload"], &Self::event_meta(&ev), &dests).map_err(|_| EcErr::new("invalid_request", 1))?;
        let mut receipts = vec![];
        for (i, d) in dests.iter().enumerate() {
            let ch_id = d.get("channelId").and_then(|v|v.as_str()).unwrap_or("").to_string();
            let _res = self.deliver_prepared(&ch_id, &ev_type, &previews[i], "event_manual_send").await;
            let delivery_id = {
                let mut st = self.inner.lock();
                let delivery_id = Self::next_delivery_id(&mut st);
                Self::record_trace(&mut st, id, "", "", &delivery_id, "");
                self.persist_locked(&st);
                delivery_id
            };
            receipts.push(json!({"channelId":ch_id,"deliveryId":delivery_id,"acceptedAt":ec_now_iso()}));
        }
        let mut st = self.inner.lock();
        Self::audit_locked(&mut st, actor, ip, ua, "eventcenter.event.send", "event", "success", Some(json!({"eventId": id})));
        self.persist_locked(&st);
        Ok(json!({"receipts": receipts, "ret": 0}))
    }

    // ---------------- config/processors/onboarding/storage/audit/incidents ----------------
    pub fn config_get(&self) -> Value {
        let st = self.inner.lock();
        json!({"config": Self::config_dto(&st), "ret": 0})
    }
    pub fn config_update(&self, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let mut st = self.inner.lock();
        let cur_rev = Self::config_revision(&st);
        if ec_str(&body["expectedRevision"]) != cur_rev { return Err(EcErr::new("invalid_config", 5)); }
        let master = body.get("master").and_then(|v|v.as_object()).cloned().ok_or_else(|| EcErr::new("invalid_config", 5))?;
        let retention = body.get("retention").and_then(|v|v.as_object()).cloned().ok_or_else(|| EcErr::new("invalid_config", 5))?;
        let intake = master.get("intakeCapacity").and_then(ec_i64).ok_or_else(|| EcErr::new("invalid_config", 5))?;
        if !(1..=4096).contains(&intake) { return Err(EcErr::new("invalid_config", 5)); }
        let shutdown = master.get("shutdownTimeout").and_then(ec_i64).ok_or_else(|| EcErr::new("invalid_config", 5))?;
        if shutdown <= 0 || shutdown > 600_000_000_000 { return Err(EcErr::new("invalid_config", 5)); }
        let enabled = master.get("enabled").and_then(|v|v.as_bool()).ok_or_else(|| EcErr::new("invalid_config", 5))?;
        let ev_ret = retention.get("events").and_then(|v|v.as_object()).ok_or_else(|| EcErr::new("invalid_config", 5))?;
        let inc_ret = retention.get("incidents").and_then(|v|v.as_object()).ok_or_else(|| EcErr::new("invalid_config", 5))?;
        let get_n = |m: &Map<String,Value>, k: &str| -> Result<i64, EcErr> {
            match m.get(k) {
                Some(v) => { let n = ec_i64(v).ok_or_else(|| EcErr::new("invalid_config", 5))?; if n < 0 { return Err(EcErr::new("invalid_config", 5)); } Ok(n) }
                None => Ok(0),
            }
        };
        let ev_max_count = get_n(ev_ret, "maxCount")?;
        let ev_max_age = get_n(ev_ret, "maxAge")?;
        let inc_max_count = get_n(inc_ret, "maxCount")?;
        let inc_max_age = get_n(inc_ret, "maxAge")?;
        let max_ev_logical = retention.get("maxEventLogicalBytes").and_then(ec_i64).ok_or_else(|| EcErr::new("invalid_config", 5))?;
        if max_ev_logical < 0 { return Err(EcErr::new("invalid_config", 5)); }
        let max_inc_logical = retention.get("maxIncidentLogicalBytes").and_then(ec_i64).ok_or_else(|| EcErr::new("invalid_config", 5))?;
        if max_inc_logical < 0 { return Err(EcErr::new("invalid_config", 5)); }
        let include = body.get("includeDataInBackup").and_then(|v|v.as_bool()).ok_or_else(|| EcErr::new("invalid_config", 5))?;
        let mut instance_name = String::new();
        if let Some(v) = body.get("instanceName") {
            let Some(s) = v.as_str() else { return Err(EcErr::new("invalid_config", 5)); };
            if s.chars().count() > 128 { return Err(EcErr::new("invalid_config", 5)); }
            instance_name = s.trim().to_string();
        }
        let mut max_storage = st.get("MaxStorageBytes").and_then(ec_i64).unwrap_or(4194304);
        if let Some(v) = body.get("maxStorageBytes") { if !v.is_null() {
            let n = ec_i64(v).ok_or_else(|| EcErr::new("invalid_config", 5))?;
            if n < 1048576 { return Err(EcErr::new("storage_capacity_failed", 5)); }
            max_storage = n;
        }}
        let mut max_memory = st.get("MaxMemoryBytes").and_then(ec_i64).unwrap_or(4194304);
        if let Some(v) = body.get("maxMemoryBytes") { if !v.is_null() {
            let n = ec_i64(v).ok_or_else(|| EcErr::new("invalid_config", 5))?;
            if n < 1048576 { return Err(EcErr::new("storage_capacity_failed", 5)); }
            max_memory = n;
        }}
        st["Master"] = json!({"enabled":enabled,"intakeCapacity":intake,"shutdownTimeout":shutdown});
        st["Retention"] = json!({
            "events": {"maxCount": ev_max_count, "maxAge": ev_max_age},
            "incidents": {"maxCount": inc_max_count, "maxAge": inc_max_age},
            "maxEventLogicalBytes": max_ev_logical, "maxIncidentLogicalBytes": max_inc_logical
        });
        st["IncludeDataInBackup"] = json!(include);
        st["InstanceName"] = json!(instance_name);
        st["MaxStorageBytes"] = json!(max_storage);
        st["MaxMemoryBytes"] = json!(max_memory);
        if st.pointer("/Storage/mode").and_then(|v|v.as_str()) == Some("memory") { st["Storage"]["memoryBytes"] = json!(max_memory); } else { st["Storage"]["maxBytes"] = json!(max_storage); }
        self.trim_events_locked(&mut st);
        Self::audit_locked(&mut st, actor, ip, ua, "eventcenter.config.update", "config", "success", None);
        self.persist_locked(&st);
        Ok(json!({"config": Self::config_dto(&st), "ret": 0}))
    }
    pub fn processors_get(&self) -> Value {
        let st = self.inner.lock();
        json!({"list": self.processor_list(&st), "revision": self.processors_revision(&st), "ret": 0})
    }
    fn valid_proc_mode(m: &str) -> bool { matches!(m, "disabled" | "record" | "automate") }
    pub fn processor_update(&self, event_type: &str, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let mut st = self.inner.lock();
        if !self.specs_by_type.contains_key(event_type) { return Err(EcErr::new("invalid_processor", 3)); }
        let cur_rev = self.processors_revision(&st);
        if ec_str(&body["expectedRevision"]) != cur_rev { return Err(EcErr::new("invalid_processor", 3)); }
        let mode = ec_str(&body["mode"]);
        if !Self::valid_proc_mode(&mode) { return Err(EcErr::new("invalid_processor", 3)); }
        let mut opts = Value::Null;
        if let Some(raw) = body.get("options") { if !raw.is_null() {
            let Some(m) = raw.as_object() else { return Err(EcErr::new("invalid_processor", 3)); };
            if !m.is_empty() { return Err(EcErr::new("invalid_processor", 3)); }
            opts = json!({});
        }}
        let mut pr = json!({"eventType": event_type, "mode": mode});
        if opts.as_object().map(|o| !o.is_empty()).unwrap_or(false) { pr["options"] = opts; }
        st["Processors"][event_type] = pr;
        let rev = self.processors_revision(&st);
        Self::audit_locked(&mut st, actor, ip, ua, "eventcenter.processor.update", "processor", "success", Some(json!({"eventType":event_type,"mode":mode})));
        self.persist_locked(&st);
        Ok(json!({"ret":0,"revision":rev}))
    }
    pub fn processors_bulk_update(&self, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let Some(raw_types) = body.get("eventTypes") else { return Err(EcErr::new("invalid_request", 1)); };
        let event_types: Vec<String> = raw_types.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
        if event_types.is_empty() { return Err(EcErr::new("invalid_request", 1)); }
        if !ec_bool(&body["confirmed"]) { return Err(EcErr::new("confirmation_required", 2)); }
        let mut st = self.inner.lock();
        let cur_rev = self.processors_revision(&st);
        if ec_str(&body["expectedRevision"]) != cur_rev { return Err(EcErr::new("invalid_processor", 5)); }
        let mode = ec_str(&body["mode"]);
        if !Self::valid_proc_mode(&mode) { return Err(EcErr::new("invalid_processor", 5)); }
        for t in &event_types { if !self.specs_by_type.contains_key(t) { return Err(EcErr::new("invalid_processor", 5)); } }
        if let Some(ob) = body.get("optionsByEventType") { if !ob.is_null() {
            match ob.as_object() { Some(m) if m.is_empty() => {}, _ => return Err(EcErr::new("invalid_processor", 5)) }
        }}
        for t in &event_types { st["Processors"][t] = json!({"eventType": t, "mode": mode}); }
        let rev = self.processors_revision(&st);
        Self::audit_locked(&mut st, actor, ip, ua, "eventcenter.processors.update", "processor", "success", Some(json!({"eventTypes":event_types,"mode":mode})));
        self.persist_locked(&st);
        Ok(json!({"ret":0,"revision":rev}))
    }
    pub fn onboarding_get(&self) -> Value {
        let st = self.inner.lock();
        let ack = st.pointer("/Onboarding/quickStartAcknowledgedVersion").and_then(ec_i64).unwrap_or(0);
        json!({"onboarding":{"quickStartVersion":1,"quickStartAcknowledgedVersion":ack},"ret":0})
    }
    pub fn onboarding_quick_start(&self, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        if body.get("version").and_then(ec_i64) != Some(1) { return Err(EcErr::new("invalid_request", 1)); }
        let mut st = self.inner.lock();
        st["Onboarding"]["quickStartAcknowledgedVersion"] = json!(1);
        Self::audit_locked(&mut st, actor, ip, ua, "eventcenter.onboarding.quick_start", "onboarding", "success", None);
        self.persist_locked(&st);
        Ok(json!({"onboarding":{"quickStartVersion":1,"quickStartAcknowledgedVersion":1},"ret":0}))
    }
    pub fn host_detectors(&self, panel: bool) -> Value {
        let (total, available) = (|| {
            let Ok(txt) = std::fs::read_to_string("/proc/meminfo") else { return (0i64, 0i64); };
            let mut t = 0i64; let mut a = 0i64;
            for line in txt.lines() {
                if line.starts_with("MemTotal:") { t = line.split_whitespace().nth(1).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0) * 1024; }
                if line.starts_with("MemAvailable:") { a = line.split_whitespace().nth(1).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0) * 1024; }
            }
            (t, a)
        })();
        let used = (total - available).max(0);
        let mut out = json!({
            "memory": {"available": available, "total": total, "used": used},
            "ret": 0, "safeEntryConfigured": false, "sshLogSource": "", "status": {}, "wanInterfaces": "", "wanMissingInterfaces": null
        });
        if panel { out["panelSchedules"] = json!([]); }
        out
    }
    pub fn storage_status(&self) -> Value {
        let st = self.inner.lock();
        json!({"ret":0,"running":ec_bool(&st["Master"]["enabled"]),"runtimeStorage":Self::runtime_storage(),"storage":self.store_status(&st)})
    }
    fn target_status(&self, st: &Value, mode: &str) -> Value {
        if mode == "persistent" {
            let dir = self.data_dir.join("eventcenter");
            let mut total = 0i64;
            if let Ok(rd) = std::fs::read_dir(&dir) { for e in rd.flatten() { if let Ok(md)=e.metadata() { if md.is_file(){ total+=md.len() as i64; } } } }
            let snap: Value = std::fs::read(dir.join("store.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(json!({}));
            let s = |k: &str| snap.get(k).and_then(ec_i64).unwrap_or(0).to_string();
            json!({
                "mode":"persistent","path":dir.to_string_lossy(),
                "eventCount":s("eventCount"),"pendingEventCount":s("pendingEventCount"),
                "incidentCount":s("incidentCount"),"healthCount":s("healthCount"),
                "logicalBytes":s("logicalBytes"),"eventLogicalBytes":s("eventLogicalBytes"),
                "incidentLogicalBytes":s("incidentLogicalBytes"),"physicalBytes":total.to_string()
            })
        } else {
            let _ = st;
            json!({"mode":"memory","eventCount":"0","pendingEventCount":"0","incidentCount":"0","healthCount":"0","logicalBytes":"0","eventLogicalBytes":"0","incidentLogicalBytes":"0","physicalBytes":"0"})
        }
    }
    pub fn storage_switch_preview(&self, body: &Value) -> Result<Value, EcErr> {
        let mode = ec_str(&body["mode"]);
        let stg = ec_str(&body["strategy"]);
        if !stg.is_empty() && stg != "migrate_overwrite" { return Err(EcErr::new("invalid_request", 1)); }
        let st = self.inner.lock();
        if mode != "memory" && mode != "persistent" { return Err(EcErr::new("migration_preview_failed", 2)); }
        let cur_mode = st.pointer("/Storage/mode").and_then(|v|v.as_str()).unwrap_or("memory");
        if mode == cur_mode { return Err(EcErr::new("migration_preview_failed", 2)); }
        let target_dir = self.data_dir.join("eventcenter");
        let overwrite = mode == "persistent" && std::fs::read_dir(&target_dir).map(|mut r| r.next().is_some()).unwrap_or(false);
        let token = messagechannels::random_hex(24);
        let expires = ec_now() + chrono::Duration::minutes(5);
        self.storage_previews.lock().insert(token.clone(), json!({"token":token,"expires":ec_fmt(expires),"sourceMode":cur_mode,"targetMode":mode,"targetPath":target_dir.to_string_lossy(),"fingerprint":format!("{}>{}",cur_mode,mode)}));
        let preview = json!({
            "sourceMode": cur_mode, "targetMode": mode,
            "source": self.store_status(&st),
            "target": self.target_status(&st, &mode),
            "targetOverwriteWarning": overwrite,
            "oldPersistentDirectoryRetained": false,
            "previewToken": token,
            "previewExpiresAt": ec_fmt(expires)
        });
        Ok(json!({"preview": preview, "ret": 0}))
    }
    pub fn storage_switch(&self, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let mode = ec_str(&body["mode"]);
        if mode != "memory" && mode != "persistent" { return Err(EcErr::new("migration_preview_failed", 2)); }
        let stg = ec_str(&body["strategy"]);
        if !stg.is_empty() && stg != "migrate_overwrite" { return Err(EcErr::new("invalid_request", 1)); }
        if !ec_bool(&body["confirmed"]) { return Err(EcErr::new("confirmation_required", 2)); }
        let token = ec_str(&body["previewToken"]);
        let mut st = self.inner.lock();
        let cur_mode = st.pointer("/Storage/mode").and_then(|v|v.as_str()).unwrap_or("memory").to_string();
        let prev = {
            let mut map = self.storage_previews.lock();
            match map.get(&token).cloned() {
                Some(p) => { map.remove(&token); p }
                None => return Err(EcErr::new("migration_preview_failed", 2)),
            }
        };
        let expired = ec_parse_time(prev.get("expires").and_then(|v|v.as_str()).unwrap_or("")).map(|e| ec_now() > e).unwrap_or(true);
        if expired || ec_str(&prev["targetMode"]) != mode || ec_str(&prev["sourceMode"]) != cur_mode {
            return Err(EcErr::new("migration_preview_failed", 2));
        }
        let mut target_path = String::new();
        if mode == "persistent" {
            target_path = self.data_dir.join("eventcenter").to_string_lossy().to_string();
            let _ = std::fs::create_dir_all(&target_path);
            st["Storage"]["maxBytes"] = st.get("MaxStorageBytes").cloned().unwrap_or(json!(4194304));
        } else {
            let _ = std::fs::create_dir_all(self.data_dir.join("eventcenter-retained"));
            st["Storage"]["memoryBytes"] = st.get("MaxMemoryBytes").cloned().unwrap_or(json!(4194304));
        }
        st["Storage"]["mode"] = json!(mode);
        let jseq = st.get("JobSeq").and_then(ec_i64).unwrap_or(0) + 1;
        st["JobSeq"] = json!(jseq);
        let prefix = st.get("Prefix").and_then(|v|v.as_str()).unwrap_or("").to_string();
        let now = ec_now_iso();
        let mut job = json!({
            "seq": jseq.to_string(), "id": format!("mig_{}_{}", prefix, jseq), "state": "pending",
            "sourceMode": cur_mode, "targetMode": mode, "strategy": "migrate_overwrite",
            "startedAt": now, "updatedAt": now
        });
        if !target_path.is_empty() { job["targetPath"] = json!(target_path); }
        if let Some(arr) = st.get_mut("Jobs").and_then(|v|v.as_array_mut()) { arr.push(job.clone()); }
        st["Generation"] = json!(new_generation());
        Self::audit_locked(&mut st, actor, ip, ua, "eventcenter.storage.switch", "storage", "success", Some(json!({"sourceMode":cur_mode,"targetMode":mode})));
        self.persist_locked(&st);
        if let Some(arr) = st.get_mut("Jobs").and_then(|v|v.as_array_mut()) {
            for j in arr.iter_mut() { if j.get("id").and_then(|v|v.as_str()) == job.get("id").and_then(|v|v.as_str()) { j["state"] = json!("completed"); j["updatedAt"] = json!(ec_now_iso()); } }
        }
        self.persist_locked(&st);
        Ok(json!({"job": job, "ret": 0}))
    }
    pub fn storage_job(&self, id: &str) -> Result<Value, EcErr> {
        let st = self.inner.lock();
        if let Some(arr) = st.get("Jobs").and_then(|v|v.as_array()) {
            for j in arr { if j.get("id").and_then(|v|v.as_str()) == Some(id) { return Ok(json!({"job": j, "ret": 0})); } }
        }
        Err(EcErr::new("invalid_job_id", 1))
    }
    pub fn storage_cleanup(&self, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        if ec_str(&body["confirm"]) != "CLEANUP STORAGE" { return Err(EcErr::new("confirmation_required", 2)); }
        let batch_size = body.get("batchSize").and_then(ec_i64).unwrap_or(0);
        if batch_size <= 0 { return Err(EcErr::new("invalid_batch_size", 3)); }
        let mut st = self.inner.lock();
        let ret_events = st.get("Retention").cloned().unwrap_or(json!({}));
        let max_age = ret_events.pointer("/events/maxAge").and_then(ec_i64).unwrap_or(0);
        let now = ec_now();
        let scanned = st.get("Events").and_then(|v|v.as_array()).map(|a|a.len()).unwrap_or(0)
            + st.get("AuditRecords").and_then(|v|v.as_array()).map(|a|a.len()).unwrap_or(0)
            + st.get("Executions").and_then(|v|v.as_array()).map(|a|a.len()).unwrap_or(0)
            + st.get("Incidents").and_then(|v|v.as_array()).map(|a|a.len()).unwrap_or(0);
        let pending = Self::pending_event_count(&st) > 0;
        let mut deleted_events = 0i64; let mut freed = 0i64;
        if max_age > 0 {
            let events = st.get("Events").and_then(|v|v.as_array()).cloned().unwrap_or_default();
            let mut kept = vec![];
            for ev in events {
                let expired = ev.get("occurredAt").and_then(|v|v.as_str()).and_then(ec_parse_time).map(|t| (now - t).num_nanoseconds().unwrap_or(0) > max_age).unwrap_or(false);
                if expired && !pending {
                    freed += serde_json::to_string(&ev).map(|s| s.len() as i64).unwrap_or(0);
                    deleted_events += 1; continue;
                }
                kept.push(ev);
            }
            st["Events"] = Value::Array(kept);
        }
        Self::audit_locked(&mut st, actor, ip, ua, "eventcenter.storage.cleanup", "storage", "success", None);
        self.persist_locked(&st);
        Ok(json!({
            "compactionPending": false, "deleted": deleted_events, "freedBytes": freed,
            "result": {"scanned":scanned,"eventsDeleted":deleted_events,"deliveriesDeleted":0,"attemptsDeleted":0,"incidentsDeleted":0,"deadLettersDeleted":0,"healthDeleted":0,"circuitsDeleted":0,"done":true},
            "ret": 0
        }))
    }
    pub fn runtime_reset(&self, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let scope = ec_str(&body["scope"]);
        let want = if scope == "store" { "CLEAR EVENT STORE" } else if scope == "runtime" { "CLEAR RUNTIME DATA" } else { "" };
        if want.is_empty() || ec_str(&body["confirm"]) != want { return Err(EcErr::new("confirmation_required", 3)); }
        let mut st = self.inner.lock();
        st["Events"] = json!([]);
        st["Incidents"] = json!([]);
        st["Executions"] = json!([]);
        st["Outbox"] = json!([]);
        st["AuditRecords"] = json!([]);
        st["CleanupJobs"] = json!({});
        st["Stats"] = json!({"accepted":0,"rejected":0,"intakeFull":0,"storedEvents":0,"processingErrors":0});
        st["EventSeq"] = json!(0);
        st["Generation"] = json!(new_generation());
        Self::audit_locked(&mut st, actor, ip, ua, "eventcenter.storage.runtime_reset", "storage", "success", Some(json!({"scope":scope})));
        self.persist_locked(&st);
        Ok(json!({"scope":scope,"ret":0}))
    }
    pub fn resume_restored_tasks(&self, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let restore_id = ec_str(&body["restoreId"]).trim().to_string();
        if ec_str(&body["confirm"]) != "RESUME RESTORED TASKS" { return Err(EcErr::new("confirmation_required", 3)); }
        if restore_id.is_empty() { return Err(EcErr::new("invalid_request", 1)); }
        let mut st = self.inner.lock();
        Self::audit_locked(&mut st, actor, ip, ua, "eventcenter.storage.restored_tasks_resume", "storage", "success", Some(json!({"restoreId":restore_id})));
        self.persist_locked(&st);
        Ok(json!({"resumed":0,"ret":0}))
    }
    pub fn audit_list(&self, query: &[(String,String)]) -> Result<Value, EcErr> {
        let mut map: HashMap<String,String> = HashMap::new();
        for (k,v) in query {
            if !["limit","beforeSeq","action","outcome","resourceType"].contains(&k.as_str()) || map.contains_key(k) { return Err(EcErr::new("invalid_query", 1)); }
            map.insert(k.clone(), v.clone());
        }
        let limit: i64 = match map.get("limit") { Some(s) => match s.parse::<i64>() { Ok(n) if (1..=200).contains(&n) => n, _ => return Err(EcErr::new("invalid_query", 1)) }, None => 50 };
        let before: Option<i64> = match map.get("beforeSeq") { Some(s) => match s.parse::<i64>() { Ok(n) if n >= 0 => Some(n), _ => return Err(EcErr::new("invalid_query", 1)) }, None => None };
        let action = map.get("action").cloned().unwrap_or_default();
        let outcome = map.get("outcome").cloned().unwrap_or_default();
        let rtype = map.get("resourceType").cloned().unwrap_or_default();
        let st = self.inner.lock();
        let records = st.get("AuditRecords").and_then(|v|v.as_array()).cloned().unwrap_or_default();
        let mut filtered = vec![];
        for rec in records.iter().rev() {
            let seq = rec.get("seq").and_then(|v|v.as_str()).and_then(|s|s.parse::<i64>().ok()).unwrap_or(0);
            if let Some(b) = before { if seq >= b { continue; } }
            let act = rec.get("action").and_then(|v|v.as_str()).unwrap_or("");
            let akey = rec.get("actionKey").and_then(|v|v.as_str()).unwrap_or("");
            if !action.is_empty() && act != action && akey != action { continue; }
            if !outcome.is_empty() && rec.get("outcome").and_then(|v|v.as_str()) != Some(&outcome) { continue; }
            if !rtype.is_empty() && rec.get("resourceType").and_then(|v|v.as_str()) != Some(&rtype) { continue; }
            filtered.push(rec.clone());
        }
        let mut next = String::new();
        if filtered.len() as i64 > limit {
            filtered.truncate(limit as usize);
            next = filtered.last().and_then(|r|r.get("seq")).and_then(|v|v.as_str()).unwrap_or("").to_string();
        }
        Ok(json!({"list": filtered, "nextBeforeSeq": next, "ret": 0}))
    }
    pub fn incidents_list(&self, query: &[(String,String)]) -> Result<Value, EcErr> {
        let mut map: HashMap<String,String> = HashMap::new();
        for (k,v) in query {
            if !["limit","beforeSeq"].contains(&k.as_str()) || map.contains_key(k) { return Err(EcErr::new("invalid_query", 1)); }
            map.insert(k.clone(), v.clone());
        }
        let limit: i64 = match map.get("limit") { Some(s)=>match s.parse::<i64>() { Ok(n) if (1..=200).contains(&n)=>n, _=>return Err(EcErr::new("invalid_query",1)) }, None=>50 };
        let before: Option<i64> = match map.get("beforeSeq") { Some(s)=>match s.parse::<i64>() { Ok(n) if n>=0=>Some(n), _=>return Err(EcErr::new("invalid_query",1)) }, None=>None };
        let st = self.inner.lock();
        let incs = st.get("Incidents").and_then(|v|v.as_array()).cloned().unwrap_or_default();
        let mut filtered: Vec<Value> = vec![];
        for inc in incs.iter().rev() {
            let seq = inc.get("seq").and_then(ec_i64).unwrap_or(0);
            if let Some(b)=before { if seq>=b { continue; } }
            let mut dto = json!({
                "id":inc["id"],"seq":seq.to_string(),"status":inc["status"],"severity":inc["severity"],"title":inc["title"],
                "summary":inc["summary"],"version":inc["version"],"createdAt":inc["createdAt"],"updatedAt":inc["updatedAt"]
            });
            if let Some(evs)=inc.get("eventIds").and_then(|v|v.as_array()) { if !evs.is_empty(){dto["eventIds"]=json!(evs);} }
            filtered.push(dto);
        }
        let mut next=String::new();
        if filtered.len() as i64 > limit { filtered.truncate(limit as usize); next=filtered.last().and_then(|x|x.get("seq")).and_then(|v|v.as_str()).unwrap_or("").to_string(); }
        Ok(json!({"list":filtered,"nextBeforeSeq":next,"ret":0}))
    }
    pub fn incident_detail(&self, id: &str) -> Result<Value, EcErr> {
        let st = self.inner.lock();
        let inc = st.get("Incidents").and_then(|v|v.as_array()).and_then(|a|a.iter().find(|x|x.get("id").and_then(|v|v.as_str())==Some(id))).cloned();
        let Some(inc) = inc else { return Err(EcErr::new("invalid_incident_id",1)); };
        let mut dto = json!({"id":inc["id"],"seq":ec_i64(&inc["seq"]).unwrap_or(0).to_string(),"status":inc["status"],"severity":inc["severity"],"title":inc["title"],"summary":inc["summary"],"version":inc["version"],"createdAt":inc["createdAt"],"updatedAt":inc["updatedAt"]});
        if let Some(evs)=inc.get("eventIds") { if evs.as_array().map(|a|!a.is_empty()).unwrap_or(false) { dto["eventIds"]=evs.clone(); } }
        if let Some(d)=inc.get("details") { if d.as_object().map(|o|!o.is_empty()).unwrap_or(false) { dto["details"]=d.clone(); } }
        Ok(json!({"incident":dto,"ret":0}))
    }
    pub fn incident_action(&self, id: &str, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let mut st = self.inner.lock();
        let Some(idx)=st.get("Incidents").and_then(|v|v.as_array()).and_then(|a|a.iter().position(|x|x.get("id").and_then(|v|v.as_str())==Some(id))) else { return Err(EcErr::new("invalid_incident_id",1)); };
        let exp = body.get("expectedVersion").and_then(ec_i64).unwrap_or(0);
        let curver = st["Incidents"][idx].get("version").and_then(ec_i64).unwrap_or(0);
        if exp != 0 && exp != curver { return Err(EcErr::new("incident_version_conflict",2)); }
        let status = ec_str(&body["status"]);
        if status.is_empty(){return Err(EcErr::new("invalid_request",1));}
        st["Incidents"][idx]["status"]=json!(status);
        st["Incidents"][idx]["version"]=json!(curver+1);
        st["Incidents"][idx]["updatedAt"]=json!(ec_now_iso());
        Self::audit_locked(&mut st, actor, ip, ua, "eventcenter.incident.action", "incident", "success", Some(json!({"id":id,"status":status})));
        self.persist_locked(&st);
        let inc = st["Incidents"][idx].clone();
        Ok(json!({"incident":inc,"ret":0}))
    }
}
