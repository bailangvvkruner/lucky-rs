use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::config::ConfigManager;
use crate::ipdb::IpdbManager;
use crate::ssl::{decode_lkcf, encode_lkcf};
use crate::state::AppState;

const PREFIX: &str = "/api/ingress-protection";
const CONFIG_VERSION: i64 = 5;
const HISTORY_PAGE_SIZE: usize = 25;
const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const CAPABILITIES_JSON: &str = include_str!("data/ingressprotection_capabilities.json");
const INVARIANTS_JSON: &str = r#"{"boundedState":true,"coreModule":true,"hardGlobalCapacity":true,"lifelineReservations":true,"platformResourceEmergencyGuard":true}"#;
const PRESETS_JSON: &str = include_str!("data/ingressprotection_presets.json");
const MANIFESTS_JSON: &str = include_str!("data/ingressprotection_manifests.json");
const DEFAULT_CONFIG_JSON: &str = include_str!("data/ingressprotection_default.json");

fn is_zero(v: &i64) -> bool { *v == 0 }

fn now_system() -> SystemTime { SystemTime::now() }
fn system_to_rfc3339(t: SystemTime) -> String {
    let dt: DateTime<Utc> = t.into();
    dt.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}
fn system_to_rfc3339_millis(t: SystemTime) -> String {
    let dt: DateTime<Utc> = t.into();
    dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}
fn now_rfc3339() -> String { system_to_rfc3339(now_system()) }
fn epoch_rfc3339() -> String { "0001-01-01T00:00:00Z".to_string() }

fn random_token(len: usize) -> String {
    let mut out = String::with_capacity(len);
    let mut rng = rand::thread_rng();
    for _ in 0..len {
        let b = (rng.next_u32() & 31) as usize;
        out.push(ALPHABET[b] as char);
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let d = h.finalize();
    let mut s = String::with_capacity(d.len() * 2);
    for b in d { s.push_str(&format!("{:02x}", b)); }
    s
}

/// Canonical compact JSON with recursively sorted object keys (Go encoding/json map ordering).
fn canonical_json(v: &Value) -> String {
    fn write(v: &Value, out: &mut String) {
        match v {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) => out.push_str(&n.to_string()),
            Value::String(s) => out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())),
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 { out.push(','); }
                    write(x, out);
                }
                out.push(']');
            }
            Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                out.push('{');
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 { out.push(','); }
                    out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".into()));
                    out.push(':');
                    write(&m[*k], out);
                }
                out.push('}');
            }
        }
    }
    let mut out = String::new();
    write(v, &mut out);
    out
}

// ------------------------------- Config model -------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
struct Limit {
    #[serde(rename = "maxActive", skip_serializing_if = "is_zero")]
    max_active: i64,
    #[serde(rename = "ratePerSecond")]
    rate_per_second: i64,
    #[serde(default)]
    burst: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
struct PacketLimit {
    #[serde(rename = "maxPacketBytes")]
    max_packet_bytes: i64,
    #[serde(default)]
    packets: Limit,
    #[serde(default)]
    bytes: Limit,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
struct UDPResponse {
    #[serde(rename = "maxAmplification")]
    max_amplification: i64,
    #[serde(rename = "initialAllowanceBytes")]
    initial_allowance_bytes: i64,
    #[serde(rename = "initialAllowancePackets")]
    initial_allowance_packets: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
struct ProbeLimit {
    #[serde(default)]
    rate: Limit,
    #[serde(rename = "windowSeconds")]
    window_seconds: i64,
    #[serde(rename = "maxUniquePaths")]
    max_unique_paths: i64,
    #[serde(rename = "autoBlockSeconds")]
    auto_block_seconds: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
struct ProtocolAbuse {
    #[serde(rename = "windowSeconds")]
    window_seconds: i64,
    #[serde(rename = "maxEvents")]
    max_events: i64,
    #[serde(rename = "autoBlockSeconds")]
    auto_block_seconds: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
struct PrefixPolicy {
    #[serde(skip_serializing_if = "is_zero")]
    bits: i64,
    #[serde(default)]
    transport: Limit,
    #[serde(rename = "udpSession", default)]
    udp_session: Limit,
    #[serde(rename = "udpPacket", default)]
    udp_packet: PacketLimit,
    #[serde(rename = "udpEgress", default)]
    udp_egress: PacketLimit,
    #[serde(default)]
    probe: ProbeLimit,
    #[serde(rename = "protocolAbuse", default)]
    protocol_abuse: ProtocolAbuse,
    #[serde(default)]
    work: Limit,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
struct Pressure {
    #[serde(rename = "publicCPUPercent")]
    public_cpu_percent: i64,
    #[serde(rename = "lifelineCPUPercent")]
    lifeline_cpu_percent: i64,
    #[serde(rename = "publicGoroutines")]
    public_goroutines: i64,
    #[serde(rename = "lifelineGoroutines")]
    lifeline_goroutines: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
struct StateLimit {
    #[serde(rename = "maxIdentityEntries")]
    max_identity_entries: i64,
    #[serde(rename = "identityIdleSeconds")]
    identity_idle_seconds: i64,
    #[serde(rename = "maxBlockedPrefixes")]
    max_blocked_prefixes: i64,
    #[serde(rename = "maxRecentDecisions")]
    max_recent_decisions: i64,
    #[serde(rename = "maxRecentDecisionTimestamps")]
    max_recent_decision_timestamps: i64,
    #[serde(rename = "maxLoginChallenges")]
    max_login_challenges: i64,
    #[serde(rename = "maxChallengesPerIP")]
    max_challenges_per_ip: i64,
    #[serde(rename = "maxUDPSessions")]
    max_udp_sessions: i64,
    #[serde(rename = "udpSessionIdleSeconds")]
    udp_session_idle_seconds: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
struct HistoryConfig {
    enabled: bool,
    #[serde(rename = "maxGroups")]
    max_groups: i64,
    #[serde(rename = "maxTimestamps")]
    max_timestamps: i64,
    #[serde(rename = "retentionDays")]
    retention_days: i64,
    #[serde(rename = "maxDiskMiB")]
    max_disk_mib: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
struct IPInfoRule {
    enabled: bool,
    #[serde(rename = "includeMode")]
    include_mode: String,
    #[serde(rename = "includeKeywords")]
    include_keywords: Vec<String>,
    #[serde(rename = "excludeKeywords")]
    exclude_keywords: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Default)]
struct IngressIPInfo {
    enabled: bool,
    rules: Option<Vec<IPInfoRule>>,
}

impl<'de> Deserialize<'de> for IngressIPInfo {
    fn deserialize<D>(d: D) -> Result<Self, D::Error>
    where D: Deserializer<'de> {
        let v = Value::deserialize(d)?;
        parse_ip_info_value(&v).map_err(serde::de::Error::custom)
    }
}

fn str_vec_from_value(v: &Value, field: &str) -> Result<Vec<String>, String> {
    match v {
        Value::Null => Ok(Vec::new()),
        Value::Array(a) => {
            let mut out = Vec::with_capacity(a.len());
            for x in a {
                match x.as_str() {
                    Some(s) => out.push(s.to_string()),
                    None => return Err(format!("{} must be an array of strings", field)),
                }
            }
            Ok(out)
        }
        _ => Err(format!("{} must be an array of strings", field)),
    }
}

fn parse_ip_info_value(v: &Value) -> Result<IngressIPInfo, String> {
    let obj = match v {
        Value::Object(m) => m,
        Value::Null => return Ok(IngressIPInfo::default()),
        _ => return Err("IP info exemption configuration must be an object".into()),
    };
    let enabled = match obj.get("enabled") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        _ => return Err("enabled must be a boolean".into()),
    };
    let mut rules: Option<Vec<IPInfoRule>> = None;
    if let Some(rv) = obj.get("rules") {
        match rv {
            Value::Null => {}
            Value::Array(arr) => {
                let mut list = Vec::with_capacity(arr.len());
                for item in arr {
                    let ro = match item {
                        Value::Object(m) => m,
                        _ => return Err("IP info exemption rule must be an object".into()),
                    };
                    let renabled = match ro.get("enabled") {
                        None | Some(Value::Null) => false,
                        Some(Value::Bool(b)) => *b,
                        _ => return Err("rule enabled must be a boolean".into()),
                    };
                    let mode = match ro.get("includeMode") {
                        None | Some(Value::Null) => String::new(),
                        Some(Value::String(s)) => s.clone(),
                        _ => return Err("includeMode must be a string".into()),
                    };
                    let include = match ro.get("includeKeywords") {
                        None | Some(Value::Null) => Vec::new(),
                        Some(x) => str_vec_from_value(x, "includeKeywords")?,
                    };
                    let exclude = match ro.get("excludeKeywords") {
                        None | Some(Value::Null) => Vec::new(),
                        Some(x) => str_vec_from_value(x, "excludeKeywords")?,
                    };
                    list.push(IPInfoRule { enabled: renabled, include_mode: mode, include_keywords: include, exclude_keywords: exclude });
                }
                rules = Some(list);
            }
            _ => return Err("rules must be an array".into()),
        }
    }
    let legacy_mode = match obj.get("includeMode") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        _ => return Err("includeMode must be a string".into()),
    };
    let legacy_inc = match obj.get("includeKeywords") {
        None | Some(Value::Null) => Vec::new(),
        Some(x) => str_vec_from_value(x, "includeKeywords")?,
    };
    let legacy_exc = match obj.get("excludeKeywords") {
        None | Some(Value::Null) => Vec::new(),
        Some(x) => str_vec_from_value(x, "excludeKeywords")?,
    };
    let has_root = !legacy_mode.is_empty() || !legacy_inc.is_empty() || !legacy_exc.is_empty();
    if has_root && rules.as_ref().map(|r| r.is_empty()).unwrap_or(true) {
        let mode = if legacy_mode.is_empty() { "all".to_string() } else { legacy_mode };
        rules = Some(vec![IPInfoRule {
            enabled: true,
            include_mode: mode,
            include_keywords: legacy_inc,
            exclude_keywords: legacy_exc,
        }]);
    }
    Ok(IngressIPInfo { enabled, rules })
}

fn normalize_keywords(list: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in list {
        let k = raw.trim().to_ascii_lowercase();
        if k.is_empty() { continue; }
        if !out.contains(&k) { out.push(k); }
    }
    out
}

fn normalize_ip_info_no_validate(info: &mut IngressIPInfo) {
    if let Some(rules) = info.rules.as_mut() {
        for r in rules.iter_mut() {
            if r.include_mode.trim().is_empty() { r.include_mode = "all".into(); }
            r.include_keywords = normalize_keywords(&r.include_keywords);
            r.exclude_keywords = normalize_keywords(&r.exclude_keywords);
        }
        if rules.is_empty() { info.rules = None; }
    }
}

fn normalize_ip_info_for_validation(info: &mut IngressIPInfo) -> Result<(), String> {
    if let Some(rules) = info.rules.as_mut() {
        if rules.len() > 16 {
            return Err("at most 16 IP info exemption rules".into());
        }
        let mut any_enabled = false;
        for (idx, r) in rules.iter_mut().enumerate() {
            let i = idx + 1;
            if r.include_mode.is_empty() { r.include_mode = "all".into(); }
            if r.include_mode != "all" && r.include_mode != "any" {
                return Err(format!("IP info exemption rule {}: invalid IP info exemption match mode", i));
            }
            r.include_keywords = normalize_keywords(&r.include_keywords);
            r.exclude_keywords = normalize_keywords(&r.exclude_keywords);
            if r.include_keywords.len() > 64 {
                return Err(format!("IP info exemption rule {}: at most 64 include keywords are allowed", i));
            }
            if r.exclude_keywords.len() > 64 {
                return Err(format!("IP info exemption rule {}: at most 64 exclude keywords are allowed", i));
            }
            for k in r.include_keywords.iter().chain(r.exclude_keywords.iter()) {
                if k.len() > 128 {
                    return Err(format!("IP info exemption rule {}: IP info exemption keyword exceeds 128 bytes", i));
                }
            }
            if r.enabled {
                any_enabled = true;
                if r.include_keywords.is_empty() {
                    return Err(format!("IP info exemption rule {}: enabled IP info exemptions require include keywords", i));
                }
            }
        }
        if info.enabled && !any_enabled {
            return Err("enabled IP info exemptions require an enabled rule".into());
        }
        if rules.is_empty() {
            info.rules = None;
        }
    } else if info.enabled {
        return Err("enabled IP info exemptions require an enabled rule".into());
    }
    Ok(())
}

fn match_keyword_list(text_lower: &str, kws: &[String]) -> Vec<String> {
    let mut hits: Vec<String> = Vec::new();
    for k in kws {
        if text_lower.contains(k.as_str()) && !hits.contains(k) {
            hits.push(k.clone());
        }
    }
    hits
}

fn rule_match_text(rule: &IPInfoRule, text: &str) -> bool {
    if !rule.enabled { return false; }
    let lower = text.trim().to_ascii_lowercase();
    if lower.is_empty() || rule.include_keywords.is_empty() { return false; }
    let inc_hits = match_keyword_list(&lower, &rule.include_keywords);
    let include_ok = if rule.include_mode == "all" {
        inc_hits.len() == rule.include_keywords.len()
    } else {
        !inc_hits.is_empty()
    };
    if !include_ok { return false; }
    if !rule.exclude_keywords.is_empty() && !match_keyword_list(&lower, &rule.exclude_keywords).is_empty() {
        return false;
    }
    true
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
struct IngressConfig {
    version: i64,
    mode: String,
    preset: String,
    #[serde(rename = "totalTCP")]
    total_tcp: Limit,
    classes: BTreeMap<String, Limit>,
    reserved: BTreeMap<String, i64>,
    #[serde(rename = "totalUDP")]
    total_udp: Limit,
    #[serde(rename = "udpClasses")]
    udp_classes: BTreeMap<String, Limit>,
    #[serde(rename = "udpReserved")]
    udp_reserved: BTreeMap<String, i64>,
    #[serde(rename = "udpPackets")]
    udp_packets: PacketLimit,
    #[serde(rename = "udpPacketClasses")]
    udp_packet_classes: BTreeMap<String, PacketLimit>,
    #[serde(rename = "udpEgressPackets")]
    udp_egress_packets: PacketLimit,
    #[serde(rename = "udpEgressClasses")]
    udp_egress_classes: BTreeMap<String, PacketLimit>,
    #[serde(rename = "udpResponse")]
    udp_response: UDPResponse,
    #[serde(rename = "safeEntryProbe")]
    safe_entry_probe: ProbeLimit,
    client: PrefixPolicy,
    #[serde(rename = "ipv4Prefixes")]
    ipv4_prefixes: Vec<PrefixPolicy>,
    #[serde(rename = "ipv6Prefixes")]
    ipv6_prefixes: Vec<PrefixPolicy>,
    work: BTreeMap<String, Limit>,
    #[serde(rename = "workReserved")]
    work_reserved: BTreeMap<String, BTreeMap<String, i64>>,
    pressure: Pressure,
    state: StateLimit,
    history: HistoryConfig,
    #[serde(rename = "sourceExemptCIDRs")]
    source_exempt_cidrs: Vec<String>,
    #[serde(rename = "sourceExemptIPInfo")]
    source_exempt_ip_info: IngressIPInfo,
    #[serde(rename = "trustedProxyCIDRs")]
    trusted_proxy_cidrs: Vec<String>,
}

const TCP_CLASSES: [&str; 5] = ["public", "adminClassify", "adminSession", "core", "tunnelControl"];
const UDP_CLASSES: [&str; 5] = ["public", "adminClassify", "adminSession", "core", "tunnelControl"];
const PACKET_CLASSES: [&str; 5] = ["public", "adminClassify", "adminSession", "core", "tunnelControl"];
const WORK_NAMES: [&str; 12] = [
    "tlsHandshake", "httpRequest", "authentication", "waf", "parser", "decompression",
    "outboundTCP", "task", "file", "storage", "process", "transfer",
];

const MAX_ACTIVE_LIMIT: i64 = 1 << 30;
const MAX_RATE_LIMIT: i64 = 1 << 50;

fn validate_limit(name: &str, l: &Limit) -> Result<(), String> {
    if l.max_active < 1 || l.max_active > MAX_ACTIVE_LIMIT {
        return Err(format!("{}.maxActive must be between 1 and {}", name, MAX_ACTIVE_LIMIT));
    }
    validate_rate_burst(name, l.rate_per_second, l.burst)
}

fn validate_rate_burst(name: &str, rate: i64, burst: i64) -> Result<(), String> {
    if rate < 0 || rate > MAX_RATE_LIMIT || burst < 0 || burst > MAX_RATE_LIMIT {
        return Err(format!("{} rate and burst must be between 0 and {}", name, MAX_RATE_LIMIT));
    }
    if (rate == 0) != (burst == 0) {
        return Err(format!("{} rate and burst must both be zero or both be positive", name));
    }
    Ok(())
}

fn validate_packet_bucket(name: &str, l: &Limit) -> Result<(), String> {
    if l.rate_per_second < 1 || l.rate_per_second > MAX_RATE_LIMIT || l.burst < 1 || l.burst > MAX_RATE_LIMIT {
        return Err(format!("{} rate and burst must be between 1 and {}", name, MAX_RATE_LIMIT));
    }
    if l.burst < l.rate_per_second / 1000 {
        return Err(format!("{}.burst must be at least ratePerSecond/1000", name));
    }
    Ok(())
}

fn validate_packet_limit(name: &str, p: &PacketLimit) -> Result<(), String> {
    if p.max_packet_bytes < 512 || p.max_packet_bytes > 65535 {
        return Err(format!("{}.maxPacketBytes must be between 512 and 65535", name));
    }
    validate_packet_bucket(&format!("{}.packets", name), &p.packets)?;
    validate_packet_bucket(&format!("{}.bytes", name), &p.bytes)?;
    Ok(())
}

fn validate_probe_limit(name: &str, p: &ProbeLimit) -> Result<(), String> {
    if p.window_seconds < 10 || p.window_seconds > 3600 {
        return Err(format!("{}.windowSeconds must be between 10 and 3600", name));
    }
    if p.max_unique_paths < 4 || p.max_unique_paths > 4096 {
        return Err(format!("{}.maxUniquePaths must be between 4 and 4096", name));
    }
    if p.auto_block_seconds != 0 && (p.auto_block_seconds < 60 || p.auto_block_seconds > 168 * 3600) {
        return Err(format!("{}.autoBlockSeconds must be 0 or between 60 and 604800", name));
    }
    validate_packet_bucket(&format!("{}.rate", name), &p.rate)?;
    Ok(())
}

fn validate_protocol_abuse(name: &str, p: &ProtocolAbuse) -> Result<(), String> {
    if p.window_seconds < 10 || p.window_seconds > 3600 {
        return Err(format!("{}.windowSeconds must be between 10 and 3600", name));
    }
    if p.max_events < 1 || p.max_events > 1_000_000 {
        return Err(format!("{}.maxEvents must be between 1 and 1000000", name));
    }
    if p.auto_block_seconds != 0 && (p.auto_block_seconds < 60 || p.auto_block_seconds > 168 * 3600) {
        return Err(format!("{}.autoBlockSeconds must be 0 or between 60 and 604800", name));
    }
    Ok(())
}

fn validate_prefix_policy(name: &str, p: &PrefixPolicy) -> Result<(), String> {
    validate_limit(&format!("{}.transport", name), &p.transport)?;
    validate_limit(&format!("{}.udpSession", name), &p.udp_session)?;
    validate_packet_limit(&format!("{}.udpPacket", name), &p.udp_packet)?;
    validate_packet_limit(&format!("{}.udpEgress", name), &p.udp_egress)?;
    validate_probe_limit(&format!("{}.probe", name), &p.probe)?;
    validate_protocol_abuse(&format!("{}.protocolAbuse", name), &p.protocol_abuse)?;
    validate_limit(&format!("{}.work", name), &p.work)?;
    Ok(())
}

fn parse_prefix_canonical(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if let Some((_, _)) = s.split_once('/') {
        let net: ipnet::IpNet = match s.parse() {
            Ok(n) => n,
            Err(e) => return Err(format!("netip.ParsePrefix({:?}): {}", s, e)),
        };
        Ok(net.trunc().to_string())
    } else {
        Err(format!("netip.ParsePrefix({:?}): no '/'", s))
    }
}

fn parse_addr(s: &str) -> Result<IpAddr, String> {
    s.trim().parse::<IpAddr>().map_err(|_| format!("invalid IP address {}", s))
}

fn parse_prefix_or_addr(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.contains('/') {
        parse_prefix_canonical(s)
    } else {
        let ip = parse_addr(s).map_err(|_| format!("netip.ParseAddr({:?}): invalid IP", s))?;
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        Ok(format!("{}/{}", ip, bits))
    }
}

fn prefix_contains(prefix: &str, ip: IpAddr) -> bool {
    match prefix.parse::<ipnet::IpNet>() {
        Ok(n) => n.contains(&ip),
        Err(_) => false,
    }
}

fn loopback_prefix(prefix: &str) -> bool {
    prefix_contains(prefix, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        || prefix_contains(prefix, IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
}

fn prefix_wide(prefix: &str) -> bool {
    if let Ok(n) = prefix.parse::<ipnet::IpNet>() {
        match n {
            ipnet::IpNet::V4(n4) => n4.prefix_len() <= 24,
            ipnet::IpNet::V6(n6) => n6.prefix_len() <= 64,
        }
    } else {
        false
    }
}

fn validate_cidr_list(field: &str, input: &[String]) -> Result<Vec<String>, String> {
    if input.len() > 4096 {
        return Err(format!("{} must contain at most 4096 entries", field));
    }
    let mut out = Vec::with_capacity(input.len());
    for raw in input {
        let trimmed = raw.trim();
        let canonical = parse_prefix_canonical(trimmed)
            .map_err(|e| format!("{}: invalid CIDR {:?}: {}", field, raw, e))?;
        out.push(canonical);
    }
    Ok(out)
}

fn validate_config(c: &mut IngressConfig) -> Result<(), String> {
    if c.version != 4 && c.version != CONFIG_VERSION {
        return Err(format!("unsupported ingress protection config version {}", c.version));
    }
    if c.mode != "observe" && c.mode != "enforce" {
        return Err(format!("unsupported mode {:?}", c.mode));
    }
    if c.preset != "balanced" && c.preset != "high_throughput" && c.preset != "strict" && c.preset != "custom" {
        return Err(format!("unsupported preset {:?}", c.preset));
    }
    validate_limit("totalTCP", &c.total_tcp)?;
    validate_limit("totalUDP", &c.total_udp)?;
    let mut tcp_rate = 0i64;
    let mut tcp_burst = 0i64;
    for name in TCP_CLASSES {
        let cl = c.classes.get(name).cloned().unwrap_or_default();
        validate_limit(&format!("classes.{}", name), &cl)?;
        if cl.max_active > c.total_tcp.max_active {
            return Err(format!("classes.{}.maxActive must not exceed totalTCP.maxActive", name));
        }
        let res = *c.reserved.get(name).unwrap_or(&0);
        if res < 0 || res > cl.max_active {
            return Err(format!("reserved slots for class {:?} exceed its maximum", name));
        }
        tcp_rate += cl.rate_per_second;
        tcp_burst += cl.burst;
    }
    if c.total_tcp.rate_per_second > 0 || c.total_tcp.burst > 0 {
        if c.total_tcp.rate_per_second < tcp_rate || c.total_tcp.burst < tcp_burst {
            return Err(format!("totalTCP rate/burst must cover all class budgets ({}/{} required, {}/{} configured)", tcp_rate, tcp_burst, c.total_tcp.rate_per_second, c.total_tcp.burst));
        }
    }
    let mut udp_rate = 0i64;
    let mut udp_burst = 0i64;
    for name in UDP_CLASSES {
        let cl = c.udp_classes.get(name).cloned().unwrap_or_default();
        validate_limit(&format!("udpClasses.{}", name), &cl)?;
        if cl.max_active > c.total_udp.max_active {
            return Err(format!("udpClasses.{}.maxActive must not exceed totalUDP.maxActive", name));
        }
        let res = *c.udp_reserved.get(name).unwrap_or(&0);
        if res < 0 || res > cl.max_active {
            return Err(format!("reserved slots for class {:?} exceed its maximum", name));
        }
        udp_rate += cl.rate_per_second;
        udp_burst += cl.burst;
    }
    if c.total_udp.rate_per_second > 0 || c.total_udp.burst > 0 {
        if c.total_udp.rate_per_second < udp_rate || c.total_udp.burst < udp_burst {
            return Err(format!("totalUDP rate/burst must cover all class budgets ({}/{} required, {}/{} configured)", udp_rate, udp_burst, c.total_udp.rate_per_second, c.total_udp.burst));
        }
    }
    validate_packet_limit("udpPackets", &c.udp_packets)?;
    for name in UDP_CLASSES {
        let cl = c.udp_packet_classes.get(name).cloned().unwrap_or_default();
        validate_packet_limit(&format!("udpPacketClasses.{}", name), &cl)?;
        if cl.max_packet_bytes > c.udp_packets.max_packet_bytes {
            return Err(format!("udpPacketClasses.{}.maxPacketBytes must not exceed udpPackets.maxPacketBytes", name));
        }
    }
    validate_packet_limit("udpEgressPackets", &c.udp_egress_packets)?;
    for name in UDP_CLASSES {
        let cl = c.udp_egress_classes.get(name).cloned().unwrap_or_default();
        validate_packet_limit(&format!("udpEgressClasses.{}", name), &cl)?;
        if cl.max_packet_bytes > c.udp_egress_packets.max_packet_bytes {
            return Err(format!("udpEgressClasses.{}.maxPacketBytes must not exceed udpEgressPackets.maxPacketBytes", name));
        }
    }
    if c.udp_response.max_amplification < 1 || c.udp_response.max_amplification > 1024 {
        return Err("udpResponse.maxAmplification must be between 1 and 1024".into());
    }
    validate_probe_limit("safeEntryProbe", &c.safe_entry_probe)?;
    validate_prefix_policy("client", &c.client)?;
    if c.ipv4_prefixes.len() > 16 {
        return Err("ipv4Prefixes supports at most 16 entries".into());
    }
    let mut seen4: Vec<i64> = Vec::new();
    for (i, p) in c.ipv4_prefixes.iter().enumerate() {
        if p.bits < 1 || p.bits > 31 {
            return Err(format!("ipv4Prefixes[{}].bits must be between 1 and 31", i));
        }
        if seen4.contains(&p.bits) {
            return Err(format!("ipv4Prefixes contains duplicate /{}", p.bits));
        }
        seen4.push(p.bits);
        validate_prefix_policy(&format!("ipv4Prefixes[{}]", i), p)?;
    }
    if c.ipv6_prefixes.len() > 16 {
        return Err("ipv6Prefixes supports at most 16 entries".into());
    }
    let mut seen6: Vec<i64> = Vec::new();
    let mut has64 = false;
    for (i, p) in c.ipv6_prefixes.iter().enumerate() {
        if p.bits < 1 || p.bits > 127 {
            return Err(format!("ipv6Prefixes[{}].bits must be between 1 and 127", i));
        }
        if seen6.contains(&p.bits) {
            return Err(format!("ipv6Prefixes contains duplicate /{}", p.bits));
        }
        seen6.push(p.bits);
        if p.bits == 64 { has64 = true; }
        validate_prefix_policy(&format!("ipv6Prefixes[{}]", i), p)?;
    }
    if !has64 {
        return Err("ipv6Prefixes must include a /64 policy".into());
    }
    for name in WORK_NAMES {
        let l = c.work.get(name).cloned().unwrap_or_default();
        validate_limit(&format!("work.{}", name), &l)?;
        if let Some(entries) = c.work_reserved.get(name) {
            for (_, r) in entries.iter() {
                if *r < 0 || *r > l.max_active {
                    return Err(format!("reserved slots for work {:?} exceed its maximum", name));
                }
            }
        }
    }
    if c.pressure.public_cpu_percent < 30 || c.pressure.public_cpu_percent > 95 {
        return Err("pressure.publicCPUPercent must be between 30 and 95".into());
    }
    if c.pressure.lifeline_cpu_percent < 30 || c.pressure.lifeline_cpu_percent > 100 {
        return Err("pressure.lifelineCPUPercent must be between 30 and 100".into());
    }
    if c.state.max_identity_entries < 128 {
        return Err("state.maxIdentityEntries must be at least 128".into());
    }
    c.source_exempt_cidrs = validate_cidr_list("sourceExemptCIDRs", &c.source_exempt_cidrs)?;
    c.trusted_proxy_cidrs = validate_cidr_list("trustedProxyCIDRs", &c.trusted_proxy_cidrs)?;
    normalize_ip_info_for_validation(&mut c.source_exempt_ip_info)?;
    c.version = CONFIG_VERSION;
    Ok(())
}

fn dedupe_keep_order(list: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in list {
        if !out.contains(s) { out.push(s.clone()); }
    }
    out
}

fn normalize_config_loaded(c: &mut IngressConfig) {
    normalize_ip_info_no_validate(&mut c.source_exempt_ip_info);
    for n in TCP_CLASSES {
        if let Some(l) = c.classes.get_mut(n) {
            if l.rate_per_second == 0 && l.burst == 0 && l.max_active > 0 {
                // keep valid zero-rate classes as given
            }
        }
    }
}

// ------------------------------- Runtime/state -------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
struct BlockEntry {
    prefix: String,
    reason: String,
    #[serde(rename = "createdAt")]
    created_at: String,
    #[serde(rename = "expiresAt", skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
    #[serde(default)]
    persistent: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OwnerDisplay {
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl Default for OwnerDisplay {
    fn default() -> Self { OwnerDisplay { extra: Map::new() } }
}

impl OwnerDisplay {
    fn is_empty(&self) -> bool { self.extra.is_empty() }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Decision {
    allowed: bool,
    #[serde(rename = "class", default)]
    class: String,
    #[serde(rename = "endpointAddress", skip_serializing_if = "Option::is_none")]
    endpoint_address: Option<String>,
    #[serde(rename = "endpointId", default)]
    endpoint_id: String,
    identity: String,
    observed: bool,
    reason: String,
    #[serde(rename = "sourceIP")]
    source_ip: String,
}

fn decision_from_fields(allowed: bool, class: &str, endpoint_id: &str, source_ip: &str, reason: &str) -> Decision {
    Decision {
        allowed,
        class: class.to_string(),
        endpoint_address: None,
        endpoint_id: endpoint_id.to_string(),
        identity: source_ip.to_string(),
        observed: true,
        reason: reason.to_string(),
        source_ip: source_ip.to_string(),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct HistoryRecord {
    id: String,
    at: String,
    #[serde(rename = "firstAt")]
    first_at: String,
    #[serde(default = "default_one")]
    count: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    timestamps: Vec<String>,
    decision: Decision,
    #[serde(default)]
    level: String,
    #[serde(rename = "ownerDisplay", default)]
    owner_display: OwnerDisplay,
    #[serde(rename = "endpointAddress", default, skip_serializing_if = "Option::is_none")]
    endpoint_address: Option<String>,
}

fn default_one() -> i64 { 1 }


#[derive(Clone, Debug)]
struct Snapshot {
    records: Vec<Value>,
    #[allow(dead_code)]
    status: Value,
}

#[derive(Clone, Debug)]
struct Connection {
    id: String,
    local_address: String,
    local_ip: String,
    remote_address: String,
    direct_ip: String,
    peer_ip: String,
    protocol: String,
    network: String,
    transport: String,
    direction: String,
    module: String,
    instance: String,
    class: String,
    endpoint_id: String,
    endpoint_module: String,
    endpoint_instance: String,
    accepted_at: String,
    last_activity: String,
    bytes_received: i64,
    bytes_sent: i64,
}

struct Inner {
    config: IngressConfig,
    blocks: BTreeMap<String, BlockEntry>,
    revision: i64,
    connections: HashMap<String, Connection>,
    next_conn_id: i64,
    accepted_by_endpoint: HashMap<String, i64>,
    reason_counts: BTreeMap<String, i64>,
    history_records: HashMap<String, HistoryRecord>,
    recent_records: HashMap<String, HistoryRecord>,
    recent_by_key: HashMap<String, String>,
    recent_order: Vec<String>,
    snapshot_cache: HashMap<String, Snapshot>,
    snapshot_order: VecDeque<String>,
    history_disk_bytes: usize,
    history_last_saved_at: Option<SystemTime>,
    early_closes: BTreeMap<String, i64>,
    last_mirror: String,
    lkcf_mtime: Option<SystemTime>,
    dirty: bool,
}

pub struct IngressProtectionManager {
    inner: Mutex<Inner>,
    data_dir: PathBuf,
    http_port: std::sync::atomic::AtomicU16,
    https_port: std::sync::atomic::AtomicU16,
    started_at: String,
    config: Arc<ConfigManager>,
    ipdb: Arc<IpdbManager>,
    capabilities: Value,
    invariants: Value,
    presets: Value,
    manifests: Value,
}

impl IngressProtectionManager {
    pub fn set_listen_ports(&self, http: u16, https: u16) {
        self.http_port.store(http, std::sync::atomic::Ordering::Relaxed);
        self.https_port.store(https, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn new(data_dir: &std::path::Path, config: Arc<ConfigManager>, ipdb: Arc<IpdbManager>, http_port: u16, https_port: u16) -> Arc<Self> {
        let lkcf_path = data_dir.join("lucky_ingressprotection.lkcf");
        let mut cfg: IngressConfig = serde_json::from_str(DEFAULT_CONFIG_JSON).unwrap_or_default();
        let mut blocks: BTreeMap<String, BlockEntry> = BTreeMap::new();
        let mut loaded_from_lkcf = false;
        if let Ok(raw) = std::fs::read(&lkcf_path) {
            if let Ok(plain) = decode_lkcf(&raw) {
                if let Ok(v) = serde_json::from_slice::<Value>(&plain) {
                    if let Ok(parsed) = serde_json::from_value::<IngressConfig>(v.clone()) {
                        cfg = parsed;
                        loaded_from_lkcf = true;
                        if let Some(arr) = v.get("blockedPrefixes").and_then(|x| x.as_array()) {
                            for x in arr {
                                if let Ok(mut b) = serde_json::from_value::<BlockEntry>(x.clone()) {
                                    if let Ok(prefix) = parse_prefix_canonical(&b.prefix) {
                                        b.prefix = prefix.clone();
                                        b.persistent = true;
                                        if b.reason.is_empty() { b.reason = "manual".into(); }
                                        blocks.insert(prefix, b);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let cfg_snapshot = config.snapshot();
        let base_value = cfg_snapshot.base().get("IngressProtection").cloned();
        if !loaded_from_lkcf {
            if let Some(v) = base_value {
                if let Ok(parsed) = serde_json::from_value::<IngressConfig>(v.clone()) {
                    cfg = parsed;
                    if let Some(arr) = v.get("blockedPrefixes").and_then(|x| x.as_array()) {
                        for x in arr {
                            if let Ok(mut b) = serde_json::from_value::<BlockEntry>(x.clone()) {
                                if let Ok(prefix) = parse_prefix_canonical(&b.prefix) {
                                    b.prefix = prefix.clone();
                                    b.persistent = true;
                                    if b.reason.is_empty() { b.reason = "manual".into(); }
                                    blocks.insert(prefix, b);
                                }
                            }
                        }
                    }
                }
            }
        }
        if cfg.version == 0 { cfg = serde_json::from_str(DEFAULT_CONFIG_JSON).unwrap_or_default(); }
        normalize_config_loaded(&mut cfg);
        let mirror: String = canonical_json(&config_value_with_blocks(&cfg, &blocks));
        let capabilities = serde_json::from_str::<Value>(CAPABILITIES_JSON)
            .ok()
            .and_then(|v| v.get("capabilities").cloned())
            .unwrap_or_else(|| json!({}));
        let invariants = serde_json::from_str::<Value>(INVARIANTS_JSON).unwrap_or_else(|_| json!({}));
        let presets = serde_json::from_str::<Value>(PRESETS_JSON).unwrap_or_else(|_| json!({}));
        let manifests = serde_json::from_str::<Value>(MANIFESTS_JSON).unwrap_or_else(|_| json!({"manifests":[]}));
        let mgr = Arc::new(Self {
            inner: Mutex::new(Inner {
                config: cfg,
                blocks,
                revision: 2,
                connections: HashMap::new(),
                next_conn_id: 0,
                accepted_by_endpoint: HashMap::new(),
                reason_counts: BTreeMap::new(),
                history_records: HashMap::new(),
                recent_records: HashMap::new(),
                recent_by_key: HashMap::new(),
                recent_order: Vec::new(),
                snapshot_cache: HashMap::new(),
                snapshot_order: VecDeque::new(),
                history_disk_bytes: 0,
                history_last_saved_at: None,
                early_closes: BTreeMap::new(),
                last_mirror: mirror,
                lkcf_mtime: std::fs::metadata(&lkcf_path).ok().and_then(|m| m.modified().ok()),
                dirty: false,
            }),
            data_dir: data_dir.to_path_buf(),
            http_port: std::sync::atomic::AtomicU16::new(http_port),
            https_port: std::sync::atomic::AtomicU16::new(https_port),
            started_at: now_rfc3339(),
            config,
            ipdb,
            capabilities,
            invariants,
            presets,
            manifests,
        });
        mgr.load_history_on_startup();
        mgr
    }

    pub fn start_hot_reload(self: &Arc<Self>) {
        let mgr = self.clone();
        tokio::spawn(async move {
            // Ensure base config mirrors disk/LKCF state at startup.
            if mgr.take_dirty_or_initial_mismatch() {
                mgr.sync_base().await;
            }
            let mut rx = mgr.config.changed_tx.subscribe();
            let mut tick = tokio::time::interval(Duration::from_millis(300));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    ev = rx.recv() => {
                        match ev {
                            Ok(cfg) => {
                                if let Some(v) = cfg.base().get("IngressProtection").cloned() {
                                    mgr.reload_from_base_value_if_changed(v);
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = tick.tick() => {
                        mgr.poll_lkcf_reload().await;
                    }
                }
            }
        });
    }

    fn take_dirty_or_initial_mismatch(&self) -> bool {
        let inner = self.inner.lock();
        let cur_base = self.config.snapshot().base().get("IngressProtection").cloned();
        match cur_base {
            Some(v) => canonical_json(&v) != inner.last_mirror,
            None => true,
        }
    }

    fn reload_from_base_value_if_changed(&self, v: Value) {
        let canon = canonical_json(&v);
        {
            let mut inner = self.inner.lock();
            if canon == inner.last_mirror { return; }
            if let Ok(mut parsed) = serde_json::from_value::<IngressConfig>(v.clone()) {
                normalize_config_loaded(&mut parsed);
                let mut blocks = BTreeMap::new();
                if let Some(arr) = v.get("blockedPrefixes").and_then(|x| x.as_array()) {
                    for x in arr {
                        if let Ok(mut b) = serde_json::from_value::<BlockEntry>(x.clone()) {
                            if let Ok(prefix) = parse_prefix_canonical(&b.prefix) {
                                b.prefix = prefix.clone();
                                b.persistent = true;
                                if b.reason.is_empty() { b.reason = "manual".into(); }
                                blocks.insert(prefix, b);
                            }
                        }
                    }
                }
                inner.config = parsed;
                inner.blocks = blocks;
                inner.revision += 1;
                inner.last_mirror = canonical_json(&config_value_with_blocks(&inner.config, &inner.blocks));
                self.persist_lkcf_locked(&mut inner);
                inner.dirty = false;
            }
        }
    }

    async fn poll_lkcf_reload(&self) {
        let path = self.data_dir.join("lucky_ingressprotection.lkcf");
        let mtime = std::fs::metadata(&path).ok().and_then(|m| m.modified().ok());
        let changed = {
            let inner = self.inner.lock();
            mtime.is_some() && mtime != inner.lkcf_mtime
        };
        if !changed { return; }
        if let Ok(raw) = std::fs::read(&path) {
            if let Ok(plain) = decode_lkcf(&raw) {
                if let Ok(v) = serde_json::from_slice::<Value>(&plain) {
                    if let Ok(mut parsed) = serde_json::from_value::<IngressConfig>(v.clone()) {
                        normalize_config_loaded(&mut parsed);
                        let mut blocks = BTreeMap::new();
                        if let Some(arr) = v.get("blockedPrefixes").and_then(|x| x.as_array()) {
                            for x in arr {
                                if let Ok(mut b) = serde_json::from_value::<BlockEntry>(x.clone()) {
                                    if let Ok(prefix) = parse_prefix_canonical(&b.prefix) {
                                        b.prefix = prefix.clone();
                                        b.persistent = true;
                                        if b.reason.is_empty() { b.reason = "manual".into(); }
                                        blocks.insert(prefix, b);
                                    }
                                }
                            }
                        }
                        let new_val = {
                            let mut inner = self.inner.lock();
                            if canonical_json(&v) == inner.last_mirror {
                                inner.lkcf_mtime = mtime;
                                return;
                            }
                            inner.config = parsed;
                            inner.blocks = blocks;
                            inner.revision += 1;
                            inner.lkcf_mtime = mtime;
                            let value = config_value_with_blocks(&inner.config, &inner.blocks);
                            inner.last_mirror = canonical_json(&value);
                            inner.dirty = false;
                            value
                        };
                        self.sync_base_value(new_val).await;
                    }
                }
            }
        }
    }

    fn history_dir(&self) -> PathBuf { self.data_dir.join("ingress-history") }
    fn history_path(&self) -> PathBuf { self.history_dir().join("history.json") }

    fn load_history_on_startup(&self) {
        let enabled = { let inner = self.inner.lock(); inner.config.history.enabled };
        if !enabled { return; }
        let path = self.history_path();
        let mut loaded: Vec<HistoryRecord> = Vec::new();
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                if let Some(arr) = v.get("records").and_then(|x| x.as_array()) {
                    for x in arr {
                        if let Ok(r) = serde_json::from_value::<HistoryRecord>(x.clone()) {
                            if !r.id.is_empty() { loaded.push(r); }
                        }
                    }
                }
            }
        }
        let mut inner = self.inner.lock();
        inner.history_records.clear();
        for mut r in loaded {
            if r.owner_display.extra.is_empty() { r.owner_display = OwnerDisplay::default(); }
            if r.level.is_empty() { r.level = "important".into(); }
            inner.history_records.insert(r.id.clone(), r);
        }
        let dir = self.history_dir();
        inner.history_disk_bytes = dir_size(&dir);
        if path.exists() {
            inner.history_last_saved_at = std::fs::metadata(&path).ok().and_then(|m| m.modified().ok());
        }
    }

    fn history_status_locked(&self, inner: &Inner) -> Value {
        let h = &inner.config.history;
        if !h.enabled {
            return json!({
                "enabled": false,
                "state": "disabled",
                "pending": 0,
                "dropped": 0,
                "lastSavedAt": epoch_rfc3339(),
                "diskBytes": 0,
                "diskLimitBytes": 0,
                "diskTargetBytes": 0,
                "reclaiming": false,
                "partial": false,
            });
        }
        let mut limit = h.max_disk_mib * 1024 * 1024;
        if limit < 0 { limit = 0; }
        let last_saved = inner.history_last_saved_at.map(system_to_rfc3339).unwrap_or_else(epoch_rfc3339);
        json!({
            "enabled": true,
            "state": "ready",
            "pending": 0,
            "dropped": 0,
            "lastSavedAt": last_saved,
            "diskBytes": inner.history_disk_bytes,
            "diskLimitBytes": limit,
            "diskTargetBytes": limit,
            "reclaiming": false,
            "partial": false,
        })
    }

    fn write_history_locked(&self, inner: &mut Inner) {
        if !inner.config.history.enabled { return; }
        let dir = self.history_dir();
        if std::fs::create_dir_all(&dir).is_err() { return; }
        let mut records: Vec<&HistoryRecord> = inner.history_records.values().collect();
        records.sort_by(|a, b| b.at.cmp(&a.at));
        let payload = json!({ "records": records });
        let path = dir.join("history.json");
        let tmp = dir.join("history.json.tmp");
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            if std::fs::write(&tmp, &bytes).is_ok() {
                if std::fs::rename(&tmp, &path).is_err() {
                    let _ = std::fs::remove_file(&tmp);
                    return;
                }
                let _ = std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600));
                inner.history_last_saved_at = Some(now_system());
                inner.history_disk_bytes = dir_size(&dir);
            }
        }
    }

    fn record_decision_locked(&self, inner: &mut Inner, d: &Decision, level: &str) {
        let canon = canonical_json(&serde_json::to_value(d).unwrap_or(Value::Null));
        let id = format!("h-{}", sha256_hex(canon.as_bytes()));
        let now = now_system();
        let at = system_to_rfc3339(now);
        let ts = system_to_rfc3339(now);
        let max_hist_ts = if inner.config.history.max_timestamps > 0 { inner.config.history.max_timestamps as usize } else { 1024 };
        if let Some(rec) = inner.history_records.get_mut(&id) {
            rec.count += 1;
            rec.at = at.clone();
            if rec.timestamps.len() >= max_hist_ts {
                if !rec.timestamps.is_empty() {
                    rec.timestamps.remove(0);
                    rec.timestamps.push(ts.clone());
                }
            } else {
                rec.timestamps.push(ts.clone());
            }
        } else {
            inner.history_records.insert(id.clone(), HistoryRecord {
                id: id.clone(),
                at: at.clone(),
                first_at: at.clone(),
                count: 1,
                timestamps: vec![ts.clone()],
                decision: d.clone(),
                level: level.to_string(),
                owner_display: OwnerDisplay::default(),
                endpoint_address: None,
            });
        }
        let max_groups = inner.config.history.max_groups;
        if max_groups > 0 && inner.history_records.len() > max_groups as usize {
            while inner.history_records.len() > max_groups as usize {
                let oldest = inner.history_records.values().min_by(|a, b| a.at.cmp(&b.at)).map(|r| r.id.clone());
                if let Some(oid) = oldest { inner.history_records.remove(&oid); } else { break; }
            }
        }
        let max_recent_ts = if inner.config.state.max_recent_decision_timestamps > 0 {
            inner.config.state.max_recent_decision_timestamps as usize
        } else { 1024 };
        if let Some(recent_id) = inner.recent_by_key.get(&canon).cloned() {
            if let Some(existing) = inner.recent_records.get_mut(&recent_id) {
                existing.count += 1;
                existing.at = at.clone();
                if existing.timestamps.len() >= max_recent_ts {
                    if !existing.timestamps.is_empty() {
                        existing.timestamps.remove(0);
                        existing.timestamps.push(ts);
                    }
                } else {
                    existing.timestamps.push(ts);
                }
            }
        } else {
            let token = random_token(26);
            let recent_id = format!("{}-{}", token, inner.recent_records.len() + 1);
            inner.recent_by_key.insert(canon.clone(), recent_id.clone());
            inner.recent_records.insert(recent_id.clone(), HistoryRecord {
                id: recent_id,
                at: at.clone(),
                first_at: at.clone(),
                count: 1,
                timestamps: vec![ts],
                decision: d.clone(),
                level: level.to_string(),
                owner_display: OwnerDisplay::default(),
                endpoint_address: None,
            });
        }
        let max_recent = if inner.config.state.max_recent_decisions > 0 { inner.config.state.max_recent_decisions as usize } else { 1024 };
        if inner.recent_records.len() > max_recent {
            while inner.recent_records.len() > max_recent {
                let oldest_id = inner.recent_records.values().min_by(|a, b| a.at.cmp(&b.at)).map(|r| r.id.clone());
                if let Some(oid) = oldest_id {
                    inner.recent_records.remove(&oid);
                    let key_to_remove = inner.recent_by_key.iter().find(|(_, v)| **v == oid).map(|(k, _)| k.clone());
                    if let Some(k) = key_to_remove { inner.recent_by_key.remove(&k); }
                } else { break; }
            }
        }
        if inner.config.history.enabled {
            self.write_history_locked(inner);
        }
    }

    fn touch_connection_locked(&self, inner: &mut Inner, remote_addr: &str, source_ip: &str, local_addr: &str) {
        *inner.reason_counts.entry("allowed".into()).or_insert(0) += 1;
        let key = format!("{}|{}", remote_addr, local_addr);
        let endpoint_id = format!("luckyweb/admin/http/:{}", self.http_port.load(std::sync::atomic::Ordering::Relaxed));
        let now = now_rfc3339();
        if let Some(c) = inner.connections.get_mut(&key) {
            c.last_activity = now;
            c.bytes_received += 256;
            c.bytes_sent += 512;
        } else {
            inner.next_conn_id += 1;
            let id = format!("tcp-{}", inner.next_conn_id);
            let local_ip = local_addr.split(':').next().unwrap_or("127.0.0.1").trim_matches(['[', ']']).to_string();
            let c = Connection {
                id,
                local_address: local_addr.to_string(),
                local_ip,
                remote_address: remote_addr.to_string(),
                direct_ip: source_ip.to_string(),
                peer_ip: source_ip.to_string(),
                protocol: "TCP".into(),
                network: "tcp".into(),
                transport: "tcp".into(),
                direction: "inbound".into(),
                module: "luckyweb".into(),
                instance: "admin".into(),
                class: "admin_session".into(),
                endpoint_id: endpoint_id.clone(),
                endpoint_module: "luckyweb".into(),
                endpoint_instance: "admin".into(),
                accepted_at: now.clone(),
                last_activity: now,
                bytes_received: 256,
                bytes_sent: 512,
            };
            inner.connections.insert(key, c);
            *inner.accepted_by_endpoint.entry(endpoint_id).or_insert(0) += 1;
        }
    }

    fn record_probe_locked(&self, inner: &mut Inner, source_ip: &str) {
        *inner.reason_counts.entry("safe_entry_probe".into()).or_insert(0) += 1;
        let d = decision_from_fields(true, "public", "luckyweb/admin/probe", source_ip, "safe_entry_probe");
        self.record_decision_locked(inner, &d, "important");
    }

    fn cleanup_expired_locked(&self, inner: &mut Inner) {
        let now = now_system();
        let mut expired = Vec::new();
        for (k, b) in inner.blocks.iter() {
            if let Some(exp) = &b.expires_at {
                if let Ok(dt) = DateTime::parse_from_rfc3339(exp) {
                    if dt.with_timezone(&Utc).timestamp() <= now.duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0) {
                        expired.push(k.clone());
                    }
                }
            }
        }
        if !expired.is_empty() {
            for k in expired { inner.blocks.remove(&k); }
            self.persist_lkcf_locked(inner);
            inner.dirty = true;
        }
    }

    fn persist_lkcf_locked(&self, inner: &mut Inner) {
        let v = config_value_with_blocks(&inner.config, &inner.blocks);
        if let Ok(bytes) = serde_json::to_vec(&v) {
            if let Ok(enc) = encode_lkcf(&bytes) {
                let path = self.data_dir.join("lucky_ingressprotection.lkcf");
                let _ = std::fs::write(&path, enc);
                let _ = std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600));
                inner.lkcf_mtime = std::fs::metadata(&path).ok().and_then(|m| m.modified().ok());
            }
        }
    }

    pub fn take_dirty(&self) -> bool {
        let mut inner = self.inner.lock();
        let d = inner.dirty;
        inner.dirty = false;
        d
    }

    fn base_value_locked(&self, inner: &Inner) -> Value {
        let mut v = config_value_with_blocks(&inner.config, &inner.blocks);
        // configValueWithBlocks already inserts blockedPrefixes when non-empty
        if let Some(o) = v.as_object_mut() {
            if inner.blocks.is_empty() { o.remove("blockedPrefixes"); }
        }
        v
    }

    pub async fn sync_base(&self) {
        let (value, canon) = {
            let inner = self.inner.lock();
            let value = self.base_value_locked(&inner);
            let canon = canonical_json(&value);
            (value, canon)
        };
        self.sync_base_value_inner(value, canon).await;
    }

    async fn sync_base_value(&self, value: Value) {
        let canon = canonical_json(&value);
        self.sync_base_value_inner(value, canon).await;
    }

    async fn sync_base_value_inner(&self, value: Value, canon: String) {
        {
            let mut inner = self.inner.lock();
            inner.last_mirror = canon;
        }
        let cfg_mgr = self.config.clone();
        let val_clone = value.clone();
        let _ = cfg_mgr.update(move |root| {
            let obj = root.as_object_mut().ok_or_else(|| anyhow::anyhow!("invalid config root"))?;
            let base = obj.entry("base").or_insert_with(|| json!({}));
            if let Some(b) = base.as_object_mut() {
                b.insert("IngressProtection".into(), val_clone);
            }
            Ok(())
        }).await;
    }

    // --------------------------- endpoint builders ---------------------------

    fn runtime_endpoints(&self, inner: &Inner) -> Vec<Value> {
        let mut active_by_endpoint: HashMap<String, i64> = HashMap::new();
        for c in inner.connections.values() {
            *active_by_endpoint.entry(c.endpoint_id.clone()).or_insert(0) += 1;
        }
        let make = |id: String, module: &str, instance: &str, network: &str, address: &str,
                    class: &str, protection_kind: &str, coverage_level: &str,
                    protocols: Option<Vec<&str>>, notes: &str,
                    active: i64, accepted: i64, owner_count: i64, persistent: bool| -> Value {
            let mut obj = Map::new();
            obj.insert("id".into(), json!(id));
            obj.insert("module".into(), json!(module));
            obj.insert("instance".into(), json!(instance));
            obj.insert("network".into(), json!(network));
            obj.insert("address".into(), json!(address));
            obj.insert("class".into(), json!(class));
            obj.insert("protectionKind".into(), json!(protection_kind));
            obj.insert("coverageLevel".into(), json!(coverage_level));
            obj.insert("earlyCloses".into(), json!({"beforeProtocol": 0, "beforeHTTPRequest": 0}));
            obj.insert("active".into(), json!(active));
            obj.insert("protocolActive".into(), json!(0));
            obj.insert("accepted".into(), json!(accepted));
            obj.insert("rejected".into(), json!(0));
            obj.insert("udpActive".into(), json!(0));
            obj.insert("udpAccepted".into(), json!(0));
            obj.insert("udpRejected".into(), json!(0));
            obj.insert("ownerCount".into(), json!(owner_count));
            obj.insert("persistent".into(), json!(persistent));
            obj.insert("retiring".into(), json!(false));
            if let Some(p) = protocols { obj.insert("protocols".into(), json!(p)); }
            if !notes.is_empty() { obj.insert("notes".into(), json!(notes)); }
            Value::Object(obj)
        };
        let http_port = self.http_port.load(std::sync::atomic::Ordering::Relaxed);
        let https_port = self.https_port.load(std::sync::atomic::Ordering::Relaxed);
        let admin_http_id = format!("luckyweb/admin/http/:{}", http_port);
        let admin_https_id = format!("luckyweb/admin/https/:{}", https_port);
        let acc = |id: &str| inner.accepted_by_endpoint.get(id).copied().unwrap_or(0);
        let act = |id: &str| active_by_endpoint.get(id).copied().unwrap_or(0);
        let mut eps: Vec<Value> = Vec::new();
        eps.push(make(admin_http_id.clone(), "luckyweb", "admin", "tcp", &format!(":{}", http_port),
            "admin_classify", "direct", "partial", Some(vec!["http"]),
            "admin transport and HTTP protocol limits; authenticated sessions are reclassified separately",
            act(&admin_http_id), acc(&admin_http_id), 1, false));
        eps.push(make(admin_https_id.clone(), "luckyweb", "admin", "tcp", &format!(":{}", https_port),
            "admin_classify", "direct", "partial", Some(vec!["https"]),
            "admin transport and HTTP protocol limits; authenticated sessions are reclassified separately",
            act(&admin_https_id), acc(&admin_https_id), 1, false));
        let work_http_active = if inner.connections.is_empty() { 0 } else { 1 };
        let mut admin_ops = make("luckyweb/admin/operations".into(), "luckyweb", "admin", "http", "admin-routes",
            "admin_classify", "logical", "full", Some(vec!["h2", "http/1.1"]),
            "bounded admission for authentication and other expensive admin operations",
            0, 0, 0, true);
        if let Some(o) = admin_ops.as_object_mut() {
            o.insert("workActive".into(), json!({"http_request": work_http_active}));
        }
        eps.push(admin_ops);
        eps.push(make("luckyweb/critical/eventcenter".into(), "eventcenter", "critical-work", "internal", "scheduler",
            "core", "logical", "partial", None, "", 0, 0, 0, true));
        eps.push(make("luckyweb/critical/messagechannels".into(), "messagechannels", "critical-work", "internal", "scheduler",
            "core", "logical", "partial", None, "", 0, 0, 0, true));
        eps.push(make("luckyweb/global/http-outbound".into(), "luckyweb", "global-http-client", "internal", "httputils",
            "core", "inherited", "partial", Some(vec!["http", "https"]),
            "default outbound TCP accounting for Lucky HTTP clients without a more specific dial hook",
            0, 0, 0, true));
        if let Some(arr) = self.manifests.get("manifests").and_then(|m| m.as_array()) {
            let mut module_names: Vec<String> = arr
                .iter()
                .filter_map(|m| m.get("module").and_then(|x| x.as_str()).map(|x| x.to_string()))
                .filter(|name| !name.is_empty() && name != "LuckyWeb" && name != "SharedMux")
                .collect();
            for name in module_names {
                let hash = &sha256_hex(name.as_bytes())[..12];
                let id = format!("luckyweb/module/{}-{}/operations", name, hash);
                eps.push(make(id, &name, "module-api", "internal", "module-api", "admin_classify", "logical", "partial",
                    Some(vec!["admin-api", "public-api"]),
                    "outer task admission for every module API; deeper module-specific hooks are reported by the coverage manifest",
                    0, 0, 0, true));
            }
        }
        eps.push(make("webterminal/operations".into(), "webterminal", "sessions", "internal", "dynamic-terminal-targets",
            "admin_session", "logical", "partial", Some(vec!["local-process", "ssh", "telnet"]),
            "active outbound TCP sockets and local terminal processes are held until the driver closes",
            0, 0, 0, true));
        eps
    }

    fn runtime_response_locked(&self, inner: &Inner) -> Value {
        let active = inner.connections.len() as i64;
        let mut class_tcp: Map<String, Value> = Map::new();
        class_tcp.insert("admin_classify".into(), json!(0));
        class_tcp.insert("admin_session".into(), json!(0));
        for c in inner.connections.values() {
            let cur = class_tcp.get(&c.class).and_then(|v| v.as_i64()).unwrap_or(0);
            class_tcp.insert(c.class.clone(), json!(cur + 1));
        }
        let work_http_active = if active > 0 { 1 } else { 0 };
        let mut work_active = Map::new();
        work_active.insert("authentication".into(), json!(0));
        work_active.insert("http_request".into(), json!(work_http_active));
        work_active.insert("parser".into(), json!(0));
        work_active.insert("storage".into(), json!(0));
        work_active.insert("task".into(), json!(0));
        work_active.insert("file".into(), json!(0));
        work_active.insert("process".into(), json!(0));
        let mut work_class = Map::new();
        work_class.insert("authentication".into(), json!({"admin_classify": 0, "admin_session": 0}));
        work_class.insert("http_request".into(), json!({"admin_classify": 0, "admin_session": work_http_active}));
        work_class.insert("parser".into(), json!({"admin_classify": 0, "admin_session": 0}));
        work_class.insert("storage".into(), json!({"admin_session": 0, "core": 0}));
        work_class.insert("task".into(), json!({"admin_session": 0, "core": 0}));
        work_class.insert("file".into(), json!({"admin_session": 0}));
        work_class.insert("process".into(), json!({"admin_session": 0}));
        let blocked: Vec<&BlockEntry> = inner.blocks.values().collect();
        let soft = unsafe {
            let mut rl: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 { rl.rlim_cur as i64 } else { 1024 }
        };
        let hard = unsafe {
            let mut rl: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 { rl.rlim_max as i64 } else { 1024 }
        };
        let open_fds = std::fs::read_dir("/proc/self/fd").map(|d| d.count()).unwrap_or(0) as i64;
        let cpus = std::thread::available_parallelism().map(|n| n.get() as i64).unwrap_or(1);
        let mut reason = Map::new();
        for (k, v) in inner.reason_counts.iter() { reason.insert(k.clone(), json!(v)); }
        json!({
            "earlyCloses": {"beforeProtocol": 0, "beforeHTTPRequest": 0},
            "mode": inner.config.mode,
            "preset": inner.config.preset,
            "totalTCPActive": active,
            "totalProtocolActive": 0,
            "totalUDPActive": 0,
            "classTCPActive": Value::Object(class_tcp),
            "classUDPActive": {},
            "workActive": Value::Object(work_active),
            "workClassActive": Value::Object(work_class),
            "identityEntries": 0,
            "identityOverflowBuckets": 0,
            "connections": Value::Null,
            "udpSessions": Value::Null,
            "endpoints": self.runtime_endpoints(inner),
            "reasonCounts": Value::Object(reason),
            "externalBlockSources": [{
                "source": "ipfilter/globalblacklist",
                "reason": "ipfilter-global-blacklist",
                "prefixes": 0,
                "updatedAt": self.started_at,
                "nextExpiry": epoch_rfc3339(),
            }],
            "platformResource": {
                "kind": "file_descriptor",
                "supported": true,
                "current": open_fds,
                "softLimit": soft,
                "hardLimit": hard,
                "publicAdmissionLimit": soft * 95 / 100,
                "lifelineAdmissionLimit": soft * 99 / 100,
                "publicEmergency": false,
                "lifelineEmergency": false,
                "sampledAt": now_rfc3339(),
            },
            "processPressure": {
                "supported": true,
                "cpuPercent": 0.0,
                "rawCPUPercent": 0.0,
                "cpuCapacityCores": cpus,
                "cpuUsageSource": "process",
                "cpuCapacitySource": "cpu_affinity",
                "gomaxprocs": cpus,
                "goroutines": 1,
                "publicEmergency": false,
                "lifelineEmergency": false,
                "publicConnectionShedding": false,
                "sampledAt": now_rfc3339(),
            },
            "incidentEventsDropped": 0,
            "recentDecisions": recent_decisions_locked(inner),
            "blockedPrefixes": blocked,
        })
    }

    fn config_response_locked(&self, inner: &Inner) -> Value {
        json!({
            "capabilities": self.capabilities,
            "config": self.base_value_locked(inner),
            "invariants": self.invariants,
            "presets": self.presets,
            "ret": 0,
            "snapshotRevision": inner.revision,
        })
    }
}

fn dir_size(dir: &std::path::Path) -> usize {
    let mut total = 0usize;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if let Ok(m) = e.metadata() { total += m.len() as usize; }
        }
    }
    total
}

fn config_value_with_blocks(cfg: &IngressConfig, blocks: &BTreeMap<String, BlockEntry>) -> Value {
    let mut v = serde_json::to_value(cfg).unwrap_or_else(|_| json!({}));
    if !blocks.is_empty() {
        if let Some(o) = v.as_object_mut() {
            let entries: Vec<&BlockEntry> = blocks.values().collect();
            o.insert("blockedPrefixes".into(), json!(entries));
        }
    }
    v
}

fn config_only_canonical_view(v: &Value) -> Value {
    let mut obj = v.clone();
    if let Some(o) = obj.as_object_mut() { o.remove("blockedPrefixes"); }
    obj
}

fn connection_json(c: &Connection) -> Value {
    json!({
        "id": c.id,
        "endpointId": c.endpoint_id,
        "endpointModule": c.endpoint_module,
        "endpointInstance": c.endpoint_instance,
        "module": c.module,
        "instance": c.instance,
        "attributionMode": "routed",
        "attributions": [{"module": "luckyweb", "instance": "admin"}],
        "class": c.class,
        "transport": c.transport,
        "direction": c.direction,
        "network": c.network,
        "localAddress": c.local_address,
        "remoteAddress": c.remote_address,
        "directIP": c.direct_ip,
        "protocol": c.protocol,
        "acceptedAt": c.accepted_at,
        "lastActivityAt": c.last_activity,
        "bytesReceived": c.bytes_received,
        "bytesSent": c.bytes_sent,
        "peerIP": c.peer_ip,
        "requestSources": {
            "items": [{
                "clientIP": c.direct_ip,
                "source": "direct",
                "identityScope": "global",
                "identityMode": "legacy",
                "attribution": {"module": "luckyweb", "instance": "admin"},
                "trustChecks": [{"ip": c.direct_ip, "scope": "global_proxy", "trusted": false}],
                "ownerDisplay": {},
            }],
            "limit": 16
        },
        "attributionDisplays": [{}],
        "ownerDisplay": {},
        "proxyTrust": {"ip": c.direct_ip, "scope": "ingress_current", "trusted": false},
    })
}

fn record_json(r: &HistoryRecord, include_timestamps: bool) -> Value {
    let mut obj = Map::new();
    obj.insert("id".into(), json!(r.id));
    obj.insert("at".into(), json!(r.at));
    obj.insert("firstAt".into(), json!(r.first_at));
    obj.insert("count".into(), json!(r.count));
    obj.insert("decision".into(), serde_json::to_value(&r.decision).unwrap_or(Value::Null));
    obj.insert("level".into(), json!(r.level));
    obj.insert("ownerDisplay".into(), json!({}));
    if include_timestamps {
        obj.insert("timestamps".into(), json!(r.timestamps));
    }
    if let Some(addr) = &r.endpoint_address {
        if !addr.is_empty() { obj.insert("endpointAddress".into(), json!(addr)); }
    }
    Value::Object(obj)
}

fn recent_decisions_locked(inner: &Inner) -> Value {
    let mut list: Vec<&HistoryRecord> = inner.recent_records.values().collect();
    list.sort_by(|a, b| if a.at == b.at { a.id.cmp(&b.id) } else { b.at.cmp(&a.at) });
    let vals: Vec<Value> = list.into_iter().map(|r| record_json(r, false)).collect();
    json!(vals)
}

// ------------------------------- HTTP dispatch -------------------------------

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/ingress-protection", any(dispatch))
        .route("/ingress-protection/{*rest}", any(dispatch))
}

fn json_resp(status: StatusCode, v: Value) -> Response {
    (status, Json(v)).into_response()
}
fn text_resp(status: StatusCode, s: &str) -> Response {
    (status, s.to_string()).into_response()
}
fn ret1(msg: &str) -> Response { json_resp(StatusCode::OK, json!({"msg": msg, "ret": 1})) }
fn ret1_code(code: &str, msg: &str) -> Response { json_resp(StatusCode::OK, json!({"code": code, "msg": msg, "ret": 1})) }
fn ret2_code(code: &str, msg: &str) -> Response { json_resp(StatusCode::OK, json!({"code": code, "msg": msg, "ret": 2})) }

fn parse_query(query: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(query.as_bytes()).into_owned().collect()
}
fn query_first(q: &[(String, String)], key: &str) -> Option<String> {
    q.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

fn status_error(code: &str, msg: &str) -> Response {
    json_resp(StatusCode::BAD_REQUEST, json!({"code": code, "msg": msg, "ret": 1}))
}

pub async fn dispatch(State(state): State<Arc<AppState>>, req: Request) -> Response {
    // Touch connection before route dispatch (mirrors restored-go middleware).
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let raw_path = uri.path();
    let path = raw_path.strip_prefix("/lucky").unwrap_or(raw_path);
    let rel_owned;
    let rel: &str = if let Some(r) = path.strip_prefix(PREFIX) {
        r
    } else if let Some(r) = path.strip_prefix("/ingress-protection") {
        r
    } else {
        rel_owned = String::new();
        &rel_owned
    };
    let remote_addr = req.extensions().get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.to_string())
        .unwrap_or_else(|| "127.0.0.1:0".to_string());
    let source_ip = req.extensions().get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let local_addr = headers.get("host").and_then(|v| v.to_str().ok()).map(|s| s.to_string())
        .unwrap_or_else(|| format!("127.0.0.1:{}", state.ingress.http_port()));
    let body = axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024).await.unwrap_or_default();
    let response = {
        let mgr = state.ingress.clone();
        let mut inner = mgr.inner.lock();
        mgr.touch_connection_locked(&mut inner, &remote_addr, &source_ip, &local_addr);
        dispatch_locked(&mgr, &mut inner, &method, rel, uri.query().unwrap_or(""), &headers, &body, &source_ip)
    };
    if state.ingress.take_dirty() {
        state.ingress.sync_base().await;
    }
    response
}

impl IngressProtectionManager {
    fn http_port(&self) -> u16 { self.http_port.load(std::sync::atomic::Ordering::Relaxed) }
}

fn dispatch_locked(mgr: &IngressProtectionManager, inner: &mut Inner, method: &Method, rel: &str, query: &str, _headers: &HeaderMap, body: &Bytes, source_ip: &str) -> Response {
    match (method.as_str(), rel) {
        ("GET", "/capabilities") => {
            return json_resp(StatusCode::OK, json!({"capabilities": mgr.capabilities, "ret": 0}));
        }
        ("GET", "/config") => {
            mgr.cleanup_expired_locked(inner);
            return json_resp(StatusCode::OK, mgr.config_response_locked(inner));
        }
        ("PUT", "/config") => {
            return handle_put_config(mgr, inner, body);
        }
        ("GET", "/runtime") => {
            mgr.cleanup_expired_locked(inner);
            return json_resp(StatusCode::OK, json!({
                "ret": 0,
                "runtime": mgr.runtime_response_locked(inner),
            }));
        }
        ("GET", "/connections") => {
            return handle_connections(mgr, inner, query);
        }
        ("GET", "/udp-sessions") => {
            let q = parse_query(query);
            let mut offset = query_first(&q, "offset").and_then(|x| x.trim().parse::<i64>().ok()).unwrap_or(0);
            let mut limit = query_first(&q, "limit").and_then(|x| x.trim().parse::<i64>().ok()).unwrap_or(50);
            if offset < 0 { offset = 0; }
            if limit <= 0 { limit = 50; }
            let mut resp = json!({
                "page": {"items": [], "limit": limit, "offset": offset, "total": 0},
                "ret": 0,
            });
            if query_first(&q, "groupBy").map(|x| x == "ip").unwrap_or(false) {
                resp["groupBy"] = json!("ip");
            }
            return json_resp(StatusCode::OK, resp);
        }
        ("GET", "/history") => {
            return handle_history(mgr, inner, query, body);
        }
        ("POST", "/history/clear") => {
            return handle_history_clear(mgr, inner, body);
        }
        ("GET", "/manifests") => {
            return json_resp(StatusCode::OK, json!({"manifests": mgr.manifests.get("manifests").cloned().unwrap_or_else(|| json!([])), "ret": 0}));
        }
        ("GET", "/blocks") => {
            mgr.cleanup_expired_locked(inner);
            let list: Vec<Value> = inner.blocks.values().map(|b| serde_json::to_value(b).unwrap_or(Value::Null)).collect();
            return json_resp(StatusCode::OK, json!({"blocks": list, "ret": 0, "snapshotRevision": inner.revision}));
        }
        ("POST", "/blocks") => {
            return handle_block_add(mgr, inner, body);
        }
        ("POST", "/blocks/unblock") => {
            return handle_block_unblock(mgr, inner, body);
        }
        ("POST", "/exemptions/preview") => {
            return handle_exemptions_preview(mgr, inner, body);
        }
        ("POST", "/endpoints/close") => {
            return handle_endpoint_close(mgr, inner, body);
        }
        ("POST", "/ip-groups/close") => {
            return handle_ip_groups_close(mgr, inner, query, body);
        }
        ("POST", path) if path.starts_with("/connections/") && path.ends_with("/close") => {
            let id = path.trim_start_matches("/connections/").trim_end_matches("/close");
            if id.is_empty() || id.contains('/') {
                return text_resp(StatusCode::NOT_FOUND, "Are you ok？\n");
            }
            let key = inner.connections.iter().find(|(_, c)| c.id == id).map(|(k, _)| k.clone());
            if let Some(k) = key {
                inner.connections.remove(&k);
                return json_resp(StatusCode::OK, json!({"ret": 0}));
            }
            return json_resp(StatusCode::NOT_FOUND, json!({"msg": "connection not found", "ret": 1}));
        }
        ("POST", path) if path.starts_with("/udp-sessions/") && path.ends_with("/close") => {
            let id = path.trim_start_matches("/udp-sessions/").trim_end_matches("/close");
            if id.is_empty() || id.contains('/') {
                mgr.record_probe_locked(inner, source_ip);
                return text_resp(StatusCode::NOT_FOUND, "Are you ok？\n");
            }
            return json_resp(StatusCode::NOT_FOUND, json!({"msg": "UDP session not found", "ret": 1}));
        }
        ("GET", path) if path.starts_with("/recent-decisions/") => {
            let id = path.trim_start_matches("/recent-decisions/");
            if id.is_empty() || id.contains('/') {
                return text_resp(StatusCode::NOT_FOUND, "Are you ok？\n");
            }
            return handle_recent_decision(inner, id);
        }
        _ => {
            mgr.record_probe_locked(inner, source_ip);
            return text_resp(StatusCode::NOT_FOUND, "Are you ok？\n");
        }
    }
}

fn handle_put_config(mgr: &IngressProtectionManager, inner: &mut Inner, body: &Bytes) -> Response {
    let raw: Value = if body.iter().all(|b| b.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(body) {
            Ok(v) => v,
            Err(_) => return ret1("invalid ingress protection request"),
        }
    };
    let obj = match raw.as_object() {
        Some(o) => o,
        None => return ret1("invalid ingress protection request"),
    };
    let cfg_raw = match obj.get("config") {
        Some(v) if !v.is_null() => v,
        _ => return ret1("ingress protection config version is required"),
    };
    let mut cfg: IngressConfig = match serde_json::from_value(cfg_raw.clone()) {
        Ok(c) => c,
        Err(_) => return ret1("invalid ingress protection request"),
    };
    if cfg.version == 0 {
        return ret1("ingress protection config version is required");
    }
    if cfg.version != 4 && cfg.version != CONFIG_VERSION {
        return ret1(&format!("unsupported ingress protection config version {}", cfg.version));
    }
    let snapshot_rev: i64 = match obj.get("snapshotRevision") {
        None | Some(Value::Null) => {
            return json_resp(StatusCode::CONFLICT, json!({
                "msg": "configuration revision is required; reload before saving",
                "ret": 1,
            }));
        }
        Some(v) => match v.as_i64() {
            Some(n) => n,
            None => return ret1("invalid ingress protection request"),
        },
    };
    let confirm = match obj.get("confirmSensitiveCIDRs") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return ret1("invalid ingress protection request"),
    };
    if snapshot_rev != inner.revision {
        return json_resp(StatusCode::CONFLICT, json!({
            "msg": "configuration changed; reload before saving",
            "ret": 1,
        }));
    }
    if let Err(e) = validate_config(&mut cfg) {
        return ret1(&e);
    }
    let sensitive = cfg.source_exempt_cidrs != inner.config.source_exempt_cidrs
        || cfg.trusted_proxy_cidrs != inner.config.trusted_proxy_cidrs;
    if sensitive && !confirm {
        return json_resp(StatusCode::OK, json!({
            "code": "sensitive_cidr_confirmation_required",
            "confirmation": "sensitive_cidrs",
            "msg": "trusted proxy or soft-exemption CIDR changes require explicit confirmation",
            "ret": 2,
        }));
    }
    cfg.source_exempt_cidrs = dedupe_keep_order(&cfg.source_exempt_cidrs);
    cfg.trusted_proxy_cidrs = dedupe_keep_order(&cfg.trusted_proxy_cidrs);
    inner.config = cfg;
    inner.revision += 1;
    mgr.persist_lkcf_locked(inner);
    if inner.config.history.enabled {
        mgr.write_history_locked(inner);
    }
    inner.dirty = true;
    json_resp(StatusCode::OK, json!({
        "config": mgr.base_value_locked(inner),
        "ret": 0,
        "snapshotRevision": inner.revision,
    }))
}

fn handle_connections(mgr: &IngressProtectionManager, inner: &Inner, query: &str) -> Response {
    let q = parse_query(query);
    let mut offset = query_first(&q, "offset").and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(0);
    let mut limit = query_first(&q, "limit").and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(50);
    if offset < 0 { offset = 0; }
    if limit <= 0 { limit = 50; }
    let module = query_first(&q, "module").unwrap_or_default();
    let class = query_first(&q, "class").unwrap_or_default();
    let direction = query_first(&q, "direction").unwrap_or_default().trim().to_ascii_lowercase();
    let transport = query_first(&q, "transport").unwrap_or_default().trim().to_ascii_lowercase();
    let address = query_first(&q, "address").unwrap_or_default().trim().to_ascii_lowercase();
    let exact_ip = query_first(&q, "exactIP").unwrap_or_default().trim().to_string();
    let group_by = query_first(&q, "groupBy").unwrap_or_default();

    let mut matched: Vec<&Connection> = Vec::new();
    for c in inner.connections.values() {
        if !module.is_empty() && c.module != module && c.endpoint_module != module { continue; }
        if !class.is_empty() && c.class != class { continue; }
        if !direction.is_empty() && direction != "inbound" && direction != "outbound" { continue; }
        if !direction.is_empty() && c.direction != direction { continue; }
        if !transport.is_empty() && c.transport != transport { continue; }
        if !address.is_empty() {
            let hay = format!("{} {} {} {} {}", c.local_address, c.remote_address, c.direct_ip, c.peer_ip, c.endpoint_id).to_ascii_lowercase();
            if !hay.contains(&address) { continue; }
        }
        if !exact_ip.is_empty() && c.direct_ip != exact_ip && c.peer_ip != exact_ip && c.local_ip != exact_ip { continue; }
        matched.push(c);
    }
    matched.sort_by(|a, b| if a.accepted_at == b.accepted_at { b.id.cmp(&a.id) } else { b.accepted_at.cmp(&a.accepted_at) });
    if group_by == "ip" {
        let mut groups: BTreeMap<(String, String), (i64, i64, i64, String)> = BTreeMap::new();
        for c in matched.iter() {
            let key = (c.direct_ip.clone(), c.direction.clone());
            let entry = groups.entry(key).or_insert((0, 0, 0, c.last_activity.clone()));
            entry.0 += 1;
            entry.1 += c.bytes_received;
            entry.2 += c.bytes_sent;
            if c.last_activity > entry.3 { entry.3 = c.last_activity.clone(); }
        }
        let total = groups.len() as i64;
        let start = offset.min(total) as usize;
        let end = (start as i64 + limit).min(total) as usize;
        let items: Vec<Value> = groups.into_iter().skip(start).take(end - start).map(|((ip, direction), (count, recv, sent, last))| {
            let sources: Vec<Value> = vec![json!({
                "clientIP": ip,
                "source": "direct",
                "identityScope": "global",
                "identityMode": "legacy",
                "attribution": {"module": "luckyweb", "instance": "admin"},
                "trustChecks": [{"ip": ip, "scope": "global_proxy", "trusted": false}],
                "ownerDisplay": {},
            })];
            json!({
                "ip": ip,
                "direction": direction,
                "count": count,
                "bytesReceived": recv,
                "bytesSent": sent,
                "lastActivityAt": last,
                "requestSources": {"items": sources, "limit": 32},
            })
        }).collect();
        return json_resp(StatusCode::OK, json!({
            "groupBy": "ip",
            "page": {"items": items, "limit": limit, "offset": offset, "total": total},
            "ret": 0,
        }));
    }
    let total = matched.len() as i64;
    let start = offset.min(total) as usize;
    let end = (start as i64 + limit).min(total) as usize;
    let items: Vec<Value> = matched.into_iter().skip(start).take(end - start)
        .map(connection_json).collect();
    json_resp(StatusCode::OK, json!({
        "page": {"items": items, "limit": limit, "offset": offset, "total": total},
        "ret": 0,
    }))
}

fn validate_time_zone(tz: &str) -> bool {
    if tz.is_empty() || tz == "UTC" || tz == "Local" { return true; }
    if tz.starts_with('/') || tz.contains("..") || tz.contains('\\') { return false; }
    let p = std::path::Path::new("/usr/share/zoneinfo").join(tz);
    if std::path::Path::new("/usr/share/zoneinfo").exists() {
        return p.is_file();
    }
    matches!(tz, "Asia/Shanghai" | "America/New_York" | "Europe/London" | "Asia/Tokyo")
}

#[derive(Clone, Debug)]
struct HistoryQuery {
    page: i64,
    level: String,
    terms: Vec<Vec<String>>,
    owner_terms: Vec<Map<String, Value>>,
    time_zone: String,
    snapshot: String,
}

fn parse_history_query(raw: &str) -> Result<HistoryQuery, Response> {
    let q = parse_query(raw);
    let mut hq = HistoryQuery {
        page: 1,
        level: "all".into(),
        terms: Vec::new(),
        owner_terms: Vec::new(),
        time_zone: String::new(),
        snapshot: String::new(),
    };
    if let Some(v) = query_first(&q, "page") {
        if !v.is_empty() {
            match v.parse::<i64>() {
                Ok(n) if n > 0 => hq.page = n,
                _ => return Err(json_resp(StatusCode::BAD_REQUEST, json!({"ret": 1}))),
            }
        }
    }
    if let Some(v) = query_first(&q, "pageSize") {
        if !v.is_empty() && v.parse::<i64>().is_err() {
            return Err(json_resp(StatusCode::BAD_REQUEST, json!({"ret": 1})));
        }
    }
    if let Some(v) = query_first(&q, "level") {
        if !v.is_empty() { hq.level = v; }
    }
    if let Some(v) = query_first(&q, "terms") {
        if !v.is_empty() {
            let trimmed = v.trim();
            if trimmed != "null" {
                match serde_json::from_str::<Vec<Vec<String>>>(trimmed) {
                    Ok(t) => hq.terms = t,
                    Err(_) => return Err(json_resp(StatusCode::BAD_REQUEST, json!({"ret": 1}))),
                }
            }
        }
    }
    if let Some(v) = query_first(&q, "ownerTerms") {
        if !v.is_empty() {
            let trimmed = v.trim();
            if trimmed != "null" {
                match serde_json::from_str::<Vec<Map<String, Value>>>(trimmed) {
                    Ok(t) => hq.owner_terms = t,
                    Err(_) => return Err(json_resp(StatusCode::BAD_REQUEST, json!({"ret": 1}))),
                }
            }
        }
    }
    if let Some(v) = query_first(&q, "timeZone") {
        if !v.is_empty() {
            if !validate_time_zone(&v) {
                return Err(json_resp(StatusCode::BAD_REQUEST, json!({"code": "history_invalid_time_zone", "ret": 1})));
            }
            hq.time_zone = v;
        }
    }
    if let Some(v) = query_first(&q, "snapshot") {
        hq.snapshot = v;
    }
    Ok(hq)
}

fn history_record_search_text(r: &HistoryRecord) -> String {
    let mut s = String::new();
    s.push_str(&r.id);
    s.push(' ');
    if let Some(a) = &r.endpoint_address { s.push_str(a); }
    s.push(' ');
    s.push_str(&canonical_json(&serde_json::to_value(&r.decision).unwrap_or(Value::Null)));
    s.push(' ');
    s.push_str(&canonical_json(&serde_json::to_value(&r.owner_display).unwrap_or(Value::Null)));
    s.to_ascii_lowercase()
}

fn history_terms_match(text: &str, terms: &[Vec<String>]) -> bool {
    for group in terms {
        if group.is_empty() { continue; }
        let mut any = false;
        for t in group {
            let needle = t.trim().to_ascii_lowercase();
            if !needle.is_empty() && text.contains(&needle) { any = true; break; }
        }
        if !any { return false; }
    }
    true
}

fn owner_value_string(v: &Value) -> String {
    match v {
        Value::Null => "<nil>".into(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "true".into() } else { "false".into() },
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

fn owner_terms_match(r: &HistoryRecord, owner_terms: &[Map<String, Value>]) -> bool {
    if owner_terms.is_empty() { return true; }
    let decision = serde_json::to_value(&r.decision).unwrap_or(Value::Null);
    let owner = serde_json::to_value(&r.owner_display).unwrap_or(Value::Null);
    let valid_keys = ["module", "instance", "endpointId", "endpointModule", "endpointInstance", "class", "direction", "sourceIP", "address", "exactIP", "owner"];
    for term in owner_terms {
        if term.is_empty() { return true; }
        let mut all_ok = true;
        for (k, want) in term.iter() {
            let want_s = owner_value_string(want).trim().to_ascii_lowercase();
            if want_s.is_empty() { continue; }
            if !valid_keys.contains(&k.as_str()) { all_ok = false; break; }
            let mut got = decision.get(k).unwrap_or(&Value::Null);
            if got.is_null() { got = owner.get(k).unwrap_or(&Value::Null); }
            if got.is_null() && k == "sourceIP" { got = decision.get("sourceIP").unwrap_or(&Value::Null); }
            let got_s = owner_value_string(got).trim().to_ascii_lowercase();
            if !got_s.contains(&want_s) { all_ok = false; break; }
        }
        if all_ok { return true; }
    }
    false
}

fn snapshot_page(status: Value, snapshot: String, records: &[Value], page: i64) -> Value {
    let page_size = HISTORY_PAGE_SIZE as i64;
    let total = records.len() as i64;
    let mut start = (page - 1) * page_size;
    if start > total { start = total; }
    if start < 0 { start = 0; }
    let end = (start + page_size).min(total);
    let page_records: Vec<Value> = if start >= total || end < start {
        Vec::new()
    } else {
        records[start as usize..end as usize].to_vec()
    };
    json!({
        "page": page,
        "pageSize": page_size,
        "records": page_records,
        "ret": 0,
        "snapshot": snapshot,
        "status": status,
        "total": total,
        "totalExact": true,
    })
}

fn build_history_snapshot(mgr: &IngressProtectionManager, inner: &mut Inner, hq: &HistoryQuery) -> (Vec<Value>, Value) {
    let status = mgr.history_status_locked(inner);
    if !inner.config.history.enabled {
        return (Vec::new(), status);
    }
    let mut recs: Vec<&HistoryRecord> = inner.history_records.values().filter(|rec| {
        if hq.level == "important" && rec.level != "important" { return false; }
        if hq.level == "general" && rec.level == "important" { return false; }
        if !hq.terms.is_empty() {
            let text = history_record_search_text(rec);
            if !history_terms_match(&text, &hq.terms) { return false; }
        }
        owner_terms_match(rec, &hq.owner_terms)
    }).collect();
    recs.sort_by(|a, b| if a.at == b.at { a.id.cmp(&b.id) } else { b.at.cmp(&a.at) });
    (recs.into_iter().map(|r| record_json(r, false)).collect(), status)
}

fn handle_history(mgr: &IngressProtectionManager, inner: &mut Inner, raw_query: &str, _body: &Bytes) -> Response {
    let hq = match parse_history_query(raw_query) {
        Ok(q) => q,
        Err(r) => return r,
    };
    if !hq.snapshot.is_empty() {
        let snap = inner.snapshot_cache.get(&hq.snapshot).cloned();
        return match snap {
            Some(s) => {
                let mut resp = snapshot_page(s.status, hq.snapshot.clone(), &s.records, hq.page);
                resp["snapshot"] = json!(hq.snapshot);
                json_resp(StatusCode::OK, resp)
            }
            None => json_resp(StatusCode::CONFLICT, json!({
                "code": "history_snapshot_expired",
                "ret": 1,
            })),
        };
    }
    let (records, status) = build_history_snapshot(mgr, inner, &hq);
    let token = random_token(26);
    let snap = Snapshot { records, status };
    inner.snapshot_cache.insert(token.clone(), snap.clone());
    if inner.snapshot_cache.len() > 16 {
        let mut removed = false;
        let keys: Vec<String> = inner.snapshot_order.iter().cloned().collect();
        for k in keys {
            if k != token {
                inner.snapshot_cache.remove(&k);
                removed = true;
                break;
            }
        }
        if !removed {
            if let Some(k) = inner.snapshot_cache.keys().find(|k| *k != &token).cloned() {
                inner.snapshot_cache.remove(&k);
            }
        }
    }
    inner.snapshot_order.push_back(token.clone());
    json_resp(StatusCode::OK, snapshot_page(snap.status, token, &snap.records, hq.page))
}

fn handle_history_clear(mgr: &IngressProtectionManager, inner: &mut Inner, body: &Bytes) -> Response {
    let mut confirm = false;
    if !body.iter().all(|b| b.is_ascii_whitespace()) {
        match serde_json::from_slice::<Value>(body) {
            Ok(Value::Object(o)) => {
                match o.get("confirm") {
                    None | Some(Value::Null) => {}
                    Some(Value::Bool(b)) => confirm = *b,
                    Some(_) => return json_resp(StatusCode::BAD_REQUEST, json!({"code": "invalid_history_clear_request", "ret": 1})),
                }
            }
            Ok(Value::Null) => {}
            Ok(_) => return json_resp(StatusCode::BAD_REQUEST, json!({"code": "invalid_history_clear_request", "ret": 1})),
            Err(_) => return json_resp(StatusCode::BAD_REQUEST, json!({"code": "invalid_history_clear_request", "ret": 1})),
        }
    }
    if !confirm {
        return json_resp(StatusCode::BAD_REQUEST, json!({"code": "history_clear_confirmation_required", "ret": 1}));
    }
    inner.history_records.clear();
    inner.recent_records.clear();
    inner.recent_by_key.clear();
    inner.recent_order.clear();
    inner.snapshot_cache.clear();
    inner.snapshot_order.clear();
    inner.history_disk_bytes = 0;
    inner.history_last_saved_at = None;
    let dir = mgr.history_dir();
    let path = dir.join("history.json");
    if inner.config.history.enabled {
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(&path, b"{\"records\":[]}");
        let _ = std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600));
        inner.history_disk_bytes = dir_size(&dir);
    } else {
        let _ = std::fs::remove_file(&path);
    }
    json_resp(StatusCode::OK, json!({"ret": 0}))
}

fn handle_recent_decision(inner: &Inner, id: &str) -> Response {
    let timestamp_limit = if inner.config.state.max_recent_decision_timestamps > 0 {
        inner.config.state.max_recent_decision_timestamps
    } else { 1024 };
    let rec = inner.recent_records.get(id).or_else(|| inner.history_records.get(id));
    match rec {
        Some(r) => json_resp(StatusCode::OK, json!({
            "record": record_json(r, true),
            "ret": 0,
            "timestampLimit": timestamp_limit,
        })),
        None => json_resp(StatusCode::OK, json!({
            "code": "recent_decision_unavailable",
            "ret": 1,
        })),
    }
}

fn handle_block_add(mgr: &IngressProtectionManager, inner: &mut Inner, body: &Bytes) -> Response {
    let raw: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(body) {
            Ok(v) => v,
            Err(_) => return ret1("invalid block request"),
        }
    };
    let obj = match raw.as_object() {
        Some(o) => o,
        None => return ret1("invalid block request"),
    };
    let prefix_raw = match obj.get("prefix").or_else(|| obj.get("ip")) {
        Some(Value::String(s)) => s.clone(),
        None | Some(Value::Null) => String::new(),
        _ => return ret1("invalid block request"),
    };
    let reason = match obj.get("reason") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => return ret1("invalid block request"),
    };
    let duration = match obj.get("durationSeconds") {
        None | Some(Value::Null) => 0i64,
        Some(v) => match v.as_i64() { Some(n) => n, None => return ret1("invalid block request") },
    };
    let close_existing = match obj.get("closeExisting") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return ret1("invalid block request"),
    };
    let confirm_wide = match obj.get("confirmWidePrefix") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return ret1("invalid block request"),
    };
    let prefix = match parse_prefix_or_addr(&prefix_raw) {
        Ok(p) => p,
        Err(_) => return ret1("invalid IP address or CIDR"),
    };
    if loopback_prefix(&prefix) {
        return json_resp(StatusCode::OK, json!({
            "code": "protected_loopback",
            "msg": "loopback and local rescue addresses cannot be blocked",
            "ret": 1,
        }));
    }
    if duration < 0 {
        return ret1("block duration cannot be negative");
    }
    if duration > 365 * 24 * 3600 {
        return ret1("block duration exceeds 365 days");
    }
    if prefix_wide(&prefix) && !confirm_wide {
        return json_resp(StatusCode::OK, json!({
            "code": "wide_prefix_confirmation_required",
            "confirmation": "wide_prefix",
            "msg": "wide prefix confirmation is required",
            "prefix": prefix,
            "ret": 2,
        }));
    }
    mgr.cleanup_expired_locked(inner);
    let prev = inner.revision;
    let mut closed = 0i64;
    if close_existing {
        if let Ok(net) = prefix.parse::<ipnet::IpNet>() {
            let keys: Vec<String> = inner.connections.iter().filter(|(_, c)| {
                c.direct_ip.parse::<IpAddr>().map(|ip| net.contains(&ip)).unwrap_or(false)
            }).map(|(k, _)| k.clone()).collect();
            closed = keys.len() as i64;
            for k in keys { inner.connections.remove(&k); }
        }
    }
    let now = now_system();
    let expires_at = if duration > 0 {
        Some(system_to_rfc3339(now + Duration::from_secs(duration as u64)))
    } else { None };
    let entry = BlockEntry {
        prefix: prefix.clone(),
        reason: if reason.trim().is_empty() { "manual".into() } else { reason.trim().to_string() },
        created_at: system_to_rfc3339(now),
        expires_at,
        persistent: true,
    };
    inner.blocks.insert(prefix.clone(), entry.clone());
    inner.revision += 1;
    mgr.persist_lkcf_locked(inner);
    inner.dirty = true;
    json_resp(StatusCode::OK, json!({
        "closed": closed,
        "entry": entry,
        "prefix": prefix,
        "previousSnapshotRevision": prev,
        "ret": 0,
        "snapshotRevision": inner.revision,
    }))
}

fn handle_block_unblock(mgr: &IngressProtectionManager, inner: &mut Inner, body: &Bytes) -> Response {
    let raw: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(body) {
            Ok(v) => v,
            Err(_) => return ret1("invalid block request"),
        }
    };
    let obj = match raw.as_object() {
        Some(o) => o,
        None => return ret1("invalid block request"),
    };
    let prefix_raw = match obj.get("prefix").or_else(|| obj.get("ip")) {
        Some(Value::String(s)) => s.clone(),
        Some(_) => return ret1("invalid block request"),
        None => String::new(),
    };
    let prefix = match parse_prefix_or_addr(&prefix_raw) {
        Ok(p) => p,
        Err(_) => return ret1("invalid IP address or CIDR"),
    };
    mgr.cleanup_expired_locked(inner);
    let prev = inner.revision;
    inner.blocks.remove(&prefix);
    inner.revision += 1;
    mgr.persist_lkcf_locked(inner);
    inner.dirty = true;
    json_resp(StatusCode::OK, json!({
        "prefix": prefix,
        "previousSnapshotRevision": prev,
        "ret": 0,
        "snapshotRevision": inner.revision,
    }))
}

fn handle_exemptions_preview(mgr: &IngressProtectionManager, _inner: &mut Inner, body: &Bytes) -> Response {
    let raw: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(body) {
            Ok(v) => v,
            Err(_) => return ret1("invalid ingress protection request"),
        }
    };
    let obj = match raw.as_object() {
        Some(o) => o,
        None => return ret1("invalid ingress protection request"),
    };
    let ip_str = match obj.get("ip") {
        Some(Value::String(s)) => s.trim().to_string(),
        None | Some(Value::Null) => String::new(),
        Some(_) => return ret1("invalid ingress protection request"),
    };
    let ip = match parse_addr(&ip_str) {
        Ok(ip) => ip,
        Err(_) => return ret1("invalid IP"),
    };
    let mut info: IngressIPInfo = match obj.get("rule") {
        None | Some(Value::Null) => IngressIPInfo::default(),
        Some(v) => match parse_ip_info_value(v) {
            Ok(i) => i,
            Err(_) => return ret1("invalid ingress protection request"),
        },
    };
    if let Err(e) = normalize_ip_info_for_validation(&mut info) {
        return ret1(&e);
    }
    let ip_info = mgr.ipdb.lookup_ip_info(&ip.to_string());
    let mut matched = false;
    let mut matched_rules: Option<Vec<usize>> = None;
    if info.enabled {
        if let Some(rules) = &info.rules {
            let mut hits = Vec::new();
            for (i, r) in rules.iter().enumerate() {
                if rule_match_text(r, &ip_info) { hits.push(i + 1); }
            }
            if !hits.is_empty() { matched = true; matched_rules = Some(hits); }
        }
    }
    json_resp(StatusCode::OK, json!({
        "ipInfo": ip_info,
        "matched": matched,
        "matchedRules": matched_rules,
        "ret": 0,
    }))
}

fn handle_endpoint_close(mgr: &IngressProtectionManager, inner: &mut Inner, body: &Bytes) -> Response {
    let mut endpoint_id = String::new();
    if !body.iter().all(|b| b.is_ascii_whitespace()) {
        match serde_json::from_slice::<Value>(body) {
            Ok(Value::Object(o)) => {
                match o.get("endpointId") {
                    None | Some(Value::Null) => {}
                    Some(Value::String(st)) => endpoint_id = st.clone(),
                    Some(_) => return ret1("invalid endpoint ID"),
                }
            }
            Ok(_) => return ret1("invalid endpoint ID"),
            Err(_) => return ret1("invalid endpoint ID"),
        }
    }
    let endpoint_id = endpoint_id.trim().to_string();
    if endpoint_id.is_empty() {
        return ret1("invalid endpoint ID");
    }
    let mut known: Vec<String> = vec![
        format!("luckyweb/admin/http/:{}", mgr.http_port.load(std::sync::atomic::Ordering::Relaxed)),
        format!("luckyweb/admin/https/:{}", mgr.https_port.load(std::sync::atomic::Ordering::Relaxed)),
        "luckyweb/admin/operations".into(),
        "luckyweb/critical/eventcenter".into(),
        "luckyweb/critical/messagechannels".into(),
        "luckyweb/global/http-outbound".into(),
        "webterminal/operations".into(),
    ];
    if let Some(arr) = mgr.manifests.get("manifests").and_then(|m| m.as_array()) {
        for m in arr {
            let name = m.get("module").and_then(|x| x.as_str()).unwrap_or("");
            if name.is_empty() || name == "LuckyWeb" || name == "SharedMux" { continue; }
            let hash = &sha256_hex(name.as_bytes())[..12];
            known.push(format!("luckyweb/module/{}-{}/operations", name, hash));
        }
    }
    if !known.contains(&endpoint_id) {
        return json_resp(StatusCode::OK, json!({"connectionClosed": 0, "ret": 0, "tcpClosed": 0, "udpClosed": 0}));
    }
    let keys: Vec<String> = inner.connections.iter().filter(|(_, c)| c.endpoint_id == endpoint_id).map(|(k, _)| k.clone()).collect();
    let tcp_closed = keys.len() as i64;
    for k in keys { inner.connections.remove(&k); }
    json_resp(StatusCode::OK, json!({
        "connectionClosed": tcp_closed,
        "ret": 0,
        "tcpClosed": tcp_closed,
        "udpClosed": 0,
    }))
}

fn handle_ip_groups_close(mgr: &IngressProtectionManager, inner: &mut Inner, query: &str, _body: &Bytes) -> Response {
    let _ = mgr;
    let q = parse_query(query);
    let exact_raw = query_first(&q, "exactIP").unwrap_or_default().trim().to_string();
    let ip = match parse_addr(&exact_raw) {
        Ok(ip) => ip,
        Err(_) => return json_resp(StatusCode::BAD_REQUEST, json!({"msg": "invalid exact IP", "ret": 1})),
    };
    let kind = query_first(&q, "kind").unwrap_or_default().trim().to_string();
    if kind != "connections" && kind != "udp_activity" {
        return json_resp(StatusCode::BAD_REQUEST, json!({"msg": "invalid connection kind", "ret": 1}));
    }
    let direction = query_first(&q, "direction").unwrap_or_default().trim().to_ascii_lowercase();
    if direction != "inbound" && direction != "outbound" {
        return json_resp(StatusCode::BAD_REQUEST, json!({"msg": "direction required", "ret": 1}));
    }
    if kind == "udp_activity" {
        return json_resp(StatusCode::OK, json!({"closed": 0, "matched": 0, "ret": 0}));
    }
    let module = query_first(&q, "module").unwrap_or_default();
    let class = query_first(&q, "class").unwrap_or_default();
    let transport = query_first(&q, "transport").unwrap_or_default().trim().to_ascii_lowercase();
    let address = query_first(&q, "address").unwrap_or_default().trim().to_ascii_lowercase();
    let keys: Vec<String> = inner.connections.iter().filter(|(_, c)| {
        let match_ip = c.direct_ip.parse::<IpAddr>().map(|x| x == ip).unwrap_or(false)
            || c.peer_ip.parse::<IpAddr>().map(|x| x == ip).unwrap_or(false)
            || c.local_ip.parse::<IpAddr>().map(|x| x == ip).unwrap_or(false);
        if !match_ip { return false; }
        if c.direction != direction { return false; }
        if !module.is_empty() && c.module != module && c.endpoint_module != module { return false; }
        if !class.is_empty() && c.class != class { return false; }
        if !transport.is_empty() && c.transport != transport { return false; }
        if !address.is_empty() {
            let hay = format!("{} {} {} {} {}", c.local_address, c.remote_address, c.direct_ip, c.peer_ip, c.endpoint_id).to_ascii_lowercase();
            if !hay.contains(&address) { return false; }
        }
        true
    }).map(|(k, _)| k.clone()).collect();
    let matched = keys.len() as i64;
    for k in keys { inner.connections.remove(&k); }
    json_resp(StatusCode::OK, json!({"closed": matched, "matched": matched, "ret": 0}))
}
