//! IPFilter manager and API (official `/api/ipfliter` parity, T13a).
//!
//! Persists policy/members/bans/collections in a goleveldb-compatible
//! `ipfilterdb/` directory and port-trap records in `porttrapdb/`, plus a
//! `lucky_ipfilter.lkcf` snapshot for compatibility with config backups.
//! Runtime support includes real rule matching used by proxy gating and real
//! TCP port-trap listeners with auto-ban and webhook notification.

use crate::ipfilter_store::{read_leveldb_dir, write_leveldb_dir};
use crate::ssl::{decode_lkcf, encode_lkcf};
use crate::util::random_key;
use axum::http::HeaderMap;
use base64::Engine;
use chrono::{DateTime, Local, SecondsFormat, Utc};
use parking_lot::Mutex;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Data model (mirrors restored-go/ipfilter.go JSON field names)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KeywordFilter {
    #[serde(rename = "Source", default)]
    pub source: String,
    #[serde(rename = "IncludeMode", default)]
    pub include_mode: String,
    #[serde(rename = "IncludeKeywords", default)]
    pub include_keywords: Option<Vec<Value>>,
    #[serde(rename = "ExcludeMode", default)]
    pub exclude_mode: String,
    #[serde(rename = "ExcludeKeywords", default)]
    pub exclude_keywords: Option<Vec<Value>>,
    #[serde(rename = "CaseSensitive", default)]
    pub case_sensitive: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SubRule {
    #[serde(rename = "AdditionalWindows", default, skip_serializing_if = "Vec::is_empty")]
    pub additional_windows: Vec<Value>,
    #[serde(rename = "Key", default)]
    pub key: String,
    #[serde(rename = "Enable", default)]
    pub enable: bool,
    #[serde(rename = "Remark", default)]
    pub remark: String,
    #[serde(rename = "Type", default)]
    pub sub_type: String,
    #[serde(rename = "LongTermValid", default)]
    pub long_term_valid: bool,
    #[serde(rename = "ValidTimestamp", default)]
    pub valid_timestamp: i64,
    #[serde(rename = "MemberSource", default, skip_serializing_if = "String::is_empty")]
    pub member_source: String,
    #[serde(rename = "CollectionKey", default, skip_serializing_if = "String::is_empty")]
    pub collection_key: String,
    #[serde(rename = "IPTextSets", default)]
    pub ip_text_sets: String,
    #[serde(rename = "InvalidIPTextEntryCount", default)]
    pub invalid_ip_text_entry_count: i64,
    #[serde(rename = "InvalidIPTextEntriesPreview", default)]
    pub invalid_ip_text_entries_preview: Option<Vec<Value>>,
    #[serde(rename = "IPDBKeyWords", default)]
    pub ipdb_keywords: String,
    #[serde(rename = "AutoDeleteOnExpiry", default)]
    pub auto_delete_on_expiry: bool,
    #[serde(rename = "IPInfoKeywordFilter", default)]
    pub ip_info_keyword_filter: KeywordFilter,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SubnetPolicy {
    #[serde(rename = "mode", default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(rename = "prefixBits", default, skip_serializing_if = "is_zero_i64")]
    pub prefix_bits: i64,
    #[serde(rename = "threshold", default, skip_serializing_if = "is_zero_i64")]
    pub threshold: i64,
    #[serde(rename = "windowSeconds", default, skip_serializing_if = "is_zero_i64")]
    pub window_seconds: i64,
    #[serde(rename = "banSeconds", default, skip_serializing_if = "is_zero_i64")]
    pub ban_seconds: i64,
    #[serde(rename = "exclusions", default, skip_serializing_if = "String::is_empty")]
    pub exclusions: String,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

impl SubnetPolicy {
    fn is_zero(&self) -> bool {
        self.mode.is_empty()
            && self.prefix_bits == 0
            && self.threshold == 0
            && self.window_seconds == 0
            && self.ban_seconds == 0
            && self.exclusions.is_empty()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SubnetPolicies {
    #[serde(rename = "ipv4", default)]
    pub ipv4: SubnetPolicy,
    #[serde(rename = "ipv6", default)]
    pub ipv6: SubnetPolicy,
}

impl SubnetPolicies {
    fn is_zero(&self) -> bool {
        self.ipv4.is_zero() && self.ipv6.is_zero()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Rule {
    #[serde(rename = "SubnetPolicies", default, skip_serializing_if = "SubnetPolicies::is_zero")]
    pub subnet_policies: SubnetPolicies,
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "Key", default)]
    pub key: String,
    #[serde(rename = "Action", default)]
    pub action: i64,
    #[serde(rename = "SubRuleList", default)]
    pub sub_rule_list: Option<Vec<SubRule>>,
    #[serde(rename = "AutoRecordTxtLimit", default)]
    pub auto_record_txt_limit: i64,
    #[serde(rename = "AutoRecordMemLimit", default)]
    pub auto_record_mem_limit: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AutoRecordConfig {
    #[serde(rename = "Enable", default)]
    pub enable: bool,
    #[serde(rename = "SafeURL", default)]
    pub safe_url: String,
    #[serde(rename = "BasicAccount", default)]
    pub basic_account: String,
    #[serde(rename = "BasicPassword", default)]
    pub basic_password: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PortTrapConfig {
    #[serde(rename = "Enable", default)]
    pub enable: bool,
    #[serde(rename = "TCPPorts", default)]
    pub tcp_ports: Option<Vec<i64>>,
    #[serde(rename = "UDPPorts", default)]
    pub udp_ports: Option<Vec<i64>>,
    #[serde(rename = "TargetRuleKey", default)]
    pub target_rule_key: String,
    #[serde(rename = "AllowRuleKeys", default)]
    pub allow_rule_keys: Option<Vec<Value>>,
    #[serde(rename = "DefaultAllowIPs", default)]
    pub default_allow_ips: Option<Vec<Value>>,
    #[serde(rename = "IPv6PrefixLen", default)]
    pub ipv6_prefix_len: i64,
    #[serde(rename = "ScriptEnable", default)]
    pub script_enable: bool,
    #[serde(rename = "Script", default)]
    pub script: String,
    #[serde(rename = "WebhookEnable", default)]
    pub webhook_enable: bool,
    #[serde(rename = "WebhookURL", default)]
    pub webhook_url: String,
    #[serde(rename = "WebhookMethod", default)]
    pub webhook_method: String,
    #[serde(rename = "WebhookHeaders", default)]
    pub webhook_headers: Option<Vec<Value>>,
    #[serde(rename = "WebhookBody", default)]
    pub webhook_body: String,
    #[serde(rename = "WebhookSuccessContent", default)]
    pub webhook_success_content: Option<Vec<Value>>,
    #[serde(rename = "WebhookDisableCallbackSuccessContentCheck", default)]
    pub webhook_disable_callback_success_content_check: bool,
    #[serde(rename = "WebhookRetryCount", default)]
    pub webhook_retry_count: i64,
    #[serde(rename = "WebhookRetryInterval", default)]
    pub webhook_retry_interval: i64,
    #[serde(rename = "WebhookProxy", default)]
    pub webhook_proxy: String,
    #[serde(rename = "WebhookProxyAddr", default)]
    pub webhook_proxy_addr: String,
    #[serde(rename = "WebhookProxyUser", default)]
    pub webhook_proxy_user: String,
    #[serde(rename = "WebhookProxyPassword", default)]
    pub webhook_proxy_password: String,
    #[serde(rename = "WebhookTimeout", default)]
    pub webhook_timeout: i64,
    #[serde(rename = "ScriptTriggerInterval", default)]
    pub script_trigger_interval: i64,
    #[serde(rename = "WebhookTriggerInterval", default)]
    pub webhook_trigger_interval: i64,
}

impl PortTrapConfig {
    pub fn default_config() -> Self {
        Self {
            enable: false,
            tcp_ports: Some(Vec::new()),
            udp_ports: Some(Vec::new()),
            target_rule_key: "globalblacklist".into(),
            allow_rule_keys: Some(vec![Value::String("whitelist".into())]),
            default_allow_ips: Some(Vec::new()),
            ipv6_prefix_len: 64,
            script_enable: false,
            script: String::new(),
            webhook_enable: false,
            webhook_url: String::new(),
            webhook_method: "POST".into(),
            webhook_headers: Some(Vec::new()),
            webhook_body: String::new(),
            webhook_success_content: Some(Vec::new()),
            webhook_disable_callback_success_content_check: false,
            webhook_retry_count: 0,
            webhook_retry_interval: 500,
            webhook_proxy: String::new(),
            webhook_proxy_addr: String::new(),
            webhook_proxy_user: String::new(),
            webhook_proxy_password: String::new(),
            webhook_timeout: 30,
            script_trigger_interval: 1000,
            webhook_trigger_interval: 1000,
        }
    }

    fn is_zero(&self) -> bool {
        !(self.enable
            || !self.tcp_ports.as_ref().map_or(true, |v| v.is_empty())
            || !self.udp_ports.as_ref().map_or(true, |v| v.is_empty())
            || !self.target_rule_key.is_empty()
            || !self.allow_rule_keys.as_ref().map_or(true, |v| v.is_empty())
            || !self.default_allow_ips.as_ref().map_or(true, |v| v.is_empty())
            || self.ipv6_prefix_len != 0
            || self.script_enable
            || !self.script.is_empty()
            || self.webhook_enable
            || !self.webhook_url.is_empty()
            || !self.webhook_method.is_empty()
            || !self.webhook_headers.as_ref().map_or(true, |v| v.is_empty())
            || !self.webhook_body.is_empty()
            || !self.webhook_success_content.as_ref().map_or(true, |v| v.is_empty())
            || self.webhook_disable_callback_success_content_check
            || self.webhook_retry_count != 0
            || self.webhook_retry_interval != 0
            || !self.webhook_proxy.is_empty()
            || !self.webhook_proxy_addr.is_empty()
            || !self.webhook_proxy_user.is_empty()
            || !self.webhook_proxy_password.is_empty()
            || self.webhook_timeout != 0
            || self.script_trigger_interval != 0
            || self.webhook_trigger_interval != 0)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ConfigFile {
    #[serde(rename = "WhiteListConfigure", default)]
    pub white_list_configure: Value,
    #[serde(rename = "BlackListConfigure", default)]
    pub black_list_configure: Value,
    #[serde(rename = "ConfVer", default)]
    pub conf_ver: i64,
    #[serde(rename = "RuleList", default)]
    pub rule_list: Vec<Rule>,
    #[serde(rename = "AutoRecordIPConfigure", default)]
    pub auto_record_ip_configure: Option<AutoRecordConfig>,
    #[serde(rename = "Security", default)]
    pub security: Value,
    #[serde(rename = "PortTrapConfigure", default)]
    pub port_trap_configure: Option<PortTrapConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyFile {
    #[serde(rename = "windowVersion", default)]
    pub window_version: i64,
    #[serde(rename = "configuration", default)]
    pub configuration: ConfigFile,
    #[serde(rename = "members", default)]
    pub members: BTreeMap<String, BTreeMap<String, String>>,
}

fn default_white_list_configure() -> Value {
    json!({"BaseConfigure":{"URL":"","ActivelifeDuration":0,"BasicAccount":"","BasicPassword":""},"WhiteList":null})
}
fn default_black_list_configure() -> Value {
    json!({"BlackList":null})
}
fn default_security_configure() -> Value {
    json!({"twoFAEnable":false,"twoFAKey":"","twoFASecret":"","serverAuthInfo":""})
}
fn default_auto_record() -> AutoRecordConfig {
    AutoRecordConfig {
        enable: false,
        safe_url: random_key(8),
        basic_account: random_key(8),
        basic_password: random_key(8),
    }
}
fn fresh_policy() -> PolicyFile {
    PolicyFile {
        window_version: 2,
        configuration: ConfigFile {
            white_list_configure: default_white_list_configure(),
            black_list_configure: default_black_list_configure(),
            conf_ver: 2,
            rule_list: vec![
                Rule {
                    subnet_policies: SubnetPolicies::default(),
                    name: "globalblacklist".into(),
                    key: "globalblacklist".into(),
                    action: 1,
                    sub_rule_list: None,
                    auto_record_txt_limit: 2048,
                    auto_record_mem_limit: 1024,
                },
                Rule {
                    subnet_policies: SubnetPolicies::default(),
                    name: "blacklist".into(),
                    key: "blacklist".into(),
                    action: 1,
                    sub_rule_list: None,
                    auto_record_txt_limit: 2048,
                    auto_record_mem_limit: 1024,
                },
                Rule {
                    subnet_policies: SubnetPolicies::default(),
                    name: "whitelist".into(),
                    key: "whitelist".into(),
                    action: 0,
                    sub_rule_list: None,
                    auto_record_txt_limit: 2048,
                    auto_record_mem_limit: 1024,
                },
            ],
            auto_record_ip_configure: Some(default_auto_record()),
            security: default_security_configure(),
            port_trap_configure: None,
        },
        members: BTreeMap::new(),
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Ban {
    #[serde(rename = "accept", default, skip_serializing_if = "is_false")]
    pub accept: bool,
    #[serde(rename = "ruleKey", default)]
    pub rule_key: String,
    #[serde(rename = "address", default)]
    pub address: String,
    #[serde(rename = "source", default)]
    pub source: String,
    #[serde(rename = "sourceName", default)]
    pub source_name: String,
    #[serde(rename = "reasonCode", default)]
    pub reason_code: String,
    #[serde(rename = "reason", default)]
    pub reason: String,
    #[serde(rename = "actor", default)]
    pub actor: String,
    #[serde(rename = "requestId", default)]
    pub request_id: String,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(rename = "firewallExpiresAt", default, skip_serializing_if = "Option::is_none")]
    pub firewall_expires_at: Option<DateTime<Utc>>,
    #[serde(rename = "origin", default)]
    pub origin: String,
    #[serde(rename = "id", default)]
    pub id: String,
    #[serde(rename = "ruleName", default)]
    pub rule_name: String,
    #[serde(rename = "createdAt", default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(rename = "updatedAt", default)]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(rename = "endedAt", default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<DateTime<Utc>>,
    #[serde(rename = "revision", default)]
    pub revision: u64,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BanRequest {
    #[serde(rename = "ruleKey", default)]
    pub rule_key: String,
    #[serde(rename = "address", default)]
    pub address: String,
    #[serde(rename = "source", default)]
    pub source: String,
    #[serde(rename = "sourceName", default)]
    pub source_name: String,
    #[serde(rename = "reasonCode", default)]
    pub reason_code: String,
    #[serde(rename = "reason", default)]
    pub reason: String,
    #[serde(rename = "actor", default)]
    pub actor: String,
    #[serde(rename = "requestId", default)]
    pub request_id: String,
    #[serde(rename = "accept", default, skip_serializing_if = "is_false")]
    pub accept: bool,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug,Default, Serialize, Deserialize)]
pub struct BanRequestRecord {
    #[serde(rename = "request", default)]
    pub request: BanRequest,
    #[serde(rename = "result", default)]
    pub result: Ban,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BanSettings {
    #[serde(rename = "automatic", default = "default_automatic")]
    pub automatic: Value,
    #[serde(rename = "historyCapacity", default)]
    pub history_capacity: i64,
    #[serde(rename = "historyDays", default)]
    pub history_days: i64,
}

fn default_automatic() -> Value {
    Value::Null
}

impl BanSettings {
    fn default_settings() -> Self {
        Self {
            automatic: Value::Null,
            history_capacity: 100000,
            history_days: 30,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Collection {
    #[serde(rename = "id", default)]
    pub id: String,
    #[serde(rename = "name", default)]
    pub name: String,
    #[serde(rename = "source", default)]
    pub source: String,
    #[serde(rename = "revision", default)]
    pub revision: u64,
    #[serde(rename = "members", default)]
    pub members: i64,
    #[serde(rename = "updated", default)]
    pub updated: Option<DateTime<Utc>>,
    #[serde(rename = "digest", default, skip_serializing_if = "String::is_empty")]
    pub digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleLog {
    #[serde(rename = "seq")]
    pub seq: String,
    #[serde(rename = "tsNs")]
    pub ts_ns: String,
    #[serde(rename = "tsMs")]
    pub ts_ms: i64,
    #[serde(rename = "time")]
    pub time: String,
    #[serde(rename = "stream")]
    pub stream: String,
    #[serde(rename = "module")]
    pub module: String,
    #[serde(rename = "level")]
    pub level: String,
    #[serde(rename = "msg")]
    pub msg: String,
    #[serde(rename = "fields")]
    pub fields: Map<String, Value>,
    #[serde(rename = "source")]
    pub source: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PortLog {
    #[serde(rename = "LogContent")]
    pub log_content: String,
    #[serde(rename = "LogTime")]
    pub log_time: String,
    #[serde(rename = "ShowTime")]
    pub show_time: bool,
    #[serde(rename = "Level")]
    pub level: String,
    #[serde(skip)]
    pub raw_time: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PortBlocked {
    #[serde(rename = "ip", default)]
    pub ip: String,
    #[serde(rename = "port", default)]
    pub port: i64,
    #[serde(rename = "protocol", default)]
    pub protocol: String,
    #[serde(rename = "firstSeen", default)]
    pub first_seen: i64,
    #[serde(rename = "lastSeen", default)]
    pub last_seen: i64,
    #[serde(rename = "count", default)]
    pub count: i64,
    #[serde(rename = "ruleKey", default, skip_serializing_if = "String::is_empty")]
    pub rule_key: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PortStats {
    #[serde(rename = "running", default)]
    pub running: bool,
    #[serde(rename = "tcpListenerCount", default)]
    pub tcp_listener_count: i64,
    #[serde(rename = "udpListenerCount", default)]
    pub udp_listener_count: i64,
    #[serde(rename = "totalCaptureCount", default)]
    pub total_capture_count: i64,
    #[serde(rename = "uniqueIPCount", default)]
    pub unique_ip_count: i64,
}

// ---------------------------------------------------------------------------
// IP parsing / matching
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParsedEntry {
    Exact(IpAddr),
    Cidr { network: IpAddr, bits: u8 },
    Range { start: IpAddr, end: IpAddr },
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v => v,
    }
}

pub fn parse_ip_addr(s: &str) -> Result<IpAddr, String> {
    let t = s.trim();
    let ip = IpAddr::from_str(t).map_err(|_| format!("ParseAddr(\"{s}\"): unable to parse IP"))?;
    Ok(unmap_ip(ip))
}

fn parse_prefix(s: &str) -> Result<(IpAddr, u8), String> {
    let t = s.trim();
    let (addr_s, bits_s) = t
        .split_once('/')
        .ok_or_else(|| format!("ParsePrefix(\"{s}\"): unable to parse IP"))?;
    let ip = IpAddr::from_str(addr_s).map_err(|_| format!("ParsePrefix(\"{s}\"): unable to parse IP"))?;
    let mut bits: u8 = bits_s
        .parse()
        .map_err(|_| format!("ParsePrefix(\"{s}\"): unable to parse IP"))?;
    match ip {
        IpAddr::V4(v4) => {
            if bits > 32 {
                return Err(format!("ParsePrefix(\"{s}\"): unable to parse IP"));
            }
            let val = u32::from(v4);
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits as u32) };
            Ok((IpAddr::V4(Ipv4Addr::from(val & mask)), bits))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                if bits < 96 {
                    bits = 0;
                } else {
                    bits -= 96;
                }
                if bits > 32 {
                    return Err(format!("ParsePrefix(\"{s}\"): unable to parse IP"));
                }
                let val = u32::from(v4);
                let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits as u32) };
                return Ok((IpAddr::V4(Ipv4Addr::from(val & mask)), bits));
            }
            if bits > 128 {
                return Err(format!("ParsePrefix(\"{s}\"): unable to parse IP"));
            }
            let val = u128::from(v6);
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits as u32) };
            Ok((IpAddr::V6(Ipv6Addr::from(val & mask)), bits))
        }
    }
}

pub fn parse_ip_entry(s: &str) -> Result<ParsedEntry, String> {
    let t = s.trim();
    if t.contains('/') {
        let (network, bits) = parse_prefix(t)?;
        return Ok(ParsedEntry::Cidr { network, bits });
    }
    if t.contains('-') {
        if let Some((a, b)) = t.split_once('-') {
            let start = parse_ip_addr(a.trim())?;
            let end = parse_ip_addr(b.trim())?;
            match (start, end) {
                (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                    if ip_cmp(start, end) <= 0 {
                        return Ok(ParsedEntry::Range { start, end });
                    }
                    return Err(format!("ParseAddr(\"{s}\"): unable to parse IP"));
                }
                _ => return Err(format!("ParseAddr(\"{s}\"): unable to parse IP")),
            }
        }
    }
    Ok(ParsedEntry::Exact(parse_ip_addr(t)?))
}

fn ip_cmp(a: IpAddr, b: IpAddr) -> i32 {
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => u32::from(x).cmp(&u32::from(y)) as i32,
        (IpAddr::V6(x), IpAddr::V6(y)) => x.cmp(&y) as i32,
        _ => {
            // compare as 128-bit for ordering (v4 mapped already)
            let x = match a {
                IpAddr::V4(v) => u32::from(v) as u128,
                IpAddr::V6(v) => u128::from(v),
            };
            let y = match b {
                IpAddr::V4(v) => u32::from(v) as u128,
                IpAddr::V6(v) => u128::from(v),
            };
            x.cmp(&y) as i32
        }
    }
}

impl ParsedEntry {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = unmap_ip(ip);
        match self {
            ParsedEntry::Exact(a) => *a == ip,
            ParsedEntry::Cidr { network, bits } => match (*network, ip) {
                (IpAddr::V4(net), IpAddr::V4(x)) => {
                    let mask = if *bits == 0 { 0 } else { u32::MAX << (32 - *bits as u32) };
                    (u32::from(net) & mask) == (u32::from(x) & mask)
                }
                (IpAddr::V6(net), IpAddr::V6(x)) => {
                    let mask = if *bits == 0 { 0 } else { u128::MAX << (128 - *bits as u32) };
                    (u128::from(net) & mask) == (u128::from(x) & mask)
                }
                _ => false,
            },
            ParsedEntry::Range { start, end } => {
                let unp = unmap_ip(ip);
                match (*start, *end, unp) {
                    (IpAddr::V4(a), IpAddr::V4(b), IpAddr::V4(x)) => {
                        let x = u32::from(x);
                        u32::from(a) <= x && x <= u32::from(b)
                    }
                    (IpAddr::V6(a), IpAddr::V6(b), IpAddr::V6(x)) => {
                        let x = u128::from(x);
                        u128::from(a) <= x && x <= u128::from(b)
                    }
                    _ => false,
                }
            }
        }
    }

    fn is_exact(&self) -> bool {
        matches!(self, ParsedEntry::Exact(_))
    }
}

fn normalize_ip_or_cidr(s: &str) -> Result<String, String> {
    let raw = s.trim();
    if raw.contains('/') {
        let (net, bits) = parse_prefix(raw)?;
        match net {
            IpAddr::V4(a) => Ok(format!("{a}/{bits}")),
            IpAddr::V6(a) => Ok(format!("{a}/{bits}")),
        }
    } else {
        Ok(parse_ip_addr(raw)?.to_string())
    }
}

#[derive(Clone, Debug)]
pub struct EffectiveRule {
    pub key: String,
    pub name: String,
    pub action: i64,
    pub enabled: bool,
    pub subs: Vec<SubRule>,
}

// ---------------------------------------------------------------------------
// Inner manager state and runtime listeners
// ---------------------------------------------------------------------------

pub struct Inner {
    pub policy: PolicyFile,
    pub stored_port_cfg: PortTrapConfig,
    pub port_config: PortTrapConfig,
    pub port_cfg_dirty: bool,
    pub tcp_listener_count: usize,
    pub collections: BTreeMap<String, Collection>,
    pub bans: Vec<Ban>,
    pub ban_requests: HashMap<String, BanRequestRecord>,
    pub ban_settings: BanSettings,
    pub kv_unknown: BTreeMap<String, Vec<u8>>,
    pub max_seq: u64,
    pub port_kv_unknown: BTreeMap<String, Vec<u8>>,
    pub port_max_seq: u64,
    pub logs: HashMap<String, Vec<RuleLog>>,
    pub ban_memory_only: HashSet<String>,
    pub request_memory_only: HashSet<String>,
    pub log_seq: i64,
    pub port_logs: Vec<PortLog>,
    pub blocked_ips: BTreeMap<String, PortBlocked>,
    pub port_stats: PortStats,
    pub manager: Option<Weak<IpFilterManager>>,
}

pub struct ListenerHandle {
    pub port: i64,
    pub stop: Arc<AtomicBool>,
    pub join: Option<std::thread::JoinHandle<()>>,
}

pub struct IpFilterManager {
    pub data_dir: PathBuf,
    pub db_dir: PathBuf,
    pub port_dir: PathBuf,
    pub lkcf_path: PathBuf,
    pub inner: Arc<Mutex<Inner>>,
    pub last_lkcf_hash: Mutex<String>,
    pub listeners: Mutex<Vec<ListenerHandle>>,
    pub lifecycle: Mutex<()>,
    pub runtime: Mutex<Option<tokio::runtime::Handle>>,
    pub webhook_client: reqwest::Client,
}

impl IpFilterManager {
    pub fn new(data_dir: PathBuf) -> Arc<Self> {
        let mgr = Arc::new(Self {
            db_dir: data_dir.join("ipfilterdb"),
            port_dir: data_dir.join("porttrapdb"),
            lkcf_path: data_dir.join("lucky_ipfilter.lkcf"),
            data_dir,
            inner: Arc::new(Mutex::new(Inner {
                policy: fresh_policy(),
                stored_port_cfg: PortTrapConfig::default(),
                port_config: PortTrapConfig::default_config(),
                port_cfg_dirty: false,
                tcp_listener_count: 0,
                collections: BTreeMap::new(),
                bans: Vec::new(),
                ban_requests: HashMap::new(),
                ban_settings: BanSettings::default_settings(),
                kv_unknown: BTreeMap::new(),
                max_seq: 0,
                port_kv_unknown: BTreeMap::new(),
                port_max_seq: 0,
                logs: HashMap::new(),
                ban_memory_only: HashSet::new(),
                request_memory_only: HashSet::new(),
                log_seq: 0,
                port_logs: Vec::new(),
                blocked_ips: BTreeMap::new(),
                port_stats: PortStats::default(),
                manager: None,
            })),
            last_lkcf_hash: Mutex::new(String::new()),
            listeners: Mutex::new(Vec::new()),
            lifecycle: Mutex::new(()),
            runtime: Mutex::new(None),
            webhook_client: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
        });
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            *mgr.runtime.lock() = Some(handle);
        }
        mgr.inner.lock().manager = Some(Arc::downgrade(&mgr));
        mgr.load();
        mgr
    }

    pub fn set_runtime(&self, handle: tokio::runtime::Handle) {
        *self.runtime.lock() = Some(handle);
    }

    fn load(&self) {
        let mut inner = self.inner.lock();
        let (kv, max_seq) = read_leveldb_dir(&self.db_dir);
        inner.max_seq = max_seq;
        inner.kv_unknown.clear();
        let managed = |k: &str| {
            k == "policy/configuration/v1"
                || k == "member/migrated/v1"
                || k == "ban/settings"
                || k.starts_with("policy/complete/v1/")
                || k.starts_with("policy/members/v1/")
                || k.starts_with("member/by-rule/")
                || k.starts_with("ban/request/")
                || k.starts_with("collection/meta/")
        };
        for (k, v) in &kv {
            if !managed(k) {
                inner.kv_unknown.insert(k.clone(), v.clone());
            }
        }
        let mut fresh = false;
        if let Some(raw) = kv.get("policy/configuration/v1").filter(|v| !v.is_empty()) {
            let plain = decode_policy_bytes(raw);
            match serde_json::from_slice::<PolicyFile>(&plain) {
                Ok(mut p) if !p.configuration.rule_list.is_empty() => {
                    normalize_loaded_policy(&mut p);
                    inner.policy = p;
                }
                _ => {
                    fresh = true;
                }
            }
        } else if self.lkcf_path.exists() {
            // LKCF v2 backup/fallback when the LevelDB directory is absent.
            if let Ok(raw) = std::fs::read(&self.lkcf_path) {
                if let Ok(plain) = decode_lkcf(&raw) {
                    if let Ok(mut p) = serde_json::from_slice::<PolicyFile>(&plain) {
                        if !p.configuration.rule_list.is_empty() {
                            normalize_loaded_policy(&mut p);
                            p.members.clear();
                            inner.policy = p;
                        } else {
                            fresh = true;
                        }
                    } else {
                        fresh = true;
                    }
                } else {
                    fresh = true;
                }
            } else {
                fresh = true;
            }
        } else {
            fresh = true;
        }
        if fresh {
            inner.policy = fresh_policy();
        }
        normalize_loaded_policy(&mut inner.policy);
        if let Some(arc) = inner.policy.configuration.auto_record_ip_configure.as_mut() {
            if arc.safe_url.is_empty() {
                arc.safe_url = random_key(8);
            }
            if arc.basic_account.is_empty() {
                arc.basic_account = random_key(8);
            }
            if arc.basic_password.is_empty() {
                arc.basic_password = random_key(8);
            }
        }
        let stored = inner.policy.configuration.port_trap_configure.clone().unwrap_or_default();
        inner.stored_port_cfg = stored.clone();
        if stored.is_zero() {
            inner.port_config = PortTrapConfig::default_config();
        } else {
            inner.port_config = stored;
        }
        inner.port_cfg_dirty = false;

        // Restore externalized text members.
        let members_map = inner.policy.members.clone();
        for (rule_key, subs) in &members_map {
            let Some(rule_idx) = inner.policy.configuration.rule_list.iter().position(|r| r.key == *rule_key) else {
                continue;
            };
            for (sub_key, digest) in subs {
                let text = {
                    let prefix = format!("policy/members/v1/{digest}/");
                    let mut keys: Vec<&String> = kv.keys().filter(|k| k.starts_with(&prefix)).collect();
                    keys.sort();
                    keys.iter()
                        .filter_map(|k| kv.get(*k))
                        .map(|v| String::from_utf8_lossy(v).to_string())
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                let sub = inner.policy.configuration.rule_list[rule_idx]
                    .sub_rule_list
                    .as_mut()
                    .and_then(|list| list.iter_mut().find(|s| s.key == *sub_key));
                if let Some(sub) = sub {
                    sub.ip_text_sets = text;
                }
            }
        }

        // Bans / requests / collections.
        for (k, v) in &kv {
            if k.starts_with("member/by-rule/") {
                if let Ok(b) = serde_json::from_slice::<Ban>(v) {
                    if !b.id.is_empty() {
                        inner.bans.push(b);
                    }
                }
            } else if k.starts_with("ban/request/") {
                let rec = serde_json::from_slice::<BanRequestRecord>(v).unwrap_or_default();
                inner.ban_requests.insert(k.clone(), rec);
            } else if k.starts_with("collection/meta/") {
                if let Ok(c) = serde_json::from_slice::<Collection>(v) {
                    if !c.id.is_empty() {
                        inner.collections.insert(c.id.clone(), c);
                    }
                }
            }
        }
        inner.bans.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        if let Some(raw) = kv.get("ban/settings").filter(|v| !v.is_empty()) {
            if let Ok(mut s) = serde_json::from_slice::<BanSettings>(raw) {
                if s.history_capacity == 0 {
                    s.history_capacity = 100000;
                }
                if s.history_days == 0 {
                    s.history_days = 30;
                }
                inner.ban_settings = s;
            } else {
                inner.ban_settings = BanSettings::default_settings();
            }
        } else {
            inner.ban_settings = BanSettings::default_settings();
        }

        // Port trap database.
        let _ = std::fs::create_dir_all(&self.port_dir);
        let (pkv, pmax) = read_leveldb_dir(&self.port_dir);
        inner.port_max_seq = pmax;
        inner.port_kv_unknown.clear();
        for (k, v) in pkv {
            if let Some(ip) = k.strip_prefix("\x1eblocked_ips\x1c") {
                if let Ok(b) = serde_json::from_slice::<PortBlocked>(&v) {
                    if !b.ip.is_empty() {
                        inner.blocked_ips.insert(ip.to_string(), b);
                    }
                }
            } else if k == "\x1estats\x1ctotal_capture_count" {
                if let Ok(n) = String::from_utf8_lossy(&v).trim().parse::<i64>() {
                    inner.port_stats.total_capture_count = n;
                }
            } else {
                inner.port_kv_unknown.insert(k, v);
            }
        }

        let enable = inner.port_config.enable;
        let tcp_ports = inner.port_config.tcp_ports.clone().unwrap_or_default();
        let port_dir = self.port_dir.clone();
        let inner_arc = self.inner.clone();
        inner.tcp_listener_count = 0;
        drop(inner);

        if enable {
            let handles = bind_port_trap_listeners(&tcp_ports, &inner_arc, &port_dir, &self.runtime, &self.webhook_client);
            let count = handles.len();
            *self.listeners.lock() = handles;
            let mut inner = self.inner.lock();
            inner.tcp_listener_count = count;
        }
        let mut inner = self.inner.lock();
        recompute_port_stats_locked(&mut inner);
        append_port_log_locked(&mut inner, &format!("Database opened at {}", self.port_dir.display()), "info");
        if enable {
            append_port_log_locked(
                &mut inner,
                &format!("Starting with {} TCP ports (UDP support disabled)", tcp_ports.len()),
                "info",
            );
            for p in &tcp_ports {
                append_port_log_locked(&mut inner, &format!("Listening on TCP port {p}"), "info");
            }
        } else {
            append_port_log_locked(&mut inner, "Not starting, disabled by configuration", "info");
        }
        let need_save = fresh || !kv.contains_key("member/migrated/v1");
        drop(inner);
        if need_save {
            let mut inner = self.inner.lock();
            self.save_locked(&mut inner);
        }
    }

    pub fn save_locked(&self, inner: &mut Inner) {
        // Externalize txt member sets, exactly like restored-go.
        let mut stored_rules: Vec<Rule> = Vec::with_capacity(inner.policy.configuration.rule_list.len());
        let mut members: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut complete: BTreeSet<String> = BTreeSet::new();
        let mut member_records: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for r in &inner.policy.configuration.rule_list {
            let mut cp = r.clone();
            if let Some(subs) = cp.sub_rule_list.as_mut() {
                for sub in subs.iter_mut() {
                    if sub.sub_type == "txt" && !sub.ip_text_sets.is_empty() {
                        let digest = sha256_hex(sub.ip_text_sets.as_bytes());
                        members.entry(cp.key.clone()).or_default().insert(sub.key.clone(), digest.clone());
                        let live_text = r
                            .sub_rule_list
                            .as_ref()
                            .and_then(|list| list.iter().find(|s| s.key == sub.key))
                            .map(|s| s.ip_text_sets.clone())
                            .unwrap_or_default();
                        sub.ip_text_sets.clear();
                        if complete.insert(digest.clone()) {
                            let parts = split_member_lines(&live_text);
                            for (i, part) in parts.iter().enumerate() {
                                let key = format!("policy/members/v1/{digest}/{i:016x}");
                                member_records.insert(key, part.as_bytes().to_vec());
                            }
                        }
                    }
                }
            }
            stored_rules.push(cp);
        }
        let mut pol = inner.policy.clone();
        pol.window_version = 2;
        pol.configuration.rule_list = stored_rules;
        pol.configuration.port_trap_configure = if inner.stored_port_cfg.is_zero() {
            None
        } else {
            Some(inner.stored_port_cfg.clone())
        };
        pol.members = members;
        if let Ok(plain) = serde_json::to_vec(&pol) {
            if let Ok(enc) = encode_lkcf(&plain) {
                let mut kv = inner.kv_unknown.clone();
                kv.insert("policy/configuration/v1".into(), enc);
                kv.insert("member/migrated/v1".into(), b"1".to_vec());
                for d in &complete {
                    kv.insert(format!("policy/complete/v1/{d}"), vec![1]);
                }
                for (k, v) in &member_records {
                    kv.insert(k.clone(), v.clone());
                }
                for b in &inner.bans {
                    if b.id.is_empty() || b.ended_at.is_some() || inner.ban_memory_only.contains(&b.id) {
                        continue;
                    }
                    if let Ok(val) = serde_json::to_vec(b) {
                        let key = format!("member/by-rule/{}/address/{}", sha256_hex(b.rule_key.as_bytes()), b.id);
                        kv.insert(key, val);
                    }
                }
                for (k, rec) in &inner.ban_requests {
                    if inner.request_memory_only.contains(k) {
                        continue;
                    }
                    if let Ok(val) = serde_json::to_vec(rec) {
                        kv.insert(k.clone(), val);
                    }
                }
                if let Ok(val) = serde_json::to_vec(&inner.ban_settings) {
                    kv.insert("ban/settings".into(), val);
                }
                for (id, c) in &inner.collections {
                    if let Ok(val) = serde_json::to_vec(c) {
                        kv.insert(format!("collection/meta/{id}"), val);
                    }
                }
                if let Ok(new_seq) = write_leveldb_dir(&self.db_dir, &kv, inner.max_seq) {
                    inner.max_seq = new_seq;
                }
            }
        }
        // Compatibility snapshot (LKCF v2) alongside the LevelDB policy. This
        // snapshot keeps the live subrule texts inline so it is a complete
        // hot-reload/backup source (members map empty).
        {
            let mut lkcf_pol = inner.policy.clone();
            lkcf_pol.window_version = 2;
            lkcf_pol.configuration.port_trap_configure = if inner.stored_port_cfg.is_zero() {
                None
            } else {
                Some(inner.stored_port_cfg.clone())
            };
            lkcf_pol.members = BTreeMap::new();
            if let Ok(plain_full) = serde_json::to_vec(&lkcf_pol) {
                if let Ok(sealed) = encode_lkcf(&plain_full) {
                    let _ = std::fs::create_dir_all(&self.data_dir);
                    let tmp = self.lkcf_path.with_extension(format!("tmp.{}", std::process::id()));
                    if std::fs::write(&tmp, &sealed).is_ok() {
                        let _ = std::fs::rename(&tmp, &self.lkcf_path);
                        *self.last_lkcf_hash.lock() = sha256_hex(&sealed);
                    }
                }
            }
        }
        self.save_port_trap_locked(inner);
    }

    /// Reload policy from an externally modified lucky_ipfilter.lkcf.
    /// Returns true when the file differed from our last write and was applied.
    pub fn reload_from_lkcf(&self) -> bool {
        let Ok(raw) = std::fs::read(&self.lkcf_path) else { return false };
        let hash = sha256_hex(&raw);
        if *self.last_lkcf_hash.lock() == hash {
            return false;
        }
        let Ok(plain) = decode_lkcf(&raw) else { return false };
        let Ok(mut p) = serde_json::from_slice::<PolicyFile>(&plain) else { return false };
        if p.configuration.rule_list.is_empty() {
            return false;
        }
        normalize_loaded_policy(&mut p);
        p.members.clear();
        let stored = p.configuration.port_trap_configure.clone().unwrap_or_default();
        let effective = if stored.is_zero() {
            PortTrapConfig::default_config()
        } else {
            stored.clone()
        };
        let old_effective_json;
        let port_changed;
        {
            let mut inner = self.inner.lock();
            old_effective_json = serde_json::to_string(&inner.port_config).unwrap_or_default();
            let new_json = serde_json::to_string(&effective).unwrap_or_default();
            port_changed = old_effective_json != new_json;
            inner.policy = p;
            inner.stored_port_cfg = stored;
        }
        if port_changed {
            self.apply_port_trap_config(&effective);
        } else {
            let mut inner = self.inner.lock();
            self.save_locked(&mut inner);
        }
        true
    }

    pub fn save_port_trap_locked(&self, inner: &mut Inner) {
        let mut kv = inner.port_kv_unknown.clone();
        for (ip, b) in &inner.blocked_ips {
            if let Ok(val) = serde_json::to_vec(b) {
                kv.insert(format!("\x1eblocked_ips\x1c{ip}"), val);
            }
        }
        kv.insert(
            "\x1estats\x1ctotal_capture_count".into(),
            inner.port_stats.total_capture_count.to_string().into_bytes(),
        );
        if let Ok(new_seq) = write_leveldb_dir(&self.port_dir, &kv, inner.port_max_seq) {
            inner.port_max_seq = new_seq;
        }
    }

    pub fn append_rule_log_locked(
        &self,
        inner: &mut Inner,
        rule_key: &str,
        msg: &str,
        fields: Map<String, Value>,
    ) {
        inner.log_seq += 1;
        let seq = inner.log_seq;
        let now = Utc::now();
        let ts_ns = now.timestamp_nanos_opt().unwrap_or(0);
        let entry = RuleLog {
            seq: seq.to_string(),
            ts_ns: ts_ns.to_string(),
            ts_ms: now.timestamp_millis(),
            time: fmt_rfc3339(&now),
            stream: format!("ipfilter_rule_{}", sha256_hex(rule_key.as_bytes())),
            module: "ipfilter".into(),
            level: "info".into(),
            msg: msg.into(),
            fields,
            source: "memory".into(),
        };
        inner.logs.entry(rule_key.to_string()).or_default().push(entry);
    }

    // -----------------------------------------------------------------------
    // Matching / gating helpers (used by API and proxies)
    // -----------------------------------------------------------------------

    pub fn rule_matches_ip_locked(&self, inner: &Inner, rule_key: &str, ip: IpAddr) -> bool {
        let ip = unmap_ip(ip);
        let Some(rule) = inner.policy.configuration.rule_list.iter().find(|r| r.key == rule_key) else {
            return false;
        };
        let Some(subs) = rule.sub_rule_list.as_ref() else {
            return false;
        };
        for sub in subs {
            if !sub.enable || !sub_rule_valid(sub) {
                continue;
            }
            if rule_sub_matches_locked(inner, sub, ip).0 {
                return true;
            }
        }
        false
    }

    /// Check whether `ip` is gated by the configured IPFilter rule.
    /// Returns a block reason string when the request must be denied.
    pub fn check_request(&self, rule_name: &str, ip_str: &str) -> Option<String> {
        let ip = parse_ip_str_simple(ip_str)?;
        let inner = self.inner.lock();
        let now = Utc::now();
        let ban_matches = |rule_key: &str, accept: bool| -> bool {
            inner.bans.iter().any(|b| {
                b.rule_key == rule_key
                    && b.accept == accept
                    && ban_active(b, now)
                    && ban_matches_ip(b, ip)
            })
        };
        // globalblacklist is always enforced, matching the existing runtime.
        if self.rule_matches_ip_locked(&inner, "globalblacklist", ip)
            || ban_matches("globalblacklist", false)
        {
            return Some("globalblacklist".into());
        }
        if rule_name.is_empty() || rule_name == "disable" {
            return None;
        }
        let rule = inner
            .policy
            .configuration
            .rule_list
            .iter()
            .find(|r| r.key == rule_name || r.name == rule_name)?;
        let sub_matched = self.rule_matches_ip_locked(&inner, &rule.key, ip);
        if rule.action == 1 {
            if sub_matched || ban_matches(&rule.key, false) {
                return Some(format!("ip filter rule {}", rule_name));
            }
        } else if rule.action == 0 {
            let allowed = sub_matched || ban_matches(&rule.key, true);
            if !allowed {
                return Some(format!("not in whitelist {}", rule_name));
            }
        }
        None
    }

    pub fn effective_rules(&self) -> Vec<EffectiveRule> {
        let inner = self.inner.lock();
        inner
            .policy
            .configuration
            .rule_list
            .iter()
            .map(|r| EffectiveRule {
                key: r.key.clone(),
                name: r.name.clone(),
                action: r.action,
                enabled: true,
                subs: r.sub_rule_list.clone().unwrap_or_default(),
            })
            .collect()
    }
}

impl IpFilterManager {
    fn apply_port_trap_config(&self, cfg: &PortTrapConfig) {
        let _guard = self.lifecycle.lock();
        let inner_arc = self.inner.clone();
        let (was_enabled, old_port_count) = {
            let inner = self.inner.lock();
            (inner.port_config.enable, inner.port_config.tcp_ports.as_ref().map_or(0, |v| v.len()))
        };
        // Stop existing listeners first (outside inner lock so threads can exit).
        self.stop_listeners();
        let effective = if cfg.is_zero() {
            PortTrapConfig::default_config()
        } else {
            cfg.clone()
        };
        let mut bound = Vec::new();
        {
            let mut inner = self.inner.lock();
            if was_enabled {
                append_port_log_locked(&mut inner, "Stopping...", "info");
                append_port_log_locked(&mut inner, "Stop signal sent", "info");
                append_port_log_locked(&mut inner, &format!("TCP listeners closed: {old_port_count}"), "info");
                append_port_log_locked(&mut inner, "UDP listeners closed: 0", "info");
                append_port_log_locked(&mut inner, "Stopped", "info");
            } else {
                append_port_log_locked(&mut inner, "Not stopping, already stopped", "info");
            }
            inner.stored_port_cfg = effective.clone();
            inner.port_config = effective.clone();
            inner.port_cfg_dirty = false;
            inner.tcp_listener_count = 0;
            if effective.enable {
                append_port_log_locked(
                    &mut inner,
                    &format!(
                        "Starting with {} TCP ports (UDP support disabled)",
                        effective.tcp_ports.as_ref().map_or(0, |v| v.len())
                    ),
                    "info",
                );
            }
            recompute_port_stats_locked(&mut inner);
        }
        // Bind after stop; capture threads are started on the manager runtime.
        let tcp_ports = effective.tcp_ports.clone().unwrap_or_default();
        if effective.enable {
            bound = bind_port_trap_listeners(
                &tcp_ports,
                &inner_arc,
                &self.port_dir,
                &self.runtime,
                &self.webhook_client,
            );
            let mut inner = self.inner.lock();
            inner.tcp_listener_count = bound.len();
            for p in &tcp_ports {
                if bound.iter().any(|h| h.port == *p) {
                    append_port_log_locked(&mut inner, &format!("Listening on TCP port {p}"), "info");
                }
            }
            recompute_port_stats_locked(&mut inner);
            self.save_locked(&mut inner);
        } else {
            let mut inner = self.inner.lock();
            recompute_port_stats_locked(&mut inner);
            self.save_locked(&mut inner);
        }
        *self.listeners.lock() = bound;
    }

    fn stop_listeners(&self) {
        let old = {
            let mut l = self.listeners.lock();
            std::mem::take(&mut *l)
        };
        for mut h in old {
            h.stop.store(true, Ordering::Relaxed);
            if let Some(join) = h.join.take() {
                let _ = join.join();
            }
        }
    }

}

fn normalize_loaded_policy(p: &mut PolicyFile) {
    if p.window_version == 0 {
        p.window_version = 2;
    }
    if p.configuration.conf_ver == 0 {
        p.configuration.conf_ver = 2;
    }
    if p.configuration.white_list_configure.is_null() {
        p.configuration.white_list_configure = default_white_list_configure();
    }
    if p.configuration.black_list_configure.is_null() {
        p.configuration.black_list_configure = default_black_list_configure();
    }
    if p.configuration.security.is_null() {
        p.configuration.security = default_security_configure();
    }
    if p.configuration.auto_record_ip_configure.is_none() {
        p.configuration.auto_record_ip_configure = Some(default_auto_record());
    }
}

fn decode_policy_bytes(raw: &[u8]) -> Vec<u8> {
    if raw.len() >= 4 && &raw[..4] == b"LKCF" {
        if let Ok(dec) = decode_lkcf(raw) {
            return dec;
        }
    }
    raw.to_vec()
}

fn split_member_lines(text: &str) -> Vec<String> {
    let normalized = text.replace("\r\n", "\n");
    normalized
        .split('\n')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn fmt_rfc3339(dt: &DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

fn fmt_utc_opt(dt: &Option<DateTime<Utc>>) -> Value {
    match dt {
        Some(d) => Value::String(fmt_rfc3339(d)),
        None => Value::Null,
    }
}

fn fmt_local_micros(dt: &DateTime<Local>) -> String {
    dt.format("%Y/%m/%d %H:%M:%S%.6f").to_string()
}

fn fmt_local_seconds(dt: &DateTime<Local>) -> String {
    dt.format("%Y/%m/%d %H:%M:%S").to_string()
}

fn fmt_local_raw(dt: &DateTime<Local>) -> String {
    dt.format("%Y%m%d%H%M%S%.9f").to_string()
}

fn append_port_log_locked(inner: &mut Inner, content: &str, level: &str) {
    let now = Local::now();
    let ts = fmt_local_micros(&now);
    inner.port_logs.push(PortLog {
        log_content: format!("[PortTrap] {ts} [PortTrap] {content}"),
        log_time: fmt_local_seconds(&now),
        show_time: false,
        level: level.to_string(),
        raw_time: fmt_local_raw(&now),
    });
}

fn recompute_port_stats_locked(inner: &mut Inner) {
    inner.port_stats.running = inner.port_config.enable;
    inner.port_stats.tcp_listener_count = inner.tcp_listener_count as i64;
    inner.port_stats.udp_listener_count = 0;
    inner.port_stats.unique_ip_count = inner.blocked_ips.len() as i64;
}

fn sub_rule_valid(sub: &SubRule) -> bool {
    if sub.long_term_valid {
        return true;
    }
    let now = Utc::now().timestamp();
    sub.valid_timestamp > now
}

fn rule_sub_matches_locked(inner: &Inner, sub: &SubRule, ip: IpAddr) -> (bool, String, bool) {
    let ip = unmap_ip(ip);
    match sub.sub_type.as_str() {
        "txt" => {
            for f in sub.ip_text_sets.split_whitespace() {
                let Ok(parsed) = parse_ip_entry(f) else { continue };
                if parsed.contains(ip) {
                    return match parsed {
                        ParsedEntry::Exact(a) => (true, a.to_string(), true),
                        _ => (true, f.to_string(), false),
                    };
                }
            }
            (false, String::new(), false)
        }
        "porttrap" => {
            let key = ip.to_string();
            if inner.blocked_ips.contains_key(&key) {
                (true, key, true)
            } else {
                (false, String::new(), false)
            }
        }
        "collection" => {
            // restored-go has no collection member store; collection-backed
            // matching therefore never matches (metadata only).
            (false, String::new(), false)
        }
        _ => (false, String::new(), false),
    }
}

fn rule_revision(rule: &Rule) -> String {
    json_edit_revision(&serde_json::to_value(rule).unwrap_or(Value::Null))
}

fn sub_revision(sub: &SubRule) -> String {
    json_edit_revision(&serde_json::to_value(sub).unwrap_or(Value::Null))
}

/// Canonical JSON (sorted object keys, sorted arrays) + sha256. This matches
/// restored-go's jsonEditRevision; serializing through serde_json::Value
/// preserves numeric representations and omits/含 fields exactly as the Go
/// struct tags do.
fn json_edit_revision(v: &Value) -> String {
    // restored-go uses encoding/json/v2 DefaultOptionsV1: struct fields keep
    // declaration order and arrays keep order (serde_json preserve_order).
    let s = serde_json::to_string(v).unwrap_or_default();
    sha256_hex(s.as_bytes())
}

// ---------------------------------------------------------------------------
// Runtime: port-trap listeners, capture, auto-ban, webhook
// ---------------------------------------------------------------------------

pub fn parse_ip_str_simple(s: &str) -> Option<IpAddr> {
    let t = s.trim();
    // Strip optional IPv6 brackets and :port.
    let t = t.trim_start_matches('[');
    let t = if let Some((host, _)) = t.rsplit_once("]:") {
        host
    } else if let Some((host, port)) = t.rsplit_once(':') {
        if host.contains(':') {
            t
        } else if port.chars().all(|c| c.is_ascii_digit()) {
            host
        } else {
            t
        }
    } else {
        t
    };
    IpAddr::from_str(t).ok().map(unmap_ip)
}

fn bind_port_trap_listeners(
    tcp_ports: &[i64],
    inner: &Arc<Mutex<Inner>>,
    port_dir: &Path,
    runtime: &Mutex<Option<tokio::runtime::Handle>>,
    webhook_client: &reqwest::Client,
) -> Vec<ListenerHandle> {
    let mut handles = Vec::new();
    for &p in tcp_ports {
        if !(1..=65535).contains(&p) {
            let mut i = inner.lock();
            append_port_log_locked(&mut i, &format!("Failed to listen on TCP port {p}: invalid port"), "error");
            continue;
        }
        let addr = format!("0.0.0.0:{p}");
        match std::net::TcpListener::bind(&addr) {
            Ok(listener) => {
                let _ = listener.set_nonblocking(true);
                let stop = Arc::new(AtomicBool::new(false));
                let stop_thread = stop.clone();
                let inner_thread = inner.clone();
                let port_dir_thread = port_dir.to_path_buf();
                let rt = runtime.lock().clone();
                let client = webhook_client.clone();
                let join = std::thread::Builder::new()
                    .name(format!("ipfilter-trap-{p}"))
                    .spawn(move || {
                        loop {
                            if stop_thread.load(Ordering::Relaxed) {
                                break;
                            }
                            match listener.accept() {
                                Ok((stream, peer)) => {
                                    // Port-trap only needs the peer address; close immediately.
                                    drop(stream);
                                    process_port_trap_capture(
                                        &inner_thread,
                                        p,
                                        peer.ip(),
                                        &port_dir_thread,
                                        &rt,
                                        &client,
                                        &stop_thread,
                                    );
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    std::thread::sleep(Duration::from_millis(5));
                                }
                                Err(_) => break,
                            }
                        }
                    })
                    .ok();
                if let Some(join) = join {
                    handles.push(ListenerHandle {
                        port: p,
                        stop,
                        join: Some(join),
                    });
                }
            }
            Err(e) => {
                let mut i = inner.lock();
                append_port_log_locked(&mut i, &format!("Failed to listen on TCP port {p}: {e}"), "error");
            }
        }
    }
    handles
}

fn process_port_trap_capture(
    inner_arc: &Arc<Mutex<Inner>>,
    port: i64,
    ip: IpAddr,
    port_dir: &Path,
    runtime: &Option<tokio::runtime::Handle>,
    webhook_client: &reqwest::Client,
    stop: &AtomicBool,
) {
    if stop.load(Ordering::Relaxed) {
        return;
    }
    let ip = unmap_ip(ip);
    // Ignore loopback probe traffic except 127.0.0.x addresses distinct from
    // the admin listener; plain 127.0.0.1 and ::1 are skipped so local
    // health/probes do not ban the admin itself.
    if ip == IpAddr::V4(Ipv4Addr::LOCALHOST) || ip == IpAddr::V6(Ipv6Addr::LOCALHOST) || ip.is_unspecified() {
        return;
    }
    let ip_s = ip.to_string();
    let mut inner = inner_arc.lock();
    if !inner.port_config.enable {
        return;
    }
    // Default allow IPs.
    if let Some(list) = inner.port_config.default_allow_ips.as_ref() {
        for v in list {
            if let Some(s) = v.as_str() {
                if let Ok(e) = parse_ip_entry(s) {
                    if e.contains(ip) {
                        return;
                    }
                }
            }
        }
    }
    // Allow rule keys: explicitly whitelisted IP is never blocked or recorded.
    if let Some(keys) = inner.port_config.allow_rule_keys.clone() {
        for k in keys {
            if let Some(key) = k.as_str() {
                if rule_key_matches_any_sub_locked(&inner, key, ip) {
                    return;
                }
            }
        }
    }
    let target_key = if inner.port_config.target_rule_key.is_empty() {
        "globalblacklist".to_string()
    } else {
        inner.port_config.target_rule_key.clone()
    };
    let now_ms = Utc::now().timestamp_millis();
    let entry = inner.blocked_ips.entry(ip_s.clone()).or_insert_with(|| PortBlocked {
        ip: ip_s.clone(),
        port,
        protocol: "tcp".into(),
        first_seen: now_ms,
        last_seen: now_ms,
        count: 0,
        rule_key: target_key.clone(),
    });
    entry.port = port;
    entry.protocol = "tcp".into();
    entry.last_seen = now_ms;
    entry.count += 1;
    entry.rule_key = target_key.clone();
    inner.port_stats.total_capture_count += 1;
    recompute_port_stats_locked(&mut inner);
    append_port_log_locked(
        &mut inner,
        &format!("Blocked connection from IP {ip_s} on TCP port {port}"),
        "warn",
    );

    // Auto-ban into target rule if not already active for this address.
    let target_rule = inner
        .policy
        .configuration
        .rule_list
        .iter()
        .find(|r| r.key == target_key)
        .cloned();
    if let Some(rule) = target_rule {
        let active_exists = inner
            .bans
            .iter()
            .any(|b| b.rule_key == rule.key && b.address == ip_s && ban_active(b, Utc::now()));
        if !active_exists {
            let now = Utc::now();
            let id = uuid::Uuid::new_v4().to_string();
            let ban = Ban {
                accept: rule.action == 0,
                rule_key: rule.key.clone(),
                address: ip_s.clone(),
                source: "porttrap".into(),
                source_name: "PortTrap".into(),
                reason_code: "porttrap_capture".into(),
                reason: format!("Port trap capture on TCP port {port}"),
                actor: "lucky".into(),
                request_id: id.clone(),
                expires_at: None,
                firewall_expires_at: None,
                origin: "automatic".into(),
                id: id.clone(),
                rule_name: rule.name.clone(),
                created_at: Some(now),
                updated_at: Some(now),
                ended_at: None,
                revision: 1,
            };
            inner.bans.push(ban.clone());
            let req_key = ban_request_storage_key("porttrap", "", "lucky", &id);
            inner.ban_requests.insert(
                req_key,
                BanRequestRecord {
                    request: BanRequest {
                        rule_key: rule.key.clone(),
                        address: ip_s.clone(),
                        source: "porttrap".into(),
                        source_name: "PortTrap".into(),
                        reason_code: "porttrap_capture".into(),
                        reason: ban.reason.clone(),
                        actor: "lucky".into(),
                        request_id: id.clone(),
                        accept: ban.accept,
                        expires_at: None,
                    },
                    result: ban.clone(),
                },
            );
            let mut fields = Map::new();
            fields.insert("accept".into(), Value::Bool(ban.accept));
            fields.insert("action".into(), Value::String("added".into()));
            fields.insert("actor".into(), Value::String(ban.actor.clone()));
            fields.insert("address".into(), Value::String(ban.address.clone()));
            fields.insert("expiresAt".into(), Value::Null);
            fields.insert("memoryOnly".into(), Value::Bool(false));
            fields.insert("reason".into(), Value::String(ban.reason.clone()));
            fields.insert("reasonCode".into(), Value::String(ban.reason_code.clone()));
            fields.insert("recordId".into(), Value::String(ban.id.clone()));
            fields.insert("ruleKey".into(), Value::String(ban.rule_key.clone()));
            fields.insert("source".into(), Value::String(ban.source.clone()));
            fields.insert("sourceKey".into(), Value::String(String::new()));
            fields.insert("sourceName".into(), Value::String(ban.source_name.clone()));
            self_log_rule(inner_arc, &mut inner, &rule.key, &format!("added {} {} {} {} {}", ban.address, ban.source, ban.source_name, ban.reason_code, ban.reason), fields);
        }
    }
    // Persist trap records and policy (auto-ban) using the manager when
    // available so LevelDB and the LKCF snapshot stay in sync.
    let mgr_opt = inner.manager.as_ref().and_then(|w| w.upgrade());
    if let Some(mgr) = mgr_opt {
        mgr.save_locked(&mut inner);
    } else {
        let mut kv = inner.port_kv_unknown.clone();
        for (k, b) in &inner.blocked_ips {
            if let Ok(val) = serde_json::to_vec(b) {
                kv.insert(format!("\x1eblocked_ips\x1c{k}"), val);
            }
        }
        kv.insert(
            "\x1estats\x1ctotal_capture_count".into(),
            inner.port_stats.total_capture_count.to_string().into_bytes(),
        );
        if let Ok(new_seq) = write_leveldb_dir(port_dir, &kv, inner.port_max_seq) {
            inner.port_max_seq = new_seq;
        }
    }
    let webhook = inner.port_config.clone();
    let ban_added = target_key.clone();
    drop(inner);

    if webhook.webhook_enable && !webhook.webhook_url.trim().is_empty() {
        let body = render_webhook_body(&webhook, &ip_s, port, &ban_added, Utc::now());
        if let Some(rt) = runtime.clone() {
            let client = webhook_client.clone();
            rt.spawn(async move {
                send_webhook(&client, &webhook, body).await;
            });
        } else {
            let client = webhook_client.clone();
            std::thread::spawn(move || {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    rt.block_on(send_webhook(&client, &webhook, body));
                }
            });
        }
    }
}

fn self_log_rule(inner_arc: &Arc<Mutex<Inner>>, inner: &mut Inner, rule_key: &str, msg: &str, fields: Map<String, Value>) {
    // Helper because append_rule_log_locked needs &self; this standalone version
    // mirrors the manager method exactly.
    inner.log_seq += 1;
    let seq = inner.log_seq;
    let now = Utc::now();
    let entry = RuleLog {
        seq: seq.to_string(),
        ts_ns: now.timestamp_nanos_opt().unwrap_or(0).to_string(),
        ts_ms: now.timestamp_millis(),
        time: fmt_rfc3339(&now),
        stream: format!("ipfilter_rule_{}", sha256_hex(rule_key.as_bytes())),
        module: "ipfilter".into(),
        level: "info".into(),
        msg: msg.into(),
        fields,
        source: "memory".into(),
    };
    let _ = inner_arc;
    inner.logs.entry(rule_key.to_string()).or_default().push(entry);
}

fn rule_key_matches_any_sub_locked(inner: &Inner, rule_key: &str, ip: IpAddr) -> bool {
    let Some(rule) = inner.policy.configuration.rule_list.iter().find(|r| r.key == rule_key) else {
        return false;
    };
    let Some(subs) = rule.sub_rule_list.as_ref() else {
        return false;
    };
    for sub in subs {
        if !sub.enable || !sub_rule_valid(sub) {
            continue;
        }
        if rule_sub_matches_locked(inner, sub, ip).0 {
            return true;
        }
    }
    false
}

fn render_webhook_body(cfg: &PortTrapConfig, ip: &str, port: i64, rule_key: &str, now: DateTime<Utc>) -> String {
    let template = if cfg.webhook_body.trim().is_empty() {
        r#"{"event":"porttrap_blocked","ip":"{{ip}}","port":{{port}},"protocol":"tcp","ruleKey":"{{ruleKey}}","time":"{{time}}"}"#.to_string()
    } else {
        cfg.webhook_body.clone()
    };
    template
        .replace("{{ip}}", ip)
        .replace("{{.IP}}", ip)
        .replace("${ip}", ip)
        .replace("{{port}}", &port.to_string())
        .replace("{{.Port}}", &port.to_string())
        .replace("${port}", &port.to_string())
        .replace("{{ruleKey}}", rule_key)
        .replace("{{.RuleKey}}", rule_key)
        .replace("${ruleKey}", rule_key)
        .replace("{{time}}", &fmt_rfc3339(&now))
        .replace("{{.Time}}", &fmt_rfc3339(&now))
        .replace("${time}", &fmt_rfc3339(&now))
}

async fn send_webhook(client: &reqwest::Client, cfg: &PortTrapConfig, body: String) {
    let method = reqwest::Method::from_bytes(cfg.webhook_method.as_bytes())
        .unwrap_or(reqwest::Method::POST);
    let timeout = if cfg.webhook_timeout > 0 {
        Duration::from_secs(cfg.webhook_timeout as u64)
    } else {
        Duration::from_secs(30)
    };
    let attempts = cfg.webhook_retry_count.max(0) + 1;
    let interval = cfg.webhook_retry_interval.max(0) as u64;
    for attempt in 0..attempts {
        let mut req = client
            .request(method.clone(), cfg.webhook_url.trim())
            .timeout(timeout);
        if let Some(headers) = cfg.webhook_headers.as_ref() {
            for h in headers {
                let (name, value) = if let Some(obj) = h.as_object() {
                    let n = obj.get("name").or_else(|| obj.get("Name")).or_else(|| obj.get("key")).or_else(|| obj.get("Key")).and_then(|v| v.as_str());
                    let v = obj.get("value").or_else(|| obj.get("Value")).and_then(|v| v.as_str());
                    match (n, v) {
                        (Some(n), Some(v)) => (n.to_string(), v.to_string()),
                        _ => continue,
                    }
                } else {
                    continue;
                };
                req = req.header(name, value);
            }
        }
        if !body.is_empty() {
            req = req.header("Content-Type", "application/json").body(body.clone());
        }
        if let Ok(resp) = req.send().await {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            let success = status.is_success()
                && (cfg.webhook_disable_callback_success_content_check
                    || cfg
                        .webhook_success_content
                        .as_ref()
                        .map_or(true, |v| v.is_empty())
                    || cfg
                        .webhook_success_content
                        .as_ref()
                        .map(|v| v.iter().filter_map(|x| x.as_str()).any(|s| !s.is_empty() && text.contains(s)))
                        .unwrap_or(true));
            if success {
                return;
            }
        }
        if attempt + 1 < attempts && interval > 0 {
            tokio::time::sleep(Duration::from_millis(interval)).await;
        }
    }
}

// ---------------------------------------------------------------------------
// API response type and shared helpers
// ---------------------------------------------------------------------------

pub enum IpfOut {
    Json(Value),
    JsonStatus(u16, Value),
    RawJsonStatus(u16, Value),
    Plain(u16, String),
    Text {
        status: u16,
        content_type: String,
        disposition: Option<String>,
        body: String,
    },
    Bytes {
        status: u16,
        content_type: String,
        disposition: Option<String>,
        body: Vec<u8>,
    },
}

struct QueryParams {
    map: BTreeMap<String, Vec<String>>,
}

impl QueryParams {
    fn parse(q: &str) -> Self {
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            map.entry(k.to_string()).or_default().push(v.to_string());
        }
        Self { map }
    }
    fn get(&self, key: &str) -> Option<&str> {
        self.map.get(key).and_then(|v| v.first()).map(|s| s.as_str())
    }
    fn get_or(&self, key: &str, default: &str) -> String {
        self.get(key).unwrap_or(default).to_string()
    }
    fn get_all(&self, key: &str) -> Vec<String> {
        self.map.get(key).cloned().unwrap_or_default()
    }
    fn int(&self, key: &str) -> i64 {
        let v = self.get(key).unwrap_or("");
        let mut s = v.trim();
        if s.is_empty() {
            return 0;
        }
        if let Ok(n) = s.parse::<i64>() {
            return n;
        }
        // Go strconv.Atoi accepts leading +/- then digits only; emulate.
        s = s.trim_start_matches('+');
        if s.starts_with('-') {
            let _ = s;
        }
        v.trim().parse::<i64>().unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// Route dispatch
// ---------------------------------------------------------------------------

pub fn handle_with_manager(
    m: &Arc<IpFilterManager>,
    method: &str,
    rel_path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> IpfOut {
    let q = QueryParams::parse(query);
    let rest = rel_path.trim_start_matches('/').trim_end_matches('/');
    let seg: Vec<String> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split('/').map(|s| s.to_string()).collect()
    };
    let seg_ref: Vec<&str> = seg.iter().map(|s| s.as_str()).collect();
    let method = method.to_ascii_uppercase();
    let ctx = ApiCtx {
        m: m.clone(),
        method: method.as_str(),
        seg: &seg_ref,
        q: &q,
        headers,
        body,
    };
    // Porttrap branch first, matching restored-go's dispatcher.
    if seg_ref.len() >= 2 && seg_ref[0] == "porttrap" {
        return ctx.handle_port_trap(&seg_ref[1..]);
    }
    if seg_ref.len() == 1 && seg_ref[0] == "list" && method == "GET" {
        return ctx.handle_list_root();
    }
    if seg_ref.len() == 1 && seg_ref[0] == "list" && method == "POST" {
        return ctx.handle_add_rule();
    }
    if seg_ref.len() == 1 && seg_ref[0] == "listlite" && method == "GET" {
        return ctx.handle_list_lite();
    }
    if seg_ref.len() == 3 && seg_ref[0] == "list" && seg_ref[1] == "subrulelist" && method == "GET" {
        return ctx.handle_sub_rule_list(seg_ref[2]);
    }
    if seg_ref.len() == 4 && seg_ref[0] == "list" && seg_ref[1] == "subrulelist" && seg_ref[2] == "order" && method == "PUT" {
        return ctx.handle_order_sub_rules(seg_ref[3]);
    }
    if seg_ref.len() == 2 && seg_ref[0] == "list" {
        match method.as_str() {
            "GET" => return ctx.handle_get_rule(seg_ref[1]),
            "PUT" => return ctx.handle_put_rule(seg_ref[1]),
            "DELETE" => return ctx.handle_delete_rule(seg_ref[1]),
            "POST" => return ctx.handle_add_sub_rule(seg_ref[1]),
            _ => {}
        }
    }
    if seg_ref.len() == 3 && seg_ref[0] == "list" {
        match method.as_str() {
            "GET" => return ctx.handle_get_sub_rule(seg_ref[1], seg_ref[2]),
            "PUT" => return ctx.handle_put_sub_rule(seg_ref[1], seg_ref[2]),
            "DELETE" => return ctx.handle_delete_sub_rule(seg_ref[1], seg_ref[2]),
            _ => {}
        }
    }
    if seg_ref.len() == 4 && seg_ref[0] == "list" && seg_ref[3] == "match" && method == "POST" {
        return ctx.handle_match_sub_rule(seg_ref[1], seg_ref[2]);
    }
    if seg_ref.len() == 4 && seg_ref[0] == "list" && method == "GET" {
        return ctx.handle_enable_sub_rule(seg_ref[1], seg_ref[2], seg_ref[3]);
    }
    // Rule aliases (/rules) for clients using the newer REST path.
    if seg_ref.len() == 1 && seg_ref[0] == "rules" && method == "GET" {
        return ctx.handle_list_rules();
    }
    if seg_ref.len() == 1 && seg_ref[0] == "rules" && method == "POST" {
        return ctx.handle_add_rule();
    }
    if seg_ref.len() == 2 && seg_ref[0] == "rules" {
        match method.as_str() {
            "GET" => return ctx.handle_get_rule(seg_ref[1]),
            "PUT" => return ctx.handle_put_rule(seg_ref[1]),
            "DELETE" => return ctx.handle_delete_rule(seg_ref[1]),
            _ => {}
        }
    }
    if seg_ref.len() == 4 && seg_ref[0] == "rules" && seg_ref[3] == "members" {
        match method.as_str() {
            "GET" => return ctx.handle_get_members(seg_ref[1], seg_ref[2]),
            "PUT" => return ctx.handle_put_members(seg_ref[1], seg_ref[2]),
            _ => {}
        }
    }
    if seg_ref.len() == 3 && seg_ref[0] == "rules" && seg_ref[2] == "logs" && method == "GET" {
        return ctx.handle_rule_logs(seg_ref[1], seg_ref[1]);
    }
    if seg_ref.len() == 3 && seg_ref[0] == "rules" && seg_ref[2] == "lastlogs" && method == "GET" {
        return ctx.handle_rule_logs(seg_ref[1], seg_ref[1]);
    }
    if seg_ref.len() == 2 && seg_ref[0] == "rule-log" && method == "GET" {
        return ctx.handle_rule_logs(seg_ref[1], seg_ref[1]);
    }
    if seg_ref.len() == 1 && seg_ref[0] == "bans" && method == "POST" {
        return ctx.handle_add_ban();
    }
    if seg_ref.len() == 2 && seg_ref[0] == "bans" && method == "PATCH" {
        return ctx.handle_patch_ban(seg_ref[1]);
    }
    if seg_ref.len() == 1 && seg_ref[0] == "ban-history" && method == "GET" {
        return ctx.handle_ban_history();
    }
    if seg_ref.len() == 2 && seg_ref[0] == "ban-history" && seg_ref[1] == "export" && method == "GET" {
        return ctx.handle_export_ban_history();
    }
    if seg_ref.len() == 1 && seg_ref[0] == "ban-settings" && method == "GET" {
        return ctx.handle_get_ban_settings();
    }
    if seg_ref.len() == 1 && seg_ref[0] == "ban-settings" && method == "PUT" {
        return ctx.handle_put_ban_settings();
    }
    if seg_ref.len() == 2 && seg_ref[0] == "collections" && method == "PUT" {
        return ctx.handle_collection_put(seg_ref[1]);
    }
    if seg_ref.len() == 3 && seg_ref[0] == "collections" && seg_ref[2] == "members" && method == "GET" {
        return ctx.handle_collection_members(seg_ref[1]);
    }
    if seg_ref.len() == 3 && seg_ref[0] == "collections" && seg_ref[2] == "bind" && method == "POST" {
        return ctx.handle_collection_bind(seg_ref[1]);
    }
    if seg_ref.len() == 1 && seg_ref[0] == "collections" && method == "GET" {
        return ctx.handle_collections_list();
    }
    if seg_ref.len() == 1 && seg_ref[0] == "autorecordipconf" && method == "GET" {
        return ctx.handle_get_auto_record();
    }
    if seg_ref.len() == 1 && seg_ref[0] == "autorecordipconf" && method == "PUT" {
        return ctx.handle_put_auto_record();
    }
    if seg_ref.len() == 1 && seg_ref[0] == "oneclickrecord" && method == "GET" {
        return ctx.ret_msg("InsufficientPermissions", 5, 200);
    }
    if seg_ref.len() == 1 && seg_ref[0] == "porttrapconf" && method == "GET" {
        return ctx.handle_get_port_trap_conf();
    }
    if seg_ref.len() == 1 && seg_ref[0] == "porttrapconf" && method == "PUT" {
        return ctx.handle_put_port_trap_conf();
    }
    if seg_ref.len() == 1 && seg_ref[0] == "diagnose" && method == "GET" {
        return ctx.handle_diagnose();
    }
    if seg_ref.len() == 2 && seg_ref[0] == "member-records" && method == "GET" {
        return ctx.handle_member_records_or_summary(seg_ref[1]);
    }
    if seg_ref.len() == 3 && seg_ref[0] == "member-records" && seg_ref[2] == "summary" && method == "GET" {
        return ctx.handle_member_records_or_summary(seg_ref[1]);
    }
    if seg_ref.len() == 3 && seg_ref[0] == "member-records" && seg_ref[2] == "remove" && method == "POST" {
        return ctx.handle_remove_bulk(Some(seg_ref[1]));
    }
    if seg_ref.len() == 3 && seg_ref[0] == "members" && seg_ref[1] == "remove" && seg_ref[2] == "bulk" && method == "POST" {
        return ctx.handle_remove_bulk(None);
    }
    if seg_ref.len() == 2 && seg_ref[0] == "members" && seg_ref[1] == "remove-exact" && method == "POST" {
        return ctx.handle_remove_exact();
    }
    if seg_ref.len() == 3 && seg_ref[0] == "members" && seg_ref[1] == "remove" && seg_ref[2] == "exact" && method == "POST" {
        return ctx.handle_remove_exact();
    }
    if seg_ref.len() == 2 && seg_ref[0] == "portal" && seg_ref[1] == "target" && method == "GET" {
        return ctx.handle_portal_target();
    }
    IpfOut::Plain(404, "Are you ok？\n".into())
}

// ---------------------------------------------------------------------------
// API context and handler implementations
// ---------------------------------------------------------------------------

struct ApiCtx<'a> {
    m: Arc<IpFilterManager>,
    method: &'a str,
    seg: &'a [&'a str],
    q: &'a QueryParams,
    headers: &'a HeaderMap,
    body: &'a [u8],
}

impl<'a> ApiCtx<'a> {
    fn ok(&self, mut obj: Map<String, Value>) -> IpfOut {
        obj.insert("ret".into(), json!(0));
        IpfOut::Json(Value::Object(obj))
    }
    fn ok_ret(&self) -> IpfOut {
        IpfOut::Json(json!({"ret":0}))
    }
    fn ret_msg(&self, msg: &str, ret: i64, status: u16) -> IpfOut {
        let v = json!({"msg": msg, "ret": ret});
        if status == 200 {
            IpfOut::Json(v)
        } else {
            IpfOut::RawJsonStatus(status, v)
        }
    }
    fn ret_msg_json(&self, msg: &str, ret: i64) -> IpfOut {
        IpfOut::Json(json!({"msg": msg, "ret": ret}))
    }
    fn bind_error(&self, detail: &str) -> IpfOut {
        IpfOut::RawJsonStatus(400, json!({"msg": format!("BindJSONError {detail}"), "ret": 2}))
    }
    fn bind_error_ret1(&self, detail: &str) -> IpfOut {
        IpfOut::RawJsonStatus(400, json!({"msg": format!("BindJSONError {detail}"), "ret": 1}))
    }
    fn body_str(&self) -> String {
        String::from_utf8_lossy(self.body).to_string()
    }
    fn actor(&self) -> String {
        let mut token = String::new();
        if let Some(v) = self.headers.get("Lucky-Admin-Token").and_then(|v| v.to_str().ok()) {
            if !v.is_empty() {
                token = v.to_string();
            }
        }
        if token.is_empty() {
            if let Some(v) = self.q.get("Lucky-Admin-Token") {
                if !v.is_empty() {
                    token = v.to_string();
                }
            }
        }
        if token.is_empty() {
            if let Some(cookie) = self.headers.get("Cookie").and_then(|v| v.to_str().ok()) {
                for part in cookie.split(';') {
                    if let Some((k, v)) = part.trim().split_once('=') {
                        if k == "Lucky-Admin-Token" || k == "lucky_admin_token" {
                            token = v.to_string();
                            break;
                        }
                    }
                }
            }
        }
        if !token.is_empty() {
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() >= 2 {
                if let Ok(raw) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[1]) {
                    if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
                        if let Some(a) = v.get("actor").and_then(|x| x.as_str()) {
                            if !a.is_empty() {
                                return a.to_string();
                            }
                        }
                    }
                }
            }
        }
        "lucky".into()
    }
    fn parse_json_body(&self) -> Result<Value, String> {
        parse_json_bytes(self.body)
    }
    fn find_rule_key_locked<'b>(&self, inner: &'b Inner, key: &str) -> Option<&'b Rule> {
        inner.policy.configuration.rule_list.iter().find(|r| r.key == key)
    }
}

fn parse_json_bytes(body: &[u8]) -> Result<Value, String> {
    if body.is_empty() {
        return Err("EOF".into());
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(v) => Ok(v),
        Err(e) => {
            let trimmed = String::from_utf8_lossy(body).trim().to_string();
            if trimmed.ends_with('{') || trimmed.ends_with('[') || trimmed.ends_with(',') || trimmed.ends_with(':') {
                Err("unexpected EOF".into())
            } else {
                Err(e.to_string())
            }
        }
    }
}

fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn value_to_any_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn id_to_string(v: &Value) -> Result<String, String> {
    match v {
        Value::String(s) => Ok(s.clone()),
        Value::Null => Ok(String::new()),
        other => Err(format!("json: cannot unmarshal {} into Go struct field . of type string", json_type_name(other))),
    }
}

fn ip_entry_error(raw: &str, err: String) -> String {
    let _ = err;
    if raw.contains('/') {
        format!("ParsePrefix(\"{raw}\"): unable to parse IP")
    } else if raw.contains('-') && !raw.contains(':') {
        format!("ParseAddr(\"{raw}\"): unable to parse IP")
    } else {
        format!("ParseAddr(\"{raw}\"): unable to parse IP")
    }
}

impl<'a> ApiCtx<'a> {
    // ---------------- rules and list ----------------

    fn handle_list_root(&self) -> IpfOut {
        if self.method == "GET" {
            let inner = self.m.inner.lock();
            let list: Vec<Value> = inner
                .policy
                .configuration
                .rule_list
                .iter()
                .map(|r| {
                    json!({
                        "Key": r.key,
                        "Name": r.name,
                        "Action": r.action,
                        "LogStream": format!("ipfilter_rule_{}", sha256_hex(r.key.as_bytes()))
                    })
                })
                .collect();
            return IpfOut::Json(json!({"list": list, "ret": 0}));
        }
        // POST add rule
        let v = match self.parse_json_body() {
            Ok(v) => v,
            Err(e) => return self.bind_error(&e),
        };
        let obj = match v.as_object() {
            Some(o) => o,
            None => return self.bind_error("expected object"),
        };
        let name = match obj.get("Name") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(other) => {
                return self.bind_error(&format!(
                    "json: cannot unmarshal {} into Go struct field ipfilterRuleAddRequest.Name of type string",
                    json_type_name(other)
                ))
            }
        };
        let action = match obj.get("Action") {
            None | Some(Value::Null) => 0,
            Some(Value::Number(n)) if n.as_i64().is_some() => n.as_i64().unwrap(),
            Some(other) => {
                return self.bind_error(&format!(
                    "json: cannot unmarshal {} into Go struct field ipfilterRuleAddRequest.Action of type int",
                    json_type_name(other)
                ))
            }
        };
        if name.is_empty() {
            return self.ret_msg("RuleNameCannotBeEmpty", 7, 200);
        }
        let mut inner = self.m.inner.lock();
        if inner.policy.configuration.rule_list.len() >= 4 {
            return self.ret_msg("InsufficientPermissionsToAddNewRule", 6, 200);
        }
        let mut key = random_key(16);
        let existing: HashSet<String> = inner.policy.configuration.rule_list.iter().map(|r| r.key.clone()).collect();
        while existing.contains(&key) {
            key = random_key(16);
        }
        inner.policy.configuration.rule_list.push(Rule {
            subnet_policies: SubnetPolicies::default(),
            name,
            key: key.clone(),
            action,
            sub_rule_list: None,
            auto_record_txt_limit: 0,
            auto_record_mem_limit: 0,
        });
        self.m.save_locked(&mut inner);
        IpfOut::Json(json!({"Key": key, "ret": 0}))
    }

    fn handle_list_lite(&self) -> IpfOut {
        let inner = self.m.inner.lock();
        let list: Vec<Value> = inner
            .policy
            .configuration
            .rule_list
            .iter()
            .map(|r| {
                let subs = match r.sub_rule_list.as_ref() {
                    Some(v) if !v.is_empty() => Value::Array(
                        v.iter()
                            .map(|s| json!({"Key": s.key, "Remark": s.remark}))
                            .collect(),
                    ),
                    _ => Value::Null,
                };
                json!({"Key": r.key, "Name": r.name, "SubRuleList": subs})
            })
            .collect();
        IpfOut::Json(json!({"list": list, "ret": 0, "unclaimedCollections": null}))
    }

    fn handle_list_rules(&self) -> IpfOut {
        let inner = self.m.inner.lock();
        let list: Vec<Value> = inner
            .policy
            .configuration
            .rule_list
            .iter()
            .map(|r| {
                json!({
                    "Key": r.key,
                    "Name": r.name,
                    "Action": r.action,
                    "LogStream": format!("ipfilter_rule_{}", sha256_hex(r.key.as_bytes()))
                })
            })
            .collect();
        IpfOut::Json(json!({"list": list, "ret": 0}))
    }

    fn handle_add_rule(&self) -> IpfOut {
        // Same as POST /list.
        let saved_method = self.method;
        let _ = saved_method;
        let v = match self.parse_json_body() {
            Ok(v) => v,
            Err(e) => return self.bind_error(&e),
        };
        let obj = match v.as_object() {
            Some(o) => o,
            None => return self.bind_error("expected object"),
        };
        let name = obj.get("Name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let action = obj.get("Action").and_then(|v| v.as_i64()).unwrap_or(0);
        if obj.get("Name").map(|v| !v.is_null()).unwrap_or(false) && !obj.get("Name").map(|v| v.is_string()).unwrap_or(true) {
            return self.bind_error("json: cannot unmarshal value into Go struct field ipfilterRuleAddRequest.Name of type string");
        }
        if obj.get("Action").map(|v| !v.is_null() && v.as_i64().is_none()).unwrap_or(false) {
            return self.bind_error("json: cannot unmarshal value into Go struct field ipfilterRuleAddRequest.Action of type int");
        }
        if name.is_empty() {
            return self.ret_msg("RuleNameCannotBeEmpty", 7, 200);
        }
        let mut inner = self.m.inner.lock();
        if inner.policy.configuration.rule_list.len() >= 4 {
            return self.ret_msg("InsufficientPermissionsToAddNewRule", 6, 200);
        }
        let mut key = random_key(16);
        let existing: HashSet<String> = inner.policy.configuration.rule_list.iter().map(|r| r.key.clone()).collect();
        while existing.contains(&key) {
            key = random_key(16);
        }
        inner.policy.configuration.rule_list.push(Rule {
            subnet_policies: SubnetPolicies::default(),
            name,
            key: key.clone(),
            action,
            sub_rule_list: None,
            auto_record_txt_limit: 0,
            auto_record_mem_limit: 0,
        });
        self.m.save_locked(&mut inner);
        IpfOut::Json(json!({"Key": key, "ret": 0}))
    }

    fn handle_get_rule(&self, key: &str) -> IpfOut {
        let inner = self.m.inner.lock();
        let Some(rule) = self.find_rule_key_locked(&inner, key) else {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 3);
        };
        let rev = rule_revision(rule);
        let metadata_only = self.q.get("metadataOnly") == Some("true");
        let mut rule_view = rule.clone();
        if metadata_only {
            rule_view.sub_rule_list = None;
        }
        IpfOut::Json(json!({
            "editRevision": rev,
            "metadataOnly": metadata_only,
            "ret": 0,
            "rule": rule_view
        }))
    }

    fn handle_put_rule(&self, key: &str) -> IpfOut {
        let raw = match self.parse_json_body() {
            Ok(v) => v,
            Err(e) => return self.bind_error(&e),
        };
        let obj = match raw.as_object() {
            Some(o) => o,
            None => return self.bind_error("expected object"),
        };
        // Special Go error message checks for subnet policy exclusions.
        if let Some(sp) = obj.get("SubnetPolicies") {
            if !sp.is_null() {
                let Some(sp_obj) = sp.as_object() else {
                    return self.bind_error("json: cannot unmarshal value into Go struct field .SubnetPolicies of type ipfilterSubnetPolicies");
                };
                for field in ["ipv4", "ipv6"] {
                    if let Some(p) = sp_obj.get(field) {
                        if p.is_null() {
                            continue;
                        }
                        if let Some(po) = p.as_object() {
                            if let Some(ex) = po.get("exclusions") {
                                if !ex.is_string() && !ex.is_null() {
                                    return self.bind_error(&format!(
                                        "json: cannot unmarshal {} into Go struct field .SubnetPolicies.{field}.exclusions of type string",
                                        json_type_name(ex)
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        let name = match obj.get("Name") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(other) => {
                return self.bind_error(&format!(
                    "json: cannot unmarshal {} into Go struct field ipfilterRulePutRequest.Name of type string",
                    json_type_name(other)
                ))
            }
        };
        let key_in_req = match obj.get("Key") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(other) => {
                return self.bind_error(&format!(
                    "json: cannot unmarshal {} into Go struct field ipfilterRulePutRequest.Key of type string",
                    json_type_name(other)
                ))
            }
        };
        let action = match obj.get("Action") {
            None | Some(Value::Null) => 0,
            Some(Value::Number(n)) if n.as_i64().is_some() => n.as_i64().unwrap(),
            Some(other) => {
                return self.bind_error(&format!(
                    "json: cannot unmarshal {} into Go struct field ipfilterRulePutRequest.Action of type int",
                    json_type_name(other)
                ))
            }
        };
        let auto_txt = obj.get("AutoRecordTxtLimit").and_then(|v| v.as_i64()).unwrap_or(0);
        let auto_mem = obj.get("AutoRecordMemLimit").and_then(|v| v.as_i64()).unwrap_or(0);
        let edit_rev = obj.get("EditRevision").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let metadata_only = obj.get("MetadataOnly").and_then(|v| v.as_bool()).unwrap_or(false);
        // Legacy compatibility: simplified PUT {Key,Name,Action,Members:[...]}
        // updates a dedicated text subrule without requiring EditRevision.
        if edit_rev.is_empty() && obj.get("SubRuleList").is_none() && obj.get("Members").is_some() {
            let Some(items) = obj.get("Members").and_then(|v| v.as_array()) else {
                return self.bind_error("json: cannot unmarshal value into Go struct field Members of type []string");
            };
            let mut members: Vec<String> = Vec::new();
            for it in items {
                let Some(s) = it.as_str() else {
                    return self.bind_error("json: cannot unmarshal value into Go struct field Members of type string");
                };
                if parse_ip_entry(s).is_err() {
                    return self.ret_msg_json(&format!("invalid IP or CIDR: {s}"), 7);
                }
                members.push(s.trim().to_string());
            }
            let mut inner = self.m.inner.lock();
            let Some(rule_idx) = inner.policy.configuration.rule_list.iter().position(|r| r.key == key) else {
                return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 6);
            };
            let rule = &mut inner.policy.configuration.rule_list[rule_idx];
            let compat_key = "legacymembers001";
            if let Some(list) = rule.sub_rule_list.as_mut() {
                list.retain(|s| s.key != compat_key);
                if list.is_empty() {
                    rule.sub_rule_list = None;
                }
            }
            if !members.is_empty() {
                let sub = SubRule {
                    key: compat_key.into(),
                    enable: true,
                    remark: "members".into(),
                    sub_type: "txt".into(),
                    long_term_valid: true,
                    member_source: "manual".into(),
                    ip_text_sets: members.join("\n"),
                    ..SubRule::default()
                };
                rule.sub_rule_list.get_or_insert_with(Vec::new).push(sub);
            }
            self.m.save_locked(&mut inner);
            return IpfOut::Json(json!({"ret": 0}));
        }
        let subnet_present = obj.contains_key("SubnetPolicies") && !obj.get("SubnetPolicies").unwrap().is_null();
        let mut subnet_req = SubnetPolicies::default();
        if subnet_present {
            match serde_json::from_value::<SubnetPolicies>(obj.get("SubnetPolicies").unwrap().clone()) {
                Ok(sp) => subnet_req = sp,
                Err(e) => return self.bind_error(&e.to_string()),
            }
        }
        // Parse SubRuleList while preserving null detection and raw windows.
        let mut subs_req: Option<Vec<SubRule>> = None;
        if let Some(sl) = obj.get("SubRuleList") {
            if !sl.is_null() {
                let Some(arr) = sl.as_array() else {
                    return self.bind_error("json: cannot unmarshal value into Go struct field ipfilterRulePutRequest.SubRuleList");
                };
                if !arr.is_empty() {
                    let mut out = Vec::with_capacity(arr.len());
                    for (i, item) in arr.iter().enumerate() {
                        if item.is_null() {
                            return self.ret_msg_json(&format!("subrule at index {i} is null"), 7);
                        }
                        // Preserve AdditionalWindows raw values; model supports Value.
                        match serde_json::from_value::<SubRule>(item.clone()) {
                            Ok(s) => out.push(s),
                            Err(e) => return self.bind_error(&e.to_string()),
                        }
                    }
                    subs_req = Some(out);
                }
            }
        }
        let mut inner = self.m.inner.lock();
        let Some(rule_idx) = inner.policy.configuration.rule_list.iter().position(|r| r.key == key) else {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 6);
        };
        let current_rev = rule_revision(&inner.policy.configuration.rule_list[rule_idx]);
        if key == "blacklist" || key == "globalblacklist" {
            // forced action/name after validation
        } else if key == "whitelist" {
            // forced
        }
        let mut final_name = name;
        let mut final_action = action;
        if key == "blacklist" || key == "globalblacklist" {
            final_action = 1;
            final_name = key.to_string();
        } else if key == "whitelist" {
            final_action = 0;
            final_name = "whitelist".to_string();
        }
        if final_name.is_empty() {
            return self.ret_msg_json("RuleNameCannotBeEmpty", 7);
        }
        // Validate subnet policies (even for metadata-only updates).
        let validate_policy = |p: &SubnetPolicy, is_v6: bool| -> Result<(), String> {
            if p.exclusions.len() > 0x2000 {
                return Err("subnet exclusions too long".into());
            }
            if !p.exclusions.is_empty() {
                for f in p.exclusions.split_whitespace() {
                    let Some((addr_s, bits_s)) = f.split_once('/') else {
                        return Err(format!("invalid subnet exclusion \"{f}\""));
                    };
                    let Ok(addr) = IpAddr::from_str(addr_s.trim()) else {
                        return Err(format!("invalid subnet exclusion \"{f}\""));
                    };
                    let is4in6 = matches!(addr, IpAddr::V6(v) if v.to_ipv4_mapped().is_some());
                    let is4 = matches!(addr, IpAddr::V4(_));
                    let Ok(bits) = bits_s.parse::<u8>() else {
                        return Err(format!("invalid subnet exclusion \"{f}\""));
                    };
                    let max_bits = if is4 { 32 } else { 128 };
                    if bits > max_bits || is4 == is_v6 || is4in6 {
                        return Err(format!("invalid subnet exclusion \"{f}\""));
                    }
                }
            }
            let is_off = p.mode.is_empty() || p.mode == "off";
            if is_off {
                return Ok(());
            }
            let (min, max) = if is_v6 { (24, 64) } else { (16, 28) };
            let prefix_err = format!("invalid subnet policy mode or prefix (/{min} to /{max})");
            if final_action != 1 || (p.mode != "observe" && p.mode != "block") {
                return Err(prefix_err);
            }
            if p.prefix_bits < min || p.prefix_bits > max {
                return Err(prefix_err);
            }
            if p.threshold < 3 || p.threshold > 65536 {
                return Err("invalid distinct IP threshold".into());
            }
            if !is_v6 {
                let limit = 1i64 << (32 - p.prefix_bits);
                if p.threshold > limit {
                    return Err("invalid distinct IP threshold".into());
                }
            }
            if p.window_seconds < 1 || p.window_seconds > 86400 || p.ban_seconds < 1 || p.ban_seconds > 2592000 {
                return Err("invalid subnet observation window or ban duration".into());
            }
            Ok(())
        };
        if subnet_present {
            if let Err(msg) = validate_policy(&subnet_req.ipv4, false) {
                return self.ret_msg_json(&msg, 7);
            }
            if let Err(msg) = validate_policy(&subnet_req.ipv6, true) {
                return self.ret_msg_json(&msg, 7);
            }
        }
        if metadata_only {
            if edit_rev != current_rev {
                return IpfOut::Json(json!({"ret": 0}));
            }
            let rule = &mut inner.policy.configuration.rule_list[rule_idx];
            rule.name = final_name;
            rule.action = final_action;
            rule.auto_record_txt_limit = auto_txt;
            rule.auto_record_mem_limit = auto_mem;
            if subnet_present {
                rule.subnet_policies = subnet_req;
            }
            let mut fields = Map::new();
            fields.insert("accept".into(), Value::Bool(false));
            fields.insert("action".into(), Value::String("rule_updated".into()));
            fields.insert("ruleKey".into(), Value::String(key.to_string()));
            fields.insert("subRuleKey".into(), Value::String(String::new()));
            self.m.append_rule_log_locked(&mut inner, key, "rule_updated", fields);
            self.m.save_locked(&mut inner);
            return self.ok_ret();
        }
        if edit_rev.is_empty() || edit_rev != current_rev {
            return self.ret_msg_json("RuleEditConflict", 6);
        }
        // Validate new subrules.
        let mut new_subs: Option<Vec<SubRule>> = None;
        if let Some(mut subs) = subs_req {
            for sub in subs.iter_mut() {
                match sub.sub_type.as_str() {
                    "txt" => {
                        for f in sub.ip_text_sets.split_whitespace() {
                            if parse_ip_entry(f).is_err() {
                                return self.ret_msg_json(&format!("invalid IP or CIDR: {f}"), 7);
                            }
                        }
                        sub.invalid_ip_text_entry_count = 0;
                        sub.invalid_ip_text_entries_preview = None;
                    }
                    "ip_info_keyword" => {
                        let inc_empty = sub
                            .ip_info_keyword_filter
                            .include_keywords
                            .as_ref()
                            .map_or(true, |v| v.is_empty());
                        let exc_empty = sub
                            .ip_info_keyword_filter
                            .exclude_keywords
                            .as_ref()
                            .map_or(true, |v| v.is_empty());
                        if inc_empty && exc_empty {
                            return self.ret_msg_json("IPInfoKeywordFilterKeywordsCannotBeEmpty", 7);
                        }
                        if sub.ip_info_keyword_filter.source.is_empty() {
                            sub.ip_info_keyword_filter.source = "basic".into();
                        }
                        trim_keyword_list(&mut sub.ip_info_keyword_filter.include_keywords);
                        trim_keyword_list(&mut sub.ip_info_keyword_filter.exclude_keywords);
                    }
                    "ipdb" | "ipdb_all" => {
                        return self.ret_msg_json("InsufficientPermissions", 5);
                    }
                    "collection" => {
                        return self.ret_msg_json("create a text subrule for new members", 6);
                    }
                    _ => {}
                }
            }
            let mut used: HashSet<String> = HashSet::new();
            for sub in subs.iter_mut() {
                if sub.key.is_empty() {
                    let mut k = random_key(16);
                    while used.contains(&k) {
                        k = random_key(16);
                    }
                    sub.key = k;
                }
                used.insert(sub.key.clone());
            }
            if !subs.is_empty() {
                new_subs = Some(subs);
            }
        }
        let rule = &mut inner.policy.configuration.rule_list[rule_idx];
        rule.name = final_name;
        rule.action = final_action;
        rule.auto_record_txt_limit = auto_txt;
        rule.auto_record_mem_limit = auto_mem;
        if subnet_present {
            rule.subnet_policies = subnet_req;
        } else {
            rule.subnet_policies = SubnetPolicies::default();
        }
        rule.sub_rule_list = new_subs;
        let mut fields = Map::new();
        fields.insert("accept".into(), Value::Bool(false));
        fields.insert("action".into(), Value::String("rule_updated".into()));
        fields.insert("ruleKey".into(), Value::String(key.to_string()));
        fields.insert("subRuleKey".into(), Value::String(String::new()));
        self.m.append_rule_log_locked(&mut inner, key, "rule_updated", fields);
        self.m.save_locked(&mut inner);
        self.ok_ret()
    }

    fn handle_delete_rule(&self, key: &str) -> IpfOut {
        let mut inner = self.m.inner.lock();
        let Some(pos) = inner.policy.configuration.rule_list.iter().position(|r| r.key == key) else {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 6);
        };
        if key == "globalblacklist" || key == "blacklist" || key == "whitelist" {
            return self.ret_msg_json("CannotDeleteDefaultRule", 6);
        }
        let now = Utc::now();
        if inner
            .bans
            .iter()
            .any(|b| b.rule_key == key && ban_active(b, now))
        {
            return self.ret_msg_json("IP filter rule has active bans", 6);
        }
        inner.policy.configuration.rule_list.remove(pos);
        inner.logs.remove(key);
        self.m.save_locked(&mut inner);
        self.ok_ret()
    }

    fn handle_sub_rule_list(&self, key: &str) -> IpfOut {
        let inner = self.m.inner.lock();
        let Some(rule) = self.find_rule_key_locked(&inner, key) else {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 3);
        };
        let items: Value = match rule.sub_rule_list.as_ref() {
            Some(subs) if !subs.is_empty() => {
                let mut vals = Vec::new();
                for s in subs {
                    let mut obj = Map::new();
                    if !s.long_term_valid && s.valid_timestamp > 0 {
                        obj.insert("EffectiveDeadline".into(), json!(s.valid_timestamp));
                    }
                    obj.insert("Key".into(), json!(s.key));
                    obj.insert("Enable".into(), json!(s.enable));
                    obj.insert("Remark".into(), json!(s.remark));
                    obj.insert("Type".into(), json!(s.sub_type));
                    obj.insert("LongTermValid".into(), json!(s.long_term_valid));
                    obj.insert("ValidTimestamp".into(), json!(s.valid_timestamp));
                    if !s.member_source.is_empty() {
                        obj.insert("MemberSource".into(), json!(s.member_source));
                    }
                    if !s.collection_key.is_empty() {
                        obj.insert("CollectionKey".into(), json!(s.collection_key));
                    }
                    obj.insert("IPTextSets".into(), json!(s.ip_text_sets));
                    obj.insert("InvalidIPTextEntryCount".into(), json!(s.invalid_ip_text_entry_count));
                    obj.insert("InvalidIPTextEntriesPreview".into(), json!(s.invalid_ip_text_entries_preview));
                    obj.insert("IPDBKeyWords".into(), json!(s.ipdb_keywords));
                    let count = if s.sub_type == "txt" {
                        s.ip_text_sets.split_whitespace().count() as i64
                    } else {
                        0
                    };
                    obj.insert("IPTextSetsCount".into(), json!(count));
                    obj.insert("AutoDeleteOnExpiry".into(), json!(s.auto_delete_on_expiry));
                    obj.insert("IPInfoKeywordFilter".into(), serde_json::to_value(&s.ip_info_keyword_filter).unwrap_or(Value::Null));
                    vals.push(Value::Object(obj));
                }
                Value::Array(vals)
            }
            _ => Value::Null,
        };
        IpfOut::Json(json!({"ret": 0, "subRuleList": items}))
    }

    fn handle_order_sub_rules(&self, key: &str) -> IpfOut {
        let v = match self.parse_json_body() {
            Ok(v) => v,
            Err(e) => return self.bind_error(&e),
        };
        let arr = match v.as_array() {
            Some(a) => a,
            None => {
                return self.bind_error(&format!(
                    "json: cannot unmarshal {} into Go value of type []string",
                    json_type_name(&v)
                ))
            }
        };
        let mut keys = Vec::with_capacity(arr.len());
        for item in arr {
            match item {
                Value::String(s) => keys.push(s.clone()),
                other => {
                    return self.bind_error(&format!(
                        "json: cannot unmarshal {} into Go value of type string",
                        json_type_name(other)
                    ))
                }
            }
        }
        let mut inner = self.m.inner.lock();
        let Some(rule_idx) = inner.policy.configuration.rule_list.iter().position(|r| r.key == key) else {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 3);
        };
        let current_count = inner.policy.configuration.rule_list[rule_idx]
            .sub_rule_list
            .as_ref()
            .map_or(0, |v| v.len());
        if keys.len() != current_count {
            return self.ret_msg_json(
                &format!(
                    "OrderListCountMismatch: submitted {} keys but actual subRule count is {}",
                    keys.len(),
                    current_count
                ),
                3,
            );
        }
        let existing: HashMap<String, SubRule> = inner.policy.configuration.rule_list[rule_idx]
            .sub_rule_list
            .as_ref()
            .map(|v| v.iter().cloned().map(|s| (s.key.clone(), s)).collect())
            .unwrap_or_default();
        let mut ordered = Vec::with_capacity(keys.len());
        let mut seen: HashSet<String> = HashSet::new();
        for k in &keys {
            let Some(s) = existing.get(k) else {
                return self.ret_msg_json(&format!("SubRuleNotFoundForKey {k}"), 3);
            };
            if !seen.insert(k.clone()) {
                return self.ret_msg_json(&format!("SubRuleNotFoundForKey {k}"), 3);
            }
            ordered.push(s.clone());
        }
        let rule = &mut inner.policy.configuration.rule_list[rule_idx];
        rule.sub_rule_list = if ordered.is_empty() { None } else { Some(ordered) };
        self.m.save_locked(&mut inner);
        self.ok_ret()
    }

    fn handle_add_sub_rule(&self, key: &str) -> IpfOut {
        let raw = match self.parse_json_body() {
            Ok(v) => v,
            Err(e) => return self.bind_error(&e),
        };
        let mut sub: SubRule = match serde_json::from_value(raw) {
            Ok(s) => s,
            Err(e) => return self.bind_error(&e.to_string()),
        };
        let mut inner = self.m.inner.lock();
        let Some(rule_idx) = inner.policy.configuration.rule_list.iter().position(|r| r.key == key) else {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 3);
        };
        if let Err(out) = normalize_sub_rule_for(&mut inner, &mut sub, false) {
            return out;
        }
        let mut k = random_key(16);
        {
            let used: HashSet<String> = inner.policy.configuration.rule_list[rule_idx]
                .sub_rule_list
                .as_ref()
                .map(|v| v.iter().map(|s| s.key.clone()).collect())
                .unwrap_or_default();
            while used.contains(&k) {
                k = random_key(16);
            }
        }
        sub.key = k;
        let sub_key = sub.key.clone();
        {
            let rule = &mut inner.policy.configuration.rule_list[rule_idx];
            rule.sub_rule_list.get_or_insert_with(Vec::new).push(sub);
        }
        let mut fields = Map::new();
        fields.insert("accept".into(), Value::Bool(false));
        fields.insert("action".into(), Value::String("sub_added".into()));
        fields.insert("ruleKey".into(), Value::String(key.to_string()));
        fields.insert("subRuleKey".into(), Value::String(sub_key.clone()));
        self.m.append_rule_log_locked(&mut inner, key, &format!("sub_added {sub_key}"), fields);
        self.m.save_locked(&mut inner);
        self.ok_ret()
    }

    fn handle_get_sub_rule(&self, key: &str, sub_key: &str) -> IpfOut {
        let inner = self.m.inner.lock();
        let Some(rule) = self.find_rule_key_locked(&inner, key) else {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 3);
        };
        let sub = rule
            .sub_rule_list
            .as_ref()
            .and_then(|v| v.iter().find(|s| s.key == sub_key));
        let Some(sub) = sub else {
            return self.ret_msg_json(&format!("SubRuleNotFoundForKey [{sub_key}]"), 4);
        };
        IpfOut::Json(json!({
            "editRevision": sub_revision(sub),
            "ret": 0,
            "subRule": sub
        }))
    }

    fn handle_put_sub_rule(&self, key: &str, sub_key: &str) -> IpfOut {
        let raw = match self.parse_json_body() {
            Ok(v) => v,
            Err(e) => return self.bind_error(&e),
        };
        let obj = match raw.as_object() {
            Some(o) => o,
            None => return self.bind_error("expected object"),
        };
        let edit_rev = match obj.get("EditRevision") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(other) => {
                return self.bind_error(&format!(
                    "json: cannot unmarshal {} into Go struct field ipfilterSubRulePutRequest.EditRevision of type string",
                    json_type_name(other)
                ))
            }
        };
        // Decode the embedded subrule fields from the same object.
        let mut sub_val = raw.clone();
        if let Some(m) = sub_val.as_object_mut() {
            m.remove("EditRevision");
        }
        let mut next: SubRule = match serde_json::from_value(sub_val) {
            Ok(s) => s,
            Err(e) => return self.bind_error(&e.to_string()),
        };
        let mut inner = self.m.inner.lock();
        let Some(rule_idx) = inner.policy.configuration.rule_list.iter().position(|r| r.key == key) else {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 3);
        };
        let sub_idx = inner.policy.configuration.rule_list[rule_idx]
            .sub_rule_list
            .as_ref()
            .and_then(|v| v.iter().position(|s| s.key == sub_key));
        let Some(sub_idx) = sub_idx else {
            return self.ret_msg_json(&format!("SubRuleNotFoundForKey [{sub_key}]"), 3);
        };
        {
            let cur = &inner.policy.configuration.rule_list[rule_idx].sub_rule_list.as_ref().unwrap()[sub_idx];
            let cur_rev = sub_revision(cur);
            if edit_rev.is_empty() || edit_rev != cur_rev {
                return self.ret_msg_json("RuleEditConflict", 3);
            }
        }
        if !next.key.is_empty() && next.key != sub_key {
            return self.ret_msg_json("SubRuleConfigurationError key mismatch", 3);
        }
        if next.key.is_empty() {
            next.key = sub_key.to_string();
        }
        if let Err(out) = normalize_sub_rule_for(&mut inner, &mut next, true) {
            return out;
        }
        next.key = sub_key.to_string();
        inner.policy.configuration.rule_list[rule_idx].sub_rule_list.as_mut().unwrap()[sub_idx] = next;
        let mut fields = Map::new();
        fields.insert("accept".into(), Value::Bool(false));
        fields.insert("action".into(), Value::String("sub_updated".into()));
        fields.insert("ruleKey".into(), Value::String(key.to_string()));
        fields.insert("subRuleKey".into(), Value::String(sub_key.to_string()));
        self.m
            .append_rule_log_locked(&mut inner, key, &format!("sub_updated {sub_key}"), fields);
        self.m.save_locked(&mut inner);
        self.ok_ret()
    }

    fn handle_delete_sub_rule(&self, key: &str, sub_key: &str) -> IpfOut {
        let mut inner = self.m.inner.lock();
        let Some(rule_idx) = inner.policy.configuration.rule_list.iter().position(|r| r.key == key) else {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 3);
        };
        let pos = inner.policy.configuration.rule_list[rule_idx]
            .sub_rule_list
            .as_ref()
            .and_then(|v| v.iter().position(|s| s.key == sub_key));
        let Some(pos) = pos else {
            return self.ret_msg_json(&format!("SubRuleNotFoundForKey [{sub_key}]"), 3);
        };
        {
            let rule = &mut inner.policy.configuration.rule_list[rule_idx];
            if let Some(list) = rule.sub_rule_list.as_mut() {
                list.remove(pos);
                if list.is_empty() {
                    rule.sub_rule_list = None;
                }
            }
        }
        let mut fields = Map::new();
        fields.insert("accept".into(), Value::Bool(false));
        fields.insert("action".into(), Value::String("sub_removed".into()));
        fields.insert("ruleKey".into(), Value::String(key.to_string()));
        fields.insert("subRuleKey".into(), Value::String(sub_key.to_string()));
        self.m
            .append_rule_log_locked(&mut inner, key, &format!("sub_removed {sub_key}"), fields);
        self.m.save_locked(&mut inner);
        self.ok_ret()
    }

    fn handle_match_sub_rule(&self, key: &str, sub_key: &str) -> IpfOut {
        let raw = match self.parse_json_body() {
            Ok(v) => v,
            Err(e) => return self.bind_error(&e),
        };
        let ip_str = match raw.get("ip") {
            Some(Value::String(s)) => s.clone(),
            None | Some(Value::Null) => {
                return self.bind_error("json: cannot unmarshal null into Go struct field .ip of type string")
            }
            Some(other) => {
                return self.bind_error(&format!(
                    "json: cannot unmarshal {} into Go struct field .ip of type string",
                    json_type_name(other)
                ))
            }
        };
        let inner = self.m.inner.lock();
        let Some(rule) = self.find_rule_key_locked(&inner, key) else {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 3);
        };
        let Some(sub) = rule
            .sub_rule_list
            .as_ref()
            .and_then(|v| v.iter().find(|s| s.key == sub_key))
        else {
            return self.ret_msg_json(&format!("SubRuleNotFoundForKey [{sub_key}]"), 3);
        };
        let ip = match parse_ip_addr(ip_str.trim()) {
            Ok(ip) => ip,
            Err(_) => return self.ret_msg_json("InvalidIPAddress", 1),
        };
        let (matched, entry, exact) = rule_sub_matches_locked(&inner, sub, ip);
        let valid = sub_rule_valid(sub);
        let effective = matched && sub.enable && valid;
        let _ = entry;
        let _ = exact;
        IpfOut::Json(json!({
            "result": {
                "matched": matched,
                "effectiveMatched": effective,
                "enabled": sub.enable,
                "valid": valid,
                "type": sub.sub_type
            },
            "ret": 0
        }))
    }

    fn handle_enable_sub_rule(&self, key: &str, sub_key: &str, value: &str) -> IpfOut {
        let enable = value == "true";
        let mut inner = self.m.inner.lock();
        let Some(rule_idx) = inner.policy.configuration.rule_list.iter().position(|r| r.key == key) else {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 3);
        };
        let sub_pos = inner.policy.configuration.rule_list[rule_idx]
            .sub_rule_list
            .as_ref()
            .and_then(|v| v.iter().position(|s| s.key == sub_key));
        let Some(sub_pos) = sub_pos else {
            return self.ret_msg_json(&format!("SubRuleNotFoundForKey [{sub_key}]"), 3);
        };
        inner.policy.configuration.rule_list[rule_idx].sub_rule_list.as_mut().unwrap()[sub_pos].enable = enable;
        let (action, msg) = if enable {
            ("sub_enabled", format!("sub_enabled {sub_key}"))
        } else {
            ("sub_disabled", format!("sub_disabled {sub_key}"))
        };
        let mut fields = Map::new();
        fields.insert("accept".into(), Value::Bool(false));
        fields.insert("action".into(), Value::String(action.into()));
        fields.insert("ruleKey".into(), Value::String(key.to_string()));
        fields.insert("subRuleKey".into(), Value::String(sub_key.to_string()));
        self.m.append_rule_log_locked(&mut inner, key, &msg, fields);
        self.m.save_locked(&mut inner);
        self.ok_ret()
    }

    fn handle_rule_logs(&self, key: &str, stream_rule: &str) -> IpfOut {
        let _ = stream_rule;
        let inner = self.m.inner.lock();
        if self.find_rule_key_locked(&inner, key).is_none() {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 1);
        }
        let cursor = match self.q.get("cursor") {
            None | Some("") => i64::MAX,
            Some(s) => match s.parse::<i64>() {
                Ok(n) => n,
                Err(_) => return self.ret_msg_json("InvalidCursor", 1),
            },
        };
        let keywords = self.q.get_all("keyword");
        let mut items: Vec<Value> = Vec::new();
        if let Some(logs) = inner.logs.get(key) {
            let mut idx = logs.len();
            while idx > 0 {
                idx -= 1;
                let entry = &logs[idx];
                let seq = entry.seq.parse::<i64>().unwrap_or(0);
                if seq >= cursor {
                    continue;
                }
                if !keywords.is_empty() && !keywords.iter().any(|k| entry.msg.contains(k)) {
                    continue;
                }
                items.push(serde_json::to_value(entry).unwrap_or(Value::Null));
            }
        }
        IpfOut::Json(json!({
            "history": {"items": items, "partial": false},
            "ret": 0
        }))
    }

    // ---------------- rules members / remove exact / bulk ----------------

    fn handle_get_members(&self, key: &str, sub_key: &str) -> IpfOut {
        let inner = self.m.inner.lock();
        if self.find_rule_key_locked(&inner, key).is_none() {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 1);
        }
        let sub = inner
            .policy
            .configuration
            .rule_list
            .iter()
            .find(|r| r.key == key)
            .and_then(|r| r.sub_rule_list.as_ref())
            .and_then(|v| v.iter().find(|s| s.key == sub_key));
        let Some(sub) = sub else {
            return self.ret_msg_json(&format!("SubRuleNotFoundForKey [{sub_key}]"), 1);
        };
        if sub.sub_type != "txt" {
            return self.ret_msg_json("InvalidIPFilterMember", 1);
        }
        if self.q.get("format") == Some("text") {
            return IpfOut::Text {
                status: 200,
                content_type: "text/plain; charset=utf-8".into(),
                disposition: Some("attachment; filename=\"ipfilter-members.txt\"".into()),
                body: sub.ip_text_sets.clone(),
            };
        }
        let all = split_member_lines(&sub.ip_text_sets);
        let total = all.len();
        let offset_raw = if self.q.get("offset").map(|s| !s.is_empty()).unwrap_or(false) {
            self.q.int("offset")
        } else {
            0
        };
        let mut offset = offset_raw.max(0) as usize;
        if offset > total {
            offset = total;
        }
        let mut items: Vec<String> = all[offset..].to_vec();
        let search = self.q.get("search").unwrap_or("");
        if !search.is_empty() {
            items.retain(|it| it.contains(search));
        }
        let limit = self.q.int("limit");
        let mut next = 0usize;
        if limit > 0 && items.len() > limit as usize {
            next = offset + limit as usize;
            items.truncate(limit as usize);
        }
        let mut members = Map::new();
        members.insert("items".into(), json!(items));
        members.insert("total".into(), json!(total));
        if next > 0 {
            members.insert("next".into(), json!(next));
        }
        IpfOut::Json(json!({
            "members": Value::Object(members),
            "ret": 0,
            "revision": sub_revision(sub)
        }))
    }

    fn handle_put_members(&self, key: &str, sub_key: &str) -> IpfOut {
        let body = self.body_str();
        let mut inner = self.m.inner.lock();
        let Some(rule_idx) = inner.policy.configuration.rule_list.iter().position(|r| r.key == key) else {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 1);
        };
        let sub_pos = inner.policy.configuration.rule_list[rule_idx]
            .sub_rule_list
            .as_ref()
            .and_then(|v| v.iter().position(|s| s.key == sub_key));
        let Some(sub_pos) = sub_pos else {
            return self.ret_msg_json(&format!("SubRuleNotFoundForKey [{sub_key}]"), 1);
        };
        {
            let sub = &inner.policy.configuration.rule_list[rule_idx].sub_rule_list.as_ref().unwrap()[sub_pos];
            if sub.sub_type != "txt" {
                return self.ret_msg_json("IP filter members require a text subrule", 1);
            }
            let rev = self.q.get("revision").unwrap_or("");
            let cur = sub_revision(sub);
            if rev.is_empty() || rev != cur {
                return self.ret_msg_json("RuleEditConflict", 1);
            }
        }
        let lines = split_member_lines(&body);
        let mut flattened: Vec<String> = Vec::new();
        for line in &lines {
            for f in line.split_whitespace() {
                if parse_ip_entry(f).is_err() {
                    return self
                        .ret_msg_json(&ip_entry_error(f, String::new()), 1);
                }
                flattened.push(f.to_string());
            }
        }
        let old_sub = inner.policy.configuration.rule_list[rule_idx].sub_rule_list.as_ref().unwrap()[sub_pos].clone();
        let old_set: BTreeSet<String> = old_sub.ip_text_sets.split_whitespace().map(|f| f.to_string()).collect();
        let new_set: BTreeSet<String> = flattened.iter().cloned().collect();
        let added = new_set.difference(&old_set).count();
        let removed = old_set.difference(&new_set).count();
        let total = flattened.len();
        {
            let sub = &mut inner.policy.configuration.rule_list[rule_idx].sub_rule_list.as_mut().unwrap()[sub_pos];
            sub.ip_text_sets = flattened.join("\n");
            sub.member_source = "manual".into();
        }
        let now = Utc::now();
        let mut fields = Map::new();
        fields.insert("action".into(), Value::String("members_updated".into()));
        fields.insert("actor".into(), Value::String(self.actor()));
        fields.insert("added".into(), json!(added));
        fields.insert("removed".into(), json!(removed));
        fields.insert("ruleKey".into(), Value::String(key.to_string()));
        fields.insert("subKey".into(), Value::String(sub_key.to_string()));
        fields.insert("total".into(), json!(total));
        let msg = format!("updated {sub_key}: +{added} -{removed}");
        self.m.append_rule_log_locked(&mut inner, key, &msg, fields);
        self.m.save_locked(&mut inner);
        IpfOut::Json(json!({
            "update": {
                "ruleKey": key,
                "subRuleKey": sub_key,
                "added": added,
                "removed": removed,
                "total": total,
                "source": "manual",
                "at": fmt_rfc3339(&now)
            },
            "ret": 0
        }))
    }

    // ---------------- bans ----------------

    fn handle_add_ban(&self) -> IpfOut {
        let raw = match self.parse_json_body() {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterBan", 1),
        };
        let Some(obj) = raw.as_object() else {
            return self.ret_msg_json("InvalidIPFilterBan", 1);
        };
        let accept = match obj.get("accept") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return self.ret_msg_json("InvalidIPFilterBan", 1),
        };
        let memory_only = match obj.get("memoryOnly") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return self.ret_msg_json("InvalidIPFilterBan", 1),
        };
        let rule_key = match string_field_strict(obj, "ruleKey") {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterBan", 1),
        };
        let address = match string_field_strict(obj, "address") {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterBan", 1),
        };
        let reason = match string_field_strict(obj, "reason") {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterBan", 1),
        };
        let _entry_point = string_field_strict(obj, "entryPoint").unwrap_or_default();
        let _source_key = string_field_strict(obj, "sourceKey").unwrap_or_default();
        let request_id = match string_field_strict(obj, "requestId") {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterBan", 1),
        };
        let expires_at: Option<DateTime<Utc>> = match obj.get("expiresAt") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => match DateTime::parse_from_rfc3339(s) {
                Ok(d) => Some(d.with_timezone(&Utc)),
                Err(_) => return self.ret_msg_json("InvalidIPFilterBan", 1),
            },
            Some(_) => return self.ret_msg_json("InvalidIPFilterBan", 1),
        };
        if address.trim().is_empty() || request_id.trim().is_empty() {
            return self.ret_msg_json("InvalidIPFilterBan", 1);
        }
        let normalized = match normalize_ip_or_cidr(&address) {
            Ok(v) => v,
            Err(e) => return self.ret_msg_json(&e, 1),
        };
        let rule_key = if rule_key.is_empty() {
            "globalblacklist".to_string()
        } else {
            rule_key
        };
        let now = Utc::now();
        if let Some(exp) = expires_at {
            if exp <= now {
                return self.ret_msg_json("member expiry must be in the future", 1);
            }
        }
        let actor = self.actor();
        let mut inner = self.m.inner.lock();
        let Some(rule) = self.find_rule_key_locked(&inner, &rule_key).cloned() else {
            return self.ret_msg_json("IP filter member target action mismatch", 1);
        };
        let action_matches = accept == (rule.action == 0);
        if !action_matches {
            return self.ret_msg_json("IP filter member target action mismatch", 1);
        }
        let req_key = ban_request_storage_key("manual", "", &actor, &request_id);
        let req = BanRequest {
            rule_key: rule_key.clone(),
            address: normalized.clone(),
            source: "manual".into(),
            source_name: "ipfilter".into(),
            reason_code: "manual".into(),
            reason: reason.clone(),
            actor: actor.clone(),
            request_id: request_id.clone(),
            accept,
            expires_at,
        };
        if let Some(existing) = inner.ban_requests.get(&req_key) {
            let old = &existing.request;
            let same = old.rule_key == req.rule_key
                && old.address == req.address
                && old.source == req.source
                && old.source_name == req.source_name
                && old.reason_code == req.reason_code
                && old.reason == req.reason
                && old.actor == req.actor
                && old.request_id == req.request_id
                && old.accept == req.accept
                && old.expires_at == req.expires_at;
            if same {
                return IpfOut::Json(json!({"ban": existing.result, "ret": 0}));
            }
            return self.ret_msg_json("IP filter member request ID is already in use", 1);
        }
        let id = uuid::Uuid::new_v4().to_string();
        let ban = Ban {
            accept,
            rule_key: rule_key.clone(),
            address: normalized.clone(),
            source: "manual".into(),
            source_name: "ipfilter".into(),
            reason_code: "manual".into(),
            reason: reason.clone(),
            actor: actor.clone(),
            request_id: request_id.clone(),
            expires_at,
            firewall_expires_at: None,
            origin: "individual".into(),
            id: id.clone(),
            rule_name: rule.name.clone(),
            created_at: Some(now),
            updated_at: Some(now),
            ended_at: None,
            revision: 1,
        };
        if memory_only {
            inner.ban_memory_only.insert(id.clone());
        }
        inner.bans.push(ban.clone());
        inner.ban_requests.insert(
            req_key.clone(),
            BanRequestRecord {
                request: req,
                result: ban.clone(),
            },
        );
        if memory_only {
            inner.request_memory_only.insert(req_key);
        }
        let mut fields = Map::new();
        fields.insert("accept".into(), Value::Bool(ban.accept));
        fields.insert("action".into(), Value::String("added".into()));
        fields.insert("actor".into(), Value::String(actor.clone()));
        fields.insert("address".into(), Value::String(ban.address.clone()));
        fields.insert("expiresAt".into(), fmt_utc_opt(&ban.expires_at));
        fields.insert("memoryOnly".into(), Value::Bool(memory_only));
        fields.insert("reason".into(), Value::String(ban.reason.clone()));
        fields.insert("reasonCode".into(), Value::String(ban.reason_code.clone()));
        fields.insert("recordId".into(), Value::String(ban.id.clone()));
        fields.insert("ruleKey".into(), Value::String(ban.rule_key.clone()));
        fields.insert("source".into(), Value::String(ban.source.clone()));
        fields.insert("sourceKey".into(), Value::String(String::new()));
        fields.insert("sourceName".into(), Value::String(ban.source_name.clone()));
        let msg = format!(
            "added {} {} {} {} {}",
            ban.address, ban.source, ban.source_name, ban.reason_code, ban.reason
        );
        self.m.append_rule_log_locked(&mut inner, &rule_key, &msg, fields);
        self.m.save_locked(&mut inner);
        IpfOut::Json(json!({"ban": ban, "ret": 0}))
    }

    fn handle_patch_ban(&self, id: &str) -> IpfOut {
        let raw = match self.parse_json_body() {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterBan", 1),
        };
        let Some(obj) = raw.as_object() else {
            return self.ret_msg_json("InvalidIPFilterBan", 1);
        };
        let revision = match obj.get("revision") {
            Some(Value::Number(n)) if n.as_u64().is_some() => n.as_u64().unwrap(),
            Some(Value::Number(n)) if n.as_i64().map(|x| x > 0).unwrap_or(false) => n.as_i64().unwrap() as u64,
            _ => 0,
        };
        let action = match obj.get("action") {
            Some(Value::String(s)) => s.clone(),
            None | Some(Value::Null) => String::new(),
            _ => return self.ret_msg_json("InvalidIPFilterBan", 1),
        };
        let expires_at: Option<DateTime<Utc>> = match obj.get("expiresAt") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => match DateTime::parse_from_rfc3339(s) {
                Ok(d) => Some(d.with_timezone(&Utc)),
                Err(_) => return self.ret_msg_json("InvalidIPFilterBan", 1),
            },
            Some(_) => return self.ret_msg_json("InvalidIPFilterBan", 1),
        };
        let exact_only = obj.get("exactOnly").and_then(|v| v.as_bool()).unwrap_or(false);
        if revision == 0 || action.is_empty() {
            return self.ret_msg_json("InvalidIPFilterBan", 1);
        }
        let now = Utc::now();
        let mut inner = self.m.inner.lock();
        let Some(pos) = inner.bans.iter().position(|b| b.id == id) else {
            return self.ret_msg_json("IP filter ban changed or cannot be edited", 1);
        };
        {
            let b = &inner.bans[pos];
            if !ban_active(b, now) || b.revision != revision {
                return self.ret_msg_json("IP filter ban changed or cannot be edited", 1);
            }
            if exact_only && b.address.contains('/') {
                return self.ret_msg_json("IP filter ban changed or cannot be edited", 1);
            }
        }
        match action.as_str() {
            "removed" => {
                let (rule_key, msg, mut fields, ban_clone) = {
                    let b = &mut inner.bans[pos];
                    b.ended_at = Some(now);
                    b.updated_at = Some(now);
                    b.revision += 1;
                    let mut fields = Map::new();
                    fields.insert("accept".into(), Value::Bool(b.accept));
                    fields.insert("action".into(), Value::String("removed".into()));
                    fields.insert("actor".into(), Value::String(self.actor()));
                    fields.insert("address".into(), Value::String(b.address.clone()));
                    fields.insert("expiresAt".into(), Value::Null);
                    fields.insert("memoryOnly".into(), Value::Bool(false));
                    fields.insert("reason".into(), Value::String(b.reason.clone()));
                    fields.insert("reasonCode".into(), Value::String(b.reason_code.clone()));
                    fields.insert("recordId".into(), Value::String(b.id.clone()));
                    fields.insert("ruleKey".into(), Value::String(b.rule_key.clone()));
                    fields.insert("source".into(), Value::String(b.source.clone()));
                    fields.insert("sourceKey".into(), Value::String(String::new()));
                    fields.insert("sourceName".into(), Value::String(b.source_name.clone()));
                    let msg = format!(
                        "removed {} {} {} {} {}",
                        b.address, b.source, b.source_name, b.reason_code, b.reason
                    );
                    (b.rule_key.clone(), msg, fields, b.clone())
                };
                let _ = &mut fields;
                self.m.append_rule_log_locked(&mut inner, &rule_key, &msg, fields);
                self.m.save_locked(&mut inner);
                IpfOut::Json(json!({"ban": ban_clone, "ret": 0}))
            }
            "renewed" => {
                if let Some(exp) = expires_at {
                    if exp <= now {
                        return self.ret_msg_json("invalid IP filter ban change", 1);
                    }
                }
                let changed = {
                    let b = &inner.bans[pos];
                    b.address.contains('/')
                        || expires_at.is_none()
                        || b.expires_at.is_none()
                        || expires_at <= b.expires_at
                };
                if changed {
                    return self.ret_msg_json("renewal requires an exact address and a later expiry", 1);
                }
                let (rule_key, msg, fields, ban_clone) = {
                    let b = &mut inner.bans[pos];
                    b.expires_at = expires_at;
                    b.updated_at = Some(now);
                    b.revision += 1;
                    let mut fields = Map::new();
                    fields.insert("accept".into(), Value::Bool(b.accept));
                    fields.insert("action".into(), Value::String("renewed".into()));
                    fields.insert("actor".into(), Value::String(self.actor()));
                    fields.insert("address".into(), Value::String(b.address.clone()));
                    fields.insert("expiresAt".into(), fmt_utc_opt(&b.expires_at));
                    fields.insert("memoryOnly".into(), Value::Bool(false));
                    fields.insert("reason".into(), Value::String(b.reason.clone()));
                    fields.insert("reasonCode".into(), Value::String(b.reason_code.clone()));
                    fields.insert("recordId".into(), Value::String(b.id.clone()));
                    fields.insert("ruleKey".into(), Value::String(b.rule_key.clone()));
                    fields.insert("source".into(), Value::String(b.source.clone()));
                    fields.insert("sourceKey".into(), Value::String(String::new()));
                    fields.insert("sourceName".into(), Value::String(b.source_name.clone()));
                    let msg = format!(
                        "renewed {} {} {} {} {}",
                        b.address, b.source, b.source_name, b.reason_code, b.reason
                    );
                    (b.rule_key.clone(), msg, fields, b.clone())
                };
                self.m.append_rule_log_locked(&mut inner, &rule_key, &msg, fields);
                self.m.save_locked(&mut inner);
                IpfOut::Json(json!({"ban": ban_clone, "ret": 0}))
            }
            _ => self.ret_msg_json("invalid IP filter ban operation", 1),
        }
    }

    fn handle_member_records_or_summary(&self, key: &str) -> IpfOut {
        let is_summary = self.seg.len() == 3 && self.seg[2] == "summary";
        if key.is_empty() {
            // GET /member-records with ruleKey query
            let k = self.q.get_or("ruleKey", "");
            return self.member_records_inner(&k, is_summary);
        }
        self.member_records_inner(key, is_summary)
    }

    fn member_records_inner(&self, key: &str, is_summary: bool) -> IpfOut {
        let inner = self.m.inner.lock();
        if self.find_rule_key_locked(&inner, key).is_none() {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {key}"), 1);
        }
        let now = Utc::now();
        let mut items: Vec<&Ban> = active_bans_for_rule(&inner, key, now);
        items.sort_by(|a, b| a.id.cmp(&b.id));
        if is_summary {
            let arr: Vec<Value> = items.iter().map(|b| serde_json::to_value(b).unwrap_or(Value::Null)).collect();
            let count = arr.len();
            return IpfOut::Json(json!({
                "summary": {"count": count, "items": arr},
                "ret": 0
            }));
        }
        if let Some(cursor) = self.q.get("cursor").filter(|s| !s.is_empty()) {
            items.retain(|b| b.id.as_str() > cursor);
        }
        let arr: Vec<Value> = items.iter().map(|b| serde_json::to_value(b).unwrap_or(Value::Null)).collect();
        IpfOut::Json(json!({
            "members": {"items": arr},
            "ret": 0
        }))
    }

    fn handle_remove_bulk(&self, path_rule_key: Option<&str>) -> IpfOut {
        let raw = match self.parse_json_body() {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterMember", 1),
        };
        let Some(obj) = raw.as_object() else {
            return self.ret_msg_json("InvalidIPFilterMember", 1);
        };
        let scope = match obj.get("scope") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            _ => return self.ret_msg_json("InvalidIPFilterMember", 1),
        };
        let accept = match obj.get("accept") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(b)) => Some(*b),
            _ => return self.ret_msg_json("InvalidIPFilterMember", 1),
        };
        let mut selections: Vec<(String, u64)> = Vec::new();
        if let Some(items_val) = obj.get("items") {
            if !items_val.is_null() {
                let Some(arr) = items_val.as_array() else {
                    return self.ret_msg_json("InvalidIPFilterMember", 1);
                };
                for it in arr {
                    let Some(io) = it.as_object() else {
                        return self.ret_msg_json("InvalidIPFilterMember", 1);
                    };
                    let id = match io.get("id") {
                        Some(Value::String(s)) => s.clone(),
                        None | Some(Value::Null) => String::new(),
                        _ => return self.ret_msg_json("InvalidIPFilterMember", 1),
                    };
                    let rev = match io.get("revision") {
                        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
                        None | Some(Value::Null) => 0,
                        _ => return self.ret_msg_json("InvalidIPFilterMember", 1),
                    };
                    selections.push((id, rev));
                }
            }
        }
        // Rule key comes from the path for /member-records/{key}/remove, or
        // from the body for the /members/remove/bulk compatibility alias.
        let rule_key = match path_rule_key {
            Some(k) => k.to_string(),
            None => match obj.get("ruleKey") {
                Some(Value::String(s)) => s.clone(),
                None | Some(Value::Null) => String::new(),
                _ => return self.ret_msg_json("InvalidIPFilterMember", 1),
            },
        };
        let now = Utc::now();
        let actor = self.actor();
        let mut inner = self.m.inner.lock();
        let mut result = serde_json::Map::new();
        result.insert("removed".into(), json!(0));
        result.insert("skipped".into(), json!(0));
        let Some(rule) = self.find_rule_key_locked(&inner, &rule_key).cloned() else {
            return IpfOut::Json(json!({
                "msg": format!("RuleNotFoundForKey {rule_key}"),
                "result": result,
                "ret": 1
            }));
        };
        match scope.as_str() {
            "page" => {
                if selections.is_empty() || selections.len() > 50 || selections.len() > 256 {
                    return IpfOut::Json(json!({
                        "msg": "invalid IP filter member page",
                        "result": result,
                        "ret": 1
                    }));
                }
                if selections.iter().any(|(id, rev)| id.trim().is_empty() || *rev == 0) {
                    return IpfOut::Json(json!({
                        "msg": "invalid IP filter member selection",
                        "result": result,
                        "ret": 1
                    }));
                }
                let mut removed = 0i64;
                let mut skipped = 0i64;
                for (id, rev) in &selections {
                    if let Some(b) = inner.bans.iter_mut().find(|b| {
                        b.rule_key == rule_key
                            && b.id == *id
                            && b.revision == *rev
                            && ban_active(b, now)
                            && accept.map_or(true, |a| b.accept == a)
                    }) {
                        b.ended_at = Some(now);
                        b.updated_at = Some(now);
                        b.revision += 1;
                        removed += 1;
                    } else {
                        skipped += 1;
                    }
                }
                result.insert("removed".into(), json!(removed));
                result.insert("skipped".into(), json!(skipped));
                let mut fields = Map::new();
                fields.insert("action".into(), Value::String("bulk_removed".into()));
                fields.insert("actor".into(), Value::String(actor));
                fields.insert("partial".into(), Value::Bool(false));
                fields.insert("removed".into(), json!(removed));
                fields.insert("ruleKey".into(), Value::String(rule_key.clone()));
                fields.insert("scope".into(), Value::String("page".into()));
                fields.insert("skipped".into(), json!(skipped));
                let msg = format!("remove page: {removed} removed, {skipped} skipped");
                self.m.append_rule_log_locked(&mut inner, &rule_key, &msg, fields);
                self.m.save_locked(&mut inner);
                IpfOut::Json(json!({"result": result, "ret": 0}))
            }
            "all" => {
                if !selections.is_empty() {
                    return IpfOut::Json(json!({
                        "msg": "invalid IP filter clear selection",
                        "result": result,
                        "ret": 1
                    }));
                }
                if let Some(a) = accept {
                    if a != (rule.action == 0) {
                        return IpfOut::Json(json!({
                            "msg": "RuleEditConflict",
                            "result": result,
                            "ret": 1
                        }));
                    }
                }
                let mut removed = 0i64;
                let skipped = 0i64;
                for b in inner.bans.iter_mut() {
                    if b.rule_key == rule_key && ban_active(b, now) && accept.map_or(true, |a| b.accept == a) {
                        b.ended_at = Some(now);
                        b.updated_at = Some(now);
                        b.revision += 1;
                        removed += 1;
                    }
                }
                result.insert("removed".into(), json!(removed));
                result.insert("skipped".into(), json!(skipped));
                let mut fields = Map::new();
                fields.insert("action".into(), Value::String("bulk_removed".into()));
                fields.insert("actor".into(), Value::String(actor));
                fields.insert("partial".into(), Value::Bool(false));
                fields.insert("removed".into(), json!(removed));
                fields.insert("ruleKey".into(), Value::String(rule_key.clone()));
                fields.insert("scope".into(), Value::String("all".into()));
                fields.insert("skipped".into(), json!(skipped));
                let msg = format!("remove all: {removed} removed, {skipped} skipped");
                self.m.append_rule_log_locked(&mut inner, &rule_key, &msg, fields);
                self.m.save_locked(&mut inner);
                IpfOut::Json(json!({"result": result, "ret": 0}))
            }
            _ => IpfOut::Json(json!({
                "msg": "invalid IP filter removal scope",
                "result": result,
                "ret": 1
            })),
        }
    }

    fn handle_remove_exact(&self) -> IpfOut {
        let raw = match self.parse_json_body() {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterMember", 1),
        };
        let Some(obj) = raw.as_object() else {
            return self.ret_msg_json("InvalidIPFilterMember", 1);
        };
        let rule_key = match string_field_strict(obj, "ruleKey") {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterMember", 1),
        };
        let sub_key = match string_field_strict(obj, "subRuleKey") {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterMember", 1),
        };
        let address = match string_field_strict(obj, "address") {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterMember", 1),
        };
        let revision = match obj.get("revision") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(_) => return self.ret_msg_json("InvalidIPFilterMember", 1),
        };
        let accept = match obj.get("accept") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => return self.ret_msg_json("InvalidIPFilterMember", 1),
        };
        if rule_key.is_empty() {
            return self.ret_msg_json("InvalidIPFilterMember", 1);
        }
        let mut inner = self.m.inner.lock();
        let Some(rule_idx) = inner.policy.configuration.rule_list.iter().position(|r| r.key == rule_key) else {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {rule_key}"), 1);
        };
        let sub_pos = inner.policy.configuration.rule_list[rule_idx]
            .sub_rule_list
            .as_ref()
            .and_then(|v| v.iter().position(|s| s.key == sub_key));
        let Some(sub_pos) = sub_pos else {
            return self.ret_msg_json(&format!("SubRuleNotFoundForKey [{sub_key}]"), 1);
        };
        if address.contains('/') {
            return self.ret_msg_json("IP filter removal requires an exact IP member", 1);
        }
        let addr = match parse_ip_addr(address.trim()) {
            Ok(a) => a,
            Err(_) => return self.ret_msg_json("IP filter removal requires an exact IP member", 1),
        };
        let addr_s = addr.to_string();
        let current_sub = inner.policy.configuration.rule_list[rule_idx].sub_rule_list.as_ref().unwrap()[sub_pos].clone();
        let fields_list: Vec<String> = current_sub.ip_text_sets.split_whitespace().map(|s| s.to_string()).collect();
        let mut kept = Vec::new();
        let mut found = false;
        for f in &fields_list {
            if *f == addr_s {
                found = true;
                continue;
            }
            kept.push(f.clone());
        }
        if !found {
            return self.ret_msg_json("IP filter member no longer exists", 1);
        }
        let cur_rev = sub_revision(&current_sub);
        if revision.is_empty() || revision != cur_rev {
            return self.ret_msg_json("RuleEditConflict", 1);
        }
        if let Some(a) = accept {
            if a != (inner.policy.configuration.rule_list[rule_idx].action == 0) {
                return self.ret_msg_json("IP filter member target action mismatch", 1);
            }
        }
        {
            let sub = &mut inner.policy.configuration.rule_list[rule_idx].sub_rule_list.as_mut().unwrap()[sub_pos];
            sub.ip_text_sets = kept.join("\n");
            sub.member_source = "manual".into();
        }
        let rec_id = uuid::Uuid::new_v4().to_string();
        let mut fields = Map::new();
        fields.insert("accept".into(), Value::Bool(false));
        fields.insert("action".into(), Value::String("member_removed".into()));
        fields.insert("actor".into(), Value::String(self.actor()));
        fields.insert("address".into(), Value::String(addr_s.clone()));
        fields.insert("expiresAt".into(), Value::Null);
        fields.insert("memoryOnly".into(), Value::Bool(false));
        fields.insert("reason".into(), Value::String(String::new()));
        fields.insert("reasonCode".into(), Value::String("manual".into()));
        fields.insert("recordId".into(), Value::String(rec_id));
        fields.insert("ruleKey".into(), Value::String(rule_key.clone()));
        fields.insert("source".into(), Value::String("manual".into()));
        fields.insert("sourceKey".into(), Value::String(sub_key.to_string()));
        fields.insert("sourceName".into(), Value::String(String::new()));
        self.m.append_rule_log_locked(
            &mut inner,
            &rule_key,
            &format!("member_removed {addr_s} manual  manual"),
            fields,
        );
        self.m.save_locked(&mut inner);
        self.ok_ret()
    }

    fn handle_ban_history(&self) -> IpfOut {
        if let Some(cursor) = self.q.get("cursor") {
            if !cursor.is_empty() && cursor.parse::<i64>().is_err() {
                return self.ret_msg_json("invalid IP filter history cursor", 1);
            }
        }
        IpfOut::Json(json!({"history": {"items": []}, "ret": 0}))
    }

    fn handle_export_ban_history(&self) -> IpfOut {
        IpfOut::Text {
            status: 200,
            content_type: "application/x-ndjson".into(),
            disposition: Some("attachment; filename=ipfilter-legacy-history.ndjson".into()),
            body: String::new(),
        }
    }

    fn handle_get_ban_settings(&self) -> IpfOut {
        let inner = self.m.inner.lock();
        IpfOut::Json(json!({
            "settings": {
                "historyCapacity": inner.ban_settings.history_capacity,
                "historyDays": inner.ban_settings.history_days
            },
            "ret": 0
        }))
    }

    fn handle_put_ban_settings(&self) -> IpfOut {
        let raw = match self.parse_json_body() {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterBan", 1),
        };
        let Some(obj) = raw.as_object() else {
            return self.ret_msg_json("InvalidIPFilterBan", 1);
        };
        let history_capacity = obj.get("historyCapacity").and_then(|v| v.as_i64()).unwrap_or(0);
        let history_days = obj.get("historyDays").and_then(|v| v.as_i64()).unwrap_or(0);
        let auto_present = obj.contains_key("automatic");
        let mut automatic_val = Value::Null;
        if let Some(v) = obj.get("automatic") {
            if !v.is_null() {
                let Some(am) = v.as_object() else {
                    return self.ret_msg_json("InvalidIPFilterBan", 1);
                };
                for (_k, av) in am {
                    let Some(entry) = av.as_object() else {
                        return self.ret_msg_json("InvalidIPFilterBan", 1);
                    };
                    if let Some(rk) = entry.get("ruleKey") {
                        if !rk.is_string() && !rk.is_null() {
                            return self.ret_msg_json("InvalidIPFilterBan", 1);
                        }
                    }
                    if let Some(secs) = entry.get("seconds") {
                        if !secs.is_number() && !secs.is_null() {
                            return self.ret_msg_json("InvalidIPFilterBan", 1);
                        }
                    }
                }
                automatic_val = v.clone();
            }
        }
        if history_days <= 0 || history_capacity <= 0 {
            return self.ret_msg_json("invalid IP filter history settings", 1);
        }
        let mut inner = self.m.inner.lock();
        inner.ban_settings.history_capacity = history_capacity;
        inner.ban_settings.history_days = history_days;
        if auto_present {
            inner.ban_settings.automatic = automatic_val;
        }
        self.m.save_locked(&mut inner);
        self.ok_ret()
    }

    // ---------------- collections ----------------

    fn handle_collections_list(&self) -> IpfOut {
        let inner = self.m.inner.lock();
        let mut list: Vec<&Collection> = inner.collections.values().collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        let arr: Vec<Value> = list.iter().map(|c| serde_json::to_value(c).unwrap_or(Value::Null)).collect();
        IpfOut::Json(json!({"collections": arr, "ret": 0}))
    }

    fn handle_collection_get(&self, id: &str) -> IpfOut {
        let inner = self.m.inner.lock();
        let Some(c) = inner.collections.get(id) else {
            return self.ret_msg_json("IP filter collection not found", 1);
        };
        IpfOut::Json(json!({"collection": c, "ret": 0}))
    }

    fn handle_collection_members(&self, id: &str) -> IpfOut {
        let inner = self.m.inner.lock();
        let Some(c) = inner.collections.get(id) else {
            return self.ret_msg_json("IP filter collection not found", 1);
        };
        IpfOut::Json(json!({
            "members": {"items": [], "total": 0},
            "ret": 0,
            "revision": c.revision
        }))
    }

    fn handle_collection_put(&self, id: &str) -> IpfOut {
        let raw = match self.parse_json_body() {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterCollection", 1),
        };
        let Some(obj) = raw.as_object() else {
            return self.ret_msg_json("InvalidIPFilterCollection", 1);
        };
        let name = string_field_strict(obj, "name").unwrap_or_default();
        let source = string_field_strict(obj, "source").unwrap_or_default();
        let mut members_text = String::new();
        if let Some(m) = obj.get("members") {
            members_text = value_to_any_string(m);
        }
        let revision = match obj.get("revision") {
            Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
            _ => 0,
        };
        if name.trim().is_empty() {
            return self.ret_msg_json("InvalidIPFilterCollection", 1);
        }
        if !source.is_empty() && source != "manual" && source != "subscription" {
            return self.ret_msg_json("invalid IP filter collection source", 1);
        }
        let lines = split_member_lines(&members_text);
        for line in &lines {
            for f in line.split_whitespace() {
                let raw_field = f.trim();
                if let Err(e) = parse_ip_entry(raw_field) {
                    let msg = if raw_field.contains('/') {
                        format!("ParsePrefix(\"{raw_field}\"): unable to parse IP")
                    } else {
                        let _ = e;
                        format!("ParseAddr(\"{raw_field}\"): unable to parse IP")
                    };
                    return self.ret_msg_json(&msg, 1);
                }
            }
        }
        let mut inner = self.m.inner.lock();
        let Some(c) = inner.collections.get_mut(id) else {
            return self.ret_msg_json("IP filter collection changed", 1);
        };
        if c.revision != revision {
            return self.ret_msg_json("IP filter collection changed", 1);
        }
        c.name = name;
        c.source = source;
        c.revision += 1;
        c.members = lines.len() as i64;
        c.updated = Some(Utc::now());
        c.digest = sha256_hex(members_text.as_bytes());
        self.m.save_locked(&mut inner);
        self.ok_ret()
    }

    fn handle_collection_bind(&self, id: &str) -> IpfOut {
        let raw = match self.parse_json_body() {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterCollection", 1),
        };
        let Some(obj) = raw.as_object() else {
            return self.ret_msg_json("InvalidIPFilterCollection", 1);
        };
        let rule_key = match string_field_strict(obj, "ruleKey") {
            Ok(v) => v,
            Err(_) => return self.ret_msg_json("InvalidIPFilterCollection", 1),
        };
        let remark = string_field_strict(obj, "remark").unwrap_or_default();
        if rule_key.trim().is_empty() {
            return self.ret_msg_json("InvalidIPFilterCollection", 1);
        }
        let mut inner = self.m.inner.lock();
        if !inner.collections.contains_key(id) {
            return self.ret_msg_json("IP filter collection not found", 1);
        }
        let Some(rule_idx) = inner.policy.configuration.rule_list.iter().position(|r| r.key == rule_key) else {
            return self.ret_msg_json(&format!("RuleNotFoundForKey {rule_key}"), 1);
        };
        let mut key = random_key(16);
        {
            let used: HashSet<String> = inner.policy.configuration.rule_list[rule_idx]
                .sub_rule_list
                .as_ref()
                .map(|v| v.iter().map(|s| s.key.clone()).collect())
                .unwrap_or_default();
            while used.contains(&key) {
                key = random_key(16);
            }
        }
        let sub = SubRule {
            key: key.clone(),
            enable: true,
            remark,
            sub_type: "collection".into(),
            long_term_valid: true,
            collection_key: id.to_string(),
            member_source: "manual".into(),
            ..Default::default()
        };
        inner.policy.configuration.rule_list[rule_idx]
            .sub_rule_list
            .get_or_insert_with(Vec::new)
            .push(sub);
        self.m.save_locked(&mut inner);
        IpfOut::Json(json!({"Key": key, "ret": 0}))
    }

    // ---------------- auto record / port trap conf ----------------

    fn handle_get_auto_record(&self) -> IpfOut {
        let inner = self.m.inner.lock();
        let cfg = inner
            .policy
            .configuration
            .auto_record_ip_configure
            .clone()
            .unwrap_or_else(default_auto_record);
        IpfOut::Json(json!({"configure": cfg, "ret": 0}))
    }

    fn handle_put_auto_record(&self) -> IpfOut {
        let raw = match self.parse_json_body() {
            Ok(v) => v,
            Err(_) => return IpfOut::RawJsonStatus(400, json!({"msg":"修改请求解析出错","ret":2})),
        };
        let Some(obj) = raw.as_object() else {
            return IpfOut::RawJsonStatus(400, json!({"msg":"修改请求解析出错","ret":2}));
        };
        let mut enable = false;
        let mut safe_url = String::new();
        let mut basic_account = String::new();
        let mut basic_password = String::new();
        // Parse wrapper shape by scanning; unknown keys ignored.
        if let Some(v) = obj.get("Enable") {
            match v {
                Value::Bool(b) => enable = *b,
                _ => return IpfOut::RawJsonStatus(400, json!({"msg":"修改请求解析出错","ret":2})),
            }
        }
        if let Some(v) = obj.get("SafeURL") {
            safe_url = value_to_any_string(v);
        }
        if let Some(v) = obj.get("BasicAccount") {
            basic_account = value_to_any_string(v);
        }
        if let Some(v) = obj.get("BasicPassword") {
            basic_password = value_to_any_string(v);
        }
        if enable && (basic_account.is_empty() || basic_password.is_empty()) {
            return self.ret_msg_json("UsernameOrPasswordCannotBeEmpty", 1);
        }
        let mut inner = self.m.inner.lock();
        inner.policy.configuration.auto_record_ip_configure = Some(AutoRecordConfig {
            enable,
            safe_url,
            basic_account,
            basic_password,
        });
        self.m.save_locked(&mut inner);
        self.ok_ret()
    }

    fn handle_get_port_trap_conf(&self) -> IpfOut {
        let inner = self.m.inner.lock();
        let validation = default_allow_validation(&inner.port_config);
        IpfOut::Json(json!({
            "configure": inner.port_config,
            "defaultAllowIPsValidation": validation,
            "ret": 0
        }))
    }

    fn handle_put_port_trap_conf(&self) -> IpfOut {
        let mut raw = match self.parse_json_body() {
            Ok(v) => v,
            Err(e) => return self.bind_error_ret1(&e),
        };
        // Legacy compatibility: earlier deployments posted {"configure": {...}}.
        if let Some(obj) = raw.as_object() {
            if !obj.contains_key("Enable") && !obj.contains_key("TCPPorts") {
                if let Some(inner) = obj.get("configure").or_else(|| obj.get("Configure")) {
                    if inner.is_object() {
                        raw = inner.clone();
                    }
                }
            }
        }
        let cfg: PortTrapConfig = match parse_port_trap_config(&raw) {
            Ok(c) => c,
            Err(e) => return self.bind_error_ret1(&e),
        };
        if let Err(msg) = validate_port_trap_config(&cfg) {
            return self.ret_msg_json(&msg, 2);
        }
        self.m.apply_port_trap_config(&cfg);
        self.ok_ret()
    }

    // ---------------- porttrap runtime endpoints ----------------

    fn handle_port_trap(&self, seg: &[&str]) -> IpfOut {
        if seg.len() == 2 && seg[0] == "exact" && self.method == "DELETE" {
            return self.handle_remove_exact_trap(seg[1]);
        }
        if seg.len() == 1 && seg[0] == "stats" && self.method == "GET" {
            return self.handle_port_trap_stats();
        }
        if seg.len() == 2 && seg[0] == "stats" && seg[1] == "reset" && self.method == "POST" {
            let mut inner = self.m.inner.lock();
            inner.port_stats.total_capture_count = 0;
            inner.port_stats.unique_ip_count = 0;
            self.m.save_port_trap_locked(&mut inner);
            return self.ok_ret();
        }
        if seg.len() >= 1 && seg[0] == "logs" {
            if seg.len() == 1 && self.method == "GET" {
                return self.handle_port_trap_logs();
            }
            if seg.len() == 2 && seg[1] == "last" && self.method == "GET" {
                return self.handle_port_trap_logs_last();
            }
            return IpfOut::Plain(404, "Are you ok？\n".into());
        }
        if seg.len() >= 1 && seg[0] == "blockedips" {
            return self.handle_port_trap_blocked(&seg[1..]);
        }
        IpfOut::Plain(404, "Are you ok？\n".into())
    }

    fn handle_port_trap_blocked(&self, seg: &[&str]) -> IpfOut {
        if seg.is_empty() && self.method == "GET" {
            return self.handle_blocked_ips_list(false);
        }
        if seg.len() == 1 && seg[0] == "search" && self.method == "GET" {
            return self.handle_blocked_ips_list(true);
        }
        if seg.len() == 1 && seg[0] == "stats" && self.method == "GET" {
            return self.handle_blocked_ips_stats();
        }
        if seg.len() == 1 && seg[0] == "export" && self.method == "GET" {
            return self.handle_blocked_ips_export();
        }
        if seg.len() == 1 && seg[0] == "refresh-ipinfo" && self.method == "POST" {
            return IpfOut::Json(json!({"count": 0, "ret": 0}));
        }
        if seg.len() == 1 && seg[0] == "batch-delete" && self.method == "POST" {
            return self.handle_blocked_ips_batch_delete();
        }
        if seg.len() == 1 && seg[0] == "clear" && self.method == "POST" {
            return self.handle_blocked_ips_clear();
        }
        if seg.len() == 1 && self.method == "GET" {
            return self.handle_blocked_ip_get(seg[0]);
        }
        if seg.len() == 1 && self.method == "DELETE" {
            return self.handle_blocked_ip_delete(seg[0]);
        }
        IpfOut::Plain(404, "Are you ok？\n".into())
    }

    fn handle_port_trap_stats(&self) -> IpfOut {
        let inner = self.m.inner.lock();
        let listener_count = self.m.listeners.lock().len() as i64;
        let stats = PortStats {
            running: inner.port_config.enable,
            tcp_listener_count: listener_count,
            udp_listener_count: 0,
            total_capture_count: inner.port_stats.total_capture_count,
            unique_ip_count: inner.blocked_ips.len() as i64,
        };
        IpfOut::Json(json!({"stats": stats, "ret": 0}))
    }

    fn handle_port_trap_logs(&self) -> IpfOut {
        let inner = self.m.inner.lock();
        let total = inner.port_logs.len();
        let page = if self.q.int("page") > 0 { self.q.int("page") } else { 1 };
        let mut page_size = self.q.int("pageSize");
        if page_size <= 0 {
            page_size = 20;
        }
        if page_size > 100 {
            page_size = 100;
        }
        let start = ((page - 1) * page_size).max(0) as usize;
        let end = (start + page_size as usize).min(total);
        let mut items: Vec<Value> = Vec::new();
        let mut idx = total;
        while idx > start && idx > 0 {
            idx -= 1;
            if idx < end {
                items.push(serde_json::to_value(&inner.port_logs[idx]).unwrap_or(Value::Null));
            }
        }
        // The loop above produces entries [total-1 .. start]; pagination slice
        // needs start/end in newest-first order.
        let flat: Vec<&PortLog> = inner.port_logs.iter().rev().collect();
        let _ = items;
        let slice: Value = if start < flat.len() && end > start {
            Value::Array(
                flat[start..end.min(flat.len())]
                    .iter()
                    .map(|e| serde_json::to_value(*e).unwrap_or(Value::Null))
                    .collect(),
            )
        } else {
            Value::Null
        };
        IpfOut::Json(json!({
            "logs": slice,
            "page": page,
            "pageSize": page_size,
            "ret": 0,
            "total": total
        }))
    }

    fn handle_port_trap_logs_last(&self) -> IpfOut {
        let inner = self.m.inner.lock();
        let items: Option<Vec<Value>> = if inner.port_logs.is_empty() {
            None
        } else {
            Some(
                inner
                    .port_logs
                    .iter()
                    .map(|e| serde_json::to_value(e).unwrap_or(Value::Null))
                    .collect(),
            )
        };
        IpfOut::Json(json!({"logs": items, "ret": 0}))
    }

    fn blocked_filtered_ips(&self, inner: &Inner, search: &str, search_type: &str) -> Vec<PortBlocked> {
        let mut out: Vec<PortBlocked> = Vec::new();
        for b in inner.blocked_ips.values() {
            if search.is_empty()
                || (search_type == "exact" && b.ip == search)
                || (search_type != "exact" && b.ip.contains(search))
            {
                out.push(b.clone());
            }
        }
        out
    }

    fn handle_blocked_ips_list(&self, search_mode: bool) -> IpfOut {
        let page = if self.q.int("page") > 0 { self.q.int("page") } else { 1 };
        let mut page_size = self.q.int("pageSize");
        if page_size <= 0 {
            page_size = 20;
        }
        if page_size > 100 {
            page_size = 100;
        }
        let inner = self.m.inner.lock();
        let mut filtered: Vec<PortBlocked> = if !search_mode {
            inner.blocked_ips.values().cloned().collect()
        } else {
            let search = self.q.get_or("q", "");
            let mut search_type = self.q.get_or("searchType", "");
            if search_type != "exact" && search_type != "fuzzy" {
                search_type = "fuzzy".into();
            }
            self.blocked_filtered_ips(&inner, &search, &search_type)
        };
        let total = filtered.len();
        let start = ((page - 1) * page_size).max(0) as usize;
        let end = (start + page_size as usize).min(total);
        let ips: Value = if start < total && start < filtered.len() {
            Value::Array(
                filtered[start..end.min(filtered.len())]
                    .iter()
                    .map(|b| serde_json::to_value(b).unwrap_or(Value::Null))
                    .collect(),
            )
        } else {
            Value::Null
        };
        let _ = &mut filtered;
        if search_mode {
            let search = self.q.get_or("q", "");
            let mut search_type = self.q.get_or("searchType", "");
            if search_type != "exact" && search_type != "fuzzy" {
                search_type = "fuzzy".into();
            }
            IpfOut::Json(json!({
                "ips": ips,
                "page": page,
                "pageSize": page_size,
                "query": search,
                "ret": 0,
                "searchType": search_type,
                "total": total
            }))
        } else {
            IpfOut::Json(json!({
                "ips": ips,
                "page": page,
                "pageSize": page_size,
                "ret": 0,
                "total": total
            }))
        }
    }

    fn handle_blocked_ips_stats(&self) -> IpfOut {
        let inner = self.m.inner.lock();
        let mut ports: BTreeMap<String, i64> = BTreeMap::new();
        let mut protocols: BTreeMap<String, i64> = BTreeMap::new();
        for b in inner.blocked_ips.values() {
            *ports.entry(b.port.to_string()).or_insert(0) += 1;
            *protocols.entry(b.protocol.clone()).or_insert(0) += 1;
        }
        IpfOut::Json(json!({
            "ret": 0,
            "stats": {
                "ports": ports,
                "protocols": protocols,
                "total": inner.blocked_ips.len()
            }
        }))
    }

    fn handle_blocked_ips_export(&self) -> IpfOut {
        let inner = self.m.inner.lock();
        let records: Value = if inner.blocked_ips.is_empty() {
            Value::Null
        } else {
            Value::Array(
                inner
                    .blocked_ips
                    .values()
                    .map(|b| serde_json::to_value(b).unwrap_or(Value::Null))
                    .collect(),
            )
        };
        IpfOut::Json(json!({"records": records, "ret": 0, "total": inner.blocked_ips.len()}))
    }

    fn handle_blocked_ip_get(&self, ip: &str) -> IpfOut {
        let inner = self.m.inner.lock();
        let Some(rec) = inner.blocked_ips.get(ip) else {
            return self.ret_msg_json("IP not found in records", 3);
        };
        IpfOut::Json(json!({"record": rec, "ret": 0}))
    }

    fn handle_blocked_ip_delete(&self, ip: &str) -> IpfOut {
        let mut inner = self.m.inner.lock();
        inner.blocked_ips.remove(ip);
        append_port_log_locked(&mut inner, &format!("Deleted IP record: {ip}"), "info");
        recompute_port_stats_locked(&mut inner);
        self.m.save_locked(&mut inner);
        self.ok_ret()
    }

    fn handle_remove_exact_trap(&self, ip: &str) -> IpfOut {
        let mut inner = self.m.inner.lock();
        if !inner.blocked_ips.contains_key(ip) {
            return self.ret_msg_json("InvalidIPFilterMember", 1);
        }
        inner.blocked_ips.remove(ip);
        append_port_log_locked(&mut inner, &format!("Deleted IP record: {ip}"), "info");
        recompute_port_stats_locked(&mut inner);
        self.m.save_locked(&mut inner);
        self.ok_ret()
    }

    fn handle_blocked_ips_clear(&self) -> IpfOut {
        let mut inner = self.m.inner.lock();
        let deleted = inner.blocked_ips.len();
        inner.blocked_ips.clear();
        append_port_log_locked(&mut inner, &format!("Deleted {deleted} IP records"), "info");
        recompute_port_stats_locked(&mut inner);
        self.m.save_locked(&mut inner);
        self.ok_ret()
    }

    fn handle_blocked_ips_batch_delete(&self) -> IpfOut {
        let raw = match self.parse_json_body() {
            Ok(v) => v,
            Err(_) => return IpfOut::RawJsonStatus(400, json!({"msg":"Invalid request","ret":2})),
        };
        let Some(obj) = raw.as_object() else {
            return IpfOut::RawJsonStatus(400, json!({"msg":"Invalid request","ret":2}));
        };
        let mut key_val: Option<&Value> = None;
        for (k, v) in obj {
            if k.eq_ignore_ascii_case("ips") {
                key_val = Some(v);
                break;
            }
        }
        let Some(v) = key_val else {
            return IpfOut::RawJsonStatus(400, json!({"msg":"Invalid request","ret":2}));
        };
        let arr = match v.as_array() {
            Some(a) => a,
            None => return IpfOut::RawJsonStatus(400, json!({"msg":"Invalid request","ret":2})),
        };
        let mut ips: Vec<String> = Vec::new();
        for it in arr {
            match it {
                Value::String(s) => ips.push(s.clone()),
                _ => return IpfOut::RawJsonStatus(400, json!({"msg":"Invalid request","ret":2})),
            }
        }
        if ips.is_empty() {
            return self.ret_msg_json("IPs list is empty", 1);
        }
        let mut inner = self.m.inner.lock();
        let mut deleted = 0i64;
        for ip in &ips {
            if inner.blocked_ips.remove(ip).is_some() {
                deleted += 1;
            }
        }
        append_port_log_locked(&mut inner, &format!("Deleted {deleted} IP records"), "info");
        recompute_port_stats_locked(&mut inner);
        self.m.save_locked(&mut inner);
        IpfOut::Json(json!({"deletedCount": deleted, "ret": 0}))
    }

    // ---------------- diagnose / portal ----------------

    fn handle_diagnose(&self) -> IpfOut {
        let ip_str = self.q.get("ip").unwrap_or("").trim().to_string();
        let ip = match parse_ip_addr(&ip_str) {
            Ok(ip) => ip,
            Err(_) => return self.ret_msg_json("invalid IP address", 1),
        };
        let rule_key = {
            let k = self.q.get_or("ruleKey", "");
            if k.is_empty() {
                "globalblacklist".to_string()
            } else {
                k
            }
        };
        let now = Utc::now();
        let inner = self.m.inner.lock();
        let mut matches: Vec<Value> = Vec::new();
        for rule in &inner.policy.configuration.rule_list {
            let Some(subs) = rule.sub_rule_list.as_ref() else { continue };
            for sub in subs {
                if sub.sub_type == "ip_info_keyword" {
                    let source = if sub.ip_info_keyword_filter.source.is_empty() {
                        "basic"
                    } else {
                        sub.ip_info_keyword_filter.source.as_str()
                    };
                    matches.push(json!({
                        "ruleKey": rule.key,
                        "ruleName": rule.name,
                        "subRuleKey": sub.key,
                        "subRuleName": sub.remark,
                        "type": sub.sub_type,
                        "action": rule.action,
                        "effective": false,
                        "source": source,
                        "lookup": "unavailable"
                    }));
                    continue;
                }
                let (matched, entry, exact) = rule_sub_matches_locked(&inner, sub, ip);
                if !matched {
                    continue;
                }
                let eff = sub.enable && sub_rule_valid(sub);
                let mut obj = Map::new();
                if !sub.long_term_valid && sub.valid_timestamp > 0 {
                    obj.insert("deadline".into(), json!(sub.valid_timestamp));
                }
                obj.insert("ruleKey".into(), json!(rule.key));
                obj.insert("ruleName".into(), json!(rule.name));
                obj.insert("subRuleKey".into(), json!(sub.key));
                obj.insert("subRuleName".into(), json!(sub.remark));
                obj.insert("type".into(), json!(sub.sub_type));
                obj.insert("action".into(), json!(rule.action));
                obj.insert("effective".into(), json!(eff));
                if !entry.is_empty() {
                    obj.insert("address".into(), json!(entry));
                }
                if exact {
                    obj.insert("exact".into(), json!(true));
                }
                if exact && sub.sub_type == "txt" {
                    obj.insert("editable".into(), json!(true));
                }
                let rev = sub_revision(sub);
                if !rev.is_empty() {
                    obj.insert("revision".into(), json!(rev));
                }
                matches.push(Value::Object(obj));
            }
        }
        let bans: Vec<Value> = inner
            .bans
            .iter()
            .filter(|b| ban_active(b, now) && ban_matches_ip(b, ip))
            .map(|b| serde_json::to_value(b).unwrap_or(Value::Null))
            .collect();
        let rule = inner
            .policy
            .configuration
            .rule_list
            .iter()
            .find(|r| r.key == rule_key);
        let available = rule.is_some();
        let mut allowed = false;
        let mut explicit_allowed = false;
        if let Some(rule) = rule {
            let mut global_deny_match = false;
            let mut global_deny_ban = false;
            let mut rule_deny_match = false;
            let mut rule_deny_ban = false;
            let mut rule_allow_match = false;
            let mut rule_allow_ban = false;
            for mt in &matches {
                let Some(m) = mt.as_object() else { continue };
                if m.get("type").and_then(|v| v.as_str()) == Some("ip_info_keyword") {
                    continue;
                }
                if m.get("effective").and_then(|v| v.as_bool()) != Some(true) {
                    continue;
                }
                let mk = m.get("ruleKey").and_then(|v| v.as_str()).unwrap_or("");
                let ma = m.get("action").and_then(|v| v.as_i64()).unwrap_or(0);
                if mk == "globalblacklist" && ma != 0 {
                    global_deny_match = true;
                }
                if mk == rule_key {
                    if ma == 0 {
                        rule_allow_match = true;
                    } else {
                        rule_deny_match = true;
                    }
                }
            }
            for bv in &bans {
                let Some(b) = bv.as_object() else { continue };
                let bk = b.get("ruleKey").and_then(|v| v.as_str()).unwrap_or("");
                let ba = b.get("accept").and_then(|v| v.as_bool()).unwrap_or(false);
                if bk == "globalblacklist" && !ba {
                    global_deny_ban = true;
                }
                if bk == rule_key {
                    if ba {
                        rule_allow_ban = true;
                    } else {
                        rule_deny_ban = true;
                    }
                }
            }
            let overall_allowed = !(global_deny_ban || global_deny_match);
            if rule.action == 0 {
                explicit_allowed = rule_allow_match || rule_allow_ban;
                allowed = overall_allowed && explicit_allowed;
            } else {
                let rule_deny = rule_deny_match || rule_deny_ban;
                allowed = overall_allowed && !rule_deny;
                explicit_allowed = !rule_deny;
            }
        }
        IpfOut::Json(json!({
            "diagnosis": {
                "ip": ip.to_string(),
                "ruleKey": rule_key,
                "allowed": allowed,
                "explicitAllowed": explicit_allowed,
                "available": available,
                "matches": matches,
                "bans": bans
            },
            "ret": 0
        }))
    }

    fn handle_portal_target(&self) -> IpfOut {
        let rule_key = self.q.get_or("rule", "");
        let sub_key = self.q.get_or("sub", "");
        let accept = self.q.get("accept") == Some("true");
        let inner = self.m.inner.lock();
        let mut target = Map::new();
        target.insert("rule".into(), json!(rule_key));
        target.insert("accept".into(), json!(accept));
        target.insert("view".into(), json!(true));
        target.insert("add".into(), json!(true));
        target.insert("remove".into(), json!(true));
        target.insert("name".into(), json!(""));
        target.insert("type".into(), json!(""));
        target.insert("available".into(), json!(false));
        if !sub_key.is_empty() {
            target.insert("sub".into(), json!(sub_key));
        }
        if let Some(rule) = inner
            .policy
            .configuration
            .rule_list
            .iter()
            .find(|r| r.key == rule_key)
        {
            if accept == (rule.action == 0) {
                if sub_key.is_empty() {
                    target.insert("name".into(), json!(rule.name));
                    target.insert("type".into(), json!("members"));
                    target.insert("available".into(), json!(true));
                } else if let Some(sub) = rule
                    .sub_rule_list
                    .as_ref()
                    .and_then(|v| v.iter().find(|s| s.key == sub_key))
                {
                    target.insert("name".into(), json!(format!("{} / {}", rule.name, sub.remark)));
                    target.insert("type".into(), json!(sub.sub_type));
                    target.insert("available".into(), json!(true));
                }
            }
        }
        IpfOut::Json(json!({"ret": 0, "target": target}))
    }
}

// ---------------------------------------------------------------------------
// Shared handler helpers outside ApiCtx
// ---------------------------------------------------------------------------

fn string_field_strict(obj: &Map<String, Value>, key: &str) -> Result<String, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(other) => Err(format!("json: cannot unmarshal {} into Go struct field .{key} of type string", json_type_name(other))),
    }
}

fn parse_port_trap_config(raw: &Value) -> Result<PortTrapConfig, String> {
    let Some(obj) = raw.as_object() else {
        return Err("json: cannot unmarshal value into Go value of type ipfilterPortTrapConfig".into());
    };
    let mut cfg = PortTrapConfig::default();
    // Reset defaults Option fields to None to emulate Go nil slices on missing.
    cfg.tcp_ports = None;
    cfg.udp_ports = None;
    cfg.allow_rule_keys = None;
    cfg.default_allow_ips = None;
    cfg.webhook_headers = None;
    cfg.webhook_success_content = None;
    let get_bool = |o: &Map<String, Value>, k: &str| -> Result<bool, String> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(v) => Err(format!("json: cannot unmarshal {} into Go struct field ipfilterPortTrapConfig.{k} of type bool", json_type_name(v))),
        }
    };
    let get_str = |o: &Map<String, Value>, k: &str| -> Result<String, String> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(v) => Err(format!("json: cannot unmarshal {} into Go struct field ipfilterPortTrapConfig.{k} of type string", json_type_name(v))),
        }
    };
    let get_int = |o: &Map<String, Value>, k: &str| -> Result<i64, String> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(0),
            Some(Value::Number(n)) => n
                .as_i64()
                .ok_or_else(|| format!("json: cannot unmarshal number into Go struct field ipfilterPortTrapConfig.{k} of type int")),
            Some(v) => Err(format!("json: cannot unmarshal {} into Go struct field ipfilterPortTrapConfig.{k} of type int", json_type_name(v))),
        }
    };
    let get_int_list = |o: &Map<String, Value>, k: &str| -> Result<Option<Vec<i64>>, String> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Array(a)) => {
                let mut out = Vec::new();
                for v in a {
                    let Some(n) = v.as_i64() else {
                        return Err(format!("json: cannot unmarshal {} into Go struct field ipfilterPortTrapConfig.{k} of type int", json_type_name(v)));
                    };
                    out.push(n);
                }
                Ok(Some(out))
            }
            Some(v) => Err(format!("json: cannot unmarshal {} into Go struct field ipfilterPortTrapConfig.{k} of type []int", json_type_name(v))),
        }
    };
    let get_any_list = |o: &Map<String, Value>, k: &str| -> Result<Option<Vec<Value>>, String> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Array(a)) => Ok(Some(a.clone())),
            Some(v) => Err(format!("json: cannot unmarshal {} into Go struct field ipfilterPortTrapConfig.{k} of type []interface {{}}", json_type_name(v))),
        }
    };
    cfg.enable = get_bool(obj, "Enable")?;
    cfg.tcp_ports = get_int_list(obj, "TCPPorts")?;
    cfg.udp_ports = get_int_list(obj, "UDPPorts")?;
    cfg.target_rule_key = get_str(obj, "TargetRuleKey")?;
    cfg.allow_rule_keys = get_any_list(obj, "AllowRuleKeys")?;
    cfg.default_allow_ips = get_any_list(obj, "DefaultAllowIPs")?;
    cfg.ipv6_prefix_len = get_int(obj, "IPv6PrefixLen")?;
    cfg.script_enable = get_bool(obj, "ScriptEnable")?;
    cfg.script = get_str(obj, "Script")?;
    cfg.webhook_enable = get_bool(obj, "WebhookEnable")?;
    cfg.webhook_url = get_str(obj, "WebhookURL")?;
    cfg.webhook_method = get_str(obj, "WebhookMethod")?;
    cfg.webhook_headers = get_any_list(obj, "WebhookHeaders")?;
    cfg.webhook_body = get_str(obj, "WebhookBody")?;
    cfg.webhook_success_content = get_any_list(obj, "WebhookSuccessContent")?;
    cfg.webhook_disable_callback_success_content_check =
        get_bool(obj, "WebhookDisableCallbackSuccessContentCheck")?;
    cfg.webhook_retry_count = get_int(obj, "WebhookRetryCount")?;
    cfg.webhook_retry_interval = get_int(obj, "WebhookRetryInterval")?;
    cfg.webhook_proxy = get_str(obj, "WebhookProxy")?;
    cfg.webhook_proxy_addr = get_str(obj, "WebhookProxyAddr")?;
    cfg.webhook_proxy_user = get_str(obj, "WebhookProxyUser")?;
    cfg.webhook_proxy_password = get_str(obj, "WebhookProxyPassword")?;
    cfg.webhook_timeout = get_int(obj, "WebhookTimeout")?;
    cfg.script_trigger_interval = get_int(obj, "ScriptTriggerInterval")?;
    cfg.webhook_trigger_interval = get_int(obj, "WebhookTriggerInterval")?;
    Ok(cfg)
}

fn validate_port_trap_config(cfg: &PortTrapConfig) -> Result<(), String> {
    let tcp = cfg.tcp_ports.as_deref().unwrap_or(&[]);
    let udp = cfg.udp_ports.as_deref().unwrap_or(&[]);
    if tcp.len() + udp.len() > 20 {
        return Err(format!("too many ports: {} (max 20)", tcp.len() + udp.len()));
    }
    for &p in tcp {
        if !(1..=65535).contains(&p) {
            return Err(format!("invalid TCP port: {p}"));
        }
    }
    for &p in udp {
        if !(1..=65535).contains(&p) {
            return Err(format!("invalid UDP port: {p}"));
        }
    }
    if let Some(list) = cfg.default_allow_ips.as_ref() {
        for v in list {
            match v {
                Value::String(s) => {
                    if parse_ip_entry(s).is_err() {
                        return Err(format!("invalid IP or CIDR: {s}"));
                    }
                }
                other => {
                    return Err(format!("invalid IP or CIDR: {}", go_value_string(other)));
                }
            }
        }
    }
    Ok(())
}

fn go_value_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Null => "<nil>".into(),
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(go_value_string).collect::<Vec<_>>().join(" ")
        ),
        Value::Object(_) => "map[]".into(),
    }
}

fn default_allow_validation(cfg: &PortTrapConfig) -> Value {
    let mut invalid = Vec::new();
    if let Some(list) = cfg.default_allow_ips.as_ref() {
        for v in list {
            let ok = match v {
                Value::String(s) => parse_ip_entry(s).is_ok(),
                _ => false,
            };
            if !ok {
                invalid.push(v.clone());
            }
        }
    }
    json!({
        "hasInvalidEntries": !invalid.is_empty(),
        "invalidEntries": invalid,
        "invalidEntryCount": invalid.len()
    })
}

fn normalize_sub_rule_for(inner: &mut Inner, sub: &mut SubRule, updating: bool) -> Result<(), IpfOut> {
    match sub.sub_type.as_str() {
        "txt" => {
            for f in sub.ip_text_sets.split_whitespace() {
                if parse_ip_entry(f).is_err() {
                    return Err(IpfOut::Json(json!({
                        "msg": format!("SubRuleConfigurationError invalid IP or CIDR: {f}"),
                        "ret": 3
                    })));
                }
            }
            sub.invalid_ip_text_entry_count = 0;
            sub.invalid_ip_text_entries_preview = None;
        }
        "ip_info_keyword" => {
            let inc_empty = sub
                .ip_info_keyword_filter
                .include_keywords
                .as_ref()
                .map_or(true, |v| v.is_empty());
            let exc_empty = sub
                .ip_info_keyword_filter
                .exclude_keywords
                .as_ref()
                .map_or(true, |v| v.is_empty());
            if inc_empty && exc_empty {
                return Err(IpfOut::Json(json!({
                    "msg": "SubRuleConfigurationError IPInfoKeywordFilterKeywordsCannotBeEmpty",
                    "ret": 3
                })));
            }
            if sub.ip_info_keyword_filter.source.is_empty() {
                sub.ip_info_keyword_filter.source = "basic".into();
            }
            trim_keyword_list(&mut sub.ip_info_keyword_filter.include_keywords);
            trim_keyword_list(&mut sub.ip_info_keyword_filter.exclude_keywords);
            if sub.ip_info_keyword_filter.include_mode != "any" {
                sub.ip_info_keyword_filter.include_mode = "all".into();
            }
            if sub.ip_info_keyword_filter.exclude_mode != "all" {
                sub.ip_info_keyword_filter.exclude_mode = "any".into();
            }
            sub.ip_text_sets.clear();
        }
        "ipdb" | "ipdb_all" => {
            return Err(IpfOut::Json(json!({
                "msg": "InsufficientPermissions",
                "ret": 3
            })));
        }
        "collection" => {
            if sub.collection_key.is_empty() {
                return Err(IpfOut::Json(json!({
                    "msg": "InvalidIPFilterMember",
                    "ret": 1
                })));
            }
            if !inner.collections.contains_key(&sub.collection_key) {
                if updating {
                    let msg = format!("IP filter collection \"{}\" not found", sub.collection_key);
                    return Err(IpfOut::Json(json!({"msg": msg, "ret": 3})));
                }
                return Err(IpfOut::Json(json!({"msg": "InvalidIPFilterMember", "ret": 1})));
            }
        }
        _ => {}
    }
    Ok(())
}

fn trim_keyword_list(list: &mut Option<Vec<Value>>) {
    if let Some(items) = list.as_mut() {
        for v in items.iter_mut() {
            if let Value::String(s) = v {
                *s = s.trim().to_string();
            }
        }
    }
}

fn parse_entry_norm(s: &str) -> String {
    match parse_ip_entry(s) {
        Ok(ParsedEntry::Exact(a)) => a.to_string(),
        Ok(ParsedEntry::Cidr { network, bits }) => format!("{network}/{bits}"),
        Ok(ParsedEntry::Range { start, end }) => format!("{start}-{end}"),
        Err(_) => s.to_string(),
    }
}

fn ban_active(b: &Ban, now: DateTime<Utc>) -> bool {
    if b.ended_at.is_some() {
        return false;
    }
    match b.expires_at {
        Some(exp) => exp > now,
        None => true,
    }
}

fn active_bans_for_rule<'a>(inner: &'a Inner, rule_key: &str, now: DateTime<Utc>) -> Vec<&'a Ban> {
    inner
        .bans
        .iter()
        .filter(|b| b.rule_key == rule_key && ban_active(b, now))
        .collect()
}

fn ban_matches_ip(b: &Ban, ip: IpAddr) -> bool {
    if b.address.contains('/') {
        if let Ok((net, bits)) = parse_prefix(&b.address) {
            return ParsedEntry::Cidr { network: net, bits }.contains(ip);
        }
        return false;
    }
    if let Ok(e) = parse_ip_entry(&b.address) {
        return e.contains(ip);
    }
    false
}

fn ban_request_storage_key(source: &str, source_key: &str, actor: &str, request_id: &str) -> String {
    let h = sha256_hex(format!("{source}\x00{source_key}\x00{actor}\x00{request_id}").as_bytes());
    format!("ban/request/{h}")
}

