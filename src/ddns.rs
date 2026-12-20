use crate::config::ConfigManager;
use crate::logs::LogStore;
use crate::util::random_key;
use base64::Engine as _;
use dns_update::DnsUpdater;
use hmac::{Hmac, Mac};
use notify::Watcher;
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};
use tracing::warn;

const DDNS_MAX_LOGS: usize = 5000;
const DDNS_IP_QUERY_UA: &str = "Lucky/DDNS (linux;amd64) https://lucky666.cn";
const DDNS_CALLBACK_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/166.0.0.0 Safari/537.36 Edg/166.0.0.0";
const DDNS_DEFAULT_V4_URLS: &str = "stun://stun.miwifi.com\nstun://stun.chat.bilibili.com\nhttps://ddns.oray.com/checkip\nhttp://v4.66666.host:66/ip\nhttps://myip.ipip.net\nhttp://v4.666666.host:66/ip\nhttps://ip.3322.net";
const DDNS_DEFAULT_V6_URLS: &str = "stun://stun.cloudflare.com\nstun://stun.nextcloud.com\nhttp://v6.66666.host:66/ip\nhttp://myip6.ipip.net\nhttp://v6.666666.host:66/ip";
const DDNS_DEFAULT_SUFFIX: &str = "com.cn\nnet.cn\norg.cn\ngov.cn\nedu.cn\neu.org\nac.cn\nbj.cn\nsh.cn\ntj.cn\ncq.cn\nhe.cn\nsx.cn\nnm.cn\nln.cn\njl.cn\nhl.cn\njs.cn\nzj.cn\nah.cn\nfj.cn\njx.cn\nsd.cn\nha.cn\nhb.cn\nhn.cn\ngd.cn\ngx.cn\nhi.cn\nsc.cn\ngz.cn\nyn.cn\nxz.cn\nsn.cn\ngs.cn\nqh.cn\nnx.cn\nxj.cn\ntw.cn\nhk.cn\nmo.cn\nus.org\nuk.net\nuk.com\nde.com\ncn.com\nbr.com\nar.com\nhu.com\nno.com\nqc.com\nru.com\nsa.com\nse.com\nza.com\ncom.de\ncom.se\ncom.au\ncom.br\ncom.mx\nco.jp\nco.uk\nco.za\nco.nz\nco.th\nco.kr\nco.id\nco.il\ndns.army\ndns.navy\ndynv6.net\nv6.army\nv6.navy\nv6.rocks\ncamdvr.org\ncasacam.net\nddnsfree.com\nddnsfree.com\nddnsgeek.com\nfreeddns.org\ngiize.com\ngleeze.com\nkozow.com\nloseyourip.com\nmywire.org\nooguy.com\ntheworkpc.com\nwebredirect.org\n1cooldns.com\n4cloud.click\nbumbleshrimp.com\ndynuddns.com\ndynuddns.net\nddnsguru.com\nmysynology.net\ncloudns.org\nus.ci\ncc.cd\ncn.mt\nccwu.cc\nbbroot.com\ncloudns.biz\nfree.hr\nfreemyip.com\nduckdns.org\n";
const CLOUDFLARE_MISSING_ERR: &str = "getZones faild: []\n{\"success\":false,\"errors\":[{\"code\":6003,\"message\":\"Invalid request headers\",\"error_chain\":[{\"code\":6111,\"message\":\"Invalid format for Authorization header\"}]}],\"messages\":[],\"result\":null}";

const KNOWN_PROVIDERS: &[&str] = &[
    "callback", "alidns", "aliyun", "cloudflare", "dnspod", "tencentcloud",
    "tencentcloudV3", "huaweicloud", "godaddy", "namecheap", "namesilo", "cloudns",
    "dnscom", "dnspodcn", "3322", "noip", "dynadot", "edgeone", "jdcloud",
    "porkbun", "duckdns", "he", "ovh", "gandi", "digitalocean", "linode",
    "route53", "azure", "google", "deSEC", "desec", "freedns", "afraid", "dynv6",
    "safecenter", "rainyun", "volcengine", "baiducloud", "westcn", "wess", "dnsla",
    "dnspodv3", "cloudflare2", "aliesa", "dnshe", "namecom", "namedotcom",
    "spaceship", "vercel", "dnspodcom", "freemyip", "west", "cloudns",
];

fn now_dash() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}
fn now_dash_at(t: chrono::DateTime<chrono::Local>) -> String {
    t.format("%Y-%m-%d %H:%M:%S").to_string()
}
fn now_slash() -> String {
    chrono::Local::now().format("%Y/%m/%d %H:%M:%S").to_string()
}

pub fn extract_ip(text: &str, want_v6: bool) -> Option<IpAddr> {
    let re_v4 = regex::Regex::new(r"(?:\b\d{1,3}\.){3}\d{1,3}\b").unwrap();
    let re_v6 = regex::Regex::new(r"(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}").unwrap();
    if want_v6 {
        for m in re_v6.find_iter(text) {
            let s = m.as_str();
            if s.matches(':').count() >= 2 {
                if let Ok(ip) = s.parse::<Ipv6Addr>() {
                    if !ip.is_unspecified() && !ip.is_loopback() {
                        return Some(IpAddr::V6(ip));
                    }
                }
            }
        }
        None
    } else {
        for m in re_v4.find_iter(text) {
            if let Ok(ip) = m.as_str().parse::<Ipv4Addr>() {
                return Some(IpAddr::V4(ip));
            }
        }
        None
    }
}

fn jstr(v: &Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").to_string()
}
fn jbool(v: &Value, key: &str) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(false)
}
fn jint(v: &Value, key: &str) -> i64 {
    match v.get(key) {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_u64().map(|u| u as i64)).unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}
fn jslist(v: &Value, key: &str, null_if_empty: bool) -> Value {
    match v.get(key) {
        Some(Value::Array(a)) => {
            let items: Vec<String> = a.iter().map(value_as_string).collect();
            if null_if_empty && items.is_empty() { Value::Null } else { json!(items) }
        }
        _ => Value::Null,
    }
}

fn default_config() -> Value {
    json!({
        "Enable": true,
        "FirstCheckDelay": 16,
        "Intervals": 36,
        "LogLevel": "info",
        "WebhookEnable": false,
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
        "CustomDomainSuffix": DDNS_DEFAULT_SUFFIX,
        "CustomFullDomain": "",
    })
}

fn valid_log_level(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "debug" | "info" | "warn" | "warning" | "error")
}

fn normalize_config(input: &Value) -> Value {
    let obj = input.as_object();
    let get = |k: &str| obj.and_then(|o| o.get(k));
    let s = |k: &str| get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let b = |k: &str| get(k).and_then(|v| v.as_bool()).unwrap_or(false);
    let n = |k: &str| match get(k) {
        Some(Value::Number(num)) => num.as_i64().or_else(|| num.as_u64().map(|u| u as i64)).unwrap_or(0),
        _ => 0,
    };
    let arr = |k: &str| match get(k) {
        Some(Value::Array(a)) if !a.is_empty() => Some(a.iter().map(value_as_string).collect::<Vec<_>>()),
        _ => None,
    };
    let mut lvl = s("LogLevel");
    if !valid_log_level(&lvl) { lvl = "info".into(); }
    let mut suffix = s("CustomDomainSuffix");
    if suffix.is_empty() { suffix = DDNS_DEFAULT_SUFFIX.into(); }
    let mut m = Map::new();
    m.insert("Enable".into(), json!(b("Enable")));
    m.insert("FirstCheckDelay".into(), json!(n("FirstCheckDelay")));
    m.insert("Intervals".into(), json!(n("Intervals")));
    m.insert("LogLevel".into(), json!(lvl));
    m.insert("WebhookEnable".into(), json!(b("WebhookEnable")));
    m.insert("WebhookURL".into(), json!(s("WebhookURL")));
    m.insert("WebhookMethod".into(), json!(s("WebhookMethod")));
    m.insert("WebhookHeaders".into(), match arr("WebhookHeaders") { Some(a) => json!(a), None => Value::Null });
    m.insert("WebhookRequestBody".into(), json!(s("WebhookRequestBody")));
    m.insert("WebhookDisableCallbackSuccessContentCheck".into(), json!(b("WebhookDisableCallbackSuccessContentCheck")));
    m.insert("WebhookSuccessContent".into(), match arr("WebhookSuccessContent") { Some(a) => json!(a), None => Value::Null });
    m.insert("WebhookNetworkType".into(), json!(s("WebhookNetworkType")));
    m.insert("WebhookLocalAddr".into(), json!(s("WebhookLocalAddr")));
    m.insert("WebhookProxy".into(), json!(s("WebhookProxy")));
    m.insert("WebhookProxyAddr".into(), json!(s("WebhookProxyAddr")));
    m.insert("WebhookProxyUser".into(), json!(s("WebhookProxyUser")));
    m.insert("WebhookProxyPassword".into(), json!(s("WebhookProxyPassword")));
    m.insert("WebhookInsecureSkipVerify".into(), json!(b("WebhookInsecureSkipVerify")));
    if n("WebhookResponseLimitBytes") != 0 {
        m.insert("WebhookResponseLimitBytes".into(), json!(n("WebhookResponseLimitBytes")));
    }
    m.insert("WebHookTimeout".into(), json!(n("WebHookTimeout")));
    m.insert("RetryCount".into(), json!(n("RetryCount")));
    m.insert("RetryInterval".into(), json!(n("RetryInterval")));
    m.insert("CustomDomainSuffix".into(), json!(suffix));
    m.insert("CustomFullDomain".into(), json!(s("CustomFullDomain")));
    Value::Object(m)
}

fn normalize_callback(input: Option<&Value>) -> Value {
    let v = input.unwrap_or(&Value::Null);
    let headers = match v.get("Headers") {
        Some(Value::Array(a)) => json!(a.iter().map(value_as_string).collect::<Vec<_>>()),
        _ => json!([]),
    };
    let success = match v.get("CallbackSuccessContent") {
        Some(Value::Array(a)) => json!(a.iter().map(value_as_string).collect::<Vec<_>>()),
        _ => json!([]),
    };
    json!({
        "URL": jstr(v, "URL"),
        "Method": jstr(v, "Method"),
        "Headers": headers,
        "RequestBody": jstr(v, "RequestBody"),
        "Server": jstr(v, "Server"),
        "DisableCallbackSuccessContentCheck": jbool(v, "DisableCallbackSuccessContentCheck"),
        "CallbackSuccessContent": success,
    })
}

fn normalize_dns(raw: &Value, ensure_callback: bool) -> Value {
    let mut m = Map::new();
    m.insert("Name".into(), json!(jstr(raw, "Name").trim()));
    m.insert("ID".into(), json!(jstr(raw, "ID").trim()));
    m.insert("Secret".into(), json!(jstr(raw, "Secret").trim()));
    m.insert("ForceInterval".into(), json!(jint(raw, "ForceInterval")));
    m.insert("ResolverDoaminCheck".into(), json!(jbool(raw, "ResolverDoaminCheck")));
    m.insert("CallAPINetwork".into(), json!(jstr(raw, "CallAPINetwork")));
    let cb = match raw.get("Callback") {
        Some(Value::Object(_)) => normalize_callback(raw.get("Callback")),
        _ if ensure_callback => normalize_callback(None),
        _ => Value::Null,
    };
    m.insert("Callback".into(), cb);
    m.insert("HttpClientProxyType".into(), json!(jstr(raw, "HttpClientProxyType")));
    m.insert("HttpClientProxyAddr".into(), json!(jstr(raw, "HttpClientProxyAddr")));
    m.insert("HttpClientProxyUser".into(), json!(jstr(raw, "HttpClientProxyUser")));
    m.insert("HttpClientProxyPassword".into(), json!(jstr(raw, "HttpClientProxyPassword")));
    if let Some(o) = raw.as_object() {
        for (k, v) in o {
            if !m.contains_key(k) {
                m.insert(k.clone(), v.clone());
            }
        }
    }
    Value::Object(m)
}

fn check_provider_precheck(raw_dns: &Value) -> Result<(), String> {
    let name = raw_dns.get("Name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if name.is_empty() {
        return Err("unsupported DNS provider: ".into());
    }
    if !KNOWN_PROVIDERS.contains(&name.as_str()) {
        return Err(format!("unsupported DNS provider: {name}"));
    }
    if name == "callback" {
        return Ok(());
    }
    let id = raw_dns.get("ID").and_then(|v| v.as_str()).unwrap_or("");
    let secret = raw_dns.get("Secret").and_then(|v| v.as_str()).unwrap_or("");
    match name.to_ascii_lowercase().as_str() {
        "alidns" | "aliyun" => {
            if id.is_empty() {
                return Err("get domains error[MissingAccessKeyId] [AccessKeyId is mandatory for this action.]".into());
            }
        }
        "cloudflare" => {
            if id.is_empty() || secret.is_empty() {
                return Err(CLOUDFLARE_MISSING_ERR.into());
            }
        }
        _ => {
            if id.is_empty() && secret.is_empty() {
                return Err("get domains error[MissingAccessKeyId] [AccessKeyId is mandatory for this action.]".into());
            }
        }
    }
    Ok(())
}

fn split_full_domain(full_in: &str, cfg: &Value) -> (String, String, bool) {
    let full = full_in.trim().trim_end_matches('.').to_ascii_lowercase();
    if full.is_empty() { return (String::new(), String::new(), false); }
    let parts: Vec<&str> = full.split('.').collect();
    let custom_full = jstr(cfg, "CustomFullDomain");
    let mut best_full = String::new();
    for line in custom_full.split('\n') {
        let s = line.trim().trim_end_matches('.').to_ascii_lowercase();
        if s.is_empty() { continue; }
        if full == s || full.ends_with(&format!(".{s}")) {
            if s.len() > best_full.len() { best_full = s; }
        }
    }
    if !best_full.is_empty() {
        let sub = if full == best_full { String::new() } else { full.strip_suffix(&format!(".{best_full}")).unwrap_or("").to_string() };
        return (best_full, sub, true);
    }
    let custom_suffix = jstr(cfg, "CustomDomainSuffix");
    let mut best_suffix = String::new();
    for line in custom_suffix.split('\n') {
        let s = line.trim().trim_end_matches('.').to_ascii_lowercase();
        if s.is_empty() { continue; }
        if full == s || full.ends_with(&format!(".{s}")) {
            let n = s.split('.').count();
            if best_suffix.is_empty() || n > best_suffix.split('.').count() {
                best_suffix = s;
            }
        }
    }
    let mut suffix_labels = 1usize;
    if !best_suffix.is_empty() {
        let n = best_suffix.split('.').count();
        if n > suffix_labels { suffix_labels = n; }
    }
    let domain_labels = suffix_labels + 1;
    if parts.len() <= domain_labels {
        return (full, String::new(), true);
    }
    let domain = parts[parts.len() - domain_labels..].join(".");
    let sub = parts[..parts.len() - domain_labels].join(".");
    (domain, sub, true)
}

fn ttl_value(v: &Value) -> Option<i64> {
    match v {
        Value::Null => Some(0),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if (0..=2147483647).contains(&i) { Some(i) } else { None }
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() && f.fract() == 0.0 && f >= 0.0 && f <= 2147483647.0 { Some(f as i64) } else { None }
            } else { None }
        }
        _ => None,
    }
}

fn rec_data_val<'a>(rec: &'a Value, key: &str) -> Option<&'a Value> {
    let d = rec.get("SyncRecordData")?;
    if let Some(v) = d.get(key) { return Some(v); }
    let obj = d.as_object()?;
    if let Some((_, v)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) { return Some(v); }
    None
}

fn rec_data_str(rec: &Value, key: &str) -> String {
    match rec_data_val(rec, key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn record_type(rec: &Value) -> String {
    rec_data_str(rec, "type").trim().to_ascii_uppercase()
}
fn record_full(rec: &Value) -> String {
    let full = rec_data_str(rec, "fullDomainName");
    let full = full.trim().trim_end_matches('.');
    if !full.is_empty() { return full.to_ascii_lowercase(); }
    let sub = rec_data_str(rec, "SubDomainName");
    let zone = rec_data_str(rec, "DomainName");
    if zone.is_empty() { return String::new(); }
    if sub.is_empty() || sub == "@" { zone.to_ascii_lowercase() } else { format!("{}.{}", sub.trim_end_matches('.'), zone).to_ascii_lowercase() }
}
fn record_base(rec: &Value) -> String {
    let z = rec_data_str(rec, "DomainName");
    if !z.is_empty() { z.to_ascii_lowercase() } else { default_origin(&record_full(rec)) }
}
fn record_sub(rec: &Value) -> String {
    let s = rec_data_str(rec, "SubDomainName");
    if !s.is_empty() { return s; }
    relative_sub(&record_full(rec), &record_base(rec))
}
fn record_display_domain(rec: &Value) -> String {
    let sub = record_sub(rec);
    let base = record_base(rec);
    if base.is_empty() { return rec_data_str(rec, "fullDomainName"); }
    if sub.is_empty() || sub == "@" { base } else { format!("{sub}.{base}") }
}
fn record_value(rec: &Value) -> String {
    match record_type(rec).as_str() {
        "A" => rec_data_str(rec, "ipv4Address"),
        "AAAA" => rec_data_str(rec, "ipv6Address"),
        _ => String::new(),
    }
}
fn record_ttl_str(rec: &Value) -> String {
    match rec_data_val(rec, "ttl") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() { i.to_string() }
            else if let Some(f) = n.as_f64() {
                if f.fract() == 0.0 { format!("{}", f as i64) } else { format!("{f}") }
            } else { String::new() }
        }
        Some(v) => value_as_string(v),
    }
}
fn raw_contains(rec: &Value, sub: &str) -> bool {
    if let Some(o) = rec.get("SyncRecordData").and_then(|v| v.as_object()) {
        for v in o.values() {
            if let Some(s) = v.as_str() {
                if s.contains(sub) { return true; }
            }
        }
    }
    false
}
fn meta_remark(rec: &Value) -> String {
    match rec_data_val(rec, "remark") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(v) => value_as_string(v),
    }
}

fn normalize_records(records_in: Option<&Value>, cfg: &Value, skip_empty_content: bool) -> Result<Value, String> {
    let arr = match records_in {
        Some(Value::Array(a)) => a,
        _ => return Err("SyncDomainRecordCannotBeEmpty".into()),
    };
    if arr.is_empty() {
        return Err("SyncDomainRecordCannotBeEmpty".into());
    }
    let mut used = HashSet::new();
    let mut out = Vec::new();
    for item in arr {
        let rec_obj = item.as_object().ok_or_else(|| "SyncDomainRecordCannotBeEmpty".to_string())?;
        let data_in = match rec_obj.get("SyncRecordData") {
            Some(Value::Object(m)) if !m.is_empty() => m,
            _ => return Err("SyncDomainRecordCannotBeEmpty".into()),
        };
        let mut data = data_in.clone();
        let full_raw = rec_data_str(item, "fullDomainName");
        let full_trim = full_raw.trim();
        if full_trim.is_empty() { return Err("SyncDomainRecordCannotBeEmpty".into()); }
        let full = full_trim.trim_end_matches('.').to_ascii_lowercase();
        if full.is_empty() { return Err("SyncDomainRecordCannotBeEmpty".into()); }
        let existing_domain = rec_data_str(item, "DomainName");
        let existing_sub = rec_data_str(item, "SubDomainName");
        let (domain, mut sub, ok) = split_full_domain(&full, cfg);
        if !ok { return Err("SyncDomainRecordCannotBeEmpty".into()); }
        if sub == "@" { sub.clear(); }
        if skip_empty_content && !existing_domain.trim().is_empty() {
            data.insert("DomainName".into(), json!(existing_domain.trim()));
            data.insert("SubDomainName".into(), json!(existing_sub));
        } else {
            data.insert("DomainName".into(), json!(domain));
            data.insert("SubDomainName".into(), json!(sub));
        }
        data.insert("fullDomainName".into(), json!(full));
        if let Some(ttl_raw) = data.get("ttl").cloned() {
            match ttl_value(&ttl_raw) {
                Some(n) => { data.insert("ttl".into(), json!(n)); }
                None => return Err("InvalidRecordTTL".into()),
            }
        }
        let mut key = rec_obj.get("Key").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if key.is_empty() {
            loop {
                let k = random_key(16);
                if !used.contains(&k) { key = k; break; }
            }
        }
        used.insert(key.clone());
        let disable = rec_obj.get("Disable").and_then(|v| v.as_bool()).unwrap_or(false);
        out.push(json!({
            "SyncRecordData": Value::Object(data),
            "Key": key,
            "Disable": disable,
        }));
    }
    // validate
    let mut seen = HashSet::new();
    let mut cname_names = HashSet::new();
    let mut a_names = HashSet::new();
    let mut aaaa_names = HashSet::new();
    for rec in &out {
        let full = record_full(rec);
        if full.is_empty() { return Err("SyncDomainRecordCannotBeEmpty".into()); }
        let typ = record_type(rec);
        let mut content = String::new();
        let mut empty_msg = String::new();
        match typ.as_str() {
            "A" => { content = rec_data_str(rec, "ipv4Address"); empty_msg = format!("IPv4AddressCannotBeEmpty [A]{full}"); }
            "AAAA" => { content = rec_data_str(rec, "ipv6Address"); empty_msg = format!("IPv6AddressCannotBeEmpty [AAAA]{full}"); }
            "CNAME" => { content = rec_data_str(rec, "CNAMEContent"); empty_msg = format!("TargetCannotBeEmpty [CNAME]{full}"); }
            "ALIESAIPS" => { content = rec_data_str(rec, "AliESAIPS"); empty_msg = format!("AliESAIPSCannotBeEmpty [ALIESAIPS]{full}"); }
            "NS" => { content = rec_data_str(rec, "NSContent"); empty_msg = format!("NSCannotBeEmpty [NS]{full}"); }
            "TXT" | "SPF" | "MX" | "SRV" | "CAA" | "HTTPS" | "SVCB" => {
                content = rec_data_str(rec, &format!("{typ}Content"));
                empty_msg = format!("ContentCannotBeEmpty [{typ}]{full}");
            }
            _ => {}
        }
        if !skip_empty_content && !empty_msg.is_empty() && content.trim().is_empty() {
            return Err(empty_msg);
        }
        let k = format!("{typ}\x00{full}");
        if !seen.insert(k) {
            return Err(format!("RecordSetConflict {typ}-{full} "));
        }
        match typ.as_str() {
            "CNAME" => { cname_names.insert(full); }
            "A" => { a_names.insert(full); }
            "AAAA" => { aaaa_names.insert(full); }
            _ => {}
        }
    }
    for name in &cname_names {
        if a_names.contains(name) {
            return Err(format!("CNAMERecordSetAndSameNameARecordConflict {name} "));
        }
        if aaaa_names.contains(name) {
            return Err(format!("CNAMERecordSetAndSameNameAAAARecordConflict {name} "));
        }
    }
    Ok(Value::Array(out))
}

fn recompute_task_type(task: &mut Value) {
    let mut v4 = false;
    let mut v6 = false;
    if let Some(recs) = task.get("Records").and_then(|v| v.as_array()) {
        for rec in recs {
            if rec.get("Disable").and_then(|v| v.as_bool()).unwrap_or(false) { continue; }
            if raw_contains(rec, "{ipv4Addr}") { v4 = true; }
            if raw_contains(rec, "{ipv6Addr}") { v6 = true; }
        }
    }
    let t = if v4 && v6 { "IPv4&IPv6" } else if v4 { "IPv4" } else { "IPv6" };
    if let Some(o) = task.as_object_mut() {
        o.insert("V4QueryIPEnable".into(), json!(v4));
        o.insert("V6QueryIPEnable".into(), json!(v6));
        o.insert("TaskType".into(), json!(t));
    }
}

fn prepare_task(input: &Value, existing: Option<&Value>, key: &str, cfg: &Value, allow_empty: bool) -> Result<Value, String> {
    let empty = Map::new();
    let obj = input.as_object().unwrap_or(&empty);
    let raw_dns = match obj.get("DNS") {
        Some(v) if v.is_object() => v,
        _ => return Err("DNS configuration cannot be empty".into()),
    };
    check_provider_precheck(raw_dns)?;
    let dns_name = raw_dns.get("Name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let ensure_cb = dns_name.eq_ignore_ascii_case("callback");

    let mut out = Map::new();
    out.insert("TaskName".into(), json!(jstr(input, "TaskName")));
    out.insert("TaskKey".into(), json!(key));
    out.insert("TaskType".into(), json!(jstr(input, "TaskType")));
    out.insert("Enable".into(), json!(jbool(input, "Enable")));
    let expanded = if existing.is_none() { true } else { jbool(input, "Expanded") };
    let ip_expanded = if existing.is_none() { true } else { jbool(input, "IPSectionExpanded") };
    out.insert("Expanded".into(), json!(expanded));
    out.insert("IPSectionExpanded".into(), json!(ip_expanded));
    out.insert("DiaglogShowMode".into(), json!(jstr(input, "DiaglogShowMode")));
    out.insert("GetType".into(), json!(jstr(input, "GetType")));
    out.insert("URL".into(), jslist(input, "URL", false));
    out.insert("NetInterface".into(), json!(jstr(input, "NetInterface")));
    out.insert("IPReg".into(), json!(jstr(input, "IPReg")));
    out.insert("GetIPCommand".into(), json!(jstr(input, "GetIPCommand")));
    out.insert("DUID".into(), json!(jstr(input, "DUID")));
    let v6_en = jbool(input, "V6QueryIPEnable");
    let mut v6_type = jstr(input, "V6QueryIPType");
    let mut v6_url = jstr(input, "V6QueryUrl");
    let v6_iface = jstr(input, "V6NetInterface");
    let v6_reg = jstr(input, "V6NetInterfaceIPReg");
    let v6_smart = jbool(input, "V6NetInterfaceSmart");
    let v6_pref = jstr(input, "V6NetInterfacePreference");
    let v6_verify = jbool(input, "V6NetInterfaceVerify");
    let v6_targets = jstr(input, "V6NetInterfaceProbeTargets");
    let v6_script = jstr(input, "V6GetIPScript");
    let v6_duid = jstr(input, "V6DUID");
    let v4_en = jbool(input, "V4QueryIPEnable");
    let mut v4_type = jstr(input, "V4QueryIPType");
    let mut v4_url = jstr(input, "V4QueryUrl");
    let v4_iface = jstr(input, "V4NetInterface");
    let v4_reg = jstr(input, "V4NetInterfaceIPReg");
    let v4_script = jstr(input, "V4GetIPScript");
    if v4_type.is_empty() { v4_type = "url".into(); }
    if v6_type.is_empty() { v6_type = "url".into(); }
    if v4_type == "url" && v4_url.trim().is_empty() { v4_url = DDNS_DEFAULT_V4_URLS.into(); }
    if v6_type == "url" && v6_url.trim().is_empty() { v6_url = DDNS_DEFAULT_V6_URLS.into(); }
    let mut first_delay = jint(input, "FirstCheckDelay");
    if first_delay < 0 { first_delay = 0; }
    if first_delay > 3600 { first_delay = 3600; }
    let mut intervals = jint(input, "Intervals");
    if intervals < 30 { intervals = 30; }
    if intervals > 3600 { intervals = 3600; }
    let mut timeout = jint(input, "HttpClientTimeout");
    if timeout < 10 { timeout = 10; }
    if timeout > 60 { timeout = 60; }
    let mut retry_interval = jint(input, "RetryInterval");
    if retry_interval == 0 { retry_interval = 500; }
    out.insert("V6QueryIPEnable".into(), json!(v6_en));
    out.insert("V6QueryIPType".into(), json!(v6_type));
    out.insert("V6QueryUrl".into(), json!(v6_url));
    out.insert("V6NetInterface".into(), json!(v6_iface));
    out.insert("V6NetInterfaceIPReg".into(), json!(v6_reg));
    out.insert("V6NetInterfaceSmart".into(), json!(v6_smart));
    out.insert("V6NetInterfacePreference".into(), json!(v6_pref));
    out.insert("V6NetInterfaceVerify".into(), json!(v6_verify));
    out.insert("V6NetInterfaceProbeTargets".into(), json!(v6_targets));
    out.insert("V6GetIPScript".into(), json!(v6_script));
    out.insert("V6DUID".into(), json!(v6_duid));
    out.insert("V4QueryIPEnable".into(), json!(v4_en));
    out.insert("V4QueryIPType".into(), json!(v4_type));
    out.insert("V4QueryUrl".into(), json!(v4_url));
    out.insert("V4NetInterface".into(), json!(v4_iface));
    out.insert("V4NetInterfaceIPReg".into(), json!(v4_reg));
    out.insert("V4GetIPScript".into(), json!(v4_script));
    if let Some(v) = obj.get("V4RouterIP") {
        if v.is_object() { out.insert("V4RouterIP".into(), v.clone()); }
    }
    if let Some(v) = obj.get("V6RouterIP") {
        if v.is_object() { out.insert("V6RouterIP".into(), v.clone()); }
    }
    let mut dns = normalize_dns(raw_dns, ensure_cb);
    let force_zero = jint(&dns, "ForceInterval") == 0;
    if force_zero {
        if let Some(o) = dns.as_object_mut() { o.insert("ForceInterval".into(), json!(60)); }
    }
    out.insert("DNS".into(), dns);
    out.insert("DebugMode".into(), json!(jbool(input, "DebugMode")));
    out.insert("GlobalWebhook".into(), json!(jbool(input, "GlobalWebhook")));
    out.insert("WebhookEnable".into(), json!(jbool(input, "WebhookEnable")));
    out.insert("IngoreWebhookVariablesNotFound".into(), json!(jbool(input, "IngoreWebhookVariablesNotFound")));
    out.insert("IngoreWebhookVariablesNotFoundList".into(), json!(jstr(input, "IngoreWebhookVariablesNotFoundList")));
    out.insert("WebhookURL".into(), json!(jstr(input, "WebhookURL")));
    out.insert("WebhookMethod".into(), json!(jstr(input, "WebhookMethod")));
    out.insert("WebhookHeaders".into(), jslist(input, "WebhookHeaders", true));
    out.insert("WebhookRequestBody".into(), json!(jstr(input, "WebhookRequestBody")));
    out.insert("WebhookDisableCallbackSuccessContentCheck".into(), json!(jbool(input, "WebhookDisableCallbackSuccessContentCheck")));
    out.insert("WebhookSuccessContent".into(), jslist(input, "WebhookSuccessContent", true));
    out.insert("WebhookNetworkType".into(), json!(jstr(input, "WebhookNetworkType")));
    out.insert("WebhookLocalAddr".into(), json!(jstr(input, "WebhookLocalAddr")));
    out.insert("WebhookProxy".into(), json!(jstr(input, "WebhookProxy")));
    out.insert("WebhookProxyAddr".into(), json!(jstr(input, "WebhookProxyAddr")));
    out.insert("WebhookProxyUser".into(), json!(jstr(input, "WebhookProxyUser")));
    out.insert("WebhookProxyPassword".into(), json!(jstr(input, "WebhookProxyPassword")));
    out.insert("WebhookInsecureSkipVerify".into(), json!(jbool(input, "WebhookInsecureSkipVerify")));
    if jint(input, "WebhookResponseLimitBytes") != 0 {
        out.insert("WebhookResponseLimitBytes".into(), json!(jint(input, "WebhookResponseLimitBytes")));
    }
    out.insert("WebHookTimeout".into(), json!(jint(input, "WebHookTimeout")));
    out.insert("RetryCount".into(), json!(jint(input, "RetryCount")));
    out.insert("RetryInterval".into(), json!(retry_interval));
    out.insert("TTL".into(), json!(jstr(input, "TTL")));
    out.insert("HttpClientTimeout".into(), json!(timeout));
    out.insert("InsecureSkipVerify".into(), json!(jbool(input, "InsecureSkipVerify")));
    out.insert("FirstCheckDelay".into(), json!(first_delay));
    out.insert("Intervals".into(), json!(intervals));
    out.insert("Domains".into(), jslist(input, "Domains", false));
    let rec_in = obj.get("Records");
    let empty_legacy = allow_empty && match rec_in {
        None | Some(Value::Null) => true,
        Some(Value::Array(a)) => a.is_empty(),
        _ => false,
    };
    if empty_legacy {
        out.insert("Records".into(), json!([]));
    } else {
        let records = normalize_records(rec_in, cfg, allow_empty)?;
        out.insert("Records".into(), records);
    }
    let mut task = Value::Object(out);
    if !empty_legacy && !allow_empty {
        recompute_task_type(&mut task);
    } else {
        let tt = jstr(input, "TaskType");
        let v4 = jbool(input, "V4QueryIPEnable");
        let v6 = jbool(input, "V6QueryIPEnable");
        let final_tt = if !tt.is_empty() { tt } else if v4 && v6 { "IPv4&IPv6".to_string() } else if v4 { "IPv4".to_string() } else { "IPv6".to_string() };
        if let Some(o) = task.as_object_mut() { o.insert("TaskType".into(), json!(final_tt)); }
    }
    Ok(task)
}

// ---------------- IP / IPv6 / ODHCPD helpers ----------------

fn extract_first_ip_family(body: &str, family: i32) -> String {
    if family == 4 {
        let re = regex::Regex::new(r"(?:\d{1,3}\.){3}\d{1,3}").unwrap();
        for m in re.find_iter(body.trim()) {
            let s = m.as_str();
            if s.starts_with('0') { continue; }
            if let Ok(ip) = s.parse::<Ipv4Addr>() {
                if s.split('.').all(|p| p.parse::<u8>().is_ok()) {
                    return ip.to_string();
                }
            }
        }
        return String::new();
    }
    let mut best = String::new();
    let mut tok = String::new();
    let mut flush = |tok: &mut String, best: &mut String| {
        let t = tok.trim().trim_end_matches('.').split('%').next().unwrap_or("").to_string();
        tok.clear();
        if t.is_empty() || !t.contains(':') { return; }
        if let Ok(ip) = t.parse::<Ipv6Addr>() {
            if best.is_empty() || t.len() > best.len() {
                *best = ip.to_string();
            }
        }
    };
    for ch in body.chars() {
        if ch.is_ascii_hexdigit() || ch == ':' || ch == '.' || ch == '%' {
            tok.push(ch);
        } else {
            flush(&mut tok, &mut best);
        }
    }
    flush(&mut tok, &mut best);
    best
}

pub fn valid_ip_source_string(src: &str) -> bool {
    let src = src.trim();
    if src.is_empty() || src.len() > 32768 { return false; }
    let u = match url::Url::parse(src) { Ok(u) => u, Err(_) => return false };
    match u.scheme().to_ascii_lowercase().as_str() {
        "http" | "https" | "stun" => u.host_str().map(|h| !h.is_empty()).unwrap_or(false),
        "dns" => u.host_str().map(|h| !h.is_empty()).unwrap_or(false) && !u.path().trim_matches('/').is_empty(),
        _ => false,
    }
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() { return false; }
    let seg = ip.segments();
    let first = seg[0];
    if (first & 0xffc0) == 0xfe80 { return false; } // link local
    if (first & 0xffc0) == 0xfec0 { return false; } // site local
    if (first & 0xfe00) == 0xfc00 { return false; } // unique local
    true
}

fn interface_ipv6_all(iface_name: &str) -> Result<Vec<(Ipv6Addr, u32)>, String> {
    if iface_name.is_empty() {
        return Err("invalid network interface name".into());
    }
    let cname = std::ffi::CString::new(iface_name).map_err(|_| "invalid network interface name".to_string())?;
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        return Err(format!("route ip+net: no such network interface: {iface_name}"));
    }
    let mut out = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return Err("getifaddrs failed".into());
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let item = &*cur;
            if !item.ifa_addr.is_null() && !item.ifa_name.is_null() {
                let name = std::ffi::CStr::from_ptr(item.ifa_name).to_string_lossy();
                if name == iface_name {
                    let family = (*item.ifa_addr).sa_family as i32;
                    if family == libc::AF_INET6 {
                        let sin6 = &*(item.ifa_addr as *const libc::sockaddr_in6);
                        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        if !out.iter().any(|(a, _)| *a == ip) {
                            out.push((ip, idx));
                        }
                    }
                }
            }
            cur = item.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    Ok(out)
}

pub fn default_ipv6_interface() -> String {
    let mut ifaces = Vec::<(String, bool, Option<String>)>::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) == 0 {
            let mut cur = ifap;
            while !cur.is_null() {
                let item = &*cur;
                if !item.ifa_addr.is_null() && !item.ifa_name.is_null() {
                    let name = std::ffi::CStr::from_ptr(item.ifa_name).to_string_lossy().to_string();
                    let flags = item.ifa_flags as u32;
                    let up = (flags & (libc::IFF_UP as u32)) != 0;
                    let loopback = (flags & (libc::IFF_LOOPBACK as u32)) != 0;
                    let mut v6: Option<Ipv6Addr> = None;
                    if (*item.ifa_addr).sa_family as i32 == libc::AF_INET6 {
                        let sin6 = &*(item.ifa_addr as *const libc::sockaddr_in6);
                        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        if is_public_ipv6(ip) { v6 = Some(ip); }
                    }
                    if !up || loopback { cur = item.ifa_next; continue; }
                    if let Some(e) = ifaces.iter_mut().find(|(n, _, _)| *n == name) {
                        if v6.is_some() { e.2 = v6.map(|x| x.to_string()); }
                    } else {
                        ifaces.push((name, up, v6.map(|x| x.to_string())));
                    }
                }
                cur = item.ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
    }
    for (name, up, public6) in &ifaces {
        if *up && public6.is_some() { return name.clone(); }
    }
    ifaces.first().map(|x| x.0.clone()).unwrap_or_default()
}

fn parse_odhcpd_lease(content: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in content.split('\n') {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 9 || f[0] != "#" || f[7] != "128" { continue; }
        let duid = f[2];
        if duid.is_empty() || duid.len() % 2 != 0 || !duid.chars().all(|c| c.is_ascii_hexdigit()) { continue; }
        if u64::from_str_radix(f[3], 16).is_err() { continue; }
        if f[5].parse::<i64>().is_err() { continue; }
        if u64::from_str_radix(f[6], 16).is_err() { continue; }
        let mut name = f[4].trim().to_string();
        if name == "-" { name.clear(); }
        for tok in &f[8..] {
            let tok = tok.trim_end_matches("/128");
            let addr = if let Ok(ip) = tok.parse::<Ipv6Addr>() { ip }
                else if let Ok(ip) = tok.parse::<IpAddr>() { match ip { IpAddr::V6(v) => v, _ => continue } }
                else { continue };
            let key = format!("{}|{}|{}", f[1], duid.to_ascii_lowercase(), addr);
            if !seen.insert(key) { continue; }
            out.push(json!({"Name": name, "DUID": duid, "IPv6Addr": addr.to_string()}));
        }
    }
    out
}

fn parse_hosts_addresses(content: &str) -> HashMap<String, String> {
    let mut names = HashMap::new();
    for line in content.split('\n') {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 2 { continue; }
        let ip = match f[0].parse::<IpAddr>() { Ok(i) => i, Err(_) => continue };
        let mut name = f[1].to_string();
        if name == "-" { name.clear(); }
        names.insert(ip.to_string(), name);
    }
    names
}

fn odhcpd_clients() -> Result<(String, Vec<Value>), String> {
    let lease_path = Path::new("/tmp/odhcpd.leases");
    let host_path = Path::new("/tmp/hosts/odhcpd");
    let lease_file = if lease_path.is_file() { Some(lease_path) } else { None };
    let host_file = if host_path.is_file() { Some(host_path) } else { None };
    if lease_file.is_none() && host_file.is_none() {
        return Err("DHCPv6 lease file not found (checked /tmp/odhcpd.leases, /tmp/hosts/odhcpd)".into());
    }
    let used = lease_file.or(host_file).unwrap();
    let lease_content = match lease_file { Some(p) => fs::read_to_string(p).map_err(|e| e.to_string())?, None => String::new() };
    let host_content = match host_file { Some(p) => fs::read_to_string(p).map_err(|e| e.to_string())?, None => String::new() };
    let mut clients = parse_odhcpd_lease(&lease_content);
    if clients.is_empty() && lease_file.is_none() && host_file.is_some() {
        let names = parse_hosts_addresses(&host_content);
        let mut items: Vec<(IpAddr, String)> = names.into_iter().filter_map(|(k, v)| k.parse::<IpAddr>().ok().map(|ip| (ip, v))).collect();
        items.sort_by_key(|(ip, _)| *ip);
        clients = items.into_iter().map(|(ip, name)| json!({"Name": name, "DUID": "", "IPv6Addr": ip.to_string()})).collect();
    } else if !host_content.is_empty() {
        let names = parse_hosts_addresses(&host_content);
        for c in &mut clients {
            if let Some(addr) = c.get("IPv6Addr").and_then(|v| v.as_str()) {
                if let Some(name) = names.get(addr) {
                    if !name.is_empty() {
                        if let Some(o) = c.as_object_mut() { o.insert("Name".into(), json!(name)); }
                    }
                }
            }
        }
    }
    Ok((used.to_string_lossy().to_string(), clients))
}

fn probe_ipv6_targets(_ip: &str, targets: &str) -> String {
    let list: Vec<String> = targets.split(|c: char| c == '\n' || c == '\r' || c == ',' || c == ';' || c == ' ')
        .map(|s| s.trim()).filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
    if list.is_empty() { return "passed".into(); }
    "failed".into()
}

pub fn select_local_ipv6_address(opts: &Value, current_ip: &str) -> Value {
    let iface = jstr(opts, "interface").trim().to_string();
    let filter = jstr(opts, "filter").trim().to_string();
    let smart = jbool(opts, "smart");
    let preference_raw = jstr(opts, "preference");
    let preference = if preference_raw.trim().is_empty() { "stable".to_string() } else { preference_raw.trim().to_ascii_lowercase() };
    let verify = jbool(opts, "verify");
    let targets = jstr(opts, "targets");
    let mut res = json!({"ip": "", "addresses": []});
    if !matches!(preference.as_str(), "stable" | "shortest" | "longest") {
        let msg = format!("IPv6 地址优先选择方式无效：{}。", preference_raw);
        return json!({"ip": "", "addresses": [], "msg": msg, "err": msg});
    }
    if !filter.is_empty() && regex::Regex::new(r"^[+-]?\d+$").unwrap().is_match(&filter) {
        let msg = "按数字序号选择地址需要使用传统选择模式。".to_string();
        return json!({"ip": "", "addresses": [], "msg": msg, "err": msg});
    }
    let filter_rx = if !filter.is_empty() {
        match regex::Regex::new(&filter) {
            Ok(r) => Some(r),
            Err(_) => {
                let msg = "IPv6 地址筛选条件无效。".to_string();
                return json!({"ip": "", "addresses": [], "msg": msg, "err": msg});
            }
        }
    } else { None };
    let addrs = match interface_ipv6_all(&iface) {
        Ok(a) => a,
        Err(e) => return json!({"ip": "", "addresses": [], "msg": e, "err": e}),
    };
    let mut infos: Vec<Value> = Vec::new();
    for (ip, _idx) in addrs {
        let ip_str = ip.to_string();
        let reason = if !is_public_ipv6(ip) {
            "notPublic"
        } else if smart && false {
            "filtered"
        } else if let Some(rx) = &filter_rx {
            if !rx.is_match(&ip_str) { "filtered" } else { "candidate" }
        } else { "candidate" };
        infos.push(json!({
            "ip": ip_str, "state": "preferred", "temporary": false,
            "preferredLifetime": 4294967295u64, "validLifetime": 4294967295u64,
            "reason": reason, "probe": ""
        }));
    }
    if verify && !targets.trim().is_empty() {
        for item in &mut infos {
            if item.get("reason").and_then(|v| v.as_str()) == Some("candidate") {
                let ip = item.get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let probe = probe_ipv6_targets(&ip, &targets);
                if let Some(o) = item.as_object_mut() {
                    o.insert("probe".into(), json!(probe));
                    if probe != "passed" { o.insert("reason".into(), json!("filtered")); }
                }
            }
        }
    }
    let mut candidates: Vec<usize> = infos.iter().enumerate().filter(|(_, x)| x.get("reason").and_then(|v| v.as_str()) == Some("candidate")).map(|(i, _)| i).collect();
    if candidates.is_empty() {
        let msg = "没有符合筛选条件且处于首选状态的公网 IPv6 地址。".to_string();
        return json!({"ip": "", "addresses": infos, "msg": msg, "err": msg});
    }
    candidates.sort_by(|&i, &j| {
        let a = &infos[i];
        let b = &infos[j];
        let ai = a.get("ip").and_then(|v| v.as_str()).unwrap_or("");
        let bi = b.get("ip").and_then(|v| v.as_str()).unwrap_or("");
        match preference.as_str() {
            "shortest" => ai.len().cmp(&bi.len()).then(ai.cmp(bi)),
            "longest" => bi.len().cmp(&ai.len()).then(ai.cmp(bi)),
            _ => {
                if !current_ip.is_empty() {
                    if ai == current_ip && bi != current_ip { return std::cmp::Ordering::Less; }
                    if bi == current_ip && ai != current_ip { return std::cmp::Ordering::Greater; }
                }
                ai.len().cmp(&bi.len()).then(ai.cmp(bi))
            }
        }
    });
    let sel = candidates[0];
    if let Some(o) = infos[sel].as_object_mut() {
        o.insert("reason".into(), json!("selected"));
    }
    let ip = infos[sel].get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
    res["ip"] = json!(ip);
    res["addresses"] = json!(infos);
    res
}

fn resolve_net_interface_v4(iface: &str, pattern: &str) -> Result<String, String> {
    let rx = if pattern.trim().is_empty() { None } else {
        Some(regex::Regex::new(pattern.trim()).map_err(|_| "invalid IPReg".to_string())?)
    };
    let check = |ip: Ipv4Addr| -> bool {
        match &rx { Some(r) => r.is_match(&ip.to_string()), None => true }
    };
    let iface = iface.trim();
    let mut candidates: Vec<Ipv4Addr> = Vec::new();
    if !iface.is_empty() {
        let cname = std::ffi::CString::new(iface).map_err(|_| "route ip+net: no such network interface".to_string())?;
        let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        if idx == 0 {
            return Err("route ip+net: no such network interface".into());
        }
        for ip in interface_ips(iface, false) {
            if let IpAddr::V4(v4) = ip {
                if v4.is_loopback() && !iface.eq_ignore_ascii_case("lo") { continue; }
                if check(v4) { candidates.push(v4); }
            }
        }
        return candidates.first().map(|x| x.to_string()).ok_or_else(|| format!("no IPv4 address found on interface {iface}"));
    }
    for ip in interface_ips("", false) {
        if let IpAddr::V4(v4) = ip {
            if !v4.is_loopback() && check(v4) { return Ok(v4.to_string()); }
        }
    }
    // interface_ips("") iterates all interfaces; fall back explicit loop
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) == 0 {
            let mut cur = ifap;
            while !cur.is_null() {
                let item = &*cur;
                if !item.ifa_addr.is_null() {
                    let flags = item.ifa_flags as u32;
                    if (flags & libc::IFF_UP as u32) != 0 && (flags & libc::IFF_LOOPBACK as u32) == 0 && (*item.ifa_addr).sa_family as i32 == libc::AF_INET {
                        let sin = &*(item.ifa_addr as *const libc::sockaddr_in);
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        if !ip.is_loopback() && check(ip) {
                            libc::freeifaddrs(ifap);
                            return Ok(ip.to_string());
                        }
                    }
                }
                cur = item.ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
    }
    Err("no IPv4 address found on any interface".into())
}

fn resolve_net_interface_v6(iface: &str, filter: &str, smart: bool, preference: &str, verify: bool, targets: &str) -> Result<String, String> {
    let opts = json!({
        "interface": iface.trim(), "filter": filter.trim(), "smart": smart,
        "preference": if preference.trim().is_empty() { "stable" } else { preference.trim() },
        "verify": verify, "targets": targets.trim(),
    });
    let res = select_local_ipv6_address(&opts, "");
    if let Some(err) = res.get("err").and_then(|v| v.as_str()) {
        if !err.is_empty() { return Err(err.to_string()); }
    }
    let ip = res.get("ip").and_then(|v| v.as_str()).unwrap_or("");
    if ip.is_empty() {
        if let Some(msg) = res.get("msg").and_then(|v| v.as_str()) { return Err(msg.to_string()); }
        return Err("no public IPv6 address".into());
    }
    Ok(ip.to_string())
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("hmac-sha1");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn format_reqwest_err(e: &reqwest::Error) -> String {
    let mut parts = vec![e.to_string()];
    let mut src: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(s) = src {
        parts.push(s.to_string());
        src = s.source();
    }
    let all = parts.join(": ");
    let low = all.to_ascii_lowercase();
    if low.contains("connection refused") || low.contains("os error 111") {
        return "dial tcp: connect: connection refused".into();
    }
    if low.contains("connection reset") || low.contains("os error 104") {
        return "read tcp: connection reset by peer".into();
    }
    all
}

fn make_proxy(proxy_type: &str, addr: &str, user: &str, pass: &str) -> Option<reqwest::Proxy> {
    if addr.trim().is_empty() { return None; }
    let scheme = if proxy_type.trim().is_empty() { "http" } else { proxy_type.trim().trim_end_matches("://") };
    let url = format!("{}://{}", scheme, addr.trim());
    let mut p = reqwest::Proxy::all(&url).ok()?;
    if !user.is_empty() || !pass.is_empty() {
        p = p.basic_auth(user, pass);
    }
    Some(p)
}

pub async fn query_ip_source(client: &reqwest::Client, task: &Value, family: i32, kind: &str, value: &str) -> Result<String, String> {
    let fam_label = if family == 6 { "IPv6" } else { "IPv4" };
    let key = format!("{family}|{kind}|{value}");
    if let Some(ip) = ip_cache_get(&key) { return Ok(ip); }
    let timeout_secs = jint(task, "HttpClientTimeout");
    let timeout = if timeout_secs <= 0 { Duration::from_secs(15) } else { Duration::from_secs(timeout_secs as u64) };
    let res: Result<String, String> = match kind {
        "url" => {
            if let Some(rest) = value.strip_prefix("stun://") {
                query_stun(rest, value, family, timeout).await
            } else if let Some(rest) = value.strip_prefix("dns://") {
                query_dns(rest, family, timeout).await
            } else {
                query_http_get_ip(client, task, family, value, timeout).await
            }
        }
        "command" => {
            let cname = value.to_string();
            let out = tokio::time::timeout(timeout, async move {
                let mut cmd = tokio::process::Command::new("sh");
                cmd.arg("-c").arg(&cname);
                cmd.kill_on_drop(true);
                let o = cmd.output().await.map_err(|e| format!("runcommand error:{e}"))?;
                if !o.status.success() {
                    return Err(format!("runcommand error:exit status {}", o.status.code().unwrap_or(-1)));
                }
                Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
            }).await.map_err(|_| "command timeout".to_string())?;
            let out = out?;
            let ip = first_command_ip(&out, family);
            if ip.is_empty() { Err(format!("Failed_to_obtain_IP_from_interface [command][{fam_label}][{out}]")) } else { Ok(ip) }
        }
        "netInterface" => {
            if family == 4 {
                resolve_net_interface_v4(value, &jstr(task, "V4NetInterfaceIPReg"))
            } else {
                resolve_net_interface_v6(value, &jstr(task, "V6NetInterfaceIPReg"), jbool(task, "V6NetInterfaceSmart"), &jstr(task, "V6NetInterfacePreference"), jbool(task, "V6NetInterfaceVerify"), &jstr(task, "V6NetInterfaceProbeTargets"))
            }
        }
        "odhcpdfile" => {
            let (_, clients) = odhcpd_clients()?;
            let mut duid = jstr(task, "V6DUID").trim().to_string();
            if duid.is_empty() { duid = jstr(task, "PreDUID").trim().to_string(); }
            let mut found = String::new();
            for c in clients {
                let d = c.get("DUID").and_then(|v| v.as_str()).unwrap_or("");
                if d.trim().eq_ignore_ascii_case(&duid) {
                    found = c.get("IPv6Addr").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    break;
                }
            }
            if found.is_empty() { Err("ODHCPD client not found".into()) } else { Ok(found) }
        }
        "router" => {
            let src = if family == 6 { task.get("V6RouterIP") } else { task.get("V4RouterIP") };
            match src {
                Some(s) if s.is_object() => query_router_ip(s, family).await,
                _ => Err("RouterInvalidConfig".into()),
            }
        }
        _ => Err(format!("Unsupported_method_of_obtaining_IP [{kind}][{fam_label}]")),
    };
    if let Ok(ref ip) = res {
        if !ip.is_empty() {
            ip_cache_set(&key, ip);
        }
    }
    res
}

fn ip_cache() -> &'static Mutex<HashMap<String, (String, Instant)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (String, Instant)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}
fn ip_cache_get(key: &str) -> Option<String> {
    let mut m = ip_cache().lock();
    if let Some((ip, exp)) = m.get(key) {
        if Instant::now() < *exp { return Some(ip.clone()); }
        m.remove(key);
    }
    None
}
fn ip_cache_set(key: &str, ip: &str) {
    ip_cache().lock().insert(key.to_string(), (ip.to_string(), Instant::now() + Duration::from_secs(1)));
}

pub fn first_command_ip(output: &str, family: i32) -> String {
    for f in output.split_whitespace() {
        let t = f.trim_matches(|c: char| ",;()[]{}\"'".contains(c));
        if let Ok(ip) = t.parse::<IpAddr>() {
            match (family, ip) {
                (4, IpAddr::V4(v4)) => return v4.to_string(),
                (6, IpAddr::V6(v6)) => return v6.to_string(),
                _ => {}
            }
        }
    }
    extract_first_ip_family(output, family)
}

async fn query_http_get_ip(client: &reqwest::Client, task: &Value, family: i32, raw_url: &str, timeout: Duration) -> Result<String, String> {
    let fam_label = if family == 6 { "IPv6" } else { "IPv4" };
    let parsed = url::Url::parse(raw_url).map_err(|e| format!("parse \"{raw_url}\": {e}"))?;
    if let Some(host) = parsed.host_str() {
        if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
            let ok = matches!((family, ip), (4, IpAddr::V4(_)) | (6, IpAddr::V6(_)));
            if !ok {
                let net = if family == 6 { "tcp6" } else { "tcp4" };
                return Err(format!("dial {net} {host}: no suitable address found"));
            }
        }
    }
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .danger_accept_invalid_certs(jbool(task, "InsecureSkipVerify"))
        .pool_max_idle_per_host(0)
        .user_agent(DDNS_IP_QUERY_UA);
    if let Some(p) = make_proxy(&jstr(task, "/DNS/HttpClientProxyType"), &jstr(task, "/DNS/HttpClientProxyAddr"), &jstr(task, "/DNS/HttpClientProxyUser"), &jstr(task, "/DNS/HttpClientProxyPassword")) {
        builder = builder.proxy(p);
    }
    let _ = client;
    let http = builder.build().map_err(|e| e.to_string())?;
    let resp = match tokio::time::timeout(timeout, http.get(raw_url).send()).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let msg = format_reqwest_err(&e);
            let low = msg.to_ascii_lowercase();
            if raw_url.starts_with("https://") && (low.contains("tls") || low.contains("handshake") || low.contains("certificate") || low.contains("unexpected") || low.contains("ssl") || low.contains("wrong version") || low.contains("corrupt") || low.contains("invalidcontenttype")) {
                return Err(format!("server gave HTTP response to HTTPS client: {msg}"));
            }
            return Err(msg);
        }
        Err(_) => return Err("context deadline exceeded".into()),
    };
    let status = resp.status();
    let body = tokio::time::timeout(timeout, resp.text()).await.map_err(|_| "read body timeout".to_string())?.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("Failed_to_obtain_IP_from_interface [{raw_url}][{fam_label}][{body}]"));
    }
    let ip = extract_first_ip_family(&body, family);
    if ip.is_empty() {
        return Err(format!("Failed_to_obtain_IP_from_interface [{raw_url}][{fam_label}][{body}]"));
    }
    Ok(ip)
}

async fn udp_exchange(hostport: &str, family: i32, packet: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let bind = if family == 6 { "[::]:0" } else { "0.0.0.0:0" };
    let sock = tokio::net::UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    sock.connect(hostport).await.map_err(|e| format!("udp{} {hostport}: {}", family, e.to_string().to_ascii_lowercase()))?;
    sock.send(packet).await.map_err(|e| format!("udp{} {hostport}: {}", family, e.to_string().to_ascii_lowercase()))?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(timeout, sock.recv(&mut buf)).await
        .map_err(|_| format!("udp{} {hostport}: i/o timeout", family))?
        .map_err(|e| format!("udp{} {hostport}: {}", family, e.to_string().to_ascii_lowercase()))?;
    buf.truncate(n);
    Ok(buf)
}

async fn query_stun(hp_raw: &str, raw_url: &str, family: i32, timeout: Duration) -> Result<String, String> {
    let mut hp = hp_raw.split(|c| c == '/' || c == '?').next().unwrap_or("").to_string();
    if !hp.contains(':') {
        hp = format!("{hp}:3478");
    }
    let t = timeout.min(Duration::from_secs(5));
    let mut req = [0u8; 20];
    req[0] = 0; req[1] = 1;
    req[4] = 0x21; req[5] = 0x12; req[6] = 0xA4; req[7] = 0x42;
    let rnd: [u8; 12] = rand_bytes();
    req[8..20].copy_from_slice(&rnd);
    let resp = udp_exchange(&hp, family, &req, t).await.map_err(|e| format!("unexpected STUN response: {e}"))?;
    if resp.len() < 20 || resp[0] != 0x01 || resp[1] != 0x01 {
        return Err("unexpected STUN response: invalid stun response".into());
    }
    let mlen = u16::from_be_bytes([resp[2], resp[3]]) as usize;
    let end = (20 + mlen).min(resp.len());
    let mut off = 20;
    let mut mapped: Option<IpAddr> = None;
    while off + 4 <= end {
        let typ = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let len = u16::from_be_bytes([resp[off + 2], resp[off + 3]]) as usize;
        off += 4;
        if off + len > end { break; }
        let val = &resp[off..off + len];
        if (typ == 0x0020 || typ == 0x0001) && val.len() >= 8 {
            let fam = val[1];
            let mut port = u16::from_be_bytes([val[2], val[3]]);
            if typ == 0x0020 { port ^= 0x2112; }
            let _ = port;
            if fam == 0x01 && val.len() >= 8 {
                let mut oct = [0u8; 4];
                for i in 0..4 {
                    oct[i] = if typ == 0x0020 { val[4 + i] ^ req[4 + i] } else { val[4 + i] };
                }
                mapped = Some(IpAddr::V4(Ipv4Addr::from(oct)));
            } else if fam == 0x02 && val.len() >= 20 {
                let mut oct = [0u8; 16];
                for i in 0..16 {
                    let mask = if i < 4 { req[4 + i] } else { 0 };
                    oct[i] = if typ == 0x0020 { val[4 + i] ^ mask } else { val[4 + i] };
                }
                mapped = Some(IpAddr::V6(Ipv6Addr::from(oct)));
            }
        }
        off += (len + 3) & !3;
    }
    let ip = mapped.ok_or_else(|| "unexpected STUN response: invalid stun mapped address".to_string())?;
    match (family, ip) {
        (4, IpAddr::V4(v4)) => Ok(v4.to_string()),
        (6, IpAddr::V6(v6)) => Ok(v6.to_string()),
        _ => Err("unexpected STUN response: stun returned wrong address family".into()),
    }
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut b);
    } else {
        for x in b.iter_mut() {
            *x = random_key(1).as_bytes()[0];
        }
    }
    b
}

fn build_dns_query(domain: &str, qtype: u16) -> Vec<u8> {
    let mut b = Vec::new();
    let id = rand_bytes::<2>();
    b.extend_from_slice(&id);
    b.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.trim_end_matches('.').split('.') {
        let l = label.as_bytes();
        let l = if l.len() > 63 { &l[..63] } else { l };
        b.push(l.len() as u8);
        b.extend_from_slice(l);
    }
    b.push(0);
    b.extend_from_slice(&qtype.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b
}

fn skip_dns_name(buf: &[u8], mut off: usize) -> Result<usize, String> {
    loop {
        if off >= buf.len() { return Err("dns name out of bounds".into()); }
        let l = buf[off] as usize;
        if l == 0 { return Ok(off + 1); }
        if l & 0xc0 == 0xc0 {
            if off + 2 > buf.len() { return Err("dns compression out of bounds".into()); }
            return Ok(off + 2);
        }
        off += 1 + l;
    }
}

async fn query_dns(rest: &str, family: i32, timeout: Duration) -> Result<String, String> {
    let (hostport_raw, path_part) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, ""),
    };
    if hostport_raw.is_empty() { return Err("invalid dns source".into()); }
    let mut hostport = hostport_raw.to_string();
    if !hostport.contains(':') { hostport = format!("{hostport}:53"); }
    let parts: Vec<&str> = path_part.split('/').collect();
    if parts.is_empty() || parts[0].trim().is_empty() { return Err("invalid dns source".into()); }
    let domain = parts[0].trim();
    let mut qtype: u16 = if family == 6 { 28 } else { 1 };
    if parts.len() > 1 {
        match parts[1].trim().to_ascii_uppercase().as_str() {
            "AAAA" => qtype = 28,
            "A" => qtype = 1,
            _ => {}
        }
    }
    let t = timeout.min(Duration::from_secs(5));
    let query = build_dns_query(domain, qtype);
    let buf = udp_exchange(&hostport, family, &query, t).await?;
    if buf.len() < 12 { return Err("dns response too short".into()); }
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut off = 12;
    off = skip_dns_name(&buf, off)?;
    if off + 4 > buf.len() { return Err("dns response truncated".into()); }
    off += 4;
    for _ in 0..ancount {
        off = skip_dns_name(&buf, off)?;
        if off + 10 > buf.len() { return Err("dns response truncated".into()); }
        let typ = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let rdlen = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
        off += 10;
        if off + rdlen > buf.len() { return Err("dns response truncated".into()); }
        let data = &buf[off..off + rdlen];
        off += rdlen;
        if typ == 1 && rdlen == 4 && family == 4 {
            return Ok(Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string());
        }
        if typ == 28 && rdlen == 16 && family == 6 {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(data);
            let ip = Ipv6Addr::from(oct);
            if !ip.is_unspecified() {
                return Ok(ip.to_string());
            }
        }
    }
    Err("DNS query returned no records of the requested type".into())
}

async fn get_task_ip(client: &reqwest::Client, task: &Value, family: i32) -> Result<String, String> {
    let label = jstr(task, "TaskName");
    let fam_label = if family == 6 { "IPv6" } else { "IPv4" };
    let (typ_raw, field) = if family == 4 {
        (jstr(task, "V4QueryIPType"), jstr(task, "V4QueryUrl"))
    } else {
        (jstr(task, "V6QueryIPType"), jstr(task, "V6QueryUrl"))
    };
    let typ = if typ_raw.trim().is_empty() { "url".to_string() } else { typ_raw.trim().to_string() };
    let wrap_err = |source: &str, err_text: &str| format!("[{label}][Interface_access_failed [{source}][{err_text}]\n]\nAll_interfaces_querying_the_public_network_failed [{fam_label}][{label}]");
    match typ.as_str() {
        "url" => {
            let sources: Vec<String> = field.split('\n').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            if sources.is_empty() {
                return Err(format!("All_interfaces_querying_the_public_network_failed [{fam_label}][{label}]"));
            }
            let mut errs = String::new();
            for src in sources {
                match query_ip_source(client, task, family, "url", &src).await {
                    Ok(ip) if !ip.is_empty() => return Ok(ip),
                    Ok(_) => {
                        errs.push_str(&format!("[{label}][Interface_access_failed [{src}][Failed_to_obtain_IP_from_interface [{src}][{fam_label}][]\n]\n"));
                    }
                    Err(e) => {
                        errs.push_str(&format!("[{label}][Interface_access_failed [{src}][{e}\n]\n"));
                    }
                }
            }
            errs.push_str(&format!("All_interfaces_querying_the_public_network_failed [{fam_label}][{label}]"));
            Err(errs)
        }
        "netInterface" => {
            if family == 4 {
                let iface = jstr(task, "V4NetInterface");
                match query_ip_source(client, task, 4, "netInterface", &iface).await {
                    Ok(ip) => Ok(ip), Err(e) => Err(wrap_err(&iface, &e)),
                }
            } else {
                let iface = jstr(task, "V6NetInterface");
                match query_ip_source(client, task, 6, "netInterface", &iface).await {
                    Ok(ip) => Ok(ip), Err(e) => Err(wrap_err(&iface, &e)),
                }
            }
        }
        "command" => {
            let cmd = if family == 6 { jstr(task, "V6GetIPScript") } else { jstr(task, "V4GetIPScript") };
            match query_ip_source(client, task, family, "command", &cmd).await {
                Ok(ip) => Ok(ip), Err(e) => Err(wrap_err(&cmd, &e)),
            }
        }
        "odhcpdfile" => {
            let mut duid = jstr(task, "V6DUID");
            if duid.is_empty() { duid = jstr(task, "PreDUID"); }
            match query_ip_source(client, task, 6, "odhcpdfile", &duid).await {
                Ok(ip) => Ok(ip),
                Err(e) => Err(wrap_err(&duid, &e)),
            }
        }
        "router" => {
            match query_ip_source(client, task, family, "router", "").await {
                Ok(ip) => Ok(ip), Err(e) => Err(wrap_err("router", &e)),
            }
        }
        _ => Err(wrap_err(&typ, &format!("Unsupported_method_of_obtaining_IP [{typ}][{fam_label}]"))),
    }
}

fn find_placeholders(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'{' {
            if let Some(rel) = s[i + 1..].find('}') {
                let name = &s[i + 1..i + 1 + rel];
                if !name.is_empty() { out.push(name.to_string()); }
                i += rel + 2;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn replace_placeholders(s: &str, vars: &HashMap<String, String>, hash_prefix: bool) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if hash_prefix && bytes[i] == b'#' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel) = s[i + 2..].find('}') {
                let end = i + 2 + rel;
                let name = &s[i + 2..end];
                out.push_str(&s[start..i]);
                if let Some(val) = vars.get(name) { out.push_str(val); } else { out.push_str(&s[i..=end]); }
                i = end + 1;
                start = i;
                continue;
            }
        }
        if bytes[i] == b'{' {
            if let Some(rel) = s[i + 1..].find('}') {
                let end = i + 1 + rel;
                let name = &s[i + 1..end];
                out.push_str(&s[start..i]);
                if let Some(val) = vars.get(name) { out.push_str(val); } else { out.push_str(&s[i..=end]); }
                i = end + 1;
                start = i;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&s[start..]);
    out
}

fn replace_callback_string(s: &str, vars: &HashMap<String, String>) -> String {
    let first = replace_placeholders(s, vars, true);
    replace_placeholders(&first, vars, false)
}

fn render_header_lines(lines: &Value, vars: &HashMap<String, String>, replace_unknown: bool) -> Result<(HashMap<String, String>, String, String), String> {
    let mut headers = HashMap::new();
    let mut basic_user = String::new();
    let mut basic_pass = String::new();
    let arr = match lines.as_array() { Some(a) => a, None => &Vec::new() };
    // use local empty vec binding safely
    if arr.is_empty() { return Ok((headers, basic_user, basic_pass)); }
    for (idx, item) in arr.iter().enumerate() {
        let raw = match item.as_str() { Some(s) => s, None => continue };
        let entry = raw.trim();
        if entry.is_empty() { continue; }
        let ci = match entry.find(':') { Some(i) => i, None => return Err(format!("invalid webhook header at entry {}", idx + 1)) };
        let name = entry[..ci].trim();
        let mut value = entry[ci + 1..].trim().to_string();
        if name.is_empty() { return Err(format!("invalid webhook header at entry {}", idx + 1)); }
        if replace_unknown { value = replace_callback_string(&value, vars); }
        if name.eq_ignore_ascii_case("BasicAuthUserName") { basic_user = value; continue; }
        if name.eq_ignore_ascii_case("BasicAuthPassword") { basic_pass = value; continue; }
        headers.insert(name.to_string(), value);
    }
    Ok((headers, basic_user, basic_pass))
}

fn build_callback_vars(task: &Value, info_v4: &str, info_v6: &str, rec: &Value, typ: &str, answer: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    m.insert("ip".into(), answer.to_string());
    m.insert("domain".into(), record_display_domain(rec));
    m.insert("recordType".into(), typ.to_string());
    let ttl = record_ttl_str(rec);
    m.insert("ttl".into(), if !ttl.is_empty() && ttl != "0" { ttl } else { String::new() });
    m.insert("answer".into(), answer.to_string());
    if !info_v4.is_empty() { m.insert("ipv4Addr".into(), info_v4.to_string()); }
    if !info_v6.is_empty() { m.insert("ipv6Addr".into(), info_v6.to_string()); }
    m
}

fn callback_client(task: &Value, timeout: Duration) -> Result<reqwest::Client, String> {
    let dns = task.get("DNS").cloned().unwrap_or(Value::Null);
    let mut b = reqwest::Client::builder()
        .timeout(timeout)
        .danger_accept_invalid_certs(jbool(task, "InsecureSkipVerify"))
        .pool_max_idle_per_host(0);
    if let Some(p) = make_proxy(&jstr(&dns, "HttpClientProxyType"), &jstr(&dns, "HttpClientProxyAddr"), &jstr(&dns, "HttpClientProxyUser"), &jstr(&dns, "HttpClientProxyPassword")) {
        b = b.proxy(p);
    }
    b.build().map_err(|e| e.to_string())
}

async fn callback_exec(task: &Value, vars: &HashMap<String, String>) -> Result<String, String> {
    let cb = task.pointer("/DNS/Callback").cloned().filter(|v| v.is_object()).unwrap_or_else(|| json!({}));
    let raw_url = replace_callback_string(&jstr(&cb, "URL"), vars);
    let method_orig = jstr(&cb, "Method");
    let method = method_orig.trim().to_ascii_lowercase();
    if !matches!(method.as_str(), "get" | "post" | "put" | "delete") {
        return Err(format!("Callback error[{raw_url}]：未支持的Callback请求方法:{method_orig}"));
    }
    let headers_val = cb.get("Headers").cloned().unwrap_or(Value::Array(vec![]));
    let (headers, basic_user, basic_pass) = render_header_lines(&headers_val, vars, true)
        .map_err(|e| format!("Callback error[{raw_url}]：{e}"))?;
    let body_str = replace_callback_string(&jstr(&cb, "RequestBody"), vars);
    let m = match method.as_str() {
        "get" => reqwest::Method::GET,
        "post" => reqwest::Method::POST,
        "put" => reqwest::Method::PUT,
        "delete" => reqwest::Method::DELETE,
        _ => reqwest::Method::GET,
    };
    let timeout_secs = jint(task, "HttpClientTimeout");
    let timeout = if timeout_secs <= 0 { Duration::from_secs(15) } else { Duration::from_secs(timeout_secs as u64) };
    let client = callback_client(task, timeout).map_err(|e| format!("Callback error[{raw_url}]：{e}"))?;
    let mut req = client.request(m.clone(), &raw_url);
    let ua = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("User-Agent")).map(|(_, v)| v.clone()).filter(|v| !v.is_empty()).unwrap_or_else(|| DDNS_CALLBACK_UA.to_string());
    req = req.header("User-Agent", ua);
    let content_type = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("Content-Type")).map(|(_, v)| v.clone());
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("User-Agent") || k.eq_ignore_ascii_case("Content-Type") { continue; }
        req = req.header(k, v);
    }
    if m == reqwest::Method::POST || m == reqwest::Method::PUT {
        let ct = content_type.unwrap_or_else(|| "text/plain".to_string());
        if !ct.is_empty() { req = req.header("Content-Type", ct); }
        req = req.body(body_str);
    } else if let Some(ct) = content_type {
        if !ct.is_empty() { req = req.header("Content-Type", ct); }
    }
    if !basic_user.is_empty() || !basic_pass.is_empty() {
        use base64::Engine as _;
        let raw = format!("{basic_user}:{basic_pass}");
        req = req.header("Authorization", format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())));
    }
    let resp = tokio::time::timeout(timeout, req.send()).await
        .map_err(|_| format!("Callback error[{raw_url}]：context deadline exceeded"))?
        .map_err(|e| format!("Callback error[{raw_url}]：{}", format_reqwest_err(&e)))?;
    let status = resp.status();
    let resp_body = tokio::time::timeout(timeout, resp.text()).await
        .map_err(|_| format!("Callback error[{raw_url}]：context deadline exceeded"))?
        .map_err(|e| format!("Callback error[{raw_url}]：{e}"))?;
    if !status.is_success() {
        return Err(format!("callback failed:\n statusCode:{}\n{resp_body}", status.as_u16()));
    }
    if !jbool(&cb, "DisableCallbackSuccessContentCheck") {
        let mut matched = false;
        if let Some(arr) = cb.get("CallbackSuccessContent").and_then(|v| v.as_array()) {
            for pat in arr {
                let pat_s = pat.as_str().unwrap_or("");
                let want = replace_callback_string(pat_s, vars);
                if resp_body.contains(&want) { matched = true; break; }
            }
        }
        if !matched {
            return Err(format!("callback failed:\n{resp_body}"));
        }
    }
    Ok(resp_body)
}

fn webhook_success_policy(disable: bool, success_content: &Value, status: u16, body: &str, vars: &HashMap<String, String>) -> String {
    if !(200..300).contains(&status) {
        return format!("NetworkCallApiFailure :\n statusCode:{status}\n{body}");
    }
    if disable { return String::new(); }
    if let Some(arr) = success_content.as_array() {
        for pat in arr {
            let want = replace_callback_string(pat.as_str().unwrap_or(""), vars);
            if body.contains(&want) { return String::new(); }
        }
    }
    format!("NetworkCallApiFailure :\n statusCode:{status}\n{body}")
}

#[derive(Default, Clone)]
pub struct WebhookResult {
    pub response: String,
    pub err_msg: String,
}

fn build_webhook_client(wc: &Value, timeout_secs: i64) -> Result<reqwest::Client, String> {
    let timeout = Duration::from_secs(timeout_secs.clamp(1, 600) as u64);
    let mut b = reqwest::Client::builder()
        .timeout(timeout)
        .danger_accept_invalid_certs(jbool(wc, "WebhookInsecureSkipVerify"))
        .pool_max_idle_per_host(0);
    let local = jstr(wc, "WebhookLocalAddr");
    if !local.trim().is_empty() {
        let s = local.trim();
        let ip = s.parse::<IpAddr>().ok().or_else(|| s.parse::<SocketAddr>().ok().map(|sa| sa.ip()));
        if let Some(ip) = ip { b = b.local_address(ip); }
    }
    let ptype = jstr(wc, "WebhookProxy");
    let paddr = jstr(wc, "WebhookProxyAddr");
    if !paddr.trim().is_empty() {
        if let Some(p) = make_proxy(&ptype, &paddr, &jstr(wc, "WebhookProxyUser"), &jstr(wc, "WebhookProxyPassword")) {
            b = b.proxy(p);
        }
    }
    b.build().map_err(|e| e.to_string())
}

fn webhook_reencode_url(raw_url: &str) -> Result<String, String> {
    let mut u = url::Url::parse(raw_url).map_err(|e| format!("url format parse error:{e}"))?;
    if u.host_str().map(|h| !h.is_empty()).unwrap_or(false) || !u.scheme().is_empty() {
        let mut pairs: Vec<(String, String)> = u.query_pairs().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in pairs { ser.append_pair(&k, &v); }
        let q = ser.finish();
        if q.is_empty() { u.set_query(None); } else { u.set_query(Some(&q)); }
        return Ok(u.to_string());
    }
    Ok(raw_url.to_string())
}

pub async fn webhook_do(wc: &Value, vars: &HashMap<String, String>, outer_secs: u64) -> WebhookResult {
    let method_orig = jstr(wc, "WebhookMethod").trim().to_string();
    let method = method_orig.to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "DELETE") {
        return WebhookResult { response: String::new(), err_msg: format!("UnsupportMethod {}", jstr(wc, "WebhookMethod")) };
    }
    let raw_url_init = replace_callback_string(&jstr(wc, "WebhookURL"), vars);
    let raw_url = match webhook_reencode_url(&raw_url_init) {
        Ok(u) => u, Err(e) => return WebhookResult { response: String::new(), err_msg: e },
    };
    let headers_val = wc.get("WebhookHeaders").cloned().unwrap_or(Value::Array(vec![]));
    let (headers, basic_user, basic_pass) = match render_header_lines(&headers_val, vars, true) {
        Ok(x) => x, Err(e) => return WebhookResult { response: String::new(), err_msg: e },
    };
    let body_str = replace_callback_string(&jstr(wc, "WebhookRequestBody"), vars);
    let attempts = 1 + jint(wc, "RetryCount").max(0);
    let mut retry_interval = jint(wc, "RetryInterval");
    if retry_interval <= 0 { retry_interval = 500; }
    let mut timeout = jint(wc, "WebHookTimeout");
    if timeout <= 0 { timeout = 15; }
    if timeout > 600 { timeout = 600; }
    let deadline = Instant::now() + Duration::from_secs(outer_secs);
    let client = match build_webhook_client(wc, timeout) {
        Ok(c) => c, Err(e) => return WebhookResult { response: String::new(), err_msg: format!("NetworkCallApiFailure {e}") },
    };
    let mut last = WebhookResult::default();
    for attempt in 0..attempts {
        if attempt > 0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() { return last; }
            tokio::time::sleep(Duration::from_millis(retry_interval as u64).min(rem)).await;
            if Instant::now() >= deadline { return last; }
        }
        let m = match method.as_str() {
            "GET" => reqwest::Method::GET, "POST" => reqwest::Method::POST, "PUT" => reqwest::Method::PUT,
            "DELETE" => reqwest::Method::DELETE, _ => reqwest::Method::GET,
        };
        let mut req = client.request(m.clone(), &raw_url);
        let ua = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("User-Agent")).map(|(_, v)| v.clone()).filter(|v| !v.is_empty()).unwrap_or_else(|| DDNS_CALLBACK_UA.to_string());
        req = req.header("User-Agent", ua);
        let content_type = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("Content-Type")).map(|(_, v)| v.clone());
        for (k, v) in &headers {
            if k.eq_ignore_ascii_case("User-Agent") || k.eq_ignore_ascii_case("Content-Type") { continue; }
            req = req.header(k, v);
        }
        if m == reqwest::Method::POST || m == reqwest::Method::PUT {
            let ct = content_type.unwrap_or_else(|| "application/json;charset=utf-8".to_string());
            if !ct.is_empty() { req = req.header("Content-Type", ct); }
            req = req.body(body_str.clone());
        } else if let Some(ct) = content_type {
            if !ct.is_empty() { req = req.header("Content-Type", ct); }
        }
        if !basic_user.is_empty() || !basic_pass.is_empty() {
            use base64::Engine as _;
            let raw = format!("{basic_user}:{basic_pass}");
            req = req.header("Authorization", format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())));
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() { return last; }
        let send_timeout = Duration::from_secs(timeout as u64).min(rem);
        let resp = match tokio::time::timeout(send_timeout, req.send()).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                last = WebhookResult { response: String::new(), err_msg: format!("NetworkCallApiFailure {}", format_reqwest_err(&e)) };
                continue;
            }
            Err(_) => {
                last = WebhookResult { response: String::new(), err_msg: "NetworkCallApiFailure context deadline exceeded".into() };
                continue;
            }
        };
        let status = resp.status().as_u16();
        let limit = jint(wc, "WebhookResponseLimitBytes");
        let limit = if limit > 0 { limit as usize } else { 2 * 1024 * 1024 };
        let resp_body = match tokio::time::timeout(send_timeout, resp.bytes()).await {
            Ok(Ok(b)) => String::from_utf8_lossy(&b[..b.len().min(limit)]).to_string(),
            Ok(Err(e)) => {
                last = WebhookResult { response: String::new(), err_msg: format!("NetworkCallApiFailure {e}") };
                continue;
            }
            Err(_) => {
                last = WebhookResult { response: String::new(), err_msg: "NetworkCallApiFailure context deadline exceeded".into() };
                continue;
            }
        };
        let err = webhook_success_policy(jbool(wc, "WebhookDisableCallbackSuccessContentCheck"), wc.get("WebhookSuccessContent").unwrap_or(&Value::Null), status, &resp_body, vars);
        last = WebhookResult { response: resp_body, err_msg: err };
        if last.err_msg.is_empty() { return last; }
    }
    last
}

pub fn webhook_test_vars() -> HashMap<String, String> {
    let s = ["www1.google.com", "www2.google.com", "www3.google.com", "www4.google.com"];
    let f = ["www1.github.com", "www2.github.com", "www3.github.com", "www4.github.com"];
    let mut m = HashMap::new();
    m.insert("ipAddr".into(), "66.66.66.66".into());
    m.insert("ipv4Addr".into(), "66.66.66.66".into());
    m.insert("ipv6Addr".into(), "::6".into());
    m.insert("successDomains".into(), s.join(","));
    m.insert("failedDomains".into(), f.join(","));
    m.insert("successDomainsLine".into(), s.join("\\n"));
    m.insert("failedDomainsLine".into(), f.join("\\n"));
    m.insert("time".into(), now_dash());
    m
}

fn webhook_vars_from_info(task: &Value, info: &TaskInfo) -> HashMap<String, String> {
    let mut vars = HashMap::new();
    vars.insert("ipAddr".into(), String::new());
    vars.insert("ipv4Addr".into(), info.ipv4_addr.clone());
    vars.insert("ipv6Addr".into(), info.ipv6_addr.clone());
    vars.insert("successDomains".into(), String::new());
    vars.insert("failedDomains".into(), String::new());
    vars.insert("successDomainsLine".into(), String::new());
    vars.insert("failedDomainsLine".into(), String::new());
    vars.insert("time".into(), now_dash());
    if jstr(task, "TaskType") == "IPv4" {
        vars.insert("ipAddr".into(), vars.get("ipv4Addr").cloned().unwrap_or_default());
    } else {
        vars.insert("ipAddr".into(), vars.get("ipv6Addr").cloned().unwrap_or_default());
    }
    let mut success = Vec::new();
    let mut failed = Vec::new();
    if let Some(recs) = task.get("Records").and_then(|v| v.as_array()) {
        for rec in recs {
            if rec.get("Disable").and_then(|v| v.as_bool()).unwrap_or(false) { continue; }
            let dom = record_display_domain(rec);
            if dom.is_empty() { continue; }
            let key = rec.get("Key").and_then(|v| v.as_str()).unwrap_or("");
            let status = info.record_metas.get(key).map(|m| m.update_status.as_str()).unwrap_or("");
            if status == "SYNC_FAILURE" { failed.push(dom); } else { success.push(dom); }
        }
    }
    vars.insert("successDomains".into(), success.join(","));
    vars.insert("failedDomains".into(), failed.join(","));
    vars.insert("successDomainsLine".into(), success.join("\\n"));
    vars.insert("failedDomainsLine".into(), failed.join("\\n"));
    vars
}

// ---------------- Router helpers ----------------

pub fn router_catalog() -> Value {
    json!([
        {"id":"ikuai","protocols":[
            {"id":"web","authentication":"password","families":[4,6],"addressMode":"primary","ipv6Neighbors":true,"ipv6LANPrefixes":true},
            {"id":"api","authentication":"token","families":[4],"addressMode":"primary"}
        ]},
        {"id":"openwrt","protocols":[
            {"id":"ubus","authentication":"password","families":[4,6],"addressMode":"all","ipv6Neighbors":true,"ipv6LANPrefixes":true},
            {"id":"ssh","authentication":"password","families":[4,6],"addressMode":"all","ipv6Neighbors":true,"ipv6LANPrefixes":true}
        ]},
        {"id":"routeros","protocols":[
            {"id":"api","authentication":"password","families":[4,6],"addressMode":"all","ipv6Neighbors":true,"ipv6LANPrefixes":true},
            {"id":"api-ssl","authentication":"password","families":[4,6],"addressMode":"all","ipv6Neighbors":true,"ipv6LANPrefixes":true},
            {"id":"rest","authentication":"password","families":[4,6],"addressMode":"all","ipv6Neighbors":true,"ipv6LANPrefixes":true},
            {"id":"ssh","authentication":"password","families":[4,6],"addressMode":"all","ipv6Neighbors":true,"ipv6LANPrefixes":true}
        ]},
        {"id":"xiaomi","protocols":[
            {"id":"web","authentication":"password-only","families":[4,6],"addressMode":"primary"},
            {"id":"ssh","authentication":"password","families":[4,6],"addressMode":"all","ipv6Neighbors":true,"ipv6LANPrefixes":true}
        ]}
    ])
}

fn router_protocol(provider: &str, protocol: &str) -> Option<Value> {
    let catalog = router_catalog();
    for p in catalog.as_array()? {
        if p.get("id").and_then(|v| v.as_str()) == Some(provider) {
            for pr in p.get("protocols").and_then(|v| v.as_array()).cloned().unwrap_or_default() {
                if pr.get("id").and_then(|v| v.as_str()) == Some(protocol) {
                    return Some(pr);
                }
            }
        }
    }
    None
}

pub fn router_validate_connection(conn: &Value, family: i32) -> Result<(), String> {
    let provider = jstr(conn, "Provider");
    let protocol = jstr(conn, "Protocol");
    if provider.is_empty() { return Err("RouterFamilyUnsupported".into()); }
    let catalog = router_catalog();
    let exists = catalog.as_array().map(|a| a.iter().any(|p| p.get("id").and_then(|v| v.as_str()) == Some(provider.as_str()))).unwrap_or(false);
    if !exists { return Err("RouterFamilyUnsupported".into()); }
    let pr = match router_protocol(&provider, &protocol) { Some(p) => p, None => return Err("RouterFamilyUnsupported".into()) };
    if family != 0 {
        let supported = pr.get("families").and_then(|v| v.as_array()).map(|a| a.iter().any(|x| x.as_i64() == Some(family as i64))).unwrap_or(false);
        if !supported { return Err("RouterFamilyUnsupported".into()); }
    }
    let auth = pr.get("authentication").and_then(|v| v.as_str()).unwrap_or("");
    let username = jstr(conn, "Username");
    let password = jstr(conn, "Password");
    let token = jstr(conn, "Token");
    match auth {
        "password" => if username.is_empty() || password.is_empty() { return Err("RouterInvalidConfig".into()); },
        "password-only" => if password.is_empty() { return Err("RouterInvalidConfig".into()); },
        "token" => if token.is_empty() { return Err("RouterInvalidConfig".into()); },
        _ => {}
    }
    let endpoint = jstr(conn, "Endpoint");
    if endpoint.is_empty() { return Err("RouterInvalidConfig".into()); }
    match protocol.as_str() {
        "web" | "ubus" | "rest" => {
            let u = url::Url::parse(&endpoint).map_err(|_| "RouterInvalidConfig".to_string())?;
            let scheme = u.scheme();
            if u.host_str().unwrap_or("").is_empty() || (scheme != "http" && scheme != "https") {
                return Err("RouterInvalidConfig".into());
            }
        }
        "api" => {
            if provider == "ikuai" {
                let u = url::Url::parse(&endpoint).map_err(|_| "RouterInvalidConfig".to_string())?;
                let scheme = u.scheme();
                if u.host_str().unwrap_or("").is_empty() || (scheme != "http" && scheme != "https") {
                    return Err("RouterInvalidConfig".into());
                }
            } else if endpoint.contains("://") {
                return Err("RouterInvalidConfig".into());
            }
        }
        "api-ssl" => if endpoint.contains("://") { return Err("RouterInvalidConfig".into()); },
        "ssh" => {
            let ep = endpoint.trim_start_matches("ssh://");
            if ep.contains("://") { return Err("RouterInvalidConfig".into()); }
            let hk = jstr(conn, "SSHHostKey").trim().to_string();
            if !hk.is_empty() {
                let parts: Vec<&str> = hk.split_whitespace().collect();
                if parts.len() < 2 || !parts[0].starts_with("ssh-") || !parts[0].contains("ssh-") {
                    return Err("RouterInvalidConfig".into());
                }
                if base64::engine::general_purpose::STANDARD.decode(parts[1]).map(|b| b.len() < 32).unwrap_or(true) {
                    return Err("RouterInvalidConfig".into());
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn router_endpoint(conn: &Value, path: &str) -> String {
    format!("{}{}", jstr(conn, "Endpoint").trim_end_matches('/'), path)
}

fn router_client(insecure: bool, timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder().timeout(timeout).danger_accept_invalid_certs(insecure).pool_max_idle_per_host(0).build().unwrap_or_else(|_| reqwest::Client::new())
}

async fn router_do_json(client: &reqwest::Client, method: reqwest::Method, url: &str, body: Option<&Value>, headers: &[(&str, String)]) -> Result<(u16, String), String> {
    let mut req = client.request(method, url).header("Accept", "application/json");
    if let Some(b) = body {
        req = req.header("Content-Type", "application/json").body(b.to_string());
    }
    for (k, v) in headers { req = req.header(*k, v); }
    let resp = req.send().await.map_err(|_| "RouterUnavailable".to_string())?;
    let status = resp.status().as_u16();
    let text = resp.text().await.map_err(|_| "RouterUnavailable".to_string())?;
    Ok((status, text))
}

fn ikuai_body_ok(status: u16, body: &str) -> Result<Value, String> {
    if !(200..300).contains(&status) { return Err("RouterInvalidResponse".into()); }
    let v: Value = serde_json::from_str(body).map_err(|_| "RouterInvalidResponse".to_string())?;
    let obj = v.as_object().ok_or_else(|| "RouterInvalidResponse".to_string())?;
    if !obj.contains_key("Result") && !obj.contains_key("code") && !obj.contains_key("Data") {
        return Err("RouterInvalidResponse".into());
    }
    if let Some(rv) = obj.get("Result") {
        if let Some(n) = rv.as_i64() {
            if n != 10000 && n != 0 { return Err("RouterPermission".into()); }
        } else if let Some(n) = rv.as_f64() {
            if n != 10000.0 && n != 0.0 { return Err("RouterPermission".into()); }
        }
    }
    Ok(v)
}

pub async fn inspect_router(conn: &Value) -> Result<Value, String> {
    let provider = jstr(conn, "Provider");
    let protocol = jstr(conn, "Protocol");
    let client = router_client(jbool(conn, "InsecureSkipVerify"), Duration::from_secs(8));
    match provider.as_str() {
        "ikuai" => {
            if protocol == "web" {
                let username = jstr(conn, "Username");
                let password = jstr(conn, "Password");
                let pass_b64 = base64::engine::general_purpose::STANDARD.encode(format!("salt_11{username}").as_bytes());
                let passwd = md5_hex(password.as_bytes());
                let login = json!({"pass": pass_b64, "passwd": passwd, "remember_password": "", "username": username});
                let (st, body) = router_do_json(&client, reqwest::Method::POST, &router_endpoint(conn, "/Action/login"), Some(&login), &[]).await?;
                ikuai_body_ok(st, &body)?;
                let call = json!({"func_name": "wan", "action": "show", "param": {"TYPE": "ver_4_0_0"}});
                let (st, body) = router_do_json(&client, reqwest::Method::POST, &router_endpoint(conn, "/Action/call"), Some(&call), &[]).await?;
                let m = ikuai_body_ok(st, &body)?;
                let mut addrs = Vec::new();
                if let Some(data) = m.get("Data").and_then(|v| v.as_array()) {
                    for (i, item) in data.iter().enumerate() {
                        let iface = item.get("interface").or_else(|| item.get("ifname")).or_else(|| item.get("name")).and_then(|v| v.as_str()).map(|s| s.to_string()).unwrap_or_else(|| i.to_string());
                        if let Some(v) = item.get("ip_addr").or_else(|| item.get("ip")).and_then(|v| v.as_str()) {
                            if let Ok(ip) = v.parse::<IpAddr>() {
                                if let IpAddr::V4(v4) = ip {
                                    let mut a = json!({"interface": iface, "family": 4, "ip": v4.to_string()});
                                    if i == 0 { a["primary"] = json!(true); }
                                    addrs.push(a);
                                }
                            }
                        }
                        for key in ["ipv6_addr", "ipv6", "ipv6_address"] {
                            if let Some(v) = item.get(key).and_then(|v| v.as_str()) {
                                let ip_part = v.split('/').next().unwrap_or("");
                                if let Ok(ip) = ip_part.parse::<IpAddr>() {
                                    if let IpAddr::V6(v6) = ip {
                                        addrs.push(json!({"interface": iface, "family": 6, "ip": v6.to_string()}));
                                    }
                                }
                            }
                        }
                    }
                }
                return Ok(json!({"addresses": addrs}));
            }
            if protocol == "api" {
                let token = jstr(conn, "Token");
                if token.is_empty() { return Err("RouterInvalidConfig".into()); }
                let call = json!({"func_name": "wan", "action": "show", "param": {"TYPE": "ver_4_0_0"}});
                let (st, body) = router_do_json(&client, reqwest::Method::POST, &router_endpoint(conn, "/Action/call"), Some(&call), &[("Authorization", format!("Bearer {token}"))]).await?;
                let m = ikuai_body_ok(st, &body)?;
                let mut addrs = Vec::new();
                if let Some(data) = m.get("Data").and_then(|v| v.as_array()) {
                    for (i, item) in data.iter().enumerate() {
                        if let Some(v) = item.get("ip_addr").and_then(|v| v.as_str()) {
                            if let Ok(IpAddr::V4(v4)) = v.parse::<IpAddr>() {
                                let iface = item.get("interface").and_then(|v| v.as_str()).map(|s| s.to_string()).unwrap_or_else(|| i.to_string());
                                let mut a = json!({"interface": iface, "family": 4, "ip": v4.to_string()});
                                if i == 0 { a["primary"] = json!(true); }
                                addrs.push(a);
                            }
                        }
                    }
                }
                return Ok(json!({"addresses": addrs}));
            }
            Err("RouterInvalidConfig".into())
        }
        "openwrt" => {
            if protocol == "ubus" {
                let login = json!({
                    "jsonrpc":"2.0","id":1,"method":"call",
                    "params":["00000000000000000000000000000000","session","login",{"password":jstr(conn,"Password"),"username":jstr(conn,"Username")}]
                });
                let (st, body) = router_do_json(&client, reqwest::Method::POST, &router_endpoint(conn, "/ubus"), Some(&login), &[]).await?;
                if !(200..300).contains(&st) { return Err("RouterInvalidResponse".into()); }
                let v: Value = serde_json::from_str(&body).map_err(|_| "RouterInvalidResponse".to_string())?;
                let result = v.get("result").and_then(|v| v.as_array()).ok_or_else(|| "RouterInvalidResponse".to_string())?;
                if result.len() < 2 { return Err("RouterInvalidResponse".into()); }
                let code = result[0].as_i64().ok_or_else(|| "RouterInvalidResponse".to_string())?;
                if code != 0 { return Err("RouterPermission".into()); }
                let session = result[1].get("ubus_rpc_session").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if session.is_empty() { return Err("RouterPermission".into()); }
                let call = json!({
                    "jsonrpc":"2.0","id":2,"method":"call",
                    "params":[session,"network.interface","dump",{}]
                });
                let (st, body) = router_do_json(&client, reqwest::Method::POST, &router_endpoint(conn, "/ubus"), Some(&call), &[]).await?;
                if !(200..300).contains(&st) { return Err("RouterInvalidResponse".into()); }
                let v: Value = serde_json::from_str(&body).map_err(|_| "RouterInvalidResponse".to_string())?;
                let result = v.get("result").and_then(|v| v.as_array()).ok_or_else(|| "RouterInvalidResponse".to_string())?;
                if result.len() < 2 { return Err("RouterInvalidResponse".into()); }
                let code = result[0].as_i64().ok_or_else(|| "RouterInvalidResponse".to_string())?;
                if code != 0 { return Err("RouterPermission".into()); }
                let mut addrs = Vec::new();
                if let Some(ifaces) = result[1].get("interface").and_then(|v| v.as_array()) {
                    for (i, iface) in ifaces.iter().enumerate() {
                        let name = iface.get("interface").or_else(|| iface.get("device")).and_then(|v| v.as_str()).unwrap_or("").to_string();
                        if let Some(v4) = iface.get("ipv4-address").and_then(|v| v.as_array()) {
                            for item in v4 {
                                if let Some(addr) = item.get("address").and_then(|v| v.as_str()) {
                                    if let Ok(IpAddr::V4(v4ip)) = addr.parse::<IpAddr>() {
                                        let mut a = json!({"interface": name, "family": 4, "ip": v4ip.to_string()});
                                        if let Some(mask) = item.get("mask") { a["prefix"] = json!(value_as_string(mask)); }
                                        if i == 0 { a["primary"] = json!(true); }
                                        addrs.push(a);
                                    }
                                }
                            }
                        }
                        if let Some(v6) = iface.get("ipv6-address").and_then(|v| v.as_array()) {
                            for item in v6 {
                                if let Some(addr) = item.get("address").and_then(|v| v.as_str()) {
                                    if let Ok(IpAddr::V6(v6ip)) = addr.parse::<IpAddr>() {
                                        let mut a = json!({"interface": name, "family": 6, "ip": v6ip.to_string()});
                                        if let Some(mask) = item.get("mask") { a["prefix"] = json!(value_as_string(mask)); }
                                        addrs.push(a);
                                    }
                                }
                            }
                        }
                    }
                }
                return Ok(json!({"addresses": addrs}));
            }
            Err("RouterUnavailable".into())
        }
        "routeros" => {
            if protocol == "rest" {
                let base = jstr(conn, "Endpoint").trim_end_matches('/').to_string();
                let url = format!("{base}/rest/ip/address");
                let auth = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", jstr(conn, "Username"), jstr(conn, "Password")));
                let resp = client.get(&url).header("Authorization", format!("Basic {auth}")).send().await.map_err(|_| "RouterUnavailable".to_string())?;
                let status = resp.status().as_u16();
                let text = resp.text().await.map_err(|_| "RouterUnavailable".to_string())?;
                if !(200..300).contains(&status) { return Err("RouterInvalidResponse".into()); }
                let items: Vec<Value> = serde_json::from_str(&text).map_err(|_| "RouterInvalidResponse".to_string())?;
                let mut addrs = Vec::new();
                for (i, it) in items.iter().enumerate() {
                    let addr = match it.get("address").and_then(|v| v.as_str()) { Some(s) if !s.is_empty() => s, _ => continue };
                    let ip_part = addr.split('/').next().unwrap_or("");
                    let ip = match ip_part.parse::<IpAddr>() { Ok(x) => x, Err(_) => continue };
                    let (fam, iptext) = match ip { IpAddr::V4(v4) => (4, v4.to_string()), IpAddr::V6(v6) => (6, v6.to_string()) };
                    let iface = it.get("interface").and_then(|v| v.as_str()).unwrap_or("");
                    let mut a = json!({"interface": iface, "family": fam, "ip": iptext});
                    if i == 0 { a["primary"] = json!(true); }
                    addrs.push(a);
                }
                return Ok(json!({"addresses": addrs}));
            }
            if protocol == "api" || protocol == "api-ssl" {
                // Best-effort connect check only; credentials flow is not implemented.
                let ep = jstr(conn, "Endpoint").trim_start_matches("tcp://").trim_start_matches("api://").trim_start_matches("api-ssl://").to_string();
                let ep = if !ep.contains(':') {
                    format!("{}:{}", ep.trim_matches(|c| c == '[' || c == ']'), if protocol == "api-ssl" { "8729" } else { "8728" })
                } else { ep };
                let fut = tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(&ep)).await;
                if fut.is_err() || fut.unwrap().is_err() { return Err("RouterUnavailable".into()); }
                return Err("RouterUnavailable".into());
            }
            Err("RouterUnavailable".into())
        }
        "xiaomi" => Err("RouterUnavailable".into()),
        _ => Err("RouterFamilyUnsupported".into()),
    }
}

async fn query_router_ip(src: &Value, family: i32) -> Result<String, String> {
    let conn = src.get("Connection").cloned().unwrap_or_else(|| json!({}));
    router_validate_connection(&conn, family)?;
    let insp = inspect_router(&conn).await?;
    let mut candidates: Vec<Value> = Vec::new();
    if let Some(arr) = insp.get("addresses").and_then(|v| v.as_array()) {
        for a in arr {
            if a.get("family").and_then(|v| v.as_i64()) == Some(family as i64) {
                candidates.push(a.clone());
            }
        }
    }
    if candidates.is_empty() { return Err("RouterWANNotFound".into()); }
    if let Some(wans) = src.get("WANs").and_then(|v| v.as_array()) {
        if !wans.is_empty() {
            let mut allowed = HashSet::new();
            for w in wans {
                let iface = jstr(w, "Interface");
                let label = jstr(w, "Label");
                if !iface.is_empty() { allowed.insert(iface); }
                if !label.is_empty() { allowed.insert(label); }
            }
            let filtered: Vec<Value> = candidates.iter().filter(|a| {
                let iface = a.get("interface").and_then(|v| v.as_str()).unwrap_or("");
                let label = a.get("label").and_then(|v| v.as_str()).unwrap_or("");
                allowed.contains(iface) || allowed.contains(label)
            }).cloned().collect();
            if filtered.is_empty() { return Err("RouterWANNotFound".into()); }
            candidates = filtered;
        }
    }
    for a in &candidates {
        if a.get("primary").and_then(|v| v.as_bool()).unwrap_or(false) {
            return Ok(a.get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string());
        }
    }
    Ok(candidates[0].get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string())
}

#[derive(Clone)]
struct RecordMeta {
    update_status: String,
    last_update_time: String,
    message: String,
    update_history: Vec<Value>,
    last_record: Vec<Value>,
    record_history: Vec<Value>,
    desired_values: Vec<String>,
    first_sync: bool,
}
impl Default for RecordMeta {
    fn default() -> Self {
        Self {
            update_status: String::new(), last_update_time: String::new(), message: String::new(),
            update_history: Vec::new(), last_record: Vec::new(), record_history: Vec::new(),
            desired_values: Vec::new(), first_sync: true,
        }
    }
}

#[derive(Clone, Default)]
struct TaskInfo {
    ipv4_history: Vec<Value>,
    ipv6_history: Vec<Value>,
    ipv4_addr: String,
    ipv6_addr: String,
    ipv4_err: String,
    ipv6_err: String,
    ipv4_info: String,
    ipv6_info: String,
    sync_times: Vec<String>,
    last_sync_time: String,
    next_sync_time: String,
    webhook_call_time: String,
    webhook_call_result: bool,
    webhook_err: String,
    webhook_history: Vec<Value>,
    global_call_time: String,
    global_call_result: bool,
    global_err: String,
    global_history: Vec<Value>,
    querying_v4: bool,
    querying_v6: bool,
    sync_start: Option<Instant>,
    syncing: bool,
    record_metas: HashMap<String, RecordMeta>,
}

struct RunnerHandle {
    cancel: tokio_util::sync::CancellationToken,
    manual: tokio::sync::mpsc::Sender<()>,
    join: tokio::task::JoinHandle<()>,
}

struct DdnsState {
    cfg: Value,
    tasks: Vec<Value>,
    logs: Vec<Value>,
    infos: HashMap<String, TaskInfo>,
    runners: HashMap<String, RunnerHandle>,
    security_config: Value,
}

pub struct DdnsRuntime {
    logs: Arc<LogStore>,
    path: PathBuf,
    inner: Mutex<DdnsState>,
    client: reqwest::Client,
    closed: AtomicBool,
}

impl DdnsRuntime {
    pub fn new(_config: Arc<ConfigManager>, logs: Arc<LogStore>, data_dir: PathBuf) -> Arc<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let path = data_dir.join("lucky_ddns.lkcf");
        let mut state = DdnsState {
            cfg: default_config(),
            tasks: Vec::new(),
            logs: Vec::new(),
            infos: HashMap::new(),
            runners: HashMap::new(),
            security_config: json!({"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""}),
        };
        if let Ok(bytes) = fs::read(&path) {
            if let Ok(plain) = crate::ssl::decode_lkcf(&bytes) {
                if let Ok(wrap) = serde_json::from_slice::<Value>(&plain) {
                    if let Some(cfgv) = wrap.get("DDNSConfigure") {
                        if cfgv.is_object() {
                            state.cfg = normalize_config(cfgv);
                        }
                    }
                    if let Some(sc) = wrap.get("securityConfig") {
                        if sc.is_object() { state.security_config = sc.clone(); }
                    }
                    if let Some(arr) = wrap.get("DDNSTaskList").and_then(|v| v.as_array()) {
                        for mut t in arr.iter().cloned() {
                            if !t.is_object() { continue; }
                            recompute_task_type(&mut t);
                            let key = jstr(&t, "TaskKey");
                            if key.is_empty() { continue; }
                            let mut info = TaskInfo::default();
                            if let Some(recs) = t.get("Records").and_then(|v| v.as_array()) {
                                for rec in recs {
                                    let rk = jstr(rec, "Key");
                                    if !rk.is_empty() {
                                        info.record_metas.insert(rk, RecordMeta::default());
                                    }
                                }
                            }
                            state.infos.insert(key, info);
                            state.tasks.push(t);
                        }
                    }
                }
            }
        }
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(30))
            .build()
            .expect("ddns client");
        let rt = Arc::new(Self {
            logs,
            path,
            inner: Mutex::new(state),
            client,
            closed: AtomicBool::new(false),
        });
        {
            let this = Arc::clone(&rt);
            tokio::spawn(async move {
                this.start_initial();
            });
        }
        // external lucky_ddns.lkcf watcher
        {
            let parent = rt.path.parent().unwrap_or(Path::new(".")).to_path_buf();
            let fname = rt.path.file_name().map(|s| s.to_os_string());
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
            if let Ok(mut watcher) = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
                if let Ok(ev) = res {
                    if let Some(fname) = fname.as_ref() {
                        if ev.paths.iter().any(|p| p.file_name() == Some(fname.as_os_str())) {
                            let _ = tx.send(());
                        }
                    }
                }
            }) {
                if watcher.watch(&parent, notify::RecursiveMode::NonRecursive).is_ok() {
                    let weak = Arc::downgrade(&rt);
                    tokio::spawn(async move {
                        let mut _watcher = watcher;
                        let mut debounce: Option<tokio::time::Instant> = None;
                        loop {
                            let timeout = match debounce {
                                Some(t) => t.saturating_duration_since(tokio::time::Instant::now()),
                                None => Duration::from_secs(3600),
                            };
                            tokio::select! {
                                r = rx.recv() => {
                                    if r.is_none() { break; }
                                    debounce = Some(tokio::time::Instant::now() + Duration::from_millis(150));
                                }
                                _ = tokio::time::sleep(timeout), if debounce.is_some() => {
                                    debounce = None;
                                    if let Some(rt) = weak.upgrade() {
                                        rt.reload_from_file();
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
        rt
    }

    fn start_initial(self: &Arc<Self>) {
        let tasks: Vec<Value> = {
            let st = self.inner.lock();
            if !jbool(&st.cfg, "Enable") { return; }
            st.tasks.iter().filter(|t| jbool(t, "Enable")).cloned().collect()
        };
        for t in tasks {
            let key = jstr(&t, "TaskKey");
            if !key.is_empty() {
                self.start_runner(&key, t);
            }
        }
    }

    pub fn add_log(&self, content: &str, level: &str) {
        let mut st = self.inner.lock();
        st.logs.push(json!({
            "LogContent": content,
            "LogTime": now_slash(),
            "ShowTime": false,
            "Level": level,
        }));
        let len = st.logs.len();
        if len > DDNS_MAX_LOGS {
            st.logs.drain(0..len - DDNS_MAX_LOGS);
        }
    }

    fn save_locked(&self, st: &DdnsState) -> Result<(), String> {
        let task_list = if st.tasks.is_empty() { Value::Null } else { Value::Array(st.tasks.clone()) };
        let wrap = json!({
            "DDNSConfigure": st.cfg,
            "DDNSTaskList": task_list,
            "ConfVer": 8,
            "securityConfig": st.security_config,
        });
        let mut plain = serde_json::to_vec(&wrap).map_err(|e| e.to_string())?;
        plain.push(b'\n');
        let enc = crate::ssl::encode_lkcf(&plain)?;
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp = self.path.with_extension(format!("lkcf.tmp.{}", std::process::id()));
        fs::write(&tmp, &enc).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn save(&self) {
        let st = self.inner.lock();
        if let Err(e) = self.save_locked(&st) {
            warn!("failed to save lucky_ddns.lkcf: {e}");
        }
    }

    pub fn reload_from_file(self: &Arc<Self>) -> bool {
        let bytes = match fs::read(&self.path) { Ok(b) => b, Err(_) => return false };
        let plain = match crate::ssl::decode_lkcf(&bytes) { Ok(p) => p, Err(_) => return false };
        let wrap: Value = match serde_json::from_slice(&plain) { Ok(v) => v, Err(_) => return false };
        let cfg = match wrap.get("DDNSConfigure") {
            Some(v) if v.is_object() => normalize_config(v),
            _ => default_config(),
        };
        let mut tasks = Vec::new();
        let mut infos_new = HashMap::new();
        if let Some(arr) = wrap.get("DDNSTaskList").and_then(|v| v.as_array()) {
            for mut t in arr.iter().cloned() {
                if !t.is_object() { continue; }
                recompute_task_type(&mut t);
                let key = jstr(&t, "TaskKey");
                if key.is_empty() { continue; }
                let mut info = TaskInfo::default();
                if let Some(recs) = t.get("Records").and_then(|v| v.as_array()) {
                    for rec in recs {
                        let rk = jstr(rec, "Key");
                        if !rk.is_empty() { info.record_metas.insert(rk, RecordMeta::default()); }
                    }
                }
                infos_new.insert(key, info);
                tasks.push(t);
            }
        }
        let security = wrap.get("securityConfig").cloned().unwrap_or_else(|| json!({"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""}));
        let (changed, old_handles) = {
            let mut st = self.inner.lock();
            if st.cfg == cfg && st.tasks == tasks {
                return false;
            }
            st.cfg = cfg.clone();
            st.tasks = tasks.clone();
            st.security_config = security;
            let old_info = std::mem::take(&mut st.infos);
            let mut new_infos = HashMap::new();
            for t in &tasks {
                let key = jstr(t, "TaskKey");
                let mut info = old_info.get(&key).cloned().unwrap_or_default();
                // ensure new record keys exist
                let mut keep = HashSet::new();
                if let Some(recs) = t.get("Records").and_then(|v| v.as_array()) {
                    for rec in recs {
                        let rk = jstr(rec, "Key");
                        if !rk.is_empty() {
                            keep.insert(rk.clone());
                            info.record_metas.entry(rk).or_default();
                        }
                    }
                }
                info.record_metas.retain(|k, _| keep.contains(k));
                new_infos.insert(key, info);
            }
            st.infos = new_infos;
            let handles: Vec<RunnerHandle> = st.runners.drain().map(|(_, h)| h).collect();
            (true, handles)
        };
        if !changed { return false; }
        for h in old_handles {
            h.cancel.cancel();
            h.join.abort();
        }
        if jbool(&cfg, "Enable") {
            for t in tasks {
                if jbool(&t, "Enable") {
                    let key = jstr(&t, "TaskKey");
                    self.start_runner(&key, t);
                }
            }
        }
        true
    }

    fn stop_runner(&self, key: &str) {
        let h = {
            let mut st = self.inner.lock();
            st.runners.remove(key)
        };
        if let Some(h) = h {
            h.cancel.cancel();
            h.join.abort();
        }
    }

    fn stop_all_runners(&self) {
        let handles: Vec<RunnerHandle> = {
            let mut st = self.inner.lock();
            st.runners.drain().map(|(_, h)| h).collect()
        };
        for h in handles {
            h.cancel.cancel();
            h.join.abort();
        }
    }

    fn start_runner(self: &Arc<Self>, key: &str, task: Value) {
        if key.is_empty() { return; }
        let mut st = self.inner.lock();
        if self.closed.load(Ordering::SeqCst) || !jbool(&st.cfg, "Enable") || !jbool(&task, "Enable") {
            return;
        }
        if let Some(h) = st.runners.get(key) {
            let _ = h.manual.try_send(());
            return;
        }
        let cancel = tokio_util::sync::CancellationToken::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(1);
        let this = Arc::clone(self);
        let kclone = key.to_string();
        let tclone = task.clone();
        let c2 = cancel.clone();
        let join = tokio::spawn(async move {
            this.runner_loop(kclone, tclone, c2, &mut rx).await;
        });
        st.runners.insert(key.to_string(), RunnerHandle { cancel, manual: tx, join });
    }

    async fn runner_loop(self: Arc<Self>, key: String, task: Value, cancel: tokio_util::sync::CancellationToken, rx: &mut tokio::sync::mpsc::Receiver<()>) {
        self.sync_task_now(&key, &task).await;
        loop {
            let mut interval = jint(&task, "Intervals");
            if interval < 30 { interval = 30; }
            let mut wait = Duration::from_secs(interval as u64);
            if let Some(elapsed) = {
                let st = self.inner.lock();
                st.infos.get(&key).and_then(|i| i.sync_start).map(|s| s.elapsed())
            } {
                if elapsed < wait { wait -= elapsed; }
            }
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(wait) => {
                    self.sync_task_now(&key, &task).await;
                }
                msg = rx.recv() => {
                    if msg.is_none() { break; }
                    self.sync_task_now(&key, &task).await;
                }
            }
        }
    }

    fn build_task_list_item(&self, task: &Value, info: &TaskInfo) -> Value {
        let dns = task.get("DNS").cloned().unwrap_or(Value::Null);
        let cb_server = dns.pointer("/Callback/Server").and_then(|v| v.as_str()).unwrap_or("");
        let mut records_out = Vec::new();
        if let Some(recs) = task.get("Records").and_then(|v| v.as_array()) {
            for rec in recs {
                let meta = info.record_metas.get(&jstr(rec, "Key")).cloned().unwrap_or_default();
                records_out.push(json!({
                    "Remark": meta_remark(rec),
                    "DomainName": record_base(rec),
                    "SubDomain": record_sub(rec),
                    "UpdateStatus": meta.update_status,
                    "LastUpdateStatusTime": meta.last_update_time,
                    "Message": meta.message,
                    "UpdateHistroy": if meta.update_history.is_empty() { Value::Null } else { json!(meta.update_history) },
                    "RecordHistory": if meta.record_history.is_empty() { Value::Null } else { json!(meta.record_history) },
                    "LastRecord": if meta.last_record.is_empty() { Value::Null } else { json!(meta.last_record) },
                    "Type": record_type(rec),
                    "Key": jstr(rec, "Key"),
                    "Line": null,
                    "RecordValue": record_value(rec),
                    "DesiredValues": if meta.desired_values.is_empty() { Value::Null } else { json!(meta.desired_values) },
                    "Enable": !jbool(rec, "Disable"),
                }));
            }
        }
        let records_val = if task.get("Records").map(|v| v.is_array()).unwrap_or(false) { Value::Array(records_out) } else { Value::Null };
        json!({
            "TaskName": jstr(task, "TaskName"),
            "TaskKey": jstr(task, "TaskKey"),
            "TaskType": jstr(task, "TaskType"),
            "Enable": jbool(task, "Enable"),
            "Expanded": jbool(task, "Expanded"),
            "IPSectionExpanded": jbool(task, "IPSectionExpanded"),
            "TTL": jstr(task, "TTL"),
            "DNS": {
                "Name": jstr(&dns, "Name"),
                "HttpClientProxyType": jstr(&dns, "HttpClientProxyType"),
                "HttpClientProxyAddr": jstr(&dns, "HttpClientProxyAddr"),
                "Callback": {"Server": cb_server},
            },
            "IPV4AddrHistory": if info.ipv4_history.is_empty() { Value::Null } else { json!(info.ipv4_history) },
            "IPV6AddrHistory": if info.ipv6_history.is_empty() { Value::Null } else { json!(info.ipv6_history) },
            "Ipv4Addr": info.ipv4_addr,
            "Ipv6Addr": info.ipv6_addr,
            "Ipv4AddrErrMsg": info.ipv4_err,
            "Ipv6AddrErrMsg": info.ipv6_err,
            "Ipv4AddrInfo": info.ipv4_info,
            "Ipv6AddrInfo": info.ipv6_info,
            "WebhookEnable": jbool(task, "WebhookEnable"),
            "GlobalWebhook": jbool(task, "GlobalWebhook"),
            "IngoreWebhookVariablesNotFound": jbool(task, "IngoreWebhookVariablesNotFound"),
            "IngoreWebhookVariablesNotFoundList": jstr(task, "IngoreWebhookVariablesNotFoundList"),
            "WebhookProxy": jstr(task, "WebhookProxy"),
            "WebhookCallTime": info.webhook_call_time,
            "WebhookCallResult": info.webhook_call_result,
            "WebhookCallErrorMsg": info.webhook_err,
            "WebhookCallHistroy": if info.webhook_history.is_empty() { Value::Null } else { json!(info.webhook_history) },
            "GlobalWebhookCallTime": info.global_call_time,
            "GlobalWebhookCallResult": info.global_call_result,
            "GlobalWebhookCallErrorMsg": info.global_err,
            "GlobalWebhookCallHistroy": if info.global_history.is_empty() { Value::Null } else { json!(info.global_history) },
            "SyncTimeHistroy": if info.sync_times.is_empty() { Value::Null } else { json!(info.sync_times) },
            "Records": records_val,
            "V6QueryIPEnable": jbool(task, "V6QueryIPEnable"),
            "V6QueryIPType": jstr(task, "V6QueryIPType"),
            "V4QueryIPEnable": jbool(task, "V4QueryIPEnable"),
            "V4QueryIPType": jstr(task, "V4QueryIPType"),
            "LastSyncTime": info.last_sync_time,
            "NextSyncTime": info.next_sync_time,
            "QueryingIPv4Addr": info.querying_v4,
            "QueryingIPv6Addr": info.querying_v6,
        })
    }

    pub fn task_list_json(&self) -> Value {
        let st = self.inner.lock();
        if st.tasks.is_empty() {
            return json!({"data": null, "ret": 0});
        }
        let mut items = Vec::new();
        for t in &st.tasks {
            let key = jstr(t, "TaskKey");
            let info = st.infos.get(&key).cloned().unwrap_or_default();
            items.push(self.build_task_list_item(t, &info));
        }
        json!({"data": items, "ret": 0})
    }

    pub fn config_json(&self) -> Value {
        let st = self.inner.lock();
        json!({"ddnsconfigure": st.cfg, "ret": 0})
    }

    pub fn put_configure(self: &Arc<Self>, cfg_value: &Value) {
        let cfg = normalize_config(cfg_value);
        self.stop_all_runners();
        {
            let mut st = self.inner.lock();
            st.cfg = cfg.clone();
            let _ = self.save_locked(&st);
        }
        if jbool(&cfg, "Enable") {
            let tasks: Vec<Value> = {
                let st = self.inner.lock();
                st.tasks.iter().filter(|t| jbool(t, "Enable")).cloned().collect()
            };
            for t in tasks {
                let key = jstr(&t, "TaskKey");
                self.start_runner(&key, t);
            }
        }
    }

    pub fn add_task(&self, input: &Value) -> Result<String, String> {
        let cfg = { self.inner.lock().cfg.clone() };
        let key = {
            let st = self.inner.lock();
            loop {
                let k = random_key(16);
                if !st.tasks.iter().any(|t| jstr(t, "TaskKey") == k) { break k; }
            }
        };
        let task = prepare_task(input, None, &key, &cfg, false)?;
        let mut info = TaskInfo::default();
        if let Some(recs) = task.get("Records").and_then(|v| v.as_array()) {
            for rec in recs {
                let rk = jstr(rec, "Key");
                if !rk.is_empty() { info.record_metas.insert(rk, RecordMeta::default()); }
            }
        }
        {
            let mut st = self.inner.lock();
            st.tasks.push(task);
            st.infos.insert(key.clone(), info);
            let _ = self.save_locked(&st);
        }
        Ok(key)
    }

    pub fn update_task(self: &Arc<Self>, key: &str, input: &Value) -> Result<(), String> {
        let cfg = { self.inner.lock().cfg.clone() };
        let existing = {
            let st = self.inner.lock();
            st.tasks.iter().find(|t| jstr(t, "TaskKey") == key).cloned()
        };
        let existing = existing.ok_or_else(|| format!("ItemNotFoundForKey {key}"))?;
        let new_task = prepare_task(input, Some(&existing), key, &cfg, false)?;
        let (enable_now, need_start) = {
            let mut st = self.inner.lock();
            let idx = st.tasks.iter().position(|t| jstr(t, "TaskKey") == key).ok_or_else(|| format!("ItemNotFoundForKey {key}"))?;
            st.tasks[idx] = new_task.clone();
            let mut info = st.infos.remove(key).unwrap_or_default();
            let mut keep = HashSet::new();
            if let Some(recs) = new_task.get("Records").and_then(|v| v.as_array()) {
                for rec in recs {
                    let rk = jstr(rec, "Key");
                    if !rk.is_empty() {
                        keep.insert(rk.clone());
                        info.record_metas.entry(rk).or_default();
                    }
                }
            }
            // preserve old record metas for keys that still exist, drop removed
            // (entry() keeps existing; now drop stale)
            info.record_metas.retain(|k, _| keep.contains(k));
            st.infos.insert(key.to_string(), info);
            let _ = self.save_locked(&st);
            (jbool(&new_task, "Enable"), jbool(&new_task, "Enable") && jbool(&st.cfg, "Enable"))
        };
        let _ = enable_now;
        self.stop_runner(key);
        if need_start {
            self.start_runner(key, new_task);
        }
        Ok(())
    }

    pub fn delete_task(&self, key: &str) -> bool {
        self.stop_runner(key);
        let mut st = self.inner.lock();
        let idx = match st.tasks.iter().position(|t| jstr(t, "TaskKey") == key) { Some(i) => i, None => return false };
        st.tasks.remove(idx);
        st.infos.remove(key);
        let _ = self.save_locked(&st);
        // note: logs are intentionally not cleared on task delete -- kept for parity with official API
        true
    }

    pub fn query_task(&self, key: &str) -> Option<Value> {
        let st = self.inner.lock();
        st.tasks.iter().find(|t| jstr(t, "TaskKey") == key).cloned()
    }

    pub fn set_enabled(self: &Arc<Self>, key: &str, enable: bool) -> Result<(), String> {
        let task_clone;
        let cfg_enable;
        {
            let mut st = self.inner.lock();
            cfg_enable = jbool(&st.cfg, "Enable");
            let idx = st.tasks.iter().position(|t| jstr(t, "TaskKey") == key).ok_or_else(|| format!("ItemNotFoundForKey {key}"))?;
            let was_enabled = jbool(&st.tasks[idx], "Enable");
            if let Some(o) = st.tasks[idx].as_object_mut() { o.insert("Enable".into(), json!(enable)); }
            let rec_keys: Vec<String> = st.tasks[idx].get("Records").and_then(|v| v.as_array()).map(|a| a.iter().filter(|r| !jbool(r, "Disable")).map(|r| jstr(r, "Key")).collect()).unwrap_or_default();
            let info = st.infos.entry(key.to_string()).or_default();
            if enable {
                for rk in &rec_keys {
                    let meta = info.record_metas.entry(rk.clone()).or_default();
                    set_record_status(meta, "", "");
                }
            } else {
                info.next_sync_time.clear();
                if was_enabled {
                    for rk in &rec_keys {
                        let meta = info.record_metas.entry(rk.clone()).or_default();
                        set_record_status(meta, "", "");
                    }
                }
            }
            let _ = self.save_locked(&st);
            task_clone = st.tasks[idx].clone();
        }
        self.stop_runner(key);
        if enable && cfg_enable {
            self.start_runner(key, task_clone);
        }
        Ok(())
    }

    pub fn manual_sync(self: &Arc<Self>, key: &str) -> Result<(), (String, i32)> {
        let (enabled, cfg_enable, task_clone, existing_runner) = {
            let st = self.inner.lock();
            let t = match st.tasks.iter().find(|t| jstr(t, "TaskKey") == key) {
                Some(t) => t.clone(), None => return Err((format!("ItemNotFoundForKey {key}"), 2)),
            };
            (jbool(&t, "Enable"), jbool(&st.cfg, "Enable"), t, st.runners.contains_key(key))
        };
        if !enabled {
            return Err(("DDNSTaskNotEnable".into(), 3));
        }
        if !existing_runner && cfg_enable {
            self.start_runner(key, task_clone);
        }
        let tx = {
            let st = self.inner.lock();
            st.runners.get(key).map(|h| h.manual.clone())
        };
        if let Some(tx) = tx { let _ = tx.try_send(()); }
        Ok(())
    }

    pub fn set_expanded(&self, key: &str, expanded: bool, ip_section: bool) -> Result<(), String> {
        if key.is_empty() { return Err("DDNSTaskKeyCannotBeEmpty".into()); }
        let mut st = self.inner.lock();
        let idx = st.tasks.iter().position(|t| jstr(t, "TaskKey") == key).ok_or_else(|| format!("ItemNotFoundForKey {key}"))?;
        if let Some(o) = st.tasks[idx].as_object_mut() {
            o.insert(if ip_section { "IPSectionExpanded".into() } else { "Expanded".into() }, json!(expanded));
        }
        let _ = self.save_locked(&st);
        Ok(())
    }

    pub fn record_option(&self, task_key: &str, rec_key: &str, op: &str) -> Result<(), (String, i32)> {
        if task_key.is_empty() { return Err(("DDNSTaskKeyCannotBeEmpty".into(), 11)); }
        if rec_key.is_empty() { return Err(("DDNSRecordKeyCannotBeEmpty".into(), 11)); }
        let mut st = self.inner.lock();
        let tidx = st.tasks.iter().position(|t| jstr(t, "TaskKey") == task_key).ok_or_else(|| (format!("ItemNotFoundForKey {task_key}"), 11))?;
        let mut found_idx = None;
        if let Some(recs) = st.tasks[tidx].get("Records").and_then(|v| v.as_array()) {
            for (i, r) in recs.iter().enumerate() {
                if jstr(r, "Key") == rec_key { found_idx = Some(i); break; }
            }
        }
        let ridx = found_idx.ok_or_else(|| (format!("ItemNotFoundForKey {rec_key}"), 11))?;
        let was_disabled = st.tasks[tidx]["Records"][ridx].get("Disable").and_then(|v| v.as_bool()).unwrap_or(false);
        if op == "on" {
            if let Some(r) = st.tasks[tidx]["Records"][ridx].as_object_mut() { r.insert("Disable".into(), json!(false)); }
            if was_disabled {
                let info = st.infos.entry(task_key.to_string()).or_default();
                if let Some(meta) = info.record_metas.get_mut(rec_key) {
                    set_record_status(meta, "", "");
                }
            }
        } else {
            if let Some(r) = st.tasks[tidx]["Records"][ridx].as_object_mut() { r.insert("Disable".into(), json!(true)); }
            let info = st.infos.entry(task_key.to_string()).or_default();
            let meta = info.record_metas.entry(rec_key.to_string()).or_default();
            set_record_status(meta, "SYNC_STOP", "");
        }
        recompute_task_type(&mut st.tasks[tidx]);
        let _ = self.save_locked(&st);
        Ok(())
    }

    pub fn delete_record(&self, task_key: &str, rec_key: &str, delete_from_provider: bool, empty_body: bool) -> (u16, Value) {
        let (status, val) = {
            let mut st = self.inner.lock();
            let tidx = match st.tasks.iter().position(|t| jstr(t, "TaskKey") == task_key) {
                Some(i) => i, None => {
                    return (400, json!({"msg": format!("ItemNotFoundForKey {task_key}"), "ret": 11}));
                }
            };
            let recs = st.tasks[tidx].get("Records").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let ridx = match recs.iter().position(|r| jstr(r, "Key") == rec_key) {
                Some(i) => i, None => return (200, json!({"msg": format!("ItemNotFoundForKey {rec_key}"), "ret": 11})),
            };
            let mut new_recs = recs.clone();
            new_recs.remove(ridx);
            let rec_keys: Vec<String> = recs.iter().filter(|r| !jbool(r, "Disable")).map(|r| jstr(r, "Key")).collect();
            let _ = rec_keys;
            if let Some(o) = st.tasks[tidx].as_object_mut() { o.insert("Records".into(), Value::Array(new_recs)); }
            if let Some(info) = st.infos.get_mut(task_key) { info.record_metas.remove(rec_key); }
            recompute_task_type(&mut st.tasks[tidx]);
            let _ = self.save_locked(&st);
            (if empty_body { 400 } else { 200 }, Value::Null)
        };
        if val.is_null() {
            let (msg, ret) = if delete_from_provider {
                ("此服务商不支持删除 DNS 记录。", 1)
            } else {
                ("DeleteSuccess", 0)
            };
            return (status, json!({
                "details": null, "failCount": 0, "msg": msg, "ret": ret,
                "successCount": 0, "totalMatched": 0
            }));
        }
        (status, val)
    }

    pub fn task_order(&self, keys: Vec<String>) -> Result<(), (String, i32)> {
        let mut st = self.inner.lock();
        let existing: Vec<String> = st.tasks.iter().map(|t| jstr(t, "TaskKey")).collect();
        let ordered = order_adjust(&existing, &keys).map_err(|m| (m, 2))?;
        let mut new_tasks = Vec::new();
        for k in ordered {
            if let Some(t) = st.tasks.iter().find(|t| jstr(t, "TaskKey") == k) {
                new_tasks.push(t.clone());
            }
        }
        st.tasks = new_tasks;
        let _ = self.save_locked(&st);
        Ok(())
    }

    pub fn record_order(&self, task_key: &str, keys: Vec<String>) -> Result<(), (String, i32)> {
        let mut st = self.inner.lock();
        let tidx = st.tasks.iter().position(|t| jstr(t, "TaskKey") == task_key).ok_or_else(|| (format!("ItemNotFoundForKey {task_key}"), 33))?;
        let recs = st.tasks[tidx].get("Records").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let existing: Vec<String> = recs.iter().map(|r| jstr(r, "Key")).collect();
        let ordered = match order_adjust(&existing, &keys) {
            Ok(o) => o,
            Err(m) => {
                let msg = format!("DDNS 任务 {task_key} 调整记录顺序失败：{m}");
                st.logs.push(json!({"LogContent": msg, "LogTime": now_slash(), "ShowTime": false, "Level": "error"}));
                return Err((m, 33));
            }
        };
        let mut new_recs = Vec::new();
        for k in ordered {
            if let Some(r) = recs.iter().find(|r| jstr(r, "Key") == k) {
                new_recs.push(r.clone());
            }
        }
        if let Some(o) = st.tasks[tidx].as_object_mut() { o.insert("Records".into(), Value::Array(new_recs)); }
        let _ = self.save_locked(&st);
        Ok(())
    }

    pub fn logs_json(&self, page: i64, page_size: i64) -> Value {
        let page_size = if page_size <= 0 { 10 } else { page_size };
        let st = self.inner.lock();
        let all = &st.logs;
        let total = all.len();
        let reversed: Vec<Value> = all.iter().rev().cloned().collect();
        let mut start = 0usize;
        if page > 1 {
            let s = (page - 1) * page_size;
            start = if s < 0 { 0 } else { s as usize };
        }
        if start > total { start = total; }
        let end = (start + page_size as usize).min(total);
        let page_logs = if end > start { Value::Array(reversed[start..end].to_vec()) } else { Value::Null };
        let loaded = end;
        let has_more = loaded < total;
        json!({
            "hasMore": has_more,
            "loadedCount": loaded,
            "logs": page_logs,
            "msg": "",
            "page": page,
            "pageSize": page_size,
            "partial": false,
            "ret": 0,
            "total": total,
            "totalExact": true,
        })
    }

    pub fn last_logs_json(&self) -> Value {
        let st = self.inner.lock();
        let out = if st.logs.is_empty() {
            Value::Null
        } else {
            let start = if st.logs.len() > 500 { st.logs.len() - 500 } else { 0 };
            Value::Array(st.logs[start..].to_vec())
        };
        json!({"lastLogs": out, "msg": "", "partial": false, "ret": 0})
    }

    pub fn credentials_json(&self) -> Value {
        let st = self.inner.lock();
        let mut sources = Vec::new();
        for t in &st.tasks {
            let dns = match t.get("DNS") { Some(v) if v.is_object() => v.clone(), _ => continue };
            let is_cb = jstr(&dns, "Name").trim().eq_ignore_ascii_case("callback");
            sources.push(json!({
                "id": format!("ddns:{}", jstr(t, "TaskKey")),
                "kind": "ddns",
                "sourceKey": jstr(t, "TaskKey"),
                "provider": jstr(&dns, "Name"),
                "label": jstr(t, "TaskName"),
                "idValue": if is_cb { String::new() } else { jstr(&dns, "ID") },
                "secretValue": if is_cb { String::new() } else { jstr(&dns, "Secret") },
                "callApiNetwork": jstr(&dns, "CallAPINetwork"),
                "proxyType": jstr(&dns, "HttpClientProxyType"),
                "proxyAddr": jstr(&dns, "HttpClientProxyAddr"),
                "proxyUser": jstr(&dns, "HttpClientProxyUser"),
                "proxyPassword": jstr(&dns, "HttpClientProxyPassword"),
            }));
        }
        json!({"data": sources, "ret": 0})
    }

    pub fn odhcpd_json(&self) -> Value {
        match odhcpd_clients() {
            Ok((path, clients)) => json!({"clients": clients, "path": path, "ret": 0}),
            Err(e) => {
                self.add_log(&format!("获取 ODHCPD 设备信息失败：{e}"), "warn");
                json!({"msg": e, "path": "", "ret": 1})
            }
        }
    }

    async fn sync_task_now(self: &Arc<Self>, key: &str, task: &Value) {
        {
            let mut st = self.inner.lock();
            let info = match st.infos.get_mut(key) { Some(i) => i, None => return };
            if info.syncing { return; }
            info.syncing = true;
        }
        self.sync_task_inner(key, task).await;
        {
            let mut st = self.inner.lock();
            if let Some(info) = st.infos.get_mut(key) {
                info.syncing = false;
                info.querying_v4 = false;
                info.querying_v6 = false;
            }
        }
    }

    async fn sync_task_inner(self: &Arc<Self>, key: &str, task: &Value) {
        let timeout_secs = jint(task, "HttpClientTimeout");
        let timeout = if timeout_secs <= 0 { Duration::from_secs(15) } else { Duration::from_secs(timeout_secs as u64) };
        let deadline = tokio::time::Instant::now() + timeout;
        let interval = jint(task, "Intervals").max(30);
        let start_instant = Instant::now();
        let start_dt = chrono::Local::now();
        let start_str = now_dash_at(start_dt);
        let next_str = now_dash_at(start_dt + chrono::Duration::seconds(interval));
        {
            let mut st = self.inner.lock();
            let info = st.infos.entry(key.to_string()).or_default();
            info.sync_start = Some(start_instant);
            info.last_sync_time = start_str.clone();
            info.next_sync_time = next_str;
            info.sync_times.push(start_str.clone());
            if info.sync_times.len() > 15 {
                let drop = info.sync_times.len() - 15;
                info.sync_times.drain(0..drop);
            }
        }
        let dns_name = task.pointer("/DNS/Name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let is_callback = dns_name.eq_ignore_ascii_case("callback");
        let task_name = jstr(task, "TaskName");

        // IPv4
        if jbool(task, "V4QueryIPEnable") {
            {
                let mut st = self.inner.lock();
                if let Some(info) = st.infos.get_mut(key) { info.querying_v4 = true; }
            }
            let res = tokio::time::timeout_at(deadline, get_task_ip(&self.client, task, 4)).await;
            let mut failed_log = false;
            {
                let mut st = self.inner.lock();
                let info = st.infos.entry(key.to_string()).or_default();
                info.querying_v4 = false;
                match res {
                    Ok(Ok(ip)) => {
                        info.ipv4_err.clear();
                        if !ip.is_empty() && ip != info.ipv4_addr {
                            info.ipv4_addr = ip.clone();
                            info.ipv4_history.push(json!({"IPaddr": ip, "RecordTime": start_str}));
                            if info.ipv4_history.len() > 15 { let d = info.ipv4_history.len() - 15; info.ipv4_history.drain(0..d); }
                        } else if !ip.is_empty() {
                            info.ipv4_addr = ip;
                        }
                    }
                    Ok(Err(msg)) => {
                        info.ipv4_err = msg;
                        info.ipv4_addr.clear();
                        failed_log = true;
                    }
                    Err(_) => {
                        info.ipv4_err = "context deadline exceeded".into();
                        info.ipv4_addr.clear();
                        failed_log = true;
                    }
                }
            }
            if failed_log { self.add_log(&format!("所有 IPv4 公网 IP 查询接口均失败，任务：{task_name}"), "warn"); }
        }
        // IPv6
        if jbool(task, "V6QueryIPEnable") {
            {
                let mut st = self.inner.lock();
                if let Some(info) = st.infos.get_mut(key) { info.querying_v6 = true; }
            }
            let res = tokio::time::timeout_at(deadline, get_task_ip(&self.client, task, 6)).await;
            let mut failed_log = false;
            {
                let mut st = self.inner.lock();
                let info = st.infos.entry(key.to_string()).or_default();
                info.querying_v6 = false;
                match res {
                    Ok(Ok(ip)) => {
                        info.ipv6_err.clear();
                        if !ip.is_empty() && ip != info.ipv6_addr {
                            info.ipv6_addr = ip.clone();
                            info.ipv6_history.push(json!({"IPaddr": ip, "RecordTime": start_str}));
                            if info.ipv6_history.len() > 15 { let d = info.ipv6_history.len() - 15; info.ipv6_history.drain(0..d); }
                        } else if !ip.is_empty() {
                            info.ipv6_addr = ip;
                        }
                    }
                    Ok(Err(msg)) => {
                        info.ipv6_err = msg;
                        info.ipv6_addr.clear();
                        failed_log = true;
                    }
                    Err(_) => {
                        info.ipv6_err = "context deadline exceeded".into();
                        info.ipv6_addr.clear();
                        failed_log = true;
                    }
                }
            }
            if failed_log { self.add_log(&format!("所有 IPv6 公网 IP 查询接口均失败，任务：{task_name}"), "warn"); }
        }

        let (info_v4, info_v6) = {
            let st = self.inner.lock();
            let info = st.infos.get(key).cloned().unwrap_or_default();
            (info.ipv4_addr.clone(), info.ipv6_addr.clone())
        };
        let mut vars = HashMap::new();
        if !info_v4.is_empty() { vars.insert("ipv4Addr".to_string(), info_v4.clone()); }
        if !info_v6.is_empty() { vars.insert("ipv6Addr".to_string(), info_v6.clone()); }
        if jstr(task, "TaskType") == "IPv4" {
            if !info_v4.is_empty() { vars.insert("ipAddr".to_string(), info_v4.clone()); }
        } else if !info_v6.is_empty() {
            vars.insert("ipAddr".to_string(), info_v6.clone());
        }

        let recs = task.get("Records").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let mut canceled = false;
        for rec in &recs {
            if jbool(rec, "Disable") { continue; }
            let rec_key = jstr(rec, "Key");
            let meta_old = {
                let st = self.inner.lock();
                st.infos.get(key).and_then(|i| i.record_metas.get(&rec_key)).cloned().unwrap_or_default()
            };
            let mut meta = meta_old;
            if tokio::time::Instant::now() >= deadline { canceled = true; }
            if canceled {
                set_record_status(&mut meta, "SYNC_CANCELED", "");
                let mut st = self.inner.lock();
                st.infos.entry(key.to_string()).or_default().record_metas.insert(rec_key, meta);
                continue;
            }
            let (answer, typ, supported, missing, empty_err) = record_answer(rec, &vars);
            if !missing.is_empty() {
                set_record_status(&mut meta, "SYNC_FAILURE", &format!("VariableNotFound {{{missing}}}"));
                let mut st = self.inner.lock();
                st.infos.entry(key.to_string()).or_default().record_metas.insert(rec_key, meta);
                continue;
            }
            if !supported {
                set_record_status(&mut meta, "SYNC_FAILURE", "unsupportConvertRecordType");
                let mut st = self.inner.lock();
                st.infos.entry(key.to_string()).or_default().record_metas.insert(rec_key, meta);
                continue;
            }
            if !empty_err.is_empty() {
                set_record_status(&mut meta, "SYNC_FAILURE", &empty_err);
                let mut st = self.inner.lock();
                st.infos.entry(key.to_string()).or_default().record_metas.insert(rec_key, meta);
                continue;
            }
            if typ == "A" || typ == "AAAA" {
                meta.desired_values = vec![answer.clone()];
            } else {
                meta.desired_values.clear();
            }
            let exec_res: Result<(), (bool, String)> = if is_callback {
                let cb_vars = build_callback_vars(task, &info_v4, &info_v6, rec, &typ, &answer);
                match tokio::time::timeout_at(deadline, callback_exec(task, &cb_vars)).await {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(e)) => Err((false, e)),
                    Err(_) => Err((true, String::new())),
                }
            } else {
                let task_for = {
                    let mut t = task.clone();
                    if let Some(o) = t.as_object_mut() { o.insert("Records".into(), json!([rec])); }
                    t
                };
                match tokio::time::timeout_at(deadline, self.exec_provider_record(&task_for, rec, &typ, &answer)).await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) => Err((false, e)),
                    Err(_) => Err((true, String::new())),
                }
            };
            match exec_res {
                Ok(()) => {
                    meta.first_sync = false;
                    meta.last_record = vec![json!({"Record": answer, "Info": ""})];
                    meta.record_history.push(json!({"Records": [{"Value": answer, "Info": ""}], "Time": now_dash()}));
                    if meta.record_history.len() > 10 {
                        let d = meta.record_history.len() - 10;
                        meta.record_history.drain(0..d);
                    }
                    set_record_status(&mut meta, "SYNC_SUCCESS", "");
                }
                Err((is_cancel, err)) => {
                    if is_cancel || tokio::time::Instant::now() >= deadline {
                        canceled = true;
                        set_record_status(&mut meta, "SYNC_CANCELED", "");
                    } else {
                        set_record_status(&mut meta, "SYNC_FAILURE", &err);
                    }
                }
            }
            let mut st = self.inner.lock();
            st.infos.entry(key.to_string()).or_default().record_metas.insert(rec_key, meta);
        }

        // task webhook
        if jbool(task, "WebhookEnable") && !jstr(task, "WebhookURL").trim().is_empty() {
            let info_snapshot = { let st = self.inner.lock(); st.infos.get(key).cloned().unwrap_or_default() };
            let wh_vars = webhook_vars_from_info(task, &info_snapshot);
            let res = webhook_do(task, &wh_vars, 120).await;
            let ok = res.err_msg.is_empty();
            {
                let mut st = self.inner.lock();
                let info = st.infos.entry(key.to_string()).or_default();
                let now = now_dash();
                info.webhook_call_time = now.clone();
                info.webhook_call_result = ok;
                info.webhook_err = res.err_msg.clone();
                info.webhook_history.push(json!({"CallTime": now, "CallResult": if ok { "success" } else { "failure" }}));
                if info.webhook_history.len() > 10 { let d = info.webhook_history.len() - 10; info.webhook_history.drain(0..d); }
            }
            self.add_log(&format!("DDNS任务[{task_name}] Webhook调用结果: {ok}"), "info");
        }
        // global webhook
        if jbool(task, "GlobalWebhook") {
            let cfg = { let st = self.inner.lock(); st.cfg.clone() };
            if jbool(&cfg, "WebhookEnable") {
                let info_snapshot = { let st = self.inner.lock(); st.infos.get(key).cloned().unwrap_or_default() };
                let wh_vars = webhook_vars_from_info(task, &info_snapshot);
                let res = webhook_do(&cfg, &wh_vars, 120).await;
                let ok = res.err_msg.is_empty();
                let mut st = self.inner.lock();
                let info = st.infos.entry(key.to_string()).or_default();
                let now = now_dash();
                info.global_call_time = now.clone();
                info.global_call_result = ok;
                info.global_err = res.err_msg;
                info.global_history.push(json!({"CallTime": now, "CallResult": if ok { "success" } else { "failure" }}));
                if info.global_history.len() > 10 { let d = info.global_history.len() - 10; info.global_history.drain(0..d); }
            }
        }
    }

    async fn exec_provider_record(&self, task: &Value, rec: &Value, typ: &str, answer: &str) -> Result<(), String> {
        let dns = task.get("DNS").cloned().unwrap_or(Value::Null);
        let name = jstr(&dns, "Name").trim().to_ascii_lowercase();
        let records = vec![rec.clone()];
        let is_v6 = typ == "AAAA" || (typ == "ALIESAIPS" && answer.contains(':'));
        if !matches!(typ, "A" | "AAAA" | "ALIESAIPS") {
            return Err(format!("ddns provider {name}: unsupported record type {typ}"));
        }
        match name.as_str() {
            "cloudflare" | "cloudflare2" => self.update_cloudflare(&dns, &records, answer, is_v6).await,
            "duckdns" => self.update_duckdns(task, &dns, &records, answer, is_v6).await,
            "freemyip" => self.update_freemyip(task, &dns, &records, answer, is_v6).await,
            "dynv6" => self.update_dynv6(task, &dns, &records, answer, is_v6).await,
            "alidns" | "aliyun" => self.update_alidns(task, &dns, &records, answer, is_v6).await,
            "dnspod" | "dnspodcn" => self.update_dnspod(task, &dns, &records, answer, is_v6, false).await,
            "dnspodcom" => self.update_dnspod(task, &dns, &records, answer, is_v6, true).await,
            "tencentcloud" | "tencentcloudv3" | "dnspodv3" => self.update_tencentcloud(task, &dns, &records, answer, is_v6).await,
            "godaddy" => self.update_godaddy(task, &dns, &records, answer, is_v6).await,
            "namecheap" => self.update_namecheap(task, &dns, &records, answer, is_v6).await,
            "noip" => self.update_noip(task, &dns, &records, answer, is_v6).await,
            "dnscom" => self.update_dnscom(task, &dns, &records, answer, is_v6).await,
            "3322" => self.update_3322(task, &dns, &records, answer, is_v6).await,
            "aliesa" => self.update_aliesa(task, &dns, &records, answer, is_v6).await,
            "edgeone" => self.update_edgeone(task, &dns, &records, answer, is_v6).await,
            "dnshe" => self.update_dnshe(task, &dns, &records, answer, is_v6).await,
            "dnsla" => self.update_dnsla(task, &dns, &records, answer, is_v6).await,
            "dynadot" => self.update_dynadot(task, &dns, &records, answer, is_v6).await,
            "jdcloud" => self.update_jdcloud(task, &dns, &records, answer, is_v6).await,
            "west" | "westcn" => self.update_west(task, &dns, &records, answer, is_v6).await,
            _ => self.update_via_dns_update(task, &dns, &records, answer, is_v6).await,
        }
    }

    async fn update_via_dns_update(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let targets = target_records(task, records, is_v6, 600);
        let updater = build_dns_updater(dns)?;
        let record_type = if is_v6 { dns_update::DnsRecordType::AAAA } else { dns_update::DnsRecordType::A };
        for t in targets {
            let record = if is_v6 {
                dns_update::DnsRecord::AAAA(ip.parse::<Ipv6Addr>().map_err(|e| format!("invalid IPv6 address {ip}: {e}"))?)
            } else {
                dns_update::DnsRecord::A(ip.parse::<Ipv4Addr>().map_err(|e| format!("invalid IPv4 address {ip}: {e}"))?)
            };
            updater.set_rrset(t.full.as_str(), record_type, t.ttl, vec![record], t.zone.as_str()).await.map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    async fn update_cloudflare(&self, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let secret = dns_str(dns, &["Secret", "secret", "Token", "token"]);
        let id = dns_str(dns, &["ID", "Id", "id"]);
        let token = if !secret.is_empty() { secret.clone() } else { id.clone() };
        if token.is_empty() { return Err("cloudflare secret/token is empty".into()); }
        let zone_hint = if !secret.is_empty() && id.len() == 32 { id } else { String::new() };
        let base = api_base(dns, "https://api.cloudflare.com", "/client/v4");
        let rtype = if is_v6 { "AAAA" } else { "A" };
        let targets = target_records_from_records(records, is_v6);
        if targets.is_empty() { return Err("cloudflare: no enabled record to update".into()); }
        for t in targets {
            let mut zone_id = zone_hint.clone();
            if zone_id.is_empty() {
                let url = format!("{base}/zones?name={}&per_page=1", url_encode(&t.zone));
                let resp = self.client.get(&url).header("Authorization", format!("Bearer {token}")).send().await.map_err(|e| format!("cloudflare zones request failed: {e}"))?;
                let status = resp.status();
                let text = resp.text().await.map_err(|e| e.to_string())?;
                let v: Value = serde_json::from_str(&text).map_err(|e| format!("cloudflare zones invalid response ({status}): {e}"))?;
                if !status.is_success() || v.get("success").and_then(|x| x.as_bool()) == Some(false) {
                    return Err(format!("cloudflare zones failed ({status}): {}", text.chars().take(200).collect::<String>()));
                }
                zone_id = v.pointer("/result/0/id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                if zone_id.is_empty() { return Err(format!("cloudflare: zone not found for {}", t.zone)); }
            }
            let list_url = format!("{base}/zones/{zone_id}/dns_records?type={rtype}&name={}&per_page=100", url_encode(&t.full));
            let resp = self.client.get(&list_url).header("Authorization", format!("Bearer {token}")).send().await.map_err(|e| format!("cloudflare records request failed: {e}"))?;
            let status = resp.status();
            let text = resp.text().await.map_err(|e| e.to_string())?;
            let v: Value = serde_json::from_str(&text).map_err(|e| format!("cloudflare records invalid response ({status}): {e}"))?;
            if !status.is_success() || v.get("success").and_then(|x| x.as_bool()) == Some(false) {
                return Err(format!("cloudflare list records failed ({status}): {}", text.chars().take(200).collect::<String>()));
            }
            let existing = v.get("result").and_then(|x| x.as_array()).and_then(|a| a.iter().find(|r| {
                r.get("type").and_then(|x| x.as_str()).map(|s| s.eq_ignore_ascii_case(rtype)).unwrap_or(true)
                    && r.get("name").and_then(|x| x.as_str()).map(|s| s.eq_ignore_ascii_case(&t.full)).unwrap_or(true)
            })).cloned();
            if let Some(rec) = existing {
                let cur = rec.get("content").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip { continue; }
                let rid = rec.get("id").and_then(|x| x.as_str()).unwrap_or("");
                if rid.is_empty() { return Err(format!("cloudflare: record id missing for {}", t.full)); }
                let body = json!({"type": rtype, "name": t.full, "content": ip, "ttl": t.ttl, "proxied": false});
                let resp = self.client.put(format!("{base}/zones/{zone_id}/dns_records/{rid}"))
                    .header("Authorization", format!("Bearer {token}")).json(&body).send().await.map_err(|e| e.to_string())?;
                let status = resp.status();
                let text = resp.text().await.map_err(|e| e.to_string())?;
                let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                if !status.is_success() || v.get("success").and_then(|x| x.as_bool()) == Some(false) {
                    return Err(format!("cloudflare update failed ({status}): {}", text.chars().take(200).collect::<String>()));
                }
            } else {
                let body = json!({"type": rtype, "name": t.full, "content": ip, "ttl": t.ttl, "proxied": false});
                let resp = self.client.post(format!("{base}/zones/{zone_id}/dns_records"))
                    .header("Authorization", format!("Bearer {token}")).json(&body).send().await.map_err(|e| e.to_string())?;
                let status = resp.status();
                let text = resp.text().await.map_err(|e| e.to_string())?;
                let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                if !status.is_success() || v.get("success").and_then(|x| x.as_bool()) == Some(false) {
                    return Err(format!("cloudflare create failed ({status}): {}", text.chars().take(200).collect::<String>()));
                }
            }
        }
        Ok(())
    }

    async fn update_duckdns(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let token = dns_token(dns);
        if token.is_empty() { return Err("duckdns token is empty".into()); }
        let hosts = target_domains(task, records, is_v6);
        if hosts.is_empty() { return Err("duckdns task has no domain record".into()); }
        let base = api_base(dns, "https://www.duckdns.org", "/update");
        for host in hosts {
            let mut domain = host.trim().trim_end_matches('.').to_ascii_lowercase();
            if let Some(stripped) = domain.strip_suffix(".duckdns.org") { domain = stripped.to_string(); }
            let mut query: Vec<(&str, String)> = vec![("domains", domain), ("token", token.clone()), ("verbose", "true".into())];
            if is_v6 { query.push(("ipv6", ip.to_string())); } else { query.push(("ip", ip.to_string())); }
            let resp = self.client.get(&base).query(&query).send().await.map_err(|e| e.to_string())?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() || !text.trim().to_ascii_uppercase().starts_with("OK") {
                return Err(format!("duckdns update failed ({status}): {}", text.chars().take(120).collect::<String>()));
            }
        }
        Ok(())
    }

    async fn update_freemyip(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let token = dns_token(dns);
        if token.is_empty() { return Err("freemyip token is empty".into()); }
        let hosts = target_domains(task, records, is_v6);
        if hosts.is_empty() { return Err("freemyip task has no domain record".into()); }
        let base = api_base(dns, "https://freemyip.com", "/update");
        for host in hosts {
            let host = host.trim().trim_end_matches('.');
            let query: [(&str, &str); 3] = [("token", token.as_str()), ("domain", host), ("myip", ip)];
            let resp = self.client.get(&base).query(&query).send().await.map_err(|e| e.to_string())?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            let low = text.to_ascii_lowercase();
            if !status.is_success() || low.contains("error") || text.trim().to_ascii_uppercase().starts_with("KO") {
                return Err(format!("freemyip update failed ({status}): {}", text.chars().take(120).collect::<String>()));
            }
        }
        Ok(())
    }

    async fn update_dynv6(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let token = dns_token(dns);
        if token.is_empty() { return Err("dynv6 token is empty".into()); }
        let hosts = target_domains(task, records, is_v6);
        if hosts.is_empty() { return Err("dynv6 task has no domain record".into()); }
        let base = api_base(dns, "https://dynv6.com", "/api/update");
        for host in hosts {
            let host = host.trim().trim_end_matches('.');
            let mut query: Vec<(&str, &str)> = vec![("hostname", host), ("token", token.as_str())];
            if is_v6 { query.push(("ipv6", ip)); } else { query.push(("ipv4", ip)); }
            let resp = self.client.get(&base).query(&query).send().await.map_err(|e| e.to_string())?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() || text.to_ascii_lowercase().contains("error") {
                return Err(format!("dynv6 update failed ({status}): {}", text.chars().take(120).collect::<String>()));
            }
        }
        Ok(())
    }

    async fn alidns_rpc(&self, base: &str, id: &str, secret: &str, action: &str, extra: &[(&str, String)]) -> Result<Value, String> {
        let mut params: Vec<(String, String)> = vec![
            ("Format".into(), "JSON".into()),
            ("Version".into(), "2015-01-09".into()),
            ("AccessKeyId".into(), id.to_string()),
            ("SignatureMethod".into(), "HMAC-SHA1".into()),
            ("Timestamp".into(), chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()),
            ("SignatureVersion".into(), "1.0".into()),
            ("SignatureNonce".into(), random_key(24)),
            ("Action".into(), action.to_string()),
        ];
        for (k, v) in extra { params.push((k.to_string(), v.clone())); }
        params.sort_by(|a, b| a.0.cmp(&b.0));
        let canonical = params.iter().map(|(k, v)| format!("{}={}", aliyun_quote(k), aliyun_quote(v))).collect::<Vec<_>>().join("&");
        let string_to_sign = format!("GET&%2F&{}", aliyun_quote(&canonical));
        let key = format!("{secret}&");
        let sig = base64::engine::general_purpose::STANDARD.encode(hmac_sha1(key.as_bytes(), string_to_sign.as_bytes()));
        let url = format!("{base}?{canonical}&Signature={}", aliyun_quote(&sig));
        let resp = self.client.get(&url).send().await.map_err(|e| format!("alidns {action} request failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("alidns {action} invalid response ({status}): {e}: {}", text.chars().take(180).collect::<String>()))?;
        if let Some(code) = v.get("Code").and_then(|x| x.as_str()) {
            if !code.is_empty() && status.is_success() {
                let msg = v.get("Message").and_then(|x| x.as_str()).unwrap_or("");
                return Err(format!("alidns {action} failed: {code}: {msg}"));
            }
        }
        if !status.is_success() {
            return Err(format!("alidns {action} failed: HTTP {}: {}", status.as_u16(), text.chars().take(180).collect::<String>()));
        }
        Ok(v)
    }

    async fn update_alidns(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let id = require_field("alidns", &dns_str(dns, &["ID", "Id", "id"]), "AccessKey ID")?;
        let secret = require_field("alidns", &dns_str(dns, &["Secret", "secret", "Token"]), "AccessKey Secret")?;
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() { return Err("alidns: no enabled record to update".into()); }
        let base = api_base(dns, "https://alidns.aliyuncs.com", "/");
        let base = if base.ends_with('/') { base } else { format!("{base}/") };
        let rtype = if is_v6 { "AAAA" } else { "A" };
        for t in targets {
            let mut list_params: Vec<(&str, String)> = vec![("DomainName", t.zone.clone()), ("PageSize", "100".into())];
            if !t.sub.is_empty() && t.sub != "@" { list_params.push(("RRKeyWord", t.sub.clone())); }
            list_params.push(("Type", rtype.to_string()));
            let list = self.alidns_rpc(&base, &id, &secret, "DescribeDomainRecords", &list_params).await?;
            let arr = list.pointer("/DomainRecords/Record").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let rr_expect = if t.sub.is_empty() { "@".to_string() } else { t.sub.clone() };
            let existing = arr.iter().find(|r| {
                let rr = r.get("RR").and_then(|x| x.as_str()).unwrap_or("").to_ascii_lowercase();
                let rt = r.get("Type").and_then(|x| x.as_str()).unwrap_or("");
                rr.eq_ignore_ascii_case(&rr_expect) && rt.eq_ignore_ascii_case(rtype)
            }).or_else(|| arr.first());
            if let Some(rec) = existing {
                let cur = rec.get("Value").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip { continue; }
                let rid = rec.get("RecordId").map(value_as_string).unwrap_or_default();
                if rid.is_empty() { return Err(format!("alidns: record id missing for {}", t.full)); }
                let extra = vec![
                    ("RecordId", rid), ("RR", rr_expect.clone()), ("Type", rtype.to_string()),
                    ("Value", ip.to_string()), ("TTL", t.ttl.to_string()),
                ];
                self.alidns_rpc(&base, &id, &secret, "UpdateDomainRecord", &extra).await?;
            } else {
                let extra = vec![
                    ("DomainName", t.zone.clone()), ("RR", rr_expect.clone()), ("Type", rtype.to_string()),
                    ("Value", ip.to_string()), ("TTL", t.ttl.to_string()),
                ];
                self.alidns_rpc(&base, &id, &secret, "AddDomainRecord", &extra).await?;
            }
        }
        Ok(())
    }

    async fn tc_call_version(&self, base: &str, secret_id: &str, secret_key: &str, service: &str, version: &str, action: &str, payload: &Value) -> Result<Value, String> {
        let body = serde_json::to_string(payload).map_err(|e| e.to_string())?;
        let parsed = url::Url::parse(base).map_err(|e| format!("tencentcloud invalid base url {base}: {e}"))?;
        let mut host = parsed.host_str().unwrap_or("").to_string();
        if let Some(p) = parsed.port() { host = format!("{host}:{p}"); }
        let now = chrono::Utc::now();
        let timestamp = now.timestamp();
        let date = now.format("%Y-%m-%d").to_string();
        let canonical_headers = format!("content-type:application/json\nhost:{}\nx-tc-action:{}\n", host, action.to_ascii_lowercase());
        let signed_headers = "content-type;host;x-tc-action";
        let canonical_request = format!("POST\n/\n\n{}\n{}\n{}", canonical_headers, signed_headers, sha256_hex(body.as_bytes()));
        let scope = format!("{}/{}/tc3_request", date, service);
        let string_to_sign = format!("TC3-HMAC-SHA256\n{}\n{}\n{}", timestamp, scope, sha256_hex(canonical_request.as_bytes()));
        let secret_date = hmac_sha256(format!("TC3{secret_key}").as_bytes(), date.as_bytes());
        let secret_service = hmac_sha256(&secret_date, service.as_bytes());
        let secret_signing = hmac_sha256(&secret_service, b"tc3_request");
        let signature = hex::encode(hmac_sha256(&secret_signing, string_to_sign.as_bytes()));
        let authorization = format!("TC3-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}", secret_id, scope, signed_headers, signature);
        let resp = self.client.post(base)
            .header("Content-Type", "application/json")
            .header("Host", &host)
            .header("X-TC-Action", action)
            .header("X-TC-Timestamp", timestamp.to_string())
            .header("X-TC-Version", version)
            .header("Authorization", authorization)
            .body(body)
            .send().await.map_err(|e| format!("tencentcloud {action} request failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("tencentcloud {action} invalid response ({status}): {e}: {}", text.chars().take(200).collect::<String>()))?;
        if let Some(code) = v.pointer("/Response/Error/Code").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            let msg = v.pointer("/Response/Error/Message").and_then(|x| x.as_str()).unwrap_or("");
            return Err(format!("tencentcloud {action} failed: {code}: {msg}"));
        }
        if !status.is_success() {
            return Err(format!("tencentcloud {action} failed: HTTP {}", status.as_u16()));
        }
        Ok(v)
    }

    async fn update_tencentcloud(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let id = require_field("tencentcloud", &dns_str(dns, &["ID", "Id", "id"]), "SecretId")?;
        let secret = require_field("tencentcloud", &dns_str(dns, &["Secret", "secret", "Token"]), "SecretKey")?;
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() { return Err("tencentcloud: no enabled record to update".into()); }
        let base = api_base(dns, "https://dnspod.tencentcloudapi.com", "/");
        let base = if base.ends_with('/') { base } else { format!("{base}/") };
        let rtype = if is_v6 { "AAAA" } else { "A" };
        for t in targets {
            let list_payload = json!({"Domain": t.zone, "Subdomain": if t.sub == "@" { "" } else { &t.sub }, "RecordType": rtype, "Limit": 100});
            let list = self.tc_call_version(&base, &id, &secret, "dnspod", "2021-03-23", "DescribeRecordList", &list_payload).await?;
            let arr = list.pointer("/Response/RecordCountInfo/RecordList").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let existing = arr.iter().find(|r| {
                let rt = r.get("Type").and_then(|x| x.as_str()).unwrap_or("");
                rt.eq_ignore_ascii_case(rtype)
            }).or_else(|| arr.first());
            if let Some(rec) = existing {
                let cur = rec.get("Value").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip { continue; }
                let rid = rec.get("RecordId").map(value_as_string).unwrap_or_default();
                if rid.is_empty() { return Err(format!("tencentcloud: record id missing for {}", t.full)); }
                let line = rec.get("Line").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).unwrap_or("默认");
                let payload = json!({"Domain": t.zone, "RecordId": rid, "SubDomain": if t.sub == "@" { "" } else { &t.sub }, "RecordType": rtype, "RecordLine": line, "Value": ip, "TTL": t.ttl});
                self.tc_call_version(&base, &id, &secret, "dnspod", "2021-03-23", "ModifyRecord", &payload).await?;
            } else {
                let payload = json!({"Domain": t.zone, "SubDomain": if t.sub == "@" { "" } else { &t.sub }, "RecordType": rtype, "RecordLine": "默认", "Value": ip, "TTL": t.ttl});
                self.tc_call_version(&base, &id, &secret, "dnspod", "2021-03-23", "CreateRecord", &payload).await?;
            }
        }
        Ok(())
    }

    async fn update_godaddy(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let key = require_field("godaddy", &dns_str(dns, &["ID", "Id", "id"]), "Key")?;
        let secret = require_field("godaddy", &dns_str(dns, &["Secret", "secret", "Token"]), "Secret")?;
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() { return Err("godaddy: no enabled record to update".into()); }
        let base = api_base(dns, "https://api.godaddy.com", "/v1");
        let rtype = if is_v6 { "AAAA" } else { "A" };
        for t in targets {
            let name = if t.sub == "@" || t.sub.is_empty() { "@" } else { t.sub.as_str() };
            let url = format!("{base}/domains/{}/records/{}/{}", t.zone, rtype, name);
            let body = json!([{"data": ip, "ttl": t.ttl}]);
            let resp = self.client.put(&url)
                .header("Authorization", format!("sso-key {key}:{secret}"))
                .header("Content-Type", "application/json")
                .body(body.to_string())
                .send().await.map_err(|e| format!("godaddy update request failed: {e}"))?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(format!("godaddy update failed ({status}): {}", text.chars().take(200).collect::<String>()));
            }
        }
        Ok(())
    }

    async fn update_namecheap(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let user = require_field("namecheap", &dns_str(dns, &["ID", "Id", "id"]), "ApiUser")?;
        let key = require_field("namecheap", &dns_str(dns, &["Secret", "secret", "Token"]), "ApiKey")?;
        let targets = target_records(task, records, is_v6, 1800);
        if targets.is_empty() { return Err("namecheap: no enabled record to update".into()); }
        let base = api_base(dns, "https://api.namecheap.com", "/xml.response");
        let client_ip = dns_str(dns, &["ClientIp", "ClientIP", "clientIp"]);
        let client_ip = if client_ip.is_empty() { "127.0.0.1".to_string() } else { client_ip };
        let rtype = if is_v6 { "AAAA" } else { "A" };
        for t in targets {
            let mut parts = t.zone.splitn(2, '.');
            let sld = parts.next().unwrap_or("").to_string();
            let tld = parts.next().unwrap_or("").to_string();
            if sld.is_empty() || tld.is_empty() { return Err(format!("namecheap: invalid domain {}", t.zone)); }
            let get_params = vec![
                ("ApiUser", user.clone()), ("ApiKey", key.clone()), ("UserName", user.clone()),
                ("ClientIp", client_ip.clone()), ("Command", "namecheap.domains.dns.getHosts".into()),
                ("SLD", sld.clone()), ("TLD", tld.clone()),
            ];
            let resp = self.client.get(&base).query(&get_params).send().await.map_err(|e| format!("namecheap getHosts failed: {e}"))?;
            let status = resp.status();
            let text = resp.text().await.map_err(|e| e.to_string())?;
            if !status.is_success() || text.contains("<Errors>") || text.contains("<error") {
                return Err(format!("namecheap getHosts failed ({status}): {}", text.chars().take(200).collect::<String>()));
            }
            let mut hosts = parse_namecheap_hosts(&text);
            let host_name = if t.sub.is_empty() { "@".to_string() } else { t.sub.clone() };
            let mut found = false;
            for h in &mut hosts {
                if h.get("Name").and_then(|v| v.as_str()).map(|s| s.eq_ignore_ascii_case(&host_name)).unwrap_or(false)
                    && h.get("Type").and_then(|v| v.as_str()).map(|s| s.eq_ignore_ascii_case(rtype)).unwrap_or(false) {
                    h["Address"] = json!(ip);
                    h["TTL"] = json!(t.ttl.to_string());
                    found = true;
                    break;
                }
            }
            if !found {
                hosts.push(json!({"Name": host_name, "Type": rtype, "Address": ip, "TTL": t.ttl.to_string()}));
            }
            let mut set_params: Vec<(&str, String)> = vec![
                ("ApiUser", user.clone()), ("ApiKey", key.clone()), ("UserName", user.clone()),
                ("ClientIp", client_ip.clone()), ("Command", "namecheap.domains.dns.setHosts".into()),
                ("SLD", sld), ("TLD", tld),
            ];
            for (i, h) in hosts.iter().enumerate() {
                let n = i + 1;
                let name = h.get("Name").and_then(|v| v.as_str()).unwrap_or("@").to_string();
                let typ = h.get("Type").and_then(|v| v.as_str()).unwrap_or("A").to_string();
                let addr = h.get("Address").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let ttl = h.get("TTL").and_then(|v| v.as_str()).unwrap_or("1800").to_string();
                set_params.push((Box::leak(format!("HostName{n}").into_boxed_str()), name));
                set_params.push((Box::leak(format!("RecordType{n}").into_boxed_str()), typ));
                set_params.push((Box::leak(format!("Address{n}").into_boxed_str()), addr));
                set_params.push((Box::leak(format!("TTL{n}").into_boxed_str()), ttl));
            }
            let resp = self.client.get(&base).query(&set_params).send().await.map_err(|e| format!("namecheap setHosts failed: {e}"))?;
            let status = resp.status();
            let text = resp.text().await.map_err(|e| e.to_string())?;
            if !status.is_success() || text.contains("<Errors>") || text.contains("IsSuccess=\"false\"") {
                return Err(format!("namecheap setHosts failed ({status}): {}", text.chars().take(200).collect::<String>()));
            }
        }
        Ok(())
    }

    async fn update_noip(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let user = require_field("noip", &dns_str(dns, &["ID", "Id", "id"]), "Username")?;
        let pass = require_field("noip", &dns_str(dns, &["Secret", "secret", "Token"]), "Password")?;
        let hosts = target_domains(task, records, is_v6);
        if hosts.is_empty() { return Err("noip: no enabled record to update".into()); }
        let base = api_base(dns, "https://dynupdate.no-ip.com", "/nic/update");
        let auth = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}").as_bytes());
        for host in hosts {
            let resp = self.client.get(&base)
                .query(&[("hostname", host.as_str()), ("myip", ip)])
                .header("Authorization", format!("Basic {auth}"))
                .header("User-Agent", DDNS_IP_QUERY_UA)
                .send().await.map_err(|e| format!("noip update request failed: {e}"))?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            let low = text.to_ascii_lowercase();
            if !status.is_success() || low.starts_with("nohost") || low.starts_with("badauth") || low.starts_with("abuse") || low.starts_with("911") {
                return Err(format!("noip update failed ({status}): {}", text.chars().take(160).collect::<String>()));
            }
            if !(low.starts_with("good") || low.starts_with("nochg")) {
                return Err(format!("noip update failed ({status}): {}", text.chars().take(160).collect::<String>()));
            }
        }
        Ok(())
    }

    async fn update_dnscom(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let id = require_field("dnscom", &dns_str(dns, &["ID", "Id", "id"]), "API ID")?;
        let secret = require_field("dnscom", &dns_str(dns, &["Secret", "secret", "Token"]), "API Secret")?;
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() { return Err("dnscom: no enabled record to update".into()); }
        let base = api_base(dns, "https://www.dns.com", "/api/dns");
        let rtype = if is_v6 { "AAAA" } else { "A" };
        for t in targets {
            let sub_domain = if t.sub == "@" { String::new() } else { t.sub.clone() };
            let list_params = vec![
                ("apiKey", id.clone()), ("apiSecret", secret.clone()), ("domain", t.zone.clone()),
                ("subDomain", sub_domain.clone()), ("type", rtype.to_string()),
            ];
            let (st, text) = self.post_form(&format!("{base}/record/list"), &list_params).await?;
            if !st.is_success() { return Err(format!("dnscom list failed: HTTP {}", st.as_u16())); }
            let v: Value = serde_json::from_str(&text).map_err(|e| format!("dnscom list invalid response: {e}: {}", text.chars().take(160).collect::<String>()))?;
            let code = v.get("code").map(value_as_i64).unwrap_or(Some(0)).unwrap_or(0);
            if code != 0 && code != 200 { return Err(format!("dnscom list failed: {}", text.chars().take(160).collect::<String>())); }
            let recs = v.pointer("/data/records").or_else(|| v.get("records")).and_then(|x| x.as_array()).cloned().unwrap_or_default();
            let existing = recs.iter().find(|r| r.get("type").and_then(|x| x.as_str()).map(|s| s.eq_ignore_ascii_case(rtype)).unwrap_or(true)).or_else(|| recs.first());
            if let Some(rec) = existing {
                let cur = rec.get("value").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip { continue; }
                let rid = rec.get("id").map(value_as_string).unwrap_or_default();
                let params = vec![
                    ("apiKey", id.clone()), ("apiSecret", secret.clone()), ("domain", t.zone.clone()),
                    ("recordId", rid), ("id", rec.get("id").map(value_as_string).unwrap_or_default()),
                    ("subDomain", sub_domain.clone()), ("type", rtype.to_string()),
                    ("value", ip.to_string()), ("ttl", t.ttl.to_string()),
                ];
                let (st, text) = self.post_form(&format!("{base}/record/modify"), &params).await?;
                if !st.is_success() { return Err(format!("dnscom modify failed: HTTP {}: {}", st.as_u16(), text.chars().take(160).collect::<String>())); }
            } else {
                let params = vec![
                    ("apiKey", id.clone()), ("apiSecret", secret.clone()), ("domain", t.zone.clone()),
                    ("subDomain", sub_domain.clone()), ("type", rtype.to_string()),
                    ("value", ip.to_string()), ("ttl", t.ttl.to_string()),
                ];
                let (st, text) = self.post_form(&format!("{base}/record/create"), &params).await?;
                if !st.is_success() { return Err(format!("dnscom create failed: HTTP {}: {}", st.as_u16(), text.chars().take(160).collect::<String>())); }
            }
        }
        Ok(())
    }

    async fn update_3322(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let user = require_field("3322", &dns_str(dns, &["ID", "Id", "id"]), "Username")?;
        let pass = require_field("3322", &dns_str(dns, &["Secret", "secret", "Token"]), "Password")?;
        let hosts = target_domains(task, records, is_v6);
        if hosts.is_empty() { return Err("3322: no enabled record to update".into()); }
        let base = api_base(dns, "http://members.3322.org", "/dyndns/update");
        let auth = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}").as_bytes());
        for host in hosts {
            let resp = self.client.get(&base)
                .query(&[("hostname", host.as_str()), ("myip", ip)])
                .header("Authorization", format!("Basic {auth}"))
                .send().await.map_err(|e| format!("3322 update request failed: {e}"))?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            let low = text.to_ascii_lowercase();
            if !status.is_success() || low.contains("err") || low.contains("badauth") {
                return Err(format!("3322 update failed ({status}): {}", text.chars().take(160).collect::<String>()));
            }
        }
        Ok(())
    }
}

fn target_records_dummy(records: &[Value]) -> Vec<Value> { records.to_vec() }

fn target_records_from_records(records: &[Value], is_v6: bool) -> Vec<DnsTarget> {
    let want = if is_v6 { "AAAA" } else { "A" };
    let mut out = Vec::new();
    for rec in records {
        if jbool(rec, "Disable") { continue; }
        let rd = rec.get("SyncRecordData").unwrap_or(rec);
        let rtype = rd.get("type").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_uppercase();
        if !rtype.is_empty() && rtype != want { continue; }
        let full = record_full_domain(rd);
        if full.is_empty() { continue; }
        let zone = dns_str(rd, &["DomainName", "domainName", "domain_name"]);
        push_target(&mut out, &full, &zone, record_ttl_or(rd, 600));
    }
    out
}

fn parse_namecheap_hosts(xml: &str) -> Vec<Value> {
    let mut hosts = Vec::new();
    let mut rest = xml;
    while let Some(idx) = rest.find("<host ") {
        let after = &rest[idx + 6..];
        let end = match after.find('>') { Some(e) => e, None => break };
        let tag = &after[..end];
        let mut map = Map::new();
        for attr in ["Name", "Type", "Address", "TTL", "MXPref"] {
            if let Some(pos) = tag.find(&format!("{attr}=\"")) {
                let vstart = pos + attr.len() + 2;
                if let Some(vend) = tag[vstart..].find('"') {
                    map.insert(attr.into(), json!(&tag[vstart..vstart + vend]));
                }
            }
        }
        if !map.is_empty() { hosts.push(Value::Object(map)); }
        rest = &after[end + 1..];
    }
    hosts
}

fn record_answer(rec: &Value, vars: &HashMap<String, String>) -> (String, String, bool, String, String) {
    let typ = record_type(rec);
    let key = match typ.as_str() {
        "A" => "ipv4Address",
        "AAAA" => "ipv6Address",
        "CNAME" => "CNAMEContent",
        "ALIESAIPS" => "AliESAIPS",
        "TXT" | "SPF" | "MX" | "SRV" | "CAA" | "NS" | "HTTPS" | "SVCB" => {
            return record_answer_generic(rec, &typ, &format!("{typ}Content"), vars);
        }
        _ => return (String::new(), typ, false, String::new(), String::new()),
    };
    record_answer_generic(rec, &typ, key, vars)
}

fn record_answer_generic(rec: &Value, typ: &str, key: &str, vars: &HashMap<String, String>) -> (String, String, bool, String, String) {
    let content = rec_data_str(rec, key);
    for name in find_placeholders(&content) {
        if !vars.contains_key(&name) {
            return (String::new(), typ.to_string(), true, name, String::new());
        }
    }
    let mut answer = replace_placeholders(&content, vars, false);
    answer = answer.trim().to_string();
    if typ == "CNAME" && !answer.is_empty() && !answer.ends_with('.') {
        answer.push('.');
    }
    if answer.is_empty() {
        let msg = match typ {
            "A" => "IPv4AddressCannotBeEmpty",
            "AAAA" => "IPv6AddressCannotBeEmpty",
            "CNAME" => "TargetCannotBeEmpty",
            "ALIESAIPS" => "AliESAIPS CannotBeEmpty",
            _ => "ContentCannotBeEmpty",
        };
        return (String::new(), typ.to_string(), true, String::new(), msg.to_string());
    }
    (answer, typ.to_string(), true, String::new(), String::new())
}

fn set_record_status(meta: &mut RecordMeta, status: &str, msg: &str) {
    let now = now_dash();
    if status != "SYNC_WAITING" && !(status == "SYNC_STOP" && meta.update_status == "SYNC_STOP") {
        meta.update_history.push(json!({"UpdateStatus": status, "UpdateTime": now}));
        if meta.update_history.len() > 10 {
            let d = meta.update_history.len() - 10;
            meta.update_history.drain(0..d);
        }
    }
    meta.update_status = status.to_string();
    meta.last_update_time = now;
    meta.message = msg.to_string();
}

fn order_adjust(existing: &[String], requested: &[String]) -> Result<Vec<String>, String> {
    let mut seen = HashSet::new();
    for k in requested {
        if !seen.insert(k) {
            return Err(format!("IllegalOperation 001 [{}:{}]", existing.len(), requested.len()));
        }
    }
    if requested.len() != existing.len() {
        return Err(format!("IllegalOperation 002 [{}:{}]", existing.len(), requested.len()));
    }
    let eset: HashSet<&String> = existing.iter().collect();
    for k in requested {
        if !eset.contains(k) {
            return Err(format!("IllegalOperation 002 [{}:{}]", existing.len(), requested.len()));
        }
    }
    Ok(requested.to_vec())
}

impl DdnsRuntime {
    // ---------------- Alibaba Cloud ESA (aliesa) ----------------

    async fn aliyun_esa_call(
        &self,
        base: &str,
        access_key: &str,
        secret_key: &str,
        method: &str,
        action: &str,
        extras: Vec<(&str, String)>,
    ) -> Result<Value, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let mut params: Vec<(String, String)> = vec![
            ("Action".into(), action.to_string()),
            ("Format".into(), "JSON".into()),
            ("Version".into(), "2024-09-10".into()),
            ("AccessKeyId".into(), access_key.to_string()),
            ("SignatureMethod".into(), "HMAC-SHA1".into()),
            ("SignatureVersion".into(), "1.0".into()),
            ("Timestamp".into(), chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()),
            ("SignatureNonce".into(), format!("{}-{}", nanos, rand::random::<u32>())),
        ];
        for (k, v) in extras {
            params.push((k.to_string(), v));
        }
        params.sort_by(|a, b| a.0.cmp(&b.0));
        let canonical = params
            .iter()
            .map(|(k, v)| format!("{}={}", aliyun_quote(k), aliyun_quote(v)))
            .collect::<Vec<_>>()
            .join("&");
        let string_to_sign = format!("{}&%2F&{}", method.to_ascii_uppercase(), aliyun_quote(&canonical));
        let mut mac = Hmac::<Sha1>::new_from_slice(format!("{}&", secret_key).as_bytes())
            .map_err(|e| format!("aliesa signer init failed: {e}"))?;
        mac.update(string_to_sign.as_bytes());
        let signature = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
        params.push(("Signature".into(), signature));
        params.sort_by(|a, b| a.0.cmp(&b.0));
        let query = params
            .iter()
            .map(|(k, v)| format!("{}={}", aliyun_quote(k), aliyun_quote(v)))
            .collect::<Vec<_>>()
            .join("&");
        let url = format!("{}?{}", format!("{}/", base.trim_end_matches('/')), query);
        let rmethod = reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
        let resp = self
            .client
            .request(rmethod, &url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| format!("aliesa {action} request failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| format!("aliesa {action} read failed: {e}"))?;
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("aliesa {action} invalid response (HTTP {}): {e}: {}", status.as_u16(), text.chars().take(220).collect::<String>()))?;
        if let Some(code) = v.get("Code").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            let msg = v.get("Message").and_then(|x| x.as_str()).unwrap_or("");
            return Err(format!("aliesa {action} failed: {code}: {msg}"));
        }
        if !status.is_success() {
            return Err(format!("aliesa {action} failed: HTTP {}", status.as_u16()));
        }
        Ok(v)
    }

    async fn update_aliesa(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let id = require_field("aliesa", &dns_str(dns, &["ID", "Id", "id"]), "AccessKey ID")?;
        let secret = require_field("aliesa", &dns_str(dns, &["Secret", "secret", "Token"]), "AccessKey Secret")?;
        let targets = target_records_aliesa(task, records, is_v6, 600);
        if targets.is_empty() {
            return Err("aliesa: no enabled record to update".into());
        }
        let base = api_base(dns, "https://esa.cn-hangzhou.aliyuncs.com", "/");
        let rtype = "A/AAAA";
        for t in targets {
            let sites = self
                .aliyun_esa_call(&base, &id, &secret, "GET", "ListSites", vec![("SiteName", t.zone.clone())])
                .await?;
            let site = sites
                .get("Sites")
                .and_then(|v| v.as_array())
                .and_then(|arr| {
                    arr.iter()
                        .find(|s| s.get("SiteName").and_then(|x| x.as_str()).map(|n| n.eq_ignore_ascii_case(&t.zone)).unwrap_or(false))
                        .or_else(|| arr.first())
                })
                .cloned()
                .ok_or_else(|| format!("aliesa: site not found for {}", t.zone))?;
            let site_id = json_field_str(&site, &["SiteId", "SiteID"]);
            if site_id.is_empty() || site_id == "0" {
                return Err(format!("aliesa: site id missing for {}", t.zone));
            }
            let access_type = json_field_str(&site, &["AccessType"]);
            let list = self
                .aliyun_esa_call(
                    &base,
                    &id,
                    &secret,
                    "GET",
                    "ListRecords",
                    vec![
                        ("SiteId", site_id.clone()),
                        ("RecordName", t.full.clone()),
                        ("Type", rtype.to_string()),
                    ],
                )
                .await?;
            let recs = list.get("Records").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let rec = recs
                .iter()
                .find(|r| {
                    let rt = r.get("Type").and_then(|x| x.as_str()).unwrap_or(rtype);
                    let rn = r.get("RecordName").and_then(|x| x.as_str()).unwrap_or(&t.full);
                    rt.eq_ignore_ascii_case(rtype) && rn.eq_ignore_ascii_case(&t.full)
                })
                .or_else(|| recs.first());
            if let Some(rec) = rec {
                let rid = json_field_str(rec, &["RecordId", "RecordID"]);
                let cur = esa_record_value(rec);
                let desired = merge_esa_ips(&cur, ip, is_v6);
                if desired == cur {
                    continue;
                }
                if rid.is_empty() {
                    return Err(format!("aliesa: record id missing for {}", t.full));
                }
                let data_json = json!({"value": desired}).to_string();
                self.aliyun_esa_call(
                    &base,
                    &id,
                    &secret,
                    "POST",
                    "UpdateRecord",
                    vec![
                        ("RecordId", rid),
                        ("Type", rtype.to_string()),
                        ("Data", data_json),
                        ("Ttl", t.ttl.to_string()),
                    ],
                )
                .await?;
            } else {
                let data_json = json!({"value": ip}).to_string();
                let mut extras = vec![
                    ("SiteId", site_id),
                    ("RecordName", t.full.clone()),
                    ("Type", rtype.to_string()),
                    ("Data", data_json),
                    ("Ttl", t.ttl.to_string()),
                ];
                if access_type.eq_ignore_ascii_case("CNAME") {
                    extras.push(("Proxied", "true".into()));
                    extras.push(("BizName", "web".into()));
                }
                let created = self
                    .aliyun_esa_call(&base, &id, &secret, "POST", "CreateRecord", extras)
                    .await?;
                let new_id = json_field_str(&created, &["RecordId", "RecordID"]);
                if new_id.is_empty() || new_id == "0" {
                    return Err(format!("aliesa: create record returned empty id for {}", t.full));
                }
            }
        }
        Ok(())
    }

    // ---------------- Tencent Cloud EdgeOne (edgeone) ----------------

    async fn tc_call(
        &self,
        base: &str,
        secret_id: &str,
        secret_key: &str,
        service: &str,
        action: &str,
        payload: &Value,
    ) -> Result<Value, String> {
        let body = serde_json::to_string(payload).map_err(|e| e.to_string())?;
        let parsed = url::Url::parse(base).map_err(|e| format!("edgeone invalid base url {base}: {e}"))?;
        let mut host = parsed.host_str().unwrap_or("").to_string();
        if let Some(p) = parsed.port() {
            host = format!("{host}:{p}");
        }
        let now = chrono::Utc::now();
        let timestamp = now.timestamp();
        let date = now.format("%Y-%m-%d").to_string();
        let canonical_headers = format!(
            "content-type:application/json\nhost:{}\nx-tc-action:{}\n",
            host,
            action.to_ascii_lowercase()
        );
        let signed_headers = "content-type;host;x-tc-action";
        let canonical_request = format!(
            "POST\n/\n\n{}\n{}\n{}",
            canonical_headers,
            signed_headers,
            sha256_hex(body.as_bytes())
        );
        let scope = format!("{}/{}/tc3_request", date, service);
        let string_to_sign = format!(
            "TC3-HMAC-SHA256\n{}\n{}\n{}",
            timestamp,
            scope,
            sha256_hex(canonical_request.as_bytes())
        );
        let secret_date = hmac_sha256(format!("TC3{}", secret_key).as_bytes(), date.as_bytes());
        let secret_service = hmac_sha256(&secret_date, service.as_bytes());
        let secret_signing = hmac_sha256(&secret_service, b"tc3_request");
        let signature = hex::encode(hmac_sha256(&secret_signing, string_to_sign.as_bytes()));
        let authorization = format!(
            "TC3-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            secret_id, scope, signed_headers, signature
        );
        let resp = self
            .client
            .post(base)
            .header("Content-Type", "application/json")
            .header("Host", &host)
            .header("X-TC-Action", action)
            .header("X-TC-Timestamp", timestamp.to_string())
            .header("X-TC-Version", "2022-09-01")
            .header("Authorization", authorization)
            .body(body)
            .send()
            .await
            .map_err(|e| format!("edgeone {action} request failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| format!("edgeone {action} read failed: {e}"))?;
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("edgeone {action} invalid response (HTTP {}): {e}: {}", status.as_u16(), text.chars().take(220).collect::<String>()))?;
        if let Some(code) = v.pointer("/Response/Error/Code").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            let msg = v.pointer("/Response/Error/Message").and_then(|x| x.as_str()).unwrap_or("");
            return Err(format!("edgeone {action} failed: {code}: {msg}"));
        }
        if !status.is_success() {
            return Err(format!("edgeone {action} failed: HTTP {}", status.as_u16()));
        }
        Ok(v)
    }

    async fn update_edgeone(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let id = require_field("edgeone", &dns_str(dns, &["ID", "Id", "id"]), "SecretId")?;
        let secret = require_field("edgeone", &dns_str(dns, &["Secret", "secret", "Token"]), "SecretKey")?;
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() {
            return Err("edgeone: no enabled record to update".into());
        }
        let base = api_base(dns, "https://teo.tencentcloudapi.com", "/");
        let rtype = if is_v6 { "AAAA" } else { "A" };
        for t in targets {
            let zres = self
                .tc_call(&base, &id, &secret, "teo", "DescribeZones", &json!({"Filters": [{"Name": "zone-name", "Values": [t.zone]}]}))
                .await?;
            let zones = zres.pointer("/Response/Zones").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let zone = zones
                .iter()
                .find(|z| z.get("ZoneName").and_then(|x| x.as_str()).map(|n| n.eq_ignore_ascii_case(&t.zone)).unwrap_or(false))
                .or_else(|| zones.first())
                .cloned()
                .ok_or_else(|| format!("edgeone: zone not found for {}", t.zone))?;
            let zone_id = json_field_str(&zone, &["ZoneId"]);
            if zone_id.is_empty() {
                return Err(format!("edgeone: zone id missing for {}", t.zone));
            }
            let lres = self
                .tc_call(
                    &base,
                    &id,
                    &secret,
                    "teo",
                    "DescribeDnsRecords",
                    &json!({
                        "ZoneId": zone_id,
                        "Filters": [
                            {"Name": "name", "Values": [t.full]},
                            {"Name": "type", "Values": [rtype]}
                        ]
                    }),
                )
                .await?;
            let dns_records = lres.pointer("/Response/DnsRecords").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let selected = dns_records.iter().find(|r| {
                let status = r.get("Status").and_then(|x| x.as_str()).unwrap_or("enable");
                let content = r.get("Content").and_then(|x| x.as_str()).unwrap_or("");
                status == "enable" || status.is_empty() || (status == "disable" && content == ip)
            });
            if let Some(rec) = selected {
                let cur = rec.get("Content").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip {
                    continue;
                }
                let mut nr = Map::new();
                for key in ["RecordId", "Name", "Type", "Location", "TTL", "Weight", "Status"] {
                    if let Some(val) = rec.get(key) {
                        if !val.is_null() && val.as_str() != Some("") {
                            nr.insert(key.to_string(), val.clone());
                        }
                    }
                }
                nr.insert("ZoneId".into(), json!(zone_id));
                nr.insert("Name".into(), json!(t.full));
                nr.insert("Type".into(), json!(rtype));
                nr.insert("Content".into(), json!(ip));
                if !nr.get("Location").and_then(|x| x.as_str()).map(|s| !s.is_empty()).unwrap_or(false) {
                    nr.insert("Location".into(), json!("Default"));
                }
                nr.insert("TTL".into(), json!(t.ttl));
                if !nr.contains_key("RecordId") {
                    return Err(format!("edgeone: record id missing for {}", t.full));
                }
                self.tc_call(
                    &base,
                    &id,
                    &secret,
                    "teo",
                    "ModifyDnsRecords",
                    &json!({"ZoneId": zone_id, "DnsRecords": [Value::Object(nr)]}),
                )
                .await?;
            } else {
                self.tc_call(
                    &base,
                    &id,
                    &secret,
                    "teo",
                    "CreateDnsRecord",
                    &json!({
                        "ZoneId": zone_id,
                        "Name": t.full,
                        "Type": rtype,
                        "Content": ip,
                        "Location": "Default",
                        "TTL": t.ttl
                    }),
                )
                .await?;
            }
        }
        Ok(())
    }

    // ---------------- DNSHE (dnshe) ----------------

    async fn dnshe_call(&self, url: &str, method: reqwest::Method, body: Option<&Value>, api_key: &str, api_secret: &str) -> Result<Value, String> {
        let mut rb = self
            .client
            .request(method, url)
            .header("X-API-Key", api_key)
            .header("X-API-Secret", api_secret)
            .header("Content-Type", "application/json");
        if let Some(b) = body {
            rb = rb.json(b);
        }
        let resp = rb.send().await.map_err(|e| format!("dnshe request {url} failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| format!("dnshe read failed: {e}"))?;
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("dnshe invalid response (HTTP {}): {e}: {}", status.as_u16(), text.chars().take(220).collect::<String>()))?;
        if !status.is_success() {
            let msg = v.get("message").and_then(|x| x.as_str()).unwrap_or("");
            return Err(format!("dnshe request failed: HTTP {}: {msg}", status.as_u16()));
        }
        Ok(v)
    }

    fn dnshe_require_ok(v: &Value, op: &str) -> Result<(), String> {
        if v.get("success").and_then(|x| x.as_bool()).unwrap_or(false) {
            Ok(())
        } else {
            let msg = v.get("message").and_then(|x| x.as_str()).unwrap_or("unknown error");
            Err(format!("dnshe {op} failed: {msg}"))
        }
    }

    async fn update_dnshe(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let key = require_field("dnshe", &dns_str(dns, &["ID", "Id", "id"]), "API Key")?;
        let secret = require_field("dnshe", &dns_str(dns, &["Secret", "secret", "Token"]), "API Secret")?;
        let targets = target_records(task, records, is_v6, 300);
        if targets.is_empty() {
            return Err("dnshe: no enabled record to update".into());
        }
        let base = api_base(dns, "https://api005.dnshe.com", "/index.php?m=domain_hub");
        let rtype = if is_v6 { "AAAA" } else { "A" };
        for t in targets {
            let list_sub_url = format!("{}&endpoint=subdomains&action=list", base);
            let subs = self.dnshe_call(&list_sub_url, reqwest::Method::GET, None, &key, &secret).await?;
            Self::dnshe_require_ok(&subs, "list subdomains")?;
            let mut best: Option<(usize, Value)> = None;
            for sub in subs.get("subdomains").and_then(|v| v.as_array()).cloned().unwrap_or_default() {
                let status = sub.get("status").and_then(|x| x.as_str()).unwrap_or("active");
                if !status.is_empty() && !status.eq_ignore_ascii_case("active") {
                    continue;
                }
                let fd = sub.get("full_domain").and_then(|x| x.as_str()).unwrap_or("").trim_end_matches('.').to_ascii_lowercase();
                if fd.is_empty() {
                    continue;
                }
                let full = t.full.to_ascii_lowercase();
                if full == fd || full.ends_with(&format!(".{fd}")) {
                    if best.as_ref().map(|(len, _)| fd.len() > *len).unwrap_or(true) {
                        best = Some((fd.len(), sub));
                    }
                }
            }
            let sub = best.map(|(_, s)| s).ok_or_else(|| format!("dnshe: subdomain not found for {}", t.full))?;
            let sub_id_val = sub.get("id").cloned().unwrap_or(Value::Null);
            let sub_id = value_as_string(&sub_id_val);
            let sub_full = sub.get("full_domain").and_then(|x| x.as_str()).unwrap_or("").trim_end_matches('.').to_ascii_lowercase();
            let list_rec_url = format!("{}&endpoint=dns_records&action=list&subdomain_id={}", base, sub_id);
            let rec_resp = self.dnshe_call(&list_rec_url, reqwest::Method::GET, None, &key, &secret).await?;
            Self::dnshe_require_ok(&rec_resp, "list records")?;
            let rel = relative_to_suffix(&t.full, &sub_full);
            let recs = rec_resp.get("records").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let found = recs.iter().find(|r| {
                let rt = r.get("type").and_then(|x| x.as_str()).unwrap_or("");
                if !rt.eq_ignore_ascii_case(rtype) {
                    return false;
                }
                let name = r.get("name").and_then(|x| x.as_str()).unwrap_or("").trim().to_ascii_lowercase();
                let full = t.full.to_ascii_lowercase();
                name == full
                    || name == rel
                    || (name.is_empty() || name == "@") && rel == "@"
                    || (t.sub != "@" && name == t.sub.to_ascii_lowercase())
            });
            if let Some(rec) = found {
                let cur = rec.get("content").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip {
                    continue;
                }
                let mut id_val = rec.get("id").cloned().unwrap_or(Value::Null);
                if id_val.is_null() {
                    if let Some(rid) = rec.get("record_id").and_then(|x| x.as_str()).and_then(|s| s.parse::<i64>().ok()) {
                        id_val = json!(rid);
                    }
                }
                let url = format!("{}&endpoint=dns_records&action=update", base);
                let body = json!({"id": id_val, "type": rtype, "content": ip, "ttl": t.ttl});
                let res = self.dnshe_call(&url, reqwest::Method::POST, Some(&body), &key, &secret).await?;
                Self::dnshe_require_ok(&res, "update record")?;
            } else {
                let url = format!("{}&endpoint=dns_records&action=create", base);
                let body = json!({"subdomain_id": sub_id_val, "type": rtype, "name": rel, "content": ip, "ttl": t.ttl});
                let res = self.dnshe_call(&url, reqwest::Method::POST, Some(&body), &key, &secret).await?;
                Self::dnshe_require_ok(&res, "create record")?;
            }
        }
        Ok(())
    }

    // ---------------- DNSLA (dnsla) ----------------

    async fn dnsla_call(
        &self,
        base: &str,
        api_id: &str,
        api_key: &str,
        method: reqwest::Method,
        path: &str,
        query: Option<Vec<(&str, String)>>,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", api_id, api_key))
        );
        let mut rb = self
            .client
            .request(method, format!("{}{}", base.trim_end_matches('/'), path))
            .header("Authorization", auth)
            .header("Content-Type", "application/json;charset=utf-8")
            .header("Accept", "application/json");
        if let Some(q) = query {
            rb = rb.query(&q);
        }
        if let Some(b) = body {
            rb = rb.json(b);
        }
        let resp = rb.send().await.map_err(|e| format!("dnsla request {path} failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| format!("dnsla read failed: {e}"))?;
        if !status.is_success() {
            return Err(format!("dnsla {path} failed: HTTP {}: {}", status.as_u16(), text.chars().take(200).collect::<String>()));
        }
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("dnsla invalid response: {e}: {}", text.chars().take(200).collect::<String>()))?;
        let code = v.get("code").map(value_as_string).unwrap_or_default();
        if code != "200" {
            let msg = v.get("msg").and_then(|x| x.as_str()).unwrap_or("");
            return Err(format!("dnsla {path} failed: code={code}: {msg}"));
        }
        Ok(v)
    }

    async fn update_dnsla(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let id = require_field("dnsla", &dns_str(dns, &["ID", "Id", "id"]), "API ID")?;
        let secret = require_field("dnsla", &dns_str(dns, &["Secret", "secret", "Token"]), "API Key")?;
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() {
            return Err("dnsla: no enabled record to update".into());
        }
        let base = api_base(dns, "https://api.dns.la", "");
        let rtype = if is_v6 { "AAAA" } else { "A" };
        let code_num: i64 = if is_v6 { 28 } else { 1 };
        for t in targets {
            let list = self
                .dnsla_call(
                    &base,
                    &id,
                    &secret,
                    reqwest::Method::GET,
                    "/api/recordList",
                    Some(vec![
                        ("domain", t.zone.clone()),
                        ("host", t.sub.clone()),
                        ("type", code_num.to_string()),
                        ("pageIndex", "1".into()),
                        ("pageSize", "999".into()),
                    ]),
                    None,
                )
                .await?;
            let recs = list.pointer("/data/results").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let rec = recs.iter().find(|r| {
                let rt = r.get("type").map(value_as_string).unwrap_or_default();
                rt.is_empty() || rt == code_num.to_string() || rt == rtype
            });
            if let Some(rec) = rec {
                let cur = rec.get("data").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip {
                    continue;
                }
                let rid = rec.get("id").map(value_as_string).unwrap_or_default();
                let body = json!({"Id": rid, "Host": t.sub, "Type": code_num, "Data": ip, "TTL": t.ttl});
                self.dnsla_call(&base, &id, &secret, reqwest::Method::PUT, "/api/record", None, Some(&body)).await?;
            } else {
                let body = json!({"Domain": t.zone, "Host": t.sub, "Type": code_num, "Data": ip, "TTL": t.ttl});
                self.dnsla_call(&base, &id, &secret, reqwest::Method::POST, "/api/record", None, Some(&body)).await?;
            }
        }
        Ok(())
    }

    // ---------------- DNSPod CN / COM (dnspod, dnspodcom) ----------------

    fn dnspod_status_ok(v: &Value, provider: &str, op: &str) -> Result<(), String> {
        let code = v.pointer("/status/code").map(value_as_string).unwrap_or_default();
        if code == "1" {
            Ok(())
        } else {
            let msg = v.pointer("/status/message").and_then(|x| x.as_str()).unwrap_or("");
            Err(format!("{provider} {op} failed: {code}: {msg}"))
        }
    }

    async fn update_dnspod(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool, intl: bool) -> Result<(), String> {
        let provider = if intl { "dnspodcom" } else { "dnspod" };
        let id = require_field(provider, &dns_str(dns, &["ID", "Id", "id"]), "ID")?;
        let secret = require_field(provider, &dns_str(dns, &["Secret", "secret", "Token"]), "Token")?;
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() {
            return Err(format!("{provider}: no enabled record to update"));
        }
        let base = api_base(dns, if intl { "https://api.dnspod.com" } else { "https://dnsapi.cn" }, "");
        let rtype = if is_v6 { "AAAA" } else { "A" };
        let token = format!("{},{}", id, secret);
        let token_key = if intl { "user_token" } else { "login_token" };
        let default_line = if intl { "default" } else { "默认" };
        for t in targets {
            let mut domain_id = String::new();
            if intl {
                let params = vec![
                    ("user_token", token.clone()),
                    ("domain", t.zone.clone()),
                    ("format", "json".into()),
                ];
                let (status, text) = self.post_form(&format!("{}/Domain.Info", base), &params).await?;
                if !status.is_success() {
                    return Err(format!("{provider} Domain.Info failed: HTTP {}", status.as_u16()));
                }
                let v: Value = serde_json::from_str(&text).map_err(|e| format!("{provider} Domain.Info invalid response: {e}: {}", text.chars().take(160).collect::<String>()))?;
                Self::dnspod_status_ok(&v, provider, "Domain.Info")?;
                domain_id = v.pointer("/domain/id").map(value_as_string).unwrap_or_default();
                if domain_id.is_empty() {
                    return Err(format!("{provider}: domain id not found for {}", t.zone));
                }
            }
            let mut list_params: Vec<(&str, String)> = vec![
                (token_key, token.clone()),
                ("sub_domain", t.sub.clone()),
                ("record_type", rtype.to_string()),
                ("format", "json".into()),
            ];
            if intl {
                list_params.push(("domain_id", domain_id.clone()));
            } else {
                list_params.push(("domain", t.zone.clone()));
            }
            let (status, text) = self.post_form(&format!("{}/Record.List", base), &list_params).await?;
            if !status.is_success() {
                return Err(format!("{provider} Record.List failed: HTTP {}", status.as_u16()));
            }
            let list: Value = serde_json::from_str(&text).map_err(|e| format!("{provider} Record.List invalid response: {e}: {}", text.chars().take(160).collect::<String>()))?;
            Self::dnspod_status_ok(&list, provider, "Record.List")?;
            let recs = list.get("records").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let existing = recs
                .iter()
                .find(|r| r.get("type").and_then(|x| x.as_str()).map(|s| s.eq_ignore_ascii_case(rtype)).unwrap_or(true))
                .or_else(|| recs.first());
            if let Some(rec) = existing {
                let cur = rec.get("value").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip {
                    continue;
                }
                let rid = rec.get("id").map(value_as_string).unwrap_or_default();
                if rid.is_empty() {
                    return Err(format!("{provider}: record id missing for {}", t.full));
                }
                let line = rec
                    .get("record_line")
                    .or_else(|| rec.get("line"))
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(default_line);
                let mut params: Vec<(&str, String)> = vec![
                    (token_key, token.clone()),
                    ("sub_domain", t.sub.clone()),
                    ("record_type", rtype.to_string()),
                    ("value", ip.to_string()),
                    ("ttl", t.ttl.to_string()),
                    ("format", "json".into()),
                    ("record_id", rid),
                    ("record_line", line.to_string()),
                ];
                if intl {
                    params.push(("domain_id", domain_id.clone()));
                } else {
                    params.push(("domain", t.zone.clone()));
                }
                let (status, text) = self.post_form(&format!("{}/Record.Modify", base), &params).await?;
                if !status.is_success() {
                    return Err(format!("{provider} Record.Modify failed: HTTP {}", status.as_u16()));
                }
                let res: Value = serde_json::from_str(&text).map_err(|e| format!("{provider} Record.Modify invalid response: {e}: {}", text.chars().take(160).collect::<String>()))?;
                Self::dnspod_status_ok(&res, provider, "Record.Modify")?;
            } else {
                let mut params: Vec<(&str, String)> = vec![
                    (token_key, token.clone()),
                    ("sub_domain", t.sub.clone()),
                    ("record_type", rtype.to_string()),
                    ("value", ip.to_string()),
                    ("ttl", t.ttl.to_string()),
                    ("format", "json".into()),
                    ("record_line", default_line.to_string()),
                ];
                if intl {
                    params.push(("domain_id", domain_id.clone()));
                } else {
                    params.push(("domain", t.zone.clone()));
                }
                let (status, text) = self.post_form(&format!("{}/Record.Create", base), &params).await?;
                if !status.is_success() {
                    return Err(format!("{provider} Record.Create failed: HTTP {}", status.as_u16()));
                }
                let res: Value = serde_json::from_str(&text).map_err(|e| format!("{provider} Record.Create invalid response: {e}: {}", text.chars().take(160).collect::<String>()))?;
                Self::dnspod_status_ok(&res, provider, "Record.Create")?;
            }
        }
        Ok(())
    }

    // ---------------- Dynadot (dynadot) ----------------

    async fn update_dynadot(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let secret_raw = dns_str(dns, &["Secret", "secret", "Token", "ID", "Id", "id"]);
        let secret = require_field("dynadot", &secret_raw, "API Key")?;
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() {
            return Err("dynadot: no enabled record to update".into());
        }
        let zone = targets[0].zone.clone();
        if targets.iter().any(|t| t.zone != zone) {
            return Err("dynadot only supports one root domain per task".into());
        }
        let mut sub_names: Vec<String> = Vec::new();
        let mut contain_root = false;
        let mut ttl = targets[0].ttl;
        for t in &targets {
            if t.sub == "@" || t.sub.is_empty() {
                contain_root = true;
            } else if !sub_names.contains(&t.sub) {
                sub_names.push(t.sub.clone());
            }
            ttl = t.ttl;
        }
        let rtype = if is_v6 { "AAAA" } else { "A" };
        let base = api_base(dns, "https://www.dynadot.com", "/set_ddns");
        let params = vec![
            ("domain", zone),
            ("subDomain", sub_names.join(",")),
            ("type", rtype.to_string()),
            ("ip", ip.to_string()),
            ("pwd", secret),
            ("ttl", ttl.to_string()),
            ("containRoot", if contain_root { "true" } else { "false" }.to_string()),
        ];
        let (status, text) = self.post_form(&base, &params).await?;
        if !status.is_success() {
            return Err(format!("dynadot update failed: HTTP {}: {}", status.as_u16(), text.chars().take(200).collect::<String>()));
        }
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("dynadot invalid response: {e}: {}", text.chars().take(200).collect::<String>()))?;
        let err_code = v.get("error_code").map(value_as_i64).unwrap_or(Some(0));
        let ok_status = v.get("status").and_then(|x| x.as_str()).map(|s| !s.eq_ignore_ascii_case("error")).unwrap_or(true);
        if err_code == Some(-1) || !ok_status {
            let content = v.get("content").map(|c| c.to_string()).unwrap_or_default();
            return Err(format!("dynadot update failed: {content}"));
        }
        Ok(())
    }

    // ---------------- JD Cloud DNS (jdcloud) ----------------

    async fn jd_call(&self, dns: &Value, method: &str, path: &str, query: &str, body: Option<&Value>) -> Result<Value, String> {
        let id = require_field("jdcloud", &dns_str(dns, &["ID", "Id", "id"]), "Access Key Id")?;
        let secret = require_field("jdcloud", &dns_str(dns, &["Secret", "secret", "Token"]), "Access Key Secret")?;
        let region = {
            let r = dns_str(dns, &["Region", "region"]);
            if r.is_empty() { "cn-north-1".to_string() } else { r }
        };
        let base = api_base(dns, "https://domainservice.jdcloud-api.com", "");
        let url = format!(
            "{}{}{}",
            base.trim_end_matches('/'),
            path,
            if query.is_empty() { String::new() } else { format!("?{}", query) }
        );
        let parsed = url::Url::parse(&url).map_err(|e| format!("jdcloud invalid url {url}: {e}"))?;
        let mut host = parsed.host_str().unwrap_or("").to_string();
        if let Some(p) = parsed.port() {
            host = format!("{host}:{p}");
        }
        let body_str = match body {
            Some(b) => serde_json::to_string(b).map_err(|e| e.to_string())?,
            None => String::new(),
        };
        let now = chrono::Utc::now();
        let full_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let short_date = now.format("%Y%m%d").to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        let uri = if parsed.path().is_empty() { "/" } else { parsed.path() };
        let raw_query = parsed.query().unwrap_or("");
        let canonical_headers = format!(
            "content-type:application/json\nhost:{}\nx-jdcloud-date:{}\nx-jdcloud-nonce:{}",
            host, full_date, nonce
        );
        let signed_headers = "content-type;host;x-jdcloud-date;x-jdcloud-nonce";
        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n\n{}\n{}",
            method.to_ascii_uppercase(),
            uri,
            raw_query,
            canonical_headers,
            signed_headers,
            sha256_hex(body_str.as_bytes())
        );
        let scope = format!("{}/domainservice/jdcloud2_request", if region.is_empty() { "jdcloud-api".to_string() } else { region.clone() });
        let scope = format!("{}/{}", short_date, scope);
        let string_to_sign = format!(
            "JDCLOUD2-HMAC-SHA256\n{}\n{}\n{}",
            full_date,
            scope,
            sha256_hex(canonical_request.as_bytes())
        );
        let sign_region = if region.is_empty() { "jdcloud-api" } else { region.as_str() };
        let k_date = hmac_sha256(format!("JDCLOUD2{}", secret).as_bytes(), short_date.as_bytes());
        let k_region = hmac_sha256(&k_date, sign_region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"domainservice");
        let k_signing = hmac_sha256(&k_service, b"jdcloud2_request");
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));
        let auth = format!(
            "JDCLOUD2-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            id, scope, signed_headers, signature
        );
        let rmethod = reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
        let mut rb = self
            .client
            .request(rmethod, &url)
            .header("Content-Type", "application/json")
            .header("Host", &host)
            .header("x-jdcloud-date", &full_date)
            .header("x-jdcloud-nonce", &nonce)
            .header("Authorization", auth);
        if body.is_some() {
            rb = rb.body(body_str);
        }
        let resp = rb.send().await.map_err(|e| format!("jdcloud {method} {path} failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| format!("jdcloud read failed: {e}"))?;
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("jdcloud invalid response (HTTP {}): {e}: {}", status.as_u16(), text.chars().take(220).collect::<String>()))?;
        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            let code = err.get("code").map(value_as_string).unwrap_or_default();
            let msg = err.get("message").and_then(|x| x.as_str()).unwrap_or("");
            if !code.is_empty() || !msg.is_empty() {
                return Err(format!("jdcloud {method} {path} failed: {code}: {msg}"));
            }
        }
        if !status.is_success() {
            return Err(format!("jdcloud {method} {path} failed: HTTP {}", status.as_u16()));
        }
        Ok(v)
    }

    async fn update_jdcloud(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() {
            return Err("jdcloud: no enabled record to update".into());
        }
        let region = {
            let r = dns_str(dns, &["Region", "region"]);
            if r.is_empty() { "cn-north-1".to_string() } else { r }
        };
        let rtype = if is_v6 { "AAAA" } else { "A" };
        for t in targets {
            let zq = format!("domainName={}&pageNumber=1&pageSize=10", url_encode(&t.zone));
            let zres = self
                .jd_call(dns, "GET", &format!("/v2/regions/{}/domain", region), &zq, None)
                .await?;
            let zones = zres.pointer("/result/dataList").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let zone = zones
                .iter()
                .find(|z| z.get("domainName").and_then(|x| x.as_str()).map(|n| n.eq_ignore_ascii_case(&t.zone)).unwrap_or(false))
                .or_else(|| zones.first())
                .cloned()
                .ok_or_else(|| format!("jdcloud: zone not found for {}", t.zone))?;
            let domain_id = zone.get("id").map(value_as_string).unwrap_or_default();
            if domain_id.is_empty() {
                return Err(format!("jdcloud: domain id missing for {}", t.zone));
            }
            let rq = format!("pageNumber=1&pageSize=100&search={}", url_encode(&t.sub));
            let lres = self
                .jd_call(dns, "GET", &format!("/v2/regions/{}/domain/{}/ResourceRecord", region, domain_id), &rq, None)
                .await?;
            let rrs = lres.pointer("/result/dataList").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let existing = rrs.iter().find(|r| {
                let rt = r.get("type").and_then(|x| x.as_str()).unwrap_or("");
                let host = r.get("hostRecord").and_then(|x| x.as_str()).unwrap_or("");
                rt.eq_ignore_ascii_case(rtype) && host.eq_ignore_ascii_case(&t.sub)
            });
            if let Some(rec) = existing {
                let cur = rec.get("hostValue").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip {
                    continue;
                }
                let rid = rec.get("id").map(value_as_string).unwrap_or_default();
                if rid.is_empty() {
                    return Err(format!("jdcloud: record id missing for {}", t.full));
                }
                let body = json!({
                    "regionId": region,
                    "domainId": domain_id,
                    "resourceRecordId": rid,
                    "req": {
                        "domainName": t.zone,
                        "hostRecord": t.sub,
                        "hostValue": ip,
                        "ttl": t.ttl,
                        "type": rtype,
                        "viewValue": -1
                    }
                });
                self.jd_call(
                    dns,
                    "PUT",
                    &format!("/v2/regions/{}/domain/{}/ResourceRecord/{}", region, domain_id, rid),
                    "",
                    Some(&body),
                )
                .await?;
            } else {
                let body = json!({
                    "regionId": region,
                    "domainId": domain_id,
                    "req": {
                        "hostRecord": t.sub,
                        "hostValue": ip,
                        "ttl": t.ttl,
                        "type": rtype,
                        "viewValue": -1
                    }
                });
                self.jd_call(
                    dns,
                    "POST",
                    &format!("/v2/regions/{}/domain/{}/ResourceRecord", region, domain_id),
                    "",
                    Some(&body),
                )
                .await?;
            }
        }
        Ok(())
    }

    // ---------------- West.cn / 西部数码 (west) ----------------

    async fn west_call(&self, base: &str, username: &str, password: &str, act: &str, params: &[(&str, String)]) -> Result<Value, String> {
        let timestamp = chrono::Utc::now().timestamp_millis().to_string();
        let token = md5_hex(format!("{}{}{}", username, password, timestamp).as_bytes());
        let mut all: Vec<(String, String)> = params.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        all.push(("username".into(), username.to_string()));
        all.push(("time".into(), timestamp));
        all.push(("token".into(), token));
        all.sort_by(|a, b| a.0.cmp(&b.0));
        let body = gbk_form_encode(&all);
        let url = format!("{}/domain/?act={}", base.trim_end_matches('/'), act);
        let resp = self
            .client
            .post(&url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("west {act} request failed: {e}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| format!("west {act} read failed: {e}"))?;
        let text = match std::str::from_utf8(&bytes) {
            Ok(s) => s.to_string(),
            Err(_) => {
                let (cow, _, _) = encoding_rs::GBK.decode(&bytes);
                cow.into_owned()
            }
        };
        if !status.is_success() {
            return Err(format!("west {act} failed: HTTP {}: {}", status.as_u16(), text.chars().take(200).collect::<String>()));
        }
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("west {act} invalid response: {e}: {}", text.chars().take(200).collect::<String>()))?;
        let code = v.get("result").map(value_as_i64).unwrap_or(None).unwrap_or(-1);
        if code != 200 {
            let msg = v.get("msg").and_then(|x| x.as_str()).unwrap_or("");
            let errcode = v.get("errcode").map(value_as_string).unwrap_or_default();
            return Err(format!("west {act} failed: result={code} errcode={errcode} msg={msg}"));
        }
        Ok(v)
    }

    async fn update_west(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let username = require_field("west", &dns_str(dns, &["ID", "Id", "id"]), "Username")?;
        let password = require_field("west", &dns_str(dns, &["Secret", "secret", "Token"]), "Password")?;
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() {
            return Err("west: no enabled record to update".into());
        }
        let base = api_base(dns, "https://api.west.cn/api/v2", "");
        let rtype = if is_v6 { "AAAA" } else { "A" };
        for t in targets {
            let list = self
                .west_call(
                    &base,
                    &username,
                    &password,
                    "getdnsrecord",
                    &[
                        ("domain", t.zone.clone()),
                        ("limit", "100".into()),
                        ("pageno", "1".into()),
                    ],
                )
                .await?;
            let items = list.pointer("/data/items").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let matching: Vec<&Value> = items
                .iter()
                .filter(|r| {
                    let rt = r.get("type").and_then(|x| x.as_str()).unwrap_or("");
                    let item = r.get("item").and_then(|x| x.as_str()).unwrap_or("");
                    rt.eq_ignore_ascii_case(rtype) && item.eq_ignore_ascii_case(&t.sub)
                })
                .collect();
            let existing = matching
                .iter()
                .find(|r| r.get("pause").map(value_as_i64).unwrap_or(Some(0)) == Some(0))
                .or_else(|| matching.first());
            if let Some(rec) = existing {
                let cur = rec.get("value").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip {
                    continue;
                }
                let rid = rec.get("id").map(value_as_string).unwrap_or_default();
                if rid.is_empty() {
                    return Err(format!("west: record id missing for {}", t.full));
                }
                self.west_call(
                    &base,
                    &username,
                    &password,
                    "moddnsrecord",
                    &[
                        ("domain", t.zone.clone()),
                        ("id", rid),
                        ("value", ip.to_string()),
                        ("ttl", t.ttl.to_string()),
                    ],
                )
                .await?;
            } else {
                self.west_call(
                    &base,
                    &username,
                    &password,
                    "adddnsrecord",
                    &[
                        ("domain", t.zone.clone()),
                        ("host", t.sub.clone()),
                        ("type", rtype.to_string()),
                        ("value", ip.to_string()),
                        ("ttl", t.ttl.to_string()),
                        ("level", "10".into()),
                    ],
                )
                .await?;
            }
        }
        Ok(())
    }

}

fn dns_str(dns: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = dns.get(*k).and_then(|v| v.as_str()) {
            let s = s.trim();
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    String::new()
}

fn dns_token(dns: &Value) -> String {
    let secret = dns_str(dns, &["Secret", "secret", "Token", "token"]);
    if secret.is_empty() {
        dns_str(dns, &["ID", "Id", "id"])
    } else {
        secret
    }
}

fn record_full_domain(rd: &Value) -> String {
    let full = dns_str(rd, &["fullDomainName", "FullDomainName", "full_domain_name"]);
    if !full.is_empty() {
        return full;
    }
    let sub = dns_str(rd, &["SubDomainName", "subDomainName", "sub_domain_name"]);
    let zone = dns_str(rd, &["DomainName", "domainName", "domain_name"]);
    if zone.is_empty() {
        return String::new();
    }
    if sub.is_empty() || sub == "@" {
        zone
    } else {
        format!("{sub}.{zone}")
    }
}

fn record_origin(rd: &Value, full: &str) -> String {
    let zone = dns_str(rd, &["DomainName", "domainName", "domain_name"]);
    if zone.is_empty() {
        default_origin(full)
    } else {
        zone
    }
}

fn default_origin(full: &str) -> String {
    let host = full.trim().trim_end_matches('.');
    let parts: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 2 {
        return host.to_string();
    }
    let last2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    const TWO_LEVEL: &[&str] = &[
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "com.hk", "com.tw",
        "co.uk", "co.jp", "com.au", "com.br", "com.mx", "co.kr", "co.nz",
        "co.za", "com.sg",
    ];
    if TWO_LEVEL.contains(&last2.as_str()) && parts.len() >= 3 {
        format!("{}.{}.{}", parts[parts.len() - 3], parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        last2
    }
}

fn record_ttl(rd: &Value) -> u32 {
    let ttl = rd.get("ttl").and_then(|v| v.as_u64()).unwrap_or(0);
    if ttl == 0 { 60 } else { ttl.min(u32::MAX as u64) as u32 }
}

fn record_ttl_or(rd: &Value, default: u32) -> u32 {
    let raw = rd.get("ttl").or_else(|| rd.get("TTL"));
    let ttl = match raw {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    };
    if ttl == 0 {
        default
    } else {
        ttl.min(u32::MAX as u64) as u32
    }
}

#[derive(Clone)]
struct DnsTarget {
    full: String,
    zone: String,
    sub: String,
    ttl: u32,
}

fn target_records(task: &Value, records: &[Value], is_v6: bool, default_ttl: u32) -> Vec<DnsTarget> {
    target_records_with(task, records, is_v6, default_ttl, false)
}

fn target_records_aliesa(task: &Value, records: &[Value], is_v6: bool, default_ttl: u32) -> Vec<DnsTarget> {
    target_records_with(task, records, is_v6, default_ttl, true)
}

fn target_records_with(task: &Value, records: &[Value], is_v6: bool, default_ttl: u32, aliesa: bool) -> Vec<DnsTarget> {
    let want = if is_v6 { "AAAA" } else { "A" };
    let mut out: Vec<DnsTarget> = Vec::new();
    for rec in records {
        if rec.get("Disable").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let rd = rec.get("SyncRecordData").unwrap_or(rec);
        let rtype = rd.get("type").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_uppercase();
        let type_ok = if rtype.is_empty() {
            true
        } else if aliesa {
            rtype == "ALIESAIPS" || rtype == "A/AAAA" || rtype == want
        } else {
            rtype == want
        };
        if !type_ok {
            continue;
        }
        let full = record_full_domain(rd);
        if full.is_empty() {
            continue;
        }
        let zone = dns_str(rd, &["DomainName", "domainName", "domain_name"]);
        push_target(&mut out, &full, &zone, record_ttl_or(rd, default_ttl));
    }
    if out.is_empty() {
        let name = task.get("TaskName").and_then(|v| v.as_str()).unwrap_or("").trim();
        if name.contains('.') && !name.contains(' ') {
            push_target(&mut out, name, "", default_ttl);
        }
    }
    out
}

fn esa_record_value(rec: &Value) -> String {
    let data = rec.get("Data");
    match data {
        Some(Value::String(s)) => s.clone(),
        Some(obj @ Value::Object(_)) => {
            for k in ["Value", "value"] {
                if let Some(x) = obj.get(k) {
                    let s = value_as_string(x);
                    if !s.is_empty() {
                        return s;
                    }
                }
            }
            String::new()
        }
        _ => String::new(),
    }
}

fn merge_esa_ips(cur: &str, ip: &str, is_v6: bool) -> String {
    let mut kept: Vec<String> = Vec::new();
    for tok in cur.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let tok_v6 = tok.parse::<Ipv6Addr>().is_ok();
        if tok_v6 == is_v6 {
            continue;
        }
        if !kept.iter().any(|k| k == tok) {
            kept.push(tok.to_string());
        }
    }
    if !kept.iter().any(|k| k == ip) {
        kept.push(ip.to_string());
    }
    kept.join(",")
}

fn push_target(out: &mut Vec<DnsTarget>, full_raw: &str, zone_raw: &str, ttl: u32) {
    let full = full_raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if full.is_empty() || !full.contains('.') {
        return;
    }
    let zone = if zone_raw.trim().is_empty() {
        default_origin(&full)
    } else {
        zone_raw.trim().trim_end_matches('.').to_ascii_lowercase()
    };
    let sub = relative_sub(&full, &zone);
    if !out.iter().any(|t| t.full == full) {
        out.push(DnsTarget { full, zone, sub, ttl });
    }
}

fn relative_sub(full: &str, zone: &str) -> String {
    if full == zone {
        return "@".into();
    }
    if let Some(prefix) = full.strip_suffix(&format!(".{}", zone)) {
        if !prefix.is_empty() {
            return prefix.to_string();
        }
    }
    full.split('.').next().unwrap_or("@").to_string()
}

fn relative_to_suffix(full: &str, suffix: &str) -> String {
    let full = full.trim_end_matches('.').to_ascii_lowercase();
    let suffix = suffix.trim_end_matches('.').to_ascii_lowercase();
    if full == suffix {
        return "@".into();
    }
    if let Some(prefix) = full.strip_suffix(&format!(".{}", suffix)) {
        if !prefix.is_empty() {
            return prefix.to_string();
        }
    }
    full.split('.').next().unwrap_or("@").to_string()
}

fn api_base(dns: &Value, default_base: &str, path: &str) -> String {
    let host = dns_str(dns, &["Host", "host"]);
    if host.is_empty() {
        format!("{}{}", default_base.trim_end_matches('/'), path)
    } else {
        let scheme = dns_str(dns, &["Scheme", "scheme"]);
        let scheme = if scheme.is_empty() { "https" } else { scheme.trim_end_matches("://") };
        format!("{}://{}{}", scheme.to_ascii_lowercase(), host.trim_end_matches('/'), path)
    }
}

fn value_as_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn value_as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_u64().map(|u| u as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn json_field_str(v: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(x) = v.get(*k) {
            let s = value_as_string(x);
            if !s.is_empty() {
                return s;
            }
        }
    }
    String::new()
}

fn aliyun_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn md5_hex(data: &[u8]) -> String {
    hex::encode(md5::Md5::digest(data))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac-sha256 key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn url_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn gbk_form_encode(params: &[(String, String)]) -> String {
    let mut parts = Vec::with_capacity(params.len());
    for (k, v) in params {
        let (kb, _, _) = encoding_rs::GBK.encode(k);
        let (vb, _, _) = encoding_rs::GBK.encode(v);
        let ek: String = url::form_urlencoded::byte_serialize(&kb).collect();
        let ev: String = url::form_urlencoded::byte_serialize(&vb).collect();
        parts.push(format!("{}={}", ek, ev));
    }
    parts.join("&")
}

fn target_domains(task: &Value, records: &[Value], is_v6: bool) -> Vec<String> {
    let want = if is_v6 { "AAAA" } else { "A" };
    let mut out = Vec::new();
    for rec in records {
        if rec.get("Disable").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let rd = rec.get("SyncRecordData").unwrap_or(rec);
        let rtype = rd.get("type").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_uppercase();
        if !rtype.is_empty() && rtype != want {
            continue;
        }
        let full = record_full_domain(rd);
        if !full.is_empty() && !out.contains(&full) {
            out.push(full);
        }
    }
    if out.is_empty() {
        let name = task.get("TaskName").and_then(|v| v.as_str()).unwrap_or("").trim();
        if name.contains('.') && !name.contains(' ') {
            out.push(name.to_string());
        }
    }
    out
}

fn require_field(provider: &str, val: &str, label: &str) -> Result<String, String> {
    let v = val.trim();
    if v.is_empty() {
        Err(format!("{provider}: {label} is empty"))
    } else {
        Ok(v.to_string())
    }
}

fn build_dns_updater(dns: &Value) -> Result<DnsUpdater, String> {
    let provider = dns.get("Name").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
    let id = dns_str(dns, &["ID", "Id", "id"]);
    let secret = dns_str(dns, &["Secret", "secret", "Token", "token"]);
    let primary = if secret.is_empty() { id.clone() } else { secret.clone() };
    let region = dns_str(dns, &["Region", "region"]);
    let timeout = Some(Duration::from_secs(15));

    let result = match provider.as_str() {
        "alidns" | "alidnsdns" => {
            let ak = require_field(&provider, &id, "AccessKey ID")?;
            let sk = require_field(&provider, &secret, "AccessKey Secret")?;
            let region_opt = if region.is_empty() { None } else { Some(region.as_str()) };
            let line = dns_str(dns, &["Line", "line"]);
            let line_opt = if line.is_empty() { None } else { Some(line.as_str()) };
            DnsUpdater::new_alidns(ak, sk, region_opt, Option::<&str>::None, line_opt, timeout)
        }
        "baiducloud" => {
            let ak = require_field(&provider, &id, "AccessKey ID")?;
            let sk = require_field(&provider, &secret, "AccessKey Secret")?;
            DnsUpdater::new_baiducloud(ak, sk, timeout)
        }
        "cloudflare" => {
            let token = require_field(&provider, &primary, "Token")?;
            DnsUpdater::new_cloudflare(token, timeout)
        }
        "digitalocean" => {
            let token = require_field(&provider, &primary, "Token")?;
            DnsUpdater::new_digitalocean(token, timeout)
        }
        "linode" => {
            let token = require_field(&provider, &primary, "Token")?;
            DnsUpdater::new_linode(token, timeout)
        }
        "gandi" | "gandiv5" => {
            let token = require_field(&provider, &primary, "Personal Access Token")?;
            DnsUpdater::new_gandiv5(token, timeout)
        }
        "cloudns" => {
            let password = require_field(&provider, &primary, "Auth Password")?;
            let auth_id = dns_str(dns, &["ID", "Id", "id"]);
            let auth_id = if auth_id.is_empty() { None } else { Some(auth_id) };
            DnsUpdater::new_cloudns(auth_id, Option::<String>::None, password, timeout)
        }
        "desec" => {
            let token = require_field(&provider, &primary, "Token")?;
            DnsUpdater::new_desec(token, timeout)
        }
        "godaddy" => {
            let key = require_field(&provider, &id, "Key")?;
            let secret = require_field(&provider, &secret, "Secret")?;
            DnsUpdater::new_godaddy(key, secret, timeout)
        }
        "huaweicloud" => {
            let ak = require_field(&provider, &id, "Access Key Id")?;
            let sk = require_field(&provider, &secret, "Secret Access Key")?;
            let region = if region.is_empty() { "cn-north-4".to_string() } else { region };
            DnsUpdater::new_huaweicloud(ak, sk, region, timeout)
        }
        "namecom" | "namedotcom" => {
            let username = require_field(&provider, &id, "Username")?;
            let token = require_field(&provider, &secret, "Token")?;
            DnsUpdater::new_namedotcom(username, token, timeout)
        }
        "namesilo" => {
            let key = require_field(&provider, &primary, "API Key")?;
            DnsUpdater::new_namesilo(key, timeout)
        }
        "porkbun" => {
            let key = require_field(&provider, &id, "API Key")?;
            let secret = require_field(&provider, &secret, "Secret Key")?;
            DnsUpdater::new_porkbun(key, secret, timeout)
        }
        "spaceship" => {
            let key = require_field(&provider, &id, "Api Key")?;
            let secret = require_field(&provider, &secret, "Api Secret")?;
            DnsUpdater::new_spaceship(key, secret, timeout)
        }
        "tencentcloud" | "tencentcloudv3" | "dnspodv3" => {
            let secret_id = require_field(&provider, &id, "SecretId")?;
            let secret_key = require_field(&provider, &secret, "SecretKey")?;
            let region_opt = if region.is_empty() { None } else { Some(region.as_str()) };
            DnsUpdater::new_tencentcloud(secret_id, secret_key, region_opt, Option::<&str>::None, timeout)
        }
        "vercel" => {
            let token = require_field(&provider, &secret, "Token")?;
            let team = if id.is_empty() { None } else { Some(id.as_str()) };
            DnsUpdater::new_vercel(token, team, timeout)
        }
        "volcengine" => {
            let access_key = require_field(&provider, &id, "Access Key ID")?;
            let secret_key = require_field(&provider, &secret, "Secret Access Key")?;
            let host = dns_str(dns, &["Host", "host"]);
            let scheme = dns_str(dns, &["Scheme", "scheme"]);
            let config = dns_update::providers::volcengine::VolcengineConfig {
                access_key,
                secret_key,
                region: if region.is_empty() { None } else { Some(region.clone()) },
                host: if host.is_empty() { None } else { Some(host) },
                scheme: if scheme.is_empty() { None } else { Some(scheme) },
                request_timeout: timeout,
            };
            DnsUpdater::new_volcengine(config)
        }
        _ => return Err(format!("ddns provider '{provider}' update not supported by this build")),
    };
    result.map_err(|e| format!("{provider}: {e}"))
}


pub fn interface_ips(iface: &str, v6: bool) -> Vec<IpAddr> {
    let mut out = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let item = &*cur;
            if !item.ifa_name.is_null() {
                let name = std::ffi::CStr::from_ptr(item.ifa_name).to_string_lossy();
                if iface.is_empty() || name == iface {
                    if !item.ifa_addr.is_null() {
                        let family = (*item.ifa_addr).sa_family as i32;
                        if family == libc::AF_INET && !v6 {
                            let sin = &*(item.ifa_addr as *const libc::sockaddr_in);
                            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                            if !ip.is_loopback() {
                                out.push(IpAddr::V4(ip));
                            }
                        } else if family == libc::AF_INET6 && v6 {
                            let sin6 = &*(item.ifa_addr as *const libc::sockaddr_in6);
                            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                            const LINK_LOCAL: u16 = 0xfe80;
                            if !ip.is_loopback() && (ip.segments()[0] & 0xffc0) != LINK_LOCAL {
                                out.push(IpAddr::V6(ip));
                            }
                        }
                    }
                }
            }
            cur = item.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

// ---------------- legacy compatibility layer (existing tests/UI) ----------------

impl DdnsRuntime {
    pub fn add_task_legacy(&self, input: &Value) -> Result<String, String> {
        let cfg = { self.inner.lock().cfg.clone() };
        let key = {
            let st = self.inner.lock();
            loop {
                let k = random_key(16);
                if !st.tasks.iter().any(|t| jstr(t, "TaskKey") == k) { break k; }
            }
        };
        let task = prepare_task(input, None, &key, &cfg, true)?;
        let mut info = TaskInfo::default();
        if let Some(recs) = task.get("Records").and_then(|v| v.as_array()) {
            for rec in recs {
                let rk = jstr(rec, "Key");
                if !rk.is_empty() { info.record_metas.insert(rk, RecordMeta::default()); }
            }
        }
        {
            let mut st = self.inner.lock();
            st.tasks.push(task);
            st.infos.insert(key.clone(), info);
            let _ = self.save_locked(&st);
        }
        Ok(key)
    }

    pub async fn manual_sync_legacy(&self, key: &str) -> Value {
        let task = {
            let st = self.inner.lock();
            st.tasks.iter().find(|t| jstr(t, "TaskKey") == key).cloned()
        };
        let task = match task {
            Some(t) => t,
            None => return json!({"ret": 1, "msg": format!("ItemNotFoundForKey {key}")}),
        };
        let tt = jstr(&task, "TaskType").to_ascii_lowercase();
        let both = tt.contains("both") || tt.contains("all") || tt.contains("dual") || (tt.contains("v4") && tt.contains("v6"));
        let want_v4 = both || tt.contains("v4") || tt.contains("ipv4") || !tt.contains("v6") || tt.is_empty();
        let want_v6 = both || tt.contains("v6") || tt.contains("ipv6");
        let mut v4 = String::new();
        let mut v6 = String::new();
        let mut v4_err = String::new();
        let mut v6_err = String::new();
        let mut success = true;
        if want_v4 {
            if task.get("V4QueryIPEnable").and_then(|v| v.as_bool()) == Some(false) {
                v4_err = "no IPv4 address found".into();
                success = false;
            } else {
                match get_task_ip(&self.client, &task, 4).await {
                    Ok(ip) if !ip.is_empty() => v4 = ip,
                    Ok(_) => { v4_err = "no IPv4 address found".into(); success = false; }
                    Err(e) => { v4_err = e; success = false; }
                }
            }
        }
        if want_v6 {
            if task.get("V6QueryIPEnable").and_then(|v| v.as_bool()) == Some(false) {
                v6_err = "no IPv6 address found".into();
                success = false;
            } else {
                match get_task_ip(&self.client, &task, 6).await {
                    Ok(ip) if !ip.is_empty() => v6 = ip,
                    Ok(_) => { v6_err = "no IPv6 address found".into(); success = false; }
                    Err(e) => { v6_err = e; success = false; }
                }
            }
        }
        if success {
            if want_v6 && !v6.is_empty() {
                if let Err(e) = self.legacy_update_dns(&task, &v6, true).await { v6_err = e; success = false; }
            }
            if want_v4 && !v4.is_empty() {
                if let Err(e) = self.legacy_update_dns(&task, &v4, false).await { v4_err = e; success = false; }
            }
        }
        let task_name = jstr(&task, "TaskName");
        self.add_log(&format!("任务 {} 同步 {} {}", task_name, v4, v6), if success { "info" } else { "warn" });
        let primary = if !v4.is_empty() { v4.clone() } else { v6.clone() };
        let msg = if success { "ok".to_string() } else if !v4_err.is_empty() { v4_err.clone() } else { v6_err.clone() };
        json!({
            "ret": 0,
            "ipv4Addr": v4, "ipv6Addr": v6,
            "ipv4AddrErrMsg": v4_err, "ipv6AddrErrMsg": v6_err,
            "ipv4": v4, "ipv6": v6, "ip": primary,
            "success": success,
            "result": {"success": success, "ip": primary, "message": msg}
        })
    }

    async fn legacy_send_callback(&self, task: &Value, ip: &str, is_v6: bool) -> Result<(), String> {
        let (url_t, method_t, headers_t, body_t) = if let Some(u) = task.pointer("/DNS/Callback/URL").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            (
                u.to_string(),
                task.pointer("/DNS/Callback/Method").and_then(|v| v.as_str()).unwrap_or("GET").to_string(),
                task.pointer("/DNS/Callback/Headers").cloned().unwrap_or_else(|| json!([])),
                task.pointer("/DNS/Callback/RequestBody").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            )
        } else {
            let u = jstr(task, "WebhookURL");
            if u.is_empty() { return Err("webhook URL is empty".into()); }
            (
                u,
                if jstr(task, "WebhookMethod").is_empty() { "GET".into() } else { jstr(task, "WebhookMethod") },
                task.get("WebhookHeaders").cloned().unwrap_or_else(|| json!([])),
                jstr(task, "WebhookRequestBody"),
            )
        };
        let repl = |s: &str| s.replace("{ipv4Addr}", if is_v6 { "" } else { ip })
            .replace("{ipv6Addr}", if is_v6 { ip } else { "" })
            .replace("{ip}", ip)
            .replace("{{ip}}", ip);
        let url = repl(&url_t);
        let method_upper = method_t.trim().to_ascii_uppercase();
        let method = reqwest::Method::from_bytes(method_upper.as_bytes()).unwrap_or(reqwest::Method::GET);
        let mut req = self.client.request(method.clone(), &url);
        if let Some(arr) = headers_t.as_array() {
            for h in arr {
                if let Some(s) = h.as_str() {
                    if let Some((k, v)) = s.split_once(':') { req = req.header(k.trim(), v.trim()); }
                } else if let (Some(k), Some(v)) = (
                    h.get("Key").and_then(|x| x.as_str()).or_else(|| h.get("Name").and_then(|x| x.as_str())),
                    h.get("Value").and_then(|x| x.as_str()),
                ) {
                    req = req.header(k, v);
                }
            }
        }
        let body = if body_t.is_empty() {
            json!({"status":"success","ip":ip,"domain":jstr(task,"TaskName")}).to_string()
        } else {
            repl(&body_t)
        };
        let method_is_get = url.contains('?') && !body.contains("\"status\"");
        if !method_is_get {
            req = req.header("Content-Type", "application/json").body(body);
        } else if method == reqwest::Method::POST || method == reqwest::Method::PUT {
            req = req.body(String::new());
        }
        let resp = req.send().await.map_err(|e| format_reqwest_err(&e))?;
        if !resp.status().is_success() {
            return Err(format!("webhook returned {}", resp.status()));
        }
        Ok(())
    }

    async fn post_form(&self, url: &str, params: &[(&str, String)]) -> Result<(reqwest::StatusCode, String), String> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params.iter().map(|(k, v)| (*k, v.as_str())))
            .finish();
        let resp = self
            .client
            .post(url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("request {url} failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| format!("read {url} response failed: {e}"))?;
        Ok((status, text))
    }

    pub fn merged_task(&self, _cfg: &crate::config::RootConfig, task: Value) -> Value {
        task
    }

    pub async fn sync_task(&self, key: &str, _task: &Value, _force: bool) -> Value {
        self.manual_sync_legacy(key).await
    }

    pub async fn ip_source_test(&self, body: &Value, v6: bool) -> Value {
        let urls = body.get("urls").or_else(|| body.get("Urls")).or_else(|| body.get("url")).and_then(|v| v.as_str()).unwrap_or("");
        let mut results = Vec::new();
        for url in urls.lines().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            let start = Instant::now();
            match self.client.get(url).send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let text = resp.text().await.unwrap_or_default();
                    let ip = extract_ip(&text, v6).map(|i| i.to_string()).unwrap_or_default();
                    results.push(json!({"url": url, "status": status, "ip": ip, "ms": start.elapsed().as_millis(), "ok": !ip.is_empty(), "body": text.chars().take(200).collect::<String>()}));
                }
                Err(e) => results.push(json!({"url": url, "ok": false, "error": e.to_string()})),
            }
        }
        let ip = results.iter().find_map(|r| r.get("ip").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string())).unwrap_or_default();
        json!({"ret": 0, "results": results, "ip": ip})
    }

    async fn legacy_update_dns(&self, task: &Value, ip: &str, is_v6: bool) -> Result<(), String> {
        let dns = task.get("DNS").cloned().unwrap_or_else(|| json!({}));
        let provider = jstr(&dns, "Name").trim().to_ascii_lowercase();
        let records = task.get("Records").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        match provider.as_str() {
            "callback" | "webhook" | "custom" => self.legacy_send_callback(task, ip, is_v6).await,
            "cloudflare" => self.update_cloudflare(&dns, &records, ip, is_v6).await,
            "duckdns" => self.update_duckdns(task, &dns, &records, ip, is_v6).await,
            "freemyip" => self.update_freemyip(task, &dns, &records, ip, is_v6).await,
            "dynv6" => self.update_dynv6(task, &dns, &records, ip, is_v6).await,
            "aliesa" => self.update_aliesa(task, &dns, &records, ip, is_v6).await,
            "dnshe" => self.update_dnshe(task, &dns, &records, ip, is_v6).await,
            "dnsla" => self.update_dnsla(task, &dns, &records, ip, is_v6).await,
            "dnspod" | "dnspodcn" => self.update_dnspod(task, &dns, &records, ip, is_v6, false).await,
            "dnspodcom" => self.update_dnspod(task, &dns, &records, ip, is_v6, true).await,
            "dynadot" => self.update_dynadot(task, &dns, &records, ip, is_v6).await,
            "edgeone" => self.update_edgeone(task, &dns, &records, ip, is_v6).await,
            "jdcloud" => self.update_jdcloud(task, &dns, &records, ip, is_v6).await,
            "west" | "westcn" => self.update_west(task, &dns, &records, ip, is_v6).await,
            _ => self.update_via_dns_update(task, &dns, &records, ip, is_v6).await,
        }
    }
}
