//! Client IP resolution honoring subrule ClientIPMode and the global client identity rules.

use axum::http::{header, HeaderMap};
use serde_json::{json, Map, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone)]
pub struct ResolvedClientIp {
    pub ip: String,
    pub source: &'static str,
}

impl ResolvedClientIp {
    pub fn parse(&self) -> Option<IpAddr> {
        self.ip.trim().parse().ok()
    }
}

#[derive(Debug, Clone)]
pub struct ClientIpReject {
    pub reason: String,
    pub status: u16,
}

const DEFAULT_HEADERS: [&str; 6] = [
    "CF-Connecting-IP",
    "ali-real-client-ip",
    "EO-Connecting-IP",
    "X-Forwarded-For",
    "X-Real-IP",
    "True-Client-IP",
];

pub fn resolve_client_ip(
    sub: &Value,
    config: &Value,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    host: &str,
) -> Result<ResolvedClientIp, ClientIpReject> {
    let peer_ip = peer.map(|p| p.ip()).unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let peer_s = peer_ip.to_string();
    let mode = sub.get("ClientIPMode").and_then(|v| v.as_str()).unwrap_or("");
    match mode {
        "direct" => Ok(ResolvedClientIp { ip: peer_s, source: "direct" }),
        "global" => resolve_global(config, headers, peer_ip, host),
        _ => {
            // "custom" or empty (legacy custom mode).
            let forwarded = sub.get("ForwardedByClientIP").and_then(|v| v.as_bool()).unwrap_or(false);
            if !forwarded {
                return Ok(ResolvedClientIp { ip: peer_s, source: "direct" });
            }
            let trusted = trusted_cidrs_from_sub(sub);
            if !cidrs_contains(&trusted, peer_ip) {
                return Ok(ResolvedClientIp { ip: peer_s, source: "direct-untrusted-peer" });
            }
            let names = header_names_from_sub(sub);
            if let Some(ip) = first_ip_from_headers(headers, &names) {
                return Ok(ResolvedClientIp { ip: ip.to_string(), source: "header" });
            }
            Ok(ResolvedClientIp { ip: peer_s, source: "direct" })
        }
    }
}

fn trusted_cidrs_from_sub(sub: &Value) -> Vec<ipnet::IpNet> {
    match sub.get("TrustedCIDRsStrList") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str())
            .filter_map(|s| parse_cidr_or_ip(s))
            .collect(),
        Some(Value::String(s)) => s
            .lines()
            .map(|x| x.trim())
            .filter(|x| !x.is_empty())
            .filter_map(parse_cidr_or_ip)
            .collect(),
        _ => vec![],
    }
}

fn parse_cidr_or_ip(s: &str) -> Option<ipnet::IpNet> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(net) = s.parse::<ipnet::IpNet>() {
        return Some(net);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ipnet::IpNet::from(ip));
    }
    None
}

fn cidrs_contains(cidrs: &[ipnet::IpNet], ip: IpAddr) -> bool {
    if cidrs.is_empty() {
        return false;
    }
    cidrs.iter().any(|n| n.contains(&ip))
}

fn header_names_from_sub(sub: &Value) -> Vec<String> {
    match sub.get("RemoteIPHeaders") {
        Some(Value::Array(arr)) => {
            let v: Vec<String> = arr
                .iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if v.is_empty() {
                DEFAULT_HEADERS.iter().map(|s| s.to_string()).collect()
            } else {
                v
            }
        }
        Some(Value::String(s)) => {
            let v: Vec<String> = s
                .lines()
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect();
            if v.is_empty() {
                DEFAULT_HEADERS.iter().map(|s| s.to_string()).collect()
            } else {
                v
            }
        }
        _ => DEFAULT_HEADERS.iter().map(|s| s.to_string()).collect(),
    }
}

fn first_ip_from_header(headers: &HeaderMap, name: &str) -> Option<IpAddr> {
    for val in headers.get_all(name).iter() {
        let Ok(s) = val.to_str() else { continue };
        for token in s.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            let token = token.trim_matches('"');
            let token = token.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(token);
            if let Ok(ip) = token.parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    None
}

fn first_ip_from_headers(headers: &HeaderMap, names: &[String]) -> Option<IpAddr> {
    for name in names {
        if let Some(ip) = first_ip_from_header(headers, name) {
            return Some(ip);
        }
    }
    None
}

// -------------------- global client identity evaluation --------------------

#[derive(Clone, Debug)]
struct IdentityOutcome {
    client_ip: Option<IpAddr>,
    mode: String,
    header: String,
    verified: bool,
    default: bool,
    rule_ids: Vec<String>,
    reason: String,
    invalid: bool,
    applicable: bool,
    reject: Option<ClientIpReject>,
}

impl IdentityOutcome {
    fn to_identity(&self, direct: IpAddr, proxy: IpAddr) -> Value {
        json!({
            "directIP": direct.to_string(),
            "proxyIP": proxy.to_string(),
            "clientIP": self.client_ip.map(|i| i.to_string()).unwrap_or_default(),
            "default": self.default,
            "ruleIDs": self.rule_ids,
            "header": self.header,
            "mode": self.mode,
            "reason": self.reason,
            "verified": self.verified,
            "invalid": self.invalid,
            "applicable": self.applicable,
            "ipInfo": {}
        })
    }
}

fn token_valid(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn is_public_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_broadcast()
                || v.is_unspecified()
                || v.is_multicast())
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            let unique_local = (s[0] & 0xfe00) == 0xfc00;
            let link_local = (s[0] & 0xffc0) == 0xfe80;
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || unique_local
                || link_local)
        }
    }
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(arr)) => {
            let mut out: Vec<String> = Vec::new();
            for item in arr {
                if let Some(s) = item.as_str() {
                    let s = s.trim();
                    if !s.is_empty() && !out.iter().any(|x| x == s) {
                        out.push(s.to_string());
                    }
                }
            }
            out
        }
        Some(Value::String(s)) => {
            let mut out: Vec<String> = Vec::new();
            for line in s.lines() {
                let line = line.trim();
                if !line.is_empty() && !out.iter().any(|x| x == line) {
                    out.push(line.to_string());
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

fn cidr_list(v: Option<&Value>) -> Vec<ipnet::IpNet> {
    str_list(v).into_iter().filter_map(|s| parse_cidr_or_ip(&s)).collect()
}

pub fn normalize_identity_config(raw: &Value) -> Value {
    let root = raw.get("config").filter(|v| v.is_object()).unwrap_or(raw);
    let default_raw = root.get("defaultRule").or_else(|| root.get("default")).cloned().unwrap_or(Value::Null);
    let default_rule = normalize_default_rule(&default_raw);
    let rules = root
        .get("rules")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().map(normalize_identity_rule).collect::<Vec<_>>())
        .unwrap_or_default();
    json!({"version": 1, "defaultRule": default_rule, "rules": rules})
}

fn normalize_default_rule(raw: &Value) -> Value {
    let ip_mode = match raw.get("ipMode").and_then(|v| v.as_str()) {
        Some("direct") => "direct",
        Some("secret") => "secret",
        _ => "proxy",
    };
    let headers = str_list(raw.get("clientIPHeaders"));
    let headers = if ip_mode == "direct" {
        Vec::new()
    } else if !headers.is_empty() {
        headers
    } else {
        vec![if ip_mode == "proxy" { "X-Forwarded-For".to_string() } else { "X-Real-IP".to_string() }]
    };
    let trusted = if ip_mode == "proxy" { str_list(raw.get("trustedProxyCIDRs")) } else { Vec::new() };
    json!({
        "version": 1,
        "action": if raw.get("action").and_then(|v| v.as_str()) == Some("reject") { "reject" } else { "allow" },
        "ipMode": ip_mode,
        "trustedProxyCIDRs": trusted,
        "clientIPHeaders": headers,
        "authHeader": if ip_mode == "secret" { raw.get("authHeader").and_then(|v| v.as_str()).unwrap_or("X-Lucky-Client-Secret").to_string() } else { String::new() },
        "secret": if ip_mode == "secret" { raw.get("secret").and_then(|v| v.as_str()).unwrap_or("").to_string() } else { String::new() },
        "secretConfigured": ip_mode == "secret" && raw.get("secretConfigured").and_then(|v| v.as_bool()).unwrap_or(false),
        "trustedProxyCIDRsStrList": trusted,
    })
}

fn normalize_identity_rule(raw: &Value) -> Value {
    let auth_mode = if raw.get("authMode").and_then(|v| v.as_str()) == Some("header") { "header" } else { "secret" };
    json!({
        "id": raw.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        "name": raw.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        "enabled": raw.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
        "hosts": str_list(raw.get("hosts")),
        "peerCIDRs": str_list(raw.get("peerCIDRs")),
        "peerKeywords": str_list(raw.get("peerKeywords")),
        "trustedRelayCIDRs": str_list(raw.get("trustedRelayCIDRs")),
        "clientIPHeaders": str_list(raw.get("clientIPHeaders")),
        "authMode": auth_mode,
        "onFailure": if raw.get("onFailure").and_then(|v| v.as_str()) == Some("reject") { "reject" } else { "continue" },
        "authHeader": if auth_mode == "header" { String::new() } else { raw.get("authHeader").and_then(|v| v.as_str()).unwrap_or("X-Lucky-Client-Secret").to_string() },
        "secret": if auth_mode == "header" { String::new() } else { raw.get("secret").and_then(|v| v.as_str()).unwrap_or("").to_string() },
        "secretConfigured": auth_mode != "header" && raw.get("secretConfigured").and_then(|v| v.as_bool()).unwrap_or(false),
    })
}

/// True when the global client identity configuration resolves every request to the
/// direct peer IP (no configured rules, default rule direct/allow). Used to keep the
/// simple HTTP fast path available for the default global mode.
pub fn global_identity_is_direct(raw: &Value) -> bool {
    let norm = normalize_identity_config(raw);
    let default_direct = norm
        .pointer("/defaultRule/ipMode")
        .and_then(|v| v.as_str())
        .map(|m| m == "direct")
        .unwrap_or(false);
    let default_allow = norm
        .pointer("/defaultRule/action")
        .and_then(|v| v.as_str())
        .map(|a| a != "reject")
        .unwrap_or(true);
    let no_rules = norm
        .get("rules")
        .and_then(|v| v.as_array())
        .map(|a| a.is_empty())
        .unwrap_or(true);
    default_direct && default_allow && no_rules
}

pub fn validate_identity_config(config: &Value) -> Result<(), String> {
    let c = normalize_identity_config(config);
    let default_rule = c.get("defaultRule").cloned().unwrap_or(Value::Null);
    let rules = c.get("rules").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if rules.len() > 32 {
        return Err("ClientIdentityRuleLimit".into());
    }
    if let Some(err) = validate_default_rule(&default_rule) {
        return Err(err.into());
    }
    let mut auth_headers: Vec<String> = Vec::new();
    if default_rule.get("ipMode").and_then(|v| v.as_str()) == Some("secret") {
        if let Some(h) = default_rule.get("authHeader").and_then(|v| v.as_str()) {
            auth_headers.push(h.to_lowercase());
        }
    }
    for r in &rules {
        if r.get("authMode").and_then(|v| v.as_str()) == Some("secret") {
            if let Some(h) = r.get("authHeader").and_then(|v| v.as_str()) {
                auth_headers.push(h.to_lowercase());
            }
        }
    }
    let mut all_ip_headers: Vec<String> = Vec::new();
    for h in default_rule.get("clientIPHeaders").and_then(|v| v.as_array()).into_iter().flatten() {
        if let Some(s) = h.as_str() {
            all_ip_headers.push(s.to_lowercase());
        }
    }
    for r in &rules {
        for h in r.get("clientIPHeaders").and_then(|v| v.as_array()).into_iter().flatten() {
            if let Some(s) = h.as_str() {
                all_ip_headers.push(s.to_lowercase());
            }
        }
    }
    if all_ip_headers.iter().any(|h| auth_headers.iter().any(|a| a == h)) {
        return Err("ClientIdentityAuthHeaderInvalid".into());
    }
    let mut seen_ids = std::collections::HashSet::new();
    for r in &rules {
        let id = r.get("id").and_then(|v| v.as_str()).unwrap_or("");
        if id.is_empty() || !seen_ids.insert(id.to_string()) {
            return Err("ClientIdentityIDInvalid".into());
        }
        if let Some(err) = validate_identity_rule(r) {
            return Err(err.into());
        }
    }
    Ok(())
}

fn validate_default_rule(r: &Value) -> Option<&'static str> {
    let ip_mode = r.get("ipMode").and_then(|v| v.as_str()).unwrap_or("proxy");
    if ip_mode == "direct" {
        return None;
    }
    let headers = str_list(r.get("clientIPHeaders"));
    if headers.is_empty() || headers.iter().any(|h| !token_valid(h)) {
        return Some("ClientIdentityHeadersInvalid");
    }
    let has_xff = headers.iter().any(|h| h.eq_ignore_ascii_case("x-forwarded-for"));
    let has_forwarded = headers.iter().any(|h| h.eq_ignore_ascii_case("forwarded"));
    if has_xff {
        if ip_mode != "proxy" || headers.len() != 1 {
            return Some("ClientIdentityDefaultChainOnly");
        }
    } else if has_forwarded {
        return Some("ClientIdentityChainHeaderInvalid");
    }
    if ip_mode == "secret" {
        let auth_header = r.get("authHeader").and_then(|v| v.as_str()).unwrap_or("");
        if !token_valid(auth_header) || headers.iter().any(|h| h.eq_ignore_ascii_case(auth_header)) {
            return Some("ClientIdentityAuthHeaderInvalid");
        }
        let enabled = r.get("action").and_then(|v| v.as_str()).unwrap_or("allow") == "allow";
        let secret = r.get("secret").and_then(|v| v.as_str()).unwrap_or("");
        let secret_configured = r.get("secretConfigured").and_then(|v| v.as_bool()).unwrap_or(false);
        if enabled && secret.is_empty() && !secret_configured {
            return Some("ClientIdentitySecretRequired");
        }
        if !secret.is_empty() {
            if enabled && (secret.len() < 32 || secret.len() > 512 || !secret.bytes().all(|b| (0x21..=0x7e).contains(&b))) {
                return Some("ClientIdentitySecretInvalid");
            }
        }
    }
    None
}

fn validate_identity_rule(r: &Value) -> Option<&'static str> {
    let name = r.get("name").and_then(|v| v.as_str()).unwrap_or("");
    if name.trim().is_empty() {
        return Some("ClientIdentityNameRequired");
    }
    let headers = str_list(r.get("clientIPHeaders"));
    let enabled = r.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
    if (enabled && headers.is_empty()) || headers.iter().any(|h| !token_valid(h)) {
        return Some("ClientIdentityHeadersInvalid");
    }
    if headers.iter().any(|h| h.eq_ignore_ascii_case("x-forwarded-for") || h.eq_ignore_ascii_case("forwarded")) {
        return Some("ClientIdentityChainHeaderInvalid");
    }
    if r.get("authMode").and_then(|v| v.as_str()).unwrap_or("secret") == "secret" {
        let auth_header = r.get("authHeader").and_then(|v| v.as_str()).unwrap_or("");
        if !token_valid(auth_header) || headers.iter().any(|h| h.eq_ignore_ascii_case(auth_header)) {
            return Some("ClientIdentityAuthHeaderInvalid");
        }
        let secret = r.get("secret").and_then(|v| v.as_str()).unwrap_or("");
        let secret_configured = r.get("secretConfigured").and_then(|v| v.as_bool()).unwrap_or(false);
        if enabled && secret.is_empty() && !secret_configured {
            return Some("ClientIdentitySecretRequired");
        }
        if !secret.is_empty() {
            if (enabled && (secret.len() < 32 || secret.len() > 512))
                || !secret.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                return Some("ClientIdentitySecretInvalid");
            }
        }
    }
    None
}

fn strip_host_port_str(host: &str) -> String {
    let h = host.trim();
    if h.starts_with('[') {
        return h.split(']').next().unwrap_or(h).trim_start_matches('[').to_ascii_lowercase();
    }
    h.split(':').next().unwrap_or(h).trim_end_matches('.').to_ascii_lowercase()
}

fn host_matches_pattern(pattern: &str, host_lower: &str) -> bool {
    let p = strip_host_port_str(pattern);
    if p.is_empty() || p == "*" {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        return host_lower == suffix || host_lower.ends_with(&format!(".{suffix}"));
    }
    if let Some(suffix) = p.strip_prefix('*') {
        return host_lower.ends_with(suffix);
    }
    host_lower == p
}

fn parse_xff_chain(headers: &HeaderMap) -> Result<Vec<IpAddr>, &'static str> {
    let mut tokens: Vec<IpAddr> = Vec::new();
    for val in headers.get_all("x-forwarded-for").iter() {
        let Ok(s) = val.to_str() else { return Err("invalid_proxy_chain") };
        for part in s.split(',') {
            let p = part.trim().trim_matches('"');
            if p.is_empty() {
                return Err("invalid_proxy_chain");
            }
            let p = p.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(p);
            let ip = p.parse::<IpAddr>().map_err(|_| "invalid_proxy_chain")?;
            if tokens.len() >= 32 {
                return Err("proxy_chain_too_large");
            }
            tokens.push(ip);
        }
    }
    if tokens.is_empty() {
        return Err("invalid_proxy_chain");
    }
    Ok(tokens)
}

/// Parse a header expected to hold a single IP address (private IPs allowed only for default rule).
fn parse_single_ip_headers(
    headers: &HeaderMap,
    names: &[String],
    require_public: bool,
) -> Result<(IpAddr, String), &'static str> {
    let mut found: Option<(IpAddr, String)> = None;
    for name in names {
        let mut values = headers.get_all(name).iter();
        let Some(first) = values.next() else { continue };
        let mut header_ip: Option<IpAddr> = None;
        for val in std::iter::once(first).chain(values) {
            let Ok(s) = val.to_str() else { return Err("invalid_client_header") };
            let t = s.trim();
            if t.is_empty() || t.contains(',') {
                return Err("invalid_client_header");
            }
            let t = t.trim_matches('"');
            let t = t.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(t);
            let ip = t.parse::<IpAddr>().map_err(|_| "invalid_client_header")?;
            if require_public && !is_public_unicast(ip) {
                return Err("invalid_client_header");
            }
            if let Some(prev) = header_ip {
                if prev != ip {
                    return Err("conflicting_client_identity");
                }
            }
            header_ip = Some(ip);
        }
        if let Some(ip) = header_ip {
            if let Some((prev, _)) = found {
                if prev != ip {
                    return Err("conflicting_client_identity");
                }
            } else {
                found = Some((ip, name.clone()));
            }
        }
    }
    found.ok_or("missing_client_header")
}

fn effective_rule_peer(
    direct: IpAddr,
    headers: &HeaderMap,
    relay_cidrs: &[ipnet::IpNet],
) -> Result<IpAddr, &'static str> {
    if relay_cidrs.is_empty() || !cidrs_contains(relay_cidrs, direct) {
        return Ok(direct);
    }
    let chain = parse_xff_chain(headers)?;
    for ip in chain.iter().rev() {
        if !cidrs_contains(relay_cidrs, *ip) {
            return Ok(*ip);
        }
    }
    Err("missing_proxy_origin")
}

fn default_rule_extra_trusted(config: &Value) -> Vec<ipnet::IpNet> {
    let mut out = Vec::new();
    for key in [
        "globalTrustedProxyCIDRs",
        "clientIdentityGlobalTrustedProxyCIDRs",
        "proxyProtocolTrustedProxyCIDRs",
    ] {
        if let Some(v) = config.get(key) {
            out.extend(cidr_list(Some(v)));
        }
    }
    out
}

fn evaluate_identity(
    config: &Value,
    global_trusted: &[String],
    peer: IpAddr,
    host: &str,
    headers: &HeaderMap,
) -> (IdentityOutcome, Vec<Value>) {
    let cfg = normalize_identity_config(config);
    let host_lower = strip_host_port_str(host);
    let rules = cfg.get("rules").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut evaluations: Vec<Value> = Vec::new();
    let mut rule_states: Vec<&'static str> = Vec::new();
    let mut matched: Option<IdentityOutcome> = None;
    let mut last_reason = "source_unmatched";

    for (idx, rule) in rules.iter().enumerate() {
        let id = rule.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if !rule.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
            evaluations.push(json!({"ruleID": id, "state": "disabled"}));
            rule_states.push("disabled");
            continue;
        }
        let hosts = str_list(rule.get("hosts"));
        if !hosts.is_empty() && !hosts.iter().any(|p| host_matches_pattern(p, &host_lower)) {
            evaluations.push(json!({"ruleID": id, "state": "not_matched"}));
            rule_states.push("not_matched");
            last_reason = "host_unmatched";
            continue;
        }
        let relay_cidrs = cidr_list(rule.get("trustedRelayCIDRs"));
        let rule_peer = match effective_rule_peer(peer, headers, &relay_cidrs) {
            Ok(ip) => ip,
            Err(reason) => {
                evaluations.push(json!({"ruleID": id, "state": "not_matched"}));
                rule_states.push("not_matched");
                last_reason = reason;
                continue;
            }
        };
        let peer_cidrs = cidr_list(rule.get("peerCIDRs"));
        if !peer_cidrs.is_empty() && !cidrs_contains(&peer_cidrs, rule_peer) {
            evaluations.push(json!({"ruleID": id, "state": "not_matched"}));
            rule_states.push("not_matched");
            last_reason = "source_unmatched";
            continue;
        }
        let keywords = str_list(rule.get("peerKeywords"));
        if !keywords.is_empty() {
            let peer_s = rule_peer.to_string();
            if !keywords.iter().any(|k| peer_s.contains(k) || peer_s == *k) {
                evaluations.push(json!({"ruleID": id, "state": "not_matched"}));
                rule_states.push("not_matched");
                last_reason = "source_unmatched";
                continue;
            }
        }
        // Source conditions matched. Validate auth and IP header.
        let auth_mode = rule.get("authMode").and_then(|v| v.as_str()).unwrap_or("secret");
        let mut fail_reason: Option<&'static str> = None;
        if auth_mode == "secret" {
            let auth_header = rule.get("authHeader").and_then(|v| v.as_str()).unwrap_or("");
            let secret = rule.get("secret").and_then(|v| v.as_str()).unwrap_or("");
            let secret_configured = rule.get("secretConfigured").and_then(|v| v.as_bool()).unwrap_or(false);
            let provided = headers.get(auth_header).and_then(|v| v.to_str().ok()).unwrap_or("");
            let ok = if secret.is_empty() {
                secret_configured && false
            } else {
                constant_time_eq(provided, secret)
            };
            if !ok {
                fail_reason = Some("authentication_failed");
            }
        }
        if fail_reason.is_none() {
            let names = str_list(rule.get("clientIPHeaders"));
            match parse_single_ip_headers(headers, &names, true) {
                Ok((ip, header_name)) => {
                    evaluations.push(json!({"ruleID": id, "state": "matched"}));
                    rule_states.push("matched");
                    matched = Some(IdentityOutcome {
                        client_ip: Some(ip),
                        mode: auth_mode.to_string(),
                        header: header_name,
                        verified: true,
                        default: false,
                        rule_ids: vec![id.clone()],
                        reason: String::new(),
                        invalid: false,
                        applicable: true,
                        reject: None,
                    });
                    // mark remaining rules not_evaluated
                    for rem in rules.iter().skip(idx + 1) {
                        let rid = rem.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        evaluations.push(json!({"ruleID": rid, "state": "not_evaluated"}));
                        rule_states.push("not_evaluated");
                    }
                    break;
                }
                Err(reason) => fail_reason = Some(reason),
            }
        }
        if let Some(reason) = fail_reason {
            last_reason = reason;
            let on_failure = rule.get("onFailure").and_then(|v| v.as_str()).unwrap_or("continue");
            if on_failure == "reject" {
                evaluations.push(json!({"ruleID": id, "state": "rejected"}));
                rule_states.push("rejected");
                for rem in rules.iter().skip(idx + 1) {
                    let rid = rem.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    evaluations.push(json!({"ruleID": rid, "state": "not_evaluated"}));
                    rule_states.push("not_evaluated");
                }
                return (
                    IdentityOutcome {
                        client_ip: Some(peer),
                        mode: auth_mode.to_string(),
                        header: String::new(),
                        verified: false,
                        default: false,
                        rule_ids: vec![id.clone()],
                        reason: reason.to_string(),
                        invalid: matches!(reason, "invalid_client_header" | "conflicting_client_identity"),
                        applicable: true,
                        reject: Some(ClientIpReject {
                            reason: reason.to_string(),
                            status: 403,
                        }),
                    },
                    evaluations,
                );
            }
            evaluations.push(json!({"ruleID": id, "state": "not_matched"}));
            rule_states.push("not_matched");
        }
    }

    if let Some(outcome) = matched {
        return (outcome, evaluations);
    }

    // Default rule.
    let default_rule = cfg.get("defaultRule").cloned().unwrap_or(Value::Null);
    let action = default_rule.get("action").and_then(|v| v.as_str()).unwrap_or("allow");
    if action == "reject" {
        return (
            IdentityOutcome {
                client_ip: Some(peer),
                mode: "direct".into(),
                header: String::new(),
                verified: false,
                default: true,
                rule_ids: Vec::new(),
                reason: "default_rejected".into(),
                invalid: false,
                applicable: true,
                reject: Some(ClientIpReject { reason: "default_rejected".into(), status: 403 }),
            },
            evaluations,
        );
    }
    let ip_mode = default_rule.get("ipMode").and_then(|v| v.as_str()).unwrap_or("direct");
    let fallback = |reason: &str, invalid: bool| IdentityOutcome {
        client_ip: Some(peer),
        mode: ip_mode.to_string(),
        header: String::new(),
        verified: false,
        default: true,
        rule_ids: Vec::new(),
        reason: reason.to_string(),
        invalid,
        applicable: true,
        reject: None,
    };
    match ip_mode {
        "direct" => (
            IdentityOutcome {
                client_ip: Some(peer),
                mode: "direct".into(),
                header: String::new(),
                verified: true,
                default: true,
                rule_ids: Vec::new(),
                reason: String::new(),
                invalid: false,
                applicable: true,
                reject: None,
            },
            evaluations,
        ),
        "secret" | "proxy" => {
            let mut trusted = cidr_list(default_rule.get("trustedProxyCIDRs"));
            trusted.extend(default_rule_extra_trusted(config));
            trusted.extend(global_trusted.iter().filter_map(|s| parse_cidr_or_ip(s)));
            if !cidrs_contains(&trusted, peer) {
                return (fallback("untrusted_proxy", false), evaluations);
            }
            if ip_mode == "secret" {
                let auth_header = default_rule.get("authHeader").and_then(|v| v.as_str()).unwrap_or("");
                let secret = default_rule.get("secret").and_then(|v| v.as_str()).unwrap_or("");
                let provided = headers.get(auth_header).and_then(|v| v.to_str().ok()).unwrap_or("");
                if secret.is_empty() || !constant_time_eq(provided, secret) {
                    return (fallback("authentication_failed", false), evaluations);
                }
            }
            let names = str_list(default_rule.get("clientIPHeaders"));
            let is_xff = names.len() == 1 && names[0].eq_ignore_ascii_case("x-forwarded-for");
            if is_xff {
                match parse_xff_chain(headers) {
                    Ok(chain) => {
                        // Walk right-to-left, skipping trusted proxies.
                        let mut origin: Option<IpAddr> = None;
                        for ip in chain.iter().rev() {
                            if !cidrs_contains(&trusted, *ip) {
                                origin = Some(*ip);
                                break;
                            }
                        }
                        let Some(ip) = origin else {
                            return (fallback("missing_proxy_origin", false), evaluations);
                        };
                        (
                            IdentityOutcome {
                                client_ip: Some(ip),
                                mode: ip_mode.to_string(),
                                header: "X-Forwarded-For".into(),
                                verified: true,
                                default: true,
                                rule_ids: Vec::new(),
                                reason: String::new(),
                                invalid: false,
                                applicable: true,
                                reject: None,
                            },
                            evaluations,
                        )
                    }
                    Err(reason) => (fallback(reason, reason == "invalid_proxy_chain"), evaluations),
                }
            } else {
                match parse_single_ip_headers(headers, &names, false) {
                    Ok((ip, header_name)) => (
                        IdentityOutcome {
                            client_ip: Some(ip),
                            mode: ip_mode.to_string(),
                            header: header_name,
                            verified: true,
                            default: true,
                            rule_ids: Vec::new(),
                            reason: String::new(),
                            invalid: false,
                            applicable: true,
                            reject: None,
                        },
                        evaluations,
                    ),
                    Err(reason) => (
                        fallback(
                            reason,
                            matches!(reason, "invalid_client_header" | "conflicting_client_identity"),
                        ),
                        evaluations,
                    ),
                }
            }
        }
        _ => (fallback(last_reason, false), evaluations),
    }
}

fn resolve_global(
    config: &Value,
    headers: &HeaderMap,
    peer_ip: IpAddr,
    host: &str,
) -> Result<ResolvedClientIp, ClientIpReject> {
    let settings = config
        .get("clientIdentity")
        .or_else(|| config.get("clientidentity"));
    let Some(settings) = settings else {
        return Ok(ResolvedClientIp { ip: peer_ip.to_string(), source: "global-direct" });
    };
    let cfg = normalize_identity_config(settings);
    let mut global_trusted: Vec<String> = Vec::new();
    for key in ["globalTrustedProxyCIDRs", "clientIdentityGlobalTrustedProxyCIDRs", "proxyProtocolTrustedProxyCIDRs"] {
        global_trusted.extend(str_list(config.get(key)));
    }
    let (outcome, _) = evaluate_identity(&cfg, &global_trusted, peer_ip, host, headers);
    if let Some(rej) = outcome.reject {
        return Err(rej);
    }
    Ok(ResolvedClientIp {
        ip: outcome.client_ip.unwrap_or(peer_ip).to_string(),
        source: match outcome.mode.as_str() {
            "direct" => "global-direct",
            "secret" => "global-secret",
            _ => "global-rule",
        },
    })
}

pub fn preview_identity(request: &Value) -> Result<Value, String> {
    let config = request.get("config").cloned().unwrap_or_else(|| json!({}));
    let cfg = normalize_identity_config(&config);
    if let Err(e) = validate_identity_config(&cfg) {
        // Preview may still be requested for a draft; only reject structural problems.
        if e == "ClientIdentityRuleLimit" {
            return Err(e);
        }
    }
    let peer_ip: IpAddr = request
        .get("peerIP")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| "invalid_peer".to_string())?;
    let host = request.get("host").and_then(|v| v.as_str()).unwrap_or("");
    let mut headers = HeaderMap::new();
    if let Some(obj) = request.get("headers").and_then(|v| v.as_object()) {
        for (name, val) in obj {
            let s = match val {
                Value::String(s) => s.clone(),
                _ => val.to_string(),
            };
            if let (Ok(hn), Ok(hv)) = (
                axum::http::HeaderName::from_bytes(name.as_bytes()),
                axum::http::HeaderValue::from_str(&s),
            ) {
                headers.insert(hn, hv);
            }
        }
    }
    let global_trusted = str_list(request.get("globalTrustedProxyCIDRs"));
    let (outcome, evaluations) = evaluate_identity(&cfg, &global_trusted, peer_ip, host, &headers);
    Ok(json!({
        "ret": 0,
        "identity": outcome.to_identity(peer_ip, peer_ip),
        "evaluations": evaluations
    }))
}

fn ip_from_forwarded(headers: &HeaderMap) -> Option<IpAddr> {
    for val in headers.get_all("forwarded").iter() {
        let Ok(s) = val.to_str() else { continue };
        for part in s.split(',') {
            for kv in part.split(';') {
                if let Some((k, v)) = kv.trim().split_once('=') {
                    if k.trim().eq_ignore_ascii_case("for") {
                        let v = v.trim().trim_matches('"');
                        let v = v.trim_start_matches('[');
                        let v = v.split(']').next().unwrap_or(v);
                        let v = v.split(':').next().unwrap_or(v);
                        if let Ok(ip) = v.parse::<IpAddr>() {
                            return Some(ip);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Convenience to read host for client identity matching.
pub fn host_for_identity(headers: &HeaderMap, authority: Option<&str>) -> String {
    headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or(authority)
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

#[allow(dead_code)]
pub fn json_str_opt(v: &Value, key: &str) -> String {
    crate::util::json_str(v, key).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                axum::http::HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn default_rule_proxy_chain() {
        let cfg = json!({
            "version": 1,
            "defaultRule": {
                "action": "allow", "ipMode": "proxy",
                "trustedProxyCIDRs": ["10.0.0.0/8", "127.0.0.0/8"],
                "clientIPHeaders": ["X-Forwarded-For"],
                "authHeader": "", "secret": "", "secretConfigured": false
            },
            "rules": []
        });
        let headers = hm(&[("x-forwarded-for", "203.0.113.9, 10.0.0.5")]);
        let (o, _) = evaluate_identity(&cfg, &[], "127.0.0.1".parse().unwrap(), "a.example.com", &headers);
        assert_eq!(o.client_ip.unwrap().to_string(), "203.0.113.9");
        assert!(o.verified);
    }

    #[test]
    fn custom_rule_requires_public_ip() {
        let cfg = json!({
            "version": 1,
            "defaultRule": {"action":"allow","ipMode":"direct","trustedProxyCIDRs":[],"clientIPHeaders":[],"authHeader":"","secret":"","secretConfigured":false},
            "rules": [{
                "id":"r1","name":"test","enabled":true,
                "hosts":[],"peerCIDRs":["127.0.0.0/8"],"peerKeywords":[],"trustedRelayCIDRs":[],
                "clientIPHeaders":["X-Real-IP"],"authMode":"header","onFailure":"reject","authHeader":"","secret":"","secretConfigured":false
            }]
        });
        let ok = hm(&[("x-real-ip", "203.0.113.7")]);
        let (o, _) = evaluate_identity(&cfg, &[], "127.0.0.1".parse().unwrap(), "", &ok);
        assert_eq!(o.client_ip.unwrap().to_string(), "203.0.113.7");
        assert!(!o.default);
        let bad = hm(&[("x-real-ip", "10.0.0.5")]);
        let (o2, _) = evaluate_identity(&cfg, &[], "127.0.0.1".parse().unwrap(), "", &bad);
        assert!(o2.reject.is_some());
        assert_eq!(o2.reason, "invalid_client_header");
    }
}
