pub mod clientip;
pub mod handler;
pub mod http3;
pub mod uring;
pub mod l4;
pub mod portforward;
pub mod stun;
pub mod nginx;
pub mod pool;
pub mod ratelimit;
pub mod tls;

use crate::config::{ConfigManager, RootConfig};
use crate::logs::LogStore;
use crate::metrics::{Counters, Metrics};
use crate::util::{json_str, json_u64, parse_bool};
use arc_swap::ArcSwap;
use axum::http::header::HeaderValue;
use axum::http::HeaderMap;
use bytes::Bytes;
use dashmap::DashMap;
use parking_lot::Mutex;
use serde_json::{json, Value};
use socket2::{Domain, Protocol, Socket, Type};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, watch};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

#[derive(Clone)]
pub struct ProxyCtx {
    pub config: Arc<ConfigManager>,
    pub metrics: Arc<Metrics>,
    pub logs: Arc<LogStore>,
    pub auth: Arc<crate::auth::AuthManager>,
    pub access_logs: Arc<Mutex<VecDeque<Value>>>,
    pub webauth_pending: Arc<DashMap<String, WebAuthPending>>,
    pub backend_errors: Arc<Mutex<HashMap<String, Vec<Value>>>>,
    pub cgi_stats: Arc<DashMap<String, CgiRuntimeStats>>,
    pub response_cache: Arc<ResponseCacheStore>,
    pub http: reqwest::Client,
    pub hyper_http: hyper_util::client::legacy::Client<hyper_util::client::legacy::connect::HttpConnector, axum::body::Body>,
    pub resolver: Arc<tls::DynamicCertResolver>,
    pub ssl: Arc<crate::ssl::SslManager>,
    pub ipfilter: Arc<crate::ipfilter::IpFilterManager>,
    pub events: broadcast::Sender<Value>,
    pub webauth_sessions: Arc<DashMap<String, handler::WebAuthSession>>,
    pub rr: Arc<DashMap<String, u64>>,
    pub rate: Arc<ratelimit::RateLimitRegistry>,
    pub tls_acceptors: Arc<HashMap<u8, TlsAcceptor>>,
    pub host_limits: Arc<DashMap<String, Arc<tokio::sync::Semaphore>>>,
    pub dynamic_ports: Arc<DashMap<String, DynamicPortCache>>,
}

#[derive(Clone, Debug)]
pub struct WebAuthPending {
    pub sub_key: String,
    pub rule_key: String,
    pub session_id: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Default)]
pub struct CgiRuntimeStats {
    pub active: AtomicU64,
    pub last_error: Mutex<String>,
}

#[derive(Clone, Debug)]
pub struct CgiBinding {
    pub key: String,
    pub name: String,
    pub cgi_type: String,
    pub network: String,
    pub address: String,
    pub max_conns: u32,
    pub connect_timeout_secs: u64,
    pub read_timeout_secs: u64,
    pub write_timeout_secs: u64,
    pub forbidden_paths: Vec<String>,
    pub default_doc_root: String,
    pub default_index_names: Vec<String>,
    pub file_extensions: Vec<String>,
    pub doc_root: Option<PathBuf>,
    pub index_names: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ResponseCacheConfig {
    pub directory: String,
    pub capacity_bytes: u64,
    pub min_object_bytes: u64,
    pub max_object_bytes: u64,
    pub ttl_seconds: u64,
    pub include_pattern: String,
    pub extensions: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CachedResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub stored: Instant,
    pub expires: Instant,
}

#[derive(Default)]
pub struct ResponseCacheStore {
    pub entries: Mutex<HashMap<String, CachedResponse>>,
    pub hits: AtomicU64,
    pub misses: AtomicU64,
}

#[derive(Clone, Debug)]
pub struct DynamicPortCache {
    pub scheme: String,
    pub use_target_host: bool,
    pub backend: String,
    pub port: u16,
}

#[derive(Clone, Debug)]
pub struct CompiledDomain {
    kind: DomainKind,
    host: String,
    path: String,
}

#[derive(Clone, Debug)]
enum DomainKind {
    Any,
    Exact,
    WildcardSuffix,
    WildcardEnds,
    DynamicTemplate,
}

impl CompiledDomain {
    fn host_matches(&self, host: &str) -> bool {
        match self.kind {
            DomainKind::Any => true,
            DomainKind::Exact => host == self.host,
            DomainKind::WildcardSuffix => {
                host == self.host
                    || (host.len() > self.host.len()
                        && host.ends_with(&self.host)
                        && host.as_bytes()[host.len() - self.host.len() - 1] == b'.')
            }
            DomainKind::WildcardEnds => host.ends_with(&self.host),
            DomainKind::DynamicTemplate => match_dynamic_host_template(&self.host, host).is_some(),
        }
    }

    fn path_prefix_len(&self, path: &str) -> Option<usize> {
        if self.path.is_empty() || self.path == "/" {
            Some(0)
        } else if path == self.path || path.starts_with(&self.path) {
            Some(self.path.len())
        } else {
            None
        }
    }

    fn compile(raw: &str) -> Option<Self> {
        let entry = raw.trim();
        if entry.is_empty() {
            return None;
        }
        let entry = entry
            .strip_prefix("http://")
            .or_else(|| entry.strip_prefix("https://"))
            .unwrap_or(entry);
        let (hostpart, pathpart) = match entry.find('/') {
            Some(idx) => (&entry[..idx], &entry[idx..]),
            None => (entry, ""),
        };
        let host_lower = hostpart.to_ascii_lowercase();
        let host_lower = strip_host_port(&host_lower);
        let (kind, host) = if host_lower.is_empty() || host_lower == "*" {
            (DomainKind::Any, String::new())
        } else if let Some(suffix) = host_lower.strip_prefix("*.") {
            (DomainKind::WildcardSuffix, suffix.to_string())
        } else if let Some(suffix) = host_lower.strip_prefix('*') {
            (DomainKind::WildcardEnds, suffix.to_string())
        } else if host_lower.matches("{targetport}").count() == 1 && !host_lower.contains('*') {
            (DomainKind::DynamicTemplate, host_lower.to_string())
        } else {
            (DomainKind::Exact, host_lower.to_string())
        };
        Some(Self { kind, host, path: pathpart.to_string() })
    }

    fn match_score(&self, host: &str, path: &str) -> Option<usize> {
        let host_score = match self.kind {
            DomainKind::Any => 1usize,
            DomainKind::Exact => {
                if host == self.host { 1000 } else { return None; }
            }
            DomainKind::WildcardSuffix => {
                let ok = host == self.host
                    || (host.len() > self.host.len()
                        && host.ends_with(&self.host)
                        && host.as_bytes()[host.len() - self.host.len() - 1] == b'.');
                if ok { 500 } else { return None; }
            }
            DomainKind::WildcardEnds => {
                if host.ends_with(&self.host) { 400 } else { return None; }
            }
            DomainKind::DynamicTemplate => {
                if match_dynamic_host_template(&self.host, host).is_some() { 800 } else { return None; }
            }
        };
        let path_score = if self.path.is_empty() || self.path == "/" {
            0
        } else if path == self.path || path.starts_with(&self.path) {
            self.path.len() * 10
        } else {
            return None;
        };
        Some(host_score + path_score)
    }
}

fn match_dynamic_host_template(template_lower: &str, host_lower: &str) -> Option<u16> {
    let (prefix, suffix) = template_lower.split_once("{targetport}")?;
    if !host_lower.starts_with(prefix) || !host_lower.ends_with(suffix) {
        return None;
    }
    if host_lower.len() <= prefix.len() + suffix.len() {
        return None;
    }
    let mid = &host_lower[prefix.len()..host_lower.len() - suffix.len()];
    if mid.is_empty() || !mid.bytes().all(|b| b.is_ascii_digit()) || mid.len() > 5 {
        return None;
    }
    let port: u32 = mid.parse().ok()?;
    if port == 0 || port > 65535 {
        return None;
    }
    Some(port as u16)
}

fn parse_port_ranges(s: &str) -> Vec<(u16, u16)> {
    let mut out = Vec::new();
    for part in s.split([',', '\n', ';']) {
        let p = part.trim();
        if p.is_empty() { continue; }
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(x), Ok(y)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if x >= 1 && y >= x {
                    out.push((x, y));
                }
            }
        } else if let Ok(x) = p.parse::<u16>() {
            if x >= 1 {
                out.push((x, x));
            }
        }
    }
    out
}

#[derive(Clone, Debug)]
pub enum CompiledUaPattern {
    Regex(regex::Regex),
    Literal(String),
}

#[derive(Clone, Debug)]
pub struct CompiledUaFilter {
    pub mode: String,
    pub patterns: Vec<CompiledUaPattern>,
}

impl CompiledUaFilter {
    pub fn block_reason(&self, ua: &str) -> Option<&'static str> {
        let matched = self.patterns.iter().any(|p| match p {
            CompiledUaPattern::Regex(re) => re.is_match(ua),
            CompiledUaPattern::Literal(s) => ua.contains(s.as_str()),
        });
        if self.mode == "blacklist" && matched {
            Some("user agent blocked")
        } else if self.mode == "whitelist" && !matched {
            Some("user agent not allowed")
        } else {
            None
        }
    }
}

#[derive(Clone, Debug)]
pub struct CompiledUpstream {
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub base_path: String,
    pub pool_key: String,
}

impl CompiledUpstream {
    pub fn from_url(u: &url::Url) -> Self {
        let host = u.host_str().unwrap_or("127.0.0.1").to_string();
        let port = u.port_or_known_default().unwrap_or(80);
        let authority = if u.port().is_some() || port != 80 {
            format!("{host}:{port}")
        } else {
            host.clone()
        };
        let base_path = u.path().trim_end_matches('/').to_string();
        let pool_key = format!("{host}:{port}");
        Self { host, port, authority, base_path, pool_key }
    }
}

#[derive(Clone, Debug)]
pub struct SubRule {
    pub raw: Value,
    pub key: String,
    pub rule_key: String,
    pub remark: String,
    pub ws_type: String,
    pub enable: bool,
    pub domains: Vec<String>,
    pub locations: Vec<String>,
    pub basic_auth: bool,
    pub basic_auth_enabled: bool,
    pub basic_user_list: String,
    pub auth_source: String,
    pub security_group_keys: Vec<String>,
    pub mount_list: Value,
    pub custom_output_text: String,
    pub disable_statistics: bool,
    pub counters: Arc<Counters>,
    pub rule_counters: Arc<Counters>,
    pub webauth_enabled: bool,
    pub enable_cors: bool,
    pub cors_origin: String,
    pub cors_methods: String,
    pub text_status: u16,
    pub text_content_type: String,
    pub text_content_type_value: HeaderValue,
    pub text_body: Bytes,
    pub text_resp_get_keep: Bytes,
    pub text_resp_get_close: Bytes,
    pub text_resp_head_keep: Bytes,
    pub text_resp_head_close: Bytes,
    pub file_root: Option<PathBuf>,
    pub file_root_canon: Option<PathBuf>,
    pub file_root_dir: Option<Arc<std::fs::File>>,
    pub file_forbidden: Vec<String>,
    pub file_index_names: Vec<String>,
    pub file_hide_patterns: Vec<String>,
    pub file_show_dir: bool,
    pub ua_filter: Option<CompiledUaFilter>,
    pub upstreams: Vec<Result<url::Url, String>>,
    pub proxy_targets: Vec<Result<CompiledUpstream, String>>,
    pub proxy_use_target_host: bool,
    pub proxy_disable_keepalives: bool,
    pub proxy_add_remote_ip_header: Option<String>,
    pub proxy_add_proto_header: Option<String>,
    pub nginx: Arc<nginx::CompiledNginx>,
    pub nginx_errors: Vec<String>,
    pub easy_lucky: bool,
    pub custom_robot_txt: bool,
    pub robot_txt: String,
    pub backend_pool: Option<Arc<pool::BackendPool>>,
    pub disable_http3: bool,
    pub max_continuous_404: u32,
    pub max_coraza_interceptions: u32,
    pub insecure_skip_verify: bool,
    pub backend_http2: bool,
    pub backend_sni_mode: String,
    pub backend_sni_name: String,
    pub http_client_timeout_secs: u64,
    pub outbound_proxy: Option<String>,
    pub outbound_proxy_error: Option<String>,
    pub proxy_client: Option<reqwest::Client>,
    pub proxy_client_error: Option<String>,
    pub max_conns_per_host: usize,
    pub auto_proxy_location: bool,
    pub auto_proxy_location_without_same_host: bool,
    pub grpc_secure_connection: bool,
    pub disable_long_connection: bool,
    pub backend_request_headers: Vec<(String, String, bool)>,
    pub client_ip_mode: String,
    pub forwarded_by_client_ip: bool,
    pub remote_ip_headers: Vec<String>,
    pub trusted_cidrs: Vec<ipnet::IpNet>,
    pub frontend_path: String,
    pub advanced_tokio: bool,
    pub dynamic_backend_ip: String,
    pub dynamic_allowed_ports: Vec<(u16, u16)>,
    pub cgi: Option<CgiBinding>,
    pub response_cache: Option<ResponseCacheConfig>,
    match_domains: Vec<CompiledDomain>,
}

pub(crate) fn build_cached_text_response(
    status: u16,
    content_type: &str,
    cors: Option<(&str, &str)>,
    body: &[u8],
    head_only: bool,
    keep_alive: bool,
) -> Bytes {
    let mut out = Vec::with_capacity(192 + if head_only { 0 } else { body.len() });
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", status, uring::reason(status)).as_bytes());
    out.extend_from_slice(b"Content-Type: ");
    out.extend_from_slice(content_type.as_bytes());
    out.extend_from_slice(b"\r\nContent-Length: ");
    out.extend_from_slice(body.len().to_string().as_bytes());
    out.extend_from_slice(b"\r\n");
    if let Some((origin, methods)) = cors {
        out.extend_from_slice(b"Access-Control-Allow-Origin: ");
        out.extend_from_slice(origin.as_bytes());
        out.extend_from_slice(b"\r\nAccess-Control-Allow-Methods: ");
        out.extend_from_slice(methods.as_bytes());
        out.extend_from_slice(b"\r\nAccess-Control-Allow-Headers: *\r\n");
    }
    out.extend_from_slice(if keep_alive { b"Connection: keep-alive\r\n" } else { b"Connection: close\r\n" });
    out.extend_from_slice(b"\r\n");
    if !head_only {
        out.extend_from_slice(body);
    }
    Bytes::from(out)
}

fn parse_u32(v: Option<&Value>) -> Option<u32> {
    v.and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse::<u64>().ok()))).map(|n| n as u32)
}

fn parse_u64_val(v: Option<&Value>) -> u64 {
    v.and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse::<u64>().ok()))).unwrap_or(0)
}

fn split_lines(s: &str) -> Vec<String> {
    s.lines().map(|x| x.trim()).filter(|x| !x.is_empty()).map(|x| x.to_string()).collect()
}

impl SubRule {
    pub fn from_value(rule_key: &str, v: &Value) -> Self {
        let key = v
            .get("Key")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| rule_key.to_string());
        let domains = split_list(v.get("Domains"));
        let locations = split_list(v.get("Locations"));
        let ws_type = v
            .get("WebServiceType")
            .and_then(|x| x.as_str())
            .unwrap_or("reverseproxy")
            .to_string();
        let remark = v.get("Remark").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let basic_auth = v.get("EnableBasicAuth").and_then(|x| x.as_bool()).unwrap_or(false);
        let basic_user_list = v
            .get("BasicAuthUserList")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .unwrap_or_default();
        let security_group_keys = v
            .get("SecurityGroupKeys")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        let custom_output_text = v
            .get("CustomOutputText")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .unwrap_or_default();
        let other = v.get("OtherParams");
        let other_get = |k: &str| other.and_then(|o| o.get(k));
        let text_status = other_get("CustomOutputStatusCode")
            .or_else(|| v.get("CustomOutputStatusCode"))
            .map(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok())).unwrap_or(200))
            .unwrap_or(200) as u16;
        let ct = other_get("CustomOutputContentType")
            .or_else(|| v.get("CustomOutputContentType"))
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let text_content_type = if ct.is_empty() { "text/plain; charset=utf-8".to_string() } else { ct.to_string() };
        let text_content_type_value = HeaderValue::from_str(&text_content_type).unwrap_or_else(|_| HeaderValue::from_static("text/plain; charset=utf-8"));
        let text_body = Bytes::copy_from_slice(custom_output_text.as_bytes());
        let webauth_enabled = parse_bool(other_get("WebAuth"), false)
            || v.get("WebAuth").and_then(|x| x.as_bool()).unwrap_or(false);
        let enable_cors = parse_bool(other_get("EnableCrossDomain"), false)
            || v.get("EnableCrossDomain").and_then(|x| x.as_bool()).unwrap_or(false);
        let origin = other_get("CustomCrossDomain").and_then(|x| x.as_str()).or_else(|| v.get("CustomCrossDomain").and_then(|x| x.as_str())).unwrap_or("");
        let cors_origin = if origin.is_empty() { "*".to_string() } else { origin.to_string() };
        let methods = v.get("CustomCrossMethods").and_then(|x| x.as_str()).unwrap_or("");
        let cors_methods = if methods.is_empty() { "GET, POST, PUT, DELETE, OPTIONS".to_string() } else { methods.to_string() };
        let forbidden_str = other_get("FileServerForbiddenPaths")
            .and_then(|x| x.as_str())
            .or_else(|| v.get("FileServerForbiddenPaths").and_then(|x| x.as_str()))
            .unwrap_or("");
        let file_forbidden = split_lines(forbidden_str);
        let index_str = other_get("FileServerIndexNames")
            .and_then(|x| x.as_str())
            .or_else(|| v.get("FileServerIndexNames").and_then(|x| x.as_str()))
            .unwrap_or("index.html\nindex.htm\n");
        let file_index_names = split_lines(index_str);
        let show_dir = other_get("FileServerShowDir")
            .map(|x| parse_bool(Some(x), true))
            .or_else(|| v.get("FileServerShowDir").and_then(|x| x.as_bool()))
            .unwrap_or(true);
        let hide_str = other_get("FileServerHideFiles")
            .and_then(|x| x.as_str())
            .or_else(|| v.get("FileServerHideFiles").and_then(|x| x.as_str()))
            .unwrap_or("");
        let file_hide_patterns = split_lines(hide_str);
        let match_domains: Vec<CompiledDomain> = domains.iter().filter_map(|d| CompiledDomain::compile(d)).collect();
        let is_proxy_type = matches!(
            ws_type.as_str(),
            "reverseproxy" | "dynamicTargetPortProxy" | "LuckyPanel" | "LuckyPanelNode" | "LightPanel"
        );
        let upstreams: Vec<Result<url::Url, String>> = if is_proxy_type {
            locations.iter().map(|l| parse_location_target(l).map_err(|e| format!("{e:#}"))).collect()
        } else {
            Vec::new()
        };
        let proxy_targets = if is_proxy_type {
            upstreams.iter().map(|u| u.as_ref().map(CompiledUpstream::from_url).map_err(|e| e.clone())).collect()
        } else {
            Vec::new()
        };
        Self {
            enable: v.get("Enable").and_then(|x| x.as_bool()).unwrap_or(true),
            ws_type,
            basic_auth,
            basic_auth_enabled: basic_auth && !basic_user_list.trim().is_empty(),
            auth_source: v.get("AuthSource").and_then(|x| x.as_str()).unwrap_or("local").to_string(),
            mount_list: v.get("FileServerMountList").cloned().unwrap_or_else(|| json!([])),
            custom_output_text,
            disable_statistics: v.get("DisableStatistics").and_then(|x| x.as_bool()).unwrap_or(false),
            raw: v.clone(),
            key,
            rule_key: rule_key.to_string(),
            remark,
            domains,
            locations,
            basic_user_list,
            security_group_keys,
            counters: Arc::new(Counters::default()),
            rule_counters: Arc::new(Counters::default()),
            webauth_enabled,
            enable_cors,
            cors_origin,
            cors_methods,
            text_status,
            text_content_type,
            text_content_type_value,
            text_body,
            text_resp_get_keep: Bytes::new(),
            text_resp_get_close: Bytes::new(),
            text_resp_head_keep: Bytes::new(),
            text_resp_head_close: Bytes::new(),
            file_root: None,
            file_root_canon: None,
            file_root_dir: None,
            file_forbidden,
            file_index_names,
            file_hide_patterns,
            file_show_dir: show_dir,
            ua_filter: None,
            upstreams,
            proxy_targets,
            proxy_use_target_host: false,
            proxy_disable_keepalives: false,
            proxy_add_remote_ip_header: None,
            proxy_add_proto_header: None,
            nginx: Arc::new(nginx::CompiledNginx::default()),
            nginx_errors: Vec::new(),
            easy_lucky: v.get("EasyLucky").and_then(|x| x.as_bool()).unwrap_or(true),
            custom_robot_txt: v.get("CustomRobotTxt").and_then(|x| x.as_bool()).unwrap_or(false),
            robot_txt: v.get("RobotTxt").and_then(|x| x.as_str()).unwrap_or("User-agent:  *\nDisallow:  /").to_string(),
            backend_pool: None,
            disable_http3: v.get("DisableHTTP3").and_then(|x| x.as_bool()).unwrap_or(false),
            max_continuous_404: parse_u32(v.get("MaxContinuous404Count")).unwrap_or(0),
            max_coraza_interceptions: parse_u32(v.get("MaxCorazaInterceptionCount")).unwrap_or(0),
            insecure_skip_verify: v.get("LocationInsecureSkipVerify").and_then(|x| x.as_bool()).unwrap_or(true),
            backend_http2: other_get("BackendHTTP2").or_else(|| v.get("BackendHTTP2")).and_then(|x| x.as_bool()).unwrap_or(false),
            backend_sni_mode: other_get("BackendSNIMode").or_else(|| v.get("BackendSNIMode")).and_then(|x| x.as_str()).unwrap_or("default").to_string(),
            backend_sni_name: other_get("BackendSNIName").or_else(|| v.get("BackendSNIName")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            http_client_timeout_secs: v.get("HttpClientTimeout").and_then(|x| x.as_u64()).unwrap_or(0),
            outbound_proxy: None,
            outbound_proxy_error: None,
            proxy_client: None,
            proxy_client_error: None,
            max_conns_per_host: v.get("MaxConnsPerHost").and_then(|x| x.as_u64()).unwrap_or(128).clamp(1, 4096) as usize,
            auto_proxy_location: v.get("AutoProxyLocation").and_then(|x| x.as_bool()).unwrap_or(false),
            auto_proxy_location_without_same_host: v.get("AutoProxyLocationWithoutSameHost").and_then(|x| x.as_bool()).unwrap_or(false),
            grpc_secure_connection: v.get("GRPCSecureConnection").and_then(|x| x.as_bool()).unwrap_or(false),
            disable_long_connection: v.get("DisableLongConnection").and_then(|x| x.as_bool()).unwrap_or(false),
            backend_request_headers: Vec::new(),
            client_ip_mode: v.get("ClientIPMode").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            forwarded_by_client_ip: v.get("ForwardedByClientIP").and_then(|x| x.as_bool()).unwrap_or(true),
            remote_ip_headers: split_list(v.get("RemoteIPHeaders")),
            trusted_cidrs: Vec::new(),
            frontend_path: String::new(),
            advanced_tokio: false,
            dynamic_backend_ip: String::new(),
            dynamic_allowed_ports: Vec::new(),
            cgi: None,
            response_cache: None,
            match_domains,
        }
    }

    pub fn finalize(&mut self, rule_key: &str, cfg: &Value, metrics: &Metrics) {
        self.rule_counters = metrics.rule(rule_key);
        self.counters = metrics.sub(rule_key, &self.key);
        self.file_root = resolve_file_root(cfg, self);
        self.file_root_canon = self.file_root.as_ref().and_then(|r| std::fs::canonicalize(r).ok());
        self.file_root_dir = self
            .file_root_canon
            .as_ref()
            .and_then(|r| std::fs::File::open(r).ok())
            .map(Arc::new);
        self.ua_filter = compile_ua_filter(cfg, self);
        self.proxy_use_target_host = self.raw.get("UseTargetHost").and_then(|v| v.as_bool()).unwrap_or(false)
            || self.other_bool("UseTargetHost", false);
        self.proxy_disable_keepalives = self
            .raw
            .get("DisableKeepAlives")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        self.proxy_add_remote_ip_header = if self.raw.get("AddRemoteIPToHeader").and_then(|v| v.as_bool()).unwrap_or(false) {
            self.raw.get("AddRemoteIPHeaderKey").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(str::to_string)
        } else {
            None
        };
        self.proxy_add_proto_header = if self.raw.get("AddProtoToHeader").and_then(|v| v.as_bool()).unwrap_or(false) {
            self.raw.get("ProtoHeaderKey").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(str::to_string)
        } else {
            None
        };
        // Nginx-style custom configuration.
        let nginx_src = self.raw.get("NginxConf").and_then(|v| v.as_str()).unwrap_or("");
        match nginx::CompiledNginx::compile(nginx_src) {
            Ok(n) => {
                self.nginx = Arc::new(n);
                self.nginx_errors.clear();
            }
            Err(errors) => {
                self.nginx_errors = errors;
                self.nginx = Arc::new(nginx::CompiledNginx::default());
            }
        }
        // Backend pool.
        self.backend_pool = pool::BackendPool::from_subrule(rule_key, &self.key, &self.raw).map(Arc::new);
        // CGI binding (fileServer / OtherParams.CGIInstanceKey).
        self.cgi = compile_cgi_binding(cfg, self);
        // Response cache configuration.
        self.response_cache = compile_response_cache(self);
        // Backend request headers list (accept both top-level and OtherParams).
        let header_ops = self
            .raw
            .get("BackendRequestHeaders")
            .and_then(|v| v.as_array())
            .or_else(|| self.other().and_then(|o| o.get("BackendRequestHeaders")).and_then(|v| v.as_array()));
        self.backend_request_headers = header_ops
            .map(|arr| {
                let mut out = Vec::new();
                for item in arr {
                    let Some(name) = item.get("Name").and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty()) else { continue };
                    let action = item.get("Action").and_then(|v| v.as_str()).unwrap_or("set");
                    let delete = action == "delete";
                    let value = item.get("Value").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    if name.len() <= 256 && value.len() <= 8192 {
                        out.push((name.to_string(), value, delete));
                    }
                }
                out
            })
            .unwrap_or_default();
        // Outbound proxy configuration for upstream requests.
        match compile_outbound_proxy(&self.raw) {
            Ok(p) => {
                self.outbound_proxy = p;
                self.outbound_proxy_error = None;
            }
            Err(e) => {
                self.outbound_proxy = None;
                self.outbound_proxy_error = Some(e);
            }
        }
        // Per-subrule reqwest client (TLS verification, outbound proxy, HTTP/2 hint, reuse).
        if matches!(self.ws_type.as_str(), "reverseproxy" | "dynamicTargetPortProxy" | "LuckyPanel" | "LuckyPanelNode" | "LightPanel" | "SNIRouting") {
            match self.build_proxy_client(None) {
                Ok(c) => {
                    self.proxy_client = Some(c);
                    self.proxy_client_error = None;
                }
                Err(e) => {
                    self.proxy_client = None;
                    self.proxy_client_error = Some(e);
                }
            }
        }
        // Client IP custom settings.
        self.forwarded_by_client_ip = self.raw.get("ForwardedByClientIP").and_then(|v| v.as_bool()).unwrap_or(true);
        self.client_ip_mode = self.raw.get("ClientIPMode").and_then(|v| v.as_str()).unwrap_or("").to_string();
        self.remote_ip_headers = self.raw.get("RemoteIPHeaders").and_then(|v| match v {
            Value::Array(a) => Some(a.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).filter(|s| !s.is_empty()).collect()),
            Value::String(st) => Some(st.lines().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()),
            _ => None,
        }).unwrap_or_else(default_remote_ip_headers);
        self.trusted_cidrs = self.raw.get("TrustedCIDRsStrList").map(|v| match v {
            Value::Array(a) => a.iter().filter_map(|x| x.as_str()).filter_map(parse_cidr_net).collect(),
            Value::String(st) => st.lines().filter_map(|x| parse_cidr_net(x.trim())).collect(),
            _ => Vec::new(),
        }).unwrap_or_else(|| vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]);
        if let Some(d) = self.raw.get("DynamicTargetPortProxy") {
            self.dynamic_backend_ip = d.get("BackendIP").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            self.dynamic_allowed_ports = parse_port_ranges(d.get("AllowedPorts").and_then(|v| v.as_str()).unwrap_or(""));
        }
        // Whether the newer option surface requires the general Tokio path (the monoio fast path
        // handles only the classic simple rule shape).
        let non_default_ip_headers = self.remote_ip_headers != default_remote_ip_headers();
        let cidrs_default = self.trusted_cidrs.len() == 2
            && self.trusted_cidrs[0].to_string() == "0.0.0.0/0"
            && self.trusted_cidrs[1].to_string() == "::/0";
        let identity_settings = cfg.get("clientIdentity").or_else(|| cfg.get("clientidentity"));
        let client_ip_needs_tokio = match self.client_ip_mode.as_str() {
            "direct" => false,
            "global" => match identity_settings {
                None => false,
                Some(settings) => !clientip::global_identity_is_direct(settings),
            },
            "custom" => self.forwarded_by_client_ip && !self.trusted_cidrs.is_empty(),
            _ => {
                // Legacy/empty mode preserves the original fast-path shape: direct peer unless
                // forwarded handling was customized away from the default all-trusted header form.
                self.forwarded_by_client_ip && !(cidrs_default && !non_default_ip_headers)
            }
        };
        self.advanced_tokio = self.ws_type == "dynamicTargetPortProxy"
            || self.ws_type == "fileServer"
            || !self.nginx.is_empty()
            || !self.nginx_errors.is_empty()
            || self.backend_pool.is_some()
            || self.custom_robot_txt
            || self.max_continuous_404 > 0
            || self.max_coraza_interceptions > 0
            || self.outbound_proxy.is_some()
            || self.outbound_proxy_error.is_some()
            || !self.backend_request_headers.is_empty()
            || self.auto_proxy_location
            || self.auto_proxy_location_without_same_host
            || self.grpc_secure_connection
            || self.backend_http2
            || self.disable_long_connection
            || !self.easy_lucky
            || self.backend_sni_mode != "default"
            || self.max_conns_per_host != 128
            || !self.insecure_skip_verify
            || client_ip_needs_tokio
            || self.webauth_enabled
            || self.basic_auth_enabled
            || self.enable_cors
            || self.cgi.is_some()
            || self.response_cache.is_some();
        let cors = if self.enable_cors { Some((self.cors_origin.as_str(), self.cors_methods.as_str())) } else { None };
        self.text_resp_get_keep = build_cached_text_response(self.text_status, &self.text_content_type, cors, &self.text_body, false, true);
        self.text_resp_get_close = build_cached_text_response(self.text_status, &self.text_content_type, cors, &self.text_body, false, false);
        self.text_resp_head_keep = build_cached_text_response(self.text_status, &self.text_content_type, cors, &self.text_body, true, true);
        self.text_resp_head_close = build_cached_text_response(self.text_status, &self.text_content_type, cors, &self.text_body, true, false);
    }

    /// Strip the matched frontend path prefix for Nginx location matching.
    pub fn frontend_path_for(&self, host: &str, path: &str) -> String {
        let host_clean = strip_host_port(host);
        let host_lower = host_clean.to_ascii_lowercase();
        let mut best: Option<usize> = None;
        for d in &self.match_domains {
            if !d.host_matches(&host_lower) {
                continue;
            }
            if let Some(len) = d.path_prefix_len(path) {
                if best.map(|b| len > b).unwrap_or(true) {
                    best = Some(len);
                }
            }
        }
        let Some(len) = best else { return path.to_string() };
        if len == 0 {
            return path.to_string();
        }
        let rest = &path[len..];
        if rest.is_empty() {
            "/".to_string()
        } else if rest.starts_with('/') {
            rest.to_string()
        } else {
            format!("/{rest}")
        }
    }

    pub fn other(&self) -> Option<&Value> {
        self.raw.get("OtherParams")
    }

    pub fn other_str(&self, key: &str) -> &str {
        self.other().and_then(|o| o.get(key)).and_then(|v| v.as_str()).unwrap_or("")
    }

    pub fn other_bool(&self, key: &str, default: bool) -> bool {
        parse_bool(self.other().and_then(|o| o.get(key)), default)
    }

    pub fn other_u64(&self, key: &str, default: u64) -> u64 {
        self.other()
            .and_then(|o| o.get(key))
            .map(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).unwrap_or(default))
            .unwrap_or(default)
    }

    /// Build a reqwest client for this subrule. `resolve` maps an SNI hostname to the
    /// actual backend socket address for custom backend SNI setups.
    pub fn build_proxy_client(&self, resolve: Option<(&str, SocketAddr)>) -> Result<reqwest::Client, String> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(!self.insecure_skip_verify)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .tcp_nodelay(true);
        if !self.backend_http2 {
            builder = builder.http1_only();
        }
        let transport = self.other().and_then(|o| o.get("HTTPTransportTimeouts"));
        let dial_secs = transport
            .and_then(|t| t.get("dialSeconds"))
            .and_then(|v| v.as_u64())
            .filter(|n| *n > 0)
            .unwrap_or(10);
        builder = builder.connect_timeout(Duration::from_secs(dial_secs.clamp(1, 600)));
        let idle_pool = if self.proxy_disable_keepalives || self.disable_long_connection {
            0
        } else {
            self.max_conns_per_host.clamp(1, 4096)
        };
        builder = builder.pool_max_idle_per_host(idle_pool).pool_idle_timeout(Duration::from_secs(90));
        if let Some(proxy_url) = &self.outbound_proxy {
            let proxy = reqwest::Proxy::all(proxy_url).map_err(|e| format!("invalid outbound proxy: {e}"))?;
            builder = builder.proxy(proxy);
        }
        if let Some((name, addr)) = resolve {
            builder = builder.resolve(name, addr);
        }
        builder.build().map_err(|e| format!("http client init failed: {e}"))
    }

    /// Matched frontend path prefix (e.g. `/app`) for Nginx location/redirect handling.
    pub fn frontend_prefix_for(&self, host: &str, path: &str) -> String {
        let host_clean = strip_host_port(host);
        let host_lower = host_clean.to_ascii_lowercase();
        let mut best_len: Option<usize> = None;
        for d in &self.match_domains {
            if !d.host_matches(&host_lower) {
                continue;
            }
            if let Some(len) = d.path_prefix_len(path) {
                if best_len.map(|b| len > b).unwrap_or(true) {
                    best_len = Some(len);
                }
            }
        }
        let Some(len) = best_len else { return String::new() };
        if len == 0 {
            String::new()
        } else if path.len() >= len {
            let prefix = path[..len].trim_end_matches('/').to_string();
            prefix
        } else {
            String::new()
        }
    }

    pub fn timeout_secs(&self) -> u64 {
        let top = self.raw.get("HttpClientTimeout").and_then(|v| v.as_u64()).unwrap_or(0);
        if top > 0 {
            return top;
        }
        self.other()
            .and_then(|o| o.pointer("/HTTPTimeouts/requestStartSeconds"))
            .and_then(|v| v.as_u64())
            .unwrap_or(30)
    }

    pub fn dynamic_target_port_for(&self, host: &str) -> Option<u16> {
        if self.ws_type != "dynamicTargetPortProxy" {
            return None;
        }
        let host_lower = strip_host_port(host).to_ascii_lowercase();
        for d in &self.match_domains {
            if let DomainKind::DynamicTemplate = d.kind {
                if let Some(port) = match_dynamic_host_template(&d.host, &host_lower) {
                    return Some(port);
                }
            }
        }
        None
    }

    pub fn dynamic_port_allowed(&self, port: u16) -> bool {
        self.dynamic_allowed_ports.is_empty() || self.dynamic_allowed_ports.iter().any(|(a, b)| port >= *a && port <= *b)
    }

    /// Returns best match score for a pre-lowercased, port-stripped host and request path.
    pub fn match_score(&self, host_lower: &str, path: &str) -> Option<usize> {
        if !self.enable || self.domains.is_empty() {
            return None;
        }
        let mut best: Option<usize> = None;
        for d in &self.match_domains {
            if let Some(score) = d.match_score(host_lower, path) {
                if best.map(|b| score > b).unwrap_or(true) {
                    best = Some(score);
                }
            }
        }
        best
    }
}

fn default_remote_ip_headers() -> Vec<String> {
    ["CF-Connecting-IP", "ali-real-client-ip", "EO-Connecting-IP", "X-Forwarded-For", "X-Real-IP", "True-Client-IP"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

fn parse_cidr_net(s: &str) -> Option<ipnet::IpNet> {
    if s.is_empty() { return None; }
    if let Ok(n) = s.parse::<ipnet::IpNet>() { return Some(n); }
    if let Ok(ip) = s.parse::<IpAddr>() { return Some(ipnet::IpNet::from(ip)); }
    None
}

fn compile_outbound_proxy(raw: &Value) -> Result<Option<String>, String> {
    let ptype = raw.get("ProxyType").and_then(|v| v.as_str()).unwrap_or("").trim();
    let addr = raw.get("ProxyAddr").and_then(|v| v.as_str()).unwrap_or("").trim();
    if ptype.is_empty() && addr.is_empty() {
        return Ok(None);
    }
    if ptype.is_empty() {
        return Err("proxy address configured without proxy type".into());
    }
    if addr.is_empty() {
        return Err("proxy type configured without proxy address".into());
    }
    let scheme = match ptype.to_ascii_lowercase().as_str() {
        "http" | "https" | "socks5" | "socks5h" | "socks" => ptype.to_ascii_lowercase(),
        other => return Err(format!("unsupported proxy type: {other}")),
    };
    let scheme = if scheme == "socks" { "socks5h".to_string() } else { scheme };
    let with_scheme = if addr.contains("://") { addr.to_string() } else { format!("{scheme}://{addr}") };
    let mut url = url::Url::parse(&with_scheme).map_err(|e| format!("invalid proxy address: {e}"))?;
    let user = raw.get("ProxyUser").and_then(|v| v.as_str()).unwrap_or("");
    let pass = raw.get("ProxyPassword").and_then(|v| v.as_str()).unwrap_or("");
    if !user.is_empty() {
        let _ = url.set_username(user);
        if !pass.is_empty() {
            let _ = url.set_password(Some(pass));
        }
    }
    if url.host_str().unwrap_or("").is_empty() {
        return Err("proxy address has no host".into());
    }
    Ok(Some(url.to_string()))
}

fn parse_u64_flex(v: Option<&Value>, def: u64) -> u64 {
    match v {
        Some(Value::Number(n)) => n.as_u64().or_else(|| n.as_f64().map(|f| f as u64)).unwrap_or(def),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(def),
        _ => def,
    }
}

fn split_cfg_lines(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        Some(Value::String(s)) => s.lines().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        _ => Vec::new(),
    }
}

fn compile_response_cache(sub: &SubRule) -> Option<ResponseCacheConfig> {
    let rc = sub.other().and_then(|o| o.get("ResponseCache")).or_else(|| sub.raw.get("ResponseCache"))?;
    if !rc.get("Enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
        return None;
    }
    let extensions = split_cfg_lines(rc.get("Extensions")).into_iter().map(|e| {
        let e = e.to_ascii_lowercase();
        if e.starts_with('.') { e } else { format!(".{e}") }
    }).collect();
    Some(ResponseCacheConfig {
        directory: rc.get("Directory").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        capacity_bytes: parse_u64_flex(rc.get("CapacityBytes"), 1_073_741_824).max(1024),
        min_object_bytes: parse_u64_flex(rc.get("MinObjectBytes"), 0),
        max_object_bytes: parse_u64_flex(rc.get("MaxObjectBytes"), 67_108_864).max(1),
        ttl_seconds: parse_u64_flex(rc.get("TTLSeconds"), 300),
        include_pattern: rc.get("IncludePattern").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        extensions,
    })
}

fn compile_cgi_binding(cfg: &Value, sub: &SubRule) -> Option<CgiBinding> {
    if !matches!(sub.ws_type.as_str(), "fileServer" | "staticFile" | "fileProxy") {
        return None;
    }
    let key = sub.other().and_then(|o| o.get("CGIInstanceKey")).and_then(|v| v.as_str())
        .or_else(|| sub.raw.get("CGIInstanceKey").and_then(|v| v.as_str()))
        .unwrap_or("").trim().to_string();
    if key.is_empty() {
        return None;
    }
    let items = cfg.pointer("/webservice/cgi").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let inst = items.into_iter().find(|c| c.get("Key").and_then(|v| v.as_str()) == Some(key.as_str()))?;
    let enabled = inst.get("Enable").and_then(|v| v.as_bool()).unwrap_or(false);
    if !enabled {
        return None;
    }
    let cgi_type = inst.get("CGIType").and_then(|v| v.as_str()).unwrap_or("php").to_string();
    let network = inst.get("Network").and_then(|v| v.as_str()).unwrap_or("tcp").to_string();
    let address = inst.get("Address").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let default_doc_root = inst.get("DefaultDocRoot").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let mut default_index_names = split_cfg_lines(inst.get("DefaultIndexNames"));
    if default_index_names.is_empty() {
        default_index_names.push("index.php".to_string());
    }
    let mut file_extensions = split_cfg_lines(inst.get("FileExtensions"));
    if file_extensions.is_empty() {
        file_extensions.push(".php".to_string());
    }
    let file_extensions = file_extensions.into_iter().map(|e| {
        let e = e.to_ascii_lowercase();
        if e.starts_with('.') { e } else { format!(".{e}") }
    }).collect();
    let doc_root_raw = sub.other().and_then(|o| o.get("CGIDocRoot")).and_then(|v| v.as_str())
        .or_else(|| sub.raw.get("CGIDocRoot").and_then(|v| v.as_str()))
        .unwrap_or("").trim().to_string();
    let doc_root = if !doc_root_raw.is_empty() {
        Some(PathBuf::from(doc_root_raw))
    } else if !default_doc_root.is_empty() {
        Some(PathBuf::from(default_doc_root.clone()))
    } else {
        None
    };
    let idx_raw = sub.other().and_then(|o| o.get("CGIIndexNames")).and_then(|v| v.as_str())
        .or_else(|| sub.raw.get("CGIIndexNames").and_then(|v| v.as_str()))
        .unwrap_or("");
    let mut index_names = split_cfg_lines(Some(&Value::String(idx_raw.to_string())));
    if index_names.is_empty() {
        index_names = default_index_names.clone();
    }
    Some(CgiBinding {
        key,
        name: inst.get("Name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        cgi_type,
        network,
        address,
        max_conns: parse_u64_flex(inst.get("MaxConns"), 10) as u32,
        connect_timeout_secs: parse_u64_flex(inst.get("ConnectTimeout"), 5).max(1),
        read_timeout_secs: parse_u64_flex(inst.get("ReadTimeout"), 60).max(1),
        write_timeout_secs: parse_u64_flex(inst.get("WriteTimeout"), 60).max(1),
        forbidden_paths: split_cfg_lines(inst.get("ForbiddenPaths")),
        default_doc_root,
        default_index_names,
        file_extensions,
        doc_root,
        index_names,
    })
}

fn compile_ua_filter(cfg: &Value, sub: &SubRule) -> Option<CompiledUaFilter> {
    let local_mode = sub.raw.get("SafeUserAgentMode").and_then(|v| v.as_str())
        .or_else(|| sub.other().and_then(|o| o.get("SafeUserAgentMode")).and_then(|v| v.as_str()))
        .unwrap_or("");
    let filter = cfg.pointer("/webservice/userAgentFilter");
    let global_mode = filter.and_then(|f| f.get("SafeUserAgentMode")).and_then(|v| v.as_str()).unwrap_or("blacklist");
    let mode = if local_mode.is_empty() || local_mode == "disable" {
        global_mode
    } else {
        local_mode
    };
    if mode.is_empty() || mode == "disable" {
        return None;
    }
    let mut patterns: Vec<String> = Vec::new();
    fn collect_uas(v: Option<&Value>, out: &mut Vec<String>) {
        match v {
            Some(Value::Array(arr)) => {
                for item in arr {
                    if let Some(x) = item.as_str() {
                        let x = x.trim();
                        if !x.is_empty() { out.push(x.to_string()); }
                    }
                }
            }
            Some(Value::String(st)) => {
                for line in st.lines() {
                    let x = line.trim();
                    if !x.is_empty() { out.push(x.to_string()); }
                }
            }
            _ => {}
        }
    }
    collect_uas(sub.raw.get("UserAgentfilter"), &mut patterns);
    collect_uas(sub.raw.get("UserAgentRegex"), &mut patterns);
    collect_uas(filter.and_then(|f| f.get("UserAgentfilter")), &mut patterns);
    collect_uas(filter.and_then(|f| f.get("UserAgentRegex")), &mut patterns);
    if patterns.is_empty() || (mode != "blacklist" && mode != "whitelist") {
        return None;
    }
    let compiled = patterns
        .into_iter()
        .map(|p| match regex::Regex::new(&p) {
            Ok(re) => CompiledUaPattern::Regex(re),
            Err(_) => CompiledUaPattern::Literal(p),
        })
        .collect();
    Some(CompiledUaFilter { mode: mode.to_string(), patterns: compiled })
}

fn has_ip_members(item: &Value) -> bool {
    for key in ["Members", "SubRuleList", "Rules", "IPList", "List"] {
        if let Some(arr) = item.get(key).and_then(|v| v.as_array()) {
            if !arr.is_empty() {
                return true;
            }
        }
    }
    item.get("MemberList").and_then(|v| v.as_str()).map(|s| !s.trim().is_empty()).unwrap_or(false)
}

fn compute_ip_filter_active(cfg: &Value, rule_filter: &str) -> bool {
    let Some(list) = cfg.pointer("/ipfilter/list").and_then(|v| v.as_array()) else { return false };
    if let Some(g) = list.iter().find(|x| x.get("Key").and_then(|v| v.as_str()) == Some("globalblacklist")) {
        if has_ip_members(g) {
            return true;
        }
    }
    if rule_filter.is_empty() || rule_filter == "disable" {
        return false;
    }
    if let Some(entry) = list.iter().find(|x| {
        x.get("Key").and_then(|v| v.as_str()) == Some(rule_filter)
            || x.get("Name").and_then(|v| v.as_str()) == Some(rule_filter)
    }) {
        let action = entry.get("Action").and_then(|v| v.as_u64()).unwrap_or(1);
        if action != 1 {
            return true;
        }
        return has_ip_members(entry);
    }
    false
}

pub(crate) fn resolve_file_root(cfg: &Value, sub: &SubRule) -> Option<PathBuf> {
    let list = sub.mount_list.as_array();
    if let Some(arr) = list {
        for m in arr {
            let p = m.get("Param").and_then(|v| v.as_str()).unwrap_or("");
            if p.is_empty() {
                continue;
            }
            let kind = m.get("Type").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
            if kind == "store" {
                if let Some(items) = cfg.pointer("/storage/list").and_then(|v| v.as_array()) {
                    for it in items {
                        if it.get("Key").and_then(|v| v.as_str()) == Some(p) {
                            if let Some(path) = it.get("Params").and_then(|p| p.get("LocalPath")).and_then(|v| v.as_str()) {
                                if !path.is_empty() {
                                    return Some(PathBuf::from(path));
                                }
                            }
                        }
                    }
                }
                return None;
            }
            if kind.contains("local") || kind.contains("dir") || kind.is_empty() || kind == "path" {
                return Some(PathBuf::from(p));
            }
        }
    }
    if let Some(loc) = sub.locations.first() {
        let l = loc.trim().trim_start_matches("file://");
        if l.starts_with('/') {
            return Some(PathBuf::from(l));
        }
    }
    None
}

fn split_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) => s
            .split('\n')
            .map(|x| x.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn strip_host_port(host: &str) -> &str {
    if host.starts_with('[') {
        if let Some(end) = host.find(']') {
            return &host[1..end];
        }
    }
    match host.rfind(':') {
        Some(idx) if host[..idx].find(':').is_none() => &host[..idx],
        _ => host,
    }
}

#[derive(Clone)]
pub struct CompiledRule {
    pub key: String,
    pub name: String,
    pub network: String,
    pub listen_ip: String,
    pub listen_port: u16,
    pub enable_tls: bool,
    pub enable: bool,
    pub http3: bool,
    pub ip_filter_rule: String,
    pub ip_filter_active: bool,
    pub tls_min_version: u8,
    pub max_header_kbytes: usize,
    pub max_continuous_404: u32,
    pub max_coraza_interceptions: u32,
    pub send_rate_enabled: bool,
    pub send_rate_kbps: u64,
    pub recv_rate_enabled: bool,
    pub recv_rate_kbps: u64,
    pub single_conn_send_enabled: bool,
    pub single_conn_send_kbps: u64,
    pub single_conn_recv_enabled: bool,
    pub single_conn_recv_kbps: u64,
    pub single_ip_send_enabled: bool,
    pub single_ip_send_kbps: u64,
    pub single_ip_recv_enabled: bool,
    pub single_ip_recv_kbps: u64,
    pub single_ip_conn_limit_enabled: bool,
    pub single_ip_conn_limit: usize,
    pub disable_statistics: bool,
    pub rule_send_limiter: Option<Arc<ratelimit::AsyncRateLimiter>>,
    pub rule_recv_limiter: Option<Arc<ratelimit::AsyncRateLimiter>>,
    pub rule_advanced_tokio: bool,
    pub default_proxy: Option<SubRule>,
    pub sub_rules: Vec<SubRule>,
    pub raw: Value,
    pub counters: Arc<Counters>,
}

impl CompiledRule {
    pub fn from_value(v: &Value) -> Self {
        let key = v
            .get("RuleKey")
            .or_else(|| v.get("Key"))
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| crate::util::random_key(16));
        let name = v.get("RuleName").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let network = v.get("Network").and_then(|x| x.as_str()).unwrap_or("tcp4").to_string();
        let listen_ip = v.get("ListenIP").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let listen_port = v
            .get("ListenPort")
            .and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(80) as u16;
        let enable_tls = v.get("EnableTLS").and_then(|x| x.as_bool()).unwrap_or(false);
        let enable = v.get("Enable").and_then(|x| x.as_bool()).unwrap_or(true);
        let http3 = v.get("Http3").and_then(|x| x.as_bool()).unwrap_or(false);
        let ip_filter_rule = v.get("IPFilterRule").and_then(|x| x.as_str()).unwrap_or("disable").to_string();
        let tls_min_version = v.get("TLSMinVersion").and_then(|x| x.as_u64()).unwrap_or(2).clamp(1, 3) as u8;
        let max_header_kbytes = v.get("MaxHeaderKBytes").and_then(|x| x.as_u64()).unwrap_or(32).clamp(32, 10240) as usize;
        let max_continuous_404 = parse_u32(v.get("MaxContinuous404Count")).unwrap_or(0);
        let max_coraza_interceptions = parse_u32(v.get("MaxCorazaInterceptionCount")).unwrap_or(0);
        let send_rate_enabled = v.get("SendRateLimitEnabled").and_then(|x| x.as_bool()).unwrap_or(false);
        let send_rate_kbps = parse_u64_val(v.get("SendRateLimit"));
        let recv_rate_enabled = v.get("ReceRateLimitEnabled").and_then(|x| x.as_bool()).unwrap_or(false);
        let recv_rate_kbps = parse_u64_val(v.get("ReceRateLimit"));
        let single_conn_send_enabled = v.get("SingleConnSendRateLimitEnabled").and_then(|x| x.as_bool()).unwrap_or(false);
        let single_conn_send_kbps = parse_u64_val(v.get("SingleConnSendRateLimit"));
        let single_conn_recv_enabled = v.get("SingleConnReceRateLimitEnabled").and_then(|x| x.as_bool()).unwrap_or(false);
        let single_conn_recv_kbps = parse_u64_val(v.get("SingleConnReceRateLimit"));
        let single_ip_send_enabled = v.get("SingleIPSendRateLimitEnabled").and_then(|x| x.as_bool()).unwrap_or(false);
        let single_ip_send_kbps = parse_u64_val(v.get("SingleIPSendRateLimit"));
        let single_ip_recv_enabled = v.get("SingleIPReceRateLimitEnabled").and_then(|x| x.as_bool()).unwrap_or(false);
        let single_ip_recv_kbps = parse_u64_val(v.get("SingleIPReceRateLimit"));
        let single_ip_conn_limit_enabled = v.get("SingleIPConnectionsLimitEnabled").and_then(|x| x.as_bool()).unwrap_or(false);
        let single_ip_conn_limit = parse_u64_val(v.get("SingleIPConnectionsLimit")) as usize;
        let disable_statistics = v.get("DisableStatistics").and_then(|x| x.as_bool()).unwrap_or(false);
        let default_proxy = v
            .get("DefaultProxy")
            .filter(|x| x.is_object())
            .map(|x| SubRule::from_value(&key, x));
        let sub_rules = v
            .get("ProxyList")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().map(|x| SubRule::from_value(&key, x)).collect())
            .unwrap_or_default();
        Self {
            key,
            name,
            network,
            listen_ip,
            listen_port,
            enable_tls,
            enable,
            http3,
            ip_filter_rule,
            ip_filter_active: false,
            tls_min_version,
            max_header_kbytes,
            max_continuous_404,
            max_coraza_interceptions,
            send_rate_enabled,
            send_rate_kbps,
            recv_rate_enabled,
            recv_rate_kbps,
            single_conn_send_enabled,
            single_conn_send_kbps,
            single_conn_recv_enabled,
            single_conn_recv_kbps,
            single_ip_send_enabled,
            single_ip_send_kbps,
            single_ip_recv_enabled,
            single_ip_recv_kbps,
            single_ip_conn_limit_enabled,
            single_ip_conn_limit,
            disable_statistics,
            rule_send_limiter: None,
            rule_recv_limiter: None,
            rule_advanced_tokio: false,
            default_proxy,
            sub_rules,
            raw: v.clone(),
            counters: Arc::new(Counters::default()),
        }
    }

    pub fn finalize(&mut self, cfg: &Value, metrics: &Metrics) {
        self.counters = metrics.rule(&self.key);
        self.ip_filter_active = compute_ip_filter_active(cfg, &self.ip_filter_rule);
        self.rule_send_limiter = if self.send_rate_enabled { ratelimit::AsyncRateLimiter::new_kbps(self.send_rate_kbps) } else { None };
        self.rule_recv_limiter = if self.recv_rate_enabled { ratelimit::AsyncRateLimiter::new_kbps(self.recv_rate_kbps) } else { None };
        if let Some(def) = self.default_proxy.as_mut() {
            def.finalize(&self.key, cfg, metrics);
        }
        for s in self.sub_rules.iter_mut() {
            s.finalize(&self.key, cfg, metrics);
        }
        let any_rate = self.send_rate_enabled && self.send_rate_kbps > 0
            || self.recv_rate_enabled && self.recv_rate_kbps > 0
            || self.single_conn_send_enabled && self.single_conn_send_kbps > 0
            || self.single_conn_recv_enabled && self.single_conn_recv_kbps > 0
            || self.single_ip_send_enabled && self.single_ip_send_kbps > 0
            || self.single_ip_recv_enabled && self.single_ip_recv_kbps > 0;
        self.rule_advanced_tokio = any_rate
            || self.single_ip_conn_limit_enabled && self.single_ip_conn_limit > 0
            || self.max_continuous_404 > 0
            || self.max_coraza_interceptions > 0
            || self.max_header_kbytes != 32
            || self.default_proxy.as_ref().map(|s| s.advanced_tokio).unwrap_or(false)
            || self.sub_rules.iter().any(|s| s.advanced_tokio);
    }

    pub fn select(&self, host: &str, path: &str) -> Option<&SubRule> {
        let host_clean = strip_host_port(host);
        let host_lower: Cow<'_, str> = if host_clean.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(host_clean.to_ascii_lowercase())
        } else {
            Cow::Borrowed(host_clean)
        };
        let mut best: Option<(usize, &SubRule)> = None;
        for s in &self.sub_rules {
            if !s.enable {
                continue;
            }
            if let Some(score) = s.match_score(host_lower.as_ref(), path) {
                if best.map(|(b, _)| score > b).unwrap_or(true) {
                    best = Some((score, s));
                }
            }
        }
        if let Some((_, s)) = best {
            return Some(s);
        }
        if let Some(def) = &self.default_proxy {
            if def.enable {
                return Some(def);
            }
        }
        None
    }
}

pub struct ActiveListener {
    pub sig: String,
    pub shutdown: watch::Sender<bool>,
    pub handle: Arc<ArcSwap<CompiledRule>>,
    pub rule_tx: watch::Sender<u64>,
    pub uring: Option<uring::UringGuard>,
}

pub struct ProxyManager {
    pub ctx: ProxyCtx,
    listeners: Mutex<HashMap<String, ActiveListener>>,
    pub errors: Arc<DashMap<String, String>>,
}

fn parse_sni_client_hello(buf: &[u8]) -> Option<String> {
    if buf.len() < 9 || buf[0] != 0x16 || buf[1] != 0x03 { return None; }
    let rec_len = ((buf[3] as usize) << 8) | buf[4] as usize;
    let end = (5 + rec_len).min(buf.len());
    if end < 9 || buf[5] != 0x01 { return None; }
    let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | buf[8] as usize;
    let hs_end = (9 + hs_len).min(end);
    let mut pos = 9 + 2 + 32;
    if pos + 1 > hs_end { return None; }
    pos += 1 + buf[pos] as usize;
    if pos + 2 > hs_end { return None; }
    let cipher_len = ((buf[pos] as usize) << 8) | buf[pos + 1] as usize;
    pos += 2 + cipher_len;
    if pos + 1 > hs_end { return None; }
    let comp_len = buf[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > hs_end { return None; }
    if pos + 2 > hs_end { return None; }
    let ext_len = ((buf[pos] as usize) << 8) | buf[pos + 1] as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(hs_end);
    while pos + 4 <= ext_end {
        let ty = ((buf[pos] as u16) << 8) | buf[pos + 1] as u16;
        let len = ((buf[pos + 2] as usize) << 8) | buf[pos + 3] as usize;
        pos += 4;
        if pos + len > ext_end { return None; }
        if ty == 0 && len >= 5 {
            let list_len = ((buf[pos] as usize) << 8) | buf[pos + 1] as usize;
            let list_end = (pos + 2 + list_len).min(pos + len);
            let mut p2 = pos + 2;
            while p2 + 3 <= list_end {
                let nty = buf[p2];
                let nlen = ((buf[p2 + 1] as usize) << 8) | buf[p2 + 2] as usize;
                p2 += 3;
                if p2 + nlen > list_end { break; }
                if nty == 0 {
                    if let Ok(name) = std::str::from_utf8(&buf[p2..p2 + nlen]) {
                        return Some(name.to_ascii_lowercase());
                    }
                }
                p2 += nlen;
            }
        }
        pos += len;
    }
    None
}

fn sni_backend_address(sub: &SubRule) -> Option<String> {
    for loc in &sub.locations {
        let s = loc.trim();
        let s = s.strip_prefix("tcp://").or_else(|| s.strip_prefix("https://")).or_else(|| s.strip_prefix("http://")).unwrap_or(s);
        let s = s.trim_end_matches('/');
        if s.is_empty() { continue; }
        if s.contains(':') && !s.starts_with('[') {
            return Some(s.to_string());
        }
        if s.starts_with('[') {
            return Some(s.to_string());
        }
        return Some(format!("{s}:443"));
    }
    None
}

pub fn bind_tcp_listener(network: &str, listen_ip: &str, port: u16) -> std::io::Result<std::net::TcpListener> {
    let is_v6 = network.contains('6') || listen_ip.contains(':');
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let ip: IpAddr = if listen_ip.is_empty() {
        if is_v6 {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
    } else {
        listen_ip.parse().unwrap_or(if is_v6 {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        })
    };
    let addr = SocketAddr::new(ip, port);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if is_v6 {
        let _ = socket.set_only_v6(true);
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(4096)?;
    Ok(socket.into())
}

pub fn parse_location_target(loc: &str) -> anyhow::Result<url::Url> {
    let trimmed = loc.trim();
    if trimmed.is_empty() {
        anyhow::bail!("empty location");
    }
    if trimmed.contains("://") {
        Ok(url::Url::parse(trimmed)?)
    } else {
        Ok(url::Url::parse(&format!("http://{trimmed}"))?)
    }
}

impl ProxyManager {
    pub fn new(
        config: Arc<ConfigManager>,
        metrics: Arc<Metrics>,
        logs: Arc<LogStore>,
        events: broadcast::Sender<Value>,
        certs_dir: std::path::PathBuf,
        ssl: Arc<crate::ssl::SslManager>,
        ipfilter: Arc<crate::ipfilter::IpFilterManager>,
        auth: Arc<crate::auth::AuthManager>,
    ) -> Arc<Self> {
        let _ = &certs_dir;
        let store = tls::CertStore::from_ssl_manager(&ssl);
        let resolver = tls::DynamicCertResolver::new(store);
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(true)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .pool_max_idle_per_host(64)
            .pool_idle_timeout(Duration::from_secs(90))
            .tcp_nodelay(true)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .expect("http client");
        let mut http_connector = hyper_util::client::legacy::connect::HttpConnector::new();
        http_connector.set_nodelay(true);
        http_connector.set_connect_timeout(Some(Duration::from_secs(10)));
        let mut hyper_builder = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new());
        hyper_builder.pool_idle_timeout(Duration::from_secs(90));
        hyper_builder.pool_max_idle_per_host(64);
        let hyper_http = hyper_builder.build(http_connector);
        let mut tls_acceptors: HashMap<u8, TlsAcceptor> = HashMap::new();
        for min in [2u8, 3u8] {
            let cfg_result = if min >= 3 {
                rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                    .with_no_client_auth()
                    .with_cert_resolver(resolver.clone())
            } else {
                rustls::ServerConfig::builder_with_protocol_versions(&[
                    &rustls::version::TLS13,
                    &rustls::version::TLS12,
                ])
                .with_no_client_auth()
                .with_cert_resolver(resolver.clone())
            };
            let mut server_cfg = cfg_result;
            server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            tls_acceptors.insert(min, TlsAcceptor::from(Arc::new(server_cfg)));
        }
        let ctx = ProxyCtx {
            config,
            metrics,
            logs,
            auth,
            access_logs: Arc::new(Mutex::new(VecDeque::new())),
            webauth_pending: Arc::new(DashMap::new()),
            backend_errors: Arc::new(Mutex::new(HashMap::new())),
            cgi_stats: Arc::new(DashMap::new()),
            response_cache: Arc::new(ResponseCacheStore::default()),
            http,
            hyper_http,
            resolver,
            ssl,
            ipfilter,
            events,
            webauth_sessions: Arc::new(DashMap::new()),
            rr: Arc::new(DashMap::new()),
            rate: Arc::new(ratelimit::RateLimitRegistry::default()),
            tls_acceptors: Arc::new(tls_acceptors),
            host_limits: Arc::new(DashMap::new()),
            dynamic_ports: Arc::new(DashMap::new()),
        };
        Arc::new(Self {
            ctx,
            listeners: Mutex::new(HashMap::new()),
            errors: Arc::new(DashMap::new()),
        })
    }

    pub fn is_listening(&self, rule_key: &str) -> bool {
        let listeners = self.listeners.lock();
        listeners.get(rule_key).map(|a| {
            let snap = a.handle.load();
            snap.enable
        }).unwrap_or(false)
    }

    pub fn find_rule_snapshot(&self, rule_key: &str) -> Option<Arc<CompiledRule>> {
        let listeners = self.listeners.lock();
        for l in listeners.values() {
            let snap = l.handle.load_full();
            if snap.key == rule_key {
                return Some(snap);
            }
        }
        None
    }

    pub fn start(self: &Arc<Self>) {
        let this = Arc::clone(self);
        let cm = self.ctx.config.clone();
        tokio::spawn(async move {
            let mut rx = cm.changed_tx.subscribe();
            while rx.recv().await.is_ok() {
                let snap = cm.snapshot();
                if let Err(e) = this.reload(&snap).await {
                    warn!("proxy reload error: {e:#}");
                }
            }
        });
    }

    pub fn refresh_ssl_certs(&self) {
        let store = tls::CertStore::from_ssl_manager(&self.ctx.ssl);
        self.ctx.resolver.update(store);
    }

    pub async fn reload(&self, cfg: &RootConfig) -> anyhow::Result<()> {
        // reload certificates first
        self.refresh_ssl_certs();

        let rules = cfg.rules();
        let mut compiled: HashMap<String, CompiledRule> = HashMap::new();
        let mut order = Vec::new();
        for r in rules {
            let mut c = CompiledRule::from_value(&r);
            c.finalize(&cfg.value, &self.ctx.metrics);
            // IPFilter rules live in the dedicated manager and can change
            // without a proxy config reload; evaluate gating dynamically.
            c.ip_filter_active = true;
            if c.listen_port == 0 {
                continue;
            }
            order.push(c.key.clone());
            compiled.insert(c.key.clone(), c);
        }
        // Clean metrics for removed rules
        {
            let existing_keys: Vec<String> = self.listeners.lock().keys().cloned().collect();
            for k in existing_keys {
                if !compiled.contains_key(&k) {
                    self.ctx.metrics.remove_rule(&k);
                }
            }
        }

        let mut to_spawn: Vec<(String, CompiledRule, String)> = Vec::new();
        {
            let mut active = self.listeners.lock();
            // Stop removed or changed bindings
            let keys: Vec<String> = active.keys().cloned().collect();
            for key in keys {
                let d = compiled.get(&key);
                let should_stop = match d {
                    None => true,
                    Some(c) => {
                        if !c.enable {
                            true
                        } else {
                            let sig = bind_signature(c);
                            active.get(&key).map(|a| a.sig != sig).unwrap_or(true)
                        }
                    }
                };
                if should_stop {
                    if let Some(a) = active.remove(&key) {
                        let _ = a.shutdown.send(true);
                        if let Some(g) = a.uring {
                            g.stop_and_join();
                        }
                    }
                }
            }
            for (key, c) in compiled {
                if !c.enable {
                    continue;
                }
                let sig = bind_signature(&c);
                if let Some(a) = active.get(&key) {
                    if a.sig == sig {
                        let _ = a.handle.store(Arc::new(c));
                        let next = *a.rule_tx.borrow() + 1;
                        let _ = a.rule_tx.send(next);
                        continue;
                    }
                }
                // Bind synchronously so API errors are immediate and hot reload is deterministic
                let is_udp = c.network.starts_with("udp");
                if is_udp {
                    to_spawn.push((key, c, sig));
                } else if !c.enable_tls && uring::rule_eligible(&c) {
                    let workers = uring::worker_count();
                    match uring::bind_worker_listeners(&c.network, &c.listen_ip, c.listen_port, workers) {
                        Ok(listeners) => {
                            let display_ip = if c.listen_ip.is_empty() { "*".to_string() } else { c.listen_ip.clone() };
                            let display_port = c.listen_port;
                            let display_net = c.network.clone();
                            let shutdown = watch::channel(false);
                            let (rule_tx, _rule_rx) = watch::channel(0u64);
                            let handle = Arc::new(ArcSwap::from_pointee(c));
                            let guard = uring::spawn_workers(listeners, handle.clone(), self.ctx.clone(), key.clone());
                            active.insert(
                                key.clone(),
                                ActiveListener {
                                    sig: sig.clone(),
                                    shutdown: shutdown.0.clone(),
                                    handle: handle.clone(),
                                    rule_tx,
                                    uring: Some(guard),
                                },
                            );
                            self.errors.remove(&key);
                            info!(
                                "listener ready on {}:{} ({}) rule={} transport=io_uring workers={}",
                                display_ip,
                                display_port,
                                display_net,
                                key.as_str(),
                                workers
                            );
                        }
                        Err(e) => {
                            let msg = format!("listen {}:{} failed: {e}", c.listen_ip, c.listen_port);
                            self.errors.insert(key.clone(), msg.clone());
                            self.ctx.logs.error("webservice", format!("{msg} (rule {key})"));
                            warn!("{msg}");
                        }
                    }
                } else {
                    match bind_tcp_listener(&c.network, &c.listen_ip, c.listen_port) {
                        Ok(std_listener) => {
                            let std_listener = match std_listener.set_nonblocking(true) {
                                Ok(_) => std_listener,
                                Err(e) => {
                                    self.errors.insert(key.clone(), format!("set_nonblocking: {e}"));
                                    continue;
                                }
                            };
                            let listener = TcpListener::from_std(std_listener).expect("tokio listener");
                            let shutdown = watch::channel(false);
                            let (rule_tx, rule_rx) = watch::channel(0u64);
                            let display_ip = if c.listen_ip.is_empty() { "*".to_string() } else { c.listen_ip.clone() };
                            let display_port = c.listen_port;
                            let display_net = c.network.clone();
                            let display_tls = c.enable_tls;
                            let handle = Arc::new(ArcSwap::from_pointee(c));
                            active.insert(
                                key.clone(),
                                ActiveListener {
                                    sig: sig.clone(),
                                    shutdown: shutdown.0.clone(),
                                    handle: handle.clone(),
                                    rule_tx,
                                    uring: None,
                                },
                            );
                            self.errors.remove(&key);
                            self.spawn_http_listener(listener, handle, shutdown.1, rule_rx, key.clone());
                            info!(
                                "listener ready on {}:{} ({}) rule={} tls={}",
                                display_ip,
                                display_port,
                                display_net,
                                key.as_str(),
                                display_tls
                            );
                        }
                        Err(e) => {
                            let msg = format!("listen {}:{} failed: {e}", c.listen_ip, c.listen_port);
                            self.errors.insert(key.clone(), msg.clone());
                            self.ctx.logs.error("webservice", format!("{msg} (rule {key})"));
                            warn!("{msg}");
                        }
                    }
                }
            }
        }
        for (key, c, sig) in to_spawn {
            let bind = c.listen_ip.clone();
            let port = c.listen_port;
            let network = c.network.clone();
            let is_v6 = network.contains('6') || bind.contains(':');
            let ip: IpAddr = if bind.is_empty() {
                if is_v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) }
            } else {
                bind.parse().unwrap_or(if is_v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) })
            };
            let addr = SocketAddr::new(ip, port);
            match UdpSocket::bind(addr).await {
                Ok(socket) => {
                    let shutdown = watch::channel(false);
                    let handle = Arc::new(ArcSwap::from_pointee(c));
                    let (rule_tx, _) = watch::channel(0u64);
                    self.listeners.lock().insert(
                        key.clone(),
                        ActiveListener { sig, shutdown: shutdown.0.clone(), handle: handle.clone(), rule_tx, uring: None },
                    );
                    self.errors.remove(&key);
                    self.spawn_udp_listener(socket, handle, shutdown.1, key);
                }
                Err(e) => {
                    self.errors.insert(key.clone(), format!("udp bind {addr} failed: {e}"));
                }
            }
        }
        Ok(())
    }

    fn spawn_http_listener(
        &self,
        listener: TcpListener,
        handle: Arc<ArcSwap<CompiledRule>>,
        mut shutdown: watch::Receiver<bool>,
        mut rule_rx: watch::Receiver<u64>,
        key: String,
    ) {
        let ctx = Arc::new(self.ctx.clone());
        let errors = self.errors.clone();
        let quic_addr = listener.local_addr().ok();
        let quic_resolver = self.ctx.resolver.clone();
        let quic_handle = handle.clone();
        let quic_ctx = ctx.clone();
        let mut quic_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut conns: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() { break; }
                    }
                    Some(_) = conns.join_next(), if !conns.is_empty() => {}
                    res = listener.accept() => {
                        match res {
                            Ok((tcp, peer)) => {
                                let _ = tcp.set_nodelay(true);
                                let handle = handle.clone();
                                let ctx = ctx.clone();
                                let acceptors = ctx.tls_acceptors.clone();
                                let rule_initial = handle.load_full();
                                let is_tls = rule_initial.enable_tls;
                                let tls_min = rule_initial.tls_min_version;
                                conns.spawn(async move {
                                    if is_tls {
                                        let mut peek_buf = [0u8; 4096];
                                        match tcp.peek(&mut peek_buf).await {
                                            Ok(n) if n > 0 => {
                                                if let Some(sni) = parse_sni_client_hello(&peek_buf[..n]) {
                                                    if let Some(sub) = rule_initial.select(&sni, "/") {
                                                        if sub.ws_type == "SNIRouting" {
                                                            if let Some(backend) = sni_backend_address(sub) {
                                                                match TcpStream::connect(&backend).await {
                                                                    Ok(mut upstream) => {
                                                                        let mut client = tcp;
                                                                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                                                                    }
                                                                    Err(e) => debug!("SNI backend connect {backend} failed: {e}"),
                                                                }
                                                            }
                                                            return;
                                                        }
                                                    }
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                    let service = hyper::service::service_fn(move |req| {
                                        let req = req.map(axum::body::Body::new);
                                        handler::handle_http(req, handle.clone(), ctx.clone(), is_tls, Some(peer))
                                    });
                                    let mut builder = hyper_util::server::conn::auto::Builder::new(
                                        hyper_util::rt::TokioExecutor::new(),
                                    );
                                    builder.http1().auto_date_header(false);
                                    if is_tls {
                                        let key_min = if tls_min >= 3 { 3 } else { 2 };
                                        let acceptor = acceptors.get(&key_min).expect("tls acceptor").clone();
                                        match acceptor.accept(tcp).await {
                                            Ok(tls_stream) => {
                                                let conn = builder
                                                    .serve_connection_with_upgrades(
                                                        hyper_util::rt::TokioIo::new(tls_stream),
                                                        service,
                                                    );
                                                if let Err(e) = conn.await {
                                                    debug!("tls connection closed: {e}");
                                                }
                                            }
                                            Err(e) => debug!("tls accept failed: {e}"),
                                        }
                                    } else {
                                        let conn = builder.serve_connection_with_upgrades(
                                            hyper_util::rt::TokioIo::new(tcp),
                                            service,
                                        );
                                        if let Err(e) = conn.await {
                                            debug!("http connection closed: {e}");
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                errors.insert(key.clone(), format!("accept error: {e}"));
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
            debug!("listener stopped: {key}");
        });
        // Supervisor for the HTTP/3 endpoint: starts/stops on rule reloads without rebinding TCP.
        tokio::spawn(async move {
            let mut active_quic: Option<(watch::Sender<bool>, tokio::task::JoinHandle<()>)> = None;
            loop {
                let want_quic = {
                    let r = quic_handle.load();
                    r.enable_tls && r.http3
                };
                if want_quic {
                    let need_spawn = match &active_quic {
                        Some((_, jh)) => jh.is_finished(),
                        None => true,
                    };
                    if need_spawn {
                        if let Some((tx, jh)) = active_quic.take() {
                            let _ = tx.send(true);
                            let _ = jh.await;
                        }
                        if let Some(addr) = quic_addr {
                            let (tx, rx) = watch::channel(false);
                            let h = quic_handle.clone();
                            let c = quic_ctx.clone();
                            let res = quic_resolver.clone();
                            let jh = tokio::spawn(async move {
                                if let Err(e) = http3::run_quic_listener(addr, res, h, c, rx).await {
                                    warn!("http3 listener on {addr} failed: {e:#}");
                                }
                            });
                            active_quic = Some((tx, jh));
                        }
                    }
                } else if let Some((tx, jh)) = active_quic.take() {
                    let _ = tx.send(true);
                    let _ = jh.await;
                }
                tokio::select! {
                    _ = quic_shutdown.changed() => {
                        if *quic_shutdown.borrow() {
                            if let Some((tx, jh)) = active_quic.take() {
                                let _ = tx.send(true);
                                let _ = jh.await;
                            }
                            break;
                        }
                    }
                    res = rule_rx.changed() => {
                        if res.is_err() { break; }
                    }
                }
            }
        });
    }

    fn spawn_udp_listener(
        &self,
        socket: UdpSocket,
        handle: Arc<ArcSwap<CompiledRule>>,
        mut shutdown: watch::Receiver<bool>,
        key: String,
    ) {
        let ctx = self.ctx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    _ = shutdown.changed() => { if *shutdown.borrow() { break; } }
                    res = socket.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else { continue };
                        let rule = handle.load();
                        let loc = rule
                            .sub_rules
                            .iter()
                            .find(|s| s.enable)
                            .and_then(|s| s.locations.first().cloned())
                            .or_else(|| rule.sub_rules.iter().find_map(|s| s.locations.first().cloned()));
                        let Some(loc) = loc else { continue };
                        let Some(target) = parse_udp_target(&loc) else { continue };
                        let data = buf[..n].to_vec();
                        let sock = match UdpSocket::bind("0.0.0.0:0").await { Ok(s) => s, Err(_) => continue };
                        if sock.connect(target).await.is_err() { continue; }
                        let _ = sock.send(&data).await;
                        let mut rb = vec![0u8; 65535];
                        match tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut rb)).await {
                            Ok(Ok(m)) => {
                                let _ = socket.send_to(&rb[..m], peer).await;
                                let c = ctx.metrics.rule(&key);
                                c.connections.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                c.traffic_in.fetch_add(m as u64, std::sync::atomic::Ordering::Relaxed);
                                c.traffic_out.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                            }
                            _ => {}
                        }
                    }
                }
            }
        });
    }

    pub fn status_snapshot(&self) -> Value {
        let rules = self.ctx.config.snapshot().rules();
        json!({
            "activeListeners": self.listeners.lock().len(),
            "errors": self.errors.iter().map(|e| (e.key().clone(), e.value().clone())).collect::<HashMap<_,_>>(),
            "rules": rules.len(),
        })
    }

    pub fn listener_error(&self, key: &str) -> Option<String> {
        self.errors.get(key).map(|v| v.value().clone())
    }
}

fn bind_signature(c: &CompiledRule) -> String {
    // TLS and plain Tokio listeners share the same accept loop: the per-connection
    // handler reloads the compiled rule from ArcSwap, so toggling EnableTLS can
    // update in place instead of racing a close/rebind on the same port.
    let engine = if uring::rule_eligible(c) && !c.enable_tls {
        "uring"
    } else {
        "tokio"
    };
    format!("{}|{}|{}|{}", c.network, c.listen_ip, c.listen_port, engine)
}

fn parse_udp_target(loc: &str) -> Option<SocketAddr> {
    let s = loc.trim();
    let s = s.strip_prefix("udp://").unwrap_or(s);
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Some(addr);
    }
    if s.contains(':') {
        if let Ok(u) = url::Url::parse(&format!("udp://{s}")) {
            let host = u.host_str()?;
            let port = u.port()?;
            use std::net::ToSocketAddrs;
            return format!("{host}:{port}").to_socket_addrs().ok()?.next();
        }
    }
    None
}
