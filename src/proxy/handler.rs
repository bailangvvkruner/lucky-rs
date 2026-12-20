use super::clientip;
use super::nginx::{self, NginxCtx};
use super::pool::{self, PoolSelection};
use super::ratelimit::{self, AsyncRateLimiter};
use super::{parse_location_target, CompiledRule, ProxyCtx, SubRule};
use arc_swap::ArcSwap;
use axum::body::Body;
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, Request, Response, StatusCode};
use base64::Engine;
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, warn};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Debug)]
pub(crate) struct UpstreamInfo {
    pub scheme: String,
    pub authority: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WebAuthSession {
    pub sub_key: String,
    pub user: String,
    pub expires: i64,
}

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

struct ActiveGuard {
    rule: Arc<crate::metrics::Counters>,
    sub: Arc<crate::metrics::Counters>,
}
impl ActiveGuard {
    fn new(rule: Arc<crate::metrics::Counters>, sub: Arc<crate::metrics::Counters>) -> Self {
        rule.active_connections.fetch_add(1, Ordering::Relaxed);
        rule.connections.fetch_add(1, Ordering::Relaxed);
        sub.active_connections.fetch_add(1, Ordering::Relaxed);
        sub.connections.fetch_add(1, Ordering::Relaxed);
        Self { rule, sub }
    }
}
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.rule.active_connections.fetch_sub(1, Ordering::Relaxed);
        self.sub.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

fn simple_response(status: u16, content_type: &str, body: impl Into<Body>) -> Response<Body> {
    let mut resp = Response::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .body(body.into())
        .unwrap();
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_str(content_type).unwrap_or(HeaderValue::from_static("text/plain")));
    resp
}

fn json_response(status: u16, v: Value) -> Response<Body> {
    simple_response(status, "application/json; charset=utf-8", v.to_string())
}

pub(crate) fn hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "proxy-connection"
    )
}

fn host_from_request(parts: &http::request::Parts) -> String {
    if let Some(h) = parts.headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        return h.to_string();
    }
    if let Some(auth) = parts.uri.authority() {
        return auth.as_str().to_string();
    }
    String::new()
}

pub(crate) fn client_ip_from_headers(headers: &axum::http::HeaderMap, peer: Option<SocketAddr>) -> String {
    for h in ["cf-connecting-ip", "ali-real-client-ip", "eo-connecting-ip", "x-real-ip", "x-forwarded-for"] {
        if let Some(v) = headers.get(h).and_then(|v| v.to_str().ok()) {
            let first = v.split(',').next().unwrap_or("").trim();
            if !first.is_empty() {
                return first.to_string();
            }
        }
    }
    peer.map(|p| p.ip().to_string()).unwrap_or_else(|| "127.0.0.1".into())
}

fn parse_ip(s: &str) -> Option<IpAddr> {
    s.trim().parse::<IpAddr>().ok()
}

pub async fn handle_http(
    mut req: Request<Body>,
    rule_handle: Arc<ArcSwap<CompiledRule>>,
    ctx: Arc<ProxyCtx>,
    is_tls: bool,
    peer: Option<SocketAddr>,
) -> Result<Response<Body>, Infallible> {
    let ctx = ctx.as_ref();
    ctx.metrics.global.requests.fetch_add(1, Ordering::Relaxed);
    let rule = rule_handle.load_full();
    let host_ref = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()))
        .unwrap_or("")
        .to_string();
    let req_path = req.uri().path().to_string();
    let req_query = req.uri().query().unwrap_or("").to_string();
    if let Some(challenge_token) = req_path.strip_prefix("/.well-known/acme-challenge/") {
        if !challenge_token.is_empty() && !challenge_token.contains('/') {
            if let Some(body) = ctx.ssl.acme_challenge(challenge_token) {
                return Ok(simple_response(200, "text/plain; charset=utf-8", body));
            }
        }
    }
    let req_method = req.method().clone();
    let header_bytes: usize = req
        .headers()
        .iter()
        .map(|(n, v)| n.as_str().len() + v.as_bytes().len() + 4)
        .sum();
    if header_bytes > rule.max_header_kbytes.saturating_mul(1024) {
        let resp = simple_response(431, "text/plain; charset=utf-8", "request header fields too large");
        record_response_metrics(&ctx, &rule, None, &resp, 0);
        return Ok(resp);
    }

    let sub = match rule.select(&host_ref, &req_path) {
        Some(s) => s,
        None => {
            let resp = json_response(404, json!({"error": "no matching web service rule", "rule": rule.name}));
            record_response_metrics(&ctx, &rule, None, &resp, 0);
            return Ok(resp);
        }
    };
    let _active = ActiveGuard::new(rule.counters.clone(), sub.counters.clone());
    let direct_ip = peer
        .map(|p| p.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());

    // Resolve client IP according to the subrule's ClientIPMode / custom settings.
    let cfg_snap = ctx.config.snapshot();
    let host_identity = clientip::host_for_identity(req.headers(), req.uri().authority().map(|a| a.as_str()).or(Some(host_ref.as_str())));
    let ip_info = match clientip::resolve_client_ip(&sub.raw, &cfg_snap.value, req.headers(), peer, &host_identity) {
        Ok(v) => v,
        Err(e) => {
            let resp = json_response(e.status, json!({"error": "forbidden", "reason": e.reason}));
            record_response_metrics(&ctx, &rule, Some(sub), &resp, 0);
            return Ok(resp);
        }
    };
    let ip = ip_info.ip.clone();

    // 404/ban tracking key and pre-request ban check.
    let threshold_404 = if sub.max_continuous_404 > 0 {
        sub.max_continuous_404
    } else {
        rule.max_continuous_404
    };
    let ban_key = format!("ban|{}|{}|{}", rule.key, sub.key, ip);
    if threshold_404 > 0 && ctx.rate.is_banned(&ban_key) {
        let resp = json_response(429, json!({"error": "too many not found requests", "ip": ip}));
        record_response_metrics(&ctx, &rule, Some(sub), &resp, 0);
        return Ok(resp);
    }

    // Single-IP concurrent request/connection limit.
    let _ip_slot = if rule.single_ip_conn_limit_enabled && rule.single_ip_conn_limit > 0 {
        match ctx
            .rate
            .acquire_ip_slot(format!("conn|{}|{}", rule.key, ip), rule.single_ip_conn_limit)
        {
            Some(g) => Some(g),
            None => {
                let resp = json_response(429, json!({"error": "too many concurrent requests for IP", "ip": ip}));
                record_response_metrics(&ctx, &rule, Some(sub), &resp, 0);
                return Ok(resp);
            }
        }
    } else {
        None
    };

    // IP filter (only evaluated when a global or per-rule filter can actually block)
    if rule.ip_filter_active {
        if let Some(blocked) = check_ip_filter(&ctx, &rule, &ip) {
            let resp = json_response(403, json!({"error": "forbidden", "reason": blocked, "ip": ip}));
            record_response_metrics(&ctx, &rule, Some(sub), &resp, 0);
            return Ok(resp);
        }
    }
    if let Some(filter) = &sub.ua_filter {
        let ua = req.headers().get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
        if let Some(reason) = filter.block_reason(ua) {
            let resp = json_response(403, json!({"error": "forbidden", "reason": reason}));
            record_response_metrics(&ctx, &rule, Some(sub), &resp, 0);
            return Ok(resp);
        }
    }

    // Authentication
    if sub.basic_auth_enabled {
        if let Some(resp) = check_basic_auth(&req, sub, &ctx) {
            record_response_metrics(&ctx, &rule, Some(sub), &resp, 0);
            return Ok(resp);
        }
    }
    if sub.webauth_enabled {
        if let Some(resp) = check_webauth(&mut req, sub, &ctx).await {
            record_response_metrics(&ctx, &rule, Some(sub), &resp, 0);
            return Ok(resp);
        }
    }

    // Rate limiters for this request/response.
    let recv_limiters = request_rate_limiters(&rule, sub, &ctx, &ip);
    let send_limiters = response_rate_limiters(&rule, sub, &ctx, &ip);

    // Capture upgrade future before possibly consuming/replacing the body.
    let is_upgrade = req.headers().get(header::UPGRADE).is_some();
    let upgrade_fut = if is_upgrade {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };
    if !recv_limiters.is_empty() && !is_upgrade {
        let (parts, body) = req.into_parts();
        let body = ratelimit::limit_body(body, recv_limiters);
        req = Request::from_parts(parts, body);
    }

    let nginx_active = !sub.nginx.is_empty();
    let request_headers_snapshot = if nginx_active { req.headers().clone() } else { HeaderMap::new() };
    let rel_path_for_resp = sub.frontend_path_for(&host_ref, &req_path);
    let frontend_prefix_for_resp = sub.frontend_prefix_for(&host_ref, &req_path);

    // Custom robots.txt bypasses proxy/file handling (after auth/filters).
    let custom_robot = sub.custom_robot_txt && (req_method == Method::GET || req_method == Method::HEAD) && req_path == "/robots.txt";
    let mut resp = if custom_robot {
        let body = if req_method == Method::HEAD { Body::empty() } else { Body::from(sub.robot_txt.clone()) };
        simple_response(200, "text/plain; charset=utf-8", body)
    } else {
        let ws_type = sub.ws_type.as_str();
        let needs_host = matches!(ws_type, "reverseproxy" | "dynamicTargetPortProxy" | "LuckyPanel" | "LuckyPanelNode" | "LightPanel" | "redirect");
        let needs_path = needs_host || ws_type == "fileServer";
        let needs_query = needs_host;
        let host_hint = if needs_host {
            req.headers()
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_owned())
                .or_else(|| req.uri().authority().map(|a| a.as_str().to_owned()))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let path = if needs_path { req.uri().path().to_owned() } else { String::new() };
        let query = if needs_query { req.uri().query().unwrap_or("").to_owned() } else { String::new() };
        let (parts, body) = req.into_parts();
        match sub.ws_type.as_str() {
            "reverseproxy" | "dynamicTargetPortProxy" | "LuckyPanel" | "LuckyPanelNode" | "LightPanel" => {
                let dynamic_target = if sub.ws_type == "dynamicTargetPortProxy" {
                    match resolve_dynamic_target(sub, &ctx, &host_hint).await {
                        Ok(t) => Some(t),
                        Err(resp) => {
                            record_response_metrics(&ctx, &rule, Some(sub), &resp, 0);
                            return Ok(resp);
                        }
                    }
                } else {
                    None
                };
                if is_upgrade && sub.ws_type != "SNIRouting" {
                    websocket_proxy(parts, upgrade_fut, sub, &ctx, &host_hint, &path, &query, is_tls, dynamic_target).await
                } else {
                    proxy_http(parts, body, sub, &ctx, &host_hint, &ip, &direct_ip, &path, &query, is_tls, rule.listen_port, dynamic_target).await
                }
            }
            "fileServer" => file_server(parts, body, sub, &ctx, &path).await,
            "textoutput" => text_output(sub, &path, &query, &ip, &direct_ip).await,
            "redirect" => redirect_response(sub, &parts, &host_hint, &path, &query, is_tls).await,
            "SNIRouting" => simple_response(502, "text/plain; charset=utf-8", "SNI routing requires TLS passthrough listener"),
            "messageChannelCallback" | "messageGateway" => message_gateway(sub, parts, body).await,
            "oauth" => json_response(200, json!({"ret": 0, "auth": false, "oauth": "not configured"})),
            _ => simple_response(502, "text/plain; charset=utf-8", format!("unsupported web service type: {}", sub.ws_type)),
        }
    };

    // Apply Nginx response header rules (hide_header / add_header / proxy_redirect).
    if nginx_active {
        let upstream_info = resp.extensions().get::<UpstreamInfo>().cloned();
        let scheme = if is_tls { "https" } else { "http" };
        let host_no_port = super::strip_host_port(&host_ref).to_string();
        let request_uri_owned = if req_query.is_empty() {
            req_path.clone()
        } else {
            format!("{}?{}", req_path, req_query)
        };
        let up_scheme = upstream_info.as_ref().map(|u| u.scheme.as_str()).unwrap_or("");
        let up_authority = upstream_info.as_ref().map(|u| u.authority.as_str()).unwrap_or("");
        let status_u16 = resp.status().as_u16();
        let resp_headers_snapshot = resp.headers().clone();
        let nctx = NginxCtx {
            method: req_method.as_str(),
            scheme,
            host: &host_no_port,
            http_host: &host_ref,
            path: &req_path,
            query: &req_query,
            request_uri: &request_uri_owned,
            remote_addr: &ip,
            server_port: rule.listen_port,
            request_headers: &request_headers_snapshot,
            response_headers: Some(&resp_headers_snapshot),
            status: status_u16,
            upstream_scheme: up_scheme,
            upstream_authority: up_authority,
            frontend_path: &frontend_prefix_for_resp,
        };
        let headers_resp = resp.headers_mut();
        sub.nginx.apply_response_headers(headers_resp, &rel_path_for_resp, &nctx);
    }

    if sub.enable_cors {
        let h = resp.headers_mut();
        if let Ok(v) = HeaderValue::from_str(&sub.cors_origin) {
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
        }
        if let Ok(v) = HeaderValue::from_str(&sub.cors_methods) {
            h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, v);
        }
        h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("*"));
    }

    // Advertise HTTP/3 availability for rules with H3 enabled unless disabled per subrule.
    if rule.enable_tls && rule.http3 && !sub.disable_http3 {
        if let Ok(v) = HeaderValue::from_str(&format!("h3=\":{}\"; ma=86400", rule.listen_port)) {
            resp.headers_mut().insert(HeaderName::from_static("alt-svc"), v);
        }
    }

    // Apply response rate limits.
    ratelimit::limit_response_body(&mut resp, send_limiters);

    // Track continuous 404s / bans.
    let status = resp.status().as_u16();
    if threshold_404 > 0 {
        if status == 404 {
            ctx.rate.record_404(ban_key, threshold_404, Duration::from_secs(600));
        } else {
            ctx.rate.clear_notfound(&ban_key);
        }
    }

    record_response_metrics(&ctx, &rule, Some(sub), &resp, 0);
    Ok(resp)
}

fn record_response_metrics(ctx: &ProxyCtx, rule: &CompiledRule, sub: Option<&SubRule>, resp: &Response<Body>, bytes_in: u64) {
    let status = resp.status().as_u16();
    crate::metrics::record_status(&rule.counters, status);
    if let Some(s) = sub {
        crate::metrics::record_status(&s.counters, status);
    }
    if bytes_in > 0 {
        rule.counters.traffic_in.fetch_add(bytes_in, Ordering::Relaxed);
        if let Some(s) = sub {
            s.counters.traffic_in.fetch_add(bytes_in, Ordering::Relaxed);
        }
        ctx.metrics.global.traffic_in.fetch_add(bytes_in, Ordering::Relaxed);
    }
}

fn count_stream<S, E>(stream: S, counters: [Arc<crate::metrics::Counters>; 3]) -> Body
where
    S: futures_util::Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    let mapped = stream.map(move |item| match item {
        Ok(b) => {
            let n = b.len() as u64;
            for c in counters.iter() {
                c.traffic_out.fetch_add(n, Ordering::Relaxed);
            }
            Ok::<Bytes, std::io::Error>(b)
        }
        Err(e) => Err(std::io::Error::new(std::io::ErrorKind::Other, e)),
    });
    Body::from_stream(mapped)
}

fn collect_counters(ctx: &ProxyCtx, sub: &SubRule) -> [Arc<crate::metrics::Counters>; 3] {
    [sub.rule_counters.clone(), sub.counters.clone(), ctx.metrics.global.clone()]
}

// -------------------- reverse proxy --------------------

fn build_target_url(target: &url::Url, req_path: &str, query: &str) -> url::Url {
    let mut url = target.clone();
    let base_path = target.path().trim_end_matches('/');
    let req_path = if req_path.is_empty() { "/" } else { req_path };
    let full_path = if base_path.is_empty() || base_path == "/" {
        req_path.to_string()
    } else if req_path == "/" {
        base_path.to_string()
    } else {
        format!("{}/{}", base_path, req_path.trim_start_matches('/'))
    };
    url.set_path(&full_path);
    url.set_query(if query.is_empty() { None } else { Some(query) });
    url
}

fn request_rate_limiters(rule: &CompiledRule, sub: &SubRule, ctx: &ProxyCtx, ip: &str) -> Vec<Arc<AsyncRateLimiter>> {
    let _ = sub;
    let mut out = Vec::new();
    if let Some(l) = &rule.rule_recv_limiter {
        out.push(l.clone());
    }
    if rule.single_conn_recv_enabled {
        if let Some(l) = AsyncRateLimiter::new_kbps(rule.single_conn_recv_kbps) {
            out.push(l);
        }
    }
    if rule.single_ip_recv_enabled {
        if let Some(l) = ctx.rate.limiter(ratelimit::limiter_key(&rule.key, "ip_recv", ip), rule.single_ip_recv_kbps) {
            out.push(l);
        }
    }
    out
}

fn response_rate_limiters(rule: &CompiledRule, sub: &SubRule, ctx: &ProxyCtx, ip: &str) -> Vec<Arc<AsyncRateLimiter>> {
    let _ = sub;
    let mut out = Vec::new();
    if let Some(l) = &rule.rule_send_limiter {
        out.push(l.clone());
    }
    if rule.single_conn_send_enabled {
        if let Some(l) = AsyncRateLimiter::new_kbps(rule.single_conn_send_kbps) {
            out.push(l);
        }
    }
    if rule.single_ip_send_enabled {
        if let Some(l) = ctx.rate.limiter(ratelimit::limiter_key(&rule.key, "ip_send", ip), rule.single_ip_send_kbps) {
            out.push(l);
        }
    }
    out
}

fn reqwest_header_timeout_secs(sub: &SubRule) -> u64 {
    if sub.http_client_timeout_secs > 0 {
        return sub.http_client_timeout_secs;
    }
    if let Some(t) = sub.other().and_then(|o| o.get("HTTPTransportTimeouts")) {
        for key in ["responseHeaderSeconds", "requestStartSeconds"] {
            if let Some(n) = t.get(key).and_then(|v| v.as_u64()).filter(|n| *n > 0) {
                return n;
            }
        }
    }
    30
}

fn append_forwarded_for(headers: &mut HeaderMap, client_ip: &str) {
    let value = match headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        Some(v) if !v.trim().is_empty() => format!("{}, {}", v.trim(), client_ip),
        _ => client_ip.to_string(),
    };
    if let Ok(hv) = HeaderValue::from_str(&value) {
        headers.insert("x-forwarded-for", hv);
    }
}

fn prepare_http_request_headers(
    sub: &SubRule,
    parts: &http::request::Parts,
    host: &str,
    client_ip: &str,
    is_tls: bool,
    target_url: &url::Url,
    path: &str,
    query: &str,
    rel_path: &str,
    frontend_prefix: &str,
    frontend_port: u16,
) -> HeaderMap {
    let mut headers = parts.headers.clone();
    headers.retain(|name, _| !hop_by_hop(name) && *name != header::CONTENT_LENGTH && *name != header::HOST);
    let target_authority = pool::upstream_authority(target_url).unwrap_or_default();
    let use_target_host = sub.proxy_use_target_host;
    let host_value = if use_target_host || host.is_empty() {
        target_authority.as_str()
    } else {
        host
    };
    if !host_value.is_empty() {
        if let Ok(v) = HeaderValue::from_str(host_value) {
            headers.insert(header::HOST, v);
        }
    }
    let scheme = if is_tls { "https" } else { "http" };
    let host_no_port = super::strip_host_port(host);
    let request_uri = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    if sub.easy_lucky {
        if !sub.nginx.touches_request_header("x-forwarded-for") {
            append_forwarded_for(&mut headers, client_ip);
        }
        if !sub.nginx.touches_request_header("x-forwarded-proto") {
            if let Ok(v) = HeaderValue::from_str(scheme) {
                headers.insert("x-forwarded-proto", v);
            }
        }
        if !sub.nginx.touches_request_header("x-real-ip") {
            if let Ok(v) = HeaderValue::from_str(client_ip) {
                headers.insert("x-real-ip", v);
            }
        }
    }
    if let Some(k) = &sub.proxy_add_remote_ip_header {
        if let (Ok(name), Ok(v)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(client_ip)) {
            headers.insert(name, v);
        }
    }
    if let Some(k) = &sub.proxy_add_proto_header {
        if let (Ok(name), Ok(v)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(scheme)) {
            headers.insert(name, v);
        }
    }
    let nctx = NginxCtx {
        method: parts.method.as_str(),
        scheme,
        host: host_no_port,
        http_host: host,
        path,
        query,
        request_uri: &request_uri,
        remote_addr: client_ip,
        server_port: frontend_port,
        request_headers: &parts.headers,
        response_headers: None,
        status: 0,
        upstream_scheme: target_url.scheme(),
        upstream_authority: &target_authority,
        frontend_path: frontend_prefix,
    };
    // Backend request headers list (set/delete with Nginx-style variables).
    for (name, raw_value, delete) in &sub.backend_request_headers {
        let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) else { continue };
        if *delete {
            headers.remove(&hn);
            continue;
        }
        let value = nginx::expand_vars(raw_value, &nctx, &headers);
        if let Ok(hv) = HeaderValue::from_str(&value) {
            headers.insert(hn, hv);
        }
    }
    if !sub.nginx.is_empty() {
        sub.nginx.apply_request_headers(&mut headers, rel_path, &nctx);
    }
    headers
}

fn select_legacy_upstream(sub: &SubRule, ctx: &ProxyCtx) -> Result<url::Url, String> {
    let count = sub.upstreams.len();
    if count == 0 {
        return Err("no upstream location configured".into());
    }
    let start = if count <= 1 {
        0
    } else {
        let key = format!("{}::{}", sub.rule_key, sub.key);
        let mut entry = ctx.rr.entry(key).or_insert(0);
        let n = *entry;
        *entry = n.wrapping_add(1);
        n as usize
    };
    let mut last_err = String::new();
    for i in 0..count {
        let idx = (start + i) % count;
        match &sub.upstreams[idx] {
            Ok(u) => return Ok(u.clone()),
            Err(e) => {
                if last_err.is_empty() {
                    last_err = e.clone();
                }
            }
        }
    }
    Err(format!("invalid upstream: {last_err}"))
}

fn is_fast_http_eligible(sub: &SubRule, target: &url::Url) -> bool {
    !sub.advanced_tokio
        && sub.backend_pool.is_none()
        && target.scheme() == "http"
        && target.username().is_empty()
        && target.password().is_none()
        && sub.outbound_proxy.is_none()
        && sub.backend_request_headers.is_empty()
        && sub.nginx.is_empty()
        && sub.easy_lucky
}

fn resolve_sni_name(
    sub: &SubRule,
    nginx_server_name: Option<bool>,
    nginx_name: Option<String>,
    host: &str,
    target_url: &url::Url,
) -> Option<String> {
    if nginx_server_name == Some(false) {
        return None;
    }
    if let Some(n) = nginx_name {
        if !n.trim().is_empty() {
            return Some(n.trim().to_string());
        }
    }
    let raw = match sub.backend_sni_mode.as_str() {
        "custom" => sub.backend_sni_name.as_str(),
        "forwardedHost" | "requestHost" => super::strip_host_port(host),
        _ => return None,
    };
    let name = raw.trim().trim_matches('"').trim_end_matches('.').trim_start_matches('[').trim_end_matches(']');
    if name.is_empty() || name.parse::<IpAddr>().is_ok() {
        return None;
    }
    if target_url.host_str().map(|h| h.eq_ignore_ascii_case(name)).unwrap_or(false) {
        return None;
    }
    Some(name.to_string())
}

async fn build_client_for_target(
    sub: &SubRule,
    ctx: &ProxyCtx,
    target_url: &url::Url,
    sni_name: Option<&str>,
) -> Result<reqwest::Client, String> {
    if let Some(name) = sni_name {
        if target_url.scheme() == "https" {
            let host = target_url.host_str().ok_or_else(|| "upstream missing host".to_string())?;
            let port = target_url.port_or_known_default().unwrap_or(443);
            let mut addrs = tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| format!("resolve upstream {host}:{port} failed: {e}"))?;
            let addr = addrs.next().ok_or_else(|| format!("resolve upstream {host}:{port} failed: no address"))?;
            return sub.build_proxy_client(Some((name, addr)));
        }
    }
    if let Some(c) = &sub.proxy_client {
        return Ok(c.clone());
    }
    if let Some(e) = &sub.proxy_client_error {
        return Err(e.clone());
    }
    Ok(ctx.http.clone())
}

async fn resolve_dynamic_target(
    sub: &SubRule,
    ctx: &ProxyCtx,
    host: &str,
) -> Result<(url::Url, bool), Response<Body>> {
    let Some(port) = sub.dynamic_target_port_for(host) else {
        return Err(simple_response(404, "text/plain; charset=utf-8", "no matching dynamic target port in host"));
    };
    if !sub.dynamic_port_allowed(port) {
        return Err(simple_response(403, "text/plain; charset=utf-8", "dynamic target port is not allowed"));
    }
    let backend = sub.dynamic_backend_ip.trim();
    if backend.is_empty() || backend.contains('/') || backend.contains(' ') {
        return Err(simple_response(502, "text/plain; charset=utf-8", "dynamic target backend IP is not configured"));
    }
    let cache_key = format!("{}::{}::{}", sub.rule_key, sub.key, port);
    if let Some(info) = ctx.dynamic_ports.get(&cache_key) {
        let host_disp = if info.backend.contains(':') { format!("[{}]", info.backend) } else { info.backend.clone() };
        let url = url::Url::parse(&format!("{}://{}:{}/", info.scheme, host_disp, info.port))
            .map_err(|e| simple_response(502, "text/plain; charset=utf-8", format!("invalid dynamic target: {e}")))?;
        return Ok((url, info.use_target_host));
    }
    let host_disp = if backend.contains(':') { format!("[{backend}]") } else { backend.to_string() };
    let mut scheme = "http".to_string();
    let https_url = format!("https://{}:{}/", host_disp, port);
    let http_url = format!("http://{}:{}/", host_disp, port);
    if tokio::time::timeout(Duration::from_millis(900), connect_upstream_tls(backend, port)).await.is_ok_and(|r| r.is_ok()) {
        scheme = "https".to_string();
    } else {
        let ok = tokio::time::timeout(Duration::from_millis(900), tokio::net::TcpStream::connect((backend, port))).await.is_ok_and(|r| r.is_ok());
        if !ok {
            return Err(simple_response(502, "text/plain; charset=utf-8", "dynamic target backend is unreachable"));
        }
    }
    let base_url = url::Url::parse(if scheme == "https" { &https_url } else { &http_url })
        .map_err(|e| simple_response(502, "text/plain; charset=utf-8", format!("invalid dynamic target: {e}")))?;
    let target_authority = format!("{}:{}", host_disp, port);
    let orig_host_header = host.to_string();
    let probe_host = |host_val: String, base: url::Url, client: reqwest::Client| async move {
        match tokio::time::timeout(Duration::from_millis(450), client.get(base).header(header::HOST, host_val).send()).await {
            Ok(Ok(r)) => Some(r.status().as_u16()),
            _ => None,
        }
    };
    let orig_status = probe_host(orig_host_header.clone(), base_url.clone(), ctx.http.clone()).await;
    let target_status = probe_host(target_authority.clone(), base_url.clone(), ctx.http.clone()).await;
    let use_target_host = match (orig_status, target_status) {
        (Some(o), Some(t)) => o >= 400 && t < 400,
        (None, Some(t)) => t < 400,
        _ => false,
    };
    ctx.dynamic_ports.insert(
        cache_key,
        super::DynamicPortCache {
            scheme: scheme.clone(),
            use_target_host,
            backend: backend.to_string(),
            port,
        },
    );
    Ok((base_url, use_target_host))
}

async fn proxy_http_fast(
    parts: http::request::Parts,
    body: Body,
    sub: &SubRule,
    ctx: &ProxyCtx,
    target_url: url::Url,
    host: &str,
    client_ip: &str,
    path: &str,
    query: &str,
    _is_tls: bool,
) -> Response<Body> {
    let has_body = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
        > 0
        || parts.headers.contains_key(header::TRANSFER_ENCODING)
        || !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
    let mut headers = parts.headers;
    headers.retain(|name, _| {
        !hop_by_hop(name) && *name != header::CONTENT_LENGTH && *name != header::HOST
    });
    if !sub.proxy_use_target_host && !host.is_empty() {
        if let Ok(v) = HeaderValue::from_str(host) {
            headers.insert(header::HOST, v);
        }
    }
    append_forwarded_for(&mut headers, client_ip);
    if let Ok(v) = HeaderValue::from_str(if _is_tls { "https" } else { "http" }) {
        headers.insert("x-forwarded-proto", v);
    }
    if let Ok(v) = HeaderValue::from_str(client_ip) {
        headers.insert("x-real-ip", v);
    }
    if let Some(k) = &sub.proxy_add_remote_ip_header {
        if let (Ok(name), Ok(v)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(client_ip)) {
            headers.insert(name, v);
        }
    }
    if let Some(k) = &sub.proxy_add_proto_header {
        if let (Ok(name), Ok(v)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(if _is_tls { "https" } else { "http" })) {
            headers.insert(name, v);
        }
    }
    let base_path = target_url.path().trim_end_matches('/');
    let full_path = if base_path.is_empty() || base_path == "/" {
        path.to_owned()
    } else if path == "/" {
        base_path.to_owned()
    } else {
        format!("{}/{}", base_path, path.trim_start_matches('/'))
    };
    let mut pq = full_path;
    if !query.is_empty() {
        pq.push('?');
        pq.push_str(query);
    }
    let uri = match http::Uri::builder()
        .scheme("http")
        .authority(target_url.authority())
        .path_and_query(pq.as_str())
        .build()
    {
        Ok(u) => u,
        Err(e) => return simple_response(502, "text/plain; charset=utf-8", format!("invalid upstream: {e}")),
    };
    let req_body = if has_body {
        let counters = collect_counters(ctx, sub);
        let stream = body.into_data_stream().map(move |item| match item {
            Ok(b) => {
                let n = b.len() as u64;
                for c in counters.iter() {
                    c.traffic_in.fetch_add(n, Ordering::Relaxed);
                }
                Ok::<Bytes, axum::Error>(b)
            }
            Err(e) => Err(e),
        });
        Body::from_stream(stream)
    } else {
        Body::empty()
    };
    let mut req = Request::new(req_body);
    *req.method_mut() = parts.method.clone();
    *req.uri_mut() = uri;
    *req.headers_mut() = headers;
    let timeout_secs = sub.http_client_timeout_secs;
    let fut = ctx.hyper_http.request(req);
    let upstream_res = if timeout_secs > 0 {
        match tokio::time::timeout(Duration::from_secs(timeout_secs), fut).await {
            Ok(r) => r,
            Err(_) => return simple_response(502, "text/plain; charset=utf-8", "upstream request timeout"),
        }
    } else {
        fut.await
    };
    let upstream = match upstream_res {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("upstream request failed: {e}");
            warn!("{}", msg);
            return simple_response(502, "text/plain; charset=utf-8", msg);
        }
    };
    let status = upstream.status().as_u16();
    let (uparts, ubody) = upstream.into_parts();
    let mut out_headers = axum::http::HeaderMap::new();
    for (name, value) in uparts.headers.iter() {
        if hop_by_hop(name) {
            continue;
        }
        out_headers.append(name.clone(), value.clone());
    }
    if sub.proxy_disable_keepalives {
        out_headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    let counters = collect_counters(ctx, sub);
    let stream = ubody.into_data_stream();
    let resp_body = count_stream(stream, counters);
    let mut resp = Response::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY))
        .body(resp_body)
        .unwrap();
    *resp.headers_mut() = out_headers;
    resp.extensions_mut().insert(UpstreamInfo {
        scheme: target_url.scheme().to_string(),
        authority: pool::upstream_authority(&target_url).unwrap_or_default(),
    });
    resp
}

async fn proxy_http(
    parts: http::request::Parts,
    body: Body,
    sub: &SubRule,
    ctx: &ProxyCtx,
    host: &str,
    client_ip: &str,
    direct_ip: &str,
    path: &str,
    query: &str,
    is_tls: bool,
    frontend_port: u16,
    dynamic_target: Option<(url::Url, bool)>,
) -> Response<Body> {
    if sub.locations.is_empty() && sub.backend_pool.is_none() && dynamic_target.is_none() {
        return simple_response(502, "text/plain; charset=utf-8", "no upstream location configured");
    }
    if let Some(e) = &sub.outbound_proxy_error {
        return simple_response(502, "text/plain; charset=utf-8", format!("invalid outbound proxy: {e}"));
    }
    let rel_path = sub.frontend_path_for(host, path);
    let frontend_prefix = sub.frontend_prefix_for(host, path);

    // Classic fast path (keeps the original high-throughput Hyper request path).
    if sub.backend_pool.is_none() && dynamic_target.is_none() {
        if let Ok(target) = select_legacy_upstream(sub, ctx) {
            if is_fast_http_eligible(sub, &target) {
                return proxy_http_fast(parts, body, sub, ctx, target, host, client_ip, path, query, is_tls).await;
            }
        }
    }

    if let Some(pool) = &sub.backend_pool {
        if !pool.enabled() {
            return simple_response(502, "text/plain; charset=utf-8", "backend pool has no usable nodes");
        }
    }
    if let Some(e) = &sub.proxy_client_error {
        return simple_response(502, "text/plain; charset=utf-8", format!("http client error: {e}"));
    }

    let has_body = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
        > 0
        || parts.headers.contains_key(header::TRANSFER_ENCODING)
        || !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
    let is_upgrade = parts.headers.get(header::UPGRADE).is_some();

    let retry_cfg = sub
        .backend_pool
        .as_ref()
        .map(|p| p.retry)
        .unwrap_or(pool::RetryConfig { enabled: false, attempts: 1, timeout_ms: 5000 });
    let max_attempts = if retry_cfg.enabled { retry_cfg.attempts.clamp(2, 8) as usize } else { 1 };
    let retry_deadline = Instant::now() + Duration::from_millis(retry_cfg.timeout_ms.max(100));
    let retryable = matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS)
        && !has_body
        && !is_upgrade
        && sub.outbound_proxy.is_none()
        && !sub.grpc_secure_connection
        && sub.backend_sni_mode == "default"
        && sub.nginx.sni_override(&rel_path).1.is_none();

    let sticky_node = sub
        .backend_pool
        .as_ref()
        .and_then(|p| p.sticky_node_from_cookies(&parts.headers, client_ip));
    let mut body_opt = Some(body);
    let mut excluded_nodes: Vec<usize> = Vec::new();
    let mut last_error = String::new();

    for attempt in 0..max_attempts {
        let mut pool_sel: Option<PoolSelection> = None;
        let dyn_use_target = dynamic_target.as_ref().map(|(_, u)| *u).unwrap_or(false);
        let target_url: url::Url = if let Some((u, _)) = &dynamic_target {
            u.clone()
        } else if let Some(pool) = &sub.backend_pool {
            let sticky = if attempt == 0 { sticky_node.as_deref() } else { None };
            match pool.acquire_excluding(direct_ip, client_ip, sticky, client_ip, &excluded_nodes) {
                Ok(sel) => {
                    let Some(u) = sel.url().cloned() else {
                        return simple_response(502, "text/plain; charset=utf-8", "backend pool node has invalid address");
                    };
                    pool_sel = Some(sel);
                    u
                }
                Err(e) => {
                    return simple_response(e.status(), "text/plain; charset=utf-8", e.message());
                }
            }
        } else {
            match select_legacy_upstream(sub, ctx) {
                Ok(u) => u,
                Err(e) => return simple_response(502, "text/plain; charset=utf-8", e),
            }
        };
        let original_target = target_url.clone();

        // Per-host concurrency limit (max connections / active requests per host).
        let lim_key = format!(
            "{}|{}|{}|{}",
            sub.rule_key,
            sub.key,
            target_url.host_str().unwrap_or(""),
            target_url.port_or_known_default().unwrap_or(80)
        );
        let sem = ctx
            .host_limits
            .entry(lim_key)
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(sub.max_conns_per_host.max(1))))
            .value()
            .clone();
        let permit = match sem.acquire_owned().await {
            Ok(p) => p,
            Err(_) => return simple_response(502, "text/plain; charset=utf-8", "backend concurrency limiter closed"),
        };

        let mut headers = prepare_http_request_headers(
            sub,
            &parts,
            host,
            client_ip,
            is_tls,
            &target_url,
            path,
            query,
            &rel_path,
            &frontend_prefix,
            frontend_port,
        );
        if dyn_use_target {
            if let Some(auth) = pool::upstream_authority(&target_url) {
                if let Ok(hv) = HeaderValue::from_str(&auth) {
                    headers.insert(header::HOST, hv);
                }
            }
        }
        let mut url = build_target_url(&target_url, path, query);
        let (ng_server_name, ng_name) = sub.nginx.sni_override(&rel_path);
        let sni_name = resolve_sni_name(sub, ng_server_name, ng_name, host, &target_url);
        let client = match build_client_for_target(sub, ctx, &target_url, sni_name.as_deref()).await {
            Ok(c) => c,
            Err(e) => return simple_response(502, "text/plain; charset=utf-8", e),
        };
        if let Some(name) = sni_name.as_deref() {
            if target_url.scheme() == "https" {
                if url.set_host(Some(name)).is_err() {
                    return simple_response(502, "text/plain; charset=utf-8", "invalid backend SNI name");
                }
                let port = target_url.port_or_known_default().unwrap_or(443);
                let _ = url.set_port(Some(port));
            }
        }
        let method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes()).unwrap_or(reqwest::Method::GET);
        let mut builder = client.request(method, url).headers(headers);
        if has_body {
            let body_taken = body_opt.take().unwrap_or_else(Body::empty);
            let counters = collect_counters(ctx, sub);
            let stream = body_taken.into_data_stream().map(move |item| match item {
                Ok(b) => {
                    let n = b.len() as u64;
                    for c in counters.iter() {
                        c.traffic_in.fetch_add(n, Ordering::Relaxed);
                    }
                    Ok::<Bytes, axum::Error>(b)
                }
                Err(e) => Err(e),
            });
            builder = builder.body(reqwest::Body::wrap_stream(stream));
        }
        let timeout_secs = reqwest_header_timeout_secs(sub);
        let send_result: Result<reqwest::Response, String> = if timeout_secs > 0 {
            match tokio::time::timeout(Duration::from_secs(timeout_secs), builder.send()).await {
                Ok(Ok(r)) => Ok(r),
                Ok(Err(e)) => Err(format!("{e}")),
                Err(_) => Err("upstream request timeout".to_string()),
            }
        } else {
            match builder.send().await {
                Ok(r) => Ok(r),
                Err(e) => Err(format!("{e}")),
            }
        };

        let upstream = match send_result {
            Ok(r) => r,
            Err(e) => {
                last_error = e;
                if let Some(sel) = pool_sel.as_ref() {
                    if let Some(pool) = &sub.backend_pool {
                        pool.record_connect_failure(sel.idx());
                    }
                }
                if retry_cfg.enabled
                    && retryable
                    && attempt + 1 < max_attempts
                    && Instant::now() < retry_deadline
                {
                    if let Some(sel) = pool_sel.take() {
                        excluded_nodes.push(sel.idx());
                        drop(sel);
                    }
                    drop(permit);
                    continue;
                }
                drop(permit);
                return simple_response(502, "text/plain; charset=utf-8", format!("upstream request failed: {last_error}"));
            }
        };

        let status = upstream.status().as_u16();
        if let Some(sel) = pool_sel.as_ref() {
            if let Some(pool) = &sub.backend_pool {
                pool.record_status(sel.idx(), status);
            }
        }
        let mut out_headers = axum::http::HeaderMap::new();
        for (name, value) in upstream.headers().iter() {
            if hop_by_hop(name) {
                continue;
            }
            out_headers.append(name.clone(), value.clone());
        }
        if sub.proxy_disable_keepalives {
            out_headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
        }

        // Sticky cookie.
        let sticky_cookie = pool_sel.as_ref().and_then(|s| s.set_cookie.clone());
        if let Some(cookie) = sticky_cookie {
            pool::set_sticky_cookie(&mut out_headers, &cookie);
        }

        // AutoProxyLocation redirect rewriting (Location / Refresh).
        if sub.auto_proxy_location {
            let front_scheme = if is_tls { "https" } else { "http" };
            if let Some(loc) = out_headers.get(header::LOCATION).and_then(|v| v.to_str().ok()).map(|s| s.to_string()) {
                let rewritten = pool::auto_proxy_location(
                    &loc,
                    &original_target,
                    front_scheme,
                    host,
                    &frontend_prefix,
                    sub.auto_proxy_location_without_same_host,
                    host,
                );
                if let Ok(hv) = HeaderValue::from_str(&rewritten) {
                    out_headers.insert(header::LOCATION, hv);
                }
            }
            if let Some(refresh) = out_headers.get(header::REFRESH).and_then(|v| v.to_str().ok()).map(|s| s.to_string()) {
                if let Some(pos) = refresh.to_ascii_lowercase().find("url=") {
                    let (prefix, rest) = refresh.split_at(pos + 4);
                    let rewritten = pool::auto_proxy_location(
                        rest.trim(),
                        &original_target,
                        front_scheme,
                        host,
                        &frontend_prefix,
                        sub.auto_proxy_location_without_same_host,
                        host,
                    );
                    if let Ok(hv) = HeaderValue::from_str(&format!("{prefix}{rewritten}")) {
                        out_headers.insert(header::REFRESH, hv);
                    }
                }
            }
        }

        let counters = collect_counters(ctx, sub);
        let stream = upstream.bytes_stream().map(move |item| {
            let _keep = (&pool_sel, &permit);
            item
        });
        let resp_body = count_stream(stream, counters);
        let mut resp = Response::builder()
            .status(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY))
            .body(resp_body)
            .unwrap();
        *resp.headers_mut() = out_headers;
        resp.extensions_mut().insert(UpstreamInfo {
            scheme: original_target.scheme().to_string(),
            authority: pool::upstream_authority(&original_target).unwrap_or_default(),
        });
        return resp;
    }
    simple_response(502, "text/plain; charset=utf-8", format!("upstream request failed: {last_error}"))
}

// -------------------- websocket / upgrade proxy --------------------

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

async fn connect_upstream_tls(host: &str, port: u16) -> anyhow::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port))).await??;
    let _ = stream.set_nodelay(true);
    let mut cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let server_name = ServerName::try_from(host.to_string()).or_else(|_| ServerName::try_from("localhost".to_string()))?;
    let tls = connector.connect(server_name, stream).await?;
    Ok(tls)
}

async fn websocket_proxy(
    parts: http::request::Parts,
    upgrade_fut: Option<hyper::upgrade::OnUpgrade>,
    sub: &SubRule,
    _ctx: &ProxyCtx,
    host: &str,
    path: &str,
    query: &str,
    _is_tls: bool,
    dynamic_target: Option<(url::Url, bool)>,
) -> Response<Body> {
    let Some(upgrade_fut) = upgrade_fut else {
        return simple_response(400, "text/plain; charset=utf-8", "missing upgrade");
    };
    let target = if let Some((u, _)) = dynamic_target {
        u
    } else {
        let Some(loc) = sub.locations.first() else {
            return simple_response(502, "text/plain; charset=utf-8", "no upstream location");
        };
        match parse_location_target(loc) {
            Ok(t) => t,
            Err(e) => return simple_response(502, "text/plain; charset=utf-8", format!("bad upstream: {e}")),
        }
    };
    let scheme = target.scheme().to_string();
    let target_host = target.host_str().unwrap_or("127.0.0.1").to_string();
    let target_port = target.port().unwrap_or(if scheme == "https" { 443 } else { 80 });
    let full_path = {
        let u = build_target_url(&target, path, query);
        let mut s = u.path().to_string();
        if let Some(q) = u.query() {
            s.push('?');
            s.push_str(q);
        }
        s
    };
    let mut upstream: Box<dyn AsyncReadWrite> = if scheme == "https" {
        match connect_upstream_tls(&target_host, target_port).await {
            Ok(t) => Box::new(t),
            Err(e) => return simple_response(502, "text/plain; charset=utf-8", format!("upstream tls failed: {e}")),
        }
    } else {
        match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((target_host.as_str(), target_port))).await {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                Box::new(s)
            }
            Ok(Err(e)) => return simple_response(502, "text/plain; charset=utf-8", format!("upstream connect failed: {e}")),
            Err(_) => return simple_response(504, "text/plain; charset=utf-8", "upstream connect timeout"),
        }
    };
    let mut req_buf = format!("{} {} HTTP/1.1\r\n", parts.method.as_str(), full_path);
    let use_target_host = sub.raw.get("UseTargetHost").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut has_host = false;
    for (name, value) in parts.headers.iter() {
        let lname = name.as_str().to_ascii_lowercase();
        if lname == "proxy-connection" || lname == "content-length" {
            continue;
        }
        if lname == "host" {
            has_host = true;
            if use_target_host {
                req_buf.push_str(&format!("Host: {}:{}\r\n", target_host, target_port));
            } else if let Ok(v) = value.to_str() {
                req_buf.push_str(&format!("Host: {v}\r\n"));
            }
            continue;
        }
        if let Ok(v) = value.to_str() {
            req_buf.push_str(&format!("{}: {}\r\n", name.as_str(), v));
        }
    }
    if !has_host {
        let h = if use_target_host || host.is_empty() {
            format!("{}:{}", target_host, target_port)
        } else {
            host.to_string()
        };
        req_buf.push_str(&format!("Host: {h}\r\n"));
    }
    req_buf.push_str("\r\n");
    if let Err(e) = upstream.write_all(req_buf.as_bytes()).await {
        return simple_response(502, "text/plain; charset=utf-8", format!("upstream write failed: {e}"));
    }
    let mut header_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&header_buf) {
            break pos;
        }
        match tokio::time::timeout(Duration::from_secs(15), upstream.read(&mut tmp)).await {
            Ok(Ok(0)) => return simple_response(502, "text/plain; charset=utf-8", "upstream closed during handshake"),
            Ok(Ok(n)) => header_buf.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) => return simple_response(502, "text/plain; charset=utf-8", format!("upstream read failed: {e}")),
            Err(_) => return simple_response(504, "text/plain; charset=utf-8", "upstream handshake timeout"),
        }
        if header_buf.len() > 128 * 1024 {
            return simple_response(502, "text/plain; charset=utf-8", "upstream header too large");
        }
    };
    let header_text = String::from_utf8_lossy(&header_buf[..header_end]).to_string();
    let leftover = header_buf[header_end + 4..].to_vec();
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);
    if status_code != 101 {
        return simple_response(status_code, "text/plain; charset=utf-8", format!("upstream refused upgrade: {status_line}"));
    }
    let mut builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
    let mut headers = axum::http::HeaderMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let lk = k.trim().to_ascii_lowercase();
            if lk == "connection" || lk == "upgrade" || lk == "sec-websocket-accept" || lk == "sec-websocket-protocol" || lk == "sec-websocket-extensions" {
                if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.trim().as_bytes()), HeaderValue::from_str(v.trim())) {
                    headers.append(hn, hv);
                }
            }
        }
    }
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    *builder.headers_mut().unwrap() = headers;
    let resp = builder.body(Body::empty()).unwrap();
    tokio::spawn(async move {
        match upgrade_fut.await {
            Ok(upgraded) => {
                let mut client_io = hyper_util::rt::TokioIo::new(upgraded);
                if !leftover.is_empty() {
                    if client_io.write_all(&leftover).await.is_err() {
                        return;
                    }
                }
                let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream).await;
            }
            Err(e) => debug!("client upgrade failed: {e}"),
        }
    });
    resp
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

// -------------------- file server --------------------

async fn file_server(
    parts: http::request::Parts,
    _body: Body,
    sub: &SubRule,
    _ctx: &ProxyCtx,
    req_path: &str,
) -> Response<Body> {
    let Some(root) = &sub.file_root else {
        return simple_response(404, "text/plain; charset=utf-8", "file server root not configured");
    };
    let needs_norm = req_path.contains('%')
        || req_path.contains("..")
        || req_path.contains("//")
        || req_path.contains("/./");
    let rel_owned;
    let rel: &str = if needs_norm {
        let decoded = percent_encoding::percent_decode_str(req_path).decode_utf8_lossy().to_string();
        rel_owned = crate::util::normalize_path(&decoded);
        &rel_owned
    } else {
        req_path
    };
    // forbidden paths
    for line in &sub.file_forbidden {
        if rel.starts_with(line.as_str()) {
            return simple_response(403, "text/plain; charset=utf-8", "forbidden path");
        }
    }
    let joined = root.join(rel.trim_start_matches('/'));
    let root_canon_owned;
    let root_canon: &std::path::Path = match &sub.file_root_canon {
        Some(c) => c.as_path(),
        None => {
            root_canon_owned = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
            root_canon_owned.as_path()
        }
    };
    let canon = match std::fs::canonicalize(&joined) {
        Ok(p) => p,
        Err(_) => return simple_response(404, "text/plain; charset=utf-8", "not found"),
    };
    if !canon.starts_with(root_canon) {
        return simple_response(403, "text/plain; charset=utf-8", "forbidden");
    }
    let file = match std::fs::File::open(&canon) {
        Ok(f) => f,
        Err(e) => return simple_response(500, "text/plain; charset=utf-8", format!("open failed: {e}")),
    };
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(_) => return simple_response(404, "text/plain; charset=utf-8", "not found"),
    };
    let head_only = parts.method == Method::HEAD;
    if meta.is_dir() {
        for idx in &sub.file_index_names {
            let candidate = canon.join(idx);
            if let Ok(m) = std::fs::metadata(&candidate) {
                if m.is_file() {
                    if let Ok(f) = std::fs::File::open(&candidate) {
                        return serve_file(&candidate, f, m, &parts, head_only).await;
                    }
                }
            }
        }
        if !sub.file_show_dir {
            return simple_response(403, "text/plain; charset=utf-8", "directory listing disabled");
        }
        let mut html = String::from("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Index of ");
        html.push_str(&html_escape(req_path));
        html.push_str("</title></head><body><h1>Index of ");
        html.push_str(&html_escape(req_path));
        html.push_str("</h1><ul>");
        if req_path != "/" {
            html.push_str("<li><a href=\"../\">../</a></li>");
        }
        let rd = match std::fs::read_dir(&canon) {
            Ok(r) => r,
            Err(e) => return simple_response(500, "text/plain; charset=utf-8", format!("read dir: {e}")),
        };
        let mut entries = Vec::new();
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if sub.file_hide_patterns.iter().any(|p| name == *p || glob_match(p, &name)) {
                continue;
            }
            let is_dir = ent.file_type().map(|t| t.is_dir()).unwrap_or(false);
            entries.push((name, is_dir));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, is_dir) in entries {
            let suffix = if is_dir { "/" } else { "" };
            let href = format!("{}{}", percent_encoding::utf8_percent_encode(&name, percent_encoding::NON_ALPHANUMERIC), suffix);
            html.push_str(&format!("<li><a href=\"{}\">{}{}</a></li>", href, html_escape(&name), suffix));
        }
        html.push_str("</ul></body></html>");
        let mut resp = simple_response(200, "text/html; charset=utf-8", if head_only { Body::empty() } else { Body::from(html) });
        resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        return resp;
    }
    serve_file(&canon, file, meta, &parts, head_only).await
}

fn glob_match(pattern: &str, name: &str) -> bool {
    if let Ok(g) = globset::Glob::new(pattern) {
        return g.compile_matcher().is_match(name);
    }
    false
}

async fn serve_file(
    path: &std::path::Path,
    mut file: std::fs::File,
    meta: std::fs::Metadata,
    parts: &http::request::Parts,
    head_only: bool,
) -> Response<Body> {
    let len = meta.len();
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let content_type: HeaderValue = if ext.eq_ignore_ascii_case("bin") {
        HeaderValue::from_static("application/octet-stream")
    } else if ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm") {
        HeaderValue::from_static("text/html; charset=utf-8")
    } else if ext.eq_ignore_ascii_case("css") {
        HeaderValue::from_static("text/css")
    } else if ext.eq_ignore_ascii_case("js") {
        HeaderValue::from_static("application/javascript")
    } else if ext.eq_ignore_ascii_case("json") {
        HeaderValue::from_static("application/json")
    } else if ext.eq_ignore_ascii_case("svg") {
        HeaderValue::from_static("image/svg+xml")
    } else if ext.eq_ignore_ascii_case("png") {
        HeaderValue::from_static("image/png")
    } else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        HeaderValue::from_static("image/jpeg")
    } else if ext.eq_ignore_ascii_case("txt") {
        HeaderValue::from_static("text/plain; charset=utf-8")
    } else {
        let mime = mime_guess::from_path(path).first_or_octet_stream();
        HeaderValue::from_str(mime.as_ref()).unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"))
    };
    let modified = meta.modified().ok();
    let etag = format!("\"{:x}-{:x}\"", modified.and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0), len);
    if let Some(inm) = parts.headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
        if inm.trim() == etag {
            let mut resp = Response::builder().status(StatusCode::NOT_MODIFIED).body(Body::empty()).unwrap();
            resp.headers_mut().insert(header::ETAG, HeaderValue::from_str(&etag).unwrap());
            return resp;
        }
    }
    let range = parts.headers.get(header::RANGE).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
    let mut start = 0u64;
    let mut end = len.saturating_sub(1);
    let mut partial = false;
    if let Some(r) = range {
        if let Some(spec) = r.strip_prefix("bytes=") {
            let first = spec.split(',').next().unwrap_or("");
            if let Some((a, b)) = first.split_once('-') {
                if a.is_empty() {
                    if let Ok(suffix) = b.parse::<u64>() {
                        start = len.saturating_sub(suffix);
                    }
                } else if let Ok(s) = a.parse::<u64>() {
                    start = s;
                    if !b.is_empty() {
                        if let Ok(e) = b.parse::<u64>() {
                            end = e.min(len.saturating_sub(1));
                        }
                    }
                }
                if start >= len || start > end {
                    let mut resp = simple_response(416, "text/plain", "range not satisfiable");
                    resp.headers_mut().insert(header::CONTENT_RANGE, HeaderValue::from_str(&format!("bytes */{len}")).unwrap());
                    return resp;
                }
                partial = true;
            }
        }
    }
    let length = if len == 0 { 0 } else { end - start + 1 };
    let mut resp_builder = Response::builder()
        .status(if partial { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK })
        .header(header::CONTENT_TYPE, content_type)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, length.to_string())
        .header(header::ETAG, etag);
    if partial {
        resp_builder = resp_builder.header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{len}"));
    }
    if let Some(m) = modified {
        if let Ok(dt) = m.duration_since(std::time::UNIX_EPOCH) {
            let st = std::time::UNIX_EPOCH + dt;
            resp_builder = resp_builder.header(header::LAST_MODIFIED, httpdate::fmt_http_date(st));
        }
    }
    if head_only || length == 0 {
        return resp_builder.body(Body::empty()).unwrap();
    }
    if start > 0 {
        if let Err(e) = std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(start)) {
            return simple_response(500, "text/plain", format!("seek failed: {e}"));
        }
    }
    if length <= 2 * 1024 * 1024 {
        let mut buf = Vec::with_capacity(length as usize);
        let mut limited = std::io::Read::take(&mut file, length);
        if let Err(e) = std::io::Read::read_to_end(&mut limited, &mut buf) {
            return simple_response(500, "text/plain", format!("read failed: {e}"));
        }
        return resp_builder.body(Body::from(buf)).unwrap();
    }
    let tfile = tokio::fs::File::from_std(file);
    let limited = tfile.take(length);
    let stream = tokio_util::io::ReaderStream::with_capacity(limited, 64 * 1024);
    resp_builder.body(Body::from_stream(stream)).unwrap()
}

fn render_custom_text(raw: &str, client_ip: &str, remote_ip: &str) -> String {
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    raw.replace("{ClientIP}", client_ip)
        .replace("{RemoteIP}", remote_ip)
        .replace("{time}", &now)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

// -------------------- text output / redirect --------------------

async fn text_output(sub: &SubRule, _path: &str, _query: &str, client_ip: &str, remote_ip: &str) -> Response<Body> {
    let raw = &sub.custom_output_text;
    let text = if raw.contains("{ClientIP}") || raw.contains("{RemoteIP}") || raw.contains("{time}") {
        render_custom_text(raw, client_ip, remote_ip)
    } else {
        raw.clone()
    };
    let mut resp = Response::builder()
        .status(StatusCode::from_u16(sub.text_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .body(Body::from(text))
        .unwrap();
    resp.headers_mut().insert(header::CONTENT_TYPE, sub.text_content_type_value.clone());
    resp
}

async fn redirect_response(sub: &SubRule, parts: &http::request::Parts, host: &str, path: &str, query: &str, is_tls: bool) -> Response<Body> {
    let target = if !sub.custom_output_text.trim().is_empty() {
        sub.custom_output_text.clone()
    } else {
        sub.locations
            .first()
            .cloned()
            .or_else(|| sub.other().and_then(|o| o.get("RedirectURL")).and_then(|v| v.as_str()).map(|s| s.to_string()))
            .or_else(|| sub.raw.get("RedirectURL").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .unwrap_or_default()
    };
    let scheme = if is_tls { "https" } else { "http" };
    let request_uri = if query.is_empty() { path.to_string() } else { format!("{path}?{query}") };
    let mut location = target
        .replace("$scheme", scheme)
        .replace("${scheme}", scheme)
        .replace("$host", host)
        .replace("${host}", host)
        .replace("$request_uri", &request_uri)
        .replace("${request_uri}", &request_uri)
        .replace("$uri", path)
        .replace("${uri}", path);
    if location.is_empty() {
        location = "/".to_string();
    }
    if !location.contains('$') && !location.contains("://") && !location.starts_with('/') {
        location = format!("{scheme}://{location}");
    }
    if !location.contains('$') && target.ends_with('/') && path != "/" {
        location = format!("{}{}", location.trim_end_matches('/'), path);
        if !query.is_empty() {
            location.push('?');
            location.push_str(query);
        }
    }
    let status = sub
        .other()
        .and_then(|o| o.get("RedirectType"))
        .or_else(|| sub.raw.get("RedirectType"))
        .and_then(|v| v.as_str().and_then(|s| s.parse::<u16>().ok()).or_else(|| v.as_u64().map(|n| n as u16)))
        .unwrap_or(302);
    let mut resp = Response::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::FOUND))
        .header(header::LOCATION, location)
        .body(Body::empty())
        .unwrap();
    if parts.method == Method::GET || parts.method == Method::HEAD {
        // standard redirect body empty is fine
    }
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn message_gateway(sub: &SubRule, parts: http::request::Parts, body: Body) -> Response<Body> {
    let bytes = match body.collect().await {
        Ok(c) => c.to_bytes(),
        Err(e) => return simple_response(400, "text/plain", format!("read body: {e}")),
    };
    let text = String::from_utf8_lossy(&bytes);
    json_response(
        200,
        json!({
            "ret": 0,
            "received": text.len(),
            "method": parts.method.as_str(),
            "rule": sub.key,
            "message": "accepted"
        }),
    )
}

// -------------------- auth / filters --------------------

fn list_members(item: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for key in ["Members", "SubRuleList", "Rules", "IPList", "List"] {
        if let Some(arr) = item.get(key).and_then(|v| v.as_array()) {
            for m in arr {
                match m {
                    Value::String(s) => {
                        for part in s.split(['\n', ',', ' ']).map(|x| x.trim()).filter(|x| !x.is_empty()) {
                            out.push(part.to_string());
                        }
                    }
                    Value::Object(o) => {
                        for k in ["IP", "CIDR", "Value", "Address", "IPAddr", "Addr"] {
                            if let Some(s) = o.get(k).and_then(|v| v.as_str()) {
                                out.push(s.to_string());
                            }
                        }
                        if let Some(sub) = o.get("Members").and_then(|v| v.as_array()) {
                            for s in sub {
                                if let Some(s) = s.as_str() {
                                    out.push(s.to_string());
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    if let Some(s) = item.get("MemberList").and_then(|v| v.as_str()) {
        for part in s.split(['\n', ',', ' ']).map(|x| x.trim()).filter(|x| !x.is_empty()) {
            out.push(part.to_string());
        }
    }
    out
}

fn ip_in_members(ip: IpAddr, members: &[String]) -> bool {
    for m in members {
        let m = m.trim();
        if m.is_empty() || m == "*" || m == "0.0.0.0/0" || m == "::/0" {
            return true;
        }
        if let Ok(net) = m.parse::<ipnet::IpNet>() {
            if net.contains(&ip) {
                return true;
            }
        } else if let Ok(single) = m.parse::<IpAddr>() {
            if single == ip {
                return true;
            }
        } else if let Some((start, end)) = m.split_once('-') {
            if let (Ok(a), Ok(b)) = (start.trim().parse::<IpAddr>(), end.trim().parse::<IpAddr>()) {
                if ip_cmp(ip, a) >= 0 && ip_cmp(ip, b) <= 0 {
                    return true;
                }
            }
        }
    }
    false
}

fn ip_cmp(a: IpAddr, b: IpAddr) -> i8 {
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => {
            let x = u32::from(x);
            let y = u32::from(y);
            x.cmp(&y) as i8
        }
        (IpAddr::V6(x), IpAddr::V6(y)) => x.cmp(&y) as i8,
        _ => 0,
    }
}

pub(crate) fn check_ip_filter(ctx: &ProxyCtx, rule: &CompiledRule, ip_str: &str) -> Option<String> {
    let Some(ip) = parse_ip(ip_str) else { return None };
    let cfg = ctx.config.snapshot();
    let list = cfg.value.pointer("/ipfilter/list").and_then(|v| v.as_array())?;
    // global blacklist always enforced
    if let Some(g) = list.iter().find(|x| x.get("Key").and_then(|v| v.as_str()) == Some("globalblacklist")) {
        if ip_in_members(ip, &list_members(g)) {
            return Some("globalblacklist".into());
        }
    }
    if rule.ip_filter_rule.is_empty() || rule.ip_filter_rule == "disable" {
        return None;
    }
    let entry = list.iter().find(|x| {
        x.get("Key").and_then(|v| v.as_str()) == Some(rule.ip_filter_rule.as_str())
            || x.get("Name").and_then(|v| v.as_str()) == Some(rule.ip_filter_rule.as_str())
    });
    let Some(entry) = entry else { return None };
    let action = entry.get("Action").and_then(|v| v.as_u64()).unwrap_or(1);
    let matched = ip_in_members(ip, &list_members(entry));
    if action == 1 {
        if matched {
            return Some(format!("ip filter rule {}", rule.ip_filter_rule));
        }
    } else if action == 0 && !matched {
        return Some(format!("not in whitelist {}", rule.ip_filter_rule));
    }
    None
}

fn check_user_agent_filter(ctx: &ProxyCtx, sub: &SubRule, headers: &axum::http::HeaderMap) -> Option<String> {
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let mode = sub.other_str("SafeUserAgentMode");
    let cfg = ctx.config.snapshot();
    let filter = cfg.value.pointer("/webservice/userAgentFilter");
    let mode = if !mode.is_empty() {
        mode.to_string()
    } else {
        filter.and_then(|f| f.get("SafeUserAgentMode")).and_then(|v| v.as_str()).unwrap_or("blacklist").to_string()
    };
    if mode == "disable" || mode.is_empty() {
        return None;
    }
    let mut patterns: Vec<String> = Vec::new();
    if let Some(arr) = filter.and_then(|f| f.get("UserAgentfilter")).and_then(|v| v.as_array()) {
        patterns.extend(arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())));
    }
    if let Some(arr) = sub.raw.get("UserAgentfilter").and_then(|v| v.as_array()) {
        patterns.extend(arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())));
    }
    if patterns.is_empty() {
        return None;
    }
    let matched = patterns.iter().any(|p| {
        if let Ok(re) = regex::Regex::new(p) {
            re.is_match(ua)
        } else {
            ua.contains(p)
        }
    });
    if mode == "blacklist" && matched {
        Some("user agent blocked".into())
    } else if mode == "whitelist" && !matched {
        Some("user agent not allowed".into())
    } else {
        None
    }
}

pub(crate) fn auth_lines(sub: &SubRule, ctx: &ProxyCtx) -> Vec<(String, String)> {
    let mut lines = Vec::new();
    let raw_list = sub.basic_user_list.clone();
    let mut texts = vec![raw_list];
    if let Some(g) = ctx.config.snapshot().value.pointer("/base/LocalAuthLoginUserList").and_then(|v| v.as_array()) {
        for u in g {
            if let (Some(a), Some(p)) = (u.get("Account").or_else(|| u.get("Username")).and_then(|v| v.as_str()), u.get("Password").and_then(|v| v.as_str())) {
                lines.push((a.to_string(), p.to_string()));
            }
        }
    }
    for text in texts.drain(..) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some((u, p)) = line.split_once(':') {
                lines.push((u.trim().to_string(), p.trim().to_string()));
            }
        }
    }
    if lines.is_empty() {
        let cfg = ctx.config.snapshot();
        if let Some(g) = cfg.base().get("LocalAuthLoginUserList").and_then(|v| v.as_array()) {
            for u in g {
                if let (Some(a), Some(p)) = (u.get("Account").or_else(|| u.get("Username")).and_then(|v| v.as_str()), u.get("Password").and_then(|v| v.as_str())) {
                    lines.push((a.to_string(), p.to_string()));
                }
            }
        }
    }
    lines
}

fn check_basic_auth(req: &Request<Body>, sub: &SubRule, ctx: &ProxyCtx) -> Option<Response<Body>> {
    let users = auth_lines(sub, ctx);
    let header = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
    let mut ok = false;
    if let Some(b64) = header.strip_prefix("Basic ").or_else(|| header.strip_prefix("basic ")) {
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
            let text = String::from_utf8_lossy(&decoded);
            if let Some((u, p)) = text.split_once(':') {
                ok = users.iter().any(|(au, ap)| au == u && ap == p);
            }
        }
    }
    if ok {
        return None;
    }
    let mut resp = simple_response(401, "text/plain; charset=utf-8", "Unauthorized");
    resp.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"Lucky\""));
    Some(resp)
}

async fn check_webauth(req: &mut Request<Body>, sub: &SubRule, ctx: &ProxyCtx) -> Option<Response<Body>> {
    let cookie_name = "lucky_webauth";
    let path = req.uri().path().to_string();
    let prefix = {
        let p = sub.other_str("WebAuthPathPrefix");
        if p.is_empty() { "/__6c75636b79_webauth__".to_string() } else { p.to_string() }
    };
    if let Some(raw_cookie) = req.headers().get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for pair in raw_cookie.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=') {
                if k == cookie_name {
                    if let Some(s) = ctx.webauth_sessions.get(v) {
                        if s.sub_key == sub.key && s.expires > crate::util::now_unix() as i64 {
                            return None;
                        }
                    }
                }
            }
        }
    }
    let users = auth_lines(sub, ctx);
    if path.starts_with(&prefix) {
        if req.method() == Method::POST {
            let body = match req.body_mut().collect().await {
                Ok(b) => b.to_bytes(),
                Err(_) => return Some(simple_response(400, "text/plain", "bad body")),
            };
            let text = String::from_utf8_lossy(&body);
            let mut user = String::new();
            let mut pass = String::new();
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                user = v.get("username").or_else(|| v.get("account")).and_then(|x| x.as_str()).unwrap_or("").to_string();
                pass = v.get("password").and_then(|x| x.as_str()).unwrap_or("").to_string();
            } else {
                for pair in text.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        let v = percent_encoding::percent_decode_str(v).decode_utf8_lossy().to_string();
                        if k == "username" || k == "account" { user = v; } else if k == "password" { pass = v; }
                    }
                }
            }
            let valid = users.iter().any(|(u, p)| u == &user && p == &pass);
            if valid {
                let token = crate::util::random_key(32);
                ctx.webauth_sessions.insert(token.clone(), WebAuthSession {
                    sub_key: sub.key.clone(),
                    user,
                    expires: crate::util::now_unix() as i64 + 3600 * 12,
                });
                let mut resp = Response::builder()
                    .status(StatusCode::FOUND)
                    .header(header::LOCATION, "/")
                    .header(header::SET_COOKIE, format!("{cookie_name}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200"))
                    .body(Body::empty())
                    .unwrap();
                resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                return Some(resp);
            }
            return Some(simple_response(401, "text/html; charset=utf-8", "<h3>Invalid credentials</h3>"));
        }
        let html = format!(
            "<!doctype html><html><head><meta charset=utf-8><title>Lucky WebAuth</title></head><body><h3>Sign in</h3><form method=post action=\"{prefix}\"><input name=username placeholder=Username><input name=password type=password placeholder=Password><button type=submit>Login</button></form></body></html>"
        );
        return Some(simple_response(200, "text/html; charset=utf-8", html));
    }
    Some(simple_response(401, "text/html; charset=utf-8", format!("<!doctype html><html><body><h3>Authentication required</h3><a href=\"{prefix}\">Sign in</a></body></html>")))
}
