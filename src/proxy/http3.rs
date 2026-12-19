use crate::proxy::tls::DynamicCertResolver;
use crate::proxy::{handler, CompiledRule, ProxyCtx};
use arc_swap::ArcSwap;
use axum::body::Body;
use axum::http::{HeaderValue, Method, Request, Response, StatusCode};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::StreamExt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{debug, info, warn};

fn is_forbidden_h3_header(name: &axum::http::HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
    )
}

fn env_bool(name: &str, default: bool) -> bool {
    match std::env::var(name).ok().as_deref() {
        Some("1") | Some("true") | Some("TRUE") | Some("yes") | Some("on") => true,
        Some("0") | Some("false") | Some("FALSE") | Some("no") | Some("off") => false,
        _ => default,
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.trim().parse::<u64>().ok()).filter(|v| *v > 0).unwrap_or(default)
}

fn h3_builder() -> h3::server::Builder {
    let mut builder = h3::server::builder();
    builder
        .max_field_section_size(64 * 1024)
        .send_grease(true)
        .max_buffered_extension_streams(64)
        .enable_extended_connect(true)
        .enable_datagram(env_bool("LUCKY_HTTP3_DATAGRAM", true));
    builder
}

fn build_transport_config(port: u16) -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(512u32.into());
    transport.max_concurrent_uni_streams(128u32.into());
    let idle_secs = env_u64("LUCKY_HTTP3_IDLE_SECS", 30);
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(idle_secs)) {
        transport.max_idle_timeout(Some(idle));
    }
    // Large flow-control windows for high-throughput links, and ACK frequency extension.
    transport.stream_receive_window(quinn::VarInt::from_u32(8 * 1024 * 1024));
    transport.receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024));
    transport.send_window(16 * 1024 * 1024);
    transport.send_fairness(false);
    transport.keep_alive_interval(Some(Duration::from_secs(env_u64(
        "LUCKY_HTTP3_KEEPALIVE_SECS",
        5,
    ))));
    transport.ack_frequency_config(Some(quinn::AckFrequencyConfig::default()));
    // Path MTU discovery + UDP GSO (quinn-udp also opportunistically enables GRO).
    transport.mtu_discovery_config(Some(quinn::MtuDiscoveryConfig::default()));
    transport.enable_segmentation_offload(env_bool("LUCKY_HTTP3_GSO", true));
    // Keep QUIC datagrams available for HTTP/3 DATAGRAM / extended CONNECT.
    if env_bool("LUCKY_HTTP3_DATAGRAM", true) {
        transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
        transport.datagram_send_buffer_size(4 * 1024 * 1024);
    }
    let cc = std::env::var("LUCKY_HTTP3_CC").unwrap_or_else(|_| "bbr".to_string());
    match cc.trim().to_ascii_lowercase().as_str() {
        "cubic" => {
            transport.congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()));
        }
        "reno" | "newreno" | "new_reno" => {
            transport.congestion_controller_factory(Arc::new(quinn::congestion::NewRenoConfig::default()));
        }
        _ => {
            transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
    }
    // Optional qlog capture: LUCKY_HTTP3_QLOG_DIR=/path (one trace per listener port).
    if let Ok(dir) = std::env::var("LUCKY_HTTP3_QLOG_DIR") {
        if !dir.trim().is_empty() {
            let dir = std::path::PathBuf::from(dir);
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join(format!("lucky-http3-{port}.sqlog"));
            match std::fs::OpenOptions::new().create(true).append(true).open(&path) {
                Ok(file) => {
                    let mut qc = quinn::QlogConfig::default();
                    qc.writer(Box::new(file));
                    qc.title(Some(format!("lucky-rs HTTP/3 listener on port {port}")));
                    if let Some(stream) = qc.into_stream() {
                        transport.qlog_stream(Some(stream));
                        info!("http3 qlog enabled: {}", path.display());
                    }
                }
                Err(e) => warn!("http3 qlog open {} failed: {e}", path.display()),
            }
        }
    }
    Arc::new(transport)
}

/// Runs a QUIC/HTTP-3 endpoint on `addr` for one TLS-enabled web service rule.
pub async fn run_quic_listener(
    addr: SocketAddr,
    resolver: Arc<DynamicCertResolver>,
    handle: Arc<ArcSwap<CompiledRule>>,
    ctx: Arc<ProxyCtx>,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut crypto = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow::anyhow!("tls config error: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    // Accept TLS 1.3 0-RTT early data. Non-idempotent requests received in 0-RTT are rejected
    // with 425 Too Early below to prevent replay.
    crypto.max_early_data_size = u32::MAX;
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
        .map_err(|e| anyhow::anyhow!("quic tls config error: {e}"))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let transport = build_transport_config(addr.port());
    server_config.transport_config(transport);
    server_config.retry_token_lifetime(Duration::from_secs(env_u64("LUCKY_HTTP3_RETRY_TOKEN_SECS", 15)));
    let retry_enabled = env_bool("LUCKY_HTTP3_RETRY", true);
    let endpoint = quinn::Endpoint::server(server_config, addr)
        .map_err(|e| anyhow::anyhow!("udp bind {addr} failed: {e}"))?;
    let cc = std::env::var("LUCKY_HTTP3_CC").unwrap_or_else(|_| "bbr".to_string());
    info!(
        "http3 listener ready on {addr} (cc={}, 0rtt=on, retry={}, gso={}, mtud=on, ack_freq=on, datagram={})",
        cc.trim().to_ascii_lowercase(),
        retry_enabled,
        env_bool("LUCKY_HTTP3_GSO", true),
        env_bool("LUCKY_HTTP3_DATAGRAM", true)
    );

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break; };
                if retry_enabled && incoming.may_retry() {
                    let peer = incoming.remote_address();
                    match incoming.retry() {
                        Ok(()) => {
                            debug!("http3 sent address-validation retry to {peer}");
                            continue;
                        }
                        Err(e) => {
                            debug!("http3 retry to {peer} failed: {e}");
                            continue;
                        }
                    }
                }
                let handle = handle.clone();
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    let conn = match incoming.await {
                        Ok(c) => c,
                        Err(e) => {
                            debug!("http3 handshake failed: {e}");
                            return;
                        }
                    };
                    let peer = conn.remote_address();
                    let transport = h3_quinn::Connection::new(conn);
                    let mut h3_conn = match h3_builder().build(transport).await {
                        Ok(c) => c,
                        Err(e) => {
                            debug!("http3 connection setup failed: {e}");
                            return;
                        }
                    };
                    loop {
                        match h3_conn.accept().await {
                            Ok(Some(resolver)) => {
                                let handle = handle.clone();
                                let ctx = ctx.clone();
                                tokio::spawn(async move {
                                    let (req, mut stream) = match resolver.resolve_request().await {
                                        Ok(v) => v,
                                        Err(e) => {
                                            debug!("http3 request resolve failed: {e}");
                                            return;
                                        }
                                    };
                                    // RFC 8470: reject non-idempotent requests that arrived in 0-RTT.
                                    let is_0rtt = stream.is_0rtt();
                                    if is_0rtt
                                        && !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS)
                                    {
                                        let mut h3_resp = Response::builder()
                                            .status(StatusCode::TOO_EARLY)
                                            .body(())
                                            .unwrap();
                                        h3_resp.headers_mut().insert(
                                            axum::http::header::CONTENT_TYPE,
                                            HeaderValue::from_static("text/plain; charset=utf-8"),
                                        );
                                        if stream.send_response(h3_resp).await.is_ok() {
                                            let _ = stream
                                                .send_data(Bytes::from_static(
                                                    b"425 Too Early: non-idempotent 0-RTT request rejected",
                                                ))
                                                .await;
                                            let _ = stream.finish().await;
                                        }
                                        debug!("http3 rejected non-idempotent 0-RTT request from {peer}");
                                        return;
                                    }
                                    let (parts, ()) = req.into_parts();
                                    let mut body_buf = BytesMut::new();
                                    loop {
                                        match stream.recv_data().await {
                                            Ok(Some(data)) => {
                                                body_buf.extend_from_slice(data.chunk());
                                            }
                                            Ok(None) => break,
                                            Err(e) => {
                                                debug!("http3 request body error: {e}");
                                                break;
                                            }
                                        }
                                    }
                                    let req = Request::from_parts(parts, Body::from(body_buf.freeze()));
                                    let resp = match handler::handle_http(req, handle, ctx, true, Some(peer)).await {
                                        Ok(r) => r,
                                        Err(_) => Response::builder()
                                            .status(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
                                            .body(Body::empty())
                                            .unwrap(),
                                    };
                                    let (rparts, rbody) = resp.into_parts();
                                    let mut h3_resp = Response::builder()
                                        .status(rparts.status)
                                        .body(())
                                        .unwrap();
                                    for (name, value) in rparts.headers.iter() {
                                        if is_forbidden_h3_header(name) {
                                            continue;
                                        }
                                        h3_resp.headers_mut().append(name.clone(), value.clone());
                                    }
                                    if let Err(e) = stream.send_response(h3_resp).await {
                                        debug!("http3 send response failed: {e}");
                                        return;
                                    }
                                    let mut body_stream = rbody.into_data_stream();
                                    while let Some(chunk) = body_stream.next().await {
                                        match chunk {
                                            Ok(b) => {
                                                if !b.is_empty() && stream.send_data(b).await.is_err() {
                                                    return;
                                                }
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                    let _ = stream.finish().await;
                                });
                            }
                            Ok(None) => break,
                            Err(e) => {
                                debug!("http3 connection error: {e}");
                                break;
                            }
                        }
                    }
                });
            }
        }
    }
    endpoint.close(0u32.into(), b"shutdown");
    info!("http3 listener stopped on {addr}");
    Ok(())
}
