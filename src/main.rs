#![recursion_limit = "512"]
use anyhow::Context;
use lucky_rs::api::build_router;
use lucky_rs::state::AppState;
use axum::response::IntoResponse;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,lucky_rs=info")))
        .with_target(false)
        .init();

    let args: Vec<String> = std::env::args().collect();
    let mut data_dir = PathBuf::from(env_or("LUCKY_DATA_DIR", "./data"));
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-cd" | "--config-dir" | "-c" => {
                if i + 1 < args.len() {
                    data_dir = PathBuf::from(&args[i + 1]);
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    let web_dir = PathBuf::from(env_or("LUCKY_WEB_DIR", "./web"));
    let listen_override = std::env::var("LUCKY_LISTEN").ok();
    let state = AppState::new(data_dir.clone(), web_dir, listen_override.clone()).await?;
    let app = build_router(state.clone());

    // Determine admin listen address and TLS mode from config + env overrides.
    let cfg = state.config.snapshot();
    let base = cfg.base();
    let cfg_ip = base.get("AdminWebListenIP").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let cfg_port = base.get("AdminWebListenPort").and_then(|v| v.as_u64()).unwrap_or(16601) as u16;
    let mut addr_str = listen_override.unwrap_or_else(|| {
        if cfg_ip.is_empty() {
            format!("0.0.0.0:{cfg_port}")
        } else if cfg_ip.contains(':') && !cfg_ip.starts_with('[') {
            format!("[{cfg_ip}]:{cfg_port}")
        } else {
            format!("{cfg_ip}:{cfg_port}")
        }
    });
    if !addr_str.contains(':') {
        addr_str = format!("0.0.0.0:{addr_str}");
    }
    let addr: SocketAddr = addr_str.parse().with_context(|| format!("invalid listen address {addr_str}"))?;
    let cfg_tls = base.get("AdminWebListenTLS").and_then(|v| v.as_bool()).unwrap_or(false);
    let tls_enabled = match std::env::var("LUCKY_TLS") {
        Ok(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        Err(_) => cfg_tls,
    };

    let listener = bind_admin_listener(addr)?;
    state.logs.info("system", format!("Lucky RS 3.10.0 admin web listening on {} (tls={tls_enabled})", addr));

    if let Some(https_addr_str) = std::env::var("LUCKY_HTTPS_LISTEN").ok().filter(|v| !v.trim().is_empty()) {
        let mut https_addr_str = https_addr_str.trim().to_string();
        if !https_addr_str.contains(':') {
            https_addr_str = format!("0.0.0.0:{https_addr_str}");
        }
        let https_addr: SocketAddr = https_addr_str.parse().with_context(|| format!("invalid HTTPS listen address {https_addr_str}"))?;
        let https_listener = bind_admin_listener(https_addr)?;
        let https_acceptor = make_tls_acceptor(&data_dir)?;
        state.logs.info("system", format!("Lucky RS 3.10.0 admin web listening on {} (tls=true, https sidecar)", https_addr));
        let app_tls = app.clone();
        let state_tls = state.clone();
        tokio::spawn(async move {
            serve_tls_listener(https_listener, https_acceptor, app_tls, state_tls).await;
        });
    }

    if tls_enabled {
        let acceptor = make_tls_acceptor(&data_dir)?;
        serve_tls_listener(listener, acceptor, app, state.clone()).await;
    } else {
        loop {
            tokio::select! {
                _ = shutdown_signal() => break,
                res = listener.accept() => {
                    let (stream, peer) = match res { Ok(v) => v, Err(_) => continue };
                    let app = app.clone();
                    let state_conn = state.clone();
                    let io = hyper_util::rt::TokioIo::new(stream);
                    tokio::spawn(async move {
                        let _ = io.inner().set_nodelay(true);
                        let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                            normalize_trailing_slash(&mut req);
                            let mut req = req.map(axum::body::Body::new);
                            req.extensions_mut().insert(axum::extract::ConnectInfo(peer));
                            let app = app.clone();
                            let state = state_conn.clone();
                            async move {
                                use tower::ServiceExt;
                                if let Some(resp) = apply_safe_url(&state, &mut req) {
                                    return Ok::<_, std::convert::Infallible>(resp);
                                }
                                let resp = app.oneshot(req).await.unwrap();
                                Ok::<_, std::convert::Infallible>(resp)
                            }
                        });
                        let _ = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                            .serve_connection_with_upgrades(io, svc)
                            .await;
                    });
                }
            }
        }
    }
    state.logs.info("system", "shutting down");
    Ok(())
}

fn bind_admin_listener(addr: SocketAddr) -> anyhow::Result<TcpListener> {
    let domain = if addr.is_ipv6() { socket2::Domain::IPV6 } else { socket2::Domain::IPV4 };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(4096)?;
    Ok(TcpListener::from_std(sock.into())?)
}

fn make_tls_acceptor(data_dir: &std::path::Path) -> anyhow::Result<tokio_rustls::TlsAcceptor> {
    let (cert_pem, key_pem) = load_or_generate_admin_cert(data_dir)?;
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())?.ok_or_else(|| anyhow::anyhow!("invalid TLS private key"))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg)))
}

async fn serve_tls_listener(listener: TcpListener, acceptor: tokio_rustls::TlsAcceptor, app: axum::Router, state: Arc<AppState>) {
    loop {
        tokio::select! {
            _ = shutdown_signal() => break,
            res = listener.accept() => {
                let (stream, peer) = match res { Ok(v) => v, Err(_) => continue };
                let acceptor = acceptor.clone();
                let app = app.clone();
                let state_conn = state.clone();
                tokio::spawn(async move {
                    let _ = stream.set_nodelay(true);
                    match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
                        Ok(Ok(tls_stream)) => {
                            let io = hyper_util::rt::TokioIo::new(tls_stream);
                            let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                                normalize_trailing_slash(&mut req);
                                let mut req = req.map(axum::body::Body::new);
                                req.extensions_mut().insert(axum::extract::ConnectInfo(peer));
                                let app = app.clone();
                                let state = state_conn.clone();
                                async move {
                                    use tower::ServiceExt;
                                    if let Some(resp) = apply_safe_url(&state, &mut req) {
                                        return Ok::<_, std::convert::Infallible>(resp);
                                    }
                                    let resp = app.oneshot(req).await.unwrap();
                                    Ok::<_, std::convert::Infallible>(resp)
                                }
                            });
                            let _ = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                                .serve_connection_with_upgrades(io, svc)
                                .await;
                        }
                        _ => {}
                    }
                });
            }
        }
    }
}

fn apply_safe_url<B>(state: &Arc<AppState>, req: &mut hyper::Request<B>) -> Option<axum::response::Response> {
    let cfg = state.config.snapshot();
    let safe = lucky_rs::config::normalize_safe_url(
        cfg.base().get("SafeURL").and_then(|v| v.as_str()).unwrap_or(""),
    );
    if safe.is_empty() {
        return None;
    }
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(|q| q.to_string());
    let new_path = if path == safe {
        "/".to_string()
    } else if let Some(rest) = path.strip_prefix(&format!("{safe}/")) {
        format!("/{rest}")
    } else {
        return Some((axum::http::StatusCode::NOT_FOUND, "Are you ok？\n").into_response());
    };
    req.extensions_mut().insert(lucky_rs::thirdparty::SafeVia(true));
    let uri = match query {
        Some(q) if !q.is_empty() => format!("{new_path}?{q}"),
        _ => new_path,
    };
    if let Ok(parsed) = uri.parse() {
        *req.uri_mut() = parsed;
    }
    None
}

fn normalize_trailing_slash<B>(req: &mut hyper::Request<B>) {
    let path = req.uri().path().to_string();
    if path.len() <= 1 || !path.ends_with('/') || path == "/lucky/" {
        return;
    }
    let trimmed = path.trim_end_matches('/');
    let trimmed = if trimmed.is_empty() { "/" } else { trimmed };
    let new_uri = match req.uri().query() {
        Some(q) if !q.is_empty() => format!("{trimmed}?{q}"),
        _ => trimmed.to_string(),
    };
    if let Ok(uri) = new_uri.parse() {
        *req.uri_mut() = uri;
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn load_or_generate_admin_cert(data_dir: &std::path::Path) -> anyhow::Result<(String, String)> {
    if let (Ok(c), Ok(k)) = (std::env::var("LUCKY_TLS_CERT"), std::env::var("LUCKY_TLS_KEY")) {
        return Ok((std::fs::read_to_string(c)?, std::fs::read_to_string(k)?));
    }
    let dir = data_dir.join("certs");
    std::fs::create_dir_all(&dir)?;
    let cert_path = dir.join("admin.crt");
    let key_path = dir.join("admin.key");
    if cert_path.exists() && key_path.exists() {
        return Ok((std::fs::read_to_string(cert_path)?, std::fs::read_to_string(key_path)?));
    }
    let cert = rcgen::generate_simple_self_signed(vec![
        "localhost".into(),
        "lucky".into(),
        "127.0.0.1".into(),
        "::1".into(),
    ])?;
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    std::fs::write(&cert_path, &cert_pem)?;
    std::fs::write(&key_path, &key_pem)?;
    Ok((cert_pem, key_pem))
}
