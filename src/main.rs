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

fn parse_bool_flag(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn join_host_port(host: &str, port: u16) -> String {
    let h = host.trim();
    if h.is_empty() || h == "0.0.0.0" || h == "::" {
        format!("0.0.0.0:{port}")
    } else if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    }
}

fn split_host_port(addr: &str) -> (String, Option<u16>) {
    let a = addr.trim();
    if let Some(rest) = a.strip_prefix('[') {
        if let Some(i) = rest.find(']') {
            let host = rest[..i].to_string();
            let port = rest[i + 1..].strip_prefix(':').and_then(|p| p.parse().ok());
            return (host, port);
        }
    }
    if let Some((host, port)) = a.rsplit_once(':') {
        if let Ok(p) = port.parse::<u16>() {
            return (host.to_string(), Some(p));
        }
    }
    (a.to_string(), None)
}

struct Cli {
    data_dir: Option<String>,
    web_dir: Option<String>,
    port: Option<u16>,
    https_port: Option<u16>,
    listen: Option<String>,
    tls: Option<bool>,
    setconf: bool,
    key: String,
    value: String,
    reset_user: bool,
    version: bool,
}

fn parse_cli(args: &[String]) -> Cli {
    let mut c = Cli {
        data_dir: None, web_dir: None, port: None, https_port: None, listen: None,
        tls: None, setconf: false, key: String::new(), value: String::new(), reset_user: false, version: false,
    };
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (a, None),
        };
        let mut next_val = |i: &mut usize| -> Option<String> {
            if let Some(v) = inline.clone() { return Some(v); }
            if *i + 1 < args.len() { *i += 1; return Some(args[*i].clone()); }
            None
        };
        match name {
            "-cd" | "--config-dir" | "-c" => { if let Some(v) = next_val(&mut i) { c.data_dir = Some(v); } }
            "-web" | "--web" => { if let Some(v) = next_val(&mut i) { c.web_dir = Some(v); } }
            "-port" | "--port" => { if let Some(v) = next_val(&mut i) { if let Ok(p) = v.parse::<u16>() { c.port = Some(p); } } }
            "-https-port" | "--https-port" => { if let Some(v) = next_val(&mut i) { if let Ok(p) = v.parse::<u16>() { c.https_port = Some(p); } } }
            "-listen" | "--listen" => { if let Some(v) = next_val(&mut i) { c.listen = Some(v); } }
            "-tls" | "--tls" => {
                if let Some(v) = inline.clone() {
                    c.tls = parse_bool_flag(&v);
                } else if i + 1 < args.len() && parse_bool_flag(&args[i + 1]).is_some() {
                    i += 1; c.tls = parse_bool_flag(&args[i]);
                } else { c.tls = Some(true); }
            }
            "-setconf" | "--setconf" => {
                c.setconf = inline.as_deref().and_then(parse_bool_flag).unwrap_or(true);
            }
            "-key" | "--key" => { if let Some(v) = next_val(&mut i) { c.key = v; } }
            "-value" | "--value" => { if let Some(v) = next_val(&mut i) { c.value = v; } }
            "-rResetUser" | "--rResetUser" => { c.reset_user = true; }
            "-version" | "--version" => { c.version = true; }
            _ => {}
        }
        i += 1;
    }
    c
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,lucky_rs=info")))
        .with_target(false)
        .init();

    let args: Vec<String> = std::env::args().collect();
    let cli = parse_cli(&args[1..]);
    if cli.version {
        println!("Lucky {} (Rust)", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let data_dir = PathBuf::from(
        cli.data_dir.clone().unwrap_or_else(|| env_or("LUCKY_DATA_DIR", "./data")),
    );
    let web_dir = PathBuf::from(
        cli.web_dir.clone().unwrap_or_else(|| env_or("LUCKY_WEB_DIR", "./web")),
    );

    // Offline maintenance flags compatible with restored-go/official CLI.
    if cli.setconf || cli.reset_user {
        let cfg = lucky_rs::config::ConfigManager::new(data_dir.join("lucky.json")).await?;
        if cli.reset_user {
            let res = cfg
                .update(|root| {
                    lucky_rs::config::ConfigManager::set_admin_password(root, "666");
                    lucky_rs::config::ConfigManager::set_admin_account(root, "666");
                    Ok(())
                })
                .await;
            if let Err(e) = res {
                eprintln!("reset user error: {e:#}");
                std::process::exit(1);
            }
            println!("admin account/password reset to 666/666");
            return Ok(());
        }
        let key = cli.key.trim().to_string();
        if key.is_empty() {
            eprintln!("SetConfigure error: empty key");
            std::process::exit(1);
        }
        let value = cli.value.clone();
        let key_for_print = key.clone();
        let res = cfg
            .update(move |root| {
                match key.as_str() {
                    "AdminAccount" => lucky_rs::config::ConfigManager::set_admin_account(root, &value),
                    "AdminPassword" => lucky_rs::config::ConfigManager::set_admin_password(root, &value),
                    "SafeURL" => {
                        let norm = lucky_rs::config::normalize_safe_url(&value);
                        let base = root.as_object_mut().map(|o| o.entry("base".to_string()).or_insert_with(|| serde_json::json!({})));
                        if let Some(b) = base.and_then(|v| v.as_object_mut()) { b.insert("SafeURL".into(), serde_json::json!(norm)); }
                    }
                    other => {
                        let v = if value == "true" || value == "false" {
                            serde_json::json!(value == "true")
                        } else if let Ok(n) = value.parse::<i64>() {
                            serde_json::json!(n)
                        } else {
                            serde_json::json!(value)
                        };
                        let base = root.as_object_mut().map(|o| o.entry("base".to_string()).or_insert_with(|| serde_json::json!({})));
                        if let Some(b) = base.and_then(|v| v.as_object_mut()) { b.insert(other.to_string(), v); }
                    }
                }
                Ok(())
            })
            .await;
        match res {
            Ok(_) => println!("SetConfigure ok: {key_for_print}"),
            Err(e) => {
                eprintln!("SetConfigure error: {e:#}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    let env_listen = std::env::var("LUCKY_LISTEN").ok().filter(|v| !v.trim().is_empty());
    let state = AppState::new(data_dir.clone(), web_dir, env_listen.clone()).await?;
    let app = build_router(state.clone());

    // Determine the HTTP listener and optional HTTPS sidecar. This mirrors the
    // official/restored-go CLI (-port, -https-port, -listen, -tls, -web, -cd).
    let cfg = state.config.snapshot();
    let base = cfg.base();
    let cfg_ip = base.get("AdminWebListenIP").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let cfg_port = base.get("AdminWebListenPort").and_then(|v| v.as_u64()).unwrap_or(16601) as u16;
    let cfg_https_port = base.get("AdminWebListenHttpsPort").and_then(|v| v.as_u64()).unwrap_or(cfg_port.saturating_add(1) as u64) as u16;

    let (listen_host, http_addr_str) = if let Some(el) = env_listen.as_ref() {
        let (h, p) = split_host_port(el);
        let port = p.unwrap_or(cfg_port);
        let mut a = el.trim().to_string();
        if !el.contains(':') { a = format!("0.0.0.0:{}", el.trim()); }
        (h, a)
    } else {
        let host = cli.listen.clone().filter(|s| !s.is_empty()).or_else(|| if cfg_ip.is_empty() { None } else { Some(cfg_ip.clone()) }).unwrap_or_else(|| "0.0.0.0".into());
        let port = cli.port.unwrap_or(cfg_port);
        let addr = join_host_port(&host, port);
        (host, addr)
    };
    let addr: SocketAddr = http_addr_str.parse().with_context(|| format!("invalid listen address {http_addr_str}"))?;
    let actual_http_port = addr.port();
    let tls_enabled = cli.tls.or_else(|| std::env::var("LUCKY_TLS").ok().and_then(|v| parse_bool_flag(&v))).unwrap_or(true);

    let https_addr: Option<SocketAddr> = if let Some(explicit) = std::env::var("LUCKY_HTTPS_LISTEN").ok().filter(|v| !v.trim().is_empty()) {
        let mut s = explicit.trim().to_string();
        if !s.contains(':') { s = format!("0.0.0.0:{s}"); }
        Some(s.parse().with_context(|| format!("invalid HTTPS listen address {s}"))?)
    } else if tls_enabled {
        let https_host = cli.listen.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| if env_listen.is_some() || cfg_ip.is_empty() { "0.0.0.0".into() } else { cfg_ip.clone() });
        let https_port = cli.https_port.unwrap_or_else(|| {
            if cli.port.is_some() || env_listen.is_some() { actual_http_port.saturating_add(1) } else { cfg_https_port }
        });
        Some(join_host_port(&https_host, https_port).parse().with_context(|| format!("invalid HTTPS address for port {https_port}"))?)
    } else {
        None
    };

    state.ingress.set_listen_ports(actual_http_port, https_addr.map(|a| a.port()).unwrap_or_else(|| actual_http_port.saturating_add(1)));
    let listener = bind_admin_listener(addr)?;
    state.cron.start_scheduler();
    state.logs.info("system", format!("Lucky RS 3.10.0 admin web listening on {} (tls={tls_enabled})", addr));

    if let Some(https_addr) = https_addr {
        match bind_admin_listener(https_addr) {
            Ok(https_listener) => match make_tls_acceptor(&data_dir) {
                Ok(https_acceptor) => {
                    state.logs.info("system", format!("Lucky RS 3.10.0 admin web listening on {} (tls=true, https sidecar)", https_addr));
                    let app_tls = app.clone();
                    let state_tls = state.clone();
                    tokio::spawn(async move {
                        serve_tls_listener(https_listener, https_acceptor, app_tls, state_tls).await;
                    });
                }
                Err(e) => {
                    state.logs.error("system", format!("HTTPS acceptor init failed: {e:#}"));
                }
            },
            Err(e) => {
                state.logs.error("system", format!("HTTPS listen failed on {}: {e:#}", https_addr));
            }
        }
    }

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
