//! HTTP/3 load generator for benchmarking (QUIC + h3).
//!
//! Usage: h3_bench <addr> <sni> <url> [connections] [seconds]
//! Env:
//!   H3_BENCH_RECONNECT=1  open a fresh QUIC connection per request
//!   H3_BENCH_DELAY_MS=N   sleep N ms after each successful request
//! Prints JSON: {"connections":N,"requests":R,"errors":E,"bytes":B,"seconds":S,"rps":R/S}

use bytes::{Buf, Bytes};
use futures_util::future::poll_fn;
use http::Request;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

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
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

async fn one_request(
    send: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    template: &Request<()>,
) -> Result<u64, BoxErr> {
    let mut stream = send.send_request(template.clone()).await?;
    stream.finish().await?;
    let resp = stream.recv_response().await?;
    if !resp.status().is_success() {
        return Err(format!("status {}", resp.status()).into());
    }
    let mut total = 0u64;
    while let Some(mut chunk) = stream.recv_data().await? {
        let n = chunk.remaining();
        total += n as u64;
        chunk.advance(n);
    }
    Ok(total)
}

#[tokio::main]
async fn main() -> Result<(), BoxErr> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: h3_bench <addr> <sni> <url> [connections] [seconds]");
        std::process::exit(2);
    }
    let addr: SocketAddr = args[1].parse()?;
    let sni = args[2].clone();
    let url = args[3].clone();
    let conns: usize = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(16);
    let secs: u64 = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(2);
    let delay_ms: u64 = std::env::var("H3_BENCH_DELAY_MS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let reconnect = std::env::var("H3_BENCH_RECONNECT").map(|v| v == "1").unwrap_or(false);

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![b"h3".to_vec()];

    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto)?,
    ));
    client_cfg.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(client_cfg);

    let template = Request::builder().method("GET").uri(url).body(())?;
    let requests = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let bytes = Arc::new(AtomicU64::new(0));

    if reconnect {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(secs);
        let mut tasks = Vec::with_capacity(conns);
        for _ in 0..conns {
            let ep = endpoint.clone();
            let sni = sni.clone();
            let template = template.clone();
            let requests = requests.clone();
            let errors = errors.clone();
            let bytes = bytes.clone();
            tasks.push(tokio::spawn(async move {
                while Instant::now() < deadline {
                    let result: Result<u64, BoxErr> = async {
                        let conn = ep.connect(addr, &sni)?.await?;
                        let (mut driver, mut send) =
                            h3::client::new(h3_quinn::Connection::new(conn)).await?;
                        let driver_task = tokio::spawn(async move {
                            let _ = poll_fn(|cx| driver.poll_close(cx)).await;
                        });
                        let r = one_request(&mut send, &template).await;
                        driver_task.abort();
                        r
                    }
                    .await;
                    match result {
                        Ok(n) => {
                            requests.fetch_add(1, Ordering::Relaxed);
                            bytes.fetch_add(n, Ordering::Relaxed);
                        }
                        Err(e) => {
                            errors.fetch_add(1, Ordering::Relaxed);
                            if errors.load(Ordering::Relaxed) <= 3 {
                                eprintln!("request error: {e}");
                            }
                        }
                    }
                }
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
        let elapsed = start.elapsed().as_secs_f64();
        endpoint.close(0u32.into(), b"bye");
        let reqs = requests.load(Ordering::Relaxed);
        let errs = errors.load(Ordering::Relaxed);
        let total_bytes = bytes.load(Ordering::Relaxed);
        println!(
            "{{\"connections\":{},\"requests\":{},\"errors\":{},\"bytes\":{},\"seconds\":{:.3},\"rps\":{:.1}}}",
            conns, reqs, errs, total_bytes, elapsed, reqs as f64 / elapsed
        );
        return Ok(());
    }

    let mut drivers = Vec::new();
    let mut senders = Vec::new();
    for _ in 0..conns {
        let conn = endpoint.connect(addr, &sni)?.await?;
        let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
        drivers.push(tokio::spawn(async move {
            let _ = poll_fn(|cx| driver.poll_close(cx)).await;
        }));
        senders.push(send_request);
    }

    let start = Instant::now();
    let deadline = start + Duration::from_secs(secs);
    let mut tasks = Vec::with_capacity(conns);
    for mut send in senders {
        let requests = requests.clone();
        let errors = errors.clone();
        let bytes = bytes.clone();
        let template = template.clone();
        tasks.push(tokio::spawn(async move {
            while Instant::now() < deadline {
                let result = one_request(&mut send, &template).await;
                match result {
                    Ok(n) => {
                        requests.fetch_add(1, Ordering::Relaxed);
                        bytes.fetch_add(n, Ordering::Relaxed);
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                    }
                    Err(e) => {
                        errors.fetch_add(1, Ordering::Relaxed);
                        if errors.load(Ordering::Relaxed) <= 3 {
                            eprintln!("request error: {e}");
                        }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                }
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    let elapsed = start.elapsed().as_secs_f64();
    for d in drivers {
        d.abort();
    }
    endpoint.close(0u32.into(), b"bye");
    let reqs = requests.load(Ordering::Relaxed);
    let errs = errors.load(Ordering::Relaxed);
    let total_bytes = bytes.load(Ordering::Relaxed);
    println!(
        "{{\"connections\":{},\"requests\":{},\"errors\":{},\"bytes\":{},\"seconds\":{:.3},\"rps\":{:.1}}}",
        conns, reqs, errs, total_bytes, elapsed, reqs as f64 / elapsed
    );
    Ok(())
}
