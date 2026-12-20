use arc_swap::ArcSwap;
use parking_lot::RwLock;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::Value;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use tracing::{info, warn};

#[derive(Clone)]
pub struct CertEntry {
    pub names: Vec<String>,
    pub key: Arc<CertifiedKey>,
}

pub struct CertStore {
    pub fallback_key: Arc<CertifiedKey>,
    pub configured_default: Option<Arc<CertifiedKey>>,
    pub entries: Vec<CertEntry>,
}

fn self_signed() -> Arc<CertifiedKey> {
    let names = vec![
        "localhost".to_string(),
        "lucky.local".to_string(),
        "*.localhost".to_string(),
    ];
    let ck = rcgen::generate_simple_self_signed(names).expect("self signed cert");
    let cert_der = CertificateDer::from(ck.cert.der().to_vec());
    let key_der = PrivateKeyDer::try_from(ck.key_pair.serialize_der()).expect("key der");
    let signing = rustls::crypto::ring::sign::any_supported_type(&key_der).expect("signing key");
    Arc::new(CertifiedKey::new(vec![cert_der], signing))
}

pub fn parse_cert_pem(cert_pem: &str, key_pem: &str) -> anyhow::Result<Arc<CertifiedKey>> {
    let mut cr = BufReader::new(cert_pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cr).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        anyhow::bail!("no certificate in PEM");
    }
    let mut kr = BufReader::new(key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut kr)?
        .ok_or_else(|| anyhow::anyhow!("no private key in PEM"))?;
    let signing = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|e| anyhow::anyhow!("unsupported private key: {e}"))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing)))
}

fn names_from_cert(cert: &CertificateDer<'_>) -> Vec<String> {
    // Use x509-parser through rcgen? Simpler: try webpki? We'll parse with x509-parser re-exported by rcgen unavailable.
    // Fall back to empty; names can be supplied from config.
    let _ = cert;
    Vec::new()
}

impl CertStore {
    pub fn new() -> Self {
        Self { fallback_key: self_signed(), configured_default: None, entries: Vec::new() }
    }

    pub fn from_ssl_manager(mgr: &crate::ssl::SslManager) -> Self {
        let (raw_entries, default_id) = crate::ssl::certs_for_tls(mgr);
        let fallback_key = self_signed();
        let mut entries = Vec::new();
        let mut configured_default: Option<Arc<CertifiedKey>> = None;
        for (key_id, names, cert_pem, key_pem) in raw_entries {
            match parse_cert_pem(&cert_pem, &key_pem) {
                Ok(ck) => {
                    if default_id.as_deref() == Some(key_id.as_str()) {
                        configured_default = Some(ck.clone());
                    }
                    entries.push(CertEntry { names, key: ck });
                }
                Err(e) => warn!("failed to load SSL certificate {key_id}: {e:#}"),
            }
        }
        Self { fallback_key, configured_default, entries }
    }

    pub fn build(config: &Value, certs_dir: &Path) -> Self {
        let mut entries = Vec::new();
        let mut default_key: Option<Arc<CertifiedKey>> = None;
        let list = config.pointer("/ssl/list").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let default_key_id = config
            .pointer("/ssl/setting/defaultCertificateKey")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        for item in list {
            let enable = item.get("Enable").and_then(|v| v.as_bool()).unwrap_or(true);
            if !enable {
                continue;
            }
            let key_id = item.get("Key").and_then(|v| v.as_str()).unwrap_or("");
            let cert_pem = item
                .get("CertPEM")
                .or_else(|| item.get("Cert"))
                .or_else(|| item.get("Certificate"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| {
                    let p = certs_dir.join(format!("{key_id}.crt"));
                    std::fs::read_to_string(p).ok()
                });
            let key_pem = item
                .get("KeyPEM")
                .or_else(|| item.get("PrivateKey"))
                .or_else(|| item.get("PrivateKeyPEM"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| {
                    let p = certs_dir.join(format!("{key_id}.key"));
                    std::fs::read_to_string(p).ok()
                });
            let (Some(cert_pem), Some(key_pem)) = (cert_pem, key_pem) else { continue };
            let cert_pem = cert_pem.replace("\\n", "\n");
            let key_pem = key_pem.replace("\\n", "\n");
            match parse_cert_pem(&cert_pem, &key_pem) {
                Ok(ck) => {
                    let mut names: Vec<String> = Vec::new();
                    if let Some(domains) = item.pointer("/CertsInfo/Domains").and_then(|v| v.as_array()) {
                        for d in domains {
                            if let Some(s) = d.as_str() {
                                names.push(s.to_lowercase());
                            }
                        }
                    }
                    if let Some(extra) = item.get("Domains").and_then(|v| v.as_array()) {
                        for d in extra {
                            if let Some(s) = d.as_str() {
                                names.push(s.to_lowercase());
                            }
                        }
                    }
                    if names.is_empty() {
                        names.push("*".to_string());
                    }
                    let entry = CertEntry { names, key: ck.clone() };
                    if key_id == default_key_id {
                        default_key = Some(ck);
                    }
                    entries.push(entry);
                }
                Err(e) => warn!("failed to load certificate {key_id}: {e:#}"),
            }
        }
        if let Some(dk) = default_key {
            Self { fallback_key: self_signed(), configured_default: Some(dk), entries }
        } else {
            Self { fallback_key: self_signed(), configured_default: None, entries }
        }
    }

    pub fn resolve_name(&self, sni: Option<&str>) -> Option<Arc<CertifiedKey>> {
        // Official/restored semantics: an explicit defaultCertificateKey takes
        // precedence for every SNI, then exact/wildcard SNI match, then first
        // enabled certificate, then the generated self-signed fallback.
        if let Some(d) = &self.configured_default {
            return Some(d.clone());
        }
        if let Some(sni) = sni {
            let sni = sni.trim_end_matches('.').to_lowercase();
            if !sni.is_empty() {
                for e in &self.entries {
                    if e.names.iter().any(|n| n == &sni) {
                        return Some(e.key.clone());
                    }
                }
                for e in &self.entries {
                    for n in &e.names {
                        if let Some(suffix) = n.strip_prefix("*.") {
                            if sni.ends_with(&format!(".{suffix}")) || sni == suffix {
                                return Some(e.key.clone());
                            }
                        }
                    }
                }
            }
        }
        if let Some(e) = self.entries.first() {
            return Some(e.key.clone());
        }
        Some(self.fallback_key.clone())
    }
}

pub struct DynamicCertResolver {
    store: ArcSwap<CertStore>,
}

impl DynamicCertResolver {
    pub fn new(store: CertStore) -> Arc<Self> {
        Arc::new(Self { store: ArcSwap::from_pointee(store) })
    }
    pub fn update(&self, store: CertStore) {
        let count = store.entries.len();
        self.store.store(Arc::new(store));
        info!("certificate store hot reloaded ({count} custom certificates)");
    }
    pub fn current_default(&self) -> Result<(Vec<u8>, Vec<u8>), String> {
        let _ = &self.store;
        Err("export not supported".into())
    }
}

impl std::fmt::Debug for DynamicCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicCertResolver").finish()
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let store = self.store.load();
        store.resolve_name(client_hello.server_name())
    }
}
