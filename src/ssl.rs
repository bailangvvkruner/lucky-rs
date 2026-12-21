use crate::logs::LogStore;
use base64::Engine as _;
use bytes::Bytes;
use chrono::{DateTime, Datelike, NaiveDateTime, Timelike, Utc};
use parking_lot::Mutex;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

const DEFAULT_ACME_NAMESERVERS: &str = "doh@doh.pub\ndefault\ndoh@223.5.5.5\ndoh@1.1.1.1";
const DEFAULT_ACME_EMAIL: &str = "b4ifjrtl@acme.lucky666.cn";
const FRESH_REVISION: &str = "09e4859d8770d86d7c298e3fbcaf290176d7cf3765440b46af2982367971067e";
const ACME_LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

fn b64_std(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}
fn b64_url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}
fn unb64_std(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s.trim()))
        .map_err(|e| e.to_string())
}

pub fn random_key16() -> String {
    crate::util::random_key(16)
}

// ---------------- LKCF v2 container ----------------
const LKCF_MAGIC: &[u8; 4] = b"LKCF";
const LKCF_HEADER_SIZE: usize = 24;
const LKCF_BACKUP_SIZE: usize = 256;
const LKCF_KEY_SIZE: usize = 32;
const LKCF_NONCE_SIZE: usize = 12;
const LKCF_MIN_PAYLOAD: usize = LKCF_KEY_SIZE + LKCF_NONCE_SIZE + 16;

fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn lkcf_header_valid(h: &[u8]) -> bool {
    if h.len() < LKCF_HEADER_SIZE {
        return false;
    }
    if &h[0..4] != LKCF_MAGIC || h[4] != 2 || h[5] != 1 {
        return false;
    }
    let stored = u16::from_be_bytes([h[16], h[17]]);
    stored == crc16_xmodem(&h[0..16])
}

fn zstd_decompress_via_system(data: &[u8]) -> Result<Vec<u8>, String> {
    #[cfg(unix)]
    {
        use std::ffi::{c_char, c_int, c_void, CString};
        unsafe extern "C" {
            fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
            fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        }
        let lib_name = CString::new("libzstd.so.1").unwrap();
        let lib = unsafe { dlopen(lib_name.as_ptr(), 1) };
        if lib.is_null() {
            return Err("libzstd unavailable".into());
        }
        let get_size_sym = CString::new("ZSTD_getFrameContentSize").unwrap();
        let decomp_sym = CString::new("ZSTD_decompress").unwrap();
        let is_err_sym = CString::new("ZSTD_isError").unwrap();
        let get_size: extern "C" fn(*const c_void, usize) -> u64 = unsafe {
            std::mem::transmute(dlsym(lib, get_size_sym.as_ptr()))
        };
        let decompress: extern "C" fn(*mut c_void, usize, *const c_void, usize) -> usize = unsafe {
            std::mem::transmute(dlsym(lib, decomp_sym.as_ptr()))
        };
        let is_error: extern "C" fn(usize) -> u32 = unsafe {
            std::mem::transmute(dlsym(lib, is_err_sym.as_ptr()))
        };
        let src = data.as_ptr() as *const c_void;
        let size = get_size(src, data.len());
        let mut cap: usize = if size == u64::MAX || size == u64::MAX - 1 || size > (256u64 << 20) {
            4usize << 20
        } else {
            size as usize
        };
        if cap == 0 {
            cap = 64 << 10;
        }
        loop {
            let mut out = vec![0u8; cap];
            let n = decompress(out.as_mut_ptr() as *mut c_void, cap, src, data.len());
            if is_error(n) != 0 {
                // Retry with a larger buffer once or twice for unknown-size frames.
                if size == u64::MAX && cap < (64usize << 20) {
                    cap *= 4;
                    continue;
                }
                return Err("zstd decompress failed".into());
            }
            out.truncate(n);
            return Ok(out);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = data;
        Err("zstd unsupported".into())
    }
}

pub fn encode_lkcf(plain: &[u8]) -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let mut key_bytes = [0u8; LKCF_KEY_SIZE];
    let mut nonce_bytes = [0u8; LKCF_NONCE_SIZE];
    rng.fill(&mut key_bytes).map_err(|_| "rng".to_string())?;
    rng.fill(&mut nonce_bytes).map_err(|_| "rng".to_string())?;
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| "aes key".to_string())?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plain.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| "aes seal".to_string())?;
    let mut payload = Vec::with_capacity(LKCF_KEY_SIZE + LKCF_NONCE_SIZE + in_out.len());
    payload.extend_from_slice(&key_bytes);
    payload.extend_from_slice(&nonce_bytes);
    payload.extend_from_slice(&in_out);
    let mut header = vec![0u8; LKCF_HEADER_SIZE];
    header[0..4].copy_from_slice(LKCF_MAGIC);
    header[4] = 2;
    header[5] = 1;
    header[6] = 0;
    header[8..12].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    header[12..16].copy_from_slice(&(plain.len() as u32).to_be_bytes());
    let c16 = crc16_xmodem(&header[0..16]);
    header[16..18].copy_from_slice(&c16.to_be_bytes());
    let c32 = crc32fast::hash(&payload);
    header[18..22].copy_from_slice(&c32.to_be_bytes());
    let mut out = Vec::with_capacity(LKCF_HEADER_SIZE + payload.len() + LKCF_BACKUP_SIZE);
    out.extend_from_slice(&header);
    out.extend_from_slice(&payload);
    let mut backup = vec![0u8; LKCF_BACKUP_SIZE];
    let n = out.len().min(LKCF_BACKUP_SIZE);
    backup[..n].copy_from_slice(&out[..n]);
    out.extend_from_slice(&backup);
    Ok(out)
}

pub fn decode_lkcf(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < LKCF_HEADER_SIZE + LKCF_MIN_PAYLOAD {
        return Err(format!("lkcf file too short: {}", data.len()));
    }
    let mut header = &data[..LKCF_HEADER_SIZE];
    if !lkcf_header_valid(header) {
        if data.len() >= LKCF_BACKUP_SIZE {
            let bak = &data[data.len() - LKCF_BACKUP_SIZE..];
            if lkcf_header_valid(&bak[..LKCF_HEADER_SIZE]) {
                header = &bak[..LKCF_HEADER_SIZE];
            }
        }
    }
    if &header[0..4] != LKCF_MAGIC {
        return Err("lkcf bad magic".into());
    }
    if header[4] != 2 {
        return Err(format!("lkcf unsupported version {}", header[4]));
    }
    if u16::from_be_bytes([header[16], header[17]]) != crc16_xmodem(&header[0..16]) {
        return Err("lkcf header crc16 mismatch".into());
    }
    let payload_len = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
    if payload_len < LKCF_MIN_PAYLOAD || LKCF_HEADER_SIZE + payload_len > data.len() {
        return Err(format!("lkcf invalid payload length {payload_len} (file {})", data.len()));
    }
    let payload = &data[LKCF_HEADER_SIZE..LKCF_HEADER_SIZE + payload_len];
    let stored_crc = u32::from_be_bytes([header[18], header[19], header[20], header[21]]);
    if stored_crc != crc32fast::hash(payload) {
        return Err("lkcf payload crc32 mismatch".into());
    }
    let key_bytes = &payload[..LKCF_KEY_SIZE];
    let nonce_arr: [u8; LKCF_NONCE_SIZE] = payload[LKCF_KEY_SIZE..LKCF_KEY_SIZE + LKCF_NONCE_SIZE]
        .try_into()
        .map_err(|_| "nonce".to_string())?;
    let ciphertext = &payload[LKCF_KEY_SIZE + LKCF_NONCE_SIZE..];
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| "aes key".to_string())?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_arr);
    let mut in_out = ciphertext.to_vec();
    let plain = key
        .open_in_place(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| "lkcf aes-gcm decrypt failed".to_string())?
        .to_vec();
    if header[6] & 1 != 0 {
        zstd_decompress_via_system(&plain)
    } else {
        Ok(plain)
    }
}

fn write_file_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

pub(crate) fn write_lkcf_file(path: &Path, plain: &[u8]) -> Result<(), String> {
    let enc = encode_lkcf(plain)?;
    write_file_0600(path, &enc)
}

// ---------------- certificate parsing ----------------
fn pem_blocks(pem_bytes: &[u8]) -> std::result::Result<Vec<String>, String> {
    let text = std::str::from_utf8(pem_bytes).map_err(|_| "invalid PEM".to_string())?;
    let mut out = Vec::new();
    let mut capturing = false;
    let mut cur = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN ") && t.ends_with("-----") {
            capturing = true;
            cur.clear();
            cur.push_str(t);
            cur.push('\n');
        } else if capturing {
            cur.push_str(t);
            cur.push('\n');
            if t.starts_with("-----END ") {
                capturing = false;
                out.push(std::mem::take(&mut cur));
            }
        }
    }
    Ok(out)
}

fn utc_fmt(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

pub fn parse_ssl_certificate(cert_b64: &str, key_b64: &str) -> Result<Value, String> {
    if cert_b64.trim().is_empty() {
        return Ok(Value::Null);
    }
    let cert_raw = unb64_std(cert_b64).map_err(|e| format!("CertBase64DecodeError: {e}"))?;
    let mut cert_reader = std::io::BufReader::new(cert_raw.as_slice());
    let certs: Vec<rustls_pki_types::CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "CertBase64DecodeError: invalid PEM".to_string())?;
    let cert_der = certs
        .first()
        .ok_or_else(|| "CertBase64DecodeError: invalid PEM".to_string())?;
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der.as_ref())
        .map_err(|e| format!("CertificateParseError: {e}"))?;
    if !key_b64.trim().is_empty() {
        let key_raw = unb64_std(key_b64).map_err(|e| format!("KeyBase64DecodeError: {e}"))?;
        let mut key_reader = std::io::BufReader::new(key_raw.as_slice());
        let key_der = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|_| "KeyBase64DecodeError: invalid PEM".to_string())?
            .ok_or_else(|| "KeyBase64DecodeError: invalid PEM".to_string())?;
        let signing = rustls::crypto::ring::sign::any_supported_type(&key_der)
            .map_err(|_| "KeyBase64DecodeError: unsupported private key".to_string())?;
        let mut matched = false;
        if let Some(spki) = signing.public_key() {
            if spki.as_ref() == cert.public_key().raw {
                matched = true;
            }
        }
        if !matched {
            return Err("CertificateAndKeyMismatch".into());
        }
    }
    let mut sans: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut dns_names: Vec<String> = Vec::new();
    let mut ip_names: Vec<String> = Vec::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for gn in &san_ext.value.general_names {
            match gn {
                x509_parser::extensions::GeneralName::DNSName(d) => {
                    if !d.is_empty() {
                        dns_names.push((*d).to_string());
                    }
                }
                x509_parser::extensions::GeneralName::IPAddress(bytes) => match bytes.len() {
                    4 => ip_names.push(std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()),
                    16 => {
                        let mut arr = [0u8; 16];
                        arr.copy_from_slice(bytes);
                        ip_names.push(std::net::Ipv6Addr::from(arr).to_string());
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }
    for s in dns_names.into_iter().chain(ip_names.into_iter()) {
        if seen.insert(s.clone()) {
            sans.push(s);
        }
    }
    if sans.is_empty() {
        if let Some(cn) = cert.subject().iter_common_name().next().and_then(|a| a.as_str().ok()) {
            if !cn.is_empty() {
                sans.push(cn.to_string());
            }
        }
    }
    let digest_raw = cert_der.as_ref();
    let md5_hex = hex::encode(md5::Md5::digest(digest_raw));
    let sha1_hex = hex::encode(Sha1::digest(digest_raw));
    let sha256_hex = hex::encode(Sha256::digest(digest_raw));
    let serial_bytes = cert.raw_serial();
    let mut first_nonzero = 0usize;
    while first_nonzero + 1 < serial_bytes.len() && serial_bytes[first_nonzero] == 0 {
        first_nonzero += 1;
    }
    let serial_hex = if serial_bytes.is_empty() {
        "0".to_string()
    } else {
        let h = hex::encode(&serial_bytes[first_nonzero..]);
        let trimmed = h.trim_start_matches('0');
        if trimmed.is_empty() { "0".to_string() } else { trimmed.to_string() }
    };
    let not_before = utc_fmt(cert.validity().not_before.timestamp());
    let not_after = utc_fmt(cert.validity().not_after.timestamp());
    Ok(json!({
        "Domains": sans,
        "NotBeforeTime": not_before,
        "NotAfterTime": not_after,
        "MD5": md5_hex,
        "SHA1": sha1_hex,
        "SHA256": sha256_hex,
        "SerialNumber": serial_hex,
        "SAN": sans.join(","),
        "SANs": sans,
    }))
}

// ---------------- certificate / settings model ----------------
#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SslCert {
    #[serde(rename = "Key")] pub key: String,
    #[serde(rename = "Remark")] pub remark: String,
    #[serde(rename = "Enable")] pub enable: bool,
    #[serde(rename = "AddFrom")] pub add_from: String,
    #[serde(rename = "ExtParams")] pub ext_params: Value,
    #[serde(rename = "CertBase64")] pub cert_base64: String,
    #[serde(rename = "KeyBase64")] pub key_base64: String,
    #[serde(rename = "IssuerCertificate")] pub issuer_certificate: String,
    #[serde(rename = "MappingToPath")] pub mapping_to_path: bool,
    #[serde(rename = "MappingPath")] pub mapping_path: String,
    #[serde(rename = "MappingChangeScript")] pub mapping_change_script: String,
    #[serde(rename = "AllSyncClient")] pub all_sync_client: bool,
    #[serde(rename = "SyncClientList")] pub sync_client_list: Vec<String>,
    #[serde(rename = "AddTime")] pub add_time: String,
    #[serde(rename = "UpdateTime")] pub update_time: String,
    #[serde(rename = "AcmeErrorMsg")] pub acme_error_msg: String,
    #[serde(rename = "ACMEing")] pub acme_ing: bool,
    #[serde(rename = "ACMECancelingProcess")] pub acme_canceling: bool,
    #[serde(rename = "SyncInfo")] pub sync_info: Value,
    #[serde(skip)] pub certs_info: Option<Value>,
    #[serde(skip)] pub dynamic_ip: Option<Value>,
}

impl SslCert {
    fn to_list_item(&self) -> Value {
        json!({
            "Key": self.key,
            "Remark": self.remark,
            "Enable": self.enable,
            "AddTime": self.add_time,
            "CertsInfo": self.certs_info.clone().unwrap_or(Value::Null),
            "AddFrom": self.add_from,
            "UpdateTime": self.update_time,
            "ExtParams": if self.ext_params.is_object() { self.ext_params.clone() } else { json!({}) },
            "MappingToPath": self.mapping_to_path,
            "MappingPath": self.mapping_path,
            "MappingChangeScript": self.mapping_change_script,
            "ACMEErrMsg": self.acme_error_msg,
            "ACMEing": self.acme_ing,
            "ACMECancelingProcess": self.acme_canceling,
            "SyncInfo": self.sync_info,
        })
    }
    fn to_info_map(&self) -> Value {
        let mut m = Map::new();
        m.insert("Key".into(), json!(self.key));
        m.insert("Enable".into(), json!(self.enable));
        m.insert("AddFrom".into(), json!(self.add_from));
        m.insert(
            "ExtParams".into(),
            if self.ext_params.is_object() { self.ext_params.clone() } else { json!({}) },
        );
        m.insert("Remark".into(), json!(self.remark));
        m.insert("CertBase64".into(), json!(self.cert_base64));
        m.insert("KeyBase64".into(), json!(self.key_base64));
        m.insert("IssuerCertificate".into(), json!(self.issuer_certificate));
        m.insert("MappingToPath".into(), json!(self.mapping_to_path));
        m.insert("MappingPath".into(), json!(self.mapping_path));
        m.insert("MappingChangeScript".into(), json!(self.mapping_change_script));
        m.insert("AddTime".into(), json!(self.add_time));
        m.insert("UpdateTime".into(), json!(self.update_time));
        m.insert("AcmeErrorMsg".into(), json!(self.acme_error_msg));
        m.insert("SyncClientList".into(), if self.sync_client_list.is_empty() { Value::Null } else { json!(self.sync_client_list) });
        m.insert("AllSyncClient".into(), json!(self.all_sync_client));
        if self.add_from == "acme" && self.ext_params.get("acmeIdentifierMode").and_then(|v| v.as_str()) == Some("dynamicIP") {
            if let Some(d) = &self.dynamic_ip {
                m.insert("DynamicIP".into(), d.clone());
            }
        }
        Value::Object(m)
    }
    fn to_persist(&self) -> Value {
        json!({
            "Key": self.key,
            "Enable": self.enable,
            "AddFrom": self.add_from,
            "ExtParams": if self.ext_params.is_object() { self.ext_params.clone() } else { json!({}) },
            "Remark": self.remark,
            "CertBase64": self.cert_base64,
            "KeyBase64": self.key_base64,
            "IssuerCertificate": self.issuer_certificate,
            "MappingToPath": self.mapping_to_path,
            "MappingPath": self.mapping_path,
            "MappingChangeScript": self.mapping_change_script,
            "AddTime": self.add_time,
            "UpdateTime": self.update_time,
            "AcmeErrorMsg": self.acme_error_msg,
            "ACMEing": self.acme_ing,
            "ACMECancelingProcess": self.acme_canceling,
            "SyncClientList": if self.sync_client_list.is_empty() { Value::Null } else { json!(self.sync_client_list) },
            "AllSyncClient": self.all_sync_client,
            "SyncInfo": self.sync_info,
        })
    }
}

#[derive(Clone)]
struct Settings {
    default_certificate_key: String,
    auto_select_ip_certificate: bool,
    sync_client_list: Value,
    global_private_key: String,
    default_acme_email: String,
    acme_recursive_nameservers: String,
    check_second: i64,
    check_minute: i64,
    check_hour: i64,
    renewal_threshold_days: i64,
    shortlived_renewal_threshold_hours: i64,
    shortlived_check_times_per_day: i64,
}

impl Settings {
    fn defaults() -> Self {
        Self {
            default_certificate_key: String::new(),
            auto_select_ip_certificate: true,
            sync_client_list: Value::Null,
            global_private_key: generate_ec_sec1_pem(),
            default_acme_email: DEFAULT_ACME_EMAIL.to_string(),
            acme_recursive_nameservers: DEFAULT_ACME_NAMESERVERS.to_string(),
            check_second: 6,
            check_minute: 6,
            check_hour: 5,
            renewal_threshold_days: 30,
            shortlived_renewal_threshold_hours: 24,
            shortlived_check_times_per_day: 4,
        }
    }
    fn revision(&self, certs: &[SslCert]) -> String {
        if certs.is_empty() && self.sync_client_list.is_null() && self.default_certificate_key.is_empty() {
            return FRESH_REVISION.to_string();
        }
        let mut arr = Vec::with_capacity(certs.len());
        for (i, c) in certs.iter().enumerate() {
            let mut m = Map::new();
            m.insert("Key".into(), json!(c.key));
            m.insert("Order".into(), json!(i));
            arr.push(Value::Object(m));
        }
        // Go's encoding/json sorts map keys: certs, default, sync.
        let mut root = Map::new();
        root.insert("certs".into(), Value::Array(arr));
        root.insert("default".into(), json!(self.default_certificate_key));
        root.insert("sync".into(), self.sync_client_list.clone());
        let s = serde_json::to_string(&Value::Object(root)).unwrap_or_default();
        hex::encode(Sha256::digest(s.as_bytes()))
    }
}

fn generate_ec_sec1_pem() -> String {
    let rng = SystemRandom::new();
    match EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng) {
        Ok(doc) => {
            let pkcs8 = doc.as_ref();
            if let Some(sec1) = extract_pkcs8_ec_octets(pkcs8) {
                let b64 = b64_std(&sec1);
                let mut out = String::from("-----BEGIN EC PRIVATE KEY-----\n");
                for chunk in b64.as_bytes().chunks(64) {
                    out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
                    out.push('\n');
                }
                out.push_str("-----END EC PRIVATE KEY-----\n");
                return out;
            }
        }
        Err(_) => {}
    }
    "-----BEGIN EC PRIVATE KEY-----\n-----END EC PRIVATE KEY-----\n".to_string()
}

fn read_der_tlv(data: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    if pos >= data.len() {
        return None;
    }
    let tag = data[pos];
    let mut idx = pos + 1;
    if idx >= data.len() {
        return None;
    }
    let b = data[idx];
    idx += 1;
    let len = if b & 0x80 == 0 {
        b as usize
    } else {
        let n = (b & 0x7f) as usize;
        if n == 0 || n > 4 || idx + n > data.len() {
            return None;
        }
        let mut l = 0usize;
        for _ in 0..n {
            l = (l << 8) | data[idx] as usize;
            idx += 1;
        }
        l
    };
    if idx + len > data.len() {
        return None;
    }
    Some((tag, idx, len))
}

fn extract_pkcs8_ec_octets(pkcs8: &[u8]) -> Option<Vec<u8>> {
    // SEQUENCE { INTEGER 0, SEQUENCE { OID, OID }, OCTET STRING (SEC1) }
    let (tag, content_start, content_len) = read_der_tlv(pkcs8, 0)?;
    if tag != 0x30 {
        return None;
    }
    let end = content_start + content_len;
    let mut pos = content_start;
    // skip version INTEGER
    let (t, s, l) = read_der_tlv(pkcs8, pos)?;
    if t != 0x02 {
        return None;
    }
    pos = s + l;
    // skip algorithm SEQUENCE
    let (t, s, l) = read_der_tlv(pkcs8, pos)?;
    if t != 0x30 {
        return None;
    }
    pos = s + l;
    if pos >= end {
        return None;
    }
    let (t, s, l) = read_der_tlv(pkcs8, pos)?;
    if t != 0x04 {
        return None;
    }
    Some(pkcs8[s..s + l].to_vec())
}

fn now_ssl_time() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

// ---------------- ACME account storage ----------------
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct AcmeAccount {
    pub directory_url: String,
    pub key_pem: String,
    pub kid: String,
    pub contact: String,
    pub created_at: u64,
}

pub struct SslManager {
    pub data_dir: PathBuf,
    pub path: PathBuf,
    accounts_path: PathBuf,
    state: Mutex<SslState>,
    accounts: Mutex<HashMap<String, AcmeAccount>>,
    challenges: Mutex<HashMap<String, String>>,
    running: Mutex<HashMap<String, CancellationToken>>,
    last_issued: Mutex<HashMap<String, Instant>>,
    change_tx: broadcast::Sender<()>,
    client: reqwest::Client,
    logs: Arc<LogStore>,
}

struct SslState {
    certs: Vec<SslCert>,
    settings: Settings,
    revision: String,
    logs: HashMap<String, Vec<Value>>,
}

impl SslManager {
    pub fn new(data_dir: PathBuf, logs: Arc<LogStore>) -> Arc<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let path = data_dir.join("lucky_ssl.lkcf");
        let accounts_path = data_dir.join("acme_accounts.json");
        let settings = Settings::defaults();
        let mut certs: Vec<SslCert> = Vec::new();
        let mut loaded_settings = settings.clone();
        if let Ok(bytes) = fs::read(&path) {
            match decode_lkcf(&bytes) {
                Ok(plain) => {
                    if let Ok(raw) = serde_json::from_slice::<Value>(&plain) {
                        if let Some(arr) = raw.get("SSLCertficateList").and_then(|v| v.as_array()) {
                            for v in arr {
                                certs.push(cert_from_persist(v));
                            }
                        }
                        if let Some(v) = raw.get("SyncClientList") {
                            loaded_settings.sync_client_list = v.clone();
                        }
                        if let Some(s) = raw.get("GlobalPrivateKeyStr").and_then(|v| v.as_str()) {
                            if !s.is_empty() {
                                loaded_settings.global_private_key = s.to_string();
                            }
                        }
                        if let Some(s) = raw.get("ACMEDefaultEmail").and_then(|v| v.as_str()) {
                            if !s.is_empty() {
                                loaded_settings.default_acme_email = s.to_string();
                            }
                        }
                        if let Some(s) = raw.get("ACMERecursiveNameservers").and_then(|v| v.as_str()) {
                            if !s.is_empty() {
                                loaded_settings.acme_recursive_nameservers = s.to_string();
                            }
                        }
                        if let Some(ct) = raw.get("CertificateCheckTime") {
                            loaded_settings.check_hour = num_i64(ct.get("Hour"), loaded_settings.check_hour);
                            loaded_settings.check_minute = num_i64(ct.get("Minute"), loaded_settings.check_minute);
                            loaded_settings.check_second = num_i64(ct.get("Second"), loaded_settings.check_second);
                        }
                        if let Some(n) = raw.get("RenewalThresholdDays").and_then(|v| v.as_i64()) {
                            if n > 0 { loaded_settings.renewal_threshold_days = n; }
                        }
                        if let Some(n) = raw.get("ShortlivedRenewalThresholdHours").and_then(|v| v.as_i64()) {
                            if n > 0 { loaded_settings.shortlived_renewal_threshold_hours = n; }
                        }
                        if let Some(n) = raw.get("ShortlivedCheckTimesPerDay").and_then(|v| v.as_i64()) {
                            if n > 0 { loaded_settings.shortlived_check_times_per_day = n; }
                        }
                        if let Some(s) = raw.get("DefaultCertificateKey").and_then(|v| v.as_str()) {
                            loaded_settings.default_certificate_key = s.to_string();
                        }
                        if let Some(b) = raw.get("AutoSelectIPCertificate").and_then(|v| v.as_bool()) {
                            loaded_settings.auto_select_ip_certificate = b;
                        }
                    }
                }
                Err(e) => warn!("failed to decode lucky_ssl.lkcf: {e}"),
            }
        }
        let accounts = load_accounts(&accounts_path);
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .redirect(reqwest::redirect::Policy::limited(5))
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let (change_tx, _) = broadcast::channel(64);
        let mgr = SslManager {
            data_dir,
            path,
            accounts_path,
            state: Mutex::new(SslState { certs, settings: loaded_settings.clone(), revision: String::new(), logs: HashMap::new() }),
            accounts: Mutex::new(accounts),
            challenges: Mutex::new(HashMap::new()),
            running: Mutex::new(HashMap::new()),
            last_issued: Mutex::new(HashMap::new()),
            change_tx,
            client,
            logs,
        };
        {
            let mut st = mgr.state.lock();
            recompute_all(&mut st.certs);
            st.revision = st.settings.revision(&st.certs);
        }
        let _ = loaded_settings;
        let arc = Arc::new(mgr);
        arc.clone().spawn_renewal_loop();
        arc
    }

    pub fn subscribe(&self) -> broadcast::Receiver<()> {
        self.change_tx.subscribe()
    }

    fn notify_changed(&self) {
        let _ = self.change_tx.send(());
    }

    fn save_locked(&self, st: &SslState) {
        let raw = json!({
            "SSLCertficateList": if st.certs.is_empty() { Value::Null } else { Value::Array(st.certs.iter().map(|c| c.to_persist()).collect()) },
            "SyncClientList": st.settings.sync_client_list,
            "GlobalPrivateKeyStr": st.settings.global_private_key,
            "ACMEDefaultEmail": st.settings.default_acme_email,
            "ACMERecursiveNameservers": st.settings.acme_recursive_nameservers,
            "CertificateCheckTime": {"Second": st.settings.check_second, "Minute": st.settings.check_minute, "Hour": st.settings.check_hour},
            "ConfVer": 5,
            "RenewalThresholdDays": st.settings.renewal_threshold_days,
            "ShortlivedRenewalThresholdHours": st.settings.shortlived_renewal_threshold_hours,
            "ShortlivedCheckTimesPerDay": st.settings.shortlived_check_times_per_day,
            "SecurityConfig": {"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""},
            "DefaultCertificateKey": st.settings.default_certificate_key,
            "AutoSelectIPCertificate": st.settings.auto_select_ip_certificate,
        });
        let mut bytes = serde_json::to_vec_pretty(&raw).unwrap_or_default();
        bytes.push(b'\n');
        if let Err(e) = write_lkcf_file(&self.path, &bytes) {
            warn!("failed to save lucky_ssl.lkcf: {e}");
        }
    }

    fn log_locked(&self, st: &mut SslState, key: &str, level: &str, msg: impl Into<String>) {
        if key.is_empty() {
            return;
        }
        let msg = msg.into();
        let _ = level;
        let now = chrono::Local::now();
        let time_log = now.format("%Y/%m/%d %H:%M:%S").to_string();
        let entry = json!({
            "LogContent": msg,
            "LogTime": time_log,
            "ShowTime": true,
            "Level": "info",
        });
        let list = st.logs.entry(key.to_string()).or_default();
        list.push(entry);
        if list.len() > 500 {
            let excess = list.len() - 500;
            list.drain(0..excess);
        }
    }

    fn find_idx(certs: &[SslCert], key: &str) -> Option<usize> {
        certs.iter().position(|c| c.key == key)
    }

    fn save_accounts(&self) {
        let accounts = self.accounts.lock().clone();
        if let Ok(bytes) = serde_json::to_vec_pretty(&accounts) {
            // stored as object keyed by directory URL
            let _ = write_file_0600(&self.accounts_path, &bytes);
        }
    }

    // ---------------- certificate store API ----------------
    pub fn list(&self) -> Value {
        let st = self.state.lock();
        if st.certs.is_empty() {
            json!({"list": null, "ret": 0})
        } else {
            json!({"list": st.certs.iter().map(|c| c.to_list_item()).collect::<Vec<_>>(), "ret": 0})
        }
    }

    pub fn get(&self, key: &str) -> Value {
        let st = self.state.lock();
        match Self::find_idx(&st.certs, key) {
            Some(i) => json!({"info": st.certs[i].to_info_map(), "key": key, "ret": 0}),
            None => json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 2}),
        }
    }

    pub fn create(self: &Arc<Self>, body: &Value) -> Value {
        if string_field(body, "AddFrom") == "acme" {
            if let Err(msg) = validate_acme_ext(body.get("ExtParams")) {
                return json!({"msg": msg, "ret": 2});
            }
        }
        let mut cert = match cert_from_body(body, None) {
            Ok(c) => c,
            Err(e) => return json!({"msg": e, "ret": 1}),
        };
        let explicit_key = string_field(body, "Key");
        let mut st = self.state.lock();
        cert.key = if !explicit_key.is_empty() && Self::find_idx(&st.certs, &explicit_key).is_none() {
            explicit_key
        } else {
            loop {
                let k = random_key16();
                if Self::find_idx(&st.certs, &k).is_none() {
                    break k;
                }
            }
        };
        let now = now_ssl_time();
        cert.add_time = now.clone();
        cert.update_time = now;
        if cert.add_from == "path" || cert.add_from == "fnos" || cert.add_from == "platform" {
            match load_path_certificate(&mut cert) {
                Ok(info) => cert.certs_info = info,
                Err(e) => return json!({"msg": e, "ret": 1}),
            }
        } else if !cert.cert_base64.trim().is_empty() {
            match parse_ssl_certificate(&cert.cert_base64, &cert.key_base64) {
                Ok(info) => cert.certs_info = if info.is_null() { None } else { Some(info) },
                Err(e) => return json!({"msg": e, "ret": 1}),
            }
        } else if let Some(ci) = body.get("CertsInfo") {
            if ci.is_object() {
                cert.certs_info = Some(ci.clone());
            }
        }
        let key = cert.key.clone();
        let should_acme = cert.add_from == "acme" && cert.enable;
        let mapping = cert.clone();
        st.certs.push(cert);
        self.write_mapping_locked(&mapping);
        self.log_locked(&mut st, &key, "info", "Certificate added");
        st.revision = st.settings.revision(&st.certs);
        self.save_locked(&st);
        drop(st);
        self.notify_changed();
        if should_acme {
            self.start_acme_for_key(&key);
        }
        json!({"key": key, "ret": 0})
    }

    pub fn update(self: &Arc<Self>, body: &Value) -> Value {
        let key = string_field(body, "Key");
        if string_field(body, "AddFrom") == "acme" {
            if let Err(msg) = validate_acme_ext(body.get("ExtParams")) {
                return json!({"msg": msg, "ret": 2});
            }
        }
        let mut st = self.state.lock();
        let idx = match Self::find_idx(&st.certs, &key) {
            Some(i) => i,
            None => return json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 2}),
        };
        let old = st.certs[idx].clone();
        let mut cert = match cert_from_body(body, Some(&old)) {
            Ok(c) => c,
            Err(e) => return json!({"msg": e, "ret": 1}),
        };
        cert.key = old.key.clone();
        cert.add_time = old.add_time.clone();
        cert.update_time = now_ssl_time();
        if cert.add_from == "path" || cert.add_from == "fnos" || cert.add_from == "platform" {
            match load_path_certificate(&mut cert) {
                Ok(info) => cert.certs_info = info,
                Err(e) => return json!({"msg": e, "ret": 1}),
            }
        } else if !string_field(body, "CertBase64").trim().is_empty()
            || body.get("CertPEM").is_some()
            || !cert.cert_base64.trim().is_empty()
        {
            match parse_ssl_certificate(&cert.cert_base64, &cert.key_base64) {
                Ok(info) => cert.certs_info = if info.is_null() { None } else { Some(info) },
                Err(e) => return json!({"msg": e, "ret": 1}),
            }
        } else {
            cert.certs_info = old.certs_info.clone();
        }
        if cert.sync_info.is_null() && !old.sync_info.is_null() {
            cert.sync_info = old.sync_info.clone();
        }
        let should_acme = cert.add_from == "acme" && cert.enable && cert.cert_base64.trim().is_empty();
        let mapping = cert.clone();
        st.certs[idx] = cert;
        self.write_mapping_locked(&mapping);
        self.log_locked(&mut st, &key, "info", "Certificate updated");
        st.revision = st.settings.revision(&st.certs);
        self.save_locked(&st);
        drop(st);
        self.notify_changed();
        if should_acme {
            self.start_acme_for_key(&key);
        }
        json!({"deployment": null, "ret": 0})
    }

    pub fn delete(&self, key: &str) -> Value {
        let mut st = self.state.lock();
        match Self::find_idx(&st.certs, key) {
            Some(i) => {
                st.certs.remove(i);
                st.logs.remove(key);
                if st.settings.default_certificate_key == key {
                    st.settings.default_certificate_key.clear();
                }
                st.revision = st.settings.revision(&st.certs);
                self.save_locked(&st);
                drop(st);
                if let Some(tok) = self.running.lock().remove(key) {
                    tok.cancel();
                }
                self.last_issued.lock().remove(key);
                self.notify_changed();
                json!({"ret": 0})
            }
            None => json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 2}),
        }
    }

    pub fn toggle(self: &Arc<Self>, key: &str, enable: Option<bool>) -> Value {
        let mut st = self.state.lock();
        match Self::find_idx(&st.certs, key) {
            Some(i) => {
                let mut should_start = false;
                let mut should_cancel = false;
                if let Some(e) = enable {
                    st.certs[i].enable = e;
                    st.certs[i].update_time = now_ssl_time();
                    if st.certs[i].add_from == "acme" {
                        if e && st.certs[i].cert_base64.trim().is_empty() {
                            should_start = true;
                        } else if !e {
                            should_cancel = true;
                            st.certs[i].acme_ing = false;
                            st.certs[i].acme_canceling = false;
                        }
                    }
                }
                st.revision = st.settings.revision(&st.certs);
                self.save_locked(&st);
                drop(st);
                if should_cancel {
                    if let Some(tok) = self.running.lock().remove(key) {
                        tok.cancel();
                    }
                }
                if should_start {
                    self.start_acme_for_key(key);
                }
                self.notify_changed();
                json!({"ret": 0})
            }
            None => json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 2}),
        }
    }

    pub fn setting_get(&self) -> Value {
        let st = self.state.lock();
        let options: Vec<Value> = st
            .certs
            .iter()
            .map(|c| {
                let domains = c
                    .certs_info
                    .as_ref()
                    .and_then(|ci| ci.get("Domains"))
                    .cloned()
                    .unwrap_or_else(|| json!([]));
                json!({
                    "key": c.key,
                    "remark": c.remark,
                    "domains": domains,
                    "available": c.certs_info.is_some(),
                })
            })
            .collect();
        json!({
            "ret": 0,
            "defaultCertificateKey": st.settings.default_certificate_key,
            "autoSelectIPCertificate": st.settings.auto_select_ip_certificate,
            "certificateOptions": options,
            "syncClientList": st.settings.sync_client_list,
            "syncClientRevision": st.revision,
            "syncClientEnableSupported": true,
            "globalPrivateKey": st.settings.global_private_key,
            "defaultACMEEMail": st.settings.default_acme_email,
            "acmeRecursiveNameservers": st.settings.acme_recursive_nameservers,
            "defaultACMERecursiveNameservers": DEFAULT_ACME_NAMESERVERS,
            "certificateCheckTime": {
                "Second": st.settings.check_second,
                "Minute": st.settings.check_minute,
                "Hour": st.settings.check_hour,
            },
            "renewalThresholdDays": st.settings.renewal_threshold_days,
            "shortlivedRenewalThresholdHours": st.settings.shortlived_renewal_threshold_hours,
            "shortlivedCheckTimesPerDay": st.settings.shortlived_check_times_per_day,
        })
    }

    pub fn setting_put(&self, body: &Value) -> Value {
        let mut st = self.state.lock();
        if let Some(rev) = body.get("SyncClientRevision").and_then(|v| v.as_str()) {
            if !rev.is_empty() && rev != st.revision {
                return json!({"msg": "SyncClientRevisionConflict", "ret": 1});
            }
        }
        if let Some(ct) = body.get("CertificateCheckTime").and_then(|v| v.as_object()) {
            let hour = num_i64(ct.get("Hour"), 0);
            let minute = num_i64(ct.get("Minute"), 0);
            let second = num_i64(ct.get("Second"), 0);
            if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
                return json!({"msg": "InvalidCertificateCheckTime", "ret": 1});
            }
            st.settings.check_hour = hour;
            st.settings.check_minute = minute;
            st.settings.check_second = second;
        }
        if body.get("GlobalPrivateKey").is_some() {
            st.settings.global_private_key = string_field(body, "GlobalPrivateKey");
        }
        if body.get("DefaultACMEEMail").is_some() {
            st.settings.default_acme_email = string_field(body, "DefaultACMEEMail");
        }
        if body.get("ACMERecursiveNameservers").is_some() {
            st.settings.acme_recursive_nameservers = string_field(body, "ACMERecursiveNameservers");
        }
        if body.get("DefaultCertificateKey").is_some() {
            st.settings.default_certificate_key = string_field(body, "DefaultCertificateKey");
        }
        if body.get("AutoSelectIPCertificate").is_some() {
            st.settings.auto_select_ip_certificate = bool_field(body, "AutoSelectIPCertificate");
        }
        if body.get("RenewalThresholdDays").is_some() {
            st.settings.renewal_threshold_days = num_i64(body.get("RenewalThresholdDays"), st.settings.renewal_threshold_days);
        }
        if body.get("ShortlivedRenewalThresholdHours").is_some() {
            st.settings.shortlived_renewal_threshold_hours = num_i64(body.get("ShortlivedRenewalThresholdHours"), st.settings.shortlived_renewal_threshold_hours);
        }
        if body.get("ShortlivedCheckTimesPerDay").is_some() {
            st.settings.shortlived_check_times_per_day = num_i64(body.get("ShortlivedCheckTimesPerDay"), st.settings.shortlived_check_times_per_day);
        }
        if let Some(v) = body.get("SyncClientList") {
            st.settings.sync_client_list = v.clone();
        }
        st.revision = st.settings.revision(&st.certs);
        self.save_locked(&st);
        drop(st);
        self.notify_changed();
        json!({"ret": 0})
    }

    pub fn syncclients(&self) -> Value {
        let st = self.state.lock();
        json!({"list": st.settings.sync_client_list, "ret": 0, "syncClientRevision": st.revision})
    }

    pub fn logs_page(&self, key: &str, page: i64, page_size: i64) -> Value {
        let page = if page < 1 { 1 } else { page };
        let page_size = if page_size < 1 { 10 } else { page_size };
        let st = self.state.lock();
        let idx = Self::find_idx(&st.certs, key);
        let is_acme = idx.map(|i| st.certs[i].add_from == "acme").unwrap_or(false);
        let mut all = if is_acme { st.logs.get(key).cloned().unwrap_or_default() } else { Vec::new() };
        let total = all.len();
        // newest first like restored-go (stable sort by time descending)
        all.sort_by(|a, b| {
            let ta = a.get("LogTime").and_then(|v| v.as_str()).unwrap_or("");
            let tb = b.get("LogTime").and_then(|v| v.as_str()).unwrap_or("");
            tb.cmp(ta)
        });
        let start = ((page - 1) * page_size).max(0) as usize;
        let logs = if total > 0 && start < total {
            let end = (start + page_size as usize).min(total);
            if end > start { Value::Array(all[start..end].to_vec()) } else { Value::Null }
        } else {
            Value::Null
        };
        json!({"logs": logs, "page": page, "pageSize": page_size, "ret": 0, "total": total})
    }

    pub fn lastlogs(&self, key: &str) -> Value {
        let st = self.state.lock();
        let is_acme = Self::find_idx(&st.certs, key)
            .map(|i| st.certs[i].add_from == "acme")
            .unwrap_or(false);
        if !is_acme {
            return json!({"lastLogs": null, "ret": 0});
        }
        let logs = st.logs.get(key).cloned().unwrap_or_default();
        if logs.is_empty() {
            json!({"lastLogs": null, "ret": 0})
        } else {
            let tail = if logs.len() > 100 { logs[logs.len() - 100..].to_vec() } else { logs };
            json!({"lastLogs": tail, "ret": 0})
        }
    }

    pub fn download_zip(&self, key: &str) -> std::result::Result<(String, Vec<u8>), Value> {
        let st = self.state.lock();
        let idx = match Self::find_idx(&st.certs, key) {
            Some(i) => i,
            None => return Err(json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 2})),
        };
        let c = &st.certs[idx];
        let cert_bytes = unb64_std(&c.cert_base64).unwrap_or_default();
        if cert_bytes.is_empty() {
            return Err(json!({"msg": "CertificateDataEmpty", "ret": 1}));
        }
        let key_bytes = unb64_std(&c.key_base64).unwrap_or_default();
        let name = c
            .certs_info
            .as_ref()
            .and_then(|ci| ci.get("Domains"))
            .and_then(|d| d.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("certificate")
            .to_string();
        let issuer = unb64_std(&c.issuer_certificate).unwrap_or_default();
        drop(st);
        let mut crt = cert_bytes;
        if !issuer.is_empty() {
            crt.extend_from_slice(&issuer);
        }
        let mut bundle = crt.clone();
        bundle.extend_from_slice(&key_bytes);
        let entries = vec![
            (format!("{name}.crt"), crt),
            (format!("{name}.pem"), bundle),
            (format!("{name}.key"), key_bytes),
        ];
        Ok((name, zip_store(&entries)))
    }

    pub fn flush(self: &Arc<Self>, key: &str) -> Value {
        let mut st = self.state.lock();
        let idx = match Self::find_idx(&st.certs, key) {
            Some(i) => i,
            None => return json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 2}),
        };
        let add_from = st.certs[idx].add_from.clone();
        if add_from == "acme" {
            drop(st);
            self.start_acme_for_key(key);
            return json!({"ret": 0});
        }
        if add_from != "path" && add_from != "fnos" && add_from != "platform" {
            return json!({"msg": format!("UnsupportedRefreshType {add_from}"), "ret": 1});
        }
        let mut c = st.certs[idx].clone();
        match load_path_certificate(&mut c) {
            Ok(info) => {
                c.certs_info = info;
                c.acme_error_msg.clear();
                c.update_time = now_ssl_time();
                self.log_locked(&mut st, &c.key, "info", "Certificate path refresh successful");
                self.write_mapping_locked(&c);
                st.certs[idx] = c;
                st.revision = st.settings.revision(&st.certs);
                self.save_locked(&st);
                drop(st);
                self.notify_changed();
                json!({"ret": 0})
            }
            Err(e) => {
                st.certs[idx].acme_error_msg = e.clone();
                self.log_locked(&mut st, &key.to_string(), "error", e.clone());
                self.save_locked(&st);
                json!({"msg": e, "ret": 1})
            }
        }
    }

    pub fn order_adjust(&self, keys: &[String]) -> Value {
        let mut st = self.state.lock();
        if !keys.is_empty() {
            let pos: HashMap<&str, usize> = keys.iter().enumerate().map(|(i, k)| (k.as_str(), i)).collect();
            let mut indexed: Vec<(usize, SslCert)> = st.certs.drain(..).enumerate().collect();
            indexed.sort_by(|(ia, a), (ib, b)| {
                let pa = pos.get(a.key.as_str()).copied();
                let pb = pos.get(b.key.as_str()).copied();
                match (pa, pb) {
                    (Some(x), Some(y)) => x.cmp(&y).then(ia.cmp(ib)),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => ia.cmp(ib),
                }
            });
            st.certs = indexed.into_iter().map(|(_, c)| c).collect();
        }
        st.revision = st.settings.revision(&st.certs);
        self.save_locked(&st);
        drop(st);
        self.notify_changed();
        json!({"ret": 0})
    }

    pub fn ip_check(&self, key: &str) -> Value {
        let st = self.state.lock();
        match Self::find_idx(&st.certs, key) {
            Some(i) => {
                let is_dyn = st.certs[i].add_from == "acme"
                    && st.certs[i].ext_params.get("acmeIdentifierMode").and_then(|v| v.as_str()) == Some("dynamicIP");
                if !is_dyn {
                    json!({"msg": "DynamicIPUnavailable", "ret": 1})
                } else {
                    // Dynamic IP check performs an IP source resolution; without a live source
                    // report the official error when unavailable.
                    json!({"msg": "DynamicIPUnavailable", "ret": 1})
                }
            }
            None => json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 2}),
        }
    }

    pub fn acme_cancel(&self, key: &str) -> Value {
        let mut st = self.state.lock();
        let idx = match Self::find_idx(&st.certs, key) {
            Some(i) => i,
            None => return json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 2}),
        };
        st.certs[idx].acme_ing = false;
        st.certs[idx].acme_canceling = false;
        if st.certs[idx].add_from == "acme" {
            self.log_locked(&mut st, key, "info", "ACME certificate application cancelled");
        }
        self.save_locked(&st);
        drop(st);
        if let Some(tok) = self.running.lock().remove(key) {
            tok.cancel();
        }
        json!({"ret": 0})
    }

    pub fn manual_sync(&self, key: &str) -> Value {
        let st = self.state.lock();
        if Self::find_idx(&st.certs, key).is_none() {
            return json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 2});
        }
        json!({"msg": "PermissionDeniedCannotUseSyncFunction", "ret": 1})
    }

    pub fn platform_deployment_put(&self, key: &str, body: &Value) -> Value {
        let mut st = self.state.lock();
        let idx = match Self::find_idx(&st.certs, key) {
            Some(i) => i,
            None => return json!({"msg": "PlatformCertificateDeploymentDisabled", "ret": 1}),
        };
        let raw = if body.get("deployment").is_some() || body.get("platformCertificateDeployment").is_some() {
            &Value::Null
        } else {
            body
        };
        let binding_raw = raw.get("binding").cloned().unwrap_or_else(|| json!({}));
        let deployment = json!({
            "enable": raw.get("enable").and_then(|v| v.as_bool()).unwrap_or(false),
            "autoCreate": raw.get("autoCreate").and_then(|v| v.as_bool()).unwrap_or(false),
            "binding": {
                "id": string_field(&binding_raw, "id"),
                "platformId": string_field(&binding_raw, "platformId"),
                "domain": string_field(&binding_raw, "domain"),
                "directory": string_field(&binding_raw, "directory"),
                "certificatePath": string_field(&binding_raw, "certificatePath"),
                "privateKeyPath": string_field(&binding_raw, "privateKeyPath"),
            },
            "lastResultId": raw.get("lastResultId").and_then(|v| v.as_str()).unwrap_or(""),
        });
        if let Some(o) = st.certs[idx].ext_params.as_object_mut() {
            o.insert("platformCertificateDeployment".into(), deployment.clone());
        } else {
            let mut m = Map::new();
            m.insert("platformCertificateDeployment".into(), deployment.clone());
            st.certs[idx].ext_params = Value::Object(m);
        }
        self.save_locked(&st);
        json!({"deployment": deployment, "ret": 0})
    }

    pub fn platform_deploy(&self, key: &str) -> Value {
        let st = self.state.lock();
        let idx = match Self::find_idx(&st.certs, key) {
            Some(i) => i,
            None => return json!({"msg": format!("ItemNotFoundForKey {key}"), "ret": 1}),
        };
        let dep = st.certs[idx]
            .ext_params
            .get("platformCertificateDeployment")
            .cloned()
            .unwrap_or(Value::Null);
        let enabled = dep.get("enable").and_then(|v| v.as_bool()).unwrap_or(false);
        if !enabled {
            return json!({"msg": "PlatformCertificateDeploymentDisabled", "ret": 1});
        }
        // Built-in filesystem adapter: deploy the certificate to a local directory binding.
        let platform_id = dep.pointer("/binding/platformId").and_then(|v| v.as_str()).unwrap_or("");
        let dir = dep.pointer("/binding/directory").and_then(|v| v.as_str()).unwrap_or("");
        if (platform_id == "local" || platform_id == "filesystem") && !dir.is_empty() {
            let c = st.certs[idx].clone();
            let cert_bytes = unb64_std(&c.cert_base64).unwrap_or_default();
            let key_bytes = unb64_std(&c.key_base64).unwrap_or_default();
            let name = c
                .certs_info
                .as_ref()
                .and_then(|ci| ci.get("Domains"))
                .and_then(|a| a.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .unwrap_or("certificate")
                .to_string();
            let dir_path = PathBuf::from(dir);
            if fs::create_dir_all(&dir_path).is_ok() {
                let _ = fs::write(dir_path.join(format!("{name}.crt")), &cert_bytes);
                let _ = fs::write(dir_path.join(format!("{name}.key")), &key_bytes);
                let rid = format!("local-{}", chrono::Utc::now().timestamp_millis());
                return json!({"request": {"id": rid, "state": "success"}, "ret": 0});
            }
        }
        json!({"msg": "PlatformCertificateDeploymentDisabled", "ret": 1})
    }

    pub fn platform_deploy_status(&self, _key: &str, rid: &str) -> Value {
        json!({"request": {"id": rid, "state": "expired", "error": "PlatformCertificateDeploymentRequestExpired"}, "ret": 0})
    }

    pub fn write_mapping(&self, key: &str) {
        let st = self.state.lock();
        if let Some(idx) = Self::find_idx(&st.certs, key) {
            let c = st.certs[idx].clone();
            self.write_mapping_locked(&c);
        }
    }

    fn write_mapping_locked(&self, c: &SslCert) {
        if !c.mapping_to_path || c.mapping_path.trim().is_empty() || c.certs_info.is_none() {
            return;
        }
        let domains = match c.certs_info.as_ref().and_then(|ci| ci.get("Domains")).and_then(|v| v.as_array()) {
            Some(d) if !d.is_empty() => d,
            _ => return,
        };
        let cert_bytes = match unb64_std(&c.cert_base64) {
            Ok(b) if !b.is_empty() => b,
            _ => return,
        };
        let key_bytes = unb64_std(&c.key_base64).unwrap_or_default();
        let mut dir = PathBuf::from(&c.mapping_path);
        if let Ok(md) = fs::metadata(&dir) {
            if !md.is_dir() {
                if let Some(p) = dir.parent() {
                    dir = p.to_path_buf();
                }
            }
        }
        if fs::create_dir_all(&dir).is_err() {
            return;
        }
        let mut name = domains[0].as_str().unwrap_or("").to_string();
        if name.is_empty() {
            name = c.key.clone();
        }
        let _ = fs::write(dir.join(format!("{name}.crt")), &cert_bytes);
        if !key_bytes.is_empty() {
            let p = dir.join(format!("{name}.key"));
            let _ = fs::write(&p, &key_bytes);
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
        }
    }

    pub fn start_acme_for_key(self: &Arc<Self>, key: &str) {
        let st = self.state.lock();
        let idx = match Self::find_idx(&st.certs, key) {
            Some(i) => i,
            None => return,
        };
        if st.certs[idx].add_from != "acme" {
            return;
        }
        let cert = st.certs[idx].clone();
        drop(st);
        self.spawn_acme_issue(key.to_string(), cert);
    }

    fn spawn_acme_issue(self: &Arc<Self>, key: String, mut cert: SslCert) {
        // cancel a previous in-flight task for this certificate
        if let Some(old) = self.running.lock().remove(&key) {
            old.cancel();
        }
        let token = CancellationToken::new();
        self.running.lock().insert(key.clone(), token.clone());
        {
            let mut st = self.state.lock();
            if let Some(i) = Self::find_idx(&st.certs, &key) {
                st.certs[i].acme_ing = true;
                st.certs[i].acme_canceling = false;
                st.certs[i].acme_error_msg.clear();
                let cadir = st.certs[i].ext_params.get("acmeCADirURL").and_then(|v| v.as_str()).unwrap_or(ACME_LETSENCRYPT).to_string();
                self.log_locked(&mut st, &key, "info", format!("CADirURL:{cadir}"));
                let remark = st.certs[i].remark.clone();
                self.log_locked(&mut st, &key, "info", format!("ACME 证书申请开始 [{}]", remark));
                self.save_locked(&st);
            }
        }
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let result = mgr.run_acme(&mut cert, &token).await;
            let mut st = mgr.state.lock();
            let idx = Self::find_idx(&st.certs, &key);
            mgr.running.lock().remove(&key);
            if token.is_cancelled() {
                if let Some(i) = idx {
                    st.certs[i].acme_ing = false;
                    st.certs[i].acme_canceling = false;
                    mgr.save_locked(&st);
                }
                return;
            }
            match result {
                Ok(material) => {
                    if let Some(i) = idx {
                        if st.certs[i].add_from == "acme" {
                            let remark = st.certs[i].remark.clone();
                            st.certs[i].cert_base64 = b64_std(material.cert_pem.as_bytes());
                            st.certs[i].key_base64 = b64_std(material.key_pem.as_bytes());
                            st.certs[i].issuer_certificate = if material.issuer_pem.is_empty() {
                                String::new()
                            } else {
                                b64_std(material.issuer_pem.as_bytes())
                            };
                            st.certs[i].certs_info = Some(material.info);
                            st.certs[i].acme_error_msg.clear();
                            st.certs[i].acme_ing = false;
                            st.certs[i].acme_canceling = false;
                            st.certs[i].update_time = now_ssl_time();
                            let mapping = st.certs[i].clone();
                            mgr.log_locked(&mut st, &key, "info", format!("ACME 证书申请成功 [{}]", remark));
                            mgr.write_mapping_locked(&mapping);
                            st.revision = st.settings.revision(&st.certs);
                            mgr.save_locked(&st);
                            mgr.last_issued.lock().insert(key.clone(), Instant::now());
                        }
                    }
                    drop(st);
                    mgr.notify_changed();
                }
                Err(e) => {
                    if let Some(i) = idx {
                        st.certs[i].acme_error_msg = e.clone();
                        st.certs[i].acme_ing = false;
                        st.certs[i].acme_canceling = false;
                        let remark = st.certs[i].remark.clone();
                        mgr.log_locked(&mut st, &key, "error", format!("ACME 证书申请失败 [{}] {e}", remark));
                        mgr.save_locked(&st);
                    }
                    drop(st);
                    mgr.notify_changed();
                }
            }
        });
    }

    pub fn acme_challenge(&self, token: &str) -> Option<String> {
        self.challenges.lock().get(token).cloned()
    }

    fn spawn_renewal_loop(self: Arc<Self>) {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(5));
            loop {
                tick.tick().await;
                let due: Vec<(String, SslCert)> = {
                    let st = self.state.lock();
                    let now = Utc::now().timestamp();
                    let mut out = Vec::new();
                    for c in &st.certs {
                        if c.add_from != "acme" || !c.enable || c.acme_ing {
                            continue;
                        }
                        let Some(ci) = &c.certs_info else { continue };
                        let Some(na) = ci.get("NotAfterTime").and_then(|v| v.as_str()) else { continue };
                        let Ok(dt) = NaiveDateTime::parse_from_str(na, "%Y-%m-%d %H:%M:%S") else { continue };
                        let remaining = dt.and_utc().timestamp() - now;
                        let profile = c.ext_params.get("acmeProfile").and_then(|v| v.as_str()).unwrap_or("");
                        let threshold_secs = if profile == "shortlived" {
                            st.settings.shortlived_renewal_threshold_hours * 3600
                        } else {
                            st.settings.renewal_threshold_days * 86400
                        };
                        if threshold_secs <= 0 || remaining > threshold_secs {
                            continue;
                        }
                        if let Some(t) = self.last_issued.lock().get(&c.key) {
                            if t.elapsed().as_secs() < 5 {
                                continue;
                            }
                        }
                        out.push((c.key.clone(), c.clone()));
                    }
                    out
                };
                for (key, cert) in due {
                    self.spawn_acme_issue(key, cert);
                }
            }
        });
    }

    // ---------------- ACME protocol client ----------------
    async fn run_acme(&self, cert: &mut SslCert, token: &CancellationToken) -> Result<AcmeMaterial, String> {
        let ext = cert.ext_params.as_object().cloned().unwrap_or_default();
        let domains: Vec<String> = ext
            .get("acmeDomains")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if domains.is_empty() {
            return Err("AcmeDomainsCannotBeEmpty".into());
        }
        let cadir = ext
            .get("acmeCADirURL")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| ACME_LETSENCRYPT.to_string());
        let dns_server = ext.get("acmeDNSServer").and_then(|v| v.as_str()).unwrap_or("http").trim().to_ascii_lowercase();
        if !matches!(dns_server.as_str(), "" | "http" | "https" | "http01" | "unnecessary") {
            return Err(format!("UnsupportedACMEDNSServer {dns_server}"));
        }
        let email = ext
            .get("acmeEmail")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| self.state.lock().settings.default_acme_email.clone());
        if token.is_cancelled() {
            return Err("Cancelled".into());
        }
        let account = self.ensure_acme_account(&cadir, &email, token).await?;
        if token.is_cancelled() {
            return Err("Cancelled".into());
        }
        let dir = self.acme_get_directory(&cadir).await?;
        let new_order_url = dir.get("newOrder").and_then(|v| v.as_str()).ok_or_else(|| "ACME directory missing newOrder".to_string())?.to_string();
        let identifiers: Vec<Value> = domains.iter().map(|d| json!({"type": "dns", "value": d})).collect();
        let mut payload = json!({"identifiers": identifiers});
        if let Some(profile) = ext.get("acmeProfile").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            payload["profile"] = json!(profile);
        }
        let (status, headers, body) = self.acme_post_json(&cadir, &dir, &account, &new_order_url, &payload, false, token).await?;
        if status >= 400 {
            return Err(format!("ACME newOrder failed: status={status} body={}", String::from_utf8_lossy(&body)));
        }
        let order: Value = serde_json::from_slice(&body).map_err(|e| format!("ACME newOrder invalid json: {e}"))?;
        let order_url = headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .unwrap_or_else(|| new_order_url.clone());
        let authz_urls: Vec<String> = order
            .get("authorizations")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        let mut challenge_tokens: Vec<String> = Vec::new();
        for authz_url in &authz_urls {
            if token.is_cancelled() {
                for t in &challenge_tokens { self.challenges.lock().remove(t); }
                return Err("Cancelled".into());
            }
            let (st, _, authz_body) = self.acme_post_json(&cadir, &dir, &account, authz_url, &Value::Null, false, token).await?;
            if st >= 400 {
                for t in &challenge_tokens { self.challenges.lock().remove(t); }
                return Err(format!("ACME authorization fetch failed: status={st}"));
            }
            let mut authz: Value = serde_json::from_slice(&authz_body).map_err(|e| e.to_string())?;
            let mut authz_status = authz.get("status").and_then(|v| v.as_str()).unwrap_or("pending").to_string();
            if authz_status == "valid" {
                continue;
            }
            if authz_status == "invalid" {
                for t in &challenge_tokens { self.challenges.lock().remove(t); }
                return Err(acme_authz_error(&authz));
            }
            let challenges = authz.get("challenges").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let challenge = challenges
                .iter()
                .find(|c| c.get("type").and_then(|v| v.as_str()) == Some("http-01"))
                .cloned()
                .ok_or_else(|| "ACME server offered no http-01 challenge".to_string())?;
            let ch_url = challenge.get("url").and_then(|v| v.as_str()).ok_or_else(|| "challenge missing url".to_string())?.to_string();
            let ch_token = challenge.get("token").and_then(|v| v.as_str()).ok_or_else(|| "challenge missing token".to_string())?.to_string();
            let key_auth = format!("{}.{}", ch_token, account.thumbprint()?);
            self.challenges.lock().insert(ch_token.clone(), key_auth);
            challenge_tokens.push(ch_token);
            let (st, _, cbody) = self.acme_post_json(&cadir, &dir, &account, &ch_url, &json!({}), false, token).await?;
            if st >= 400 {
                for t in &challenge_tokens { self.challenges.lock().remove(t); }
                return Err(format!("ACME challenge trigger failed: status={st} body={}", String::from_utf8_lossy(&cbody)));
            }
            let start = Instant::now();
            let mut delay = Duration::from_millis(120);
            loop {
                if token.is_cancelled() {
                    for t in &challenge_tokens { self.challenges.lock().remove(t); }
                    return Err("Cancelled".into());
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_millis(1000));
                let (_, _, body) = self.acme_post_json(&cadir, &dir, &account, authz_url, &Value::Null, false, token).await?;
                authz = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                authz_status = authz.get("status").and_then(|v| v.as_str()).unwrap_or("pending").to_string();
                if authz_status == "valid" {
                    break;
                }
                if authz_status == "invalid" {
                    for t in &challenge_tokens { self.challenges.lock().remove(t); }
                    return Err(acme_authz_error(&authz));
                }
                if start.elapsed() > Duration::from_secs(90) {
                    for t in &challenge_tokens { self.challenges.lock().remove(t); }
                    return Err("ACME authorization timed out".into());
                }
            }
        }
        for t in &challenge_tokens { self.challenges.lock().remove(t); }
        if token.is_cancelled() {
            return Err("Cancelled".into());
        }
        let key_type = ext.get("acmeKeyType").and_then(|v| v.as_str()).unwrap_or("2048");
        let key = generate_acme_key(key_type)?;
        let key_pem = key.pem.clone();
        let csr_der = build_csr(&key, &domains)?;
        let finalize_url = order.get("finalize").and_then(|v| v.as_str()).ok_or_else(|| "order missing finalize".to_string())?.to_string();
        let (st, _, fbody) = self
            .acme_post_json(&cadir, &dir, &account, &finalize_url, &json!({"csr": b64_url(&csr_der)}), false, token)
            .await?;
        if st >= 400 {
            return Err(format!("ACME finalize failed: status={st} body={}", String::from_utf8_lossy(&fbody)));
        }
        let mut order_obj: Value = serde_json::from_slice(&fbody).unwrap_or_else(|_| json!({}));
        let mut cert_url = order_obj.get("certificate").and_then(|v| v.as_str()).map(|s| s.to_string());
        let start = Instant::now();
        let mut delay = Duration::from_millis(120);
        while cert_url.is_none() {
            if token.is_cancelled() {
                return Err("Cancelled".into());
            }
            let status_str = order_obj.get("status").and_then(|v| v.as_str()).unwrap_or("");
            if status_str == "invalid" {
                return Err("ACME order invalid".into());
            }
            if start.elapsed() > Duration::from_secs(60) {
                return Err("ACME order timed out".into());
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_millis(1000));
            let (_, _, obody) = self.acme_post_json(&cadir, &dir, &account, &order_url, &Value::Null, false, token).await?;
            order_obj = serde_json::from_slice(&obody).unwrap_or_else(|_| json!({}));
            cert_url = order_obj.get("certificate").and_then(|v| v.as_str()).map(|s| s.to_string());
        }
        let cert_url = cert_url.unwrap();
        let (st, _, chain_body) = self
            .acme_post_raw(&cadir, &dir, &account, &cert_url, &Value::Null, false, "application/pem-certificate-chain", token)
            .await?;
        if st >= 400 {
            return Err(format!("ACME certificate download failed: status={st}"));
        }
        let blocks = pem_blocks(&chain_body)?;
        let cert_blocks: Vec<String> = blocks.into_iter().filter(|b| b.contains("BEGIN CERTIFICATE")).collect();
        if cert_blocks.is_empty() {
            return Err("ACME certificate response had no certificate".into());
        }
        let leaf_pem = cert_blocks[0].clone();
        let issuer_pem = if cert_blocks.len() > 1 { cert_blocks[1..].join("") } else { String::new() };
        let cert_b64 = b64_std(leaf_pem.as_bytes());
        let info = parse_ssl_certificate(&cert_b64, &b64_std(key_pem.as_bytes()))?;
        Ok(AcmeMaterial { cert_pem: leaf_pem, key_pem, issuer_pem, info })
    }

    async fn acme_get_directory(&self, cadir: &str) -> Result<Value, String> {
        let resp = self
            .client
            .get(cadir)
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|e| format!("ACME directory request failed: {e}"))?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(|e| format!("ACME directory read failed: {e}"))?;
        if !status.is_success() {
            return Err(format!("ACME directory status {status}"));
        }
        serde_json::from_slice(&body).map_err(|e| format!("ACME directory invalid json: {e}"))
    }

    async fn ensure_acme_account(&self, cadir: &str, email: &str, token: &CancellationToken) -> Result<AcmeAccount, String> {
        {
            let accounts = self.accounts.lock();
            if let Some(a) = accounts.get(cadir) {
                if !a.kid.is_empty() && !a.key_pem.is_empty() {
                    return Ok(a.clone());
                }
            }
        }
        let dir = self.acme_get_directory(cadir).await?;
        let new_account_url = dir
            .get("newAccount")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "ACME directory missing newAccount".to_string())?
            .to_string();
        let kp = rcgen::KeyPair::generate().map_err(|e| format!("ACME account keygen failed: {e}"))?;
        let key_pem = kp.serialize_pem();
        let account = AcmeAccount {
            directory_url: cadir.to_string(),
            key_pem,
            kid: String::new(),
            contact: if email.is_empty() { String::new() } else { format!("mailto:{email}") },
            created_at: chrono::Utc::now().timestamp() as u64,
        };
        let mut payload = json!({"termsOfServiceAgreed": true});
        if !account.contact.is_empty() {
            payload["contact"] = json!([account.contact]);
        }
        let nonce = self.fetch_nonce(cadir, &dir).await?;
        let (status, headers, body) = self
            .acme_post_json_with_nonce(cadir, &dir, &account, None, &new_account_url, &payload, true, nonce, token)
            .await?;
        if status >= 400 {
            return Err(format!("ACME newAccount failed: status={status} body={}", String::from_utf8_lossy(&body)));
        }
        let kid = headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .unwrap_or_else(|| new_account_url.clone());
        let mut acc = account;
        acc.kid = kid;
        self.accounts.lock().insert(cadir.to_string(), acc.clone());
        self.save_accounts();
        info!("ACME account registered at {cadir} ({})", acc.kid);
        Ok(acc)
    }

    async fn fetch_nonce(&self, _cadir: &str, dir: &Value) -> Result<String, String> {
        let new_nonce = dir.get("newNonce").and_then(|v| v.as_str()).ok_or_else(|| "ACME directory missing newNonce".to_string())?;
        let resp = self
            .client
            .head(new_nonce)
            .send()
            .await
            .map_err(|e| format!("ACME newNonce request failed: {e}"))?;
        let resp = if resp.status().is_success() {
            resp
        } else {
            self.client.get(new_nonce).send().await.map_err(|e| format!("ACME newNonce GET failed: {e}"))?
        };
        let nonce = resp
            .headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .ok_or_else(|| "ACME newNonce missing Replay-Nonce".to_string())?;
        Ok(nonce)
    }

    async fn acme_post_json(
        &self,
        cadir: &str,
        dir: &Value,
        account: &AcmeAccount,
        url: &str,
        payload: &Value,
        use_jwk: bool,
        token: &CancellationToken,
    ) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>), String> {
        let nonce = self.fetch_nonce(cadir, dir).await?;
        self.acme_post_json_with_nonce(cadir, dir, account, Some(&account.kid), url, payload, use_jwk, nonce, token).await
    }

    async fn acme_post_json_with_nonce(
        &self,
        cadir: &str,
        dir: &Value,
        account: &AcmeAccount,
        kid: Option<&str>,
        url: &str,
        payload: &Value,
        use_jwk: bool,
        mut nonce: String,
        token: &CancellationToken,
    ) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>), String> {
        for attempt in 0..3 {
            if token.is_cancelled() {
                return Err("Cancelled".into());
            }
            let body = sign_jws(account, kid, url, Some(payload), &nonce, use_jwk)?;
            let resp = self
                .client
                .post(url)
                .header("content-type", "application/jose+json")
                .header("accept", "application/json")
                .body(body)
                .send()
                .await
                .map_err(|e| format!("ACME POST failed: {e}"))?;
            let status = resp.status().as_u16();
            let headers = resp.headers().clone();
            let new_nonce = headers.get("replay-nonce").and_then(|v| v.to_str().ok()).map(|s| s.to_string());
            let body_bytes = resp.bytes().await.map_err(|e| format!("ACME response read failed: {e}"))?.to_vec();
            if status == 400 && String::from_utf8_lossy(&body_bytes).contains("badNonce") && attempt < 2 {
                nonce = if let Some(n) = new_nonce {
                    n
                } else {
                    self.fetch_nonce(cadir, dir).await?
                };
                continue;
            }
            return Ok((status, headers, body_bytes));
        }
        Err("ACME request exhausted retries".into())
    }

    async fn acme_post_raw(
        &self,
        cadir: &str,
        dir: &Value,
        account: &AcmeAccount,
        url: &str,
        payload: &Value,
        use_jwk: bool,
        accept: &str,
        token: &CancellationToken,
    ) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>), String> {
        let nonce = self.fetch_nonce(cadir, dir).await?;
        let body = sign_jws(account, Some(&account.kid), url, Some(payload), &nonce, use_jwk)?;
        let resp = self
            .client
            .post(url)
            .header("content-type", "application/jose+json")
            .header("accept", accept)
            .body(body)
            .send()
            .await
            .map_err(|e| format!("ACME POST failed: {e}"))?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let body_bytes = resp.bytes().await.map_err(|e| format!("ACME response read failed: {e}"))?.to_vec();
        if token.is_cancelled() {
            return Err("Cancelled".into());
        }
        Ok((status, headers, body_bytes))
    }
}

struct AcmeMaterial {
    cert_pem: String,
    key_pem: String,
    issuer_pem: String,
    info: Value,
}

impl AcmeAccount {
    fn jwk(&self) -> Result<Value, String> {
        let kp = rcgen::KeyPair::from_pkcs8_pem_and_sign_algo(&self.key_pem, &rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("ACME account key parse failed: {e}"))?;
        let raw = kp.public_key_raw();
        if raw.len() != 65 || raw[0] != 4 {
            return Err("ACME account key is not P-256".into());
        }
        Ok(json!({
            "crv": "P-256",
            "kty": "EC",
            "x": b64_url(&raw[1..33]),
            "y": b64_url(&raw[33..65]),
        }))
    }
    fn thumbprint(&self) -> Result<String, String> {
        let jwk = self.jwk()?;
        let mut m = Map::new();
        m.insert("crv".into(), jwk.get("crv").cloned().unwrap_or(Value::Null));
        m.insert("kty".into(), jwk.get("kty").cloned().unwrap_or(Value::Null));
        m.insert("x".into(), jwk.get("x").cloned().unwrap_or(Value::Null));
        m.insert("y".into(), jwk.get("y").cloned().unwrap_or(Value::Null));
        let s = serde_json::to_string(&Value::Object(m)).unwrap_or_default();
        Ok(b64_url(&Sha256::digest(s.as_bytes())))
    }
}

fn sign_jws(
    account: &AcmeAccount,
    kid: Option<&str>,
    url: &str,
    payload: Option<&Value>,
    nonce: &str,
    use_jwk: bool,
) -> Result<String, String> {
    let mut protected = Map::new();
    protected.insert("alg".into(), json!("ES256"));
    protected.insert("nonce".into(), json!(nonce));
    protected.insert("url".into(), json!(url));
    if use_jwk || kid.is_none() || kid.unwrap_or("").is_empty() {
        protected.insert("jwk".into(), account.jwk()?);
    } else {
        protected.insert("kid".into(), json!(kid.unwrap_or("")));
    }
    let protected_b64 = b64_url(serde_json::to_string(&Value::Object(protected)).unwrap_or_default().as_bytes());
    let payload_b64 = match payload {
        Some(Value::Null) | None => String::new(),
        Some(v) => b64_url(serde_json::to_string(v).unwrap_or_default().as_bytes()),
    };
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let kp = rcgen::KeyPair::from_pkcs8_pem_and_sign_algo(&account.key_pem, &rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("ACME account key parse failed: {e}"))?;
    let der = kp.serialize_der();
    let rng = SystemRandom::new();
    let ring_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng)
        .map_err(|e| format!("ACME account key ring failed: {e}"))?;
    let sig = ring_kp
        .sign(&rng, signing_input.as_bytes())
        .map_err(|_| "ACME JWS sign failed".to_string())?;
    Ok(serde_json::to_string(&json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": b64_url(sig.as_ref()),
    }))
    .unwrap_or_default())
}

fn acme_authz_error(authz: &Value) -> String {
    let mut details = Vec::new();
    if let Some(chs) = authz.get("challenges").and_then(|v| v.as_array()) {
        for c in chs {
            if let Some(e) = c.get("error") {
                let t = e.get("type").and_then(|v| v.as_str()).unwrap_or("");
                let d = e.get("detail").and_then(|v| v.as_str()).unwrap_or("");
                if !d.is_empty() {
                    details.push(format!("{t}: {d}"));
                } else if !t.is_empty() {
                    details.push(t.to_string());
                }
            }
        }
    }
    if details.is_empty() {
        "ACME authorization failed".to_string()
    } else {
        format!("ACME authorization failed: {}", details.join("; "))
    }
}

struct GeneratedAcmeKey {
    pem: String,
    pkcs8_der: Vec<u8>,
    alg: &'static rcgen::SignatureAlgorithm,
    rsa: Option<rsa::RsaPrivateKey>,
}

fn generate_acme_key(key_type: &str) -> Result<GeneratedAcmeKey, String> {
    let t = key_type.trim().to_ascii_uppercase();
    if t == "4096" || t == "RSA4096" {
        use rsa::pkcs8::EncodePrivateKey;
        let mut rng = rand::thread_rng();
        let key = rsa::RsaPrivateKey::new(&mut rng, 4096).map_err(|e| format!("RSA keygen failed: {e}"))?;
        let der = key.to_pkcs8_der().map_err(|e| format!("RSA encode failed: {e}"))?;
        let der_bytes = der.as_bytes().to_vec();
        let b64 = b64_std(&der_bytes);
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        return Ok(GeneratedAcmeKey { pem, pkcs8_der: der_bytes, alg: &rcgen::PKCS_RSA_SHA256, rsa: Some(key) });
    }
    if t == "2048" || t == "RSA2048" || t == "RSA" || t.is_empty() {
        use rsa::pkcs8::EncodePrivateKey;
        let mut rng = rand::thread_rng();
        let key = rsa::RsaPrivateKey::new(&mut rng, 2048).map_err(|e| format!("RSA keygen failed: {e}"))?;
        let der = key.to_pkcs8_der().map_err(|e| format!("RSA encode failed: {e}"))?;
        let der_bytes = der.as_bytes().to_vec();
        let b64 = b64_std(&der_bytes);
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        return Ok(GeneratedAcmeKey { pem, pkcs8_der: der_bytes, alg: &rcgen::PKCS_RSA_SHA256, rsa: Some(key) });
    }
    if t == "P384" || t == "EC384" || t == "384" || t == "EC-384" {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)
            .map_err(|e| format!("EC384 keygen failed: {e}"))?;
        let der = kp.serialize_der();
        return Ok(GeneratedAcmeKey { pem: kp.serialize_pem(), pkcs8_der: der, alg: &rcgen::PKCS_ECDSA_P384_SHA384, rsa: None });
    }
    if t == "P256" || t == "EC256" || t == "256" || t == "EC-256" || t == "ECDSA256" || t.is_empty() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("EC256 keygen failed: {e}"))?;
        let der = kp.serialize_der();
        return Ok(GeneratedAcmeKey { pem: kp.serialize_pem(), pkcs8_der: der, alg: &rcgen::PKCS_ECDSA_P256_SHA256, rsa: None });
    }
    Err(format!("UnsupportedACMEKeyType {key_type}"))
}

fn build_csr(key: &GeneratedAcmeKey, domains: &[String]) -> Result<Vec<u8>, String> {
    if let Some(rsa_key) = &key.rsa {
        return build_rsa_csr(rsa_key, domains);
    }
    let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &rustls_pki_types::PrivatePkcs8KeyDer::from(key.pkcs8_der.as_slice()),
        key.alg,
    )
    .map_err(|e| format!("generated key invalid: {e}"))?;
    let mut params = rcgen::CertificateParams::new(domains.to_vec()).map_err(|e| format!("csr params: {e}"))?;
    if let Some(cn) = domains.first() {
        params.distinguished_name.push(rcgen::DnType::CommonName, cn);
    }
    let csr = params.serialize_request(&kp).map_err(|e| format!("csr: {e}"))?;
    Ok(csr.der().as_ref().to_vec())
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len < 256 {
        vec![0x81, len as u8]
    } else if len < 65536 {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}
fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut c = Vec::new();
    for p in parts { c.extend_from_slice(p); }
    der_tlv(0x30, &c)
}
fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut c = Vec::new();
    for p in parts { c.extend_from_slice(p); }
    der_tlv(0x31, &c)
}
fn der_oid(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, bytes)
}
fn der_int(bytes: &[u8]) -> Vec<u8> {
    let mut i = 0;
    while i + 1 < bytes.len() && bytes[i] == 0 { i += 1; }
    let mut v = bytes[i..].to_vec();
    if v.first().map(|b| b & 0x80 != 0).unwrap_or(false) {
        v.insert(0, 0);
    }
    der_tlv(0x02, &v)
}
fn der_null() -> Vec<u8> { vec![0x05, 0x00] }

fn build_rsa_csr(key: &rsa::RsaPrivateKey, domains: &[String]) -> Result<Vec<u8>, String> {
    use rsa::traits::PublicKeyParts;
    // subject: CN=first domain
    let cn = domains.first().map(|s| s.as_str()).unwrap_or("");
    let atv_cn = der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0c, cn.as_bytes()),
    ]);
    let subject = der_seq(&[der_set(&[atv_cn])]);
    // SubjectPublicKeyInfo for RSA
    let rsa_pub_seq = der_seq(&[
        der_int(&key.n().to_bytes_be()),
        der_int(&key.e().to_bytes_be()),
    ]);
    let rsa_alg = der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]), der_null()]);
    let spki = der_seq(&[rsa_alg, der_tlv(0x03, &{
        let mut b = vec![0u8];
        b.extend_from_slice(&rsa_pub_seq);
        b
    })]);
    // extensions: subjectAltName
    let mut gn_content = Vec::new();
    for d in domains {
        if let Ok(ip) = d.parse::<std::net::IpAddr>() {
            match ip {
                std::net::IpAddr::V4(v4) => gn_content.extend_from_slice(&der_tlv(0x87, &v4.octets())),
                std::net::IpAddr::V6(v6) => gn_content.extend_from_slice(&der_tlv(0x87, &v6.octets())),
            }
        } else {
            gn_content.extend_from_slice(&der_tlv(0x82, d.as_bytes()));
        }
    }
    let san_seq = der_tlv(0x30, &gn_content);
    let san_ext = der_seq(&[
        der_oid(&[0x55, 0x1d, 0x11]),
        der_tlv(0x04, &san_seq),
    ]);
    let ext_request_attr = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e]),
        der_set(&[der_seq(&[san_ext])]),
    ]);
    let attributes = der_tlv(0xa0, &ext_request_attr);
    let cri = der_seq(&[
        der_int(&[0]),
        subject,
        spki,
        attributes,
    ]);
    let digest = Sha256::digest(&cri);
    let sig = key
        .sign(rsa::Pkcs1v15Sign::new::<Sha256>(), &digest)
        .map_err(|e| format!("RSA CSR sign failed: {e}"))?;
    let sig_alg = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
        der_null(),
    ]);
    let mut sig_bits = vec![0u8];
    sig_bits.extend_from_slice(&sig);
    Ok(der_seq(&[cri, sig_alg, der_tlv(0x03, &sig_bits)]))
}

fn load_accounts(path: &Path) -> HashMap<String, AcmeAccount> {
    let mut out = HashMap::new();
    if let Ok(bytes) = fs::read(path) {
        if let Ok(map) = serde_json::from_slice::<HashMap<String, AcmeAccount>>(&bytes) {
            return map;
        }
        if let Ok(list) = serde_json::from_slice::<Vec<AcmeAccount>>(&bytes) {
            for a in list {
                out.insert(a.directory_url.clone(), a);
            }
        }
    }
    out
}

// ---------------- helpers ----------------
fn string_field(v: &Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).map(|s| s.to_string()).unwrap_or_default()
}
fn bool_field(v: &Value, key: &str) -> bool {
    crate::util::parse_bool(v.get(key), false)
}
fn num_i64(v: Option<&Value>, default: i64) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(default),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(default),
        _ => default,
    }
}

fn cert_from_persist(v: &Value) -> SslCert {
    let mut clean = v.clone();
    if let Some(obj) = clean.as_object_mut() {
        if obj.get("SyncClientList").map(|x| x.is_null()).unwrap_or(false) {
            obj.insert("SyncClientList".into(), json!([]));
        }
        if !obj.get("ExtParams").map(|x| x.is_object()).unwrap_or(false) {
            obj.insert("ExtParams".into(), json!({}));
        }
    }
    let mut c: SslCert = serde_json::from_value(clean).unwrap_or_default();
    if !c.ext_params.is_object() {
        c.ext_params = json!({});
    }
    if c.add_from.is_empty() {
        c.add_from = "file".into();
    }
    if c.sync_info.is_null() {
        c.sync_info = Value::Null;
    }
    c
}

fn validate_acme_ext(ext: Option<&Value>) -> Result<(), String> {
    let obj = ext.and_then(|v| v.as_object());
    let get_str = |k: &str| -> String {
        obj.and_then(|o| o.get(k))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let dns = get_str("acmeDNSServer");
    if dns.is_empty() {
        return Err("miss param acmeDNSServer".into());
    }
    let key_type = get_str("acmeKeyType");
    if key_type.is_empty() {
        return Err("miss param acmeKeyType".into());
    }
    let lower_dns = dns.to_ascii_lowercase();
    if !matches!(lower_dns.as_str(), "http" | "https" | "unnecessary") {
        if get_str("acmeDNSID").is_empty() {
            return Err("miss param acmeDNSID".into());
        }
        if get_str("acmeDNSSecret").is_empty() {
            return Err("miss param acmeDNSSecret".into());
        }
    }
    let domains_val = obj.and_then(|o| o.get("acmeDomains"));
    if !domains_val.map(|v| v.is_array()).unwrap_or(false) {
        return Err("miss param acmeDomains".into());
    }
    let domains: Vec<String> = domains_val
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    if domains.is_empty() {
        return Err("DomainListCannotBeEmpty".into());
    }
    if get_str("acmeIdentifierMode") == "dynamicIP" {
        let src = obj.and_then(|o| o.get("acmeIPSource"));
        let family = src.and_then(|s| s.get("family")).and_then(|v| v.as_i64());
        let valid = matches!(family, Some(4) | Some(6))
            && src.and_then(|s| s.get("type")).and_then(|v| v.as_str()).map(|t| !t.is_empty()).unwrap_or(false);
        if !valid {
            return Err("IPSourceInvalidConfig".into());
        }
    }
    Ok(())
}

fn cert_from_body(body: &Value, old: Option<&SslCert>) -> Result<SslCert, String> {
    let mut c = SslCert {
        remark: string_field(body, "Remark"),
        enable: bool_field(body, "Enable"),
        add_from: string_field(body, "AddFrom"),
        cert_base64: string_field(body, "CertBase64"),
        key_base64: string_field(body, "KeyBase64"),
        issuer_certificate: string_field(body, "IssuerCertificate"),
        mapping_to_path: bool_field(body, "MappingToPath"),
        mapping_path: string_field(body, "MappingPath"),
        mapping_change_script: string_field(body, "MappingChangeScript"),
        all_sync_client: bool_field(body, "AllSyncClient"),
        sync_info: Value::Null,
        ..Default::default()
    };
    if c.add_from.is_empty() {
        c.add_from = "file".into();
    }
    if !matches!(c.add_from.as_str(), "file" | "path" | "acme" | "fnos" | "platform" | "sync") {
        return Err(format!("UnsupportedAddFrom {}", c.add_from));
    }
    if let Some(ext) = body.get("ExtParams").and_then(|v| v.as_object()) {
        c.ext_params = Value::Object(ext.clone());
    } else if let Some(old) = old {
        if old.ext_params.is_object() {
            c.ext_params = old.ext_params.clone();
        } else {
            c.ext_params = json!({});
        }
    } else {
        c.ext_params = json!({});
    }
    if c.add_from == "acme" {
        if let Some(ext) = c.ext_params.as_object_mut() {
            if !ext.contains_key("acmePropagationTimeout") {
                ext.insert("acmePropagationTimeout".into(), json!(180));
            }
        }
    }
    // Legacy e2e compatibility: CertPEM / KeyPEM are converted to base64(PEM).
    if c.cert_base64.trim().is_empty() {
        if let Some(pem) = body.get("CertPEM").and_then(|v| v.as_str()) {
            if !pem.trim().is_empty() {
                c.cert_base64 = b64_std(pem.as_bytes());
            }
        }
    }
    if c.key_base64.trim().is_empty() {
        if let Some(pem) = body.get("KeyPEM").and_then(|v| v.as_str()) {
            if !pem.trim().is_empty() {
                c.key_base64 = b64_std(pem.as_bytes());
            }
        }
    }
    if let Some(list) = body.get("SyncClientList").and_then(|v| v.as_array()) {
        for v in list {
            if let Some(s) = v.as_str() {
                c.sync_client_list.push(s.to_string());
            }
        }
    } else if let Some(old) = old {
        c.sync_client_list = old.sync_client_list.clone();
    }
    if c.add_from == "file" {
        if !c.cert_base64.is_empty() || !c.key_base64.is_empty() {
            parse_ssl_certificate(&c.cert_base64, &c.key_base64)?;
        } else if let Some(old) = old {
            // PUT without re-sending certificate material keeps existing material.
            c.cert_base64 = old.cert_base64.clone();
            c.key_base64 = old.key_base64.clone();
            c.issuer_certificate = old.issuer_certificate.clone();
        } else {
            let legacy = body.get("AddFrom").is_none()
                && !string_field(body, "Key").is_empty()
                && body.get("CertsInfo").map(|v| v.is_object()).unwrap_or(false);
            if !legacy {
                return Err("CertBase64CannotBeEmpty".into());
            }
        }
    }
    // Preserve additional update-only fields from old configuration.
    if let Some(old) = old {
        if !body.get("AddTime").is_some() {
            c.add_time = old.add_time.clone();
        }
        if !body.get("UpdateTime").is_some() {
            c.update_time = old.update_time.clone();
        }
        if !body.get("AcmeErrorMsg").is_some() {
            c.acme_error_msg = old.acme_error_msg.clone();
        }
        if !body.get("IssuerCertificate").is_some() && c.add_from == old.add_from {
            c.issuer_certificate = old.issuer_certificate.clone();
        }
    }
    Ok(c)
}

fn load_path_certificate(c: &mut SslCert) -> Result<Option<Value>, String> {
    let ext = c.ext_params.as_object().cloned().unwrap_or_default();
    let cert_path = ext.get("certPath").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let key_path = ext.get("keyPath").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if cert_path.is_empty() {
        return Err("CertPathCannotBeEmpty".into());
    }
    let cert_bytes = fs::read(&cert_path).map_err(|e| format!("ReadCertFileError: {e}"))?;
    let mut key_bytes = Vec::new();
    if !key_path.is_empty() {
        key_bytes = fs::read(&key_path).map_err(|e| format!("ReadKeyFileError: {e}"))?;
    }
    if key_bytes.is_empty() {
        key_bytes = cert_bytes.clone();
    }
    c.cert_base64 = b64_std(&cert_bytes);
    c.key_base64 = b64_std(&key_bytes);
    let info = parse_ssl_certificate(&c.cert_base64, &c.key_base64)?;
    Ok(if info.is_null() { None } else { Some(info) })
}

fn recompute_all(certs: &mut [SslCert]) {
    for c in certs.iter_mut() {
        if c.add_from == "path" || c.add_from == "fnos" || c.add_from == "platform" {
            match load_path_certificate(c) {
                Ok(info) => c.certs_info = info,
                Err(e) => c.acme_error_msg = e,
            }
            continue;
        }
        if !c.cert_base64.trim().is_empty() {
            match parse_ssl_certificate(&c.cert_base64, &c.key_base64) {
                Ok(info) => c.certs_info = if info.is_null() { None } else { Some(info) },
                Err(_) => {}
            }
        }
    }
}

// ---------------- ZIP (stored) writer ----------------
fn zip_store(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    let now = chrono::Local::now();
    let dos_time = ((now.hour() as u16) << 11) | ((now.minute() as u16) << 5) | ((now.second() as u16) / 2);
    let year = (now.year() - 1980).clamp(0, 127) as u16;
    let dos_date = (year << 9) | ((now.month() as u16) << 5) | (now.day() as u16);
    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32fast::hash(data);
        let offset = out.len() as u32;
        // local file header
        out.extend_from_slice(&0x04034b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);
        // central directory header
        central.extend_from_slice(&0x02014b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&dos_time.to_le_bytes());
        central.extend_from_slice(&dos_date.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x06054b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

// Expose zip helper to modules handler if needed.
pub fn make_zip(name: &str, cert_pem: &[u8], key_pem: &[u8], issuer_pem: &[u8]) -> Vec<u8> {
    let mut crt = cert_pem.to_vec();
    crt.extend_from_slice(issuer_pem);
    let mut bundle = crt.clone();
    bundle.extend_from_slice(key_pem);
    zip_store(&[
        (format!("{name}.crt"), crt),
        (format!("{name}.pem"), bundle),
        (format!("{name}.key"), key_pem.to_vec()),
    ])
}


impl SslCert {
    pub fn cert_pem_bytes(&self) -> Vec<u8> {
        unb64_std(&self.cert_base64).unwrap_or_default()
    }
    pub fn key_pem_bytes(&self) -> Vec<u8> {
        unb64_std(&self.key_base64).unwrap_or_default()
    }
    pub fn issuer_pem_bytes(&self) -> Vec<u8> {
        unb64_std(&self.issuer_certificate).unwrap_or_default()
    }
}

pub fn certs_for_tls(mgr: &SslManager) -> (Vec<(String, Vec<String>, String, String)>, Option<String>) {
    let st = mgr.state.lock();
    let mut entries = Vec::new();
    for c in &st.certs {
        if !c.enable || c.cert_base64.trim().is_empty() || c.key_base64.trim().is_empty() {
            continue;
        }
        let cert_pem = String::from_utf8_lossy(&c.cert_pem_bytes()).to_string();
        let key_pem = String::from_utf8_lossy(&c.key_pem_bytes()).to_string();
        if cert_pem.trim().is_empty() || key_pem.trim().is_empty() {
            continue;
        }
        let mut names: Vec<String> = c
            .certs_info
            .as_ref()
            .and_then(|ci| ci.get("Domains"))
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_lowercase())).collect())
            .unwrap_or_default();
        if names.is_empty() {
            names.push("*".into());
        }
        entries.push((c.key.clone(), names, cert_pem, key_pem));
    }
    (entries, Some(st.settings.default_certificate_key.clone()).filter(|s| !s.is_empty()))
}

pub fn default_certificate_key(mgr: &SslManager) -> String {
    mgr.state.lock().settings.default_certificate_key.clone()
}

pub fn all_certs_snapshot(mgr: &SslManager) -> Vec<SslCert> {
    mgr.state.lock().certs.clone()
}

pub fn cert_keys_snapshot(mgr: &SslManager) -> Vec<(String, bool, String)> {
    mgr.state.lock().certs.iter().map(|c| (c.key.clone(), c.enable, c.add_from.clone())).collect()
}

pub fn default_settings_email(mgr: &SslManager) -> String {
    mgr.state.lock().settings.default_acme_email.clone()
}

// helper used by tests / handlers to build empty response
pub fn json_resp_value(v: Value) -> Value {
    v
}
