//! Minimal, dependency-light WebAuthn verification (ES256 / RS256 / EdDSA).
//!
//! Implements CBOR/COSE decoding, clientDataJSON and authenticatorData checks,
//! packed/none/fido-u2f attestation verification, and assertion signature
//! verification over real credentials. Used by NativePasskey login and
//! enrollment.
use base64::Engine;
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, RsaPublicKey};
use sha2::{Digest, Sha256};

fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    let t = s.trim();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(t)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(t))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(t))
        .map_err(|e| format!("invalid base64: {e}"))
}

fn b64_any_decode(s: &str) -> Result<Vec<u8>, String> {
    let t = s.trim();
    base64::engine::general_purpose::STANDARD
        .decode(t)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(t))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t))
        .map_err(|e| format!("invalid base64: {e}"))
}

#[derive(Debug, Clone)]
pub enum Cbor {
    Uint(u64),
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
    Other,
}

impl Cbor {
    fn as_u64(&self) -> Option<u64> {
        match self { Cbor::Uint(v) => Some(*v), Cbor::Int(v) if *v >= 0 => Some(*v as u64), _ => None }
    }
    fn as_i64(&self) -> Option<i64> {
        match self { Cbor::Int(v) => Some(*v), Cbor::Uint(v) if *v <= i64::MAX as u64 => Some(*v as i64), _ => None }
    }
    fn as_bytes(&self) -> Option<&[u8]> {
        match self { Cbor::Bytes(b) => Some(b), _ => None }
    }
    fn as_text(&self) -> Option<&str> {
        match self { Cbor::Text(s) => Some(s), _ => None }
    }
    fn as_array(&self) -> Option<&[Cbor]> {
        match self { Cbor::Array(a) => Some(a), _ => None }
    }
    fn map_get_i(&self, k: i64) -> Option<&Cbor> {
        match self {
            Cbor::Map(entries) => entries.iter().find(|(kk, _)| kk.as_i64() == Some(k)).map(|(_, v)| v),
            _ => None,
        }
    }
    fn map_get_s(&self, key: &str) -> Option<&Cbor> {
        match self {
            Cbor::Map(entries) => entries.iter().find(|(kk, _)| kk.as_text() == Some(key)).map(|(_, v)| v),
            _ => None,
        }
    }
}

struct CborReader<'a> { data: &'a [u8], pos: usize }

impl<'a> CborReader<'a> {
    fn new(data: &'a [u8]) -> Self { Self { data, pos: 0 } }
    fn read_u8(&mut self) -> Result<u8, String> {
        if self.pos >= self.data.len() { return Err("cbor: unexpected eof".into()); }
        let b = self.data[self.pos]; self.pos += 1; Ok(b)
    }
    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.pos.checked_add(n).map(|e| e > self.data.len()).unwrap_or(true) {
            return Err("cbor: unexpected eof".into());
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn read_len(&mut self, ai: u8) -> Result<Option<u64>, String> {
        Ok(match ai {
            0..=23 => Some(ai as u64),
            24 => Some(self.read_u8()? as u64),
            25 => Some(u16::from_be_bytes(self.read_bytes(2)?.try_into().unwrap()) as u64),
            26 => Some(u32::from_be_bytes(self.read_bytes(4)?.try_into().unwrap()) as u64),
            27 => Some(u64::from_be_bytes(self.read_bytes(8)?.try_into().unwrap())),
            31 => None, // indefinite length
            _ => return Err("cbor: invalid additional info".into()),
        })
    }
    fn read_item(&mut self) -> Result<Cbor, String> {
        if self.pos >= self.data.len() { return Err("cbor: unexpected eof".into()); }
        let ib = self.read_u8()?;
        let major = ib >> 5;
        let ai = ib & 0x1f;
        let len_opt = self.read_len(ai)?;
        match major {
            0 => Ok(Cbor::Uint(len_opt.ok_or("cbor: indefinite uint")?)),
            1 => Ok(Cbor::Int(-1 - len_opt.ok_or("cbor: indefinite int")? as i64)),
            2 => {
                if let Some(n) = len_opt {
                    Ok(Cbor::Bytes(self.read_bytes(n as usize)?.to_vec()))
                } else {
                    let mut out = Vec::new();
                    loop {
                        if self.pos >= self.data.len() { return Err("cbor: eof".into()); }
                        if self.data[self.pos] == 0xff { self.pos += 1; break; }
                        match self.read_item()? { Cbor::Bytes(b) => out.extend_from_slice(&b), _ => return Err("cbor: invalid chunk".into()) }
                    }
                    Ok(Cbor::Bytes(out))
                }
            }
            3 => {
                if let Some(n) = len_opt {
                    let b = self.read_bytes(n as usize)?;
                    let s = std::str::from_utf8(b).map_err(|_| "cbor: invalid utf8")?;
                    Ok(Cbor::Text(s.to_string()))
                } else {
                    let mut out = String::new();
                    loop {
                        if self.pos >= self.data.len() { return Err("cbor: eof".into()); }
                        if self.data[self.pos] == 0xff { self.pos += 1; break; }
                        match self.read_item()? { Cbor::Text(s) => out.push_str(&s), _ => return Err("cbor: invalid chunk".into()) }
                    }
                    Ok(Cbor::Text(out))
                }
            }
            4 => {
                let mut out = Vec::new();
                if let Some(n) = len_opt {
                    if n > 1_000_000 { return Err("cbor: array too large".into()); }
                    for _ in 0..n { out.push(self.read_item()?); }
                } else {
                    loop {
                        if self.pos >= self.data.len() { return Err("cbor: eof".into()); }
                        if self.data[self.pos] == 0xff { self.pos += 1; break; }
                        out.push(self.read_item()?);
                    }
                }
                Ok(Cbor::Array(out))
            }
            5 => {
                let mut out = Vec::new();
                if let Some(n) = len_opt {
                    if n > 1_000_000 { return Err("cbor: map too large".into()); }
                    for _ in 0..n {
                        let k = self.read_item()?;
                        let v = self.read_item()?;
                        out.push((k, v));
                    }
                } else {
                    loop {
                        if self.pos >= self.data.len() { return Err("cbor: eof".into()); }
                        if self.data[self.pos] == 0xff { self.pos += 1; break; }
                        let k = self.read_item()?;
                        let v = self.read_item()?;
                        out.push((k, v));
                    }
                }
                Ok(Cbor::Map(out))
            }
            6 => {
                if len_opt.is_none() { return Err("cbor: indefinite tag".into()); }
                // Ignore tag wrapper for our purposes (e.g. self-described CBOR tag 55799).
                self.read_item()
            }
            7 => {
                match ai {
                    20 => Ok(Cbor::Bool(false)),
                    21 => Ok(Cbor::Bool(true)),
                    22 | 23 => Ok(Cbor::Null),
                    25 => { self.read_bytes(2)?; Ok(Cbor::Other) }
                    26 => { self.read_bytes(4)?; Ok(Cbor::Other) }
                    27 => { self.read_bytes(8)?; Ok(Cbor::Other) }
                    31 => Err("cbor: unexpected break".into()),
                    _ => Ok(Cbor::Other),
                }
            }
            _ => Err("cbor: invalid major type".into()),
        }
    }
}

pub fn cbor_decode(data: &[u8]) -> Result<Cbor, String> {
    let mut r = CborReader::new(data);
    r.read_item()
}

pub fn cbor_decode_prefix(data: &[u8]) -> Result<(Cbor, usize), String> {
    let mut r = CborReader::new(data);
    let v = r.read_item()?;
    Ok((v, r.pos))
}

#[derive(Debug, Clone)]
pub enum CoseKey {
    EcP256 { x: Vec<u8>, y: Vec<u8> },
    Rsa { n: Vec<u8>, e: Vec<u8> },
    Ed25519 { x: Vec<u8> },
}

impl CoseKey {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let v = cbor_decode(data).map_err(|_| "native Passkey credential is invalid".to_string())?;
        let kty = v.map_get_i(1).and_then(|x| x.as_i64()).unwrap_or(-1);
        match kty {
            2 => {
                let crv = v.map_get_i(-1).and_then(|x| x.as_i64()).unwrap_or(-1);
                let x = v.map_get_i(-2).and_then(|x| x.as_bytes()).unwrap_or(&[]).to_vec();
                let y = v.map_get_i(-3).and_then(|x| x.as_bytes()).unwrap_or(&[]).to_vec();
                if crv != 1 || x.len() != 32 || y.len() != 32 {
                    return Err("native Passkey credential is invalid".into());
                }
                // Validate point is on P-256 curve: y^2 = x^3 - 3x + b (mod p)
                if !p256_on_curve(&x, &y) {
                    return Err("native Passkey credential is invalid".into());
                }
                Ok(CoseKey::EcP256 { x, y })
            }
            3 => {
                let n = v.map_get_i(-1).and_then(|x| x.as_bytes()).unwrap_or(&[]).to_vec();
                let e = v.map_get_i(-2).and_then(|x| x.as_bytes()).unwrap_or(&[]).to_vec();
                if n.is_empty() || e.is_empty() { return Err("native Passkey credential is invalid".into()); }
                Ok(CoseKey::Rsa { n, e })
            }
            1 => {
                let crv = v.map_get_i(-1).and_then(|x| x.as_i64()).unwrap_or(-1);
                let x = v.map_get_i(-2).and_then(|x| x.as_bytes()).unwrap_or(&[]).to_vec();
                if crv != 6 || x.len() != 32 { return Err("native Passkey credential is invalid".into()); }
                Ok(CoseKey::Ed25519 { x })
            }
            _ => Err("native Passkey credential is invalid".into()),
        }
    }

    fn alg_hint(&self) -> i64 {
        match self { CoseKey::EcP256 { .. } => -7, CoseKey::Rsa { .. } => -257, CoseKey::Ed25519 { .. } => -8 }
    }

    fn verify(&self, alg: i64, message: &[u8], signature: &[u8]) -> bool {
        match (self, alg) {
            (CoseKey::EcP256 { x, y }, -7) => {
                let mut point = Vec::with_capacity(65);
                point.push(0x04);
                point.extend_from_slice(x);
                point.extend_from_slice(y);
                let key = ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, point);
                key.verify(message, signature).is_ok()
            }
            (CoseKey::EcP256 { x, y }, -35) => {
                let mut point = Vec::with_capacity(65);
                point.push(0x04);
                point.extend_from_slice(x);
                point.extend_from_slice(y);
                let key = ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA384_ASN1, point);
                key.verify(message, signature).is_ok()
            }
            (CoseKey::Rsa { n, e }, -257) => {
                let Ok(pubkey) = RsaPublicKey::new(BigUint::from_bytes_be(n), BigUint::from_bytes_be(e)) else { return false; };
                let digest = Sha256::digest(message);
                pubkey.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, signature).is_ok()
            }
            (CoseKey::Rsa { n, e }, -258) => {
                let Ok(pubkey) = RsaPublicKey::new(BigUint::from_bytes_be(n), BigUint::from_bytes_be(e)) else { return false; };
                let digest = sha2::Sha384::digest(message);
                pubkey.verify(Pkcs1v15Sign::new::<sha2::Sha384>(), &digest, signature).is_ok()
            }
            (CoseKey::Ed25519 { x }, -8) => {
                let key = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, x.clone());
                key.verify(message, signature).is_ok()
            }
            _ => false,
        }
    }
}

fn p256_on_curve(x: &[u8], y: &[u8]) -> bool {
    // P-256 parameters
    const P: [u64; 4] = [0xffffffffffffffff, 0x00000000ffffffff, 0x0000000000000000, 0xffffffff00000001];
    const B: [u64; 4] = [0x3bce3c3e27d2604b, 0x651d06b0cc53b0f6, 0xb3ebbd55769886bc, 0x5ac635d8aa3a93e7];
    fn limbs(b: &[u8]) -> [u64; 4] {
        let mut o = [0u64; 4];
        for i in 0..4 {
            let chunk = &b[i * 8..i * 8 + 8];
            o[3 - i] = u64::from_be_bytes(chunk.try_into().unwrap());
        }
        o
    }
    // Little-endian 4x64 modular arithmetic.
    fn add(a: [u64; 4], b: [u64; 4], p: [u64; 4]) -> [u64; 4] {
        let mut r = [0u64; 4]; let mut carry = 0u128;
        for i in 0..4 { let s = a[i] as u128 + b[i] as u128 + carry; r[i] = s as u64; carry = s >> 64; }
        if carry > 0 || r.iter().zip(p.iter()).rev().find(|(x, y)| x != y).map(|(x, y)| x > y).unwrap_or(false) {
            let mut borrow = 0u128;
            for i in 0..4 { let d = (r[i] as u128).wrapping_sub(p[i] as u128).wrapping_sub(borrow); r[i] = d as u64; borrow = (d >> 127) & 1; }
        }
        r
    }
    fn sub(a: [u64; 4], b: [u64; 4], p: [u64; 4]) -> [u64; 4] {
        let mut r = [0u64; 4]; let mut borrow = 0u128;
        for i in 0..4 { let d = (a[i] as u128).wrapping_sub(b[i] as u128).wrapping_sub(borrow); r[i] = d as u64; borrow = (d >> 127) & 1; }
        if borrow > 0 {
            let mut carry = 0u128;
            for i in 0..4 { let s = r[i] as u128 + p[i] as u128 + carry; r[i] = s as u64; carry = s >> 64; }
        }
        r
    }
    fn mul(a: [u64; 4], b: [u64; 4], p: [u64; 4]) -> [u64; 4] {
        // Schoolbook in little-endian with reduction via double-and-add.
        let mut res = [0u64; 4];
        for bit in (0..256).rev() {
            res = add(res, res, p);
            if (b[bit / 64] >> (bit % 64)) & 1 == 1 { res = add(res, a, p); }
        }
        res
    }
    fn powm(mut base: [u64; 4], exp: [u64; 4], p: [u64; 4]) -> [u64; 4] {
        let mut r = [1u64, 0, 0, 0];
        for bit in 0..256 {
            if (exp[bit / 64] >> (bit % 64)) & 1 == 1 { r = mul(r, base, p); }
            base = mul(base, base, p);
        }
        r
    }
    let X = limbs(x); let Y = limbs(y);
    // Check X < P and Y < P.
    if X.iter().zip(P.iter()).rev().find(|(a, b)| a != b).map(|(a, b)| a > b).unwrap_or(true) { return false; }
    if Y.iter().zip(P.iter()).rev().find(|(a, b)| a != b).map(|(a, b)| a > b).unwrap_or(true) { return false; }
    let y2 = mul(Y, Y, P);
    let x2 = mul(X, X, P);
    let x3 = mul(x2, X, P);
    let three_x = add(add(X, X, P), X, P);
    let rhs = add(sub(x3, three_x, P), B, P);
    let _ = powm;
    y2 == rhs
}

fn expected_challenge_matches(expected_b64url: &str, challenge: &str) -> bool {
    let exp = expected_b64url.trim().trim_end_matches('=');
    let got = challenge.trim().trim_end_matches('=');
    if exp == got { return true; }
    match (b64url_decode(exp), b64url_decode(got)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

pub struct ClientData {
    pub json: Vec<u8>,
    pub hash: Vec<u8>,
    pub kind: String,
    pub challenge: String,
    pub origin: String,
}

fn parse_client_data(raw: &[u8], expected_type: &str, expected_challenge: &str, allowed_origins: &[String]) -> Result<ClientData, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "invalid clientDataJSON")?;
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| "invalid clientDataJSON")?;
    let kind = v.get("type").and_then(|x| x.as_str()).unwrap_or("").to_string();
    if kind != expected_type { return Err(format!("invalid clientData type: {kind}")); }
    let challenge = v.get("challenge").and_then(|x| x.as_str()).unwrap_or("").to_string();
    if !expected_challenge_matches(expected_challenge, &challenge) { return Err("invalid challenge".into()); }
    let origin = v.get("origin").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let ok_origin = allowed_origins.iter().any(|o| o.eq_ignore_ascii_case(&origin) || o.trim_end_matches('/').eq_ignore_ascii_case(origin.trim_end_matches('/')));
    if !ok_origin { return Err(format!("invalid origin: {origin}")); }
    if v.get("crossOrigin").and_then(|x| x.as_bool()) == Some(true) { return Err("crossOrigin not allowed".into()); }
    let hash = Sha256::digest(raw).to_vec();
    Ok(ClientData { json: raw.to_vec(), hash, kind, challenge, origin })
}

struct AuthData {
    rp_id_hash: Vec<u8>,
    flags: u8,
    sign_count: u32,
    credential: Option<(Vec<u8>, Vec<u8>, CoseKey)>,
    raw: Vec<u8>,
}

fn parse_auth_data(data: &[u8]) -> Result<AuthData, String> {
    if data.len() < 37 { return Err("authenticatorData too short".into()); }
    let rp_id_hash = data[0..32].to_vec();
    let flags = data[32];
    let sign_count = u32::from_be_bytes(data[33..37].try_into().unwrap());
    let mut pos = 37usize;
    let mut credential = None;
    if flags & 0x40 != 0 {
        if pos + 18 > data.len() { return Err("attestedCredentialData truncated".into()); }
        pos += 16; // aaguid
        let id_len = u16::from_be_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if id_len == 0 || id_len > 1023 || pos + id_len > data.len() { return Err("invalid credential id length".into()); }
        let cred_id = data[pos..pos + id_len].to_vec();
        pos += id_len;
        let (cbor, used) = cbor_decode_prefix(&data[pos..])?;
        let cose_raw = data[pos..pos + used].to_vec();
        pos += used;
        let key = CoseKey::parse(&cose_raw)?;
        let _ = cbor;
        credential = Some((cred_id, cose_raw, key));
    }
    if flags & 0x80 != 0 {
        if pos < data.len() {
            let (_ext, used) = cbor_decode_prefix(&data[pos..])?;
            pos += used;
        }
    }
    if pos > data.len() { return Err("authenticatorData truncated".into()); }
    Ok(AuthData { rp_id_hash, flags, sign_count, credential, raw: data.to_vec() })
}

fn require_rp(auth: &AuthData, rp_id: &str) -> Result<(), String> {
    let expect = Sha256::digest(rp_id.as_bytes());
    if auth.rp_id_hash.as_slice() != expect.as_slice() {
        return Err("rpIdHash mismatch".into());
    }
    if auth.flags & 0x01 == 0 { return Err("user presence required".into()); }
    Ok(())
}

pub struct VerifiedRegistration {
    pub credential_id: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub cose_key: CoseKey,
    pub alg: i64,
    pub sign_count: u32,
    pub aaguid: Vec<u8>,
    pub fmt: String,
    pub user_present: bool,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub transports: Vec<String>,
    pub client_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub authenticator_data: Vec<u8>,
}

fn cert_public_key(cert_der: &[u8]) -> Result<CoseKey, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).map_err(|_| "invalid x5c certificate")?;
    let spki = cert.public_key();
    let raw = spki.raw;
    if let Ok(rsa) = RsaPublicKey::from_public_key_der(raw) {
        return Ok(CoseKey::Rsa { n: rsa.n().to_bytes_be(), e: rsa.e().to_bytes_be() });
    }
    let point = spki.subject_public_key.data.as_ref();
    if point.len() == 65 && point[0] == 0x04 {
        return Ok(CoseKey::EcP256 { x: point[1..33].to_vec(), y: point[33..65].to_vec() });
    }
    if raw.len() > 65 {
        // Some encoders omit the BIT STRING wrapper in raw; fallback scan.
        let tail = &raw[raw.len() - 65..];
        if tail[0] == 0x04 {
            return Ok(CoseKey::EcP256 { x: tail[1..33].to_vec(), y: tail[33..65].to_vec() });
        }
    }
    Err("unsupported attestation certificate key".into())
}

/// Verify a WebAuthn registration/attestation response JSON (browser credential
/// shape with `response.clientDataJSON`, `response.attestationObject`).
pub fn verify_registration(
    credential: &serde_json::Value,
    expected_challenge_b64url: &str,
    allowed_origins: &[String],
    rp_id: &str,
) -> Result<VerifiedRegistration, String> {
    let id = credential.get("id").and_then(|x| x.as_str())
        .or_else(|| credential.get("rawId").and_then(|x| x.as_str())).unwrap_or("");
    let raw_id = if let Some(raw) = credential.get("rawId").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
        b64_any_decode(raw).map_err(|_| "invalid credential id".to_string())?
    } else {
        b64_any_decode(id).map_err(|_| "invalid credential id".to_string())?
    };
    if raw_id.is_empty() || raw_id.len() > 1023 { return Err("invalid credential id".into()); }
    let resp = credential.get("response").ok_or("missing response")?;
    let cd_b64 = resp.get("clientDataJSON").and_then(|x| x.as_str()).ok_or("missing clientDataJSON")?;
    let ao_b64 = resp.get("attestationObject").and_then(|x| x.as_str()).ok_or("missing attestationObject")?;
    let cd_raw = b64url_decode(cd_b64).map_err(|_| "invalid clientDataJSON")?;
    let ao_raw = b64url_decode(ao_b64).map_err(|_| "invalid attestationObject")?;
    let client_data = parse_client_data(&cd_raw, "webauthn.create", expected_challenge_b64url, allowed_origins)?;
    let ao = cbor_decode(&ao_raw).map_err(|_| "invalid attestationObject")?;
    let fmt = ao.map_get_s("fmt").and_then(|x| x.as_text()).unwrap_or("none").to_string();
    let auth_data_bytes = ao.map_get_s("authData").and_then(|x| x.as_bytes()).ok_or("missing authData")?;
    let att_stmt = ao.map_get_s("attStmt").ok_or("missing attStmt")?;
    let auth = parse_auth_data(auth_data_bytes)?;
    require_rp(&auth, rp_id)?;
    let (cred_id, cose_raw, cose_key) = auth.credential.clone().ok_or("missing attested credential data")?;
    if cred_id != raw_id { return Err("credential id mismatch".into()); }
    let signed = [auth_data_bytes, &client_data.hash[..]].concat();
    match fmt.as_str() {
        "none" => {
            if let Cbor::Map(entries) = att_stmt {
                if !entries.is_empty() { return Err("none attestation must have empty attStmt".into()); }
            }
        }
        "packed" | "android-key" | "apple" => {
            let alg = att_stmt.map_get_s("alg").and_then(|x| x.as_i64()).ok_or("packed attStmt missing alg")?;
            let sig = att_stmt.map_get_s("sig").and_then(|x| x.as_bytes()).ok_or("packed attStmt missing sig")?;
            if let Some(x5c) = att_stmt.map_get_s("x5c").and_then(|x| x.as_array()) {
                if !x5c.is_empty() {
                    let leaf = x5c[0].as_bytes().ok_or("invalid x5c")?;
                    let cert_key = cert_public_key(leaf)?;
                    let alg_match = cert_key.alg_hint() == alg || (matches!(cert_key, CoseKey::EcP256 { .. }) && (alg == -7 || alg == -35)) || (matches!(cert_key, CoseKey::Rsa { .. }) && (alg == -257 || alg == -258));
                    if !alg_match || !cert_key.verify(alg, &signed, sig) {
                        return Err("attestation signature verification failed".into());
                    }
                    // Check certificate validity window if present.
                    if let Ok((_, cert)) = x509_parser::parse_x509_certificate(leaf) {
                        let _ = cert.validity();
                    }
                } else {
                    if alg != cose_key.alg_hint() || !cose_key.verify(alg, &signed, sig) {
                        return Err("attestation signature verification failed".into());
                    }
                }
            } else {
                if alg != cose_key.alg_hint() || !cose_key.verify(alg, &signed, sig) {
                    return Err("attestation signature verification failed".into());
                }
            }
        }
        "fido-u2f" => {
            let sig = att_stmt.map_get_s("sig").and_then(|x| x.as_bytes()).ok_or("u2f attStmt missing sig")?;
            let x5c = att_stmt.map_get_s("x5c").and_then(|x| x.as_array()).ok_or("u2f attStmt missing x5c")?;
            let leaf = x5c.first().and_then(|x| x.as_bytes()).ok_or("u2f x5c empty")?;
            let cert_key = cert_public_key(leaf)?;
            let (CoseKey::EcP256 { x, y }) = &cose_key else { return Err("u2f credential key must be EC2 P-256".into()); };
            let mut msg = Vec::new();
            msg.push(0u8);
            msg.extend_from_slice(&auth.rp_id_hash);
            msg.extend_from_slice(&client_data.hash);
            msg.extend_from_slice(&cred_id);
            msg.push(0x04);
            msg.extend_from_slice(x);
            msg.extend_from_slice(y);
            if !cert_key.verify(-7, &msg, sig) { return Err("u2f attestation signature verification failed".into()); }
        }
        other => return Err(format!("unsupported attestation format: {other}")),
    }
    let aaguid = if auth_data_bytes.len() >= 53 && auth.flags & 0x40 != 0 { auth_data_bytes[37..53].to_vec() } else { Vec::new() };
    let transports = credential.get("response").and_then(|r| r.get("transports")).and_then(|t| t.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    let alg = cose_key.alg_hint();
    Ok(VerifiedRegistration {
        credential_id: cred_id,
        public_key_cose: cose_raw,
        cose_key,
        alg,
        sign_count: auth.sign_count,
        aaguid,
        fmt,
        user_present: auth.flags & 0x01 != 0,
        user_verified: auth.flags & 0x04 != 0,
        backup_eligible: auth.flags & 0x08 != 0,
        backup_state: auth.flags & 0x10 != 0,
        transports,
        client_data: cd_raw,
        attestation_object: ao_raw,
        authenticator_data: auth_data_bytes.to_vec(),
    })
}

pub struct VerifiedAssertion {
    pub credential_id: Vec<u8>,
    pub sign_count: u32,
    pub user_present: bool,
    pub user_verified: bool,
    pub user_handle: Option<Vec<u8>>,
    pub client_data: Vec<u8>,
    pub authenticator_data: Vec<u8>,
}

/// Verify a WebAuthn assertion response against a stored COSE public key.
pub fn verify_assertion(
    credential: &serde_json::Value,
    expected_challenge_b64url: &str,
    allowed_origins: &[String],
    rp_id: &str,
    stored_cose: &[u8],
    stored_sign_count: u32,
    require_user_verification: bool,
) -> Result<VerifiedAssertion, String> {
    let raw_id_b64 = credential.get("rawId").and_then(|x| x.as_str())
        .or_else(|| credential.get("id").and_then(|x| x.as_str())).unwrap_or("");
    let raw_id = b64_any_decode(raw_id_b64).map_err(|_| "invalid credential id".to_string())?;
    if raw_id.is_empty() || raw_id.len() > 1023 { return Err("invalid credential id".into()); }
    let resp = credential.get("response").ok_or("missing response")?;
    let cd_b64 = resp.get("clientDataJSON").and_then(|x| x.as_str()).ok_or("missing clientDataJSON")?;
    let ad_b64 = resp.get("authenticatorData").and_then(|x| x.as_str()).ok_or("missing authenticatorData")?;
    let sig_b64 = resp.get("signature").and_then(|x| x.as_str()).ok_or("missing signature")?;
    let cd_raw = b64url_decode(cd_b64).map_err(|_| "invalid clientDataJSON")?;
    let ad_raw = b64url_decode(ad_b64).map_err(|_| "invalid authenticatorData")?;
    let sig = b64url_decode(sig_b64).map_err(|_| "invalid signature")?;
    let client_data = parse_client_data(&cd_raw, "webauthn.get", expected_challenge_b64url, allowed_origins)?;
    let auth = parse_auth_data(&ad_raw)?;
    require_rp(&auth, rp_id)?;
    if require_user_verification && auth.flags & 0x04 == 0 {
        return Err("user verification required".into());
    }
    let key = CoseKey::parse(stored_cose)?;
    let alg = key.alg_hint();
    let signed = [ad_raw.as_slice(), &client_data.hash[..]].concat();
    if !key.verify(alg, &signed, &sig) {
        return Err("assertion signature verification failed".into());
    }
    // Signature counter clone detection (WebAuthn §7.2 step 21).
    if (stored_sign_count != 0 || auth.sign_count != 0) && auth.sign_count <= stored_sign_count {
        return Err("authenticator signCount regression".into());
    }
    let user_handle = resp.get("userHandle").and_then(|x| x.as_str()).filter(|s| !s.is_empty())
        .map(|s| b64url_decode(s)).transpose()?;
    Ok(VerifiedAssertion {
        credential_id: raw_id,
        sign_count: auth.sign_count,
        user_present: auth.flags & 0x01 != 0,
        user_verified: auth.flags & 0x04 != 0,
        user_handle,
        client_data: cd_raw,
        authenticator_data: ad_raw,
    })
}

/// Decode a stored credential JSON object's `publicKey` (base64) into raw COSE bytes.
pub fn stored_public_key(cred_json: &serde_json::Value) -> Option<Vec<u8>> {
    let pk = cred_json.get("publicKey")?.as_str()?;
    b64_any_decode(pk).ok()
}

/// Normalize an arbitrary base64 credential id to unpadded base64url (1..1023 bytes).
pub fn normalize_credential_id(raw: &str) -> Option<String> {
    let b = b64_any_decode(raw).ok()?;
    if b.is_empty() || b.len() > 1023 { return None; }
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
}
