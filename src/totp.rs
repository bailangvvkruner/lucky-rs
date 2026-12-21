//! RFC 6238 TOTP verification (SHA-1, 6 digits) for LuckyID/2FA flows.
use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha1 = Hmac<Sha1>;

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.trim().trim_end_matches('=').to_ascii_uppercase().chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() { return None; }
    let mut out = Vec::new();
    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    for c in clean.chars() {
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        value = (value << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((value >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

pub fn hotp(secret: &[u8], counter: u64, digits: usize) -> String {
    let mut mac = HmacSha1::new_from_slice(secret).expect("hmac");
    mac.update(&counter.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let code = (((hash[offset] & 0x7f) as u32) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    let modulo = 10u32.pow(digits as u32);
    format!("{:0width$}", code % modulo, width = digits)
}

/// Verify a TOTP code with configurable digits against a base32 secret with ±1 step skew.
pub fn verify_totp_digits(secret_b32: &str, code: &str, digits: usize) -> bool {
    let code = code.trim();
    if digits == 0 || code.len() != digits || !code.bytes().all(|b| b.is_ascii_digit()) { return false; }
    let Some(key) = base32_decode(secret_b32) else { return false; };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let step = now / 30;
    for skew in [-1i64, 0, 1] {
        let c = (step as i64 + skew).max(0) as u64;
        if hotp(&key, c, digits) == code { return true; }
    }
    false
}

/// Verify a 6-digit TOTP code against a base32 secret with ±1 step skew.
pub fn verify_totp(secret_b32: &str, code: &str) -> bool { verify_totp_digits(secret_b32, code, 6) }
