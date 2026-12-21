//! Pure-Rust bcrypt (Provos-Mazières) with Blowfish tables from x/crypto.
//! Produces `$2a$` hashes byte-compatible with Go's golang.org/x/crypto/bcrypt.
use crate::blowfish_const::{P, S0, S1, S2, S3};
use rand::RngCore;

#[derive(Clone)]
struct Blowfish {
    p: [u32; 18],
    s0: [u32; 256],
    s1: [u32; 256],
    s2: [u32; 256],
    s3: [u32; 256],
}

impl Blowfish {
    fn init() -> Self {
        Self { p: P, s0: S0, s1: S1, s2: S2, s3: S3 }
    }
    #[inline]
    fn f(&self, x: u32) -> u32 {
        let a = ((x >> 24) & 0xff) as usize;
        let b = ((x >> 16) & 0xff) as usize;
        let c = ((x >> 8) & 0xff) as usize;
        let d = (x & 0xff) as usize;
        (self.s0[a].wrapping_add(self.s1[b]) ^ self.s2[c]).wrapping_add(self.s3[d])
    }
    fn encrypt_block(&self, l: u32, r: u32) -> (u32, u32) {
        let mut xl = l;
        let mut xr = r;
        xl ^= self.p[0];
        for i in 1..=16 {
            if i % 2 == 1 {
                xr ^= self.f(xl) ^ self.p[i];
            } else {
                xl ^= self.f(xr) ^ self.p[i];
            }
        }
        xr ^= self.p[17];
        (xr, xl)
    }
    fn expand_key(&mut self, key: &[u8]) {
        let mut j = 0usize;
        for i in 0..18 {
            let mut d: u32 = 0;
            for _ in 0..4 {
                d = (d << 8) | key[j] as u32;
                j += 1;
                if j >= key.len() { j = 0; }
            }
            self.p[i] ^= d;
        }
        let (mut l, mut r) = (0u32, 0u32);
        let mut i = 0;
        while i < 18 {
            let (nl, nr) = self.encrypt_block(l, r);
            l = nl; r = nr;
            self.p[i] = l; self.p[i + 1] = r;
            i += 2;
        }
        for box_idx in 0..4 {
            let mut k = 0;
            while k < 256 {
                let (nl, nr) = self.encrypt_block(l, r);
                l = nl; r = nr;
                match box_idx {
                    0 => { self.s0[k] = l; self.s0[k + 1] = r; }
                    1 => { self.s1[k] = l; self.s1[k + 1] = r; }
                    2 => { self.s2[k] = l; self.s2[k + 1] = r; }
                    _ => { self.s3[k] = l; self.s3[k + 1] = r; }
                }
                k += 2;
            }
        }
    }
    fn expand_key_with_salt(&mut self, key: &[u8], salt: &[u8]) {
        let getw = |buf: &[u8], pos: &mut usize| -> u32 {
            let mut w: u32 = 0;
            let mut j = *pos;
            for _ in 0..4 {
                w = (w << 8) | buf[j] as u32;
                j += 1;
                if j >= buf.len() { j = 0; }
            }
            *pos = j;
            w
        };
        let mut j = 0usize;
        for i in 0..18 { self.p[i] ^= getw(key, &mut j); }
        let (mut l, mut r) = (0u32, 0u32);
        j = 0;
        let mut i = 0;
        while i < 18 {
            l ^= getw(salt, &mut j);
            r ^= getw(salt, &mut j);
            let (nl, nr) = self.encrypt_block(l, r);
            l = nl; r = nr;
            self.p[i] = l; self.p[i + 1] = r;
            i += 2;
        }
        for box_idx in 0..4 {
            let mut k = 0;
            while k < 256 {
                l ^= getw(salt, &mut j);
                r ^= getw(salt, &mut j);
                let (nl, nr) = self.encrypt_block(l, r);
                l = nl; r = nr;
                match box_idx {
                    0 => { self.s0[k] = l; self.s0[k + 1] = r; }
                    1 => { self.s1[k] = l; self.s1[k + 1] = r; }
                    2 => { self.s2[k] = l; self.s2[k + 1] = r; }
                    _ => { self.s3[k] = l; self.s3[k + 1] = r; }
                }
                k += 2;
            }
        }
    }
    fn encrypt(&self, buf: &mut [u8; 8]) {
        let l = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let r = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let (el, er) = self.encrypt_block(l, r);
        buf[0..4].copy_from_slice(&el.to_be_bytes());
        buf[4..8].copy_from_slice(&er.to_be_bytes());
    }
}

const MAGIC: [u8; 24] = [
    0x4f, 0x72, 0x70, 0x68, 0x65, 0x61, 0x6e, 0x42,
    0x65, 0x68, 0x6f, 0x6c, 0x64, 0x65, 0x72, 0x53,
    0x63, 0x72, 0x79, 0x44, 0x6f, 0x75, 0x62, 0x74,
];

const B64_ALPHABET: &[u8; 64] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn bcrypt_b64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | data[i + 2] as u32;
        out.push(B64_ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(B64_ALPHABET[((n >> 6) & 63) as usize] as char);
        out.push(B64_ALPHABET[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 {
        let n = data[i] as u32;
        out.push(B64_ALPHABET[((n >> 2) & 63) as usize] as char);
        out.push(B64_ALPHABET[((n & 3) << 4) as usize] as char);
    } else if rem == 2 {
        let n = ((data[i] as u32) << 8) | data[i + 1] as u32;
        out.push(B64_ALPHABET[((n >> 10) & 63) as usize] as char);
        out.push(B64_ALPHABET[((n >> 4) & 63) as usize] as char);
        out.push(B64_ALPHABET[((n & 15) << 2) as usize] as char);
    }
    out
}

fn bcrypt_b64_val(c: u8) -> Option<u8> {
    let idx = B64_ALPHABET.iter().position(|&b| b == c)?;
    Some(idx as u8)
}

fn bcrypt_b64_decode(src: &str) -> Option<Vec<u8>> {
    let bytes = src.as_bytes();
    let mut padded = bytes.to_vec();
    while padded.len() % 4 != 0 { padded.push(b'='); }
    let mut out = Vec::new();
    let mut i = 0;
    while i < padded.len() {
        let chunk = &padded[i..i + 4];
        let mut vals = [0u8; 4];
        let mut pad = 0;
        for (k, &c) in chunk.iter().enumerate() {
            if c == b'=' { pad += 1; vals[k] = 0; }
            else { vals[k] = bcrypt_b64_val(c)?; }
        }
        if pad > 2 { return None; }
        let n = ((vals[0] as u32) << 18) | ((vals[1] as u32) << 12) | ((vals[2] as u32) << 6) | vals[3] as u32;
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 { out.push(((n >> 8) & 0xff) as u8); }
        if pad < 1 { out.push((n & 0xff) as u8); }
        i += 4;
    }
    Some(out)
}

fn bcrypt_core(password: &[u8], cost: u32, salt_str: &str) -> Option<String> {
    if cost < 4 || cost > 31 { return None; }
    let csalt = bcrypt_b64_decode(salt_str)?;
    let mut key = password.to_vec();
    key.push(0); // bug-compatible trailing NUL
    let mut c = Blowfish::init();
    c.expand_key_with_salt(&key, &csalt);
    let rounds: u64 = 1u64 << cost;
    for _ in 0..rounds {
        c.expand_key(&key);
        c.expand_key(&csalt);
    }
    let mut data = MAGIC;
    for i in (0..24).step_by(8) {
        for _ in 0..64 {
            let mut block = [data[i], data[i + 1], data[i + 2], data[i + 3], data[i + 4], data[i + 5], data[i + 6], data[i + 7]];
            c.encrypt(&mut block);
            data[i..i + 8].copy_from_slice(&block);
        }
    }
    Some(bcrypt_b64_encode(&data[..23]))
}

fn parsed_salt(hash: &str) -> Option<(String, u32, String)> {
    let b = hash.as_bytes();
    if b.len() < 59 || b[0] != b'$' || b[1] != b'2' { return None; }
    let mut pos: usize;
    if b[2] == b'$' {
        pos = 3;
    } else {
        // minor version byte (a/b/y)
        if b[3] != b'$' { return None; }
        pos = 4;
    }
    let version = hash.get(..pos)?.to_string();
    let cost: u32 = hash.get(pos..pos + 2)?.parse().ok()?;
    if !(4..=31).contains(&cost) { return None; }
    pos += 2;
    if b.get(pos) != Some(&b'$') { return None; }
    pos += 1;
    let salt = hash.get(pos..pos + 22)?.to_string();
    Some((version, cost, salt))
}

/// Hash a password with bcrypt cost 10 (`$2a$10$...`). Passwords >72 bytes are
/// rejected by the caller and represented as empty here.
pub fn hash_password_bcrypt(password: &str) -> String {
    if password.len() > 72 { return String::new(); }
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt = bcrypt_b64_encode(&salt_bytes);
    let hash = bcrypt_core(password.as_bytes(), 10, &salt).unwrap_or_default();
    format!("$2a$10${salt}{hash}")
}

/// Verify a bcrypt `$2a$`/`$2b$`/`$2y$` hash in constant time.
pub fn verify_password_bcrypt(hash: &str, password: &str) -> bool {
    if password.len() > 72 || hash.is_empty() { return false; }
    let Some((version, cost, salt)) = parsed_salt(hash) else { return false; };
    let Some(computed) = bcrypt_core(password.as_bytes(), cost, &salt) else { return false; };
    let candidate = format!("{version}{cost:02}${salt}{computed}");
    let a = hash.as_bytes();
    let b = candidate.as_bytes();
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for i in 0..a.len() { diff |= a[i] ^ b[i]; }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bcrypt_known_vector() {
        // Verified against Go x/crypto/bcrypt with the same salt/cost.
        let h = bcrypt_core(b"password", 4, "abcdefghijklmnopqrstuu").unwrap();
        assert_eq!(h, "ghE8Ev8uGFaUgY2cNEySvxngrb/Jzdm");
        assert!(verify_password_bcrypt("$2a$04$abcdefghijklmnopqrstuughE8Ev8uGFaUgY2cNEySvxngrb/Jzdm", "password"));
        assert!(!verify_password_bcrypt("$2a$04$abcdefghijklmnopqrstuughE8Ev8uGFaUgY2cNEySvxngrb/Jzdm", "wrong"));
    }
}
