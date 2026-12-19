use anyhow::{anyhow, Result};
use base64::Engine;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use parking_lot::Mutex;
use rand::RngCore;
use rsa::pkcs1v15::{Pkcs1v15Encrypt, Pkcs1v15Sign};
use rsa::pkcs8::EncodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Digest;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone)]
struct Challenge {
    nonce: String,
    expires: Instant,
}

#[derive(Clone, Serialize)]
pub struct Session {
    pub account: String,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub token: String,
}

#[derive(Clone, Serialize)]
pub struct TempTicket {
    pub ticket: String,
    pub method: String,
    pub path: String,
    pub query: Value,
    pub expires: DateTime<Utc>,
    pub max_uses: u32,
    pub uses: u32,
}

#[derive(Deserialize)]
struct LoginPayload {
    #[serde(default)]
    account: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    challengeid: String,
    #[serde(default)]
    nonce: String,
    #[serde(default, rename = "challengeId")]
    challenge_id_camel: String,
    #[serde(default)]
    twofa: String,
    #[serde(default, rename = "twoFA")]
    two_fa: String,
}

pub struct AuthManager {
    key: RsaPrivateKey,
    public_pem: String,
    challenges: Mutex<HashMap<String, Challenge>>,
    pub sessions: DashMap<String, Session>,
    pub temp_tickets: DashMap<String, TempTicket>,
    pub failures: DashMap<String, (u32, Instant)>,
    pub login_bans: DashMap<String, DateTime<Utc>>,
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

impl AuthManager {
    pub fn new() -> Arc<Self> {
        let mut rng = rand::thread_rng();
        let key = RsaPrivateKey::new(&mut rng, 2048).expect("generate RSA key");
        let public = RsaPublicKey::from(&key);
        let public_pem = public
            .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
            .expect("encode public key");
        Arc::new(Self {
            key,
            public_pem,
            challenges: Mutex::new(HashMap::new()),
            sessions: DashMap::new(),
            temp_tickets: DashMap::new(),
            failures: DashMap::new(),
            login_bans: DashMap::new(),
        })
    }

    pub fn public_pem(&self) -> &str {
        &self.public_pem
    }

    pub fn issue_challenge(&self) -> Value {
        let mut map = self.challenges.lock();
        let now = Instant::now();
        map.retain(|_, c| c.expires > now);
        let id = random_hex(16);
        let nonce = random_hex(16);
        map.insert(
            id.clone(),
            Challenge { nonce: nonce.clone(), expires: now + Duration::from_secs(180) },
        );
        json!({
            "ret": 0,
            "challengeId": id,
            "nonce": nonce,
            "publicKey": self.public_pem,
            "expiresIn": 180
        })
    }

    fn decrypt_chunks(&self, cipher_text: &str) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for chunk in cipher_text.split('.') {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(chunk.trim())
                .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(chunk.trim()))
                .map_err(|e| anyhow!("invalid base64 cipher: {e}"))?;
            let dec = self
                .key
                .decrypt(Pkcs1v15Encrypt, &raw)
                .map_err(|e| anyhow!("rsa decrypt failed: {e}"))?;
            out.extend_from_slice(&dec);
        }
        Ok(out)
    }

    pub fn login_with_challenge(&self, challenge_id: &str, cipher_text: &str) -> Result<LoginPayloadPublic> {
        let challenge = {
            let mut map = self.challenges.lock();
            let c = map.remove(challenge_id).ok_or_else(|| anyhow!("登录会话无效，请刷新登录页面后重试。"))?;
            if c.expires < Instant::now() {
                return Err(anyhow!("登录会话已过期，请刷新登录页面后重试。"));
            }
            c
        };
        let plain = self.decrypt_chunks(cipher_text)?;
        let text = String::from_utf8(plain).map_err(|e| anyhow!("invalid utf8 payload: {e}"))?;
        let payload: Value = serde_json::from_str(&text).map_err(|e| anyhow!("invalid login payload: {e}"))?;
        let cid = payload
            .get("challengeId")
            .or_else(|| payload.get("challengeid"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let nonce = payload.get("nonce").and_then(|v| v.as_str()).unwrap_or("");
        if cid != challenge_id || nonce != challenge.nonce {
            return Err(anyhow!("登录挑战校验失败"));
        }
        Ok(LoginPayloadPublic {
            account: payload.get("account").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            password: payload.get("password").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            two_fa: payload
                .get("twoFA")
                .or_else(|| payload.get("twofa"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        })
    }

    pub fn create_session(&self, account: &str, hours: i64) -> Session {
        let token = random_hex(32);
        let now = Utc::now();
        let session = Session {
            account: account.to_string(),
            created: now,
            expires: now + chrono::Duration::hours(hours.max(1)),
            token: token.clone(),
        };
        self.sessions.insert(token, session.clone());
        session
    }

    pub fn validate_session(&self, token: &str) -> Option<Session> {
        let s = self.sessions.get(token)?.clone();
        if s.expires < Utc::now() {
            self.sessions.remove(token);
            return None;
        }
        Some(s)
    }

    pub fn revoke_session(&self, token: &str) {
        self.sessions.remove(token);
    }

    pub fn issue_temp_ticket(&self, method: &str, path: &str, query: Value, ttl: i64) -> TempTicket {
        let t = TempTicket {
            ticket: random_hex(24),
            method: method.to_uppercase(),
            path: path.to_string(),
            query,
            expires: Utc::now() + chrono::Duration::seconds(ttl.clamp(5, 300)),
            max_uses: 16,
            uses: 0,
        };
        self.temp_tickets.insert(t.ticket.clone(), t.clone());
        t
    }

    pub fn validate_temp_ticket(&self, ticket: &str) -> bool {
        let now = Utc::now();
        let mut ok = false;
        if let Some(mut t) = self.temp_tickets.get_mut(ticket) {
            if t.expires > now && t.uses < t.max_uses {
                t.uses += 1;
                ok = true;
            }
        }
        if !ok {
            self.temp_tickets.remove(ticket);
        }
        ok
    }

    pub fn verify_password_signature(&self, signature: &str, data: &str) -> bool {
        let Ok(sig) = base64::engine::general_purpose::STANDARD.decode(signature) else {
            return false;
        };
        let hash = sha2::Sha256::digest(data.as_bytes());
        self.key
            .sign(Pkcs1v15Sign::new::<sha2::Sha256>(), &hash)
            .map(|s| s == sig)
            .unwrap_or(false)
    }
}

pub struct LoginPayloadPublic {
    pub account: String,
    pub password: String,
    pub two_fa: String,
}
