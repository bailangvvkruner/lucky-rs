//! Backend load-balancing pool: parsing, node selection, concurrency limits,
//! sticky cookies, passive health, active health probes and retry support.

use crate::util::random_key;
use axum::http::header::HeaderMap;
use base64::Engine;
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tracing::{debug, warn};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

pub const STICKY_COOKIE_NAME: &str = "Lucky-Backend-Pool";
const DEFAULT_POOL_MAX_ACTIVE: u64 = 4096;
const DEFAULT_POOL_MAX_NODES: usize = 256;
const DEFAULT_POOL_MAX_WEIGHT: u32 = 1000;
const DEFAULT_HEALTH_INTERVAL_MS: u64 = 10_000;
const DEFAULT_HEALTH_TIMEOUT_MS: u64 = 3_000;
const DEFAULT_HEALTH_CONCURRENCY: usize = 1;
const DEFAULT_HEALTH_FAILURES: u32 = 3;
const DEFAULT_HEALTH_SUCCESSES: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolPolicy {
    WeightedRoundRobin,
    IPHash,
    ClientIPHash,
    LeastRequests,
    Failover,
}

impl PoolPolicy {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "weighted_round_robin" => Some(Self::WeightedRoundRobin),
            "ip_hash" => Some(Self::IPHash),
            "client_ip_hash" => Some(Self::ClientIPHash),
            "least_requests" => Some(Self::LeastRequests),
            "failover" => Some(Self::Failover),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WeightedRoundRobin => "weighted_round_robin",
            Self::IPHash => "ip_hash",
            Self::ClientIPHash => "client_ip_hash",
            Self::LeastRequests => "least_requests",
            Self::Failover => "failover",
        }
    }
}

#[derive(Debug)]
pub struct PoolNode {
    pub id: String,
    pub address: String,
    pub url: Result<Url, String>,
    pub host: String,
    pub port: u16,
    pub enabled: bool,
    pub weight: u32,
    pub max_active: u32,
    pub active: AtomicUsize,
    pub selections: AtomicU64,
    /// true = healthy / unknown, false = actively unhealthy.
    pub healthy: AtomicBool,
    pub consecutive_failures: AtomicU64,
    pub consecutive_successes: AtomicU64,
    pub passive: Mutex<PassiveNodeState>,
}

#[derive(Debug, Default)]
pub struct PassiveNodeState {
    pub failures: VecDeque<Instant>,
    pub cooldown_until: Option<Instant>,
}

impl PoolNode {
    fn new(id: String, address: String, enabled: bool, weight: u32, max_active: u32) -> Self {
        let parsed = parse_node_url(&address);
        let (host, port) = match &parsed {
            Ok(u) => (
                u.host_str().unwrap_or("").to_string(),
                u.port_or_known_default().unwrap_or(if u.scheme() == "https" { 443 } else { 80 }),
            ),
            Err(_) => (String::new(), 0),
        };
        Self {
            id,
            address,
            url: parsed,
            host,
            port,
            enabled,
            weight: weight.clamp(1, DEFAULT_POOL_MAX_WEIGHT),
            max_active,
            active: AtomicUsize::new(0),
            selections: AtomicU64::new(0),
            healthy: AtomicBool::new(true),
            consecutive_failures: AtomicU64::new(0),
            consecutive_successes: AtomicU64::new(0),
            passive: Mutex::new(PassiveNodeState::default()),
        }
    }

    pub fn is_available(&self, now: Instant) -> bool {
        if !self.enabled {
            return false;
        }
        if !self.healthy.load(Ordering::Acquire) {
            return false;
        }
        let mut ps = self.passive.lock();
        if let Some(until) = ps.cooldown_until {
            if now < until {
                return false;
            }
            ps.cooldown_until = None;
            ps.failures.clear();
        }
        true
    }

    pub fn passive_remaining_secs(&self, now: Instant) -> Option<u64> {
        let ps = self.passive.lock();
        ps.cooldown_until.and_then(|until| {
            if until > now {
                Some((until - now).as_secs().max(1))
            } else {
                None
            }
        })
    }

    pub fn health_state_str(&self, now: Instant) -> &'static str {
        if !self.enabled {
            return "disabled";
        }
        if !self.healthy.load(Ordering::Acquire) {
            return "unhealthy";
        }
        if self.passive_remaining_secs(now).is_some() {
            return "passive_cooldown";
        }
        "healthy"
    }
}

#[derive(Clone, Copy, Debug)]
pub struct StickyConfig {
    pub enabled: bool,
    pub max_age_seconds: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct RetryConfig {
    pub enabled: bool,
    pub attempts: u32,
    pub timeout_ms: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct PassiveConfig {
    pub enabled: bool,
    pub failures: u32,
    pub window_ms: u64,
    pub cooldown_ms: u64,
    pub count_http_5xx: bool,
}

#[derive(Clone, Debug)]
pub struct HealthConfig {
    pub enabled: bool,
    pub protocol_http: bool,
    pub path: String,
    pub expected_status: u16,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub failures: u32,
    pub successes: u32,
}

#[derive(Debug)]
struct RrState {
    current: Vec<i64>,
    cursor: u64,
}

#[derive(Debug)]
pub struct BackendPool {
    pub rule_key: String,
    pub sub_key: String,
    pub policy: PoolPolicy,
    pub max_active: u64,
    pub nodes: Vec<PoolNode>,
    pub sticky: StickyConfig,
    pub retry: RetryConfig,
    pub passive: PassiveConfig,
    pub health: HealthConfig,
    pub insecure_skip_verify: bool,
    sticky_secret: String,
    rr: Mutex<RrState>,
    pool_active: AtomicUsize,
    closed: AtomicBool,
    health_started: AtomicBool,
    health_ctx_ready: AtomicBool,
    health_last_error: Mutex<Option<String>>,
}

#[derive(Debug, Clone)]
pub enum PoolError {
    NotConfigured,
    NoHealthy,
    NoCapacity,
    Invalid(String),
}

impl PoolError {
    pub fn message(&self) -> String {
        match self {
            Self::NotConfigured => "backend pool not configured".into(),
            Self::NoHealthy => "no healthy backend node available".into(),
            Self::NoCapacity => "all backend nodes are at capacity".into(),
            Self::Invalid(e) => format!("invalid backend pool: {e}"),
        }
    }
    pub fn status(&self) -> u16 {
        match self {
            Self::NoCapacity => 503,
            _ => 502,
        }
    }
}

pub struct PoolSelection {
    pub idx: usize,
    pub guard: PoolGuard,
    pub set_cookie: Option<String>,
}

impl PoolSelection {
    pub fn idx(&self) -> usize {
        self.idx
    }
    pub fn url(&self) -> Option<&Url> {
        self.guard.pool.nodes.get(self.idx).and_then(|n| n.url.as_ref().ok())
    }
    pub fn node(&self) -> &PoolNode {
        &self.guard.pool.nodes[self.idx]
    }
    pub fn node_id(&self) -> &str {
        &self.guard.pool.nodes[self.idx].id
    }
}

pub struct PoolGuard {
    pub pool: Arc<BackendPool>,
    idx: usize,
    released: bool,
}

impl PoolGuard {
    pub fn idx(&self) -> usize {
        self.idx
    }
    pub fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if let Some(n) = self.pool.nodes.get(self.idx) {
            n.active.fetch_sub(1, Ordering::AcqRel);
        }
        self.pool.pool_active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for PoolGuard {
    fn drop(&mut self) {
        self.release();
    }
}

impl BackendPool {
    pub fn from_subrule(rule_key: &str, sub_key: &str, sub: &Value) -> Option<Self> {
        let other = sub.get("OtherParams")?;
        let raw = other.get("BackendPool")?;
        if raw.get("Enabled").and_then(|v| v.as_bool()) == Some(false) {
            return None;
        }
        let def = parse_pool(raw)?;
        Some(Self::from_def(rule_key, sub_key, def, sub))
    }

    fn from_def(rule_key: &str, sub_key: &str, def: PoolDef, sub: &Value) -> Self {
        let nodes: Vec<PoolNode> = def
            .nodes
            .into_iter()
            .map(|n| PoolNode::new(n.id, n.address, n.enabled, n.weight, n.max_active))
            .collect();
        let secret = def
            .sticky_secret
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| hex::encode(random_key(32).as_bytes()));
        let insecure = sub
            .get("LocationInsecureSkipVerify")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        Self {
            rule_key: rule_key.to_string(),
            sub_key: sub_key.to_string(),
            policy: def.policy,
            max_active: def.max_active,
            nodes,
            sticky: def.sticky,
            retry: def.retry,
            passive: def.passive,
            health: def.health,
            insecure_skip_verify: insecure,
            sticky_secret: secret,
            rr: Mutex::new(RrState { current: Vec::new(), cursor: 0 }),
            pool_active: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            health_started: AtomicBool::new(false),
            health_ctx_ready: AtomicBool::new(false),
            health_last_error: Mutex::new(None),
        }
    }

    pub fn enabled(&self) -> bool {
        !self.nodes.is_empty()
    }

    pub fn pool_cap(&self) -> usize {
        if self.max_active == 0 {
            DEFAULT_POOL_MAX_ACTIVE as usize
        } else {
            self.max_active as usize
        }
    }

    fn node_cap(&self, idx: usize) -> usize {
        let n = &self.nodes[idx];
        if n.max_active > 0 {
            n.max_active as usize
        } else {
            self.pool_cap()
        }
    }

    fn try_reserve(&self, idx: usize) -> bool {
        let cap = self.pool_cap();
        // Reserve pool slot first.
        let mut cur = self.pool_active.load(Ordering::Acquire);
        loop {
            if cur >= cap {
                return false;
            }
            match self.pool_active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(v) => cur = v,
            }
        }
        let node_cap = self.node_cap(idx);
        let node = &self.nodes[idx];
        let mut ncur = node.active.load(Ordering::Acquire);
        loop {
            if ncur >= node_cap {
                self.pool_active.fetch_sub(1, Ordering::AcqRel);
                return false;
            }
            match node.active.compare_exchange_weak(ncur, ncur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(v) => ncur = v,
            }
        }
    }

    fn candidate_indices(&self, now: Instant, exclude: &[usize]) -> Vec<usize> {
        let mut v = Vec::new();
        for (i, n) in self.nodes.iter().enumerate() {
            if exclude.contains(&i) {
                continue;
            }
            if n.url.is_ok() && n.is_available(now) {
                v.push(i);
            }
        }
        v
    }

    /// Acquire a node. `sticky_node` is an already verified node ID from a cookie.
    pub fn acquire(
        self: &Arc<Self>,
        direct_ip: &str,
        client_ip: &str,
        sticky_node: Option<&str>,
        cookie_context: &str,
    ) -> Result<PoolSelection, PoolError> {
        self.acquire_excluding(direct_ip, client_ip, sticky_node, cookie_context, &[])
    }

    pub fn acquire_excluding(
        self: &Arc<Self>,
        direct_ip: &str,
        client_ip: &str,
        sticky_node: Option<&str>,
        cookie_context: &str,
        exclude: &[usize],
    ) -> Result<PoolSelection, PoolError> {
        self.ensure_health_task();
        let now = Instant::now();
        let candidates = self.candidate_indices(now, exclude);
        if candidates.is_empty() {
            // Distinguish all-disabled vs all-unhealthy vs all-at-capacity.
            let enabled: Vec<usize> = self
                .nodes
                .iter()
                .enumerate()
                .filter(|(_, n)| n.enabled && n.url.is_ok())
                .map(|(i, _)| i)
                .collect();
            if enabled.is_empty() {
                return Err(PoolError::NoHealthy);
            }
            let any_available = enabled.iter().any(|&i| self.nodes[i].is_available(now));
            if any_available {
                return Err(PoolError::NoCapacity);
            }
            return Err(PoolError::NoHealthy);
        }

        // Sticky cookie first if node is usable and under capacity.
        if let Some(id) = sticky_node {
            if let Some(idx) = self.nodes.iter().position(|n| n.id == id) {
                if !exclude.contains(&idx) && self.nodes[idx].is_available(now) && self.try_reserve(idx) {
                    return Ok(self.finish_selection(idx, Some(cookie_context)));
                }
            }
        }

        let idx = match self.policy {
            PoolPolicy::Failover => {
                let mut picked = None;
                for &i in &candidates {
                    if self.try_reserve(i) {
                        picked = Some(i);
                        break;
                    }
                }
                match picked {
                    Some(i) => i,
                    None => return Err(PoolError::NoCapacity),
                }
            }
            PoolPolicy::LeastRequests => self.select_least(&candidates)?,
            PoolPolicy::WeightedRoundRobin => self.select_weighted(&candidates)?,
            PoolPolicy::IPHash => self.select_rendezvous(&candidates, direct_ip)?,
            PoolPolicy::ClientIPHash => self.select_rendezvous(&candidates, client_ip)?,
        };
        Ok(self.finish_selection(idx, Some(cookie_context)))
    }

    fn finish_selection(self: &Arc<Self>, idx: usize, cookie_context: Option<&str>) -> PoolSelection {
        self.nodes[idx].selections.fetch_add(1, Ordering::Relaxed);
        let set_cookie = if self.sticky.enabled {
            let ctx = cookie_context.unwrap_or("");
            Some(self.make_sticky_cookie(&self.nodes[idx].id, ctx))
        } else {
            None
        };
        PoolSelection {
            idx,
            guard: PoolGuard { pool: Arc::clone(self), idx, released: false },
            set_cookie,
        }
    }

    fn select_least(&self, candidates: &[usize]) -> Result<usize, PoolError> {
        loop {
            // Snapshot and choose lowest active (tie broken by weight then rr cursor).
            let mut sorted = candidates.to_vec();
            sorted.sort_by(|&a, &b| {
                let na = &self.nodes[a];
                let nb = &self.nodes[b];
                let la = na.active.load(Ordering::Relaxed) as u128 * 1000 / na.weight.max(1) as u128;
                let lb = nb.active.load(Ordering::Relaxed) as u128 * 1000 / nb.weight.max(1) as u128;
                la.cmp(&lb)
                    .then_with(|| na.active.load(Ordering::Relaxed).cmp(&nb.active.load(Ordering::Relaxed)))
                    .then_with(|| a.cmp(&b))
            });
            let mut picked = None;
            for &i in &sorted {
                if self.try_reserve(i) {
                    picked = Some(i);
                    break;
                }
            }
            if let Some(i) = picked {
                return Ok(i);
            }
            // Maybe nodes became free or all at capacity; check capacity without infinite loop.
            let any_capacity = candidates.iter().any(|&i| {
                let n = &self.nodes[i];
                n.active.load(Ordering::Relaxed) < self.node_cap(i) && self.pool_active.load(Ordering::Relaxed) < self.pool_cap()
            });
            if any_capacity {
                std::thread::yield_now();
                continue;
            }
            return Err(PoolError::NoCapacity);
        }
    }

    fn select_weighted(&self, candidates: &[usize]) -> Result<usize, PoolError> {
        let mut rr = self.rr.lock();
        if rr.current.len() != self.nodes.len() {
            rr.current = vec![0; self.nodes.len()];
        }
        loop {
            let eligible: Vec<usize> = candidates
                .iter()
                .copied()
                .filter(|&i| {
                    let n = &self.nodes[i];
                    n.active.load(Ordering::Relaxed) < self.node_cap(i)
                        && self.pool_active.load(Ordering::Relaxed) < self.pool_cap()
                })
                .collect();
            if eligible.is_empty() {
                return Err(PoolError::NoCapacity);
            }
            let mut total: i64 = 0;
            let mut best: Option<(i64, usize)> = None;
            for &i in &eligible {
                let w = self.nodes[i].weight as i64;
                rr.current[i] += w;
                total += w;
                if best.map(|(cw, _)| rr.current[i] > cw).unwrap_or(true) {
                    best = Some((rr.current[i], i));
                }
            }
            let Some((_, idx)) = best else { return Err(PoolError::NoCapacity) };
            for &i in &eligible {
                rr.current[i] -= total;
            }
            if self.try_reserve(idx) {
                return Ok(idx);
            }
            // Race on capacity: retry with recomputed eligible set.
        }
    }

    fn select_rendezvous(&self, candidates: &[usize], key: &str) -> Result<usize, PoolError> {
        let mut ranked: Vec<(u64, usize)> = candidates
            .iter()
            .map(|&i| {
                let node = &self.nodes[i];
                let score = rendezvous_score(key, &node.id, &node.address);
                (score, i)
            })
            .collect();
        // Highest score first; deterministic tie-break on node ID.
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| self.nodes[a.1].id.cmp(&self.nodes[b.1].id)));
        for (_, i) in ranked {
            if self.try_reserve(i) {
                return Ok(i);
            }
        }
        Err(PoolError::NoCapacity)
    }

    fn make_sticky_cookie(&self, node_id: &str, context: &str) -> String {
        let mut mac = HmacSha256::new_from_slice(self.sticky_secret.as_bytes()).expect("hmac");
        mac.update(self.rule_key.as_bytes());
        mac.update(b"|");
        mac.update(self.sub_key.as_bytes());
        mac.update(b"|");
        mac.update(node_id.as_bytes());
        mac.update(b"|");
        mac.update(context.as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        let value = format!("{node_id}.{sig}");
        let mut cookie = format!("{STICKY_COOKIE_NAME}={value}; Path=/; HttpOnly; SameSite=Lax");
        if self.sticky.max_age_seconds > 0 {
            cookie.push_str(&format!("; Max-Age={}", self.sticky.max_age_seconds));
        }
        cookie
    }

    /// Parse sticky node ID from request cookies and verify signature.
    pub fn sticky_node_from_cookies(&self, headers: &HeaderMap, context: &str) -> Option<String> {
        if !self.sticky.enabled {
            return None;
        }
        let raw = headers.get_all("cookie").iter().filter_map(|v| v.to_str().ok()).collect::<Vec<_>>().join("; ");
        for part in raw.split(';') {
            let Some((k, v)) = part.trim().split_once('=') else { continue };
            if k != STICKY_COOKIE_NAME {
                continue;
            }
            let Some((node_id, sig)) = v.rsplit_once('.') else { continue };
            if node_id.is_empty() || sig.len() != 64 {
                continue;
            }
            let mut mac = HmacSha256::new_from_slice(self.sticky_secret.as_bytes()).ok()?;
            mac.update(self.rule_key.as_bytes());
            mac.update(b"|");
            mac.update(self.sub_key.as_bytes());
            mac.update(b"|");
            mac.update(node_id.as_bytes());
            mac.update(b"|");
            mac.update(context.as_bytes());
            let expected = hex::encode(mac.finalize().into_bytes());
            if constant_time_eq(expected.as_bytes(), sig.to_ascii_lowercase().as_bytes()) {
                return Some(node_id.to_string());
            }
        }
        None
    }

    pub fn record_passive_failure(&self, idx: usize, is_5xx: bool) {
        if !self.passive.enabled {
            return;
        }
        if is_5xx && !self.passive.count_http_5xx {
            return;
        }
        let Some(node) = self.nodes.get(idx) else { return };
        let now = Instant::now();
        let window = Duration::from_millis(self.passive.window_ms.max(100));
        let mut ps = node.passive.lock();
        ps.failures.retain(|t| now.duration_since(*t) <= window);
        ps.failures.push_back(now);
        if ps.failures.len() >= self.passive.failures.max(1) as usize {
            ps.cooldown_until = Some(now + Duration::from_millis(self.passive.cooldown_ms.max(100)));
            ps.failures.clear();
            debug!(node = %node.id, "backend node passive cooldown");
        }
    }

    pub fn record_connect_failure(&self, idx: usize) {
        self.record_passive_failure(idx, false);
    }

    pub fn record_status(&self, idx: usize, status: u16) {
        if status >= 500 {
            self.record_passive_failure(idx, true);
        }
    }

    pub fn snapshot(&self) -> Value {
        let now = Instant::now();
        let nodes: Vec<Value> = self
            .nodes
            .iter()
            .map(|n| {
                json!({
                    "ID": n.id,
                    "Address": n.address,
                    "Enabled": n.enabled,
                    "Weight": n.weight,
                    "MaxActiveRequests": n.max_active,
                    "ActiveRequests": n.active.load(Ordering::Relaxed),
                    "Selections": n.selections.load(Ordering::Relaxed),
                    "Healthy": n.healthy.load(Ordering::Acquire) && n.passive_remaining_secs(now).is_none(),
                    "State": n.health_state_str(now),
                    "PassiveRemainingSeconds": n.passive_remaining_secs(now),
                    "ConsecutiveFailures": n.consecutive_failures.load(Ordering::Relaxed),
                    "ConsecutiveSuccesses": n.consecutive_successes.load(Ordering::Relaxed),
                    "URL": n.url.as_ref().map(|u| u.to_string()).ok(),
                    "Error": n.url.as_ref().err().cloned(),
                })
            })
            .collect();
        json!({
            "Targets": nodes,
            "TargetList": nodes,
            "Nodes": nodes,
            "Policy": self.policy.as_str(),
            "MaxActiveRequests": self.max_active,
            "ActiveRequests": self.pool_active.load(Ordering::Relaxed),
            "Healthy": nodes.iter().filter(|n| n.get("Healthy").and_then(|v| v.as_bool()).unwrap_or(false)).count(),
            "Total": self.nodes.len(),
            "Sticky": {"Enabled": self.sticky.enabled, "MaxAgeSeconds": self.sticky.max_age_seconds},
            "Retry": {"Enabled": self.retry.enabled, "Attempts": self.retry.attempts, "TimeoutMS": self.retry.timeout_ms},
            "PassiveHealth": {"Enabled": self.passive.enabled, "Failures": self.passive.failures, "WindowMS": self.passive.window_ms, "CooldownMS": self.passive.cooldown_ms},
            "HealthCheck": {"Enabled": self.health.enabled, "IntervalMS": self.health.interval_ms, "TimeoutMS": self.health.timeout_ms, "LastError": self.health_last_error.lock().clone()},
        })
    }

    fn ensure_health_task(self: &Arc<Self>) {
        if !self.health.enabled {
            return;
        }
        if self.health_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            run_health_loop(weak).await;
        });
    }
}

impl Drop for BackendPool {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}

async fn run_health_loop(weak: Weak<BackendPool>) {
    let Some(pool) = weak.upgrade() else { return };
    let insecure = pool.insecure_skip_verify;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(insecure)
        .connect_timeout(Duration::from_millis(pool.health.timeout_ms.clamp(10, 60_000)))
        .timeout(Duration::from_millis(pool.health.timeout_ms.clamp(10, 60_000)))
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .build();
    drop(pool);
    let client = match client {
        Ok(c) => c,
        Err(e) => {
            if let Some(p) = weak.upgrade() {
                *p.health_last_error.lock() = Some(format!("health client init failed: {e}"));
            }
            return;
        }
    };
    loop {
        let Some(pool) = weak.upgrade() else { return };
        if pool.closed.load(Ordering::Acquire) {
            return;
        }
        let interval = Duration::from_millis(pool.health.interval_ms.clamp(100, 3_600_000));
        // Probe immediately on first iteration so states are known quickly.
        let conc = pool.health.concurrency.clamp(1, 8);
        let mut idxs: Vec<usize> = pool
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.enabled && n.url.is_ok())
            .map(|(i, _)| i)
            .collect();
        let mut error_seen: Option<String> = None;
        while !idxs.is_empty() {
            let chunk: Vec<usize> = idxs.drain(..idxs.len().min(conc)).collect();
            let mut futs = Vec::new();
            for idx in chunk {
                let node = &pool.nodes[idx];
                let url = match &node.url {
                    Ok(u) => u.clone(),
                    Err(_) => continue,
                };
                let health = pool.health.clone();
                let client = client.clone();
                futs.push(async move {
                    let ok = probe_node(&client, &url, &health).await;
                    (idx, ok)
                });
            }
            let results = futures_util::future::join_all(futs).await;
            for (idx, ok) in results {
                let node = &pool.nodes[idx];
                if ok {
                    node.consecutive_failures.store(0, Ordering::Relaxed);
                    let s = node.consecutive_successes.fetch_add(1, Ordering::Relaxed) + 1;
                    if s >= pool.health.successes.max(1) as u64 {
                        if !node.healthy.swap(true, Ordering::AcqRel) {
                            debug!(node = %node.id, "backend node healthy");
                        }
                        node.consecutive_successes.store(0, Ordering::Relaxed);
                    }
                } else {
                    node.consecutive_successes.store(0, Ordering::Relaxed);
                    let f = node.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
                    if f >= pool.health.failures.max(1) as u64 {
                        if node.healthy.swap(false, Ordering::AcqRel) {
                            warn!(node = %node.id, "backend node unhealthy (health check)");
                        }
                        node.consecutive_failures.store(0, Ordering::Relaxed);
                    }
                    error_seen = Some(format!("health check failed for {}", node.address));
                }
            }
        }
        *pool.health_last_error.lock() = error_seen;
        let pool_ref = &pool;
        tokio::time::sleep(interval).await;
        // keep pool alive until after sleep; drop releases Arc so reloaded pools are freed.
        drop(pool_ref);
    }
}

async fn probe_node(client: &reqwest::Client, base: &Url, health: &HealthConfig) -> bool {
    let timeout = Duration::from_millis(health.timeout_ms.clamp(10, 60_000));
    if health.protocol_http {
        let mut url = base.clone();
        let base_path = base.path().trim_end_matches('/');
        let hp = if health.path.is_empty() { "/" } else { health.path.as_str() };
        let full = if base_path.is_empty() || base_path == "/" {
            hp.to_string()
        } else if hp == "/" {
            base_path.to_string()
        } else {
            format!("{}/{}", base_path, hp.trim_start_matches('/'))
        };
        url.set_path(&full);
        url.set_query(None);
        match tokio::time::timeout(timeout, client.get(url).send()).await {
            Ok(Ok(resp)) => {
                let status = resp.status().as_u16();
                if health.expected_status == 0 {
                    (200..300).contains(&status)
                } else {
                    status == health.expected_status
                }
            }
            _ => false,
        }
    } else {
        let host = base.host_str().unwrap_or("");
        let port = base.port_or_known_default().unwrap_or(80);
        if host.is_empty() {
            return false;
        }
        match tokio::time::timeout(timeout, tokio::net::TcpStream::connect((host, port))).await {
            Ok(Ok(_)) => true,
            _ => false,
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn rendezvous_score(key: &str, node_id: &str, address: &str) -> u64 {
    // FNV-1a 64 followed by a splitmix64 finalizer for good distribution.
    let mut h: u64 = 0xcbf29ce484222325;
    for b in key.as_bytes().iter().chain(b"\0".iter()).chain(node_id.as_bytes()).chain(b"\0".iter()).chain(address.as_bytes()) {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58476d1ce4e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d049bb133111eb);
    h ^ (h >> 31)
}

fn parse_node_url(address: &str) -> Result<Url, String> {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return Err("empty address".into());
    }
    if trimmed.starts_with("unix:") || trimmed.starts_with("unix://") {
        return Err("unix socket backend pool nodes are not supported".into());
    }
    let url = if trimmed.contains("://") {
        Url::parse(trimmed)
    } else {
        Url::parse(&format!("http://{trimmed}"))
    }
    .map_err(|e| format!("invalid address: {e}"))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(format!("unsupported scheme {}", url.scheme()));
    }
    if url.host_str().unwrap_or("").is_empty() {
        return Err("missing host".into());
    }
    Ok(url)
}

#[derive(Debug, Default)]
struct PoolDef {
    policy: PoolPolicy,
    max_active: u64,
    nodes: Vec<NodeDef>,
    sticky: StickyConfig,
    sticky_secret: Option<String>,
    retry: RetryConfig,
    passive: PassiveConfig,
    health: HealthConfig,
}

impl Default for PoolPolicy {
    fn default() -> Self {
        PoolPolicy::WeightedRoundRobin
    }
}
impl Default for StickyConfig {
    fn default() -> Self {
        StickyConfig { enabled: false, max_age_seconds: 0 }
    }
}
impl Default for RetryConfig {
    fn default() -> Self {
        RetryConfig { enabled: false, attempts: 2, timeout_ms: 5000 }
    }
}
impl Default for PassiveConfig {
    fn default() -> Self {
        PassiveConfig { enabled: false, failures: 3, window_ms: 10_000, cooldown_ms: 30_000, count_http_5xx: false }
    }
}
impl Default for HealthConfig {
    fn default() -> Self {
        HealthConfig {
            enabled: false,
            protocol_http: true,
            path: "/".into(),
            expected_status: 0,
            interval_ms: DEFAULT_HEALTH_INTERVAL_MS,
            timeout_ms: DEFAULT_HEALTH_TIMEOUT_MS,
            concurrency: DEFAULT_HEALTH_CONCURRENCY,
            failures: DEFAULT_HEALTH_FAILURES,
            successes: DEFAULT_HEALTH_SUCCESSES,
        }
    }
}

#[derive(Debug)]
struct NodeDef {
    id: String,
    address: String,
    enabled: bool,
    weight: u32,
    max_active: u32,
}

fn as_u64(v: Option<&Value>) -> Option<u64> {
    v.and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse::<u64>().ok())))
}

/// Shape validation used by configuration writes. Unlike from_subrule this
/// succeeds for a structurally valid pool that is currently disabled.
pub fn validate_backend_pool(raw: &Value) -> bool {
    let Some(obj) = raw.as_object() else { return false };
    if let Some(en) = obj.get("Enabled") {
        if !en.is_boolean() {
            return false;
        }
    }
    parse_pool(raw).is_some()
}

fn parse_pool(raw: &Value) -> Option<PoolDef> {
    let obj = raw.as_object()?;
    if obj.get("schemaVersion").and_then(|v| v.as_u64()) != Some(1) {
        return None;
    }
    let policy = PoolPolicy::parse(obj.get("Policy").and_then(|v| v.as_str()).unwrap_or(""))?;
    let max_active = as_u64(obj.get("MaxActiveRequests")).unwrap_or(0);
    if max_active > 65536 {
        return None;
    }
    let node_vals = obj.get("Nodes").and_then(|v| v.as_array())?;
    if node_vals.is_empty() || node_vals.len() > DEFAULT_POOL_MAX_NODES {
        return None;
    }
    let mut nodes = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    for n in node_vals {
        let no = n.as_object()?;
        let id = no.get("ID").and_then(|v| v.as_str())?.to_string();
        if id.is_empty() || id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')) {
            return None;
        }
        if !seen_ids.insert(id.clone()) {
            return None;
        }
        let address = no.get("Address").and_then(|v| v.as_str())?.trim().to_string();
        if address.is_empty() || address.len() > 8192 {
            return None;
        }
        let enabled = no.get("Enabled").and_then(|v| v.as_bool())?;
        let weight = as_u64(no.get("Weight")).unwrap_or(1) as u32;
        if weight < 1 || weight > DEFAULT_POOL_MAX_WEIGHT {
            return None;
        }
        let max_active = as_u64(no.get("MaxActiveRequests")).unwrap_or(0) as u32;
        if max_active > 65536 {
            return None;
        }
        nodes.push(NodeDef { id, address, enabled, weight, max_active });
    }
    let mut def = PoolDef {
        policy,
        max_active,
        nodes,
        ..Default::default()
    };
    if let Some(st) = obj.get("Sticky").and_then(|v| v.as_object()) {
        let enabled = st.get("Enabled").and_then(|v| v.as_bool()).unwrap_or(false);
        let max_age = as_u64(st.get("MaxAgeSeconds")).unwrap_or(0).min(31_536_000);
        let secret = st.get("Secret").and_then(|v| v.as_str()).map(|s| s.to_string());
        if let Some(s) = &secret {
            if !s.is_empty() && (s.len() != 64 || !s.chars().all(|c| c.is_ascii_hexdigit())) {
                return None;
            }
        }
        def.sticky = StickyConfig { enabled, max_age_seconds: max_age };
        def.sticky_secret = secret;
    }
    if let Some(rt) = obj.get("Retry").and_then(|v| v.as_object()) {
        let enabled = rt.get("Enabled").and_then(|v| v.as_bool()).unwrap_or(false);
        let attempts = as_u64(rt.get("Attempts")).unwrap_or(2) as u32;
        let timeout_ms = as_u64(rt.get("TimeoutMS")).unwrap_or(5000);
        if enabled && (!(2..=8).contains(&attempts) || !(100..=60_000).contains(&timeout_ms)) {
            return None;
        }
        def.retry = RetryConfig { enabled, attempts, timeout_ms };
    }
    if let Some(ph) = obj.get("PassiveHealth").and_then(|v| v.as_object()) {
        let enabled = ph.get("Enabled").and_then(|v| v.as_bool()).unwrap_or(false);
        let failures = as_u64(ph.get("Failures")).unwrap_or(3) as u32;
        let window_ms = as_u64(ph.get("WindowMS")).unwrap_or(10_000);
        let cooldown_ms = as_u64(ph.get("CooldownMS")).unwrap_or(30_000);
        let count_5xx = ph.get("CountHTTP5xx").and_then(|v| v.as_bool()).unwrap_or(false);
        if enabled && (failures < 1 || failures > 100 || window_ms < 100 || window_ms > 3_600_000 || cooldown_ms < 100 || cooldown_ms > 3_600_000) {
            return None;
        }
        def.passive = PassiveConfig { enabled, failures, window_ms, cooldown_ms, count_http_5xx: count_5xx };
    }
    if let Some(hc) = obj.get("HealthCheck").and_then(|v| v.as_object()) {
        let enabled = hc.get("Enabled").and_then(|v| v.as_bool()).unwrap_or(false);
        let protocol = hc.get("Protocol").and_then(|v| v.as_str()).unwrap_or("http");
        if protocol != "http" && protocol != "tcp" {
            return None;
        }
        let interval_ms = as_u64(hc.get("IntervalMS")).unwrap_or(DEFAULT_HEALTH_INTERVAL_MS);
        let timeout_ms = as_u64(hc.get("TimeoutMS")).unwrap_or(DEFAULT_HEALTH_TIMEOUT_MS);
        let concurrency = as_u64(hc.get("Concurrency")).unwrap_or(1) as usize;
        let failures = as_u64(hc.get("Failures")).unwrap_or(DEFAULT_HEALTH_FAILURES as u64) as u32;
        let successes = as_u64(hc.get("Successes")).unwrap_or(DEFAULT_HEALTH_SUCCESSES as u64) as u32;
        let expected_status = as_u64(hc.get("ExpectedStatus")).unwrap_or(0) as u16;
        let path = hc.get("Path").and_then(|v| v.as_str()).unwrap_or("/").to_string();
        if enabled && (interval_ms < 100 || interval_ms > 3_600_000 || timeout_ms < 10 || timeout_ms > 60_000 || concurrency < 1 || concurrency > 8 || failures < 1 || failures > 100 || successes < 1 || successes > 100) {
            return None;
        }
        def.health = HealthConfig {
            enabled,
            protocol_http: protocol == "http",
            path,
            expected_status,
            interval_ms,
            timeout_ms,
            concurrency,
            failures,
            successes,
        };
    }
    Some(def)
}

/// Rewrite a Location response header for `AutoProxyLocation` when it points to the upstream.
pub fn auto_proxy_location(
    location: &str,
    upstream: &Url,
    frontend_scheme: &str,
    frontend_host: &str,
    frontend_base_path: &str,
    without_same_host: bool,
    request_host: &str,
) -> String {
    if without_same_host && !request_host.is_empty() {
        if let Ok(loc_url) = Url::parse(location) {
            if let Some(lh) = loc_url.host_str() {
                let rh = request_host.split(':').next().unwrap_or(request_host);
                if lh.eq_ignore_ascii_case(rh) {
                    return location.to_string();
                }
            }
        }
    }
    let scheme = upstream.scheme();
    let Some(authority) = upstream_authority(upstream) else { return location.to_string() };
    let prefixes = [
        format!("{scheme}://{authority}"),
        format!("{}://{authority}", if scheme == "https" { "http" } else { "https" }),
    ];
    let upstream_base = upstream.path().trim_end_matches('/');
    for p in &prefixes {
        if let Some(rest) = location.strip_prefix(p.as_str()) {
            let rest = if !upstream_base.is_empty() && upstream_base != "/" {
                rest.strip_prefix(upstream_base).unwrap_or(rest)
            } else {
                rest
            };
            let rest = if rest.is_empty() { "/" } else { rest };
            let base = frontend_base_path.trim_end_matches('/');
            let origin = format!("{frontend_scheme}://{frontend_host}");
            if base.is_empty() || base == "/" {
                return format!("{origin}{rest}");
            }
            if rest == "/" {
                return format!("{origin}{base}/");
            }
            return format!("{origin}{base}{rest}");
        }
    }
    location.to_string()
}

fn host_matches(u: &Url, host: &str) -> bool {
    let h = host.split(':').next().unwrap_or(host);
    u.host_str().map(|uh| uh.eq_ignore_ascii_case(h)).unwrap_or(false)
}

pub fn upstream_authority(u: &Url) -> Option<String> {
    let host = u.host_str()?;
    let port = u.port_or_known_default()?;
    let is_default = (u.scheme() == "http" && port == 80) || (u.scheme() == "https" && port == 443);
    if is_default && u.port().is_none() {
        Some(host.to_string())
    } else {
        Some(format!("{host}:{port}"))
    }
}

/// Apply a `Set-Cookie` header value, replacing any existing sticky cookie.
pub fn set_sticky_cookie(headers: &mut HeaderMap, cookie: &str) {
    // Remove any existing sticky Set-Cookie header and append ours.
    let existing: Vec<_> = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
        .collect();
    headers.remove("set-cookie");
    for c in existing {
        if let Ok(hv) = axum::http::header::HeaderValue::from_str(&c) {
            headers.append("set-cookie", hv);
        }
    }
    if let Ok(hv) = axum::http::header::HeaderValue::from_str(cookie) {
        headers.append("set-cookie", hv);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_pool() {
        let raw = json!({
            "schemaVersion": 1,
            "Policy": "weighted_round_robin",
            "MaxActiveRequests": 0,
            "Nodes": [
                {"ID":"a","Address":"127.0.0.1:8080","Enabled":true,"Weight":1,"MaxActiveRequests":0},
                {"ID":"b","Address":"http://127.0.0.1:8081/base","Enabled":true,"Weight":3,"MaxActiveRequests":10}
            ],
            "Sticky": {"Enabled": true, "MaxAgeSeconds": 60},
            "Retry": {"Enabled": true, "Attempts": 3, "TimeoutMS": 1000},
            "PassiveHealth": {"Enabled": true, "Failures": 2, "WindowMS": 1000, "CooldownMS": 2000, "CountHTTP5xx": true},
            "HealthCheck": {"schemaVersion":1,"Enabled":true,"Protocol":"http","Path":"/health","ExpectedStatus":200,"IntervalMS":1000,"TimeoutMS":500,"Concurrency":2,"Failures":2,"Successes":2}
        });
        let def = parse_pool(&raw).unwrap();
        assert_eq!(def.nodes.len(), 2);
        assert_eq!(def.nodes[1].weight, 3);
        assert_eq!(def.retry.attempts, 3);
    }

    #[test]
    fn validate_invalid_pool() {
        assert!(parse_pool(&json!({"schemaVersion": 1, "Policy": "bogus", "Nodes": []})).is_none());
        assert!(parse_pool(&json!({"schemaVersion": 1, "Policy": "failover", "Nodes": [{"ID":"a","Address":"","Enabled":true,"Weight":1}]})).is_none());
    }

    #[test]
    fn sticky_cookie_roundtrip() {
        let raw = json!({
            "schemaVersion": 1, "Policy": "failover",
            "Nodes": [{"ID":"node.a","Address":"127.0.0.1:9","Enabled":true,"Weight":1,"MaxActiveRequests":0}],
            "Sticky": {"Enabled": true, "MaxAgeSeconds": 30}
        });
        let pool = Arc::new(BackendPool::from_def("r", "s", parse_pool(&raw).unwrap(), &json!({})));
        let cookie = pool.make_sticky_cookie("node.a", "1.2.3.4");
        let value = cookie.split(';').next().unwrap().split_once('=').unwrap().1;
        let mut h = HeaderMap::new();
        h.insert("cookie", axum::http::header::HeaderValue::from_str(value).unwrap());
        assert_eq!(pool.sticky_node_from_cookies(&h, "1.2.3.4").as_deref(), Some("node.a"));
        assert_eq!(pool.sticky_node_from_cookies(&h, "5.6.7.8"), None);
    }
}
