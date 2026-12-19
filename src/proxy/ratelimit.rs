//! Token-bucket style pacing for rule / single-IP / single-connection rate limits.
//! Rates are configured in KB/s (1024 bytes per second) as in Lucky's UI.

use axum::body::Body;
use axum::http::HeaderMap;
use bytes::Bytes;
use dashmap::DashMap;
use futures_util::{Stream, StreamExt};
use parking_lot::Mutex;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct AsyncRateLimiter {
    rate_bps: u64,
    next: Mutex<Instant>,
}

impl AsyncRateLimiter {
    pub fn new_kbps(kbps: u64) -> Option<Arc<Self>> {
        if kbps == 0 {
            return None;
        }
        Some(Arc::new(Self {
            rate_bps: kbps.saturating_mul(1024).max(1),
            next: Mutex::new(Instant::now()),
        }))
    }

    pub fn new_bytes_per_sec(rate_bps: u64) -> Option<Arc<Self>> {
        if rate_bps == 0 {
            return None;
        }
        Some(Arc::new(Self { rate_bps, next: Mutex::new(Instant::now()) }))
    }

    pub async fn acquire(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let now = Instant::now();
        let wait = {
            let mut guard = self.next.lock();
            let start = if *guard < now { now } else { *guard };
            let dur = Duration::from_secs_f64(bytes as f64 / self.rate_bps as f64);
            *guard = start + dur;
            start.saturating_duration_since(now)
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

/// Per-IP runtime state stored on ProxyCtx.
#[derive(Debug, Default)]
pub struct RateLimitRegistry {
    limiters: DashMap<String, Arc<AsyncRateLimiter>>,
    ip_counts: DashMap<String, Arc<AtomicUsize>>,
    bans: DashMap<String, Instant>,
    notfound: DashMap<String, (u32, Instant)>,
}

impl RateLimitRegistry {
    pub fn limiter(&self, key: String, kbps: u64) -> Option<Arc<AsyncRateLimiter>> {
        if kbps == 0 {
            return None;
        }
        if let Some(l) = self.limiters.get(&key) {
            return Some(l.value().clone());
        }
        let l = AsyncRateLimiter::new_kbps(kbps)?;
        self.limiters.insert(key, l.clone());
        Some(l)
    }

    pub fn acquire_ip_slot(&self, key: String, limit: usize) -> Option<IpSlotGuard> {
        if limit == 0 {
            return None;
        }
        let counter = self
            .ip_counts
            .entry(key.clone())
            .or_insert_with(|| Arc::new(AtomicUsize::new(0)))
            .value()
            .clone();
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= limit {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(IpSlotGuard { counter, key: Some(key) });
                }
                Err(v) => cur = v,
            }
        }
    }

    pub fn is_banned(&self, key: &str) -> bool {
        if let Some(until) = self.bans.get(key) {
            if Instant::now() < *until {
                return true;
            }
            drop(until);
            self.bans.remove(key);
        }
        false
    }

    pub fn ban(&self, key: String, duration: Duration) {
        self.bans.insert(key, Instant::now() + duration);
    }

    /// Record a 404 for `key`; returns true if threshold reached and the key was just banned.
    pub fn record_404(&self, key: String, threshold: u32, ban_duration: Duration) -> bool {
        if threshold == 0 {
            return false;
        }
        let now = Instant::now();
        let window = Duration::from_secs(600);
        let mut entry = self.notfound.entry(key.clone()).or_insert((0, now));
        if now.duration_since(entry.1) > window {
            entry.0 = 0;
            entry.1 = now;
        }
        entry.0 = entry.0.saturating_add(1);
        let count = entry.0;
        let should_ban = count >= threshold;
        drop(entry);
        if should_ban {
            self.notfound.remove(&key);
            self.ban(key, ban_duration);
            return true;
        }
        false
    }

    pub fn clear_notfound(&self, key: &str) {
        self.notfound.remove(key);
    }
}

pub struct IpSlotGuard {
    counter: Arc<AtomicUsize>,
    key: Option<String>,
}

impl Drop for IpSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
        self.key.take();
    }
}

fn limited_stream<S, E>(
    stream: S,
    limiters: Vec<Arc<AsyncRateLimiter>>,
) -> impl Stream<Item = Result<Bytes, E>> + Send + 'static
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: Send + 'static,
{
    struct State<S> {
        stream: Pin<Box<S>>,
        limiters: Vec<Arc<AsyncRateLimiter>>,
    }
    futures_util::stream::unfold(
        State { stream: Box::pin(stream), limiters },
        |mut st| async move {
            match st.stream.next().await {
                Some(Ok(chunk)) => {
                    for l in &st.limiters {
                        l.acquire(chunk.len()).await;
                    }
                    Some((Ok(chunk), st))
                }
                Some(Err(e)) => Some((Err(e), st)),
                None => None,
            }
        },
    )
}

/// Wrap an axum body with one or more rate limiters. The body's stream errors are preserved.
pub fn limit_body(body: Body, limiters: Vec<Arc<AsyncRateLimiter>>) -> Body {
    if limiters.is_empty() {
        return body;
    }
    let stream = body.into_data_stream();
    let limited = limited_stream(stream, limiters);
    Body::from_stream(limited)
}

/// Convenience for response bodies: apply limits while also preserving trailers? The hot paths
/// do not use trailers; proxies/streams pass through data stream.
pub fn limit_response_body(resp: &mut axum::response::Response<Body>, limiters: Vec<Arc<AsyncRateLimiter>>) {
    if limiters.is_empty() {
        return;
    }
    let old = std::mem::replace(resp.body_mut(), Body::empty());
    *resp.body_mut() = limit_body(old, limiters);
}

/// Resolve a rate limit registry key.
pub fn limiter_key(rule_key: &str, kind: &str, ip: &str) -> String {
    format!("{rule_key}|{kind}|{ip}")
}

#[allow(dead_code)]
pub fn header_contains_token(headers: &HeaderMap, name: &str, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.split(',').any(|p| p.trim().eq_ignore_ascii_case(token)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_ip_limits_and_bans() {
        let reg = RateLimitRegistry::default();
        let g1 = reg.acquire_ip_slot("k".into(), 1).unwrap();
        assert!(reg.acquire_ip_slot("k".into(), 1).is_none());
        drop(g1);
        assert!(reg.acquire_ip_slot("k".into(), 1).is_some());
        assert!(!reg.record_404("x".into(), 2, Duration::from_secs(10)));
        assert!(reg.record_404("x".into(), 2, Duration::from_secs(10)));
        assert!(reg.is_banned("x"));
    }
}
