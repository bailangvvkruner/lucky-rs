use dashmap::DashMap;
use parking_lot::RwLock;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

#[derive(Default, Debug)]
pub struct Counters {
    pub connections: AtomicU64,
    pub active_connections: AtomicU64,
    pub requests: AtomicU64,
    pub traffic_in: AtomicU64,
    pub traffic_out: AtomicU64,
    pub errors: AtomicU64,
    pub status_2xx: AtomicU64,
    pub status_3xx: AtomicU64,
    pub status_4xx: AtomicU64,
    pub status_5xx: AtomicU64,
}

impl Counters {
    pub fn snapshot(&self, prev: &SpeedSample, now: &SpeedSample) -> Value {
        let dt = (now.at - prev.at).max(0.001);
        let in_speed = ((now.in_bytes.saturating_sub(prev.in_bytes)) as f64 / dt) as u64;
        let out_speed = ((now.out_bytes.saturating_sub(prev.out_bytes)) as f64 / dt) as u64;
        json!({
            "Connections": self.connections.load(Ordering::Relaxed),
            "ActiveConnections": self.active_connections.load(Ordering::Relaxed),
            "Requests": self.requests.load(Ordering::Relaxed),
            "TrafficIn": self.traffic_in.load(Ordering::Relaxed),
            "TrafficOut": self.traffic_out.load(Ordering::Relaxed),
            "InSpeed": in_speed,
            "OutSpeed": out_speed,
            "CorazaProtectionTimes": 0,
            "Errors": self.errors.load(Ordering::Relaxed),
            "Status2xx": self.status_2xx.load(Ordering::Relaxed),
            "Status3xx": self.status_3xx.load(Ordering::Relaxed),
            "Status4xx": self.status_4xx.load(Ordering::Relaxed),
            "Status5xx": self.status_5xx.load(Ordering::Relaxed),
        })
    }
}

#[derive(Clone, Copy)]
pub struct SpeedSample {
    pub at: f64,
    pub in_bytes: u64,
    pub out_bytes: u64,
}

impl Default for SpeedSample {
    fn default() -> Self {
        Self { at: now_secs(), in_bytes: 0, out_bytes: 0 }
    }
}

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

enum MetricEntry {
    Rule(Arc<Counters>),
    Sub(Arc<Counters>),
}

pub struct Metrics {
    pub global: Arc<Counters>,
    entries: DashMap<String, Arc<Counters>>,
    // rule key -> sub key -> counters
    sub_entries: DashMap<String, DashMap<String, Arc<Counters>>>,
    prev: RwLock<HashMap<String, SpeedSample>>,
    pub active_at: std::sync::atomic::AtomicI64,
}

impl Metrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            global: Arc::new(Counters::default()),
            entries: DashMap::new(),
            sub_entries: DashMap::new(),
            prev: RwLock::new(HashMap::new()),
            active_at: std::sync::atomic::AtomicI64::new(0),
        })
    }

    pub fn rule(&self, key: &str) -> Arc<Counters> {
        self.entries
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(Counters::default()))
            .clone()
    }

    pub fn sub(&self, rule: &str, sub: &str) -> Arc<Counters> {
        let map = self
            .sub_entries
            .entry(rule.to_string())
            .or_insert_with(DashMap::new);
        let c = map
            .entry(sub.to_string())
            .or_insert_with(|| Arc::new(Counters::default()))
            .clone();
        c
    }

    pub fn remove_rule(&self, key: &str) {
        self.entries.remove(key);
        self.sub_entries.remove(key);
    }

    pub fn statistics(&self) -> Value {
        let mut out = serde_json::Map::new();
        for e in self.entries.iter() {
            let key = e.key().clone();
            let counters = e.value().clone();
            let mut prev = self.prev.write();
            let p = prev.entry(key.clone()).or_default();
            let now = SpeedSample {
                at: now_secs(),
                in_bytes: counters.traffic_in.load(Ordering::Relaxed),
                out_bytes: counters.traffic_out.load(Ordering::Relaxed),
            };
            let snap = counters.snapshot(p, &now);
            *p = now;
            drop(prev);
            let mut obj = snap.as_object().cloned().unwrap_or_default();
            obj.insert("DefaultProxy".into(), snap.clone());
            let mut subs = serde_json::Map::new();
            if let Some(map) = self.sub_entries.get(&key) {
                let mut prev2 = self.prev.write();
                for se in map.iter() {
                    let skey = se.key().clone();
                    let sc = se.value().clone();
                    let full = format!("{}::{}", key, skey);
                    let p2 = prev2.entry(full).or_default();
                    let now2 = SpeedSample {
                        at: now_secs(),
                        in_bytes: sc.traffic_in.load(Ordering::Relaxed),
                        out_bytes: sc.traffic_out.load(Ordering::Relaxed),
                    };
                    let snap2 = sc.snapshot(p2, &now2);
                    *p2 = now2;
                    subs.insert(skey, snap2);
                }
            }
            obj.insert("ProxyList".into(), Value::Object(subs));
            out.insert(key, Value::Object(obj));
        }
        Value::Object(out)
    }

    pub fn rule_snapshot(&self, key: &str) -> Value {
        let counters = self.rule(key);
        let mut prev = self.prev.write();
        let p = prev.entry(key.to_string()).or_default();
        let now = SpeedSample {
            at: now_secs(),
            in_bytes: counters.traffic_in.load(Ordering::Relaxed),
            out_bytes: counters.traffic_out.load(Ordering::Relaxed),
        };
        let snap = counters.snapshot(p, &now);
        *p = now;
        snap
    }

    pub fn totals(&self) -> (u64, u64, u64) {
        let c = &self.global;
        (
            c.requests.load(Ordering::Relaxed),
            c.traffic_in.load(Ordering::Relaxed),
            c.traffic_out.load(Ordering::Relaxed),
        )
    }

    pub fn clear(&self) {
        self.entries.clear();
        self.sub_entries.clear();
        self.prev.write().clear();
        self.global.requests.store(0, Ordering::Relaxed);
        self.global.traffic_in.store(0, Ordering::Relaxed);
        self.global.traffic_out.store(0, Ordering::Relaxed);
    }
}

pub fn record_status(c: &Counters, status: u16) {
    c.requests.fetch_add(1, Ordering::Relaxed);
    match status / 100 {
        2 => c.status_2xx.fetch_add(1, Ordering::Relaxed),
        3 => c.status_3xx.fetch_add(1, Ordering::Relaxed),
        4 => c.status_4xx.fetch_add(1, Ordering::Relaxed),
        5 => c.status_5xx.fetch_add(1, Ordering::Relaxed),
        _ => 0,
    };
}
