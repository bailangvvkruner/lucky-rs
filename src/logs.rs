use chrono::Local;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogEntry {
    #[serde(rename = "LogTime")]
    pub time: String,
    #[serde(rename = "LogLevel")]
    pub level: String,
    #[serde(rename = "LogContent")]
    pub message: String,
    #[serde(skip)]
    pub module: String,
    #[serde(skip)]
    pub seq: u64,
    #[serde(skip)]
    pub ts_ns: i64,
}

pub struct LogStore {
    global: Mutex<VecDeque<LogEntry>>,
    modules: Mutex<HashMap<String, VecDeque<LogEntry>>>,
    max: usize,
    seq: std::sync::atomic::AtomicU64,
    sink: Mutex<Option<Arc<dyn Fn(&LogEntry, bool) + Send + Sync>>>,
}

impl LogStore {
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            global: Mutex::new(VecDeque::with_capacity(max)),
            modules: Mutex::new(HashMap::new()),
            max,
            seq: std::sync::atomic::AtomicU64::new(1),
            sink: Mutex::new(None),
        })
    }

    pub fn set_sink(&self, sink: Arc<dyn Fn(&LogEntry, bool) + Send + Sync>) {
        *self.sink.lock() = Some(sink);
    }

    fn notify(&self, entry: &LogEntry, global: bool) {
        let sink = self.sink.lock().clone();
        if let Some(f) = sink {
            f(entry, global);
        }
    }

    pub fn push(&self, module: &str, level: &str, message: impl Into<String>) {
        let seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let entry = LogEntry {
            time: Local::now().format("%Y/%m/%d %H:%M:%S").to_string(),
            level: level.to_string(),
            message: message.into(),
            module: module.to_string(),
            seq,
            ts_ns: chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
        };
        {
            let mut g = self.global.lock();
            if g.len() >= self.max {
                g.pop_front();
            }
            g.push_back(entry.clone());
        }
        {
            let mut m = self.modules.lock();
            let q = m.entry(module.to_string()).or_default();
            if q.len() >= self.max {
                q.pop_front();
            }
            q.push_back(entry.clone());
        }
        self.notify(&entry, true);
    }

    /// Append to a module's log queue without adding a global startup log entry.
    pub fn push_module_only(&self, module: &str, level: &str, message: impl Into<String>) {
        let seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let entry = LogEntry {
            time: Local::now().format("%Y/%m/%d %H:%M:%S").to_string(),
            level: level.to_string(),
            message: message.into(),
            module: module.to_string(),
            seq,
            ts_ns: chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
        };
        {
            let mut m = self.modules.lock();
            let q = m.entry(module.to_string()).or_default();
            if q.len() >= self.max {
                q.pop_front();
            }
            q.push_back(entry.clone());
        }
        self.notify(&entry, false);
    }

    pub fn info(&self, module: &str, msg: impl Into<String>) {
        self.push(module, "info", msg);
    }
    pub fn warn(&self, module: &str, msg: impl Into<String>) {
        self.push(module, "warn", msg);
    }
    pub fn error(&self, module: &str, msg: impl Into<String>) {
        self.push(module, "error", msg);
    }

    pub fn list_global(&self, pre: Option<&str>, limit: usize) -> Vec<LogEntry> {
        let g = self.global.lock();
        let mut out: Vec<LogEntry> = g
            .iter()
            .rev()
            .filter(|e| match pre {
                Some(p) if !p.is_empty() => e.module.starts_with(p) || p.starts_with(&e.module),
                _ => true,
            })
            .take(limit)
            .cloned()
            .collect();
        out.reverse();
        out
    }

    pub fn list_module(&self, module: &str, limit: usize) -> Vec<LogEntry> {
        let m = self.modules.lock();
        let mut out: Vec<LogEntry> = m
            .get(module)
            .map(|q| q.iter().rev().take(limit).cloned().collect())
            .unwrap_or_default();
        out.reverse();
        out
    }

    pub fn clear(&self, module: Option<&str>) {
        match module {
            Some(m) => {
                self.modules.lock().remove(m);
            }
            None => {
                self.global.lock().clear();
                self.modules.lock().clear();
            }
        }
    }
}
