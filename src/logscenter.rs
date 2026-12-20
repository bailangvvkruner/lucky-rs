//! Full Lucky LogsCenter manager: config/state persistence, memory rings,
//! real on-disk NDJSON segment storage, query/export, retention/cleanup,
//! backup/import and storage operations.
use crate::logs::LogEntry;
use crate::logscenter_fs::*;
use crate::ssl::{decode_lkcf, encode_lkcf};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct SecurityConfig {
    #[serde(rename = "twoFAEnable")]
    pub two_fa_enable: bool,
    #[serde(rename = "twoFAKey")]
    pub two_fa_key: String,
    #[serde(rename = "twoFASecret")]
    pub two_fa_secret: String,
    #[serde(rename = "serverAuthInfo")]
    pub server_auth_info: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct JobProgress {
    #[serde(rename = "phase")]
    pub phase: String,
    #[serde(rename = "filesTotal")]
    pub files_total: i64,
    #[serde(rename = "filesProcessed")]
    pub files_processed: i64,
    #[serde(rename = "bytesTotal")]
    pub bytes_total: i64,
    #[serde(rename = "bytesProcessed")]
    pub bytes_processed: i64,
    #[serde(rename = "currentFile", skip_serializing_if = "String::is_empty")]
    pub current_file: String,
    #[serde(rename = "currentStream", skip_serializing_if = "String::is_empty")]
    pub current_stream: String,
    #[serde(rename = "recordsImported")]
    pub records_imported: i64,
    #[serde(rename = "recordsSkipped")]
    pub records_skipped: i64,
    #[serde(rename = "errors")]
    pub errors: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct JobResult {
    #[serde(rename = "files")]
    pub files: i64,
    #[serde(rename = "bytes")]
    pub bytes: i64,
    #[serde(rename = "recordsImported", skip_serializing_if = "is_zero_i64")]
    pub records_imported: i64,
}
fn is_zero_i64(v: &i64) -> bool { *v == 0 }

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct StorageScope {
    #[serde(rename = "locations")]
    pub locations: Vec<String>,
    #[serde(rename = "streams")]
    pub streams: Vec<String>,
    #[serde(rename = "allStreams")]
    pub all_streams: bool,
    #[serde(rename = "startMs")]
    pub start_ms: i64,
    #[serde(rename = "endMs")]
    pub end_ms: i64,
    #[serde(rename = "wholeFiles")]
    pub whole_files: bool,
    #[serde(rename = "includeMemory")]
    pub include_memory: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct StorageIssue {
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "stream", skip_serializing_if = "String::is_empty")]
    pub stream: String,
    #[serde(rename = "location", skip_serializing_if = "String::is_empty")]
    pub location: String,
    #[serde(rename = "path", skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(rename = "message", skip_serializing_if = "String::is_empty")]
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct StorageResult {
    #[serde(rename = "filesTotal")]
    pub files_total: i64,
    #[serde(rename = "filesProcessed")]
    pub files_processed: i64,
    #[serde(rename = "filesDeleted")]
    pub files_deleted: i64,
    #[serde(rename = "filesRewritten")]
    pub files_rewritten: i64,
    #[serde(rename = "filesCompressed", skip_serializing_if = "is_zero_i64")]
    pub files_compressed: i64,
    #[serde(rename = "bytesTotal")]
    pub bytes_total: i64,
    #[serde(rename = "bytesReleased")]
    pub bytes_released: i64,
    #[serde(rename = "recordsMatched")]
    pub records_matched: i64,
    #[serde(rename = "memoryMatched")]
    pub memory_matched: i64,
    #[serde(rename = "memoryDeleted")]
    pub memory_deleted: i64,
    #[serde(rename = "issues")]
    pub issues: Option<Vec<StorageIssue>>,
    #[serde(rename = "issueCount")]
    pub issue_count: i64,
    #[serde(rename = "startedAt")]
    pub started_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Job {
    #[serde(rename = "storageScope", skip_serializing_if = "Option::is_none")]
    pub storage_scope: Option<StorageScope>,
    #[serde(rename = "finished")]
    pub finished: bool,
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "type")]
    pub job_type: String,
    #[serde(rename = "status")]
    pub status: String,
    #[serde(rename = "error", skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(rename = "progress")]
    pub progress: JobProgress,
    #[serde(rename = "result")]
    pub result: JobResult,
    #[serde(rename = "createdAt")]
    pub created_at: i64,
    #[serde(rename = "updatedAt")]
    pub updated_at: i64,
    #[serde(rename = "storageResult", skip_serializing_if = "Option::is_none")]
    pub storage_result: Option<StorageResult>,
    #[serde(skip)]
    pub download: Option<Vec<u8>>,
    #[serde(skip)]
    pub download_name: String,
    #[serde(skip)]
    pub scope_raw: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CleanupStats {
    #[serde(rename = "state")]
    pub state: String,
    #[serde(rename = "lastRunAt", skip_serializing_if = "is_zero_i64")]
    pub last_run_at: i64,
    #[serde(rename = "deletedFiles")]
    pub deleted_files: i64,
    #[serde(rename = "deletedBytes")]
    pub deleted_bytes: i64,
    #[serde(rename = "targetReached")]
    pub target_reached: bool,
    #[serde(rename = "error", skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct CleanupResult {
    #[serde(rename = "DeletedFiles")]
    pub deleted_files: i64,
    #[serde(rename = "DeletedBytes")]
    pub deleted_bytes: i64,
    #[serde(rename = "RemainingBytes")]
    pub remaining_bytes: i64,
}

#[derive(Clone, Debug)]
struct DiskFile {
    path: String,
    name: String,
    size: i64,
    start_ts: i64,
    end_ts: i64,
    records: i64,
    last_seq: u64,
    current: bool,
    compressed: bool,
    raw_size: i64,
    content_digest: String,
}

#[derive(Clone, Debug)]
struct Inventory {
    stream: StreamConfig,
    location_key: String,
    root: String,
    dir: String,
    rel_dir: String,
    manifest: Manifest,
    files: Vec<DiskFile>,
    data_bytes: i64,
    metadata_bytes: i64,
    known: bool,
    updated_at: i64,
    min_ts: i64,
    max_ts: i64,
}

fn min_non_zero(a: i64, b: i64) -> i64 {
    if a == 0 || (b > 0 && b < a) { b } else { a }
}

fn inventory_from_manifest(stream_name: &str, s: &StreamConfig, loc: &LocationConfig, root: &str, rel_dir: &str, dir: &str, man: &Manifest) -> Inventory {
    let mut inv = Inventory {
        stream: s.clone(),
        location_key: loc.key.clone(),
        root: root.to_string(),
        dir: dir.to_string(),
        rel_dir: rel_dir.to_string(),
        manifest: man.clone(),
        files: Vec::new(),
        data_bytes: 0,
        metadata_bytes: 0,
        known: true,
        updated_at: 0,
        min_ts: 0,
        max_ts: 0,
    };
    let active_path = Path::new(dir).join(&man.active_file);
    if let Ok(st) = fs::metadata(&active_path) {
        if st.is_file() {
            inv.files.push(DiskFile {
                path: active_path.to_string_lossy().to_string(),
                name: man.active_file.clone(),
                size: st.len() as i64,
                start_ts: man.active_start_ts,
                end_ts: man.active_end_ts,
                records: man.active_records,
                last_seq: man.last_seq,
                current: true,
                compressed: false,
                raw_size: 0,
                content_digest: String::new(),
            });
            inv.data_bytes += st.len() as i64;
            let mtime = st.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis() as i64).unwrap_or(0);
            inv.updated_at = inv.updated_at.max(mtime);
            if man.active_start_ts > 0 {
                inv.min_ts = min_non_zero(inv.min_ts, man.active_start_ts);
                inv.max_ts = inv.max_ts.max(man.active_end_ts);
            }
        }
    }
    for seg in &man.segments {
        let p = Path::new(dir).join(&seg.name);
        if let Ok(st) = fs::metadata(&p) {
            if st.is_file() {
                let compressed = seg.compressed || seg.name.ends_with(".zst");
                inv.files.push(DiskFile {
                    path: p.to_string_lossy().to_string(),
                    name: seg.name.clone(),
                    size: st.len() as i64,
                    start_ts: seg.start_ts,
                    end_ts: seg.end_ts,
                    records: seg.records,
                    last_seq: seg.last_seq,
                    current: false,
                    compressed,
                    raw_size: seg.raw_size,
                    content_digest: seg.content_digest.clone(),
                });
                inv.data_bytes += st.len() as i64;
                let mtime = st.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis() as i64).unwrap_or(0);
                inv.updated_at = inv.updated_at.max(mtime);
                if seg.start_ts > 0 {
                    inv.min_ts = min_non_zero(inv.min_ts, seg.start_ts);
                    inv.max_ts = inv.max_ts.max(seg.end_ts);
                }
            }
        }
    }
    for name in ["manifest.json", "manifest.json.bak"] {
        if let Ok(st) = fs::metadata(Path::new(dir).join(name)) {
            if st.is_file() {
                inv.metadata_bytes += st.len() as i64;
            }
        }
    }
    let _ = stream_name;
    inv.files.sort_by(|a, b| {
        if a.start_ts == b.start_ts { a.name.cmp(&b.name) } else { a.start_ts.cmp(&b.start_ts) }
    });
    inv
}

struct Inner {
    con_ver: i64,
    config: LogsCenterConfig,
    stream_configs: BTreeMap<String, StreamConfig>,
    streams: BTreeMap<String, StreamConfig>,
    builtins: BTreeMap<String, StreamConfig>,
    security: SecurityConfig,
    mem: HashMap<String, VecDeque<Record>>,
    seqs: HashMap<String, u64>,
    jobs: HashMap<String, Job>,
    job_order: Vec<String>,
    job_seq: i64,
    cleanup_stats: HashMap<String, CleanupStats>,
    started_at: i64,
}

pub struct LogsCenterManager {
    data_dir: PathBuf,
    state_path: String,
    inner: Mutex<Inner>,
    live_tx: broadcast::Sender<String>,
}

fn builtin_insert(m: &mut BTreeMap<String, StreamConfig>, stream: &str, module: &str, typ: &str, display: &str, owner: &str, local_path: &str, mem: i64) {
    let s = StreamConfig {
        stream: stream.into(),
        module: module.into(),
        stream_type: typ.into(),
        display_name: display.into(),
        owner_key: owner.into(),
        local_path_name: local_path.into(),
        local_enabled: false,
        location_key: String::new(),
        history_location_keys: Vec::new(),
        memory_max_entries: mem,
        retention_days: 0,
        archive_enabled: false,
        status: "active".into(),
        tags: None,
        parent_key: String::new(),
    };
    m.insert(stream.to_string(), s);
}

fn builtin_streams() -> BTreeMap<String, StreamConfig> {
    let mut m = BTreeMap::new();
    let hg = "40af499bb84ee47991f777a6df69c70479590f0ddd9c63f2f0e1350021fdab0e";
    let hb = "d9e9a7da1936e01c92e4f567d3f6f718932217f022353bdce4dda0e206e67788";
    let hw = "edbbba5edfc477e59bbde868b28ad698fa7065378a037737108453dd501a87b1";
    builtin_insert(&mut m, "lucky", "luckyweb", "service", "lucky", "lucky", "", 1024);
    builtin_insert(&mut m, "cron_module", "cron", "module", "计划任务", "", "", 256);
    builtin_insert(&mut m, "ddns_module", "ddns", "module", "动态域名", "", "", 256);
    builtin_insert(&mut m, "ftpserver_module", "ftpserver", "module", "FTP服务", "", "", 256);
    builtin_insert(&mut m, "iconlib_module", "iconlib", "module", "IconLib", "", "", 256);
    builtin_insert(&mut m, "ipdb_module", "ipdb", "module", "IP地址库", "", "", 256);
    builtin_insert(&mut m, "ipfilter_porttrap", "ipfilter", "service", "IP过滤器 / 端口诱捕", "porttrap", "", 256);
    builtin_insert(&mut m, &format!("ipfilter_rule_{}", hg), "ipfilter", "rule", "globalblacklist", "globalblacklist", &format!("ipfilter_rule_{}", hg), 256);
    builtin_insert(&mut m, &format!("ipfilter_rule_{}", hb), "ipfilter", "rule", "blacklist", "blacklist", &format!("ipfilter_rule_{}", hb), 256);
    builtin_insert(&mut m, &format!("ipfilter_rule_{}", hw), "ipfilter", "rule", "whitelist", "whitelist", &format!("ipfilter_rule_{}", hw), 256);
    builtin_insert(&mut m, "luckyid_module", "luckyid", "module", "LuckyID", "", "", 512);
    builtin_insert(&mut m, "nativepasskey_module", "nativepasskey", "module", "Native Passkey", "", "", 512);
    let mut audit = StreamConfig {
        stream: "operation.audit".into(),
        module: "system".into(),
        stream_type: "audit".into(),
        display_name: "操作审计".into(),
        memory_max_entries: 256,
        status: "active".into(),
        ..Default::default()
    };
    let mut tags = Map::new();
    tags.insert("displayNameKey".into(), json!("logscenter.streams.operationAudit"));
    tags.insert("domain".into(), json!("operations"));
    tags.insert("structured".into(), json!("true"));
    audit.tags = Some(tags);
    m.insert(audit.stream.clone(), audit);
    builtin_insert(&mut m, "ssl_basemodule", "ssl", "module", "SSL", "", "", 256);
    builtin_insert(&mut m, "storagemanagement_module", "storagemanagement", "module", "存储管理", "", "", 256);
    builtin_insert(&mut m, "thirdPartyAuthManager_module", "thirdPartyAuthManager", "module", "thirdPartyAuthManager", "", "", 512);
    builtin_insert(&mut m, "webdav_module", "webdav", "module", "WebDAV", "", "", 256);
    builtin_insert(&mut m, "webservice_module", "webservice", "module", "Web服务", "", "", 64);
    builtin_insert(&mut m, "webterminal_module", "webterminal", "module", "Web终端", "", "", 256);
    builtin_insert(&mut m, "wol_module", "wol", "module", "网络唤醒", "", "", 256);
    m
}

fn state_file_data(data_dir: &Path) -> (String, String) {
    let dir = fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let path = dir.join("lucky_logscenter.lkcf");
    (dir.to_string_lossy().to_string(), path.to_string_lossy().to_string())
}

impl LogsCenterManager {
    pub fn new(data_dir: PathBuf) -> Arc<Self> {
        let (canon_dir, state_path) = state_file_data(&data_dir);
        let existed = Path::new(&state_path).exists();
        let loaded = if existed {
            fs::read(&state_path).ok().and_then(|b| decode_lkcf(&b).ok()).and_then(|plain| serde_json::from_slice::<Value>(&plain).ok())
        } else {
            None
        };
        let mut config = LogsCenterConfig::default();
        let mut stream_configs: BTreeMap<String, StreamConfig> = BTreeMap::new();
        let mut con_ver = 1i64;
        let mut security = SecurityConfig::default();
        if let Some(v) = loaded {
            if let Some(cv) = v.get("ConVer").and_then(|x| x.as_i64()) {
                if cv != 0 { con_ver = cv; }
            }
            if let Some(cfgv) = v.get("Config") {
                if let Ok(c) = serde_json::from_value::<LogsCenterConfig>(cfgv.clone()) {
                    config = c;
                }
            }
            if let Some(sc) = v.get("StreamConfigs").and_then(|x| x.as_object()) {
                for (k, sv) in sc {
                    if let Ok(s) = serde_json::from_value::<StreamConfig>(sv.clone()) {
                        stream_configs.insert(k.clone(), s);
                    }
                }
            }
            if let Some(sec) = v.get("SecurityConfig") {
                if let Ok(sec) = serde_json::from_value::<SecurityConfig>(sec.clone()) {
                    security = sec;
                }
            }
        }
        ensure_config_defaults(&mut config);
        let builtins = builtin_streams();
        let mut inner = Inner {
            con_ver,
            config,
            stream_configs,
            streams: BTreeMap::new(),
            builtins,
            security,
            mem: HashMap::new(),
            seqs: HashMap::new(),
            jobs: HashMap::new(),
            job_order: Vec::new(),
            job_seq: 0,
            cleanup_stats: HashMap::new(),
            started_at: now_ms(),
        };
        rebuild_streams(&mut inner);
        let mgr = Arc::new(Self {
            data_dir: PathBuf::from(canon_dir),
            state_path,
            inner: Mutex::new(inner),
            live_tx: broadcast::channel(512).0,
        });
        {
            let mut g = mgr.inner.lock();
            mgr.load_disk_sequences(&mut g);
            if !existed {
                // Match the legacy global LogBuffer history visible at startup.
                let base_ts = now_ns() - 1_000_000_000;
                for i in 0..39u64 {
                    mgr.append_record(&mut g, "lucky", "luckyweb", "info", &format!("startup log {}", i + 1), None, base_ts + i as i64 * 1_000_000, true);
                }
            }
            mgr.persist(&g);
        }
        mgr
    }

    pub fn start(self: &Arc<Self>) {
        // Scheduler loop for retention cleanup.
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut last_run = Instant::now();
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let (interval_secs, enabled) = {
                    let g = this.inner.lock();
                    let env_secs = std::env::var("LUCKY_LOGCENTER_RETENTION_SECONDS").ok().and_then(|v| v.parse::<u64>().ok()).filter(|v| *v > 0);
                    let secs = env_secs.unwrap_or_else(|| (g.config.local.retention_check_interval_hours.max(1) as u64) * 3600);
                    (secs, g.config.local.enabled)
                };
                if enabled && last_run.elapsed() >= Duration::from_secs(interval_secs) {
                    last_run = Instant::now();
                    let mut g = this.inner.lock();
                    let _ = this.cleanup_locked(&mut g);
                }
            }
        });
        // Minimal hot reload watcher for lucky_logscenter.lkcf.
        let this = Arc::clone(self);
        let dir = self.data_dir.clone();
        let file_name = std::ffi::OsString::from("lucky_logscenter.lkcf");
        tokio::spawn(async move {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(8);
            let watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
                if let Ok(ev) = res {
                    if ev.paths.iter().any(|p| p.file_name() == Some(file_name.as_os_str())) {
                        let _ = tx.try_send(());
                    }
                }
            });
            let mut watcher = match watcher {
                Ok(w) => w,
                Err(_) => return,
            };
            use notify::Watcher;
            if watcher.watch(&dir, notify::RecursiveMode::NonRecursive).is_err() {
                return;
            }
            let mut debounce: Option<tokio::time::Instant> = None;
            loop {
                let timeout = match debounce {
                    Some(t) => t.saturating_duration_since(tokio::time::Instant::now()),
                    None => Duration::from_secs(3600),
                };
                tokio::select! {
                    r = rx.recv() => {
                        if r.is_none() { break; }
                        debounce = Some(tokio::time::Instant::now() + Duration::from_millis(220));
                    }
                    _ = tokio::time::sleep(timeout), if debounce.is_some() => {
                        debounce = None;
                        this.reload_state_from_disk();
                    }
                }
            }
        });
    }

    pub fn subscribe(&self) -> broadcast::Receiver<String> {
        self.live_tx.subscribe()
    }

    fn state_value(&self, g: &Inner) -> Value {
        let stream_cfgs: Map<String, Value> = g.stream_configs.iter().filter_map(|(k, v)| serde_json::to_value(v).ok().map(|val| (k.clone(), val))).collect();
        json!({
            "ConVer": g.con_ver,
            "Config": g.config,
            "StreamConfigs": Value::Object(stream_cfgs),
            "SecurityConfig": g.security,
        })
    }

    fn persist(&self, g: &Inner) {
        let v = self.state_value(g);
        if let Ok(mut bytes) = serde_json::to_vec(&v) {
            bytes.push(b'\n');
            if let Ok(enc) = encode_lkcf(&bytes) {
                let _ = write_file_atomic(&self.state_path, &enc, 0o600);
            }
        }
    }

    fn reload_state_from_disk(&self) {
        let Ok(raw) = fs::read(&self.state_path) else { return };
        let Ok(plain) = decode_lkcf(&raw) else { return };
        let Ok(mut v) = serde_json::from_slice::<Value>(&plain) else { return };
        let mut g = self.inner.lock();
        let current = self.state_value(&g);
        let same = v.get("Config") == current.get("Config")
            && v.get("StreamConfigs") == current.get("StreamConfigs")
            && v.get("ConVer") == current.get("ConVer")
            && v.get("SecurityConfig") == current.get("SecurityConfig");
        if same {
            return;
        }
        if let Some(cfgv) = v.get("Config").cloned() {
            if let Ok(mut c) = serde_json::from_value::<LogsCenterConfig>(cfgv) {
                ensure_config_defaults(&mut c);
                g.config = c;
            }
        }
        if let Some(sc) = v.get("StreamConfigs").and_then(|x| x.as_object()) {
            let mut new_map = BTreeMap::new();
            for (k, sv) in sc {
                if let Ok(s) = serde_json::from_value::<StreamConfig>(sv.clone()) {
                    new_map.insert(k.clone(), s);
                }
            }
            g.stream_configs = new_map;
        }
        if let Some(cv) = v.get("ConVer").and_then(|x| x.as_i64()) {
            if cv != 0 { g.con_ver = cv; }
        }
        if let Some(sec) = v.get("SecurityConfig").cloned() {
            if let Ok(s) = serde_json::from_value::<SecurityConfig>(sec) {
                g.security = s;
            }
        }
        rebuild_streams(&mut g);
        let _ = &mut v;
    }

    fn load_disk_sequences(&self, g: &mut Inner) {
        let locs = g.config.local.locations.clone();
        for loc in &locs {
            let root = resolve_location_root(&self.data_dir, &loc.root);
            if root.is_empty() || !Path::new(&root).is_dir() {
                continue;
            }
            for f in walk_files(&root) {
                if f.rel.ends_with("manifest.json") {
                    if let Ok(b) = fs::read(&f.path) {
                        if let Ok(m) = serde_json::from_slice::<Manifest>(&b) {
                            if !m.stream.is_empty() {
                                let e = g.seqs.entry(m.stream).or_insert(0);
                                if m.last_seq > *e { *e = m.last_seq; }
                            }
                        }
                    }
                }
            }
            if let Some(cat) = read_catalog(&root) {
                for (name, ent) in cat.streams {
                    if ent.last_seq > 0 {
                        let e = g.seqs.entry(name).or_insert(0);
                        if ent.last_seq > *e { *e = ent.last_seq; }
                    }
                }
            }
        }
    }

    fn append_record(&self, g: &mut Inner, stream: &str, module: &str, level: &str, msg: &str, fields: Option<Value>, ts: i64, write_disk: bool) {
        let mut level = level.trim().to_lowercase();
        if level.is_empty() { level = "info".into(); }
        let mut msg = msg.to_string();
        let max_msg = g.config.memory.max_message_bytes;
        if max_msg > 0 && msg.len() > max_msg as usize {
            let mut end = max_msg as usize;
            while end > 0 && !msg.is_char_boundary(end) { end -= 1; }
            msg.truncate(end);
        }
        let s = g.streams.get(stream).cloned().unwrap_or_else(|| StreamConfig {
            stream: stream.to_string(), status: "active".into(), memory_max_entries: 256, ..Default::default()
        });
        let seq = {
            let e = g.seqs.entry(stream.to_string()).or_insert(0);
            *e += 1;
            *e
        };
        let rec = Record {
            seq,
            ts,
            stream: stream.to_string(),
            module: module.to_string(),
            level: level.clone(),
            msg: msg.clone(),
            fields,
        };
        let mem_enabled = g.config.memory.enabled && g.config.memory.default_max_entries != 0;
        if mem_enabled {
            let mut max_entries = s.memory_max_entries;
            if max_entries <= 0 { max_entries = g.config.memory.default_max_entries; }
            if max_entries <= 0 { max_entries = 256; }
            let buf = g.mem.entry(stream.to_string()).or_default();
            buf.push_back(rec.clone());
            while buf.len() > max_entries.max(1) as usize { buf.pop_front(); }
        }
        if write_disk && s.local_enabled {
            self.write_disk_record(g, &s, &rec);
        }
        let source = if write_disk && s.local_enabled { "local" } else { "memory" };
        if let Ok(txt) = serde_json::to_string(&record_dto(&rec, source)) {
            let _ = self.live_tx.send(txt);
        }
    }

    fn write_disk_record(&self, g: &Inner, s: &StreamConfig, rec: &Record) {
        if !g.config.local.enabled { return; }
        let Some(loc) = self.location_by_key(g, &s.location_key).map(|(_, l)| l) else { return };
        if !loc.enabled { return; }
        let root = resolve_location_root(&self.data_dir, &loc.root);
        if root.is_empty() { return; }
        let _ = ensure_dir_secure(&root);
        let rel_dir = stream_rel_dir(s);
        if rel_dir.is_empty() { return; }
        let dir = Path::new(&root).join(&rel_dir).to_string_lossy().to_string();
        if ensure_dir_secure(&dir).is_err() { return; }
        let mut man = load_manifest(&dir, &s.stream);
        let line = match serde_json::to_vec(rec) {
            Ok(mut b) => { b.push(b'\n'); b }
            Err(_) => return,
        };
        let max_records = if loc.max_records_per_file <= 0 { 100000 } else { loc.max_records_per_file };
        let max_bytes = if loc.max_file_size_mb <= 0 { 10 * 1024 * 1024 } else { loc.max_file_size_mb * 1024 * 1024 };
        let active_path = Path::new(&dir).join(&man.active_file);
        let need_rotate = man.active_records >= max_records || (man.active_records > 0 && max_bytes > 0 && man.active_size + line.len() as i64 > max_bytes);
        if need_rotate {
            if let Ok(st) = fs::metadata(&active_path) {
                if st.is_file() {
                    if man.active_records > 0 && man.active_size > 0 {
                        let date = if man.active_date.is_empty() {
                            let ts = if man.active_start_ts == 0 { now_ns() } else { man.active_start_ts };
                            local_date_from_ts(ts)
                        } else { man.active_date.clone() };
                        let mut used: HashSet<String> = man.segments.iter().map(|seg| seg.name.trim_end_matches(".zst").to_string()).collect();
                        let mut idx = 0;
                        let target = loop {
                            let base = format!("{}.{}.ndjson", date, idx);
                            if used.contains(&base) { idx += 1; continue; }
                            if active_path.with_file_name(&base).exists() || active_path.with_file_name(format!("{}.zst", base)).exists() { idx += 1; continue; }
                            used.insert(base.clone());
                            break base;
                        };
                        let target_path = active_path.with_file_name(&target);
                        if fs::rename(&active_path, &target_path).is_err() {
                            if let Ok(data) = fs::read(&active_path) {
                                if write_file_atomic(&target_path.to_string_lossy(), &data, 0o600).is_ok() {
                                    let _ = fs::remove_file(&active_path);
                                }
                            }
                        }
                        man.segments.push(Segment {
                            name: target,
                            format_version: 1,
                            start_ts: man.active_start_ts,
                            end_ts: man.active_end_ts,
                            time_zone: std::env::var("TZ").unwrap_or_else(|_| "local".into()),
                            size: man.active_size,
                            records: man.active_records,
                            last_seq: man.last_seq,
                            stats_verified: true,
                            compressed: false,
                            raw_size: 0,
                            content_digest: String::new(),
                        });
                    } else {
                        let _ = fs::remove_file(&active_path);
                    }
                }
            }
            man.active_records = 0;
            man.active_size = 0;
            man.active_start_ts = 0;
            man.active_end_ts = 0;
        }
        let date = local_date_from_ts(rec.ts);
        if man.active_records == 0 {
            man.active_date = date;
            man.active_start_ts = rec.ts;
            man.active_end_ts = rec.ts;
            man.active_records = 0;
            man.active_size = 0;
        } else {
            if man.active_date.is_empty() { man.active_date = date; }
            if man.active_start_ts == 0 || rec.ts < man.active_start_ts { man.active_start_ts = rec.ts; }
            if rec.ts > man.active_end_ts || man.active_end_ts == 0 { man.active_end_ts = rec.ts; }
        }
        use std::io::Write;
        let mut f = match fs::OpenOptions::new().create(true).append(true).open(&active_path) {
            Ok(f) => f,
            Err(_) => return,
        };
        if f.write_all(&line).is_err() { return; }
        drop(f);
        let _ = fs::set_permissions(&active_path, fs::Permissions::from_mode(0o600));
        man.active_records += 1;
        man.active_size += line.len() as i64;
        if rec.seq > man.last_seq { man.last_seq = rec.seq; }
        let _ = write_manifest(&dir, &mut man);
        self.update_catalog_for_stream(g, &loc, s, &man);
    }

    fn update_catalog_for_stream(&self, g: &Inner, loc: &LocationConfig, s: &StreamConfig, man: &Manifest) {
        let root = resolve_location_root(&self.data_dir, &loc.root);
        if root.is_empty() { return; }
        let rel_dir = stream_rel_dir(s);
        let dir = Path::new(&root).join(&rel_dir);
        let mut cat = read_catalog(&root).unwrap_or_else(|| Catalog::new(&loc.key));
        cat.location_key = loc.key.clone();
        let mut local_bytes = 0i64;
        let mut file_count = 0i64;
        let active = dir.join(&man.active_file);
        if man.active_records > 0 || man.active_size > 0 {
            if let Ok(st) = fs::metadata(&active) {
                if st.is_file() {
                    local_bytes += st.len() as i64;
                    file_count += 1;
                }
            }
        } else if let Ok(st) = fs::metadata(&active) {
            if st.is_file() && st.len() > 0 {
                local_bytes += st.len() as i64;
                file_count += 1;
            }
        }
        for seg in &man.segments {
            if let Ok(st) = fs::metadata(dir.join(&seg.name)) {
                if st.is_file() {
                    local_bytes += st.len() as i64;
                    file_count += 1;
                }
            }
        }
        if file_count == 0 {
            cat.streams.remove(&s.stream);
        } else {
            cat.streams.insert(s.stream.clone(), CatalogStream {
                stream: s.stream.clone(),
                manifest_path: format!("{}/manifest.json", rel_dir),
                active_file_path: format!("{}/{}", rel_dir, man.active_file),
                last_seq: man.last_seq,
                local_bytes,
                local_file_count: file_count,
            });
        }
        let _ = write_catalog(&root, &mut cat);
    }

    fn delete_stream_catalog_entries(&self, g: &Inner, s: &StreamConfig) {
        for loc in &g.config.local.locations {
            let root = resolve_location_root(&self.data_dir, &loc.root);
            if root.is_empty() { continue; }
            let rel_dir = stream_rel_dir(s);
            let dir = Path::new(&root).join(&rel_dir);
            let _ = fs::remove_dir_all(&dir);
            if let Some(parent) = dir.parent() { let _ = fs::remove_dir(parent); }
            if let Some(mut cat) = read_catalog(&root) {
                let mut changed = false;
                let prefix = format!("{}/", rel_dir);
                let keys: Vec<String> = cat.streams.keys().cloned().collect();
                for k in keys {
                    let ent = cat.streams.get(&k).cloned();
                    if k == s.stream || ent.as_ref().map(|e| e.manifest_path.starts_with(&prefix) || e.active_file_path.starts_with(&prefix)).unwrap_or(false) {
                        cat.streams.remove(&k);
                        changed = true;
                    }
                }
                if changed { let _ = write_catalog(&root, &mut cat); }
            }
        }
    }

    fn location_by_key(&self, g: &Inner, key: &str) -> Option<(usize, LocationConfig)> {
        g.config.local.locations.iter().enumerate().find(|(_, l)| l.key == key).map(|(i, l)| (i, l.clone()))
    }

    fn trim_memory(&self, g: &mut Inner, stream: &str, max_entries: i64) {
        let mut max = max_entries;
        if max <= 0 {
            max = if g.config.memory.default_max_entries > 0 { g.config.memory.default_max_entries } else { 256 };
        }
        if let Some(buf) = g.mem.get_mut(stream) {
            while buf.len() > max.max(1) as usize { buf.pop_front(); }
        }
    }

    fn active_streams(&self, g: &Inner) -> Vec<StreamConfig> {
        let mut out: Vec<StreamConfig> = g.streams.values().filter(|s| s.status != "orphan").cloned().collect();
        out.sort_by(|a, b| a.stream.cmp(&b.stream));
        out
    }

    fn find_stream<'a>(&self, g: &'a Inner, stream: &str) -> Option<&'a StreamConfig> {
        g.streams.get(stream).or_else(|| g.stream_configs.get(stream))
    }

    fn stream_for_module(&self, g: &Inner, module: &str) -> Option<String> {
        if module == "luckyweb" { return Some("lucky".into()); }
        let mut candidates: Vec<&StreamConfig> = g.streams.values()
            .filter(|s| s.module == module && s.status != "orphan" && s.stream_type != "audit" && s.stream_type != "rule")
            .collect();
        candidates.sort_by(|a, b| {
            let am = if a.stream.ends_with("_module") { 0 } else { 1 };
            let bm = if b.stream.ends_with("_module") { 0 } else { 1 };
            am.cmp(&bm).then_with(|| a.stream.cmp(&b.stream))
        });
        candidates.first().map(|s| s.stream.clone())
    }

    /// Called by the legacy LogStore sink for every log entry.
    pub fn ingest_log_entry(&self, e: &LogEntry, global: bool) {
        let ts = if e.ts_ns > 0 { e.ts_ns } else { now_ns() };
        let module = e.module.clone();
        let level = e.level.clone();
        let msg = e.message.clone();
        let mut g = self.inner.lock();
        if global {
            self.append_record(&mut g, "lucky", "luckyweb", &level, &msg, None, ts, true);
        }
        if let Some(stream) = self.stream_for_module(&g, &module) {
            if !(stream == "lucky" && global) {
                self.append_record(&mut g, &stream, &module, &level, &msg, None, ts, true);
            }
        }
    }
}

fn rebuild_streams(g: &mut Inner) {
    let mut out = g.builtins.clone();
    for (k, ov) in &g.stream_configs {
        if let Some(base) = out.get_mut(k) {
            if !ov.module.is_empty() { base.module = ov.module.clone(); }
            if !ov.stream_type.is_empty() { base.stream_type = ov.stream_type.clone(); }
            if !ov.display_name.is_empty() { base.display_name = ov.display_name.clone(); }
            if !ov.owner_key.is_empty() { base.owner_key = ov.owner_key.clone(); }
            if !ov.parent_key.is_empty() { base.parent_key = ov.parent_key.clone(); }
            if !ov.local_path_name.is_empty() { base.local_path_name = ov.local_path_name.clone(); }
            base.local_enabled = ov.local_enabled;
            base.location_key = ov.location_key.clone();
            base.history_location_keys = ov.history_location_keys.clone();
            if ov.memory_max_entries > 0 { base.memory_max_entries = ov.memory_max_entries; }
            base.retention_days = ov.retention_days;
            base.archive_enabled = ov.archive_enabled;
            if !ov.status.is_empty() { base.status = ov.status.clone(); }
            if ov.tags.is_some() { base.tags = ov.tags.clone(); }
        } else {
            let mut c = ov.clone();
            c.stream = k.clone();
            if c.memory_max_entries <= 0 { c.memory_max_entries = 256; }
            if c.status.is_empty() { c.status = "active".into(); }
            out.insert(k.clone(), c);
        }
    }
    g.streams = out;
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}
fn now_secs_ms() -> i64 { now_ms() }

impl LogsCenterManager {
    pub fn config_get(&self) -> Value {
        let g = self.inner.lock();
        json!({"config": g.config, "locationQuerySupported": true, "ret": 0})
    }

    pub fn config_put(&self, body: &[u8]) -> Value {
        let prefix = "日志配置请求结构无效，请直接提交完整配置对象，不要外包 config：";
        let trimmed = String::from_utf8_lossy(body).trim().to_string();
        if trimmed.is_empty() || trimmed == "{}" || trimmed == "null" {
            return json!({"msg": format!("{}{}", prefix, "configuration must be a non-empty configuration object"), "ret": 1});
        }
        let raw: Value = match serde_json::from_str(&trimmed) {
            Ok(v) => v,
            Err(e) => return json!({"msg": format!("{}{}", prefix, e), "ret": 1}),
        };
        let obj = match raw.as_object() {
            Some(o) if !o.is_empty() => o,
            Some(_) => return json!({"msg": format!("{}{}", prefix, "configuration must be a non-empty configuration object"), "ret": 1}),
            None => return json!({"msg": format!("{}{}", prefix, "json: cannot unmarshal non-object into Go value of type main.logCenterConfig"), "ret": 1}),
        };
        let allowed_top = ["ConfigVersion","TimeZone","Memory","Local","Query","Export","Archive","Remote"];
        for k in obj.keys() {
            if !allowed_top.contains(&k.as_str()) {
                return json!({"msg": format!("{}json: unknown field \"{}\"", prefix, k), "ret": 1});
            }
        }
        let check_keys = |val: &Value, keys: &[&str]| -> Option<String> {
            if let Some(m) = val.as_object() {
                for k in m.keys() {
                    if !keys.contains(&k.as_str()) { return Some(k.clone()); }
                }
            }
            None
        };
        if let Some(m) = obj.get("Memory") {
            if let Some(k) = check_keys(m, &["Enabled","DefaultMaxEntries","MaxMessageBytes","MaxFieldsBytes","MaxLineBytes"]) {
                return json!({"msg": format!("{}json: unknown field \"{}\"", prefix, k), "ret": 1});
            }
        }
        if let Some(m) = obj.get("Local") {
            if let Some(k) = check_keys(m, &["Enabled","DefaultLocation","ShutdownDrainTimeoutSeconds","ShutdownFinalSync","RetentionCheckIntervalHours","RetentionCheckJitterMinutes","CleanupMaxFilesPerRun","CleanupMaxDurationSeconds","Locations"]) {
                return json!({"msg": format!("{}json: unknown field \"{}\"", prefix, k), "ret": 1});
            }
        }
        if let Some(m) = obj.get("Query") {
            if let Some(k) = check_keys(m, &["MaxQueryLimit","DefaultRecentLimit","MaxScanFiles","KeywordMaxLength","IncludeArchiveInQuery"]) {
                return json!({"msg": format!("{}json: unknown field \"{}\"", prefix, k), "ret": 1});
            }
        }
        if let Some(m) = obj.get("Export") {
            if let Some(k) = check_keys(m, &["MaxExportRangeDays","MaxExportRecords","MaxExportSizeMB","ExportTimeoutSeconds","MaxConcurrentExports"]) {
                return json!({"msg": format!("{}json: unknown field \"{}\"", prefix, k), "ret": 1});
            }
        }
        if let Some(m) = obj.get("Archive") {
            if let Some(k) = check_keys(m, &["Enabled","CompressAfterDays","DefaultRetentionDays","ExternalEnabled","ExternalBackend","ExternalEndpoint","KeepLocalAfterUploadDays","DeleteLocalAfterUpload","UploadRetryMax"]) {
                return json!({"msg": format!("{}json: unknown field \"{}\"", prefix, k), "ret": 1});
            }
        }
        if let Some(m) = obj.get("Remote") {
            if let Some(k) = check_keys(m, &["Enabled","Type","Endpoint","QueryEnabled"]) {
                return json!({"msg": format!("{}json: unknown field \"{}\"", prefix, k), "ret": 1});
            }
        }
        if let Some(m) = obj.get("Local").and_then(|l| l.get("Locations")).and_then(|l| l.as_array()) {
            for loc in m {
                if let Some(k) = check_keys(loc, &["SealedSegmentCompression","Enabled","Key","Name","Root","MaxFileSizeMB","MaxRecordsPerFile","MaxOpenWriters","WriterBufferSizeKB","MaxQueueRecords","MaxQueueBytesMB","MaxQueueRecordsPerStream","MaxQueueBytesPerStreamMB","DropPolicy","FlushIntervalSeconds","FlushBytesKB","IdleCloseAfterSeconds","DefaultRetentionDays","MaxTotalSizeMB","CleanupTargetSizeMB","MinFreeSpaceMB","QueryEnabled","ExactTotalEnabled","ExactTotalMaxFiles"]) {
                    return json!({"msg": format!("{}json: unknown field \"{}\"", prefix, k), "ret": 1});
                }
            }
        }
        let mut cfg: LogsCenterConfig = match serde_json::from_value(raw) {
            Ok(c) => c,
            Err(e) => return json!({"msg": format!("{}{}", prefix, e), "ret": 1}),
        };
        if cfg.local.enabled && cfg.local.locations.is_empty() {
            return json!({"msg": format!("{}Local.Locations must not be empty when local logging is enabled", prefix), "ret": 1});
        }
        for loc in &cfg.local.locations {
            let comp = loc.sealed_segment_compression.clone().unwrap_or_default();
            if !valid_compression(&comp) {
                return json!({"msg": format!("{}invalid sealed segment compression", prefix), "ret": 1});
            }
        }
        let mut g = self.inner.lock();
        let seen_keys = ["abc"];
        let _ = seen_keys;
        let mut seen_keys: HashSet<String> = HashSet::new();
        let mut seen_names: HashMap<String, String> = HashMap::new();
        let mut seen_roots: Vec<(String, String)> = Vec::new();
        for loc in cfg.local.locations.iter_mut() {
            loc.key = loc.key.trim().to_string();
            loc.name = loc.name.trim().to_string();
            loc.root = loc.root.trim().to_string();
            if loc.key.is_empty() {
                return json!({"msg": "保存位置 Key 不能为空", "ret": 2});
            }
            if !seen_keys.insert(loc.key.clone()) {
                return json!({"msg": format!("保存位置 Key {} 重复", loc.key), "ret": 2});
            }
            if loc.name.is_empty() {
                return json!({"msg": "保存位置名称不能为空", "ret": 2});
            }
            let lname = loc.name.to_lowercase();
            if let Some(prev) = seen_names.get(&lname) {
                return json!({"msg": format!("保存位置名称 {} 与 {} 重复", loc.name, prev), "ret": 2});
            }
            seen_names.insert(lname, loc.key.clone());
            if loc.root.is_empty() {
                return json!({"msg": format!("保存位置 {} 的目录不能为空", loc.key), "ret": 2});
            }
            normalize_location(loc);
            let resolved = resolve_location_root(&self.data_dir, &loc.root);
            if resolved == "/" {
                return json!({"msg": "日志保存目录 / 不能是文件系统根目录", "ret": 2});
            }
            if loc.max_total_size_mb < 16 {
                return json!({"msg": format!("location {} MaxTotalSizeMB 必须大于或等于 16", loc.key), "ret": 2});
            }
            if loc.max_total_size_mb < loc.max_file_size_mb {
                return json!({"msg": format!("location {} MaxTotalSizeMB 必须大于或等于 MaxFileSizeMB", loc.key), "ret": 2});
            }
            if loc.max_queue_records_per_stream < 1 || loc.max_queue_records_per_stream > loc.max_queue_records {
                return json!({"msg": format!("location {} MaxQueueRecordsPerStream 必须在 1 到 MaxQueueRecords 之间", loc.key), "ret": 5});
            }
            if loc.max_queue_bytes_per_stream_mb < 1 || loc.max_queue_bytes_per_stream_mb > loc.max_queue_bytes_mb {
                return json!({"msg": format!("location {} MaxQueueBytesPerStreamMB 必须在 1 到 MaxQueueBytesMB 之间", loc.key), "ret": 5});
            }
            for (rp, rk) in &seen_roots {
                if *rp == resolved {
                    return json!({"msg": format!("保存目录 {} 已被 {} 使用", loc.root, rk), "ret": 4});
                }
                let sep = "/";
                if resolved.starts_with(&format!("{}{}", rp, sep)) || rp.starts_with(&format!("{}{}", resolved, sep)) {
                    return json!({"msg": format!("保存目录不能与 {} 相互嵌套", rk), "ret": 4});
                }
            }
            seen_roots.push((resolved, loc.key.clone()));
        }
        let def_key = cfg.local.default_location.trim().to_string();
        if def_key.is_empty() {
            return json!({"msg": "默认保存位置不能为空", "ret": 2});
        }
        if !cfg.local.locations.iter().any(|l| l.key == def_key) {
            return json!({"msg": format!("默认保存位置 {} 不存在", def_key), "ret": 2});
        }
        ensure_config_defaults(&mut cfg);
        g.config = cfg;
        let locs = g.config.local.locations.clone();
        for loc in &locs {
            if loc.enabled {
                let root = resolve_location_root(&self.data_dir, &loc.root);
                if ensure_dir_secure(&root).is_ok() && !Path::new(&root).join("catalog.json").exists() {
                    let mut cat = Catalog::new(&loc.key);
                    let _ = write_catalog(&root, &mut cat);
                }
            }
        }
        rebuild_streams(&mut g);
        self.persist(&g);
        json!({"ret": 0})
    }

    pub fn locations_get(&self) -> Value {
        let g = self.inner.lock();
        let cfg = &g.config;
        let list = cfg.local.locations.clone();
        let default_key = cfg.local.default_location.clone();
        let default_loc = cfg.local.locations.iter().find(|l| l.key == default_key).cloned();
        let base_path = self.data_dir.to_string_lossy().to_string();
        let (resolved, is_relative) = match &default_loc {
            Some(l) => {
                let r = l.root.trim();
                let rel = !Path::new(r).is_absolute();
                (resolve_location_root(&self.data_dir, r), rel)
            }
            None => (String::new(), true),
        };
        json!({
            "defaultLocation": default_key,
            "list": list,
            "pathContext": {"basePath": base_path, "browsePath": base_path, "resolvedPath": resolved, "isRelative": is_relative},
            "ret": 0,
            "sealedCompressionSupported": true,
        })
    }

    fn validate_compression_opt(v: &Option<String>) -> bool {
        valid_compression(v.as_deref().unwrap_or(""))
    }

    fn validate_location_inner(&self, g: &Inner, loc: &mut LocationConfig, self_key: &str, create: bool, for_config: bool) -> Result<(), (i64, String)> {
        if !Self::validate_compression_opt(&loc.sealed_segment_compression) {
            return Err((2, "日志配置请求结构无效，请直接提交完整配置对象，不要外包 config：invalid sealed segment compression".into()));
        }
        loc.name = loc.name.trim().to_string();
        loc.root = loc.root.trim().to_string();
        loc.key = loc.key.trim().to_string();
        if loc.name.is_empty() {
            return Err((2, "保存位置名称不能为空".into()));
        }
        if loc.key.is_empty() {
            if create || self_key.is_empty() { loc.key = random_location_key(); } else { loc.key = self_key.to_string(); }
        }
        if !self_key.is_empty() { loc.key = self_key.to_string(); }
        if !valid_location_key(&loc.key) {
            return Err((2, "保存位置 Key 仅支持字母、数字、下划线、点和短横线".into()));
        }
        if loc.root.is_empty() {
            return Err((2, format!("保存位置 {} 的目录不能为空", loc.key)));
        }
        normalize_location(loc);
        let resolved = resolve_location_root(&self.data_dir, &loc.root);
        if resolved == "/" {
            if for_config { return Err((2, "日志保存目录 / 不能是文件系统根目录".into())); }
            return Err((4, "日志保存目录 / 不能是文件系统根目录".into()));
        }
        if loc.max_total_size_mb < 16 || loc.max_total_size_mb < loc.max_file_size_mb {
            if for_config {
                if loc.max_total_size_mb < 16 {
                    return Err((2, format!("location {} MaxTotalSizeMB 必须大于或等于 16", loc.key)));
                }
                return Err((2, format!("location {} MaxTotalSizeMB 必须大于或等于 MaxFileSizeMB", loc.key)));
            }
            return Err((2, "保存位置总容量至少为 16 MB，且不能小于单文件大小".into()));
        }
        if loc.max_queue_records_per_stream < 1 || loc.max_queue_records_per_stream > loc.max_queue_records {
            return Err((5, format!("location {} MaxQueueRecordsPerStream 必须在 1 到 MaxQueueRecords 之间", loc.key)));
        }
        if loc.max_queue_bytes_per_stream_mb < 1 || loc.max_queue_bytes_per_stream_mb > loc.max_queue_bytes_mb {
            return Err((5, format!("location {} MaxQueueBytesPerStreamMB 必须在 1 到 MaxQueueBytesMB 之间", loc.key)));
        }
        if create && self.location_by_key(g, &loc.key).is_some() {
            return Err((3, format!("保存位置 Key {} 已存在", loc.key)));
        }
        for existing in &g.config.local.locations {
            if existing.key == self_key || existing.key == loc.key { continue; }
            if existing.name.trim().eq_ignore_ascii_case(&loc.name) {
                return Err((4, format!("保存位置名称 {} 已存在", loc.name)));
            }
        }
        for existing in &g.config.local.locations {
            if existing.key == self_key || existing.key == loc.key { continue; }
            let other = resolve_location_root(&self.data_dir, &existing.root);
            if other.is_empty() { continue; }
            if other == resolved {
                return Err((4, format!("保存目录已被 {} 使用", existing.key)));
            }
            if resolved.starts_with(&format!("{}/", other)) || other.starts_with(&format!("{}/", resolved)) {
                return Err((4, format!("保存目录不能与 {} 相互嵌套", existing.key)));
            }
        }
        Ok(())
    }

    fn ensure_location_dir(&self, loc: &LocationConfig) -> Result<(), String> {
        if !loc.enabled { return Ok(()); }
        let root = resolve_location_root(&self.data_dir, &loc.root);
        ensure_dir_secure(&root)?;
        if !Path::new(&root).join("catalog.json").exists() {
            let mut cat = Catalog::new(&loc.key);
            write_catalog(&root, &mut cat)?;
        }
        Ok(())
    }

    fn parse_location_body(&self, body: &[u8]) -> Result<LocationConfig, Value> {
        let trimmed = String::from_utf8_lossy(body).trim().to_string();
        if trimmed.is_empty() || trimmed == "{}" || trimmed == "null" {
            return Ok(LocationConfig::default());
        }
        match serde_json::from_str::<LocationConfig>(&trimmed) {
            Ok(l) => Ok(l),
            Err(e) => Err(json!({"msg": format!("日志配置请求结构无效，请直接提交完整配置对象，不要外包 config：{}", e), "ret": 2})),
        }
    }

    pub fn location_create(&self, body: &[u8]) -> Value {
        let mut loc = match self.parse_location_body(body) { Ok(l) => l, Err(v) => return v };
        let mut g = self.inner.lock();
        if let Err((mut ret, msg)) = self.validate_location_inner(&g, &mut loc, "", true, false) {
            if ret == 4 && msg.starts_with("保存位置名称") { ret = 6; }
            return json!({"msg": msg, "ret": ret});
        }
        if loc.enabled {
            if self.ensure_location_dir(&loc).is_err() {
                return json!({"msg": "保存目录不可写", "ret": 4});
            }
        }
        g.config.local.locations.push(loc.clone());
        self.persist(&g);
        json!({"key": loc.key, "ret": 0})
    }

    pub fn location_validate(&self, body: &[u8]) -> Value {
        let mut loc = match self.parse_location_body(body) { Ok(l) => l, Err(v) => return v };
        let g = self.inner.lock();
        loc.name = loc.name.trim().to_string();
        loc.root = loc.root.trim().to_string();
        loc.key = loc.key.trim().to_string();
        if loc.key.is_empty() { loc.key = random_location_key(); }
        if loc.name.is_empty() {
            return json!({"msg": "保存位置名称不能为空", "ret": 2});
        }
        if !Self::validate_compression_opt(&loc.sealed_segment_compression) {
            return json!({"msg": "日志配置请求结构无效，请直接提交完整配置对象，不要外包 config：invalid sealed segment compression", "ret": 2});
        }
        if loc.root.is_empty() {
            return json!({"msg": format!("保存位置 {} 的目录不能为空", loc.key), "ret": 2});
        }
        normalize_location(&mut loc);
        let resolved = resolve_location_root(&self.data_dir, &loc.root);
        if resolved == "/" {
            return json!({"exists": false, "msg": "日志保存目录 / 不能是文件系统根目录", "nestedWithLocationKey": "", "normalizedRoot": "", "ret": 3, "sameAsLocationKey": "", "warnings": Value::Null, "writable": false});
        }
        if loc.max_total_size_mb < 16 || loc.max_total_size_mb < loc.max_file_size_mb {
            return json!({"msg": "保存位置总容量至少为 16 MB，且不能小于单文件大小", "ret": 2});
        }
        if loc.max_queue_records_per_stream < 1 || loc.max_queue_records_per_stream > loc.max_queue_records {
            return json!({"msg": format!("location {} MaxQueueRecordsPerStream 必须在 1 到 MaxQueueRecords 之间", loc.key), "ret": 5});
        }
        if loc.max_queue_bytes_per_stream_mb < 1 || loc.max_queue_bytes_per_stream_mb > loc.max_queue_bytes_mb {
            return json!({"msg": format!("location {} MaxQueueBytesPerStreamMB 必须在 1 到 MaxQueueBytesMB 之间", loc.key), "ret": 5});
        }
        for existing in &g.config.local.locations {
            if existing.key == loc.key { continue; }
            if existing.name.trim().eq_ignore_ascii_case(&loc.name) {
                return json!({"msg": format!("保存位置名称 {} 已存在", loc.name), "ret": 4});
            }
        }
        let mut same_key = String::new();
        let mut nested_key = String::new();
        for existing in &g.config.local.locations {
            if existing.key == loc.key { continue; }
            let other = resolve_location_root(&self.data_dir, &existing.root);
            if other == resolved { same_key = existing.key.clone(); break; }
            if resolved.starts_with(&format!("{}/", other)) || other.starts_with(&format!("{}/", resolved)) {
                nested_key = existing.key.clone();
            }
        }
        let mut exists = false;
        let mut writable = false;
        let mut warnings: Vec<String> = Vec::new();
        match fs::metadata(&resolved) {
            Ok(st) => {
                exists = true;
                if st.is_dir() {
                    use std::os::unix::fs::PermissionsExt;
                    writable = st.permissions().mode() & 0o222 != 0;
                    if !writable { warnings.push("目录不可写".into()); }
                } else {
                    warnings.push("路径不是文件夹".into());
                }
            }
            Err(_) => warnings.push("路径尚不存在".into()),
        }
        let wv = if warnings.is_empty() { Value::Null } else { json!(warnings) };
        if !same_key.is_empty() {
            return json!({"exists": exists, "msg": format!("保存目录已被 {} 使用", same_key), "nestedWithLocationKey": "", "normalizedRoot": resolved, "ret": 3, "sameAsLocationKey": same_key, "warnings": wv, "writable": writable});
        }
        if !nested_key.is_empty() {
            return json!({"exists": exists, "msg": format!("保存目录不能与 {} 相互嵌套", nested_key), "nestedWithLocationKey": nested_key, "normalizedRoot": resolved, "ret": 3, "sameAsLocationKey": "", "warnings": wv, "writable": writable});
        }
        json!({"exists": exists, "normalizedRoot": resolved, "ret": 0, "sameAsLocationKey": "", "nestedWithLocationKey": "", "warnings": wv, "writable": writable})
    }

    pub fn location_update(&self, key: &str, body: &[u8]) -> Value {
        let raw_value: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let obj = raw_value.as_object();
        let has_enabled = obj.map(|o| o.contains_key("Enabled")).unwrap_or(false);
        let mut loc = match self.parse_location_body(body) { Ok(l) => l, Err(v) => return v };
        let mut g = self.inner.lock();
        let Some((idx, existing)) = self.location_by_key(&g, key) else {
            if loc.name.trim().is_empty() { return json!({"msg": "保存位置名称不能为空", "ret": 2}); }
            if loc.root.trim().is_empty() { return json!({"msg": format!("保存位置 {} 的目录不能为空", key), "ret": 2}); }
            return json!({"msg": "保存位置不存在", "ret": 3});
        };
        let is_clone = loc.name.trim().is_empty() && loc.root.trim().is_empty() && loc.max_total_size_mb == 0 && !has_enabled;
        if is_clone {
            loc = existing.clone();
        } else {
            if loc.key.trim().is_empty() { loc.key = key.to_string(); }
            if !has_enabled { loc.enabled = existing.enabled; }
            if loc.sealed_segment_compression.as_deref().unwrap_or("").is_empty() {
                loc.sealed_segment_compression = existing.sealed_segment_compression.clone();
            }
            if loc.name.trim().is_empty() { loc.name = existing.name.clone(); }
        }
        let old_root = resolve_location_root(&self.data_dir, &existing.root);
        let old_enabled = existing.enabled;
        if let Err((mut ret, msg)) = self.validate_location_inner(&g, &mut loc, key, false, false) {
            if ret == 4 && msg.starts_with("保存位置名称") { ret = 6; }
            return json!({"msg": msg, "ret": ret});
        }
        if loc.enabled {
            if self.ensure_location_dir(&loc).is_err() {
                return json!({"msg": "保存目录不可写", "ret": 4});
            }
        }
        let new_root = resolve_location_root(&self.data_dir, &loc.root);
        if loc.enabled && old_enabled && !old_root.is_empty() && !new_root.is_empty() && old_root != new_root && Path::new(&old_root).is_dir() {
            migrate_directory(&old_root, &new_root);
        }
        g.config.local.locations[idx] = loc;
        self.persist(&g);
        json!({"ret": 0})
    }

    pub fn location_delete(&self, key: &str) -> Value {
        let mut g = self.inner.lock();
        let Some((idx, _)) = self.location_by_key(&g, key) else {
            return json!({"msg": "保存位置不存在", "ret": 3});
        };
        if g.config.local.default_location == key {
            return json!({"msg": "不能删除默认保存位置", "ret": 2});
        }
        for s in g.streams.values() {
            if s.location_key == key || s.history_location_keys.iter().any(|h| h == key) {
                return json!({"msg": format!("保存位置正在被日志流 {} 使用", s.stream), "ret": 4});
            }
        }
        g.config.local.locations.remove(idx);
        g.cleanup_stats.remove(key);
        self.persist(&g);
        json!({"ret": 0})
    }

    pub fn streams_list(&self, params: &HashMap<String, String>) -> Value {
        let module = params.get("module").map(|s| s.trim()).unwrap_or("").to_string();
        let status_filter = params.get("status").map(|s| s.trim()).unwrap_or("").to_string();
        let location_filter = params.get("locationKey").map(|s| s.trim()).unwrap_or("").to_string();
        let keyword = params.get("keyword").map(|s| s.trim().to_lowercase()).unwrap_or_default();
        let page = params.get("page").and_then(|v| v.parse::<i64>().ok()).filter(|v| *v > 1).unwrap_or(1);
        let page_size_raw = params.get("pageSize").and_then(|v| v.parse::<i64>().ok()).filter(|v| *v > 0).unwrap_or(0);
        let g = self.inner.lock();
        let all = self.active_streams(&g);
        let mut filtered = Vec::new();
        for s in all {
            if !module.is_empty() && s.module != module { continue; }
            if !status_filter.is_empty() {
                if status_filter == "disabled_local" {
                    if s.local_enabled || s.status != "active" { continue; }
                } else if s.status != status_filter { continue; }
            }
            if !location_filter.is_empty() {
                let mut ok = s.location_key == location_filter;
                if !ok { ok = s.history_location_keys.iter().any(|h| *h == location_filter); }
                if !ok { continue; }
            }
            if !keyword.is_empty() {
                let mut parts: Vec<String> = vec![s.stream.clone(), s.module.clone(), s.stream_type.clone(), s.display_name.clone(), s.owner_key.clone(), s.parent_key.clone(), s.local_path_name.clone()];
                if let Some(tags) = &s.tags {
                    for (k, v) in tags {
                        parts.push(k.clone());
                        parts.push(v.as_str().unwrap_or("").to_string());
                    }
                }
                if !parts.join(" ").to_lowercase().contains(&keyword) { continue; }
            }
            filtered.push(s);
        }
        let total = filtered.len() as i64;
        let mut page_size = page_size_raw;
        if page_size <= 0 {
            page_size = if total < 20 { if total > 0 { total } else { 1 } } else { 20 };
        }
        let start = ((page - 1) * page_size).min(total) as usize;
        let end = (start as i64 + page_size).min(total) as usize;
        let items = &filtered[start..end];
        json!({"hasMore": (end as i64) < total, "items": items, "page": page, "pageSize": page_size, "ret": 0, "total": total})
    }

    pub fn stream_get(&self, stream: &str) -> Value {
        let g = self.inner.lock();
        match g.streams.get(stream.trim()) {
            Some(s) => json!({"ret": 0, "stream": s}),
            None => json!({"msg": "日志流不存在", "ret": 1}),
        }
    }

    pub fn stream_settings(&self, body: &[u8]) -> Value {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Expected {
            #[serde(rename="localEnabled")] local_enabled: bool,
            #[serde(rename="locationKey")] location_key: String,
            #[serde(rename="memoryMaxEntries")] memory_max_entries: i64,
            #[serde(rename="retentionDays")] retention_days: i64,
            #[serde(rename="archiveEnabled")] archive_enabled: bool,
            #[serde(rename="status")] status: String,
        }
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Req {
            stream: String,
            module: String,
            #[serde(rename="type")] stream_type: String,
            #[serde(rename="displayName")] display_name: String,
            #[serde(rename="ownerKey")] owner_key: String,
            #[serde(rename="parentKey")] parent_key: String,
            #[serde(rename="localPathName")] local_path_name: String,
            #[serde(rename="localEnabled")] local_enabled: bool,
            #[serde(rename="locationKey")] location_key: String,
            #[serde(rename="historyLocationKeys")] history_location_keys: Vec<String>,
            #[serde(rename="memoryMaxEntries")] memory_max_entries: i64,
            #[serde(rename="retentionDays")] retention_days: i64,
            #[serde(rename="archiveEnabled")] archive_enabled: bool,
            status: String,
            tags: Option<BTreeMap<String, String>>,
            #[serde(rename="expectedSettings")] expected_settings: Option<Expected>,
        }
        let req: Req = if body.iter().all(|b| b.is_ascii_whitespace()) {
            Req::default()
        } else {
            match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(_) => return json!({"msg": "无效的请求参数", "ret": 1}),
            }
        };
        let stream = req.stream.trim().to_string();
        if stream.is_empty() && req.module.is_empty() && req.display_name.is_empty() && req.location_key.is_empty() && !req.local_enabled && req.memory_max_entries == 0 && req.expected_settings.is_none() {
            return json!({"ret": 0});
        }
        let mut g = self.inner.lock();
        if stream.is_empty() {
            return json!({"msg": "日志流不能为空", "ret": 2});
        }
        if req.archive_enabled {
            return json!({"msg": "日志流归档是预留功能，将在后续版本支持", "ret": 2});
        }
        let cur = g.streams.get(&stream).cloned().unwrap_or_else(|| StreamConfig {
            stream: stream.clone(), memory_max_entries: 256, status: "active".into(), ..Default::default()
        });
        if let Some(exp) = &req.expected_settings {
            if exp.local_enabled != cur.local_enabled
                || exp.location_key.trim() != cur.location_key.trim()
                || exp.memory_max_entries != cur.memory_max_entries
                || exp.retention_days != cur.retention_days
                || exp.archive_enabled != cur.archive_enabled
                || (!exp.status.is_empty() && exp.status != cur.status)
            {
                return json!({"msg": "日志设置已在其他入口修改，请重新加载当前设置后再保存。", "ret": 2});
            }
        }
        let mut new_stream = cur.clone();
        if !req.module.is_empty() { new_stream.module = req.module.clone(); }
        if !req.stream_type.is_empty() { new_stream.stream_type = req.stream_type.clone(); }
        if !req.display_name.is_empty() { new_stream.display_name = req.display_name.clone(); }
        if !req.owner_key.is_empty() { new_stream.owner_key = req.owner_key.clone(); }
        if !req.parent_key.is_empty() { new_stream.parent_key = req.parent_key.clone(); }
        if !req.local_path_name.is_empty() { new_stream.local_path_name = req.local_path_name.clone(); }
        if let Some(tags) = &req.tags {
            let mut m = Map::new();
            for (k, v) in tags { m.insert(k.clone(), json!(v)); }
            new_stream.tags = Some(m);
        }
        if !req.status.is_empty() { new_stream.status = req.status.clone(); }
        if new_stream.status.is_empty() { new_stream.status = "active".into(); }
        let mut loc_key = req.location_key.trim().to_string();
        if req.local_enabled {
            if loc_key.is_empty() { loc_key = g.config.local.default_location.clone(); }
            if self.location_by_key(&g, &loc_key).is_none() {
                return json!({"msg": format!("未知日志保存位置 {}", loc_key), "ret": 2});
            }
            new_stream.local_enabled = true;
            new_stream.location_key = loc_key.clone();
            if req.memory_max_entries <= 0 { new_stream.memory_max_entries = 256; }
            else if req.memory_max_entries > 256 { new_stream.memory_max_entries = 256; }
            else { new_stream.memory_max_entries = req.memory_max_entries; }
            new_stream.retention_days = req.retention_days;
            if !loc_key.is_empty() && !cur.location_key.trim().is_empty() && cur.location_key.trim() != loc_key && !new_stream.history_location_keys.contains(&cur.location_key) {
                new_stream.history_location_keys.push(cur.location_key.clone());
            }
        } else {
            new_stream.local_enabled = false;
            new_stream.location_key = loc_key;
            if !cur.location_key.trim().is_empty() && !new_stream.history_location_keys.contains(&cur.location_key) {
                new_stream.history_location_keys.push(cur.location_key.clone());
            }
            if req.memory_max_entries <= 0 { new_stream.memory_max_entries = 256; }
            else { new_stream.memory_max_entries = req.memory_max_entries; }
            new_stream.retention_days = req.retention_days;
        }
        new_stream.archive_enabled = false;
        g.streams.insert(stream.clone(), new_stream.clone());
        g.stream_configs.insert(stream.clone(), new_stream.clone());
        self.trim_memory(&mut g, &stream, new_stream.memory_max_entries);
        self.persist(&g);
        json!({"ret": 0})
    }

    pub fn stream_delete(&self, body: &[u8]) -> Value {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Req { stream: String, confirm: bool }
        let req: Req = serde_json::from_slice(body).unwrap_or_default();
        if !req.confirm { return json!({"msg": "请先确认操作", "ret": 2}); }
        let msg = "只能彻底删除所属实例已删除的日志来源，请刷新来源列表后重试。";
        let stream = req.stream.trim().to_string();
        let mut g = self.inner.lock();
        let Some(s) = g.streams.get(&stream).cloned() else { return json!({"msg": msg, "ret": 3}); };
        if s.status != "orphan" { return json!({"msg": msg, "ret": 3}); }
        g.streams.remove(&stream);
        g.stream_configs.remove(&stream);
        g.mem.remove(&stream);
        self.delete_stream_catalog_entries(&g, &s);
        self.persist(&g);
        json!({"msg": msg, "ret": 3})
    }

    pub fn stream_local_files_delete(&self, body: &[u8]) -> Value {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Req { stream: String, confirm: bool }
        let req: Req = serde_json::from_slice(body).unwrap_or_default();
        if !req.confirm { return json!({"msg": "请先确认操作", "ret": 2}); }
        let stream = req.stream.trim().to_string();
        let g = self.inner.lock();
        let Some(s) = g.streams.get(&stream).cloned() else { return json!({"ret": 0}); };
        self.delete_stream_catalog_entries(&g, &s);
        for loc in &g.config.local.locations {
            let root = resolve_location_root(&self.data_dir, &loc.root);
            if root.is_empty() { continue; }
            if let Some(mut cat) = read_catalog(&root) {
                let mut changed = false;
                let prefix = format!("{}/", stream_rel_dir(&s));
                let keys: Vec<String> = cat.streams.keys().cloned().collect();
                for k in keys {
                    let ent = cat.streams.get(&k).cloned();
                    if k == stream || ent.as_ref().map(|e| e.manifest_path.starts_with(&prefix) || e.active_file_path.starts_with(&prefix)).unwrap_or(false) {
                        cat.streams.remove(&k);
                        changed = true;
                    }
                }
                if changed { let _ = write_catalog(&root, &mut cat); }
            }
        }
        json!({"ret": 0})
    }

    pub fn local_path_files_delete(&self, body: &[u8]) -> Value {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Req { #[serde(rename="localPath")] local_path: String, confirm: bool }
        let req: Req = serde_json::from_slice(body).unwrap_or_default();
        if !req.confirm { return json!({"msg": "请先确认操作", "ret": 2}); }
        let raw = req.local_path.trim().to_string();
        if raw.is_empty() { return json!({"msg": "localPath 不能为空", "ret": 3}); }
        if raw.contains("..") { return json!({"msg": "localPath 无效", "ret": 3}); }
        let had_leading = raw.starts_with('/');
        let cleaned = raw.trim_start_matches('/').trim_end_matches('/');
        let parts: Vec<&str> = cleaned.split('/').collect();
        if parts.len() < 2 || parts[0] != "webservice" || parts[1].is_empty() {
            if !had_leading && parts.len() >= 2 && parts[0] != "webservice" {
                return json!({"msg": "此接口只能删除 webservice 本地日志路径", "ret": 3});
            }
            return json!({"msg": "webservice localPath 必须是 webservice/<规则文件夹>", "ret": 3});
        }
        let prefix = format!("{}/{}", parts[0], parts[1]);
        let g = self.inner.lock();
        for loc in &g.config.local.locations {
            let root = resolve_location_root(&self.data_dir, &loc.root);
            if root.is_empty() { continue; }
            let _ = fs::remove_dir_all(Path::new(&root).join(&prefix));
            if let Some(mut cat) = read_catalog(&root) {
                let mut changed = false;
                for (k, s) in &g.streams {
                    if s.module == "webservice" && s.local_path_name.starts_with(&prefix) && cat.streams.remove(k).is_some() {
                        changed = true;
                    }
                }
                if changed { let _ = write_catalog(&root, &mut cat); }
            }
        }
        json!({"ret": 0})
    }
}

#[derive(Clone, Debug, Default)]
struct QueryFilter {
    stream: String,
    location_key: String,
    keyword: String,
    level: String,
    before_seq: u64,
    start_ts: i64,
    end_ts: i64,
    limit: i64,
    raw_limit: i64,
}
impl QueryFilter {
    fn has_content_filters(&self) -> bool {
        !self.keyword.trim().is_empty() || !self.level.is_empty() || self.start_ts > 0 || self.end_ts > 0
    }
}

fn parse_query_filter(params: &HashMap<String, String>) -> QueryFilter {
    let g = |k: &str| params.get(k).map(|s| s.as_str()).unwrap_or("");
    let mut f = QueryFilter::default();
    f.stream = g("stream").trim().to_string();
    f.location_key = g("locationKey").trim().to_string();
    f.keyword = g("keyword").to_string();
    f.level = g("level").trim().to_lowercase();
    if let Ok(v) = g("beforeSeq").trim().parse::<u64>() { f.before_seq = v; }
    if let Ok(v) = g("startTs").trim().parse::<i64>() { if v > 0 { f.start_ts = v; } }
    if let Ok(v) = g("endTs").trim().parse::<i64>() { if v > 0 { f.end_ts = v; } }
    if let Ok(v) = g("limit").trim().parse::<i64>() { f.raw_limit = v; f.limit = v; }
    f
}

fn record_matches_filter(rec: &Record, f: &QueryFilter) -> bool {
    if !f.stream.is_empty() && rec.stream != f.stream { return false; }
    if f.before_seq > 0 && rec.seq >= f.before_seq { return false; }
    if f.start_ts > 0 && rec.ts < f.start_ts { return false; }
    if f.end_ts > 0 && rec.ts > f.end_ts { return false; }
    if !f.level.is_empty() && rec.level.to_lowercase() != f.level { return false; }
    let kw = f.keyword.trim().to_lowercase();
    if !kw.is_empty() {
        let mut hay = rec.msg.to_lowercase();
        if let Some(fields) = &rec.fields {
            if let Ok(b) = serde_json::to_string(fields) {
                hay.push(' ');
                hay.push_str(&b.to_lowercase());
            }
        }
        if !hay.contains(&kw) { return false; }
    }
    true
}

fn sort_newest_first(mut pairs: Vec<(Record, String)>) -> Vec<(Record, String)> {
    pairs.sort_by(|a, b| {
        if a.0.seq != b.0.seq { b.0.seq.cmp(&a.0.seq) } else { b.0.ts.cmp(&a.0.ts) }
    });
    pairs
}

fn empty_query_response(ret: i64, msg: &str, total_exact: bool) -> Value {
    json!({
        "hasMore": false, "logs": [], "msg": msg, "nextBeforeSeq": "0", "partial": false,
        "ret": ret, "scannedFiles": 0, "total": 0, "totalExact": total_exact,
    })
}

impl LogsCenterManager {
    fn build_location_inventory(&self, g: &Inner, loc: &LocationConfig) -> BTreeMap<String, Inventory> {
        let mut out = BTreeMap::new();
        let root = resolve_location_root(&self.data_dir, &loc.root);
        if root.is_empty() || !Path::new(&root).is_dir() { return out; }
        let cat = read_catalog(&root);
        let mut candidates: BTreeMap<String, StreamConfig> = BTreeMap::new();
        if let Some(cat) = &cat {
            for name in cat.streams.keys() {
                let s = self.find_stream(g, name).cloned().unwrap_or_else(|| StreamConfig {
                    stream: name.clone(), status: "active".into(), memory_max_entries: 256, ..Default::default()
                });
                candidates.insert(name.clone(), s);
            }
        }
        for s in g.streams.values() {
            if s.location_key == loc.key || s.history_location_keys.iter().any(|h| *h == loc.key) {
                candidates.insert(s.stream.clone(), s.clone());
            }
        }
        // Discover manifest.json files not present in catalog.
        for f in walk_files(&root) {
            if f.path.ends_with("/manifest.json") || f.rel == "manifest.json" {
                let dir = Path::new(&f.path).parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from(&root));
                let rel = dir.strip_prefix(Path::new(&root)).map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_default();
                let man = load_manifest(&dir.to_string_lossy(), "");
                if man.stream.is_empty() { continue; }
                if !candidates.contains_key(&man.stream) {
                    let s = self.find_stream(g, &man.stream).cloned().unwrap_or_else(|| {
                        let module = rel.split('/').next().unwrap_or("").to_string();
                        StreamConfig { stream: man.stream.clone(), module, status: "active".into(), memory_max_entries: 256, ..Default::default() }
                    });
                    candidates.insert(man.stream.clone(), s);
                }
            }
        }
        for (name, s) in candidates {
            let mut rel_dir = stream_rel_dir(&s);
            if rel_dir.is_empty() { continue; }
            let mut dir = Path::new(&root).join(&rel_dir).to_string_lossy().to_string();
            if !Path::new(&dir).is_dir() {
                if let Some(cat) = &cat {
                    if let Some(ent) = cat.streams.get(&name) {
                        if !ent.manifest_path.is_empty() {
                            let trimmed = ent.manifest_path.trim_end_matches("/manifest.json");
                            let alt = Path::new(&root).join(trimmed);
                            if alt.is_dir() {
                                rel_dir = trimmed.trim_matches('/').to_string();
                                dir = alt.to_string_lossy().to_string();
                            } else { continue; }
                        } else { continue; }
                    } else { continue; }
                } else { continue; }
            }
            let man = load_manifest(&dir, &name);
            let mut inv = inventory_from_manifest(&name, &s, loc, &root, &rel_dir, &dir, &man);
            let known: HashSet<String> = inv.files.iter().map(|f| f.name.clone()).collect();
            let mut extra: Vec<DiskFile> = Vec::new();
            if let Ok(rd) = fs::read_dir(&dir) {
                for ent in rd.flatten() {
                    let namef = ent.file_name().to_string_lossy().to_string();
                    if namef == "manifest.json" || namef == "manifest.json.bak" || namef == "current.ndjson" || known.contains(&namef) { continue; }
                    if namef.ends_with(".ndjson") || namef.ends_with(".ndjson.zst") {
                        let p = ent.path();
                        if let Ok(st) = fs::metadata(&p) {
                            if st.is_file() {
                                let compressed = namef.ends_with(".zst");
                                let recs = read_records_file(&p.to_string_lossy(), compressed).unwrap_or_default();
                                let (start, end, last) = if let (Some(first), Some(last)) = (recs.first(), recs.last()) {
                                    (first.ts, last.ts, last.seq)
                                } else { (0, 0, 0) };
                                extra.push(DiskFile {
                                    path: p.to_string_lossy().to_string(), name: namef, size: st.len() as i64,
                                    start_ts: start, end_ts: end, records: recs.len() as i64, last_seq: last,
                                    current: false, compressed, raw_size: 0, content_digest: String::new(),
                                });
                                inv.data_bytes += st.len() as i64;
                                let mtime = st.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis() as i64).unwrap_or(0);
                                inv.updated_at = inv.updated_at.max(mtime);
                                if start > 0 {
                                    inv.min_ts = min_non_zero(inv.min_ts, start);
                                    inv.max_ts = inv.max_ts.max(end);
                                }
                            }
                        }
                    }
                }
            }
            inv.files.extend(extra);
            inv.files.sort_by(|a, b| {
                if a.start_ts == b.start_ts { a.name.cmp(&b.name) } else { a.start_ts.cmp(&b.start_ts) }
            });
            out.insert(name, inv);
        }
        out
    }

    fn build_storage_inventory(&self, g: &Inner) -> BTreeMap<String, BTreeMap<String, Inventory>> {
        let mut out = BTreeMap::new();
        for loc in &g.config.local.locations {
            out.insert(loc.key.clone(), self.build_location_inventory(g, loc));
        }
        out
    }

    fn location_health(&self, g: &Inner, loc: &LocationConfig) -> (String, bool, bool, i64, i64) {
        let root = resolve_location_root(&self.data_dir, &loc.root);
        let mut path_exists = false;
        let mut used = 0i64;
        if let Ok(st) = fs::metadata(&root) {
            if st.is_dir() {
                path_exists = true;
                used = location_used_bytes(&root);
            }
        }
        let max_total = loc.max_total_size_mb * 1024 * 1024;
        let cleanup_target = loc.cleanup_target_size_mb * 1024 * 1024;
        let trigger = cleanup_target + (max_total - cleanup_target) / 2;
        let _ = g;
        if !loc.enabled { return ("paused".into(), true, path_exists, used, trigger); }
        if !path_exists { return ("error".into(), true, false, used, trigger); }
        if trigger > 0 && used >= trigger { return ("capacity_exceeded".into(), true, true, used, trigger); }
        ("ok".into(), false, true, used, trigger)
    }

    pub fn stats(&self) -> Value {
        let g = self.inner.lock();
        let cfg = &g.config;
        let active = self.active_streams(&g);
        let local_enabled = active.iter().filter(|s| s.local_enabled).count() as i64;
        let mut orphan = 0i64;
        let mut disabled = 0i64;
        for s in g.streams.values() {
            if s.status == "orphan" { orphan += 1; }
            if s.status == "disabled" || s.status == "disabled_local" { disabled += 1; }
        }
        let mem_records: i64 = g.mem.values().map(|b| b.len() as i64).sum();
        let inventory = self.build_storage_inventory(&g);
        let mut associations = Map::new();
        let mut loc_stats = Vec::new();
        let mut total_used = 0i64;
        let mut total_files = 0i64;
        for loc in &cfg.local.locations {
            let root = resolve_location_root(&self.data_dir, &loc.root);
            let mut file_count = 0i64;
            let mut used = 0i64;
            let mut path_exists = false;
            if let Ok(st) = fs::metadata(&root) {
                if st.is_dir() {
                    path_exists = true;
                    let files = walk_files(&root);
                    file_count = files.len() as i64;
                    used = files.iter().map(|f| f.size).sum();
                }
            }
            let mut stream_set: HashSet<String> = HashSet::new();
            let mut local_count = 0i64;
            for s in &active {
                let mut rf = s.location_key == loc.key || s.history_location_keys.iter().any(|h| *h == loc.key);
                if !rf {
                    if let Some(inv) = inventory.get(&loc.key) {
                        if inv.contains_key(&s.stream) { rf = true; }
                    }
                }
                if rf {
                    stream_set.insert(s.stream.clone());
                    if s.local_enabled && s.location_key == loc.key { local_count += 1; }
                }
            }
            if !stream_set.is_empty() {
                associations.insert(loc.key.clone(), json!({"total": stream_set.len(), "localEnabled": local_count}));
            }
            let mut health = "ok";
            let mut err_msg = String::new();
            let mut write_paused = false;
            if !loc.enabled {
                health = "paused"; write_paused = true; err_msg = format!("日志保存位置 {} 已禁用", loc.key);
            } else if !path_exists {
                health = "error"; write_paused = true; err_msg = format!("日志保存位置 {} 不存在", loc.key);
            }
            let max_total = loc.max_total_size_mb * 1024 * 1024;
            let cleanup_target = loc.cleanup_target_size_mb * 1024 * 1024;
            let trigger = cleanup_target + (max_total - cleanup_target) / 2;
            if loc.enabled && path_exists && used >= trigger { write_paused = true; }
            let cs = g.cleanup_stats.get(&loc.key).cloned().unwrap_or_default();
            let mut cleanup = Map::new();
            cleanup.insert("state".into(), json!(cs.state));
            cleanup.insert("deletedFiles".into(), json!(cs.deleted_files));
            cleanup.insert("deletedBytes".into(), json!(cs.deleted_bytes));
            cleanup.insert("targetReached".into(), json!(cs.target_reached));
            if cs.last_run_at > 0 { cleanup.insert("lastRunAt".into(), json!(cs.last_run_at)); }
            if !cs.error.is_empty() { cleanup.insert("error".into(), json!(cs.error)); }
            let mut entry = Map::new();
            entry.insert("usageKnown".into(), json!(true));
            entry.insert("cleanupTriggerBytes".into(), json!(trigger));
            entry.insert("otherBytes".into(), json!(0));
            entry.insert("writePaused".into(), json!(write_paused));
            entry.insert("writeBytesPerSecond".into(), json!(0.0));
            entry.insert("estimatedRetentionSeconds".into(), json!(0));
            entry.insert("key".into(), json!(loc.key));
            entry.insert("name".into(), json!(loc.name));
            entry.insert("root".into(), json!(root));
            entry.insert("enabled".into(), json!(loc.enabled));
            entry.insert("queryEnabled".into(), json!(loc.query_enabled));
            entry.insert("health".into(), json!(health));
            entry.insert("pathExists".into(), json!(path_exists));
            entry.insert("usedBytes".into(), json!(used));
            entry.insert("minFreeBytes".into(), json!(loc.min_free_space_mb * 1024 * 1024));
            entry.insert("maxTotalBytes".into(), json!(max_total));
            entry.insert("cleanupTargetBytes".into(), json!(cleanup_target));
            entry.insert("fileCount".into(), json!(file_count));
            entry.insert("streamCount".into(), json!(stream_set.len()));
            entry.insert("queueDepth".into(), json!(0));
            entry.insert("droppedRecords".into(), json!(0));
            entry.insert("droppedBytes".into(), json!(0));
            entry.insert("cleanup".into(), Value::Object(cleanup));
            if !err_msg.is_empty() { entry.insert("error".into(), json!(err_msg)); }
            if loc.enabled && path_exists {
                let cpath = std::ffi::CString::new(root.clone()).ok();
                if let Some(cpath) = cpath {
                    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
                    if unsafe { libc::statvfs(cpath.as_ptr(), &mut st) } == 0 {
                        let bsize = st.f_bsize as i64;
                        let total = st.f_blocks as i64 * bsize;
                        let free = st.f_bfree as i64 * bsize;
                        let avail = st.f_bavail as i64 * bsize;
                        entry.insert("totalBytes".into(), json!(total));
                        entry.insert("freeBytes".into(), json!(free));
                        entry.insert("availableBytes".into(), json!(avail));
                    }
                }
            } else if !loc.enabled && path_exists {
                entry.insert("availableBytes".into(), json!(-used));
            }
            loc_stats.push(Value::Object(entry));
            total_used += used;
            total_files += file_count;
        }
        json!({
            "associations": Value::Object(associations),
            "ret": 0,
            "stats": {
                "streamsTotal": active.len(),
                "streamsLocalEnabled": local_enabled,
                "streamsOrphan": orphan,
                "streamsDisabled": disabled,
                "memoryRecords": mem_records,
                "localUsedBytes": total_used,
                "localFileCount": total_files,
                "locations": loc_stats,
            }
        })
    }

    fn owner_object(s: &StreamConfig) -> Value {
        let key = s.owner_key.clone();
        let name = if s.display_name.is_empty() { s.stream.clone() } else { s.display_name.clone() };
        let state = if s.stream == "lucky" || s.module.is_empty() || s.module == "luckyweb" || s.stream_type == "audit" || s.stream == "operation.audit" || s.module == "system" {
            "module_missing"
        } else if s.module == "ipfilter" || !s.owner_key.is_empty() {
            "unconfirmed"
        } else { "active" };
        json!({"module": s.module, "key": key, "name": name, "state": state, "canNavigate": false})
    }

    pub fn storage_get(&self, params: &HashMap<String, String>) -> Value {
        let g = self.inner.lock();
        let filter_stream = params.get("stream").map(|s| s.trim()).unwrap_or("");
        let filter_location = params.get("location").map(|s| s.trim()).unwrap_or("");
        let filter_status = params.get("status").map(|s| s.trim()).unwrap_or("");
        let filter_keyword = params.get("keyword").map(|s| s.trim().to_lowercase()).unwrap_or_default();
        let page = params.get("page").and_then(|v| v.parse::<i64>().ok()).filter(|v| *v > 1).unwrap_or(1);
        let page_size = params.get("pageSize").and_then(|v| v.parse::<i64>().ok()).filter(|v| *v > 0).unwrap_or(25);
        let inventories = self.build_storage_inventory(&g);
        let mut associations = Map::new();
        for loc in &g.config.local.locations {
            let mut stream_set: HashSet<String> = HashSet::new();
            let mut local_enabled = 0i64;
            for s in g.streams.values() {
                if s.status == "orphan" { continue; }
                let mut rf = s.location_key == loc.key || s.history_location_keys.iter().any(|h| *h == loc.key);
                if !rf {
                    if let Some(inv_map) = inventories.get(&loc.key) {
                        if inv_map.contains_key(&s.stream) { rf = true; }
                    }
                }
                if rf {
                    stream_set.insert(s.stream.clone());
                    if s.local_enabled && s.location_key == loc.key { local_enabled += 1; }
                }
            }
            if !stream_set.is_empty() {
                associations.insert(loc.key.clone(), json!({"total": stream_set.len(), "localEnabled": local_enabled}));
            }
        }
        let active = self.active_streams(&g);
        let mut items: Vec<Map<String, Value>> = Vec::new();
        let now = now_ms();
        for s in &active {
            if !filter_stream.is_empty() && s.stream != filter_stream { continue; }
            if !filter_status.is_empty() {
                if filter_status == "orphan" { continue; }
                if filter_status == "disabled_local" {
                    if s.local_enabled || s.status != "active" { continue; }
                } else if s.status != filter_status { continue; }
            }
            if !filter_keyword.is_empty() {
                let mut parts = vec![s.stream.clone(), s.module.clone(), s.stream_type.clone(), s.display_name.clone(), s.owner_key.clone(), s.parent_key.clone(), s.local_path_name.clone()];
                if let Some(tags) = &s.tags {
                    for (k, v) in tags { parts.push(k.clone()); parts.push(v.as_str().unwrap_or("").to_string()); }
                }
                if !parts.join(" ").to_lowercase().contains(&filter_keyword) { continue; }
            }
            let mut locs = Vec::new();
            let mut data_bytes = 0i64;
            let mut start_ms = 0i64;
            let mut end_ms = 0i64;
            let mut file_count = 0i64;
            for loc in &g.config.local.locations {
                let inv = inventories.get(&loc.key).and_then(|m| m.get(&s.stream));
                let is_current = s.location_key == loc.key;
                let is_history = s.history_location_keys.iter().any(|h| *h == loc.key);
                let has_inv = inv.map(|i| !i.files.is_empty() || (i.known && !i.manifest.segments.is_empty())).unwrap_or(false);
                if !has_inv && !(s.local_enabled && is_current) { continue; }
                if !filter_location.is_empty() && filter_location != loc.key { continue; }
                if !filter_location.is_empty() && !has_inv { continue; }
                let (health, write_paused, _, _, _) = self.location_health(&g, loc);
                let mut entry = Map::new();
                entry.insert("writePaused".into(), json!(write_paused));
                entry.insert("locationEnabled".into(), json!(loc.enabled));
                entry.insert("health".into(), json!(health));
                entry.insert("stream".into(), json!(s.stream));
                entry.insert("locationKey".into(), json!(loc.key));
                entry.insert("dataBytes".into(), json!(0));
                entry.insert("metadataBytes".into(), json!(0));
                entry.insert("bufferedBytes".into(), json!(0));
                entry.insert("fileCount".into(), json!(0));
                entry.insert("startMs".into(), json!(0));
                entry.insert("endMs".into(), json!(0));
                entry.insert("known".into(), json!(true));
                entry.insert("updatedAt".into(), json!(now));
                entry.insert("current".into(), json!(is_current));
                entry.insert("historical".into(), json!(is_history || (!is_current && has_inv)));
                if let Some(inv) = inv {
                    entry.insert("dataBytes".into(), json!(inv.data_bytes));
                    entry.insert("metadataBytes".into(), json!(inv.metadata_bytes));
                    entry.insert("fileCount".into(), json!(inv.files.len()));
                    if inv.min_ts > 0 { entry.insert("startMs".into(), json!(inv.min_ts / 1_000_000)); }
                    if inv.max_ts > 0 { entry.insert("endMs".into(), json!(inv.max_ts / 1_000_000)); }
                    if inv.updated_at > 0 { entry.insert("updatedAt".into(), json!(inv.updated_at)); }
                    data_bytes += inv.data_bytes;
                    file_count += inv.files.len() as i64;
                    if inv.min_ts > 0 {
                        let ms = inv.min_ts / 1_000_000;
                        if start_ms == 0 || ms < start_ms { start_ms = ms; }
                    }
                    if inv.max_ts / 1_000_000 > end_ms { end_ms = inv.max_ts / 1_000_000; }
                }
                locs.push(Value::Object(entry));
            }
            if !filter_location.is_empty() && locs.is_empty() { continue; }
            let mut write_state = "off";
            if s.local_enabled {
                write_state = "paused";
                if let Some((_, loc)) = self.location_by_key(&g, &s.location_key) {
                    let (health, paused, _, _, _) = self.location_health(&g, &loc);
                    if health == "ok" && !paused { write_state = "enabled"; }
                }
            }
            let mut item = Map::new();
            item.insert("canViewLogs".into(), json!(true));
            item.insert("writeState".into(), json!(write_state));
            item.insert("stream".into(), json!(s.stream));
            item.insert("module".into(), json!(s.module));
            item.insert("type".into(), json!(s.stream_type));
            item.insert("displayName".into(), json!(s.display_name));
            if !s.owner_key.is_empty() { item.insert("ownerKey".into(), json!(s.owner_key)); }
            if !s.local_path_name.is_empty() { item.insert("localPathName".into(), json!(s.local_path_name)); }
            item.insert("localEnabled".into(), json!(s.local_enabled));
            if !s.location_key.is_empty() { item.insert("locationKey".into(), json!(s.location_key)); }
            if !s.history_location_keys.is_empty() { item.insert("historyLocationKeys".into(), json!(s.history_location_keys)); }
            item.insert("memoryMaxEntries".into(), json!(s.memory_max_entries));
            if s.retention_days != 0 { item.insert("retentionDays".into(), json!(s.retention_days)); }
            if s.archive_enabled { item.insert("archiveEnabled".into(), json!(s.archive_enabled)); }
            item.insert("status".into(), json!(s.status));
            if let Some(tags) = &s.tags { if !tags.is_empty() { item.insert("tags".into(), json!(tags)); } }
            item.insert("owner".into(), Self::owner_object(s));
            item.insert("locations".into(), if locs.is_empty() { Value::Null } else { json!(locs) });
            item.insert("dataBytes".into(), json!(data_bytes));
            item.insert("fileCount".into(), json!(file_count));
            item.insert("startMs".into(), json!(start_ms));
            item.insert("endMs".into(), json!(end_ms));
            item.insert("known".into(), json!(true));
            items.push(item);
        }
        items.sort_by(|a, b| a.get("stream").and_then(|v| v.as_str()).unwrap_or("").cmp(b.get("stream").and_then(|v| v.as_str()).unwrap_or("")));
        let total = items.len() as i64;
        let start = ((page - 1) * page_size).min(total).max(0) as usize;
        let end = (start as i64 + page_size).min(total).max(0) as usize;
        let page_items: Vec<Value> = items[start..end].iter().cloned().map(Value::Object).collect();
        json!({
            "associations": Value::Object(associations),
            "items": page_items,
            "locationQuerySupported": true,
            "page": page,
            "pageSize": page_size,
            "ret": 0,
            "total": total,
            "updatedAt": now,
        })
    }

    fn job_snapshot(&self, j: &Job) -> Value {
        serde_json::to_value(j).unwrap_or(Value::Null)
    }

    pub fn storage_jobs(&self) -> Value {
        let g = self.inner.lock();
        let mut items = Vec::new();
        for id in g.job_order.iter().rev() {
            if let Some(j) = g.jobs.get(id) {
                if j.job_type.starts_with("storage-") {
                    items.push(self.job_snapshot(j));
                }
            }
        }
        json!({"items": items, "ret": 0})
    }

    fn collect_query(&self, g: &Inner, f: &QueryFilter, for_export: bool) -> (Vec<(Record, String)>, usize, i64, String) {
        let mut records: Vec<(Record, String)> = Vec::new();
        let mut scanned_files = 0usize;
        let cfg = &g.config;
        let mut limit = f.limit;
        if !for_export {
            if limit <= 0 { limit = cfg.query.default_recent_limit; }
            if cfg.query.max_query_limit > 0 && limit > cfg.query.max_query_limit { limit = cfg.query.max_query_limit; }
        } else if limit <= 0 {
            limit = cfg.export.max_export_records;
        }
        if f.stream.is_empty() {
            return (records, scanned_files, limit, String::new());
        }
        if !f.location_key.is_empty() {
            let Some((_, loc)) = self.location_by_key(g, &f.location_key) else {
                return (records, 0, limit, format!("未知日志保存位置 {}", f.location_key));
            };
            if !loc.enabled {
                return (records, 0, limit, format!("未知日志保存位置 {}", f.location_key));
            }
            if !loc.query_enabled {
                return (records, 0, limit, format!("保存位置 {} 未启用本地文件查询", f.location_key));
            }
            let inv_map = self.build_location_inventory(g, &loc);
            let Some(inv) = inv_map.get(&f.stream) else { return (records, 0, limit, String::new()); };
            for fi in inv.files.iter().rev() {
                let Ok(recs) = read_records_file(&fi.path, fi.compressed) else { continue };
                scanned_files += 1;
                for rec in recs.iter().rev() {
                    let mut rec = rec.clone();
                    if rec.stream.is_empty() { rec.stream = f.stream.clone(); }
                    if record_matches_filter(&rec, f) {
                        records.push((rec, "local".into()));
                    }
                }
            }
            return (sort_newest_first(records), scanned_files, limit, String::new());
        }
        let mut memory_set: HashSet<u64> = HashSet::new();
        if let Some(buf) = g.mem.get(&f.stream) {
            for rec in buf {
                if record_matches_filter(rec, f) {
                    records.push((rec.clone(), "memory".into()));
                    memory_set.insert(rec.seq);
                }
            }
        }
        if let Some(s) = g.streams.get(&f.stream) {
            if s.local_enabled && !s.location_key.is_empty() {
                if let Some((_, loc)) = self.location_by_key(g, &s.location_key) {
                    if loc.enabled && loc.query_enabled {
                        let inv_map = self.build_location_inventory(g, &loc);
                        if let Some(inv) = inv_map.get(&f.stream) {
                            let mut disk_recs: Vec<Record> = Vec::new();
                            for fi in inv.files.iter().rev() {
                                let Ok(recs) = read_records_file(&fi.path, fi.compressed) else { continue };
                                scanned_files += 1;
                                for rec in recs.iter().rev() {
                                    let mut rec = rec.clone();
                                    if rec.stream.is_empty() { rec.stream = f.stream.clone(); }
                                    if record_matches_filter(&rec, f) && !memory_set.contains(&rec.seq) {
                                        disk_recs.push(rec);
                                    }
                                }
                            }
                            for rec in disk_recs {
                                records.push((rec, "local".into()));
                            }
                        }
                    }
                }
            }
        }
        (sort_newest_first(records), scanned_files, limit, String::new())
    }

    pub fn query(&self, params: &HashMap<String, String>) -> Value {
        let f = parse_query_filter(params);
        let g = self.inner.lock();
        let cfg = &g.config;
        let mut limit = f.limit;
        if limit <= 0 { limit = cfg.query.default_recent_limit; }
        if cfg.query.max_query_limit > 0 && limit > cfg.query.max_query_limit { limit = cfg.query.max_query_limit; }
        if f.stream.is_empty() {
            return empty_query_response(0, "", false);
        }
        let (records, scanned, _, err) = self.collect_query(&g, &f, false);
        if !err.is_empty() {
            return empty_query_response(1, &err, false);
        }
        let total = records.len() as i64;
        let has_more = total > limit;
        if limit < 0 { limit = 0; }
        let take = total.min(limit).max(0) as usize;
        let logs: Vec<Value> = records.iter().take(take).map(|(r, src)| serde_json::to_value(record_dto(r, src)).unwrap_or(Value::Null)).collect();
        let next_before = if has_more && take > 0 { records[take - 1].0.seq.to_string() } else { "0".into() };
        let mut total_exact = !f.has_content_filters() || total == 0;
        if f.before_seq > 0 && !f.has_content_filters() { total_exact = true; }
        json!({
            "hasMore": has_more, "logs": logs, "msg": "", "nextBeforeSeq": next_before,
            "partial": false, "ret": 0, "scannedFiles": scanned, "total": total, "totalExact": total_exact,
        })
    }

    pub fn export_get(&self, params: &HashMap<String, String>) -> ExportResponse {
        let f = parse_query_filter(params);
        let g = self.inner.lock();
        let cfg = &g.config;
        if f.start_ts > 0 && f.end_ts > 0 {
            if f.end_ts <= f.start_ts {
                return ExportResponse::Json(json!({"msg": "导出结束时间必须大于开始时间", "ret": 1}));
            }
            let max_ns = cfg.export.max_export_range_days * 24 * 3600 * 1_000_000_000i64;
            if f.end_ts - f.start_ts > max_ns {
                return ExportResponse::Json(json!({"msg": format!("导出时间范围不能超过 {} 天", cfg.export.max_export_range_days), "ret": 1}));
            }
        }
        if f.raw_limit > cfg.export.max_export_records {
            return ExportResponse::Json(json!({"msg": format!("导出数量不能超过 {} 条", cfg.export.max_export_records), "ret": 1}));
        }
        if f.stream.is_empty() {
            return ExportResponse::Ndjson(Vec::new());
        }
        let (records, _, _, err) = self.collect_query(&g, &f, true);
        if !err.is_empty() {
            return ExportResponse::Json(json!({"msg": err, "ret": 1}));
        }
        let mut limit = f.limit;
        if limit <= 0 || limit > cfg.export.max_export_records { limit = cfg.export.max_export_records; }
        let mut buf = Vec::new();
        for (i, (r, src)) in records.iter().enumerate() {
            if i as i64 >= limit { break; }
            if let Ok(mut b) = serde_json::to_vec(&record_dto(r, src)) {
                buf.append(&mut b);
                buf.push(b'\n');
                if buf.len() as i64 > cfg.export.max_export_size_mb * 1024 * 1024 {
                    return ExportResponse::Json(json!({"msg": format!("导出文件大小不能超过 {} MB", cfg.export.max_export_size_mb), "ret": 1}));
                }
            }
        }
        ExportResponse::Ndjson(buf)
    }

    pub fn cleanup(&self, body: &[u8]) -> Value {
        let val: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let mut confirm = false;
        if let Some(v) = val.get("confirm") {
            if let Some(b) = v.as_bool() { confirm = b; }
            else if let Some(s) = v.as_str() { confirm = s == "true" || s == "1"; }
        }
        if !confirm { return json!({"msg": "请先确认操作", "ret": 2}); }
        let mut g = self.inner.lock();
        let res = self.cleanup_locked(&mut g);
        json!({"result": res, "ret": 0})
    }

    fn cleanup_locked(&self, g: &mut Inner) -> CleanupResult {
        let cfg = g.config.clone();
        let now = now_ms();
        let mut res = CleanupResult::default();
        for loc in &cfg.local.locations {
            if !loc.enabled { continue; }
            let root = resolve_location_root(&self.data_dir, &loc.root);
            if root.is_empty() { continue; }
            let cs = g.cleanup_stats.entry(loc.key.clone()).or_default();
            cs.state = "running".into();
            cs.error = String::new();
            let mut loc_deleted_files = 0i64;
            let mut loc_deleted_bytes = 0i64;
            struct CleanItem { path: String, size: i64, end_ts: i64, stream: String, loc: LocationConfig }
            let inv_map = self.build_location_inventory(g, loc);
            let mut files: Vec<CleanItem> = Vec::new();
            for (_, inv) in &inv_map {
                for fi in &inv.files {
                    if fi.current { continue; }
                    let mut ret_days = inv.stream.retention_days;
                    if ret_days <= 0 { ret_days = loc.default_retention_days; }
                    let mut expired = false;
                    if ret_days > 0 && fi.end_ts > 0 {
                        let cutoff = now_ns() - ret_days * 24 * 3600 * 1_000_000_000i64;
                        if fi.end_ts < cutoff { expired = true; }
                    }
                    if expired {
                        files.push(CleanItem { path: fi.path.clone(), size: fi.size, end_ts: fi.end_ts, stream: inv.stream.stream.clone(), loc: loc.clone() });
                    }
                }
            }
            for f in &files {
                if fs::remove_file(&f.path).is_ok() {
                    res.deleted_files += 1;
                    res.deleted_bytes += f.size;
                    loc_deleted_files += 1;
                    loc_deleted_bytes += f.size;
                    self.remove_manifest_segment(g, &f.loc, &f.stream, &f.path);
                }
            }
            let target = loc.cleanup_target_size_mb * 1024 * 1024;
            let mut used = location_used_bytes(&root);
            if target > 0 && used > target {
                let inv_map2 = self.build_location_inventory(g, loc);
                let mut candidates: Vec<CleanItem> = Vec::new();
                for (_, inv) in &inv_map2 {
                    for fi in &inv.files {
                        if fi.current { continue; }
                        candidates.push(CleanItem { path: fi.path.clone(), size: fi.size, end_ts: fi.end_ts, stream: inv.stream.stream.clone(), loc: loc.clone() });
                    }
                }
                candidates.sort_by(|a, b| if a.end_ts == b.end_ts { a.path.cmp(&b.path) } else { a.end_ts.cmp(&b.end_ts) });
                for f in candidates {
                    if used <= target { break; }
                    if fs::remove_file(&f.path).is_ok() {
                        used -= f.size;
                        res.deleted_files += 1;
                        res.deleted_bytes += f.size;
                        loc_deleted_files += 1;
                        loc_deleted_bytes += f.size;
                        self.remove_manifest_segment(g, &f.loc, &f.stream, &f.path);
                    }
                }
            }
            let remaining = location_used_bytes(&root);
            res.remaining_bytes += remaining;
            let cs = g.cleanup_stats.entry(loc.key.clone()).or_default();
            cs.last_run_at = now;
            cs.deleted_files = loc_deleted_files;
            cs.deleted_bytes = loc_deleted_bytes;
            cs.target_reached = target <= 0 || remaining <= target;
            cs.state = "done".into();
        }
        self.persist(g);
        res
    }

    fn remove_manifest_segment(&self, g: &Inner, loc: &LocationConfig, stream: &str, path: &str) {
        let Some(s) = g.streams.get(stream) else { return };
        let root = resolve_location_root(&self.data_dir, &loc.root);
        let rel_dir = stream_rel_dir(s);
        let dir = Path::new(&root).join(rel_dir).to_string_lossy().to_string();
        let mut man = load_manifest(&dir, stream);
        let name = Path::new(path).file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
        let before = man.segments.len();
        man.segments.retain(|seg| seg.name != name && seg.name.trim_end_matches(".zst") != name);
        if man.segments.len() != before {
            let _ = write_manifest(&dir, &mut man);
            self.update_catalog_for_stream(g, loc, s, &man);
        }
    }
}

pub enum ExportResponse {
    Json(Value),
    Ndjson(Vec<u8>),
}

impl LogsCenterManager {
    fn new_job(&self, g: &mut Inner, job_type: &str, scope: Option<StorageScope>) -> String {
        g.job_seq += 1;
        let id = format!("{}-{}", g.job_seq, random_alpha_num_lower(12));
        let now = now_ns();
        let mut j = Job {
            storage_scope: None,
            finished: false,
            id: id.clone(),
            job_type: job_type.to_string(),
            status: "running".into(),
            error: String::new(),
            progress: JobProgress { phase: job_type.to_string(), ..Default::default() },
            result: JobResult::default(),
            created_at: now,
            updated_at: now,
            storage_result: None,
            download: None,
            download_name: String::new(),
            scope_raw: String::new(),
        };
        if let Some(mut cp) = scope {
            cp.locations = cp.locations.clone();
            cp.streams = cp.streams.clone();
            if let Ok(raw) = serde_json::to_string(&cp) { j.scope_raw = raw; }
            j.storage_scope = Some(cp);
        }
        g.jobs.insert(id.clone(), j);
        g.job_order.push(id.clone());
        id
    }

    pub fn storage_operations(&self, body: &[u8]) -> Value {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Req {
            action: String,
            scope: StorageScope,
            #[serde(rename = "previewId")]
            preview_id: String,
            confirm: bool,
        }
        let req: Req = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(_) => return json!({"msg": "invalid storage action", "ret": 1}),
        };
        let action = req.action.trim().to_lowercase();
        if !matches!(action.as_str(), "preview" | "clear" | "export" | "compress") {
            return json!({"msg": "invalid storage action", "ret": 1});
        }
        let mut g = self.inner.lock();
        let scope = req.scope;
        if scope.locations.is_empty() || (scope.all_streams && !scope.streams.is_empty()) || (!scope.all_streams && scope.streams.is_empty()) {
            return json!({"msg": "invalid storage selection", "ret": 1});
        }
        if scope.start_ms < 0 || scope.end_ms < 0 || (scope.start_ms > 0 && scope.end_ms > 0 && scope.end_ms <= scope.start_ms) {
            return json!({"msg": "invalid storage selection", "ret": 1});
        }
        let mut seen_loc = HashSet::new();
        for lk in &scope.locations {
            if !seen_loc.insert(lk.clone()) { continue; }
            if self.location_by_key(&g, lk).is_none() {
                return json!({"msg": format!("未知日志保存位置 {}", lk), "ret": 1});
            }
        }
        if action == "compress" && (scope.include_memory || scope.whole_files || scope.start_ms != 0 || scope.end_ms != 0) {
            return json!({"code": "compression_invalid_scope", "ret": 1});
        }
        let mut preview_job: Option<String> = None;
        if action == "clear" {
            let pid = req.preview_id.trim().to_string();
            let scope_raw = serde_json::to_string(&scope).unwrap_or_default();
            let valid = g.jobs.get(&pid).map(|pj| {
                pj.job_type == "storage-preview" && pj.status == "done" && !pj.scope_raw.is_empty() && pj.scope_raw == scope_raw
            }).unwrap_or(false);
            let fresh = g.jobs.get(&pid).map(|pj| now_ns() - pj.created_at <= 30 * 60 * 1_000_000_000i64).unwrap_or(false);
            if !valid || !fresh {
                return json!({"code": "storage_preview_required", "ret": 2});
            }
            preview_job = Some(pid);
        }
        let job_id = self.new_job(&mut g, &format!("storage-{}", action), Some(scope.clone()));
        let started_at = now_ms();
        match self.execute_storage(&mut g, &action, &scope, started_at) {
            Err(err) => {
                if let Some(j) = g.jobs.get_mut(&job_id) {
                    j.finished = true;
                    j.status = "error".into();
                    j.error = err;
                    j.updated_at = now_ns();
                }
                json!({"jobId": job_id, "ret": 0})
            }
            Ok((mut res, export_files)) => {
                res.started_at = started_at;
                res.issue_count = res.issues.as_ref().map(|v| v.len() as i64).unwrap_or(0);
                let action2 = action.clone();
                let result = match action2.as_str() {
                    "preview" => JobResult { files: res.files_deleted, bytes: res.bytes_released, records_imported: 0 },
                    "clear" => JobResult { files: res.files_deleted, bytes: res.bytes_released, records_imported: 0 },
                    "export" => JobResult { files: res.files_total, bytes: res.bytes_released, records_imported: 0 },
                    "compress" => JobResult { files: res.files_compressed, bytes: res.bytes_released, records_imported: 0 },
                    _ => JobResult::default(),
                };
                let mut download: Option<(Vec<u8>, String)> = None;
                if action2 == "export" {
                    match Self::build_storage_export_zip(export_files, &res, &scope) {
                        Ok(zip_bytes) => download = Some((zip_bytes, "logscenter-selection.zip".into())),
                        Err(zerr) => {
                            if let Some(j) = g.jobs.get_mut(&job_id) {
                                j.finished = true;
                                j.status = "error".into();
                                j.error = zerr;
                                j.updated_at = now_ns();
                            }
                            return json!({"jobId": job_id, "ret": 0});
                        }
                    }
                }
                if let Some(pj) = preview_job {
                    if let Some(j) = g.jobs.get_mut(&pj) { j.scope_raw.clear(); }
                }
                if let Some(j) = g.jobs.get_mut(&job_id) {
                    j.storage_result = Some(res.clone());
                    j.progress.phase = format!("storage-{}", action2);
                    j.progress.files_total = res.files_total;
                    j.progress.files_processed = res.files_processed;
                    j.progress.bytes_total = res.bytes_total;
                    j.progress.bytes_processed = 0;
                    j.progress.records_imported = 0;
                    j.progress.records_skipped = 0;
                    j.progress.errors = res.issue_count;
                    j.result = result;
                    if let Some((data, name)) = download {
                        j.download = Some(data);
                        j.download_name = name;
                    }
                    j.finished = true;
                    j.status = "done".into();
                    j.updated_at = now_ns();
                }
                json!({"jobId": job_id, "ret": 0})
            }
        }
    }

    fn build_storage_export_zip(mut files: BTreeMap<String, Vec<u8>>, res: &StorageResult, scope: &StorageScope) -> Result<Vec<u8>, String> {
        let entries_raw = files.remove("__entries.json").unwrap_or_else(|| b"[]".to_vec());
        let files_value: Value = serde_json::from_slice(&entries_raw).unwrap_or_else(|_| json!([]));
        let mut zip_entries: Vec<(String, Vec<u8>)> = Vec::new();
        for (n, data) in files {
            zip_entries.push((n, data));
        }
        let meta = json!({"files": files_value, "result": res, "scope": scope});
        zip_entries.push(("export.json".into(), serde_json::to_vec(&meta).unwrap_or_default()));
        make_zip(&zip_entries)
    }

    fn rec_time_matches(rec: &Record, start_ms: i64, end_ms: i64) -> bool {
        if start_ms <= 0 && end_ms <= 0 { return true; }
        let ms = rec.ts / 1_000_000;
        if start_ms > 0 && ms < start_ms { return false; }
        if end_ms > 0 && ms > end_ms { return false; }
        true
    }

    fn execute_storage(&self, g: &mut Inner, action: &str, scope: &StorageScope, started_at: i64) -> Result<(StorageResult, BTreeMap<String, Vec<u8>>), String> {
        let mut res = StorageResult { started_at, ..Default::default() };
        let inventories = self.build_storage_inventory(g);
        let mut locations: Vec<String> = Vec::new();
        let mut seen_loc = HashSet::new();
        for lk in &scope.locations {
            if !seen_loc.insert(lk.clone()) { continue; }
            if self.location_by_key(g, lk).is_none() {
                return Err(format!("未知日志保存位置 {}", lk));
            }
            locations.push(lk.clone());
        }
        let stream_selected = |stream: &str| -> bool {
            if scope.all_streams { return true; }
            scope.streams.iter().any(|s| s == stream)
        };
        let stream_names_for_loc = |inv_map: &BTreeMap<String, Inventory>| -> Vec<String> {
            if scope.all_streams {
                inv_map.keys().cloned().collect()
            } else {
                let mut out = Vec::new();
                let mut seen = HashSet::new();
                for s in &scope.streams {
                    if seen.insert(s.clone()) { out.push(s.clone()); }
                }
                out
            }
        };
        if action == "compress" {
            struct Aff { inv: Inventory, loc: LocationConfig }
            let mut affected: BTreeMap<(String, String), Aff> = BTreeMap::new();
            for lk in &locations {
                let Some((_, loc)) = self.location_by_key(g, lk) else { continue };
                let Some(inv_map) = inventories.get(lk) else { continue };
                for stream in stream_names_for_loc(inv_map) {
                    let Some(inv0) = inv_map.get(&stream) else { continue };
                    if !stream_selected(&stream) { continue; }
                    let mut inv = inv0.clone();
                    let mut changed = false;
                    for i in 0..inv.manifest.segments.len() {
                        let seg = inv.manifest.segments[i].clone();
                        if seg.compressed || seg.name.ends_with(".zst") || !seg.name.ends_with(".ndjson") { continue; }
                        let p = Path::new(&inv.dir).join(&seg.name);
                        let Ok(st) = fs::metadata(&p) else { continue };
                        if !st.is_file() { continue; }
                        let Ok(raw) = fs::read(&p) else {
                            res.issues.get_or_insert_with(Vec::new).push(StorageIssue { kind: "read_failed".into(), stream: stream.clone(), location: lk.clone(), path: seg.name.clone(), message: "read failed".into() });
                            continue;
                        };
                        let comp = match zstd_compress(&raw) {
                            Ok(c) => c,
                            Err(e) => {
                                res.issues.get_or_insert_with(Vec::new).push(StorageIssue { kind: "compress_failed".into(), stream: stream.clone(), location: lk.clone(), path: seg.name.clone(), message: e });
                                continue;
                            }
                        };
                        let new_name = format!("{}.ndjson.zst", seg.name.trim_end_matches(".ndjson"));
                        let new_path = Path::new(&inv.dir).join(&new_name);
                        if let Err(e) = write_file_atomic(&new_path.to_string_lossy(), &comp, 0o600) {
                            res.issues.get_or_insert_with(Vec::new).push(StorageIssue { kind: "write_failed".into(), stream: stream.clone(), location: lk.clone(), path: seg.name.clone(), message: e.to_string() });
                            continue;
                        }
                        let _ = fs::remove_file(&p);
                        let seg_mut = &mut inv.manifest.segments[i];
                        seg_mut.name = new_name;
                        seg_mut.compressed = true;
                        seg_mut.raw_size = raw.len() as i64;
                        seg_mut.size = comp.len() as i64;
                        seg_mut.content_digest = sha256_hex(&raw);
                        seg_mut.stats_verified = true;
                        res.files_total += 1;
                        res.files_processed += 1;
                        res.files_compressed += 1;
                        res.bytes_total += raw.len() as i64;
                        res.bytes_released += (raw.len() as i64 - comp.len() as i64).max(0);
                        changed = true;
                    }
                    if changed {
                        affected.insert((lk.clone(), stream), Aff { inv, loc: loc.clone() });
                    }
                }
            }
            for ((_lk, _stream), aff) in affected.iter_mut() {
                let mut man = aff.inv.manifest.clone();
                let _ = write_manifest(&aff.inv.dir, &mut man);
                if let Some(s) = g.streams.get(&aff.inv.stream.stream).cloned() {
                    self.update_catalog_for_stream(g, &aff.loc, &s, &man);
                }
            }
            if res.issues.as_ref().map(|v| v.is_empty()).unwrap_or(true) { res.issues = None; }
            res.issue_count = res.issues.as_ref().map(|v| v.len() as i64).unwrap_or(0);
            return Ok((res, BTreeMap::new()));
        }
        struct Selected { inv: Inventory, fi: DiskFile, loc: LocationConfig, records: Vec<Record>, matched: Vec<Record>, rest: Vec<Record> }
        let mut selected: Vec<Selected> = Vec::new();
        for lk in &locations {
            let Some((_, loc)) = self.location_by_key(g, lk) else { continue };
            let Some(inv_map) = inventories.get(lk) else { continue };
            for stream in stream_names_for_loc(inv_map) {
                if !stream_selected(&stream) { continue; }
                let Some(inv) = inv_map.get(&stream) else { continue };
                for fi in &inv.files {
                    selected.push(Selected { inv: inv.clone(), fi: fi.clone(), loc: loc.clone(), records: Vec::new(), matched: Vec::new(), rest: Vec::new() });
                }
            }
        }
        let mut usable: Vec<Selected> = Vec::new();
        for mut sf in selected {
            let recs = match read_records_file(&sf.fi.path, sf.fi.compressed) {
                Ok(r) => r,
                Err(e) => {
                    res.issues.get_or_insert_with(Vec::new).push(StorageIssue { kind: "read_failed".into(), stream: sf.inv.stream.stream.clone(), location: sf.loc.key.clone(), path: sf.fi.name.clone(), message: e });
                    continue;
                }
            };
            sf.records = recs;
            let mut matched = Vec::new();
            let mut rest = Vec::new();
            for rec in &sf.records {
                if Self::rec_time_matches(rec, scope.start_ms, scope.end_ms) { matched.push(rec.clone()); } else { rest.push(rec.clone()); }
            }
            sf.matched = matched;
            sf.rest = rest;
            if sf.matched.is_empty() { continue; }
            if scope.whole_files && !sf.rest.is_empty() {
                res.issues.get_or_insert_with(Vec::new).push(StorageIssue { kind: "crosses_range".into(), stream: sf.inv.stream.stream.clone(), location: sf.loc.key.clone(), path: sf.fi.name.clone(), message: "file crosses selected time range".into() });
                continue;
            }
            usable.push(sf);
        }
        let mut collector: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut entries: Vec<Value> = Vec::new();
        let mut file_no = 0;
        let mut affected: BTreeMap<(String, String), Inventory> = BTreeMap::new();
        for sf in usable {
            res.files_total += 1;
            res.files_processed += 1;
            res.bytes_total += sf.fi.size;
            res.records_matched += sf.matched.len() as i64;
            if action == "export" {
                file_no += 1;
                let content_recs: &[Record] = if sf.rest.is_empty() { &sf.records } else { &sf.matched };
                let content = records_to_ndjson(content_recs);
                let path = format!("logs/{:06}.ndjson", file_no);
                collector.insert(path.clone(), content);
                let mut orig_name = sf.fi.name.clone();
                if sf.fi.current && !sf.inv.manifest.segments.is_empty() || sf.fi.current {
                    let date = if sf.inv.manifest.active_date.is_empty() { local_date_from_ts(now_ns()) } else { sf.inv.manifest.active_date.clone() };
                    let mut idx = sf.inv.manifest.segments.len();
                    loop {
                        let candidate = format!("{}.{}.ndjson", date, idx);
                        let taken = sf.inv.manifest.segments.iter().any(|seg| seg.name.trim_end_matches(".zst") == candidate);
                        if !taken { orig_name = candidate; break; }
                        idx += 1;
                    }
                }
                entries.push(json!({"locationKey": sf.loc.key, "originalFile": orig_name, "path": path, "stream": sf.inv.stream.stream}));
                res.bytes_released += sf.fi.size;
                continue;
            }
            if sf.rest.is_empty() {
                res.files_deleted += 1;
                res.bytes_released += sf.fi.size;
                if action == "clear" {
                    let _ = fs::remove_file(&sf.fi.path);
                    let mut inv = sf.inv.clone();
                    let entry = affected.entry((sf.loc.key.clone(), inv.stream.stream.clone())).or_insert_with(|| inv.clone());
                    Self::update_manifest_after_clear(&mut entry.manifest, &sf.inv.manifest, &sf.fi, true);
                }
            } else {
                res.files_rewritten += 1;
                res.bytes_released += file_record_bytes(&sf.matched);
                if action == "clear" {
                    let inv = sf.inv.clone();
                    let entry = affected.entry((sf.loc.key.clone(), inv.stream.stream.clone())).or_insert_with(|| inv.clone());
                    Self::rewrite_file(entry, &sf.fi, &sf.rest);
                }
            }
        }
        for (_, inv) in affected.iter() {
            self.finalize_after_storage_clear(g, inv);
        }
        if scope.include_memory {
            let mut target_streams: HashSet<String> = HashSet::new();
            if scope.all_streams {
                for s in self.active_streams(g) { target_streams.insert(s.stream); }
            } else {
                for s in &scope.streams { target_streams.insert(s.clone()); }
            }
            for stream in target_streams {
                if let Some(buf) = g.mem.get_mut(&stream) {
                    if buf.is_empty() { continue; }
                    let mut kept = VecDeque::new();
                    for rec in buf.iter() {
                        if Self::rec_time_matches(rec, scope.start_ms, scope.end_ms) {
                            res.memory_matched += 1;
                            if action == "clear" {
                                res.memory_deleted += 1;
                            } else {
                                kept.push_back(rec.clone());
                            }
                        } else {
                            kept.push_back(rec.clone());
                        }
                    }
                    if action == "clear" { *buf = kept; }
                }
            }
        }
        if action == "export" {
            let eb = serde_json::to_vec(&entries).unwrap_or_else(|_| b"[]".to_vec());
            collector.insert("__entries.json".into(), eb);
        }
        if res.issues.as_ref().map(|v| v.is_empty()).unwrap_or(true) { res.issues = None; }
        res.issue_count = res.issues.as_ref().map(|v| v.len() as i64).unwrap_or(0);
        Ok((res, collector))
    }

    fn update_manifest_after_clear(man: &mut Manifest, _orig: &Manifest, fi: &DiskFile, delete_whole: bool) {
        let target_base = fi.name.trim_end_matches(".zst").to_string();
        if fi.current {
            if delete_whole {
                man.active_records = 0;
                man.active_size = 0;
                man.active_start_ts = 0;
                man.active_end_ts = 0;
            }
        } else {
            man.segments.retain(|seg| {
                seg.name != fi.name && seg.name != target_base && seg.name.trim_end_matches(".zst") != target_base
            });
        }
    }

    fn rewrite_file(inv: &mut Inventory, fi: &DiskFile, remaining: &[Record]) {
        let raw = records_to_ndjson(remaining);
        let compressed = fi.compressed || fi.name.ends_with(".zst");
        let mut out_bytes = raw.clone();
        let mut is_comp = false;
        if compressed {
            if let Ok(c) = zstd_compress(&raw) { out_bytes = c; is_comp = true; }
        }
        if out_bytes.is_empty() {
            let _ = fs::remove_file(&fi.path);
            let orig = inv.manifest.clone();
            Self::update_manifest_after_clear(&mut inv.manifest, &orig, fi, true);
            return;
        }
        let _ = write_file_atomic(&fi.path, &out_bytes, 0o600);
        let mut start_ts = 0i64;
        let mut end_ts = 0i64;
        let mut last_seq = 0u64;
        if let (Some(first), Some(last)) = (remaining.first(), remaining.last()) {
            start_ts = first.ts;
            end_ts = last.ts;
            last_seq = last.seq;
        }
        if fi.current {
            inv.manifest.active_records = remaining.len() as i64;
            inv.manifest.active_size = raw.len() as i64;
            inv.manifest.active_start_ts = start_ts;
            inv.manifest.active_end_ts = end_ts;
            if last_seq > 0 { inv.manifest.last_seq = last_seq; }
        } else {
            let target_base = fi.name.trim_end_matches(".zst").to_string();
            for seg in inv.manifest.segments.iter_mut() {
                if seg.name == fi.name || seg.name == target_base || seg.name.trim_end_matches(".zst") == target_base {
                    seg.records = remaining.len() as i64;
                    seg.start_ts = start_ts;
                    seg.end_ts = end_ts;
                    seg.last_seq = last_seq;
                    seg.size = out_bytes.len() as i64;
                    seg.compressed = is_comp;
                    if is_comp {
                        seg.raw_size = raw.len() as i64;
                        seg.content_digest = sha256_hex(&raw);
                    }
                    break;
                }
            }
        }
    }

    fn finalize_after_storage_clear(&self, g: &Inner, inv: &Inventory) {
        let man = &inv.manifest;
        let active_path = Path::new(&inv.dir).join(&man.active_file);
        let active_exists = fs::metadata(&active_path).map(|st| st.is_file() && st.len() > 0).unwrap_or(false);
        let mut seg_exists = false;
        let mut kept: Vec<Segment> = Vec::new();
        for seg in &man.segments {
            if let Ok(st) = fs::metadata(Path::new(&inv.dir).join(&seg.name)) {
                if st.is_file() {
                    kept.push(seg.clone());
                    seg_exists = true;
                }
            }
        }
        if !active_exists && !seg_exists {
            let _ = fs::remove_file(Path::new(&inv.dir).join("manifest.json"));
            let _ = fs::remove_file(Path::new(&inv.dir).join("manifest.json.bak"));
            let _ = fs::remove_file(Path::new(&inv.dir).join("current.ndjson"));
            let _ = fs::remove_dir(&inv.dir);
            if let Some(parent) = Path::new(&inv.dir).parent() { let _ = fs::remove_dir(parent); }
            if let Some(mut cat) = read_catalog(&inv.root) {
                if cat.streams.remove(&inv.stream.stream).is_some() {
                    let _ = write_catalog(&inv.root, &mut cat);
                }
            }
            return;
        }
        let mut new_man = man.clone();
        new_man.segments = kept;
        let _ = write_manifest(&inv.dir, &mut new_man);
        if let Some((_, loc)) = self.location_by_key(g, &inv.location_key) {
            if let Some(s) = g.streams.get(&inv.stream.stream) {
                self.update_catalog_for_stream(g, &loc, s, &new_man);
            }
        }
    }

    // ---------------- Backup ----------------
    fn empty_backup_zip(&self, location_key: &str) -> Vec<u8> {
        let man = json!({"version": 1, "createdAt": now_ns(), "locationKey": location_key, "files": []});
        let man_bytes = serde_json::to_vec(&man).unwrap_or_default();
        make_zip(&[("loghub-backup.json".into(), man_bytes)]).unwrap_or_default()
    }

    pub fn backup_export(&self, body: &[u8]) -> Value {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Req { #[serde(rename="locationKey")] location_key: String, streams: Vec<String> }
        let req: Req = serde_json::from_slice(body).unwrap_or_default();
        let mut g = self.inner.lock();
        let cfg = g.config.clone();
        let requested_key = req.location_key.trim().to_string();
        let mut key = requested_key.clone();
        if key.is_empty() { key = cfg.local.default_location.clone(); }
        let job_id = self.new_job(&mut g, "export", None);
        if let Some(j) = g.jobs.get_mut(&job_id) { j.progress.phase = "exporting".into(); }
        let loc = self.location_by_key(&g, &key).map(|(_, l)| l);
        if key.is_empty() { key = "default".into(); }
        let finish_empty = |g: &mut Inner, job_id: &str, loc_key: &str| -> Value {
            let zip_bytes = self.empty_backup_zip(loc_key);
            if let Some(j) = g.jobs.get_mut(job_id) {
                j.download = Some(zip_bytes);
                j.download_name = "logscenter-backup.zip".into();
                j.status = "done".into();
                j.finished = true;
                j.updated_at = now_ns();
            }
            json!({"jobId": job_id, "ret": 0})
        };
        let Some(loc) = loc else {
            if requested_key.is_empty() { return finish_empty(&mut g, &job_id, &key); }
            if let Some(j) = g.jobs.get_mut(&job_id) {
                j.status = "error".into();
                j.finished = true;
                j.error = format!("读取日志实例 {} 的本地日志失败：logscenter.errors.unknownLocation {{\"location\":\"{}\"}}", requested_key, requested_key);
                j.updated_at = now_ns();
            }
            return json!({"jobId": job_id, "ret": 0});
        };
        let root = resolve_location_root(&self.data_dir, &loc.root);
        let root_exists = Path::new(&root).is_dir();
        if !loc.enabled || !root_exists {
            if requested_key.is_empty() { return finish_empty(&mut g, &job_id, &loc.key); }
            if let Some(j) = g.jobs.get_mut(&job_id) {
                j.status = "error".into();
                j.finished = true;
                j.error = format!("读取日志实例 {} 的本地日志失败：logscenter.errors.locationDisabled {{\"location\":\"{}\"}}", loc.key, loc.key);
                j.updated_at = now_ns();
            }
            return json!({"jobId": job_id, "ret": 0});
        }
        let mut allowed_dirs: HashSet<String> = HashSet::new();
        if !req.streams.is_empty() {
            for sn in &req.streams {
                if let Some(s) = self.find_stream(&g, sn) {
                    allowed_dirs.insert(stream_rel_dir(s));
                }
            }
        }
        let mut rel_paths: Vec<String> = Vec::new();
        for f in walk_files(&root) {
            let rel = f.rel;
            if rel.contains(".tmp-") { continue; }
            if !allowed_dirs.is_empty() && rel != "catalog.json" && rel != "catalog.json.bak" {
                let ok = allowed_dirs.iter().any(|d| rel.starts_with(&format!("{}/", d)));
                if !ok { continue; }
            }
            rel_paths.push(rel);
        }
        rel_paths.sort();
        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut manifest_files: Vec<Value> = Vec::new();
        let mut total_bytes = 0i64;
        let mut last_file = String::new();
        for rel in &rel_paths {
            let full = Path::new(&root).join(rel);
            if let Ok(b) = fs::read(&full) {
                manifest_files.push(json!({"path": rel, "size": b.len()}));
                total_bytes += b.len() as i64;
                last_file = rel.clone();
                files.insert(rel.clone(), b);
            }
        }
        let man = json!({"version": 1, "createdAt": now_ns(), "locationKey": loc.key, "files": manifest_files});
        let man_bytes = serde_json::to_vec(&man).unwrap_or_default();
        let mut zip_entries: Vec<(String, Vec<u8>)> = vec![("loghub-backup.json".into(), man_bytes)];
        for (n, b) in files.iter() {
            zip_entries.push((n.clone(), b.clone()));
        }
        let zip_bytes = match make_zip(&zip_entries) {
            Ok(z) => z,
            Err(e) => {
                if let Some(j) = g.jobs.get_mut(&job_id) {
                    j.status = "error".into();
                    j.finished = true;
                    j.error = e;
                    j.updated_at = now_ns();
                }
                return json!({"jobId": job_id, "ret": 0});
            }
        };
        let count = files.len() as i64;
        if let Some(j) = g.jobs.get_mut(&job_id) {
            j.download = Some(zip_bytes);
            j.download_name = "logscenter-backup.zip".into();
            j.progress.files_total = count;
            j.progress.files_processed = count;
            j.progress.bytes_total = total_bytes;
            j.progress.bytes_processed = total_bytes;
            j.progress.current_file = last_file;
            j.result = JobResult { files: count, bytes: total_bytes, records_imported: 0 };
            j.status = "done".into();
            j.finished = true;
            j.updated_at = now_ns();
        }
        json!({"jobId": job_id, "ret": 0})
    }

    fn finish_import_error(&self, g: &mut Inner, job_id: &str, msg: &str) -> Value {
        if let Some(j) = g.jobs.get_mut(job_id) {
            j.status = "error".into();
            j.finished = true;
            j.error = msg.to_string();
            j.progress = JobProgress::default();
            j.result = JobResult::default();
            j.updated_at = now_ns();
        }
        json!({"jobId": job_id, "ret": 0})
    }

    pub fn backup_import(&self, location_key: &str, file_data: Vec<u8>) -> Value {
        let mut g = self.inner.lock();
        let cfg = g.config.clone();
        let mut key = location_key.trim().to_string();
        if key.is_empty() { key = cfg.local.default_location.clone(); }
        let job_id = self.new_job(&mut g, "import", None);
        let Some(loc) = self.location_by_key(&g, &key).map(|(_, l)| l) else {
            let msg = format!("读取日志实例 {} 的本地日志失败：logscenter.errors.unknownLocation {{\"location\":\"{}\"}}", key, key);
            return self.finish_import_error(&mut g, &job_id, &msg);
        };
        if file_data.is_empty() {
            return self.finish_import_error(&mut g, &job_id, "zip: not a valid zip file");
        }
        let zip_entries = match read_zip(&file_data) {
            Ok(z) => z,
            Err(e) => return self.finish_import_error(&mut g, &job_id, &e),
        };
        let root = resolve_location_root(&self.data_dir, &loc.root);
        if root.is_empty() {
            return self.finish_import_error(&mut g, &job_id, "保存位置目录无效");
        }
        let old_cat = read_catalog(&root);
        for (name, _) in &zip_entries {
            let clean = name.replace('\\', "/");
            let mut parts: Vec<&str> = Vec::new();
            for p in clean.split('/') {
                if p.is_empty() || p == "." { continue; }
                if p == ".." { return self.finish_import_error(&mut g, &job_id, &format!("invalid backup path: {}", name)); }
                parts.push(p);
            }
            if parts.is_empty() || clean.starts_with('/') || clean.contains("../") {
                return self.finish_import_error(&mut g, &job_id, &format!("invalid backup path: {}", name));
            }
        }
        let mut manifest_version: i64 = 0;
        let mut has_manifest = false;
        for (name, data) in &zip_entries {
            if name == "loghub-backup.json" {
                has_manifest = true;
                if let Ok(v) = serde_json::from_slice::<Value>(data) {
                    manifest_version = v.get("version").and_then(|x| x.as_i64()).unwrap_or(0);
                }
                break;
            }
        }
        if has_manifest && manifest_version != 0 && manifest_version != 1 {
            return self.finish_import_error(&mut g, &job_id, "unsupported backup version");
        }
        if ensure_dir_secure(&root).is_err() {
            return self.finish_import_error(&mut g, &job_id, "保存目录不可写");
        }
        let mut data_files = 0i64;
        let mut records_imported = 0i64;
        let mut records_skipped = 0i64;
        let mut bytes_total = 0i64;
        let mut current_file = String::new();
        let mut current_stream = String::new();
        for (name, data) in &zip_entries {
            if name.ends_with('/') || name == "loghub-backup.json" { continue; }
            let clean = name.replace('\\', "/");
            let mut rel_parts: Vec<&str> = Vec::new();
            for p in clean.split('/') {
                if p.is_empty() || p == "." { continue; }
                if p == ".." { return self.finish_import_error(&mut g, &job_id, &format!("invalid backup path: {}", name)); }
                rel_parts.push(p);
            }
            let rel = rel_parts.join("/");
            let target = Path::new(&root).join(&rel);
            if let Err(e) = write_file_atomic(&target.to_string_lossy(), data, 0o600) {
                return self.finish_import_error(&mut g, &job_id, &format!("保存导入文件失败：{}", e));
            }
            let is_ndjson = rel.ends_with(".ndjson");
            let is_zst = rel.ends_with(".ndjson.zst");
            if is_ndjson || is_zst {
                data_files += 1;
                let raw = if is_zst { zstd_decompress(data).unwrap_or_else(|_| data.clone()) } else { data.clone() };
                bytes_total += raw.len() as i64;
                for line in raw.split(|b| *b == b'\n') {
                    let line = line.iter().copied().skip_while(|b| b.is_ascii_whitespace()).collect::<Vec<u8>>();
                    let line = line.iter().rev().skip_while(|b| b.is_ascii_whitespace()).copied().collect::<Vec<u8>>().into_iter().rev().collect::<Vec<u8>>();
                    if line.is_empty() { continue; }
                    if serde_json::from_slice::<Record>(&line).is_ok() { records_imported += 1; } else { records_skipped += 1; }
                }
                current_file = rel;
            }
        }
        let mut new_cat = read_catalog(&root).unwrap_or_else(|| Catalog::new(&loc.key));
        if let Some(old) = &old_cat {
            for (k, ent) in &old.streams {
                if new_cat.streams.contains_key(k) { continue; }
                let dir_part = Path::new(&ent.manifest_path).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
                if Path::new(&root).join(&dir_part).join("manifest.json").exists() {
                    new_cat.streams.insert(k.clone(), ent.clone());
                }
            }
        }
        let mut cat = new_cat;
        cat.location_key = loc.key.clone();
        let _ = write_catalog(&root, &mut cat);
        if !current_file.is_empty() {
            for ent in cat.streams.values() {
                let dir_part = Path::new(&ent.manifest_path).parent().map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_default();
                if current_file == ent.active_file_path || current_file.starts_with(&format!("{}/", dir_part)) {
                    current_stream = ent.stream.clone();
                    if current_file == ent.active_file_path { break; }
                }
            }
            if current_stream.is_empty() {
                let parts: Vec<&str> = current_file.split('/').collect();
                if parts.len() >= 2 { current_stream = parts[parts.len() - 2].to_string(); }
            }
        }
        self.load_disk_sequences(&mut g);
        if let Some(j) = g.jobs.get_mut(&job_id) {
            j.progress = JobProgress {
                phase: "importing".into(),
                files_total: data_files,
                files_processed: data_files,
                bytes_total,
                bytes_processed: bytes_total,
                current_file,
                current_stream,
                records_imported,
                records_skipped,
                errors: 0,
            };
            j.result = JobResult { files: data_files, bytes: 0, records_imported };
            j.status = "done".into();
            j.finished = true;
            j.updated_at = now_ns();
        }
        json!({"jobId": job_id, "ret": 0})
    }

    pub fn backup_job_get(&self, id: &str) -> Value {
        let g = self.inner.lock();
        match g.jobs.get(id) {
            Some(j) => json!({"job": self.job_snapshot(j), "ret": 0}),
            None => json!({"msg": "备份任务不存在", "ret": 1}),
        }
    }

    pub fn backup_job_delete(&self, id: &str) -> Value {
        let mut g = self.inner.lock();
        let Some(j) = g.jobs.get_mut(id) else { return json!({"msg": "备份任务不存在", "ret": 1}); };
        if !j.finished {
            j.finished = true;
            j.status = "canceled".into();
            j.updated_at = now_ns();
        }
        json!({"ret": 0})
    }

    pub fn backup_job_download(&self, id: &str) -> DownloadResponse {
        let g = self.inner.lock();
        let Some(j) = g.jobs.get(id) else { return DownloadResponse::Json(json!({"msg": "备份任务不存在", "ret": 1})); };
        if j.job_type != "export" && j.job_type != "storage-export" {
            return DownloadResponse::Json(json!({"msg": "备份任务不存在", "ret": 1}));
        }
        if j.status != "done" || j.download.is_none() {
            return DownloadResponse::Json(json!({"msg": "备份任务不存在", "ret": 1}));
        }
        let name = if j.download_name.is_empty() { "logscenter-backup.zip".to_string() } else { j.download_name.clone() };
        DownloadResponse::Zip(name, j.download.clone().unwrap_or_default())
    }
}

pub enum DownloadResponse {
    Json(Value),
    Zip(String, Vec<u8>),
}
