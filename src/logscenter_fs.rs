//! LogsCenter on-disk NDJSON segment store, LKCF-compatible manifest/catalog
//! metadata, zstd compression (via system libzstd) and ZIP helpers.
use chrono::{Local, SecondsFormat, TimeZone};
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::raw::{c_int, c_void};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

pub const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct MemoryConfig {
    #[serde(rename = "Enabled")]
    pub enabled: bool,
    #[serde(rename = "DefaultMaxEntries")]
    pub default_max_entries: i64,
    #[serde(rename = "MaxMessageBytes")]
    pub max_message_bytes: i64,
    #[serde(rename = "MaxFieldsBytes")]
    pub max_fields_bytes: i64,
    #[serde(rename = "MaxLineBytes")]
    pub max_line_bytes: i64,
}
impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_max_entries: 256,
            max_message_bytes: 8192,
            max_fields_bytes: 16384,
            max_line_bytes: 32768,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct LocationConfig {
    #[serde(rename = "SealedSegmentCompression", skip_serializing_if = "Option::is_none")]
    pub sealed_segment_compression: Option<String>,
    #[serde(rename = "Enabled")]
    pub enabled: bool,
    #[serde(rename = "Key")]
    pub key: String,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Root")]
    pub root: String,
    #[serde(rename = "MaxFileSizeMB")]
    pub max_file_size_mb: i64,
    #[serde(rename = "MaxRecordsPerFile")]
    pub max_records_per_file: i64,
    #[serde(rename = "MaxOpenWriters")]
    pub max_open_writers: i64,
    #[serde(rename = "WriterBufferSizeKB")]
    pub writer_buffer_size_kb: i64,
    #[serde(rename = "MaxQueueRecords")]
    pub max_queue_records: i64,
    #[serde(rename = "MaxQueueBytesMB")]
    pub max_queue_bytes_mb: i64,
    #[serde(rename = "MaxQueueRecordsPerStream")]
    pub max_queue_records_per_stream: i64,
    #[serde(rename = "MaxQueueBytesPerStreamMB")]
    pub max_queue_bytes_per_stream_mb: i64,
    #[serde(rename = "DropPolicy")]
    pub drop_policy: String,
    #[serde(rename = "FlushIntervalSeconds")]
    pub flush_interval_seconds: i64,
    #[serde(rename = "FlushBytesKB")]
    pub flush_bytes_kb: i64,
    #[serde(rename = "IdleCloseAfterSeconds")]
    pub idle_close_after_seconds: i64,
    #[serde(rename = "DefaultRetentionDays")]
    pub default_retention_days: i64,
    #[serde(rename = "MaxTotalSizeMB")]
    pub max_total_size_mb: i64,
    #[serde(rename = "CleanupTargetSizeMB")]
    pub cleanup_target_size_mb: i64,
    #[serde(rename = "MinFreeSpaceMB")]
    pub min_free_space_mb: i64,
    #[serde(rename = "QueryEnabled")]
    pub query_enabled: bool,
    #[serde(rename = "ExactTotalEnabled")]
    pub exact_total_enabled: bool,
    #[serde(rename = "ExactTotalMaxFiles")]
    pub exact_total_max_files: i64,
}
impl Default for LocationConfig {
    fn default() -> Self {
        Self {
            sealed_segment_compression: None,
            enabled: false,
            key: String::new(),
            name: String::new(),
            root: String::new(),
            max_file_size_mb: 0,
            max_records_per_file: 0,
            max_open_writers: 0,
            writer_buffer_size_kb: 0,
            max_queue_records: 0,
            max_queue_bytes_mb: 0,
            max_queue_records_per_stream: 0,
            max_queue_bytes_per_stream_mb: 0,
            drop_policy: String::new(),
            flush_interval_seconds: 0,
            flush_bytes_kb: 0,
            idle_close_after_seconds: 0,
            default_retention_days: 0,
            max_total_size_mb: 0,
            cleanup_target_size_mb: 0,
            min_free_space_mb: 0,
            query_enabled: false,
            exact_total_enabled: true,
            exact_total_max_files: 0,
        }
    }
}

pub fn default_location() -> LocationConfig {
    LocationConfig {
        sealed_segment_compression: None,
        enabled: false,
        key: "default".into(),
        name: "Default".into(),
        root: "logs".into(),
        max_file_size_mb: 10,
        max_records_per_file: 100000,
        max_open_writers: 64,
        writer_buffer_size_kb: 16,
        max_queue_records: 1000,
        max_queue_bytes_mb: 32,
        max_queue_records_per_stream: 1000,
        max_queue_bytes_per_stream_mb: 8,
        drop_policy: "drop_oldest".into(),
        flush_interval_seconds: 1,
        flush_bytes_kb: 64,
        idle_close_after_seconds: 60,
        default_retention_days: 30,
        max_total_size_mb: 512,
        cleanup_target_size_mb: 450,
        min_free_space_mb: 256,
        query_enabled: true,
        exact_total_enabled: true,
        exact_total_max_files: 200,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalConfig {
    #[serde(rename = "Enabled")]
    pub enabled: bool,
    #[serde(rename = "DefaultLocation")]
    pub default_location: String,
    #[serde(rename = "ShutdownDrainTimeoutSeconds")]
    pub shutdown_drain_timeout_seconds: i64,
    #[serde(rename = "ShutdownFinalSync")]
    pub shutdown_final_sync: bool,
    #[serde(rename = "RetentionCheckIntervalHours")]
    pub retention_check_interval_hours: i64,
    #[serde(rename = "RetentionCheckJitterMinutes")]
    pub retention_check_jitter_minutes: i64,
    #[serde(rename = "CleanupMaxFilesPerRun")]
    pub cleanup_max_files_per_run: i64,
    #[serde(rename = "CleanupMaxDurationSeconds")]
    pub cleanup_max_duration_seconds: i64,
    #[serde(rename = "Locations")]
    pub locations: Vec<LocationConfig>,
}
impl Default for LocalConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_location: "default".into(),
            shutdown_drain_timeout_seconds: 10,
            shutdown_final_sync: true,
            retention_check_interval_hours: 6,
            retention_check_jitter_minutes: 30,
            cleanup_max_files_per_run: 200,
            cleanup_max_duration_seconds: 0,
            locations: vec![default_location()],
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct QueryConfig {
    #[serde(rename = "MaxQueryLimit")]
    pub max_query_limit: i64,
    #[serde(rename = "DefaultRecentLimit")]
    pub default_recent_limit: i64,
    #[serde(rename = "MaxScanFiles")]
    pub max_scan_files: i64,
    #[serde(rename = "KeywordMaxLength")]
    pub keyword_max_length: i64,
    #[serde(rename = "IncludeArchiveInQuery")]
    pub include_archive_in_query: bool,
}
impl Default for QueryConfig {
    fn default() -> Self {
        Self {
            max_query_limit: 1000,
            default_recent_limit: 100,
            max_scan_files: 200,
            keyword_max_length: 128,
            include_archive_in_query: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ExportConfig {
    #[serde(rename = "MaxExportRangeDays")]
    pub max_export_range_days: i64,
    #[serde(rename = "MaxExportRecords")]
    pub max_export_records: i64,
    #[serde(rename = "MaxExportSizeMB")]
    pub max_export_size_mb: i64,
    #[serde(rename = "ExportTimeoutSeconds")]
    pub export_timeout_seconds: i64,
    #[serde(rename = "MaxConcurrentExports")]
    pub max_concurrent_exports: i64,
}
impl Default for ExportConfig {
    fn default() -> Self {
        Self {
            max_export_range_days: 31,
            max_export_records: 200000,
            max_export_size_mb: 256,
            export_timeout_seconds: 300,
            max_concurrent_exports: 2,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ArchiveConfig {
    #[serde(rename = "Enabled")]
    pub enabled: bool,
    #[serde(rename = "CompressAfterDays")]
    pub compress_after_days: i64,
    #[serde(rename = "DefaultRetentionDays")]
    pub default_retention_days: i64,
    #[serde(rename = "ExternalEnabled")]
    pub external_enabled: bool,
    #[serde(rename = "ExternalBackend")]
    pub external_backend: String,
    #[serde(rename = "ExternalEndpoint")]
    pub external_endpoint: String,
    #[serde(rename = "KeepLocalAfterUploadDays")]
    pub keep_local_after_upload_days: i64,
    #[serde(rename = "DeleteLocalAfterUpload")]
    pub delete_local_after_upload: bool,
    #[serde(rename = "UploadRetryMax")]
    pub upload_retry_max: i64,
}
impl Default for ArchiveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            compress_after_days: 7,
            default_retention_days: 90,
            external_enabled: false,
            external_backend: "webdav".into(),
            external_endpoint: String::new(),
            keep_local_after_upload_days: 7,
            delete_local_after_upload: false,
            upload_retry_max: 3,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteConfig {
    #[serde(rename = "Enabled")]
    pub enabled: bool,
    #[serde(rename = "Type")]
    pub remote_type: String,
    #[serde(rename = "Endpoint")]
    pub endpoint: String,
    #[serde(rename = "QueryEnabled")]
    pub query_enabled: bool,
}
impl Default for RemoteConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            remote_type: "loki".into(),
            endpoint: String::new(),
            query_enabled: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct LogsCenterConfig {
    #[serde(rename = "ConfigVersion")]
    pub config_version: i64,
    #[serde(rename = "TimeZone")]
    pub time_zone: String,
    #[serde(rename = "Memory")]
    pub memory: MemoryConfig,
    #[serde(rename = "Local")]
    pub local: LocalConfig,
    #[serde(rename = "Query")]
    pub query: QueryConfig,
    #[serde(rename = "Export")]
    pub export: ExportConfig,
    #[serde(rename = "Archive")]
    pub archive: ArchiveConfig,
    #[serde(rename = "Remote")]
    pub remote: RemoteConfig,
}
impl Default for LogsCenterConfig {
    fn default() -> Self {
        Self {
            config_version: 1,
            time_zone: "local".into(),
            memory: MemoryConfig::default(),
            local: LocalConfig::default(),
            query: QueryConfig::default(),
            export: ExportConfig::default(),
            archive: ArchiveConfig::default(),
            remote: RemoteConfig::default(),
        }
    }
}

pub fn normalize_location(loc: &mut LocationConfig) {
    if loc.max_file_size_mb <= 0 {
        loc.max_file_size_mb = 10;
    }
    if loc.max_records_per_file <= 0 {
        loc.max_records_per_file = 100000;
    }
    if loc.max_open_writers <= 0 {
        loc.max_open_writers = 64;
    }
    if loc.writer_buffer_size_kb <= 0 {
        loc.writer_buffer_size_kb = 16;
    }
    if loc.max_queue_records <= 0 {
        loc.max_queue_records = 1000;
    }
    if loc.max_queue_bytes_mb <= 0 {
        loc.max_queue_bytes_mb = 32;
    }
    if loc.max_queue_records_per_stream <= 0 {
        loc.max_queue_records_per_stream = 1000;
    }
    if loc.max_queue_bytes_per_stream_mb <= 0 {
        loc.max_queue_bytes_per_stream_mb = 8;
    }
    if loc.drop_policy.trim().is_empty() {
        loc.drop_policy = "drop_oldest".into();
    }
    if loc.flush_interval_seconds <= 0 {
        loc.flush_interval_seconds = 1;
    }
    if loc.flush_bytes_kb <= 0 {
        loc.flush_bytes_kb = 64;
    }
    if loc.idle_close_after_seconds <= 0 {
        loc.idle_close_after_seconds = 60;
    }
    if loc.default_retention_days <= 0 {
        loc.default_retention_days = 30;
    }
    if loc.max_total_size_mb <= 0 {
        loc.max_total_size_mb = 512;
    }
    if loc.cleanup_target_size_mb <= 0 || loc.cleanup_target_size_mb >= loc.max_total_size_mb {
        loc.cleanup_target_size_mb = ((loc.max_total_size_mb as f64) * 0.8) as i64;
    }
    if loc.min_free_space_mb <= 0 {
        loc.min_free_space_mb = 256;
    }
    if loc.exact_total_max_files <= 0 {
        loc.exact_total_max_files = 200;
    }
}

pub fn ensure_config_defaults(c: &mut LogsCenterConfig) {
    if c.config_version == 0 {
        c.config_version = 1;
    }
    if c.time_zone.trim().is_empty() {
        c.time_zone = "local".into();
    }
    if c.memory.default_max_entries <= 0 {
        c.memory.default_max_entries = 256;
    }
    if c.memory.max_message_bytes <= 0 {
        c.memory.max_message_bytes = 8192;
    }
    if c.memory.max_fields_bytes <= 0 {
        c.memory.max_fields_bytes = 16384;
    }
    if c.memory.max_line_bytes <= 0 {
        c.memory.max_line_bytes = 32768;
    }
    if c.local.default_location.is_empty() {
        c.local.default_location = "default".into();
    }
    if c.local.shutdown_drain_timeout_seconds <= 0 {
        c.local.shutdown_drain_timeout_seconds = 10;
    }
    if c.local.retention_check_interval_hours <= 0 {
        c.local.retention_check_interval_hours = 6;
    }
    if c.local.cleanup_max_files_per_run <= 0 {
        c.local.cleanup_max_files_per_run = 200;
    }
    if c.local.locations.is_empty() {
        c.local.locations = vec![default_location()];
    }
    for l in c.local.locations.iter_mut() {
        normalize_location(l);
    }
    if c.query.max_query_limit <= 0 {
        c.query.max_query_limit = 1000;
    }
    if c.query.default_recent_limit <= 0 {
        c.query.default_recent_limit = 100;
    }
    if c.query.max_scan_files <= 0 {
        c.query.max_scan_files = 200;
    }
    if c.query.keyword_max_length <= 0 {
        c.query.keyword_max_length = 128;
    }
    if c.export.max_export_range_days <= 0 {
        c.export.max_export_range_days = 31;
    }
    if c.export.max_export_records <= 0 {
        c.export.max_export_records = 200000;
    }
    if c.export.max_export_size_mb <= 0 {
        c.export.max_export_size_mb = 256;
    }
    if c.export.export_timeout_seconds <= 0 {
        c.export.export_timeout_seconds = 300;
    }
    if c.export.max_concurrent_exports <= 0 {
        c.export.max_concurrent_exports = 2;
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct StreamConfig {
    #[serde(rename = "stream")]
    pub stream: String,
    #[serde(rename = "module")]
    pub module: String,
    #[serde(rename = "type")]
    pub stream_type: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
    #[serde(rename = "ownerKey", skip_serializing_if = "String::is_empty")]
    pub owner_key: String,
    #[serde(rename = "parentKey", skip_serializing_if = "String::is_empty")]
    pub parent_key: String,
    #[serde(rename = "localPathName", skip_serializing_if = "String::is_empty")]
    pub local_path_name: String,
    #[serde(rename = "localEnabled")]
    pub local_enabled: bool,
    #[serde(rename = "locationKey", skip_serializing_if = "String::is_empty")]
    pub location_key: String,
    #[serde(rename = "historyLocationKeys", skip_serializing_if = "Vec::is_empty")]
    pub history_location_keys: Vec<String>,
    #[serde(rename = "memoryMaxEntries", skip_serializing_if = "is_zero_i64")]
    pub memory_max_entries: i64,
    #[serde(rename = "retentionDays", skip_serializing_if = "is_zero_i64")]
    pub retention_days: i64,
    #[serde(rename = "archiveEnabled", skip_serializing_if = "is_false")]
    pub archive_enabled: bool,
    #[serde(rename = "status", skip_serializing_if = "String::is_empty")]
    pub status: String,
    #[serde(rename = "tags", skip_serializing_if = "Option::is_none")]
    pub tags: Option<serde_json::Map<String, Value>>,
}
impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            stream: String::new(),
            module: String::new(),
            stream_type: String::new(),
            display_name: String::new(),
            owner_key: String::new(),
            parent_key: String::new(),
            local_path_name: String::new(),
            local_enabled: false,
            location_key: String::new(),
            history_location_keys: Vec::new(),
            memory_max_entries: 0,
            retention_days: 0,
            archive_enabled: false,
            status: String::new(),
            tags: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Record {
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub ts: i64,
    #[serde(default)]
    pub stream: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub module: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub level: String,
    #[serde(default)]
    pub msg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Value>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RecordDto {
    pub seq: String,
    #[serde(rename = "tsNs")]
    pub ts_ns: String,
    #[serde(rename = "tsMs")]
    pub ts_ms: i64,
    pub time: String,
    pub stream: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub module: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub level: String,
    pub msg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<Value>,
    pub source: String,
}

pub fn record_dto(rec: &Record, source: &str) -> RecordDto {
    let dt = Local.timestamp_nanos(rec.ts);
    let time = dt.to_rfc3339_opts(SecondsFormat::AutoSi, false);
    RecordDto {
        seq: rec.seq.to_string(),
        ts_ns: rec.ts.to_string(),
        ts_ms: rec.ts / 1_000_000,
        time,
        stream: rec.stream.clone(),
        module: rec.module.clone(),
        level: rec.level.clone(),
        msg: rec.msg.clone(),
        fields: rec.fields.clone(),
        source: source.to_string(),
    }
}

pub fn local_date_from_ts(ts: i64) -> String {
    Local.timestamp_nanos(ts).format("%Y-%m-%d").to_string()
}

pub fn now_ns() -> i64 {
    chrono::Utc::now().timestamp_nanos_opt().unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0)
    })
}

pub fn random_alpha_num(n: usize, chars: &[u8]) -> String {
    let mut bytes = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| chars[(*b as usize) % chars.len()] as char).collect()
}

pub fn random_location_key() -> String {
    random_alpha_num(16, b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
}

pub fn random_alpha_num_lower(n: usize) -> String {
    random_alpha_num(n, b"abcdefghijklmnopqrstuvwxyz0123456789")
}

pub fn valid_location_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 128 {
        return false;
    }
    key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

pub fn valid_compression(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "" | "none" | "zstd")
}

pub fn clean_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Prefix(pre) => out.push(pre.as_os_str()),
            Component::RootDir => out.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

pub fn resolve_location_root(data_dir: &Path, root: &str) -> String {
    let r = root.trim();
    if r.is_empty() {
        return String::new();
    }
    let p = PathBuf::from(r);
    let joined = if p.is_absolute() { p } else { data_dir.join(p) };
    clean_path(&joined).to_string_lossy().to_string()
}

pub fn safe_path_segment(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() || t == "." || t == ".." {
        return String::new();
    }
    t.replace('\\', "_").replace('/', "_").replace('\0', "_")
}

pub fn stream_rel_dir(s: &StreamConfig) -> String {
    let module = {
        let m = safe_path_segment(&s.module);
        if m.is_empty() { "_unknown".to_string() } else { m }
    };
    let mut name = s.local_path_name.trim().to_string();
    if name.is_empty() {
        name = s.stream.clone();
    }
    name = name.replace('\\', "/");
    let mut clean: Vec<String> = Vec::new();
    for p in name.split('/') {
        if p.is_empty() || p == "." {
            continue;
        }
        if p == ".." {
            clean.clear();
            break;
        }
        let seg = safe_path_segment(p);
        if !seg.is_empty() {
            clean.push(seg);
        }
    }
    if clean.is_empty() {
        clean.push(safe_path_segment(&s.stream));
    }
    if clean.first().map(|x| x == &module).unwrap_or(false) {
        clean.join("/")
    } else {
        format!("{}/{}", module, clean.join("/"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Catalog {
    #[serde(default = "default_one")]
    pub version: i64,
    #[serde(rename = "locationKey", default)]
    pub location_key: String,
    #[serde(default)]
    pub streams: BTreeMap<String, CatalogStream>,
}
fn default_one() -> i64 { 1 }
impl Catalog {
    pub fn new(location_key: &str) -> Self {
        Self { version: 1, location_key: location_key.to_string(), streams: BTreeMap::new() }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct CatalogStream {
    #[serde(default)]
    pub stream: String,
    #[serde(rename = "manifestPath", default)]
    pub manifest_path: String,
    #[serde(rename = "activeFilePath", default)]
    pub active_file_path: String,
    #[serde(rename = "lastSeq", default)]
    pub last_seq: u64,
    #[serde(rename = "localBytes", default)]
    pub local_bytes: i64,
    #[serde(rename = "localFileCount", default)]
    pub local_file_count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    #[serde(default = "default_one")]
    pub version: i64,
    #[serde(default)]
    pub stream: String,
    #[serde(rename = "activeFile", default = "default_active_file")]
    pub active_file: String,
    #[serde(rename = "activeFormatVersion", default = "default_one")]
    pub active_format_version: i64,
    #[serde(rename = "activeDate", default)]
    pub active_date: String,
    #[serde(rename = "activeStartTs", default)]
    pub active_start_ts: i64,
    #[serde(rename = "activeEndTs", default)]
    pub active_end_ts: i64,
    #[serde(rename = "activeRecords", default)]
    pub active_records: i64,
    #[serde(rename = "activeSize", default)]
    pub active_size: i64,
    #[serde(rename = "lastSeq", default)]
    pub last_seq: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub segments: Vec<Segment>,
}
fn default_active_file() -> String { "current.ndjson".into() }

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Segment {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "formatVersion", default = "default_one")]
    pub format_version: i64,
    #[serde(rename = "startTs", default)]
    pub start_ts: i64,
    #[serde(rename = "endTs", default)]
    pub end_ts: i64,
    #[serde(rename = "timeZone", default)]
    pub time_zone: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub records: i64,
    #[serde(rename = "lastSeq", default)]
    pub last_seq: u64,
    #[serde(rename = "statsVerified", default)]
    pub stats_verified: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub compressed: bool,
    #[serde(rename = "rawSize", default, skip_serializing_if = "is_zero_i64")]
    pub raw_size: i64,
    #[serde(rename = "contentDigest", default, skip_serializing_if = "String::is_empty")]
    pub content_digest: String,
}

pub fn new_manifest(stream: &str) -> Manifest {
    Manifest {
        version: 1,
        stream: stream.to_string(),
        active_file: "current.ndjson".into(),
        active_format_version: 1,
        active_date: String::new(),
        active_start_ts: 0,
        active_end_ts: 0,
        active_records: 0,
        active_size: 0,
        last_seq: 0,
        segments: Vec::new(),
    }
}

pub fn ensure_dir_secure(path: &str) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    Ok(())
}

pub fn write_file_atomic(path: &str, data: &[u8], mode: u32) -> Result<(), String> {
    let p = Path::new(path);
    if let Some(parent) = p.parent() {
        ensure_dir_secure(&parent.to_string_lossy())?;
    }
    let tmp = format!("{}.tmp-{}", path, random_alpha_num_lower(6));
    fs::write(&tmp, data).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })
}

pub fn read_catalog(root: &str) -> Option<Catalog> {
    for name in ["catalog.json", "catalog.json.bak"] {
        let p = Path::new(root).join(name);
        if let Ok(b) = fs::read(&p) {
            if let Ok(mut cat) = serde_json::from_slice::<Catalog>(&b) {
                if cat.version == 0 {
                    cat.version = 1;
                }
                return Some(cat);
            }
        }
    }
    None
}

pub fn write_catalog(root: &str, cat: &mut Catalog) -> Result<(), String> {
    if cat.version == 0 {
        cat.version = 1;
    }
    let mut b = serde_json::to_vec_pretty(cat).map_err(|e| e.to_string())?;
    b.push(b'\n');
    write_file_atomic(&Path::new(root).join("catalog.json").to_string_lossy(), &b, 0o600)?;
    write_file_atomic(&Path::new(root).join("catalog.json.bak").to_string_lossy(), &b, 0o600)?;
    Ok(())
}

pub fn load_manifest(dir: &str, stream: &str) -> Manifest {
    for name in ["manifest.json", "manifest.json.bak"] {
        let p = Path::new(dir).join(name);
        if let Ok(b) = fs::read(&p) {
            if let Ok(mut man) = serde_json::from_slice::<Manifest>(&b) {
                if man.version == 0 {
                    man.version = 1;
                }
                if man.stream.is_empty() {
                    man.stream = stream.to_string();
                }
                if man.active_file.is_empty() {
                    man.active_file = "current.ndjson".into();
                }
                if man.active_format_version == 0 {
                    man.active_format_version = 1;
                }
                return man;
            }
        }
    }
    let mut man = new_manifest(stream);
    let cur = Path::new(dir).join(&man.active_file);
    if let Ok(st) = fs::metadata(&cur) {
        if st.is_file() {
            let mtime = st.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_nanos() as i64).unwrap_or(0);
            man.active_date = local_date_from_ts(mtime);
            man.active_size = st.len() as i64;
            if let Ok(recs) = read_records_file(&cur.to_string_lossy(), false) {
                man.active_records = recs.len() as i64;
                if let (Some(first), Some(last)) = (recs.first(), recs.last()) {
                    man.active_start_ts = first.ts;
                    man.active_end_ts = last.ts;
                    man.last_seq = last.seq;
                }
            }
        }
    }
    man
}

pub fn write_manifest(dir: &str, man: &mut Manifest) -> Result<(), String> {
    if man.version == 0 {
        man.version = 1;
    }
    if man.active_file.is_empty() {
        man.active_file = "current.ndjson".into();
    }
    let mut b = serde_json::to_vec_pretty(man).map_err(|e| e.to_string())?;
    b.push(b'\n');
    write_file_atomic(&Path::new(dir).join("manifest.json").to_string_lossy(), &b, 0o600)?;
    write_file_atomic(&Path::new(dir).join("manifest.json.bak").to_string_lossy(), &b, 0o600)?;
    Ok(())
}

// ---------------- zstd via system libzstd (dlopen, no extra crate) ----------------
#[repr(C)]
struct ZstdInBuffer {
    src: *const c_void,
    size: usize,
    pos: usize,
}
#[repr(C)]
struct ZstdOutBuffer {
    dst: *mut c_void,
    size: usize,
    pos: usize,
}
type ZstdCompressFn = unsafe extern "C" fn(*mut c_void, usize, *const c_void, usize, c_int) -> usize;
type ZstdCompressBoundFn = unsafe extern "C" fn(usize) -> usize;
type ZstdIsErrorFn = unsafe extern "C" fn(usize) -> u32;
type ZstdGetFrameContentSizeFn = unsafe extern "C" fn(*const c_void, usize) -> u64;
type ZstdDecompressFn = unsafe extern "C" fn(*mut c_void, usize, *const c_void, usize) -> usize;
type ZstdCreateDStreamFn = unsafe extern "C" fn() -> *mut c_void;
type ZstdInitDStreamFn = unsafe extern "C" fn(*mut c_void) -> usize;
type ZstdDecompressStreamFn = unsafe extern "C" fn(*mut c_void, *mut ZstdOutBuffer, *mut ZstdInBuffer) -> usize;
type ZstdFreeDStreamFn = unsafe extern "C" fn(*mut c_void) -> usize;

struct ZstdLib {
    _handle: *mut c_void,
    compress: ZstdCompressFn,
    compress_bound: ZstdCompressBoundFn,
    is_error: ZstdIsErrorFn,
    get_frame_content_size: ZstdGetFrameContentSizeFn,
    decompress: ZstdDecompressFn,
    create_dstream: ZstdCreateDStreamFn,
    init_dstream: ZstdInitDStreamFn,
    decompress_stream: ZstdDecompressStreamFn,
    free_dstream: ZstdFreeDStreamFn,
}
unsafe impl Send for ZstdLib {}
unsafe impl Sync for ZstdLib {}

static ZSTD_LIB: OnceLock<Option<ZstdLib>> = OnceLock::new();

fn load_zstd() -> Option<&'static ZstdLib> {
    ZSTD_LIB
        .get_or_init(|| unsafe {
            let handle = libc::dlopen(b"libzstd.so.1\0".as_ptr() as *const i8, libc::RTLD_NOW);
            if handle.is_null() {
                return None;
            }
            macro_rules! sym {
                ($name:literal, $ty:ty) => {{
                    let c = CString::new($name).ok()?;
                    let p = libc::dlsym(handle, c.as_ptr());
                    if p.is_null() {
                        return None;
                    }
                    std::mem::transmute::<*mut c_void, $ty>(p)
                }};
            }
            Some(ZstdLib {
                _handle: handle,
                compress: sym!("ZSTD_compress", ZstdCompressFn),
                compress_bound: sym!("ZSTD_compressBound", ZstdCompressBoundFn),
                is_error: sym!("ZSTD_isError", ZstdIsErrorFn),
                get_frame_content_size: sym!("ZSTD_getFrameContentSize", ZstdGetFrameContentSizeFn),
                decompress: sym!("ZSTD_decompress", ZstdDecompressFn),
                create_dstream: sym!("ZSTD_createDStream", ZstdCreateDStreamFn),
                init_dstream: sym!("ZSTD_initDStream", ZstdInitDStreamFn),
                decompress_stream: sym!("ZSTD_decompressStream", ZstdDecompressStreamFn),
                free_dstream: sym!("ZSTD_freeDStream", ZstdFreeDStreamFn),
            })
        })
        .as_ref()
}

pub fn zstd_compress(data: &[u8]) -> Result<Vec<u8>, String> {
    let lib = load_zstd().ok_or_else(|| "libzstd unavailable".to_string())?;
    unsafe {
        let bound = (lib.compress_bound)(data.len());
        let mut out = vec![0u8; bound.max(1)];
        let n = (lib.compress)(out.as_mut_ptr() as *mut c_void, out.len(), data.as_ptr() as *const c_void, data.len(), 3);
        if (lib.is_error)(n) != 0 {
            return Err("zstd compress failed".into());
        }
        out.truncate(n);
        Ok(out)
    }
}

pub fn zstd_decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    let lib = load_zstd().ok_or_else(|| "libzstd unavailable".to_string())?;
    unsafe {
        let fcs = (lib.get_frame_content_size)(data.as_ptr() as *const c_void, data.len());
        if fcs != u64::MAX && fcs != u64::MAX - 1 {
            let size = fcs as usize;
            let mut out = vec![0u8; size.max(1)];
            let n = (lib.decompress)(out.as_mut_ptr() as *mut c_void, size, data.as_ptr() as *const c_void, data.len());
            if (lib.is_error)(n) != 0 {
                return Err("zstd decompress failed".into());
            }
            out.truncate(n);
            return Ok(out);
        }
        let ds = (lib.create_dstream)();
        if ds.is_null() {
            return Err("zstd dstream create failed".into());
        }
        let init = (lib.init_dstream)(ds);
        if (lib.is_error)(init) != 0 {
            (lib.free_dstream)(ds);
            return Err("zstd init failed".into());
        }
        let mut out = Vec::new();
        let mut inb = ZstdInBuffer { src: data.as_ptr() as *const c_void, size: data.len(), pos: 0 };
        let mut chunk = vec![0u8; 65536];
        loop {
            let mut outb = ZstdOutBuffer { dst: chunk.as_mut_ptr() as *mut c_void, size: chunk.len(), pos: 0 };
            let rc = (lib.decompress_stream)(ds, &mut outb, &mut inb);
            if (lib.is_error)(rc) != 0 {
                (lib.free_dstream)(ds);
                return Err("zstd stream decompress failed".into());
            }
            out.extend_from_slice(&chunk[..outb.pos]);
            if rc == 0 && inb.pos >= inb.size {
                break;
            }
            if outb.pos == 0 && inb.pos == inb.size {
                break;
            }
        }
        (lib.free_dstream)(ds);
        Ok(out)
    }
}

pub fn read_records_file(path: &str, compressed: bool) -> Result<Vec<Record>, String> {
    let data = fs::read(path).map_err(|e| e.to_string())?;
    let raw = if compressed || path.ends_with(".zst") {
        match zstd_decompress(&data) {
            Ok(v) => v,
            Err(e) => {
                // Tolerate raw NDJSON fallback if a .zst file was not actually compressed.
                return Err(e);
            }
        }
    } else {
        data
    };
    Ok(parse_ndjson_records(&raw))
}

pub fn parse_ndjson_records(raw: &[u8]) -> Vec<Record> {
    let mut out = Vec::new();
    for line in raw.split(|b| *b == b'\n') {
        let t = line.iter().position(|b| !b.is_ascii_whitespace());
        let Some(start) = t else { continue };
        let end = line.iter().rposition(|b| !b.is_ascii_whitespace()).map(|i| i + 1).unwrap_or(start + 1);
        let slice = &line[start..end.max(start + 1)];
        if let Ok(rec) = serde_json::from_slice::<Record>(slice) {
            out.push(rec);
        }
    }
    out
}

pub fn records_to_ndjson(records: &[Record]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in records {
        if let Ok(mut b) = serde_json::to_vec(r) {
            out.append(&mut b);
            out.push(b'\n');
        }
    }
    out
}

pub fn file_record_bytes(records: &[Record]) -> i64 {
    let mut n = 0i64;
    for r in records {
        if let Ok(b) = serde_json::to_vec(r) {
            n += (b.len() + 1) as i64;
        }
    }
    n
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

// ---------------- ZIP (store/deflate read, deflate/store write) ----------------
pub fn make_zip(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    let mut offset: u32 = 0;
    for (name, data) in entries {
        let name_b = name.as_bytes();
        let crc = crc32fast::hash(data);
        let mut comp = Vec::new();
        if !data.is_empty() {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            if enc.write_all(data).is_ok() {
                if let Ok(v) = enc.finish() {
                    comp = v;
                }
            }
        }
        let (method, payload): (u16, &[u8]) = if !data.is_empty() && comp.len() < data.len() {
            (8, &comp)
        } else {
            (0, data.as_slice())
        };
        let lh_off = out.len() as u32;
        out.extend_from_slice(&0x04034b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_b);
        out.extend_from_slice(payload);

        central.extend_from_slice(&0x02014b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&lh_off.to_le_bytes());
        central.extend_from_slice(name_b);
        offset += 30 + name_b.len() as u32 + payload.len() as u32;
        let _ = offset;
    }
    let central_off = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x06054b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
}

pub fn read_zip(buf: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    if buf.len() < 22 {
        return Err("zip: not a valid zip file".into());
    }
    let mut eocd: Option<usize> = None;
    let min = buf.len().saturating_sub(65557);
    let mut i = buf.len() - 22;
    loop {
        if buf[i..i + 4] == 0x06054b50u32.to_le_bytes() {
            eocd = Some(i);
            break;
        }
        if i == min { break; }
        i -= 1;
    }
    let eocd = eocd.ok_or_else(|| "zip: not a valid zip file".to_string())?;
    let count = u16::from_le_bytes([buf[eocd + 10], buf[eocd + 11]]) as usize;
    let mut p = u32::from_le_bytes([buf[eocd + 16], buf[eocd + 17], buf[eocd + 18], buf[eocd + 19]]) as usize;
    let mut out = Vec::new();
    for _ in 0..count {
        if p + 46 > buf.len() || buf[p..p + 4] != 0x02014b50u32.to_le_bytes() {
            return Err("zip: not a valid zip file".into());
        }
        let method = u16::from_le_bytes([buf[p + 10], buf[p + 11]]);
        let comp_size = u32::from_le_bytes([buf[p + 20], buf[p + 21], buf[p + 22], buf[p + 23]]) as usize;
        let name_len = u16::from_le_bytes([buf[p + 28], buf[p + 29]]) as usize;
        let extra_len = u16::from_le_bytes([buf[p + 30], buf[p + 31]]) as usize;
        let comment_len = u16::from_le_bytes([buf[p + 32], buf[p + 33]]) as usize;
        let lho = u32::from_le_bytes([buf[p + 42], buf[p + 43], buf[p + 44], buf[p + 45]]) as usize;
        if p + 46 + name_len > buf.len() {
            return Err("zip: not a valid zip file".into());
        }
        let name = String::from_utf8_lossy(&buf[p + 46..p + 46 + name_len]).to_string();
        if lho + 30 > buf.len() || buf[lho..lho + 4] != 0x04034b50u32.to_le_bytes() {
            return Err("zip: not a valid zip file".into());
        }
        let l_name_len = u16::from_le_bytes([buf[lho + 26], buf[lho + 27]]) as usize;
        let l_extra_len = u16::from_le_bytes([buf[lho + 28], buf[lho + 29]]) as usize;
        let data_start = lho + 30 + l_name_len + l_extra_len;
        if data_start + comp_size > buf.len() {
            return Err("zip: not a valid zip file".into());
        }
        let raw = &buf[data_start..data_start + comp_size];
        let data = match method {
            0 => raw.to_vec(),
            8 => {
                let mut dec = DeflateDecoder::new(raw);
                let mut v = Vec::new();
                dec.read_to_end(&mut v).map_err(|_| "zip: not a valid zip file".to_string())?;
                v
            }
            _ => return Err(format!("unsupported zip method {method}")),
        };
        out.push((name, data));
        p += 46 + name_len + extra_len + comment_len;
    }
    Ok(out)
}

pub struct FileStat {
    pub path: String,
    pub rel: String,
    pub size: i64,
    pub mtime_ms: i64,
}

pub fn walk_files(root: &str) -> Vec<FileStat> {
    let mut out = Vec::new();
    fn visit(root: &Path, dir: &Path, out: &mut Vec<FileStat>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                if ent.file_name().to_string_lossy().starts_with('.') && dir != root {
                    continue;
                }
                visit(root, &p, out);
            } else if let Ok(md) = fs::metadata(&p) {
                if md.is_file() {
                    let rel = p.strip_prefix(root).map(|x| x.to_string_lossy().replace('\\', "/")).unwrap_or_default();
                    let mtime_ms = md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis() as i64).unwrap_or(0);
                    out.push(FileStat { path: p.to_string_lossy().to_string(), rel, size: md.len() as i64, mtime_ms });
                }
            }
        }
    }
    let rp = Path::new(root);
    if rp.is_dir() {
        visit(rp, rp, &mut out);
    }
    out
}

pub fn location_used_bytes(root: &str) -> i64 {
    walk_files(root).iter().map(|f| f.size).sum()
}

pub fn migrate_directory(src: &str, dst: &str) {
    fn copy_dir(src: &Path, dst: &Path) {
        let _ = ensure_dir_secure(&dst.to_string_lossy());
        let Ok(rd) = fs::read_dir(src) else { return };
        for ent in rd.flatten() {
            let sp = ent.path();
            let dp = dst.join(ent.file_name());
            if sp.is_dir() {
                copy_dir(&sp, &dp);
            } else if let Ok(data) = fs::read(&sp) {
                let _ = write_file_atomic(&dp.to_string_lossy(), &data, 0o600);
            }
        }
    }
    copy_dir(Path::new(src), Path::new(dst));
}
