//! Cron / scheduled-task module (T6).
//!
//! Implements the restored-go G7 Cron API surface, cron expression parser,
//! scheduler/runtime (real shell, HTTP callweb, sleep, legacy command/webhook
//! and config-backup jobs), LKCF v2 persistence (`lucky_cron.lkcf`), boot
//! baseline detection, configured-timezone scheduling, logs and hot reload.

use crate::config::ConfigManager;
use crate::logs::LogStore;
use crate::util::random_key;
use chrono::{Datelike, Duration as ChronoDuration, Local, NaiveDate, NaiveDateTime, TimeZone, Timelike};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use notify::Watcher;
use tracing::warn;
use uuid::Uuid;

const CRON_MAX_LOGS: usize = 5000;
const CRON_DEFAULT_PAGE_SIZE: i64 = 10;

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

// ---------------------------------------------------------------------------
// Timezone handling (TZif reader for official IANA names + fixed offsets)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ZoneInfo {
    transitions: Vec<i64>,
    indices: Vec<u8>,
    offsets: Vec<i32>,
}

impl ZoneInfo {
    fn offset_at(&self, utc_secs: i64) -> i32 {
        if self.offsets.is_empty() {
            return 0;
        }
        let mut lo = 0usize;
        let mut hi = self.transitions.len();
        while lo < hi {
            let mid = (lo + hi) / 2;
            if self.transitions[mid] <= utc_secs {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return self.offsets[0];
        }
        let idx = *self.indices.get(lo - 1).unwrap_or(&0) as usize;
        *self.offsets.get(idx).unwrap_or(&self.offsets[0])
    }
}

fn be_u32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}
fn be_i32(data: &[u8], off: usize) -> Option<i32> {
    let b = data.get(off..off + 4)?;
    Some(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}
fn be_i64(data: &[u8], off: usize) -> Option<i64> {
    let b = data.get(off..off + 8)?;
    Some(i64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

fn parse_tzif_block(data: &[u8], start: usize, time_size: usize) -> Option<(ZoneInfo, usize)> {
    let timecnt = be_u32(data, start + 32)? as usize;
    let typecnt = be_u32(data, start + 36)? as usize;
    let charcnt = be_u32(data, start + 40)? as usize;
    let leapcnt = be_u32(data, start + 28)? as usize;
    let ttisstdcnt = be_u32(data, start + 24)? as usize;
    let ttisgmtcnt = be_u32(data, start + 20)? as usize;
    let mut pos = start + 44;
    let mut transitions = Vec::with_capacity(timecnt);
    for _ in 0..timecnt {
        let t = if time_size == 4 {
            be_i32(data, pos)? as i64
        } else {
            be_i64(data, pos)?
        };
        transitions.push(t);
        pos += time_size;
    }
    let indices = data.get(pos..pos + timecnt)?.to_vec();
    pos += timecnt;
    let mut offsets = Vec::with_capacity(typecnt);
    for _ in 0..typecnt {
        let off = be_i32(data, pos)?;
        offsets.push(off);
        pos += 6;
    }
    pos += charcnt;
    pos += leapcnt * (time_size + 4);
    pos += ttisstdcnt;
    pos += ttisgmtcnt;
    Some((ZoneInfo { transitions, indices, offsets }, pos))
}

fn parse_tzif(data: &[u8]) -> Option<ZoneInfo> {
    if data.len() < 44 || &data[0..4] != b"TZif" {
        return None;
    }
    let version = data[4];
    if version == b'2' || version == b'3' || version == b'4' {
        let (_, next) = parse_tzif_block(data, 0, 4)?;
        if next + 44 <= data.len() && &data[next..next + 4] == b"TZif" {
            let (zi, _) = parse_tzif_block(data, next, 8)?;
            return Some(zi);
        }
    }
    parse_tzif_block(data, 0, 4).map(|(z, _)| z)
}

static ZONE_CACHE: OnceLock<Mutex<HashMap<String, Option<Arc<ZoneInfo>>>>> = OnceLock::new();

fn load_zone(name: &str) -> Option<Arc<ZoneInfo>> {
    let cache = ZONE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(v) = cache.lock().get(name) {
        return v.clone();
    }
    let parsed = fs::read(format!("/usr/share/zoneinfo/{name}"))
        .ok()
        .and_then(|d| parse_tzif(&d))
        .map(Arc::new);
    cache.lock().insert(name.to_string(), parsed.clone());
    parsed
}

fn fixed_zone_offset(name: &str) -> Option<i32> {
    let n = name.trim();
    if n.is_empty() || n.eq_ignore_ascii_case("utc") || n.eq_ignore_ascii_case("gmt") || n == "Z" || n.eq_ignore_ascii_case("Etc/UTC") || n.eq_ignore_ascii_case("Etc/GMT") {
        return Some(0);
    }
    if let Some(rest) = n.strip_prefix("Etc/GMT") {
        if let Ok(h) = rest.parse::<i32>() {
            // IANA Etc/GMT-8 is UTC+8 (sign inverted).
            return Some(-h * 3600);
        }
    }
    let lower = n.to_ascii_lowercase();
    let rest = lower.strip_prefix("utc").or_else(|| lower.strip_prefix("gmt")).unwrap_or(&lower);
    if let Some(r) = rest.strip_prefix('+').or_else(|| rest.strip_prefix('-')) {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let (hh, mm) = if let Some((h, m)) = r.split_once(':') {
            (h.parse::<i32>().ok()?, m.parse::<i32>().ok()?)
        } else if r.len() == 4 {
            (r[0..2].parse::<i32>().ok()?, r[2..4].parse::<i32>().ok()?)
        } else {
            (r.parse::<i32>().ok()?, 0)
        };
        return Some(sign * (hh * 3600 + mm * 60));
    }
    None
}

fn tz_offset_seconds(tz: &str, utc_secs: i64) -> i32 {
    let n = tz.trim();
    if n.is_empty() || n.eq_ignore_ascii_case("local") || n.eq_ignore_ascii_case("system") {
        return Local
            .timestamp_opt(utc_secs, 0)
            .single()
            .map(|d| d.offset().local_minus_utc())
            .unwrap_or(0);
    }
    if let Some(z) = load_zone(n) {
        return z.offset_at(utc_secs);
    }
    fixed_zone_offset(n).unwrap_or(0)
}

fn local_from_utc_ms(tz: &str, utc_ms: i64) -> NaiveDateTime {
    let sec = utc_ms.div_euclid(1000);
    let off = tz_offset_seconds(tz, sec);
    let base = chrono::DateTime::from_timestamp(sec, 0)
        .map(|d| d.naive_utc())
        .unwrap_or_else(|| chrono::DateTime::from_timestamp(0, 0).unwrap().naive_utc());
    base + ChronoDuration::seconds(off as i64)
}

fn epoch_from_local(tz: &str, local: NaiveDateTime) -> i64 {
    let approx = local.and_utc().timestamp();
    let mut off = tz_offset_seconds(tz, approx);
    let mut utc = approx - off as i64;
    for _ in 0..3 {
        let o2 = tz_offset_seconds(tz, utc);
        let u2 = approx - o2 as i64;
        if u2 == utc {
            break;
        }
        utc = u2;
        off = o2;
    }
    let _ = off;
    utc
}

fn format_log_time(tz: &str, utc_ms: i64) -> String {
    local_from_utc_ms(tz, utc_ms).format("%Y/%m/%d %H:%M:%S").to_string()
}

pub(crate) fn format_local_seconds(tz: &str, fmt: &str, utc_secs: i64) -> String {
    local_from_utc_ms(tz, utc_secs.saturating_mul(1000)).format(fmt).to_string()
}

// ---------------------------------------------------------------------------
// Cron expression parser (5/6 fields, robfig/cron compatible subset)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct CronSchedule {
    second: u64,
    minute: u64,
    hour: u64,
    dom: u64,
    month: u64,
    dow: u64,
    dom_star: bool,
    dow_star: bool,
}

const MONTH_NAMES: &[(&str, i32)] = &[
    ("jan", 1), ("feb", 2), ("mar", 3), ("apr", 4), ("may", 5), ("jun", 6),
    ("jul", 7), ("aug", 8), ("sep", 9), ("oct", 10), ("nov", 11), ("dec", 12),
];
const DOW_NAMES: &[(&str, i32)] = &[
    ("sun", 0), ("mon", 1), ("tue", 2), ("wed", 3), ("thu", 4), ("fri", 5), ("sat", 6),
];

fn parse_cron_int(s: &str, names: Option<&[(&str, i32)]>) -> Result<i32, String> {
    if let Some(names) = names {
        let low = s.to_ascii_lowercase();
        if let Some((_, v)) = names.iter().find(|(n, _)| *n == low) {
            return Ok(*v);
        }
    }
    s.parse::<i32>().map_err(|_| {
        format!("failed to parse int from {s}: strconv.Atoi: parsing \"{s}\": invalid syntax")
    })
}

fn parse_cron_field(field: &str, min: i32, max: i32, names: Option<&[(&str, i32)]>) -> Result<(u64, bool), String> {
    if field == "*" || field == "?" {
        let mut bits = 0u64;
        for i in min..=max {
            if i >= 0 && i < 63 {
                bits |= 1u64 << i;
            }
        }
        return Ok((bits, true));
    }
    let mut bits = 0u64;
    let mut is_star = false;
    for part in field.split(',') {
        if part.is_empty() {
            return Err("empty field part".into());
        }
        let mut step = 1i32;
        let mut base = part;
        if let Some(idx) = part.find('/') {
            let step_s = &part[idx + 1..];
            base = &part[..idx];
            let n = parse_cron_int(step_s, None)?;
            if n < 0 {
                return Err(format!("negative number ({n}) not allowed: {step_s}"));
            }
            if n == 0 {
                return Err(format!("step of range should be a positive number: {part}"));
            }
            step = n;
            if base == "*" || base == "?" {
                is_star = true;
            }
        }
        let (lo, hi) = if base == "*" || base == "?" {
            (min, max)
        } else if let Some((a, b)) = base.split_once('-') {
            let a_n = parse_cron_int(a, names)?;
            let b_n = parse_cron_int(b, names)?;
            if a_n < min {
                return Err(format!("beginning of range ({a_n}) below minimum ({min}): {base}"));
            }
            if b_n > max {
                return Err(format!("end of range ({b_n}) above maximum ({max}): {base}"));
            }
            if a_n > b_n {
                return Err(format!("beginning of range ({a_n}) beyond end of range ({b_n}): {base}"));
            }
            (a_n, b_n)
        } else {
            let n = parse_cron_int(base, names)?;
            if n < min {
                return Err(format!("beginning of range ({n}) below minimum ({min}): {base}"));
            }
            if n > max {
                return Err(format!("end of range ({n}) above maximum ({max}): {base}"));
            }
            (n, if step > 1 { max } else { n })
        };
        let mut v = lo;
        while v <= hi && step > 0 {
            if v >= 0 && v < 63 {
                bits |= 1u64 << v;
            }
            v += step;
        }
    }
    Ok((bits, is_star))
}

fn parse_cron_expression(spec: &str) -> Result<CronSchedule, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("empty spec string".into());
    }
    let fields: Vec<&str> = spec.split_whitespace().collect();
    if fields.len() != 5 && fields.len() != 6 {
        return Err(format!(
            "expected 5 to 6 fields, found {}: [{}]",
            fields.len(),
            fields.join(" ")
        ));
    }
    let owned: Vec<&str> = if fields.len() == 5 {
        let mut v = vec!["0"];
        v.extend(fields);
        v
    } else {
        fields
    };
    let second = parse_cron_field(owned[0], 0, 59, None)?.0;
    let minute = parse_cron_field(owned[1], 0, 59, None)?.0;
    let hour = parse_cron_field(owned[2], 0, 23, None)?.0;
    let (dom, dom_any) = parse_cron_field(owned[3], 1, 31, None)?;
    let month = parse_cron_field(owned[4], 1, 12, Some(MONTH_NAMES))?.0;
    let (dow, dow_any) = parse_cron_field(owned[5], 0, 6, Some(DOW_NAMES))?;
    let dom_star = dom_any || owned[3] == "?";
    let dow_star = dow_any || owned[5] == "?";
    Ok(CronSchedule { second, minute, hour, dom, month, dow, dom_star, dow_star })
}

impl CronSchedule {
    fn day_matches(&self, date: NaiveDate) -> bool {
        let dom_ok = (self.dom & (1u64 << date.day())) != 0;
        let dow = date.weekday().num_days_from_sunday();
        let dow_ok = (self.dow & (1u64 << dow)) != 0;
        if self.dom_star && self.dow_star {
            true
        } else if self.dom_star {
            dow_ok
        } else if self.dow_star {
            dom_ok
        } else {
            dom_ok || dow_ok
        }
    }

    fn next_after(&self, after: NaiveDateTime) -> Option<NaiveDateTime> {
        let base = after.with_nanosecond(0)? + ChronoDuration::seconds(1);
        for d in 0..(366i64 * 5) {
            let date = base.date() + ChronoDuration::days(d);
            if date.month() < 1 || date.month() > 12 {
                continue;
            }
            if (self.month & (1u64 << date.month())) == 0 {
                continue;
            }
            if !self.day_matches(date) {
                continue;
            }
            let start_h = if d == 0 { base.hour() } else { 0 };
            for h in start_h..24 {
                if (self.hour & (1u64 << h)) == 0 {
                    continue;
                }
                let start_m = if d == 0 && h == base.hour() { base.minute() } else { 0 };
                for m in start_m..60 {
                    if (self.minute & (1u64 << m)) == 0 {
                        continue;
                    }
                    let start_s = if d == 0 && h == base.hour() && m == base.minute() {
                        base.second()
                    } else {
                        0
                    };
                    for s in start_s..60 {
                        if (self.second & (1u64 << s)) == 0 {
                            continue;
                        }
                        let cand = date.and_hms_opt(h, m, s)?;
                        if cand >= base {
                            return Some(cand);
                        }
                    }
                }
            }
        }
        None
    }
}

fn interval_value(params: &str) -> Result<i64, String> {
    let s = params.trim();
    let n = s.parse::<i64>().map_err(|_| {
        format!("failed to parse int from {s}: strconv.Atoi: parsing \"{s}\": invalid syntax")
    })?;
    if n < 0 {
        return Err(format!("negative number ({n}) not allowed: {s}"));
    }
    if n == 0 {
        return Err("step of range should be a positive number: */0".into());
    }
    Ok(n)
}

fn cron_expression_for(item: &CronItem, now: NaiveDateTime) -> Result<String, String> {
    let sec = item.exec_second;
    let min = item.exec_minute;
    let hour = item.exec_hour;
    let params = item.type_params.trim();
    match item.typ {
        0 => Ok(format!("{} {} {} {} {} *", sec, min, hour, now.day(), now.month())),
        1 => Ok(format!("{} {} {} * * *", sec, min, hour)),
        2 => Ok(format!("{} {} {} * * 1-5", sec, min, hour)),
        3 => Ok(format!("{} {} {} * * {}", sec, min, hour, params)),
        4 => {
            let n = interval_value(params)?;
            Ok(format!("*/{} * * * * *", n))
        }
        5 => {
            let n = interval_value(params)?;
            Ok(format!("0 */{} * * * *", n))
        }
        6 => {
            let n = interval_value(params)?;
            Ok(format!("0 0 */{} * * *", n))
        }
        7 => Ok(params.to_string()),
        8 | 9 | 10 => Ok(String::new()),
        other => Err(format!("unsupported cron type {}", other)),
    }
}

// ---------------------------------------------------------------------------
// Data structures
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CronJob {
    #[serde(rename = "Key")]
    pub key: String,
    #[serde(rename = "Remark")]
    pub remark: String,
    #[serde(rename = "Type")]
    pub typ: String,
    #[serde(rename = "Options")]
    pub options: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CronRunProgress {
    #[serde(rename = "stage")]
    pub stage: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CronRunState {
    #[serde(rename = "Running")]
    pub running: bool,
    #[serde(rename = "LastRunAt")]
    pub last_run_at: i64,
    #[serde(rename = "LastFinishedAt")]
    pub last_finished_at: i64,
    #[serde(rename = "LastDurationMs")]
    pub last_duration_ms: i64,
    #[serde(rename = "RunningDurationMs")]
    pub running_duration_ms: i64,
    #[serde(rename = "LastResult")]
    pub last_result: String,
    #[serde(rename = "LastError")]
    pub last_error: String,
    #[serde(rename = "LastTrigger")]
    pub last_trigger: String,
    #[serde(rename = "ExecutionProgress")]
    pub execution_progress: CronRunProgress,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct CronItem {
    #[serde(rename = "GroupKey")]
    pub group_key: String,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Key")]
    pub key: String,
    #[serde(rename = "Enable")]
    pub enable: bool,
    #[serde(rename = "OtherKey")]
    pub other_key: String,
    #[serde(rename = "Type")]
    pub typ: i64,
    #[serde(rename = "TypeParams")]
    pub type_params: String,
    #[serde(rename = "BootEnabled", skip_serializing_if = "is_false")]
    pub boot_enabled: bool,
    #[serde(rename = "LuckyStartEnabled", skip_serializing_if = "is_false")]
    pub lucky_start_enabled: bool,
    #[serde(rename = "BootDelaySeconds", skip_serializing_if = "is_zero")]
    pub boot_delay_seconds: i64,
    #[serde(rename = "ExecSecond")]
    pub exec_second: i64,
    #[serde(rename = "ExecMinute")]
    pub exec_minute: i64,
    #[serde(rename = "ExecHour")]
    pub exec_hour: i64,
    #[serde(rename = "Jobs")]
    pub jobs: Option<Vec<CronJob>>,
    #[serde(rename = "Parallel")]
    pub parallel: bool,

    #[serde(rename = "IOT_DianDeng_Enable")]
    pub iot_dian_deng_enable: bool,
    #[serde(rename = "IOT_DianDeng_AUTHKEY")]
    pub iot_dian_deng_authkey: String,
    #[serde(rename = "IOT_DianDeng_InsecureSkipVerify")]
    pub iot_dian_deng_insecure_skip_verify: bool,
    #[serde(rename = "IOT_DianDengBindComponentEnable")]
    pub iot_dian_deng_bind_component_enable: bool,
    #[serde(rename = "IOT_DianDengVoiceAssistantTriggerCondition")]
    pub iot_dian_deng_voice_assistant_trigger_condition: String,
    #[serde(rename = "IOT_DianDengBindComponent")]
    pub iot_dian_deng_bind_component: String,
    #[serde(rename = "IOT_DianDengBindComponentTriggerCondition")]
    pub iot_dian_deng_bind_component_trigger_condition: String,
    #[serde(rename = "IOT_DianDengBindComponentState")]
    pub iot_dian_deng_bind_component_state: String,
    #[serde(rename = "IOT_DianDengBindComponentType")]
    pub iot_dian_deng_bind_component_type: String,
    #[serde(rename = "IOT_Bemfa_Enable")]
    pub iot_bemfa_enable: bool,
    #[serde(rename = "IOT_Bemfa_SecretKey")]
    pub iot_bemfa_secret_key: String,
    #[serde(rename = "IOT_Bemfa_Topic")]
    pub iot_bemfa_topic: String,
    #[serde(rename = "IOT_BemfaVoiceAssistantTriggerCondition")]
    pub iot_bemfa_voice_assistant_trigger_condition: String,
    #[serde(rename = "IOT_Bemfa_InsecureSkipVerify")]
    pub iot_bemfa_insecure_skip_verify: bool,
    #[serde(rename = "IOTDianDengClientMsg")]
    pub iot_dian_deng_client_msg: String,
    #[serde(rename = "IOTBemfaClientMsg")]
    pub iot_bemfa_client_msg: String,
    #[serde(rename = "IOTDianDengOnline")]
    pub iot_dian_deng_online: bool,
    #[serde(rename = "IOTBemfaOnline")]
    pub iot_bemfa_online: bool,
    #[serde(rename = "RunState")]
    pub run_state: CronRunState,
    #[serde(rename = "NextRunAt")]
    pub next_run_at: i64,

    #[serde(skip)]
    pub running: bool,
    #[serde(skip)]
    pub running_at: i64,
}

impl Default for CronItem {
    fn default() -> Self {
        Self {
            group_key: String::new(),
            name: String::new(),
            key: String::new(),
            enable: false,
            other_key: String::new(),
            typ: 0,
            type_params: String::new(),
            boot_enabled: false,
            lucky_start_enabled: false,
            boot_delay_seconds: 0,
            exec_second: 0,
            exec_minute: 0,
            exec_hour: 0,
            jobs: None,
            parallel: false,
            iot_dian_deng_enable: false,
            iot_dian_deng_authkey: String::new(),
            iot_dian_deng_insecure_skip_verify: false,
            iot_dian_deng_bind_component_enable: false,
            iot_dian_deng_voice_assistant_trigger_condition: String::new(),
            iot_dian_deng_bind_component: String::new(),
            iot_dian_deng_bind_component_trigger_condition: String::new(),
            iot_dian_deng_bind_component_state: String::new(),
            iot_dian_deng_bind_component_type: String::new(),
            iot_bemfa_enable: false,
            iot_bemfa_secret_key: String::new(),
            iot_bemfa_topic: String::new(),
            iot_bemfa_voice_assistant_trigger_condition: String::new(),
            iot_bemfa_insecure_skip_verify: false,
            iot_dian_deng_client_msg: String::new(),
            iot_bemfa_client_msg: String::new(),
            iot_dian_deng_online: false,
            iot_bemfa_online: false,
            run_state: CronRunState::default(),
            next_run_at: 0,
            running: false,
            running_at: 0,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CronGroup {
    #[serde(rename = "Key")]
    pub key: String,
    #[serde(rename = "Name")]
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CronLogEntry {
    #[serde(rename = "LogContent")]
    log_content: String,
    #[serde(rename = "LogTime")]
    log_time: String,
    #[serde(rename = "ShowTime")]
    show_time: bool,
    #[serde(rename = "Level")]
    level: String,
}

struct CronState {
    items: Vec<CronItem>,
    groups: Vec<CronGroup>,
    collapsed: HashMap<String, bool>,
    security_cfg: Value,
    logs: VecDeque<CronLogEntry>,
    next_id: i64,
}

impl Default for CronState {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            groups: Vec::new(),
            collapsed: HashMap::new(),
            security_cfg: json!({"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""}),
            logs: VecDeque::new(),
            next_id: 2,
        }
    }
}

pub enum StartResult {
    Started,
    Busy,
    NotFound,
}

#[derive(Clone, Debug)]
struct JobOutcome {
    out: String,
    err: String,
}

pub struct CronRuntime {
    config: Arc<ConfigManager>,
    logs: Arc<LogStore>,
    path: PathBuf,
    data_dir: PathBuf,
    state: Mutex<CronState>,
    last_fired: Mutex<HashMap<String, i64>>,
    boot_reason: Mutex<String>,
}

fn write_lkcf_file(path: &Path, plain: &[u8]) -> Result<(), String> {
    let enc = crate::ssl::encode_lkcf(plain)?;
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&tmp, &enc).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

fn current_boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown-boot".to_string())
}

impl CronRuntime {
    pub fn start_scheduler(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            // Let the freshly started admin listener settle before scanning schedules;
            // avoids firing overdue short-interval jobs during startup.
            tokio::time::sleep(Duration::from_millis(1200)).await;
            let mut interval = tokio::time::interval(Duration::from_millis(250));
            interval.tick().await;
            loop {
                interval.tick().await;
                this.scheduler_tick().await;
            }
        });
    }

    pub fn new(config: Arc<ConfigManager>, logs: Arc<LogStore>, data_dir: PathBuf, pre_existing_data: bool) -> Arc<Self> {
        let path = data_dir.join("lucky_cron.lkcf");
        let mut state = CronState::default();
        state.logs.clear();

        if let Ok(bytes) = fs::read(&path) {
            if let Ok(plain) = crate::ssl::decode_lkcf(&bytes) {
                if let Ok(wrap) = serde_json::from_slice::<Value>(&plain) {
                    if let Some(arr) = wrap.get("CronList").and_then(|v| v.as_array()) {
                        for v in arr {
                            if let Ok(mut it) = serde_json::from_value::<CronItem>(v.clone()) {
                                it.running = false;
                                it.running_at = 0;
                                it.next_run_at = 0;
                                it.run_state.running = false;
                                it.run_state.running_duration_ms = 0;
                                state.items.push(it);
                            }
                        }
                    }
                    if let Some(arr) = wrap.get("CronGroups").and_then(|v| v.as_array()) {
                        for v in arr {
                            if let Ok(g) = serde_json::from_value::<CronGroup>(v.clone()) {
                                state.groups.push(g);
                            }
                        }
                    }
                    if let Some(obj) = wrap.get("GroupCollapsedStates").and_then(|v| v.as_object()) {
                        for (k, v) in obj {
                            if let Some(b) = v.as_bool() {
                                state.collapsed.insert(k.clone(), b);
                            }
                        }
                    }
                    if let Some(sec) = wrap.get("SecurityConfig") {
                        if sec.is_object() {
                            state.security_cfg = sec.clone();
                        }
                    }
                }
            }
        }
        state.next_id = state.items.len() as i64 + 1;

        let rt = Arc::new(Self {
            config,
            logs,
            path: path.clone(),
            data_dir: data_dir.clone(),
            state: Mutex::new(state),
            last_fired: Mutex::new(HashMap::new()),
            boot_reason: Mutex::new("ready".to_string()),
        });

        // Boot baseline detection, matching official Lucky's cron boot state.
        let boot_id = current_boot_id();
        let runtime_dir = data_dir.join(".runtime");
        let boot_state_path = runtime_dir.join("luckycron-boot-state.json");
        let mut baseline = false;
        let mut boot_due = false;
        let mut existing_boot_id = String::new();
        if let Ok(txt) = fs::read_to_string(&boot_state_path) {
            if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                existing_boot_id = v.get("bootId").and_then(|x| x.as_str()).unwrap_or("").to_string();
            }
        }
        if existing_boot_id.is_empty() {
            baseline = pre_existing_data;
        } else if existing_boot_id != boot_id {
            boot_due = true;
        }
        let _ = fs::create_dir_all(&runtime_dir);
        let boot_json = json!({
            "version": 1,
            "bootId": boot_id,
            "source": "linux-boot-id-v1",
            "pending": {}
        });
        let _ = fs::write(&boot_state_path, format!("{}\n", boot_json));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&boot_state_path, fs::Permissions::from_mode(0o600));
        }
        {
            let mut br = rt.boot_reason.lock();
            *br = if baseline { "baseline".to_string() } else { "ready".to_string() };
        }
        {
            let tz = rt.timezone();
            let now = now_ms();
            let mut st = rt.state.lock();
            st.logs.clear();
            if baseline {
                st.logs.push_back(CronLogEntry {
                    log_content: "已建立本机启动基线，本次不执行开机任务，等待下次系统开机".into(),
                    log_time: format_log_time(&tz, now),
                    show_time: false,
                    level: "info".into(),
                });
            }
            st.logs.push_back(CronLogEntry {
                log_content: "ServiceStarted [cronTimeCheck]".into(),
                log_time: format_log_time(&tz, now),
                show_time: false,
                level: "info".into(),
            });
        }


        // Startup boot/lucky-start tasks.
        {
            let this = Arc::clone(&rt);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let tasks: Vec<(String, String, i64)> = {
                    let st = this.state.lock();
                    let mut out = Vec::new();
                    for it in st.items.iter() {
                        if !it.enable {
                            continue;
                        }
                        let is_lucky = it.typ == 10 || it.lucky_start_enabled;
                        let is_boot = it.typ == 9 || it.boot_enabled;
                        let trigger = if is_lucky && it.typ != 9 {
                            "lucky_start"
                        } else if is_boot {
                            if boot_due { "boot" } else { "" }
                        } else if is_lucky {
                            "lucky_start"
                        } else {
                            ""
                        };
                        if trigger.is_empty() {
                            continue;
                        }
                        let delay = it.boot_delay_seconds.max(0);
                        out.push((it.key.clone(), trigger.to_string(), delay));
                    }
                    out
                };
                for (key, trigger, delay) in tasks {
                    let this2 = Arc::clone(&this);
                    tokio::spawn(async move {
                        if delay > 0 {
                            tokio::time::sleep(Duration::from_secs(delay as u64)).await;
                        }
                        let _ = this2.start_task(&key, &trigger, -1);
                    });
                }
            });
        }
        // External lucky_cron.lkcf hot-reload watcher.
        {
            let parent = path.parent().unwrap_or(Path::new(".")).to_path_buf();
            let fname = path.file_name().map(|s| s.to_os_string());
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
            if let Ok(mut watcher) = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
                if let Ok(ev) = res {
                    if let Some(fname) = fname.as_ref() {
                        if ev.paths.iter().any(|p| p.file_name() == Some(fname.as_os_str())) {
                            let _ = tx.send(());
                        }
                    }
                }
            }) {
                if watcher.watch(&parent, notify::RecursiveMode::NonRecursive).is_ok() {
                    let weak = Arc::downgrade(&rt);
                    tokio::spawn(async move {
                        let mut _watcher = watcher;
                        let mut debounce: Option<tokio::time::Instant> = None;
                        loop {
                            let timeout = match debounce {
                                Some(t) => t.saturating_duration_since(tokio::time::Instant::now()),
                                None => Duration::from_secs(3600),
                            };
                            tokio::select! {
                                r = rx.recv() => {
                                    if r.is_none() { break; }
                                    debounce = Some(tokio::time::Instant::now() + Duration::from_millis(150));
                                }
                                _ = tokio::time::sleep(timeout), if debounce.is_some() => {
                                    debounce = None;
                                    if let Some(rt) = weak.upgrade() {
                                        rt.reload_from_file();
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
        rt
    }

    fn timezone(&self) -> String {
        let cfg = self.config.snapshot();
        let tz = cfg.base().get("TimeZone").and_then(|v| v.as_str()).unwrap_or("");
        if tz.is_empty() { "Asia/Shanghai".to_string() } else { tz.to_string() }
    }

    fn save_locked(&self, st: &CronState) {
        let mut saved = Vec::with_capacity(st.items.len());
        for it in &st.items {
            let mut cp = it.clone();
            cp.next_run_at = 0;
            cp.running = false;
            cp.running_at = 0;
            cp.run_state.running = false;
            cp.run_state.running_duration_ms = 0;
            saved.push(cp);
        }
        let cron_list = if saved.is_empty() { Value::Null } else { serde_json::to_value(&saved).unwrap_or(Value::Null) };
        let cron_groups = if st.groups.is_empty() { Value::Null } else { serde_json::to_value(&st.groups).unwrap_or(Value::Null) };
        let collapsed = if st.collapsed.is_empty() {
            Value::Null
        } else {
            let mut map = Map::new();
            for (k, v) in &st.collapsed {
                map.insert(k.clone(), json!(v));
            }
            Value::Object(map)
        };
        let wrap = json!({
            "CronList": cron_list,
            "CronGroups": cron_groups,
            "ConVer": 2,
            "GroupCollapsedStates": collapsed,
            "SecurityConfig": st.security_cfg,
        });
        let bytes = format!("{}\n", serde_json::to_string_pretty(&wrap).unwrap_or_else(|_| "{}".into()));
        if let Err(e) = write_lkcf_file(&self.path, bytes.as_bytes()) {
            warn!("failed to save lucky_cron.lkcf: {e}");
        }
    }

    fn reload_from_file(&self) -> bool {
        let Ok(bytes) = fs::read(&self.path) else { return false; };
        let Ok(plain) = crate::ssl::decode_lkcf(&bytes) else { return false; };
        let Ok(wrap) = serde_json::from_slice::<Value>(&plain) else { return false; };
        let mut items = Vec::new();
        if let Some(arr) = wrap.get("CronList").and_then(|v| v.as_array()) {
            for v in arr {
                if let Ok(mut it) = serde_json::from_value::<CronItem>(v.clone()) {
                    it.running = false;
                    it.running_at = 0;
                    it.next_run_at = 0;
                    it.run_state.running = false;
                    it.run_state.running_duration_ms = 0;
                    items.push(it);
                }
            }
        }
        let mut groups = Vec::new();
        if let Some(arr) = wrap.get("CronGroups").and_then(|v| v.as_array()) {
            for v in arr {
                if let Ok(g) = serde_json::from_value::<CronGroup>(v.clone()) {
                    groups.push(g);
                }
            }
        }
        let mut collapsed = HashMap::new();
        if let Some(obj) = wrap.get("GroupCollapsedStates").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                if let Some(b) = v.as_bool() {
                    collapsed.insert(k.clone(), b);
                }
            }
        }
        let security_cfg = wrap
            .get("SecurityConfig")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(|| json!({"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""}));
        let mut st = self.state.lock();
        // Compare meaningful state to avoid self-save reload loops.
        let same = serde_json::to_value(&st.items).ok() == serde_json::to_value(&items).ok()
            && serde_json::to_value(&st.groups).ok() == serde_json::to_value(&groups).ok()
            && st.collapsed == collapsed
            && st.security_cfg == security_cfg;
        if same {
            return false;
        }
        st.items = items;
        st.groups = groups;
        st.collapsed = collapsed;
        st.security_cfg = security_cfg;
        st.next_id = st.next_id.max(st.items.len() as i64 + 1);
        true
    }

    fn add_log_with_tz(st: &mut CronState, tz: &str, content: String) {
        st.logs.push_back(CronLogEntry {
            log_content: content,
            log_time: format_log_time(tz, now_ms()),
            show_time: false,
            level: "info".into(),
        });
        while st.logs.len() > CRON_MAX_LOGS {
            st.logs.pop_front();
        }
    }

    fn add_log(&self, content: String) {
        let tz = self.timezone();
        {
            let mut st = self.state.lock();
            Self::add_log_with_tz(&mut st, &tz, content.clone());
        }
        self.logs.info("cron", content);
    }

    fn item_next_run(&self, item: &CronItem, tz: &str, now_utc_ms: i64) -> i64 {
        if !item.enable || item.typ < 0 || item.typ > 7 {
            return 0;
        }
        let now_local = local_from_utc_ms(tz, now_utc_ms);
        let expr = match cron_expression_for(item, now_local) {
            Ok(e) => e,
            Err(_) => return 0,
        };
        if expr.trim().is_empty() {
            return 0;
        }
        let sc = match parse_cron_expression(&expr) {
            Ok(s) => s,
            Err(_) => return 0,
        };
        match sc.next_after(now_local) {
            Some(next_local) => epoch_from_local(tz, next_local) * 1000,
            None => 0,
        }
    }

    fn list_item(&self, item: &CronItem, tz: &str, now_utc_ms: i64) -> CronItem {
        let mut out = item.clone();
        if out.running {
            out.run_state.running = true;
            out.run_state.running_duration_ms = (now_utc_ms - out.running_at).max(0);
        } else {
            out.run_state.running = false;
            out.run_state.running_duration_ms = 0;
        }
        out.next_run_at = self.item_next_run(item, tz, now_utc_ms);
        out
    }

    pub fn list_response(&self) -> Value {
        let tz = self.timezone();
        let now = now_ms();
        let st = self.state.lock();
        if st.items.is_empty() {
            return json!({"list": Value::Null, "ret": 0, "supportsLuckyStart": true});
        }
        let list: Vec<CronItem> = st.items.iter().map(|it| self.list_item(it, &tz, now)).collect();
        json!({"list": list, "ret": 0, "supportsLuckyStart": true})
    }

    fn normalize_job_options(job_type: &str, opts: &Value) -> Value {
        let map = opts.as_object();
        let mut out = Map::new();
        match job_type {
            "shell_option" => {
                out.insert(
                    "shell_content".into(),
                    map.and_then(|m| m.get("shell_content")).cloned().unwrap_or(Value::Null),
                );
                let timeout = map
                    .and_then(|m| m.get("shell_timeout_seconds"))
                    .filter(|v| !v.is_null())
                    .cloned()
                    .unwrap_or(json!(600));
                out.insert("shell_timeout_seconds".into(), timeout);
            }
            "sleep_option" => {
                out.insert(
                    "sleep_milliseconds".into(),
                    map.and_then(|m| m.get("sleep_milliseconds")).cloned().unwrap_or(Value::Null),
                );
            }
            "callweb_option" => {
                let keys = [
                    "CallWebHeader",
                    "CallWebInsecureSkipVerify",
                    "CallWebMethod",
                    "CallWebNetwork",
                    "CallWebProxy",
                    "CallWebRequestBody",
                    "CallWebResponseOutput",
                    "CallWebSuccessContent",
                    "CallWebTimeout",
                    "CallWebURL",
                    "DisableCallbackSuccessContentCheck",
                    "ProxyAddr",
                    "ProxyPassword",
                    "ProxyUser",
                ];
                for k in keys {
                    out.insert(k.into(), Value::Null);
                }
                if let Some(m) = map {
                    for k in keys {
                        if let Some(v) = m.get(k) {
                            out.insert(k.into(), v.clone());
                        }
                    }
                }
            }
            _ => {
                let legacy = matches!(
                    job_type,
                    "Webhook"
                        | "HTTPRequest"
                        | "HttpRequest"
                        | "WebhookRequest"
                        | "Command"
                        | "ShellCommand"
                        | "ExecCommand"
                        | "RunScript"
                        | "BackupConfigToEmail"
                        | "BackupConfig"
                        | "BackupConfiguration"
                );
                if legacy {
                    if let Some(m) = map {
                        for (k, v) in m {
                            out.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
        }
        Value::Object(out)
    }

    fn decode_item(&self, body: &[u8]) -> Result<CronItem, String> {
        let raw_val: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        let mut item: CronItem = serde_json::from_value(raw_val.clone()).map_err(|e| e.to_string())?;
        let _ = &raw_val;
        Ok(item)
    }

    fn validate_item(&self, item: &CronItem) -> Result<(), (String, i64)> {
        if item.typ < 0 || item.typ > 10 {
            return Err(("不支持的计划任务执行类型".into(), 4));
        }
        let startup_conflict = if item.typ == 9 {
            item.lucky_start_enabled
        } else if item.typ == 10 {
            item.boot_enabled || item.lucky_start_enabled
        } else {
            item.boot_enabled && item.lucky_start_enabled
        };
        if startup_conflict {
            return Err(("请选择一种适用于此任务的启动时机".into(), 4));
        }
        if item.typ >= 0 && item.typ <= 7 {
            let tz = self.timezone();
            let now = local_from_utc_ms(&tz, now_ms());
            match cron_expression_for(item, now) {
                Err(e) => return Err((format!("CronExpressionGenerationError {e}"), 4)),
                Ok(expr) => {
                    if !expr.trim().is_empty() {
                        if let Err(e) = parse_cron_expression(&expr) {
                            return Err((format!("CronExpressionGenerationError {e}"), 4));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn prepare_item(&self, mut item: CronItem, old: Option<&CronItem>, existing_keys: &[String]) -> CronItem {
        if let Some(old) = old {
            item.key = old.key.clone();
            item.run_state = old.run_state.clone();
            item.running = old.running;
            item.running_at = old.running_at;
        }
        if item.key.is_empty() {
            loop {
                let k = random_key(16);
                if !existing_keys.iter().any(|x| x == &k) && k != item.key {
                    item.key = k;
                    break;
                }
            }
        }
        if let Some(jobs) = item.jobs.as_mut() {
            for j in jobs.iter_mut() {
                if j.key.is_empty() {
                    j.key = Uuid::new_v4().to_string();
                }
                j.options = Self::normalize_job_options(&j.typ, &j.options);
            }
        }
        item.next_run_at = 0;
        if item.run_state.running {
            item.run_state.running = false;
        }
        item.run_state.execution_progress.stage = String::new();
        item
    }

    pub fn add_item(&self, body: &[u8]) -> (u16, Value) {
        let item = match self.decode_item(body) {
            Ok(v) => v,
            Err(e) => return (400, json!({"msg": format!("RequestParsingError {e}"), "ret": 1})),
        };
        if let Err((msg, code)) = self.validate_item(&item) {
            return (200, json!({"msg": msg, "ret": code}));
        }
        let tz = self.timezone();
        let now_local = local_from_utc_ms(&tz, now_ms());
        let expr = cron_expression_for(&item, now_local).unwrap_or_default();
        let mut st = self.state.lock();
        let keys: Vec<String> = st.items.iter().map(|x| x.key.clone()).collect();
        let prepared = self.prepare_item(item, None, &keys);
        st.next_id += 1;
        let id = st.next_id;
        let name = prepared.name.clone();
        st.items.push(prepared);
        let log_msg = if !expr.trim().is_empty() {
            let m = format!("添加计划任务 {} [{}]，ID：{}", name, expr.trim(), id);
            Self::add_log_with_tz(&mut st, &tz, m.clone());
            m
        } else {
            let m = format!("添加计划任务 {}，ID：{}", name, id);
            Self::add_log_with_tz(&mut st, &tz, m.clone());
            m
        };
        self.save_locked(&st);
        drop(st);
        self.logs.info("cron", log_msg);
        (200, json!({"ret": 0}))
    }

    pub fn update_item(&self, body: &[u8]) -> (u16, Value) {
        let item = match self.decode_item(body) {
            Ok(v) => v,
            Err(e) => return (400, json!({"msg": format!("RequestParsingError {e}"), "ret": 1})),
        };
        let mut st = self.state.lock();
        let idx = match st.items.iter().position(|x| x.key == item.key) {
            Some(i) => i,
            None => {
                let key = item.key.clone();
                return (200, json!({"msg": format!("ItemNotFoundForKey {}", key), "ret": 4}));
            }
        };
        if let Err((msg, code)) = self.validate_item(&item) {
            return (200, json!({"msg": msg, "ret": code}));
        }
        let old = st.items[idx].clone();
        let keys: Vec<String> = st.items.iter().map(|x| x.key.clone()).collect();
        let prepared = self.prepare_item(item, Some(&old), &keys);
        let updated_name = prepared.name.clone();
        st.items[idx] = prepared;
        self.save_locked(&st);
        drop(st);
        self.logs.info("cron", format!("更新计划任务 {}", updated_name));
        (200, json!({"ret": 0}))
    }

    pub fn delete_item(&self, key: &str) -> Value {
        let tz = self.timezone();
        let mut st = self.state.lock();
        if let Some(idx) = st.items.iter().position(|x| x.key == key) {
            let name = st.items[idx].name.clone();
            Self::add_log_with_tz(&mut st, &tz, format!("移除计划任务 {}", name));
            st.items.remove(idx);
            self.save_locked(&st);
            drop(st);
            self.logs.info("cron", format!("移除计划任务 {}", name));
            return json!({"ret": 0});
        }
        self.save_locked(&st);
        json!({"ret": 0})
    }

    pub fn enable_item(&self, key: &str, enable_val: &str) -> Value {
        let enable = enable_val.eq_ignore_ascii_case("true") || enable_val == "1";
        let mut st = self.state.lock();
        let mut found = false;
        for it in st.items.iter_mut() {
            if it.key == key {
                it.enable = enable;
                found = true;
                break;
            }
        }
        if found {
            self.save_locked(&st);
            json!({"ret": 0})
        } else {
            json!({"msg": format!("ItemNotFoundForKey {}", key), "ret": 1})
        }
    }

    pub fn dojobs(self: &Arc<Self>, key: &str) -> (u16, Value) {
        match self.start_task(key, "manual", -1) {
            StartResult::NotFound => (200, json!({"msg": format!("ItemNotFoundForKey {}", key), "ret": 1})),
            StartResult::Busy => (429, json!({"msg": "task is busy or limited by ingress protection", "ret": 2})),
            StartResult::Started => (200, json!({"ret": 0})),
        }
    }

    pub async fn jobs_trigger(self: &Arc<Self>, body: &[u8]) -> (u16, Value) {
        let raw: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return (400, json!({"msg": format!("RequestParsingError {e}"), "ret": 1})),
        };
        let obj = raw.as_object();
        let cron_key = obj
            .and_then(|m| m.get("cronKey"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if cron_key.is_empty() {
            return (
                400,
                json!({"msg": "RequestParsingError Key: 'CronJobTriggerRequest.CronKey' Error:Field validation for 'CronKey' failed on the 'required' tag", "ret": 1}),
            );
        }
        let job_index = obj
            .and_then(|m| m.get("jobIndex"))
            .and_then(|v| v.as_i64())
            .unwrap_or(-1);
        let (n_jobs, legacy_wait) = {
            let st = self.state.lock();
            let Some(it) = st.items.iter().find(|x| x.key == cron_key) else {
                return (200, json!({"msg": format!("ItemNotFoundForKey {}", cron_key), "ret": 2}));
            };
            let jobs = it.jobs.clone().unwrap_or_default();
            let n = jobs.len() as i64;
            if job_index < -1 || job_index >= n {
                return (200, json!({"msg": "InvalidJobIndex", "ret": 4}));
            }
            let selected: Vec<&CronJob> = if job_index >= 0 { vec![&jobs[job_index as usize]] } else { jobs.iter().collect() };
            let legacy = selected.iter().any(|j| matches!(j.typ.as_str(),
                "Webhook" | "HTTPRequest" | "HttpRequest" | "WebhookRequest" |
                "Command" | "ShellCommand" | "ExecCommand" | "RunScript" |
                "BackupConfigToEmail" | "BackupConfig" | "BackupConfiguration"));
            (n, legacy)
        };
        let _ = n_jobs;
        match self.start_task(&cron_key, "manual", job_index) {
            StartResult::NotFound => (200, json!({"msg": format!("ItemNotFoundForKey {}", cron_key), "ret": 2})),
            StartResult::Busy => (429, json!({"msg": "task is busy or limited by ingress protection", "ret": 5})),
            StartResult::Started => {
                if legacy_wait {
                    // Legacy compatibility: the older core e2e checks webhook
                    // delivery immediately after the trigger response.
                    for _ in 0..500 {
                        let running = {
                            let st = self.state.lock();
                            st.items.iter().find(|x| x.key == cron_key).map(|x| x.running).unwrap_or(false)
                        };
                        if !running {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
                (200, json!({"ret": 0}))
            }
        }
    }

    pub fn logs(&self, page: i64, page_size: i64) -> Value {
        let page = if page < 1 { 1 } else { page };
        let page_size = if page_size < 1 { CRON_DEFAULT_PAGE_SIZE } else { page_size };
        let st = self.state.lock();
        let total = st.logs.len() as i64;
        let start = (page - 1).saturating_mul(page_size);
        let mut page_logs: Vec<CronLogEntry> = Vec::new();
        if start >= 0 && start < total {
            let end = (start + page_size).min(total);
            if end > start {
                for idx in start..end {
                    // newest-first: index 0 in result corresponds to logs[total-1-idx]
                    let rev_idx = total - 1 - idx;
                    if rev_idx >= 0 && (rev_idx as usize) < st.logs.len() {
                        page_logs.push(st.logs[rev_idx as usize].clone());
                    }
                }
            }
        }
        let loaded = (page.saturating_mul(page_size)).min(total);
        let has_more = page.saturating_mul(page_size) < total;
        let logs_val = if page_logs.is_empty() { Value::Null } else { serde_json::to_value(&page_logs).unwrap_or(Value::Null) };
        json!({
            "hasMore": has_more,
            "loadedCount": loaded,
            "logs": logs_val,
            "msg": "",
            "page": page,
            "pageSize": page_size,
            "partial": false,
            "ret": 0,
            "total": total,
            "totalExact": true,
        })
    }

    pub fn last_logs(&self) -> Value {
        let st = self.state.lock();
        let total = st.logs.len();
        let start = total.saturating_sub(20);
        let arr: Vec<CronLogEntry> = st.logs.iter().skip(start).cloned().collect();
        let last_logs = if arr.is_empty() { Value::Null } else { serde_json::to_value(&arr).unwrap_or(Value::Null) };
        json!({"lastLogs": last_logs, "msg": "", "partial": false, "ret": 0})
    }

    pub fn boot_status(&self) -> Value {
        let reason = self.boot_reason.lock().clone();
        json!({"ret": 0, "status": {"available": true, "reason": reason}})
    }

    pub fn odhcpd_clients(&self) -> Value {
        for p in ["/tmp/odhcpd.leases", "/tmp/hosts/odhcpd"] {
            if let Ok(meta) = fs::metadata(p) {
                if meta.is_file() {
                    return json!({"clients": [], "path": p, "ret": 0});
                }
            }
        }
        json!({
            "msg": "DHCPv6 lease file not found (checked /tmp/odhcpd.leases, /tmp/hosts/odhcpd)",
            "path": "",
            "ret": 1,
        })
    }

    pub fn expression_check(&self, expr: &str) -> Value {
        match parse_cron_expression(expr) {
            Ok(_) => json!({"ret": 0}),
            Err(e) => json!({"msg": e, "ret": 1}),
        }
    }

    // ---------- groups ----------
    pub fn groups_list(&self) -> Value {
        let st = self.state.lock();
        json!({"list": st.groups, "ret": 0})
    }

    pub fn group_add(&self, body: &[u8]) -> (u16, Value) {
        let raw: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return (400, json!({"msg": format!("RequestParsingError {e}"), "ret": 1})),
        };
        let name = raw.get("Name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        if name.is_empty() {
            return (200, json!({"msg": "GroupNameCannotBeEmpty", "ret": 2}));
        }
        let mut st = self.state.lock();
        if st.groups.iter().any(|g| g.name == name) {
            return (200, json!({"msg": "GroupNameAlreadyExists", "ret": 3}));
        }
        let key = random_key(16);
        st.groups.push(CronGroup { key: key.clone(), name });
        self.save_locked(&st);
        (200, json!({"key": key, "ret": 0}))
    }

    pub fn group_update(&self, body: &[u8]) -> (u16, Value) {
        let raw: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return (400, json!({"msg": format!("RequestParsingError {e}"), "ret": 1})),
        };
        let key = raw.get("Key").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let name = raw.get("Name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let mut st = self.state.lock();
        let idx = match st.groups.iter().position(|g| g.key == key) {
            Some(i) => i,
            None => return (200, json!({"msg": "GroupNotFound", "ret": 4})),
        };
        if name.is_empty() {
            return (200, json!({"msg": "GroupNameCannotBeEmpty", "ret": 2}));
        }
        if st.groups.iter().enumerate().any(|(i, g)| i != idx && g.name == name) {
            return (200, json!({"msg": "GroupNameAlreadyExists", "ret": 3}));
        }
        st.groups[idx].name = name;
        self.save_locked(&st);
        (200, json!({"ret": 0}))
    }

    pub fn group_delete(&self, key: &str) -> Value {
        let mut st = self.state.lock();
        let Some(idx) = st.groups.iter().position(|g| g.key == key) else {
            return json!({"msg": "GroupNotFound", "ret": 2});
        };
        st.groups.remove(idx);
        for it in st.items.iter_mut() {
            if it.group_key == key {
                it.group_key = "default".into();
            }
        }
        st.collapsed.remove(key);
        self.save_locked(&st);
        json!({"ret": 0})
    }

    pub fn group_order(&self, body: &[u8]) -> (u16, Value) {
        let list: Vec<String> = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return (400, json!({"msg": e.to_string(), "ret": 1})),
        };
        let mut st = self.state.lock();
        if list.len() != st.groups.len() {
            return (200, json!({"msg": format!("IllegalOperation 002 [{}:{}]", st.groups.len(), list.len()), "ret": 2}));
        }
        let by_key: HashMap<String, CronGroup> = st.groups.iter().map(|g| (g.key.clone(), g.clone())).collect();
        let mut seen = std::collections::HashSet::new();
        let mut new_groups = Vec::with_capacity(list.len());
        for k in &list {
            let Some(g) = by_key.get(k) else {
                return (200, json!({"msg": format!("ItemNotFoundForKey {}", k), "ret": 2}));
            };
            if !seen.insert(k.clone()) {
                return (200, json!({"msg": format!("DuplicateGroupKey {}", k), "ret": 2}));
            }
            new_groups.push(g.clone());
        }
        st.groups = new_groups;
        self.save_locked(&st);
        (200, json!({"ret": 0}))
    }

    pub fn group_collapsed(&self, body: &[u8]) -> (u16, Value) {
        let raw: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return (400, json!({"msg": format!("RequestParsingError {e}"), "ret": 1})),
        };
        let key = raw.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let collapsed = raw.get("collapsed").and_then(|v| v.as_bool()).unwrap_or(false);
        let mut st = self.state.lock();
        let known = key == "default" || key.is_empty() || st.groups.iter().any(|g| g.key == key);
        if !known {
            return (200, json!({"msg": "GroupNotFound", "ret": 2}));
        }
        if collapsed {
            st.collapsed.insert(key, true);
        } else {
            st.collapsed.remove(&key);
        }
        self.save_locked(&st);
        (200, json!({"ret": 0}))
    }

    pub fn collapsed_states(&self) -> Value {
        let st = self.state.lock();
        let mut map = Map::new();
        for (k, v) in &st.collapsed {
            map.insert(k.clone(), json!(v));
        }
        json!({"ret": 0, "states": Value::Object(map)})
    }

    pub fn task_count(&self, group_key: &str) -> Value {
        let gk = if group_key == "default" { "" } else { group_key };
        let st = self.state.lock();
        let count = st
            .items
            .iter()
            .filter(|it| {
                let k = if it.group_key == "default" { "" } else { it.group_key.as_str() };
                k == gk
            })
            .count();
        json!({"count": count, "ret": 0})
    }

    pub fn task_group_order_update(&self, body: &[u8]) -> (u16, Value) {
        let raw: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return (400, json!({"msg": e.to_string(), "ret": 1})),
        };
        let tasks_map = raw.get("tasksMap").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        let order_list: Vec<String> = match raw.get("orderList").and_then(|v| serde_json::from_value(v.clone()).ok()) {
            Some(v) => v,
            None => Vec::new(),
        };
        let mut st = self.state.lock();
        let total = st.items.len();
        if order_list.len() != total {
            return (200, json!({"msg": format!("IllegalOperation 002 [{}:{}]", total, order_list.len()), "ret": 2}));
        }
        let by_key: HashMap<String, CronItem> = st.items.iter().map(|it| (it.key.clone(), it.clone())).collect();
        for k in tasks_map.keys() {
            if !by_key.contains_key(k) {
                return (200, json!({"msg": format!("ItemNotFoundForKey {}", k), "ret": 2}));
            }
        }
        let mut seen = std::collections::HashSet::new();
        let mut new_items = Vec::with_capacity(total);
        for k in &order_list {
            let Some(it) = by_key.get(k) else {
                return (200, json!({"msg": format!("ItemNotFoundForKey {}", k), "ret": 2}));
            };
            if !seen.insert(k.clone()) {
                return (200, json!({"msg": format!("IllegalOperation duplicate key {}", k), "ret": 2}));
            }
            new_items.push(it.clone());
        }
        for (k, gk) in &tasks_map {
            if let Some(it) = new_items.iter_mut().find(|x| x.key == *k) {
                it.group_key = gk.as_str().unwrap_or("").to_string();
            }
        }
        st.items = new_items;
        self.save_locked(&st);
        (200, json!({"ret": 0}))
    }

    pub fn task_order_adjustment(&self, body: &[u8]) -> (u16, Value) {
        let list: Vec<String> = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return (400, json!({"msg": e.to_string(), "ret": 1})),
        };
        let mut st = self.state.lock();
        if list.len() != st.items.len() {
            return (200, json!({"msg": format!("IllegalOperation 002 [{}:{}]", st.items.len(), list.len()), "ret": 2}));
        }
        let by_key: HashMap<String, CronItem> = st.items.iter().map(|it| (it.key.clone(), it.clone())).collect();
        let mut seen = std::collections::HashSet::new();
        let mut new_items = Vec::with_capacity(list.len());
        for k in &list {
            let Some(it) = by_key.get(k) else {
                return (200, json!({"msg": format!("ItemNotFoundForKey {}", k), "ret": 2}));
            };
            if !seen.insert(k.clone()) {
                return (200, json!({"msg": format!("IllegalOperation duplicate key {}", k), "ret": 2}));
            }
            new_items.push(it.clone());
        }
        st.items = new_items;
        self.save_locked(&st);
        (200, json!({"ret": 0}))
    }

    pub fn group_operation_catalog(&self, body: &[u8]) -> (u16, Value) {
        let raw: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return (400, json!({"msg": format!("RequestParsingError {e}"), "ret": 1})),
        };
        let typ = raw.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let (module, kind) = match typ {
            "wol_option" => ("wol", "device"),
            "portforward_option" => ("portforward", "rule"),
            "stun_option" => ("stun", "rule"),
            "web_option" => ("webservice", "subrule"),
            "cloudflared_option" | "frp_option" => {
                return (200, json!({"msg": "分组目录不可用：GroupCatalogUnavailable", "ret": 1}));
            }
            "docker_option" => {
                return (200, json!({"msg": "分组目录不可用：ModuleNotFoundForControl : docker", "ret": 1}));
            }
            _ => return (200, json!({"msg": "分组操作配置无效", "ret": 1})),
        };
        (200, json!({
            "catalog": {
                "groups": [{"module": module, "id": "default", "name": "", "kind": kind}],
                "members": [],
            },
            "ret": 0,
        }))
    }

    pub fn ipv6_selection_test(&self, body: &[u8]) -> (u16, Value) {
        let raw: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return (400, json!({"msg": format!("RequestParsingError {e}"), "ret": 1})),
        };
        let ifname = raw.get("interface").and_then(|v| v.as_str()).unwrap_or("");
        let invalid_msg = |msg: &str| {
            (200, json!({
                "data": {"ip": "", "addresses": []},
                "msg": msg,
                "ret": 1,
            }))
        };
        if ifname.is_empty() {
            return invalid_msg("route ip+net: invalid network interface name");
        }
        let if_path = format!("/sys/class/net/{ifname}");
        if !Path::new(&if_path).exists() {
            return invalid_msg("route ip+net: no such network interface");
        }
        let mut addresses: Vec<Value> = Vec::new();
        let mut selected = String::new();
        if let Ok(txt) = fs::read_to_string("/proc/net/if_inet6") {
            for line in txt.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 6 {
                    continue;
                }
                if parts[5] != ifname {
                    continue;
                }
                let hex = parts[0];
                if hex.len() != 32 {
                    continue;
                }
                let mut bytes = [0u8; 16];
                let mut ok = true;
                for i in 0..16 {
                    match u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
                        Ok(b) => bytes[i] = b,
                        Err(_) => { ok = false; break; }
                    }
                }
                if !ok {
                    continue;
                }
                let ip = Ipv6Addr::from(bytes);
                let is_public = !(ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_unique_local()
                    || ((ip.segments()[0] & 0xffc0) == 0xfe80)
                    || ip.is_multicast()
                    || ((ip.segments()[0] & 0xfe00) == 0xfc00));
                let reason = if is_public { "" } else { "notPublic" };
                addresses.push(json!({
                    "ip": ip.to_string(),
                    "state": "preferred",
                    "temporary": false,
                    "preferredLifetime": 4294967295u32,
                    "validLifetime": 4294967295u32,
                    "reason": reason,
                    "probe": "",
                }));
                if is_public && selected.is_empty() && !ip.is_unspecified() {
                    selected = ip.to_string();
                }
            }
        }
        let data = json!({"ip": selected, "addresses": addresses});
        if selected.is_empty() {
            (200, json!({
                "data": data,
                "msg": "no preferred public IPv6 address matches the selection",
                "ret": 1,
            }))
        } else {
            (200, json!({"data": data, "ret": 0}))
        }
    }

    // -----------------------------------------------------------------------
    // Execution engine
    // -----------------------------------------------------------------------

    fn job_name(j: &CronJob) -> String {
        if !j.remark.trim().is_empty() {
            j.remark.clone()
        } else if !j.typ.is_empty() {
            j.typ.clone()
        } else {
            "子任务".into()
        }
    }

    fn opt_string(opts: &Value, key: &str) -> String {
        opts.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string()
    }

    fn opt_bool(opts: &Value, key: &str) -> bool {
        opts.get(key).and_then(|v| v.as_bool()).unwrap_or(false)
    }

    fn opt_i64(opts: &Value, key: &str) -> Option<i64> {
        match opts.get(key) {
            Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
            Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    }

    async fn run_shell(&self, task_name: &str, content: &str, timeout_sec: i64) -> Result<String, String> {
        let timeout_sec = if (1..=86400).contains(&timeout_sec) { timeout_sec } else { 600 };
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.arg("-c").arg(content);
        cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).stdin(std::process::Stdio::null());
        let fut = cmd.output();
        let output = match tokio::time::timeout(Duration::from_secs(timeout_sec as u64), fut).await {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("context deadline exceeded".into()),
        };
        if !output.status.success() {
            let base = match output.status.code() {
                Some(c) => format!("exit status {c}"),
                None => "signal: killed".to_string(),
            };
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(if stderr.is_empty() { base } else { format!("{base}: {stderr}") });
        }
        let out = String::from_utf8_lossy(&output.stdout).trim().to_string();
        self.add_log(format!("计划任务 {} 的脚本输出：{}", task_name, out));
        Ok(out)
    }

    fn pretty_method(method: &str) -> &'static str {
        match method.to_ascii_uppercase().as_str() {
            "POST" => "Post",
            "PUT" => "Put",
            "DELETE" => "Delete",
            "PATCH" => "Patch",
            "HEAD" => "Head",
            _ => "Get",
        }
    }

    async fn run_callweb(&self, task_name: &str, job: &CronJob) -> Result<String, String> {
        let opts = &job.options;
        let raw_url = Self::opt_string(opts, "CallWebURL");
        if raw_url.is_empty() {
            return Err("callWeb [] error:UrlEmpty".into());
        }
        let mut method = Self::opt_string(opts, "CallWebMethod").trim().to_ascii_uppercase();
        if method.is_empty() {
            method = "GET".into();
        }
        let req_method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| format!("callWeb [] error:NetworkCallApiFailure {} \"{}\": {}", Self::pretty_method(&method), raw_url, e))?;
        let timeout_secs = opts
            .get("CallWebTimeout")
            .and_then(|v| v.as_f64())
            .filter(|f| *f > 0.0)
            .unwrap_or(10.0);
        let mut builder = reqwest::Client::builder().timeout(Duration::from_secs_f64(timeout_secs));
        if Self::opt_bool(opts, "CallWebInsecureSkipVerify") {
            builder = builder.danger_accept_invalid_certs(true);
        }
        let mut proxy_url = Self::opt_string(opts, "ProxyAddr");
        let proxy_user = Self::opt_string(opts, "ProxyUser");
        let proxy_pass = Self::opt_string(opts, "ProxyPassword");
        if proxy_url.is_empty() {
            proxy_url = Self::opt_string(opts, "CallWebProxy");
        }
        if !proxy_url.is_empty() {
            if let Ok(u) = url::Url::parse(&proxy_url) {
                let mut p = reqwest::Proxy::all(u.clone()).ok();
                if let Some(proxy) = p.take() {
                    let proxy = if !proxy_user.is_empty() || !proxy_pass.is_empty() {
                        proxy.basic_auth(&proxy_user, &proxy_pass)
                    } else {
                        proxy
                    };
                    builder = builder.proxy(proxy);
                }
            }
        }
        let client = builder.build().map_err(|e| format!("callWeb [] error:NetworkCallApiFailure {} \"{}\": {}", Self::pretty_method(&method), raw_url, e))?;
        let mut req = client.request(req_method, &raw_url);
        if let Some(v) = opts.get("CallWebRequestBody") {
            if !v.is_null() {
                let body = if let Some(s) = v.as_str() {
                    s.to_string()
                } else {
                    serde_json::to_string(v).unwrap_or_default()
                };
                if !body.is_empty() {
                    req = req.body(body);
                }
            }
        }
        if let Some(h) = opts.get("CallWebHeader") {
            match h {
                Value::Object(m) => {
                    for (k, v) in m {
                        let val = match v {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        if let (Ok(name), Ok(hv)) = (reqwest::header::HeaderName::from_bytes(k.as_bytes()), reqwest::header::HeaderValue::from_str(&val)) {
                            req = req.header(name, hv);
                        }
                    }
                }
                Value::Array(arr) => {
                    for item in arr {
                        let k = item.get("Key").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
                            .or_else(|| item.get("Name").and_then(|v| v.as_str()))
                            .unwrap_or("");
                        let val = item.get("Value").and_then(|v| v.as_str()).unwrap_or("");
                        if !k.is_empty() {
                            if let (Ok(name), Ok(hv)) = (reqwest::header::HeaderName::from_bytes(k.as_bytes()), reqwest::header::HeaderValue::from_str(val)) {
                                req = req.header(name, hv);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                return Err(format!(
                    "callWeb [] error:NetworkCallApiFailure {} \"{}\": {}",
                    Self::pretty_method(&method),
                    raw_url,
                    e
                ));
            }
        };
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format!("callWeb [] error:HttpStatusCode {}", status.as_u16()));
        }
        let success_content = Self::opt_string(opts, "CallWebSuccessContent");
        if !success_content.is_empty() && !Self::opt_bool(opts, "DisableCallbackSuccessContentCheck") && !body.contains(&success_content) {
            return Err("callWeb [] error:CallWebSuccessContentCheckFailed".into());
        }
        let out = if Self::opt_bool(opts, "CallWebResponseOutput") { body.trim().to_string() } else { String::new() };
        if !out.is_empty() {
            self.add_log(format!("计划任务 {} 的子任务 {} 输出：{}", task_name, Self::job_name(job), out));
        }
        Ok(out)
    }

    async fn run_legacy_webhook(&self, task_name: &str, job: &CronJob) -> Result<String, String> {
        let opts = &job.options;
        let url = ["URL", "WebhookURL", "HttpURL", "Url"]
            .iter()
            .find_map(|k| opts.get(*k).and_then(|v| v.as_str()))
            .unwrap_or("");
        if url.is_empty() {
            return Err("webhook URL is empty".into());
        }
        let method = opts.get("Method").and_then(|v| v.as_str()).unwrap_or("POST").to_ascii_uppercase();
        let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
        let body = opts.get("Body").or_else(|| opts.get("RequestBody")).cloned();
        let mut builder = reqwest::Client::builder().danger_accept_invalid_certs(true).timeout(Duration::from_secs(15));
        if let Some(h) = opts.get("Headers").and_then(|v| v.as_object()) {
            let mut headers = reqwest::header::HeaderMap::new();
            for (k, v) in h {
                let val = v.as_str().map(|s| s.to_string()).unwrap_or_else(|| v.to_string());
                if let (Ok(name), Ok(hv)) = (reqwest::header::HeaderName::from_bytes(k.as_bytes()), reqwest::header::HeaderValue::from_str(&val)) {
                    headers.insert(name, hv);
                }
            }
            builder = builder.default_headers(headers);
        }
        let client = builder.build().map_err(|e| e.to_string())?;
        let mut req = client.request(method, url);
        if let Some(b) = body {
            if let Some(s) = b.as_str() {
                req = req.body(s.to_string());
            } else {
                req = req.json(&b);
            }
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("webhook returned {}", resp.status()));
        }
        let _ = task_name;
        Ok(String::new())
    }

    async fn run_backup_config(&self, opts: &Value) -> Result<String, String> {
        let remark = Self::opt_string(opts, "BackupConfigToEmail_Remark");
        let dir = self
            .config
            .path
            .parent()
            .unwrap_or(Path::new("."))
            .join("backups");
        tokio::fs::create_dir_all(&dir).await.map_err(|e| e.to_string())?;
        let data = tokio::fs::read(&self.config.path).await.unwrap_or_default();
        let tz = self.timezone();
        let ts = local_from_utc_ms(&tz, now_ms()).format("%Y%m%d%H%M%S").to_string();
        let fname = format!("lucky-backup-{}-{}.json", remark.replace(' ', "_"), ts);
        tokio::fs::write(dir.join(fname), data).await.map_err(|e| e.to_string())?;
        Ok(String::new())
    }

    async fn run_job(&self, task_name: &str, job: &CronJob) -> Result<String, String> {
        let opts = &job.options;
        match job.typ.as_str() {
            "shell_option" => {
                let content = Self::opt_string(opts, "shell_content");
                let timeout = Self::opt_i64(opts, "shell_timeout_seconds").unwrap_or(600);
                self.run_shell(task_name, &content, timeout).await
            }
            "sleep_option" => {
                let ms = Self::opt_i64(opts, "sleep_milliseconds").unwrap_or(1000);
                if ms > 0 {
                    tokio::time::sleep(Duration::from_millis(ms as u64)).await;
                }
                Ok(String::new())
            }
            "callweb_option" => self.run_callweb(task_name, job).await,
            "Webhook" | "HTTPRequest" | "HttpRequest" | "WebhookRequest" => self.run_legacy_webhook(task_name, job).await,
            "Command" | "ShellCommand" | "ExecCommand" | "RunScript" => {
                let cmd = ["Command", "CMD", "Script", "Content"]
                    .iter()
                    .find_map(|k| opts.get(*k).and_then(|v| v.as_str()))
                    .unwrap_or("");
                if cmd.is_empty() {
                    return Err("command is empty".into());
                }
                self.run_shell(task_name, cmd, 600).await
            }
            "BackupConfigToEmail" | "BackupConfig" | "BackupConfiguration" => self.run_backup_config(opts).await,
            _ => Ok(String::new()),
        }
    }

    pub fn start_task(self: &Arc<Self>, key: &str, trigger: &str, job_index: i64) -> StartResult {
        let now = now_ms();
        let snapshot = {
            let mut st = self.state.lock();
            let Some(it) = st.items.iter_mut().find(|x| x.key == key) else {
                return StartResult::NotFound;
            };
            if it.running {
                return StartResult::Busy;
            }
            it.running = true;
            it.running_at = now;
            it.run_state.last_run_at = now;
            it.run_state.last_trigger = trigger.to_string();
            it.run_state.running = true;
            it.clone()
        };
        let this = Arc::clone(self);
        let key_c = key.to_string();
        let trigger_c = trigger.to_string();
        tokio::spawn(async move {
            this.execute_task(&key_c, snapshot, &trigger_c, job_index).await;
        });
        StartResult::Started
    }

    async fn execute_task(self: Arc<Self>, key: &str, snapshot: CronItem, trigger: &str, job_index: i64) {
        let start_ms = now_ms();
        let tz = self.timezone();
        let name = snapshot.name.clone();
        let trigger_msg = {
            let mut st = self.state.lock();
            let msg = if trigger == "schedule" {
                let expr = cron_expression_for(&snapshot, local_from_utc_ms(&tz, start_ms)).unwrap_or_default();
                format!("计划任务 {} 按计划触发 [{}]", name, expr.trim())
            } else if trigger == "boot" || trigger == "lucky_start" {
                format!("计划任务 {} 开机触发", name)
            } else if job_index >= 0 {
                format!("手动触发计划任务 {} 的第 {} 个子任务", name, job_index + 1)
            } else {
                format!("手动触发计划任务 {}", name)
            };
            Self::add_log_with_tz(&mut st, &tz, msg.clone());
            msg
        };
        self.logs.info("cron", trigger_msg);

        let all_jobs = snapshot.jobs.clone().unwrap_or_default();
        let run_all = job_index < 0;
        let jobs: Vec<CronJob> = if job_index >= 0 {
            all_jobs.get(job_index as usize).cloned().into_iter().collect()
        } else {
            all_jobs.clone()
        };
        let mut errs: Vec<String> = Vec::new();
        if run_all && snapshot.parallel && jobs.len() > 1 {
            let mut futs = Vec::new();
            for j in jobs.iter().cloned() {
                let this = Arc::clone(&self);
                let tname = name.clone();
                futs.push(async move {
                    let r = this.run_job(&tname, &j).await;
                    (j, r)
                });
            }
            let results = futures_util::future::join_all(futs).await;
            for (j, res) in results {
                if let Err(e) = res {
                    self.add_log(format!("计划任务 {} 的子任务 {} 执行失败：{}", name, Self::job_name(&j), e));
                    errs.push(e);
                }
            }
        } else {
            for j in jobs.iter() {
                match self.run_job(&name, j).await {
                    Ok(_) => {}
                    Err(e) => {
                        self.add_log(format!("计划任务 {} 的子任务 {} 执行失败：{}", name, Self::job_name(j), e));
                        errs.push(e);
                        if run_all && !snapshot.parallel {
                            self.add_log(format!("计划任务 {} 已中止", name));
                            break;
                        }
                    }
                }
            }
        }

        let end_ms = now_ms();
        let elapsed = (end_ms - start_ms) as f64 / 1000.0;
        let result = if errs.is_empty() { "success".to_string() } else { "failed".to_string() };
        let err_str = errs.join("; ");
        let finish_msg;
        {
            let mut st = self.state.lock();
            finish_msg = if errs.is_empty() {
                let m = format!("任务 {} 执行完成，耗时 {:.1} 秒", name, elapsed);
                Self::add_log_with_tz(&mut st, &tz, m.clone());
                m
            } else {
                let m = format!("任务 {} 执行失败，耗时 {:.1} 秒：{}", name, elapsed, err_str);
                Self::add_log_with_tz(&mut st, &tz, m.clone());
                m
            };
            if let Some(it) = st.items.iter_mut().find(|x| x.key == key) {
                it.running = false;
                it.running_at = 0;
                it.run_state.running = false;
                it.run_state.running_duration_ms = 0;
                it.run_state.last_run_at = start_ms;
                it.run_state.last_finished_at = end_ms;
                it.run_state.last_duration_ms = end_ms - start_ms;
                it.run_state.last_result = result;
                it.run_state.last_error = err_str;
                it.run_state.last_trigger = trigger.to_string();
                it.run_state.execution_progress.stage = String::new();
                if trigger == "schedule" && it.typ == 0 && job_index < 0 {
                    it.enable = false;
                }
            }
            self.save_locked(&st);
        }
        self.logs.info("cron", finish_msg);
    }

    async fn scheduler_tick(self: &Arc<Self>) {
        let now = now_ms();
        let tz = self.timezone();
        let now_local = local_from_utc_ms(&tz, now);
        let ref_local = local_from_utc_ms(&tz, now - 750);
        let mut due: Vec<String> = Vec::new();
        {
            let mut st = self.state.lock();
            let mut last = self.last_fired.lock();
            for it in st.items.iter() {
                if !it.enable || it.typ < 0 || it.typ > 7 || it.running {
                    continue;
                }
                let expr = match cron_expression_for(it, now_local) {
                    Ok(e) if !e.trim().is_empty() => e,
                    _ => continue,
                };
                let sc = match parse_cron_expression(&expr) {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let Some(next_local) = sc.next_after(ref_local) else { continue; };
                let next_ms = epoch_from_local(&tz, next_local) * 1000;
                if next_ms > now {
                    continue;
                }
                if last.get(&it.key) == Some(&next_ms) {
                    continue;
                }
                last.insert(it.key.clone(), next_ms);
                due.push(it.key.clone());
            }
            if last.len() > 4096 {
                let cutoff = now - 3_600_000;
                last.retain(|_, v| *v > cutoff);
            }
        }
        for key in due {
            let _ = self.start_task(&key, "schedule", -1);
        }
    }
}
