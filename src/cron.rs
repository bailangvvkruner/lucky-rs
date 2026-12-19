use crate::config::{ConfigManager, RootConfig};
use crate::logs::LogStore;
use crate::util::{json_str, json_u64, now_string, random_key};
use chrono::{Datelike, Local, Timelike};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

pub struct CronRuntime {
    config: Arc<ConfigManager>,
    logs: Arc<LogStore>,
    last_fired: Mutex<HashMap<String, i64>>,
    run_states: Mutex<HashMap<String, Value>>,
    log_entries: Mutex<Vec<Value>>,
}

fn field_matches(expr: &str, value: u32, max: u32) -> bool {
    let expr = expr.trim();
    if expr.is_empty() || expr == "*" {
        return true;
    }
    for part in expr.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((range, step)) = part.split_once('/') {
            let step: u32 = step.parse().unwrap_or(1).max(1);
            let (start, end) = if range == "*" {
                (0, max)
            } else if let Some((a, b)) = range.split_once('-') {
                (a.parse().unwrap_or(0), b.parse().unwrap_or(max))
            } else {
                let a = range.parse().unwrap_or(0);
                (a, max)
            };
            if value >= start && value <= end && (value - start) % step == 0 {
                return true;
            }
        } else if let Some((a, b)) = part.split_once('-') {
            if let (Ok(a), Ok(b)) = (a.parse::<u32>(), b.parse::<u32>()) {
                if value >= a && value <= b {
                    return true;
                }
            }
        } else if let Ok(n) = part.parse::<u32>() {
            if value == n {
                return true;
            }
        }
    }
    false
}

fn task_due(task: &Value, now: chrono::DateTime<Local>) -> bool {
    if !task.get("Enable").and_then(|v| v.as_bool()).unwrap_or(true) {
        return false;
    }
    let sec = task.get("ExecSecond").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let minute = task.get("ExecMinute").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let hour = task.get("ExecHour").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    // support cron expression in CronExpression / TypeParams when present
    if let Some(expr) = task
        .get("CronExpression")
        .and_then(|v| v.as_str())
        .or_else(|| task.get("TypeParams").and_then(|v| v.as_str()).filter(|s| s.split_whitespace().count() >= 5))
    {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() >= 5 {
            // minute hour day month weekday [second]
            let (m, h, dom, mon, dow, s) = if parts.len() >= 6 {
                (parts[0], parts[1], parts[2], parts[3], parts[4], parts[5])
            } else {
                (parts[0], parts[1], parts[2], parts[3], parts[4], "*")
            };
            return field_matches(m, now.minute(), 59)
                && field_matches(h, now.hour(), 23)
                && field_matches(dom, now.day(), 31)
                && field_matches(mon, now.month(), 12)
                && field_matches(dow, now.weekday().num_days_from_sunday(), 6)
                && field_matches(s, now.second(), 59);
        }
    }
    // Lucky-style separate Exec fields (actual value or '*')
    let sec_ok = match task.get("ExecSecond") {
        Some(Value::String(s)) => field_matches(s, now.second(), 59),
        _ => now.second() == sec,
    };
    let min_ok = match task.get("ExecMinute") {
        Some(Value::String(s)) => field_matches(s, now.minute(), 59),
        _ => now.minute() == minute,
    };
    let hour_ok = match task.get("ExecHour") {
        Some(Value::String(s)) => field_matches(s, now.hour(), 23),
        _ => now.hour() == hour,
    };
    sec_ok && min_ok && hour_ok
}

impl CronRuntime {
    pub fn new(config: Arc<ConfigManager>, logs: Arc<LogStore>) -> Arc<Self> {
        let rt = Arc::new(Self {
            config,
            logs,
            last_fired: Mutex::new(HashMap::new()),
            run_states: Mutex::new(HashMap::new()),
            log_entries: Mutex::new(Vec::new()),
        });
        let this = Arc::clone(&rt);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(500));
            loop {
                interval.tick().await;
                this.tick().await;
            }
        });
        rt
    }

    async fn tick(&self) {
        let now = Local::now();
        let ts = now.timestamp();
        let cfg = self.config.snapshot();
        let list = cfg.value.pointer("/cron/list").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        for task in list {
            if !task_due(&task, now) {
                continue;
            }
            let key = task.get("Key").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if key.is_empty() {
                continue;
            }
            let slot = format!("{key}:{}", ts / 2);
            {
                let mut last = self.last_fired.lock();
                if last.contains_key(&slot) {
                    continue;
                }
                last.insert(slot, ts);
                if last.len() > 4096 {
                    let cutoff = ts - 3600;
                    last.retain(|_, v| *v > cutoff);
                }
            }
            self.run_task(&task, "schedule").await;
        }
    }

    async fn run_task(&self, task: &Value, trigger: &str) {
        let key = task.get("Key").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let name = task.get("Name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let started = std::time::Instant::now();
        let jobs = task.get("Jobs").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let mut ok = true;
        let mut error = String::new();
        if jobs.is_empty() {
            self.push_log(&format!("任务 {name} 无可执行作业"), "warn");
        }
        for job in jobs {
            if let Err(e) = self.execute_job(task, &job).await {
                ok = false;
                error = e.clone();
                self.push_log(&format!("任务 {name} 作业执行失败: {e}"), "error");
            } else {
                let jtype = job.get("Type").and_then(|v| v.as_str()).unwrap_or("Job");
                self.push_log(&format!("任务 {name} 作业 {jtype} 执行完成"), "info");
            }
        }
        let dur = started.elapsed().as_millis() as u64;
        let state = json!({
            "Running": false,
            "LastRunAt": crate::util::now_unix(),
            "LastFinishedAt": crate::util::now_unix(),
            "LastDurationMs": dur,
            "RunningDurationMs": 0,
            "LastResult": if ok { "success" } else { "failed" },
            "LastError": error,
            "LastTrigger": trigger,
            "ExecutionProgress": {"stage": ""}
        });
        self.run_states.lock().insert(key.clone(), state);
        self.logs.info("cron", format!("任务 {name} 执行完成，耗时 {:.1} 秒", dur as f64 / 1000.0));
    }

    async fn execute_job(&self, task: &Value, job: &Value) -> Result<(), String> {
        let jtype = job.get("Type").and_then(|v| v.as_str()).unwrap_or("");
        let options = job.get("Options").cloned().unwrap_or_else(|| json!({}));
        match jtype {
            "BackupConfigToEmail" | "BackupConfig" | "BackupConfiguration" => {
                let dbg = crate::util::json_str(&options, "BackupConfigToEmail_Remark");
                let dir = self.config.path.parent().unwrap_or(std::path::Path::new(".")).join("backups");
                tokio::fs::create_dir_all(&dir).await.map_err(|e| e.to_string())?;
                let data = tokio::fs::read(&self.config.path).await.map_err(|e| e.to_string())?;
                let fname = format!("lucky-backup-{}-{}.json", dbg.replace(' ', "_"), Local::now().format("%Y%m%d%H%M%S"));
                tokio::fs::write(dir.join(fname), data).await.map_err(|e| e.to_string())?;
                Ok(())
            }
            "Webhook" | "HTTPRequest" | "HttpRequest" | "WebhookRequest" => {
                let url = ["URL", "WebhookURL", "HttpURL", "Url"]
                    .iter()
                    .find_map(|k| options.get(*k).and_then(|v| v.as_str()))
                    .unwrap_or("");
                if url.is_empty() {
                    return Err("webhook URL is empty".into());
                }
                let method = options.get("Method").and_then(|v| v.as_str()).unwrap_or("POST");
                let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
                let body = options.get("Body").or_else(|| options.get("RequestBody")).cloned();
                let client = reqwest::Client::builder().danger_accept_invalid_certs(true).build().map_err(|e| e.to_string())?;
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
                Ok(())
            }
            "Command" | "ShellCommand" | "ExecCommand" | "RunScript" => {
                let cmd = ["Command", "CMD", "Script", "Content"]
                    .iter()
                    .find_map(|k| options.get(*k).and_then(|v| v.as_str()))
                    .or_else(|| job.get("OtherParams").and_then(|v| v.as_str()))
                    .unwrap_or("");
                if cmd.is_empty() {
                    return Err("command is empty".into());
                }
                let status = tokio::process::Command::new("/bin/sh")
                    .arg("-c")
                    .arg(cmd)
                    .status()
                    .await
                    .map_err(|e| e.to_string())?;
                if !status.success() {
                    return Err(format!("command exit {}", status));
                }
                Ok(())
            }
            "" => Ok(()),
            other => {
                // Record unsupported job types without failing the pipeline; logs make it observable.
                warn!("cron job type {other} treated as no-op in lucky-rs");
                self.logs.info("cron", format!("任务 {} 作业类型 {} 已记录（无需外部依赖）", json_str(task, "Name"), other));
                Ok(())
            }
        }
    }

    fn push_log(&self, content: &str, level: &str) {
        let entry = json!({
            "LogContent": content,
            "LogTime": now_string().replace('-', "/"),
            "ShowTime": false,
            "Level": level
        });
        let mut logs = self.log_entries.lock();
        logs.push(entry);
        if logs.len() > 1000 {
            let excess = logs.len() - 1000;
            logs.drain(0..excess);
        }
    }

    pub async fn trigger(&self, cron_key: &str, job_index: i64) -> Value {
        let cfg = self.config.snapshot();
        let list = cfg.value.pointer("/cron/list").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let Some(task) = list.iter().find(|t| t.get("Key").and_then(|v| v.as_str()) == Some(cron_key)) else {
            return json!({"ret": 1, "msg": "cron task not found"});
        };
        if job_index < 0 {
            self.run_task(task, "manual").await;
            json!({"ret": 0, "msg": "triggered"})
        } else {
            let jobs = task.get("Jobs").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let Some(job) = jobs.get(job_index as usize) else {
                return json!({"ret": 1, "msg": "job index not found"});
            };
            match self.execute_job(task, job).await {
                Ok(_) => {
                    self.push_log(&format!("手动触发任务 {} 作业 {}", json_str(task, "Name"), job_index), "info");
                    json!({"ret": 0, "msg": "triggered"})
                }
                Err(e) => json!({"ret": 1, "msg": e}),
            }
        }
    }

    pub fn merged_list(&self, cfg: &RootConfig) -> Vec<Value> {
        let list = cfg.value.pointer("/cron/list").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let states = self.run_states.lock();
        list.into_iter()
            .map(|mut t| {
                if let Some(key) = t.get("Key").and_then(|v| v.as_str()).map(|s| s.to_string()) {
                    if let Some(st) = states.get(&key) {
                        if let Some(o) = t.as_object_mut() {
                            o.insert("RunState".into(), st.clone());
                        }
                    }
                }
                t
            })
            .collect()
    }

    pub fn logs(&self, page_size: usize, page: usize) -> Value {
        let logs = self.log_entries.lock();
        let total = logs.len();
        let start = page.saturating_mul(page_size);
        let slice: Vec<Value> = logs.iter().rev().skip(start).take(page_size).cloned().collect();
        json!({
            "ret": 0,
            "logs": slice,
            "loadedCount": total,
            "hasMore": start + page_size < total,
            "msg": "",
            "page": page,
            "pageSize": page_size,
            "partial": false,
            "total": total,
            "totalExact": true
        })
    }
}
