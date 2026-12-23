use chrono::Utc;
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sysinfo::System;

pub struct StatusCollector {
    start: Instant,
    sys: Mutex<System>,
    last_net_in: AtomicU64,
    last_net_out: AtomicU64,
    last_net_sample: Mutex<Option<(Instant, u64, u64)>>,
    speed_in: AtomicU64,
    speed_out: AtomicU64,
    cpu_percent: Mutex<f32>,
    last_refresh: Mutex<Instant>,
    timezone: Mutex<String>,
}

fn read_net_dev() -> (u64, u64) {
    let Ok(text) = std::fs::read_to_string("/proc/net/dev") else {
        return (0, 0);
    };
    let mut rx = 0u64;
    let mut tx = 0u64;
    for line in text.lines().skip(2) {
        let Some((_, rest)) = line.split_once(':') else { continue };
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() >= 9 {
            rx += cols[0].parse::<u64>().unwrap_or(0);
            tx += cols[8].parse::<u64>().unwrap_or(0);
        }
    }
    (rx, tx)
}

impl StatusCollector {
    pub fn new() -> Arc<Self> {
        let mut sys = System::new_all();
        sys.refresh_all();
        let (rx, tx) = read_net_dev();
        Arc::new(Self {
            start: Instant::now(),
            sys: Mutex::new(sys),
            last_net_in: AtomicU64::new(rx),
            last_net_out: AtomicU64::new(tx),
            last_net_sample: Mutex::new(Some((Instant::now(), rx, tx))),
            speed_in: AtomicU64::new(0),
            speed_out: AtomicU64::new(0),
            cpu_percent: Mutex::new(0.0),
            last_refresh: Mutex::new(Instant::now() - Duration::from_secs(2)),
            timezone: Mutex::new("Asia/Shanghai".to_string()),
        })
    }

    fn sample_net(&self) {
        let (rx, tx) = read_net_dev();
        let now = Instant::now();
        let mut guard = self.last_net_sample.lock();
        if let Some((prev_at, prev_rx, prev_tx)) = *guard {
            let dt = now.duration_since(prev_at).as_secs_f64().max(0.001);
            if dt >= 0.25 {
                let in_s = (rx.saturating_sub(prev_rx) as f64 / dt) as u64;
                let out_s = (tx.saturating_sub(prev_tx) as f64 / dt) as u64;
                self.speed_in.store(in_s, Ordering::Relaxed);
                self.speed_out.store(out_s, Ordering::Relaxed);
                *guard = Some((now, rx, tx));
            }
        } else {
            *guard = Some((now, rx, tx));
        }
        self.last_net_in.store(rx, Ordering::Relaxed);
        self.last_net_out.store(tx, Ordering::Relaxed);
    }

    fn refresh(&self) {
        let mut last = self.last_refresh.lock();
        if last.elapsed() < Duration::from_millis(800) {
            return;
        }
        *last = Instant::now();
        drop(last);
        self.sample_net();
        let mut sys = self.sys.lock();
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        *self.cpu_percent.lock() = sys.global_cpu_usage();
    }

    pub fn set_timezone(&self, tz: &str) {
        let tz = tz.trim();
        if !tz.is_empty() {
            *self.timezone.lock() = tz.to_string();
        }
    }

    fn fmt_ts(&self, secs: i64, fmt: &str) -> String {
        let tz = self.timezone.lock().clone();
        crate::cron::format_local_seconds(&tz, fmt, secs)
    }

    pub fn status(&self) -> Value {
        self.refresh();
        let sys = self.sys.lock();
        let total_mem = sys.total_memory();
        let used_mem = sys.used_memory();
        let proc_mem = sys
            .process(sysinfo::get_current_pid().unwrap_or(sysinfo::Pid::from_u32(0)))
            .map(|p| p.memory())
            .unwrap_or(used_mem.min(160 * 1024 * 1024));
        let proc_cpu = sys
            .process(sysinfo::get_current_pid().unwrap_or(sysinfo::Pid::from_u32(0)))
            .map(|p| p.cpu_usage())
            .unwrap_or(0.0);
        let now_secs = Utc::now().timestamp();
        let uptime = sysinfo::System::uptime() as i64;
        let boot_secs = now_secs - uptime;
        let run_secs = self.start.elapsed().as_secs() as i64;
        let run_start_secs = now_secs - run_secs;
        let cpu = *self.cpu_percent.lock();
        let unused_mem = total_mem.saturating_sub(used_mem);
        let used_cpu = format!("{:.2}%", cpu);
        json!({
            "data": {
                "HeapInuse": format!("{:.2}MB", proc_mem as f64 / 1024.0 / 1024.0),
                "NumForcedGC": 0,
                "NumGC": 0,
                "currentProcessUsedCPU": format!("{:.2}%", proc_cpu),
                "currentTCPConnections": "0",
                "currentUDPConnections": "0",
                "goroutine": sys.processes().len().to_string(),
                "handleCount": std::fs::read_dir("/proc/self/fd").map(|d| d.count()).unwrap_or(0),
                "lastNetInSpeed": self.speed_in.load(Ordering::Relaxed),
                "lastNetOutSpeed": self.speed_out.load(Ordering::Relaxed),
                "maxTCPConnections": "1024",
                "netin": self.last_net_in.load(Ordering::Relaxed),
                "netout": self.last_net_out.load(Ordering::Relaxed),
                "processUsedMem": format!("{:.2}MB", proc_mem as f64 / 1024.0 / 1024.0),
                "queryTime": self.fmt_ts(now_secs, "%Y-%m-%d %H:%M:%S"),
                "runTime": self.fmt_ts(run_start_secs, "%Y-%m-%d %H:%M:%S"),
                "systemBootTime": self.fmt_ts(boot_secs, "%Y-%m-%d %H:%M:%S"),
                "totleMem": total_mem,
                "unusedMem": unused_mem,
                "usedCPU": used_cpu,
                "usedMem": used_mem,
            },
            "ret": 0
        })
    }

    pub fn host_overview(&self) -> Value {
        let total_processes = std::fs::read_dir("/proc")
            .map(|rd| rd.flatten().filter(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit())).count())
            .unwrap_or(0);
        let mut total_conns = 0usize;
        let mut listening = 0usize;
        let mut established = 0usize;
        let mut external = 0usize;
        for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
            let Ok(text) = std::fs::read_to_string(path) else { continue };
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 4 { continue; }
                total_conns += 1;
                match cols[3] {
                    "0A" => listening += 1,
                    "01" => established += 1,
                    _ => {}
                }
                if cols[3] == "01" || cols[3] == "02" || cols[3] == "03" {
                    let remote = cols[2];
                    let host = remote.split(':').next().unwrap_or("");
                    if !(host == "0100007F" || host == "00000000" || host.ends_with("00000000000000000000000001000000") || host == "00000000000000000000000000000000") {
                        external += 1;
                    }
                }
            }
        }
        for path in ["/proc/net/udp", "/proc/net/udp6"] {
            if let Ok(text) = std::fs::read_to_string(path) {
                total_conns += text.lines().skip(1).filter(|l| !l.trim().is_empty()).count();
            }
        }
        json!({
            "overview": {
                "totalProcesses": total_processes,
                "runningProcesses": total_processes,
                "listeningProcesses": total_processes,
                "totalConnections": total_conns,
                "externalConnections": external,
                "listeningConnections": listening,
                "establishedCount": established
            },
            "ret": 0
        })
    }

    fn listening_tcp_by_pid() -> std::collections::HashMap<u32, Vec<(u16, String)>> {
        use std::collections::HashMap;
        let mut inode_port: HashMap<u64, u16> = HashMap::new();
        for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
            let Ok(text) = std::fs::read_to_string(path) else { continue };
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 10 || cols[3] != "0A" { continue; }
                let Some((_, port_hex)) = cols[1].rsplit_once(':') else { continue };
                let Ok(port) = u16::from_str_radix(port_hex, 16) else { continue };
                if let Ok(inode) = cols[9].parse::<u64>() {
                    inode_port.insert(inode, port);
                }
            }
        }
        let mut by_pid: HashMap<u32, Vec<(u16, String)>> = HashMap::new();
        let Ok(rd) = std::fs::read_dir("/proc") else { return by_pid };
        for ent in rd.flatten() {
            let name = ent.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
            let mut ports: Vec<u16> = Vec::new();
            let mut has_unmapped_socket = false;
            for fd in fds.flatten() {
                if let Ok(link) = std::fs::read_link(fd.path()) {
                    let s = link.to_string_lossy();
                    if let Some(rest) = s.strip_prefix("socket:[") {
                        if let Some(inode) = rest.strip_suffix(']').and_then(|v| v.parse::<u64>().ok()) {
                            if let Some(port) = inode_port.get(&inode) {
                                ports.push(*port);
                            } else {
                                has_unmapped_socket = true;
                            }
                        }
                    }
                }
            }
            if has_unmapped_socket {
                ports.push(0);
            }
            if !ports.is_empty() {
                ports.sort_unstable();
                ports.dedup();
                by_pid.insert(pid, ports.into_iter().map(|p| (p, "TCP".to_string())).collect());
            }
        }
        by_pid
    }

    pub fn host_processes(&self) -> Value {
        self.refresh();
        let sys = self.sys.lock();
        let uid_name = |uid: u32| -> String {
            if uid == 0 { return "root".to_string(); }
            if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
                for line in passwd.lines() {
                    let mut parts = line.split(':');
                    let name = parts.next().unwrap_or("");
                    let _pw = parts.next();
                    let id = parts.next().unwrap_or("");
                    if id.parse::<u32>().ok() == Some(uid) { return name.to_string(); }
                }
            }
            uid.to_string()
        };
        let listening = Self::listening_tcp_by_pid();
        let my_pid = std::process::id();
        let self_pid = std::fs::read_link("/proc/self")
            .ok()
            .and_then(|p| p.file_name().and_then(|n| n.to_str()).and_then(|s| s.parse::<u32>().ok()));
        let mut list: Vec<Value> = sys.processes().values().filter(|p| p.thread_kind().is_none()).map(|p| {
            let pid = p.pid().as_u32();
            let is_current = pid == my_pid || Some(pid) == self_pid;
            let status = match format!("{:?}", p.status()).as_str() {
                "Run" => "running",
                "Sleep" => "sleep",
                "Idle" => "idle",
                "Zombie" => "zombie",
                "Stop" => "stop",
                "Dead" => "dead",
                "Wakekill" => "wakekill",
                "Waking" => "waking",
                "Parked" => "parked",
                "Tracing" => "tracing",
                _ => "unknown",
            };
            let command = std::fs::read(format!("/proc/{pid}/cmdline"))
                .ok()
                .map(|b| {
                    let s = String::from_utf8_lossy(&b).replace('\0', " ");
                    s.trim().to_string()
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| p.name().to_string_lossy().to_string());
            let uid = std::fs::read_to_string(format!("/proc/{pid}/status"))
                .ok()
                .and_then(|text| text.lines().find(|l| l.starts_with("Uid:")).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u32>().ok()))
                .unwrap_or(0);
            let eps: Vec<Value> = listening.get(&pid).map(|ports| ports.iter().map(|(port, proto)| json!({"port": port, "protocol": proto})).collect()).unwrap_or_default();
            let lports: Vec<u16> = listening.get(&pid).map(|ports| ports.iter().map(|(port, _)| *port).collect()).unwrap_or_default();
            json!({
                "pid": pid,
                "name": p.name().to_string_lossy(),
                "username": uid_name(uid),
                "status": status,
                "cpuPercent": p.cpu_usage() as f64,
                "memoryBytes": p.memory(),
                "command": command,
                "startedAt": p.start_time(),
                "isCurrentProcess": is_current,
                "listeningPorts": lports,
                "listeningEndpoints": eps
            })
        }).collect();
        // Emulators (e.g. qemu-user) or restricted /proc mounts can hide the current
        // process from a sysinfo process scan; make sure it is always represented.
        if !list.iter().any(|v| v["isCurrentProcess"].as_bool() == Some(true)) {
            let pid = self_pid.unwrap_or(my_pid);
            let name = std::fs::read_to_string("/proc/self/comm")
                .map(|s| s.trim().to_string())
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "lucky-rs".to_string());
            let command = std::fs::read("/proc/self/cmdline")
                .map(|b| String::from_utf8_lossy(&b).replace('\0', " "))
                .map(|s| s.trim().to_string())
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| name.clone());
            let uid = std::fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|text| text.lines().find(|l| l.starts_with("Uid:")).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u32>().ok()))
                .unwrap_or(0);
            let self_proc = sys.process(sysinfo::Pid::from_u32(pid));
            let eps: Vec<Value> = listening.get(&pid).map(|ports| ports.iter().map(|(port, proto)| json!({"port": port, "protocol": proto})).collect()).unwrap_or_default();
            let lports: Vec<u16> = listening.get(&pid).map(|ports| ports.iter().map(|(port, _)| *port).collect()).unwrap_or_default();
            list.push(json!({
                "pid": pid,
                "name": name,
                "username": uid_name(uid),
                "status": "running",
                "cpuPercent": self_proc.map(|p| p.cpu_usage() as f64).unwrap_or(0.0),
                "memoryBytes": self_proc.map(|p| p.memory()).unwrap_or(0),
                "command": command,
                "startedAt": self_proc.map(|p| p.start_time()).unwrap_or(0),
                "isCurrentProcess": true,
                "listeningPorts": lports,
                "listeningEndpoints": eps
            }));
        }
        list.sort_by(|a, b| b["cpuPercent"].as_f64().partial_cmp(&a["cpuPercent"].as_f64()).unwrap_or(std::cmp::Ordering::Equal));
        json!({"list": list, "ret": 0})
    }

    pub fn uptime_secs(&self) -> u64 {
        self.start.elapsed().as_secs()
    }

    pub fn storage_capacity(&self) -> Value {
        use sysinfo::Disks;
        let disks = Disks::new_with_refreshed_list();
        let mut volumes = Vec::new();
        let mut choices = Vec::new();
        for d in disks.list() {
            let mount = d.mount_point().to_string_lossy().to_string();
            let fs = d.file_system().to_string_lossy().to_string();
            let id = format!("{:032x}", fxhash(&mount));
            let total = d.total_space();
            let avail = d.available_space();
            let used = total.saturating_sub(avail);
            let v = json!({
                "id": id,
                "mountPoint": mount,
                "fileSystem": fs,
                "automatic": true,
                "total": total,
                "used": used,
                "available": avail,
                "state": "available",
                "sampledAt": Utc::now().to_rfc3339(),
                "lastAvailableAt": Utc::now().to_rfc3339(),
            });
            choices.push(json!({"id": id, "mountPoint": mount, "fileSystem": fs, "automatic": true}));
            volumes.push(v);
        }
        json!({"capacity": {"mode": "auto", "state": "available", "volumes": volumes, "choices": choices}, "ret": 0})
    }
}

fn fxhash(s: &str) -> u128 {
    let mut h: u128 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u128;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}
