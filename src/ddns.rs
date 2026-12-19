use crate::config::ConfigManager;
use crate::logs::LogStore;
use crate::util::now_string;
use base64::Engine as _;
use dns_update::{DnsRecord, DnsRecordType, DnsUpdater};
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

#[derive(Clone, Default)]
struct TaskState {
    ipv4: String,
    ipv6: String,
    ipv4_err: String,
    ipv6_err: String,
    last_check: String,
    last_ok: u64,
    v4_history: Vec<Value>,
    v6_history: Vec<Value>,
    next_check_unix: u64,
}

pub struct DdnsRuntime {
    config: Arc<ConfigManager>,
    logs: Arc<LogStore>,
    states: Mutex<HashMap<String, TaskState>>,
    running: Mutex<HashMap<String, bool>>,
    client: reqwest::Client,
}

pub fn extract_ip(text: &str, want_v6: bool) -> Option<IpAddr> {
    let re_v4 = regex::Regex::new(r"(?:\b\d{1,3}\.){3}\d{1,3}\b").unwrap();
    let re_v6 = regex::Regex::new(r"(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}").unwrap();
    if want_v6 {
        for m in re_v6.find_iter(text) {
            let s = m.as_str();
            if s.matches(':').count() >= 2 {
                if let Ok(ip) = s.parse::<Ipv6Addr>() {
                    if !ip.is_unspecified() && !ip.is_loopback() {
                        return Some(IpAddr::V6(ip));
                    }
                }
            }
        }
        // sometimes DNS answer returns IPv4-mapped or plain v4, ignore
        None
    } else {
        for m in re_v4.find_iter(text) {
            if let Ok(ip) = m.as_str().parse::<Ipv4Addr>() {
                return Some(IpAddr::V4(ip));
            }
        }
        None
    }
}

impl DdnsRuntime {
    pub fn new(config: Arc<ConfigManager>, logs: Arc<LogStore>) -> Arc<Self> {
        // dns-update uses reqwest 0.13 with rustls-no-provider; install the same ring
        // provider that the rest of lucky-rs uses before any provider client is built.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(20))
            .build()
            .expect("ddns client");
        let rt = Arc::new(Self {
            config,
            logs,
            states: Mutex::new(HashMap::new()),
            running: Mutex::new(HashMap::new()),
            client,
        });
        let this = Arc::clone(&rt);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                this.tick().await;
            }
        });
        rt
    }

    async fn tick(self: &Arc<Self>) {
        let now = crate::util::now_unix();
        let cfg = self.config.snapshot();
        let list = cfg.value.pointer("/ddns/tasks").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let module_enable = cfg.value.pointer("/ddns/configure/Enable").and_then(|v| v.as_bool()).unwrap_or(true);
        if !module_enable {
            return;
        }
        for task in list {
            if !task.get("Enable").and_then(|v| v.as_bool()).unwrap_or(true) {
                continue;
            }
            let key = task.get("TaskKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if key.is_empty() {
                continue;
            }
            let due = {
                let mut states = self.states.lock();
                let st = states.entry(key.clone()).or_default();
                if st.next_check_unix == 0 {
                    let delay = task.get("FirstCheckDelay").and_then(|v| v.as_u64()).unwrap_or(2).min(5).max(1);
                    st.next_check_unix = now + delay;
                    false
                } else {
                    st.next_check_unix <= now
                }
            };
            if !due {
                continue;
            }
            if self.running.lock().get(&key).copied().unwrap_or(false) {
                continue;
            }
            let this = Arc::clone(self);
            let task2 = task.clone();
            let key2 = key.clone();
            tokio::spawn(async move {
                this.sync_task_key(&key2, &task2).await;
            });
        }
    }

    pub async fn tick_manual(&self, task: &Value) {
        let key = task.get("TaskKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let _ = self.sync_task(&key, task, true).await;
    }

    async fn sync_task_key(&self, key: &str, task: &Value) {
        let _ = self.sync_task(key, task, false).await;
    }

    pub async fn sync_task(&self, key: &str, task: &Value, force: bool) -> Value {
        {
            let mut running = self.running.lock();
            if let Some(r) = running.get_mut(key) {
                *r = true;
            } else {
                running.insert(key.to_string(), true);
            }
        }
        let interval = task.get("Intervals").and_then(|v| v.as_u64()).unwrap_or(36).max(1);
        let task_type = task.get("TaskType").and_then(|v| v.as_str()).unwrap_or("IPv4").to_string();
        let tt = task_type.to_ascii_lowercase();
        let both = tt.contains("both")
            || tt.contains("all")
            || tt.contains("dual")
            || (tt.contains("v4") && tt.contains("v6"))
            || (tt.contains("ipv4") && tt.contains("ipv6"));
        let want_v4 = both || tt.contains("v4") || tt.contains("ipv4") || !tt.contains("v6");
        let want_v6 = both || tt.contains("v6") || tt.contains("ipv6");
        let mut v4 = String::new();
        let mut v6 = String::new();
        let mut v4_err = String::new();
        let mut v6_err = String::new();
        let mut success = true;

        if want_v4 {
            match self.resolve_ip(task, false).await {
                Ok(Some(ip)) => v4 = ip.to_string(),
                Ok(None) => { v4_err = "no IPv4 address found".into(); success = false; }
                Err(e) => { v4_err = e; success = false; }
            }
        }
        if want_v6 {
            match self.resolve_ip(task, true).await {
                Ok(Some(ip)) => v6 = ip.to_string(),
                Ok(None) => { v6_err = "no IPv6 address found".into(); success = false; }
                Err(e) => { v6_err = e; success = false; }
            }
        }

        if success {
            if want_v6 && !v6.is_empty() {
                if let Err(e) = self.update_dns(task, &v6, true).await {
                    v6_err = e;
                    success = false;
                }
            }
            if want_v4 && !v4.is_empty() {
                if let Err(e) = self.update_dns(task, &v4, false).await {
                    v4_err = e;
                    success = false;
                }
            }
        }
        let mut ans = json!({"ret": 0, "ipv4": v4, "ipv6": v6});

        let now = crate::util::now_unix();
        {
            let mut states = self.states.lock();
            let st = states.entry(key.to_string()).or_default();
            let changed = (!v4.is_empty() && v4 != st.ipv4) || (!v6.is_empty() && v6 != st.ipv6);
            if !v4.is_empty() {
                st.ipv4 = v4.clone();
                st.v4_history.push(json!({"IPaddr": v4, "RecordTime": now_string()}));
                if st.v4_history.len() > 50 { st.v4_history.remove(0); }
            }
            if !v6.is_empty() {
                st.ipv6 = v6.clone();
                st.v6_history.push(json!({"IPaddr": v6, "RecordTime": now_string()}));
                if st.v6_history.len() > 50 { st.v6_history.remove(0); }
            }
            st.ipv4_err = v4_err.clone();
            st.ipv6_err = v6_err.clone();
            st.last_check = now_string();
            if success {
                st.last_ok = now;
            }
            st.next_check_unix = now + interval;
            if changed || force {
                self.logs.info("ddns", format!("任务 {} 同步 {} {}", task.get("TaskName").and_then(|v| v.as_str()).unwrap_or(""), if v4.is_empty() { "" } else { &v4 }, v6));
            }
        }
        self.running.lock().remove(key);
        let mut res = json!({
            "ret": 0,
            "ipv4Addr": v4,
            "ipv6Addr": v6,
            "ipv4AddrErrMsg": v4_err,
            "ipv6AddrErrMsg": v6_err,
            "success": success,
        });
        if let Some(o) = res.as_object_mut() {
            o.insert("ipv4".into(), json!(v4));
            o.insert("ipv6".into(), json!(v6));
        }
        ans = res;
        ans
    }

    async fn resolve_ip(&self, task: &Value, v6: bool) -> Result<Option<IpAddr>, String> {
        let prefix = if v6 { "V6" } else { "V4" };
        let enabled = task
            .get(&format!("{prefix}QueryIPEnable"))
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if !enabled {
            return Ok(None);
        }
        let qtype = task
            .get(&format!("{prefix}QueryIPType"))
            .and_then(|v| v.as_str())
            .unwrap_or(if v6 { "netInterface" } else { "url" });
        match qtype {
            "url" | "URL" | "http" => {
                let urls = task
                    .get(&format!("{prefix}QueryUrl"))
                    .or_else(|| task.get(&format!("{prefix}QueryIPUrl")))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                for url in urls.lines().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    match self.client.get(url).send().await {
                        Ok(resp) => {
                            if let Ok(text) = resp.text().await {
                                if let Some(ip) = extract_ip(&text, v6) {
                                    return Ok(Some(ip));
                                }
                            }
                        }
                        Err(e) => warn!("ddns url {url} failed: {e}"),
                    }
                }
                Ok(None)
            }
            "netInterface" | "interface" | "local" => {
                let iface = task
                    .get(&format!("{prefix}NetInterface"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let ips = interface_ips(iface, v6);
                Ok(ips.into_iter().next())
            }
            "script" | "command" | "cmd" => {
                let script = task
                    .get(&format!("{prefix}GetIPScript"))
                    .or_else(|| task.get("GetIPCommand"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if script.is_empty() {
                    return Ok(None);
                }
                let out = tokio::process::Command::new("/bin/sh").arg("-c").arg(script).output().await.map_err(|e| e.to_string())?;
                let text = String::from_utf8_lossy(&out.stdout);
                Ok(extract_ip(&text, v6))
            }
            "" => {
                let generic = task.get("URL").and_then(|v| v.as_str()).unwrap_or("");
                for url in generic.lines().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    if let Ok(resp) = self.client.get(url).send().await {
                        if let Ok(text) = resp.text().await {
                            if let Some(ip) = extract_ip(&text, v6) {
                                return Ok(Some(ip));
                            }
                        }
                    }
                }
                Ok(None)
            }
            other => Err(format!("unsupported IP query type: {other}")),
        }
    }

    async fn update_dns(&self, task: &Value, ip: &str, is_v6: bool) -> Result<(), String> {
        let dns = task.get("DNS").cloned().unwrap_or_else(|| json!({}));
        let provider = dns.get("Name").and_then(|v| v.as_str()).unwrap_or("callback").trim().to_ascii_lowercase();
        let records = task.get("Records").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        match provider.as_str() {
            "cloudflare" => self.update_cloudflare(&dns, &records, ip, is_v6).await,
            "callback" | "webhook" | "custom" => self.send_webhook(task, ip, is_v6).await,
            "duckdns" => self.update_duckdns(task, &dns, &records, ip, is_v6).await,
            "freemyip" => self.update_freemyip(task, &dns, &records, ip, is_v6).await,
            "dynv6" => self.update_dynv6(task, &dns, &records, ip, is_v6).await,
            "aliesa" => self.update_aliesa(task, &dns, &records, ip, is_v6).await,
            "dnshe" => self.update_dnshe(task, &dns, &records, ip, is_v6).await,
            "dnsla" => self.update_dnsla(task, &dns, &records, ip, is_v6).await,
            "dnspod" => self.update_dnspod(task, &dns, &records, ip, is_v6, false).await,
            "dnspodcom" => self.update_dnspod(task, &dns, &records, ip, is_v6, true).await,
            "dynadot" => self.update_dynadot(task, &dns, &records, ip, is_v6).await,
            "edgeone" => self.update_edgeone(task, &dns, &records, ip, is_v6).await,
            "jdcloud" => self.update_jdcloud(task, &dns, &records, ip, is_v6).await,
            "west" => self.update_west(task, &dns, &records, ip, is_v6).await,
            _ => match self.update_with_dns_update(task, &dns, &records, ip, is_v6).await {
                Ok(()) => Ok(()),
                Err(e) => {
                    if task.get("WebhookEnable").and_then(|v| v.as_bool()).unwrap_or(false)
                        || dns.pointer("/Callback/URL").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false)
                    {
                        self.send_webhook(task, ip, is_v6).await
                    } else {
                        Err(e)
                    }
                }
            },
        }
    }

    async fn update_cloudflare(&self, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let token = dns.get("Secret").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty())
            .or_else(|| dns.get("ID").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()))
            .unwrap_or("");
        if token.is_empty() {
            return Err("cloudflare secret/token is empty".into());
        }
        let rtype = if is_v6 { "AAAA" } else { "A" };
        for rec in records {
            if rec.get("Disable").and_then(|v| v.as_bool()).unwrap_or(false) {
                continue;
            }
            let rd = rec.get("SyncRecordData").cloned().unwrap_or_else(|| rec.clone());
            let declared_type = rd.get("type").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_uppercase();
            if !declared_type.is_empty() && declared_type != rtype {
                continue;
            }
            let full = rd.get("fullDomainName").and_then(|v| v.as_str()).unwrap_or("");
            let zone = rd.get("DomainName").and_then(|v| v.as_str()).unwrap_or("");
            if full.is_empty() || zone.is_empty() {
                continue;
            }
            let zone_id = match dns.get("ID").and_then(|v| v.as_str()) {
                Some(z) if !z.is_empty() && z != token && z.len() == 32 => z.to_string(),
                _ => {
                    let resp = self.client
                        .get("https://api.cloudflare.com/client/v4/zones")
                        .query(&[("name", zone)])
                        .bearer_auth(token)
                        .send().await.map_err(|e| e.to_string())?;
                    let v: Value = resp.json().await.map_err(|e| e.to_string())?;
                    v.pointer("/result/0/id").and_then(|x| x.as_str()).unwrap_or("").to_string()
                }
            };
            if zone_id.is_empty() {
                return Err(format!("cloudflare zone not found for {zone}"));
            }
            let list_url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records");
            let resp = self.client.get(&list_url).query(&[("name", full), ("type", rtype)]).bearer_auth(token).send().await.map_err(|e| e.to_string())?;
            let v: Value = resp.json().await.map_err(|e| e.to_string())?;
            let existing_id = v.pointer("/result/0/id").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let body = json!({
                "type": rtype, "name": full, "content": ip,
                "ttl": rd.get("ttl").and_then(|x| x.as_u64()).unwrap_or(60),
                "proxied": rd.get("proxyStatus").and_then(|x| x.as_bool()).unwrap_or(false)
            });
            if existing_id.is_empty() {
                let r = self.client.post(&list_url).bearer_auth(token).json(&body).send().await.map_err(|e| e.to_string())?;
                if !r.status().is_success() { return Err(format!("cloudflare create failed: {}", r.status())); }
            } else {
                let r = self.client.put(format!("{list_url}/{existing_id}")).bearer_auth(token).json(&body).send().await.map_err(|e| e.to_string())?;
                if !r.status().is_success() { return Err(format!("cloudflare update failed: {}", r.status())); }
            }
        }
        Ok(())
    }

    async fn update_with_dns_update(
        &self,
        task: &Value,
        dns: &Value,
        records: &[Value],
        ip: &str,
        is_v6: bool,
    ) -> Result<(), String> {
        let provider = dns.get("Name").and_then(|v| v.as_str()).unwrap_or("").trim();
        let updater = build_dns_updater(dns)?;
        let want_type = if is_v6 { DnsRecordType::AAAA } else { DnsRecordType::A };
        let want_type_str = if is_v6 { "AAAA" } else { "A" };
        let parsed: IpAddr = ip.parse().map_err(|e| format!("invalid IP address {ip}: {e}"))?;
        let mut updated = 0usize;
        for rec in records {
            if rec.get("Disable").and_then(|v| v.as_bool()).unwrap_or(false) {
                continue;
            }
            let rd = rec.get("SyncRecordData").unwrap_or(rec);
            let rtype = rd.get("type").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_uppercase();
            if !rtype.is_empty() && rtype != want_type_str {
                continue;
            }
            let full = record_full_domain(rd);
            if full.is_empty() {
                continue;
            }
            let origin = record_origin(rd, &full);
            let ttl = record_ttl(rd);
            let value = match parsed {
                IpAddr::V4(v4) => DnsRecord::A(v4),
                IpAddr::V6(v6) => DnsRecord::AAAA(v6),
            };
            updater
                .set_rrset(full.as_str(), want_type, ttl, vec![value], origin.as_str())
                .await
                .map_err(|e| format!("ddns provider '{provider}' update failed: {e}"))?;
            updated += 1;
        }
        if updated == 0 {
            let fallback = task.get("TaskName").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if fallback.contains('.') {
                let origin = default_origin(&fallback);
                let value = match parsed {
                    IpAddr::V4(v4) => DnsRecord::A(v4),
                    IpAddr::V6(v6) => DnsRecord::AAAA(v6),
                };
                updater
                    .set_rrset(fallback.as_str(), want_type, 60, vec![value], origin.as_str())
                    .await
                    .map_err(|e| format!("ddns provider '{provider}' update failed: {e}"))?;
                return Ok(());
            }
            return Err(format!(
                "ddns provider '{provider}' has no enabled {want_type_str} record to update"
            ));
        }
        Ok(())
    }

    async fn update_duckdns(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let token = dns_token(dns);
        if token.is_empty() {
            return Err("duckdns token is empty".into());
        }
        let hosts = target_domains(task, records, is_v6);
        if hosts.is_empty() {
            return Err("duckdns task has no domain record".into());
        }
        for host in hosts {
            let mut domain = host.trim().trim_end_matches('.').to_ascii_lowercase();
            if let Some(stripped) = domain.strip_suffix(".duckdns.org") {
                domain = stripped.to_string();
            }
            let mut query: Vec<(&str, &str)> = vec![("domains", domain.as_str()), ("token", token.as_str()), ("verbose", "true")];
            if is_v6 { query.push(("ipv6", ip)); } else { query.push(("ip", ip)); }
            let resp = self.client.get("https://www.duckdns.org/update").query(&query).send().await.map_err(|e| e.to_string())?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() || !text.trim().to_ascii_uppercase().starts_with("OK") {
                return Err(format!("duckdns update failed ({status}): {}", text.chars().take(120).collect::<String>()));
            }
        }
        Ok(())
    }

    async fn update_freemyip(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let token = dns_token(dns);
        if token.is_empty() {
            return Err("freemyip token is empty".into());
        }
        let hosts = target_domains(task, records, is_v6);
        if hosts.is_empty() {
            return Err("freemyip task has no domain record".into());
        }
        for host in hosts {
            let host = host.trim().trim_end_matches('.');
            let query: [(&str, &str); 3] = [("token", token.as_str()), ("domain", host), ("myip", ip)];
            let resp = self.client.get("https://freemyip.com/update").query(&query).send().await.map_err(|e| e.to_string())?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            let low = text.to_ascii_lowercase();
            if !status.is_success() || low.contains("error") || text.trim().to_ascii_uppercase().starts_with("KO") {
                return Err(format!("freemyip update failed ({status}): {}", text.chars().take(120).collect::<String>()));
            }
        }
        Ok(())
    }

    async fn update_dynv6(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let token = dns_token(dns);
        if token.is_empty() {
            return Err("dynv6 token is empty".into());
        }
        let hosts = target_domains(task, records, is_v6);
        if hosts.is_empty() {
            return Err("dynv6 task has no domain record".into());
        }
        for host in hosts {
            let host = host.trim().trim_end_matches('.');
            let mut query: Vec<(&str, &str)> = vec![("hostname", host), ("token", token.as_str())];
            if is_v6 { query.push(("ipv6", ip)); } else { query.push(("ipv4", ip)); }
            let resp = self.client.get("https://dynv6.com/api/update").query(&query).send().await.map_err(|e| e.to_string())?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if !status.is_success() || text.to_ascii_lowercase().contains("error") {
                return Err(format!("dynv6 update failed ({status}): {}", text.chars().take(120).collect::<String>()));
            }
        }
        Ok(())
    }

    async fn send_webhook(&self, task: &Value, ip: &str, is_v6: bool) -> Result<(), String> {
        let (url, method, headers, body) = if let Some(u) = task.pointer("/DNS/Callback/URL").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            (
                u.to_string(),
                task.pointer("/DNS/Callback/Method").and_then(|v| v.as_str()).unwrap_or("GET").to_string(),
                task.pointer("/DNS/Callback/Headers").cloned().unwrap_or_else(|| json!([])),
                task.pointer("/DNS/Callback/RequestBody").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            )
        } else {
            let u = task.get("WebhookURL").and_then(|v| v.as_str()).unwrap_or("");
            if u.is_empty() {
                return Err("webhook URL is empty".into());
            }
            (
                u.to_string(),
                task.get("WebhookMethod").and_then(|v| v.as_str()).unwrap_or("GET").to_string(),
                task.get("WebhookHeaders").cloned().unwrap_or_else(|| json!([])),
                task.get("WebhookRequestBody").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            )
        };
        let url = url
            .replace("{ipv4Addr}", if is_v6 { "" } else { ip })
            .replace("{ipv6Addr}", if is_v6 { ip } else { "" })
            .replace("{ip}", ip)
            .replace("{{ip}}", ip);
        let method = reqwest::Method::from_bytes(method.to_uppercase().as_bytes()).unwrap_or(reqwest::Method::GET);
        let mut req = self.client.request(method, &url);
        if let Some(arr) = headers.as_array() {
            for h in arr {
                if let Some(s) = h.as_str() {
                    if let Some((k, v)) = s.split_once(':') {
                        req = req.header(k.trim(), v.trim());
                    }
                } else if let (Some(k), Some(v)) = (h.get("Key").and_then(|x| x.as_str()).or_else(|| h.get("Name").and_then(|x| x.as_str())), h.get("Value").and_then(|x| x.as_str())) {
                    req = req.header(k, v);
                }
            }
        }
        let body = if body.is_empty() {
            // Also try JSON callback data fields
            json!({"status":"success","ip":ip,"domain":task.get("TaskName").and_then(|v| v.as_str()).unwrap_or("")}).to_string()
        } else {
            body.replace("{ipv4Addr}", if is_v6 { "" } else { ip })
                .replace("{ipv6Addr}", if is_v6 { ip } else { "" })
                .replace("{ip}", ip)
        };
        let method_is_get = url.contains('?') && !body.contains("\"status\"");
        if !method_is_get {
            req = req.header("Content-Type", "application/json").body(body);
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("webhook returned {}", resp.status()));
        }
        Ok(())
    }

    pub fn merged_task(&self, cfg: &crate::config::RootConfig, mut task: Value) -> Value {
        let key = task.get("TaskKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let states = self.states.lock();
        if let Some(st) = states.get(&key) {
            if let Some(o) = task.as_object_mut() {
                o.insert("Ipv4Addr".into(), json!(st.ipv4));
                o.insert("Ipv6Addr".into(), json!(st.ipv6));
                o.insert("Ipv4AddrErrMsg".into(), json!(st.ipv4_err));
                o.insert("Ipv6AddrErrMsg".into(), json!(st.ipv6_err));
                o.insert("Ipv4AddrHistory".into(), json!(st.v4_history));
                o.insert("IPV6AddrHistory".into(), json!(st.v6_history));
                o.insert("IPV6AddrHistory".into(), json!(st.v6_history));
                o.insert("LastCheckTime".into(), json!(st.last_check));
            }
        }
        let _ = cfg;
        task
    }

    pub async fn ip_source_test(&self, body: &Value, v6: bool) -> Value {
        let urls = body
            .get("urls")
            .or_else(|| body.get("Urls"))
            .or_else(|| body.get("url"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mut results = Vec::new();
        for url in urls.lines().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            let start = std::time::Instant::now();
            match self.client.get(url).send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let text = resp.text().await.unwrap_or_default();
                    let ip = extract_ip(&text, v6).map(|i| i.to_string()).unwrap_or_default();
                    results.push(json!({"url": url, "status": status, "ip": ip, "ms": start.elapsed().as_millis(), "ok": !ip.is_empty(), "body": text.chars().take(200).collect::<String>()}));
                }
                Err(e) => results.push(json!({"url": url, "ok": false, "error": e.to_string()})),
            }
        }
        json!({"ret": 0, "results": results, "ip": results.iter().find_map(|r| r.get("ip").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string())).unwrap_or_default()})
    }

    async fn post_form(&self, url: &str, params: &[(&str, String)]) -> Result<(reqwest::StatusCode, String), String> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params.iter().map(|(k, v)| (*k, v.as_str())))
            .finish();
        let resp = self
            .client
            .post(url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("request {url} failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| format!("read {url} response failed: {e}"))?;
        Ok((status, text))
    }

    // ---------------- Alibaba Cloud ESA (aliesa) ----------------

    async fn aliyun_esa_call(
        &self,
        base: &str,
        access_key: &str,
        secret_key: &str,
        method: &str,
        action: &str,
        extras: Vec<(&str, String)>,
    ) -> Result<Value, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let mut params: Vec<(String, String)> = vec![
            ("Action".into(), action.to_string()),
            ("Format".into(), "JSON".into()),
            ("Version".into(), "2024-09-10".into()),
            ("AccessKeyId".into(), access_key.to_string()),
            ("SignatureMethod".into(), "HMAC-SHA1".into()),
            ("SignatureVersion".into(), "1.0".into()),
            ("Timestamp".into(), chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()),
            ("SignatureNonce".into(), format!("{}-{}", nanos, rand::random::<u32>())),
        ];
        for (k, v) in extras {
            params.push((k.to_string(), v));
        }
        params.sort_by(|a, b| a.0.cmp(&b.0));
        let canonical = params
            .iter()
            .map(|(k, v)| format!("{}={}", aliyun_quote(k), aliyun_quote(v)))
            .collect::<Vec<_>>()
            .join("&");
        let string_to_sign = format!("{}&%2F&{}", method.to_ascii_uppercase(), aliyun_quote(&canonical));
        let mut mac = Hmac::<Sha1>::new_from_slice(format!("{}&", secret_key).as_bytes())
            .map_err(|e| format!("aliesa signer init failed: {e}"))?;
        mac.update(string_to_sign.as_bytes());
        let signature = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
        params.push(("Signature".into(), signature));
        params.sort_by(|a, b| a.0.cmp(&b.0));
        let query = params
            .iter()
            .map(|(k, v)| format!("{}={}", aliyun_quote(k), aliyun_quote(v)))
            .collect::<Vec<_>>()
            .join("&");
        let url = format!("{}?{}", format!("{}/", base.trim_end_matches('/')), query);
        let rmethod = reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
        let resp = self
            .client
            .request(rmethod, &url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| format!("aliesa {action} request failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| format!("aliesa {action} read failed: {e}"))?;
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("aliesa {action} invalid response (HTTP {}): {e}: {}", status.as_u16(), text.chars().take(220).collect::<String>()))?;
        if let Some(code) = v.get("Code").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            let msg = v.get("Message").and_then(|x| x.as_str()).unwrap_or("");
            return Err(format!("aliesa {action} failed: {code}: {msg}"));
        }
        if !status.is_success() {
            return Err(format!("aliesa {action} failed: HTTP {}", status.as_u16()));
        }
        Ok(v)
    }

    async fn update_aliesa(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let id = require_field("aliesa", &dns_str(dns, &["ID", "Id", "id"]), "AccessKey ID")?;
        let secret = require_field("aliesa", &dns_str(dns, &["Secret", "secret", "Token"]), "AccessKey Secret")?;
        let targets = target_records_aliesa(task, records, is_v6, 600);
        if targets.is_empty() {
            return Err("aliesa: no enabled record to update".into());
        }
        let base = api_base(dns, "https://esa.cn-hangzhou.aliyuncs.com", "/");
        let rtype = "A/AAAA";
        for t in targets {
            let sites = self
                .aliyun_esa_call(&base, &id, &secret, "GET", "ListSites", vec![("SiteName", t.zone.clone())])
                .await?;
            let site = sites
                .get("Sites")
                .and_then(|v| v.as_array())
                .and_then(|arr| {
                    arr.iter()
                        .find(|s| s.get("SiteName").and_then(|x| x.as_str()).map(|n| n.eq_ignore_ascii_case(&t.zone)).unwrap_or(false))
                        .or_else(|| arr.first())
                })
                .cloned()
                .ok_or_else(|| format!("aliesa: site not found for {}", t.zone))?;
            let site_id = json_field_str(&site, &["SiteId", "SiteID"]);
            if site_id.is_empty() || site_id == "0" {
                return Err(format!("aliesa: site id missing for {}", t.zone));
            }
            let access_type = json_field_str(&site, &["AccessType"]);
            let list = self
                .aliyun_esa_call(
                    &base,
                    &id,
                    &secret,
                    "GET",
                    "ListRecords",
                    vec![
                        ("SiteId", site_id.clone()),
                        ("RecordName", t.full.clone()),
                        ("Type", rtype.to_string()),
                    ],
                )
                .await?;
            let recs = list.get("Records").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let rec = recs
                .iter()
                .find(|r| {
                    let rt = r.get("Type").and_then(|x| x.as_str()).unwrap_or(rtype);
                    let rn = r.get("RecordName").and_then(|x| x.as_str()).unwrap_or(&t.full);
                    rt.eq_ignore_ascii_case(rtype) && rn.eq_ignore_ascii_case(&t.full)
                })
                .or_else(|| recs.first());
            if let Some(rec) = rec {
                let rid = json_field_str(rec, &["RecordId", "RecordID"]);
                let cur = esa_record_value(rec);
                let desired = merge_esa_ips(&cur, ip, is_v6);
                if desired == cur {
                    continue;
                }
                if rid.is_empty() {
                    return Err(format!("aliesa: record id missing for {}", t.full));
                }
                let data_json = json!({"value": desired}).to_string();
                self.aliyun_esa_call(
                    &base,
                    &id,
                    &secret,
                    "POST",
                    "UpdateRecord",
                    vec![
                        ("RecordId", rid),
                        ("Type", rtype.to_string()),
                        ("Data", data_json),
                        ("Ttl", t.ttl.to_string()),
                    ],
                )
                .await?;
            } else {
                let data_json = json!({"value": ip}).to_string();
                let mut extras = vec![
                    ("SiteId", site_id),
                    ("RecordName", t.full.clone()),
                    ("Type", rtype.to_string()),
                    ("Data", data_json),
                    ("Ttl", t.ttl.to_string()),
                ];
                if access_type.eq_ignore_ascii_case("CNAME") {
                    extras.push(("Proxied", "true".into()));
                    extras.push(("BizName", "web".into()));
                }
                let created = self
                    .aliyun_esa_call(&base, &id, &secret, "POST", "CreateRecord", extras)
                    .await?;
                let new_id = json_field_str(&created, &["RecordId", "RecordID"]);
                if new_id.is_empty() || new_id == "0" {
                    return Err(format!("aliesa: create record returned empty id for {}", t.full));
                }
            }
        }
        Ok(())
    }

    // ---------------- Tencent Cloud EdgeOne (edgeone) ----------------

    async fn tc_call(
        &self,
        base: &str,
        secret_id: &str,
        secret_key: &str,
        service: &str,
        action: &str,
        payload: &Value,
    ) -> Result<Value, String> {
        let body = serde_json::to_string(payload).map_err(|e| e.to_string())?;
        let parsed = url::Url::parse(base).map_err(|e| format!("edgeone invalid base url {base}: {e}"))?;
        let mut host = parsed.host_str().unwrap_or("").to_string();
        if let Some(p) = parsed.port() {
            host = format!("{host}:{p}");
        }
        let now = chrono::Utc::now();
        let timestamp = now.timestamp();
        let date = now.format("%Y-%m-%d").to_string();
        let canonical_headers = format!(
            "content-type:application/json\nhost:{}\nx-tc-action:{}\n",
            host,
            action.to_ascii_lowercase()
        );
        let signed_headers = "content-type;host;x-tc-action";
        let canonical_request = format!(
            "POST\n/\n\n{}\n{}\n{}",
            canonical_headers,
            signed_headers,
            sha256_hex(body.as_bytes())
        );
        let scope = format!("{}/{}/tc3_request", date, service);
        let string_to_sign = format!(
            "TC3-HMAC-SHA256\n{}\n{}\n{}",
            timestamp,
            scope,
            sha256_hex(canonical_request.as_bytes())
        );
        let secret_date = hmac_sha256(format!("TC3{}", secret_key).as_bytes(), date.as_bytes());
        let secret_service = hmac_sha256(&secret_date, service.as_bytes());
        let secret_signing = hmac_sha256(&secret_service, b"tc3_request");
        let signature = hex::encode(hmac_sha256(&secret_signing, string_to_sign.as_bytes()));
        let authorization = format!(
            "TC3-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            secret_id, scope, signed_headers, signature
        );
        let resp = self
            .client
            .post(base)
            .header("Content-Type", "application/json")
            .header("Host", &host)
            .header("X-TC-Action", action)
            .header("X-TC-Timestamp", timestamp.to_string())
            .header("X-TC-Version", "2022-09-01")
            .header("Authorization", authorization)
            .body(body)
            .send()
            .await
            .map_err(|e| format!("edgeone {action} request failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| format!("edgeone {action} read failed: {e}"))?;
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("edgeone {action} invalid response (HTTP {}): {e}: {}", status.as_u16(), text.chars().take(220).collect::<String>()))?;
        if let Some(code) = v.pointer("/Response/Error/Code").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            let msg = v.pointer("/Response/Error/Message").and_then(|x| x.as_str()).unwrap_or("");
            return Err(format!("edgeone {action} failed: {code}: {msg}"));
        }
        if !status.is_success() {
            return Err(format!("edgeone {action} failed: HTTP {}", status.as_u16()));
        }
        Ok(v)
    }

    async fn update_edgeone(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let id = require_field("edgeone", &dns_str(dns, &["ID", "Id", "id"]), "SecretId")?;
        let secret = require_field("edgeone", &dns_str(dns, &["Secret", "secret", "Token"]), "SecretKey")?;
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() {
            return Err("edgeone: no enabled record to update".into());
        }
        let base = api_base(dns, "https://teo.tencentcloudapi.com", "/");
        let rtype = if is_v6 { "AAAA" } else { "A" };
        for t in targets {
            let zres = self
                .tc_call(&base, &id, &secret, "teo", "DescribeZones", &json!({"Filters": [{"Name": "zone-name", "Values": [t.zone]}]}))
                .await?;
            let zones = zres.pointer("/Response/Zones").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let zone = zones
                .iter()
                .find(|z| z.get("ZoneName").and_then(|x| x.as_str()).map(|n| n.eq_ignore_ascii_case(&t.zone)).unwrap_or(false))
                .or_else(|| zones.first())
                .cloned()
                .ok_or_else(|| format!("edgeone: zone not found for {}", t.zone))?;
            let zone_id = json_field_str(&zone, &["ZoneId"]);
            if zone_id.is_empty() {
                return Err(format!("edgeone: zone id missing for {}", t.zone));
            }
            let lres = self
                .tc_call(
                    &base,
                    &id,
                    &secret,
                    "teo",
                    "DescribeDnsRecords",
                    &json!({
                        "ZoneId": zone_id,
                        "Filters": [
                            {"Name": "name", "Values": [t.full]},
                            {"Name": "type", "Values": [rtype]}
                        ]
                    }),
                )
                .await?;
            let dns_records = lres.pointer("/Response/DnsRecords").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let selected = dns_records.iter().find(|r| {
                let status = r.get("Status").and_then(|x| x.as_str()).unwrap_or("enable");
                let content = r.get("Content").and_then(|x| x.as_str()).unwrap_or("");
                status == "enable" || status.is_empty() || (status == "disable" && content == ip)
            });
            if let Some(rec) = selected {
                let cur = rec.get("Content").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip {
                    continue;
                }
                let mut nr = Map::new();
                for key in ["RecordId", "Name", "Type", "Location", "TTL", "Weight", "Status"] {
                    if let Some(val) = rec.get(key) {
                        if !val.is_null() && val.as_str() != Some("") {
                            nr.insert(key.to_string(), val.clone());
                        }
                    }
                }
                nr.insert("ZoneId".into(), json!(zone_id));
                nr.insert("Name".into(), json!(t.full));
                nr.insert("Type".into(), json!(rtype));
                nr.insert("Content".into(), json!(ip));
                if !nr.get("Location").and_then(|x| x.as_str()).map(|s| !s.is_empty()).unwrap_or(false) {
                    nr.insert("Location".into(), json!("Default"));
                }
                nr.insert("TTL".into(), json!(t.ttl));
                if !nr.contains_key("RecordId") {
                    return Err(format!("edgeone: record id missing for {}", t.full));
                }
                self.tc_call(
                    &base,
                    &id,
                    &secret,
                    "teo",
                    "ModifyDnsRecords",
                    &json!({"ZoneId": zone_id, "DnsRecords": [Value::Object(nr)]}),
                )
                .await?;
            } else {
                self.tc_call(
                    &base,
                    &id,
                    &secret,
                    "teo",
                    "CreateDnsRecord",
                    &json!({
                        "ZoneId": zone_id,
                        "Name": t.full,
                        "Type": rtype,
                        "Content": ip,
                        "Location": "Default",
                        "TTL": t.ttl
                    }),
                )
                .await?;
            }
        }
        Ok(())
    }

    // ---------------- DNSHE (dnshe) ----------------

    async fn dnshe_call(&self, url: &str, method: reqwest::Method, body: Option<&Value>, api_key: &str, api_secret: &str) -> Result<Value, String> {
        let mut rb = self
            .client
            .request(method, url)
            .header("X-API-Key", api_key)
            .header("X-API-Secret", api_secret)
            .header("Content-Type", "application/json");
        if let Some(b) = body {
            rb = rb.json(b);
        }
        let resp = rb.send().await.map_err(|e| format!("dnshe request {url} failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| format!("dnshe read failed: {e}"))?;
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("dnshe invalid response (HTTP {}): {e}: {}", status.as_u16(), text.chars().take(220).collect::<String>()))?;
        if !status.is_success() {
            let msg = v.get("message").and_then(|x| x.as_str()).unwrap_or("");
            return Err(format!("dnshe request failed: HTTP {}: {msg}", status.as_u16()));
        }
        Ok(v)
    }

    fn dnshe_require_ok(v: &Value, op: &str) -> Result<(), String> {
        if v.get("success").and_then(|x| x.as_bool()).unwrap_or(false) {
            Ok(())
        } else {
            let msg = v.get("message").and_then(|x| x.as_str()).unwrap_or("unknown error");
            Err(format!("dnshe {op} failed: {msg}"))
        }
    }

    async fn update_dnshe(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let key = require_field("dnshe", &dns_str(dns, &["ID", "Id", "id"]), "API Key")?;
        let secret = require_field("dnshe", &dns_str(dns, &["Secret", "secret", "Token"]), "API Secret")?;
        let targets = target_records(task, records, is_v6, 300);
        if targets.is_empty() {
            return Err("dnshe: no enabled record to update".into());
        }
        let base = api_base(dns, "https://api005.dnshe.com", "/index.php?m=domain_hub");
        let rtype = if is_v6 { "AAAA" } else { "A" };
        for t in targets {
            let list_sub_url = format!("{}&endpoint=subdomains&action=list", base);
            let subs = self.dnshe_call(&list_sub_url, reqwest::Method::GET, None, &key, &secret).await?;
            Self::dnshe_require_ok(&subs, "list subdomains")?;
            let mut best: Option<(usize, Value)> = None;
            for sub in subs.get("subdomains").and_then(|v| v.as_array()).cloned().unwrap_or_default() {
                let status = sub.get("status").and_then(|x| x.as_str()).unwrap_or("active");
                if !status.is_empty() && !status.eq_ignore_ascii_case("active") {
                    continue;
                }
                let fd = sub.get("full_domain").and_then(|x| x.as_str()).unwrap_or("").trim_end_matches('.').to_ascii_lowercase();
                if fd.is_empty() {
                    continue;
                }
                let full = t.full.to_ascii_lowercase();
                if full == fd || full.ends_with(&format!(".{fd}")) {
                    if best.as_ref().map(|(len, _)| fd.len() > *len).unwrap_or(true) {
                        best = Some((fd.len(), sub));
                    }
                }
            }
            let sub = best.map(|(_, s)| s).ok_or_else(|| format!("dnshe: subdomain not found for {}", t.full))?;
            let sub_id_val = sub.get("id").cloned().unwrap_or(Value::Null);
            let sub_id = value_as_string(&sub_id_val);
            let sub_full = sub.get("full_domain").and_then(|x| x.as_str()).unwrap_or("").trim_end_matches('.').to_ascii_lowercase();
            let list_rec_url = format!("{}&endpoint=dns_records&action=list&subdomain_id={}", base, sub_id);
            let rec_resp = self.dnshe_call(&list_rec_url, reqwest::Method::GET, None, &key, &secret).await?;
            Self::dnshe_require_ok(&rec_resp, "list records")?;
            let rel = relative_to_suffix(&t.full, &sub_full);
            let recs = rec_resp.get("records").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let found = recs.iter().find(|r| {
                let rt = r.get("type").and_then(|x| x.as_str()).unwrap_or("");
                if !rt.eq_ignore_ascii_case(rtype) {
                    return false;
                }
                let name = r.get("name").and_then(|x| x.as_str()).unwrap_or("").trim().to_ascii_lowercase();
                let full = t.full.to_ascii_lowercase();
                name == full
                    || name == rel
                    || (name.is_empty() || name == "@") && rel == "@"
                    || (t.sub != "@" && name == t.sub.to_ascii_lowercase())
            });
            if let Some(rec) = found {
                let cur = rec.get("content").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip {
                    continue;
                }
                let mut id_val = rec.get("id").cloned().unwrap_or(Value::Null);
                if id_val.is_null() {
                    if let Some(rid) = rec.get("record_id").and_then(|x| x.as_str()).and_then(|s| s.parse::<i64>().ok()) {
                        id_val = json!(rid);
                    }
                }
                let url = format!("{}&endpoint=dns_records&action=update", base);
                let body = json!({"id": id_val, "type": rtype, "content": ip, "ttl": t.ttl});
                let res = self.dnshe_call(&url, reqwest::Method::POST, Some(&body), &key, &secret).await?;
                Self::dnshe_require_ok(&res, "update record")?;
            } else {
                let url = format!("{}&endpoint=dns_records&action=create", base);
                let body = json!({"subdomain_id": sub_id_val, "type": rtype, "name": rel, "content": ip, "ttl": t.ttl});
                let res = self.dnshe_call(&url, reqwest::Method::POST, Some(&body), &key, &secret).await?;
                Self::dnshe_require_ok(&res, "create record")?;
            }
        }
        Ok(())
    }

    // ---------------- DNSLA (dnsla) ----------------

    async fn dnsla_call(
        &self,
        base: &str,
        api_id: &str,
        api_key: &str,
        method: reqwest::Method,
        path: &str,
        query: Option<Vec<(&str, String)>>,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", api_id, api_key))
        );
        let mut rb = self
            .client
            .request(method, format!("{}{}", base.trim_end_matches('/'), path))
            .header("Authorization", auth)
            .header("Content-Type", "application/json;charset=utf-8")
            .header("Accept", "application/json");
        if let Some(q) = query {
            rb = rb.query(&q);
        }
        if let Some(b) = body {
            rb = rb.json(b);
        }
        let resp = rb.send().await.map_err(|e| format!("dnsla request {path} failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| format!("dnsla read failed: {e}"))?;
        if !status.is_success() {
            return Err(format!("dnsla {path} failed: HTTP {}: {}", status.as_u16(), text.chars().take(200).collect::<String>()));
        }
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("dnsla invalid response: {e}: {}", text.chars().take(200).collect::<String>()))?;
        let code = v.get("code").map(value_as_string).unwrap_or_default();
        if code != "200" {
            let msg = v.get("msg").and_then(|x| x.as_str()).unwrap_or("");
            return Err(format!("dnsla {path} failed: code={code}: {msg}"));
        }
        Ok(v)
    }

    async fn update_dnsla(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let id = require_field("dnsla", &dns_str(dns, &["ID", "Id", "id"]), "API ID")?;
        let secret = require_field("dnsla", &dns_str(dns, &["Secret", "secret", "Token"]), "API Key")?;
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() {
            return Err("dnsla: no enabled record to update".into());
        }
        let base = api_base(dns, "https://api.dns.la", "");
        let rtype = if is_v6 { "AAAA" } else { "A" };
        let code_num: i64 = if is_v6 { 28 } else { 1 };
        for t in targets {
            let list = self
                .dnsla_call(
                    &base,
                    &id,
                    &secret,
                    reqwest::Method::GET,
                    "/api/recordList",
                    Some(vec![
                        ("domain", t.zone.clone()),
                        ("host", t.sub.clone()),
                        ("type", code_num.to_string()),
                        ("pageIndex", "1".into()),
                        ("pageSize", "999".into()),
                    ]),
                    None,
                )
                .await?;
            let recs = list.pointer("/data/results").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let rec = recs.iter().find(|r| {
                let rt = r.get("type").map(value_as_string).unwrap_or_default();
                rt.is_empty() || rt == code_num.to_string() || rt == rtype
            });
            if let Some(rec) = rec {
                let cur = rec.get("data").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip {
                    continue;
                }
                let rid = rec.get("id").map(value_as_string).unwrap_or_default();
                let body = json!({"Id": rid, "Host": t.sub, "Type": code_num, "Data": ip, "TTL": t.ttl});
                self.dnsla_call(&base, &id, &secret, reqwest::Method::PUT, "/api/record", None, Some(&body)).await?;
            } else {
                let body = json!({"Domain": t.zone, "Host": t.sub, "Type": code_num, "Data": ip, "TTL": t.ttl});
                self.dnsla_call(&base, &id, &secret, reqwest::Method::POST, "/api/record", None, Some(&body)).await?;
            }
        }
        Ok(())
    }

    // ---------------- DNSPod CN / COM (dnspod, dnspodcom) ----------------

    fn dnspod_status_ok(v: &Value, provider: &str, op: &str) -> Result<(), String> {
        let code = v.pointer("/status/code").map(value_as_string).unwrap_or_default();
        if code == "1" {
            Ok(())
        } else {
            let msg = v.pointer("/status/message").and_then(|x| x.as_str()).unwrap_or("");
            Err(format!("{provider} {op} failed: {code}: {msg}"))
        }
    }

    async fn update_dnspod(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool, intl: bool) -> Result<(), String> {
        let provider = if intl { "dnspodcom" } else { "dnspod" };
        let id = require_field(provider, &dns_str(dns, &["ID", "Id", "id"]), "ID")?;
        let secret = require_field(provider, &dns_str(dns, &["Secret", "secret", "Token"]), "Token")?;
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() {
            return Err(format!("{provider}: no enabled record to update"));
        }
        let base = api_base(dns, if intl { "https://api.dnspod.com" } else { "https://dnsapi.cn" }, "");
        let rtype = if is_v6 { "AAAA" } else { "A" };
        let token = format!("{},{}", id, secret);
        let token_key = if intl { "user_token" } else { "login_token" };
        let default_line = if intl { "default" } else { "默认" };
        for t in targets {
            let mut domain_id = String::new();
            if intl {
                let params = vec![
                    ("user_token", token.clone()),
                    ("domain", t.zone.clone()),
                    ("format", "json".into()),
                ];
                let (status, text) = self.post_form(&format!("{}/Domain.Info", base), &params).await?;
                if !status.is_success() {
                    return Err(format!("{provider} Domain.Info failed: HTTP {}", status.as_u16()));
                }
                let v: Value = serde_json::from_str(&text).map_err(|e| format!("{provider} Domain.Info invalid response: {e}: {}", text.chars().take(160).collect::<String>()))?;
                Self::dnspod_status_ok(&v, provider, "Domain.Info")?;
                domain_id = v.pointer("/domain/id").map(value_as_string).unwrap_or_default();
                if domain_id.is_empty() {
                    return Err(format!("{provider}: domain id not found for {}", t.zone));
                }
            }
            let mut list_params: Vec<(&str, String)> = vec![
                (token_key, token.clone()),
                ("sub_domain", t.sub.clone()),
                ("record_type", rtype.to_string()),
                ("format", "json".into()),
            ];
            if intl {
                list_params.push(("domain_id", domain_id.clone()));
            } else {
                list_params.push(("domain", t.zone.clone()));
            }
            let (status, text) = self.post_form(&format!("{}/Record.List", base), &list_params).await?;
            if !status.is_success() {
                return Err(format!("{provider} Record.List failed: HTTP {}", status.as_u16()));
            }
            let list: Value = serde_json::from_str(&text).map_err(|e| format!("{provider} Record.List invalid response: {e}: {}", text.chars().take(160).collect::<String>()))?;
            Self::dnspod_status_ok(&list, provider, "Record.List")?;
            let recs = list.get("records").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let existing = recs
                .iter()
                .find(|r| r.get("type").and_then(|x| x.as_str()).map(|s| s.eq_ignore_ascii_case(rtype)).unwrap_or(true))
                .or_else(|| recs.first());
            if let Some(rec) = existing {
                let cur = rec.get("value").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip {
                    continue;
                }
                let rid = rec.get("id").map(value_as_string).unwrap_or_default();
                if rid.is_empty() {
                    return Err(format!("{provider}: record id missing for {}", t.full));
                }
                let line = rec
                    .get("record_line")
                    .or_else(|| rec.get("line"))
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(default_line);
                let mut params: Vec<(&str, String)> = vec![
                    (token_key, token.clone()),
                    ("sub_domain", t.sub.clone()),
                    ("record_type", rtype.to_string()),
                    ("value", ip.to_string()),
                    ("ttl", t.ttl.to_string()),
                    ("format", "json".into()),
                    ("record_id", rid),
                    ("record_line", line.to_string()),
                ];
                if intl {
                    params.push(("domain_id", domain_id.clone()));
                } else {
                    params.push(("domain", t.zone.clone()));
                }
                let (status, text) = self.post_form(&format!("{}/Record.Modify", base), &params).await?;
                if !status.is_success() {
                    return Err(format!("{provider} Record.Modify failed: HTTP {}", status.as_u16()));
                }
                let res: Value = serde_json::from_str(&text).map_err(|e| format!("{provider} Record.Modify invalid response: {e}: {}", text.chars().take(160).collect::<String>()))?;
                Self::dnspod_status_ok(&res, provider, "Record.Modify")?;
            } else {
                let mut params: Vec<(&str, String)> = vec![
                    (token_key, token.clone()),
                    ("sub_domain", t.sub.clone()),
                    ("record_type", rtype.to_string()),
                    ("value", ip.to_string()),
                    ("ttl", t.ttl.to_string()),
                    ("format", "json".into()),
                    ("record_line", default_line.to_string()),
                ];
                if intl {
                    params.push(("domain_id", domain_id.clone()));
                } else {
                    params.push(("domain", t.zone.clone()));
                }
                let (status, text) = self.post_form(&format!("{}/Record.Create", base), &params).await?;
                if !status.is_success() {
                    return Err(format!("{provider} Record.Create failed: HTTP {}", status.as_u16()));
                }
                let res: Value = serde_json::from_str(&text).map_err(|e| format!("{provider} Record.Create invalid response: {e}: {}", text.chars().take(160).collect::<String>()))?;
                Self::dnspod_status_ok(&res, provider, "Record.Create")?;
            }
        }
        Ok(())
    }

    // ---------------- Dynadot (dynadot) ----------------

    async fn update_dynadot(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let secret_raw = dns_str(dns, &["Secret", "secret", "Token", "ID", "Id", "id"]);
        let secret = require_field("dynadot", &secret_raw, "API Key")?;
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() {
            return Err("dynadot: no enabled record to update".into());
        }
        let zone = targets[0].zone.clone();
        if targets.iter().any(|t| t.zone != zone) {
            return Err("dynadot only supports one root domain per task".into());
        }
        let mut sub_names: Vec<String> = Vec::new();
        let mut contain_root = false;
        let mut ttl = targets[0].ttl;
        for t in &targets {
            if t.sub == "@" || t.sub.is_empty() {
                contain_root = true;
            } else if !sub_names.contains(&t.sub) {
                sub_names.push(t.sub.clone());
            }
            ttl = t.ttl;
        }
        let rtype = if is_v6 { "AAAA" } else { "A" };
        let base = api_base(dns, "https://www.dynadot.com", "/set_ddns");
        let params = vec![
            ("domain", zone),
            ("subDomain", sub_names.join(",")),
            ("type", rtype.to_string()),
            ("ip", ip.to_string()),
            ("pwd", secret),
            ("ttl", ttl.to_string()),
            ("containRoot", if contain_root { "true" } else { "false" }.to_string()),
        ];
        let (status, text) = self.post_form(&base, &params).await?;
        if !status.is_success() {
            return Err(format!("dynadot update failed: HTTP {}: {}", status.as_u16(), text.chars().take(200).collect::<String>()));
        }
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("dynadot invalid response: {e}: {}", text.chars().take(200).collect::<String>()))?;
        let err_code = v.get("error_code").map(value_as_i64).unwrap_or(Some(0));
        let ok_status = v.get("status").and_then(|x| x.as_str()).map(|s| !s.eq_ignore_ascii_case("error")).unwrap_or(true);
        if err_code == Some(-1) || !ok_status {
            let content = v.get("content").map(|c| c.to_string()).unwrap_or_default();
            return Err(format!("dynadot update failed: {content}"));
        }
        Ok(())
    }

    // ---------------- JD Cloud DNS (jdcloud) ----------------

    async fn jd_call(&self, dns: &Value, method: &str, path: &str, query: &str, body: Option<&Value>) -> Result<Value, String> {
        let id = require_field("jdcloud", &dns_str(dns, &["ID", "Id", "id"]), "Access Key Id")?;
        let secret = require_field("jdcloud", &dns_str(dns, &["Secret", "secret", "Token"]), "Access Key Secret")?;
        let region = {
            let r = dns_str(dns, &["Region", "region"]);
            if r.is_empty() { "cn-north-1".to_string() } else { r }
        };
        let base = api_base(dns, "https://domainservice.jdcloud-api.com", "");
        let url = format!(
            "{}{}{}",
            base.trim_end_matches('/'),
            path,
            if query.is_empty() { String::new() } else { format!("?{}", query) }
        );
        let parsed = url::Url::parse(&url).map_err(|e| format!("jdcloud invalid url {url}: {e}"))?;
        let mut host = parsed.host_str().unwrap_or("").to_string();
        if let Some(p) = parsed.port() {
            host = format!("{host}:{p}");
        }
        let body_str = match body {
            Some(b) => serde_json::to_string(b).map_err(|e| e.to_string())?,
            None => String::new(),
        };
        let now = chrono::Utc::now();
        let full_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let short_date = now.format("%Y%m%d").to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        let uri = if parsed.path().is_empty() { "/" } else { parsed.path() };
        let raw_query = parsed.query().unwrap_or("");
        let canonical_headers = format!(
            "content-type:application/json\nhost:{}\nx-jdcloud-date:{}\nx-jdcloud-nonce:{}",
            host, full_date, nonce
        );
        let signed_headers = "content-type;host;x-jdcloud-date;x-jdcloud-nonce";
        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n\n{}\n{}",
            method.to_ascii_uppercase(),
            uri,
            raw_query,
            canonical_headers,
            signed_headers,
            sha256_hex(body_str.as_bytes())
        );
        let scope = format!("{}/domainservice/jdcloud2_request", if region.is_empty() { "jdcloud-api".to_string() } else { region.clone() });
        let scope = format!("{}/{}", short_date, scope);
        let string_to_sign = format!(
            "JDCLOUD2-HMAC-SHA256\n{}\n{}\n{}",
            full_date,
            scope,
            sha256_hex(canonical_request.as_bytes())
        );
        let sign_region = if region.is_empty() { "jdcloud-api" } else { region.as_str() };
        let k_date = hmac_sha256(format!("JDCLOUD2{}", secret).as_bytes(), short_date.as_bytes());
        let k_region = hmac_sha256(&k_date, sign_region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"domainservice");
        let k_signing = hmac_sha256(&k_service, b"jdcloud2_request");
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));
        let auth = format!(
            "JDCLOUD2-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            id, scope, signed_headers, signature
        );
        let rmethod = reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
        let mut rb = self
            .client
            .request(rmethod, &url)
            .header("Content-Type", "application/json")
            .header("Host", &host)
            .header("x-jdcloud-date", &full_date)
            .header("x-jdcloud-nonce", &nonce)
            .header("Authorization", auth);
        if body.is_some() {
            rb = rb.body(body_str);
        }
        let resp = rb.send().await.map_err(|e| format!("jdcloud {method} {path} failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| format!("jdcloud read failed: {e}"))?;
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("jdcloud invalid response (HTTP {}): {e}: {}", status.as_u16(), text.chars().take(220).collect::<String>()))?;
        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            let code = err.get("code").map(value_as_string).unwrap_or_default();
            let msg = err.get("message").and_then(|x| x.as_str()).unwrap_or("");
            if !code.is_empty() || !msg.is_empty() {
                return Err(format!("jdcloud {method} {path} failed: {code}: {msg}"));
            }
        }
        if !status.is_success() {
            return Err(format!("jdcloud {method} {path} failed: HTTP {}", status.as_u16()));
        }
        Ok(v)
    }

    async fn update_jdcloud(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() {
            return Err("jdcloud: no enabled record to update".into());
        }
        let region = {
            let r = dns_str(dns, &["Region", "region"]);
            if r.is_empty() { "cn-north-1".to_string() } else { r }
        };
        let rtype = if is_v6 { "AAAA" } else { "A" };
        for t in targets {
            let zq = format!("domainName={}&pageNumber=1&pageSize=10", url_encode(&t.zone));
            let zres = self
                .jd_call(dns, "GET", &format!("/v2/regions/{}/domain", region), &zq, None)
                .await?;
            let zones = zres.pointer("/result/dataList").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let zone = zones
                .iter()
                .find(|z| z.get("domainName").and_then(|x| x.as_str()).map(|n| n.eq_ignore_ascii_case(&t.zone)).unwrap_or(false))
                .or_else(|| zones.first())
                .cloned()
                .ok_or_else(|| format!("jdcloud: zone not found for {}", t.zone))?;
            let domain_id = zone.get("id").map(value_as_string).unwrap_or_default();
            if domain_id.is_empty() {
                return Err(format!("jdcloud: domain id missing for {}", t.zone));
            }
            let rq = format!("pageNumber=1&pageSize=100&search={}", url_encode(&t.sub));
            let lres = self
                .jd_call(dns, "GET", &format!("/v2/regions/{}/domain/{}/ResourceRecord", region, domain_id), &rq, None)
                .await?;
            let rrs = lres.pointer("/result/dataList").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let existing = rrs.iter().find(|r| {
                let rt = r.get("type").and_then(|x| x.as_str()).unwrap_or("");
                let host = r.get("hostRecord").and_then(|x| x.as_str()).unwrap_or("");
                rt.eq_ignore_ascii_case(rtype) && host.eq_ignore_ascii_case(&t.sub)
            });
            if let Some(rec) = existing {
                let cur = rec.get("hostValue").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip {
                    continue;
                }
                let rid = rec.get("id").map(value_as_string).unwrap_or_default();
                if rid.is_empty() {
                    return Err(format!("jdcloud: record id missing for {}", t.full));
                }
                let body = json!({
                    "regionId": region,
                    "domainId": domain_id,
                    "resourceRecordId": rid,
                    "req": {
                        "domainName": t.zone,
                        "hostRecord": t.sub,
                        "hostValue": ip,
                        "ttl": t.ttl,
                        "type": rtype,
                        "viewValue": -1
                    }
                });
                self.jd_call(
                    dns,
                    "PUT",
                    &format!("/v2/regions/{}/domain/{}/ResourceRecord/{}", region, domain_id, rid),
                    "",
                    Some(&body),
                )
                .await?;
            } else {
                let body = json!({
                    "regionId": region,
                    "domainId": domain_id,
                    "req": {
                        "hostRecord": t.sub,
                        "hostValue": ip,
                        "ttl": t.ttl,
                        "type": rtype,
                        "viewValue": -1
                    }
                });
                self.jd_call(
                    dns,
                    "POST",
                    &format!("/v2/regions/{}/domain/{}/ResourceRecord", region, domain_id),
                    "",
                    Some(&body),
                )
                .await?;
            }
        }
        Ok(())
    }

    // ---------------- West.cn / 西部数码 (west) ----------------

    async fn west_call(&self, base: &str, username: &str, password: &str, act: &str, params: &[(&str, String)]) -> Result<Value, String> {
        let timestamp = chrono::Utc::now().timestamp_millis().to_string();
        let token = md5_hex(format!("{}{}{}", username, password, timestamp).as_bytes());
        let mut all: Vec<(String, String)> = params.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        all.push(("username".into(), username.to_string()));
        all.push(("time".into(), timestamp));
        all.push(("token".into(), token));
        all.sort_by(|a, b| a.0.cmp(&b.0));
        let body = gbk_form_encode(&all);
        let url = format!("{}/domain/?act={}", base.trim_end_matches('/'), act);
        let resp = self
            .client
            .post(&url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("west {act} request failed: {e}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| format!("west {act} read failed: {e}"))?;
        let text = match std::str::from_utf8(&bytes) {
            Ok(s) => s.to_string(),
            Err(_) => {
                let (cow, _, _) = encoding_rs::GBK.decode(&bytes);
                cow.into_owned()
            }
        };
        if !status.is_success() {
            return Err(format!("west {act} failed: HTTP {}: {}", status.as_u16(), text.chars().take(200).collect::<String>()));
        }
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| format!("west {act} invalid response: {e}: {}", text.chars().take(200).collect::<String>()))?;
        let code = v.get("result").map(value_as_i64).unwrap_or(None).unwrap_or(-1);
        if code != 200 {
            let msg = v.get("msg").and_then(|x| x.as_str()).unwrap_or("");
            let errcode = v.get("errcode").map(value_as_string).unwrap_or_default();
            return Err(format!("west {act} failed: result={code} errcode={errcode} msg={msg}"));
        }
        Ok(v)
    }

    async fn update_west(&self, task: &Value, dns: &Value, records: &[Value], ip: &str, is_v6: bool) -> Result<(), String> {
        let username = require_field("west", &dns_str(dns, &["ID", "Id", "id"]), "Username")?;
        let password = require_field("west", &dns_str(dns, &["Secret", "secret", "Token"]), "Password")?;
        let targets = target_records(task, records, is_v6, 600);
        if targets.is_empty() {
            return Err("west: no enabled record to update".into());
        }
        let base = api_base(dns, "https://api.west.cn/api/v2", "");
        let rtype = if is_v6 { "AAAA" } else { "A" };
        for t in targets {
            let list = self
                .west_call(
                    &base,
                    &username,
                    &password,
                    "getdnsrecord",
                    &[
                        ("domain", t.zone.clone()),
                        ("limit", "100".into()),
                        ("pageno", "1".into()),
                    ],
                )
                .await?;
            let items = list.pointer("/data/items").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let matching: Vec<&Value> = items
                .iter()
                .filter(|r| {
                    let rt = r.get("type").and_then(|x| x.as_str()).unwrap_or("");
                    let item = r.get("item").and_then(|x| x.as_str()).unwrap_or("");
                    rt.eq_ignore_ascii_case(rtype) && item.eq_ignore_ascii_case(&t.sub)
                })
                .collect();
            let existing = matching
                .iter()
                .find(|r| r.get("pause").map(value_as_i64).unwrap_or(Some(0)) == Some(0))
                .or_else(|| matching.first());
            if let Some(rec) = existing {
                let cur = rec.get("value").and_then(|x| x.as_str()).unwrap_or("");
                if cur == ip {
                    continue;
                }
                let rid = rec.get("id").map(value_as_string).unwrap_or_default();
                if rid.is_empty() {
                    return Err(format!("west: record id missing for {}", t.full));
                }
                self.west_call(
                    &base,
                    &username,
                    &password,
                    "moddnsrecord",
                    &[
                        ("domain", t.zone.clone()),
                        ("id", rid),
                        ("value", ip.to_string()),
                        ("ttl", t.ttl.to_string()),
                    ],
                )
                .await?;
            } else {
                self.west_call(
                    &base,
                    &username,
                    &password,
                    "adddnsrecord",
                    &[
                        ("domain", t.zone.clone()),
                        ("host", t.sub.clone()),
                        ("type", rtype.to_string()),
                        ("value", ip.to_string()),
                        ("ttl", t.ttl.to_string()),
                        ("level", "10".into()),
                    ],
                )
                .await?;
            }
        }
        Ok(())
    }
}

fn dns_str(dns: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = dns.get(*k).and_then(|v| v.as_str()) {
            let s = s.trim();
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    String::new()
}

fn dns_token(dns: &Value) -> String {
    let secret = dns_str(dns, &["Secret", "secret", "Token", "token"]);
    if secret.is_empty() {
        dns_str(dns, &["ID", "Id", "id"])
    } else {
        secret
    }
}

fn record_full_domain(rd: &Value) -> String {
    let full = dns_str(rd, &["fullDomainName", "FullDomainName", "full_domain_name"]);
    if !full.is_empty() {
        return full;
    }
    let sub = dns_str(rd, &["SubDomainName", "subDomainName", "sub_domain_name"]);
    let zone = dns_str(rd, &["DomainName", "domainName", "domain_name"]);
    if zone.is_empty() {
        return String::new();
    }
    if sub.is_empty() || sub == "@" {
        zone
    } else {
        format!("{sub}.{zone}")
    }
}

fn record_origin(rd: &Value, full: &str) -> String {
    let zone = dns_str(rd, &["DomainName", "domainName", "domain_name"]);
    if zone.is_empty() {
        default_origin(full)
    } else {
        zone
    }
}

fn default_origin(full: &str) -> String {
    let host = full.trim().trim_end_matches('.');
    let parts: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 2 {
        return host.to_string();
    }
    let last2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    const TWO_LEVEL: &[&str] = &[
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "com.hk", "com.tw",
        "co.uk", "co.jp", "com.au", "com.br", "com.mx", "co.kr", "co.nz",
        "co.za", "com.sg",
    ];
    if TWO_LEVEL.contains(&last2.as_str()) && parts.len() >= 3 {
        format!("{}.{}.{}", parts[parts.len() - 3], parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        last2
    }
}

fn record_ttl(rd: &Value) -> u32 {
    let ttl = rd.get("ttl").and_then(|v| v.as_u64()).unwrap_or(0);
    if ttl == 0 { 60 } else { ttl.min(u32::MAX as u64) as u32 }
}

fn record_ttl_or(rd: &Value, default: u32) -> u32 {
    let raw = rd.get("ttl").or_else(|| rd.get("TTL"));
    let ttl = match raw {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    };
    if ttl == 0 {
        default
    } else {
        ttl.min(u32::MAX as u64) as u32
    }
}

#[derive(Clone)]
struct DnsTarget {
    full: String,
    zone: String,
    sub: String,
    ttl: u32,
}

fn target_records(task: &Value, records: &[Value], is_v6: bool, default_ttl: u32) -> Vec<DnsTarget> {
    target_records_with(task, records, is_v6, default_ttl, false)
}

fn target_records_aliesa(task: &Value, records: &[Value], is_v6: bool, default_ttl: u32) -> Vec<DnsTarget> {
    target_records_with(task, records, is_v6, default_ttl, true)
}

fn target_records_with(task: &Value, records: &[Value], is_v6: bool, default_ttl: u32, aliesa: bool) -> Vec<DnsTarget> {
    let want = if is_v6 { "AAAA" } else { "A" };
    let mut out: Vec<DnsTarget> = Vec::new();
    for rec in records {
        if rec.get("Disable").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let rd = rec.get("SyncRecordData").unwrap_or(rec);
        let rtype = rd.get("type").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_uppercase();
        let type_ok = if rtype.is_empty() {
            true
        } else if aliesa {
            rtype == "ALIESAIPS" || rtype == "A/AAAA" || rtype == want
        } else {
            rtype == want
        };
        if !type_ok {
            continue;
        }
        let full = record_full_domain(rd);
        if full.is_empty() {
            continue;
        }
        let zone = dns_str(rd, &["DomainName", "domainName", "domain_name"]);
        push_target(&mut out, &full, &zone, record_ttl_or(rd, default_ttl));
    }
    if out.is_empty() {
        let name = task.get("TaskName").and_then(|v| v.as_str()).unwrap_or("").trim();
        if name.contains('.') && !name.contains(' ') {
            push_target(&mut out, name, "", default_ttl);
        }
    }
    out
}

fn esa_record_value(rec: &Value) -> String {
    let data = rec.get("Data");
    match data {
        Some(Value::String(s)) => s.clone(),
        Some(obj @ Value::Object(_)) => {
            for k in ["Value", "value"] {
                if let Some(x) = obj.get(k) {
                    let s = value_as_string(x);
                    if !s.is_empty() {
                        return s;
                    }
                }
            }
            String::new()
        }
        _ => String::new(),
    }
}

fn merge_esa_ips(cur: &str, ip: &str, is_v6: bool) -> String {
    let mut kept: Vec<String> = Vec::new();
    for tok in cur.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let tok_v6 = tok.parse::<Ipv6Addr>().is_ok();
        if tok_v6 == is_v6 {
            continue;
        }
        if !kept.iter().any(|k| k == tok) {
            kept.push(tok.to_string());
        }
    }
    if !kept.iter().any(|k| k == ip) {
        kept.push(ip.to_string());
    }
    kept.join(",")
}

fn push_target(out: &mut Vec<DnsTarget>, full_raw: &str, zone_raw: &str, ttl: u32) {
    let full = full_raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if full.is_empty() || !full.contains('.') {
        return;
    }
    let zone = if zone_raw.trim().is_empty() {
        default_origin(&full)
    } else {
        zone_raw.trim().trim_end_matches('.').to_ascii_lowercase()
    };
    let sub = relative_sub(&full, &zone);
    if !out.iter().any(|t| t.full == full) {
        out.push(DnsTarget { full, zone, sub, ttl });
    }
}

fn relative_sub(full: &str, zone: &str) -> String {
    if full == zone {
        return "@".into();
    }
    if let Some(prefix) = full.strip_suffix(&format!(".{}", zone)) {
        if !prefix.is_empty() {
            return prefix.to_string();
        }
    }
    full.split('.').next().unwrap_or("@").to_string()
}

fn relative_to_suffix(full: &str, suffix: &str) -> String {
    let full = full.trim_end_matches('.').to_ascii_lowercase();
    let suffix = suffix.trim_end_matches('.').to_ascii_lowercase();
    if full == suffix {
        return "@".into();
    }
    if let Some(prefix) = full.strip_suffix(&format!(".{}", suffix)) {
        if !prefix.is_empty() {
            return prefix.to_string();
        }
    }
    full.split('.').next().unwrap_or("@").to_string()
}

fn api_base(dns: &Value, default_base: &str, path: &str) -> String {
    let host = dns_str(dns, &["Host", "host"]);
    if host.is_empty() {
        format!("{}{}", default_base.trim_end_matches('/'), path)
    } else {
        let scheme = dns_str(dns, &["Scheme", "scheme"]);
        let scheme = if scheme.is_empty() { "https" } else { scheme.trim_end_matches("://") };
        format!("{}://{}{}", scheme.to_ascii_lowercase(), host.trim_end_matches('/'), path)
    }
}

fn value_as_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn value_as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_u64().map(|u| u as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn json_field_str(v: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(x) = v.get(*k) {
            let s = value_as_string(x);
            if !s.is_empty() {
                return s;
            }
        }
    }
    String::new()
}

fn aliyun_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn md5_hex(data: &[u8]) -> String {
    hex::encode(md5::Md5::digest(data))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac-sha256 key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn url_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn gbk_form_encode(params: &[(String, String)]) -> String {
    let mut parts = Vec::with_capacity(params.len());
    for (k, v) in params {
        let (kb, _, _) = encoding_rs::GBK.encode(k);
        let (vb, _, _) = encoding_rs::GBK.encode(v);
        let ek: String = url::form_urlencoded::byte_serialize(&kb).collect();
        let ev: String = url::form_urlencoded::byte_serialize(&vb).collect();
        parts.push(format!("{}={}", ek, ev));
    }
    parts.join("&")
}

fn target_domains(task: &Value, records: &[Value], is_v6: bool) -> Vec<String> {
    let want = if is_v6 { "AAAA" } else { "A" };
    let mut out = Vec::new();
    for rec in records {
        if rec.get("Disable").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let rd = rec.get("SyncRecordData").unwrap_or(rec);
        let rtype = rd.get("type").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_uppercase();
        if !rtype.is_empty() && rtype != want {
            continue;
        }
        let full = record_full_domain(rd);
        if !full.is_empty() && !out.contains(&full) {
            out.push(full);
        }
    }
    if out.is_empty() {
        let name = task.get("TaskName").and_then(|v| v.as_str()).unwrap_or("").trim();
        if name.contains('.') && !name.contains(' ') {
            out.push(name.to_string());
        }
    }
    out
}

fn require_field(provider: &str, val: &str, label: &str) -> Result<String, String> {
    let v = val.trim();
    if v.is_empty() {
        Err(format!("{provider}: {label} is empty"))
    } else {
        Ok(v.to_string())
    }
}

fn build_dns_updater(dns: &Value) -> Result<DnsUpdater, String> {
    let provider = dns.get("Name").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
    let id = dns_str(dns, &["ID", "Id", "id"]);
    let secret = dns_str(dns, &["Secret", "secret", "Token", "token"]);
    let primary = if secret.is_empty() { id.clone() } else { secret.clone() };
    let region = dns_str(dns, &["Region", "region"]);
    let timeout = Some(Duration::from_secs(15));

    let result = match provider.as_str() {
        "alidns" | "alidnsdns" => {
            let ak = require_field(&provider, &id, "AccessKey ID")?;
            let sk = require_field(&provider, &secret, "AccessKey Secret")?;
            let region_opt = if region.is_empty() { None } else { Some(region.as_str()) };
            let line = dns_str(dns, &["Line", "line"]);
            let line_opt = if line.is_empty() { None } else { Some(line.as_str()) };
            DnsUpdater::new_alidns(ak, sk, region_opt, Option::<&str>::None, line_opt, timeout)
        }
        "baiducloud" => {
            let ak = require_field(&provider, &id, "AccessKey ID")?;
            let sk = require_field(&provider, &secret, "AccessKey Secret")?;
            DnsUpdater::new_baiducloud(ak, sk, timeout)
        }
        "cloudflare" => {
            let token = require_field(&provider, &primary, "Token")?;
            DnsUpdater::new_cloudflare(token, timeout)
        }
        "desec" => {
            let token = require_field(&provider, &primary, "Token")?;
            DnsUpdater::new_desec(token, timeout)
        }
        "godaddy" => {
            let key = require_field(&provider, &id, "Key")?;
            let secret = require_field(&provider, &secret, "Secret")?;
            DnsUpdater::new_godaddy(key, secret, timeout)
        }
        "huaweicloud" => {
            let ak = require_field(&provider, &id, "Access Key Id")?;
            let sk = require_field(&provider, &secret, "Secret Access Key")?;
            let region = if region.is_empty() { "cn-north-4".to_string() } else { region };
            DnsUpdater::new_huaweicloud(ak, sk, region, timeout)
        }
        "namecom" | "namedotcom" => {
            let username = require_field(&provider, &id, "Username")?;
            let token = require_field(&provider, &secret, "Token")?;
            DnsUpdater::new_namedotcom(username, token, timeout)
        }
        "namesilo" => {
            let key = require_field(&provider, &primary, "API Key")?;
            DnsUpdater::new_namesilo(key, timeout)
        }
        "porkbun" => {
            let key = require_field(&provider, &id, "API Key")?;
            let secret = require_field(&provider, &secret, "Secret Key")?;
            DnsUpdater::new_porkbun(key, secret, timeout)
        }
        "spaceship" => {
            let key = require_field(&provider, &id, "Api Key")?;
            let secret = require_field(&provider, &secret, "Api Secret")?;
            DnsUpdater::new_spaceship(key, secret, timeout)
        }
        "tencentcloud" | "tencentcloudv3" | "dnspodv3" => {
            let secret_id = require_field(&provider, &id, "SecretId")?;
            let secret_key = require_field(&provider, &secret, "SecretKey")?;
            let region_opt = if region.is_empty() { None } else { Some(region.as_str()) };
            DnsUpdater::new_tencentcloud(secret_id, secret_key, region_opt, Option::<&str>::None, timeout)
        }
        "vercel" => {
            let token = require_field(&provider, &secret, "Token")?;
            let team = if id.is_empty() { None } else { Some(id.as_str()) };
            DnsUpdater::new_vercel(token, team, timeout)
        }
        "volcengine" => {
            let access_key = require_field(&provider, &id, "Access Key ID")?;
            let secret_key = require_field(&provider, &secret, "Secret Access Key")?;
            let host = dns_str(dns, &["Host", "host"]);
            let scheme = dns_str(dns, &["Scheme", "scheme"]);
            let config = dns_update::providers::volcengine::VolcengineConfig {
                access_key,
                secret_key,
                region: if region.is_empty() { None } else { Some(region.clone()) },
                host: if host.is_empty() { None } else { Some(host) },
                scheme: if scheme.is_empty() { None } else { Some(scheme) },
                request_timeout: timeout,
            };
            DnsUpdater::new_volcengine(config)
        }
        _ => return Err(format!("ddns provider '{provider}' update not supported by this build")),
    };
    result.map_err(|e| format!("{provider}: {e}"))
}

pub fn interface_ips(iface: &str, v6: bool) -> Vec<IpAddr> {
    let mut out = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let item = &*cur;
            if !item.ifa_name.is_null() {
                let name = std::ffi::CStr::from_ptr(item.ifa_name).to_string_lossy();
                if iface.is_empty() || name == iface {
                    if !item.ifa_addr.is_null() {
                        let family = (*item.ifa_addr).sa_family as i32;
                        if family == libc::AF_INET && !v6 {
                            let sin = &*(item.ifa_addr as *const libc::sockaddr_in);
                            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                            if !ip.is_loopback() {
                                out.push(IpAddr::V4(ip));
                            }
                        } else if family == libc::AF_INET6 && v6 {
                            let sin6 = &*(item.ifa_addr as *const libc::sockaddr_in6);
                            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                            const LINK_LOCAL: u16 = 0xfe80;
                            if !ip.is_loopback() && (ip.segments()[0] & 0xffc0) != LINK_LOCAL {
                                out.push(IpAddr::V6(ip));
                            }
                        }
                    }
                }
            }
            cur = item.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}
