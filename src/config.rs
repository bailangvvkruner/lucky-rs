use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::Mutex as PLMutex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, Mutex};
use tracing::{info, warn};

const DEFAULT_BASE: &str = include_str!("../config/defaults/base.json");

#[derive(Clone, Debug)]
pub struct RootConfig {
    pub value: Value,
    pub revision: u64,
}

impl RootConfig {
    pub fn base(&self) -> &Value {
        self.value.get("base").unwrap_or(&Value::Null)
    }
    pub fn section(&self, name: &str) -> Value {
        self.value.get(name).cloned().unwrap_or_else(|| json!({}))
    }
    pub fn section_ref(&self, name: &str) -> &Value {
        self.value.get(name).unwrap_or(&Value::Null)
    }
    pub fn rules(&self) -> Vec<Value> {
        self.value
            .pointer("/webservice/rules")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
    }
    pub fn groups(&self) -> Vec<Value> {
        self.value
            .pointer("/webservice/groups")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
    }
    pub fn ws_settings(&self) -> Value {
        self.value
            .pointer("/webservice/settings")
            .cloned()
            .unwrap_or_else(|| json!({}))
    }
    pub fn ws_frontend_state(&self) -> Value {
        self.value
            .pointer("/webservice/frontendState")
            .cloned()
            .unwrap_or_else(|| json!({"domainPrivacyMask":false,"listTabLayout":"top","targetPrivacyMask":false,"viewMode":"list"}))
    }
    pub fn open_token(&self) -> Option<String> {
        let b = self.base();
        let enabled = b.get("EnableOpenToken").and_then(|v| v.as_bool()).unwrap_or(false);
        if !enabled {
            return None;
        }
        b.get("OpenToken").and_then(|v| v.as_str()).map(|s| s.to_string())
    }
    pub fn admin_account(&self) -> String {
        self.value
            .pointer("/admin/account")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| self.base().get("AdminAccount").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .unwrap_or_else(|| "lucky".into())
    }
    pub fn admin_password_hash(&self) -> (String, String) {
        let salt = self.value.pointer("/admin/salt").and_then(|v| v.as_str()).unwrap_or("lucky-rs").to_string();
        let mut hash = self.value.pointer("/admin/passwordHash").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if hash.is_empty() || hash == "********" {
            if let Some(b) = self.base().get("AdminPassword").and_then(|v| v.as_str()) {
                if !b.is_empty() && b != "********" { hash = b.to_string(); }
            }
        }
        (salt, hash)
    }
}

pub fn hash_password(password: &str, salt: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(b":");
    h.update(password.as_bytes());
    hex::encode(h.finalize())
}

pub fn make_admin(password: &str) -> Value {
    make_admin_account("lucky", password)
}

pub fn make_admin_account(account: &str, password: &str) -> Value {
    let hash = crate::bcrypt::hash_password_bcrypt(password);
    json!({
        "account": account,
        "salt": "",
        "passwordHash": hash,
    })
}

fn looks_like_password_hash(s: &str) -> bool {
    s.starts_with("$2a$") || s.starts_with("$2b$") || s.starts_with("$2y$") || (s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
}

fn sync_admin_into_root(value: &mut Value) {
    let account = value
        .pointer("/admin/account")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| value.pointer("/base/AdminAccount").and_then(|v| v.as_str()).filter(|s| !s.is_empty()))
        .unwrap_or("lucky")
        .to_string();
    let mut hash = value
        .pointer("/admin/passwordHash")
        .and_then(|v| v.as_str())
        .filter(|s| looks_like_password_hash(s))
        .map(|s| s.to_string())
        .or_else(|| value.pointer("/base/AdminPassword").and_then(|v| v.as_str()).filter(|s| looks_like_password_hash(s)).map(|s| s.to_string()))
        .unwrap_or_default();
    if hash.is_empty() {
        let pw = std::env::var("LUCKY_ADMIN_PASSWORD").unwrap_or_else(|_| "lucky".into());
        hash = crate::bcrypt::hash_password_bcrypt(&pw);
    }
    if let Some(root) = value.as_object_mut() {
        root.insert("admin".into(), json!({"account": account, "salt": "", "passwordHash": hash}));
        let base = root.entry("base".to_string()).or_insert_with(|| json!({}));
        if let Some(bo) = base.as_object_mut() {
            bo.insert("AdminAccount".into(), json!(account));
            bo.insert("AdminPassword".into(), json!(hash));
        }
    }
}

fn apply_base_lkcf(root: &mut Value, base_lkcf: Value) {
    let Some(obj) = base_lkcf.as_object() else { return };
    let root_obj = root.as_object_mut().unwrap();
    let base = root_obj.entry("base".to_string()).or_insert_with(|| json!({}));
    if let Some(bo) = base.as_object_mut() {
        for (k, v) in obj { bo.insert(k.clone(), v.clone()); }
    }
    let account = obj.get("AdminAccount").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string());
    let hash = obj.get("AdminPassword").and_then(|v| v.as_str()).filter(|s| looks_like_password_hash(s)).map(|s| s.to_string());
    if let Some(root_obj) = root.as_object_mut() {
        let admin = root_obj.entry("admin".to_string()).or_insert_with(|| json!({}));
        if let Some(ao) = admin.as_object_mut() {
            if let Some(acc) = account { ao.insert("account".into(), json!(acc)); ao.insert("salt".into(), json!("")); }
            if let Some(h) = hash { ao.insert("passwordHash".into(), json!(h)); }
        }
    }
    sync_admin_into_root(root);
}

/// Normalize the admin SafeURL prefix (leading slash, no trailing slash).
pub fn normalize_safe_url(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    if s.is_empty() { return String::new(); }
    if !s.starts_with('/') { s.insert(0, '/'); }
    while s.len() > 1 && s.ends_with('/') { s.pop(); }
    s
}

fn default_root() -> Value {
    let mut v: Value = serde_json::from_str(DEFAULT_BASE).expect("embedded defaults");
    let root = v.as_object_mut().unwrap();
    root.entry("base".to_string()).or_insert_with(|| json!({}));
    let password = std::env::var("LUCKY_ADMIN_PASSWORD").unwrap_or_else(|_| "lucky".into());
    let account = std::env::var("LUCKY_ADMIN_ACCOUNT").unwrap_or_else(|_| "lucky".into());
    let admin = make_admin_account(&account, &password);
    let admin_hash = admin.get("passwordHash").cloned().unwrap_or(Value::Null);
    root.insert("admin".into(), admin);
    if let Some(bo) = root.get_mut("base").and_then(|v| v.as_object_mut()) {
        bo.insert("AdminAccount".into(), json!(account));
        bo.insert("AdminPassword".into(), admin_hash);
    }
    root.insert("hiddenModules".into(), Value::Null);
    root.insert("webservice".into(), json!({
        "rules": [],
        "groups": [],
        "settings": root.get("wsSettings").cloned().unwrap_or_else(|| json!({})),
        "frontendState": root.get("wsFrontendState").cloned().unwrap_or_else(|| json!({"domainPrivacyMask":false,"listTabLayout":"top","targetPrivacyMask":false,"viewMode":"list"})),
        "authPages": {"ret": 0, "config": {}, "version": 1},
        "errorResponses": {"ret": 0, "config": {}},
        "userAgentFilter": {"SafeUserAgentMode": "blacklist", "UserAgentfilter": [], "UserAgentRegex": []},
        "cgi": [],
        "logs": []
    }));
    root.remove("wsSettings");
    root.remove("wsFrontendState");
    root.insert("ddns".into(), json!({"tasks": [], "configure": {
        "Enable": true, "FirstCheckDelay": 16, "Intervals": 36, "LogLevel": "info",
        "WebhookEnable": false, "WebhookURL": "", "WebhookMethod": "POST", "WebhookHeaders": null,
        "WebhookRequestBody": "", "RetryCount": 0, "RetryInterval": 5,
        "CustomDomainSuffix": "", "CustomFullDomain": ""
    }, "logs": []}));
    root.insert("ssl".into(), json!({"list": [], "setting": {
        "defaultCertificateKey": "", "autoSelectIPCertificate": true, "defaultACMEEMail": "",
        "renewalThresholdDays": 30, "certificateCheckTime": {"Second": 6, "Minute": 6, "Hour": 5}
    }, "logs": []}));
    root.insert("cron".into(), json!({"list": [], "groups": [], "logs": []}));
    root.insert("ipfilter".into(), json!({
        "list": [
            {"Key":"globalblacklist","Name":"globalblacklist","Action":1,"Members":[],"Rules":[]},
            {"Key":"blacklist","Name":"blacklist","Action":1,"Members":[],"Rules":[]},
            {"Key":"whitelist","Name":"whitelist","Action":0,"Members":[],"Rules":[]}
        ],
        "porttrapconf": {"Enable": false, "TCPPorts": [], "UDPPorts": [], "TargetRuleKey": "globalblacklist", "AllowRuleKeys": ["whitelist"], "DefaultAllowIPs": [], "IPv6PrefixLen": 64},
        "autorecordipconf": {"Enable": true, "SafeURL": "", "BasicAccount": "", "BasicPassword": ""},
        "bans": [], "banHistory": [], "porttrap": {"stats": {}, "blockedIPs": []}
    }));
    root.insert("portforward".into(), json!({
        "list": [],
        "configure": {
            "Enable": true, "PortForwardsLimit": 128, "TCPPortforwardMaxConnections": 1024,
            "UDPReadTargetDataMaxgoroutineCount": 1024, "Nolimit": false,
            "IPUploadRateLimitEnabled": false, "IPUploadRateLimit": 0,
            "IPDownloadRateLimitEnabled": false, "IPDownloadRateLimit": 0,
            "ConnectionUploadRateLimitEnabled": false, "ConnectionUploadRateLimit": 0,
            "ConnectionDownloadRateLimitEnabled": false, "ConnectionDownloadRateLimit": 0,
            "IPConnectionsLimit": false, "IPMaxConnections": 0, "ConfVer": 3
        }
    }));
    root.insert("stun".into(), json!({
        "list": [],
        "configure": {
            "EnableModule": true, "WebhookEnable": false, "WebhookOnlyAddrChange": false, "ConfVer": 1,
            "WebhookURL": "", "WebhookMethod": "", "WebhookHeaders": null, "WebhookRequestBody": "",
            "WebhookDisableCallbackSuccessContentCheck": false, "WebhookSuccessContent": null,
            "WebhookNetworkType": "", "WebhookLocalAddr": "", "WebhookProxy": "", "WebhookProxyAddr": "",
            "WebhookProxyUser": "", "WebhookProxyPassword": "", "WebhookInsecureSkipVerify": false,
            "WebHookTimeout": 0, "RetryCount": 0, "RetryInterval": 0,
            "GlobalStunServerList": ["stun.l.google.com:19302", "stun.cloudflare.com:3478"]
        },
        "logs": []
    }));
    root.insert("securityGroups".into(), json!({"list": [], "users": [], "oauthUsers": [], "grants": []}));
    root.insert("thirdparty".into(), json!({"list": [], "config": {}, "logs": []}));
    root.insert("messageChannels".into(), json!({"list": [], "queue": [], "queueSettings": {"Enable": false, "MaxQueueSize": 1000}, "logs": []}));
    root.insert("eventcenter".into(), json!({"entries": [], "automationRules": [], "events": [], "executions": [], "actions": [], "outbox": [], "samples": []}));
    root.insert("storage".into(), json!({"list": [], "logs": []}));
    root.insert("webterminal".into(), json!({"connections": [], "sessions": [], "config": {"idleTimeout": 30, "bufferSize": 1024, "heartbeatInterval": 30, "maxSessions": 20, "sessionKeepAlive": 60}, "splitlayout": null, "logs": []}));
    root.insert("wol".into(), json!({"devices": [], "groups": [{"Key":"default","Name":"","Collapsed":false}], "management": {}, "service": {"Enable": false}, "logs": []}));
    root.insert("iconlib".into(), json!({"sources": [{"Alias":"default_http","Type":"http","Path":"https://icons.666666.host/","RcloneKey":"","RcloneRoot":"","StoreKey":"","StoreRoot":"","Enable":true,"Description":"Default HTTP Icon Source"}], "logs": []}));
    root.insert("ipdb".into(), json!({"items": [], "configure": {"customIPDBPath": ""}, "logs": []}));
    root.insert("webdav".into(), json!({"configure": {"Enable": false, "ListenIP": "", "ListenPort": 18800, "Users": null, "ListenNetwork": "tcp4", "TLSEnable": false, "TLSListenPort": 18800, "HTTPEnable": true, "AutoFirewall": false, "TrustHostList": "", "WebDavConfVersion": 2}, "logs": []}));
    root.insert("ftpserver".into(), json!({"configure": {
        "Enable": false,
        "Network": "tcp",
        "Port": 12121,
        "PassivePortStart": 12122,
        "PassivePortEnd": 12132,
        "Users": null,
        "AutoFireWall": true,
        "AdvancedParametersShow": false,
        "TLSRequired": 0,
        "ActiveTransferPortNon20": false,
        "IdleTimeout": 1800,
        "ConnectionTimeout": 15,
        "DisableMLSD": true,
        "DisableMLST": true,
        "DisableMFMT": false,
        "DisableLISTArgs ": false,
        "DisableSite": false,
        "DisableActiveMode": false,
        "DisableSTAT": false,
        "DisableSYST": false,
        "EnableHASH": false,
        "EnableCOMB": false,
        "DefaultTransferType": 1,
        "ActiveConnectionsCheck": 0,
        "PasvConnectionsCheck": 0,
        "ConfVersion": 2
    }, "logs": []}));

    root.insert("nativepasskey".into(), json!({"config": {"allowExpiredBridgeCertificate": true, "version": 1, "enrollmentTtlSeconds": 600, "rpProfiles": []}, "entries": [], "users": [], "logs": []}));
    root.insert("ingress".into(), json!({"config": {"Enable": false, "MaxConnectionsPerIP": 0, "RateLimitPerSecond": 0}, "blocks": [], "history": [], "conns": []}));
    root.insert("luckyid".into(), json!({"config": {}}));
    root.insert("docker".into(), json!({"config": {"socket": "/var/run/docker.sock"}, "registryMirrors": [], "registryCredentials": [], "labels": [], "groups": []}));
    root.insert("backgrounds".into(), json!({"assets": []}));
    root.insert("systemLogs".into(), json!([]));
    root.insert("aboutContent".into(), json!({"cards": []}));
    root.insert("logsCenter".into(), json!({"entries": []}));
    v
}

fn ensure_object(v: &mut Value) {
    if !v.is_object() {
        *v = json!({});
    }
}

fn merge_missing(dst: &mut Value, defaults: &Value) {
    match (dst, defaults) {
        (Value::Object(d), Value::Object(s)) => {
            for (k, sv) in s {
                match d.get_mut(k) {
                    Some(dv) => merge_missing(dv, sv),
                    None => {
                        d.insert(k.clone(), sv.clone());
                    }
                }
            }
        }
        _ => {}
    }
}

pub fn normalize_root(mut v: Value) -> Value {
    if !v.is_object() {
        v = default_root();
    }
    let defaults = default_root();
    merge_missing(&mut v, &defaults);
    if let Some(o) = v.as_object_mut() {
        ensure_object(o.get_mut("webservice").unwrap());
    }
    v
}

pub struct ConfigManager {
    pub path: PathBuf,
    pub current: ArcSwap<RootConfig>,
    save_lock: Mutex<()>,
    revision: AtomicU64,
    pub changed_tx: broadcast::Sender<Arc<RootConfig>>,
    watcher: PLMutex<Option<RecommendedWatcher>>,
}

impl ConfigManager {
    pub async fn new(path: PathBuf) -> Result<Arc<Self>> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await.ok();
        }
        let had_json = path.exists();
        let mut root = if had_json {
            let data = tokio::fs::read_to_string(&path).await.context("read config")?;
            serde_json::from_str::<Value>(&data).context("parse config")?
        } else {
            default_root()
        };
        let admin_account = root.get("admin").and_then(|a| a.get("account")).and_then(|v| v.as_str()).map(|s| s.to_string());
        let admin_hash = root.get("admin").and_then(|a| a.get("passwordHash")).and_then(|v| v.as_str()).filter(|s| looks_like_password_hash(s)).map(|s| s.to_string());
        if let Some(bo) = root.get_mut("base").and_then(|v| v.as_object_mut()) {
            if !bo.get("AdminAccount").and_then(|v| v.as_str()).map(|s| !s.is_empty() && s != "********").unwrap_or(false) {
                bo.insert("AdminAccount".into(), json!(admin_account.unwrap_or_else(|| "lucky".into())));
            }
            if !bo.get("AdminPassword").and_then(|v| v.as_str()).map(looks_like_password_hash).unwrap_or(false) {
                if let Some(h) = admin_hash { bo.insert("AdminPassword".into(), json!(h)); }
            }
        }
        sync_admin_into_root(&mut root);
        let lkcf_path = path.with_file_name("lucky_base.lkcf");
        let mut loaded_lkcf = None;
        if let Ok(raw) = tokio::fs::read(&lkcf_path).await {
            if let Ok(plain) = crate::ssl::decode_lkcf(&raw) {
                if let Ok(v) = serde_json::from_slice::<Value>(&plain) {
                    if v.is_object() { loaded_lkcf = Some(v); }
                }
            }
        }
        if let Some(base_lkcf) = loaded_lkcf {
            apply_base_lkcf(&mut root, base_lkcf);
        } else {
            sync_admin_into_root(&mut root);
        }
        let normalized = normalize_root(root);
        let cfg = RootConfig { value: normalized, revision: 2 };
        let cm = Arc::new(Self {
            path: path.clone(),
            current: ArcSwap::from_pointee(cfg),
            save_lock: Mutex::new(()),
            revision: AtomicU64::new(2),
            changed_tx: broadcast::channel(64).0,
            watcher: PLMutex::new(None),
        });
        if !had_json || lkcf_path.exists() {
            cm.persist(&cm.current.load().value).await.context("initial config write")?;
        }
        cm.start_watcher()?;
        Ok(cm)
    }

    pub fn snapshot(&self) -> Arc<RootConfig> {
        self.current.load_full()
    }

    fn start_watcher(self: &Arc<Self>) -> Result<()> {
        let dir = self.path.parent().unwrap_or(Path::new(".")).to_path_buf();
        let file_name = self.path.file_name().unwrap().to_os_string();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
            if let Ok(ev) = res {
                if ev.paths.iter().any(|p| p.file_name() == Some(file_name.as_os_str())) {
                    let _ = tx.send(());
                }
            }
        })?;
        watcher.watch(&dir, RecursiveMode::NonRecursive)?;
        *self.watcher.lock() = Some(watcher);
        let this = Arc::clone(self);
        tokio::spawn(async move {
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
                        if let Err(e) = this.reload_from_disk().await {
                            warn!("external config reload failed: {e:#}");
                        }
                    }
                }
            }
        });
        Ok(())
    }

    pub async fn reload_from_disk(&self) -> Result<bool> {
        // Take the write lock before reading the file so a concurrent in-process
        // update can never be overwritten by a stale read of the previous revision.
        let _guard = self.save_lock.lock().await;
        let data = match tokio::fs::read_to_string(&self.path).await {
            Ok(d) => d,
            Err(e) => {
                warn!("config file read failed: {e}");
                return Ok(false);
            }
        };
        let parsed: Value = match serde_json::from_str(&data) {
            Ok(v) => normalize_root(v),
            Err(e) => {
                warn!("config file parse failed (keeping previous): {e}");
                return Ok(false);
            }
        };
        let cur = self.current.load();
        if cur.value == parsed {
            return Ok(false);
        }
        let rev = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        let cfg = Arc::new(RootConfig { value: parsed, revision: rev });
        self.current.store(cfg.clone());
        info!("hot reload applied config revision {rev}");
        let _ = self.changed_tx.send(cfg);
        Ok(true)
    }

    async fn persist(&self, value: &Value) -> Result<()> {
        let mut synced = value.clone();
        sync_admin_into_root(&mut synced);
        let bytes = serde_json::to_vec_pretty(&synced)?;
        let tmp = self.path.with_extension(format!("tmp.{}", std::process::id()));
        {
            use tokio::io::AsyncWriteExt;
            let mut f = tokio::fs::File::create(&tmp).await?;
            f.write_all(&bytes).await?;
            f.sync_all().await?;
        }
        tokio::fs::rename(&tmp, &self.path).await?;
        // Also maintain the official base LKCF snapshot for compatibility/export checks.
        if let Some(base) = synced.get("base") {
            if let Ok(plain) = serde_json::to_vec(base) {
                if let Ok(enc) = crate::ssl::encode_lkcf(&plain) {
                    let lkcf_path = self.path.with_file_name("lucky_base.lkcf");
                    let _ = tokio::fs::write(&lkcf_path, enc).await;
                }
            }
        }
        self.persist_reverseproxy_lkcf(&synced);
    Ok(())
    }

    fn persist_reverseproxy_lkcf(&self, value: &Value) {
        let Some(dir) = self.path.parent() else { return; };
        let ws = value.get("webservice").cloned().unwrap_or_else(|| json!({}));
        let rules = ws.get("rules").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let groups = ws.get("groups").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let cgi = ws.get("cgi").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let settings = ws.get("settings").cloned().unwrap_or_else(|| json!({}));
        let frontend = ws.get("frontendState").cloned().unwrap_or_else(|| json!({}));
        let auth_pages = ws.get("authPages").cloned().unwrap_or_else(|| json!({"Config": {"defaultID": "builtin", "templates": [], "assets": []}, "Version": 1}));
        let error_responses = ws.get("errorResponses").cloned().unwrap_or_else(|| json!({"Config": {"defaultID": "builtin", "templates": [], "assets": []}, "Version": 1}));
        let ua_filter = ws.get("userAgentFilter").cloned().unwrap_or_else(|| json!({"SafeUserAgentMode": "blacklist", "UserAgentfilter": [], "UserAgentRegex": []}));
        let lkcf = json!({
            "ErrorResponses": error_responses,
            "AuthPages": auth_pages,
            "GlobalUserAgentFilter": ua_filter,
            "ConfVer": 5,
            "ReverseProxyRuleList": if rules.is_empty() { Value::Null } else { json!(rules) },
            "UserTipVersion": 0,
            "CGIInstanceList": if cgi.is_empty() { Value::Null } else { json!(cgi) },
            "WebServiceGroups": if groups.is_empty() { Value::Null } else { json!(groups) },
            "WebAuthSessionTTLMinutes": settings.get("WebAuthSessionTTLMinutes").cloned().unwrap_or(json!(720)),
            "FrontendViewMode": frontend.get("viewMode").cloned().unwrap_or(json!("list")),
            "FrontendListTabLayout": frontend.get("listTabLayout").cloned().unwrap_or(json!("top")),
            "FrontendDomainPrivacyMask": frontend.get("domainPrivacyMask").cloned().unwrap_or(json!(false)),
            "FrontendTargetPrivacyMask": frontend.get("targetPrivacyMask").cloned().unwrap_or(json!(false)),
            "AccessStatistics": settings.get("Statistics").cloned().unwrap_or_else(|| json!({})),
            "LogLevel": settings.get("LogLevel").cloned().unwrap_or(json!("info")),
            "securityConfig": {"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""}
        });
        let Ok(bytes) = serde_json::to_vec(&lkcf) else { return; };
        let Ok(enc) = crate::ssl::encode_lkcf(&bytes) else { return; };
        let path = dir.join("lucky_reverseproxy.lkcf");
        let tmp = dir.join(format!("lucky_reverseproxy.lkcf.tmp.{}", std::process::id()));
        if std::fs::write(&tmp, enc).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }

    /// Atomically mutate config, persist, update in-memory snapshot and notify hot-reload subscribers.
    pub async fn update<F>(&self, f: F) -> Result<Arc<RootConfig>>
    where
        F: FnOnce(&mut Value) -> Result<()> + Send + 'static,
    {
        let _guard = self.save_lock.lock().await;
        let mut value = self.current.load().value.clone();
        f(&mut value)?;
        let value = normalize_root(value);
        self.persist(&value).await?;
        let rev = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        let cfg = Arc::new(RootConfig { value, revision: rev });
        self.current.store(cfg.clone());
        let _ = self.changed_tx.send(cfg.clone());
        Ok(cfg)
    }

    pub fn admin_password_matches(&self, account: &str, password: &str) -> bool {
        let cfg = self.snapshot();
        if account != cfg.admin_account() {
            return false;
        }
        let (salt, hash) = cfg.admin_password_hash();
        if hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$") {
            return crate::bcrypt::verify_password_bcrypt(&hash, password);
        }
        hash_password(password, &salt) == hash
    }

    pub fn is_default_admin_credentials(&self) -> bool {
        let cfg = self.snapshot();
        if cfg.admin_account() != "666" { return false; }
        let (salt, hash) = cfg.admin_password_hash();
        if hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$") {
            return crate::bcrypt::verify_password_bcrypt(&hash, "666");
        }
        hash_password("666", &salt) == hash
    }

    pub fn base_for_api(&self) -> Value {
        let cfg = self.snapshot();
        let mut b = cfg.base().clone();
        if let Some(o) = b.as_object_mut() {
            o.insert("AdminAccount".into(), json!(cfg.admin_account()));
            o.insert("AdminPassword".into(), json!("********"));
            o.insert("hiddenModules".into(), cfg.value.get("hiddenModules").cloned().unwrap_or_else(|| json!([])));
        }
        b
    }

    pub fn set_admin_password(value: &mut Value, password: &str) {
        let account = value
            .pointer("/admin/account")
            .and_then(|v| v.as_str())
            .or_else(|| value.pointer("/base/AdminAccount").and_then(|v| v.as_str()))
            .filter(|s| !s.is_empty())
            .unwrap_or("lucky")
            .to_string();
        let admin = make_admin_account(&account, password);
        let hash = admin.get("passwordHash").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if let Some(o) = value.as_object_mut() {
            o.insert("admin".into(), admin);
            let base = o.entry("base".to_string()).or_insert_with(|| json!({}));
            if let Some(bo) = base.as_object_mut() {
                bo.insert("AdminAccount".into(), json!(account));
                bo.insert("AdminPassword".into(), json!(hash));
            }
        }
    }

    pub fn set_admin_account(value: &mut Value, account: &str) {
        if let Some(o) = value.as_object_mut() {
            let admin = o.entry("admin".to_string()).or_insert_with(|| json!({}));
            if let Some(ao) = admin.as_object_mut() { ao.insert("account".into(), json!(account)); }
            let base = o.entry("base".to_string()).or_insert_with(|| json!({}));
            if let Some(bo) = base.as_object_mut() { bo.insert("AdminAccount".into(), json!(account)); }
        }
    }
}

pub fn map_defaults() -> Map<String, Value> {
    match default_root() {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}
