use crate::auth::AuthManager;
use crate::config::ConfigManager;
use crate::cron::CronRuntime;
use crate::ddns::DdnsRuntime;
use crate::ftp::FtpManager;
use crate::ipdb::IpdbManager;
use crate::ingressprotection::IngressProtectionManager;
use crate::logs::LogStore;
use crate::logscenter::LogsCenterManager;
use crate::metrics::Metrics;
use crate::messagechannels::MessageChannelsManager;
use crate::eventcenter::EventCenterManager;
use crate::proxy::portforward::PortForwardManager;
use crate::proxy::stun::StunRuntimeManager;
use crate::wol::WolManager;
use crate::proxy::ProxyManager;
use crate::securitygroups::SecurityGroupManager;
use crate::ssl::SslManager;
use crate::status::StatusCollector;
use crate::storage::StorageManager;
use crate::terminal::TerminalManager;
use crate::webdav::WebDavRuntime;
use bytes::Bytes;
use dashmap::DashMap;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Instant, SystemTime};
use tokio::sync::broadcast;
use notify::Watcher;

pub struct CachedAsset {
    pub modified: SystemTime,
    pub data: Bytes,
    pub content_type: String,
}

pub struct AppState {
    pub config: Arc<ConfigManager>,
    pub auth: Arc<AuthManager>,
    pub logs: Arc<LogStore>,
    pub logscenter: Arc<LogsCenterManager>,
    pub messagechannels: Arc<MessageChannelsManager>,
    pub eventcenter: Arc<EventCenterManager>,
    pub metrics: Arc<Metrics>,
    pub status: Arc<StatusCollector>,
    pub proxy: Arc<ProxyManager>,
    pub ssl: Arc<SslManager>,
    pub securitygroups: Arc<SecurityGroupManager>,
    pub nativepasskey: Arc<crate::nativepasskey::NativePasskeyManager>,
    pub thirdparty: Arc<crate::thirdparty::ThirdPartyManager>,
    pub luckyid: Arc<crate::luckyid::LuckyIdManager>,
    pub portforward: Arc<PortForwardManager>,
    pub stun: Arc<StunRuntimeManager>,
    pub wol: Arc<WolManager>,
    pub cron: Arc<CronRuntime>,
    pub ddns: Arc<DdnsRuntime>,
    pub terminal: Arc<TerminalManager>,
    pub webdav: Arc<WebDavRuntime>,
    pub ftp: Arc<FtpManager>,
    pub ipdb: Arc<IpdbManager>,
    pub ingress: Arc<IngressProtectionManager>,
    pub ipfilter: Arc<crate::ipfilter::IpFilterManager>,
    pub storage: Arc<StorageManager>,
    pub web_dir: PathBuf,
    pub data_dir: PathBuf,
    pub events: broadcast::Sender<Value>,
    pub started: Instant,
    pub assets: DashMap<PathBuf, CachedAsset>,
    pub status_history: parking_lot::Mutex<Vec<Value>>,
}

impl AppState {
    pub async fn new(data_dir: PathBuf, web_dir: PathBuf, listen_override: Option<String>) -> anyhow::Result<Arc<Self>> {
        std::fs::create_dir_all(&data_dir)?;
        let pre_existing_data = data_dir.join("lucky.json").exists()
            || data_dir.join("lucky_base.lkcf").exists()
            || data_dir.join("lucky_cron.lkcf").exists();
        let config_path = data_dir.join("lucky.json");
        let config = ConfigManager::new(config_path).await?;
        let logs = LogStore::new(4000);
        let logscenter = LogsCenterManager::new(data_dir.clone());
        {
            let lc = logscenter.clone();
            logs.set_sink(std::sync::Arc::new(move |e: &crate::logs::LogEntry, global: bool| {
                lc.ingest_log_entry(e, global);
            }));
        }
        logs.info("system", "LuckyWeb 启动成功");
        logs.info("iconlib", "IconLibModuleStarted");
        logscenter.start();
        let metrics = Metrics::new();
        let status = StatusCollector::new();
        status.set_timezone(config.snapshot().base().get("TimeZone").and_then(|v| v.as_str()).unwrap_or("Asia/Shanghai"));
        let auth = AuthManager::new();
        let (events, _) = broadcast::channel::<Value>(512);
        let certs_dir = data_dir.join("certs");
        std::fs::create_dir_all(&certs_dir).ok();

        // Determine admin HTTP/HTTPS ports for ingress protection runtime reporting.
        let cfg_snapshot_ports = config.snapshot();
        let override_port = listen_override.as_ref().and_then(|s| s.rsplit(':').next()).and_then(|p| p.parse::<u16>().ok());
        let http_port = override_port
            .or_else(|| cfg_snapshot_ports.base().get("AdminWebListenPort").and_then(|v| v.as_u64()).map(|v| v as u16))
            .unwrap_or(16601);
        let https_port = if override_port.is_some() {
            http_port.saturating_add(1)
        } else {
            cfg_snapshot_ports.base().get("AdminWebListenHttpsPort").and_then(|v| v.as_u64()).map(|v| v as u16).unwrap_or(http_port.saturating_add(1))
        };
        let _ = listen_override;

        let storage = StorageManager::new(data_dir.clone());
        {
            let cfg = config.snapshot();
            let cfg_items = cfg
                .value
                .pointer("/storage/list")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let mgr_items = storage.items_raw();
            if mgr_items.is_empty() && !cfg_items.is_empty() {
                storage.load_items_from_config(&cfg_items);
            } else if mgr_items != cfg_items {
                let items_c = mgr_items.clone();
                let _ = config
                    .update(move |root| {
                        if let Some(o) = root.as_object_mut() {
                            let sec = o.entry("storage".to_string()).or_insert_with(|| json!({}));
                            if let Some(so) = sec.as_object_mut() {
                                so.insert("list".to_string(), Value::Array(items_c));
                            }
                        }
                        Ok(())
                    })
                    .await;
            }
        }
        let ssl = SslManager::new(data_dir.clone(), logs.clone());
        let securitygroups = SecurityGroupManager::new(&data_dir);
        let nativepasskey = crate::nativepasskey::NativePasskeyManager::new(data_dir.clone());
        let thirdparty = crate::thirdparty::ThirdPartyManager::new(&data_dir);
        let luckyid = crate::luckyid::LuckyIdManager::new(&data_dir);
        let mut ssl_rx = ssl.subscribe();
        let ipfilter = crate::ipfilter::IpFilterManager::new(data_dir.clone());
        let proxy = ProxyManager::new(config.clone(), metrics.clone(), logs.clone(), events.clone(), certs_dir, ssl.clone(), ipfilter.clone(), auth.clone());
        proxy.start();
        let _ = proxy.reload(&config.snapshot()).await;

        let portforward = PortForwardManager::new(data_dir.clone(), logs.clone());
        let stun = StunRuntimeManager::new(data_dir.clone(), logs.clone());
        let wol = WolManager::new(data_dir.clone(), logs.clone());
        let cron = CronRuntime::new(config.clone(), logs.clone(), data_dir.clone(), pre_existing_data);
        let ddns = DdnsRuntime::new(config.clone(), logs.clone(), data_dir.clone());
        let terminal = TerminalManager::new(data_dir.clone(), config.clone(), logs.clone());
        let webdav = WebDavRuntime::new(config.clone());
        webdav.start().await;
        let ftp = FtpManager::new(config.clone());
        let ipdb = IpdbManager::new(&data_dir);
        let ingress = IngressProtectionManager::new(&data_dir, config.clone(), ipdb.clone(), http_port, https_port);
        {
            let cfg = config.snapshot();
            ftp.apply_initial(&cfg).await;
        }

        let messagechannels = Arc::new(MessageChannelsManager::new(data_dir.clone()));
        let eventcenter = Arc::new(EventCenterManager::new(data_dir.clone(), messagechannels.clone()));
        let state = Arc::new(Self {
            config: config.clone(),
            auth,
            logs: logs.clone(),
            logscenter: logscenter.clone(),
            messagechannels,
            eventcenter,
            metrics,
            status: status.clone(),
            proxy,
            ssl,
            securitygroups: securitygroups.clone(),
            nativepasskey,
            thirdparty,
            luckyid,
            portforward,
            stun,
            wol,
            cron,
            ddns,
            terminal,
            webdav,
            ftp: ftp.clone(),
            ipdb: ipdb.clone(),
            ingress: ingress.clone(),
            ipfilter,
            storage: storage.clone(),
            web_dir,
            data_dir: data_dir.clone(),
            events: events.clone(),
            started: Instant::now(),
            assets: DashMap::new(),
            status_history: parking_lot::Mutex::new(Vec::new()),
        });

        // SecurityGroups hot reload (LKCF external edits and lucky.json securityGroups edits).
        securitygroups.start_hot_reload(config.clone());
        ingress.start_hot_reload();
        // FTP hot reload on config changes (API updates and external file reloads).
        {
            let mut rx = config.changed_tx.subscribe();
            let ftp_watch = ftp.clone();
            tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(cfg) => ftp_watch.reload_from_config(&cfg, false).await,
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
        }
        // Mirror external lucky.json storage list changes into the StorageManager.
        {
            let mut rx = config.changed_tx.subscribe();
            let storage_watch = storage.clone();
            tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(cfg) => {
                            let list = cfg
                                .value
                                .pointer("/storage/list")
                                .and_then(|v| v.as_array())
                                .cloned()
                                .unwrap_or_default();
                            storage_watch.sync_from_config_values(&list);
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
        }
        // Watch the storage LKCF file for external hot-reload edits.
        {
            let storage_watch = storage.clone();
            let config_watch = config.clone();
            let watch_path = storage.path.clone();
            let watch_dir = watch_path.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| data_dir.clone());
            let file_name = watch_path.file_name().map(|s| s.to_os_string());
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
            if let Ok(mut watcher) = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
                if let Ok(ev) = res {
                    if let Some(fname) = file_name.as_ref() {
                        if ev.paths.iter().any(|p| p.file_name() == Some(fname.as_os_str())) {
                            let _ = tx.send(());
                        }
                    }
                }
            }) {
                if watcher.watch(&watch_dir, notify::RecursiveMode::NonRecursive).is_ok() {
                    tokio::spawn(async move {
                        let mut _watcher = watcher;
                        let mut debounce: Option<tokio::time::Instant> = None;
                        loop {
                            let timeout = match debounce {
                                Some(t) => t.saturating_duration_since(tokio::time::Instant::now()),
                                None => std::time::Duration::from_secs(3600),
                            };
                            tokio::select! {
                                r = rx.recv() => {
                                    if r.is_none() { break; }
                                    debounce = Some(tokio::time::Instant::now() + std::time::Duration::from_millis(150));
                                }
                                _ = tokio::time::sleep(timeout), if debounce.is_some() => {
                                    debounce = None;
                                    if storage_watch.reload_from_file() {
                                        let items = storage_watch.items_raw();
                                        let _ = config_watch
                                            .update(move |root| {
                                                if let Some(o) = root.as_object_mut() {
                                                    let sec = o.entry("storage".to_string()).or_insert_with(|| json!({}));
                                                    if let Some(so) = sec.as_object_mut() {
                                                        so.insert("list".to_string(), Value::Array(items));
                                                    }
                                                }
                                                Ok(())
                                            })
                                            .await;
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
        // Watch lucky_ipfilter.lkcf for external hot-reload edits.
        {
            let ipfilter_watch = state.ipfilter.clone();
            let watch_dir = state.data_dir.clone();
            let file_name = std::ffi::OsString::from("lucky_ipfilter.lkcf");
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
            if let Ok(mut watcher) = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
                if let Ok(ev) = res {
                    if ev.paths.iter().any(|p| p.file_name() == Some(file_name.as_os_str())) {
                        let _ = tx.send(());
                    }
                }
            }) {
                if watcher.watch(&watch_dir, notify::RecursiveMode::NonRecursive).is_ok() {
                    tokio::spawn(async move {
                        let mut _watcher = watcher;
                        let mut debounce: Option<tokio::time::Instant> = None;
                        loop {
                            let timeout = match debounce {
                                Some(t) => t.saturating_duration_since(tokio::time::Instant::now()),
                                None => std::time::Duration::from_secs(3600),
                            };
                            tokio::select! {
                                r = rx.recv() => {
                                    if r.is_none() { break; }
                                    debounce = Some(tokio::time::Instant::now() + std::time::Duration::from_millis(150));
                                }
                                _ = tokio::time::sleep(timeout), if debounce.is_some() => {
                                    debounce = None;
                                    let _ = ipfilter_watch.reload_from_lkcf();
                                }
                            }
                        }
                    });
                }
            }
        }
        // Keep the reverse-proxy TLS resolver in sync with SSL certificate store changes.
        let st_ssl = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                if ssl_rx.recv().await.is_err() {
                    break;
                }
                st_ssl.proxy.refresh_ssl_certs();
            }
        });

        // history sampler (only when EnableStatusHistory is enabled, matching official defaults)
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            let mut last_push: Option<Instant> = None;
            loop {
                tick.tick().await;
                let cfg = st.config.snapshot();
                let base = cfg.base();
                let enabled = base.get("EnableStatusHistory").and_then(|v| v.as_bool()).unwrap_or(false);
                if !enabled {
                    last_push = None;
                    continue;
                }
                let interval = base
                    .get("StatusHistorySampleIntervalSeconds")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(60)
                    .max(1);
                let now = Instant::now();
                let due = last_push.map(|t| now.duration_since(t).as_secs() >= interval).unwrap_or(true);
                if !due {
                    continue;
                }
                last_push = Some(now);
                let snap = st.status.status();
                let mut hist = st.status_history.lock();
                hist.push(json!({"time": crate::util::now_unix(), "status": snap["data"]}));
                if hist.len() > 720 {
                    let excess = hist.len() - 720;
                    hist.drain(0..excess);
                }
            }
        });
        Ok(state)
    }

    pub fn started_at_unix(&self) -> u64 {
        chrono::Utc::now().timestamp().saturating_sub(self.started.elapsed().as_secs() as i64) as u64
    }

    pub fn refresh_ssl_tls(&self) {
        self.proxy.refresh_ssl_certs();
    }

    pub fn emit(&self, event: Value) {
        let _ = self.events.send(event);
    }

    pub fn version_info(&self) -> Value {
        json!({
            "info": {
                "RunMode": "prod",
                "AppName": "Lucky",
                "Version": "3.10.0",
                "VersionName": "lucky",
                "ReleaseProduct": "lucky",
                "OS": std::env::consts::OS,
                "ARCH": std::env::consts::ARCH,
                "Date": "2026-12-07 22:34:11",
                "GoVersion": "go1.27.4",
                "MD5": ""
            },
            "ret": 0
        })
    }
}
