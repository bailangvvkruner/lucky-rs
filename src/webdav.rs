use crate::config::ConfigManager;
use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use parking_lot::Mutex;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, CONTROLS};
use serde_json::{json, Map, Value};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

const LOG_LIMIT: usize = 500;

pub fn default_config() -> Value {
    json!({
        "Enable": false,
        "ListenIP": "",
        "ListenPort": 18800,
        "Users": null,
        "ListenNetwork": "tcp4",
        "TLSEnable": false,
        "TLSListenPort": 18800,
        "HTTPEnable": true,
        "AutoFirewall": false,
        "TrustHostList": "",
        "WebDavConfVersion": 2
    })
}

fn str_field(v: &Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn map_str(m: &Map<String, Value>, key: &str) -> String {
    m.get(key).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn bool_field(v: &Value, key: &str) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(false)
}

fn num_field(v: &Value, key: &str, def: i64) -> i64 {
    match v.get(key) {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(def),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(def),
        _ => def,
    }
}

pub fn normalize_config(input: Value) -> Value {
    let mut out = default_config();
    if let Some(obj) = input.as_object() {
        let out_obj = out.as_object_mut().unwrap();
        for (k, v) in obj {
            if k == "WebDavConf" {
                continue;
            }
            out_obj.insert(k.clone(), v.clone());
        }
    }
    out
}

pub fn validate_config(conf: &mut Value) -> Result<(), String> {
    if !conf.is_object() {
        return Err("InvalidUsers".into());
    }
    let mut network = str_field(conf, "ListenNetwork").trim().to_string();
    if network.is_empty() {
        network = "tcp".into();
        conf.as_object_mut().unwrap().insert("ListenNetwork".into(), json!("tcp"));
    }
    match network.as_str() {
        "tcp" | "tcp4" | "tcp6" => {}
        other => return Err(format!("UnsupportedListenNetwork {other}")),
    }
    let http_enable = bool_field(conf, "HTTPEnable");
    let tls_enable = bool_field(conf, "TLSEnable");
    let http_port = num_field(conf, "ListenPort", 0);
    let tls_port = num_field(conf, "TLSListenPort", 0);
    if http_enable && !(1..=65535).contains(&http_port) {
        return Err("InvalidListenPort".into());
    }
    if tls_enable && !(1..=65535).contains(&tls_port) {
        return Err("InvalidTLSListenPort".into());
    }
    if http_enable && tls_enable && http_port == tls_port {
        return Err("PortConflict".into());
    }

    if let Some(users_val) = conf.as_object().unwrap().get("Users").cloned() {
        if !users_val.is_null() {
            let mut arr = match users_val {
                Value::Array(a) => a,
                _ => return Err("InvalidUsers".into()),
            };
            let mut seen: HashSet<String> = HashSet::new();
            for uv in arr.iter_mut() {
                let u = uv.as_object_mut().ok_or_else(|| "InvalidUser".to_string())?;
                let mut uname = map_str(u, "Username").trim().to_string();
                if uname.is_empty() {
                    uname = map_str(u, "UserName").trim().to_string();
                }
                if uname.is_empty() {
                    return Err("UsernameRequired".into());
                }
                if !seen.insert(uname.clone()) {
                    return Err(format!("UsernameDuplicate {uname}"));
                }
                if !u.contains_key("Username") {
                    u.insert("Username".into(), json!(uname));
                }
                let ft = match u.get("FrontType") {
                    Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(0),
                    Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
                    _ => 0,
                };
                if !(0..=2).contains(&ft) {
                    return Err("InvalidFrontType".into());
                }
                if !u.contains_key("Modify") {
                    u.insert("Modify".into(), json!(true));
                }
                let needs_empty = match u.get("MountList") {
                    None => true,
                    Some(Value::Null) => true,
                    Some(v) if !v.is_array() => true,
                    _ => false,
                };
                if needs_empty {
                    u.insert("MountList".into(), json!([]));
                }
                let mounts = u.get_mut("MountList").and_then(|v| v.as_array_mut()).unwrap();
                for mv in mounts.iter_mut() {
                    let mm = mv.as_object_mut().ok_or_else(|| "InvalidMount".to_string())?;
                    if !mm.contains_key("Type") {
                        mm.insert("Type".into(), json!("local"));
                    }
                    let typ = map_str(mm, "Type");
                    let param = map_str(mm, "Param").trim().to_string();
                    if typ == "local" && param.is_empty() {
                        return Err("MountPathRequired".into());
                    }
                    if !mm.contains_key("Writable") {
                        mm.insert("Writable".into(), json!(true));
                    }
                }
            }
            conf.as_object_mut().unwrap().insert("Users".into(), Value::Array(arr));
        }
    }
    Ok(())
}

pub struct WebDavRuntime {
    config: Arc<ConfigManager>,
    logs: Mutex<VecDeque<Value>>,
    inner: Mutex<RuntimeInner>,
    reload_lock: AsyncMutex<()>,
}

struct RuntimeInner {
    status: bool,
    err_msg: String,
    handles: Vec<JoinHandle<()>>,
    shutdowns: Vec<oneshot::Sender<()>>,
    applied: Option<Value>,
}

impl WebDavRuntime {
    pub fn new(config: Arc<ConfigManager>) -> Arc<Self> {
        let rt = Arc::new(Self {
            config: config.clone(),
            logs: Mutex::new(VecDeque::new()),
            inner: Mutex::new(RuntimeInner {
                status: false,
                err_msg: String::new(),
                handles: Vec::new(),
                shutdowns: Vec::new(),
                applied: None,
            }),
            reload_lock: AsyncMutex::new(()),
        });
        let this = Arc::clone(&rt);
        let mut rx = config.changed_tx.subscribe();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(_) => this.reload_from_config().await,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        this.reload_from_config().await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        rt
    }

    pub async fn start(self: &Arc<Self>) {
        self.reload_from_config().await;
    }

    pub async fn reload_from_config(self: &Arc<Self>) {
        let _guard = self.reload_lock.lock().await;
        let cfg = self.config.snapshot();
        let conf = normalize_config(
            cfg.value
                .pointer("/webdav/configure")
                .cloned()
                .unwrap_or_else(|| json!({})),
        );
        {
            let inner = self.inner.lock();
            if inner.applied.as_ref() == Some(&conf) {
                return;
            }
        }
        self.apply_config(conf).await;
    }

    pub fn status(&self) -> (bool, String) {
        let inner = self.inner.lock();
        (inner.status, inner.err_msg.clone())
    }

    pub fn last_log(&self) -> Value {
        self.logs.lock().back().cloned().unwrap_or(Value::Null)
    }

    pub fn logs_page(&self, page: i64, page_size: i64) -> Value {
        let logs = self.logs.lock();
        let all: Vec<Value> = logs.iter().rev().cloned().collect();
        let total = all.len();
        let page = page.max(1);
        let page_size = page_size.max(1);
        let start = ((page - 1) as usize).saturating_mul(page_size as usize);
        let start = start.min(total);
        let end = (start + page_size as usize).min(total);
        let entries: Value = if end > start {
            Value::Array(all[start..end].to_vec())
        } else {
            Value::Null
        };
        json!({
            "logs": entries,
            "page": page,
            "pageSize": page_size,
            "ret": 0,
            "total": total
        })
    }

    fn log(&self, level: &str, content: impl Into<String>) {
        let mut logs = self.logs.lock();
        logs.push_back(json!({
            "LogContent": content.into(),
            "LogTime": chrono::Local::now().format("%Y/%m/%d %H:%M:%S").to_string(),
            "ShowTime": false,
            "Level": level
        }));
        while logs.len() > LOG_LIMIT {
            logs.pop_front();
        }
    }

    async fn apply_config(self: &Arc<Self>, conf: Value) {
        let (shutdowns, handles) = {
            let mut inner = self.inner.lock();
            (std::mem::take(&mut inner.shutdowns), std::mem::take(&mut inner.handles))
        };
        for tx in shutdowns {
            let _ = tx.send(());
        }
        for mut h in handles {
            if tokio::time::timeout(Duration::from_secs(1), &mut h).await.is_err() {
                h.abort();
                let _ = h.await;
            }
        }

        let mut status = false;
        let mut err_msg = String::new();
        let mut new_handles: Vec<JoinHandle<()>> = Vec::new();
        let mut new_shutdowns: Vec<oneshot::Sender<()>> = Vec::new();

        if bool_field(&conf, "Enable") {
            let http_enable = bool_field(&conf, "HTTPEnable");
            let tls_enable = bool_field(&conf, "TLSEnable");
            if !http_enable && !tls_enable {
                err_msg = "NoProtocolEnabled".into();
            } else {
                let mut network = str_field(&conf, "ListenNetwork");
                if network.is_empty() {
                    network = "tcp".into();
                }
                let ip = str_field(&conf, "ListenIP").trim().to_string();
                if http_enable {
                    let port = num_field(&conf, "ListenPort", 18800);
                    let addr_text = join_host_port(&ip, port);
                    match bind_listener(&network, &ip, port) {
                        Err(e) => {
                            let msg = format!("HTTP listen failed: {e}");
                            self.log("error", &msg);
                            err_msg = msg;
                        }
                        Ok(listener) => {
                            let (tx, h) = spawn_http(self.clone(), listener);
                            new_shutdowns.push(tx);
                            new_handles.push(h);
                            status = true;
                            self.log("info", format!("WebDAV HTTP listening on {addr_text}"));
                        }
                    }
                }
                if tls_enable {
                    let port = num_field(&conf, "TLSListenPort", 18800);
                    let addr_text = join_host_port(&ip, port);
                    match bind_listener(&network, &ip, port) {
                        Err(e) => {
                            let msg = format!("HTTPS listen failed: {e}");
                            if !err_msg.is_empty() {
                                err_msg.push_str("; ");
                            }
                            err_msg.push_str(&msg);
                            self.log("error", &msg);
                        }
                        Ok(listener) => match build_tls_acceptor() {
                            Err(e) => {
                                drop(listener);
                                let msg = format!("TLS cert failed: {e}");
                                if !err_msg.is_empty() {
                                    err_msg.push_str("; ");
                                }
                                err_msg.push_str(&msg);
                                self.log("error", &msg);
                            }
                            Ok(acceptor) => {
                                let (tx, h) = spawn_https(self.clone(), listener, acceptor);
                                new_shutdowns.push(tx);
                                new_handles.push(h);
                                status = true;
                                self.log("info", format!("WebDAV HTTPS listening on {addr_text}"));
                            }
                        },
                    }
                }
            }
        }

        let mut inner = self.inner.lock();
        inner.status = status;
        inner.err_msg = err_msg;
        inner.handles = new_handles;
        inner.shutdowns = new_shutdowns;
        inner.applied = Some(conf);
    }

    async fn handle_request(&self, req: http::Request<Incoming>) -> http::Response<Body> {
        let (parts, body) = req.into_parts();
        let method = parts.method.clone();
        let headers = parts.headers;
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let cfg = self.config.snapshot();
        let conf = normalize_config(
            cfg.value
                .pointer("/webdav/configure")
                .cloned()
                .unwrap_or_else(|| json!({})),
        );
        if !host_allowed(&conf, &host) {
            return plain(StatusCode::FORBIDDEN, "Forbidden host");
        }
        let user = match authenticate(&conf, &headers) {
            Some(u) => u,
            None => return unauthorized(),
        };
        let front_type = num_field(&user, "FrontType", 0);
        if front_type == 1 {
            return plain(StatusCode::FORBIDDEN, "Forbidden");
        }
        let modify = if user.get("Modify").is_some() {
            bool_field(&user, "Modify")
        } else {
            true
        };
        let prefix = normalize_prefix(&str_field(&user, "Prefix"));
        let mut mounts: Vec<Value> = Vec::new();
        if let Some(arr) = user.get("MountList").and_then(|v| v.as_array()) {
            for mv in arr {
                if let Some(obj) = mv.as_object() {
                    let mut typ = map_str(obj, "Type");
                    if typ.is_empty() {
                        typ = "local".into();
                    }
                    if typ == "local" {
                        mounts.push(Value::Object(obj.clone()));
                    } else if typ == "store" {
                        // Resolve a StorageManagement item as a live mount root.
                        // The config snapshot is read on every request, so item
                        // update/enable/disable applies immediately (hot reload).
                        let key = map_str(obj, "Param");
                        let storage_list = cfg
                            .value
                            .pointer("/storage/list")
                            .and_then(|v| v.as_array())
                            .cloned()
                            .unwrap_or_default();
                        let found = storage_list.iter().find(|it| {
                            it.get("Key").and_then(|v| v.as_str()) == Some(key.as_str())
                        });
                        let Some(item) = found else { continue };
                        if item.get("Type").and_then(|v| v.as_str()) != Some("local") {
                            continue;
                        }
                        if item.get("Enable").and_then(|v| v.as_bool()) == Some(false) {
                            continue;
                        }
                        let local = item
                            .pointer("/Params/LocalPath")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if local.trim().is_empty() {
                            continue;
                        }
                        let root = abs_path(local);
                        if !root.is_dir() {
                            continue;
                        }
                        let item_writable = item.get("Writable").and_then(|v| v.as_bool()).unwrap_or(true);
                        let mount_wr = mount_writable(mv) && item_writable;
                        let mut eff = obj.clone();
                        eff.insert("Param".into(), json!(root.to_string_lossy()));
                        eff.insert("Writable".into(), json!(mount_wr));
                        if !eff.contains_key("DisplayName") {
                            let remark = item.get("Remark").and_then(|v| v.as_str()).unwrap_or("");
                            if !remark.is_empty() {
                                eff.insert("DisplayName".into(), json!(remark));
                            }
                        }
                        mounts.push(Value::Object(eff));
                    }
                }
            }
        }
        let multi = mounts.len() > 1;
        let uctx = UserCtx {
            user,
            prefix,
            front_type,
            modify,
            mounts,
            multi,
        };

        let raw_path_in = parts.uri.path().to_string();
        let mut raw_path = if raw_path_in.is_empty() {
            "/".to_string()
        } else {
            raw_path_in
        };
        if !uctx.prefix.is_empty() {
            if raw_path != uctx.prefix && !raw_path.starts_with(&format!("{}/", uctx.prefix)) {
                return http_not_found();
            }
            raw_path = raw_path.strip_prefix(&uctx.prefix).unwrap_or("").to_string();
            if raw_path.is_empty() {
                raw_path = "/".into();
            }
        }
        let decoded = percent_decode_str(&raw_path).decode_utf8_lossy().to_string();
        let rel = clean_url_path(&format!("/{}", decoded));
        if rel.contains('\0') {
            return plain(StatusCode::BAD_REQUEST, "Bad path");
        }
        let resolved = match resolve_mount(&uctx, &rel) {
            Some(r) => r,
            None => return plain(StatusCode::NOT_FOUND, "Not found"),
        };
        match resolved {
            Resolved::Virtual { mount_rel } => {
                self.serve_virtual(&uctx, &rel, &mount_rel, &method, &headers, body)
                    .await
            }
            Resolved::Mount { mount, mount_rel } => {
                let target = match safe_join(&mount.root, &mount_rel) {
                    Some(t) => t,
                    None => return plain(StatusCode::FORBIDDEN, "Bad path"),
                };
                let ro = !mount.writable || !uctx.modify;
                self.dispatch(&uctx, &mount, &mount_rel, &rel, &target, ro, &method, &headers, body)
                    .await
            }
        }
    }

    async fn dispatch(
        &self,
        uctx: &UserCtx,
        mount: &MountCtx,
        mount_rel: &str,
        rel: &str,
        target: &Path,
        ro: bool,
        method: &Method,
        headers: &HeaderMap,
        body: Incoming,
    ) -> http::Response<Body> {
        match method.as_str() {
            "OPTIONS" => {
                let mut resp = StatusCode::OK.into_response_empty();
                resp.headers_mut().insert("dav", HeaderValue::from_static("1,2"));
                resp.headers_mut()
                    .insert("ms-author-via", HeaderValue::from_static("DAV"));
                resp.headers_mut().insert(
                    header::ALLOW,
                    HeaderValue::from_static(
                        "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH, LOCK, UNLOCK",
                    ),
                );
                resp
            }
            "GET" | "HEAD" => {
                self.handle_get(uctx, rel, target, headers, method == &Method::HEAD)
            }
            "PROPFIND" => {
                self.handle_propfind(uctx, mount, mount_rel, target, headers)
            }
            "PUT" => {
                if ro {
                    return plain(StatusCode::FORBIDDEN, "Read only");
                }
                let bytes = match body.collect().await {
                    Ok(c) => c.to_bytes(),
                    Err(_) => return plain(StatusCode::INTERNAL_SERVER_ERROR, "Write failed"),
                };
                self.handle_put(uctx, rel, target, bytes)
            }
            "DELETE" => {
                if ro {
                    return plain(StatusCode::FORBIDDEN, "Read only");
                }
                self.handle_delete(target)
            }
            "MKCOL" => {
                if ro {
                    return plain(StatusCode::FORBIDDEN, "Read only");
                }
                self.handle_mkcol(target)
            }
            "MOVE" | "COPY" => {
                let is_move = method.as_str() == "MOVE";
                if ro && is_move {
                    return plain(StatusCode::FORBIDDEN, "Read only");
                }
                self.handle_move_copy(uctx, mount, rel, target, headers, is_move, ro)
            }
            "PROPPATCH" => {
                if ro {
                    return plain(StatusCode::FORBIDDEN, "Read only");
                }
                let href = webdav_href(uctx, rel, false);
                let body = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>{}</D:href><D:propstat><D:prop/><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>",
                    xml_escape(&href)
                );
                xml_response(StatusCode::MULTI_STATUS, &body)
            }
            "LOCK" => {
                let mut resp = xml_response(
                    StatusCode::OK,
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>infinity</D:depth><D:timeout>Second-3600</D:timeout><D:locktoken><D:href>opaquelocktoken:lucky-rs-lock-1</D:href></D:locktoken></D:activelock></D:lockdiscovery></D:prop>",
                );
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/xml; charset=utf-8"),
                );
                resp.headers_mut().insert(
                    "lock-token",
                    HeaderValue::from_static("<opaquelocktoken:lucky-rs-lock-1>"),
                );
                resp
            }
            "UNLOCK" => StatusCode::NO_CONTENT.into_response_empty(),
            _ => plain(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed"),
        }
    }

    async fn serve_virtual(
        &self,
        uctx: &UserCtx,
        rel: &str,
        mount_rel: &str,
        method: &Method,
        _headers: &HeaderMap,
        _body: Incoming,
    ) -> http::Response<Body> {
        match method.as_str() {
            "OPTIONS" => {
                let mut resp = StatusCode::OK.into_response_empty();
                resp.headers_mut().insert("dav", HeaderValue::from_static("1,2"));
                resp.headers_mut()
                    .insert(header::ALLOW, HeaderValue::from_static("OPTIONS, GET, HEAD, PROPFIND"));
                resp
            }
            "GET" | "HEAD" => {
                if uctx.front_type == 2 {
                    return plain(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
                }
                if uctx.multi && mount_rel != "/" {
                    if let Some(mm) = uctx.mounts.iter().find(|m| mount_name(m) == mount_rel.trim_matches('/')) {
                        let root = abs_path(&str_field(mm, "Param"));
                        let writable = mount_writable(mm);
                        let ro = !writable || !uctx.modify;
                        let target = match safe_join(&root.to_string_lossy(), "") {
                            Some(t) => t,
                            None => return plain(StatusCode::FORBIDDEN, "Bad path"),
                        };
                        let name = mount_rel.trim_matches('/').to_string();
                        let mctx = MountCtx {
                            root: root.to_string_lossy().to_string(),
                            name: name.clone(),
                            writable,
                            is_virtual: false,
                        };
                        return self.handle_get(
                            uctx,
                            &format!("/{name}"),
                            &target,
                            _headers,
                            method == &Method::HEAD,
                        );
                    }
                    return http_not_found();
                }
                let entries = virtual_entries(uctx);
                html_index("/", &entries, method == &Method::HEAD)
            }
            "PROPFIND" => {
                let mut b = String::new();
                b.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?><D:multistatus xmlns:D=\"DAV:\">");
                let now = httpdate::fmt_http_date(SystemTime::now());
                let href = webdav_href(uctx, "/", true);
                b.push_str(&format!(
                    "<D:response><D:href>{}</D:href><D:propstat><D:prop><D:displayname></D:displayname><D:supportedlock><D:lockentry xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock><D:resourcetype><D:collection xmlns:D=\"DAV:\"/></D:resourcetype><D:getlastmodified>{}</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                    xml_escape(&href), now
                ));
                let depth = header_str(_headers, "depth").trim().to_ascii_lowercase();
                if depth.is_empty() || depth == "infinity" || depth == "1" {
                    for e in virtual_entries(uctx) {
                        let href = webdav_href(uctx, &format!("/{}", e), true);
                        b.push_str(&format!(
                            "<D:response><D:href>{}</D:href><D:propstat><D:prop><D:displayname>{}</D:displayname><D:supportedlock><D:lockentry xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock><D:resourcetype><D:collection xmlns:D=\"DAV:\"/></D:resourcetype><D:getlastmodified>{}</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                            xml_escape(&href), xml_escape(&e), now
                        ));
                    }
                }
                b.push_str("</D:multistatus>");
                let _ = rel;
                xml_response(StatusCode::MULTI_STATUS, &b)
            }
            _ => plain(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed"),
        }
    }

    fn handle_get(
        &self,
        uctx: &UserCtx,
        rel: &str,
        target: &Path,
        headers: &HeaderMap,
        is_head: bool,
    ) -> http::Response<Body> {
        let meta = match fs::metadata(target) {
            Ok(m) => m,
            Err(_) => return http_not_found(),
        };
        if meta.is_dir() {
            if uctx.front_type == 2 {
                return plain(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
            }
            let mut entries: Vec<fs::DirEntry> = fs::read_dir(target)
                .map(|rd| rd.filter_map(|e| e.ok()).collect())
                .unwrap_or_default();
            entries.sort_by_key(|e| e.file_name());
            let mut href = rel.to_string();
            if !href.ends_with('/') {
                href.push('/');
            }
            let mut b = String::new();
            b.push_str("<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>");
            b.push_str(&xml_escape(&format!("文件服务 ({href})")));
            b.push_str("</title></head><body><h1>");
            b.push_str(&xml_escape(&format!("文件服务 ({href})")));
            b.push_str("</h1><ul>");
            if rel != "/" && !rel.is_empty() {
                b.push_str("<li><a href=\"../\">../</a></li>");
            }
            for e in entries {
                let name = e.file_name().to_string_lossy().to_string();
                let info = e.metadata().ok();
                let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
                let disp = if is_dir {
                    format!("{name}/")
                } else if let Some(info) = &info {
                    format!("{name} ({} bytes)", info.len())
                } else {
                    name.clone()
                };
                let link = path_escape_segment(&name);
                let link = if is_dir { format!("{link}/") } else { link };
                b.push_str(&format!(
                    "<li><a href=\"{}\">{}</a></li>",
                    xml_escape(&link),
                    xml_escape(&disp)
                ));
            }
            b.push_str("</ul></body></html>");
            let mut resp = if is_head {
                empty_with_length(StatusCode::OK, b.len())
            } else {
                http::Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::from(b))
                    .unwrap()
            };
            resp.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
            return resp;
        }

        let size = meta.len();
        let modified = meta.modified().unwrap_or(UNIX_EPOCH);
        let etag = webdav_etag(&meta);
        let ct = content_type(&target.to_string_lossy());
        let base = |status: StatusCode| {
            http::Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, ct.clone())
                .header(header::LAST_MODIFIED, httpdate::fmt_http_date(modified))
                .header(header::ETAG, etag.clone())
                .header(header::ACCEPT_RANGES, "bytes")
                .header("content-security-policy", "sandbox")
        };

        let range = header_str(headers, "range");
        if range.starts_with("bytes=") && !range.contains(',') {
            let spec = &range[6..];
            if let Some((a, b)) = spec.split_once('-') {
                let mut start: i64 = if a.is_empty() {
                    0
                } else {
                    a.parse::<i64>().unwrap_or(0)
                };
                let mut end: i64 = if b.is_empty() {
                    size as i64 - 1
                } else {
                    b.parse::<i64>().unwrap_or(size as i64 - 1)
                };
                if start < 0 {
                    start = 0;
                }
                if end as i128 >= size as i128 {
                    end = size as i64 - 1;
                }
                if start <= end && start < size as i64 {
                    let len = (end - start + 1) as usize;
                    let body = if is_head {
                        Body::empty()
                    } else {
                        let mut f = match fs::File::open(target) {
                            Ok(f) => f,
                            Err(_) => return http_not_found(),
                        };
                        use std::io::{Read, Seek, SeekFrom};
                        let mut buf = vec![0u8; len];
                        if f.seek(SeekFrom::Start(start as u64)).is_err()
                            || f.read_exact(&mut buf).is_err()
                        {
                            return plain(StatusCode::INTERNAL_SERVER_ERROR, "Read failed");
                        }
                        Body::from(buf)
                    };
                    return base(StatusCode::PARTIAL_CONTENT)
                        .header(
                            header::CONTENT_RANGE,
                            format!("bytes {start}-{end}/{size}"),
                        )
                        .header(header::CONTENT_LENGTH, len.to_string())
                        .body(body)
                        .unwrap();
                }
                return base(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(header::CONTENT_RANGE, format!("bytes */{size}"))
                    .body(Body::empty())
                    .unwrap();
            }
        }

        let body = if is_head {
            Body::empty()
        } else {
            match fs::read(target) {
                Ok(v) => Body::from(v),
                Err(_) => return http_not_found(),
            }
        };
        base(StatusCode::OK)
            .header(header::CONTENT_LENGTH, size.to_string())
            .body(body)
            .unwrap()
    }

    fn handle_put(
        &self,
        uctx: &UserCtx,
        rel: &str,
        target: &Path,
        bytes: Bytes,
    ) -> http::Response<Body> {
        if let Ok(m) = fs::metadata(target) {
            if m.is_dir() {
                return plain(StatusCode::CONFLICT, "Conflict");
            }
        }
        let parent = target.parent();
        match parent.and_then(|p| fs::metadata(p).ok()) {
            Some(m) if m.is_dir() => {}
            _ => return plain(StatusCode::CONFLICT, "Conflict"),
        }
        let existed = target.exists();
        let mut f = match fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(target)
        {
            Ok(f) => f,
            Err(_) => return plain(StatusCode::FORBIDDEN, "Forbidden"),
        };
        use std::io::Write;
        if f.write_all(&bytes).is_err() {
            return plain(StatusCode::INTERNAL_SERVER_ERROR, "Write failed");
        }
        let username = str_field(&uctx.user, "Username");
        self.log("info", format!("{username} PUT {rel}"));
        if existed {
            StatusCode::NO_CONTENT.into_response_empty()
        } else {
            text_created()
        }
    }

    fn handle_delete(&self, target: &Path) -> http::Response<Body> {
        if fs::metadata(target).is_err() {
            return http_not_found();
        }
        if fs::remove_dir_all(target).is_err() && fs::remove_file(target).is_err() {
            return plain(StatusCode::INTERNAL_SERVER_ERROR, "Delete failed");
        }
        StatusCode::NO_CONTENT.into_response_empty()
    }

    fn handle_mkcol(&self, target: &Path) -> http::Response<Body> {
        if fs::metadata(target).is_ok() {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
        }
        match target.parent().and_then(|p| fs::metadata(p).ok()) {
            Some(m) if m.is_dir() => {}
            _ => return plain(StatusCode::CONFLICT, "Conflict"),
        }
        let res = fs::DirBuilder::new().mode(0o755).create(target);
        if res.is_err() {
            return plain(StatusCode::FORBIDDEN, "Forbidden");
        }
        text_created()
    }

    fn handle_move_copy(
        &self,
        uctx: &UserCtx,
        mount: &MountCtx,
        rel: &str,
        target: &Path,
        headers: &HeaderMap,
        is_move: bool,
        ro: bool,
    ) -> http::Response<Body> {
        let dest = header_str(headers, "destination");
        if dest.is_empty() {
            return plain(StatusCode::BAD_REQUEST, "Bad Request");
        }
        let mut dp = match destination_path(&dest) {
            Some(p) => p,
            None => return plain(StatusCode::BAD_REQUEST, "Bad Request"),
        };
        if !uctx.prefix.is_empty() {
            if dp != uctx.prefix && !dp.starts_with(&format!("{}/", uctx.prefix)) {
                return plain(StatusCode::FORBIDDEN, "Forbidden");
            }
            dp = dp.strip_prefix(&uctx.prefix).unwrap_or("").to_string();
        }
        if uctx.multi && mount.name != "/" {
            let mname = format!("/{}", mount.name);
            if dp != mname && !dp.starts_with(&format!("{}/", mname)) {
                return plain(StatusCode::FORBIDDEN, "Forbidden");
            }
            dp = dp.strip_prefix(&mname).unwrap_or("").to_string();
        }
        let dest_clean = clean_url_path(&format!("/{dp}"));
        let dest_rel = dest_clean.trim_start_matches('/').to_string();
        let dest_target = match safe_join(&mount.root, &dest_rel) {
            Some(t) => t,
            None => return plain(StatusCode::FORBIDDEN, "Forbidden"),
        };
        if dest_target == Path::new(&mount.root) {
            return plain(StatusCode::FORBIDDEN, "Forbidden");
        }
        if fs::metadata(target).is_err() {
            return http_not_found();
        }
        if fs::metadata(&dest_target).is_ok() {
            if header_str(headers, "overwrite").trim().eq_ignore_ascii_case("F") {
                return plain(StatusCode::PRECONDITION_FAILED, "Precondition Failed");
            }
            let _ = fs::remove_dir_all(&dest_target).or_else(|_| fs::remove_file(&dest_target));
        }
        match dest_target.parent().and_then(|p| fs::metadata(p).ok()) {
            Some(m) if m.is_dir() => {}
            _ => return plain(StatusCode::CONFLICT, "Conflict"),
        }
        if is_move {
            if ro {
                return plain(StatusCode::FORBIDDEN, "Read only");
            }
            if fs::rename(target, &dest_target).is_err() {
                return plain(StatusCode::INTERNAL_SERVER_ERROR, "Move failed");
            }
            return StatusCode::CREATED.into_response_empty();
        }
        if copy_path(target, &dest_target).is_err() {
            return plain(StatusCode::INTERNAL_SERVER_ERROR, "Copy failed");
        }
        let _ = rel;
        text_created()
    }

    fn handle_propfind(
        &self,
        uctx: &UserCtx,
        mount: &MountCtx,
        mount_rel: &str,
        target: &Path,
        headers: &HeaderMap,
    ) -> http::Response<Body> {
        let meta = match fs::metadata(target) {
            Ok(m) => m,
            Err(_) => return http_not_found(),
        };
        let depth = header_str(headers, "depth").trim().to_ascii_lowercase();
        let mut b = String::new();
        b.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?><D:multistatus xmlns:D=\"DAV:\">");

        let mut cur_href = webdav_href(uctx, &format!("/{}", mount_rel.trim_start_matches('/')), meta.is_dir());
        if mount_rel.is_empty() || mount_rel == "/" || mount_rel == "." {
            cur_href = webdav_href(uctx, "/", true);
            if uctx.multi && mount.name != "/" {
                cur_href = webdav_href(uctx, &format!("/{}", mount.name), true);
            }
        } else if uctx.multi && mount.name != "/" {
            cur_href = webdav_href(
                uctx,
                &format!("/{}/{}", mount.name, mount_rel.trim_start_matches('/')),
                meta.is_dir(),
            );
        }
        let file_name = target
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| meta_name_fallback(target));
        {
            let mut write_resp = |href: &str, name: &str, info: &fs::Metadata| {
                let is_dir = info.is_dir();
                let mtime = info
                    .modified()
                    .map(httpdate::fmt_http_date)
                    .unwrap_or_else(|_| httpdate::fmt_http_date(SystemTime::now()));
                b.push_str(&format!(
                    "<D:response><D:href>{}</D:href><D:propstat><D:prop><D:displayname>{}</D:displayname><D:supportedlock><D:lockentry xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>",
                    xml_escape(href),
                    xml_escape(name)
                ));
                if is_dir {
                    b.push_str(&format!(
                        "<D:resourcetype><D:collection xmlns:D=\"DAV:\"/></D:resourcetype><D:getlastmodified>{}</D:getlastmodified>",
                        xml_escape(&mtime)
                    ));
                } else {
                    let etag = webdav_etag(info);
                    b.push_str(&format!(
                        "<D:resourcetype/><D:getcontentlength>{}</D:getcontentlength><D:getcontenttype>{}</D:getcontenttype><D:getlastmodified>{}</D:getlastmodified><D:getetag>{}</D:getetag>",
                        info.len(),
                        xml_escape(&content_type(name)),
                        xml_escape(&mtime),
                        xml_escape(&etag)
                    ));
                }
                b.push_str(&format!(
                    "<D:getlastmodified>{}</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                    xml_escape(&mtime)
                ));
            };
            write_resp(&cur_href, &file_name, &meta);

            let include_children = meta.is_dir()
                && (depth.is_empty()
                    || depth == "1"
                    || depth == "infinity"
                    || depth == "1, noroot");
            if include_children {
                let mut entries: Vec<fs::DirEntry> = fs::read_dir(target)
                    .map(|rd| rd.filter_map(|e| e.ok()).collect())
                    .unwrap_or_default();
                entries.sort_by_key(|e| e.file_name());
                for e in entries {
                    let info = match e.metadata() {
                        Ok(i) => i,
                        Err(_) => continue,
                    };
                    let name = e.file_name().to_string_lossy().to_string();
                    let mut child_rel = name.clone();
                    if !mount_rel.is_empty() && mount_rel != "/" && mount_rel != "." {
                        child_rel = format!("{}/{}", mount_rel.trim_start_matches('/'), name);
                    }
                    let href = if uctx.multi && mount.name != "/" {
                        webdav_href(
                            uctx,
                            &format!("/{}/{}", mount.name, child_rel),
                            info.is_dir(),
                        )
                    } else {
                        webdav_href(uctx, &format!("/{child_rel}"), info.is_dir())
                    };
                    write_resp(&href, &name, &info);
                }
            }
        }
        b.push_str("</D:multistatus>");
        xml_response(StatusCode::MULTI_STATUS, &b)
    }
}

struct UserCtx {
    user: Value,
    prefix: String,
    front_type: i64,
    modify: bool,
    mounts: Vec<Value>,
    multi: bool,
}

struct MountCtx {
    root: String,
    name: String,
    writable: bool,
    #[allow(dead_code)]
    is_virtual: bool,
}

enum Resolved {
    Virtual { mount_rel: String },
    Mount { mount: MountCtx, mount_rel: String },
}

trait EmptyResponseExt {
    fn into_response_empty(self) -> http::Response<Body>;
}

impl EmptyResponseExt for StatusCode {
    fn into_response_empty(self) -> http::Response<Body> {
        http::Response::builder()
            .status(self)
            .body(Body::empty())
            .unwrap()
    }
}

fn plain(status: StatusCode, msg: &str) -> http::Response<Body> {
    let body = if msg.ends_with('\n') || msg.is_empty() {
        msg.to_string()
    } else {
        format!("{msg}\n")
    };
    http::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .body(Body::from(body))
        .unwrap()
}

fn http_not_found() -> http::Response<Body> {
    plain(StatusCode::NOT_FOUND, "404 page not found")
}

fn text_created() -> http::Response<Body> {
    http::Response::builder()
        .status(StatusCode::CREATED)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from("Created"))
        .unwrap()
}

fn xml_response(status: StatusCode, body: &str) -> http::Response<Body> {
    http::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/xml; charset=utf-8")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn empty_with_length(status: StatusCode, len: usize) -> http::Response<Body> {
    http::Response::builder()
        .status(status)
        .header(header::CONTENT_LENGTH, len.to_string())
        .body(Body::empty())
        .unwrap()
}

fn unauthorized() -> http::Response<Body> {
    http::Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(header::WWW_AUTHENTICATE, "Basic realm=\"Restricted\"")
        .body(Body::empty())
        .unwrap()
}

fn header_str(headers: &HeaderMap, key: &str) -> String {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn authenticate(conf: &Value, headers: &HeaderMap) -> Option<Value> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    if !auth.starts_with("Basic ") {
        return None;
    }
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(auth[6..].as_bytes())
        .ok()?;
    let decoded = String::from_utf8_lossy(&raw);
    let (user, pass) = decoded.split_once(':')?;
    let users = conf.get("Users")?.as_array()?;
    for u in users {
        let obj = match u.as_object() {
            Some(o) => o,
            None => continue,
        };
        let mut uname = map_str(obj, "Username").trim().to_string();
        if uname.is_empty() {
            uname = map_str(obj, "UserName").trim().to_string();
        }
        if uname == user && map_str(obj, "Password") == pass {
            return Some(Value::Object(obj.clone()));
        }
    }
    None
}

fn host_allowed(conf: &Value, host_header: &str) -> bool {
    let trust = str_field(conf, "TrustHostList");
    if trust.trim().is_empty() {
        return true;
    }
    let host = host_without_port(host_header);
    for line in trust.split('\n') {
        let line = line.trim().trim_end_matches(',').trim();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case(&host) || line.eq_ignore_ascii_case(host_header) {
            return true;
        }
    }
    false
}

fn host_without_port(host: &str) -> String {
    if host.starts_with('[') {
        if let Some(end) = host.find(']') {
            return host[..=end].to_string();
        }
    }
    if let Some((h, _)) = host.rsplit_once(':') {
        if !h.contains(':') {
            return h.to_string();
        }
    }
    host.to_string()
}

fn normalize_prefix(p: &str) -> String {
    let p = p.trim();
    if p.is_empty() || p == "/" {
        return String::new();
    }
    let mut out = if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/{p}")
    };
    while out.ends_with('/') {
        out.pop();
    }
    out
}

fn clean_url_path(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    format!("/{}", parts.join("/"))
}

fn mount_name(mm: &Value) -> String {
    let raw = str_field(mm, "DisplayName");
    let n = raw.trim().trim_matches('/').to_string();
    if !n.is_empty() {
        return n;
    }
    let p = str_field(mm, "Param");
    let p = p.trim_end_matches('/').replace('\\', "/");
    let base = path_base(&p);
    if base == "." || base == "/" || base.is_empty() {
        "mount".into()
    } else {
        base
    }
}

fn path_base(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".into();
    }
    match trimmed.rsplit_once('/') {
        Some((_, name)) => name.to_string(),
        None => trimmed.to_string(),
    }
}

fn mount_writable(mm: &Value) -> bool {
    match mm.get("Writable") {
        Some(Value::Bool(b)) => *b,
        _ => true,
    }
}

fn abs_path(param: &str) -> PathBuf {
    let p = PathBuf::from(param.trim());
    let joined = if p.is_absolute() {
        p
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")).join(p)
    };
    lexical_clean(&joined)
}

fn lexical_clean(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

fn resolve_mount(uctx: &UserCtx, rel: &str) -> Option<Resolved> {
    if uctx.mounts.is_empty() {
        if rel == "/" {
            return Some(Resolved::Virtual { mount_rel: "/".into() });
        }
        return None;
    }
    if uctx.mounts.len() == 1 {
        let mm = &uctx.mounts[0];
        let root = abs_path(&str_field(mm, "Param"));
        return Some(Resolved::Mount {
            mount: MountCtx {
                root: root.to_string_lossy().to_string(),
                name: mount_name(mm),
                writable: mount_writable(mm),
                is_virtual: false,
            },
            mount_rel: rel.strip_prefix('/').unwrap_or("").to_string(),
        });
    }
    let trimmed = rel.strip_prefix('/').unwrap_or("");
    if trimmed.is_empty() {
        return Some(Resolved::Virtual { mount_rel: "/".into() });
    }
    let (seg, rest) = match trimmed.split_once('/') {
        Some((a, b)) => (a, b),
        None => (trimmed, ""),
    };
    for mm in &uctx.mounts {
        if mount_name(mm) == seg {
            let root = abs_path(&str_field(mm, "Param"));
            return Some(Resolved::Mount {
                mount: MountCtx {
                    root: root.to_string_lossy().to_string(),
                    name: seg.to_string(),
                    writable: mount_writable(mm),
                    is_virtual: false,
                },
                mount_rel: rest.to_string(),
            });
        }
    }
    None
}

fn safe_join(root: &str, rel: &str) -> Option<PathBuf> {
    let root_path = lexical_clean(Path::new(root));
    let rel = rel.trim_start_matches('/');
    if rel.is_empty() || rel == "." {
        return Some(root_path);
    }
    let joined = lexical_clean(&root_path.join(rel));
    if joined == root_path || joined.starts_with(&root_path) {
        Some(joined)
    } else {
        None
    }
}

fn webdav_href(uctx: &UserCtx, rel: &str, is_dir: bool) -> String {
    let base = &uctx.prefix;
    let mut p = rel.to_string();
    if p.is_empty() {
        p = "/".into();
    }
    if !p.starts_with('/') {
        p = format!("/{p}");
    }
    let segs: Vec<String> = p
        .trim_start_matches('/')
        .split('/')
        .map(|s| path_escape_segment(s))
        .collect();
    let mut out = format!("{base}/{}", segs.join("/"));
    out = clean_url_path(&out);
    if !out.starts_with('/') {
        out = format!("/{out}");
    }
    if is_dir && !out.ends_with('/') {
        out.push('/');
    }
    out
}

const PATH_SEGMENT_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}');

fn path_escape_segment(s: &str) -> String {
    utf8_percent_encode(s, PATH_SEGMENT_SET).to_string()
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn meta_name_fallback(target: &Path) -> String {
    target.to_string_lossy().to_string()
}

fn webdav_etag(meta: &fs::Metadata) -> String {
    let modified = meta.modified().unwrap_or(UNIX_EPOCH);
    let nanos: i64 = match modified.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos().min(i64::MAX as u128) as i64,
        Err(e) => -(e.duration().as_nanos().min(i64::MAX as u128) as i64),
    };
    format!("\"{:x}-{:x}\"", nanos, meta.len())
}

fn content_type(name: &str) -> String {
    let ct = mime_guess::from_path(name)
        .first_raw()
        .map(|s| s.to_string())
        .unwrap_or_else(|| "application/octet-stream".into());
    if ct.starts_with("text/") && !ct.to_ascii_lowercase().contains("charset") {
        format!("{ct}; charset=utf-8")
    } else {
        ct
    }
}

fn virtual_entries(uctx: &UserCtx) -> Vec<String> {
    uctx.mounts.iter().map(mount_name).collect()
}

fn html_index(href: &str, entries: &[String], is_head: bool) -> http::Response<Body> {
    let title = format!("文件服务 ({href})");
    let mut b = String::new();
    b.push_str("<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>");
    b.push_str(&xml_escape(&title));
    b.push_str("</title></head><body><h1>");
    b.push_str(&xml_escape(&title));
    b.push_str("</h1><ul>");
    for e in entries {
        let link = format!("{}/", clean_url_path(&format!("{href}/{e}")));
        b.push_str(&format!(
            "<li><a href=\"{}\">{}</a></li>",
            xml_escape(&link),
            xml_escape(e)
        ));
    }
    b.push_str("</ul></body></html>");
    let mut resp = if is_head {
        empty_with_length(StatusCode::OK, b.len())
    } else {
        http::Response::builder()
            .status(StatusCode::OK)
            .body(Body::from(b))
            .unwrap()
    };
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    resp
}

fn destination_path(raw: &str) -> Option<String> {
    let raw_path = if let Some(scheme_pos) = raw.find("://") {
        let _ = scheme_pos;
        let u = url::Url::parse(raw).ok()?;
        u.path().to_string()
    } else {
        let s = raw.split(['?', '#']).next().unwrap_or(raw);
        s.to_string()
    };
    let once = percent_decode_str(&raw_path).decode_utf8_lossy().to_string();
    let twice = percent_decode_str(&once).decode_utf8_lossy().to_string();
    Some(twice)
}

fn copy_path(src: &Path, dst: &Path) -> io::Result<()> {
    let meta = fs::metadata(src)?;
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(meta.permissions().mode() & 0o777));
        let mut entries: Vec<fs::DirEntry> = fs::read_dir(src)?.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            copy_path(&e.path(), &dst.join(e.file_name()))?;
        }
        return Ok(());
    }
    fs::copy(src, dst)?;
    Ok(())
}

fn join_host_port(ip: &str, port: i64) -> String {
    if ip.is_empty() {
        format!(":{port}")
    } else if ip.contains(':') && !ip.starts_with('[') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

fn bind_listener(network: &str, ip: &str, port: i64) -> io::Result<TcpListener> {
    let port_u16 = u16::try_from(port)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
    let ip_trim = ip.trim();
    let want_v6 = network == "tcp6" || (network != "tcp4" && ip_trim.contains(':'));
    let addr: SocketAddr = if ip_trim.is_empty() {
        if want_v6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port_u16)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port_u16)
        }
    } else if let Ok(ipaddr) = ip_trim.parse::<IpAddr>() {
        if network == "tcp4" && ipaddr.is_ipv6() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "address family not supported"));
        }
        if network == "tcp6" && ipaddr.is_ipv4() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "address family not supported"));
        }
        SocketAddr::new(ipaddr, port_u16)
    } else {
        use std::net::ToSocketAddrs;
        let host = if ip_trim.contains(':') && !ip_trim.starts_with('[') {
            format!("[{ip_trim}]:{port_u16}")
        } else {
            format!("{ip_trim}:{port_u16}")
        };
        host.to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid address"))?
    };
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() && network != "tcp6" {
        let _ = sock.set_only_v6(false);
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    TcpListener::from_std(sock.into())
}

fn build_tls_acceptor() -> anyhow::Result<TlsAcceptor> {
    let cert = rcgen::generate_simple_self_signed(vec![
        "localhost".into(),
        "lucky".into(),
        "127.0.0.1".into(),
        "::1".into(),
    ])?;
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())?
        .ok_or_else(|| anyhow::anyhow!("invalid TLS private key"))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

fn spawn_http(
    rt: Arc<WebDavRuntime>,
    listener: TcpListener,
) -> (oneshot::Sender<()>, JoinHandle<()>) {
    let (tx, mut rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let mut conns: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut rx => break,
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
                res = listener.accept() => match res {
                    Ok((stream, _)) => {
                        let rt = rt.clone();
                        conns.spawn(async move {
                            let _ = stream.set_nodelay(true);
                            let io = hyper_util::rt::TokioIo::new(stream);
                            let svc = hyper::service::service_fn(move |req: http::Request<Incoming>| {
                                let rt = rt.clone();
                                async move { Ok::<_, std::convert::Infallible>(rt.handle_request(req).await) }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .keep_alive(true)
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        }
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    });
    (tx, handle)
}

fn spawn_https(
    rt: Arc<WebDavRuntime>,
    listener: TcpListener,
    acceptor: TlsAcceptor,
) -> (oneshot::Sender<()>, JoinHandle<()>) {
    let (tx, mut rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let mut conns: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut rx => break,
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
                res = listener.accept() => match res {
                    Ok((stream, _)) => {
                        let rt = rt.clone();
                        let acceptor = acceptor.clone();
                        conns.spawn(async move {
                            let _ = stream.set_nodelay(true);
                            match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
                                Ok(Ok(tls_stream)) => {
                                    let io = hyper_util::rt::TokioIo::new(tls_stream);
                                    let svc = hyper::service::service_fn(move |req: http::Request<Incoming>| {
                                        let rt = rt.clone();
                                        async move { Ok::<_, std::convert::Infallible>(rt.handle_request(req).await) }
                                    });
                                    let _ = hyper::server::conn::http1::Builder::new()
                                        .keep_alive(true)
                                        .serve_connection(io, svc)
                                        .await;
                                }
                                _ => {}
                            }
                        });
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        }
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    });
    (tx, handle)
}
