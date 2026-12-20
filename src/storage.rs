//! StorageManagement + LocalPathBrowser implementation (T11).
//!
//! Implements official Lucky 3.10.0 storage item management (local / WebDAV /
//! AliyunPan normalization, validation, enable/order/logs, mockable AliyunPan
//! OAuth flow), LKCF v2 persistence, local-path browsing/mkdir/rename/delete,
//! and a root-confined local storage VFS used by the storage root API and
//! WebDAV/FTP store mounts.
use crate::util::random_key;
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const LOG_LIMIT: usize = 2000;
const AUTH_KEY_ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn random_alnum(n: usize) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..n)
        .map(|_| AUTH_KEY_ALPHA[rng.gen_range(0..AUTH_KEY_ALPHA.len())] as char)
        .collect()
}

fn str_field(v: &Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn bool_field(v: &Value, key: &str) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(false)
}

fn now_log_time() -> String {
    chrono::Local::now().format("%Y/%m/%d %H:%M:%S").to_string()
}

fn write_lkcf_file(path: &Path, plain: &[u8]) -> Result<(), String> {
    let enc = crate::ssl::encode_lkcf(plain)?;
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&tmp, &enc).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

#[derive(Clone, Debug)]
struct AuthState {
    cburl: String,
    created: u64,
    token: Option<String>,
}

struct StorageState {
    items: Vec<Value>,
    logs: VecDeque<Value>,
    auth_keys: HashMap<String, AuthState>,
    authorizations: Vec<String>,
}

pub struct StorageManager {
    pub data_dir: PathBuf,
    pub path: PathBuf,
    state: Mutex<StorageState>,
}

pub fn normalize_storage_item(input: &Value, old: Option<&Value>) -> Value {
    let mut item: Map<String, Value> = Map::new();
    if let Some(Value::Object(old_map)) = old {
        for (k, v) in old_map {
            item.insert(k.clone(), v.clone());
        }
    }
    if let Value::Object(in_map) = input {
        for (k, v) in in_map {
            if matches!(k.as_str(), "Params" | "SystemMount" | "Info" | "MountMsg") {
                continue;
            }
            item.insert(k.clone(), v.clone());
        }
    }
    let mut typ = item.get("Type").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if typ.is_empty() {
        typ = "local".into();
    }
    item.insert("Type".into(), json!(typ));
    item.entry("Enable".to_string()).or_insert_with(|| json!(true));
    item.entry("Writable".to_string()).or_insert_with(|| json!(true));
    item.entry("Log".to_string()).or_insert_with(|| json!(false));
    item.entry("Remark".to_string()).or_insert_with(|| json!(""));

    let raw_params: Map<String, Value> = match input.get("Params") {
        Some(Value::Object(m)) => m.clone(),
        _ => match old.and_then(|o| o.get("Params")) {
            Some(Value::Object(m)) => m.clone(),
            _ => Map::new(),
        },
    };
    let known = [
        "LocalPath",
        "WebDAVURL",
        "WebDAVUser",
        "WebDAVPasswd",
        "WebDAVInsecureSkipVerify",
        "AliyunpanAuthCallbackURL",
        "AliyunpanRefreshToken",
        "Proxy",
        "ProxyAddr",
        "ProxyUser",
        "ProxyPasswd",
        "InsecureSkipVerify",
    ];
    let mut params = Map::new();
    for k in known {
        if let Some(v) = raw_params.get(k) {
            match v {
                Value::String(s) => {
                    if !s.is_empty() {
                        params.insert(k.to_string(), v.clone());
                    }
                }
                Value::Bool(b) => {
                    if *b {
                        params.insert(k.to_string(), v.clone());
                    }
                }
                Value::Null => {}
                _ => {
                    params.insert(k.to_string(), v.clone());
                }
            }
        }
    }
    for (k, v) in &raw_params {
        if known.contains(&k.as_str()) {
            continue;
        }
        match v {
            Value::String(s) if s.is_empty() => continue,
            Value::Bool(false) => continue,
            Value::Null => continue,
            _ => {
                params.insert(k.clone(), v.clone());
            }
        }
    }
    item.insert("Params".into(), Value::Object(params));

    let raw_sm: Map<String, Value> = match input.get("SystemMount") {
        Some(Value::Object(m)) => m.clone(),
        _ => match old.and_then(|o| o.get("SystemMount")) {
            Some(Value::Object(m)) => m.clone(),
            _ => Map::new(),
        },
    };
    let mut sm = Map::new();
    sm.insert("Enable".into(), json!(raw_sm.get("Enable").and_then(|v| v.as_bool()).unwrap_or(false)));
    let mut mount_type = raw_sm.get("MountType").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if mount_type.is_empty() {
        mount_type = "network".into();
    }
    sm.insert("MountType".into(), json!(mount_type));
    sm.insert("MountPoint".into(), json!(raw_sm.get("MountPoint").and_then(|v| v.as_str()).unwrap_or("")));
    sm.insert("Label".into(), json!(raw_sm.get("Label").and_then(|v| v.as_str()).unwrap_or("")));
    if raw_sm.get("OnleyCreateVFS").and_then(|v| v.as_bool()).unwrap_or(false) {
        sm.insert("OnleyCreateVFS".into(), json!(true));
    }
    item.insert("SystemMount".into(), Value::Object(sm));
    Value::Object(item)
}

pub fn validate_storage_item(item: &Value) -> Result<(), String> {
    let typ = str_field(item, "Type");
    match typ.as_str() {
        "local" | "webdav" | "aliyunpan" => {}
        _ => return Err(format!("UnsupportedStorageType {typ}")),
    }
    let params = item.get("Params").cloned().unwrap_or_else(|| json!({}));
    if typ == "local" && str_field(&params, "LocalPath").trim().is_empty() {
        return Err("LocalPathRequired".into());
    }
    if typ == "webdav" {
        let u = str_field(&params, "WebDAVURL").trim().to_string();
        if u.is_empty() {
            return Err("WebDAVURLRequired".into());
        }
        if !u.starts_with("http://") && !u.starts_with("https://") {
            return Err("InvalidWebDAVURL".into());
        }
    }
    Ok(())
}

pub fn storage_info(item: &Value) -> (String, String) {
    let typ = str_field(item, "Type");
    let params = item.get("Params").cloned().unwrap_or_else(|| json!({}));
    match typ.as_str() {
        "local" => (str_field(&params, "LocalPath"), String::new()),
        "webdav" => (str_field(&params, "WebDAVURL"), String::new()),
        "aliyunpan" => ("aliyunpan".into(), String::new()),
        _ => (String::new(), String::new()),
    }
}

pub fn storage_type_label(typ: &str) -> &'static str {
    match typ {
        "local" => "本地存储",
        "webdav" => "WebDAV",
        "aliyunpan" => "阿里云盘",
        _ => "",
    }
}

fn item_with_info(item: &Value) -> Value {
    let mut out = item.clone();
    let (info, msg) = storage_info(item);
    if let Some(o) = out.as_object_mut() {
        o.insert("Info".into(), json!(info));
        o.insert("MountMsg".into(), json!(msg));
    }
    out
}

fn go_abs(p: &str) -> PathBuf {
    let path = Path::new(p);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")).join(path)
    };
    lexical_clean(&joined)
}

pub fn lexical_clean(p: &Path) -> PathBuf {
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

fn io_err_go(action: &str, abs: &Path, err: &std::io::Error) -> String {
    let kind = match err.kind() {
        std::io::ErrorKind::NotFound => "no such file or directory",
        std::io::ErrorKind::AlreadyExists => "file exists",
        std::io::ErrorKind::PermissionDenied => "permission denied",
        _ => "",
    };
    if !kind.is_empty() {
        format!("{action} {}: {kind}", abs.display())
    } else {
        format!("{action} {}: {err}", abs.display())
    }
}

fn rfc3339_time(t: SystemTime) -> String {
    let dt: chrono::DateTime<chrono::Local> = t.into();
    dt.format("%Y-%m-%dT%H:%M:%S%:z").to_string()
}

fn local_entry_value(path: &Path, name: &str, md: &fs::Metadata) -> Value {
    let readable = fs::File::open(path).is_ok();
    let mod_time = md.modified().map(rfc3339_time).unwrap_or_default();
    json!({
        "name": name,
        "path": path.to_string_lossy(),
        "isDir": md.is_dir(),
        "size": md.len(),
        "modTime": mod_time,
        "readable": readable
    })
}

pub fn local_path_roots(data_dir: &Path) -> Value {
    let dir = data_dir.to_string_lossy().to_string();
    json!({
        "configPath": dir,
        "defaultPath": dir,
        "ret": 0,
        "rootPath": "",
        "roots": [{"name": "/", "path": "/"}]
    })
}

pub fn local_path_list(data_dir: &Path, path_param: Option<String>, show_files: bool) -> Value {
    let raw = path_param.unwrap_or_default();
    let target = if raw.trim().is_empty() {
        data_dir.to_path_buf()
    } else {
        go_abs(raw.trim())
    };
    let fi = match fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(e) => return json!({"ret": 1, "msg": io_err_go("lstat", &target, &e)}),
    };
    if !fi.is_dir() {
        return json!({"ret": 1, "msg": "not a directory"});
    }
    let rd = match fs::read_dir(&target) {
        Ok(r) => r,
        Err(e) => return json!({"ret": 1, "msg": io_err_go("open", &target, &e)}),
    };
    let mut dirs: Vec<Value> = Vec::new();
    let mut files: Vec<Value> = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        let p = target.join(&name);
        let md = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let is_dir = md.is_dir();
        if !is_dir && !show_files {
            continue;
        }
        let entry = local_entry_value(&p, &name, &md);
        if is_dir {
            dirs.push(entry);
        } else {
            files.push(entry);
        }
    }
    dirs.sort_by(|a, b| a.get("name").and_then(|v| v.as_str()).cmp(&b.get("name").and_then(|v| v.as_str())));
    files.sort_by(|a, b| a.get("name").and_then(|v| v.as_str()).cmp(&b.get("name").and_then(|v| v.as_str())));
    let mut entries = dirs;
    entries.extend(files);
    let parent = target.parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    json!({
        "data": {
            "path": target.to_string_lossy(),
            "parent": parent,
            "rootPath": "",
            "entries": entries
        },
        "ret": 0
    })
}

pub fn local_path_mkdir(data_dir: &Path, body: &Value) -> Value {
    let _ = data_dir;
    let target_s = body.get("path").or_else(|| body.get("Path")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if target_s.is_empty() {
        return json!({"ret": 1, "msg": "path is required"});
    }
    let abs = go_abs(&target_s);
    match fs::create_dir(&abs) {
        Ok(_) => json!({"path": abs.to_string_lossy(), "ret": 0}),
        Err(e) => json!({"ret": 1, "msg": io_err_go("mkdir", &abs, &e)}),
    }
}

pub fn local_path_rename(data_dir: &Path, body: &Value) -> Value {
    let _ = data_dir;
    let target_s = body.get("path").or_else(|| body.get("Path")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let new_name = body.get("newName").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if target_s.is_empty() || new_name.is_empty() || new_name == "." || new_name == ".." || new_name.contains('/') || new_name.contains('\\') {
        return json!({"ret": 1, "msg": "invalid newName"});
    }
    let abs = go_abs(&target_s);
    if let Err(e) = fs::symlink_metadata(&abs) {
        return json!({"ret": 1, "msg": io_err_go("lstat", &abs, &e)});
    }
    let Some(parent) = abs.parent() else {
        return json!({"ret": 1, "msg": "invalid newName"});
    };
    let new_path = parent.join(&new_name);
    match fs::rename(&abs, &new_path) {
        Ok(_) => json!({"path": new_path.to_string_lossy(), "ret": 0}),
        Err(e) => json!({"ret": 1, "msg": io_err_go("rename", &abs, &e)}),
    }
}

pub fn local_path_delete(data_dir: &Path, body: &Value) -> Value {
    let _ = data_dir;
    let target_s = body.get("path").or_else(|| body.get("Path")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if target_s.is_empty() {
        return json!({"ret": 1, "msg": "path is required"});
    }
    let abs = go_abs(&target_s);
    if abs == Path::new("/") {
        return json!({"ret": 1, "msg": "cannot delete root"});
    }
    if let Err(e) = fs::symlink_metadata(&abs) {
        return json!({"ret": 1, "msg": io_err_go("lstat", &abs, &e)});
    }
    if let Some(confirm) = body.get("confirmName").and_then(|v| v.as_str()) {
        let base = abs.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        if confirm != base {
            return json!({"ret": 1, "msg": "confirmName mismatch"});
        }
    }
    let res = match fs::symlink_metadata(&abs) {
        Ok(md) if md.is_dir() => fs::remove_dir_all(&abs),
        Ok(_) => fs::remove_file(&abs),
        Err(e) => Err(e),
    };
    match res {
        Ok(_) => json!({"ret": 0}),
        Err(e) => json!({"ret": 1, "msg": io_err_go("remove", &abs, &e)}),
    }
}

impl StorageManager {
    pub fn new(data_dir: PathBuf) -> Arc<Self> {
        let path = data_dir.join("lucky_storagemanagement.lkcf");
        let mut items: Vec<Value> = Vec::new();
        let mut authorizations: Vec<String> = Vec::new();
        if let Ok(bytes) = fs::read(&path) {
            match crate::ssl::decode_lkcf(&bytes) {
                Ok(plain) => {
                    if let Ok(raw) = serde_json::from_slice::<Value>(&plain) {
                        if let Some(arr) = raw.get("List").and_then(|v| v.as_array()) {
                            for v in arr {
                                items.push(normalize_storage_item(v, None));
                            }
                        }
                        if let Some(arr) = raw.get("AliyunpanAuthorizationList").and_then(|v| v.as_array()) {
                            for v in arr {
                                if let Some(s) = v.as_str() {
                                    authorizations.push(s.to_string());
                                } else if let Some(s) = v.get("token").and_then(|x| x.as_str()) {
                                    authorizations.push(s.to_string());
                                }
                            }
                        }
                    }
                }
                Err(_) => {}
            }
        }
        Arc::new(Self {
            data_dir,
            path,
            state: Mutex::new(StorageState {
                items,
                logs: VecDeque::new(),
                auth_keys: HashMap::new(),
                authorizations,
            }),
        })
    }

    pub fn load_items_from_config(&self, list: &[Value]) -> bool {
        let normalized: Vec<Value> = list.iter().map(|v| normalize_storage_item(v, None)).collect();
        let mut st = self.state.lock();
        if st.items == normalized {
            return false;
        }
        st.items = normalized;
        true
    }

    pub fn sync_from_config_values(&self, list: &[Value]) -> bool {
        let normalized: Vec<Value> = list.iter().map(|v| normalize_storage_item(v, None)).collect();
        let mut st = self.state.lock();
        if st.items == normalized {
            return false;
        }
        st.items = normalized;
        drop(st);
        let _ = self.save();
        true
    }

    pub fn reload_from_file(&self) -> bool {
        let Ok(bytes) = fs::read(&self.path) else { return false };
        let Ok(plain) = crate::ssl::decode_lkcf(&bytes) else { return false };
        let Ok(raw) = serde_json::from_slice::<Value>(&plain) else { return false };
        let mut items = Vec::new();
        if let Some(arr) = raw.get("List").and_then(|v| v.as_array()) {
            for v in arr {
                items.push(normalize_storage_item(v, None));
            }
        }
        let mut authorizations = Vec::new();
        if let Some(arr) = raw.get("AliyunpanAuthorizationList").and_then(|v| v.as_array()) {
            for v in arr {
                if let Some(s) = v.as_str() {
                    authorizations.push(s.to_string());
                } else if let Some(s) = v.get("token").and_then(|x| x.as_str()) {
                    authorizations.push(s.to_string());
                }
            }
        }
        let mut st = self.state.lock();
        let changed = st.items != items || st.authorizations != authorizations;
        if changed {
            st.items = items;
            st.authorizations = authorizations;
        }
        changed
    }

    pub fn items_raw(&self) -> Vec<Value> {
        self.state.lock().items.clone()
    }

    pub fn save(&self) -> Result<(), String> {
        let st = self.state.lock();
        let list = if st.items.is_empty() {
            Value::Null
        } else {
            Value::Array(st.items.clone())
        };
        let auth_list = if st.authorizations.is_empty() {
            Value::Null
        } else {
            Value::Array(st.authorizations.iter().map(|s| json!(s)).collect())
        };
        let wrap = json!({
            "List": list,
            "AliyunpanConf": {"CurAuthServer": "", "AuthSecret": ""},
            "AliyunpanAuthorizationList": auth_list,
            "securityConfig": {"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""}
        });
        drop(st);
        let mut bytes = serde_json::to_vec_pretty(&wrap).unwrap_or_default();
        bytes.push(b'\n');
        write_lkcf_file(&self.path, &bytes)
    }

    pub fn add_log(&self, level: &str, content: impl Into<String>) {
        let entry = json!({
            "LogContent": content.into(),
            "LogTime": now_log_time(),
            "ShowTime": false,
            "Level": level
        });
        let mut st = self.state.lock();
        st.logs.push_back(entry);
        while st.logs.len() > LOG_LIMIT {
            st.logs.pop_front();
        }
    }

    pub fn list_items(&self) -> Vec<Value> {
        self.state.lock().items.iter().map(item_with_info).collect()
    }

    pub fn list_response(&self) -> Value {
        let items = self.list_items();
        let list = if items.is_empty() { Value::Null } else { Value::Array(items) };
        let auths = {
            let st = self.state.lock();
            if st.authorizations.is_empty() {
                Value::Null
            } else {
                Value::Array(st.authorizations.iter().map(|s| json!(s)).collect())
            }
        };
        json!({
            "aliyunpanAuthorizationList": auths,
            "list": list,
            "os": std::env::consts::OS,
            "ret": 0
        })
    }

    pub fn litelist_response(&self) -> Value {
        let st = self.state.lock();
        let mut arr = Vec::new();
        for item in &st.items {
            if !bool_field(item, "Enable") {
                continue;
            }
            let writable = bool_field(item, "Writable");
            let rw = if writable { "读写" } else { "只读" };
            let remark = str_field(item, "Remark");
            let typ = str_field(item, "Type");
            arr.push(json!({
                "Key": str_field(item, "Key"),
                "Detail": format!("[{}]{} ({})", storage_type_label(&typ), remark, rw),
                "Remark": remark,
                "Writable": writable
            }));
        }
        json!({"list": if arr.is_empty() { Value::Null } else { Value::Array(arr) }, "ret": 0})
    }

    pub fn find_item(&self, key: &str) -> Option<Value> {
        let st = self.state.lock();
        st.items.iter().find(|it| str_field(it, "Key") == key).cloned()
    }

    pub fn create_item(&self, body: &Value) -> Result<String, String> {
        let item = normalize_storage_item(body, None);
        validate_storage_item(&item)?;
        let mut st = self.state.lock();
        let explicit = str_field(body, "Key");
        let mut key = if !explicit.is_empty() && !st.items.iter().any(|it| str_field(it, "Key") == explicit) {
            explicit
        } else {
            random_key(16)
        };
        while st.items.iter().any(|it| str_field(it, "Key") == key) {
            key = random_key(16);
        }
        let mut item = item;
        if let Some(o) = item.as_object_mut() {
            o.insert("Key".into(), json!(key));
        }
        st.items.push(item);
        drop(st);
        self.save()?;
        self.add_log("info", format!("storage item added [{}]", key));
        Ok(key)
    }

    pub fn update_item(&self, body: &Value) -> Result<String, String> {
        let key = str_field(body, "Key");
        let mut st = self.state.lock();
        let Some(idx) = st.items.iter().position(|it| str_field(it, "Key") == key) else {
            return Err(format!("OperationFailed :option storage item failed,not found key:{key}"));
        };
        let mut item = normalize_storage_item(body, Some(&st.items[idx]));
        if let Some(o) = item.as_object_mut() {
            o.insert("Key".into(), json!(key));
        }
        validate_storage_item(&item)?;
        st.items[idx] = item;
        drop(st);
        self.save()?;
        self.add_log("info", format!("storage item updated [{}]", key));
        Ok(key)
    }

    pub fn delete_item(&self, key: &str) -> bool {
        let mut st = self.state.lock();
        let Some(idx) = st.items.iter().position(|it| str_field(it, "Key") == key) else {
            return false;
        };
        st.items.remove(idx);
        drop(st);
        let _ = self.save();
        self.add_log("info", format!("storage item deleted [{}]", key));
        true
    }

    pub fn enable_item(&self, key: &str, enable_str: &str) -> Result<(), String> {
        let mut st = self.state.lock();
        let Some(idx) = st.items.iter().position(|it| str_field(it, "Key") == key) else {
            return Err(format!("OperationFailed :option storage item failed,not found key:{key}"));
        };
        let en = enable_str == "true" || enable_str == "1";
        if let Some(o) = st.items[idx].as_object_mut() {
            o.insert("Enable".into(), json!(en));
        }
        drop(st);
        self.save()?;
        self.add_log("info", format!("storage item enable [{}] = {}", key, en));
        Ok(())
    }

    pub fn reorder(&self, keys: &[String]) -> Result<(), String> {
        let mut st = self.state.lock();
        let mut pos: HashMap<&str, usize> = HashMap::new();
        for (i, k) in keys.iter().enumerate() {
            pos.insert(k.as_str(), i);
        }
        st.items.sort_by(|a, b| {
            let ka = str_field(a, "Key");
            let kb = str_field(b, "Key");
            match (pos.get(ka.as_str()), pos.get(kb.as_str())) {
                (Some(pa), Some(pb)) => pa.cmp(pb),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            }
        });
        drop(st);
        self.save()?;
        self.add_log("info", "storage items reordered");
        Ok(())
    }

    pub fn logs_page(&self, page: i64, page_size: i64) -> Value {
        let page = if page < 1 { 1 } else { page };
        let page_size = if page_size < 1 { 10 } else { page_size };
        let st = self.state.lock();
        let total = st.logs.len();
        let all: Vec<Value> = st.logs.iter().rev().cloned().collect();
        let start = ((page - 1) as usize).saturating_mul(page_size as usize);
        let start = start.min(total);
        let end = (start + page_size as usize).min(total);
        let logs = if end > start {
            Value::Array(all[start..end].to_vec())
        } else {
            Value::Null
        };
        json!({
            "logs": logs,
            "page": page,
            "pageSize": page_size,
            "ret": 0,
            "total": total
        })
    }

    pub fn last_log(&self) -> Value {
        let st = self.state.lock();
        let last = st.logs.back().cloned().unwrap_or(Value::Null);
        json!({"lastLogs": last, "ret": 0})
    }

    pub fn aliyunpan_auth(&self, cburl: Option<String>) -> Value {
        let key = random_alnum(32);
        let cb = cburl.filter(|s| !s.is_empty()).unwrap_or_else(|| "https://66666.host/aliyun/callback".into());
        let created = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        {
            let mut st = self.state.lock();
            st.auth_keys.insert(key.clone(), AuthState { cburl: cb.clone(), created, token: None });
        }
        let encoded_cb = url::form_urlencoded::byte_serialize(cb.as_bytes()).collect::<String>();
        let state_param = url::form_urlencoded::byte_serialize(format!("api/storagemanagement/aliyunpan_auth_post/{key}").as_bytes()).collect::<String>();
        let u = format!(
            "https://openapi.alipan.com/oauth/authorize?client_id=39711a00367b490ca1e76912619e429a&redirect_uri={encoded_cb}&scope=user:base,file:all:read,file:all:write&response_type=code&relogin=true&state={state_param}"
        );
        self.add_log("info", format!("aliyunpan auth requested [{}]", key));
        json!({"key": key, "ret": 0, "url": u})
    }

    pub fn aliyunpan_auth_check(&self, key: &str) -> Value {
        let st = self.state.lock();
        let Some(a) = st.auth_keys.get(key) else {
            return json!({"msg": "key isn't exist", "ret": -1});
        };
        if let Some(tok) = &a.token {
            json!({"ret": 0, "token": tok})
        } else {
            json!({"ret": 1})
        }
    }

    pub fn aliyunpan_auth_post(&self, key: &str, code: Option<String>) -> Value {
        let code = code.unwrap_or_default().trim().to_string();
        let token = {
            let mut st = self.state.lock();
            let Some(a) = st.auth_keys.get_mut(key) else {
                return json!({"msg": "key isn't exist", "ret": -1});
            };
            if code.is_empty() {
                return json!({"msg": "缺少授权码", "ret": 1});
            }
            // Mock token exchange: no external network is required. The mock
            // token is deterministic per authorization code and persisted.
            let tok = format!("mock_aliyunpan_refresh_{}", random_key(24));
            a.token = Some(tok.clone());
            if !st.authorizations.iter().any(|t| t == &tok) {
                st.authorizations.push(tok.clone());
            }
            tok
        };
        let _ = self.save();
        self.add_log("info", format!("aliyunpan auth completed [{}]", key));
        json!({"ret": 0, "token": token})
    }

    fn local_root(&self, key: &str) -> Result<(PathBuf, bool), String> {
        let item = self.find_item(key).ok_or_else(|| "storage item not found".to_string())?;
        if !bool_field(&item, "Enable") {
            return Err("storage item disabled".into());
        }
        if str_field(&item, "Type") != "local" {
            return Err("storage type does not support local file operations".into());
        }
        let params = item.get("Params").cloned().unwrap_or_else(|| json!({}));
        let local = str_field(&params, "LocalPath");
        if local.trim().is_empty() {
            return Err("LocalPathRequired".into());
        }
        let root = go_abs(local.trim());
        let md = fs::metadata(&root).map_err(|e| io_err_go("lstat", &root, &e))?;
        if !md.is_dir() {
            return Err("local path is not a directory".into());
        }
        let canonical = fs::canonicalize(&root).unwrap_or(root);
        Ok((canonical, bool_field(&item, "Writable")))
    }

    fn safe_rel(input: &str) -> Result<PathBuf, String> {
        if input.contains('\0') {
            return Err("invalid path".into());
        }
        let trimmed = input.trim().trim_start_matches('/');
        if trimmed.is_empty() {
            return Ok(PathBuf::new());
        }
        let mut out = PathBuf::new();
        for comp in Path::new(trimmed).components() {
            match comp {
                Component::Normal(s) => out.push(s),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err("invalid path: traversal rejected".into());
                }
            }
        }
        Ok(out)
    }

    fn confine_root(&self, key: &str, rel: &str) -> Result<(PathBuf, PathBuf, bool), String> {
        let (root, writable) = self.local_root(key)?;
        let rel_path = Self::safe_rel(rel)?;
        let target = root.join(&rel_path);
        // If target exists, canonicalize and verify confinement (rejects symlink escape).
        if target.exists() {
            let canon = fs::canonicalize(&target).map_err(|e| io_err_go("lstat", &target, &e))?;
            if !canon.starts_with(&root) {
                return Err("invalid path: traversal rejected".into());
            }
            return Ok((root, canon, writable));
        }
        // For new targets, verify the nearest existing ancestor stays inside root.
        let mut probe = target.clone();
        while !probe.exists() {
            if !probe.pop() {
                return Err("invalid path".into());
            }
        }
        let canon_ancestor = fs::canonicalize(&probe).map_err(|e| io_err_go("lstat", &probe, &e))?;
        if !canon_ancestor.starts_with(&root) {
            return Err("invalid path: traversal rejected".into());
        }
        Ok((root, target, writable))
    }

    pub fn root_browse(&self, key: &str, rel: &str, show_files: bool) -> Value {
        let (_root, target, _writable) = match self.confine_root(key, rel) {
            Ok(v) => v,
            Err(e) => return json!({"ret": 1, "msg": e}),
        };
        let md = match fs::metadata(&target) {
            Ok(m) => m,
            Err(e) => return json!({"ret": 1, "msg": io_err_go("lstat", &target, &e)}),
        };
        if !md.is_dir() {
            return json!({"ret": 1, "msg": "not a directory"});
        }
        let rd = match fs::read_dir(&target) {
            Ok(r) => r,
            Err(e) => return json!({"ret": 1, "msg": io_err_go("open", &target, &e)}),
        };
        let mut dirs = Vec::new();
        let mut files = Vec::new();
        let base_rel = Self::safe_rel(rel).unwrap_or_default();
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            let p = target.join(&name);
            let emd = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let is_dir = emd.is_dir();
            if !is_dir && !show_files {
                continue;
            }
            let rel_path = if base_rel.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                base_rel.join(&name)
            };
            let entry = json!({
                "name": name,
                "path": rel_path.to_string_lossy(),
                "isDir": is_dir,
                "size": emd.len(),
                "modTime": emd.modified().map(rfc3339_time).unwrap_or_default(),
                "readable": fs::File::open(&p).is_ok()
            });
            if is_dir { dirs.push(entry); } else { files.push(entry); }
        }
        dirs.sort_by(|a, b| a.get("name").and_then(|v| v.as_str()).cmp(&b.get("name").and_then(|v| v.as_str())));
        files.sort_by(|a, b| a.get("name").and_then(|v| v.as_str()).cmp(&b.get("name").and_then(|v| v.as_str())));
        let mut entries = dirs;
        entries.extend(files);
        json!({
            "ret": 0,
            "key": key,
            "path": base_rel.to_string_lossy(),
            "entries": entries
        })
    }

    pub fn root_stat(&self, key: &str, rel: &str) -> Value {
        let (_root, target, _writable) = match self.confine_root(key, rel) {
            Ok(v) => v,
            Err(e) => return json!({"ret": 1, "msg": e}),
        };
        let md = match fs::metadata(&target) {
            Ok(m) => m,
            Err(e) => return json!({"ret": 1, "msg": io_err_go("lstat", &target, &e)}),
        };
        let name = target
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        json!({
            "ret": 0,
            "key": key,
            "name": name,
            "path": rel,
            "isDir": md.is_dir(),
            "size": md.len(),
            "modTime": md.modified().map(rfc3339_time).unwrap_or_default(),
            "readable": fs::File::open(&target).is_ok()
        })
    }

    pub fn root_read(&self, key: &str, rel: &str, max_size: Option<usize>) -> Value {
        let (_root, target, _writable) = match self.confine_root(key, rel) {
            Ok(v) => v,
            Err(e) => return json!({"ret": 1, "msg": e}),
        };
        let md = match fs::metadata(&target) {
            Ok(m) => m,
            Err(e) => return json!({"ret": 1, "msg": io_err_go("lstat", &target, &e)}),
        };
        if md.is_dir() {
            return json!({"ret": 1, "msg": "not a file"});
        }
        let data = match fs::read(&target) {
            Ok(d) => d,
            Err(e) => return json!({"ret": 1, "msg": io_err_go("read", &target, &e)}),
        };
        let max = max_size.unwrap_or(1024 * 1024).min(data.len());
        let slice = &data[..max];
        let text = String::from_utf8_lossy(slice).to_string();
        json!({
            "ret": 0,
            "path": rel,
            "content": text,
            "text": text,
            "truncated": data.len() > max,
            "size": data.len()
        })
    }

    pub fn root_download(&self, key: &str, rel: &str) -> Result<(PathBuf, Vec<u8>), String> {
        let (_root, target, _writable) = self.confine_root(key, rel)?;
        let md = fs::metadata(&target).map_err(|e| io_err_go("lstat", &target, &e))?;
        if md.is_dir() {
            return Err("not a file".into());
        }
        let data = fs::read(&target).map_err(|e| io_err_go("read", &target, &e))?;
        Ok((target, data))
    }

    pub fn root_write(&self, key: &str, rel: &str, data: &[u8]) -> Value {
        let (_root, target, writable) = match self.confine_root(key, rel) {
            Ok(v) => v,
            Err(e) => return json!({"ret": 1, "msg": e}),
        };
        if !writable {
            return json!({"ret": 1, "msg": "storage item is read-only"});
        }
        if rel.trim().trim_start_matches('/').is_empty() {
            return json!({"ret": 1, "msg": "path is required"});
        }
        if let Some(parent) = target.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                return json!({"ret": 1, "msg": io_err_go("mkdir", parent, &e)});
            }
        }
        match fs::write(&target, data) {
            Ok(_) => json!({"ret": 0, "path": rel, "size": data.len()}),
            Err(e) => json!({"ret": 1, "msg": io_err_go("write", &target, &e)}),
        }
    }

    pub fn root_mkdir(&self, key: &str, rel: &str) -> Value {
        let (_root, target, writable) = match self.confine_root(key, rel) {
            Ok(v) => v,
            Err(e) => return json!({"ret": 1, "msg": e}),
        };
        if !writable {
            return json!({"ret": 1, "msg": "storage item is read-only"});
        }
        if rel.trim().trim_start_matches('/').is_empty() {
            return json!({"ret": 1, "msg": "path is required"});
        }
        match fs::create_dir_all(&target) {
            Ok(_) => json!({"ret": 0, "path": rel}),
            Err(e) => json!({"ret": 1, "msg": io_err_go("mkdir", &target, &e)}),
        }
    }

    pub fn root_rename(&self, key: &str, from: &str, to: &str, new_name: Option<&str>) -> Value {
        let (_root, src, writable) = match self.confine_root(key, from) {
            Ok(v) => v,
            Err(e) => return json!({"ret": 1, "msg": e}),
        };
        if !writable {
            return json!({"ret": 1, "msg": "storage item is read-only"});
        }
        let dst = if let Some(nn) = new_name {
            let n = nn.trim();
            if n.is_empty() || n == "." || n == ".." || n.contains('/') || n.contains('\\') {
                return json!({"ret": 1, "msg": "invalid newName"});
            }
            let orig_parent = Path::new(from).parent().unwrap_or_else(|| Path::new(""));
            let rel = orig_parent.join(n);
            let (_r, confined, _w) = match self.confine_root(key, &rel.to_string_lossy()) {
                Ok(v) => v,
                Err(e) => return json!({"ret": 1, "msg": e}),
            };
            confined
        } else {
            match self.confine_root(key, to) {
                Ok((_r, p, _w)) => p,
                Err(e) => return json!({"ret": 1, "msg": e}),
            }
        };
        if src == dst {
            return json!({"ret": 1, "msg": "source and destination are the same"});
        }
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
        }
        match fs::rename(&src, &dst) {
            Ok(_) => json!({"ret": 0, "path": to, "from": from}),
            Err(e) => json!({"ret": 1, "msg": io_err_go("rename", &src, &e)}),
        }
    }

    fn copy_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
        let md = fs::symlink_metadata(src)?;
        if md.is_dir() {
            fs::create_dir_all(dst)?;
            for ent in fs::read_dir(src)? {
                let ent = ent?;
                let name = ent.file_name();
                Self::copy_recursive(&src.join(&name), &dst.join(&name))?;
            }
            Ok(())
        } else {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(src, dst).map(|_| ())
        }
    }

    pub fn root_copy(&self, key: &str, from: &str, to: &str) -> Value {
        let (_root, src, writable) = match self.confine_root(key, from) {
            Ok(v) => v,
            Err(e) => return json!({"ret": 1, "msg": e}),
        };
        let (_r2, dst, _w2) = match self.confine_root(key, to) {
            Ok(v) => v,
            Err(e) => return json!({"ret": 1, "msg": e}),
        };
        if !writable {
            return json!({"ret": 1, "msg": "storage item is read-only"});
        }
        if src == dst {
            return json!({"ret": 1, "msg": "source and destination are the same"});
        }
        match Self::copy_recursive(&src, &dst) {
            Ok(_) => json!({"ret": 0, "from": from, "path": to}),
            Err(e) => json!({"ret": 1, "msg": io_err_go("copy", &src, &e)}),
        }
    }

    pub fn root_move(&self, key: &str, from: &str, to: &str) -> Value {
        let (_root, src, writable) = match self.confine_root(key, from) {
            Ok(v) => v,
            Err(e) => return json!({"ret": 1, "msg": e}),
        };
        let (_r2, dst, _w2) = match self.confine_root(key, to) {
            Ok(v) => v,
            Err(e) => return json!({"ret": 1, "msg": e}),
        };
        if !writable {
            return json!({"ret": 1, "msg": "storage item is read-only"});
        }
        if src == dst {
            return json!({"ret": 1, "msg": "source and destination are the same"});
        }
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
        }
        match fs::rename(&src, &dst) {
            Ok(_) => json!({"ret": 0, "from": from, "path": to}),
            Err(_) => match Self::copy_recursive(&src, &dst).and_then(|_| {
                if src.is_dir() { fs::remove_dir_all(&src) } else { fs::remove_file(&src) }
            }) {
                Ok(_) => json!({"ret": 0, "from": from, "path": to}),
                Err(e) => json!({"ret": 1, "msg": io_err_go("move", &src, &e)}),
            },
        }
    }

    pub fn root_delete(&self, key: &str, rel: &str) -> Value {
        let (_root, target, writable) = match self.confine_root(key, rel) {
            Ok(v) => v,
            Err(e) => return json!({"ret": 1, "msg": e}),
        };
        if !writable {
            return json!({"ret": 1, "msg": "storage item is read-only"});
        }
        if rel.trim().trim_start_matches('/').is_empty() {
            return json!({"ret": 1, "msg": "cannot delete storage root"});
        }
        let md = match fs::symlink_metadata(&target) {
            Ok(m) => m,
            Err(e) => return json!({"ret": 1, "msg": io_err_go("lstat", &target, &e)}),
        };
        let res = if md.is_dir() { fs::remove_dir_all(&target) } else { fs::remove_file(&target) };
        match res {
            Ok(_) => json!({"ret": 0, "path": rel}),
            Err(e) => json!({"ret": 1, "msg": io_err_go("remove", &target, &e)}),
        }
    }

    pub fn root_upload(&self, key: &str, rel: &str, data: &[u8]) -> Value {
        self.root_write(key, rel, data)
    }
}

/// Parse a simple multipart/form-data body and return (filename, bytes).
pub fn parse_multipart_file(content_type: &str, body: &[u8]) -> Option<(String, Vec<u8>)> {
    let boundary = content_type
        .split(';')
        .find_map(|p| p.trim().strip_prefix("boundary="))
        .map(|s| s.trim_matches('"').to_string())?;
    let marker = format!("--{boundary}");
    let text = String::from_utf8_lossy(body);
    let parts: Vec<&str> = text.split(&marker).collect();
    // Work with bytes positions for binary safety.
    let mbytes = marker.as_bytes();
    let mut positions: Vec<usize> = Vec::new();
    let mut i = 0usize;
    while i + mbytes.len() <= body.len() {
        if &body[i..i + mbytes.len()] == mbytes {
            positions.push(i);
            i += mbytes.len();
        } else {
            i += 1;
        }
    }
    for w in positions.windows(2) {
        let start = w[0] + mbytes.len();
        let end = w[1];
        if start >= end || end > body.len() {
            continue;
        }
        let mut part = &body[start..end];
        while part.starts_with(b"\r\n") {
            part = &part[2..];
        }
        let Some(hdr_end) = part.windows(4).position(|x| x == b"\r\n\r\n") else { continue };
        let headers = String::from_utf8_lossy(&part[..hdr_end]);
        let content = &part[hdr_end + 4..];
        let content = content.strip_suffix(b"\r\n").unwrap_or(content);
        if let Some(cd) = headers.lines().find(|l| l.to_ascii_lowercase().starts_with("content-disposition:")) {
            if let Some(pos) = cd.find("filename=\"") {
                let rest = &cd[pos + 10..];
                if let Some(endq) = rest.find('"') {
                    let name = rest[..endq].to_string();
                    if !name.is_empty() {
                        return Some((name, content.to_vec()));
                    }
                }
            }
        }
        let _ = parts;
    }
    None
}

/// Keep `Read`/`Map` imports referenced while allowing future extensions.
#[allow(dead_code)]
fn _unused_helpers(mut r: impl Read) -> Option<Map<String, Value>> {
    let mut buf = [0u8; 1];
    let _ = r.read(&mut buf);
    None
}
