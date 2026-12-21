use super::{parse_body, q};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Value};
use std::path::{Component, Path as FsPath, PathBuf};
use std::sync::Arc;

fn jr(v: Value) -> Response {
    Json(v).into_response()
}

fn bad_request(v: Value) -> Response {
    (StatusCode::BAD_REQUEST, Json(v)).into_response()
}

fn normalize_source(body: &Value) -> Value {
    let o = body.as_object();
    let s = |k: &str, def: &str| -> String {
        o.and_then(|m| m.get(k))
            .and_then(|v| v.as_str())
            .map(|x| x.to_string())
            .unwrap_or_else(|| def.to_string())
    };
    let b = |k: &str, def: bool| -> bool {
        o.and_then(|m| m.get(k)).and_then(|v| v.as_bool()).unwrap_or(def)
    };
    json!({
        "Alias": s("Alias", ""),
        "Type": s("Type", "http"),
        "Path": s("Path", ""),
        "RcloneKey": s("RcloneKey", ""),
        "RcloneRoot": s("RcloneRoot", ""),
        "StoreKey": s("StoreKey", ""),
        "StoreRoot": s("StoreRoot", ""),
        "Enable": b("Enable", true),
        "Description": s("Description", ""),
    })
}

fn default_source() -> Value {
    json!({
        "Alias": "default_http",
        "Type": "http",
        "Path": "https://icons.666666.host/",
        "RcloneKey": "",
        "RcloneRoot": "",
        "StoreKey": "",
        "StoreRoot": "",
        "Enable": true,
        "Description": "Default HTTP Icon Source",
    })
}

fn sources_from_cfg(cfg: &crate::config::RootConfig) -> Vec<Value> {
    let mut out = cfg
        .value
        .pointer("/iconlib/sources")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().map(normalize_source).collect::<Vec<_>>())
        .unwrap_or_default();
    if out.is_empty() {
        out.push(default_source());
    }
    out
}

fn find_source(sources: &[Value], alias: &str) -> Option<Value> {
    sources
        .iter()
        .find(|s| s.get("Alias").and_then(|v| v.as_str()) == Some(alias))
        .cloned()
}

fn norm_lexical(p: &FsPath) -> PathBuf {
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
    out
}

fn safe_under_root(root: &FsPath, rel: &str) -> Result<PathBuf, String> {
    let rel = rel.trim_start_matches('/');
    if rel.split('/').any(|seg| seg == "..") {
        return Err("invalid path".into());
    }
    let root_abs = if root.is_absolute() {
        norm_lexical(root)
    } else {
        let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
        norm_lexical(&cwd.join(root))
    };
    let target = norm_lexical(&root_abs.join(rel));
    if target != root_abs && !target.starts_with(&root_abs) {
        return Err("invalid path".into());
    }
    Ok(target)
}

fn encode_segment(seg: &str) -> String {
    let mut out = String::new();
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn join_rel(alias: &str, sub: &str, name: &str) -> String {
    if sub.is_empty() {
        format!("{alias}/{name}")
    } else {
        format!("{alias}/{}/{}", sub.trim_matches('/'), name)
    }
}

fn ext_no_dot(name: &str) -> String {
    FsPath::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_string()
}

fn content_type_for(name: &str) -> &'static str {
    match ext_no_dot(name).to_ascii_lowercase().as_str() {
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "json" => "application/json",
        "css" => "text/css",
        "js" => "application/javascript",
        _ => "application/octet-stream",
    }
}

fn item_json(name: &str, alias: &str, sub: &str, is_dir: bool, size: i64) -> Value {
    let ext = if is_dir { String::new() } else { ext_no_dot(name) };
    json!({
        "Name": name,
        "RelativePath": join_rel(alias, sub, name),
        "SourceAlias": alias,
        "Folder": sub,
        "Extension": ext,
        "Size": size,
        "IsDir": is_dir,
        "matchesKeyword": true,
    })
}

fn sort_and_filter(mut items: Vec<Value>, keyword: &str) -> Vec<Value> {
    items.sort_by(|a, b| {
        let da = a.get("IsDir").and_then(|v| v.as_bool()).unwrap_or(false);
        let db = b.get("IsDir").and_then(|v| v.as_bool()).unwrap_or(false);
        if da != db {
            return if da { std::cmp::Ordering::Less } else { std::cmp::Ordering::Greater };
        }
        let na = a.get("Name").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
        let nb = b.get("Name").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
        na.cmp(&nb)
    });
    if !keyword.is_empty() {
        let kw = keyword.to_lowercase();
        items.retain(|it| {
            let name = it.get("Name").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
            let rel = it.get("RelativePath").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
            name.contains(&kw) || rel.contains(&kw)
        });
    }
    items
}

fn paginate(items: Vec<Value>, page: usize, page_size: usize) -> Value {
    let total = items.len();
    let start = ((page.saturating_sub(1)) * page_size).min(total);
    let end = (start + page_size).min(total);
    let slice: Vec<Value> = items[start..end].to_vec();
    json!({
        "hasMore": end < total,
        "items": slice,
        "page": page,
        "pageSize": page_size,
        "ret": 0,
        "total": total,
    })
}

fn split_browse_path(raw: &str) -> (String, String) {
    let p = raw.trim().trim_matches('/');
    if p.is_empty() {
        return (String::new(), String::new());
    }
    match p.split_once('/') {
        Some((a, b)) => (a.to_string(), b.to_string()),
        None => (p.to_string(), String::new()),
    }
}

async fn browse_local(src: &Value, sub: &str) -> Result<Vec<Value>, String> {
    let alias = src.get("Alias").and_then(|v| v.as_str()).unwrap_or("");
    let base = src.get("Path").and_then(|v| v.as_str()).unwrap_or("");
    let target = safe_under_root(FsPath::new(base), sub)?;
    let rd = std::fs::read_dir(&target).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for ent in rd {
        let ent = ent.map_err(|e| e.to_string())?;
        let name = ent.file_name().to_string_lossy().to_string();
        let meta = ent.metadata().ok();
        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let size = meta.as_ref().map(|m| m.len() as i64).unwrap_or(0);
        out.push(item_json(&name, alias, sub, is_dir, size));
    }
    Ok(out)
}

async fn browse_http(state: &Arc<AppState>, src: &Value, sub: &str, keyword: &str) -> Result<Vec<Value>, String> {
    let alias = src.get("Alias").and_then(|v| v.as_str()).unwrap_or("");
    let base = src.get("Path").and_then(|v| v.as_str()).unwrap_or("").trim();
    let mut base_url = if base.ends_with('/') { base.to_string() } else { format!("{base}/") };
    if !sub.is_empty() {
        let encoded = sub
            .split('/')
            .map(encode_segment)
            .collect::<Vec<_>>()
            .join("/");
        base_url.push_str(&encoded);
        base_url.push('/');
    }
    let resp = state
        .proxy
        .ctx
        .http
        .get(&base_url)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    if status.as_u16() >= 400 {
        return Err(format!("upstream status {}", status.as_u16()));
    }
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    let body = resp.bytes().await.map_err(|e| e.to_string())?;
    let body = &body[..body.len().min(2 * 1024 * 1024)];
    let trimmed = String::from_utf8_lossy(body);
    let trimmed = trimmed.trim_start();
    if ct.contains("json") || trimmed.starts_with('[') {
        if let Ok(arr) = serde_json::from_slice::<Vec<Value>>(body) {
            let mut out = Vec::new();
            for v in arr {
                match v {
                    Value::String(x) => {
                        if x.is_empty() || x == "." || x == ".." || x.contains('/') {
                            continue;
                        }
                        out.push(item_json(&x, alias, sub, false, 0));
                    }
                    Value::Object(ref m) => {
                        let name = m
                            .get("name")
                            .and_then(|v| v.as_str())
                            .or_else(|| m.get("Name").and_then(|v| v.as_str()))
                            .unwrap_or("");
                        if name.is_empty() {
                            continue;
                        }
                        let mut is_dir = m.get("isDir").and_then(|v| v.as_bool()).unwrap_or(false);
                        if let Some(x) = m.get("IsDir").and_then(|v| v.as_bool()) {
                            is_dir = x;
                        }
                        let size = m
                            .get("size")
                            .and_then(|v| v.as_i64())
                            .or_else(|| m.get("Size").and_then(|v| v.as_i64()))
                            .unwrap_or(0);
                        out.push(item_json(name, alias, sub, is_dir, size));
                    }
                    _ => {}
                }
            }
            // keep matching restored-go: keyword filtering happens in caller
            let _ = keyword;
            return Ok(out);
        }
    }
    // HTML directory listing: parse anchors.
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if let Ok(re) = Regex::new(r#"(?i)href\s*=\s*["']([^"']+)["']"#) {
        let text = String::from_utf8_lossy(body);
        for cap in re.captures_iter(&text) {
            let href_raw = cap.get(1).map(|m| m.as_str()).unwrap_or("").trim();
            if href_raw.is_empty()
                || href_raw.starts_with('#')
                || href_raw.starts_with("javascript:")
                || href_raw.starts_with("http://")
                || href_raw.starts_with("https://")
                || href_raw.starts_with('?')
                || href_raw.starts_with('/')
                || href_raw == "../"
                || href_raw == ".."
            {
                continue;
            }
            let decoded = percent_encoding::percent_decode_str(href_raw)
                .decode_utf8_lossy()
                .to_string();
            let is_dir = decoded.ends_with('/');
            let name = decoded.trim_end_matches('/').to_string();
            if name.is_empty() || name == "." || name == ".." || !seen.insert(name.clone()) {
                continue;
            }
            out.push(item_json(&name, alias, sub, is_dir, 0));
        }
    }
    if out.is_empty() && !sub.is_empty() {
        if let Some(base_name) = FsPath::new(sub).file_name().and_then(|s| s.to_str()) {
            if base_name != "." && base_name != "/" && !base_name.is_empty() {
                let folder = FsPath::new(sub)
                    .parent()
                    .and_then(|p| p.to_str())
                    .unwrap_or("")
                    .to_string();
                let mut it = item_json(base_name, alias, &folder, false, 0);
                if let Some(o) = it.as_object_mut() {
                    o.insert("RelativePath".into(), json!(format!("{alias}/{sub}")));
                }
                out.push(it);
            }
        }
    }
    Ok(out)
}

fn browse_err_response(e: String) -> Response {
    if e.contains("No such file") || e.contains("os error 2") || e.contains("cannot find the path") || e.contains("not found") {
        jr(json!({"msg": "PathNotFound", "ret": 1}))
    } else {
        jr(json!({"msg": e, "ret": 1}))
    }
}

pub async fn icon_sources_list(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let sources = sources_from_cfg(&cfg);
    jr(json!({"ret": 0, "sources": sources}))
}

pub async fn icon_sources_post(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    if !b.is_object() || b.get("_raw").is_some() {
        return jr(json!({"msg": "无效的配置数据", "ret": 1}));
    }
    let alias = b.get("Alias").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if alias.is_empty() {
        return jr(json!({"msg": "AliasRequired", "ret": 1}));
    }
    let src = normalize_source(&b);
    let alias_c = alias.clone();
    let exists = sources_from_cfg(&state.config.snapshot())
        .iter()
        .any(|s| s.get("Alias").and_then(|v| v.as_str()) == Some(alias_c.as_str()));
    if exists {
        return jr(json!({"msg": "IconSourceAliasExists", "ret": 1}));
    }
    let src_c = src;
    let alias_w = alias.clone();
    let res = state
        .config
        .update(move |root| {
            let sec = root
                .as_object_mut()
                .ok_or_else(|| anyhow::anyhow!("bad root"))?
                .entry("iconlib")
                .or_insert_with(|| json!({"sources": [], "logs": []}));
            let arr = sec
                .get_mut("sources")
                .and_then(|v| v.as_array_mut())
                .ok_or_else(|| anyhow::anyhow!("sources missing"))?;
            arr.push(src_c);
            Ok(())
        })
        .await;
    match res {
        Ok(_) => {
            state.logs.info("iconlib", format!("IconSourceSaved {}", alias_w));
            write_icon_lkcf(&state);
            jr(json!({"ret": 0}))
        }
        Err(e) => jr(json!({"msg": format!("{e:#}"), "ret": 1})),
    }
}

pub async fn icon_sources_put(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    if !b.is_object() || b.get("_raw").is_some() {
        return jr(json!({"msg": "无效的配置数据", "ret": 1}));
    }
    let alias = b.get("Alias").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if alias.is_empty() {
        return jr(json!({"msg": "AliasRequired", "ret": 1}));
    }
    let src = normalize_source(&b);
    let alias_c = alias.clone();
    let found = sources_from_cfg(&state.config.snapshot())
        .iter()
        .any(|s| s.get("Alias").and_then(|v| v.as_str()) == Some(alias_c.as_str()));
    if !found {
        return jr(json!({"msg": "IconSourceNotFound", "ret": 1}));
    }
    let src_c = src;
    let alias_w = alias.clone();
    let res = state
        .config
        .update(move |root| {
            let sec = root
                .as_object_mut()
                .ok_or_else(|| anyhow::anyhow!("bad root"))?
                .entry("iconlib")
                .or_insert_with(|| json!({"sources": [], "logs": []}));
            let arr = sec
                .get_mut("sources")
                .and_then(|v| v.as_array_mut())
                .ok_or_else(|| anyhow::anyhow!("sources missing"))?;
            if let Some(pos) = arr
                .iter()
                .position(|x| x.get("Alias").and_then(|v| v.as_str()) == Some(alias_c.as_str()))
            {
                arr[pos] = src_c;
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => {
            state.logs.info("iconlib", format!("IconSourceSaved {}", alias_w));
            write_icon_lkcf(&state);
            jr(json!({"ret": 0}))
        }
        Err(e) => jr(json!({"msg": format!("{e:#}"), "ret": 1})),
    }
}

pub async fn icon_source_get(Path(key): Path<String>, State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    match find_source(&sources_from_cfg(&cfg), &key) {
        Some(s) => jr(json!({"ret": 0, "source": s})),
        None => jr(json!({"msg": "IconSourceNotFound", "ret": 1})),
    }
}

pub async fn icon_source_delete(Path(key): Path<String>, State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let sources = sources_from_cfg(&cfg);
    if find_source(&sources, &key).is_none() {
        return jr(json!({"msg": "IconSourceNotFound", "ret": 1}));
    }
    if key == "default_http" {
        return jr(json!({"msg": "DefaultSourceCannotDelete", "ret": 1}));
    }
    let key_c = key.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root
                .pointer_mut("/iconlib/sources")
                .and_then(|v| v.as_array_mut())
            {
                arr.retain(|x| x.get("Alias").and_then(|v| v.as_str()) != Some(key_c.as_str()));
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => {
            state.logs.info("iconlib", format!("IconSourceDeleted {}", key));
            write_icon_lkcf(&state);
            jr(json!({"ret": 0}))
        }
        Err(e) => jr(json!({"msg": format!("{e:#}"), "ret": 1})),
    }
}

pub async fn icon_source_enable(
    Path((key, enabled)): Path<(String, String)>,
    State(state): State<Arc<AppState>>,
) -> Response {
    if enabled != "true" && enabled != "false" {
        return jr(json!({"msg": "IconSourceNotFound", "ret": 2}));
    }
    let enable_bool = enabled == "true";
    let cfg = state.config.snapshot();
    let sources = sources_from_cfg(&cfg);
    if find_source(&sources, &key).is_none() {
        return jr(json!({"msg": "IconSourceNotFound", "ret": 1}));
    }
    let key_c = key.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root
                .pointer_mut("/iconlib/sources")
                .and_then(|v| v.as_array_mut())
            {
                if let Some(s) = arr
                    .iter_mut()
                    .find(|x| x.get("Alias").and_then(|v| v.as_str()) == Some(key_c.as_str()))
                {
                    if let Some(o) = s.as_object_mut() {
                        o.insert("Enable".into(), json!(enable_bool));
                    }
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => {
            state.logs.info(
                "iconlib",
                format!("IconSourceEnable {}={}", key, if enable_bool { "true" } else { "false" }),
            );
            write_icon_lkcf(&state);
            jr(json!({"ret": 0}))
        }
        Err(e) => jr(json!({"msg": format!("{e:#}"), "ret": 1})),
    }
}

pub async fn icon_browse(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let raw_path = q(&uri, "path").unwrap_or_default();
    let mut source = q(&uri, "source").unwrap_or_default();
    let mut rel = raw_path.clone();
    if source.is_empty() && !raw_path.trim().is_empty() {
        let (a, b) = split_browse_path(&raw_path);
        source = a;
        rel = b;
    }
    if source.trim().is_empty() {
        return jr(json!({"msg": "IconSourceNotFound", "ret": 1}));
    }
    let sub = rel.trim().trim_matches('/').to_string();
    let keyword = q(&uri, "keyword").unwrap_or_default().trim().to_lowercase();
    let page = q(&uri, "page").and_then(|v| v.parse::<usize>().ok()).unwrap_or(1).max(1);
    let page_size = q(&uri, "pageSize").and_then(|v| v.parse::<usize>().ok()).unwrap_or(50).max(1);
    let cfg = state.config.snapshot();
    let sources = sources_from_cfg(&cfg);
    let Some(src) = find_source(&sources, &source) else {
        return jr(json!({"msg": "IconSourceNotFound", "ret": 1}));
    };
    if !src.get("Enable").and_then(|v| v.as_bool()).unwrap_or(true) {
        return jr(json!({"msg": "IconSourceDisabled", "ret": 1}));
    }
    let typ = src.get("Type").and_then(|v| v.as_str()).unwrap_or("http").to_lowercase();
    let items = match typ.as_str() {
        "local" | "file" | "directory" => match browse_local(&src, &sub).await {
            Ok(v) => v,
            Err(e) => return browse_err_response(e),
        },
        "http" | "https" | "webdav" => match browse_http(&state, &src, &sub, &keyword).await {
            Ok(v) => v,
            Err(e) => return jr(json!({"msg": e, "ret": 1})),
        },
        _ => return jr(json!({"msg": "IconSourceTypeUnsupported", "ret": 1})),
    };
    let items = sort_and_filter(items, &keyword);
    jr(paginate(items, page, page_size))
}

pub async fn icon_proxy(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let full = q(&uri, "path").unwrap_or_default().trim().to_string();
    if full.is_empty() {
        return bad_request(json!({"msg": "PathRequired", "ret": 1}));
    }
    let mut alias = String::new();
    let mut rel = String::new();
    if let Some(src_q) = q(&uri, "source").filter(|s| !s.is_empty()) {
        alias = src_q;
        rel = full
            .strip_prefix(format!("{alias}/").as_str())
            .unwrap_or(&full)
            .trim_matches('/')
            .to_string();
    } else {
        let (a, b) = split_browse_path(&full);
        alias = a;
        rel = b.trim_matches('/').to_string();
    }
    if alias.is_empty() || rel.is_empty() {
        return bad_request(json!({"msg": "PathRequired", "ret": 1}));
    }
    let cfg = state.config.snapshot();
    let sources = sources_from_cfg(&cfg);
    let Some(src) = find_source(&sources, &alias) else {
        return jr(json!({"msg": "IconSourceNotFound", "ret": 1}));
    };
    if !src.get("Enable").and_then(|v| v.as_bool()).unwrap_or(true) {
        return jr(json!({"msg": "IconSourceDisabled", "ret": 1}));
    }
    let typ = src.get("Type").and_then(|v| v.as_str()).unwrap_or("http").to_lowercase();
    let base = src.get("Path").and_then(|v| v.as_str()).unwrap_or("").trim();
    let data_res: Result<Vec<u8>, String> = match typ.as_str() {
        "local" | "file" | "directory" => {
            let target = safe_under_root(FsPath::new(base), &rel);
            match target {
                Ok(p) => std::fs::read(&p).map_err(|e| e.to_string()),
                Err(e) => Err(e),
            }
        }
        "http" | "https" | "webdav" => {
            let mut u = if base.ends_with('/') { base.to_string() } else { format!("{base}/") };
            let encoded = rel
                .trim_start_matches('/')
                .split('/')
                .map(encode_segment)
                .collect::<Vec<_>>()
                .join("/");
            u.push_str(&encoded);
            match state.proxy.ctx.http.get(&u).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.as_u16() >= 400 {
                        Err(format!("upstream status {}", status.as_u16()))
                    } else {
                        resp.bytes()
                            .await
                            .map(|b| b.iter().take(16 * 1024 * 1024).copied().collect::<Vec<u8>>())
                            .map_err(|e| e.to_string())
                    }
                }
                Err(e) => Err(e.to_string()),
            }
        }
        _ => Err("IconSourceTypeUnsupported".into()),
    };
    let data = match data_res {
        Ok(d) => d,
        Err(e) => {
            state.logs.error("iconlib", format!("IconFetchFailed {}: {}", full, e));
            return jr(json!({"msg": e, "ret": 1}));
        }
    };
    state.logs.info("iconlib", format!("IconFetched {}", full));
    let ct = content_type_for(&rel);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, ct)
        .header(header::CACHE_CONTROL, "public, max-age=3600")
        .body(Body::from(data))
        .unwrap()
}

fn write_icon_lkcf(state: &AppState) {
    let snap = state.config.snapshot();
    let data = json!({
        "IconSourceList": snap.value.pointer("/iconlib/sources").cloned().unwrap_or_else(|| json!([])),
    });
    if let Ok(plain) = serde_json::to_vec_pretty(&data) {
        let _ = crate::ssl::write_lkcf_file(&state.data_dir.join("lucky_iconlib.lkcf"), &plain);
    }
}

pub async fn icon_logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let page = q(&uri, "page").and_then(|v| v.parse::<usize>().ok()).unwrap_or(1).max(1);
    let page_size = q(&uri, "pageSize").and_then(|v| v.parse::<usize>().ok()).unwrap_or(10).max(1);
    let mut entries = state.logs.list_module("iconlib", 5000);
    entries.reverse();
    let total = entries.len();
    let start = ((page - 1) * page_size).min(total);
    let end = (start + page_size).min(total);
    let logs: Value = if end > start {
        Value::Array(
            entries[start..end]
                .iter()
                .map(|e| {
                    json!({
                        "LogContent": e.message,
                        "LogTime": e.time,
                        "ShowTime": false,
                        "Level": e.level,
                    })
                })
                .collect(),
        )
    } else {
        Value::Null
    };
    jr(json!({"logs": logs, "page": page, "pageSize": page_size, "ret": 0, "total": total}))
}
