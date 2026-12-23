//! HTTP dispatch for the full LogsCenter API surface.
use crate::api::q;
use crate::logscenter::{DownloadResponse, ExportResponse};
use crate::state::AppState;
use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

fn lc_json(v: Value) -> Response {
    (StatusCode::OK, Json(v)).into_response()
}

fn plain_404() -> Response {
    (StatusCode::NOT_FOUND, "Are you ok？\n").into_response()
}

fn parse_params(uri: &Uri) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some(query) = uri.query() {
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            out.insert(k.into_owned(), v.into_owned());
        }
    }
    out
}

fn find_sub(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from > hay.len() { return None; }
    hay[from..].windows(needle.len()).position(|w| w == needle).map(|i| i + from)
}

fn parse_multipart(content_type: &str, body: &[u8]) -> Result<(HashMap<String, String>, Option<Vec<u8>>), ()> {
    let mut boundary = String::new();
    for part in content_type.split(';') {
        let p = part.trim();
        if let Some(v) = p.strip_prefix("boundary=") {
            boundary = v.trim_matches('"').to_string();
        }
    }
    if boundary.is_empty() { return Err(()); }
    let delim = format!("--{}", boundary).into_bytes();
    let mut fields = HashMap::new();
    let mut file: Option<Vec<u8>> = None;
    let mut pos = 0usize;
    let first = find_sub(body, &delim, 0).ok_or(())?;
    pos = first + delim.len();
    loop {
        if pos >= body.len() { break; }
        if body[pos..].starts_with(b"--") { break; }
        let next = find_sub(body, &delim, pos).ok_or(())?;
        let mut seg = &body[pos..next];
        if seg.starts_with(b"--") { break; }
        if seg.starts_with(b"\r\n") { seg = &seg[2..]; }
        if seg.ends_with(b"\r\n") { seg = &seg[..seg.len() - 2]; }
        let hdr_end = find_sub(seg, b"\r\n\r\n", 0).ok_or(())?;
        let headers = String::from_utf8_lossy(&seg[..hdr_end]);
        let content = &seg[hdr_end + 4..];
        let mut name = String::new();
        let mut filename: Option<String> = None;
        for line in headers.lines() {
            if line.to_ascii_lowercase().starts_with("content-disposition:") {
                for item in line.split(';') {
                    let t = item.trim();
                    if let Some(v) = t.strip_prefix("name=") {
                        name = v.trim_matches('"').to_string();
                    } else if let Some(v) = t.strip_prefix("filename=") {
                        filename = Some(v.trim_matches('"').to_string());
                    }
                }
            }
        }
        if name == "file" || filename.is_some() {
            file = Some(content.to_vec());
        } else if !name.is_empty() {
            fields.insert(name, String::from_utf8_lossy(content).to_string());
        }
        pos = next + delim.len();
    }
    Ok((fields, file))
}

fn binary_response(content_type: &str, disposition: Option<String>, data: Vec<u8>) -> Response {
    let mut builder = Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, content_type);
    if let Some(d) = disposition {
        if let Ok(hv) = HeaderValue::from_str(&d) {
            builder = builder.header(header::CONTENT_DISPOSITION, hv);
        }
    }
    builder.body(Body::from(data)).unwrap_or_else(|_| plain_404())
}

pub async fn dispatch(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let content_type = req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let body = match to_bytes(req.into_body(), 128 * 1024 * 1024).await {
        Ok(b) => b.to_vec(),
        Err(_) => Vec::new(),
    };
    let raw_path = uri.path().to_string();
    let mut path = raw_path.strip_prefix("/lucky").unwrap_or(&raw_path).to_string();
    // axum::Router::nest strips the /api (or /lucky/api) prefix from req.uri().
    if path.starts_with("/logscenter") {
        path = format!("/api{}", path);
    }
    let prefix = "/api/logscenter";
    if !path.starts_with(prefix) {
        return plain_404();
    }
    let rest = path[prefix.len()..].to_string();
    let params = parse_params(&uri);
    let mgr = &state.logscenter;
    let g = |k: &str| params.get(k).map(|s| s.as_str()).unwrap_or("");

    if rest == "/config" {
        return match method {
            Method::GET => lc_json(mgr.config_get()),
            Method::PUT | Method::POST => lc_json(mgr.config_put(&body)),
            _ => plain_404(),
        };
    }
    if rest == "/stats" && method == Method::GET {
        return lc_json(mgr.stats());
    }
    if rest == "/locations" {
        return match method {
            Method::GET => lc_json(mgr.locations_get()),
            Method::POST => lc_json(mgr.location_create(&body)),
            _ => plain_404(),
        };
    }
    if rest == "/locations/validate" {
        return if method == Method::POST { lc_json(mgr.location_validate(&body)) } else { plain_404() };
    }
    if let Some(key_raw) = rest.strip_prefix("/locations/") {
        if key_raw.is_empty() || key_raw.contains('/') {
            return plain_404();
        }
        let key = percent_encoding::percent_decode_str(key_raw).decode_utf8_lossy().to_string();
        return match method {
            Method::PUT => lc_json(mgr.location_update(&key, &body)),
            Method::DELETE => lc_json(mgr.location_delete(&key)),
            _ => plain_404(),
        };
    }
    if rest == "/streams" {
        return if method == Method::GET { lc_json(mgr.streams_list(&params)) } else { plain_404() };
    }
    if rest == "/stream" {
        return match method {
            Method::GET => lc_json(mgr.stream_get(g("stream"))),
            Method::DELETE => lc_json(mgr.stream_delete(&body)),
            _ => plain_404(),
        };
    }
    if rest == "/stream/settings" {
        return if method == Method::PUT { lc_json(mgr.stream_settings(&body)) } else { plain_404() };
    }
    if rest == "/stream/local-files" {
        return if method == Method::DELETE { lc_json(mgr.stream_local_files_delete(&body)) } else { plain_404() };
    }
    if rest == "/local-path-files" {
        return if method == Method::DELETE { lc_json(mgr.local_path_files_delete(&body)) } else { plain_404() };
    }
    if rest == "/query" {
        return if method == Method::GET { lc_json(mgr.query(&params)) } else { plain_404() };
    }
    if rest == "/export" {
        if method != Method::GET { return plain_404(); }
        return match mgr.export_get(&params) {
            ExportResponse::Json(v) => lc_json(v),
            ExportResponse::Ndjson(data) => binary_response("application/x-ndjson", Some("attachment; filename=\"logs.ndjson\"; filename*=UTF-8''logs.ndjson".into()), data),
        };
    }
    if rest == "/cleanup" {
        return if method == Method::POST { lc_json(mgr.cleanup(&body)) } else { plain_404() };
    }
    if rest == "/storage" {
        return if method == Method::GET { lc_json(mgr.storage_get(&params)) } else { plain_404() };
    }
    if rest == "/storage/jobs" {
        return if method == Method::GET { lc_json(mgr.storage_jobs()) } else { plain_404() };
    }
    if rest == "/storage/operations" {
        return if method == Method::POST { lc_json(mgr.storage_operations(&body)) } else { plain_404() };
    }
    if rest == "/backup/export" {
        return if method == Method::POST { lc_json(mgr.backup_export(&body)) } else { plain_404() };
    }
    if rest == "/backup/import" {
        if method != Method::POST { return plain_404(); }
        return match parse_multipart(&content_type, &body) {
            Ok((fields, file)) => {
                let key = fields.get("locationKey").cloned().unwrap_or_default();
                lc_json(mgr.backup_import(&key, file.unwrap_or_default()))
            }
            Err(_) => lc_json(json!({"msg": "无效的上传请求", "ret": 1})),
        };
    }
    if rest == "/backup/jobs" {
        return plain_404();
    }
    if let Some(jrest) = rest.strip_prefix("/backup/jobs/") {
        if jrest.is_empty() { return plain_404(); }
        if let Some(id_raw) = jrest.strip_suffix("/download") {
            if method != Method::GET { return plain_404(); }
            let id = percent_encoding::percent_decode_str(id_raw).decode_utf8_lossy().to_string();
            return match mgr.backup_job_download(&id) {
                DownloadResponse::Json(v) => lc_json(v),
                DownloadResponse::Zip(name, data) => binary_response("application/zip", Some(format!("attachment; filename=\"{}\"; filename*=UTF-8''{}", name, name)), data),
            };
        }
        if let Some(id_raw) = jrest.strip_suffix("/cancel") {
            if method != Method::POST { return plain_404(); }
            let id = percent_encoding::percent_decode_str(id_raw).decode_utf8_lossy().to_string();
            return lc_json(mgr.backup_job_delete(&id));
        }
        if jrest.contains('/') { return plain_404(); }
        let id = percent_encoding::percent_decode_str(jrest).decode_utf8_lossy().to_string();
        return match method {
            Method::GET => lc_json(mgr.backup_job_get(&id)),
            Method::DELETE => lc_json(mgr.backup_job_delete(&id)),
            _ => plain_404(),
        };
    }
    plain_404()
}
