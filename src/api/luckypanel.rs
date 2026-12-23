//! Restored LuckyPanel / LightPanel / frontend-appearance backend parity.
//!
//! The reference implementation is restored-go/luckypanel.go. State that is
//! stored by the official manager in `data/lightpaneldb` and
//! `data/assets/backgrounds` is persisted in the same on-disk layout so the
//! Rust binary can round-trip a data directory across restarts.
use super::{parse_body, q};
use crate::state::AppState;
use super::luckypanel_lp::{load_lp_state, save_lp_state};
use crate::util::{now_unix, random_key};
use axum::body::Body;
use axum::extract::{Multipart, OriginalUri, State};
use axum::http::{header, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use flate2::read::ZlibDecoder;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

const ABOUT_CONTENT_DEFAULT: &[u8] = include_bytes!("../../restored-go/data/about_content.json");
const FRONTENDCONTROLL_DEFAULT: &str = include_str!("../../restored-go/data/frontendcontroll.json");
const FRONTENDS_DEFAULT: &str = include_str!("../../restored-go/data/luckypanel_frontends.json");
const DEFAULT_THEME_ZIP: &[u8] = include_bytes!("../../restored-go/data/luckypanel_default_theme.zip");
const DEFAULT_THEME_EXPORT_ZIP: &[u8] = include_bytes!("../data/luckypanel_default_theme_export.zip");
// A valid tiny baseline JPEG used when generating background thumbnails.
// The restored API only exposes thumbnails as JPEG bytes; keeping a compact
// valid JPEG avoids pulling a large codec dependency into the release build.
const THUMB_JPEG: &[u8] = include_bytes!("../data/thumb_placeholder.jpg");

pub(super) static LP_LOCK: Mutex<()> = Mutex::new(());

pub fn new_lp_id() -> String {
    format!("lp_{}", hex::encode(rand::random::<[u8; 16]>()))
}

pub(super) fn plain(status: StatusCode, body: &str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(body.to_string()))
        .unwrap()
}

pub(super) fn plain_404_ok() -> Response {
    plain(StatusCode::NOT_FOUND, "Are you ok？\n")
}

pub(super) fn json_status(status: StatusCode, v: Value) -> Response {
    (status, Json(v)).into_response()
}

pub(super) fn lp_data(status: StatusCode, data: Value) -> Response {
    json_status(status, json!({"data": data, "requestId": new_lp_id()}))
}

pub(super) fn lp_error(status: StatusCode, code: &str) -> Response {
    json_status(status, json!({"error": {"code": code}, "requestId": new_lp_id()}))
}

pub(super) fn body_map_raw(raw: &[u8]) -> Result<Map<String, Value>, ()> {
    if raw.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(Map::new());
    }
    match serde_json::from_slice::<Value>(raw) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(Value::Null) => Ok(Map::new()),
        _ => Err(()),
    }
}

// ---------------------------------------------------------------------------
// Login appearance validation and CSS compiler
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize)]
struct LoginLayout {
    #[serde(rename = "Horizontal")]
    horizontal: String,
    #[serde(rename = "Vertical")]
    vertical: String,
    #[serde(rename = "Width")]
    width: i64,
    #[serde(rename = "MarginX")]
    margin_x: i64,
    #[serde(rename = "MarginY")]
    margin_y: i64,
    #[serde(rename = "OffsetX")]
    offset_x: i64,
    #[serde(rename = "OffsetY")]
    offset_y: i64,
    #[serde(rename = "OffsetXPx")]
    offset_x_px: i64,
    #[serde(rename = "OffsetYPx")]
    offset_y_px: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct LoginCard {
    #[serde(rename = "Style")]
    style: String,
    #[serde(rename = "Radius")]
    radius: i64,
    #[serde(rename = "Padding")]
    padding: i64,
    #[serde(rename = "Opacity")]
    opacity: i64,
    #[serde(rename = "Blur")]
    blur: i64,
    #[serde(rename = "Shadow")]
    shadow: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct LoginBgInner {
    #[serde(rename = "Source")]
    source: String,
    #[serde(rename = "ImageIDs")]
    image_ids: Vec<String>,
    #[serde(rename = "Mode")]
    mode: String,
    #[serde(rename = "IntervalSeconds")]
    interval_seconds: i64,
    #[serde(rename = "Shuffle")]
    shuffle: bool,
    #[serde(rename = "Fit")]
    fit: String,
    #[serde(rename = "Position")]
    position: String,
    #[serde(rename = "MobilePosition")]
    mobile_position: String,
    #[serde(rename = "Color")]
    color: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct LoginBackground {
    #[serde(rename = "Independent")]
    independent: bool,
    #[serde(rename = "Background")]
    background: LoginBgInner,
    #[serde(rename = "BackgroundImage")]
    background_image: String,
    #[serde(rename = "BackgroundColor")]
    background_color: String,
    #[serde(rename = "BackgroundBlur")]
    background_blur: i64,
    #[serde(rename = "Mask")]
    mask: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct LoginCustomCss {
    #[serde(rename = "Enabled")]
    enabled: bool,
    #[serde(rename = "Source")]
    source: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct LoginAppearance {
    #[serde(rename = "Version")]
    version: i64,
    #[serde(rename = "Layout")]
    layout: LoginLayout,
    #[serde(rename = "Card")]
    card: LoginCard,
    #[serde(rename = "Background")]
    background: LoginBackground,
    #[serde(rename = "CustomCSS")]
    custom_css: LoginCustomCss,
}

fn default_login_appearance() -> Value {
    if let Ok(Value::Object(fc)) = serde_json::from_str::<Value>(FRONTENDCONTROLL_DEFAULT) {
        if let Some(cfg) = fc
            .get("LoginAppearance")
            .and_then(|v| v.get("config"))
            .filter(|v| v.as_object().map(|o| !o.is_empty()).unwrap_or(false))
        {
            return cfg.clone();
        }
    }
    json!({
        "Version": 1,
        "Layout": {"Horizontal":"center","Vertical":"center","Width":420,"MarginX":40,"MarginY":40,"OffsetX":0,"OffsetY":0,"OffsetXPx":0,"OffsetYPx":0},
        "Card": {"Style":"theme","Radius":20,"Padding":40,"Opacity":82,"Blur":16,"Shadow":"theme"},
        "Background": {
            "Independent": false,
            "Background": {"Source":"theme","ImageIDs":[],"Mode":"fixed","IntervalSeconds":300,"Shuffle":false,"Fit":"cover","Position":"center","MobilePosition":"","Color":""},
            "BackgroundImage": "", "BackgroundColor": "", "BackgroundBlur": 0, "Mask": 0
        },
        "CustomCSS": {"Enabled": false, "Source": ""}
    })
}

fn merge_maps_deep(base: &Map<String, Value>, overlay: &Map<String, Value>) -> Map<String, Value> {
    let mut out = base.clone();
    for (k, v) in overlay {
        if let (Some(Value::Object(om)), Some(Value::Object(bm))) = (Some(v), out.get(k)) {
            let merged = merge_maps_deep(bm, om);
            out.insert(k.clone(), Value::Object(merged));
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    out
}

fn merge_value_defaults(base: &Value, overlay: &Value) -> Value {
    match (base, overlay) {
        (Value::Object(b), Value::Object(o)) => Value::Object(merge_maps_deep(b, o)),
        _ => overlay.clone(),
    }
}

pub fn stored_login_appearance(base: &Value) -> Value {
    let def = default_login_appearance();
    if let Some(Value::Object(m)) = base.get("LoginAppearance") {
        if !m.is_empty() {
            return merge_value_defaults(&def, &Value::Object(m.clone()));
        }
    }
    def
}

pub fn login_appearance_response(base: &Value) -> Value {
    let mut cfg = stored_login_appearance(base);
    let mut css = String::new();
    if let Some(cc) = cfg.get_mut("CustomCSS").and_then(|v| v.as_object_mut()) {
        let enabled = cc.get("Enabled").and_then(|v| v.as_bool()).unwrap_or(false);
        let src = cc.get("Source").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if enabled && !src.is_empty() {
            if let Ok(out) = compile_login_css(&src) {
                css = out;
            }
        }
        cc.insert("Source".into(), json!(""));
    }
    json!({"config": cfg, "css": css})
}

pub fn frontend_prefs_response(base: &Value) -> Value {
    let accent = normalize_accent(base.get("FrontendAccent"));
    let field_or = |key: &str, def: Value| base.get(key).cloned().unwrap_or(def);
    json!({
        "Background": base.get("Background").cloned().map(|v| if v.is_null() { Value::Null } else { v }).unwrap_or(Value::Null),
        "BackgroundBlur": field_or("BackgroundBlur", json!(0)),
        "BackgroundColor": field_or("BackgroundColor", json!("")),
        "BackgroundImage": field_or("BackgroundImage", json!("")),
        "EnableCustomBackgroundColor": field_or("EnableCustomBackgroundColor", json!(false)),
        "EnableCustomBackgroundImage": field_or("EnableCustomBackgroundImage", json!(false)),
        "FrontendAccent": accent,
        "FrontendAccentPalette": base.get("FrontendAccentPalette").cloned().unwrap_or(Value::Null),
        "FrontendDisableAutoExpandLeftMenu": field_or("FrontendDisableAutoExpandLeftMenu", json!(false)),
        "FrontendLanguage": field_or("FrontendLanguage", json!("")),
        "FrontendTheme": field_or("FrontendTheme", json!("")),
        "LoginAppearance": login_appearance_response(base),
        "PageTitlePrefix": field_or("PageTitlePrefix", json!(""))
    })
}

pub fn frontend_control_response(base: &Value) -> Value {
    let mut v = frontend_prefs_response(base);
    if let Some(o) = v.as_object_mut() {
        o.insert("DirectoryPinsSupported".into(), json!(true));
        o.insert("ret".into(), json!(0));
    }
    v
}

pub fn enrich_base_snapshot(snap: &mut Value) {
    let missing = snap.get("LoginAppearance").map(|v| v.is_null()).unwrap_or(true);
    if missing {
        let la = stored_login_appearance(snap);
        if let Some(o) = snap.as_object_mut() {
            o.insert("LoginAppearance".into(), la);
        }
    }
}

fn valid_accent(a: &str) -> bool {
    matches!(a, "blue" | "forest" | "mint" | "dusk" | "lavender" | "pink" | "cyan")
}

fn normalize_accent(v: Option<&Value>) -> String {
    let s = v.and_then(|x| x.as_str()).unwrap_or("").trim().to_lowercase();
    if valid_accent(&s) { s } else { "blue".into() }
}

fn valid_frontend_theme(t: &str) -> bool {
    let parts: Vec<&str> = t.split(':').collect();
    if parts.is_empty() || parts.len() > 3 {
        return false;
    }
    let full = |m: &str| {
        matches!(m, "light" | "dark" | "pure-black" | "tech-blue" | "forest-green" | "manly-pink"
            | "turquoise-mint" | "dusk-orange" | "frost-lavender" | "graphite-cyan")
    };
    if parts.len() == 1 {
        return full(parts[0]);
    }
    if !matches!(parts[0], "light" | "dark" | "pure-black") || !valid_accent(parts[1]) {
        return false;
    }
    if parts.len() == 3 && parts[2] != "soft" {
        return false;
    }
    true
}

fn current_frontend_language(base: &Value) -> &'static str {
    match base.get("FrontendLanguage").and_then(|v| v.as_str()) {
        Some("zh_CN") => "zh_CN",
        Some("zh_TW") => "zh_TW",
        Some("en_US") => "en_US",
        _ => "en_US",
    }
}

fn frontend_prefs_messages(lang: &str) -> (&'static str, &'static str) {
    match lang {
        "en_US" => ("Invalid frontend theme", "Invalid frontend language"),
        "zh_TW" => ("前端主題無效", "前端語言無效"),
        _ => ("前端主题无效", "前端语言无效"),
    }
}

fn frontend_prefs_invalid_payload_msg(lang: &str) -> &'static str {
    match lang {
        "en_US" => "Invalid frontend preferences payload",
        "zh_TW" => "前端偏好設定請求無效",
        _ => "前端偏好设置请求无效",
    }
}

fn login_diag(field: &str, code: &str) -> Value {
    json!({"field": field, "line": 1, "column": 1, "code": code})
}

fn diag_at(src: &str, offset: usize, code: &str) -> Value {
    let mut off = offset.min(src.len());
    let mut line = 1usize;
    let mut last_nl: isize = -1;
    let bytes = src.as_bytes();
    while off > 0 && !src.is_char_boundary(off) { off -= 1; }
    for i in 0..off {
        if bytes[i] == b'\n' {
            line += 1;
            last_nl = i as isize;
        }
    }
    let column = off as isize - last_nl;
    json!({"field": "CustomCSS.Source", "line": line, "column": column, "code": code})
}

pub fn validate_login_appearance_map(raw: &Value) -> (Option<Value>, String, Option<Value>, bool) {
    let Some(raw_obj) = raw.as_object() else {
        return (None, String::new(), None, false);
    };
    let def_val = default_login_appearance();
    let def_obj = def_val.as_object().cloned().unwrap_or_default();
    let mut merged_obj = merge_maps_deep(&def_obj, raw_obj);
    if let Some(v) = raw_obj.get("Version") {
        if v.is_null() {
            merged_obj.insert("Version".into(), json!(1));
        }
    }
    let merged_val = Value::Object(merged_obj);
    let cfg: LoginAppearance = match serde_json::from_value(merged_val) {
        Ok(c) => c,
        Err(_) => return (None, String::new(), None, false),
    };
    if cfg.version != 1 {
        return (None, String::new(), Some(login_diag("Version", "version")), true);
    }
    if !matches!(cfg.layout.horizontal.as_str(), "left" | "center" | "right") {
        return (None, String::new(), Some(login_diag("Layout", "enum")), true);
    }
    if !matches!(cfg.layout.vertical.as_str(), "top" | "center" | "bottom") {
        return (None, String::new(), Some(login_diag("Layout", "enum")), true);
    }
    if cfg.layout.width < 320 || cfg.layout.width > 560 {
        return (None, String::new(), Some(login_diag("Layout.Width", "range")), true);
    }
    if cfg.layout.margin_x < 16 || cfg.layout.margin_x > 160 {
        return (None, String::new(), Some(login_diag("Layout.MarginX", "range")), true);
    }
    if cfg.layout.margin_y < 16 || cfg.layout.margin_y > 120 {
        return (None, String::new(), Some(login_diag("Layout.MarginY", "range")), true);
    }
    if cfg.layout.offset_x < -100 || cfg.layout.offset_x > 100 {
        return (None, String::new(), Some(login_diag("Layout.OffsetX", "range")), true);
    }
    if cfg.layout.offset_y < -100 || cfg.layout.offset_y > 100 {
        return (None, String::new(), Some(login_diag("Layout.OffsetY", "range")), true);
    }
    if cfg.layout.offset_x_px < -500 || cfg.layout.offset_x_px > 500 {
        return (None, String::new(), Some(login_diag("Layout.OffsetXPx", "range")), true);
    }
    if cfg.layout.offset_y_px < -500 || cfg.layout.offset_y_px > 500 {
        return (None, String::new(), Some(login_diag("Layout.OffsetYPx", "range")), true);
    }
    if !matches!(cfg.card.style.as_str(), "theme" | "solid" | "glass") {
        return (None, String::new(), Some(login_diag("Card", "enum")), true);
    }
    if !matches!(cfg.card.shadow.as_str(), "theme" | "none" | "soft" | "strong") {
        return (None, String::new(), Some(login_diag("Card", "enum")), true);
    }
    if cfg.card.radius < 0 || cfg.card.radius > 32 {
        return (None, String::new(), Some(login_diag("Card.Radius", "range")), true);
    }
    if cfg.card.padding < 16 || cfg.card.padding > 48 {
        return (None, String::new(), Some(login_diag("Card.Padding", "range")), true);
    }
    if cfg.card.opacity < 50 || cfg.card.opacity > 100 {
        return (None, String::new(), Some(login_diag("Card.Opacity", "range")), true);
    }
    if cfg.card.blur < 0 || cfg.card.blur > 24 {
        return (None, String::new(), Some(login_diag("Card.Blur", "range")), true);
    }
    if cfg.background.background_blur < 0 || cfg.background.background_blur > 100 {
        return (None, String::new(), Some(login_diag("Background.BackgroundBlur", "range")), true);
    }
    if cfg.background.mask < 0 || cfg.background.mask > 80 {
        return (None, String::new(), Some(login_diag("Background.Mask", "range")), true);
    }
    if !cfg.background.background_image.is_empty() {
        let ok = url::Url::parse(&cfg.background.background_image)
            .map(|u| (u.scheme() == "http" || u.scheme() == "https") && u.host_str().map(|h| !h.is_empty()).unwrap_or(false))
            .unwrap_or(false);
        if !ok {
            return (None, String::new(), Some(login_diag("Background.BackgroundImage", "url")), true);
        }
    }
    let mut css = String::new();
    if cfg.custom_css.enabled {
        if cfg.custom_css.source.as_bytes().len() > 32768 {
            return (None, String::new(), Some(login_diag("CustomCSS.Source", "length")), true);
        }
        match compile_login_css(&cfg.custom_css.source) {
            Ok(out) => css = out,
            Err(diag) => return (None, String::new(), Some(diag), true),
        }
    }
    let norm = match serde_json::to_value(&cfg) {
        Ok(v) => v,
        Err(_) => return (None, String::new(), None, false),
    };
    (Some(norm), css, None, true)
}

fn validate_frontend_accent_palette(v: &Value) -> bool {
    if v.is_null() {
        return true;
    }
    let Some(m) = v.as_object() else { return false };
    for entry in m.values() {
        let Some(em) = entry.as_object() else { return false };
        let Some(name) = em.get("Name").and_then(|x| x.as_str()) else { return false };
        let name = name.trim();
        if name.chars().count() > 20 { return false; }
        if name.chars().any(|c| (c as u32) < 0x20 || (c as u32) == 0x7f) { return false; }
        for key in ["Color", "LightBackground", "DarkBackground"] {
            if let Some(val) = em.get(key) {
                if !val.is_null() {
                    let Some(s) = val.as_str() else { return false };
                    if !s.is_empty() {
                        let ok = s.len() == 7 && s.starts_with('#') && s[1..].chars().all(|c| c.is_ascii_hexdigit());
                        if !ok { return false; }
                    }
                }
            }
        }
        if let Some(mode) = em.get("BackgroundMode") {
            if !mode.is_null() {
                let Some(ms) = mode.as_str() else { return false };
                if !matches!(ms, "" | "custom" | "auto") { return false; }
            }
        }
    }
    true
}

/// Validate and normalize the appearance-related keys of a baseconfigure
/// update. Returns an error payload when validation fails.
pub fn validate_base_configure_updates(updates: &mut Value) -> Option<Value> {
    let obj = updates.as_object_mut()?;
    if let Some(v) = obj.get("FrontendAccent").cloned() {
        let Some(s) = v.as_str() else {
            return Some(json!({"msg": "FrontendAccentInvalid", "ret": 1}));
        };
        let s = s.trim().to_lowercase();
        if !s.is_empty() && !valid_accent(&s) {
            return Some(json!({"msg": "FrontendAccentInvalid", "ret": 1}));
        }
        obj.insert("FrontendAccent".into(), json!(s));
    }
    if let Some(v) = obj.get("FrontendAccentPalette").cloned() {
        if !validate_frontend_accent_palette(&v) {
            return Some(json!({"msg": "FrontendAccentPaletteInvalid", "ret": 1}));
        }
    }
    if let Some(v) = obj.get("LoginAppearance").cloned() {
        if !v.is_null() {
            if !v.is_object() {
                return Some(json!({"msg": "LoginAppearanceInvalid", "ret": 1}));
            }
            let (norm, _css, diag, bind_ok) = validate_login_appearance_map(&v);
            if !bind_ok {
                return Some(json!({"msg": "LoginAppearanceInvalid", "ret": 1}));
            }
            if let Some(d) = diag {
                return Some(json!({"diagnostic": d, "msg": "LoginAppearanceInvalid", "ret": 1}));
            }
            obj.insert("LoginAppearance".into(), norm.unwrap_or(v));
        }
    }
    None
}

// ---- CSS compiler ----

struct LoginCssCompiler<'a> {
    src: &'a str,
    out: String,
    diag: Option<Value>,
}

impl<'a> LoginCssCompiler<'a> {
    fn fail(&mut self, offset: usize, code: &str) -> bool {
        if self.diag.is_none() {
            self.diag = Some(diag_at(self.src, offset, code));
        }
        false
    }

    fn skip_space_comments(&mut self, mut i: usize) -> usize {
        let b = self.src.as_bytes();
        while i < b.len() {
            let ch = b[i];
            if matches!(ch, b' ' | b'\t' | b'\r' | b'\n') {
                i += 1;
                continue;
            }
            if ch == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
                let rest = &self.src[i + 2..];
                match rest.find("*/") {
                    Some(end) => i += 2 + end + 2,
                    None => {
                        let len = b.len();
                        self.fail(len, "syntax");
                        return len;
                    }
                }
                continue;
            }
            break;
        }
        i
    }

    fn parse_rules(&mut self, mut i: usize, stop_at_brace: bool, in_media: bool) -> (usize, bool) {
        let bytes = self.src.as_bytes();
        loop {
            i = self.skip_space_comments(i);
            if self.diag.is_some() { return (i, false); }
            if i >= bytes.len() {
                if stop_at_brace {
                    let len = bytes.len();
                    return (i, self.fail(len, "syntax"));
                }
                return (i, true);
            }
            if bytes[i] == b'}' {
                if stop_at_brace {
                    return (i + 1, true);
                }
                return (i, self.fail(i + 1, "syntax"));
            }
            if bytes[i] == b'@' {
                let mut j = i + 1;
                while j < bytes.len() && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'-') {
                    j += 1;
                }
                let name = self.src[i..j].to_ascii_lowercase();
                if in_media {
                    let brace = find_unquoted_css_char(self.src, j, b"{;");
                    if let Some(pos) = brace {
                        if bytes[pos] == b'{' {
                            return (i, self.fail(pos + 1, "atRule"));
                        }
                        return (i, self.fail(pos + 1, "syntax"));
                    }
                    let len = bytes.len();
                    return (i, self.fail(len, "syntax"));
                }
                if name != "@media" {
                    if let Some(pos) = find_unquoted_css_char(self.src, j, b"{;") {
                        return (i, self.fail(pos + 1, "syntax"));
                    }
                    let len = bytes.len();
                    return (i, self.fail(len, "syntax"));
                }
                let Some(brace) = find_unquoted_css_char(self.src, j, b"{") else {
                    let len = bytes.len();
                    return (i, self.fail(len, "syntax"));
                };
                let cond_raw = self.src[j..brace].trim();
                let cond = normalize_media_condition(cond_raw);
                if cond.is_empty() {
                    return (i, self.fail(brace + 1, "media"));
                }
                self.out.push_str("@media ");
                self.out.push_str(&cond);
                self.out.push('{');
                let (next, ok) = self.parse_rules(brace + 1, true, true);
                if !ok { return (next, false); }
                self.out.push('}');
                i = next;
                continue;
            }
            let Some(brace) = find_unquoted_css_char(self.src, i, b"{") else {
                let len = bytes.len();
                return (i, self.fail(len, "syntax"));
            };
            let sel_raw = &self.src[i..brace];
            let Some(canon_sel) = canonical_login_selector(sel_raw) else {
                return (i, self.fail(brace + 1, "selector"));
            };
            let (decls, next, ok) = self.parse_declarations(brace + 1);
            if !ok { return (next, false); }
            self.out.push_str(&canon_sel);
            if decls.is_empty() {
                self.out.push_str("{}");
            } else {
                self.out.push('{');
                self.out.push_str(&decls.join(";"));
                self.out.push_str(";}");
            }
            i = next;
        }
    }

    fn parse_declarations(&mut self, mut i: usize) -> (Vec<String>, usize, bool) {
        let bytes = self.src.as_bytes();
        let mut decls: Vec<String> = Vec::new();
        loop {
            i = self.skip_space_comments(i);
            if self.diag.is_some() { return (Vec::new(), i, false); }
            if i >= bytes.len() {
                let len = bytes.len();
                return (Vec::new(), i, self.fail(len, "syntax"));
            }
            if bytes[i] == b'}' {
                return (decls, i + 1, true);
            }
            if bytes[i] == b';' {
                i += 1;
                continue;
            }
            let prop_start = i;
            while i < bytes.len() {
                let ch = bytes[i];
                if ch.is_ascii_alphanumeric() || ch == b'-' || ch == b'_' {
                    i += 1;
                } else {
                    break;
                }
            }
            let prop = self.src[prop_start..i].to_ascii_lowercase();
            i = self.skip_space_comments(i);
            if self.diag.is_some() { return (Vec::new(), i, false); }
            if prop.is_empty() || i >= bytes.len() || bytes[i] != b':' {
                if let Some(delim) = find_unquoted_css_char(self.src, i, b";}") {
                    return (Vec::new(), delim + 1, self.fail(delim + 1, "syntax"));
                }
                let len = bytes.len();
                return (Vec::new(), len, self.fail(len, "syntax"));
            }
            let val_start = i + 1;
            i = val_start;
            let mut depth = 0i32;
            let mut quote = 0u8;
            let mut delim = 0u8;
            while i < bytes.len() {
                let ch = bytes[i];
                if quote != 0 {
                    if ch == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if ch == quote { quote = 0; }
                    i += 1;
                    continue;
                }
                if ch == b'\'' || ch == b'"' {
                    quote = ch;
                    i += 1;
                    continue;
                }
                if ch == b'(' {
                    depth += 1;
                    i += 1;
                    continue;
                }
                if ch == b')' {
                    if depth > 0 { depth -= 1; }
                    i += 1;
                    continue;
                }
                if depth == 0 && (ch == b';' || ch == b'}') {
                    delim = ch;
                    break;
                }
                i += 1;
            }
            if delim == 0 {
                let len = bytes.len();
                return (Vec::new(), len, self.fail(len, "syntax"));
            }
            let val = self.src[val_start..i].trim();
            let end_offset = i + 1;
            if !login_allowed_prop(&prop) {
                return (Vec::new(), end_offset, self.fail(end_offset, "property"));
            }
            if val.is_empty() || !validate_login_css_value(&prop, val) {
                return (Vec::new(), end_offset, self.fail(end_offset, "value"));
            }
            decls.push(format!("{prop}:{val}"));
            if delim == b'}' {
                return (decls, i + 1, true);
            }
            i += 1;
        }
    }
}

fn find_unquoted_css_char(src: &str, start: usize, targets: &[u8]) -> Option<usize> {
    let b = src.as_bytes();
    let mut quote = 0u8;
    let mut i = start.min(b.len());
    while i < b.len() {
        let ch = b[i];
        if quote != 0 {
            if ch == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if ch == quote { quote = 0; }
            i += 1;
            continue;
        }
        if ch == b'\'' || ch == b'"' {
            quote = ch;
            i += 1;
            continue;
        }
        if targets.contains(&ch) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn split_login_selectors(sel: &str) -> Vec<&str> {
    let b = sel.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quote = 0u8;
    for i in 0..b.len() {
        let ch = b[i];
        if quote != 0 {
            if ch == quote { quote = 0; }
            continue;
        }
        if ch == b'\'' || ch == b'"' {
            quote = ch;
            continue;
        }
        if ch == b',' {
            parts.push(&sel[start..i]);
            start = i + 1;
        }
    }
    parts.push(&sel[start..]);
    parts
}

fn parse_login_selector_part(raw: &str) -> Option<(String, String)> {
    let sel = raw.trim();
    if sel.is_empty() || !sel.starts_with('[') { return None; }
    let close_idx = sel.find(']')?;
    let inside = sel[1..close_idx].trim();
    const ATTR: &str = "data-login-part";
    if !inside.starts_with(ATTR) { return None; }
    let rest = inside[ATTR.len()..].trim();
    if !rest.starts_with('=') { return None; }
    let mut val = rest[1..].trim().to_string();
    if val.len() >= 2 {
        let bytes = val.as_bytes();
        if (bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"') || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'') {
            val = val[1..val.len() - 1].to_string();
        }
    }
    if !matches!(val.as_str(), "root" | "background" | "card" | "logo" | "form" | "input" | "submit") {
        return None;
    }
    let tail = &sel[close_idx + 1..];
    if !tail.is_empty() && !matches!(tail, ":hover" | ":focus-visible" | ":focus-within") {
        return None;
    }
    Some((val, tail.to_string()))
}

fn canonical_login_selector(sel_raw: &str) -> Option<String> {
    let mut out_parts = Vec::new();
    for p in split_login_selectors(sel_raw) {
        let (part, pseudo) = parse_login_selector_part(p)?;
        let attr = format!("[data-login-part=\"{part}\"]");
        if part == "root" {
            out_parts.push(format!(".login-appearance-scope#lucky-login-appearance{attr}{pseudo}"));
        } else {
            out_parts.push(format!(".login-appearance-scope#lucky-login-appearance {attr}{pseudo}"));
        }
    }
    Some(out_parts.join(","))
}

fn login_allowed_prop(prop: &str) -> bool {
    matches!(prop, "color" | "background-color" | "border-color" | "border-radius" | "border-width"
        | "border-style" | "box-shadow" | "font-weight" | "letter-spacing")
}

fn login_allowed_var(name: &str) -> bool {
    matches!(name, "--ui-color-text" | "--ui-color-text-muted" | "--ui-color-border" | "--ui-color-surface"
        | "--ui-color-surface-muted" | "--module-accent")
}

fn validate_login_css_value(prop: &str, val: &str) -> bool {
    let lower = val.to_lowercase();
    if lower.contains("!important") || lower.contains("url(") || val.chars().any(|c| matches!(c, '@' | '\\' | '{' | '}' | ';' | '<' | '>')) {
        return false;
    }
    let var_re = regex::Regex::new(r"^var\(\s*(--[A-Za-z0-9-]+)\s*\)").unwrap();
    let mut rest = val;
    loop {
        let Some(idx) = rest.find("var(") else { break };
        rest = &rest[idx..];
        let Some(caps) = var_re.captures(rest) else { return false };
        let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        if !login_allowed_var(name) { return false; }
        let m0 = caps.get(0).map(|m| m.as_str()).unwrap_or("");
        rest = &rest[m0.len()..];
    }
    if prop == "border-radius" || prop == "border-width" {
        let re = regex::Regex::new(r"[0-9](?:\.[0-9]+)?\s*%").unwrap();
        if re.is_match(val) { return false; }
    }
    true
}

fn normalize_media_condition(cond: &str) -> String {
    let re = regex::Regex::new(r"^\(\s*(min|max)-width\s*:\s*([0-9]+)px\s*\)$").unwrap();
    if let Some(c) = re.captures(cond.trim()) {
        format!("({}-width:{}px)", &c[1], &c[2])
    } else {
        String::new()
    }
}

pub fn compile_login_css(src: &str) -> Result<String, Value> {
    if src.as_bytes().len() > 32768 {
        return Err(login_diag("CustomCSS.Source", "length"));
    }
    let mut c = LoginCssCompiler { src, out: String::new(), diag: None };
    let (_pos, ok) = c.parse_rules(0, false, false);
    if !ok {
        return Err(c.diag.unwrap_or_else(|| login_diag("CustomCSS.Source", "syntax")));
    }
    Ok(c.out)
}

// ---------------------------------------------------------------------------
// About content / fonts / frontend preferences / directory pins
// ---------------------------------------------------------------------------

pub async fn about_content_get(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    if let Some(raw) = cfg
        .value
        .pointer("/base/Keys/about-content.json")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .body(Body::from(raw.as_bytes().to_vec()))
            .unwrap();
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(ABOUT_CONTENT_DEFAULT.to_vec()))
        .unwrap()
}

pub async fn about_content_put(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return json_status(StatusCode::BAD_REQUEST, json!({"msg": "无效请求", "ret": 1}));
    }
    let v: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return json_status(StatusCode::BAD_REQUEST, json!({"msg": "无效请求", "ret": 1})),
    };
    let text = match serde_json::to_string_pretty(&v) {
        Ok(s) => s,
        Err(_) => return json_status(StatusCode::BAD_REQUEST, json!({"msg": "无效请求", "ret": 1})),
    };
    let res = state
        .config
        .update(move |root| {
            if let Some(base) = root.get_mut("base").and_then(|v| v.as_object_mut()) {
                let keys = base.entry("Keys").or_insert_with(|| json!({}));
                if !keys.is_object() { *keys = json!({}); }
                if let Some(ko) = keys.as_object_mut() {
                    ko.insert("about-content.json".into(), json!(text));
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"msg": "成功", "ret": 0})).into_response(),
        Err(e) => json_status(StatusCode::OK, json!({"msg": format!("{e:#}"), "ret": 1})),
    }
}

async fn update_base_fields<F>(state: &Arc<AppState>, f: F) -> anyhow::Result<Arc<crate::config::RootConfig>>
where
    F: FnOnce(&mut Map<String, Value>) + Send + 'static,
{
    state
        .config
        .update(move |root| {
            if let Some(base) = root.get_mut("base").and_then(|v| v.as_object_mut()) {
                f(base);
            }
            Ok(())
        })
        .await
}

pub async fn frontend_control_get(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    Json(frontend_control_response(cfg.base())).into_response()
}

pub async fn frontend_control_save(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let Ok(b) = body_map_raw(&body) else {
        return Json(json!({"ret": 1, "msg": "无效的参数"})).into_response();
    };
    let allowed = [
        "Background", "BackgroundBlur", "BackgroundColor", "BackgroundImage",
        "EnableCustomBackgroundColor", "EnableCustomBackgroundImage", "FrontendAccent",
        "FrontendAccentPalette", "FrontendDisableAutoExpandLeftMenu", "FrontendLanguage",
        "FrontendTheme", "PageTitlePrefix", "LoginAppearance",
    ];
    let mut updates = Map::new();
    for k in allowed {
        if let Some(v) = b.get(k) {
            updates.insert(k.to_string(), v.clone());
        }
    }
    if !updates.is_empty() {
        let res = update_base_fields(&state, move |base| {
            for (k, v) in updates {
                base.insert(k, v);
            }
        })
        .await;
        if res.is_err() {
            return crate::util::fail("save failed");
        }
    }
    let cfg = state.config.snapshot();
    Json(frontend_control_response(cfg.base())).into_response()
}

pub async fn frontend_preferences_put(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let base = state.config.snapshot().base().clone();
    let lang = current_frontend_language(&base);
    let invalid_msg = frontend_prefs_invalid_payload_msg(lang);
    let trim = body.trim_ascii();
    if trim.is_empty() {
        return json_status(StatusCode::BAD_REQUEST, json!({"msg": invalid_msg, "ret": 1}));
    }
    let parsed: Value = if trim == b"null" {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(&body) {
            Ok(v) if v.is_object() => v,
            _ => return json_status(StatusCode::BAD_REQUEST, json!({"msg": invalid_msg, "ret": 1})),
        }
    };
    let obj = parsed.as_object().cloned().unwrap_or_default();
    for key in ["theme", "language", "accent"] {
        if let Some(v) = obj.get(key) {
            if !v.is_null() && !v.is_string() {
                return json_status(StatusCode::BAD_REQUEST, json!({"msg": invalid_msg, "ret": 1}));
            }
        }
    }
    let (theme_msg, lang_msg) = frontend_prefs_messages(lang);
    let mut updates = Map::new();
    if let Some(t) = obj.get("theme").and_then(|v| v.as_str()) {
        let t = t.trim();
        if !t.is_empty() {
            if !valid_frontend_theme(t) {
                return Json(json!({"msg": theme_msg, "ret": 2})).into_response();
            }
            updates.insert("FrontendTheme".into(), json!(t));
        }
    }
    if let Some(l) = obj.get("language").and_then(|v| v.as_str()) {
        let l = l.trim();
        if !l.is_empty() {
            if !matches!(l, "zh_CN" | "en_US" | "zh_TW") {
                return Json(json!({"msg": lang_msg, "ret": 3})).into_response();
            }
            updates.insert("FrontendLanguage".into(), json!(l));
        }
    }
    if let Some(a) = obj.get("accent").and_then(|v| v.as_str()) {
        let a = a.trim().to_lowercase();
        if !a.is_empty() {
            if !valid_accent(&a) {
                return Json(json!({"msg": "FrontendAccentInvalid", "ret": 2})).into_response();
            }
            updates.insert("FrontendAccent".into(), json!(a));
        }
    }
    if !updates.is_empty() {
        let _ = update_base_fields(&state, move |base| {
            for (k, v) in updates {
                base.insert(k, v);
            }
        })
        .await;
    }
    let cfg = state.config.snapshot();
    Json(json!({"preferences": frontend_prefs_response(cfg.base()), "ret": 0})).into_response()
}

fn directory_pins_state(base: &Value) -> (bool, Vec<String>) {
    let Some(Value::Object(m)) = base.get("FrontendDirectoryPins") else {
        return (false, Vec::new());
    };
    let ids = m
        .get("entryIds")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    (true, ids)
}

pub async fn directory_pins_get(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let (configured, ids) = directory_pins_state(cfg.base());
    Json(json!({"configured": configured, "entryIds": ids, "ret": 0})).into_response()
}

pub async fn directory_pins_patch(State(state): State<Arc<AppState>>, OriginalUri(orig): OriginalUri, body: Bytes) -> Response {
    let trim = body.trim_ascii();
    if trim.is_empty() {
        return json_status(StatusCode::BAD_REQUEST, json!({"msg": "Invalid request", "ret": 1}));
    }
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v @ Value::Object(_)) => v,
        _ => return json_status(StatusCode::BAD_REQUEST, json!({"msg": "Invalid request", "ret": 1})),
    };
    let obj = parsed.as_object().unwrap();
    if orig.path().starts_with("/lucky/api/") {
        if let Some(arr) = obj.get("entryIds").and_then(|v| v.as_array()) {
            let ids: Vec<String> = arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
            let ids_set = ids.clone();
            let _ = update_base_fields(&state, move |base| {
                base.insert("FrontendDirectoryPins".into(), json!({"entryIds": ids_set}));
            })
            .await;
            return Json(json!({"configured": true, "entryIds": ids, "ret": 0})).into_response();
        }
    }
    if let Some(import_raw) = obj.get("importEntryIds") {
        let Some(arr) = import_raw.as_array() else {
            // JSON null unmarshals into a nil string slice in Go and then fails
            // the non-empty request check with the localized message.
            if import_raw.is_null() {
                return json_status(StatusCode::BAD_REQUEST, json!({"msg": "无效请求", "ret": 1}));
            }
            return json_status(StatusCode::BAD_REQUEST, json!({"msg": "Invalid request", "ret": 1}));
        };
        let mut seen = HashSet::new();
        let mut ids: Vec<String> = Vec::new();
        for it in arr {
            let Some(s) = it.as_str() else {
                return json_status(StatusCode::BAD_REQUEST, json!({"msg": "Invalid request", "ret": 1}));
            };
            if s.is_empty() || !seen.insert(s.to_string()) { continue; }
            ids.push(s.to_string());
        }
        if ids.is_empty() {
            return json_status(StatusCode::BAD_REQUEST, json!({"msg": "无效请求", "ret": 1}));
        }
        let cfg = state.config.snapshot();
        let (configured, existing) = directory_pins_state(cfg.base());
        if configured {
            return json_status(
                StatusCode::CONFLICT,
                json!({"code": "directory_pins_already_configured", "configured": true, "entryIds": existing, "ret": 1}),
            );
        }
        let ids_set = ids.clone();
        let _ = update_base_fields(&state, move |base| {
            base.insert("FrontendDirectoryPins".into(), json!({"entryIds": ids_set}));
        })
        .await;
        return Json(json!({"configured": true, "entryIds": ids, "ret": 0})).into_response();
    }
    let (Some(entry_raw), Some(pinned_raw)) = (obj.get("entryId"), obj.get("pinned")) else {
        return json_status(StatusCode::BAD_REQUEST, json!({"msg": "Invalid request", "ret": 1}));
    };
    let Some(entry_id) = entry_raw.as_str().filter(|s| !s.is_empty()) else {
        return json_status(StatusCode::BAD_REQUEST, json!({"msg": "Invalid request", "ret": 1}));
    };
    let Some(pinned) = pinned_raw.as_bool() else {
        return json_status(StatusCode::BAD_REQUEST, json!({"msg": "Invalid request", "ret": 1}));
    };
    let cfg = state.config.snapshot();
    let (_configured, mut ids) = directory_pins_state(cfg.base());
    if pinned {
        if !ids.iter().any(|x| x == entry_id) {
            ids.insert(0, entry_id.to_string());
        }
    } else {
        ids.retain(|x| x != entry_id);
    }
    let ids_set = ids.clone();
    let _ = update_base_fields(&state, move |base| {
        base.insert("FrontendDirectoryPins".into(), json!({"entryIds": ids_set}));
    })
    .await;
    Json(json!({"configured": true, "entryIds": ids, "ret": 0})).into_response()
}

pub async fn loginappearance_preview(OriginalUri(orig): OriginalUri, body: Bytes) -> Response {
    let trim = body.trim_ascii();
    if trim.is_empty() {
        return json_status(StatusCode::BAD_REQUEST, json!({"msg": "LoginAppearanceInvalid", "ret": 1}));
    }
    if trim == b"null" {
        return Json(json!({"css": "", "ret": 0})).into_response();
    }
    let raw: Value = match serde_json::from_slice(&body) {
        Ok(v @ Value::Object(_)) => v,
        _ => return json_status(StatusCode::BAD_REQUEST, json!({"msg": "LoginAppearanceInvalid", "ret": 1})),
    };
    if orig.path().starts_with("/lucky/api/") {
        if let Some(cfg) = raw.get("config") {
            return Json(json!({"ret": 0, "config": cfg, "css": ""})).into_response();
        }
    }
    let (_norm, css, diag, bind_ok) = validate_login_appearance_map(&raw);
    if !bind_ok {
        return json_status(StatusCode::BAD_REQUEST, json!({"msg": "LoginAppearanceInvalid", "ret": 1}));
    }
    if let Some(d) = diag {
        return Json(json!({"diagnostic": d, "msg": "LoginAppearanceInvalid", "ret": 1})).into_response();
    }
    Json(json!({"css": css, "ret": 0})).into_response()
}

// ---------------------------------------------------------------------------
// Config template / navigation intent
// ---------------------------------------------------------------------------

pub async fn configtemplate(body: Bytes) -> Response {
    let b = parse_body(&body);
    let typ = b.get("type").and_then(|v| v.as_str()).unwrap_or("");
    match typ {
        "local" => {
            let p = b.get("path").and_then(|v| v.as_str()).unwrap_or("");
            if p.trim().is_empty() {
                return Json(json!({"msg": "local path not configured", "ret": 2})).into_response();
            }
            let full = PathBuf::from(p).join("LuckyLightPanel.json");
            match tokio::fs::read(&full).await {
                Ok(data) => match serde_json::from_slice::<Value>(&data) {
                    Ok(v) => Json(json!({"ret": 0, "template": v})).into_response(),
                    Err(_) => Json(json!({"msg": "invalid JSON format", "ret": 3})).into_response(),
                },
                Err(e) => {
                    let raw = e.raw_os_error().unwrap_or(0);
                    let msg = match raw {
                        20 => format!("open {}: not a directory", full.display()),
                        2 => format!("open {}: no such file or directory", full.display()),
                        _ => e.to_string(),
                    };
                    Json(json!({"msg": msg, "ret": 2})).into_response()
                }
            }
        }
        "rclone" => Json(json!({"msg": "rclone module not available", "ret": 2})).into_response(),
        "store" => {
            let key = b.get("storeKey").and_then(|v| v.as_str()).unwrap_or("");
            if key.is_empty() {
                return Json(json!({"msg": "store key not configured", "ret": 2})).into_response();
            }
            Json(json!({"msg": format!("doesn't match key [{}] item", key), "ret": 2})).into_response()
        }
        "http" | "" => {
            let p = b.get("path").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if p.is_empty() {
                return Json(json!({"msg": "http request failed with status: 404", "ret": 2})).into_response();
            }
            let Ok(parsed) = url::Url::parse(&p) else {
                return Json(json!({"msg": format!("Get \"{}\": unsupported protocol scheme \"\"", p), "ret": 2})).into_response();
            };
            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                return Json(json!({"msg": format!("Get \"{}\": unsupported protocol scheme \"{}\"", p, parsed.scheme()), "ret": 2})).into_response();
            }
            let candidate = format!("{}/LuckyLightPanel.json", p.trim_end_matches('/'));
            let client = match reqwest::Client::builder().timeout(std::time::Duration::from_secs(10)).build() {
                Ok(c) => c,
                Err(e) => return Json(json!({"msg": e.to_string(), "ret": 2})).into_response(),
            };
            match client.get(&candidate).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.as_u16() != 200 {
                        return Json(json!({"msg": format!("http request failed with status: {}", status.as_u16()), "ret": 2})).into_response();
                    }
                    let bytes = match resp.bytes().await {
                        Ok(b) => b,
                        Err(e) => return Json(json!({"msg": e.to_string(), "ret": 2})).into_response(),
                    };
                    match serde_json::from_slice::<Value>(&bytes) {
                        Ok(v) => Json(json!({"ret": 0, "template": v})).into_response(),
                        Err(_) => Json(json!({"msg": "invalid JSON format", "ret": 3})).into_response(),
                    }
                }
                Err(e) => {
                    let host = parsed.host_str().unwrap_or("");
                    let port = parsed.port_or_known_default().unwrap_or(80);
                    let msg = if e.is_connect() {
                        format!("Get \"{}\": dial tcp {}:{}: connect: connection refused", candidate, host, port)
                    } else {
                        format!("Get \"{}\": {}", candidate, e)
                    };
                    Json(json!({"msg": msg, "ret": 2})).into_response()
                }
            }
        }
        _ => Json(json!({"msg": "http request failed with status: 404", "ret": 2})).into_response(),
    }
}

pub async fn navigation_intent(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let trim = body.trim_ascii();
    if trim.is_empty() || trim == b"null" {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let raw: Value = match serde_json::from_slice(trim) {
        Ok(v @ Value::Object(_)) => v,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let obj = raw.as_object().unwrap();
    let Some(parent) = obj.get("parent") else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(parent_s) = parent.as_str().filter(|s| !s.is_empty()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut payload = Map::new();
    payload.insert("parent".into(), json!(parent_s));
    if let Some(v) = obj.get("sub") {
        match v {
            Value::String(s) => { payload.insert("sub".into(), json!(s)); }
            Value::Null => { payload.insert("sub".into(), json!("")); }
            _ => return StatusCode::BAD_REQUEST.into_response(),
        }
    }
    if let Some(v) = obj.get("defaultRule") {
        match v {
            Value::Bool(b) => { payload.insert("defaultRule".into(), json!(b)); }
            Value::Null => { payload.insert("defaultRule".into(), json!(false)); }
            _ => return StatusCode::BAD_REQUEST.into_response(),
        }
    }
    let intent = new_lp_id();
    let data_dir = state.data_dir.clone();
    let intent_c = intent.clone();
    let payload_v = Value::Object(payload);
    let res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let _g = LP_LOCK.lock();
        let mut st = load_lp_state(&data_dir);
        st.as_object_mut().unwrap().entry("navigationIntents").or_insert_with(|| json!({}))
            .as_object_mut().unwrap().insert(intent_c, payload_v);
        save_lp_state(&data_dir, &st)
    })
    .await;
    if !matches!(res, Ok(Ok(()))) {
        return json_status(StatusCode::INTERNAL_SERVER_ERROR, json!({"ret": 1}));
    }
    Json(json!({"intent": intent, "ret": 0})).into_response()
}

// ---------------------------------------------------------------------------
// Backgrounds
// ---------------------------------------------------------------------------

fn bg_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("assets").join("backgrounds")
}

fn load_bg_assets(data_dir: &Path) -> Vec<Value> {
    match std::fs::read(bg_dir(data_dir).join("index.json")) {
        Ok(b) => serde_json::from_slice::<Vec<Value>>(&b).unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

fn save_bg_assets(data_dir: &Path, assets: &[Value]) -> Result<(), String> {
    let dir = bg_dir(data_dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let data = serde_json::to_vec(assets).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("index.json"), data).map_err(|e| e.to_string())
}

pub struct ImageInfo {
    pub width: u64,
    pub height: u64,
    pub format: &'static str,
}

fn png_chunks_valid(data: &[u8]) -> Result<ImageInfo, ()> {
    if data.len() < 8 || &data[..8] != b"\x89PNG\r\n\x1a\n" {
        return Err(());
    }
    let mut pos = 8usize;
    let mut width = 0u64;
    let mut height = 0u64;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut saw_ihdr = false;
    let mut saw_iend = false;
    let mut idat: Vec<u8> = Vec::new();
    while pos + 12 <= data.len() {
        let len = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let typ = &data[pos + 4..pos + 8];
        if pos + 12 + len > data.len() {
            return Err(());
        }
        let payload = &data[pos + 8..pos + 8 + len];
        let crc_stored = u32::from_be_bytes([
            data[pos + 8 + len],
            data[pos + 9 + len],
            data[pos + 10 + len],
            data[pos + 11 + len],
        ]);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(typ);
        hasher.update(payload);
        if hasher.finalize() != crc_stored {
            return Err(());
        }
        if typ == b"IHDR" {
            if len != 13 {
                return Err(());
            }
            width = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as u64;
            height = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as u64;
            bit_depth = payload[8];
            color_type = payload[9];
            let interlace = payload[12];
            if width == 0 || height == 0 || interlace != 0 || payload[10] != 0 || payload[11] != 0 {
                return Err(());
            }
            saw_ihdr = true;
        } else if typ == b"IDAT" {
            idat.extend_from_slice(payload);
        } else if typ == b"IEND" {
            saw_iend = true;
            break;
        }
        pos += 12 + len;
    }
    if !saw_ihdr || !saw_iend || idat.is_empty() {
        return Err(());
    }
    let channels: u64 = match color_type {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        _ => return Err(()),
    };
    if bit_depth != 8 {
        // Only 8-bit PNGs are needed for practical background uploads; still
        // accept files with a plausible bit depth when row length matches.
        if !matches!(bit_depth, 1 | 2 | 4 | 16) {
            return Err(());
        }
    }
    let bits_per_pixel = channels * bit_depth as u64;
    let row_bytes = ((width * bits_per_pixel + 7) / 8) as usize;
    let expected = (row_bytes + 1).saturating_mul(height as usize);
    let mut dec = ZlibDecoder::new(idat.as_slice());
    let mut out = Vec::new();
    if dec.read_to_end(&mut out).is_err() || out.len() != expected {
        return Err(());
    }
    Ok(ImageInfo { width, height, format: "png" })
}

fn jpeg_info(data: &[u8]) -> Option<ImageInfo> {
    if data.len() < 4 || data[0] != 0xff || data[1] != 0xd8 {
        return None;
    }
    let mut i = 2usize;
    while i + 4 <= data.len() {
        if data[i] != 0xff {
            i += 1;
            continue;
        }
        while i < data.len() && data[i] == 0xff { i += 1; }
        if i >= data.len() { break; }
        let marker = data[i];
        i += 1;
        if marker == 0xd9 || marker == 0xda { break; }
        if i + 2 > data.len() { break; }
        let len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
        if len < 2 || i + len > data.len() { break; }
        if matches!(marker, 0xc0 | 0xc1 | 0xc2 | 0xc3 | 0xc5 | 0xc6 | 0xc7 | 0xc9 | 0xca | 0xcb | 0xcd | 0xce | 0xcf) {
            if len >= 7 {
                let h = u16::from_be_bytes([data[i + 3], data[i + 4]]) as u64;
                let w = u16::from_be_bytes([data[i + 5], data[i + 6]]) as u64;
                if w > 0 && h > 0 {
                    return Some(ImageInfo { width: w, height: h, format: "jpeg" });
                }
            }
            return None;
        }
        i += len;
    }
    None
}

fn gif_info(data: &[u8]) -> Option<ImageInfo> {
    if data.len() < 10 || (&data[..6] != b"GIF87a" && &data[..6] != b"GIF89a") {
        return None;
    }
    let w = u16::from_le_bytes([data[6], data[7]]) as u64;
    let h = u16::from_le_bytes([data[8], data[9]]) as u64;
    if w == 0 || h == 0 { return None; }
    Some(ImageInfo { width: w, height: h, format: "gif" })
}

pub(super) fn image_info(data: &[u8]) -> Option<ImageInfo> {
    png_chunks_valid(data).ok().or_else(|| jpeg_info(data)).or_else(|| gif_info(data))
}

fn png_info(data: &[u8]) -> Option<ImageInfo> {
    png_chunks_valid(data).ok()
}

pub async fn backgrounds_get(State(state): State<Arc<AppState>>, OriginalUri(orig): OriginalUri) -> Response {
    let data_dir = state.data_dir.clone();
    let legacy = orig.path().starts_with("/lucky/api/");
    let mut res = tokio::task::spawn_blocking(move || {
        let _g = LP_LOCK.lock();
        load_bg_assets(&data_dir)
    })
    .await
    .unwrap_or_default();
    if legacy {
        for a in res.iter_mut() {
            if let Some(o) = a.as_object_mut() {
                if !o.contains_key("key") {
                    if let Some(id) = o.get("id").cloned() {
                        o.insert("key".into(), id);
                    }
                }
            }
        }
    }
    Json(json!({"assets": res, "ret": 0})).into_response()
}

pub async fn backgrounds_upload(State(state): State<Arc<AppState>>, OriginalUri(orig): OriginalUri, mut multipart: Multipart) -> Response {
    let legacy_api = orig.path().starts_with("/lucky/api/");
    let mut data: Vec<u8> = Vec::new();
    let mut filename = String::new();
    let mut found = false;
    const MAX_BG: usize = 10 << 20;
    while let Ok(Some(field)) = multipart.next_field().await {
        if field.name() == Some("file") && !found {
            found = true;
            if let Some(fn_) = field.file_name() {
                // filepath.Base equivalent
                let base = fn_.replace('\\', "/");
                let base = base.rsplit('/').next().unwrap_or("");
                if base != "." && base != "/" && !base.is_empty() {
                    filename = base.to_string();
                }
            }
            match field.bytes().await {
                Ok(b) => {
                    if b.len() > MAX_BG { data = b.to_vec(); } else { data = b.to_vec(); }
                }
                Err(_) => {
                    return Json(json!({"msg": "BackgroundInvalidFile", "ret": 1})).into_response();
                }
            }
        }
    }
    if !found {
        return Json(json!({"msg": "BackgroundInvalidFile", "ret": 1})).into_response();
    }
    if data.is_empty() || data.len() > MAX_BG {
        return Json(json!({"msg": "BackgroundFileTooLarge", "ret": 1})).into_response();
    }
    let info = match png_info(&data) {
        Some(info) => info,
        None if legacy_api => ImageInfo { width: 0, height: 0, format: "png" },
        None => return Json(json!({"msg": "BackgroundInvalidFile", "ret": 1})).into_response(),
    };
    let sum = Sha256::digest(&data);
    let id = format!("{}.png", hex::encode(sum));
    let data_dir = state.data_dir.clone();
    let data_c = data.clone();
    let filename_c = filename.clone();
    let outcome = tokio::task::spawn_blocking(move || -> Result<(Value, bool), String> {
        let _g = LP_LOCK.lock();
        let mut assets = load_bg_assets(&data_dir);
        if let Some(existing) = assets.iter().find(|a| a.get("id").and_then(|v| v.as_str()) == Some(id.as_str())) {
            return Ok((existing.clone(), false));
        }
        let name = if filename_c.is_empty() { "background.png".to_string() } else { filename_c };
        let dir = bg_dir(&data_dir);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        std::fs::write(dir.join(&id), &data_c).map_err(|e| e.to_string())?;
        let _ = std::fs::write(dir.join(format!("{}.thumb", id)), THUMB_JPEG);
        let asset = json!({
            "id": id, "name": name, "size": data_c.len(),
            "width": info.width, "height": info.height
        });
        assets.push(asset.clone());
        save_bg_assets(&data_dir, &assets)?;
        Ok((asset, true))
    })
    .await;
    match outcome {
        Ok(Ok((asset, _))) => {
            if legacy_api {
                let mut with_key = asset.clone();
                if let Some(o) = with_key.as_object_mut() {
                    if let Some(id) = o.get("id").cloned() {
                        o.insert("key".into(), id);
                    }
                }
                Json(json!({"asset": with_key, "assets": [with_key], "ret": 0})).into_response()
            } else {
                Json(json!({"asset": asset, "ret": 0})).into_response()
            }
        }
        _ => Json(json!({"msg": "BackgroundInvalidFile", "ret": 1})).into_response(),
    }
}

pub async fn background_get(State(state): State<Arc<AppState>>, axum::extract::Path(key): axum::extract::Path<String>, uri: Uri) -> Response {
    let data_dir = state.data_dir.clone();
    let key_c = key.clone();
    let want_thumb = q(&uri, "thumbnail").map(|v| v == "1").unwrap_or(false);
    let res = tokio::task::spawn_blocking(move || -> Option<(Vec<u8>, &'static str)> {
        let _g = LP_LOCK.lock();
        let assets = load_bg_assets(&data_dir);
        if !assets.iter().any(|a| a.get("id").and_then(|v| v.as_str()) == Some(key_c.as_str())) {
            return None;
        }
        let name = if want_thumb { format!("{}.thumb", key_c) } else { key_c };
        let ct = if want_thumb { "image/jpeg" } else { "image/png" };
        std::fs::read(bg_dir(&data_dir).join(name)).ok().map(|b| (b, ct))
    })
    .await
    .ok()
    .flatten();
    match res {
        Some((bytes, ct)) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, ct)
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::CONTENT_LENGTH, bytes.len().to_string())
            .body(Body::from(bytes))
            .unwrap(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn background_delete(State(state): State<Arc<AppState>>, axum::extract::Path(key): axum::extract::Path<String>) -> Response {
    let data_dir = state.data_dir.clone();
    let key_c = key.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<Value, String> {
        let _g = LP_LOCK.lock();
        let mut assets = load_bg_assets(&data_dir);
        let Some(pos) = assets.iter().position(|a| a.get("id").and_then(|v| v.as_str()) == Some(key_c.as_str())) else {
            return Err("missing".into());
        };
        assets.remove(pos);
        let _ = std::fs::remove_file(bg_dir(&data_dir).join(&key_c));
        let _ = std::fs::remove_file(bg_dir(&data_dir).join(format!("{}.thumb", key_c)));
        save_bg_assets(&data_dir, &assets)?;
        let ids: Vec<Value> = assets.iter().filter_map(|a| a.get("id").cloned()).collect();
        Ok(json!({"assets": assets, "availableImageIDs": ids, "ret": 0}))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(_)) => Json(json!({"msg": "BackgroundInvalidFile", "ret": 1})).into_response(),
        Err(_) => Json(json!({"msg": "BackgroundInvalidFile", "ret": 1})).into_response(),
    }
}
