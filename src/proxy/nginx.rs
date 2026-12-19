//! Minimal Nginx-style custom configuration for web-service subrules.
//!
//! Supported directives (matching Lucky's documented subset):
//! - `proxy_set_header NAME VALUE;` (empty VALUE removes the request header)
//! - `proxy_hide_header NAME;`
//! - `add_header NAME VALUE [always];`
//! - `proxy_redirect off | default | FROM TO;`
//! - `proxy_ssl_server_name on|off;` / `proxy_ssl_name NAME;`
//! - `location [= | ~ | ~* | !~] PATTERN { ... }`
//!
//! Comments start with `#`; directives end with `;`; quoted strings support
//! single/double quotes and backslash escapes.

use axum::http::header::{HeaderMap, HeaderName, HeaderValue};
use axum::http::{header, StatusCode};
use std::sync::LazyLock as Lazy;
use regex::Regex;
use std::collections::HashSet;

#[derive(Clone, Debug)]
pub struct HeaderOp {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug)]
pub struct AddHeader {
    pub name: String,
    pub value: String,
    pub always: bool,
}

#[derive(Clone, Debug)]
pub enum LocationMatcher {
    Prefix(String),
    Exact(String),
    Regex(regex::Regex, bool /* negated */),
}

#[derive(Clone, Debug)]
pub struct NginxLocation {
    pub matcher: LocationMatcher,
    pub request_headers: Vec<HeaderOp>,
    pub response_hide: Vec<String>,
    pub response_add: Vec<AddHeader>,
    pub proxy_redirects: Vec<(String, String)>,
    pub redirect_off: bool,
    pub redirect_default: bool,
    pub sni_server_name: Option<bool>,
    pub sni_name: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct CompiledNginx {
    pub source: String,
    pub request_headers: Vec<HeaderOp>,
    pub response_hide: Vec<String>,
    pub response_add: Vec<AddHeader>,
    pub proxy_redirects: Vec<(String, String)>,
    pub redirect_off: bool,
    pub redirect_default: bool,
    pub sni_server_name: Option<bool>,
    pub sni_name: Option<String>,
    pub locations: Vec<NginxLocation>,
    pub touched_request_headers: HashSet<String>,
}

#[derive(Clone, Debug)]
pub struct NginxCtx<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub host: &'a str,
    pub http_host: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub request_uri: &'a str,
    pub remote_addr: &'a str,
    pub server_port: u16,
    pub request_headers: &'a HeaderMap,
    pub response_headers: Option<&'a HeaderMap>,
    pub status: u16,
    pub upstream_scheme: &'a str,
    pub upstream_authority: &'a str,
    pub frontend_path: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokKind {
    Word,
    Semi,
    LBrace,
    RBrace,
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    text: String,
    line: usize,
}

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' => {
                i += 1;
            }
            b'\n' => {
                line += 1;
                i += 1;
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b';' => {
                out.push(Tok { kind: TokKind::Semi, text: ";".into(), line });
                i += 1;
            }
            b'{' => {
                out.push(Tok { kind: TokKind::LBrace, text: "{".into(), line });
                i += 1;
            }
            b'}' => {
                out.push(Tok { kind: TokKind::RBrace, text: "}".into(), line });
                i += 1;
            }
            _ => {
                let start_line = line;
                let mut text = String::new();
                let mut quote: Option<u8> = None;
                while i < bytes.len() {
                    let c = bytes[i];
                    if let Some(q) = quote {
                        if c == b'\\' && i + 1 < bytes.len() {
                            let n = bytes[i + 1];
                            match n {
                                b'n' => text.push('\n'),
                                b'r' => text.push('\r'),
                                b't' => text.push('\t'),
                                _ => text.push(n as char),
                            }
                            i += 2;
                            continue;
                        }
                        if c == q {
                            quote = None;
                            i += 1;
                            continue;
                        }
                        if c == b'\n' {
                            line += 1;
                        }
                        // Keep UTF-8 bytes intact.
                        if c >= 0x80 {
                            let s = &src[i..];
                            if let Some(ch) = s.chars().next() {
                                text.push(ch);
                                i += ch.len_utf8();
                                continue;
                            }
                        }
                        text.push(c as char);
                        i += 1;
                    } else {
                        match c {
                            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{' | b'}' | b'#' => break,
                            b'\'' | b'"' => {
                                quote = Some(c);
                                i += 1;
                            }
                            b'\\' if i + 1 < bytes.len() => {
                                text.push(bytes[i + 1] as char);
                                i += 2;
                            }
                            _ => {
                                if c >= 0x80 {
                                    let s = &src[i..];
                                    if let Some(ch) = s.chars().next() {
                                        text.push(ch);
                                        i += ch.len_utf8();
                                        continue;
                                    }
                                }
                                text.push(c as char);
                                i += 1;
                            }
                        }
                    }
                }
                if quote.is_some() {
                    return Err(format!("line {start_line}: unclosed quote"));
                }
                out.push(Tok { kind: TokKind::Word, text, line: start_line });
            }
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn parse_directive(&mut self) -> Result<Vec<String>, String> {
        let start = self.peek().map(|t| t.line).unwrap_or(1);
        let mut words = Vec::new();
        while let Some(t) = self.peek() {
            match t.kind {
                TokKind::Word => {
                    words.push(t.text.clone());
                    self.pos += 1;
                }
                TokKind::Semi => {
                    self.pos += 1;
                    if words.is_empty() {
                        return Err(format!("line {start}: empty directive"));
                    }
                    return Ok(words);
                }
                TokKind::LBrace | TokKind::RBrace => {
                    return Err(format!("line {start}: expected ';' before '{}'", t.text));
                }
            }
        }
        if words.is_empty() {
            return Err(format!("line {start}: unexpected end of configuration"));
        }
        Err(format!("line {start}: missing ';' after directive '{}'", words.join(" ")))
    }

    fn parse_block_items(&mut self, in_location: bool) -> Result<(Vec<(Vec<String>, usize)>, Vec<(Vec<String>, usize, Vec<(Vec<String>, usize)>)>), String> {
        let mut directives: Vec<(Vec<String>, usize)> = Vec::new();
        let mut locations: Vec<(Vec<String>, usize, Vec<(Vec<String>, usize)>)> = Vec::new();
        while let Some(t) = self.peek() {
            match t.kind {
                TokKind::RBrace => {
                    if in_location {
                        self.pos += 1;
                        return Ok((directives, locations));
                    }
                    return Err(format!("line {}: unexpected '}}'", t.line));
                }
                TokKind::Semi => {
                    return Err(format!("line {}: unexpected ';'", t.line));
                }
                TokKind::LBrace => return Err(format!("line {}: unexpected '{{'", t.line)),
                TokKind::Word => {
                    let line = t.line;
                    let mut words = Vec::new();
                    // Read until ';' or '{'. For `location` we expect '{'.
                    while let Some(t) = self.peek() {
                        match t.kind {
                            TokKind::Word => {
                                words.push(t.text.clone());
                                self.pos += 1;
                            }
                            TokKind::Semi => {
                                self.pos += 1;
                                if words.first().map(|w| w == "location").unwrap_or(false) {
                                    return Err(format!("line {line}: location requires a '{{ ... }}' block"));
                                }
                                directives.push((words, line));
                                words = Vec::new();
                                break;
                            }
                            TokKind::LBrace => {
                                self.pos += 1;
                                if words.first().map(|w| w == "location").unwrap_or(false) {
                                    if in_location {
                                        return Err(format!("line {line}: nested location blocks are not supported"));
                                    }
                                    if words.len() < 2 {
                                        return Err(format!("line {line}: location requires a pattern"));
                                    }
                                    let (sub_dirs, sub_locs) = self.parse_block_items(true)?;
                                    if !sub_locs.is_empty() {
                                        return Err(format!("line {line}: nested location blocks are not supported"));
                                    }
                                    locations.push((words, line, sub_dirs));
                                    words = Vec::new();
                                    break;
                                }
                                return Err(format!("line {line}: unexpected '{{' after '{}'", words.join(" ")));
                            }
                            TokKind::RBrace => {
                                return Err(format!("line {line}: expected ';' before '}}'"));
                            }
                        }
                    }
                    if !words.is_empty() {
                        return Err(format!("line {line}: missing ';' after directive '{}'", words.join(" ")));
                    }
                }
            }
        }
        if in_location {
            return Err("unclosed location block".to_string());
        }
        Ok((directives, locations))
    }
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'))
}

fn parse_header_op(d: &[String], line: usize, directive: &str) -> Result<HeaderOp, String> {
    if d.len() != 3 {
        return Err(format!("line {line}: {directive} expects 2 arguments"));
    }
    if !valid_header_name(&d[1]) {
        return Err(format!("line {line}: invalid header name '{}'", d[1]));
    }
    Ok(HeaderOp { name: d[1].clone(), value: d[2].clone() })
}

fn parse_add_header(d: &[String], line: usize) -> Result<AddHeader, String> {
    if d.len() != 3 && d.len() != 4 {
        return Err(format!("line {line}: add_header expects 2 or 3 arguments"));
    }
    if !valid_header_name(&d[1]) {
        return Err(format!("line {line}: invalid header name '{}'", d[1]));
    }
    let always = if d.len() == 4 {
        if d[3] != "always" {
            return Err(format!("line {line}: add_header third argument must be 'always'"));
        }
        true
    } else {
        false
    };
    Ok(AddHeader { name: d[1].clone(), value: d[2].clone(), always })
}

fn parse_redirect(d: &[String], line: usize) -> Result<RedirectDirective, String> {
    if d.len() < 2 {
        return Err(format!("line {line}: proxy_redirect expects arguments"));
    }
    match d[1].as_str() {
        "off" => {
            if d.len() != 2 {
                return Err(format!("line {line}: proxy_redirect off takes no extra arguments"));
            }
            Ok(RedirectDirective::Off)
        }
        "default" => {
            if d.len() != 2 {
                return Err(format!("line {line}: proxy_redirect default takes no extra arguments"));
            }
            Ok(RedirectDirective::Default)
        }
        _ => {
            if d.len() != 3 {
                return Err(format!("line {line}: proxy_redirect expects 'FROM TO', 'off', or 'default'"));
            }
            Ok(RedirectDirective::Pair(d[1].clone(), d[2].clone()))
        }
    }
}

enum RedirectDirective {
    Off,
    Default,
    Pair(String, String),
}

pub struct ParsedBlock {
    pub request_headers: Vec<HeaderOp>,
    pub response_hide: Vec<String>,
    pub response_add: Vec<AddHeader>,
    pub proxy_redirects: Vec<(String, String)>,
    pub redirect_off: bool,
    pub redirect_default: bool,
    pub sni_server_name: Option<bool>,
    pub sni_name: Option<String>,
}

impl ParsedBlock {
    fn new() -> Self {
        Self {
            request_headers: Vec::new(),
            response_hide: Vec::new(),
            response_add: Vec::new(),
            proxy_redirects: Vec::new(),
            redirect_off: false,
            redirect_default: false,
            sni_server_name: None,
            sni_name: None,
        }
    }

    fn apply_directive(&mut self, d: &[String], line: usize) -> Result<(), String> {
        let name = d[0].as_str();
        match name {
            "proxy_set_header" => self.request_headers.push(parse_header_op(d, line, name)?),
            "proxy_hide_header" => {
                if d.len() != 2 {
                    return Err(format!("line {line}: proxy_hide_header expects 1 argument"));
                }
                if !valid_header_name(&d[1]) {
                    return Err(format!("line {line}: invalid header name '{}'", d[1]));
                }
                self.response_hide.push(d[1].to_ascii_lowercase());
            }
            "add_header" => self.response_add.push(parse_add_header(d, line)?),
            "proxy_redirect" => match parse_redirect(d, line)? {
                RedirectDirective::Off => {
                    self.redirect_off = true;
                    self.redirect_default = false;
                    self.proxy_redirects.clear();
                }
                RedirectDirective::Default => {
                    self.redirect_default = true;
                    self.redirect_off = false;
                    self.proxy_redirects.clear();
                }
                RedirectDirective::Pair(from, to) => {
                    if self.redirect_default {
                        return Err(format!("line {line}: proxy_redirect cannot mix default with explicit rules"));
                    }
                    self.redirect_off = false;
                    self.proxy_redirects.push((from, to));
                }
            },
            "proxy_ssl_server_name" => {
                if d.len() != 2 || (d[1] != "on" && d[1] != "off") {
                    return Err(format!("line {line}: proxy_ssl_server_name expects 'on' or 'off'"));
                }
                self.sni_server_name = Some(d[1] == "on");
            }
            "proxy_ssl_name" => {
                if d.len() != 2 {
                    return Err(format!("line {line}: proxy_ssl_name expects 1 argument"));
                }
                self.sni_name = Some(d[1].clone());
            }
            _ => {
                return Err(format!("line {line}: unsupported directive '{}'", name));
            }
        }
        Ok(())
    }
}

fn compile_matcher(words: &[String], line: usize) -> Result<LocationMatcher, String> {
    let pat = words.get(1).map(|s| s.as_str()).unwrap_or("");
    if pat.is_empty() {
        return Err(format!("line {line}: location pattern cannot be empty"));
    }
    if pat == "=" {
        let p = words.get(2).ok_or_else(|| format!("line {line}: location '=' requires a path"))?;
        return Ok(LocationMatcher::Exact(p.clone()));
    }
    if pat == "~" || pat == "~*" || pat == "!~" {
        let expr = words.get(2).ok_or_else(|| format!("line {line}: location '{pat}' requires a regex"))?;
        let negated = pat == "!~";
        let re = if pat == "~*" {
            regex::RegexBuilder::new(expr).case_insensitive(true).build()
        } else {
            regex::Regex::new(expr)
        };
        let re = re.map_err(|e| format!("line {line}: invalid location regex: {e}"))?;
        return Ok(LocationMatcher::Regex(re, negated));
    }
    if words.len() > 2 {
        // Unquoted regex with spaces (e.g. `location ~ ^/a b$`): join tokens.
        let expr = words[1..].join(" ");
        let re = regex::Regex::new(&expr).map_err(|e| format!("line {line}: invalid location regex: {e}"))?;
        return Ok(LocationMatcher::Regex(re, false));
    }
    Ok(LocationMatcher::Prefix(pat.to_string()))
}

impl CompiledNginx {
    pub fn compile(src: &str) -> Result<Self, Vec<String>> {
        let trimmed = src.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        let toks = match lex(src) {
            Ok(t) => t,
            Err(e) => return Err(vec![e]),
        };
        let mut parser = Parser { toks, pos: 0 };
        let (directives, loc_blocks) = match parser.parse_block_items(false) {
            Ok(v) => v,
            Err(e) => return Err(vec![e]),
        };
        let mut errors = Vec::new();
        let mut root = ParsedBlock::new();
        for (d, line) in &directives {
            if let Err(e) = root.apply_directive(d, *line) {
                errors.push(e);
            }
        }
        // Re-run with line tracking is handled by storing lines in tokens; directives currently lose lines.
        // Keep messages useful by assigning line numbers via a second pass over raw lines when needed.
        let mut locations = Vec::new();
        for (words, line, sub_dirs) in loc_blocks {
            let mut loc_block = ParsedBlock::new();
            let matcher = match compile_matcher(&words, line) {
                Ok(m) => m,
                Err(e) => {
                    errors.push(e);
                    continue;
                }
            };
            for (d, dline) in &sub_dirs {
                if let Err(e) = loc_block.apply_directive(d, *dline) {
                    errors.push(e);
                }
            }
            locations.push(NginxLocation {
                matcher,
                request_headers: loc_block.request_headers,
                response_hide: loc_block.response_hide,
                response_add: loc_block.response_add,
                proxy_redirects: loc_block.proxy_redirects,
                redirect_off: loc_block.redirect_off,
                redirect_default: loc_block.redirect_default,
                sni_server_name: loc_block.sni_server_name,
                sni_name: loc_block.sni_name,
            });
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let touched: HashSet<String> = root
            .request_headers
            .iter()
            .map(|h| h.name.to_ascii_lowercase())
            .collect();
        Ok(Self {
            source: src.to_string(),
            request_headers: root.request_headers,
            response_hide: root.response_hide,
            response_add: root.response_add,
            proxy_redirects: root.proxy_redirects,
            redirect_off: root.redirect_off,
            redirect_default: root.redirect_default,
            sni_server_name: root.sni_server_name,
            sni_name: root.sni_name,
            locations,
            touched_request_headers: touched,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.source.trim().is_empty()
    }

    /// Returns the selected location block (longest prefix / exact / regex).
    pub fn select_location(&self, rel_path: &str) -> Option<&NginxLocation> {
        let mut exact: Option<&NginxLocation> = None;
        let mut best_prefix: Option<(usize, &NginxLocation)> = None;
        let mut regexes: Vec<&NginxLocation> = Vec::new();
        for loc in &self.locations {
            match &loc.matcher {
                LocationMatcher::Exact(p) => {
                    if p == rel_path {
                        exact = Some(loc);
                    }
                }
                LocationMatcher::Prefix(p) => {
                    if rel_path.starts_with(p.as_str()) {
                        if best_prefix.map(|(l, _)| p.len() > l).unwrap_or(true) {
                            best_prefix = Some((p.len(), loc));
                        }
                    }
                }
                LocationMatcher::Regex(_, _) => regexes.push(loc),
            }
        }
        if let Some(e) = exact {
            return Some(e);
        }
        for loc in regexes {
            if let LocationMatcher::Regex(re, neg) = &loc.matcher {
                let m = re.is_match(rel_path);
                if m != *neg {
                    return Some(loc);
                }
            }
        }
        best_prefix.map(|(_, l)| l)
    }

    pub fn touches_request_header(&self, name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        if self.touched_request_headers.contains(&lower) {
            return true;
        }
        self.locations.iter().any(|l| {
            l.request_headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case(name))
        })
    }

    fn effective_request_headers<'a>(&'a self, loc: Option<&'a NginxLocation>) -> &'a [HeaderOp] {
        if let Some(loc) = loc {
            if !loc.request_headers.is_empty() {
                return &loc.request_headers;
            }
        }
        &self.request_headers
    }

    fn effective_response_hide<'a>(&'a self, loc: Option<&'a NginxLocation>) -> &'a [String] {
        if let Some(loc) = loc {
            if !loc.response_hide.is_empty() {
                return &loc.response_hide;
            }
        }
        &self.response_hide
    }

    fn effective_response_add<'a>(&'a self, loc: Option<&'a NginxLocation>) -> &'a [AddHeader] {
        if let Some(loc) = loc {
            if !loc.response_add.is_empty() {
                return &loc.response_add;
            }
        }
        &self.response_add
    }

    pub fn apply_request_headers(&self, headers: &mut HeaderMap, rel_path: &str, ctx: &NginxCtx<'_>) {
        let loc = self.select_location(rel_path);
        for op in self.effective_request_headers(loc) {
            let value = expand_vars(&op.value, ctx, headers);
            let Ok(name) = HeaderName::from_bytes(op.name.as_bytes()) else { continue };
            if op.value.is_empty() || value.is_empty() && !op.value.contains('$') {
                headers.remove(&name);
                continue;
            }
            if let Ok(hv) = HeaderValue::from_str(&value) {
                headers.insert(name, hv);
            }
        }
    }

    pub fn apply_response_headers(&self, headers: &mut HeaderMap, rel_path: &str, ctx: &NginxCtx<'_>) {
        let loc = self.select_location(rel_path);
        for name in self.effective_response_hide(loc) {
            if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
                headers.remove(&hn);
            }
        }
        let status = StatusCode::from_u16(ctx.status).unwrap_or(StatusCode::OK);
        for add in self.effective_response_add(loc) {
            if !add.always && !default_add_status(status) {
                continue;
            }
            let value = expand_vars(&add.value, ctx, headers);
            let Ok(name) = HeaderName::from_bytes(add.name.as_bytes()) else { continue };
            if let Ok(hv) = HeaderValue::from_str(&value) {
                headers.append(name, hv);
            }
        }
        self.rewrite_response_redirects(headers, rel_path, ctx);
    }

    pub fn rewrite_response_redirects(&self, headers: &mut HeaderMap, rel_path: &str, ctx: &NginxCtx<'_>) {
        let loc = self.select_location(rel_path);
        let off = loc.map(|l| l.redirect_off).unwrap_or(self.redirect_off);
        if off {
            return;
        }
        let default = loc.map(|l| l.redirect_default).unwrap_or(self.redirect_default);
        let explicit: &[(String, String)] = match loc {
            Some(l) if l.redirect_off || l.redirect_default || !l.proxy_redirects.is_empty() => &l.proxy_redirects,
            _ => &self.proxy_redirects,
        };
        let apply = |value: &str| -> String {
            let mut v = value.to_string();
            if default {
                v = default_redirect_rewrite(&v, ctx);
            }
            for (from, to) in explicit {
                let from_s = expand_vars(from, ctx, headers);
                if from_s.is_empty() {
                    continue;
                }
                if let Some(rest) = v.strip_prefix(from_s.as_str()) {
                    let to_s = expand_vars(to, ctx, headers);
                    v = format!("{to_s}{rest}");
                    break;
                }
            }
            v
        };
        let new_location = headers.get(header::LOCATION).and_then(|v| v.to_str().ok()).map(|v| apply(v));
        let new_refresh = headers.get(header::REFRESH).and_then(|v| v.to_str().ok()).map(|refresh| {
            if let Some(pos) = refresh.to_ascii_lowercase().find("url=") {
                let (prefix, rest) = refresh.split_at(pos + 4);
                let url_part = rest.trim();
                format!("{prefix}{}", apply(url_part))
            } else {
                refresh.to_string()
            }
        });
        drop(apply);
        if let Some(locv) = new_location {
            if let Ok(hv) = HeaderValue::from_str(&locv) {
                headers.insert(header::LOCATION, hv);
            }
        }
        if let Some(refresh) = new_refresh {
            if let Ok(hv) = HeaderValue::from_str(&refresh) {
                headers.insert(header::REFRESH, hv);
            }
        }
    }

    pub fn sni_override(&self, rel_path: &str) -> (Option<bool>, Option<String>) {
        let loc = self.select_location(rel_path);
        if let Some(l) = loc {
            if l.sni_server_name.is_some() || l.sni_name.is_some() {
                return (l.sni_server_name, l.sni_name.clone());
            }
        }
        (self.sni_server_name, self.sni_name.clone())
    }
}

fn default_add_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 200 | 204 | 301 | 302 | 303 | 304 | 307 | 308)
}

fn default_redirect_rewrite(value: &str, ctx: &NginxCtx<'_>) -> String {
    if ctx.upstream_authority.is_empty() {
        return value.to_string();
    }
    let upstream_http = format!("{}://{}", ctx.upstream_scheme, ctx.upstream_authority);
    let upstream_https = format!("https://{}", ctx.upstream_authority);
    let upstream_http2 = format!("http://{}", ctx.upstream_authority);
    let front_origin = format!("{}://{}", ctx.scheme, ctx.http_host);
    let prefix = format!("{}{}", front_origin, ctx.frontend_path.trim_end_matches('/'));
    if let Some(rest) = value.strip_prefix(&upstream_http).or_else(|| value.strip_prefix(&upstream_https)).or_else(|| value.strip_prefix(&upstream_http2)) {
        return format!("{prefix}{rest}");
    }
    value.to_string()
}

static VAR_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\$(?:\{([A-Za-z0-9_]+)\}|([A-Za-z0-9_]+))").unwrap());

pub fn expand_vars(template: &str, ctx: &NginxCtx<'_>, current_headers: &HeaderMap) -> String {
    if !template.contains('$') {
        return template.to_string();
    }
    VAR_RE
        .replace_all(template, |caps: &regex::Captures<'_>| {
            let name = caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str()).unwrap_or("");
            variable_value(name, ctx, current_headers)
        })
        .into_owned()
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

pub fn variable_value(name: &str, ctx: &NginxCtx<'_>, current_headers: &HeaderMap) -> String {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "remote_addr" => ctx.remote_addr.to_string(),
        "remote_port" => String::new(),
        "scheme" => ctx.scheme.to_string(),
        "host" => ctx.host.to_string(),
        "http_host" => ctx.http_host.to_string(),
        "request_uri" => ctx.request_uri.to_string(),
        "uri" | "document_uri" => ctx.path.to_string(),
        "args" | "query_string" => ctx.query.to_string(),
        "is_args" => {
            if ctx.query.is_empty() { String::new() } else { "?".to_string() }
        }
        "server_port" => ctx.server_port.to_string(),
        "server_name" => ctx.host.to_string(),
        "method" | "request_method" => ctx.method.to_string(),
        "status" => ctx.status.to_string(),
        "proxy_add_x_forwarded_for" => {
            let existing = header_value(current_headers, "x-forwarded-for")
                .or_else(|| header_value(ctx.request_headers, "x-forwarded-for"))
                .unwrap_or_default();
            if existing.trim().is_empty() {
                ctx.remote_addr.to_string()
            } else {
                format!("{}, {}", existing.trim(), ctx.remote_addr)
            }
        }
        "proxy_host" => ctx.upstream_authority.to_string(),
        "proxy_scheme" => ctx.upstream_scheme.to_string(),
        "http2" => String::new(),
        "http3" => String::new(),
        _ => {
            if let Some(rest) = lower.strip_prefix("http_") {
                let hn = rest.replace('_', "-");
                return header_value(ctx.request_headers, &hn)
                    .or_else(|| header_value(current_headers, &hn))
                    .unwrap_or_default();
            }
            if let Some(rest) = lower.strip_prefix("arg_") {
                for pair in ctx.query.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k.eq_ignore_ascii_case(rest) {
                            return percent_encoding::percent_decode_str(v).decode_utf8_lossy().to_string();
                        }
                    }
                }
                return String::new();
            }
            if let Some(rest) = lower.strip_prefix("cookie_") {
                if let Some(cookie) = header_value(ctx.request_headers, "cookie") {
                    for part in cookie.split(';') {
                        if let Some((k, v)) = part.trim().split_once('=') {
                            if k.eq_ignore_ascii_case(rest) {
                                return v.to_string();
                            }
                        }
                    }
                }
                return String::new();
            }
            if let Some(rest) = lower.strip_prefix("sent_http_") {
                let hn = rest.replace('_', "-");
                if let Some(headers) = ctx.response_headers {
                    return header_value(headers, &hn).unwrap_or_default();
                }
                return header_value(current_headers, &hn).unwrap_or_default();
            }
            if let Some(rest) = lower.strip_prefix("upstream_http_") {
                let hn = rest.replace('_', "-");
                if let Some(headers) = ctx.response_headers {
                    return header_value(headers, &hn).unwrap_or_default();
                }
                return header_value(current_headers, &hn).unwrap_or_default();
            }
            if lower == "upstream_status" || lower == "upstream_addr" {
                return if lower == "upstream_status" { ctx.status.to_string() } else { ctx.upstream_authority.to_string() };
            }
            String::new()
        }
    }
}

pub fn validate_configuration(src: &str) -> Result<(), Vec<String>> {
    CompiledNginx::compile(src).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_directives() {
        let cfg = CompiledNginx::compile(
            "proxy_set_header X-Real-IP $remote_addr;\n\
             proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
             proxy_hide_header X-Powered-By;\n\
             add_header X-Test ok always;\n\
             location /api/ {\n\
               proxy_set_header X-Api 1;\n\
               add_header X-Loc yes;\n\
             }",
        )
        .unwrap();
        assert_eq!(cfg.request_headers.len(), 2);
        assert_eq!(cfg.locations.len(), 1);
        assert_eq!(cfg.response_hide, vec!["x-powered-by"]);
    }

    #[test]
    fn reports_syntax_errors() {
        let err = CompiledNginx::compile("proxy_set_header X-A 1").unwrap_err();
        assert!(err[0].contains("missing ';'"));
        let err = CompiledNginx::compile("bogus_directive on;").unwrap_err();
        assert!(err[0].contains("unsupported directive"));
    }

    #[test]
    fn location_matching() {
        let cfg = CompiledNginx::compile("location /api/ { add_header X-A 1; } location = /exact { add_header X-B 1; } location ~ ^/re/[0-9]+$ { add_header X-C 1; }").unwrap();
        assert!(matches!(cfg.select_location("/exact").unwrap().matcher, LocationMatcher::Exact(_)));
        assert!(matches!(cfg.select_location("/re/123").unwrap().matcher, LocationMatcher::Regex(_, _)));
        assert!(matches!(cfg.select_location("/api/x").unwrap().matcher, LocationMatcher::Prefix(_)));
    }
}
