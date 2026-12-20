use crate::eventcenter::*;
use crate::messagechannels;
use chrono::{Datelike, Duration, Timelike, Utc};
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::time::Duration as StdDuration;

fn ec_s(v: &Value) -> String { v.as_str().unwrap_or("").to_string() }
fn ec_i(v: &Value) -> Option<i64> {
    if let Some(n) = v.as_i64() { return Some(n); }
    if let Some(n) = v.as_u64() { return i64::try_from(n).ok(); }
    if let Some(f) = v.as_f64() { if f.fract() == 0.0 { return Some(f as i64); } }
    if let Some(s) = v.as_str() { return s.trim().parse().ok(); }
    None
}
fn ec_b(v: &Value) -> bool { v.as_bool().unwrap_or(false) }
fn sha_hex(s: &str) -> String {
    let mut h = Sha256::new(); h.update(s.as_bytes()); hex::encode(h.finalize())
}
fn json_str(v: &Value) -> String { serde_json::to_string(v).unwrap_or_default() }

// ---------------- template references ----------------
pub fn scan_refs_text(s: &str, out: &mut HashSet<String>) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'{' { i += 1; continue; }
        let j = i + 1;
        if j >= bytes.len() { break; }
        let c = bytes[j];
        if !((c.is_ascii_lowercase() || c.is_ascii_uppercase() || c == b'_')) { i += 1; continue; }
        let mut k = j;
        let mut valid = true;
        while k < bytes.len() && bytes[k] != b'}' {
            let ch = bytes[k];
            if !((ch.is_ascii_lowercase() || ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == b'_' || ch == b'.' || ch == b'-')) { valid = false; break; }
            k += 1;
        }
        if valid && k < bytes.len() && bytes[k] == b'}' {
            let r = &s[j..k];
            if !r.is_empty() { out.insert(r.to_string()); }
            i = k + 1;
        } else { i += 1; }
    }
}
pub fn scan_refs_value(v: &Value, out: &mut HashSet<String>) {
    match v {
        Value::String(s) => scan_refs_text(s, out),
        Value::Array(a) => for it in a { scan_refs_value(it, out); },
        Value::Object(o) => { let mut keys: Vec<&String> = o.keys().collect(); keys.sort(); for k in keys { scan_refs_value(&o[k], out); } }
        _ => {}
    }
}
impl EventCenterManager {
    pub fn allowed_template_ref(&self, event_type: &str, r: &str) -> bool {
        if self.common_vars.contains_key(r) { return true; }
        if r == "event.payload" || r.starts_with("event.labels.") || r == "event.labels" { return true; }
        let Some(spec) = self.specs_by_type.get(event_type) else { return false; };
        let mut name = r;
        if let Some(stripped) = r.strip_prefix("event.payload.") { name = stripped; }
        if name.contains('.') { return false; }
        spec.get("variables").and_then(|v| v.as_array()).map(|a| a.iter().any(|v| v.get("name").and_then(|x| x.as_str()) == Some(name))).unwrap_or(false)
    }
    fn validate_template_refs(&self, event_type: &str, vals: &[Value]) -> Result<(), String> {
        let mut refs = HashSet::new();
        for v in vals { scan_refs_value(v, &mut refs); }
        let mut sorted: Vec<String> = refs.into_iter().collect(); sorted.sort();
        for r in sorted { if !self.allowed_template_ref(event_type, &r) { return Err(format!("unknown template variable {}", r)); } }
        Ok(())
    }
    fn lookup_template(ctx: &Value, path: &str) -> Option<Value> {
        let mut cur = ctx.clone();
        for p in path.split('.') {
            match cur {
                Value::Object(m) => cur = m.get(p)?.clone(),
                Value::Array(a) => { let idx: usize = p.parse().ok()?; cur = a.get(idx)?.clone(); }
                _ => return None,
            }
        }
        Some(cur)
    }
    fn template_val_str(v: &Value) -> String {
        match v {
            Value::Null => String::new(),
            Value::String(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            other => other.to_string(),
        }
    }
    pub fn render_template_string(&self, s: &str, ctx: &Value) -> String {
        if !s.contains('{') { return s.to_string(); }
        let bytes = s.as_bytes();
        let mut out = String::new();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] != b'{' { out.push_str(&s[i..i + 1]); i += 1; continue; }
            let j = i + 1;
            if j >= bytes.len() { out.push('{'); i += 1; continue; }
            let c = bytes[j];
            if !(c.is_ascii_lowercase() || c.is_ascii_uppercase() || c == b'_') { out.push('{'); i += 1; continue; }
            let mut k = j; let mut valid = true;
            while k < bytes.len() && bytes[k] != b'}' {
                let ch = bytes[k];
                if !(ch.is_ascii_lowercase() || ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == b'_' || ch == b'.' || ch == b'-') { valid = false; break; }
                k += 1;
            }
            if valid && k < bytes.len() && bytes[k] == b'}' {
                let r = &s[j..k];
                if let Some(v) = Self::lookup_template(ctx, r) {
                    out.push_str(&Self::template_val_str(&v));
                    i = k + 1;
                    continue;
                }
            }
            out.push('{'); i += 1;
        }
        out
    }
    pub fn render_template_any(&self, v: &Value, ctx: &Value) -> Value {
        match v {
            Value::String(s) => json!(self.render_template_string(s, ctx)),
            Value::Array(a) => Value::Array(a.iter().map(|x| self.render_template_any(x, ctx)).collect()),
            Value::Object(o) => Value::Object(o.iter().map(|(k, val)| (k.clone(), self.render_template_any(val, ctx))).collect()),
            other => other.clone(),
        }
    }

    // ---------------- action config validation ----------------
    fn secret_allowed_key(type_id: &str, key: &str) -> bool {
        match type_id {
            "http" => matches!(key, "bearerToken" | "basicUsername" | "basicPassword" | "apiKey" | "proxyUsername" | "proxyPassword"),
            _ => false,
        }
    }
    fn resolve_secret_updates(type_id: &str, existing_vals: &Value, existing_states: &Value, incoming: Option<&Value>) -> Result<(Value, Value), String> {
        let mut vals = existing_vals.as_object().cloned().unwrap_or_default();
        let mut states = existing_states.as_object().cloned().unwrap_or_default();
        let Some(incoming) = incoming else { return Ok((Value::Object(vals), Value::Object(states))); };
        if incoming.is_null() { return Ok((Value::Object(vals), Value::Object(states))); }
        let Some(m) = incoming.as_object() else { return Err("invalid secrets".into()); };
        let now = ec_now_iso();
        for (key, raw) in m {
            if !Self::secret_allowed_key(type_id, key) { return Err(format!("unknown secret {}", key)); }
            let (action, val) = match raw {
                Value::String(s) => ("replace".to_string(), s.clone()),
                Value::Object(o) => {
                    let mut a = o.get("action").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                    if a.is_empty() { a = "replace".into(); }
                    (a, o.get("value").and_then(|v| v.as_str()).unwrap_or("").to_string())
                }
                Value::Null => ("keep".to_string(), String::new()),
                _ => return Err("invalid secret update".into()),
            };
            match action.as_str() {
                "keep" => {}
                "clear" => { vals.remove(key); states.remove(key); }
                "replace" => {
                    if val.is_empty() {
                        if !vals.contains_key(key) { return Err(format!("empty secret {}", key)); }
                    } else {
                        vals.insert(key.clone(), json!(val));
                        let prev = states.get(key).and_then(|s| s.get("version")).and_then(ec_i).unwrap_or(0);
                        states.insert(key.clone(), json!({"version": prev + 1, "rotatedAt": now}));
                    }
                }
                _ => return Err("invalid secret action".into()),
            }
        }
        Ok((Value::Object(vals), Value::Object(states)))
    }
    fn parse_action_config(&self, type_id: &str, cfg: &Value, secret_vals: &Value, event_type: &str) -> Result<(Value, Value), String> {
        match type_id {
            "http" => self.parse_http_config(cfg, secret_vals, event_type),
            "script" => self.parse_script_config(cfg, secret_vals, event_type),
            _ => Err("unknown action type".into()),
        }
    }
    fn parse_http_config(&self, cfg: &Value, secret_vals: &Value, event_type: &str) -> Result<(Value, Value), String> {
        let Some(c) = cfg.as_object() else { return Err("config required".into()); };
        let allowed = ["url","method","headers","body","contentType","authentication","apiKeyHeader","disableContentCheck","successContents","timeoutSeconds","retryCount","retryIntervalMs","network","proxyType","proxyAddress","insecureTls"];
        for k in c.keys() { if !allowed.contains(&k.as_str()) { return Err(format!("unknown config field {}", k)); } }
        let url = match c.get("url") { Some(Value::String(s)) if !s.trim().is_empty() && s.len() <= 8192 => s.clone(), _ => return Err("invalid url".into()) };
        let method = match c.get("method") { Some(Value::String(s)) if matches!(s.as_str(), "GET"|"POST"|"PUT"|"PATCH"|"DELETE") => s.clone(), _ => return Err("invalid method".into()) };
        let disable = match c.get("disableContentCheck") { Some(Value::Bool(b)) => *b, _ => return Err("disableContentCheck required".into()) };
        let mut headers: Vec<(String, String)> = vec![];
        if let Some(raw) = c.get("headers") { if !raw.is_null() {
            let Some(arr) = raw.as_array() else { return Err("invalid headers".into()); };
            if arr.len() > 64 { return Err("too many headers".into()); }
            let mut seen = HashSet::new();
            for it in arr {
                let Some(hm) = it.as_object() else { return Err("invalid header".into()); };
                for k in hm.keys() { if k != "name" && k != "value" { return Err("invalid header field".into()); } }
                let (Some(name), Some(value)) = (hm.get("name").and_then(|v| v.as_str()), hm.get("value").and_then(|v| v.as_str())) else { return Err("invalid header".into()); };
                if name.trim().is_empty() { return Err("invalid header".into()); }
                let lk = name.trim().to_ascii_lowercase();
                if !seen.insert(lk) { return Err("duplicate header".into()); }
                headers.push((name.to_string(), value.to_string()));
            }
        }}
        let body = match c.get("body") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) if s.len() <= 262144 => s.clone(),
            _ => return Err("invalid body".into()),
        };
        let content_type = match c.get("contentType") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) if s.len() <= 256 => s.clone(),
            _ => return Err("invalid contentType".into()),
        };
        let authentication = match c.get("authentication") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            _ => return Err("invalid authentication".into()),
        };
        if !matches!(authentication.as_str(), "" | "none" | "bearer" | "basic" | "api_key") { return Err("invalid authentication".into()); }
        let mut api_key_header = match c.get("apiKeyHeader") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) if s.len() <= 256 => s.clone(),
            _ => return Err("invalid apiKeyHeader".into()),
        };
        if authentication == "api_key" && api_key_header.is_empty() { api_key_header = "X-API-Key".into(); }
        let mut success_contents: Vec<String> = vec![];
        if let Some(raw) = c.get("successContents") { if !raw.is_null() {
            let Some(arr) = raw.as_array() else { return Err("invalid successContents".into()); };
            if arr.len() > 32 { return Err("too many successContents".into()); }
            for it in arr {
                match it { Value::String(s) if !s.is_empty() => success_contents.push(s.clone()), _ => return Err("invalid successContent".into()) }
            }
        }}
        if !disable && success_contents.is_empty() { return Err("successContents required".into()); }
        let mut timeout_seconds = 5i64;
        if let Some(v) = c.get("timeoutSeconds") { if !v.is_null() {
            let n = ec_i(v).ok_or("invalid timeoutSeconds")?;
            if !(1..=600).contains(&n) { return Err("invalid timeoutSeconds".into()); }
            timeout_seconds = n;
        }}
        let mut retry_count = 0i64;
        if let Some(v) = c.get("retryCount") { if !v.is_null() {
            let n = ec_i(v).ok_or("invalid retryCount")?;
            if !(0..=20).contains(&n) { return Err("invalid retryCount".into()); }
            retry_count = n;
        }}
        let mut retry_interval = 0i64;
        if let Some(v) = c.get("retryIntervalMs") { if !v.is_null() {
            let n = ec_i(v).ok_or("invalid retryIntervalMs")?;
            if !(0..=300000).contains(&n) { return Err("invalid retryIntervalMs".into()); }
            if retry_count > 0 && n < 500 { return Err("invalid retryIntervalMs".into()); }
            retry_interval = n;
        }}
        if retry_count > 0 && retry_interval == 0 { retry_interval = 500; }
        let mut network = "tcp".to_string();
        if let Some(v) = c.get("network") { if !v.is_null() {
            let Some(s) = v.as_str() else { return Err("invalid network".into()); };
            if !matches!(s, "tcp"|"tcp4"|"tcp6") { return Err("invalid network".into()); }
            network = s.to_string();
        }}
        let mut proxy_type = String::new();
        if let Some(v) = c.get("proxyType") { if !v.is_null() {
            let Some(s) = v.as_str() else { return Err("invalid proxyType".into()); };
            if !matches!(s, ""|"http"|"https"|"socks5") { return Err("invalid proxyType".into()); }
            proxy_type = s.to_string();
        }}
        let mut proxy_address = String::new();
        if let Some(v) = c.get("proxyAddress") { if !v.is_null() {
            let Some(s) = v.as_str() else { return Err("invalid proxyAddress".into()); };
            proxy_address = s.to_string();
        }}
        let mut insecure_tls = false;
        if let Some(v) = c.get("insecureTls") { if !v.is_null() {
            let Some(b) = v.as_bool() else { return Err("invalid insecureTls".into()); };
            insecure_tls = b;
        }}
        match authentication.as_str() {
            "bearer" => if secret_vals.get("bearerToken").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty() { return Err("bearerToken required".into()); },
            "basic" => {
                if secret_vals.get("basicUsername").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty() || secret_vals.get("basicPassword").and_then(|v| v.as_str()).unwrap_or("").is_empty() { return Err("basic credentials required".into()); }
            }
            "api_key" => if secret_vals.get("apiKey").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty() { return Err("apiKey required".into()); },
            _ => {}
        }
        if !url.contains('{') {
            match url::Url::parse(&url) {
                Ok(u) if matches!(u.scheme(), "http"|"https") && u.host_str().is_some() => {}
                _ => return Err("invalid url scheme".into()),
            }
        } else if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err("invalid url scheme".into());
        }
        let header_vals: Vec<Value> = headers.iter().map(|(_, v)| json!(v)).collect();
        let sc_vals: Vec<Value> = success_contents.iter().map(|s| json!(s)).collect();
        self.validate_template_refs(event_type, &[json!(url), json!(body), json!(content_type), json!(header_vals), json!(sc_vals)])?;
        let mut stored = Map::new();
        for k in allowed { if let Some(v) = c.get(k) { stored.insert(k.to_string(), v.clone()); } }
        let runtime = json!({
            "url": url, "method": method, "headers": headers.iter().map(|(a,b)| json!([a,b])).collect::<Vec<_>>(),
            "body": body, "contentType": content_type, "authentication": authentication,
            "apiKeyHeader": api_key_header, "disableContentCheck": disable,
            "successContents": success_contents, "timeoutSeconds": timeout_seconds,
            "retryCount": retry_count, "retryIntervalMs": retry_interval, "network": network,
            "proxyType": proxy_type, "proxyAddress": proxy_address, "insecureTls": insecure_tls
        });
        Ok((Value::Object(stored), runtime))
    }
    fn parse_script_config(&self, cfg: &Value, secret_vals: &Value, event_type: &str) -> Result<(Value, Value), String> {
        let Some(c) = cfg.as_object() else { return Err("config required".into()); };
        let allowed = ["script","arguments","environment","fileEnvironment","inheritEnvironment","maxOutputBytes","timeoutSeconds","workingDirectory"];
        for k in c.keys() { if !allowed.contains(&k.as_str()) { return Err(format!("unknown config field {}", k)); } }
        if secret_vals.as_object().map(|o| !o.is_empty()).unwrap_or(false) { return Err("script action has no secrets".into()); }
        let script = match c.get("script") { Some(Value::String(s)) if !s.trim().is_empty() && s.len() <= 65536 => s.clone(), _ => return Err("invalid script".into()) };
        let mut arguments: Vec<String> = vec![];
        if let Some(raw) = c.get("arguments") { if !raw.is_null() {
            let Some(arr) = raw.as_array() else { return Err("invalid arguments".into()); };
            if arr.len() > 64 { return Err("invalid arguments".into()); }
            for it in arr { match it { Value::String(s) if s.len() <= 8192 => arguments.push(s.clone()), _ => return Err("invalid argument".into()) } }
        }}
        let parse_env = |key: &str| -> Result<Map<String, Value>, String> {
            match c.get(key) {
                None | Some(Value::Null) => Ok(Map::new()),
                Some(Value::Object(m)) => {
                    if m.len() > 128 { return Err("invalid environment".into()); }
                    let mut out = Map::new();
                    for (k, v) in m { let Some(s) = v.as_str() else { return Err("invalid environment value".into()); }; out.insert(k.clone(), json!(s)); }
                    Ok(out)
                }
                _ => Err("invalid environment".into()),
            }
        };
        let environment = parse_env("environment")?;
        let file_environment = parse_env("fileEnvironment")?;
        let mut inherit_env: Option<Vec<String>> = None;
        if let Some(raw) = c.get("inheritEnvironment") { if !raw.is_null() {
            let Some(arr) = raw.as_array() else { return Err("invalid inheritEnvironment".into()); };
            if arr.len() > 128 { return Err("invalid inheritEnvironment".into()); }
            let mut v = vec![];
            for it in arr { let Some(s) = it.as_str() else { return Err("invalid inheritEnvironment".into()); }; v.push(s.to_string()); }
            inherit_env = Some(v);
        }}
        let mut max_output = 65536i64;
        if let Some(v) = c.get("maxOutputBytes") { if !v.is_null() {
            let n = ec_i(v).ok_or("invalid maxOutputBytes")?;
            if !(1..=4194304).contains(&n) { return Err("invalid maxOutputBytes".into()); }
            max_output = n;
        }}
        let mut timeout_seconds = 600i64;
        if let Some(v) = c.get("timeoutSeconds") { if !v.is_null() {
            let n = ec_i(v).ok_or("invalid timeoutSeconds")?;
            if !(1..=600).contains(&n) { return Err("invalid timeoutSeconds".into()); }
            timeout_seconds = n;
        }}
        let mut working_dir = String::new();
        if let Some(v) = c.get("workingDirectory") { if !v.is_null() {
            let Some(s) = v.as_str() else { return Err("invalid workingDirectory".into()); };
            working_dir = s.to_string();
        }}
        self.validate_template_refs(event_type, &[json!(script), json!(arguments), json!(environment), json!(file_environment), json!(inherit_env), json!(working_dir)])?;
        let mut stored = Map::new();
        for k in allowed { if let Some(v) = c.get(k) { stored.insert(k.to_string(), v.clone()); } }
        let runtime = json!({
            "script": script, "arguments": arguments, "environment": environment, "fileEnvironment": file_environment,
            "inheritEnvironment": match inherit_env { Some(v) => json!(v), None => Value::Null },
            "maxOutputBytes": max_output, "timeoutSeconds": timeout_seconds, "workingDirectory": working_dir, "platform": "linux"
        });
        Ok((Value::Object(stored), runtime))
    }
    fn action_fields(&self, rt: &Value, event_map: &Value) -> Value {
        let ctx = json!({"event": event_map});
        let typ = rt.get("platform").is_some() && rt.get("script").is_some();
        if typ {
            let render_str = |v: &Value| self.render_template_string(v.as_str().unwrap_or(""), &ctx);
            let args: Vec<Value> = rt.get("arguments").and_then(|v| v.as_array()).cloned().unwrap_or_default().iter().map(|a| json!(render_str(a))).collect();
            let env_map = |v: &Value| -> Value {
                let mut m = Map::new();
                if let Some(o) = v.as_object() { for (k, val) in o { m.insert(k.clone(), json!(render_str(val))); } }
                Value::Object(m)
            };
            return json!({
                "arguments": args,
                "environment": env_map(&rt["environment"]),
                "fileEnvironment": env_map(&rt["fileEnvironment"]),
                "inheritEnvironment": rt.get("inheritEnvironment").cloned().unwrap_or(Value::Null),
                "maxOutputBytes": rt["maxOutputBytes"],
                "platform": "linux",
                "script": render_str(&rt["script"]),
                "timeoutSeconds": rt["timeoutSeconds"],
                "workingDirectory": render_str(&rt["workingDirectory"])
            });
        }
        let render_str = |v: &Value| self.render_template_string(v.as_str().unwrap_or(""), &ctx);
        let url = render_str(&rt["url"]);
        let body = render_str(&rt["body"]);
        let ct = render_str(&rt["contentType"]);
        let mut headers = Map::new();
        let mut has_ct = false;
        if let Some(arr) = rt.get("headers").and_then(|v| v.as_array()) {
            for h in arr {
                if let Some(pair) = h.as_array() {
                    if pair.len() >= 2 {
                        let name = render_str(&pair[0]);
                        let val = render_str(&pair[1]);
                        if name.eq_ignore_ascii_case("content-type") { has_ct = true; }
                        headers.insert(name, json!(val));
                    }
                }
            }
        }
        if !body.is_empty() && !has_ct {
            let v = if ct.is_empty() { "application/json;charset=utf-8".to_string() } else { ct };
            headers.insert("Content-Type".into(), json!(v));
        }
        let sc: Vec<Value> = rt.get("successContents").and_then(|v| v.as_array()).cloned().unwrap_or_default().iter().map(|s| json!(render_str(s))).collect();
        json!({
            "authentication": rt["authentication"], "body": body, "disableContentCheck": rt["disableContentCheck"],
            "headers": Value::Object(headers), "insecureTls": rt["insecureTls"], "method": rt["method"],
            "network": rt["network"], "proxyAddress": rt["proxyAddress"], "proxyType": rt["proxyType"],
            "retryCount": rt["retryCount"], "retryIntervalMs": rt["retryIntervalMs"],
            "successContents": sc, "timeoutSeconds": rt["timeoutSeconds"], "url": url
        })
    }
    fn action_resource_dto(inst: &Value) -> Value {
        let mut secrets = Map::new();
        if let Some(o) = inst.get("secrets").and_then(|v| v.as_object()) {
            for (k, st) in o {
                secrets.insert(k.clone(), json!({"configured":true,"mask":"********","version":st.get("version").cloned().unwrap_or(json!(1)),"rotatedAt":st.get("rotatedAt").cloned().unwrap_or(json!(""))}));
            }
        }
        let mut out = json!({
            "id": inst["id"], "version": inst["version"], "typeId": inst["typeId"], "name": inst["name"],
            "enabled": inst["enabled"], "config": inst.get("config").cloned().unwrap_or(json!({})),
            "secrets": Value::Object(secrets), "createdAt": inst["createdAt"], "updatedAt": inst["updatedAt"]
        });
        if let Some(et) = inst.get("eventType").and_then(|v| v.as_str()) { if !et.is_empty() { out["eventType"] = json!(et); } }
        out
    }
    fn find_action_index(st: &Value, id: &str) -> Option<usize> {
        st.pointer("/LocalActions/instances").and_then(|v| v.as_array()).and_then(|a| a.iter().position(|x| x.get("id").and_then(|v| v.as_str()) == Some(id)))
    }
    fn action_references(st: &Value, action_id: &str) -> Vec<String> {
        let mut refs = vec![];
        if let Some(rules) = st.get("AutomationRules").and_then(|v| v.as_array()) {
            for rule in rules {
                if let Some(steps) = rule.get("steps").and_then(|v| v.as_array()) {
                    for stp in steps {
                        if stp.get("kind").and_then(|v| v.as_str()) != Some("action") { continue; }
                        if stp.pointer("/action/localActionId").and_then(|v| v.as_str()) == Some(action_id) {
                            if let Some(sid) = stp.get("id").and_then(|v| v.as_str()) { if !sid.is_empty() { refs.push(format!("event:automation-step:{}", sid)); } }
                        }
                    }
                }
            }
        }
        refs.sort(); refs.dedup(); refs
    }
    fn action_impact_token(st: &Value, inst: &Value) -> (String, Vec<String>) {
        let refs = Self::action_references(st, inst.get("id").and_then(|v| v.as_str()).unwrap_or(""));
        let mut secret_keys: Vec<String> = inst.get("secrets").and_then(|v| v.as_object()).map(|o| o.keys().cloned().collect()).unwrap_or_default();
        secret_keys.sort();
        let payload = json!({
            "id": inst["id"], "version": inst["version"], "typeId": inst["typeId"], "name": inst["name"],
            "enabled": inst["enabled"], "eventType": inst.get("eventType").cloned().unwrap_or(json!("")),
            "config": inst.get("config").cloned().unwrap_or(json!({})), "secrets": secret_keys, "references": refs
        });
        (sha_hex(&json_str(&payload)), refs)
    }
    fn action_definition_hash(st: &Value, inst: &Value) -> String {
        let refs = Self::action_references(st, inst.get("id").and_then(|v| v.as_str()).unwrap_or(""));
        let payload = json!({
            "id": inst["id"], "version": inst["version"], "typeId": inst["typeId"], "name": inst["name"],
            "enabled": inst["enabled"], "eventType": inst.get("eventType").cloned().unwrap_or(json!("")),
            "config": inst.get("config").cloned().unwrap_or(json!({})), "references": refs
        });
        sha_hex(&json_str(&payload))
    }
    fn validate_action_mutation(&self, st: &Value, type_id: &str, name: &str, enabled: bool, event_type: &str, cfg: &Value, incoming_secrets: Option<&Value>, existing: Option<&Value>, existing_vals: &Value, existing_states: &Value) -> Result<(Value, Value, Value, Value), String> {
        if !self.actions_types_by_id.contains_key(type_id) { return Err("unknown action type".into()); }
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 128 { return Err("invalid name".into()); }
        if let Some(insts) = st.pointer("/LocalActions/instances").and_then(|v| v.as_array()) {
            for inst in insts {
                if let Some(ex) = existing { if inst.get("id") == ex.get("id") { continue; } }
                if inst.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().eq_ignore_ascii_case(name) { return Err("duplicate name".into()); }
            }
        }
        if !event_type.is_empty() && !self.specs_by_type.contains_key(event_type) { return Err("unknown event type".into()); }
        let (vals, states) = Self::resolve_secret_updates(type_id, existing_vals, existing_states, incoming_secrets)?;
        let (stored, rt) = self.parse_action_config(type_id, cfg, &vals, event_type)?;
        Ok((stored, rt, vals, states))
    }

    // ---------------- action endpoints ----------------
    pub fn action_types(&self) -> Value { serde_json::from_str(ACTION_TYPES_JSON).unwrap_or(json!({"list":[],"ret":0})) }
    pub fn action_instances_list(&self) -> Value {
        let st = self.inner.lock();
        let list: Vec<Value> = st.pointer("/LocalActions/instances").and_then(|v| v.as_array()).map(|a| a.iter().map(Self::action_resource_dto).collect()).unwrap_or_default();
        json!({"executionReady": true, "list": list, "ret": 0})
    }
    pub fn action_save(&self, id: &str, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let type_id_in = ec_s(&body["typeId"]);
        let name = ec_s(&body["name"]);
        let enabled = ec_b(&body["enabled"]);
        let event_type_in = ec_s(&body["eventType"]);
        let cfg = body.get("config").cloned().unwrap_or(json!({}));
        let secrets_in = body.get("secrets");
        let action = if id.is_empty() { "eventcenter.action_instance.create" } else { "eventcenter.action_instance.update" };
        let mut st = self.inner.lock();
        if !id.is_empty() {
            let Some(idx) = Self::find_action_index(&st, id) else { return Err(EcErr::new("action_instance_not_found", 1)); };
            let existing = st["LocalActions"]["instances"][idx].clone();
            let exp_ver = body.get("expectedVersion").and_then(ec_i).ok_or_else(|| EcErr::new("action_version_conflict", 1))?;
            if exp_ver as u64 != existing.get("version").and_then(|v| v.as_u64()).unwrap_or(0) { return Err(EcErr::new("action_version_conflict", 1)); }
            let expected_impact = ec_s(&body["expectedImpact"]);
            let (cur_tok, _) = Self::action_impact_token(&st, &existing);
            if expected_impact.is_empty() || expected_impact != cur_tok { return Err(EcErr::new("action_version_conflict", 1)); }
            let mut type_id = type_id_in;
            if type_id.is_empty() { type_id = ec_s(&existing["typeId"]); }
            let mut event_type = event_type_in;
            if event_type.is_empty() { event_type = ec_s(&existing["eventType"]); }
            let existing_vals = st.pointer(&format!("/LocalActions/secretValues/{}", id.replace('~', "~0").replace('/', "~1"))).cloned().unwrap_or(json!({}));
            let existing_states = existing.get("secrets").cloned().unwrap_or(json!({}));
            let (stored, _rt, vals, states) = match self.validate_action_mutation(&st, &type_id, &name, enabled, &event_type, &cfg, secrets_in, Some(&existing), &existing_vals, &existing_states) {
                Ok(x) => x,
                Err(_) => {
                    EventCenterManager::audit_locked(&mut st, actor, ip, ua, action, "action_instance", "failed", Some(json!({"code":"action_draft_invalid"})));
                    self.persist_locked(&st);
                    return Err(EcErr::new("action_draft_invalid", 1));
                }
            };
            let now = ec_now_iso();
            let new_ver = existing.get("version").and_then(ec_i).unwrap_or(0) + 1;
            let mut updated = existing.clone();
            updated["typeId"] = json!(type_id);
            updated["name"] = json!(name.trim());
            updated["enabled"] = json!(enabled);
            updated["eventType"] = json!(event_type);
            updated["config"] = stored;
            updated["secrets"] = states;
            updated["version"] = json!(new_ver);
            updated["updatedAt"] = json!(now);
            let res = Self::action_resource_dto(&updated);
            st["LocalActions"]["instances"][idx] = updated;
            if !vals.is_null() { st["LocalActions"]["secretValues"][id] = vals; }
            EventCenterManager::audit_locked(&mut st, actor, ip, ua, action, "action_instance", "success", None);
            self.persist_locked(&st);
            return Ok(json!({"resource":res,"ret":0}));
        }
        let (stored, _rt, vals, states) = match self.validate_action_mutation(&st, &type_id_in, &name, enabled, &event_type_in, &cfg, secrets_in, None, &json!({}), &json!({})) {
            Ok(x) => x,
            Err(_) => {
                EventCenterManager::audit_locked(&mut st, actor, ip, ua, action, "action_instance", "failed", Some(json!({"code":"action_draft_invalid"})));
                self.persist_locked(&st);
                return Err(EcErr::new("action_draft_invalid", 1));
            }
        };
        let now = ec_now_iso();
        let new_id = format!("event_action_{}", messagechannels::random_hex(12));
        let inst = json!({
            "id": new_id, "version": 1, "typeId": type_id_in, "name": name.trim(), "enabled": enabled,
            "eventType": event_type_in, "config": stored, "secrets": states, "createdAt": now, "updatedAt": now
        });
        if let Some(arr) = st.pointer_mut("/LocalActions/instances").and_then(|v| v.as_array_mut()) { arr.push(inst.clone()); }
        let av = st.pointer("/LocalActions/version").and_then(ec_i).unwrap_or(0) + 1;
        st["LocalActions"]["version"] = json!(av);
        if !vals.is_null() { st["LocalActions"]["secretValues"][new_id.as_str()] = vals; }
        let res = Self::action_resource_dto(&inst);
        EventCenterManager::audit_locked(&mut st, actor, ip, ua, action, "action_instance", "success", None);
        self.persist_locked(&st);
        Ok(json!({"resource":res,"ret":0}))
    }
    pub fn action_impact(&self, id: &str) -> Result<Value, EcErr> {
        let st = self.inner.lock();
        let Some(idx) = Self::find_action_index(&st, id) else { return Err(EcErr::new("action_instance_not_found", 1)); };
        let inst = &st["LocalActions"]["instances"][idx];
        let (tok, refs) = Self::action_impact_token(&st, inst);
        Ok(json!({"impact":{"references":refs,"complete":true,"version":inst["version"],"token":tok},"ret":0}))
    }
    pub fn action_delete(&self, id: &str, expected_version: Option<i64>, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let Some(ev) = expected_version else { return Err(EcErr::new("invalid_request", 1)); };
        if ev < 0 { return Err(EcErr::new("invalid_request", 1)); }
        let mut st = self.inner.lock();
        let Some(idx) = Self::find_action_index(&st, id) else { return Err(EcErr::new("action_instance_not_found", 1)); };
        let ver = st["LocalActions"]["instances"][idx].get("version").and_then(ec_i).unwrap_or(0);
        if ver != ev { return Err(EcErr::new("action_version_conflict", 1)); }
        if !Self::action_references(&st, id).is_empty() { return Err(EcErr::new("action_instance_referenced", 1)); }
        if let Some(arr) = st.pointer_mut("/LocalActions/instances").and_then(|v| v.as_array_mut()) { arr.remove(idx); }
        if let Some(o) = st.pointer_mut("/LocalActions/secretValues").and_then(|v| v.as_object_mut()) { o.remove(id); }
        let av = st.pointer("/LocalActions/version").and_then(ec_i).unwrap_or(0) + 1;
        st["LocalActions"]["version"] = json!(av);
        EventCenterManager::audit_locked(&mut st, actor, ip, ua, "eventcenter.action_instance.delete", "action_instance", "success", None);
        self.persist_locked(&st);
        Ok(json!({"ret":0}))
    }
    pub fn action_definitions(&self) -> Value {
        let st = self.inner.lock();
        let mut list = vec![];
        if let Some(insts) = st.pointer("/LocalActions/instances").and_then(|v| v.as_array()) {
            for inst in insts {
                let type_id = inst.get("typeId").and_then(|v| v.as_str()).unwrap_or("");
                let Some(td) = self.actions_types_by_id.get(type_id) else { continue; };
                let event_type = inst.get("eventType").and_then(|v| v.as_str()).unwrap_or("");
                let mut refs = HashSet::new();
                scan_refs_value(inst.get("config").unwrap_or(&json!({})), &mut refs);
                let mut props = Map::new();
                let mut req = vec![];
                for r in refs {
                    props.insert(r.clone(), json!({}));
                    let mut required = self.common_required.get(&r).copied().unwrap_or(false);
                    if !required {
                        if let Some(name) = r.strip_prefix("event.payload.") {
                            if let Some(spec) = self.specs_by_type.get(event_type) {
                                if spec.get("variables").and_then(|v| v.as_array()).map(|a| a.iter().any(|v| v.get("name").and_then(|v| v.as_str()) == Some(name) && v.get("required").and_then(|v| v.as_bool()).unwrap_or(false))).unwrap_or(false) { required = true; }
                            }
                        }
                    }
                    if required { req.push(r); }
                }
                req.sort();
                let mut def = json!({
                    "id": inst["id"], "name": inst["name"], "nameKey": "",
                    "descriptionKey": format!("eventcenter.actions.types.{}.description", type_id),
                    "inputSchema": {"additionalProperties":false,"properties":props,"required":req,"type":"object"},
                    "outputSchema": td.get("outputSchema").cloned().unwrap_or(json!({})),
                    "risk": td.get("risk").cloned().unwrap_or(json!("")),
                    "permissions": td.get("permissions").cloned().unwrap_or(json!([])),
                    "confirmation": td.get("confirmation").cloned().unwrap_or(json!({})),
                    "timeout": td.get("timeout").cloned().unwrap_or(json!(0)),
                    "idempotency": td.get("idempotency").cloned().unwrap_or(json!("")),
                    "useContexts": td.get("useContexts").cloned().unwrap_or(json!([])),
                    "executionRevision": {"version": inst["version"], "sha256": Self::action_definition_hash(&st, inst)}
                });
                if !event_type.is_empty() { def["eventType"] = json!(event_type); }
                list.push(json!({"definition":def,"kind":"instance","typeId":type_id,"enabled":inst["enabled"],"version":inst["version"]}));
            }
        }
        json!({"list":list,"ret":0})
    }
    pub fn action_editor_sample(&self, event_type: &str, sample_id: &str, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let sample = self.editor_sample(event_type, sample_id);
        let mut st = self.inner.lock();
        match sample {
            Some(env) => {
                EventCenterManager::audit_locked(&mut st, actor, ip, ua, "eventcenter.action_instance.sample", "action_instance", "success", None);
                self.persist_locked(&st);
                Ok(json!({"ret":0,"sample":env}))
            }
            None => {
                EventCenterManager::audit_locked(&mut st, actor, ip, ua, "eventcenter.action_instance.sample", "action_instance", "failed", Some(json!({"code":"action_sample_invalid"})));
                self.persist_locked(&st);
                Err(EcErr::new("action_sample_invalid", 1))
            }
        }
    }
    pub fn action_draft_preview(&self, body: &Value, _actor: &str, _ip: &str, _ua: &str) -> Result<Value, EcErr> {
        let instance_id = ec_s(&body["instanceId"]);
        let event_type = ec_s(&body["eventType"]);
        let sample_id = ec_s(&body["sampleId"]);
        let Some(mutation) = body.get("mutation").filter(|v| v.is_object()) else { return Err(EcErr::new("action_draft_invalid", 1)); };
        let Some(sample_map) = body.get("sample").filter(|v| v.is_object()) else { return Err(EcErr::new("action_sample_invalid", 1)); };
        if !self.specs_by_type.contains_key(&event_type) { return Err(EcErr::new("action_sample_invalid", 1)); }
        if let Some(ids) = self.sample_ids.get(&event_type) {
            if !ids.is_empty() && !ids.contains_key(&sample_id) { return Err(EcErr::new("action_sample_invalid", 1)); }
        } else if sample_id != "standard" { return Err(EcErr::new("action_sample_invalid", 1)); }
        let Some(sample_event) = sample_map.get("event").and_then(|ev| {
            if ec_s(&ev["type"]) != event_type || ec_s(&ev["id"]).is_empty() { return None; }
            if !ev.get("payload").map(|v| v.is_object()).unwrap_or(false) { return None; }
            for k in ["occurredAt","receivedAt"] { if ec_parse_time(ev.get(k).and_then(|v|v.as_str()).unwrap_or("")).is_none() { return None; } }
            if !ev.get("payload").map(|v| v.is_object()).unwrap_or(false) { return None; }
            Some(ev.clone())
        }) else { return Err(EcErr::new("action_sample_invalid", 1)); };
        let payload = sample_event.get("payload").cloned().unwrap_or(json!({}));
        if self.validate_payload(&event_type, &payload).is_err() { return Err(EcErr::new("action_sample_invalid", 1)); }
        let mut type_id = ec_s(&mutation["typeId"]);
        let name = ec_s(&mutation["name"]);
        let enabled = ec_b(&mutation["enabled"]);
        let mut mut_event_type = ec_s(&mutation["eventType"]);
        if mut_event_type.is_empty() { mut_event_type = event_type.clone(); }
        let cfg = mutation.get("config").cloned().unwrap_or(json!({}));
        let secrets_in = mutation.get("secrets");
        let st = self.inner.lock();
        let mut existing_vals = json!({});
        let mut existing_states = json!({});
        let mut existing: Option<Value> = None;
        if !instance_id.is_empty() {
            let Some(idx) = Self::find_action_index(&st, &instance_id) else { return Err(EcErr::new("action_draft_invalid", 1)); };
            let ex = st["LocalActions"]["instances"][idx].clone();
            let ev = mutation.get("expectedVersion").and_then(ec_i).ok_or_else(|| EcErr::new("action_draft_invalid", 1))?;
            if ev as u64 != ex.get("version").and_then(|v| v.as_u64()).unwrap_or(0) { return Err(EcErr::new("action_draft_invalid", 1)); }
            if type_id.is_empty() { type_id = ec_s(&ex["typeId"]); }
            if type_id != ec_s(&ex["typeId"]) { return Err(EcErr::new("action_draft_invalid", 1)); }
            existing_vals = st.pointer(&format!("/LocalActions/secretValues/{}", instance_id.replace('~', "~0").replace('/', "~1"))).cloned().unwrap_or(json!({}));
            existing_states = ex.get("secrets").cloned().unwrap_or(json!({}));
            existing = Some(ex);
        }
        let (stored, rt, vals, _states) = self.validate_action_mutation(&st, &type_id, &name, enabled, &mut_event_type, &cfg, secrets_in, existing.as_ref(), &existing_vals, &existing_states)
            .map_err(|_| EcErr::new("action_draft_invalid", 1))?;
        drop(st);
        let fields = self.action_fields(&rt, &sample_event);
        let token = messagechannels::random_hex(32);
        let expires = ec_now() + Duration::minutes(5);
        self.draft_tickets.lock().insert(token.clone(), json!({
            "token": token, "expires": ec_fmt(expires), "state": "ready", "typeId": type_id,
            "config": stored, "secrets": vals, "event": sample_event, "sampleId": sample_id,
            "eventType": mut_event_type, "instanceId": instance_id
        }));
        Ok(json!({"expiresAt": ec_fmt_cst(expires), "fields": fields, "ret": 0, "token": token}))
    }
    pub fn action_draft_status(&self, token: &str) -> Result<Value, EcErr> {
        let tickets = self.draft_tickets.lock();
        let Some(t) = tickets.get(token) else { return Err(EcErr::new("action_draft_expired", 1)); };
        let state = ec_s(&t["state"]);
        let expired = ec_parse_time(t.get("expires").and_then(|v| v.as_str()).unwrap_or("")).map(|e| ec_now() > e).unwrap_or(true);
        if state != "completed" && expired { return Err(EcErr::new("action_draft_expired", 1)); }
        let mut resp = json!({
            "errorCode": t.get("errorCode").and_then(|v| v.as_str()).unwrap_or(""),
            "invocationId": t.get("invocationId").and_then(|v| v.as_str()).unwrap_or(""),
            "ret": 0, "state": state
        });
        if state == "completed" { if let Some(r) = t.get("resource") { resp["resource"] = r.clone(); } }
        Ok(resp)
    }
    pub async fn action_draft_test(&self, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        if !ec_b(&body["confirmed"]) { return Err(EcErr::new("action_test_confirmation_required", 1)); }
        let token = ec_s(&body["token"]);
        let (ticket, replay) = {
            let mut tickets = self.draft_tickets.lock();
            let Some(t) = tickets.get_mut(&token) else { return Err(EcErr::new("action_draft_expired", 1)); };
            if ec_s(&t["state"]) == "completed" && t.get("resource").is_some() {
                let resp = json!({
                    "errorCode": t.get("errorCode").and_then(|v| v.as_str()).unwrap_or(""),
                    "invocationId": t.get("invocationId").and_then(|v| v.as_str()).unwrap_or(""),
                    "resource": t["resource"], "ret": 0, "state": "completed"
                });
                (None, Some(resp))
            } else {
                let exp = ec_parse_time(t.get("expires").and_then(|v| v.as_str()).unwrap_or("")).map(|e| ec_now() > e).unwrap_or(true);
                if exp { return Err(EcErr::new("action_draft_expired", 1)); }
                (Some(t.clone()), None)
            }
        };
        if let Some(resp) = replay { return Ok(resp); }
        let ticket = ticket.unwrap();
        let type_id = ec_s(&ticket["typeId"]);
        let cfg = ticket.get("config").cloned().unwrap_or(json!({}));
        let secret_vals = ticket.get("secrets").cloned().unwrap_or(json!({}));
        let event_map = ticket.get("event").cloned().unwrap_or(json!({}));
        let event_type = ec_s(&ticket["eventType"]);
        let inv_id = format!("invocation_{}", messagechannels::random_hex(16));
        let result = match self.parse_action_config(&type_id, &cfg, &secret_vals, &event_type) {
            Ok((_stored, rt)) => self.execute_action_runtime(&type_id, &rt, &secret_vals, &event_map, &inv_id).await,
            Err(_) => {
                let now = ec_now_iso();
                json!({"invocationId":inv_id,"status":"failed","summaryKey":format!("eventcenter.actions.{}.failed", type_id),"output":{},"diagnostics":{},"errorCode":"action_draft_invalid","startedAt":now,"finishedAt":now})
            }
        };
        let resource = Self::action_result_resource(&result);
        let error_code = ec_s(&result["errorCode"]);
        let final_inv = ec_s(&result["invocationId"]);
        {
            let mut tickets = self.draft_tickets.lock();
            if let Some(t) = tickets.get_mut(&token) {
                t["state"] = json!("completed");
                t["errorCode"] = json!(error_code);
                t["invocationId"] = json!(final_inv);
                t["resource"] = resource.clone();
            }
        }
        let mut st = self.inner.lock();
        EventCenterManager::audit_locked(&mut st, actor, ip, ua, "eventcenter.action_draft.test", "action_instance", "success", None);
        self.persist_locked(&st);
        Ok(json!({"errorCode": error_code, "invocationId": final_inv, "resource": resource, "ret": 0, "state": "completed"}))
    }
    fn action_result_resource(r: &Value) -> Value {
        let mut out = json!({
            "invocationId": r["invocationId"], "status": r["status"], "summaryKey": r["summaryKey"],
            "startedAt": r["startedAt"], "finishedAt": r["finishedAt"]
        });
        if let Some(o) = r.get("output").and_then(|v| v.as_object()) { if !o.is_empty() { out["output"] = Value::Object(o.clone()); } }
        if let Some(o) = r.get("diagnostics").and_then(|v| v.as_object()) { if !o.is_empty() { out["diagnostics"] = Value::Object(o.clone()); } }
        out
    }
    pub async fn execute_action_runtime(&self, type_id: &str, rt: &Value, secret_vals: &Value, event_map: &Value, invocation_id: &str) -> Value {
        let ctx = json!({"event": event_map});
        let start = ec_now();
        let start_iso = ec_fmt(start);
        match type_id {
            "http" => {
                let url_str = self.render_template_string(rt.get("url").and_then(|v| v.as_str()).unwrap_or(""), &ctx);
                let method = rt.get("method").and_then(|v| v.as_str()).unwrap_or("GET").to_string();
                let mut body_str = self.render_template_string(rt.get("body").and_then(|v| v.as_str()).unwrap_or(""), &ctx);
                if !matches!(method.as_str(), "POST"|"PUT"|"PATCH") { body_str = String::new(); }
                let timeout_seconds = rt.get("timeoutSeconds").and_then(ec_i).unwrap_or(5).max(1) as u64;
                let retry_count = rt.get("retryCount").and_then(ec_i).unwrap_or(0).max(0);
                let retry_interval = rt.get("retryIntervalMs").and_then(ec_i).unwrap_or(0).max(0) as u64;
                let attempts = retry_count + 1;
                let mut last_err: Option<(String, bool)> = None;
                let mut last_status = 0i64;
                let mut last_body = String::new();
                for attempt in 0..attempts {
                    let mut builder = reqwest::Client::builder().timeout(StdDuration::from_secs(timeout_seconds));
                    if let Some(b) = rt.get("insecureTls").and_then(|v| v.as_bool()) { if b { builder = builder.danger_accept_invalid_certs(true); } }
                    let ptype = rt.get("proxyType").and_then(|v| v.as_str()).unwrap_or("");
                    let paddr = rt.get("proxyAddress").and_then(|v| v.as_str()).unwrap_or("");
                    if !ptype.is_empty() && !paddr.is_empty() {
                        if let Ok(mut p) = reqwest::Proxy::all(paddr) {
                            let pu = secret_vals.get("proxyUsername").and_then(|v| v.as_str()).unwrap_or("");
                            let pp = secret_vals.get("proxyPassword").and_then(|v| v.as_str()).unwrap_or("");
                            if matches!(ptype, "http"|"https") && !pu.is_empty() { p = p.basic_auth(pu, pp); }
                            builder = builder.proxy(p);
                        }
                    }
                    let client = builder.build().unwrap_or_else(|_| reqwest::Client::new());
                    let m = match method.as_str() {
                        "GET" => reqwest::Method::GET, "PUT" => reqwest::Method::PUT, "PATCH" => reqwest::Method::PATCH,
                        "DELETE" => reqwest::Method::DELETE, _ => reqwest::Method::POST,
                    };
                    let mut req = client.request(m, &url_str);
                    let mut has_ct = false;
                    if let Some(headers) = rt.get("headers").and_then(|v| v.as_array()) {
                        for h in headers {
                            if let Some(pair) = h.as_array() {
                                if pair.len() >= 2 {
                                    let name = self.render_template_string(pair[0].as_str().unwrap_or(""), &ctx);
                                    let val = self.render_template_string(pair[1].as_str().unwrap_or(""), &ctx);
                                    if name.eq_ignore_ascii_case("content-type") { has_ct = true; }
                                    req = req.header(name, val);
                                }
                            }
                        }
                    }
                    if !body_str.is_empty() && !has_ct {
                        let mut ct = self.render_template_string(rt.get("contentType").and_then(|v| v.as_str()).unwrap_or(""), &ctx);
                        if ct.is_empty() { ct = "application/json;charset=utf-8".into(); }
                        req = req.header("Content-Type", ct);
                    }
                    match rt.get("authentication").and_then(|v| v.as_str()).unwrap_or("") {
                        "bearer" => { req = req.header("Authorization", format!("Bearer {}", secret_vals.get("bearerToken").and_then(|v| v.as_str()).unwrap_or(""))); }
                        "basic" => { req = req.basic_auth(secret_vals.get("basicUsername").and_then(|v| v.as_str()).unwrap_or(""), Some(secret_vals.get("basicPassword").and_then(|v| v.as_str()).unwrap_or(""))); }
                        "api_key" => {
                            let mut hdr = rt.get("apiKeyHeader").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            if hdr.is_empty() { hdr = "X-API-Key".into(); }
                            req = req.header(hdr, secret_vals.get("apiKey").and_then(|v| v.as_str()).unwrap_or(""));
                        }
                        _ => {}
                    }
                    if !body_str.is_empty() { req = req.body(body_str.clone()); }
                    match req.send().await {
                        Ok(resp) => {
                            let status = resp.status().as_u16() as i64;
                            let rb = resp.text().await.unwrap_or_default();
                            let rb = if rb.len() > 4 * 1024 * 1024 { rb[..4 * 1024 * 1024].to_string() } else { rb };
                            last_status = status; last_body = rb; last_err = None;
                            if attempt < attempts - 1 && !(200..300).contains(&status) {
                                if retry_interval > 0 { tokio::time::sleep(StdDuration::from_millis(retry_interval)).await; }
                                continue;
                            }
                            break;
                        }
                        Err(e) => {
                            let is_timeout = e.is_timeout();
                            last_err = Some((e.to_string(), is_timeout));
                            if attempt < attempts - 1 { if retry_interval > 0 { tokio::time::sleep(StdDuration::from_millis(retry_interval)).await; } continue; }
                            break;
                        }
                    }
                }
                let end = ec_now();
                let dur = (end - start).num_milliseconds();
                if let Some((errmsg, is_timeout)) = last_err {
                    let _ = errmsg;
                    return json!({
                        "invocationId": invocation_id, "status":"failed", "summaryKey":"actions.http.failed",
                        "errorCode": if is_timeout { "action_outcome_unknown" } else { "executor_failed" },
                        "output": {"statusCode":0}, "diagnostics": {}, "outputSummary": "",
                        "startedAt": start_iso, "finishedAt": ec_fmt(end), "durationMs": dur
                    });
                }
                let disable = ec_b(&rt["disableContentCheck"]);
                let mut success = (200..300).contains(&last_status);
                if success && !disable {
                    let matched = rt.get("successContents").and_then(|v| v.as_array()).map(|arr| arr.iter().any(|s| {
                        let needle = self.render_template_string(s.as_str().unwrap_or(""), &ctx);
                        !needle.is_empty() && last_body.contains(&needle)
                    })).unwrap_or(false);
                    if !matched { success = false; }
                }
                let status_str = last_status.to_string();
                if success {
                    json!({
                        "invocationId": invocation_id, "status":"succeeded", "summaryKey":"actions.http.succeeded",
                        "errorCode":"", "diagnostics":{"http_status":status_str}, "output":{"response":last_body},
                        "httpStatus": last_status, "outputSummary": last_body,
                        "startedAt": start_iso, "finishedAt": ec_fmt(end), "durationMs": dur
                    })
                } else {
                    json!({
                        "invocationId": invocation_id, "status":"failed", "summaryKey":"actions.http.failed",
                        "errorCode":"executor_failed", "diagnostics":{"http_status":status_str},
                        "output":{"statusCode":last_status,"response":last_body}, "httpStatus": last_status,
                        "outputSummary": last_body, "startedAt": start_iso, "finishedAt": ec_fmt(end), "durationMs": dur
                    })
                }
            }
            "script" => {
                let script = self.render_template_string(rt.get("script").and_then(|v| v.as_str()).unwrap_or(""), &ctx);
                let args: Vec<String> = rt.get("arguments").and_then(|v| v.as_array()).map(|a| a.iter().map(|x| self.render_template_string(x.as_str().unwrap_or(""), &ctx)).collect()).unwrap_or_default();
                let timeout_seconds = rt.get("timeoutSeconds").and_then(ec_i).unwrap_or(600).max(1) as u64;
                let max_output = rt.get("maxOutputBytes").and_then(ec_i).unwrap_or(65536).max(1) as usize;
                let mut cmd = tokio::process::Command::new("/bin/sh");
                cmd.arg("-c").arg(&script).arg("--");
                for a in &args { cmd.arg(a); }
                let wd = self.render_template_string(rt.get("workingDirectory").and_then(|v| v.as_str()).unwrap_or(""), &ctx);
                if !wd.is_empty() { cmd.current_dir(wd); }
                if let Some(env) = rt.get("environment").and_then(|v| v.as_object()) {
                    for (k, v) in env { cmd.env(k, self.render_template_string(v.as_str().unwrap_or(""), &ctx)); }
                }
                cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
                let end = ec_now();
                let fut = cmd.output();
                match tokio::time::timeout(StdDuration::from_secs(timeout_seconds), fut).await {
                    Ok(Ok(out)) => {
                        let mut combined = out.stdout;
                        combined.extend_from_slice(&out.stderr);
                        if combined.len() > max_output { combined.truncate(max_output); }
                        let text = String::from_utf8_lossy(&combined).to_string();
                        let exit_code = out.status.code().unwrap_or(-1) as i64;
                        let ok = out.status.success();
                        let end = ec_now(); let dur = (end - start).num_milliseconds();
                        json!({
                            "invocationId": invocation_id,
                            "status": if ok { "succeeded" } else { "failed" },
                            "summaryKey": if ok { "actions.script.succeeded" } else { "actions.script.failed" },
                            "errorCode": if ok { "" } else { "executor_failed" },
                            "diagnostics": {"exit_code": exit_code.to_string()},
                            "output": {"output": text}, "exitCode": exit_code, "outputSummary": text,
                            "startedAt": start_iso, "finishedAt": ec_fmt(end), "durationMs": dur
                        })
                    }
                    Ok(Err(e)) => {
                        let end = ec_now(); let dur = (end - start).num_milliseconds();
                        json!({
                            "invocationId": invocation_id, "status":"failed", "summaryKey":"actions.script.failed",
                            "errorCode":"executor_failed", "diagnostics":{"exit_code":"1"}, "output":{"output":""},
                            "exitCode": 1, "outputSummary": e.to_string(),
                            "startedAt": start_iso, "finishedAt": ec_fmt(end), "durationMs": dur
                        })
                    }
                    Err(_) => {
                        let end = ec_now(); let dur = (end - start).num_milliseconds();
                        json!({
                            "invocationId": invocation_id, "status":"failed", "summaryKey":"actions.script.failed",
                            "errorCode":"action_outcome_unknown", "diagnostics": {}, "output": {},
                            "startedAt": start_iso, "finishedAt": ec_fmt(end), "durationMs": dur
                        })
                    }
                }
            }
            _ => {
                let now = ec_now_iso();
                json!({"invocationId":invocation_id,"status":"failed","summaryKey":"eventcenter.actions.failed","errorCode":"unsupported_action_type","diagnostics":{},"startedAt":start_iso,"finishedAt":now})
            }
        }
    }

    // ---------------- automation rule normalization / matching ----------------
    fn valid_hhmm(s: &str) -> bool {
        if s.len() != 5 || s.as_bytes().get(2) != Some(&b':') { return false; }
        let hh: Result<i32,_> = s[0..2].parse(); let mm: Result<i32,_> = s[3..5].parse();
        match (hh, mm) { (Ok(h), Ok(m)) => (0..=23).contains(&h) && (0..=59).contains(&m), _ => false }
    }
    fn windows_active(windows: &[Value], now: chrono::DateTime<Utc>) -> bool {
        if windows.is_empty() { return false; }
        let off = chrono::FixedOffset::east_opt(8 * 3600).unwrap();
        let local = now.with_timezone(&off);
        let wd = local.weekday().num_days_from_sunday() as i64;
        let mins = (local.hour() as i64) * 60 + local.minute() as i64;
        for w in windows {
            let start = w.get("start").and_then(|v| v.as_str()).unwrap_or("");
            let end = w.get("end").and_then(|v| v.as_str()).unwrap_or("");
            if !Self::valid_hhmm(start) || !Self::valid_hhmm(end) { continue; }
            if let Some(wds) = w.get("weekdays").and_then(|v| v.as_array()) {
                if !wds.is_empty() {
                    let found = wds.iter().any(|d| ec_i(d) == Some(wd));
                    if !found { continue; }
                }
            }
            let sh: i64 = start[0..2].parse().unwrap_or(0); let sm: i64 = start[3..5].parse().unwrap_or(0);
            let eh: i64 = end[0..2].parse().unwrap_or(0); let em: i64 = end[3..5].parse().unwrap_or(0);
            let smin = sh * 60 + sm; let emin = eh * 60 + em;
            if smin == emin { return true; }
            if smin < emin { if mins >= smin && mins < emin { return true; } }
            else if mins >= smin || mins < emin { return true; }
        }
        false
    }
    fn rule_reasons(&self, event_type: &str, source: &str, severity: &str, subject_key: &str, labels: &Value, payload: &Value, auto_obj: &Value, rule: &Value, proc_mode: &str, test: bool) -> Vec<Value> {
        let contains = |key: &str, val: &str| -> bool {
            rule.get(key).and_then(|v| v.as_array()).map(|a| a.iter().any(|x| x.as_str() == Some(val))).unwrap_or(false)
        };
        if !ec_b(&rule["enabled"]) { return vec![json!({"code":"route_disabled"})]; }
        if rule.get("eventTypes").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false) && !contains("eventTypes", event_type) {
            return vec![json!({"code":"event_type_mismatch","field":"eventType","value":event_type})];
        }
        if contains("excludedEventTypes", event_type) { return vec![json!({"code":"event_type_excluded","field":"eventType","value":event_type})]; }
        if proc_mode == "record" { return vec![json!({"code":"event_type_record_only","field":"eventType","value":event_type})]; }
        if proc_mode != "automate" && test { return vec![json!({"code":"event_type_disabled","field":"eventType","value":event_type})]; }
        if rule.get("sources").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false) && !contains("sources", source) {
            return vec![json!({"code":"source_mismatch","field":"source","value":source})];
        }
        if rule.get("subjectKeys").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false) && !contains("subjectKeys", subject_key) {
            return vec![json!({"code":"subject_mismatch","field":"subjectKey"})];
        }
        if let Some(objs) = rule.get("objects").and_then(|v| v.as_array()) {
            if !objs.is_empty() {
                let mut matched = false;
                for ob in objs {
                    let et = ob.get("eventType").and_then(|v| v.as_str()).unwrap_or("");
                    if !et.is_empty() && et != event_type { continue; }
                    let key = ob.get("key").and_then(|v| v.as_str()).unwrap_or("");
                    if auto_obj.get("key").and_then(|v| v.as_str()) == Some(key) { matched = true; break; }
                }
                if !matched { return vec![json!({"code":"object_mismatch","field":"object"})]; }
            }
        }
        if let Some(lms) = rule.get("labels").and_then(|v| v.as_array()) {
            for lm in lms {
                let k = lm.get("key").and_then(|v| v.as_str()).unwrap_or("");
                let v = lm.get("value").and_then(|v| v.as_str()).unwrap_or("");
                if labels.get(k).and_then(|x| x.as_str()).unwrap_or("__missing__") != v {
                    return vec![json!({"code":"label_mismatch","field":k})];
                }
            }
        }
        let minsev = rule.get("minimumSeverity").and_then(|v| v.as_str()).unwrap_or("");
        if !minsev.is_empty() && ec_severity_rank(severity) < ec_severity_rank(minsev) {
            return vec![json!({"code":"severity_below_minimum","field":"severity","value":severity})];
        }
        let now = ec_now();
        let quiet = rule.get("quietWindows").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        if Self::windows_active(&quiet, now) { return vec![json!({"code":"quiet_window"})]; }
        let maint = rule.get("maintenanceWindows").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        if Self::windows_active(&maint, now) { return vec![json!({"code":"maintenance_window"})]; }
        let _ = payload;
        vec![json!({"code":"matched"})]
    }
    pub fn rule_matches(&self, ev: &Value, rule: &Value) -> bool {
        let reasons = self.rule_reasons(
            ev.get("type").and_then(|v| v.as_str()).unwrap_or(""),
            ev.get("source").and_then(|v| v.as_str()).unwrap_or(""),
            ev.get("severity").and_then(|v| v.as_str()).unwrap_or(""),
            ev.get("subjectKey").and_then(|v| v.as_str()).unwrap_or(""),
            ev.get("labels").unwrap_or(&json!({})),
            ev.get("payload").unwrap_or(&json!({})),
            ev.get("automationObject").unwrap_or(&Value::Null),
            rule, "automate", false,
        );
        if reasons.len() != 1 { return false; }
        matches!(reasons[0].get("code").and_then(|v| v.as_str()), Some("matched") | Some("quiet_window") | Some("maintenance_window"))
    }
    fn channel_exists(&self, ch_id: &str) -> bool {
        let st = self.mc.inner.lock();
        st.pointer(&format!("/channels/{}", ch_id.replace('~', "~0").replace('/', "~1"))).map(|v| v.is_object()).unwrap_or(false)
    }
    fn normalize_rule(&self, st: &Value, body: &Value, existing_id: Option<&str>, skip_name_dup: bool) -> Result<Value, EcErr> {
        let _ = st;
        let invalid = || EcErr::new("invalid_automation_rule", 2);
        let dest_err = |step: i64| EcErr::new("automation_delivery_destination_invalid", 2).args(json!({"step": step}));
        let Some(b) = body.as_object() else { return Err(invalid()); };
        let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        if name.is_empty() || name.chars().count() > 128 { return Err(invalid()); }
        if !skip_name_dup {
            if let Some(rules) = st.get("AutomationRules").and_then(|v| v.as_array()) {
                for r in rules {
                    if existing_id.is_some() && r.get("id").and_then(|v| v.as_str()) == existing_id { continue; }
                    if r.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().eq_ignore_ascii_case(&name) { return Err(invalid()); }
                }
            }
        }
        let get_str_arr = |key: &str| -> Result<Vec<String>, EcErr> {
            match b.get(key) {
                None | Some(Value::Null) => Ok(vec![]),
                Some(Value::Array(a)) => {
                    let mut out = vec![];
                    for it in a { let Some(s) = it.as_str() else { return Err(invalid()); }; out.push(s.to_string()); }
                    Ok(out)
                }
                _ => Err(invalid()),
            }
        };
        let event_types = get_str_arr("eventTypes")?;
        if event_types.is_empty() { return Err(invalid()); }
        for t in &event_types { if !self.specs_by_type.contains_key(t) { return Err(invalid()); } }
        let excluded = get_str_arr("excludedEventTypes")?;
        for t in &excluded { if !self.specs_by_type.contains_key(t) { return Err(invalid()); } }
        let mut execution_mode = b.get("executionMode").and_then(|v| v.as_str()).unwrap_or("").to_string();
        // Go json unmarshal of missing/null gives "", invalid
        if execution_mode.is_empty() { return Err(invalid()); }
        if execution_mode != "serial" && execution_mode != "parallel" { return Err(invalid()); }
        let min_sev = b.get("minimumSeverity").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if !min_sev.is_empty() && !ec_valid_severity(&min_sev) { return Err(invalid()); }
        let repeat_interval = match b.get("repeatInterval") {
            None | Some(Value::Null) => 0i64,
            Some(v) => { let n = ec_i(v).ok_or_else(invalid)?; if n < 0 { return Err(invalid()); } n }
        };
        let mut labels_out: Vec<Value> = vec![];
        if let Some(labels_raw) = b.get("labels") {
            if !labels_raw.is_null() {
                let Some(arr) = labels_raw.as_array() else { return Err(invalid()); };
                for lm in arr {
                    let Some(m) = lm.as_object() else { return Err(invalid()); };
                    let key = m.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    if key.trim().is_empty() { return Err(invalid()); }
                    let value = m.get("value").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    labels_out.push(json!({"key":key,"value":value}));
                }
            }
        }
        let parse_windows = |key: &str| -> Result<Vec<Value>, EcErr> {
            let Some(raw) = b.get(key) else { return Ok(vec![]); };
            if raw.is_null() { return Ok(vec![]); }
            let Some(arr) = raw.as_array() else { return Err(invalid()); };
            if arr.len() > 64 { return Err(invalid()); }
            let mut out = vec![];
            for w in arr {
                let Some(m) = w.as_object() else { return Err(invalid()); };
                let st_s = m.get("start").and_then(|v| v.as_str()).unwrap_or("");
                let en_s = m.get("end").and_then(|v| v.as_str()).unwrap_or("");
                if !Self::valid_hhmm(st_s) || !Self::valid_hhmm(en_s) { return Err(invalid()); }
                let mut copy = m.clone();
                if let Some(wd) = m.get("weekdays") {
                    if !wd.is_null() {
                        let Some(arr) = wd.as_array() else { return Err(invalid()); };
                        if arr.len() > 7 { return Err(invalid()); }
                        for d in arr { let Some(n) = ec_i(d) else { return Err(invalid()); }; if !(0..=6).contains(&n) { return Err(invalid()); } }
                    }
                }
                copy.remove("weekdays");
                if let Some(wd) = m.get("weekdays").filter(|v| !v.is_null()) { copy.insert("weekdays".into(), wd.clone()); }
                out.push(Value::Object(copy));
            }
            Ok(out)
        };
        let quiet_windows = parse_windows("quietWindows")?;
        let maintenance_windows = parse_windows("maintenanceWindows")?;
        let sources = get_str_arr("sources")?;
        let subject_keys = get_str_arr("subjectKeys")?;
        let mut objects: Vec<Value> = vec![];
        if let Some(objs_raw) = b.get("objects") {
            if !objs_raw.is_null() {
                let Some(arr) = objs_raw.as_array() else { return Err(invalid()); };
                for ob in arr {
                    let Some(m) = ob.as_object() else { return Err(invalid()); };
                    if m.get("eventType").and_then(|v| v.as_str()).unwrap_or("").is_empty() || m.get("key").and_then(|v| v.as_str()).unwrap_or("").is_empty() { return Err(invalid()); }
                    objects.push(Value::Object(m.clone()));
                }
            }
        }
        let accumulation = match b.get("accumulation") {
            None | Some(Value::Null) => Value::Null,
            Some(Value::Object(o)) if o.is_empty() => Value::Null,
            Some(v @ Value::Object(_)) => v.clone(),
            Some(_) => return Err(invalid()),
        };
        let Some(raw_steps) = b.get("steps").and_then(|v| v.as_array()) else { return Err(invalid()); };
        if raw_steps.is_empty() { return Err(invalid()); }
        let mut new_steps = vec![];
        for (idx, rs) in raw_steps.iter().enumerate() {
            let Some(sm) = rs.as_object() else { return Err(invalid()); };
            let kind = sm.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let step_id = format!("automation_step_{}", messagechannels::random_hex(8));
            match kind {
                "deliveryPush" => {
                    let Some(dm) = sm.get("deliveryPush").and_then(|v| v.as_object()) else { return Err(invalid()); };
                    let ch_id = dm.get("channelId").and_then(|v| v.as_str()).unwrap_or("");
                    if ch_id.is_empty() { return Err(dest_err((idx + 1) as i64)); }
                    let mut locale = dm.get("locale").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    if locale.is_empty() { locale = "zh-CN".into(); }
                    if !ec_allowed_locale(&locale) { return Err(dest_err((idx + 1) as i64)); }
                    if !self.channel_exists(ch_id) { return Err(dest_err((idx + 1) as i64)); }
                    let mut norm = json!({"channelId": ch_id, "locale": locale});
                    if let Some(rk) = dm.get("recipientKey").and_then(|v| v.as_str()) { if !rk.is_empty() { norm["recipientKey"] = json!(rk); } }
                    if let Some(t) = dm.get("target").and_then(|v| v.as_object()) { if !t.is_empty() { norm["target"] = Value::Object(t.clone()); } }
                    if let Some(fp) = dm.get("failurePolicy").and_then(|v| v.as_str()) { if !fp.is_empty() { norm["failurePolicy"] = json!(fp); } }
                    if dm.get("protected").and_then(|v| v.as_bool()) == Some(true) { norm["protected"] = json!(true); }
                    new_steps.push(json!({"kind":"deliveryPush","id":step_id,"deliveryPush":norm}));
                }
                "action" => {
                    let Some(am) = sm.get("action").and_then(|v| v.as_object()) else { return Err(invalid()); };
                    let local_id = am.get("localActionId").and_then(|v| v.as_str()).unwrap_or("");
                    let op_id = am.get("operationId").and_then(|v| v.as_str()).unwrap_or("");
                    if local_id.is_empty() && op_id.is_empty() { return Err(invalid()); }
                    if !local_id.is_empty() {
                        let found = st.pointer("/LocalActions/instances").and_then(|v| v.as_array()).map(|a| a.iter().any(|x| x.get("id").and_then(|v| v.as_str()) == Some(local_id))).unwrap_or(false);
                        if !found { return Err(invalid()); }
                    }
                    if !op_id.is_empty() {
                        if !self.module_target_ids.contains_key(op_id) { return Err(invalid()); }
                        let has_target = am.get("input").and_then(|v| v.as_object()).map(|o| !o.is_empty()).unwrap_or(false)
                            || am.get("targetSelection").and_then(|v| v.as_object()).map(|o| !o.is_empty()).unwrap_or(false)
                            || am.get("moduleTargetId").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false)
                            || am.get("targetId").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false);
                        if !has_target { return Err(invalid()); }
                    }
                    let mut fp = am.get("failurePolicy").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    if fp.is_empty() { fp = "continue".into(); }
                    if fp != "continue" && fp != "stop" { return Err(invalid()); }
                    let mut norm = Map::new();
                    norm.insert("failurePolicy".into(), json!(fp));
                    if !local_id.is_empty() { norm.insert("localActionId".into(), json!(local_id)); }
                    if !op_id.is_empty() { norm.insert("operationId".into(), json!(op_id)); }
                    for k in ["input","targetSelection","moduleTargetId","targetId"] {
                        if let Some(v) = am.get(k) { norm.insert(k.into(), v.clone()); }
                    }
                    new_steps.push(json!({"kind":"action","id":step_id,"action":Value::Object(norm)}));
                }
                "gatewayPush" => {
                    let Some(gm) = sm.get("gatewayPush").and_then(|v| v.as_object()) else { return Err(invalid()); };
                    if gm.is_empty() { return Err(invalid()); }
                    let norm = Value::Object(gm.clone());
                    if norm.get("peerId").and_then(|v| v.as_str()).unwrap_or("").is_empty() { return Err(invalid()); }
                    if norm.get("destinations").and_then(|v| v.as_array()).map(|a| a.is_empty()).unwrap_or(true) { return Err(invalid()); }
                    new_steps.push(json!({"kind":"gatewayPush","id":step_id,"gatewayPush":norm}));
                }
                "ipFilterBan" => {
                    let Some(im) = sm.get("ipFilterBan").and_then(|v| v.as_object()) else { return Err(invalid()); };
                    new_steps.push(json!({"kind":"ipFilterBan","id":step_id,"ipFilterBan":Value::Object(im.clone())}));
                }
                _ => return Err(invalid()),
            }
        }
        let mut rule = Map::new();
        rule.insert("id".into(), json!(existing_id.unwrap_or("")));
        rule.insert("name".into(), json!(name));
        rule.insert("enabled".into(), json!(ec_b(b.get("enabled").unwrap_or(&json!(false)))));
        rule.insert("eventTypes".into(), json!(event_types));
        if !excluded.is_empty() { rule.insert("excludedEventTypes".into(), json!(excluded)); }
        if !sources.is_empty() { rule.insert("sources".into(), json!(sources)); }
        if !subject_keys.is_empty() { rule.insert("subjectKeys".into(), json!(subject_keys)); }
        if !objects.is_empty() { rule.insert("objects".into(), json!(objects)); }
        if !labels_out.is_empty() { rule.insert("labels".into(), json!(labels_out)); }
        if !min_sev.is_empty() { rule.insert("minimumSeverity".into(), json!(min_sev)); }
        if !quiet_windows.is_empty() { rule.insert("quietWindows".into(), json!(quiet_windows)); }
        if !maintenance_windows.is_empty() { rule.insert("maintenanceWindows".into(), json!(maintenance_windows)); }
        if !accumulation.is_null() { rule.insert("accumulation".into(), accumulation); }
        if repeat_interval != 0 { rule.insert("repeatInterval".into(), json!(repeat_interval)); }
        rule.insert("executionMode".into(), json!(execution_mode));
        rule.insert("steps".into(), json!(new_steps));
        rule.insert("version".into(), json!(0));
        Ok(Value::Object(rule))
    }
    pub fn automation_rules_list(&self) -> Value {
        let st = self.inner.lock();
        json!({"capabilities":EventCenterManager::capabilities(&st),"list":st.get("AutomationRules").cloned().unwrap_or(json!([])),"ret":0,"timeZone":"Asia/Shanghai"})
    }
    pub fn automation_rule_get(&self, id: &str) -> Result<Value, EcErr> {
        let st = self.inner.lock();
        let rule = st.get("AutomationRules").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|r| r.get("id").and_then(|v| v.as_str()) == Some(id))).cloned();
        match rule { Some(r) => Ok(json!({"automationRule":r,"ret":0})), None => Err(EcErr::new("automation_rule_not_found", 1)) }
    }
    pub fn automation_rule_create(&self, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let mut st = self.inner.lock();
        let mut rule = match self.normalize_rule(&st, body, None, false) {
            Ok(r) => r,
            Err(e) => {
                EventCenterManager::audit_locked(&mut st, actor, ip, ua, "eventcenter.automation_rule.create", "automation_rule", "failed", Some(json!({"code":e.code})));
                self.persist_locked(&st);
                return Err(e);
            }
        };
        let now = ec_now_iso();
        let id = format!("automation_rule_{}", messagechannels::random_hex(8));
        rule["id"] = json!(id);
        rule["version"] = json!(1);
        rule["createdAt"] = json!(now);
        rule["updatedAt"] = json!(now);
        if let Some(arr) = st.get_mut("AutomationRules").and_then(|v| v.as_array_mut()) { arr.push(rule.clone()); }
        EventCenterManager::audit_locked(&mut st, actor, ip, ua, "eventcenter.automation_rule.create", "automation_rule", "success", Some(json!({"id":id})));
        self.persist_locked(&st);
        Ok(json!({"automationRule":rule,"ret":0}))
    }
    pub fn automation_rule_update(&self, id: &str, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let mut st = self.inner.lock();
        let Some(idx) = st.get("AutomationRules").and_then(|v| v.as_array()).and_then(|a| a.iter().position(|r| r.get("id").and_then(|v| v.as_str()) == Some(id))) else { return Err(EcErr::new("automation_rule_not_found", 1)); };
        let existing = st["AutomationRules"][idx].clone();
        let ev = body.get("expectedVersion").and_then(ec_i).ok_or_else(|| EcErr::new("automation_rule_version_conflict", 2))?;
        if ev as u64 != existing.get("version").and_then(|v| v.as_u64()).unwrap_or(0) { return Err(EcErr::new("automation_rule_version_conflict", 2)); }
        let mut rule = match self.normalize_rule(&st, body, Some(id), false) {
            Ok(r) => r,
            Err(e) => {
                EventCenterManager::audit_locked(&mut st, actor, ip, ua, "eventcenter.automation_rule.update", "automation_rule", "failed", Some(json!({"code":e.code})));
                self.persist_locked(&st);
                return Err(e);
            }
        };
        rule["id"] = json!(id);
        rule["version"] = json!(existing.get("version").and_then(ec_i).unwrap_or(0) + 1);
        rule["createdAt"] = existing.get("createdAt").cloned().unwrap_or(json!(ec_now_iso()));
        rule["updatedAt"] = json!(ec_now_iso());
        st["AutomationRules"][idx] = rule.clone();
        EventCenterManager::audit_locked(&mut st, actor, ip, ua, "eventcenter.automation_rule.update", "automation_rule", "success", Some(json!({"id":id})));
        self.persist_locked(&st);
        Ok(json!({"automationRule":rule,"ret":0}))
    }
    pub fn automation_rule_delete(&self, id: &str, expected_version: Option<i64>, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let Some(ev) = expected_version else { return Err(EcErr::new("delete_automation_rule_failed", 2)); };
        if ev < 0 { return Err(EcErr::new("delete_automation_rule_failed", 2)); }
        let mut st = self.inner.lock();
        let Some(idx) = st.get("AutomationRules").and_then(|v| v.as_array()).and_then(|a| a.iter().position(|r| r.get("id").and_then(|v| v.as_str()) == Some(id))) else { return Err(EcErr::new("delete_automation_rule_failed", 2)); };
        if st["AutomationRules"][idx].get("version").and_then(ec_i).unwrap_or(0) != ev { return Err(EcErr::new("delete_automation_rule_failed", 2)); }
        if let Some(arr) = st.get_mut("AutomationRules").and_then(|v| v.as_array_mut()) { arr.remove(idx); }
        EventCenterManager::audit_locked(&mut st, actor, ip, ua, "eventcenter.automation_rule.delete", "automation_rule", "success", Some(json!({"id":id})));
        self.persist_locked(&st);
        Ok(json!({"ret":0}))
    }
    pub fn automation_rule_test_match(&self, body: &Value) -> Result<Value, EcErr> {
        let event_id = ec_s(&body["eventId"]);
        let has_event = body.get("event").map(|v| v.is_object()).unwrap_or(false);
        let (event_type, severity, source, subject_key, labels, payload, auto_obj, proc_mode) = {
            let st = self.inner.lock();
            if !event_id.is_empty() {
                let Some(idx) = EventCenterManager::find_event_index(&st, &event_id) else { return Err(EcErr::new("invalid_event_id", 1)); };
                let ev = &st["Events"][idx];
                let p = st.pointer(&format!("/Processors/{}", ec_s(&ev["type"]).replace('~', "~0").replace('/', "~1")));
                let mode = p.and_then(|x| x.get("mode")).and_then(|v| v.as_str()).filter(|x| !x.is_empty()).unwrap_or("disabled").to_string();
                (ec_s(&ev["type"]), ec_s(&ev["severity"]), ec_s(&ev["source"]), ec_s(&ev["subjectKey"]), ev.get("labels").cloned().unwrap_or(json!({})), ev.get("payload").cloned().unwrap_or(json!({})), ev.get("automationObject").cloned().unwrap_or(Value::Null), mode)
            } else {
                if !has_event { return Err(EcErr::new("invalid_event", 2)); }
                let ev_map = &body["event"];
                let et = ec_s(&ev_map["eventType"]);
                if !self.specs_by_type.contains_key(&et) { return Err(EcErr::new("invalid_event", 2)); }
                let p = st.pointer(&format!("/Processors/{}", et.replace('~', "~0").replace('/', "~1")));
                let mode = p.and_then(|x| x.get("mode")).and_then(|v| v.as_str()).filter(|x| !x.is_empty()).unwrap_or("disabled").to_string();
                (et, ec_s(&ev_map["severity"]), ec_s(&ev_map["source"]), ec_s(&ev_map["subjectKey"]), ev_map.get("labels").cloned().unwrap_or(json!({})), ev_map.get("payload").cloned().unwrap_or(json!({})), ev_map.get("automationObject").cloned().unwrap_or(Value::Null), mode)
            }
        };
        let spec = self.specs_by_type.get(&event_type).ok_or_else(|| EcErr::new("invalid_event", 2))?;
        let mut sev = severity;
        if sev.is_empty() { sev = spec.get("defaultSeverity").and_then(|v| v.as_str()).unwrap_or("").to_string(); }
        if !ec_valid_severity(&sev) { return Err(EcErr::new("invalid_event", 2)); }
        let mut src = source;
        if src.is_empty() { src = spec.get("source").and_then(|v| v.as_str()).unwrap_or("").to_string(); }
        let rule = if let Some(rule_raw) = body.get("rule") {
            if rule_raw.is_null() { json!({"enabled":false}) }
            else if !rule_raw.is_object() { return Err(EcErr::new("invalid_automation_rule", 2)); }
            else {
                let st = self.inner.lock();
                self.normalize_rule(&st, rule_raw, None, true)?
            }
        } else { json!({"enabled":false}) };
        let reasons = self.rule_reasons(&event_type, &src, &sev, &subject_key, &labels, &payload, &auto_obj, &rule, &proc_mode, true);
        let reason_code = if reasons.len() == 1 { reasons[0].get("code").and_then(|v| v.as_str()).unwrap_or("").to_string() } else { String::new() };
        let matched = matches!(reason_code.as_str(), "matched"|"quiet_window"|"maintenance_window");
        let suppressed = matches!(reason_code.as_str(), "quiet_window"|"maintenance_window");
        let mut match_obj = json!({"ruleId":"automation_rule_preview","matched":matched,"quietUntil":"0001-01-01T00:00:00Z","reasons":reasons});
        if suppressed {
            match_obj["suppressed"] = json!(true);
            if reason_code == "quiet_window" { match_obj["quiet"] = json!(true); } else { match_obj["maintenance"] = json!(true); }
        }
        let mut resp = json!({
            "evaluatedAt": ec_fmt_cst(ec_now()),
            "result": {"matches":[match_obj]}, "ret":0, "timeZone":"Asia/Shanghai"
        });
        if matched && !suppressed {
            let steps: Vec<Value> = rule.get("steps").and_then(|v| v.as_array()).cloned().unwrap_or_default().iter().enumerate().map(|(i, st)| json!({"index":i+1,"kind":st.get("kind").cloned().unwrap_or(json!("")),"state":"ready"})).collect();
            resp["steps"] = json!(steps);
        }
        Ok(resp)
    }
    pub fn automation_objects(&self, query: &[(String,String)]) -> Result<Value, EcErr> {
        let mut map: HashMap<String,String> = HashMap::new();
        for (k,v) in query {
            if k != "type" || map.contains_key(k) { return Err(EcErr::new("invalid_request", 1)); }
            map.insert(k.clone(), v.clone());
        }
        let typ = map.get("type").cloned().unwrap_or_default();
        let Some(spec) = self.specs_by_type.get(&typ) else { return Err(EcErr::new("invalid_request", 1)); };
        if spec.get("automationObjectKind").and_then(|v| v.as_str()).unwrap_or("").is_empty() { return Err(EcErr::new("invalid_request", 1)); }
        let st = self.inner.lock();
        let list: Vec<Value> = st.get("Events").and_then(|v| v.as_array()).map(|a| a.iter().filter(|ev| ev.get("type").and_then(|v| v.as_str()) == Some(&typ) && ev.get("automationObject").map(|v| !v.is_null()).unwrap_or(false)).filter_map(|ev| ev.get("automationObject").cloned()).collect()).unwrap_or_default();
        Ok(json!({"list":list,"ret":0}))
    }

    // ---------------- automation runtime ----------------
    pub async fn run_automations(&self, ev: Value, rules: Vec<Value>) {
        for rule in rules { self.run_automation_rule(&ev, &rule).await; }
    }
    async fn run_automation_rule(&self, ev: &Value, rule: &Value) {
        let steps = rule.get("steps").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        if steps.is_empty() { return; }
        let total = steps.len();
        if rule.get("executionMode").and_then(|v| v.as_str()) == Some("parallel") {
            let futs = steps.iter().enumerate().map(|(i, st)| async move { self.run_automation_step(ev, rule, st, i, total).await });
            let _ = futures::future::join_all(futs).await;
        } else {
            for (i, st) in steps.iter().enumerate() {
                let (_failed, stop) = self.run_automation_step(ev, rule, st, i, steps.len()).await;
                if stop { break; }
            }
        }
    }
    async fn run_automation_step(&self, ev: &Value, rule: &Value, step: &Value, idx: usize, total: usize) -> (bool, bool) {
        let kind = step.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let step_id = step.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let ev_id = ec_s(&ev["id"]);
        let rule_id = ec_s(&rule["id"]);
        let rule_ver = rule.get("version").and_then(ec_i).unwrap_or(0).to_string();
        match kind {
            "deliveryPush" => {
                let dm = step.get("deliveryPush").cloned().unwrap_or(json!({}));
                let ch_id = ec_s(&dm["channelId"]);
                let locale = ec_s(&dm["locale"]);
                let recipient_key = ec_s(&dm["recipientKey"]);
                let failure_policy = ec_s(&dm["failurePolicy"]);
                let delivery_id = {
                    let mut st = self.inner.lock();
                    let id = EventCenterManager::next_delivery_id(&mut st);
                    EventCenterManager::record_trace(&mut st, &ev_id, &rule_id, &step_id, &id, "");
                    self.persist_locked(&st);
                    id
                };
                let start = ec_now();
                let dests = vec![json!({"channelId":ch_id,"locale":locale,"recipientKey":recipient_key})];
                let ev_type = ec_s(&ev["type"]);
                let res = match self.prepare_destinations(&ev_type, ev.get("payload").unwrap_or(&json!({})), &EventCenterManager::event_meta(ev), &dests) {
                    Ok(previews) if !previews.is_empty() => {
                        if let Some(p) = previews.first() {
                            self.deliver_prepared(&ch_id, &ev_type, p, "automation").await
                        } else { json!({"success":false,"errorKind":"prepare_failed","message":"prepare failed"}) }
                    }
                    _ => json!({"success":false,"errorKind":"prepare_failed","message":"prepare failed"}),
                };
                let success = ec_b(&res["success"]);
                let code = if success { String::new() } else {
                    let ek = ec_s(&res["errorKind"]);
                    if ek.is_empty() { "delivery_failed".into() } else if ec_s(&res["errorKind"]) == "not_found" { "delivery_prepare_failed".into() } else { ek }
                };
                let code = if !success && ec_s(&res["message"]) == "channel not found" { "delivery_prepare_failed".to_string() } else { code };
                let end = ec_now();
                let start_iso = ec_fmt(start); let end_iso = ec_fmt(end);
                let dur = (end - start).num_milliseconds();
                let mut ex = json!({
                    "eventId": ev_id, "stepKind":"deliveryPush", "automationRuleId": rule_id,
                    "automationStepId": step_id, "automationRuleVersion": rule_ver,
                    "deliveryId": delivery_id, "status": if success { "succeeded" } else { "failed" },
                    "attempt": 1, "recordedAt": end_iso, "startedAt": start_iso, "finishedAt": end_iso,
                    "durationMs": dur, "legacy": false
                });
                if !code.is_empty() { ex["code"] = json!(code); }
                {
                    let mut st = self.inner.lock();
                    EventCenterManager::add_execution(&mut st, ex);
                    self.persist_locked(&st);
                }
                let failed = !success;
                (failed, failed && failure_policy == "stop")
            }
            "action" => {
                let am = step.get("action").cloned().unwrap_or(json!({}));
                let local_id = ec_s(&am["localActionId"]);
                let op_id = ec_s(&am["operationId"]);
                let mut failure_policy = ec_s(&am["failurePolicy"]);
                if failure_policy.is_empty() { failure_policy = "continue".into(); }
                let start = ec_now();
                if !op_id.is_empty() && local_id.is_empty() {
                    let end = ec_now();
                    let mut ex = json!({
                        "eventId": ev_id, "automationRuleId": rule_id, "automationStepId": step_id,
                        "automationRuleVersion": rule_ver, "operationId": op_id, "status":"failed",
                        "code":"module_action_unsupported", "attempt":1, "recordedAt":ec_fmt(end),
                        "startedAt":ec_fmt(start), "finishedAt":ec_fmt(end),
                        "durationMs":(end-start).num_milliseconds(), "legacy":false
                    });
                    let mut st = self.inner.lock();
                    EventCenterManager::add_execution(&mut st, ex.take());
                    EventCenterManager::record_trace(&mut st, &ev_id, &rule_id, &step_id, "", "");
                    self.persist_locked(&st);
                    return (true, failure_policy == "stop");
                }
                let intent_id = format!("event_actions_{}", messagechannels::random_hex(16));
                let (inst, secret_vals, action_name) = {
                    let mut st = self.inner.lock();
                    let inst = st.pointer("/LocalActions/instances").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|x| x.get("id").and_then(|v| v.as_str()) == Some(local_id.as_str()))).cloned();
                    let secret_vals = st.pointer(&format!("/LocalActions/secretValues/{}", local_id.replace('~', "~0").replace('/', "~1"))).cloned().unwrap_or(json!({}));
                    let action_name = inst.as_ref().and_then(|i| i.get("name").and_then(|v| v.as_str())).unwrap_or("").to_string();
                    let now = ec_now();
                    let expires = now + chrono::Duration::days(7);
                    let item = json!({
                        "id": intent_id, "eventId": ev_id, "eventType": ec_s(&ev["type"]),
                        "automationRuleId": rule_id, "automationStepId": step_id, "stepKind":"action",
                        "localActionId": local_id, "stepIndex": idx, "stepCount": total, "attempt": 1,
                        "state":"pending", "version":1, "createdAt": ec_fmt(now), "updatedAt": ec_fmt(now),
                        "expiresAt": ec_fmt(expires)
                    });
                    if let Some(arr) = st.get_mut("Outbox").and_then(|v| v.as_array_mut()) { arr.push(item); }
                    self.persist_locked(&st);
                    (inst, secret_vals, action_name)
                };
                let inv_id = format!("invocation_{}_{}", ev_id, messagechannels::random_hex(8));
                let event_map = {
                    let mut m = Map::new();
                    for k in ["id","seq","type","source","schemaVersion","class","severity","subjectKey","occurredAt","receivedAt"] {
                        m.insert(k.into(), ev.get(k).cloned().unwrap_or(Value::Null));
                    }
                    m.insert("labels".into(), ev.get("labels").cloned().unwrap_or(json!({})));
                    m.insert("payload".into(), ev.get("payload").cloned().unwrap_or(json!({})));
                    Value::Object(m)
                };
                let result = match &inst {
                    None => json!({"invocationId":inv_id,"status":"failed","summaryKey":"eventcenter.actions.failed","errorCode":"action_instance_not_found","output":{},"diagnostics":{},"startedAt":ec_fmt(start),"finishedAt":ec_now_iso()}),
                    Some(inst) => {
                        let type_id = ec_s(&inst["typeId"]);
                        let cfg = inst.get("config").cloned().unwrap_or(json!({}));
                        let et = ec_s(&inst["eventType"]);
                        match self.parse_action_config(&type_id, &cfg, &secret_vals, &et) {
                            Ok((_stored, rt)) => self.execute_action_runtime(&type_id, &rt, &secret_vals, &event_map, &inv_id).await,
                            Err(_) => json!({"invocationId":inv_id,"status":"failed","summaryKey":format!("eventcenter.actions.{}.failed", type_id),"errorCode":"action_draft_invalid","output":{},"diagnostics":{},"startedAt":ec_fmt(start),"finishedAt":ec_now_iso()}),
                        }
                    }
                };
                let end = ec_now();
                let dur = (end - start).num_milliseconds();
                let mut st = self.inner.lock();
                let out_idx = st.get("Outbox").and_then(|v| v.as_array()).and_then(|a| a.iter().position(|it| it.get("id").and_then(|v| v.as_str()) == Some(intent_id.as_str())));
                let error_code = ec_s(&result["errorCode"]);
                let status = ec_s(&result["status"]);
                let mut exec_code = error_code.clone();
                let mut outbox_state = "abandoned"; let mut outbox_code = "executor_failed";
                let mut remove_success = false;
                if error_code == "action_outcome_unknown" {
                    outbox_state = "blocked"; outbox_code = "action_outcome_unknown";
                } else if status != "succeeded" {
                    exec_code = "executor_failed".into();
                }
                if status == "succeeded" {
                    remove_success = true;
                    exec_code = String::new();
                }
                if let Some(oi) = out_idx {
                    if remove_success {
                        if let Some(arr) = st.get_mut("Outbox").and_then(|v| v.as_array_mut()) { arr.remove(oi); }
                    } else {
                        st["Outbox"][oi]["state"] = json!(outbox_state);
                        st["Outbox"][oi]["lastErrorCode"] = json!(outbox_code);
                        st["Outbox"][oi]["updatedAt"] = json!(ec_fmt(end));
                    }
                }
                let mut ex = json!({
                    "eventId": ev_id, "automationRuleId": rule_id, "automationStepId": step_id,
                    "automationRuleVersion": rule_ver, "localActionId": local_id, "invocationId": result["invocationId"],
                    "status": status, "attempt": 1, "recordedAt": ec_fmt(end),
                    "startedAt": ec_fmt(start), "finishedAt": ec_fmt(end), "durationMs": dur, "legacy": false
                });
                if !exec_code.is_empty() { ex["code"] = json!(exec_code); }
                if !action_name.is_empty() { ex["actionName"] = json!(action_name); }
                if let Some(h) = result.get("httpStatus") { ex["httpStatus"] = h.clone(); }
                if let Some(e) = result.get("exitCode") { ex["exitCode"] = e.clone(); }
                let summary = result.get("outputSummary").and_then(|v| v.as_str()).unwrap_or("");
                if !summary.is_empty() {
                    if summary.len() > 4096 { ex["outputSummary"] = json!(&summary[..4096]); ex["outputTruncated"] = json!(true); }
                    else { ex["outputSummary"] = json!(summary); }
                }
                EventCenterManager::add_execution(&mut st, ex);
                let inv_id = ec_s(&result["invocationId"]);
                EventCenterManager::record_trace(&mut st, &ev_id, &rule_id, &step_id, "", &inv_id);
                self.persist_locked(&st);
                let failed = status != "succeeded";
                (failed, failed && failure_policy == "stop")
            }
            _ => {
                let now = ec_now_iso();
                let ex = json!({
                    "eventId": ev_id, "stepKind": kind, "automationRuleId": rule_id, "automationStepId": step_id,
                    "automationRuleVersion": rule_ver, "status":"failed", "code":"step_unsupported",
                    "attempt":1, "recordedAt":now, "startedAt":now, "finishedAt":now, "durationMs":0, "legacy":false
                });
                let mut st = self.inner.lock();
                EventCenterManager::add_execution(&mut st, ex);
                EventCenterManager::record_trace(&mut st, &ev_id, &rule_id, &step_id, "", "");
                self.persist_locked(&st);
                (true, false)
            }
        }
    }

    // ---------------- executions / outbox ----------------
    fn execution_dto(ex: &Value) -> Value {
        let mut out = json!({
            "id": ex["id"], "seq": ex["seq"], "eventId": ex["eventId"], "status": ex["status"],
            "attempt": ex.get("attempt").cloned().unwrap_or(json!(0)),
            "recordedAt": ex["recordedAt"], "legacy": ex.get("legacy").cloned().unwrap_or(json!(false))
        });
        for k in ["stepKind","automationRuleId","automationStepId","automationRuleVersion","localActionId","operationId","actionName","moduleTargetId","moduleTargetName","invocationId","deliveryId","code","outputSummary"] {
            if let Some(s) = ex.get(k).and_then(|v| v.as_str()) { if !s.is_empty() { out[k] = json!(s); } }
        }
        if ex.get("outputTruncated").and_then(|v| v.as_bool()) == Some(true) { out["outputTruncated"] = json!(true); }
        for k in ["httpStatus","exitCode","startedAt","finishedAt","durationMs"] {
            if let Some(v) = ex.get(k) { if !v.is_null() { out[k] = v.clone(); } }
        }
        out
    }
    fn parse_exec_query(&self, query: &[(String,String)]) -> Result<(i64, Option<i64>, String, String, String, bool), EcErr> {
        let mut map: HashMap<String,String> = HashMap::new();
        for (k,v) in query {
            if !["limit","beforeSeq","ruleId","stepId","issues","eventId"].contains(&k.as_str()) || map.contains_key(k) { return Err(EcErr::new("invalid_query", 1)); }
            map.insert(k.clone(), v.clone());
        }
        let mut limit = 30i64;
        if let Some(s) = map.get("limit") {
            let n: i64 = s.parse().map_err(|_| EcErr::new("invalid_query", 1))?;
            if !(1..=200).contains(&n) { return Err(EcErr::new("invalid_query", 1)); }
            limit = n;
        }
        let before = match map.get("beforeSeq") {
            Some(s) => Some(s.parse::<i64>().map_err(|_| EcErr::new("invalid_query", 1))?),
            None => None,
        };
        let issues = match map.get("issues").map(|s| s.to_ascii_lowercase()) {
            None => false,
            Some(s) => match s.as_str() { "1"|"true"|"yes" => true, "0"|"false"|"no" => false, _ => return Err(EcErr::new("invalid_query", 1)) },
        };
        Ok((limit, before, map.get("ruleId").cloned().unwrap_or_default(), map.get("stepId").cloned().unwrap_or_default(), map.get("eventId").cloned().unwrap_or_default(), issues))
    }
    fn executions_response(&self, event_id_filter: &str, event_exists_check: Option<&str>, query: &[(String,String)], default_limit_20: bool) -> Result<Value, EcErr> {
        let (mut limit, before, rule_id, step_id, q_event_id, issues) = self.parse_exec_query(query)?;
        if default_limit_20 && limit == 30 && !query.iter().any(|(k,_)| k == "limit") { limit = 20; }
        let st = self.inner.lock();
        if let Some(eid) = event_exists_check { if EventCenterManager::find_event_index(&st, eid).is_none() { return Err(EcErr::new("invalid_event_id", 1)); } }
        let event_id = if event_id_filter.is_empty() { q_event_id } else { event_id_filter.to_string() };
        let execs = st.get("Executions").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let mut filtered = vec![];
        for ex in execs.iter().rev() {
            if !event_id.is_empty() && ex.get("eventId").and_then(|v| v.as_str()) != Some(&event_id) { continue; }
            if let Some(b) = before {
                let seq = ex.get("seq").and_then(|v| v.as_str()).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
                if seq >= b { continue; }
            }
            if !rule_id.is_empty() && ex.get("automationRuleId").and_then(|v| v.as_str()) != Some(&rule_id) { continue; }
            if !step_id.is_empty() && ex.get("automationStepId").and_then(|v| v.as_str()) != Some(&step_id) { continue; }
            if issues { let status = ex.get("status").and_then(|v| v.as_str()).unwrap_or(""); let code = ex.get("code").and_then(|v| v.as_str()).unwrap_or(""); if status != "failed" && code.is_empty() { continue; } }
            filtered.push(ex.clone());
        }
        let mut next = String::new();
        if filtered.len() as i64 > limit {
            next = filtered[(limit - 1) as usize].get("seq").and_then(|v| v.as_str()).unwrap_or("").to_string();
            filtered.truncate(limit as usize);
        }
        let list: Vec<Value> = filtered.iter().map(Self::execution_dto).collect();
        Ok(json!({"list":list,"nextBeforeSeq":next,"ret":0}))
    }
    pub fn event_action_executions(&self, id: &str, query: &[(String,String)]) -> Result<Value, EcErr> {
        self.executions_response(id, Some(id), query, true)
    }
    pub fn automation_executions(&self, query: &[(String,String)]) -> Result<Value, EcErr> {
        self.executions_response("", None, query, false)
    }
    fn outbox_dto(it: &Value) -> Value {
        let mut out = json!({
            "id": it["id"], "eventId": it["eventId"], "eventType": it["eventType"],
            "stepIndex": it.get("stepIndex").cloned().unwrap_or(json!(0)),
            "stepCount": it.get("stepCount").cloned().unwrap_or(json!(0)),
            "attempt": it.get("attempt").cloned().unwrap_or(json!(0)),
            "state": it["state"], "version": it["version"],
            "createdAt": it["createdAt"], "updatedAt": it["updatedAt"], "expiresAt": it["expiresAt"]
        });
        for k in ["automationRuleId","automationStepId","stepKind","localActionId","operationId","lastErrorCode"] {
            if let Some(s) = it.get(k).and_then(|v| v.as_str()) { if !s.is_empty() { out[k] = json!(s); } }
        }
        out
    }
    pub fn action_outbox_list(&self, query: &[(String,String)]) -> Result<Value, EcErr> {
        let mut map: HashMap<String,String> = HashMap::new();
        for (k,v) in query {
            if !["limit","before","intentId","ruleId","eventId","stepId"].contains(&k.as_str()) || map.contains_key(k) { return Err(EcErr::new("invalid_request", 1)); }
            map.insert(k.clone(), v.clone());
        }
        let limit: i64 = match map.get("limit") {
            Some(s) => { let n: i64 = s.parse().map_err(|_| EcErr::new("invalid_request", 1))?; if !(1..=200).contains(&n) { return Err(EcErr::new("invalid_request", 1)); } n },
            None => 50,
        };
        let st = self.inner.lock();
        let all = st.get("Outbox").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let active: Vec<Value> = all.into_iter().filter(|it| it.get("state").and_then(|v| v.as_str()) != Some("succeeded")).collect();
        let global_stats = EventCenterManager::outbox_stats(&active);
        let mut items = active.clone();
        if let Some(before) = map.get("before") {
            if !before.is_empty() {
                if let Some(idx) = items.iter().position(|it| it.get("id").and_then(|v| v.as_str()) == Some(before.as_str())) { items.truncate(idx); } else { items.clear(); }
            }
        }
        let rule_id = map.get("ruleId").cloned().unwrap_or_default();
        let event_id = map.get("eventId").cloned().unwrap_or_default();
        let step_id = map.get("stepId").cloned().unwrap_or_default();
        if !rule_id.is_empty() || !event_id.is_empty() || !step_id.is_empty() {
            items = items.into_iter().filter(|it| {
                if !rule_id.is_empty() && it.get("automationRuleId").and_then(|v| v.as_str()) != Some(&rule_id) { return false; }
                if !event_id.is_empty() && it.get("eventId").and_then(|v| v.as_str()) != Some(&event_id) { return false; }
                if !step_id.is_empty() && it.get("automationStepId").and_then(|v| v.as_str()) != Some(&step_id) { return false; }
                true
            }).collect();
        }
        let intent_val = map.get("intentId").and_then(|id| active.iter().find(|it| it.get("id").and_then(|v| v.as_str()) == Some(id.as_str())).map(Self::outbox_dto)).unwrap_or(Value::Null);
        let mut list = vec![];
        let mut next = String::new();
        for i in (0..items.len()).rev() {
            if list.len() as i64 >= limit {
                next = items[i + 1].get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                break;
            }
            list.push(Self::outbox_dto(&items[i]));
        }
        Ok(json!({"globalStats":global_stats,"intent":intent_val,"list":list,"nextBefore":next,"ret":0,"ruleIssues":Value::Null,"stats":global_stats}))
    }
    pub fn outbox_resolve_preview(&self, id: &str, body: &Value, _actor: &str) -> Result<Value, EcErr> {
        let version = body.get("expectedVersion").and_then(ec_i);
        let resolution = ec_s(&body["resolution"]);
        let Some(version) = version else { return Err(EcErr::new("invalid_request", 1)); };
        if version <= 0 || !matches!(resolution.as_str(), "mark_succeeded" | "abandon") { return Err(EcErr::new("invalid_request", 1)); }
        let st = self.inner.lock();
        let item = st.get("Outbox").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|it| it.get("id").and_then(|v| v.as_str()) == Some(id) && it.get("state").and_then(|v| v.as_str()) != Some("succeeded"))).cloned();
        let Some(item) = item else { return Err(EcErr::new("invalid_request", 1)); };
        if item.get("version").and_then(ec_i).unwrap_or(0) != version { return Err(EcErr::new("action_intent_conflict", 2)); }
        if item.get("state").and_then(|v| v.as_str()) != Some("blocked") { return Err(EcErr::new("invalid_request", 1)); }
        let token = messagechannels::random_hex(24);
        let expires = ec_now() + Duration::minutes(5);
        self.outbox_previews.lock().insert(token.clone(), json!({"token":token,"expires":ec_fmt(expires),"intentId":id,"version":version,"resolution":resolution}));
        Ok(json!({"expiresAt":ec_fmt(expires),"intent":Self::outbox_dto(&item),"previewToken":token,"resolution":resolution,"resumeExpired":false,"ret":0}))
    }
    pub fn outbox_resolve(&self, id: &str, body: &Value, actor: &str, ip: &str, ua: &str) -> Result<Value, EcErr> {
        let version = body.get("expectedVersion").and_then(ec_i);
        let resolution = ec_s(&body["resolution"]);
        let token = ec_s(&body["previewToken"]);
        let Some(version) = version else { return Err(EcErr::new("invalid_request", 1)); };
        if version <= 0 || !matches!(resolution.as_str(), "mark_succeeded" | "abandon") || token.is_empty() { return Err(EcErr::new("invalid_request", 1)); }
        let mut st = self.inner.lock();
        let prev = {
            let mut map = self.outbox_previews.lock();
            let p = map.get(&token).cloned();
            if let Some(pv) = &p {
                let expired = ec_parse_time(pv.get("expires").and_then(|v| v.as_str()).unwrap_or("")).map(|e| ec_now() > e).unwrap_or(true);
                if !expired && pv.get("intentId").and_then(|v| v.as_str()) == Some(id) && pv.get("version").and_then(ec_i) == Some(version) && pv.get("resolution").and_then(|v| v.as_str()) == Some(resolution.as_str()) {
                    map.remove(&token);
                    Some(pv.clone())
                } else { None }
            } else { None }
        };
        if prev.is_none() { return Err(EcErr::new("action_intent_preview_invalid", 2)); }
        let Some(idx) = st.get("Outbox").and_then(|v| v.as_array()).and_then(|a| a.iter().position(|it| it.get("id").and_then(|v| v.as_str()) == Some(id))) else { return Err(EcErr::new("action_intent_preview_invalid", 2)); };
        let curver = st["Outbox"][idx].get("version").and_then(ec_i).unwrap_or(0);
        if curver != version || st["Outbox"][idx].get("state").and_then(|v| v.as_str()) != Some("blocked") { return Err(EcErr::new("action_intent_conflict", 2)); }
        if resolution == "mark_succeeded" {
            st["Outbox"][idx]["state"] = json!("succeeded");
            st["Outbox"][idx]["lastErrorCode"] = json!("operator_marked_succeeded");
        } else {
            st["Outbox"][idx]["state"] = json!("abandoned");
            st["Outbox"][idx]["lastErrorCode"] = json!("operator_abandoned");
        }
        st["Outbox"][idx]["version"] = json!(curver + 1);
        st["Outbox"][idx]["updatedAt"] = json!(ec_now_iso());
        EventCenterManager::audit_locked(&mut st, actor, ip, ua, "eventcenter.action_outbox.resolve", "action_outbox", "success", Some(json!({"intentId":id,"resolution":resolution})));
        self.persist_locked(&st);
        Ok(json!({"continued":false,"resolved":true,"resumeExpired":false,"ret":0}))
    }
}
