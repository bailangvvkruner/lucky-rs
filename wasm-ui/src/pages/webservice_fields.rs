//! Field builders and structured editors for the Web service rule/subrule drawers.
use crate::api;
use crate::widgets::*;
use serde_json::{json, Value};
use yew::prelude::*;

pub fn gen_key(prefix: &str) -> String {
    let t = js_sys::Date::now() as u64;
    let r = (js_sys::Math::random() * 65535.0) as u64;
    format!("{prefix}{:x}{:04x}", t & 0xffffff, r)
}

pub fn get_path<'a>(v: &'a Value, path: &[&'static str]) -> Option<&'a Value> {
    let mut cur = v;
    for k in path {
        cur = cur.get(*k)?;
    }
    Some(cur)
}

pub fn get_str(v: &Value, path: &[&'static str]) -> String {
    match get_path(v, path) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

pub fn get_bool(v: &Value, path: &[&'static str], default: bool) -> bool {
    get_path(v, path).and_then(|x| x.as_bool()).unwrap_or(default)
}

pub fn get_u64_opt(v: &Value, path: &[&'static str]) -> Option<u64> {
    match get_path(v, path) {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

pub fn get_u64(v: &Value, path: &[&'static str], default: u64) -> u64 {
    get_u64_opt(v, path).unwrap_or(default)
}

pub fn lines_text(v: &Value, path: &[&'static str]) -> String {
    match get_path(v, path) {
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| match x {
                Value::String(s) => s.clone(),
                Value::Null => String::new(),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

pub fn set_path(root: &mut Value, path: &[&'static str], value: Value) {
    if !root.is_object() {
        *root = json!({});
    }
    let mut cur = root;
    for (i, k) in path.iter().enumerate() {
        if !cur.is_object() {
            *cur = json!({});
        }
        let obj = cur.as_object_mut().unwrap();
        if i + 1 == path.len() {
            obj.insert((*k).to_string(), value);
            return;
        }
        let next = obj.entry((*k).to_string()).or_insert_with(|| json!({}));
        if !next.is_object() {
            *next = json!({});
        }
        cur = next;
    }
}

pub fn remove_path(root: &mut Value, path: &[&'static str]) {
    if path.is_empty() {
        return;
    }
    let mut cur = root;
    for k in &path[..path.len() - 1] {
        let Some(next) = cur.get_mut(*k) else { return };
        cur = next;
    }
    if let Some(obj) = cur.as_object_mut() {
        obj.remove(path[path.len() - 1]);
    }
}

fn set_path_vec(root: &mut Value, path: &[&'static str], value: Value) {
    set_path(root, path, value);
}

pub fn default_rule_doc() -> Value {
    json!({
        "RuleKey": "",
        "RuleName": "",
        "Network": "tcp4",
        "ListenIP": "",
        "ListenPort": 8080,
        "Enable": true,
        "EnableTLS": false,
        "Http3": false,
        "TLSMinVersion": 2,
        "MaxHeaderKBytes": 32,
        "AutoOptionsFirewall": true,
        "MaxContinuous404Count": 0,
        "MaxCorazaInterceptionCount": 0,
        "CorazaWAFInstance": "",
        "ECH": false,
        "ECHDomain": "",
        "ECDHPrivateKey": "",
        "ECHConfigList": "",
        "SendRateLimitEnabled": false,
        "SendRateLimit": 0,
        "ReceRateLimitEnabled": false,
        "ReceRateLimit": 0,
        "SingleConnSendRateLimitEnabled": false,
        "SingleConnSendRateLimit": 0,
        "SingleConnReceRateLimitEnabled": false,
        "SingleConnReceRateLimit": 0,
        "SingleIPSendRateLimitEnabled": false,
        "SingleIPSendRateLimit": 0,
        "SingleIPReceRateLimitEnabled": false,
        "SingleIPReceRateLimit": 0,
        "SingleIPConnectionsLimitEnabled": false,
        "SingleIPConnectionsLimit": 0,
        "LogLevel": "info",
        "DiaglogShowMode": "diy",
        "DisableStatistics": false,
        "IPFilterRule": "disable",
        "FrontRuleListDisplay": "showAll",
        "Message": "",
        "GlobalBasicAuthUserList": "",
        "GlobalAllowAllThirdAuthUsers": false,
        "GlobalAllowThirdUserSkipTwoFA": false,
        "GlobalThirdAuthLoginUserList": [],
        "GlobalLocalAuthLoginUserList": null,
        "OtherParams": { "FrontendPortVariableRules": "" },
        "DefaultProxy": {
            "Key": "",
            "GroupKey": "",
            "WebServiceType": "reverseproxy",
            "Enable": true,
            "Remark": "",
            "Locations": ["/"],
            "Domains": ["*"],
            "CustomOutputText": "",
            "OtherParams": {}
        },
        "ProxyList": []
    })
}

pub fn default_sub_doc() -> Value {
    json!({
        "Key": gen_key("sub"),
        "GroupKey": "",
        "Remark": "",
        "WebServiceType": "reverseproxy",
        "Enable": true,
        "DisplayInFrontendList": true,
        "Domains": ["*"],
        "Locations": ["http://127.0.0.1:8080"],
        "EnableAccessLog": true,
        "DisableStatistics": false,
        "LogLevel": 4,
        "AccessLogMaxNum": 256,
        "WafLogMaxNum": 128,
        "WebListShowLastLogMaxCount": 10,
        "EasyLucky": true,
        "LocationInsecureSkipVerify": true,
        "UseTargetHost": false,
        "DisableLongConnection": false,
        "DisableKeepAlives": false,
        "DisableCompression": false,
        "DisableHTTP3": false,
        "GRPCSecureConnection": false,
        "NginxConf": "",
        "ClientIPMode": "global",
        "ForwardedByClientIP": false,
        "TrustedCIDRsStrList": [],
        "RemoteIPHeaders": ["X-Forwarded-For", "X-Real-IP"],
        "AddRemoteIPToHeader": false,
        "AddRemoteIPHeaderKey": "",
        "AddProtoToHeader": false,
        "ProtoHeaderKey": "",
        "EnableBasicAuth": false,
        "BasicAuthUser": "",
        "BasicAuthPasswd": "",
        "BasicAuthUserList": "",
        "BasicAuthMaxLoginErrorCount": 0,
        "BasicAuthRegConf": "",
        "AuthSource": "local",
        "SecurityGroupKeys": [],
        "SecurityGroupAccessMode": "disabled",
        "SecurityGroupGrantBasicAuth": false,
        "UseRuleGlobalAuthSettings": false,
        "LocalAuthLoginUserList": [],
        "SafeIPMode": "disable",
        "SafeUserAgentMode": "blacklist",
        "UserAgentfilter": [""],
        "UserAgentRegex": [],
        "CustomRobotTxt": false,
        "RobotTxt": "User-agent:  *\nDisallow:  /",
        "CustomOutputText": "",
        "EnableCrossDomain": false,
        "CustomCrossDomain": "",
        "CustomCrossMethods": "",
        "FileServerShowDir": true,
        "FileServerIndexNames": "index.html\nindex.htm",
        "FileServerHideFiles": "",
        "FileServerForbiddenPaths": "",
        "FileServerMountList": [],
        "HttpClientNetwork": "tcp",
        "HttpClientTimeout": 30,
        "SNIIdleTimeout": 0,
        "MaxConnsPerHost": 128,
        "ProxyType": "",
        "ProxyAddr": "",
        "ProxyUser": "",
        "ProxyPassword": "",
        "AutoProxyLocation": false,
        "AutoProxyLocationWithoutSameHost": false,
        "CorazaWAFInstance": "",
        "MaxContinuous404Count": 0,
        "MaxCorazaInterceptionCount": 0,
        "DynamicTargetPortProxy": { "BackendIP": "", "AllowedPorts": "" },
        "OtherParams": {
            "AllowAllThirdUsers": false,
            "AllowThirdUserList": [],
            "AllowThirdUserSkipTwoFA": false,
            "BackendHTTP2": false,
            "BackendSNIMode": "default",
            "BackendSNIName": "",
            "BackendRequestHeaders": [],
            "CustomOutputContentType": "text/plain; charset=utf-8",
            "CustomOutputStatusCode": 200,
            "RedirectType": "302",
            "ProxyProtocolV2": true,
            "CacheBodyOnlyPath": false,
            "SpeedTestFrontSource": "",
            "HTTPTimeouts": {
                "readBodyIdleSeconds": 60, "readBodySeconds": 0, "version": 1,
                "writeIdleSeconds": 60, "writeSeconds": 0
            },
            "HTTPTransportTimeouts": {
                "dialSeconds": 3, "requestBodyIdleSeconds": 60, "requestStartSeconds": 30,
                "responseBodyIdleSeconds": 60, "responseHeaderSeconds": 30,
                "tlsHandshakeSeconds": 10, "version": 1
            },
            "HttpClientProxyType": "",
            "HttpClientProxyAddr": "",
            "HttpClientProxyUser": "",
            "HttpClientProxyPassword": "",
            "OauthType": "github",
            "OauthClientID": "",
            "OauthClientKey": "",
            "OauthClientSecret": "",
            "OauthServer": "",
            "OauthRedirectURI": "",
            "WebAuth": false,
            "WebAuthUseDedicatedPath": true,
            "WebAuthPathPrefix": "/__6c75636b79_webauth__",
            "WebAuthSessionScopeMode": "subrule",
            "WebAuthAllowNonBrowserReuse": false,
            "WebAuthAllowNonBrowserUserAgents": ["*"]
        }
    })
}

pub fn default_pool() -> Value {
    json!({
        "schemaVersion": 1,
        "Enabled": true,
        "Policy": "weighted_round_robin",
        "MaxActiveRequests": 0,
        "Nodes": [{
            "ID": "n1",
            "Address": "http://127.0.0.1:8080",
            "Enabled": true,
            "Weight": 1,
            "MaxActiveRequests": 0
        }],
        "Sticky": { "Enabled": false, "MaxAgeSeconds": 3600, "Secret": "" },
        "Retry": { "Enabled": false, "Attempts": 2, "TimeoutMS": 5000 },
        "PassiveHealth": { "Enabled": false, "Failures": 3, "WindowMS": 10000, "CooldownMS": 30000, "CountHTTP5xx": false },
        "HealthCheck": {
            "schemaVersion": 1, "Enabled": false, "Protocol": "http", "Path": "/",
            "ExpectedStatus": 0, "IntervalMS": 10000, "TimeoutMS": 2000,
            "Concurrency": 1, "Failures": 3, "Successes": 2
        }
    })
}

pub fn sanitize_lines(root: &mut Value) {
    if let Some(obj) = root.as_object_mut() {
        for (k, v) in obj.iter_mut() {
            if matches!(
                k.as_str(),
                "Domains"
                    | "Locations"
                    | "TrustedCIDRsStrList"
                    | "RemoteIPHeaders"
                    | "UserAgentfilter"
                    | "UserAgentRegex"
                    | "SecurityGroupKeys"
                    | "AllowThirdUserList"
                    | "WebAuthAllowNonBrowserUserAgents"
            ) {
                if let Some(arr) = v.as_array() {
                    let cleaned: Vec<Value> = arr
                        .iter()
                        .filter_map(|x| x.as_str())
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .map(|s| json!(s))
                        .collect();
                    *v = json!(cleaned);
                }
                continue;
            }
            sanitize_lines(v);
        }
    } else if let Some(arr) = root.as_array_mut() {
        for item in arr.iter_mut() {
            sanitize_lines(item);
        }
    }
}

// -------------------- controlled field builders --------------------

pub fn text_field(
    doc: UseStateHandle<Value>,
    path: &'static [&'static str],
    label: &str,
    placeholder: &str,
    full: bool,
) -> Html {
    let value = get_str(&doc, path);
    let cb = {
        let doc = doc.clone();
        Callback::from(move |e: InputEvent| {
            let s = input_value_event(&e);
            let mut d = (*doc).clone();
            set_path_vec(&mut d, path, json!(s));
            doc.set(d);
        })
    };
    html! {
        <label class={classes!("field", full.then_some("full"))}>
            <span>{ label.to_string() }</span>
            <input class="input" value={value} placeholder={placeholder.to_string()} oninput={cb} />
        </label>
    }
}

pub fn password_field(
    doc: UseStateHandle<Value>,
    path: &'static [&'static str],
    label: &str,
    placeholder: &str,
    full: bool,
) -> Html {
    let value = get_str(&doc, path);
    let cb = {
        let doc = doc.clone();
        Callback::from(move |e: InputEvent| {
            let s = input_value_event(&e);
            let mut d = (*doc).clone();
            set_path_vec(&mut d, path, json!(s));
            doc.set(d);
        })
    };
    html! {
        <label class={classes!("field", full.then_some("full"))}>
            <span>{ label.to_string() }</span>
            <input class="input" type="password" autocomplete="new-password" value={value} placeholder={placeholder.to_string()} oninput={cb} />
        </label>
    }
}

pub fn num_field(
    doc: UseStateHandle<Value>,
    path: &'static [&'static str],
    label: &str,
    default: u64,
    min: u64,
    max: u64,
    full: bool,
) -> Html {
    let value = get_u64(&doc, path, default).to_string();
    let cb = {
        let doc = doc.clone();
        Callback::from(move |e: InputEvent| {
            let raw = input_value_event(&e);
            let parsed = raw.trim().parse::<u64>().ok();
            let mut d = (*doc).clone();
            match parsed {
                Some(n) => set_path_vec(&mut d, path, json!(n.clamp(min, max))),
                None => set_path_vec(&mut d, path, json!(default)),
            }
            doc.set(d);
        })
    };
    html! {
        <label class={classes!("field", full.then_some("full"))}>
            <span>{ label.to_string() }</span>
            <input class="input" type="number" min={min.to_string()} max={max.to_string()} value={value} oninput={cb} />
        </label>
    }
}

pub fn check_field(
    doc: UseStateHandle<Value>,
    path: &'static [&'static str],
    label: &str,
    default: bool,
    full: bool,
) -> Html {
    let checked = get_bool(&doc, path, default);
    let cb = {
        let doc = doc.clone();
        Callback::from(move |e: Event| {
            let v = checked_event(&e);
            let mut d = (*doc).clone();
            set_path_vec(&mut d, path, json!(v));
            doc.set(d);
        })
    };
    html! {
        <label class={classes!("check-line", full.then_some("full"))}>
            <input type="checkbox" checked={checked} onchange={cb} />
            <span>{ label.to_string() }</span>
        </label>
    }
}

pub fn select_field(
    doc: UseStateHandle<Value>,
    path: &'static [&'static str],
    label: &str,
    options: &'static [(&'static str, &'static str)],
    default: &'static str,
    full: bool,
) -> Html {
    let cur = {
        let s = get_str(&doc, path);
        if s.is_empty() { default.to_string() } else { s }
    };
    let cb = {
        let doc = doc.clone();
        Callback::from(move |e: Event| {
            let s = change_value_event(&e);
            let mut d = (*doc).clone();
            set_path_vec(&mut d, path, json!(s));
            doc.set(d);
        })
    };
    html! {
        <label class={classes!("field", full.then_some("full"))}>
            <span>{ label.to_string() }</span>
            <select class="input" value={cur.clone()} onchange={cb}>
                { for options.iter().map(|(v, l)| html! {
                    <option value={*v} selected={cur == *v}>{ *l }</option>
                }) }
            </select>
        </label>
    }
}

pub fn select_num_field(
    doc: UseStateHandle<Value>,
    path: &'static [&'static str],
    label: &str,
    options: &'static [(u64, &'static str)],
    default: u64,
    full: bool,
) -> Html {
    let cur = get_u64(&doc, path, default);
    let cb = {
        let doc = doc.clone();
        Callback::from(move |e: Event| {
            let s = change_value_event(&e);
            let n = s.trim().parse::<u64>().unwrap_or(default);
            let mut d = (*doc).clone();
            set_path_vec(&mut d, path, json!(n));
            doc.set(d);
        })
    };
    html! {
        <label class={classes!("field", full.then_some("full"))}>
            <span>{ label.to_string() }</span>
            <select class="input" onchange={cb}>
                { for options.iter().map(|(v, l)| html! {
                    <option value={v.to_string()} selected={cur == *v}>{ *l }</option>
                }) }
            </select>
        </label>
    }
}

pub fn textarea_field(
    doc: UseStateHandle<Value>,
    path: &'static [&'static str],
    label: &str,
    rows: u32,
    mono: bool,
    placeholder: &str,
    full: bool,
) -> Html {
    let value = get_str(&doc, path);
    let cb = {
        let doc = doc.clone();
        Callback::from(move |e: InputEvent| {
            let s = input_value_event(&e);
            let mut d = (*doc).clone();
            set_path_vec(&mut d, path, json!(s));
            doc.set(d);
        })
    };
    html! {
        <label class={classes!("field", full.then_some("full"))}>
            <span>{ label.to_string() }</span>
            <textarea
                class={classes!("input", "textarea", mono.then_some("mono"), mono.then_some("code-editor"))}
                rows={rows.to_string()}
                value={value}
                placeholder={placeholder.to_string()}
                oninput={cb}
            />
        </label>
    }
}

pub fn textarea_lines_field(
    doc: UseStateHandle<Value>,
    path: &'static [&'static str],
    label: &str,
    rows: u32,
    placeholder: &str,
    full: bool,
) -> Html {
    let value = lines_text(&doc, path);
    let cb = {
        let doc = doc.clone();
        Callback::from(move |e: InputEvent| {
            let s = input_value_event(&e);
            let lines: Vec<Value> = s.split('\n').map(|l| json!(l)).collect();
            let mut d = (*doc).clone();
            set_path_vec(&mut d, path, json!(lines));
            doc.set(d);
        })
    };
    html! {
        <label class={classes!("field", full.then_some("full"))}>
            <span>{ label.to_string() }</span>
            <textarea
                class="input textarea mono code-editor-sm"
                rows={rows.to_string()}
                value={value}
                placeholder={placeholder.to_string()}
                oninput={cb}
            />
        </label>
    }
}

pub fn section(title: &str) -> Html {
    html! { <div class="section-title">{ title.to_string() }</div> }
}

pub fn hint(text: &str) -> Html {
    html! { <div class="hint">{ text.to_string() }</div> }
}

// -------------------- backend request headers editor --------------------

pub fn render_headers_editor(doc: UseStateHandle<Value>) -> Html {
    let path = ["OtherParams", "BackendRequestHeaders"];
    let arr = get_path(&doc, &path)
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let add = {
        let doc = doc.clone();
        Callback::from(move |_| {
            let mut d = (*doc).clone();
            let mut params = d.get("OtherParams").cloned().unwrap_or_else(|| json!({}));
            if !params.is_object() {
                params = json!({});
            }
            let po = params.as_object_mut().unwrap();
            let arr = po.entry("BackendRequestHeaders").or_insert_with(|| json!([]));
            if let Some(a) = arr.as_array_mut() {
                a.push(json!({"Name": "", "Action": "set", "Value": ""}));
            } else {
                *arr = json!([{"Name": "", "Action": "set", "Value": ""}]);
            }
            if let Some(o) = d.as_object_mut() {
                o.insert("OtherParams".into(), params);
            }
            doc.set(d);
        })
    };
    html! {
        <div class="structured-editor">
            <div class="editor-head">
                <div>
                    <div class="editor-title">{"发往后端的请求头（BackendRequestHeaders）"}</div>
                    <div class="editor-desc">{"可覆盖或删除发往上游的请求头，值支持 Nginx 变量（如 $remote_addr、$scheme、$http_user_agent）。"}</div>
                </div>
                <button class="mini-btn primary" onclick={add}>{"＋ 添加请求头"}</button>
            </div>
            if arr.is_empty() {
                <div class="empty small">{"未配置自定义请求头。"}</div>
            } else {
                <div class="kv-editor">
                    { for arr.iter().enumerate().map(|(i, row)| {
                        let name = row.get("Name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let action = row.get("Action").and_then(|v| v.as_str()).unwrap_or("set").to_string();
                        let value = row.get("Value").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let on_name = {
                            let doc = doc.clone();
                            Callback::from(move |e: InputEvent| {
                                let s = input_value_event(&e);
                                let mut d = (*doc).clone();
                                if let Some(item) = d.pointer_mut("/OtherParams/BackendRequestHeaders").and_then(|v| v.as_array_mut()).and_then(|a| a.get_mut(i)) {
                                    if let Some(o) = item.as_object_mut() { o.insert("Name".into(), json!(s)); }
                                }
                                doc.set(d);
                            })
                        };
                        let on_action = {
                            let doc = doc.clone();
                            Callback::from(move |e: Event| {
                                let s = change_value_event(&e);
                                let mut d = (*doc).clone();
                                if let Some(item) = d.pointer_mut("/OtherParams/BackendRequestHeaders").and_then(|v| v.as_array_mut()).and_then(|a| a.get_mut(i)) {
                                    if let Some(o) = item.as_object_mut() { o.insert("Action".into(), json!(s)); }
                                }
                                doc.set(d);
                            })
                        };
                        let on_value = {
                            let doc = doc.clone();
                            Callback::from(move |e: InputEvent| {
                                let s = input_value_event(&e);
                                let mut d = (*doc).clone();
                                if let Some(item) = d.pointer_mut("/OtherParams/BackendRequestHeaders").and_then(|v| v.as_array_mut()).and_then(|a| a.get_mut(i)) {
                                    if let Some(o) = item.as_object_mut() { o.insert("Value".into(), json!(s)); }
                                }
                                doc.set(d);
                            })
                        };
                        let del = {
                            let doc = doc.clone();
                            Callback::from(move |_| {
                                let mut d = (*doc).clone();
                                if let Some(a) = d.pointer_mut("/OtherParams/BackendRequestHeaders").and_then(|v| v.as_array_mut()) {
                                    if i < a.len() { a.remove(i); }
                                }
                                doc.set(d);
                            })
                        };
                        html! {
                            <div class="kv-row">
                                <input class="input mono" placeholder="Header-Name" value={name} oninput={on_name} />
                                <select class="input" onchange={on_action}>
                                    <option value="set" selected={action != "delete"}>{"设置 Set"}</option>
                                    <option value="delete" selected={action == "delete"}>{"删除 Delete"}</option>
                                </select>
                                <input class="input mono" placeholder="值 / Nginx 变量" value={value} disabled={action == "delete"} oninput={on_value} />
                                <button class="mini-btn danger" title="移除" onclick={del}>{"×"}</button>
                            </div>
                        }
                    }) }
                </div>
            }
            <div class="editor-foot muted small-text">{"Host、Connection、Content-Length、Transfer-Encoding 等逐跳头部由代理层保护，修改可能被忽略。"}</div>
        </div>
    }
}

// -------------------- backend pool editor --------------------

fn pool_node_input(doc: &UseStateHandle<Value>, idx: usize, field: &'static str) -> Callback<InputEvent> {
    let doc = doc.clone();
    Callback::from(move |e: InputEvent| {
        let raw = input_value_event(&e);
        let mut d = (*doc).clone();
        if let Some(item) = d.pointer_mut("/OtherParams/BackendPool/Nodes").and_then(|v| v.as_array_mut()).and_then(|a| a.get_mut(idx)) {
            if let Some(o) = item.as_object_mut() {
                if field == "Weight" || field == "MaxActiveRequests" {
                    let n = raw.trim().parse::<u64>().unwrap_or(if field == "Weight" { 1 } else { 0 });
                    o.insert(field.into(), json!(n));
                } else {
                    o.insert(field.into(), json!(raw));
                }
            }
        }
        doc.set(d);
    })
}

fn pool_node_check(doc: &UseStateHandle<Value>, idx: usize) -> Callback<Event> {
    let doc = doc.clone();
    Callback::from(move |e: Event| {
        let checked = checked_event(&e);
        let mut d = (*doc).clone();
        if let Some(item) = d.pointer_mut("/OtherParams/BackendPool/Nodes").and_then(|v| v.as_array_mut()).and_then(|a| a.get_mut(idx)) {
            if let Some(o) = item.as_object_mut() {
                o.insert("Enabled".into(), json!(checked));
            }
        }
        doc.set(d);
    })
}

pub fn render_pool_editor(
    doc: UseStateHandle<Value>,
    rule_key: String,
    sub_key: String,
    status: UseStateHandle<Option<Value>>,
    error: UseStateHandle<Option<String>>,
) -> Html {
    let pool = get_path(&doc, &["OtherParams", "BackendPool"])
        .filter(|v| v.is_object())
        .cloned();
    let Some(pool) = pool else {
        let create = {
            let doc = doc.clone();
            Callback::from(move |_| {
                let mut d = (*doc).clone();
                set_path_vec(&mut d, &["OtherParams", "BackendPool"], default_pool());
                doc.set(d);
            })
        };
        return html! {
            <div class="structured-editor">
                <div class="editor-head">
                    <div>
                        <div class="editor-title">{"后端服务器池（BackendPool）"}</div>
                        <div class="editor-desc">{"多上游负载均衡、加权轮询 / IP 哈希 / 最少连接 / 故障转移、签名会话保持、被动健康检查、主动探测与重试。"}</div>
                    </div>
                    <button class="primary-btn" onclick={create}>{"＋ 启用后端池"}</button>
                </div>
                <div class="hint">{"未启用后端池时，使用上方 Locations 作为静态上游列表。"}</div>
            </div>
        };
    };

    let nodes = pool.get("Nodes").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let add_node = {
        let doc = doc.clone();
        Callback::from(move |_| {
            let mut d = (*doc).clone();
            if let Some(p) = d.pointer_mut("/OtherParams/BackendPool") {
                if !p.is_object() { *p = default_pool(); }
                let mut next = 1u64;
                if let Some(arr) = p.get("Nodes").and_then(|v| v.as_array()) {
                    for n in arr {
                        if let Some(id) = n.get("ID").and_then(|v| v.as_str()) {
                            if let Some(rest) = id.strip_prefix('n') {
                                if let Ok(x) = rest.parse::<u64>() {
                                    next = next.max(x + 1);
                                }
                            }
                        }
                    }
                }
                let po = p.as_object_mut().unwrap();
                let arr = po.entry("Nodes").or_insert_with(|| json!([]));
                if let Some(a) = arr.as_array_mut() {
                    a.push(json!({
                        "ID": format!("n{next}"),
                        "Address": "http://127.0.0.1:8080",
                        "Enabled": true,
                        "Weight": 1,
                        "MaxActiveRequests": 0
                    }));
                }
            }
            doc.set(d);
        })
    };
    let remove_pool = {
        let doc = doc.clone();
        let st = status.clone();
        let er = error.clone();
        Callback::from(move |_| {
            let mut d = (*doc).clone();
            remove_path(&mut d, &["OtherParams", "BackendPool"]);
            st.set(None);
            er.set(None);
            doc.set(d);
        })
    };
    let fetch_status = {
        let status = status.clone();
        let error = error.clone();
        let rk = rule_key.clone();
        let sk = sub_key.clone();
        Callback::from(move |_| {
            let status = status.clone();
            let error = error.clone();
            let rk = rk.clone();
            let sk = sk.clone();
            wasm_bindgen_futures::spawn_local(async move {
                let path = format!("/webservice/{}/{}/backend-pool/status", api::enc(&rk), api::enc(&sk));
                match api::get(&path).await {
                    Ok(v) => {
                        status.set(Some(v));
                        error.set(None);
                    }
                    Err(e) => error.set(Some(e.message)),
                }
            });
        })
    };
    let gen_secret = {
        let doc = doc.clone();
        Callback::from(move |_| {
            let mut s = String::with_capacity(64);
            for _ in 0..2 {
                let a = (js_sys::Math::random() * 9_007_199_254_740_991.0) as u64;
                s.push_str(&format!("{a:016x}"));
            }
            while s.len() < 64 { s.push('a'); }
            s.truncate(64);
            let mut d = (*doc).clone();
            set_path_vec(&mut d, &["OtherParams", "BackendPool", "Sticky", "Secret"], json!(s));
            doc.set(d);
        })
    };
    let enabled = pool.get("Enabled").and_then(|v| v.as_bool()).unwrap_or(true);
    let status_html = match (*status).clone() {
        Some(v) => {
            let arr = v
                .get("nodes")
                .or_else(|| v.get("Nodes"))
                .or_else(|| v.get("targets"))
                .and_then(|x| x.as_array())
                .cloned()
                .unwrap_or_default();
            let healthy = v.get("healthy").and_then(|x| x.as_u64()).unwrap_or(0);
            let total = v.get("total").and_then(|x| x.as_u64()).unwrap_or(arr.len() as u64);
            html! {
                <div class="pool-status">
                    <div class="editor-title">{ format!("实时状态 · {healthy}/{total} 健康 · 策略 {}", v.get("Policy").and_then(|x| x.as_str()).unwrap_or("-") ) }</div>
                    if arr.is_empty() {
                        <div class="empty small">{"暂无运行时节点信息。"}</div>
                    } else {
                        <div class="table-wrap">
                            <table class="table compact">
                                <thead><tr><th>{"节点"}</th><th>{"地址"}</th><th>{"状态"}</th><th>{"活跃"}</th><th>{"选择"}</th><th>{"连续失败"}</th></tr></thead>
                                <tbody>
                                    { for arr.iter().map(|n| {
                                        let id = n.get("ID").and_then(|x| x.as_str()).unwrap_or("-").to_string();
                                        let addr = n.get("Address").or_else(|| n.get("URL")).and_then(|x| x.as_str()).unwrap_or("-").to_string();
                                        let healthy_n = n.get("Healthy").and_then(|x| x.as_bool()).unwrap_or(true);
                                        let state = n.get("State").and_then(|x| x.as_str()).unwrap_or(if healthy_n { "healthy" } else { "unhealthy" }).to_string();
                                        let active = n.get("ActiveRequests").and_then(|x| x.as_u64()).unwrap_or(0);
                                        let sels = n.get("Selections").and_then(|x| x.as_u64()).unwrap_or(0);
                                        let fails = n.get("ConsecutiveFailures").and_then(|x| x.as_u64()).unwrap_or(0);
                                        html! {
                                            <tr>
                                                <td class="mono">{ id }</td>
                                                <td class="mono small-text">{ addr }</td>
                                                <td>{ if healthy_n { badge(state, "green") } else { badge(state, "red") } }</td>
                                                <td>{ active }</td>
                                                <td>{ sels }</td>
                                                <td>{ fails }</td>
                                            </tr>
                                        }
                                    }) }
                                </tbody>
                            </table>
                        </div>
                    }
                </div>
            }
        }
        None => Html::default(),
    };

    html! {
        <div class="structured-editor">
            <div class="editor-head">
                <div>
                    <div class="editor-title">{"后端服务器池（BackendPool）"}</div>
                    <div class="editor-desc">{"节点、策略、会话保持、被动 / 主动健康检查与重试。"}</div>
                </div>
                <div class="actions">
                    <button class="mini-btn" onclick={fetch_status}>{"↻ 实时状态"}</button>
                    <button class="mini-btn danger" onclick={remove_pool}>{"移除后端池"}</button>
                </div>
            </div>
            { if let Some(e) = (*error).clone() { html!{ <div class="banner-inline banner-error">{ e }</div> } } else { Html::default() } }
            { status_html }
            <div class="form-grid">
                { check_field(doc.clone(), &["OtherParams", "BackendPool", "Enabled"], "启用后端池", true, false) }
                { select_field(doc.clone(), &["OtherParams", "BackendPool", "Policy"], "负载均衡策略", &[
                    ("weighted_round_robin", "加权轮询 (weighted_round_robin)"),
                    ("ip_hash", "IP 哈希 (ip_hash)"),
                    ("client_ip_hash", "客户端 IP 哈希 (client_ip_hash)"),
                    ("least_requests", "最少请求 (least_requests)"),
                    ("failover", "故障转移 (failover)")
                ], "weighted_round_robin", false) }
                { num_field(doc.clone(), &["OtherParams", "BackendPool", "MaxActiveRequests"], "池最大并发请求（0 不限）", 0, 0, 65536, false) }
            </div>
            <div class="editor-subhead">
                <span>{"节点列表"}</span>
                <button class="mini-btn primary" onclick={add_node}>{"＋ 添加节点"}</button>
            </div>
            if nodes.is_empty() {
                <div class="empty small">{"至少添加一个节点；每个节点地址可带 http:// 或 https://。"}</div>
            } else {
                <div class="pool-nodes">
                    { for nodes.iter().enumerate().map(|(i, node)| {
                        let id = node.get("ID").and_then(|x| x.as_str()).unwrap_or("").to_string();
                        let addr = node.get("Address").and_then(|x| x.as_str()).unwrap_or("").to_string();
                        let en = node.get("Enabled").and_then(|x| x.as_bool()).unwrap_or(true);
                        let weight = node.get("Weight").and_then(|x| x.as_u64()).unwrap_or(1).to_string();
                        let max_active = node.get("MaxActiveRequests").and_then(|x| x.as_u64()).unwrap_or(0).to_string();
                        let del = {
                            let doc = doc.clone();
                            Callback::from(move |_| {
                                let mut d = (*doc).clone();
                                if let Some(a) = d.pointer_mut("/OtherParams/BackendPool/Nodes").and_then(|v| v.as_array_mut()) {
                                    if i < a.len() { a.remove(i); }
                                }
                                doc.set(d);
                            })
                        };
                        html! {
                            <div class="pool-node-card">
                                <div class="pool-node-top">
                                    <label class="check-line"><input type="checkbox" checked={en} onchange={pool_node_check(&doc, i)} /><span>{"启用"}</span></label>
                                    <span class="mono muted small-text">{ format!("节点 #{}", i + 1) }</span>
                                    <button class="mini-btn danger right" onclick={del}>{"删除"}</button>
                                </div>
                                <div class="form-grid four">
                                    <label class="field"><span>{"节点 ID"}</span>
                                        <input class="input mono" value={id} oninput={pool_node_input(&doc, i, "ID")} />
                                    </label>
                                    <label class="field span2"><span>{"地址（http/https 或 host:port）"}</span>
                                        <input class="input mono" value={addr} placeholder="http://127.0.0.1:8080" oninput={pool_node_input(&doc, i, "Address")} />
                                    </label>
                                    <label class="field"><span>{"权重 1-1000"}</span>
                                        <input class="input" type="number" min="1" max="1000" value={weight} oninput={pool_node_input(&doc, i, "Weight")} />
                                    </label>
                                    <label class="field"><span>{"节点并发上限（0 不限）"}</span>
                                        <input class="input" type="number" min="0" max="65536" value={max_active} oninput={pool_node_input(&doc, i, "MaxActiveRequests")} />
                                    </label>
                                </div>
                            </div>
                        }
                    }) }
                </div>
            }
            <div class="section-title">{"会话保持 Sticky"}</div>
            <div class="form-grid">
                { check_field(doc.clone(), &["OtherParams", "BackendPool", "Sticky", "Enabled"], "启用签名 Cookie 会话保持", false, false) }
                { num_field(doc.clone(), &["OtherParams", "BackendPool", "Sticky", "MaxAgeSeconds"], "Cookie 有效期（秒，0 会话）", 3600, 0, 31536000, false) }
                <label class="field full"><span>{"签名密钥（64 位十六进制）"}</span>
                    <div class="inline-row">
                        <input class="input mono" value={get_str(&doc, &["OtherParams", "BackendPool", "Sticky", "Secret"])} placeholder="留空自动生成" oninput={{
                            let doc = doc.clone();
                            Callback::from(move |e: InputEvent| {
                                let s = input_value_event(&e);
                                let mut d = (*doc).clone();
                                set_path_vec(&mut d, &["OtherParams", "BackendPool", "Sticky", "Secret"], json!(s));
                                doc.set(d);
                            })
                        }} />
                        <button class="ghost-btn" type="button" onclick={gen_secret}>{"随机生成"}</button>
                    </div>
                </label>
            </div>
            <div class="section-title">{"重试 Retry"}</div>
            <div class="form-grid">
                { check_field(doc.clone(), &["OtherParams", "BackendPool", "Retry", "Enabled"], "启用失败重试", false, false) }
                { num_field(doc.clone(), &["OtherParams", "BackendPool", "Retry", "Attempts"], "最大尝试次数（2-8）", 2, 2, 8, false) }
                { num_field(doc.clone(), &["OtherParams", "BackendPool", "Retry", "TimeoutMS"], "单次尝试超时（毫秒 100-60000）", 5000, 100, 60000, false) }
            </div>
            <div class="section-title">{"被动健康检查 PassiveHealth"}</div>
            <div class="form-grid">
                { check_field(doc.clone(), &["OtherParams", "BackendPool", "PassiveHealth", "Enabled"], "启用被动健康检查", false, false) }
                { check_field(doc.clone(), &["OtherParams", "BackendPool", "PassiveHealth", "CountHTTP5xx"], "将 HTTP 5xx 计为失败", false, false) }
                { num_field(doc.clone(), &["OtherParams", "BackendPool", "PassiveHealth", "Failures"], "失败阈值（1-100）", 3, 1, 100, false) }
                { num_field(doc.clone(), &["OtherParams", "BackendPool", "PassiveHealth", "WindowMS"], "统计窗口（毫秒 100-3600000）", 10000, 100, 3600000, false) }
                { num_field(doc.clone(), &["OtherParams", "BackendPool", "PassiveHealth", "CooldownMS"], "隔离冷却（毫秒 100-3600000）", 30000, 100, 3600000, false) }
            </div>
            <div class="section-title">{"主动健康检查 HealthCheck"}</div>
            <div class="form-grid">
                { check_field(doc.clone(), &["OtherParams", "BackendPool", "HealthCheck", "Enabled"], "启用主动探测", false, false) }
                { select_field(doc.clone(), &["OtherParams", "BackendPool", "HealthCheck", "Protocol"], "探测协议", &[("http", "HTTP"), ("tcp", "TCP")], "http", false) }
                { text_field(doc.clone(), &["OtherParams", "BackendPool", "HealthCheck", "Path"], "HTTP 路径", "/", false) }
                { num_field(doc.clone(), &["OtherParams", "BackendPool", "HealthCheck", "ExpectedStatus"], "期望状态码（0 表示 2xx/3xx）", 0, 0, 599, false) }
                { num_field(doc.clone(), &["OtherParams", "BackendPool", "HealthCheck", "IntervalMS"], "探测间隔（毫秒）", 10000, 100, 3600000, false) }
                { num_field(doc.clone(), &["OtherParams", "BackendPool", "HealthCheck", "TimeoutMS"], "探测超时（毫秒）", 2000, 10, 60000, false) }
                { num_field(doc.clone(), &["OtherParams", "BackendPool", "HealthCheck", "Concurrency"], "并发探测数（1-8）", 1, 1, 8, false) }
                { num_field(doc.clone(), &["OtherParams", "BackendPool", "HealthCheck", "Failures"], "连续失败阈值（1-100）", 3, 1, 100, false) }
                { num_field(doc.clone(), &["OtherParams", "BackendPool", "HealthCheck", "Successes"], "连续恢复阈值（1-100）", 2, 1, 100, false) }
            </div>
            <div class="editor-foot muted small-text">{ if enabled { "后端池解析失败或字段越界时保存会被 API 拒绝并返回错误列表。" } else { "后端池当前已停用，配置仍会被校验但不会参与流量转发。" } }</div>
        </div>
    }
}

// -------------------- file server mount list editor --------------------

pub fn render_mounts_editor(doc: UseStateHandle<Value>) -> Html {
    let arr = doc
        .get("FileServerMountList")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let add = {
        let doc = doc.clone();
        Callback::from(move |_| {
            let mut d = (*doc).clone();
            if !d.is_object() {
                d = json!({});
            }
            let o = d.as_object_mut().unwrap();
            let arr = o.entry("FileServerMountList").or_insert_with(|| json!([]));
            if let Some(a) = arr.as_array_mut() {
                a.push(json!({
                    "Type": "local",
                    "Param": "",
                    "DisplayName": format!("目录{}", a.len() + 1),
                    "Writable": true,
                    "IsLocalDir": true
                }));
            }
            doc.set(d);
        })
    };
    html! {
        <div class="structured-editor">
            <div class="editor-head">
                <div>
                    <div class="editor-title">{"文件目录挂载（FileServerMountList）"}</div>
                    <div class="editor-desc">{"可挂载多个本地目录；支持写入文件管理、显示目录、索引文件与路径过滤。"}</div>
                </div>
                <button class="mini-btn primary" onclick={add}>{"＋ 添加目录"}</button>
            </div>
            if arr.is_empty() {
                <div class="empty small">{"尚未挂载目录，文件服务无法提供文件。"}</div>
            } else {
                <div class="pool-nodes">
                    { for arr.iter().enumerate().map(|(i, m)| {
                        let param = m.get("Param").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let disp = m.get("DisplayName").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let writable = m.get("Writable").and_then(|v| v.as_bool()).unwrap_or(true);
                        let on_param = {
                            let doc = doc.clone();
                            Callback::from(move |e: InputEvent| {
                                let s = input_value_event(&e);
                                let mut d = (*doc).clone();
                                if let Some(o) = d.pointer_mut("/FileServerMountList").and_then(|v| v.as_array_mut()).and_then(|a| a.get_mut(i)).and_then(|v| v.as_object_mut()) {
                                    o.insert("Param".into(), json!(s));
                                }
                                doc.set(d);
                            })
                        };
                        let on_disp = {
                            let doc = doc.clone();
                            Callback::from(move |e: InputEvent| {
                                let s = input_value_event(&e);
                                let mut d = (*doc).clone();
                                if let Some(o) = d.pointer_mut("/FileServerMountList").and_then(|v| v.as_array_mut()).and_then(|a| a.get_mut(i)).and_then(|v| v.as_object_mut()) {
                                    o.insert("DisplayName".into(), json!(s));
                                }
                                doc.set(d);
                            })
                        };
                        let on_write = {
                            let doc = doc.clone();
                            Callback::from(move |e: Event| {
                                let c = checked_event(&e);
                                let mut d = (*doc).clone();
                                if let Some(o) = d.pointer_mut("/FileServerMountList").and_then(|v| v.as_array_mut()).and_then(|a| a.get_mut(i)).and_then(|v| v.as_object_mut()) {
                                    o.insert("Writable".into(), json!(c));
                                    o.insert("IsLocalDir".into(), json!(true));
                                    o.entry("Type".to_string()).or_insert_with(|| json!("local"));
                                }
                                doc.set(d);
                            })
                        };
                        let del = {
                            let doc = doc.clone();
                            Callback::from(move |_| {
                                let mut d = (*doc).clone();
                                if let Some(a) = d.get_mut("FileServerMountList").and_then(|v| v.as_array_mut()) {
                                    if i < a.len() { a.remove(i); }
                                }
                                doc.set(d);
                            })
                        };
                        html! {
                            <div class="pool-node-card">
                                <div class="pool-node-top">
                                    <span class="mono muted small-text">{ format!("挂载 #{} · 本地目录", i + 1) }</span>
                                    <button class="mini-btn danger right" onclick={del}>{"删除"}</button>
                                </div>
                                <div class="form-grid">
                                    <label class="field"><span>{"本地路径"}</span>
                                        <input class="input mono" value={param} placeholder="/var/www" oninput={on_param} />
                                    </label>
                                    <label class="field"><span>{"显示名称"}</span>
                                        <input class="input" value={disp} placeholder="root" oninput={on_disp} />
                                    </label>
                                    <label class="check-line"><input type="checkbox" checked={writable} onchange={on_write} /><span>{"允许文件管理写入 / 上传"}</span></label>
                                </div>
                            </div>
                        }
                    }) }
                </div>
            }
        </div>
    }
}
