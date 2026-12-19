use super::{page_params, parse_body, q};
use crate::state::AppState;
use crate::util::{fail, now_unix, random_key};
use axum::body::Body;
use axum::extract::{Multipart, Path, State};
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use serde_json::{json, Map, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;

fn ok_json(v: Value) -> Response {
    Json(v).into_response()
}

fn merge_object_defaults(defaults: Value, existing: Option<Value>) -> Value {
    let mut base = defaults;
    if let (Some(b), Some(e)) = (base.as_object_mut(), existing) {
        if let Some(eo) = e.as_object() {
            for (k, v) in eo {
                if let (Some(bv), Some(ev)) = (b.get_mut(k), v.as_object()) {
                    if let Some(bvo) = bv.as_object_mut() {
                        for (k2, v2) in ev {
                            bvo.insert(k2.clone(), v2.clone());
                        }
                        continue;
                    }
                }
                b.insert(k.clone(), v.clone());
            }
        }
    }
    base
}

fn default_other_params() -> Value {
    json!({
        "HTTPTimeouts": {"responseHeaderSeconds": 30, "requestStartSeconds": 30, "idleConnTimeoutSeconds": 90, "tcpKeepAlive": true},
        "HTTPTransportTimeouts": {"connectSeconds": 15, "responseHeaderSeconds": 30, "idleConnTimeoutSeconds": 90, "tcpKeepAlive": true, "maxIdleConns": 100, "maxIdleConnsPerHost": 10, "maxConnsPerHost": 0},
        "CustomOutputStatusCode": 200,
        "CustomOutputContentType": "text/plain; charset=utf-8",
        "ProxyProtocolV2": true,
        "RedirectType": "307",
        "WebAuth": false,
        "WebAuthAllowNonBrowserReuse": false,
        "WebAuthAllowNonBrowserUserAgents": ["*"],
        "WebAuthPathPrefix": "/__6c75636b79_webauth__",
        "WebAuthSessionScopeMode": "subrule",
        "WebAuthUseDedicatedPath": true,
        "BackendRequestHeaders": [],
        "BackendHTTP2": false,
        "BackendSNIMode": "default",
        "BackendSNIName": "",
        "OauthType": "github",
        "SpeedTestFrontSource": "",
        "AllowAllThirdUsers": false,
        "AllowThirdUserList": [],
        "AllowThirdUserSkipTwoFA": false,
        "HttpClientProxyType": "http",
        "HttpClientProxyAddr": "",
        "HttpClientProxyUser": "",
        "HttpClientProxyPassword": "",
        "FrontendPortVariableRules": ""
    })
}

fn subrule_with_defaults(mut sub: Value, fallback_key: &str, is_default: bool) -> Value {
    let Some(o) = sub.as_object_mut() else { return sub };
    o.entry("Key").or_insert_with(|| json!(fallback_key));
    o.entry("GroupKey").or_insert_with(|| json!(""));
    o.entry("WebServiceType").or_insert_with(|| json!("reverseproxy"));
    o.entry("Enable").or_insert_with(|| json!(true));
    if is_default {
        o.entry("Locations").or_insert_with(|| json!(["/"]));
        o.entry("Domains").or_insert_with(|| json!(["*"]));
    } else {
        o.entry("Locations").or_insert_with(|| json!([]));
        o.entry("Domains").or_insert_with(|| json!([""]));
    }
    o.entry("EnableBasicAuth").or_insert_with(|| json!(false));
    o.entry("BasicAuthUserList").or_insert_with(|| json!(""));
    o.entry("AuthSource").or_insert_with(|| json!("local"));
    o.entry("SecurityGroupKeys").or_insert_with(|| json!([]));
    o.entry("SafeIPMode").or_insert_with(|| json!(if is_default { "disable" } else { "blacklist" }));
    o.entry("SafeUserAgentMode").or_insert_with(|| json!(if is_default { "disable" } else { "blacklist" }));
    o.entry("UserAgentfilter").or_insert_with(|| json!([""]));
    o.entry("UserAgentRegex").or_insert_with(|| json!([]));
    o.entry("SafeUserAgentMode").or_insert_with(|| json!("blacklist"));
    o.entry("Remark").or_insert_with(|| json!(""));
    o.entry("CustomOutputText").or_insert_with(|| json!(""));
    o.entry("DisplayInFrontendList").or_insert_with(|| json!(true));
    o.entry("LocationInsecureSkipVerify").or_insert_with(|| json!(true));
    o.entry("EnableAccessLog").or_insert_with(|| json!(true));
    o.entry("DisableStatistics").or_insert_with(|| json!(false));
    o.entry("LogLevel").or_insert_with(|| json!(4));
    o.entry("AccessLogMaxNum").or_insert_with(|| json!(256));
    o.entry("WafLogMaxNum").or_insert_with(|| json!(128));
    o.entry("WebListShowLastLogMaxCount").or_insert_with(|| json!(10));
    o.entry("RequestInfoLogFormat").or_insert_with(|| json!("[#{clientIP}][#{remoteIP}]#{tab}[#{method}][#{host}#{url}]"));
    o.entry("ClientIPMode").or_insert_with(|| json!("global"));
    o.entry("ForwardedByClientIP").or_insert_with(|| json!(false));
    o.entry("TrustedCIDRsStrList").or_insert_with(|| json!([]));
    o.entry("RemoteIPHeaders").or_insert_with(|| json!(["X-Forwarded-For", "X-Real-IP"]));
    o.entry("EasyLucky").or_insert_with(|| json!(true));
    o.entry("FileServerShowDir").or_insert_with(|| json!(true));
    o.entry("FileServerIndexNames").or_insert_with(|| json!("index.html\nindex.htm"));
    o.entry("FileServerHideFiles").or_insert_with(|| json!(""));
    o.entry("FileServerForbiddenPaths").or_insert_with(|| json!(""));
    o.entry("FileServerMountList").or_insert_with(|| json!([]));
    o.entry("NginxConf").or_insert_with(|| json!(""));
    o.entry("CustomRobotTxt").or_insert_with(|| json!(false));
    o.entry("RobotTxt").or_insert_with(|| json!("User-agent:  *\nDisallow:  /"));
    o.entry("DisableHTTP3").or_insert_with(|| json!(false));
    o.entry("DynamicTargetPortProxy").or_insert_with(|| json!({"BackendIP":"", "AllowedPorts":""}));
    o.entry("AutoProxyLocation").or_insert_with(|| json!(false));
    o.entry("AutoProxyLocationWithoutSameHost").or_insert_with(|| json!(false));
    o.entry("CacheBodyOnlyPath").or_insert_with(|| json!(false));
    o.entry("GRPCSecureConnection").or_insert_with(|| json!(false));
    o.entry("CertificateSyncToken").or_insert_with(|| json!(""));
    o.entry("DisableLongConnection").or_insert_with(|| json!(false));
    o.entry("DisableKeepAlives").or_insert_with(|| json!(false));
    o.entry("DisableCompression").or_insert_with(|| json!(false));
    o.entry("HttpClientNetwork").or_insert_with(|| json!("tcp"));
    o.entry("HttpClientTimeout").or_insert_with(|| json!(30));
    o.entry("SNIIdleTimeout").or_insert_with(|| json!(0));
    o.entry("MaxConnsPerHost").or_insert_with(|| json!(128));
    o.entry("ProxyType").or_insert_with(|| json!(""));
    o.entry("ProxyAddr").or_insert_with(|| json!(""));
    o.entry("ProxyUser").or_insert_with(|| json!(""));
    o.entry("ProxyPassword").or_insert_with(|| json!(""));
    o.entry("AddRemoteIPToHeader").or_insert_with(|| json!(false));
    o.entry("AddRemoteIPHeaderKey").or_insert_with(|| json!(""));
    o.entry("AddProtoToHeader").or_insert_with(|| json!(false));
    o.entry("ProtoHeaderKey").or_insert_with(|| json!(""));
    o.entry("EnableCrossDomain").or_insert_with(|| json!(false));
    o.entry("CustomCrossDomain").or_insert_with(|| json!(""));
    o.entry("CustomCrossMethods").or_insert_with(|| json!(""));
    o.entry("UseTargetHost").or_insert_with(|| json!(false));
    o.entry("BasicAuthUser").or_insert_with(|| json!(""));
    o.entry("BasicAuthPasswd").or_insert_with(|| json!(""));
    o.entry("BasicAuthRegConf").or_insert_with(|| json!(""));
    o.entry("BasicAuthMaxLoginErrorCount").or_insert_with(|| json!(0));
    o.entry("LocalAuthLoginUserList").or_insert_with(|| json!([]));
    o.entry("SecurityGroupAccessMode").or_insert_with(|| json!(""));
    o.entry("SecurityGroupGrantBasicAuth").or_insert_with(|| json!(false));
    o.entry("CacheBodyOnlyPath").or_insert_with(|| json!(""));
    o.entry("UseRuleGlobalAuthSettings").or_insert_with(|| json!(false));
    let existing_other = o.remove("OtherParams");
    o.insert("OtherParams".into(), merge_object_defaults(default_other_params(), existing_other));
    sub
}

pub(crate) fn rule_with_defaults(mut rule: Value, key: &str) -> Value {
    if let Some(o) = rule.as_object_mut() {
        o.entry("RuleKey").or_insert_with(|| json!(key));
        o.entry("RuleName").or_insert_with(|| json!(""));
        o.entry("IPFilterRule").or_insert_with(|| json!("disable"));
        o.entry("Network").or_insert_with(|| json!("tcp4"));
        o.entry("ListenIP").or_insert_with(|| json!(""));
        o.entry("ListenPort").or_insert_with(|| json!(80));
        o.entry("EnableTLS").or_insert_with(|| json!(false));
        o.entry("Enable").or_insert_with(|| json!(true));
        o.entry("Http3").or_insert_with(|| json!(false));
        o.entry("TLSMinVersion").or_insert_with(|| json!(2));
        o.entry("MaxHeaderKBytes").or_insert_with(|| json!(32));
        o.entry("MaxContinuous404Count").or_insert_with(|| json!(0));
        o.entry("MaxCorazaInterceptionCount").or_insert_with(|| json!(0));
        o.entry("DisableStatistics").or_insert_with(|| json!(false));
        o.entry("LogLevel").or_insert_with(|| json!("info"));
        o.entry("DiaglogShowMode").or_insert_with(|| json!("diy"));
        o.entry("Message").or_insert_with(|| json!(""));
        o.entry("AutoOptionsFirewall").or_insert_with(|| json!(true));
        o.entry("CorazaWAFInstance").or_insert_with(|| json!(""));
        o.entry("CorazaWAF").or_insert_with(|| json!(false));
        o.entry("SendRateLimitEnabled").or_insert_with(|| json!(false));
        o.entry("SendRateLimit").or_insert_with(|| json!(0));
        o.entry("ReceRateLimitEnabled").or_insert_with(|| json!(false));
        o.entry("ReceRateLimit").or_insert_with(|| json!(0));
        o.entry("SingleConnSendRateLimitEnabled").or_insert_with(|| json!(false));
        o.entry("SingleConnSendRateLimit").or_insert_with(|| json!(0));
        o.entry("SingleConnReceRateLimitEnabled").or_insert_with(|| json!(false));
        o.entry("SingleConnReceRateLimit").or_insert_with(|| json!(0));
        o.entry("SingleIPSendRateLimitEnabled").or_insert_with(|| json!(false));
        o.entry("SingleIPSendRateLimit").or_insert_with(|| json!(0));
        o.entry("SingleIPReceRateLimitEnabled").or_insert_with(|| json!(false));
        o.entry("SingleIPReceRateLimit").or_insert_with(|| json!(0));
        o.entry("SingleIPConnectionsLimitEnabled").or_insert_with(|| json!(false));
        o.entry("SingleIPConnectionsLimit").or_insert_with(|| json!(0));
        o.entry("GlobalBasicAuthUserList").or_insert_with(|| json!([]));
        o.entry("GlobalAllowAllThirdAuthUsers").or_insert_with(|| json!(false));
        o.entry("GlobalAllowThirdUserSkipTwoFA").or_insert_with(|| json!(false));
        o.entry("GlobalThirdAuthLoginUserList").or_insert_with(|| json!([]));
        o.entry("GlobalLocalAuthLoginUserList").or_insert_with(|| json!([]));
        o.entry("FrontRuleListDisplay").or_insert_with(|| json!("showAll"));
        o.entry("ECH").or_insert_with(|| json!(false));
        o.entry("ECHDomain").or_insert_with(|| json!(""));
        o.entry("ECDHPrivateKey").or_insert_with(|| json!(""));
        o.entry("ECHConfigList").or_insert_with(|| json!(""));
        o.entry("OtherParams").or_insert_with(|| json!({"FrontendPortVariableRules": ""}));
        let existing_other = o.get("OtherParams").cloned();
        let base_other = json!({"FrontendPortVariableRules": "", "LogMaxNum": 1000, "AccessLogMaxNum": 1000});
        o.insert("OtherParams".into(), merge_object_defaults(base_other, existing_other));
        let default_proxy = o
            .get("DefaultProxy")
            .cloned()
            .unwrap_or_else(|| json!({"Key": key, "WebServiceType": "reverseproxy"}));
        o.insert("DefaultProxy".into(), subrule_with_defaults(default_proxy, key, true));
        let proxies = o.get("ProxyList").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let normalized: Vec<Value> = proxies
            .into_iter()
            .enumerate()
            .map(|(i, sub)| {
                let sk = sub
                    .get("Key")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("{key}_sub_{i}"));
                subrule_with_defaults(sub, &sk, false)
            })
            .collect();
        o.insert("ProxyList".into(), json!(normalized));
    }
    rule
}

fn validate_rule_shape(rule: &Value) -> Result<(), Vec<String>> {
    let mut errors: Vec<String> = Vec::new();
    let rule_key = rule.get("RuleKey").and_then(|v| v.as_str()).unwrap_or("");
    let mut check_sub = |sub: &Value, label: &str| {
        let sk = sub.get("Key").and_then(|v| v.as_str()).unwrap_or("");
        let nginx_conf = sub.get("NginxConf").and_then(|v| v.as_str()).unwrap_or("");
        if !nginx_conf.trim().is_empty() {
            if let Err(errs) = crate::proxy::nginx::CompiledNginx::compile(nginx_conf) {
                for e in errs {
                    errors.push(format!("{label} NginxConf: {e}"));
                }
            }
        }
        let bp_opt = sub.get("OtherParams").and_then(|o| o.get("BackendPool")).or_else(|| sub.get("BackendPool"));
        if let Some(bp) = bp_opt {
            if !bp.is_null() {
                if let Some(o) = bp.as_object() {
                    let has_any = !o.is_empty();
                    if has_any && !crate::proxy::pool::validate_backend_pool(bp) {
                        errors.push(format!("{label} BackendPool: invalid backend pool configuration"));
                    }
                } else {
                    errors.push(format!("{label} BackendPool: must be an object"));
                }
            }
        }
        if let Some(ops) = sub.pointer("/OtherParams/BackendRequestHeaders") {
            if let Some(arr) = ops.as_array() {
                for op in arr {
                    if !op.is_object() {
                        errors.push(format!("{label} OtherParams.BackendRequestHeaders: entries must be objects"));
                        break;
                    }
                }
            }
        }
    };
    if let Some(dp) = rule.get("DefaultProxy") {
        check_sub(dp, "DefaultProxy");
    }
    if let Some(list) = rule.get("ProxyList").and_then(|v| v.as_array()) {
        for (i, sub) in list.iter().enumerate() {
            check_sub(sub, &format!("ProxyList[{i}]"));
        }
    }
    if errors.is_empty() { Ok(()) } else { Err(errors) }
}

fn extract_rule(body: &Value) -> Value {
    if let Some(r) = body.get("rule").or_else(|| body.get("Rule")) {
        return r.clone();
    }
    if let Some(r) = body.get("Rule").cloned() {
        return r;
    }
    let mut b = body.clone();
    if let Some(o) = b.as_object_mut() {
        o.remove("ExpectedVersion");
        o.remove("expectedVersion");
        o.remove("BackendPoolEdits");
    }
    b
}

pub async fn list_rules(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let rules = cfg.rules();
    let rule_list: Vec<Value> = rules
        .into_iter()
        .map(|r| {
            let key = r.get("RuleKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut rr = rule_with_defaults(r, &key);
            if let Some(o) = rr.as_object_mut() {
                o.entry("Statistics").or_insert_with(|| state.metrics.rule_snapshot(&key));
            }
            rr
        })
        .collect();
    Json(json!({"ret": 0, "ruleList": rule_list, "statistics": state.metrics.statistics()})).into_response()
}

pub async fn rules_lite(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let cfg = state.config.snapshot();
    let rules = cfg.rules();
    let list: Vec<Value> = rules
        .iter()
        .map(|r| {
            let key = r.get("RuleKey").and_then(|v| v.as_str()).unwrap_or("");
            let name = r.get("RuleName").and_then(|v| v.as_str()).unwrap_or("");
            let subs = r
                .get("ProxyList")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .map(|s| json!({
                            "Key": s.get("Key").and_then(|v| v.as_str()).unwrap_or(""),
                            "Name": s.get("Remark").and_then(|v| v.as_str()).unwrap_or("")
                        }))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            json!({"Key": key, "Name": name, "SubRuleList": subs, "Enable": r.get("Enable").cloned().unwrap_or(json!(true))})
        })
        .collect();
    let _ = uri;
    Json(json!({"ret": 0, "list": list})).into_response()
}

fn apply_backend_pool_edits(rule: &mut Value, body: &Value) {
    let mut edits: Vec<Value> = body.get("BackendPoolEdits").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if let Some(single) = body.get("BackendPoolEdit").filter(|v| v.is_object()) {
        edits.push(single.clone());
    }
    for edit in edits {
        let Some(cfg) = edit.get("Config").or_else(|| edit.get("BackendPool")).cloned() else { continue };
        let idx = edit.get("Index").and_then(|v| v.as_i64());
        let key = edit.get("Key").and_then(|v| v.as_str());
        let target: Option<&mut Value> = if idx == Some(-1) {
            rule.get_mut("DefaultProxy")
        } else if let Some(k) = key {
            rule.get_mut("ProxyList").and_then(|v| v.as_array_mut()).and_then(|a| a.iter_mut().find(|s| s.get("Key").and_then(|x| x.as_str()) == Some(k)))
        } else if let Some(i) = idx.and_then(|x| usize::try_from(x).ok()) {
            rule.get_mut("ProxyList").and_then(|v| v.as_array_mut()).and_then(|a| a.get_mut(i))
        } else {
            None
        };
        if let Some(sub) = target {
            if !sub.is_object() { continue; }
            if let Some(so) = sub.as_object_mut() {
                let params = so.entry("OtherParams").or_insert_with(|| json!({}));
                if !params.is_object() { *params = json!({}); }
                if let Some(po) = params.as_object_mut() {
                    po.insert("BackendPool".into(), cfg);
                }
            }
        }
    }
}

pub async fn create_rule(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let rule_in = extract_rule(&b);
    let key = rule_in
        .get("RuleKey")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| random_key(16));
    let mut rule = rule_with_defaults(rule_in, &key);
    if let Some(o) = rule.as_object_mut() {
        o.insert("RuleKey".into(), json!(key));
    }
    apply_backend_pool_edits(&mut rule, &b);
    if let Err(errors) = validate_rule_shape(&rule) {
        return Json(json!({"ret": 1, "msg": errors.join("; "), "errors": errors})).into_response();
    }
    let key_c = key.clone();
    let rule_c = rule.clone();
    let res = state
        .config
        .update(move |root| {
            let obj = root.as_object_mut().ok_or_else(|| anyhow::anyhow!("bad root"))?;
            let ws = obj.entry("webservice").or_insert_with(|| json!({}));
            let wso = ws.as_object_mut().ok_or_else(|| anyhow::anyhow!("bad webservice"))?;
            let arr = wso.entry("rules").or_insert_with(|| json!([])).as_array_mut().ok_or_else(|| anyhow::anyhow!("bad rules"))?;
            if let Some(existing) = arr.iter_mut().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(key_c.as_str())) {
                *existing = rule_c.clone();
            } else {
                arr.push(rule_c.clone());
            }
            let ver = wso.get("version").and_then(|v| v.as_u64()).unwrap_or(1) + 1;
            wso.insert("version".into(), json!(ver));
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            state.logs.info("webservice", format!("rule {key} saved"));
            state.emit(json!({"type":"webservice_changed","revision":cfg.revision}));
            Json(json!({
                "ret": 0,
                "ruleKey": key,
                "RuleKey": key,
                "rule": rule,
                "version": cfg.value.pointer("/webservice/version").and_then(|v| v.as_u64()).unwrap_or(1)
            }))
            .into_response()
        }
        Err(e) => fail(format!("save rule failed: {e:#}")),
    }
}

pub async fn get_rule(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let cfg = state.config.snapshot();
    let Some(rule) = cfg.rules().into_iter().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(key.as_str())) else {
        return fail("规则不存在");
    };
    let _ = uri;
    let rule = rule_with_defaults(rule, &key);
    Json(json!({
        "clientAuth": null,
        "ret": 0,
        "rule": rule,
        "version": cfg.value.pointer("/webservice/version").and_then(|v| v.as_u64()).unwrap_or(1)
    }))
    .into_response()
}

pub async fn update_rule(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let rule_in = extract_rule(&b);
    let mut rule = rule_with_defaults(rule_in, &key);
    if let Some(o) = rule.as_object_mut() {
        o.insert("RuleKey".into(), json!(key));
    }
    apply_backend_pool_edits(&mut rule, &b);
    if let Err(errors) = validate_rule_shape(&rule) {
        return Json(json!({"ret": 1, "msg": errors.join("; "), "errors": errors})).into_response();
    }
    let key_c = key.clone();
    let rule_c = rule.clone();
    let res = state
        .config
        .update(move |root| {
            let arr = root
                .pointer_mut("/webservice/rules")
                .and_then(|v| v.as_array_mut())
                .ok_or_else(|| anyhow::anyhow!("rules missing"))?;
            let pos = arr.iter().position(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(key_c.as_str()));
            match pos {
                Some(i) => arr[i] = rule_c.clone(),
                None => arr.push(rule_c.clone()),
            }
            if let Some(wso) = root.get_mut("webservice").and_then(|v| v.as_object_mut()) {
                let ver = wso.get("version").and_then(|v| v.as_u64()).unwrap_or(1) + 1;
                wso.insert("version".into(), json!(ver));
            }
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            state.logs.info("webservice", format!("rule {key} updated"));
            state.emit(json!({"type":"webservice_changed","revision":cfg.revision}));
            Json(json!({
                "ret": 0,
                "ruleKey": key,
                "rule": rule,
                "version": cfg.value.pointer("/webservice/version").and_then(|v| v.as_u64()).unwrap_or(1)
            }))
            .into_response()
        }
        Err(e) => fail(format!("update rule failed: {e:#}")),
    }
}

pub async fn delete_rule(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let key_q = q(&uri, "key").unwrap_or(key.clone());
    let key_c = key_q.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/rules").and_then(|v| v.as_array_mut()) {
                arr.retain(|r| r.get("RuleKey").and_then(|v| v.as_str()) != Some(key_c.as_str()));
            }
            if let Some(wso) = root.get_mut("webservice").and_then(|v| v.as_object_mut()) {
                let ver = wso.get("version").and_then(|v| v.as_u64()).unwrap_or(1) + 1;
                wso.insert("version".into(), json!(ver));
            }
            Ok(())
        })
        .await;
    state.metrics.remove_rule(&key_q);
    match res {
        Ok(cfg) => {
            state.logs.info("webservice", format!("rule {key_q} deleted"));
            state.emit(json!({"type":"webservice_changed","revision":cfg.revision}));
            Json(json!({"ret": 0})).into_response()
        }
        Err(e) => fail(format!("delete rule failed: {e:#}")),
    }
}

pub async fn get_sub_rule(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>) -> Response {
    let cfg = state.config.snapshot();
    let Some(rule) = cfg.rules().into_iter().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rule_key.as_str())) else {
        return fail("规则不存在");
    };
    let sub = rule
        .get("ProxyList")
        .and_then(|v| v.as_array())
        .and_then(|a| a.iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key.as_str())))
        .cloned();
    match sub {
        Some(s) => Json(json!({"ret": 0, "subRule": s, "rule": rule})).into_response(),
        None => fail("子规则不存在"),
    }
}

pub async fn rule_order(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let order: Vec<String> = if let Some(arr) = b.as_array() {
        arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()
    } else if let Some(arr) = b.get("RuleKeys").or_else(|| b.get("Keys")).or_else(|| b.get("keys")).and_then(|v| v.as_array()) {
        arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()
    } else if let Some(arr) = b.get("RuleKeyList").and_then(|v| v.as_array()) {
        arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()
    } else {
        Vec::new()
    };
    if order.is_empty() {
        return Json(json!({"ret": 0})).into_response();
    }
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/rules").and_then(|v| v.as_array_mut()) {
                let mut old = std::mem::take(arr);
                let mut new_order = Vec::with_capacity(old.len());
                for k in &order {
                    if let Some(pos) = old.iter().position(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(k.as_str())) {
                        new_order.push(old.remove(pos));
                    }
                }
                new_order.extend(old);
                *arr = new_order;
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

fn group_list_value(cfg: &crate::config::RootConfig) -> Value {
    let groups = cfg.groups();
    let mut counts = Map::new();
    let mut default_count = 0u64;
    for r in cfg.rules() {
        if let Some(subs) = r.get("ProxyList").and_then(|v| v.as_array()) {
            for s in subs {
                default_count += 1;
                if let Some(gk) = s.get("GroupKey").and_then(|v| v.as_str()) {
                    if !gk.is_empty() {
                        let e = counts.entry(gk.to_string()).or_insert_with(|| json!(0));
                        *e = json!(e.as_u64().unwrap_or(0) + 1);
                    }
                }
            }
        }
    }
    counts.insert("".into(), json!(default_count));
    counts.insert("default".into(), json!(default_count));
    json!({"ret": 0, "list": groups, "subRuleCounts": counts})
}

pub async fn groups_list(State(state): State<Arc<AppState>>) -> Response {
    ok_json(group_list_value(&state.config.snapshot()))
}

pub async fn groups_subrule_count(State(state): State<Arc<AppState>>) -> Response {
    let v = group_list_value(&state.config.snapshot());
    ok_json(json!({"ret": 0, "subRuleCounts": v.get("subRuleCounts").cloned().unwrap_or(json!({}))}))
}

pub async fn group_create(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let name = b.get("Name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let key = b.get("Key").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(|| random_key(16));
    if name.trim().is_empty() {
        return fail("分组名称不能为空");
    }
    let key_c = key.clone();
    let name_c = name.clone();
    let res = state
        .config
        .update(move |root| {
            let arr = root
                .pointer_mut("/webservice/groups")
                .and_then(|v| v.as_array_mut())
                .ok_or_else(|| anyhow::anyhow!("groups missing"))?;
            if !arr.iter().any(|g| g.get("Key").and_then(|v| v.as_str()) == Some(key_c.as_str())) {
                arr.push(json!({"Key": key_c, "Name": name_c}));
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0, "Key": key, "Name": name, "key": key})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn group_update(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let key = b.get("Key").or_else(|| b.get("key")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let name = b.get("Name").or_else(|| b.get("name")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    if key.is_empty() {
        return fail("missing group Key");
    }
    let key_c = key.clone();
    let name_c = name.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/groups").and_then(|v| v.as_array_mut()) {
                if let Some(g) = arr.iter_mut().find(|g| g.get("Key").and_then(|v| v.as_str()) == Some(key_c.as_str())) {
                    if let Some(o) = g.as_object_mut() {
                        o.insert("Name".into(), json!(name_c));
                    }
                } else {
                    arr.push(json!({"Key": key_c, "Name": name_c}));
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn group_delete(State(state): State<Arc<AppState>>, uri: Uri, body: Bytes) -> Response {
    let b = parse_body(&body);
    let key = b
        .get("Key")
        .or_else(|| b.get("key"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| q(&uri, "key"))
        .or_else(|| q(&uri, "Key"))
        .unwrap_or_default();
    if key.is_empty() {
        return fail("missing group Key");
    }
    let key_c = key.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/groups").and_then(|v| v.as_array_mut()) {
                arr.retain(|g| g.get("Key").and_then(|v| v.as_str()) != Some(key_c.as_str()));
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn groups_order(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let order: Vec<String> = if let Some(arr) = b.as_array() {
        arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()
    } else if let Some(arr) = b.get("Keys").or_else(|| b.get("keys")).or_else(|| b.get("GroupKeys")).and_then(|v| v.as_array()) {
        arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()
    } else {
        Vec::new()
    };
    if order.is_empty() {
        return Json(json!({"ret": 0})).into_response();
    }
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/groups").and_then(|v| v.as_array_mut()) {
                let mut old = std::mem::take(arr);
                let mut out = Vec::new();
                for k in &order {
                    if let Some(pos) = old.iter().position(|g| g.get("Key").and_then(|v| v.as_str()) == Some(k.as_str())) {
                        out.push(old.remove(pos));
                    }
                }
                out.extend(old);
                *arr = out;
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

fn default_statistics_settings() -> Value {
    json!({
        "Enable": false,
        "RecordAccessEvents": true,
        "RecordWAFEvents": true,
        "PersistStorage": false,
        "StorageMode": "memory",
        "BackendStoragePath": "",
        "MemoryMaxStorageBytes": 67108864u64,
        "MaxStorageBytes": 536870912u64,
        "BackendEarlyFlushBytes": 4194304u64,
        "RecentAccessEventLimit": 0,
        "RecentWAFEventLimit": 0,
        "RecentIPActivityEnabled": true,
        "RecentIPActivityIPLimit": 100,
        "RecentIPActivityPerIPLimit": 10,
        "DetailFlushIntervalSeconds": 6,
        "DetailRetentionDays": 7,
        "RetentionDays": 730,
        "SessionTimeoutMinutes": 30,
        "IncludeQueryString": false,
        "MaxEventPathLength": 512,
        "MaxQueryLength": 512,
        "MaxUserAgentLength": 256,
        "MaxRefererLength": 512,
        "MaskClientIPInUI": false,
        "AbnormalClient4xxThreshold": 20,
        "AbnormalClient5xxThreshold": 5,
        "BrowserVisitorCookieEnabled": false,
        "VisitorCookieMaxAgeDays": 30
    })
}

fn merged_settings(cfg: &crate::config::RootConfig) -> Value {
    let stored = cfg.ws_settings();
    let mut base = Map::new();
    base.insert("WebAuthSessionTTLMinutes".into(), json!(720));
    if stored.get("WebAuthSessionTTLMinutes").is_none() {
        base.insert("Statistics".into(), default_statistics_settings());
    }
    if let Some(o) = stored.as_object() {
        for (k, v) in o {
            base.insert(k.clone(), v.clone());
        }
    }
    if let Some(st) = base.get_mut("Statistics").and_then(|v| v.as_object_mut()) {
        if let Some(def) = default_statistics_settings().as_object() {
            for (k, v) in def {
                st.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
    }
    Value::Object(base)
}

fn memory_policy() -> Value {
    let total = 8u64 * 1024 * 1024 * 1024;
    json!({
        "known": false,
        "effectiveTotalBytes": total,
        "availableBytes": total / 2,
        "minimumBytes": 16777216u64,
        "maximumBytes": 0,
        "defaultBytes": 0,
        "reserveBytes": total / 10
    })
}

pub async fn get_settings(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    Json(json!({
        "ret": 0,
        "settings": merged_settings(&cfg),
        "statisticsMemoryPolicy": memory_policy(),
        "statisticsStorageEngines": null,
        "statisticsStorageThresholds": null
    }))
    .into_response()
}

pub async fn put_settings(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let settings = b.get("settings").cloned().unwrap_or(b);
    let res = state
        .config
        .update(move |root| {
            if let Some(ws) = root.get_mut("webservice").and_then(|v| v.as_object_mut()) {
                ws.insert("settings".into(), settings);
            }
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => Json(json!({"ret": 0, "settings": merged_settings(&cfg)})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn get_frontend_state(State(state): State<Arc<AppState>>) -> Response {
    let mut v = state.config.snapshot().ws_frontend_state();
    if let Some(o) = v.as_object_mut() {
        o.insert("ret".into(), json!(0));
    }
    Json(v).into_response()
}

pub async fn put_frontend_state(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let res = state
        .config
        .update(move |root| {
            if let Some(fs) = root.pointer_mut("/webservice/frontendState").and_then(|v| v.as_object_mut()) {
                if let Some(bo) = b.as_object() {
                    for (k, v) in bo {
                        if k != "ret" {
                            fs.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            let mut v = cfg.ws_frontend_state();
            if let Some(o) = v.as_object_mut() {
                o.insert("ret".into(), json!(0));
            }
            Json(v).into_response()
        }
        Err(e) => fail(format!("{e:#}")),
    }
}

fn builtin_auth_page() -> Value {
    json!({
        "id": "builtin",
        "name": "builtin",
        "layout": "classic",
        "title": "",
        "description": "",
        "brand": "Lucky",
        "brandTagline": "",
        "footer": "",
        "passwordHelp": {"mode": "", "url": "", "message": ""},
        "accent": "blue",
        "accentColor": "",
        "radius": 20,
        "loginButtonSize": 48,
        "loginButtonDisplay": "icon",
        "background": {"type": "default", "image": "", "tone": "blue", "overlay": 0, "blur": 0, "x": 50, "y": 50, "fit": "cover"},
        "mobileOverride": false,
        "mobileBackground": {"type": "default", "image": "", "tone": "blue", "overlay": 0, "blur": 0, "x": 50, "y": 50, "fit": "cover"},
        "form": {"passwordLogin": true, "passkey": true, "allowedProviders": ["github", "google", "qq", "weibo", "oidc"], "mode": "standard"},
        "version": 1
    })
}

pub async fn get_auth_pages(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let stored = cfg.value.pointer("/webservice/authPages").cloned().unwrap_or_else(|| json!({}));
    let config = stored.get("Config").cloned().unwrap_or_else(|| json!({"defaultID": "builtin", "templates": [], "assets": []}));
    Json(json!({
        "ret": 0,
        "settings": {
            "Config": config,
            "Builtins": [builtin_auth_page()]
        }
    }))
    .into_response()
}

pub async fn put_auth_pages(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let settings = b.get("settings").cloned().unwrap_or(b);
    let res = state
        .config
        .update(move |root| {
            if let Some(ap) = root.pointer_mut("/webservice/authPages") {
                if let Some(o) = ap.as_object_mut() {
                    if let Some(c) = settings.get("Config") {
                        o.insert("Config".into(), c.clone());
                    } else {
                        o.insert("Config".into(), settings.clone());
                    }
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn auth_pages_preview(_body: Bytes) -> Response {
    Json(json!({"ret": 0, "html": "<!DOCTYPE html><html><body><h1>Lucky</h1></body></html>", "css": ""})).into_response()
}

fn default_error_response() -> Value {
    json!({
        "ContentType": "text/html; charset=utf-8",
        "Body": "<!DOCTYPE html>\n<html lang=\"zh\">\n<head>\n<meta charset=\"utf-8\">\n<title>Lucky Warning</title>\n</head>\n<body>\n<center><h1>{{status_code}} {{status_text}}</h1></center>\n<hr>\n<center><a href=\"https://lucky666.cn\" target=\"_blank\" style=\"color: black\">Lucky</a>/web</center>\n</body>\n</html>"
    })
}

pub async fn get_error_responses(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let stored = cfg.value.pointer("/webservice/errorResponses/Config").cloned().unwrap_or_else(|| json!({"DefaultGroupID": "builtin", "Groups": []}));
    let fallback = cfg
        .value
        .pointer("/webservice/errorResponses/Builtin/Fallback")
        .cloned()
        .unwrap_or_else(default_error_response);
    let waf = cfg
        .value
        .pointer("/webservice/errorResponses/Builtin/WAF")
        .cloned()
        .unwrap_or_else(|| json!({"ContentType": "text/html; charset=utf-8", "Body": "<!DOCTYPE html><html><body><h1>{{status_code}} Blocked by WAF</h1></body></html>"}));
    Json(json!({
        "ret": 0,
        "settings": {
            "Config": stored,
            "Builtin": {
                "ID": "builtin",
                "Name": "builtin",
                "Description": "",
                "Fallback": fallback,
                "WAF": waf
            }
        }
    }))
    .into_response()
}

pub async fn put_error_responses(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let settings = b.get("settings").cloned().unwrap_or(b);
    let res = state
        .config
        .update(move |root| {
            if let Some(er) = root.pointer_mut("/webservice/errorResponses") {
                if let Some(o) = er.as_object_mut() {
                    o.insert("Config".into(), settings.get("Config").cloned().unwrap_or(settings));
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn error_responses_preview(body: Bytes) -> Response {
    let b = parse_body(&body);
    let status = b.get("statusCode").and_then(|v| v.as_u64()).unwrap_or(404);
    let content = b
        .get("Body")
        .or_else(|| b.pointer("/Fallback/Body"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .replace("{{status_code}}", &status.to_string())
        .replace("{{status_text}}", if status == 404 { "Not Found" } else { "" });
    Json(json!({"ret": 0, "html": content, "content": content})).into_response()
}

fn default_ua_filter() -> Value {
    json!({"SafeUserAgentMode": "blacklist", "UserAgentfilter": [], "UserAgentRegex": []})
}

pub async fn get_ua_filter(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let filter = cfg.value.pointer("/webservice/userAgentFilter").cloned().unwrap_or_else(default_ua_filter);
    Json(json!({"ret": 0, "filter": filter})).into_response()
}

pub async fn put_ua_filter(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let filter = b.get("filter").cloned().unwrap_or(b);
    let res = state
        .config
        .update(move |root| {
            if let Some(ws) = root.get_mut("webservice").and_then(|v| v.as_object_mut()) {
                ws.insert("userAgentFilter".into(), filter);
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn check_ua_filter(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let ua = b.get("userAgent").or_else(|| b.get("UserAgent")).or_else(|| b.get("ua")).and_then(|v| v.as_str()).unwrap_or("");
    let cfg = state.config.snapshot();
    let filter = cfg.value.pointer("/webservice/userAgentFilter").cloned().unwrap_or_else(default_ua_filter);
    let mode = filter.get("SafeUserAgentMode").and_then(|v| v.as_str()).unwrap_or("blacklist");
    let mut matched = false;
    for key in ["UserAgentfilter", "UserAgentRegex"] {
        if let Some(arr) = filter.get(key).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(p) = item.as_str() {
                    if key == "UserAgentRegex" {
                        if let Ok(re) = regex::Regex::new(p) {
                            if re.is_match(ua) { matched = true; }
                        }
                    } else if !p.is_empty() && ua.contains(p) {
                        matched = true;
                    }
                }
            }
        }
    }
    let allowed = match mode {
        "blacklist" => !matched,
        "whitelist" => matched,
        _ => true,
    };
    Json(json!({"ret": 0, "allowed": allowed, "blocked": !allowed, "matched": matched})).into_response()
}

pub async fn cgi_list(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let v = cfg.value.pointer("/webservice/cgi").cloned().unwrap_or_else(|| json!(null));
    Json(json!({"ret": 0, "list": v})).into_response()
}

pub async fn cgi_save(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let cgi = b.get("list").cloned().unwrap_or(b);
    let res = state
        .config
        .update(move |root| {
            if let Some(ws) = root.get_mut("webservice").and_then(|v| v.as_object_mut()) {
                ws.insert("cgi".into(), cgi);
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn cgi_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/cgi").and_then(|v| v.as_array_mut()) {
                arr.retain(|c| c.get("Key").and_then(|v| v.as_str()) != Some(key.as_str()));
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn message_callback_channels(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let channels = cfg.value.pointer("/messageChannels/list").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let list: Vec<Value> = channels
        .iter()
        .map(|c| json!({
            "Key": c.get("Key").cloned().unwrap_or(Value::Null),
            "Name": c.get("Name").cloned().unwrap_or(Value::Null),
            "Type": c.get("Type").cloned().unwrap_or(Value::Null),
            "Enable": c.get("Enable").cloned().unwrap_or(json!(true))
        }))
        .collect();
    Json(json!({"ret": 0, "list": list})).into_response()
}

pub async fn lightpanel_template(body: Bytes) -> Response {
    let b = parse_body(&body);
    Json(json!({"ret": 0, "template": b, "config": b})).into_response()
}

pub async fn navigation_intent() -> Response {
    Json(json!({"ret": 0, "navigationIntent": null})).into_response()
}

pub async fn webservice_logs(State(state): State<Arc<AppState>>) -> Response {
    let entries = state.logs.list_module("webservice", 500);
    let logs: Vec<Value> = entries
        .iter()
        .map(|e| json!({"LogContent": e.message, "LogTime": e.time, "ShowTime": false, "Level": e.level}))
        .collect();
    Json(json!({"ret": 0, "logs": logs, "loadedCount": logs.len(), "hasMore": false})).into_response()
}

pub async fn statistics_clear(State(state): State<Arc<AppState>>) -> Response {
    state.metrics.clear();
    Json(json!({"ret": 0})).into_response()
}

pub async fn statistics_summary(State(state): State<Arc<AppState>>) -> Response {
    let stats = state.metrics.statistics();
    let (reqs, tin, tout) = state.metrics.totals();
    Json(json!({
        "ret": 0,
        "summary": {
            "timestamp": now_unix(),
            "requests": reqs,
            "bytesIn": tin,
            "bytesOut": tout,
            "pv": reqs,
            "status4xx": state.metrics.global.status_4xx.load(Ordering::Relaxed),
            "status5xx": state.metrics.global.status_5xx.load(Ordering::Relaxed),
            "connections": state.metrics.global.connections.load(Ordering::Relaxed)
        },
        "waf": {},
        "statistics": stats
    }))
    .into_response()
}

pub async fn statistics_meta(State(state): State<Arc<AppState>>) -> Response {
    let (reqs, tin, tout) = state.metrics.totals();
    let _ = state;
    Json(json!({
        "ret": 0,
        "meta": {
            "storeGeneration": 0,
            "clockUncertain": false,
            "coreCheckpoint": {
                "sequence": "0",
                "updatedAt": now_unix(),
                "requests": reqs,
                "pv": reqs,
                "bytesIn": tin,
                "bytesOut": tout,
                "status4xx": 0,
                "status5xx": 0,
                "blockedRequests": 0,
                "wafMatches": 0,
                "connectionsOpened": state.metrics.global.connections.load(Ordering::Relaxed),
                "connectionsClosed": 0,
                "connectionsFailed": 0
            },
            "quotaDroppedDetails": 0,
            "quotaDroppedWAFDetails": 0,
            "droppedWAFTransactions": 0,
            "quotaDroppedEvidence": 0,
            "pendingMemoryDroppedDetails": 0,
            "pendingMemoryDroppedEvidence": 0,
            "storageQuota": {
                "physicalBytes": 0, "logicalBytes": 0, "allocatedBytes": 0,
                "allocationEstimated": false, "reservedBytes": 0, "effectiveLimitBytes": 0,
                "targetLimitBytes": 0, "runtimeReserveBytes": 0, "reclaiming": false, "disabled": false
            }
        }
    }))
    .into_response()
}

pub async fn statistics_export(State(state): State<Arc<AppState>>) -> Response {
    let body = json!({"ret": 0, "exportedAt": now_unix(), "statistics": state.metrics.statistics()});
    let data = serde_json::to_vec_pretty(&body).unwrap_or_default();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_DISPOSITION, "attachment; filename=\"lucky_statistics.json\"")
        .body(Body::from(data))
        .unwrap()
}

pub async fn statistics_import(_body: Bytes) -> Response {
    Json(json!({"ret": 0, "imported": 0})).into_response()
}

pub async fn statistics_storage_usage() -> Response {
    Json(json!({
        "ret": 0,
        "usage": {
            "physicalBytes": 0, "logicalBytes": 0, "allocatedBytes": 0,
            "allocationEstimated": false, "reservedBytes": 0, "effectiveLimitBytes": 0,
            "targetLimitBytes": 0, "runtimeReserveBytes": 0, "reclaiming": false,
            "disabled": false, "enabled": false
        },
        "usageBytes": 0,
        "limitBytes": 0
    }))
    .into_response()
}

pub async fn statistics_storage_thresholds() -> Response {
    Json(json!({
        "ret": 0,
        "thresholds": {
            "memoryMaxStorageBytes": 67108864u64,
            "maxStorageBytes": 536870912u64
        }
    }))
    .into_response()
}

pub async fn rule_statistics(State(state): State<Arc<AppState>>, Path(rule_key): Path<String>) -> Response {
    let cfg = state.config.snapshot();
    let rule = cfg.rules().into_iter().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rule_key.as_str()));
    match rule {
        Some(r) => {
            let snap = state.metrics.rule_snapshot(&rule_key);
            Json(json!({
                "ret": 0,
                "statistics": snap,
                "rule": r,
                "timeseries": []
            }))
            .into_response()
        }
        None => fail("规则不存在"),
    }
}

pub async fn webauth_sessions(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let (ps, page) = page_params(&uri);
    let filter_sub = q(&uri, "subruleKey").or_else(|| q(&uri, "subRuleKey")).or_else(|| q(&uri, "sub"));
    let mut all: Vec<Value> = Vec::new();
    for e in state.proxy.ctx.webauth_sessions.iter() {
        let s = e.value();
        if let Some(f) = filter_sub.as_ref() {
            if &s.sub_key != f {
                continue;
            }
        }
        all.push(json!({
            "session": e.key(),
            "token": e.key(),
            "subRuleKey": s.sub_key,
            "subruleKey": s.sub_key,
            "user": s.user,
            "username": s.user,
            "expiresAt": s.expires,
            "createdAt": s.expires
        }));
    }
    let total = all.len();
    let sliced: Vec<Value> = all.into_iter().skip(page * ps).take(ps).collect();
    Json(json!({"ret": 0, "list": sliced, "total": total, "page": page + 1, "pageSize": ps})).into_response()
}

pub async fn webauth_session_delete(State(state): State<Arc<AppState>>, Path(session): Path<String>) -> Response {
    state.proxy.ctx.webauth_sessions.remove(&session);
    Json(json!({"ret": 0})).into_response()
}

pub async fn webauth_sessions_clear(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    if let Some(sub) = b.get("subRuleKey").or_else(|| b.get("subruleKey")).or_else(|| b.get("sub")).and_then(|v| v.as_str()) {
        let keys: Vec<String> = state
            .proxy
            .ctx
            .webauth_sessions
            .iter()
            .filter(|e| e.value().sub_key == sub)
            .map(|e| e.key().clone())
            .collect();
        for k in keys {
            state.proxy.ctx.webauth_sessions.remove(&k);
        }
    } else if let Some(tokens) = b.get("sessions").or_else(|| b.get("tokens")).and_then(|v| v.as_array()) {
        for t in tokens.iter().filter_map(|v| v.as_str()) {
            state.proxy.ctx.webauth_sessions.remove(t);
        }
    } else {
        state.proxy.ctx.webauth_sessions.clear();
    }
    Json(json!({"ret": 0})).into_response()
}

pub async fn custom_config_check(body: Bytes) -> Response {
    let b = parse_body(&body);
    let cfg = b
        .get("configuration")
        .or_else(|| b.get("NginxConf"))
        .or_else(|| b.get("nginxConf"))
        .or_else(|| b.get("config"))
        .or_else(|| b.get("value"))
        .or_else(|| b.get("text"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match crate::proxy::nginx::validate_configuration(cfg) {
        Ok(()) => Json(json!({"ret": 0, "valid": true, "errors": []})).into_response(),
        Err(errors) => Json(json!({"ret": 0, "valid": false, "errors": errors, "msg": errors.join("; ")})).into_response(),
    }
}

pub async fn discovery_platform_services() -> Response {
    Json(json!({"ret": 0, "services": [], "list": []})).into_response()
}
pub async fn discovery_active() -> Response {
    Json(json!({"ret": 0, "active": null, "job": null})).into_response()
}
pub async fn discovery_latest() -> Response {
    Json(json!({"ret": 0, "latest": null, "result": null})).into_response()
}
pub async fn discovery_start() -> Response {
    Json(json!({"ret": 0, "job": "none", "active": false})).into_response()
}
pub async fn discovery_cancel() -> Response {
    Json(json!({"ret": 0})).into_response()
}
pub async fn discovery_status(Path(job): Path<String>) -> Response {
    Json(json!({"ret": 0, "job": job, "status": "done", "progress": 100})).into_response()
}

pub async fn front_display_mode(State(state): State<Arc<AppState>>, Path((rule_key, mode)): Path<(String, String)>) -> Response {
    let key_c = rule_key.clone();
    let mode_c = mode.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/rules").and_then(|v| v.as_array_mut()) {
                if let Some(r) = arr.iter_mut().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(key_c.as_str())) {
                    if let Some(o) = r.as_object_mut() {
                        o.insert("FrontRuleListDisplay".into(), json!(mode_c));
                    }
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn disconnect_conn(Path((_rule, _conn)): Path<(String, String)>) -> Response {
    Json(json!({"ret": 0})).into_response()
}

pub async fn update_sub_rule_config(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let mut config_in = b
        .get("SubRule")
        .or_else(|| b.get("subRule"))
        .or_else(|| b.get("config"))
        .cloned()
        .unwrap_or_else(|| b.clone());
    if let Some(bp) = b.get("BackendPoolConfig").filter(|v| !v.is_null()) {
        if let Some(o) = config_in.as_object_mut() {
            let params = o.entry("OtherParams").or_insert_with(|| json!({}));
            if !params.is_object() { *params = json!({}); }
            if let Some(po) = params.as_object_mut() {
                po.insert("BackendPool".into(), bp.clone());
            }
        }
    }
    let config = subrule_with_defaults(config_in, &sub_key, false);
    let probe_rule = json!({"RuleKey": rule_key, "DefaultProxy": {}, "ProxyList": [config.clone()]});
    if let Err(errors) = validate_rule_shape(&probe_rule) {
        return Json(json!({"ret": 1, "msg": errors.join("; "), "errors": errors})).into_response();
    }
    let config_resp = config.clone();
    let rk = rule_key.clone();
    let sk = sub_key.clone();
    let res = state
        .config
        .update(move |root| {
            let arr = root.pointer_mut("/webservice/rules").and_then(|v| v.as_array_mut()).ok_or_else(|| anyhow::anyhow!("rules missing"))?;
            let rule = arr.iter_mut().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rk.as_str())).ok_or_else(|| anyhow::anyhow!("rule missing"))?;
            let mut cfg = config.clone();
            if let Some(o) = cfg.as_object_mut() {
                o.insert("Key".into(), json!(sk));
            }
            if let Some(subs) = rule.get_mut("ProxyList").and_then(|v| v.as_array_mut()) {
                if let Some(pos) = subs.iter().position(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sk.as_str())) {
                    subs[pos] = cfg.clone();
                } else {
                    subs.push(cfg.clone());
                }
            } else if let Some(o) = rule.as_object_mut() {
                o.insert("ProxyList".into(), json!([cfg.clone()]));
            }
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            state.emit(json!({"type":"webservice_changed","revision":cfg.revision}));
            Json(json!({"ret": 0, "subRule": config_resp})).into_response()
        }
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn update_sub_rule_group(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let group = b.get("GroupKey").or_else(|| b.get("groupKey")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let rk = rule_key.clone();
    let sk = sub_key.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/rules").and_then(|v| v.as_array_mut()) {
                if let Some(rule) = arr.iter_mut().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rk.as_str())) {
                    if let Some(subs) = rule.get_mut("ProxyList").and_then(|v| v.as_array_mut()) {
                        if let Some(s) = subs.iter_mut().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sk.as_str())) {
                            if let Some(o) = s.as_object_mut() {
                                o.insert("GroupKey".into(), json!(group));
                            }
                        }
                    }
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            state.emit(json!({"type":"webservice_changed","revision":cfg.revision}));
            Json(json!({"ret": 0})).into_response()
        }
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn backend_pool_status(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>) -> Response {
    if let Some(snap) = state.proxy.find_rule_snapshot(&rule_key) {
        let sub = snap
            .sub_rules
            .iter()
            .find(|s| s.key == sub_key)
            .or_else(|| snap.default_proxy.as_ref().filter(|s| s.key == sub_key));
        if let Some(s) = sub {
            if let Some(pool) = &s.backend_pool {
                let mut snapv = pool.snapshot();
                if let Some(o) = snapv.as_object_mut() {
                    o.insert("ret".into(), json!(0));
                    o.insert("ruleKey".into(), json!(rule_key));
                    o.insert("subRuleKey".into(), json!(sub_key));
                    let nodes = o.get("Nodes").cloned();
                    if let Some(n) = &nodes {
                        o.insert("targets".into(), n.clone());
                        o.insert("nodes".into(), n.clone());
                    }
                    let healthy = nodes
                        .as_ref()
                        .and_then(|v| v.as_array())
                        .map(|a| a.iter().filter(|n| n.get("Healthy").and_then(|v| v.as_bool()).unwrap_or(true)).count())
                        .unwrap_or(0);
                    let total = nodes.as_ref().and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
                    o.insert("healthy".into(), json!(healthy));
                    o.insert("total".into(), json!(total));
                }
                return Json(snapv).into_response();
            }
        }
    }
    let cfg = state.config.snapshot();
    let sub = cfg
        .rules()
        .into_iter()
        .find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rule_key.as_str()))
        .and_then(|r| r.get("ProxyList").and_then(|v| v.as_array()).cloned())
        .and_then(|a| a.into_iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key.as_str())));
    let pool = sub
        .as_ref()
        .and_then(|s| s.pointer("/OtherParams/BackendPool").or_else(|| s.get("BackendPool")))
        .cloned()
        .unwrap_or(Value::Null);
    let targets = pool
        .get("Nodes")
        .cloned()
        .or_else(|| sub.as_ref().and_then(|s| s.get("Locations")).cloned())
        .unwrap_or_else(|| json!([]));
    Json(json!({
        "ret": 0,
        "targets": targets,
        "Targets": targets,
        "backends": targets,
        "Nodes": targets,
        "healthy": 0,
        "total": 0,
        "policy": pool.get("Policy").cloned().unwrap_or(json!("round_robin")),
        "enabled": pool.get("Enabled").cloned().unwrap_or(json!(false))
    }))
    .into_response()
}

pub async fn dynamic_target_port_status(
    State(state): State<Arc<AppState>>,
    Path((rule_key, sub_key)): Path<(String, String)>,
    uri: Uri,
) -> Response {
    let (ps, page) = page_params(&uri);
    let page_size = ps.clamp(1, 500);
    let prefix = format!("{}::{}::", rule_key, sub_key);
    let mut items: Vec<Value> = Vec::new();
    for entry in state.proxy.ctx.dynamic_ports.iter() {
        if entry.key().starts_with(&prefix) {
            let info = entry.value();
            let target = if info.backend.contains(':') {
                format!("[{}]:{}", info.backend, info.port)
            } else {
                format!("{}:{}", info.backend, info.port)
            };
            items.push(json!({
                "Port": info.port,
                "port": info.port,
                "Protocol": info.scheme,
                "protocol": info.scheme,
                "Scheme": info.scheme,
                "scheme": info.scheme,
                "UseTargetHost": info.use_target_host,
                "useTargetHost": info.use_target_host,
                "Target": target,
                "target": target,
                "Backend": info.backend,
                "backend": info.backend,
                "Host": format!("{}:{}", info.backend, info.port),
                "Status": "active",
                "status": "active"
            }));
        }
    }
    items.sort_by_key(|i| i.get("Port").and_then(|v| v.as_u64()).unwrap_or(0));
    let http_count = items.iter().filter(|i| i.get("scheme").and_then(|v| v.as_str()) == Some("http")).count();
    let https_count = items.iter().filter(|i| i.get("scheme").and_then(|v| v.as_str()) == Some("https")).count();
    let total = items.len();
    let total_pages = if total == 0 { 0 } else { (total + page_size - 1) / page_size };
    let start = page.saturating_mul(page_size);
    let page_items: Vec<Value> = items.into_iter().skip(start).take(page_size).collect();
    let cfg = state.config.snapshot();
    let sub = cfg
        .rules()
        .into_iter()
        .find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rule_key.as_str()))
        .and_then(|r| r.get("ProxyList").and_then(|v| v.as_array()).cloned())
        .and_then(|a| a.into_iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key.as_str())));
    let backend = sub
        .as_ref()
        .and_then(|s| s.pointer("/DynamicTargetPortProxy/BackendIP"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Json(json!({
        "ret": 0,
        "items": page_items,
        "list": page_items,
        "total": total,
        "totalCount": total,
        "httpCount": http_count,
        "httpsCount": https_count,
        "page": page + 1,
        "pageSize": page_size,
        "totalPages": total_pages,
        "backendIP": backend,
        "targetLabel": if backend.is_empty() { "{targetPort}".to_string() } else { format!("{}:{{targetPort}}", backend) }
    }))
    .into_response()
}

pub async fn backend_errors(State(state): State<Arc<AppState>>) -> Response {
    let mut errors: Vec<Value> = Vec::new();
    for entry in state.proxy.errors.iter() {
        errors.push(json!({"ruleKey": entry.key(), "error": entry.value()}));
    }
    Json(json!({"ret": 0, "errors": errors, "list": errors})).into_response()
}

pub async fn cache_status() -> Response {
    Json(json!({"ret": 0, "enabled": false, "entries": 0, "sizeBytes": 0, "hits": 0, "misses": 0})).into_response()
}

pub async fn cache_prune() -> Response {
    Json(json!({"ret": 0, "removed": 0})).into_response()
}

pub async fn edit_snapshot(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>) -> Response {
    let cfg = state.config.snapshot();
    let rule = cfg.rules().into_iter().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rule_key.as_str()));
    let Some(rule_raw) = rule else {
        return fail("规则不存在");
    };
    let mut rule = rule_with_defaults(rule_raw, &rule_key);
    // Keep the snapshot shape consumed by the original frontend: snapshot.{RuleKey,SubRule,Context}.
    let context = json!({
        "Enable": rule.get("Enable").cloned().unwrap_or(json!(true)),
        "ListenPort": rule.get("ListenPort").cloned().unwrap_or(json!(0)),
        "ListenIP": rule.get("ListenIP").cloned().unwrap_or(json!("")),
        "EnableTLS": rule.get("EnableTLS").cloned().unwrap_or(json!(false)),
        "Http3": rule.get("Http3").cloned().unwrap_or(json!(false)),
        "RuleName": rule.get("RuleName").cloned().unwrap_or(json!("")),
        "Network": rule.get("Network").cloned().unwrap_or(json!("tcp4")),
    });
    let sub = rule
        .get("ProxyList")
        .and_then(|v| v.as_array())
        .and_then(|a| a.iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key.as_str())))
        .cloned();
    let Some(sub) = sub else {
        return fail("子规则不存在");
    };
    let mut snapshot = sub.clone();
    if let Some(o) = snapshot.as_object_mut() {
        o.insert("RuleKey".into(), json!(rule_key));
        o.insert("SubRule".into(), sub.clone());
        o.insert("Context".into(), context);
    }
    let _ = &mut rule;
    Json(json!({
        "ret": 0,
        "rule": rule,
        "subRule": sub,
        "snapshot": snapshot,
        "version": cfg.value.pointer("/webservice/version").and_then(|v| v.as_u64()).unwrap_or(1)
    }))
    .into_response()
}

pub async fn access_detail() -> Response {
    Json(json!({"ret": 0, "detail": {}, "events": []})).into_response()
}

// ---------------- statistics logs / daily samples ----------------
pub async fn statistics_daily_samples(uri: Uri) -> Response {
    let day = q(&uri, "day").or_else(|| q(&uri, "date")).unwrap_or_else(|| {
        chrono::Local::now().format("%Y-%m-%d").to_string()
    });
    let rule_key = q(&uri, "ruleKey").or_else(|| q(&uri, "rule")).unwrap_or_default();
    Json(json!({"ret": 0, "day": day, "ruleKey": rule_key, "samples": [], "list": []})).into_response()
}

pub async fn statistics_ip_access_logs(uri: Uri) -> Response {
    let (ps, page) = page_params(&uri);
    Json(json!({"ret": 0, "list": [], "items": [], "logs": [], "total": 0, "page": page + 1, "pageSize": ps})).into_response()
}

pub async fn statistics_log_search(uri: Uri) -> Response {
    let (ps, page) = page_params(&uri);
    Json(json!({"ret": 0, "list": [], "items": [], "logs": [], "total": 0, "page": page + 1, "pageSize": ps})).into_response()
}

pub async fn statistics_waf_logs(uri: Uri) -> Response {
    let (ps, page) = page_params(&uri);
    Json(json!({"ret": 0, "list": [], "items": [], "logs": [], "total": 0, "page": page + 1, "pageSize": ps})).into_response()
}

pub async fn delete_sub_rule(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>) -> Response {
    let rk = rule_key.clone();
    let sk = sub_key.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/rules").and_then(|v| v.as_array_mut()) {
                if let Some(rule) = arr.iter_mut().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rk.as_str())) {
                    if let Some(subs) = rule.get_mut("ProxyList").and_then(|v| v.as_array_mut()) {
                        subs.retain(|s| s.get("Key").and_then(|v| v.as_str()) != Some(sk.as_str()));
                    }
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            state.metrics.remove_rule(&format!("{rule_key}::{sub_key}"));
            state.emit(json!({"type":"webservice_changed","revision":cfg.revision}));
            Json(json!({"ret": 0})).into_response()
        }
        Err(e) => fail(format!("{e:#}")),
    }
}

// ---------------- web service file manager ----------------
struct MountInfo {
    root: std::path::PathBuf,
    writable: bool,
    display_name: String,
}

fn mount_for(state: &Arc<AppState>, rule_key: &str, sub_key: &str, index: usize) -> Option<MountInfo> {
    let cfg = state.config.snapshot();
    let sub = cfg
        .rules()
        .into_iter()
        .find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rule_key))
        .and_then(|r| r.get("ProxyList").and_then(|v| v.as_array()).cloned())
        .and_then(|a| a.into_iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key)))?;
    let mounts = sub.get("FileServerMountList").and_then(|v| v.as_array())?;
    let m = mounts.get(index)?;
    let kind = m.get("Type").and_then(|v| v.as_str()).unwrap_or("local");
    let param = m.get("Param").and_then(|v| v.as_str()).unwrap_or("");
    let writable = m.get("Writable").and_then(|v| v.as_bool()).unwrap_or(false);
    let display_name = m.get("DisplayName").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let root = if kind == "store" {
        let items = cfg.value.pointer("/storage/list").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let item = items.into_iter().find(|i| i.get("Key").and_then(|v| v.as_str()) == Some(param));
        let local = item.as_ref().and_then(|i| i.pointer("/Params/LocalPath")).and_then(|v| v.as_str()).unwrap_or("");
        if local.is_empty() {
            return None;
        }
        std::path::PathBuf::from(local)
    } else {
        std::path::PathBuf::from(param)
    };
    Some(MountInfo { root, writable, display_name })
}

fn safe_join(root: &std::path::Path, virtual_path: &str) -> Option<std::path::PathBuf> {
    let rel = virtual_path.trim_start_matches('/');
    let mut out = root.to_path_buf();
    for part in rel.split('/') {
        if part.is_empty() || part == "." { continue; }
        if part == ".." { return None; }
        out.push(part);
    }
    if !out.starts_with(root) { return None; }
    Some(out)
}

fn virtual_path_norm(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in p.split('/') {
        if part.is_empty() || part == "." { continue; }
        if part == ".." { parts.pop(); } else { parts.push(part); }
    }
    format!("/{}", parts.join("/"))
}

fn file_entry_value(root: &std::path::Path, path: &std::path::Path, name: &str) -> Value {
    let md = std::fs::metadata(path).ok();
    let is_dir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
    let size = md.as_ref().map(|m| m.len()).unwrap_or(0);
    let modified = md.as_ref().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
    let rel = path.strip_prefix(root).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_default();
    let vpath = if rel.is_empty() { "/".to_string() } else { format!("/{rel}") };
    let mut obj = Map::new();
    obj.insert("name".into(), json!(name));
    obj.insert("kind".into(), json!(if is_dir { "directory" } else { "file" }));
    obj.insert("path".into(), json!(vpath));
    obj.insert("size".into(), json!(size));
    obj.insert("modified".into(), json!(modified));
    obj.insert("mtime".into(), json!(modified));
    obj.insert("isDir".into(), json!(is_dir));
    Value::Object(obj)
}

pub async fn file_manager(
    State(state): State<Arc<AppState>>,
    Path((rule_key, sub_key, mount_index)): Path<(String, String, String)>,
    method: axum::http::Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let index: usize = mount_index.parse().unwrap_or(usize::MAX);
    let Some(mount) = mount_for(&state, &rule_key, &sub_key, index) else {
        return (StatusCode::NOT_FOUND, Json(json!({"code":"mount_not_found","msg":"file server mount not found","ret":1}))).into_response();
    };
    let op = q(&uri, "op").unwrap_or_else(|| if method == axum::http::Method::GET { "list".into() } else { "".into() });
    let path_q = q(&uri, "path").unwrap_or_else(|| "/".into());
    match (method.as_str(), op.as_str()) {
        ("GET", "meta") => {
            let mount_list: Vec<Value> = {
                let cfg = state.config.snapshot();
                cfg.rules().into_iter()
                    .find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rule_key.as_str()))
                    .and_then(|r| r.get("ProxyList").and_then(|v| v.as_array()).cloned())
                    .and_then(|a| a.into_iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key.as_str())))
                    .and_then(|s| s.get("FileServerMountList").and_then(|v| v.as_array()).cloned())
                    .unwrap_or_default()
                    .iter()
                    .enumerate()
                    .map(|(i, m)| json!({
                        "index": i,
                        "name": m.get("DisplayName").and_then(|v| v.as_str()).unwrap_or(""),
                        "writable": m.get("Writable").and_then(|v| v.as_bool()).unwrap_or(false),
                        "operable": true
                    }))
                    .collect()
            };
            Json(json!({
                "ret": 0,
                "ok": true,
                "revision": 1,
                "path": "/",
                "root": mount.root.to_string_lossy(),
                "writable": mount.writable,
                "name": mount.display_name,
                "mountIndex": index,
                "mounts": mount_list,
                "jobs": [],
                "trash": [],
                "activity": [],
                "upload": null,
                "traffic": null
            })).into_response()
        }
        ("GET", "list") | ("GET", "stat") | ("GET", "read") | ("GET", "content") => {
            let Some(full) = safe_join(&mount.root, &path_q) else { return Json(json!({"ret":1,"code":"invalid_path","msg":"invalid path"})).into_response(); };
            if op == "read" || op == "content" {
                return match tokio::fs::read(&full).await {
                    Ok(data) => {
                        let text = String::from_utf8_lossy(&data[..data.len().min(2 * 1024 * 1024)]).to_string();
                        Json(json!({"ret":0,"code":"ok","content":text,"text":text,"size":data.len(),"path":path_q,"version":format!("{}", data.len())})).into_response()
                    }
                    Err(e) => Json(json!({"ret":1,"code":"not_found","msg":format!("{e}")})).into_response(),
                };
            }
            if op == "stat" {
                return match tokio::fs::metadata(&full).await {
                    Ok(md) => {
                        let mut v = file_entry_value(&mount.root, &full, full.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default().as_str());
                        if let Some(o) = v.as_object_mut() { o.insert("ret".into(), json!(0)); o.insert("code".into(), json!("ok")); }
                        Json(v).into_response()
                    }
                    Err(e) => Json(json!({"ret":1,"code":"not_found","msg":format!("{e}")})).into_response(),
                };
            }
            let entries: Vec<Value> = match tokio::fs::read_dir(&full).await {
                Ok(mut rd) => {
                    let mut out = Vec::new();
                    while let Ok(Some(e)) = rd.next_entry().await {
                        let name = e.file_name().to_string_lossy().to_string();
                        out.push(file_entry_value(&mount.root, &e.path(), &name));
                    }
                    out.sort_by(|a, b| {
                        let da = a.get("isDir").and_then(|v| v.as_bool()).unwrap_or(false);
                        let db = b.get("isDir").and_then(|v| v.as_bool()).unwrap_or(false);
                        db.cmp(&da).then_with(|| a.get("name").and_then(|v| v.as_str()).cmp(&b.get("name").and_then(|v| v.as_str())))
                    });
                    out
                }
                Err(e) => return Json(json!({"ret":1,"code":"not_found","msg":format!("{e}"),"entries":[],"items":[]})).into_response(),
            };
            Json(json!({
                "ret": 0, "code": "ok", "path": virtual_path_norm(&path_q), "revision": 1,
                "entries": entries, "items": entries, "list": entries,
                "writable": mount.writable
            })).into_response()
        }
        ("GET", "download") => {
            let Some(full) = safe_join(&mount.root, &path_q) else { return Json(json!({"ret":1,"code":"invalid_path"})).into_response(); };
            match tokio::fs::read(&full).await {
                Ok(data) => {
                    let ct = mime_guess::from_path(&full).first_or_octet_stream().to_string();
                    Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, ct).body(Body::from(data)).unwrap()
                }
                Err(e) => Json(json!({"ret":1,"code":"not_found","msg":format!("{e}")})).into_response(),
            }
        }
        ("POST", "mkdir") | ("POST", "create") | ("POST", "newFolder") | ("POST", "newFile") => {
            if !mount.writable { return Json(json!({"ret":1,"code":"readonly","msg":"mount is read-only"})).into_response(); }
            let b = parse_body(&body);
            let p = b.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let Some(full) = safe_join(&mount.root, &p) else { return Json(json!({"ret":1,"code":"invalid_path"})).into_response(); };
            let res = if op == "create" || op == "newFile" {
                if let Some(parent) = full.parent() { let _ = tokio::fs::create_dir_all(parent).await; }
                tokio::fs::OpenOptions::new().create(true).write(true).open(&full).await.map(|_| ())
            } else {
                tokio::fs::create_dir_all(&full).await
            };
            match res {
                Ok(_) => Json(json!({"ret":0,"code":"ok","path":p})).into_response(),
                Err(e) => Json(json!({"ret":1,"code":"io_error","msg":format!("{e}")})).into_response(),
            }
        }
        ("POST", "delete") | ("POST", "remove") => {
            if !mount.writable { return Json(json!({"ret":1,"code":"readonly"})).into_response(); }
            let b = parse_body(&body);
            let mut paths: Vec<String> = Vec::new();
            if let Some(arr) = b.get("paths").and_then(|v| v.as_array()) {
                paths.extend(arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())));
            }
            if let Some(p) = b.get("path").and_then(|v| v.as_str()) {
                paths.push(p.to_string());
            }
            let mut removed = 0;
            for p in paths {
                let Some(full) = safe_join(&mount.root, &p) else { continue; };
                let ok = match tokio::fs::symlink_metadata(&full).await {
                    Ok(md) if md.is_dir() => tokio::fs::remove_dir_all(&full).await.is_ok(),
                    Ok(_) => tokio::fs::remove_file(&full).await.is_ok(),
                    Err(_) => false,
                };
                if ok { removed += 1; }
            }
            Json(json!({"ret":0,"code":"ok","removed":removed})).into_response()
        }
        ("POST", "rename") | ("POST", "move") | ("POST", "copy") => {
            if !mount.writable { return Json(json!({"ret":1,"code":"readonly"})).into_response(); }
            let b = parse_body(&body);
            let from = b.get("from").or_else(|| b.get("oldPath")).or_else(|| b.get("source")).or_else(|| b.get("path")).and_then(|v| v.as_str()).unwrap_or("");
            let to = b.get("to").or_else(|| b.get("newPath")).or_else(|| b.get("destination")).or_else(|| b.get("target")).and_then(|v| v.as_str()).unwrap_or("");
            let (Some(src), Some(dst)) = (safe_join(&mount.root, from), safe_join(&mount.root, to)) else {
                return Json(json!({"ret":1,"code":"invalid_path"})).into_response();
            };
            if let Some(parent) = dst.parent() { let _ = tokio::fs::create_dir_all(parent).await; }
            let res = if op == "copy" { tokio::fs::copy(&src, &dst).await.map(|_| ()) } else { tokio::fs::rename(&src, &dst).await };
            match res {
                Ok(_) => Json(json!({"ret":0,"code":"ok"})).into_response(),
                Err(e) => Json(json!({"ret":1,"code":"io_error","msg":format!("{e}")})).into_response(),
            }
        }
        ("PUT", "content") => {
            if !mount.writable { return Json(json!({"ret":1,"code":"readonly"})).into_response(); }
            let Some(full) = safe_join(&mount.root, &path_q) else { return Json(json!({"ret":1,"code":"invalid_path"})).into_response(); };
            if let Some(parent) = full.parent() { let _ = tokio::fs::create_dir_all(parent).await; }
            match tokio::fs::write(&full, &body).await {
                Ok(_) => Json(json!({"ret":0,"code":"ok","path":path_q,"size":body.len()})).into_response(),
                Err(e) => Json(json!({"ret":1,"code":"io_error","msg":format!("{e}")})).into_response(),
            }
        }
        ("PUT", "chunk") => {
            let upload_id = q(&uri, "id").or_else(|| q(&uri, "uploadId")).unwrap_or_default();
            let offset: u64 = q(&uri, "offset").and_then(|v| v.parse().ok()).unwrap_or(0);
            if upload_id.is_empty() {
                return Json(json!({"ret":1,"code":"missing_upload_id"})).into_response();
            }
            let dir = state.data_dir.join("webuploads");
            let _ = tokio::fs::create_dir_all(&dir).await;
            let part = dir.join(format!("{}.part", sanitize_id(&upload_id)));
            match tokio::fs::OpenOptions::new().create(true).write(true).open(&part).await {
                Ok(mut f) => {
                    use tokio::io::{AsyncSeekExt, AsyncWriteExt};
                    let seek = offset;
                    if f.seek(std::io::SeekFrom::Start(seek)).await.is_ok() && f.write_all(&body).await.is_ok() {
                        Json(json!({"ret":0,"code":"ok","id":upload_id,"offset":offset,"size":body.len()})).into_response()
                    } else {
                        Json(json!({"ret":1,"code":"io_error"})).into_response()
                    }
                }
                Err(e) => Json(json!({"ret":1,"code":"io_error","msg":format!("{e}")})).into_response(),
            }
        }
        ("POST", "upload") => {
            let b = parse_body(&body);
            let p = b.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let id = random_key(20);
            let dir = state.data_dir.join("webuploads");
            let _ = tokio::fs::create_dir_all(&dir).await;
            let meta = json!({"id": id, "path": p, "size": b.get("size").cloned().unwrap_or(json!(0)), "createdAt": now_unix()});
            let _ = tokio::fs::write(dir.join(format!("{}.json", sanitize_id(&id))), meta.to_string()).await;
            let _ = tokio::fs::write(dir.join(format!("{}.part", sanitize_id(&id))), b"").await;
            Json(json!({"ret":0,"code":"ok","id":id,"uploadId":id,"chunkSize":4194304,"version":""})).into_response()
        }
        ("POST", "complete") => {
            let b = parse_body(&body);
            let id = b.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let dir = state.data_dir.join("webuploads");
            let meta_path = dir.join(format!("{}.json", sanitize_id(&id)));
            let meta = match tokio::fs::read_to_string(&meta_path).await {
                Ok(s) => serde_json::from_str::<Value>(&s).unwrap_or_else(|_| json!({})),
                Err(e) => return Json(json!({"ret":1,"code":"upload_not_found","msg":format!("{e}")})).into_response(),
            };
            let p = meta.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let Some(full) = safe_join(&mount.root, &p) else { return Json(json!({"ret":1,"code":"invalid_path"})).into_response(); };
            if !mount.writable { return Json(json!({"ret":1,"code":"readonly"})).into_response(); }
            if let Some(parent) = full.parent() { let _ = tokio::fs::create_dir_all(parent).await; }
            let part = dir.join(format!("{}.part", sanitize_id(&id)));
            let res = match tokio::fs::read(&part).await {
                Ok(data) => tokio::fs::write(&full, data).await,
                Err(e) => Err(e),
            };
            let _ = tokio::fs::remove_file(&part).await;
            let _ = tokio::fs::remove_file(&meta_path).await;
            match res {
                Ok(_) => Json(json!({"ret":0,"code":"ok","path":p})).into_response(),
                Err(e) => Json(json!({"ret":1,"code":"io_error","msg":format!("{e}")})).into_response(),
            }
        }
        _ => Json(json!({"ret":0,"code":"ok","op":op})).into_response(),
    }
}

fn sanitize_id(id: &str) -> String {
    id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect()
}

pub async fn file_manager_upload(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>, mut multipart: Multipart) -> Response {
    let mut mount_index: usize = 0;
    let mut data: Option<Bytes> = None;
    let mut filename = String::new();
    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "mountIndex" {
            if let Ok(text) = field.text().await {
                mount_index = text.trim().parse().unwrap_or(0);
            }
        } else if let Some(fname) = field.file_name().map(|s| s.to_string()) {
            filename = fname;
            if let Ok(b) = field.bytes().await { data = Some(b); }
        }
    }
    let Some(mount) = mount_for(&state, &rule_key, &sub_key, mount_index) else {
        return Json(json!({"ret":1,"code":"mount_not_found"})).into_response();
    };
    let Some(data) = data else {
        return Json(json!({"ret":1,"code":"no_file"})).into_response();
    };
    let dir = state.data_dir.join("webuploads");
    let _ = tokio::fs::create_dir_all(&dir).await;
    let temp_id = random_key(20);
    let _ = tokio::fs::write(dir.join(format!("{}.part", temp_id)), &data).await;
    let final_dir = mount.root.join(".lucky-tmp");
    let _ = tokio::fs::create_dir_all(&final_dir).await;
    let safe_name = filename.replace(['/', '\\'], "_");
    let _ = tokio::fs::write(final_dir.join(format!("{}_{}", temp_id, safe_name)), &data).await;
    Json(json!({"ret":0,"code":"ok","tempId":temp_id,"id":temp_id})).into_response()
}

pub async fn file_manager_upload_confirm(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let temp_id = b.get("tempId").or_else(|| b.get("id")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let _ = (state, rule_key, sub_key, temp_id);
    Json(json!({"ret":0,"code":"ok"})).into_response()
}

pub async fn file_manager_upload_cancel(State(state): State<Arc<AppState>>, Path((_rule_key, _sub_key, temp_id)): Path<(String, String, String)>) -> Response {
    let dir = state.data_dir.join("webuploads");
    let _ = tokio::fs::remove_file(dir.join(format!("{}.part", sanitize_id(&temp_id)))).await;
    Json(json!({"ret":0,"code":"ok"})).into_response()
}

pub async fn file_manager_download_folder(State(state): State<Arc<AppState>>, Path((rule_key, sub_key, mount_index)): Path<(String, String, String)>, uri: Uri) -> Response {
    let index: usize = mount_index.parse().unwrap_or(usize::MAX);
    let Some(mount) = mount_for(&state, &rule_key, &sub_key, index) else {
        return Json(json!({"ret":1,"code":"mount_not_found"})).into_response();
    };
    let p = q(&uri, "path").unwrap_or_else(|| "/".into());
    let Some(full) = safe_join(&mount.root, &p) else { return Json(json!({"ret":1,"code":"invalid_path"})).into_response(); };
    // Simple store-only zip of files in the folder (recursive up to 512 files).
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    fn walk(root: &std::path::Path, dir: &std::path::Path, out: &mut Vec<(String, Vec<u8>)>) {
        if out.len() >= 512 { return; }
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let path = e.path();
                if path.is_dir() {
                    walk(root, &path, out);
                } else if path.is_file() && out.len() < 512 {
                    if let Ok(data) = std::fs::read(&path) {
                        let rel = path.strip_prefix(root).map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_default();
                        out.push((rel, data));
                    }
                }
            }
        }
    }
    if full.is_dir() { walk(&full, &full, &mut files); } else if let Ok(data) = std::fs::read(&full) { files.push((full.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(), data)); }
    let zip = make_multi_zip(&files);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/zip")
        .header(header::CONTENT_DISPOSITION, "attachment; filename=\"download.zip\"")
        .body(Body::from(zip))
        .unwrap()
}

pub fn make_multi_zip(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                if crc & 1 != 0 { crc = (crc >> 1) ^ 0xedb8_8320; } else { crc >>= 1; }
            }
        }
        !crc
    }
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let crc = crc32(data);
        let name_b = name.as_bytes();
        let offset = out.len() as u32;
        out.extend_from_slice(&0x04034b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_b);
        out.extend_from_slice(data);
        central.extend_from_slice(&0x02014b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_b);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x06054b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub async fn file_manager_archive(State(state): State<Arc<AppState>>, Path((rule_key, sub_key, mount_index)): Path<(String, String, String)>, uri: Uri, body: Bytes) -> Response {
    let _ = (state, rule_key, sub_key, mount_index);
    let op = q(&uri, "op").unwrap_or_default();
    Json(json!({"ret":0,"code":"ok","op":op,"jobId":random_key(10)})).into_response()
}
