use super::{page_params, parse_body, q};
use crate::state::AppState;
use crate::util::{fail, now_unix, random_key};
use axum::body::Body;
use axum::extract::{Multipart, OriginalUri, Path, State};
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::sync::atomic::Ordering;
use std::sync::Arc;

const WEBSERVICE_STAT_CAPABILITIES: &str =
    include_str!("../data/webservice_statistics_capabilities.json");

fn ok_json(v: Value) -> Response {
    Json(v).into_response()
}

fn ws_hash_value(v: &Value) -> String {
    let data = serde_json::to_vec(v).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn ws_rule_version(rule: &Value) -> String { ws_hash_value(rule) }
fn ws_subrule_version(sub: &Value) -> String { format!("ws-subrule-v1:{}", ws_hash_value(sub)) }

fn ws_log_settings_expected(rule_key: &str) -> Value {
    json!({
        format!("webservice_httpserver_{rule_key}"): {
            "localEnabled": false, "locationKey": "", "memoryMaxEntries": 256,
            "retentionDays": 0, "archiveEnabled": false, "status": "active"
        },
        format!("webservice_rule:{rule_key}"): {
            "localEnabled": false, "locationKey": "", "memoryMaxEntries": 256,
            "retentionDays": 0, "archiveEnabled": false, "status": "active"
        },
        format!("webservice_rule_corazawaf:{rule_key}"): {
            "localEnabled": false, "locationKey": "", "memoryMaxEntries": 128,
            "retentionDays": 0, "archiveEnabled": false, "status": "active"
        }
    })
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

pub(crate) fn subrule_with_defaults(mut sub: Value, fallback_key: &str, is_default: bool) -> Value {
    let Some(o) = sub.as_object_mut() else { return sub };
    let key_missing = o.get("Key").and_then(|v| v.as_str()).map(|s| s.is_empty()).unwrap_or(true);
    if key_missing {
        o.insert("Key".into(), json!(fallback_key));
    }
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
        let mut default_proxy = o
            .get("DefaultProxy")
            .cloned()
            .unwrap_or_else(|| json!({"Key": key, "WebServiceType": "reverseproxy"}));
        if let Some(dpo) = default_proxy.as_object_mut() {
            let empty = dpo.get("Key").and_then(|v| v.as_str()).map(|s| s.is_empty()).unwrap_or(true);
            if empty { dpo.insert("Key".into(), json!(key)); }
        }
        o.insert("DefaultProxy".into(), subrule_with_defaults(default_proxy, key, true));
        let proxies = o.get("ProxyList").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let normalized: Vec<Value> = proxies
            .into_iter()
            .enumerate()
            .map(|(_i, sub)| {
                let sk = sub
                    .get("Key")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| random_key(16));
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
    let rule_list: Value = if rules.is_empty() {
        Value::Null
    } else {
        Value::Array(rules
        .into_iter()
        .map(|r| {
            let key = r.get("RuleKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut rr = rule_with_defaults(r, &key);
            if let Some(o) = rr.as_object_mut() {
                o.entry("Statistics").or_insert_with(|| state.metrics.rule_snapshot(&key));
            }
            rr
        })
        .collect())
    };
    let stats = state.metrics.statistics();
    let stats = if stats.as_object().map(|o| o.is_empty()).unwrap_or(false) { json!({}) } else { stats };
    Json(json!({"ret": 0, "ruleList": rule_list, "statistics": stats})).into_response()
}

pub async fn rules_lite(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let cfg = state.config.snapshot();
    let rules = cfg.rules();
    let list: Vec<Value> = rules
        .iter()
        .map(|r| {
            let key = r.get("RuleKey").and_then(|v| v.as_str()).unwrap_or("");
            let name = r.get("RuleName").and_then(|v| v.as_str()).unwrap_or("");
            let proxy_list = r.get("ProxyList").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let subs: Value = if proxy_list.is_empty() {
                Value::Null
            } else {
                Value::Array(proxy_list.iter().map(|s| json!({
                    "Key": s.get("Key").and_then(|v| v.as_str()).unwrap_or(""),
                    "Name": s.get("Remark").and_then(|v| v.as_str()).unwrap_or("")
                })).collect())
            };
            json!({"Key": key, "Name": name, "SubRuleList": subs, "Enable": r.get("Enable").cloned().unwrap_or(json!(true))})
        })
        .collect();
    let _ = uri;
    let list_v: Value = if list.is_empty() { Value::Null } else { Value::Array(list) };
    Json(json!({"ret": 0, "list": list_v})).into_response()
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
    let legacy_explicit_key = rule_in.get("RuleKey").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).is_some();
    let mut key = rule_in
        .get("RuleKey")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| random_key(16));
    {
        let cfg0 = state.config.snapshot();
        if cfg0.rules().iter().any(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(key.as_str())) {
            loop {
                let k = random_key(16);
                if !cfg0.rules().iter().any(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(k.as_str())) {
                    key = k;
                    break;
                }
            }
        }
    }
    let mut rule = rule_with_defaults(rule_in, &key);
    if let Some(o) = rule.as_object_mut() {
        o.insert("RuleKey".into(), json!(key));
    }
    if let Some(dpo) = rule.get_mut("DefaultProxy").and_then(|v| v.as_object_mut()) {
        dpo.insert("Key".into(), json!(key));
    }
    apply_backend_pool_edits(&mut rule, &b);
    if let Err(errors) = validate_rule_shape(&rule) {
        return Json(json!({"ret": 1, "msg": errors.join("; "), "errors": errors})).into_response();
    }
    let key_c = key.clone();
    let rule_c = rule.clone();
    let rule_name = rule.get("RuleName").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let rule_net = rule.get("Network").and_then(|v| v.as_str()).unwrap_or("tcp").to_string();
    let rule_port = rule.get("ListenPort").and_then(|v| v.as_u64()).unwrap_or(0);
    let rule_enable = rule.get("Enable").and_then(|v| v.as_bool()).unwrap_or(true);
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
            let _ = state.proxy.reload(&cfg).await;
            state.logs.info("webservice", format!("规则 {}（{}）已添加：{} :{} {}", rule_name, key, rule_net, rule_port, if rule_enable { "已启动" } else { "已停用" }));
            state.emit(json!({"type":"webservice_changed","revision":cfg.revision}));
            let mut out = json!({
                "clientAuth": null,
                "logSettingsExpected": ws_log_settings_expected(&key),
                "msg": "",
                "ret": 0,
                "rule": rule,
            });
            if legacy_explicit_key {
                out["ruleKey"] = json!(key);
            }
            Json(out)
            .into_response()
        }
        Err(e) => fail(format!("save rule failed: {e:#}")),
    }
}

pub async fn get_rule(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let cfg = state.config.snapshot();
    let Some(rule) = cfg.rules().into_iter().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(key.as_str())) else {
        return Json(json!({"msg": format!("WebServiceRuleNotFound [{}]", key), "ret": 12})).into_response();
    };
    let _ = uri;
    let rule = rule_with_defaults(rule, &key);
    let version = ws_rule_version(&rule);
    Json(json!({
        "clientAuth": null,
        "ret": 0,
        "rule": rule,
        "version": version
    }))
    .into_response()
}

pub async fn update_rule(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let cfg_now = state.config.snapshot();
    let Some(existing_rule) = cfg_now.rules().into_iter().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(key.as_str())) else {
        return Json(json!({
            "errorCode": "WebServiceRuleNotFound",
            "msg": format!("主规则不存在，请刷新规则列表后重试。 [{}]", key),
            "ret": 1
        })).into_response();
    };
    let old_enable = existing_rule.get("Enable").and_then(|v| v.as_bool()).unwrap_or(false);
    let b = parse_body(&body);
    let rule_in = extract_rule(&b);
    let mut rule = rule_with_defaults(rule_in, &key);
    if let Some(o) = rule.as_object_mut() {
        o.insert("RuleKey".into(), json!(key));
    }
    if let Some(dpo) = rule.get_mut("DefaultProxy").and_then(|v| v.as_object_mut()) {
        dpo.insert("Key".into(), json!(key));
    }
    apply_backend_pool_edits(&mut rule, &b);
    if let Err(errors) = validate_rule_shape(&rule) {
        return Json(json!({"ret": 1, "msg": errors.join("; "), "errors": errors})).into_response();
    }
    let key_c = key.clone();
    let rule_c = rule.clone();
    let rule_name = rule.get("RuleName").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let rule_net = rule.get("Network").and_then(|v| v.as_str()).unwrap_or("tcp").to_string();
    let rule_port = rule.get("ListenPort").and_then(|v| v.as_u64()).unwrap_or(0);
    let new_enable = rule.get("Enable").and_then(|v| v.as_bool()).unwrap_or(true);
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
            let _ = state.proxy.reload(&cfg).await;
            if old_enable != new_enable {
                state.logs.info("webservice", format!("规则 {}（{}）{}", rule_name, key, if new_enable { "已启用" } else { "已停用" }));
            }
            state.logs.info("webservice", format!("规则 {}（{}）已更新：{} :{} {}", rule_name, key, rule_net, rule_port, if new_enable { "已启动" } else { "已停用" }));
            state.emit(json!({"type":"webservice_changed","revision":cfg.revision}));
            Json(json!({
                "clientAuth": null,
                "logSettingsExpected": ws_log_settings_expected(&key),
                "msg": "",
                "ret": 0,
                "rule": rule,
            }))
            .into_response()
        }
        Err(e) => fail(format!("update rule failed: {e:#}")),
    }
}

pub async fn delete_rule(State(state): State<Arc<AppState>>, Path(key): Path<String>, uri: Uri) -> Response {
    let key_q = q(&uri, "key").unwrap_or(key.clone());
    let cfg_now = state.config.snapshot();
    let Some(existing) = cfg_now.rules().into_iter().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(key_q.as_str())) else {
        return Json(json!({"msg": format!("删除反向代理规则出错:ItemNotFoundForKey {}", key_q), "ret": 3})).into_response();
    };
    let del_name = existing.get("RuleName").and_then(|v| v.as_str()).unwrap_or("").to_string();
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
            let _ = state.proxy.reload(&cfg).await;
            state.logs.info("webservice", format!("规则 {}（{}）已删除", del_name, key_q));
            state.emit(json!({"type":"webservice_changed","revision":cfg.revision}));
            Json(json!({"msg": "", "ret": 0})).into_response()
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
    counts.insert("".into(), json!(0));
    let mut list = Vec::new();
    for g in &groups {
        let key = g.get("Key").and_then(|v| v.as_str()).unwrap_or("");
        list.push(json!({"Key": key, "Name": g.get("Name").and_then(|v| v.as_str()).unwrap_or("")}));
        counts.insert(key.to_string(), json!(0));
    }
    let mut ungrouped = 0u64;
    for r in cfg.rules() {
        if let Some(subs) = r.get("ProxyList").and_then(|v| v.as_array()) {
            for s in subs {
                if let Some(gk) = s.get("GroupKey").and_then(|v| v.as_str()) {
                    if gk.is_empty() {
                        ungrouped += 1;
                    } else if let Some(e) = counts.get_mut(gk) {
                        *e = json!(e.as_u64().unwrap_or(0) + 1);
                    } else {
                        ungrouped += 1;
                    }
                } else {
                    ungrouped += 1;
                }
            }
        }
    }
    counts.insert("".into(), json!(ungrouped));
    if ungrouped > 0 {
        counts.insert("default".into(), json!(ungrouped));
    }
    json!({"ret": 0, "list": list, "subRuleCounts": counts})
}

pub async fn groups_list(State(state): State<Arc<AppState>>) -> Response {
    ok_json(group_list_value(&state.config.snapshot()))
}

pub async fn groups_subrule_count(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let gk = q(&uri, "groupKey").unwrap_or_default();
    let cfg = state.config.snapshot();
    let mut count = 0u64;
    for r in cfg.rules() {
        if let Some(subs) = r.get("ProxyList").and_then(|v| v.as_array()) {
            for s in subs {
                let key = s.get("GroupKey").and_then(|v| v.as_str()).unwrap_or("");
                if gk.is_empty() || gk == "default" {
                    if key.is_empty() { count += 1; }
                } else if key == gk {
                    count += 1;
                }
            }
        }
    }
    ok_json(json!({"count": count, "ret": 0}))
}

pub async fn group_create(State(state): State<Arc<AppState>>, OriginalUri(orig): OriginalUri, body: Bytes) -> Response {
    let b = parse_body(&body);
    if !b.is_object() {
        return Json(json!({"msg": "invalid request body", "ret": 1})).into_response();
    }
    let name = b.get("Name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if name.is_empty() {
        return Json(json!({"msg": "GroupNameCannotBeEmpty", "ret": 2})).into_response();
    }
    let key = loop {
        let k = random_key(16);
        if !state.config.snapshot().groups().iter().any(|g| g.get("Key").and_then(|v| v.as_str()) == Some(k.as_str())) {
            break k;
        }
    };
    let key_c = key.clone();
    let name_c = name.clone();
    let res = state
        .config
        .update(move |root| {
            let arr = root
                .pointer_mut("/webservice/groups")
                .and_then(|v| v.as_array_mut())
                .ok_or_else(|| anyhow::anyhow!("groups missing"))?;
            arr.push(json!({"Key": key_c, "Name": name_c}));
            Ok(())
        })
        .await;
    match res {
        Ok(_) => {
            if orig.path().starts_with("/lucky/api/") {
                Json(json!({"ret": 0, "key": key, "Key": key})).into_response()
            } else {
                Json(json!({"ret": 0, "key": key})).into_response()
            }
        }
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn group_update(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    if !b.is_object() {
        return Json(json!({"msg": "invalid request body", "ret": 1})).into_response();
    }
    let key = b.get("Key").or_else(|| b.get("key")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let name = b.get("Name").or_else(|| b.get("name")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if key.is_empty() {
        return Json(json!({"msg": "GroupKeyCannotBeEmpty", "ret": 1})).into_response();
    }
    if name.is_empty() {
        return Json(json!({"msg": "GroupNameCannotBeEmpty", "ret": 3})).into_response();
    }
    let exists = state.config.snapshot().groups().iter().any(|g| g.get("Key").and_then(|v| v.as_str()) == Some(key.as_str()));
    if !exists {
        return Json(json!({"msg": "GroupNotFound", "ret": 4})).into_response();
    }
    let key_c = key.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/groups").and_then(|v| v.as_array_mut()) {
                if let Some(g) = arr.iter_mut().find(|g| g.get("Key").and_then(|v| v.as_str()) == Some(key_c.as_str())) {
                    if !name.is_empty() {
                        if let Some(o) = g.as_object_mut() {
                            o.insert("Name".into(), json!(name));
                        }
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

pub async fn group_delete(State(state): State<Arc<AppState>>, OriginalUri(orig): OriginalUri, uri: Uri, body: Bytes) -> Response {
    let mut key = q(&uri, "key").unwrap_or_default();
    if key.is_empty() && orig.path().starts_with("/lucky/api/") {
        let b = parse_body(&body);
        key = b.get("Key").or_else(|| b.get("key")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    }
    if key.is_empty() {
        return Json(json!({"msg": "GroupKeyCannotBeEmpty", "ret": 1})).into_response();
    }
    let exists = state.config.snapshot().groups().iter().any(|g| g.get("Key").and_then(|v| v.as_str()) == Some(key.as_str()));
    if !exists {
        return Json(json!({"msg": "GroupNotFound", "ret": 2})).into_response();
    }
    let key_c = key.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/groups").and_then(|v| v.as_array_mut()) {
                arr.retain(|g| g.get("Key").and_then(|v| v.as_str()) != Some(key_c.as_str()));
            }
            if let Some(rules) = root.pointer_mut("/webservice/rules").and_then(|v| v.as_array_mut()) {
                for r in rules {
                    if let Some(subs) = r.get_mut("ProxyList").and_then(|v| v.as_array_mut()) {
                        for s in subs {
                            if s.get("GroupKey").and_then(|v| v.as_str()) == Some(key_c.as_str()) {
                                if let Some(o) = s.as_object_mut() { o.insert("GroupKey".into(), json!("")); }
                            }
                        }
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
    let parsed: Value = serde_json::from_str(include_str!("../../restored-go/data/webservice_defaults.json")).unwrap_or(Value::Null);
    let mut s = parsed.get("accessStatistics").cloned().unwrap_or_else(|| json!({}));
    if let Some(o) = s.as_object_mut() {
        o.remove("VisitorHashSecret");
    }
    s
}

fn merged_settings(cfg: &crate::config::RootConfig) -> Value {
    let stored = cfg.ws_settings();
    let mut stats = default_statistics_settings();
    if let Some(so) = stored.get("Statistics").and_then(|v| v.as_object()) {
        if let Some(b) = stats.as_object_mut() {
            for (k, v) in so {
                b.insert(k.clone(), v.clone());
            }
        }
    }
    let ttl = stored.get("WebAuthSessionTTLMinutes").cloned().unwrap_or(json!(720));
    let level = stored.get("LogLevel").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("info");
    json!({
        "WebAuthSessionTTLMinutes": ttl,
        "Statistics": stats,
        "LogLevel": level
    })
}

fn memory_policy() -> Value {
    json!({
        "known": true,
        "effectiveTotalBytes": 8272044032u64,
        "availableBytes": 2440130560u64,
        "minimumBytes": 16777216u64,
        "maximumBytes": 536870912u64,
        "defaultBytes": 67108864u64,
        "reserveBytes": 827204403u64
    })
}

fn settings_response(settings: Value) -> Value {
    json!({
        "ret": 0,
        "settings": settings,
        "statisticsMemoryPolicy": memory_policy(),
        "statisticsStorageEngines": null,
        "statisticsStorageThresholds": null
    })
}

pub async fn get_settings(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    Json(settings_response(merged_settings(&cfg))).into_response()
}

pub async fn put_settings(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let Some(bo) = b.as_object() else {
        return Json(json!({"msg": "invalid request body", "ret": 1})).into_response();
    };
    let body_obj = match bo.get("settings").and_then(|v| v.as_object()) {
        Some(inner) => inner.clone(),
        None => bo.clone(),
    };
    let cur = merged_settings(&state.config.snapshot());
    let mut new_ttl = cur.get("WebAuthSessionTTLMinutes").cloned().unwrap_or(json!(720));
    let mut new_level = cur.get("LogLevel").cloned().unwrap_or(json!("info"));
    let mut new_stats = cur.get("Statistics").cloned().unwrap_or_else(default_statistics_settings);
    if let Some(v) = body_obj.get("WebAuthSessionTTLMinutes") {
        let n = match v {
            Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(0),
            Value::String(s) => s.parse::<i64>().unwrap_or(0),
            _ => 0,
        };
        if n <= 0 {
            return Json(json!({"msg": "WebAuthSessionTTLMinutes must be positive", "ret": 2})).into_response();
        }
        new_ttl = json!(n);
    }
    if let Some(Value::String(v)) = body_obj.get("LogLevel") {
        if !v.is_empty() {
            let lv = v.to_lowercase();
            if !matches!(lv.as_str(), "debug" | "info" | "warn" | "error") {
                return Json(json!({"msg": "invalid log level", "ret": 2})).into_response();
            }
            new_level = json!(lv);
        }
    }
    if let Some(st) = body_obj.get("Statistics").and_then(|v| v.as_object()) {
        if let Some(base) = new_stats.as_object_mut() {
            for (k, v) in st {
                base.insert(k.clone(), v.clone());
            }
        }
        // rpNormalizeStatsSettings adds these base fields if absent.
        if let Some(base) = new_stats.as_object_mut() {
            base.entry("Enable".to_string()).or_insert_with(|| json!(false));
            base.entry("MemoryMaxEntries".to_string()).or_insert_with(|| json!(1000));
            base.entry("RetentionDays".to_string()).or_insert_with(|| json!(0));
            base.entry("StorageMode".to_string()).or_insert_with(|| json!(""));
            base.entry("StorageDirectory".to_string()).or_insert_with(|| json!(""));
            base.entry("StorageThresholds".to_string()).or_insert_with(|| json!({}));
        }
    }
    let new_settings = json!({
        "WebAuthSessionTTLMinutes": new_ttl,
        "Statistics": new_stats,
        "LogLevel": new_level
    });
    let ns = new_settings.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(ws) = root.get_mut("webservice").and_then(|v| v.as_object_mut()) {
                ws.insert("settings".into(), ns);
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(settings_response(new_settings)).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

fn frontend_state_value(v: &Value) -> Value {
    json!({
        "domainPrivacyMask": v.get("domainPrivacyMask").and_then(|x| x.as_bool()).unwrap_or(false),
        "listTabLayout": v.get("listTabLayout").and_then(|x| x.as_str()).unwrap_or("top"),
        "targetPrivacyMask": v.get("targetPrivacyMask").and_then(|x| x.as_bool()).unwrap_or(false),
        "viewMode": v.get("viewMode").and_then(|x| x.as_str()).unwrap_or("list"),
        "ret": 0
    })
}

pub async fn get_frontend_state(State(state): State<Arc<AppState>>) -> Response {
    let v = state.config.snapshot().ws_frontend_state();
    Json(frontend_state_value(&v)).into_response()
}

pub async fn put_frontend_state(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let Some(bo) = b.as_object() else {
        return Json(json!({"msg": "invalid request body", "ret": 1})).into_response();
    };
    let cur = state.config.snapshot().ws_frontend_state();
    let mut next = frontend_state_value(&cur);
    if let Some(v) = bo.get("viewMode") {
        let s = v.as_str().unwrap_or("");
        if !s.is_empty() && s != "list" {
            return Json(json!({"msg": "invalid frontend view mode", "ret": 2})).into_response();
        }
        if s == "list" {
            next["viewMode"] = json!(s);
        }
    }
    if let Some(v) = bo.get("listTabLayout") {
        let s = v.as_str().unwrap_or("");
        if !s.is_empty() && s != "top" && s != "side" {
            return Json(json!({"msg": "invalid frontend list tab layout", "ret": 2})).into_response();
        }
        if !s.is_empty() {
            next["listTabLayout"] = json!(s);
        }
    }
    if let Some(v) = bo.get("domainPrivacyMask").and_then(|x| x.as_bool()) {
        next["domainPrivacyMask"] = json!(v);
    }
    if let Some(v) = bo.get("targetPrivacyMask").and_then(|x| x.as_bool()) {
        next["targetPrivacyMask"] = json!(v);
    }
    next.as_object_mut().unwrap().remove("ret");
    let next_c = next.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(ws) = root.get_mut("webservice").and_then(|v| v.as_object_mut()) {
                ws.insert("frontendState".into(), next_c);
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(frontend_state_value(&next)).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

fn rp_defaults_json() -> Value {
    serde_json::from_str(include_str!("../../restored-go/data/webservice_defaults.json")).unwrap_or(Value::Null)
}

fn canonical_json(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (i, k) in keys.iter().enumerate() {
                if i > 0 { out.push(','); }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                out.push_str(&canonical_json(&m[*k]));
            }
            out.push('}');
            out
        }
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn rp_hash_any(v: &Value) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(canonical_json(v).as_bytes());
    hex::encode(h.finalize())
}

fn default_auth_page() -> Value {
    rp_defaults_json().get("authPagesBuiltin").cloned().unwrap_or_else(|| json!({}))
}

fn rp_validate_auth_template(t: &Value) -> bool {
    let Some(m) = t.as_object() else { return false };
    let id_ok = m.get("id").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false);
    let name_ok = m.get("name").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false);
    let layout_ok = m.get("layout").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false);
    let Some(form) = m.get("form").and_then(|v| v.as_object()) else { return false };
    if !form.contains_key("allowedProviders") { return false; }
    if form.get("mode").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false) == false { return false; }
    id_ok && name_ok && layout_ok
}

fn rp_normalize_auth_config(v: Option<&Value>) -> Value {
    let mut out = Map::new();
    out.insert("defaultID".into(), json!("builtin"));
    out.insert("templates".into(), json!([]));
    out.insert("assets".into(), json!([]));
    if let Some(m) = v.and_then(|x| x.as_object()) {
        if let Some(s) = m.get("defaultID").and_then(|x| x.as_str()) {
            if !s.is_empty() { out.insert("defaultID".into(), json!(s)); }
        }
        if let Some(a) = m.get("templates").and_then(|x| x.as_array()) {
            out.insert("templates".into(), Value::Array(a.clone()));
        }
        if let Some(a) = m.get("assets").and_then(|x| x.as_array()) {
            out.insert("assets".into(), Value::Array(a.clone()));
        }
    }
    Value::Object(out)
}

fn rp_normalize_error_config(v: Option<&Value>) -> Value {
    let mut out = Map::new();
    out.insert("DefaultGroupID".into(), json!("builtin"));
    out.insert("Groups".into(), json!([]));
    let Some(m) = v.and_then(|x| x.as_object()) else { return Value::Object(out) };
    if let Some(s) = m.get("DefaultGroupID").and_then(|x| x.as_str()) {
        if !s.is_empty() { out.insert("DefaultGroupID".into(), json!(s)); }
    }
    if let Some(arr) = m.get("Groups").and_then(|x| x.as_array()) {
        let mut groups = Vec::new();
        for e in arr {
            let Some(gm) = e.as_object() else { continue };
            let mut g = gm.clone();
            let id_empty = g.get("ID").and_then(|x| x.as_str()).map(|s| s.is_empty()).unwrap_or(true);
            if id_empty { g.insert("ID".into(), json!(random_key(16))); }
            let name_empty = g.get("Name").and_then(|x| x.as_str()).map(|s| s.is_empty()).unwrap_or(true);
            if name_empty { g.insert("Name".into(), json!("Custom Group")); }
            g.entry("Description".to_string()).or_insert_with(|| json!(""));
            if !g.get("Overrides").map(|x| x.is_array()).unwrap_or(false) {
                g.insert("Overrides".into(), json!([]));
            }
            groups.push(Value::Object(g));
        }
        out.insert("Groups".into(), Value::Array(groups));
    }
    Value::Object(out)
}

fn stored_error_config(cfg: &crate::config::RootConfig) -> (Value, String) {
    let node = cfg.value.pointer("/webservice/errorResponses");
    let raw = node.and_then(|n| n.get("Config").or_else(|| n.get("config"))).cloned();
    let config = match raw {
        Some(v) if v.as_object().map(|o| o.contains_key("DefaultGroupID") || o.contains_key("Groups")).unwrap_or(false) => v,
        _ => json!({"DefaultGroupID": "builtin", "Groups": []}),
    };
    let version = node
        .and_then(|n| n.get("Version"))
        .and_then(|v| v.as_str())
        .filter(|s| s.len() == 64)
        .map(|s| s.to_string())
        .unwrap_or_else(|| "846e41d90e3c40122dbed9411395ab1bbfa40f1c8125e03a6b0c660d7b8b8429".to_string());
    (rp_normalize_error_config(Some(&config)), version)
}

fn stored_auth_config(cfg: &crate::config::RootConfig) -> (Value, String) {
    let node = cfg.value.pointer("/webservice/authPages");
    let raw = node.and_then(|n| n.get("Config").or_else(|| n.get("config"))).cloned();
    let config = match raw {
        Some(v) if v.as_object().map(|o| o.contains_key("defaultID") || o.contains_key("templates") || o.contains_key("assets")).unwrap_or(false) => v,
        _ => json!({"defaultID": "builtin", "templates": [], "assets": []}),
    };
    let version = node
        .and_then(|n| n.get("Version").or_else(|| n.get("version")))
        .and_then(|v| v.as_str())
        .filter(|s| s.len() == 64)
        .map(|s| s.to_string())
        .unwrap_or_else(|| "fb6297a4f97166e6e20f9a1de541f5a6de026761107db07144e867fc262f8451".to_string());
    (rp_normalize_auth_config(Some(&config)), version)
}

fn error_responses_usage(cfg: &crate::config::RootConfig) -> Vec<Value> {
    let mut usage = Vec::new();
    for rule in cfg.rules() {
        let rk = rule.get("RuleKey").and_then(|v| v.as_str()).unwrap_or("");
        let mut add = |sub_key: &str, p: &Value| {
            let gid = p.get("ErrorResponseGroupID").and_then(|v| v.as_str()).unwrap_or("");
            if !gid.is_empty() {
                usage.push(json!({"RuleKey": rk, "SubKey": sub_key, "GroupID": gid}));
            }
        };
        if let Some(dp) = rule.get("DefaultProxy") { add(rk, dp); }
        if let Some(pl) = rule.get("ProxyList").and_then(|v| v.as_array()) {
            for s in pl {
                add(s.get("Key").and_then(|v| v.as_str()).unwrap_or(""), s);
            }
        }
    }
    usage
}

fn auth_pages_usage(cfg: &crate::config::RootConfig) -> Vec<Value> {
    let mut usage = Vec::new();
    for rule in cfg.rules() {
        let rk = rule.get("RuleKey").and_then(|v| v.as_str()).unwrap_or("");
        let mut tid_for = |p: &Value| -> String {
            for k in ["AuthPageTemplateID", "AuthPageID", "LoginPageTemplateID", "LoginPageID"] {
                if let Some(s) = p.get(k).and_then(|v| v.as_str()) {
                    if !s.is_empty() { return s.to_string(); }
                }
            }
            if let Some(op) = p.get("OtherParams").and_then(|v| v.as_object()) {
                for k in ["AuthPageTemplateID", "AuthPageID", "LoginPageTemplateID", "LoginPageID"] {
                    if let Some(s) = op.get(k).and_then(|v| v.as_str()) {
                        if !s.is_empty() { return s.to_string(); }
                    }
                }
            }
            String::new()
        };
        let mut add = |sub_key: &str, p: &Value| {
            let t = tid_for(p);
            if !t.is_empty() {
                usage.push(json!({"RuleKey": rk, "SubKey": sub_key, "TemplateID": t}));
            }
        };
        if let Some(dp) = rule.get("DefaultProxy") { add(rk, dp); }
        if let Some(pl) = rule.get("ProxyList").and_then(|v| v.as_array()) {
            for s in pl {
                add(s.get("Key").and_then(|v| v.as_str()).unwrap_or(""), s);
            }
        }
    }
    usage
}

fn auth_pages_settings(cfg: &crate::config::RootConfig) -> Value {
    let (config, version) = stored_auth_config(cfg);
    let providers = rp_defaults_json().get("authPageProviders").cloned().unwrap_or_else(|| json!([]));
    json!({
        "Config": config,
        "Builtins": [default_auth_page()],
        "Providers": providers,
        "Usage": auth_pages_usage(cfg),
        "Version": version,
        "ConfigurationIssues": null
    })
}

pub async fn get_auth_pages(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    Json(json!({"ret": 0, "settings": auth_pages_settings(&cfg)})).into_response()
}

pub async fn put_auth_pages(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let raw = parse_body(&body);
    let Some(raw_obj) = raw.as_object() else {
        return Json(json!({"msg": "invalid request body", "ret": 1})).into_response();
    };
    let body_obj = match raw_obj.get("settings").and_then(|v| v.as_object()) {
        Some(inner) => inner.clone(),
        None => raw_obj.clone(),
    };
    let cfg = state.config.snapshot();
    let (_, cur_ver) = stored_auth_config(&cfg);
    if let Some(ver) = body_obj.get("Version").and_then(|v| v.as_str()) {
        if ver != cur_ver {
            return Json(json!({"msg": "AuthPageConflict", "ret": 2})).into_response();
        }
    }
    let new_cfg = rp_normalize_auth_config(body_obj.get("Config"));
    if let Some(arr) = new_cfg.get("templates").and_then(|v| v.as_array()) {
        let mut seen = std::collections::HashSet::new();
        for t in arr {
            if !rp_validate_auth_template(t) {
                return Json(json!({"msg": "AuthPageInvalidForm", "ret": 2})).into_response();
            }
            let id = t.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if id.is_empty() || id == "builtin" || !seen.insert(id.to_string()) {
                return Json(json!({"msg": "AuthPageInvalidForm", "ret": 2})).into_response();
            }
        }
    }
    let mut new_cfg = new_cfg;
    if let Some(arr) = new_cfg.get_mut("assets").and_then(|v| v.as_array_mut()) {
        for e in arr {
            if let Some(o) = e.as_object_mut() {
                if !o.contains_key("data") { o.insert("data".into(), json!("")); }
            }
        }
    }
    let version = rp_hash_any(&new_cfg);
    let cfg_c = new_cfg.clone();
    let ver_c = version.clone();
    let res = state.config.update(move |root| {
        if let Some(ws) = root.get_mut("webservice").and_then(|v| v.as_object_mut()) {
            ws.insert("authPages".into(), json!({"Config": cfg_c, "Version": ver_c}));
        }
        Ok(())
    }).await;
    match res {
        Ok(cfg) => Json(json!({"ret": 0, "settings": auth_pages_settings(&cfg)})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn rp_render_auth_page(cfg: &Value, rule: Option<&Value>, lang: &str, dark: bool) -> Option<String> {
    let template_id = rule.and_then(|r| r.get("templateID")).and_then(|v| v.as_str()).unwrap_or("");
    let tmpl: Value = if !template_id.is_empty() && template_id != "builtin" {
        let mut found = None;
        if let Some(arr) = cfg.get("templates").and_then(|v| v.as_array()) {
            for e in arr {
                if e.get("id").and_then(|v| v.as_str()) == Some(template_id) {
                    found = Some(e.clone());
                    break;
                }
            }
        }
        found?
    } else {
        default_auth_page()
    };
    if !rp_validate_auth_template(&tmpl) { return None; }
    let lang_tag = match lang.to_lowercase().as_str() {
        "en" | "en-us" => "en-US",
        "zh" | "zh-cn" => "zh-CN",
        "zh-tw" | "zh-hant" => "zh-TW",
        _ => "zh-CN",
    };
    let theme = if dark { "dark" } else { "light" };
    let title = tmpl.get("title").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
        .or_else(|| tmpl.get("name").and_then(|v| v.as_str())).unwrap_or("");
    let brand = tmpl.get("brand").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("Lucky");
    let footer = tmpl.get("footer").and_then(|v| v.as_str()).unwrap_or("");
    let desc = tmpl.get("description").and_then(|v| v.as_str()).unwrap_or("");
    let accent = tmpl.get("accentColor").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("#2563eb");
    let mut sb = String::new();
    sb.push_str("<!doctype html>\n");
    sb.push_str(&format!("<html lang=\"{}\" data-theme=\"{}\" class=\"styles-loaded\">\n", lang_tag, theme));
    sb.push_str("  <head><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; font-src data:; form-action 'none'; base-uri 'none'; connect-src 'none'\">\n");
    sb.push_str("    <meta charset=\"UTF-8\" />\n");
    sb.push_str("    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0, maximum-scale=5.0, user-scalable=yes\" />\n");
    sb.push_str(&format!("    <title>{}</title>\n", html_escape(title)));
    sb.push_str(&format!("    <style>:root{{--accent:{}}}body{{margin:0;font-family:system-ui,-apple-system,sans-serif;background:{};color:{};display:flex;align-items:center;justify-content:center;min-height:100vh}}.card{{max-width:420px;width:90%;padding:32px;border-radius:16px;background:{};box-shadow:0 10px 30px rgba(0,0,0,.15);text-align:center}}.brand{{font-size:28px;font-weight:700;color:var(--accent)}}.btn{{display:block;width:100%;padding:12px;margin-top:12px;border-radius:8px;background:var(--accent);color:#fff;border:0;font-size:16px}}</style>\n", accent, if dark { "#111827" } else { "#f8fafc" }, if dark { "#f9fafb" } else { "#111827" }, if dark { "#1f2937" } else { "#ffffff" }));
    sb.push_str("  </head>\n  <body>\n    <main class=\"card\">\n");
    sb.push_str(&format!("      <div class=\"brand\">{}</div>\n", html_escape(brand)));
    if !desc.is_empty() { sb.push_str(&format!("      <p class=\"desc\">{}</p>\n", html_escape(desc))); }
    sb.push_str(&format!("      <h1>{}</h1>\n", html_escape(title)));
    sb.push_str("      <form method=\"post\" action=\"\"><input type=\"password\" name=\"password\" placeholder=\"Password\" /><button class=\"btn\" type=\"submit\">Login</button></form>\n");
    if !footer.is_empty() { sb.push_str(&format!("      <footer>{}</footer>\n", html_escape(footer))); }
    sb.push_str("    </main>\n  </body>\n</html>\n");
    Some(sb)
}

pub async fn auth_pages_preview(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let raw = parse_body(&body);
    let Some(bo) = raw.as_object() else {
        return Json(json!({"msg": "invalid request body", "ret": 1})).into_response();
    };
    let cfg = state.config.snapshot();
    let passed_cfg = bo.get("Config").and_then(|v| v.as_object()).map(|_| bo.get("Config").cloned().unwrap_or(Value::Null));
    let cfg_val = match passed_cfg {
        Some(c) => rp_normalize_auth_config(Some(&c)),
        None => stored_auth_config(&cfg).0,
    };
    let lang = bo.get("Language").and_then(|v| v.as_str()).unwrap_or("");
    let dark = bo.get("Dark").and_then(|v| v.as_bool()).unwrap_or(false);
    match rp_render_auth_page(&cfg_val, bo.get("Rule"), lang, dark) {
        Some(html) => Json(json!({"html": html, "ret": 0})).into_response(),
        None => Json(json!({"msg": "AuthPageInvalidForm", "ret": 2})).into_response(),
    }
}

fn error_responses_settings(cfg: &crate::config::RootConfig) -> Value {
    let (config, version) = stored_error_config(cfg);
    let builtin = rp_defaults_json().get("errorResponsesBuiltin").cloned().unwrap_or_else(|| json!({}));
    json!({
        "Config": config,
        "Builtin": builtin,
        "Usage": error_responses_usage(cfg),
        "Version": version
    })
}

pub async fn get_error_responses(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    Json(json!({"ret": 0, "settings": error_responses_settings(&cfg)})).into_response()
}

pub async fn put_error_responses(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let raw = parse_body(&body);
    let Some(raw_obj) = raw.as_object() else {
        return Json(json!({"msg": "invalid request body", "ret": 1})).into_response();
    };
    let body_obj = match raw_obj.get("settings").and_then(|v| v.as_object()) {
        Some(inner) => inner.clone(),
        None => raw_obj.clone(),
    };
    let cfg = state.config.snapshot();
    let (_, cur_ver) = stored_error_config(&cfg);
    if let Some(ver) = body_obj.get("Version").and_then(|v| v.as_str()) {
        if ver != cur_ver {
            return Json(json!({"msg": "ErrorResponsesConflict", "ret": 2})).into_response();
        }
    }
    let mut new_cfg = rp_normalize_error_config(body_obj.get("Config"));
    let mut replacements: Map<String, Value> = Map::new();
    if let Some(rm) = body_obj.get("Replacements").and_then(|v| v.as_object()) {
        for (k, v) in rm {
            if let Some(s) = v.as_str() {
                if !s.is_empty() { replacements.insert(k.clone(), json!(s)); }
            }
        }
    }
    if !replacements.is_empty() {
        if let Some(s) = new_cfg.get("DefaultGroupID").and_then(|v| v.as_str()).map(|s| s.to_string()) {
            if let Some(rep) = replacements.get(&s).and_then(|v| v.as_str()) {
                new_cfg["DefaultGroupID"] = json!(rep);
            }
        }
    }
    let mut new_groups = std::collections::HashSet::new();
    new_groups.insert("builtin".to_string());
    if let Some(arr) = new_cfg.get("Groups").and_then(|v| v.as_array()) {
        for g in arr {
            if let Some(id) = g.get("ID").and_then(|v| v.as_str()) {
                new_groups.insert(id.to_string());
            }
        }
    }
    for u in error_responses_usage(&cfg) {
        let mut gid = u.get("GroupID").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if let Some(rep) = replacements.get(&gid).and_then(|v| v.as_str()) {
            gid = rep.to_string();
        }
        if !gid.is_empty() && gid != "builtin" && !new_groups.contains(&gid) {
            return Json(json!({"msg": "ErrorResponsesGroupInUse", "ret": 2})).into_response();
        }
    }
    let version = rp_hash_any(&new_cfg);
    let cfg_c = new_cfg.clone();
    let ver_c = version.clone();
    let reps_c = replacements.clone();
    let res = state.config.update(move |root| {
        if !reps_c.is_empty() {
            if let Some(rules) = root.pointer_mut("/webservice/rules").and_then(|v| v.as_array_mut()) {
                for rule in rules {
                    let apply = |p: &mut Value| {
                        if let Some(o) = p.as_object_mut() {
                            let cur = o.get("ErrorResponseGroupID").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            if let Some(rep) = reps_c.get(&cur).and_then(|v| v.as_str()) {
                                o.insert("ErrorResponseGroupID".into(), json!(rep));
                            }
                        }
                    };
                    if let Some(dp) = rule.get_mut("DefaultProxy") { apply(dp); }
                    if let Some(pl) = rule.get_mut("ProxyList").and_then(|v| v.as_array_mut()) {
                        for s in pl { apply(s); }
                    }
                }
            }
        }
        if let Some(ws) = root.get_mut("webservice").and_then(|v| v.as_object_mut()) {
            ws.insert("errorResponses".into(), json!({"Config": cfg_c, "Version": ver_c}));
        }
        Ok(())
    }).await;
    match res {
        Ok(cfg) => Json(json!({"ret": 0, "settings": error_responses_settings(&cfg)})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

fn status_text(code: u64) -> &'static str {
    match code {
        200 => "OK", 201 => "Created", 204 => "No Content",
        301 => "Moved Permanently", 302 => "Found", 304 => "Not Modified", 307 => "Temporary Redirect", 308 => "Permanent Redirect",
        400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed",
        408 => "Request Timeout", 409 => "Conflict", 413 => "Request Entity Too Large", 429 => "Too Many Requests",
        500 => "Internal Server Error", 501 => "Not Implemented", 502 => "Bad Gateway", 503 => "Service Unavailable", 504 => "Gateway Timeout",
        _ => "",
    }
}

fn resolve_error_response(cfg: &Value, defaults: &Value, group_id: &str, status: u64, req_path: &str, client_ip: &str, waf: bool, waf_unavailable: bool) -> (String, String, &'static str) {
    let builtin = defaults.get("errorResponsesBuiltin");
    let mut content_type = "text/html; charset=utf-8".to_string();
    let mut body = "{{status_code}} {{status_text}}".to_string();
    let mut source = "fallback";
    let apply_content = |v: Option<&Value>, ct: &mut String, b: &mut String| -> bool {
        if let Some(cm) = v.and_then(|x| x.as_object()) {
            if let Some(s) = cm.get("ContentType").and_then(|x| x.as_str()) {
                if !s.is_empty() { *ct = s.to_string(); }
            }
            if let Some(s) = cm.get("Body").and_then(|x| x.as_str()) {
                *b = s.to_string();
            }
            return true;
        }
        false
    };
    let match_override = |list: Option<&Value>| -> Option<Value> {
        if let Some(arr) = list.and_then(|x| x.as_array()) {
            for e in arr {
                if let Some(scs) = e.get("StatusCodes").and_then(|x| x.as_array()) {
                    if scs.iter().any(|s| s.as_u64() == Some(status)) {
                        return e.get("Content").cloned();
                    }
                }
            }
        }
        None
    };
    let mut gid = group_id.to_string();
    if gid.is_empty() {
        gid = cfg.get("DefaultGroupID").and_then(|v| v.as_str()).unwrap_or("").to_string();
    }
    let group = if gid.is_empty() || gid == "builtin" {
        None
    } else {
        cfg.get("Groups").and_then(|v| v.as_array()).and_then(|arr| {
            arr.iter().find(|g| g.get("ID").and_then(|v| v.as_str()) == Some(gid.as_str()))
        })
    };
    if waf_unavailable {
        source = "waf_unavailable";
        if !group.and_then(|g| g.get("WAFUnavailable")).map(|v| apply_content(Some(v), &mut content_type, &mut body)).unwrap_or(false) {
            if let Some(b) = builtin { let _ = apply_content(b.get("WAFUnavailable"), &mut content_type, &mut body); }
        }
    } else if waf {
        source = "waf";
        if !group.and_then(|g| g.get("WAF")).map(|v| apply_content(Some(v), &mut content_type, &mut body)).unwrap_or(false) {
            if let Some(b) = builtin { let _ = apply_content(b.get("WAF"), &mut content_type, &mut body); }
        }
    } else if let Some(g) = group {
        if let Some(c) = match_override(g.get("Overrides")) {
            apply_content(Some(&c), &mut content_type, &mut body);
            source = "status";
        } else if apply_content(g.get("Fallback"), &mut content_type, &mut body) {
            source = "fallback";
        } else if let Some(b) = builtin {
            if let Some(c) = match_override(b.get("Overrides")) {
                apply_content(Some(&c), &mut content_type, &mut body);
                source = "status";
            } else {
                apply_content(b.get("Fallback"), &mut content_type, &mut body);
            }
        }
    } else if let Some(b) = builtin {
        if let Some(c) = match_override(b.get("Overrides")) {
            apply_content(Some(&c), &mut content_type, &mut body);
            source = "status";
        } else {
            apply_content(b.get("Fallback"), &mut content_type, &mut body);
        }
    }
    let st = status_text(status);
    body = body
        .replace("{{status_code}}", &status.to_string())
        .replace("{{status_text}}", st)
        .replace("{{request_path}}", req_path)
        .replace("{{client_ip}}", client_ip)
        .replace("{{client_ip_info}}", "");
    (content_type, body, source)
}

pub async fn error_responses_preview(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let raw = parse_body(&body);
    let Some(bo) = raw.as_object() else {
        return Json(json!({"msg": "invalid request body", "ret": 1})).into_response();
    };
    let cfg = state.config.snapshot();
    let passed = bo.get("Config").and_then(|v| v.as_object()).map(|_| bo.get("Config").cloned().unwrap_or(Value::Null));
    let err_cfg = match passed {
        Some(c) => rp_normalize_error_config(Some(&c)),
        None => stored_error_config(&cfg).0,
    };
    let defaults = rp_defaults_json();
    let group_id = bo.get("GroupID").and_then(|v| v.as_str()).unwrap_or("");
    let status = match bo.get("StatusCode") {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(502),
        Some(Value::String(s)) => s.parse().unwrap_or(502),
        _ => 502,
    };
    let waf = bo.get("WAF").and_then(|v| v.as_bool()).unwrap_or(false);
    let waf_unavail = bo.get("WAFUnavailable").and_then(|v| v.as_bool()).unwrap_or(false);
    let (ct, text, source) = resolve_error_response(&err_cfg, &defaults, group_id, status, "/example/page", "203.0.113.10", waf, waf_unavail);
    Json(json!({
        "response": {"ContentType": ct, "Body": text, "Source": source},
        "ret": 0
    })).into_response()
}

fn default_ua_filter() -> Value {
    rp_defaults_json().get("userAgentFilter").cloned().unwrap_or_else(|| json!({"SafeUserAgentMode": "blacklist", "UserAgentfilter": [], "UserAgentRegex": []}))
}

fn ua_string_list(v: Option<&Value>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = v.and_then(|x| x.as_array()) {
        for e in arr {
            if let Some(s) = e.as_str() {
                let t = s.trim();
                if !t.is_empty() { out.push(t.to_string()); }
            }
        }
    }
    out
}

fn normalize_ua_filter(v: Option<&Value>) -> Value {
    let mut mode = v.and_then(|x| x.get("SafeUserAgentMode")).and_then(|x| x.as_str()).unwrap_or("").to_string();
    if mode.is_empty() { mode = "blacklist".to_string(); }
    json!({
        "SafeUserAgentMode": mode,
        "UserAgentfilter": ua_string_list(v.and_then(|x| x.get("UserAgentfilter"))),
        "UserAgentRegex": ua_string_list(v.and_then(|x| x.get("UserAgentRegex")))
    })
}

fn go_regexp_detail(pat: &str) -> Option<(String, String)> {
    match regex::Regex::new(pat) {
        Ok(_) => None,
        Err(e) => {
            let msg = e.to_string();
            let detail = if msg.contains("unclosed character class") {
                "missing closing ]".to_string()
            } else if msg.contains("unclosed group") {
                "missing closing )".to_string()
            } else if msg.contains("repetition operator missing expression") {
                "missing argument to repetition operator".to_string()
            } else {
                // Strip Rust's "regex parse error:" wrapper loosely.
                msg.lines().next().unwrap_or("invalid regex").trim().to_string()
            };
            Some((detail.clone(), format!("error parsing regexp: {}: `{}`", detail, pat)))
        }
    }
}

fn ua_eval(mode: &str, keywords: &[String], regexes: &[String], ua: &str) -> Result<Value, Value> {
    if mode != "blacklist" && mode != "whitelist" {
        return Err(json!({
            "errorCode": "UserAgentFilterInvalidMode",
            "msg": "请选择有效的 UserAgent 过滤模式。",
            "ret": 2,
            "userAgentError": {"code": "UserAgentFilterInvalidMode"}
        }));
    }
    for (i, kw) in keywords.iter().enumerate() {
        if kw.is_empty() { continue; }
        if ua.contains(kw.as_str()) {
            let allowed = mode == "whitelist";
            return Ok(json!({
                "source": "local", "allowed": allowed, "matched": true,
                "matchType": "keyword", "ruleIndex": i + 1, "matchedText": kw
            }));
        }
    }
    for (i, pat) in regexes.iter().enumerate() {
        if pat.is_empty() { continue; }
        match regex::Regex::new(pat) {
            Ok(re) => {
                if let Some(m) = re.find(ua) {
                    let txt = m.as_str();
                    if !txt.is_empty() {
                        let allowed = mode == "whitelist";
                        return Ok(json!({
                            "source": "local", "allowed": allowed, "matched": true,
                            "matchType": "regex", "ruleIndex": i + 1, "matchedText": txt
                        }));
                    }
                }
            }
            Err(_) => {
                let (detail, raw) = go_regexp_detail(pat).unwrap();
                return Err(json!({
                    "errorCode": "UserAgentRegexInvalid",
                    "msg": format!("正则第 {} 行无效：{}", i + 1, raw),
                    "ret": 2,
                    "userAgentError": {"code": "UserAgentRegexInvalid", "index": i + 1, "detail": detail}
                }));
            }
        }
    }
    let allowed = mode != "whitelist";
    Ok(json!({"source": "local", "allowed": allowed, "matched": false}))
}

fn ua_check_response(body: &Map<String, Value>) -> Value {
    let mode = body.get("SafeUserAgentMode").and_then(|v| v.as_str()).unwrap_or("");
    let keywords = ua_string_list(body.get("UserAgentfilter"));
    let regexes = ua_string_list(body.get("UserAgentRegex"));
    let samples = ua_string_list(body.get("samples"));
    let mut results = Vec::new();
    for sample in &samples {
        match ua_eval(mode, &keywords, &regexes, sample) {
            Ok(r) => results.push(r),
            Err(e) => return e,
        }
    }
    if mode != "blacklist" && mode != "whitelist" {
        return json!({
            "errorCode": "UserAgentFilterInvalidMode",
            "msg": "请选择有效的 UserAgent 过滤模式。",
            "ret": 2,
            "userAgentError": {"code": "UserAgentFilterInvalidMode"}
        });
    }
    for (i, pat) in regexes.iter().enumerate() {
        if pat.is_empty() { continue; }
        if let Some((detail, _raw)) = go_regexp_detail(pat) {
            return json!({
                "errorCode": "UserAgentRegexInvalid",
                "msg": format!("正则第 {} 行无效：{}", i + 1, detail),
                "ret": 2,
                "userAgentError": {"code": "UserAgentRegexInvalid", "index": i + 1, "detail": detail}
            });
        }
    }
    json!({"results": results, "ret": 0})
}

pub async fn get_ua_filter(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let raw = cfg.value.pointer("/webservice/userAgentFilter").cloned();
    let has_keys = raw.as_ref().and_then(|v| v.as_object()).map(|o| o.contains_key("SafeUserAgentMode") || o.contains_key("UserAgentfilter")).unwrap_or(false);
    let filter = if has_keys { normalize_ua_filter(raw.as_ref()) } else { normalize_ua_filter(Some(&default_ua_filter())) };
    Json(json!({"filter": filter, "ret": 0})).into_response()
}

pub async fn put_ua_filter(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let raw = parse_body(&body);
    let Some(bo) = raw.as_object() else {
        return Json(json!({"msg": "invalid request body", "ret": 1})).into_response();
    };
    let body_obj = match bo.get("filter").and_then(|v| v.as_object()) {
        Some(inner) => inner.clone(),
        None => bo.clone(),
    };
    let mode = body_obj.get("SafeUserAgentMode").and_then(|v| v.as_str()).unwrap_or("");
    if mode != "blacklist" && mode != "whitelist" {
        return Json(json!({
            "errorCode": "UserAgentFilterInvalidMode",
            "msg": "请选择有效的 UserAgent 过滤模式。",
            "ret": 2,
            "userAgentError": {"code": "UserAgentFilterInvalidMode"}
        })).into_response();
    }
    let regexes = ua_string_list(body_obj.get("UserAgentRegex"));
    for (i, pat) in regexes.iter().enumerate() {
        if pat.is_empty() { continue; }
        if let Some((detail, raw_err)) = go_regexp_detail(pat) {
            return Json(json!({
                "errorCode": "UserAgentRegexInvalid",
                "msg": format!("正则第 {} 行无效：{}", i + 1, raw_err),
                "ret": 2,
                "userAgentError": {"code": "UserAgentRegexInvalid", "index": i + 1, "detail": detail}
            })).into_response();
        }
    }
    let norm = normalize_ua_filter(Some(&Value::Object(body_obj)));
    let norm_c = norm.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(ws) = root.get_mut("webservice").and_then(|v| v.as_object_mut()) {
                ws.insert("userAgentFilter".into(), norm_c);
            }
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            let _ = state.proxy.reload(&cfg).await;
            Json(json!({"filter": norm, "ret": 0})).into_response()
        }
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn check_ua_filter(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let raw = parse_body(&body);
    let Some(bo) = raw.as_object() else {
        return Json(json!({"msg": "invalid request body", "ret": 1})).into_response();
    };
    if !bo.contains_key("samples") && !bo.contains_key("SafeUserAgentMode") {
        // Legacy compatibility path used by /lucky/api clients.
        let ua = bo.get("userAgent").or_else(|| bo.get("UserAgent")).or_else(|| bo.get("ua")).and_then(|v| v.as_str()).unwrap_or("");
        let cfg = state.config.snapshot();
        let raw = cfg.value.pointer("/webservice/userAgentFilter").cloned();
        let fallback = default_ua_filter();
        let filter = normalize_ua_filter(if raw.as_ref().and_then(|v| v.as_object()).map(|o| o.contains_key("SafeUserAgentMode")).unwrap_or(false) { raw.as_ref() } else { Some(&fallback) });
        let mode = filter.get("SafeUserAgentMode").and_then(|v| v.as_str()).unwrap_or("blacklist");
        let keywords = ua_string_list(filter.get("UserAgentfilter"));
        let regexes = ua_string_list(filter.get("UserAgentRegex"));
        let mut matched = false;
        for k in &keywords { if !k.is_empty() && ua.contains(k.as_str()) { matched = true; break; } }
        if !matched {
            for p in &regexes {
                if let Ok(re) = regex::Regex::new(p) { if re.is_match(ua) { matched = true; break; } }
            }
        }
        let allowed = match mode { "whitelist" => matched, _ => !matched };
        return Json(json!({"ret": 0, "allowed": allowed, "blocked": !allowed, "matched": matched})).into_response();
    }
    Json(ua_check_response(bo)).into_response()
}

fn rp_normalize_cgi(input: &Value, key: &str) -> Value {
    let mut out = json!({
        "Key": key, "Name": "", "Enable": false, "Remark": "", "CGIType": "",
        "Network": "tcp", "Address": "127.0.0.1:9000", "MaxConns": 10,
        "ConnectTimeout": 5, "ReadTimeout": 60, "WriteTimeout": 60,
        "ForbiddenPaths": "", "DefaultDocRoot": "", "DefaultIndexNames": "index.php\n",
        "FileExtensions": ".php", "ActiveConns": 0, "LastError": ""
    });
    if let Some(im) = input.as_object() {
        if let Some(o) = out.as_object_mut() {
            for (k, v) in im { o.insert(k.clone(), v.clone()); }
            o.insert("Key".into(), json!(key));
        }
    }
    out
}

fn cgi_list_from_cfg(cfg: &crate::config::RootConfig) -> Vec<Value> {
    cfg.value
        .pointer("/webservice/cgi")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
}

pub async fn cgi_list(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let items = cgi_list_from_cfg(&cfg);
    if items.is_empty() {
        return Json(json!({"list": null, "ret": 0})).into_response();
    }
    let list: Vec<Value> = items
        .into_iter()
        .map(|c| {
            let key = c.get("Key").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut n = rp_normalize_cgi(&c, &key);
            let (active, last_err) = if let Some(st) = state.proxy.ctx.cgi_stats.get(&key) {
                (st.active.load(Ordering::Relaxed), st.last_error.lock().clone())
            } else { (0, String::new()) };
            if let Some(o) = n.as_object_mut() {
                o.insert("ActiveConns".into(), json!(active));
                o.insert("LastError".into(), json!(last_err));
            }
            n
        })
        .collect();
    Json(json!({"list": list, "ret": 0})).into_response()
}

pub async fn cgi_selectlist(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let items = cgi_list_from_cfg(&cfg);
    if items.is_empty() {
        return Json(json!({"list": null, "ret": 0})).into_response();
    }
    let list: Vec<Value> = items
        .into_iter()
        .map(|c| json!({
            "Key": c.get("Key").cloned().unwrap_or(Value::Null),
            "Name": c.get("Name").cloned().unwrap_or(Value::Null),
            "Enable": c.get("Enable").cloned().unwrap_or(json!(false)),
            "Remark": c.get("Remark").cloned().unwrap_or(Value::Null)
        }))
        .collect();
    Json(json!({"list": list, "ret": 0})).into_response()
}

pub async fn cgi_create(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let Some(bo) = b.as_object() else {
        return Json(json!({"msg": "invalid request body", "ret": 1})).into_response();
    };
    let name = bo.get("Name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if name.is_empty() {
        return Json(json!({"msg": "CGIInstanceNameCannotBeEmpty", "ret": 2})).into_response();
    }
    let key = random_key(16);
    let mut body_map = bo.clone();
    body_map.insert("Name".into(), json!(name));
    let inst = rp_normalize_cgi(&Value::Object(body_map), &key);
    let inst_c = inst.clone();
    let res = state.config.update(move |root| {
        if let Some(ws) = root.get_mut("webservice").and_then(|v| v.as_object_mut()) {
            let arr = ws.entry("cgi").or_insert_with(|| json!([]));
            if !arr.is_array() { *arr = json!([]); }
            if let Some(a) = arr.as_array_mut() { a.push(inst_c); }
        }
        Ok(())
    }).await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn cgi_get(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let cfg = state.config.snapshot();
    let item = cgi_list_from_cfg(&cfg).into_iter().find(|c| c.get("Key").and_then(|v| v.as_str()) == Some(key.as_str()));
    match item {
        Some(c) => {
            let mut inst = rp_normalize_cgi(&c, &key);
            if let Some(o) = inst.as_object_mut() {
                o.remove("ActiveConns");
                o.remove("LastError");
            }
            Json(json!({"instance": inst, "ret": 0})).into_response()
        }
        None => Json(json!({"msg": "CGIInstanceNotFound", "ret": 2})).into_response(),
    }
}

pub async fn cgi_update(State(state): State<Arc<AppState>>, Path(key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let Some(bo) = b.as_object() else {
        return Json(json!({"msg": "invalid request body", "ret": 1})).into_response();
    };
    let cfg = state.config.snapshot();
    let items = cgi_list_from_cfg(&cfg);
    let Some(idx) = items.iter().position(|c| c.get("Key").and_then(|v| v.as_str()) == Some(key.as_str())) else {
        return Json(json!({"msg": "CGIInstanceNotFound", "ret": 2})).into_response();
    };
    let mut merged = items[idx].clone();
    if let Some(m) = merged.as_object_mut() {
        for (k, v) in bo { m.insert(k.clone(), v.clone()); }
    }
    let norm = rp_normalize_cgi(&merged, &key);
    let norm_c = norm.clone();
    let key_c = key.clone();
    let res = state.config.update(move |root| {
        if let Some(arr) = root.pointer_mut("/webservice/cgi").and_then(|v| v.as_array_mut()) {
            if let Some(i) = arr.iter().position(|c| c.get("Key").and_then(|v| v.as_str()) == Some(key_c.as_str())) {
                arr[i] = norm_c;
            }
        }
        Ok(())
    }).await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn cgi_delete(State(state): State<Arc<AppState>>, Path(key): Path<String>) -> Response {
    let exists = cgi_list_from_cfg(&state.config.snapshot()).iter().any(|c| c.get("Key").and_then(|v| v.as_str()) == Some(key.as_str()));
    if !exists {
        return Json(json!({"msg": "CGIInstanceNotFound", "ret": 2})).into_response();
    }
    let key_c = key.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/cgi").and_then(|v| v.as_array_mut()) {
                arr.retain(|c| c.get("Key").and_then(|v| v.as_str()) != Some(key_c.as_str()));
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn message_callback_channels(_state: State<Arc<AppState>>) -> Response {
    Json(json!({"list": [], "ret": 0})).into_response()
}

pub async fn lightpanel_template(body: Bytes) -> Response {
    let b = parse_body(&body);
    Json(json!({"ret": 0, "template": b, "config": b})).into_response()
}

pub async fn navigation_intent() -> Response {
    Json(json!({"ret": 0, "navigationIntent": null})).into_response()
}

fn stats_enabled(state: &Arc<AppState>) -> bool {
    let merged = merged_settings(&state.config.snapshot());
    merged.pointer("/Statistics/Enable").and_then(|v| v.as_bool()).unwrap_or(false)
}

pub async fn webservice_logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let parse_i = |k: &str, def: i64| -> i64 {
        q(&uri, k).and_then(|s| s.parse::<i64>().ok()).unwrap_or(def)
    };
    let mut page = parse_i("page", 1);
    let mut page_size = parse_i("pageSize", 10);
    if page_size <= 0 { page_size = 10; }
    let level = q(&uri, "level").unwrap_or_default();
    let entries = state.logs.list_module("webservice", 500);
    let mut all: Vec<Value> = entries
        .iter()
        .filter(|e| level.is_empty() || e.level == level)
        .map(|e| json!({"LogContent": e.message, "LogTime": e.time, "ShowTime": false, "Level": e.level}))
        .collect();
    let total = all.len();
    all.reverse();
    if total == 0 {
        return Json(json!({
            "hasMore": false, "loadedCount": 0, "logs": [],
            "page": 0, "pageSize": page_size, "ret": 0, "total": 0, "totalExact": true
        })).into_response();
    }
    if page <= 0 { page = 1; }
    let start = ((page - 1) * page_size).min(total as i64) as usize;
    let end = (start + page_size as usize).min(total);
    let logs: Vec<Value> = all[start..end].to_vec();
    Json(json!({
        "hasMore": end < total, "loadedCount": end, "logs": logs,
        "page": page, "pageSize": page_size, "ret": 0, "total": total, "totalExact": true
    })).into_response()
}

pub async fn statistics_clear(State(state): State<Arc<AppState>>) -> Response {
    state.metrics.clear();
    Json(json!({"ret": 0})).into_response()
}

pub async fn statistics_summary(State(state): State<Arc<AppState>>) -> Response {
    if !stats_enabled(&state) {
        return Json(json!({"ret": 0, "summary": {"timestamp": 0}, "waf": {}})).into_response();
    }
    let stats = state.metrics.statistics();
    let (reqs, tin, tout) = state.metrics.totals();
    let g = &state.metrics.global;
    Json(json!({
        "ret": 0,
        "summary": {
            "timestamp": now_unix(),
            "requests": reqs,
            "pv": reqs,
            "bytesIn": tin,
            "bytesOut": tout,
            "status2xx": g.status_2xx.load(Ordering::Relaxed),
            "status3xx": g.status_3xx.load(Ordering::Relaxed),
            "status4xx": g.status_4xx.load(Ordering::Relaxed),
            "status5xx": g.status_5xx.load(Ordering::Relaxed),
            "errors": g.errors.load(Ordering::Relaxed),
            "blockedRequests": 0,
            "wafMatches": 0
        },
        "waf": {}
    })).into_response()
}

fn rp_statistics_meta(st: &Value) -> Value {
    let enabled = st.get("Enable").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut meta = json!({
        "storeGeneration": 0,
        "clockUncertain": false,
        "coreCheckpoint": {
            "sequence": "0", "updatedAt": 0, "requests": 0, "pv": 0,
            "bytesIn": 0, "bytesOut": 0, "status4xx": 0, "status5xx": 0,
            "blockedRequests": 0, "wafMatches": 0,
            "connectionsOpened": 0, "connectionsClosed": 0, "connectionsFailed": 0
        },
        "quotaDroppedDetails": 0,
        "quotaDroppedWAFDetails": 0,
        "droppedWAFTransactions": 0,
        "quotaDroppedEvidence": 0,
        "pendingMemoryDroppedDetails": 0,
        "pendingMemoryDroppedEvidence": 0,
        "storageQuota": {
            "physicalBytes": 0, "logicalBytes": 0, "allocatedBytes": 0,
            "allocationEstimated": false, "reservedBytes": 0,
            "effectiveLimitBytes": 0, "targetLimitBytes": 0,
            "runtimeReserveBytes": 0, "reclaiming": false,
            "diskAvailableBytes": 0, "diskReserveBytes": 0,
            "diskSpaceKnown": false, "diskSpaceLow": false
        },
        "enabled": false,
        "persistStorage": false,
        "storageMode": "",
        "backendStoragePath": "",
        "memoryMaxStorageBytes": 0,
        "maxStorageBytes": 0,
        "backendEarlyFlushBytes": 0,
        "recordAccessEvents": false,
        "recordWAFEvents": false,
        "retentionDays": 0,
        "sessionTimeoutMinutes": 0,
        "maskClientIPInUI": false,
        "abnormalClient4xxThreshold": 0,
        "abnormalClient5xxThreshold": 0,
        "browserVisitorCookieEnabled": false,
        "visitorCookieMaxAgeDays": 0,
        "uvMode": "",
        "wafAvailable": false,
        "droppedEvents": 0,
        "storageMaintenanceActive": false,
        "recordingStartedAt": 0,
        "lastSampleAt": 0,
        "lastWriteAt": 0,
        "lastError": "",
        "earliestRecordAt": 0,
        "latestRecordAt": 0,
        "dbSizeBytes": 0
    });
    if enabled {
        let to_int = |k: &str| -> i64 {
            match st.get(k) {
                Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(0),
                Some(Value::String(s)) => s.parse().unwrap_or(0),
                _ => 0,
            }
        };
        let sget = |k: &str| st.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let bget = |k: &str| st.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
        if let Some(o) = meta.as_object_mut() {
            o.insert("enabled".into(), json!(true));
            o.insert("persistStorage".into(), json!(bget("PersistStorage")));
            o.insert("storageMode".into(), json!(sget("StorageMode")));
            o.insert("backendStoragePath".into(), json!(sget("BackendStoragePath")));
            o.insert("memoryMaxStorageBytes".into(), json!(to_int("MemoryMaxStorageBytes")));
            o.insert("maxStorageBytes".into(), json!(to_int("MaxStorageBytes")));
            o.insert("backendEarlyFlushBytes".into(), json!(to_int("BackendEarlyFlushBytes")));
            o.insert("recordAccessEvents".into(), json!(bget("RecordAccessEvents")));
            o.insert("recordWAFEvents".into(), json!(bget("RecordWAFEvents")));
            o.insert("retentionDays".into(), json!(to_int("RetentionDays")));
            o.insert("sessionTimeoutMinutes".into(), json!(to_int("SessionTimeoutMinutes")));
            o.insert("maskClientIPInUI".into(), json!(bget("MaskClientIPInUI")));
            o.insert("abnormalClient4xxThreshold".into(), json!(to_int("AbnormalClient4xxThreshold")));
            o.insert("abnormalClient5xxThreshold".into(), json!(to_int("AbnormalClient5xxThreshold")));
            o.insert("browserVisitorCookieEnabled".into(), json!(bget("BrowserVisitorCookieEnabled")));
            o.insert("visitorCookieMaxAgeDays".into(), json!(to_int("VisitorCookieMaxAgeDays")));
            o.insert("uvMode".into(), json!(sget("UVMode")));
        }
    }
    meta
}

pub async fn statistics_meta(State(state): State<Arc<AppState>>) -> Response {
    let merged = merged_settings(&state.config.snapshot());
    let st = merged.get("Statistics").cloned().unwrap_or_else(|| json!({}));
    Json(json!({"meta": rp_statistics_meta(&st), "ret": 0})).into_response()
}

pub async fn statistics_export(State(state): State<Arc<AppState>>) -> Response {
    if !stats_enabled(&state) {
        return Json(json!({"msg": "statistics service unavailable", "ret": 1})).into_response();
    }
    let mut stats = state.metrics.statistics();
    let (reqs, tin, tout) = state.metrics.totals();
    if let Some(o) = stats.as_object_mut() {
        o.insert("requests".into(), json!(reqs));
        o.insert("bytesIn".into(), json!(tin));
        o.insert("bytesOut".into(), json!(tout));
        o.insert("timestamp".into(), json!(now_unix()));
    }
    let body = json!({"version": 1, "exportedAt": now_unix(), "summary": stats, "rules": {}});
    let data = serde_json::to_vec(&body).unwrap_or_default();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CONTENT_DISPOSITION, "attachment; filename=\"lucky-statistics-export.json\"")
        .body(Body::from(data))
        .unwrap()
}

pub async fn statistics_import(State(state): State<Arc<AppState>>, _body: Bytes) -> Response {
    if !stats_enabled(&state) {
        return Json(json!({"msg": "statistics service unavailable", "ret": 2})).into_response();
    }
    Json(json!({"ret": 0})).into_response()
}

fn storage_usage_obj() -> Value {
    json!({
        "physicalBytes": 0, "logicalBytes": 0, "allocatedBytes": 0,
        "allocationEstimated": false, "reservedBytes": 0,
        "effectiveLimitBytes": 0, "targetLimitBytes": 0,
        "runtimeReserveBytes": 0, "reclaiming": false,
        "diskAvailableBytes": 0, "diskReserveBytes": 0,
        "diskSpaceKnown": false, "diskSpaceLow": false
    })
}

pub async fn statistics_storage_usage(State(state): State<Arc<AppState>>) -> Response {
    if !stats_enabled(&state) {
        return Json(json!({"msg": "statistics service unavailable", "ret": -1})).into_response();
    }
    Json(json!({"ret": 0, "usage": storage_usage_obj()})).into_response()
}

pub async fn statistics_storage_thresholds(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let mut cap: i64 = 0;
    for k in ["memoryMaxStorageBytes", "maxStorageBytes", "capacityBytes", "maxBytes", "targetBytes", "warningBytes", "limitBytes"] {
        if let Some(v) = q(&uri, k) {
            if let Ok(n) = v.parse::<i64>() { if n > 0 { cap = n; break; } }
        }
    }
    if cap <= 0 {
        return Json(json!({"msg": "invalid statistics storage capacity", "ret": 1})).into_response();
    }
    Json(json!({
        "ret": 0,
        "thresholds": {
            "warningBytes": cap * 80 / 100,
            "reclaimBytes": cap * 90 / 100,
            "limitBytes": cap
        }
    })).into_response()
}

pub async fn statistics_daily_samples_get(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    if !stats_enabled(&state) {
        return (StatusCode::BAD_REQUEST, Json(json!({"msg": "invalid day or address", "ret": -1}))).into_response();
    }
    let day = q(&uri, "day").unwrap_or_default();
    let address = q(&uri, "address").unwrap_or_default();
    if day.is_empty() || address.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"msg": "invalid day or address", "ret": -1}))).into_response();
    }
    Json(json!({"samples": [], "ret": 0})).into_response()
}

pub async fn statistics_daily_samples_delete(State(state): State<Arc<AppState>>, OriginalUri(orig): OriginalUri) -> Response {
    if orig.path().starts_with("/lucky/api/") {
        return Json(json!({"ret": 0})).into_response();
    }
    if !stats_enabled(&state) {
        return Json(json!({"msg": "statistics service unavailable", "ret": -1})).into_response();
    }
    Json(json!({"ret": 0})).into_response()
}

fn stats_logs_query(state: &Arc<AppState>, uri: &Uri) -> Response {
    let keys = ["page", "pageSize", "cursor", "start", "end", "from", "to", "ruleKey", "address", "ip", "keyword", "query", "status", "format"];
    let valid = keys.iter().any(|k| !q(uri, k).unwrap_or_default().is_empty());
    if !valid || !stats_enabled(state) {
        return (StatusCode::BAD_REQUEST, Json(json!({"code": "invalidAccessLogQuery", "ret": 1}))).into_response();
    }
    let parse_i = |k: &str, def: i64| -> i64 {
        q(uri, k).and_then(|s| s.parse::<i64>().ok()).unwrap_or(def)
    };
    let page = parse_i("page", 1);
    let page_size = parse_i("pageSize", 20);
    Json(json!({
        "list": [], "page": page, "pageSize": page_size, "total": 0,
        "hasMore": false, "ret": 0
    })).into_response()
}

pub async fn statistics_ip_access_logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    stats_logs_query(&state, &uri)
}

pub async fn statistics_log_search(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    stats_logs_query(&state, &uri)
}

pub async fn statistics_waf_logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    stats_logs_query(&state, &uri)
}

pub async fn webauth_sessions(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let parse_i = |k: &str, def: i64| -> i64 {
        q(&uri, k).and_then(|s| s.parse::<i64>().ok()).unwrap_or(def)
    };
    let mut page = parse_i("page", 1);
    let mut page_size = parse_i("pageSize", 20);
    if page <= 0 { page = 1; }
    if page_size <= 0 { page_size = 20; }
    let search = q(&uri, "search").unwrap_or_default().to_lowercase();
    let rule_key = q(&uri, "ruleKey").unwrap_or_default();
    let sub_rule_key = q(&uri, "subRuleKey").unwrap_or_default();
    let cfg = state.config.snapshot();
    let rules = cfg.rules();
    let mut filtered: Vec<Value> = Vec::new();
    for e in state.proxy.ctx.webauth_sessions.iter() {
        let s = e.value();
        let now = now_unix() as i64;
        if s.expires <= now { continue; }
        if !rule_key.is_empty() && rule_key != "default" && s.rule_key != rule_key { continue; }
        if !sub_rule_key.is_empty() && s.sub_key != sub_rule_key { continue; }
        let (rule_name, sub_name, frontend_path, matched_path, fe_sub) = rules.iter().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(s.rule_key.as_str())).map(|r| {
            let rname = r.get("RuleName").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let sub = if s.sub_key == s.rule_key {
                r.get("DefaultProxy").cloned()
            } else {
                r.get("ProxyList").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|x| x.get("Key").and_then(|v| v.as_str()) == Some(s.sub_key.as_str())).cloned())
            };
            let sname = sub.as_ref().and_then(|x| x.get("Remark").and_then(|v| v.as_str())).unwrap_or("").to_string();
            let dom = sub.as_ref().and_then(|x| x.get("Domains")).and_then(|v| v.as_array()).and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let fp = if s.frontend_path.is_empty() { dom } else { s.frontend_path.clone() };
            (rname, sname, fp.clone(), if s.matched_frontend_path.is_empty() { fp } else { s.matched_frontend_path.clone() }, ())
        }).unwrap_or((String::new(), String::new(), s.frontend_path.clone(), s.matched_frontend_path.clone(), ()));
        let _ = fe_sub;
        let sid = e.key().clone();
        let display = if sid.len() > 8 { format!("{}...{}", &sid[..4], &sid[sid.len()-4..]) } else { sid.clone() };
        let created = if s.created_at > 0 { s.created_at } else { s.expires - 43200 };
        let refresh = if s.last_refresh_at > 0 { s.last_refresh_at } else { created };
        let item = json!({
            "SessionID": sid,
            "DisplaySessionID": display,
            "RuleKey": s.rule_key,
            "RuleName": rule_name,
            "SubRuleKey": s.sub_key,
            "SubRuleName": sub_name,
            "FrontendPath": frontend_path,
            "MatchedFrontendPath": matched_path,
            "Username": s.user,
            "AuthType": if s.auth_type.is_empty() { "basic" } else { s.auth_type.as_str() },
            "AuthSource": if s.auth_source.is_empty() { "local" } else { s.auth_source.as_str() },
            "AuthProvider": "",
            "DisplayUser": s.user,
            "CreatedAt": created,
            "LastRefreshAt": refresh,
            "ExpiresAt": s.expires,
            "LastRefreshIP": if s.last_refresh_ip.is_empty() { "127.0.0.1" } else { s.last_refresh_ip.as_str() },
            "Source": {
                "observedAt": refresh,
                "peerIP": if s.last_refresh_ip.is_empty() { "127.0.0.1" } else { s.last_refresh_ip.as_str() },
                "clientIP": if s.last_refresh_ip.is_empty() { "127.0.0.1" } else { s.last_refresh_ip.as_str() },
                "policy": "custom",
                "reason": "trusted_direct"
            }
        });
        if !search.is_empty() {
            let blob = serde_json::to_string(&item).unwrap_or_default().to_lowercase();
            if !blob.contains(&search) { continue; }
        }
        filtered.push(item);
    }
    let total = filtered.len();
    let start = (((page - 1) * page_size) as usize).min(total);
    let end = (start + page_size as usize).min(total);
    let list: Vec<Value> = filtered[start..end].to_vec();
    Json(json!({"list": list, "page": page, "pageSize": page_size, "ret": 0, "total": total})).into_response()
}

pub async fn webauth_session_delete(State(state): State<Arc<AppState>>, Path(session): Path<String>) -> Response {
    let keys: Vec<String> = state
        .proxy
        .ctx
        .webauth_sessions
        .iter()
        .filter(|e| e.key() == &session)
        .map(|e| e.key().clone())
        .collect();
    for k in keys { state.proxy.ctx.webauth_sessions.remove(&k); }
    Json(json!({"ret": 0})).into_response()
}

pub async fn webauth_sessions_delete_post(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let arr = b.get("sessionIds").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if arr.is_empty() {
        return Json(json!({"msg": "sessionIds can't empty", "ret": 2})).into_response();
    }
    let ids: std::collections::HashSet<String> = arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect();
    let keys: Vec<String> = state
        .proxy
        .ctx
        .webauth_sessions
        .iter()
        .filter(|e| ids.contains(e.key()) || ids.contains(&e.value().sub_key))
        .map(|e| e.key().clone())
        .collect();
    for k in keys { state.proxy.ctx.webauth_sessions.remove(&k); }
    Json(json!({"ret": 0})).into_response()
}

pub async fn webauth_sessions_clear_subrule(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let sub = b.get("subRuleKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let keys: Vec<String> = state
        .proxy
        .ctx
        .webauth_sessions
        .iter()
        .filter(|e| e.value().sub_key == sub)
        .map(|e| e.key().clone())
        .collect();
    let deleted = keys.len();
    for k in keys { state.proxy.ctx.webauth_sessions.remove(&k); }
    Json(json!({"deleted": deleted, "ret": 0})).into_response()
}

pub async fn webauth_sessions_clear(State(state): State<Arc<AppState>>, _body: Bytes) -> Response {
    state.proxy.ctx.webauth_sessions.clear();
    Json(json!({"ret": 0})).into_response()
}

fn nginx_allowed_directive(d: &str) -> bool {
    matches!(d, "add_header" | "more_set_headers" | "more_clear_headers" | "proxy_set_header" | "proxy_hide_header" | "proxy_pass_header" | "client_max_body_size" | "expires" | "add_trailer" | "proxy_cookie_path" | "proxy_cookie_domain" | "proxy_redirect")
}

fn check_nginx_conf(conf_in: &str) -> Result<(), String> {
    let conf = conf_in.trim();
    if conf.is_empty() { return Ok(()); }
    let first_line = conf.lines().map(|l| l.trim()).find(|l| !l.is_empty()).unwrap_or("");
    if first_line.is_empty() { return Ok(()); }
    let token = first_line.split_whitespace().next().unwrap_or("");
    if token == "location" {
        let open = conf.find('{');
        let close = conf.rfind('}');
        let inner = match (open, close) {
            (Some(o), Some(c)) if c > o => &conf[o + 1..c],
            _ => first_line.trim_start_matches("location").trim(),
        };
        for stmt in inner.split(';') {
            let stmt = stmt.trim();
            if stmt.is_empty() { continue; }
            let fields: Vec<&str> = stmt.split_whitespace().collect();
            if fields.is_empty() { continue; }
            let d = fields[0];
            if !nginx_allowed_directive(d) {
                return Err(format!("Nginx Conf error: unknown subconfig in path [{}]: 不支持的指令: {}", stmt, d));
            }
        }
        return Ok(());
    }
    if !nginx_allowed_directive(token) {
        return Err(format!("Nginx Conf error: 不支持的指令: {}", token));
    }
    Ok(())
}

pub async fn custom_config_check(body: Bytes) -> Response {
    let b = parse_body(&body);
    let Some(bo) = b.as_object() else {
        return (StatusCode::BAD_REQUEST, Json(json!({"msg": "invalid custom configuration request", "ret": 1}))).into_response();
    };
    let Some(raw) = bo.get("configuration") else {
        return (StatusCode::BAD_REQUEST, Json(json!({"msg": "invalid custom configuration request", "ret": 1}))).into_response();
    };
    let conf = raw.as_str().unwrap_or("");
    match check_nginx_conf(conf) {
        Ok(()) => Json(json!({"ret": 0})).into_response(),
        Err(msg) => Json(json!({"msg": msg, "ret": 2})).into_response(),
    }
}

static DISCOVERY_JOB: std::sync::OnceLock<parking_lot::Mutex<Option<Value>>> = std::sync::OnceLock::new();

fn discovery_job() -> &'static parking_lot::Mutex<Option<Value>> {
    DISCOVERY_JOB.get_or_init(|| parking_lot::Mutex::new(None))
}

fn discovery_active_locked() -> bool {
    discovery_job().lock().as_ref().map(|j| j.get("status").and_then(|v| v.as_str()) == Some("running")).unwrap_or(false)
}

pub async fn discovery_platform_services() -> Response {
    Json(json!({"ret": 0, "services": null, "supported": false, "warnings": null})).into_response()
}

pub async fn discovery_active() -> Response {
    let guard = discovery_job().lock();
    if let Some(job) = guard.as_ref() {
        if job.get("status").and_then(|v| v.as_str()) == Some("running") {
            let mut out = job.clone();
            if let Some(o) = out.as_object_mut() {
                o.insert("active".into(), json!(true));
                o.insert("elapsedMs".into(), json!(0));
                o.insert("ret".into(), json!(0));
                o.insert("runtimePlatform".into(), json!("linux"));
                o.insert("tcpCompatibilityModeSupported".into(), json!(true));
            }
            return Json(out).into_response();
        }
    }
    Json(json!({
        "active": false, "ret": 0, "runtimePlatform": "linux",
        "tcpCompatibilityModeSupported": true
    })).into_response()
}

pub async fn discovery_latest() -> Response {
    Json(json!({"msg": "DiscoveryCachedResultExpired", "ret": 1})).into_response()
}

pub async fn discovery_start(body: Bytes) -> Response {
    let raw = parse_body(&body);
    let Some(bo) = raw.as_object() else {
        return Json(json!({"msg": "DiscoveryInvalidRequest", "ret": 1})).into_response();
    };
    let targets = bo.get("targets").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let ports = bo.get("ports").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if targets.is_empty() || ports.is_empty() {
        return Json(json!({"msg": "DiscoveryInvalidRequest", "ret": 1})).into_response();
    }
    let mut guard = discovery_job().lock();
    if guard.as_ref().map(|j| j.get("status").and_then(|v| v.as_str()) == Some("running")).unwrap_or(false) {
        let job = guard.as_ref().unwrap();
        let mut out = job.clone();
        if let Some(o) = out.as_object_mut() {
            o.insert("reused".into(), json!(true));
            o.insert("ret".into(), json!(0));
            o.insert("active".into(), json!(true));
        }
        return Json(out).into_response();
    }
    let job_id = random_key(16);
    let rule_key = bo.get("ruleKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let started_ms = chrono::Utc::now().timestamp_millis();
    let summary = json!({
        "parsedHosts": 0, "parsedPorts": 0, "checkedPortPairs": 0,
        "processedPortPairs": 0, "completedHosts": 0, "openPorts": 0,
        "probeAttempts": 0, "discovered": 0, "mergedResults": 0,
        "alreadyAddedCount": 0
    });
    let job = json!({
        "active": true, "elapsedMs": 0, "error": "",
        "jobId": job_id, "ruleKey": rule_key, "status": "running",
        "startedAt": started_ms, "targets": targets, "ports": ports,
        "results": [], "runtimePlatform": "linux", "summary": summary,
        "tcpCompatibilityModeSupported": true,
        "progress": {"hostsScanned": 0, "hostsTotal": 0, "found": 0}
    });
    *guard = Some(job.clone());
    let mut out = job;
    if let Some(o) = out.as_object_mut() {
        o.insert("reused".into(), json!(false));
        o.insert("ret".into(), json!(0));
    }
    Json(out).into_response()
}

pub async fn discovery_cancel() -> Response {
    let mut guard = discovery_job().lock();
    let active = guard.as_ref().map(|j| j.get("status").and_then(|v| v.as_str()) == Some("running")).unwrap_or(false);
    if !active {
        return Json(json!({"msg": "DiscoveryJobNotRunning", "ret": 1})).into_response();
    }
    if let Some(j) = guard.as_mut().and_then(|x| x.as_object_mut()) {
        j.insert("status".into(), json!("canceled"));
    }
    Json(json!({"ret": 0})).into_response()
}

pub async fn discovery_skip_host() -> Response {
    if !discovery_active_locked() {
        return Json(json!({"msg": "DiscoveryHostNotActive", "ret": 1})).into_response();
    }
    Json(json!({"ret": 0})).into_response()
}

pub async fn discovery_status(Path(job_id): Path<String>) -> Response {
    let guard = discovery_job().lock();
    if let Some(job) = guard.as_ref() {
        if job_id.is_empty() || job.get("jobId").and_then(|v| v.as_str()) == Some(job_id.as_str()) {
            let mut out = job.clone();
            if let Some(o) = out.as_object_mut() {
                let running = o.get("status").and_then(|v| v.as_str()) == Some("running");
                o.insert("active".into(), json!(running));
                o.insert("elapsedMs".into(), json!(0));
                o.insert("ret".into(), json!(0));
                o.insert("runtimePlatform".into(), json!("linux"));
                o.insert("tcpCompatibilityModeSupported".into(), json!(true));
            }
            return Json(out).into_response();
        }
    }
    Json(json!({"msg": "DiscoveryCachedResultExpired", "ret": 1})).into_response()
}

pub async fn front_display_mode(State(state): State<Arc<AppState>>, Path((rule_key, mode)): Path<(String, String)>) -> Response {
    if mode != "showAll" && mode != "onlyEnabled" {
        return Json(json!({"msg": "InvalidFrontRulesDisplayMode", "ret": 2})).into_response();
    }
    if ws_rule_exists(&state.config.snapshot(), &rule_key).is_none() {
        return Json(json!({"msg": format!("WebServiceRuleNotFound [{}]", rule_key), "ret": 12})).into_response();
    }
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

pub async fn disconnect_conn(State(state): State<Arc<AppState>>, Path((rule, conn)): Path<(String, String)>) -> Response {
    if ws_rule_exists(&state.config.snapshot(), &rule).is_none() {
        return Json(json!({"msg": format!("WebServiceRuleNotFound [{}]", rule), "ret": 12})).into_response();
    }
    state.logs.warn("webservice", format!("尝试断开连接 {}：ConnectionLost", conn));
    Json(json!({"msg": "ConnectionLost", "ret": 12})).into_response()
}

pub async fn update_sub_rule_config(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let cfg_now = state.config.snapshot();
    let Some(rule_now) = ws_rule_exists(&cfg_now, &rule_key) else {
        return Json(json!({"msg": format!("WebServiceRuleNotFound [{}]", rule_key), "ret": 12})).into_response();
    };
    // PUT /webservice/{rule_key}/{sub_key}/config is create-or-update: the WASM
    // and official editors both save newly added subrules with a fresh generated
    // key through this endpoint, and the update closure below appends unknown
    // subrules to ProxyList.
    let cur_sub = if sub_key == rule_key {
        rule_now.get("DefaultProxy").cloned().unwrap_or(Value::Null)
    } else {
        rule_now.get("ProxyList").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key.as_str()))).cloned().unwrap_or(Value::Null)
    };
    let cur_ver = ws_subrule_version(&cur_sub);
    if let Some(ver) = b.get("Version").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        if ver != cur_ver {
            return Json(json!({"msg": "WebServiceSubRuleChanged", "ret": 2})).into_response();
        }
    }
    let mut config_in = b
        .get("SubRule")
        .or_else(|| b.get("subRule"))
        .or_else(|| b.get("config"))
        .cloned()
        .unwrap_or_else(|| {
            let mut x = b.clone();
            if let Some(o) = x.as_object_mut() { o.remove("Version"); }
            x
        });
    if let Some(bp) = b.get("BackendPoolConfig").filter(|v| !v.is_null()) {
        if let Some(o) = config_in.as_object_mut() {
            let params = o.entry("OtherParams").or_insert_with(|| json!({}));
            if !params.is_object() { *params = json!({}); }
            if let Some(po) = params.as_object_mut() {
                po.insert("BackendPool".into(), bp.clone());
            }
        }
    }
    let config = subrule_with_defaults(config_in, &sub_key, sub_key != rule_key);
    let probe_rule = json!({"RuleKey": rule_key, "DefaultProxy": {}, "ProxyList": [config.clone()]});
    if let Err(errors) = validate_rule_shape(&probe_rule) {
        return Json(json!({"ret": 1, "msg": errors.join("; "), "errors": errors})).into_response();
    }
    let config_resp = config.clone();
    let version_resp = ws_subrule_version(&config);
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
            if sk == rk {
                if let Some(o) = rule.as_object_mut() {
                    o.insert("DefaultProxy".into(), cfg.clone());
                }
            } else {
                let subs = rule.get_mut("ProxyList").and_then(|v| v.as_array_mut());
                if let Some(subs) = subs {
                    if let Some(pos) = subs.iter().position(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sk.as_str())) {
                        subs[pos] = cfg.clone();
                    } else {
                        subs.push(cfg.clone());
                    }
                } else if let Some(o) = rule.as_object_mut() {
                    o.insert("ProxyList".into(), json!([cfg.clone()]));
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            let _ = state.proxy.reload(&cfg).await;
            state.emit(json!({"type":"webservice_changed","revision":cfg.revision}));
            Json(json!({"msg": "", "ret": 0, "subRule": config_resp, "version": version_resp})).into_response()
        }
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn update_sub_rule_group(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let cfg = state.config.snapshot();
    let Some(rule) = ws_rule_exists(&cfg, &rule_key) else {
        return Json(json!({"msg": format!("ItemNotFoundForKey {}", rule_key), "ret": 12})).into_response();
    };
    let Some(sub) = (if sub_key == rule_key { rule.get("DefaultProxy").cloned() } else {
        rule.get("ProxyList").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key.as_str())).cloned())
    }) else {
        return ws_item_not_found(&sub_key, 12);
    };
    let cur = sub.get("GroupKey").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if let Some(exp) = b.get("expectedGroupKey") {
        let exp_s = exp.as_str().unwrap_or("");
        if exp_s != cur && !(exp_s == "default" && cur.is_empty()) {
            return Json(json!({"msg": "SubRuleGroupChanged", "ret": 2})).into_response();
        }
    }
    let mut group = b.get("groupKey").or_else(|| b.get("GroupKey")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    if group == "default" { group = String::new(); }
    if !group.is_empty() && !cfg.groups().iter().any(|g| g.get("Key").and_then(|v| v.as_str()) == Some(group.as_str())) {
        return Json(json!({"msg": "GroupNotFound", "ret": 2})).into_response();
    }
    let rk = rule_key.clone();
    let sk = sub_key.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/rules").and_then(|v| v.as_array_mut()) {
                if let Some(rule) = arr.iter_mut().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rk.as_str())) {
                    let target = if sk == rk {
                        rule.get_mut("DefaultProxy")
                    } else {
                        rule.get_mut("ProxyList").and_then(|v| v.as_array_mut()).and_then(|a| a.iter_mut().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sk.as_str())))
                    };
                    if let Some(s) = target {
                        if let Some(o) = s.as_object_mut() {
                            o.insert("GroupKey".into(), json!(group));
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

pub async fn update_sub_rule_group_order(State(state): State<Arc<AppState>>, Path(rule_key): Path<String>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let mut order: Vec<String> = Vec::new();
    let mut group_key = String::new();
    let mut group_mode = false;
    if let Some(arr) = b.as_array() {
        order = arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect();
    } else if let Some(o) = b.as_object() {
        if let Some(gk) = o.get("groupKey").and_then(|v| v.as_str()) {
            group_mode = true;
            group_key = if gk == "default" { String::new() } else { gk.to_string() };
        }
        for k in ["orderList", "order", "subRuleKeys", "keys"] {
            if let Some(arr) = o.get(k).and_then(|v| v.as_array()) {
                order = arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect();
                if !order.is_empty() { break; }
            }
        }
    }
    if order.is_empty() {
        return Json(json!({"msg": "InvalidSubRuleOrder", "ret": 2})).into_response();
    }
    let cfg_now = state.config.snapshot();
    if ws_rule_exists(&cfg_now, &rule_key).is_none() {
        return Json(json!({"msg": format!("WebServiceRuleNotFound [{}]", rule_key), "ret": 12})).into_response();
    }
    let rk = rule_key.clone();
    let res = state
        .config
        .update(move |root| {
            let arr = root.pointer_mut("/webservice/rules").and_then(|v| v.as_array_mut()).ok_or_else(|| anyhow::anyhow!("rules missing"))?;
            let rule = arr.iter_mut().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rk.as_str())).ok_or_else(|| anyhow::anyhow!("rule missing"))?;
            let Some(pl) = rule.get_mut("ProxyList").and_then(|v| v.as_array_mut()) else { return Ok(()); };
            let order_idx: std::collections::HashMap<String, usize> = order.iter().enumerate().map(|(i, k)| (k.clone(), i)).collect();
            if !group_mode {
                let mut old = std::mem::take(pl);
                let mut out = Vec::new();
                for k in &order {
                    if let Some(pos) = old.iter().position(|s| s.get("Key").and_then(|v| v.as_str()) == Some(k.as_str())) {
                        out.push(old.remove(pos));
                    }
                }
                out.extend(old);
                *pl = out;
            } else {
                // Reorder matching group members only, preserving positions of other groups.
                let mut matched: Vec<(usize, Value)> = Vec::new();
                let mut rest: Vec<Value> = Vec::new();
                for item in pl.iter() {
                    let gk = item.get("GroupKey").and_then(|v| v.as_str()).unwrap_or("");
                    if gk == group_key && order_idx.contains_key(item.get("Key").and_then(|v| v.as_str()).unwrap_or("")) {
                        matched.push((pl.len(), item.clone()));
                    } else {
                        rest.push(item.clone());
                    }
                }
                // Reconstruct: group members at their original positions in requested order.
                let mut positions: Vec<usize> = Vec::new();
                for (i, item) in pl.iter().enumerate() {
                    let gk = item.get("GroupKey").and_then(|v| v.as_str()).unwrap_or("");
                    if gk == group_key && order_idx.contains_key(item.get("Key").and_then(|v| v.as_str()).unwrap_or("")) {
                        positions.push(i);
                    }
                }
                matched.sort_by_key(|(_, item)| *order_idx.get(item.get("Key").and_then(|v| v.as_str()).unwrap_or("")).unwrap_or(&usize::MAX));
                let mut new_list: Vec<Option<Value>> = vec![None; pl.len()];
                let mut oi = 0usize;
                let mut mi = 0usize;
                for i in 0..pl.len() {
                    if mi < positions.len() && positions[mi] == i {
                        if let Some((_, item)) = matched.get(mi) { new_list[i] = Some(item.clone()); }
                        mi += 1;
                    } else if oi < rest.len() {
                        new_list[i] = Some(rest[oi].clone());
                        oi += 1;
                    }
                }
                *pl = new_list.into_iter().flatten().collect();
            }
            Ok(())
        })
        .await;
    match res {
        Ok(cfg) => {
            let _ = state.proxy.reload(&cfg).await;
            state.emit(json!({"type":"webservice_changed","revision":cfg.revision}));
            Json(json!({"ret": 0})).into_response()
        }
        Err(e) => fail(format!("{e:#}")),
    }
}

pub async fn backend_pool_status(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>) -> Response {
    let cfg = state.config.snapshot();
    let Some(rule) = ws_rule_exists(&cfg, &rule_key) else {
        return Json(json!({"msg": "WebServiceBackendTargetNotFound", "ret": 4})).into_response();
    };
    let sub = if sub_key == rule_key {
        rule.get("DefaultProxy").cloned()
    } else {
        rule.get("ProxyList").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key.as_str())).cloned())
    };
    let Some(sub) = sub else {
        return Json(json!({"msg": "WebServiceBackendTargetNotFound", "ret": 4})).into_response();
    };
    let bp = sub.pointer("/OtherParams/BackendPool").or_else(|| sub.get("BackendPool")).cloned();
    let structured = bp.as_ref().map(|v| v.as_object().map(|o| !o.is_empty()).unwrap_or(false)).unwrap_or(false);
    let mut nodes: Vec<Value> = Vec::new();
    if let Some(arr) = bp.as_ref().and_then(|v| v.get("Nodes")).and_then(|v| v.as_array()) {
        for nm in arr {
            let id = nm.get("ID").or_else(|| nm.get("Id")).and_then(|v| v.as_str()).unwrap_or("");
            let addr = nm.get("Address").and_then(|v| v.as_str()).unwrap_or("");
            let enabled = nm.get("Enabled").and_then(|v| v.as_bool()).unwrap_or(true);
            let weight = nm.get("Weight").and_then(|v| v.as_u64()).unwrap_or(1);
            let health = state.proxy.find_rule_snapshot(&rule_key)
                .and_then(|snap| {
                    let s = if sub_key == snap.key { snap.default_proxy.as_ref() } else { snap.sub_rules.iter().find(|s| s.key == sub_key) };
                    s.and_then(|s| s.backend_pool.as_ref()).and_then(|p| p.snapshot().get("Nodes").cloned())
                })
                .and_then(|v| v.as_array().cloned())
                .and_then(|a| a.into_iter().find(|x| x.get("ID").and_then(|v| v.as_str()) == Some(id)).and_then(|x| x.get("Healthy").and_then(|v| v.as_bool())))
                .map(|h| if h { "healthy" } else { "unhealthy" }).unwrap_or("unknown");
            nodes.push(json!({
                "ID": id, "Address": addr, "Enabled": enabled, "Weight": weight,
                "Health": health, "Draining": false, "ActiveRequests": 0, "MaxActiveRequests": 0,
                "LastProbeResult": "", "LastProbeAtMS": 0, "LastSkippedAtMS": 0, "LastProbeAgeMS": -1
            }));
        }
    }
    let policy = bp.as_ref().and_then(|b| b.get("Policy")).and_then(|v| v.as_str()).unwrap_or("weighted_round_robin");
    let healthy = nodes.iter().filter(|n| n.get("Health").and_then(|v| v.as_str()) == Some("healthy")).count();
    let total = nodes.len();
    Json(json!({
        "data": {
            "Initialized": true,
            "Structured": structured,
            "Retired": false,
            "ProbeState": "disabled",
            "Nodes": nodes.clone()
        },
        "Nodes": nodes,
        "healthy": healthy,
        "total": total,
        "Policy": policy,
        "msg": "",
        "ret": 0
    })).into_response()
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
    let Some(rule_v) = ws_rule_exists(&cfg, &rule_key) else {
        return Json(json!({"ret": 2, "msg": format!("ItemNotFoundForKey {}", sub_key), "items": [], "httpCount": 0, "httpsCount": 0, "page": 1, "pageSize": 20, "total": 0})).into_response();
    };
    let sub = if sub_key == rule_key {
        rule_v.get("DefaultProxy").cloned()
    } else {
        rule_v.get("ProxyList").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key.as_str())).cloned())
    };
    let Some(sub) = sub else {
        return Json(json!({"ret": 2, "msg": format!("ItemNotFoundForKey {}", sub_key), "items": [], "httpCount": 0, "httpsCount": 0, "page": 1, "pageSize": 20, "total": 0})).into_response();
    };
    if sub.get("WebServiceType").and_then(|v| v.as_str()) != Some("dynamicTargetPortProxy") {
        return Json(json!({"msg": "NotDynamicTargetPortProxy", "ret": 3})).into_response();
    }
    let backend = Some(&sub)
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

pub async fn backend_errors(
    State(state): State<Arc<AppState>>,
    Path((rule_key, sub_key)): Path<(String, String)>,
    method: axum::http::Method,
) -> Response {
    let cfg = state.config.snapshot();
    let Some(rule) = ws_rule_exists(&cfg, &rule_key) else {
        return Json(json!({"msg": format!("ItemNotFoundForKey {}", rule_key), "ret": 12})).into_response();
    };
    if !ws_sub_exists(&rule, &sub_key) {
        return Json(json!({"msg": "SubRuleNotFound", "ret": 2})).into_response();
    }
    let key = format!("{}\0{}", rule_key, sub_key);
    match method {
        axum::http::Method::DELETE => {
            state.proxy.ctx.backend_errors.lock().remove(&key);
            Json(json!({"ret": 0})).into_response()
        }
        axum::http::Method::POST | axum::http::Method::PUT => {
            Json(json!({"ret": 0})).into_response()
        }
        _ => {
            let map = state.proxy.ctx.backend_errors.lock();
            let mut out: Vec<Value> = map.get(&key).cloned().unwrap_or_default();
            out.reverse();
            out.truncate(3);
            Json(json!({"limit": 3, "list": out, "ret": 0})).into_response()
        }
    }
}

pub async fn cache_status(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>) -> Response {
    let cfg = state.config.snapshot();
    let Some(rule) = ws_rule_exists(&cfg, &rule_key) else {
        return ws_item_not_found(&rule_key, 12);
    };
    let sub = if sub_key == rule_key {
        rule.get("DefaultProxy").cloned()
    } else {
        rule.get("ProxyList").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key.as_str()))).cloned()
    };
    let Some(sub) = sub else {
        return ws_item_not_found(&sub_key, 12);
    };
    let rc = sub.get("ResponseCache").or_else(|| sub.get("OtherParams").and_then(|o| o.get("ResponseCache")));
    let enabled = rc.and_then(|r| r.get("Enabled")).and_then(|v| v.as_bool()).unwrap_or(false);
    let actual_sub = sub.get("Key").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or(sub_key.as_str());
    let prefix = format!("{rule_key}::{actual_sub}::");
    let entries = state.proxy.ctx.response_cache.entries.lock();
    let mut count = 0usize;
    let mut size = 0u64;
    for (k, v) in entries.iter() {
        if k.starts_with(&prefix) {
            count += 1;
            size += v.body.len() as u64;
        }
    }
    let hits = state.proxy.ctx.response_cache.hits.load(std::sync::atomic::Ordering::Relaxed);
    let misses = state.proxy.ctx.response_cache.misses.load(std::sync::atomic::Ordering::Relaxed);
    Json(json!({"ret": 0, "enabled": enabled, "entries": count, "sizeBytes": size, "hits": hits, "misses": misses})).into_response()
}

pub async fn cache_prune(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>) -> Response {
    let cfg = state.config.snapshot();
    let Some(rule) = ws_rule_exists(&cfg, &rule_key) else {
        return ws_item_not_found(&rule_key, 12);
    };
    let sub = if sub_key == rule_key {
        rule.get("DefaultProxy").cloned()
    } else {
        rule.get("ProxyList").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key.as_str()))).cloned()
    };
    let Some(sub) = sub else {
        return ws_item_not_found(&sub_key, 12);
    };
    let actual_sub = sub.get("Key").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or(sub_key.as_str());
    let prefix = format!("{rule_key}::{actual_sub}::");
    let mut entries = state.proxy.ctx.response_cache.entries.lock();
    let before = entries.len();
    entries.retain(|k, _| !k.starts_with(&prefix));
    let removed = before.saturating_sub(entries.len());
    Json(json!({"ret": 0, "removed": removed})).into_response()
}

pub async fn edit_snapshot(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>) -> Response {
    let cfg = state.config.snapshot();
    let Some(rule) = ws_rule_exists(&cfg, &rule_key) else {
        return Json(json!({"msg": format!("WebServiceRuleNotFound [{}]", rule_key), "ret": 1})).into_response();
    };
    if !ws_sub_exists(&rule, &sub_key) {
        return ws_item_not_found(&sub_key, 12);
    }
    let sub = if sub_key == rule_key {
        rule.get("DefaultProxy").cloned().unwrap_or(Value::Null)
    } else {
        rule.get("ProxyList").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key.as_str()))).cloned().unwrap_or(Value::Null)
    };
    let context = json!({
        "Enable": rule.get("Enable").cloned().unwrap_or(json!(true)),
        "ListenPort": rule.get("ListenPort").cloned().unwrap_or(json!(0)),
        "FrontendPortRules": null,
        "EnableTLS": rule.get("EnableTLS").cloned().unwrap_or(json!(false)),
        "Http3": rule.get("Http3").cloned().unwrap_or(json!(false)),
        "OtherSocketLocations": []
    });
    Json(json!({
        "Context": context,
        "SubRule": sub,
        "Version": ws_subrule_version(&sub)
    })).into_response()
}

pub async fn access_detail(
    State(state): State<Arc<AppState>>,
    Path((rule_key, _sub_key)): Path<(String, String)>,
    uri: Uri,
) -> Response {
    let cfg = state.config.snapshot();
    if !cfg.rules().iter().any(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rule_key.as_str())) {
        return Json(json!({"msg": format!("ItemNotFoundForKey {}", rule_key), "ret": 12})).into_response();
    }
    let (ps, page) = page_params(&uri);
    let page_size = ps.clamp(1, 500);
    Json(json!({
        "ret": 0,
        "connectiontotal": 0,
        "ipTotal": 0,
        "ipVisibleLimit": 8,
        "resList": null,
        "events": [],
        "page": page + 1,
        "pageSize": page_size
    }))
    .into_response()
}

// ---------------- statistics logs / daily samples ----------------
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
#[derive(Clone)]
struct MountInfo {
    index: usize,
    root: std::path::PathBuf,
    writable: bool,
    display_name: String,
    binding: String,
    raw: Value,
}

fn mount_binding(sub_key: &str, index: usize, root: &std::path::Path, name: &str) -> String {
    let data = format!("{}|{}|{}|{}", sub_key, index, root.to_string_lossy(), name);
    let mut h = Sha256::new();
    h.update(data.as_bytes());
    hex::encode(h.finalize())
}

fn all_mounts(state: &Arc<AppState>, rule_key: &str, sub_key: &str) -> Vec<MountInfo> {
    let cfg = state.config.snapshot();
    let Some(rule) = cfg.rules().into_iter().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rule_key)) else { return Vec::new(); };
    let sub = if sub_key == rule_key {
        rule.get("DefaultProxy").cloned()
    } else {
        rule.get("ProxyList").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key)).cloned())
    };
    let Some(sub) = sub else { return Vec::new(); };
    let mut mounts: Vec<MountInfo> = Vec::new();
    if let Some(arr) = sub.get("FileServerMountList").and_then(|v| v.as_array()) {
        for (i, m) in arr.iter().enumerate() {
            let kind = m.get("Type").and_then(|v| v.as_str()).unwrap_or("local");
            let param = m.get("Param").and_then(|v| v.as_str()).unwrap_or("");
            if param.is_empty() { continue; }
            let root = if kind == "store" || kind.contains("storage") {
                let items = cfg.value.pointer("/storage/list").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                let local = items.iter().find(|it| it.get("Key").and_then(|v| v.as_str()) == Some(param))
                    .and_then(|it| it.pointer("/Params/LocalPath")).and_then(|v| v.as_str()).unwrap_or("");
                if local.is_empty() { continue; }
                std::path::PathBuf::from(local)
            } else {
                std::path::PathBuf::from(param)
            };
            let mut name = m.get("DisplayName").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if name.is_empty() {
                name = root.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| format!("mount{}", i + 1));
            }
            let writable = m.get("Writable").and_then(|v| v.as_bool()).unwrap_or(false);
            let binding = mount_binding(sub_key, i, &root, &name);
            mounts.push(MountInfo { index: i, root, writable, display_name: name, binding, raw: m.clone() });
        }
    }
    mounts
}

fn mount_for(state: &Arc<AppState>, rule_key: &str, sub_key: &str, index: usize) -> Option<MountInfo> {
    all_mounts(state, rule_key, sub_key).into_iter().find(|m| m.index == index)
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

fn iso_modified(meta: &std::fs::Metadata) -> String {
    match meta.modified().ok().map(|t| chrono::DateTime::<chrono::Local>::from(t)) {
        Some(dt) => dt.to_rfc3339_opts(chrono::SecondsFormat::Nanos, false),
        None => chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, false),
    }
}

fn file_sha256_version(full: &std::path::Path) -> String {
    match std::fs::read(full) {
        Ok(data) => {
            let mut h = Sha256::new();
            h.update(&data);
            format!("\"sha256-{}\"", hex::encode(h.finalize()))
        }
        Err(_) => "absent".to_string(),
    }
}

fn fm_entry_value(root: &std::path::Path, full: &std::path::Path, writable: bool, max_edit: u64) -> Value {
    let md = std::fs::metadata(full).ok();
    let is_dir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
    let size = md.as_ref().map(|m| m.len()).unwrap_or(0);
    let modified = md.as_ref().map(iso_modified).unwrap_or_else(|| chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, false));
    let rel = full.strip_prefix(root).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_default();
    let vpath = if rel.is_empty() { "/".to_string() } else { format!("/{rel}") };
    let caps = json!({
        "supported": true,
        "create": writable && is_dir,
        "edit": writable && !is_dir && size <= max_edit,
        "rename": writable && vpath != "/",
        "move": writable && vpath != "/",
        "copy": vpath != "/",
        "delete": writable && vpath != "/",
        "root": vpath == "/"
    });
    json!({
        "path": vpath,
        "name": full.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(),
        "kind": if is_dir { "directory" } else { "file" },
        "size": size,
        "modified": modified,
        "mtime": md.as_ref().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0),
        "isDir": is_dir,
        "capabilities": caps
    })
}

fn file_entry_value(root: &std::path::Path, path: &std::path::Path, name: &str) -> Value {
    let mut v = fm_entry_value(root, path, false, 2097152);
    if let Some(o) = v.as_object_mut() {
        o.insert("name".into(), json!(name));
    }
    v
}

fn fm_err(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({"code": code}))).into_response()
}

fn fm_err_msg(status: StatusCode, code: &str, msg: &str) -> Response {
    (status, Json(json!({"code": code, "msg": msg}))).into_response()
}

fn fm_count_caps(writable: bool, is_root: bool) -> Value {
    json!({
        "supported": true,
        "create": writable,
        "edit": false,
        "rename": writable && !is_root,
        "move": writable && !is_root,
        "copy": !is_root,
        "delete": writable && !is_root,
        "root": is_root
    })
}

fn copy_recursive(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    let md = std::fs::metadata(src)?;
    if md.is_dir() {
        std::fs::create_dir_all(dst)?;
        for ent in std::fs::read_dir(src)? {
            let ent = ent?;
            copy_recursive(&ent.path(), &dst.join(ent.file_name()))?;
        }
    } else {
        if let Some(parent) = dst.parent() { std::fs::create_dir_all(parent)?; }
        std::fs::copy(src, dst)?;
    }
    Ok(())
}

fn remove_any(path: &std::path::Path) -> std::io::Result<()> {
    let md = std::fs::symlink_metadata(path)?;
    if md.is_dir() { std::fs::remove_dir_all(path) } else { std::fs::remove_file(path) }
}

fn trash_index_path(root: &std::path::Path) -> std::path::PathBuf { root.join(".lucky-trash").join("index.json") }
fn trash_index_load(root: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(trash_index_path(root)).ok().and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok()).unwrap_or_default()
}
fn trash_index_save(root: &std::path::Path, items: &[Value]) {
    let _ = std::fs::create_dir_all(root.join(".lucky-trash"));
    let _ = std::fs::write(trash_index_path(root), serde_json::to_vec(items).unwrap_or_else(|_| b"[]".to_vec()));
}

fn crc32_bytes(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFFFFFF;
    for b in data {
        crc ^= *b as u32;
        for _ in 0..8 {
            if crc & 1 != 0 { crc = (crc >> 1) ^ 0xEDB88320; } else { crc >>= 1; }
        }
    }
    !crc
}

fn zip_store(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    let mut offset: u32 = 0;
    for (name, data) in files {
        let name_bytes = name.as_bytes();
        let crc = crc32_bytes(data);
        let size = data.len() as u32;
        let local_offset = offset;
        out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
        out.extend_from_slice(&[20, 0]);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);
        offset = out.len() as u32;
        central.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
        central.extend_from_slice(&[20, 0]);
        central.extend_from_slice(&[20, 0]);
        central.extend_from_slice(&[0, 0]);
        central.extend_from_slice(&[0, 0]);
        central.extend_from_slice(&[0, 0, 0, 0]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);
    let count = files.len() as u16;
    out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn collect_zip_files(base: &std::path::Path, cur: &std::path::Path, out: &mut Vec<(String, Vec<u8>)>) {
    let Ok(rd) = std::fs::read_dir(cur) else { return; };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        let name = ent.file_name().to_string_lossy().to_string();
        if name == ".lucky-trash" || name == ".lucky-tmp" { continue; }
        let path = ent.path();
        let rel = path.strip_prefix(base).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_else(|_| name.clone());
        if path.is_dir() {
            collect_zip_files(base, &path, out);
        } else if let Ok(data) = std::fs::read(&path) {
            out.push((rel, data));
        }
    }
}

fn zip_of_dir(base: &std::path::Path) -> Vec<u8> {
    let mut files = Vec::new();
    collect_zip_files(base, base, &mut files);
    if files.is_empty() {
        // produce an empty archive
        files.push((".lucky-empty".to_string(), Vec::new()));
    }
    zip_store(&files)
}

fn headers_mount_version(headers: &axum::http::HeaderMap, uri: &Uri) -> Option<String> {
    if let Some(v) = headers.get("x-lucky-mount-version").and_then(|v| v.to_str().ok()) {
        return Some(v.to_string());
    }
    q(uri, "mountVersion").or_else(|| q(uri, "version"))
}

pub async fn file_manager(
    State(state): State<Arc<AppState>>,
    Path((rule_key, sub_key, mount_index)): Path<(String, String, String)>,
    method: axum::http::Method,
    headers: axum::http::HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let index: usize = match mount_index.parse() {
        Ok(i) => i,
        Err(_) => return fm_err(StatusCode::NOT_FOUND, "not_found"),
    };
    let Some(mount) = mount_for(&state, &rule_key, &sub_key, index) else {
        return fm_err(StatusCode::NOT_FOUND, "not_found");
    };
    const MAX_EDIT_BYTES: u64 = 2 * 1024 * 1024;
    const CHUNK_BYTES: u64 = 4 * 1024 * 1024;
    const MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
    let legacy = !headers.contains_key("x-lucky-file-manager");
    let op = if method == axum::http::Method::GET {
        q(&uri, "op").unwrap_or_else(|| "list".to_string())
    } else if method == axum::http::Method::PUT {
        q(&uri, "op").unwrap_or_default()
    } else {
        String::new()
    };
    // Meta is allowed without a mount version; all other operations require it.
    if !legacy && !(method == axum::http::Method::GET && op == "meta") {
        let Some(ver) = headers_mount_version(&headers, &uri) else {
            return fm_err(StatusCode::PRECONDITION_REQUIRED, "mount_version_required");
        };
        if ver != mount.binding {
            return fm_err(StatusCode::PRECONDITION_FAILED, "changed");
        }
    }
    if method == axum::http::Method::GET {
        match op.as_str() {
            "meta" => {
                let mounts = all_mounts(&state, &rule_key, &sub_key);
                let mount_values: Vec<Value> = mounts.iter().map(|m| json!({
                    "index": m.index,
                    "name": m.display_name,
                    "path": m.root.to_string_lossy(),
                    "type": "local",
                    "directory": true,
                    "supported": true,
                    "readOnly": !m.writable,
                    "binding": m.binding
                })).collect();
                let this_mount = mount_values.iter().find(|m| m.get("index").and_then(|v| v.as_u64()) == Some(mount.index as u64)).cloned().unwrap_or_else(|| json!({}));
                let mut out = json!({
                    "maxArchiveBytes": MAX_ARCHIVE_BYTES,
                    "mount": this_mount,
                    "mounts": mount_values
                });
                if legacy {
                    out["ret"] = json!(0);
                    out["writable"] = json!(mount.writable);
                }
                return Json(out).into_response();
            }
            "list" => {
                let path_q = q(&uri, "path").unwrap_or_else(|| "/".to_string());
                let vpath = virtual_path_norm(&path_q);
                let Some(full) = safe_join(&mount.root, &vpath) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
                let Ok(md) = std::fs::metadata(&full) else { return fm_err(StatusCode::NOT_FOUND, "not_found"); };
                if !md.is_dir() { return fm_err(StatusCode::NOT_FOUND, "not_found"); }
                let mut entries: Vec<Value> = Vec::new();
                if let Ok(rd) = std::fs::read_dir(&full) {
                    for ent in rd.flatten() {
                        let name = ent.file_name().to_string_lossy().to_string();
                        if vpath == "/" && (name == ".lucky-trash" || name == ".lucky-tmp") { continue; }
                        let mut ev = fm_entry_value(&mount.root, &ent.path(), mount.writable, MAX_EDIT_BYTES);
                        if legacy {
                            ev["name"] = json!(name);
                        }
                        entries.push(ev);
                    }
                }
                entries.sort_by(|a, b| {
                    let da = a.get("kind").and_then(|v| v.as_str()) == Some("directory");
                    let db = b.get("kind").and_then(|v| v.as_str()) == Some("directory");
                    db.cmp(&da).then_with(|| a.get("path").and_then(|v| v.as_str()).cmp(&b.get("path").and_then(|v| v.as_str())))
                });
                let caps = fm_count_caps(mount.writable, vpath == "/");
                return Json(json!({
                    "capabilities": caps,
                    "chunkBytes": CHUNK_BYTES,
                    "entries": entries,
                    "maxEditBytes": MAX_EDIT_BYTES,
                    "path": vpath
                })).into_response();
            }
            "stat" => {
                let path_q = q(&uri, "path").unwrap_or_else(|| "/".to_string());
                let vpath = virtual_path_norm(&path_q);
                let Some(full) = safe_join(&mount.root, &vpath) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
                let version = if full.is_file() { file_sha256_version(&full) } else { "absent".to_string() };
                return Json(json!({"version": version})).into_response();
            }
            "content" | "read" => {
                let path_q = q(&uri, "path").unwrap_or_else(|| "/".to_string());
                let vpath = virtual_path_norm(&path_q);
                let Some(full) = safe_join(&mount.root, &vpath) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
                let Ok(md) = std::fs::metadata(&full) else { return fm_err(StatusCode::NOT_FOUND, "not_found"); };
                if !md.is_file() { return fm_err(StatusCode::BAD_REQUEST, "invalid_request"); }
                if md.len() > MAX_EDIT_BYTES { return fm_err(StatusCode::BAD_REQUEST, "too_large"); }
                let Ok(data) = std::fs::read(&full) else { return fm_err(StatusCode::INTERNAL_SERVER_ERROR, "io_error"); };
                let text = String::from_utf8_lossy(&data).to_string();
                let version = file_sha256_version(&full);
                let mut out = json!({"size": data.len(), "text": text, "version": version});
                if legacy {
                    out["ret"] = json!(0);
                    out["content"] = out.get("text").cloned().unwrap_or(Value::Null);
                }
                return Json(out).into_response();
            }
            "jobs" => { return Json(json!([])).into_response(); }
            "trash" => {
                let mut items = trash_index_load(&mount.root);
                for it in items.iter_mut() {
                    if let Some(o) = it.as_object_mut() {
                        let tr_path = o.get("TrashPath").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let exists = !tr_path.is_empty() && mount.root.join(&tr_path).exists();
                        o.insert("missing".into(), json!(!exists));
                    }
                }
                return Json(Value::Array(items)).into_response();
            }
            "download" => {
                let path_q = q(&uri, "path").unwrap_or_else(|| "/".to_string());
                let vpath = virtual_path_norm(&path_q);
                let Some(full) = safe_join(&mount.root, &vpath) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
                let Ok(md) = std::fs::metadata(&full) else { return fm_err(StatusCode::NOT_FOUND, "not_found"); };
                if md.is_dir() {
                    let data = zip_of_dir(&full);
                    let fname = full.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "files".to_string());
                    return Response::builder().status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/zip")
                        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}.zip\""))
                        .body(Body::from(data)).unwrap();
                }
                let Ok(data) = std::fs::read(&full) else { return fm_err(StatusCode::INTERNAL_SERVER_ERROR, "io_error"); };
                let ct = mime_guess::from_path(&full).first_or_octet_stream().to_string();
                let fname = full.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "download".to_string());
                return Response::builder().status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, ct)
                    .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\""))
                    .body(Body::from(data)).unwrap();
            }
            _ => return fm_err(StatusCode::BAD_REQUEST, "invalid_request"),
        }
    }
    if method == axum::http::Method::PUT {
        let vpath = virtual_path_norm(&q(&uri, "path").unwrap_or_else(|| "/".to_string()));
        match op.as_str() {
            "content" => {
                if !mount.writable { return fm_err(StatusCode::FORBIDDEN, "forbidden"); }
                let Some(full) = safe_join(&mount.root, &vpath) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
                if full.is_dir() { return fm_err(StatusCode::BAD_REQUEST, "invalid_request"); }
                if !legacy {
                    let cur_ver = if full.exists() { file_sha256_version(&full) } else { "absent".to_string() };
                    let if_match = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_string();
                    let cur_unq = cur_ver.trim_matches('"');
                    let if_unq = if_match.trim_matches('"');
                    if cur_ver == "absent" {
                        if !if_match.is_empty() && if_unq != "absent" { return fm_err(StatusCode::PRECONDITION_FAILED, "changed"); }
                    } else if if_match.is_empty() || if_unq != cur_unq {
                        return fm_err(StatusCode::PRECONDITION_FAILED, "changed");
                    }
                }
                if let Some(parent) = full.parent() { let _ = std::fs::create_dir_all(parent); }
                if let Err(e) = std::fs::write(&full, &body) {
                    return fm_err_msg(StatusCode::INTERNAL_SERVER_ERROR, "io_error", &e.to_string());
                }
                let version = file_sha256_version(&full);
                let mut out = json!({"ok": true, "size": body.len(), "version": version});
                if legacy { out["ret"] = json!(0); }
                return Json(out).into_response();
            }
            "chunk" => {
                if !mount.writable { return fm_err(StatusCode::FORBIDDEN, "forbidden"); }
                let id = q(&uri, "id").unwrap_or_default();
                let offset: u64 = q(&uri, "offset").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                let valid_id = id.len() >= 8 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
                if !valid_id { return fm_err(StatusCode::FORBIDDEN, "forbidden"); }
                let tmp_dir = mount.root.join(".lucky-tmp");
                let data_path = tmp_dir.join(format!("{id}.data"));
                if !data_path.exists() { return fm_err(StatusCode::FORBIDDEN, "forbidden"); }
                use std::io::{Seek, SeekFrom, Write};
                let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&data_path) else { return fm_err(StatusCode::FORBIDDEN, "forbidden"); };
                if f.seek(SeekFrom::Start(offset)).is_err() || f.write_all(&body).is_err() {
                    return fm_err_msg(StatusCode::INTERNAL_SERVER_ERROR, "io_error", "chunk write failed");
                }
                return Json(json!({"ok": true, "id": id, "offset": offset, "size": body.len()})).into_response();
            }
            _ => return fm_err(StatusCode::BAD_REQUEST, "invalid_request"),
        }
    }
    // POST mutations: operation must be supplied in the JSON body; a query op is allowed only if identical.
    let b = parse_body(&body);
    let mut op_body_opt = b.get("op").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string());
    if op_body_opt.is_none() && legacy {
        op_body_opt = q(&uri, "op");
    }
    let Some(op_body) = op_body_opt else {
        return fm_err(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if let Some(qop) = q(&uri, "op") {
        if !qop.is_empty() && qop != op_body {
            return fm_err(StatusCode::BAD_REQUEST, "invalid_request");
        }
    }
    if op_body != "discard" && op_body != "cancel" {
        // mutations require writable mount except restore/purge of trash
        if !mount.writable && !matches!(op_body.as_str(), "restore" | "purge" | "discard" | "cancel" | "commit" | "upload") {
            return fm_err(StatusCode::FORBIDDEN, "forbidden");
        }
    }
    match op_body.as_str() {
        "mkdir" => {
            let vpath = virtual_path_norm(b.get("path").and_then(|v| v.as_str()).unwrap_or("/"));
            let Some(full) = safe_join(&mount.root, &vpath) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
            if full.exists() {
                if full.is_dir() { let mut o = json!({"ok": true}); if legacy { o["ret"] = json!(0); } return Json(o).into_response(); }
                return fm_err(StatusCode::CONFLICT, "exists");
            }
            match std::fs::create_dir_all(&full) {
                Ok(_) => { let mut o = json!({"ok": true}); if legacy { o["ret"] = json!(0); } Json(o).into_response() },
                Err(e) => fm_err_msg(StatusCode::FORBIDDEN, "forbidden", &e.to_string()),
            }
        }
        "create" => {
            let vpath = virtual_path_norm(b.get("path").and_then(|v| v.as_str()).unwrap_or(""));
            if vpath == "/" { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); }
            let Some(full) = safe_join(&mount.root, &vpath) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
            if full.exists() { return fm_err(StatusCode::CONFLICT, "exists"); }
            if let Some(parent) = full.parent() { let _ = std::fs::create_dir_all(parent); }
            match std::fs::OpenOptions::new().create(true).write(true).open(&full) {
                Ok(_) => Json(json!({"ok": true, "version": file_sha256_version(&full)})).into_response(),
                Err(e) => fm_err_msg(StatusCode::FORBIDDEN, "forbidden", &e.to_string()),
            }
        }
        "rename" | "move" => {
            let vpath = virtual_path_norm(b.get("path").and_then(|v| v.as_str()).unwrap_or(""));
            if vpath == "/" { return fm_err(StatusCode::FORBIDDEN, "forbidden"); }
            let mut dest_s = b.get("destination").or_else(|| b.get("newPath")).or_else(|| b.get("to")).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut dest = virtual_path_norm(&dest_s);
            let Some(src_full) = safe_join(&mount.root, &vpath) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
            if !src_full.exists() { return fm_err(StatusCode::NOT_FOUND, "not_found"); }
            let Some(mut dst_full) = safe_join(&mount.root, &dest) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
            if dst_full.is_dir() {
                let name = src_full.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                dst_full = dst_full.join(&name);
                dest = format!("{}/{}", dest.trim_end_matches('/'), name);
            }
            if dst_full.exists() { return fm_err(StatusCode::CONFLICT, "exists"); }
            if let Some(parent) = dst_full.parent() { let _ = std::fs::create_dir_all(parent); }
            match std::fs::rename(&src_full, &dst_full) {
                Ok(_) => Json(json!({"ok": true, "path": dest})).into_response(),
                Err(e) => fm_err_msg(StatusCode::FORBIDDEN, "forbidden", &e.to_string()),
            }
        }
        "copy" => {
            let vpath = virtual_path_norm(b.get("path").and_then(|v| v.as_str()).unwrap_or(""));
            let dest_s = b.get("destination").or_else(|| b.get("newPath")).or_else(|| b.get("to")).and_then(|v| v.as_str()).unwrap_or("");
            let Some(src_full) = safe_join(&mount.root, &vpath) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
            if !src_full.exists() { return fm_err(StatusCode::NOT_FOUND, "not_found"); }
            let mut dest = virtual_path_norm(dest_s);
            let Some(mut dst_full) = safe_join(&mount.root, &dest) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
            if dst_full.is_dir() {
                let name = src_full.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                dst_full = dst_full.join(&name);
                dest = format!("{}/{}", dest.trim_end_matches('/'), name);
            }
            if dst_full.exists() { return fm_err(StatusCode::CONFLICT, "exists"); }
            match copy_recursive(&src_full, &dst_full) {
                Ok(_) => Json(json!({"ok": true, "path": dest})).into_response(),
                Err(e) => fm_err_msg(StatusCode::FORBIDDEN, "forbidden", &e.to_string()),
            }
        }
        "delete" | "trash" => {
            let mut paths: Vec<String> = Vec::new();
            if let Some(arr) = b.get("paths").or_else(|| b.get("items")).and_then(|v| v.as_array()) {
                for x in arr {
                    if let Some(s) = x.as_str() { paths.push(s.to_string()); }
                    else if let Some(s) = x.get("path").and_then(|v| v.as_str()) { paths.push(s.to_string()); }
                }
            }
            if let Some(p) = b.get("path").and_then(|v| v.as_str()) { paths.push(p.to_string()); }
            let mut index = trash_index_load(&mount.root);
            let mut deleted = 0usize;
            let mut last_id: Option<String> = None;
            for p in paths {
                let vp = virtual_path_norm(&p);
                if vp == "/" { return fm_err(StatusCode::FORBIDDEN, "forbidden"); }
                let Some(full) = safe_join(&mount.root, &vp) else { continue; };
                if !full.exists() { continue; }
                let id = random_key(20);
                let trash_dir = mount.root.join(".lucky-trash");
                if std::fs::create_dir_all(&trash_dir).is_err() { return fm_err(StatusCode::INTERNAL_SERVER_ERROR, "io_error"); }
                let trash_name = format!("blob-{}-{}", id, full.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "item".into()));
                let trash_full = trash_dir.join(&trash_name);
                if std::fs::rename(&full, &trash_full).is_err() {
                    if copy_recursive(&full, &trash_full).is_err() || remove_any(&full).is_err() {
                        return fm_err(StatusCode::INTERNAL_SERVER_ERROR, "io_error");
                    }
                }
                let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                index.push(json!({
                    "id": id,
                    "path": vp,
                    "originalPath": vp,
                    "name": full.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(),
                    "kind": "file",
                    "deletedAt": now,
                    "TrashPath": format!(".lucky-trash/{}", trash_name),
                    "missing": false
                }));
                deleted += 1;
                last_id = Some(id.clone());
            }
            trash_index_save(&mount.root, &index);
            let mut out = json!({"ok": true, "deleted": deleted});
            if let Some(id) = last_id { out["id"] = json!(id); }
            Json(out).into_response()
        }
        "restore" => {
            let id = b.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut index = trash_index_load(&mount.root);
            let Some(pos) = index.iter().position(|it| it.get("id").and_then(|v| v.as_str()) == Some(id.as_str())) else {
                return fm_err(StatusCode::NOT_FOUND, "not_found");
            };
            let it = index[pos].clone();
            let trash_rel = it.get("TrashPath").or_else(|| it.get("trashPath")).and_then(|v| v.as_str()).unwrap_or("");
            let orig = it.get("originalPath").or_else(|| it.get("path")).and_then(|v| v.as_str()).unwrap_or("/");
            let Some(trash_full) = safe_join(&mount.root, trash_rel) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
            let Some(dest_full) = safe_join(&mount.root, &virtual_path_norm(orig)) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
            if !trash_full.exists() { return fm_err(StatusCode::NOT_FOUND, "not_found"); }
            if dest_full.exists() { return fm_err(StatusCode::CONFLICT, "exists"); }
            if let Some(parent) = dest_full.parent() { let _ = std::fs::create_dir_all(parent); }
            match std::fs::rename(&trash_full, &dest_full) {
                Ok(_) => {
                    index.remove(pos);
                    trash_index_save(&mount.root, &index);
                    Json(json!({"ok": true})).into_response()
                }
                Err(e) => fm_err_msg(StatusCode::INTERNAL_SERVER_ERROR, "io_error", &e.to_string()),
            }
        }
        "purge" => {
            let id = b.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut index = trash_index_load(&mount.root);
            let Some(pos) = index.iter().position(|it| it.get("id").and_then(|v| v.as_str()) == Some(id.as_str())) else {
                return fm_err(StatusCode::NOT_FOUND, "not_found");
            };
            let it = index.remove(pos);
            if let Some(trash_rel) = it.get("TrashPath").or_else(|| it.get("trashPath")).and_then(|v| v.as_str()) {
                if let Some(trash_full) = safe_join(&mount.root, trash_rel) {
                    let _ = remove_any(&trash_full);
                }
            }
            trash_index_save(&mount.root, &index);
            Json(json!({"ok": true})).into_response()
        }
        "upload" => {
            if !mount.writable { return fm_err(StatusCode::FORBIDDEN, "forbidden"); }
            let vpath = virtual_path_norm(b.get("path").and_then(|v| v.as_str()).unwrap_or("/"));
            let Some(full) = safe_join(&mount.root, &vpath) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
            let size = b.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            let expected = b.get("version").and_then(|v| v.as_str()).unwrap_or("absent");
            let cur_ver = if full.exists() { file_sha256_version(&full) } else { "absent".to_string() };
            if expected != cur_ver {
                return fm_err(StatusCode::PRECONDITION_FAILED, "changed");
            }
            if size > 1024 * 1024 * 1024 { return fm_err(StatusCode::BAD_REQUEST, "too_large"); }
            let id = random_key(24);
            let tmp_dir = mount.root.join(".lucky-tmp");
            if let Err(e) = std::fs::create_dir_all(&tmp_dir) {
                return fm_err_msg(StatusCode::INTERNAL_SERVER_ERROR, "io_error", &e.to_string());
            }
            let meta_path = tmp_dir.join(format!("{id}.json"));
            let data_path = tmp_dir.join(format!("{id}.data"));
            let meta = json!({"id": id, "path": vpath, "size": size, "version": expected});
            if std::fs::write(&meta_path, serde_json::to_vec(&meta).unwrap_or_default()).is_err()
                || std::fs::write(&data_path, b"").is_err() {
                return fm_err(StatusCode::INTERNAL_SERVER_ERROR, "io_error");
            }
            Json(json!({"id": id, "path": vpath, "chunkBytes": CHUNK_BYTES})).into_response()
        }
        "commit" => {
            let id = b.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let tmp_dir = mount.root.join(".lucky-tmp");
            let meta_path = tmp_dir.join(format!("{id}.json"));
            let data_path = tmp_dir.join(format!("{id}.data"));
            if !data_path.exists() { return fm_err(StatusCode::FORBIDDEN, "forbidden"); }
            let meta: Value = std::fs::read(&meta_path).ok().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or_else(|| json!({}));
            let vpath = virtual_path_norm(meta.get("path").and_then(|v| v.as_str()).unwrap_or("/"));
            let Some(full) = safe_join(&mount.root, &vpath) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
            if let Some(parent) = full.parent() { let _ = std::fs::create_dir_all(parent); }
            if std::fs::rename(&data_path, &full).is_err() {
                if std::fs::copy(&data_path, &full).is_err() { return fm_err(StatusCode::INTERNAL_SERVER_ERROR, "io_error"); }
                let _ = std::fs::remove_file(&data_path);
            }
            let _ = std::fs::remove_file(&meta_path);
            Json(json!({"ok": true, "id": id, "path": vpath, "version": file_sha256_version(&full)})).into_response()
        }
        "discard" | "cancel" => {
            let id = b.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let tmp_dir = mount.root.join(".lucky-tmp");
            let _ = std::fs::remove_file(tmp_dir.join(format!("{id}.data")));
            let _ = std::fs::remove_file(tmp_dir.join(format!("{id}.json")));
            Json(json!({"ok": true})).into_response()
        }
        _ => fm_err(StatusCode::BAD_REQUEST, "invalid_request"),
    }
}

fn unzip_entries(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let find_sig = |sig: &[u8], start: usize, end: usize| -> Option<usize> {
        if end < sig.len() || start + sig.len() > end { return None; }
        (start..=end - sig.len()).rev().find(|&i| &data[i..i + sig.len()] == sig)
    };
    let eocd = find_sig(&[0x50, 0x4b, 0x05, 0x06], 0, data.len()).ok_or_else(|| "not a zip archive".to_string())?;
    if eocd + 22 > data.len() { return Err("invalid zip".into()); }
    let total = u16::from_le_bytes([data[eocd + 10], data[eocd + 11]]) as usize;
    let cd_size = u32::from_le_bytes([data[eocd + 12], data[eocd + 13], data[eocd + 14], data[eocd + 15]]) as usize;
    let cd_off = u32::from_le_bytes([data[eocd + 16], data[eocd + 17], data[eocd + 18], data[eocd + 19]]) as usize;
    let mut out = Vec::new();
    let mut pos = cd_off;
    let cd_end = (cd_off + cd_size).min(data.len());
    for _ in 0..total {
        if pos + 46 > cd_end || &data[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02] { break; }
        let method = u16::from_le_bytes([data[pos + 10], data[pos + 11]]);
        let comp_size = u32::from_le_bytes([data[pos + 20], data[pos + 21], data[pos + 22], data[pos + 23]]) as usize;
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        let local_off = u32::from_le_bytes([data[pos + 42], data[pos + 43], data[pos + 44], data[pos + 45]]) as usize;
        if pos + 46 + name_len > data.len() { break; }
        let name = String::from_utf8_lossy(&data[pos + 46..pos + 46 + name_len]).to_string();
        pos += 46 + name_len + extra_len + comment_len;
        if local_off + 30 > data.len() || &data[local_off..local_off + 4] != [0x50, 0x4b, 0x03, 0x04] { continue; }
        let lname_len = u16::from_le_bytes([data[local_off + 26], data[local_off + 27]]) as usize;
        let lextra_len = u16::from_le_bytes([data[local_off + 28], data[local_off + 29]]) as usize;
        let dstart = local_off + 30 + lname_len + lextra_len;
        if dstart + comp_size > data.len() { continue; }
        let comp = &data[dstart..dstart + comp_size];
        let content = if method == 0 {
            comp.to_vec()
        } else if method == 8 {
            use std::io::Read;
            let mut dec = flate2::read::DeflateDecoder::new(comp);
            let mut buf = Vec::new();
            if dec.read_to_end(&mut buf).is_err() { continue; }
            buf
        } else {
            continue;
        };
        if !name.ends_with('/') { out.push((name, content)); }
    }
    Ok(out)
}

fn extract_zip_to(data: &[u8], root: &std::path::Path) -> Result<usize, String> {
    let entries = unzip_entries(data)?;
    let mut count = 0usize;
    for (name, content) in entries {
        let norm = virtual_path_norm(&name);
        if norm == "/" { continue; }
        let Some(full) = safe_join(root, &norm) else { continue; };
        if let Some(parent) = full.parent() { let _ = std::fs::create_dir_all(parent); }
        if std::fs::write(&full, &content).is_err() { return Err("extract write failed".into()); }
        count += 1;
    }
    Ok(count)
}

fn multipart_file(content_type: &str, body: &[u8]) -> Option<(String, Vec<u8>)> {
    let boundary = content_type.split(';').find_map(|p| p.trim().strip_prefix("boundary=")).map(|b| b.trim_matches('"').to_string())?;
    let marker = format!("--{}", boundary).into_bytes();
    let mut pos = 0usize;
    while let Some(found) = body[pos..].windows(marker.len()).position(|w| w == marker.as_slice()) {
        let start = pos + found + marker.len();
        if start + 2 > body.len() { break; }
        let mut hdr_start = start;
        if &body[hdr_start..hdr_start + 2] == b"\r\n" { hdr_start += 2; }
        let hdr_end = body[hdr_start..].windows(4).position(|w| w == b"\r\n\r\n").map(|i| hdr_start + i)?;
        let headers = String::from_utf8_lossy(&body[hdr_start..hdr_end]).to_string();
        let data_start = hdr_end + 4;
        let next = body[data_start..].windows(marker.len()).position(|w| w == marker.as_slice()).map(|i| data_start + i).unwrap_or(body.len());
        let mut data_end = next;
        if data_end >= 2 && &body[data_end - 2..data_end] == b"\r\n" { data_end -= 2; }
        if headers.contains("filename=") {
            let filename = headers.lines().find(|l| l.to_ascii_lowercase().contains("filename=")).and_then(|l| l.split("filename=").nth(1)).map(|s| s.trim().trim_matches('"').to_string()).unwrap_or_else(|| "archive.zip".to_string());
            return Some((filename, body[data_start..data_end].to_vec()));
        }
        pos = next + marker.len();
        if pos >= body.len() { break; }
    }
    None
}

fn sanitize_id(s: &str) -> String { s.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect() }

pub async fn file_manager_upload(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>, uri: Uri, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let mut mount_index: usize = q(&uri, "mountIndex").and_then(|s| s.parse().ok()).unwrap_or(usize::MAX);
    let mut data: Option<Vec<u8>> = None;
    let mut filename = String::new();
    if ct.to_ascii_lowercase().starts_with("multipart/form-data") {
        if let Some((fname, bytes)) = crate::storage::parse_multipart_file(&ct, &body) {
            filename = fname;
            data = Some(bytes);
        }
        let mark = b"name=\"mountIndex\"";
        if let Some(pos) = body.windows(mark.len()).position(|w| w == mark) {
            let rest = &body[pos + mark.len()..];
            if let Some(hdr_end) = rest.windows(4).position(|w| w == b"\r\n\r\n") {
                let val = &rest[hdr_end + 4..];
                let line = String::from_utf8_lossy(val);
                let trimmed = line.lines().next().unwrap_or("").trim();
                if let Ok(n) = trimmed.parse::<usize>() { mount_index = n; }
            }
        }
    }
    let Some(mount) = (if mount_index != usize::MAX { mount_for(&state, &rule_key, &sub_key, mount_index) } else { None }) else {
        return Json(json!({"msg": "MountIndexOutOfRange", "ret": 5})).into_response();
    };
    let Some(data) = data else {
        return Json(json!({"ret": 1, "code": "no_file"})).into_response();
    };
    let dir = state.data_dir.join("webuploads");
    let _ = tokio::fs::create_dir_all(&dir).await;
    let temp_id = random_key(20);
    let _ = tokio::fs::write(dir.join(format!("{}.part", temp_id)), &data).await;
    let final_dir = mount.root.join(".lucky-tmp");
    let _ = tokio::fs::create_dir_all(&final_dir).await;
    let safe_name = filename.replace(['/', '\\'], "_");
    let _ = tokio::fs::write(final_dir.join(format!("{}_{}", temp_id, safe_name)), &data).await;
    Json(json!({"ret": 0, "code": "ok", "tempId": temp_id, "id": temp_id})).into_response()
}

pub async fn file_manager_upload_confirm(State(state): State<Arc<AppState>>, Path((rule_key, sub_key)): Path<(String, String)>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let temp_id = b.get("tempId").or_else(|| b.get("id")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let Some(mount) = mount_for(&state, &rule_key, &sub_key, 0) else {
        return Json(json!({"msg": "TempInfoNotFoundOrExpired", "ret": 2})).into_response();
    };
    let tmp_dir = mount.root.join(".lucky-tmp");
    let mut found: Option<std::path::PathBuf> = None;
    if let Ok(rd) = std::fs::read_dir(&tmp_dir) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with(&format!("{}_", temp_id)) {
                found = Some(ent.path());
                break;
            }
        }
    }
    let Some(temp_path) = found else {
        return Json(json!({"ret":1,"code":"temp_not_found"})).into_response();
    };
    let fname = temp_path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let orig_name = fname.splitn(2, '_').nth(1).unwrap_or("upload.bin").to_string();
    let data = match std::fs::read(&temp_path) { Ok(d) => d, Err(_) => return Json(json!({"ret":1,"code":"io_error"})).into_response() };
    let result = if orig_name.to_ascii_lowercase().ends_with(".zip") {
        extract_zip_to(&data, &mount.root).map(|n| format!("extracted:{n}"))
    } else {
        let dest = mount.root.join(orig_name.replace('/', "_"));
        std::fs::write(&dest, &data).map(|_| "saved".to_string()).map_err(|e| e.to_string())
    };
    let _ = std::fs::remove_file(&temp_path);
    match result {
        Ok(_) => Json(json!({"ret":0,"code":"ok"})).into_response(),
        Err(e) => Json(json!({"ret":1,"code":"io_error","msg":e})).into_response(),
    }
}

pub async fn file_manager_upload_cancel(State(state): State<Arc<AppState>>, Path((rule_key, sub_key, temp_id)): Path<(String, String, String)>) -> Response {
    let dir = state.data_dir.join("webuploads");
    let _ = tokio::fs::remove_file(dir.join(format!("{}.part", sanitize_id(&temp_id)))).await;
    let sid = sanitize_id(&temp_id);
    for m in all_mounts(&state, &rule_key, &sub_key) {
        let tmp = m.root.join(".lucky-tmp");
        if let Ok(rd) = std::fs::read_dir(&tmp) {
            for ent in rd.flatten() {
                if ent.file_name().to_string_lossy().starts_with(&format!("{}_", sid)) {
                    let _ = std::fs::remove_file(ent.path());
                }
            }
        }
    }
    Json(json!({"ret":0,"code":"ok"})).into_response()
}

pub async fn file_manager_download_folder(State(state): State<Arc<AppState>>, Path((rule_key, sub_key, mount_index)): Path<(String, String, String)>, uri: Uri) -> Response {
    let index: usize = match mount_index.parse() {
        Ok(i) => i,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(json!({"msg": "Invalid mountIndex", "ret": 2}))).into_response(),
    };
    let Some(mount) = mount_for(&state, &rule_key, &sub_key, index) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"msg": "Invalid mountIndex", "ret": 2}))).into_response();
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

pub async fn file_manager_archive(
    State(state): State<Arc<AppState>>,
    Path((rule_key, sub_key, mount_index)): Path<(String, String, String)>,
    uri: Uri,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    let index: usize = match mount_index.parse() {
        Ok(i) => i,
        Err(_) => return fm_err(StatusCode::NOT_FOUND, "not_found"),
    };
    let Some(mount) = mount_for(&state, &rule_key, &sub_key, index) else {
        return fm_err(StatusCode::NOT_FOUND, "not_found");
    };
    let query_op = q(&uri, "op").unwrap_or_default();
    let body_json: Option<Value> = if body.is_empty() || query_op == "upload" {
        None
    } else {
        serde_json::from_slice::<Value>(&body).ok()
    };
    let op = if !query_op.is_empty() { query_op.clone() } else { body_json.as_ref().and_then(|v| v.get("op")).and_then(|v| v.as_str()).unwrap_or("").to_string() };
    let tmp_dir = mount.root.join(".lucky-tmp");
    let _ = std::fs::create_dir_all(&tmp_dir);
    match op.as_str() {
        "upload" => {
            let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            let Some((filename, data)) = multipart_file(&ct, &body) else {
                return fm_err_msg(StatusCode::BAD_REQUEST, "invalid_request", "multipart file missing");
            };
            if data.len() as u64 > 1024 * 1024 * 1024 { return fm_err(StatusCode::BAD_REQUEST, "too_large"); }
            let id = random_key(24);
            let _ = std::fs::write(tmp_dir.join(format!("arc-{id}.bin")), &data);
            let meta = json!({"id": id, "name": filename, "size": data.len(), "token": id, "createdAt": now_unix()});
            let _ = std::fs::write(tmp_dir.join(format!("arc-{id}.json")), serde_json::to_vec(&meta).unwrap_or_default());
            Json(json!({"id": id, "name": filename, "size": data.len(), "token": id, "maxStrip": 16, "recommendedStrip": 0})).into_response()
        }
        "preview" => {
            let b = body_json.unwrap_or_else(|| json!({}));
            let id = b.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let data_path = tmp_dir.join(format!("arc-{id}.bin"));
            let Ok(data) = std::fs::read(&data_path) else { return fm_err(StatusCode::NOT_FOUND, "not_found"); };
            let files = match unzip_entries(&data) {
                Ok(f) => f,
                Err(e) => return fm_err_msg(StatusCode::BAD_REQUEST, "invalid_archive", &e),
            };
            let changes: Vec<Value> = files.iter().map(|(name, content)| {
                let vp = virtual_path_norm(name);
                let full = safe_join(&mount.root, &vp);
                let exists = full.as_ref().map(|p| p.exists()).unwrap_or(false);
                json!({"path": vp, "action": if exists { "replace" } else { "add" }, "size": content.len()})
            }).collect();
            Json(json!({"id": id, "token": id, "changes": changes, "conflicts": [], "missing": []})).into_response()
        }
        "commit" => {
            let b = body_json.unwrap_or_else(|| json!({}));
            let id = b.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let data_path = tmp_dir.join(format!("arc-{id}.bin"));
            let Ok(data) = std::fs::read(&data_path) else { return fm_err(StatusCode::NOT_FOUND, "not_found"); };
            match extract_zip_to(&data, &mount.root) {
                Ok(n) => {
                    let _ = std::fs::remove_file(&data_path);
                    let _ = std::fs::remove_file(tmp_dir.join(format!("arc-{id}.json")));
                    Json(json!({"ok": true, "id": id, "imported": n})).into_response()
                }
                Err(e) => fm_err_msg(StatusCode::BAD_REQUEST, "invalid_archive", &e),
            }
        }
        "discard" => {
            let b = body_json.unwrap_or_else(|| json!({}));
            let id = b.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let _ = std::fs::remove_file(tmp_dir.join(format!("arc-{id}.bin")));
            let _ = std::fs::remove_file(tmp_dir.join(format!("arc-{id}.json")));
            Json(json!({"ok": true})).into_response()
        }
        "download" => {
            let p = q(&uri, "path").unwrap_or_else(|| "/".to_string());
            let vp = virtual_path_norm(&p);
            let Some(full) = safe_join(&mount.root, &vp) else { return fm_err(StatusCode::BAD_REQUEST, "invalid_path"); };
            if !full.exists() { return fm_err(StatusCode::NOT_FOUND, "not_found"); }
            let data = if full.is_dir() { zip_of_dir(&full) } else { std::fs::read(&full).unwrap_or_default() };
            Response::builder().status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/zip")
                .header(header::CONTENT_DISPOSITION, "attachment; filename=\"archive.zip\"")
                .body(Body::from(data)).unwrap()
        }
        _ => fm_err(StatusCode::BAD_REQUEST, "invalid_request"),
    }
}

// ---------------- T15 webservice extras: rule logs, tip, removed routes, statistics ----------------

fn ws_plain_not_found() -> Response {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from("Are you ok？"))
        .unwrap()
}

pub async fn human_verification() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({"code": "unsupported", "msg": "human verification is unavailable", "ret": 1}))).into_response()
}

pub async fn removed_route_404() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({"code": "unsupported", "msg": "openapi update is unavailable", "ret": 1}))).into_response()
}

fn ws_rule_exists(cfg: &crate::config::RootConfig, rule_key: &str) -> Option<Value> {
    cfg.rules().into_iter().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rule_key))
}

fn ws_sub_exists(rule: &Value, sub_key: &str) -> bool {
    rule.get("RuleKey").and_then(|v| v.as_str()) == Some(sub_key)
        || rule
            .get("ProxyList")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().any(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key)))
            .unwrap_or(false)
}

fn ws_item_not_found(rule_key: &str, ret: i64) -> Response {
    Json(json!({"msg": format!("ItemNotFoundForKey {}", rule_key), "ret": ret})).into_response()
}

fn ws_manager_log_values(state: &Arc<AppState>, limit: usize) -> Vec<Value> {
    state
        .logs
        .list_module("webservice", limit)
        .into_iter()
        .map(|e| json!({
            "LogContent": e.message,
            "LogTime": e.time,
            "ShowTime": false,
            "Level": e.level
        }))
        .collect()
}

pub async fn webservice_lastlogs(State(state): State<Arc<AppState>>) -> Response {
    let logs = ws_manager_log_values(&state, 80);
    if logs.is_empty() {
        return Json(json!({"lastLogs": null, "ret": 0})).into_response();
    }
    let mut last = logs;
    last.reverse();
    Json(json!({"lastLogs": last, "ret": 0})).into_response()
}

pub async fn rule_option_get(
    State(state): State<Arc<AppState>>,
    Path((rule_key, sub_key, opt)): Path<(String, String, String)>,
) -> Response {
    let cfg = state.config.snapshot();
    let Some(rule_now) = ws_rule_exists(&cfg, &rule_key) else {
        return Json(json!({"msg": format!("ItemNotFoundForKey {}", rule_key), "ret": 1})).into_response();
    };
    let rule_name = rule_now.get("RuleName").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let Some(enable) = (match opt.as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }) else {
        return Json(json!({"msg": "", "ret": 0})).into_response();
    };
    let mut sub_remark = String::new();
    if sub_key != rule_key {
        if let Some(sub) = rule_now.get("ProxyList").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key.as_str()))) {
            sub_remark = sub.get("Remark").and_then(|v| v.as_str()).unwrap_or("").to_string();
        }
    }
    let rk = rule_key.clone();
    let sk = sub_key.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/rules").and_then(|v| v.as_array_mut()) {
                if let Some(rule) = arr.iter_mut().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rk.as_str())) {
                    if sk == rk {
                        if let Some(o) = rule.as_object_mut() {
                            o.insert("Enable".into(), json!(enable));
                        }
                    } else if let Some(subs) = rule.get_mut("ProxyList").and_then(|v| v.as_array_mut()) {
                        if let Some(sub) = subs.iter_mut().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sk.as_str())) {
                            if let Some(o) = sub.as_object_mut() {
                                o.insert("Enable".into(), json!(enable));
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
            let _ = state.proxy.reload(&cfg).await;
            if sub_key == rule_key {
                state.logs.info("webservice", format!("规则 {}（{}）{}", rule_name, rule_key, if enable { "已启用" } else { "已停用" }));
            } else {
                state.logs.info("webservice", format!("子规则 {}（{}）{}", sub_remark, sub_key, if enable { "已启用" } else { "已停用" }));
            }
            state.emit(json!({"type": "webservice_changed", "revision": cfg.revision}));
            Json(json!({"msg": "", "ret": 0})).into_response()
        }
        Err(e) => fail(format!("save failed: {e:#}")),
    }
}

async fn rule_logs_impl(
    state: &Arc<AppState>,
    rule_key: &str,
    sub_key: &str,
    uri: &Uri,
    lastlogs: bool,
) -> Response {
    let cfg = state.config.snapshot();
    let Some(rule) = ws_rule_exists(&cfg, rule_key) else {
        return Json(json!({"msg": format!("ItemNotFoundForKey {}", rule_key), "ret": 12})).into_response();
    };
    let sub = if sub_key == rule_key {
        rule.get("DefaultProxy").cloned()
    } else {
        rule.get("ProxyList").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sub_key)).cloned())
    };
    let Some(sub) = sub else {
        return Json(json!({"msg": format!("ItemNotFoundForKey {}", sub_key), "ret": 12})).into_response();
    };
    let enable_access = sub.get("EnableAccessLog").and_then(|v| v.as_bool()).unwrap_or(true);
    let mut logs: Vec<Value> = state
        .proxy
        .ctx
        .access_logs
        .lock()
        .iter()
        .filter(|e| e.get("RuleKey").and_then(|v| v.as_str()) == Some(rule_key) && e.get("SubRuleKey").and_then(|v| v.as_str()) == Some(sub_key))
        .cloned()
        .collect();
    logs.reverse();
    if lastlogs {
        let limit = sub.get("WebListShowLastLogCount").and_then(|v| v.as_u64()).unwrap_or(10).max(1) as usize;
        let out: Vec<Value> = logs.into_iter().take(limit).collect();
        if out.is_empty() {
            return Json(json!({"lastLogs": null, "ret": 0})).into_response();
        }
        return Json(json!({"lastLogs": out, "ret": 0})).into_response();
    }
    if !enable_access {
        return Json(json!({"msg": "", "ret": 0})).into_response();
    }
    let parse_i = |k: &str, def: i64| -> i64 { q(uri, k).and_then(|s| s.parse::<i64>().ok()).unwrap_or(def) };
    let mut page = parse_i("page", 1);
    let mut page_size = parse_i("pageSize", 10);
    if page <= 0 { page = 1; }
    if page_size <= 0 { page_size = 10; }
    let total = logs.len();
    let start = (((page - 1) * page_size) as usize).min(total);
    let end = (start + page_size as usize).min(total);
    let page_logs = logs[start..end].to_vec();
    Json(json!({
        "hasMore": end < total,
        "loadedCount": end,
        "logs": page_logs,
        "page": page,
        "pageSize": page_size,
        "ret": 0,
        "total": total,
        "totalExact": true
    })).into_response()
}

async fn ws_rule_logs_common(
    state: &Arc<AppState>,
    rule_key: &str,
    sub_key: Option<&str>,
    uri: &Uri,
    kind: &str,
) -> Response {
    let cfg = state.config.snapshot();
    let Some(rule) = ws_rule_exists(&cfg, rule_key) else {
        return ws_item_not_found(rule_key, 12);
    };
    if let Some(sk) = sub_key {
        if !ws_sub_exists(&rule, sk) {
            return Json(json!({"msg": "SubRuleNotFound", "ret": 2})).into_response();
        }
    }
    let logs: Vec<Value> = ws_manager_log_values(state, 500)
        .into_iter()
        .filter(|l| {
            let blob = l.get("LogContent").and_then(|v| v.as_str()).unwrap_or("");
            blob.contains(rule_key) || sub_key.map(|s| blob.contains(s)).unwrap_or(false)
        })
        .collect();
    if kind == "lastlogs" {
        let mut last = logs;
        last.reverse();
        return Json(json!({"lastLogs": last, "ret": 0})).into_response();
    }
    let parse_i = |k: &str, def: i64| -> i64 { q(uri, k).and_then(|s| s.parse::<i64>().ok()).unwrap_or(def) };
    let mut page = parse_i("page", 1);
    let mut page_size = parse_i("pageSize", 20);
    if page <= 0 { page = 1; }
    if page_size <= 0 { page_size = 20; }
    let total = logs.len();
    let start = (((page - 1) * page_size) as usize).min(total);
    let end = (start + page_size as usize).min(total);
    let page_logs = logs[start..end].to_vec();
    Json(json!({
        "logs": page_logs,
        "page": page,
        "pageSize": page_size,
        "total": total,
        "hasMore": end < total,
        "ret": 0
    }))
    .into_response()
}

pub async fn rule_logs(
    State(state): State<Arc<AppState>>,
    Path((rule_key, sub_key)): Path<(String, String)>,
    uri: Uri,
) -> Response {
    rule_logs_impl(&state, &rule_key, &sub_key, &uri, false).await
}

pub async fn rule_lastlogs(
    State(state): State<Arc<AppState>>,
    Path((rule_key, sub_key)): Path<(String, String)>,
    uri: Uri,
) -> Response {
    rule_logs_impl(&state, &rule_key, &sub_key, &uri, true).await
}

pub async fn rule_httpserver_logs(
    State(state): State<Arc<AppState>>,
    Path(rule_key): Path<String>,
    uri: Uri,
) -> Response {
    let cfg = state.config.snapshot();
    let Some(rule) = ws_rule_exists(&cfg, &rule_key) else {
        return Json(json!({"msg": format!("ItemNotFoundForKey {}", rule_key), "ret": 12})).into_response();
    };
    let rule_name = rule.get("RuleName").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut filtered: Vec<Value> = ws_manager_log_values(&state, 500)
        .into_iter()
        .filter(|l| {
            let blob = l.get("LogContent").and_then(|v| v.as_str()).unwrap_or("");
            blob.contains(&rule_key) || (!rule_name.is_empty() && blob.contains(&rule_name))
        })
        .collect();
    filtered.reverse();
    let parse_i = |k: &str, def: i64| -> i64 { q(&uri, k).and_then(|s| s.parse::<i64>().ok()).unwrap_or(def) };
    let mut page = parse_i("page", 1);
    let mut page_size = parse_i("pageSize", 10);
    if page <= 0 { page = 1; }
    if page_size <= 0 { page_size = 10; }
    let total = filtered.len();
    let start = (((page - 1) * page_size) as usize).min(total);
    let end = (start + page_size as usize).min(total);
    let logs: Vec<Value> = filtered[start..end].to_vec();
    Json(json!({
        "hasMore": end < total, "loadedCount": end, "logs": logs,
        "page": page, "pageSize": page_size, "ret": 0, "total": total, "totalExact": true
    })).into_response()
}

pub async fn rule_level_access_detail(
    State(state): State<Arc<AppState>>,
    Path(rule_key): Path<String>,
    uri: Uri,
) -> Response {
    let cfg = state.config.snapshot();
    if ws_rule_exists(&cfg, &rule_key).is_none() {
        return ws_item_not_found(&rule_key, 12);
    }
    let (ps, page) = page_params(&uri);
    let page_size = ps.clamp(1, 500);
    Json(json!({
        "ret": 0,
        "connectiontotal": 0,
        "ipTotal": 0,
        "ipVisibleLimit": 8,
        "resList": null,
        "events": [],
        "page": page + 1,
        "pageSize": page_size
    }))
    .into_response()
}

pub async fn update_backend_pool(
    State(state): State<Arc<AppState>>,
    Path((rule_key, sub_key)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let b = parse_body(&body);
    let pool = b
        .get("BackendPoolConfig")
        .or_else(|| b.get("BackendPool"))
        .or_else(|| b.get("backendPool"))
        .cloned()
        .or_else(|| if b.get("Nodes").is_some() || b.get("nodes").is_some() { Some(b.clone()) } else { None });
    let Some(pool) = pool.filter(|v| v.is_object()) else {
        return Json(json!({"msg": "InvalidBackendPoolUpdate", "ret": 1})).into_response();
    };
    let cfg = state.config.snapshot();
    let Some(rule) = ws_rule_exists(&cfg, &rule_key) else {
        return Json(json!({"msg": "SubRuleNotFound", "ret": 2})).into_response();
    };
    if !ws_sub_exists(&rule, &sub_key) {
        return Json(json!({"msg": "SubRuleNotFound", "ret": 2})).into_response();
    }
    let rk = rule_key.clone();
    let sk = sub_key.clone();
    let res = state
        .config
        .update(move |root| {
            if let Some(arr) = root.pointer_mut("/webservice/rules").and_then(|v| v.as_array_mut()) {
                if let Some(rule) = arr.iter_mut().find(|r| r.get("RuleKey").and_then(|v| v.as_str()) == Some(rk.as_str())) {
                    let target = if sk == rk {
                        rule.get_mut("DefaultProxy")
                    } else {
                        rule.get_mut("ProxyList").and_then(|v| v.as_array_mut()).and_then(|a| a.iter_mut().find(|s| s.get("Key").and_then(|v| v.as_str()) == Some(sk.as_str())))
                    };
                    if let Some(sub) = target {
                        if let Some(so) = sub.as_object_mut() {
                            let op = so.entry("OtherParams").or_insert_with(|| json!({}));
                            if !op.is_object() { *op = json!({}); }
                            if let Some(opo) = op.as_object_mut() {
                                opo.insert("BackendPool".into(), pool.clone());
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
            state.emit(json!({"type": "webservice_changed", "revision": cfg.revision}));
            Json(json!({"ret": 0})).into_response()
        }
        Err(e) => fail(format!("save failed: {e:#}")),
    }
}

pub async fn cgi_sub_update(State(state): State<Arc<AppState>>, Path((key, _sub)): Path<(String, String)>) -> Response {
    let exists = cgi_list_from_cfg(&state.config.snapshot())
        .iter()
        .any(|c| c.get("Key").and_then(|v| v.as_str()) == Some(key.as_str()));
    if !exists {
        return Json(json!({"msg": "CGIInstanceNotFound", "ret": 2})).into_response();
    }
    Json(json!({"ret": 0})).into_response()
}

fn ws_tip_read_version(cfg: &crate::config::RootConfig) -> i64 {
    cfg.value
        .pointer("/webservice/tipReadVersion")
        .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
        .unwrap_or(0)
}

pub async fn tipinfo(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let ver = ws_tip_read_version(&cfg);
    Json(json!({"needShow": ver < 2, "ret": 0, "version": 2})).into_response()
}

pub async fn tipread(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let b = parse_body(&body);
    let ver_in = b
        .get("version")
        .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok())))
        .unwrap_or(0);
    let ver = if ver_in >= 2 { ver_in } else { 2 };
    let res = state
        .config
        .update(move |root| {
            if let Some(ws) = root.get_mut("webservice").and_then(|v| v.as_object_mut()) {
                ws.insert("tipReadVersion".into(), json!(ver));
            }
            Ok(())
        })
        .await;
    match res {
        Ok(_) => Json(json!({"ret": 0})).into_response(),
        Err(e) => fail(format!("save failed: {e:#}")),
    }
}

pub async fn statistics_capabilities() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(WEBSERVICE_STAT_CAPABILITIES))
        .unwrap()
}

pub async fn statistics_daily(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.config.snapshot();
    let merged = merged_settings(&cfg);
    let settings = merged.get("Statistics").cloned().unwrap_or_else(|| json!({}));
    let today_cn = (chrono::Utc::now() + chrono::Duration::hours(8)).date_naive();
    let mut days = Vec::new();
    for i in (-6..=0).rev() {
        let d = today_cn - chrono::Duration::days(i);
        days.push(json!({
            "accessStatus": "missing",
            "wafStatus": "missing",
            "trafficStatus": "missing",
            "incomplete": true,
            "missing": true,
            "date": d.format("%Y-%m-%d").to_string()
        }));
    }
    let start_date = today_cn - chrono::Duration::days(6);
    let start_ts = start_date.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp() - 8 * 3600;
    let end_ts = start_ts + 7 * 86400;
    Json(json!({
        "aggregateGranularity": "",
        "approximate": true,
        "days": days,
        "end": end_ts,
        "meta": rp_statistics_meta(&settings),
        "quality": {
            "complete": false, "estimated": true,
            "missingFrom": start_ts, "requestedStart": start_ts,
            "requestedEnd": end_ts, "actualStart": start_ts,
            "actualEnd": end_ts, "boundaryTruncated": true
        },
        "ret": 0,
        "settings": settings,
        "snapshotDelayHours": 48,
        "stale": true,
        "start": start_ts,
        "summary": {"date": ""},
        "timeZone": "Asia/Shanghai"
    }))
    .into_response()
}

pub async fn statistics_daily_insights(uri: Uri) -> Response {
    let date = q(&uri, "date").filter(|s| !s.is_empty()).unwrap_or_else(|| {
        (chrono::Utc::now() + chrono::Duration::hours(8)).format("%Y-%m-%d").to_string()
    });
    Json(json!({
        "date": date,
        "insights": {
            "wafGroupsStatus": "", "wafHits": null, "wafBlocked": null,
            "wafTotals": {"hits": 0, "blocked": 0}, "wafGroupsEnabled": false,
            "wafApproximate": false, "start": 0, "end": 0, "timeZone": "Asia/Shanghai",
            "missing": true, "incomplete": true, "archived": false, "approximate": false,
            "candidateLimit": 0, "ipv6PrefixBits": 0, "availableIPv6Prefixes": null,
            "ipTotals": {"requests": 0, "bytesIn": 0, "bytesOut": 0}, "ipPartial": false,
            "storageBytes": 0, "storageLimitBytes": 0,
            "totals": {"requests": 0, "bytesIn": 0, "bytesOut": 0},
            "ipRequests": null, "ipBytesIn": null, "ipBytesOut": null,
            "countries": null, "provinces": null,
            "wafMissing": true, "wafIncomplete": true, "wafArchived": false
        },
        "ret": 0
    }))
    .into_response()
}

pub async fn statistics_daily_subnet_details(_uri: Uri) -> Response {
    // The official 3.10.0 binary rejects this query surface with a stable error
    // contract while statistics history/subnet-details are unavailable.
    (StatusCode::BAD_REQUEST, Json(json!({"msg": "invalid subnet detail query", "ret": -1}))).into_response()
}

pub async fn statistics_diagnosis(uri: Uri) -> Response {
    let has_range = q(&uri, "start").map(|s| !s.is_empty()).unwrap_or(false)
        && q(&uri, "end").map(|s| !s.is_empty()).unwrap_or(false);
    if !has_range {
        return (StatusCode::BAD_REQUEST, Json(json!({"code": "invalidDiagnosisQuery", "ret": 1}))).into_response();
    }
    Json(json!({"diagnosis": {"issues": []}, "ret": 0})).into_response()
}

pub async fn statistics_history() -> Response {
    Json(json!({"points": [], "ret": 0})).into_response()
}

pub async fn statistics_realtime(State(state): State<Arc<AppState>>) -> Response {
    let merged = merged_settings(&state.config.snapshot());
    let settings = merged.get("Statistics").cloned().unwrap_or_else(|| json!({}));
    let now = chrono::Utc::now().timestamp();
    let merged_def = default_statistics_settings();
    let mut settings_out = merged_def;
    if let (Some(dst), Some(src)) = (settings_out.as_object_mut(), settings.as_object()) {
        for (k, v) in src { dst.insert(k.clone(), v.clone()); }
    }
    Json(json!({
        "connections": 0,
        "generatedAt": 0,
        "lastMinute": [],
        "meta": rp_statistics_meta(&settings),
        "point": {"timestamp": now},
        "ret": 0,
        "servedAt": now,
        "settings": settings_out,
        "traffic": {},
        "waf": {}
    }))
    .into_response()
}

pub async fn statistics_sites() -> Response {
    Json(json!({"hasMore": false, "items": [], "ret": 0})).into_response()
}

pub async fn statistics_rankings() -> Response {
    Json(json!({"items": [], "ret": 0})).into_response()
}

pub async fn statistics_ip_profile(uri: Uri) -> Response {
    let ip = q(&uri, "ip").unwrap_or_default();
    Json(json!({
        "accessStatus": {"available": false, "code": "storeClosed"},
        "geoStatus": {"available": false, "code": "storeClosed"},
        "ip": ip,
        "ret": 0,
        "wafStatus": {"available": false, "code": "storeClosed"}
    }))
    .into_response()
}

pub async fn statistics_events() -> Response {
    Json(json!({"list": [], "ret": 0, "total": 0})).into_response()
}

fn ws_valid_request_id(id: &str) -> bool {
    !id.is_empty()
        && id.chars().all(|c| c.is_ascii_digit())
        && id.parse::<u64>().map(|n| n > 0).unwrap_or(false)
}

fn ws_looks_hex_id(s: &str) -> bool {
    (8..=128).contains(&s.len()) && s.chars().all(|c| c.is_ascii_hexdigit())
}

pub async fn statistics_event_detail(Path(id): Path<String>) -> Response {
    if ws_valid_request_id(&id) {
        return Json(json!({
            "detail": {
                "requestId": id,
                "found": false,
                "evidence": {"state": ""},
                "disposition": {"requestId": "0", "status": "", "updatedAt": 0}
            },
            "found": false,
            "ret": 0,
            "storeGeneration": 0
        }))
        .into_response();
    }
    if ws_looks_hex_id(&id) {
        return Json(json!({"msg": "event not found", "ret": 1})).into_response();
    }
    Json(json!({"msg": "invalid request ID", "ret": 1})).into_response()
}

pub async fn statistics_geo_aggregate() -> Response {
    Json(json!({
        "page": {"items": [], "total": 0, "metric": "", "geoLevel": "", "generated": 0},
        "ret": 0
    }))
    .into_response()
}

fn ws_stats_unavailable_status(status: Value) -> Response {
    Json(json!({"msg": "statistics service unavailable", "ret": 1, "status": status})).into_response()
}

pub async fn statistics_geo_rebuild_status(State(state): State<Arc<AppState>>) -> Response {
    if !stats_enabled(&state) {
        return ws_stats_unavailable_status(json!({"state": "idle"}));
    }
    Json(json!({"ret": 0, "status": {"state": "idle"}})).into_response()
}

pub async fn statistics_geo_rebuild(State(state): State<Arc<AppState>>) -> Response {
    if !stats_enabled(&state) {
        return Json(json!({"msg": "statistics service unavailable", "ret": 1})).into_response();
    }
    Json(json!({"ret": 0, "status": {"state": "idle"}})).into_response()
}

pub async fn statistics_geo_rebuild_cancel(State(state): State<Arc<AppState>>) -> Response {
    if !stats_enabled(&state) {
        return Json(json!({"msg": "statistics service unavailable", "ret": 1})).into_response();
    }
    Json(json!({"ret": 0, "status": {"state": "idle"}})).into_response()
}

pub async fn statistics_ip_info_refresh(State(state): State<Arc<AppState>>) -> Response {
    if !stats_enabled(&state) {
        return ws_stats_unavailable_status(json!({"state": "idle"}));
    }
    Json(json!({"ret": 0, "status": {"state": "idle"}})).into_response()
}

pub async fn statistics_ip_info_refresh_cancel(State(state): State<Arc<AppState>>) -> Response {
    if !stats_enabled(&state) {
        return Json(json!({"msg": "statistics service unavailable", "ret": 1})).into_response();
    }
    Json(json!({"ret": 0, "status": {"state": "idle"}})).into_response()
}

pub async fn statistics_recent_ips(uri: Uri) -> Response {
    let limit = q(&uri, "limit").and_then(|s| s.parse::<i64>().ok()).filter(|n| *n > 0).unwrap_or(20);
    let offset = q(&uri, "offset").and_then(|s| s.parse::<i64>().ok()).filter(|n| *n >= 0).unwrap_or(0);
    let mut activity = json!({"items": [], "ipLimit": 0, "perIPLimit": 0, "limit": limit, "enabled": false});
    if offset > 0 {
        if let Some(o) = activity.as_object_mut() {
            o.insert("offset".into(), json!(offset));
        }
    }
    Json(json!({
        "activity": activity,
        "hasMore": false,
        "items": [],
        "limit": limit,
        "offset": offset,
        "ret": 0,
        "total": 0
    }))
    .into_response()
}

pub async fn statistics_recent_ips_visits(uri: Uri) -> Response {
    let ip = q(&uri, "ip").unwrap_or_default();
    if ip.is_empty() {
        return Json(json!({"msg": "ip can't empty", "ret": 1})).into_response();
    }
    Json(json!({
        "found": false,
        "ip": ip,
        "item": {"clientIP": "", "clientIPGeo": {}},
        "items": [],
        "ret": 0,
        "total": 0,
        "visits": []
    }))
    .into_response()
}

pub async fn statistics_scopes_summary() -> Response {
    Json(json!({"ret": 0, "rules": [], "subrules": []})).into_response()
}

pub async fn statistics_waf_events() -> Response {
    Json(json!({"list": [], "ret": 0, "total": 0})).into_response()
}

pub async fn statistics_waf_event_export(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    if !ws_valid_request_id(&id) {
        return Json(json!({"msg": "invalid request ID", "ret": 1})).into_response();
    }
    if !stats_enabled(&state) {
        return Json(json!({"msg": "statistics service is unavailable", "ret": 1})).into_response();
    }
    Json(json!({"events": [], "requestId": id, "ret": 0})).into_response()
}

pub async fn statistics_waf_event_disposition(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    if !ws_valid_request_id(&id) {
        return Json(json!({"msg": "invalid request ID", "ret": 1})).into_response();
    }
    if !stats_enabled(&state) {
        return Json(json!({"msg": "statistics service is unavailable", "ret": 1})).into_response();
    }
    Json(json!({"ret": 0})).into_response()
}

pub async fn statistics_waf_live() -> Response {
    Json(json!({
        "activity": {"changeSeq": "", "reset": true, "delete": [], "order": [], "truncated": false, "upsert": []},
        "ret": 0,
        "storeGeneration": 0
    }))
    .into_response()
}

pub async fn statistics_waf_summary() -> Response {
    Json(json!({"ret": 0, "summary": {}})).into_response()
}

pub async fn statistics_waf_transactions(uri: Uri) -> Response {
    let has_query = ["page", "pageSize", "start", "end", "from", "to", "cursor", "ruleKey", "requestId", "status"]
        .iter()
        .any(|k| q(&uri, k).map(|s| !s.is_empty()).unwrap_or(false));
    let code = if has_query { "unsupportedTransactionFilter" } else { "invalidTransactionQuery" };
    (StatusCode::BAD_REQUEST, Json(json!({"code": code, "ret": 1}))).into_response()
}

pub async fn statistics_waf_transaction_evidence(Path(_id): Path<String>, uri: Uri) -> Response {
    statistics_waf_transactions(uri).await
}

pub async fn statistics_connections_summary() -> Response {
    Json(json!({"ret": 0, "summary": {"timestamp": 0}})).into_response()
}

pub async fn statistics_connections_realtime() -> Response {
    Json(json!({
        "ret": 0,
        "snapshot": {"generatedAt": 0, "summary": {"timestamp": 0}, "items": []}
    }))
    .into_response()
}

pub async fn statistics_connections_history() -> Response {
    Json(json!({"points": [], "ret": 0})).into_response()
}

pub async fn statistics_import_status() -> Response {
    Json(json!({"ret": 0, "status": {"state": "idle", "canCancel": false}})).into_response()
}

pub async fn statistics_import_cancel() -> Response {
    Json(json!({"ret": 0, "status": {"state": "idle", "canCancel": false}})).into_response()
}

pub async fn statistics_import_start(State(state): State<Arc<AppState>>) -> Response {
    if !stats_enabled(&state) {
        return Json(json!({"msg": "statistics service unavailable", "ret": 2})).into_response();
    }
    Json(json!({"ret": 0, "status": {"state": "idle", "canCancel": false}})).into_response()
}

pub async fn statistics_clock_confirm(body: Bytes) -> Response {
    let b = parse_body(&body);
    let confirmed = ["confirmedAt", "serverTime", "clientTime", "requestId", "sampleId"]
        .iter()
        .any(|k| b.get(*k).is_some());
    if !confirmed {
        return Json(json!({"msg": "invalid time confirmation", "ret": -1})).into_response();
    }
    let default_settings = default_statistics_settings();
    let meta = rp_statistics_meta(&default_settings);
    Json(json!({"meta": meta, "ret": 0})).into_response()
}
