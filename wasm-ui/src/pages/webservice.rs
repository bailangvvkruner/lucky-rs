use crate::api;
use crate::pages::webservice_fields::*;
use crate::widgets::*;
use serde_json::{json, Value};
use wasm_bindgen::JsCast;
use yew::prelude::*;

async fn api_send_ok(method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
    match api::send(method, path, body).await {
        Ok(v) => {
            let ret = v.get("ret").and_then(|x| x.as_i64()).unwrap_or(0);
            if ret == 0 {
                Ok(v)
            } else {
                let msg = v
                    .get("errors")
                    .and_then(|e| e.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("; "))
                    .filter(|s| !s.is_empty())
                    .or_else(|| v.get("msg").and_then(|x| x.as_str()).map(|s| s.to_string()))
                    .unwrap_or_else(|| "保存失败".into());
                Err(msg)
            }
        }
        Err(e) => Err(e.message),
    }
}

fn ws_type_label(t: &str) -> &'static str {
    match t {
        "reverseproxy" => "反向代理",
        "dynamicTargetPortProxy" => "动态端口反代",
        "textoutput" => "文本输出",
        "redirect" => "重定向",
        "fileServer" => "文件服务",
        "SNIRouting" => "SNI 分流",
        _ => "其他",
    }
}

fn if_empty(s: String, fallback: &str) -> String {
    if s.is_empty() { fallback.to_string() } else { s }
}

#[derive(Clone, PartialEq)]
struct SubEditing {
    rule_key: String,
    is_new: bool,
    base: Value,
}

#[function_component(WebServicePage)]
pub fn webservice_page() -> Html {
    let rules = use_state(Vec::<Value>::new);
    let loading = use_state(|| true);
    let error = use_state(|| Option::<String>::None);
    let notice = use_state(|| Option::<String>::None);
    let refresh = use_state(|| 0u32);
    let query = use_state(String::new);
    let status = use_state(|| "all".to_string());

    let editing_rule = use_state(|| Option::<Value>::None);
    let rule_doc = use_state(default_rule_doc);
    let rule_tab = use_state(|| "basic".to_string());
    let rule_json = use_state(String::new);

    let editing_sub = use_state(|| Option::<SubEditing>::None);
    let sub_doc = use_state(default_sub_doc);
    let sub_tab = use_state(|| "basic".to_string());
    let sub_json = use_state(String::new);
    let sub_check = use_state(|| Option::<(bool, String)>::None);
    let sub_pool_status = use_state(|| Option::<Value>::None);

    {
        let rules = rules.clone();
        let loading = loading.clone();
        let error = error.clone();
        use_effect_with(*refresh, move |_| {
            loading.set(true);
            wasm_bindgen_futures::spawn_local(async move {
                match api::get("/webservice/rules").await {
                    Ok(v) => {
                        let ret = v.get("ret").and_then(|x| x.as_i64()).unwrap_or(0);
                        if ret != 0 {
                            error.set(Some(v.get("msg").and_then(|x| x.as_str()).unwrap_or("加载规则失败").to_string()));
                        } else {
                            let list = v.get("ruleList").and_then(|x| x.as_array()).cloned().unwrap_or_default();
                            rules.set(list);
                        }
                    }
                    Err(e) => error.set(Some(e.message)),
                }
                loading.set(false);
            });
            || ()
        });
    }

    let reload = {
        let refresh = refresh.clone();
        Callback::from(move |_| refresh.set(*refresh + 1))
    };

    let open_new_rule = {
        let editing_rule = editing_rule.clone();
        let rule_doc = rule_doc.clone();
        let rule_tab = rule_tab.clone();
        let rule_json = rule_json.clone();
        let error = error.clone();
        Callback::from(move |_| {
            let doc = default_rule_doc();
            rule_doc.set(doc.clone());
            rule_tab.set("basic".into());
            rule_json.set(pretty(&doc));
            error.set(None);
            editing_rule.set(Some(json!({})));
        })
    };

    let open_sub_new = {
        let editing_sub = editing_sub.clone();
        let sub_doc = sub_doc.clone();
        let sub_tab = sub_tab.clone();
        let sub_json = sub_json.clone();
        let sub_check = sub_check.clone();
        let sub_pool_status = sub_pool_status.clone();
        let error = error.clone();
        Callback::from(move |rule_key: String| {
            let doc = default_sub_doc();
            sub_doc.set(doc.clone());
            sub_tab.set("basic".into());
            sub_json.set(pretty(&doc));
            sub_check.set(None);
            sub_pool_status.set(None);
            error.set(None);
            editing_sub.set(Some(SubEditing { rule_key, is_new: true, base: json!({}) }));
        })
    };

    let q_lower = (*query).trim().to_lowercase();
    let st = (*status).clone();
    let filtered_rules: Vec<Value> = rules
        .iter()
        .filter(|r| json_matches(r, &q_lower) && status_matches(r, &st))
        .cloned()
        .collect();

    html! {
        <div class="page">
            { err_banner(&(*error).clone()) }
            { ok_banner(&(*notice).clone()) }
            <div class="toolbar">
                <div class="toolbar-title">
                    <h2>{"Web 服务（反向代理 / 文件服务 / 文本 / 重定向）"}</h2>
                    <p>{"规则保存后立即热更新监听端口；支持 TLS 动态 SNI 证书、HTTP/3、WebSocket、Nginx 兼容指令、后端服务器池、客户端 IP 规范化、限流与 io_uring 数据面。"}</p>
                </div>
                <div class="toolbar-actions">
                    <button class="ghost-btn" onclick={reload.clone()} disabled={*loading}>{"↻ 刷新"}</button>
                    <button class="primary-btn" onclick={open_new_rule.clone()}>{"＋ 新建规则"}</button>
                </div>
            </div>

            <div class="panel filter-panel">
                { list_filter(&query, &status, "搜索规则名称、Key、监听端口、子规则域名或上游地址…", &[("all", "全部"), ("on", "启用"), ("off", "停用")], rules.len(), filtered_rules.len()) }
            </div>
            { loading_block(*loading) }
            if filtered_rules.is_empty() && !*loading {
                <div class="panel"><div class="empty">{ if rules.is_empty() { "还没有 Web 服务规则，点击「新建规则」创建第一条监听规则。" } else { "没有符合筛选条件的 Web 服务规则。" } }</div></div>
            }
            { for filtered_rules.iter().enumerate().map(|(idx, rule)| {
                let key = jstr(rule, "RuleKey");
                let enabled = jbool(rule, "Enable", true);
                let subs = rule.get("ProxyList").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                let key_toggle = key.clone();
                let toggle_click = {
                    let error = error.clone();
                    let notice = notice.clone();
                    let refresh = refresh.clone();
                    let rule_c = (*rule).clone();
                    Callback::from(move |_| {
                        let mut r = rule_c.clone();
                        if let Some(o) = r.as_object_mut() {
                            let cur = o.get("Enable").and_then(|v| v.as_bool()).unwrap_or(true);
                            o.insert("Enable".into(), json!(!cur));
                        }
                        let k = key_toggle.clone();
                        let error = error.clone();
                        let notice = notice.clone();
                        let refresh = refresh.clone();
                        wasm_bindgen_futures::spawn_local(async move {
                            match api_send_ok("PUT", &format!("/webservice/rule/{}", api::enc(&k)), Some(r)).await {
                                Ok(_) => {
                                    notice.set(Some("规则已切换启用状态并触发热更新".into()));
                                    refresh.set(*refresh + 1);
                                }
                                Err(e) => error.set(Some(e)),
                            }
                        });
                    })
                };
                let rule_c = (*rule).clone();
                let edit_click = {
                    let editing_rule = editing_rule.clone();
                    let rule_doc = rule_doc.clone();
                    let rule_tab = rule_tab.clone();
                    let rule_json = rule_json.clone();
                    let error = error.clone();
                    Callback::from(move |_| {
                        let doc = rule_c.clone();
                        rule_doc.set(doc.clone());
                        rule_tab.set("basic".into());
                        rule_json.set(pretty(&doc));
                        error.set(None);
                        editing_rule.set(Some(rule_c.clone()));
                    })
                };
                let key_del = key.clone();
                let del_click = {
                    let error = error.clone();
                    let notice = notice.clone();
                    let refresh = refresh.clone();
                    Callback::from(move |_| {
                        let k = key_del.clone();
                        if let Some(w) = web_sys::window() {
                            if !w.confirm_with_message(&format!("确认删除规则 {k}？监听端口将被关闭。")).unwrap_or(false) {
                                return;
                            }
                        }
                        let error = error.clone();
                        let notice = notice.clone();
                        let refresh = refresh.clone();
                        wasm_bindgen_futures::spawn_local(async move {
                            match api_send_ok("DELETE", &format!("/webservice/rule/{}", api::enc(&k)), None).await {
                                Ok(_) => {
                                    notice.set(Some(format!("规则 {k} 已删除，监听器热关闭")));
                                    refresh.set(*refresh + 1);
                                }
                                Err(e) => error.set(Some(e)),
                            }
                        });
                    })
                };
                let mut tls_badges = Vec::<Html>::new();
                if jbool(rule, "EnableTLS", false) { tls_badges.push(badge("TLS", "green")); }
                if jbool(rule, "Http3", false) { tls_badges.push(badge("HTTP/3", "cyan")); }
                if !jstr(rule, "Message").is_empty() { tls_badges.push(badge("备注", "gray")); }
                if ju64(rule, "SendRateLimitEnabled") > 0 { tls_badges.push(badge("限流", "amber")); }
                let listen = format!("{}:{}", if_empty(jstr(rule, "ListenIP"), "0.0.0.0"), ju64(rule, "ListenPort"));
                html! {
                    <div class="panel rule-card">
                        <div class="rule-head">
                            <div class="rule-title">
                                <div class="rule-index">{ format!("#{}", idx + 1) }</div>
                                <div>
                                    <h3>{ if jstr(rule, "RuleName").is_empty() { "(未命名规则)".into() } else { jstr(rule, "RuleName") } }</h3>
                                    <div class="cell-sub"><span class="mono">{ key.clone() }</span>{" · "}{ jstr(rule, "Network") }{" · "}<span class="mono">{ listen }</span></div>
                                </div>
                            </div>
                            <div class="rule-meta">
                                { if enabled { badge("启用", "green") } else { badge("停用", "gray") } }
                                { for tls_badges }
                                <button class="mini-btn" onclick={toggle_click}>{ if enabled { "停用" } else { "启用" } }</button>
                                <button class="mini-btn" onclick={edit_click}>{"编辑"}</button>
                                <button class="mini-btn danger" onclick={del_click}>{"删除"}</button>
                            </div>
                        </div>
                        <div class="sub-head">
                            <span class="muted">{ format!("子规则 ({})", subs.len()) }</span>
                            <button class="mini-btn" onclick={{
                                let open_sub_new = open_sub_new.clone();
                                let key = key.clone();
                                Callback::from(move |_| open_sub_new.emit(key.clone()))
                            }}>{"＋ 添加子规则"}</button>
                        </div>
                        if subs.is_empty() {
                            <div class="empty small">{"该规则尚无子规则，流量将走默认代理。"}</div>
                        } else {
                            <div class="table-wrap">
                                <table class="table compact">
                                    <thead><tr>
                                        <th>{"子规则"}</th><th>{"类型 / 特性"}</th><th>{"状态"}</th><th>{"后端 / 目标地址"}</th><th>{"前端地址"}</th><th>{"操作"}</th>
                                    </tr></thead>
                                    <tbody>
                                        { for subs.iter().map(|sub| {
                                            let skey = jstr(sub, "Key");
                                            let wst = jstr(sub, "WebServiceType");
                                            let slocs = {
                                                let l = sub.get("Locations").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
                                                if !l.is_empty() { l }
                                                else if wst == "textoutput" || wst == "redirect" { jstr(sub, "CustomOutputText") }
                                                else if wst == "dynamicTargetPortProxy" {
                                                    format!("{}:{{targetPort}}", sub.pointer("/DynamicTargetPortProxy/BackendIP").and_then(|v| v.as_str()).unwrap_or(""))
                                                } else { String::new() }
                                            };
                                            let sdoms = sub.get("Domains").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
                                            let mut feats = Vec::<Html>::new();
                                            if !jstr(sub, "NginxConf").trim().is_empty() { feats.push(badge("Nginx", "purple")); }
                                            if sub.pointer("/OtherParams/BackendPool").map(|v| v.is_object()).unwrap_or(false) { feats.push(badge("后端池", "cyan")); }
                                            if jstr(sub, "ClientIPMode") == "custom" { feats.push(badge("自定义IP", "amber")); }
                                            if sub.pointer("/OtherParams/WebAuth").and_then(|v| v.as_bool()).unwrap_or(false) { feats.push(badge("WebAuth", "blue")); }
                                            if jbool(sub, "EnableBasicAuth", false) { feats.push(badge("Auth", "green")); }
                                            if jbool(sub, "DisableHTTP3", false) { feats.push(badge("禁用H3", "gray")); }
                                            let rule_key_edit = key.clone();
                                            let sub_c = (*sub).clone();
                                            let edit_sub = {
                                                let editing_sub = editing_sub.clone();
                                                let sub_doc = sub_doc.clone();
                                                let sub_tab = sub_tab.clone();
                                                let sub_json = sub_json.clone();
                                                let sub_check = sub_check.clone();
                                                let sub_pool_status = sub_pool_status.clone();
                                                let error = error.clone();
                                                Callback::from(move |_| {
                                                    let doc = sub_c.clone();
                                                    sub_doc.set(doc.clone());
                                                    sub_tab.set("basic".into());
                                                    sub_json.set(pretty(&doc));
                                                    sub_check.set(None);
                                                    sub_pool_status.set(None);
                                                    error.set(None);
                                                    editing_sub.set(Some(SubEditing { rule_key: rule_key_edit.clone(), is_new: false, base: sub_c.clone() }));
                                                })
                                            };
                                            let del_sub = {
                                                let error = error.clone();
                                                let notice = notice.clone();
                                                let refresh = refresh.clone();
                                                let rk = key.clone();
                                                let sk = skey.clone();
                                                Callback::from(move |_| {
                                                    if let Some(w) = web_sys::window() {
                                                        if !w.confirm_with_message(&format!("确认删除子规则 {sk}？")).unwrap_or(false) {
                                                            return;
                                                        }
                                                    }
                                                    let rk = rk.clone();
                                                    let sk = sk.clone();
                                                    let error = error.clone();
                                                    let notice = notice.clone();
                                                    let refresh = refresh.clone();
                                                    wasm_bindgen_futures::spawn_local(async move {
                                                        match api_send_ok("DELETE", &format!("/webservice/{}/{}/config", api::enc(&rk), api::enc(&sk)), None).await {
                                                            Ok(_) => {
                                                                notice.set(Some(format!("子规则 {sk} 已删除")));
                                                                refresh.set(*refresh + 1);
                                                            }
                                                            Err(e) => error.set(Some(e)),
                                                        }
                                                    });
                                                })
                                            };
                                            html! {
                                                <tr>
                                                    <td>
                                                        <div class="cell-main">{ if jstr(sub, "Remark").is_empty() { skey.clone() } else { jstr(sub, "Remark") } }</div>
                                                        <div class="cell-sub mono">{ skey }</div>
                                                    </td>
                                                    <td>
                                                        <div>{ badge(ws_type_label(&wst), "blue") }</div>
                                                        if !feats.is_empty() {
                                                            <div class="feature-badges">{ for feats }</div>
                                                        }
                                                    </td>
                                                    <td>{ if jbool(sub, "Enable", true) { badge("启用", "green") } else { badge("停用", "gray") } }</td>
                                                    <td class="mono small-text">{ shorten(&slocs, 42) }</td>
                                                    <td class="mono small-text">{ shorten(&sdoms, 28) }</td>
                                                    <td class="actions">
                                                        <button class="mini-btn" onclick={edit_sub}>{"编辑"}</button>
                                                        <button class="mini-btn danger" onclick={del_sub}>{"删除"}</button>
                                                    </td>
                                                </tr>
                                            }
                                        }) }
                                    </tbody>
                                </table>
                            </div>
                        }
                    </div>
                }
            }) }

            { match (*editing_rule).clone() {
                Some(_) => render_rule_modal(editing_rule.clone(), rule_doc.clone(), rule_tab.clone(), rule_json.clone(), refresh.clone(), notice.clone(), error.clone()),
                None => Html::default(),
            } }
            { match (*editing_sub).clone() {
                Some(se) => render_sub_modal(
                    se,
                    editing_sub.clone(),
                    sub_doc.clone(),
                    sub_tab.clone(),
                    sub_json.clone(),
                    sub_check.clone(),
                    sub_pool_status.clone(),
                    refresh.clone(),
                    notice.clone(),
                    error.clone(),
                ),
                None => Html::default(),
            } }
        </div>
    }
}

// -------------------- rule drawer --------------------

fn render_rule_modal(
    editing_rule: UseStateHandle<Option<Value>>,
    rule_doc: UseStateHandle<Value>,
    rule_tab: UseStateHandle<String>,
    rule_json: UseStateHandle<String>,
    refresh: UseStateHandle<u32>,
    notice: UseStateHandle<Option<String>>,
    error: UseStateHandle<Option<String>>,
) -> Html {
    let base = (*editing_rule).clone().unwrap_or_else(|| json!({}));
    let is_new = jstr(&base, "RuleKey").is_empty();
    let title = if is_new { "新建 Web 服务规则".to_string() } else { format!("编辑规则 · {}", jstr(&base, "RuleName")) };
    let on_close = Callback::from({
        let editing_rule = editing_rule.clone();
        move |_| editing_rule.set(None)
    });

    let switch_tab = {
        let rule_tab = rule_tab.clone();
        let rule_doc = rule_doc.clone();
        let rule_json = rule_json.clone();
        let error = error.clone();
        Callback::from(move |target: &'static str| {
            let cur = (*rule_tab).clone();
            if cur == target {
                return;
            }
            if cur == "json" {
                match parse_json::<Value>(&rule_json, "规则") {
                    Ok(v) if v.is_object() => {
                        rule_doc.set(v);
                        rule_tab.set(target.to_string());
                    }
                    Ok(_) => error.set(Some("规则 JSON 必须是对象".into())),
                    Err(e) => error.set(Some(e)),
                }
            } else {
                if target == "json" {
                    rule_json.set(pretty(&*rule_doc));
                }
                rule_tab.set(target.to_string());
            }
        })
    };

    let save = {
        let editing_rule = editing_rule.clone();
        let rule_doc = rule_doc.clone();
        let rule_tab = rule_tab.clone();
        let rule_json = rule_json.clone();
        let refresh = refresh.clone();
        let notice = notice.clone();
        let error = error.clone();
        let base = base.clone();
        Callback::from(move |_| {
            let key_from_base = jstr(&base, "RuleKey");
            let is_new = key_from_base.is_empty();
            let mut value = if (*rule_tab) == "json" {
                match parse_json::<Value>(&rule_json, "规则") {
                    Ok(v) if v.is_object() => v,
                    Ok(_) => { error.set(Some("规则 JSON 必须是对象".into())); return; }
                    Err(e) => { error.set(Some(e)); return; }
                }
            } else {
                (*rule_doc).clone()
            };
            sanitize_lines(&mut value);
            let key = if is_new { jstr(&value, "RuleKey") } else { key_from_base.clone() };
            let path = if is_new { "/webservice/rules".to_string() } else { format!("/webservice/rule/{}", api::enc(&key)) };
            let method = if is_new { "POST" } else { "PUT" };
            let editing_rule = editing_rule.clone();
            let notice = notice.clone();
            let error = error.clone();
            let refresh = refresh.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api_send_ok(method, &path, Some(value)).await {
                    Ok(v) => {
                        let saved_key = v.get("ruleKey").and_then(|x| x.as_str()).unwrap_or(&key).to_string();
                        notice.set(Some(format!("规则已保存并热更新：{saved_key}")));
                        editing_rule.set(None);
                        refresh.set(*refresh + 1);
                    }
                    Err(e) => error.set(Some(e)),
                }
            });
        })
    };

    let tab = (*rule_tab).clone();
    let tab_btn = |id: &'static str, label: &'static str| -> Html {
        let sw = switch_tab.clone();
        html! {
            <button class={classes!("tab-btn", (tab == id).then_some("active"))} onclick={Callback::from(move |_| sw.emit(id))}>{ label }</button>
        }
    };

    html! {
        <Modal title={title} wide=true on_close={on_close}>
            <div class="tab-row scoped-tabs">
                { tab_btn("basic", "基础") }
                { tab_btn("perf", "性能与限流") }
                { tab_btn("auth", "全局认证 / 展示") }
                { tab_btn("json", "JSON") }
            </div>
            { if let Some(e) = (*error).clone() { html!{ <div class="banner-inline banner-error">{ e }</div> } } else { Html::default() } }
            if tab == "json" {
                <div class="field full">
                    <span>{"完整规则 JSON（可直接编辑 ProxyList 子规则等所有字段；切换回表单会解析校验）"}</span>
                    <textarea class="input textarea mono code-editor" rows="22" value={(*rule_json).clone()} oninput={{
                        let rule_json = rule_json.clone();
                        Callback::from(move |e: web_sys::InputEvent| {
                            if let Some(el) = e.target().and_then(|t| t.dyn_into::<web_sys::HtmlTextAreaElement>().ok()) {
                                rule_json.set(el.value());
                            }
                        })
                    }} />
                </div>
            } else if tab == "basic" {
                { section("监听与基础") }
                <div class="form-grid">
                    <label class="field"><span>{"规则 Key（新建时可留空自动生成）"}</span>
                        <input class="input mono" disabled={!is_new} value={get_str(&rule_doc, &["RuleKey"])} oninput={{
                            let doc = rule_doc.clone();
                            Callback::from(move |e: InputEvent| {
                                let s = input_value_event(&e);
                                let mut d = (*doc).clone();
                                set_path(&mut d, &["RuleKey"], json!(s));
                                doc.set(d);
                            })
                        }} />
                    </label>
                    { text_field(rule_doc.clone(), &["RuleName"], "规则名称", "例如 我的博客", false) }
                    { select_field(rule_doc.clone(), &["Network"], "监听网络", &[("tcp4", "tcp4"), ("tcp6", "tcp6"), ("udp4", "udp4"), ("udp6", "udp6")], "tcp4", false) }
                    { text_field(rule_doc.clone(), &["ListenIP"], "监听 IP（留空表示全部）", "0.0.0.0", false) }
                    { num_field(rule_doc.clone(), &["ListenPort"], "监听端口", 8080, 1, 65535, false) }
                    { select_num_field(rule_doc.clone(), &["TLSMinVersion"], "最低 TLS 版本", &[(0, "自动 / 默认"), (1, "TLS 1.0"), (2, "TLS 1.2"), (3, "TLS 1.3")], 2, false) }
                    { check_field(rule_doc.clone(), &["Enable"], "启用规则", true, false) }
                    { check_field(rule_doc.clone(), &["EnableTLS"], "启用 TLS / HTTPS 监听", false, false) }
                    { check_field(rule_doc.clone(), &["Http3"], "启用 HTTP/3 (QUIC)", false, false) }
                    { check_field(rule_doc.clone(), &["AutoOptionsFirewall"], "自动配置防火墙", true, false) }
                    { check_field(rule_doc.clone(), &["DisableStatistics"], "禁用统计", false, false) }
                    { text_field(rule_doc.clone(), &["Message"], "备注 / Message", "可选备注", true) }
                </div>
                { section("ECH / 加密 ClientHello") }
                <div class="form-grid">
                    { check_field(rule_doc.clone(), &["ECH"], "启用 ECH", false, true) }
                    { text_field(rule_doc.clone(), &["ECHDomain"], "ECH 域名", "example.com", false) }
                    { text_field(rule_doc.clone(), &["ECHConfigList"], "ECHConfigList", "", false) }
                    { textarea_field(rule_doc.clone(), &["ECDHPrivateKey"], "ECDH 私钥", 3, true, "", true) }
                </div>
                { hint("规则级限流、404/WAF 封禁阈值、日志级别与前端端口变量映射在「性能与限流」标签；子规则在保存规则后添加或编辑。") }
            } else if tab == "perf" {
                { section("安全阈值与请求限制") }
                <div class="form-grid">
                    { num_field(rule_doc.clone(), &["MaxHeaderKBytes"], "最大请求头大小（KB，32-10240）", 32, 32, 10240, false) }
                    { num_field(rule_doc.clone(), &["MaxContinuous404Count"], "单 IP 连续 404 封禁阈值（0 关闭，1-9 按 10 计）", 0, 0, 99, false) }
                    { num_field(rule_doc.clone(), &["MaxCorazaInterceptionCount"], "单 IP WAF 拦截封禁阈值（0 关闭）", 0, 0, 99, false) }
                    { num_field(rule_doc.clone(), &["SingleIPConnectionsLimit"], "单 IP 最大并发连接数（需启用）", 0, 0, 1024, false) }
                    { check_field(rule_doc.clone(), &["SingleIPConnectionsLimitEnabled"], "启用单 IP 并发连接限制", false, true) }
                </div>
                { section("全规则带宽限速（字节/秒，0 表示不限制）") }
                <div class="form-grid">
                    { check_field(rule_doc.clone(), &["SendRateLimitEnabled"], "启用规则发送限速", false, false) }
                    { num_field(rule_doc.clone(), &["SendRateLimit"], "规则发送限速", 0, 0, 1000000, false) }
                    { check_field(rule_doc.clone(), &["ReceRateLimitEnabled"], "启用规则接收限速", false, false) }
                    { num_field(rule_doc.clone(), &["ReceRateLimit"], "规则接收限速", 0, 0, 1000000, false) }
                    { check_field(rule_doc.clone(), &["SingleConnSendRateLimitEnabled"], "启用单连接发送限速", false, false) }
                    { num_field(rule_doc.clone(), &["SingleConnSendRateLimit"], "单连接发送限速", 0, 0, 1000000, false) }
                    { check_field(rule_doc.clone(), &["SingleConnReceRateLimitEnabled"], "启用单连接接收限速", false, false) }
                    { num_field(rule_doc.clone(), &["SingleConnReceRateLimit"], "单连接接收限速", 0, 0, 1000000, false) }
                    { check_field(rule_doc.clone(), &["SingleIPSendRateLimitEnabled"], "启用单 IP 发送限速", false, false) }
                    { num_field(rule_doc.clone(), &["SingleIPSendRateLimit"], "单 IP 发送限速", 0, 0, 1000000, false) }
                    { check_field(rule_doc.clone(), &["SingleIPReceRateLimitEnabled"], "启用单 IP 接收限速", false, false) }
                    { num_field(rule_doc.clone(), &["SingleIPReceRateLimit"], "单 IP 接收限速", 0, 0, 1000000, false) }
                </div>
                { section("日志、WAF 与诊断") }
                <div class="form-grid">
                    { select_field(rule_doc.clone(), &["LogLevel"], "日志级别", &[("debug", "debug"), ("info", "info"), ("warn", "warn"), ("error", "error")], "info", false) }
                    { select_field(rule_doc.clone(), &["DiaglogShowMode"], "诊断日志显示模式", &[("diy", "自定义"), ("all", "全部"), ("off", "关闭")], "diy", false) }
                    { text_field(rule_doc.clone(), &["CorazaWAFInstance"], "Coraza WAF 实例 Key", "", false) }
                    { text_field(rule_doc.clone(), &["IPFilterRule"], "IP 过滤规则名（disable 表示关闭）", "disable", false) }
                </div>
            } else if tab == "auth" {
                { section("规则全局认证") }
                <div class="form-grid">
                    { textarea_field(rule_doc.clone(), &["GlobalBasicAuthUserList"], "全局 Basic Auth 用户列表（每行 user:pass 或 user:password）", 3, true, "", true) }
                    { check_field(rule_doc.clone(), &["GlobalAllowAllThirdAuthUsers"], "允许全部第三方认证用户", false, false) }
                    { check_field(rule_doc.clone(), &["GlobalAllowThirdUserSkipTwoFA"], "第三方用户跳过二次验证", false, false) }
                </div>
                <div class="hint">{"GlobalThirdAuthLoginUserList 与 GlobalLocalAuthLoginUserList 为结构化数组，可在 JSON 标签内精确编辑。"}</div>
                { section("前端展示") }
                <div class="form-grid">
                    { select_field(rule_doc.clone(), &["FrontRuleListDisplay"], "前端规则列表展示", &[("showAll", "显示全部"), ("hideDisabled", "隐藏停用"), ("onlyEnabled", "仅显示启用")], "showAll", false) }
                </div>
                { textarea_field(rule_doc.clone(), &["OtherParams", "FrontendPortVariableRules"], "域名端口变量映射（每行 pattern = port 或 {变量}；留空使用监听端口）", 4, true, "*.example.com = 443\nadmin.example.com = {STUN_管理入口_PORT}", true) }
            }
            <div class="modal-actions">
                <button class="ghost-btn" onclick={Callback::from({ let editing_rule = editing_rule.clone(); move |_| editing_rule.set(None) })}>{"取消"}</button>
                <button class="primary-btn" onclick={save}>{ if is_new { "创建规则" } else { "保存并热更新" } }</button>
            </div>
        </Modal>
    }
}

// -------------------- subrule drawer --------------------

fn render_sub_modal(
    se: SubEditing,
    editing_sub: UseStateHandle<Option<SubEditing>>,
    sub_doc: UseStateHandle<Value>,
    sub_tab: UseStateHandle<String>,
    sub_json: UseStateHandle<String>,
    sub_check: UseStateHandle<Option<(bool, String)>>,
    sub_pool_status: UseStateHandle<Option<Value>>,
    refresh: UseStateHandle<u32>,
    notice: UseStateHandle<Option<String>>,
    error: UseStateHandle<Option<String>>,
) -> Html {
    let title = if se.is_new { "添加子规则".to_string() } else { format!("编辑子规则 · {}", if_empty(jstr(&se.base, "Remark"), &jstr(&se.base, "Key"))) };
    let on_close = Callback::from({
        let editing_sub = editing_sub.clone();
        move |_| editing_sub.set(None)
    });

    let switch_tab = {
        let sub_tab = sub_tab.clone();
        let sub_doc = sub_doc.clone();
        let sub_json = sub_json.clone();
        let error = error.clone();
        Callback::from(move |target: &'static str| {
            let cur = (*sub_tab).clone();
            if cur == target {
                return;
            }
            if cur == "json" {
                match parse_json::<Value>(&sub_json, "子规则") {
                    Ok(v) if v.is_object() => {
                        sub_doc.set(v);
                        sub_tab.set(target.to_string());
                    }
                    Ok(_) => error.set(Some("子规则 JSON 必须是对象".into())),
                    Err(e) => error.set(Some(e)),
                }
            } else {
                if target == "json" {
                    sub_json.set(pretty(&*sub_doc));
                }
                sub_tab.set(target.to_string());
            }
        })
    };

    let save = {
        let editing_sub = editing_sub.clone();
        let sub_doc = sub_doc.clone();
        let sub_tab = sub_tab.clone();
        let sub_json = sub_json.clone();
        let refresh = refresh.clone();
        let notice = notice.clone();
        let error = error.clone();
        let rule_key = se.rule_key.clone();
        Callback::from(move |_| {
            let mut value = if (*sub_tab) == "json" {
                match parse_json::<Value>(&sub_json, "子规则") {
                    Ok(v) if v.is_object() => v,
                    Ok(_) => { error.set(Some("子规则 JSON 必须是对象".into())); return; }
                    Err(e) => { error.set(Some(e)); return; }
                }
            } else {
                (*sub_doc).clone()
            };
            sanitize_lines(&mut value);
            let skey = {
                let k = jstr(&value, "Key").trim().to_string();
                if k.is_empty() {
                    let nk = gen_key("sub");
                    if let Some(o) = value.as_object_mut() {
                        o.insert("Key".into(), json!(nk));
                    }
                    nk
                } else {
                    k
                }
            };
            let path = format!("/webservice/{}/{}/config", api::enc(&rule_key), api::enc(&skey));
            let editing_sub = editing_sub.clone();
            let notice = notice.clone();
            let error = error.clone();
            let refresh = refresh.clone();
            let payload = json!({ "SubRule": value });
            wasm_bindgen_futures::spawn_local(async move {
                match api_send_ok("PUT", &path, Some(payload)).await {
                    Ok(_) => {
                        notice.set(Some(format!("子规则 {skey} 已保存，监听路由即时生效")));
                        editing_sub.set(None);
                        refresh.set(*refresh + 1);
                    }
                    Err(e) => error.set(Some(e)),
                }
            });
        })
    };

    let check_nginx = {
        let sub_doc = sub_doc.clone();
        let sub_check = sub_check.clone();
        let error = error.clone();
        Callback::from(move |_| {
            let src = get_str(&sub_doc, &["NginxConf"]);
            let sub_check = sub_check.clone();
            let error = error.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send("POST", "/webservice/custom-configuration/check", Some(json!({ "configuration": src }))).await {
                    Ok(v) => {
                        let errors = v.get("errors").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).map(|s| s.to_string()).collect::<Vec<_>>()).unwrap_or_default();
                        let valid = v.get("valid").and_then(|x| x.as_bool()).unwrap_or(errors.is_empty());
                        let msg = if valid { "Nginx 配置语法校验通过".to_string() } else if errors.is_empty() { "Nginx 配置语法错误".to_string() } else { errors.join("; ") };
                        sub_check.set(Some((valid, msg)));
                    }
                    Err(e) => error.set(Some(e.message)),
                }
            });
        })
    };

    let wst = {
        let w = get_str(&sub_doc, &["WebServiceType"]);
        if w.is_empty() { "reverseproxy".to_string() } else { w }
    };
    let client_ip_mode = {
        let m = get_str(&sub_doc, &["ClientIPMode"]);
        if m.is_empty() { "global".to_string() } else { m }
    };
    let tab = (*sub_tab).clone();
    let tab_btn = |id: &'static str, label: &'static str| -> Html {
        let sw = switch_tab.clone();
        html! {
            <button class={classes!("tab-btn", (tab == id).then_some("active"))} onclick={Callback::from(move |_| sw.emit(id))}>{ label }</button>
        }
    };
    let rule_key = se.rule_key.clone();
    let sub_key_display = get_str(&sub_doc, &["Key"]);

    html! {
        <Modal title={title} wide=true on_close={on_close}>
            <div class="tab-row scoped-tabs">
                { tab_btn("basic", "基础与路由") }
                { tab_btn("proxy", "反向代理 / Nginx") }
                { tab_btn("client", "客户端 IP / 访问控制") }
                { tab_btn("auth", "认证 / 安全 / WebAuth") }
                { tab_btn("perf", "性能 / 日志 / 超时") }
                { tab_btn("pool", "后端池") }
                { tab_btn("json", "JSON") }
            </div>
            { if let Some(e) = (*error).clone() { html!{ <div class="banner-inline banner-error">{ e }</div> } } else { Html::default() } }

            if tab == "json" {
                <div class="field full">
                    <span>{"子规则完整 JSON（所有字段均可直接编辑）"}</span>
                    <textarea class="input textarea mono code-editor" rows="22" value={(*sub_json).clone()} oninput={{
                        let sub_json = sub_json.clone();
                        Callback::from(move |e: web_sys::InputEvent| {
                            if let Some(el) = e.target().and_then(|t| t.dyn_into::<web_sys::HtmlTextAreaElement>().ok()) {
                                sub_json.set(el.value());
                            }
                        })
                    }} />
                </div>
            } else if tab == "basic" {
                { section("标识与类型") }
                <div class="form-grid">
                    <label class="field"><span>{"子规则 Key"}</span>
                        <input class="input mono" disabled={!se.is_new} value={sub_key_display.clone()} oninput={{
                            let doc = sub_doc.clone();
                            Callback::from(move |e: InputEvent| {
                                let s = input_value_event(&e);
                                let mut d = (*doc).clone();
                                set_path(&mut d, &["Key"], json!(s));
                                doc.set(d);
                            })
                        }} />
                    </label>
                    { text_field(sub_doc.clone(), &["Remark"], "备注名称", "例如 API 反向代理", false) }
                    { select_field(sub_doc.clone(), &["WebServiceType"], "服务类型", &[
                        ("reverseproxy", "反向代理 (reverseproxy)"),
                        ("dynamicTargetPortProxy", "动态端口反代 (dynamicTargetPortProxy)"),
                        ("textoutput", "文本输出 (textoutput)"),
                        ("redirect", "重定向 / URL 跳转 (redirect)"),
                        ("fileServer", "文件服务 (fileServer)"),
                        ("SNIRouting", "SNI 分流 (SNIRouting)")
                    ], "reverseproxy", false) }
                    { text_field(sub_doc.clone(), &["GroupKey"], "分组 Key（可选）", "", false) }
                    { check_field(sub_doc.clone(), &["Enable"], "启用子规则", true, false) }
                    { check_field(sub_doc.clone(), &["DisplayInFrontendList"], "在前端列表展示", true, false) }
                </div>
                { section("前端地址 Domains") }
                <div class="form-grid">
                    { textarea_lines_field(sub_doc.clone(), &["Domains"], "前端地址（每行一个，可带路径；* 表示全部；动态端口支持 {targetPort} 模板）", 3, "example.com\n*.example.com/api", true) }
                </div>
                { hint("Domains 支持域名、泛域名、域名+路径前缀，以及 dynamicTargetPortProxy 的 {targetPort} 模板（如 8080-lan.example.com:1234 或 *.example.com:{targetPort}）。") }
                if wst == "reverseproxy" || wst == "dynamicTargetPortProxy" || wst == "SNIRouting" {
                    { section("后端上游 Locations") }
                    <div class="form-grid">
                        { textarea_lines_field(sub_doc.clone(), &["Locations"], if wst == "SNIRouting" { "SNI 上游地址（每行一个 host:port）" } else { "上游地址（每行一个，例如 http://127.0.0.1:8080；支持 https:// 与 unix socket）" }, 3, "http://127.0.0.1:8080", true) }
                    </div>
                    if wst == "SNIRouting" {
                        { hint("SNI 分流需要主规则开启 TLS；请求按 SNI 域名匹配子规则后透传到上游 TLS 服务。") }
                    }
                    if wst == "dynamicTargetPortProxy" {
                        { section("动态端口反代 DynamicTargetPortProxy") }
                        <div class="form-grid">
                            { text_field(sub_doc.clone(), &["DynamicTargetPortProxy", "BackendIP"], "固定后端 IP", "10.0.0.8", false) }
                            { text_field(sub_doc.clone(), &["DynamicTargetPortProxy", "AllowedPorts"], "允许端口范围（逗号分隔，如 8080,9000-9100）", "8080,9000-9100", false) }
                        </div>
                        { hint("当请求域名匹配前端模板时提取 {targetPort} 并反代到固定后端 IP 的同端口；首次访问自动检测 http/https 与 Host 模式并缓存到运行时内存。") }
                    }
                }
                if wst == "textoutput" {
                    { section("文本输出") }
                    <div class="form-grid">
                        { textarea_field(sub_doc.clone(), &["CustomOutputText"], "输出文本内容（支持变量 {ClientIP} / {RemoteIP} / {time}）", 5, true, "hello {ClientIP}", true) }
                        { text_field(sub_doc.clone(), &["OtherParams", "CustomOutputContentType"], "Content-Type", "text/plain; charset=utf-8", false) }
                        { num_field(sub_doc.clone(), &["OtherParams", "CustomOutputStatusCode"], "HTTP 状态码", 200, 200, 599, false) }
                    </div>
                }
                if wst == "redirect" {
                    { section("重定向") }
                    <div class="form-grid">
                        { textarea_field(sub_doc.clone(), &["CustomOutputText"], "重定向目标 URL 模板（支持 $request_uri 等变量）", 4, true, "https://new.example.com$request_uri", true) }
                        { select_field(sub_doc.clone(), &["OtherParams", "RedirectType"], "重定向状态码", &[("301", "301 永久重定向"), ("302", "302 临时重定向"), ("307", "307 临时重定向（保持方法）"), ("308", "308 永久重定向（保持方法）")], "307", false) }
                    </div>
                }
                if wst == "fileServer" {
                    { section("文件服务") }
                    <div class="form-grid">
                        { check_field(sub_doc.clone(), &["FileServerShowDir"], "允许浏览目录", true, false) }
                        { textarea_field(sub_doc.clone(), &["FileServerIndexNames"], "索引文件名（换行分隔）", 2, true, "index.html\nindex.htm", false) }
                        { textarea_field(sub_doc.clone(), &["FileServerHideFiles"], "隐藏文件模式（换行/逗号分隔）", 2, true, "", false) }
                        { textarea_field(sub_doc.clone(), &["FileServerForbiddenPaths"], "禁止访问路径（每行一个）", 2, true, "", false) }
                        { check_field(sub_doc.clone(), &["CustomRobotTxt"], "自定义 robots.txt", false, false) }
                    </div>
                    if get_bool(&sub_doc, &["CustomRobotTxt"], false) {
                        { textarea_field(sub_doc.clone(), &["RobotTxt"], "robots.txt 内容", 3, true, "", true) }
                    }
                    { render_mounts_editor(sub_doc.clone()) }
                }
                { section("文本 / 重定向 HTTP 响应头与跨域") }
                <div class="form-grid">
                    { text_field(sub_doc.clone(), &["OtherParams", "CustomOutputContentType"], "默认响应 Content-Type", "text/plain; charset=utf-8", false) }
                    { num_field(sub_doc.clone(), &["OtherParams", "CustomOutputStatusCode"], "默认响应状态码", 200, 200, 599, false) }
                    { check_field(sub_doc.clone(), &["EnableCrossDomain"], "启用 CORS 跨域响应", false, false) }
                    { text_field(sub_doc.clone(), &["CustomCrossDomain"], "自定义 Access-Control-Allow-Origin", "*", false) }
                    { text_field(sub_doc.clone(), &["CustomCrossMethods"], "自定义允许方法", "GET,POST,OPTIONS", false) }
                    { check_field(sub_doc.clone(), &["DisableHTTP3"], "对该子规则禁用 HTTP/3（不发送 Alt-Svc）", false, false) }
                </div>
            } else if tab == "proxy" {
                { section("反向代理行为") }
                <div class="form-grid">
                    { check_field(sub_doc.clone(), &["UseTargetHost"], "转发时使用上游目标 Host（UseTargetHost）", false, false) }
                    { check_field(sub_doc.clone(), &["LocationInsecureSkipVerify"], "忽略上游 HTTPS 证书校验", true, false) }
                    { check_field(sub_doc.clone(), &["EasyLucky"], "启用 EasyLucky 请求头处理（X-Real-IP / X-Forwarded-*）", true, false) }
                    { check_field(sub_doc.clone(), &["DisableKeepAlives"], "禁用上游长连接（每次请求新建连接）", false, false) }
                    { check_field(sub_doc.clone(), &["DisableLongConnection"], "禁用客户端长连接", false, false) }
                    { check_field(sub_doc.clone(), &["DisableCompression"], "禁用响应压缩转发", false, false) }
                    { check_field(sub_doc.clone(), &["GRPCSecureConnection"], "gRPC 安全连接（HTTP/2 over TLS）", false, false) }
                    { check_field(sub_doc.clone(), &["OtherParams", "BackendHTTP2"], "后端使用 HTTP/2", false, false) }
                    { check_field(sub_doc.clone(), &["AutoProxyLocation"], "自动改写上游 Location / Refresh 响应头", false, false) }
                    { check_field(sub_doc.clone(), &["AutoProxyLocationWithoutSameHost"], "改写时忽略同 Host 判断", false, false) }
                </div>
                { section("后端 SNI / 代理 / 协议") }
                <div class="form-grid">
                    { select_field(sub_doc.clone(), &["OtherParams", "BackendSNIMode"], "后端 SNI 模式", &[("default", "默认（使用目标主机名）"), ("custom", "自定义 SNI 主机名")], "default", false) }
                    { text_field(sub_doc.clone(), &["OtherParams", "BackendSNIName"], "自定义后端 SNI 名称", "", false) }
                    { text_field(sub_doc.clone(), &["ProxyType"], "上游代理类型（遗留）", "", false) }
                    { text_field(sub_doc.clone(), &["ProxyAddr"], "上游代理地址（遗留）", "", false) }
                    { text_field(sub_doc.clone(), &["ProxyUser"], "上游代理用户名", "", false) }
                    { password_field(sub_doc.clone(), &["ProxyPassword"], "上游代理密码", "", false) }
                    { check_field(sub_doc.clone(), &["OtherParams", "ProxyProtocolV2"], "追加 ProxyProtocolV2 协议头（TCP 转发 / 上游代理）", true, false) }
                    { check_field(sub_doc.clone(), &["OtherParams", "CacheBodyOnlyPath"], "缓存时仅按路径忽略查询参数", false, false) }
                    { text_field(sub_doc.clone(), &["CertificateSyncToken"], "证书同步 Token", "", false) }
                    { text_field(sub_doc.clone(), &["OtherParams", "SpeedTestFrontSource"], "测速前端资源来源（可选）", "https://cdn.66666.host/homebox/", false) }
                </div>
                { section("出站 HTTP 代理（HttpClientProxy*）") }
                <div class="form-grid">
                    { select_field(sub_doc.clone(), &["OtherParams", "HttpClientProxyType"], "出站代理类型", &[("", "不使用代理"), ("http", "HTTP 代理"), ("https", "HTTPS 代理"), ("socks5", "SOCKS5 代理")], "", false) }
                    { text_field(sub_doc.clone(), &["OtherParams", "HttpClientProxyAddr"], "出站代理地址", "http://127.0.0.1:7890", false) }
                    { text_field(sub_doc.clone(), &["OtherParams", "HttpClientProxyUser"], "出站代理用户名", "", false) }
                    { password_field(sub_doc.clone(), &["OtherParams", "HttpClientProxyPassword"], "出站代理密码", "", false) }
                </div>
                { section("Nginx 兼容配置 NginxConf") }
                <div class="field full">
                    <span>{"支持 proxy_set_header / proxy_hide_header / add_header / proxy_redirect / proxy_ssl_server_name / location 等；变量 $host、$request_uri、$status、$upstream_http_* 等。"}</span>
                    <textarea class="input textarea mono code-editor" rows="10" value={get_str(&sub_doc, &["NginxConf"])} placeholder="proxy_set_header X-Real-IP $remote_addr;&#10;location /api { proxy_set_header X-Env prod; }" oninput={{
                        let doc = sub_doc.clone();
                        let check = sub_check.clone();
                        Callback::from(move |e: InputEvent| {
                            let s = input_value_event(&e);
                            let mut d = (*doc).clone();
                            set_path(&mut d, &["NginxConf"], json!(s));
                            check.set(None);
                            doc.set(d);
                        })
                    }} />
                </div>
                <div class="check-actions">
                    <button class="ghost-btn" type="button" onclick={check_nginx}>{"✓ 校验 Nginx 配置语法"}</button>
                    { match (*sub_check).clone() {
                        Some((ok, msg)) => html!{ <span class={classes!("check-result", if ok { Some("ok") } else { Some("err") })}>{ msg }</span> },
                        None => Html::default(),
                    } }
                </div>
                { render_headers_editor(sub_doc.clone()) }
            } else if tab == "client" {
                { section("客户端真实 IP 识别") }
                <div class="form-grid">
                    { select_field(sub_doc.clone(), &["ClientIPMode"], "客户端 IP 识别策略", &[
                        ("global", "继承 Web 服务来源限制（全局身份规则）"),
                        ("custom", "自定义（使用下方可信代理与请求头）"),
                        ("direct", "使用直连对端 IP")
                    ], "global", true) }
                </div>
                if client_ip_mode == "global" {
                    { hint("使用「Web 服务设置 → 来源限制」中的全局来源规则，支持 CDN 与前置反向代理；按顺序检查完整匹配或拦截后停止，其余交给默认规则。可在「来源限制」页配置默认规则与自定义规则并预览命中结果。") }
                } else if client_ip_mode == "direct" {
                    { hint("直接使用 TCP 连接对端地址作为客户端 IP，不信任任何代理请求头。") }
                } else {
                    <div class="form-grid">
                        { check_field(sub_doc.clone(), &["ForwardedByClientIP"], "信任代理请求头（ForwardedByClientIP）", false, false) }
                        { textarea_lines_field(sub_doc.clone(), &["TrustedCIDRsStrList"], "可信代理 CIDR（每行一个，如 10.0.0.0/8、127.0.0.1/32）", 3, "0.0.0.0/0\n::/0", true) }
                        { textarea_lines_field(sub_doc.clone(), &["RemoteIPHeaders"], "客户端 IP 请求头（按优先级每行一个）", 4, "CF-Connecting-IP\nX-Forwarded-For\nX-Real-IP", true) }
                    </div>
                }
                { section("附加请求头") }
                <div class="form-grid">
                    { check_field(sub_doc.clone(), &["AddRemoteIPToHeader"], "向后端附加客户端 IP 请求头", false, false) }
                    { text_field(sub_doc.clone(), &["AddRemoteIPHeaderKey"], "客户端 IP 请求头名称", "X-Client-IP", false) }
                    { check_field(sub_doc.clone(), &["AddProtoToHeader"], "向后端附加协议（http/https）请求头", false, false) }
                    { text_field(sub_doc.clone(), &["ProtoHeaderKey"], "协议请求头名称", "X-Forwarded-Proto", false) }
                </div>
                { section("来源与 User-Agent 过滤") }
                <div class="form-grid">
                    { select_field(sub_doc.clone(), &["SafeIPMode"], "来源 IP 过滤模式", &[("disable", "关闭"), ("whitelist", "白名单"), ("blacklist", "黑名单")], "disable", false) }
                    { select_field(sub_doc.clone(), &["SafeUserAgentMode"], "User-Agent 过滤模式", &[("disable", "关闭"), ("blacklist", "黑名单"), ("whitelist", "白名单")], "blacklist", false) }
                    { textarea_lines_field(sub_doc.clone(), &["UserAgentfilter"], "User-Agent 关键词（每行一个，支持通配符）", 3, "", true) }
                    { textarea_lines_field(sub_doc.clone(), &["UserAgentRegex"], "User-Agent 正则表达式（每行一个）", 3, "", true) }
                    { textarea_field(sub_doc.clone(), &["OtherParams", "SafeIPFilter"], "来源 IP 列表 / 规则（每行）", 3, true, "", true) }
                </div>
                { section("404 / WAF 封禁阈值") }
                <div class="form-grid">
                    { num_field(sub_doc.clone(), &["MaxContinuous404Count"], "子规则单 IP 连续 404 封禁阈值（0 关闭，1-9 按 10 计）", 0, 0, 99, false) }
                    { num_field(sub_doc.clone(), &["MaxCorazaInterceptionCount"], "子规则单 IP WAF 拦截封禁阈值（0 关闭）", 0, 0, 99, false) }
                    { text_field(sub_doc.clone(), &["CorazaWAFInstance"], "Coraza WAF 实例 Key", "", false) }
                </div>
            } else if tab == "auth" {
                { section("Basic Auth / 安全组") }
                <div class="form-grid">
                    { check_field(sub_doc.clone(), &["EnableBasicAuth"], "启用 Basic Auth", false, false) }
                    { select_field(sub_doc.clone(), &["AuthSource"], "认证来源", &[("local", "本地用户"), ("securityGroup", "安全组"), ("thirdParty", "第三方认证")], "local", false) }
                    { textarea_field(sub_doc.clone(), &["BasicAuthUserList"], "Basic Auth 用户列表（每行 user:pass）", 3, true, "", true) }
                    { text_field(sub_doc.clone(), &["BasicAuthUser"], "遗留 Basic Auth 用户名", "", false) }
                    { password_field(sub_doc.clone(), &["BasicAuthPasswd"], "遗留 Basic Auth 密码", "", false) }
                    { num_field(sub_doc.clone(), &["BasicAuthMaxLoginErrorCount"], "Basic Auth 最大登录错误次数（0 不限制）", 0, 0, 99, false) }
                    { textarea_field(sub_doc.clone(), &["BasicAuthRegConf"], "Basic Auth 注册配置（JSON/文本）", 3, true, "", true) }
                    { check_field(sub_doc.clone(), &["UseRuleGlobalAuthSettings"], "使用规则全局认证设置", false, false) }
                    { select_field(sub_doc.clone(), &["SecurityGroupAccessMode"], "安全组访问模式", &[("disabled", "关闭"), ("allow", "允许安全组用户"), ("require", "要求安全组授权"), ("blacklist", "黑名单"), ("whitelist", "白名单")], "disabled", false) }
                    { check_field(sub_doc.clone(), &["SecurityGroupGrantBasicAuth"], "安全组授权 Basic Auth", false, false) }
                    { textarea_lines_field(sub_doc.clone(), &["SecurityGroupKeys"], "安全组 Key 列表（每行一个）", 2, "", true) }
                    { text_field(sub_doc.clone(), &["OtherParams", "AllowThirdUserList"], "允许的第三方用户", "", false) }
                    { check_field(sub_doc.clone(), &["OtherParams", "AllowAllThirdUsers"], "允许全部第三方用户", false, false) }
                    { check_field(sub_doc.clone(), &["OtherParams", "AllowThirdUserSkipTwoFA"], "第三方用户跳过 2FA", false, false) }
                </div>
                { section("WebAuth 浏览器认证") }
                <div class="form-grid">
                    { check_field(sub_doc.clone(), &["OtherParams", "WebAuth"], "启用 WebAuth 浏览器认证", false, false) }
                    { check_field(sub_doc.clone(), &["OtherParams", "WebAuthStrictRequestCheck"], "严格登录请求来源一致性校验", false, false) }
                    { text_field(sub_doc.clone(), &["OtherParams", "WebAuthPathPrefix"], "WebAuth 认证路径前缀", "/__6c75636b79_webauth__", false) }
                    { check_field(sub_doc.clone(), &["OtherParams", "WebAuthUseDedicatedPath"], "使用独立认证路径", true, false) }
                    { select_field(sub_doc.clone(), &["OtherParams", "WebAuthSessionScopeMode"], "会话作用域", &[("subrule", "子规则"), ("rule", "规则"), ("global", "全局")], "subrule", false) }
                    { check_field(sub_doc.clone(), &["OtherParams", "WebAuthAllowNonBrowserReuse"], "允许非浏览器复用会话", false, false) }
                    { textarea_lines_field(sub_doc.clone(), &["OtherParams", "WebAuthAllowNonBrowserUserAgents"], "允许的非浏览器 User-Agent（每行一个，* 表示全部）", 2, "*", true) }
                </div>
                { section("OAuth 登录") }
                <div class="form-grid">
                    { select_field(sub_doc.clone(), &["OtherParams", "OauthType"], "OAuth 类型", &[("github", "GitHub"), ("google", "Google"), ("gitee", "Gitee"), ("custom", "自定义 OIDC")], "github", false) }
                    { text_field(sub_doc.clone(), &["OtherParams", "OauthServer"], "OAuth 服务器地址", "", false) }
                    { text_field(sub_doc.clone(), &["OtherParams", "OauthClientID"], "Client ID", "", false) }
                    { text_field(sub_doc.clone(), &["OtherParams", "OauthClientKey"], "Client Key", "", false) }
                    { password_field(sub_doc.clone(), &["OtherParams", "OauthClientSecret"], "Client Secret", "", false) }
                    { text_field(sub_doc.clone(), &["OtherParams", "OauthRedirectURI"], "Redirect URI", "", true) }
                </div>
            } else if tab == "perf" {
                { section("连接与超时") }
                <div class="form-grid">
                    { select_field(sub_doc.clone(), &["HttpClientNetwork"], "上游网络", &[("tcp", "TCP"), ("tcp4", "TCP4"), ("tcp6", "TCP6")], "tcp", false) }
                    { num_field(sub_doc.clone(), &["HttpClientTimeout"], "上游请求总超时（秒，0 使用默认）", 30, 0, 3600, false) }
                    { num_field(sub_doc.clone(), &["MaxConnsPerHost"], "单主机最大并发连接（1-4096）", 128, 1, 4096, false) }
                    { num_field(sub_doc.clone(), &["SNIIdleTimeout"], "SNI 空闲超时（秒）", 0, 0, 3600, false) }
                    { num_field(sub_doc.clone(), &["OtherParams", "HTTPTransportTimeouts", "dialSeconds"], "TCP 建连超时（秒，0 默认）", 3, 0, 3600, false) }
                    { num_field(sub_doc.clone(), &["OtherParams", "HTTPTransportTimeouts", "tlsHandshakeSeconds"], "TLS 握手超时（秒）", 10, 0, 3600, false) }
                    { num_field(sub_doc.clone(), &["OtherParams", "HTTPTransportTimeouts", "requestStartSeconds"], "请求开始超时（秒）", 30, 0, 3600, false) }
                    { num_field(sub_doc.clone(), &["OtherParams", "HTTPTransportTimeouts", "responseHeaderSeconds"], "等待响应头超时（秒）", 30, 0, 3600, false) }
                    { num_field(sub_doc.clone(), &["OtherParams", "HTTPTransportTimeouts", "requestBodyIdleSeconds"], "请求体空闲超时（秒）", 60, 0, 3600, false) }
                    { num_field(sub_doc.clone(), &["OtherParams", "HTTPTransportTimeouts", "responseBodyIdleSeconds"], "响应体空闲超时（秒）", 60, 0, 3600, false) }
                    { num_field(sub_doc.clone(), &["OtherParams", "HTTPTimeouts", "readBodyIdleSeconds"], "前端读请求体空闲超时（秒）", 60, 0, 3600, false) }
                    { num_field(sub_doc.clone(), &["OtherParams", "HTTPTimeouts", "writeIdleSeconds"], "前端写响应空闲超时（秒）", 60, 0, 3600, false) }
                    { num_field(sub_doc.clone(), &["OtherParams", "HTTPTimeouts", "readBodySeconds"], "前端读请求体总超时（秒，0 不限）", 0, 0, 3600, false) }
                    { num_field(sub_doc.clone(), &["OtherParams", "HTTPTimeouts", "writeSeconds"], "前端写响应总超时（秒，0 不限）", 0, 0, 3600, false) }
                </div>
                { section("日志与统计") }
                <div class="form-grid">
                    { check_field(sub_doc.clone(), &["EnableAccessLog"], "启用访问日志", true, false) }
                    { check_field(sub_doc.clone(), &["DisableStatistics"], "禁用统计", false, false) }
                    { select_num_field(sub_doc.clone(), &["LogLevel"], "子规则日志级别", &[(0, "关闭"), (1, "错误"), (2, "警告"), (3, "信息"), (4, "调试"), (5, "详细")], 4, false) }
                    { num_field(sub_doc.clone(), &["AccessLogMaxNum"], "访问日志缓存条数", 256, 0, 102400, false) }
                    { num_field(sub_doc.clone(), &["WafLogMaxNum"], "WAF 日志缓存条数", 128, 1, 102400, false) }
                    { num_field(sub_doc.clone(), &["WebListShowLastLogMaxCount"], "列表展示最近日志条数", 10, 1, 256, false) }
                </div>
                { textarea_field(sub_doc.clone(), &["RequestInfoLogFormat"], "请求信息日志格式", 2, true, "[#{clientIP}][#{remoteIP}] #{method} #{host}#{url}", true) }
                { hint("单连接 / 单 IP 的带宽限速与并发限制位于主规则编辑器的「性能与限流」标签。") }
            } else if tab == "pool" {
                { render_pool_editor(sub_doc.clone(), rule_key.clone(), sub_key_display.clone(), sub_pool_status.clone(), error.clone()) }
            }
            <div class="modal-actions">
                <button class="ghost-btn" onclick={Callback::from({ let editing_sub = editing_sub.clone(); move |_| editing_sub.set(None) })}>{"取消"}</button>
                <button class="primary-btn" onclick={save}>{ if se.is_new { "添加子规则" } else { "保存子规则" } }</button>
            </div>
        </Modal>
    }
}
