use crate::api;
use crate::widgets::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use yew::prelude::*;

fn gen_key() -> String {
    let t = js_sys::Date::now() as u64;
    let r = (js_sys::Math::random() * 65535.0) as u64;
    format!("stun{:x}{:04x}", t & 0xffffff, r)
}

fn default_form() -> HashMap<String, String> {
    let mut f = HashMap::new();
    set_str(&mut f, "Key", &gen_key());
    set_str(&mut f, "Name", "");
    set_bool(&mut f, "Enable", true);
    set_str(&mut f, "ListenIP", "0.0.0.0");
    set_str(&mut f, "ListenPort", "3478");
    set_str(&mut f, "TargetIP", "");
    set_str(&mut f, "TargetPort", "");
    set_str(&mut f, "Network", "udp");
    f
}

fn task_to_form(t: &Value) -> HashMap<String, String> {
    let mut f = default_form();
    set_str(&mut f, "Key", &if jstr(t, "Key").is_empty() { gen_key() } else { jstr(t, "Key") });
    set_str(&mut f, "Name", &jstr(t, "Name"));
    set_bool(&mut f, "Enable", jbool(t, "Enable", true));
    set_str(&mut f, "ListenIP", &jstr(t, "ListenIP"));
    set_str(&mut f, "ListenPort", &jval_str(t, "ListenPort"));
    set_str(&mut f, "TargetIP", &jstr(t, "TargetIP"));
    set_str(&mut f, "TargetPort", &jval_str(t, "TargetPort"));
    set_str(&mut f, "Network", &if jstr(t, "Network").is_empty() { "udp".into() } else { jstr(t, "Network") });
    f
}

fn form_to_task(f: &HashMap<String, String>, base: Option<&Value>) -> Result<Value, String> {
    let mut v = base.cloned().unwrap_or_else(|| json!({}));
    if !v.is_object() { v = json!({}); }
    let o = v.as_object_mut().unwrap();
    let key = val(f, "Key").trim().to_string();
    o.insert("Key".into(), json!(if key.is_empty() { gen_key() } else { key }));
    o.insert("Name".into(), json!(val(f, "Name")));
    o.insert("Enable".into(), json!(bval(f, "Enable")));
    o.insert("ListenIP".into(), json!(val(f, "ListenIP")));
    let lp: u16 = val(f, "ListenPort").parse().map_err(|_| "监听端口无效".to_string())?;
    o.insert("ListenPort".into(), json!(lp));
    o.insert("TargetIP".into(), json!(val(f, "TargetIP")));
    if val(f, "TargetPort").is_empty() {
        o.remove("TargetPort");
    } else {
        let tp: u16 = val(f, "TargetPort").parse().map_err(|_| "目标端口无效".to_string())?;
        o.insert("TargetPort".into(), json!(tp));
    }
    o.insert("Network".into(), json!(if val(f, "Network").is_empty() { "udp".into() } else { val(f, "Network") }));
    Ok(v)
}

#[function_component(StunPage)]
pub fn stun_page() -> Html {
    let tasks = use_state(Vec::<Value>::new);
    let config = use_state(|| json!({}));
    let logs = use_state(Vec::<Value>::new);
    let loading = use_state(|| true);
    let error = use_state(|| Option::<String>::None);
    let notice = use_state(|| Option::<String>::None);
    let refresh = use_state(|| 0u32);
    let editing = use_state(|| Option::<Value>::None);
    let form = use_state(default_form);
    let show_cfg = use_state(|| false);
    let cfg_form = use_state(HashMap::<String, String>::new);
    let query = use_state(String::new);
    let status = use_state(|| "all".to_string());

    {
        let tasks = tasks.clone();
        let config = config.clone();
        let logs = logs.clone();
        let loading = loading.clone();
        let error = error.clone();
        use_effect_with(*refresh, move |_| {
            loading.set(true);
            wasm_bindgen_futures::spawn_local(async move {
                match api::get("/stunrule").await {
                    Ok(v) => tasks.set(v.get("list").and_then(|x| x.as_array()).cloned().unwrap_or_default()),
                    Err(e) => error.set(Some(e.message)),
                }
                if let Ok(v) = api::get("/stun/configure").await {
                    config.set(v.get("configure").cloned().unwrap_or_else(|| json!({})));
                }
                if let Ok(v) = api::get("/stun/logs").await {
                    logs.set(v.get("logs").and_then(|x| x.as_array()).cloned().unwrap_or_default());
                }
                loading.set(false);
            });
            || ()
        });
    }

    let reload = { let refresh = refresh.clone(); Callback::from(move |_| refresh.set(*refresh + 1)) };
    let new_task = {
        let editing = editing.clone();
        let form = form.clone();
        Callback::from(move |_| { form.set(default_form()); editing.set(Some(json!({}))); })
    };
    let open_cfg = {
        let config = config.clone();
        let cfg_form = cfg_form.clone();
        let show_cfg = show_cfg.clone();
        Callback::from(move |_| {
            let mut f = HashMap::new();
            set_bool(&mut f, "EnableModule", jbool(&config, "EnableModule", true));
            let servers: Vec<String> = config.get("GlobalStunServerList").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
            set_str(&mut f, "GlobalStunServerList", &servers.join("\n"));
            set_bool(&mut f, "WebhookEnable", jbool(&config, "WebhookEnable", false));
            set_str(&mut f, "WebhookURL", &jstr(&config, "WebhookURL"));
            set_str(&mut f, "WebhookMethod", &if jstr(&config, "WebhookMethod").is_empty() { "POST".into() } else { jstr(&config, "WebhookMethod") });
            set_str(&mut f, "WebhookRequestBody", &jstr(&config, "WebhookRequestBody"));
            set_str(&mut f, "RetryCount", &jval_str(&config, "RetryCount"));
            set_str(&mut f, "RetryInterval", &jval_str(&config, "RetryInterval"));
            cfg_form.set(f);
            show_cfg.set(true);
        })
    };
    let save_cfg = {
        let config = config.clone();
        let cfg_form = cfg_form.clone();
        let show_cfg = show_cfg.clone();
        let notice = notice.clone();
        let error = error.clone();
        let refresh = refresh.clone();
        Callback::from(move |_| {
            let mut c = (*config).clone();
            if !c.is_object() { c = json!({}); }
            if let Some(o) = c.as_object_mut() {
                o.insert("EnableModule".into(), json!(bval(&cfg_form, "EnableModule")));
                let servers: Vec<String> = val(&cfg_form, "GlobalStunServerList").lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                o.insert("GlobalStunServerList".into(), json!(servers));
                o.insert("WebhookEnable".into(), json!(bval(&cfg_form, "WebhookEnable")));
                o.insert("WebhookURL".into(), json!(val(&cfg_form, "WebhookURL")));
                o.insert("WebhookMethod".into(), json!(val(&cfg_form, "WebhookMethod")));
                o.insert("WebhookRequestBody".into(), json!(val(&cfg_form, "WebhookRequestBody")));
                o.insert("RetryCount".into(), json!(val(&cfg_form, "RetryCount").parse::<u64>().unwrap_or(0)));
                o.insert("RetryInterval".into(), json!(val(&cfg_form, "RetryInterval").parse::<u64>().unwrap_or(0)));
            }
            let notice = notice.clone();
            let error = error.clone();
            let show_cfg = show_cfg.clone();
            let refresh = refresh.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send("PUT", "/stun/configure", Some(json!({"configure": c}))).await {
                    Ok(_) => {
                        notice.set(Some("STUN 全局配置已保存并热更新".into()));
                        show_cfg.set(false);
                        refresh.set(*refresh + 1);
                    }
                    Err(e) => error.set(Some(e.message)),
                }
            });
        })
    };

    let q_lower = (*query).trim().to_lowercase();
    let st = (*status).clone();
    let filtered_tasks: Vec<Value> = tasks
        .iter()
        .filter(|t| json_matches(t, &q_lower) && status_matches(t, &st))
        .cloned()
        .collect();

    html! {
        <div class="page">
            { err_banner(&(*error).clone()) }
            { ok_banner(&(*notice).clone()) }
            <div class="toolbar">
                <div class="toolbar-title">
                    <h2>{"STUN 穿透 / UDP 反射服务"}</h2>
                    <p>{"在指定 UDP 端口监听，对 STUN Binding Request 返回 XOR-MAPPED-ADDRESS（RFC 5389），并支持非 STUN UDP 数据转发到目标地址。"}</p>
                </div>
                <div class="toolbar-actions">
                    <button class="ghost-btn" onclick={open_cfg.clone()}>{"⚙ 全局设置"}</button>
                    <button class="ghost-btn" onclick={reload.clone()} disabled={*loading}>{"↻ 刷新"}</button>
                    <button class="primary-btn" onclick={new_task.clone()}>{"＋ 新建 STUN 规则"}</button>
                </div>
            </div>

            <div class="panel">
                <div class="panel-head">
                    <h3>{"STUN 规则"}</h3>
                    <span class="muted">{ format!("共 {} 条规则 · 全局服务器 {} 个", tasks.len(), config.get("GlobalStunServerList").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0)) }</span>
                </div>
                { list_filter(&query, &status, "搜索规则名称、Key、监听或目标地址…", &[("all", "全部"), ("on", "启用"), ("off", "停用")], tasks.len(), filtered_tasks.len()) }
                if filtered_tasks.is_empty() {
                    <div class="empty">{ if tasks.is_empty() { "暂无 STUN 规则。常见的默认端口为 3478 UDP。" } else { "没有符合筛选条件的 STUN 规则。" } }</div>
                } else {
                    <div class="table-wrap">
                        <table class="table">
                            <thead><tr>
                                <th>{"名称"}</th><th>{"监听地址"}</th><th>{"目标转发"}</th><th>{"状态"}</th><th>{"最近 STUN 映射"}</th><th>{"操作"}</th>
                            </tr></thead>
                            <tbody>
                                { for filtered_tasks.iter().map(|t| {
                                    let key = jstr(t, "Key");
                                    let enabled = jbool(t, "Enable", true);
                                    let listen = format!("{}:{}", jstr(t, "ListenIP"), ju64(t, "ListenPort"));
                                    let target = if jstr(t, "TargetIP").is_empty() { "—".into() } else { format!("{}:{}", jstr(t, "TargetIP"), ju64(t, "TargetPort")) };
                                    let result = t.get("StunResult");
                                    let edit_c = (*t).clone();
                                    let edit_click = {
                                        let editing = editing.clone();
                                        let form = form.clone();
                                        Callback::from(move |_| { form.set(task_to_form(&edit_c)); editing.set(Some(edit_c.clone())); })
                                    };
                                    let del_click = {
                                        let key = key.clone();
                                        let error = error.clone();
                                        let notice = notice.clone();
                                        let refresh = refresh.clone();
                                        Callback::from(move |_| {
                                            if let Some(w) = web_sys::window() {
                                                if !w.confirm_with_message(&format!("确认删除 STUN 规则 {key}？")).unwrap_or(false) { return; }
                                            }
                                            let key = key.clone();
                                            let error = error.clone();
                                            let notice = notice.clone();
                                            let refresh = refresh.clone();
                                            wasm_bindgen_futures::spawn_local(async move {
                                                match api::send("DELETE", &format!("/stunrule/{}", api::enc(&key)), None).await {
                                                    Ok(_) => {
                                                        notice.set(Some(format!("STUN 规则 {key} 已删除")));
                                                        refresh.set(*refresh + 1);
                                                    }
                                                    Err(e) => error.set(Some(e.message)),
                                                }
                                            });
                                        })
                                    };
                                    html! {
                                        <tr>
                                            <td>
                                                <div class="cell-main">{ jstr(t, "Name") }</div>
                                                <div class="cell-sub mono">{ key }</div>
                                            </td>
                                            <td class="mono">{ listen }</td>
                                            <td class="mono">{ target }</td>
                                            <td>{ if enabled { badge("监听中", "green") } else { badge("停用", "gray") } }</td>
                                            <td class="mono small-text">
                                                { if let Some(r) = result {
                                                    format!("{}:{}", r.get("ip").and_then(|v| v.as_str()).unwrap_or(""), r.get("port").and_then(|v| v.as_u64()).unwrap_or(0))
                                                } else { "—".into() } }
                                            </td>
                                            <td class="actions">
                                                <button class="mini-btn" onclick={edit_click}>{"编辑"}</button>
                                                <button class="mini-btn danger" onclick={del_click}>{"删除"}</button>
                                            </td>
                                        </tr>
                                    }
                                }) }
                            </tbody>
                        </table>
                    </div>
                }
            </div>

            <div class="panel">
                <div class="panel-head"><h3>{"STUN 日志"}</h3></div>
                <div class="log-box">
                    { if logs.is_empty() { html! { <div class="empty">{"暂无日志"}</div> } } else {
                        html! { for logs.iter().rev().take(20).map(|l| html! {
                            <div class="log-line">
                                <span class="log-time">{ jstr(l, "LogTime") }</span>
                                <span class="log-level">{ jstr(l, "Level") }</span>
                                <span>{ jstr(l, "LogContent") }</span>
                            </div>
                        }) }
                    } }
                </div>
            </div>

            { match (*editing).clone() {
                Some(ed) => render_stun_modal(ed, editing.clone(), form.clone(), refresh.clone(), notice.clone(), error.clone()),
                None => Html::default(),
            } }
            if *show_cfg {
                <Modal title="STUN 全局设置" on_close={Callback::from({ let show_cfg = show_cfg.clone(); move |_| show_cfg.set(false) })}>
                    <div class="form-grid">
                        <label class="check-line full"><input type="checkbox" checked={bval(&cfg_form, "EnableModule")} onchange={field_check(cfg_form.clone(), "EnableModule")} /><span>{"启用 STUN 模块"}</span></label>
                        <label class="field full"><span>{"全局 STUN 服务器列表（每行 host:port）"}</span>
                            <textarea class="input textarea mono" rows="3" value={val(&cfg_form, "GlobalStunServerList")} oninput={field_input(cfg_form.clone(), "GlobalStunServerList")} />
                        </label>
                        <label class="check-line"><input type="checkbox" checked={bval(&cfg_form, "WebhookEnable")} onchange={field_check(cfg_form.clone(), "WebhookEnable")} /><span>{"启用地址变化 Webhook"}</span></label>
                        <label class="field"><span>{"Webhook 方法"}</span>
                            <input class="input" value={val(&cfg_form, "WebhookMethod")} oninput={field_input(cfg_form.clone(), "WebhookMethod")} />
                        </label>
                        <label class="field full"><span>{"Webhook URL"}</span>
                            <input class="input" value={val(&cfg_form, "WebhookURL")} oninput={field_input(cfg_form.clone(), "WebhookURL")} />
                        </label>
                        <label class="field full"><span>{"Webhook 请求体"}</span>
                            <textarea class="input textarea mono" rows="2" value={val(&cfg_form, "WebhookRequestBody")} oninput={field_input(cfg_form.clone(), "WebhookRequestBody")} />
                        </label>
                        <label class="field"><span>{"重试次数"}</span>
                            <input class="input" type="number" value={val(&cfg_form, "RetryCount")} oninput={field_input(cfg_form.clone(), "RetryCount")} />
                        </label>
                        <label class="field"><span>{"重试间隔（秒）"}</span>
                            <input class="input" type="number" value={val(&cfg_form, "RetryInterval")} oninput={field_input(cfg_form.clone(), "RetryInterval")} />
                        </label>
                    </div>
                    <div class="modal-actions">
                        <button class="ghost-btn" onclick={Callback::from({ let show_cfg = show_cfg.clone(); move |_| show_cfg.set(false) })}>{"取消"}</button>
                        <button class="primary-btn" onclick={save_cfg}>{"保存设置"}</button>
                    </div>
                </Modal>
            }
        </div>
    }
}

fn render_stun_modal(
    ed: Value,
    editing: UseStateHandle<Option<Value>>,
    form: UseStateHandle<HashMap<String, String>>,
    refresh: UseStateHandle<u32>,
    notice: UseStateHandle<Option<String>>,
    error: UseStateHandle<Option<String>>,
) -> Html {
    let is_new = jstr(&ed, "Key").is_empty();
    let title = if is_new { "新建 STUN 规则" } else { "编辑 STUN 规则" };
    let on_close = Callback::from({ let editing = editing.clone(); move |_| editing.set(None) });
    let save = {
        let editing = editing.clone();
        let form = form.clone();
        let refresh = refresh.clone();
        let notice = notice.clone();
        let error = error.clone();
        let on_close = Callback::from({ let editing = editing.clone(); move |_| editing.set(None) });
        Callback::from(move |_| {
            let base = (*editing).clone().filter(|v| !jstr(v, "Key").is_empty());
            let task = match form_to_task(&form, base.as_ref()) {
                Ok(t) => t,
                Err(e) => { error.set(Some(e)); return; }
            };
            let key = jstr(&task, "Key");
            let method = if base.is_some() { "PUT" } else { "POST" };
            let path = if method == "POST" { "/stunrule".to_string() } else { format!("/stunrule/{}", api::enc(&key)) };
            let refresh = refresh.clone();
            let notice = notice.clone();
            let error = error.clone();
            let on_close = on_close.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send(method, &path, Some(task)).await {
                    Ok(_) => {
                        notice.set(Some(format!("STUN 规则 {key} 已保存，监听器热更新")));
                        on_close.emit(());
                        refresh.set(*refresh + 1);
                    }
                    Err(e) => error.set(Some(e.message)),
                }
            });
        })
    };
    html! {
        <Modal title={title} on_close={on_close}>
            <div class="form-grid">
                <label class="field"><span>{"规则名称"}</span>
                    <input class="input" value={val(&form, "Name")} oninput={field_input(form.clone(), "Name")} placeholder="例如 内网穿透" />
                </label>
                <label class="field"><span>{"规则 Key"}</span>
                    <input class="input mono" disabled={!is_new} value={val(&form, "Key")} oninput={field_input(form.clone(), "Key")} />
                </label>
                <label class="field"><span>{"监听 IP"}</span>
                    <input class="input mono" value={val(&form, "ListenIP")} oninput={field_input(form.clone(), "ListenIP")} />
                </label>
                <label class="field"><span>{"监听端口 (UDP)"}</span>
                    <input class="input" type="number" min="1" max="65535" value={val(&form, "ListenPort")} oninput={field_input(form.clone(), "ListenPort")} />
                </label>
                <label class="field"><span>{"目标转发 IP（可选）"}</span>
                    <input class="input mono" value={val(&form, "TargetIP")} oninput={field_input(form.clone(), "TargetIP")} placeholder="留空则仅响应 STUN Binding" />
                </label>
                <label class="field"><span>{"目标转发端口"}</span>
                    <input class="input" type="number" min="1" max="65535" value={val(&form, "TargetPort")} oninput={field_input(form.clone(), "TargetPort")} />
                </label>
                <label class="check-line"><input type="checkbox" checked={bval(&form, "Enable")} onchange={field_check(form.clone(), "Enable")} /><span>{"启用规则"}</span></label>
            </div>
            <div class="hint">{"STUN Binding Request 会返回客户端的公网映射地址（XOR-MAPPED-ADDRESS），可用于 NAT 类型探测与端口发现；保存后立即在指定 UDP 端口生效。"}</div>
            <div class="modal-actions">
                <button class="ghost-btn" onclick={Callback::from({ let editing = editing.clone(); move |_| editing.set(None) })}>{"取消"}</button>
                <button class="primary-btn" onclick={save}>{ if is_new { "创建规则" } else { "保存修改" } }</button>
            </div>
        </Modal>
    }
}
