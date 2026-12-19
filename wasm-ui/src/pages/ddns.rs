use crate::api;
use crate::widgets::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use yew::prelude::*;

#[derive(Clone, Copy)]
struct DdnsProvider {
    value: &'static str,
    label: &'static str,
    id_label: &'static str,
    secret_label: &'static str,
}

const DDNS_PROVIDERS: &[DdnsProvider] = &[
    DdnsProvider { value: "callback", label: "自定义回调 Webhook", id_label: "", secret_label: "" },
    DdnsProvider { value: "alidns", label: "阿里云 DNS", id_label: "AccessKey ID", secret_label: "AccessKey Secret" },
    DdnsProvider { value: "aliesa", label: "阿里云 ESA", id_label: "AccessKey ID", secret_label: "AccessKey Secret" },
    DdnsProvider { value: "baiducloud", label: "百度云 DNS", id_label: "AccessKey ID", secret_label: "AccessKey Secret" },
    DdnsProvider { value: "cloudflare", label: "Cloudflare", id_label: "Zone ID（可选）", secret_label: "Token" },
    DdnsProvider { value: "edgeone", label: "腾讯云 EdgeOne", id_label: "SecretId", secret_label: "SecretKey" },
    DdnsProvider { value: "desec", label: "deSEC", id_label: "", secret_label: "Token" },
    DdnsProvider { value: "dnsla", label: "DNSLA", id_label: "API ID", secret_label: "API Key" },
    DdnsProvider { value: "dnspod", label: "DNSPod.CN", id_label: "ID", secret_label: "Token" },
    DdnsProvider { value: "dnspodcom", label: "DNSPod.COM", id_label: "ID", secret_label: "Token" },
    DdnsProvider { value: "duckdns", label: "Duck DNS", id_label: "", secret_label: "Token" },
    DdnsProvider { value: "dynadot", label: "Dynadot", id_label: "", secret_label: "API Key" },
    DdnsProvider { value: "dnshe", label: "DNSHE", id_label: "API Key", secret_label: "API Secret" },
    DdnsProvider { value: "dynv6", label: "Dynv6", id_label: "", secret_label: "Token" },
    DdnsProvider { value: "freemyip", label: "FreeMyIP", id_label: "", secret_label: "Token" },
    DdnsProvider { value: "godaddy", label: "GoDaddy", id_label: "Key", secret_label: "Secret" },
    DdnsProvider { value: "huaweicloud", label: "华为云 DNS", id_label: "Access Key Id", secret_label: "Secret Access Key" },
    DdnsProvider { value: "jdcloud", label: "京东云 DNS", id_label: "Access Key Id", secret_label: "Access Key Secret" },
    DdnsProvider { value: "namecom", label: "name.com", id_label: "Username", secret_label: "Token" },
    DdnsProvider { value: "namesilo", label: "NameSilo", id_label: "", secret_label: "API Key" },
    DdnsProvider { value: "spaceship", label: "Spaceship", id_label: "Api Key", secret_label: "Api Secret" },
    DdnsProvider { value: "porkbun", label: "Porkbun", id_label: "API Key", secret_label: "Secret Key" },
    DdnsProvider { value: "tencentcloudV3", label: "腾讯云 DNS", id_label: "SecretId", secret_label: "SecretKey" },
    DdnsProvider { value: "vercel", label: "Vercel", id_label: "Team ID（可选）", secret_label: "Token" },
    DdnsProvider { value: "volcengine", label: "火山引擎 DNS", id_label: "Access Key ID", secret_label: "Secret Access Key" },
    DdnsProvider { value: "west", label: "西部数码 DNS", id_label: "Username", secret_label: "Password" },
];

fn provider_info(name: &str) -> Option<&'static DdnsProvider> {
    DDNS_PROVIDERS.iter().find(|p| p.value.eq_ignore_ascii_case(name))
}

fn default_form() -> HashMap<String, String> {
    let mut f = HashMap::new();
    set_str(&mut f, "TaskName", "");
    set_str(&mut f, "TaskType", "IPv4");
    set_bool(&mut f, "Enable", true);
    set_str(&mut f, "Intervals", "36");
    set_str(&mut f, "FirstCheckDelay", "16");
    set_bool(&mut f, "V4QueryIPEnable", true);
    set_str(&mut f, "V4QueryIPType", "url");
    set_str(&mut f, "V4QueryUrl", "https://api.ipify.org");
    set_str(&mut f, "V4NetInterface", "");
    set_str(&mut f, "V4GetIPScript", "");
    set_bool(&mut f, "V6QueryIPEnable", false);
    set_str(&mut f, "V6QueryIPType", "netInterface");
    set_str(&mut f, "V6QueryUrl", "");
    set_str(&mut f, "V6NetInterface", "");
    set_str(&mut f, "V6GetIPScript", "");
    set_str(&mut f, "DNSName", "callback");
    set_str(&mut f, "DNSSecret", "");
    set_str(&mut f, "DNSID", "");
    set_str(&mut f, "DNSRegion", "");
    set_str(&mut f, "CallbackURL", "");
    set_str(&mut f, "CallbackMethod", "POST");
    set_str(&mut f, "CallbackRequestBody", "{\"ip\":\"{ipv4Addr}\"}");
    set_str(&mut f, "Records", "[]");
    f
}

fn task_to_form(task: &Value) -> HashMap<String, String> {
    let mut f = default_form();
    set_str(&mut f, "TaskKey", &jstr(task, "TaskKey"));
    set_str(&mut f, "TaskName", &jstr(task, "TaskName"));
    set_str(&mut f, "TaskType", &if jstr(task, "TaskType").is_empty() { "IPv4".into() } else { jstr(task, "TaskType") });
    set_bool(&mut f, "Enable", jbool(task, "Enable", true));
    set_str(&mut f, "Intervals", &jval_str(task, "Intervals"));
    set_str(&mut f, "FirstCheckDelay", &jval_str(task, "FirstCheckDelay"));
    set_bool(&mut f, "V4QueryIPEnable", jbool(task, "V4QueryIPEnable", true));
    set_str(&mut f, "V4QueryIPType", &jstr(task, "V4QueryIPType"));
    set_str(&mut f, "V4QueryUrl", &jstr(task, "V4QueryUrl"));
    set_str(&mut f, "V4NetInterface", &jstr(task, "V4NetInterface"));
    set_str(&mut f, "V4GetIPScript", &jstr(task, "V4GetIPScript"));
    set_bool(&mut f, "V6QueryIPEnable", jbool(task, "V6QueryIPEnable", false));
    set_str(&mut f, "V6QueryIPType", &jstr(task, "V6QueryIPType"));
    set_str(&mut f, "V6QueryUrl", &jstr(task, "V6QueryUrl"));
    set_str(&mut f, "V6NetInterface", &jstr(task, "V6NetInterface"));
    set_str(&mut f, "V6GetIPScript", &jstr(task, "V6GetIPScript"));
    set_str(&mut f, "DNSName", &task.pointer("/DNS/Name").and_then(|v| v.as_str()).unwrap_or("callback").to_string());
    set_str(&mut f, "DNSSecret", &task.pointer("/DNS/Secret").and_then(|v| v.as_str()).unwrap_or("").to_string());
    set_str(&mut f, "DNSID", &task.pointer("/DNS/ID").and_then(|v| v.as_str()).unwrap_or("").to_string());
    set_str(&mut f, "DNSRegion", &task.pointer("/DNS/Region").and_then(|v| v.as_str()).unwrap_or("").to_string());
    set_str(&mut f, "CallbackURL", &task.pointer("/DNS/Callback/URL").and_then(|v| v.as_str()).unwrap_or("").to_string());
    set_str(&mut f, "CallbackMethod", &task.pointer("/DNS/Callback/Method").and_then(|v| v.as_str()).unwrap_or("POST").to_string());
    set_str(&mut f, "CallbackRequestBody", &task.pointer("/DNS/Callback/RequestBody").and_then(|v| v.as_str()).unwrap_or("").to_string());
    let records = task.get("Records").cloned().unwrap_or_else(|| json!([]));
    set_str(&mut f, "Records", &pretty(&records));
    f
}

fn form_to_task(form: &HashMap<String, String>, base: Option<&Value>) -> Result<Value, String> {
    let mut task = base.cloned().unwrap_or_else(|| json!({}));
    if !task.is_object() {
        task = json!({});
    }
    let o = task.as_object_mut().unwrap();
    o.insert("TaskName".into(), json!(val(form, "TaskName")));
    o.insert("TaskType".into(), json!(val(form, "TaskType")));
    o.insert("Enable".into(), json!(bval(form, "Enable")));
    if let Ok(n) = val(form, "Intervals").parse::<u64>() {
        o.insert("Intervals".into(), json!(n));
    }
    if let Ok(n) = val(form, "FirstCheckDelay").parse::<u64>() {
        o.insert("FirstCheckDelay".into(), json!(n));
    }
    for (prefix, keys) in [("V4", ["V4QueryIPEnable", "V4QueryIPType", "V4QueryUrl", "V4NetInterface", "V4GetIPScript"]), ("V6", ["V6QueryIPEnable", "V6QueryIPType", "V6QueryUrl", "V6NetInterface", "V6GetIPScript"])] {
        o.insert(keys[0].into(), json!(bval(form, keys[0])));
        for k in &keys[1..] {
            o.insert((*k).into(), json!(val(form, k)));
        }
        let _ = prefix;
    }
    let records: Value = parse_json(&val(form, "Records"), "Records")?;
    if !records.is_array() {
        return Err("Records 必须是 JSON 数组".into());
    }
    o.insert("Records".into(), records);
    let mut dns = o.get("DNS").cloned().unwrap_or_else(|| json!({}));
    if !dns.is_object() {
        dns = json!({});
    }
    let d = dns.as_object_mut().unwrap();
    d.insert("Name".into(), json!(val(form, "DNSName")));
    d.insert("Secret".into(), json!(val(form, "DNSSecret")));
    d.insert("ID".into(), json!(val(form, "DNSID")));
    let region = val(form, "DNSRegion");
    if !region.trim().is_empty() {
        d.insert("Region".into(), json!(region));
    } else {
        d.remove("Region");
    }
    let mut cb = d.get("Callback").cloned().unwrap_or_else(|| json!({}));
    if !cb.is_object() {
        cb = json!({});
    }
    let c = cb.as_object_mut().unwrap();
    c.insert("URL".into(), json!(val(form, "CallbackURL")));
    c.insert("Method".into(), json!(val(form, "CallbackMethod")));
    c.insert("RequestBody".into(), json!(val(form, "CallbackRequestBody")));
    c.entry("Headers").or_insert_with(|| json!([]));
    d.insert("Callback".into(), cb);
    o.insert("DNS".into(), dns);
    Ok(task)
}

#[function_component(DdnsPage)]
pub fn ddns_page() -> Html {
    let tasks = use_state(Vec::<Value>::new);
    let config = use_state(|| json!({}));
    let logs = use_state(Vec::<Value>::new);
    let loading = use_state(|| true);
    let error = use_state(|| Option::<String>::None);
    let notice = use_state(|| Option::<String>::None);
    let refresh = use_state(|| 0u32);
    let editing = use_state(|| Option::<Value>::None);
    let form = use_state(HashMap::<String, String>::new);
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
                match api::get("/ddns").await {
                    Ok(v) => {
                        tasks.set(v.get("list").and_then(|x| x.as_array()).cloned().unwrap_or_default());
                    }
                    Err(e) => error.set(Some(e.message)),
                }
                if let Ok(v) = api::get("/ddns/configure").await {
                    config.set(v.get("ddnsconfigure").cloned().unwrap_or_else(|| json!({})));
                }
                if let Ok(v) = api::get("/ddns/logs").await {
                    logs.set(v.get("logs").and_then(|x| x.as_array()).cloned().unwrap_or_default());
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
    let new_task = {
        let editing = editing.clone();
        let form = form.clone();
        Callback::from(move |_| {
            form.set(default_form());
            editing.set(Some(json!({})));
        })
    };
    let open_cfg = {
        let config = config.clone();
        let cfg_form = cfg_form.clone();
        let show_cfg = show_cfg.clone();
        Callback::from(move |_| {
            let mut f = HashMap::new();
            set_bool(&mut f, "Enable", jbool(&config, "Enable", true));
            set_str(&mut f, "Intervals", &jval_str(&config, "Intervals"));
            set_str(&mut f, "FirstCheckDelay", &jval_str(&config, "FirstCheckDelay"));
            set_str(&mut f, "LogLevel", &jstr(&config, "LogLevel"));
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
            if !c.is_object() {
                c = json!({});
            }
            if let Some(o) = c.as_object_mut() {
                o.insert("Enable".into(), json!(bval(&cfg_form, "Enable")));
                if let Ok(n) = val(&cfg_form, "Intervals").parse::<u64>() {
                    o.insert("Intervals".into(), json!(n));
                }
                if let Ok(n) = val(&cfg_form, "FirstCheckDelay").parse::<u64>() {
                    o.insert("FirstCheckDelay".into(), json!(n));
                }
                o.insert("LogLevel".into(), json!(val(&cfg_form, "LogLevel")));
            }
            let notice = notice.clone();
            let error = error.clone();
            let show_cfg = show_cfg.clone();
            let refresh = refresh.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send("PUT", "/ddns/configure", Some(json!({"ddnsconfigure": c}))).await {
                    Ok(_) => {
                        notice.set(Some("DDNS 全局配置已保存".into()));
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

    let content = html! {
        <div class="page">
            { err_banner(&(*error).clone()) }
            { ok_banner(&(*notice).clone()) }
            <div class="toolbar">
                <div class="toolbar-title">
                    <h2>{"动态域名解析 (DDNS)"}</h2>
                    <p>{"通过 URL / 网卡 / 脚本获取 IPv4/IPv6，支持 Cloudflare 与自定义 Webhook 回调，IP 变化时自动同步。"}</p>
                </div>
                <div class="toolbar-actions">
                    <button class="ghost-btn" onclick={open_cfg.clone()}>{"⚙ 全局设置"}</button>
                    <button class="ghost-btn" onclick={reload.clone()} disabled={*loading}>{"↻ 刷新"}</button>
                    <button class="primary-btn" onclick={new_task.clone()}>{"＋ 新建任务"}</button>
                </div>
            </div>

            <div class="panel">
                <div class="panel-head">
                    <h3>{"任务列表"}</h3>
                    <span class="muted">{ format!("共 {} 个任务", tasks.len()) }</span>
                </div>
                { list_filter(&query, &status, "搜索任务名称、Key、IP 或域名…", &[("all", "全部"), ("on", "启用"), ("off", "停用")], tasks.len(), filtered_tasks.len()) }
                if filtered_tasks.is_empty() {
                    <div class="empty">{ if tasks.is_empty() { "还没有 DDNS 任务，点击右上角「新建任务」开始。" } else { "没有符合筛选条件的 DDNS 任务。" } }</div>
                } else {
                    <div class="table-wrap">
                        <table class="table">
                            <thead><tr>
                                <th>{"任务名称"}</th><th>{"类型"}</th><th>{"状态"}</th>
                                <th>{"当前 IPv4"}</th><th>{"当前 IPv6"}</th>
                                <th>{"最后检查"}</th><th>{"操作"}</th>
                            </tr></thead>
                            <tbody>
                                { for filtered_tasks.iter().map(|t| {
                                    let key = jstr(t, "TaskKey");
                                    let enabled = jbool(t, "Enable", true);
                                    let v4 = jstr(t, "Ipv4Addr");
                                    let v6 = jstr(t, "Ipv6Addr");
                                    let err4 = jstr(t, "Ipv4AddrErrMsg");
                                    let err6 = jstr(t, "Ipv6AddrErrMsg");
                                    let key_sync = key.clone();
                                    let sync_click = {
                                        let notice = notice.clone();
                                        let error = error.clone();
                                        let refresh = refresh.clone();
                                        Callback::from(move |_| {
                                            let k = key_sync.clone();
                                            let notice = notice.clone();
                                            let error = error.clone();
                                            let refresh = refresh.clone();
                                            wasm_bindgen_futures::spawn_local(async move {
                                                match api::send("POST", &format!("/ddns/manualSync/{}", api::enc(&k)), Some(json!({}))).await {
                                                    Ok(v) => {
                                                        let r = v.get("result").cloned().unwrap_or(v);
                                                        let msg = format!("同步完成: IPv4={} IPv6={}", r.get("ipv4Addr").and_then(|x| x.as_str()).unwrap_or(""), r.get("ipv6Addr").and_then(|x| x.as_str()).unwrap_or(""));
                                                        notice.set(Some(msg));
                                                        refresh.set(*refresh + 1);
                                                    }
                                                    Err(e) => error.set(Some(e.message)),
                                                }
                                            });
                                        })
                                    };
                                    let key_edit = key.clone();
                                    let edit_task = (*t).clone();
                                    let edit_click = {
                                        let editing = editing.clone();
                                        let form = form.clone();
                                        Callback::from(move |_| {
                                            form.set(task_to_form(&edit_task));
                                            editing.set(Some(edit_task.clone()));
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
                                                if !w.confirm_with_message(&format!("确认删除 DDNS 任务 {k}？")).unwrap_or(false) {
                                                    return;
                                                }
                                            }
                                            let error = error.clone();
                                            let notice = notice.clone();
                                            let refresh = refresh.clone();
                                            wasm_bindgen_futures::spawn_local(async move {
                                                match api::send("DELETE", &format!("/ddns/task/{}", api::enc(&k)), None).await {
                                                    Ok(_) => {
                                                        notice.set(Some(format!("已删除任务 {k}")));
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
                                                <div class="cell-main">{ jstr(t, "TaskName") }</div>
                                                <div class="cell-sub mono">{ key }</div>
                                            </td>
                                            <td>{ badge(jstr(t, "TaskType"), "blue") }</td>
                                            <td>{ if enabled { badge("启用", "green") } else { badge("停用", "gray") } }</td>
                                            <td>
                                                <div class="mono">{ if v4.is_empty() { "—".into() } else { v4 } }</div>
                                                if !err4.is_empty() { <div class="cell-err">{ shorten(&err4, 42) }</div> }
                                            </td>
                                            <td>
                                                <div class="mono">{ if v6.is_empty() { "—".into() } else { v6 } }</div>
                                                if !err6.is_empty() { <div class="cell-err">{ shorten(&err6, 42) }</div> }
                                            </td>
                                            <td class="muted">{ jstr(t, "LastCheckTime") }</td>
                                            <td class="actions">
                                                <button class="mini-btn" onclick={sync_click}>{"同步"}</button>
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
                <div class="panel-head">
                    <h3>{"DDNS 日志"}</h3>
                    <button class="mini-btn" onclick={reload.clone()}>{"刷新日志"}</button>
                </div>
                <div class="log-box">
                    { if logs.is_empty() { html! { <div class="empty">{"暂无日志"}</div> } } else {
                        html! { for logs.iter().rev().take(30).map(|l| html! {
                            <div class="log-line">
                                <span class="log-time">{ jstr(l, "LogTime") }</span>
                                <span class={classes!("log-level", jstr(l, "Level").to_lowercase())}>{ jstr(l, "Level") }</span>
                                <span>{ jstr(l, "LogContent") }</span>
                            </div>
                        }) }
                    } }
                </div>
            </div>

            { match (*editing).clone() {
                Some(ed) => render_task_modal(ed, form.clone(), editing.clone(), refresh.clone(), notice.clone(), error.clone()),
                None => Html::default(),
            } }
            if *show_cfg {
                <Modal title="DDNS 全局设置" on_close={Callback::from({ let show_cfg = show_cfg.clone(); move |_| show_cfg.set(false) })}>
                    <div class="form-grid">
                        <label class="check-line full">
                            <input type="checkbox" checked={bval(&cfg_form, "Enable")} onchange={field_check(cfg_form.clone(), "Enable")} />
                            <span>{"启用 DDNS 模块"}</span>
                        </label>
                        <label class="field"><span>{"检查间隔（分钟）"}</span>
                            <input class="input" type="number" min="1" value={val(&cfg_form, "Intervals")} oninput={field_input(cfg_form.clone(), "Intervals")} />
                        </label>
                        <label class="field"><span>{"首次检查延迟（秒）"}</span>
                            <input class="input" type="number" min="1" value={val(&cfg_form, "FirstCheckDelay")} oninput={field_input(cfg_form.clone(), "FirstCheckDelay")} />
                        </label>
                        <label class="field"><span>{"日志级别"}</span>
                            <select class="input" onchange={field_change(cfg_form.clone(), "LogLevel")}>
                                { for ["debug", "info", "warn", "error"].iter().map(|x| html! {
                                    <option value={*x} selected={val(&cfg_form, "LogLevel") == *x}>{ *x }</option>
                                }) }
                            </select>
                        </label>
                    </div>
                    <div class="modal-actions">
                        <button class="ghost-btn" onclick={Callback::from({ let show_cfg = show_cfg.clone(); move |_| show_cfg.set(false) })}>{"取消"}</button>
                        <button class="primary-btn" onclick={save_cfg}>{ "保存设置" }</button>
                    </div>
                </Modal>
            }
        </div>
    };
    content
}

fn render_task_modal(
    ed: Value,
    form: UseStateHandle<HashMap<String, String>>,
    editing: UseStateHandle<Option<Value>>,
    refresh: UseStateHandle<u32>,
    notice: UseStateHandle<Option<String>>,
    error: UseStateHandle<Option<String>>,
) -> Html {
    let is_new = jstr(&ed, "TaskKey").is_empty();
    let title = if is_new { "新建 DDNS 任务" } else { "编辑 DDNS 任务" };
    let on_close = Callback::from({ let editing = editing.clone(); move |_| editing.set(None) });
    let save = {
        let form = form.clone();
        let editing = editing.clone();
        let refresh = refresh.clone();
        let notice = notice.clone();
        let error = error.clone();
        let on_close = {
            let editing = editing.clone();
            Callback::from(move |_| editing.set(None))
        };
        Callback::from(move |_| {
            let base = (*editing).clone();
            let task = match form_to_task(&form, base.as_ref()) {
                Ok(t) => t,
                Err(e) => {
                    error.set(Some(e));
                    return;
                }
            };
            let key = jstr(&task, "TaskKey");
            let is_new = key.is_empty();
            let path = if is_new { "/ddns/task".to_string() } else { format!("/ddns/task/{}", api::enc(&key)) };
            let method = if is_new { "POST" } else { "PUT" };
            let refresh = refresh.clone();
            let notice = notice.clone();
            let error = error.clone();
            let on_close = on_close.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send(method, &path, Some(task)).await {
                    Ok(_) => {
                        notice.set(Some(if is_new { "DDNS 任务已创建".into() } else { "DDNS 任务已更新".into() }));
                        on_close.emit(());
                        refresh.set(*refresh + 1);
                    }
                    Err(e) => error.set(Some(e.message)),
                }
            });
        })
    };

    let provider = val(&form, "DNSName");
    let pinfo = provider_info(&provider);
    let id_label = pinfo.map(|p| p.id_label).unwrap_or("");
    let secret_label = pinfo.map(|p| p.secret_label).unwrap_or("");
    let show_region = matches!(provider.as_str(), "huaweicloud" | "tencentcloudV3" | "volcengine" | "alidns");
    let ttype = val(&form, "TaskType");
    html! {
        <Modal title={title} wide=true on_close={on_close}>
            <div class="form-grid">
                <label class="field"><span>{"任务名称 *"}</span>
                    <input class="input" value={val(&form, "TaskName")} oninput={field_input(form.clone(), "TaskName")} placeholder="例如 家庭宽带 DDNS" />
                </label>
                <label class="field"><span>{"任务类型"}</span>
                    <select class="input" onchange={field_change(form.clone(), "TaskType")}>
                        { for ["IPv4", "IPv6", "IPv4&IPv6"].iter().map(|x| html! {
                            <option value={*x} selected={ttype == *x}>{ *x }</option>
                        }) }
                    </select>
                </label>
                <label class="check-line"><input type="checkbox" checked={bval(&form, "Enable")} onchange={field_check(form.clone(), "Enable")} /><span>{"启用任务"}</span></label>
                <label class="field"><span>{"运行间隔（分钟）"}</span>
                    <input class="input" type="number" value={val(&form, "Intervals")} oninput={field_input(form.clone(), "Intervals")} />
                </label>
            </div>
            <div class="section-title">{"IPv4 获取"}</div>
            <div class="form-grid">
                <label class="check-line"><input type="checkbox" checked={bval(&form, "V4QueryIPEnable")} onchange={field_check(form.clone(), "V4QueryIPEnable")} /><span>{"启用 IPv4 查询"}</span></label>
                <label class="field"><span>{"获取方式"}</span>
                    <select class="input" onchange={field_change(form.clone(), "V4QueryIPType")}>
                        { for ["url", "netInterface", "script"].iter().map(|x| html! {
                            <option value={*x} selected={val(&form, "V4QueryIPType") == *x}>{ *x }</option>
                        }) }
                    </select>
                </label>
                <label class="field full"><span>{"查询 URL（每行一个）"}</span>
                    <textarea class="input textarea" rows="2" value={val(&form, "V4QueryUrl")} oninput={field_input(form.clone(), "V4QueryUrl")} placeholder="https://api.ipify.org" />
                </label>
                <label class="field"><span>{"网卡名称"}</span>
                    <input class="input" value={val(&form, "V4NetInterface")} oninput={field_input(form.clone(), "V4NetInterface")} placeholder="eth0" />
                </label>
                <label class="field"><span>{"脚本命令"}</span>
                    <input class="input" value={val(&form, "V4GetIPScript")} oninput={field_input(form.clone(), "V4GetIPScript")} placeholder="可选" />
                </label>
            </div>
            <div class="section-title">{"IPv6 获取"}</div>
            <div class="form-grid">
                <label class="check-line"><input type="checkbox" checked={bval(&form, "V6QueryIPEnable")} onchange={field_check(form.clone(), "V6QueryIPEnable")} /><span>{"启用 IPv6 查询"}</span></label>
                <label class="field"><span>{"获取方式"}</span>
                    <select class="input" onchange={field_change(form.clone(), "V6QueryIPType")}>
                        { for ["netInterface", "url", "script"].iter().map(|x| html! {
                            <option value={*x} selected={val(&form, "V6QueryIPType") == *x}>{ *x }</option>
                        }) }
                    </select>
                </label>
                <label class="field full"><span>{"查询 URL（每行一个）"}</span>
                    <textarea class="input textarea" rows="2" value={val(&form, "V6QueryUrl")} oninput={field_input(form.clone(), "V6QueryUrl")} />
                </label>
                <label class="field"><span>{"网卡名称"}</span>
                    <input class="input" value={val(&form, "V6NetInterface")} oninput={field_input(form.clone(), "V6NetInterface")} placeholder="br-lan" />
                </label>
                <label class="field"><span>{"脚本命令"}</span>
                    <input class="input" value={val(&form, "V6GetIPScript")} oninput={field_input(form.clone(), "V6GetIPScript")} />
                </label>
            </div>
            <div class="section-title">{"DNS 更新方式"}</div>
            <div class="form-grid">
                <label class="field"><span>{"DNS 提供商"}</span>
                    <select class="input" onchange={field_change(form.clone(), "DNSName")}>
                        { for DDNS_PROVIDERS.iter().map(|p| html! {
                            <option value={p.value} selected={provider == p.value}>{ p.label }</option>
                        }) }
                    </select>
                </label>
                if provider == "callback" {
                    <label class="field full"><span>{"Callback URL"}</span>
                        <input class="input" value={val(&form, "CallbackURL")} oninput={field_input(form.clone(), "CallbackURL")} placeholder="https://example.com/ddns?ip={ipv4Addr}" />
                    </label>
                    <label class="field"><span>{"请求方法"}</span>
                        <select class="input" onchange={field_change(form.clone(), "CallbackMethod")}>
                            { for ["GET", "POST", "PUT"].iter().map(|x| html! {
                                <option value={*x} selected={val(&form, "CallbackMethod") == *x}>{ *x }</option>
                            }) }
                        </select>
                    </label>
                    <label class="field"><span>{"请求体模板"}</span>
                        <textarea class="input textarea" rows="2" value={val(&form, "CallbackRequestBody")} oninput={field_input(form.clone(), "CallbackRequestBody")} />
                    </label>
                } else {
                    if !id_label.is_empty() {
                        <label class="field"><span>{ id_label }</span>
                            <input class="input" value={val(&form, "DNSID")} oninput={field_input(form.clone(), "DNSID")} autocomplete="off" />
                        </label>
                    }
                    if !secret_label.is_empty() {
                        <label class="field"><span>{ secret_label }</span>
                            <input class="input" type="password" value={val(&form, "DNSSecret")} oninput={field_input(form.clone(), "DNSSecret")} autocomplete="new-password" />
                        </label>
                    }
                    if show_region {
                        <label class="field"><span>{"区域 Region（可选）"}</span>
                            <input class="input" value={val(&form, "DNSRegion")} oninput={field_input(form.clone(), "DNSRegion")} placeholder="例如 cn-north-4 / ap-guangzhou" />
                        </label>
                    }
                    <div class="field full">
                        <span class="muted">{ "支持 Lucky 全部 26 家 DNS 服务商：dns-update 驱动主流云厂商，Cloudflare / DuckDNS / FreeMyIP / Dynv6 / 回调为内置实现，其余为专用直连协议。" }</span>
                    </div>
                }
                <label class="field full"><span>{"Records（JSON 数组，高级）"}</span>
                    <textarea class="input textarea mono" rows="4" value={val(&form, "Records")} oninput={field_input(form.clone(), "Records")} />
                </label>
            </div>
            <div class="modal-actions">
                <button class="ghost-btn" onclick={Callback::from({ let editing = editing.clone(); move |_| editing.set(None) })}>{"取消"}</button>
                <button class="primary-btn" onclick={save}>{ if is_new { "创建任务" } else { "保存修改" } }</button>
            </div>
        </Modal>
    }
}
