use crate::api;
use crate::widgets::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use wasm_bindgen::JsCast;
use yew::prelude::*;

fn gen_key() -> String {
    let t = js_sys::Date::now() as u64;
    let r = (js_sys::Math::random() * 65535.0) as u64;
    format!("cron{:x}{:04x}", t & 0xffffff, r)
}

fn default_form() -> HashMap<String, String> {
    let mut f = HashMap::new();
    set_str(&mut f, "Key", &gen_key());
    set_str(&mut f, "Name", "");
    set_bool(&mut f, "Enable", true);
    set_str(&mut f, "ExecSecond", "0");
    set_str(&mut f, "ExecMinute", "*/5");
    set_str(&mut f, "ExecHour", "*");
    set_str(&mut f, "CronExpression", "");
    set_str(&mut f, "JobType", "Command");
    set_str(&mut f, "JobKey", "job1");
    set_str(&mut f, "JobRemark", "");
    set_str(&mut f, "Command", "");
    set_str(&mut f, "URL", "");
    set_str(&mut f, "Method", "POST");
    set_str(&mut f, "Body", "");
    f
}

fn task_to_form(t: &Value) -> HashMap<String, String> {
    let mut f = default_form();
    set_str(&mut f, "Key", &if jstr(t, "Key").is_empty() { gen_key() } else { jstr(t, "Key") });
    set_str(&mut f, "Name", &jstr(t, "Name"));
    set_bool(&mut f, "Enable", jbool(t, "Enable", true));
    set_str(&mut f, "ExecSecond", &jval_str(t, "ExecSecond"));
    set_str(&mut f, "ExecMinute", &jval_str(t, "ExecMinute"));
    set_str(&mut f, "ExecHour", &jval_str(t, "ExecHour"));
    set_str(&mut f, "CronExpression", &jstr(t, "CronExpression"));
    let job = t.get("Jobs").and_then(|v| v.as_array()).and_then(|a| a.first()).cloned().unwrap_or_else(|| json!({}));
    set_str(&mut f, "JobType", &if jstr(&job, "Type").is_empty() { "Command".into() } else { jstr(&job, "Type") });
    set_str(&mut f, "JobKey", &if jstr(&job, "Key").is_empty() { "job1".into() } else { jstr(&job, "Key") });
    set_str(&mut f, "JobRemark", &jstr(&job, "Remark"));
    let opts = job.get("Options").cloned().unwrap_or_else(|| json!({}));
    set_str(&mut f, "Command", &opts.get("Command").or_else(|| opts.get("Script")).or_else(|| opts.get("Content")).and_then(|v| v.as_str()).unwrap_or("").to_string());
    set_str(&mut f, "URL", &opts.get("URL").and_then(|v| v.as_str()).unwrap_or("").to_string());
    set_str(&mut f, "Method", &opts.get("Method").and_then(|v| v.as_str()).unwrap_or("POST").to_string());
    let body = match opts.get("Body") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(v) => v.to_string(),
    };
    set_str(&mut f, "Body", &body);
    f
}

fn parse_num_or_str(s: &str) -> Value {
    let t = s.trim();
    if let Ok(n) = t.parse::<u64>() {
        json!(n)
    } else {
        json!(t)
    }
}

fn form_to_task(f: &HashMap<String, String>, base: Option<&Value>) -> Result<Value, String> {
    let mut task = base.cloned().unwrap_or_else(|| json!({}));
    if !task.is_object() { task = json!({}); }
    let o = task.as_object_mut().unwrap();
    let key = val(f, "Key").trim().to_string();
    o.insert("Key".into(), json!(if key.is_empty() { gen_key() } else { key }));
    o.insert("Name".into(), json!(val(f, "Name")));
    o.insert("Enable".into(), json!(bval(f, "Enable")));
    o.entry("Type").or_insert_with(|| json!(1));
    o.insert("ExecSecond".into(), parse_num_or_str(&val(f, "ExecSecond")));
    o.insert("ExecMinute".into(), parse_num_or_str(&val(f, "ExecMinute")));
    o.insert("ExecHour".into(), parse_num_or_str(&val(f, "ExecHour")));
    let expr = val(f, "CronExpression").trim().to_string();
    if expr.is_empty() {
        o.remove("CronExpression");
    } else {
        if expr.split_whitespace().count() < 5 {
            return Err("Cron 表达式至少需要 5 个字段（分 时 日 月 周）".into());
        }
        o.insert("CronExpression".into(), json!(expr));
    }
    let jtype = val(f, "JobType");
    let mut job = o.get("Jobs").and_then(|v| v.as_array()).and_then(|a| a.first()).cloned().unwrap_or_else(|| json!({}));
    if !job.is_object() { job = json!({}); }
    let jo = job.as_object_mut().unwrap();
    jo.insert("Key".into(), json!(if val(f, "JobKey").trim().is_empty() { "job1".into() } else { val(f, "JobKey") }));
    jo.insert("Remark".into(), json!(val(f, "JobRemark")));
    jo.insert("Type".into(), json!(jtype));
    let mut opts = jo.get("Options").cloned().unwrap_or_else(|| json!({}));
    if !opts.is_object() { opts = json!({}); }
    if let Some(oo) = opts.as_object_mut() {
        if jtype == "Command" || jtype == "ShellCommand" || jtype == "ExecCommand" {
            oo.insert("Command".into(), json!(val(f, "Command")));
        } else if jtype == "Webhook" || jtype == "HTTPRequest" {
            oo.insert("URL".into(), json!(val(f, "URL")));
            oo.insert("Method".into(), json!(val(f, "Method")));
            let body = val(f, "Body");
            if body.trim().is_empty() {
                oo.remove("Body");
            } else {
                oo.insert("Body".into(), json!(body));
            }
        }
    }
    jo.insert("Options".into(), opts);
    let mut jobs: Vec<Value> = o.get("Jobs").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if jobs.is_empty() {
        jobs.push(job);
    } else {
        jobs[0] = job;
    }
    o.insert("Jobs".into(), json!(jobs));
    Ok(task)
}

#[function_component(CronPage)]
pub fn cron_page() -> Html {
    let tasks = use_state(Vec::<Value>::new);
    let logs = use_state(Vec::<Value>::new);
    let loading = use_state(|| true);
    let error = use_state(|| Option::<String>::None);
    let notice = use_state(|| Option::<String>::None);
    let refresh = use_state(|| 0u32);
    let editing = use_state(|| Option::<Value>::None);
    let form = use_state(default_form);
    let adv = use_state(|| false);
    let adv_json = use_state(String::new);
    let query = use_state(String::new);
    let status = use_state(|| "all".to_string());

    {
        let tasks = tasks.clone();
        let logs = logs.clone();
        let loading = loading.clone();
        let error = error.clone();
        use_effect_with(*refresh, move |_| {
            loading.set(true);
            wasm_bindgen_futures::spawn_local(async move {
                match api::get("/cron/list").await {
                    Ok(v) => tasks.set(v.get("list").and_then(|x| x.as_array()).cloned().unwrap_or_default()),
                    Err(e) => error.set(Some(e.message)),
                }
                if let Ok(v) = api::get("/cron/logs?page=1&pageSize=80").await {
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
        let adv = adv.clone();
        let adv_json = adv_json.clone();
        Callback::from(move |_| {
            form.set(default_form());
            adv.set(false);
            adv_json.set(pretty(&json!({"Name": "", "Enable": true, "Type": 1, "ExecSecond": 0, "ExecMinute": "*/5", "ExecHour": "*", "Jobs": []})));
            editing.set(Some(json!({})));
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
                    <h2>{"计划任务 (Cron)"}</h2>
                    <p>{"支持标准 Cron 表达式或 Lucky 的秒/分/时字段；作业类型包括 Shell 命令与 HTTP Webhook，支持手动立即触发。"}</p>
                </div>
                <div class="toolbar-actions">
                    <button class="ghost-btn" onclick={reload.clone()} disabled={*loading}>{"↻ 刷新"}</button>
                    <button class="primary-btn" onclick={new_task.clone()}>{"＋ 新建任务"}</button>
                </div>
            </div>

            <div class="panel">
                <div class="panel-head">
                    <h3>{"任务列表"}</h3>
                    <span class="muted">{ format!("共 {} 个任务", tasks.len()) }</span>
                </div>
                { list_filter(&query, &status, "搜索任务名称、Key、Cron 表达式或作业内容…", &[("all", "全部"), ("on", "启用"), ("off", "停用")], tasks.len(), filtered_tasks.len()) }
                if filtered_tasks.is_empty() {
                    <div class="empty">{ if tasks.is_empty() { "暂无计划任务，点击「新建任务」创建。" } else { "没有符合筛选条件的计划任务。" } }</div>
                } else {
                    <div class="table-wrap">
                        <table class="table">
                            <thead><tr>
                                <th>{"名称"}</th><th>{"计划"}</th><th>{"状态"}</th><th>{"作业"}</th><th>{"最近执行"}</th><th>{"操作"}</th>
                            </tr></thead>
                            <tbody>
                                { for filtered_tasks.iter().map(|t| {
                                    let key = jstr(t, "Key");
                                    let jobs = t.get("Jobs").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                                    let schedule = if !jstr(t, "CronExpression").is_empty() { jstr(t, "CronExpression") } else { format!("{}:{}:{} (时:分:秒)", jval_str(t, "ExecHour"), jval_str(t, "ExecMinute"), jval_str(t, "ExecSecond")) };
                                    let last = t.get("RunState").or_else(|| t.get("LastRun")).cloned().unwrap_or(Value::Null);
                                    let last_result = last.get("LastResult").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                    let last_time = last.get("LastRunAt").and_then(|v| v.as_u64()).unwrap_or(0);
                                    let job_c = (*t).clone();
                                    let trigger_click = {
                                        let key = key.clone();
                                        let notice = notice.clone();
                                        let error = error.clone();
                                        let refresh = refresh.clone();
                                        Callback::from(move |_| {
                                            let k = key.clone();
                                            let notice = notice.clone();
                                            let error = error.clone();
                                            let refresh = refresh.clone();
                                            wasm_bindgen_futures::spawn_local(async move {
                                                match api::send("POST", "/cron/jobs/trigger", Some(json!({"cronKey": k, "jobIndex": 0}))).await {
                                                    Ok(v) => {
                                                        let ok = v.get("ret").and_then(|x| x.as_i64()).unwrap_or(0) == 0;
                                                        notice.set(Some(if ok { "已触发任务作业，建议查看日志确认结果".into() } else { format!("触发结果: {}", v) }));
                                                        refresh.set(*refresh + 1);
                                                    }
                                                    Err(e) => error.set(Some(e.message)),
                                                }
                                            });
                                        })
                                    };
                                    let edit_click = {
                                        let editing = editing.clone();
                                        let form = form.clone();
                                        let adv = adv.clone();
                                        let adv_json = adv_json.clone();
                                        Callback::from(move |_| {
                                            form.set(task_to_form(&job_c));
                                            adv.set(false);
                                            adv_json.set(pretty(&job_c));
                                            editing.set(Some(job_c.clone()));
                                        })
                                    };
                                    let del_click = {
                                        let key = key.clone();
                                        let notice = notice.clone();
                                        let error = error.clone();
                                        let refresh = refresh.clone();
                                        Callback::from(move |_| {
                                            if let Some(w) = web_sys::window() {
                                                if !w.confirm_with_message(&format!("确认删除计划任务 {key}？")).unwrap_or(false) { return; }
                                            }
                                            let k = key.clone();
                                            let notice = notice.clone();
                                            let error = error.clone();
                                            let refresh = refresh.clone();
                                            wasm_bindgen_futures::spawn_local(async move {
                                                match api::send("DELETE", "/cron/list", Some(json!({"Key": k}))).await {
                                                    Ok(_) => { notice.set(Some("计划任务已删除".into())); refresh.set(*refresh + 1); }
                                                    Err(e) => error.set(Some(e.message)),
                                                }
                                            });
                                        })
                                    };
                                    html! {
                                        <tr>
                                            <td>
                                                <div class="cell-main">{ if jstr(t, "Name").is_empty() { "(未命名)".into() } else { jstr(t, "Name") } }</div>
                                                <div class="cell-sub mono">{ key.clone() }</div>
                                            </td>
                                            <td class="mono">{ schedule }</td>
                                            <td>{ if jbool(t, "Enable", true) { badge("启用", "green") } else { badge("停用", "gray") } }</td>
                                            <td>
                                                { for jobs.iter().map(|j| html! {
                                                    <div class="job-line">
                                                        { badge(jstr(j, "Type"), "blue") }
                                                        <span class="small-text">{ if jstr(j, "Remark").is_empty() { jstr(j, "Key") } else { jstr(j, "Remark") } }</span>
                                                    </div>
                                                }) }
                                            </td>
                                            <td class="small-text muted">
                                                if last_time > 0 { { format!("{} · {}", last_time, last_result) } } else { {"—"} }
                                            </td>
                                            <td class="actions">
                                                <button class="mini-btn" onclick={trigger_click}>{"立即执行"}</button>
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
                    <h3>{"执行日志"}</h3>
                    <button class="mini-btn" onclick={reload.clone()}>{"刷新日志"}</button>
                </div>
                <div class="log-box">
                    { if logs.is_empty() { html! { <div class="empty">{"暂无日志"}</div> } } else {
                        html! { for logs.iter().rev().take(40).map(|l| html! {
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
                Some(ed) => render_cron_modal(ed, editing.clone(), form.clone(), adv.clone(), adv_json.clone(), refresh.clone(), notice.clone(), error.clone()),
                None => Html::default(),
            } }
        </div>
    }
}

fn render_cron_modal(
    ed: Value,
    editing: UseStateHandle<Option<Value>>,
    form: UseStateHandle<HashMap<String, String>>,
    adv: UseStateHandle<bool>,
    adv_json: UseStateHandle<String>,
    refresh: UseStateHandle<u32>,
    notice: UseStateHandle<Option<String>>,
    error: UseStateHandle<Option<String>>,
) -> Html {
    let is_new = jstr(&ed, "Key").is_empty();
    let title = if is_new { "新建计划任务" } else { "编辑计划任务" };
    let on_close = Callback::from({ let editing = editing.clone(); move |_| editing.set(None) });
    let to_json = {
        let adv = adv.clone();
        let adv_json = adv_json.clone();
        let form = form.clone();
        let error = error.clone();
        let base = ed.clone();
        Callback::from(move |_| {
            match form_to_task(&form, if jstr(&base, "Key").is_empty() { None } else { Some(&base) }) {
                Ok(v) => { adv_json.set(pretty(&v)); adv.set(true); }
                Err(e) => error.set(Some(e)),
            }
        })
    };
    let to_form = {
        let adv = adv.clone();
        let adv_json = adv_json.clone();
        let form = form.clone();
        let error = error.clone();
        Callback::from(move |_| {
            match parse_json::<Value>(&adv_json, "任务") {
                Ok(v) if v.is_object() => { form.set(task_to_form(&v)); adv.set(false); }
                Ok(_) => error.set(Some("任务 JSON 必须是对象".into())),
                Err(e) => error.set(Some(e)),
            }
        })
    };
    let save = {
        let editing = editing.clone();
        let form = form.clone();
        let adv = adv.clone();
        let adv_json = adv_json.clone();
        let refresh = refresh.clone();
        let notice = notice.clone();
        let error = error.clone();
        let base = ed.clone();
        let on_close = Callback::from({ let editing = editing.clone(); move |_| editing.set(None) });
        Callback::from(move |_| {
            let is_existing = !jstr(&base, "Key").is_empty();
            let value = if *adv {
                match parse_json::<Value>(&adv_json, "任务") {
                    Ok(v) if v.is_object() => v,
                    Ok(_) => { error.set(Some("任务 JSON 必须是对象".into())); return; }
                    Err(e) => { error.set(Some(e)); return; }
                }
            } else {
                match form_to_task(&form, if is_existing { Some(&base) } else { None }) {
                    Ok(v) => v,
                    Err(e) => { error.set(Some(e)); return; }
                }
            };
            let key = jstr(&value, "Key");
            let (method, path) = if is_existing { ("PUT", format!("/cron/list?key={}", api::enc(&key))) } else { ("POST", "/cron/list".to_string()) };
            let refresh = refresh.clone();
            let notice = notice.clone();
            let error = error.clone();
            let on_close = on_close.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send(method, &path, Some(value)).await {
                    Ok(_) => {
                        notice.set(Some(format!("计划任务 {key} 已保存并生效")));
                        on_close.emit(());
                        refresh.set(*refresh + 1);
                    }
                    Err(e) => error.set(Some(e.message)),
                }
            });
        })
    };
    let jtype = val(&form, "JobType");
    html! {
        <Modal title={title} wide=true on_close={on_close}>
            <div class="tab-row">
                <button class={classes!("tab-btn", (!*adv).then_some("active"))} onclick={{
                    let adv = adv.clone();
                    let to_form = to_form.clone();
                    Callback::from(move |_| { if *adv { to_form.emit(()); } })
                }}>{"表单"}</button>
                <button class={classes!("tab-btn", (*adv).then_some("active"))} onclick={{
                    let adv = adv.clone();
                    let to_json = to_json.clone();
                    Callback::from(move |_| { if !*adv { to_json.emit(()); } })
                }}>{"JSON"}</button>
            </div>
            if *adv {
                <div class="field full">
                    <span>{"任务完整 JSON（可编辑多个 Jobs）"}</span>
                    <textarea class="input textarea mono code-editor" rows="18" value={(*adv_json).clone()} oninput={{
                        let adv_json = adv_json.clone();
                        Callback::from(move |e: web_sys::InputEvent| {
                            if let Some(el) = e.target().and_then(|t| t.dyn_into::<web_sys::HtmlTextAreaElement>().ok()) {
                                adv_json.set(el.value());
                            }
                        })
                    }} />
                </div>
            } else {
                <div class="form-grid">
                    <label class="field"><span>{"任务名称"}</span>
                        <input class="input" value={val(&form, "Name")} oninput={field_input(form.clone(), "Name")} placeholder="例如 每日备份" />
                    </label>
                    <label class="field"><span>{"任务 Key"}</span>
                        <input class="input mono" disabled={!is_new} value={val(&form, "Key")} oninput={field_input(form.clone(), "Key")} />
                    </label>
                    <label class="check-line"><input type="checkbox" checked={bval(&form, "Enable")} onchange={field_check(form.clone(), "Enable")} /><span>{"启用任务"}</span></label>
                    <label class="field"><span>{"Cron 表达式（可选，优先于下面的字段）"}</span>
                        <input class="input mono" value={val(&form, "CronExpression")} oninput={field_input(form.clone(), "CronExpression")} placeholder="*/5 * * * *" />
                    </label>
                    <label class="field"><span>{"秒 (ExecSecond)"}</span>
                        <input class="input mono" value={val(&form, "ExecSecond")} oninput={field_input(form.clone(), "ExecSecond")} placeholder="0 或 *" />
                    </label>
                    <label class="field"><span>{"分 (ExecMinute)"}</span>
                        <input class="input mono" value={val(&form, "ExecMinute")} oninput={field_input(form.clone(), "ExecMinute")} placeholder="*/5" />
                    </label>
                    <label class="field"><span>{"时 (ExecHour)"}</span>
                        <input class="input mono" value={val(&form, "ExecHour")} oninput={field_input(form.clone(), "ExecHour")} placeholder="*" />
                    </label>
                </div>
                <div class="section-title">{"作业（Job 0）"}</div>
                <div class="form-grid">
                    <label class="field"><span>{"作业类型"}</span>
                        <select class="input" onchange={field_change(form.clone(), "JobType")}>
                            { for [("Command", "Shell 命令"), ("Webhook", "HTTP Webhook")].iter().map(|(v, l)| html! {
                                <option value={*v} selected={jtype == *v}>{ *l }</option>
                            }) }
                        </select>
                    </label>
                    <label class="field"><span>{"作业 Key"}</span>
                        <input class="input mono" value={val(&form, "JobKey")} oninput={field_input(form.clone(), "JobKey")} />
                    </label>
                    <label class="field full"><span>{"作业备注"}</span>
                        <input class="input" value={val(&form, "JobRemark")} oninput={field_input(form.clone(), "JobRemark")} />
                    </label>
                    if jtype == "Command" {
                        <label class="field full"><span>{"Shell 命令（由 /bin/sh -c 执行）"}</span>
                            <textarea class="input textarea mono" rows="4" value={val(&form, "Command")} oninput={field_input(form.clone(), "Command")} placeholder="echo hello > /tmp/hello" />
                        </label>
                    } else {
                        <label class="field full"><span>{"Webhook URL"}</span>
                            <input class="input mono" value={val(&form, "URL")} oninput={field_input(form.clone(), "URL")} placeholder="https://example.com/hook" />
                        </label>
                        <label class="field"><span>{"请求方法"}</span>
                            <select class="input" onchange={field_change(form.clone(), "Method")}>
                                { for ["GET", "POST", "PUT", "DELETE"].iter().map(|x| html! {
                                    <option value={*x} selected={val(&form, "Method") == *x}>{ *x }</option>
                                }) }
                            </select>
                        </label>
                        <label class="field full"><span>{"请求体"}</span>
                            <textarea class="input textarea mono" rows="3" value={val(&form, "Body")} oninput={field_input(form.clone(), "Body")} />
                        </label>
                    }
                </div>
            }
            <div class="modal-actions">
                <button class="ghost-btn" onclick={Callback::from({ let editing = editing.clone(); move |_| editing.set(None) })}>{"取消"}</button>
                <button class="primary-btn" onclick={save}>{ if is_new { "创建任务" } else { "保存修改" } }</button>
            </div>
        </Modal>
    }
}
