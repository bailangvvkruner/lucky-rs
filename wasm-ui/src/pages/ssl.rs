use crate::api;
use crate::widgets::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use yew::prelude::*;

fn gen_key() -> String {
    let t = js_sys::Date::now() as u64;
    let r = (js_sys::Math::random() * 65535.0) as u64;
    format!("ssl{:x}{:04x}", t & 0xffffff, r)
}

fn default_form() -> HashMap<String, String> {
    let mut f = HashMap::new();
    set_str(&mut f, "Key", &gen_key());
    set_str(&mut f, "Remark", "");
    set_bool(&mut f, "Enable", true);
    set_str(&mut f, "Domains", "example.com\n*.example.com");
    set_str(&mut f, "CertPEM", "");
    set_str(&mut f, "KeyPEM", "");
    set_str(&mut f, "ACME", "false");
    f
}

fn item_to_form(item: &Value) -> HashMap<String, String> {
    let mut f = default_form();
    set_str(&mut f, "Key", &if jstr(item, "Key").is_empty() { gen_key() } else { jstr(item, "Key") });
    set_str(&mut f, "Remark", &jstr(item, "Remark"));
    set_bool(&mut f, "Enable", jbool(item, "Enable", true));
    let domains: Vec<String> = item
        .pointer("/CertsInfo/Domains")
        .or_else(|| item.get("Domains"))
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    set_str(&mut f, "Domains", &domains.join("\n"));
    set_str(&mut f, "CertPEM", &item.get("CertPEM").or_else(|| item.get("Certificate")).or_else(|| item.get("Cert")).and_then(|v| v.as_str()).unwrap_or("").to_string());
    set_str(&mut f, "KeyPEM", &item.get("KeyPEM").or_else(|| item.get("PrivateKey")).and_then(|v| v.as_str()).unwrap_or("").to_string());
    set_bool(&mut f, "ACME", jbool(item, "EnableACME", false));
    f
}

fn form_to_item(f: &HashMap<String, String>, base: Option<&Value>) -> Result<Value, String> {
    let mut item = base.cloned().unwrap_or_else(|| json!({}));
    if !item.is_object() { item = json!({}); }
    let domains: Vec<String> = val(f, "Domains").lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let cert_pem = val(f, "CertPEM");
    let key_pem = val(f, "KeyPEM");
    if !bval(f, "ACME") && (cert_pem.trim().is_empty() || key_pem.trim().is_empty()) {
        return Err("请填写证书 PEM 与私钥 PEM，或点击「生成自签证书」".into());
    }
    if !cert_pem.trim().is_empty() && !cert_pem.contains("BEGIN CERTIFICATE") {
        return Err("CertPEM 内容无效（缺少 BEGIN CERTIFICATE）".into());
    }
    if !key_pem.trim().is_empty() && !key_pem.contains("PRIVATE KEY") {
        return Err("KeyPEM 内容无效（缺少 PRIVATE KEY）".into());
    }
    let o = item.as_object_mut().unwrap();
    let key = val(f, "Key").trim().to_string();
    o.insert("Key".into(), json!(if key.is_empty() { gen_key() } else { key }));
    o.insert("Remark".into(), json!(val(f, "Remark")));
    o.insert("Enable".into(), json!(bval(f, "Enable")));
    o.insert("EnableACME".into(), json!(bval(f, "ACME")));
    let mut info = o.get("CertsInfo").cloned().unwrap_or_else(|| json!({}));
    if !info.is_object() { info = json!({}); }
    if let Some(io) = info.as_object_mut() {
        io.insert("Domains".into(), json!(domains.clone()));
    }
    o.insert("CertsInfo".into(), info);
    o.insert("Domains".into(), json!(domains));
    if !cert_pem.trim().is_empty() {
        o.insert("CertPEM".into(), json!(cert_pem));
    }
    if !key_pem.trim().is_empty() {
        o.insert("KeyPEM".into(), json!(key_pem));
    }
    Ok(item)
}

#[function_component(SslPage)]
pub fn ssl_page() -> Html {
    let certs = use_state(Vec::<Value>::new);
    let setting = use_state(|| json!({}));
    let logs = use_state(Vec::<Value>::new);
    let loading = use_state(|| true);
    let error = use_state(|| Option::<String>::None);
    let notice = use_state(|| Option::<String>::None);
    let refresh = use_state(|| 0u32);
    let editing = use_state(|| Option::<Value>::None);
    let form = use_state(default_form);
    let show_setting = use_state(|| false);
    let setting_form = use_state(HashMap::<String, String>::new);
    let query = use_state(String::new);
    let status = use_state(|| "all".to_string());

    {
        let certs = certs.clone();
        let setting = setting.clone();
        let logs = logs.clone();
        let loading = loading.clone();
        let error = error.clone();
        use_effect_with(*refresh, move |_| {
            loading.set(true);
            wasm_bindgen_futures::spawn_local(async move {
                match api::get("/ssl").await {
                    Ok(v) => certs.set(v.get("list").and_then(|x| x.as_array()).cloned().unwrap_or_default()),
                    Err(e) => error.set(Some(e.message)),
                }
                if let Ok(v) = api::get("/ssl/setting").await {
                    setting.set(v);
                }
                if let Ok(v) = api::get("/ssl/logs").await {
                    logs.set(v.get("logs").and_then(|x| x.as_array()).cloned().unwrap_or_default());
                }
                loading.set(false);
            });
            || ()
        });
    }

    let reload = { let refresh = refresh.clone(); Callback::from(move |_| refresh.set(*refresh + 1)) };
    let new_cert = {
        let editing = editing.clone();
        let form = form.clone();
        Callback::from(move |_| { form.set(default_form()); editing.set(Some(json!({}))); })
    };
    let open_setting = {
        let setting = setting.clone();
        let setting_form = setting_form.clone();
        let show_setting = show_setting.clone();
        Callback::from(move |_| {
            let mut f = HashMap::new();
            set_str(&mut f, "defaultCertificateKey", &jstr(&setting, "defaultCertificateKey"));
            set_bool(&mut f, "autoSelectIPCertificate", jbool(&setting, "autoSelectIPCertificate", true));
            set_str(&mut f, "defaultACMEEMail", &jstr(&setting, "defaultACMEEMail"));
            set_str(&mut f, "renewalThresholdDays", &jval_str(&setting, "renewalThresholdDays"));
            setting_form.set(f);
            show_setting.set(true);
        })
    };
    let save_setting = {
        let setting = setting.clone();
        let setting_form = setting_form.clone();
        let show_setting = show_setting.clone();
        let notice = notice.clone();
        let error = error.clone();
        let refresh = refresh.clone();
        Callback::from(move |_| {
            let mut s = (*setting).clone();
            if !s.is_object() { s = json!({}); }
            let keys = ["certificateOptions", "syncClientList", "syncClientRevision", "syncClientEnableSupported"];
            if let Some(o) = s.as_object_mut() {
                for k in keys { o.remove(k); }
                o.insert("defaultCertificateKey".into(), json!(val(&setting_form, "defaultCertificateKey")));
                o.insert("autoSelectIPCertificate".into(), json!(bval(&setting_form, "autoSelectIPCertificate")));
                o.insert("defaultACMEEMail".into(), json!(val(&setting_form, "defaultACMEEMail")));
                o.insert("renewalThresholdDays".into(), json!(val(&setting_form, "renewalThresholdDays").parse::<u64>().unwrap_or(30)));
            }
            let show_setting = show_setting.clone();
            let notice = notice.clone();
            let error = error.clone();
            let refresh = refresh.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send("PUT", "/ssl/setting", Some(json!({"setting": s}))).await {
                    Ok(_) => {
                        notice.set(Some("证书全局设置已保存，默认证书热更新".into()));
                        show_setting.set(false);
                        refresh.set(*refresh + 1);
                    }
                    Err(e) => error.set(Some(e.message)),
                }
            });
        })
    };
    let flush = {
        let notice = notice.clone();
        let error = error.clone();
        Callback::from(move |_| {
            let notice = notice.clone();
            let error = error.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send("PUT", "/ssl/flush", Some(json!({}))).await {
                    Ok(_) => notice.set(Some("已请求重新加载证书存储".into())),
                    Err(e) => error.set(Some(e.message)),
                }
            });
        })
    };

    let q_lower = (*query).trim().to_lowercase();
    let st = (*status).clone();
    let filtered_certs: Vec<Value> = certs
        .iter()
        .filter(|c| json_matches(c, &q_lower) && status_matches(c, &st))
        .cloned()
        .collect();

    html! {
        <div class="page">
            { err_banner(&(*error).clone()) }
            { ok_banner(&(*notice).clone()) }
            <div class="toolbar">
                <div class="toolbar-title">
                    <h2>{"SSL/TLS 证书管理"}</h2>
                    <p>{"导入 PEM 证书与私钥、生成自签证书、设置默认证书；SNI 证书在保存后实时热加载，无需重启。"}</p>
                </div>
                <div class="toolbar-actions">
                    <button class="ghost-btn" onclick={flush}>{"⟳ 重载证书"}</button>
                    <button class="ghost-btn" onclick={open_setting.clone()}>{"⚙ 全局设置"}</button>
                    <button class="ghost-btn" onclick={reload.clone()} disabled={*loading}>{"↻ 刷新"}</button>
                    <button class="primary-btn" onclick={new_cert.clone()}>{"＋ 添加证书"}</button>
                </div>
            </div>

            <div class="panel">
                <div class="panel-head">
                    <h3>{"托管证书"}</h3>
                    <span class="muted">{ format!("共 {} 张证书 · 当前默认：{}", certs.len(), jstr(&setting, "defaultCertificateKey")) }</span>
                </div>
                { list_filter(&query, &status, "搜索证书备注、Key 或域名…", &[("all", "全部"), ("on", "启用"), ("off", "停用")], certs.len(), filtered_certs.len()) }
                if filtered_certs.is_empty() {
                    <div class="empty">{ if certs.is_empty() { "暂无托管证书，点击「添加证书」导入或生成自签证书。" } else { "没有符合筛选条件的证书。" } }</div>
                } else {
                    <div class="table-wrap">
                        <table class="table">
                            <thead><tr>
                                <th>{"备注"}</th><th>{"域名"}</th><th>{"状态"}</th><th>{"证书内容"}</th><th>{"操作"}</th>
                            </tr></thead>
                            <tbody>
                                { for filtered_certs.iter().map(|c| {
                                    let key = jstr(c, "Key");
                                    let enabled = jbool(c, "Enable", true);
                                    let domains: Vec<String> = c.pointer("/CertsInfo/Domains").or_else(|| c.get("Domains")).and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
                                    let cert_len = c.get("CertPEM").or_else(|| c.get("Certificate")).and_then(|v| v.as_str()).map(|s| s.len()).unwrap_or(0);
                                    let is_default = jstr(&setting, "defaultCertificateKey") == key;
                                    let key_toggle = key.clone();
                                    let toggle_click = {
                                        let cert_c = (*c).clone();
                                        let error = error.clone();
                                        let notice = notice.clone();
                                        let refresh = refresh.clone();
                                        Callback::from(move |_| {
                                            let mut payload = serde_json::Map::new();
                                            payload.insert("Enable".into(), json!(!jbool(&cert_c, "Enable", true)));
                                            let k = key_toggle.clone();
                                            let error = error.clone();
                                            let notice = notice.clone();
                                            let refresh = refresh.clone();
                                            wasm_bindgen_futures::spawn_local(async move {
                                                match api::send("PUT", &format!("/ssl/{}", api::enc(&k)), Some(Value::Object(payload))).await {
                                                    Ok(_) => { notice.set(Some("证书启用状态已更新".into())); refresh.set(*refresh + 1); }
                                                    Err(e) => error.set(Some(e.message)),
                                                }
                                            });
                                        })
                                    };
                                    let cert_c = (*c).clone();
                                    let edit_click = {
                                        let editing = editing.clone();
                                        let form = form.clone();
                                        Callback::from(move |_| { form.set(item_to_form(&cert_c)); editing.set(Some(cert_c.clone())); })
                                    };
                                    let key_del = key.clone();
                                    let del_click = {
                                        let error = error.clone();
                                        let notice = notice.clone();
                                        let refresh = refresh.clone();
                                        Callback::from(move |_| {
                                            if let Some(w) = web_sys::window() {
                                                if !w.confirm_with_message(&format!("确认删除证书 {key_del}？")).unwrap_or(false) { return; }
                                            }
                                            let k = key_del.clone();
                                            let error = error.clone();
                                            let notice = notice.clone();
                                            let refresh = refresh.clone();
                                            wasm_bindgen_futures::spawn_local(async move {
                                                match api::send("DELETE", &format!("/ssl/{}", api::enc(&k)), None).await {
                                                    Ok(_) => { notice.set(Some(format!("证书 {k} 已删除"))); refresh.set(*refresh + 1); }
                                                    Err(e) => error.set(Some(e.message)),
                                                }
                                            });
                                        })
                                    };
                                    html! {
                                        <tr>
                                            <td>
                                                <div class="cell-main">{ if jstr(c, "Remark").is_empty() { "(未命名)".into() } else { jstr(c, "Remark") } }</div>
                                                <div class="cell-sub mono">{ key.clone() }</div>
                                            </td>
                                            <td>
                                                { for domains.iter().map(|d| html! { <span class="chip mono">{ d.clone() }</span> }) }
                                            </td>
                                            <td>
                                                <div>{ if enabled { badge("启用", "green") } else { badge("停用", "gray") } }</div>
                                                if is_default { <div class="mt4">{ badge("默认", "blue") }</div> }
                                            </td>
                                            <td class="muted small-text">
                                                { if cert_len > 0 { format!("PEM · {} 字符", cert_len) } else { "未提供 PEM".into() } }
                                            </td>
                                            <td class="actions">
                                                <button class="mini-btn" onclick={toggle_click}>{ if enabled { "停用" } else { "启用" } }</button>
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
                <div class="panel-head"><h3>{"证书日志"}</h3></div>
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
                Some(ed) => render_cert_modal(ed, editing.clone(), form.clone(), refresh.clone(), notice.clone(), error.clone()),
                None => Html::default(),
            } }
            if *show_setting {
                <Modal title="证书全局设置" on_close={Callback::from({ let show_setting = show_setting.clone(); move |_| show_setting.set(false) })}>
                    <div class="form-grid">
                        <label class="field full"><span>{"默认证书"}</span>
                            <select class="input" onchange={field_change(setting_form.clone(), "defaultCertificateKey")}>
                                <option value="" selected={val(&setting_form, "defaultCertificateKey").is_empty()}>{"内置自签证书（自动）"}</option>
                                { for certs.iter().map(|c| {
                                    let k = jstr(c, "Key");
                                    let label = format!("{} ({})", if jstr(c, "Remark").is_empty() { k.clone() } else { jstr(c, "Remark") }, k);
                                    html! { <option value={k.clone()} selected={val(&setting_form, "defaultCertificateKey") == k}>{ label }</option> }
                                }) }
                            </select>
                        </label>
                        <label class="check-line"><input type="checkbox" checked={bval(&setting_form, "autoSelectIPCertificate")} onchange={field_check(setting_form.clone(), "autoSelectIPCertificate")} /><span>{"按 IP 自动选择证书"}</span></label>
                        <label class="field"><span>{"ACME 默认邮箱"}</span>
                            <input class="input" value={val(&setting_form, "defaultACMEEMail")} oninput={field_input(setting_form.clone(), "defaultACMEEMail")} placeholder="admin@example.com" />
                        </label>
                        <label class="field"><span>{"续期提前天数"}</span>
                            <input class="input" type="number" value={val(&setting_form, "renewalThresholdDays")} oninput={field_input(setting_form.clone(), "renewalThresholdDays")} />
                        </label>
                    </div>
                    <div class="modal-actions">
                        <button class="ghost-btn" onclick={Callback::from({ let show_setting = show_setting.clone(); move |_| show_setting.set(false) })}>{"取消"}</button>
                        <button class="primary-btn" onclick={save_setting}>{"保存设置"}</button>
                    </div>
                </Modal>
            }
        </div>
    }
}

fn render_cert_modal(
    ed: Value,
    editing: UseStateHandle<Option<Value>>,
    form: UseStateHandle<HashMap<String, String>>,
    refresh: UseStateHandle<u32>,
    notice: UseStateHandle<Option<String>>,
    error: UseStateHandle<Option<String>>,
) -> Html {
    let is_new = jstr(&ed, "Key").is_empty() || !ed.get("CertPEM").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false) && !ed.get("Remark").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false);
    let editing_existing = !jstr(&ed, "Key").is_empty() && ed.get("CertPEM").is_some();
    let title = if editing_existing { "编辑证书" } else { "添加证书" };
    let on_close = Callback::from({ let editing = editing.clone(); move |_| editing.set(None) });
    let generate = {
        let form = form.clone();
        let error = error.clone();
        let notice = notice.clone();
        Callback::from(move |_| {
            let domains: Vec<String> = val(&form, "Domains").lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            let domains = if domains.is_empty() { vec!["localhost".to_string()] } else { domains };
            let form = form.clone();
            let error = error.clone();
            let notice = notice.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send("POST", "/ssl/generate", Some(json!({"domains": domains}))).await {
                    Ok(v) => {
                        let cert = v.get("certPem").and_then(|x| x.as_str()).unwrap_or("").to_string();
                        let key = v.get("keyPem").and_then(|x| x.as_str()).unwrap_or("").to_string();
                        if cert.is_empty() || key.is_empty() {
                            error.set(Some("证书生成响应缺少 certPem/keyPem".into()));
                            return;
                        }
                        let mut f = (*form).clone();
                        f.insert("CertPEM".into(), cert);
                        f.insert("KeyPEM".into(), key);
                        form.set(f);
                        notice.set(Some("已在 Rust 后端生成自签证书并填入下方，点击保存生效".into()));
                    }
                    Err(e) => error.set(Some(e.message)),
                }
            });
        })
    };
    let save = {
        let editing = editing.clone();
        let form = form.clone();
        let refresh = refresh.clone();
        let notice = notice.clone();
        let error = error.clone();
        let on_close = Callback::from({ let editing = editing.clone(); move |_| editing.set(None) });
        Callback::from(move |_| {
            let base = (*editing).clone();
            let existing_key = base.as_ref().map(|v| jstr(v, "Key")).unwrap_or_default();
            let is_existing = !existing_key.is_empty();
            let item = match form_to_item(&form, if is_existing { base.as_ref() } else { None }) {
                Ok(v) => v,
                Err(e) => { error.set(Some(e)); return; }
            };
            let key = jstr(&item, "Key");
            let (method, path) = if is_existing { ("PUT", format!("/ssl/{}", api::enc(&key))) } else { ("POST", "/ssl".to_string()) };
            let refresh = refresh.clone();
            let notice = notice.clone();
            let error = error.clone();
            let on_close = on_close.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send(method, &path, Some(item)).await {
                    Ok(_) => {
                        notice.set(Some(format!("证书 {key} 已保存，TLS 证书存储热加载完成")));
                        on_close.emit(());
                        refresh.set(*refresh + 1);
                    }
                    Err(e) => error.set(Some(e.message)),
                }
            });
        })
    };
    let _ = is_new;
    let pem_count = val(&form, "CertPEM").len();
    html! {
        <Modal title={title} wide=true on_close={on_close}>
            <div class="form-grid">
                <label class="field"><span>{"备注名称"}</span>
                    <input class="input" value={val(&form, "Remark")} oninput={field_input(form.clone(), "Remark")} placeholder="例如 主站泛域名证书" />
                </label>
                <label class="field"><span>{"证书 Key"}</span>
                    <input class="input mono" disabled={editing_existing} value={val(&form, "Key")} oninput={field_input(form.clone(), "Key")} />
                </label>
                <label class="check-line"><input type="checkbox" checked={bval(&form, "Enable")} onchange={field_check(form.clone(), "Enable")} /><span>{"启用证书"}</span></label>
                <label class="field full"><span>{"匹配域名（每行一个，支持 *.example.com）"}</span>
                    <textarea class="input textarea mono" rows="2" value={val(&form, "Domains")} oninput={field_input(form.clone(), "Domains")} />
                </label>
                <div class="field full">
                    <span>{"证书 PEM（CertPEM）"}</span>
                    <textarea class="input textarea mono code-editor-sm" rows="8" value={val(&form, "CertPEM")} oninput={field_input(form.clone(), "CertPEM")} placeholder="-----BEGIN CERTIFICATE-----" />
                </div>
                <div class="field full">
                    <span>{"私钥 PEM（KeyPEM）"}</span>
                    <textarea class="input textarea mono code-editor-sm" rows="6" value={val(&form, "KeyPEM")} oninput={field_input(form.clone(), "KeyPEM")} placeholder="-----BEGIN PRIVATE KEY-----" />
                </div>
            </div>
            <div class="hint">{ format!("当前 PEM 长度：{} 字符。可点击下方按钮用 Rust rcgen 生成自签证书（包含上方填写的域名）。", pem_count) }</div>
            <div class="modal-actions spread">
                <button class="ghost-btn" onclick={generate}>{"✦ 生成自签证书"}</button>
                <div class="actions">
                    <button class="ghost-btn" onclick={Callback::from({ let editing = editing.clone(); move |_| editing.set(None) })}>{"取消"}</button>
                    <button class="primary-btn" onclick={save}>{ if editing_existing { "保存并热加载" } else { "添加证书" } }</button>
                </div>
            </div>
        </Modal>
    }
}
