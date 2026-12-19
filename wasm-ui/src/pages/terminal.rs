use crate::api;
use crate::widgets::*;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{BinaryType, HtmlElement, HtmlInputElement, MessageEvent, WebSocket};
use yew::prelude::*;

fn gen_key() -> String {
    let t = js_sys::Date::now() as u64;
    let r = (js_sys::Math::random() * 65535.0) as u64;
    format!("term{:x}{:04x}", t & 0xffffff, r)
}

fn default_form(shells: &[Value]) -> HashMap<String, String> {
    let mut f = HashMap::new();
    set_str(&mut f, "Key", &gen_key());
    set_str(&mut f, "Name", "");
    set_str(&mut f, "Type", "local");
    let default_shell = shells.first().and_then(|s| s.get("path")).and_then(|v| v.as_str()).unwrap_or("/bin/sh").to_string();
    set_str(&mut f, "Shell", &default_shell);
    set_str(&mut f, "WorkingDir", "");
    set_bool(&mut f, "Enable", true);
    f
}

fn conn_to_form(c: &Value) -> HashMap<String, String> {
    let mut f = HashMap::new();
    set_str(&mut f, "Key", &if jstr(c, "Key").is_empty() { gen_key() } else { jstr(c, "Key") });
    set_str(&mut f, "Name", &jstr(c, "Name"));
    set_str(&mut f, "Type", &if jstr(c, "Type").is_empty() { "local".into() } else { jstr(c, "Type") });
    set_str(&mut f, "Shell", &jstr(c, "Shell"));
    set_str(&mut f, "WorkingDir", &jstr(c, "WorkingDir"));
    set_bool(&mut f, "Enable", jbool(c, "Enable", true));
    f
}

fn form_to_conn(f: &HashMap<String, String>, base: Option<&Value>) -> Value {
    let mut v = base.cloned().unwrap_or_else(|| json!({}));
    if !v.is_object() { v = json!({}); }
    let o = v.as_object_mut().unwrap();
    let key = val(f, "Key").trim().to_string();
    o.insert("Key".into(), json!(if key.is_empty() { gen_key() } else { key }));
    o.insert("Name".into(), json!(val(f, "Name")));
    o.insert("Type".into(), json!(if val(f, "Type").is_empty() { "local".into() } else { val(f, "Type") }));
    o.insert("Shell".into(), json!(val(f, "Shell")));
    o.insert("WorkingDir".into(), json!(val(f, "WorkingDir")));
    o.insert("Enable".into(), json!(bval(f, "Enable")));
    v
}

#[derive(Clone, PartialEq)]
struct ActiveTerm {
    id: u32,
    mode: String, // "connect" | "attach"
    key: String,
    title: String,
}

#[function_component(TerminalPage)]
pub fn terminal_page() -> Html {
    let connections = use_state(Vec::<Value>::new);
    let shells = use_state(Vec::<Value>::new);
    let sessions = use_state(Vec::<Value>::new);
    let loading = use_state(|| true);
    let error = use_state(|| Option::<String>::None);
    let notice = use_state(|| Option::<String>::None);
    let refresh = use_state(|| 0u32);
    let editing = use_state(|| Option::<Value>::None);
    let form = use_state(HashMap::<String, String>::new);
    let active = use_state(|| Option::<ActiveTerm>::None);
    let next_id = use_state(|| 1u32);
    let query = use_state(String::new);
    let status = use_state(|| "all".to_string());

    {
        let connections = connections.clone();
        let shells = shells.clone();
        let sessions = sessions.clone();
        let loading = loading.clone();
        let error = error.clone();
        use_effect_with(*refresh, move |_| {
            loading.set(true);
            wasm_bindgen_futures::spawn_local(async move {
                match api::get("/webterminal/connections").await {
                    Ok(v) => connections.set(v.get("list").and_then(|x| x.as_array()).cloned().unwrap_or_default()),
                    Err(e) => error.set(Some(e.message)),
                }
                if let Ok(v) = api::get("/webterminal/shells").await {
                    shells.set(v.get("shells").and_then(|x| x.as_array()).cloned().unwrap_or_default());
                }
                if let Ok(v) = api::get("/webterminal/sessions").await {
                    sessions.set(v.get("list").and_then(|x| x.as_array()).cloned().unwrap_or_default());
                }
                loading.set(false);
            });
            || ()
        });
    }

    let reload = { let refresh = refresh.clone(); Callback::from(move |_| refresh.set(*refresh + 1)) };
    let new_conn = {
        let editing = editing.clone();
        let form = form.clone();
        let shells = shells.clone();
        Callback::from(move |_| {
            form.set(default_form(&shells));
            editing.set(Some(json!({})));
        })
    };

    let q_lower = (*query).trim().to_lowercase();
    let st = (*status).clone();
    let filtered_connections: Vec<Value> = connections
        .iter()
        .filter(|c| json_matches(c, &q_lower) && status_matches(c, &st))
        .cloned()
        .collect();

    let close_term = {
        let active = active.clone();
        let refresh = refresh.clone();
        Callback::from(move |_| {
            active.set(None);
            refresh.set(*refresh + 1);
        })
    };

    html! {
        <div class="page terminal-page">
            { err_banner(&(*error).clone()) }
            { ok_banner(&(*notice).clone()) }
            <div class="toolbar">
                <div class="toolbar-title">
                    <h2>{"Web 终端"}</h2>
                    <p>{"基于真实 PTY 的本地 Shell 终端，通过 WebSocket 实时传输；前端使用 Rust vt100 解析器渲染 ANSI 颜色与光标。"}</p>
                </div>
                <div class="toolbar-actions">
                    <button class="ghost-btn" onclick={reload.clone()} disabled={*loading}>{"↻ 刷新"}</button>
                    <button class="primary-btn" onclick={new_conn.clone()}>{"＋ 新建连接"}</button>
                </div>
            </div>

            { match (*active).clone() {
                Some(t) => html! {
                    <div class="panel term-panel">
                        <div class="term-bar">
                            <div class="term-bar-left">
                                <span class="term-dot red"></span><span class="term-dot amber"></span><span class="term-dot green"></span>
                                <span class="term-title">{ t.title.clone() }</span>
                                <span class="chip mono">{ if t.mode == "connect" { "new session" } else { "attached" } }</span>
                            </div>
                            <button class="mini-btn danger" onclick={{
                                let close_term = close_term.clone();
                                Callback::from(move |_| close_term.emit(()))
                            }}>{"关闭终端"}</button>
                        </div>
                        <TerminalView
                            key={t.id}
                            term_key={t.key.clone()}
                            mode={t.mode.clone()}
                            on_close={Callback::from({ let close_term = close_term.clone(); move |_| close_term.emit(()) })}
                        />
                    </div>
                },
                None => Html::default(),
            } }

            <div class="term-grid">
                <div class="panel">
                    <div class="panel-head">
                        <h3>{"终端连接"}</h3>
                        <span class="muted">{ format!("共 {} 个连接", connections.len()) }</span>
                    </div>
                    { list_filter(&query, &status, "搜索连接名称、Key、Shell 或目录…", &[("all", "全部"), ("on", "启用"), ("off", "停用")], connections.len(), filtered_connections.len()) }
                    if filtered_connections.is_empty() {
                        <div class="empty">{ if connections.is_empty() { "还没有终端连接，点击「新建连接」添加一个本地 Shell。" } else { "没有符合筛选条件的终端连接。" } }</div>
                    } else {
                        <div class="table-wrap">
                            <table class="table compact">
                                <thead><tr><th>{"名称"}</th><th>{"类型"}</th><th>{"Shell"}</th><th>{"工作目录"}</th><th>{"操作"}</th></tr></thead>
                                <tbody>
                                    { for filtered_connections.iter().map(|c| {
                                        let key = jstr(c, "Key");
                                        let name = if jstr(c, "Name").is_empty() { key.clone() } else { jstr(c, "Name") };
                                        let key_open = key.clone();
                                        let title_open = name.clone();
                                        let open_click = {
                                            let active = active.clone();
                                            let next_id = next_id.clone();
                                            Callback::from(move |_| {
                                                let id = *next_id;
                                                next_id.set(id + 1);
                                                active.set(Some(ActiveTerm { id, mode: "connect".into(), key: key_open.clone(), title: title_open.clone() }));
                                            })
                                        };
                                        let conn_c = (*c).clone();
                                        let edit_click = {
                                            let editing = editing.clone();
                                            let form = form.clone();
                                            Callback::from(move |_| { form.set(conn_to_form(&conn_c)); editing.set(Some(conn_c.clone())); })
                                        };
                                        let key_del = key.clone();
                                        let del_click = {
                                            let error = error.clone();
                                            let notice = notice.clone();
                                            let refresh = refresh.clone();
                                            Callback::from(move |_| {
                                                if let Some(w) = web_sys::window() {
                                                    if !w.confirm_with_message(&format!("确认删除终端连接 {key_del}？")).unwrap_or(false) { return; }
                                                }
                                                let k = key_del.clone();
                                                let error = error.clone();
                                                let notice = notice.clone();
                                                let refresh = refresh.clone();
                                                wasm_bindgen_futures::spawn_local(async move {
                                                    match api::send("DELETE", &format!("/webterminal/connections/{}", api::enc(&k)), None).await {
                                                        Ok(_) => { notice.set(Some(format!("连接 {k} 已删除"))); refresh.set(*refresh + 1); }
                                                        Err(e) => error.set(Some(e.message)),
                                                    }
                                                });
                                            })
                                        };
                                        html! {
                                            <tr>
                                                <td>
                                                    <div class="cell-main">{ name }</div>
                                                    <div class="cell-sub mono">{ key.clone() }</div>
                                                </td>
                                                <td>{ badge(jstr(c, "Type"), if jstr(c, "Type") == "local" { "green" } else { "blue" }) }</td>
                                                <td class="mono small-text">{ jstr(c, "Shell") }</td>
                                                <td class="mono small-text">{ jstr(c, "WorkingDir") }</td>
                                                <td class="actions">
                                                    <button class="mini-btn primary" onclick={open_click}>{"打开终端"}</button>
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
                        <h3>{"活跃会话"}</h3>
                        <span class="muted">{ format!("{} 个", sessions.len()) }</span>
                    </div>
                    if sessions.is_empty() {
                        <div class="empty">{"当前没有活跃的终端会话。"}</div>
                    } else {
                        <div class="session-list">
                            { for sessions.iter().map(|s| {
                                let id = jstr(s, "id");
                                let title = format!("{} · {}", s.get("connectionKey").and_then(|v| v.as_str()).unwrap_or("shell"), s.get("idShort").and_then(|v| v.as_str()).unwrap_or(""));
                                let id_open = id.clone();
                                let title_open = title.clone();
                                let attach_click = {
                                    let active = active.clone();
                                    let next_id = next_id.clone();
                                    Callback::from(move |_| {
                                        let nid = *next_id;
                                        next_id.set(nid + 1);
                                        active.set(Some(ActiveTerm { id: nid, mode: "attach".into(), key: id_open.clone(), title: title_open.clone() }));
                                    })
                                };
                                let id_close = id.clone();
                                let close_click = {
                                    let notice = notice.clone();
                                    let error = error.clone();
                                    let refresh = refresh.clone();
                                    Callback::from(move |_| {
                                        let id = id_close.clone();
                                        let notice = notice.clone();
                                        let error = error.clone();
                                        let refresh = refresh.clone();
                                        wasm_bindgen_futures::spawn_local(async move {
                                            match api::send("DELETE", &format!("/webterminal/sessions/{}", api::enc(&id)), None).await {
                                                Ok(_) => { notice.set(Some("会话已关闭".into())); refresh.set(*refresh + 1); }
                                                Err(e) => error.set(Some(e.message)),
                                            }
                                        });
                                    })
                                };
                                html! {
                                    <div class="session-row">
                                        <div>
                                            <div class="cell-main">{ title }</div>
                                            <div class="cell-sub mono">{ id.clone() }</div>
                                        </div>
                                        <div class="actions">
                                            <button class="mini-btn" onclick={attach_click}>{"接入"}</button>
                                            <button class="mini-btn danger" onclick={close_click}>{"结束"}</button>
                                        </div>
                                    </div>
                                }
                            }) }
                        </div>
                    }
                </div>
            </div>

            { match (*editing).clone() {
                Some(ed) => render_conn_modal(ed, editing.clone(), form.clone(), shells.clone(), refresh.clone(), notice.clone(), error.clone()),
                None => Html::default(),
            } }
        </div>
    }
}

fn render_conn_modal(
    ed: Value,
    editing: UseStateHandle<Option<Value>>,
    form: UseStateHandle<HashMap<String, String>>,
    shells: UseStateHandle<Vec<Value>>,
    refresh: UseStateHandle<u32>,
    notice: UseStateHandle<Option<String>>,
    error: UseStateHandle<Option<String>>,
) -> Html {
    let is_new = jstr(&ed, "Key").is_empty();
    let title = if is_new { "新建终端连接" } else { "编辑终端连接" };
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
            let conn = form_to_conn(&form, base.as_ref());
            let key = jstr(&conn, "Key");
            let (method, path) = if base.is_some() { ("PUT", format!("/webterminal/connections/{}", api::enc(&key))) } else { ("POST", "/webterminal/connections".to_string()) };
            let refresh = refresh.clone();
            let notice = notice.clone();
            let error = error.clone();
            let on_close = on_close.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send(method, &path, Some(conn)).await {
                    Ok(_) => {
                        notice.set(Some(format!("终端连接 {key} 已保存")));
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
                <label class="field"><span>{"连接名称"}</span>
                    <input class="input" value={val(&form, "Name")} oninput={field_input(form.clone(), "Name")} placeholder="例如 本地 Shell" />
                </label>
                <label class="field"><span>{"连接 Key"}</span>
                    <input class="input mono" disabled={!is_new} value={val(&form, "Key")} oninput={field_input(form.clone(), "Key")} />
                </label>
                <label class="field"><span>{"连接类型"}</span>
                    <select class="input" onchange={field_change(form.clone(), "Type")}>
                        <option value="local" selected={val(&form, "Type") == "local"}>{"local · 本机 PTY Shell"}</option>
                    </select>
                </label>
                <label class="field"><span>{"Shell 路径"}</span>
                    <input class="input mono" list="wasm-shell-list" value={val(&form, "Shell")} oninput={field_input(form.clone(), "Shell")} placeholder="/bin/sh" />
                    <datalist id="wasm-shell-list">
                        { for shells.iter().map(|s| {
                            let p = jstr(s, "path");
                            let n = jstr(s, "name");
                            html! { <option value={p.clone()} label={n}></option> }
                        }) }
                    </datalist>
                </label>
                <label class="field"><span>{"工作目录（可选）"}</span>
                    <input class="input mono" value={val(&form, "WorkingDir")} oninput={field_input(form.clone(), "WorkingDir")} placeholder="/" />
                </label>
                <label class="check-line"><input type="checkbox" checked={bval(&form, "Enable")} onchange={field_check(form.clone(), "Enable")} /><span>{"启用连接"}</span></label>
            </div>
            <div class="hint">{"当前后端支持本机 PTY Shell（bash / sh 等）；SSH / Telnet 连接需要在后续版本中接入。"}</div>
            <div class="modal-actions">
                <button class="ghost-btn" onclick={Callback::from({ let editing = editing.clone(); move |_| editing.set(None) })}>{"取消"}</button>
                <button class="primary-btn" onclick={save}>{ if is_new { "创建连接" } else { "保存修改" } }</button>
            </div>
        </Modal>
    }
}

#[derive(Properties, PartialEq)]
struct TerminalViewProps {
    term_key: String,
    mode: String,
    on_close: Callback<()>,
}

fn ansi_color(c: vt100::Color, default: &str) -> String {
    match c {
        vt100::Color::Default => default.to_string(),
        vt100::Color::Idx(i) => match i {
            0 => "#1c1f24".into(),
            1 => "#e06c75".into(),
            2 => "#98c379".into(),
            3 => "#e5c07b".into(),
            4 => "#61afef".into(),
            5 => "#c678dd".into(),
            6 => "#56b6c2".into(),
            7 => "#d4dae3".into(),
            8 => "#5c6370".into(),
            9 => "#ff7b87".into(),
            10 => "#b5e890".into(),
            11 => "#ffd68a".into(),
            12 => "#82c2ff".into(),
            13 => "#e09cff".into(),
            14 => "#7fe3ef".into(),
            15 => "#ffffff".into(),
            _ => {
                let v = i.saturating_sub(16);
                let r = if v / 36 > 0 { 55 + (v / 36) * 40 } else { 0 };
                let g = if (v % 36) / 6 > 0 { 55 + ((v % 36) / 6) * 40 } else { 0 };
                let b = if v % 6 > 0 { 55 + (v % 6) * 40 } else { 0 };
                format!("#{r:02x}{g:02x}{b:02x}")
            }
        },
        vt100::Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
    }
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn render_screen(screen: &vt100::Screen) -> String {
    let (rows, cols) = screen.size();
    let (cur_r, cur_c) = screen.cursor_position();
    let mut out: Vec<String> = Vec::with_capacity(rows as usize);
    for r in 0..rows {
        let mut cur_style = String::new();
        let mut buf = String::new();
        let mut line = String::new();
        for c in 0..cols {
            let cell = screen.cell(r, c);
            let text = cell.map(|x| x.contents().to_string()).filter(|t| !t.is_empty()).unwrap_or_else(|| " ".into());
            let mut fg = "#ccd6e0".to_string();
            let mut bg = "transparent".to_string();
            let mut bold = false;
            let mut underline = false;
            if let Some(cell) = cell {
                fg = ansi_color(cell.fgcolor(), "#ccd6e0");
                bg = ansi_color(cell.bgcolor(), "transparent");
                if cell.inverse() {
                    std::mem::swap(&mut fg, &mut bg);
                }
                bold = cell.bold();
                underline = cell.underline();
            }
            if r == cur_r && c == cur_c {
                std::mem::swap(&mut fg, &mut bg);
                if bg == "transparent" {
                    bg = "#e8edf5".into();
                    fg = "#0d1117".into();
                }
            }
            let style = format!(
                "color:{fg};background:{bg};{}{}",
                if bold { "font-weight:600;" } else { "" },
                if underline { "text-decoration:underline;" } else { "" }
            );
            if style != cur_style {
                if !buf.is_empty() {
                    line.push_str(&format!("<span style=\"{cur_style}\">{buf}</span>"));
                    buf.clear();
                }
                cur_style = style;
            }
            buf.push_str(&escape_html(&text));
        }
        if !buf.is_empty() {
            line.push_str(&format!("<span style=\"{cur_style}\">{buf}</span>"));
        }
        out.push(line);
    }
    out.join("\n")
}

#[function_component(TerminalView)]
fn terminal_view(props: &TerminalViewProps) -> Html {
    let parser = use_state(|| Rc::new(RefCell::new(vt100::Parser::new(30, 120, 500))));
    let screen_html = use_state(|| Html::default());
    let status = use_state(|| "正在连接…".to_string());
    let session_id = use_state(|| Option::<String>::None);
    let ws_ref = use_state(|| Rc::new(RefCell::<Option<WebSocket>>::new(None)));
    let term_ref = NodeRef::default();

    {
        let parser = parser.clone();
        let screen_html = screen_html.clone();
        let status = status.clone();
        let session_id = session_id.clone();
        let ws_ref = ws_ref.clone();
        let term_ref = term_ref.clone();
        let term_key = props.term_key.clone();
        let mode = props.mode.clone();
        use_effect_with((), move |_| {
            let ws_opt = if let Some(window) = web_sys::window() {
                let loc = window.location();
                let proto = if loc.protocol().map(|p| p == "https:").unwrap_or(false) { "wss" } else { "ws" };
                let host = loc.host().unwrap_or_else(|_| "127.0.0.1".into());
                let token = api::token().unwrap_or_default();
                let kind = if mode == "attach" { "attach" } else { "connect" };
                let url = format!(
                    "{proto}://{host}/lucky/api/webterminal/{kind}/{key}?Lucky-Admin-Token={token}",
                    key = api::enc(&term_key)
                );
                match WebSocket::new(&url) {
                    Ok(w) => Some(w),
                    Err(e) => {
                        status.set(format!("WebSocket 创建失败: {e:?}"));
                        None
                    }
                }
            } else {
                status.set("浏览器窗口不可用".into());
                None
            };
            if let Some(ws) = ws_opt {
                ws.set_binary_type(BinaryType::Arraybuffer);
                *ws_ref.borrow_mut() = Some(ws.clone());
                {
                    let ws_open = ws.clone();
                    let status_open = status.clone();
                    let cb = Closure::<dyn FnMut(JsValue)>::wrap(Box::new(move |_ev: JsValue| {
                        status_open.set("已连接 · 正在启动 Shell".into());
                        let _ = ws_open.send_with_str("{\"type\":\"resize\",\"cols\":120,\"rows\":30}");
                    }));
                    ws.set_onopen(Some(cb.as_ref().unchecked_ref()));
                    cb.forget();
                }
                {
                    let parser = parser.clone();
                    let screen_html = screen_html.clone();
                    let status = status.clone();
                    let session_id = session_id.clone();
                    let cb = Closure::<dyn FnMut(MessageEvent)>::wrap(Box::new(move |ev: MessageEvent| {
                        let data = ev.data();
                        if let Some(text) = data.as_string() {
                            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                                match v.get("type").and_then(|x| x.as_str()).unwrap_or("") {
                                    "connected" | "attached" => {
                                        if let Some(id) = v.get("sessionId").and_then(|x| x.as_str()) {
                                            session_id.set(Some(id.to_string()));
                                        }
                                        status.set("就绪 · 点击终端区域后可直接输入".into());
                                    }
                                    "exit" => {
                                        status.set("Shell 已退出".into());
                                    }
                                    _ => {}
                                }
                            }
                        } else if data.is_object() {
                            let arr = js_sys::Uint8Array::new(&data);
                            let bytes = arr.to_vec();
                            if !bytes.is_empty() {
                                parser.borrow_mut().process(&bytes);
                                let rendered = render_screen(parser.borrow().screen());
                                screen_html.set(Html::from_html_unchecked(AttrValue::from(rendered)));
                            }
                        }
                    }));
                    ws.set_onmessage(Some(cb.as_ref().unchecked_ref()));
                    cb.forget();
                }
                {
                    let status = status.clone();
                    let cb = Closure::<dyn FnMut(JsValue)>::wrap(Box::new(move |_ev: JsValue| {
                        status.set("连接已关闭".into());
                    }));
                    ws.set_onclose(Some(cb.as_ref().unchecked_ref()));
                    cb.forget();
                }
                {
                    let status = status.clone();
                    let cb = Closure::<dyn FnMut(JsValue)>::wrap(Box::new(move |_ev: JsValue| {
                        status.set("WebSocket 发生错误".into());
                    }));
                    ws.set_onerror(Some(cb.as_ref().unchecked_ref()));
                    cb.forget();
                }
                if let Some(el) = term_ref.cast::<HtmlElement>() {
                    let _ = el.focus();
                }
            }
            let ws_ref_cleanup = ws_ref.clone();
            move || {
                if let Some(w) = ws_ref_cleanup.borrow_mut().take() {
                    let _ = w.close();
                }
            }
        });
    }

    let send = {
        let ws_ref = ws_ref.clone();
        move |data: String| {
            if let Some(ws) = ws_ref.borrow().as_ref() {
                let _ = ws.send_with_str(&data);
            }
        }
    };

    let onkeydown = {
        let send = send.clone();
        Callback::from(move |e: web_sys::KeyboardEvent| {
            if e.meta_key() {
                return;
            }
            let key = e.key();
            let data = if e.ctrl_key() {
                if key.len() == 1 {
                    let ch = key.chars().next().unwrap().to_ascii_uppercase();
                    let code = (ch as u8).wrapping_sub(64);
                    Some((code as char).to_string())
                } else {
                    None
                }
            } else {
                match key.as_str() {
                    "Enter" => Some("\r".to_string()),
                    "Backspace" => Some("\u{7f}".to_string()),
                    "Tab" => Some("\t".to_string()),
                    "Escape" => Some("\u{1b}".to_string()),
                    "ArrowUp" => Some("\u{1b}[A".to_string()),
                    "ArrowDown" => Some("\u{1b}[B".to_string()),
                    "ArrowRight" => Some("\u{1b}[C".to_string()),
                    "ArrowLeft" => Some("\u{1b}[D".to_string()),
                    "Home" => Some("\u{1b}[H".to_string()),
                    "End" => Some("\u{1b}[F".to_string()),
                    "PageUp" => Some("\u{1b}[5~".to_string()),
                    "PageDown" => Some("\u{1b}[6~".to_string()),
                    "Delete" => Some("\u{1b}[3~".to_string()),
                    "Insert" => Some("\u{1b}[2~".to_string()),
                    other if other.chars().count() == 1 => Some(other.to_string()),
                    _ => None,
                }
            };
            if let Some(d) = data {
                e.prevent_default();
                send(d);
            }
        })
    };

    let onpaste = {
        let send = send.clone();
        Callback::from(move |e: web_sys::Event| {
            let Some(ce) = e.dyn_ref::<web_sys::ClipboardEvent>() else { return; };
            if let Some(dt) = ce.clipboard_data() {
                if let Ok(text) = dt.get_data("text/plain") {
                    if !text.is_empty() {
                        e.prevent_default();
                        send(text);
                    }
                }
            }
        })
    };

    let onmousedown = {
        let term_ref = term_ref.clone();
        Callback::from(move |_| {
            if let Some(el) = term_ref.cast::<HtmlElement>() {
                let _ = el.focus();
            }
        })
    };

    html! {
        <div class="term-wrap">
            <div class="term-status">
                <span class={classes!("status-dot", if *status == "连接已关闭" || status.contains("错误") || status.contains("失败") { Some("off") } else { None })}></span>
                <span>{ (*status).clone() }</span>
                if let Some(id) = (*session_id).clone() {
                    <span class="chip mono">{ format!("session {}", id.chars().take(8).collect::<String>()) }</span>
                }
            </div>
            <div
                class="term-screen-wrap"
                tabindex="0"
                ref={term_ref}
                onkeydown={onkeydown}
                onmousedown={onmousedown}
                onpaste={onpaste}
            >
                <pre class="term-screen">{ (*screen_html).clone() }</pre>
            </div>
        </div>
    }
}
