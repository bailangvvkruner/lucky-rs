use gloo_events::EventListener;
use std::collections::HashMap;
use wasm_bindgen::JsCast;
use web_sys::{HtmlInputElement, HtmlSelectElement, HtmlTextAreaElement};
use yew::prelude::*;

#[derive(Properties, PartialEq)]
pub struct ModalProps {
    pub title: AttrValue,
    #[prop_or_default]
    pub wide: bool,
    pub on_close: Callback<()>,
    pub children: Children,
}

#[function_component(Modal)]
pub fn modal(props: &ModalProps) -> Html {
    let close = props.on_close.clone();
    let close2 = props.on_close.clone();
    {
        let close_esc = props.on_close.clone();
        use_effect_with((), move |_| {
            let window = web_sys::window().expect("window");
            let listener = EventListener::new(&window, "keydown", move |e: &web_sys::Event| {
                if let Some(ke) = e.dyn_ref::<web_sys::KeyboardEvent>() {
                    if ke.key() == "Escape" {
                        close_esc.emit(());
                    }
                }
            });
            move || drop(listener)
        });
    }
    let backdrop = Callback::from(move |e: MouseEvent| {
        if e.target()
            .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
            .map(|el| el.class_name().contains("modal-backdrop"))
            .unwrap_or(false)
        {
            close.emit(());
        }
    });
    html! {
        <div class="modal-backdrop drawer-backdrop" onclick={backdrop}>
            <aside class={classes!("modal", "drawer", props.wide.then_some("modal-wide"), props.wide.then_some("drawer-wide"))} role="dialog" aria-modal="true">
                <div class="modal-head drawer-head">
                    <div class="drawer-title">
                        <span class="drawer-kicker">{"LUCKY · 配置面板"}</span>
                        <h3>{ &props.title }</h3>
                    </div>
                    <button class="icon-btn" onclick={Callback::from(move |_| close2.emit(()))} title="关闭 (Esc)">{"×"}</button>
                </div>
                <div class="modal-body drawer-body">{ for props.children.iter() }</div>
            </aside>
        </div>
    }
}

pub fn input_value_event(e: &InputEvent) -> String {
    let Some(target) = e.target() else { return String::new() };
    if let Some(el) = target.dyn_ref::<HtmlInputElement>() {
        return el.value();
    }
    if let Some(el) = target.dyn_ref::<HtmlTextAreaElement>() {
        return el.value();
    }
    if let Some(el) = target.dyn_ref::<HtmlSelectElement>() {
        return el.value();
    }
    String::new()
}

pub fn change_value_event(e: &Event) -> String {
    let Some(target) = e.target() else { return String::new() };
    if let Some(el) = target.dyn_ref::<HtmlSelectElement>() {
        return el.value();
    }
    if let Some(el) = target.dyn_ref::<HtmlInputElement>() {
        return el.value();
    }
    if let Some(el) = target.dyn_ref::<HtmlTextAreaElement>() {
        return el.value();
    }
    String::new()
}

pub fn checked_event(e: &Event) -> bool {
    e.target()
        .and_then(|t| t.dyn_into::<HtmlInputElement>().ok())
        .map(|el| el.checked())
        .unwrap_or(false)
}

pub fn field_input(form: UseStateHandle<HashMap<String, String>>, key: &'static str) -> Callback<InputEvent> {
    Callback::from(move |e: InputEvent| {
        let mut f = (*form).clone();
        f.insert(key.to_string(), input_value_event(&e));
        form.set(f);
    })
}

pub fn field_change(form: UseStateHandle<HashMap<String, String>>, key: &'static str) -> Callback<Event> {
    Callback::from(move |e: Event| {
        let mut f = (*form).clone();
        f.insert(key.to_string(), change_value_event(&e));
        form.set(f);
    })
}

pub fn field_check(form: UseStateHandle<HashMap<String, String>>, key: &'static str) -> Callback<Event> {
    Callback::from(move |e: Event| {
        let mut f = (*form).clone();
        f.insert(key.to_string(), if checked_event(&e) { "true".into() } else { "false".into() });
        form.set(f);
    })
}

pub fn val(form: &HashMap<String, String>, key: &str) -> String {
    form.get(key).cloned().unwrap_or_default()
}

pub fn bval(form: &HashMap<String, String>, key: &str) -> bool {
    matches!(form.get(key).map(|s| s.as_str()), Some("true") | Some("1") | Some("on"))
}

pub fn set_bool(form: &mut HashMap<String, String>, key: &str, v: bool) {
    form.insert(key.to_string(), if v { "true".into() } else { "false".into() });
}

pub fn set_str(form: &mut HashMap<String, String>, key: &str, v: &str) {
    form.insert(key.to_string(), v.to_string());
}

pub fn jstr(v: &serde_json::Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .unwrap_or_default()
}

pub fn jval_str(v: &serde_json::Value, key: &str) -> String {
    match v.get(key) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

pub fn jbool(v: &serde_json::Value, key: &str, default: bool) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(default)
}

pub fn ju64(v: &serde_json::Value, key: &str) -> u64 {
    v.get(key)
        .and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))
        .unwrap_or(0)
}

pub fn parse_json<T: serde::de::DeserializeOwned>(text: &str, what: &str) -> Result<T, String> {
    serde_json::from_str::<T>(text).map_err(|e| format!("{what} JSON 格式错误: {e}"))
}

pub fn pretty(v: &serde_json::Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_else(|_| "{}".into())
}

pub fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}

pub fn badge(text: impl Into<AttrValue>, kind: &str) -> Html {
    html! { <span class={classes!("badge", kind.to_string())}>{ text.into() }</span> }
}

pub fn err_banner(msg: &Option<String>) -> Html {
    match msg {
        Some(m) if !m.is_empty() => html! { <div class="banner banner-error">{ m }</div> },
        _ => Html::default(),
    }
}

pub fn ok_banner(msg: &Option<String>) -> Html {
    match msg {
        Some(m) if !m.is_empty() => html! { <div class="banner banner-ok">{ m }</div> },
        _ => Html::default(),
    }
}

pub fn loading_block(on: bool) -> Html {
    if on {
        html! { <div class="loading">{"加载中…"}</div> }
    } else {
        Html::default()
    }
}

pub fn json_matches(v: &serde_json::Value, query_lower: &str) -> bool {
    if query_lower.is_empty() {
        return true;
    }
    v.to_string().to_lowercase().contains(query_lower)
}

pub fn status_matches(v: &serde_json::Value, status: &str) -> bool {
    match status {
        "on" => jbool(v, "Enable", true),
        "off" => !jbool(v, "Enable", true),
        _ => true,
    }
}

/// Compact list filter bar used at the top of the center workbench list.
/// `status` holds the active filter key; pass an empty `tabs` slice for search-only lists.
pub fn list_filter(
    query: &UseStateHandle<String>,
    status: &UseStateHandle<String>,
    placeholder: &str,
    tabs: &[(&'static str, &'static str)],
    total: usize,
    shown: usize,
) -> Html {
    let q = (**query).clone();
    let current = (**status).clone();
    let oninput = {
        let query = query.clone();
        Callback::from(move |e: InputEvent| query.set(input_value_event(&e)))
    };
    let clear = {
        let query = query.clone();
        Callback::from(move |_| query.set(String::new()))
    };
    html! {
        <div class="list-filter">
            <div class="search-box">
                <span class="search-ico" aria-hidden="true">{"⌕"}</span>
                <input
                    class="input search-input"
                    type="search"
                    placeholder={placeholder.to_string()}
                    value={q.clone()}
                    oninput={oninput}
                />
                if !q.is_empty() {
                    <button class="search-clear" onclick={clear} title="清空搜索">{"×"}</button>
                }
            </div>
            if !tabs.is_empty() {
                <div class="filter-pills">
                    { for tabs.iter().map(|(value, label)| {
                        let status = status.clone();
                        let val = value.to_string();
                        let click = Callback::from(move |_| status.set(val.clone()));
                        html! {
                            <button
                                class={classes!("filter-pill", (current.as_str() == *value).then_some("active"))}
                                onclick={click}
                            >{ *label }</button>
                        }
                    }) }
                </div>
            }
            <div class="filter-count muted">
                { if shown == total { format!("共 {total} 项") } else { format!("{shown} / {total} 项") } }
            </div>
        </div>
    }
}
