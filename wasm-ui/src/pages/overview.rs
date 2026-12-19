use crate::api;
use serde_json::Value;
use yew::prelude::*;

#[derive(Clone, PartialEq)]
struct Card {
    label: String,
    value: String,
    sub: String,
    href: &'static str,
    icon: String,
    tone: String,
}

#[function_component(OverviewPage)]
pub fn overview_page() -> Html {
    let loading = use_state(|| true);
    let error = use_state(|| Option::<String>::None);
    let cards = use_state(|| Vec::<Card>::new());
    let info = use_state(|| Value::Null);
    let refresh = use_state(|| 0u32);

    {
        let loading = loading.clone();
        let error = error.clone();
        let cards = cards.clone();
        let info = info.clone();
        use_effect_with(*refresh, move |_| {
            loading.set(true);
            error.set(None);
            wasm_bindgen_futures::spawn_local(async move {
                let mut err: Option<String> = None;
                // simple sequential fetches to keep errors visible
                let ddns = api::get("/ddns").await;
                let rules = api::get("/webservice/rules").await;
                let stun = api::get("/stun").await;
                let ssl = api::get("/ssl").await;
                let cron = api::get("/cron/list").await;
                let term = api::get("/webterminal/sessions").await;
                let docker = api::get("/docker/summary").await;
                let inf = api::get("/info").await;

                for r in [&ddns, &rules, &stun, &ssl, &cron, &term, &docker, &inf] {
                    if let Err(e) = r {
                        err = Some(e.message.clone());
                        break;
                    }
                }
                let list_len = |v: &Result<Value, api::ApiError>, key: &str| -> usize {
                    v.as_ref().ok().and_then(|x| x.get(key)).and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0)
                };
                let mut out: Vec<Card> = Vec::new();
                out.push(Card {
                    label: "动态域名".into(),
                    value: list_len(&ddns, "list").to_string(),
                    sub: "DDNS 任务".into(),
                    href: "#/ddns",
                    icon: "⇄".into(),
                    tone: "cyan".into(),
                });
                out.push(Card {
                    label: "Web 服务".into(),
                    value: list_len(&rules, "ruleList").to_string(),
                    sub: "监听规则".into(),
                    href: "#/webservice",
                    icon: "◎".into(),
                    tone: "blue".into(),
                });
                out.push(Card {
                    label: "STUN 穿透".into(),
                    value: list_len(&stun, "list").to_string(),
                    sub: "UDP 规则".into(),
                    href: "#/stun",
                    icon: "◇".into(),
                    tone: "green".into(),
                });
                out.push(Card {
                    label: "SSL/TLS 证书".into(),
                    value: list_len(&ssl, "list").to_string(),
                    sub: "托管证书".into(),
                    href: "#/ssl",
                    icon: "✦".into(),
                    tone: "amber".into(),
                });
                out.push(Card {
                    label: "计划任务".into(),
                    value: list_len(&cron, "list").to_string(),
                    sub: "Cron 任务".into(),
                    href: "#/cron",
                    icon: "⏱".into(),
                    tone: "purple".into(),
                });
                out.push(Card {
                    label: "Web 终端".into(),
                    value: list_len(&term, "list").to_string(),
                    sub: "活跃会话".into(),
                    href: "#/webterminal",
                    icon: "▶".into(),
                    tone: "pink".into(),
                });
                let d = docker.as_ref().ok();
                let dc = d.and_then(|x| x.get("containers")).and_then(|x| x.as_u64()).unwrap_or(0);
                let dr = d.and_then(|x| x.get("running")).and_then(|x| x.as_u64()).unwrap_or(0);
                let davail = d.and_then(|x| x.get("available")).and_then(|x| x.as_bool()).unwrap_or(false);
                out.push(Card {
                    label: "Docker 管理".into(),
                    value: if davail { format!("{dc}") } else { "—".into() },
                    sub: if davail { format!("运行中 {dr}") } else { "未连接".into() },
                    href: "#/docker",
                    icon: "▣".into(),
                    tone: "red".into(),
                });
                cards.set(out);
                if let Ok(v) = inf {
                    info.set(v);
                }
                if let Some(e) = err {
                    error.set(Some(e));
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

    html! {
        <div class="page">
            { crate::widgets::err_banner(&(*error).clone()) }
            <div class="hero">
                <div>
                    <div class="hero-kicker">{"LUCKY RUST REWRITE"}</div>
                    <h2>{"纯 Rust 控制台，一站式管理网络服务"}</h2>
                    <p>{"前端由 Rust + Yew 编译为 WebAssembly，后端由 Tokio / Hyper / Quinn / monoio 驱动，配置热更新无需重启。"}</p>
                </div>
                <button class="ghost-btn" onclick={reload} disabled={*loading}>{ if *loading { "刷新中…" } else { "↻ 刷新概览" } }</button>
            </div>
            <div class="stat-grid">
                { for cards.iter().map(|c| html! {
                    <a class={classes!("stat-card", c.tone.clone())} href={c.href}>
                        <div class="stat-icon">{ &c.icon }</div>
                        <div class="stat-body">
                            <div class="stat-label">{ &c.label }</div>
                            <div class="stat-value">{ &c.value }</div>
                            <div class="stat-sub">{ &c.sub }</div>
                        </div>
                    </a>
                }) }
            </div>
            <div class="two-col">
                <div class="panel">
                    <div class="panel-head"><h3>{"架构特性"}</h3></div>
                    <div class="feature-list">
                        <div><b>{"控制面"}</b><span>{"Axum + Tokio，RSA-2048 挑战登录，配置实时热更新与持久化"}</span></div>
                        <div><b>{"数据面"}</b><span>{"HTTP/1.1 io_uring (monoio) / Tokio 回落，HTTP/3 (QUIC + h3)，TLS 动态 SNI 证书"}</span></div>
                        <div><b>{"前端"}</b><span>{"Yew 0.21 CSR，Rust 编译 wasm32-unknown-unknown，无任何 JavaScript 框架"}</span></div>
                        <div><b>{"目标平台"}</b><span>{"x86_64 musl 静态二进制，可直接运行在 OpenWrt；自动检测 io_uring 支持"}</span></div>
                    </div>
                </div>
                <div class="panel">
                    <div class="panel-head"><h3>{"服务信息"}</h3></div>
                    <div class="kv-list">
                        <div><span>{"版本"}</span><b>{ info.get("version").and_then(|v| v.as_str()).unwrap_or("3.10.0") }</b></div>
                        <div><span>{"运行模式"}</span><b>{ info.get("runMode").or_else(|| info.get("RunMode")).and_then(|v| v.as_str()).unwrap_or("prod") }</b></div>
                        <div><span>{"管理员"}</span><b>{ info.get("adminAccount").or_else(|| info.get("AdminAccount")).and_then(|v| v.as_str()).unwrap_or("lucky") }</b></div>
                        <div><span>{"前端运行时"}</span><b>{"Rust WASM (wasm32-unknown-unknown)"}</b></div>
                        <div><span>{"后端 API"}</span><b>{"/lucky/api · 同源 Cookie/Token"}</b></div>
                    </div>
                </div>
            </div>
        </div>
    }
}
