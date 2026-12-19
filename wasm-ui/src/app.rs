use crate::api;
use crate::pages::{cron, ddns, docker, overview, ssl, stun, terminal, webservice};
use gloo_events::EventListener;
use wasm_bindgen::JsCast;
use web_sys::{HtmlInputElement, SubmitEvent};
use yew::prelude::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route {
    Overview,
    Ddns,
    WebService,
    Stun,
    Ssl,
    Cron,
    Terminal,
    Docker,
}

impl Route {
    pub fn from_hash(hash: &str) -> Self {
        let h = hash.trim_start_matches('#').trim_start_matches('/');
        match h.split('/').next().unwrap_or("") {
            "ddns" => Route::Ddns,
            "webservice" | "web" => Route::WebService,
            "stun" => Route::Stun,
            "ssl" => Route::Ssl,
            "cron" => Route::Cron,
            "webterminal" | "terminal" => Route::Terminal,
            "docker" => Route::Docker,
            _ => Route::Overview,
        }
    }
    pub fn hash(self) -> &'static str {
        match self {
            Route::Overview => "#/",
            Route::Ddns => "#/ddns",
            Route::WebService => "#/webservice",
            Route::Stun => "#/stun",
            Route::Ssl => "#/ssl",
            Route::Cron => "#/cron",
            Route::Terminal => "#/webterminal",
            Route::Docker => "#/docker",
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            Route::Overview => "概览",
            Route::Ddns => "动态域名 DDNS",
            Route::WebService => "Web 服务",
            Route::Stun => "STUN 穿透",
            Route::Ssl => "SSL/TLS 证书",
            Route::Cron => "计划任务",
            Route::Terminal => "Web 终端",
            Route::Docker => "Docker 管理",
        }
    }
}

fn current_route() -> Route {
    let hash = web_sys::window()
        .and_then(|w| w.location().hash().ok())
        .unwrap_or_default();
    Route::from_hash(&hash)
}

fn initial_theme() -> String {
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item("lucky_rs_theme").ok().flatten())
        .unwrap_or_else(|| "dark".to_string())
}

#[function_component(App)]
pub fn app() -> Html {
    let token = use_state(api::token);
    let route = use_state(current_route);
    let theme = use_state(initial_theme);

    {
        let route = route.clone();
        use_effect_with((), move |_| {
            let window = web_sys::window().expect("window");
            let listener = EventListener::new(&window, "hashchange", move |_| {
                route.set(current_route());
            });
            move || drop(listener)
        });
    }

    {
        let token = token.clone();
        use_effect_with((), move |_| {
            let window = web_sys::window().expect("window");
            let listener = EventListener::new(&window, "lucky-rs-auth-expired", move |_| {
                token.set(None);
            });
            move || drop(listener)
        });
    }

    {
        let theme = (*theme).clone();
        use_effect_with(theme, move |th| {
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                if let Some(root) = doc.document_element() {
                    let _ = root.set_attribute("data-theme", th);
                }
            }
            || ()
        });
    }

    if token.is_none() {
        let token2 = token.clone();
        let on_login = Callback::from(move |t: String| {
            token2.set(Some(t));
        });
        return html! { <Login on_login={on_login} /> };
    }

    let on_logout = {
        let token = token.clone();
        Callback::from(move |_| {
            let token = token.clone();
            wasm_bindgen_futures::spawn_local(async move {
                api::logout().await;
                token.set(None);
            });
        })
    };
    let toggle_theme = {
        let theme = theme.clone();
        Callback::from(move |_| {
            let next = if *theme == "dark" { "light" } else { "dark" };
            if let Some(s) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
                let _ = s.set_item("lucky_rs_theme", next);
            }
            theme.set(next.to_string());
        })
    };

    let nav_groups: Vec<(&str, Vec<(Route, &str, &str)>)> = vec![
        ("工作台", vec![
            (Route::Overview, "◈", "概览"),
        ]),
        ("网络服务", vec![
            (Route::Ddns, "⇄", "动态域名"),
            (Route::WebService, "◎", "Web 服务"),
            (Route::Stun, "◇", "STUN 穿透"),
            (Route::Ssl, "✦", "SSL/TLS 证书"),
        ]),
        ("自动化与运维", vec![
            (Route::Cron, "⏱", "计划任务"),
            (Route::Terminal, "▶", "Web 终端"),
            (Route::Docker, "▣", "Docker 管理"),
        ]),
    ];
    let active = *route;

    html! {
        <div class="layout">
            <aside class="sidebar">
                <div class="brand">
                    <div class="brand-mark">{"L"}</div>
                    <div>
                        <div class="brand-title">{"Lucky"}</div>
                        <div class="brand-sub">{"Rust · WASM Console"}</div>
                    </div>
                </div>
                <nav class="nav" aria-label="主导航">
                    { for nav_groups.iter().map(|(group, items)| html! {
                        <div class="nav-group">
                            <div class="nav-group-label">{ *group }</div>
                            { for items.iter().map(|(r, icon, label)| html! {
                                <a
                                    class={classes!("nav-item", (*r == active).then_some("active"))}
                                    href={r.hash()}
                                    aria-current={(*r == active).then_some("page")}
                                >
                                    <span class="nav-icon">{ *icon }</span>
                                    <span>{ *label }</span>
                                </a>
                            }) }
                        </div>
                    }) }
                </nav>
                <div class="sidebar-foot">
                    <button class="ghost-btn full" onclick={toggle_theme}>
                        { if *theme == "dark" { "☀ 切换浅色" } else { "☾ 切换深色" } }
                    </button>
                    <button class="ghost-btn full danger" onclick={on_logout}>{"⎋ 退出登录"}</button>
                    <div class="version-line">{"lucky-rs 3.10.0 · pure Rust UI"}</div>
                </div>
            </aside>
            <main class="main">
                <header class="topbar">
                    <div>
                        <h1>{ active.title() }</h1>
                        <div class="crumb">{"Lucky 管理后台 / "}{ active.title() }</div>
                    </div>
                    <div class="topbar-right">
                        <div class="session-chip">
                            <span class="status-dot"></span>
                            <span class="session-name">{"admin"}</span>
                            <span class="muted session-role">{"管理员"}</span>
                        </div>
                    </div>
                </header>
                <div class="content">
                    { match active {
                        Route::Overview => html! { <overview::OverviewPage /> },
                        Route::Ddns => html! { <ddns::DdnsPage /> },
                        Route::WebService => html! { <webservice::WebServicePage /> },
                        Route::Stun => html! { <stun::StunPage /> },
                        Route::Ssl => html! { <ssl::SslPage /> },
                        Route::Cron => html! { <cron::CronPage /> },
                        Route::Terminal => html! { <terminal::TerminalPage /> },
                        Route::Docker => html! { <docker::DockerPage /> },
                    } }
                </div>
            </main>
        </div>
    }
}

#[derive(Properties, PartialEq)]
struct LoginProps {
    on_login: Callback<String>,
}

#[function_component(Login)]
fn login_view(props: &LoginProps) -> Html {
    let account = use_state(|| "lucky".to_string());
    let password = use_state(String::new);
    let busy = use_state(|| false);
    let error = use_state(|| Option::<String>::None);
    let on_login = props.on_login.clone();

    let submit = {
        let account = account.clone();
        let password = password.clone();
        let busy = busy.clone();
        let error = error.clone();
        let on_login = on_login.clone();
        Callback::from(move |e: SubmitEvent| {
            e.prevent_default();
            if *busy {
                return;
            }
            let acc = (*account).trim().to_string();
            let pw = (*password).clone();
            if acc.is_empty() || pw.is_empty() {
                error.set(Some("请输入账号和密码".into()));
                return;
            }
            busy.set(true);
            error.set(None);
            let busy = busy.clone();
            let error = error.clone();
            let on_login = on_login.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::login(&acc, &pw).await {
                    Ok(token) => {
                        busy.set(false);
                        on_login.emit(token);
                    }
                    Err(e) => {
                        busy.set(false);
                        error.set(Some(e.message));
                    }
                }
            });
        })
    };

    let acc_input = {
        let account = account.clone();
        Callback::from(move |e: web_sys::InputEvent| {
            if let Some(el) = e.target().and_then(|t| t.dyn_into::<HtmlInputElement>().ok()) {
                account.set(el.value());
            }
        })
    };
    let pw_input = {
        let password = password.clone();
        Callback::from(move |e: web_sys::InputEvent| {
            if let Some(el) = e.target().and_then(|t| t.dyn_into::<HtmlInputElement>().ok()) {
                password.set(el.value());
            }
        })
    };

    html! {
        <div class="login-page">
            <div class="login-glow"></div>
            <div class="login-card">
                <div class="login-brand">
                    <div class="brand-mark big">{"L"}</div>
                    <div>
                        <div class="login-title">{"Lucky"}</div>
                        <div class="login-sub">{"Rust 重写版 · WASM 原生控制台"}</div>
                    </div>
                </div>
                <div class="login-features">
                    <span>{"DDNS"}</span><span>{"Web 服务"}</span><span>{"STUN"}</span>
                    <span>{"SSL/TLS"}</span><span>{"计划任务"}</span><span>{"Web 终端"}</span><span>{"Docker"}</span>
                </div>
                { crate::widgets::err_banner(&(*error).clone()) }
                <form class="login-form" onsubmit={submit}>
                    <label class="field-label" for="wasm-account">{"管理员账号"}</label>
                    <input id="wasm-account" class="input" autocomplete="username" value={(*account).clone()} oninput={acc_input} placeholder="lucky" />
                    <label class="field-label" for="wasm-password">{"密码"}</label>
                    <input id="wasm-password" class="input" type="password" autocomplete="current-password" value={(*password).clone()} oninput={pw_input} placeholder="输入管理密码" />
                    <button class="primary-btn full login-btn" type="submit" disabled={*busy}>
                        { if *busy { "正在验证 RSA 挑战…" } else { "登录控制台" } }
                    </button>
                </form>
                <div class="login-foot">
                    {"登录请求使用与 Lucky 相同的 RSA-2048 挑战加密，由浏览器内 Rust WASM 完成 PKCS#1 v1.5 加密。"}
                </div>
            </div>
        </div>
    }
}
