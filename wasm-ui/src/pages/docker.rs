use crate::api;
use crate::widgets::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use yew::prelude::*;

fn fmt_size(n: u64) -> String {
    if n >= 1_073_741_824 {
        format!("{:.2} GiB", n as f64 / 1_073_741_824.0)
    } else if n >= 1_048_576 {
        format!("{:.1} MiB", n as f64 / 1_048_576.0)
    } else if n >= 1024 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

fn fmt_unix(ts: u64) -> String {
    if ts == 0 {
        return "—".into();
    }
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ts as f64 * 1000.0));
    format!(
        "{}-{:02}-{:02} {:02}:{:02}",
        d.get_full_year(),
        d.get_month() + 1,
        d.get_date(),
        d.get_hours(),
        d.get_minutes()
    )
}

fn container_name(c: &Value) -> String {
    c.get("name")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            c.get("Names")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .map(|s| s.trim_start_matches('/').to_string())
        })
        .unwrap_or_else(|| "unnamed".into())
}

fn image_tags(i: &Value) -> String {
    let tags: Vec<String> = i
        .get("RepoTags")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    if tags.is_empty() {
        "<none>".into()
    } else {
        tags.join(", ")
    }
}

#[function_component(DockerPage)]
pub fn docker_page() -> Html {
    let tab = use_state(|| "containers".to_string());
    let summary = use_state(|| json!({}));
    let containers = use_state(Vec::<Value>::new);
    let images = use_state(Vec::<Value>::new);
    let networks = use_state(Vec::<Value>::new);
    let volumes = use_state(Vec::<Value>::new);
    let config = use_state(|| json!({}));
    let loading = use_state(|| true);
    let error = use_state(|| Option::<String>::None);
    let notice = use_state(|| Option::<String>::None);
    let refresh = use_state(|| 0u32);
    let logs_title = use_state(|| String::new());
    let logs_text = use_state(|| Option::<String>::None);
    let show_cfg = use_state(|| false);
    let cfg_form = use_state(HashMap::<String, String>::new);
    let action_input = use_state(String::new);
    let query = use_state(String::new);
    let status = use_state(|| "all".to_string());

    {
        let summary = summary.clone();
        let containers = containers.clone();
        let images = images.clone();
        let networks = networks.clone();
        let volumes = volumes.clone();
        let config = config.clone();
        let loading = loading.clone();
        let error = error.clone();
        use_effect_with(*refresh, move |_| {
            loading.set(true);
            wasm_bindgen_futures::spawn_local(async move {
                match api::get("/docker/summary").await {
                    Ok(v) => summary.set(v),
                    Err(e) => error.set(Some(e.message)),
                }
                if let Ok(v) = api::get("/docker/config").await {
                    config.set(v.get("config").cloned().unwrap_or_else(|| json!({})));
                }
                if let Ok(v) = api::get("/docker/containers").await {
                    containers.set(v.get("containers").and_then(|x| x.as_array()).cloned().unwrap_or_default());
                }
                if let Ok(v) = api::get("/docker/images").await {
                    images.set(v.get("images").and_then(|x| x.as_array()).cloned().unwrap_or_default());
                }
                if let Ok(v) = api::get("/docker/networks").await {
                    networks.set(v.get("networks").and_then(|x| x.as_array()).cloned().unwrap_or_default());
                }
                if let Ok(v) = api::get("/docker/volumes").await {
                    volumes.set(v.get("volumes").and_then(|x| x.as_array()).cloned().unwrap_or_default());
                }
                loading.set(false);
            });
            || ()
        });
    }

    let reload = { let refresh = refresh.clone(); Callback::from(move |_| refresh.set(*refresh + 1)) };
    let open_cfg = {
        let config = config.clone();
        let cfg_form = cfg_form.clone();
        let show_cfg = show_cfg.clone();
        Callback::from(move |_| {
            let mut f = HashMap::new();
            set_str(&mut f, "socket", &jstr(&config, "socket"));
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
            let socket = val(&cfg_form, "socket").trim().to_string();
            if socket.is_empty() {
                error.set(Some("Docker socket 路径不能为空".into()));
                return;
            }
            let mut c = (*config).clone();
            if !c.is_object() { c = json!({}); }
            if let Some(o) = c.as_object_mut() { o.insert("socket".into(), json!(socket)); }
            let show_cfg = show_cfg.clone();
            let notice = notice.clone();
            let error = error.clone();
            let refresh = refresh.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send("PUT", "/docker/config", Some(json!({"config": c}))).await {
                    Ok(_) => {
                        notice.set(Some("Docker socket 配置已保存".into()));
                        show_cfg.set(false);
                        refresh.set(*refresh + 1);
                    }
                    Err(e) => error.set(Some(e.message)),
                }
            });
        })
    };

    let action_input_cb = {
        let action_input = action_input.clone();
        Callback::from(move |e: web_sys::InputEvent| {
            action_input.set(input_value_event(&e));
        })
    };
    let pull_image = {
        let action_input = action_input.clone();
        let error = error.clone();
        let notice = notice.clone();
        let refresh = refresh.clone();
        Callback::from(move |_| {
            let img = (*action_input).trim().to_string();
            if img.is_empty() {
                error.set(Some("请输入要拉取的镜像名称，例如 alpine:3.20".into()));
                return;
            }
            let action_input = action_input.clone();
            let error = error.clone();
            let notice = notice.clone();
            let refresh = refresh.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send("POST", "/docker/images/pull", Some(json!({"image": img.clone()}))).await {
                    Ok(v) if v.get("ret").and_then(|x| x.as_i64()) == Some(0) => {
                        notice.set(Some(format!("镜像 {img} 拉取完成")));
                        action_input.set(String::new());
                        refresh.set(*refresh + 1);
                    }
                    Ok(v) => error.set(Some(v.get("msg").and_then(|x| x.as_str()).unwrap_or("拉取失败").to_string())),
                    Err(e) => error.set(Some(e.message)),
                }
            });
        })
    };
    let create_network = {
        let action_input = action_input.clone();
        let error = error.clone();
        let notice = notice.clone();
        let refresh = refresh.clone();
        Callback::from(move |_| {
            let name = (*action_input).trim().to_string();
            if name.is_empty() {
                error.set(Some("请输入网络名称".into()));
                return;
            }
            let action_input = action_input.clone();
            let error = error.clone();
            let notice = notice.clone();
            let refresh = refresh.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send("POST", "/docker/networks/create", Some(json!({"Name": name.clone()}))).await {
                    Ok(v) if v.get("ret").and_then(|x| x.as_i64()) == Some(0) => {
                        notice.set(Some(format!("网络 {name} 已创建")));
                        action_input.set(String::new());
                        refresh.set(*refresh + 1);
                    }
                    Ok(v) => error.set(Some(v.get("msg").and_then(|x| x.as_str()).unwrap_or("创建失败").to_string())),
                    Err(e) => error.set(Some(e.message)),
                }
            });
        })
    };
    let create_volume = {
        let action_input = action_input.clone();
        let error = error.clone();
        let notice = notice.clone();
        let refresh = refresh.clone();
        Callback::from(move |_| {
            let name = (*action_input).trim().to_string();
            if name.is_empty() {
                error.set(Some("请输入数据卷名称".into()));
                return;
            }
            let action_input = action_input.clone();
            let error = error.clone();
            let notice = notice.clone();
            let refresh = refresh.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match api::send("POST", "/docker/volumes/create", Some(json!({"Name": name.clone()}))).await {
                    Ok(v) if v.get("ret").and_then(|x| x.as_i64()) == Some(0) => {
                        notice.set(Some(format!("数据卷 {name} 已创建")));
                        action_input.set(String::new());
                        refresh.set(*refresh + 1);
                    }
                    Ok(v) => error.set(Some(v.get("msg").and_then(|x| x.as_str()).unwrap_or("创建失败").to_string())),
                    Err(e) => error.set(Some(e.message)),
                }
            });
        })
    };

    let available = summary.get("available").and_then(|v| v.as_bool()).unwrap_or(false);
    let q_lower = (*query).trim().to_lowercase();
    let st = (*status).clone();
    let filtered_containers: Vec<Value> = containers
        .iter()
        .filter(|c| {
            let text = format!(
                "{} {} {} {} {}",
                container_name(c),
                jstr(c, "Image"),
                jstr(c, "Id"),
                jstr(c, "Status"),
                jstr(c, "State")
            )
            .to_lowercase();
            let q_ok = q_lower.is_empty() || text.contains(&q_lower);
            let st_ok = match st.as_str() {
                "running" => jstr(c, "State") == "running",
                "stopped" => jstr(c, "State") != "running",
                _ => true,
            };
            q_ok && st_ok
        })
        .cloned()
        .collect();
    let filtered_images: Vec<Value> = images
        .iter()
        .filter(|i| json_matches(i, &q_lower))
        .cloned()
        .collect();
    let filtered_networks: Vec<Value> = networks
        .iter()
        .filter(|n| json_matches(n, &q_lower))
        .cloned()
        .collect();
    let filtered_volumes: Vec<Value> = volumes
        .iter()
        .filter(|v| json_matches(v, &q_lower))
        .cloned()
        .collect();

    html! {
        <div class="page">
            { err_banner(&(*error).clone()) }
            { ok_banner(&(*notice).clone()) }
            <div class="toolbar">
                <div class="toolbar-title">
                    <h2>{"Docker 管理"}</h2>
                    <p>{"通过 Docker Engine Unix Socket API 实时管理容器、镜像、网络与数据卷；所有操作直接透传 Docker API。"}</p>
                </div>
                <div class="toolbar-actions">
                    <button class="ghost-btn" onclick={open_cfg.clone()}>{"⚙ Socket 设置"}</button>
                    <button class="ghost-btn" onclick={reload.clone()} disabled={*loading}>{"↻ 刷新"}</button>
                </div>
            </div>

            <div class="stat-grid small">
                <div class={classes!("stat-card", if available { "green" } else { "red" })}>
                    <div class="stat-icon">{"▣"}</div>
                    <div class="stat-body">
                        <div class="stat-label">{"Docker Engine"}</div>
                        <div class="stat-value">{ if available { "已连接" } else { "不可用" } }</div>
                        <div class="stat-sub mono">{ summary.get("socket").and_then(|v| v.as_str()).unwrap_or("/var/run/docker.sock") }</div>
                    </div>
                </div>
                <div class="stat-card blue">
                    <div class="stat-icon">{"◈"}</div>
                    <div class="stat-body">
                        <div class="stat-label">{"容器"}</div>
                        <div class="stat-value">{ summary.get("containers").and_then(|v| v.as_u64()).unwrap_or(0) }</div>
                        <div class="stat-sub">{ format!("运行中 {} · 已停止 {}", summary.get("running").and_then(|v| v.as_u64()).unwrap_or(0), summary.get("stopped").and_then(|v| v.as_u64()).unwrap_or(0)) }</div>
                    </div>
                </div>
                <div class="stat-card cyan">
                    <div class="stat-icon">{"◈"}</div>
                    <div class="stat-body">
                        <div class="stat-label">{"镜像"}</div>
                        <div class="stat-value">{ summary.get("images").and_then(|v| v.as_u64()).unwrap_or(0) }</div>
                        <div class="stat-sub">{"本地镜像"}</div>
                    </div>
                </div>
                <div class="stat-card purple">
                    <div class="stat-icon">{"◇"}</div>
                    <div class="stat-body">
                        <div class="stat-label">{"网络 / 数据卷"}</div>
                        <div class="stat-value">{ format!("{} / {}", summary.get("networks").and_then(|v| v.as_u64()).unwrap_or(0), summary.get("volumes").and_then(|v| v.as_u64()).unwrap_or(0)) }</div>
                        <div class="stat-sub">{"networks / volumes"}</div>
                    </div>
                </div>
            </div>

            if !available && !*loading {
                <div class="banner banner-warn">
                    { format!("Docker 守护进程不可达：{}。请检查 socket 路径与挂载权限（例如 /var/run/docker.sock）。", summary.get("error").and_then(|v| v.as_str()).unwrap_or("未知错误")) }
                </div>
            }

            <div class="panel">
                <div class="tab-row padded">
                    { for [("containers", format!("容器 ({})", containers.len())), ("images", format!("镜像 ({})", images.len())), ("networks", format!("网络 ({})", networks.len())), ("volumes", format!("数据卷 ({})", volumes.len()))].iter().map(|(k, label)| html! {
                        <button class={classes!("tab-btn", (*tab == *k).then_some("active"))} onclick={{
                            let tab = tab.clone();
                            let k = k.to_string();
                            Callback::from(move |_| tab.set(k.clone()))
                        }}>{ label.clone() }</button>
                    }) }
                </div>
                if *tab == "containers" {
                    { list_filter(&query, &status, "搜索容器名称、镜像、ID、状态或端口…", &[("all", "全部"), ("running", "运行中"), ("stopped", "已停止")], containers.len(), filtered_containers.len()) }
                } else if *tab == "images" {
                    { list_filter(&query, &status, "搜索镜像标签、ID 或摘要…", &[], images.len(), filtered_images.len()) }
                } else if *tab == "networks" {
                    { list_filter(&query, &status, "搜索网络名称、ID、驱动或子网…", &[], networks.len(), filtered_networks.len()) }
                } else {
                    { list_filter(&query, &status, "搜索数据卷名称、驱动或挂载点…", &[], volumes.len(), filtered_volumes.len()) }
                }

                if *tab == "containers" {
                    if filtered_containers.is_empty() {
                        <div class="empty">{ if containers.is_empty() { "没有容器（或 Docker 不可用）。" } else { "没有符合筛选条件的容器。" } }</div>
                    } else {
                        <div class="table-wrap">
                            <table class="table">
                                <thead><tr>
                                    <th>{"容器"}</th><th>{"镜像"}</th><th>{"状态"}</th><th>{"端口"}</th><th>{"创建时间"}</th><th>{"操作"}</th>
                                </tr></thead>
                                <tbody>
                                    { for filtered_containers.iter().map(|c| {
                                        let id = jstr(c, "Id");
                                        let short_id = c.get("shortId").and_then(|v| v.as_str()).map(|s| s.to_string()).unwrap_or_else(|| id.chars().take(12).collect());
                                        let name = container_name(c);
                                        let state = jstr(c, "State");
                                        let running = state == "running";
                                        let image = jstr(c, "Image");
                                        let status_text = jstr(c, "Status");
                                        let ports = c.get("Ports").and_then(|v| v.as_array()).map(|a| {
                                            a.iter().filter_map(|p| {
                                                let pubp = p.get("PublicPort").and_then(|v| v.as_u64());
                                                let privp = p.get("PrivatePort").and_then(|v| v.as_u64());
                                                let typ = p.get("Type").and_then(|v| v.as_str()).unwrap_or("tcp");
                                                match (pubp, privp) {
                                                    (Some(pb), Some(pv)) => Some(format!("{pb}->{pv}/{typ}")),
                                                    (None, Some(pv)) => Some(format!("{pv}/{typ}")),
                                                    _ => None,
                                                }
                                            }).collect::<Vec<_>>().join(", ")
                                        }).unwrap_or_default();
                                        let created = c.get("Created").and_then(|v| v.as_u64()).unwrap_or(0);
                                        let mut actions: Vec<Html> = Vec::new();
                                        let mk_action = |act: &'static str, method: &'static str, label: &'static str, danger: bool| -> Html {
                                            let id_c = id.clone();
                                            let error = error.clone();
                                            let notice = notice.clone();
                                            let refresh = refresh.clone();
                                            let click = Callback::from(move |_| {
                                                let id_c = id_c.clone();
                                                let method = method.to_string();
                                                let act_s = act.to_string();
                                                let error = error.clone();
                                                let notice = notice.clone();
                                                let refresh = refresh.clone();
                                                wasm_bindgen_futures::spawn_local(async move {
                                                    let path = format!("/docker/containers/{}/{}", api::enc(&id_c), act_s);
                                                    match api::send(&method, &path, Some(json!({}))).await {
                                                        Ok(v) => {
                                                            if v.get("ret").and_then(|x| x.as_i64()).unwrap_or(0) == 0 {
                                                                notice.set(Some(format!("容器操作 {act_s} 已执行")));
                                                                refresh.set(*refresh + 1);
                                                            } else {
                                                                error.set(Some(v.get("msg").and_then(|x| x.as_str()).unwrap_or("操作失败").to_string()));
                                                            }
                                                        }
                                                        Err(e) => error.set(Some(e.message)),
                                                    }
                                                });
                                            });
                                            html! { <button class={classes!("mini-btn", danger.then_some("danger"))} onclick={click}>{ label.to_string() }</button> }
                                        };
                                        if running {
                                            actions.push(mk_action("stop", "POST", "停止", false));
                                            actions.push(mk_action("restart", "POST", "重启", false));
                                        } else {
                                            actions.push(mk_action("start", "POST", "启动", true));
                                        }
                                        let id_logs = id.clone();
                                        let name_logs = name.clone();
                                        let logs_click = {
                                            let logs_text = logs_text.clone();
                                            let logs_title = logs_title.clone();
                                            let error = error.clone();
                                            Callback::from(move |_| {
                                                let id = id_logs.clone();
                                                let name = name_logs.clone();
                                                let logs_text = logs_text.clone();
                                                let logs_title = logs_title.clone();
                                                let error = error.clone();
                                                wasm_bindgen_futures::spawn_local(async move {
                                                    match api::send("POST", &format!("/docker/containers/{}/logs", api::enc(&id)), Some(json!({}))).await {
                                                        Ok(v) => {
                                                            logs_title.set(format!("容器日志 · {name}"));
                                                            logs_text.set(Some(v.get("logs").and_then(|x| x.as_str()).unwrap_or("").to_string()));
                                                        }
                                                        Err(e) => error.set(Some(e.message)),
                                                    }
                                                });
                                            })
                                        };
                                        actions.push(html! { <button class="mini-btn" onclick={logs_click}>{"日志"}</button> });
                                        actions.push(mk_action("remove", "DELETE", "删除", true));
                                        html! {
                                            <tr>
                                                <td>
                                                    <div class="cell-main">{ name }</div>
                                                    <div class="cell-sub mono">{ short_id }</div>
                                                </td>
                                                <td class="mono small-text">{ shorten(&image, 42) }</td>
                                                <td>
                                                    { if running { badge("running", "green") } else if state == "exited" { badge("exited", "gray") } else { badge(state.clone(), "amber") } }
                                                    <div class="cell-sub">{ shorten(&status_text, 40) }</div>
                                                </td>
                                                <td class="mono small-text">{ if ports.is_empty() { "—".into() } else { shorten(&ports, 45) } }</td>
                                                <td class="muted small-text">{ fmt_unix(created) }</td>
                                                <td class="actions">{ for actions }</td>
                                            </tr>
                                        }
                                    }) }
                                </tbody>
                            </table>
                        </div>
                    }
                } else if *tab == "images" {
                    <div class="inline-create">
                        <input class="input" placeholder="镜像名称，例如 alpine:3.20 或 nginx:latest" value={(*action_input).clone()} oninput={action_input_cb.clone()} />
                        <button class="primary-btn" onclick={pull_image.clone()}>{"拉取镜像"}</button>
                    </div>
                    if filtered_images.is_empty() {
                        <div class="empty">{ if images.is_empty() { "没有镜像（或 Docker 不可用）。" } else { "没有符合筛选条件的镜像。" } }</div>
                    } else {
                        <div class="table-wrap">
                            <table class="table">
                                <thead><tr><th>{"标签"}</th><th>{"镜像 ID"}</th><th>{"大小"}</th><th>{"创建时间"}</th><th>{"操作"}</th></tr></thead>
                                <tbody>
                                    { for filtered_images.iter().map(|i| {
                                        let id = jstr(i, "Id");
                                        let short = id.trim_start_matches("sha256:").chars().take(12).collect::<String>();
                                        let size = i.get("Size").and_then(|v| v.as_u64()).unwrap_or(0);
                                        let created = i.get("Created").and_then(|v| v.as_u64()).unwrap_or(0);
                                        let del_click = {
                                            let id_c = id.clone();
                                            let error = error.clone();
                                            let notice = notice.clone();
                                            let refresh = refresh.clone();
                                            Callback::from(move |_| {
                                                if let Some(w) = web_sys::window() {
                                                    if !w.confirm_with_message("确认删除该镜像？").unwrap_or(false) { return; }
                                                }
                                                let id_c = id_c.clone();
                                                let error = error.clone();
                                                let notice = notice.clone();
                                                let refresh = refresh.clone();
                                                wasm_bindgen_futures::spawn_local(async move {
                                                    match api::send("DELETE", &format!("/docker/images/{}/remove", api::enc(&id_c)), None).await {
                                                        Ok(v) => {
                                                            if v.get("ret").and_then(|x| x.as_i64()).unwrap_or(0) == 0 {
                                                                notice.set(Some("镜像已删除".into()));
                                                                refresh.set(*refresh + 1);
                                                            } else {
                                                                error.set(Some(v.get("msg").and_then(|x| x.as_str()).unwrap_or("删除失败").to_string()));
                                                            }
                                                        }
                                                        Err(e) => error.set(Some(e.message)),
                                                    }
                                                });
                                            })
                                        };
                                        html! {
                                            <tr>
                                                <td><div class="cell-main mono">{ image_tags(i) }</div></td>
                                                <td class="mono small-text">{ short }</td>
                                                <td>{ fmt_size(size) }</td>
                                                <td class="muted small-text">{ created }</td>
                                                <td class="actions"><button class="mini-btn danger" onclick={del_click}>{"删除"}</button></td>
                                            </tr>
                                        }
                                    }) }
                                </tbody>
                            </table>
                        </div>
                    }
                } else if *tab == "networks" {
                    <div class="inline-create">
                        <input class="input" placeholder="网络名称，例如 my-net" value={(*action_input).clone()} oninput={action_input_cb.clone()} />
                        <button class="primary-btn" onclick={create_network.clone()}>{"创建网络"}</button>
                    </div>
                    if filtered_networks.is_empty() {
                        <div class="empty">{ if networks.is_empty() { "没有网络（或 Docker 不可用）。" } else { "没有符合筛选条件的网络。" } }</div>
                    } else {
                        <div class="table-wrap">
                            <table class="table">
                                <thead><tr><th>{"名称"}</th><th>{"驱动"}</th><th>{"范围"}</th><th>{"子网"}</th><th>{"操作"}</th></tr></thead>
                                <tbody>
                                    { for filtered_networks.iter().map(|n| {
                                        let id = jstr(n, "Id");
                                        let name = jstr(n, "Name");
                                        let builtin = matches!(name.as_str(), "bridge" | "host" | "none");
                                        let subnet = n.get("IPAM").and_then(|v| v.get("Config")).and_then(|v| v.as_array()).and_then(|a| a.first()).and_then(|v| v.get("Subnet")).and_then(|v| v.as_str()).unwrap_or("").to_string();
                                        let del_click = {
                                            let id_c = id.clone();
                                            let error = error.clone();
                                            let notice = notice.clone();
                                            let refresh = refresh.clone();
                                            Callback::from(move |_| {
                                                if let Some(w) = web_sys::window() {
                                                    if !w.confirm_with_message("确认删除该网络？").unwrap_or(false) { return; }
                                                }
                                                let id_c = id_c.clone();
                                                let error = error.clone();
                                                let notice = notice.clone();
                                                let refresh = refresh.clone();
                                                wasm_bindgen_futures::spawn_local(async move {
                                                    match api::send("DELETE", &format!("/docker/networks/{}/remove", api::enc(&id_c)), None).await {
                                                        Ok(v) => {
                                                            if v.get("ret").and_then(|x| x.as_i64()).unwrap_or(0) == 0 {
                                                                notice.set(Some("网络已删除".into()));
                                                                refresh.set(*refresh + 1);
                                                            } else {
                                                                error.set(Some(v.get("msg").and_then(|x| x.as_str()).unwrap_or("删除失败").to_string()));
                                                            }
                                                        }
                                                        Err(e) => error.set(Some(e.message)),
                                                    }
                                                });
                                            })
                                        };
                                        html! {
                                            <tr>
                                                <td><div class="cell-main">{ name.clone() }</div><div class="cell-sub mono">{ id.chars().take(12).collect::<String>() }</div></td>
                                                <td>{ jstr(n, "Driver") }</td>
                                                <td>{ jstr(n, "Scope") }</td>
                                                <td class="mono small-text">{ if subnet.is_empty() { "—".into() } else { subnet } }</td>
                                                <td class="actions">
                                                    if !builtin { <button class="mini-btn danger" onclick={del_click}>{"删除"}</button> }
                                                </td>
                                            </tr>
                                        }
                                    }) }
                                </tbody>
                            </table>
                        </div>
                    }
                } else {
                    <div class="inline-create">
                        <input class="input" placeholder="数据卷名称，例如 my-volume" value={(*action_input).clone()} oninput={action_input_cb.clone()} />
                        <button class="primary-btn" onclick={create_volume.clone()}>{"创建数据卷"}</button>
                    </div>
                    if filtered_volumes.is_empty() {
                        <div class="empty">{ if volumes.is_empty() { "没有数据卷（或 Docker 不可用）。" } else { "没有符合筛选条件的数据卷。" } }</div>
                    } else {
                        <div class="table-wrap">
                            <table class="table">
                                <thead><tr><th>{"名称"}</th><th>{"驱动"}</th><th>{"挂载点"}</th><th>{"操作"}</th></tr></thead>
                                <tbody>
                                    { for filtered_volumes.iter().map(|v| {
                                        let name = jstr(v, "Name");
                                        let del_click = {
                                            let name_c = name.clone();
                                            let error = error.clone();
                                            let notice = notice.clone();
                                            let refresh = refresh.clone();
                                            Callback::from(move |_| {
                                                if let Some(w) = web_sys::window() {
                                                    if !w.confirm_with_message(&format!("确认删除数据卷 {name_c}？")).unwrap_or(false) { return; }
                                                }
                                                let name_c = name_c.clone();
                                                let error = error.clone();
                                                let notice = notice.clone();
                                                let refresh = refresh.clone();
                                                wasm_bindgen_futures::spawn_local(async move {
                                                    match api::send("DELETE", &format!("/docker/volumes/{}/remove", api::enc(&name_c)), None).await {
                                                        Ok(v) => {
                                                            if v.get("ret").and_then(|x| x.as_i64()).unwrap_or(0) == 0 {
                                                                notice.set(Some("数据卷已删除".into()));
                                                                refresh.set(*refresh + 1);
                                                            } else {
                                                                error.set(Some(v.get("msg").and_then(|x| x.as_str()).unwrap_or("删除失败").to_string()));
                                                            }
                                                        }
                                                        Err(e) => error.set(Some(e.message)),
                                                    }
                                                });
                                            })
                                        };
                                        html! {
                                            <tr>
                                                <td><div class="cell-main mono">{ name.clone() }</div></td>
                                                <td>{ jstr(v, "Driver") }</td>
                                                <td class="mono small-text">{ shorten(&jstr(v, "Mountpoint"), 60) }</td>
                                                <td class="actions"><button class="mini-btn danger" onclick={del_click}>{"删除"}</button></td>
                                            </tr>
                                        }
                                    }) }
                                </tbody>
                            </table>
                        </div>
                    }
                }
            </div>

            { if *show_cfg {
                html! {
                    <Modal title="Docker Socket 设置" on_close={Callback::from({ let show_cfg = show_cfg.clone(); move |_| show_cfg.set(false) })}>
                        <div class="form-grid">
                            <label class="field full"><span>{"Docker Engine Unix Socket 路径"}</span>
                                <input class="input mono" value={val(&cfg_form, "socket")} oninput={field_input(cfg_form.clone(), "socket")} placeholder="/var/run/docker.sock" />
                            </label>
                        </div>
                        <div class="hint">{"保存后立即生效，无需重启；如果运行在容器中，请确保挂载了 docker.sock。"}</div>
                        <div class="modal-actions">
                            <button class="ghost-btn" onclick={Callback::from({ let show_cfg = show_cfg.clone(); move |_| show_cfg.set(false) })}>{"取消"}</button>
                            <button class="primary-btn" onclick={save_cfg}>{"保存 Socket"}</button>
                        </div>
                    </Modal>
                }
            } else { Html::default() } }

            { match (*logs_text).clone() {
                Some(text) => html! {
                    <Modal title={(*logs_title).clone()} wide=true on_close={Callback::from({ let logs_text = logs_text.clone(); move |_| logs_text.set(None) })}>
                        <pre class="log-box tall">{ if text.is_empty() { "(无日志输出)".to_string() } else { text } }</pre>
                        <div class="modal-actions">
                            <button class="primary-btn" onclick={Callback::from({ let logs_text = logs_text.clone(); move |_| logs_text.set(None) })}>{"关闭"}</button>
                        </div>
                    </Modal>
                },
                None => Html::default(),
            } }
        </div>
    }
}
