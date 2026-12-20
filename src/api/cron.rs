use super::{parse_body, q};
use crate::state::AppState;
use crate::util::not_found;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::Value;
use std::sync::Arc;

fn status_json(status: u16, v: Value) -> Response {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    (code, Json(v)).into_response()
}

fn json_ok(v: Value) -> Response {
    Json(v).into_response()
}

fn key_from_uri_body(uri: &Uri, body: &Bytes) -> String {
    if let Some(k) = q(uri, "key").or_else(|| q(uri, "Key")) {
        return k;
    }
    let b = parse_body(body);
    b.get("Key")
        .or_else(|| b.get("key"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

pub async fn list(State(state): State<Arc<AppState>>, method: Method, uri: Uri, body: Bytes) -> Response {
    match method {
        Method::GET => json_ok(state.cron.list_response()),
        Method::POST => {
            let (s, v) = state.cron.add_item(&body);
            status_json(s, v)
        }
        Method::PUT => {
            let (s, v) = state.cron.update_item(&body);
            status_json(s, v)
        }
        Method::DELETE => {
            let key = key_from_uri_body(&uri, &body);
            json_ok(state.cron.delete_item(&key))
        }
        _ => not_found(),
    }
}

pub async fn groups(State(state): State<Arc<AppState>>, method: Method, uri: Uri, body: Bytes) -> Response {
    match method {
        Method::GET => json_ok(state.cron.groups_list()),
        Method::POST => {
            let (s, v) = state.cron.group_add(&body);
            status_json(s, v)
        }
        Method::PUT => {
            let (s, v) = state.cron.group_update(&body);
            status_json(s, v)
        }
        Method::DELETE => {
            let key = key_from_uri_body(&uri, &body);
            json_ok(state.cron.group_delete(&key))
        }
        _ => not_found(),
    }
}

pub async fn group_taskcount(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let gk = q(&uri, "groupKey").unwrap_or_default();
    json_ok(state.cron.task_count(&gk))
}

pub async fn group_order(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let (s, v) = state.cron.group_order(&body);
    status_json(s, v)
}

pub async fn group_collapsed(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let (s, v) = state.cron.group_collapsed(&body);
    status_json(s, v)
}

pub async fn group_collapsed_states(State(state): State<Arc<AppState>>) -> Response {
    json_ok(state.cron.collapsed_states())
}

pub async fn task_group_order_update(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let (s, v) = state.cron.task_group_order_update(&body);
    status_json(s, v)
}

pub async fn task_order_adjustment(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let (s, v) = state.cron.task_order_adjustment(&body);
    status_json(s, v)
}

pub async fn jobs_trigger(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let (s, v) = state.cron.jobs_trigger(&body).await;
    status_json(s, v)
}

pub async fn group_operation_catalog(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let (s, v) = state.cron.group_operation_catalog(&body);
    status_json(s, v)
}

pub async fn ipv6_selection_test(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let (s, v) = state.cron.ipv6_selection_test(&body);
    status_json(s, v)
}

pub async fn dojobs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").or_else(|| q(&uri, "cronKey")).unwrap_or_default();
    let (s, v) = state.cron.dojobs(&key);
    status_json(s, v)
}

pub async fn enable(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let key = q(&uri, "key").unwrap_or_default();
    let en = q(&uri, "enable").unwrap_or_default();
    json_ok(state.cron.enable_item(&key, &en))
}

pub async fn logs(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let page = q(&uri, "page").and_then(|v| v.parse::<i64>().ok()).unwrap_or(1);
    let page_size = q(&uri, "pageSize").and_then(|v| v.parse::<i64>().ok()).unwrap_or(10);
    json_ok(state.cron.logs(page, page_size))
}

pub async fn lastlogs(State(state): State<Arc<AppState>>) -> Response {
    json_ok(state.cron.last_logs())
}

pub async fn expressioncheck(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let expr = q(&uri, "expression").or_else(|| q(&uri, "cron")).unwrap_or_default();
    json_ok(state.cron.expression_check(&expr))
}

pub async fn boot_status(State(state): State<Arc<AppState>>) -> Response {
    json_ok(state.cron.boot_status())
}

pub async fn odhcpdclients(State(state): State<Arc<AppState>>) -> Response {
    json_ok(state.cron.odhcpd_clients())
}
