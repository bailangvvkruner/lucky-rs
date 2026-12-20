use crate::ipfilter::{handle_with_manager, IpfOut};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use std::sync::Arc;

pub async fn dispatch(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let method = req.method().as_str().to_string();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let path = uri.path().to_string();
    let p = path.strip_prefix("/lucky").unwrap_or(&path);
    let rel = p
        .strip_prefix("/api/ipfliter")
        .or_else(|| p.strip_prefix("/ipfliter"))
        .unwrap_or("")
        .to_string();
    let query = uri.query().unwrap_or("").to_string();
    let body = axum::body::to_bytes(req.into_body(), 8 << 20)
        .await
        .unwrap_or_default();
    let out = handle_with_manager(&state.ipfilter, &method, &rel, &query, &headers, &body);
    ipf_out_to_response(out)
}

fn json_bytes(v: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap_or_else(|_| b"{}".to_vec())
}

pub fn ipf_out_to_response(out: IpfOut) -> Response {
    match out {
        IpfOut::Json(v) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .body(Body::from(json_bytes(&v)))
            .unwrap(),
        IpfOut::JsonStatus(status, v) => Response::builder()
            .status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK))
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .body(Body::from(json_bytes(&v)))
            .unwrap(),
        IpfOut::RawJsonStatus(status, v) => Response::builder()
            .status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK))
            .body(Body::from(json_bytes(&v)))
            .unwrap(),
        IpfOut::Plain(status, body) => Response::builder()
            .status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK))
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Body::from(body))
            .unwrap(),
        IpfOut::Text {
            status,
            content_type,
            disposition,
            body,
        } => {
            let mut b = Response::builder()
                .status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK))
                .header(header::CONTENT_TYPE, content_type);
            if let Some(d) = disposition {
                b = b.header(header::CONTENT_DISPOSITION, d);
            }
            b.body(Body::from(body)).unwrap()
        }
        IpfOut::Bytes {
            status,
            content_type,
            disposition,
            body,
        } => {
            let mut b = Response::builder()
                .status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK))
                .header(header::CONTENT_TYPE, content_type);
            if let Some(d) = disposition {
                b = b.header(header::CONTENT_DISPOSITION, d);
            }
            b.body(Body::from(body)).unwrap()
        }
    }
}

#[allow(dead_code)]
fn _unused(_: impl IntoResponse) {}
