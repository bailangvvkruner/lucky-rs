use crate::eventcenter::*;
use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::sync::Arc;

fn ok(v: Value) -> Response { (StatusCode::OK, Json(v)).into_response() }
fn err(e: EcErr) -> Response { ok(ec_err_response(&e)) }
fn err_code(code: &str, ret: i64) -> Response { ok(ec_err_response(&EcErr::new(code, ret))) }
fn parse_obj(body: &Bytes) -> Result<Value, ()> {
    if body.is_empty() { return Ok(json!({})); }
    let v: Value = serde_json::from_slice(body).map_err(|_| ())?;
    if v.is_object() { Ok(v) } else { Err(()) }
}
fn query_pairs(uri: &Uri) -> Vec<(String,String)> {
    uri.query().map(|q| url::form_urlencoded::parse(q.as_bytes()).map(|(k,v)|(k.into_owned(),v.into_owned())).collect()).unwrap_or_default()
}
fn q_get(uri: &Uri, key: &str) -> Option<String> { query_pairs(uri).into_iter().find(|(k,_)|k==key).map(|(_,v)|v) }
fn now() -> String { ec_now_iso() }
fn send_ok<T: Send>(t: T) -> T { t }

#[axum::debug_handler]
pub async fn ec_dispatch(State(state): State<Arc<AppState>>, method: Method, uri: Uri, body: Bytes) -> Response {
    let path = uri.path().to_string();
    let rel = path.strip_prefix("/api/eventcenter")
        .or_else(|| path.strip_prefix("/lucky/api/eventcenter"))
        .or_else(|| path.strip_prefix("/eventcenter"))
        .unwrap_or("");
    let rel_owned = if rel.is_empty() { "/".to_string() } else { rel.to_string() };
    let rel = rel_owned.as_str();
    let ec = state.eventcenter.clone();
    if rel == "/automation-rules" {
        let legacy_key_body = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("Key").cloned()).is_some();
        match method.as_str() {
            "POST" | "PUT" if legacy_key_body => {
                return crate::api::modules::eventcenter_upsert(State(state.clone()), uri.clone(), body.clone()).await;
            }
            "DELETE" if legacy_key_body => {
                return crate::api::modules::eventcenter_delete(State(state.clone()), uri.clone(), body).await;
            }
            "GET" => {
                let mut v = ec.automation_rules_list();
                let legacy_list = {
                    let snap = state.config.snapshot();
                    snap.value.get("eventcenter").and_then(|s| s.get("automationRules")).and_then(|x| x.as_array()).cloned().unwrap_or_default()
                };
                if !legacy_list.is_empty() {
                    if let Some(arr) = v.get_mut("list").and_then(|x| x.as_array_mut()) {
                        for item in legacy_list { arr.push(item); }
                    }
                }
                return ok(v);
            }
            _ => {}
        }
    }
    let actor = "lucky";
    let ip = "127.0.0.1";
    let ua = "lucky-rs";
    let q = query_pairs(&uri);
    // static GET endpoints
    if method == Method::GET {
        match rel {
            "/event-specs" => return raw_json(SPECS_JSON),
            "/detector-specs" => return raw_json(DETECTORS_JSON),
            "/actions/types" => return raw_json(ACTION_TYPES_JSON),
            "/actions/editor/catalog" => return raw_json(CATALOG_JSON),
            "/module-actions/definitions" => return raw_json(MODULE_DEFS_JSON),
            "/actions/definitions" => return ok(ec.action_definitions()),
            "/actions/instances" => return ok(ec.action_instances_list()),
            "/module-actions/module-targets" => return ok(ec.module_action_targets()),
            "/automation-attributes/samples" => return ok(json!({"list":[],"ret":0})),
            "/gateway-push/connections" => return ok(ec.gateway_list()),
            "/storage/status" => return ok(ec.storage_status()),
            "/config" => return ok(ec.config_get()),
            "/overview" => return ok(ec.overview_dto(&ec.inner.lock())),
            "/overview/recent-events" => return ok(ec.overview_recent()),
            "/health" => return ok(ec.health_dto(&ec.inner.lock())),
            "/processors" => return ok(ec.processors_get()),
            "/onboarding" => return ok(ec.onboarding_get()),
            "/events" => return match ec.events_list(&q) { Ok(v)=>ok(v), Err(e)=>err(e) },
            "/events/marker" => return match ec.events_marker(&q) { Ok(v)=>ok(v), Err(e)=>err(e) },
            "/automation-objects" => return match ec.automation_objects(&q) { Ok(v)=>ok(v), Err(e)=>err(e) },
            "/automation-rules" => return ok(ec.automation_rules_list()),
            "/automation-executions" => return match ec.automation_executions(&q) { Ok(v)=>ok(v), Err(e)=>err(e) },
            "/action-outbox" => return match ec.action_outbox_list(&q) { Ok(v)=>ok(v), Err(e)=>err(e) },
            "/audit" => return match ec.audit_list(&q) { Ok(v)=>ok(v), Err(e)=>err(e) },
            "/incidents" => return match ec.incidents_list(&q) { Ok(v)=>ok(v), Err(e)=>err(e) },
            _ => {}
        }
        if rel == "/host-detectors" {
            let panel = q.iter().any(|(k,v)|k=="panel"&&matches!(v.as_str(),"1"|"true"|"yes"));
            return ok(ec.host_detectors(panel));
        }
        if let Some(id) = rel.strip_prefix("/events/") {
            if !id.contains('/') { return match ec.event_detail(id) { Ok(v)=>ok(v), Err(e)=>err(e) }; }
            if let Some(eid)=id.strip_suffix("/action-executions") {
                return match ec.event_action_executions(eid,&q) { Ok(v)=>ok(v), Err(e)=>err(e) };
            }
        }
        if let Some(id) = rel.strip_prefix("/automation-rules/") {
            if !id.contains('/') { return match ec.automation_rule_get(id) { Ok(v)=>ok(v), Err(e)=>err(e) }; }
        }
        if let Some(id) = rel.strip_prefix("/actions/instances/") {
            if let Some(iid)=id.strip_suffix("/impact") {
                return match ec.action_impact(iid) { Ok(v)=>ok(v), Err(e)=>err(e) };
            }
        }
        if let Some(tok) = rel.strip_prefix("/actions/drafts/") {
            if !tok.contains('/') { return match ec.action_draft_status(tok) { Ok(v)=>ok(v), Err(e)=>err(e) }; }
        }
        if let Some(id) = rel.strip_prefix("/storage/jobs/") {
            if !id.contains('/') { return match ec.storage_job(id) { Ok(v)=>ok(v), Err(e)=>err(e) }; }
        }
        if let Some(rest) = rel.strip_prefix("/gateway-push/connections/") {
            if let Some((id,kind)) = rest.split_once("/directory/") {
                return match send_ok(ec.gateway_directory(id,kind,&q)).await { Ok(v)=>ok(v), Err(e)=>err(e) };
            }
            if let Some((id,rcpt)) = rest.split_once("/receipts/") {
                return match send_ok(ec.gateway_receipt(id,rcpt,&q)).await { Ok(v)=>ok(v), Err(e)=>err(e) };
            }
        }
        if let Some(id) = rel.strip_prefix("/incidents/") {
            if !id.contains('/') { return match ec.incident_detail(id) { Ok(v)=>ok(v), Err(e)=>err(e) }; }
        }
        if let Some(id) = rel.strip_prefix("/events/cleanup-by-type/") {
            if !id.is_empty() { return cleanup_status(&ec, id); }
        }
        return err_code("invalid_request", 1);
    }
    // body endpoints
    let b = match parse_obj(&body) {
        Ok(v) => v,
        Err(_) => {
            return match rel {
                "/config" => err_code("invalid_config", 5),
                "/processors" => err_code("invalid_processor", 2),
                _ => err_code("invalid_request", 1),
            };
        }
    };
    let exact: Option<Response> = match (method.clone(), rel) {
        (Method::PUT, "/config") => Some(match ec.config_update(&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::PUT, "/processors") => Some(match ec.processors_bulk_update(&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::PUT, "/onboarding/quick-start") => Some(match ec.onboarding_quick_start(&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/storage/switch/preview") => Some(match ec.storage_switch_preview(&b) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/storage/switch") => Some(match ec.storage_switch(&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/storage/cleanup") => Some(match ec.storage_cleanup(&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/storage/runtime/reset") => Some(match ec.runtime_reset(&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/storage/restored-tasks/resume") => Some(match ec.resume_restored_tasks(&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/test-events/preview") => Some(match ec.test_event_preview(&b) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/test-events/send") => Some(match send_ok(ec.test_event_send(&b,actor,ip,ua)).await { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/delivery-push/test") => Some(match send_ok(ec.delivery_push_test(&b,actor,ip,ua)).await { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/automation-rules") => Some(match ec.automation_rule_create(&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/automation-rules/test-match") => Some(match ec.automation_rule_test_match(&b) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::DELETE, "/events") => Some(match ec.events_delete_selected(&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/actions/instances") => Some(match ec.action_save("",&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/actions/editor/sample") => Some(handle_action_sample(&ec,&b,actor,ip,ua)),
        (Method::POST, "/actions/drafts/preview") => Some(match ec.action_draft_preview(&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/actions/drafts/test") => Some(match send_ok(ec.action_draft_test(&b,actor,ip,ua)).await { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/gateway-push/connections") => Some(match send_ok(ec.gateway_save("",&b,actor,ip,ua)).await { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/gateway-push/connections/probe") => Some(match send_ok(ec.gateway_probe(q_get(&uri,"id").unwrap_or_default().as_str(),&b)).await { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/gateway-push/test") => Some(match ec.gateway_test(&b) { Ok(v)=>ok(v), Err(e)=>err(e) }),
        (Method::POST, "/events/cleanup") => Some(cleanup_legacy(&ec,&b,actor,ip,ua)),
        (Method::POST, "/events/cleanup-by-type/preview") => Some(cleanup_preview(&ec,&b)),
        (Method::POST, "/events/cleanup-by-type") => Some(cleanup_start(&ec,&b,actor,ip,ua)),
        _ => None,
    };
    if let Some(resp) = exact { return resp; }
    if method == Method::PUT {
        if let Some(et) = rel.strip_prefix("/processors/") {
            if !et.contains('/') { return match ec.processor_update(et,&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }; }
        }
        if let Some(id) = rel.strip_prefix("/automation-rules/") {
            if !id.contains('/') { return match ec.automation_rule_update(id,&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }; }
        }
        if let Some(id) = rel.strip_prefix("/actions/instances/") {
            if !id.contains('/') { return match ec.action_save(id,&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }; }
        }
        if let Some(id) = rel.strip_prefix("/gateway-push/connections/") {
            if !id.contains('/') { return match send_ok(ec.gateway_save(id,&b,actor,ip,ua)).await { Ok(v)=>ok(v), Err(e)=>err(e) }; }
        }
    }
    if method == Method::DELETE {
        if let Some(id) = rel.strip_prefix("/automation-rules/") {
            if !id.contains('/') {
                let ev = q_get(&uri,"expectedVersion").and_then(|s|s.parse::<i64>().ok());
                return match ec.automation_rule_delete(id,ev,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) };
            }
        }
        if let Some(id) = rel.strip_prefix("/actions/instances/") {
            if !id.contains('/') {
                let ev = q_get(&uri,"expectedVersion").and_then(|s|s.parse::<i64>().ok());
                return match ec.action_delete(id,ev,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) };
            }
        }
        if let Some(id) = rel.strip_prefix("/gateway-push/connections/") {
            if !id.contains('/') {
                let ev = q_get(&uri,"expectedVersion").and_then(|s|s.parse::<i64>().ok());
                return match ec.gateway_delete(id,ev,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) };
            }
        }
        if let Some(id) = rel.strip_prefix("/events/") {
            if !id.contains('/') { return match ec.event_delete_one(id,&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }; }
        }
    }
    if method == Method::POST {
        if let Some(id) = rel.strip_prefix("/events/") {
            if let Some(eid)=id.strip_suffix("/send") {
                return match send_ok(ec.event_send(eid,&b,actor,ip,ua)).await { Ok(v)=>ok(v), Err(e)=>err(e) };
            }
        }
        if let Some(id) = rel.strip_prefix("/action-outbox/") {
            if let Some(oid)=id.strip_suffix("/resolve/preview") {
                return match ec.outbox_resolve_preview(oid,&b,actor) { Ok(v)=>ok(v), Err(e)=>err(e) };
            }
            if let Some(oid)=id.strip_suffix("/resolve") {
                return match ec.outbox_resolve(oid,&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) };
            }
        }
        if let Some(id) = rel.strip_prefix("/incidents/") {
            if let Some(iid)=id.strip_suffix("/action") {
                return match ec.incident_action(iid,&b,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) };
            }
        }
    }
    err_code("invalid_request", 1)
}
pub fn _assert_ec_dispatch_send(state: Arc<AppState>, method: Method, uri: Uri, body: Bytes) -> impl std::future::Future<Output=Response> + Send {
    ec_dispatch(State(state), method, uri, body)
}
fn raw_json(s: &str) -> Response {
    match serde_json::from_str::<Value>(s) {
        Ok(v) => ok(v),
        Err(_) => err_code("invalid_request", 1),
    }
}
fn handle_action_sample(ec:&EventCenterManager, b:&Value, actor:&str, ip:&str, ua:&str)->Response {
    let et=b.get("eventType").and_then(|v|v.as_str()).unwrap_or("");
    let sid=b.get("sampleId").and_then(|v|v.as_str()).unwrap_or("");
    match ec.action_editor_sample(et,sid,actor,ip,ua) { Ok(v)=>ok(v), Err(e)=>err(e) }
}
fn cleanup_request_valid(b:&Value)->Option<(Vec<String>,bool,i64)> {
    let days=b.get("days").and_then(|v|v.as_i64())?;
    if days<=0{return None;}
    let all_types=b.get("allTypes").and_then(|v|v.as_bool()).unwrap_or(false);
    let types=match b.get("types") {
        None|Some(Value::Null)=>vec![],
        Some(Value::Array(a))=>{
            let mut out=vec![];
            for it in a { out.push(it.as_str()?.to_string()); }
            out
        }
        _=>return None,
    };
    if all_types { return Some((types,true,days)); }
    if types.is_empty(){return None;}
    Some((types,false,days))
}
fn cleanup_preview(ec:&EventCenterManager, b:&Value)->Response {
    let Some((types,all_types,days))=cleanup_request_valid(b) else { return err_code("invalid_request",1); };
    let cutoff=ec_now()-chrono::Duration::days(days);
    let cutoff=cutoff.with_nanosecond(0).unwrap_or(cutoff);
    let st=ec.inner.lock();
    let events=st.get("Events").and_then(|v|v.as_array()).cloned().unwrap_or_default();
    let mut counts:Map<String,Value>=Map::new();
    let mut total=0i64;
    let mut targets=vec![];
    for ev in &events {
        let et=ev.get("type").and_then(|v|v.as_str()).unwrap_or("");
        if !all_types && !types.iter().any(|t|t==et){continue;}
        let occurred=ev.get("occurredAt").and_then(|v|v.as_str()).and_then(ec_parse_time);
        if let Some(o)=occurred { if o>cutoff { continue; } }
        let pending=crate::eventcenter::EventCenterManager::pending_event_count(&st)>0 && ev.get("deliveryIds").map(|v|v.as_array().map(|a|!a.is_empty()).unwrap_or(false)).unwrap_or(false);
        let entry=counts.entry(et.to_string()).or_insert_with(||json!({"deletable":0,"pending":0}));
        if pending { entry["pending"]=json!(entry["pending"].as_i64().unwrap_or(0)+1); }
        else { entry["deletable"]=json!(entry["deletable"].as_i64().unwrap_or(0)+1); }
        if ev.get("deliveryIds").is_none() && ev.get("status").is_none() { /* keep */ }
    }
    let mut type_list=vec![];
    if !all_types {
        for t in &types {
            let c=counts.get(t).cloned().unwrap_or(json!({"deletable":0,"pending":0}));
            let d=c.get("deletable").and_then(|v|v.as_i64()).unwrap_or(0);
            let p=c.get("pending").and_then(|v|v.as_i64()).unwrap_or(0);
            total+=d;
            type_list.push(json!({"type":t,"deletable":d,"pending":p}));
        }
    } else {
        for (_,c) in counts { total+=c.get("deletable").and_then(|v|v.as_i64()).unwrap_or(0); }
    }
    if total>0 {
        for ev in &events {
            let et=ev.get("type").and_then(|v|v.as_str()).unwrap_or("");
            if !all_types && !types.iter().any(|t|t==et){continue;}
            if let Some(o)=ev.get("occurredAt").and_then(|v|v.as_str()).and_then(ec_parse_time){if o>cutoff{continue;}}
            if ev.get("deliveryIds").map(|v|v.as_array().map(|a|!a.is_empty()).unwrap_or(false)).unwrap_or(false){continue;}
            if let Some(id)=ev.get("id").and_then(|v|v.as_str()){targets.push(json!(id));}
        }
    }
    let mut resp=json!({"cutoff":ec_fmt(cutoff),"deletable":total,"types":type_list,"ret":0});
    if !targets.is_empty() {
        let id=format!("cleanup_{}",crate::messagechannels::random_hex(8));
        ec.storage_previews.lock().insert(format!("cleanup:{}",id), json!({"id":id,"expires":ec_fmt(ec_now()+chrono::Duration::minutes(10)),"eventIds":targets,"types":types}));
        resp["id"]=json!(id);
    }
    ok(resp)
}
fn cleanup_start(ec:&EventCenterManager, b:&Value, actor:&str, ip:&str, ua:&str)->Response {
    if b.get("confirm").and_then(|v|v.as_str())!=Some("DELETE OLD EVENTS") { return err_code("confirmation_required",1); }
    let id=b.get("id").and_then(|v|v.as_str()).unwrap_or("").to_string();
    let prev=ec.storage_previews.lock().get(&format!("cleanup:{}",id)).cloned();
    let Some(prev)=prev else { return err_code("event_cleanup_preview_expired",2); };
    let expired=prev.get("expires").and_then(|v|v.as_str()).and_then(ec_parse_time).map(|e|ec_now()>e).unwrap_or(true);
    if expired { return err_code("event_cleanup_preview_expired",2); }
    ec.storage_previews.lock().remove(&format!("cleanup:{}",id));
    let targets:Vec<String>=prev.get("eventIds").and_then(|v|v.as_array()).map(|a|a.iter().filter_map(|x|x.as_str().map(|s|s.to_string())).collect()).unwrap_or_default();
    let mut st=ec.inner.lock();
    let events=st.get("Events").and_then(|v|v.as_array()).cloned().unwrap_or_default();
    let mut kept=vec![]; let mut deleted=0;
    for ev in events {
        let eid=ev.get("id").and_then(|v|v.as_str()).unwrap_or("");
        if targets.iter().any(|t|t==eid) { deleted+=1; } else { kept.push(ev); }
    }
    st["Events"]=Value::Array(kept);
    st["Generation"]=json!(new_generation());
    let job=json!({"id":id,"state":"completed","total":targets.len(),"deleted":deleted,"skipped":0});
    st["CleanupJobs"][id.as_str()]=job.clone();
    EventCenterManager::audit_locked(&mut st,actor,ip,ua,"eventcenter.event.cleanup","event","success",Some(json!({"id":id,"deleted":deleted})));
    ec.persist_locked(&st);
    ok(json!({"job":job,"ret":0}))
}
fn cleanup_status(ec:&EventCenterManager,id:&str)->Response {
    let st=ec.inner.lock();
    let Some(job)=st.pointer(&format!("/CleanupJobs/{}",id.replace('~',"~0").replace('/',"~1"))).cloned() else { return err_code("event_cleanup_not_started",2); };
    ok(json!({"job":job,"ret":0}))
}
fn cleanup_legacy(ec:&EventCenterManager, b:&Value, actor:&str, ip:&str, ua:&str)->Response {
    if b.get("confirm").and_then(|v|v.as_str())!=Some("DELETE EVENTS") { return err_code("confirmation_required",2); }
    let batch=b.get("batchSize").and_then(|v|v.as_i64()).unwrap_or(0);
    if batch<=0||batch>100000 { return err_code("invalid_batch_size",3); }
    let Some((types,all_types,days))=cleanup_request_valid(b) else { return err_code("invalid_request",1); };
    let cutoff=ec_now()-chrono::Duration::days(days);
    let mut st=ec.inner.lock();
    let events=st.get("Events").and_then(|v|v.as_array()).cloned().unwrap_or_default();
    let mut kept=vec![]; let mut deleted=0i64;
    for ev in events {
        let et=ev.get("type").and_then(|v|v.as_str()).unwrap_or("");
        let match_type=all_types||types.iter().any(|t|t==et);
        let occurred=ev.get("occurredAt").and_then(|v|v.as_str()).and_then(ec_parse_time);
        if match_type && occurred.map(|o|o<=cutoff).unwrap_or(true) { deleted+=1; } else { kept.push(ev); }
    }
    st["Events"]=Value::Array(kept);
    st["Generation"]=json!(new_generation());
    let scanned=st.get("Events").and_then(|v|v.as_array()).map(|a|a.len()).unwrap_or(0)+deleted as usize;
    EventCenterManager::audit_locked(&mut st,actor,ip,ua,"eventcenter.event.cleanup","event","success",Some(json!({"deleted":deleted})));
    ec.persist_locked(&st);
    ok(json!({"compactionPending":false,"deleted":deleted,"freedBytes":0,"result":{"scanned":scanned,"eventsDeleted":deleted,"deliveriesDeleted":0,"attemptsDeleted":0,"incidentsDeleted":0,"deadLettersDeleted":0,"healthDeleted":0,"circuitsDeleted":0,"done":true},"ret":0}))
}
use chrono::Timelike;
