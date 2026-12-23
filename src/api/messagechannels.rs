use crate::messagechannels::{self, MessageChannelsManager};
use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};

fn ok(v: Value) -> Response { (StatusCode::OK, Json(v)).into_response() }
fn mc_err(code: &str) -> Response { ok(json!({"code":code,"msg":code,"ret":1})) }
fn mc_err_detail(code: &str, detail: &str) -> Response {
    let mut o = json!({"code":code,"msg":code,"ret":1});
    if !detail.is_empty() { o["args"] = json!({"detail": detail}); }
    ok(o)
}
fn mc_err_nomsg(code: &str) -> Response { ok(json!({"code":code,"ret":1})) }
fn mc_invalid() -> Response { ok(json!({"code":"invalid_request","msg":"invalid_request","ret":1})) }
fn pct_decode_seg(s:&str)->String {
    let b=s.as_bytes(); let mut out=Vec::with_capacity(b.len()); let mut i=0;
    while i<b.len() {
        if b[i]==b'%' && i+2<b.len() { if let (Some(h),Some(l))=(hexv(b[i+1]),hexv(b[i+2])) { out.push((h<<4)|l); i+=3; continue; } }
        out.push(b[i]); i+=1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
fn hexv(c:u8)->Option<u8>{match c { b'0'..=b'9'=>Some(c-b'0'), b'a'..=b'f'=>Some(c-b'a'+10), b'A'..=b'F'=>Some(c-b'A'+10), _=>None } }

fn mc_version_conflict(delete: bool) -> Response {
    let key = if delete { "eventcenter.deliveryChannels.errors.channel_delete_conflict" } else { "eventcenter.deliveryChannels.errors.channel_version_conflict" };
    ok(json!({"code":"channel_version_conflict","messageKey":key,"msg":"channel_version_conflict","ret":1,"traceId":messagechannels::random_hex(16)}))
}
fn parse_strict(b: &Bytes) -> Result<Map<String, Value>, Response> {
    if b.is_empty() { return Err(mc_invalid()); }
    let v: Value = serde_json::from_slice(b).map_err(|_| mc_invalid())?;
    v.as_object().cloned().ok_or_else(mc_invalid)
}
fn parse_obj(b: &Bytes) -> Result<Map<String, Value>, Response> {
    let v: Value = serde_json::from_slice(b).map_err(|_| mc_invalid())?;
    v.as_object().cloned().ok_or_else(mc_invalid)
}
fn val_str(v: Option<&Value>) -> String {
    match v { Some(Value::String(s)) => s.clone(), Some(Value::Null)|None => String::new(), Some(x) => x.to_string() }
}
fn val_i64(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().filter(|f| f.fract()==0.0).map(|f| f as i64)),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}
fn val_bool(v: &Value) -> Option<bool> {
    match v { Value::Bool(b) => Some(*b), _ => None }
}
fn query_map(uri: &Uri) -> Vec<(String,String)> {
    uri.query().map(|q| url::form_urlencoded::parse(q.as_bytes()).map(|(k,v)|(k.into_owned(),v.into_owned())).collect()).unwrap_or_default()
}
fn q_get(uri: &Uri, key: &str) -> Option<String> { query_map(uri).into_iter().find(|(k,_)| k==key).map(|(_,v)|v) }
fn now_iso() -> String { messagechannels::now_iso() }

// native parse input
struct NativeInput {
    channel_type: String, event_type: String, profile_id: String, locale: String, preview_mode: String,
    sample_id: String, source_preset: String, instance_name: String, time_zone: String,
    plan_variants: Vec<Value>, fields: Option<Value>, sample: Value, test_target: Option<Value>, raw: Value,
}
fn parse_native_input(body: &Value, allow_test_target: bool) -> Result<NativeInput, (&'static str, String)> {
    let Some(b) = body.as_object() else { return Err(("invalid_request", String::new())); };
    let mut allowed = vec!["channelType","eventType","profileId","locale","planDraft","previewMode","sampleId","sample","sourcePreset","instanceName","timeZone","fields"];
    if allow_test_target { allowed.push("testTarget"); }
    for k in b.keys() { if !allowed.contains(&k.as_str()) { return Err(("invalid_request", String::new())); } }
    let ct=val_str(b.get("channelType")); let et=val_str(b.get("eventType")); let pid=val_str(b.get("profileId"));
    let loc=val_str(b.get("locale")); let mut pm=val_str(b.get("previewMode"));
    if ct.is_empty()||et.is_empty()||pid.is_empty()||loc.is_empty()||pm.is_empty() { return Err(("invalid_request", String::new())); }
    if pm!="delivery" && pm!="editing" { return Err(("invalid_request", String::new())); }
    let mut sid=val_str(b.get("sampleId")); if sid.is_empty(){sid="standard".into();}
    let sp=val_str(b.get("sourcePreset"));
    if !sp.is_empty() && sp!="local" { return Err(("invalid_request", String::new())); }
    let mut variants=vec![];
    if let Some(pd)=b.get("planDraft").and_then(|v|v.as_object()) {
        if let Some(vars)=pd.get("variants").and_then(|v|v.as_array()) { for v in vars { if v.is_object(){variants.push(v.clone());} } }
        if let Some(ct2)=pd.get("channelType").and_then(|v|v.as_str()) { if !ct2.is_empty() && ct2!=ct { return Err(("native_template_invalid","planDraft channelType mismatches".into())); } }
    }
    let test_target = match b.get("testTarget") {
        None|Some(Value::Null) => None,
        Some(v @ Value::Object(_)) => Some(v.clone()),
        _ => return Err(("invalid_request", String::new())),
    };
    Ok(NativeInput{ channel_type:ct, event_type:et, profile_id:pid, locale:loc, preview_mode:pm, sample_id:sid,
        source_preset:sp, instance_name:val_str(b.get("instanceName")), time_zone:val_str(b.get("timeZone")),
        plan_variants:variants, fields:b.get("fields").filter(|v|v.is_object()).cloned(),
        sample:b.get("sample").filter(|v|v.is_object()).cloned().unwrap_or(Value::Null), test_target, raw: body.clone() })
}
fn validate_native_input(mgr: &MessageChannelsManager, in_: &NativeInput) -> Result<(),(&'static str,String)> {
    if mgr.type_info(&in_.channel_type).is_none() { return Err(("native_template_invalid","channelType is invalid".into())); }
    if !mgr.events_by_type.contains_key(&in_.event_type) { return Err(("native_template_invalid","eventType is invalid".into())); }
    let valid_profile = mgr.profile_fields(&in_.channel_type, &in_.profile_id).is_some() || mgr
        .type_info(&in_.channel_type).and_then(|t| t.pointer("/capabilities/messageProfileSpecs").cloned()).and_then(|v|v.as_array().cloned())
        .map(|a| a.iter().any(|s| s.get("id").and_then(|v|v.as_str())==Some(&in_.profile_id))).unwrap_or(false);
    if !valid_profile { return Err(("native_template_invalid","profileId is invalid".into())); }
    Ok(())
}
fn resolve_native_fields(mgr: &MessageChannelsManager, in_: &NativeInput) -> Result<(HashMap<String,String>, bool), (&'static str,String)> {
    if let Some(f)=in_.fields.as_ref().and_then(|v|v.as_object()) {
        let mut out=HashMap::new();
        for (k,v) in f { let Some(s)=v.as_str() else { return Err(("native_template_invalid","template fields must be strings".into())); }; out.insert(k.clone(),s.to_string()); }
        return Ok((out,true));
    }
    if let Some(f)=MessageChannelsManager::find_variant(&in_.plan_variants,&in_.event_type,&in_.profile_id,&in_.locale) { return Ok((f,true)); }
    Ok((mgr.default_fields(&in_.channel_type,&in_.profile_id),false))
}
fn render_native_preview(mgr: &MessageChannelsManager, in_: &NativeInput, allow_test_target: bool) -> Result<Value,(&'static str,String)> {
    let (fields, custom) = resolve_native_fields(mgr, in_)?;
    let (ctx, sample, _) = mgr.build_context(&in_.event_type, &in_.sample_id, &in_.instance_name, &in_.locale, &in_.time_zone, &in_.sample, &json!({}));
    let rendered = mgr.render_fields(&fields, &ctx).map_err(|_|("native_template_invalid","template render failed".to_string()))?;
    let rendered_map: Map<String, Value> = rendered.iter().map(|(k,v)|(k.clone(),json!(v))).collect();
    let fields_map: Map<String, Value> = fields.iter().map(|(k,v)|(k.clone(),json!(v))).collect();
    let tpl = json!({"engine":"go-template-v1","version":11,"channelType":in_.channel_type,"eventType":in_.event_type,"profileId":in_.profile_id,"locale":in_.locale,"fields":fields_map});
    let mut resp = json!({
        "context":ctx,"custom":custom,"fields":Value::Object(rendered_map.clone()),"rendered":Value::Object(rendered_map),
        "ret":0,"sample":sample,"styleOnly":!custom,"template":tpl
    });
    if allow_test_target { if let Some(target)=&in_.test_target {
        let token = messagechannels::random_hex(16);
        let ch_id = target.get("channelInstanceId").and_then(|v|v.as_str()).or_else(||target.get("channelId").and_then(|v|v.as_str())).unwrap_or("").to_string();
        mgr.render_tokens.lock().insert(token.clone(), json!({"token":token,"channelId":ch_id,"target":target,"input":in_.raw,"createdAt":now_iso()}));
        resp["renderToken"]=json!(token); resp["target"]=target.clone();
    }}
    Ok(resp)
}

pub async fn mc_dispatch(State(state): State<Arc<AppState>>, method: Method, uri: Uri, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let path = uri.path().to_string();
    if path == "/api/message-channels" || path == "/lucky/api/message-channels" || path == "/message-channels" {
        match method.as_str() {
            "GET" => return crate::api::modules::message_list(State(state.clone())).await,
            "POST" | "PUT" => return crate::api::modules::message_upsert(State(state.clone()), uri.clone(), body.clone()).await,
            "DELETE" => return crate::api::modules::message_delete_body(State(state.clone()), uri.clone(), body).await,
            _ => {}
        }
    }
    let (rest, shared) = if let Some(r)=path.strip_prefix("/api/message-channels/") { (r, true) }
        else if path=="/api/message-channels" { ("", true) }
        else if let Some(r)=path.strip_prefix("/lucky/api/message-channels/") { (r, true) }
        else if path=="/lucky/api/message-channels" { ("", true) }
        else if let Some(r)=path.strip_prefix("/message-channels/") { (r, true) }
        else if path=="/message-channels" { ("", true) }
        else if let Some(r)=path.strip_prefix("/api/messaging/") { (r, false) }
        else if path=="/api/messaging" { ("", false) }
        else if let Some(r)=path.strip_prefix("/lucky/api/messaging/") { (r, false) }
        else if path=="/lucky/api/messaging" { ("", false) }
        else if let Some(r)=path.strip_prefix("/messaging/") { (r, false) }
        else if path=="/messaging" { ("", false) }
        else { ("", true) };
    let parts: Vec<String> = rest.trim_matches('/').split('/').filter(|s|!s.is_empty()).map(pct_decode_seg).collect();
    if parts.is_empty() { return mc_invalid(); }
    let mgr = state.messagechannels.clone();
    if !shared {
        match handle_messaging_misc(&mgr, &method, &parts, &uri, &body).await {
            Some(r) => return r,
            None => {}
        }
    }
    let method_str = method.as_str().to_string();
    match parts[0].as_str() {
        "types"|"channel-types" => {
            if parts.len()==1 && method==Method::GET { return ok(mgr.types.clone()); }
            if parts.len()>=3 && parts[2]=="test" { return handle_type_test(&mgr,&parts[1],&body).await; }
            if parts.len()>=3 && (parts[2]=="binding"||parts[2]=="bindings") { return handle_type_binding(&mgr,&parts[1],&method,&parts[3..],&body); }
            return mc_invalid();
        }
        "bindings"|"channel-bindings" => { if parts.len()>=2 { return handle_type_binding(&mgr,"",&method,&parts[1..],&body); } return mc_invalid(); }
        "network-defaults" => return handle_network_defaults(&mgr,&method,&body),
        "queue-storage" => {
            if parts.len()>=2 && parts[1]=="cleanup" { return handle_queue_cleanup(&mgr,&method,&body); }
            return handle_queue_storage(&mgr,&method,&body);
        }
        "queue-settings" => return handle_queue_settings(&mgr,&method,&body),
        "queue" => {
            if parts.len()>=2 && parts[1]=="waiting" {
                if parts.len()>=3 && parts[2]=="cancellations" {
                    if parts.len()>=4 && parts[3]=="preview" { return handle_queue_cancel_preview(&mgr,&method,&body); }
                    if parts.len()>=4 { return handle_queue_cancel_op(&mgr,&method,&parts[3],&body); }
                    return mc_invalid();
                }
                return handle_queue_waiting(&mgr,&method,&uri);
            }
            return mc_invalid();
        }
        "channels" => {
            if parts.len()==1 {
                return match method { Method::GET => handle_channels_list(&mgr), Method::POST => handle_channel_create(&mgr,&body), _ => mc_invalid() };
            }
            match parts[1].as_str() {
                "order" => return handle_channels_order(&mgr,&method,&body),
                "bulk" => return handle_channels_bulk(&mgr,&method,&body),
                "export" => return handle_channels_export(&mgr,&method),
                "import" => return handle_channels_import(&mgr,&method,&body, parts.len()>=3 && parts[2]=="preview"),
                _ => {}
            }
            let id=&parts[1];
            if parts.len()==2 {
                return match method {
                    Method::PUT => handle_channel_update(&mgr,id,&body),
                    Method::DELETE => handle_channel_delete(&mgr,id,&uri),
                    Method::GET => handle_channel_get(&mgr,id),
                    _ => mc_invalid(),
                };
            }
            match parts[2].as_str() {
                "test" => return handle_channel_test(&mgr,id).await,
                "credentials" => return handle_channel_credentials(&mgr,id,&uri),
                "event-templates" => return handle_channel_event_templates(&mgr,id,&method,&body),
                "recipient-templates" => return handle_recipient_templates(&mgr,id,&method,&uri,&body),
                "recipients" => return handle_channel_recipients(&mgr,id,&method,&uri,&parts[3..],&body),
                "recipient-binding" => return handle_channel_binding(&mgr,id,&method,&parts[3..],&body),
                "command-replies" => return handle_channel_command_replies(&mgr,id,&method,&body),
                _ => return mc_invalid(),
            }
        }
        "message-plans" => return handle_message_plans(&mgr,&method,&parts[1..],&uri,&body, &headers),
        "native-templates" => {
            if parts.len()<2 { return mc_invalid(); }
            match parts[1].as_str() {
                "catalog" => { if method!=Method::GET { return mc_invalid(); } return ok(mgr.catalog.clone()); }
                "effective" => return handle_native_effective(&mgr,&method,&uri),
                "diagnostics" => return handle_native_diagnostics(&mgr,&method,&body),
                "preview" => return handle_native_preview(&mgr,&method,&body,!shared),
                "trial" => return handle_native_trial(&mgr,&method,&headers,&body).await,
                "command-reply" => {
                    if parts.len()>=3 && parts[2]=="preview" { return handle_native_command_reply_preview(&mgr,&method,&body); }
                    return handle_native_command_reply_get(&mgr,&method,&uri);
                }
                "test" => return handle_native_test(&mgr,&method,&body).await,
                "tests" => { if parts.len()>=3 { return handle_native_tests_get(&mgr,&parts[2]); } return mc_invalid(); }
                _ => return mc_invalid(),
            }
        }
        _ => {}
    }
    let _ = method_str;
    mc_invalid()
}

async fn handle_messaging_misc(mgr:&Arc<MessageChannelsManager>, method:&Method, parts:&[String], _uri:&Uri, _body:&Bytes) -> Option<Response> {
    match parts[0].as_str() {
        "capabilities" => { if *method!=Method::GET { return Some(mc_invalid()); }
            Some(ok(json!({"ret":0,"capabilities":{"channels":true,"nativeTemplates":true,"messagePlans":true,"commandReplies":true,"deliveryPush":true,"queueStorage":true,"connectorBindings":true,"recipientTemplates":true,"contactFields":[],"recipientFields":[]}}))) }
        "health" => { if *method!=Method::GET { return Some(mc_invalid()); }
            let st=mgr.inner.lock();
            let list:Vec<Value>=st.get("channelOrder").and_then(|v|v.as_array()).unwrap_or(&vec![]).iter().filter_map(|id|{
                let id=id.as_str()?; let ch=st.pointer(&format!("/channels/{}",id))?;
                Some(json!({"id":ch["id"],"name":ch["name"],"type":ch["type"],"enabled":ch["enabled"],"version":ch["version"],"ready":mgr.channel_required_setup(ch).is_empty()}))
            }).collect();
            Some(ok(json!({"channels":list,"connectors":[],"ok":true,"ret":0}))) }
        "conversations" => { if *method!=Method::GET { return Some(mc_invalid()); } Some(ok(json!({"list":[],"ret":0}))) }
        "deliveries" => {
            if parts.len()<2 || *method!=Method::GET { return Some(mc_invalid()); }
            let id=&parts[1];
            let st=mgr.inner.lock();
            let Some(d)=st.pointer(&format!("/deliveries/{}",id.replace('~',"~0").replace('/',"~1"))) else { return Some(mc_ok_code("delivery_unavailable")); };
            let mut out=json!({"id":d["id"],"channelId":d["channelId"],"channelName":d["channelName"],"channelType":d["channelType"],"source":d["source"],"state":d["state"],"createdAt":d["createdAt"],"updatedAt":d["updatedAt"],"attemptCount":d["attemptCount"],"result":d["result"]});
            if let Some(c)=d.get("completedAt"){out["completedAt"]=c.clone();}
            if let Some(x)=d.get("errorKind").and_then(|v|v.as_str()){if !x.is_empty(){out["errorKind"]=json!(x);}}
            if let Some(x)=d.get("message").and_then(|v|v.as_str()){if !x.is_empty(){out["message"]=json!(x);}}
            Some(ok(json!({"delivery":out,"ret":0})))
        }
        _ => None,
    }
}
fn mc_ok_code(code:&str)->Response { ok(json!({"code":code,"msg":code,"ret":1})) }

fn channel_public_list(st:&Value,mgr:&MessageChannelsManager)->Vec<Value>{
    st.get("channelOrder").and_then(|v|v.as_array()).map(|ids| ids.iter().filter_map(|id|{
        let id=id.as_str()?; let ch=st.pointer(&format!("/channels/{}",id.replace('~',"~0").replace('/',"~1")))?;
        Some(mgr.channel_public(st,ch))
    }).collect()).unwrap_or_default()
}
fn handle_channels_list(mgr:&MessageChannelsManager)->Response {
    let st=mgr.inner.lock();
    ok(json!({"list":channel_public_list(&st,mgr),"ret":0}))
}
fn handle_channel_get(mgr:&MessageChannelsManager,id:&str)->Response {
    let st=mgr.inner.lock();
    let Some(ch)=st.pointer(&format!("/channels/{}",id.replace('~',"~0").replace('/',"~1"))).cloned() else { return mc_invalid(); };
    if !ch.is_object() { return mc_invalid(); }
    ok(json!({"channel":mgr.channel_public(&st,&ch),"ret":0}))
}
fn handle_channel_create(mgr:&MessageChannelsManager, body:&Bytes)->Response {
    let b=match parse_strict(body){Ok(b)=>b,Err(r)=>return r};
    let typ=val_str(b.get("type"));
    let Some(ti)=mgr.type_info(&typ) else { return mc_err_detail("invalid_channel",&format!("unknown channel type {:?}",typ)); };
    let _=ti;
    let mut name=val_str(b.get("name")).trim().to_string();
    if name.is_empty(){return mc_err_detail("invalid_channel","name is required");}
    if name.chars().count()>256{return mc_err_detail("invalid_channel","name is too long");}
    let Some(Value::Object(cfg_obj))=b.get("config") else { return mc_err_detail("invalid_channel","channel config must be valid JSON"); };
    let sec_input = match b.get("secrets") {
        None|Some(Value::Null)=>None,
        Some(Value::Object(o))=>Some(Value::Object(o.clone())),
        _=>return mc_err_detail("invalid_channel","channel secrets must be valid JSON"),
    };
    let (cfg,secs)=match mgr.validate_channel_config(&typ,&Value::Object(cfg_obj.clone()),sec_input.as_ref(),None){Ok(x)=>x,Err(d)=>return mc_err_detail("invalid_channel",&d)};
    let np = match b.get("networkPolicy") {
        None|Some(Value::Null)=>json!({"transportNetwork":"","proxyMode":"inherit"}),
        Some(v @ Value::Object(_))=>match mgr.normalize_network_policy(Some(v),false){Ok(x)=>x,Err(d)=>return mc_err_detail("invalid_channel",&d)},
        _=>return mc_err_detail("invalid_channel","networkPolicy must be valid JSON"),
    };
    let dp = match b.get("deliveryPolicy") {
        None|Some(Value::Null)=>mgr.default_delivery_policy(&typ),
        Some(v @ Value::Object(_))=>match mgr.normalize_delivery_policy(&typ,Some(v)){Ok(x)=>x,Err(d)=>return mc_err_detail("invalid_channel",&d)},
        _=>return mc_err_detail("invalid_channel","deliveryPolicy must be valid JSON"),
    };
    let enabled=match b.get("enabled") { None=>false, Some(v)=>match val_bool(v){Some(x)=>x,None=>return mc_err_detail("invalid_channel","enabled must be a boolean")} };
    let mut locale=val_str(b.get("messageLocale")).trim().to_string(); if locale.is_empty(){locale="zh-CN".into();}
    let plan_id=val_str(b.get("messagePlanId"));
    if !plan_id.is_empty() {
        let st=mgr.inner.lock();
        let valid=st.pointer(&format!("/plans/{}",plan_id)).and_then(|p|p.get("channelType")).and_then(|v|v.as_str())==Some(&typ);
        if !valid { return mc_err_detail("invalid_channel","message plan is unavailable for this channel type"); }
    }
    let now=now_iso();
    let mut st=mgr.inner.lock();
    let unique=MessageChannelsManager::next_channel_name(&st,&name,"");
    let id=format!("channel_{}",messagechannels::random_hex(8));
    let ch=json!({
        "id":id,"name":unique,"type":typ,"enabled":enabled,"config":cfg,"networkPolicy":np,"deliveryPolicy":dp,
        "messageLocale":locale,"messagePlanId":plan_id,"version":1,"recipientRevision":0,"createdAt":now,"updatedAt":now,
        "secrets":secs,"eventTemplates":{"revision":0,"variants":[]},"recipients":[]
    });
    st["channels"][id.as_str()]=ch;
    if let Some(arr)=st.get_mut("channelOrder").and_then(|v|v.as_array_mut()){arr.push(json!(id));}
    let out=mgr.channel_public(&st,&st["channels"][id.as_str()]);
    drop(st); mgr.save();
    let _=name; name=String::new(); let _=name;
    ok(json!({"channel":out,"ret":0}))
}
fn handle_channel_update(mgr:&MessageChannelsManager,id:&str, body:&Bytes)->Response {
    let b=match parse_strict(body){Ok(b)=>b,Err(r)=>return r};
    let mut st=mgr.inner.lock();
    let Some(ch)=st.pointer(&format!("/channels/{}",id.replace('~',"~0").replace('/',"~1"))).cloned() else { return mc_version_conflict(false); };
    let bid=val_str(b.get("id")); if !bid.is_empty() && bid!=id { return mc_version_conflict(false); }
    let ver = val_i64(b.get("version")).or_else(||val_i64(b.get("expectedVersion"))).unwrap_or(-1);
    if ver != ch.get("version").and_then(|v|v.as_i64()).unwrap_or(0) { return mc_version_conflict(false); }
    let typ=val_str(ch.get("type"));
    let tv=val_str(b.get("type")); if !tv.is_empty() && tv!=typ { return mc_err_detail("invalid_channel","channel type cannot be changed"); }
    let cfg_in = match b.get("config") {
        Some(Value::Object(o))=>Value::Object(o.clone()),
        Some(_)=>return mc_err_detail("invalid_channel","channel config must be valid JSON"),
        None=>ch.get("config").cloned().unwrap_or(json!({})),
    };
    let sec_input = match b.get("secrets") {
        None|Some(Value::Null)=>None,
        Some(Value::Object(o))=>Some(Value::Object(o.clone())),
        _=>return mc_err_detail("invalid_channel","channel secrets must be valid JSON"),
    };
    let (cfg,secs)=match mgr.validate_channel_config(&typ,&cfg_in,sec_input.as_ref(),Some(&ch)){Ok(x)=>x,Err(d)=>return mc_err_detail("invalid_channel",&d)};
    let mut new_name=val_str(ch.get("name"));
    if let Some(nv)=b.get("name") {
        let name=val_str(Some(nv)).trim().to_string();
        if name.is_empty(){return mc_err_detail("invalid_channel","name is required");}
        let dup=st.get("channels").and_then(|v|v.as_object()).map(|m|m.iter().any(|(cid,c)|cid!=id && c.get("name").and_then(|v|v.as_str())==Some(&name))).unwrap_or(false);
        if dup{return mc_err_detail("invalid_channel","channel name already exists");}
        new_name=name;
    }
    let mut enabled=ch.get("enabled").and_then(|v|v.as_bool()).unwrap_or(false);
    if let Some(ev)=b.get("enabled") { match val_bool(ev){Some(x)=>enabled=x,None=>return mc_err_detail("invalid_channel","enabled must be a boolean")} }
    let mut locale=val_str(ch.get("messageLocale"));
    if let Some(lv)=b.get("messageLocale") { if !lv.is_null() { locale=val_str(Some(lv)).trim().to_string(); if locale.is_empty(){locale="zh-CN".into();} } }
    let mut plan_id=val_str(ch.get("messagePlanId"));
    if let Some(pv)=b.get("messagePlanId") {
        plan_id=if pv.is_null(){String::new()}else{val_str(Some(pv))};
        if !plan_id.is_empty() {
            let valid=st.pointer(&format!("/plans/{}",plan_id)).and_then(|p|p.get("channelType")).and_then(|v|v.as_str())==Some(typ.as_str());
            if !valid{return mc_err_detail("invalid_channel","message plan is unavailable for this channel type");}
        }
    }
    let mut np=ch.get("networkPolicy").cloned().unwrap_or(json!({}));
    if let Some(nv)=b.get("networkPolicy") { if !nv.is_null() {
        match nv { Value::Object(_)=>{match mgr.normalize_network_policy(Some(nv),false){Ok(x)=>np=x,Err(d)=>return mc_err_detail("invalid_channel",&d)}}, _=>return mc_err_detail("invalid_channel","networkPolicy must be valid JSON") }
    }}
    let mut dp=ch.get("deliveryPolicy").cloned().unwrap_or(json!({}));
    if let Some(dv)=b.get("deliveryPolicy") { if !dv.is_null() {
        match dv { Value::Object(_)=>{match mgr.normalize_delivery_policy(&typ,Some(dv)){Ok(x)=>dp=x,Err(d)=>return mc_err_detail("invalid_channel",&d)}}, _=>return mc_err_detail("invalid_channel","deliveryPolicy must be valid JSON") }
    }}
    let new_ver=ch.get("version").and_then(|v|v.as_i64()).unwrap_or(0)+1;
    let updated=json!({
        "id":id,"name":new_name,"type":typ,"enabled":enabled,"config":cfg,"networkPolicy":np,"deliveryPolicy":dp,
        "messageLocale":locale,"messagePlanId":plan_id,"version":new_ver,
        "recipientRevision":ch.get("recipientRevision").cloned().unwrap_or(json!(0)),
        "createdAt":ch.get("createdAt").cloned().unwrap_or(json!(now_iso())),"updatedAt":now_iso(),
        "secrets":secs,"eventTemplates":ch.get("eventTemplates").cloned().unwrap_or(json!({"revision":0,"variants":[]})),
        "recipients":ch.get("recipients").cloned().unwrap_or(json!([]))
    });
    st["channels"][id]=updated;
    let out=mgr.channel_public(&st,&st["channels"][id]);
    drop(st); mgr.save();
    ok(json!({"channel":out,"ret":0}))
}
fn handle_channel_delete(mgr:&MessageChannelsManager,id:&str, uri:&Uri)->Response {
    let Some(exp)=q_get(uri,"expectedVersion").and_then(|s|s.parse::<i64>().ok()) else { return mc_invalid(); };
    let mut st=mgr.inner.lock();
    let Some(ch)=st.pointer(&format!("/channels/{}",id.replace('~',"~0").replace('/',"~1"))).cloned() else { return mc_version_conflict(true); };
    if ch.get("version").and_then(|v|v.as_i64()).unwrap_or(0)!=exp{return mc_version_conflict(true);}
    if let Some(o)=st.get_mut("channels").and_then(|v|v.as_object_mut()){o.remove(id);}
    if let Some(arr)=st.get_mut("channelOrder").and_then(|v|v.as_array_mut()){arr.retain(|x|x.as_str()!=Some(id));}
    if let Some(o)=st.get_mut("commandReplies").and_then(|v|v.as_object_mut()){o.remove(id);}
    drop(st); mgr.save();
    ok(json!({"ret":0}))
}
fn handle_channels_order(mgr:&MessageChannelsManager, method:&Method, body:&Bytes)->Response {
    if *method!=Method::PUT{return mc_invalid();}
    let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
    let Some(arr)=b.get("ids").and_then(|v|v.as_array()) else { return mc_err("invalid_channel_order"); };
    let mut st=mgr.inner.lock();
    let chan_count=st.get("channels").and_then(|v|v.as_object()).map(|o|o.len()).unwrap_or(0);
    if arr.len()!=chan_count{return mc_err("invalid_channel_order");}
    let mut ids=vec![]; let mut seen=HashSet::new();
    for it in arr {
        let Some(id)=it.as_str() else { return mc_err("invalid_channel_order"); };
        if id.is_empty()||!seen.insert(id.to_string())||st.pointer(&format!("/channels/{}",id.replace('~',"~0").replace('/',"~1"))).map(|v|!v.is_object()).unwrap_or(true){return mc_err("invalid_channel_order");}
        ids.push(json!(id));
    }
    st["channelOrder"]=Value::Array(ids);
    let list=channel_public_list(&st,mgr);
    drop(st); mgr.save();
    ok(json!({"list":list,"ret":0}))
}
fn handle_channels_bulk(mgr:&MessageChannelsManager, method:&Method, body:&Bytes)->Response {
    if *method!=Method::PUT{return mc_invalid();}
    let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
    let Some(arr)=b.get("ids").and_then(|v|v.as_array()) else { return mc_err("invalid_bulk_update"); };
    if arr.is_empty(){return mc_err("invalid_bulk_update");}
    let mut ids=vec![];
    for it in arr { let Some(s)=it.as_str() else { return mc_err("invalid_bulk_update"); }; if s.is_empty(){return mc_err("invalid_bulk_update");} ids.push(s.to_string()); }
    let exp_map=b.get("expectedVersions").and_then(|v|v.as_object()).cloned();
    let np_norm=match b.get("networkPolicy") {
        Some(Value::Object(_))=>match mgr.normalize_network_policy(b.get("networkPolicy"),false){Ok(x)=>Some(x),Err(_)=>return mc_err("invalid_bulk_update")},
        Some(Value::Null)|None=>None,
        _=>return mc_err("invalid_bulk_update"),
    };
    let enabled_set=match b.get("enabled") { Some(v)=>match val_bool(v){Some(x)=>Some(x),None=>return mc_err("invalid_bulk_update")}, None=>None };
    let mut st=mgr.inner.lock();
    let mut updates=vec![];
    for id in &ids {
        let Some(ch)=st.pointer(&format!("/channels/{}",id.replace('~',"~0").replace('/',"~1"))).cloned() else { return mc_err("invalid_bulk_update"); };
        if !ch.is_object(){return mc_err("invalid_bulk_update");}
        let curver=ch.get("version").and_then(|v|v.as_i64()).unwrap_or(0);
        let expected = if let Some(em)=&exp_map {
            match em.get(id) { Some(v)=>{let Some(n)=val_i64(Some(v)) else {return mc_err("invalid_bulk_update");}; n}, None=>return mc_version_conflict(false) }
        } else { curver };
        if expected!=curver{return mc_version_conflict(false);}
        let en=enabled_set.unwrap_or_else(||ch.get("enabled").and_then(|v|v.as_bool()).unwrap_or(false));
        let np=np_norm.clone().unwrap_or_else(||ch.get("networkPolicy").cloned().unwrap_or(json!({})));
        updates.push((id.clone(),ch,en,np));
    }
    let now=now_iso();
    let mut list=vec![];
    for (id,ch,en,np) in updates {
        let mut updated=ch.clone();
        updated["enabled"]=json!(en); updated["networkPolicy"]=np;
        updated["version"]=json!(ch.get("version").and_then(|v|v.as_i64()).unwrap_or(0)+1);
        updated["updatedAt"]=json!(now);
        st["channels"][id.as_str()]=updated;
        list.push(mgr.channel_public(&st,&st["channels"][id.as_str()]));
    }
    drop(st); mgr.save();
    ok(json!({"list":list,"ret":0}))
}
fn handle_channels_export(mgr:&MessageChannelsManager, method:&Method)->Response {
    if *method!=Method::GET{return mc_invalid();}
    let st=mgr.inner.lock();
    let channels:Vec<Value>=st.get("channelOrder").and_then(|v|v.as_array()).map(|ids|ids.iter().filter_map(|id|{
        let id=id.as_str()?; let ch=st.pointer(&format!("/channels/{}",id.replace('~',"~0").replace('/',"~1")))?;
        Some(mgr.channel_export(ch))
    }).collect()).unwrap_or_default();
    ok(json!({"document":{"format":"lucky.messaging.channels","version":1,"exportedAt":now_iso(),"channels":channels},"ret":0}))
}
struct McImportEntry {
    source_id: String,
    target_id: String,
    source_name: String,
    target_name: String,
    action: String,
    eligible: bool,
    reason: String,
    setup: Vec<String>,
    enabled_after: bool,
    raw: Value,
}
struct McImportBuild {
    doc: Value,
    entries: Vec<McImportEntry>,
    preview_hash: String,
    create: i64,
    update: i64,
    skip: i64,
    valid: bool,
}

fn parse_import_document(doc: &Value) -> Result<(Value, Vec<Value>), ()> {
    let obj = doc.as_object().ok_or(())?;
    if val_str(obj.get("format")) != "lucky.messaging.channels" || val_i64(obj.get("version")) != Some(1) {
        return Err(());
    }
    let arr = obj.get("channels").and_then(|v| v.as_array()).ok_or(())?;
    if arr.len() > 256 { return Err(()); }
    let mut out = vec![];
    for it in arr {
        let Some(m) = it.as_object() else { return Err(()); };
        out.push(Value::Object(m.clone()));
    }
    Ok((Value::Object(obj.clone()), out))
}

fn build_import_preview(mgr: &MessageChannelsManager, st: &Value, doc: Value, strategy: &str, mut chans: Vec<Value>) -> Result<McImportBuild, ()> {
    if !matches!(strategy, "skip" | "overwrite" | "rename") { return Err(()); }
    let mut taken_names: HashSet<String> = HashSet::new();
    let mut taken_ids: HashSet<String> = HashSet::new();
    if let Some(chs) = st.get("channels").and_then(|v| v.as_object()) {
        for (id, ch) in chs {
            taken_ids.insert(id.clone());
            if let Some(n) = ch.get("name").and_then(|v| v.as_str()) { taken_names.insert(n.to_string()); }
        }
    }
    let mut entries = vec![];
    let mut create = 0i64;
    let mut update = 0i64;
    let mut skip = 0i64;
    for i in 0..chans.len() {
        let raw = chans[i].clone();
        let typ = val_str(raw.get("type"));
        let source_name = val_str(raw.get("name"));
        let mut source_id = val_str(raw.get("id"));
        if source_id.is_empty() {
            let sum = messagechannels::sha256_hex(&format!("{}\u{0}{}", typ, source_name));
            source_id = format!("channel_{}", &sum[..16]);
            chans[i]["id"] = json!(source_id);
        }
        let mut eligible = true;
        let mut reason = String::new();
        if mgr.type_info(&typ).is_none() { eligible = false; reason = "unknown_channel_type".into(); }
        let mut action = "create".to_string();
        let mut target_id = source_id.clone();
        let mut target_name = source_name.clone();
        let existing = st.get("channels").and_then(|v| v.get(&source_id)).filter(|v| v.is_object()).cloned();
        if let Some(ex) = &existing {
            match strategy {
                "skip" => {
                    action = "skip".into();
                    eligible = false;
                    reason = "channel_id_exists".into();
                    target_id = val_str(ex.get("id"));
                    target_name = val_str(ex.get("name"));
                }
                "overwrite" => {
                    action = "update".into();
                    target_id = val_str(ex.get("id"));
                    target_name = if !source_name.is_empty() { source_name.clone() } else { val_str(ex.get("name")) };
                }
                _ => {
                    action = "create".into();
                    let base_id = source_id.clone();
                    let mut n = 2;
                    loop {
                        let cand = format!("{}-{}", base_id, n);
                        if !taken_ids.contains(&cand) && st.get("channels").and_then(|v| v.get(&cand)).is_none() { target_id = cand; break; }
                        n += 1;
                    }
                    let base_name = source_name.clone();
                    let mut n = 2;
                    loop {
                        let cand = format!("{} ({})", base_name, n);
                        if !taken_names.contains(&cand) { target_name = cand; break; }
                        n += 1;
                    }
                }
            }
        } else {
            if taken_ids.contains(&target_id) || st.get("channels").and_then(|v| v.get(&target_id)).is_some() {
                let base_id = source_id.clone();
                let mut n = 2;
                loop {
                    let cand = format!("{}-{}", base_id, n);
                    if !taken_ids.contains(&cand) && st.get("channels").and_then(|v| v.get(&cand)).is_none() { target_id = cand; break; }
                    n += 1;
                }
            }
            if taken_names.contains(&target_name) {
                let base_name = source_name.clone();
                let mut n = 2;
                loop {
                    let cand = format!("{} ({})", base_name, n);
                    if !taken_names.contains(&cand) { target_name = cand; break; }
                    n += 1;
                }
            }
        }
        let mut setup: Vec<String> = vec![];
        for f in mgr.config_schema(&typ) {
            let ft = f.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if ft == "secret" || f.get("secret").and_then(|v| v.as_bool()).unwrap_or(false) {
                if let Some(n) = f.get("name").and_then(|v| v.as_str()) { setup.push(n.to_string()); }
            }
        }
        let raw_enabled = raw.get("enabled").and_then(val_bool).unwrap_or(false);
        let enabled_after = if action == "skip" {
            false
        } else if !setup.is_empty() {
            if action == "update" {
                existing.as_ref().map(|ex| mgr.channel_required_setup(ex).is_empty() && ex.get("enabled").and_then(val_bool).unwrap_or(false)).unwrap_or(false)
            } else { false }
        } else { raw_enabled };
        match action.as_str() {
            "skip" => skip += 1,
            "update" => update += 1,
            _ => create += 1,
        }
        taken_ids.insert(target_id.clone());
        taken_names.insert(target_name.clone());
        entries.push(McImportEntry { source_id, target_id, source_name, target_name, action, eligible, reason, setup, enabled_after, raw });
    }
    let mut doc_mut = doc;
    doc_mut["channels"] = Value::Array(chans);
    let canon = json!({"document": doc_mut, "conflictStrategy": strategy});
    let preview_hash = messagechannels::sha256_hex(&serde_json::to_string(&canon).unwrap_or_default());
    Ok(McImportBuild { doc: doc_mut, entries, preview_hash, create, update, skip, valid: true })
}

fn import_preview_public(b: &McImportBuild) -> Value {
    let mut items = vec![];
    for it in &b.entries {
        let mut im = json!({
            "sourceId": it.source_id, "targetId": it.target_id, "sourceName": it.source_name,
            "targetName": it.target_name, "action": it.action, "eligible": it.eligible,
            "enabledAfterImport": it.enabled_after
        });
        if !it.reason.is_empty() { im["reason"] = json!(it.reason); }
        if !it.setup.is_empty() { im["setupRequired"] = json!(it.setup); }
        items.push(im);
    }
    json!({
        "createCount": b.create, "items": items, "previewHash": b.preview_hash,
        "ret": 0, "skipCount": b.skip, "updateCount": b.update, "valid": b.valid
    })
}

fn handle_channels_import(mgr: &MessageChannelsManager, method: &Method, body: &Bytes, preview: bool) -> Response {
    if *method != Method::POST { return mc_invalid(); }
    let b = match parse_strict(body) { Ok(b) => b, Err(_) => return mc_err("channel_import_invalid") };
    let confirm = b.get("confirmed").and_then(|v| v.as_bool()).unwrap_or(false);
    if !preview && !confirm { return mc_err("channel_import_confirmation_required"); }
    let strategy = val_str(b.get("conflictStrategy"));
    if !matches!(strategy.as_str(), "skip" | "overwrite" | "rename") { return mc_err("channel_import_invalid"); }
    let Some(doc_raw) = b.get("document") else { return mc_err("channel_import_invalid"); };
    let (doc, chans) = match parse_import_document(doc_raw) { Ok(x) => x, Err(_) => return mc_err("channel_import_invalid") };
    if preview {
        let st = mgr.inner.lock();
        let built = match build_import_preview(mgr, &st, doc, &strategy, chans) { Ok(x) => x, Err(_) => return mc_err("channel_import_invalid") };
        return ok(import_preview_public(&built));
    }
    let preview_hash = val_str(b.get("previewHash"));
    let mut st = mgr.inner.lock();
    let built = match build_import_preview(mgr, &st, doc, &strategy, chans) { Ok(x) => x, Err(_) => return mc_err("channel_import_invalid") };
    if preview_hash != built.preview_hash { return mc_err("channel_import_preview_stale"); }
    let now = now_iso();
    let mut created = 0i64;
    let mut updated = 0i64;
    let mut skipped = 0i64;
    let mut result_items = vec![];
    for it in &built.entries {
        if it.action == "skip" {
            skipped += 1;
            let mut im = json!({
                "sourceId": it.source_id, "targetId": it.target_id, "sourceName": it.source_name,
                "targetName": it.target_name, "action": "skip", "eligible": it.eligible,
                "reason": it.reason, "enabledAfterImport": false
            });
            if !it.setup.is_empty() { im["setupRequired"] = json!(it.setup); }
            result_items.push(im);
            continue;
        }
        let typ = val_str(it.raw.get("type"));
        if mgr.type_info(&typ).is_none() { continue; }
        let raw_cfg = it.raw.get("config").and_then(|v| v.as_object()).map(|o| Value::Object(o.clone())).unwrap_or(json!({}));
        let cfg = mgr.validate_channel_config(&typ, &raw_cfg, None, None).map(|(c, _)| c).unwrap_or(raw_cfg);
        let np = match it.raw.get("networkPolicy").and_then(|v| v.as_object()) {
            Some(nm) => mgr.normalize_network_policy(Some(&Value::Object(nm.clone())), false).unwrap_or(json!({"transportNetwork":"","proxyMode":"inherit"})),
            None => json!({"transportNetwork":"","proxyMode":"inherit"}),
        };
        let dp_input = it.raw.get("deliveryPolicy").and_then(|v| v.as_object()).map(|o| Value::Object(o.clone()));
        let dp = mgr.normalize_delivery_policy(&typ, dp_input.as_ref()).unwrap_or_else(|_| mgr.default_delivery_policy(&typ));
        let mut locale = val_str(it.raw.get("messageLocale"));
        if locale.is_empty() { locale = "zh-CN".into(); }
        let raw_enabled = it.raw.get("enabled").and_then(val_bool).unwrap_or(false);
        if it.action == "update" {
            let key = it.target_id.replace('~', "~0").replace('/', "~1");
            if let Some(mut ch) = st.pointer(&format!("/channels/{}", key)).cloned().filter(|v| v.is_object()) {
                if !it.target_name.is_empty() { ch["name"] = json!(it.target_name); }
                ch["config"] = cfg;
                ch["networkPolicy"] = np;
                ch["deliveryPolicy"] = dp;
                ch["messageLocale"] = json!(locale);
                let required_empty = mgr.channel_required_setup(&ch).is_empty();
                ch["enabled"] = json!(if required_empty { raw_enabled } else { false });
                let ver = ch.get("version").and_then(|v| v.as_i64()).unwrap_or(0) + 1;
                ch["version"] = json!(ver);
                ch["updatedAt"] = json!(now);
                st["channels"][key.as_str()] = ch.clone();
                let public = mgr.channel_public(&st, &ch);
                updated += 1;
                result_items.push(json!({"sourceId": it.source_id, "targetId": it.target_id, "action": "update", "channel": public}));
                continue;
            }
        }
        let key = it.target_id.replace('~', "~0").replace('/', "~1");
        let mut ch = json!({
            "id": it.target_id, "name": it.target_name, "type": typ, "enabled": false,
            "config": cfg, "networkPolicy": np, "deliveryPolicy": dp, "messageLocale": locale,
            "version": 1, "recipientRevision": 0, "createdAt": now, "updatedAt": now,
            "secrets": {}, "eventTemplates": {"revision": 0, "variants": []}, "recipients": []
        });
        if mgr.channel_required_setup(&ch).is_empty() { ch["enabled"] = json!(raw_enabled); }
        st["channels"][key.as_str()] = ch.clone();
        if let Some(arr) = st.get_mut("channelOrder").and_then(|v| v.as_array_mut()) { arr.push(json!(it.target_id)); }
        let public = mgr.channel_public(&st, &ch);
        created += 1;
        result_items.push(json!({"sourceId": it.source_id, "targetId": it.target_id, "action": "create", "channel": public}));
    }
    let list = channel_public_list(&st, mgr);
    let _ = &built.doc;
    drop(st);
    mgr.save();
    ok(json!({"created": created, "items": result_items, "list": list, "ret": 0, "skipped": skipped, "updated": updated}))
}

fn handle_channel_credentials(mgr:&MessageChannelsManager,id:&str, uri:&Uri)->Response {
    let st=mgr.inner.lock();
    let Some(ch)=st.pointer(&format!("/channels/{}",id.replace('~',"~0").replace('/',"~1"))) else { return mc_invalid(); };
    if !ch.is_object(){return mc_invalid();}
    if let Some(v)=q_get(uri,"version") { if let Ok(n)=v.parse::<i64>() { if n!=ch.get("version").and_then(|v|v.as_i64()).unwrap_or(0) {
        return ok(json!({"code":"channel_version_conflict","messageKey":"eventcenter.deliveryChannels.errors.channel_version_conflict","msg":"channel_version_conflict","ret":1,"traceId":messagechannels::random_hex(16)}));
    }}}
    let mut creds=Map::new();
    if let Some(secs)=ch.get("secrets").and_then(|v|v.as_object()){for (k,s) in secs { if let Some(v)=s.get("value").and_then(|v|v.as_str()){ if !v.is_empty(){creds.insert(k.clone(),json!(v));} }}}
    ok(json!({"credentials":Value::Object(creds),"ret":0}))
}
async fn handle_channel_test(mgr:&Arc<MessageChannelsManager>,id:&str)->Response {
    let ch={let st=mgr.inner.lock(); st.pointer(&format!("/channels/{}",id.replace('~',"~0").replace('/',"~1"))).cloned()};
    let Some(ch)=ch else { return mc_err("channel_test_failed"); };
    if !ch.is_object(){return mc_err("channel_test_failed");}
    let title="Lucky 通道测试".to_string(); let body="这是一条来自 Lucky 的测试消息。".to_string();
    let rendered=json!({"title":title,"body":body});
    let res=mgr.dispatch_channel(ch.clone(),&title,&body,&rendered,&json!({}),&json!({}),"","channel_test").await;
    let mapped=dispatch_result_map(&res);
    let _did=mgr.record_delivery(&ch,"channel_test",&title,&body,"","", "",&res);
    ok(json!({"result":mapped,"ret":0}))
}
fn dispatch_result_map(res:&Value)->Value {
    if res.get("success").and_then(|v|v.as_bool()).unwrap_or(false) {
        let mut out=json!({"success":true,"duration":res.get("duration").cloned().unwrap_or(json!(0))});
        if let Some(nd)=res.get("networkDiagnostics").filter(|v|!v.is_null()){out["networkDiagnostics"]=nd.clone();}
        out
    } else {
        let mut out=json!({"success":false,"message":res.get("message").cloned().unwrap_or(json!("")),"errorKind":res.get("errorKind").cloned().unwrap_or(json!(""))});
        if res.get("duration").and_then(|v|v.as_i64()).unwrap_or(0)>0 {out["duration"]=res["duration"].clone();}
        if let Some(nd)=res.get("networkDiagnostics").filter(|v|!v.is_null()){out["networkDiagnostics"]=nd.clone();}
        out
    }
}
async fn handle_type_test(mgr:&Arc<MessageChannelsManager>, typ:&str, body:&Bytes)->Response {
    let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
    let Some(_ti)=mgr.type_info(typ) else { return mc_err_detail("invalid_channel",&format!("unknown channel type {:?}",typ)); };
    let bt=val_str(b.get("type")); if !bt.is_empty()&&bt!=typ{return mc_err_detail("invalid_channel","channel type mismatch");}
    let cfg=b.get("config").filter(|v|v.is_object()).cloned().unwrap_or(json!({}));
    let sec_input=b.get("secrets").filter(|v|v.is_object()).cloned();
    let (cfg,secs)=match mgr.validate_channel_config(typ,&cfg,sec_input.as_ref(),None){Ok(x)=>x,Err(d)=>return mc_err_detail("invalid_channel",&d)};
    let np=match b.get("networkPolicy").filter(|v|v.is_object()){Some(nm)=>mgr.normalize_network_policy(Some(nm),false).unwrap_or(json!({"transportNetwork":"","proxyMode":"inherit"})),None=>json!({"transportNetwork":"","proxyMode":"inherit"})};
    let dp=mgr.normalize_delivery_policy(typ,b.get("deliveryPolicy").filter(|v|v.is_object())).unwrap_or_else(|_|mgr.default_delivery_policy(typ));
    let tmp=json!({"id":"channel_type_test","name":"type-test","type":typ,"enabled":true,"config":cfg,"secrets":secs,"networkPolicy":np,"deliveryPolicy":dp,"messageLocale":"zh-CN","recipientRevision":0,"version":1,"createdAt":now_iso(),"updatedAt":now_iso()});
    let title="Lucky 通道测试".to_string(); let body_s="这是一条来自 Lucky 的测试消息。".to_string();
    let res=mgr.dispatch_channel(tmp.clone(),&title,&body_s,&json!({"title":title,"body":body_s}),&json!({}),&json!({}),"","type_test").await;
    let mapped=dispatch_result_map(&res);
    let _=mgr.record_delivery(&tmp,"type_test",&title,&body_s,"","", "",&res);
    ok(json!({"result":mapped,"ret":0}))
}
fn handle_network_settings_public(st:&Value)->Value {
    let mut ps=json!({"secretConfigured":false,"rotatedAt":"0001-01-01T00:00:00Z"});
    let secret_val=st.pointer("/network/proxySecret/value").and_then(|v|v.as_str()).unwrap_or("");
    if !secret_val.is_empty() {
        ps=json!({"secretConfigured":true,"rotatedAt":st.pointer("/network/proxySecret/rotatedAt").cloned().unwrap_or(json!("0001-01-01T00:00:00Z"))});
    }
    let mut inherited=0;
    if let Some(chs)=st.get("channels").and_then(|v|v.as_object()) {
        for c in chs.values() { let pm=c.pointer("/networkPolicy/proxyMode").and_then(|v|v.as_str()).unwrap_or(""); if pm.is_empty()||pm=="inherit"{inherited+=1;} }
    }
    let mut policy=Map::new();
    if let Some(p)=st.pointer("/network/policy").and_then(|v|v.as_object()) { for (k,v) in p { if k!="context" { policy.insert(k.clone(),v.clone()); } } }
    json!({"revision":st.pointer("/network/revision").cloned().unwrap_or(json!("")),"networkPolicy":Value::Object(policy),"proxySecret":ps,"inheritedChannelCount":inherited})
}
fn handle_network_defaults(mgr:&MessageChannelsManager, method:&Method, body:&Bytes)->Response {
    match *method {
        Method::GET => { let st=mgr.inner.lock(); ok(json!({"ret":0,"settings":handle_network_settings_public(&st)})) }
        Method::PUT => {
            let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
            let mut st=mgr.inner.lock();
            let expected=val_str(b.get("expectedRevision"));
            let cur=st.pointer("/network/revision").and_then(|v|v.as_str()).unwrap_or("").to_string();
            if expected!=cur { return mc_err("network_defaults_revision_conflict"); }
            let Some(np_raw)=b.get("networkPolicy").filter(|v|v.is_object()) else { return mc_err("network_defaults_invalid"); };
            let mut np=match mgr.normalize_network_policy(Some(np_raw),true){Ok(x)=>x,Err(_)=>return mc_err("network_defaults_invalid")};
            if let Some(o)=np.as_object_mut(){o.remove("context");}
            let mut next_policy=np;
            let mut next_secret=st.pointer("/network/proxySecret").cloned();
            if let Some(psv)=b.get("proxySecret") {
                if !psv.is_null() {
                    let Some(sm)=psv.as_object() else { return mc_err("network_defaults_invalid"); };
                    let mut act=val_str(sm.get("action")); if act.is_empty(){act="replace".into();}
                    match act.as_str() {
                        "keep" => {}
                        "clear" => next_secret=None,
                        "replace" => {
                            let val=val_str(sm.get("value"));
                            let ver=next_secret.as_ref().and_then(|s|s.get("version")).and_then(|v|v.as_i64()).unwrap_or(0)+1;
                            next_secret=Some(json!({"value":val,"version":ver,"rotatedAt":now_iso()}));
                        }
                        _=>return mc_err("network_defaults_invalid"),
                    }
                }
            }
            let mut net=json!({"policy":next_policy,"revision":""});
            if let Some(s)=next_secret { net["proxySecret"]=s; }
            let rev=mgr.compute_network_revision(&net);
            net["revision"]=json!(rev);
            st["network"]=net;
            // simplify output policy: remove defaults? keep stored
            let settings=handle_network_settings_public(&st);
            drop(st); mgr.save();
            ok(json!({"ret":0,"settings":settings}))
        }
        _=>mc_invalid(),
    }
}
fn handle_queue_settings(mgr:&MessageChannelsManager, method:&Method, body:&Bytes)->Response {
    if *method!=Method::PUT{return mc_invalid();}
    let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
    let keys=["maxStorageBytes","maxMemoryBytes","defaultExpirySeconds","maxPending","maxPendingBytes","protectedPending","protectedPendingBytes","protectedWindowSlots","maxReceipts","maxPrincipalPending","maxPrincipalReceipts","completedSeconds","failureSeconds","attemptSeconds"];
    let mut vals=Map::new();
    for k in keys {
        let Some(v)=b.get(k) else { return mc_err("invalid_request"); };
        let Some(n)=val_i64(Some(v)) else { return mc_err("invalid_request"); };
        vals.insert(k.to_string(),json!(n));
    }
    let g=|k:&str|->i64{ vals.get(k).and_then(|v|v.as_i64()).unwrap_or(0) };
    let min_byte=1048576i64; let max_byte=1099511627776i64; let max_sec=31536000i64;
    let in_range=|k:&str,lo:i64,hi:i64|->bool{let v=g(k);v>=lo&&v<=hi};
    if !in_range("maxStorageBytes",min_byte,max_byte)||!in_range("maxMemoryBytes",min_byte,max_byte)||!in_range("defaultExpirySeconds",1,86400)||!in_range("maxPending",1,10000)||!in_range("maxPendingBytes",65536,134217728)||g("protectedPending")<0||g("protectedPending")>g("maxPending")-1||g("protectedPendingBytes")<0||g("protectedPendingBytes")>g("maxPendingBytes")-1||!in_range("protectedWindowSlots",0,32)||!in_range("maxReceipts",1,32768)||!in_range("maxPrincipalPending",1,g("maxPending"))||!in_range("maxPrincipalReceipts",1,g("maxReceipts"))||!in_range("completedSeconds",60,max_sec)||!in_range("failureSeconds",60,max_sec)||!in_range("attemptSeconds",60,max_sec){return mc_err("invalid_request");}
    let mut st=mgr.inner.lock();
    st["queueSettings"]=Value::Object(vals.clone());
    drop(st); mgr.save();
    ok(json!({"ret":0,"settings":Value::Object(vals)}))
}
fn mc_queue_counts(st:&Value)->(i64,i64,i64,i64,i64){
    let mut pending=0i64; let mut pending_bytes=0i64; let mut logical=0i64; let mut terminal=0i64; let mut failed=0i64;
    if let Some(ds)=st.get("deliveries").and_then(|v|v.as_object()) {
        for d in ds.values() {
            let lb=d.get("logicalBytes").and_then(|v|v.as_i64()).unwrap_or(0);
            let lb=if lb>0{lb}else{serde_json::to_vec(d).map(|b|b.len() as i64).unwrap_or(0)};
            logical+=lb;
            match d.get("state").and_then(|v|v.as_str()).unwrap_or("") {
                "queued"|"retry_wait"|"paused"|"waiting_config" => { pending+=1; pending_bytes+=lb; }
                "failed" => { failed+=1; terminal+=1; }
                "succeeded"|"dead"|"cancelled"|"canceled"|"expired"|"evicted" => { terminal+=1; }
                _ => { terminal+=1; }
            }
        }
    }
    (pending,pending_bytes,logical,terminal,failed)
}
fn mc_queue_status(st:&Value, qs:&Value, mode:&str, limit:i64, queue_dir:&str)->Value {
    let (pending,pending_bytes,logical,terminal,failed)=mc_queue_counts(st);
    let mut queued=0i64; let mut retry_wait=0i64; let mut paused=0i64; let mut waiting_config=0i64;
    let mut dead=0i64; let mut expired=0i64; let mut evicted=0i64; let mut unknown=0i64; let mut attempts=0i64;
    if let Some(ds)=st.get("deliveries").and_then(|v|v.as_object()) {
        for d in ds.values() {
            attempts+=d.get("attemptCount").and_then(|v|v.as_i64()).unwrap_or(0);
            match d.get("state").and_then(|v|v.as_str()).unwrap_or("") {
                "queued"=>queued+=1,"retry_wait"=>retry_wait+=1,"paused"=>paused+=1,"waiting_config"=>waiting_config+=1,
                "dead"=>dead+=1,"expired"=>expired+=1,"evicted"=>evicted+=1,
                "succeeded"|"failed"|"cancelled"|"canceled"=>{},
                _=>unknown+=1,
            }
        }
    }
    let delivery_count=st.get("deliveries").and_then(|v|v.as_object()).map(|o|o.len()).unwrap_or(0) as i64;
    let mut status=json!({
        "capacity":{"usedBytes":logical,"limitBytes":limit,"state":if logical>=limit{"full"}else{"ready"}},
        "mode":mode,"eventCount":0,"pendingEventCount":0,
        "deliveryCount":delivery_count,"pendingDeliveryCount":pending,
        "queuedDeliveryCount":queued,"retryingDeliveryCount":retry_wait,
        "expiredDeliveryCount":expired,"evictedDeliveryCount":evicted,
        "unknownDeliveryCount":unknown,"failedDeliveryCount":failed,
        "terminalDeliveryCount":terminal,"deadLetterCount":dead,
        "attemptCount":attempts,"circuitCount":0,"incidentCount":0,
        "incidentLogicalBytes":0,"healthCount":0,
        "logicalBytes":logical,"pendingLogicalBytes":pending_bytes,
        "eventLogicalBytes":0,"physicalBytes":logical
    });
    if mode=="persistent" { status["path"]=json!(queue_dir); }
    let _=qs;
    status
}
fn handle_queue_storage(mgr:&MessageChannelsManager, method:&Method, body:&Bytes)->Response {
    match *method {
        Method::GET => {
            let st=mgr.inner.lock();
            let qs=st.get("queueSettings").cloned().unwrap_or(json!({}));
            let mode=st.get("mode").and_then(|v|v.as_str()).unwrap_or("memory").to_string();
            let limit=if mode=="persistent"{qs.get("maxStorageBytes").and_then(|v|v.as_i64()).unwrap_or(4194304)}else{qs.get("maxMemoryBytes").and_then(|v|v.as_i64()).unwrap_or(4194304)};
            let (pending,pending_bytes,logical,_,_)=mc_queue_counts(&st);
            let pending_max=qs.get("maxPending").and_then(|v|v.as_i64()).unwrap_or(1000);
            let mut prot=qs.get("protectedPending").and_then(|v|v.as_i64()).unwrap_or(0);
            if prot<=0 { prot=(pending_max/125).max(1); }
            let mut prot_bytes=qs.get("protectedPendingBytes").and_then(|v|v.as_i64()).unwrap_or(0);
            if prot_bytes<=0 { prot_bytes=qs.get("maxPendingBytes").and_then(|v|v.as_i64()).unwrap_or(33554432)/10; }
            let qd=mgr.queue_dir_path();
            let status=mc_queue_status(&st,&qs,&mode,limit,&qd.to_string_lossy());
            let retained=st.get("receipts").and_then(|v|v.as_object()).map(|o|o.len()).unwrap_or(0);
            let mut out=json!({
                "capacity":{"usedBytes":logical,"limitBytes":limit,"state":if logical>=limit{"full"}else{"ready"}},
                "includeQueueInBackup":st.get("includeQueueInBackup").and_then(|v|v.as_bool()).unwrap_or(false),
                "mode":mode,
                "protectedCapacity":{"Bytes":prot_bytes,"Count":prot},
                "ret":0,"settings":qs,"writable":true
            });
            if mode=="persistent" {
                out["inflight"]=json!(0);
                out["pendingUsage"]=json!({"Count":pending,"Bytes":pending_bytes});
                out["retainedReceipts"]=json!(retained);
                out["status"]=status;
            }
            return ok(out);
        }
        Method::PUT => {
            let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_err_nomsg("invalid_request")};
            if b.is_empty(){return mc_err_nomsg("invalid_request");}
            for k in b.keys(){if k!="mode"&&k!="includeQueueInBackup"{return mc_err_nomsg("invalid_request");}}
            let mut st=mgr.inner.lock();
            if let Some(mv)=b.get("mode") {
                let Some(ms)=mv.as_str() else { return mc_err_nomsg("invalid_request"); };
                if ms!="memory"&&ms!="persistent"{return mc_err_nomsg("invalid_request");}
                st["mode"]=json!(ms);
                if ms=="persistent" { if std::fs::create_dir_all(mgr.queue_dir_path()).is_err() { return mc_err_nomsg("queue_storage_unavailable"); } }
            }
            if let Some(bv)=b.get("includeQueueInBackup") {
                let Some(bb)=bv.as_bool() else { return mc_err_nomsg("invalid_request"); };
                st["includeQueueInBackup"]=json!(bb);
            }
            let resp=json!({"includeQueueInBackup":st.get("includeQueueInBackup").cloned().unwrap_or(json!(false)),"mode":st.get("mode").cloned().unwrap_or(json!("memory")),"ret":0,"writable":true});
            drop(st); mgr.save();
            ok(resp)
        }
        _=>mc_invalid(),
    }
}
fn handle_queue_cleanup(mgr:&MessageChannelsManager, method:&Method, body:&Bytes)->Response {
    if *method!=Method::POST{return mc_invalid();}
    let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_err_nomsg("invalid_request")};
    if b.get("confirmed").and_then(|v|v.as_bool())!=Some(true){return mc_err_nomsg("queue_cleanup_confirmation_required");}
    let mut st=mgr.inner.lock();
    let scanned=st.get("deliveries").and_then(|v|v.as_object()).map(|o|o.len()).unwrap_or(0) as i64;
    let mut kept=Map::new();
    let mut deleted=0i64; let mut freed=0i64; let mut attempts_deleted=0i64;
    if let Some(ds)=st.get("deliveries").and_then(|v|v.as_object()) {
        for (id,d) in ds {
            let state=d.get("state").and_then(|v|v.as_str()).unwrap_or("");
            if matches!(state,"queued"|"retry_wait"|"paused"|"waiting_config") { kept.insert(id.clone(),d.clone()); }
            else {
                deleted+=1;
                let mut lb=d.get("logicalBytes").and_then(|v|v.as_i64()).unwrap_or(0);
                if lb<=0 { lb=serde_json::to_vec(d).map(|b|b.len() as i64).unwrap_or(0); }
                freed+=lb;
                attempts_deleted+=d.get("attemptCount").and_then(|v|v.as_i64()).unwrap_or(0);
            }
        }
    }
    st["deliveries"]=Value::Object(kept);
    let mut kept_receipts=Map::new();
    if let Some(rs)=st.get("receipts").and_then(|v|v.as_object()) {
        let deliveries=st.get("deliveries").and_then(|v|v.as_object()).cloned().unwrap_or_default();
        for (k,did) in rs {
            let exists=did.as_str().map(|id| deliveries.contains_key(id)).unwrap_or(false);
            if exists { kept_receipts.insert(k.clone(),did.clone()); }
        }
    }
    st["receipts"]=Value::Object(kept_receipts);
    if st.get("mode").and_then(|v|v.as_str())==Some("persistent") {
        if let Ok(rd)=std::fs::read_dir(mgr.queue_dir_path()) {
            for ent in rd.flatten() { if ent.path().is_file() { let _=std::fs::remove_file(ent.path()); } }
        }
    }
    drop(st); mgr.save();
    ok(json!({
        "cleanup":{"scanned":scanned,"eventsDeleted":0,"deliveriesDeleted":deleted,"attemptsDeleted":attempts_deleted,"incidentsDeleted":0,"deadLettersDeleted":0,"healthDeleted":0,"circuitsDeleted":0,"done":true},
        "compactionPending":false,"deleted":deleted,"freedBytes":freed,"ret":0
    }))
}
fn handle_queue_waiting(mgr:&MessageChannelsManager, method:&Method, uri:&Uri)->Response {
    if *method!=Method::GET{return mc_invalid();}
    let state_filter=q_get(uri,"state").unwrap_or_default();
    if !state_filter.is_empty() && !matches!(state_filter.as_str(),"queued"|"retry_wait"|"paused"|"waiting_config") {
        return mc_err_nomsg("invalid_request");
    }
    let before=q_get(uri,"before").unwrap_or_default();
    if !before.is_empty() && before.parse::<i64>().is_err() { return mc_err_nomsg("invalid_request"); }
    let ch_filter=q_get(uri,"channel").unwrap_or_default();
    let src_filter=q_get(uri,"source").unwrap_or_default();
    let st=mgr.inner.lock();
    let mut rows:Vec<Value>=Vec::new();
    if let Some(ds)=st.get("deliveries").and_then(|v|v.as_object()) {
        for d in ds.values() {
            let ds_state=d.get("state").and_then(|v|v.as_str()).unwrap_or("");
            if !matches!(ds_state,"queued"|"retry_wait"|"paused"|"waiting_config") { continue; }
            if !ch_filter.is_empty() {
                let cid=d.get("channelId").and_then(|v|v.as_str()).unwrap_or("");
                let cn=d.get("channelName").and_then(|v|v.as_str()).unwrap_or("");
                if cid!=ch_filter && cn!=ch_filter { continue; }
            }
            if !src_filter.is_empty() && d.get("source").and_then(|v|v.as_str()).unwrap_or("")!=src_filter { continue; }
            if !state_filter.is_empty() && ds_state!=state_filter { continue; }
            let mut row=Map::new();
            row.insert("id".into(),d.get("id").cloned().unwrap_or(Value::Null));
            row.insert("deliveryId".into(),d.get("id").cloned().unwrap_or(Value::Null));
            row.insert("channelId".into(),d.get("channelId").cloned().unwrap_or(Value::Null));
            row.insert("channelName".into(),d.get("channelName").cloned().unwrap_or(Value::Null));
            row.insert("channelType".into(),d.get("channelType").cloned().unwrap_or(Value::Null));
            row.insert("source".into(),d.get("source").cloned().unwrap_or(Value::Null));
            row.insert("state".into(),d.get("state").cloned().unwrap_or(Value::Null));
            row.insert("attemptCount".into(),d.get("attemptCount").cloned().unwrap_or(json!(0)));
            row.insert("createdAt".into(),d.get("createdAt").cloned().unwrap_or(Value::Null));
            row.insert("updatedAt".into(),d.get("updatedAt").cloned().unwrap_or(Value::Null));
            if let Some(t)=d.get("title").and_then(|v|v.as_str()) { if !t.is_empty(){row.insert("title".into(),json!(t));} }
            if let Some(t)=d.get("body").and_then(|v|v.as_str()) { if !t.is_empty(){row.insert("body".into(),json!(t));} }
            rows.push(Value::Object(row));
        }
    }
    rows.sort_by(|a,b| a.get("createdAt").and_then(|v|v.as_str()).unwrap_or("").cmp(b.get("createdAt").and_then(|v|v.as_str()).unwrap_or("")));
    let mut channels:Vec<Value>=Vec::new(); let mut seen_ch=HashSet::new(); let mut sources_set=HashSet::new();
    for row in &rows {
        if let Some(s)=row.get("source").and_then(|v|v.as_str()) { if !s.is_empty(){sources_set.insert(s.to_string());} }
        if let Some(cid)=row.get("channelId").and_then(|v|v.as_str()) { if !cid.is_empty() && seen_ch.insert(cid.to_string()) {
            channels.push(json!({"id":cid,"name":row.get("channelName").cloned().unwrap_or(json!("")),"type":row.get("channelType").cloned().unwrap_or(json!(""))}));
        }}
    }
    if rows.len()>200 { rows.truncate(200); }
    let mut sources:Vec<String>=sources_set.into_iter().collect(); sources.sort();
    ok(json!({"page":{"rows":rows,"sources":sources,"channels":channels},"ret":0}))
}
fn mc_cancel_op_public(op:&Value)->Value {
    let mut out=json!({
        "scope":op.get("scope").cloned().unwrap_or(json!("all")),
        "planned":op.get("planned").cloned().unwrap_or(json!(0)),
        "finished":op.get("finished").cloned().unwrap_or(json!(0)),
        "sending":op.get("sending").cloned().unwrap_or(json!(0)),
        "expired":op.get("expired").cloned().unwrap_or(json!(0)),
        "cancelled":op.get("cancelled").cloned().unwrap_or(json!(0)),
        "remaining":op.get("remaining").cloned().unwrap_or(json!(0)),
        "phase":op.get("phase").cloned().unwrap_or(json!("preview")),
        "validUntil":op.get("validUntil").cloned().unwrap_or(json!("0001-01-01T00:00:00Z"))
    });
    if let Some(id)=op.get("id").and_then(|v|v.as_str()) { if !id.is_empty() { out["id"]=json!(id); } }
    out
}
fn handle_queue_cancel_preview(mgr:&MessageChannelsManager, method:&Method, body:&Bytes)->Response {
    if *method!=Method::POST { return mc_invalid(); }
    let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_err_nomsg("invalid_request")};
    let mut scope=val_str(b.get("scope")); if scope.is_empty(){scope="all".into();}
    if !matches!(scope.as_str(),"all"|"selected"|"filtered") { return mc_err_nomsg("invalid_request"); }
    let mut ids:Vec<String>=Vec::new();
    if scope=="selected" {
        let Some(arr)=b.get("ids").and_then(|v|v.as_array()) else { return mc_err_nomsg("invalid_request"); };
        for it in arr {
            let Some(s)=it.as_str() else { return mc_err_nomsg("invalid_request"); };
            if s.is_empty(){return mc_err_nomsg("invalid_request");}
            ids.push(s.to_string());
        }
        if ids.is_empty(){return mc_err_nomsg("invalid_request");}
    }
    let mut filters=Map::new();
    if scope=="filtered" {
        if let Some(fm)=b.get("filters").and_then(|v|v.as_object()) {
            for k in ["channel","source","state"] { if let Some(v)=fm.get(k) { filters.insert(k.to_string(),json!(val_str(Some(v)))); } }
        }
    }
    let mut st=mgr.inner.lock();
    // compute planned from waiting deliveries
    let rows={
        let tmp_uri = Uri::from_static("/");
        let _=tmp_uri;
        let mut count=0i64;
        if let Some(ds)=st.get("deliveries").and_then(|v|v.as_object()) {
            for d in ds.values() {
                let ds_state=d.get("state").and_then(|v|v.as_str()).unwrap_or("");
                if !matches!(ds_state,"queued"|"retry_wait"|"paused"|"waiting_config") { continue; }
                if let Some(ch)=filters.get("channel").and_then(|v|v.as_str()) { if !ch.is_empty() {
                    let cid=d.get("channelId").and_then(|v|v.as_str()).unwrap_or("");
                    let cn=d.get("channelName").and_then(|v|v.as_str()).unwrap_or("");
                    if cid!=ch && cn!=ch { continue; }
                }}
                if let Some(src)=filters.get("source").and_then(|v|v.as_str()) { if !src.is_empty() && d.get("source").and_then(|v|v.as_str()).unwrap_or("")!=src { continue; } }
                if let Some(stf)=filters.get("state").and_then(|v|v.as_str()) { if !stf.is_empty() && ds_state!=stf { continue; } }
                if scope=="selected" {
                    let id=d.get("id").and_then(|v|v.as_str()).unwrap_or("");
                    if !ids.iter().any(|x|x==id) { continue; }
                }
                count+=1;
            }
        }
        count
    };
    let planned=rows;
    let mut op=json!({
        "scope":scope,"planned":planned,"finished":0,"sending":0,"expired":0,"cancelled":0,
        "remaining":planned,"phase":"preview","validUntil":"0001-01-01T00:00:00Z"
    });
    if planned>0 {
        let id=format!("cancel_{}",messagechannels::random_hex(8));
        op["id"]=json!(id);
        op["validUntil"]=json!(messagechannels::now_iso());
        if scope=="selected" { op["ids"]=json!(ids); }
        if !filters.is_empty(){ op["filters"]=Value::Object(filters); }
        let mut ops=st.get("cancelOps").and_then(|v|v.as_object()).cloned().unwrap_or_default();
        ops.insert(id,op.clone());
        st["cancelOps"]=Value::Object(ops);
    }
    drop(st); mgr.save();
    ok(json!({"operation":mc_cancel_op_public(&op),"ret":0}))
}
fn handle_queue_cancel_op(mgr:&MessageChannelsManager, method:&Method, op_id:&str, _body:&Bytes)->Response {
    let mut st=mgr.inner.lock();
    let Some(mut op)=st.get("cancelOps").and_then(|v|v.get(op_id)).cloned() else { return mc_err_nomsg("queue_preview_expired"); };
    if *method==Method::POST && op.get("phase").and_then(|v|v.as_str())==Some("preview") {
        let scope=op.get("scope").and_then(|v|v.as_str()).unwrap_or("all").to_string();
        let ids:Vec<String>=op.get("ids").and_then(|v|v.as_array()).map(|a|a.iter().filter_map(|x|x.as_str().map(|s|s.to_string())).collect()).unwrap_or_default();
        let filters=op.get("filters").and_then(|v|v.as_object()).cloned().unwrap_or_default();
        let mut cancelled=0i64;
        let now=messagechannels::now_iso();
        if let Some(ds)=st.get_mut("deliveries").and_then(|v|v.as_object_mut()) {
            for d in ds.values_mut() {
                let ds_state=d.get("state").and_then(|v|v.as_str()).unwrap_or("");
                if !matches!(ds_state,"queued"|"retry_wait"|"paused"|"waiting_config") { continue; }
                if scope=="selected" { let id=d.get("id").and_then(|v|v.as_str()).unwrap_or(""); if !ids.iter().any(|x|x==id) { continue; } }
                if scope=="filtered" {
                    if let Some(ch)=filters.get("channel").and_then(|v|v.as_str()) { if !ch.is_empty(){ let cid=d.get("channelId").and_then(|v|v.as_str()).unwrap_or(""); let cn=d.get("channelName").and_then(|v|v.as_str()).unwrap_or(""); if cid!=ch&&cn!=ch{continue;} } }
                    if let Some(src)=filters.get("source").and_then(|v|v.as_str()) { if !src.is_empty() && d.get("source").and_then(|v|v.as_str()).unwrap_or("")!=src { continue; } }
                    if let Some(stf)=filters.get("state").and_then(|v|v.as_str()) { if !stf.is_empty() && ds_state!=stf { continue; } }
                }
                d["state"]=json!("cancelled");
                d["updatedAt"]=json!(now);
                d["completedAt"]=json!(now);
                cancelled+=1;
            }
        }
        op["finished"]=op.get("planned").cloned().unwrap_or(json!(0));
        op["remaining"]=json!(0);
        op["cancelled"]=json!(cancelled);
        op["phase"]=json!("completed");
        if let Some(ops)=st.get_mut("cancelOps").and_then(|v|v.as_object_mut()) { ops.insert(op_id.to_string(),op.clone()); }
        drop(st); mgr.save();
        return ok(json!({"operation":mc_cancel_op_public(&op),"ret":0}));
    }
    ok(json!({"operation":mc_cancel_op_public(&op),"ret":0}))
}
fn handle_native_effective(mgr:&MessageChannelsManager, method:&Method, uri:&Uri)->Response {
    if *method!=Method::GET{return mc_invalid();}
    let ct=q_get(uri,"channelType").unwrap_or_default(); let et=q_get(uri,"eventType").unwrap_or_default();
    let pid=q_get(uri,"profileId").unwrap_or_default(); let loc=q_get(uri,"locale").unwrap_or_default();
    if ct.is_empty()||et.is_empty()||pid.is_empty()||loc.is_empty(){return mc_err("native_template_invalid");}
    if mgr.type_info(&ct).is_none(){return mc_err_detail("native_template_invalid","channelType is invalid");}
    if !mgr.events_by_type.contains_key(&et){return mc_err_detail("native_template_invalid","eventType is invalid");}
    let mut fields=mgr.default_fields(&ct,&pid); let mut custom=false;
    if let Some(chid)=q_get(uri,"channelId") { if !chid.is_empty() {
        let st=mgr.inner.lock();
        if let Some(ch)=st.pointer(&format!("/channels/{}",chid.replace('~',"~0").replace('/',"~1"))) {
            if ch.get("type").and_then(|v|v.as_str())==Some(ct.as_str()) {
                let (f,c)=mgr.resolve_template_for_channel(ch,&et,&pid,&loc); fields=f; custom=c;
            }
        }
    }}
    let fm:Map<String,Value>=fields.into_iter().map(|(k,v)|(k,json!(v))).collect();
    let tpl=json!({"engine":"go-template-v1","version":11,"channelType":ct,"eventType":et,"profileId":pid,"locale":loc,"fields":fm});
    ok(json!({"custom":custom,"ret":0,"template":tpl}))
}
fn handle_native_diagnostics(mgr:&MessageChannelsManager, method:&Method, body:&Bytes)->Response {
    if *method!=Method::POST{return mc_invalid();}
    let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
    let allowed=["channelType","eventType","profileId","locale","fields"];
    for k in b.keys(){if !allowed.contains(&k.as_str()){return mc_invalid();}}
    let ct=val_str(b.get("channelType")); let et=val_str(b.get("eventType")); let pid=val_str(b.get("profileId")); let loc=val_str(b.get("locale"));
    let Some(fields)=b.get("fields").and_then(|v|v.as_object()) else { return mc_invalid(); };
    if ct.is_empty()||et.is_empty()||pid.is_empty()||loc.is_empty(){return mc_invalid();}
    let (ctx,_,_)=mgr.build_context(&et,"standard","", &loc,"",&Value::Null,&json!({}));
    let mut issues=vec![];
    let mut names:Vec<&String>=fields.keys().collect(); names.sort();
    for name in names {
        let fv=&fields[name];
        let Some(s)=fv.as_str() else {
            issues.push(json!({"code":"type","path":"","from":0,"to":0,"field":name,"line":1})); continue;
        };
        if !messagechannels::validate_template_syntax(s) {
            let line = if s.contains("{{if}}"){1}else{1};
            issues.push(json!({"code":"syntax","path":"","from":0,"to":0,"field":name,"line":line}));
        } else if mgr.render_fields(&[(name.clone(), s.to_string())].into_iter().collect(), &ctx).is_err() {
            issues.push(json!({"code":"execution","path":"","from":0,"to":0,"field":name,"line":1}));
        }
    }
    ok(json!({"issues":issues,"ret":0,"truncated":false}))
}
fn handle_native_preview(mgr:&MessageChannelsManager, method:&Method, body:&Bytes, allow_test_target: bool)->Response {
    if *method!=Method::POST{return mc_invalid();}
    let v:Value=match serde_json::from_slice(body){Ok(v)=>v,Err(_)=>return mc_invalid()};
    let in_=match parse_native_input(&v,allow_test_target){Ok(x)=>x,Err((code,detail))=>return if code=="invalid_request"{mc_invalid()}else{mc_err_detail(code,&detail)}};
    if let Err((code,detail))=validate_native_input(mgr,&in_) { return mc_err_detail(code,&detail); }
    match render_native_preview(mgr,&in_,allow_test_target) {
        Ok(resp)=>ok(resp),
        Err((code,detail))=>mc_err_detail(code,&detail),
    }
}
fn handle_native_command_reply_get(mgr:&MessageChannelsManager, method:&Method, uri:&Uri)->Response {
    if *method!=Method::GET{return mc_invalid();}
    let ct=q_get(uri,"channelType").unwrap_or_default(); let action=q_get(uri,"action").unwrap_or_default();
    if !mgr.reply_channels.contains_key(&ct) || !mgr.commands_by_id.contains_key(&action) { return mc_err("command_reply_unavailable"); }
    let (sample,source,vars)=command_reply_sample(mgr,&action);
    ok(json!({"ret":0,"sample":sample,"source":source,"variables":vars}))
}
fn command_reply_sample(mgr:&MessageChannelsManager, action:&str)->(Value,String,Value) {
    let vars=mgr.commands_by_id.get(action).and_then(|c|c.get("variables")).cloned().unwrap_or(json!([]));
    let sample=json!({"message":{"source":{"instanceName":"lucky","isLocal":true}},"result":{"items":[],"total":0},"action":action});
    (sample, "{{ .message.source.instanceName }}".to_string(), vars)
}
fn handle_native_command_reply_preview(mgr:&MessageChannelsManager, method:&Method, body:&Bytes)->Response {
    if *method!=Method::POST{return mc_invalid();}
    let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
    let ct=val_str(b.get("channelType")); let action=val_str(b.get("action"));
    if !mgr.reply_channels.contains_key(&ct)||!mgr.commands_by_id.contains_key(&action){return mc_err("command_reply_unavailable");}
    let source=val_str(b.get("source")); if source.is_empty(){return mc_invalid();}
    let (sample,_,_)=command_reply_sample(mgr,&action);
    let mut ctx=json!({"message":{"source":{"instanceName":""}},"result":{},"action":action});
    if let Some(Value::Object(o))=b.get("sample") { for (k,v) in o { ctx[k]=v.clone(); } }
    let _=sample;
    match messagechannels::render_go_template(&source,&ctx,&mgr.labels) {
        Ok(text)=>ok(json!({"ret":0,"text":text})),
        Err(_)=>mc_err_detail("command_reply_invalid","template syntax error"),
    }
}
async fn handle_native_trial(mgr:&Arc<MessageChannelsManager>, method:&Method, headers:&axum::http::HeaderMap, body:&Bytes)->Response {
    if *method!=Method::POST{return mc_invalid();}
    let idem=headers.get("Idempotency-Key").and_then(|v|v.to_str().ok()).unwrap_or("").to_string();
    if idem.len()!=32 || !idem.bytes().all(|b|b.is_ascii_hexdigit()) { return mc_err("invalid_request"); }
    let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
    let ch_id=val_str(b.get("channelId"));
    let receipt_only=b.get("receiptOnly").and_then(|v|v.as_bool()).unwrap_or(false);
    let input=b.get("input").cloned().unwrap_or(json!({}));
    let in_=match parse_native_input(&input,true){Ok(x)=>x,Err((c,d))=>return if c=="invalid_request"{mc_err("native_template_invalid")}else{mc_err_detail(c,&d)}};
    if let Err((c,d))=validate_native_input(mgr,&in_){return mc_err_detail(c,&d);}
    let ch={let st=mgr.inner.lock(); st.pointer(&format!("/channels/{}",ch_id.replace('~',"~0").replace('/',"~1"))).cloned()};
    let Some(ch)=ch else { return mc_invalid(); };
    // existing receipt check
    {
        let st=mgr.inner.lock();
        if let Some(did)=st.pointer(&format!("/receipts/{}",idem.replace('~',"~0").replace('/',"~1"))).and_then(|v|v.as_str()) {
            if let Some(d)=st.pointer(&format!("/deliveries/{}",did.replace('~',"~0").replace('/',"~1"))) {
                return ok(json!({"accepted":d.get("state").and_then(|v|v.as_str())==Some("succeeded"),"errorKind":d.get("errorKind").cloned().unwrap_or(json!("")),"receipt":{"deliveryId":did,"state":d["state"]},"ret":0}));
            }
        }
    }
    if receipt_only { return mc_err("trial_receipt_unavailable"); }
    let (fields,_custom)=match resolve_native_fields(mgr,&in_){Ok(x)=>x,Err(_)=>return mc_err("native_template_invalid")};
    let (ctx,_,_)=mgr.build_context(&in_.event_type,&in_.sample_id,&in_.instance_name,&in_.locale,&in_.time_zone,&in_.sample,&json!({}));
    let rendered=match mgr.render_fields(&fields,&ctx){Ok(r)=>r,Err(_)=>return mc_err("native_template_invalid")};
    let title=rendered.get("title").or_else(||rendered.get("subject")).cloned().unwrap_or_else(||ctx.pointer("/display/title").and_then(|v|v.as_str()).unwrap_or("").to_string());
    let body_s=rendered.get("body").or_else(||rendered.get("text")).cloned().unwrap_or_else(||title.clone());
    let rendered_val:Map<String,Value>=rendered.iter().map(|(k,v)|(k.clone(),json!(v))).collect();
    let profile=messagechannels::channel_profile(&ch);
    let res=mgr.dispatch_channel(ch.clone(),&title,&body_s,&Value::Object(rendered_val.clone()),&json!({}),&json!({}),&profile,&in_.event_type).await;
    let success=res.get("success").and_then(|v|v.as_bool()).unwrap_or(false);
    let did=mgr.record_delivery(&ch,"native_trial",&title,&body_s,&in_.event_type,&profile,"",&res);
    mgr.record_receipt(&idem,&did);
    if success {
        ok(json!({"accepted":true,"errorKind":"","receipt":{"deliveryId":did,"state":"succeeded"},"ret":0}))
    } else {
        let ek=res.get("errorKind").and_then(|v|v.as_str()).unwrap_or("delivery_failed");
        ok(json!({"code":"delivery_failed","errorKind":ek,"msg":"delivery_failed","receipt":{"deliveryId":did,"state":"failed"},"ret":1}))
    }
}
async fn handle_native_test(mgr:&Arc<MessageChannelsManager>, method:&Method, body:&Bytes)->Response {
    if *method!=Method::POST{return mc_invalid();}
    let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
    let rtok=val_str(b.get("renderToken"));
    let idem=val_str(b.get("idempotencyKey"));
    if idem.len()!=32||!idem.bytes().all(|x|x.is_ascii_hexdigit()){return mc_invalid();}
    let Some(tok)=mgr.render_tokens.lock().get(&rtok).cloned() else { return mc_err("render_token_unavailable"); };
    let ch_id=tok.get("channelId").and_then(|v|v.as_str()).unwrap_or("").to_string();
    let ch={let st=mgr.inner.lock(); st.pointer(&format!("/channels/{}",ch_id.replace('~',"~0").replace('/',"~1"))).cloned()};
    let Some(ch)=ch else { return mc_err("render_token_unavailable"); };
    let in_val=tok.get("input").cloned().unwrap_or(json!({}));
    let in_=match parse_native_input(&in_val,true){Ok(x)=>x,Err(_)=>return mc_err("native_template_invalid")};
    let _=match resolve_native_fields(mgr,&in_){Ok(x)=>x,Err(_)=>return mc_err("native_template_invalid")};
    let fields=match resolve_native_fields(mgr,&in_){Ok((f,_))=>f,Err(_)=>return mc_err("native_template_invalid")};
    let (ctx,_,_)=mgr.build_context(&in_.event_type,&in_.sample_id,&in_.instance_name,&in_.locale,&in_.time_zone,&in_.sample,&json!({}));
    let rendered=match mgr.render_fields(&fields,&ctx){Ok(r)=>r,Err(_)=>return mc_err("native_template_invalid")};
    let title=rendered.get("title").or_else(||rendered.get("subject")).cloned().unwrap_or_else(||ctx.pointer("/display/title").and_then(|v|v.as_str()).unwrap_or("").to_string());
    let body_s=rendered.get("body").or_else(||rendered.get("text")).cloned().unwrap_or_else(||title.clone());
    let target=tok.get("target").cloned().unwrap_or(json!({}));
    let profile=messagechannels::channel_profile(&ch);
    let rendered_val:Map<String,Value>=rendered.iter().map(|(k,v)|(k.clone(),json!(v))).collect();
    let res=mgr.dispatch_channel(ch.clone(),&title,&body_s,&Value::Object(rendered_val),&json!({}),&target,&profile,&in_.event_type).await;
    let success=res.get("success").and_then(|v|v.as_bool()).unwrap_or(false);
    let did=mgr.record_delivery(&ch,"native_test",&title,&body_s,&in_.event_type,&profile,"",&res);
    mgr.record_receipt(&idem,&did);
    if success { ok(json!({"accepted":true,"errorKind":"","receipt":{"deliveryId":did,"state":"succeeded"},"ret":0})) }
    else { let ek=res.get("errorKind").and_then(|v|v.as_str()).unwrap_or("delivery_failed"); ok(json!({"code":"delivery_failed","errorKind":ek,"msg":"delivery_failed","receipt":{"deliveryId":did,"state":"failed"},"ret":1})) }
}
fn handle_native_tests_get(mgr:&MessageChannelsManager, id:&str)->Response {
    let _=mgr;
    if id.is_empty(){return mc_invalid();}
    mc_err("native_test_unavailable")
}

fn handle_channel_event_templates(mgr:&MessageChannelsManager,id:&str, method:&Method, body:&Bytes)->Response {
    let mut st=mgr.inner.lock();
    let Some(ch)=st.pointer(&format!("/channels/{}",id.replace('~',"~0").replace('/',"~1"))).cloned() else { return mc_invalid(); };
    if !ch.is_object(){return mc_invalid();}
    match *method {
        Method::GET => {
            let mut templates=ch.get("eventTemplates").cloned().unwrap_or(json!({"revision":0,"variants":[]}));
            if !templates.get("variants").map(|v|v.is_array()).unwrap_or(false){templates["variants"]=json!([]);}
            ok(json!({"ret":0,"templates":templates}))
        }
        Method::PUT => {
            let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
            let Some(exp)=val_i64(b.get("expectedRevision")) else { return mc_invalid(); };
            let cur=ch.pointer("/eventTemplates/revision").and_then(|v|v.as_i64()).unwrap_or(0);
            if exp!=cur{return mc_err("channel_template_changed");}
            let Some(var_raw)=b.get("variants").and_then(|v|v.as_array()) else { return mc_invalid(); };
            let mut variants=vec![]; let mut seen=HashSet::new();
            for vi in var_raw {
                let Some(vm)=vi.as_object() else { return mc_invalid(); };
                let et=val_str(vm.get("eventType")); let pid=val_str(vm.get("profileId")); let loc=val_str(vm.get("locale"));
                let mut eng=val_str(vm.get("engine")); if eng.is_empty(){eng="go-template-v1".into();}
                if et.is_empty()||pid.is_empty()||loc.is_empty()||eng!="go-template-v1"{return mc_invalid();}
                if !mgr.events_by_type.contains_key(&et)&&!et.starts_with("eventcenter."){return mc_invalid();}
                let Some(fm)=vm.get("fields").and_then(|v|v.as_object()) else { return mc_invalid(); };
                let mut fields=Map::new();
                for (fk,fv) in fm { let Some(s)=fv.as_str() else { return mc_invalid(); }; fields.insert(fk.clone(),json!(s)); }
                let key=format!("{}\u{0}{}\u{0}{}",et,pid,loc);
                if !seen.insert(key){return mc_invalid();}
                variants.push(json!({"eventType":et,"profileId":pid,"locale":loc,"engine":eng,"fields":fields}));
            }
            let mut templates=json!({"revision":cur+1,"variants":variants});
            st["channels"][id]["eventTemplates"]=templates.clone();
            // wait: pointer mut for id escaped; direct
            st["channels"][id]["eventTemplates"]=templates.clone();
            drop(st); mgr.save();
            ok(json!({"ret":0,"templates":templates}))
        }
        _=>mc_invalid(),
    }
}
fn valid_email(s:&str)->bool {
    let s=s.trim(); if s.is_empty()||s.len()>320||s.contains([' ','\t','\r','\n']){return false;}
    let Some(at)=s.rfind('@') else { return false; };
    at>0 && at+1<s.len() && s[at+1..].contains('.')
}
fn validate_recipient(ch:&Value, rec:&Map<String,Value>, _update:bool)->Result<Map<String,Value>,String> {
    let name=val_str(rec.get("name")).trim().to_string();
    if name.is_empty(){return Err("name is required".into());}
    if name.chars().count()>256{return Err("name is too long".into());}
    let mut out=rec.clone(); out.insert("name".into(),json!(name));
    let typ=ch.get("type").and_then(|v|v.as_str()).unwrap_or("");
    if typ=="smtp" && !rec.contains_key("email"){return Err("email is required".into());}
    if let Some(em)=rec.get("email") {
        let Some(em)=em.as_object() else { return Err("email must be an object".into()); };
        let to=val_str(em.get("to")).trim().to_string();
        if to.is_empty(){return Err("email.to is required".into());}
        if !valid_email(&to){return Err("email.to must be a valid email address".into());}
        let mut clean=Map::new(); clean.insert("to".into(),json!(to));
        for fld in ["cc","bcc"] {
            if let Some(v)=em.get(fld) {
                let s=val_str(Some(v)).trim().to_string();
                if s.is_empty(){return Err(format!("email.{fld} must not be empty"));}
                if !valid_email(&s){return Err(format!("email.{fld} must be a valid email address"));}
                clean.insert(fld.into(),json!(s));
            }
        }
        out.insert("email".into(),Value::Object(clean));
    }
    if let Some(loc)=rec.get("locale") { let s=val_str(Some(loc)); if !s.is_empty(){out.insert("locale".into(),json!(s));} }
    else { out.insert("locale".into(),json!(ch.get("messageLocale").cloned().unwrap_or(json!("zh-CN")))); }
    Ok(out)
}
fn handle_channel_recipients(mgr:&MessageChannelsManager,id:&str, method:&Method, uri:&Uri, rest:&[String], body:&Bytes)->Response {
    let mut st=mgr.inner.lock();
    let Some(ch)=st.pointer(&format!("/channels/{}",id.replace('~',"~0").replace('/',"~1"))).cloned() else { return mc_invalid(); };
    if !ch.is_object(){return mc_invalid();}
    if rest.is_empty() {
        match *method {
            Method::GET => {
                let list=ch.get("recipients").and_then(|v|v.as_array()).cloned().filter(|a|!a.is_empty()).map(Value::Array).unwrap_or(Value::Null);
                return ok(json!({"list":list,"recipientRevision":ch.get("recipientRevision").cloned().unwrap_or(json!(0)),"ret":0}));
            }
            Method::POST => {
                let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
                let Some(vv)=b.get("version") else { return mc_invalid(); };
                let Some(n)=val_i64(Some(vv)) else { return mc_invalid(); };
                if n!=ch.get("version").and_then(|v|v.as_i64()).unwrap_or(0){return mc_version_conflict(false);}
                let Some(Value::Object(rec_raw))=b.get("recipient") else { return mc_err_detail("invalid_recipient","recipient is required"); };
                let mut rec=match validate_recipient(&ch,rec_raw,false){Ok(r)=>r,Err(d)=>return mc_err_detail("invalid_recipient",&d)};
                let name_lower=val_str(rec.get("name")).to_lowercase();
                if let Some(existing)=ch.get("recipients").and_then(|v|v.as_array()) {
                    for ex in existing { if val_str(ex.get("name")).to_lowercase()==name_lower{return mc_err_detail("invalid_recipient","recipient name already exists");} }
                }
                let key=messagechannels::random_hex(16); rec.insert("key".into(),json!(key));
                let idx=format!("/channels/{}/recipients",id.replace('~',"~0").replace('/',"~1"));
                if let Some(arr)=st.pointer_mut(&idx).and_then(|v|v.as_array_mut()){arr.push(Value::Object(rec));}
                st["channels"][id]["recipientRevision"]=json!(ch.get("recipientRevision").and_then(|v|v.as_i64()).unwrap_or(0)+1);
                st["channels"][id]["version"]=json!(ch.get("version").and_then(|v|v.as_i64()).unwrap_or(0)+1);
                st["channels"][id]["updatedAt"]=json!(now_iso());
                let out=mgr.channel_public(&st,&st["channels"][id]);
                drop(st); mgr.save();
                return ok(json!({"channel":out,"ret":0}));
            }
            _=>return mc_invalid(),
        }
    }
    let key=&rest[0];
    if rest.len()>=2 && rest[1]=="references" {
        if *method!=Method::GET{return mc_invalid();}
        return ok(json!({"references":[],"ret":0}));
    }
    let recs=ch.get("recipients").and_then(|v|v.as_array()).cloned().unwrap_or_default();
    let idx=recs.iter().position(|r|r.get("key").and_then(|v|v.as_str())==Some(key.as_str()));
    match *method {
        Method::PUT => {
            let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
            let Some(exp)=val_i64(b.get("expectedRevision")) else { return mc_invalid(); };
            if exp!=ch.get("recipientRevision").and_then(|v|v.as_i64()).unwrap_or(0){return mc_err("recipient_catalog_changed");}
            let Some(i)=idx else { return mc_err("recipient_catalog_changed"); };
            let old=recs[i].as_object().cloned().unwrap_or_default();
            let mut input=match b.get("recipient").and_then(|v|v.as_object()){
                Some(rm)=>rm.clone(),
                None=>b.iter().filter(|(k,_)|k.as_str()!="expectedRevision"&&k.as_str()!="key").map(|(k,v)|(k.clone(),v.clone())).collect(),
            };
            if !input.contains_key("name"){if let Some(v)=old.get("name"){input.insert("name".into(),v.clone());}}
            if !input.contains_key("email"){if let Some(v)=old.get("email"){input.insert("email".into(),v.clone());}}
            if !input.contains_key("locale"){if let Some(v)=old.get("locale"){input.insert("locale".into(),v.clone());}}
            let mut rec=match validate_recipient(&ch,&input,true){Ok(r)=>r,Err(d)=>return mc_err_detail("invalid_recipient",&d)};
            let name_lower=val_str(rec.get("name")).to_lowercase();
            for (j,ex) in recs.iter().enumerate(){if j!=i && val_str(ex.get("name")).to_lowercase()==name_lower{return mc_err_detail("invalid_recipient","recipient name already exists");}}
            rec.insert("key".into(),json!(key));
            let idxp=format!("/channels/{}/recipients/{}",id.replace('~',"~0").replace('/',"~1"),i);
            if let Some(slot)=st.pointer_mut(&idxp){*slot=Value::Object(rec);}
            st["channels"][id]["recipientRevision"]=json!(ch.get("recipientRevision").and_then(|v|v.as_i64()).unwrap_or(0)+1);
            st["channels"][id]["version"]=json!(ch.get("version").and_then(|v|v.as_i64()).unwrap_or(0)+1);
            st["channels"][id]["updatedAt"]=json!(now_iso());
            let out=mgr.channel_public(&st,&st["channels"][id]);
            drop(st); mgr.save();
            ok(json!({"channel":out,"ret":0}))
        }
        Method::DELETE => {
            let Some(exp)=q_get(uri,"expectedRevision").and_then(|s|s.parse::<i64>().ok()) else { return mc_invalid(); };
            if exp!=ch.get("recipientRevision").and_then(|v|v.as_i64()).unwrap_or(0){return mc_err("recipient_catalog_changed");}
            let Some(i)=idx else { return mc_err("recipient_catalog_changed"); };
            let idxp=format!("/channels/{}/recipients/{}",id.replace('~',"~0").replace('/',"~1"),i);
            if let Some(arr)=st["channels"][id].get_mut("recipients").and_then(|v|v.as_array_mut()){arr.remove(i);} let _=idxp;
            st["channels"][id]["recipientRevision"]=json!(ch.get("recipientRevision").and_then(|v|v.as_i64()).unwrap_or(0)+1);
            st["channels"][id]["version"]=json!(ch.get("version").and_then(|v|v.as_i64()).unwrap_or(0)+1);
            st["channels"][id]["updatedAt"]=json!(now_iso());
            let out=mgr.channel_public(&st,&st["channels"][id]);
            drop(st); mgr.save();
            ok(json!({"channel":out,"ret":0}))
        }
        _=>mc_invalid(),
    }
}
fn handle_recipient_templates(mgr:&MessageChannelsManager,id:&str, method:&Method, uri:&Uri, body:&Bytes)->Response {
    let st=mgr.inner.lock();
    let Some(ch)=st.pointer(&format!("/channels/{}",id.replace('~',"~0").replace('/',"~1"))).cloned() else { return mc_invalid(); };
    if !ch.is_object(){return mc_invalid();}
    let typ=val_str(ch.get("type"));
    if uri.path().ends_with("/recipient-templates") {
        if *method!=Method::GET{return mc_invalid();}
        let Some(cc)=mgr.catalog_channel_by_type.get(&typ).cloned() else { return mc_invalid(); };
        return ok(json!({"channel":cc,"commonVariables":mgr.common_vars,"deliveryProfileId":mgr.default_profile_for_type(&typ),"events":mgr.events,"ret":0}));
    }
    let sub=uri.path().rsplit('/').next().unwrap_or("");
    match sub {
        "default" => {
            if *method!=Method::GET{return mc_invalid();}
            let et=q_get(uri,"eventType").unwrap_or_default(); let pid=q_get(uri,"profileId").unwrap_or_default(); let loc=q_get(uri,"locale").unwrap_or_default();
            if et.is_empty()||pid.is_empty()||loc.is_empty(){return mc_err("recipient_template_invalid");}
            if !mgr.events_by_type.contains_key(&et){return mc_err("recipient_template_invalid");}
            if mgr.profile_fields(&typ,&pid).is_none(){return mc_err("recipient_template_invalid");}
            let fields=mgr.default_fields(&typ,&pid);
            let fm:Map<String,Value>=fields.into_iter().map(|(k,v)|(k,json!(v))).collect();
            let tpl=json!({"engine":"go-template-v1","version":11,"channelType":typ,"eventType":et,"profileId":pid,"locale":loc,"fields":fm});
            ok(json!({"ret":0,"template":tpl}))
        }
        "preview" => {
            if *method!=Method::POST{return mc_invalid();}
            let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
            let et=val_str(b.get("eventType")); let pid=val_str(b.get("profileId")); let mut loc=val_str(b.get("locale")); if loc.is_empty(){loc="zh-CN".into();}
            if !mgr.events_by_type.contains_key(&et){return mc_err_detail("recipient_template_invalid","eventType is invalid");}
            let Some(pf)=mgr.profile_fields(&typ,&pid) else { return mc_err_detail("recipient_template_invalid","profileId is invalid"); };
            let Some(fm)=b.get("fields").and_then(|v|v.as_object()) else { return mc_err_detail("recipient_template_invalid","native variant must contain all fields"); };
            let mut fields=HashMap::new();
            for name in pf.keys() {
                let Some(v)=fm.get(name) else { return mc_err_detail("recipient_template_invalid","native variant must contain all fields"); };
                let Some(s)=v.as_str() else { return mc_err_detail("recipient_template_invalid","template fields must be strings"); };
                fields.insert(name.clone(),s.to_string());
            }
            for name in fm.keys(){if !pf.contains_key(name){return mc_err_detail("recipient_template_invalid","unknown template field");}}
            let inst=val_str(b.get("instanceName")); let sid=val_str(b.get("sampleId")); let tz=val_str(b.get("timeZone"));
            let (ctx,_,_)=mgr.build_context(&et,&sid,&inst,&loc,&tz,&Value::Null,&json!({}));
            match mgr.render_fields(&fields,&ctx) {
                Ok(r)=>ok(json!({"fields":r,"ret":0})),
                Err(_)=>mc_err_detail("recipient_template_invalid","template render failed"),
            }
        }
        "import" => {
            if *method!=Method::POST{return mc_invalid();}
            if body.len()>4*1024*1024{return mc_err("recipient_template_import_content_too_large");}
            let b=match parse_strict(body){Ok(b)=>b,Err(_)=>{return mc_err("recipient_template_import_invalid");}};
            let doc=b.get("document").and_then(|v|v.as_object()).cloned().unwrap_or(b);
            if val_str(doc.get("format"))!="lucky.messaging.template"{return mc_err("recipient_template_import_invalid");}
            if val_i64(doc.get("version"))!=Some(1){return mc_err("recipient_template_import_invalid");}
            let ct=val_str(doc.get("channelType"));
            if ct.is_empty()||ct!=typ{return mc_err("recipient_template_import_channel_mismatch");}
            let Some(vars)=doc.get("variants").and_then(|v|v.as_array()) else { return mc_err("recipient_template_import_invalid"); };
            let mut items=vec![];
            for vi in vars {
                let Some(vm)=vi.as_object() else { return mc_err("recipient_template_import_invalid"); };
                let et=val_str(vm.get("eventType")); let pid=val_str(vm.get("profileId")); let loc=val_str(vm.get("locale"));
                let mut valid=mgr.events_by_type.contains_key(&et) && !loc.is_empty();
                let mut invalid_reason=String::new();
                let pf=mgr.profile_fields(&typ,&pid);
                if pf.is_none(){valid=false;invalid_reason="profileId is invalid".into();}
                if let Some(fm)=vm.get("fields").and_then(|v|v.as_object()) {
                    if let Some(pf)=&pf { for name in pf.keys(){if !fm.contains_key(name){valid=false;break;}} }
                } else { valid=false; }
                let status=if !valid{"invalid"}else{
                    let found=ch.pointer("/eventTemplates/variants").and_then(|v|v.as_array()).map(|a|a.iter().any(|ev|ev.get("eventType").and_then(|v|v.as_str())==Some(&et)&&ev.get("profileId").and_then(|v|v.as_str())==Some(&pid)&&ev.get("locale").and_then(|v|v.as_str())==Some(&loc))).unwrap_or(false);
                    if found{"custom"}else{"new"}
                };
                let mut item=json!({"variant":Value::Object(vm.clone()),"status":status});
                if !invalid_reason.is_empty(){item["reason"]=json!(invalid_reason);}
                items.push(item);
            }
            ok(json!({"items":items,"ret":0}))
        }
        _=>mc_invalid(),
    }
}
fn handle_channel_command_replies(mgr:&MessageChannelsManager,id:&str, method:&Method, body:&Bytes)->Response {
    let mut st=mgr.inner.lock();
    let Some(ch)=st.pointer(&format!("/channels/{}",id.replace('~',"~0").replace('/',"~1"))).cloned() else { return mc_invalid(); };
    let typ=val_str(ch.get("type"));
    if !mgr.reply_channels.contains_key(&typ){return mc_err("command_reply_unavailable");}
    let mut settings=st.pointer(&format!("/commandReplies/{}",id.replace('~',"~0").replace('/',"~1"))).cloned().unwrap_or_else(||json!({"revision":0,"locale":ch.get("messageLocale").cloned().unwrap_or(json!("zh-CN"))}));
    match *method {
        Method::GET => ok(json!({"commands":mgr.commands,"ret":0,"settings":settings})),
        Method::PUT => {
            let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
            let Some(exp)=val_i64(b.get("expectedRevision")) else { return mc_invalid(); };
            if exp!=settings.get("revision").and_then(|v|v.as_i64()).unwrap_or(0){return mc_err("channel_command_replies_changed");}
            let new_ov=match b.get("overrides") {
                None|Some(Value::Null)=>None,
                Some(Value::Object(o))=>if o.is_empty(){None}else{Some(Value::Object(o.clone()))},
                _=>return mc_invalid(),
            };
            let old_ov=settings.get("overrides").filter(|v|!v.is_null()).cloned();
            let changed=old_ov!=new_ov;
            let rev=settings.get("revision").and_then(|v|v.as_i64()).unwrap_or(0);
            if changed && !(new_ov.is_none() && rev==0) { settings["revision"]=json!(rev+1); }
            settings["locale"]=ch.get("messageLocale").cloned().unwrap_or(json!("zh-CN"));
            if let Some(o)=new_ov { settings["overrides"]=o; } else if let Some(o)=settings.as_object_mut(){o.remove("overrides");}
            st["commandReplies"][id]=settings.clone();
            drop(st); mgr.save();
            ok(json!({"ret":0,"settings":settings}))
        }
        _=>mc_invalid(),
    }
}
fn handle_channel_binding(mgr:&MessageChannelsManager,id:&str, method:&Method, rest:&[String], body:&Bytes)->Response {
    let mut st=mgr.inner.lock();
    let Some(ch)=st.pointer(&format!("/channels/{}",id.replace('~',"~0").replace('/',"~1"))).cloned() else { return mc_invalid(); };
    let typ=val_str(ch.get("type"));
    let has_connector=mgr.type_info(&typ).and_then(|t|t.pointer("/capabilities/connector").cloned()).map(|v|!v.is_null()).unwrap_or(false);
    if !has_connector{return mc_err("recipient_binding_unavailable");}
    if rest.is_empty() {
        if *method!=Method::POST{return mc_invalid();}
        let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
        if let Some(vv)=b.get("version"){if let Some(n)=val_i64(Some(vv)){if n!=ch.get("version").and_then(|v|v.as_i64()).unwrap_or(0){return mc_version_conflict(false);}}}
        let mut scope=val_str(b.get("scope")); if scope.is_empty(){scope="direct".into();}
        let name=val_str(b.get("name"));
        let now=chrono::Utc::now();
        let code=format!("{:06}", now.timestamp_nanos_opt().unwrap_or(0)%1000000);
        let bid=format!("binding_{}",messagechannels::random_hex(8));
        let binding=json!({"id":bid,"channelId":id,"type":typ,"scope":scope,"name":name,"status":"pending","code":code,"qrCode":format!("lucky://binding/{}",messagechannels::random_hex(8)),"expiresAt":(now+chrono::Duration::minutes(10)).to_rfc3339_opts(chrono::SecondsFormat::Nanos,true),"createdAt":now.to_rfc3339_opts(chrono::SecondsFormat::Nanos,true)});
        st["bindings"][bid.as_str()]=binding.clone();
        drop(st); mgr.save();
        return ok(json!({"binding":binding,"ret":0}));
    }
    let bid=&rest[0];
    let Some(mut binding)=st.pointer(&format!("/bindings/{}",bid.replace('~',"~0").replace('/',"~1"))).cloned() else { return mc_err("recipient_binding_unavailable"); };
    if binding.get("channelId").and_then(|v|v.as_str())!=Some(id){return mc_err("recipient_binding_unavailable");}
    if rest.len()>=2 && rest[1]=="verify" {
        if *method!=Method::POST{return mc_invalid();}
        let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
        let mut code=val_str(b.get("verifyCode")); if code.is_empty(){code=val_str(b.get("code"));}
        if code!=val_str(binding.get("code")){return mc_err("recipient_binding_verify_failed");}
        binding["status"]=json!("completed");
        st["bindings"][bid]=binding.clone();
        drop(st); mgr.save();
        return ok(json!({"binding":binding,"ret":0}));
    }
    match *method {
        Method::GET=>ok(json!({"binding":binding,"ret":0})),
        Method::DELETE=>{ if let Some(o)=st.get_mut("bindings").and_then(|v|v.as_object_mut()){o.remove(bid);} drop(st); mgr.save(); ok(json!({"ret":0})) }
        _=>mc_invalid(),
    }
}
fn handle_type_binding(mgr:&MessageChannelsManager,typ:&str, method:&Method, rest:&[String], body:&Bytes)->Response {
    let st=mgr.inner.lock();
    if !rest.is_empty(){ return mc_err("recipient_binding_unavailable"); }
    let _=body;
    if *method==Method::GET {
        let list:Vec<Value>=st.get("bindings").and_then(|v|v.as_object()).map(|o|o.values().filter(|b|typ.is_empty()||b.get("type").and_then(|v|v.as_str())==Some(typ)).cloned().collect()).unwrap_or_default();
        return ok(json!({"list":list,"ret":0}));
    }
    mc_err("recipient_binding_unavailable")
}

fn handle_message_plans(mgr:&MessageChannelsManager, method:&Method, rest:&[String], _uri:&Uri, body:&Bytes, _headers:&axum::http::HeaderMap)->Response {
    let mut st=mgr.inner.lock();
    if rest.is_empty() {
        match *method {
            Method::GET => {
                let plans=st.get("plans").and_then(|v|v.as_object()).cloned().unwrap_or_default();
                let mut ids:Vec<String>=plans.keys().cloned().collect(); ids.sort();
                let mut list=vec![];
                for id in ids {
                    let pl=&plans[&id];
                    let channels:Vec<Value>=st.get("channelOrder").and_then(|v|v.as_array()).map(|order|order.iter().filter_map(|cid|{
                        let cid=cid.as_str()?; let ch=st.pointer(&format!("/channels/{}",cid.replace('~',"~0").replace('/',"~1")))?;
                        if ch.get("messagePlanId").and_then(|v|v.as_str())==Some(id.as_str()){Some(ch.get("name").cloned().unwrap_or(json!("")))}else{None}
                    }).collect()).unwrap_or_default();
                    list.push(json!({
                        "deliveryLocale":pl.get("deliveryLocale").cloned().unwrap_or(json!("zh-CN")),
                        "channelType":pl.get("channelType"),
                        "references":[],"id":id,"name":pl.get("name"),"version":pl.get("version").cloned().unwrap_or(json!(1)),
                        "eventCount":pl.get("variants").and_then(|v|v.as_array()).map(|a|a.len()).unwrap_or(0),
                        "channels":channels
                    }));
                }
                return ok(json!({"list":list,"ret":0}));
            }
            Method::POST => {
                let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
                if let Some(ev)=b.get("expectedVersion"){if let Some(n)=val_i64(Some(ev)){if n!=0{return mc_err("message_plan_conflict");}}}
                let pl=match normalize_plan_input(mgr,&st,&b,""){Ok(p)=>p,Err(_)=>return mc_err("native_template_invalid")};
                let id=format!("plan_{}",messagechannels::random_hex(8));
                let mut plan=pl; plan["id"]=json!(id); plan["version"]=json!(1);
                st["plans"][id.as_str()]=plan.clone();
                drop(st); mgr.save();
                return ok(json!({"plan":plan_public(&plan),"ret":0}));
            }
            _=>return mc_invalid(),
        }
    }
    if rest[0]=="definition" {
        if *method!=Method::GET { return mc_invalid(); }
        static DEF: LazyLock<Value> = LazyLock::new(|| serde_json::from_str(include_str!("../data/mc_message_plan_events.json")).unwrap_or_else(|_| json!({"events":[],"ret":0})));
        return ok(DEF.clone());
    }
    if rest[0]=="presentation" {
        if *method!=Method::GET { return mc_invalid(); }
        return ok(json!({"presentation":{"configurationError":"channel_message_plan_invalid","eventFormats":{},"format":"","inherited":true,"locale":"","planId":"","planName":""},"ret":0}));
    }
    let id=&rest[0];
    if rest.len()>=2 && rest[1]=="impact" {
        if *method!=Method::POST{return mc_invalid();}
        let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
        let Some(plan_raw)=b.get("plan").and_then(|v|v.as_object()) else { return mc_err("native_template_invalid"); };
        let draft=match normalize_plan_input(mgr,&st,plan_raw,id){Ok(p)=>p,Err(_)=>return mc_err("native_template_invalid")};
        let existing=st.pointer(&format!("/plans/{}",id.replace('~',"~0").replace('/',"~1"))).cloned();
        let mut plan_version=existing.as_ref().and_then(|p|p.get("version")).and_then(|v|v.as_i64()).unwrap_or(0);
        if let Some(ev)=val_i64(b.get("expectedVersion")){if ev>0{plan_version=ev;}}
        let mut changed=vec![]; let mut format_changed=false; let mut locale_changed=false;
        let draft_vars=draft.get("variants").and_then(|v|v.as_array()).cloned().unwrap_or_default();
        if let Some(ex)=&existing {
            format_changed=ex.get("preferredFormats").cloned().unwrap_or(json!({}))!=draft.get("preferredFormats").cloned().unwrap_or(json!({}));
            locale_changed=ex.get("deliveryLocale").and_then(|v|v.as_str())!=draft.get("deliveryLocale").and_then(|v|v.as_str());
            let mut ex_keys:HashSet<String>=ex.get("variants").and_then(|v|v.as_array()).map(|a|a.iter().map(|v|format!("{}|{}|{}",val_str(v.get("eventType")),val_str(v.get("profileId")),val_str(v.get("locale")))).collect()).unwrap_or_default();
            for v in &draft_vars { let key=format!("{}|{}|{}",val_str(v.get("eventType")),val_str(v.get("profileId")),val_str(v.get("locale"))); if !ex_keys.contains(&key){changed.push(json!(key));} ex_keys.remove(&key); }
            for k in ex_keys { changed.push(json!(k)); }
        } else {
            for v in &draft_vars { changed.push(json!(format!("{}|{}|{}",val_str(v.get("eventType")),val_str(v.get("profileId")),val_str(v.get("locale"))))); }
        }
        let hash_input=json!({"name":draft.get("name"),"channelType":draft.get("channelType"),"schemaVersion":draft.get("schemaVersion"),"deliveryLocale":draft.get("deliveryLocale"),"preferredFormats":draft.get("preferredFormats").cloned().unwrap_or(json!({})),"variants":draft_vars,"commandReplies":draft.get("commandReplies").cloned().unwrap_or(json!({})),"planVersion":plan_version});
        let token=messagechannels::sha256_hex(&serde_json::to_string(&hash_input).unwrap_or_default());
        let impact=json!({"version":token,"planVersion":plan_version,"changedVariants":changed,"formatChanged":format_changed,"localeChanged":locale_changed,"references":[]});
        return ok(json!({"impact":impact,"ret":0}));
    }
    match *method {
        Method::GET => {
            let Some(pl)=st.pointer(&format!("/plans/{}",id.replace('~',"~0").replace('/',"~1"))).cloned() else { return mc_err("message_plan_unavailable"); };
            let out=plan_public(&pl);
            ok(json!({"configurationError":"","plan":out,"ret":0}))
        }
        Method::PUT => {
            let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
            let Some(pl)=st.pointer(&format!("/plans/{}",id.replace('~',"~0").replace('/',"~1"))).cloned() else { return mc_err("message_plan_conflict"); };
            let expected=val_i64(b.get("expectedVersion")).or_else(||val_i64(b.get("version"))).unwrap_or(-1);
            if expected!=pl.get("version").and_then(|v|v.as_i64()).unwrap_or(0){return mc_err("message_plan_conflict");}
            let mut updated=match normalize_plan_input(mgr,&st,&b,id){Ok(p)=>p,Err(_)=>return mc_err("native_template_invalid")};
            updated["id"]=json!(id); updated["version"]=json!(pl.get("version").and_then(|v|v.as_i64()).unwrap_or(0)+1);
            st["plans"][id]=updated.clone();
            drop(st); mgr.save();
            ok(json!({"plan":plan_public(&updated),"ret":0}))
        }
        Method::DELETE => {
            let b=match parse_strict(body){Ok(b)=>b,Err(_)=>return mc_invalid()};
            let Some(pl)=st.pointer(&format!("/plans/{}",id.replace('~',"~0").replace('/',"~1"))).cloned() else { return mc_err("message_plan_conflict"); };
            let expected=val_i64(b.get("expectedVersion")).unwrap_or(-1);
            if expected!=pl.get("version").and_then(|v|v.as_i64()).unwrap_or(0){return mc_err("message_plan_conflict");}
            if let Some(o)=st.get_mut("plans").and_then(|v|v.as_object_mut()){o.remove(id);}
            if let Some(chs)=st.get_mut("channels").and_then(|v|v.as_object_mut()){for (_,ch) in chs {if ch.get("messagePlanId").and_then(|v|v.as_str())==Some(id.as_str()){ch["messagePlanId"]=json!("");}}}
            drop(st); mgr.save();
            ok(json!({"ret":0}))
        }
        _=>mc_invalid(),
    }
}
fn normalize_plan_input(mgr:&MessageChannelsManager, st:&Value, body:&Map<String,Value>, exclude_id:&str)->Result<Value,String> {
    let name=val_str(body.get("name")).trim().to_string();
    if name.is_empty()||name.chars().count()>120{return Err("plan name is invalid".into());}
    let typ=val_str(body.get("channelType"));
    if mgr.type_info(&typ).is_none(){return Err("channelType is invalid".into());}
    if let Some(plans)=st.get("plans").and_then(|v|v.as_object()){
        for (id,pl) in plans { if id!=exclude_id && val_str(pl.get("name")).eq_ignore_ascii_case(&name){return Err("plan name already exists".into());} }
    }
    let schema_version=val_i64(body.get("schemaVersion")).unwrap_or(2).max(1);
    let mut locale=val_str(body.get("deliveryLocale")); if locale.is_empty(){locale="zh-CN".into();}
    let mut pf=Map::new();
    if let Some(pfm)=body.get("preferredFormats").and_then(|v|v.as_object()) {
        if let Some(d)=pfm.get("default").and_then(|v|v.as_str()){if !d.is_empty(){pf.insert("default".into(),json!(d));}}
        if let Some(evs)=pfm.get("events").and_then(|v|v.as_object()){if !evs.is_empty(){pf.insert("events".into(),Value::Object(evs.clone()));}}
    }
    let vars_raw=body.get("variants").and_then(|v|v.as_array());
    let mut variants=vec![];
    if let Some(vars)=vars_raw {
        for vi in vars {
            let Some(vm)=vi.as_object() else { return Err("variant is invalid".into()); };
            let et=val_str(vm.get("eventType")); let pid=val_str(vm.get("profileId")); let loc=val_str(vm.get("locale"));
            if et.is_empty()||pid.is_empty()||loc.is_empty(){return Err("variant is invalid".into());}
            if let Some(fo)=vm.get("fields").and_then(|v|v.as_object()){
                for (_,fv) in fo { if !fv.is_string(){return Err("variant fields must be strings".into());} }
            }
            variants.push(Value::Object(vm.clone()));
        }
    }
    let mut pl=json!({"name":name,"channelType":typ,"schemaVersion":schema_version,"deliveryLocale":locale,"preferredFormats":Value::Object(pf),"variants":variants});
    if let Some(cr)=body.get("commandReplies").and_then(|v|v.as_object()){if !cr.is_empty(){pl["commandReplies"]=Value::Object(cr.clone());}}
    Ok(pl)
}
fn plan_public(pl:&Value)->Value {
    let variants=pl.get("variants").cloned().unwrap_or(json!([]));
    let mut out=json!({
        "id":pl["id"],"name":pl["name"],"version":pl["version"],"channelType":pl["channelType"],
        "schemaVersion":pl.get("schemaVersion").cloned().unwrap_or(json!(2)),
        "deliveryLocale":pl.get("deliveryLocale").cloned().unwrap_or(json!("zh-CN")),
        "variants":variants,
        "preferredFormats":pl.get("preferredFormats").cloned().unwrap_or(json!({}))
    });
    if let Some(cr)=pl.get("commandReplies").filter(|v|v.as_object().map(|o|!o.is_empty()).unwrap_or(false)){out["commandReplies"]=cr.clone();}
    out
}
