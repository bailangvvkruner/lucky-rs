use crate::eventcenter::*;
use crate::messagechannels;
use serde_json::{json, Value};
use std::time::Duration;

fn ec_s(v: &Value) -> String { v.as_str().unwrap_or("").to_string() }
fn ec_i(v: &Value) -> Option<i64> {
    if let Some(n)=v.as_i64(){return Some(n);} if let Some(n)=v.as_u64(){return i64::try_from(n).ok();}
    if let Some(f)=v.as_f64(){if f.fract()==0.0{return Some(f as i64);}} if let Some(s)=v.as_str(){return s.trim().parse().ok();} None
}
fn ec_b(v:&Value)->bool { v.as_bool().unwrap_or(false) }
fn join_url(base:&str, suffix:&str)->String { format!("{}/{}", base.trim_end_matches('/'), suffix.trim_start_matches('/')) }

impl EventCenterManager {
    pub fn module_action_targets(&self) -> Value {
        let mut v = self.module_targets.clone();
        if v.is_object() { v["ret"] = json!(0); v }
        else { json!({"availableModules":["ddns","portforward","stun","webservice","cron","wol"],"groups":[],"list":[],"ret":0,"unavailableModules":[]}) }
    }
    fn gateway_dto(c: &Value) -> Value {
        let mut out = json!({
            "id": c["id"], "name": c["name"], "enabled": c["enabled"], "url": c["url"],
            "username": c["username"], "passwordSet": !ec_s(&c["password"]).is_empty(), "version": c["version"]
        });
        for k in ["senderName","receiverId"] { if let Some(s)=c.get(k).and_then(|v|v.as_str()) { if !s.is_empty(){out[k]=json!(s);} } }
        out
    }
    fn find_gateway_idx(st:&Value,id:&str)->Option<usize> {
        st.get("GatewayConnections").and_then(|v|v.as_array()).and_then(|a|a.iter().position(|c|c.get("id").and_then(|v|v.as_str())==Some(id)))
    }
    pub fn gateway_list(&self) -> Value {
        let st=self.inner.lock();
        let list:Vec<Value>=st.get("GatewayConnections").and_then(|v|v.as_array()).map(|a|a.iter().map(Self::gateway_dto).collect()).unwrap_or_default();
        json!({"list":list,"ret":0})
    }
    fn gateway_mutation(body:&Value, existing:Option<&Value>) -> Result<Value,String> {
        let name=ec_s(&body["name"]).trim().to_string();
        let sender=ec_s(&body["senderName"]).trim().to_string();
        let raw_url=ec_s(&body["url"]).trim().to_string();
        let username=ec_s(&body["username"]).trim().to_string();
        let mut password=ec_s(&body["password"]);
        let enabled=ec_b(&body["enabled"]);
        if name.is_empty()||sender.is_empty()||raw_url.is_empty()||username.is_empty(){return Err("invalid connection".into());}
        match url::Url::parse(&raw_url){Ok(u) if matches!(u.scheme(),"http"|"https") && u.host_str().is_some()=>{}, _=>return Err("invalid url".into())}
        if let Some(ex)=existing { if password.is_empty(){password=ec_s(&ex["password"]);} }
        if password.is_empty(){return Err("password required".into());}
        Ok(json!({"name":name,"senderName":sender,"enabled":enabled,"url":raw_url,"username":username,"password":password,"receiverId":"","version":0,"createdAt":"","updatedAt":""}))
    }
    async fn gateway_capabilities(&self, base_url:&str, username:&str, password:&str, sender_name:&str, with_sender:bool)->Result<Value,String> {
        let parsed=url::Url::parse(base_url.trim()).map_err(|_|"invalid url".to_string())?;
        if !matches!(parsed.scheme(),"http"|"https") || parsed.host_str().is_none(){return Err("invalid url".into());}
        let target=join_url(base_url,"/v1/push/capabilities");
        let source_id=self.inner.lock().get("ReceiverSourceID").and_then(|v|v.as_str()).unwrap_or("").to_string();
        let client=reqwest::Client::builder().timeout(Duration::from_secs(5)).build().map_err(|e|e.to_string())?;
        let resp=client.get(&target).basic_auth(username,Some(password)).header("Content-Type","application/json")
            .header("lucky-push-name", if with_sender {sender_name} else {""}).header("lucky-push-source", source_id)
            .send().await.map_err(|e|e.to_string())?;
        if resp.status().as_u16()!=200{return Err("gateway probe failed".into());}
        let body=resp.text().await.map_err(|e|e.to_string())?;
        let caps:Value=serde_json::from_str(&body).map_err(|_|"invalid gateway capabilities".to_string())?;
        if !caps.is_object(){return Err("invalid gateway capabilities".into());}
        if ec_s(&caps["routeId"]).is_empty() && ec_s(&caps["instanceId"]).is_empty(){return Err("invalid gateway capabilities".into());}
        Ok(caps)
    }
    pub async fn gateway_save(&self, id:&str, body:&Value, actor:&str, ip:&str, ua:&str)->Result<Value,EcErr> {
        let (existing, receiver_source) = {
            let st=self.inner.lock();
            if !id.is_empty() {
                let Some(idx)=Self::find_gateway_idx(&st,id) else { return Err(EcErr::new("gateway_connection_failed",2)); };
                let ex=st["GatewayConnections"][idx].clone();
                let ev=body.get("expectedVersion").and_then(ec_i).ok_or_else(||EcErr::new("gateway_connection_failed",2))?;
                if ev as u64 != ex.get("version").and_then(|v|v.as_u64()).unwrap_or(0){return Err(EcErr::new("gateway_connection_failed",2));}
                (Some(ex), st.get("ReceiverSourceID").cloned().unwrap_or(json!("")))
            } else { (None, st.get("ReceiverSourceID").cloned().unwrap_or(json!(""))) }
        };
        let mut conn=Self::gateway_mutation(body, existing.as_ref()).map_err(|_|EcErr::new("gateway_connection_invalid",2))?;
        let caps=self.gateway_capabilities(ec_s(&conn["url"]).as_str(), ec_s(&conn["username"]).as_str(), ec_s(&conn["password"]).as_str(), ec_s(&conn["senderName"]).as_str(), false).await
            .map_err(|_|EcErr::new("gateway_connection_failed",2))?;
        let mut receiver=ec_s(&caps["instanceId"]); if receiver.is_empty(){receiver=ec_s(&caps["routeId"]);}
        let now=ec_now_iso();
        conn["receiverId"]=json!(receiver);
        conn["capabilities"]=caps;
        conn["updatedAt"]=json!(now);
        let mut st=self.inner.lock();
        if id.is_empty() {
            let new_id=format!("gateway_{}",messagechannels::random_hex(8));
            conn["id"]=json!(new_id); conn["version"]=json!(1); conn["createdAt"]=json!(now);
            if let Some(arr)=st.get_mut("GatewayConnections").and_then(|v|v.as_array_mut()){arr.push(conn.clone());}
        } else {
            let Some(idx)=Self::find_gateway_idx(&st,id) else { return Err(EcErr::new("gateway_connection_failed",2)); };
            let oldver=st["GatewayConnections"][idx].get("version").and_then(ec_i).unwrap_or(0);
            conn["id"]=json!(id); conn["version"]=json!(oldver+1); conn["createdAt"]=st["GatewayConnections"][idx]["createdAt"].clone();
            st["GatewayConnections"][idx]=conn.clone();
        }
        let _=receiver_source;
        EventCenterManager::audit_locked(&mut st,actor,ip,ua,"eventcenter.gateway_connection.save","gateway_connection","success",Some(json!({"id":conn["id"]})));
        self.persist_locked(&st);
        Ok(json!({"connection":Self::gateway_dto(&conn),"ret":0}))
    }
    pub fn gateway_delete(&self, id:&str, expected_version:Option<i64>, actor:&str, ip:&str, ua:&str)->Result<Value,EcErr> {
        let Some(ev)=expected_version else { return Err(EcErr::new("gateway_connection_failed",2)); };
        let mut st=self.inner.lock();
        let Some(idx)=Self::find_gateway_idx(&st,id) else { return Err(EcErr::new("gateway_connection_failed",2)); };
        if st["GatewayConnections"][idx].get("version").and_then(ec_i).unwrap_or(0)!=ev{return Err(EcErr::new("gateway_connection_failed",2));}
        if let Some(arr)=st.get_mut("GatewayConnections").and_then(|v|v.as_array_mut()){arr.remove(idx);}
        EventCenterManager::audit_locked(&mut st,actor,ip,ua,"eventcenter.gateway_connection.delete","gateway_connection","success",Some(json!({"id":id})));
        self.persist_locked(&st);
        Ok(json!({"ret":0}))
    }
    pub async fn gateway_probe(&self, id:&str, body:&Value)->Result<Value,EcErr> {
        let existing={
            let st=self.inner.lock();
            if !id.is_empty() {
                let Some(idx)=Self::find_gateway_idx(&st,id) else { return Err(EcErr::new("gateway_connection_failed",2)); };
                let ex=st["GatewayConnections"][idx].clone();
                let ev=body.get("expectedVersion").and_then(ec_i).ok_or_else(||EcErr::new("gateway_connection_invalid",2))?;
                if ev as u64 != ex.get("version").and_then(|v|v.as_u64()).unwrap_or(0){return Err(EcErr::new("gateway_connection_invalid",2));}
                Some(ex)
            } else { None }
        };
        let conn=Self::gateway_mutation(body, existing.as_ref()).map_err(|_|EcErr::new("gateway_connection_invalid",2))?;
        let caps=self.gateway_capabilities(ec_s(&conn["url"]).as_str(), ec_s(&conn["username"]).as_str(), ec_s(&conn["password"]).as_str(), ec_s(&conn["senderName"]).as_str(), true).await
            .map_err(|_|EcErr::new("gateway_connection_failed",2))?;
        let channels=self.gateway_get_any(&conn,"/v1/push/channels",true).await.map_err(|_|EcErr::new("gateway_connection_failed",2))?;
        Ok(json!({"capabilities":caps,"result":channels,"ret":0}))
    }
    async fn gateway_get_any(&self, conn:&Value, suffix:&str, with_sender:bool)->Result<Value,String> {
        let target=join_url(ec_s(&conn["url"]).as_str(),suffix);
        let source_id=self.inner.lock().get("ReceiverSourceID").and_then(|v|v.as_str()).unwrap_or("").to_string();
        let client=reqwest::Client::builder().timeout(Duration::from_secs(5)).build().map_err(|e|e.to_string())?;
        let resp=client.get(&target).basic_auth(ec_s(&conn["username"]),Some(ec_s(&conn["password"])))
            .header("Content-Type","application/json")
            .header("lucky-push-name", if with_sender {ec_s(&conn["senderName"])} else {String::new()})
            .header("lucky-push-source",source_id).send().await.map_err(|e|e.to_string())?;
        if resp.status().as_u16()!=200{return Err("gateway request failed".into());}
        let body=resp.text().await.map_err(|e|e.to_string())?;
        serde_json::from_str(&body).map_err(|e|e.to_string())
    }
    async fn gateway_with_caps_and_get(&self, conn:&Value, suffix:&str, with_sender:bool)->Result<Value,String> {
        self.gateway_capabilities(ec_s(&conn["url"]).as_str(),ec_s(&conn["username"]).as_str(),ec_s(&conn["password"]).as_str(),ec_s(&conn["senderName"]).as_str(),false).await?;
        self.gateway_get_any(conn,suffix,with_sender).await
    }
    pub async fn gateway_directory(&self,id:&str,kind:&str,query:&[(String,String)])->Result<Value,EcErr> {
        let conn={
            let st=self.inner.lock();
            let Some(idx)=Self::find_gateway_idx(&st,id) else { return Err(EcErr::new("gateway_connection_failed",2)); };
            st["GatewayConnections"][idx].clone()
        };
        let suffix=match kind {
            "channels"=>"/v1/push/channels".to_string(),
            "formats"=>{
                let ch=query.iter().find(|(k,_)|k=="channelId").map(|(_,v)|v.trim().to_string()).unwrap_or_default();
                if ch.is_empty(){return Err(EcErr::new("invalid_request",1));}
                format!("/v1/push/channels/{}/formats",urlencoding(&ch))
            }
            _=>return Err(EcErr::new("invalid_request",1)),
        };
        let out=self.gateway_with_caps_and_get(&conn,&suffix,false).await.map_err(|_|EcErr::new("gateway_connection_failed",2))?;
        Ok(json!({"result":out,"ret":0}))
    }
    pub async fn gateway_receipt(&self,id:&str,receipt:&str,query:&[(String,String)])->Result<Value,EcErr> {
        let qe=query.iter().find(|(k,_)|k=="queueEpoch").map(|(_,v)|v.trim().to_string()).unwrap_or_default();
        let rid=query.iter().find(|(k,_)|k=="routeId").map(|(_,v)|v.trim().to_string()).unwrap_or_default();
        if qe.is_empty()||rid.is_empty(){return Err(EcErr::new("invalid_request",1));}
        let conn={
            let st=self.inner.lock();
            let Some(idx)=Self::find_gateway_idx(&st,id) else { return Err(EcErr::new("gateway_connection_failed",2)); };
            st["GatewayConnections"][idx].clone()
        };
        let suffix=format!("/v1/push/receipts/{}?queueEpoch={}&routeId={}",urlencoding(receipt),urlencoding(&qe),urlencoding(&rid));
        let out=self.gateway_with_caps_and_get(&conn,&suffix,false).await.map_err(|_|EcErr::new("gateway_connection_failed",2))?;
        Ok(json!({"result":out,"ret":0}))
    }
    pub fn gateway_test(&self, body:&Value)->Result<Value,EcErr> {
        let event_type=ec_s(&body["eventType"]);
        if !self.specs_by_type.contains_key(&event_type){return Err(EcErr::new("invalid_request",1));}
        let Some(step)=body.get("step").filter(|v|v.is_object()) else { return Err(EcErr::new("invalid_request",1)); };
        let gp=step.get("gatewayPush").filter(|v|v.is_object()).unwrap_or(step);
        if ec_s(&gp["peerId"]).is_empty(){return Err(EcErr::new("invalid_request",1));}
        if gp.get("destinations").and_then(|v|v.as_array()).map(|a|a.is_empty()).unwrap_or(true){return Err(EcErr::new("invalid_request",1));}
        Ok(json!({"queueEpoch":"","result":{"outcomes":[]},"routeId":"","ret":0}))
    }
}
fn urlencoding(s:&str)->String { url::form_urlencoded::byte_serialize(s.as_bytes()).collect() }
