package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (ec *ecManager) ecSpecFor(eventType string) *ecEventSpec {
	return ec.specsByType[eventType]
}

func ecNormalizeNames(spec *ecEventSpec, eventType string, descriptions bool) map[string]string {
	out := map[string]string{}
	for _, loc := range []string{"en-US", "zh-CN", "zh-TW"} {
		if spec != nil && descriptions {
			if d, ok := spec.Descriptions[loc]; ok && d != "" {
				out[loc] = d
				continue
			}
		}
		if spec != nil {
			if n, ok := spec.Names[loc]; ok && n != "" {
				out[loc] = n
				continue
			}
		}
		out[loc] = eventType
	}
	return out
}

func ecAuthMethodLabels(method string) (string, string, string) {
	switch method {
	case "password", "":
		return "Password", "密码", "密碼"
	case "oauth", "oidc":
		return "Third-party authorization (OAuth)", "第三方授权（OAuth）", "第三方授權（OAuth）"
	case "passkey":
		return "Passkey", "通行密钥", "通行密鑰"
	case "token":
		return "Token", "令牌", "權杖"
	}
	return method, method, method
}

func ecAuthProviderDisplay(payload map[string]any, loc string) (string, string) {
	provider := ecString(payload["authProvider"])
	name := ecString(payload["authProviderName"])
	base := provider
	switch strings.ToLower(provider) {
	case "github":
		base = "GitHub"
	case "google":
		base = "Google"
	case "oidc":
		base = "OIDC"
	case "wechat", "weixin":
		base = "WeChat"
	case "qq":
		base = "QQ"
	}
	if provider == "" {
		if name != "" {
			return name, name
		}
		switch loc {
		case "en-US":
			return "Third-party sign-in (unknown method)", "Third-party sign-in (unknown method)"
		case "zh-TW":
			return "第三方登入（方式未知）", "第三方登入（方式未知）"
		default:
			return "第三方登录（方式未知）", "第三方登录（方式未知）"
		}
	}
	if name != "" && base != "" {
		if strings.HasPrefix(loc, "en") {
			return name + " (" + base + ")", name + " (" + base + ")"
		}
		return name + "（" + base + "）", name + "（" + base + "）"
	}
	if base == "" {
		base = provider
	}
	return base, base
}

func ecReasonLabel(reason, loc string) string {
	switch reason {
	case "invalid_credentials":
		if loc == "zh-CN" {
			return "账号或密码错误"
		}
		if loc == "zh-TW" {
			return "帳號或密碼錯誤"
		}
		return "Invalid account or password"
	case "twofa_invalid":
		if loc == "zh-CN" {
			return "两步验证码错误"
		}
		if loc == "zh-TW" {
			return "兩步驗證碼錯誤"
		}
		return "Invalid two-factor code"
	case "account_disabled":
		if loc == "zh-CN" {
			return "账号已被禁用"
		}
		if loc == "zh-TW" {
			return "帳號已被停用"
		}
		return "Account disabled"
	}
	if reason == "" {
		return ""
	}
	return reason
}

func ecBoolLabel(v bool, loc string) string {
	if v {
		if loc == "en-US" {
			return "Yes"
		}
		return "是"
	}
	if loc == "en-US" {
		return "No"
	}
	return "否"
}

func ecDetailLabel(name, loc string) string {
	switch name {
	case "account":
		if loc == "zh-CN" {
			return "账号"
		}
		if loc == "zh-TW" {
			return "帳號"
		}
		return "Account"
	case "authMethod":
		if loc == "zh-CN" {
			return "认证方式"
		}
		if loc == "zh-TW" {
			return "驗證方式"
		}
		return "Authentication"
	case "mfaRequired":
		if loc == "zh-CN" {
			return "需要二次验证"
		}
		if loc == "zh-TW" {
			return "需要二次驗證"
		}
		return "MFA required"
	case "mfaProvided":
		if loc == "zh-CN" {
			return "已提交二次验证信息"
		}
		if loc == "zh-TW" {
			return "已提交二次驗證資訊"
		}
		return "MFA response submitted"
	case "reason":
		if loc == "zh-CN" {
			return "失败原因"
		}
		if loc == "zh-TW" {
			return "失敗原因"
		}
		return "Reason"
	case "sourceIP":
		if loc == "zh-CN" {
			return "来源 IP"
		}
		if loc == "zh-TW" {
			return "來源 IP"
		}
		return "Source IP"
	case "sourceIPLocation":
		if loc == "zh-CN" {
			return "来源 IP 归属地"
		}
		if loc == "zh-TW" {
			return "來源 IP 歸屬地"
		}
		return "Source IP location"
	case "authProvider":
		if loc == "zh-CN" {
			return "第三方登录提供方"
		}
		if loc == "zh-TW" {
			return "第三方登入提供方"
		}
		return "Sign-in provider"
	case "authProviderName":
		if loc == "zh-CN" {
			return "提供方显示名"
		}
		if loc == "zh-TW" {
			return "提供方顯示名稱"
		}
		return "Provider display name"
	case "userAgent":
		if loc == "zh-CN" {
			return "客户端"
		}
		if loc == "zh-TW" {
			return "用戶端"
		}
		return "User agent"
	}
	return name
}

func ecGenericDetailValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		return x.String()
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func (ec *ecManager) ecBuildPresentation(ev *ecEvent) {
	spec := ec.ecSpecFor(ev.Type)
	if ev.Names == nil || len(ev.Names) == 0 {
		ev.Names = ecNormalizeNames(spec, ev.Type, false)
	}
	if ev.Type == "auth.login_failed" || ev.Type == "auth.login_succeeded" {
		method := ecString(ev.Payload["authMethod"])
		if method == "" {
			method = "password"
		}
		mpEn, mpZh, mpTw := ecAuthMethodLabels(method)
		service := map[string]string{"en-US": mpEn, "zh-CN": mpZh, "zh-TW": mpTw}
		if method == "oauth" || method == "oidc" {
			for _, loc := range []string{"en-US", "zh-CN", "zh-TW"} {
				disp, _ := ecAuthProviderDisplay(ev.Payload, loc)
				service[loc] = disp
			}
		}
		titlePrefix := map[string]string{"en-US": "Admin console", "zh-CN": "管理后台", "zh-TW": "管理後台"}
		titleSuffix := map[string]string{"en-US": "Sign-in failed", "zh-CN": "登录失败", "zh-TW": "登入失敗"}
		if ev.Type == "auth.login_succeeded" {
			titleSuffix = map[string]string{"en-US": "Sign-in succeeded", "zh-CN": "登录成功", "zh-TW": "登入成功"}
		}
		ev.Titles = map[string]string{}
		for _, loc := range []string{"en-US", "zh-CN", "zh-TW"} {
			ev.Titles[loc] = titlePrefix[loc] + " · " + service[loc] + " · " + titleSuffix[loc]
		}
		account := ecString(ev.Payload["account"])
		reason := ecString(ev.Payload["reason"])
		sourceIP := ecString(ev.Payload["sourceIP"])
		location := ecString(ev.Payload["sourceIPLocation"])
		sum := map[string]string{}
		for _, loc := range []string{"en-US", "zh-CN", "zh-TW"} {
			title := ev.Titles[loc]
			parts := []string{title}
			if account != "" {
				if loc == "en-US" {
					parts = append(parts, "Account "+account)
				} else if loc == "zh-TW" {
					parts = append(parts, "帳號 "+account)
				} else {
					parts = append(parts, "账号 "+account)
				}
			}
			if !(ev.Type == "auth.login_succeeded" && reason == "success") {
				rl := ecReasonLabel(reason, loc)
				if rl != "" {
					parts = append(parts, rl)
				}
			}
			if sourceIP != "" {
				ipPart := sourceIP
				if location != "" {
					ipPart += " (" + location + ")"
				}
				if loc == "en-US" {
					parts = append(parts, "Source IP: "+ipPart)
				} else if loc == "zh-TW" {
					parts = append(parts, "來源 IP: "+ipPart)
				} else {
					parts = append(parts, "来源 IP: "+ipPart)
				}
			}
			sum[loc] = strings.Join(parts, " · ")
		}
		ev.Summaries = sum
		details := map[string][]ecDetailField{}
		for _, loc := range []string{"en-US", "zh-CN", "zh-TW"} {
			fields := []ecDetailField{}
			if account != "" {
				fields = append(fields, ecDetailField{Name: "account", Label: ecDetailLabel("account", loc), Value: account})
			}
			if _, ok := ev.Payload["authMethod"]; ok {
				lbl := mpEn
				if loc == "zh-CN" {
					lbl = mpZh
				} else if loc == "zh-TW" {
					lbl = mpTw
				}
				fields = append(fields, ecDetailField{Name: "authMethod", Label: ecDetailLabel("authMethod", loc), Value: lbl})
			}
			if disp, _ := ecAuthProviderDisplay(ev.Payload, loc); ecString(ev.Payload["authProvider"]) != "" {
				fields = append(fields, ecDetailField{Name: "authProvider", Label: ecDetailLabel("authProvider", loc), Value: disp})
			}
			if v, ok := ev.Payload["mfaRequired"].(bool); ok {
				fields = append(fields, ecDetailField{Name: "mfaRequired", Label: ecDetailLabel("mfaRequired", loc), Value: ecBoolLabel(v, loc)})
			}
			if v, ok := ev.Payload["mfaProvided"].(bool); ok {
				fields = append(fields, ecDetailField{Name: "mfaProvided", Label: ecDetailLabel("mfaProvided", loc), Value: ecBoolLabel(v, loc)})
			}
			if reason != "" && !(ev.Type == "auth.login_succeeded" && reason == "success") {
				fields = append(fields, ecDetailField{Name: "reason", Label: ecDetailLabel("reason", loc), Value: ecReasonLabel(reason, loc)})
			}
			if sourceIP != "" {
				fields = append(fields, ecDetailField{Name: "sourceIP", Label: ecDetailLabel("sourceIP", loc), Value: sourceIP})
			}
			if location != "" {
				fields = append(fields, ecDetailField{Name: "sourceIPLocation", Label: ecDetailLabel("sourceIPLocation", loc), Value: location})
			}
			details[loc] = fields
		}
		ev.Details = details
		return
	}
	names := ecNormalizeNames(spec, ev.Type, false)
	descs := ecNormalizeNames(spec, ev.Type, true)
	titles := map[string]string{}
	summaries := map[string]string{}
	for _, loc := range []string{"en-US", "zh-CN", "zh-TW"} {
		titles[loc] = names[loc]
		if descs[loc] != "" && descs[loc] != ev.Type {
			summaries[loc] = names[loc] + " · " + descs[loc]
		} else {
			summaries[loc] = names[loc]
		}
	}
	ev.Titles = titles
	ev.Summaries = summaries
	keys := make([]string, 0, len(ev.Payload))
	for k := range ev.Payload {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	details := map[string][]ecDetailField{}
	for _, loc := range []string{"en-US", "zh-CN", "zh-TW"} {
		fields := make([]ecDetailField, 0, len(keys))
		for _, k := range keys {
			fields = append(fields, ecDetailField{Name: k, Label: k, Value: ecGenericDetailValue(ev.Payload[k])})
		}
		details[loc] = fields
	}
	ev.Details = details
}

func (ec *ecManager) ecEventDTO(ev *ecEvent, full bool, withTrace bool) map[string]any {
	out := map[string]any{
		"seq":           strconv.FormatUint(ev.Seq, 10),
		"id":            ev.ID,
		"type":          ev.Type,
		"source":        ev.Source,
		"schemaVersion": ev.SchemaVersion,
		"class":         ev.Class,
		"severity":      ev.Severity,
		"subjectKey":    ev.SubjectKey,
		"occurredAt":    ev.OccurredAt,
		"receivedAt":    ev.ReceivedAt,
	}
	if len(ev.Labels) > 0 {
		out["labels"] = ev.Labels
	}
	if ev.RelatedFaultID != "" {
		out["relatedFaultId"] = ev.RelatedFaultID
	}
	if ev.LoginGroupKey != "" {
		out["loginGroupKey"] = ev.LoginGroupKey
	}
	if full {
		if ev.Payload == nil {
			out["payload"] = map[string]any{}
		} else {
			out["payload"] = ev.Payload
		}
	}
	if ev.Names != nil {
		out["names"] = ev.Names
	}
	if ev.Titles != nil {
		out["titles"] = ev.Titles
	}
	if ev.Summaries != nil {
		out["summaries"] = ev.Summaries
	}
	if full && ev.Details != nil {
		out["details"] = ev.Details
	}
	if ev.AutomationObject != nil {
		out["automationObject"] = ev.AutomationObject
	}
	if len(ev.AutomationLabels) > 0 {
		out["automationLabels"] = ev.AutomationLabels
	}
	_ = withTrace
	return out
}

func (ec *ecManager) ecEventMap(ev *ecEvent) map[string]any {
	labels := map[string]any{}
	for k, v := range ev.Labels {
		labels[k] = v
	}
	payload := map[string]any{}
	for k, v := range ev.Payload {
		payload[k] = v
	}
	return map[string]any{
		"id":            ev.ID,
		"seq":           strconv.FormatUint(ev.Seq, 10),
		"type":          ev.Type,
		"source":        ev.Source,
		"schemaVersion": ev.SchemaVersion,
		"class":         ev.Class,
		"severity":      ev.Severity,
		"subjectKey":    ev.SubjectKey,
		"occurredAt":    ev.OccurredAt.Format(time.RFC3339Nano),
		"receivedAt":    ev.ReceivedAt.Format(time.RFC3339Nano),
		"labels":        labels,
		"payload":       payload,
	}
}

func (ec *ecManager) ecFindEventLocked(id string) *ecEvent {
	for i := range ec.state.Events {
		if ec.state.Events[i].ID == id {
			return &ec.state.Events[i]
		}
	}
	return nil
}

func (ec *ecManager) ecEventPendingLocked(eventID string) bool {
	for _, it := range ec.state.Outbox {
		if it.EventID == eventID && (it.State == "pending" || it.State == "processing" || it.State == "retry_wait" || it.State == "retryWait") {
			return true
		}
	}
	return false
}

func (ec *ecManager) ecNextDeliveryIDLocked() string {
	ec.state.DeliverySeq++
	return fmt.Sprintf("dl_%s_%d", ec.state.DeliveryPrefix, ec.state.DeliverySeq)
}

func (ec *ecManager) ecAddExecutionLocked(ex ecExecution) *ecExecution {
	ec.state.StoreSeq++
	seq := ec.state.StoreSeq
	ex.ID = fmt.Sprintf("au_%s_%d", ec.state.Prefix, seq)
	ex.Seq = strconv.FormatUint(seq, 10)
	if ex.RecordedAt.IsZero() {
		ex.RecordedAt = ecNowUTC()
	}
	ec.state.Executions = append(ec.state.Executions, ex)
	return &ec.state.Executions[len(ec.state.Executions)-1]
}

func (ec *ecManager) ecAuditLocked(actor, ip, ua, action, resourceType, outcome string, data map[string]any) {
	if outcome == "" {
		outcome = "success"
	}
	now := ecNowUTC()
	ec.state.StoreSeq++
	seq := ec.state.StoreSeq
	rec := ecAuditRecord{
		Seq:          strconv.FormatUint(seq, 10),
		ID:           fmt.Sprintf("au_%s_%d", ec.state.Prefix, seq),
		CreatedAt:    now,
		UpdatedAt:    now,
		Actor:        actor,
		IP:           ip,
		UserAgent:    ua,
		Action:       action,
		ActionKey:    action,
		ResourceKey:  "eventcenter." + resourceType,
		ResourceType: resourceType,
		Outcome:      outcome,
		Data:         data,
	}
	if actor == "" {
		rec.Actor = "system"
	}
	ec.state.AuditRecords = append(ec.state.AuditRecords, rec)
}

func (ec *ecManager) ecRecordTraceLocked(ev *ecEvent, ruleID, stepID, deliveryID, invocationID string) {
	if ev == nil {
		return
	}
	ev.TraceRuleIDs = ecUniqueAppend(ev.TraceRuleIDs, ruleID)
	ev.TraceStepIDs = ecUniqueAppend(ev.TraceStepIDs, stepID)
	ev.TraceDeliveryIDs = ecUniqueAppend(ev.TraceDeliveryIDs, deliveryID)
	ev.TraceInvocations = ecUniqueAppend(ev.TraceInvocations, invocationID)
}

func (ec *ecManager) ecTrimEventsLocked() {
	ret := ec.state.Retention
	if len(ec.state.Events) == 0 {
		return
	}
	now := ecNowUTC()
	keep := make([]ecEvent, 0, len(ec.state.Events))
	for _, ev := range ec.state.Events {
		if ret.Events.MaxAge > 0 && now.Sub(ev.OccurredAt) > time.Duration(ret.Events.MaxAge) && !ec.ecEventPendingLocked(ev.ID) {
			continue
		}
		keep = append(keep, ev)
	}
	if ret.Events.MaxCount > 0 && int64(len(keep)) > ret.Events.MaxCount {
		// remove oldest first, preserving pending events
		excess := int64(len(keep)) - ret.Events.MaxCount
		out := make([]ecEvent, 0, len(keep))
		for _, ev := range keep {
			if excess > 0 && !ec.ecEventPendingLocked(ev.ID) {
				excess--
				continue
			}
			out = append(out, ev)
		}
		keep = out
	}
	ec.state.Events = keep
}

func (ec *ecManager) ecEventPayload(ev *ecEvent) (map[string]any, map[string]any) {
	if ev == nil {
		return map[string]any{}, map[string]any{}
	}
	return ev.Payload, ecEventMeta(ev)
}

// ecIngestEvent stores a real event and triggers automation when configured.
func (ec *ecManager) ecIngestEvent(eventType, source string, schemaVersion int, class, severity, subjectKey string, occurredAt, receivedAt time.Time, labels map[string]string, payload map[string]any) *ecEvent {
	ec.mu.Lock()
	if !ec.state.Master.Enabled {
		ec.mu.Unlock()
		return nil
	}
	proc, ok := ec.state.Processors[eventType]
	mode := proc.Mode
	if !ok || mode == "" {
		mode = "disabled"
	}
	if mode == "disabled" {
		ec.state.Stats.Rejected++
		ec.mu.Unlock()
		return nil
	}
	spec := ec.ecSpecFor(eventType)
	if spec != nil {
		if source == "" {
			source = spec.Source
		}
		if schemaVersion == 0 {
			schemaVersion = spec.SchemaVersion
		}
		if class == "" {
			class = spec.Class
		}
		if severity == "" {
			severity = spec.DefaultSeverity
		}
	}
	if occurredAt.IsZero() {
		occurredAt = ecNowUTC()
	}
	if receivedAt.IsZero() {
		receivedAt = ecNowUTC()
	}
	ec.state.EventSeq++
	seq := ec.state.EventSeq
	ev := ecEvent{
		Seq:           seq,
		ID:            fmt.Sprintf("ev_%s_%d", ec.state.Prefix, seq),
		Type:          eventType,
		Source:        source,
		SchemaVersion: schemaVersion,
		Class:         class,
		Severity:      severity,
		SubjectKey:    subjectKey,
		OccurredAt:    occurredAt.UTC(),
		ReceivedAt:    receivedAt.UTC(),
		Labels:        labels,
		Payload:       payload,
	}
	ec.ecBuildPresentation(&ev)
	ec.state.Events = append(ec.state.Events, ev)
	ec.state.Stats.Accepted++
	ec.state.Stats.StoredEvents++
	ec.ecTrimEventsLocked()
	// copy event & matching rules for background automation
	stored := ev
	var matchRules []ecAutomationRule
	if mode == "automate" {
		for _, rule := range ec.state.AutomationRules {
			if ec.ecRuleMatches(&ev, &rule) {
				matchRules = append(matchRules, rule)
			}
		}
	}
	ec.persistLocked()
	ec.mu.Unlock()
	if mode == "automate" && len(matchRules) > 0 {
		go ec.ecRunAutomations(stored, matchRules)
	}
	return &stored
}

func (ec *ecManager) ecRemoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil {
		return host
	}
	if s := strings.TrimSpace(r.RemoteAddr); s != "" {
		return s
	}
	return "127.0.0.1"
}

func (s *Server) ecLoginFailed(r *http.Request, account string) {
	if s.ec == nil {
		return
	}
	ip := s.ec.ecRemoteIP(r)
	payload := map[string]any{
		"authMethod":  "password",
		"mfaProvided": false,
		"mfaRequired": false,
		"reason":      "invalid_credentials",
		"sourceIP":    ip,
		"userAgent":   r.UserAgent(),
	}
	now := ecNowUTC()
	s.ec.ecIngestEvent("auth.login_failed", "auth", 1, "aggregate", "warning", ip+":password", now, now, nil, payload)
}

func (s *Server) ecLoginSucceeded(r *http.Request, account string) {
	if s.ec == nil {
		return
	}
	ip := s.ec.ecRemoteIP(r)
	payload := map[string]any{
		"account":     account,
		"authMethod":  "password",
		"mfaProvided": false,
		"mfaRequired": false,
		"sourceIP":    ip,
		"userAgent":   r.UserAgent(),
	}
	now := ecNowUTC()
	ev := s.ec.ecIngestEvent("auth.login_succeeded", "auth", 1, "occurrence", "info", ip+":password:[redacted]", now, now, nil, payload)
	if ev != nil {
		groupKey := ecSHA256Hex([]byte(account + "|" + ip + "|password"))[:32]
		s.ec.mu.Lock()
		if found := s.ec.ecFindEventLocked(ev.ID); found != nil {
			found.LoginGroupKey = groupKey
			s.ec.persistLocked()
		}
		s.ec.mu.Unlock()
	}
}

func (ec *ecManager) ecValidatePayload(spec *ecEventSpec, payload map[string]any) error {
	if spec == nil {
		return fmt.Errorf("unknown event")
	}
	vars := map[string]ecSpecVariable{}
	for _, v := range spec.Variables {
		vars[v.Name] = v
	}
	for k, val := range payload {
		v, ok := vars[k]
		if !ok {
			return fmt.Errorf("unknown field %s", k)
		}
		if val == nil {
			if v.Required && !v.Nullable {
				return fmt.Errorf("field %s required", k)
			}
			continue
		}
		switch v.Type {
		case "string", "time":
			s, ok := val.(string)
			if !ok {
				return fmt.Errorf("field %s must be string", k)
			}
			if v.MaxLength > 0 && len(s) > v.MaxLength {
				return fmt.Errorf("field %s too long", k)
			}
		case "boolean":
			if _, ok := val.(bool); !ok {
				return fmt.Errorf("field %s must be boolean", k)
			}
		case "number":
			if _, ok := val.(float64); !ok {
				if _, ok2 := val.(json.Number); !ok2 {
					if _, ok3 := val.(int); !ok3 {
						return fmt.Errorf("field %s must be number", k)
					}
				}
			}
		case "array":
			if _, ok := val.([]any); !ok {
				return fmt.Errorf("field %s must be array", k)
			}
		}
	}
	return nil
}

func ecClonePayload(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		switch x := v.(type) {
		case map[string]any:
			out[k] = ecClonePayload(x)
		case []any:
			b, _ := json.Marshal(x)
			var cp []any
			_ = json.Unmarshal(b, &cp)
			out[k] = cp
		default:
			out[k] = v
		}
	}
	return out
}

func ecPayloadFromInput(v any) (map[string]any, bool) {
	if v == nil {
		return nil, false
	}
	switch x := v.(type) {
	case map[string]any:
		return x, true
	case string:
		// Official rejects non-object payload (including base64 strings)
		return nil, false
	}
	return nil, false
}

func (ec *ecManager) ecBuildEvent(seq uint64, id, eventType, source string, schemaVersion int, class, severity, subjectKey string, occurredAt, receivedAt time.Time, labels map[string]string, payload map[string]any) ecEvent {
	ev := ecEvent{
		Seq: seq, ID: id, Type: eventType, Source: source, SchemaVersion: schemaVersion,
		Class: class, Severity: severity, SubjectKey: subjectKey,
		OccurredAt: occurredAt.UTC(), ReceivedAt: receivedAt.UTC(),
		Labels: labels, Payload: payload,
	}
	ec.ecBuildPresentation(&ev)
	return ev
}

func (ec *ecManager) ecTestEventEnvelope(eventType, example string, payloadInput map[string]any, severity, subjectKey string, labels map[string]string, occurredAt time.Time) (ecEvent, string, int, string) {
	spec := ec.ecSpecFor(eventType)
	if spec == nil {
		return ecEvent{}, "invalid_event", 2, ecErrorMessage("invalid_event")
	}
	if example == "" {
		if _, ok := spec.ExamplePayloads["default"]; ok {
			example = "default"
		} else {
			keys := make([]string, 0, len(spec.ExamplePayloads))
			for k := range spec.ExamplePayloads {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			if len(keys) > 0 {
				example = keys[0]
			}
		}
	}
	exPayload, ok := spec.ExamplePayloads[example]
	if !ok && payloadInput == nil {
		return ecEvent{}, "invalid_event", 2, ecErrorMessage("invalid_event")
	}
	var payload map[string]any
	if payloadInput != nil {
		payload = ecClonePayload(payloadInput)
	} else {
		payload = ecClonePayload(exPayload)
	}
	if err := ec.ecValidatePayload(spec, payload); err != nil {
		return ecEvent{}, "invalid_event", 3, ecErrorMessage("invalid_event")
	}
	if severity == "" {
		severity = spec.DefaultSeverity
	}
	if severity == "" {
		severity = "info"
	}
	if !ecValidSeverity(severity) {
		return ecEvent{}, "invalid_event", 3, ecErrorMessage("invalid_event")
	}
	now := ecNowUTC()
	occ := now
	if !occurredAt.IsZero() {
		occ = occurredAt.UTC()
	}
	ev := ec.ecBuildEvent(0, "test_"+randomHex(12), eventType, spec.Source, spec.SchemaVersion, spec.Class, severity, subjectKey, occ, now, labels, payload)
	return ev, "", 0, ""
}

func (ec *ecManager) ecEditorSample(eventType, sampleId string) (map[string]any, bool) {
	spec := ec.ecSpecFor(eventType)
	if spec == nil || sampleId == "" {
		return nil, false
	}
	ids := ec.sampleIDs[eventType]
	if len(ids) > 0 {
		if !ids[sampleId] {
			return nil, false
		}
	} else if sampleId != "standard" {
		return nil, false
	}
	var payload map[string]any
	if eventType == "auth.login_failed" {
		payload = map[string]any{
			"account":          "sample-user",
			"authMethod":       "oauth",
			"authProvider":     "github",
			"mfaProvided":      true,
			"mfaRequired":      true,
			"reason":           "twofa_invalid",
			"sourceIP":         "203.0.113.8",
			"sourceIPLocation": "Example region · Example ISP",
			"userAgent":        "Example browser",
		}
		switch sampleId {
		case "oidc":
			payload["authProvider"] = "oidc"
			payload["authProviderName"] = "Company SSO"
		case "password":
			payload["authMethod"] = "password"
			payload["authProvider"] = nil
		case "optional_empty":
			payload = map[string]any{
				"account": nil, "authMethod": "oauth", "authProvider": nil,
				"mfaProvided": false, "mfaRequired": false, "reason": "twofa_invalid", "userAgent": nil,
			}
		case "special_text":
			payload["userAgent"] = "<script>alert(1)</script> & **text** {{.account}}"
		}
	} else {
		ex := spec.ExamplePayloads["default"]
		if ex == nil {
			for _, v := range spec.ExamplePayloads {
				ex = v
				break
			}
		}
		payload = ecClonePayload(ex)
	}
	now := ecNowUTC()
	ev := map[string]any{
		"class":         spec.Class,
		"id":            "sample-" + eventType + "-" + sampleId,
		"labels":        map[string]any{},
		"occurredAt":    now,
		"payload":       payload,
		"receivedAt":    now,
		"schemaVersion": spec.SchemaVersion,
		"severity":      spec.DefaultSeverity,
		"source":        spec.Source,
		"subjectKey":    "",
		"type":          eventType,
	}
	return map[string]any{"event": ev}, true
}

func ecExtractEventFromSample(sample map[string]any) (map[string]any, bool) {
	if sample == nil {
		return nil, false
	}
	ev, ok := sample["event"].(map[string]any)
	if !ok || ev == nil {
		return nil, false
	}
	if ecString(ev["type"]) == "" || ecString(ev["id"]) == "" {
		return nil, false
	}
	payload, ok := ev["payload"].(map[string]any)
	if !ok {
		return nil, false
	}
	// ensure timestamps parse and required envelope kinds are well-formed
	for _, k := range []string{"occurredAt", "receivedAt"} {
		s := ecString(ev[k])
		if s == "" {
			return nil, false
		}
		if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
			if _, err2 := time.Parse(time.RFC3339, s); err2 != nil {
				return nil, false
			}
		}
	}
	if _, ok := ev["schemaVersion"]; !ok {
		return nil, false
	}
	_ = payload
	return ev, true
}

func ecBase64Maybe(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}
