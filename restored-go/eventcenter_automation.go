package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ecRuleValidationErr struct {
	code string
	step int
	msg  string
}

func (e *ecRuleValidationErr) Error() string { return e.code }

func ecInvalidRuleErr() *ecRuleValidationErr {
	return &ecRuleValidationErr{code: "invalid_automation_rule"}
}

func ecDeliveryDestErr(step int) *ecRuleValidationErr {
	return &ecRuleValidationErr{
		code: "automation_delivery_destination_invalid", step: step,
		msg: fmt.Sprintf("第 %d 步的通知渠道或接收对象无效。请刷新渠道列表并重新选择。", step),
	}
}

func (ec *ecManager) ecChannelExists(chID string) bool {
	if chID == "" || ec.mc == nil {
		return false
	}
	ec.mc.mu.Lock()
	defer ec.mc.mu.Unlock()
	return ec.mc.channelByID(chID) != nil
}

func (ec *ecManager) ecModuleActionDefinitionIDs() map[string]map[string]any {
	out := map[string]map[string]any{}
	if len(ec.moduleDefsRaw) == 0 {
		return out
	}
	var wrap struct {
		List []struct {
			Definition map[string]any `json:"definition"`
			Kind       string         `json:"kind"`
			Enabled    bool           `json:"enabled"`
		} `json:"list"`
	}
	if json.Unmarshal(ec.moduleDefsRaw, &wrap) != nil {
		return out
	}
	for _, it := range wrap.List {
		if id := ecString(it.Definition["id"]); id != "" {
			out[id] = it.Definition
		}
	}
	return out
}

func ecNormalizeModuleTargets(raw any) map[string]any {
	if m, ok := raw.(map[string]any); ok {
		return ecJSONCloneMap(m)
	}
	return map[string]any{}
}

func (ec *ecManager) ecNormalizeAutomationRuleLocked(body map[string]any, existing *ecAutomationRule, skipNameDup bool) (ecAutomationRule, *ecRuleValidationErr) {
	b, _ := json.Marshal(body)
	var rule ecAutomationRule
	if err := json.Unmarshal(b, &rule); err != nil {
		return rule, ecInvalidRuleErr()
	}
	rule.Name = strings.TrimSpace(rule.Name)
	if rule.Name == "" || len([]rune(rule.Name)) > 128 {
		return rule, ecInvalidRuleErr()
	}
	if !skipNameDup {
		for i := range ec.state.AutomationRules {
			r := &ec.state.AutomationRules[i]
			if existing != nil && r.ID == existing.ID {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(r.Name), rule.Name) {
				return rule, ecInvalidRuleErr()
			}
		}
	}
	if len(rule.EventTypes) == 0 {
		return rule, ecInvalidRuleErr()
	}
	for _, t := range rule.EventTypes {
		if ec.ecSpecFor(t) == nil {
			return rule, ecInvalidRuleErr()
		}
	}
	for _, t := range rule.ExcludedEventTypes {
		if ec.ecSpecFor(t) == nil {
			return rule, ecInvalidRuleErr()
		}
	}
	if rule.ExecutionMode != "serial" && rule.ExecutionMode != "parallel" {
		return rule, ecInvalidRuleErr()
	}
	if rule.MinimumSeverity != "" && !ecValidSeverity(rule.MinimumSeverity) {
		return rule, ecInvalidRuleErr()
	}
	if rule.RepeatInterval < 0 {
		return rule, ecInvalidRuleErr()
	}
	for _, lm := range rule.Labels {
		if strings.TrimSpace(lm.Key) == "" {
			return rule, ecInvalidRuleErr()
		}
	}
	validateWindows := func(ws []map[string]any) bool {
		if len(ws) > 64 {
			return false
		}
		for _, w := range ws {
			st, end := ecString(w["start"]), ecString(w["end"])
			if !ecValidHHMM(st) || !ecValidHHMM(end) {
				return false
			}
			if wdRaw, ok := w["weekdays"].([]any); ok {
				if len(wdRaw) > 7 {
					return false
				}
				for _, d := range wdRaw {
					n, ok := ecMapNumberInt64(map[string]any{"x": d}, "x")
					if !ok || n < 0 || n > 6 {
						return false
					}
				}
			}
		}
		return true
	}
	if !validateWindows(rule.QuietWindows) || !validateWindows(rule.MaintenanceWindows) {
		return rule, ecInvalidRuleErr()
	}
	if len(rule.Sources) == 0 {
		rule.Sources = nil
	}
	if len(rule.SubjectKeys) == 0 {
		rule.SubjectKeys = nil
	}
	if len(rule.ExcludedEventTypes) == 0 {
		rule.ExcludedEventTypes = nil
	}
	if len(rule.Objects) == 0 {
		rule.Objects = nil
	} else {
		for _, ob := range rule.Objects {
			if ecString(ob["eventType"]) == "" || ecString(ob["key"]) == "" {
				return rule, ecInvalidRuleErr()
			}
		}
	}
	if len(rule.Labels) == 0 {
		rule.Labels = nil
	}
	if len(rule.QuietWindows) == 0 {
		rule.QuietWindows = nil
	}
	if len(rule.MaintenanceWindows) == 0 {
		rule.MaintenanceWindows = nil
	}
	if len(rule.Accumulation) == 0 {
		rule.Accumulation = nil
	}
	rawSteps, ok := body["steps"].([]any)
	if !ok || len(rawSteps) == 0 {
		return rule, ecInvalidRuleErr()
	}
	moduleDefs := ec.ecModuleActionDefinitionIDs()
	newSteps := make([]map[string]any, 0, len(rawSteps))
	for idx, rs := range rawSteps {
		sm, ok := rs.(map[string]any)
		if !ok {
			return rule, ecInvalidRuleErr()
		}
		kind := ecString(sm["kind"])
		switch kind {
		case "deliveryPush":
			dm, ok := sm["deliveryPush"].(map[string]any)
			if !ok || dm == nil {
				return rule, ecInvalidRuleErr()
			}
			chID := ecString(dm["channelId"])
			if chID == "" {
				return rule, ecDeliveryDestErr(idx + 1)
			}
			locale := ecString(dm["locale"])
			if locale == "" {
				locale = "zh-CN"
			}
			if !ecAllowedLocale(locale) {
				return rule, ecDeliveryDestErr(idx + 1)
			}
			if !ec.ecChannelExists(chID) {
				return rule, ecDeliveryDestErr(idx + 1)
			}
			norm := map[string]any{"channelId": chID, "locale": locale}
			if rk := ecString(dm["recipientKey"]); rk != "" {
				norm["recipientKey"] = rk
			}
			if tgt, ok := dm["target"].(map[string]any); ok && len(tgt) > 0 {
				norm["target"] = ecJSONCloneMap(tgt)
			}
			if fp := ecString(dm["failurePolicy"]); fp != "" {
				norm["failurePolicy"] = fp
			}
			if prot, ok := dm["protected"].(bool); ok && prot {
				norm["protected"] = true
			}
			step := map[string]any{
				"kind":         "deliveryPush",
				"id":           "automation_step_" + randomHex(8),
				"deliveryPush": norm,
			}
			newSteps = append(newSteps, step)
		case "action":
			am, ok := sm["action"].(map[string]any)
			if !ok || am == nil {
				return rule, ecInvalidRuleErr()
			}
			localID := ecString(am["localActionId"])
			opID := ecString(am["operationId"])
			if localID == "" && opID == "" {
				return rule, ecInvalidRuleErr()
			}
			if localID != "" {
				if ec.ecFindActionLocked(localID) == nil {
					return rule, ecInvalidRuleErr()
				}
			}
			if opID != "" {
				if _, ok := moduleDefs[opID]; !ok {
					return rule, ecInvalidRuleErr()
				}
				hasTarget := false
				if m, ok := am["input"].(map[string]any); ok && len(m) > 0 {
					hasTarget = true
				}
				if m, ok := am["targetSelection"].(map[string]any); ok && len(m) > 0 {
					hasTarget = true
				}
				if t := ecString(am["moduleTargetId"]); t != "" {
					hasTarget = true
				}
				if t := ecString(am["targetId"]); t != "" {
					hasTarget = true
				}
				if !hasTarget {
					return rule, ecInvalidRuleErr()
				}
			}
			fp := ecString(am["failurePolicy"])
			if fp == "" {
				fp = "continue"
			}
			if fp != "continue" && fp != "stop" {
				return rule, ecInvalidRuleErr()
			}
			norm := map[string]any{"failurePolicy": fp}
			if localID != "" {
				norm["localActionId"] = localID
			}
			if opID != "" {
				norm["operationId"] = opID
			}
			for _, k := range []string{"input", "targetSelection", "moduleTargetId", "targetId"} {
				if v, exists := am[k]; exists {
					if m, ok := v.(map[string]any); ok {
						norm[k] = ecJSONCloneMap(m)
					} else {
						norm[k] = v
					}
				}
			}
			step := map[string]any{"kind": "action", "id": "automation_step_" + randomHex(8), "action": norm}
			newSteps = append(newSteps, step)
		case "gatewayPush":
			gm, ok := sm["gatewayPush"].(map[string]any)
			if !ok || gm == nil || len(gm) == 0 {
				return rule, ecInvalidRuleErr()
			}
			norm := ecJSONCloneMap(gm)
			if ecString(norm["peerId"]) == "" {
				return rule, ecInvalidRuleErr()
			}
			if dests, ok := norm["destinations"].([]any); !ok || len(dests) == 0 {
				return rule, ecInvalidRuleErr()
			}
			step := map[string]any{"kind": "gatewayPush", "id": "automation_step_" + randomHex(8), "gatewayPush": norm}
			newSteps = append(newSteps, step)
		case "ipFilterBan":
			im, ok := sm["ipFilterBan"].(map[string]any)
			if !ok || im == nil {
				return rule, ecInvalidRuleErr()
			}
			step := map[string]any{"kind": "ipFilterBan", "id": "automation_step_" + randomHex(8), "ipFilterBan": ecJSONCloneMap(im)}
			newSteps = append(newSteps, step)
		default:
			return rule, ecInvalidRuleErr()
		}
	}
	rule.Steps = newSteps
	return rule, nil
}

func ecWriteRuleValidationError(w http.ResponseWriter, verr *ecRuleValidationErr) {
	if verr == nil {
		ecErrorMsg(w, "invalid_automation_rule", 2)
		return
	}
	switch verr.code {
	case "automation_delivery_destination_invalid":
		ecWriteError(w, verr.code, 2, verr.msg, map[string]any{"step": verr.step})
	default:
		ecErrorMsg(w, "invalid_automation_rule", 2)
	}
}

func (ec *ecManager) handleAutomationRulesList(w http.ResponseWriter, r *http.Request) {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	list := make([]ecAutomationRule, len(ec.state.AutomationRules))
	copy(list, ec.state.AutomationRules)
	ecWriteJSON(w, 200, map[string]any{
		"capabilities": ec.ecCapabilitiesLocked(),
		"list":         list,
		"ret":          0,
		"timeZone":     "Asia/Shanghai",
	})
}

func (ec *ecManager) handleAutomationRuleGet(w http.ResponseWriter, r *http.Request, id string) {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	for i := range ec.state.AutomationRules {
		if ec.state.AutomationRules[i].ID == id {
			ecWriteJSON(w, 200, map[string]any{"automationRule": ec.state.AutomationRules[i], "ret": 0})
			return
		}
	}
	ecErrorMsg(w, "automation_rule_not_found", 1)
}

func (ec *ecManager) handleAutomationRuleCreate(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_automation_rule", 2)
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	rule, verr := ec.ecNormalizeAutomationRuleLocked(body, nil, false)
	if verr != nil {
		ec.ecAuditLocked(actor, ip, ua, "eventcenter.automation_rule.create", "automation_rule", "failed", map[string]any{"code": verr.code})
		ec.persistLocked()
		ecWriteRuleValidationError(w, verr)
		return
	}
	now := ecNowUTC()
	rule.ID = "automation_rule_" + randomHex(8)
	rule.Version = 1
	rule.CreatedAt = now
	rule.UpdatedAt = now
	ec.state.AutomationRules = append(ec.state.AutomationRules, rule)
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.automation_rule.create", "automation_rule", "success", map[string]any{"id": rule.ID})
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{"automationRule": rule, "ret": 0})
}

func (ec *ecManager) handleAutomationRuleUpdate(w http.ResponseWriter, r *http.Request, id, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_automation_rule", 2)
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	idx := -1
	for i := range ec.state.AutomationRules {
		if ec.state.AutomationRules[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		ecErrorMsg(w, "automation_rule_not_found", 1)
		return
	}
	existing := ec.state.AutomationRules[idx]
	ev, ok := ecMapNumberInt64(body, "expectedVersion")
	if !ok || uint64(ev) != existing.Version {
		ecErrorMsg(w, "automation_rule_version_conflict", 2)
		return
	}
	rule, verr := ec.ecNormalizeAutomationRuleLocked(body, &existing, false)
	if verr != nil {
		ec.ecAuditLocked(actor, ip, ua, "eventcenter.automation_rule.update", "automation_rule", "failed", map[string]any{"code": verr.code})
		ec.persistLocked()
		ecWriteRuleValidationError(w, verr)
		return
	}
	rule.ID = existing.ID
	rule.Version = existing.Version + 1
	rule.CreatedAt = existing.CreatedAt
	rule.UpdatedAt = ecNowUTC()
	ec.state.AutomationRules[idx] = rule
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.automation_rule.update", "automation_rule", "success", map[string]any{"id": id})
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{"automationRule": rule, "ret": 0})
}

func (ec *ecManager) handleAutomationRuleDelete(w http.ResponseWriter, r *http.Request, id, actor, ip, ua string) {
	evStr := r.URL.Query().Get("expectedVersion")
	ev, err := strconv.ParseUint(evStr, 10, 64)
	if err != nil {
		ecErrorMsg(w, "delete_automation_rule_failed", 2)
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	idx := -1
	for i := range ec.state.AutomationRules {
		if ec.state.AutomationRules[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 || ec.state.AutomationRules[idx].Version != ev {
		ecErrorMsg(w, "delete_automation_rule_failed", 2)
		return
	}
	ec.state.AutomationRules = append(ec.state.AutomationRules[:idx], ec.state.AutomationRules[idx+1:]...)
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.automation_rule.delete", "automation_rule", "success", map[string]any{"id": id})
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{"ret": 0})
}

func (ec *ecManager) ecRuleReasonsLocked(eventType, source, severity, subjectKey string, labels map[string]string, payload map[string]any, automationObject map[string]any, rule *ecAutomationRule, procMode string, test bool) []map[string]any {
	if !rule.Enabled {
		return []map[string]any{{"code": "route_disabled"}}
	}
	if len(rule.EventTypes) > 0 && !ecContains(rule.EventTypes, eventType) {
		return []map[string]any{{"code": "event_type_mismatch", "field": "eventType", "value": eventType}}
	}
	if ecContains(rule.ExcludedEventTypes, eventType) {
		return []map[string]any{{"code": "event_type_excluded", "field": "eventType", "value": eventType}}
	}
	if procMode == "record" {
		return []map[string]any{{"code": "event_type_record_only", "field": "eventType", "value": eventType}}
	}
	if procMode != "automate" && test {
		return []map[string]any{{"code": "event_type_disabled", "field": "eventType", "value": eventType}}
	}
	if len(rule.Sources) > 0 && !ecContains(rule.Sources, source) {
		return []map[string]any{{"code": "source_mismatch", "field": "source", "value": source}}
	}
	if len(rule.SubjectKeys) > 0 && !ecContains(rule.SubjectKeys, subjectKey) {
		return []map[string]any{{"code": "subject_mismatch", "field": "subjectKey"}}
	}
	if len(rule.Objects) > 0 {
		matchedObj := false
		for _, ob := range rule.Objects {
			if ecString(ob["eventType"]) != "" && ecString(ob["eventType"]) != eventType {
				continue
			}
			key := ecString(ob["key"])
			if automationObject != nil && ecString(automationObject["key"]) == key {
				matchedObj = true
				break
			}
		}
		if !matchedObj {
			return []map[string]any{{"code": "object_mismatch", "field": "object"}}
		}
	}
	for _, lm := range rule.Labels {
		if labels == nil || labels[lm.Key] != lm.Value {
			return []map[string]any{{"code": "label_mismatch", "field": lm.Key}}
		}
	}
	if rule.MinimumSeverity != "" && ecSeverityRank(severity) < ecSeverityRank(rule.MinimumSeverity) {
		return []map[string]any{{"code": "severity_below_minimum", "field": "severity", "value": severity}}
	}
	nowLocal := time.Now().In(ecLocationCST())
	if ecWindowsActive(rule.QuietWindows, nowLocal) {
		return []map[string]any{{"code": "quiet_window"}}
	}
	if ecWindowsActive(rule.MaintenanceWindows, nowLocal) {
		return []map[string]any{{"code": "maintenance_window"}}
	}
	return []map[string]any{{"code": "matched"}}
}

func ecValidHHMM(s string) bool {
	if len(s) != 5 || s[2] != ':' {
		return false
	}
	hh, err1 := strconv.Atoi(s[:2])
	mm, err2 := strconv.Atoi(s[3:])
	return err1 == nil && err2 == nil && hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59
}

func ecLocationCST() *time.Location {
	if loc, err := time.LoadLocation("Asia/Shanghai"); err == nil {
		return loc
	}
	return time.FixedZone("CST", 8*3600)
}

func ecWindowsActive(windows []map[string]any, now time.Time) bool {
	if len(windows) == 0 {
		return false
	}
	wd := int(now.Weekday())
	mins := now.Hour()*60 + now.Minute()
	for _, w := range windows {
		start, end := ecString(w["start"]), ecString(w["end"])
		if !ecValidHHMM(start) || !ecValidHHMM(end) {
			continue
		}
		if wds, ok := w["weekdays"].([]any); ok && len(wds) > 0 {
			found := false
			for _, d := range wds {
				if n, ok := ecMapNumberInt64(map[string]any{"x": d}, "x"); ok && int(n) == wd {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		sh := int(start[0]-'0')*10 + int(start[1]-'0')
		sm := int(start[3]-'0')*10 + int(start[4]-'0')
		eh := int(end[0]-'0')*10 + int(end[1]-'0')
		em := int(end[3]-'0')*10 + int(end[4]-'0')
		sMin, eMin := sh*60+sm, eh*60+em
		if sMin == eMin {
			return true
		}
		if sMin < eMin {
			if mins >= sMin && mins < eMin {
				return true
			}
		} else {
			if mins >= sMin || mins < eMin {
				return true
			}
		}
	}
	return false
}

func (ec *ecManager) ecRuleMatches(ev *ecEvent, rule *ecAutomationRule) bool {
	if ev == nil || rule == nil {
		return false
	}
	reasons := ec.ecRuleReasonsLocked(ev.Type, ev.Source, ev.Severity, ev.SubjectKey, ev.Labels, ev.Payload, ev.AutomationObject, rule, "automate", false)
	code := ecString(reasons[0]["code"])
	return len(reasons) == 1 && (code == "matched" || code == "quiet_window" || code == "maintenance_window")
}

func (ec *ecManager) handleAutomationRuleTestMatch(w http.ResponseWriter, r *http.Request) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_event", 2)
		return
	}
	eventID := ecString(body["eventId"])
	evMap, hasEvent := body["event"].(map[string]any)
	var eventType, severity, source, subjectKey string
	var labels map[string]string
	var payload map[string]any
	var autoObj map[string]any
	ec.mu.Lock()
	if eventID != "" {
		ev := ec.ecFindEventLocked(eventID)
		if ev == nil {
			ec.mu.Unlock()
			ecErrorMsg(w, "invalid_event_id", 1)
			return
		}
		eventType = ev.Type
		severity = ev.Severity
		source = ev.Source
		subjectKey = ev.SubjectKey
		labels = map[string]string{}
		for k, v := range ev.Labels {
			labels[k] = v
		}
		payload = ecClonePayload(ev.Payload)
		autoObj = ecClonePayload(ev.AutomationObject)
	} else {
		if !hasEvent || evMap == nil {
			ec.mu.Unlock()
			ecErrorMsg(w, "invalid_event", 2)
			return
		}
		eventType = ecString(evMap["eventType"])
		severity = ecString(evMap["severity"])
		source = ecString(evMap["source"])
		subjectKey = ecString(evMap["subjectKey"])
		labels = map[string]string{}
		if lm, ok := evMap["labels"].(map[string]any); ok {
			for k, v := range lm {
				if s, ok := v.(string); ok {
					labels[k] = s
				}
			}
		}
		payload, _ = evMap["payload"].(map[string]any)
		autoObj, _ = evMap["automationObject"].(map[string]any)
	}
	spec := ec.ecSpecFor(eventType)
	if spec == nil {
		ec.mu.Unlock()
		ecErrorMsg(w, "invalid_event", 2)
		return
	}
	if severity == "" {
		severity = spec.DefaultSeverity
	}
	if !ecValidSeverity(severity) {
		ec.mu.Unlock()
		ecErrorMsg(w, "invalid_event", 2)
		return
	}
	if source == "" {
		source = spec.Source
	}
	var rule ecAutomationRule
	if ruleRaw, exists := body["rule"]; exists && ruleRaw != nil {
		ruleBody, ok := ruleRaw.(map[string]any)
		if !ok || ruleBody == nil {
			ec.mu.Unlock()
			ecErrorMsg(w, "invalid_automation_rule", 2)
			return
		}
		var verr *ecRuleValidationErr
		rule, verr = ec.ecNormalizeAutomationRuleLocked(ruleBody, nil, true)
		if verr != nil {
			ec.mu.Unlock()
			ecWriteRuleValidationError(w, verr)
			return
		}
	} else {
		rule = ecAutomationRule{Enabled: false}
	}
	proc, ok := ec.state.Processors[eventType]
	mode := proc.Mode
	if !ok || mode == "" {
		mode = "disabled"
	}
	reasons := ec.ecRuleReasonsLocked(eventType, source, severity, subjectKey, labels, payload, autoObj, &rule, mode, true)
	reasonCode := ""
	if len(reasons) == 1 {
		reasonCode = ecString(reasons[0]["code"])
	}
	matched := reasonCode == "matched" || reasonCode == "quiet_window" || reasonCode == "maintenance_window"
	suppressed := reasonCode == "quiet_window" || reasonCode == "maintenance_window"
	now := ecNowUTC()
	match := map[string]any{
		"ruleId": "automation_rule_preview", "matched": matched,
		"quietUntil": "0001-01-01T00:00:00Z", "reasons": reasons,
	}
	if suppressed {
		match["suppressed"] = true
		if reasonCode == "quiet_window" {
			match["quiet"] = true
		} else {
			match["maintenance"] = true
		}
	}
	resp := map[string]any{
		"evaluatedAt": ecFormatCST(now),
		"result":      map[string]any{"matches": []map[string]any{match}},
		"ret":         0, "timeZone": "Asia/Shanghai",
	}
	if matched && !suppressed {
		steps := make([]map[string]any, 0, len(rule.Steps))
		for i, st := range rule.Steps {
			steps = append(steps, map[string]any{"index": i + 1, "kind": ecString(st["kind"]), "state": "ready"})
		}
		resp["steps"] = steps
	}
	ec.mu.Unlock()
	ecWriteJSON(w, 200, resp)
}

func (ec *ecManager) handleAutomationObjects(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for k, vals := range q {
		if k != "type" || len(vals) > 1 {
			ecErrorMsg(w, "invalid_request", 1)
			return
		}
	}
	typ := q.Get("type")
	spec := ec.ecSpecFor(typ)
	if typ == "" || spec == nil || spec.AutomationObjectKind == "" {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	ec.mu.Lock()
	list := []map[string]any{}
	for _, ev := range ec.state.Events {
		if ev.Type != typ || ev.AutomationObject == nil {
			continue
		}
		list = append(list, ev.AutomationObject)
	}
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"list": list, "ret": 0})
}

// ------------------------- automation runtime -------------------------

func ecCloneAutomationRule(r ecAutomationRule) ecAutomationRule {
	b, _ := json.Marshal(r)
	var out ecAutomationRule
	_ = json.Unmarshal(b, &out)
	if out.Steps == nil {
		out.Steps = []map[string]any{}
	}
	return out
}

func (ec *ecManager) ecRunAutomations(ev ecEvent, rules []ecAutomationRule) {
	for _, rule := range rules {
		ec.ecRunAutomationRule(ev, ecCloneAutomationRule(rule))
	}
}

func (ec *ecManager) ecRunAutomationRule(ev ecEvent, rule ecAutomationRule) {
	steps := rule.Steps
	if len(steps) == 0 {
		return
	}
	if rule.ExecutionMode == "parallel" {
		var wg sync.WaitGroup
		for i := range steps {
			wg.Add(1)
			idx := i
			go func() {
				defer wg.Done()
				ec.ecRunAutomationStep(ev, rule, steps[idx], idx, len(steps))
			}()
		}
		wg.Wait()
		return
	}
	for i, st := range steps {
		_, stop := ec.ecRunAutomationStep(ev, rule, st, i, len(steps))
		if stop {
			break
		}
	}
}

func (ec *ecManager) ecUpdateEventTraceLocked(eventID, ruleID, stepID, deliveryID, invocationID string) {
	for i := range ec.state.Events {
		if ec.state.Events[i].ID == eventID {
			ec.ecRecordTraceLocked(&ec.state.Events[i], ruleID, stepID, deliveryID, invocationID)
			break
		}
	}
}

func (ec *ecManager) ecRunAutomationStep(ev ecEvent, rule ecAutomationRule, step map[string]any, idx, total int) (bool, bool) {
	kind := ecString(step["kind"])
	stepID := ecString(step["id"])
	switch kind {
	case "deliveryPush":
		dm := ecMapStringAny(step["deliveryPush"])
		chID := ecString(dm["channelId"])
		locale := ecString(dm["locale"])
		recipientKey := ecString(dm["recipientKey"])
		failurePolicy := ecString(dm["failurePolicy"])
		ec.mu.Lock()
		deliveryID := ec.ecNextDeliveryIDLocked()
		ec.ecUpdateEventTraceLocked(ev.ID, rule.ID, stepID, deliveryID, "")
		ec.mu.Unlock()
		start := ecNowUTC()
		previews, _, ok := ec.ecPrepareDestinations(ev.Type, ev.Payload, ecEventMeta(&ev), []ecDestination{{ChannelID: chID, Locale: locale, RecipientKey: recipientKey}})
		var res mcDispatchResult
		code := ""
		if !ok || len(previews) == 0 {
			res = mcDispatchResult{Success: false, ErrorKind: "prepare_failed", Message: "prepare failed"}
			code = "delivery_prepare_failed"
		} else {
			res = ec.ecDeliverPrepared(chID, ev.Type, previews[0], "automation", false)
			if !res.Success {
				code = res.ErrorKind
				if code == "" {
					code = "delivery_failed"
				}
			}
		}
		end := ecNowUTC()
		status := "succeeded"
		if !res.Success {
			status = "failed"
		}
		dur := end.Sub(start).Milliseconds()
		ec.mu.Lock()
		ex := ecExecution{
			EventID: ev.ID, StepKind: "deliveryPush", AutomationRuleID: rule.ID, AutomationStepID: stepID,
			AutomationRuleVersion: strconv.FormatUint(rule.Version, 10), DeliveryID: deliveryID,
			Status: status, Code: code, Attempt: 1, RecordedAt: end,
			StartedAt: &start, FinishedAt: &end, DurationMS: &dur, Legacy: false,
		}
		ec.ecAddExecutionLocked(ex)
		ec.persistLocked()
		ec.mu.Unlock()
		failed := !res.Success
		stop := failed && failurePolicy == "stop"
		return failed, stop
	case "action":
		am := ecMapStringAny(step["action"])
		localID := ecString(am["localActionId"])
		opID := ecString(am["operationId"])
		failurePolicy := ecString(am["failurePolicy"])
		if failurePolicy == "" {
			failurePolicy = "continue"
		}
		start := ecNowUTC()
		if opID != "" && localID == "" {
			// module action execution is unsupported in restored runtime
			end := ecNowUTC()
			dur := end.Sub(start).Milliseconds()
			ec.mu.Lock()
			ex := ecExecution{
				EventID: ev.ID, AutomationRuleID: rule.ID, AutomationStepID: stepID,
				AutomationRuleVersion: strconv.FormatUint(rule.Version, 10), OperationID: opID,
				Status: "failed", Code: "module_action_unsupported", Attempt: 1, RecordedAt: end,
				StartedAt: &start, FinishedAt: &end, DurationMS: &dur, Legacy: false,
			}
			ec.ecAddExecutionLocked(ex)
			ec.ecUpdateEventTraceLocked(ev.ID, rule.ID, stepID, "", "")
			ec.persistLocked()
			ec.mu.Unlock()
			return true, failurePolicy == "stop"
		}
		intentID := "event_actions_" + randomHex(16)
		ec.mu.Lock()
		inst := ec.ecFindActionLocked(localID)
		var instCopy ecActionInstance
		var secretVals map[string]string
		var actionName string
		if inst != nil {
			instCopy = *inst
			if inst.Config != nil {
				instCopy.Config = ecJSONCloneMap(inst.Config)
			}
			sv := ec.state.LocalActions.SecretValues[localID]
			secretVals = map[string]string{}
			for k, v := range sv {
				secretVals[k] = v
			}
			actionName = inst.Name
		}
		now := ecNowUTC()
		item := ecOutboxItem{
			ID: intentID, EventID: ev.ID, EventType: ev.Type,
			AutomationRuleID: rule.ID, AutomationStepID: stepID, StepKind: "action",
			LocalActionID: localID, StepIndex: idx, StepCount: total, Attempt: 1,
			State: "pending", Version: 1, CreatedAt: now, UpdatedAt: now,
			ExpiresAt: now.Add(7 * 24 * time.Hour),
		}
		ec.state.Outbox = append(ec.state.Outbox, item)
		ec.persistLocked()
		ec.mu.Unlock()

		invID := "invocation_" + ev.ID + "_" + randomHex(8)
		var result ecActionResult
		if inst == nil {
			result = ecActionResult{
				InvocationID: invID, Status: "failed", SummaryKey: "eventcenter.actions.failed",
				ErrorCode: "action_instance_not_found", Output: map[string]any{}, Diagnostics: map[string]any{},
				StartedAt: start, FinishedAt: ecNowUTC(),
			}
		} else {
			_, rt, perr := ec.ecParseActionConfig(instCopy.TypeID, instCopy.Config, secretVals, instCopy.EventType)
			if perr != nil {
				result = ecActionResult{
					InvocationID: invID, Status: "failed", SummaryKey: "eventcenter.actions." + instCopy.TypeID + ".failed",
					ErrorCode: "action_draft_invalid", Output: map[string]any{}, Diagnostics: map[string]any{},
					StartedAt: start, FinishedAt: ecNowUTC(),
				}
			} else {
				result = ec.ecExecuteActionRuntime(instCopy.TypeID, rt, secretVals, ec.ecEventMap(&ev), invID)
			}
		}
		end := ecNowUTC()
		dur := end.Sub(start).Milliseconds()
		ec.mu.Lock()
		outIdx := -1
		for i := range ec.state.Outbox {
			if ec.state.Outbox[i].ID == intentID {
				outIdx = i
				break
			}
		}
		execCode := result.ErrorCode
		outboxState := "abandoned"
		outboxCode := "executor_failed"
		if result.ErrorCode == "action_outcome_unknown" {
			outboxState = "blocked"
			outboxCode = "action_outcome_unknown"
			execCode = "action_outcome_unknown"
		} else if result.Status != "succeeded" {
			execCode = "executor_failed"
		}
		if result.Status == "succeeded" {
			if outIdx >= 0 {
				ec.state.Outbox = append(ec.state.Outbox[:outIdx], ec.state.Outbox[outIdx+1:]...)
			}
		} else if outIdx >= 0 {
			ec.state.Outbox[outIdx].State = outboxState
			ec.state.Outbox[outIdx].LastErrorCode = outboxCode
			ec.state.Outbox[outIdx].UpdatedAt = end
		}
		ex := ecExecution{
			EventID: ev.ID, AutomationRuleID: rule.ID, AutomationStepID: stepID,
			AutomationRuleVersion: strconv.FormatUint(rule.Version, 10),
			LocalActionID:         localID, ActionName: actionName, InvocationID: result.InvocationID,
			Status: result.Status, Code: execCode, Attempt: 1, RecordedAt: end,
			HTTPStatus: result.HTTPStatus, ExitCode: result.ExitCode,
			OutputSummary: result.OutputSummary, StartedAt: &start, FinishedAt: &end,
			DurationMS: &dur, Legacy: false,
		}
		if len(result.OutputSummary) > 4096 {
			ex.OutputSummary = result.OutputSummary[:4096]
			ex.OutputTruncated = true
		}
		ec.ecAddExecutionLocked(ex)
		ec.ecUpdateEventTraceLocked(ev.ID, rule.ID, stepID, "", result.InvocationID)
		ec.persistLocked()
		ec.mu.Unlock()
		failed := result.Status != "succeeded"
		return failed, failed && failurePolicy == "stop"
	default:
		// gatewayPush / ipFilterBan and other steps are not executed by the restored runtime
		start := ecNowUTC()
		end := ecNowUTC()
		dur := int64(0)
		ec.mu.Lock()
		ex := ecExecution{
			EventID: ev.ID, StepKind: kind, AutomationRuleID: rule.ID, AutomationStepID: stepID,
			AutomationRuleVersion: strconv.FormatUint(rule.Version, 10),
			Status:                "failed", Code: "step_unsupported", Attempt: 1, RecordedAt: end,
			StartedAt: &start, FinishedAt: &end, DurationMS: &dur, Legacy: false,
		}
		ec.ecAddExecutionLocked(ex)
		ec.ecUpdateEventTraceLocked(ev.ID, rule.ID, stepID, "", "")
		ec.persistLocked()
		ec.mu.Unlock()
		return true, false
	}
}

// ------------------------- outbox -------------------------

func (ec *ecManager) handleActionOutboxList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	allowed := map[string]bool{"limit": true, "before": true, "intentId": true, "ruleId": true, "eventId": true, "stepId": true}
	for k, vals := range q {
		if !allowed[k] || len(vals) > 1 {
			ecErrorMsg(w, "invalid_request", 1)
			return
		}
	}
	limit := 50
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 200 {
			ecErrorMsg(w, "invalid_request", 1)
			return
		}
		limit = n
	}
	intentID := q.Get("intentId")
	before := q.Get("before")
	ruleFilter := q.Get("ruleId")
	eventFilter := q.Get("eventId")
	stepFilter := q.Get("stepId")
	ec.mu.Lock()
	defer ec.mu.Unlock()
	activeOutbox := make([]ecOutboxItem, 0, len(ec.state.Outbox))
	for _, it := range ec.state.Outbox {
		if it.State != "succeeded" {
			activeOutbox = append(activeOutbox, it)
		}
	}
	globalStats := ecStatsMapFromOutbox(activeOutbox)
	items := make([]ecOutboxItem, len(activeOutbox))
	copy(items, activeOutbox)
	// find before index (items are appended ascending)
	if before != "" {
		found := -1
		for i := range items {
			if items[i].ID == before {
				found = i
				break
			}
		}
		if found >= 0 {
			items = items[:found]
		} else {
			items = nil
		}
	}
	if ruleFilter != "" || eventFilter != "" || stepFilter != "" {
		filtered := make([]ecOutboxItem, 0, len(items))
		for _, it := range items {
			if ruleFilter != "" && it.AutomationRuleID != ruleFilter {
				continue
			}
			if eventFilter != "" && it.EventID != eventFilter {
				continue
			}
			if stepFilter != "" && it.AutomationStepID != stepFilter {
				continue
			}
			filtered = append(filtered, it)
		}
		items = filtered
	}
	var intentVal any = nil
	if intentID != "" {
		for i := range activeOutbox {
			if activeOutbox[i].ID == intentID {
				intentVal = ecOutboxToDTO(activeOutbox[i])
				break
			}
		}
	}
	// newest first (items are in ascending creation order)
	list := make([]map[string]any, 0)
	next := ""
	for i := len(items) - 1; i >= 0; i-- {
		if len(list) >= limit {
			next = items[i+1].ID
			break
		}
		list = append(list, ecOutboxToDTO(items[i]))
	}
	ecWriteJSON(w, 200, map[string]any{
		"globalStats": globalStats,
		"intent":      intentVal,
		"list":        list,
		"nextBefore":  next,
		"ret":         0,
		"ruleIssues":  nil,
		"stats":       globalStats,
	})
}

func (ec *ecManager) handleActionOutboxResolvePreview(w http.ResponseWriter, r *http.Request, id, actor string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	version, okV := ecMapNumberInt64(body, "expectedVersion")
	resolution := ecString(body["resolution"])
	if !okV || version <= 0 || (resolution != "mark_succeeded" && resolution != "abandon") {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	ec.mu.Lock()
	var item *ecOutboxItem
	for i := range ec.state.Outbox {
		if ec.state.Outbox[i].ID == id && ec.state.Outbox[i].State != "succeeded" {
			item = &ec.state.Outbox[i]
			break
		}
	}
	if item == nil {
		ec.mu.Unlock()
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	if uint64(version) != item.Version {
		ec.mu.Unlock()
		ecErrorMsg(w, "action_intent_conflict", 2)
		return
	}
	if item.State != "blocked" {
		ec.mu.Unlock()
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	token := randomHex(24)
	expires := ecNowUTC().Add(ecPreviewTTL)
	ec.outboxPreviews[token] = &ecOutboxPreview{Token: token, Expires: expires, IntentID: id, Version: uint64(version), Resolution: resolution}
	intent := ecOutboxToDTO(*item)
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{
		"expiresAt": expires, "intent": intent, "previewToken": token,
		"resolution": resolution, "resumeExpired": false, "ret": 0,
	})
}

func (ec *ecManager) handleActionOutboxResolve(w http.ResponseWriter, r *http.Request, id, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	version, okV := ecMapNumberInt64(body, "expectedVersion")
	resolution := ecString(body["resolution"])
	token := ecString(body["previewToken"])
	if !okV || version <= 0 || (resolution != "mark_succeeded" && resolution != "abandon") || token == "" {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	prev := ec.outboxPreviews[token]
	if prev == nil || ecNowUTC().After(prev.Expires) || prev.IntentID != id || prev.Version != uint64(version) || prev.Resolution != resolution {
		ecErrorMsg(w, "action_intent_preview_invalid", 2)
		return
	}
	idx := -1
	for i := range ec.state.Outbox {
		if ec.state.Outbox[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		ecErrorMsg(w, "action_intent_preview_invalid", 2)
		return
	}
	if ec.state.Outbox[idx].Version != uint64(version) || ec.state.Outbox[idx].State != "blocked" {
		ecErrorMsg(w, "action_intent_conflict", 2)
		return
	}
	delete(ec.outboxPreviews, token)
	if resolution == "mark_succeeded" {
		ec.state.Outbox[idx].State = "succeeded"
		ec.state.Outbox[idx].LastErrorCode = "operator_marked_succeeded"
	} else {
		ec.state.Outbox[idx].State = "abandoned"
		ec.state.Outbox[idx].LastErrorCode = "operator_abandoned"
	}
	ec.state.Outbox[idx].Version++
	ec.state.Outbox[idx].UpdatedAt = ecNowUTC()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.action_outbox.resolve", "action_outbox", "success", map[string]any{"intentId": id, "resolution": resolution})
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{"continued": false, "resolved": true, "resumeExpired": false, "ret": 0})
}
