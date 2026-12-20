package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func ecAllowedLocale(loc string) bool {
	if loc == "" {
		return true
	}
	l := strings.ToLower(strings.TrimSpace(loc))
	switch l {
	case "en-us", "zh-cn", "zh-tw", "en", "zh", "zh-hans", "zh-hant":
		return true
	}
	return false
}

func (ec *ecManager) ecPrepareDestinations(eventType string, payload, meta map[string]any, dests []ecDestination) ([]ecPreparedPreview, string, bool) {
	ec.mu.Lock()
	instanceName := ec.state.InstanceName
	ec.mu.Unlock()
	if ec.mc == nil {
		return nil, "message channels unavailable", false
	}
	ec.mc.mu.Lock()
	defer ec.mc.mu.Unlock()
	out := make([]ecPreparedPreview, 0, len(dests))
	for _, d := range dests {
		if !ecAllowedLocale(d.Locale) {
			return nil, "invalid locale", false
		}
		ch := ec.mc.channelByID(d.ChannelID)
		if ch == nil {
			return nil, "channel not found", false
		}
		p, err := ec.ecRenderPrepared(ch, eventType, payload, meta, d.Locale, instanceName, d.RecipientKey)
		if err != nil {
			return nil, err.Error(), false
		}
		out = append(out, p)
	}
	return out, "", true
}

func (ec *ecManager) handleEventsList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	allowed := map[string]bool{"limit": true, "beforeSeq": true, "type": true, "source": true, "severity": true, "minimumSeverity": true, "subjectKey": true, "from": true, "to": true}
	for k, vals := range q {
		if !allowed[k] || len(vals) > 1 {
			ecErrorMsg(w, "invalid_query", 1)
			return
		}
	}
	limit := 50
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 500 {
			ecErrorMsg(w, "invalid_query", 1)
			return
		}
		limit = n
	}
	var before uint64
	hasBefore := false
	if s := q.Get("beforeSeq"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			ecErrorMsg(w, "invalid_query", 1)
			return
		}
		before = n
		hasBefore = true
	}
	sev := q.Get("severity")
	if sev != "" && !ecValidSeverity(sev) {
		ecErrorMsg(w, "invalid_query", 1)
		return
	}
	minSev := q.Get("minimumSeverity")
	if minSev != "" && !ecValidSeverity(minSev) {
		ecErrorMsg(w, "invalid_query", 1)
		return
	}
	var fromT, toT time.Time
	if s := q.Get("from"); s != "" {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			t, err = time.Parse(time.RFC3339, s)
		}
		if err != nil {
			ecErrorMsg(w, "invalid_query", 1)
			return
		}
		fromT = t
	}
	if s := q.Get("to"); s != "" {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			t, err = time.Parse(time.RFC3339, s)
		}
		if err != nil {
			ecErrorMsg(w, "invalid_query", 1)
			return
		}
		toT = t
	}
	typ := q.Get("type")
	source := q.Get("source")
	subjectKey := q.Get("subjectKey")
	ec.mu.Lock()
	defer ec.mu.Unlock()
	watermark := "0"
	if len(ec.state.Events) > 0 {
		maxSeq := uint64(0)
		for _, ev := range ec.state.Events {
			if ev.Seq > maxSeq {
				maxSeq = ev.Seq
			}
		}
		if maxSeq > 0 {
			watermark = strconv.FormatUint(maxSeq, 10)
		}
	}
	cursor := map[string]any{"generation": ec.state.Generation, "watermark": watermark}
	filtered := make([]ecEvent, 0)
	for i := len(ec.state.Events) - 1; i >= 0; i-- {
		ev := ec.state.Events[i]
		if hasBefore && ev.Seq >= before {
			continue
		}
		if typ != "" && ev.Type != typ {
			continue
		}
		if source != "" && ev.Source != source {
			continue
		}
		if sev != "" && ev.Severity != sev {
			continue
		}
		if minSev != "" && ecSeverityRank(ev.Severity) < ecSeverityRank(minSev) {
			continue
		}
		if subjectKey != "" && ev.SubjectKey != subjectKey {
			continue
		}
		if !fromT.IsZero() && ev.OccurredAt.Before(fromT) {
			continue
		}
		if !toT.IsZero() && ev.OccurredAt.After(toT) {
			continue
		}
		filtered = append(filtered, ev)
	}
	next := ""
	if len(filtered) > limit {
		next = strconv.FormatUint(filtered[limit-1].Seq, 10)
		filtered = filtered[:limit]
	}
	list := make([]map[string]any, 0, len(filtered))
	for i := range filtered {
		list = append(list, ec.ecEventDTO(&filtered[i], true, false))
	}
	ecWriteJSON(w, 200, map[string]any{"cursor": cursor, "list": list, "nextBeforeSeq": next, "ret": 0})
}

func (ec *ecManager) handleEventsMarker(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for k, vals := range q {
		if (k != "afterSeq" && k != "type") || len(vals) > 1 {
			ecErrorMsg(w, "invalid_query", 1)
			return
		}
	}
	afterStr, ok := q["afterSeq"]
	if !ok || len(afterStr) == 0 || afterStr[0] == "" {
		ecErrorMsg(w, "invalid_query", 1)
		return
	}
	after, err := strconv.ParseUint(afterStr[0], 10, 64)
	if err != nil {
		ecErrorMsg(w, "invalid_query", 1)
		return
	}
	typ := q.Get("type")
	ec.mu.Lock()
	defer ec.mu.Unlock()
	maxSeq := uint64(0)
	for _, ev := range ec.state.Events {
		if ev.Seq > maxSeq {
			maxSeq = ev.Seq
		}
	}
	watermark := "0"
	if maxSeq > 0 {
		watermark = strconv.FormatUint(maxSeq, 10)
	}
	var count uint64
	var newest uint64
	for _, ev := range ec.state.Events {
		if ev.Seq <= after {
			continue
		}
		if typ != "" && ev.Type != typ {
			continue
		}
		count++
		if ev.Seq > newest {
			newest = ev.Seq
		}
	}
	newestStr := ""
	if newest > 0 {
		newestStr = strconv.FormatUint(newest, 10)
	}
	ecWriteJSON(w, 200, map[string]any{
		"cursor":    map[string]any{"generation": ec.state.Generation, "watermark": watermark},
		"newCount":  strconv.FormatUint(count, 10),
		"newestSeq": newestStr,
		"ret":       0,
	})
}

func (ec *ecManager) handleEventDetail(w http.ResponseWriter, r *http.Request, id string) {
	ec.mu.Lock()
	ev := ec.ecFindEventLocked(id)
	if ev == nil {
		ec.mu.Unlock()
		ecErrorMsg(w, "invalid_event_id", 1)
		return
	}
	dto := ec.ecEventDTO(ev, true, false)
	trace := map[string]any{
		"automationRuleIds": ecSortedUniqueStrings(ev.TraceRuleIDs),
		"automationStepIds": ecSortedUniqueStrings(ev.TraceStepIDs),
		"deliveryIds":       ecSortedUniqueStrings(ev.TraceDeliveryIDs),
		"invocationIds":     ecSortedUniqueStrings(ev.TraceInvocations),
	}
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"event": dto, "ret": 0, "trace": trace})
}

func (ec *ecManager) parseExecutionsQuery(r *http.Request) (int, uint64, string, string, string, bool, bool) {
	q := r.URL.Query()
	allowed := map[string]bool{"limit": true, "beforeSeq": true, "ruleId": true, "stepId": true, "issues": true, "eventId": true}
	for k, vals := range q {
		if !allowed[k] || len(vals) > 1 {
			return 0, 0, "", "", "", false, false
		}
	}
	limit := 30
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 200 {
			return 0, 0, "", "", "", false, false
		}
		limit = n
	}
	var before uint64
	if s := q.Get("beforeSeq"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return 0, 0, "", "", "", false, false
		}
		before = n
	}
	issues := false
	if s := q.Get("issues"); s != "" {
		switch strings.ToLower(s) {
		case "1", "true", "yes":
			issues = true
		case "0", "false", "no":
		default:
			return 0, 0, "", "", "", false, false
		}
	}
	return limit, before, q.Get("ruleId"), q.Get("stepId"), q.Get("eventId"), issues, true
}

func (ec *ecManager) handleEventActionExecutions(w http.ResponseWriter, r *http.Request, id string) {
	limit, before, ruleID, stepID, _, issues, ok := ec.parseExecutionsQuery(r)
	if !ok {
		ecErrorMsg(w, "invalid_query", 1)
		return
	}
	if limit == 30 && r.URL.Query().Get("limit") == "" {
		limit = 20
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	if ec.ecFindEventLocked(id) == nil {
		ecErrorMsg(w, "invalid_event_id", 1)
		return
	}
	filtered := make([]ecExecution, 0)
	for i := len(ec.state.Executions) - 1; i >= 0; i-- {
		ex := ec.state.Executions[i]
		if ex.EventID != id {
			continue
		}
		if before > 0 {
			if seq, err := strconv.ParseUint(ex.Seq, 10, 64); err != nil || seq >= before {
				continue
			}
		}
		if ruleID != "" && ex.AutomationRuleID != ruleID {
			continue
		}
		if stepID != "" && ex.AutomationStepID != stepID {
			continue
		}
		if issues && ex.Status != "failed" && ex.Code == "" {
			continue
		}
		filtered = append(filtered, ex)
	}
	next := ""
	if len(filtered) > limit {
		next = filtered[limit-1].Seq
		filtered = filtered[:limit]
	}
	list := make([]map[string]any, 0, len(filtered))
	for _, ex := range filtered {
		list = append(list, ecExecutionToDTO(ex))
	}
	ecWriteJSON(w, 200, map[string]any{"list": list, "nextBeforeSeq": next, "ret": 0})
}

func (ec *ecManager) handleAutomationExecutions(w http.ResponseWriter, r *http.Request, eventID string) {
	limit, before, ruleID, stepID, qEventID, issues, ok := ec.parseExecutionsQuery(r)
	if !ok {
		ecErrorMsg(w, "invalid_query", 1)
		return
	}
	if eventID == "" {
		eventID = qEventID
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	filtered := make([]ecExecution, 0)
	for i := len(ec.state.Executions) - 1; i >= 0; i-- {
		ex := ec.state.Executions[i]
		if eventID != "" && ex.EventID != eventID {
			continue
		}
		if before > 0 {
			if seq, err := strconv.ParseUint(ex.Seq, 10, 64); err != nil || seq >= before {
				continue
			}
		}
		if ruleID != "" && ex.AutomationRuleID != ruleID {
			continue
		}
		if stepID != "" && ex.AutomationStepID != stepID {
			continue
		}
		if issues && ex.Status != "failed" && ex.Code == "" {
			continue
		}
		filtered = append(filtered, ex)
	}
	next := ""
	if len(filtered) > limit {
		next = filtered[limit-1].Seq
		filtered = filtered[:limit]
	}
	list := make([]map[string]any, 0, len(filtered))
	for _, ex := range filtered {
		list = append(list, ecExecutionToDTO(ex))
	}
	ecWriteJSON(w, 200, map[string]any{"list": list, "nextBeforeSeq": next, "ret": 0})
}

func (ec *ecManager) handleEventDeleteOne(w http.ResponseWriter, r *http.Request, id, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		body = map[string]any{}
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	ev := ec.ecFindEventLocked(id)
	if ev == nil {
		ecErrorMsg(w, "invalid_event_id", 1)
		return
	}
	if ecString(body["confirm"]) != id {
		ecErrorMsg(w, "confirmation_required", 2)
		return
	}
	for i := range ec.state.Events {
		if ec.state.Events[i].ID == id {
			ec.state.Events = append(ec.state.Events[:i], ec.state.Events[i+1:]...)
			break
		}
	}
	ec.state.Generation = ecNewGeneration()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.event.delete", "event", "success", map[string]any{"eventId": id})
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{"ret": 0})
}

func (ec *ecManager) handleEventsDeleteSelected(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	ids, ok := ecStringSlice(body["ids"])
	if !ok || len(ids) == 0 {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	if ecString(body["confirm"]) != "DELETE SELECTED EVENTS" {
		ecErrorMsg(w, "confirmation_required", 2)
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	deleted := []string{}
	missing := []string{}
	pending := []string{}
	remove := map[string]bool{}
	for _, id := range ids {
		ev := ec.ecFindEventLocked(id)
		if ev == nil {
			missing = append(missing, id)
			continue
		}
		remove[id] = true
		deleted = append(deleted, id)
	}
	if len(remove) > 0 {
		kept := make([]ecEvent, 0, len(ec.state.Events))
		for _, ev := range ec.state.Events {
			if remove[ev.ID] {
				continue
			}
			kept = append(kept, ev)
		}
		ec.state.Events = kept
	}
	ec.state.Generation = ecNewGeneration()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.event.delete", "event", "success", map[string]any{"deletedIds": deleted, "missingIds": missing, "pendingIds": pending})
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{"deletedIds": deleted, "missingIds": missing, "pendingIds": pending, "ret": 0})
}

func (ec *ecManager) handleEventSend(w http.ResponseWriter, r *http.Request, id, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	ec.mu.Lock()
	ev := ec.ecFindEventLocked(id)
	if ev == nil {
		ec.mu.Unlock()
		ecErrorMsg(w, "invalid_event_id", 1)
		return
	}
	evCopy := *ev
	evCopy.Payload = ecClonePayload(ev.Payload)
	evCopy.Labels = ecCopyStringMap(ev.Labels)
	ec.mu.Unlock()
	dests, ok := ecParseDestinations(body["destinations"])
	if !ok || len(dests) == 0 {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	previews, _, ok := ec.ecPrepareDestinations(evCopy.Type, evCopy.Payload, ecEventMeta(&evCopy), dests)
	if !ok {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	receipts := make([]map[string]any, 0, len(dests))
	for i, d := range dests {
		res := ec.ecDeliverPrepared(d.ChannelID, evCopy.Type, previews[i], "event_manual_send", false)
		ec.mu.Lock()
		deliveryID := ec.ecNextDeliveryIDLocked()
		if mev := ec.ecFindEventLocked(id); mev != nil {
			ec.ecRecordTraceLocked(mev, "", "", deliveryID, "")
		}
		ec.mu.Unlock()
		receipts = append(receipts, map[string]any{
			"channelId":  d.ChannelID,
			"deliveryId": deliveryID,
			"acceptedAt": ecNowUTC(),
		})
		_ = res
	}
	ec.mu.Lock()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.event.send", "event", "success", map[string]any{"eventId": id})
	ec.persistLocked()
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"receipts": receipts, "ret": 0})
}

func ecParseDestinations(v any) ([]ecDestination, bool) {
	if v == nil {
		return nil, false
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]ecDestination, 0, len(arr))
	for _, it := range arr {
		m, ok := it.(map[string]any)
		if !ok {
			return nil, false
		}
		d := ecDestination{
			ChannelID:     ecString(m["channelId"]),
			RecipientKey:  ecString(m["recipientKey"]),
			Locale:        ecString(m["locale"]),
			FailurePolicy: ecString(m["failurePolicy"]),
		}
		if d.ChannelID == "" {
			return nil, false
		}
		out = append(out, d)
	}
	return out, true
}

// ------------------------- cleanup -------------------------

func ecCleanupRequestValid(body map[string]any) (bool, []string, int) {
	days, ok := ecMapNumberInt64(body, "days")
	if !ok || days <= 0 {
		return false, nil, 0
	}
	allTypes, _ := body["allTypes"].(bool)
	typesRaw := body["types"]
	var types []string
	if typesRaw != nil {
		arr, ok := ecStringSlice(typesRaw)
		if !ok {
			return false, nil, 0
		}
		types = arr
	}
	if allTypes {
		return true, nil, int(days)
	}
	if len(types) == 0 {
		return false, nil, 0
	}
	return true, types, int(days)
}

func (ec *ecManager) ecCleanupCountsLocked(types []string, allTypes bool, cutoff time.Time) (map[string]map[string]int, int) {
	all := map[string]map[string]int{}
	typeSet := map[string]bool{}
	for _, t := range types {
		typeSet[t] = true
	}
	for _, ev := range ec.state.Events {
		if !allTypes && !typeSet[ev.Type] {
			continue
		}
		if ev.OccurredAt.After(cutoff) {
			continue
		}
		if all[ev.Type] == nil {
			all[ev.Type] = map[string]int{"deletable": 0, "pending": 0}
		}
		if ec.ecEventPendingLocked(ev.ID) {
			all[ev.Type]["pending"]++
		} else {
			all[ev.Type]["deletable"]++
		}
	}
	total := 0
	for _, c := range all {
		total += c["deletable"]
	}
	return all, total
}

func (ec *ecManager) handleCleanupPreview(w http.ResponseWriter, r *http.Request) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	ok, types, days := ecCleanupRequestValid(body)
	if !ok {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	allTypes, _ := body["allTypes"].(bool)
	now := ecNowUTC()
	cutoff := now.Add(-time.Duration(days) * 24 * time.Hour).UTC().Truncate(time.Second)
	ec.mu.Lock()
	defer ec.mu.Unlock()
	counts, total := ec.ecCleanupCountsLocked(types, allTypes, cutoff)
	typeList := []map[string]any{}
	var targets []string
	if !allTypes {
		for _, t := range types {
			c := counts[t]
			del, pend := 0, 0
			if c != nil {
				del, pend = c["deletable"], c["pending"]
			}
			typeList = append(typeList, map[string]any{"type": t, "deletable": del, "pending": pend})
		}
	} else {
		typeList = []map[string]any{}
	}
	if total > 0 {
		for _, ev := range ec.state.Events {
			if ev.OccurredAt.After(cutoff) {
				continue
			}
			if !allTypes && !ecContains(types, ev.Type) {
				continue
			}
			if ec.ecEventPendingLocked(ev.ID) {
				continue
			}
			targets = append(targets, ev.ID)
		}
	}
	resp := map[string]any{"cutoff": cutoff, "deletable": total, "types": typeList, "ret": 0}
	if len(targets) > 0 {
		id := "cleanup_" + randomHex(8)
		ec.cleanupPreviews[id] = &ecCleanupPreview{ID: id, Expires: ecNowUTC().Add(10 * time.Minute), EventIDs: targets, Types: types}
		resp["id"] = id
	}
	ecWriteJSON(w, 200, resp)
}

func (ec *ecManager) ecCleanupStatusLocked(id string) *ecCleanupJob {
	if j, ok := ec.state.CleanupJobs[id]; ok && j != nil {
		return j
	}
	return nil
}

func (ec *ecManager) handleCleanupByTypeStart(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "confirmation_required", 1)
		return
	}
	if ecString(body["confirm"]) != "DELETE OLD EVENTS" {
		ecErrorMsg(w, "confirmation_required", 1)
		return
	}
	id := ecString(body["id"])
	ec.mu.Lock()
	prev, ok := ec.cleanupPreviews[id]
	if !ok || prev == nil || ecNowUTC().After(prev.Expires) {
		ec.mu.Unlock()
		ecErrorMsg(w, "event_cleanup_preview_expired", 2)
		return
	}
	delete(ec.cleanupPreviews, id)
	job := &ecCleanupJob{ID: id, State: "running", Total: len(prev.EventIDs)}
	ec.state.CleanupJobs[id] = job
	targetSet := map[string]bool{}
	for _, eid := range prev.EventIDs {
		targetSet[eid] = true
	}
	kept := make([]ecEvent, 0, len(ec.state.Events))
	for _, ev := range ec.state.Events {
		if !targetSet[ev.ID] {
			kept = append(kept, ev)
			continue
		}
		if ec.ecEventPendingLocked(ev.ID) {
			job.Skipped++
			kept = append(kept, ev)
			continue
		}
		job.Deleted++
	}
	ec.state.Events = kept
	job.State = "completed"
	ec.state.Generation = ecNewGeneration()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.event.cleanup", "event", "success", map[string]any{"id": id, "deleted": job.Deleted})
	ec.persistLocked()
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"job": job, "ret": 0})
}

func (ec *ecManager) handleCleanupByTypeStatus(w http.ResponseWriter, r *http.Request, id string) {
	ec.mu.Lock()
	job := ec.ecCleanupStatusLocked(id)
	ec.mu.Unlock()
	if job == nil {
		ecErrorMsg(w, "event_cleanup_not_started", 2)
		return
	}
	ecWriteJSON(w, 200, map[string]any{"job": job, "ret": 0})
}

func (ec *ecManager) handleEventsCleanupLegacy(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	if ecString(body["confirm"]) != "DELETE EVENTS" {
		ecErrorMsg(w, "confirmation_required", 2)
		return
	}
	batchSize, ok := ecMapNumberInt64(body, "batchSize")
	if !ok || batchSize <= 0 || batchSize > 100000 {
		ecErrorMsg(w, "invalid_batch_size", 3)
		return
	}
	valid, types, days := ecCleanupRequestValid(body)
	if !valid {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	allTypes, _ := body["allTypes"].(bool)
	cutoff := ecNowUTC().Add(-time.Duration(days) * 24 * time.Hour)
	ec.mu.Lock()
	defer ec.mu.Unlock()
	kept := make([]ecEvent, 0, len(ec.state.Events))
	deleted := 0
	var freed int64
	for _, ev := range ec.state.Events {
		matchType := allTypes || ecContains(types, ev.Type)
		if matchType && !ev.OccurredAt.After(cutoff) && !ec.ecEventPendingLocked(ev.ID) {
			b, _ := json.Marshal(ev)
			freed += int64(len(b))
			deleted++
			continue
		}
		kept = append(kept, ev)
	}
	ec.state.Events = kept
	scanned := len(kept) + deleted + len(ec.state.AuditRecords) + len(ec.state.Executions)
	ec.state.Generation = ecNewGeneration()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.event.cleanup", "event", "success", map[string]any{"deleted": deleted})
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{
		"compactionPending": false, "deleted": deleted, "freedBytes": freed,
		"result": map[string]any{
			"scanned": scanned, "eventsDeleted": deleted, "deliveriesDeleted": 0,
			"attemptsDeleted": 0, "incidentsDeleted": 0, "deadLettersDeleted": 0,
			"healthDeleted": 0, "circuitsDeleted": 0, "done": true,
		},
		"ret": 0,
	})
}

// ------------------------- test events / delivery push -------------------------

func (ec *ecManager) parseTestEventInput(evMap map[string]any) (ecEvent, string, int, string) {
	eventType := ecString(evMap["eventType"])
	example := ecString(evMap["example"])
	severity := ecString(evMap["severity"])
	subjectKey := ecString(evMap["subjectKey"])
	var labels map[string]string
	if lm, ok := evMap["labels"].(map[string]any); ok {
		labels = map[string]string{}
		for k, v := range lm {
			s, ok := v.(string)
			if !ok {
				return ecEvent{}, "invalid_event", 3, ecErrorMessage("invalid_event")
			}
			labels[k] = s
		}
	}
	var payloadInput map[string]any
	if raw, exists := evMap["payload"]; exists && raw != nil {
		p, ok := ecPayloadFromInput(raw)
		if !ok {
			return ecEvent{}, "invalid_event", 3, ecErrorMessage("invalid_event")
		}
		payloadInput = p
	}
	var occ time.Time
	if s := ecString(evMap["occurredAt"]); s != "" {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			t, err = time.Parse(time.RFC3339, s)
		}
		if err != nil {
			return ecEvent{}, "invalid_event", 3, ecErrorMessage("invalid_event")
		}
		occ = t
	}
	ev, code, ret, msg := ec.ecTestEventEnvelope(eventType, example, payloadInput, severity, subjectKey, labels, occ)
	if code != "" {
		return ecEvent{}, code, ret, msg
	}
	if ecString(evMap["receivedAt"]) != "" {
		if t, err := time.Parse(time.RFC3339Nano, ecString(evMap["receivedAt"])); err == nil {
			ev.ReceivedAt = t.UTC()
		}
	}
	return ev, "", 0, ""
}

func (ec *ecManager) handleTestEventPreview(w http.ResponseWriter, r *http.Request) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 2)
		return
	}
	evMap, ok := body["event"].(map[string]any)
	if !ok || evMap == nil {
		ecErrorMsg(w, "invalid_request", 2)
		return
	}
	dests, ok := ecParseDestinations(body["destinations"])
	if !ok || len(dests) == 0 {
		ecErrorMsg(w, "invalid_request", 2)
		return
	}
	ev, code, ret, msg := ec.parseTestEventInput(evMap)
	if code != "" {
		if ret == 2 {
			ret = 3
		}
		ecWriteError(w, code, ret, msg, nil)
		return
	}
	previews, _, okPrep := ec.ecPrepareDestinations(ev.Type, ev.Payload, ecEventMeta(&ev), dests)
	if !okPrep {
		ecErrorMsg(w, "preview_test_event_failed", 5)
		return
	}
	previewList := make([]map[string]any, 0, len(previews))
	for _, p := range previews {
		previewList = append(previewList, map[string]any{
			"channelId":    p.ChannelID,
			"contentType":  p.ContentType,
			"format":       p.Format,
			"publicFields": p.Fields,
			"recipientKey": p.RecipientKey,
		})
	}
	token := randomHex(24)
	expires := ecNowUTC().Add(ecPreviewTTL)
	ec.mu.Lock()
	ec.previews[token] = &ecPreviewTicket{
		Token: token, Expires: expires, Event: ec.ecEventDTO(&ev, true, true),
		EventType: ev.Type, Previews: previews, Destinations: dests,
	}
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{
		"event":        ec.ecEventDTO(&ev, true, false),
		"expiresAt":    expires,
		"previewToken": token,
		"previews":     previewList,
		"ret":          0,
	})
}

func (ec *ecManager) handleTestEventSend(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	token := ecString(body["previewToken"])
	if token == "" {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	ec.mu.Lock()
	ticket, ok := ec.previews[token]
	if !ok || ticket == nil || ticket.Consumed || ecNowUTC().After(ticket.Expires) {
		ec.mu.Unlock()
		ecErrorMsg(w, "invalid_preview_token", 2)
		return
	}
	ticket.Consumed = true
	previews := append([]ecPreparedPreview(nil), ticket.Previews...)
	dests := append([]ecDestination(nil), ticket.Destinations...)
	evType := ticket.EventType
	ec.mu.Unlock()
	receipts := make([]map[string]any, 0, len(dests))
	for i, d := range dests {
		res := ec.ecDeliverPrepared(d.ChannelID, evType, previews[i], "test_event", true)
		code := ""
		if !res.Success {
			code = res.ErrorKind
			if code == "" {
				code = "dispatch_failed"
			}
		}
		receipts = append(receipts, map[string]any{
			"channelId":    d.ChannelID,
			"code":         code,
			"recipientKey": d.RecipientKey,
			"success":      res.Success,
		})
	}
	ec.mu.Lock()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.test_event.send", "test_event", "success", nil)
	ec.persistLocked()
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"receipts": receipts, "ret": 0})
}

func (ec *ecManager) handleDeliveryPushTest(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 2)
		return
	}
	evMap, ok := body["event"].(map[string]any)
	if !ok || evMap == nil {
		ecErrorMsg(w, "invalid_event", 2)
		return
	}
	ev, code, _, msg := ec.parseTestEventInput(evMap)
	if code != "" {
		ecErrorMsg(w, "invalid_event", 2)
		if msg == "" {
			msg = ecErrorMessage("invalid_event")
		}
		return
	}
	push, ok := body["push"].(map[string]any)
	if !ok || push == nil {
		ecErrorMsg(w, "delivery_push_prepare_failed", 2)
		return
	}
	chID := ecString(push["channelId"])
	if chID == "" {
		ecErrorMsg(w, "delivery_push_prepare_failed", 2)
		return
	}
	loc := ecString(push["locale"])
	if !ecAllowedLocale(loc) {
		ecErrorMsg(w, "delivery_push_prepare_failed", 2)
		return
	}
	previews, _, okPrep := ec.ecPrepareDestinations(ev.Type, ev.Payload, ecEventMeta(&ev), []ecDestination{{ChannelID: chID, Locale: loc, RecipientKey: ecString(push["recipientKey"])}})
	if !okPrep {
		ecErrorMsg(w, "delivery_push_prepare_failed", 2)
		return
	}
	ec.mu.Lock()
	enabled := ec.state.Master.Enabled
	ec.mu.Unlock()
	if !enabled {
		ecErrorMsg(w, "delivery_push_unavailable", 2)
		return
	}
	res := ec.ecDeliverPrepared(chID, ev.Type, previews[0], "delivery_push_test", true)
	status := ecHTTPStatusOf(res)
	if status == 0 && res.Success {
		status = 200
	}
	reason := ""
	if !res.Success {
		reason = res.Message
	}
	ec.mu.Lock()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.delivery_push.test", "delivery_push", "success", nil)
	ec.persistLocked()
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"reason": reason, "ret": 0, "status": status, "success": res.Success})
}

var _ = fmt.Sprintf
var _ = sort.Strings
