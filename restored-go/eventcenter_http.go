package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

func ecReadBody(r *http.Request) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	return b, nil
}

func ecDecodeMapBody(r *http.Request) (map[string]any, error) {
	b, err := ecReadBody(r)
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

func ecWriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func ecWriteError(w http.ResponseWriter, code string, ret int, msg string, args map[string]any) {
	ecWriteJSON(w, http.StatusOK, ecErrResp(code, ret, msg, args))
}

func ecErrorMsg(w http.ResponseWriter, code string, ret int) {
	ecWriteError(w, code, ret, ecErrorMessage(code), nil)
}

func ecActorFromJWT(token string) string {
	if token == "" {
		return ""
	}
	parts := strings.Split(token, ".")
	if len(parts) >= 2 {
		if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			var claims struct {
				Actor string `json:"actor"`
			}
			if json.Unmarshal(raw, &claims) == nil && claims.Actor != "" {
				return claims.Actor
			}
		}
	}
	return ""
}

func ecRequestActor(s *Server, r *http.Request) string {
	if s == nil {
		return "system"
	}
	if actor := ecActorFromJWT(s.extractToken(r)); actor != "" {
		return actor
	}
	return "666"
}

func ecRequestIP(r *http.Request) string {
	if s := strings.TrimSpace(r.RemoteAddr); s != "" {
		if host, _, err := splitHostPortString(s); err == nil {
			return host
		}
		return s
	}
	return "127.0.0.1"
}

func splitHostPortString(s string) (string, string, error) {
	idx := strings.LastIndex(s, ":")
	if idx < 0 {
		return s, "", fmt.Errorf("no port")
	}
	host := strings.Trim(s[:idx], "[]")
	return host, s[idx+1:], nil
}

func (s *Server) handleEventcenter(w http.ResponseWriter, r *http.Request, path string) {
	if s.ec == nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	actor := ecRequestActor(s, r)
	ip := ecRequestIP(r)
	ua := r.UserAgent()
	s.ec.handle(w, r, path, actor, ip, ua)
}

func methodIs(r *http.Request, methods ...string) bool {
	for _, m := range methods {
		if r.Method == m {
			return true
		}
	}
	return false
}

func (ec *ecManager) handle(w http.ResponseWriter, r *http.Request, path string, actor, ip, ua string) {
	rel := strings.TrimPrefix(path, "/api/eventcenter")
	if rel == "" {
		rel = "/"
	}
	switch {
	case rel == "/overview" && r.Method == http.MethodGet:
		ec.handleOverview(w, r)
		return
	case rel == "/overview/recent-events" && r.Method == http.MethodGet:
		ec.handleOverviewRecent(w, r)
		return
	case rel == "/onboarding" && r.Method == http.MethodGet:
		ec.handleOnboarding(w, r)
		return
	case rel == "/onboarding/quick-start" && r.Method == http.MethodPut:
		ec.handleOnboardingQuickStart(w, r, actor, ip, ua)
		return
	case rel == "/event-specs" && r.Method == http.MethodGet:
		ecWriteRawJSONResponse(w, ec.specsRaw)
		return
	case rel == "/detector-specs" && r.Method == http.MethodGet:
		ecWriteRawJSONResponse(w, ec.detectorsRaw)
		return
	case rel == "/processors" && r.Method == http.MethodGet:
		ec.handleProcessors(w, r)
		return
	case rel == "/processors" && r.Method == http.MethodPut:
		ec.handleProcessorsBulkUpdate(w, r, actor, ip, ua)
		return
	case strings.HasPrefix(rel, "/processors/") && r.Method == http.MethodPut:
		ec.handleProcessorUpdate(w, r, strings.TrimPrefix(rel, "/processors/"), actor, ip, ua)
		return
	case rel == "/host-detectors" && r.Method == http.MethodGet:
		ec.handleHostDetectors(w, r)
		return
	case rel == "/config" && r.Method == http.MethodGet:
		ec.handleConfigGet(w, r)
		return
	case rel == "/config" && r.Method == http.MethodPut:
		ec.handleConfigUpdate(w, r, actor, ip, ua)
		return
	case rel == "/health" && r.Method == http.MethodGet:
		ec.handleHealth(w, r)
		return
	case rel == "/audit" && r.Method == http.MethodGet:
		ec.handleAudit(w, r)
		return
	case rel == "/storage/status" && r.Method == http.MethodGet:
		ec.handleStorageStatus(w, r)
		return
	case rel == "/storage/switch/preview" && r.Method == http.MethodPost:
		ec.handleStorageSwitchPreview(w, r)
		return
	case rel == "/storage/switch" && r.Method == http.MethodPost:
		ec.handleStorageSwitch(w, r, actor, ip, ua)
		return
	case strings.HasPrefix(rel, "/storage/jobs/") && r.Method == http.MethodGet:
		ec.handleStorageJob(w, r, strings.TrimPrefix(rel, "/storage/jobs/"))
		return
	case rel == "/storage/cleanup" && r.Method == http.MethodPost:
		ec.handleStorageCleanup(w, r, actor, ip, ua)
		return
	case rel == "/storage/runtime/reset" && r.Method == http.MethodPost:
		ec.handleRuntimeReset(w, r, actor, ip, ua)
		return
	case rel == "/storage/restored-tasks/resume" && r.Method == http.MethodPost:
		ec.handleResumeRestoredTasks(w, r, actor, ip, ua)
		return
	case rel == "/events" && r.Method == http.MethodGet:
		ec.handleEventsList(w, r)
		return
	case rel == "/events" && r.Method == http.MethodDelete:
		ec.handleEventsDeleteSelected(w, r, actor, ip, ua)
		return
	case rel == "/events/marker" && r.Method == http.MethodGet:
		ec.handleEventsMarker(w, r)
		return
	case rel == "/events/cleanup" && r.Method == http.MethodPost:
		ec.handleEventsCleanupLegacy(w, r, actor, ip, ua)
		return
	case rel == "/events/cleanup-by-type/preview" && r.Method == http.MethodPost:
		ec.handleCleanupPreview(w, r)
		return
	case rel == "/events/cleanup-by-type" && r.Method == http.MethodPost:
		ec.handleCleanupByTypeStart(w, r, actor, ip, ua)
		return
	case strings.HasPrefix(rel, "/events/cleanup-by-type/") && r.Method == http.MethodGet:
		ec.handleCleanupByTypeStatus(w, r, strings.TrimPrefix(rel, "/events/cleanup-by-type/"))
		return
	case strings.HasPrefix(rel, "/events/") && strings.HasSuffix(rel, "/action-executions") && r.Method == http.MethodGet:
		id := strings.TrimSuffix(strings.TrimPrefix(rel, "/events/"), "/action-executions")
		ec.handleEventActionExecutions(w, r, id)
		return
	case strings.HasPrefix(rel, "/events/") && strings.HasSuffix(rel, "/send") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(rel, "/events/"), "/send")
		ec.handleEventSend(w, r, id, actor, ip, ua)
		return
	case strings.HasPrefix(rel, "/events/") && r.Method == http.MethodGet:
		ec.handleEventDetail(w, r, strings.TrimPrefix(rel, "/events/"))
		return
	case strings.HasPrefix(rel, "/events/") && r.Method == http.MethodDelete:
		ec.handleEventDeleteOne(w, r, strings.TrimPrefix(rel, "/events/"), actor, ip, ua)
		return
	case rel == "/test-events/preview" && r.Method == http.MethodPost:
		ec.handleTestEventPreview(w, r)
		return
	case rel == "/test-events/send" && r.Method == http.MethodPost:
		ec.handleTestEventSend(w, r, actor, ip, ua)
		return
	case rel == "/delivery-push/test" && r.Method == http.MethodPost:
		ec.handleDeliveryPushTest(w, r, actor, ip, ua)
		return
	case rel == "/automation-objects" && r.Method == http.MethodGet:
		ec.handleAutomationObjects(w, r)
		return
	case rel == "/automation-attributes/samples" && r.Method == http.MethodGet:
		ecWriteJSON(w, 200, map[string]any{"list": []any{}, "ret": 0})
		return
	case rel == "/automation-rules" && r.Method == http.MethodGet:
		ec.handleAutomationRulesList(w, r)
		return
	case rel == "/automation-rules" && r.Method == http.MethodPost:
		ec.handleAutomationRuleCreate(w, r, actor, ip, ua)
		return
	case rel == "/automation-rules/test-match" && r.Method == http.MethodPost:
		ec.handleAutomationRuleTestMatch(w, r)
		return
	case strings.HasPrefix(rel, "/automation-rules/") && r.Method == http.MethodGet:
		ec.handleAutomationRuleGet(w, r, strings.TrimPrefix(rel, "/automation-rules/"))
		return
	case strings.HasPrefix(rel, "/automation-rules/") && r.Method == http.MethodPut:
		ec.handleAutomationRuleUpdate(w, r, strings.TrimPrefix(rel, "/automation-rules/"), actor, ip, ua)
		return
	case strings.HasPrefix(rel, "/automation-rules/") && r.Method == http.MethodDelete:
		ec.handleAutomationRuleDelete(w, r, strings.TrimPrefix(rel, "/automation-rules/"), actor, ip, ua)
		return
	case rel == "/automation-executions" && r.Method == http.MethodGet:
		ec.handleAutomationExecutions(w, r, "")
		return
	case rel == "/action-outbox" && r.Method == http.MethodGet:
		ec.handleActionOutboxList(w, r)
		return
	case strings.HasPrefix(rel, "/action-outbox/") && strings.HasSuffix(rel, "/resolve/preview") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(rel, "/action-outbox/"), "/resolve/preview")
		ec.handleActionOutboxResolvePreview(w, r, id, actor)
		return
	case strings.HasPrefix(rel, "/action-outbox/") && strings.HasSuffix(rel, "/resolve") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(rel, "/action-outbox/"), "/resolve")
		ec.handleActionOutboxResolve(w, r, id, actor, ip, ua)
		return
	case rel == "/actions/types" && r.Method == http.MethodGet:
		ecWriteRawJSONResponse(w, ec.actionsTypesRaw)
		return
	case rel == "/actions/editor/catalog" && r.Method == http.MethodGet:
		ecWriteRawJSONResponse(w, ec.catalogRaw)
		return
	case rel == "/actions/editor/sample" && r.Method == http.MethodPost:
		ec.handleActionEditorSample(w, r, actor, ip, ua)
		return
	case rel == "/actions/instances" && r.Method == http.MethodGet:
		ec.handleActionInstancesList(w, r)
		return
	case rel == "/actions/instances" && r.Method == http.MethodPost:
		ec.handleActionInstanceSave(w, r, "", actor, ip, ua)
		return
	case strings.HasPrefix(rel, "/actions/instances/") && strings.HasSuffix(rel, "/impact") && r.Method == http.MethodGet:
		id := strings.TrimSuffix(strings.TrimPrefix(rel, "/actions/instances/"), "/impact")
		ec.handleActionImpact(w, r, id)
		return
	case strings.HasPrefix(rel, "/actions/instances/") && r.Method == http.MethodPut:
		ec.handleActionInstanceSave(w, r, strings.TrimPrefix(rel, "/actions/instances/"), actor, ip, ua)
		return
	case strings.HasPrefix(rel, "/actions/instances/") && r.Method == http.MethodDelete:
		ec.handleActionInstanceDelete(w, r, strings.TrimPrefix(rel, "/actions/instances/"), actor, ip, ua)
		return
	case rel == "/actions/definitions" && r.Method == http.MethodGet:
		ec.handleActionDefinitions(w, r)
		return
	case rel == "/actions/drafts/preview" && r.Method == http.MethodPost:
		ec.handleActionDraftPreview(w, r, actor, ip, ua)
		return
	case rel == "/actions/drafts/test" && r.Method == http.MethodPost:
		ec.handleActionDraftTest(w, r, actor, ip, ua)
		return
	case strings.HasPrefix(rel, "/actions/drafts/") && r.Method == http.MethodGet:
		ec.handleActionDraftStatus(w, r, strings.TrimPrefix(rel, "/actions/drafts/"))
		return
	case rel == "/module-actions/definitions" && r.Method == http.MethodGet:
		ecWriteRawJSONResponse(w, ec.moduleDefsRaw)
		return
	case rel == "/module-actions/module-targets" && r.Method == http.MethodGet:
		ec.handleModuleActionTargets(w, r)
		return
	case rel == "/gateway-push/connections" && r.Method == http.MethodGet:
		ec.handleGatewayConnectionsList(w, r)
		return
	case rel == "/gateway-push/connections" && r.Method == http.MethodPost:
		ec.handleGatewayConnectionSave(w, r, "", actor, ip, ua)
		return
	case rel == "/gateway-push/connections/probe" && r.Method == http.MethodPost:
		ec.handleGatewayProbe(w, r)
		return
	case strings.HasPrefix(rel, "/gateway-push/connections/") && strings.Contains(rel, "/directory/") && r.Method == http.MethodGet:
		rest := strings.TrimPrefix(rel, "/gateway-push/connections/")
		parts := strings.SplitN(rest, "/directory/", 2)
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			ec.handleGatewayDirectory(w, r, parts[0], parts[1])
			return
		}
	case strings.HasPrefix(rel, "/gateway-push/connections/") && strings.Contains(rel, "/receipts/") && r.Method == http.MethodGet:
		rest := strings.TrimPrefix(rel, "/gateway-push/connections/")
		parts := strings.SplitN(rest, "/receipts/", 2)
		if len(parts) == 2 {
			ec.handleGatewayReceipt(w, r, parts[0], parts[1])
			return
		}
	case strings.HasPrefix(rel, "/gateway-push/connections/") && r.Method == http.MethodPut:
		ec.handleGatewayConnectionSave(w, r, strings.TrimPrefix(rel, "/gateway-push/connections/"), actor, ip, ua)
		return
	case strings.HasPrefix(rel, "/gateway-push/connections/") && r.Method == http.MethodDelete:
		ec.handleGatewayConnectionDelete(w, r, strings.TrimPrefix(rel, "/gateway-push/connections/"), actor, ip, ua)
		return
	case rel == "/gateway-push/test" && r.Method == http.MethodPost:
		ec.handleGatewayTest(w, r)
		return
	case rel == "/incidents" && r.Method == http.MethodGet:
		ec.handleIncidentsList(w, r)
		return
	case strings.HasPrefix(rel, "/incidents/") && strings.HasSuffix(rel, "/action") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(rel, "/incidents/"), "/action")
		ec.handleIncidentAction(w, r, id, actor, ip, ua)
		return
	case strings.HasPrefix(rel, "/incidents/") && r.Method == http.MethodGet:
		ec.handleIncidentDetail(w, r, strings.TrimPrefix(rel, "/incidents/"))
		return
	}
	ecErrorMsg(w, "invalid_request", 1)
}

func ecWriteRawJSONResponse(w http.ResponseWriter, b []byte) {
	if len(b) == 0 {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

// ------------------------- config / processors / specs -------------------------

func (ec *ecManager) ecConfigRevisionLocked() string {
	payload := map[string]any{
		"master":              ec.state.Master,
		"retention":           ec.state.Retention,
		"includeDataInBackup": ec.state.IncludeDataInBackup,
		"instanceName":        ec.state.InstanceName,
		"storageMode":         ec.state.Storage.Mode,
		"maxStorageBytes":     ec.state.MaxStorageBytes,
		"maxMemoryBytes":      ec.state.MaxMemoryBytes,
	}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return "event-settings-v1-" + hex.EncodeToString(sum[:])
}

func ecRetentionBucketDTO(b ecRetentionBucket) map[string]any {
	out := map[string]any{}
	if b.MaxCount > 0 {
		out["maxCount"] = b.MaxCount
	}
	if b.MaxAge > 0 {
		out["maxAge"] = b.MaxAge
	}
	return out
}

func (ec *ecManager) ecConfigDTOLocked() map[string]any {
	out := map[string]any{
		"master": map[string]any{
			"enabled":         ec.state.Master.Enabled,
			"intakeCapacity":  ec.state.Master.IntakeCapacity,
			"shutdownTimeout": ec.state.Master.ShutdownTimeout,
		},
		"retention": map[string]any{
			"events":                  ecRetentionBucketDTO(ec.state.Retention.Events),
			"incidents":               ecRetentionBucketDTO(ec.state.Retention.Incidents),
			"maxEventLogicalBytes":    ec.state.Retention.MaxEventLogicalBytes,
			"maxIncidentLogicalBytes": ec.state.Retention.MaxIncidentLogicalBytes,
		},
		"includeDataInBackup": ec.state.IncludeDataInBackup,
		"maxStorageBytes":     ec.state.MaxStorageBytes,
		"maxMemoryBytes":      ec.state.MaxMemoryBytes,
		"storageMode":         ec.state.Storage.Mode,
		"maxIntakeCapacity":   4096,
		"revision":            ec.ecConfigRevisionLocked(),
	}
	if ec.state.InstanceName != "" {
		out["instanceName"] = ec.state.InstanceName
	}
	return out
}

func (ec *ecManager) handleConfigGet(w http.ResponseWriter, r *http.Request) {
	ec.mu.Lock()
	dto := ec.ecConfigDTOLocked()
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"config": dto, "ret": 0})
}

func ecMapNumberInt64(m map[string]any, key string) (int64, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	switch x := v.(type) {
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case float64:
		if x != float64(int64(x)) {
			return 0, false
		}
		return int64(x), true
	case int:
		return int64(x), true
	case int64:
		return x, true
	}
	return 0, false
}

func (ec *ecManager) handleConfigUpdate(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_config", 5)
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	curRev := ec.ecConfigRevisionLocked()
	if ecString(body["expectedRevision"]) != curRev {
		ecErrorMsg(w, "invalid_config", 5)
		return
	}
	master := ecMapStringAny(body["master"])
	retention := ecMapStringAny(body["retention"])
	if master == nil || retention == nil {
		ecErrorMsg(w, "invalid_config", 5)
		return
	}
	intake, ok := ecMapNumberInt64(master, "intakeCapacity")
	if !ok || intake < 1 || intake > 4096 {
		ecErrorMsg(w, "invalid_config", 5)
		return
	}
	shutdown, ok := ecMapNumberInt64(master, "shutdownTimeout")
	if !ok || shutdown <= 0 || shutdown > int64(600*time.Second) {
		ecErrorMsg(w, "invalid_config", 5)
		return
	}
	enabled, ok := master["enabled"].(bool)
	if !ok {
		ecErrorMsg(w, "invalid_config", 5)
		return
	}
	eventsRet := ecMapStringAny(retention["events"])
	incRet := ecMapStringAny(retention["incidents"])
	if eventsRet == nil || incRet == nil {
		ecErrorMsg(w, "invalid_config", 5)
		return
	}
	evMaxCount := int64(0)
	if v, exists := eventsRet["maxCount"]; exists {
		n, ok := ecNumberToInt64(v)
		if !ok || n < 0 {
			ecErrorMsg(w, "invalid_config", 5)
			return
		}
		evMaxCount = n
	}
	evMaxAge := int64(0)
	if v, exists := eventsRet["maxAge"]; exists {
		n, ok := ecNumberToInt64(v)
		if !ok || n < 0 {
			ecErrorMsg(w, "invalid_config", 5)
			return
		}
		evMaxAge = n
	}
	incMaxCount := int64(0)
	if v, exists := incRet["maxCount"]; exists {
		n, ok := ecNumberToInt64(v)
		if !ok || n < 0 {
			ecErrorMsg(w, "invalid_config", 5)
			return
		}
		incMaxCount = n
	}
	incMaxAge := int64(0)
	if v, exists := incRet["maxAge"]; exists {
		n, ok := ecNumberToInt64(v)
		if !ok || n < 0 {
			ecErrorMsg(w, "invalid_config", 5)
			return
		}
		incMaxAge = n
	}
	maxEvLogical, ok := ecMapNumberInt64(retention, "maxEventLogicalBytes")
	if !ok || maxEvLogical < 0 {
		ecErrorMsg(w, "invalid_config", 5)
		return
	}
	maxIncLogical, ok := ecMapNumberInt64(retention, "maxIncidentLogicalBytes")
	if !ok || maxIncLogical < 0 {
		ecErrorMsg(w, "invalid_config", 5)
		return
	}
	includeBackup, ok := body["includeDataInBackup"].(bool)
	if !ok {
		ecErrorMsg(w, "invalid_config", 5)
		return
	}
	instanceName := ""
	if v, exists := body["instanceName"]; exists {
		s, ok := v.(string)
		if !ok || len([]rune(s)) > 128 {
			ecErrorMsg(w, "invalid_config", 5)
			return
		}
		instanceName = strings.TrimSpace(s)
	}
	maxStorage := ec.state.MaxStorageBytes
	if v, exists := body["maxStorageBytes"]; exists && v != nil {
		n, ok := ecNumberToInt64(v)
		if !ok {
			ecErrorMsg(w, "invalid_config", 5)
			return
		}
		if n < 1048576 {
			ecErrorMsg(w, "storage_capacity_failed", 5)
			return
		}
		maxStorage = n
	}
	maxMemory := ec.state.MaxMemoryBytes
	if v, exists := body["maxMemoryBytes"]; exists && v != nil {
		n, ok := ecNumberToInt64(v)
		if !ok {
			ecErrorMsg(w, "invalid_config", 5)
			return
		}
		if n < 1048576 {
			ecErrorMsg(w, "storage_capacity_failed", 5)
			return
		}
		maxMemory = n
	}
	ec.state.Master = ecMasterConfig{Enabled: enabled, IntakeCapacity: int(intake), ShutdownTimeout: shutdown}
	ec.state.Retention = ecRetentionConfig{
		Events:               ecRetentionBucket{MaxCount: evMaxCount, MaxAge: evMaxAge},
		Incidents:            ecRetentionBucket{MaxCount: incMaxCount, MaxAge: incMaxAge},
		MaxEventLogicalBytes: maxEvLogical, MaxIncidentLogicalBytes: maxIncLogical,
	}
	ec.state.IncludeDataInBackup = includeBackup
	ec.state.InstanceName = instanceName
	ec.state.MaxStorageBytes = maxStorage
	ec.state.MaxMemoryBytes = maxMemory
	if ec.state.Storage.Mode == "memory" {
		ec.state.Storage.MemoryBytes = maxMemory
	} else {
		ec.state.Storage.MaxBytes = maxStorage
	}
	ec.ecTrimEventsLocked()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.config.update", "config", "success", nil)
	ec.persistLocked()
	dto := ec.ecConfigDTOLocked()
	ecWriteJSON(w, 200, map[string]any{"config": dto, "ret": 0})
}

func (ec *ecManager) ecProcessorsRevisionLocked() string {
	parts := []string{}
	keys := make([]string, 0, len(ec.state.Processors))
	for k := range ec.state.Processors {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		pr := ec.state.Processors[k]
		val := k + ":" + pr.Mode
		if len(pr.Options) > 0 {
			b, _ := json.Marshal(pr.Options)
			val += ":" + string(b)
		}
		parts = append(parts, val)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return "processors-v2-" + hex.EncodeToString(sum[:])
}

func (ec *ecManager) ecProcessorListLocked() []map[string]any {
	types := make([]string, 0, len(ec.specs))
	for _, sp := range ec.specs {
		types = append(types, sp.Type)
	}
	sort.Strings(types)
	list := make([]map[string]any, 0, len(types))
	for _, t := range types {
		pr, ok := ec.state.Processors[t]
		mode := pr.Mode
		if !ok || mode == "" {
			mode = "disabled"
		}
		item := map[string]any{"eventType": t, "mode": mode}
		if len(pr.Options) > 0 {
			item["options"] = pr.Options
		}
		list = append(list, item)
	}
	return list
}

func (ec *ecManager) handleProcessors(w http.ResponseWriter, r *http.Request) {
	ec.mu.Lock()
	list := ec.ecProcessorListLocked()
	rev := ec.ecProcessorsRevisionLocked()
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"list": list, "revision": rev, "ret": 0})
}

func ecValidProcessorMode(m string) bool {
	return m == "disabled" || m == "record" || m == "automate"
}

func (ec *ecManager) handleProcessorUpdate(w http.ResponseWriter, r *http.Request, eventType, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_processor", 3)
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	if ec.ecSpecFor(eventType) == nil {
		ecErrorMsg(w, "invalid_processor", 3)
		return
	}
	curRev := ec.ecProcessorsRevisionLocked()
	if ecString(body["expectedRevision"]) != curRev {
		ecErrorMsg(w, "invalid_processor", 3)
		return
	}
	mode := ecString(body["mode"])
	if !ecValidProcessorMode(mode) {
		ecErrorMsg(w, "invalid_processor", 3)
		return
	}
	var opts map[string]any
	if rawOpts, exists := body["options"]; exists && rawOpts != nil {
		m, ok := rawOpts.(map[string]any)
		if !ok {
			ecErrorMsg(w, "invalid_processor", 3)
			return
		}
		if len(m) > 0 {
			ecErrorMsg(w, "invalid_processor", 3)
			return
		}
		opts = m
	}
	pr := ec.state.Processors[eventType]
	pr.EventType = eventType
	pr.Mode = mode
	pr.Options = opts
	ec.state.Processors[eventType] = pr
	rev := ec.ecProcessorsRevisionLocked()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.processor.update", "processor", "success", map[string]any{"eventType": eventType, "mode": mode})
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{"ret": 0, "revision": rev})
}

func (ec *ecManager) handleProcessorsBulkUpdate(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	rawTypes, hasTypes := body["eventTypes"]
	if !hasTypes {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	eventTypes, ok := ecStringSlice(rawTypes)
	if !ok || len(eventTypes) == 0 {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	confirmed, _ := body["confirmed"].(bool)
	if !confirmed {
		ecErrorMsg(w, "confirmation_required", 2)
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	curRev := ec.ecProcessorsRevisionLocked()
	if ecString(body["expectedRevision"]) != curRev {
		ecErrorMsg(w, "invalid_processor", 5)
		return
	}
	mode := ecString(body["mode"])
	if !ecValidProcessorMode(mode) {
		ecErrorMsg(w, "invalid_processor", 5)
		return
	}
	for _, t := range eventTypes {
		if ec.ecSpecFor(t) == nil {
			ecErrorMsg(w, "invalid_processor", 5)
			return
		}
	}
	if ob, exists := body["optionsByEventType"]; exists && ob != nil {
		m, ok := ob.(map[string]any)
		if !ok || len(m) > 0 {
			ecErrorMsg(w, "invalid_processor", 5)
			return
		}
	}
	for _, t := range eventTypes {
		pr := ec.state.Processors[t]
		pr.EventType = t
		pr.Mode = mode
		pr.Options = nil
		ec.state.Processors[t] = pr
	}
	rev := ec.ecProcessorsRevisionLocked()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.processors.update", "processor", "success", map[string]any{"eventTypes": eventTypes, "mode": mode})
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{"ret": 0, "revision": rev})
}

func (ec *ecManager) handleOnboarding(w http.ResponseWriter, r *http.Request) {
	ec.mu.Lock()
	ack := ec.state.Onboarding.QuickStartAcknowledgedVersion
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"onboarding": map[string]any{"quickStartVersion": ecQuickStartVer, "quickStartAcknowledgedVersion": ack}, "ret": 0})
}

func (ec *ecManager) handleOnboardingQuickStart(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	v, ok := ecMapNumberInt64(body, "version")
	if !ok || v != 1 {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	ec.mu.Lock()
	ec.state.Onboarding.QuickStartAcknowledgedVersion = 1
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.onboarding.quick_start", "onboarding", "success", nil)
	ec.persistLocked()
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"onboarding": map[string]any{"quickStartVersion": ecQuickStartVer, "quickStartAcknowledgedVersion": 1}, "ret": 0})
}

func (ec *ecManager) handleHostDetectors(w http.ResponseWriter, r *http.Request) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	total := ms.Sys
	used := ms.Alloc
	avail := int64(0)
	if total > used {
		avail = int64(total - used)
	}
	out := map[string]any{
		"memory": map[string]any{"available": avail, "total": int64(total), "used": int64(used)},
		"ret":    0, "safeEntryConfigured": false, "sshLogSource": "", "status": map[string]any{}, "wanInterfaces": "", "wanMissingInterfaces": nil,
	}
	if r.URL.Query().Get("panel") != "" {
		out["panelSchedules"] = []any{}
	}
	ecWriteJSON(w, 200, out)
}

// ------------------------- overview / health / storage status -------------------------

func (ec *ecManager) ecEventLogicalBytesLocked() int64 {
	b, _ := json.Marshal(ec.state.Events)
	return int64(len(b))
}

func (ec *ecManager) ecIncidentLogicalBytesLocked() int64 {
	b, _ := json.Marshal(ec.state.Incidents)
	return int64(len(b))
}

func (ec *ecManager) ecPendingEventCountLocked() int {
	seen := map[string]bool{}
	for _, it := range ec.state.Outbox {
		if it.State == "pending" || it.State == "processing" || it.State == "retry_wait" || it.State == "retryWait" || it.State == "blocked" {
			seen[it.EventID] = true
		}
	}
	return len(seen)
}

func (ec *ecManager) ecPhysicalBytesLocked() int64 {
	if ec.state.Storage.Mode != "persistent" {
		return 0
	}
	dir := filepath.Join(ec.dataDir, "eventcenter")
	var total int64
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}

func (ec *ecManager) ecStoreStatusLocked() map[string]any {
	evBytes := ec.ecEventLogicalBytesLocked()
	incBytes := ec.ecIncidentLogicalBytesLocked()
	healthCount := len(ec.state.AuditRecords) + len(ec.state.Executions)
	healthBytes := int64(healthCount) * 256
	logical := int64(482) + evBytes + incBytes + healthBytes
	physical := ec.ecPhysicalBytesLocked()
	used := logical
	if ec.state.Storage.Mode == "persistent" && physical > 0 {
		used = physical
	}
	limit := ec.state.MaxStorageBytes
	if ec.state.Storage.Mode == "memory" && ec.state.MaxMemoryBytes > 0 {
		limit = ec.state.MaxMemoryBytes
	}
	stateStr := "ready"
	if limit > 0 {
		if used >= limit {
			stateStr = "full"
		} else if used*10 >= limit*8 {
			stateStr = "near_full"
		}
	}
	out := map[string]any{
		"mode":                 ec.state.Storage.Mode,
		"eventCount":           strconv.Itoa(len(ec.state.Events)),
		"pendingEventCount":    strconv.Itoa(ec.ecPendingEventCountLocked()),
		"incidentCount":        strconv.Itoa(len(ec.state.Incidents)),
		"healthCount":          strconv.Itoa(healthCount),
		"logicalBytes":         strconv.FormatInt(logical, 10),
		"eventLogicalBytes":    strconv.FormatInt(evBytes, 10),
		"incidentLogicalBytes": strconv.FormatInt(incBytes, 10),
		"physicalBytes":        strconv.FormatInt(physical, 10),
		"capacity": map[string]any{
			"usedBytes":  used,
			"limitBytes": limit,
			"state":      stateStr,
		},
	}
	if ec.state.Storage.Mode == "persistent" {
		out["path"] = filepath.Join(ec.dataDir, "eventcenter")
	}
	return out
}

func (ec *ecManager) ecCapabilitiesLocked() map[string]any {
	actions := map[string]any{"state": "ready"}
	if !ec.state.Master.Enabled {
		actions = map[string]any{"state": "disabled", "reasonCode": "module_disabled"}
	}
	return map[string]any{
		"notificationDelivery": map[string]any{"state": "ready"},
		"automationActions":    actions,
	}
}

func (ec *ecManager) ecHealthIntakeLocked() map[string]any {
	workers := "0"
	if ec.state.Master.Enabled {
		workers = "1"
	}
	return map[string]any{
		"accepted":         strconv.FormatUint(ec.state.Stats.Accepted, 10),
		"rejected":         strconv.FormatUint(ec.state.Stats.Rejected, 10),
		"intakeFull":       strconv.FormatUint(ec.state.Stats.IntakeFull, 10),
		"storedEvents":     strconv.FormatUint(ec.state.Stats.StoredEvents, 10),
		"processingErrors": strconv.FormatUint(ec.state.Stats.ProcessingErrors, 10),
		"activeWorkers":    workers,
	}
}

func (ec *ecManager) ecRuntimeStorageMap() map[string]any {
	return map[string]any{"state": "ready", "encrypted": false, "canReset": false}
}

func (ec *ecManager) handleHealth(w http.ResponseWriter, r *http.Request) {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	out := map[string]any{
		"actionOutbox":            ecStatsMapFromOutbox(ec.state.Outbox),
		"capabilities":            ec.ecCapabilitiesLocked(),
		"ingressObservationDrops": "0",
		"intake":                  ec.ecHealthIntakeLocked(),
		"ret":                     0,
		"running":                 ec.state.Master.Enabled,
		"runtimeStorage":          ec.ecRuntimeStorageMap(),
		"storage":                 ec.ecStoreStatusLocked(),
	}
	ecWriteJSON(w, 200, out)
}

func (ec *ecManager) handleOverview(w http.ResponseWriter, r *http.Request) {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	enabledProc := 0
	for _, sp := range ec.specs {
		pr := ec.state.Processors[sp.Type]
		if pr.Mode != "" && pr.Mode != "disabled" {
			enabledProc++
		}
	}
	enabledRules := 0
	notifSteps := 0
	actionSteps := 0
	for _, rule := range ec.state.AutomationRules {
		if !rule.Enabled {
			continue
		}
		enabledRules++
		for _, st := range rule.Steps {
			switch ecString(st["kind"]) {
			case "deliveryPush":
				notifSteps++
			case "action":
				actionSteps++
			}
		}
	}
	out := map[string]any{
		"actionOutbox":   ecStatsMapFromOutbox(ec.state.Outbox),
		"capabilities":   ec.ecCapabilitiesLocked(),
		"enabled":        ec.state.Master.Enabled,
		"health":         ec.ecHealthIntakeLocked(),
		"ret":            0,
		"running":        ec.state.Master.Enabled,
		"runtimeStorage": ec.ecRuntimeStorageMap(),
		"setup": map[string]any{
			"enabledProcessorCount":      enabledProc,
			"enabledAutomationRuleCount": enabledRules,
			"notificationStepCount":      notifSteps,
			"actionStepCount":            actionSteps,
		},
		"storage": ec.ecStoreStatusLocked(),
	}
	ecWriteJSON(w, 200, out)
}

func (ec *ecManager) handleOverviewRecent(w http.ResponseWriter, r *http.Request) {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	events := ec.state.Events
	// newest by seq
	limit := 8
	if len(events) < limit {
		limit = len(events)
	}
	list := make([]map[string]any, 0, limit)
	for i := len(events) - 1; i >= 0 && len(list) < limit; i-- {
		list = append(list, ec.ecEventDTO(&events[i], false, false))
	}
	ecWriteJSON(w, 200, map[string]any{"list": list, "ret": 0})
}

// ------------------------- storage switch/cleanup/reset -------------------------

func (ec *ecManager) handleStorageStatus(w http.ResponseWriter, r *http.Request) {
	ec.mu.Lock()
	out := map[string]any{
		"ret":            0,
		"running":        ec.state.Master.Enabled,
		"runtimeStorage": ec.ecRuntimeStorageMap(),
		"storage":        ec.ecStoreStatusLocked(),
	}
	ec.mu.Unlock()
	ecWriteJSON(w, 200, out)
}

func (ec *ecManager) ecStorageTargetDirLocked() string {
	return filepath.Join(ec.dataDir, "eventcenter")
}

func (ec *ecManager) ecTargetStatusLocked(mode string) map[string]any {
	if mode == "persistent" {
		dir := ec.ecStorageTargetDirLocked()
		var total int64
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err == nil && info != nil && !info.IsDir() {
				total += info.Size()
			}
			return nil
		})
		snap := map[string]any{}
		if b, err := os.ReadFile(filepath.Join(dir, "store.json")); err == nil {
			_ = json.Unmarshal(b, &snap)
		}
		str := func(key string) string { return strconv.FormatInt(ecMapNumberInt64Default(snap, key), 10) }
		return map[string]any{
			"mode": "persistent", "path": dir,
			"eventCount": str("eventCount"), "pendingEventCount": str("pendingEventCount"),
			"incidentCount": str("incidentCount"), "healthCount": str("healthCount"),
			"logicalBytes": str("logicalBytes"), "eventLogicalBytes": str("eventLogicalBytes"),
			"incidentLogicalBytes": str("incidentLogicalBytes"),
			"physicalBytes":        strconv.FormatInt(total, 10),
		}
	}
	return map[string]any{
		"mode": "memory", "eventCount": "0", "pendingEventCount": "0",
		"incidentCount": "0", "healthCount": "0", "logicalBytes": "0",
		"eventLogicalBytes": "0", "incidentLogicalBytes": "0", "physicalBytes": "0",
	}
}

func (ec *ecManager) handleStorageSwitchPreview(w http.ResponseWriter, r *http.Request) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "migration_preview_failed", 2)
		return
	}
	mode := ecString(body["mode"])
	if st := ecString(body["strategy"]); st != "" && st != "migrate_overwrite" {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	if mode != "memory" && mode != "persistent" {
		ecErrorMsg(w, "migration_preview_failed", 2)
		return
	}
	if mode == ec.state.Storage.Mode {
		ecErrorMsg(w, "migration_preview_failed", 2)
		return
	}
	targetDir := ec.ecStorageTargetDirLocked()
	overwrite := false
	if mode == "persistent" {
		if entries, err := os.ReadDir(targetDir); err == nil && len(entries) > 0 {
			overwrite = true
		}
	}
	token := randomHex(24)
	expires := ecNowUTC().Add(ecPreviewTTL)
	ec.storagePreviews[token] = &ecStoragePreview{
		Token: token, Expires: expires, SourceMode: ec.state.Storage.Mode, TargetMode: mode,
		TargetPath: targetDir, Fingerprint: fmt.Sprintf("%s>%s", ec.state.Storage.Mode, mode),
	}
	preview := map[string]any{
		"sourceMode":                     ec.state.Storage.Mode,
		"targetMode":                     mode,
		"source":                         ec.ecStoreStatusLocked(),
		"target":                         ec.ecTargetStatusLocked(mode),
		"targetOverwriteWarning":         overwrite,
		"oldPersistentDirectoryRetained": false,
		"previewToken":                   token,
		"previewExpiresAt":               expires,
	}
	if mode == "memory" {
		// target memory does not have path/capacity
		target := ec.ecTargetStatusLocked("memory")
		preview["target"] = target
	}
	ecWriteJSON(w, 200, map[string]any{"preview": preview, "ret": 0})
}

func (ec *ecManager) handleStorageSwitch(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	mode := ecString(body["mode"])
	if mode != "memory" && mode != "persistent" {
		ecErrorMsg(w, "migration_preview_failed", 2)
		return
	}
	if st := ecString(body["strategy"]); st != "" && st != "migrate_overwrite" {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	confirmed, _ := body["confirmed"].(bool)
	if !confirmed {
		ecErrorMsg(w, "confirmation_required", 2)
		return
	}
	token := ecString(body["previewToken"])
	ec.mu.Lock()
	defer ec.mu.Unlock()
	prev, ok := ec.storagePreviews[token]
	if !ok || prev == nil || ecNowUTC().After(prev.Expires) || prev.TargetMode != mode || prev.SourceMode != ec.state.Storage.Mode {
		ecErrorMsg(w, "migration_preview_failed", 2)
		return
	}
	delete(ec.storagePreviews, token)
	sourceMode := ec.state.Storage.Mode
	targetPath := ""
	if mode == "persistent" {
		targetPath = ec.ecStorageTargetDirLocked()
		_ = os.MkdirAll(targetPath, 0o755)
		ec.state.Storage.MaxBytes = ec.state.MaxStorageBytes
	} else {
		_ = os.MkdirAll(filepath.Join(ec.dataDir, "eventcenter-retained"), 0o755)
		ec.state.Storage.MemoryBytes = ec.state.MaxMemoryBytes
	}
	ec.state.Storage.Mode = mode
	ec.state.JobSeq++
	seq := ec.state.JobSeq
	now := ecNowUTC()
	job := ecMigrationJob{
		Seq: strconv.FormatUint(seq, 10), ID: fmt.Sprintf("mig_%s_%d", ec.state.Prefix, seq),
		State: "pending", SourceMode: sourceMode, TargetMode: mode, TargetPath: targetPath,
		Strategy: "migrate_overwrite", StartedAt: now, UpdatedAt: now,
	}
	ec.state.Jobs = append(ec.state.Jobs, job)
	ec.state.Generation = ecNewGeneration()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.storage.switch", "storage", "success", map[string]any{"sourceMode": sourceMode, "targetMode": mode})
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{"job": job, "ret": 0})
	// Migration applies synchronously; subsequent status polls observe completion.
	for i := range ec.state.Jobs {
		if ec.state.Jobs[i].ID == job.ID {
			ec.state.Jobs[i].State = "completed"
			ec.state.Jobs[i].UpdatedAt = ecNowUTC()
			break
		}
	}
	ec.persistLocked()
}

func (ec *ecManager) handleStorageJob(w http.ResponseWriter, r *http.Request, id string) {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	for _, j := range ec.state.Jobs {
		if j.ID == id {
			ecWriteJSON(w, 200, map[string]any{"job": j, "ret": 0})
			return
		}
	}
	ecErrorMsg(w, "invalid_job_id", 1)
}

func (ec *ecManager) handleStorageCleanup(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	if ecString(body["confirm"]) != "CLEANUP STORAGE" {
		ecErrorMsg(w, "confirmation_required", 2)
		return
	}
	batchSize, _ := ecMapNumberInt64(body, "batchSize")
	if batchSize <= 0 {
		ecErrorMsg(w, "invalid_batch_size", 3)
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	ret := ec.state.Retention
	now := ecNowUTC()
	scanned := len(ec.state.Events) + len(ec.state.AuditRecords) + len(ec.state.Executions) + len(ec.state.Incidents)
	deletedEvents := 0
	freed := int64(0)
	kept := make([]ecEvent, 0, len(ec.state.Events))
	for _, ev := range ec.state.Events {
		expired := ret.Events.MaxAge > 0 && now.Sub(ev.OccurredAt) > time.Duration(ret.Events.MaxAge)
		if expired && !ec.ecEventPendingLocked(ev.ID) {
			b, _ := json.Marshal(ev)
			freed += int64(len(b))
			deletedEvents++
			continue
		}
		kept = append(kept, ev)
	}
	ec.state.Events = kept
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.storage.cleanup", "storage", "success", nil)
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{
		"compactionPending": false,
		"deleted":           deletedEvents,
		"freedBytes":        freed,
		"result": map[string]any{
			"scanned": scanned, "eventsDeleted": deletedEvents, "deliveriesDeleted": 0,
			"attemptsDeleted": 0, "incidentsDeleted": 0, "deadLettersDeleted": 0,
			"healthDeleted": 0, "circuitsDeleted": 0, "done": true,
		},
		"ret": 0,
	})
}

func (ec *ecManager) handleRuntimeReset(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "confirmation_required", 3)
		return
	}
	scope := ecString(body["scope"])
	want := ""
	if scope == "store" {
		want = "CLEAR EVENT STORE"
	} else if scope == "runtime" {
		want = "CLEAR RUNTIME DATA"
	}
	if want == "" || ecString(body["confirm"]) != want {
		ecErrorMsg(w, "confirmation_required", 3)
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	ec.state.Events = []ecEvent{}
	ec.state.Incidents = []ecIncident{}
	ec.state.Executions = []ecExecution{}
	ec.state.Outbox = []ecOutboxItem{}
	ec.state.AuditRecords = []ecAuditRecord{}
	ec.state.CleanupJobs = map[string]*ecCleanupJob{}
	ec.state.Stats = ecStats{}
	ec.state.EventSeq = 0
	ec.state.Generation = ecNewGeneration()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.storage.runtime_reset", "storage", "success", map[string]any{"scope": scope})
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{"scope": scope, "ret": 0})
}

func (ec *ecManager) handleResumeRestoredTasks(w http.ResponseWriter, r *http.Request, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "confirmation_required", 3)
		return
	}
	restoreID := strings.TrimSpace(ecString(body["restoreId"]))
	if restoreID == "" && ecString(body["confirm"]) != "RESUME RESTORED TASKS" {
		ecErrorMsg(w, "confirmation_required", 3)
		return
	}
	if ecString(body["confirm"]) != "RESUME RESTORED TASKS" {
		ecErrorMsg(w, "confirmation_required", 3)
		return
	}
	if restoreID == "" {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	ec.mu.Lock()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.storage.restored_tasks_resume", "storage", "success", map[string]any{"restoreId": restoreID})
	ec.persistLocked()
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"resumed": 0, "ret": 0})
}

// ------------------------- audit / incidents -------------------------

func (ec *ecManager) handleAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for k := range q {
		switch k {
		case "limit", "beforeSeq", "action", "outcome", "resourceType":
		default:
			ecErrorMsg(w, "invalid_query", 1)
			return
		}
	}
	limit := 50
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 200 {
			ecErrorMsg(w, "invalid_query", 1)
			return
		}
		limit = n
	}
	var before uint64
	if s := q.Get("beforeSeq"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			ecErrorMsg(w, "invalid_query", 1)
			return
		}
		before = n
	}
	action := q.Get("action")
	outcome := q.Get("outcome")
	resourceType := q.Get("resourceType")
	ec.mu.Lock()
	defer ec.mu.Unlock()
	filtered := make([]ecAuditRecord, 0, len(ec.state.AuditRecords))
	for i := len(ec.state.AuditRecords) - 1; i >= 0; i-- {
		rec := ec.state.AuditRecords[i]
		seq, _ := strconv.ParseUint(rec.Seq, 10, 64)
		if before > 0 && seq >= before {
			continue
		}
		if action != "" && rec.Action != action && rec.ActionKey != action {
			continue
		}
		if outcome != "" && rec.Outcome != outcome {
			continue
		}
		if resourceType != "" && rec.ResourceType != resourceType {
			continue
		}
		filtered = append(filtered, rec)
	}
	next := ""
	if len(filtered) > limit {
		filtered = filtered[:limit]
		next = filtered[len(filtered)-1].Seq
	} else if len(filtered) == limit && before > 0 {
		next = ""
	}
	list := make([]map[string]any, 0, len(filtered))
	for _, rec := range filtered {
		item := map[string]any{
			"seq": rec.Seq, "id": rec.ID, "createdAt": rec.CreatedAt, "updatedAt": rec.UpdatedAt,
			"actor": rec.Actor, "ip": rec.IP, "userAgent": rec.UserAgent,
			"action": rec.Action, "actionKey": rec.ActionKey,
			"resourceKey": rec.ResourceKey, "resourceType": rec.ResourceType, "outcome": rec.Outcome,
		}
		if len(rec.Data) > 0 {
			item["data"] = rec.Data
		}
		list = append(list, item)
	}
	ecWriteJSON(w, 200, map[string]any{"list": list, "nextBeforeSeq": next, "ret": 0})
}

func (ec *ecManager) handleIncidentsList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 50
	for k, vals := range q {
		switch k {
		case "limit", "beforeSeq":
		default:
			ecErrorMsg(w, "invalid_query", 1)
			return
		}
		if len(vals) > 1 {
			ecErrorMsg(w, "invalid_query", 1)
			return
		}
	}
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 200 {
			ecErrorMsg(w, "invalid_query", 1)
			return
		}
		limit = n
	}
	var before uint64
	if s := q.Get("beforeSeq"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			ecErrorMsg(w, "invalid_query", 1)
			return
		}
		before = n
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	filtered := make([]ecIncident, 0)
	for i := len(ec.state.Incidents) - 1; i >= 0; i-- {
		inc := ec.state.Incidents[i]
		if before > 0 && inc.Seq >= before {
			continue
		}
		filtered = append(filtered, inc)
	}
	next := ""
	if len(filtered) > limit {
		filtered = filtered[:limit]
		next = strconv.FormatUint(filtered[len(filtered)-1].Seq, 10)
	}
	list := make([]map[string]any, 0, len(filtered))
	for _, inc := range filtered {
		list = append(list, ecIncidentDTO(inc, false))
	}
	ecWriteJSON(w, 200, map[string]any{"list": list, "nextBeforeSeq": next, "ret": 0})
}

func ecIncidentDTO(inc ecIncident, full bool) map[string]any {
	out := map[string]any{
		"id": inc.ID, "seq": strconv.FormatUint(inc.Seq, 10), "status": inc.Status,
		"severity": inc.Severity, "title": inc.Title, "summary": inc.Summary,
		"version": inc.Version, "createdAt": inc.CreatedAt, "updatedAt": inc.UpdatedAt,
	}
	if len(inc.EventIDs) > 0 {
		out["eventIds"] = inc.EventIDs
	}
	if full && len(inc.Details) > 0 {
		out["details"] = inc.Details
	}
	return out
}

func (ec *ecManager) ecFindIncidentLocked(id string) *ecIncident {
	for i := range ec.state.Incidents {
		if ec.state.Incidents[i].ID == id {
			return &ec.state.Incidents[i]
		}
	}
	return nil
}

func (ec *ecManager) handleIncidentDetail(w http.ResponseWriter, r *http.Request, id string) {
	ec.mu.Lock()
	inc := ec.ecFindIncidentLocked(id)
	if inc == nil {
		ec.mu.Unlock()
		ecErrorMsg(w, "invalid_incident_id", 1)
		return
	}
	dto := ecIncidentDTO(*inc, true)
	ec.mu.Unlock()
	ecWriteJSON(w, 200, map[string]any{"incident": dto, "ret": 0})
}

func (ec *ecManager) handleIncidentAction(w http.ResponseWriter, r *http.Request, id, actor, ip, ua string) {
	body, err := ecDecodeMapBody(r)
	if err != nil {
		ecErrorMsg(w, "invalid_incident_id", 1)
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	inc := ec.ecFindIncidentLocked(id)
	if inc == nil {
		ecErrorMsg(w, "invalid_incident_id", 1)
		return
	}
	ev, _ := ecMapNumberInt64(body, "expectedVersion")
	if ev != 0 && uint64(ev) != inc.Version {
		ecErrorMsg(w, "incident_version_conflict", 2)
		return
	}
	status := ecString(body["status"])
	if status == "" {
		ecErrorMsg(w, "invalid_request", 1)
		return
	}
	inc.Status = status
	inc.Version++
	inc.UpdatedAt = ecNowUTC()
	ec.ecAuditLocked(actor, ip, ua, "eventcenter.incident.action", "incident", "success", map[string]any{"id": id, "status": status})
	ec.persistLocked()
	ecWriteJSON(w, 200, map[string]any{"incident": ecIncidentDTO(*inc, true), "ret": 0})
}

var _ = sha256.Sum256
var _ = hex.EncodeToString
