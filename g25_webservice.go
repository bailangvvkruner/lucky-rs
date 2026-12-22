package main

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

func (m *reverseproxyManager) handleG25TopLevel(w http.ResponseWriter, r *http.Request, segs []string) bool {
	if len(segs) == 0 {
		return false
	}
	switch segs[0] {
	case "lastlogs":
		if r.Method != http.MethodGet {
			rpWriteJSON(w, map[string]any{"msg": "method not allowed", "ret": 1})
			return true
		}
		m.mu.Lock()
		logs := append([]map[string]any(nil), m.logsList...)
		m.mu.Unlock()
		var last any
		if len(logs) > 0 {
			last = logs[len(logs)-1]
		}
		rpWriteJSON(w, map[string]any{"lastLogs": last, "ret": 0})
		return true
	case "tipinfo":
		if r.Method != http.MethodGet {
			rpWriteJSON(w, map[string]any{"msg": "method not allowed", "ret": 1})
			return true
		}
		m.mu.Lock()
		read := m.g25TipRead
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"needShow": !read, "ret": 0, "version": 2})
		return true
	case "tipread":
		if r.Method != http.MethodPut {
			rpWriteJSON(w, map[string]any{"msg": "method not allowed", "ret": 1})
			return true
		}
		m.mu.Lock()
		m.g25TipRead = true
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0})
		return true
	case "human-verification":
		writeJSON(w, http.StatusNotFound, map[string]any{"code": "unsupported", "msg": "human verification is unavailable", "ret": 1})
		return true
	case "openapi":
		if len(segs) >= 3 && segs[2] == "update" && (segs[1] == "webservice" || segs[1] == "webseivce") {
			writeJSON(w, http.StatusNotFound, map[string]any{"code": "unsupported", "msg": "openapi update is unavailable", "ret": 1})
			return true
		}
	}
	return false
}

func (m *reverseproxyManager) handleG25RuleSubroute(w http.ResponseWriter, r *http.Request, ruleKey, subKey string, rest []string) bool {
	if len(rest) < 2 {
		return false
	}
	action := rest[1]
	m.mu.Lock()
	ruleIdx := m.findRuleLocked(ruleKey)
	var sub map[string]any
	if ruleIdx >= 0 {
		sub, _ = rpGetSub(m.rules[ruleIdx], subKey)
	}
	m.mu.Unlock()

	switch action {
	case "backend-pool":
		if r.Method == http.MethodGet && len(rest) >= 3 && rest[2] == "status" {
			return false // existing handler
		}
		if r.Method != http.MethodPut {
			rpWriteJSON(w, map[string]any{"msg": "InvalidBackendPoolUpdate", "ret": 1})
			return true
		}
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "InvalidBackendPoolUpdate", "ret": 1})
			return true
		}
		bp, hasBP := body["BackendPoolConfig"].(map[string]any)
		if !hasBP || len(bp) == 0 {
			rpWriteJSON(w, map[string]any{"msg": "InvalidBackendPoolUpdate", "ret": 1})
			return true
		}
		m.mu.Lock()
		ruleIdx = m.findRuleLocked(ruleKey)
		if ruleIdx < 0 {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "InvalidBackendPoolUpdate", "ret": 1})
			return true
		}
		rule := m.rules[ruleIdx]
		cur, ok := rpGetSub(rule, subKey)
		if !ok {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "InvalidBackendPoolUpdate", "ret": 1})
			return true
		}
		if ver, ok := body["Version"].(string); ok && ver != "" && ver != rpSubRuleVersion(cur) {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "WebServiceSubRuleChanged", "ret": 2})
			return true
		}
		target := cur
		if inSub, ok := body["SubRule"].(map[string]any); ok && inSub != nil {
			norm := rpNormalizeProxy(inSub, m.defaults.DefaultProxy, subKey != ruleKey, subKey)
			if subKey == ruleKey {
				rule["DefaultProxy"] = norm
			} else if pl, ok := rule["ProxyList"].([]any); ok {
				for i, e := range pl {
					if sm, ok := e.(map[string]any); ok && stringField(sm, "Key") == subKey {
						pl[i] = norm
						break
					}
				}
				rule["ProxyList"] = pl
			}
			target = norm
		}
		op, _ := target["OtherParams"].(map[string]any)
		if op == nil {
			op = map[string]any{}
		}
		op["BackendPool"] = cloneMapMap(bp)
		target["OtherParams"] = op
		version := rpSubRuleVersion(target)
		m.rebuildRuntimeLocked()
		m.reconcileListenersLocked()
		m.saveLocked()
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "", "ret": 0, "version": version})
		return true
	case "downloadfolder":
		if r.Method != http.MethodGet {
			rpWriteJSON(w, map[string]any{"msg": "Invalid mountIndex", "ret": 2})
			return true
		}
		if sub == nil || len(rest) < 3 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "Invalid mountIndex", "ret": 2})
			return true
		}
		if _, err := strconv.Atoi(rest[2]); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "Invalid mountIndex", "ret": 2})
			return true
		}
		// No configured remote mount backend in the restored runtime: provide a
		// structured unsupported response instead of a plain 404.
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "Invalid mountIndex", "ret": 2})
		return true
	case "files":
		isArchive := len(rest) >= 4 && rest[3] == "archive"
		if sub == nil || len(rest) < 3 {
			writeJSON(w, http.StatusNotFound, map[string]any{"code": "not_found"})
			return true
		}
		if _, err := strconv.Atoi(rest[2]); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"code": "not_found"})
			return true
		}
		// File-manager operations require a configured remote filesystem mount,
		// which is not available for this rule/subrule. Keep the official JSON
		// error contract (instead of plain 404 text) for unsupported operations.
		if isArchive {
			writeJSON(w, http.StatusNotFound, map[string]any{"code": "not_found"})
		} else {
			writeJSON(w, http.StatusNotFound, map[string]any{"code": "not_found"})
		}
		return true
	case "updatefolder":
		if len(rest) < 3 {
			writeJSON(w, http.StatusNotFound, map[string]any{"code": "not_found"})
			return true
		}
		op := rest[2]
		switch op {
		case "cancel":
			if r.Method == http.MethodDelete {
				rpWriteJSON(w, map[string]any{"ret": 0})
			} else {
				rpWriteJSON(w, map[string]any{"msg": "TempInfoNotFoundOrExpired", "ret": 2})
			}
			return true
		case "confirm":
			if r.Method != http.MethodPost {
				rpWriteJSON(w, map[string]any{"msg": "method not allowed", "ret": 1})
				return true
			}
			body, _ := rpReadBodyMap(r)
			tempID := stringField(body, "tempId")
			if tempID == "" || sub == nil {
				rpWriteJSON(w, map[string]any{"msg": "TempInfoNotFoundOrExpired", "ret": 2})
				return true
			}
			rpWriteJSON(w, map[string]any{"msg": "TempInfoNotFoundOrExpired", "ret": 2})
			return true
		case "upload":
			if r.Method != http.MethodPost {
				rpWriteJSON(w, map[string]any{"msg": "MountIndexOutOfRange", "ret": 5})
				return true
			}
			mount := r.FormValue("mountIndex")
			if mount == "" {
				mount = r.URL.Query().Get("mountIndex")
			}
			if sub == nil || mount == "" {
				rpWriteJSON(w, map[string]any{"msg": "MountIndexOutOfRange", "ret": 5})
				return true
			}
			if _, err := strconv.Atoi(mount); err != nil {
				rpWriteJSON(w, map[string]any{"msg": "MountIndexOutOfRange", "ret": 5})
				return true
			}
			rpWriteJSON(w, map[string]any{"msg": "MountIndexOutOfRange", "ret": 5})
			return true
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"code": "not_found"})
		return true
	}
	_ = fmt.Sprint
	_ = strings.TrimSpace
	return false
}

// Ensure any accidental malformed subroute returns structured JSON.
func rpStructuredNotFound(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, map[string]any{"code": "not_found"})
}
