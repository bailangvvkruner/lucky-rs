package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

func rpProxySummary(raw map[string]any, isSub bool, key string) map[string]any {
	if raw == nil {
		raw = map[string]any{}
	}
	op := map[string]any{}
	if v, ok := raw["OtherParams"].(map[string]any); ok && v != nil {
		op = cloneMapMap(v)
	}
	locations := raw["Locations"]
	if arr, ok := locations.([]any); ok && len(arr) == 0 {
		locations = nil
	} else if arr, ok := locations.([]string); ok && len(arr) == 0 {
		locations = nil
	}
	var domains any
	if isSub {
		domains = raw["Domains"]
		if arr, ok := domains.([]any); ok && len(arr) == 0 {
			domains = nil
		}
	}
	basic := ""
	if s, ok := raw["BasicAuthUserList"].(string); ok {
		basic = s
	} else if arr, ok := raw["BasicAuthUserList"].([]any); ok {
		parts := make([]string, 0, len(arr))
		for _, e := range arr {
			if s, ok := e.(string); ok {
				parts = append(parts, s)
			}
		}
		basic = strings.Join(parts, "\n")
	}
	enable := false
	remark := ""
	if isSub {
		enable = boolField(raw, "Enable")
		remark = stringField(raw, "Remark")
	}
	webAuth := boolField(raw, "WebAuth")
	if v, ok := op["WebAuth"].(bool); ok {
		webAuth = v
	}
	fsm := raw["FileServerMountList"]
	if fsm == nil {
		fsm = []any{}
	}
	secKeys := raw["SecurityGroupKeys"]
	if secKeys == nil {
		secKeys = []any{}
	}
	return map[string]any{
		"Key":                         key,
		"GroupKey":                    stringField(raw, "GroupKey"),
		"WebServiceType":              rpDefaultString(stringField(raw, "WebServiceType"), "reverseproxy"),
		"Enable":                      enable,
		"DisableStatistics":           boolField(raw, "DisableStatistics"),
		"Locations":                   locations,
		"FileServerMountList":         fsm,
		"EnableBasicAuth":             boolField(raw, "EnableBasicAuth"),
		"WebAuth":                     webAuth,
		"BasicAuthUserList":           basic,
		"AuthSource":                  rpDefaultString(stringField(raw, "AuthSource"), "local"),
		"SecurityGroupKeys":           secKeys,
		"SecurityGroupAccessMode":     rpDefaultString(stringField(raw, "SecurityGroupAccessMode"), "disabled"),
		"SecurityGroupGrantBasicAuth": boolField(raw, "SecurityGroupGrantBasicAuth"),
		"SafeIPMode":                  rpDefaultString(stringField(raw, "SafeIPMode"), "blacklist"),
		"SafeUserAgentMode":           rpDefaultString(stringField(raw, "SafeUserAgentMode"), "blacklist"),
		"Remark":                      remark,
		"Domains":                     domains,
		"CustomOutputText":            stringField(raw, "CustomOutputText"),
		"InitializationError":         stringField(raw, "InitializationError"),
		"LastErrMsg":                  stringField(raw, "LastErrMsg"),
		"CacheEnabled":                boolField(raw, "CacheEnabled"),
		"CaCheTotalSize":              rpToInt(raw["CaCheTotalSize"], 0),
		"CacheFilesTotal":             rpToInt(raw["CacheFilesTotal"], 0),
		"DisplayInFrontendList":       boolField(raw, "DisplayInFrontendList"),
		"CorazaWAF":                   boolField(raw, "CorazaWAF"),
		"OtherParams":                 op,
	}
}

func rpDefaultString(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func rpRuleSummary(rule map[string]any) map[string]any {
	rk := stringField(rule, "RuleKey")
	dp, _ := rule["DefaultProxy"].(map[string]any)
	var proxyList any
	if pl, ok := rule["ProxyList"].([]any); ok && len(pl) > 0 {
		arr := make([]any, 0, len(pl))
		for _, e := range pl {
			if sm, ok := e.(map[string]any); ok {
				arr = append(arr, rpProxySummary(sm, true, stringField(sm, "Key")))
			}
		}
		proxyList = arr
	} else {
		proxyList = []any{}
	}
	message := stringField(rule, "Message")
	ipFilter := stringField(rule, "IPFilterRule")
	return map[string]any{
		"RuleKey":                         rk,
		"RuleName":                        stringField(rule, "RuleName"),
		"IPFilterRule":                    ipFilter,
		"Network":                         rpDefaultString(stringField(rule, "Network"), "tcp"),
		"ListenIP":                        stringField(rule, "ListenIP"),
		"ListenPort":                      rpToInt(rule["ListenPort"], 0),
		"EnableTLS":                       boolField(rule, "EnableTLS"),
		"Enable":                          boolField(rule, "Enable"),
		"DisableStatistics":               boolField(rule, "DisableStatistics"),
		"Message":                         message,
		"Http3":                           boolField(rule, "Http3"),
		"CorazaWAF":                       boolField(rule, "CorazaWAF"),
		"SendRateLimitEnabled":            boolField(rule, "SendRateLimitEnabled"),
		"SendRateLimit":                   rpToInt(rule["SendRateLimit"], 0),
		"ReceRateLimitEnabled":            boolField(rule, "ReceRateLimitEnabled"),
		"ReceRateLimit":                   rpToInt(rule["ReceRateLimit"], 0),
		"SingleConnSendRateLimitEnabled":  boolField(rule, "SingleConnSendRateLimitEnabled"),
		"SingleConnSendRateLimit":         rpToInt(rule["SingleConnSendRateLimit"], 0),
		"SingleConnReceRateLimitEnabled":  boolField(rule, "SingleConnReceRateLimitEnabled"),
		"SingleConnReceRateLimit":         rpToInt(rule["SingleConnReceRateLimit"], 0),
		"SingleIPSendRateLimitEnabled":    boolField(rule, "SingleIPSendRateLimitEnabled"),
		"SingleIPSendRateLimit":           rpToInt(rule["SingleIPSendRateLimit"], 0),
		"SingleIPReceRateLimitEnabled":    boolField(rule, "SingleIPReceRateLimitEnabled"),
		"SingleIPReceRateLimit":           rpToInt(rule["SingleIPReceRateLimit"], 0),
		"SingleIPConnectionsLimitEnabled": boolField(rule, "SingleIPConnectionsLimitEnabled"),
		"SingleIPConnectionsLimit":        rpToInt(rule["SingleIPConnectionsLimit"], 0),
		"FrontRuleListDisplay":            rpDefaultString(stringField(rule, "FrontRuleListDisplay"), "showAll"),
		"DefaultProxy":                    rpProxySummary(dp, false, rk),
		"ProxyList":                       proxyList,
	}
}

func rpLogSettingsExpected(rule map[string]any) map[string]any {
	rk := stringField(rule, "RuleKey")
	keys := []string{rk}
	if pl, ok := rule["ProxyList"].([]any); ok {
		for _, e := range pl {
			if sm, ok := e.(map[string]any); ok {
				keys = append(keys, stringField(sm, "Key"))
			}
		}
	}
	out := map[string]any{}
	for _, k := range keys {
		out["webservice_httpserver_"+k] = map[string]any{
			"localEnabled": false, "locationKey": "", "memoryMaxEntries": 256,
			"retentionDays": 0, "archiveEnabled": false, "status": "active",
		}
		out["webservice_rule:"+k] = map[string]any{
			"localEnabled": false, "locationKey": "", "memoryMaxEntries": 256,
			"retentionDays": 0, "archiveEnabled": false, "status": "active",
		}
		out["webservice_rule_corazawaf:"+k] = map[string]any{
			"localEnabled": false, "locationKey": "", "memoryMaxEntries": 128,
			"retentionDays": 0, "archiveEnabled": false, "status": "active",
		}
	}
	return out
}

func (m *reverseproxyManager) handleRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		var list []any
		if len(m.rules) > 0 {
			list = make([]any, 0, len(m.rules))
			for _, rule := range m.rules {
				list = append(list, rpRuleSummary(rule))
			}
		}
		stats := map[string]any{}
		for _, rule := range m.rules {
			rk := stringField(rule, "RuleKey")
			sm := rpEnsureRuleStatsLocked(m, rule)
			stats[rk] = deepCopyMap(sm)
		}
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0, "ruleList": list, "statistics": stats})
	case http.MethodPost:
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
			return
		}
		m.mu.Lock()
		key := stringField(body, "RuleKey")
		if key == "" || m.findRuleLocked(key) >= 0 {
			for {
				key = randomKeyAlphaNum(16)
				if m.findRuleLocked(key) < 0 {
					break
				}
			}
		}
		rule := rpNormalizeRule(body, key, m.defaults)
		rule["RuleKey"] = key
		if dp, ok := rule["DefaultProxy"].(map[string]any); ok {
			dp["Key"] = key
		}
		m.rules = append(m.rules, rule)
		m.rebuildRuntimeLocked()
		m.reconcileListenersLocked()
		m.saveLocked()
		m.addLogLocked("info", fmt.Sprintf("规则 %s（%s）已添加：%s :%d", stringField(rule, "RuleName"), key, stringField(rule, "Network"), rpToInt(rule["ListenPort"], 0)))
		resp := map[string]any{
			"clientAuth":          nil,
			"logSettingsExpected": rpLogSettingsExpected(rule),
			"msg":                 "",
			"ret":                 0,
			"rule":                rule,
		}
		m.mu.Unlock()
		rpWriteJSON(w, resp)
	default:
		rpNotFound(w)
	}
}

func (m *reverseproxyManager) handleRule(w http.ResponseWriter, r *http.Request, key string) {
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		idx := m.findRuleLocked(key)
		if idx < 0 {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "WebServiceRuleNotFound [" + key + "]", "ret": 12})
			return
		}
		rule := m.rules[idx]
		resp := map[string]any{"clientAuth": nil, "ret": 0, "rule": deepCopyMap(rule), "version": rpRuleVersion(rule)}
		m.mu.Unlock()
		rpWriteJSON(w, resp)
	case http.MethodPut:
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
			return
		}
		m.mu.Lock()
		idx := m.findRuleLocked(key)
		if idx < 0 {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{
				"errorCode": "WebServiceRuleNotFound",
				"msg":       "主规则不存在，请刷新规则列表后重试。 [" + key + "]",
				"ret":       1,
			})
			return
		}
		oldEnable := boolField(m.rules[idx], "Enable")
		rule := rpNormalizeRule(body, key, m.defaults)
		rule["RuleKey"] = key
		if dp, ok := rule["DefaultProxy"].(map[string]any); ok {
			dp["Key"] = key
		}
		m.rules[idx] = rule
		m.rebuildRuntimeLocked()
		m.reconcileListenersLocked()
		m.saveLocked()
		newEnable := boolField(rule, "Enable")
		if oldEnable != newEnable {
			if newEnable {
				m.addLogLocked("info", fmt.Sprintf("规则 %s（%s）已启用", stringField(rule, "RuleName"), key))
			} else {
				m.addLogLocked("info", fmt.Sprintf("规则 %s（%s）已停用", stringField(rule, "RuleName"), key))
			}
		}
		m.addLogLocked("info", fmt.Sprintf("规则 %s（%s）已更新：%s :%d", stringField(rule, "RuleName"), key, stringField(rule, "Network"), rpToInt(rule["ListenPort"], 0)))
		resp := map[string]any{
			"clientAuth":          nil,
			"logSettingsExpected": rpLogSettingsExpected(rule),
			"msg":                 "",
			"ret":                 0,
			"rule":                rule,
		}
		m.mu.Unlock()
		rpWriteJSON(w, resp)
	case http.MethodDelete:
		m.mu.Lock()
		idx := m.findRuleLocked(key)
		if idx < 0 {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "删除反向代理规则出错:ItemNotFoundForKey " + key, "ret": 3})
			return
		}
		rule := m.rules[idx]
		m.rules = append(m.rules[:idx], m.rules[idx+1:]...)
		m.rebuildRuntimeLocked()
		m.reconcileListenersLocked()
		m.saveLocked()
		m.addLogLocked("info", fmt.Sprintf("规则 %s（%s）已删除", stringField(rule, "RuleName"), key))
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "", "ret": 0})
	default:
		rpNotFound(w)
	}
}

// ---------- groups ----------

func (m *reverseproxyManager) handleGroupsRoute(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 1 {
		m.handleGroups(w, r)
		return
	}
	switch segs[1] {
	case "orderadjustment":
		if r.Method != http.MethodPut {
			rpNotFound(w)
			return
		}
		var keys []string
		if err := json.NewDecoder(r.Body).Decode(&keys); err != nil {
			rpWriteJSON(w, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		m.mu.Lock()
		byKey := map[string]map[string]any{}
		for _, g := range m.groups {
			byKey[stringField(g, "Key")] = g
		}
		newGroups := make([]map[string]any, 0, len(m.groups))
		used := map[string]bool{}
		for _, k := range keys {
			if g, ok := byKey[k]; ok && !used[k] {
				newGroups = append(newGroups, g)
				used[k] = true
			}
		}
		for _, g := range m.groups {
			k := stringField(g, "Key")
			if !used[k] {
				newGroups = append(newGroups, g)
			}
		}
		m.groups = newGroups
		m.saveLocked()
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0})
	case "subrulecount":
		if r.Method != http.MethodGet {
			rpNotFound(w)
			return
		}
		groupKey := r.URL.Query().Get("groupKey")
		m.mu.Lock()
		count := 0
		for _, rule := range m.rules {
			if pl, ok := rule["ProxyList"].([]any); ok {
				for _, e := range pl {
					if sm, ok := e.(map[string]any); ok {
						gk := stringField(sm, "GroupKey")
						if groupKey == "" || groupKey == "default" {
							if gk == "" {
								count++
							}
						} else if gk == groupKey {
							count++
						}
					}
				}
			}
		}
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"count": count, "ret": 0})
	default:
		// /groups/:key variant
		key := segs[1]
		if r.Method == http.MethodDelete {
			m.mu.Lock()
			idx := m.findGroupLocked(key)
			if idx < 0 {
				m.mu.Unlock()
				rpWriteJSON(w, map[string]any{"msg": "GroupNotFound", "ret": 2})
				return
			}
			m.deleteGroupLocked(idx)
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"ret": 0})
			return
		}
		rpNotFound(w)
	}
}

func (m *reverseproxyManager) deleteGroupLocked(idx int) {
	key := stringField(m.groups[idx], "Key")
	m.groups = append(m.groups[:idx], m.groups[idx+1:]...)
	for _, rule := range m.rules {
		if pl, ok := rule["ProxyList"].([]any); ok {
			for _, e := range pl {
				if sm, ok := e.(map[string]any); ok && stringField(sm, "GroupKey") == key {
					sm["GroupKey"] = ""
				}
			}
		}
	}
	m.saveLocked()
}

func (m *reverseproxyManager) handleGroups(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		list := make([]any, 0, len(m.groups))
		counts := map[string]any{"": 0}
		for _, g := range m.groups {
			key := stringField(g, "Key")
			list = append(list, map[string]any{"Key": key, "Name": stringField(g, "Name")})
			counts[key] = 0
		}
		ungrouped := 0
		for _, rule := range m.rules {
			if pl, ok := rule["ProxyList"].([]any); ok {
				for _, e := range pl {
					if sm, ok := e.(map[string]any); ok {
						gk := stringField(sm, "GroupKey")
						if gk == "" {
							ungrouped++
						} else if _, ok := counts[gk]; ok {
							counts[gk] = rpToInt(counts[gk], 0) + 1
						} else {
							ungrouped++
						}
					}
				}
			}
		}
		counts[""] = ungrouped
		if ungrouped > 0 {
			counts["default"] = ungrouped
		}
		resp := map[string]any{"list": list, "ret": 0, "subRuleCounts": counts}
		m.mu.Unlock()
		rpWriteJSON(w, resp)
	case http.MethodPost:
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
			return
		}
		name := strings.TrimSpace(stringField(body, "Name"))
		if name == "" {
			rpWriteJSON(w, map[string]any{"msg": "GroupNameCannotBeEmpty", "ret": 2})
			return
		}
		m.mu.Lock()
		key := randomKeyAlphaNum(16)
		for m.findGroupLocked(key) >= 0 {
			key = randomKeyAlphaNum(16)
		}
		m.groups = append(m.groups, map[string]any{"Key": key, "Name": name})
		m.saveLocked()
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"key": key, "ret": 0})
	case http.MethodPut:
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
			return
		}
		key := stringField(body, "Key")
		m.mu.Lock()
		idx := m.findGroupLocked(key)
		if idx < 0 {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "GroupNotFound", "ret": 4})
			return
		}
		if name := strings.TrimSpace(stringField(body, "Name")); name != "" {
			m.groups[idx]["Name"] = name
		}
		m.saveLocked()
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0})
	case http.MethodDelete:
		key := r.URL.Query().Get("key")
		m.mu.Lock()
		idx := m.findGroupLocked(key)
		if idx < 0 {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "GroupNotFound", "ret": 2})
			return
		}
		m.deleteGroupLocked(idx)
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0})
	default:
		rpNotFound(w)
	}
}

// ---------- rule sub routes ----------

func rpIsSubRouteAction(a string) bool {
	switch a {
	case "logs", "lastlogs", "corazalogs", "accessdetail", "edit-snapshot", "config", "group",
		"backend-errors", "cache", "backend-pool", "dynamic-target-port", "group-subrule-order",
		"httpserver", "disconnect", "subrulegrouporderupdate", "frontRulesDisplayModeChange",
		"files", "downloadfolder", "updatefolder":
		return true
	}
	return false
}

func (m *reverseproxyManager) handleRuleSubRoute(w http.ResponseWriter, r *http.Request, ruleKey string, rest []string) {
	if len(rest) == 0 {
		rpNotFound(w)
		return
	}
	first := rest[0]
	// Rule-level routes
	if first == "subrulegrouporderupdate" {
		m.handleSubGroupOrderUpdate(w, r, ruleKey)
		return
	}
	if first == "group-subrule-order" {
		m.handleSubGroupOrderUpdate(w, r, ruleKey)
		return
	}
	if first == "frontRulesDisplayModeChange" {
		if r.Method != http.MethodPut || len(rest) < 2 {
			rpNotFound(w)
			return
		}
		mode := rest[1]
		if mode != "showAll" && mode != "onlyEnabled" {
			rpWriteJSON(w, map[string]any{"msg": "InvalidFrontRulesDisplayMode", "ret": 2})
			return
		}
		m.mu.Lock()
		idx := m.findRuleLocked(ruleKey)
		if idx < 0 {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "WebServiceRuleNotFound [" + ruleKey + "]", "ret": 12})
			return
		}
		m.rules[idx]["FrontRuleListDisplay"] = mode
		m.rebuildRuntimeLocked()
		m.saveLocked()
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0})
		return
	}
	if first == "httpserver" && len(rest) >= 2 && rest[1] == "logs" {
		m.handleRuleHTTPServerLogs(w, r, ruleKey)
		return
	}
	if first == "accessdetail" {
		m.handleRuleAccessDetail(w, r, ruleKey, "")
		return
	}
	if first == "disconnect" && len(rest) >= 2 {
		m.mu.Lock()
		idx := m.findRuleLocked(ruleKey)
		ok := idx >= 0
		if ok {
			m.addLogLocked("warn", fmt.Sprintf("尝试断开连接 %s：ConnectionLost", rest[1]))
		}
		m.mu.Unlock()
		if !ok {
			rpWriteJSON(w, map[string]any{"msg": "WebServiceRuleNotFound [" + ruleKey + "]", "ret": 12})
			return
		}
		rpWriteJSON(w, map[string]any{"msg": "ConnectionLost", "ret": 12})
		return
	}

	// /rule/:ruleKey/:subKey/...
	if len(rest) < 2 {
		rpNotFound(w)
		return
	}
	subKey := rest[0]
	action := rest[1]
	if m.handleG25RuleSubroute(w, r, ruleKey, subKey, rest) {
		return
	}
	switch action {
	case "logs":
		m.handleSubLogs(w, r, ruleKey, subKey, false)
	case "lastlogs":
		m.handleSubLastLogs(w, r, ruleKey, subKey)
	case "corazalogs":
		m.handleCorazaLogs(w, r, ruleKey, subKey)
	case "accessdetail":
		m.handleRuleAccessDetail(w, r, ruleKey, subKey)
	case "edit-snapshot":
		m.handleEditSnapshot(w, r, ruleKey, subKey)
	case "config":
		m.handleSubConfig(w, r, ruleKey, subKey)
	case "group":
		m.handleSubGroup(w, r, ruleKey, subKey)
	case "backend-errors":
		m.handleBackendErrors(w, r, ruleKey, subKey)
	case "backend-pool":
		if len(rest) >= 3 && rest[2] == "status" {
			m.handleBackendPoolStatus(w, r, ruleKey, subKey)
		} else {
			rpNotFound(w)
		}
	case "dynamic-target-port":
		if len(rest) >= 3 && rest[2] == "status" {
			m.handleDynamicTargetPortStatus(w, r, ruleKey, subKey)
		} else {
			rpNotFound(w)
		}
	case "cache":
		if len(rest) >= 3 && rest[2] == "status" {
			rpWriteJSON(w, map[string]any{"enabled": false, "ret": 0})
		} else {
			rpNotFound(w)
		}
	case "group-subrule-order":
		m.handleSubGroupOrderUpdate(w, r, ruleKey)
	default:
		rpNotFound(w)
	}
}

func rpLogKey(ruleKey, subKey string) string {
	return ruleKey + "\x00" + subKey
}

func (m *reverseproxyManager) handleSubLogs(w http.ResponseWriter, r *http.Request, ruleKey, subKey string, _ bool) {
	if r.Method != http.MethodGet {
		rpNotFound(w)
		return
	}
	page := rpQueryInt(r, "page", 1)
	pageSize := rpQueryInt(r, "pageSize", 10)
	m.mu.Lock()
	idx := m.findRuleLocked(ruleKey)
	if idx < 0 {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "ItemNotFoundForKey " + subKey, "ret": 12})
		return
	}
	if sub, ok := rpGetSub(m.rules[idx], subKey); !ok {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "ItemNotFoundForKey " + subKey, "ret": 12})
		return
	} else if !boolField(sub, "EnableAccessLog") {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "", "ret": 0})
		return
	}
	var all []map[string]any
	if ring := m.accessLogs[rpLogKey(ruleKey, subKey)]; ring != nil {
		all = rpCloneLogMaps(ring.ordered())
	}
	resp := rpPaginateLogs(all, page, pageSize)
	m.mu.Unlock()
	rpWriteJSON(w, resp)
}

func (m *reverseproxyManager) handleSubLastLogs(w http.ResponseWriter, r *http.Request, ruleKey, subKey string) {
	if r.Method != http.MethodGet {
		rpNotFound(w)
		return
	}
	m.mu.Lock()
	idx := m.findRuleLocked(ruleKey)
	if idx < 0 {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "ItemNotFoundForKey " + subKey, "ret": 12})
		return
	}
	if _, ok := rpGetSub(m.rules[idx], subKey); !ok {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "ItemNotFoundForKey " + subKey, "ret": 12})
		return
	}
	var all []map[string]any
	if ring := m.accessLogs[rpLogKey(ruleKey, subKey)]; ring != nil {
		all = ring.ordered()
	}
	limit := 10
	if rt := m.runtime; rt != nil {
		if rule := rt.byKey[ruleKey]; rule != nil {
			if p := rt.proxyByKey[ruleKey][subKey]; p != nil && p.WebListShowLastLogs > 0 {
				limit = p.WebListShowLastLogs
			}
		}
	}
	var out []any
	if len(all) > 0 {
		start := len(all) - limit
		if start < 0 {
			start = 0
		}
		out = make([]any, 0, len(all)-start)
		for i := len(all) - 1; i >= start; i-- {
			out = append(out, rpCloneLogMap(all[i]))
		}
	}
	m.mu.Unlock()
	if out == nil {
		rpWriteJSON(w, map[string]any{"lastLogs": nil, "ret": 0})
		return
	}
	rpWriteJSON(w, map[string]any{"lastLogs": out, "ret": 0})
}

func (m *reverseproxyManager) handleCorazaLogs(w http.ResponseWriter, r *http.Request, ruleKey, subKey string) {
	if r.Method != http.MethodGet {
		rpNotFound(w)
		return
	}
	page := rpQueryInt(r, "page", 1)
	pageSize := rpQueryInt(r, "pageSize", 10)
	rpWriteJSON(w, map[string]any{
		"hasMore": false, "loadedCount": 0, "logs": []any{},
		"page": page, "pageSize": pageSize, "ret": 0, "total": 0, "totalExact": true,
	})
}

func (m *reverseproxyManager) handleRuleHTTPServerLogs(w http.ResponseWriter, r *http.Request, ruleKey string) {
	if r.Method != http.MethodGet {
		rpNotFound(w)
		return
	}
	page := rpQueryInt(r, "page", 1)
	pageSize := rpQueryInt(r, "pageSize", 10)
	m.mu.Lock()
	idx := m.findRuleLocked(ruleKey)
	if idx < 0 {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "WebServiceRuleNotFound [" + ruleKey + "]", "ret": 12})
		return
	}
	rule := m.rules[idx]
	name := stringField(rule, "RuleName")
	filtered := make([]map[string]any, 0)
	for _, e := range m.logsList {
		c := stringField(e, "LogContent")
		if strings.Contains(c, ruleKey) || (name != "" && strings.Contains(c, name)) {
			filtered = append(filtered, e)
		}
	}
	resp := rpPaginateLogs(filtered, page, pageSize)
	m.mu.Unlock()
	rpWriteJSON(w, resp)
}

func (m *reverseproxyManager) handleRuleAccessDetail(w http.ResponseWriter, r *http.Request, ruleKey, subKey string) {
	if r.Method != http.MethodGet {
		rpNotFound(w)
		return
	}
	page := rpQueryInt(r, "page", 1)
	pageSize := rpQueryInt(r, "pageSize", 10)
	m.mu.Lock()
	idx := m.findRuleLocked(ruleKey)
	if idx < 0 {
		m.mu.Unlock()
		key := ruleKey
		if subKey != "" {
			key = subKey
		}
		rpWriteJSON(w, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 12})
		return
	}
	sm := m.stats[ruleKey]
	conns := int64(0)
	ips := map[string]bool{}
	if subKey != "" {
		if st, ok := sm[subKey].(map[string]any); ok {
			conns = rpToInt64(st["Connections"])
		}
		if ring := m.accessLogs[rpLogKey(ruleKey, subKey)]; ring != nil {
			for _, e := range ring.ordered() {
				if ip := stringField(e, "IP"); ip != "" {
					ips[ip] = true
				}
			}
		}
	} else {
		for _, v := range sm {
			if st, ok := v.(map[string]any); ok {
				conns += rpToInt64(st["Connections"])
			}
		}
		for k, ring := range m.accessLogs {
			if strings.HasPrefix(k, ruleKey+"\x00") {
				for _, e := range ring.ordered() {
					if ip := stringField(e, "IP"); ip != "" {
						ips[ip] = true
					}
				}
			}
		}
	}
	m.mu.Unlock()
	rpWriteJSON(w, map[string]any{
		"connectiontotal": conns, "ipTotal": len(ips), "ipVisibleLimit": 8,
		"page": page, "pageSize": pageSize, "protocolConnections": map[string]any{},
		"resList": nil, "ret": 0,
	})
}

func rpToInt64(v any) int64 {
	switch t := v.(type) {
	case int64:
		return t
	case int:
		return int64(t)
	case float64:
		return int64(t)
	}
	return 0
}

func (m *reverseproxyManager) handleEditSnapshot(w http.ResponseWriter, r *http.Request, ruleKey, subKey string) {
	if r.Method != http.MethodGet {
		rpNotFound(w)
		return
	}
	m.mu.Lock()
	idx := m.findRuleLocked(ruleKey)
	if idx < 0 {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "WebServiceRuleNotFound [" + ruleKey + "]", "ret": 1})
		return
	}
	rule := m.rules[idx]
	sub, ok := rpGetSub(rule, subKey)
	if !ok {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "ItemNotFoundForKey " + subKey, "ret": 12})
		return
	}
	ctx := map[string]any{
		"Enable":               boolField(rule, "Enable"),
		"ListenPort":           rpToInt(rule["ListenPort"], 0),
		"FrontendPortRules":    nil,
		"EnableTLS":            boolField(rule, "EnableTLS"),
		"Http3":                boolField(rule, "Http3"),
		"OtherSocketLocations": []any{},
	}
	resp := map[string]any{
		"Context": ctx,
		"SubRule": deepCopyMap(sub),
		"Version": rpSubRuleVersion(sub),
	}
	m.mu.Unlock()
	rpWriteJSON(w, resp)
}

func (m *reverseproxyManager) handleSubConfig(w http.ResponseWriter, r *http.Request, ruleKey, subKey string) {
	if r.Method != http.MethodPut {
		rpNotFound(w)
		return
	}
	body, err := rpReadBodyMap(r)
	if err != nil {
		rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
		return
	}
	m.mu.Lock()
	idx := m.findRuleLocked(ruleKey)
	if idx < 0 {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "WebServiceRuleNotFound [" + ruleKey + "]", "ret": 12})
		return
	}
	rule := m.rules[idx]
	sub, ok := rpGetSub(rule, subKey)
	if !ok {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "ItemNotFoundForKey " + subKey, "ret": 12})
		return
	}
	curVer := rpSubRuleVersion(sub)
	if ver, ok := body["Version"].(string); ok && ver != "" && ver != curVer {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "WebServiceSubRuleChanged", "ret": 2})
		return
	}
	inSub, _ := body["SubRule"].(map[string]any)
	if inSub == nil {
		// allow body to be the subrule itself
		inSub = body
		delete(inSub, "Version")
	}
	norm := rpNormalizeProxy(inSub, m.defaults.DefaultProxy, subKey != ruleKey, subKey)
	if bp, ok := body["BackendPoolConfig"].(map[string]any); ok {
		op, _ := norm["OtherParams"].(map[string]any)
		if op == nil {
			op = map[string]any{}
		}
		op["BackendPool"] = cloneMapMap(bp)
		norm["OtherParams"] = op
	}
	if subKey == ruleKey {
		rule["DefaultProxy"] = norm
	} else {
		if pl, ok := rule["ProxyList"].([]any); ok {
			for i, e := range pl {
				if sm, ok := e.(map[string]any); ok && stringField(sm, "Key") == subKey {
					pl[i] = norm
					break
				}
			}
			rule["ProxyList"] = pl
		}
	}
	m.rebuildRuntimeLocked()
	m.reconcileListenersLocked()
	m.saveLocked()
	m.mu.Unlock()
	rpWriteJSON(w, map[string]any{"msg": "", "ret": 0, "version": rpSubRuleVersion(norm)})
}

func (m *reverseproxyManager) handleSubGroup(w http.ResponseWriter, r *http.Request, ruleKey, subKey string) {
	if r.Method != http.MethodPatch {
		rpNotFound(w)
		return
	}
	body, err := rpReadBodyMap(r)
	if err != nil {
		rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
		return
	}
	m.mu.Lock()
	idx := m.findRuleLocked(ruleKey)
	if idx < 0 {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "WebServiceRuleNotFound [" + ruleKey + "]", "ret": 12})
		return
	}
	rule := m.rules[idx]
	sub, ok := rpGetSub(rule, subKey)
	if !ok {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "ItemNotFoundForKey " + subKey, "ret": 12})
		return
	}
	cur := stringField(sub, "GroupKey")
	if exp, ok := body["expectedGroupKey"]; ok {
		expS, _ := exp.(string)
		if expS != cur {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "SubRuleGroupChanged", "ret": 2})
			return
		}
	}
	newKey := stringField(body, "groupKey")
	if newKey != "" && newKey != "default" && m.findGroupLocked(newKey) < 0 {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "GroupNotFound", "ret": 2})
		return
	}
	if newKey == "default" {
		newKey = ""
	}
	sub["GroupKey"] = newKey
	m.rebuildRuntimeLocked()
	m.saveLocked()
	m.mu.Unlock()
	rpWriteJSON(w, map[string]any{"ret": 0})
}

func (m *reverseproxyManager) handleSubGroupOrderUpdate(w http.ResponseWriter, r *http.Request, ruleKey string) {
	if r.Method != http.MethodPut && r.Method != http.MethodPatch {
		rpNotFound(w)
		return
	}
	var order []string
	var groupKey string
	groupMode := false
	raw, _ := readAllBody(r)
	if err := json.Unmarshal(raw, &order); err != nil {
		var body map[string]any
		if err2 := json.Unmarshal(raw, &body); err2 == nil {
			if _, hasGroup := body["groupKey"]; hasGroup {
				groupMode = true
				groupKey = stringField(body, "groupKey")
				if groupKey == "default" {
					groupKey = ""
				}
			}
			for _, key := range []string{"orderList", "order", "subRuleKeys", "keys"} {
				if arr, ok := body[key].([]any); ok {
					for _, e := range arr {
						if s, ok := e.(string); ok {
							order = append(order, s)
						}
					}
					if len(order) > 0 {
						break
					}
				}
			}
		}
	}
	if len(order) == 0 {
		rpWriteJSON(w, map[string]any{"msg": "InvalidSubRuleOrder", "ret": 2})
		return
	}
	m.mu.Lock()
	idx := m.findRuleLocked(ruleKey)
	if idx < 0 {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "WebServiceRuleNotFound [" + ruleKey + "]", "ret": 12})
		return
	}
	rule := m.rules[idx]
	pl, _ := rule["ProxyList"].([]any)
	byKey := map[string]map[string]any{}
	for _, e := range pl {
		if sm, ok := e.(map[string]any); ok {
			byKey[stringField(sm, "Key")] = sm
		}
	}
	orderIdx := map[string]int{}
	for i, k := range order {
		orderIdx[k] = i
	}
	if !groupMode {
		// Global order: requested keys first, then remaining subrules in original order.
		byKey := map[string]map[string]any{}
		all := make([]map[string]any, 0, len(pl))
		for _, e := range pl {
			if sm, ok := e.(map[string]any); ok {
				byKey[stringField(sm, "Key")] = sm
				all = append(all, sm)
			}
		}
		newList := make([]any, 0, len(all))
		used := map[string]bool{}
		for _, k := range order {
			if sm, ok := byKey[k]; ok && !used[k] {
				newList = append(newList, sm)
				used[k] = true
			}
		}
		for _, sm := range all {
			if !used[stringField(sm, "Key")] {
				newList = append(newList, sm)
			}
		}
		if len(newList) == 0 {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "InvalidSubRuleOrder", "ret": 2})
			return
		}
		rule["ProxyList"] = newList
	} else {
		// Build reordered matching group items while preserving positions of other groups.
		matched := make([]map[string]any, 0)
		matchedPositions := make([]int, 0)
		others := make([]map[string]any, 0)
		for i, e := range pl {
			sm, ok := e.(map[string]any)
			if !ok {
				continue
			}
			gk := stringField(sm, "GroupKey")
			if gk == groupKey && orderIdx[stringField(sm, "Key")] >= 0 {
				matched = append(matched, sm)
				matchedPositions = append(matchedPositions, i)
			} else {
				others = append(others, sm)
			}
		}
		if len(matched) == 0 {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "InvalidSubRuleOrder", "ret": 2})
			return
		}
		sort.SliceStable(matched, func(i, j int) bool {
			return orderIdx[stringField(matched[i], "Key")] < orderIdx[stringField(matched[j], "Key")]
		})
		newList := make([]any, len(pl))
		mi := 0
		oi := 0
		for i := range pl {
			if mi < len(matchedPositions) && matchedPositions[mi] == i {
				newList[i] = matched[mi]
				mi++
			} else if oi < len(others) {
				newList[i] = others[oi]
				oi++
			}
		}
		rule["ProxyList"] = newList
	}
	m.rebuildRuntimeLocked()
	m.saveLocked()
	m.mu.Unlock()
	rpWriteJSON(w, map[string]any{"ret": 0})
}

func readAllBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, fmt.Errorf("empty body")
	}
	defer r.Body.Close()
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 4096)
	for {
		n, err := r.Body.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			if err.Error() == "EOF" {
				return buf, nil
			}
			return buf, nil
		}
	}
}

func (m *reverseproxyManager) handleBackendErrors(w http.ResponseWriter, r *http.Request, ruleKey, subKey string) {
	key := rpLogKey(ruleKey, subKey)
	m.mu.Lock()
	rIdx := m.findRuleLocked(ruleKey)
	if rIdx < 0 {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "SubRuleNotFound", "ret": 2})
		return
	}
	if _, ok := rpGetSub(m.rules[rIdx], subKey); !ok {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "SubRuleNotFound", "ret": 2})
		return
	}
	m.mu.Unlock()
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		list := m.backendErrs[key]
		if list == nil {
			list = []map[string]any{}
		}
		out := make([]any, 0, len(list))
		for i := len(list) - 1; i >= 0 && i >= len(list)-3; i-- {
			out = append(out, list[i])
		}
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"limit": 3, "list": out, "ret": 0})
	case http.MethodDelete:
		m.mu.Lock()
		delete(m.backendErrs, key)
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0})
	case http.MethodPost, http.MethodPut:
		// accept probe/config update as a no-op success
		rpWriteJSON(w, map[string]any{"ret": 0})
	default:
		rpNotFound(w)
	}
}

func (m *reverseproxyManager) handleBackendPoolStatus(w http.ResponseWriter, r *http.Request, ruleKey, subKey string) {
	if r.Method != http.MethodGet {
		rpNotFound(w)
		return
	}
	m.mu.Lock()
	rt := m.runtime
	var proxy *rpProxyConfig
	if rt != nil {
		if rule := rt.byKey[ruleKey]; rule != nil {
			proxy = rt.proxyByKey[ruleKey][subKey]
		}
	}
	if proxy == nil {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"msg": "WebServiceBackendTargetNotFound", "ret": 4})
		return
	}
	bp := proxy.BackendPool
	nodes := []any{}
	if bp != nil {
		if arr, ok := bp["Nodes"].([]any); ok {
			for _, e := range arr {
				if nm, ok := e.(map[string]any); ok {
					nodes = append(nodes, map[string]any{
						"ID":                stringField(nm, "ID"),
						"Address":           stringField(nm, "Address"),
						"Enabled":           true,
						"Weight":            rpToInt(nm["Weight"], 1),
						"Health":            "unknown",
						"Draining":          false,
						"ActiveRequests":    0,
						"MaxActiveRequests": 0,
						"LastProbeResult":   "",
						"LastProbeAtMS":     int64(0),
						"LastSkippedAtMS":   int64(0),
						"LastProbeAgeMS":    int64(-1),
					})
				}
			}
		}
	}
	structured := bp != nil && len(bp) > 0
	retired := false
	probeState := "disabled"
	data := map[string]any{
		"Initialized": true, "Structured": structured, "Retired": retired,
		"ProbeState": probeState, "Nodes": nodes,
	}
	m.mu.Unlock()
	rpWriteJSON(w, map[string]any{"data": data, "msg": "", "ret": 0})
}

func (m *reverseproxyManager) handleDynamicTargetPortStatus(w http.ResponseWriter, r *http.Request, ruleKey, subKey string) {
	if r.Method != http.MethodGet {
		rpNotFound(w)
		return
	}
	m.mu.Lock()
	var proxy *rpProxyConfig
	if rt := m.runtime; rt != nil {
		if rule := rt.byKey[ruleKey]; rule != nil {
			proxy = rt.proxyByKey[ruleKey][subKey]
		}
	}
	if proxy == nil {
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{
			"httpCount": 0, "httpsCount": 0, "items": []any{},
			"msg": "ItemNotFoundForKey " + subKey, "page": 1, "pageSize": 20,
			"ret": 2, "total": 0,
		})
		return
	}
	isDynamic := proxy.WebServiceType == "dynamicTargetPortProxy"
	m.mu.Unlock()
	if !isDynamic {
		rpWriteJSON(w, map[string]any{"msg": "NotDynamicTargetPortProxy", "ret": 3})
		return
	}
	rpWriteJSON(w, map[string]any{
		"ret": 0, "activeTargets": []any{}, "activeCount": 0,
		"cachedTargets": []any{}, "lastRefreshUnix": 0,
	})
}
