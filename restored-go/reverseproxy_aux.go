package main

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ---------- error responses ----------

func (m *reverseproxyManager) errorResponsesUsageLocked() []any {
	usage := []any{}
	for _, rule := range m.rules {
		rk := stringField(rule, "RuleKey")
		add := func(subKey string, p map[string]any) {
			if p == nil {
				return
			}
			gid := stringField(p, "ErrorResponseGroupID")
			if gid == "" {
				return
			}
			usage = append(usage, map[string]any{"RuleKey": rk, "SubKey": subKey, "GroupID": gid})
		}
		if dp, ok := rule["DefaultProxy"].(map[string]any); ok {
			add(rk, dp)
		}
		if pl, ok := rule["ProxyList"].([]any); ok {
			for _, e := range pl {
				if sm, ok := e.(map[string]any); ok {
					add(stringField(sm, "Key"), sm)
				}
			}
		}
	}
	return usage
}

func (m *reverseproxyManager) errorResponsesSettingsLocked() map[string]any {
	cfg := cloneMapMap(m.errorResponsesConfig)
	if _, ok := cfg["Groups"]; !ok || cfg["Groups"] == nil {
		cfg["Groups"] = []any{}
	}
	usage := m.errorResponsesUsageLocked()
	return map[string]any{
		"Config":  cfg,
		"Builtin": cloneMapMap(m.defaults.ErrorResponsesBuiltin),
		"Usage":   usage,
		"Version": m.errorResponsesVer,
	}
}

func (m *reverseproxyManager) handleErrorResponsesRoute(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 2 && segs[1] == "preview" {
		if r.Method != http.MethodPost {
			rpNotFound(w)
			return
		}
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
			return
		}
		cfg, _ := body["Config"].(map[string]any)
		if cfg == nil {
			m.mu.Lock()
			cfg = cloneMapMap(m.errorResponsesConfig)
			m.mu.Unlock()
		}
		groupID := stringField(body, "GroupID")
		status := rpToInt(body["StatusCode"], http.StatusBadGateway)
		waf := boolField(body, "WAF")
		wafUnavailable := boolField(body, "WAFUnavailable")
		ct, text, source := rpResolveErrorResponseFull(cfg, m.defaults, groupID, status, "/example/page", "203.0.113.10", waf, wafUnavailable)
		rpWriteJSON(w, map[string]any{
			"response": map[string]any{"ContentType": ct, "Body": text, "Source": source},
			"ret":      0,
		})
		return
	}
	if len(segs) != 1 {
		rpNotFound(w)
		return
	}
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		settings := m.errorResponsesSettingsLocked()
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0, "settings": settings})
	case http.MethodPut:
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
			return
		}
		m.mu.Lock()
		if ver, ok := body["Version"].(string); ok && ver != m.errorResponsesVer {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "ErrorResponsesConflict", "ret": 2})
			return
		}
		inCfg, _ := body["Config"].(map[string]any)
		newCfg := rpNormalizeErrorConfig(inCfg)
		// Apply replacements to config default group and subrule references.
		replacements := map[string]string{}
		if rm, ok := body["Replacements"].(map[string]any); ok {
			for k, v := range rm {
				if s, ok := v.(string); ok && s != "" {
					replacements[k] = s
				}
			}
		}
		if len(replacements) > 0 {
			if s, ok := newCfg["DefaultGroupID"].(string); ok {
				if rep, ok := replacements[s]; ok {
					newCfg["DefaultGroupID"] = rep
				}
			}
		}
		// Check removed groups still referenced.
		oldGroups := map[string]bool{}
		if arr, ok := m.errorResponsesConfig["Groups"].([]any); ok {
			for _, e := range arr {
				if gm, ok := e.(map[string]any); ok {
					oldGroups[stringField(gm, "ID")] = true
				}
			}
		}
		newGroups := map[string]bool{"builtin": true}
		if arr, ok := newCfg["Groups"].([]any); ok {
			for _, e := range arr {
				if gm, ok := e.(map[string]any); ok {
					newGroups[stringField(gm, "ID")] = true
				}
			}
		}
		usage := m.errorResponsesUsageLocked()
		for _, e := range usage {
			um, _ := e.(map[string]any)
			gid := stringField(um, "GroupID")
			if rep, ok := replacements[gid]; ok {
				gid = rep
			}
			if gid != "" && gid != "builtin" && !newGroups[gid] {
				m.mu.Unlock()
				rpWriteJSON(w, map[string]any{"msg": "ErrorResponsesGroupInUse", "ret": 2})
				return
			}
		}
		// Apply replacements to subrules.
		if len(replacements) > 0 {
			for _, rule := range m.rules {
				apply := func(p map[string]any) {
					if p == nil {
						return
					}
					cur := stringField(p, "ErrorResponseGroupID")
					if rep, ok := replacements[cur]; ok {
						p["ErrorResponseGroupID"] = rep
					}
				}
				if dp, ok := rule["DefaultProxy"].(map[string]any); ok {
					apply(dp)
				}
				if pl, ok := rule["ProxyList"].([]any); ok {
					for _, e := range pl {
						if sm, ok := e.(map[string]any); ok {
							apply(sm)
						}
					}
				}
			}
		}
		m.errorResponsesConfig = newCfg
		m.errorResponsesVer = rpHashAny(newCfg)
		m.rebuildRuntimeLocked()
		m.saveLocked()
		settings := m.errorResponsesSettingsLocked()
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0, "settings": settings})
	default:
		rpNotFound(w)
	}
}

// ---------- auth pages ----------

func rpValidateAuthTemplate(t map[string]any) bool {
	if stringField(t, "id") == "" || stringField(t, "name") == "" || stringField(t, "layout") == "" {
		return false
	}
	form, ok := t["form"].(map[string]any)
	if !ok || form == nil {
		return false
	}
	if _, ok := form["allowedProviders"]; !ok {
		return false
	}
	if stringField(form, "mode") == "" {
		return false
	}
	return true
}

func (m *reverseproxyManager) authPagesUsageLocked() []any {
	usage := []any{}
	for _, rule := range m.rules {
		rk := stringField(rule, "RuleKey")
		add := func(subKey string, p map[string]any) {
			if p == nil {
				return
			}
			tid := ""
			for _, k := range []string{"AuthPageTemplateID", "AuthPageID", "LoginPageTemplateID", "LoginPageID"} {
				if s := stringField(p, k); s != "" {
					tid = s
					break
				}
			}
			if tid == "" {
				if op, ok := p["OtherParams"].(map[string]any); ok {
					for _, k := range []string{"AuthPageTemplateID", "AuthPageID", "LoginPageTemplateID", "LoginPageID"} {
						if s := stringField(op, k); s != "" {
							tid = s
							break
						}
					}
				}
			}
			if tid == "" {
				return
			}
			usage = append(usage, map[string]any{"RuleKey": rk, "SubKey": subKey, "TemplateID": tid})
		}
		if dp, ok := rule["DefaultProxy"].(map[string]any); ok {
			add(rk, dp)
		}
		if pl, ok := rule["ProxyList"].([]any); ok {
			for _, e := range pl {
				if sm, ok := e.(map[string]any); ok {
					add(stringField(sm, "Key"), sm)
				}
			}
		}
	}
	return usage
}

func (m *reverseproxyManager) authPagesSettingsLocked() map[string]any {
	cfg := cloneMapMap(m.authPagesConfig)
	if _, ok := cfg["templates"]; !ok || cfg["templates"] == nil {
		cfg["templates"] = []any{}
	}
	if _, ok := cfg["assets"]; !ok || cfg["assets"] == nil {
		cfg["assets"] = []any{}
	}
	builtins := []any{}
	if m.defaults.AuthPagesBuiltin != nil {
		builtins = append(builtins, cloneMapMap(m.defaults.AuthPagesBuiltin))
	}
	providers := cloneAny(m.defaults.AuthPageProviders)
	if providers == nil {
		providers = []any{}
	}
	return map[string]any{
		"Config":              cfg,
		"Builtins":            builtins,
		"Providers":           providers,
		"Usage":               m.authPagesUsageLocked(),
		"Version":             m.authPagesVer,
		"ConfigurationIssues": m.authPagesIssues,
	}
}

func rpRenderAuthPage(cfg map[string]any, defaults rpDefaults, rule any, lang string, dark bool) (string, bool) {
	templateID := ""
	if rm, ok := rule.(map[string]any); ok {
		templateID = stringField(rm, "templateID")
	}
	var tmpl map[string]any
	if templateID != "" && templateID != "builtin" {
		if arr, ok := cfg["templates"].([]any); ok {
			for _, e := range arr {
				if tm, ok := e.(map[string]any); ok && stringField(tm, "id") == templateID {
					tmpl = tm
					break
				}
			}
		}
		if tmpl == nil {
			return "", false
		}
	} else {
		tmpl = defaults.AuthPagesBuiltin
	}
	if tmpl == nil {
		return "", false
	}
	if !rpValidateAuthTemplate(tmpl) {
		return "", false
	}
	langTag := "zh-CN"
	switch strings.ToLower(lang) {
	case "en", "en-us":
		langTag = "en-US"
	case "zh", "zh-cn":
		langTag = "zh-CN"
	case "zh-tw", "zh-hant":
		langTag = "zh-TW"
	}
	theme := "light"
	if dark {
		theme = "dark"
	}
	title := stringField(tmpl, "title")
	if title == "" {
		title = stringField(tmpl, "name")
	}
	brand := stringField(tmpl, "brand")
	if brand == "" {
		brand = "Lucky"
	}
	footer := stringField(tmpl, "footer")
	desc := stringField(tmpl, "description")
	accent := stringField(tmpl, "accentColor")
	if accent == "" {
		accent = "#2563eb"
	}
	var sb strings.Builder
	sb.WriteString("<!doctype html>\n")
	sb.WriteString("<html lang=\"" + langTag + "\" data-theme=\"" + theme + "\" class=\"styles-loaded\">\n")
	sb.WriteString("  <head><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; font-src data:; form-action 'none'; base-uri 'none'; connect-src 'none'\">\n")
	sb.WriteString("    <meta charset=\"UTF-8\" />\n")
	sb.WriteString("    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0, maximum-scale=5.0, user-scalable=yes\" />\n")
	sb.WriteString("    <title>" + html.EscapeString(title) + "</title>\n")
	sb.WriteString("    <style>:root{--accent:" + accent + "}body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:" + map[bool]string{true: "#111827", false: "#f8fafc"}[dark] + ";color:" + map[bool]string{true: "#f9fafb", false: "#111827"}[dark] + ";display:flex;align-items:center;justify-content:center;min-height:100vh}.card{max-width:420px;width:90%;padding:32px;border-radius:16px;background:" + map[bool]string{true: "#1f2937", false: "#ffffff"}[dark] + ";box-shadow:0 10px 30px rgba(0,0,0,.15);text-align:center}.brand{font-size:28px;font-weight:700;color:var(--accent)}.btn{display:block;width:100%;padding:12px;margin-top:12px;border-radius:8px;background:var(--accent);color:#fff;border:0;font-size:16px}</style>\n")
	sb.WriteString("  </head>\n  <body>\n    <main class=\"card\">\n")
	sb.WriteString("      <div class=\"brand\">" + html.EscapeString(brand) + "</div>\n")
	if desc != "" {
		sb.WriteString("      <p class=\"desc\">" + html.EscapeString(desc) + "</p>\n")
	}
	sb.WriteString("      <h1>" + html.EscapeString(title) + "</h1>\n")
	sb.WriteString("      <form method=\"post\" action=\"\"><input type=\"password\" name=\"password\" placeholder=\"Password\" /><button class=\"btn\" type=\"submit\">Login</button></form>\n")
	if footer != "" {
		sb.WriteString("      <footer>" + html.EscapeString(footer) + "</footer>\n")
	}
	sb.WriteString("    </main>\n  </body>\n</html>\n")
	return sb.String(), true
}

func (m *reverseproxyManager) handleAuthPagesRoute(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 2 && segs[1] == "preview" {
		if r.Method != http.MethodPost {
			rpNotFound(w)
			return
		}
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
			return
		}
		cfg, _ := body["Config"].(map[string]any)
		if cfg == nil {
			m.mu.Lock()
			cfg = cloneMapMap(m.authPagesConfig)
			m.mu.Unlock()
		}
		lang := stringField(body, "Language")
		dark := boolField(body, "Dark")
		out, ok := rpRenderAuthPage(cfg, m.defaults, body["Rule"], lang, dark)
		if !ok {
			rpWriteJSON(w, map[string]any{"msg": "AuthPageInvalidForm", "ret": 2})
			return
		}
		rpWriteJSON(w, map[string]any{"html": out, "ret": 0})
		return
	}
	if len(segs) != 1 {
		rpNotFound(w)
		return
	}
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		settings := m.authPagesSettingsLocked()
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0, "settings": settings})
	case http.MethodPut:
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
			return
		}
		m.mu.Lock()
		if ver, ok := body["Version"].(string); ok && ver != m.authPagesVer {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "AuthPageConflict", "ret": 2})
			return
		}
		inCfg, _ := body["Config"].(map[string]any)
		newCfg := rpNormalizeAuthConfig(inCfg)
		// Validate templates.
		if arr, ok := newCfg["templates"].([]any); ok {
			seen := map[string]bool{}
			for _, e := range arr {
				tm, ok := e.(map[string]any)
				if !ok || !rpValidateAuthTemplate(tm) {
					m.mu.Unlock()
					rpWriteJSON(w, map[string]any{"msg": "AuthPageInvalidForm", "ret": 2})
					return
				}
				id := stringField(tm, "id")
				if id == "" || id == "builtin" || seen[id] {
					m.mu.Unlock()
					rpWriteJSON(w, map[string]any{"msg": "AuthPageInvalidForm", "ret": 2})
					return
				}
				seen[id] = true
			}
		}
		if arr, ok := newCfg["assets"].([]any); ok {
			for _, e := range arr {
				if am, ok := e.(map[string]any); ok {
					if _, exists := am["data"]; !exists {
						am["data"] = ""
					}
				}
			}
		}
		m.authPagesConfig = newCfg
		m.authPagesVer = rpHashAny(newCfg)
		m.saveLocked()
		settings := m.authPagesSettingsLocked()
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0, "settings": settings})
	default:
		rpNotFound(w)
	}
}

// ---------- CGI ----------

func rpCGIPublicInstance(inst map[string]any, includeRuntime bool) map[string]any {
	out := map[string]any{}
	for k, v := range inst {
		if !includeRuntime && (k == "ActiveConns" || k == "LastError") {
			continue
		}
		out[k] = v
	}
	if includeRuntime {
		out["ActiveConns"] = 0
		out["LastError"] = ""
	}
	return out
}

func (m *reverseproxyManager) handleCGIRoute(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) >= 2 && segs[1] == "list" {
		if r.Method != http.MethodGet {
			rpNotFound(w)
			return
		}
		m.mu.Lock()
		var list any
		if len(m.cgiInstances) > 0 {
			arr := make([]any, 0, len(m.cgiInstances))
			for _, inst := range m.cgiInstances {
				arr = append(arr, rpCGIPublicInstance(inst, true))
			}
			list = arr
		}
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"list": list, "ret": 0})
		return
	}
	if len(segs) >= 2 && segs[1] == "selectlist" {
		if r.Method != http.MethodGet {
			rpNotFound(w)
			return
		}
		m.mu.Lock()
		var list any
		if len(m.cgiInstances) > 0 {
			arr := make([]any, 0, len(m.cgiInstances))
			for _, inst := range m.cgiInstances {
				arr = append(arr, map[string]any{
					"Key": stringField(inst, "Key"), "Name": stringField(inst, "Name"),
					"Enable": boolField(inst, "Enable"), "Remark": stringField(inst, "Remark"),
				})
			}
			list = arr
		}
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"list": list, "ret": 0})
		return
	}
	if len(segs) == 1 {
		if r.Method != http.MethodPost {
			rpNotFound(w)
			return
		}
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
			return
		}
		name := strings.TrimSpace(stringField(body, "Name"))
		if name == "" {
			rpWriteJSON(w, map[string]any{"msg": "CGIInstanceNameCannotBeEmpty", "ret": 2})
			return
		}
		m.mu.Lock()
		key := randomKeyAlphaNum(16)
		for m.findCGILocked(key) >= 0 {
			key = randomKeyAlphaNum(16)
		}
		inst := rpNormalizeCGI(map[string]any{"Name": name}, key)
		m.cgiInstances = append(m.cgiInstances, inst)
		m.saveLocked()
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0})
		return
	}
	key := segs[1]
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		idx := m.findCGILocked(key)
		if idx < 0 {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "CGIInstanceNotFound", "ret": 2})
			return
		}
		inst := rpCGIPublicInstance(m.cgiInstances[idx], false)
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"instance": inst, "ret": 0})
	case http.MethodPut:
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
			return
		}
		m.mu.Lock()
		idx := m.findCGILocked(key)
		if idx < 0 {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "CGIInstanceNotFound", "ret": 2})
			return
		}
		cur := m.cgiInstances[idx]
		merged := rpMergeMaps(deepCopyMap(cur), body)
		norm := rpNormalizeCGI(merged, key)
		m.cgiInstances[idx] = norm
		m.saveLocked()
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0})
	case http.MethodDelete:
		m.mu.Lock()
		idx := m.findCGILocked(key)
		if idx < 0 {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "CGIInstanceNotFound", "ret": 2})
			return
		}
		m.cgiInstances = append(m.cgiInstances[:idx], m.cgiInstances[idx+1:]...)
		m.saveLocked()
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0})
	default:
		rpNotFound(w)
	}
}

func (m *reverseproxyManager) findCGILocked(key string) int {
	for i, inst := range m.cgiInstances {
		if stringField(inst, "Key") == key {
			return i
		}
	}
	return -1
}

// ---------- custom configuration check ----------

var rpNginxAllowedDirectives = map[string]bool{
	"add_header": true, "more_set_headers": true, "more_clear_headers": true,
	"proxy_set_header": true, "proxy_hide_header": true, "proxy_pass_header": true,
	"client_max_body_size": true, "expires": true, "add_trailer": true,
	"proxy_cookie_path": true, "proxy_cookie_domain": true, "proxy_redirect": true,
}

func rpCheckNginxConf(conf string) (string, bool) {
	conf = strings.TrimSpace(conf)
	if conf == "" {
		return "", true
	}
	lines := strings.Split(conf, "\n")
	firstLine := ""
	for _, ln := range lines {
		if t := strings.TrimSpace(ln); t != "" {
			firstLine = t
			break
		}
	}
	if firstLine == "" {
		return "", true
	}
	token := strings.Fields(firstLine)[0]
	if token == "location" {
		// Validate directives inside location block.
		open := strings.Index(conf, "{")
		close := strings.LastIndex(conf, "}")
		inner := ""
		if open >= 0 && close > open {
			inner = conf[open+1 : close]
		} else {
			inner = strings.TrimSpace(strings.TrimPrefix(firstLine, "location"))
		}
		for _, stmt := range strings.Split(inner, ";") {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" {
				continue
			}
			fields := strings.Fields(stmt)
			if len(fields) == 0 {
				continue
			}
			d := fields[0]
			if !rpNginxAllowedDirectives[d] {
				return fmt.Sprintf("Nginx Conf error: unknown subconfig in path [%s]: 不支持的指令: %s", stmt, d), false
			}
		}
		return "", true
	}
	if !rpNginxAllowedDirectives[token] {
		return "Nginx Conf error: 不支持的指令: " + token, false
	}
	return "", true
}

func (m *reverseproxyManager) handleCustomConfigRoute(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) != 2 || segs[1] != "check" {
		rpNotFound(w)
		return
	}
	if r.Method != http.MethodPost {
		rpNotFound(w)
		return
	}
	body, err := rpReadBodyMap(r)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"msg": "invalid custom configuration request", "ret": 1})
		return
	}
	rawConf, ok := body["configuration"]
	if !ok {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"msg": "invalid custom configuration request", "ret": 1})
		return
	}
	conf, _ := rawConf.(string)
	if msg, ok := rpCheckNginxConf(conf); !ok {
		rpWriteJSON(w, map[string]any{"msg": msg, "ret": 2})
		return
	}
	rpWriteJSON(w, map[string]any{"ret": 0})
}

// ---------- user-agent filter ----------

func rpUACheckResponse(body map[string]any) map[string]any {
	mode := stringField(body, "SafeUserAgentMode")
	keywords := rpStringListString(body["UserAgentfilter"])
	regexes := rpStringListString(body["UserAgentRegex"])
	samples := rpStringListString(body["samples"])
	results := make([]any, 0, len(samples))
	for _, sample := range samples {
		res, errCode, msg, idx, detail := rpUAEval(mode, keywords, regexes, sample)
		if errCode != "" {
			ue := map[string]any{"code": errCode}
			if strings.HasPrefix(errCode, "UserAgentRegex") {
				ue["index"] = idx
				ue["detail"] = detail
			}
			return map[string]any{
				"errorCode": errCode, "msg": msg, "ret": 2, "userAgentError": ue,
			}
		}
		item := map[string]any{"source": res.Source, "allowed": res.Allowed, "matched": res.Matched}
		if res.MatchType != "" {
			item["matchType"] = res.MatchType
			item["ruleIndex"] = res.RuleIndex
			item["matchedText"] = res.MatchedText
		}
		results = append(results, item)
	}
	// Validate mode/regex even with no samples.
	if mode != "blacklist" && mode != "whitelist" {
		return map[string]any{
			"errorCode": "UserAgentFilterInvalidMode", "msg": "请选择有效的 UserAgent 过滤模式。", "ret": 2,
			"userAgentError": map[string]any{"code": "UserAgentFilterInvalidMode"},
		}
	}
	for i, pat := range regexes {
		if pat == "" {
			continue
		}
		if _, err := regexp.Compile(pat); err != nil {
			detail := rpRegexErrorDetail(err)
			return map[string]any{
				"errorCode": "UserAgentRegexInvalid",
				"msg":       fmt.Sprintf("正则第 %d 行无效：%s", i+1, detail),
				"ret":       2,
				"userAgentError": map[string]any{
					"code": "UserAgentRegexInvalid", "index": i + 1, "detail": detail,
				},
			}
		}
	}
	return map[string]any{"results": results, "ret": 0}
}

func rpRegexErrorDetail(err error) string {
	s := err.Error()
	if idx := strings.Index(s, "error parsing regexp: "); idx >= 0 {
		s = s[idx+len("error parsing regexp: "):]
	}
	if idx := strings.Index(s, ": `"); idx >= 0 {
		s = s[:idx]
	}
	return s
}

func (m *reverseproxyManager) handleUserAgentFilterRoute(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 2 && segs[1] == "check" {
		if r.Method != http.MethodPost {
			rpNotFound(w)
			return
		}
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
			return
		}
		rpWriteJSON(w, rpUACheckResponse(body))
		return
	}
	if len(segs) != 1 {
		rpNotFound(w)
		return
	}
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		filter := cloneMapMap(m.globalUA)
		m.mu.Unlock()
		if filter == nil {
			filter = map[string]any{"SafeUserAgentMode": "blacklist", "UserAgentfilter": []any{}, "UserAgentRegex": []any{}}
		}
		rpWriteJSON(w, map[string]any{"filter": filter, "ret": 0})
	case http.MethodPut:
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
			return
		}
		if inner, ok := body["filter"].(map[string]any); ok {
			body = inner
		}
		mode := stringField(body, "SafeUserAgentMode")
		if mode != "blacklist" && mode != "whitelist" {
			rpWriteJSON(w, map[string]any{
				"errorCode": "UserAgentFilterInvalidMode", "msg": "请选择有效的 UserAgent 过滤模式。", "ret": 2,
				"userAgentError": map[string]any{"code": "UserAgentFilterInvalidMode"},
			})
			return
		}
		regexes := rpStringListString(body["UserAgentRegex"])
		for i, pat := range regexes {
			if pat == "" {
				continue
			}
			if _, err := regexp.Compile(pat); err != nil {
				detail := rpRegexErrorDetail(err)
				rpWriteJSON(w, map[string]any{
					"errorCode": "UserAgentRegexInvalid",
					"msg":       fmt.Sprintf("正则第 %d 行无效：%s", i+1, detail),
					"ret":       2,
					"userAgentError": map[string]any{
						"code": "UserAgentRegexInvalid", "index": i + 1, "detail": detail,
					},
				})
				return
			}
		}
		norm := rpNormalizeUAFilter(body)
		m.mu.Lock()
		m.globalUA = norm
		m.rebuildRuntimeLocked()
		m.saveLocked()
		filter := cloneMapMap(m.globalUA)
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"filter": filter, "ret": 0})
	default:
		rpNotFound(w)
	}
}

// ---------- discovery ----------

func (m *reverseproxyManager) discoveryActiveLocked() bool {
	if m.discoveryJob == nil {
		return false
	}
	return stringField(m.discoveryJob, "status") == "running"
}

func (m *reverseproxyManager) handleDiscoveryRoute(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 {
		rpNotFound(w)
		return
	}
	switch segs[1] {
	case "active":
		if r.Method != http.MethodGet {
			rpNotFound(w)
			return
		}
		m.mu.Lock()
		active := m.discoveryActiveLocked()
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{
			"active": active, "ret": 0, "runtimePlatform": "linux",
			"tcpCompatibilityModeSupported": true,
		})
	case "latest":
		if r.Method != http.MethodGet {
			rpNotFound(w)
			return
		}
		rpWriteJSON(w, map[string]any{"msg": "DiscoveryCachedResultExpired", "ret": 1})
	case "status":
		if r.Method != http.MethodGet {
			rpNotFound(w)
			return
		}
		id := ""
		if len(segs) >= 3 {
			id = segs[2]
		}
		m.mu.Lock()
		job := m.discoveryJob
		var out map[string]any
		if job != nil && (id == "" || stringField(job, "jobId") == id) {
			out = deepCopyMap(job)
			out["ret"] = 0
		}
		m.mu.Unlock()
		if out == nil {
			rpWriteJSON(w, map[string]any{"msg": "DiscoveryCachedResultExpired", "ret": 1})
			return
		}
		rpWriteJSON(w, out)
	case "start":
		if r.Method != http.MethodPost {
			rpNotFound(w)
			return
		}
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "DiscoveryInvalidRequest", "ret": 1})
			return
		}
		targets := strings.TrimSpace(stringField(body, "targets"))
		ports := strings.TrimSpace(stringField(body, "ports"))
		if targets == "" || ports == "" {
			rpWriteJSON(w, map[string]any{"msg": "DiscoveryInvalidRequest", "ret": 1})
			return
		}
		m.mu.Lock()
		if m.discoveryActiveLocked() {
			job := m.discoveryJob
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{
				"jobId": job["jobId"], "ruleKey": job["ruleKey"], "status": "running",
				"reused": true, "ret": 0,
			})
			return
		}
		jobID := randomKeyAlphaNum(16)
		ruleKey := stringField(body, "ruleKey")
		m.discoveryJob = map[string]any{
			"jobId": jobID, "ruleKey": ruleKey, "status": "running",
			"startedAt": time.Now().Unix(), "targets": targets, "ports": ports,
			"results": []any{}, "progress": map[string]any{"hostsScanned": 0, "hostsTotal": 0, "found": 0},
		}
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{
			"jobId": jobID, "ruleKey": ruleKey, "status": "running", "reused": false, "ret": 0,
		})
	case "cancel":
		if r.Method != http.MethodPost {
			rpNotFound(w)
			return
		}
		m.mu.Lock()
		if !m.discoveryActiveLocked() {
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"msg": "DiscoveryJobNotRunning", "ret": 1})
			return
		}
		m.discoveryJob["status"] = "canceled"
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0})
	case "skip-host":
		if r.Method != http.MethodPost {
			rpNotFound(w)
			return
		}
		m.mu.Lock()
		active := m.discoveryActiveLocked()
		m.mu.Unlock()
		if !active {
			rpWriteJSON(w, map[string]any{"msg": "DiscoveryHostNotActive", "ret": 1})
			return
		}
		rpWriteJSON(w, map[string]any{"ret": 0})
	case "platform-services":
		if r.Method != http.MethodGet {
			rpNotFound(w)
			return
		}
		rpWriteJSON(w, map[string]any{"ret": 0, "services": nil, "supported": false, "warnings": nil})
	default:
		rpNotFound(w)
	}
}

// ---------- WebAuth sessions ----------

func (m *reverseproxyManager) handleWebAuthRoute(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 || segs[1] != "sessions" {
		rpNotFound(w)
		return
	}
	if len(segs) == 2 {
		switch r.Method {
		case http.MethodGet:
			page := rpQueryInt(r, "page", 1)
			pageSize := rpQueryInt(r, "pageSize", 20)
			if page <= 0 {
				page = 1
			}
			if pageSize <= 0 {
				pageSize = 20
			}
			search := strings.ToLower(r.URL.Query().Get("search"))
			ruleKey := r.URL.Query().Get("ruleKey")
			subRuleKey := r.URL.Query().Get("subRuleKey")
			m.mu.Lock()
			filtered := make([]map[string]any, 0, len(m.webauthSessions))
			for _, s := range m.webauthSessions {
				if ruleKey != "" && stringField(s, "ruleKey") != ruleKey {
					continue
				}
				if subRuleKey != "" && stringField(s, "subRuleKey") != subRuleKey {
					continue
				}
				if search != "" {
					blob := strings.ToLower(fmt.Sprintf("%v", s))
					if !strings.Contains(blob, search) {
						continue
					}
				}
				filtered = append(filtered, s)
			}
			total := len(filtered)
			start := (page - 1) * pageSize
			if start > total {
				start = total
			}
			end := start + pageSize
			if end > total {
				end = total
			}
			list := make([]any, 0, end-start)
			for _, s := range filtered[start:end] {
				list = append(list, cloneMapMap(s))
			}
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{
				"list": list, "page": page, "pageSize": pageSize, "ret": 0, "total": total,
			})
		default:
			rpNotFound(w)
		}
		return
	}
	action := segs[2]
	if action == "delete" && r.Method == http.MethodPost {
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "sessionIds can't empty", "ret": 2})
			return
		}
		arr, _ := body["sessionIds"].([]any)
		if len(arr) == 0 {
			rpWriteJSON(w, map[string]any{"msg": "sessionIds can't empty", "ret": 2})
			return
		}
		ids := map[string]bool{}
		for _, e := range arr {
			if s, ok := e.(string); ok {
				ids[s] = true
			}
		}
		m.mu.Lock()
		out := make([]map[string]any, 0, len(m.webauthSessions))
		for _, s := range m.webauthSessions {
			if !ids[stringField(s, "id")] && !ids[stringField(s, "ID")] {
				out = append(out, s)
			}
		}
		m.webauthSessions = out
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0})
		return
	}
	if action == "clear-subrule" && r.Method == http.MethodPost {
		body, _ := rpReadBodyMap(r)
		ruleKey := stringField(body, "ruleKey")
		subKey := stringField(body, "subRuleKey")
		m.mu.Lock()
		out := make([]map[string]any, 0, len(m.webauthSessions))
		deleted := 0
		for _, s := range m.webauthSessions {
			if stringField(s, "ruleKey") == ruleKey && stringField(s, "subRuleKey") == subKey {
				deleted++
				continue
			}
			out = append(out, s)
		}
		m.webauthSessions = out
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"deleted": deleted, "ret": 0})
		return
	}
	if action == "clear" && r.Method == http.MethodPost {
		m.mu.Lock()
		m.webauthSessions = []map[string]any{}
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0})
		return
	}
	// DELETE /webauth/sessions/:id
	if r.Method == http.MethodDelete {
		id := action
		m.mu.Lock()
		out := make([]map[string]any, 0, len(m.webauthSessions))
		for _, s := range m.webauthSessions {
			if stringField(s, "id") == id || stringField(s, "ID") == id {
				continue
			}
			out = append(out, s)
		}
		m.webauthSessions = out
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0})
		return
	}
	rpNotFound(w)
}

// ---------- message callback channels ----------

func (m *reverseproxyManager) handleMessageCallbackChannels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rpNotFound(w)
		return
	}
	rpWriteJSON(w, map[string]any{"list": []any{}, "ret": 0})
}

// ---------- statistics ----------

func (m *reverseproxyManager) statsEnabledLocked() bool {
	st, _ := m.settings["Statistics"].(map[string]any)
	return boolField(st, "Enable")
}

func rpStatisticsMeta(st map[string]any) map[string]any {
	enabled := boolField(st, "Enable")
	meta := map[string]any{
		"storeGeneration": 0,
		"clockUncertain":  false,
		"coreCheckpoint": map[string]any{
			"sequence": "0", "updatedAt": 0, "requests": 0, "pv": 0,
			"bytesIn": 0, "bytesOut": 0, "status4xx": 0, "status5xx": 0,
			"blockedRequests": 0, "wafMatches": 0,
			"connectionsOpened": 0, "connectionsClosed": 0, "connectionsFailed": 0,
		},
		"quotaDroppedDetails":          0,
		"quotaDroppedWAFDetails":       0,
		"droppedWAFTransactions":       0,
		"quotaDroppedEvidence":         0,
		"pendingMemoryDroppedDetails":  0,
		"pendingMemoryDroppedEvidence": 0,
		"storageQuota": map[string]any{
			"physicalBytes": 0, "logicalBytes": 0, "allocatedBytes": 0,
			"allocationEstimated": false, "reservedBytes": 0,
			"effectiveLimitBytes": 0, "targetLimitBytes": 0,
			"runtimeReserveBytes": 0, "reclaiming": false,
			"diskAvailableBytes": 0, "diskReserveBytes": 0,
			"diskSpaceKnown": false, "diskSpaceLow": false,
		},
		"enabled":                     false,
		"persistStorage":              false,
		"storageMode":                 "",
		"backendStoragePath":          "",
		"memoryMaxStorageBytes":       0,
		"maxStorageBytes":             0,
		"backendEarlyFlushBytes":      0,
		"recordAccessEvents":          false,
		"recordWAFEvents":             false,
		"retentionDays":               0,
		"sessionTimeoutMinutes":       0,
		"maskClientIPInUI":            false,
		"abnormalClient4xxThreshold":  0,
		"abnormalClient5xxThreshold":  0,
		"browserVisitorCookieEnabled": false,
		"visitorCookieMaxAgeDays":     0,
		"uvMode":                      "",
		"wafAvailable":                false,
		"droppedEvents":               0,
		"storageMaintenanceActive":    false,
		"recordingStartedAt":          0,
		"lastSampleAt":                0,
		"lastWriteAt":                 0,
		"lastError":                   "",
		"earliestRecordAt":            0,
		"latestRecordAt":              0,
		"dbSizeBytes":                 0,
	}
	if enabled {
		meta["enabled"] = true
		meta["persistStorage"] = boolField(st, "PersistStorage")
		meta["storageMode"] = stringField(st, "StorageMode")
		meta["backendStoragePath"] = stringField(st, "BackendStoragePath")
		meta["memoryMaxStorageBytes"] = rpToInt(st["MemoryMaxStorageBytes"], 0)
		meta["maxStorageBytes"] = rpToInt(st["MaxStorageBytes"], 0)
		meta["backendEarlyFlushBytes"] = rpToInt(st["BackendEarlyFlushBytes"], 0)
		meta["recordAccessEvents"] = boolField(st, "RecordAccessEvents")
		meta["recordWAFEvents"] = boolField(st, "RecordWAFEvents")
		meta["retentionDays"] = rpToInt(st["RetentionDays"], 0)
		meta["sessionTimeoutMinutes"] = rpToInt(st["SessionTimeoutMinutes"], 0)
		meta["maskClientIPInUI"] = boolField(st, "MaskClientIPInUI")
		meta["abnormalClient4xxThreshold"] = rpToInt(st["AbnormalClient4xxThreshold"], 0)
		meta["abnormalClient5xxThreshold"] = rpToInt(st["AbnormalClient5xxThreshold"], 0)
		meta["browserVisitorCookieEnabled"] = boolField(st, "BrowserVisitorCookieEnabled")
		meta["visitorCookieMaxAgeDays"] = rpToInt(st["VisitorCookieMaxAgeDays"], 0)
		meta["uvMode"] = stringField(st, "UVMode")
	}
	return meta
}

func (m *reverseproxyManager) handleStatisticsRoute(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 {
		rpNotFound(w)
		return
	}
	if m.handleStatisticsExtension(w, r, segs) {
		return
	}
	sub := segs[1]
	switch sub {
	case "summary":
		if r.Method != http.MethodGet {
			rpNotFound(w)
			return
		}
		m.mu.Lock()
		enabled := m.statsEnabledLocked()
		gs := deepCopyMap(m.globalStats)
		m.mu.Unlock()
		if !enabled {
			rpWriteJSON(w, map[string]any{"ret": 0, "summary": map[string]any{"timestamp": 0}, "waf": map[string]any{}})
			return
		}
		now := time.Now().Unix()
		summary := map[string]any{
			"timestamp": now, "requests": gs["requests"], "pv": gs["requests"],
			"bytesIn": gs["bytesIn"], "bytesOut": gs["bytesOut"],
			"status2xx": gs["status2xx"], "status3xx": gs["status3xx"],
			"status4xx": gs["status4xx"], "status5xx": gs["status5xx"],
			"errors": gs["errors"], "blockedRequests": 0, "wafMatches": 0,
		}
		rpWriteJSON(w, map[string]any{"ret": 0, "summary": summary, "waf": map[string]any{}})
	case "meta":
		if r.Method != http.MethodGet {
			rpNotFound(w)
			return
		}
		m.mu.Lock()
		st, _ := m.settings["Statistics"].(map[string]any)
		meta := rpStatisticsMeta(st)
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"meta": meta, "ret": 0})
	case "clear":
		if r.Method != http.MethodPost {
			rpNotFound(w)
			return
		}
		m.mu.Lock()
		m.stats = map[string]map[string]any{}
		m.globalStats = map[string]any{
			"requests": int64(0), "bytesIn": int64(0), "bytesOut": int64(0),
			"status2xx": int64(0), "status3xx": int64(0), "status4xx": int64(0), "status5xx": int64(0),
			"errors": int64(0),
		}
		m.dailySamples = nil
		m.mu.Unlock()
		rpWriteJSON(w, map[string]any{"ret": 0})
	case "storage":
		if len(segs) < 3 {
			rpNotFound(w)
			return
		}
		switch segs[2] {
		case "usage":
			if r.Method != http.MethodGet {
				rpNotFound(w)
				return
			}
			m.mu.Lock()
			enabled := m.statsEnabledLocked()
			m.mu.Unlock()
			if !enabled {
				rpWriteJSON(w, map[string]any{"msg": "statistics service unavailable", "ret": -1})
				return
			}
			rpWriteJSON(w, map[string]any{
				"ret": 0,
				"usage": map[string]any{
					"physicalBytes": 0, "logicalBytes": 0, "allocatedBytes": 0,
					"allocationEstimated": false, "reservedBytes": 0,
					"effectiveLimitBytes": 0, "targetLimitBytes": 0,
					"runtimeReserveBytes": 0, "reclaiming": false,
					"diskAvailableBytes": 0, "diskReserveBytes": 0,
					"diskSpaceKnown": false, "diskSpaceLow": false,
				},
			})
		case "thresholds":
			if r.Method != http.MethodGet {
				rpNotFound(w)
				return
			}
			q := r.URL.Query()
			capVal := int64(0)
			for _, k := range []string{"memoryMaxStorageBytes", "maxStorageBytes", "capacityBytes", "maxBytes", "targetBytes", "warningBytes", "limitBytes"} {
				if v := q.Get(k); v != "" {
					if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
						capVal = n
						break
					}
				}
			}
			if capVal <= 0 {
				rpWriteJSON(w, map[string]any{"msg": "invalid statistics storage capacity", "ret": 1})
				return
			}
			limit := capVal
			warning := capVal * 80 / 100
			reclaim := capVal * 90 / 100
			rpWriteJSON(w, map[string]any{
				"ret": 0,
				"thresholds": map[string]any{
					"warningBytes": warning, "reclaimBytes": reclaim, "limitBytes": limit,
				},
			})
		default:
			rpNotFound(w)
		}
	case "daily":
		if len(segs) < 3 || segs[2] != "samples" {
			rpNotFound(w)
			return
		}
		m.mu.Lock()
		enabled := m.statsEnabledLocked()
		m.mu.Unlock()
		if r.Method == http.MethodDelete {
			if !enabled {
				rpWriteJSON(w, map[string]any{"msg": "statistics service unavailable", "ret": -1})
				return
			}
			m.mu.Lock()
			m.dailySamples = nil
			m.mu.Unlock()
			rpWriteJSON(w, map[string]any{"ret": 0})
			return
		}
		if r.Method != http.MethodGet {
			rpNotFound(w)
			return
		}
		if !enabled {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"msg": "invalid day or address", "ret": -1})
			return
		}
		day := r.URL.Query().Get("day")
		address := r.URL.Query().Get("address")
		if day == "" || address == "" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"msg": "invalid day or address", "ret": -1})
			return
		}
		rpWriteJSON(w, map[string]any{"samples": []any{}, "ret": 0})
	case "export":
		if r.Method != http.MethodGet {
			rpNotFound(w)
			return
		}
		m.mu.Lock()
		enabled := m.statsEnabledLocked()
		gs := deepCopyMap(m.globalStats)
		m.mu.Unlock()
		if !enabled {
			rpWriteJSON(w, map[string]any{"msg": "statistics service unavailable", "ret": 1})
			return
		}
		payload := map[string]any{
			"version": 1, "exportedAt": time.Now().Unix(), "summary": gs,
			"rules": deepCopyMap(m.statsMapForExport()),
		}
		data, _ := json.Marshal(payload)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\"lucky-statistics-export.json\"")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	case "import":
		if r.Method != http.MethodPost {
			rpNotFound(w)
			return
		}
		m.mu.Lock()
		enabled := m.statsEnabledLocked()
		m.mu.Unlock()
		if !enabled {
			rpWriteJSON(w, map[string]any{"msg": "statistics service unavailable", "ret": 2})
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		rpWriteJSON(w, map[string]any{"ret": 0})
	case "ip-access-logs", "log-search", "waf":
		if len(segs) >= 3 && sub == "waf" && segs[2] == "logs" {
			// ok
		} else if sub == "waf" {
			rpNotFound(w)
			return
		}
		if r.Method != http.MethodGet {
			rpNotFound(w)
			return
		}
		q := r.URL.Query()
		valid := false
		for _, k := range []string{"page", "pageSize", "cursor", "start", "end", "from", "to", "ruleKey", "address", "ip", "keyword", "query", "status", "format"} {
			if q.Get(k) != "" {
				valid = true
				break
			}
		}
		if !valid {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": "invalidAccessLogQuery", "ret": 1})
			return
		}
		m.mu.Lock()
		enabled := m.statsEnabledLocked()
		m.mu.Unlock()
		if !enabled {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": "invalidAccessLogQuery", "ret": 1})
			return
		}
		page := rpQueryInt(r, "page", 1)
		pageSize := rpQueryInt(r, "pageSize", 20)
		rpWriteJSON(w, map[string]any{
			"list": []any{}, "page": page, "pageSize": pageSize, "total": 0,
			"hasMore": false, "ret": 0,
		})
	default:
		rpNotFound(w)
	}
}

func (m *reverseproxyManager) statsMapForExport() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]any{}
	for k, v := range m.stats {
		out[k] = deepCopyMap(v)
	}
	return out
}
