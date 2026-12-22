package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// handleG25Early dispatches the G25 integration routes that were previously
// missing from the restored backend. It deliberately runs before the manager
// dispatchers so existing endpoints keep their original behavior.
func (s *Server) handleG25Early(w http.ResponseWriter, r *http.Request, path string) bool {
	// --- account recovery ---
	if strings.HasPrefix(path, "/api/account-recovery/") {
		switch path {
		case "/api/account-recovery/complete", "/api/account-recovery/request", "/api/account-recovery/status":
			if r.Method != http.MethodPost {
				writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": "method_not_allowed", "ret": 1})
				return true
			}
			writeJSON(w, http.StatusForbidden, map[string]any{"code": "unavailable", "ret": 1})
			return true
		}
	}

	// --- auth / 2FA / password ---
	switch {
	case path == "/api/2fa/setting" && r.Method == http.MethodPut:
		s.handle2FASetting(w, r)
		return true
	case path == "/api/twofapassword" && r.Method == http.MethodGet:
		s.handleTwoFAPassword(w, r)
		return true
	case path == "/api/password/verify" && r.Method == http.MethodPut:
		s.handlePasswordVerify(w, r)
		return true
	case path == "/api/logout" && r.Method == http.MethodPut:
		s.auth.revokeToken(s.extractToken(r))
		writeJSON(w, 200, map[string]any{"msg": "已退出登录", "ret": 0})
		return true
	}

	// --- client identity ---
	if path == "/api/clientidentity/settings" {
		s.handleClientIdentitySettings(w, r)
		return true
	}
	if path == "/api/clientidentity/preview" && r.Method == http.MethodPost {
		s.handleClientIdentityPreview(w, r)
		return true
	}

	// --- backup / restore ---
	if path == "/api/configure" && (r.Method == http.MethodGet || r.Method == http.MethodPost) {
		s.handleConfigure(w, r)
		return true
	}
	if path == "/api/restoreconfigureconfirm" && r.Method == http.MethodGet {
		s.handleRestoreConfigureConfirm(w, r)
		return true
	}
	if path == "/api/getfilebase64" && r.Method == http.MethodPost {
		s.handleGetFileBase64(w, r)
		return true
	}

	// --- system / status ---
	switch path {
	case "/api/execgc":
		if r.Method == http.MethodGet {
			runtime.GC()
			debug.FreeOSMemory()
			writeJSON(w, 200, map[string]any{"ret": 0})
			return true
		}
	case "/api/reboot_program":
		if r.Method == http.MethodGet {
			// A real process restart requires an external supervisor. Acknowledge
			// the request instead of terminating the API server unexpectedly.
			writeJSON(w, 200, map[string]any{"msg": "程序重启指令已接收，请通过进程守护服务重启程序", "ret": 0})
			return true
		}
	case "/api/netinterfaces":
		if r.Method == http.MethodGet {
			s.handleNetInterfaces(w, r)
			return true
		}
	case "/api/ntp/sync":
		if r.Method == http.MethodPost {
			s.handleNTPSync(w, r)
			return true
		}
	case "/api/ipregtest":
		if r.Method == http.MethodGet {
			s.handleIPRegTest(w, r)
			return true
		}
	case "/api/global-variables/catalog":
		if r.Method == http.MethodGet {
			if b, err := embeddedData.ReadFile("data/global_variables_catalog.json"); err == nil {
				writeRawJSON(w, 200, b)
				return true
			}
		}
	case "/api/v2l":
		if r.Method == http.MethodPost {
			s.handleV2L(w, r)
			return true
		}
	case "/api/lucky/service":
		if r.Method == http.MethodPut {
			s.handleLuckyService(w, r)
			return true
		}
	case "/api/status":
		if r.Method == http.MethodGet {
			s.handleStatusOverview(w, r)
			return true
		}
	case "/api/statusHistory":
		if r.Method == http.MethodGet {
			s.handleStatusHistoryLegacy(w, r)
			return true
		}
	case "/api/status/history/meta":
		if r.Method == http.MethodGet {
			writeJSON(w, 200, map[string]any{"meta": s.g25.historyMetaCopy(), "ret": 0})
			return true
		}
	case "/api/status/history":
		if r.Method == http.MethodGet {
			s.handleStatusHistoryRange(w, r)
			return true
		}
	case "/api/status/history/clear":
		if r.Method == http.MethodPost {
			s.g25.clearHistory()
			writeJSON(w, 200, map[string]any{"msg": "ok", "ret": 0})
			return true
		}
	case "/api/status/history/config":
		if r.Method == http.MethodPut {
			body, err := readBodyMap(r)
			if err != nil {
				writeJSON(w, 400, map[string]any{"msg": "invalid request", "ret": 1})
				return true
			}
			meta, ok := s.g25.updateHistoryMeta(body)
			if !ok {
				writeJSON(w, 400, map[string]any{"msg": "invalid history configuration", "ret": 1})
				return true
			}
			writeJSON(w, 200, map[string]any{"meta": meta, "ret": 0})
			return true
		}
	case "/api/status/host-process-kill", "/api/status/history/process-kill":
		if r.Method == http.MethodPost {
			s.handleHostProcessKill(w, r)
			return true
		}
	}

	// --- IP allowlist / firewall ---
	if path == "/api/ip-allowlist" && r.Method == http.MethodGet {
		s.handleIPAllowlistList(w, r)
		return true
	}
	if path == "/api/ip-allowlist/file" && (r.Method == http.MethodGet || r.Method == http.MethodPut) {
		s.handleIPAllowlistFile(w, r)
		return true
	}
	if strings.HasPrefix(path, "/api/firewall/") {
		s.handleFirewall(w, r, path)
		return true
	}

	// --- modules ---
	switch {
	case path == "/api/modules/list" && r.Method == http.MethodGet:
		s.handleModulesList(w, r)
		return true
	case path == "/api/modules/hidden" && r.Method == http.MethodPut:
		s.handleModulesHidden(w, r)
		return true
	case path == "/api/modules/more-features" && r.Method == http.MethodPut:
		s.handleModulesMoreFeatures(w, r)
		return true
	case path == "/api/modules/reset-config" && r.Method == http.MethodPost:
		s.handleModulesResetConfig(w, r)
		return true
	case strings.HasPrefix(path, "/api/modules/"):
		if s.handleModuleSubroute(w, r, path) {
			return true
		}
	}

	// --- legacy/simple manager extras ---
	switch path {
	case "/api/cron/lastlogs":
		if r.Method == http.MethodGet {
			s.handleCronLastLogs(w, r)
			return true
		}
	case "/api/ftpserver/ipv4list":
		if r.Method == http.MethodGet {
			writeJSON(w, 200, map[string]any{"ipv4list": g25IPv4List(), "ret": 0})
			return true
		}
	case "/api/ftpserver/lastlogs":
		if r.Method == http.MethodGet {
			s.handleFTPLastLogs(w, r)
			return true
		}
	case "/api/webdav/ipv4list":
		if r.Method == http.MethodGet {
			writeJSON(w, 200, map[string]any{"ipv4list": g25IPv4List(), "ret": 0})
			return true
		}
	case "/api/webdav/lastlogs":
		if r.Method == http.MethodGet {
			s.handleWebDAVLastLogs(w, r)
			return true
		}
	case "/api/storagemanagement/lastlogs":
		if r.Method == http.MethodGet {
			s.handleStorageLastLogs(w, r)
			return true
		}
	case "/api/storagemanagement/mountlistcheck":
		if r.Method == http.MethodPost {
			s.handleStorageMountListCheck(w, r)
			return true
		}
	case "/api/stunrule/logs":
		if r.Method == http.MethodGet {
			s.handleStunRuleLogs(w, r)
			return true
		}
	}
	if strings.HasPrefix(path, "/api/storagemanagement/aliyunpan_auth_post/") && r.Method == http.MethodGet {
		s.handleAliyunpanAuthPost(w, r, path)
		return true
	}

	// --- WOL extras ---
	switch {
	case path == "/api/wol/service" && r.Method == http.MethodGet:
		w.WriteHeader(http.StatusOK)
		return true
	case path == "/api/wol/deviceorderadjustment" && r.Method == http.MethodPut:
		s.handleWOLDeviceOrder(w, r)
		return true
	case path == "/api/wol/device/shutdown" && r.Method == http.MethodGet:
		// Existing manager only handles POST. Route GET through the same logic.
		r2 := r.Clone(r.Context())
		r2.Method = http.MethodPost
		s.wol.handle(w, r2, path)
		return true
	case path == "/api/wol/quickcontrol" || strings.HasPrefix(path, "/api/wol/quickcontrol/"):
		writeJSON(w, http.StatusNotFound, map[string]any{"code": "unsupported", "msg": "quick control requires a configured WOL service", "ret": 1})
		return true
	}

	// --- iconlib enable with arbitrary (non-boolean) value ---
	if strings.HasPrefix(path, "/api/iconlib/sources/") && strings.Contains(path, "/enable/") && r.Method == http.MethodGet {
		rest := strings.TrimPrefix(path, "/api/iconlib/sources/")
		parts := strings.Split(rest, "/")
		if len(parts) == 3 && parts[1] == "enable" && parts[2] != "true" && parts[2] != "false" {
			writeJSON(w, 200, map[string]any{"msg": "IconSourceNotFound", "ret": 2})
			return true
		}
	}

	// --- update API ---
	if path == "/api/update" || strings.HasPrefix(path, "/api/update/") {
		if path == "/api/update/task" && r.Method == http.MethodGet {
			return false // preserve existing task endpoint
		}
		s.handleUpdateAPI(w, r, path)
		return true
	}

	return false
}

// ---- 2FA / password ----

func normalizeTOTPKey(key string) ([]byte, bool) {
	key = strings.ToUpper(strings.TrimSpace(key))
	if len(key) != 16 {
		return nil, false
	}
	for _, c := range key {
		if !((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7')) {
			return nil, false
		}
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(key)
	if err != nil || len(secret) == 0 {
		return nil, false
	}
	return secret, true
}

func hotpTOTP(secret []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", code)
}

func totpCodeForTime(secret []byte, t time.Time) string {
	return hotpTOTP(secret, uint64(t.Unix()/30))
}

func g25VerifyTOTP(key, code string) bool {
	secret, ok := normalizeTOTPKey(key)
	if !ok {
		return false
	}
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	now := time.Now()
	for _, delta := range []int64{-1, 0, 1} {
		if hotpTOTP(secret, uint64((now.Unix()+delta*30)/30)) == code {
			return true
		}
	}
	return false
}

func (s *Server) handle2FASetting(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
		return
	}
	enable := false
	if v, ok := body["TwoFAEnable"].(bool); ok {
		enable = v
	} else if v, ok := body["twoFAEnable"].(bool); ok {
		enable = v
	}
	key := strings.ToUpper(strings.TrimSpace(stringField(body, "TwoFAKey")))
	if key == "" {
		key = strings.ToUpper(strings.TrimSpace(stringField(body, "twoFAKey")))
	}
	code := stringField(body, "TwoFACode")
	if code == "" {
		code = stringField(body, "twoFACode")
	}
	if code == "" {
		code = stringField(body, "confirmCode")
	}
	currentKey := s.cfg.getString("TwoFAKey")
	currentEnabled := s.cfg.getBool("TwoFAEnable", false)

	if enable {
		if key != "" {
			if _, ok := normalizeTOTPKey(key); !ok {
				writeJSON(w, 200, map[string]any{"msg": "两步验证密钥无效", "ret": 2})
				return
			}
			if !g25VerifyTOTP(key, code) {
				writeJSON(w, 200, map[string]any{"msg": "两步验证码错误", "ret": 4})
				return
			}
			currentKey = key
		} else {
			if currentKey == "" {
				writeJSON(w, 200, map[string]any{"msg": "两步验证密钥无效", "ret": 2})
				return
			}
			if _, ok := normalizeTOTPKey(currentKey); !ok {
				writeJSON(w, 200, map[string]any{"msg": "两步验证密钥无效", "ret": 2})
				return
			}
			if !g25VerifyTOTP(currentKey, code) {
				writeJSON(w, 200, map[string]any{"msg": "两步验证码错误", "ret": 4})
				return
			}
		}
		s.cfg.updateBase(map[string]any{"TwoFAEnable": true, "TwoFAKey": currentKey})
		writeJSON(w, 200, map[string]any{"TwoFAKeySet": currentKey != "", "msg": "两步验证设置成功", "ret": 0})
		return
	}

	// Disabling: if currently enabled, confirm with a valid current code.
	if currentEnabled {
		if currentKey == "" || !g25VerifyTOTP(currentKey, code) {
			writeJSON(w, 200, map[string]any{"msg": "两步验证码错误", "ret": 4})
			return
		}
	}
	updates := map[string]any{"TwoFAEnable": false}
	if key == "" {
		// Keep existing key, matching the official mask hint.
		updates["TwoFAKey"] = currentKey
	} else if _, ok := normalizeTOTPKey(key); ok {
		updates["TwoFAKey"] = key
	}
	s.cfg.updateBase(updates)
	writeJSON(w, 200, map[string]any{"TwoFAKeySet": currentKey != "", "msg": "两步验证设置成功", "ret": 0})
}

func (s *Server) handleTwoFAPassword(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.getBool("TwoFAEnable", false) {
		writeJSON(w, 200, map[string]any{"msg": "两步验证未启用", "ret": 1})
		return
	}
	secret, ok := normalizeTOTPKey(s.cfg.getString("TwoFAKey"))
	if !ok {
		writeJSON(w, 200, map[string]any{"msg": "两步验证密钥无效", "ret": 2})
		return
	}
	writeJSON(w, 200, map[string]any{"password": totpCodeForTime(secret, time.Now()), "ret": 0})
}

func (s *Server) handlePasswordVerify(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
		return
	}
	old := stringField(body, "oldPassword")
	if old == "" {
		old = stringField(body, "OldPassword")
	}
	if old == "" {
		old = stringField(body, "currentPassword")
	}
	if old == "" {
		old = stringField(body, "password")
	}
	if !s.cfg.checkCredentials(s.cfg.accountName(), old) {
		writeJSON(w, 200, map[string]any{"msg": "原密码错误", "ret": 2})
		return
	}
	writeJSON(w, 200, map[string]any{"msg": "密码验证成功", "ret": 0})
}

func (cm *ConfigManager) accountName() string {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.account
}

// ---- client identity ----

func g25StringSlice(v any) []string {
	switch arr := v.(type) {
	case []string:
		return append([]string{}, arr...)
	case []any:
		out := make([]string, 0, len(arr))
		for _, it := range arr {
			if s, ok := it.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

func g25AnyStringSlice(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

func normalizeClientIdentityConfig(in map[string]any) map[string]any {
	out := map[string]any{"version": 1}
	if v, ok := in["version"]; ok {
		out["version"] = v
	} else {
		out["version"] = 1
	}
	if rules, ok := in["rules"]; ok {
		switch rules.(type) {
		case nil:
			out["rules"] = nil
		case []any:
			out["rules"] = rules
		case []map[string]any:
			arr := make([]any, 0, len(rules.([]map[string]any)))
			for _, r := range rules.([]map[string]any) {
				arr = append(arr, r)
			}
			out["rules"] = arr
		default:
			out["rules"] = []any{}
		}
	} else {
		out["rules"] = nil
	}
	ruleIn, _ := in["defaultRule"].(map[string]any)
	if ruleIn == nil {
		ruleIn = map[string]any{}
	}
	action := stringField(ruleIn, "action")
	if action != "reject" {
		action = "allow"
	}
	ipMode := stringField(ruleIn, "ipMode")
	if ipMode != "direct" && ipMode != "secret" {
		ipMode = "proxy"
	}
	headers := g25StringSlice(ruleIn["clientIPHeaders"])
	if ipMode == "direct" {
		headers = []string{}
	} else if len(headers) == 0 {
		if ipMode == "secret" {
			headers = []string{"X-Real-IP"}
		} else {
			headers = []string{"X-Forwarded-For"}
		}
	}
	authHeader := stringField(ruleIn, "authHeader")
	if ipMode == "secret" && authHeader == "" {
		authHeader = "X-Lucky-Client-Secret"
	}
	rule := map[string]any{
		"action":           action,
		"ipMode":           ipMode,
		"clientIPHeaders":  g25AnyStringSlice(headers),
		"authHeader":       authHeader,
		"secret":           stringField(ruleIn, "secret"),
		"secretConfigured": boolField(ruleIn, "secretConfigured"),
	}
	if ipMode == "proxy" {
		trusted := g25StringSlice(ruleIn["trustedProxyCIDRs"])
		if trusted == nil {
			trusted = []string{}
		}
		rule["trustedProxyCIDRs"] = g25AnyStringSlice(trusted)
	} else {
		rule["trustedProxyCIDRs"] = nil
	}
	out["defaultRule"] = rule
	return out
}

func (s *Server) clientIdentitySnapshot() (map[string]any, int, []any) {
	s.g25.mu.Lock()
	defer s.g25.mu.Unlock()
	cfg := deepCopyMap(s.g25.clientIdentity)
	rev := s.g25.clientIdentityRevision
	global := make([]any, 0, len(s.g25.globalTrustedCIDRs))
	for _, c := range s.g25.globalTrustedCIDRs {
		global = append(global, c)
	}
	return cfg, rev, global
}

func (s *Server) handleClientIdentitySettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg, rev, global := s.clientIdentitySnapshot()
		writeJSON(w, 200, map[string]any{"config": cfg, "globalTrustedProxyCIDRs": global, "ret": 0, "revision": rev})
	case http.MethodPut:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 400, map[string]any{"msg": "configuration and revision are required", "ret": 1})
			return
		}
		cfgIn, okCfg := body["config"].(map[string]any)
		_, okRev := body["revision"]
		rev := -1
		if okRev {
			rev = int(numField(body, "revision", -1))
		}
		if !okCfg || !okRev || rev < 0 {
			writeJSON(w, 400, map[string]any{"msg": "configuration and revision are required", "ret": 1})
			return
		}
		s.g25.mu.Lock()
		currentRev := s.g25.clientIdentityRevision
		s.g25.mu.Unlock()
		if rev != currentRev {
			writeJSON(w, http.StatusConflict, map[string]any{"msg": "base configuration snapshot is stale", "ret": 1})
			return
		}
		// Validate obvious field constraints like the official UI does.
		rule, _ := cfgIn["defaultRule"].(map[string]any)
		if rule != nil {
			if a := stringField(rule, "action"); a != "" && a != "allow" && a != "reject" {
				writeJSON(w, 400, map[string]any{"msg": "ClientIdentityDefaultInvalid", "ret": 1})
				return
			}
			if m := stringField(rule, "ipMode"); m != "" && m != "proxy" && m != "direct" && m != "secret" {
				writeJSON(w, 400, map[string]any{"msg": "ClientIdentityDefaultInvalid", "ret": 1})
				return
			}
		}
		normalized := normalizeClientIdentityConfig(cfgIn)
		s.g25.mu.Lock()
		s.g25.clientIdentity = normalized
		s.g25.clientIdentityRevision++
		newRev := s.g25.clientIdentityRevision
		global := make([]any, 0, len(s.g25.globalTrustedCIDRs))
		for _, c := range s.g25.globalTrustedCIDRs {
			global = append(global, c)
		}
		s.g25.saveLocked()
		cfgOut := deepCopyMap(normalized)
		s.g25.mu.Unlock()
		writeJSON(w, 200, map[string]any{"config": cfgOut, "globalTrustedProxyCIDRs": global, "ret": 0, "revision": newRev})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"msg": "method not allowed", "ret": 1})
	}
}

func ipInCIDRList(ipStr string, cidrs []string) (string, bool) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "", false
	}
	for _, cidr := range cidrs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		if !strings.Contains(cidr, "/") {
			if other := net.ParseIP(cidr); other != nil && other.Equal(ip) {
				return cidr, true
			}
			continue
		}
		_, network, err := net.ParseCIDR(cidr)
		if err == nil && network.Contains(ip) {
			return cidr, true
		}
	}
	return "", false
}

func (s *Server) handleClientIdentityPreview(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "invalid preview source", "ret": 1})
		return
	}
	peerIP := strings.TrimSpace(stringField(body, "peerIP"))
	if net.ParseIP(peerIP) == nil {
		writeJSON(w, 400, map[string]any{"msg": "invalid preview source", "ret": 1})
		return
	}
	cfg, _, global := s.clientIdentitySnapshot()
	if c, ok := body["config"].(map[string]any); ok && c != nil {
		cfg = deepCopyMap(c)
	}
	globalCIDRs := g25StringSlice(global)
	if g, ok := body["globalTrustedProxyCIDRs"]; ok {
		globalCIDRs = g25StringSlice(g)
	}
	headers := map[string]string{}
	if hm, ok := body["headers"].(map[string]any); ok {
		for k, v := range hm {
			headers[strings.ToLower(k)] = fmt.Sprint(v)
		}
	}
	defaultRule, _ := cfg["defaultRule"].(map[string]any)
	if defaultRule == nil {
		defaultRule = map[string]any{}
	}
	action := stringField(defaultRule, "action")
	ipMode := stringField(defaultRule, "ipMode")
	if ipMode != "direct" && ipMode != "secret" {
		ipMode = "proxy"
	}
	trustedCIDRs := g25StringSlice(defaultRule["trustedProxyCIDRs"])
	scope := "global_proxy"
	if len(trustedCIDRs) > 0 {
		scope = "web_default"
	}
	checks := []any{}
	trusted := false
	if cidr, ok := ipInCIDRList(peerIP, globalCIDRs); ok {
		checks = append(checks, map[string]any{"ip": peerIP, "scope": "global_proxy", "trusted": true, "cidr": cidr})
		trusted = true
	}
	if ipMode == "proxy" {
		if cidr, ok := ipInCIDRList(peerIP, trustedCIDRs); ok {
			checks = append(checks, map[string]any{"ip": peerIP, "scope": "web_default", "trusted": true, "cidr": cidr})
			trusted = true
		} else if !trusted {
			checks = append(checks, map[string]any{"ip": peerIP, "scope": scope, "trusted": false})
		}
	} else if !trusted && len(globalCIDRs) == 0 && len(trustedCIDRs) == 0 {
		checks = append(checks, map[string]any{"ip": peerIP, "scope": "global_proxy", "trusted": false})
	}
	identity := map[string]any{
		"trustChecks": checks,
		"default":     true,
		"directIP":    peerIP,
		"verified":    false,
		"invalid":     false,
		"applicable":  true,
	}
	eval := map[string]any{"trustChecks": checks, "default": true, "status": "matched"}
	clientIP := peerIP
	if ipMode == "proxy" && trusted {
		headerName := ""
		headerVal := ""
		for _, h := range g25StringSlice(defaultRule["clientIPHeaders"]) {
			if v, ok := headers[strings.ToLower(h)]; ok && strings.TrimSpace(v) != "" {
				headerName = h
				headerVal = strings.TrimSpace(v)
				break
			}
		}
		if headerName != "" {
			if strings.EqualFold(headerName, "X-Forwarded-For") {
				if idx := strings.IndexByte(headerVal, ','); idx >= 0 {
					headerVal = strings.TrimSpace(headerVal[:idx])
				}
			}
			if net.ParseIP(headerVal) != nil {
				clientIP = headerVal
				checks = append(checks, map[string]any{"ip": clientIP, "scope": scope, "trusted": false})
				identity["trustChecks"] = checks
				eval["trustChecks"] = checks
				identity["proxyIP"] = peerIP
				identity["clientIP"] = clientIP
				identity["header"] = headerName
				identity["verified"] = true
				identity["mode"] = "proxy"
			}
		}
	}
	if _, hasClient := identity["clientIP"]; !hasClient {
		if trusted && ipMode == "proxy" {
			identity["mode"] = ipMode
			identity["clientIP"] = peerIP
			identity["verified"] = false
		} else {
			identity["clientIP"] = peerIP
			identity["mode"] = "direct"
			identity["reason"] = "untrusted_proxy"
			eval["reason"] = "untrusted_proxy"
		}
	}
	if action == "reject" {
		eval["status"] = "rejected"
	}
	writeJSON(w, 200, map[string]any{"evaluations": []any{eval}, "identity": identity, "ret": 0})
}

// ---- system endpoints ----

func g25FormatMB(v uint64) string {
	return fmt.Sprintf("%.2fMB", float64(v)/(1024*1024))
}

var (
	g25BootTimeOnce  sync.Once
	g25BootTimeValue string
)

func g25SystemBootTime() string {
	g25BootTimeOnce.Do(func() {
		b, err := os.ReadFile("/proc/stat")
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == "btime" {
				if n, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					g25BootTimeValue = time.Unix(n, 0).Format("2006-01-02 15:04:05")
				}
				return
			}
		}
	})
	return g25BootTimeValue
}

const statusOverviewCacheTTL = 250 * time.Millisecond

func (s *Server) handleStatusOverview(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	if e := s.g25.overviewCache.Load(); e != nil && now.Sub(e.at) < statusOverviewCacheTTL {
		writeRawJSON(w, 200, e.body)
		return
	}
	s.g25.overviewMu.Lock()
	now = time.Now()
	if e := s.g25.overviewCache.Load(); e != nil && now.Sub(e.at) < statusOverviewCacheTTL {
		s.g25.overviewMu.Unlock()
		writeRawJSON(w, 200, e.body)
		return
	}
	snap := s.g25.snapshot()
	unused := uint64(0)
	if snap.TotalMem > snap.UsedMem {
		unused = snap.TotalMem - snap.UsedMem
	}
	runTime := ""
	if s.g25.sampler != nil {
		runTime = s.g25.sampler.startTime.Format("2006-01-02 15:04:05")
	}
	data := map[string]any{
		"HeapInuse":             g25FormatMB(snap.HeapInuse),
		"NumForcedGC":           snap.NumForcedGC,
		"NumGC":                 snap.NumGC,
		"currentProcessUsedCPU": fmt.Sprintf("%.2f%%", snap.ProcessCPU),
		"currentTCPConnections": "0",
		"currentUDPConnections": "0",
		"goroutine":             strconv.FormatUint(snap.Goroutines, 10),
		"handleCount":           snap.HandleCount,
		"lastNetInSpeed":        snap.NetInSpeed,
		"lastNetOutSpeed":       snap.NetOutSpeed,
		"maxTCPConnections":     "1024",
		"netin":                 snap.NetIn,
		"netout":                snap.NetOut,
		"processUsedMem":        g25FormatMB(snap.ProcessUsedMem),
		"queryTime":             snap.QueryTime,
		"runTime":               runTime,
		"systemBootTime":        g25SystemBootTime(),
		"totleMem":              snap.TotalMem,
		"unusedMem":             unused,
		"usedCPU":               fmt.Sprintf("%.2f%%", snap.UsedCPU),
		"usedMem":               snap.UsedMem,
	}
	body, err := json.Marshal(map[string]any{"data": data, "ret": 0})
	if err != nil {
		s.g25.overviewMu.Unlock()
		writeJSON(w, 200, map[string]any{"data": data, "ret": 0})
		return
	}
	body = append(body, '\n')
	s.g25.overviewCache.Store(&statusOverviewCacheEntry{at: time.Now(), body: body})
	s.g25.overviewMu.Unlock()
	writeRawJSON(w, 200, body)
}

func statusSampleJSON(sample statusSample) map[string]any {
	return map[string]any{
		"Time":              sample.Time,
		"SystemCPUPercent":  float64(sample.SystemCPU),
		"ProcessCPUPercent": float64(sample.ProcessCPU),
		"ProcessUsedMem":    sample.ProcessUsedMem,
		"TotalMem":          sample.TotalMem,
		"UsedMem":           sample.UsedMem,
		"NetInTransfer":     sample.NetInTransfer,
		"NetOutTransfer":    sample.NetOutTransfer,
		"NetInSpeed":        sample.NetInSpeed,
		"NetOutSpeed":       sample.NetOutSpeed,
	}
}

func (s *Server) handleStatusHistoryLegacy(w http.ResponseWriter, r *http.Request) {
	samples := s.g25.currentHistory()
	data := make([]any, 0, len(samples))
	for _, sample := range samples {
		data = append(data, statusSampleJSON(sample))
	}
	writeJSON(w, 200, map[string]any{"data": data, "ret": 0})
}

func (s *Server) handleStatusHistoryRange(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startStr := q.Get("start")
	endStr := q.Get("end")
	if startStr == "" || endStr == "" {
		writeJSON(w, 200, map[string]any{"msg": "invalid time range", "ret": 1})
		return
	}
	start, err1 := strconv.ParseInt(startStr, 10, 64)
	end, err2 := strconv.ParseInt(endStr, 10, 64)
	if err1 != nil || err2 != nil || start < 0 || end < 0 || start > end {
		writeJSON(w, 200, map[string]any{"msg": "invalid time range", "ret": 1})
		return
	}
	// Preserve the pre-G25 legacy contract (start=0 callers expected a samples
	// array). Normal callers get the official status-history series contract.
	if start == 0 {
		samples := s.g25.currentHistory()
		out := make([]any, 0, len(samples))
		for _, sample := range samples {
			out = append(out, statusSampleJSON(sample))
		}
		writeJSON(w, 200, map[string]any{"samples": out, "ret": 0})
		return
	}
	span := end - start
	if span > 93*86400 {
		if span > 3650*86400 {
			writeJSON(w, 200, map[string]any{"msg": "invalid time range", "ret": 1})
		} else {
			writeJSON(w, 200, map[string]any{"msg": "query range exceeds 93 days", "ret": 1})
		}
		return
	}
	bucket := q.Get("bucket")
	switch bucket {
	case "1m", "5m", "1h", "1d":
	case "", "auto":
		bucket = ""
	default:
		bucket = ""
	}
	if bucket == "" {
		switch {
		case span <= 6*3600:
			bucket = "1m"
		case span <= 3*86400:
			bucket = "5m"
		case span <= 45*86400:
			bucket = "1h"
		default:
			bucket = "1d"
		}
	}
	meta := s.g25.historyMetaCopy()
	enabled := false
	if v, ok := meta["enabled"].(bool); ok {
		enabled = v
	}
	retentionDays := int(numField(meta, "retentionDays", 30))
	recordingStartedAt := numField(meta, "recordingStartedAt", 0)
	series := make([]any, 0)
	legacySamples := make([]any, 0)
	if enabled {
		for _, sample := range s.g25.currentHistory() {
			if sample.Time < start || sample.Time > end {
				continue
			}
			series = append(series, map[string]any{
				"Time":              sample.Time,
				"SystemCPUPercent":  float64(sample.SystemCPU),
				"ProcessCPUPercent": float64(sample.ProcessCPU),
				"ProcessUsedMem":    sample.ProcessUsedMem,
				"TotalMem":          sample.TotalMem,
				"UsedMem":           sample.UsedMem,
				"NetInSpeed":        sample.NetInSpeed,
				"NetOutSpeed":       sample.NetOutSpeed,
				"Coverage":          map[string]any{"expected": 1, "actual": 1, "gaps": []any{}},
			})
			legacySamples = append(legacySamples, statusSampleJSON(sample))
		}
	}
	writeJSON(w, 200, map[string]any{
		"bucket":             bucket,
		"enabled":            enabled,
		"pointCount":         len(series),
		"recordingStartedAt": recordingStartedAt,
		"ret":                0,
		"retentionDays":      retentionDays,
		"samples":            legacySamples,
		"series":             series,
	})
}

func (s *Server) handleHostProcessKill(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "无效的请求参数", "ret": 1})
		return
	}
	pid := int(numField(body, "pid", 0))
	if pid == 0 {
		pid = int(numField(body, "Pid", 0))
	}
	if pid <= 1 {
		writeJSON(w, 200, map[string]any{"msg": "终止进程失败：无效的进程 PID", "ret": 1})
		return
	}
	if pid == os.Getpid() {
		writeJSON(w, 200, map[string]any{"msg": "终止进程失败：不能终止当前服务进程", "ret": 1})
		return
	}
	if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); err != nil {
		writeJSON(w, 200, map[string]any{"msg": "终止进程失败：process does not exist", "ret": 1})
		return
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		writeJSON(w, 200, map[string]any{"msg": "终止进程失败：" + err.Error(), "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{"msg": "ok", "pid": pid, "ret": 0})
}

func g25IPv4List() []string {
	out := []string{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.To4() == nil {
				continue
			}
			out = append(out, ip.To4().String())
		}
	}
	return out
}

func (s *Server) handleNetInterfaces(w http.ResponseWriter, r *http.Request) {
	ipv4 := []any{}
	ipv6 := []any{}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			v4 := []any{}
			v6 := []any{}
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() {
					continue
				}
				if v4ip := ip.To4(); v4ip != nil {
					v4 = append(v4, v4ip.String())
				} else if !ip.IsLinkLocalUnicast() {
					v6 = append(v6, ip.String())
				}
			}
			hw := strings.ToLower(iface.HardwareAddr.String())
			if len(v4) > 0 {
				ipv4 = append(ipv4, map[string]any{
					"NetInterfaceName": iface.Name,
					"HardwareAddr":     hw,
					"AddressList":      v4,
				})
			}
			if len(v6) > 0 {
				ipv6 = append(ipv6, map[string]any{
					"NetInterfaceName": iface.Name,
					"HardwareAddr":     "",
					"AddressList":      v6,
				})
			}
		}
	}
	writeJSON(w, 200, map[string]any{"data": map[string]any{"IPv4NewInterfaces": ipv4, "IPv6NewInterfaces": ipv6}, "ret": 0})
}

func (s *Server) handleIPRegTest(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	iptype := q.Get("iptype")
	ifaceName := q.Get("netinterface")
	ip := ""
	if iface, err := net.InterfaceByName(ifaceName); err == nil {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			var candidate net.IP
			switch v := a.(type) {
			case *net.IPNet:
				candidate = v.IP
			case *net.IPAddr:
				candidate = v.IP
			}
			if candidate == nil {
				continue
			}
			if strings.EqualFold(iptype, "IPv4") && candidate.To4() != nil {
				ip = candidate.To4().String()
				break
			}
			if strings.EqualFold(iptype, "IPv6") && candidate.To4() == nil && !candidate.IsLinkLocalUnicast() {
				ip = candidate.String()
				break
			}
		}
	}
	writeJSON(w, 200, map[string]any{"ip": ip, "ret": 0})
}

func g25ParseNTPServerList(body map[string]any) []string {
	raw, ok := body["NTPServerList"]
	if !ok {
		raw = body["ntpServerList"]
	}
	if raw == nil {
		if arr, ok := body["servers"]; ok {
			raw = arr
		}
	}
	return g25StringSlice(raw)
}

func g25NTPQuery(server string) (time.Duration, error) {
	host := strings.TrimSpace(server)
	if host == "" {
		return 0, fmt.Errorf("empty server")
	}
	if !strings.Contains(host, ":") || strings.Count(host, ":") > 1 && !strings.HasPrefix(host, "[") {
		host = net.JoinHostPort(host, "123")
	}
	conn, err := net.DialTimeout("udp", host, 400*time.Millisecond)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(450 * time.Millisecond))
	req := make([]byte, 48)
	req[0] = 0x1b
	if _, err := conn.Write(req); err != nil {
		return 0, err
	}
	resp := make([]byte, 48)
	n, err := conn.Read(resp)
	if err != nil || n < 48 {
		if err == nil {
			err = fmt.Errorf("short ntp response")
		}
		return 0, err
	}
	secs := binary.BigEndian.Uint32(resp[40:44])
	frac := binary.BigEndian.Uint32(resp[44:48])
	if secs < 2208988800 {
		return 0, fmt.Errorf("invalid ntp timestamp")
	}
	unixSecs := int64(secs - 2208988800)
	nsecs := int64((uint64(frac) * 1_000_000_000) >> 32)
	serverTime := time.Unix(unixSecs, nsecs)
	return serverTime.Sub(time.Now()).Round(time.Millisecond), nil
}

func (s *Server) handleNTPSync(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 200, map[string]any{"code": "NTPServersFailed", "ret": 1})
		return
	}
	servers := g25ParseNTPServerList(body)
	if len(servers) == 0 {
		writeJSON(w, 200, map[string]any{"offset": "0s", "ret": 0})
		return
	}
	for _, server := range servers {
		if offset, err := g25NTPQuery(server); err == nil {
			writeJSON(w, 200, map[string]any{"offset": offset.String(), "ret": 0})
			return
		}
	}
	writeJSON(w, 200, map[string]any{"code": "NTPServersFailed", "ret": 1})
}

func (s *Server) handleV2L(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if len(strings.TrimSpace(string(raw))) > 0 {
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil {
			expected := ""
			if keys, ok := s.cfg.snapshotBase()["Keys"].(map[string]any); ok {
				expected = stringField(keys, "V2L")
			}
			for _, k := range []string{"key", "Key", "license", "License", "v2l"} {
				if v := stringField(m, k); v != "" && expected != "" && v == expected {
					writeJSON(w, 200, map[string]any{"ret": 0})
					return
				}
			}
		}
	}
	writeJSON(w, 200, map[string]any{"ret": 2})
}

func (s *Server) handleLuckyService(w http.ResponseWriter, r *http.Request) {
	option := strings.TrimSpace(r.URL.Query().Get("option"))
	switch option {
	case "install", "uninstall", "start", "stop", "restart":
		// Service management is delegated to an external init/supervisor system.
		writeJSON(w, 200, map[string]any{"msg": "当前环境不支持系统服务管理操作：" + option, "ret": 1, "status": -1})
	default:
		writeJSON(w, 200, map[string]any{"msg": "未知操作：" + option + "，操作服务中止", "ret": 1})
	}
}

// ---- IP allowlist ----

func (s *Server) handleIPAllowlistList(w http.ResponseWriter, r *http.Request) {
	info := s.g25.ipAllowlistInfo()
	file, _ := info["file"].(map[string]any)
	content := ""
	if file != nil {
		content, _ = file["content"].(string)
	}
	ips, _, ok := parseIPAllowlistLines(content)
	if !ok {
		ips = []string{}
	}
	writeJSON(w, 200, map[string]any{"ips": g25AnyStringSlice(ips), "path": s.g25.ipAllowlistPath, "ret": 0})
}

func (s *Server) handleIPAllowlistFile(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, 200, s.g25.ipAllowlistInfo())
		return
	}
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 200, map[string]any{"code": "invalid_request", "ret": 1})
		return
	}
	contentVal, okContent := body["content"].(string)
	revision, okRevision := body["revision"].(string)
	if !okContent || !okRevision || revision == "" {
		writeJSON(w, 200, map[string]any{"code": "invalid_request", "ret": 1})
		return
	}
	info := s.g25.ipAllowlistInfo()
	file, _ := info["file"].(map[string]any)
	currentRev, _ := file["revision"].(string)
	if currentRev != revision {
		writeJSON(w, 200, map[string]any{"code": "file_changed", "ret": 1})
		return
	}
	out, code, badLine := s.g25.writeIPAllowlist(contentVal)
	if code != "" {
		resp := map[string]any{"code": code, "ret": 1}
		if code == "invalid_address" {
			resp["line"] = badLine
		}
		writeJSON(w, 200, resp)
		return
	}
	writeJSON(w, 200, out)
}

// ---- firewall ----

func (s *Server) firewallSnapshot(detect bool) map[string]any {
	now := time.Now().Format(time.RFC3339Nano)
	s.g25.mu.Lock()
	defer s.g25.mu.Unlock()
	st := s.g25.firewallStatus
	if detect || len(st) == 0 {
		st = map[string]any{
			"backend":     "",
			"detectedAt":  now,
			"state":       "unavailable",
			"lastChecked": now,
		}
		s.g25.firewallStatus = st
	}
	return deepCopyMap(st)
}

func (s *Server) handleFirewall(w http.ResponseWriter, r *http.Request, path string) {
	switch path {
	case "/api/firewall/status":
		if r.Method != http.MethodGet {
			writeJSON(w, 405, map[string]any{"msg": "method not allowed", "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0, "status": s.firewallSnapshot(false)})
	case "/api/firewall/detect":
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"msg": "method not allowed", "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0, "status": s.firewallSnapshot(true)})
	case "/api/firewall/capabilities", "/api/firewall/demands", "/api/firewall/recovery", "/api/firewall/recovery/plans", "/api/firewall/recovery/apply":
		// The official container build also does not expose the firewall
		// recovery backend; reply with an explicit JSON 404 so the UI can treat
		// it as unsupported instead of a plain-text 404.
		writeJSON(w, http.StatusNotFound, map[string]any{"code": "unsupported", "msg": "firewall recovery backend is unavailable on this platform", "ret": 1})
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"code": "not_found", "msg": "firewall route not found", "ret": 1})
	}
}

// ---- getfilebase64 ----

func (s *Server) handleGetFileBase64(w http.ResponseWriter, r *http.Request) {
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(ct), "multipart/form-data") {
		writeJSON(w, 200, map[string]any{"msg": "读取上传文件失败：request Content-Type isn't multipart/form-data", "ret": 1})
		return
	}
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeJSON(w, 200, map[string]any{"msg": "读取上传文件失败：" + err.Error(), "ret": 1})
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "读取上传文件失败：" + err.Error(), "ret": 1})
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 64<<20))
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "读取上传文件失败：" + err.Error(), "ret": 1})
		return
	}
	filename := "upload.bin"
	if hdr != nil && hdr.Filename != "" {
		filename = hdr.Filename
	}
	writeJSON(w, 200, map[string]any{"base64": base64.StdEncoding.EncodeToString(data), "file": filename, "ret": 0})
}

// ---- misc manager extras ----

func (s *Server) handleCronLastLogs(w http.ResponseWriter, r *http.Request) {
	s.cron.mu.Lock()
	logs := append([]cronLogEntry(nil), s.cron.logs...)
	s.cron.mu.Unlock()
	var lastLogs any
	if len(logs) > 0 {
		start := len(logs) - 10
		if start < 0 {
			start = 0
		}
		arr := make([]any, 0, len(logs)-start)
		for i := len(logs) - 1; i >= start; i-- {
			arr = append(arr, logs[i])
		}
		lastLogs = arr
	}
	writeJSON(w, 200, map[string]any{"lastLogs": lastLogs, "msg": "", "partial": false, "ret": 0})
}

func (s *Server) handleFTPLastLogs(w http.ResponseWriter, r *http.Request) {
	s.ftp.mu.Lock()
	logs := append([]ftpLogEntry(nil), s.ftp.logs...)
	s.ftp.mu.Unlock()
	var last any
	if len(logs) > 0 {
		last = logs[len(logs)-1]
	}
	writeJSON(w, 200, map[string]any{"lastLogs": last, "ret": 0})
}

func (s *Server) handleWebDAVLastLogs(w http.ResponseWriter, r *http.Request) {
	s.webdav.mu.Lock()
	logs := append([]webdavLogEntry(nil), s.webdav.logs...)
	s.webdav.mu.Unlock()
	var last any
	if len(logs) > 0 {
		last = logs[len(logs)-1]
	}
	writeJSON(w, 200, map[string]any{"lastLogs": last, "ret": 0})
}

func (s *Server) handleStorageLastLogs(w http.ResponseWriter, r *http.Request) {
	s.storage.mu.Lock()
	logs := append([]storageLogEntry(nil), s.storage.logs...)
	s.storage.mu.Unlock()
	var last any
	if len(logs) > 0 {
		last = logs[len(logs)-1]
	}
	writeJSON(w, 200, map[string]any{"lastLogs": last, "ret": 0})
}

func (s *Server) handleStorageMountListCheck(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "Bind error:json: cannot unmarshal object into Go value of type []common.Mount", "ret": 1})
		return
	}
	var list []map[string]any
	if err := json.Unmarshal(raw, &list); err != nil {
		msg := err.Error()
		if strings.Contains(msg, "cannot unmarshal object into Go value of type []map") {
			msg = "json: cannot unmarshal object into Go value of type []common.Mount"
		}
		writeJSON(w, 400, map[string]any{"msg": "Bind error:" + msg, "ret": 1})
		return
	}
	for i, rawItem := range list {
		item := normalizeStorageItem(rawItem, nil)
		if err := validateStorageItem(item); err != nil {
			writeJSON(w, 200, map[string]any{"msg": fmt.Sprintf("第 %d 条挂载设置检测失败：%s", i+1, strings.TrimPrefix(err.Error(), "UnsupportedStorageType ")), "ret": 2})
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (s *Server) handleStunRuleLogs(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	s.stun.mu.Lock()
	found := false
	for _, rule := range s.stun.rules {
		if rule.Key == key {
			found = true
			break
		}
	}
	s.stun.mu.Unlock()
	if !found {
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 1})
		return
	}
	s.stun.handleStunLogs(w, r, key)
}

func (s *Server) handleAliyunpanAuthPost(w http.ResponseWriter, r *http.Request, path string) {
	key := strings.TrimPrefix(path, "/api/storagemanagement/aliyunpan_auth_post/")
	s.storage.mu.Lock()
	_, ok := s.storage.authKeys[key]
	s.storage.mu.Unlock()
	if !ok {
		writeJSON(w, 200, map[string]any{"msg": "key isn't exist", "ret": -1})
		return
	}
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		writeJSON(w, 200, map[string]any{"msg": "缺少授权码", "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{"msg": "授权服务不可用，未完成令牌交换", "ret": 1})
}

func (s *Server) handleWOLDeviceOrder(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	var keys []string
	if err := json.Unmarshal(raw, &keys); err != nil {
		writeJSON(w, 400, map[string]any{"msg": "json: cannot unmarshal object into Go value of type []string", "ret": 1})
		return
	}
	s.wol.mu.Lock()
	defer s.wol.mu.Unlock()
	oldIndex := map[string]int{}
	for i, d := range s.wol.devices {
		oldIndex[stringField(d, "Key")] = i
	}
	for i, key := range keys {
		if _, ok := oldIndex[key]; !ok {
			writeJSON(w, 200, map[string]any{"msg": fmt.Sprintf("IllegalOperation 002 [%d:%d]", i, i+1), "ret": 2})
			return
		}
	}
	pos := map[string]int{}
	for i, k := range keys {
		pos[k] = i
	}
	// Stable ordering: requested keys first in request order, remaining items
	// keep their previous relative order.
	out := make([]map[string]any, 0, len(s.wol.devices))
	used := map[string]bool{}
	for _, k := range keys {
		if idx, ok := oldIndex[k]; ok && !used[k] {
			out = append(out, s.wol.devices[idx])
			used[k] = true
		}
	}
	for _, d := range s.wol.devices {
		k := stringField(d, "Key")
		if !used[k] {
			out = append(out, d)
		}
	}
	s.wol.devices = out
	s.wol.groupRevision++
	_ = s.wol.saveLocked()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

// randomDecimalKey returns a cryptographically random decimal string.
func randomDecimalKey(digits int) string {
	if digits <= 0 {
		digits = 12
	}
	buf := make([]byte, digits)
	_, _ = rand.Read(buf)
	out := make([]byte, digits)
	if buf[0] == 0 {
		out[0] = '1'
	} else {
		out[0] = byte('1' + int(buf[0])%9)
	}
	for i := 1; i < digits; i++ {
		out[i] = byte('0' + int(buf[i])%10)
	}
	return string(out)
}
