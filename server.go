package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var versionResponseJSON = []byte(`{"buildTime":"2026-12-07 22:34:11","ret":0,"upgrade":null,"version":"` + Version + `"}` + "\n")

type Server struct {
	cfg         *ConfigManager
	auth        *AuthManager
	webDir      string
	webDirAbs   string
	static      staticFileCache
	logs        *LogBuffer
	tickets     *ticketStore
	wol         *wolManager
	ddns        *ddnsManager
	icons       *iconManager
	ssl         *sslManager
	webdav      *webdavManager
	storage     *storageManager
	ftp         *ftpManager
	cron        *cronManager
	pf          *pfManager
	stun        *stunManager
	ipdb        *ipdbManager
	ing         *ingressProtectionManager
	mc          *mcManager
	ec          *ecManager
	luckyid     *luckyIDManager
	sg          *securityGroupManager
	lp          *luckypanelManager
	tpa         *tpaManager
	rp          *reverseproxyManager
	np          *nativePasskeyManager
	webterminal *webTerminalManager
	lc          *logsCenterManager
	ipf         *ipfilterManager
	docker      *dockerManager
	httpPort    int
	httpsPort   int
	g25         *g25State
}

func newServer(cfg *ConfigManager, auth *AuthManager, webDir string, logs *LogBuffer, httpPort, httpsPort int) *Server {
	storage := newStorageManager(cfg.dataDir)
	ftp := newFTPManager(cfg.dataDir, storage)
	storage.onChange = ftp.storeItemChanged
	ssl := newSSLManager(cfg.dataDir)
	rp := newReverseproxyManager(cfg.dataDir, ssl, logs)
	installNativePasskeyEntryProvider(rp)
	tickets := newTicketStore()
	wm := newWebTerminalManager(cfg.dataDir)
	webterminalTickets = tickets
	ipdb := newIPDBManager(cfg.dataDir)
	ing := newIngressProtectionManager(cfg, ipdb, httpPort, httpsPort)
	mc := newMCManager(cfg.dataDir)
	ec := newECManager(cfg.dataDir, mc)
	lc := newLogsCenterManager(cfg, logs)
	ipf := newIPFilterManager(cfg.dataDir)
	ddns := newDDNSManager(cfg.dataDir)
	absWeb, _ := filepath.Abs(webDir)
	return &Server{cfg: cfg, auth: auth, webDir: webDir, webDirAbs: absWeb, logs: logs, tickets: tickets, wol: newWOLManager(cfg.dataDir), ddns: ddns, icons: newIconManager(cfg.dataDir), ssl: ssl, rp: rp, webdav: newWebDAVManager(cfg.dataDir), storage: storage, ftp: ftp, cron: newCronManager(cfg.dataDir), pf: newPortForwardManager(cfg.dataDir), stun: newStunManager(cfg.dataDir), ipdb: ipdb, ing: ing, mc: mc, ec: ec, luckyid: newLuckyIDManager(cfg.dataDir), sg: newSecurityGroupManager(cfg.dataDir), lp: newLuckyPanelManager(cfg), tpa: newTPAManager(cfg.dataDir), np: newNativePasskeyManager(cfg.dataDir), webterminal: wm, lc: lc, ipf: ipf, docker: newDockerManager(cfg.dataDir), httpPort: httpPort, httpsPort: httpsPort, g25: newG25State(cfg.dataDir)}
}

func addCors(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = "*"
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, PATCH, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, openToken, Lucky-Admin-Token, Lucky-Temp-Access-Ticket, Lucky-Login-Session, Authorization")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeRawJSON(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writePlain(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func readBodyMap(r *http.Request) (map[string]any, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return map[string]any{}, nil
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	addCors(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	path := r.URL.Path
	if safe := normalizeSafeURLValue(s.cfg.getString("SafeURL")); safe != "" {
		if path == safe {
			path = "/"
		} else if strings.HasPrefix(path, safe+"/") {
			path = strings.TrimPrefix(path, safe)
			r = r.WithContext(context.WithValue(r.Context(), safeURLContextKey{}, true))
		} else {
			writePlain(w, http.StatusNotFound, "Are you ok？\n")
			return
		}
	}
	// Compatibility alias under /lucky (used by the opt-in Rust browser route).
	if path == "/lucky" || path == "/lucky/" {
		s.serveIndex(w, r)
		return
	}
	if strings.HasPrefix(path, "/lucky/api") {
		rest := strings.TrimPrefix(path, "/lucky")
		if rest == "" || rest == "/" {
			rest = "/api"
		}
		path = rest
	}
	if strings.HasPrefix(path, "/lucky/static/") {
		path = "/static/" + strings.TrimPrefix(path, "/lucky/static/")
	}
	if scoped, allowed := s.lp.methodScopedPath(path, r.Method); scoped && !allowed {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	switch path {
	case "/frontendcontroll", "/lucky/frontendcontroll":
		s.handleFrontendControl(w, r)
		return
	case "/LoginPageConfig":
		s.handleLoginPageConfig(w, r)
		return
	case "/lucky/LoginPageConfig":
		writePlain(w, http.StatusNotFound, "Are you ok？\n")
		return
	case "/version", "/lucky/version":
		writeRawJSON(w, 200, versionResponseJSON)
		return
	case "/lucky/official", "/lucky/official/":
		s.serveIndex(w, r)
		return
	}

	if strings.HasPrefix(path, "/api/webterminal/") && s.webterminal != nil && s.webterminal.handlePublic(w, r, path) {
		return
	}
	if path == "/api/status/ws" {
		s.handleStatusWS(w, r)
		return
	}
	if path == "/api/natdetect/ws" {
		s.handleNatDetectWS(w, r)
		return
	}
	if path == "/api/ipdb/download-tasks/stream" {
		s.handleIPDBDownloadStreamWS(w, r)
		return
	}
	if path == "/api" || strings.HasPrefix(path, "/api/") {
		s.handleAPI(w, r, path)
		return
	}
	s.serveStatic(w, r, path)
}

func (s *Server) isPublicAPIPath(path string) bool {
	if path == "/api/login/challenge" || path == "/api/login" || path == "/api/logout" {
		return true
	}
	if strings.HasPrefix(path, "/api/oauth/status") || strings.HasPrefix(path, "/api/oauth/login") ||
		strings.HasPrefix(path, "/api/oauth/tmpcode") {
		return true
	}
	if strings.HasPrefix(path, "/api/account-recovery/") || strings.HasPrefix(path, "/api/login/passkey/") {
		return true
	}
	return false
}

func (s *Server) extractToken(r *http.Request) string {
	if v := r.Header.Get("Lucky-Admin-Token"); v != "" {
		return v
	}
	if v := r.URL.Query().Get("Lucky-Admin-Token"); v != "" {
		return v
	}
	for _, part := range strings.Split(r.Header.Get("Cookie"), ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && (k == "Lucky-Admin-Token" || k == "lucky_admin_token") {
			return v
		}
	}
	return ""
}

func (s *Server) handleAPI(w http.ResponseWriter, r *http.Request, path string) {
	token := s.extractToken(r)
	if !s.isPublicAPIPath(path) {
		authorized := false
		openTokenError := false
		providedOpenToken := r.Header.Get("openToken")
		if providedOpenToken == "" {
			providedOpenToken = r.URL.Query().Get("openToken")
		}
		if providedOpenToken != "" {
			enabled := s.cfg.getBool("EnableOpenToken", false)
			expected := s.cfg.getString("OpenToken")
			if enabled && expected != "" {
				if providedOpenToken == expected {
					authorized = true
				} else {
					openTokenError = true
				}
			} else if s.cfg.getBool("EnableOpenToken", false) || expected != "" {
				if providedOpenToken == expected && expected != "" {
					authorized = true
				} else {
					openTokenError = true
				}
			}
		}
		if !authorized && token != "" && s.auth.validateToken(token) {
			authorized = true
		}
		if !authorized && r.Method == http.MethodGet && s.lc != nil {
			if ticket := r.URL.Query().Get("Lucky-Temp-Access-Ticket"); ticket != "" {
				if s.tickets != nil && (s.lc.supportsTempTicket(path, r.Method) || strings.HasPrefix(path, "/api/docker/")) {
					if s.tickets.consume(ticket, path, r.Method) {
						authorized = true
					}
				}
			}
		}
		if !authorized {
			if openTokenError {
				writeJSON(w, http.StatusForbidden, map[string]any{"ret": -1, "msg": "OpenToken error"})
			} else {
				writeJSON(w, 200, map[string]any{"ret": -1, "msg": "login invalid"})
			}
			return
		}
	}

	if s.handleG25Early(w, r, path) {
		return
	}

	switch {
	case path == "/api/login/challenge" && r.Method == http.MethodGet:
		sess := r.Header.Get("Lucky-Login-Session")
		body, status, _ := s.auth.issueChallenge(sess)
		writeJSON(w, status, body)
		return
	case path == "/api/login" && r.Method == http.MethodPost:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "账号或密码错误", "need2FA": false, "ret": 2})
			return
		}
		challengeID := stringField(body, "challengeId")
		cipherText := stringField(body, "cipherText")
		sess := r.Header.Get("Lucky-Login-Session")
		status, resp := s.auth.login(challengeID, cipherText, sess)
		if ret, _ := resp["ret"].(int); ret == 0 {
			acct := stringField(body, "account")
			if acct == "" {
				acct = ecActorFromJWT(stringField(resp, "token"))
			}
			s.logs.Add(fmt.Sprintf("管理员 %s 登录成功", acct))
			s.ecLoginSucceeded(r, acct)
		} else if ret == 2 {
			s.ecLoginFailed(r, stringField(body, "account"))
		}
		writeJSON(w, status, resp)
		return
	case path == "/api/logout" && (r.Method == http.MethodPost || r.Method == http.MethodGet):
		s.auth.revokeToken(token)
		writeJSON(w, 200, map[string]any{"msg": "已退出登录", "ret": 0})
		return
	case path == "/api/webservice/lightpanel/configtemplate":
		s.lp.handleConfigTemplate(w, r)
		return
	case path == "/api/webservice/luckypanel/navigation-intent":
		s.lp.handleNavigationIntent(w, r)
		return
	case path == "/api/webservice" || strings.HasPrefix(path, "/api/webservice/"):
		s.rp.handle(w, r, path)
		return
	case path == "/api/frontend-preferences":
		s.lp.handleFrontendPreferences(w, r)
		return
	case path == "/api/frontend-preferences/directory-pins":
		s.lp.handleDirectoryPins(w, r)
		return
	case path == "/api/loginappearance/preview":
		s.lp.handleLoginAppearancePreview(w, r)
		return
	case path == "/api/lightpanel/v1" || strings.HasPrefix(path, "/api/lightpanel/v1/"):
		s.lp.handleLightPanel(w, r, path)
		return
	case path == "/api/temp-access-tickets" && r.Method == http.MethodPost:
		s.handleTempAccessTicket(w, r)
		return
	case strings.HasPrefix(path, "/api/wol/"):
		s.wol.handle(w, r, path)
		return
	case path == "/api/ddnstasklist" || path == "/api/ddns" || strings.HasPrefix(path, "/api/ddns/"):
		s.handleDDNS(w, r, path)
		return
	case strings.HasPrefix(path, "/api/iconlib/"):
		s.icons.handle(w, r, path)
		return
	case path == "/api/ssl" || strings.HasPrefix(path, "/api/ssl/"):
		s.ssl.handle(w, r, path)
		return
	case path == "/api/webdav/configure" || path == "/api/webdav/status" || path == "/api/webdav/logs":
		s.webdav.handle(w, r, path)
		return
	case strings.HasPrefix(path, "/api/storagemanagement/"):
		s.storage.handle(w, r, path)
		return
	case strings.HasPrefix(path, "/api/local-path-browser/"):
		s.storage.handleLocalPathBrowser(w, r, path)
		return
	case strings.HasPrefix(path, "/api/ftpserver/"):
		s.ftp.handle(w, r, path)
		return
	case strings.HasPrefix(path, "/api/cron/"):
		s.cron.handle(w, r, path)
		return
	case path == "/api/portforwards" || path == "/api/portforwards_lite" || path == "/api/portforward" || strings.HasPrefix(path, "/api/portforward/"):
		s.pf.handle(w, r, path)
		return
	case strings.HasPrefix(path, "/api/ipdb/"):
		s.ipdb.handle(w, r, path)
		return
	case path == "/api/message-channels" || strings.HasPrefix(path, "/api/message-channels/") || path == "/api/messaging" || strings.HasPrefix(path, "/api/messaging/"):
		s.mc.handle(w, r, path)
		return
	case path == "/api/eventcenter" || strings.HasPrefix(path, "/api/eventcenter/"):
		s.handleEventcenter(w, r, path)
		return
	case path == "/api/security-groups" || strings.HasPrefix(path, "/api/security-groups/"):
		s.sg.handle(w, r, path)
		return
	case path == "/api/luckyid" || strings.HasPrefix(path, "/api/luckyid/"):
		s.luckyid.handle(w, r, path)
		return
	case path == "/api/thirdPartyAuthManager" || strings.HasPrefix(path, "/api/thirdPartyAuthManager/"):
		s.handleTPA(w, r, path)
		return
	case strings.HasPrefix(path, "/api/ingress-protection/"):
		s.ing.handle(w, r, path)
		return
	case path == "/api/ipfliter" || strings.HasPrefix(path, "/api/ipfliter/"):
		s.ipf.handle(w, r, path)
		return
	case strings.HasPrefix(path, "/api/oauth/"):
		s.handleOAuth(w, r, path)
		return
	case path == "/api/nativepasskey" || strings.HasPrefix(path, "/api/nativepasskey/"):
		s.np.handle(w, r, path)
		return
	case strings.HasPrefix(path, "/api/login/passkey/"):
		s.handlePasskeyLogin(w, r, path)
		return
	case path == "/api/docker" || strings.HasPrefix(path, "/api/docker/"):
		s.docker.handle(w, r, path)
		return
	case path == "/api/stunrulelist" || path == "/api/stunrulelist_lite" || path == "/api/stunrule" || strings.HasPrefix(path, "/api/stunrule/") || path == "/api/stun/configure" || strings.HasPrefix(path, "/api/stun/"):
		s.stun.handle(w, r, path)
		return
	case path == "/api/info" && r.Method == http.MethodGet:
		writeJSON(w, 200, infoResponse())
		return
	case path == "/api/modules/list" && r.Method == http.MethodGet:
		b, _ := embeddedData.ReadFile("data/modules_list.json")
		writeRawJSON(w, 200, b)
		return
	case path == "/api/baseconfigure" && r.Method == http.MethodGet:
		tmpl := readEmbeddedJSON("baseconfigure.json")
		snap := s.cfg.snapshotBase()
		s.lp.enrichBaseSnapshot(snap)
		tmpl["baseconfigure"] = snap
		tmpl["ret"] = 0
		tmpl["snapshotRevision"] = s.cfg.revision
		tmpl["adminLoginMode"] = s.cfg.effectiveAdminLoginMode()
		tmpl["TwoFAKeySet"] = s.cfg.getString("TwoFAKey") != ""
		writeJSON(w, 200, tmpl)
		return
	case path == "/api/baseconfigure" && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": "无效的配置数据"})
			return
		}
		updates := body
		if inner, ok := body["baseconfigure"].(map[string]any); ok {
			updates = inner
		}
		if resp := s.lp.validateBaseConfigureUpdates(updates); resp != nil {
			writeJSON(w, 200, resp)
			return
		}
		oldSafe := normalizeSafeURLValue(s.cfg.getString("SafeURL"))
		s.cfg.updateBase(updates)
		newSafe := normalizeSafeURLValue(s.cfg.getString("SafeURL"))
		reloadDelay := 0
		if oldSafe != newSafe {
			reloadDelay = 3000
		}
		snap := s.cfg.snapshotBase()
		writeJSON(w, 200, map[string]any{
			"TwoFAKeySet":                   s.cfg.getString("TwoFAKey") != "",
			"adminLoginMode":                s.cfg.effectiveAdminLoginMode(),
			"adminReloadDelayMs":            reloadDelay,
			"baseconfigure":                 snap,
			"msg":                           "配置保存成功",
			"ret":                           0,
			"serverProtocolRestartRequired": false,
			"snapshotRevision":              s.cfg.revision,
		})
		return
	case path == "/api/baseconfigure/resource-usage" && r.Method == http.MethodGet:
		writeJSON(w, 200, resourceUsage(s.logs))
		return
	case path == "/api/status/module-overview" && r.Method == http.MethodGet:
		writeJSON(w, 200, moduleOverview())
		return
	case path == "/api/status/host-overview" && r.Method == http.MethodGet:
		writeJSON(w, 200, hostOverview())
		return
	case path == "/api/status/host-processes" && r.Method == http.MethodGet:
		writeJSON(w, 200, hostProcesses())
		return
	case path == "/api/status/storage-capacity" && r.Method == http.MethodGet:
		writeJSON(w, 200, storageCapacity())
		return
	case path == "/api/status/history/meta" && r.Method == http.MethodGet:
		writeJSON(w, 200, historyMeta())
		return
	case path == "/api/status/history" && r.Method == http.MethodGet:
		if r.URL.Query().Get("start") == "" || r.URL.Query().Get("end") == "" {
			writeJSON(w, 200, map[string]any{"msg": "invalid time range", "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"samples": []any{}, "ret": 0})
		return
	case path == "/api/status/host-connections" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"list": []any{}, "ret": 0})
		return
	case path == "/api/status/history/process-ranks" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"list": []any{}, "ret": 0})
		return
	case path == "/api/logs" && r.Method == http.MethodGet:
		entries := s.logs.List()
		writeJSON(w, 200, map[string]any{"logs": entries, "logsCount": len(entries), "ret": 0})
		return
	case path == "/api/logscenter" || strings.HasPrefix(path, "/api/logscenter/"):
		if s.lc != nil {
			s.lc.handle(w, r, path)
		} else {
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
		return
	case path == "/api/update/task" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"ret": 0, "revision": time.Now().UnixMilli(), "sources": []string{"upload", "url"}, "task": nil})
		return
	case path == "/api/webterminal" || strings.HasPrefix(path, "/api/webterminal/"):
		s.webterminal.handle(w, r, path)
		return
	case path == "/api/ipdb/items" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"list": nil, "ret": 0})
		return
	case path == "/api/about-content" && r.Method == http.MethodGet:
		s.lp.handleAboutContentGet(w, r)
		return
	case path == "/api/about-content" && r.Method == http.MethodPut:
		s.lp.handleAboutContentPut(w, r)
		return
	case path == "/api/backgrounds" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
		s.lp.handleBackgrounds(w, r, path)
		return
	case strings.HasPrefix(path, "/api/backgrounds/"):
		s.lp.handleBackgrounds(w, r, path)
		return
	}
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

func stringField(m map[string]any, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func (s *Server) handleFrontendControl(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, s.lp.frontendControlResponse())
	case http.MethodPut, http.MethodPost:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": "无效的参数"})
			return
		}
		updates := map[string]any{}
		for _, k := range []string{
			"Background", "BackgroundBlur", "BackgroundColor", "BackgroundImage",
			"EnableCustomBackgroundColor", "EnableCustomBackgroundImage",
			"FrontendAccent", "FrontendAccentPalette", "FrontendDisableAutoExpandLeftMenu",
			"FrontendLanguage", "FrontendTheme", "PageTitlePrefix", "LoginAppearance",
		} {
			if v, ok := body[k]; ok {
				updates[k] = v
			}
		}
		if len(updates) > 0 {
			s.cfg.updateBase(updates)
		}
		writeJSON(w, 200, s.lp.frontendControlResponse())
	default:
		writePlain(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleLoginPageConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	tmpl := readEmbeddedJSON("login_page_config.json")
	cfg := s.tpa.getConfig()
	oauthCfg, _ := tmpl["oauthcfg"].(map[string]any)
	if oauthCfg != nil {
		oauthCfg["ThirdAuthLoginEnable"] = s.cfg.getBool("EnableThirdAuthLogin", false)
		oauthCfg["ThirdAuthLoginSkipTwoFA"] = s.cfg.getBool("ThirdAuthLoginSkipTwoFA", false)
		oauthCfg["oauthOIDC"] = cfg.OIDCRedirectURI != "" && cfg.OIDCAuthorizationEndpoint != ""
		avail, present := s.nativePasskeyLoginAvailability()
		oauthCfg["NativePasskeyBridgeAvailable"] = false
		if np, ok := tmpl["nativePasskey"].(map[string]any); ok {
			np["available"] = avail
			np["modulePresent"] = present
		}
	}
	tmpl["ret"] = 0
	writeJSON(w, 200, tmpl)
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writePlain(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	index := filepath.Join(s.webDir, "index.html")
	if !s.serveCachedFile(w, r, index) {
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

// serveCachedFile serves a regular file from the in-memory static cache when
// possible (plain GET/HEAD, no Range/conditional headers), preserving exact
// http.ServeFile behavior for ranges, conditional requests and very large files.
// Returns false if the path does not exist or is not a regular file.
func (s *Server) serveCachedFile(w http.ResponseWriter, r *http.Request, full string) bool {
	now := time.Now()
	entry := s.static.peek(full, now)
	if entry == nil {
		st, err := os.Stat(full)
		if err != nil || st.IsDir() {
			return false
		}
		entry = s.static.load(full, st, now)
		if entry == nil {
			http.ServeFile(w, r, full)
			return true
		}
	}
	if r.Header.Get("Range") != "" || r.Header.Get("If-Modified-Since") != "" ||
		r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Range") != "" ||
		r.Header.Get("If-Match") != "" || r.Header.Get("If-Unmodified-Since") != "" {
		http.ServeFile(w, r, full)
		return true
	}
	h := w.Header()
	h.Set("Content-Type", entry.contentType)
	h.Set("Last-Modified", entry.modTime.UTC().Format(http.TimeFormat))
	h.Set("Accept-Ranges", "bytes")
	if r.Method == http.MethodHead {
		h.Set("Content-Length", strconv.FormatInt(entry.size, 10))
		w.WriteHeader(http.StatusOK)
		return true
	}
	h.Set("Content-Length", strconv.Itoa(len(entry.data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(entry.data)
	return true
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request, path string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writePlain(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if path == "/" || path == "" {
		s.serveIndex(w, r)
		return
	}
	rel := strings.TrimPrefix(path, "/")
	clean := filepath.Clean("/" + rel)
	absWeb := s.webDirAbs
	if absWeb == "" {
		absWeb, _ = filepath.Abs(s.webDir)
	}
	full := filepath.Join(absWeb, filepath.FromSlash(strings.TrimPrefix(clean, "/")))
	// Ensure the resolved path stays inside webDir.
	if full != absWeb && !strings.HasPrefix(full, absWeb+string(filepath.Separator)) {
		writePlain(w, http.StatusForbidden, "forbidden")
		return
	}
	if s.serveCachedFile(w, r, full) {
		return
	}
	if strings.HasPrefix(path, "/static/") {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	// SPA fallback for the hash-router frontend.
	s.serveIndex(w, r)
}

func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Lucky Restored"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}

func (s *Server) startHTTP(listen string, port int) error {
	addr := net.JoinHostPort(listen, strconv.Itoa(port))
	srv := &http.Server{Addr: addr, Handler: s, ReadHeaderTimeout: 15 * time.Second}
	s.logs.Add(fmt.Sprintf("启动信息 | HTTP 监听 | http://:%d", port))
	return srv.ListenAndServe()
}

func (s *Server) startHTTPS(listen string, port int) error {
	cert, err := generateSelfSignedCert()
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(listen, strconv.Itoa(port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	srv := &http.Server{Addr: addr, Handler: s, ReadHeaderTimeout: 15 * time.Second}
	s.logs.Add(fmt.Sprintf("启动信息 | HTTPS 监听 | https://:%d", port))
	return srv.Serve(tlsLn)
}

var errNoIndex = errors.New("index.html not found")
