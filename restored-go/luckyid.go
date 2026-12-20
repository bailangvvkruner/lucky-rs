package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// ---------------------------------------------------------------------------
// G20 LuckyID module — management API restored from Lucky 3.10.0 behaviour
// ---------------------------------------------------------------------------

const (
	luckyIDDefaultSessionMinutes     = 480
	luckyIDDefaultAccessTokenMinutes = 15
	luckyIDMaxApplications           = 128
	luckyIDMaxUsers                  = 256
	luckyIDMaxURLLength              = 2048
	luckyIDMaxLogs                   = 1000

	luckyIDErrInvalidConfiguration = "LuckyIDInvalidConfiguration"
	luckyIDErrInvalidSession       = "LuckyIDInvalidSessionDuration"
	luckyIDErrInvalidAccessToken   = "LuckyIDInvalidAccessTokenDuration"
	luckyIDErrInvalidLoginProtect  = "LuckyIDInvalidLoginProtection"
	luckyIDErrInvalidIssuer        = "LuckyIDInvalidIssuer"
	luckyIDErrEntryRequired        = "LuckyIDEntryRequired"
	luckyIDErrEntryUnavailable     = "LuckyIDEntryUnavailable"
	luckyIDErrEntryInvalid         = "LuckyIDEntryInvalid"
	luckyIDErrInvalidAppName       = "LuckyIDInvalidApplicationName"
	luckyIDErrInvalidRedirect      = "LuckyIDInvalidRedirect"
	luckyIDErrInvalidIcon          = "LuckyIDInvalidIcon"
	luckyIDErrInvalidAuthMethod    = "LuckyIDInvalidClientAuthMethod"
	luckyIDErrInvalidChannelPolicy = "LuckyIDInvalidChannelPolicy"
	luckyIDErrTooManyUsers         = "LuckyIDTooManyUsers"
	luckyIDErrInvalidIdentity      = "LuckyIDInvalidIdentity"
	luckyIDErrInvalidScope         = "LuckyIDInvalidScope"
	luckyIDErrTooManyApplications  = "LuckyIDTooManyApplications"
	luckyIDErrInvalidApplication   = "LuckyIDInvalidApplication"
	luckyIDErrApplicationNotFound  = "LuckyIDApplicationNotFound"
	luckyIDErrUnavailable          = "LuckyIDUnavailable"

	luckyIDLoginProtectionCapacity     = 4096
	luckyIDLoginVerificationCapacity   = 8
	luckyIDLoginDegradedFailureMessage = "LuckyIDTooManyAttempts"
)

var luckyIDSessionIDRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

type luckyIDSecurityConfig struct {
	TwoFAEnable    bool   `json:"twoFAEnable"`
	TwoFAKey       string `json:"twoFAKey"`
	TwoFASecret    string `json:"twoFASecret"`
	ServerAuthInfo string `json:"serverAuthInfo"`
}

type luckyIDLoginProtection struct {
	Enabled           bool   `json:"enabled"`
	WindowMinutes     int    `json:"windowMinutes"`
	Threshold         int    `json:"threshold"`
	BanMinutes        int    `json:"banMinutes"`
	RateIPv6Prefix    int    `json:"rateIPv6Prefix"`
	BanIPv6Prefix     int    `json:"banIPv6Prefix"`
	AuthorizeRequests int    `json:"authorizeRequests"`
	MaxPending        int    `json:"maxPending"`
	Whitelist         string `json:"whitelist"`
}

type luckyIDConfig struct {
	Issuer             string                 `json:"issuer"`
	WebRuleKey         string                 `json:"webRuleKey"`
	WebSubRuleKey      string                 `json:"webSubRuleKey"`
	SessionMinutes     int                    `json:"sessionMinutes"`
	AccessTokenMinutes int                    `json:"accessTokenMinutes"`
	PasskeyProfileKey  string                 `json:"passkeyProfileKey,omitempty"`
	LoginProtection    luckyIDLoginProtection `json:"loginProtection"`
}

type luckyIDConfigRequest struct {
	luckyIDConfig
	AccessTokenMinutes *int `json:"accessTokenMinutes"`
}

type luckyIDUserRef struct {
	Source string `json:"source"`
	Key    string `json:"key"`
}

type luckyIDApplication struct {
	ID                      string            `json:"id"`
	Name                    string            `json:"name"`
	IconURL                 string            `json:"iconUrl,omitempty"`
	Enabled                 bool              `json:"enabled"`
	ClientID                string            `json:"clientId"`
	SecretHash              string            `json:"secretHash,omitempty"`
	RedirectURIs            []string          `json:"redirectUris"`
	PostLogoutRedirectURIs  []string          `json:"postLogoutRedirectUris"`
	ChannelPolicies         map[string]string `json:"channelPolicies,omitempty"`
	Users                   []luckyIDUserRef  `json:"users"`
	Scopes                  []string          `json:"scopes"`
	AccessTokenMinutes      int               `json:"accessTokenMinutes,omitempty"`
	TokenEndpointAuthMethod string            `json:"tokenEndpointAuthMethod"`
	RequirePKCE             bool              `json:"requirePKCE"`
	OnlyUserLoginChannels   bool              `json:"onlyUserLoginChannels"`
	RequireReauthentication bool              `json:"requireReauthentication"`
	ConfigurationError      bool              `json:"configurationError,omitempty"`
}

type luckyIDDocument struct {
	SecurityConfig luckyIDSecurityConfig `json:"securityConfig"`
	Version        int                   `json:"version"`
	Config         luckyIDConfig         `json:"config"`
	Applications   []*luckyIDApplication `json:"applications"`
	SubjectKey     string                `json:"subjectKey"`
	SigningKey     string                `json:"signingKey"`
}

type luckyIDLogEntry struct {
	LogContent string `json:"LogContent"`
	LogTime    string `json:"LogTime"`
	ShowTime   bool   `json:"ShowTime"`
	Level      string `json:"Level"`
}

type luckyIDPolicyChannel struct {
	Source   string `json:"source"`
	Provider string `json:"provider"`
}

type luckyIDBan struct {
	Network   string `json:"network"`
	Count     int    `json:"count"`
	CreatedAt int64  `json:"createdAt"`
	ExpiresAt int64  `json:"expiresAt"`
}

type luckyIDProtectionStatus struct {
	Bans                 int  `json:"bans"`
	Capacity             int  `json:"capacity"`
	Degraded             bool `json:"degraded"`
	Tracked              int  `json:"tracked"`
	VerificationCapacity int  `json:"verificationCapacity"`
	Verifying            int  `json:"verifying"`
}

type luckyIDLoginProtectionStore struct {
	mu        sync.Mutex
	failures  map[string][]time.Time
	bans      map[string]*luckyIDBan
	verifying int
}

func newLuckyIDLoginProtectionStore() *luckyIDLoginProtectionStore {
	return &luckyIDLoginProtectionStore{
		failures: map[string][]time.Time{},
		bans:     map[string]*luckyIDBan{},
	}
}

type luckyIDManager struct {
	dataDir string
	path    string

	mu   sync.Mutex
	doc  luckyIDDocument
	logs []luckyIDLogEntry
	bans *luckyIDLoginProtectionStore
}

func defaultLuckyIDLoginProtection() luckyIDLoginProtection {
	return luckyIDLoginProtection{
		Enabled:           false,
		WindowMinutes:     10,
		Threshold:         15,
		BanMinutes:        15,
		RateIPv6Prefix:    64,
		BanIPv6Prefix:     128,
		AuthorizeRequests: 128,
		MaxPending:        32,
		Whitelist:         "",
	}
}

func defaultLuckyIDConfig() luckyIDConfig {
	return luckyIDConfig{
		SessionMinutes:     luckyIDDefaultSessionMinutes,
		AccessTokenMinutes: luckyIDDefaultAccessTokenMinutes,
		LoginProtection:    defaultLuckyIDLoginProtection(),
	}
}

func defaultLuckyIDDocument() luckyIDDocument {
	doc := luckyIDDocument{
		Version:      1,
		Config:       defaultLuckyIDConfig(),
		Applications: []*luckyIDApplication{},
	}
	if b, err := embeddedData.ReadFile("data/luckyid_config.json"); err == nil {
		var tmpl luckyIDDocument
		if json.Unmarshal(b, &tmpl) == nil {
			if tmpl.Version == 0 {
				tmpl.Version = 1
			}
			if tmpl.Applications == nil {
				tmpl.Applications = []*luckyIDApplication{}
			}
			if tmpl.Config.SessionMinutes == 0 {
				tmpl.Config.SessionMinutes = luckyIDDefaultSessionMinutes
			}
			if tmpl.Config.AccessTokenMinutes == 0 {
				tmpl.Config.AccessTokenMinutes = luckyIDDefaultAccessTokenMinutes
			}
			tmpl.Config.LoginProtection.applyDefaults()
			return tmpl
		}
	}
	return doc
}

func (lp *luckyIDLoginProtection) applyDefaults() {
	if lp.WindowMinutes == 0 {
		lp.WindowMinutes = 10
	}
	if lp.Threshold == 0 {
		lp.Threshold = 15
	}
	if lp.BanMinutes == 0 {
		lp.BanMinutes = 15
	}
	if lp.RateIPv6Prefix == 0 {
		lp.RateIPv6Prefix = 64
	}
	if lp.BanIPv6Prefix == 0 {
		lp.BanIPv6Prefix = 128
	}
	if lp.AuthorizeRequests == 0 {
		lp.AuthorizeRequests = 128
	}
	if lp.MaxPending == 0 {
		lp.MaxPending = 32
	}
}

func (c *luckyIDConfig) applyDefaultsForLoad() {
	if c.SessionMinutes == 0 {
		c.SessionMinutes = luckyIDDefaultSessionMinutes
	}
	if c.AccessTokenMinutes == 0 {
		c.AccessTokenMinutes = luckyIDDefaultAccessTokenMinutes
	}
	c.LoginProtection.applyDefaults()
}

func newLuckyIDManager(dataDir string) *luckyIDManager {
	m := &luckyIDManager{
		dataDir: dataDir,
		path:    filepath.Join(dataDir, "lucky_luckyid.lkcf"),
		doc:     defaultLuckyIDDocument(),
		logs:    []luckyIDLogEntry{},
		bans:    newLuckyIDLoginProtectionStore(),
	}
	dirty := false
	if b, err := os.ReadFile(m.path); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			var loaded luckyIDDocument
			if json.Unmarshal(plain, &loaded) == nil {
				m.doc = loaded
			} else {
				dirty = true
			}
		} else {
			dirty = true
		}
	} else if os.IsNotExist(err) {
		dirty = true
	} else {
		dirty = true
	}
	if m.doc.Version == 0 {
		m.doc.Version = 1
		dirty = true
	}
	if m.doc.Applications == nil {
		m.doc.Applications = []*luckyIDApplication{}
		dirty = true
	}
	beforeCfg := m.doc.Config
	m.doc.Config.applyDefaultsForLoad()
	if beforeCfg != m.doc.Config {
		dirty = true
	}
	if m.doc.SubjectKey == "" {
		m.doc.SubjectKey = generateLuckyIDSubjectKey()
		dirty = true
	}
	if m.doc.SigningKey == "" {
		m.doc.SigningKey = generateLuckyIDSigningKey()
		dirty = true
	}
	if dirty {
		_ = m.saveLocked()
	}
	m.appendLogLocked("LuckyID 已启动")
	return m
}

func generateLuckyIDSubjectKey() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func generateLuckyIDSigningKey() string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PrivateKey(key))
}

func (m *luckyIDManager) saveLocked() error {
	if m.doc.Version == 0 {
		m.doc.Version = 1
	}
	if m.doc.Applications == nil {
		m.doc.Applications = []*luckyIDApplication{}
	}
	b, err := json.MarshalIndent(m.doc, "", "  ")
	if err != nil {
		return err
	}
	return writeLKCFFile(m.path, append(b, '\n'))
}

func (m *luckyIDManager) appendLogLocked(content string) {
	entry := luckyIDLogEntry{
		LogContent: content,
		LogTime:    time.Now().Format("2006/01/02 15:04:05"),
		ShowTime:   false,
		Level:      "info",
	}
	m.logs = append(m.logs, entry)
	if len(m.logs) > luckyIDMaxLogs {
		m.logs = append([]luckyIDLogEntry(nil), m.logs[len(m.logs)-luckyIDMaxLogs:]...)
	}
}

func writeLuckyIDErr(w http.ResponseWriter, msg string) {
	writeJSON(w, http.StatusOK, map[string]any{"msg": msg, "ret": -2})
}

func luckyIDPolicyChannels() []luckyIDPolicyChannel {
	return []luckyIDPolicyChannel{
		{Source: "thirdPartyAuthManager", Provider: "github"},
		{Source: "thirdPartyAuthManager", Provider: "google"},
		{Source: "thirdPartyAuthManager", Provider: "qq"},
		{Source: "thirdPartyAuthManager", Provider: "weibo"},
		{Source: "thirdPartyAuthManager", Provider: "oidc"},
		{Source: "nativepasskey", Provider: "nativePasskeyBridge"},
		{Source: "securitygroups", Provider: "local"},
	}
}

func luckyIDSources() map[string]bool {
	return map[string]bool{
		"nativepasskey":         false,
		"securitygroups":        false,
		"thirdPartyAuthManager": false,
	}
}

func cloneLuckyIDApplication(a *luckyIDApplication) *luckyIDApplication {
	if a == nil {
		return nil
	}
	out := *a
	if a.RedirectURIs != nil {
		out.RedirectURIs = append([]string{}, a.RedirectURIs...)
	}
	if a.PostLogoutRedirectURIs != nil {
		out.PostLogoutRedirectURIs = append([]string{}, a.PostLogoutRedirectURIs...)
	}
	if a.Users != nil {
		out.Users = append([]luckyIDUserRef{}, a.Users...)
	}
	if a.Scopes != nil {
		out.Scopes = append([]string{}, a.Scopes...)
	}
	if a.ChannelPolicies != nil {
		out.ChannelPolicies = make(map[string]string, len(a.ChannelPolicies))
		for k, v := range a.ChannelPolicies {
			out.ChannelPolicies[k] = v
		}
	}
	return &out
}

func normalizeLuckyIDChannelPolicies(p map[string]string) {
	for k, v := range p {
		if v == "skip" {
			p[k] = "none"
		}
	}
}

func (m *luckyIDManager) publicApplicationLocked(a *luckyIDApplication, state bool) *luckyIDApplication {
	out := cloneLuckyIDApplication(a)
	out.SecretHash = ""
	if state {
		if out.RedirectURIs == nil {
			out.RedirectURIs = []string{}
		}
		if out.PostLogoutRedirectURIs == nil {
			out.PostLogoutRedirectURIs = []string{}
		}
		if out.Users == nil {
			out.Users = []luckyIDUserRef{}
		}
		if out.Scopes == nil {
			out.Scopes = []string{}
		}
		if out.ChannelPolicies != nil {
			normalizeLuckyIDChannelPolicies(out.ChannelPolicies)
			if len(out.ChannelPolicies) == 0 {
				out.ChannelPolicies = nil
			}
		}
		if out.validateAll() != "" {
			out.ConfigurationError = true
		}
	} else {
		out.ConfigurationError = false
	}
	return out
}

func (m *luckyIDManager) entryErrorLocked() string {
	cfg := &m.doc.Config
	if cfg.WebRuleKey == "" && cfg.WebSubRuleKey == "" {
		return ""
	}
	if cfg.WebRuleKey == "" || cfg.WebSubRuleKey == "" {
		return luckyIDErrEntryRequired
	}
	// Restored-go has no reverse-proxy web-rule manager, so no entry can match.
	return luckyIDErrEntryUnavailable
}

func (m *luckyIDManager) findApplicationLocked(id string) (int, *luckyIDApplication) {
	for i, a := range m.doc.Applications {
		if a != nil && a.ID == id {
			return i, a
		}
	}
	return -1, nil
}

func (m *luckyIDManager) handle(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case path == "/api/luckyid/state":
		m.handleState(w, r)
	case path == "/api/luckyid/entries":
		m.handleEntries(w, r)
	case path == "/api/luckyid/config":
		m.handleConfig(w, r)
	case path == "/api/luckyid/applications":
		m.handleCreateApplication(w, r)
	case strings.HasPrefix(path, "/api/luckyid/applications/"):
		m.handleApplicationSub(w, r, path)
	case path == "/api/luckyid/sessions":
		m.handleSessions(w, r)
	case strings.HasPrefix(path, "/api/luckyid/sessions/"):
		m.handleSessionSub(w, r, path)
	case path == "/api/luckyid/login-bans":
		m.handleLoginBans(w, r)
	case path == "/api/luckyid/passkey-profiles":
		m.handlePasskeyProfiles(w, r)
	case path == "/api/luckyid/logs":
		m.handleLogs(w, r)
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func (m *luckyIDManager) handleState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	m.mu.Lock()
	apps := make([]*luckyIDApplication, 0, len(m.doc.Applications))
	for _, a := range m.doc.Applications {
		apps = append(apps, m.publicApplicationLocked(a, true))
	}
	cfg := m.doc.Config
	entryError := m.entryErrorLocked()
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"applications":   apps,
		"config":         cfg,
		"entryError":     entryError,
		"policyChannels": luckyIDPolicyChannels(),
		"ret":            0,
		"running":        true,
		"sources":        luckyIDSources(),
		"users":          []any{},
	})
}

func (m *luckyIDManager) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	m.mu.Lock()
	logs := make([]luckyIDLogEntry, len(m.logs))
	copy(logs, m.logs)
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs, "ret": 0})
}

func (m *luckyIDManager) handlePasskeyProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"available": true, "profiles": []any{}, "ret": 0})
}

func luckyIDValidateWhitelist(raw string) bool {
	for _, part := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(part)
		if line == "" {
			continue
		}
		if net.ParseIP(line) != nil {
			continue
		}
		if _, _, err := net.ParseCIDR(line); err == nil {
			continue
		}
		return false
	}
	return true
}

func (lp *luckyIDLoginProtection) validate() bool {
	if lp.WindowMinutes < 1 || lp.WindowMinutes > 1440 {
		return false
	}
	if lp.Threshold < 10 || lp.Threshold > 1000 {
		return false
	}
	if lp.BanMinutes < 1 || lp.BanMinutes > 10080 {
		return false
	}
	if lp.RateIPv6Prefix < 1 || lp.RateIPv6Prefix > 128 {
		return false
	}
	if lp.BanIPv6Prefix < 1 || lp.BanIPv6Prefix > 128 {
		return false
	}
	if lp.AuthorizeRequests < 1 || lp.AuthorizeRequests > 4096 {
		return false
	}
	if lp.MaxPending < 1 || lp.MaxPending > 128 {
		return false
	}
	if !luckyIDValidateWhitelist(lp.Whitelist) {
		return false
	}
	return true
}

func luckyIDNormalizeIssuer(raw string) (string, bool) {
	if raw == "" {
		return "", true
	}
	if len(raw) > luckyIDMaxURLLength || strings.TrimSpace(raw) != raw {
		return raw, false
	}
	if strings.ContainsAny(raw, "?#") {
		return raw, false
	}
	norm := strings.TrimSuffix(raw, "/")
	u, err := url.Parse(norm)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || u.Opaque != "" {
		return raw, false
	}
	return norm, true
}

func luckyIDValidHTTPSURL(raw string) bool {
	if raw == "" || len(raw) > luckyIDMaxURLLength || strings.TrimSpace(raw) != raw {
		return false
	}
	if strings.Contains(raw, "#") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	return true
}

func (c *luckyIDConfig) validate() string {
	if c.SessionMinutes < 5 || c.SessionMinutes > 1440 {
		return luckyIDErrInvalidSession
	}
	if c.AccessTokenMinutes < 1 || c.AccessTokenMinutes > 1440 {
		return luckyIDErrInvalidAccessToken
	}
	if !c.LoginProtection.validate() {
		return luckyIDErrInvalidLoginProtect
	}
	if _, ok := luckyIDNormalizeIssuer(c.Issuer); !ok {
		return luckyIDErrInvalidIssuer
	}
	if c.WebRuleKey == "" || c.WebSubRuleKey == "" {
		return luckyIDErrEntryRequired
	}
	return ""
}

func (m *luckyIDManager) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil || len(strings.TrimSpace(string(body))) == 0 {
		writeLuckyIDErr(w, luckyIDErrInvalidConfiguration)
		return
	}
	var req luckyIDConfigRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeLuckyIDErr(w, luckyIDErrInvalidConfiguration)
		return
	}
	m.mu.Lock()
	cfg := req.luckyIDConfig
	if req.AccessTokenMinutes != nil {
		cfg.AccessTokenMinutes = *req.AccessTokenMinutes
	} else {
		cfg.AccessTokenMinutes = m.doc.Config.AccessTokenMinutes
		if cfg.AccessTokenMinutes == 0 {
			cfg.AccessTokenMinutes = luckyIDDefaultAccessTokenMinutes
		}
	}
	cfg.LoginProtection.applyDefaults()
	if norm, ok := luckyIDNormalizeIssuer(cfg.Issuer); ok {
		cfg.Issuer = norm
	}
	if code := cfg.validate(); code != "" {
		m.mu.Unlock()
		writeLuckyIDErr(w, code)
		return
	}
	oldCfg := m.doc.Config
	m.doc.Config = cfg
	if err := m.saveLocked(); err != nil {
		m.doc.Config = oldCfg
		m.mu.Unlock()
		writeLuckyIDErr(w, luckyIDErrUnavailable)
		return
	}
	m.appendLogLocked("LuckyID 服务配置已保存")
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}

func (m *luckyIDManager) handleApplicationSub(w http.ResponseWriter, r *http.Request, path string) {
	rest := strings.TrimPrefix(path, "/api/luckyid/applications/")
	parts := strings.Split(rest, "/")
	if len(parts) == 1 && parts[0] != "" {
		switch r.Method {
		case http.MethodPut:
			m.handleUpdateApplication(w, r, parts[0])
		case http.MethodDelete:
			m.handleDeleteApplication(w, r, parts[0])
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
		return
	}
	if len(parts) == 2 && parts[0] != "" {
		switch {
		case parts[1] == "secret" && r.Method == http.MethodPost:
			m.handleResetApplicationSecret(w, r, parts[0])
		case parts[1] == "web-callback" && r.Method == http.MethodPost:
			m.handleWebCallback(w, r, parts[0])
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
		return
	}
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

func luckyIDValidateScopes(scopes []string) bool {
	if len(scopes) == 0 {
		return false
	}
	seen := map[string]bool{}
	hasOpenID := false
	for _, scope := range scopes {
		if scope != "openid" && scope != "profile" && scope != "email" {
			return false
		}
		if seen[scope] {
			return false
		}
		seen[scope] = true
		if scope == "openid" {
			hasOpenID = true
		}
	}
	return hasOpenID
}

func luckyIDValidChannelPolicies(p map[string]string) bool {
	for key, val := range p {
		switch key {
		case "local":
			if val != "none" && val != "skip" {
				return false
			}
		case "github", "google", "qq", "weibo", "oidc", "nativePasskeyBridge":
			if val != "none" && val != "source" && val != "local" && val != "skip" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (a *luckyIDApplication) accessTokenError() string {
	if a.AccessTokenMinutes < 0 || a.AccessTokenMinutes > 1440 {
		return luckyIDErrInvalidAccessToken
	}
	return ""
}

func luckyIDValidateRedirects(list []string, allowEmpty bool) bool {
	if len(list) == 0 {
		return allowEmpty
	}
	seen := map[string]bool{}
	for _, raw := range list {
		if !luckyIDValidHTTPSURL(raw) {
			return false
		}
		if seen[raw] {
			return false
		}
		seen[raw] = true
	}
	return true
}

func (a *luckyIDApplication) validate() string {
	if strings.TrimSpace(a.Name) == "" || utf8.RuneCountInString(a.Name) > 128 {
		return luckyIDErrInvalidAppName
	}
	if !luckyIDValidateRedirects(a.RedirectURIs, false) {
		return luckyIDErrInvalidRedirect
	}
	if !luckyIDValidateRedirects(a.PostLogoutRedirectURIs, true) {
		return luckyIDErrInvalidRedirect
	}
	if a.IconURL != "" && !luckyIDValidHTTPSURL(a.IconURL) {
		return luckyIDErrInvalidIcon
	}
	if a.TokenEndpointAuthMethod != "client_secret_basic" && a.TokenEndpointAuthMethod != "client_secret_post" {
		return luckyIDErrInvalidAuthMethod
	}
	if !luckyIDValidChannelPolicies(a.ChannelPolicies) {
		return luckyIDErrInvalidChannelPolicy
	}
	if len(a.Users) > luckyIDMaxUsers {
		return luckyIDErrTooManyUsers
	}
	seenUsers := map[string]bool{}
	for _, u := range a.Users {
		if !luckyIDValidSource(u.Source) || strings.TrimSpace(u.Key) == "" {
			return luckyIDErrInvalidIdentity
		}
		pair := u.Source + "\x00" + u.Key
		if seenUsers[pair] {
			return luckyIDErrInvalidIdentity
		}
		seenUsers[pair] = true
	}
	if !luckyIDValidateScopes(a.Scopes) {
		return luckyIDErrInvalidScope
	}
	return ""
}

func luckyIDValidSource(source string) bool {
	return source == "securitygroups" || source == "thirdPartyAuthManager" || source == "nativepasskey"
}

func (a *luckyIDApplication) validateAll() string {
	if code := a.accessTokenError(); code != "" {
		return code
	}
	return a.validate()
}

func readLuckyIDBody(r *http.Request) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r.Body, 8<<20))
}

func (m *luckyIDManager) handleCreateApplication(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	body, err := readLuckyIDBody(r)
	if err != nil || len(strings.TrimSpace(string(body))) == 0 {
		writeLuckyIDErr(w, luckyIDErrInvalidApplication)
		return
	}
	var app luckyIDApplication
	if err := json.Unmarshal(body, &app); err != nil {
		writeLuckyIDErr(w, luckyIDErrInvalidApplication)
		return
	}
	app.ID = ""
	app.ClientID = ""
	app.SecretHash = ""
	app.ConfigurationError = false
	if code := app.validateAll(); code != "" {
		writeLuckyIDErr(w, code)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.doc.Applications) >= luckyIDMaxApplications {
		writeLuckyIDErr(w, luckyIDErrTooManyApplications)
		return
	}
	app.ID = randomURLToken(32)
	app.ClientID = app.ID
	secret := randomURLToken(32)
	app.SecretHash = base64.StdEncoding.EncodeToString([]byte(hashPassword(secret)))
	respApp := m.publicApplicationLocked(&app, false)
	stored := *cloneLuckyIDApplication(&app)
	if stored.ChannelPolicies != nil {
		normalizeLuckyIDChannelPolicies(stored.ChannelPolicies)
		if len(stored.ChannelPolicies) == 0 {
			stored.ChannelPolicies = nil
		}
	}
	m.doc.Applications = append(m.doc.Applications, &stored)
	if err := m.saveLocked(); err != nil {
		m.doc.Applications = m.doc.Applications[:len(m.doc.Applications)-1]
		writeLuckyIDErr(w, luckyIDErrUnavailable)
		return
	}
	m.appendLogLocked("已创建应用：" + app.Name)
	writeJSON(w, http.StatusOK, map[string]any{"application": respApp, "clientSecret": secret, "ret": 0})
}

func (m *luckyIDManager) handleUpdateApplication(w http.ResponseWriter, r *http.Request, id string) {
	m.mu.Lock()
	idx, _ := m.findApplicationLocked(id)
	m.mu.Unlock()
	if idx < 0 {
		writeLuckyIDErr(w, luckyIDErrApplicationNotFound)
		return
	}
	body, err := readLuckyIDBody(r)
	if err != nil || len(strings.TrimSpace(string(body))) == 0 {
		writeLuckyIDErr(w, luckyIDErrInvalidApplication)
		return
	}
	var app luckyIDApplication
	if err := json.Unmarshal(body, &app); err != nil {
		writeLuckyIDErr(w, luckyIDErrInvalidApplication)
		return
	}
	if code := app.validateAll(); code != "" {
		writeLuckyIDErr(w, code)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	idx, existing := m.findApplicationLocked(id)
	if existing == nil {
		writeLuckyIDErr(w, luckyIDErrApplicationNotFound)
		return
	}
	app.ID = existing.ID
	app.ClientID = existing.ClientID
	app.SecretHash = existing.SecretHash
	app.ConfigurationError = false
	respApp := m.publicApplicationLocked(&app, false)
	stored := *cloneLuckyIDApplication(&app)
	if stored.ChannelPolicies != nil {
		normalizeLuckyIDChannelPolicies(stored.ChannelPolicies)
		if len(stored.ChannelPolicies) == 0 {
			stored.ChannelPolicies = nil
		}
	}
	old := m.doc.Applications[idx]
	m.doc.Applications[idx] = &stored
	if err := m.saveLocked(); err != nil {
		m.doc.Applications[idx] = old
		writeLuckyIDErr(w, luckyIDErrUnavailable)
		return
	}
	m.appendLogLocked("已更新应用：" + app.Name)
	writeJSON(w, http.StatusOK, map[string]any{"application": respApp, "ret": 0})
}

func (m *luckyIDManager) handleDeleteApplication(w http.ResponseWriter, r *http.Request, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx, app := m.findApplicationLocked(id)
	if app == nil {
		writeLuckyIDErr(w, luckyIDErrApplicationNotFound)
		return
	}
	name := app.Name
	m.doc.Applications = append(m.doc.Applications[:idx], m.doc.Applications[idx+1:]...)
	if m.doc.Applications == nil {
		m.doc.Applications = []*luckyIDApplication{}
	}
	if err := m.saveLocked(); err != nil {
		writeLuckyIDErr(w, luckyIDErrUnavailable)
		return
	}
	m.appendLogLocked("已删除应用：" + name)
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}

func (m *luckyIDManager) handleResetApplicationSecret(w http.ResponseWriter, r *http.Request, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, app := m.findApplicationLocked(id)
	if app == nil {
		writeLuckyIDErr(w, luckyIDErrApplicationNotFound)
		return
	}
	secret := randomURLToken(32)
	oldHash := app.SecretHash
	app.SecretHash = base64.StdEncoding.EncodeToString([]byte(hashPassword(secret)))
	if err := m.saveLocked(); err != nil {
		app.SecretHash = oldHash
		writeLuckyIDErr(w, luckyIDErrUnavailable)
		return
	}
	m.appendLogLocked("已重置客户端密钥：" + app.Name)
	writeJSON(w, http.StatusOK, map[string]any{"clientSecret": secret, "ret": 0})
}

func luckyIDVerifySecret(encodedHash, secret string) bool {
	if encodedHash == "" || secret == "" {
		return false
	}
	if raw, err := base64.StdEncoding.DecodeString(encodedHash); err == nil {
		if verifyPassword(string(raw), secret) {
			return true
		}
	}
	return verifyPassword(encodedHash, secret)
}

func luckyIDContainsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func (m *luckyIDManager) handleWebCallback(w http.ResponseWriter, r *http.Request, id string) {
	body, err := readLuckyIDBody(r)
	if err != nil || len(strings.TrimSpace(string(body))) == 0 {
		writeLuckyIDErr(w, luckyIDErrEntryInvalid)
		return
	}
	var req struct {
		RuleKey      string `json:"ruleKey"`
		RedirectURI  string `json:"redirectUri"`
		ClientSecret string `json:"clientSecret"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.RuleKey == "" || req.RedirectURI == "" {
		writeLuckyIDErr(w, luckyIDErrEntryInvalid)
		return
	}
	m.mu.Lock()
	_, app := m.findApplicationLocked(id)
	var appCopy *luckyIDApplication
	if app != nil {
		appCopy = cloneLuckyIDApplication(app)
	}
	m.mu.Unlock()
	if appCopy == nil {
		writeLuckyIDErr(w, luckyIDErrApplicationNotFound)
		return
	}
	if !luckyIDValidHTTPSURL(req.RedirectURI) || !luckyIDContainsString(appCopy.RedirectURIs, req.RedirectURI) || !luckyIDVerifySecret(appCopy.SecretHash, req.ClientSecret) {
		writeLuckyIDErr(w, luckyIDErrInvalidApplication)
		return
	}
	// No reverse-proxy web rules are managed by restored-go.
	writeLuckyIDErr(w, "WebServiceRuleNotFound ["+strings.TrimSpace(req.RuleKey)+"]")
}

func luckyIDValidEntryDomain(raw string) bool {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, " \t\r\n") {
		return false
	}
	if strings.HasPrefix(raw, "https://") {
		u, err := url.Parse(raw)
		return err == nil && u.Host != "" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && (u.Path == "" || u.Path == "/")
	}
	if strings.ContainsAny(raw, "/?#") {
		return false
	}
	if strings.HasPrefix(raw, "[") {
		if strings.HasSuffix(raw, "]") {
			return net.ParseIP(strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")) != nil
		}
		host, port, err := net.SplitHostPort(raw)
		if err != nil || port == "" {
			return false
		}
		return net.ParseIP(strings.Trim(host, "[]")) != nil
	}
	colons := strings.Count(raw, ":")
	if colons > 1 {
		return false
	}
	if colons == 1 {
		_, port, err := net.SplitHostPort(raw)
		return err == nil && port != ""
	}
	return true
}

func (m *luckyIDManager) handleEntries(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"available": true,
			"entries":   []any{},
			"ret":       0,
			"rules":     []any{},
		})
	case http.MethodPost:
		body, err := readLuckyIDBody(r)
		if err != nil || len(strings.TrimSpace(string(body))) == 0 {
			writeLuckyIDErr(w, luckyIDErrEntryInvalid)
			return
		}
		var req struct {
			RuleKey    string `json:"ruleKey"`
			SubRuleKey string `json:"subRuleKey"`
			Domain     string `json:"domain"`
		}
		if err := json.Unmarshal(body, &req); err != nil || !luckyIDValidEntryDomain(req.Domain) {
			writeLuckyIDErr(w, luckyIDErrEntryInvalid)
			return
		}
		// No reverse-proxy web rules are managed by restored-go.
		writeLuckyIDErr(w, "WebServiceRuleNotFound ["+strings.TrimSpace(req.RuleKey)+"]")
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func (m *luckyIDManager) handleSessions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ret": 0, "sessions": []any{}})
	case http.MethodDelete:
		writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func (m *luckyIDManager) handleSessionSub(w http.ResponseWriter, r *http.Request, path string) {
	rest := strings.TrimPrefix(path, "/api/luckyid/sessions/")
	if rest == "" || strings.Contains(rest, "/") {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	if r.Method != http.MethodDelete {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	if !luckyIDSessionIDRe.MatchString(rest) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "invalid session ID", "ret": 1})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}

func (s *luckyIDLoginProtectionStore) statusLocked(now time.Time) luckyIDProtectionStatus {
	for network, ban := range s.bans {
		if now.UnixMilli() >= ban.ExpiresAt {
			delete(s.bans, network)
		}
	}
	tracked := 0
	for _, times := range s.failures {
		if len(times) > 0 {
			tracked++
		}
	}
	return luckyIDProtectionStatus{
		Bans:                 len(s.bans),
		Capacity:             luckyIDLoginProtectionCapacity,
		Degraded:             len(s.bans)+tracked >= luckyIDLoginProtectionCapacity,
		Tracked:              tracked,
		VerificationCapacity: luckyIDLoginVerificationCapacity,
		Verifying:            s.verifying,
	}
}

func (s *luckyIDLoginProtectionStore) listLocked(now time.Time) []luckyIDBan {
	out := make([]luckyIDBan, 0, len(s.bans))
	for network, ban := range s.bans {
		if now.UnixMilli() >= ban.ExpiresAt {
			delete(s.bans, network)
			continue
		}
		out = append(out, *ban)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].Network < out[j].Network
	})
	return out
}

func (s *luckyIDLoginProtectionStore) clear(network string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if network != "" {
		delete(s.bans, network)
		delete(s.failures, network)
		return
	}
	s.bans = map[string]*luckyIDBan{}
	s.failures = map[string][]time.Time{}
	s.verifying = 0
}

func luckyIDProtectionNetwork(ipStr string, ipv6Prefix int) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return strings.TrimSpace(ipStr)
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	if ipv6Prefix < 1 || ipv6Prefix > 128 {
		ipv6Prefix = 128
	}
	return ip.Mask(net.CIDRMask(ipv6Prefix, 128)).String() + "/" + itoaLuckyID(ipv6Prefix)
}

func itoaLuckyID(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func (s *luckyIDLoginProtectionStore) blocked(network string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ban, ok := s.bans[network]
	if !ok {
		return false
	}
	if now.UnixMilli() >= ban.ExpiresAt {
		delete(s.bans, network)
		return false
	}
	return true
}

func (s *luckyIDLoginProtectionStore) failure(network string, lp luckyIDLoginProtection, now time.Time) {
	if network == "" || !lp.Enabled {
		return
	}
	if lp.WindowMinutes <= 0 {
		lp.WindowMinutes = 10
	}
	if lp.Threshold <= 0 {
		lp.Threshold = 15
	}
	if lp.BanMinutes <= 0 {
		lp.BanMinutes = 15
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.failures)+len(s.bans) >= luckyIDLoginProtectionCapacity {
		if _, exists := s.failures[network]; !exists {
			if _, banned := s.bans[network]; !banned {
				return
			}
		}
	}
	cutoff := now.Add(-time.Duration(lp.WindowMinutes) * time.Minute)
	times := s.failures[network]
	kept := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	s.failures[network] = kept
	if len(kept) >= lp.Threshold {
		s.bans[network] = &luckyIDBan{
			Network:   network,
			Count:     len(kept),
			CreatedAt: now.UnixMilli(),
			ExpiresAt: now.Add(time.Duration(lp.BanMinutes) * time.Minute).UnixMilli(),
		}
		delete(s.failures, network)
	}
}

func (m *luckyIDManager) handleLoginBans(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		now := time.Now()
		m.bans.mu.Lock()
		bans := m.bans.listLocked(now)
		status := m.bans.statusLocked(now)
		m.bans.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"bans":             bans,
			"protectionStatus": status,
			"ret":              0,
		})
	case http.MethodDelete:
		m.bans.clear(r.URL.Query().Get("network"))
		writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}
