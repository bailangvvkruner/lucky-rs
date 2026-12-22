package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gdy666/lucky/authprotocol"
)

// Restored-go G19: thirdPartyAuthManager. The module implements provider
// configuration, authorisation account bindings, the public OAuth relay
// client used by the login page, administrative OIDC sync endpoints and
// per-module logs.

const (
	tpaDefaultGithubClientID     = "Ov23livMHwaT6DaCbku8"
	tpaDefaultGithubClientSecret = "lucky-rs-github-secret"
	tpaDefaultGithubRedirect     = "https://oauth2.lucky666.cn/github"
	tpaDefaultGoogleClientID     = "877736815023-6r0h1hgmaagg5sladdsbrarqecs8ba4a.apps.googleusercontent.com"
	tpaDefaultGoogleClientSecret = "lucky-rs-google-secret"
	tpaDefaultGoogleRedirect     = "https://oauth2.lucky666.cn/google"
	tpaDefaultQQClientID         = "102812345"
	tpaDefaultQQClientSecret     = "lucky-rs-qq-secret"
	tpaDefaultQQRedirect         = "https://oauth.lucky666.cn/qq"
	tpaDefaultWeiboClientKey     = "2042513299"
	tpaDefaultWeiboClientSecret  = "lucky-rs-weibo-secret"
	tpaDefaultWeiboRedirect      = "https://oauth.lucky666.cn/weibo"
)

var tpaRelaySecret = []byte("replace-with-32-byte-secret----------------")

var (
	errBridgeExactOrigin = errors.New("NativePasskeyBridgeURI must be an exact HTTPS origin")
	errBridgePathQuery   = errors.New("NativePasskeyBridgeURI must not contain a path, query, or fragment")
	errBridgePort        = errors.New("NativePasskeyBridgeURI must use a valid HTTPS port")
	errBridgeHost        = errors.New("NativePasskeyBridgeURI must use a concrete host")
)

type safeURLContextKey struct{}

func normalizeSafeURLValue(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	for len(s) > 1 && strings.HasSuffix(s, "/") {
		s = strings.TrimSuffix(s, "/")
	}
	return s
}

type tpaLogEntry struct {
	LogContent string `json:"LogContent"`
	LogTime    string `json:"LogTime"`
	ShowTime   bool   `json:"ShowTime"`
	Level      string `json:"Level"`
}

type tpaManager struct {
	mu      sync.RWMutex
	dataDir string
	path    string
	cfg     authprotocol.Config
	users   []*authprotocol.AuthUser

	logMu sync.Mutex
	logs  []tpaLogEntry

	cacheMu   sync.Mutex
	userCache map[string]*tpaOAuthUserInfo
}

type tpaStoredState struct {
	Config authprotocol.Config      `json:"config"`
	Users  []*authprotocol.AuthUser `json:"users"`
}

func newTPAManager(dataDir string) *tpaManager {
	m := &tpaManager{
		dataDir:   dataDir,
		path:      filepath.Join(dataDir, "lucky_thirdparty.lkcf"),
		userCache: map[string]*tpaOAuthUserInfo{},
	}
	m.load()
	return m
}

func (m *tpaManager) load() {
	b, err := os.ReadFile(m.path)
	if err == nil {
		plain, derr := decodeLKCF(b)
		if derr == nil {
			var st tpaStoredState
			if json.Unmarshal(plain, &st) == nil {
				m.cfg = st.Config
				m.users = st.Users
				m.fillProviderDefaults(&m.cfg)
				return
			}
		}
	}
	m.fillProviderDefaults(&m.cfg)
}

func (m *tpaManager) saveLocked() {
	st := tpaStoredState{Config: m.cfg, Users: m.users}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_ = writeLKCFFile(m.path, append(b, '\n'))
}

func (m *tpaManager) fillProviderDefaults(cfg *authprotocol.Config) {
	if cfg.GithubRedirectURI == "" {
		cfg.GithubRedirectURI = tpaDefaultGithubRedirect
	}
	if cfg.GithubClientID == "" {
		cfg.GithubClientID = tpaDefaultGithubClientID
	}
	if cfg.GithubClientSecret == "" {
		cfg.GithubClientSecret = tpaDefaultGithubClientSecret
	}
	if cfg.GoogleRedirectURI == "" {
		cfg.GoogleRedirectURI = tpaDefaultGoogleRedirect
	}
	if cfg.GoogleClientID == "" {
		cfg.GoogleClientID = tpaDefaultGoogleClientID
	}
	if cfg.GoogleClientSecret == "" {
		cfg.GoogleClientSecret = tpaDefaultGoogleClientSecret
	}
	if cfg.QQRedirectURI == "" {
		cfg.QQRedirectURI = tpaDefaultQQRedirect
	}
	if cfg.QQClientID == "" {
		cfg.QQClientID = tpaDefaultQQClientID
	}
	if cfg.QQClientSecret == "" {
		cfg.QQClientSecret = tpaDefaultQQClientSecret
	}
	if cfg.WeiboRedirectURI == "" {
		cfg.WeiboRedirectURI = tpaDefaultWeiboRedirect
	}
	if cfg.WeiboClientKey == "" {
		cfg.WeiboClientKey = tpaDefaultWeiboClientKey
	}
	if cfg.WeiboClientSecret == "" {
		cfg.WeiboClientSecret = tpaDefaultWeiboClientSecret
	}
}

func (m *tpaManager) getConfig() authprotocol.Config {
	m.mu.RLock()
	cfg := m.cfg
	m.mu.RUnlock()
	m.fillProviderDefaults(&cfg)
	return cfg
}

func (m *tpaManager) setConfig(in *authprotocol.Config) error {
	if in == nil {
		return errors.New("ThirdPartyAuthConfigCannotBeNil")
	}
	cfg := *in
	cfg.GithubRedirectURI = strings.TrimSpace(cfg.GithubRedirectURI)
	cfg.GithubClientID = strings.TrimSpace(cfg.GithubClientID)
	cfg.GoogleRedirectURI = strings.TrimSpace(cfg.GoogleRedirectURI)
	cfg.GoogleClientID = strings.TrimSpace(cfg.GoogleClientID)
	cfg.QQRedirectURI = strings.TrimSpace(cfg.QQRedirectURI)
	cfg.QQClientID = strings.TrimSpace(cfg.QQClientID)
	cfg.WeiboRedirectURI = strings.TrimSpace(cfg.WeiboRedirectURI)
	cfg.WeiboClientKey = strings.TrimSpace(cfg.WeiboClientKey)
	cfg.OIDCRedirectURI = strings.TrimSpace(cfg.OIDCRedirectURI)
	cfg.OIDCClientID = strings.TrimSpace(cfg.OIDCClientID)
	cfg.OIDCClientSecret = strings.TrimSpace(cfg.OIDCClientSecret)
	cfg.OIDCAuthorizationEndpoint = strings.TrimSpace(cfg.OIDCAuthorizationEndpoint)
	cfg.OIDCDisplayName = loginDisplayText(cfg.OIDCDisplayName)
	bridge, err := normalizeNativePasskeyBridgeURI(cfg.NativePasskeyBridgeURI)
	if err != nil {
		return err
	}
	cfg.NativePasskeyBridgeURI = bridge
	if cfg.GithubRedirectURI != "" && !strings.HasPrefix(cfg.GithubRedirectURI, "https://") {
		return errors.New("Github RedirectURI must start with https://")
	}
	if cfg.GoogleRedirectURI != "" && !strings.HasPrefix(cfg.GoogleRedirectURI, "https://") {
		return errors.New("Google RedirectURI must start with https://")
	}
	if cfg.QQRedirectURI != "" && !strings.HasPrefix(cfg.QQRedirectURI, "https://") {
		return errors.New("QQ RedirectURI must start with https://")
	}
	m.fillProviderDefaults(&cfg)
	m.mu.Lock()
	m.cfg = cfg
	m.saveLocked()
	m.mu.Unlock()
	return nil
}

func loginDisplayText(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			continue
		}
		if unicode.In(r, unicode.Categories["Cf"], unicode.Categories["Zl"], unicode.Categories["Zp"]) {
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	for len(out) > 79 {
		_, size := utf8.DecodeLastRuneInString(out)
		if size <= 1 {
			out = ""
			break
		}
		out = out[:len(out)-size]
	}
	return out
}

func normalizeNativePasskeyBridgeURI(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	u, err := url.ParseRequestURI(s)
	if err != nil {
		return "", errBridgeExactOrigin
	}
	if !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return "", errBridgeExactOrigin
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", errBridgePathQuery
	}
	if u.Path != "" && u.Path != "/" {
		return "", errBridgePathQuery
	}
	hostport := u.Host
	if hostport == "" {
		return "", errBridgeExactOrigin
	}
	host := u.Hostname()
	if host == "" {
		return "", errBridgeExactOrigin
	}
	portStr := u.Port()
	if portStr == "" && strings.Contains(hostport, ":") && !strings.HasPrefix(hostport, "[") {
		return "", errBridgeExactOrigin
	}
	port := 0
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil {
			return "", errBridgeExactOrigin
		}
		if p < 1 || p > 65535 {
			return "", errBridgePort
		}
		port = p
	}
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "" {
		return "", errBridgeHost
	}
	if ip := net.ParseIP(h); ip != nil {
		return "", errBridgeHost
	}
	if port == 0 || port == 443 {
		return "https://" + h, nil
	}
	return "https://" + h + ":" + strconv.Itoa(port), nil
}

// ---- masking helpers matching the official byte based behaviour ----

func tpaMaskID(s string) string {
	if len(s) == 0 {
		return ""
	}
	if len(s) > 6 {
		return s[:3] + "***" + s[len(s)-3:]
	}
	if len(s) <= 2 {
		return string(s[0]) + "*"
	}
	return string(s[0]) + strings.Repeat("*", len(s)-2) + string(s[len(s)-1])
}

func tpaMaskPhone(s string) string {
	if len(s) == 0 {
		return ""
	}
	if len(s) > 7 {
		return s[:3] + "****" + s[len(s)-4:]
	}
	if len(s) <= 3 {
		return s + "***"
	}
	return s[:3] + strings.Repeat("*", len(s)-3)
}

func tpaMaskEMail(s string) string {
	if len(s) == 0 {
		return ""
	}
	parts := strings.Split(s, "@")
	if len(parts) != 2 {
		if len(s) <= 4 {
			return string(s[0]) + "***"
		}
		return s[:2] + "***" + s[len(s)-2:]
	}
	local, domain := parts[0], parts[1]
	if len(local) <= 2 {
		if len(local) == 0 {
			// The official helper indexes local[0] and causes a net/http
			// recovered panic (HTTP 500). Keep the process alive and expose a
			// deterministic masking value instead of crashing the server.
			return "***@" + domain
		}
		return string(local[0]) + "***@" + domain
	}
	return string(local[0]) + "***" + string(local[len(local)-1]) + "@" + domain
}

func tpaProviderDisplayName(typ string, cfg *authprotocol.Config) string {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "github":
		return "GitHub"
	case "google":
		return "Google"
	case "qq":
		return "QQ"
	case "weibo":
		return "微博"
	case "oidc":
		if cfg != nil && strings.TrimSpace(cfg.OIDCDisplayName) != "" {
			return strings.TrimSpace(cfg.OIDCDisplayName)
		}
		return "OIDC"
	case "local":
		return "本地账号"
	}
	if strings.TrimSpace(typ) == "" {
		return "OAuth"
	}
	return typ
}

func (m *tpaManager) addLog(level, content string) {
	now := time.Now().In(appLocation)
	entry := tpaLogEntry{
		LogContent: fmt.Sprintf("time=%q level=%s msg=%q", now.Format(time.RFC3339), level, content),
		LogTime:    now.Format("2006/01/02 15:04:05"),
		ShowTime:   false,
		Level:      "info",
	}
	m.logMu.Lock()
	m.logs = append(m.logs, entry)
	if len(m.logs) > 2000 {
		m.logs = m.logs[len(m.logs)-2000:]
	}
	m.logMu.Unlock()
}

// ---- user model helpers ----

func cloneAuthUser(u *authprotocol.AuthUser) *authprotocol.AuthUser {
	if u == nil {
		return nil
	}
	c := *u
	if u.LocalPasskey != nil {
		lp := *u.LocalPasskey
		c.LocalPasskey = &lp
	}
	return &c
}

func randomTPAKeyLocked(users []*authprotocol.AuthUser) string {
	exists := map[string]bool{}
	for _, u := range users {
		exists[u.Key] = true
	}
	for {
		k := randomAccountKey(16)
		if !exists[k] {
			return k
		}
	}
}

func (m *tpaManager) addAuthUser(in *authprotocol.AuthUser) (string, error) {
	if in == nil {
		return "", errors.New("AuthUserIsRequired")
	}
	u := *in
	u.Type = strings.TrimSpace(u.Type)
	u.ID = strings.TrimSpace(u.ID)
	u.Key = strings.TrimSpace(u.Key)
	u.TwoFAKey = strings.TrimSpace(u.TwoFAKey)
	if u.ID == "" {
		return "", errors.New("IDCannotBeEmpty")
	}
	if u.Type == "" {
		return "", errors.New("TypeCannotBeEmpty")
	}
	if u.LocalPasskey != nil || u.Type == "local" {
		return "", errors.New("LocalPasskeyUsersRequireNativePasskeyAPI")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.users) >= 5 {
		return "", errors.New("OnlySupportFiveUsers")
	}
	if u.Key != "" {
		for _, ex := range m.users {
			if ex.Key == u.Key {
				return "", fmt.Errorf("ItemExistsForKey %s", u.Key)
			}
		}
	}
	for _, ex := range m.users {
		if ex.Type == u.Type && ex.ID == u.ID {
			return "", errors.New("SameTypeIDAlreadyExists")
		}
	}
	if u.Key == "" {
		u.Key = randomTPAKeyLocked(m.users)
	}
	u.CreateTime = 0
	u.UpdateTime = 0
	u.LocalPasskey = nil
	m.users = append(m.users, &u)
	m.saveLocked()
	return u.Key, nil
}

func (m *tpaManager) updateAuthUser(in *authprotocol.AuthUser) (string, error, int) {
	if in == nil {
		return "", errors.New("AuthUserIsRequired"), 2
	}
	key := strings.TrimSpace(in.Key)
	if key == "" {
		return "", errors.New("KeyCannotBeEmpty"), 2
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := -1
	for i, u := range m.users {
		if u.Key == key {
			idx = i
			break
		}
	}
	if idx < 0 {
		return "", fmt.Errorf("ItemNotFoundForKey %s", key), 1
	}
	u := m.users[idx]
	if in.LocalPasskey != nil {
		if strings.TrimSpace(in.Type) != "local" {
			return "", errors.New("LocalPasskeyUserTypeIsInvalid"), 2
		}
		if strings.TrimSpace(in.LocalPasskey.Handle) == "" && strings.TrimSpace(in.LocalPasskey.CredentialID) == "" {
			return "", errors.New("LocalPasskeyIdentityIsMissing"), 2
		}
		if strings.TrimSpace(in.LocalPasskey.Credential) == "" || strings.TrimSpace(in.LocalPasskey.RPProfileKey) == "" {
			return "", errors.New("PasskeyCredentialIsIncomplete"), 2
		}
		return "", errors.New("LocalPasskeyUsersRequireNativePasskeyAPI"), 2
	}
	// Visible PUT semantics from the oracle: only Remark, Enable and
	// TwoFAKey are applied. Other submitted fields are ignored.
	u.Remark = in.Remark
	u.Enable = in.Enable
	tfa := strings.TrimSpace(in.TwoFAKey)
	switch tfa {
	case "":
		u.TwoFAKey = ""
	case "******":
		// Masked placeholder: keep the existing secret unchanged.
	default:
		u.TwoFAKey = tfa
	}
	m.saveLocked()
	return key, nil, 0
}

func (m *tpaManager) deleteAuthUser(key string) error {
	key = strings.TrimSpace(key)
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, u := range m.users {
		if u.Key == key {
			m.users = append(m.users[:i], m.users[i+1:]...)
			m.saveLocked()
			return nil
		}
	}
	return fmt.Errorf("ItemNotFoundForKey %s", key)
}

func (m *tpaManager) optionAuthUser(key, option string) error {
	key = strings.TrimSpace(key)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Key == key {
			switch option {
			case "true":
				u.Enable = true
				m.saveLocked()
			case "false":
				u.Enable = false
				m.saveLocked()
			}
			return nil
		}
	}
	return fmt.Errorf("ItemNotFoundForKey %s", key)
}

func (m *tpaManager) getAuthUser(key string) (*authprotocol.AuthUser, bool) {
	key = strings.TrimSpace(key)
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, u := range m.users {
		if u.Key == key {
			return cloneAuthUser(u), true
		}
	}
	return nil, false
}

func (m *tpaManager) listAuthUsers() []*authprotocol.AuthUser {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*authprotocol.AuthUser, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, cloneAuthUser(u))
	}
	return out
}

func (m *tpaManager) orderAdjustment(keys []string) (error, int) {
	seen := map[string]bool{}
	for i, k := range keys {
		if seen[k] {
			return fmt.Errorf("IllegalOperation 001 [%d:%d]", i, len(keys)), 2
		}
		seen[k] = true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(keys) != len(m.users) {
		return fmt.Errorf("IllegalOperation 002 [%d:%d]", len(m.users), len(keys)), 2
	}
	byKey := map[string]*authprotocol.AuthUser{}
	for _, u := range m.users {
		byKey[u.Key] = u
	}
	reordered := make([]*authprotocol.AuthUser, 0, len(keys))
	for _, k := range keys {
		u, ok := byKey[k]
		if !ok {
			return fmt.Errorf("ItemNotFoundForKey %s", k), 2
		}
		reordered = append(reordered, u)
	}
	m.users = reordered
	m.saveLocked()
	return nil, 0
}

// ---- response shapes ----

type tpaUserListRow struct {
	Key                    string `json:"Key"`
	Enable                 bool   `json:"Enable"`
	Remark                 string `json:"Remark"`
	CreateTime             int64  `json:"CreateTime"`
	UpdateTime             int64  `json:"UpdateTime"`
	HasTwoFA               bool   `json:"HasTwoFA"`
	Type                   string `json:"Type"`
	ID                     string `json:"ID"`
	Name                   string `json:"Name"`
	Avatar                 string `json:"Avatar"`
	EMail                  string `json:"EMail"`
	Phone                  string `json:"Phone"`
	LocalPasskey           bool   `json:"LocalPasskey"`
	PasskeyCredentialCount int    `json:"PasskeyCredentialCount"`
	EnabledCredentialCount int    `json:"EnabledCredentialCount"`
}

type tpaUserDetail struct {
	Key                    string `json:"Key"`
	Enable                 bool   `json:"Enable"`
	Remark                 string `json:"Remark"`
	CreateTime             int64  `json:"CreateTime"`
	UpdateTime             int64  `json:"UpdateTime"`
	HasTwoFA               bool   `json:"HasTwoFA"`
	TwoFAKey               string `json:"TwoFAKey"`
	IsNew                  bool   `json:"IsNew"`
	Type                   string `json:"Type"`
	ID                     string `json:"ID"`
	Name                   string `json:"Name"`
	Avatar                 string `json:"Avatar"`
	EMail                  string `json:"EMail"`
	Phone                  string `json:"Phone"`
	LocalPasskey           bool   `json:"LocalPasskey"`
	PasskeyCredentialCount int    `json:"PasskeyCredentialCount"`
}

func tpaToListRow(u *authprotocol.AuthUser) tpaUserListRow {
	hasTwoFA := u.TwoFAKey != ""
	return tpaUserListRow{
		Key:          u.Key,
		Enable:       u.Enable,
		Remark:       u.Remark,
		CreateTime:   u.CreateTime,
		UpdateTime:   u.UpdateTime,
		HasTwoFA:     hasTwoFA,
		Type:         u.Type,
		ID:           tpaMaskID(u.ID),
		Name:         u.Name,
		Avatar:       u.Avatar,
		EMail:        tpaMaskEMail(u.EMail),
		Phone:        tpaMaskPhone(u.Phone),
		LocalPasskey: u.LocalPasskey != nil,
	}
}

func tpaToDetail(u *authprotocol.AuthUser) tpaUserDetail {
	hasTwoFA := u.TwoFAKey != ""
	twoFA := ""
	if hasTwoFA {
		twoFA = "******"
	}
	return tpaUserDetail{
		Key:          u.Key,
		Enable:       u.Enable,
		Remark:       u.Remark,
		CreateTime:   u.CreateTime,
		UpdateTime:   u.UpdateTime,
		HasTwoFA:     hasTwoFA,
		TwoFAKey:     twoFA,
		IsNew:        false,
		Type:         u.Type,
		ID:           tpaMaskID(u.ID),
		Name:         u.Name,
		Avatar:       u.Avatar,
		EMail:        tpaMaskEMail(u.EMail),
		Phone:        tpaMaskPhone(u.Phone),
		LocalPasskey: u.LocalPasskey != nil,
	}
}

// ---- HTTP handlers for /api/thirdPartyAuthManager ----

func (s *Server) handleTPA(w http.ResponseWriter, r *http.Request, path string) {
	rest := strings.TrimPrefix(path, "/api/thirdPartyAuthManager")
	if rest == "" {
		rest = "/"
	}
	switch {
	case rest == "/logs" && r.Method == http.MethodGet:
		s.tpaHandleLogs(w, r)
		return
	case rest == "/config" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"config": s.tpa.getConfig(), "ret": 0})
		return
	case rest == "/config" && r.Method == http.MethodPut:
		s.tpaHandleConfigPut(w, r)
		return
	case rest == "/list" && r.Method == http.MethodGet:
		users := s.tpa.listAuthUsers()
		var rows []tpaUserListRow
		for _, u := range users {
			rows = append(rows, tpaToListRow(u))
		}
		writeJSON(w, 200, map[string]any{"list": rows, "ret": 0})
		return
	case rest == "/list" && r.Method == http.MethodPost:
		s.tpaHandleAddUser(w, r)
		return
	case rest == "/list" && r.Method == http.MethodPut:
		s.tpaHandleUpdateUser(w, r)
		return
	case rest == "/orderadjustment" && r.Method == http.MethodPut:
		s.tpaHandleOrderAdjustment(w, r)
		return
	case rest == "/oidc-sync/sources" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"ret": 0, "sources": []any{}})
		return
	case rest == "/oidc-sync/preview" && r.Method == http.MethodPost:
		s.tpaHandleOIDCSyncPreview(w, r)
		return
	case rest == "/oidc-sync" && r.Method == http.MethodPut:
		s.tpaHandleOIDCSyncApply(w, r)
		return
	case strings.HasPrefix(rest, "/list/"):
		s.tpaHandleListItem(w, r, strings.TrimPrefix(rest, "/list/"))
		return
	}
	writePlain(w, http.StatusNotFound, "Are you ok？\n")
}

func (s *Server) tpaHandleLogs(w http.ResponseWriter, r *http.Request) {
	page := 1
	pageSize := 10
	q := r.URL.Query()
	if v, err := strconv.Atoi(q.Get("page")); err == nil && v > 0 {
		page = v
	}
	if v, err := strconv.Atoi(q.Get("pageSize")); err == nil && v > 0 {
		pageSize = v
	}
	s.tpa.logMu.Lock()
	total := len(s.tpa.logs)
	all := make([]tpaLogEntry, total)
	copy(all, s.tpa.logs)
	s.tpa.logMu.Unlock()
	// newest first
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	start := (page - 1) * pageSize
	if start > len(all) {
		start = len(all)
	}
	end := start + pageSize
	if end > len(all) {
		end = len(all)
	}
	part := make([]tpaLogEntry, 0, end-start)
	part = append(part, all[start:end]...)
	writeJSON(w, 200, map[string]any{
		"logs":     part,
		"page":     page,
		"pageSize": pageSize,
		"ret":      0,
		"total":    total,
	})
}

func (s *Server) tpaHandleConfigPut(w http.ResponseWriter, r *http.Request) {
	var cfg authprotocol.Config
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
	if err := dec.Decode(&cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	if err := s.tpa.setConfig(&cfg); err != nil {
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (s *Server) tpaHandleAddUser(w http.ResponseWriter, r *http.Request) {
	var in authprotocol.AuthUser
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
	if err := dec.Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	key, err := s.tpa.addAuthUser(&in)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 2})
		return
	}
	writeJSON(w, 200, map[string]any{"key": key, "ret": 0})
}

func (s *Server) tpaHandleUpdateUser(w http.ResponseWriter, r *http.Request) {
	var in authprotocol.AuthUser
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
	if err := dec.Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	if strings.TrimSpace(in.Key) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"msg": "Key: 'Key' Error:Field validation for 'Key' failed on the 'required' tag",
			"ret": 1,
		})
		return
	}
	key, err, ret := s.tpa.updateAuthUser(&in)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": ret})
		return
	}
	writeJSON(w, 200, map[string]any{"key": key, "ret": 0})
}

func (s *Server) tpaHandleOrderAdjustment(w http.ResponseWriter, r *http.Request) {
	var keys []string
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
	if err := dec.Decode(&keys); err != nil {
		msg := err.Error()
		msg = strings.Replace(msg, "into Go value of type string", "into .0 of type string", 1)
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": msg, "ret": 1})
		return
	}
	if err, ret := s.tpa.orderAdjustment(keys); err != nil {
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": ret})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (s *Server) tpaHandleListItem(w http.ResponseWriter, r *http.Request, suffix string) {
	trimmed := strings.TrimRight(suffix, "/")
	if trimmed == "" {
		writePlain(w, http.StatusNotFound, "Are you ok？\n")
		return
	}
	parts := strings.Split(trimmed, "/")
	key := parts[0]
	switch len(parts) {
	case 1:
		switch r.Method {
		case http.MethodGet:
			u, ok := s.tpa.getAuthUser(key)
			if !ok {
				writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + strings.TrimSpace(key), "ret": 1})
				return
			}
			writeJSON(w, 200, map[string]any{"authUser": tpaToDetail(u), "ret": 0})
			return
		case http.MethodDelete:
			if err := s.tpa.deleteAuthUser(key); err != nil {
				writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
				return
			}
			writeJSON(w, 200, map[string]any{"ret": 0})
			return
		}
	case 2:
		if r.Method == http.MethodGet {
			if err := s.tpa.optionAuthUser(key, parts[1]); err != nil {
				writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
				return
			}
			writeJSON(w, 200, map[string]any{"ret": 0})
			return
		}
	}
	writePlain(w, http.StatusNotFound, "Are you ok？\n")
}

type tpaOIDCSyncKeys struct {
	RuleKey    string `json:"ruleKey"`
	SubRuleKey string `json:"subRuleKey"`
}

type tpaOIDCSyncSettings struct {
	AuthorizationEndpoint string `json:"authorizationEndpoint"`
	ClientID              string `json:"clientId"`
	RedirectURI           string `json:"redirectUri"`
}

type tpaOIDCSyncSource struct {
	RuleKey    string              `json:"ruleKey"`
	SubRuleKey string              `json:"subRuleKey"`
	Settings   tpaOIDCSyncSettings `json:"settings"`
}

type tpaOIDCSyncApplyRequest struct {
	Source   tpaOIDCSyncSource   `json:"source"`
	Previous tpaOIDCSyncSettings `json:"previous"`
}

func (s *Server) tpaHandleOIDCSyncPreview(w http.ResponseWriter, r *http.Request) {
	var req tpaOIDCSyncKeys
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, 200, map[string]any{"msg": "OIDCSyncInvalid", "ret": 1})
		return
	}
	if strings.TrimSpace(req.RuleKey) == "" || strings.TrimSpace(req.SubRuleKey) == "" {
		writeJSON(w, 200, map[string]any{"msg": "OIDCSyncInvalid", "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{"msg": fmt.Sprintf("WebServiceRuleNotFound [%s]", req.RuleKey), "ret": 1})
}

func (s *Server) tpaHandleOIDCSyncApply(w http.ResponseWriter, r *http.Request) {
	var req tpaOIDCSyncApplyRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, 200, map[string]any{"msg": "OIDCSyncInvalid", "ret": 1})
		return
	}
	if strings.TrimSpace(req.Source.RuleKey) == "" || strings.TrimSpace(req.Source.SubRuleKey) == "" {
		writeJSON(w, 200, map[string]any{"msg": "OIDCSyncInvalid", "ret": 1})
		return
	}
	if strings.TrimSpace(req.Source.Settings.AuthorizationEndpoint) == "" ||
		strings.TrimSpace(req.Source.Settings.ClientID) == "" ||
		strings.TrimSpace(req.Source.Settings.RedirectURI) == "" {
		writeJSON(w, 200, map[string]any{"msg": "OIDCSyncInvalid", "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{"msg": fmt.Sprintf("WebServiceRuleNotFound [%s]", req.Source.RuleKey), "ret": 1})
}

// ---- module call / auth helpers ----

func tpaAuthProviderModule(typ string) string {
	if strings.EqualFold(strings.TrimSpace(typ), "nativePasskeyBridge") {
		return "nativepasskey"
	}
	return "thirdPartyAuthManager"
}

func tpaRedirectURI(cfg *authprotocol.Config, authType string) string {
	switch authType {
	case "github":
		return cfg.GithubRedirectURI
	case "google":
		return cfg.GoogleRedirectURI
	case "qq":
		return cfg.QQRedirectURI
	case "weibo":
		return cfg.WeiboRedirectURI
	case "oidc":
		return cfg.OIDCRedirectURI
	}
	return ""
}

func validateTimestamp(s string) bool {
	if len(s) <= 5 {
		return false
	}
	sum := 0
	for i := 0; i < len(s)-1; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		sum += int(s[i] - '0')
	}
	last := s[len(s)-1]
	if last < '0' || last > '7' {
		return false
	}
	return int(last-'0') == sum%8
}

// ---- OAuth relay wire protocol ----

type tpaOAuthUserInfo struct {
	Type         string `json:"Type"`
	ID           string `json:"ID"`
	Name         string `json:"Name"`
	Avatar       string `json:"Avatar"`
	EMail        string `json:"EMail"`
	Phone        string `json:"Phone"`
	RefreshToken string `json:"RefreshToken"`
	AccessToken  string `json:"AccessToken"`
}

type tpaRemoteRequest struct {
	Action     string `json:"action"`
	Token      string `json:"token"`
	AuthType   string `json:"authType"`
	StatusOnly bool   `json:"statusOnly,omitempty"`
}

type tpaRemoteResponse struct {
	Ret      int               `json:"ret"`
	Success  bool              `json:"success"`
	Msg      string            `json:"msg"`
	TmpCode  string            `json:"tmpCode"`
	UserInfo *tpaOAuthUserInfo `json:"userInfo"`
	Auth     bool              `json:"auth"`
	Terminal bool              `json:"terminal"`
}

func encryptOAuthFrame(plain []byte) ([]byte, error) {
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, nonce)
	mac.Write(tpaRelaySecret)
	key := mac.Sum(nil)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plain, nil)
	out := make([]byte, 0, 1+len(nonce)+len(ct))
	out = append(out, 1)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

func decryptOAuthFrame(frame []byte) ([]byte, error) {
	if len(frame) < 1+12+16 {
		return nil, errors.New("invalid encrypted response frame")
	}
	if frame[0] != 1 {
		return nil, errors.New("unsupported encrypted response version")
	}
	nonce := frame[1:13]
	ct := frame[13:]
	mac := hmac.New(sha256.New, nonce)
	mac.Write(tpaRelaySecret)
	key := mac.Sum(nil)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, nil)
}

func (s *Server) tpaRemoteOAuthCall(redirectURI string, reqObj tpaRemoteRequest) (*tpaRemoteResponse, error) {
	pt, err := json.Marshal(reqObj)
	if err != nil {
		return nil, err
	}
	frame, err := encryptOAuthFrame(pt)
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(s.cfg.getInt("HttpClientTimeout", 15)) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	httpResp, err := client.Post(redirectURI, "application/octet-stream", bytes.NewReader(frame))
	if err != nil {
		return nil, err
	}
	defer httpResp.Body.Close()
	body, rerr := io.ReadAll(io.LimitReader(httpResp.Body, 4<<20))
	if rerr != nil {
		return nil, rerr
	}
	if httpResp.StatusCode != http.StatusOK {
		return nil, &tpaHTTPStatusError{Status: httpResp.StatusCode}
	}
	plain, err := decryptOAuthFrame(body)
	if err != nil {
		return nil, err
	}
	var out tpaRemoteResponse
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

type tpaHTTPStatusError struct{ Status int }

func (e *tpaHTTPStatusError) Error() string { return fmt.Sprintf("http status code:%d", e.Status) }

func (s *Server) tpaLogRemoteFailure(typ string, err error) {
	var hs *tpaHTTPStatusError
	if errors.As(err, &hs) {
		s.tpa.addLog("warning", fmt.Sprintf("认证请求失败：来源 %s，原因：认证来源返回异常 HTTP 状态 auth_method=oauth auth_provider=%s http_status=%d reason_code=http_status result=failed stage=request", typ, typ, hs.Status))
		return
	}
	s.tpa.addLog("warning", fmt.Sprintf("认证请求失败：来源 %s，原因：%s auth_method=oauth auth_provider=%s reason_code=request_failed result=failed stage=request", typ, err.Error(), typ))
}

func (s *Server) handleOAuth(w http.ResponseWriter, r *http.Request, path string) {
	switch path {
	case "/api/oauth/status":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？\n")
			return
		}
		s.handleOAuthStatus(w, r)
		return
	case "/api/oauth/tmpcode":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？\n")
			return
		}
		s.handleOAuthTmpcode(w, r)
		return
	case "/api/oauth/userinfo":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？\n")
			return
		}
		s.handleOAuthUserInfo(w, r)
		return
	case "/api/oauth/login":
		if r.Method != http.MethodPost {
			writePlain(w, http.StatusNotFound, "Are you ok？\n")
			return
		}
		s.handleOAuthLogin(w, r)
		return
	}
	writePlain(w, http.StatusNotFound, "Are you ok？\n")
}

func (s *Server) handleOAuthTmpcode(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	_, hasType := q["type"]
	if !hasType || !validateTimestamp(q.Get("_")) {
		writeJSON(w, 200, map[string]any{"msg": "可疑请求", "ret": 2})
		return
	}
	authType := q.Get("type")
	if authType == "" {
		writeJSON(w, 200, map[string]any{"error": "invalid CreateTmpCode parameters", "msg": "创建 OAuth 临时码失败", "ret": 1})
		return
	}
	cfg := s.tpa.getConfig()
	redirectURI := tpaRedirectURI(&cfg, authType)
	if redirectURI == "" {
		err := fmt.Errorf("[%s]redirectURI is empty", authType)
		s.tpa.addLog("warning", fmt.Sprintf(`create tmp code failed. authType=%s redirectURI=%s error="%s"`, authType, redirectURI, err.Error()))
		writeJSON(w, 200, map[string]any{"error": err.Error(), "msg": "创建 OAuth 临时码失败", "ret": 1})
		return
	}
	resp, err := s.tpaRemoteOAuthCall(redirectURI, tpaRemoteRequest{Action: "CreateTmpCode", Token: "", AuthType: authType})
	if err != nil {
		s.tpaLogRemoteFailure(authType, err)
		writeJSON(w, 200, map[string]any{"error": err.Error(), "msg": "创建 OAuth 临时码失败", "ret": 1})
		return
	}
	if resp.Ret != 0 {
		msg := resp.Msg
		if msg == "" {
			msg = "remote error"
		}
		writeJSON(w, 200, map[string]any{"error": fmt.Sprintf("get tmpCode error:%s:%d", msg, resp.Ret), "msg": "创建 OAuth 临时码失败", "ret": 1})
		return
	}
	if resp.TmpCode == "" {
		writeJSON(w, 200, map[string]any{"error": "tmpCode is empty", "msg": "创建 OAuth 临时码失败", "ret": 1})
		return
	}
	authURL, err := tpaBuildAuthURL(&cfg, authType, resp.TmpCode)
	if err != nil {
		writeJSON(w, 200, map[string]any{"error": err.Error(), "msg": "获取 OAuth 授权地址失败", "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{
		"authServer": "",
		"authUrl":    authURL,
		"ret":        0,
		"tmpCode":    resp.TmpCode,
	})
}

func tpaBuildAuthURL(cfg *authprotocol.Config, authType, state string) (string, error) {
	switch authType {
	case "github":
		if cfg.GithubRedirectURI == "" {
			return "", errors.New("Github OAuth requires GithubRedirectURI parameter")
		}
		if cfg.GithubClientID == "" || cfg.GithubClientSecret == "" {
			return "", fmt.Errorf("OAuthHandler  GithubClientID or GithubClientSecret is empty[%s]", cfg.GithubClientID)
		}
		p := url.Values{}
		p.Set("client_id", cfg.GithubClientID)
		p.Set("redirect_uri", cfg.GithubRedirectURI)
		p.Set("scope", "read:user")
		p.Set("state", state)
		return "https://github.com/login/oauth/authorize?" + p.Encode(), nil
	case "google":
		if cfg.GoogleRedirectURI == "" {
			return "", errors.New("Google OAuth requires GoogleRedirectURI parameter")
		}
		if cfg.GoogleClientID == "" {
			return "", fmt.Errorf("OAuthHandler  GoogleClientID or GoogleClientSecret is empty[%s]", cfg.GoogleClientID)
		}
		p := url.Values{}
		p.Set("client_id", cfg.GoogleClientID)
		p.Set("redirect_uri", cfg.GoogleRedirectURI)
		p.Set("response_type", "code")
		p.Set("scope", "openid email profile")
		p.Set("state", state)
		return "https://accounts.google.com/o/oauth2/v2/auth?" + p.Encode(), nil
	case "qq":
		if cfg.QQRedirectURI == "" {
			return "", errors.New("QQ OAuth requires QQRedirectURI parameter")
		}
		if cfg.QQClientID == "" {
			return "", errors.New("QQ OAuth requires QQClientID parameter")
		}
		p := url.Values{}
		p.Set("client_id", cfg.QQClientID)
		p.Set("redirect_uri", cfg.QQRedirectURI)
		p.Set("response_type", "code")
		p.Set("state", state)
		return "https://graph.qq.com/oauth2.0/authorize?" + p.Encode(), nil
	case "weibo":
		if cfg.WeiboRedirectURI == "" {
			return "", errors.New("Auth requires WeiboRedirectURI parameter")
		}
		if cfg.WeiboClientKey == "" {
			return "", errors.New("Weibo OAuth requires WeiboClientKey parameter")
		}
		p := url.Values{}
		p.Set("client_id", cfg.WeiboClientKey)
		p.Set("redirect_uri", cfg.WeiboRedirectURI)
		p.Set("response_type", "code")
		p.Set("scope", "email")
		p.Set("state", state)
		return "https://api.weibo.com/oauth2/authorize?" + p.Encode(), nil
	case "oidc":
		if cfg.OIDCAuthorizationEndpoint == "" || cfg.OIDCClientID == "" || cfg.OIDCRedirectURI == "" {
			return "", errors.New("OIDC configuration is incomplete")
		}
		u, err := url.Parse(cfg.OIDCAuthorizationEndpoint)
		if err != nil {
			return "", err
		}
		vals := u.Query()
		vals.Set("client_id", cfg.OIDCClientID)
		vals.Set("redirect_uri", cfg.OIDCRedirectURI)
		vals.Set("response_type", "code")
		vals.Set("scope", "openid profile email")
		vals.Set("state", state)
		u.RawQuery = vals.Encode()
		return u.String(), nil
	}
	return "", fmt.Errorf("[%s]redirectURI is empty", authType)
}

func (s *Server) handleOAuthStatus(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	authType := q.Get("type")
	code := q.Get("code")
	if authType == "" || code == "" {
		writeJSON(w, 200, map[string]any{"auth": false, "ret": 0})
		return
	}
	cfg := s.tpa.getConfig()
	redirectURI := tpaRedirectURI(&cfg, authType)
	if redirectURI == "" {
		writeJSON(w, 200, map[string]any{"auth": false, "ret": 0})
		return
	}
	resp, err := s.tpaRemoteOAuthCall(redirectURI, tpaRemoteRequest{Action: "GetTmpCode", Token: code, AuthType: authType, StatusOnly: true})
	if err != nil {
		s.tpaLogRemoteFailure(authType, err)
		writeJSON(w, 200, map[string]any{"auth": false, "ret": 0})
		return
	}
	if resp.Terminal {
		writeJSON(w, 200, map[string]any{"auth": false, "ret": -1, "terminal": true})
		return
	}
	if resp.Auth {
		writeJSON(w, 200, map[string]any{"auth": true, "ret": 0})
		return
	}
	writeJSON(w, 200, map[string]any{"auth": false, "ret": 0})
}

func (s *Server) handleOAuthUserInfo(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	authType := q.Get("type")
	code := q.Get("code")
	if authType == "" || code == "" {
		writeJSON(w, 200, map[string]any{"error": "invalid QueryUserInfo parameters", "msg": "删除 OAuth 临时码失败", "ret": 1})
		return
	}
	cfg := s.tpa.getConfig()
	redirectURI := tpaRedirectURI(&cfg, authType)
	if redirectURI == "" {
		writeJSON(w, 200, map[string]any{"error": "redirect uri is empty", "msg": "删除 OAuth 临时码失败", "ret": 1})
		return
	}
	cacheKey := authType + "\x00" + code
	s.tpa.cacheMu.Lock()
	cached := s.tpa.userCache[cacheKey]
	if cached != nil {
		cp := *cached
		s.tpa.cacheMu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0, "userInfo": cp})
		return
	}
	s.tpa.cacheMu.Unlock()
	resp, err := s.tpaRemoteOAuthCall(redirectURI, tpaRemoteRequest{Action: "GetTmpCode", Token: code, AuthType: authType})
	if err != nil {
		s.tpaLogRemoteFailure(authType, err)
		writeJSON(w, 200, map[string]any{"error": err.Error(), "msg": "删除 OAuth 临时码失败", "ret": 1})
		return
	}
	if resp.Ret != 0 || resp.UserInfo == nil {
		msg := resp.Msg
		if msg == "" && resp.Ret != 0 {
			msg = strconv.Itoa(resp.Ret)
		}
		if msg == "" {
			msg = "empty user info"
		}
		writeJSON(w, 200, map[string]any{"error": fmt.Sprintf("get user info from server error:%s", msg), "msg": "删除 OAuth 临时码失败", "ret": 1})
		return
	}
	info := *resp.UserInfo
	if info.Type == "" {
		info.Type = authType
	}
	s.tpa.cacheMu.Lock()
	s.tpa.userCache[cacheKey] = &info
	s.tpa.cacheMu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0, "userInfo": info})
}

func (s *Server) handleOAuthLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.cfg.isDefaultAdminCredentials() {
		writeJSON(w, 200, map[string]any{"msg": "使用默认管理员账号和密码时不能使用第三方登录", "ret": 1})
		return
	}
	if !validateTimestamp(r.URL.Query().Get("_")) {
		s.tpa.addLog("warning", "OAuth 登录请求被拒绝：timestamp_invalid")
		writeJSON(w, 200, map[string]any{"code": "可疑请求", "msg": "OAuth 令牌错误", "ret": 2})
		return
	}
	via, _ := r.Context().Value(safeURLContextKey{}).(bool)
	safe := normalizeSafeURLValue(s.cfg.getString("SafeURL"))
	if safe == "" || !via {
		writeJSON(w, 200, map[string]any{"msg": "使用第三方登录前必须设置安全入口", "ret": 1})
		return
	}
	if !s.cfg.getBool("EnableThirdAuthLogin", false) {
		s.tpa.addLog("warning", "OAuth 登录请求被拒绝：oauth_disabled")
		writeJSON(w, 200, map[string]any{"msg": "第三方登录未启用", "ret": 1})
		return
	}
	body, err := readBodyMap(r)
	if err != nil {
		body = map[string]any{}
	}
	challengeID := stringField(body, "challengeId")
	cipherText := stringField(body, "cipherText")
	sess := r.Header.Get("Lucky-Login-Session")
	payload, err := s.auth.decryptLogin(challengeID, cipherText, sess)
	if err != nil {
		s.tpa.addLog("warning", "OAuth 登录请求失败：加密登录请求无效")
		writeJSON(w, 200, map[string]any{"msg": "OAuth 令牌错误", "need2FA": false, "ret": 2})
		return
	}
	authType := strings.TrimSpace(payload.Type)
	token := strings.TrimSpace(payload.Token)
	cfg := s.tpa.getConfig()
	display := tpaProviderDisplayName(authType, &cfg)
	allowAll := s.cfg.getBool("AllowAllThirdAuthUsers", false)
	allowedKeys := s.cfg.getStringList("ThirdAuthLoginUserList")
	keySet := map[string]bool{}
	for _, k := range allowedKeys {
		keySet[k] = true
	}
	var matched *authprotocol.AuthUser
	s.tpa.mu.RLock()
	for _, u := range s.tpa.users {
		if u.Enable && u.Type == authType && u.ID == token {
			if allowAll || keySet[u.Key] {
				matched = cloneAuthUser(u)
			}
			break
		}
	}
	s.tpa.mu.RUnlock()
	if matched == nil {
		s.tpa.addLog("warning", fmt.Sprintf("%s 身份验证失败 · 身份验证失败，未取得可用的认证结果", display))
		writeJSON(w, 200, map[string]any{"msg": "OAuth 令牌错误", "need2FA": false, "ret": 2})
		return
	}
	skip2FA := s.cfg.getBool("ThirdAuthLoginSkipTwoFA", false)
	if matched.TwoFAKey != "" && !skip2FA {
		digits := s.cfg.getInt("TwoFADigits", 6)
		if digits <= 0 {
			digits = 6
		}
		if !verifyTOTP(matched.TwoFAKey, payload.TwoFA, digits) {
			s.tpa.addLog("warning", fmt.Sprintf("%s 身份验证失败 · 2FA 验证码校验失败", display))
			writeJSON(w, 200, map[string]any{"msg": "OAuth 令牌错误", "need2FA": true, "ret": 2})
			return
		}
	}
	// Successful third-party login invalidates previously issued admin tokens.
	s.auth.revokeAllTokens()
	account := matched.Name
	if account == "" {
		account = matched.ID
	}
	if account == "" {
		account = matched.Key
	}
	tokenOut := s.auth.makeToken(account)
	s.tpa.mu.Lock()
	for _, u := range s.tpa.users {
		if u.Key == matched.Key {
			u.UpdateTime = time.Now().UnixNano()
			break
		}
	}
	s.tpa.saveLocked()
	s.tpa.mu.Unlock()
	userLabel := matched.Name
	if userLabel == "" {
		userLabel = matched.ID
	}
	if userLabel == "" {
		userLabel = matched.Key
	}
	s.tpa.addLog("info", fmt.Sprintf("%s 身份验证通过 · 账号 %s", display, userLabel))
	writeJSON(w, 200, map[string]any{
		"frontendsetting": s.cfg.frontendSettings(),
		"msg":             "管理员后台登录成功。",
		"ret":             0,
		"safeURL":         s.cfg.getString("SafeURL"),
		"token":           tokenOut,
	})
}

// ---- TOTP verification ----

func verifyTOTP(secret, code string, digits int) bool {
	code = strings.TrimSpace(code)
	if code == "" || len(code) != digits {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	sec := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	sec = strings.TrimRight(sec, "=")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(sec)
	if err != nil || len(key) == 0 {
		return false
	}
	counter := time.Now().Unix() / 30
	pow := int64(1)
	for i := 0; i < digits; i++ {
		pow *= 10
	}
	for skew := int64(-1); skew <= 1; skew++ {
		c := uint64(counter + skew)
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], c)
		mac := hmac.New(sha1.New, key)
		mac.Write(buf[:])
		sum := mac.Sum(nil)
		off := sum[len(sum)-1] & 0x0f
		val := (int64(sum[off]&0x7f) << 24) | (int64(sum[off+1]) << 16) | (int64(sum[off+2]) << 8) | int64(sum[off+3])
		otp := fmt.Sprintf("%0*d", digits, val%pow)
		if subtle.ConstantTimeCompare([]byte(otp), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// nativePasskeyLoginAvailability is the server hook called by
// LoginPageConfig. Passkey support is restored separately (G18); until then
// the native passkey module reports unavailable while remaining present.
func (s *Server) nativePasskeyLoginAvailability() (bool, bool) {
	return false, true
}
