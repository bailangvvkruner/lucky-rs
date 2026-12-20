package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base32"
	"encoding/base64"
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
	"unicode/utf8"

	authprotocol "github.com/gdy666/lucky/authprotocol"
)

// ---------------------------------------------------------------------------
// Native Passkey module (G18)
// ---------------------------------------------------------------------------

type npSecurityConfig struct {
	TwoFAEnable    bool   `json:"twoFAEnable"`
	TwoFAKey       string `json:"twoFAKey"`
	TwoFASecret    string `json:"twoFASecret"`
	ServerAuthInfo string `json:"serverAuthInfo"`
}

type npDiskData struct {
	SecurityConfig     npSecurityConfig                    `json:"securityConfig"`
	NativePasskey      *authprotocol.NativePasskeyConfig   `json:"config"`
	List               []*authprotocol.AuthUser            `json:"users"`
	ImportedRPProfiles []authprotocol.NativePasskeyProfile `json:"importedRPProfiles,omitempty"`
}

type npLogEntry struct {
	LogContent string `json:"LogContent"`
	LogTime    string `json:"LogTime"`
	ShowTime   bool   `json:"ShowTime"`
	Level      string `json:"Level"`
}

type npEnrollmentTicket struct {
	EntryScope     string
	ID             string
	TokenHash      [32]byte
	UserKey        string
	ProfileKey     string
	CredentialName string
	ExpiresAt      time.Time
	Exchanged      bool
	Completed      bool
	SessionID      string
	SessionExpires time.Time
	Finishing      bool
}

type nativePasskeyManager struct {
	mu            sync.Mutex
	dataDir       string
	path          string
	security      npSecurityConfig
	config        *authprotocol.NativePasskeyConfig
	configErr     string
	users         []*authprotocol.AuthUser
	imported      []authprotocol.NativePasskeyProfile
	logs          []npLogEntry
	tickets       map[string]*npEnrollmentTicket
	ticketsByHash map[[32]byte]*npEnrollmentTicket
}

const npMaxLogEntries = 500

func npDefaultConfig() *authprotocol.NativePasskeyConfig {
	return &authprotocol.NativePasskeyConfig{
		AllowExpiredBridgeCertificate: true,
		Version:                       1,
		EnrollmentTTLSeconds:          600,
		RPProfiles:                    []authprotocol.NativePasskeyProfile{},
	}
}

func npCloneConfig(cfg *authprotocol.NativePasskeyConfig) *authprotocol.NativePasskeyConfig {
	if cfg == nil {
		return nil
	}
	out := *cfg
	out.RPProfiles = make([]authprotocol.NativePasskeyProfile, len(cfg.RPProfiles))
	for i, p := range cfg.RPProfiles {
		cp := p
		cp.Origins = append([]string(nil), p.Origins...)
		out.RPProfiles[i] = cp
	}
	return &out
}

func npCloneUser(u *authprotocol.AuthUser) *authprotocol.AuthUser {
	if u == nil {
		return nil
	}
	out := *u
	if u.LocalPasskey != nil {
		lp := *u.LocalPasskey
		lp.Credentials = make([]authprotocol.LocalPasskeyCredential, len(u.LocalPasskey.Credentials))
		for i, c := range u.LocalPasskey.Credentials {
			lp.Credentials[i] = c
			lp.Credentials[i].CredentialJSON = append(json.RawMessage(nil), c.CredentialJSON...)
		}
		out.LocalPasskey = &lp
	}
	return &out
}

func npRandomRaw(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func newNativePasskeyManager(dataDir string) *nativePasskeyManager {
	m := &nativePasskeyManager{
		dataDir:       dataDir,
		path:          filepath.Join(dataDir, "lucky_nativepasskey.lkcf"),
		config:        npDefaultConfig(),
		users:         []*authprotocol.AuthUser{},
		imported:      []authprotocol.NativePasskeyProfile{},
		logs:          []npLogEntry{},
		tickets:       map[string]*npEnrollmentTicket{},
		ticketsByHash: map[[32]byte]*npEnrollmentTicket{},
	}
	dirty := false
	if b, err := os.ReadFile(m.path); err == nil {
		if plain, derr := decodeLKCF(b); derr == nil {
			var loaded npDiskData
			if uerr := json.Unmarshal(plain, &loaded); uerr == nil {
				m.security = loaded.SecurityConfig
				if loaded.NativePasskey != nil {
					m.config = loaded.NativePasskey
					if m.config.RPProfiles == nil {
						m.config.RPProfiles = []authprotocol.NativePasskeyProfile{}
					}
				} else {
					m.config = npDefaultConfig()
				}
				if loaded.List != nil {
					m.users = loaded.List
				}
				if loaded.ImportedRPProfiles != nil {
					m.imported = loaded.ImportedRPProfiles
				}
				// Validate loaded users enough to detect corrupt data.
				if err := m.validatePersistedLocked(); err != nil {
					m.configErr = err.Error()
				}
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
	if m.config == nil {
		m.config = npDefaultConfig()
		dirty = true
	}
	if m.config.Version == 0 {
		m.config = npDefaultConfig()
		dirty = true
	}
	if m.config.RPProfiles == nil {
		m.config.RPProfiles = []authprotocol.NativePasskeyProfile{}
		dirty = true
	}
	if m.users == nil {
		m.users = []*authprotocol.AuthUser{}
	}
	if m.imported == nil {
		m.imported = []authprotocol.NativePasskeyProfile{}
	}
	if dirty {
		_ = m.saveLocked()
	}
	m.addLogLocked("Passkey 服务已启动")
	return m
}

func (m *nativePasskeyManager) validatePersistedLocked() error {
	for _, u := range m.users {
		if err := npValidatePersistedUser(u); err != nil {
			return err
		}
	}
	return nil
}

func (m *nativePasskeyManager) saveLocked() error {
	doc := npDiskData{
		SecurityConfig:     m.security,
		NativePasskey:      m.config,
		List:               m.users,
		ImportedRPProfiles: m.imported,
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return writeLKCFFile(m.path, b)
}

func (m *nativePasskeyManager) addLogLocked(content string) {
	entry := npLogEntry{
		LogContent: content,
		LogTime:    time.Now().In(appLocation).Format("2006/01/02 15:04:05"),
		ShowTime:   false,
		Level:      "info",
	}
	m.logs = append(m.logs, entry)
	if len(m.logs) > npMaxLogEntries {
		m.logs = append([]npLogEntry(nil), m.logs[len(m.logs)-npMaxLogEntries:]...)
	}
}

func (m *nativePasskeyManager) findUserLocked(key string) (*authprotocol.AuthUser, int) {
	for i, u := range m.users {
		if u.Key == key {
			return u, i
		}
	}
	return nil, -1
}

func (m *nativePasskeyManager) findUserByHandleLocked(handle string) *authprotocol.AuthUser {
	for _, u := range m.users {
		if u.LocalPasskey != nil && u.LocalPasskey.UserHandle == handle {
			return u
		}
	}
	return nil
}

func (m *nativePasskeyManager) findProfileLocked(key string) (*authprotocol.NativePasskeyProfile, int) {
	if m.config == nil {
		return nil, -1
	}
	for i := range m.config.RPProfiles {
		if m.config.RPProfiles[i].Key == key {
			return &m.config.RPProfiles[i], i
		}
	}
	return nil, -1
}

// ---------------------------------------------------------------------------
// Response projections
// ---------------------------------------------------------------------------

func npCredentialIDHint(credID string) string {
	if len(credID) <= 10 {
		return credID
	}
	return credID[:4] + "…" + credID[len(credID)-4:]
}

type npManagementCredentialResponse struct {
	Key          string `json:"key"`
	Name         string `json:"name"`
	Enabled      bool   `json:"enabled"`
	RPProfileKey string `json:"rpProfileKey"`
	RPID         string `json:"rpId"`
	IDHint       string `json:"idHint"`
	CreatedAt    int64  `json:"createdAt"`
	Revision     uint64 `json:"revision"`
}

type npManagementUserResponse struct {
	Key         string                           `json:"key"`
	Enabled     bool                             `json:"enabled"`
	Username    string                           `json:"username"`
	DisplayName string                           `json:"displayName"`
	Email       string                           `json:"email"`
	Avatar      string                           `json:"avatar"`
	Remark      string                           `json:"remark"`
	HasTwoFA    bool                             `json:"hasTwoFA"`
	Credentials []npManagementCredentialResponse `json:"credentials"`
}

type npManagementLimitsResponse struct {
	RPProfiles               int `json:"rpProfiles"`
	OriginsPerProfile        int `json:"originsPerProfile"`
	LocalUsers               int `json:"localUsers"`
	CredentialsPerUser       int `json:"credentialsPerUser"`
	ProfileNameCharacters    int `json:"profileNameCharacters"`
	DisplayNameCharacters    int `json:"displayNameCharacters"`
	RPIDBytes                int `json:"rpIdBytes"`
	OriginBytes              int `json:"originBytes"`
	UsernameCharacters       int `json:"usernameCharacters"`
	EmailBytes               int `json:"emailBytes"`
	AvatarBytes              int `json:"avatarBytes"`
	RemarkCharacters         int `json:"remarkCharacters"`
	TwoFAKeyBytes            int `json:"twoFAKeyBytes"`
	CredentialNameCharacters int `json:"credentialNameCharacters"`
}

func npManagementCredential(c authprotocol.LocalPasskeyCredential) npManagementCredentialResponse {
	return npManagementCredentialResponse{
		Key:          c.Key,
		Name:         c.Name,
		Enabled:      c.Enabled,
		RPProfileKey: c.RPProfileKey,
		RPID:         c.RPID,
		IDHint:       npCredentialIDHint(c.CredentialID),
		CreatedAt:    c.CreatedAt,
		Revision:     c.Revision,
	}
}

func npManagementUser(u *authprotocol.AuthUser) npManagementUserResponse {
	creds := []npManagementCredentialResponse{}
	if u.LocalPasskey != nil {
		for _, c := range u.LocalPasskey.Credentials {
			creds = append(creds, npManagementCredential(c))
		}
	}
	username := ""
	if u.LocalPasskey != nil {
		username = u.LocalPasskey.Username
	}
	return npManagementUserResponse{
		Key:         u.Key,
		Enabled:     u.Enable,
		Username:    username,
		DisplayName: u.Name,
		Email:       u.EMail,
		Avatar:      u.Avatar,
		Remark:      u.Remark,
		HasTwoFA:    strings.TrimSpace(u.TwoFAKey) != "",
		Credentials: creds,
	}
}

func npLimitsResponse() npManagementLimitsResponse {
	return npManagementLimitsResponse{
		RPProfiles:               npMaxProfiles,
		OriginsPerProfile:        npMaxOrigins,
		LocalUsers:               npMaxLocalUsers,
		CredentialsPerUser:       npMaxCredentials,
		ProfileNameCharacters:    npMaxProfileName,
		DisplayNameCharacters:    npMaxDisplayName,
		RPIDBytes:                npMaxRPID,
		OriginBytes:              npMaxOriginBytes,
		UsernameCharacters:       npMaxUsername,
		EmailBytes:               npMaxEmailBytes,
		AvatarBytes:              npMaxAvatarBytes,
		RemarkCharacters:         npMaxRemark,
		TwoFAKeyBytes:            npMaxTwoFAKeyBytes,
		CredentialNameCharacters: npMaxCredentialName,
	}
}

func npEntryMatchesProfile(entry authprotocol.NativePasskeyEntry, profile authprotocol.NativePasskeyProfile) bool {
	u, err := url.Parse(strings.TrimSpace(profile.PublicOrigin))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if port != "443" {
		return false
	}
	ph, err := npNormalizeRPID(u.Hostname())
	if err != nil || ph == "" {
		return false
	}
	for _, d := range entry.Domains {
		if npNormalizeExistingDomain(d) == ph {
			return true
		}
	}
	return false
}

func (m *nativePasskeyManager) npConfigEntryAvailable(cfg *authprotocol.NativePasskeyConfig, profile authprotocol.NativePasskeyProfile) bool {
	if cfg == nil || npEntryHooks == nil || npEntryHooks.Catalog == nil {
		return false
	}
	_, entries := npEntryHooks.Catalog()
	for _, e := range entries {
		if e.RuleKey != cfg.WebRuleKey || e.SubRuleKey != cfg.WebSubRuleKey {
			continue
		}
		if npEntryMatchesProfile(e, profile) {
			return true
		}
	}
	return false
}

func (m *nativePasskeyManager) npConfigAllEntriesAvailable(cfg *authprotocol.NativePasskeyConfig) bool {
	if cfg == nil {
		return false
	}
	for _, p := range cfg.RPProfiles {
		if !m.npConfigEntryAvailable(cfg, p) {
			return false
		}
	}
	return true
}

func (m *nativePasskeyManager) npEntryAvailableMapLocked() map[string]bool {
	out := map[string]bool{}
	if m.config == nil {
		return out
	}
	for _, p := range m.config.RPProfiles {
		out[p.Key] = m.npConfigEntryAvailable(m.config, p)
	}
	return out
}

// validateBridgeCheckLocked validates a candidate config for bridge checking.
// It returns the selected bridge profile and a validation message (empty when
// valid).
func (m *nativePasskeyManager) validateBridgeCheckLocked(cfg *authprotocol.NativePasskeyConfig) (*authprotocol.NativePasskeyProfile, string) {
	if cfg == nil {
		return nil, "native Passkey configuration is required"
	}
	if cfg.Version != 1 {
		return nil, fmt.Sprintf("unsupported native Passkey configuration version %d", cfg.Version)
	}
	if cfg.EnrollmentTTLSeconds < 60 || cfg.EnrollmentTTLSeconds > 86400 {
		return nil, "enrollment link lifetime must be between 60 seconds and 24 hours"
	}
	key := strings.TrimSpace(cfg.BridgeProfileKey)
	if key == "" {
		return nil, "NativePasskeyBridgeNotSelected"
	}
	var profile *authprotocol.NativePasskeyProfile
	for i := range cfg.RPProfiles {
		if cfg.RPProfiles[i].Key == key {
			p := cfg.RPProfiles[i]
			profile = &p
			break
		}
	}
	if profile == nil {
		return nil, "NativePasskeyBridgeProfileInvalid"
	}
	if !profile.Enabled {
		return nil, "NativePasskeyBridgeDisabled"
	}
	if (strings.TrimSpace(cfg.WebRuleKey) == "") != (strings.TrimSpace(cfg.WebSubRuleKey) == "") {
		return nil, "NativePasskeyEntryInvalid"
	}
	if !m.npConfigEntryAvailable(cfg, *profile) {
		return nil, "NativePasskeyEntryUnavailable"
	}
	return profile, ""
}

// stateBridgeErrorLocked computes the bridgeError surfaced by GET /state.
func (m *nativePasskeyManager) stateBridgeErrorLocked() string {
	if m.config == nil {
		return "NativePasskeyBridgeNotSelected"
	}
	key := strings.TrimSpace(m.config.BridgeProfileKey)
	if key == "" {
		return "NativePasskeyBridgeNotSelected"
	}
	p, _ := m.findProfileLocked(key)
	if p == nil {
		return "NativePasskeyBridgeProfileInvalid"
	}
	if !p.Enabled {
		return "NativePasskeyBridgeDisabled"
	}
	if (strings.TrimSpace(m.config.WebRuleKey) == "") != (strings.TrimSpace(m.config.WebSubRuleKey) == "") {
		return "NativePasskeyEntryInvalid"
	}
	if !m.npConfigEntryAvailable(m.config, *p) {
		return "NativePasskeyEntryUnavailable"
	}
	return ""
}

type npEnrollmentLinkStatus struct {
	ID             string `json:"id"`
	UserKey        string `json:"userKey"`
	ProfileKey     string `json:"profileKey"`
	CredentialName string `json:"credentialName"`
	ExpiresAt      int64  `json:"expiresAt"`
	Exchanged      bool   `json:"exchanged"`
}

func (m *nativePasskeyManager) activeEnrollmentLinksLocked() []npEnrollmentLinkStatus {
	now := time.Now()
	out := []npEnrollmentLinkStatus{}
	for _, t := range m.tickets {
		if t.Completed || t.ExpiresAt.Before(now) {
			continue
		}
		out = append(out, npEnrollmentLinkStatus{
			ID:             t.ID,
			UserKey:        t.UserKey,
			ProfileKey:     t.ProfileKey,
			CredentialName: t.CredentialName,
			ExpiresAt:      t.ExpiresAt.Unix(),
			Exchanged:      t.Exchanged,
		})
	}
	return out
}

func (m *nativePasskeyManager) stateResponseLocked() map[string]any {
	users := make([]any, 0, len(m.users))
	for _, u := range m.users {
		users = append(users, npManagementUser(u))
	}
	cfg := npCloneConfig(m.config)
	if cfg.RPProfiles == nil {
		cfg.RPProfiles = []authprotocol.NativePasskeyProfile{}
	}
	imported := make([]authprotocol.NativePasskeyProfile, len(m.imported))
	copy(imported, m.imported)
	if imported == nil {
		imported = []authprotocol.NativePasskeyProfile{}
	}
	entryAvailable := m.npEntryAvailableMapLocked()
	return map[string]any{
		"bridgeError":        m.stateBridgeErrorLocked(),
		"config":             cfg,
		"configError":        m.configErr,
		"enrollmentLinks":    m.activeEnrollmentLinksLocked(),
		"entryAvailable":     entryAvailable,
		"importedRPProfiles": imported,
		"limits":             npLimitsResponse(),
		"ret":                0,
		"running":            true,
		"users":              users,
	}
}

// ---------------------------------------------------------------------------
// Field validation helpers
// ---------------------------------------------------------------------------

func npValidTwoFAKey(key string) bool {
	s := strings.TrimSpace(key)
	if s == "" {
		return true
	}
	s = strings.TrimRight(strings.ToUpper(s), "=")
	if len(s) == 0 {
		return false
	}
	_, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	return err == nil
}

func npValidEmail(email string) bool {
	if email == "" {
		return true
	}
	if strings.ContainsAny(email, " \t\r\n") {
		return false
	}
	at := strings.IndexByte(email, '@')
	if at <= 0 || at != strings.LastIndexByte(email, '@') || at == len(email)-1 {
		return false
	}
	return true
}

type npUserInput struct {
	Username    string
	DisplayName string
	Email       string
	Avatar      string
	Remark      string
	Enable      bool
	TwoFAKey    string
}

func npValidateUserInput(in npUserInput, excludeKey string, m *nativePasskeyManager, isCreate bool) (npUserInput, error) {
	in.Username = strings.TrimSpace(in.Username)
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	in.Email = strings.TrimSpace(in.Email)
	in.TwoFAKey = strings.TrimSpace(in.TwoFAKey)
	if in.Username == "" {
		return in, errors.New("UsernameCannotBeEmpty")
	}
	if utf8.RuneCountInString(in.Username) > npMaxUsername {
		return in, errors.New("UsernameIsTooLong")
	}
	if utf8.RuneCountInString(in.DisplayName) > npMaxDisplayName {
		return in, errors.New("DisplayNameIsTooLong")
	}
	if len(in.Email) > npMaxEmailBytes {
		return in, errors.New("EMailIsTooLong")
	}
	if !npValidEmail(in.Email) {
		return in, errors.New("EMailFormatError")
	}
	if len(in.Avatar) > npMaxAvatarBytes {
		return in, errors.New("AvatarIsTooLarge")
	}
	if utf8.RuneCountInString(in.Remark) > npMaxRemark {
		return in, errors.New("RemarkIsTooLong")
	}
	if len(in.TwoFAKey) > npMaxTwoFAKeyBytes {
		return in, errors.New("TwoFAKeyIsTooLong")
	}
	if !npValidTwoFAKey(in.TwoFAKey) {
		return in, errors.New("TwoFAKeyFormatError")
	}
	for _, u := range m.users {
		if u.Key == excludeKey || u.LocalPasskey == nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(u.LocalPasskey.Username), in.Username) {
			return in, errors.New("UsernameAlreadyExists")
		}
	}
	if in.Email != "" {
		for _, u := range m.users {
			if u.Key == excludeKey {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(u.EMail), in.Email) {
				return in, errors.New("EMailAlreadyExists")
			}
		}
	}
	return in, nil
}

// ---------------------------------------------------------------------------
// HTTP dispatch
// ---------------------------------------------------------------------------

func (m *nativePasskeyManager) handle(w http.ResponseWriter, r *http.Request, path string) {
	if strings.HasPrefix(path, "/api/nativepasskey/") {
		path = strings.TrimPrefix(path, "/api/nativepasskey")
	}
	switch {
	case path == "/state" && r.Method == http.MethodGet:
		m.handleState(w, r)
	case path == "/config" && r.Method == http.MethodGet:
		m.handleConfigGet(w, r)
	case path == "/config" && r.Method == http.MethodPut:
		m.handleConfigPut(w, r)
	case path == "/entries" && r.Method == http.MethodGet:
		m.handleEntriesGet(w, r)
	case path == "/entries" && r.Method == http.MethodPost:
		m.handleEntryCreate(w, r)
	case path == "/entries/domains" && r.Method == http.MethodPut:
		m.handleEntryDomains(w, r)
	case path == "/bridge/check" && r.Method == http.MethodPost:
		m.handleBridgeCheck(w, r)
	case path == "/users" && r.Method == http.MethodPost:
		m.handleUserCreate(w, r)
	case strings.HasPrefix(path, "/users/"):
		m.handleUserSubroute(w, r, strings.TrimPrefix(path, "/users/"))
	case strings.HasPrefix(path, "/enrollment-links/"):
		m.handleEnrollmentLinkSubroute(w, r, strings.TrimPrefix(path, "/enrollment-links/"))
	case path == "/logs" && r.Method == http.MethodGet:
		m.handleLogs(w, r)
	case path == "/transfer/export" && r.Method == http.MethodPost:
		m.handleTransferExport(w, r)
	case path == "/transfer/preview" && r.Method == http.MethodPost:
		m.handleTransferPreview(w, r)
	case path == "/transfer/import" && r.Method == http.MethodPost:
		m.handleTransferImport(w, r)
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？\n")
	}
}

func eqPathSegment(seg, want string) bool { return seg == want }

func (m *nativePasskeyManager) handleState(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	writeJSON(w, 200, m.stateResponseLocked())
}

func (m *nativePasskeyManager) handleConfigGet(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := npCloneConfig(m.config)
	if cfg.RPProfiles == nil {
		cfg.RPProfiles = []authprotocol.NativePasskeyProfile{}
	}
	writeJSON(w, 200, map[string]any{
		"config":      cfg,
		"configError": m.configErr,
		"ret":         0,
		"running":     true,
	})
}

func npDecodeBody(r *http.Request, out any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
	return dec.Decode(out)
}

func writeNPParsedError(w http.ResponseWriter, msg string) {
	writeJSON(w, 200, map[string]any{"msg": msg, "ret": 1})
}

func (m *nativePasskeyManager) handleConfigPut(w http.ResponseWriter, r *http.Request) {
	var in authprotocol.NativePasskeyConfig
	if err := npDecodeBody(r, &in); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	norm, err := npNormalizeConfig(&in)
	if err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// Bridge / entry validation.
	if strings.TrimSpace(norm.BridgeProfileKey) != "" {
		found := false
		for i := range norm.RPProfiles {
			if norm.RPProfiles[i].Key == norm.BridgeProfileKey {
				found = true
				break
			}
		}
		if !found {
			writeNPParsedError(w, "NativePasskeyBridgeProfileInvalid")
			return
		}
	}
	if (strings.TrimSpace(norm.WebRuleKey) == "") != (strings.TrimSpace(norm.WebSubRuleKey) == "") {
		writeNPParsedError(w, "NativePasskeyEntryInvalid")
		return
	}
	if len(norm.RPProfiles) > 0 && !m.npConfigAllEntriesAvailable(norm) {
		writeNPParsedError(w, "NativePasskeyEntryUnavailable")
		return
	}
	m.config = norm
	m.configErr = ""
	if err := m.saveLocked(); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.addLogLocked("Passkey 设置已保存")
	respCfg := npCloneConfig(m.config)
	if respCfg.RPProfiles == nil {
		respCfg.RPProfiles = []authprotocol.NativePasskeyProfile{}
	}
	writeJSON(w, 200, map[string]any{"config": respCfg, "ret": 0})
}

func (m *nativePasskeyManager) handleBridgeCheck(w http.ResponseWriter, r *http.Request) {
	var in authprotocol.NativePasskeyConfig
	if err := npDecodeBody(r, &in); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	norm, err := npNormalizeConfig(&in)
	if err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.mu.Lock()
	profile, msg := m.validateBridgeCheckLocked(norm)
	m.mu.Unlock()
	if msg != "" {
		writeNPParsedError(w, msg)
		return
	}
	req, err := http.NewRequest(http.MethodHead, profile.PublicOrigin, nil)
	if err != nil {
		writeJSON(w, 200, map[string]any{"detail": err.Error(), "msg": "NativePasskeyBridgeConnectionFailed", "ret": -1})
		return
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: norm.AllowExpiredBridgeCertificate}}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		detail := err.Error()
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			detail = fmt.Sprintf("Head %q: DNS query returned no records of the requested type", profile.PublicOrigin)
		} else if strings.Contains(strings.ToLower(err.Error()), "no such host") {
			detail = fmt.Sprintf("Head %q: DNS query returned no records of the requested type", profile.PublicOrigin)
		}
		writeJSON(w, 200, map[string]any{"detail": detail, "msg": "NativePasskeyBridgeConnectionFailed", "ret": -1})
		return
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *nativePasskeyManager) handleEntriesGet(w http.ResponseWriter, r *http.Request) {
	rules := []npEntryRuleInfo{}
	entries := []authprotocol.NativePasskeyEntry{}
	if npEntryHooks != nil && npEntryHooks.Catalog != nil {
		rules, entries = npEntryHooks.Catalog()
	}
	writeJSON(w, 200, map[string]any{
		"available": true,
		"entries":   entries,
		"ret":       0,
		"rules":     rules,
	})
}

func (m *nativePasskeyManager) handleEntryCreate(w http.ResponseWriter, r *http.Request) {
	var in authprotocol.NativePasskeyEntryRequest
	if err := npDecodeBody(r, &in); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	ruleKey := strings.TrimSpace(in.RuleKey)
	subRuleKey := strings.TrimSpace(in.SubRuleKey)
	domain := strings.TrimSpace(in.Domain)
	if domain == "" {
		writeNPParsedError(w, "NativePasskeyEntryInvalid")
		return
	}
	if npEntryHooks == nil || npEntryHooks.Create == nil {
		if ruleKey == "" {
			writeNPParsedError(w, "WebServiceRuleNotFound []")
			return
		}
		writeNPParsedError(w, fmt.Sprintf("WebServiceRuleNotFound [%s]", ruleKey))
		return
	}
	subKey, err := npEntryHooks.Create(ruleKey, subRuleKey, domain)
	if err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "subRuleKey": subKey})
}

func (m *nativePasskeyManager) handleEntryDomains(w http.ResponseWriter, r *http.Request) {
	var in authprotocol.NativePasskeyEntryDomainsRequest
	if err := npDecodeBody(r, &in); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	ruleKey := strings.TrimSpace(in.RuleKey)
	subRuleKey := strings.TrimSpace(in.SubRuleKey)
	if ruleKey == "" || subRuleKey == "" || len(in.Domains) == 0 || in.ExpectedDomains == nil {
		writeNPParsedError(w, "NativePasskeyEntryInvalid")
		return
	}
	if npEntryHooks == nil || npEntryHooks.UpdateDomains == nil {
		writeNPParsedError(w, fmt.Sprintf("WebServiceRuleNotFound [%s]", ruleKey))
		return
	}
	if err := npEntryHooks.UpdateDomains(ruleKey, subRuleKey, in.Domains, in.ExpectedDomains); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0})
}

// ---------------------------------------------------------------------------
// User APIs
// ---------------------------------------------------------------------------

func (m *nativePasskeyManager) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	var in authprotocol.CreateLocalPasskeyUserRequest
	if err := npDecodeBody(r, &in); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.users) >= 5 {
		writeNPParsedError(w, "OnlySupportFiveUsers")
		return
	}
	validated, err := npValidateUserInput(npUserInput{
		Username:    in.Username,
		DisplayName: in.DisplayName,
		Email:       in.Email,
		Avatar:      in.Avatar,
		Remark:      in.Remark,
		Enable:      in.Enable,
		TwoFAKey:    in.TwoFAKey,
	}, "", m, true)
	if err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	userKey := randomAccountKey(16)
	now := time.Now().UnixNano()
	u := &authprotocol.AuthUser{
		Key:        userKey,
		Enable:     validated.Enable,
		Remark:     validated.Remark,
		CreateTime: now,
		UpdateTime: now,
		TwoFAKey:   validated.TwoFAKey,
		LocalPasskey: &authprotocol.LocalPasskeyIdentity{
			Version:     1,
			Username:    validated.Username,
			UserHandle:  npRandomRaw(64),
			Credentials: []authprotocol.LocalPasskeyCredential{},
			Source:      authprotocol.NativePasskeySource{Kind: "local"},
			Revision:    1,
		},
		Type:   "local",
		ID:     userKey,
		Name:   validated.DisplayName,
		Avatar: validated.Avatar,
		EMail:  validated.Email,
	}
	m.users = append(m.users, u)
	if err := m.saveLocked(); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.addLogLocked(fmt.Sprintf("已添加 Passkey 用户：用户=%s", validated.Username))
	writeJSON(w, 200, map[string]any{"ret": 0, "user": npManagementUser(u)})
}

func (m *nativePasskeyManager) handleUserSubroute(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.Split(rest, "/")
	if len(parts) < 1 || parts[0] == "" {
		writePlain(w, http.StatusNotFound, "Are you ok？\n")
		return
	}
	userKey := parts[0]
	switch {
	case len(parts) == 1 && r.Method == http.MethodPut:
		m.handleUserUpdate(w, r, userKey)
	case len(parts) == 1 && r.Method == http.MethodDelete:
		m.handleUserDelete(w, r, userKey)
	case len(parts) == 2 && parts[1] == "enrollment-links" && r.Method == http.MethodPost:
		m.handleEnrollmentLinkCreate(w, r, userKey)
	case len(parts) == 3 && parts[1] == "credentials" && r.Method == http.MethodPut:
		m.handleCredentialUpdate(w, r, userKey, parts[2])
	case len(parts) == 3 && parts[1] == "credentials" && r.Method == http.MethodDelete:
		m.handleCredentialDelete(w, r, userKey, parts[2])
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？\n")
	}
}

func (m *nativePasskeyManager) handleUserUpdate(w http.ResponseWriter, r *http.Request, userKey string) {
	var in authprotocol.UpdateLocalPasskeyUserRequest
	if err := npDecodeBody(r, &in); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, _ := m.findUserLocked(userKey)
	if u == nil || u.LocalPasskey == nil {
		writeNPParsedError(w, "LocalPasskeyUserNotFound")
		return
	}
	validated, err := npValidateUserInput(npUserInput{
		Username:    in.Username,
		DisplayName: in.DisplayName,
		Email:       in.Email,
		Avatar:      in.Avatar,
		Remark:      in.Remark,
		Enable:      in.Enable,
		TwoFAKey:    in.TwoFAKey,
	}, userKey, m, false)
	if err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	u.Enable = validated.Enable
	u.Remark = validated.Remark
	u.TwoFAKey = validated.TwoFAKey
	u.Name = validated.DisplayName
	u.Avatar = validated.Avatar
	u.EMail = validated.Email
	u.UpdateTime = time.Now().UnixNano()
	u.LocalPasskey.Username = validated.Username
	u.LocalPasskey.Revision++
	if err := m.saveLocked(); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.addLogLocked(fmt.Sprintf("已更新 Passkey 用户：用户=%s", validated.Username))
	writeJSON(w, 200, map[string]any{"ret": 0, "user": npManagementUser(u)})
}

func (m *nativePasskeyManager) handleUserDelete(w http.ResponseWriter, r *http.Request, userKey string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, idx := m.findUserLocked(userKey)
	if u == nil || u.LocalPasskey == nil {
		writeNPParsedError(w, "LocalPasskeyUserNotFound")
		return
	}
	username := u.LocalPasskey.Username
	m.users = append(m.users[:idx], m.users[idx+1:]...)
	for id, t := range m.tickets {
		if t.UserKey == userKey {
			delete(m.tickets, id)
		}
	}
	if err := m.saveLocked(); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.addLogLocked(fmt.Sprintf("已删除 Passkey 用户：用户=%s", username))
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *nativePasskeyManager) handleCredentialUpdate(w http.ResponseWriter, r *http.Request, userKey, credKey string) {
	var in authprotocol.UpdateLocalPasskeyCredentialRequest
	if err := npDecodeBody(r, &in); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, _ := m.findUserLocked(userKey)
	if u == nil || u.LocalPasskey == nil {
		writeNPParsedError(w, "LocalPasskeyUserNotFound")
		return
	}
	idx := -1
	for i := range u.LocalPasskey.Credentials {
		if u.LocalPasskey.Credentials[i].Key == credKey {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeNPParsedError(w, "PasskeyCredentialNotFound")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "Passkey"
	}
	if utf8.RuneCountInString(name) > npMaxCredentialName {
		writeNPParsedError(w, "PasskeyCredentialIsTooLarge")
		return
	}
	u.LocalPasskey.Credentials[idx].Name = name
	u.LocalPasskey.Credentials[idx].Enabled = in.Enabled
	u.LocalPasskey.Credentials[idx].Revision++
	u.LocalPasskey.Revision++
	u.UpdateTime = time.Now().UnixNano()
	if err := m.saveLocked(); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	status := "已停用"
	if in.Enabled {
		status = "已启用"
	}
	credName := u.LocalPasskey.Credentials[idx].Name
	msg := fmt.Sprintf("已更新 Passkey 凭据（%s）：用户=%s", status, u.LocalPasskey.Username)
	if credName != "" && credName != "Passkey" {
		msg += "，凭据备注=" + credName
	}
	m.addLogLocked(msg)
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *nativePasskeyManager) handleCredentialDelete(w http.ResponseWriter, r *http.Request, userKey, credKey string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, _ := m.findUserLocked(userKey)
	if u == nil || u.LocalPasskey == nil {
		writeNPParsedError(w, "LocalPasskeyUserNotFound")
		return
	}
	idx := -1
	for i := range u.LocalPasskey.Credentials {
		if u.LocalPasskey.Credentials[i].Key == credKey {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeNPParsedError(w, "PasskeyCredentialNotFound")
		return
	}
	name := u.LocalPasskey.Credentials[idx].Name
	u.LocalPasskey.Credentials = append(u.LocalPasskey.Credentials[:idx], u.LocalPasskey.Credentials[idx+1:]...)
	u.LocalPasskey.Revision++
	u.UpdateTime = time.Now().UnixNano()
	if err := m.saveLocked(); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	msg := fmt.Sprintf("已删除 Passkey 凭据：用户=%s", u.LocalPasskey.Username)
	if name != "" {
		msg += "，凭据备注=" + name
	}
	m.addLogLocked(msg)
	writeJSON(w, 200, map[string]any{"ret": 0})
}

// ---------------------------------------------------------------------------
// Enrollment links
// ---------------------------------------------------------------------------

func (m *nativePasskeyManager) handleEnrollmentLinkCreate(w http.ResponseWriter, r *http.Request, userKey string) {
	var req struct {
		ProfileKey     string `json:"profileKey"`
		CredentialName string `json:"credentialName"`
	}
	if err := npDecodeBody(r, &req); err != nil {
		writeNPParsedError(w, err.Error())
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, _ := m.findUserLocked(userKey)
	if u == nil || u.LocalPasskey == nil {
		writeNPParsedError(w, "local Passkey user not found")
		return
	}
	if !u.Enable {
		writeNPParsedError(w, "local Passkey user is disabled")
		return
	}
	profileKey := strings.TrimSpace(req.ProfileKey)
	p, _ := m.findProfileLocked(profileKey)
	if p == nil || !p.Enabled {
		writeNPParsedError(w, "RP profile is unavailable")
		return
	}
	if m.config == nil {
		writeNPParsedError(w, "NativePasskeyEntryUnavailable")
		return
	}
	var foundProfile *authprotocol.NativePasskeyProfile
	for i := range m.config.RPProfiles {
		if m.config.RPProfiles[i].Key == profileKey {
			p := m.config.RPProfiles[i]
			foundProfile = &p
			break
		}
	}
	if foundProfile == nil || !m.npConfigEntryAvailable(m.config, *foundProfile) {
		writeNPParsedError(w, "NativePasskeyEntryUnavailable")
		return
	}
	credName := strings.TrimSpace(req.CredentialName)
	if credName == "" {
		credName = "Passkey"
	}
	if utf8.RuneCountInString(credName) > npMaxCredentialName {
		writeNPParsedError(w, "credential name must not exceed 128 characters")
		return
	}
	ttl := m.config.EnrollmentTTLSeconds
	if ttl < 60 || ttl > 86400 {
		ttl = 600
	}
	id := npRandomRaw(12)
	token := npRandomRaw(32)
	t := &npEnrollmentTicket{
		ID:             id,
		TokenHash:      sha256.Sum256([]byte(token)),
		UserKey:        userKey,
		ProfileKey:     profileKey,
		CredentialName: credName,
		ExpiresAt:      time.Now().Add(time.Duration(ttl) * time.Second),
	}
	m.tickets[id] = t
	m.ticketsByHash[t.TokenHash] = t
	m.addLogLocked(fmt.Sprintf("已创建凭据录入链接：用户=%s，凭据备注=%s", u.LocalPasskey.Username, credName))
	basePublic := strings.TrimRight(p.PublicOrigin, "/")
	link := basePublic + "/_lucky/passkey/enroll#token=" + url.QueryEscape(token)
	writeJSON(w, 200, map[string]any{
		"expiresAt":          t.ExpiresAt.Unix(),
		"expiresInSeconds":   ttl,
		"id":                 id,
		"restartInvalidates": true,
		"ret":                0,
		"url":                link,
	})
}

func npEnrollmentStatusResult(status, credName string) map[string]any {
	res := map[string]any{"status": status}
	if credName != "" {
		res["credentialName"] = credName
	}
	return res
}

func (m *nativePasskeyManager) handleEnrollmentLinkSubroute(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.Split(rest, "/")
	if len(parts) == 2 && parts[1] == "status" && r.Method == http.MethodGet {
		id := parts[0]
		m.mu.Lock()
		t := m.tickets[id]
		var result map[string]any
		if t == nil || t.Completed || t.ExpiresAt.Before(time.Now()) {
			result = npEnrollmentStatusResult("ended", "")
		} else if t.Exchanged {
			result = npEnrollmentStatusResult("opened", "")
		} else {
			result = npEnrollmentStatusResult("waiting", "")
		}
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"result": result, "ret": 0})
		return
	}
	if len(parts) == 1 && r.Method == http.MethodDelete {
		id := parts[0]
		m.mu.Lock()
		t := m.tickets[id]
		if t == nil || t.Completed || t.ExpiresAt.Before(time.Now()) {
			m.mu.Unlock()
			writeNPParsedError(w, "enrollment link was not found or already expired")
			return
		}
		username := ""
		if u, _ := m.findUserLocked(t.UserKey); u != nil && u.LocalPasskey != nil {
			username = u.LocalPasskey.Username
		}
		delete(m.tickets, id)
		delete(m.ticketsByHash, t.TokenHash)
		m.addLogLocked(fmt.Sprintf("已撤销凭据录入链接：用户=%s，凭据备注=%s", username, t.CredentialName))
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0})
		return
	}
	writePlain(w, http.StatusNotFound, "Are you ok？\n")
}

// ---------------------------------------------------------------------------
// Logs
// ---------------------------------------------------------------------------

func (m *nativePasskeyManager) handleLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(q.Get("pageSize"))
	if pageSize < 1 || pageSize > 50 {
		pageSize = 50
	}
	m.mu.Lock()
	total := len(m.logs)
	all := make([]npLogEntry, total)
	for i := 0; i < total; i++ {
		all[i] = m.logs[total-1-i]
	}
	m.mu.Unlock()
	loaded := page * pageSize
	if loaded > total {
		loaded = total
	}
	hasMore := total > loaded
	resp := map[string]any{
		"hasMore":     hasMore,
		"loadedCount": loaded,
		"page":        page,
		"pageSize":    pageSize,
		"ret":         0,
		"total":       total,
		"totalExact":  true,
	}
	start := (page - 1) * pageSize
	var pageLogs []npLogEntry
	if start < total {
		end := start + pageSize
		if end > total {
			end = total
		}
		pageLogs = all[start:end]
	}
	resp["logs"] = pageLogs
	writeJSON(w, 200, resp)
}

// ---------------------------------------------------------------------------
// Passkey public login endpoints (bridge unavailable => deterministic retry)
// ---------------------------------------------------------------------------

func npPasskeyLoginUnavailableResponse() map[string]any {
	return map[string]any{
		"msg":     "Passkey 登录失败，请重试或改用其他登录方式。",
		"need2FA": false,
		"ret":     2,
	}
}

func (s *Server) handlePasskeyLogin(w http.ResponseWriter, r *http.Request, path string) {
	if (path != "/api/login/passkey/begin" && path != "/api/login/passkey/finish") || r.Method != http.MethodPost {
		writePlain(w, http.StatusNotFound, "Are you ok？\n")
		return
	}
	writeJSON(w, 200, npPasskeyLoginUnavailableResponse())
}
