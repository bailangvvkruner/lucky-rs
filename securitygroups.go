package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// Restored-go G17: security groups, local users, OAuth bindings, identity
// bindings and grants. Configuration is persisted in lucky_securitygroups.lkcf.

const sgConflictMessage = "WebAuthIPBypassScope conflicts with AllowWebAuthIPBypass; refresh or update the client and retry"

type SecurityGroup struct {
	Key                          string `json:"Key"`
	Name                         string `json:"Name"`
	Enable                       bool   `json:"Enable"`
	SessionTTLMinutes            int    `json:"SessionTTLMinutes"`
	AllowWebAuthPersistentCookie bool   `json:"AllowWebAuthPersistentCookie"`
	WebAuthIPBypassScope         string `json:"WebAuthIPBypassScope"`
	AllowWebAuthIPBypass         bool   `json:"AllowWebAuthIPBypass"`
	Description                  string `json:"Description"`
}

type UserLimits struct {
	UploadBytesPerSecond   int64 `json:"UploadBytesPerSecond"`
	DownloadBytesPerSecond int64 `json:"DownloadBytesPerSecond"`
	MaxConnections         int64 `json:"MaxConnections"`
}

type UserMount struct {
	Key         string `json:"Key"`
	Enable      bool   `json:"Enable"`
	Type        string `json:"Type"`
	Param       string `json:"Param"`
	DisplayName string `json:"DisplayName"`
	Writable    bool   `json:"Writable"`
}

type IdentityBinding struct {
	Source      string `json:"Source"`
	Provider    string `json:"Provider"`
	UserKey     string `json:"UserKey"`
	Key         string `json:"Key"`
	Subject     string `json:"Subject"`
	SkipTwoFA   bool   `json:"SkipTwoFA"`
	TwoFAPolicy string `json:"TwoFAPolicy"`
}

// LocalUser is the request payload shape used by POST/PUT /users.
type LocalUser struct {
	Bindings            []IdentityBinding `json:"Bindings"`
	MountList           []UserMount       `json:"MountList"`
	Limits              *UserLimits       `json:"Limits"`
	Key                 string            `json:"Key"`
	Name                string            `json:"Name"`
	Username            string            `json:"Username"`
	Email               *string           `json:"Email"`
	PasswordHash        string            `json:"PasswordHash"`
	Password            string            `json:"Password"`
	TwoFASecret         string            `json:"TwoFASecret"`
	Enable              bool              `json:"Enable"`
	AllowAdminLogin     bool              `json:"AllowAdminLogin"`
	GrantSecurityGroups []string          `json:"GrantSecurityGroups"`
	Description         string            `json:"Description"`
}

type sgStoredLocalUser struct {
	Bindings            []IdentityBinding `json:"Bindings,omitempty"`
	MountList           []UserMount       `json:"MountList,omitempty"`
	Limits              *UserLimits       `json:"Limits,omitempty"`
	Key                 string            `json:"Key"`
	Name                string            `json:"Name"`
	Username            string            `json:"Username"`
	Email               string            `json:"Email,omitempty"`
	PasswordHash        string            `json:"PasswordHash,omitempty"`
	SMBNTHash           string            `json:"SMBNTHash,omitempty"`
	TwoFASecret         string            `json:"TwoFASecret,omitempty"`
	Enable              bool              `json:"Enable"`
	AllowAdminLogin     bool              `json:"AllowAdminLogin"`
	GrantSecurityGroups []string          `json:"GrantSecurityGroups"`
	Description         string            `json:"Description"`
}

type sgLocalUserView struct {
	Bindings            []IdentityBinding `json:"Bindings"`
	MountList           []UserMount       `json:"MountList"`
	Limits              *UserLimits       `json:"Limits"`
	Key                 string            `json:"Key"`
	Name                string            `json:"Name"`
	Username            string            `json:"Username"`
	Email               string            `json:"Email"`
	TwoFASecret         string            `json:"TwoFASecret,omitempty"`
	Enable              bool              `json:"Enable"`
	AllowAdminLogin     bool              `json:"AllowAdminLogin"`
	GrantSecurityGroups []string          `json:"GrantSecurityGroups"`
	Description         string            `json:"Description"`
	HasPassword         bool              `json:"HasPassword"`
	HasSMBCredential    bool              `json:"HasSMBCredential"`
	HasTwoFA            bool              `json:"HasTwoFA"`
}

type sgOAuthUser struct {
	Key                 string   `json:"Key"`
	ThirdAuthUserKey    string   `json:"ThirdAuthUserKey"`
	Provider            string   `json:"Provider"`
	SkipTwoFA           bool     `json:"SkipTwoFA"`
	MatchID             string   `json:"MatchID"`
	MatchEmail          string   `json:"MatchEmail"`
	MatchName           string   `json:"MatchName"`
	Enable              bool     `json:"Enable"`
	GrantSecurityGroups []string `json:"GrantSecurityGroups"`
	Description         string   `json:"Description"`
}

type sgConfig struct {
	ConfVer        int                 `json:"ConfVer"`
	SecurityGroups []SecurityGroup     `json:"SecurityGroups"`
	LocalUsers     []sgStoredLocalUser `json:"LocalUsers"`
	OAuthUsers     []sgOAuthUser       `json:"OAuthUsers"`
	Security       map[string]any      `json:"Security"`
}

type sgPreviewState struct {
	signature string
	expires   time.Time
}

type sgCatalogUser struct {
	Source     string   `json:"Source"`
	Provider   string   `json:"Provider"`
	UserKey    string   `json:"UserKey"`
	Subject    string   `json:"Subject"`
	Name       string   `json:"Name"`
	Username   string   `json:"Username"`
	Enable     bool     `json:"Enable"`
	HasTwoFA   bool     `json:"HasTwoFA"`
	OwnerKey   string   `json:"OwnerKey,omitempty"`
	DirectKeys []string `json:"DirectKeys,omitempty"`
}

type sgCatalogSource struct {
	Source string          `json:"Source"`
	State  string          `json:"State"`
	Users  []sgCatalogUser `json:"Users"`
}

type sgBindingPreview struct {
	PreviewToken      string      `json:"PreviewToken"`
	DirectKeys        []string    `json:"DirectKeys"`
	PreviousGroups    []string    `json:"PreviousGroups"`
	TargetGroups      []string    `json:"TargetGroups"`
	TargetMounts      []UserMount `json:"TargetMounts"`
	OwnerUserKey      string      `json:"OwnerUserKey"`
	TargetUserKey     string      `json:"TargetUserKey"`
	SourceHasTwoFA    bool        `json:"SourceHasTwoFA"`
	PreviousSkipTwoFA bool        `json:"PreviousSkipTwoFA"`
}

type sgIdentityRequest struct {
	Source          string `json:"Source"`
	Provider        string `json:"Provider"`
	UserKey         string `json:"UserKey"`
	ExpectedSubject string `json:"ExpectedSubject"`
	TargetUserKey   string `json:"TargetUserKey"`
	OwnerUserKey    string `json:"OwnerUserKey"`
	Operation       string `json:"Operation"`
	SkipTwoFA       bool   `json:"SkipTwoFA"`
	TwoFAPolicy     string `json:"TwoFAPolicy"`
	PreviewToken    string `json:"PreviewToken"`
}

type sgBindingPlan struct {
	User           sgCatalogUser
	Operation      string
	Policy         string
	SkipTwoFA      bool
	OwnerIdx       int
	BindingIdx     int
	TargetIdx      int
	DirectKeys     []string
	PreviousGroups []string
	TargetGroups   []string
	TargetMounts   []UserMount
	OwnerKey       string
	TargetKey      string
	PreviousSkip   bool
}

type securityGroupManager struct {
	dir      string
	path     string
	mu       sync.Mutex
	conf     sgConfig
	previews map[string]sgPreviewState
}

type sgGroupReq = struct {
	Key                          string  `json:"Key"`
	Name                         string  `json:"Name"`
	Enable                       bool    `json:"Enable"`
	SessionTTLMinutes            int     `json:"SessionTTLMinutes"`
	AllowWebAuthPersistentCookie *bool   `json:"AllowWebAuthPersistentCookie"`
	WebAuthIPBypassScope         *string `json:"WebAuthIPBypassScope"`
	AllowWebAuthIPBypass         *bool   `json:"AllowWebAuthIPBypass"`
	Description                  string  `json:"Description"`
}

type sgMountReq = struct {
	MountList []UserMount `json:"MountList"`
}

type sgGrantDeleteReq = struct {
	GrantKeys []string `json:"grantKeys"`
}

var sgEmailRegexp = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)

func newSecurityGroupManager(dataDir string) *securityGroupManager {
	m := &securityGroupManager{
		dir:      dataDir,
		path:     filepath.Join(dataDir, "lucky_securitygroups.lkcf"),
		previews: map[string]sgPreviewState{},
	}
	m.load()
	return m
}

func sgDefaultSecurity() map[string]any {
	return map[string]any{
		"twoFAEnable":    false,
		"twoFAKey":       "",
		"twoFASecret":    "",
		"serverAuthInfo": "",
	}
}

func (m *securityGroupManager) load() {
	conf := sgConfig{ConfVer: 2, Security: sgDefaultSecurity()}
	loaded := false
	if data, err := os.ReadFile(m.path); err == nil {
		if plain, err := decodeLKCF(data); err == nil {
			var c sgConfig
			if json.Unmarshal(plain, &c) == nil {
				conf = c
				loaded = true
			}
		}
	}
	if !loaded {
		if b, err := embeddedData.ReadFile("data/securitygroups_config.json"); err == nil {
			var c sgConfig
			if json.Unmarshal(b, &c) == nil {
				conf = c
			}
		}
	}
	if conf.ConfVer == 0 {
		conf.ConfVer = 2
	}
	if conf.Security == nil {
		conf.Security = sgDefaultSecurity()
	}
	m.conf = conf
}

func (m *securityGroupManager) saveLocked() {
	b, err := json.Marshal(m.conf)
	if err != nil {
		return
	}
	_ = writeLKCFFile(m.path, b)
}

func sgReadJSON(r *http.Request, v any) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func sgBadJSON(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusBadRequest, map[string]any{"msg": err.Error(), "ret": 1})
}

func sgFail(w http.ResponseWriter, msg string) {
	writeJSON(w, http.StatusOK, map[string]any{"msg": msg, "ret": 1})
}

func sgNotFound(w http.ResponseWriter) {
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

func (m *securityGroupManager) handle(w http.ResponseWriter, r *http.Request, fullPath string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	sub := strings.TrimPrefix(fullPath, "/api/security-groups")
	switch {
	case sub == "" || sub == "/":
		switch r.Method {
		case http.MethodGet:
			m.listGroups(w)
		case http.MethodPost:
			m.createGroup(w, r)
		default:
			sgNotFound(w)
		}
	case sub == "/lite":
		if r.Method == http.MethodGet {
			m.listGroupsLite(w)
		} else {
			sgNotFound(w)
		}
	case sub == "/users" || strings.HasPrefix(sub, "/users/"):
		m.handleUsers(w, r, sub)
	case sub == "/oauth-users" || strings.HasPrefix(sub, "/oauth-users/"):
		m.handleOAuthUsers(w, r, sub)
	case sub == "/grants" || strings.HasPrefix(sub, "/grants/"):
		m.handleGrants(w, r, sub)
	case sub == "/identity-catalog":
		if r.Method == http.MethodGet {
			m.handleIdentityCatalog(w)
		} else {
			sgNotFound(w)
		}
	case sub == "/identity-bindings/preview":
		if r.Method == http.MethodPost {
			m.handleIdentityPreview(w, r)
		} else {
			sgNotFound(w)
		}
	case sub == "/identity-bindings/apply":
		if r.Method == http.MethodPost {
			m.handleIdentityApply(w, r)
		} else {
			sgNotFound(w)
		}
	case strings.HasPrefix(sub, "/"):
		key := strings.TrimPrefix(sub, "/")
		if key == "" || strings.Contains(key, "/") {
			sgNotFound(w)
			return
		}
		switch r.Method {
		case http.MethodPut:
			m.updateGroup(w, r, key)
		case http.MethodDelete:
			m.deleteGroup(w, key)
		default:
			sgNotFound(w)
		}
	default:
		sgNotFound(w)
	}
}

func normalizeTTLMinutes(n int) int {
	if n <= 0 {
		return 720
	}
	if n > 43200 {
		return 43200
	}
	return n
}

func normalizeBypassScope(scope string) string {
	s := strings.TrimSpace(scope)
	switch s {
	case "disabled", "sameSubRule", "securityGroup":
		return s
	default:
		return "disabled"
	}
}

func applyGroupScope(g *SecurityGroup, scope *string, legacy *bool) string {
	if scope != nil {
		s := normalizeBypassScope(*scope)
		if legacy != nil {
			want := s == "securityGroup"
			if *legacy != want {
				return sgConflictMessage
			}
		}
		g.WebAuthIPBypassScope = s
		g.AllowWebAuthIPBypass = s == "securityGroup"
		return ""
	}
	if legacy != nil {
		if *legacy {
			g.WebAuthIPBypassScope = "securityGroup"
			g.AllowWebAuthIPBypass = true
		} else {
			g.WebAuthIPBypassScope = "disabled"
			g.AllowWebAuthIPBypass = false
		}
		return ""
	}
	g.WebAuthIPBypassScope = "disabled"
	g.AllowWebAuthIPBypass = false
	return ""
}

func (m *securityGroupManager) findGroupIndex(key string) int {
	for i := range m.conf.SecurityGroups {
		if m.conf.SecurityGroups[i].Key == key {
			return i
		}
	}
	return -1
}

func (m *securityGroupManager) listGroups(w http.ResponseWriter) {
	list := m.conf.SecurityGroups
	if list == nil {
		list = []SecurityGroup{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"list":                       list,
		"ret":                        0,
		"supportsBrowserPersistence": true,
		"webAuthIPBypassScopes":      []string{"disabled", "sameSubRule", "securityGroup"},
	})
}

func (m *securityGroupManager) listGroupsLite(w http.ResponseWriter) {
	type liteGroup struct {
		Key    string `json:"Key"`
		Name   string `json:"Name"`
		Enable bool   `json:"Enable"`
	}
	list := make([]liteGroup, 0, len(m.conf.SecurityGroups))
	for _, g := range m.conf.SecurityGroups {
		if g.Enable {
			list = append(list, liteGroup{Key: g.Key, Name: g.Name, Enable: g.Enable})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"list": list, "ret": 0})
}

func (m *securityGroupManager) createGroup(w http.ResponseWriter, r *http.Request) {
	var req sgGroupReq
	if err := sgReadJSON(r, &req); err != nil {
		sgBadJSON(w, err)
		return
	}
	g := SecurityGroup{
		Key:               strings.TrimSpace(req.Key),
		Name:              strings.TrimSpace(req.Name),
		Enable:            req.Enable,
		SessionTTLMinutes: normalizeTTLMinutes(req.SessionTTLMinutes),
		Description:       strings.TrimSpace(req.Description),
	}
	if req.AllowWebAuthPersistentCookie != nil {
		g.AllowWebAuthPersistentCookie = *req.AllowWebAuthPersistentCookie
	}
	if msg := applyGroupScope(&g, req.WebAuthIPBypassScope, req.AllowWebAuthIPBypass); msg != "" {
		sgFail(w, msg)
		return
	}
	if g.Key == "" {
		for {
			k := randomKeyAlphaNum(16)
			if m.findGroupIndex(k) < 0 {
				g.Key = k
				break
			}
		}
	} else if m.findGroupIndex(g.Key) >= 0 {
		sgFail(w, "security group already exists: "+g.Key)
		return
	}
	if g.Name == "" {
		g.Name = g.Key
	}
	m.conf.SecurityGroups = append(m.conf.SecurityGroups, g)
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}

func (m *securityGroupManager) updateGroup(w http.ResponseWriter, r *http.Request, key string) {
	var req sgGroupReq
	if err := sgReadJSON(r, &req); err != nil {
		sgBadJSON(w, err)
		return
	}
	idx := m.findGroupIndex(key)
	if idx < 0 {
		sgFail(w, "security group not found: "+key)
		return
	}
	old := m.conf.SecurityGroups[idx]
	g := SecurityGroup{
		Key:                          key,
		Name:                         strings.TrimSpace(req.Name),
		Enable:                       req.Enable,
		SessionTTLMinutes:            normalizeTTLMinutes(req.SessionTTLMinutes),
		AllowWebAuthPersistentCookie: old.AllowWebAuthPersistentCookie,
		Description:                  strings.TrimSpace(req.Description),
	}
	if req.AllowWebAuthPersistentCookie != nil {
		g.AllowWebAuthPersistentCookie = *req.AllowWebAuthPersistentCookie
	}
	if msg := applyGroupScope(&g, req.WebAuthIPBypassScope, req.AllowWebAuthIPBypass); msg != "" {
		sgFail(w, msg)
		return
	}
	if g.Name == "" {
		g.Name = key
	}
	m.conf.SecurityGroups[idx] = g
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}

func removeStringValue(list []string, value string) []string {
	if len(list) == 0 {
		return list
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		if v != value {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (m *securityGroupManager) deleteGroup(w http.ResponseWriter, key string) {
	idx := m.findGroupIndex(key)
	if idx < 0 {
		sgFail(w, "security group not found: "+key)
		return
	}
	m.conf.SecurityGroups = append(m.conf.SecurityGroups[:idx], m.conf.SecurityGroups[idx+1:]...)
	for i := range m.conf.LocalUsers {
		m.conf.LocalUsers[i].GrantSecurityGroups = removeStringValue(m.conf.LocalUsers[i].GrantSecurityGroups, key)
	}
	for i := range m.conf.OAuthUsers {
		m.conf.OAuthUsers[i].GrantSecurityGroups = removeStringValue(m.conf.OAuthUsers[i].GrantSecurityGroups, key)
	}
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}

func normalizeStringList(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func sgValidEmail(email string) bool {
	return sgEmailRegexp.MatchString(email)
}

func sgValidLimits(l *UserLimits) bool {
	if l == nil {
		return true
	}
	const maxSafe = int64(9007199254740991)
	vals := []int64{l.UploadBytesPerSecond, l.DownloadBytesPerSecond, l.MaxConnections}
	for _, v := range vals {
		if v < 0 || v > maxSafe {
			return false
		}
	}
	return true
}

func cloneLimits(l *UserLimits) *UserLimits {
	if l == nil {
		return nil
	}
	c := *l
	return &c
}

func smbNTHash(password string) string {
	units := utf16.Encode([]rune(password))
	buf := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(buf[i*2:], u)
	}
	h := md4.New()
	_, _ = h.Write(buf)
	return hex.EncodeToString(h.Sum(nil))
}

func normalizeMounts(in []UserMount) ([]UserMount, string) {
	out := make([]UserMount, 0, len(in))
	seenKeys := map[string]bool{}
	seenNames := map[string]bool{}
	for _, raw := range in {
		typ := strings.TrimSpace(raw.Type)
		if typ != "local" && typ != "store" && typ != "rclone" {
			return nil, "UserMountInvalidType"
		}
		param := strings.TrimSpace(raw.Param)
		if param == "" {
			return nil, "UserMountInvalidSource"
		}
		if typ == "local" {
			if strings.Contains(param, "\\") || !strings.HasPrefix(param, "/") {
				return nil, "UserMountInvalidSource"
			}
		}
		display := strings.TrimSpace(raw.DisplayName)
		if display == "" {
			if typ == "local" {
				trimmed := strings.TrimRight(param, "/")
				if trimmed == "" {
					display = "/"
				} else {
					display = path.Base(trimmed)
				}
			} else {
				return nil, "UserMountInvalidName"
			}
		}
		if display == "" || display == "." || display == ".." || strings.ContainsAny(display, "/\\") {
			return nil, "UserMountInvalidName"
		}
		key := strings.TrimSpace(raw.Key)
		if key == "" {
			for {
				cand := randomKeyAlphaNum(16)
				if !seenKeys[cand] {
					key = cand
					break
				}
			}
		}
		if seenKeys[key] || seenNames[display] {
			return nil, "UserMountConflict"
		}
		seenKeys[key] = true
		seenNames[display] = true
		out = append(out, UserMount{
			Key:         key,
			Enable:      raw.Enable,
			Type:        typ,
			Param:       param,
			DisplayName: display,
			Writable:    raw.Writable,
		})
	}
	return out, ""
}

func (m *securityGroupManager) findUserIndex(key string) int {
	for i := range m.conf.LocalUsers {
		if m.conf.LocalUsers[i].Key == key {
			return i
		}
	}
	return -1
}

func (m *securityGroupManager) usernameExists(username string, exceptKey string) bool {
	for i := range m.conf.LocalUsers {
		if m.conf.LocalUsers[i].Key != exceptKey && m.conf.LocalUsers[i].Username == username {
			return true
		}
	}
	return false
}

func (m *securityGroupManager) emailExists(email string, exceptKey string) bool {
	if email == "" {
		return false
	}
	for i := range m.conf.LocalUsers {
		if m.conf.LocalUsers[i].Key != exceptKey && strings.EqualFold(m.conf.LocalUsers[i].Email, email) {
			return true
		}
	}
	return false
}

func (m *securityGroupManager) oauthPairExists(provider, userKey string, exceptKey string) bool {
	for i := range m.conf.OAuthUsers {
		o := m.conf.OAuthUsers[i]
		if o.Key != exceptKey && o.Provider == provider && o.ThirdAuthUserKey == userKey {
			return true
		}
	}
	return false
}

func (m *securityGroupManager) findOAuthIndex(key string) int {
	for i := range m.conf.OAuthUsers {
		if m.conf.OAuthUsers[i].Key == key {
			return i
		}
	}
	return -1
}

func buildLocalUserView(u *sgStoredLocalUser) sgLocalUserView {
	v := sgLocalUserView{
		Key:              u.Key,
		Name:             u.Name,
		Username:         u.Username,
		Email:            u.Email,
		Enable:           u.Enable,
		AllowAdminLogin:  u.AllowAdminLogin,
		Description:      u.Description,
		HasPassword:      u.PasswordHash != "",
		HasSMBCredential: u.SMBNTHash != "",
		HasTwoFA:         u.TwoFASecret != "",
	}
	if len(u.Bindings) > 0 {
		v.Bindings = append([]IdentityBinding(nil), u.Bindings...)
	}
	if u.MountList != nil {
		v.MountList = append([]UserMount{}, u.MountList...)
	}
	if u.Limits != nil {
		v.Limits = cloneLimits(u.Limits)
	}
	if len(u.GrantSecurityGroups) > 0 {
		v.GrantSecurityGroups = normalizeStringList(u.GrantSecurityGroups)
	}
	if u.TwoFASecret != "" {
		v.TwoFASecret = "******"
	}
	return v
}

func (m *securityGroupManager) listUsers(w http.ResponseWriter) {
	list := make([]sgLocalUserView, 0, len(m.conf.LocalUsers))
	for i := range m.conf.LocalUsers {
		list = append(list, buildLocalUserView(&m.conf.LocalUsers[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"list": list, "ret": 0})
}

func (m *securityGroupManager) createUser(w http.ResponseWriter, r *http.Request) {
	var req LocalUser
	if err := sgReadJSON(r, &req); err != nil {
		sgBadJSON(w, err)
		return
	}
	if len(req.Bindings) > 0 {
		sgFail(w, "IdentityBindingRequiresDedicatedAPI")
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" {
		sgFail(w, "local username is required")
		return
	}
	key := strings.TrimSpace(req.Key)
	if key != "" && m.findUserIndex(key) >= 0 {
		sgFail(w, "local user already exists: "+key)
		return
	}
	if m.usernameExists(username, "") {
		sgFail(w, "local username already exists: "+username)
		return
	}
	if key == "" {
		for {
			cand := randomKeyAlphaNum(16)
			if m.findUserIndex(cand) < 0 {
				key = cand
				break
			}
		}
	}
	email := ""
	if req.Email != nil {
		email = strings.TrimSpace(*req.Email)
		if email != "" {
			if !sgValidEmail(email) {
				sgFail(w, "EMailFormatError")
				return
			}
			if m.emailExists(email, "") {
				sgFail(w, "EMailAlreadyExists")
				return
			}
		}
	}
	var mounts []UserMount
	if req.MountList != nil {
		var msg string
		mounts, msg = normalizeMounts(req.MountList)
		if msg != "" {
			sgFail(w, msg)
			return
		}
	}
	if !sgValidLimits(req.Limits) {
		sgFail(w, "UserLimitsInvalid")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = username
	}
	u := sgStoredLocalUser{
		MountList:           mounts,
		Limits:              cloneLimits(req.Limits),
		Key:                 key,
		Name:                name,
		Username:            username,
		Email:               email,
		Enable:              req.Enable,
		AllowAdminLogin:     req.AllowAdminLogin,
		GrantSecurityGroups: normalizeStringList(req.GrantSecurityGroups),
		Description:         req.Description,
	}
	if req.TwoFASecret != "" && req.TwoFASecret != "******" {
		u.TwoFASecret = req.TwoFASecret
	}
	if req.Password != "" {
		u.PasswordHash = hashPassword(req.Password)
		u.SMBNTHash = smbNTHash(req.Password)
	} else if req.PasswordHash != "" {
		u.PasswordHash = req.PasswordHash
	}
	m.conf.LocalUsers = append(m.conf.LocalUsers, u)
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{"key": key, "ret": 0})
}

func (m *securityGroupManager) updateUser(w http.ResponseWriter, r *http.Request, key string) {
	var req LocalUser
	if err := sgReadJSON(r, &req); err != nil {
		sgBadJSON(w, err)
		return
	}
	idx := m.findUserIndex(key)
	if idx < 0 {
		sgFail(w, "local user not found: "+key)
		return
	}
	u := &m.conf.LocalUsers[idx]
	username := strings.TrimSpace(req.Username)
	if username == "" {
		sgFail(w, "local username is required")
		return
	}
	if m.usernameExists(username, key) {
		sgFail(w, "local username already exists: "+username)
		return
	}
	email := u.Email
	if req.Email != nil {
		e := strings.TrimSpace(*req.Email)
		if e != "" {
			if !sgValidEmail(e) {
				sgFail(w, "EMailFormatError")
				return
			}
			if m.emailExists(e, key) {
				sgFail(w, "EMailAlreadyExists")
				return
			}
		}
		email = e
	}
	mounts := u.MountList
	if req.MountList != nil {
		nm, msg := normalizeMounts(req.MountList)
		if msg != "" {
			sgFail(w, msg)
			return
		}
		mounts = nm
	}
	limits := u.Limits
	if req.Limits != nil {
		if !sgValidLimits(req.Limits) {
			sgFail(w, "UserLimitsInvalid")
			return
		}
		limits = cloneLimits(req.Limits)
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = username
	}
	u.Name = name
	u.Username = username
	u.Email = email
	u.Enable = req.Enable
	u.AllowAdminLogin = req.AllowAdminLogin
	u.Description = req.Description
	u.GrantSecurityGroups = normalizeStringList(req.GrantSecurityGroups)
	u.MountList = mounts
	u.Limits = limits
	if req.TwoFASecret != "******" {
		u.TwoFASecret = req.TwoFASecret
	}
	if req.Password != "" {
		u.PasswordHash = hashPassword(req.Password)
		u.SMBNTHash = smbNTHash(req.Password)
	} else if req.PasswordHash != "" && req.PasswordHash != "******" {
		u.PasswordHash = req.PasswordHash
	}
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}

func (m *securityGroupManager) deleteUser(w http.ResponseWriter, key string) {
	idx := m.findUserIndex(key)
	if idx < 0 {
		sgFail(w, "local user not found: "+key)
		return
	}
	m.conf.LocalUsers = append(m.conf.LocalUsers[:idx], m.conf.LocalUsers[idx+1:]...)
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}

func (m *securityGroupManager) updateUserMounts(w http.ResponseWriter, r *http.Request, key string) {
	var req sgMountReq
	if err := sgReadJSON(r, &req); err != nil {
		sgBadJSON(w, err)
		return
	}
	idx := m.findUserIndex(key)
	if idx < 0 {
		sgFail(w, "local user not found: "+key)
		return
	}
	if req.MountList == nil {
		sgFail(w, "UserMountListRequired")
		return
	}
	mounts, msg := normalizeMounts(req.MountList)
	if msg != "" {
		sgFail(w, msg)
		return
	}
	m.conf.LocalUsers[idx].MountList = mounts
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}

func (m *securityGroupManager) handleUsers(w http.ResponseWriter, r *http.Request, sub string) {
	rest := strings.TrimPrefix(sub, "/users")
	if rest == "" {
		switch r.Method {
		case http.MethodGet:
			m.listUsers(w)
		case http.MethodPost:
			m.createUser(w, r)
		default:
			sgNotFound(w)
		}
		return
	}
	if !strings.HasPrefix(rest, "/") {
		sgNotFound(w)
		return
	}
	seg := strings.TrimPrefix(rest, "/")
	if strings.HasSuffix(seg, "/mounts") {
		key := strings.TrimSuffix(seg, "/mounts")
		if key == "" || strings.Contains(key, "/") || r.Method != http.MethodPut {
			sgNotFound(w)
			return
		}
		m.updateUserMounts(w, r, key)
		return
	}
	if seg == "" || strings.Contains(seg, "/") {
		sgNotFound(w)
		return
	}
	switch r.Method {
	case http.MethodPut:
		m.updateUser(w, r, seg)
	case http.MethodDelete:
		m.deleteUser(w, seg)
	default:
		sgNotFound(w)
	}
}

func (m *securityGroupManager) listOAuthUsers(w http.ResponseWriter) {
	list := make([]sgOAuthUser, 0, len(m.conf.OAuthUsers))
	for _, o := range m.conf.OAuthUsers {
		if len(o.GrantSecurityGroups) > 0 {
			o.GrantSecurityGroups = normalizeStringList(o.GrantSecurityGroups)
		} else {
			o.GrantSecurityGroups = nil
		}
		list = append(list, o)
	}
	writeJSON(w, http.StatusOK, map[string]any{"list": list, "ret": 0})
}

func (m *securityGroupManager) createOAuthUser(w http.ResponseWriter, r *http.Request) {
	var req sgOAuthUser
	if err := sgReadJSON(r, &req); err != nil {
		sgBadJSON(w, err)
		return
	}
	userKey := strings.TrimSpace(req.ThirdAuthUserKey)
	if userKey == "" {
		sgFail(w, "third auth user key is required")
		return
	}
	provider := strings.TrimSpace(req.Provider)
	if provider == "" {
		sgFail(w, "oauth provider is required")
		return
	}
	key := strings.TrimSpace(req.Key)
	if key != "" && m.findOAuthIndex(key) >= 0 {
		sgFail(w, "oauth user already exists: "+key)
		return
	}
	if m.oauthPairExists(provider, userKey, "") {
		sgFail(w, "oauth binding already exists: "+provider+"/"+userKey)
		return
	}
	if key == "" {
		for {
			cand := randomKeyAlphaNum(16)
			if m.findOAuthIndex(cand) < 0 {
				key = cand
				break
			}
		}
	}
	o := sgOAuthUser{
		Key:                 key,
		ThirdAuthUserKey:    userKey,
		Provider:            provider,
		SkipTwoFA:           req.SkipTwoFA,
		Enable:              req.Enable,
		GrantSecurityGroups: normalizeStringList(req.GrantSecurityGroups),
		Description:         req.Description,
	}
	m.conf.OAuthUsers = append(m.conf.OAuthUsers, o)
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}

func (m *securityGroupManager) updateOAuthUser(w http.ResponseWriter, r *http.Request, key string) {
	var req sgOAuthUser
	if err := sgReadJSON(r, &req); err != nil {
		sgBadJSON(w, err)
		return
	}
	idx := m.findOAuthIndex(key)
	if idx < 0 {
		sgFail(w, "oauth user not found: "+key)
		return
	}
	userKey := strings.TrimSpace(req.ThirdAuthUserKey)
	if userKey == "" {
		sgFail(w, "third auth user key is required")
		return
	}
	provider := strings.TrimSpace(req.Provider)
	if provider == "" {
		sgFail(w, "oauth provider is required")
		return
	}
	if m.oauthPairExists(provider, userKey, key) {
		sgFail(w, "oauth binding already exists: "+provider+"/"+userKey)
		return
	}
	o := &m.conf.OAuthUsers[idx]
	o.ThirdAuthUserKey = userKey
	o.Provider = provider
	o.SkipTwoFA = req.SkipTwoFA
	o.MatchID = ""
	o.MatchEmail = ""
	o.MatchName = ""
	o.Enable = req.Enable
	o.GrantSecurityGroups = normalizeStringList(req.GrantSecurityGroups)
	o.Description = req.Description
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}

func (m *securityGroupManager) deleteOAuthUser(w http.ResponseWriter, key string) {
	idx := m.findOAuthIndex(key)
	if idx < 0 {
		sgFail(w, "oauth user not found: "+key)
		return
	}
	m.conf.OAuthUsers = append(m.conf.OAuthUsers[:idx], m.conf.OAuthUsers[idx+1:]...)
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}

func (m *securityGroupManager) handleOAuthUsers(w http.ResponseWriter, r *http.Request, sub string) {
	rest := strings.TrimPrefix(sub, "/oauth-users")
	if rest == "" {
		switch r.Method {
		case http.MethodGet:
			m.listOAuthUsers(w)
		case http.MethodPost:
			m.createOAuthUser(w, r)
		default:
			sgNotFound(w)
		}
		return
	}
	if !strings.HasPrefix(rest, "/") {
		sgNotFound(w)
		return
	}
	key := strings.TrimPrefix(rest, "/")
	if key == "" || strings.Contains(key, "/") {
		sgNotFound(w)
		return
	}
	switch r.Method {
	case http.MethodPut:
		m.updateOAuthUser(w, r, key)
	case http.MethodDelete:
		m.deleteOAuthUser(w, key)
	default:
		sgNotFound(w)
	}
}

func (m *securityGroupManager) handleGrants(w http.ResponseWriter, r *http.Request, sub string) {
	rest := strings.TrimPrefix(sub, "/grants")
	switch {
	case rest == "":
		if r.Method != http.MethodGet {
			sgNotFound(w)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"list": []any{}, "ret": 0})
	case rest == "/delete":
		if r.Method != http.MethodPost {
			sgNotFound(w)
			return
		}
		var req sgGrantDeleteReq
		if err := sgReadJSON(r, &req); err != nil {
			sgBadJSON(w, err)
			return
		}
		// Grants are runtime records; none are created by this isolated module.
		deleted := 0
		writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted, "ret": 0})
	case strings.HasPrefix(rest, "/"):
		key := strings.TrimPrefix(rest, "/")
		if key == "" || strings.Contains(key, "/") || r.Method != http.MethodDelete {
			sgNotFound(w)
			return
		}
		_ = key
		sgFail(w, "grant not found")
	default:
		sgNotFound(w)
	}
}

func sgMapLookup(m map[string]any, key string) (any, bool) {
	if v, ok := m[key]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

func sgMapString(m map[string]any, key string) string {
	if v, ok := sgMapLookup(m, key); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func sgMapBool(m map[string]any, key string) bool {
	if v, ok := sgMapLookup(m, key); ok {
		b, _ := v.(bool)
		return b
	}
	return false
}

func sgMapMap(m map[string]any, key string) map[string]any {
	if v, ok := sgMapLookup(m, key); ok {
		if mm, ok := v.(map[string]any); ok {
			return mm
		}
	}
	return nil
}

func bindingMatchesUser(b IdentityBinding, cu sgCatalogUser) bool {
	return b.Source == cu.Source && strings.EqualFold(strings.TrimSpace(b.Provider), cu.Provider) && strings.TrimSpace(b.UserKey) == cu.UserKey
}

func (m *securityGroupManager) directOAuthIndexes(cu sgCatalogUser) []int {
	idxs := make([]int, 0)
	for i := range m.conf.OAuthUsers {
		o := &m.conf.OAuthUsers[i]
		if strings.EqualFold(strings.TrimSpace(o.Provider), cu.Provider) && strings.TrimSpace(o.ThirdAuthUserKey) == cu.UserKey {
			idxs = append(idxs, i)
		}
	}
	return idxs
}

func (m *securityGroupManager) catalogNativeUsers() []sgCatalogUser {
	users := make([]sgCatalogUser, 0)
	b, err := os.ReadFile(filepath.Join(m.dir, "lucky_nativepasskey.lkcf"))
	if err != nil {
		return users
	}
	plain, err := decodeLKCF(b)
	if err != nil {
		return users
	}
	var doc map[string]any
	if json.Unmarshal(plain, &doc) != nil {
		return users
	}
	var arr []any
	if v, ok := sgMapLookup(doc, "users"); ok {
		arr, _ = v.([]any)
	}
	for _, item := range arr {
		um, ok := item.(map[string]any)
		if !ok {
			continue
		}
		key := sgMapString(um, "Key")
		if key == "" {
			key = sgMapString(um, "ID")
		}
		if key == "" {
			continue
		}
		lp := sgMapMap(um, "LocalPasskey")
		username := ""
		subject := ""
		if lp != nil {
			username = sgMapString(lp, "username")
			if username == "" {
				username = sgMapString(lp, "Username")
			}
			subject = sgMapString(lp, "userHandle")
			if subject == "" {
				subject = sgMapString(lp, "UserHandle")
			}
		}
		if username == "" {
			username = sgMapString(um, "Username")
		}
		if subject == "" {
			subject = sgMapString(um, "Subject")
		}
		provider := sgMapString(um, "Type")
		if provider == "" {
			provider = "local"
		}
		hasTwoFA := sgMapString(um, "TwoFAKey") != "" || sgMapBool(um, "HasTwoFA") || sgMapBool(um, "TwoFA")
		cu := sgCatalogUser{
			Source:   "nativepasskey",
			Provider: provider,
			UserKey:  key,
			Subject:  subject,
			Name:     sgMapString(um, "Name"),
			Username: username,
			Enable:   sgMapBool(um, "Enable"),
			HasTwoFA: hasTwoFA,
		}
		for i := range m.conf.LocalUsers {
			u := &m.conf.LocalUsers[i]
			for _, b := range u.Bindings {
				if bindingMatchesUser(b, cu) {
					cu.OwnerKey = u.Key
					break
				}
			}
			if cu.OwnerKey != "" {
				break
			}
		}
		directIdxs := m.directOAuthIndexes(cu)
		if len(directIdxs) > 0 {
			cu.DirectKeys = make([]string, 0, len(directIdxs))
			for _, idx := range directIdxs {
				cu.DirectKeys = append(cu.DirectKeys, m.conf.OAuthUsers[idx].Key)
			}
		}
		users = append(users, cu)
	}
	return users
}

func (m *securityGroupManager) handleIdentityCatalog(w http.ResponseWriter) {
	third := sgCatalogSource{Source: "thirdPartyAuthManager", State: "available", Users: []sgCatalogUser{}}
	nativeUsers := m.catalogNativeUsers()
	if nativeUsers == nil {
		nativeUsers = []sgCatalogUser{}
	}
	native := sgCatalogSource{Source: "nativepasskey", State: "available", Users: nativeUsers}
	writeJSON(w, http.StatusOK, map[string]any{
		"limitsEnforced": false,
		"ret":            0,
		"sources":        []sgCatalogSource{third, native},
	})
}

func (m *securityGroupManager) buildBindingPlan(req sgIdentityRequest) (sgBindingPlan, string) {
	plan := sgBindingPlan{OwnerIdx: -1, BindingIdx: -1, TargetIdx: -1}
	source := strings.TrimSpace(req.Source)
	provider := strings.TrimSpace(req.Provider)
	userKey := strings.TrimSpace(req.UserKey)
	if source != "nativepasskey" && source != "thirdPartyAuthManager" {
		return plan, "IdentitySourceUnavailable"
	}
	var catUsers []sgCatalogUser
	if source == "nativepasskey" {
		catUsers = m.catalogNativeUsers()
	}
	found := false
	for _, cu := range catUsers {
		if cu.Source == source && strings.EqualFold(cu.Provider, provider) && cu.UserKey == userKey {
			plan.User = cu
			found = true
			break
		}
	}
	if !found || provider == "" || userKey == "" || !plan.User.Enable {
		return plan, "IdentityUnavailable"
	}
	expected := strings.TrimSpace(req.ExpectedSubject)
	if expected != "" && expected != plan.User.Subject {
		return plan, "IdentityUnavailable"
	}
	op := strings.TrimSpace(req.Operation)
	switch op {
	case "bind", "migrate", "update", "transfer", "unbind":
		plan.Operation = op
	default:
		return plan, "IdentityOperationInvalid"
	}
	policy := strings.TrimSpace(req.TwoFAPolicy)
	if policy == "" {
		policy = "source"
	}
	if policy != "source" && policy != "local" && policy != "none" {
		return plan, "IdentityTwoFAPolicyInvalid"
	}
	plan.Policy = policy
	plan.SkipTwoFA = req.SkipTwoFA

	// Find the current local owner and binding.
	ownerKey := ""
	for i := range m.conf.LocalUsers {
		u := &m.conf.LocalUsers[i]
		for j, b := range u.Bindings {
			if bindingMatchesUser(b, plan.User) {
				plan.OwnerIdx = i
				plan.BindingIdx = j
				ownerKey = u.Key
				break
			}
		}
		if plan.OwnerIdx >= 0 {
			break
		}
	}
	primaryKey := strings.TrimSpace(req.TargetUserKey)
	targetIdx := -1
	if primaryKey != "" {
		targetIdx = m.findUserIndex(primaryKey)
	}
	ownerReq := strings.TrimSpace(req.OwnerUserKey)
	directIdxs := m.directOAuthIndexes(plan.User)
	plan.DirectKeys = make([]string, 0, len(directIdxs))
	for _, idx := range directIdxs {
		plan.DirectKeys = append(plan.DirectKeys, m.conf.OAuthUsers[idx].Key)
	}

	checkLocalTwoFA := func(idx int) bool {
		return policy == "local" && idx >= 0 && m.conf.LocalUsers[idx].TwoFASecret == ""
	}

	switch op {
	case "bind":
		if plan.OwnerIdx >= 0 {
			return plan, "IdentityAlreadyBound"
		}
		if len(directIdxs) > 0 {
			return plan, "IdentityDirectBindingExists"
		}
		if targetIdx < 0 {
			return plan, "IdentityTargetNotFound"
		}
		if checkLocalTwoFA(targetIdx) {
			return plan, "IdentityLocalTwoFARequired"
		}
		plan.TargetIdx = targetIdx
		plan.OwnerKey = ""
		plan.TargetKey = m.conf.LocalUsers[targetIdx].Key
		plan.PreviousGroups = []string{}
		plan.TargetGroups = normalizeStringList(m.conf.LocalUsers[targetIdx].GrantSecurityGroups)
		if plan.TargetGroups == nil {
			plan.TargetGroups = []string{}
		}
		plan.TargetMounts = append([]UserMount{}, m.conf.LocalUsers[targetIdx].MountList...)
	case "migrate":
		if plan.OwnerIdx >= 0 {
			return plan, "IdentityAlreadyBound"
		}
		if len(directIdxs) == 0 {
			return plan, "IdentityDirectBindingNotFound"
		}
		if targetIdx < 0 {
			return plan, "IdentityTargetNotFound"
		}
		if checkLocalTwoFA(targetIdx) {
			return plan, "IdentityLocalTwoFARequired"
		}
		plan.TargetIdx = targetIdx
		plan.OwnerKey = ""
		plan.TargetKey = m.conf.LocalUsers[targetIdx].Key
		prev := make([]string, 0)
		for _, idx := range directIdxs {
			for _, g := range normalizeStringList(m.conf.OAuthUsers[idx].GrantSecurityGroups) {
				prev = append(prev, g)
			}
		}
		plan.PreviousGroups = normalizeStringList(prev)
		if plan.PreviousGroups == nil {
			plan.PreviousGroups = []string{}
		}
		plan.PreviousSkip = m.conf.OAuthUsers[directIdxs[0]].SkipTwoFA
		plan.TargetGroups = normalizeStringList(m.conf.LocalUsers[targetIdx].GrantSecurityGroups)
		if plan.TargetGroups == nil {
			plan.TargetGroups = []string{}
		}
		plan.TargetMounts = append([]UserMount{}, m.conf.LocalUsers[targetIdx].MountList...)
	case "update":
		if plan.OwnerIdx < 0 || (ownerReq != "" && ownerReq != ownerKey) {
			return plan, "IdentityOwnershipConflict"
		}
		if targetIdx < 0 {
			if primaryKey == "" {
				targetIdx = plan.OwnerIdx
			} else {
				return plan, "IdentityTargetNotFound"
			}
		}
		if checkLocalTwoFA(targetIdx) {
			return plan, "IdentityLocalTwoFARequired"
		}
		plan.TargetIdx = targetIdx
		plan.OwnerKey = ownerKey
		plan.TargetKey = m.conf.LocalUsers[targetIdx].Key
		plan.PreviousGroups = normalizeStringList(m.conf.LocalUsers[plan.OwnerIdx].GrantSecurityGroups)
		if plan.PreviousGroups == nil {
			plan.PreviousGroups = []string{}
		}
		plan.PreviousSkip = m.conf.LocalUsers[plan.OwnerIdx].Bindings[plan.BindingIdx].SkipTwoFA
		plan.TargetGroups = normalizeStringList(m.conf.LocalUsers[targetIdx].GrantSecurityGroups)
		if plan.TargetGroups == nil {
			plan.TargetGroups = []string{}
		}
		plan.TargetMounts = append([]UserMount{}, m.conf.LocalUsers[targetIdx].MountList...)
	case "transfer":
		if plan.OwnerIdx < 0 || (ownerReq != "" && ownerReq != ownerKey) {
			return plan, "IdentityOwnershipConflict"
		}
		if targetIdx < 0 {
			return plan, "IdentityTargetNotFound"
		}
		if checkLocalTwoFA(targetIdx) {
			return plan, "IdentityLocalTwoFARequired"
		}
		plan.TargetIdx = targetIdx
		plan.OwnerKey = ownerKey
		plan.TargetKey = m.conf.LocalUsers[targetIdx].Key
		plan.PreviousGroups = normalizeStringList(m.conf.LocalUsers[plan.OwnerIdx].GrantSecurityGroups)
		if plan.PreviousGroups == nil {
			plan.PreviousGroups = []string{}
		}
		plan.PreviousSkip = m.conf.LocalUsers[plan.OwnerIdx].Bindings[plan.BindingIdx].SkipTwoFA
		plan.TargetGroups = normalizeStringList(m.conf.LocalUsers[targetIdx].GrantSecurityGroups)
		if plan.TargetGroups == nil {
			plan.TargetGroups = []string{}
		}
		plan.TargetMounts = append([]UserMount{}, m.conf.LocalUsers[targetIdx].MountList...)
	case "unbind":
		if plan.OwnerIdx < 0 || (ownerReq != "" && ownerReq != ownerKey) {
			return plan, "IdentityOwnershipConflict"
		}
		plan.TargetIdx = plan.OwnerIdx
		plan.OwnerKey = ownerKey
		if primaryKey != "" {
			plan.TargetKey = primaryKey
		} else {
			plan.TargetKey = ownerKey
		}
		plan.PreviousGroups = normalizeStringList(m.conf.LocalUsers[plan.OwnerIdx].GrantSecurityGroups)
		if plan.PreviousGroups == nil {
			plan.PreviousGroups = []string{}
		}
		plan.PreviousSkip = m.conf.LocalUsers[plan.OwnerIdx].Bindings[plan.BindingIdx].SkipTwoFA
		plan.TargetGroups = []string{}
		plan.TargetMounts = []UserMount{}
	}
	if plan.PreviousGroups == nil {
		plan.PreviousGroups = []string{}
	}
	if plan.TargetGroups == nil {
		plan.TargetGroups = []string{}
	}
	if plan.TargetMounts == nil {
		plan.TargetMounts = []UserMount{}
	}
	if plan.DirectKeys == nil {
		plan.DirectKeys = []string{}
	}
	return plan, ""
}

func (m *securityGroupManager) makePreview(plan sgBindingPlan, token string) sgBindingPreview {
	return sgBindingPreview{
		PreviewToken:      token,
		DirectKeys:        plan.DirectKeys,
		PreviousGroups:    plan.PreviousGroups,
		TargetGroups:      plan.TargetGroups,
		TargetMounts:      plan.TargetMounts,
		OwnerUserKey:      plan.OwnerKey,
		TargetUserKey:     plan.TargetKey,
		SourceHasTwoFA:    plan.User.HasTwoFA,
		PreviousSkipTwoFA: plan.PreviousSkip,
	}
}

func sgBindingSignature(req sgIdentityRequest) string {
	req.PreviewToken = ""
	b, _ := json.Marshal(req)
	return string(b)
}

func (m *securityGroupManager) handleIdentityPreview(w http.ResponseWriter, r *http.Request) {
	var req sgIdentityRequest
	if err := sgReadJSON(r, &req); err != nil {
		sgBadJSON(w, err)
		return
	}
	plan, errMsg := m.buildBindingPlan(req)
	if errMsg != "" {
		sgFail(w, errMsg)
		return
	}
	// Prune expired previews occasionally.
	now := time.Now()
	for k, st := range m.previews {
		if now.After(st.expires) {
			delete(m.previews, k)
		}
	}
	token := randomHex(32)
	for {
		if _, exists := m.previews[token]; !exists {
			break
		}
		token = randomHex(32)
	}
	m.previews[token] = sgPreviewState{signature: sgBindingSignature(req), expires: now.Add(10 * time.Minute)}
	writeJSON(w, http.StatusOK, map[string]any{"preview": m.makePreview(plan, token), "ret": 0})
}

func (m *securityGroupManager) generateBindingKey() string {
	for {
		cand := randomKeyAlphaNum(16)
		used := false
		for i := range m.conf.LocalUsers {
			for _, b := range m.conf.LocalUsers[i].Bindings {
				if b.Key == cand {
					used = true
					break
				}
			}
			if used {
				break
			}
		}
		if !used {
			return cand
		}
	}
}

func removeBindingAt(bindings []IdentityBinding, idx int) []IdentityBinding {
	if idx < 0 || idx >= len(bindings) {
		return bindings
	}
	out := make([]IdentityBinding, 0, len(bindings)-1)
	for i, b := range bindings {
		if i != idx {
			out = append(out, b)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (m *securityGroupManager) handleIdentityApply(w http.ResponseWriter, r *http.Request) {
	var req sgIdentityRequest
	if err := sgReadJSON(r, &req); err != nil {
		sgBadJSON(w, err)
		return
	}
	plan, errMsg := m.buildBindingPlan(req)
	if errMsg != "" {
		sgFail(w, errMsg)
		return
	}
	token := strings.TrimSpace(req.PreviewToken)
	st, ok := m.previews[token]
	if token == "" || !ok || time.Now().After(st.expires) || st.signature != sgBindingSignature(req) {
		sgFail(w, "IdentityPreviewExpired")
		return
	}
	switch plan.Operation {
	case "bind", "migrate":
		if plan.Operation == "migrate" && len(plan.DirectKeys) > 0 {
			remove := map[string]bool{}
			for _, k := range plan.DirectKeys {
				remove[k] = true
			}
			kept := make([]sgOAuthUser, 0, len(m.conf.OAuthUsers))
			for _, o := range m.conf.OAuthUsers {
				if !remove[o.Key] {
					kept = append(kept, o)
				}
			}
			m.conf.OAuthUsers = kept
		}
		b := IdentityBinding{
			Source:      plan.User.Source,
			Provider:    plan.User.Provider,
			UserKey:     plan.User.UserKey,
			Key:         m.generateBindingKey(),
			Subject:     plan.User.Subject,
			SkipTwoFA:   req.SkipTwoFA,
			TwoFAPolicy: plan.Policy,
		}
		m.conf.LocalUsers[plan.TargetIdx].Bindings = append(m.conf.LocalUsers[plan.TargetIdx].Bindings, b)
	case "update":
		u := &m.conf.LocalUsers[plan.OwnerIdx]
		if plan.BindingIdx >= 0 && plan.BindingIdx < len(u.Bindings) {
			u.Bindings[plan.BindingIdx].Subject = plan.User.Subject
			u.Bindings[plan.BindingIdx].SkipTwoFA = req.SkipTwoFA
			u.Bindings[plan.BindingIdx].TwoFAPolicy = plan.Policy
		}
	case "transfer":
		owner := &m.conf.LocalUsers[plan.OwnerIdx]
		owner.Bindings = removeBindingAt(owner.Bindings, plan.BindingIdx)
		b := IdentityBinding{
			Source:      plan.User.Source,
			Provider:    plan.User.Provider,
			UserKey:     plan.User.UserKey,
			Key:         m.generateBindingKey(),
			Subject:     plan.User.Subject,
			SkipTwoFA:   req.SkipTwoFA,
			TwoFAPolicy: plan.Policy,
		}
		m.conf.LocalUsers[plan.TargetIdx].Bindings = append(m.conf.LocalUsers[plan.TargetIdx].Bindings, b)
	case "unbind":
		owner := &m.conf.LocalUsers[plan.OwnerIdx]
		owner.Bindings = removeBindingAt(owner.Bindings, plan.BindingIdx)
	}
	delete(m.previews, token)
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}
