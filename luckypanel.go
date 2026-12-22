package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	_ "image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

//go:embed data/luckypanel_default_theme.zip
var luckypanelDefaultThemeZip []byte

// luckypanelManager restores the G24 luckypanel, lightpanel v1, appearance,
// frontend preferences, directory pins, backgrounds and about-content APIs.
type luckypanelManager struct {
	cfg     *ConfigManager
	dataDir string

	mu         sync.Mutex
	statePath  string
	state      lpState
	bgMu       sync.Mutex
	bgAssets   []bgAsset
	bgLoaded   bool
	httpClient *http.Client
}

type lpState struct {
	Settings     lpSettings                `json:"settings"`
	UsedBytes    int64                     `json:"usedBytes"`
	Monitors     map[string]map[string]any `json:"monitors"`
	MonitorOrder []string                  `json:"monitorOrder"`
	Panels       map[string]*lpPanel       `json:"panels"`
	PanelOrder   []string                  `json:"panelOrder"`
	NavIntents   map[string]map[string]any `json:"navigationIntents"`
}

type lpNetwork struct {
	Prefixes       []string `json:"prefixes"`
	TrustedProxies []string `json:"trustedProxies"`
}

type lpListener struct {
	Address string `json:"address"`
	TLS     bool   `json:"tls"`
}

type lpRetention struct {
	MaxBytes    int64 `json:"maxBytes"`
	RawDays     int   `json:"rawDays"`
	HourlyDays  int   `json:"hourlyDays"`
	DailyDays   int   `json:"dailyDays"`
	ProcessDays int   `json:"processDays"`
}

type lpSettings struct {
	Revision        string           `json:"revision"`
	Network         *lpNetwork       `json:"network"`
	Listener        lpListener       `json:"listener"`
	Listening       lpListener       `json:"listening"`
	Retention       lpRetention      `json:"retention"`
	References      []map[string]any `json:"references"`
	ReferenceStatus []map[string]any `json:"referenceStatus"`
	HistoryStatus   map[string]any   `json:"historyStatus"`
}

type lpImage struct {
	Ref         string `json:"ref"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	ContentType string `json:"contentType,omitempty"`
	Size        int64  `json:"size,omitempty"`
}

type lpCustomFrontend struct {
	ID       string         `json:"id"`
	Manifest map[string]any `json:"manifest"`
}

type lpPanel struct {
	PanelID           string             `json:"panelId"`
	DraftRevision     string             `json:"draftRevision"`
	PublishedRevision string             `json:"publishedRevision"`
	Draft             map[string]any     `json:"draft"`
	Images            []lpImage          `json:"images"`
	Bindings          []map[string]any   `json:"bindings"`
	Frontends         []lpCustomFrontend `json:"frontends"`
}

type bgAsset struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
}

func newLPID() string { return "lp_" + randomHex(16) }

func defaultLPSettings() lpSettings {
	return lpSettings{
		Revision: newLPID(),
		Network: &lpNetwork{
			Prefixes:       []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"},
			TrustedProxies: []string{},
		},
		Listener:        lpListener{},
		Listening:       lpListener{},
		Retention:       lpRetention{MaxBytes: 268435456, RawDays: 7, HourlyDays: 90, DailyDays: 365, ProcessDays: 5},
		References:      []map[string]any{},
		ReferenceStatus: []map[string]any{},
		HistoryStatus:   map[string]any{"cleaning": false, "releasedBytes": 0},
	}
}

func newLuckyPanelManager(cfg *ConfigManager) *luckypanelManager {
	lp := &luckypanelManager{
		cfg:        cfg,
		dataDir:    cfg.dataDir,
		statePath:  filepath.Join(cfg.dataDir, "lightpaneldb", "state.json"),
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
	lp.loadState()
	return lp
}

func (lp *luckypanelManager) loadState() {
	lp.state = lpState{
		Settings:     defaultLPSettings(),
		Monitors:     map[string]map[string]any{},
		MonitorOrder: []string{},
		Panels:       map[string]*lpPanel{},
		PanelOrder:   []string{},
		NavIntents:   map[string]map[string]any{},
	}
	b, err := os.ReadFile(lp.statePath)
	if err == nil {
		var st lpState
		if json.Unmarshal(b, &st) == nil {
			lp.state = st
		}
	}
	if lp.state.Settings.Revision == "" {
		lp.state.Settings = defaultLPSettings()
	}
	if lp.state.UsedBytes == 0 {
		lp.state.UsedBytes = 1916
	}
	if lp.state.Settings.Network == nil {
		lp.state.Settings.Network = &lpNetwork{}
	}
	if lp.state.Settings.References == nil {
		lp.state.Settings.References = []map[string]any{}
	}
	if lp.state.Settings.ReferenceStatus == nil {
		lp.state.Settings.ReferenceStatus = []map[string]any{}
	}
	if lp.state.Settings.HistoryStatus == nil {
		lp.state.Settings.HistoryStatus = map[string]any{"cleaning": false, "releasedBytes": 0}
	}
	if lp.state.Monitors == nil {
		lp.state.Monitors = map[string]map[string]any{}
	}
	if lp.state.Panels == nil {
		lp.state.Panels = map[string]*lpPanel{}
	}
	if lp.state.NavIntents == nil {
		lp.state.NavIntents = map[string]map[string]any{}
	}
	for _, p := range lp.state.Panels {
		if p.Images == nil {
			p.Images = []lpImage{}
		}
		if p.Bindings == nil {
			p.Bindings = []map[string]any{}
		}
		if p.Frontends == nil {
			p.Frontends = []lpCustomFrontend{}
		}
	}
	lp.ensureStateDirs()
	lp.saveStateLocked()
}

func (lp *luckypanelManager) ensureStateDirs() {
	_ = os.MkdirAll(filepath.Join(lp.dataDir, "lightpaneldb"), 0o700)
	_ = os.MkdirAll(filepath.Join(lp.dataDir, "lightpaneldb", "images"), 0o700)
}

func (lp *luckypanelManager) saveStateLocked() {
	lp.ensureStateDirs()
	b, err := json.Marshal(lp.state)
	if err != nil {
		return
	}
	tmp := lp.statePath + ".tmp"
	if err := writeFileMode0600(tmp, b); err != nil {
		return
	}
	_ = os.Rename(tmp, lp.statePath)
}

// ---------------------------------------------------------------------------
// Base / appearance helpers
// ---------------------------------------------------------------------------

func defaultLoginAppearanceConfig() map[string]any {
	fc := readEmbeddedJSON("frontendcontroll.json")
	if la, ok := fc["LoginAppearance"].(map[string]any); ok {
		if cfg, ok := la["config"].(map[string]any); ok && len(cfg) > 0 {
			return deepCopyMap(cfg)
		}
	}
	return map[string]any{
		"Version": 1,
		"Layout": map[string]any{
			"Horizontal": "center", "Vertical": "center", "Width": 420, "MarginX": 40, "MarginY": 40,
			"OffsetX": 0, "OffsetY": 0, "OffsetXPx": 0, "OffsetYPx": 0,
		},
		"Card": map[string]any{
			"Style": "theme", "Radius": 20, "Padding": 40, "Opacity": 82, "Blur": 16, "Shadow": "theme",
		},
		"Background": map[string]any{
			"Independent": false,
			"Background": map[string]any{
				"Source": "theme", "ImageIDs": []any{}, "Mode": "fixed", "IntervalSeconds": 300,
				"Shuffle": false, "Fit": "cover", "Position": "center", "MobilePosition": "", "Color": "",
			},
			"BackgroundImage": "", "BackgroundColor": "", "BackgroundBlur": 0, "Mask": 0,
		},
		"CustomCSS": map[string]any{"Enabled": false, "Source": ""},
	}
}

func mergeMapsDeep(base, overlay map[string]any) map[string]any {
	if base == nil {
		base = map[string]any{}
	}
	out := deepCopyMap(base)
	if out == nil {
		out = map[string]any{}
	}
	for k, v := range overlay {
		if om, ok := v.(map[string]any); ok {
			if bm, ok := out[k].(map[string]any); ok {
				out[k] = mergeMapsDeep(bm, om)
				continue
			}
		}
		out[k] = deepCopyAny(v)
	}
	return out
}

func deepCopyAny(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return deepCopyMap(t)
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = deepCopyAny(t[i])
		}
		return out
	default:
		return v
	}
}

func (lp *luckypanelManager) storedLoginAppearance() map[string]any {
	base := lp.cfg.snapshotBase()
	if m, ok := base["LoginAppearance"].(map[string]any); ok && len(m) > 0 {
		return mergeMapsDeep(defaultLoginAppearanceConfig(), m)
	}
	return defaultLoginAppearanceConfig()
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	default:
		return 0, false
	}
}

func asBool(v any, def bool) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return def
}

func asString(v any, def string) string {
	if s, ok := v.(string); ok {
		return s
	}
	return def
}

func validAccent(a string) bool {
	switch a {
	case "blue", "forest", "mint", "dusk", "lavender", "pink", "cyan":
		return true
	}
	return false
}

func normalizeAccent(v any) string {
	s := strings.ToLower(strings.TrimSpace(asString(v, "")))
	if validAccent(s) {
		return s
	}
	return "blue"
}

func currentFrontendLanguage(base map[string]any) string {
	l, _ := base["FrontendLanguage"].(string)
	switch l {
	case "zh_CN", "zh_TW", "en_US":
		return l
	}
	return "en_US"
}

func frontendPrefsMessages(lang string) (themeMsg, langMsg string) {
	switch lang {
	case "en_US":
		return "Invalid frontend theme", "Invalid frontend language"
	case "zh_TW":
		return "前端主題無效", "前端語言無效"
	default:
		return "前端主题无效", "前端语言无效"
	}
}

func frontendPrefsInvalidPayloadMsg(lang string) string {
	switch lang {
	case "en_US":
		return "Invalid frontend preferences payload"
	case "zh_TW":
		return "前端偏好設定請求無效"
	default:
		return "前端偏好设置请求无效"
	}
}

type frontendPrefsReq struct {
	Theme    *string `json:"theme"`
	Language *string `json:"language"`
	Accent   *string `json:"accent"`
}

func validFrontendTheme(t string) bool {
	parts := strings.Split(t, ":")
	if len(parts) < 1 || len(parts) > 3 {
		return false
	}
	fullTheme := func(m string) bool {
		switch m {
		case "light", "dark", "pure-black", "tech-blue", "forest-green", "manly-pink",
			"turquoise-mint", "dusk-orange", "frost-lavender", "graphite-cyan":
			return true
		}
		return false
	}
	modeOK := func(m string) bool {
		return m == "light" || m == "dark" || m == "pure-black"
	}
	if len(parts) == 1 {
		return fullTheme(parts[0])
	}
	if !modeOK(parts[0]) || !validAccent(parts[1]) {
		return false
	}
	if len(parts) == 3 && parts[2] != "soft" {
		return false
	}
	return true
}

func (lp *luckypanelManager) frontendPrefsResponse() map[string]any {
	base := lp.cfg.snapshotBase()
	accent := normalizeAccent(base["FrontendAccent"])
	var palette any
	if v, ok := base["FrontendAccentPalette"]; ok {
		palette = deepCopyAny(v)
	}
	la := lp.loginAppearanceResponse()
	return map[string]any{
		"Background":                        deepCopyAny(base["Background"]),
		"BackgroundBlur":                    valueOr(base["BackgroundBlur"], float64(0)),
		"BackgroundColor":                   valueOr(base["BackgroundColor"], ""),
		"BackgroundImage":                   valueOr(base["BackgroundImage"], ""),
		"EnableCustomBackgroundColor":       valueOr(base["EnableCustomBackgroundColor"], false),
		"EnableCustomBackgroundImage":       valueOr(base["EnableCustomBackgroundImage"], false),
		"FrontendAccent":                    accent,
		"FrontendAccentPalette":             palette,
		"FrontendDisableAutoExpandLeftMenu": valueOr(base["FrontendDisableAutoExpandLeftMenu"], false),
		"FrontendLanguage":                  valueOr(base["FrontendLanguage"], ""),
		"FrontendTheme":                     valueOr(base["FrontendTheme"], ""),
		"LoginAppearance":                   la,
		"PageTitlePrefix":                   valueOr(base["PageTitlePrefix"], ""),
	}
}

func valueOr(v, def any) any {
	if v == nil {
		return def
	}
	return v
}

func (lp *luckypanelManager) frontendControlResponse() map[string]any {
	resp := lp.frontendPrefsResponse()
	resp["DirectoryPinsSupported"] = true
	resp["ret"] = 0
	return resp
}

func (lp *luckypanelManager) enrichBaseSnapshot(snap map[string]any) {
	if v, ok := snap["LoginAppearance"]; !ok || v == nil {
		snap["LoginAppearance"] = lp.storedLoginAppearance()
	}
}

func (lp *luckypanelManager) validateFrontendAccentPalette(v any) bool {
	if v == nil {
		return true
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	hexRe := regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	for _, entry := range m {
		em, ok := entry.(map[string]any)
		if !ok {
			return false
		}
		name, ok := em["Name"].(string)
		if !ok {
			return false
		}
		name = strings.TrimSpace(name)
		if utf8.RuneCountInString(name) > 20 {
			return false
		}
		for _, r := range name {
			if r < 0x20 || r == 0x7f {
				return false
			}
		}
		for _, key := range []string{"Color", "LightBackground", "DarkBackground"} {
			if val, exists := em[key]; exists && val != nil {
				s, ok := val.(string)
				if !ok {
					return false
				}
				if s != "" && !hexRe.MatchString(s) {
					return false
				}
			}
		}
		if mode, exists := em["BackgroundMode"]; exists && mode != nil {
			ms, ok := mode.(string)
			if !ok || (ms != "" && ms != "custom" && ms != "auto") {
				return false
			}
		}
	}
	return true
}

func (lp *luckypanelManager) validateBaseConfigureUpdates(updates map[string]any) map[string]any {
	if v, ok := updates["FrontendAccent"]; ok {
		s, ok := v.(string)
		if !ok {
			return map[string]any{"msg": "FrontendAccentInvalid", "ret": 1}
		}
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !validAccent(s) {
			return map[string]any{"msg": "FrontendAccentInvalid", "ret": 1}
		}
		updates["FrontendAccent"] = s
	}
	if v, ok := updates["FrontendAccentPalette"]; ok {
		if !lp.validateFrontendAccentPalette(v) {
			return map[string]any{"msg": "FrontendAccentPaletteInvalid", "ret": 1}
		}
	}
	if v, ok := updates["LoginAppearance"]; ok && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return map[string]any{"msg": "LoginAppearanceInvalid", "ret": 1}
		}
		norm, _, diag, bindOK := validateLoginAppearanceMap(m)
		if !bindOK {
			return map[string]any{"msg": "LoginAppearanceInvalid", "ret": 1}
		}
		if diag != nil {
			return map[string]any{"diagnostic": diag, "msg": "LoginAppearanceInvalid", "ret": 1}
		}
		updates["LoginAppearance"] = norm
	}
	return nil
}

func (lp *luckypanelManager) handleFrontendPreferences(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	base := lp.cfg.snapshotBase()
	lang := currentFrontendLanguage(base)
	invalidPayloadMsg := frontendPrefsInvalidPayloadMsg(lang)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": invalidPayloadMsg, "ret": 1})
		return
	}
	themeMsg, langMsg := frontendPrefsMessages(lang)
	var req frontendPrefsReq
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": invalidPayloadMsg, "ret": 1})
		return
	}
	updates := map[string]any{}
	if req.Theme != nil {
		t := strings.TrimSpace(*req.Theme)
		if t != "" {
			if !validFrontendTheme(t) {
				writeJSON(w, 200, map[string]any{"msg": themeMsg, "ret": 2})
				return
			}
			updates["FrontendTheme"] = t
		}
	}
	if req.Language != nil {
		l := strings.TrimSpace(*req.Language)
		if l != "" {
			if l != "zh_CN" && l != "en_US" && l != "zh_TW" {
				writeJSON(w, 200, map[string]any{"msg": langMsg, "ret": 3})
				return
			}
			updates["FrontendLanguage"] = l
		}
	}
	if req.Accent != nil {
		a := strings.ToLower(strings.TrimSpace(*req.Accent))
		if a != "" {
			if !validAccent(a) {
				writeJSON(w, 200, map[string]any{"msg": "FrontendAccentInvalid", "ret": 2})
				return
			}
			updates["FrontendAccent"] = a
		}
	}
	if len(updates) > 0 {
		lp.cfg.updateBase(updates)
	}
	writeJSON(w, 200, map[string]any{"preferences": lp.frontendPrefsResponse(), "ret": 0})
}

// ---------------------------------------------------------------------------
// Directory pins
// ---------------------------------------------------------------------------

func (lp *luckypanelManager) directoryPinsState() (bool, []string) {
	base := lp.cfg.snapshotBase()
	v, ok := base["FrontendDirectoryPins"]
	if !ok || v == nil {
		return false, []string{}
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false, []string{}
	}
	out := []string{}
	if arr, ok := m["entryIds"].([]any); ok {
		for _, it := range arr {
			if s, ok := it.(string); ok {
				out = append(out, s)
			}
		}
	} else if arr, ok := m["entryIds"].([]string); ok {
		out = append(out, arr...)
	}
	return true, out
}

func containsString(arr []string, s string) bool {
	for _, x := range arr {
		if x == s {
			return true
		}
	}
	return false
}

func dedupeStrings(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func (lp *luckypanelManager) setDirectoryPins(ids []string) {
	lp.cfg.updateBase(map[string]any{"FrontendDirectoryPins": map[string]any{"entryIds": ids}})
}

func (lp *luckypanelManager) handleDirectoryPins(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		configured, ids := lp.directoryPinsState()
		writeJSON(w, 200, map[string]any{"configured": configured, "entryIds": ids, "ret": 0})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || len(strings.TrimSpace(string(body))) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "Invalid request", "ret": 1})
		return
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil || raw == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "Invalid request", "ret": 1})
		return
	}
	if importRaw, hasImport := raw["importEntryIds"]; hasImport {
		var arr []string
		if err := json.Unmarshal(importRaw, &arr); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "Invalid request", "ret": 1})
			return
		}
		arr = dedupeStrings(arr)
		if len(arr) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "无效请求", "ret": 1})
			return
		}
		if configured, ids := lp.directoryPinsState(); configured {
			writeJSON(w, http.StatusConflict, map[string]any{
				"code": "directory_pins_already_configured", "configured": true, "entryIds": ids, "ret": 1,
			})
			return
		}
		lp.setDirectoryPins(arr)
		writeJSON(w, 200, map[string]any{"configured": true, "entryIds": arr, "ret": 0})
		return
	}
	entryRaw, hasEntry := raw["entryId"]
	pinnedRaw, hasPinned := raw["pinned"]
	if !hasEntry || !hasPinned {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "Invalid request", "ret": 1})
		return
	}
	var entryID string
	var pinned bool
	if err := json.Unmarshal(entryRaw, &entryID); err != nil || entryID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "Invalid request", "ret": 1})
		return
	}
	if err := json.Unmarshal(pinnedRaw, &pinned); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "Invalid request", "ret": 1})
		return
	}
	_, ids := lp.directoryPinsState()
	if pinned {
		if !containsString(ids, entryID) {
			ids = append([]string{entryID}, ids...)
		}
	} else {
		next := []string{}
		for _, id := range ids {
			if id != entryID {
				next = append(next, id)
			}
		}
		ids = next
	}
	lp.setDirectoryPins(ids)
	writeJSON(w, 200, map[string]any{"configured": true, "entryIds": ids, "ret": 0})
}

// ---------------------------------------------------------------------------
// About content
// ---------------------------------------------------------------------------

func (lp *luckypanelManager) handleAboutContentGet(w http.ResponseWriter, r *http.Request) {
	lp.cfg.mu.RLock()
	var stored string
	if keys, ok := lp.cfg.base["Keys"].(map[string]any); ok {
		stored, _ = keys["about-content.json"].(string)
	}
	lp.cfg.mu.RUnlock()
	if stored != "" {
		writeRawJSON(w, 200, []byte(stored))
		return
	}
	b, _ := embeddedData.ReadFile("data/about_content.json")
	writeRawJSON(w, 200, b)
}

func (lp *luckypanelManager) handleAboutContentPut(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil || len(strings.TrimSpace(string(body))) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "无效请求", "ret": 1})
		return
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "无效请求", "ret": 1})
		return
	}
	norm, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "无效请求", "ret": 1})
		return
	}
	lp.cfg.mu.Lock()
	keys, ok := lp.cfg.base["Keys"].(map[string]any)
	if !ok || keys == nil {
		keys = map[string]any{}
		lp.cfg.base["Keys"] = keys
	}
	keys["about-content.json"] = string(norm)
	lp.cfg.saveLocked()
	lp.cfg.mu.Unlock()
	writeJSON(w, 200, map[string]any{"msg": "成功", "ret": 0})
}

// ---------------------------------------------------------------------------
// Login appearance validation and CSS compiler
// ---------------------------------------------------------------------------

type lpLoginLayoutT struct {
	Horizontal string `json:"Horizontal"`
	Vertical   string `json:"Vertical"`
	Width      int    `json:"Width"`
	MarginX    int    `json:"MarginX"`
	MarginY    int    `json:"MarginY"`
	OffsetX    int    `json:"OffsetX"`
	OffsetY    int    `json:"OffsetY"`
	OffsetXPx  int    `json:"OffsetXPx"`
	OffsetYPx  int    `json:"OffsetYPx"`
}

type lpLoginCardT struct {
	Style   string `json:"Style"`
	Radius  int    `json:"Radius"`
	Padding int    `json:"Padding"`
	Opacity int    `json:"Opacity"`
	Blur    int    `json:"Blur"`
	Shadow  string `json:"Shadow"`
}

type lpLoginBgInnerT struct {
	Source          string   `json:"Source"`
	ImageIDs        []string `json:"ImageIDs"`
	Mode            string   `json:"Mode"`
	IntervalSeconds int      `json:"IntervalSeconds"`
	Shuffle         bool     `json:"Shuffle"`
	Fit             string   `json:"Fit"`
	Position        string   `json:"Position"`
	MobilePosition  string   `json:"MobilePosition"`
	Color           string   `json:"Color"`
}

type lpLoginBackgroundT struct {
	Independent     bool            `json:"Independent"`
	Background      lpLoginBgInnerT `json:"Background"`
	BackgroundImage string          `json:"BackgroundImage"`
	BackgroundColor string          `json:"BackgroundColor"`
	BackgroundBlur  int             `json:"BackgroundBlur"`
	Mask            int             `json:"Mask"`
}

type lpLoginCustomCSST struct {
	Enabled bool   `json:"Enabled"`
	Source  string `json:"Source"`
}

type lpLoginAppearanceT struct {
	Version    int                `json:"Version"`
	Layout     lpLoginLayoutT     `json:"Layout"`
	Card       lpLoginCardT       `json:"Card"`
	Background lpLoginBackgroundT `json:"Background"`
	CustomCSS  lpLoginCustomCSST  `json:"CustomCSS"`
}

func loginDiag(field, code string) map[string]any {
	return map[string]any{"field": field, "line": 1, "column": 1, "code": code}
}

func validateLoginAppearanceMap(raw map[string]any) (map[string]any, string, map[string]any, bool) {
	merged := mergeMapsDeep(defaultLoginAppearanceConfig(), raw)
	if v, exists := raw["Version"]; exists && v == nil {
		merged["Version"] = 1
	}
	mb, err := json.Marshal(merged)
	if err != nil {
		return nil, "", nil, false
	}
	var cfg lpLoginAppearanceT
	if err := json.Unmarshal(mb, &cfg); err != nil {
		return nil, "", nil, false
	}
	if cfg.Version != 1 {
		return nil, "", loginDiag("Version", "version"), true
	}
	if cfg.Layout.Horizontal != "left" && cfg.Layout.Horizontal != "center" && cfg.Layout.Horizontal != "right" {
		return nil, "", loginDiag("Layout", "enum"), true
	}
	if cfg.Layout.Vertical != "top" && cfg.Layout.Vertical != "center" && cfg.Layout.Vertical != "bottom" {
		return nil, "", loginDiag("Layout", "enum"), true
	}
	if cfg.Layout.Width < 320 || cfg.Layout.Width > 560 {
		return nil, "", loginDiag("Layout.Width", "range"), true
	}
	if cfg.Layout.MarginX < 16 || cfg.Layout.MarginX > 160 {
		return nil, "", loginDiag("Layout.MarginX", "range"), true
	}
	if cfg.Layout.MarginY < 16 || cfg.Layout.MarginY > 120 {
		return nil, "", loginDiag("Layout.MarginY", "range"), true
	}
	if cfg.Layout.OffsetX < -100 || cfg.Layout.OffsetX > 100 {
		return nil, "", loginDiag("Layout.OffsetX", "range"), true
	}
	if cfg.Layout.OffsetY < -100 || cfg.Layout.OffsetY > 100 {
		return nil, "", loginDiag("Layout.OffsetY", "range"), true
	}
	if cfg.Layout.OffsetXPx < -500 || cfg.Layout.OffsetXPx > 500 {
		return nil, "", loginDiag("Layout.OffsetXPx", "range"), true
	}
	if cfg.Layout.OffsetYPx < -500 || cfg.Layout.OffsetYPx > 500 {
		return nil, "", loginDiag("Layout.OffsetYPx", "range"), true
	}
	if cfg.Card.Style != "theme" && cfg.Card.Style != "solid" && cfg.Card.Style != "glass" {
		return nil, "", loginDiag("Card", "enum"), true
	}
	if cfg.Card.Shadow != "theme" && cfg.Card.Shadow != "none" && cfg.Card.Shadow != "soft" && cfg.Card.Shadow != "strong" {
		return nil, "", loginDiag("Card", "enum"), true
	}
	if cfg.Card.Radius < 0 || cfg.Card.Radius > 32 {
		return nil, "", loginDiag("Card.Radius", "range"), true
	}
	if cfg.Card.Padding < 16 || cfg.Card.Padding > 48 {
		return nil, "", loginDiag("Card.Padding", "range"), true
	}
	if cfg.Card.Opacity < 50 || cfg.Card.Opacity > 100 {
		return nil, "", loginDiag("Card.Opacity", "range"), true
	}
	if cfg.Card.Blur < 0 || cfg.Card.Blur > 24 {
		return nil, "", loginDiag("Card.Blur", "range"), true
	}
	if cfg.Background.BackgroundBlur < 0 || cfg.Background.BackgroundBlur > 100 {
		return nil, "", loginDiag("Background.BackgroundBlur", "range"), true
	}
	if cfg.Background.Mask < 0 || cfg.Background.Mask > 80 {
		return nil, "", loginDiag("Background.Mask", "range"), true
	}
	if cfg.Background.BackgroundImage != "" {
		u, err := url.Parse(cfg.Background.BackgroundImage)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, "", loginDiag("Background.BackgroundImage", "url"), true
		}
	}
	css := ""
	if cfg.CustomCSS.Enabled {
		if len(cfg.CustomCSS.Source) > 32768 {
			return nil, "", loginDiag("CustomCSS.Source", "length"), true
		}
		compiled, diag := compileLoginCSS(cfg.CustomCSS.Source)
		if diag != nil {
			return nil, "", diag, true
		}
		css = compiled
	}
	nb, err := json.Marshal(cfg)
	if err != nil {
		return nil, "", nil, false
	}
	var norm map[string]any
	if err := json.Unmarshal(nb, &norm); err != nil {
		return nil, "", nil, false
	}
	return norm, css, nil, true
}

func (lp *luckypanelManager) loginAppearanceResponse() map[string]any {
	cfg := lp.storedLoginAppearance()
	css := ""
	if cc, ok := cfg["CustomCSS"].(map[string]any); ok {
		en, _ := cc["Enabled"].(bool)
		src, _ := cc["Source"].(string)
		if en && src != "" {
			if compiled, diag := compileLoginCSS(src); diag == nil {
				css = compiled
			}
		}
		cc["Source"] = ""
	}
	return map[string]any{"config": cfg, "css": css}
}

func (lp *luckypanelManager) handleLoginAppearancePreview(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "LoginAppearanceInvalid", "ret": 1})
		return
	}
	trim := bytes.TrimSpace(body)
	if len(trim) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "LoginAppearanceInvalid", "ret": 1})
		return
	}
	if bytes.Equal(trim, []byte("null")) {
		writeJSON(w, 200, map[string]any{"css": "", "ret": 0})
		return
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil || raw == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "LoginAppearanceInvalid", "ret": 1})
		return
	}
	_, css, diag, bindOK := validateLoginAppearanceMap(raw)
	if !bindOK {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "LoginAppearanceInvalid", "ret": 1})
		return
	}
	if diag != nil {
		writeJSON(w, 200, map[string]any{"diagnostic": diag, "msg": "LoginAppearanceInvalid", "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{"css": css, "ret": 0})
}

func cssPosition(src string, offset int) (int, int) {
	if offset < 0 {
		offset = 0
	}
	if offset > len(src) {
		offset = len(src)
	}
	line := 1
	lastNL := -1
	for i := 0; i < offset; i++ {
		if src[i] == '\n' {
			line++
			lastNL = i
		}
	}
	return line, offset - lastNL
}

type loginCSSCompiler struct {
	src  string
	out  strings.Builder
	diag map[string]any
}

func (c *loginCSSCompiler) fail(offset int, code string) bool {
	if c.diag == nil {
		line, column := cssPosition(c.src, offset)
		c.diag = map[string]any{"field": "CustomCSS.Source", "line": line, "column": column, "code": code}
	}
	return false
}

func (c *loginCSSCompiler) skipSpaceComments(i int) int {
	for i < len(c.src) {
		ch := c.src[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			i++
			continue
		}
		if ch == '/' && i+1 < len(c.src) && c.src[i+1] == '*' {
			end := strings.Index(c.src[i+2:], "*/")
			if end < 0 {
				c.fail(len(c.src), "syntax")
				return len(c.src)
			}
			i += 2 + end + 2
			continue
		}
		break
	}
	return i
}

var loginAllowedParts = map[string]bool{
	"root": true, "background": true, "card": true, "logo": true, "form": true, "input": true, "submit": true,
}
var loginAllowedPseudos = map[string]bool{":hover": true, ":focus-visible": true, ":focus-within": true}
var loginAllowedProps = map[string]bool{
	"color": true, "background-color": true, "border-color": true, "border-radius": true,
	"border-width": true, "border-style": true, "box-shadow": true, "font-weight": true, "letter-spacing": true,
}
var loginAllowedVars = map[string]bool{
	"--ui-color-text": true, "--ui-color-text-muted": true, "--ui-color-border": true,
	"--ui-color-surface": true, "--ui-color-surface-muted": true, "--module-accent": true,
}
var loginVarRe = regexp.MustCompile(`^var\(\s*(--[A-Za-z0-9-]+)\s*\)`)
var loginPercentRe = regexp.MustCompile(`[0-9](?:\.[0-9]+)?\s*%`)

func splitLoginSelectors(sel string) []string {
	parts := []string{}
	start := 0
	quote := byte(0)
	for i := 0; i < len(sel); i++ {
		ch := sel[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == ',' {
			parts = append(parts, sel[start:i])
			start = i + 1
		}
	}
	parts = append(parts, sel[start:])
	return parts
}

func parseLoginSelectorPart(raw string) (string, string, bool) {
	sel := strings.TrimSpace(raw)
	if len(sel) == 0 || !strings.HasPrefix(sel, "[") {
		return "", "", false
	}
	closeIdx := strings.Index(sel, "]")
	if closeIdx < 0 {
		return "", "", false
	}
	inside := strings.TrimSpace(sel[1:closeIdx])
	const attr = "data-login-part"
	if !strings.HasPrefix(inside, attr) {
		return "", "", false
	}
	rest := strings.TrimSpace(inside[len(attr):])
	if !strings.HasPrefix(rest, "=") {
		return "", "", false
	}
	val := strings.TrimSpace(rest[1:])
	if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
		val = val[1 : len(val)-1]
	}
	if !loginAllowedParts[val] {
		return "", "", false
	}
	tail := sel[closeIdx+1:]
	pseudo := ""
	if tail != "" {
		if !loginAllowedPseudos[tail] {
			return "", "", false
		}
		pseudo = tail
	}
	return val, pseudo, true
}

func canonicalLoginSelector(selRaw string) (string, bool) {
	parts := splitLoginSelectors(selRaw)
	outParts := make([]string, 0, len(parts))
	for _, p := range parts {
		part, pseudo, ok := parseLoginSelectorPart(p)
		if !ok {
			return "", false
		}
		attr := `[data-login-part="` + part + `"]`
		if part == "root" {
			outParts = append(outParts, ".login-appearance-scope#lucky-login-appearance"+attr+pseudo)
		} else {
			outParts = append(outParts, `.login-appearance-scope#lucky-login-appearance `+attr+pseudo)
		}
	}
	return strings.Join(outParts, ","), true
}

func validateLoginCSSValue(prop, val string) bool {
	lower := strings.ToLower(val)
	if strings.Contains(lower, "!important") || strings.Contains(lower, "url(") || strings.ContainsAny(val, "@\\{};<>") {
		return false
	}
	// check var() references
	rest := val
	for {
		idx := strings.Index(rest, "var(")
		if idx < 0 {
			break
		}
		rest = rest[idx:]
		m := loginVarRe.FindStringSubmatch(rest)
		if m == nil || !loginAllowedVars[m[1]] {
			return false
		}
		rest = rest[len(m[0]):]
	}
	if prop == "border-radius" || prop == "border-width" {
		if loginPercentRe.MatchString(val) {
			return false
		}
	}
	return true
}

func findUnquotedCSSChar(src string, start int, targets string) int {
	quote := byte(0)
	for i := start; i < len(src); i++ {
		ch := src[i]
		if quote != 0 {
			if ch == '\\' && i+1 < len(src) {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if strings.IndexByte(targets, ch) >= 0 {
			return i
		}
	}
	return -1
}

func (c *loginCSSCompiler) parseRules(i int, stopAtBrace bool, inMedia bool) (int, bool) {
	for {
		i = c.skipSpaceComments(i)
		if c.diag != nil {
			return i, false
		}
		if i >= len(c.src) {
			if stopAtBrace {
				return i, c.fail(len(c.src), "syntax")
			}
			return i, true
		}
		if c.src[i] == '}' {
			if stopAtBrace {
				return i + 1, true
			}
			return i, c.fail(i+1, "syntax")
		}
		if c.src[i] == '@' {
			j := i + 1
			for j < len(c.src) && ((c.src[j] >= 'a' && c.src[j] <= 'z') || (c.src[j] >= 'A' && c.src[j] <= 'Z') || c.src[j] == '-') {
				j++
			}
			name := strings.ToLower(c.src[i:j])
			if inMedia {
				brace := findUnquotedCSSChar(c.src, j, "{;")
				if brace >= 0 && c.src[brace] == '{' {
					return i, c.fail(brace+1, "atRule")
				}
				if brace >= 0 {
					return i, c.fail(brace+1, "syntax")
				}
				return i, c.fail(len(c.src), "syntax")
			}
			if name != "@media" {
				delim := findUnquotedCSSChar(c.src, j, "{;")
				if delim >= 0 {
					return i, c.fail(delim+1, "syntax")
				}
				return i, c.fail(len(c.src), "syntax")
			}
			brace := findUnquotedCSSChar(c.src, j, "{")
			if brace < 0 {
				return i, c.fail(len(c.src), "syntax")
			}
			condRaw := strings.TrimSpace(c.src[j:brace])
			cond := normalizeMediaCondition(condRaw)
			if cond == "" {
				return i, c.fail(brace+1, "media")
			}
			c.out.WriteString("@media ")
			c.out.WriteString(cond)
			c.out.WriteByte('{')
			next, ok := c.parseRules(brace+1, true, true)
			if !ok {
				return next, false
			}
			c.out.WriteByte('}')
			i = next
			continue
		}
		// selector rule
		brace := findUnquotedCSSChar(c.src, i, "{")
		if brace < 0 {
			return i, c.fail(len(c.src), "syntax")
		}
		selRaw := c.src[i:brace]
		canonSel, ok := canonicalLoginSelector(selRaw)
		if !ok {
			return i, c.fail(brace+1, "selector")
		}
		decls, next, ok := c.parseDeclarations(brace + 1)
		if !ok {
			return next, false
		}
		c.out.WriteString(canonSel)
		if len(decls) == 0 {
			c.out.WriteString("{}")
		} else {
			c.out.WriteByte('{')
			c.out.WriteString(strings.Join(decls, ";"))
			c.out.WriteString(";}")
		}
		i = next
	}
}

func normalizeMediaCondition(cond string) string {
	re := regexp.MustCompile(`^\(\s*(min|max)-width\s*:\s*([0-9]+)px\s*\)$`)
	m := re.FindStringSubmatch(strings.TrimSpace(cond))
	if m == nil {
		return ""
	}
	return "(" + m[1] + "-width:" + m[2] + "px)"
}

func (c *loginCSSCompiler) parseDeclarations(i int) ([]string, int, bool) {
	decls := []string{}
	for {
		i = c.skipSpaceComments(i)
		if c.diag != nil {
			return nil, i, false
		}
		if i >= len(c.src) {
			return nil, i, c.fail(len(c.src), "syntax")
		}
		if c.src[i] == '}' {
			return decls, i + 1, true
		}
		if c.src[i] == ';' {
			i++
			continue
		}
		propStart := i
		for i < len(c.src) {
			ch := c.src[i]
			if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
				i++
			} else {
				break
			}
		}
		prop := strings.ToLower(c.src[propStart:i])
		i = c.skipSpaceComments(i)
		if c.diag != nil {
			return nil, i, false
		}
		if prop == "" || i >= len(c.src) || c.src[i] != ':' {
			delim := findUnquotedCSSChar(c.src, i, ";}")
			if delim >= 0 {
				return nil, delim + 1, c.fail(delim+1, "syntax")
			}
			return nil, len(c.src), c.fail(len(c.src), "syntax")
		}
		i++ // ':'
		valStart := i
		depth := 0
		quote := byte(0)
		delim := byte(0)
		for i < len(c.src) {
			ch := c.src[i]
			if quote != 0 {
				if ch == '\\' && i+1 < len(c.src) {
					i += 2
					continue
				}
				if ch == quote {
					quote = 0
				}
				i++
				continue
			}
			if ch == '\'' || ch == '"' {
				quote = ch
				i++
				continue
			}
			if ch == '(' {
				depth++
				i++
				continue
			}
			if ch == ')' {
				if depth > 0 {
					depth--
				}
				i++
				continue
			}
			if depth == 0 && (ch == ';' || ch == '}') {
				delim = ch
				break
			}
			i++
		}
		if delim == 0 {
			return nil, len(c.src), c.fail(len(c.src), "syntax")
		}
		val := strings.TrimSpace(c.src[valStart:i])
		endOffset := i + 1
		if !loginAllowedProps[prop] {
			return nil, endOffset, c.fail(endOffset, "property")
		}
		if val == "" || !validateLoginCSSValue(prop, val) {
			return nil, endOffset, c.fail(endOffset, "value")
		}
		decls = append(decls, prop+":"+val)
		if delim == '}' {
			return decls, i + 1, true
		}
		i++ // ';'
	}
}

func compileLoginCSS(src string) (string, map[string]any) {
	if len(src) > 32768 {
		return "", loginDiag("CustomCSS.Source", "length")
	}
	c := &loginCSSCompiler{src: src}
	_, ok := c.parseRules(0, false, false)
	if !ok {
		if c.diag == nil {
			c.diag = loginDiag("CustomCSS.Source", "syntax")
		}
		return "", c.diag
	}
	return c.out.String(), nil
}

// ---------------------------------------------------------------------------
// Webservice: configtemplate and navigation intent
// ---------------------------------------------------------------------------

func (lp *luckypanelManager) handleConfigTemplate(w http.ResponseWriter, r *http.Request) {
	body, _ := readBodyMap(r)
	if body == nil {
		body = map[string]any{}
	}
	typ := stringField(body, "type")
	switch typ {
	case "local":
		p := stringField(body, "path")
		if strings.TrimSpace(p) == "" {
			writeJSON(w, 200, map[string]any{"msg": "local path not configured", "ret": 2})
			return
		}
		full := filepath.Join(p, "LuckyLightPanel.json")
		b, err := os.ReadFile(full)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 2})
			return
		}
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			writeJSON(w, 200, map[string]any{"msg": "invalid JSON format", "ret": 3})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0, "template": v})
		return
	case "rclone":
		writeJSON(w, 200, map[string]any{"msg": "rclone module not available", "ret": 2})
		return
	case "store":
		key := stringField(body, "storeKey")
		if key == "" {
			writeJSON(w, 200, map[string]any{"msg": "store key not configured", "ret": 2})
			return
		}
		writeJSON(w, 200, map[string]any{"msg": fmt.Sprintf("doesn't match key [%s] item", key), "ret": 2})
		return
	case "http":
		// fall through
	default:
		writeJSON(w, 200, map[string]any{"msg": "http request failed with status: 404", "ret": 2})
		return
	}
	p := strings.TrimSpace(stringField(body, "path"))
	if p == "" {
		writeJSON(w, 200, map[string]any{"msg": "http request failed with status: 404", "ret": 2})
		return
	}
	target := strings.TrimRight(p, "/") + "/LuckyLightPanel.json"
	resp, err := lp.httpClient.Get(target)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 2})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		writeJSON(w, 200, map[string]any{"msg": fmt.Sprintf("http request failed with status: %d", resp.StatusCode), "ret": 2})
		return
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 2})
		return
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		writeJSON(w, 200, map[string]any{"msg": "invalid JSON format", "ret": 3})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "template": v})
}

func (lp *luckypanelManager) handleNavigationIntent(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	trim := bytes.TrimSpace(raw)
	if len(trim) == 0 || bytes.Equal(trim, []byte("null")) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(trim, &body); err != nil || body == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	parentRaw, ok := body["parent"]
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var parent string
	if err := json.Unmarshal(parentRaw, &parent); err != nil || parent == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	payload := map[string]any{"parent": parent}
	if v, exists := body["sub"]; exists {
		var sub string
		if err := json.Unmarshal(v, &sub); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		payload["sub"] = sub
	}
	if v, exists := body["defaultRule"]; exists {
		var def bool
		if err := json.Unmarshal(v, &def); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		payload["defaultRule"] = def
	}
	intent := newLPID()
	lp.mu.Lock()
	lp.state.NavIntents[intent] = payload
	lp.saveStateLocked()
	lp.mu.Unlock()
	writeJSON(w, 200, map[string]any{"intent": intent, "ret": 0})
}

// ---------------------------------------------------------------------------
// Backgrounds
// ---------------------------------------------------------------------------

func (lp *luckypanelManager) bgDir() string {
	return filepath.Join(lp.dataDir, "assets", "backgrounds")
}

func (lp *luckypanelManager) loadBackgroundsLocked() {
	if lp.bgLoaded {
		return
	}
	lp.bgLoaded = true
	lp.bgAssets = []bgAsset{}
	b, err := os.ReadFile(filepath.Join(lp.bgDir(), "index.json"))
	if err != nil {
		return
	}
	var list []bgAsset
	if json.Unmarshal(b, &list) == nil && list != nil {
		lp.bgAssets = list
	}
}

func (lp *luckypanelManager) saveBackgroundIndexLocked() {
	_ = os.MkdirAll(lp.bgDir(), 0o700)
	b, _ := json.Marshal(lp.bgAssets)
	_ = writeFileMode0600(filepath.Join(lp.bgDir(), "index.json"), b)
}

func (lp *luckypanelManager) bgAssetsCopyLocked() []bgAsset {
	out := make([]bgAsset, len(lp.bgAssets))
	copy(out, lp.bgAssets)
	return out
}

func (lp *luckypanelManager) bgIDsLocked() []string {
	out := make([]string, 0, len(lp.bgAssets))
	for _, a := range lp.bgAssets {
		out = append(out, a.ID)
	}
	return out
}

func (lp *luckypanelManager) handleBackgrounds(w http.ResponseWriter, r *http.Request, path string) {
	if path == "/api/backgrounds" {
		if r.Method == http.MethodGet {
			lp.bgMu.Lock()
			lp.loadBackgroundsLocked()
			assets := lp.bgAssetsCopyLocked()
			lp.bgMu.Unlock()
			writeJSON(w, 200, map[string]any{"assets": assets, "ret": 0})
			return
		}
		if r.Method == http.MethodPost {
			lp.handleBackgroundUpload(w, r)
			return
		}
		writePlain(w, 404, "Are you ok？")
		return
	}
	id := strings.TrimPrefix(path, "/api/backgrounds/")
	if strings.Contains(id, "..") || strings.Contains(id, "/") {
		writePlain(w, 404, "Are you ok？")
		return
	}
	id, _ = url.PathUnescape(id)
	if r.Method == http.MethodDelete {
		lp.bgMu.Lock()
		lp.loadBackgroundsLocked()
		found := -1
		for i, a := range lp.bgAssets {
			if a.ID == id {
				found = i
				break
			}
		}
		if found < 0 {
			lp.bgMu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "BackgroundInvalidFile", "ret": 1})
			return
		}
		lp.bgAssets = append(lp.bgAssets[:found], lp.bgAssets[found+1:]...)
		_ = os.Remove(filepath.Join(lp.bgDir(), id))
		_ = os.Remove(filepath.Join(lp.bgDir(), id+".thumb"))
		lp.saveBackgroundIndexLocked()
		assets := lp.bgAssetsCopyLocked()
		ids := lp.bgIDsLocked()
		lp.bgMu.Unlock()
		writeJSON(w, 200, map[string]any{"assets": assets, "availableImageIDs": ids, "ret": 0})
		return
	}
	if r.Method == http.MethodGet {
		wantThumb := r.URL.Query().Get("thumbnail") == "1"
		lp.bgMu.Lock()
		lp.loadBackgroundsLocked()
		exists := false
		for _, a := range lp.bgAssets {
			if a.ID == id {
				exists = true
				break
			}
		}
		lp.bgMu.Unlock()
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		name := id
		ct := "image/png"
		if wantThumb {
			name = id + ".thumb"
			ct = "image/jpeg"
		}
		b, err := os.ReadFile(filepath.Join(lp.bgDir(), name))
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
		return
	}
	writePlain(w, 404, "Are you ok？")
}

func makeBackgroundThumb(img image.Image) ([]byte, error) {
	bounds := img.Bounds()
	w, h := bounds.Dx(), bounds.Dy()
	if w <= 0 || h <= 0 {
		return nil, fmt.Errorf("empty image")
	}
	maxDim := 512
	if w <= maxDim && h <= maxDim {
		var buf bytes.Buffer
		err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 82})
		return buf.Bytes(), err
	}
	scale := float64(maxDim) / float64(w)
	if float64(h)*scale > float64(maxDim) {
		scale = float64(maxDim) / float64(h)
	}
	nw := int(float64(w) * scale)
	nh := int(float64(h) * scale)
	if nw < 1 {
		nw = 1
	}
	if nh < 1 {
		nh = 1
	}
	dst := image.NewRGBA(image.Rect(0, 0, nw, nh))
	for y := 0; y < nh; y++ {
		sy := bounds.Min.Y + y*h/nh
		for x := 0; x < nw; x++ {
			sx := bounds.Min.X + x*w/nw
			dst.Set(x, y, img.At(sx, sy))
		}
	}
	var buf bytes.Buffer
	err := jpeg.Encode(&buf, dst, &jpeg.Options{Quality: 82})
	return buf.Bytes(), err
}

func (lp *luckypanelManager) handleBackgroundUpload(w http.ResponseWriter, r *http.Request) {
	mr, err := r.MultipartReader()
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "BackgroundInvalidFile", "ret": 1})
		return
	}
	const maxBG = 10 << 20
	var data []byte
	var filename string
	found := false
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "BackgroundInvalidFile", "ret": 1})
			return
		}
		if part.FormName() == "file" && !found {
			found = true
			fn := part.FileName()
			if fn != "" {
				filename = filepath.Base(fn)
				if filename == "." || filename == "/" {
					filename = ""
				}
			}
			b, err := io.ReadAll(io.LimitReader(part, maxBG+1))
			if err != nil {
				part.Close()
				writeJSON(w, 200, map[string]any{"msg": "BackgroundInvalidFile", "ret": 1})
				return
			}
			data = b
		}
		part.Close()
	}
	if !found {
		writeJSON(w, 200, map[string]any{"msg": "BackgroundInvalidFile", "ret": 1})
		return
	}
	if len(data) == 0 || len(data) > maxBG {
		writeJSON(w, 200, map[string]any{"msg": "BackgroundFileTooLarge", "ret": 1})
		return
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		writeJSON(w, 200, map[string]any{"msg": "BackgroundInvalidFile", "ret": 1})
		return
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "BackgroundInvalidFile", "ret": 1})
		return
	}
	sum := sha256.Sum256(data)
	id := hex.EncodeToString(sum[:]) + ".png"

	lp.bgMu.Lock()
	defer lp.bgMu.Unlock()
	lp.loadBackgroundsLocked()
	for _, a := range lp.bgAssets {
		if a.ID == id {
			writeJSON(w, 200, map[string]any{"asset": a, "ret": 0})
			return
		}
	}
	if filename == "" {
		filename = "background.png"
	}
	_ = os.MkdirAll(lp.bgDir(), 0o700)
	if err := writeFileMode0600(filepath.Join(lp.bgDir(), id), data); err != nil {
		writeJSON(w, 200, map[string]any{"msg": "BackgroundInvalidFile", "ret": 1})
		return
	}
	thumb, terr := makeBackgroundThumb(img)
	if terr == nil {
		_ = writeFileMode0600(filepath.Join(lp.bgDir(), id+".thumb"), thumb)
	}
	asset := bgAsset{ID: id, Name: filename, Size: int64(len(data)), Width: cfg.Width, Height: cfg.Height}
	lp.bgAssets = append(lp.bgAssets, asset)
	lp.saveBackgroundIndexLocked()
	writeJSON(w, 200, map[string]any{"asset": asset, "ret": 0})
}

// ---------------------------------------------------------------------------
// Lightpanel v1 constants / envelope helpers
// ---------------------------------------------------------------------------

func (lp *luckypanelManager) writeLPError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": code}, "requestId": newLPID()})
}

func (lp *luckypanelManager) writeLPData(w http.ResponseWriter, status int, data any) {
	writeJSON(w, status, map[string]any{"data": data, "requestId": newLPID()})
}

func validCIDRList(raw any) ([]string, bool) {
	if raw == nil {
		return nil, true
	}
	arr, ok := raw.([]any)
	if !ok {
		if ss, ok := raw.([]string); ok {
			out := make([]string, len(ss))
			copy(out, ss)
			for _, s := range out {
				if _, _, err := net.ParseCIDR(s); err != nil || !strings.Contains(s, "/") {
					return nil, false
				}
			}
			return out, true
		}
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		s, ok := it.(string)
		if !ok {
			return nil, false
		}
		if _, _, err := net.ParseCIDR(s); err != nil || !strings.Contains(s, "/") {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func (lp *luckypanelManager) settingsDataLocked() map[string]any {
	s := lp.state.Settings
	caps := map[string]any{
		"cloudflared": false, "cron": true, "docker": false, "eventcenter": true, "frp": false,
		"history": true, "iconlib": true, "logscenter": true, "portforward": true, "rclone": false,
		"storagemanagement": true, "stun": true, "web": true, "wol": true,
	}
	var network any
	if s.Network != nil {
		network = map[string]any{"prefixes": s.Network.Prefixes, "trustedProxies": s.Network.TrustedProxies}
	}
	refs := []any{}
	if s.References != nil {
		refs = make([]any, 0, len(s.References))
		for _, r := range s.References {
			refs = append(refs, deepCopyAny(r))
		}
	}
	status := []any{}
	if s.ReferenceStatus != nil {
		status = make([]any, 0, len(s.ReferenceStatus))
		for _, st := range s.ReferenceStatus {
			status = append(status, deepCopyAny(st))
		}
	}
	history := s.HistoryStatus
	if history == nil {
		history = map[string]any{"cleaning": false, "releasedBytes": 0}
	}
	return map[string]any{
		"revision":        s.Revision,
		"capabilities":    caps,
		"network":         network,
		"listener":        map[string]any{"address": s.Listener.Address, "tls": s.Listener.TLS},
		"listening":       map[string]any{"address": s.Listening.Address, "tls": s.Listening.TLS},
		"retention":       map[string]any{"maxBytes": s.Retention.MaxBytes, "rawDays": s.Retention.RawDays, "hourlyDays": s.Retention.HourlyDays, "dailyDays": s.Retention.DailyDays, "processDays": s.Retention.ProcessDays},
		"references":      refs,
		"referenceStatus": status,
		"historyStatus":   deepCopyAny(history),
		"usedBytes":       lp.state.UsedBytes,
	}
}

func validateLPRetention(v any) (lpRetention, bool) {
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return lpRetention{}, false
	}
	maxBytes, ok := asInt64(m["maxBytes"])
	if !ok || maxBytes < 8388608 {
		return lpRetention{}, false
	}
	rawDays, ok := asInt(m["rawDays"])
	if !ok || rawDays < 1 {
		return lpRetention{}, false
	}
	hourlyDays, ok := asInt(m["hourlyDays"])
	if !ok || hourlyDays < 1 {
		return lpRetention{}, false
	}
	dailyDays, ok := asInt(m["dailyDays"])
	if !ok || dailyDays < 1 {
		return lpRetention{}, false
	}
	processDays, ok := asInt(m["processDays"])
	if !ok || processDays < 1 {
		return lpRetention{}, false
	}
	return lpRetention{MaxBytes: maxBytes, RawDays: rawDays, HourlyDays: hourlyDays, DailyDays: dailyDays, ProcessDays: processDays}, true
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case float64:
		if n != float64(int64(n)) {
			return 0, false
		}
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return i, true
	default:
		return 0, false
	}
}

func validateLPListener(v any) (lpListener, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return lpListener{}, false
	}
	var out lpListener
	if av, exists := m["address"]; exists && av != nil {
		s, ok := av.(string)
		if !ok {
			return lpListener{}, false
		}
		s = strings.TrimSpace(s)
		if s != "" {
			host, portStr, err := net.SplitHostPort(s)
			if err != nil || host == "" {
				return lpListener{}, false
			}
			p, err := strconv.Atoi(portStr)
			if err != nil || p < 1 || p > 65535 {
				return lpListener{}, false
			}
		}
		out.Address = s
	}
	if tv, exists := m["tls"]; exists && tv != nil {
		b, ok := tv.(bool)
		if !ok {
			return lpListener{}, false
		}
		out.TLS = b
	}
	return out, true
}

func validateLPReferences(v any) ([]map[string]any, []map[string]any, bool) {
	if v == nil {
		return nil, []map[string]any{}, true
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, nil, false
	}
	if len(arr) > 2 {
		return nil, nil, false
	}
	out := make([]map[string]any, 0, len(arr))
	status := make([]map[string]any, 0, len(arr))
	seen := map[string]bool{}
	for _, it := range arr {
		m, ok := it.(map[string]any)
		if !ok {
			return nil, nil, false
		}
		label, _ := m["label"].(string)
		rawURL, _ := m["url"].(string)
		label = strings.TrimSpace(label)
		rawURL = strings.TrimSpace(rawURL)
		if label == "" || rawURL == "" {
			return nil, nil, false
		}
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, nil, false
		}
		if seen[rawURL] {
			return nil, nil, false
		}
		seen[rawURL] = true
		out = append(out, map[string]any{"label": label, "url": rawURL})
		status = append(status, map[string]any{"reachable": false})
	}
	return out, status, true
}

func (lp *luckypanelManager) handleLightPanel(w http.ResponseWriter, r *http.Request, path string) {
	rest := strings.TrimPrefix(path, "/api/lightpanel/v1")
	if rest == "" {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	if !strings.HasPrefix(rest, "/") {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	rawParts := strings.Split(strings.Trim(rest, "/"), "/")
	parts := make([]string, len(rawParts))
	for i, p := range rawParts {
		dec, err := url.PathUnescape(p)
		if err != nil {
			dec = p
		}
		parts[i] = dec
	}
	if len(parts) == 1 && parts[0] == "settings" {
		lp.handleLPSettings(w, r)
		return
	}
	if len(parts) == 1 && parts[0] == "listener" {
		lp.handleLPListener(w, r)
		return
	}
	if len(parts) == 3 && parts[0] == "network" && parts[1] == "references" && parts[2] == "check" {
		lp.handleLPReferenceCheck(w, r)
		return
	}
	if len(parts) >= 2 && parts[0] == "monitor-library" {
		lp.handleLPMonitorLibrary(w, r, parts)
		return
	}
	if len(parts) >= 1 && parts[0] == "candidates" && len(parts) == 1 {
		lp.handleLPCandidates(w, r, "")
		return
	}
	if len(parts) >= 1 && parts[0] == "panels" {
		lp.handleLPPanels(w, r, parts)
		return
	}
	writePlain(w, 404, "404 page not found\n")
}

func (lp *luckypanelManager) handleLPSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		lp.mu.Lock()
		data := lp.settingsDataLocked()
		lp.mu.Unlock()
		lp.writeLPData(w, 200, data)
		return
	}
	if r.Method != http.MethodPut {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	body, err := readBodyMap(r)
	if err != nil {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	lp.mu.Lock()
	defer lp.mu.Unlock()
	rev := stringField(body, "expectedRevision")
	if rev == "" || rev != lp.state.Settings.Revision {
		lp.writeLPError(w, 409, "revisionConflict")
		return
	}
	retention, ok := validateLPRetention(body["retention"])
	if !ok {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	net := &lpNetwork{}
	if nv, exists := body["network"]; exists {
		if nv != nil {
			nm, ok := nv.(map[string]any)
			if !ok {
				lp.writeLPError(w, 400, "invalidRequest")
				return
			}
			prefixes, ok := validCIDRList(nm["prefixes"])
			if !ok {
				lp.writeLPError(w, 400, "invalidRequest")
				return
			}
			proxies, ok := validCIDRList(nm["trustedProxies"])
			if !ok {
				lp.writeLPError(w, 400, "invalidRequest")
				return
			}
			net.Prefixes = prefixes
			net.TrustedProxies = proxies
		}
	}
	refs := []map[string]any(nil)
	refStatus := []map[string]any{}
	if rv, exists := body["references"]; exists {
		r2, s2, ok := validateLPReferences(rv)
		if !ok {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		refs = r2
		refStatus = s2
	}
	listener := lp.state.Settings.Listener
	if lv, exists := body["listener"]; exists {
		ll, ok := validateLPListener(lv)
		if !ok {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		listener = ll
	}
	lp.state.Settings = lpSettings{
		Revision:        newLPID(),
		Network:         net,
		Listener:        listener,
		Listening:       lp.state.Settings.Listening,
		Retention:       retention,
		References:      refs,
		ReferenceStatus: refStatus,
		HistoryStatus:   map[string]any{"cleaning": false, "releasedBytes": 0},
	}
	lp.state.UsedBytes = 1917
	lp.saveStateLocked()
	data := lp.settingsDataLocked()
	lp.writeLPData(w, 200, data)
}

func (lp *luckypanelManager) handleLPListener(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed\n")
		return
	}
	body, err := readBodyMap(r)
	if err != nil {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	lp.mu.Lock()
	defer lp.mu.Unlock()
	rev := stringField(body, "expectedRevision")
	if rev == "" || rev != lp.state.Settings.Revision {
		lp.writeLPError(w, 409, "revisionConflict")
		return
	}
	ll, ok := validateLPListener(body["listener"])
	if !ok {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	lp.state.Settings.Listener = ll
	lp.state.Settings.Revision = newLPID()
	lp.state.UsedBytes = 1917
	lp.saveStateLocked()
	data := lp.settingsDataLocked()
	lp.writeLPData(w, 200, data)
}

func (lp *luckypanelManager) handleLPReferenceCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	lp.mu.Lock()
	if len(lp.state.Settings.References) == 0 {
		lp.mu.Unlock()
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	refs := make([]map[string]any, len(lp.state.Settings.References))
	for i, ref := range lp.state.Settings.References {
		refs[i] = deepCopyMap(ref)
	}
	lp.mu.Unlock()
	client := &http.Client{Timeout: 4 * time.Second}
	now := time.Now().UnixMilli()
	statuses := make([]map[string]any, len(refs))
	for i, ref := range refs {
		u := asString(ref["url"], "")
		reachable := false
		if u != "" {
			resp, err := client.Get(u)
			if err == nil {
				reachable = true
				_ = resp.Body.Close()
			}
		}
		if reachable {
			statuses[i] = map[string]any{"reachable": true, "checkedAt": now, "lastSuccess": now}
		} else {
			statuses[i] = map[string]any{"reachable": false, "checkedAt": now, "lastFailure": now}
		}
	}
	lp.mu.Lock()
	lp.state.Settings.ReferenceStatus = statuses
	lp.saveStateLocked()
	lp.mu.Unlock()
	lp.writeLPData(w, 200, statuses)
}

// ---------------------------------------------------------------------------
// Monitor library
// ---------------------------------------------------------------------------

func lpMonitorTypes() []map[string]any {
	return []map[string]any{
		{"kind": "serverReachability", "title": "服务器可达性"},
		{"kind": "http", "title": "网站与 API"},
		{"kind": "tcp", "title": "TCP 端口"},
		{"kind": "icmp", "title": "ICMP 网络时延"},
		{"kind": "dns", "title": "DNS 解析"},
		{"kind": "tls", "title": "TLS 证书"},
		{"kind": "sshService", "title": "SSH 服务"},
		{"kind": "host", "title": "主机资源"},
		{"kind": "webTraffic", "title": "Web 流量"},
		{"kind": "forwarding", "title": "端口转发"},
		{"kind": "stunEndpoint", "title": "STUN 穿透"},
		{"kind": "serviceState", "title": "模块资源状态"},
		{"kind": "heartbeat", "title": "任务心跳"},
		{"kind": "logCount", "title": "日志计数"},
	}
}

func monitorLatestDefault() map[string]any {
	return map[string]any{"time": 0, "state": "unknown", "reason": "awaitingObservation"}
}

func validMonitorHTTPURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func buildLPMonitor(body map[string]any, id, revision string, existing map[string]any) (map[string]any, bool) {
	title, _ := body["title"].(string)
	title = strings.TrimSpace(title)
	if title == "" {
		return nil, false
	}
	kind, _ := body["kind"].(string)
	allowed := map[string]bool{"http": true, "tcp": true, "icmp": true, "dns": true, "tls": true, "host": true}
	if !allowed[kind] {
		return nil, false
	}
	if existing != nil {
		if ek, _ := existing["kind"].(string); ek != kind {
			return nil, false
		}
	}
	period, ok := asInt(body["periodSeconds"])
	if !ok || period < 1 {
		return nil, false
	}
	timeout, ok := asInt(body["timeoutSeconds"])
	if !ok || timeout < 1 {
		return nil, false
	}
	enabled := false
	if ev, exists := body["enabled"]; exists {
		b, ok := ev.(bool)
		if !ok {
			return nil, false
		}
		enabled = b
	}
	collectProcesses := false
	if cv, exists := body["collectProcesses"]; exists && cv != nil {
		b, ok := cv.(bool)
		if !ok {
			return nil, false
		}
		collectProcesses = b
	}
	credConfigured := false
	if existing != nil {
		credConfigured = asBool(existing["credentialsConfigured"], false)
	}
	for _, ck := range []string{"secret", "password", "token", "credential", "privateKey"} {
		if sv, exists := body[ck]; exists {
			if s, ok := sv.(string); ok && s != "" {
				credConfigured = true
			}
		}
	}
	if rc, exists := body["rotateCredential"]; exists {
		if b, ok := rc.(bool); ok && b {
			credConfigured = true
		}
	}
	m := map[string]any{
		"id": id, "revision": revision, "title": title, "kind": kind, "enabled": enabled,
		"periodSeconds": period, "timeoutSeconds": timeout,
	}
	switch kind {
	case "http":
		target, _ := body["target"].(string)
		if !validMonitorHTTPURL(target) {
			return nil, false
		}
		expected, ok := asInt(body["expectedStatus"])
		if !ok || expected < 100 || expected > 599 {
			return nil, false
		}
		m["target"] = target
		if p, ok := asInt(body["port"]); ok && p > 0 {
			if p > 65535 {
				return nil, false
			}
			m["port"] = p
		}
		if ex, ok := body["expect"].(string); ok && ex != "" {
			m["expect"] = ex
		}
		m["expectedStatus"] = expected
	case "tcp", "tls":
		target, _ := body["target"].(string)
		target = strings.TrimSpace(target)
		if target == "" {
			return nil, false
		}
		port, ok := asInt(body["port"])
		if !ok || port < 1 || port > 65535 {
			if kind == "tls" && !ok {
				port = 443
			} else {
				return nil, false
			}
		}
		m["target"] = target
		m["port"] = port
	case "icmp":
		target, _ := body["target"].(string)
		target = strings.TrimSpace(target)
		if target == "" {
			return nil, false
		}
		m["target"] = target
	case "dns":
		dnsName, _ := body["dnsName"].(string)
		dnsName = strings.TrimSpace(dnsName)
		if dnsName == "" {
			return nil, false
		}
		m["dnsName"] = dnsName
	case "host":
		scope, _ := body["scope"].(string)
		scope = strings.TrimSpace(scope)
		if scope == "" {
			scope = "local"
		}
		if scope != "local" {
			return nil, false
		}
		m["scope"] = scope
	}
	m["credentialsConfigured"] = credConfigured
	m["collectProcesses"] = collectProcesses
	latest := monitorLatestDefault()
	if existing != nil {
		if lv, ok := existing["latest"].(map[string]any); ok {
			latest = deepCopyMap(lv)
		}
	}
	m["latest"] = latest
	return m, true
}

func (lp *luckypanelManager) handleLPMonitorLibrary(w http.ResponseWriter, r *http.Request, parts []string) {
	if len(parts) == 2 && parts[1] == "types" {
		if r.Method != http.MethodGet {
			writePlain(w, 404, "404 page not found\n")
			return
		}
		lp.writeLPData(w, 200, lpMonitorTypes())
		return
	}
	if len(parts) < 2 || parts[1] != "definitions" {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	if len(parts) == 2 {
		if r.Method == http.MethodGet {
			lp.mu.Lock()
			list := make([]any, 0, len(lp.state.MonitorOrder))
			for _, id := range lp.state.MonitorOrder {
				if m, ok := lp.state.Monitors[id]; ok {
					list = append(list, deepCopyMap(m))
				}
			}
			lp.mu.Unlock()
			lp.writeLPData(w, 200, list)
			return
		}
		if r.Method == http.MethodPost {
			body, err := readBodyMap(r)
			if err != nil {
				lp.writeLPError(w, 400, "invalidRequest")
				return
			}
			id := newLPID()
			rev := newLPID()
			m, ok := buildLPMonitor(body, id, rev, nil)
			if !ok {
				lp.writeLPError(w, 400, "invalidRequest")
				return
			}
			lp.mu.Lock()
			lp.state.Monitors[id] = m
			lp.state.MonitorOrder = append(lp.state.MonitorOrder, id)
			lp.saveStateLocked()
			lp.mu.Unlock()
			lp.writeLPData(w, 201, map[string]any{"monitor": m})
			return
		}
		writePlain(w, 404, "404 page not found\n")
		return
	}
	id := parts[2]
	if len(parts) == 4 && parts[3] == "history" {
		if r.Method != http.MethodGet {
			writePlain(w, 404, "404 page not found\n")
			return
		}
		lp.mu.Lock()
		_, exists := lp.state.Monitors[id]
		lp.mu.Unlock()
		if !exists {
			lp.writeLPError(w, 404, "resourceNotFound")
			return
		}
		from := time.Now().Add(-24 * time.Hour).UnixMilli()
		if f, err := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64); err == nil {
			from = f
		}
		now := time.Now().UnixMilli()
		step := int64(3600000)
		points := []any{}
		if from > now {
			from = now - step
		}
		for t := from; t <= now; t += step {
			points = append(points, map[string]any{"time": t, "windowMs": 3600000, "state": "unknown"})
		}
		if len(points) == 0 {
			points = append(points, map[string]any{"time": now, "windowMs": 3600000, "state": "unknown"})
		}
		lp.writeLPData(w, 200, points)
		return
	}
	if len(parts) != 3 {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	switch r.Method {
	case http.MethodGet:
		lp.mu.Lock()
		m, exists := lp.state.Monitors[id]
		var copyM map[string]any
		if exists {
			copyM = deepCopyMap(m)
		}
		lp.mu.Unlock()
		if !exists {
			lp.writeLPError(w, 404, "resourceNotFound")
			return
		}
		lp.writeLPData(w, 200, map[string]any{"monitor": copyM})
	case http.MethodPut:
		body, err := readBodyMap(r)
		if err != nil {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		lp.mu.Lock()
		defer lp.mu.Unlock()
		existing, exists := lp.state.Monitors[id]
		if !exists {
			lp.writeLPError(w, 404, "resourceNotFound")
			return
		}
		rev := stringField(body, "expectedRevision")
		if rev == "" || rev != asString(existing["revision"], "") {
			lp.writeLPError(w, 409, "revisionConflict")
			return
		}
		next, ok := buildLPMonitor(body, id, newLPID(), existing)
		if !ok {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		lp.state.Monitors[id] = next
		lp.saveStateLocked()
		lp.writeLPData(w, 200, map[string]any{"monitor": next})
	case http.MethodDelete:
		lp.mu.Lock()
		defer lp.mu.Unlock()
		existing, exists := lp.state.Monitors[id]
		if !exists {
			lp.writeLPError(w, 404, "resourceNotFound")
			return
		}
		rev := r.URL.Query().Get("expectedRevision")
		if rev == "" || rev != asString(existing["revision"], "") {
			lp.writeLPError(w, 409, "revisionConflict")
			return
		}
		delete(lp.state.Monitors, id)
		nextOrder := make([]string, 0, len(lp.state.MonitorOrder))
		for _, x := range lp.state.MonitorOrder {
			if x != id {
				nextOrder = append(nextOrder, x)
			}
		}
		lp.state.MonitorOrder = nextOrder
		lp.saveStateLocked()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusNoContent)
	default:
		writePlain(w, 404, "404 page not found\n")
	}
}

// ---------------------------------------------------------------------------
// Panels
// ---------------------------------------------------------------------------

func lpDefaultLayout(title, kind string) map[string]any {
	return map[string]any{
		"id":            newLPID(),
		"title":         title,
		"target":        map[string]any{"kind": kind},
		"disabledPages": nil,
		"frontend":      map[string]any{"appearance": map[string]any{}},
		"navigation":    nil,
		"monitorGroups": nil,
		"serviceGroups": nil,
		"files": map[string]any{
			"published": map[string]any{"mode": "", "entries": nil},
			"workspace": map[string]any{"mode": "", "entries": nil},
			"actions":   nil,
		},
	}
}

func newLPPanelDraft(title string) map[string]any {
	return map[string]any{
		"autoIcons":         true,
		"title":             title,
		"features":          []any{"navigation"},
		"anonymousFeatures": []any{},
		"audienceRefs":      nil,
		"groupPriority":     nil,
		"frontend":          map[string]any{"package": "default", "appearance": map[string]any{}},
		"userFrontends":     map[string]any{},
		"layouts":           []any{lpDefaultLayout("匿名访客", "anonymous"), lpDefaultLayout("登录默认", "signedInDefault")},
		"monitors":          map[string]any{},
		"services":          map[string]any{},
	}
}

var lpDraftAllowedKeys = map[string]bool{
	"autoIcons": true, "title": true, "features": true, "anonymousFeatures": true,
	"audienceRefs": true, "groupPriority": true, "frontend": true, "userFrontends": true,
	"layouts": true, "monitors": true, "services": true,
}

func validateLPPanelDraft(draft map[string]any) bool {
	if draft == nil {
		return false
	}
	for k := range draft {
		if !lpDraftAllowedKeys[k] {
			return false
		}
	}
	title, ok := draft["title"].(string)
	if !ok || strings.TrimSpace(title) == "" {
		return false
	}
	if v, exists := draft["autoIcons"]; exists {
		if _, ok := v.(bool); !ok {
			return false
		}
	}
	for _, k := range []string{"features", "anonymousFeatures"} {
		if v, exists := draft[k]; exists && v != nil {
			if _, ok := v.([]any); !ok {
				return false
			}
		}
	}
	if v, exists := draft["layouts"]; exists && v != nil {
		if _, ok := v.([]any); !ok {
			return false
		}
	}
	for _, k := range []string{"monitors", "services", "frontend", "userFrontends"} {
		if v, exists := draft[k]; exists && v != nil {
			if _, ok := v.(map[string]any); !ok {
				return false
			}
		}
	}
	return true
}

func (lp *luckypanelManager) panelData(p *lpPanel) map[string]any {
	return map[string]any{
		"panelId":           p.PanelID,
		"draftRevision":     p.DraftRevision,
		"publishedRevision": p.PublishedRevision,
		"draft":             deepCopyMap(p.Draft),
	}
}

func (lp *luckypanelManager) panelSummary(p *lpPanel) map[string]any {
	title := ""
	if p.Draft != nil {
		title, _ = p.Draft["title"].(string)
	}
	return map[string]any{
		"panelId":           p.PanelID,
		"title":             title,
		"draftRevision":     p.DraftRevision,
		"publishedRevision": p.PublishedRevision,
	}
}

func (lp *luckypanelManager) findPanelLocked(pid string) *lpPanel {
	if p, ok := lp.state.Panels[pid]; ok {
		return p
	}
	return nil
}

func (lp *luckypanelManager) defaultFrontendManifest() map[string]any {
	b, err := embeddedData.ReadFile("data/luckypanel_frontends.json")
	if err == nil {
		var list []struct {
			ID       string         `json:"id"`
			Manifest map[string]any `json:"manifest"`
		}
		if json.Unmarshal(b, &list) == nil && len(list) > 0 && list[0].Manifest != nil {
			return deepCopyMap(list[0].Manifest)
		}
	}
	return map[string]any{"name": "LuckyPanel 默认主题", "version": "1.0.0", "apiVersion": "v1"}
}

func (lp *luckypanelManager) handleLPPanels(w http.ResponseWriter, r *http.Request, parts []string) {
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			lp.mu.Lock()
			list := make([]any, 0, len(lp.state.PanelOrder))
			for _, pid := range lp.state.PanelOrder {
				if p := lp.state.Panels[pid]; p != nil {
					list = append(list, lp.panelSummary(p))
				}
			}
			lp.mu.Unlock()
			lp.writeLPData(w, 200, list)
		case http.MethodPost:
			body, err := readBodyMap(r)
			if err != nil {
				lp.writeLPError(w, 400, "invalidRequest")
				return
			}
			for k := range body {
				if k != "title" {
					lp.writeLPError(w, 400, "invalidRequest")
					return
				}
			}
			title, _ := body["title"].(string)
			if strings.TrimSpace(title) == "" {
				lp.writeLPError(w, 400, "invalidRequest")
				return
			}
			pid := newLPID()
			p := &lpPanel{
				PanelID:       pid,
				DraftRevision: newLPID(),
				Draft:         newLPPanelDraft(title),
				Images:        []lpImage{},
				Bindings:      []map[string]any{},
				Frontends:     []lpCustomFrontend{},
			}
			lp.mu.Lock()
			lp.state.Panels[pid] = p
			lp.state.PanelOrder = append(lp.state.PanelOrder, pid)
			lp.saveStateLocked()
			data := lp.panelData(p)
			lp.mu.Unlock()
			lp.writeLPData(w, 201, data)
		default:
			writePlain(w, 404, "404 page not found\n")
		}
		return
	}
	pid := parts[1]
	// Route existence checks happen before panel lookups for unknown paths.
	if len(parts) == 2 {
		switch r.Method {
		case http.MethodGet:
			lp.mu.Lock()
			p := lp.findPanelLocked(pid)
			if p == nil {
				lp.mu.Unlock()
				lp.writeLPError(w, 404, "resourceNotFound")
				return
			}
			data := lp.panelData(p)
			lp.mu.Unlock()
			lp.writeLPData(w, 200, data)
		case http.MethodPut:
			body, err := readBodyMap(r)
			if err != nil {
				lp.writeLPError(w, 400, "invalidRequest")
				return
			}
			lp.mu.Lock()
			defer lp.mu.Unlock()
			p := lp.findPanelLocked(pid)
			if p == nil {
				lp.writeLPError(w, 404, "resourceNotFound")
				return
			}
			rev := stringField(body, "expectedRevision")
			if rev == "" || rev != p.DraftRevision {
				lp.writeLPError(w, 409, "revisionConflict")
				return
			}
			draftRaw, exists := body["draft"]
			draft, ok := draftRaw.(map[string]any)
			if !exists || !ok || !validateLPPanelDraft(draft) {
				lp.writeLPError(w, 400, "invalidRequest")
				return
			}
			p.Draft = deepCopyMap(draft)
			p.DraftRevision = newLPID()
			lp.saveStateLocked()
			data := lp.panelData(p)
			lp.writeLPData(w, 200, data)
		case http.MethodDelete:
			lp.mu.Lock()
			defer lp.mu.Unlock()
			p := lp.findPanelLocked(pid)
			if p == nil {
				lp.writeLPError(w, 404, "resourceNotFound")
				return
			}
			rev := r.URL.Query().Get("expectedRevision")
			if rev == "" || rev != p.DraftRevision {
				lp.writeLPError(w, 409, "revisionConflict")
				return
			}
			delete(lp.state.Panels, pid)
			nextOrder := make([]string, 0, len(lp.state.PanelOrder))
			for _, id := range lp.state.PanelOrder {
				if id != pid {
					nextOrder = append(nextOrder, id)
				}
			}
			lp.state.PanelOrder = nextOrder
			lp.saveStateLocked()
			_ = os.RemoveAll(filepath.Join(lp.dataDir, "lightpaneldb", "images", pid))
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusNoContent)
		default:
			writePlain(w, 404, "404 page not found\n")
		}
		return
	}

	// Known subresource routes.
	sub := parts[2]
	switch {
	case len(parts) == 3 && sub == "release":
		if r.Method != http.MethodPost {
			writePlain(w, 404, "404 page not found\n")
			return
		}
		body, err := readBodyMap(r)
		if err != nil {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		lp.mu.Lock()
		defer lp.mu.Unlock()
		p := lp.findPanelLocked(pid)
		if p == nil {
			lp.writeLPError(w, 404, "resourceNotFound")
			return
		}
		rev := stringField(body, "expectedRevision")
		if rev == "" || rev != p.DraftRevision {
			lp.writeLPError(w, 409, "revisionConflict")
			return
		}
		if val, exists := body["expectedPublishedRevision"]; exists {
			s, ok := val.(string)
			if !ok || s != p.PublishedRevision {
				lp.writeLPError(w, 409, "revisionConflict")
				return
			}
		}
		p.PublishedRevision = p.DraftRevision
		lp.saveStateLocked()
		data := lp.panelData(p)
		lp.writeLPData(w, 200, data)
		return
	case len(parts) == 3 && sub == "candidates":
		if r.Method != http.MethodGet {
			writePlain(w, 404, "404 page not found\n")
			return
		}
		lp.handleLPCandidates(w, r, pid)
		return
	case len(parts) == 3 && sub == "bindings":
		lp.handleLPBindings(w, r, pid)
		return
	case len(parts) == 5 && sub == "bindings" && parts[4] == "metric-fields":
		lp.handleLPMetricFields(w, r, pid, parts[3])
		return
	case len(parts) == 3 && sub == "frontends":
		lp.handleLPFrontends(w, r, pid)
		return
	case len(parts) == 5 && sub == "frontends" && parts[4] == "download":
		lp.handleLPFrontendDownload(w, r, pid, parts[3])
		return
	case len(parts) == 3 && sub == "images":
		lp.handleLPImagesList(w, r, pid)
		return
	case len(parts) == 4 && sub == "images" && parts[3] == "uploads":
		lp.handleLPImageUpload(w, r, pid)
		return
	case len(parts) == 4 && sub == "images" && parts[3] == "links":
		lp.handleLPImageLink(w, r, pid)
		return
	case len(parts) == 5 && sub == "images" && parts[4] == "content":
		lp.handleLPImageContent(w, r, pid, parts[3])
		return
	case len(parts) == 5 && sub == "images" && parts[4] == "localize":
		lp.handleLPImageLocalize(w, r, pid, parts[3])
		return
	case len(parts) == 3 && sub == "mounts":
		lp.handleLPMounts(w, r, pid)
		return
	case len(parts) == 3 && sub == "previews":
		lp.handleLPPreviews(w, r, pid)
		return
	case len(parts) == 4 && sub == "navigation" && parts[3] == "import":
		lp.handleLPNavigationImport(w, r, pid)
		return
	default:
		writePlain(w, 404, "404 page not found\n")
	}
}

func (lp *luckypanelManager) handleLPCandidates(w http.ResponseWriter, r *http.Request, pid string) {
	if r.Method != http.MethodGet {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	if pid != "" {
		lp.mu.Lock()
		exists := lp.findPanelLocked(pid) != nil
		lp.mu.Unlock()
		if !exists {
			lp.writeLPError(w, 404, "resourceNotFound")
			return
		}
	}
	kind := r.URL.Query().Get("kind")
	if kind != "webNavigation" && kind != "user" && kind != "group" && kind != "mount" {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	intent := r.URL.Query().Get("intent")
	if intent != "" {
		if kind != "webNavigation" {
			lp.writeLPError(w, 404, "resourceNotFound")
			return
		}
		lp.mu.Lock()
		_, ok := lp.state.NavIntents[intent]
		lp.mu.Unlock()
		if !ok {
			lp.writeLPError(w, 404, "resourceNotFound")
			return
		}
	}
	lp.writeLPData(w, 200, []any{})
}

func (lp *luckypanelManager) handleLPBindings(w http.ResponseWriter, r *http.Request, pid string) {
	switch r.Method {
	case http.MethodGet:
		lp.mu.Lock()
		p := lp.findPanelLocked(pid)
		if p == nil {
			lp.mu.Unlock()
			lp.writeLPError(w, 404, "resourceNotFound")
			return
		}
		list := make([]any, 0, len(p.Bindings))
		for _, b := range p.Bindings {
			list = append(list, deepCopyMap(b))
		}
		lp.mu.Unlock()
		lp.writeLPData(w, 200, list)
	case http.MethodPost:
		body, err := readBodyMap(r)
		if err != nil {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		lp.mu.Lock()
		exists := lp.findPanelLocked(pid) != nil
		lp.mu.Unlock()
		if !exists {
			lp.writeLPError(w, 404, "resourceNotFound")
			return
		}
		if ref, _ := body["candidateRef"].(string); ref != "" {
			lp.writeLPError(w, 404, "resourceNotFound")
			return
		}
		lp.writeLPError(w, 400, "invalidRequest")
	default:
		writePlain(w, 404, "404 page not found\n")
	}
}

func (lp *luckypanelManager) handleLPMetricFields(w http.ResponseWriter, r *http.Request, pid, bindingRef string) {
	if r.Method != http.MethodGet {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	lp.mu.Lock()
	p := lp.findPanelLocked(pid)
	found := false
	if p != nil {
		for _, b := range p.Bindings {
			if asString(b["bindingRef"], "") == bindingRef {
				found = true
				break
			}
		}
	}
	lp.mu.Unlock()
	if p == nil || !found {
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	lp.writeLPData(w, 200, []any{})
}

func (lp *luckypanelManager) handleLPFrontends(w http.ResponseWriter, r *http.Request, pid string) {
	switch r.Method {
	case http.MethodGet:
		lp.mu.Lock()
		p := lp.findPanelLocked(pid)
		if p == nil {
			lp.mu.Unlock()
			lp.writeLPError(w, 404, "resourceNotFound")
			return
		}
		list := []any{map[string]any{"id": "default", "manifest": lp.defaultFrontendManifest()}}
		for _, f := range p.Frontends {
			list = append(list, map[string]any{"id": f.ID, "manifest": deepCopyMap(f.Manifest)})
		}
		lp.mu.Unlock()
		lp.writeLPData(w, 200, list)
	case http.MethodPost:
		lp.mu.Lock()
		exists := lp.findPanelLocked(pid) != nil
		lp.mu.Unlock()
		if !exists {
			lp.writeLPError(w, 404, "resourceNotFound")
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, 20<<20))
		if err != nil || len(data) == 0 {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		var manifest map[string]any
		for _, f := range zr.File {
			if f.Name == "manifest.json" || strings.HasSuffix(f.Name, "/manifest.json") {
				rc, err := f.Open()
				if err != nil {
					continue
				}
				b, _ := io.ReadAll(io.LimitReader(rc, 1<<20))
				_ = rc.Close()
				var m map[string]any
				if json.Unmarshal(b, &m) == nil && m != nil {
					manifest = m
					if f.Name == "manifest.json" {
						break
					}
				}
			}
		}
		if manifest == nil {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		name, _ := manifest["name"].(string)
		version, _ := manifest["version"].(string)
		themeAPI, _ := manifest["themeApiVersion"].(string)
		stylesheet, _ := manifest["stylesheet"].(string)
		if strings.TrimSpace(name) == "" || strings.TrimSpace(version) == "" ||
			strings.TrimSpace(themeAPI) == "" || strings.TrimSpace(stylesheet) == "" {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		if dm := lp.defaultFrontendManifest(); dm != nil {
			dn, _ := dm["name"].(string)
			dv, _ := dm["version"].(string)
			if dn != "" && dn == strings.TrimSpace(name) && dv != "" && dv == strings.TrimSpace(version) {
				manifest = dm
			}
		}
		fid := newLPID()
		fdir := filepath.Join(lp.dataDir, "lightpaneldb", "frontends")
		_ = os.MkdirAll(fdir, 0o700)
		if err := writeFileMode0600(filepath.Join(fdir, fid+".zip"), data); err != nil {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		lp.mu.Lock()
		defer lp.mu.Unlock()
		p := lp.findPanelLocked(pid)
		if p == nil {
			lp.writeLPError(w, 404, "resourceNotFound")
			return
		}
		replaced := false
		for i := range p.Frontends {
			if p.Frontends[i].ID == fid {
				p.Frontends[i].Manifest = manifest
				replaced = true
				break
			}
		}
		if !replaced {
			p.Frontends = append(p.Frontends, lpCustomFrontend{ID: fid, Manifest: manifest})
		}
		lp.saveStateLocked()
		lp.writeLPData(w, 201, map[string]any{"id": fid, "manifest": manifest})
	default:
		writePlain(w, 404, "404 page not found\n")
	}
}

func luckypanelThemeExportZip() []byte {
	zr, err := zip.NewReader(bytes.NewReader(luckypanelDefaultThemeZip), int64(len(luckypanelDefaultThemeZip)))
	if err != nil {
		return luckypanelDefaultThemeZip
	}
	var manifest, stylesheet []byte
	for _, f := range zr.File {
		if f.Name == "default-theme/manifest.json" || f.Name == "default-theme/theme.css" {
			rc, err := f.Open()
			if err != nil {
				continue
			}
			b, _ := io.ReadAll(io.LimitReader(rc, 1<<20))
			_ = rc.Close()
			if f.Name == "default-theme/manifest.json" {
				manifest = b
			} else {
				stylesheet = b
			}
		}
	}
	if len(manifest) == 0 || len(stylesheet) == 0 {
		return luckypanelDefaultThemeZip
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, item := range []struct {
		name string
		data []byte
	}{{"manifest.json", manifest}, {"theme.css", stylesheet}} {
		h := &zip.FileHeader{Name: item.name, Method: zip.Deflate}
		fw, err := zw.CreateHeader(h)
		if err != nil {
			return luckypanelDefaultThemeZip
		}
		_, _ = fw.Write(item.data)
	}
	if err := zw.Close(); err != nil {
		return luckypanelDefaultThemeZip
	}
	return out.Bytes()
}

func (lp *luckypanelManager) handleLPFrontendDownload(w http.ResponseWriter, r *http.Request, pid, pkg string) {
	if r.Method != http.MethodGet {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	lp.mu.Lock()
	p := lp.findPanelLocked(pid)
	if p == nil {
		lp.mu.Unlock()
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	customIdx := -1
	for i := range p.Frontends {
		if p.Frontends[i].ID == pkg {
			customIdx = i
			break
		}
	}
	lp.mu.Unlock()
	if pkg == "default" {
		payload := luckypanelDefaultThemeZip
		if r.URL.Query().Get("kind") == "theme" {
			payload = luckypanelThemeExportZip()
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.WriteHeader(200)
		_, _ = w.Write(payload)
		return
	}
	if customIdx < 0 {
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	b, err := os.ReadFile(filepath.Join(lp.dataDir, "lightpaneldb", "frontends", pkg+".zip"))
	if err != nil {
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(200)
	_, _ = w.Write(b)
}

func (lp *luckypanelManager) handleLPImagesList(w http.ResponseWriter, r *http.Request, pid string) {
	if r.Method != http.MethodGet {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	lp.mu.Lock()
	p := lp.findPanelLocked(pid)
	if p == nil {
		lp.mu.Unlock()
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	list := make([]any, 0, len(p.Images))
	for _, im := range p.Images {
		list = append(list, map[string]any{"ref": im.Ref, "name": im.Name, "kind": im.Kind})
	}
	lp.mu.Unlock()
	lp.writeLPData(w, 200, list)
}

func (lp *luckypanelManager) handleLPImageUpload(w http.ResponseWriter, r *http.Request, pid string) {
	if r.Method != http.MethodPost {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	lp.mu.Lock()
	exists := lp.findPanelLocked(pid) != nil
	lp.mu.Unlock()
	if !exists {
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 10<<20))
	if err != nil || len(data) == 0 {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	ct := ""
	switch format {
	case "png":
		ct = "image/png"
	case "jpeg":
		ct = "image/jpeg"
	case "gif":
		ct = "image/gif"
	default:
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	name := r.URL.Query().Get("name")
	if name == "" {
		name = "图片"
	}
	ref := newLPID()
	idir := filepath.Join(lp.dataDir, "lightpaneldb", "images", pid)
	_ = os.MkdirAll(idir, 0o700)
	if err := writeFileMode0600(filepath.Join(idir, ref), data); err != nil {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	lp.mu.Lock()
	defer lp.mu.Unlock()
	p := lp.findPanelLocked(pid)
	if p == nil {
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	p.Images = append(p.Images, lpImage{Ref: ref, Name: name, Kind: "local", ContentType: ct, Size: int64(len(data))})
	lp.saveStateLocked()
	lp.writeLPData(w, 201, map[string]any{"ref": ref, "name": name, "kind": "local"})
}

func (lp *luckypanelManager) findLPImageLocked(p *lpPanel, ref string) *lpImage {
	if p == nil {
		return nil
	}
	for i := range p.Images {
		if p.Images[i].Ref == ref {
			return &p.Images[i]
		}
	}
	return nil
}

func (lp *luckypanelManager) handleLPImageContent(w http.ResponseWriter, r *http.Request, pid, ref string) {
	if r.Method != http.MethodGet {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	lp.mu.Lock()
	p := lp.findPanelLocked(pid)
	if p == nil {
		lp.mu.Unlock()
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	im := lp.findLPImageLocked(p, ref)
	if im == nil {
		lp.mu.Unlock()
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	ct := im.ContentType
	if ct == "" {
		ct = "image/png"
	}
	lp.mu.Unlock()
	b, err := os.ReadFile(filepath.Join(lp.dataDir, "lightpaneldb", "images", pid, ref))
	if err != nil {
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(200)
	_, _ = w.Write(b)
}

func (lp *luckypanelManager) handleLPImageLocalize(w http.ResponseWriter, r *http.Request, pid, ref string) {
	if r.Method != http.MethodPost {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	lp.mu.Lock()
	p := lp.findPanelLocked(pid)
	if p == nil {
		lp.mu.Unlock()
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	im := lp.findLPImageLocked(p, ref)
	if im == nil {
		lp.mu.Unlock()
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	meta := map[string]any{"ref": im.Ref, "name": im.Name, "kind": im.Kind}
	if im.Kind != "local" {
		im.Kind = "local"
		lp.saveStateLocked()
		meta["kind"] = "local"
	}
	lp.mu.Unlock()
	lp.writeLPData(w, 200, meta)
}

func isLocalHostURL(u *url.URL) bool {
	h := strings.ToLower(u.Hostname())
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
	}
	return false
}

func (lp *luckypanelManager) handleLPImageLink(w http.ResponseWriter, r *http.Request, pid string) {
	if r.Method != http.MethodPost {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	body, err := readBodyMap(r)
	if err != nil {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	lp.mu.Lock()
	exists := lp.findPanelLocked(pid) != nil
	lp.mu.Unlock()
	if !exists {
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	urlStr, _ := body["url"].(string)
	u, err := url.Parse(strings.TrimSpace(urlStr))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	discover := false
	if v, ok := body["discover"]; ok {
		b, ok := v.(bool)
		if !ok {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		discover = b
	}
	saveLocally := false
	if v, ok := body["saveLocally"]; ok {
		b, ok := v.(bool)
		if !ok {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		saveLocally = b
	}
	allowLAN := false
	if v, ok := body["allowLAN"]; ok {
		b, ok := v.(bool)
		if !ok {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		allowLAN = b
	}
	if discover && saveLocally {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	if !allowLAN && isLocalHostURL(u) {
		lp.writeLPError(w, 503, "sourceUnavailable")
		return
	}
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Get(u.String())
	if err != nil {
		lp.writeLPError(w, 503, "sourceUnavailable")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		lp.writeLPError(w, 503, "sourceUnavailable")
		return
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil || len(data) == 0 {
		lp.writeLPError(w, 503, "sourceUnavailable")
		return
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	ct := "image/png"
	switch format {
	case "jpeg":
		ct = "image/jpeg"
	case "gif":
		ct = "image/gif"
	case "png":
		ct = "image/png"
	}
	name := filepath.Base(u.Path)
	if name == "." || name == "/" || name == "" {
		name = "图片"
	}
	ref := newLPID()
	kind := "link"
	if saveLocally {
		kind = "local"
	}
	idir := filepath.Join(lp.dataDir, "lightpaneldb", "images", pid)
	_ = os.MkdirAll(idir, 0o700)
	if err := writeFileMode0600(filepath.Join(idir, ref), data); err != nil {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	lp.mu.Lock()
	defer lp.mu.Unlock()
	p := lp.findPanelLocked(pid)
	if p == nil {
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	p.Images = append(p.Images, lpImage{Ref: ref, Name: name, Kind: kind, ContentType: ct, Size: int64(len(data))})
	lp.saveStateLocked()
	lp.writeLPData(w, 201, map[string]any{"ref": ref, "name": name, "kind": kind})
}

func (lp *luckypanelManager) handleLPMounts(w http.ResponseWriter, r *http.Request, pid string) {
	if r.Method != http.MethodPost {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	body, err := readBodyMap(r)
	if err != nil {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	lp.mu.Lock()
	defer lp.mu.Unlock()
	p := lp.findPanelLocked(pid)
	if p == nil {
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	title, _ := body["title"].(string)
	title = strings.TrimSpace(title)
	pathRaw, _ := body["path"].(string)
	if title == "" || !filepath.IsAbs(pathRaw) {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	clean := filepath.Clean(pathRaw)
	if clean != "/workspace" && !strings.HasPrefix(clean, "/workspace/") {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	writable := false
	if wv, exists := body["writable"]; exists {
		b, ok := wv.(bool)
		if !ok {
			lp.writeLPError(w, 400, "invalidRequest")
			return
		}
		writable = b
	}
	binding := map[string]any{
		"bindingRef": newLPID(),
		"title":      title,
		"kind":       "mount",
		"writable":   writable,
	}
	p.Bindings = append(p.Bindings, binding)
	lp.saveStateLocked()
	lp.writeLPData(w, 201, deepCopyMap(binding))
}

func (lp *luckypanelManager) handleLPPreviews(w http.ResponseWriter, r *http.Request, pid string) {
	if r.Method != http.MethodPost {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	lp.mu.Lock()
	exists := lp.findPanelLocked(pid) != nil
	lp.mu.Unlock()
	if !exists {
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	lp.writeLPError(w, 503, "sourceUnavailable")
}

func (lp *luckypanelManager) handleLPNavigationImport(w http.ResponseWriter, r *http.Request, pid string) {
	if r.Method != http.MethodPost {
		writePlain(w, 404, "404 page not found\n")
		return
	}
	body, err := readBodyMap(r)
	if err != nil {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	lp.mu.Lock()
	defer lp.mu.Unlock()
	p := lp.findPanelLocked(pid)
	if p == nil {
		lp.writeLPError(w, 404, "resourceNotFound")
		return
	}
	rev := stringField(body, "expectedRevision")
	if rev == "" || rev != p.DraftRevision {
		lp.writeLPError(w, 409, "revisionConflict")
		return
	}
	refsRaw, _ := body["candidateRefs"].([]any)
	refs := make([]string, 0, len(refsRaw))
	for _, it := range refsRaw {
		if s, ok := it.(string); ok && s != "" {
			refs = append(refs, s)
		}
	}
	if len(refs) == 0 {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	groupRef, _ := body["groupRef"].(string)
	newGroup, _ := body["newGroup"].(string)
	if strings.TrimSpace(newGroup) != "" && groupRef != "new" {
		lp.writeLPError(w, 400, "invalidRequest")
		return
	}
	// No navigation candidates exist in the restored runtime yet.
	lp.writeLPError(w, 404, "resourceNotFound")
}

// methodScopedPath enforces method-based routing before authentication for the
// compatibility routes that return a plain 404 for unsupported methods.
func (lp *luckypanelManager) methodScopedPath(path, method string) (bool, bool) {
	switch {
	case path == "/api/about-content":
		return true, method == http.MethodGet || method == http.MethodPut
	case path == "/api/backgrounds":
		return true, method == http.MethodGet || method == http.MethodPost
	case strings.HasPrefix(path, "/api/backgrounds/"):
		return true, method == http.MethodGet || method == http.MethodDelete
	case path == "/api/webservice/lightpanel/configtemplate":
		return true, method == http.MethodPost
	case path == "/api/webservice/luckypanel/navigation-intent":
		return true, method == http.MethodPost
	case path == "/api/frontend-preferences":
		return true, method == http.MethodPut
	case path == "/api/frontend-preferences/directory-pins":
		return true, method == http.MethodGet || method == http.MethodPatch
	case path == "/api/loginappearance/preview":
		return true, method == http.MethodPost
	}
	return false, false
}
