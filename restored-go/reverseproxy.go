package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type rpDefaults struct {
	ErrorResponsesBuiltin map[string]any `json:"errorResponsesBuiltin"`
	AuthPagesBuiltin      map[string]any `json:"authPagesBuiltin"`
	AuthPageProviders     []any          `json:"authPageProviders"`
	DefaultRule           map[string]any `json:"defaultRule"`
	DefaultProxy          map[string]any `json:"defaultProxy"`
	AccessStatistics      map[string]any `json:"accessStatistics"`
	UserAgentFilter       map[string]any `json:"userAgentFilter"`
}

type rpProxyConfig struct {
	Key                   string
	GroupKey              string
	WebServiceType        string
	Enable                bool
	Remark                string
	Domains               []string
	Locations             []string
	EnableAccessLog       bool
	LogLevel              string
	WebListShowLastLogs   int
	EnableBasicAuth       bool
	BasicAuthUserList     []string
	SafeUserAgentMode     string
	UserAgentfilter       []string
	UserAgentRegex        []string
	EnableCrossDomain     bool
	CustomCrossDomain     string
	CustomCrossMethods    string
	UseTargetHost         bool
	AddRemoteIP           bool
	AddRemoteIPKey        string
	AddProto              bool
	AddProtoKey           string
	BackendRequestHeaders []map[string]any
	BackendPool           map[string]any
	OtherParams           map[string]any
	WebAuth               bool
	WebAuthStrict         bool
	WebAuthPathPrefix     string
	InsecureSkipVerify    bool
	DisableLongConn       bool
	HttpTimeout           time.Duration
	ErrorResponseGroup    string
	HttpClientTimeout     float64
	Other                 map[string]any
	fast                  *rpProxyFast
}

type rpRuleConfig struct {
	Key               string
	Name              string
	Enable            bool
	ListenPort        int
	ListenIP          string
	Network           string
	EnableTLS         bool
	TLSMinVersion     int
	Http3             bool
	LogLevel          string
	DisableStatistics bool
	DefaultProxy      *rpProxyConfig
	SubRules          []*rpProxyConfig
	Raw               map[string]any
}

type rpRuntime struct {
	rules             []*rpRuleConfig
	byKey             map[string]*rpRuleConfig
	proxyByKey        map[string]map[string]*rpProxyConfig
	errConfig         map[string]any
	globalUA          map[string]any
	settings          map[string]any
	globalUAHasFilter bool
}

type rpListener struct {
	ruleKey   string
	sig       string
	port      int
	network   string
	listenIP  string
	enableTLS bool
	ln        net.Listener
	srv       *http.Server
	raw       *rpRawServer
}

type reverseproxyManager struct {
	mu        sync.Mutex
	dataDir   string
	filePath  string
	ssl       *sslManager
	logs      *LogBuffer
	defaults  rpDefaults
	rules     []map[string]any
	ruleOrder []string
	groups    []map[string]any

	errorResponsesConfig map[string]any
	errorResponsesVer    string
	authPagesConfig      map[string]any
	authPagesVer         string
	authPagesIssues      any
	globalUA             map[string]any
	settings             map[string]any
	frontend             map[string]any
	cgiInstances         []map[string]any

	logsList        []map[string]any
	accessLogs      map[string]*rpAccessLogRing // ruleKey + "\x00" + subKey
	logTimeSec      int64
	logTimeStr      string
	backendErrs     map[string][]map[string]any
	ruleMessages    map[string]string
	stats           map[string]map[string]any // ruleKey -> default/sub stats maps
	globalStats     map[string]any
	dailySamples    []map[string]any
	webauthSessions []map[string]any
	discoveryJob    map[string]any
	g25TipRead      bool

	listeners  map[string]*rpListener
	runtime    *rpRuntime
	runtimePtr atomic.Pointer[rpRuntime]

	rrMu        sync.Mutex
	rrCounters  map[string]uint64
	transportMu sync.Mutex
	transports  map[string]*http.Transport
}

func loadRPDefaults() rpDefaults {
	var d rpDefaults
	data, err := embeddedData.ReadFile("data/webservice_defaults.json")
	if err != nil {
		return d
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return rpDefaults{}
	}
	return d
}

func newReverseproxyManager(dataDir string, ssl *sslManager, logs *LogBuffer) *reverseproxyManager {
	m := &reverseproxyManager{
		dataDir:      dataDir,
		filePath:     filepath.Join(dataDir, "lucky_reverseproxy.lkcf"),
		ssl:          ssl,
		logs:         logs,
		defaults:     loadRPDefaults(),
		rules:        []map[string]any{},
		groups:       []map[string]any{},
		logsList:     []map[string]any{},
		accessLogs:   map[string]*rpAccessLogRing{},
		backendErrs:  map[string][]map[string]any{},
		ruleMessages: map[string]string{},
		stats:        map[string]map[string]any{},
		globalStats: map[string]any{
			"requests": int64(0), "bytesIn": int64(0), "bytesOut": int64(0),
			"status2xx": int64(0), "status3xx": int64(0), "status4xx": int64(0), "status5xx": int64(0),
		},
		listeners:       map[string]*rpListener{},
		rrCounters:      map[string]uint64{},
		transports:      map[string]*http.Transport{},
		webauthSessions: []map[string]any{},
	}
	m.errorResponsesConfig = map[string]any{"DefaultGroupID": "builtin", "Groups": []any{}}
	m.errorResponsesVer = "846e41d90e3c40122dbed9411395ab1bbfa40f1c8125e03a6b0c660d7b8b8429"
	m.authPagesConfig = map[string]any{"defaultID": "builtin", "templates": []any{}, "assets": []any{}}
	m.authPagesVer = "fb6297a4f97166e6e20f9a1de541f5a6de026761107db07144e867fc262f8451"
	m.globalUA = map[string]any{"SafeUserAgentMode": "blacklist", "UserAgentfilter": []any{}, "UserAgentRegex": []any{}}
	if m.defaults.UserAgentFilter != nil {
		m.globalUA = cloneMapMap(m.defaults.UserAgentFilter)
	}
	statsDefaults := map[string]any{
		"Enable": false, "MemoryMaxEntries": 1000, "RetentionDays": 0,
		"StorageMode": "", "StorageDirectory": "", "StorageThresholds": map[string]any{},
	}
	if m.defaults.AccessStatistics != nil {
		statsDefaults = cloneMapMap(m.defaults.AccessStatistics)
	}
	m.settings = map[string]any{
		"WebAuthSessionTTLMinutes": float64(720),
		"Statistics":               statsDefaults,
		"LogLevel":                 "info",
	}
	m.frontend = map[string]any{
		"viewMode": "list", "listTabLayout": "top",
		"domainPrivacyMask": false, "targetPrivacyMask": false,
	}
	m.load()
	m.rebuildRuntimeLocked()
	m.reconcileListenersLocked()
	return m
}

func (m *reverseproxyManager) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, l := range m.listeners {
		if l.raw != nil {
			_ = l.raw.Close()
		}
		if l.srv != nil {
			_ = l.srv.Close()
		}
		if l.ln != nil {
			_ = l.ln.Close()
		}
		delete(m.listeners, k)
	}
	m.transportMu.Lock()
	for _, t := range m.transports {
		t.CloseIdleConnections()
	}
	m.transportMu.Unlock()
}

// ---------- persistence ----------

func (m *reverseproxyManager) load() {
	data, err := os.ReadFile(m.filePath)
	if err != nil || len(data) == 0 {
		return
	}
	plain, err := decodeLKCF(data)
	if err != nil {
		return
	}
	var obj map[string]any
	if err := json.Unmarshal(plain, &obj); err != nil {
		return
	}
	if v, ok := obj["ErrorResponses"].(map[string]any); ok && v != nil {
		m.errorResponsesConfig = rpNormalizeErrorConfig(v)
		if len(v) > 0 {
			m.errorResponsesVer = rpHashAny(v)
		}
	}
	if v, ok := obj["AuthPages"].(map[string]any); ok && v != nil {
		m.authPagesConfig = rpNormalizeAuthConfig(v)
		if len(v) > 0 {
			m.authPagesVer = rpHashAny(v)
		}
	}
	if v, ok := obj["GlobalUserAgentFilter"].(map[string]any); ok && v != nil {
		m.globalUA = rpNormalizeUAFilter(v)
	}
	if v, ok := obj["ReverseProxyRuleList"].([]any); ok {
		for _, item := range v {
			rm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			rk := stringField(rm, "RuleKey")
			norm := rpNormalizeRule(rm, rk, m.defaults)
			m.rules = append(m.rules, norm)
		}
	}
	if v, ok := obj["WebServiceGroups"].([]any); ok {
		for _, item := range v {
			if gm, ok := item.(map[string]any); ok {
				key := stringField(gm, "Key")
				if key == "" {
					key = randomKeyAlphaNum(16)
				}
				m.groups = append(m.groups, map[string]any{"Key": key, "Name": stringField(gm, "Name")})
			}
		}
	}
	if v, ok := obj["CGIInstanceList"].([]any); ok {
		for _, item := range v {
			if gm, ok := item.(map[string]any); ok {
				m.cgiInstances = append(m.cgiInstances, rpNormalizeCGI(gm, stringField(gm, "Key")))
			}
		}
	}
	if v, ok := obj["WebAuthSessionTTLMinutes"].(float64); ok && v > 0 {
		m.settings["WebAuthSessionTTLMinutes"] = v
	}
	if v, ok := obj["LogLevel"].(string); ok && v != "" {
		m.settings["LogLevel"] = v
	}
	if v, ok := obj["AccessStatistics"].(map[string]any); ok && v != nil {
		m.settings["Statistics"] = rpNormalizeStatsSettings(v)
	}
	if v, ok := obj["FrontendViewMode"].(string); ok && v != "" {
		m.frontend["viewMode"] = v
	}
	if v, ok := obj["FrontendListTabLayout"].(string); ok && v != "" {
		m.frontend["listTabLayout"] = v
	}
	if v, ok := obj["FrontendDomainPrivacyMask"].(bool); ok {
		m.frontend["domainPrivacyMask"] = v
	}
	if v, ok := obj["FrontendTargetPrivacyMask"].(bool); ok {
		m.frontend["targetPrivacyMask"] = v
	}
}

func (m *reverseproxyManager) saveLocked() {
	var rulesVal any = m.rules
	if len(m.rules) == 0 {
		rulesVal = nil
	}
	var cgiVal any = m.cgiInstances
	if len(m.cgiInstances) == 0 {
		cgiVal = nil
	}
	var groupsVal any = m.groups
	if len(m.groups) == 0 {
		groupsVal = nil
	}
	obj := map[string]any{
		"ErrorResponses":            m.errorResponsesConfig,
		"AuthPages":                 m.authPagesConfig,
		"GlobalUserAgentFilter":     m.globalUA,
		"ConfVer":                   5,
		"ReverseProxyRuleList":      rulesVal,
		"UserTipVersion":            0,
		"CGIInstanceList":           cgiVal,
		"WebServiceGroups":          groupsVal,
		"WebAuthSessionTTLMinutes":  m.settings["WebAuthSessionTTLMinutes"],
		"FrontendViewMode":          m.frontend["viewMode"],
		"FrontendListTabLayout":     m.frontend["listTabLayout"],
		"FrontendDomainPrivacyMask": m.frontend["domainPrivacyMask"],
		"FrontendTargetPrivacyMask": m.frontend["targetPrivacyMask"],
		"AccessStatistics":          m.settings["Statistics"],
		"LogLevel":                  m.settings["LogLevel"],
		"securityConfig": map[string]any{
			"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": "",
		},
	}
	if data, err := json.Marshal(obj); err == nil {
		_ = os.MkdirAll(m.dataDir, 0o755)
		_ = writeLKCFFile(m.filePath, data)
	}
}

// ---------- normalization ----------

func rpMergeMaps(dst, src map[string]any) map[string]any {
	if dst == nil {
		dst = map[string]any{}
	}
	for k, v := range src {
		if sm, ok := v.(map[string]any); ok {
			if dm, ok2 := dst[k].(map[string]any); ok2 {
				dst[k] = rpMergeMaps(dm, sm)
				continue
			}
			dst[k] = rpMergeMaps(map[string]any{}, sm)
			continue
		}
		dst[k] = cloneAny(v)
	}
	return dst
}

func cloneAny(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return cloneMapMap(t)
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = cloneAny(t[i])
		}
		return out
	case []string:
		out := make([]any, len(t))
		for i := range t {
			out[i] = t[i]
		}
		return out
	default:
		return v
	}
}

func rpNormalizeLocations(v any) []any {
	out := []any{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if !strings.Contains(s, "://") {
			s = "http://" + s
		}
		out = append(out, s)
	}
	switch t := v.(type) {
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok {
				add(s)
			}
		}
	case []string:
		for _, s := range t {
			add(s)
		}
	case string:
		if t != "" {
			add(t)
		}
	}
	return out
}

func rpStringList(v any, trimEmpty bool) []any {
	out := []any{}
	switch t := v.(type) {
	case []any:
		for _, e := range t {
			s, ok := e.(string)
			if !ok {
				continue
			}
			if trimEmpty {
				s = strings.TrimSpace(s)
				if s == "" {
					continue
				}
			}
			out = append(out, s)
		}
	case []string:
		for _, s := range t {
			if trimEmpty {
				s = strings.TrimSpace(s)
				if s == "" {
					continue
				}
			}
			out = append(out, s)
		}
	}
	return out
}

func rpNormalizeProxy(in map[string]any, defaults map[string]any, isSub bool, key string) map[string]any {
	base := deepCopyMap(defaults)
	out := rpMergeMaps(base, in)
	out["Key"] = key
	if isSub {
		if _, ok := out["Enable"]; !ok {
			out["Enable"] = true
		}
		if _, ok := out["Remark"]; !ok {
			out["Remark"] = ""
		}
		if _, ok := out["GroupKey"]; !ok {
			out["GroupKey"] = ""
		}
		if _, ok := out["Domains"]; !ok {
			out["Domains"] = []any{}
		} else {
			out["Domains"] = rpStringList(out["Domains"], true)
		}
	} else {
		delete(out, "Enable")
		delete(out, "Remark")
		delete(out, "Domains")
	}
	out["Locations"] = rpNormalizeLocations(out["Locations"])
	if v, ok := out["UserAgentfilter"]; ok {
		list := rpStringList(v, true)
		if len(list) == 0 {
			out["UserAgentfilter"] = nil
		} else {
			out["UserAgentfilter"] = list
		}
	}
	if v, ok := out["BackendRequestHeaders"]; ok {
		if arr, ok := v.([]any); ok {
			clean := make([]any, 0, len(arr))
			for _, e := range arr {
				hm, ok := e.(map[string]any)
				if !ok {
					continue
				}
				clean = append(clean, cloneMapMap(hm))
			}
			out["BackendRequestHeaders"] = clean
		}
	}
	op := map[string]any{}
	if v, ok := out["OtherParams"].(map[string]any); ok {
		op = v
	}
	if _, ok := op["FrontendPortVariableRules"]; !ok {
		op["FrontendPortVariableRules"] = ""
	}
	if v, exists := op["BackendPool"]; exists {
		if v == nil {
			delete(op, "BackendPool")
		} else if bp, ok := v.(map[string]any); !ok || len(bp) == 0 {
			delete(op, "BackendPool")
		}
	}
	out["OtherParams"] = op
	if _, ok := out["UseTargetHost"]; !ok {
		out["UseTargetHost"] = false
	}
	if _, ok := out["AddRemoteIPToHeader"]; !ok {
		out["AddRemoteIPToHeader"] = false
	}
	if _, ok := out["AddProtoToHeader"]; !ok {
		out["AddProtoToHeader"] = false
	}
	return out
}

func rpNormalizeRule(in map[string]any, existingKey string, defaults rpDefaults) map[string]any {
	base := deepCopyMap(defaults.DefaultRule)
	out := rpMergeMaps(base, in)
	key := existingKey
	if key == "" {
		key = stringField(out, "RuleKey")
	}
	if key == "" {
		key = randomKeyAlphaNum(16)
	}
	out["RuleKey"] = key
	if stringField(out, "RuleName") == "" {
		out["RuleName"] = "New Rule"
	}
	if stringField(out, "Network") == "" {
		out["Network"] = "tcp"
	}
	if stringField(out, "FrontRuleListDisplay") == "" {
		out["FrontRuleListDisplay"] = "showAll"
	}
	if _, ok := out["Enable"]; !ok {
		out["Enable"] = true
	}
	dpIn, _ := out["DefaultProxy"].(map[string]any)
	if dpIn == nil {
		dpIn = map[string]any{}
	}
	out["DefaultProxy"] = rpNormalizeProxy(dpIn, defaults.DefaultProxy, false, key)

	subs := []any{}
	seen := map[string]bool{}
	rawList, _ := out["ProxyList"].([]any)
	for _, e := range rawList {
		sm, ok := e.(map[string]any)
		if !ok {
			continue
		}
		sk := stringField(sm, "Key")
		if sk == "" || seen[sk] {
			sk = randomKeyAlphaNum(16)
			for seen[sk] {
				sk = randomKeyAlphaNum(16)
			}
		}
		seen[sk] = true
		subs = append(subs, rpNormalizeProxy(sm, defaults.DefaultProxy, true, sk))
	}
	out["ProxyList"] = subs
	if _, ok := out["OtherParams"].(map[string]any); !ok {
		out["OtherParams"] = map[string]any{"FrontendPortVariableRules": ""}
	}
	return out
}

func rpNormalizeErrorConfig(v map[string]any) map[string]any {
	out := map[string]any{"DefaultGroupID": "builtin", "Groups": []any{}}
	if v == nil {
		return out
	}
	if s, ok := v["DefaultGroupID"].(string); ok && s != "" {
		out["DefaultGroupID"] = s
	}
	if arr, ok := v["Groups"].([]any); ok {
		groups := make([]any, 0, len(arr))
		for _, e := range arr {
			gm, ok := e.(map[string]any)
			if !ok {
				continue
			}
			g := cloneMapMap(gm)
			if stringField(g, "ID") == "" {
				g["ID"] = randomKeyAlphaNum(16)
			}
			if stringField(g, "Name") == "" {
				g["Name"] = "Custom Group"
			}
			if _, ok := g["Description"]; !ok {
				g["Description"] = ""
			}
			if _, ok := g["Overrides"].([]any); !ok {
				g["Overrides"] = []any{}
			}
			groups = append(groups, g)
		}
		out["Groups"] = groups
	}
	return out
}

func rpNormalizeAuthConfig(v map[string]any) map[string]any {
	out := map[string]any{"defaultID": "builtin", "templates": []any{}, "assets": []any{}}
	if v == nil {
		return out
	}
	if s, ok := v["defaultID"].(string); ok && s != "" {
		out["defaultID"] = s
	}
	if arr, ok := v["templates"].([]any); ok {
		out["templates"] = cloneAny(arr)
	}
	if arr, ok := v["assets"].([]any); ok {
		out["assets"] = cloneAny(arr)
	}
	return out
}

func rpNormalizeUAFilter(v map[string]any) map[string]any {
	out := map[string]any{"SafeUserAgentMode": "blacklist", "UserAgentfilter": []any{}, "UserAgentRegex": []any{}}
	if v == nil {
		return out
	}
	mode := stringField(v, "SafeUserAgentMode")
	if mode == "" {
		mode = "blacklist"
	}
	out["SafeUserAgentMode"] = mode
	out["UserAgentfilter"] = rpStringList(v["UserAgentfilter"], true)
	out["UserAgentRegex"] = rpStringList(v["UserAgentRegex"], true)
	return out
}

func rpNormalizeStatsSettings(v map[string]any) map[string]any {
	base := map[string]any{
		"Enable": false, "MemoryMaxEntries": 1000, "RetentionDays": 0,
		"StorageMode": "", "StorageDirectory": "", "StorageThresholds": map[string]any{},
	}
	if v == nil {
		return base
	}
	return rpMergeMaps(base, v)
}

func rpNormalizeCGI(in map[string]any, key string) map[string]any {
	out := map[string]any{
		"Key": key, "Name": "", "Enable": false, "Remark": "", "CGIType": "",
		"Network": "tcp", "Address": "127.0.0.1:9000", "MaxConns": float64(10),
		"ConnectTimeout": float64(5), "ReadTimeout": float64(60), "WriteTimeout": float64(60),
		"ForbiddenPaths": "", "DefaultDocRoot": "", "DefaultIndexNames": "index.php\n",
		"FileExtensions": ".php", "ActiveConns": float64(0), "LastError": "",
	}
	out = rpMergeMaps(out, in)
	out["Key"] = key
	return out
}

func rpHashAny(v any) string {
	data, _ := json.Marshal(v)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func rpRuleVersion(rule map[string]any) string {
	return rpHashAny(rule)
}

func rpSubRuleVersion(sub map[string]any) string {
	return "ws-subrule-v1:" + rpHashAny(sub)
}

// ---------- runtime snapshot ----------

func (m *reverseproxyManager) rebuildRuntimeLocked() {
	rt := &rpRuntime{
		byKey:      map[string]*rpRuleConfig{},
		proxyByKey: map[string]map[string]*rpProxyConfig{},
		errConfig:  cloneMapMap(m.errorResponsesConfig),
		globalUA:   cloneMapMap(m.globalUA),
		settings:   deepCopyMap(m.settings),
	}
	rt.globalUAHasFilter = rpUAFilterHasRules(rt.globalUA)
	for _, raw := range m.rules {
		rule := rpBuildRuleConfig(raw)
		rt.rules = append(rt.rules, rule)
		rt.byKey[rule.Key] = rule
		pm := map[string]*rpProxyConfig{}
		if rule.DefaultProxy != nil {
			m.compileRPProxy(rule.DefaultProxy)
			pm[rule.Key] = rule.DefaultProxy
		}
		for _, s := range rule.SubRules {
			m.compileRPProxy(s)
			pm[s.Key] = s
		}
		rt.proxyByKey[rule.Key] = pm
	}
	m.runtime = rt
	m.runtimePtr.Store(rt)
}

func rpBuildRuleConfig(raw map[string]any) *rpRuleConfig {
	key := stringField(raw, "RuleKey")
	rule := &rpRuleConfig{
		Key: key, Name: stringField(raw, "RuleName"),
		Enable:            boolField(raw, "Enable"),
		ListenPort:        numField(raw, "ListenPort", 0),
		ListenIP:          stringField(raw, "ListenIP"),
		Network:           stringField(raw, "Network"),
		EnableTLS:         boolField(raw, "EnableTLS"),
		TLSMinVersion:     numField(raw, "TLSMinVersion", 0),
		Http3:             boolField(raw, "Http3"),
		LogLevel:          stringField(raw, "LogLevel"),
		DisableStatistics: boolField(raw, "DisableStatistics"),
		Raw:               raw,
	}
	if rule.Network == "" {
		rule.Network = "tcp"
	}
	if dp, ok := raw["DefaultProxy"].(map[string]any); ok {
		rule.DefaultProxy = rpBuildProxyConfig(dp, key, false)
	}
	if list, ok := raw["ProxyList"].([]any); ok {
		for _, e := range list {
			if sm, ok := e.(map[string]any); ok {
				sk := stringField(sm, "Key")
				rule.SubRules = append(rule.SubRules, rpBuildProxyConfig(sm, sk, true))
			}
		}
	}
	return rule
}

func rpBuildProxyConfig(raw map[string]any, key string, isSub bool) *rpProxyConfig {
	p := &rpProxyConfig{
		Key: key, GroupKey: stringField(raw, "GroupKey"),
		WebServiceType:      stringField(raw, "WebServiceType"),
		Enable:              boolField(raw, "Enable"),
		Remark:              stringField(raw, "Remark"),
		EnableAccessLog:     boolField(raw, "EnableAccessLog"),
		LogLevel:            stringField(raw, "LogLevel"),
		WebListShowLastLogs: numField(raw, "WebListShowLastLogCount", 10),
		EnableBasicAuth:     boolField(raw, "EnableBasicAuth"),
		SafeUserAgentMode:   stringField(raw, "SafeUserAgentMode"),
		EnableCrossDomain:   boolField(raw, "EnableCrossDomain"),
		CustomCrossDomain:   stringField(raw, "CustomCrossDomain"),
		CustomCrossMethods:  stringField(raw, "CustomCrossMethods"),
		UseTargetHost:       boolField(raw, "UseTargetHost"),
		AddRemoteIP:         boolField(raw, "AddRemoteIPToHeader"),
		AddRemoteIPKey:      stringField(raw, "AddRemoteIPHeaderKey"),
		AddProto:            boolField(raw, "AddProtoToHeader"),
		AddProtoKey:         stringField(raw, "ProtoHeaderKey"),
		WebAuth:             false,
		WebAuthPathPrefix:   "/__6c75636b79_webauth__",
		ErrorResponseGroup:  stringField(raw, "ErrorResponseGroupID"),
		InsecureSkipVerify:  boolField(raw, "LocationInsecureSkipVerify"),
		DisableLongConn:     boolField(raw, "DisableLongConnection"),
		HttpClientTimeout:   float64(numField(raw, "HttpClientTimeout", 30)),
		Other:               raw,
	}
	if !isSub {
		p.Enable = true
	}
	if p.AddRemoteIPKey == "" {
		p.AddRemoteIPKey = "X-Forwarded-For"
	}
	if p.AddProtoKey == "" {
		p.AddProtoKey = "X-Forwarded-Proto"
	}
	if p.LogLevel == "" {
		p.LogLevel = "info"
	}
	if p.WebListShowLastLogs <= 0 {
		p.WebListShowLastLogs = 10
	}
	p.Locations = rpStringListString(raw["Locations"])
	p.Domains = rpStringListString(raw["Domains"])
	p.BasicAuthUserList = rpStringListString(raw["BasicAuthUserList"])
	if s, ok := raw["BasicAuthUserList"].(string); ok {
		p.BasicAuthUserList = nil
		for _, line := range strings.Split(s, "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				p.BasicAuthUserList = append(p.BasicAuthUserList, line)
			}
		}
	}
	p.UserAgentfilter = rpStringListString(raw["UserAgentfilter"])
	if len(p.UserAgentfilter) == 0 {
		p.UserAgentfilter = rpStringListString(raw["UserAgentFilter"])
	}
	if arr, ok := raw["BackendRequestHeaders"].([]any); ok {
		for _, e := range arr {
			if hm, ok := e.(map[string]any); ok {
				p.BackendRequestHeaders = append(p.BackendRequestHeaders, hm)
			}
		}
	}
	if op, ok := raw["OtherParams"].(map[string]any); ok {
		p.OtherParams = op
		p.WebAuth = boolField(op, "WebAuth")
		p.WebAuthStrict = boolField(op, "WebAuthStrictRequestCheck")
		if pref := stringField(op, "WebAuthPathPrefix"); pref != "" {
			p.WebAuthPathPrefix = pref
		}
		if ua := rpStringListString(op["UserAgentfilter"]); len(ua) > 0 {
			p.UserAgentfilter = ua
		} else if s, ok := op["UserAgentfilter"].(string); ok && s != "" {
			for _, line := range strings.Split(s, "\n") {
				if line = strings.TrimSpace(line); line != "" {
					p.UserAgentfilter = append(p.UserAgentfilter, line)
				}
			}
		}
		if r, ok := op["UserAgentRegex"]; ok {
			p.UserAgentRegex = rpStringListString(r)
		}
		if bp, ok := op["BackendPool"].(map[string]any); ok && len(bp) > 0 {
			p.BackendPool = bp
		}
	}
	if p.OtherParams == nil {
		p.OtherParams = map[string]any{}
	}
	if p.HttpClientTimeout <= 0 {
		p.HttpClientTimeout = 30
	}
	p.HttpTimeout = time.Duration(p.HttpClientTimeout * float64(time.Second))
	if p.HttpTimeout <= 0 {
		p.HttpTimeout = 30 * time.Second
	}
	return p
}

func rpStringListString(v any) []string {
	out := []string{}
	switch t := v.(type) {
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	case []string:
		out = append(out, t...)
	}
	return out
}

// ---------- find helpers ----------

func (m *reverseproxyManager) findRuleLocked(key string) int {
	for i, r := range m.rules {
		if stringField(r, "RuleKey") == key {
			return i
		}
	}
	return -1
}

func rpFindSubIndex(rule map[string]any, subKey string) int {
	if list, ok := rule["ProxyList"].([]any); ok {
		for i, e := range list {
			if sm, ok := e.(map[string]any); ok && stringField(sm, "Key") == subKey {
				return i
			}
		}
	}
	return -1
}

func rpGetSub(rule map[string]any, subKey string) (map[string]any, bool) {
	rk := stringField(rule, "RuleKey")
	if subKey == rk {
		dp, _ := rule["DefaultProxy"].(map[string]any)
		return dp, dp != nil
	}
	if list, ok := rule["ProxyList"].([]any); ok {
		for _, e := range list {
			if sm, ok := e.(map[string]any); ok && stringField(sm, "Key") == subKey {
				return sm, true
			}
		}
	}
	return nil, false
}

func (m *reverseproxyManager) findGroupLocked(key string) int {
	for i, g := range m.groups {
		if stringField(g, "Key") == key {
			return i
		}
	}
	return -1
}

// ---------- HTTP dispatch ----------

func (m *reverseproxyManager) handle(w http.ResponseWriter, r *http.Request, path string) {
	rest := strings.TrimPrefix(path, "/api/webservice")
	if rest == "" || rest == "/" {
		rpNotFound(w)
		return
	}
	rest = strings.Trim(rest, "/")
	segs := strings.Split(rest, "/")
	if len(segs) == 0 {
		rpNotFound(w)
		return
	}
	if m.handleG25TopLevel(w, r, segs) {
		return
	}
	switch segs[0] {
	case "rules":
		m.handleRules(w, r)
		return
	case "rules_lite":
		m.handleRulesLite(w, r)
		return
	case "ruleorderadjustment":
		m.handleRuleOrder(w, r)
		return
	case "rule":
		m.handleRuleRoute(w, r, segs)
		return
	case "groups":
		m.handleGroupsRoute(w, r, segs)
		return
	case "settings":
		m.handleSettings(w, r)
		return
	case "logs":
		m.handleManagerLogs(w, r)
		return
	case "frontend-state":
		m.handleFrontendState(w, r)
		return
	case "error-responses":
		m.handleErrorResponsesRoute(w, r, segs)
		return
	case "auth-pages":
		m.handleAuthPagesRoute(w, r, segs)
		return
	case "cgi":
		m.handleCGIRoute(w, r, segs)
		return
	case "custom-configuration":
		m.handleCustomConfigRoute(w, r, segs)
		return
	case "user-agent-filter":
		m.handleUserAgentFilterRoute(w, r, segs)
		return
	case "discovery":
		m.handleDiscoveryRoute(w, r, segs)
		return
	case "webauth":
		m.handleWebAuthRoute(w, r, segs)
		return
	case "message-callback-channels":
		m.handleMessageCallbackChannels(w, r)
		return
	case "statistics":
		m.handleStatisticsRoute(w, r, segs)
		return
	default:
		// Direct rule/subrule routes: /api/webservice/:ruleKey/:subKey/<action>
		// and /api/webservice/:ruleKey/<ruleLevelAction>.
		if len(segs) >= 2 {
			if rpIsRuleLevelAction(segs[1]) {
				m.handleRuleSubRoute(w, r, segs[0], segs[1:])
				return
			}
			if len(segs) == 3 && (segs[2] == "true" || segs[2] == "false") {
				m.handleRuleOption(w, r, segs[0], segs[1], segs[2])
				return
			}
			if len(segs) >= 3 && rpIsSubRouteAction(segs[2]) {
				m.handleRuleSubRoute(w, r, segs[0], segs[1:])
				return
			}
		}
		rpNotFound(w)
	}
}

func rpIsRuleLevelAction(a string) bool {
	switch a {
	case "subrulegrouporderupdate", "group-subrule-order", "frontRulesDisplayModeChange",
		"httpserver", "accessdetail", "disconnect":
		return true
	}
	return false
}

func rpNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("Are you ok？"))
}

func rpWriteJSON(w http.ResponseWriter, v any) {
	writeJSON(w, http.StatusOK, v)
}

func rpReadBodyMap(r *http.Request) (map[string]any, error) {
	return readBodyMap(r)
}

func rpQueryInt(r *http.Request, key string, def int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

// addLogLocked appends a manager log entry. Caller must hold m.mu.
func (m *reverseproxyManager) addLogLocked(level, content string) {
	if level == "" {
		level = "info"
	}
	entry := map[string]any{
		"LogContent": content,
		"LogTime":    time.Now().In(appLocation).Format("2006/01/02 15:04:05"),
		"ShowTime":   false,
		"Level":      level,
	}
	m.logsList = append(m.logsList, entry)
	if len(m.logsList) > 5000 {
		m.logsList = m.logsList[len(m.logsList)-5000:]
	}
	if m.logs != nil {
		m.logs.Add(content)
	}
}

func (m *reverseproxyManager) handleRulesLite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rpNotFound(w)
		return
	}
	m.mu.Lock()
	var list []any
	if len(m.rules) > 0 {
		list = make([]any, 0, len(m.rules))
		for _, rule := range m.rules {
			var subs []any
			if pl, ok := rule["ProxyList"].([]any); ok && len(pl) > 0 {
				subs = make([]any, 0, len(pl))
				for _, e := range pl {
					if sm, ok := e.(map[string]any); ok {
						subs = append(subs, map[string]any{
							"Key": stringField(sm, "Key"), "Name": stringField(sm, "Remark"),
						})
					}
				}
			}
			list = append(list, map[string]any{
				"Key": stringField(rule, "RuleKey"), "Name": stringField(rule, "RuleName"),
				"SubRuleList": subs,
			})
		}
	}
	m.mu.Unlock()
	rpWriteJSON(w, map[string]any{"list": list, "ret": 0})
}

func (m *reverseproxyManager) handleRuleOrder(w http.ResponseWriter, r *http.Request) {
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
	for _, rule := range m.rules {
		byKey[stringField(rule, "RuleKey")] = rule
	}
	newRules := make([]map[string]any, 0, len(m.rules))
	used := map[string]bool{}
	for _, k := range keys {
		if rule, ok := byKey[k]; ok && !used[k] {
			newRules = append(newRules, rule)
			used[k] = true
		}
	}
	for _, rule := range m.rules {
		k := stringField(rule, "RuleKey")
		if !used[k] {
			newRules = append(newRules, rule)
		}
	}
	m.rules = newRules
	m.rebuildRuntimeLocked()
	m.saveLocked()
	m.mu.Unlock()
	rpWriteJSON(w, map[string]any{"ret": 0})
}

func (m *reverseproxyManager) handleRuleRoute(w http.ResponseWriter, r *http.Request, segs []string) {
	// /rule/:key
	if len(segs) == 2 {
		m.handleRule(w, r, segs[1])
		return
	}
	// /rule/:key/:subKey/:opt
	if len(segs) == 4 && !rpIsSubRouteAction(segs[3]) {
		m.handleRuleOption(w, r, segs[1], segs[2], segs[3])
		return
	}
	if len(segs) >= 3 {
		// subroutes below /rule/:ruleKey/...
		m.handleRuleSubRoute(w, r, segs[1], segs[2:])
		return
	}
	rpNotFound(w)
}

func (m *reverseproxyManager) handleRuleOption(w http.ResponseWriter, r *http.Request, ruleKey, subKey, opt string) {
	if r.Method != http.MethodGet {
		rpNotFound(w)
		return
	}
	if opt == "" {
		rpNotFound(w)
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
	var val bool
	valid := false
	if opt == "true" {
		val = true
		valid = true
	} else if opt == "false" {
		val = false
		valid = true
	}
	if valid {
		if subKey == ruleKey {
			rule["Enable"] = val
			if val {
				m.addLogLocked("info", fmt.Sprintf("规则 %s（%s）已启用", stringField(rule, "RuleName"), ruleKey))
			} else {
				m.addLogLocked("info", fmt.Sprintf("规则 %s（%s）已停用", stringField(rule, "RuleName"), ruleKey))
			}
		} else {
			if sub, ok := rpGetSub(rule, subKey); ok {
				sub["Enable"] = val
				if val {
					m.addLogLocked("info", fmt.Sprintf("子规则 %s 已启用", subKey))
				} else {
					m.addLogLocked("info", fmt.Sprintf("子规则 %s 已停用", subKey))
				}
			}
		}
		m.rebuildRuntimeLocked()
		m.reconcileListenersLocked()
		m.saveLocked()
	}
	m.mu.Unlock()
	rpWriteJSON(w, map[string]any{"msg": "", "ret": 0})
}

func (m *reverseproxyManager) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		resp := m.settingsResponseLocked()
		m.mu.Unlock()
		rpWriteJSON(w, resp)
	case http.MethodPut:
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
			return
		}
		if inner, ok := body["settings"].(map[string]any); ok {
			body = inner
		}
		m.mu.Lock()
		if v, ok := body["WebAuthSessionTTLMinutes"]; ok {
			n := rpToInt(v, 0)
			if n <= 0 {
				m.mu.Unlock()
				rpWriteJSON(w, map[string]any{"msg": "WebAuthSessionTTLMinutes must be positive", "ret": 2})
				return
			}
			m.settings["WebAuthSessionTTLMinutes"] = float64(n)
		}
		if v, ok := body["LogLevel"].(string); ok && v != "" {
			switch strings.ToLower(v) {
			case "debug", "info", "warn", "error":
				m.settings["LogLevel"] = strings.ToLower(v)
			default:
				m.mu.Unlock()
				rpWriteJSON(w, map[string]any{"msg": "invalid log level", "ret": 2})
				return
			}
		}
		if st, ok := body["Statistics"].(map[string]any); ok {
			cur, _ := m.settings["Statistics"].(map[string]any)
			merged := rpMergeMaps(deepCopyMap(cur), st)
			m.settings["Statistics"] = rpNormalizeStatsSettings(merged)
		}
		m.saveLocked()
		resp := m.settingsResponseLocked()
		m.mu.Unlock()
		rpWriteJSON(w, resp)
	default:
		rpNotFound(w)
	}
}

func rpToInt(v any, def int) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case int64:
		return int(t)
	case string:
		n, err := strconv.Atoi(t)
		if err == nil {
			return n
		}
	}
	return def
}

func (m *reverseproxyManager) settingsResponseLocked() map[string]any {
	st, _ := m.settings["Statistics"].(map[string]any)
	return map[string]any{
		"ret": 0,
		"settings": map[string]any{
			"WebAuthSessionTTLMinutes": m.settings["WebAuthSessionTTLMinutes"],
			"Statistics":               deepCopyMap(st),
			"LogLevel":                 m.settings["LogLevel"],
		},
		"statisticsMemoryPolicy": map[string]any{
			"known":               true,
			"effectiveTotalBytes": int64(8589934592),
			"availableBytes":      int64(3000000000),
			"minimumBytes":        int64(16777216),
			"maximumBytes":        int64(536870912),
			"defaultBytes":        int64(67108864),
			"reserveBytes":        int64(858993459),
		},
		"statisticsStorageEngines":    nil,
		"statisticsStorageThresholds": nil,
	}
}

func (m *reverseproxyManager) handleFrontendState(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		resp := map[string]any{
			"domainPrivacyMask": m.frontend["domainPrivacyMask"],
			"listTabLayout":     m.frontend["listTabLayout"],
			"targetPrivacyMask": m.frontend["targetPrivacyMask"],
			"viewMode":          m.frontend["viewMode"],
			"ret":               0,
		}
		m.mu.Unlock()
		rpWriteJSON(w, resp)
	case http.MethodPut:
		body, err := rpReadBodyMap(r)
		if err != nil {
			rpWriteJSON(w, map[string]any{"msg": "invalid request body", "ret": 1})
			return
		}
		m.mu.Lock()
		if v, ok := body["viewMode"]; ok {
			s, _ := v.(string)
			if s != "" && s != "list" {
				m.mu.Unlock()
				rpWriteJSON(w, map[string]any{"msg": "invalid frontend view mode", "ret": 2})
				return
			}
			if s == "list" {
				m.frontend["viewMode"] = s
			}
		}
		if v, ok := body["listTabLayout"]; ok {
			s, _ := v.(string)
			if s != "" && s != "top" && s != "side" {
				m.mu.Unlock()
				rpWriteJSON(w, map[string]any{"msg": "invalid frontend list tab layout", "ret": 2})
				return
			}
			if s != "" {
				m.frontend["listTabLayout"] = s
			}
		}
		if v, ok := body["domainPrivacyMask"].(bool); ok {
			m.frontend["domainPrivacyMask"] = v
		}
		if v, ok := body["targetPrivacyMask"].(bool); ok {
			m.frontend["targetPrivacyMask"] = v
		}
		m.saveLocked()
		resp := map[string]any{
			"domainPrivacyMask": m.frontend["domainPrivacyMask"],
			"listTabLayout":     m.frontend["listTabLayout"],
			"targetPrivacyMask": m.frontend["targetPrivacyMask"],
			"viewMode":          m.frontend["viewMode"],
			"ret":               0,
		}
		m.mu.Unlock()
		rpWriteJSON(w, resp)
	default:
		rpNotFound(w)
	}
}

func rpPaginateLogs(all []map[string]any, page, pageSize int) map[string]any {
	if pageSize <= 0 {
		pageSize = 10
	}
	total := len(all)
	// newest first
	rev := make([]map[string]any, 0, total)
	for i := total - 1; i >= 0; i-- {
		rev = append(rev, all[i])
	}
	if total == 0 {
		return map[string]any{
			"hasMore": false, "loadedCount": 0, "logs": []any{},
			"page": 0, "pageSize": pageSize, "ret": 0, "total": 0, "totalExact": true,
		}
	}
	if page <= 0 {
		page = 1
	}
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	logs := make([]any, 0, end-start)
	for _, e := range rev[start:end] {
		logs = append(logs, e)
	}
	loaded := end
	return map[string]any{
		"hasMore": end < total, "loadedCount": loaded, "logs": logs,
		"page": page, "pageSize": pageSize, "ret": 0, "total": total, "totalExact": true,
	}
}

func (m *reverseproxyManager) handleManagerLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rpNotFound(w)
		return
	}
	page := rpQueryInt(r, "page", 1)
	pageSize := rpQueryInt(r, "pageSize", 10)
	level := r.URL.Query().Get("level")
	m.mu.Lock()
	all := m.logsList
	if level != "" {
		filtered := make([]map[string]any, 0, len(all))
		for _, e := range all {
			if stringField(e, "Level") == level {
				filtered = append(filtered, e)
			}
		}
		all = filtered
	}
	resp := rpPaginateLogs(all, page, pageSize)
	m.mu.Unlock()
	rpWriteJSON(w, resp)
}

// rpAccessLogRing keeps the most recent 1000 access-log entries per key.
// Entries are reused in place to avoid allocating a map on every request.
type rpAccessLogRing struct {
	entries []map[string]any
	head    int
}

const rpAccessLogCap = 1000

func (r *rpAccessLogRing) slot() map[string]any {
	if len(r.entries) < rpAccessLogCap {
		m := make(map[string]any, 16)
		r.entries = append(r.entries, m)
		return m
	}
	m := r.entries[r.head]
	r.head++
	if r.head >= len(r.entries) {
		r.head = 0
	}
	return m
}

// ordered returns entries oldest to newest; maps alias ring storage and must
// only be read while holding reverseproxyManager.mu.
func (r *rpAccessLogRing) ordered() []map[string]any {
	n := len(r.entries)
	if n == 0 {
		return nil
	}
	out := make([]map[string]any, n)
	for i := 0; i < n; i++ {
		out[i] = r.entries[(r.head+i)%n]
	}
	return out
}

func rpCloneLogMaps(in []map[string]any) []map[string]any {
	if len(in) == 0 {
		return in
	}
	out := make([]map[string]any, len(in))
	for i, src := range in {
		dst := make(map[string]any, len(src))
		for k, v := range src {
			dst[k] = v
		}
		out[i] = dst
	}
	return out
}

func rpCloneLogMap(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func (m *reverseproxyManager) logTimeLocked(now time.Time) string {
	sec := now.Unix()
	if m.logTimeSec != sec || m.logTimeStr == "" {
		m.logTimeSec = sec
		m.logTimeStr = now.In(appLocation).Format("2006/01/02 15:04:05")
	}
	return m.logTimeStr
}

func (m *reverseproxyManager) accessLogSlotLocked(key string) map[string]any {
	ring := m.accessLogs[key]
	if ring == nil {
		ring = &rpAccessLogRing{}
		m.accessLogs[key] = ring
	}
	return ring.slot()
}

func (m *reverseproxyManager) appendAccessLogLocked(key string, logTime, method, uri, path, host, ip string, status int, bytesIn, bytesOut, durationMS int64, ua, referer, target, errMsg string) {
	entry := m.accessLogSlotLocked(key)
	entry["LogTime"] = logTime
	entry["Method"] = method
	entry["URL"] = uri
	entry["Path"] = path
	entry["Host"] = host
	entry["IP"] = ip
	entry["StatusCode"] = status
	entry["Status"] = status
	entry["BytesIn"] = bytesIn
	entry["BytesOut"] = bytesOut
	entry["DurationMS"] = durationMS
	entry["UserAgent"] = ua
	entry["Referer"] = referer
	entry["Target"] = target
	entry["Error"] = errMsg
}
