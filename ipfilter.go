package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

type ipfilterKeywordFilter struct {
	Source          string        `json:"Source"`
	IncludeMode     string        `json:"IncludeMode"`
	IncludeKeywords []interface{} `json:"IncludeKeywords"`
	ExcludeMode     string        `json:"ExcludeMode"`
	ExcludeKeywords []interface{} `json:"ExcludeKeywords"`
	CaseSensitive   bool          `json:"CaseSensitive"`
}

type ipfilterSubRule struct {
	AdditionalWindows           []json.RawMessage     `json:"AdditionalWindows,omitempty"`
	Key                         string                `json:"Key"`
	Enable                      bool                  `json:"Enable"`
	Remark                      string                `json:"Remark"`
	Type                        string                `json:"Type"`
	LongTermValid               bool                  `json:"LongTermValid"`
	ValidTimestamp              int64                 `json:"ValidTimestamp"`
	MemberSource                string                `json:"MemberSource,omitempty"`
	CollectionKey               string                `json:"CollectionKey,omitempty"`
	IPTextSets                  string                `json:"IPTextSets"`
	InvalidIPTextEntryCount     int                   `json:"InvalidIPTextEntryCount"`
	InvalidIPTextEntriesPreview []interface{}         `json:"InvalidIPTextEntriesPreview"`
	IPDBKeyWords                string                `json:"IPDBKeyWords"`
	AutoDeleteOnExpiry          bool                  `json:"AutoDeleteOnExpiry"`
	IPInfoKeywordFilter         ipfilterKeywordFilter `json:"IPInfoKeywordFilter"`
}

type ipfilterSubnetPolicy struct {
	Mode          string `json:"mode,omitempty"`
	PrefixBits    int    `json:"prefixBits,omitempty"`
	Threshold     int    `json:"threshold,omitempty"`
	WindowSeconds int    `json:"windowSeconds,omitempty"`
	BanSeconds    int    `json:"banSeconds,omitempty"`
	Exclusions    string `json:"exclusions,omitempty"`
}

func (p ipfilterSubnetPolicy) isZero() bool {
	return p.Mode == "" && p.PrefixBits == 0 && p.Threshold == 0 && p.WindowSeconds == 0 && p.BanSeconds == 0 && p.Exclusions == ""
}

type ipfilterSubnetPolicies struct {
	IPv4 ipfilterSubnetPolicy `json:"ipv4"`
	IPv6 ipfilterSubnetPolicy `json:"ipv6"`
}

func (p ipfilterSubnetPolicies) IsZero() bool {
	return p.IPv4.isZero() && p.IPv6.isZero()
}

type ipfilterRule struct {
	SubnetPolicies     ipfilterSubnetPolicies `json:"SubnetPolicies,omitzero"`
	Name               string                 `json:"Name"`
	Key                string                 `json:"Key"`
	Action             int                    `json:"Action"`
	SubRuleList        []*ipfilterSubRule     `json:"SubRuleList"`
	AutoRecordTxtLimit int                    `json:"AutoRecordTxtLimit"`
	AutoRecordMemLimit int                    `json:"AutoRecordMemLimit"`
}

type ipfilterAutoRecordConfig struct {
	Enable        bool   `json:"Enable"`
	SafeURL       string `json:"SafeURL"`
	BasicAccount  string `json:"BasicAccount"`
	BasicPassword string `json:"BasicPassword"`
}

type ipfilterPortTrapConfig struct {
	Enable                                    bool          `json:"Enable"`
	TCPPorts                                  []int         `json:"TCPPorts"`
	UDPPorts                                  []int         `json:"UDPPorts"`
	TargetRuleKey                             string        `json:"TargetRuleKey"`
	AllowRuleKeys                             []interface{} `json:"AllowRuleKeys"`
	DefaultAllowIPs                           []interface{} `json:"DefaultAllowIPs"`
	IPv6PrefixLen                             int           `json:"IPv6PrefixLen"`
	ScriptEnable                              bool          `json:"ScriptEnable"`
	Script                                    string        `json:"Script"`
	WebhookEnable                             bool          `json:"WebhookEnable"`
	WebhookURL                                string        `json:"WebhookURL"`
	WebhookMethod                             string        `json:"WebhookMethod"`
	WebhookHeaders                            []interface{} `json:"WebhookHeaders"`
	WebhookBody                               string        `json:"WebhookBody"`
	WebhookSuccessContent                     []interface{} `json:"WebhookSuccessContent"`
	WebhookDisableCallbackSuccessContentCheck bool          `json:"WebhookDisableCallbackSuccessContentCheck"`
	WebhookRetryCount                         int           `json:"WebhookRetryCount"`
	WebhookRetryInterval                      int           `json:"WebhookRetryInterval"`
	WebhookProxy                              string        `json:"WebhookProxy"`
	WebhookProxyAddr                          string        `json:"WebhookProxyAddr"`
	WebhookProxyUser                          string        `json:"WebhookProxyUser"`
	WebhookProxyPassword                      string        `json:"WebhookProxyPassword"`
	WebhookTimeout                            int           `json:"WebhookTimeout"`
	ScriptTriggerInterval                     int           `json:"ScriptTriggerInterval"`
	WebhookTriggerInterval                    int           `json:"WebhookTriggerInterval"`
}

func defaultIPFilterPortTrapConfig() ipfilterPortTrapConfig {
	return ipfilterPortTrapConfig{
		Enable:                 false,
		TCPPorts:               []int{},
		UDPPorts:               []int{},
		TargetRuleKey:          "globalblacklist",
		AllowRuleKeys:          []interface{}{"whitelist"},
		DefaultAllowIPs:        []interface{}{},
		IPv6PrefixLen:          64,
		WebhookMethod:          "POST",
		WebhookHeaders:         []interface{}{},
		WebhookSuccessContent:  []interface{}{},
		WebhookRetryInterval:   500,
		WebhookTimeout:         30,
		ScriptTriggerInterval:  1000,
		WebhookTriggerInterval: 1000,
	}
}

func (c ipfilterPortTrapConfig) isZero() bool {
	if c.Enable || len(c.TCPPorts) > 0 || len(c.UDPPorts) > 0 || c.TargetRuleKey != "" ||
		len(c.AllowRuleKeys) > 0 || len(c.DefaultAllowIPs) > 0 || c.IPv6PrefixLen != 0 ||
		c.ScriptEnable || c.Script != "" || c.WebhookEnable || c.WebhookURL != "" || c.WebhookMethod != "" ||
		len(c.WebhookHeaders) > 0 || c.WebhookBody != "" || len(c.WebhookSuccessContent) > 0 ||
		c.WebhookDisableCallbackSuccessContentCheck || c.WebhookRetryCount != 0 || c.WebhookRetryInterval != 0 ||
		c.WebhookProxy != "" || c.WebhookProxyAddr != "" || c.WebhookProxyUser != "" || c.WebhookProxyPassword != "" ||
		c.WebhookTimeout != 0 || c.ScriptTriggerInterval != 0 || c.WebhookTriggerInterval != 0 {
		return false
	}
	return true
}

type ipfilterConfig struct {
	WhiteListConfigure    json.RawMessage          `json:"WhiteListConfigure"`
	BlackListConfigure    json.RawMessage          `json:"BlackListConfigure"`
	ConfVer               int                      `json:"ConfVer"`
	RuleList              []*ipfilterRule          `json:"RuleList"`
	AutoRecordIPConfigure ipfilterAutoRecordConfig `json:"AutoRecordIPConfigure"`
	Security              json.RawMessage          `json:"Security"`
	PortTrapConfigure     ipfilterPortTrapConfig   `json:"PortTrapConfigure"`
}

type ipfilterPolicyFile struct {
	WindowVersion int                          `json:"windowVersion"`
	Configuration ipfilterConfig               `json:"configuration"`
	Members       map[string]map[string]string `json:"members"`
}

type ipfilterBan struct {
	Accept            bool       `json:"accept,omitempty"`
	RuleKey           string     `json:"ruleKey"`
	Address           string     `json:"address"`
	Source            string     `json:"source"`
	SourceName        string     `json:"sourceName"`
	ReasonCode        string     `json:"reasonCode"`
	Reason            string     `json:"reason"`
	Actor             string     `json:"actor"`
	RequestID         string     `json:"requestId"`
	ExpiresAt         *time.Time `json:"expiresAt,omitempty"`
	FirewallExpiresAt *time.Time `json:"firewallExpiresAt,omitempty"`
	Origin            string     `json:"origin"`
	ID                string     `json:"id"`
	RuleName          string     `json:"ruleName"`
	CreatedAt         time.Time  `json:"createdAt"`
	UpdatedAt         time.Time  `json:"updatedAt"`
	EndedAt           *time.Time `json:"endedAt,omitempty"`
	Revision          uint64     `json:"revision"`
}

type ipfilterBanRequest struct {
	RuleKey    string     `json:"ruleKey"`
	Address    string     `json:"address"`
	Source     string     `json:"source"`
	SourceName string     `json:"sourceName"`
	ReasonCode string     `json:"reasonCode"`
	Reason     string     `json:"reason"`
	Actor      string     `json:"actor"`
	RequestID  string     `json:"requestId"`
	Accept     bool       `json:"accept,omitempty"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
}

type ipfilterBanRequestRecord struct {
	Request ipfilterBanRequest `json:"request"`
	Result  ipfilterBan        `json:"result"`
}

type ipfilterBanSettings struct {
	Automatic       json.RawMessage `json:"automatic"`
	HistoryCapacity int             `json:"historyCapacity"`
	HistoryDays     int             `json:"historyDays"`
}

type ipfilterCollection struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Source   string    `json:"source"`
	Revision uint64    `json:"revision"`
	Members  int       `json:"members"`
	Updated  time.Time `json:"updated"`
	Digest   string    `json:"digest,omitempty"`
}

type ipfilterRuleLog struct {
	Seq    string         `json:"seq"`
	TsNs   string         `json:"tsNs"`
	TsMs   int64          `json:"tsMs"`
	Time   string         `json:"time"`
	Stream string         `json:"stream"`
	Module string         `json:"module"`
	Level  string         `json:"level"`
	Msg    string         `json:"msg"`
	Fields map[string]any `json:"fields"`
	Source string         `json:"source"`
}

type ipfilterPortLog struct {
	LogContent string `json:"LogContent"`
	LogTime    string `json:"LogTime"`
	ShowTime   bool   `json:"ShowTime"`
	Level      string `json:"Level"`
	// internal fields not serialized to API
	RawTime string `json:"-"`
}

type ipfilterPortBlocked struct {
	IP        string `json:"ip"`
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	FirstSeen int64  `json:"firstSeen"`
	LastSeen  int64  `json:"lastSeen"`
	Count     int    `json:"count"`
	RuleKey   string `json:"ruleKey,omitempty"`
}

type ipfilterPortStats struct {
	Running           bool `json:"running"`
	TCPListenerCount  int  `json:"tcpListenerCount"`
	TotalCaptureCount int  `json:"totalCaptureCount"`
	UDPListenerCount  int  `json:"udpListenerCount"`
	UniqueIPCount     int  `json:"uniqueIPCount"`
}

type ipfilterManager struct {
	mu      sync.RWMutex
	dataDir string
	dbDir   string
	portDir string

	policy        ipfilterPolicyFile
	portConfig    ipfilterPortTrapConfig
	storedPortCfg ipfilterPortTrapConfig
	portCfgDirty  bool

	collections map[string]*ipfilterCollection
	bans        []*ipfilterBan
	banRequests map[string]*ipfilterBanRequestRecord
	banSettings ipfilterBanSettings

	kvUnknown     map[string][]byte
	maxSeq        uint64
	portKVUnknown map[string][]byte
	portMaxSeq    uint64

	logs              map[string][]*ipfilterRuleLog
	banMemoryOnly     map[string]bool
	requestMemoryOnly map[string]bool
	logSeq            int64
	portLogs          []ipfilterPortLog
	portLogSeq        int64
	blockedIPs        map[string]*ipfilterPortBlocked
	portStats         ipfilterPortStats
	tcpListeners      []net.Listener
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func sha256HexString(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func randomAlnum(n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	raw := make([]byte, n)
	_, _ = rand.Read(raw)
	out := make([]byte, n)
	for i := range out {
		out[i] = chars[int(raw[i])%len(chars)]
	}
	return string(out)
}

func randomHexUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func ipfRet(msg string, ret int) map[string]any {
	if msg == "" {
		return map[string]any{"ret": ret}
	}
	return map[string]any{"msg": msg, "ret": ret}
}

func writeIPFJSON(w http.ResponseWriter, v any) {
	writeJSON(w, 200, v)
}

func writeIPFStatusJSON(w http.ResponseWriter, status int, v any) {
	writeJSON(w, status, v)
}

func writeIPFBindError(w http.ResponseWriter, err error) {
	writeIPFBindErrorRet(w, err, 2)
}

func decodeIPFJSON(body []byte, v any) error {
	return json.NewDecoder(bytes.NewReader(body)).Decode(v)
}

func writeIPFBindErrorRet(w http.ResponseWriter, err error, ret int) {
	msg := err.Error()
	for _, tn := range []string{"ipfilterRulePutRequest.", "ipfilterSubRulePutRequest."} {
		msg = strings.ReplaceAll(msg, "Go struct field "+tn, "Go struct field .")
	}
	w.Header()["Content-Type"] = nil
	w.WriteHeader(http.StatusBadRequest)
	b, _ := json.Marshal(map[string]any{"msg": "BindJSONError " + msg, "ret": ret})
	_, _ = w.Write(b)
}

func writeIPFAutoRecordParseError(w http.ResponseWriter) {
	w.Header()["Content-Type"] = nil
	w.WriteHeader(http.StatusBadRequest)
	b, _ := json.Marshal(map[string]any{"msg": "修改请求解析出错", "ret": 2})
	_, _ = w.Write(b)
}

func readIPFBody(r *http.Request, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = 8 << 20
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit))
	if err != nil {
		return nil, err
	}
	return b, nil
}

func jsonEditRevision(v any) string {
	b, err := jsonv2.Marshal(v, json.DefaultOptionsV1())
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (m *ipfilterManager) findRuleLocked(key string) *ipfilterRule {
	for _, r := range m.policy.Configuration.RuleList {
		if r != nil && r.Key == key {
			return r
		}
	}
	return nil
}

func findSubRule(rule *ipfilterRule, subKey string) *ipfilterSubRule {
	if rule == nil {
		return nil
	}
	for _, s := range rule.SubRuleList {
		if s != nil && s.Key == subKey {
			return s
		}
	}
	return nil
}

func (m *ipfilterManager) ruleRevision(r *ipfilterRule) string {
	return jsonEditRevision(r)
}

func (m *ipfilterManager) subRevision(s *ipfilterSubRule) string {
	return jsonEditRevision(s)
}

func (m *ipfilterManager) actorFromRequest(r *http.Request) string {
	token := ""
	if v := r.Header.Get("Lucky-Admin-Token"); v != "" {
		token = v
	} else if v := r.URL.Query().Get("Lucky-Admin-Token"); v != "" {
		token = v
	} else {
		for _, part := range strings.Split(r.Header.Get("Cookie"), ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok && (k == "Lucky-Admin-Token" || k == "lucky_admin_token") {
				token = v
				break
			}
		}
	}
	if token == "" {
		return "lucky"
	}
	parts := strings.Split(token, ".")
	if len(parts) >= 2 {
		if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			var claims struct {
				Actor string `json:"actor"`
			}
			if json.Unmarshal(raw, &claims) == nil && claims.Actor != "" {
				return claims.Actor
			}
		}
	}
	return "lucky"
}

// ---------------------------------------------------------------------------
// Manager lifecycle and persistence
// ---------------------------------------------------------------------------

func newIPFilterManager(dataDir string) *ipfilterManager {
	m := &ipfilterManager{
		dataDir:           dataDir,
		dbDir:             filepath.Join(dataDir, "ipfilterdb"),
		portDir:           filepath.Join(dataDir, "porttrapdb"),
		collections:       map[string]*ipfilterCollection{},
		banRequests:       map[string]*ipfilterBanRequestRecord{},
		kvUnknown:         map[string][]byte{},
		portKVUnknown:     map[string][]byte{},
		logs:              map[string][]*ipfilterRuleLog{},
		banMemoryOnly:     map[string]bool{},
		requestMemoryOnly: map[string]bool{},
		blockedIPs:        map[string]*ipfilterPortBlocked{},
	}
	m.load()
	return m
}

func freshIPFilterPolicy() ipfilterPolicyFile {
	p := ipfilterPolicyFile{
		WindowVersion: 2,
		Configuration: ipfilterConfig{
			WhiteListConfigure: json.RawMessage(`{"BaseConfigure":{"URL":"","ActivelifeDuration":0,"BasicAccount":"","BasicPassword":""},"WhiteList":null}`),
			BlackListConfigure: json.RawMessage(`{"BlackList":null}`),
			ConfVer:            2,
			RuleList: []*ipfilterRule{
				{Name: "globalblacklist", Key: "globalblacklist", Action: 1, AutoRecordTxtLimit: 2048, AutoRecordMemLimit: 1024},
				{Name: "blacklist", Key: "blacklist", Action: 1, AutoRecordTxtLimit: 2048, AutoRecordMemLimit: 1024},
				{Name: "whitelist", Key: "whitelist", Action: 0, AutoRecordTxtLimit: 2048, AutoRecordMemLimit: 1024},
			},
			AutoRecordIPConfigure: ipfilterAutoRecordConfig{
				Enable:        false,
				SafeURL:       randomAlnum(8),
				BasicAccount:  randomAlnum(8),
				BasicPassword: randomAlnum(8),
			},
			Security:          json.RawMessage(`{"twoFAEnable":false,"twoFAKey":"","twoFASecret":"","serverAuthInfo":""}`),
			PortTrapConfigure: ipfilterPortTrapConfig{},
		},
		Members: map[string]map[string]string{},
	}
	return p
}

func (m *ipfilterManager) load() {
	kv, maxSeq, err := readLevelDBDir(m.dbDir)
	if err != nil {
		kv = map[string][]byte{}
	}
	m.maxSeq = maxSeq
	m.kvUnknown = map[string][]byte{}
	managed := func(k string) bool {
		return k == "policy/configuration/v1" || k == "member/migrated/v1" || k == "ban/settings" ||
			strings.HasPrefix(k, "policy/complete/v1/") || strings.HasPrefix(k, "policy/members/v1/") ||
			strings.HasPrefix(k, "member/by-rule/") || strings.HasPrefix(k, "ban/request/") ||
			strings.HasPrefix(k, "collection/meta/")
	}
	for k, v := range kv {
		if !managed(k) {
			m.kvUnknown[k] = v
		}
	}
	fresh := false
	if raw, ok := kv["policy/configuration/v1"]; ok && len(raw) > 0 {
		plain := raw
		if isLKCF(raw) {
			if dec, err := decodeLKCF(raw); err == nil {
				plain = dec
			}
		}
		var p ipfilterPolicyFile
		if err := json.Unmarshal(plain, &p); err == nil && len(p.Configuration.RuleList) > 0 {
			m.policy = p
		} else {
			fresh = true
		}
	} else {
		fresh = true
	}
	if fresh {
		m.policy = freshIPFilterPolicy()
	}
	if m.policy.Members == nil {
		m.policy.Members = map[string]map[string]string{}
	}
	if m.policy.WindowVersion == 0 {
		m.policy.WindowVersion = 2
	}
	if m.policy.Configuration.ConfVer == 0 {
		m.policy.Configuration.ConfVer = 2
	}
	if len(m.policy.Configuration.WhiteListConfigure) == 0 {
		m.policy.Configuration.WhiteListConfigure = json.RawMessage(`{"BaseConfigure":{"URL":"","ActivelifeDuration":0,"BasicAccount":"","BasicPassword":""},"WhiteList":null}`)
	}
	if len(m.policy.Configuration.BlackListConfigure) == 0 {
		m.policy.Configuration.BlackListConfigure = json.RawMessage(`{"BlackList":null}`)
	}
	if len(m.policy.Configuration.Security) == 0 {
		m.policy.Configuration.Security = json.RawMessage(`{"twoFAEnable":false,"twoFAKey":"","twoFASecret":"","serverAuthInfo":""}`)
	}
	if m.policy.Configuration.AutoRecordIPConfigure.SafeURL == "" {
		m.policy.Configuration.AutoRecordIPConfigure.SafeURL = randomAlnum(8)
	}
	if m.policy.Configuration.AutoRecordIPConfigure.BasicAccount == "" {
		m.policy.Configuration.AutoRecordIPConfigure.BasicAccount = randomAlnum(8)
	}
	if m.policy.Configuration.AutoRecordIPConfigure.BasicPassword == "" {
		m.policy.Configuration.AutoRecordIPConfigure.BasicPassword = randomAlnum(8)
	}
	m.storedPortCfg = m.policy.Configuration.PortTrapConfigure
	if m.storedPortCfg.isZero() {
		m.portConfig = defaultIPFilterPortTrapConfig()
	} else {
		m.portConfig = m.storedPortCfg
	}
	m.portCfgDirty = false

	// Restore externalized member texts.
	for ruleKey, subs := range m.policy.Members {
		rule := m.findRuleLocked(ruleKey)
		if rule == nil {
			continue
		}
		for subKey, digest := range subs {
			sub := findSubRule(rule, subKey)
			if sub == nil {
				continue
			}
			prefix := "policy/members/v1/" + digest + "/"
			var keys []string
			for k := range kv {
				if strings.HasPrefix(k, prefix) {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			var parts []string
			for _, k := range keys {
				parts = append(parts, string(kv[k]))
			}
			sub.IPTextSets = strings.Join(parts, "\n")
		}
	}

	// Bans.
	for k, v := range kv {
		if strings.HasPrefix(k, "member/by-rule/") {
			var b ipfilterBan
			if json.Unmarshal(v, &b) == nil && b.ID != "" {
				cp := b
				m.bans = append(m.bans, &cp)
			}
		} else if strings.HasPrefix(k, "ban/request/") {
			var rec ipfilterBanRequestRecord
			if json.Unmarshal(v, &rec) == nil {
				cp := rec
				m.banRequests[k] = &cp
			} else {
				m.banRequests[k] = &ipfilterBanRequestRecord{}
			}
		} else if strings.HasPrefix(k, "collection/meta/") {
			var c ipfilterCollection
			if json.Unmarshal(v, &c) == nil && c.ID != "" {
				cp := c
				m.collections[c.ID] = &cp
			}
		}
	}
	sort.SliceStable(m.bans, func(i, j int) bool {
		return m.bans[i].CreatedAt.After(m.bans[j].CreatedAt)
	})
	if raw, ok := kv["ban/settings"]; ok && len(raw) > 0 {
		var s ipfilterBanSettings
		if json.Unmarshal(raw, &s) == nil {
			if s.HistoryCapacity == 0 {
				s.HistoryCapacity = 100000
			}
			if s.HistoryDays == 0 {
				s.HistoryDays = 30
			}
			m.banSettings = s
		}
	} else {
		m.banSettings = ipfilterBanSettings{HistoryCapacity: 100000, HistoryDays: 30}
	}

	// Port trap database.
	_ = os.MkdirAll(m.portDir, 0o755)
	pkv, pmax, perr := readLevelDBDir(m.portDir)
	if perr == nil {
		m.portMaxSeq = pmax
		for k, v := range pkv {
			if strings.HasPrefix(k, "\x1eblocked_ips\x1c") {
				var b ipfilterPortBlocked
				if json.Unmarshal(v, &b) == nil && b.IP != "" {
					cp := b
					m.blockedIPs[b.IP] = &cp
				}
			} else if k == "\x1estats\x1ctotal_capture_count" {
				if n, err := strconv.Atoi(strings.TrimSpace(string(v))); err == nil {
					m.portStats.TotalCaptureCount = n
				}
			} else {
				m.portKVUnknown[k] = v
			}
		}
	}
	if m.portConfig.Enable {
		m.startPortTrapListenersLocked()
	}
	m.recomputePortStatsLocked()
	m.appendPortLogLocked("Database opened at "+m.portDir, "info")
	if m.portConfig.Enable {
		m.appendPortLogLocked(fmt.Sprintf("Starting with %d TCP ports (UDP support disabled)", len(m.portConfig.TCPPorts)), "info")
		for _, p := range m.portConfig.TCPPorts {
			m.appendPortLogLocked(fmt.Sprintf("Listening on TCP port %d", p), "info")
		}
	} else {
		m.appendPortLogLocked("Not starting, disabled by configuration", "info")
	}

	if fresh {
		m.saveLocked()
	} else if _, ok := kv["member/migrated/v1"]; !ok {
		m.saveLocked()
	}
}

func deepCopyRule(r *ipfilterRule) *ipfilterRule {
	if r == nil {
		return nil
	}
	b, _ := json.Marshal(r)
	var cp ipfilterRule
	_ = json.Unmarshal(b, &cp)
	return &cp
}

func (m *ipfilterManager) saveLocked() {
	storedRules := make([]*ipfilterRule, 0, len(m.policy.Configuration.RuleList))
	members := map[string]map[string]string{}
	complete := map[string]bool{}
	memberRecords := map[string][]byte{}
	for _, r := range m.policy.Configuration.RuleList {
		if r == nil {
			continue
		}
		cp := deepCopyRule(r)
		for _, sub := range cp.SubRuleList {
			if sub == nil {
				continue
			}
			if sub.Type == "txt" && sub.IPTextSets != "" {
				digest := sha256HexString(sub.IPTextSets)
				if members[cp.Key] == nil {
					members[cp.Key] = map[string]string{}
				}
				members[cp.Key][sub.Key] = digest
				sub.IPTextSets = ""
				if !complete[digest] {
					complete[digest] = true
					lines := strings.Split(strings.ReplaceAll(sub.IPTextSets, "\r\n", "\n"), "\n")
					// use original text from live subrule
					live := findSubRule(r, sub.Key)
					text := ""
					if live != nil {
						text = live.IPTextSets
					}
					_ = lines
					parts := splitMemberLines(text)
					for i, part := range parts {
						key := fmt.Sprintf("policy/members/v1/%s/%016x", digest, i)
						memberRecords[key] = []byte(part)
					}
				}
			}
		}
		storedRules = append(storedRules, cp)
	}
	pol := m.policy
	pol.WindowVersion = 2
	pol.Configuration.RuleList = storedRules
	pol.Configuration.PortTrapConfigure = m.storedPortCfg
	pol.Members = members
	plain, err := json.Marshal(pol)
	if err == nil {
		if enc, err := encodeLKCF(plain); err == nil {
			kv := map[string][]byte{}
			for k, v := range m.kvUnknown {
				kv[k] = v
			}
			kv["policy/configuration/v1"] = enc
			kv["member/migrated/v1"] = []byte("1")
			for d := range complete {
				kv["policy/complete/v1/"+d] = []byte{1}
			}
			for k, v := range memberRecords {
				kv[k] = v
			}
			for _, b := range m.bans {
				if b == nil || b.ID == "" || b.EndedAt != nil || m.banMemoryOnly[b.ID] {
					continue
				}
				val, _ := json.Marshal(b)
				key := "member/by-rule/" + sha256HexString(b.RuleKey) + "/address/" + b.ID
				kv[key] = val
			}
			for k, rec := range m.banRequests {
				if m.requestMemoryOnly[k] {
					continue
				}
				val, _ := json.Marshal(rec)
				kv[k] = val
			}
			if val, err := json.Marshal(m.banSettings); err == nil {
				kv["ban/settings"] = val
			}
			for id, c := range m.collections {
				val, _ := json.Marshal(c)
				kv["collection/meta/"+id] = val
			}
			if newSeq, err := writeLevelDBDir(m.dbDir, kv, m.maxSeq); err == nil {
				m.maxSeq = newSeq
			}
		}
	}
	m.savePortTrapLocked()
}

func splitMemberLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	raw := strings.Split(text, "\n")
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		out = append(out, s)
	}
	return out
}

func (m *ipfilterManager) savePortTrapLocked() {
	kv := map[string][]byte{}
	for k, v := range m.portKVUnknown {
		kv[k] = v
	}
	for ip, b := range m.blockedIPs {
		val, _ := json.Marshal(b)
		kv["\x1eblocked_ips\x1c"+ip] = val
	}
	kv["\x1estats\x1ctotal_capture_count"] = []byte(strconv.Itoa(m.portStats.TotalCaptureCount))
	if newSeq, err := writeLevelDBDir(m.portDir, kv, m.portMaxSeq); err == nil {
		m.portMaxSeq = newSeq
	}
}

func (m *ipfilterManager) appendPortLogLocked(content, level string) {
	now := time.Now()
	ts := now.Format("2006/01/02 15:04:05.000000")
	entry := ipfilterPortLog{
		LogContent: "[PortTrap] " + ts + " [PortTrap] " + content,
		LogTime:    now.Format("2006/01/02 15:04:05"),
		ShowTime:   false,
		Level:      level,
		RawTime:    now.Format("20060102150405.000000000"),
	}
	m.portLogs = append(m.portLogs, entry)
}

func (m *ipfilterManager) stopPortTrapListenersLocked() {
	for _, ln := range m.tcpListeners {
		_ = ln.Close()
	}
	m.tcpListeners = nil
}

// startPortTrapListenersLocked binds the configured TCP ports and closes every
// accepted connection. The capture/blocking pipeline itself is not implemented;
// binding real sockets keeps the running/listener stats honest.
func (m *ipfilterManager) startPortTrapListenersLocked() {
	m.stopPortTrapListenersLocked()
	if !m.portConfig.Enable {
		return
	}
	for _, p := range m.portConfig.TCPPorts {
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", p))
		if err != nil {
			m.appendPortLogLocked(fmt.Sprintf("Failed to listen on TCP port %d: %v", p, err), "error")
			continue
		}
		m.tcpListeners = append(m.tcpListeners, ln)
		go func(l net.Listener) {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				_ = conn.Close()
			}
		}(ln)
	}
}

func (m *ipfilterManager) recomputePortStatsLocked() {
	m.portStats.Running = m.portConfig.Enable
	m.portStats.TCPListenerCount = len(m.tcpListeners)
	m.portStats.UDPListenerCount = 0
	m.portStats.UniqueIPCount = len(m.blockedIPs)
}

// ---------------------------------------------------------------------------
// Subrule validation / matching helpers
// ---------------------------------------------------------------------------

func parseIPOrCIDR(s string) (netip.Prefix, bool, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, false, err
		}
		return p.Masked(), false, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false, err
	}
	if a.Is4In6() {
		a = a.Unmap()
	}
	return netip.PrefixFrom(a, a.BitLen()), true, nil
}

func normalizeIPAddrString(s string) (string, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return "", err
		}
		if p.Addr().Is4In6() {
			a := p.Addr().Unmap()
			bits := p.Bits() - 96
			if bits < 0 {
				bits = 0
			}
			p = netip.PrefixFrom(a, bits)
		}
		return p.Masked().String(), nil
	}
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "", err
	}
	if a.Is4In6() {
		a = a.Unmap()
	}
	return a.String(), nil
}

func parseIPMemberError(s string) error {
	_, _, err := parseIPOrCIDR(s)
	return err
}

func validateIPTextSets(text string) (string, error) {
	fields := strings.Fields(text)
	for _, f := range fields {
		if _, _, err := parseIPOrCIDR(f); err != nil {
			return f, err
		}
	}
	return "", nil
}

func keywordStrings(list []interface{}) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (m *ipfilterManager) normalizeSubRuleLocked(sub *ipfilterSubRule, isUpdate bool) (string, int) {
	switch sub.Type {
	case "txt":
		if bad, err := validateIPTextSets(sub.IPTextSets); err != nil {
			_ = err
			return "SubRuleConfigurationError invalid IP or CIDR: " + bad, 3
		}
		sub.InvalidIPTextEntryCount = 0
		sub.InvalidIPTextEntriesPreview = nil
	case "ip_info_keyword":
		f := &sub.IPInfoKeywordFilter
		if len(f.IncludeKeywords) == 0 && len(f.ExcludeKeywords) == 0 {
			return "SubRuleConfigurationError IPInfoKeywordFilterKeywordsCannotBeEmpty", 3
		}
		if f.Source == "" {
			f.Source = "basic"
		}
		for i, v := range f.IncludeKeywords {
			if s, ok := v.(string); ok {
				f.IncludeKeywords[i] = strings.TrimSpace(s)
			}
		}
		for i, v := range f.ExcludeKeywords {
			if s, ok := v.(string); ok {
				f.ExcludeKeywords[i] = strings.TrimSpace(s)
			}
		}
		if f.IncludeMode == "any" {
			f.IncludeMode = "any"
		} else {
			f.IncludeMode = "all"
		}
		if f.ExcludeMode == "all" {
			f.ExcludeMode = "all"
		} else {
			f.ExcludeMode = "any"
		}
		sub.IPTextSets = ""
	case "ipdb", "ipdb_all":
		return "InsufficientPermissions", 3
	case "collection":
		if sub.CollectionKey == "" {
			if isUpdate {
				return "InvalidIPFilterMember", 1
			}
			return "InvalidIPFilterMember", 1
		}
		if _, ok := m.collections[sub.CollectionKey]; !ok {
			if isUpdate {
				return fmt.Sprintf("IP filter collection %q not found", sub.CollectionKey), 3
			}
			return "InvalidIPFilterMember", 1
		}
	}
	return "", 0
}

func (m *ipfilterManager) ruleMatchIPLocked(rule *ipfilterRule, sub *ipfilterSubRule, ip netip.Addr) (bool, string, bool) {
	// Returns matched, matched entry string, exact
	if sub == nil {
		return false, "", false
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	switch sub.Type {
	case "txt":
		for _, f := range strings.Fields(sub.IPTextSets) {
			p, exact, err := parseIPOrCIDR(f)
			if err != nil {
				continue
			}
			if p.Contains(ip) {
				if exact {
					return true, p.Addr().String(), true
				}
				return true, f, false
			}
		}
	case "collection":
		// Collections are populated from persisted collection member records only.
		if c, ok := m.collections[sub.CollectionKey]; ok && c != nil && c.Members > 0 {
			// collection member texts are not created via the API; no match data available.
		}
	case "porttrap":
		if _, ok := m.blockedIPs[ip.String()]; ok {
			return true, ip.String(), true
		}
	}
	return false, "", false
}

func subRuleValid(sub *ipfilterSubRule) bool {
	if sub == nil {
		return false
	}
	if sub.LongTermValid {
		return true
	}
	return sub.ValidTimestamp > time.Now().Unix()
}

func (m *ipfilterManager) evaluateSubRuleMatchLocked(sub *ipfilterSubRule, ip netip.Addr) (matched, effective, valid bool, entry string, exact bool) {
	if sub == nil {
		return false, false, false, "", false
	}
	valid = subRuleValid(sub)
	matched, entry, exact = m.ruleMatchIPLocked(nil, sub, ip)
	effective = matched && sub.Enable && valid
	return
}

// ---------------------------------------------------------------------------
// HTTP API routing
// ---------------------------------------------------------------------------

func (m *ipfilterManager) handle(w http.ResponseWriter, r *http.Request, path string) {
	rest := strings.TrimPrefix(path, "/api/ipfliter")
	if rest == path {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	seg := strings.Split(strings.Trim(rest, "/"), "/")
	if len(seg) == 1 && seg[0] == "" {
		seg = nil
	}

	// Rule / subrule endpoints.
	if len(seg) >= 1 && seg[0] == "list" {
		switch {
		case len(seg) == 1 && r.Method == http.MethodGet:
			m.handleListRules(w, r)
			return
		case len(seg) == 1 && r.Method == http.MethodPost:
			m.handleAddRule(w, r)
			return
		case len(seg) == 1 && seg[0] == "list" && false:
			return
		}
	}
	if len(seg) >= 1 && seg[0] == "listlite" && len(seg) == 1 && r.Method == http.MethodGet {
		m.handleListLite(w, r)
		return
	}
	if len(seg) == 2 && seg[0] == "list" && seg[1] == "subrulelist" && r.Method == http.MethodGet {
		// handled by len 3 below
	}
	if len(seg) == 3 && seg[0] == "list" && seg[1] == "subrulelist" && r.Method == http.MethodGet {
		m.handleSubRuleList(w, r, seg[2])
		return
	}
	if len(seg) == 4 && seg[0] == "list" && seg[1] == "subrulelist" && seg[2] == "order" && r.Method == http.MethodPut {
		m.handleOrderSubRules(w, r, seg[3])
		return
	}
	if len(seg) == 2 && seg[0] == "list" {
		switch r.Method {
		case http.MethodGet:
			m.handleGetRule(w, r, seg[1])
			return
		case http.MethodPut:
			m.handlePutRule(w, r, seg[1])
			return
		case http.MethodDelete:
			m.handleDeleteRule(w, r, seg[1])
			return
		case http.MethodPost:
			m.handleAddSubRule(w, r, seg[1])
			return
		}
	}
	if len(seg) == 3 && seg[0] == "list" {
		switch r.Method {
		case http.MethodGet:
			m.handleGetSubRule(w, r, seg[1], seg[2])
			return
		case http.MethodPut:
			m.handlePutSubRule(w, r, seg[1], seg[2])
			return
		case http.MethodDelete:
			m.handleDeleteSubRule(w, r, seg[1], seg[2])
			return
		}
	}
	if len(seg) == 4 && seg[0] == "list" && seg[3] == "match" && r.Method == http.MethodPost {
		m.handleMatchSubRule(w, r, seg[1], seg[2])
		return
	}
	if len(seg) == 4 && seg[0] == "list" && r.Method == http.MethodGet {
		m.handleEnableSubRule(w, r, seg[1], seg[2], seg[3])
		return
	}

	if len(seg) == 1 && seg[0] == "autorecordipconf" {
		switch r.Method {
		case http.MethodGet:
			m.handleGetAutoRecord(w, r)
			return
		case http.MethodPut:
			m.handlePutAutoRecord(w, r)
			return
		}
	}
	if len(seg) == 1 && seg[0] == "oneclickrecord" && r.Method == http.MethodGet {
		writeIPFJSON(w, map[string]any{"msg": "InsufficientPermissions", "ret": 5})
		return
	}

	// Port trap endpoints.
	if len(seg) >= 1 && seg[0] == "porttrapconf" && len(seg) == 1 {
		switch r.Method {
		case http.MethodGet:
			m.handleGetPortTrapConf(w, r)
			return
		case http.MethodPut:
			m.handlePutPortTrapConf(w, r)
			return
		}
	}
	if len(seg) >= 2 && seg[0] == "porttrap" {
		m.handlePortTrap(w, r, seg[1:])
		return
	}
	if len(seg) >= 1 && seg[0] == "portal" && len(seg) == 2 && seg[1] == "target" && r.Method == http.MethodGet {
		m.handlePortalTarget(w, r)
		return
	}

	// Ban / member records / diagnosis endpoints.
	if len(seg) >= 1 && seg[0] == "member-records" {
		switch {
		case len(seg) == 2 && r.Method == http.MethodGet:
			m.handleMemberRecords(w, r, seg[1])
			return
		case len(seg) == 3 && seg[2] == "summary" && r.Method == http.MethodGet:
			m.handleMemberSummary(w, r, seg[1])
			return
		case len(seg) == 3 && seg[2] == "remove" && r.Method == http.MethodPost:
			m.handleRemoveRuleMembers(w, r, seg[1])
			return
		}
	}
	if len(seg) == 1 && seg[0] == "diagnose" && r.Method == http.MethodGet {
		m.handleDiagnose(w, r)
		return
	}
	if len(seg) == 2 && seg[0] == "rule-log" && r.Method == http.MethodGet {
		m.handleRuleLog(w, r, seg[1])
		return
	}
	if len(seg) >= 1 && seg[0] == "ban-history" {
		if len(seg) == 1 && r.Method == http.MethodGet {
			m.handleBanHistory(w, r)
			return
		}
		if len(seg) == 2 && seg[1] == "export" && r.Method == http.MethodGet {
			m.handleBanHistoryExport(w, r)
			return
		}
	}
	if len(seg) == 1 && seg[0] == "ban-settings" {
		switch r.Method {
		case http.MethodGet:
			m.handleGetBanSettings(w, r)
			return
		case http.MethodPut:
			m.handlePutBanSettings(w, r)
			return
		}
	}
	if len(seg) == 1 && seg[0] == "bans" && r.Method == http.MethodPost {
		m.handleAddBan(w, r)
		return
	}
	if len(seg) == 2 && seg[0] == "bans" && r.Method == http.MethodPatch {
		m.handleEditBan(w, r, seg[1])
		return
	}
	if len(seg) == 2 && seg[0] == "members" && seg[1] == "remove-exact" && r.Method == http.MethodPost {
		m.handleRemoveExactMember(w, r)
		return
	}
	if len(seg) == 3 && seg[0] == "porttrap" && seg[1] == "exact" && r.Method == http.MethodDelete {
		m.handleRemoveExactTrapMember(w, r, seg[2])
		return
	}

	// Collections and rule members endpoints.
	if len(seg) >= 1 && seg[0] == "collections" {
		switch {
		case len(seg) == 1 && r.Method == http.MethodGet:
			m.handleListCollections(w, r)
			return
		case len(seg) == 2 && r.Method == http.MethodPut:
			m.handleSaveCollection(w, r, seg[1])
			return
		case len(seg) == 3 && seg[2] == "members" && r.Method == http.MethodGet:
			m.handleListCollectionMembers(w, r, seg[1])
			return
		case len(seg) == 3 && seg[2] == "bind" && r.Method == http.MethodPost:
			m.handleBindCollection(w, r, seg[1])
			return
		}
	}
	if len(seg) == 4 && seg[0] == "rules" && seg[3] == "members" {
		switch r.Method {
		case http.MethodGet:
			m.handleListRuleMembers(w, r, seg[1], seg[2])
			return
		case http.MethodPut:
			m.handleReplaceRuleMembers(w, r, seg[1], seg[2])
			return
		}
	}
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

// ---------------------------------------------------------------------------
// Rules and subrules
// ---------------------------------------------------------------------------

func (m *ipfilterManager) handleListRules(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	type item struct {
		LogStream string `json:"LogStream"`
		Key       string `json:"Key"`
		Name      string `json:"Name"`
		Action    int    `json:"Action"`
	}
	list := make([]item, 0, len(m.policy.Configuration.RuleList))
	for _, rule := range m.policy.Configuration.RuleList {
		if rule == nil {
			continue
		}
		list = append(list, item{LogStream: "ipfilter_rule_" + sha256HexString(rule.Key), Key: rule.Key, Name: rule.Name, Action: rule.Action})
	}
	writeIPFJSON(w, map[string]any{"list": list, "ret": 0})
}

func (m *ipfilterManager) handleAddRule(w http.ResponseWriter, r *http.Request) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFJSON(w, ipfRet("BindJSONError "+err.Error(), 2))
		return
	}
	var req struct {
		Name   string `json:"Name"`
		Action int    `json:"Action"`
	}
	if err := decodeIPFJSON(body, &req); err != nil {
		writeIPFBindError(w, err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if req.Name == "" {
		writeIPFJSON(w, ipfRet("RuleNameCannotBeEmpty", 7))
		return
	}
	if len(m.policy.Configuration.RuleList) >= 4 {
		writeIPFJSON(w, ipfRet("InsufficientPermissionsToAddNewRule", 6))
		return
	}
	key := randomAlnum(16)
	for m.findRuleLocked(key) != nil {
		key = randomAlnum(16)
	}
	rule := &ipfilterRule{Name: req.Name, Key: key, Action: req.Action, SubRuleList: nil, AutoRecordTxtLimit: 0, AutoRecordMemLimit: 0}
	m.policy.Configuration.RuleList = append(m.policy.Configuration.RuleList, rule)
	m.saveLocked()
	writeIPFJSON(w, map[string]any{"Key": key, "ret": 0})
}

func (m *ipfilterManager) handleListLite(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	type subItem struct {
		Key    string `json:"Key"`
		Remark string `json:"Remark"`
	}
	type item struct {
		Key         string    `json:"Key"`
		Name        string    `json:"Name"`
		SubRuleList []subItem `json:"SubRuleList"`
	}
	list := make([]item, 0, len(m.policy.Configuration.RuleList))
	for _, rule := range m.policy.Configuration.RuleList {
		if rule == nil {
			continue
		}
		var subs []subItem
		if len(rule.SubRuleList) > 0 {
			subs = make([]subItem, 0, len(rule.SubRuleList))
			for _, s := range rule.SubRuleList {
				if s != nil {
					subs = append(subs, subItem{Key: s.Key, Remark: s.Remark})
				}
			}
		}
		list = append(list, item{Key: rule.Key, Name: rule.Name, SubRuleList: subs})
	}
	writeIPFJSON(w, map[string]any{"list": list, "ret": 0, "unclaimedCollections": nil})
}

type ipfilterSubRuleListItem struct {
	EffectiveDeadline           int64                 `json:"EffectiveDeadline,omitempty"`
	Key                         string                `json:"Key"`
	Enable                      bool                  `json:"Enable"`
	Remark                      string                `json:"Remark"`
	Type                        string                `json:"Type"`
	LongTermValid               bool                  `json:"LongTermValid"`
	ValidTimestamp              int64                 `json:"ValidTimestamp"`
	MemberSource                string                `json:"MemberSource,omitempty"`
	CollectionKey               string                `json:"CollectionKey,omitempty"`
	IPTextSets                  string                `json:"IPTextSets"`
	InvalidIPTextEntryCount     int                   `json:"InvalidIPTextEntryCount"`
	InvalidIPTextEntriesPreview []interface{}         `json:"InvalidIPTextEntriesPreview"`
	IPDBKeyWords                string                `json:"IPDBKeyWords"`
	IPTextSetsCount             int                   `json:"IPTextSetsCount"`
	AutoDeleteOnExpiry          bool                  `json:"AutoDeleteOnExpiry"`
	IPInfoKeywordFilter         ipfilterKeywordFilter `json:"IPInfoKeywordFilter"`
}

func (m *ipfilterManager) subListItem(s *ipfilterSubRule) ipfilterSubRuleListItem {
	item := ipfilterSubRuleListItem{
		Key:                         s.Key,
		Enable:                      s.Enable,
		Remark:                      s.Remark,
		Type:                        s.Type,
		LongTermValid:               s.LongTermValid,
		ValidTimestamp:              s.ValidTimestamp,
		MemberSource:                s.MemberSource,
		CollectionKey:               s.CollectionKey,
		IPTextSets:                  s.IPTextSets,
		InvalidIPTextEntryCount:     s.InvalidIPTextEntryCount,
		InvalidIPTextEntriesPreview: s.InvalidIPTextEntriesPreview,
		IPDBKeyWords:                s.IPDBKeyWords,
		AutoDeleteOnExpiry:          s.AutoDeleteOnExpiry,
		IPInfoKeywordFilter:         s.IPInfoKeywordFilter,
	}
	if !s.LongTermValid && s.ValidTimestamp > 0 {
		item.EffectiveDeadline = s.ValidTimestamp
	}
	if s.Type == "txt" {
		item.IPTextSetsCount = len(strings.Fields(s.IPTextSets))
	}
	return item
}

func (m *ipfilterManager) handleSubRuleList(w http.ResponseWriter, r *http.Request, key string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rule := m.findRuleLocked(key)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 3))
		return
	}
	var items []ipfilterSubRuleListItem
	if len(rule.SubRuleList) > 0 {
		items = make([]ipfilterSubRuleListItem, 0, len(rule.SubRuleList))
		for _, s := range rule.SubRuleList {
			if s != nil {
				items = append(items, m.subListItem(s))
			}
		}
	}
	writeIPFJSON(w, map[string]any{"ret": 0, "subRuleList": items})
}

func (m *ipfilterManager) handleOrderSubRules(w http.ResponseWriter, r *http.Request, key string) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFBindError(w, err)
		return
	}
	var keys []string
	if err := decodeIPFJSON(body, &keys); err != nil {
		writeIPFBindError(w, err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rule := m.findRuleLocked(key)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 3))
		return
	}
	if len(keys) != len(rule.SubRuleList) {
		writeIPFJSON(w, ipfRet(fmt.Sprintf("OrderListCountMismatch: submitted %d keys but actual subRule count is %d", len(keys), len(rule.SubRuleList)), 3))
		return
	}
	byKey := map[string]*ipfilterSubRule{}
	for _, s := range rule.SubRuleList {
		if s != nil {
			byKey[s.Key] = s
		}
	}
	ordered := make([]*ipfilterSubRule, 0, len(keys))
	seen := map[string]bool{}
	for _, k := range keys {
		s, ok := byKey[k]
		if !ok {
			writeIPFJSON(w, ipfRet("SubRuleNotFoundForKey "+k, 3))
			return
		}
		if seen[k] {
			writeIPFJSON(w, ipfRet("SubRuleNotFoundForKey "+k, 3))
			return
		}
		seen[k] = true
		ordered = append(ordered, s)
	}
	if len(ordered) == 0 {
		rule.SubRuleList = nil
	} else {
		rule.SubRuleList = ordered
	}
	m.saveLocked()
	writeIPFJSON(w, ipfRet("", 0))
}

func (m *ipfilterManager) handleAddSubRule(w http.ResponseWriter, r *http.Request, key string) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFBindError(w, err)
		return
	}
	var sub ipfilterSubRule
	if err := decodeIPFJSON(body, &sub); err != nil {
		writeIPFBindError(w, err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rule := m.findRuleLocked(key)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 3))
		return
	}
	if msg, ret := m.normalizeSubRuleLocked(&sub, false); ret != 0 {
		writeIPFJSON(w, ipfRet(msg, ret))
		return
	}
	sub.Key = randomAlnum(16)
	for findSubRule(rule, sub.Key) != nil {
		sub.Key = randomAlnum(16)
	}
	rule.SubRuleList = append(rule.SubRuleList, &sub)
	m.appendRuleLogLocked(rule.Key, "sub_added "+sub.Key, map[string]any{
		"accept":     false,
		"action":     "sub_added",
		"ruleKey":    rule.Key,
		"subRuleKey": sub.Key,
	})
	m.saveLocked()
	writeIPFJSON(w, ipfRet("", 0))
}

func (m *ipfilterManager) handleGetRule(w http.ResponseWriter, r *http.Request, key string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rule := m.findRuleLocked(key)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 3))
		return
	}
	rev := m.ruleRevision(rule)
	metadataOnly := r.URL.Query().Get("metadataOnly") == "true"
	view := rule
	if metadataOnly {
		cp := *rule
		cp.SubRuleList = nil
		view = &cp
	}
	writeIPFJSON(w, map[string]any{
		"editRevision": rev,
		"metadataOnly": metadataOnly,
		"ret":          0,
		"rule":         view,
	})
}

type ipfilterRulePutRequest struct {
	SubnetPolicies     *ipfilterSubnetPolicies `json:"SubnetPolicies"`
	Name               string                  `json:"Name"`
	Key                string                  `json:"Key"`
	Action             int                     `json:"Action"`
	SubRuleList        []*ipfilterSubRule      `json:"SubRuleList"`
	AutoRecordTxtLimit int                     `json:"AutoRecordTxtLimit"`
	AutoRecordMemLimit int                     `json:"AutoRecordMemLimit"`
	EditRevision       string                  `json:"EditRevision"`
	MetadataOnly       bool                    `json:"MetadataOnly"`
}

func validateSubnetPolicy(p ipfilterSubnetPolicy, v6 bool, action int) (string, int) {
	if len(p.Exclusions) > 0x2000 {
		return "subnet exclusions too long", 7
	}
	isOff := p.Mode == "" || p.Mode == "off"
	if p.Exclusions != "" {
		for _, f := range strings.Fields(p.Exclusions) {
			pref, err := netip.ParsePrefix(f)
			if err != nil || pref.Addr().Is4() == v6 || pref.Addr().Is4In6() {
				return fmt.Sprintf("invalid subnet exclusion %q", f), 7
			}
		}
	}
	if isOff {
		return "", 0
	}
	minPrefix, maxPrefix := 16, 28
	if v6 {
		minPrefix, maxPrefix = 24, 64
	}
	prefixErr := fmt.Sprintf("invalid subnet policy mode or prefix (/%d to /%d)", minPrefix, maxPrefix)
	if action != 1 || (p.Mode != "observe" && p.Mode != "block") {
		return prefixErr, 7
	}
	if p.PrefixBits < minPrefix || p.PrefixBits > maxPrefix {
		return prefixErr, 7
	}
	if p.Threshold < 3 || p.Threshold > 65536 {
		return "invalid distinct IP threshold", 7
	}
	if !v6 {
		limit := 1 << uint(32-p.PrefixBits)
		if p.Threshold > limit {
			return "invalid distinct IP threshold", 7
		}
	}
	if p.WindowSeconds < 1 || p.WindowSeconds > 86400 || p.BanSeconds < 1 || p.BanSeconds > 2592000 {
		return "invalid subnet observation window or ban duration", 7
	}
	return "", 0
}

func validateSubnetPolicies(p *ipfilterSubnetPolicies, action int) (string, int) {
	if p == nil {
		return "", 0
	}
	if msg, ret := validateSubnetPolicy(p.IPv4, false, action); ret != 0 {
		return msg, ret
	}
	if msg, ret := validateSubnetPolicy(p.IPv6, true, action); ret != 0 {
		return msg, ret
	}
	return "", 0
}

func (m *ipfilterManager) handlePutRule(w http.ResponseWriter, r *http.Request, key string) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFBindError(w, err)
		return
	}
	var req ipfilterRulePutRequest
	if err := decodeIPFJSON(body, &req); err != nil {
		writeIPFBindError(w, err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rule := m.findRuleLocked(key)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 6))
		return
	}
	name := req.Name
	action := req.Action
	switch key {
	case "blacklist", "globalblacklist":
		action = 1
		name = key
	case "whitelist":
		action = 0
		name = "whitelist"
	}
	if name == "" {
		writeIPFJSON(w, ipfRet("RuleNameCannotBeEmpty", 7))
		return
	}
	if msg, ret := validateSubnetPolicies(req.SubnetPolicies, action); ret != 0 {
		writeIPFJSON(w, ipfRet(msg, ret))
		return
	}
	currentRev := m.ruleRevision(rule)
	if req.MetadataOnly {
		if req.EditRevision != currentRev {
			writeIPFJSON(w, ipfRet("", 0))
			return
		}
		rule.Name = name
		rule.Action = action
		rule.AutoRecordTxtLimit = req.AutoRecordTxtLimit
		rule.AutoRecordMemLimit = req.AutoRecordMemLimit
		if req.SubnetPolicies != nil {
			rule.SubnetPolicies = *req.SubnetPolicies
		}
		m.appendRuleLogLocked(rule.Key, "rule_updated", map[string]any{
			"accept":     false,
			"action":     "rule_updated",
			"ruleKey":    rule.Key,
			"subRuleKey": "",
		})
		m.saveLocked()
		writeIPFJSON(w, ipfRet("", 0))
		return
	}
	if req.EditRevision == "" || req.EditRevision != currentRev {
		writeIPFJSON(w, ipfRet("RuleEditConflict", 6))
		return
	}
	newSubs := []*ipfilterSubRule(nil)
	if len(req.SubRuleList) > 0 {
		for i, s := range req.SubRuleList {
			if s == nil {
				writeIPFJSON(w, ipfRet(fmt.Sprintf("subrule at index %d is null", i), 7))
				return
			}
			switch s.Type {
			case "txt":
				if bad, err := validateIPTextSets(s.IPTextSets); err != nil {
					_ = err
					writeIPFJSON(w, ipfRet("invalid IP or CIDR: "+bad, 7))
					return
				}
				s.InvalidIPTextEntryCount = 0
				s.InvalidIPTextEntriesPreview = nil
			case "ip_info_keyword":
				f := &s.IPInfoKeywordFilter
				if len(f.IncludeKeywords) == 0 && len(f.ExcludeKeywords) == 0 {
					writeIPFJSON(w, ipfRet("IPInfoKeywordFilterKeywordsCannotBeEmpty", 7))
					return
				}
				if f.Source == "" {
					f.Source = "basic"
				}
				for i, v := range f.IncludeKeywords {
					if str, ok := v.(string); ok {
						f.IncludeKeywords[i] = strings.TrimSpace(str)
					}
				}
				for i, v := range f.ExcludeKeywords {
					if str, ok := v.(string); ok {
						f.ExcludeKeywords[i] = strings.TrimSpace(str)
					}
				}
			case "ipdb", "ipdb_all":
				writeIPFJSON(w, ipfRet("InsufficientPermissions", 5))
				return
			case "collection":
				writeIPFJSON(w, ipfRet("create a text subrule for new members", 6))
				return
			}
		}
		used := map[string]bool{}
		for _, s := range req.SubRuleList {
			if s.Key == "" {
				k := randomAlnum(16)
				for used[k] || findSubRule(rule, k) != nil {
					k = randomAlnum(16)
				}
				s.Key = k
			}
			used[s.Key] = true
		}
		newSubs = req.SubRuleList
	}
	rule.Name = name
	rule.Action = action
	rule.AutoRecordTxtLimit = req.AutoRecordTxtLimit
	rule.AutoRecordMemLimit = req.AutoRecordMemLimit
	if req.SubnetPolicies != nil {
		rule.SubnetPolicies = *req.SubnetPolicies
	} else {
		rule.SubnetPolicies = ipfilterSubnetPolicies{}
	}
	rule.SubRuleList = newSubs
	m.appendRuleLogLocked(rule.Key, "rule_updated", map[string]any{
		"accept":     false,
		"action":     "rule_updated",
		"ruleKey":    rule.Key,
		"subRuleKey": "",
	})
	m.saveLocked()
	writeIPFJSON(w, ipfRet("", 0))
}

func (m *ipfilterManager) handleDeleteRule(w http.ResponseWriter, r *http.Request, key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rule := m.findRuleLocked(key)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 6))
		return
	}
	if key == "globalblacklist" || key == "blacklist" || key == "whitelist" {
		writeIPFJSON(w, ipfRet("CannotDeleteDefaultRule", 6))
		return
	}
	for _, b := range m.bans {
		if b != nil && b.RuleKey == key && banActive(b) {
			writeIPFJSON(w, ipfRet("IP filter rule has active bans", 6))
			return
		}
	}
	list := m.policy.Configuration.RuleList[:0]
	for _, rr := range m.policy.Configuration.RuleList {
		if rr != nil && rr.Key == key {
			continue
		}
		list = append(list, rr)
	}
	m.policy.Configuration.RuleList = list
	delete(m.logs, key)
	m.saveLocked()
	writeIPFJSON(w, ipfRet("", 0))
}

func (m *ipfilterManager) handleGetSubRule(w http.ResponseWriter, r *http.Request, key, subKey string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rule := m.findRuleLocked(key)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 3))
		return
	}
	sub := findSubRule(rule, subKey)
	if sub == nil {
		writeIPFJSON(w, ipfRet("SubRuleNotFoundForKey ["+subKey+"]", 4))
		return
	}
	writeIPFJSON(w, map[string]any{
		"editRevision": m.subRevision(sub),
		"ret":          0,
		"subRule":      sub,
	})
}

type ipfilterSubRulePutRequest struct {
	ipfilterSubRule
	EditRevision string `json:"EditRevision"`
}

func (m *ipfilterManager) handlePutSubRule(w http.ResponseWriter, r *http.Request, key, subKey string) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFBindError(w, err)
		return
	}
	var req ipfilterSubRulePutRequest
	if err := decodeIPFJSON(body, &req); err != nil {
		writeIPFBindError(w, err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rule := m.findRuleLocked(key)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 3))
		return
	}
	sub := findSubRule(rule, subKey)
	if sub == nil {
		writeIPFJSON(w, ipfRet("SubRuleNotFoundForKey ["+subKey+"]", 3))
		return
	}
	if req.EditRevision == "" || req.EditRevision != m.subRevision(sub) {
		writeIPFJSON(w, ipfRet("RuleEditConflict", 3))
		return
	}
	if req.Key != "" && req.Key != subKey {
		writeIPFJSON(w, ipfRet("SubRuleConfigurationError key mismatch", 3))
		return
	}
	next := req.ipfilterSubRule
	if next.Key == "" {
		next.Key = subKey
	}
	if msg, ret := m.normalizeSubRuleLocked(&next, true); ret != 0 {
		writeIPFJSON(w, ipfRet(msg, ret))
		return
	}
	next.Key = subKey
	*sub = next
	m.appendRuleLogLocked(rule.Key, "sub_updated "+subKey, map[string]any{
		"accept":     false,
		"action":     "sub_updated",
		"ruleKey":    rule.Key,
		"subRuleKey": subKey,
	})
	m.saveLocked()
	writeIPFJSON(w, ipfRet("", 0))
}

func (m *ipfilterManager) handleDeleteSubRule(w http.ResponseWriter, r *http.Request, key, subKey string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rule := m.findRuleLocked(key)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 3))
		return
	}
	idx := -1
	for i, s := range rule.SubRuleList {
		if s != nil && s.Key == subKey {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeIPFJSON(w, ipfRet("SubRuleNotFoundForKey ["+subKey+"]", 3))
		return
	}
	rule.SubRuleList = append(rule.SubRuleList[:idx], rule.SubRuleList[idx+1:]...)
	if len(rule.SubRuleList) == 0 {
		rule.SubRuleList = nil
	}
	m.appendRuleLogLocked(rule.Key, "sub_removed "+subKey, map[string]any{
		"accept":     false,
		"action":     "sub_removed",
		"ruleKey":    rule.Key,
		"subRuleKey": subKey,
	})
	m.saveLocked()
	writeIPFJSON(w, ipfRet("", 0))
}

func (m *ipfilterManager) handleMatchSubRule(w http.ResponseWriter, r *http.Request, key, subKey string) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFBindError(w, err)
		return
	}
	var req struct {
		IP string `json:"ip"`
	}
	if err := decodeIPFJSON(body, &req); err != nil {
		writeIPFBindError(w, err)
		return
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	rule := m.findRuleLocked(key)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 3))
		return
	}
	sub := findSubRule(rule, subKey)
	if sub == nil {
		writeIPFJSON(w, ipfRet("SubRuleNotFoundForKey ["+subKey+"]", 3))
		return
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(req.IP))
	if err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPAddress", 1))
		return
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	matched, _, _ := m.ruleMatchIPLocked(rule, sub, addr)
	valid := subRuleValid(sub)
	effective := matched && sub.Enable && valid
	writeIPFJSON(w, map[string]any{
		"result": map[string]any{
			"matched":          matched,
			"effectiveMatched": effective,
			"enabled":          sub.Enable,
			"valid":            valid,
			"type":             sub.Type,
		},
		"ret": 0,
	})
}

func (m *ipfilterManager) handleEnableSubRule(w http.ResponseWriter, r *http.Request, key, subKey, enable string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rule := m.findRuleLocked(key)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 3))
		return
	}
	sub := findSubRule(rule, subKey)
	if sub == nil {
		writeIPFJSON(w, ipfRet("SubRuleNotFoundForKey ["+subKey+"]", 3))
		return
	}
	sub.Enable = enable == "true"
	action := "sub_disabled"
	msg := "sub_disabled " + subKey
	if sub.Enable {
		action = "sub_enabled"
		msg = "sub_enabled " + subKey
	}
	m.appendRuleLogLocked(rule.Key, msg, map[string]any{
		"accept":     false,
		"action":     action,
		"ruleKey":    rule.Key,
		"subRuleKey": subKey,
	})
	m.saveLocked()
	writeIPFJSON(w, ipfRet("", 0))
}

// ---------------------------------------------------------------------------
// Auto-record and port trap
// ---------------------------------------------------------------------------

func (m *ipfilterManager) handleGetAutoRecord(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	writeIPFJSON(w, map[string]any{"configure": m.policy.Configuration.AutoRecordIPConfigure, "ret": 0})
}

func anyToString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func (m *ipfilterManager) handlePutAutoRecord(w http.ResponseWriter, r *http.Request) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFAutoRecordParseError(w)
		return
	}
	var req struct {
		RejectPolicy   json.RawMessage `json:"rejectPolicy"`
		PolicyMigrated bool            `json:"policyMigrated"`
		Enable         bool            `json:"Enable"`
		SafeURL        interface{}     `json:"SafeURL"`
		BasicAccount   interface{}     `json:"BasicAccount"`
		BasicPassword  interface{}     `json:"BasicPassword"`
	}
	if err := decodeIPFJSON(body, &req); err != nil {
		writeIPFAutoRecordParseError(w)
		return
	}
	cfg := ipfilterAutoRecordConfig{
		Enable:        req.Enable,
		SafeURL:       anyToString(req.SafeURL),
		BasicAccount:  anyToString(req.BasicAccount),
		BasicPassword: anyToString(req.BasicPassword),
	}
	if cfg.Enable && (cfg.BasicAccount == "" || cfg.BasicPassword == "") {
		writeIPFJSON(w, ipfRet("UsernameOrPasswordCannotBeEmpty", 1))
		return
	}
	m.mu.Lock()
	m.policy.Configuration.AutoRecordIPConfigure = cfg
	m.saveLocked()
	m.mu.Unlock()
	writeIPFJSON(w, ipfRet("", 0))
}

func (m *ipfilterManager) handleGetPortTrapConf(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cfg := m.portConfig
	invalid := []interface{}{}
	hasInvalid := false
	for _, v := range cfg.DefaultAllowIPs {
		s, ok := v.(string)
		if !ok || parseIPMemberError(s) != nil {
			hasInvalid = true
			invalid = append(invalid, v)
		}
	}
	writeIPFJSON(w, map[string]any{
		"configure": cfg,
		"defaultAllowIPsValidation": map[string]any{
			"hasInvalidEntries": hasInvalid,
			"invalidEntryCount": len(invalid),
			"invalidEntries":    invalid,
		},
		"ret": 0,
	})
}

func validatePortTrapConfig(cfg *ipfilterPortTrapConfig) (string, int) {
	total := len(cfg.TCPPorts) + len(cfg.UDPPorts)
	if total > 20 {
		return fmt.Sprintf("too many ports: %d (max %d)", total, 20), 2
	}
	for _, p := range cfg.TCPPorts {
		if p < 1 || p > 65535 {
			return fmt.Sprintf("invalid TCP port: %d", p), 2
		}
	}
	for _, p := range cfg.UDPPorts {
		if p < 1 || p > 65535 {
			return fmt.Sprintf("invalid UDP port: %d", p), 2
		}
	}
	for _, v := range cfg.DefaultAllowIPs {
		s, ok := v.(string)
		if !ok {
			return fmt.Sprintf("invalid IP or CIDR: %v", v), 2
		}
		if _, _, err := parseIPOrCIDR(s); err != nil {
			return fmt.Sprintf("invalid IP or CIDR: %s", s), 2
		}
	}
	return "", 0
}

func (m *ipfilterManager) handlePutPortTrapConf(w http.ResponseWriter, r *http.Request) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFBindErrorRet(w, err, 1)
		return
	}
	var cfg ipfilterPortTrapConfig
	if err := decodeIPFJSON(body, &cfg); err != nil {
		writeIPFBindErrorRet(w, err, 1)
		return
	}
	if msg, ret := validatePortTrapConfig(&cfg); ret != 0 {
		writeIPFJSON(w, ipfRet(msg, ret))
		return
	}
	if cfg.isZero() {
		m.mu.Lock()
		if m.portConfig.Enable {
			m.appendPortLogLocked("Stopping...", "info")
			m.appendPortLogLocked("Stop signal sent", "info")
			m.appendPortLogLocked(fmt.Sprintf("TCP listeners closed: %d", len(m.portConfig.TCPPorts)), "info")
			m.appendPortLogLocked("UDP listeners closed: 0", "info")
			m.appendPortLogLocked("Stopped", "info")
		} else {
			m.appendPortLogLocked("Not stopping, already stopped", "info")
		}
		m.stopPortTrapListenersLocked()
		m.portConfig = defaultIPFilterPortTrapConfig()
		m.storedPortCfg = m.portConfig
		m.portCfgDirty = true
		m.recomputePortStatsLocked()
		m.saveLocked()
		m.mu.Unlock()
		writeIPFJSON(w, ipfRet("", 0))
		return
	}
	m.mu.Lock()
	wasEnabled := m.portConfig.Enable
	if wasEnabled {
		m.appendPortLogLocked("Stopping...", "info")
		m.appendPortLogLocked("Stop signal sent", "info")
		m.appendPortLogLocked(fmt.Sprintf("TCP listeners closed: %d", len(m.portConfig.TCPPorts)), "info")
		m.appendPortLogLocked("UDP listeners closed: 0", "info")
		m.appendPortLogLocked("Stopped", "info")
	} else {
		m.appendPortLogLocked("Not stopping, already stopped", "info")
	}
	m.stopPortTrapListenersLocked()
	m.portConfig = cfg
	m.storedPortCfg = cfg
	m.portCfgDirty = true
	if cfg.Enable {
		m.startPortTrapListenersLocked()
	}
	m.recomputePortStatsLocked()
	if cfg.Enable {
		m.appendPortLogLocked(fmt.Sprintf("Starting with %d TCP ports (UDP support disabled)", len(cfg.TCPPorts)), "info")
		for _, p := range cfg.TCPPorts {
			m.appendPortLogLocked(fmt.Sprintf("Listening on TCP port %d", p), "info")
		}
	}
	m.saveLocked()
	m.mu.Unlock()
	writeIPFJSON(w, ipfRet("", 0))
}

func (m *ipfilterManager) handlePortTrap(w http.ResponseWriter, r *http.Request, seg []string) {
	// /porttrap/exact/:ip DELETE
	if len(seg) == 2 && seg[0] == "exact" && r.Method == http.MethodDelete {
		m.handleRemoveExactTrapMember(w, r, seg[1])
		return
	}
	if len(seg) == 1 && seg[0] == "stats" && r.Method == http.MethodGet {
		m.mu.RLock()
		st := m.portStats
		st.Running = m.portConfig.Enable
		st.TCPListenerCount = len(m.tcpListeners)
		st.UDPListenerCount = 0
		st.UniqueIPCount = len(m.blockedIPs)
		m.mu.RUnlock()
		writeIPFJSON(w, map[string]any{"ret": 0, "stats": st})
		return
	}
	if len(seg) == 2 && seg[0] == "stats" && seg[1] == "reset" && r.Method == http.MethodPost {
		m.mu.Lock()
		m.portStats.TotalCaptureCount = 0
		m.portStats.UniqueIPCount = 0
		m.savePortTrapLocked()
		m.mu.Unlock()
		writeIPFJSON(w, ipfRet("", 0))
		return
	}
	if len(seg) >= 1 && seg[0] == "logs" {
		if len(seg) == 1 && r.Method == http.MethodGet {
			m.handlePortTrapLogs(w, r)
			return
		}
		if len(seg) == 2 && seg[1] == "last" && r.Method == http.MethodGet {
			m.handlePortTrapLogsLast(w, r)
			return
		}
	}
	if len(seg) >= 1 && seg[0] == "blockedips" {
		m.handlePortTrapBlocked(w, r, seg[1:])
		return
	}
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

func (m *ipfilterManager) handlePortTrapLogs(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	total := len(m.portLogs)
	start := (page - 1) * pageSize
	var items []ipfilterPortLog
	for i := 0; i < pageSize; i++ {
		idx := total - 1 - (start + i)
		if idx < 0 {
			break
		}
		items = append(items, m.portLogs[idx])
	}
	if len(items) == 0 {
		items = nil
	}
	writeIPFJSON(w, map[string]any{"logs": items, "page": page, "pageSize": pageSize, "ret": 0, "total": total})
}

func (m *ipfilterManager) handlePortTrapLogsLast(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var items []ipfilterPortLog
	if len(m.portLogs) > 0 {
		items = append(items, m.portLogs...)
	}
	writeIPFJSON(w, map[string]any{"logs": items, "ret": 0})
}

func (m *ipfilterManager) sortedBlockedIPsLocked() []*ipfilterPortBlocked {
	ips := make([]string, 0, len(m.blockedIPs))
	for ip := range m.blockedIPs {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	out := make([]*ipfilterPortBlocked, 0, len(ips))
	for _, ip := range ips {
		out = append(out, m.blockedIPs[ip])
	}
	return out
}

func (m *ipfilterManager) handlePortTrapBlocked(w http.ResponseWriter, r *http.Request, seg []string) {
	if len(seg) == 0 && r.Method == http.MethodGet {
		m.mu.RLock()
		defer m.mu.RUnlock()
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		pageSize, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
		if pageSize <= 0 {
			pageSize = 20
		}
		if pageSize > 100 {
			pageSize = 100
		}
		all := m.sortedBlockedIPsLocked()
		total := len(all)
		start := (page - 1) * pageSize
		var items []*ipfilterPortBlocked
		if start < total {
			end := start + pageSize
			if end > total {
				end = total
			}
			items = append(items, all[start:end]...)
		}
		writeIPFJSON(w, map[string]any{"ips": items, "page": page, "pageSize": pageSize, "ret": 0, "total": total})
		return
	}
	if len(seg) == 1 && seg[0] == "search" && r.Method == http.MethodGet {
		m.mu.RLock()
		defer m.mu.RUnlock()
		q := r.URL.Query().Get("q")
		st := r.URL.Query().Get("searchType")
		if st != "exact" && st != "fuzzy" {
			st = "fuzzy"
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		pageSize, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
		if pageSize <= 0 {
			pageSize = 20
		}
		if pageSize > 100 {
			pageSize = 100
		}
		all := m.sortedBlockedIPsLocked()
		filtered := make([]*ipfilterPortBlocked, 0)
		for _, b := range all {
			if q == "" || (st == "exact" && b.IP == q) || (st != "exact" && strings.Contains(b.IP, q)) {
				filtered = append(filtered, b)
			}
		}
		total := len(filtered)
		start := (page - 1) * pageSize
		var items []*ipfilterPortBlocked
		if start < total {
			end := start + pageSize
			if end > total {
				end = total
			}
			items = append(items, filtered[start:end]...)
		}
		writeIPFJSON(w, map[string]any{"ips": items, "page": page, "pageSize": pageSize, "query": q, "ret": 0, "searchType": st, "total": total})
		return
	}
	if len(seg) == 1 && seg[0] == "stats" && r.Method == http.MethodGet {
		m.mu.RLock()
		defer m.mu.RUnlock()
		ports := map[string]int{}
		protocols := map[string]int{}
		for _, b := range m.blockedIPs {
			protocols[b.Protocol]++
			ports[strconv.Itoa(b.Port)]++
		}
		writeIPFJSON(w, map[string]any{"ret": 0, "stats": map[string]any{"ports": ports, "protocols": protocols, "total": len(m.blockedIPs)}})
		return
	}
	if len(seg) == 1 && seg[0] == "export" && r.Method == http.MethodGet {
		m.mu.RLock()
		defer m.mu.RUnlock()
		all := m.sortedBlockedIPsLocked()
		if len(all) == 0 {
			all = nil
		}
		writeIPFJSON(w, map[string]any{"records": all, "ret": 0, "total": len(m.blockedIPs)})
		return
	}
	if len(seg) == 1 && seg[0] == "refresh-ipinfo" && r.Method == http.MethodPost {
		writeIPFJSON(w, map[string]any{"count": 0, "ret": 0})
		return
	}
	if len(seg) == 1 && seg[0] == "batch-delete" && r.Method == http.MethodPost {
		body, _ := readIPFBody(r, 0)
		var mbody map[string]json.RawMessage
		badReq := func() {
			w.Header()["Content-Type"] = nil
			w.WriteHeader(http.StatusBadRequest)
			b, _ := json.Marshal(map[string]any{"msg": "Invalid request", "ret": 2})
			_, _ = w.Write(b)
		}
		if err := json.Unmarshal(body, &mbody); err != nil {
			badReq()
			return
		}
		var raw json.RawMessage
		found := false
		for k, v := range mbody {
			if strings.EqualFold(k, "ips") {
				raw = v
				found = true
				break
			}
		}
		if !found {
			badReq()
			return
		}
		var ips []string
		if err := json.Unmarshal(raw, &ips); err != nil {
			badReq()
			return
		}
		if len(ips) == 0 {
			writeIPFJSON(w, ipfRet("IPs list is empty", 1))
			return
		}
		m.mu.Lock()
		deleted := 0
		for _, ip := range ips {
			if _, ok := m.blockedIPs[ip]; ok {
				delete(m.blockedIPs, ip)
				deleted++
			}
		}
		m.appendPortLogLocked(fmt.Sprintf("Deleted %d IP records", deleted), "info")
		m.recomputePortStatsLocked()
		m.savePortTrapLocked()
		m.mu.Unlock()
		writeIPFJSON(w, map[string]any{"deletedCount": deleted, "ret": 0})
		return
	}
	if len(seg) == 1 && seg[0] == "clear" && r.Method == http.MethodPost {
		m.mu.Lock()
		deleted := len(m.blockedIPs)
		m.blockedIPs = map[string]*ipfilterPortBlocked{}
		m.appendPortLogLocked(fmt.Sprintf("Deleted %d IP records", deleted), "info")
		m.recomputePortStatsLocked()
		m.savePortTrapLocked()
		m.mu.Unlock()
		writeIPFJSON(w, ipfRet("", 0))
		return
	}
	if len(seg) == 1 && r.Method == http.MethodGet {
		ip := seg[0]
		m.mu.RLock()
		b, ok := m.blockedIPs[ip]
		m.mu.RUnlock()
		if !ok {
			writeIPFJSON(w, ipfRet("IP not found in records", 3))
			return
		}
		writeIPFJSON(w, map[string]any{"record": b, "ret": 0})
		return
	}
	if len(seg) == 1 && r.Method == http.MethodDelete {
		ip := seg[0]
		m.mu.Lock()
		delete(m.blockedIPs, ip)
		m.appendPortLogLocked("Deleted IP record: "+ip, "info")
		m.recomputePortStatsLocked()
		m.savePortTrapLocked()
		m.mu.Unlock()
		writeIPFJSON(w, ipfRet("", 0))
		return
	}
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

func (m *ipfilterManager) handleRemoveExactTrapMember(w http.ResponseWriter, r *http.Request, ip string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.blockedIPs[ip]; !ok {
		writeIPFJSON(w, ipfRet("InvalidIPFilterMember", 1))
		return
	}
	delete(m.blockedIPs, ip)
	m.appendPortLogLocked("Deleted IP record: "+ip, "info")
	m.recomputePortStatsLocked()
	m.savePortTrapLocked()
	writeIPFJSON(w, ipfRet("", 0))
}

func (m *ipfilterManager) handlePortalTarget(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ruleKey := q.Get("rule")
	subKey := q.Get("sub")
	accept := q.Get("accept") == "true"
	target := map[string]any{
		"rule":      ruleKey,
		"accept":    accept,
		"view":      true,
		"add":       true,
		"remove":    true,
		"name":      "",
		"type":      "",
		"available": false,
	}
	if subKey != "" {
		target["sub"] = subKey
	}
	m.mu.RLock()
	rule := m.findRuleLocked(ruleKey)
	if rule != nil && accept == (rule.Action == 0) {
		if subKey == "" {
			target["name"] = rule.Name
			target["type"] = "members"
			target["available"] = true
		} else if sub := findSubRule(rule, subKey); sub != nil {
			target["name"] = rule.Name + " / " + sub.Remark
			target["type"] = sub.Type
			target["available"] = true
		}
	}
	m.mu.RUnlock()
	writeIPFJSON(w, map[string]any{"ret": 0, "target": target})
}

// ---------------------------------------------------------------------------
// Bans, member records and logs
// ---------------------------------------------------------------------------

func banActive(b *ipfilterBan) bool {
	if b == nil || b.EndedAt != nil {
		return false
	}
	if b.ExpiresAt != nil && !b.ExpiresAt.After(time.Now()) {
		return false
	}
	return true
}

func banMatchesIP(b *ipfilterBan, ip netip.Addr) bool {
	if b == nil {
		return false
	}
	p, _, err := parseIPOrCIDR(b.Address)
	if err != nil {
		return false
	}
	return p.Contains(ip)
}

func parseBanAddress(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return "", fmt.Errorf("ParsePrefix(%q): unable to parse IP", raw)
		}
		if p.Addr().Is4In6() {
			a := p.Addr().Unmap()
			bits := p.Bits() - 96
			if bits < 0 {
				bits = 0
			}
			p = netip.PrefixFrom(a, bits)
		}
		return p.Masked().String(), nil
	}
	a, err := netip.ParseAddr(raw)
	if err != nil {
		return "", fmt.Errorf("ParseAddr(%q): unable to parse IP", raw)
	}
	if a.Is4In6() {
		a = a.Unmap()
	}
	return a.String(), nil
}

func banRequestStorageKey(source, sourceKey, actor, requestID string) string {
	return "ban/request/" + sha256HexString(source+"\x00"+sourceKey+"\x00"+actor+"\x00"+requestID)
}

func (m *ipfilterManager) appendRuleLogLocked(ruleKey, msg string, fields map[string]any) {
	m.logSeq++
	now := time.Now().UTC()
	entry := &ipfilterRuleLog{
		Seq:    strconv.FormatInt(m.logSeq, 10),
		TsNs:   strconv.FormatInt(now.UnixNano(), 10),
		TsMs:   now.UnixMilli(),
		Time:   now.Format(time.RFC3339Nano),
		Stream: "ipfilter_rule_" + sha256HexString(ruleKey),
		Module: "ipfilter",
		Level:  "info",
		Msg:    msg,
		Fields: fields,
		Source: "memory",
	}
	m.logs[ruleKey] = append(m.logs[ruleKey], entry)
}

func (m *ipfilterManager) activeBansForRuleLocked(ruleKey string) []*ipfilterBan {
	out := make([]*ipfilterBan, 0)
	for _, b := range m.bans {
		if b != nil && b.RuleKey == ruleKey && banActive(b) {
			out = append(out, b)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (m *ipfilterManager) handleAddBan(w http.ResponseWriter, r *http.Request) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPFilterBan", 1))
		return
	}
	var req struct {
		Accept     bool       `json:"accept"`
		MemoryOnly bool       `json:"memoryOnly"`
		RuleKey    string     `json:"ruleKey"`
		Address    string     `json:"address"`
		Reason     string     `json:"reason"`
		EntryPoint string     `json:"entryPoint"`
		SourceKey  string     `json:"sourceKey"`
		RequestID  string     `json:"requestId"`
		ExpiresAt  *time.Time `json:"expiresAt"`
	}
	if err := decodeIPFJSON(body, &req); err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPFilterBan", 1))
		return
	}
	if strings.TrimSpace(req.Address) == "" || strings.TrimSpace(req.RequestID) == "" {
		writeIPFJSON(w, ipfRet("InvalidIPFilterBan", 1))
		return
	}
	addr, err := parseBanAddress(req.Address)
	if err != nil {
		writeIPFJSON(w, ipfRet(err.Error(), 1))
		return
	}
	if req.RuleKey == "" {
		req.RuleKey = "globalblacklist"
	}
	if req.ExpiresAt != nil && !req.ExpiresAt.After(time.Now()) {
		writeIPFJSON(w, ipfRet("member expiry must be in the future", 1))
		return
	}
	actor := m.actorFromRequest(r)
	source := "manual"
	sourceName := "ipfilter"
	reasonCode := "manual"
	sourceKey := ""
	reqKey := banRequestStorageKey(source, sourceKey, actor, req.RequestID)

	m.mu.Lock()
	defer m.mu.Unlock()
	rule := m.findRuleLocked(req.RuleKey)
	if rule == nil || req.Accept != (rule.Action == 0) {
		writeIPFJSON(w, ipfRet("IP filter member target action mismatch", 1))
		return
	}
	if existing, ok := m.banRequests[reqKey]; ok {
		same := existing != nil && existing.Request.RuleKey == req.RuleKey &&
			existing.Request.Address == addr && existing.Request.Source == source &&
			existing.Request.SourceName == sourceName && existing.Request.ReasonCode == reasonCode &&
			existing.Request.Reason == req.Reason && existing.Request.Actor == actor &&
			existing.Request.RequestID == req.RequestID && existing.Request.Accept == req.Accept
		if same {
			if existing.Request.ExpiresAt == nil && req.ExpiresAt == nil {
				writeIPFJSON(w, map[string]any{"ban": existing.Result, "ret": 0})
				return
			}
			if existing.Request.ExpiresAt != nil && req.ExpiresAt != nil && existing.Request.ExpiresAt.Equal(*req.ExpiresAt) {
				writeIPFJSON(w, map[string]any{"ban": existing.Result, "ret": 0})
				return
			}
		}
		writeIPFJSON(w, ipfRet("IP filter member request ID is already in use", 1))
		return
	}
	now := time.Now().UTC()
	ban := &ipfilterBan{
		Accept:     req.Accept,
		RuleKey:    req.RuleKey,
		Address:    addr,
		Source:     source,
		SourceName: sourceName,
		ReasonCode: reasonCode,
		Reason:     req.Reason,
		Actor:      actor,
		RequestID:  req.RequestID,
		ExpiresAt:  req.ExpiresAt,
		Origin:     "individual",
		ID:         randomHexUUID(),
		RuleName:   rule.Name,
		CreatedAt:  now,
		UpdatedAt:  now,
		Revision:   1,
	}
	if req.MemoryOnly {
		m.banMemoryOnly[ban.ID] = true
		m.requestMemoryOnly[reqKey] = true
	}
	m.bans = append(m.bans, ban)
	rec := &ipfilterBanRequestRecord{
		Request: ipfilterBanRequest{
			RuleKey:    ban.RuleKey,
			Address:    ban.Address,
			Source:     ban.Source,
			SourceName: ban.SourceName,
			ReasonCode: ban.ReasonCode,
			Reason:     ban.Reason,
			Actor:      ban.Actor,
			RequestID:  ban.RequestID,
			Accept:     ban.Accept,
			ExpiresAt:  ban.ExpiresAt,
		},
		Result: *ban,
	}
	m.banRequests[reqKey] = rec
	var exp any
	if ban.ExpiresAt != nil {
		exp = ban.ExpiresAt.Format(time.RFC3339Nano)
	}
	m.appendRuleLogLocked(rule.Key, fmt.Sprintf("added %s %s %s %s %s", ban.Address, source, sourceName, reasonCode, ban.Reason), map[string]any{
		"accept":     ban.Accept,
		"action":     "added",
		"actor":      actor,
		"address":    ban.Address,
		"expiresAt":  exp,
		"memoryOnly": req.MemoryOnly,
		"reason":     ban.Reason,
		"reasonCode": reasonCode,
		"recordId":   ban.ID,
		"ruleKey":    ban.RuleKey,
		"source":     source,
		"sourceKey":  sourceKey,
		"sourceName": sourceName,
	})
	m.saveLocked()
	writeIPFJSON(w, map[string]any{"ban": ban, "ret": 0})
}

func (m *ipfilterManager) handleEditBan(w http.ResponseWriter, r *http.Request, id string) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPFilterBan", 1))
		return
	}
	var req struct {
		Revision  uint64     `json:"revision"`
		Action    string     `json:"action"`
		ExpiresAt *time.Time `json:"expiresAt"`
		ExactOnly bool       `json:"exactOnly"`
	}
	if err := decodeIPFJSON(body, &req); err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPFilterBan", 1))
		return
	}
	if req.Revision == 0 || req.Action == "" {
		writeIPFJSON(w, ipfRet("InvalidIPFilterBan", 1))
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var ban *ipfilterBan
	for _, b := range m.bans {
		if b != nil && b.ID == id {
			ban = b
			break
		}
	}
	if ban == nil || !banActive(ban) || ban.Revision != req.Revision {
		writeIPFJSON(w, ipfRet("IP filter ban changed or cannot be edited", 1))
		return
	}
	if req.ExactOnly && strings.Contains(ban.Address, "/") {
		writeIPFJSON(w, ipfRet("IP filter ban changed or cannot be edited", 1))
		return
	}
	now := time.Now().UTC()
	switch req.Action {
	case "removed":
		ban.EndedAt = &now
		ban.UpdatedAt = now
		ban.Revision++
		m.appendRuleLogLocked(ban.RuleKey, fmt.Sprintf("removed %s %s %s %s %s", ban.Address, ban.Source, ban.SourceName, ban.ReasonCode, ban.Reason), map[string]any{
			"accept":     ban.Accept,
			"action":     "removed",
			"actor":      m.actorFromRequest(r),
			"address":    ban.Address,
			"expiresAt":  nil,
			"memoryOnly": false,
			"reason":     ban.Reason,
			"reasonCode": ban.ReasonCode,
			"recordId":   ban.ID,
			"ruleKey":    ban.RuleKey,
			"source":     ban.Source,
			"sourceKey":  "",
			"sourceName": ban.SourceName,
		})
	case "renewed":
		if req.ExpiresAt != nil && !req.ExpiresAt.After(time.Now()) {
			writeIPFJSON(w, ipfRet("invalid IP filter ban change", 1))
			return
		}
		if strings.Contains(ban.Address, "/") || req.ExpiresAt == nil || ban.ExpiresAt == nil || !req.ExpiresAt.After(*ban.ExpiresAt) {
			writeIPFJSON(w, ipfRet("renewal requires an exact address and a later expiry", 1))
			return
		}
		ban.ExpiresAt = req.ExpiresAt
		ban.UpdatedAt = now
		ban.Revision++
		m.appendRuleLogLocked(ban.RuleKey, fmt.Sprintf("renewed %s %s %s %s %s", ban.Address, ban.Source, ban.SourceName, ban.ReasonCode, ban.Reason), map[string]any{
			"accept":     ban.Accept,
			"action":     "renewed",
			"actor":      m.actorFromRequest(r),
			"address":    ban.Address,
			"expiresAt":  ban.ExpiresAt.Format(time.RFC3339Nano),
			"memoryOnly": false,
			"reason":     ban.Reason,
			"reasonCode": ban.ReasonCode,
			"recordId":   ban.ID,
			"ruleKey":    ban.RuleKey,
			"source":     ban.Source,
			"sourceKey":  "",
			"sourceName": ban.SourceName,
		})
	default:
		writeIPFJSON(w, ipfRet("invalid IP filter ban operation", 1))
		return
	}
	m.saveLocked()
	writeIPFJSON(w, map[string]any{"ban": ban, "ret": 0})
}

func (m *ipfilterManager) handleMemberRecords(w http.ResponseWriter, r *http.Request, key string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.findRuleLocked(key) == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 1))
		return
	}
	items := m.activeBansForRuleLocked(key)
	if cursor := r.URL.Query().Get("cursor"); cursor != "" {
		filtered := make([]*ipfilterBan, 0, len(items))
		for _, b := range items {
			if b.ID > cursor {
				filtered = append(filtered, b)
			}
		}
		items = filtered
	}
	writeIPFJSON(w, map[string]any{"members": map[string]any{"items": items}, "ret": 0})
}

func (m *ipfilterManager) handleMemberSummary(w http.ResponseWriter, r *http.Request, key string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.findRuleLocked(key) == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 1))
		return
	}
	items := m.activeBansForRuleLocked(key)
	writeIPFJSON(w, map[string]any{"ret": 0, "summary": map[string]any{"count": len(items), "items": items}})
}

func (m *ipfilterManager) handleRemoveRuleMembers(w http.ResponseWriter, r *http.Request, key string) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPFilterMember", 1))
		return
	}
	var req struct {
		Scope  string `json:"scope"`
		Accept *bool  `json:"accept"`
		Items  []struct {
			ID       string `json:"id"`
			Revision uint64 `json:"revision"`
		} `json:"items"`
	}
	if err := decodeIPFJSON(body, &req); err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPFilterMember", 1))
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	result := map[string]any{"removed": 0, "skipped": 0}
	writeErr := func(msg string, ret int) {
		writeIPFJSON(w, map[string]any{"msg": msg, "result": result, "ret": ret})
	}
	rule := m.findRuleLocked(key)
	if rule == nil {
		writeErr("RuleNotFoundForKey "+key, 1)
		return
	}
	actor := m.actorFromRequest(r)
	now := time.Now().UTC()
	removed, skipped := 0, 0
	switch req.Scope {
	case "page":
		if len(req.Items) == 0 || len(req.Items) > 50 || len(req.Items) > 256 {
			writeErr("invalid IP filter member page", 1)
			return
		}
		for _, it := range req.Items {
			if strings.TrimSpace(it.ID) == "" || it.Revision == 0 {
				writeErr("invalid IP filter member selection", 1)
				return
			}
		}
		for _, it := range req.Items {
			var found *ipfilterBan
			for _, b := range m.bans {
				if b != nil && b.RuleKey == key && b.ID == it.ID && b.Revision == it.Revision && banActive(b) {
					if req.Accept != nil && b.Accept != *req.Accept {
						continue
					}
					found = b
					break
				}
			}
			if found == nil {
				skipped++
				continue
			}
			ended := now
			found.EndedAt = &ended
			found.UpdatedAt = now
			found.Revision++
			removed++
		}
		m.appendRuleLogLocked(key, fmt.Sprintf("remove page: %d removed, %d skipped", removed, skipped), map[string]any{
			"action":  "bulk_removed",
			"actor":   actor,
			"partial": false,
			"removed": removed,
			"ruleKey": key,
			"scope":   "page",
			"skipped": skipped,
		})
	case "all":
		if len(req.Items) > 0 {
			writeErr("invalid IP filter clear selection", 1)
			return
		}
		if req.Accept != nil && *req.Accept != (rule.Action == 0) {
			writeErr("RuleEditConflict", 1)
			return
		}
		for _, b := range m.bans {
			if b == nil || b.RuleKey != key || !banActive(b) {
				continue
			}
			if req.Accept != nil && b.Accept != *req.Accept {
				continue
			}
			ended := now
			b.EndedAt = &ended
			b.UpdatedAt = now
			b.Revision++
			removed++
		}
		m.appendRuleLogLocked(key, fmt.Sprintf("remove all: %d removed, %d skipped", removed, skipped), map[string]any{
			"action":  "bulk_removed",
			"actor":   actor,
			"partial": false,
			"removed": removed,
			"ruleKey": key,
			"scope":   "all",
			"skipped": skipped,
		})
	default:
		writeErr("invalid IP filter removal scope", 1)
		return
	}
	result["removed"] = removed
	result["skipped"] = skipped
	m.saveLocked()
	writeIPFJSON(w, map[string]any{"result": result, "ret": 0})
}

func (m *ipfilterManager) handleRemoveExactMember(w http.ResponseWriter, r *http.Request) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPFilterMember", 1))
		return
	}
	var req struct {
		RuleKey    string `json:"ruleKey"`
		SubRuleKey string `json:"subRuleKey"`
		Address    string `json:"address"`
		Revision   string `json:"revision"`
		Accept     *bool  `json:"accept"`
	}
	if err := decodeIPFJSON(body, &req); err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPFilterMember", 1))
		return
	}
	if req.RuleKey == "" {
		writeIPFJSON(w, ipfRet("InvalidIPFilterMember", 1))
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rule := m.findRuleLocked(req.RuleKey)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+req.RuleKey, 1))
		return
	}
	sub := findSubRule(rule, req.SubRuleKey)
	if sub == nil {
		writeIPFJSON(w, ipfRet("SubRuleNotFoundForKey ["+req.SubRuleKey+"]", 1))
		return
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(req.Address))
	if err != nil || strings.Contains(req.Address, "/") {
		writeIPFJSON(w, ipfRet("IP filter removal requires an exact IP member", 1))
		return
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	fields := strings.Fields(sub.IPTextSets)
	found := false
	kept := make([]string, 0, len(fields))
	for _, f := range fields {
		if f == addr.String() {
			found = true
			continue
		}
		kept = append(kept, f)
	}
	if !found {
		writeIPFJSON(w, ipfRet("IP filter member no longer exists", 1))
		return
	}
	if req.Revision == "" || req.Revision != m.subRevision(sub) {
		writeIPFJSON(w, ipfRet("RuleEditConflict", 1))
		return
	}
	if req.Accept != nil && *req.Accept != (rule.Action == 0) {
		writeIPFJSON(w, ipfRet("IP filter member target action mismatch", 1))
		return
	}
	sub.IPTextSets = strings.Join(kept, "\n")
	sub.MemberSource = "manual"
	m.appendRuleLogLocked(rule.Key, fmt.Sprintf("member_removed %s manual  manual", addr.String()), map[string]any{
		"accept":     false,
		"action":     "member_removed",
		"actor":      m.actorFromRequest(r),
		"address":    addr.String(),
		"expiresAt":  nil,
		"memoryOnly": false,
		"reason":     "",
		"reasonCode": "manual",
		"recordId":   randomHexUUID(),
		"ruleKey":    rule.Key,
		"source":     "manual",
		"sourceKey":  sub.Key,
		"sourceName": "",
	})
	m.saveLocked()
	writeIPFJSON(w, ipfRet("", 0))
}

func (m *ipfilterManager) handleListRuleMembers(w http.ResponseWriter, r *http.Request, key, subKey string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rule := m.findRuleLocked(key)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 1))
		return
	}
	sub := findSubRule(rule, subKey)
	if sub == nil || sub.Type != "txt" {
		writeIPFJSON(w, ipfRet("InvalidIPFilterMember", 1))
		return
	}
	if r.URL.Query().Get("format") == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="ipfilter-members.txt"`)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, sub.IPTextSets)
		return
	}
	all := make([]string, 0)
	if sub.Type == "txt" {
		all = splitMemberLines(sub.IPTextSets)
	}
	total := len(all)
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if offset < 0 {
		offset = 0
	}
	if offset > len(all) {
		offset = len(all)
	}
	items := append([]string(nil), all[offset:]...)
	if search := r.URL.Query().Get("search"); search != "" {
		filtered := make([]string, 0, len(items))
		for _, it := range items {
			if strings.Contains(it, search) {
				filtered = append(filtered, it)
			}
		}
		items = filtered
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	next := 0
	if limit > 0 && len(items) > limit {
		next = offset + limit
		items = items[:limit]
	}
	if items == nil {
		items = []string{}
	}
	members := map[string]any{"items": items, "total": total}
	if next > 0 {
		members["next"] = next
	}
	writeIPFJSON(w, map[string]any{
		"members":  members,
		"ret":      0,
		"revision": m.subRevision(sub),
	})
}

func (m *ipfilterManager) handleReplaceRuleMembers(w http.ResponseWriter, r *http.Request, key, subKey string) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFBindError(w, err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rule := m.findRuleLocked(key)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 1))
		return
	}
	sub := findSubRule(rule, subKey)
	if sub == nil {
		writeIPFJSON(w, ipfRet("SubRuleNotFoundForKey ["+subKey+"]", 1))
		return
	}
	if sub.Type != "txt" {
		writeIPFJSON(w, ipfRet("IP filter members require a text subrule", 1))
		return
	}
	rev := r.URL.Query().Get("revision")
	if rev == "" || rev != m.subRevision(sub) {
		writeIPFJSON(w, ipfRet("RuleEditConflict", 1))
		return
	}
	lines := splitMemberLines(string(body))
	for _, line := range lines {
		for _, f := range strings.Fields(line) {
			if _, _, err := parseIPOrCIDR(f); err != nil {
				if strings.Contains(f, "/") {
					writeIPFJSON(w, ipfRet(fmt.Sprintf("ParsePrefix(%q): unable to parse IP", f), 1))
				} else {
					writeIPFJSON(w, ipfRet(fmt.Sprintf("ParseAddr(%q): unable to parse IP", f), 1))
				}
				return
			}
		}
	}
	// Flatten fields to lines for normalized storage.
	var normalized []string
	for _, line := range lines {
		normalized = append(normalized, strings.Fields(line)...)
	}
	oldSet := map[string]bool{}
	for _, f := range strings.Fields(sub.IPTextSets) {
		oldSet[f] = true
	}
	newSet := map[string]bool{}
	for _, f := range normalized {
		newSet[f] = true
	}
	added, removed := 0, 0
	for f := range newSet {
		if !oldSet[f] {
			added++
		}
	}
	for f := range oldSet {
		if !newSet[f] {
			removed++
		}
	}
	sub.IPTextSets = strings.Join(normalized, "\n")
	sub.MemberSource = "manual"
	now := time.Now().UTC()
	m.appendRuleLogLocked(rule.Key, fmt.Sprintf("updated %s: +%d -%d", sub.Key, added, removed), map[string]any{
		"action":  "members_updated",
		"actor":   m.actorFromRequest(r),
		"added":   added,
		"removed": removed,
		"ruleKey": rule.Key,
		"subKey":  sub.Key,
		"total":   len(normalized),
	})
	m.saveLocked()
	writeIPFJSON(w, map[string]any{
		"ret": 0,
		"update": map[string]any{
			"ruleKey":    rule.Key,
			"subRuleKey": sub.Key,
			"added":      added,
			"removed":    removed,
			"total":      len(normalized),
			"source":     "manual",
			"at":         now.Format(time.RFC3339Nano),
		},
	})
}

func (m *ipfilterManager) handleRuleLog(w http.ResponseWriter, r *http.Request, key string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.findRuleLocked(key) == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+key, 1))
		return
	}
	cursor := r.URL.Query().Get("cursor")
	var cursorSeq int64 = math.MaxInt64
	if cursor != "" {
		v, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil {
			writeIPFJSON(w, ipfRet("InvalidCursor", 1))
			return
		}
		cursorSeq = v
	}
	keywords := r.URL.Query()["keyword"]
	logs := m.logs[key]
	items := make([]*ipfilterRuleLog, 0, len(logs))
	for i := len(logs) - 1; i >= 0; i-- {
		e := logs[i]
		seq, _ := strconv.ParseInt(e.Seq, 10, 64)
		if seq >= cursorSeq {
			continue
		}
		if len(keywords) > 0 {
			ok := false
			for _, kw := range keywords {
				if strings.Contains(e.Msg, kw) {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		items = append(items, e)
	}
	writeIPFJSON(w, map[string]any{"history": map[string]any{"items": items, "partial": false}, "ret": 0})
}

func (m *ipfilterManager) handleBanHistory(w http.ResponseWriter, r *http.Request) {
	if cursor := r.URL.Query().Get("cursor"); cursor != "" {
		if _, err := strconv.ParseInt(cursor, 10, 64); err != nil {
			writeIPFJSON(w, ipfRet("invalid IP filter history cursor", 1))
			return
		}
	}
	writeIPFJSON(w, map[string]any{"history": map[string]any{"items": []any{}}, "ret": 0})
}

func (m *ipfilterManager) handleBanHistoryExport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename=ipfilter-legacy-history.ndjson`)
	w.WriteHeader(http.StatusOK)
}

func (m *ipfilterManager) handleGetBanSettings(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	writeIPFJSON(w, map[string]any{
		"ret": 0,
		"settings": map[string]any{
			"historyCapacity": m.banSettings.HistoryCapacity,
			"historyDays":     m.banSettings.HistoryDays,
		},
	})
}

func (m *ipfilterManager) handlePutBanSettings(w http.ResponseWriter, r *http.Request) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPFilterBan", 1))
		return
	}
	var req struct {
		HistoryDays     int             `json:"historyDays"`
		HistoryCapacity int             `json:"historyCapacity"`
		Automatic       json.RawMessage `json:"automatic"`
	}
	if err := decodeIPFJSON(body, &req); err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPFilterBan", 1))
		return
	}
	if len(req.Automatic) > 0 {
		t := bytes.TrimSpace(req.Automatic)
		if string(t) != "null" {
			var auto map[string]struct {
				RuleKey string `json:"ruleKey,omitempty"`
				Seconds int    `json:"seconds"`
			}
			if len(t) == 0 || t[0] != '{' || json.Unmarshal(t, &auto) != nil {
				writeIPFJSON(w, ipfRet("InvalidIPFilterBan", 1))
				return
			}
		}
	}
	if req.HistoryDays <= 0 || req.HistoryCapacity <= 0 {
		writeIPFJSON(w, ipfRet("invalid IP filter history settings", 1))
		return
	}
	m.mu.Lock()
	m.banSettings.HistoryDays = req.HistoryDays
	m.banSettings.HistoryCapacity = req.HistoryCapacity
	if len(req.Automatic) > 0 {
		m.banSettings.Automatic = req.Automatic
	} else {
		m.banSettings.Automatic = json.RawMessage("null")
	}
	m.saveLocked()
	m.mu.Unlock()
	writeIPFJSON(w, ipfRet("", 0))
}

type ipfilterDiagnoseMatch struct {
	Deadline    int64  `json:"deadline,omitempty"`
	RuleKey     string `json:"ruleKey"`
	RuleName    string `json:"ruleName"`
	SubRuleKey  string `json:"subRuleKey"`
	SubRuleName string `json:"subRuleName"`
	Type        string `json:"type"`
	Action      int    `json:"action"`
	Effective   bool   `json:"effective"`
	Source      string `json:"source,omitempty"`
	Lookup      string `json:"lookup,omitempty"`
	Address     string `json:"address,omitempty"`
	Exact       bool   `json:"exact,omitempty"`
	Editable    bool   `json:"editable,omitempty"`
	Revision    string `json:"revision,omitempty"`
}

func (m *ipfilterManager) handleDiagnose(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ipStr := strings.TrimSpace(q.Get("ip"))
	ruleKey := q.Get("ruleKey")
	if ruleKey == "" {
		ruleKey = "globalblacklist"
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		writeIPFJSON(w, ipfRet("invalid IP address", 1))
		return
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	matches := make([]ipfilterDiagnoseMatch, 0)
	for _, rule := range m.policy.Configuration.RuleList {
		if rule == nil {
			continue
		}
		for _, sub := range rule.SubRuleList {
			if sub == nil {
				continue
			}
			if sub.Type == "ip_info_keyword" {
				src := sub.IPInfoKeywordFilter.Source
				if src == "" {
					src = "basic"
				}
				matches = append(matches, ipfilterDiagnoseMatch{
					RuleKey:     rule.Key,
					RuleName:    rule.Name,
					SubRuleKey:  sub.Key,
					SubRuleName: sub.Remark,
					Type:        sub.Type,
					Action:      rule.Action,
					Effective:   false,
					Source:      src,
					Lookup:      "unavailable",
				})
				continue
			}
			matched, entry, exact := m.ruleMatchIPLocked(rule, sub, addr)
			if !matched {
				continue
			}
			eff := sub.Enable && subRuleValid(sub)
			dm := ipfilterDiagnoseMatch{
				RuleKey:     rule.Key,
				RuleName:    rule.Name,
				SubRuleKey:  sub.Key,
				SubRuleName: sub.Remark,
				Type:        sub.Type,
				Action:      rule.Action,
				Effective:   eff,
				Address:     entry,
				Exact:       exact,
				Editable:    exact && sub.Type == "txt",
				Revision:    m.subRevision(sub),
			}
			if !sub.LongTermValid && sub.ValidTimestamp > 0 {
				dm.Deadline = sub.ValidTimestamp
			}
			matches = append(matches, dm)
		}
	}
	bans := make([]*ipfilterBan, 0)
	for _, b := range m.bans {
		if b != nil && banActive(b) && banMatchesIP(b, addr) {
			bans = append(bans, b)
		}
	}
	rule := m.findRuleLocked(ruleKey)
	available := rule != nil
	allowed := false
	explicitAllowed := false
	if available {
		globalDenyMatch := false
		globalDenyBan := false
		ruleDenyMatch := false
		ruleDenyBan := false
		ruleAllowMatch := false
		ruleAllowBan := false
		for _, mt := range matches {
			if mt.Type == "ip_info_keyword" || !mt.Effective {
				continue
			}
			if mt.RuleKey == "globalblacklist" && mt.Action != 0 {
				globalDenyMatch = true
			}
			if mt.RuleKey == ruleKey {
				if mt.Action == 0 {
					ruleAllowMatch = true
				} else {
					ruleDenyMatch = true
				}
			}
		}
		for _, b := range bans {
			if b.RuleKey == "globalblacklist" && !b.Accept {
				globalDenyBan = true
			}
			if b.RuleKey == ruleKey {
				if b.Accept {
					ruleAllowBan = true
				} else {
					ruleDenyBan = true
				}
			}
		}
		overallAllowed := !(globalDenyBan || globalDenyMatch)
		if rule.Action == 0 {
			explicitAllowed = ruleAllowMatch || ruleAllowBan
			allowed = overallAllowed && explicitAllowed
		} else {
			ruleDeny := ruleDenyMatch || ruleDenyBan
			allowed = overallAllowed && !ruleDeny
			explicitAllowed = !ruleDeny
		}
	}
	writeIPFJSON(w, map[string]any{
		"diagnosis": map[string]any{
			"ip":              addr.String(),
			"ruleKey":         ruleKey,
			"allowed":         allowed,
			"explicitAllowed": explicitAllowed,
			"available":       available,
			"matches":         matches,
			"bans":            bans,
		},
		"ret": 0,
	})
}

// ---------------------------------------------------------------------------
// Collections
// ---------------------------------------------------------------------------

func (m *ipfilterManager) handleListCollections(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	list := make([]*ipfilterCollection, 0, len(m.collections))
	for _, c := range m.collections {
		if c != nil {
			list = append(list, c)
		}
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	writeIPFJSON(w, map[string]any{"collections": list, "ret": 0})
}

func (m *ipfilterManager) handleSaveCollection(w http.ResponseWriter, r *http.Request, id string) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPFilterCollection", 1))
		return
	}
	var req struct {
		Name     string `json:"name"`
		Source   string `json:"source"`
		Members  string `json:"members"`
		Revision uint64 `json:"revision"`
	}
	if err := decodeIPFJSON(body, &req); err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPFilterCollection", 1))
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeIPFJSON(w, ipfRet("InvalidIPFilterCollection", 1))
		return
	}
	if req.Source != "" && req.Source != "manual" && req.Source != "subscription" {
		writeIPFJSON(w, ipfRet("invalid IP filter collection source", 1))
		return
	}
	lines := splitMemberLines(req.Members)
	for _, line := range lines {
		for _, f := range strings.Fields(line) {
			if _, _, err := parseIPOrCIDR(f); err != nil {
				if strings.Contains(f, "/") {
					writeIPFJSON(w, ipfRet(fmt.Sprintf("ParsePrefix(%q): unable to parse IP", f), 1))
				} else {
					writeIPFJSON(w, ipfRet(fmt.Sprintf("ParseAddr(%q): unable to parse IP", f), 1))
				}
				return
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.collections[id]
	if c == nil || c.Revision != req.Revision {
		writeIPFJSON(w, ipfRet("IP filter collection changed", 1))
		return
	}
	c.Name = req.Name
	c.Source = req.Source
	c.Revision++
	c.Members = len(lines)
	c.Updated = time.Now().UTC()
	c.Digest = sha256HexString(req.Members)
	m.saveLocked()
	writeIPFJSON(w, ipfRet("", 0))
}

func (m *ipfilterManager) handleListCollectionMembers(w http.ResponseWriter, r *http.Request, id string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c := m.collections[id]
	if c == nil {
		writeIPFJSON(w, ipfRet("IP filter collection not found", 1))
		return
	}
	items := make([]string, 0)
	writeIPFJSON(w, map[string]any{
		"members":  map[string]any{"items": items, "total": 0},
		"ret":      0,
		"revision": c.Revision,
	})
}

func (m *ipfilterManager) handleBindCollection(w http.ResponseWriter, r *http.Request, id string) {
	body, err := readIPFBody(r, 0)
	if err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPFilterCollection", 1))
		return
	}
	var req struct {
		RuleKey string `json:"ruleKey"`
		Remark  string `json:"remark"`
	}
	if err := decodeIPFJSON(body, &req); err != nil {
		writeIPFJSON(w, ipfRet("InvalidIPFilterCollection", 1))
		return
	}
	if strings.TrimSpace(req.RuleKey) == "" {
		writeIPFJSON(w, ipfRet("InvalidIPFilterCollection", 1))
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.collections[id] == nil {
		writeIPFJSON(w, ipfRet("IP filter collection not found", 1))
		return
	}
	rule := m.findRuleLocked(req.RuleKey)
	if rule == nil {
		writeIPFJSON(w, ipfRet("RuleNotFoundForKey "+req.RuleKey, 1))
		return
	}
	sub := &ipfilterSubRule{
		Key:           randomAlnum(16),
		Enable:        true,
		Remark:        req.Remark,
		Type:          "collection",
		LongTermValid: true,
		CollectionKey: id,
		MemberSource:  "manual",
	}
	rule.SubRuleList = append(rule.SubRuleList, sub)
	m.saveLocked()
	writeIPFJSON(w, ipfRet("", 0))
}
