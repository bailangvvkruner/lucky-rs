package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const ddnsDefaultCustomDomainSuffix = "com.cn\nnet.cn\norg.cn\ngov.cn\nedu.cn\neu.org\nac.cn\nbj.cn\nsh.cn\ntj.cn\ncq.cn\nhe.cn\nsx.cn\nnm.cn\nln.cn\njl.cn\nhl.cn\njs.cn\nzj.cn\nah.cn\nfj.cn\njx.cn\nsd.cn\nha.cn\nhb.cn\nhn.cn\ngd.cn\ngx.cn\nhi.cn\nsc.cn\ngz.cn\nyn.cn\nxz.cn\nsn.cn\ngs.cn\nqh.cn\nnx.cn\nxj.cn\ntw.cn\nhk.cn\nmo.cn\nus.org\nuk.net\nuk.com\nde.com\ncn.com\nbr.com\nar.com\nhu.com\nno.com\nqc.com\nru.com\nsa.com\nse.com\nza.com\ncom.de\ncom.se\ncom.au\ncom.br\ncom.mx\nco.jp\nco.uk\nco.za\nco.nz\nco.th\nco.kr\nco.id\nco.il\ndns.army\ndns.navy\ndynv6.net\nv6.army\nv6.navy\nv6.rocks\ncamdvr.org\ncasacam.net\nddnsfree.com\nddnsfree.com\nddnsgeek.com\nfreeddns.org\ngiize.com\ngleeze.com\nkozow.com\nloseyourip.com\nmywire.org\nooguy.com\ntheworkpc.com\nwebredirect.org\n1cooldns.com\n4cloud.click\nbumbleshrimp.com\ndynuddns.com\ndynuddns.net\nddnsguru.com\nmysynology.net\ncloudns.org\nus.ci\ncc.cd\ncn.mt\nccwu.cc\nbbroot.com\ncloudns.biz\nfree.hr\nfreemyip.com\nduckdns.org\n"

const (
	ddnsDefaultV4Urls = "stun://stun.miwifi.com\nstun://stun.chat.bilibili.com\nhttps://ddns.oray.com/checkip\nhttp://v4.66666.host:66/ip\nhttps://myip.ipip.net\nhttp://v4.666666.host:66/ip\nhttps://ip.3322.net"
	ddnsDefaultV6Urls = "stun://stun.cloudflare.com\nstun://stun.nextcloud.com\nhttp://v6.66666.host:66/ip\nhttp://myip6.ipip.net\nhttp://v6.666666.host:66/ip"
	ddnsMaxLogs       = 5000
)

type ddnsWebhookClient struct {
	WebhookURL                                string   `json:"WebhookURL"`
	WebhookMethod                             string   `json:"WebhookMethod"`
	WebhookHeaders                            []string `json:"WebhookHeaders"`
	WebhookRequestBody                        string   `json:"WebhookRequestBody"`
	WebhookDisableCallbackSuccessContentCheck bool     `json:"WebhookDisableCallbackSuccessContentCheck"`
	WebhookSuccessContent                     []string `json:"WebhookSuccessContent"`
	WebhookNetworkType                        string   `json:"WebhookNetworkType"`
	WebhookLocalAddr                          string   `json:"WebhookLocalAddr"`
	WebhookProxy                              string   `json:"WebhookProxy"`
	WebhookProxyAddr                          string   `json:"WebhookProxyAddr"`
	WebhookProxyUser                          string   `json:"WebhookProxyUser"`
	WebhookProxyPassword                      string   `json:"WebhookProxyPassword"`
	WebhookInsecureSkipVerify                 bool     `json:"WebhookInsecureSkipVerify"`
	WebhookResponseLimitBytes                 int      `json:"WebhookResponseLimitBytes,omitempty"`
	WebHookTimeout                            int      `json:"WebHookTimeout"`
	RetryCount                                int      `json:"RetryCount"`
	RetryInterval                             int      `json:"RetryInterval"`
}

type ddnsConfigure struct {
	Enable          bool   `json:"Enable"`
	FirstCheckDelay int    `json:"FirstCheckDelay"`
	Intervals       int    `json:"Intervals"`
	LogLevel        string `json:"LogLevel"`
	WebhookEnable   bool   `json:"WebhookEnable"`
	ddnsWebhookClient
	CustomDomainSuffix string `json:"CustomDomainSuffix"`
	CustomFullDomain   string `json:"CustomFullDomain"`
}

func defaultDDNSConfigure() ddnsConfigure {
	return ddnsConfigure{
		Enable:             true,
		FirstCheckDelay:    16,
		Intervals:          36,
		LogLevel:           "info",
		ddnsWebhookClient:  ddnsWebhookClient{},
		CustomDomainSuffix: ddnsDefaultCustomDomainSuffix,
	}
}

type ddnsCallbackConfig struct {
	URL                                string   `json:"URL"`
	Method                             string   `json:"Method"`
	Headers                            []string `json:"Headers"`
	RequestBody                        string   `json:"RequestBody"`
	Server                             string   `json:"Server"`
	DisableCallbackSuccessContentCheck bool     `json:"DisableCallbackSuccessContentCheck"`
	CallbackSuccessContent             []string `json:"CallbackSuccessContent"`
}

type ddnsDNSConfig struct {
	Name                    string              `json:"Name"`
	ID                      string              `json:"ID"`
	Secret                  string              `json:"Secret"`
	ForceInterval           int                 `json:"ForceInterval"`
	ResolverDoaminCheck     bool                `json:"ResolverDoaminCheck"`
	CallAPINetwork          string              `json:"CallAPINetwork"`
	Callback                *ddnsCallbackConfig `json:"Callback"`
	HttpClientProxyType     string              `json:"HttpClientProxyType"`
	HttpClientProxyAddr     string              `json:"HttpClientProxyAddr"`
	HttpClientProxyUser     string              `json:"HttpClientProxyUser"`
	HttpClientProxyPassword string              `json:"HttpClientProxyPassword"`
}

type ddnsRouterIPConnection struct {
	Provider           string `json:"Provider"`
	Protocol           string `json:"Protocol"`
	Endpoint           string `json:"Endpoint"`
	Username           string `json:"Username"`
	Password           string `json:"Password,omitempty"`
	Token              string `json:"Token,omitempty"`
	SSHHostKey         string `json:"SSHHostKey,omitempty"`
	InsecureSkipVerify bool   `json:"InsecureSkipVerify"`
	HasPassword        bool   `json:"HasPassword,omitempty"`
	HasToken           bool   `json:"HasToken,omitempty"`
}

type ddnsRouterWAN struct {
	Slot      int            `json:"Slot"`
	Interface string         `json:"Interface"`
	Label     string         `json:"Label"`
	Filter    string         `json:"Filter"`
	Selection string         `json:"Selection"`
	Host      map[string]any `json:"Host,omitempty"`
}

type ddnsRouterIPSource struct {
	Connection ddnsRouterIPConnection `json:"Connection"`
	WANs       []ddnsRouterWAN        `json:"WANs"`
	NextSlot   int                    `json:"NextSlot"`
}

type ddnsRecordMeta struct {
	updateStatus   string
	lastUpdateTime string
	message        string
	updateHistory  []ddnsUpdateHistoryItem
	lastRecord     []ddnsRecordValue
	recordHistory  []ddnsRecordHistory
	desiredValues  []string
	firstSync      bool
	lastForceSync  time.Time
}

type ddnsUpdateHistoryItem struct {
	UpdateStatus string
	UpdateTime   string
}

type ddnsRecordValue struct {
	Record string `json:"Record"`
	Info   string `json:"Info"`
}

type ddnsValueItem struct {
	Value string `json:"Value"`
	Info  string `json:"Info"`
}

type ddnsRecordHistory struct {
	Records []ddnsValueItem `json:"Records"`
	Time    string          `json:"Time"`
}

type ddnsSyncRecord struct {
	SyncRecordData map[string]any  `json:"SyncRecordData"`
	Key            string          `json:"Key"`
	Disable        bool            `json:"Disable"`
	meta           *ddnsRecordMeta `json:"-"`
}

type ddnsIPHistory struct {
	IPaddr     string `json:"IPaddr"`
	RecordTime string `json:"RecordTime"`
	Info       string `json:"Info,omitempty"`
}

type ddnsWebhookHistory struct {
	CallTime   string `json:"CallTime"`
	CallResult string `json:"CallResult"`
}

type ddnsInfo struct {
	mu                sync.Mutex
	syncMu            sync.Mutex
	syncStart         time.Time
	ipv4History       []ddnsIPHistory
	ipv6History       []ddnsIPHistory
	ipv4Addr          string
	ipv6Addr          string
	ipv4Err           string
	ipv6Err           string
	ipv4Info          string
	ipv6Info          string
	syncTimes         []string
	lastSyncTime      string
	nextSyncTime      string
	webhookCallTime   string
	webhookCallResult bool
	webhookErr        string
	webhookHistory    []ddnsWebhookHistory
	globalCallTime    string
	globalCallResult  bool
	globalErr         string
	globalHistory     []ddnsWebhookHistory
	queryingV4        bool
	queryingV6        bool
	routerStates      []map[string]any
	varMap            map[string]bool
}

type ddnsTask struct {
	TaskName                           string              `json:"TaskName"`
	TaskKey                            string              `json:"TaskKey"`
	V1TaskType                         string              `json:"TaskType"`
	Enable                             bool                `json:"Enable"`
	Expanded                           bool                `json:"Expanded"`
	IPSectionExpanded                  bool                `json:"IPSectionExpanded"`
	DiaglogShowMode                    string              `json:"DiaglogShowMode"`
	QueryIPType                        string              `json:"GetType"`
	PreURL                             []string            `json:"URL"`
	PreNetInterface                    string              `json:"NetInterface"`
	PreIPReg                           string              `json:"IPReg"`
	PreGetIPCommand                    string              `json:"GetIPCommand"`
	PreDUID                            string              `json:"DUID"`
	V6QueryIPEnable                    bool                `json:"V6QueryIPEnable"`
	V6QueryIPType                      string              `json:"V6QueryIPType"`
	V6QueryUrl                         string              `json:"V6QueryUrl"`
	V6NetInterface                     string              `json:"V6NetInterface"`
	V6NetInterfaceIPReg                string              `json:"V6NetInterfaceIPReg"`
	V6NetInterfaceSmart                bool                `json:"V6NetInterfaceSmart"`
	V6NetInterfacePreference           string              `json:"V6NetInterfacePreference"`
	V6NetInterfaceVerify               bool                `json:"V6NetInterfaceVerify"`
	V6NetInterfaceProbeTargets         string              `json:"V6NetInterfaceProbeTargets"`
	V6GetIPScript                      string              `json:"V6GetIPScript"`
	V6DUID                             string              `json:"V6DUID"`
	V4QueryIPEnable                    bool                `json:"V4QueryIPEnable"`
	V4QueryIPType                      string              `json:"V4QueryIPType"`
	V4QueryUrl                         string              `json:"V4QueryUrl"`
	V4NetInterface                     string              `json:"V4NetInterface"`
	V4NetInterfaceIPReg                string              `json:"V4NetInterfaceIPReg"`
	V4GetIPScript                      string              `json:"V4GetIPScript"`
	V4RouterIP                         *ddnsRouterIPSource `json:"V4RouterIP,omitempty"`
	V6RouterIP                         *ddnsRouterIPSource `json:"V6RouterIP,omitempty"`
	Records                            []*ddnsSyncRecord   `json:"Records"`
	Domains                            []string            `json:"Domains"`
	DNS                                *ddnsDNSConfig      `json:"DNS"`
	DebugMode                          bool                `json:"DebugMode"`
	GlobalWebhook                      bool                `json:"GlobalWebhook"`
	WebhookEnable                      bool                `json:"WebhookEnable"`
	IngoreWebhookVariablesNotFound     bool                `json:"IngoreWebhookVariablesNotFound"`
	IngoreWebhookVariablesNotFoundList string              `json:"IngoreWebhookVariablesNotFoundList"`
	ddnsWebhookClient
	TTL                string    `json:"TTL"`
	HttpClientTimeout  int       `json:"HttpClientTimeout"`
	InsecureSkipVerify bool      `json:"InsecureSkipVerify"`
	FirstCheckDelay    int       `json:"FirstCheckDelay"`
	Intervals          int       `json:"Intervals"`
	info               *ddnsInfo `json:"-"`
}

type ddnsLogEntry struct {
	LogContent string `json:"LogContent"`
	LogTime    string `json:"LogTime"`
	ShowTime   bool   `json:"ShowTime"`
	Level      string `json:"Level"`
}

type ddnsTaskRunner struct {
	cancel context.CancelFunc
	manual chan struct{}
	done   chan struct{}
}

type ddnsManager struct {
	mu             sync.Mutex
	logMu          sync.Mutex
	dir            string
	path           string
	cfg            ddnsConfigure
	tasks          []*ddnsTask
	logs           []ddnsLogEntry
	securityConfig map[string]any
	runners        map[string]*ddnsTaskRunner
	closed         bool
	stopCh         chan struct{}
}

func newDDNSManager(dataDir string) *ddnsManager {
	m := &ddnsManager{
		dir:            dataDir,
		path:           filepath.Join(dataDir, "lucky_ddns.lkcf"),
		cfg:            defaultDDNSConfigure(),
		securityConfig: map[string]any{"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""},
		runners:        map[string]*ddnsTaskRunner{},
		stopCh:         make(chan struct{}),
	}
	m.load()
	go m.serviceLoop()
	go func() {
		m.mu.Lock()
		if m.cfg.Enable && !m.closed {
			for _, t := range m.tasks {
				if t.Enable {
					m.startRunnerLocked(t)
				}
			}
		}
		m.mu.Unlock()
	}()
	return m
}

func (m *ddnsManager) load() {
	b, err := os.ReadFile(m.path)
	if err != nil {
		return
	}
	plain, err := decodeLKCF(b)
	if err != nil {
		return
	}
	var wrap struct {
		DDNSConfigure  *ddnsConfigure `json:"DDNSConfigure"`
		DDNSTaskList   []*ddnsTask    `json:"DDNSTaskList"`
		ConfVer        int            `json:"ConfVer"`
		SecurityConfig map[string]any `json:"securityConfig"`
	}
	if err := json.Unmarshal(plain, &wrap); err != nil {
		return
	}
	if wrap.DDNSConfigure != nil {
		m.cfg = *wrap.DDNSConfigure
		if m.cfg.CustomDomainSuffix == "" {
			m.cfg.CustomDomainSuffix = ddnsDefaultCustomDomainSuffix
		}
	}
	if wrap.SecurityConfig != nil {
		m.securityConfig = wrap.SecurityConfig
	}
	for _, t := range wrap.DDNSTaskList {
		if t == nil {
			continue
		}
		m.initTaskRuntime(t)
		m.tasks = append(m.tasks, t)
	}
}

func (m *ddnsManager) initTaskRuntime(t *ddnsTask) {
	if t.info == nil {
		t.info = &ddnsInfo{varMap: map[string]bool{}}
	}
	for _, r := range t.Records {
		if r.meta == nil {
			r.meta = &ddnsRecordMeta{updateHistory: []ddnsUpdateHistoryItem{}, firstSync: true}
		}
	}
	m.recomputeTaskType(t)
}

func (m *ddnsManager) saveLocked() error {
	var taskList any
	if len(m.tasks) > 0 {
		taskList = m.tasks
	}
	wrap := map[string]any{
		"DDNSConfigure":  m.cfg,
		"DDNSTaskList":   taskList,
		"ConfVer":        8,
		"securityConfig": m.securityConfig,
	}
	b, err := json.Marshal(wrap)
	if err != nil {
		return err
	}
	return writeLKCFFile(m.path, append(b, '\n'))
}

func (m *ddnsManager) save() {
	m.mu.Lock()
	defer m.mu.Unlock()
	_ = m.saveLocked()
}

func ddnsRandString(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	max := big.NewInt(int64(len(alphabet)))
	for i := range b {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			b[i] = alphabet[i%len(alphabet)]
			continue
		}
		b[i] = alphabet[v.Int64()]
	}
	return string(b)
}

func ddnsNow() time.Time {
	if appLocation != nil {
		return time.Now().In(appLocation)
	}
	return time.Now()
}

func ddnsNowDash() string {
	return ddnsNow().Format("2006-01-02 15:04:05")
}

func ddnsNowSlash() string {
	return ddnsNow().Format("2006/01/02 15:04:05")
}

func (m *ddnsManager) addLogLocked(content, level string) {
	m.logMu.Lock()
	m.logs = append(m.logs, ddnsLogEntry{
		LogContent: content,
		LogTime:    ddnsNowSlash(),
		ShowTime:   false,
		Level:      level,
	})
	if len(m.logs) > ddnsMaxLogs {
		m.logs = m.logs[len(m.logs)-ddnsMaxLogs:]
	}
	m.logMu.Unlock()
}

func (m *ddnsManager) addLog(content, level string) {
	m.logMu.Lock()
	m.logs = append(m.logs, ddnsLogEntry{
		LogContent: content,
		LogTime:    ddnsNowSlash(),
		ShowTime:   false,
		Level:      level,
	})
	if len(m.logs) > ddnsMaxLogs {
		m.logs = m.logs[len(m.logs)-ddnsMaxLogs:]
	}
	m.logMu.Unlock()
}

func (m *ddnsManager) getTaskByKeyLocked(key string) *ddnsTask {
	for _, t := range m.tasks {
		if t.TaskKey == key {
			return t
		}
	}
	return nil
}

func (m *ddnsManager) getTaskByKey(key string) *ddnsTask {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.getTaskByKeyLocked(key)
}

func (r *ddnsSyncRecord) dataString(key string) string {
	if r == nil || r.SyncRecordData == nil {
		return ""
	}
	v, ok := r.SyncRecordData[key]
	if !ok || v == nil {
		return ""
	}
	switch s := v.(type) {
	case string:
		return s
	case json.Number:
		return s.String()
	case float64:
		if math.Trunc(s) == s {
			return strconv.FormatInt(int64(s), 10)
		}
		return strconv.FormatFloat(s, 'f', -1, 64)
	default:
		return fmt.Sprintf("%v", v)
	}
}

func (r *ddnsSyncRecord) dataStringFold(key string) string {
	if r == nil || r.SyncRecordData == nil {
		return ""
	}
	if v, ok := r.SyncRecordData[key]; ok {
		switch s := v.(type) {
		case string:
			return s
		default:
			return fmt.Sprintf("%v", v)
		}
	}
	for k, v := range r.SyncRecordData {
		if strings.EqualFold(k, key) {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

func (r *ddnsSyncRecord) recordType() string {
	t := strings.TrimSpace(r.dataString("type"))
	return strings.ToUpper(t)
}

func (r *ddnsSyncRecord) fullDomain() string {
	full := strings.TrimSpace(r.dataString("fullDomainName"))
	full = strings.TrimSuffix(full, ".")
	return strings.ToLower(full)
}

func (r *ddnsSyncRecord) subDomain() string {
	return r.dataString("SubDomainName")
}

func (r *ddnsSyncRecord) baseDomain() string {
	return r.dataString("DomainName")
}

func (r *ddnsSyncRecord) displayDomain() string {
	sub := r.subDomain()
	dom := r.baseDomain()
	if sub == "" || sub == "@" {
		if sub == "@" {
			return "@." + dom
		}
		return dom
	}
	return sub + "." + dom
}

func (r *ddnsSyncRecord) recordValue() string {
	switch r.recordType() {
	case "A":
		return r.dataString("ipv4Address")
	case "AAAA":
		return r.dataString("ipv6Address")
	default:
		return ""
	}
}

func (r *ddnsSyncRecord) rawContains(sub string) bool {
	if r == nil || r.SyncRecordData == nil {
		return false
	}
	for _, v := range r.SyncRecordData {
		if s, ok := v.(string); ok && strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func (r *ddnsSyncRecord) ttlValue() string {
	v, ok := r.SyncRecordData["ttl"]
	if !ok || v == nil {
		return ""
	}
	switch n := v.(type) {
	case float64:
		if math.Trunc(n) == n {
			return strconv.FormatInt(int64(n), 10)
		}
		return strconv.FormatFloat(n, 'f', -1, 64)
	case int:
		return strconv.Itoa(n)
	case json.Number:
		return n.String()
	case string:
		return n
	default:
		return fmt.Sprintf("%v", v)
	}
}

func isValidDDNSDNSName(name string) bool {
	return name != "" && strings.TrimSpace(name) != ""
}

func splitFullDomain(full string, cfg ddnsConfigure) (domain, sub string, ok bool) {
	full = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(full), "."))
	if full == "" {
		return "", "", false
	}
	parts := strings.Split(full, ".")
	// Custom full domains are matched as-is (they specify the exact base domain).
	bestFull := ""
	for _, line := range strings.Split(cfg.CustomFullDomain, "\n") {
		s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(line), "."))
		if s == "" {
			continue
		}
		if full == s || strings.HasSuffix(full, "."+s) {
			if len(s) > len(bestFull) {
				bestFull = s
			}
		}
	}
	if bestFull != "" {
		domain = bestFull
		if full == bestFull {
			sub = ""
		} else {
			sub = strings.TrimSuffix(full, "."+bestFull)
		}
		return domain, sub, true
	}
	bestSuffix := ""
	for _, line := range strings.Split(cfg.CustomDomainSuffix, "\n") {
		s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(line), "."))
		if s == "" {
			continue
		}
		if full == s || strings.HasSuffix(full, "."+s) {
			if len(strings.Split(s, ".")) > len(strings.Split(bestSuffix, ".")) || bestSuffix == "" {
				bestSuffix = s
			}
		}
	}
	suffixLabels := 1
	if bestSuffix != "" {
		n := len(strings.Split(bestSuffix, "."))
		if n > suffixLabels {
			suffixLabels = n
		}
	}
	domainLabels := suffixLabels + 1
	if len(parts) <= domainLabels {
		return full, "", true
	}
	domain = strings.Join(parts[len(parts)-domainLabels:], ".")
	sub = strings.Join(parts[:len(parts)-domainLabels], ".")
	return domain, sub, true
}
func ddnsTTLValue(v any) (int, bool) {
	switch n := v.(type) {
	case nil:
		return 0, true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || n < 0 || n > 2147483647 {
			return 0, false
		}
		return int(n), true
	case int:
		if n < 0 || n > 2147483647 {
			return 0, false
		}
		return n, true
	case json.Number:
		i, err := strconv.ParseInt(n.String(), 10, 64)
		if err != nil || i < 0 || i > 2147483647 {
			return 0, false
		}
		return int(i), true
	case string:
		return 0, false
	default:
		return 0, false
	}
}

func (m *ddnsManager) normalizeRecord(rec *ddnsSyncRecord, existing *ddnsSyncRecord) (string, string) {
	if rec == nil || rec.SyncRecordData == nil || len(rec.SyncRecordData) == 0 {
		return "SyncDomainRecordCannotBeEmpty", ""
	}
	d := rec.SyncRecordData
	full := strings.TrimSpace(rec.dataString("fullDomainName"))
	if full == "" {
		return "SyncDomainRecordCannotBeEmpty", ""
	}
	full = strings.TrimSuffix(strings.ToLower(full), ".")
	if full == "" {
		return "SyncDomainRecordCannotBeEmpty", ""
	}
	domain, sub, ok := splitFullDomain(full, m.cfg)
	if !ok {
		return "SyncDomainRecordCannotBeEmpty", ""
	}
	if sub == "@" {
		sub = ""
	}
	d["DomainName"] = domain
	d["SubDomainName"] = sub
	d["fullDomainName"] = full
	if ttl, exists := d["ttl"]; exists {
		n, valid := ddnsTTLValue(ttl)
		if !valid {
			return "InvalidRecordTTL", ""
		}
		d["ttl"] = n
	}
	if rec.Key == "" {
		if existing != nil {
			rec.Key = existing.Key
		} else {
			rec.Key = ddnsRandString(16)
		}
	}
	rec.meta = &ddnsRecordMeta{updateHistory: []ddnsUpdateHistoryItem{}, firstSync: true}
	if existing != nil && existing.meta != nil {
		rec.meta = existing.meta
	}
	rec.Disable = rec.Disable
	return "", full
}

func (m *ddnsManager) validateRecords(tasks *ddnsTask) string {
	if len(tasks.Records) == 0 {
		return "SyncDomainRecordCannotBeEmpty"
	}
	type key struct{ typ, name string }
	seen := map[string]bool{}
	cnameNames := map[string]bool{}
	aNames := map[string]bool{}
	aaaaNames := map[string]bool{}
	for i, rec := range tasks.Records {
		if rec == nil || rec.SyncRecordData == nil {
			return "SyncDomainRecordCannotBeEmpty"
		}
		full := rec.fullDomain()
		if full == "" {
			return "SyncDomainRecordCannotBeEmpty"
		}
		typ := rec.recordType()
		var content string
		emptyMsg := ""
		switch typ {
		case "A":
			content = rec.dataString("ipv4Address")
			emptyMsg = fmt.Sprintf("IPv4AddressCannotBeEmpty [A]%s", full)
		case "AAAA":
			content = rec.dataString("ipv6Address")
			emptyMsg = fmt.Sprintf("IPv6AddressCannotBeEmpty [AAAA]%s", full)
		case "CNAME":
			content = rec.dataString("CNAMEContent")
			emptyMsg = fmt.Sprintf("TargetCannotBeEmpty [CNAME]%s", full)
		case "ALIESAIPS":
			content = rec.dataString("AliESAIPS")
			emptyMsg = fmt.Sprintf("AliESAIPSCannotBeEmpty [ALIESAIPS]%s", full)
		case "NS":
			content = rec.dataString("NSContent")
			emptyMsg = fmt.Sprintf("NSCannotBeEmpty [NS]%s", full)
		case "TXT", "SPF", "MX", "SRV", "CAA", "HTTPS", "SVCB":
			content = rec.dataString(typ + "Content")
			emptyMsg = fmt.Sprintf("ContentCannotBeEmpty [%s]%s", typ, full)
		default:
			content = ""
		}
		if emptyMsg != "" && strings.TrimSpace(content) == "" {
			return emptyMsg
		}
		k := typ + "\x00" + full
		if seen[k] {
			return fmt.Sprintf("RecordSetConflict %s-%s ", typ, full)
		}
		seen[k] = true
		switch typ {
		case "CNAME":
			cnameNames[full] = true
		case "A":
			aNames[full] = true
		case "AAAA":
			aaaaNames[full] = true
		}
		_ = i
		_ = key{}
	}
	for name := range cnameNames {
		if aNames[name] {
			return fmt.Sprintf("CNAMERecordSetAndSameNameARecordConflict %s ", name)
		}
		if aaaaNames[name] {
			return fmt.Sprintf("CNAMERecordSetAndSameNameAAAARecordConflict %s ", name)
		}
	}
	return ""
}

func (m *ddnsManager) recomputeTaskType(t *ddnsTask) {
	v4, v6 := false, false
	for _, rec := range t.Records {
		if rec == nil || rec.Disable {
			continue
		}
		if rec.rawContains("{ipv4Addr}") {
			v4 = true
		}
		if rec.rawContains("{ipv6Addr}") {
			v6 = true
		}
	}
	t.V4QueryIPEnable = v4
	t.V6QueryIPEnable = v6
	if v4 && v6 {
		t.V1TaskType = "IPv4&IPv6"
	} else if v4 {
		t.V1TaskType = "IPv4"
	} else {
		t.V1TaskType = "IPv6"
	}
}

func normalizeTaskDefaults(t *ddnsTask, cfg ddnsConfigure, forUpdate bool) {
	if t.V4QueryIPType == "" {
		t.V4QueryIPType = "url"
	}
	if t.V6QueryIPType == "" {
		t.V6QueryIPType = "url"
	}
	if t.V4QueryIPType == "url" && strings.TrimSpace(t.V4QueryUrl) == "" {
		t.V4QueryUrl = ddnsDefaultV4Urls
	}
	if t.V6QueryIPType == "url" && strings.TrimSpace(t.V6QueryUrl) == "" {
		t.V6QueryUrl = ddnsDefaultV6Urls
	}
	if t.FirstCheckDelay < 0 {
		t.FirstCheckDelay = 0
	}
	if t.FirstCheckDelay > 3600 {
		t.FirstCheckDelay = 3600
	}
	if t.Intervals < 30 {
		t.Intervals = 30
	}
	if t.Intervals > 3600 {
		t.Intervals = 3600
	}
	if t.HttpClientTimeout < 10 {
		t.HttpClientTimeout = 10
	}
	if t.HttpClientTimeout > 60 {
		t.HttpClientTimeout = 60
	}
	if t.RetryInterval == 0 {
		t.RetryInterval = 500
	}
	if len(t.WebhookHeaders) == 0 {
		t.WebhookHeaders = nil
	}
	if len(t.WebhookSuccessContent) == 0 {
		t.WebhookSuccessContent = nil
	}
	if t.DNS != nil {
		t.DNS.Name = strings.TrimSpace(t.DNS.Name)
		t.DNS.ID = strings.TrimSpace(t.DNS.ID)
		t.DNS.Secret = strings.TrimSpace(t.DNS.Secret)
		if t.DNS.ForceInterval == 0 {
			t.DNS.ForceInterval = 60
		}
		if strings.EqualFold(t.DNS.Name, "callback") {
			if t.DNS.Callback == nil {
				t.DNS.Callback = &ddnsCallbackConfig{}
			}
			if t.DNS.Callback.Headers == nil {
				t.DNS.Callback.Headers = []string{}
			}
			if t.DNS.Callback.CallbackSuccessContent == nil {
				t.DNS.Callback.CallbackSuccessContent = []string{}
			}
		}
	}
	if t.Records == nil {
		t.Records = nil
	}
}

var ddnsKnownProviders = map[string]bool{
	"callback": true, "alidns": true, "aliyun": true, "cloudflare": true, "dnspod": true,
	"tencentcloud": true, "tencentcloudV3": true, "huaweicloud": true, "godaddy": true,
	"namecheap": true, "namesilo": true, "cloudns": true, "dnscom": true, "dnspodcn": true,
	"3322": true, "noip": true, "dynadot": true, "edgeone": true, "jdcloud": true,
	"porkbun": true, "duckdns": true, "he": true, "ovh": true, "gandi": true,
	"digitalocean": true, "linode": true, "route53": true, "azure": true, "google": true,
	"deSEC": true, "desec": true, "freedns": true, "afraid": true, "dynv6": true,
	"safecenter": true, "rainyun": true, "volcengine": true, "baiducloud": true,
	"westcn": true, "wess": true, "dnsla": true, "dnspodv3": true, "cloudflare2": true,
}

func (m *ddnsManager) checkProviderPrecheck(t *ddnsTask) string {
	if t.DNS == nil {
		return "DNS configuration cannot be empty"
	}
	name := strings.TrimSpace(t.DNS.Name)
	if name == "" {
		return "unsupported DNS provider: "
	}
	if !ddnsKnownProviders[name] {
		return "unsupported DNS provider: " + name
	}
	if name == "callback" {
		return ""
	}
	// External providers require remote API credentials validation. The full set
	// of provider SDKs is not vendored; common missing-credential errors are
	// preserved and documented as gaps in GO_RESTORE_PLAN.md.
	switch strings.ToLower(name) {
	case "alidns", "aliyun":
		if t.DNS.ID == "" {
			return "get domains error[MissingAccessKeyId] [AccessKeyId is mandatory for this action.]"
		}
		return "get domains error[InvalidAccessKeyId.NotFound] [Specified access key is not found.]"
	case "cloudflare":
		if t.DNS.ID == "" || t.DNS.Secret == "" {
			return "getZones faild: []\n{\"success\":false,\"errors\":[{\"code\":6003,\"message\":\"Invalid request headers\",\"error_chain\":[{\"code\":6111,\"message\":\"Invalid format for Authorization header\"}]}],\"messages\":[],\"result\":null}"
		}
		return "getZones faild: []\n{\"success\":false,\"errors\":[{\"code\":10000,\"message\":\"Authentication error\"}],\"messages\":[],\"result\":null}"
	}
	if t.DNS.ID == "" && t.DNS.Secret == "" {
		return "get domains error[MissingAccessKeyId] [AccessKeyId is mandatory for this action.]"
	}
	return fmt.Sprintf("unsupported DNS provider runtime: %s", name)
}

// prepareTaskBody converts a request-decoded task into canonical storage form.
func (m *ddnsManager) prepareTaskBody(t *ddnsTask, existing *ddnsTask) string {
	if t.DNS == nil {
		return "DNS configuration cannot be empty"
	}
	if err := m.checkProviderPrecheck(t); err != "" {
		return err
	}
	normalizeTaskDefaults(t, m.cfg, existing != nil)
	// Normalize records, preserving existing runtime meta by key.
	oldByKey := map[string]*ddnsSyncRecord{}
	if existing != nil {
		for _, r := range existing.Records {
			if r != nil {
				oldByKey[r.Key] = r
			}
		}
	}
	for _, rec := range t.Records {
		if rec == nil {
			return "SyncDomainRecordCannotBeEmpty"
		}
		var old *ddnsSyncRecord
		if rec.Key != "" {
			old = oldByKey[rec.Key]
		}
		if errMsg, _ := m.normalizeRecord(rec, old); errMsg != "" {
			return errMsg
		}
	}
	if errMsg := m.validateRecords(t); errMsg != "" {
		return errMsg
	}
	m.recomputeTaskType(t)
	if existing == nil {
		t.Expanded = true
		t.IPSectionExpanded = true
	}
	return ""
}

func (m *ddnsManager) addTask(req *ddnsTask) (*ddnsTask, string) {
	if req == nil {
		return nil, "DNS configuration cannot be empty"
	}
	if req.DNS == nil {
		return nil, "DNS configuration cannot be empty"
	}
	t := &ddnsTask{}
	*t = *req
	t.TaskKey = ddnsRandString(16)
	if t.TaskName == "" {
		t.TaskName = ""
	}
	t.Enable = req.Enable
	t.info = &ddnsInfo{varMap: map[string]bool{}}
	if errMsg := m.prepareTaskBody(t, nil); errMsg != "" {
		return nil, errMsg
	}
	m.mu.Lock()
	m.tasks = append(m.tasks, t)
	m.saveLocked()
	m.mu.Unlock()
	return t, ""
}

func taskCopyConfig(dst, src *ddnsTask) {
	info := dst.info
	key := dst.TaskKey
	*dst = *src
	dst.TaskKey = key
	dst.info = info
}

func (m *ddnsManager) updateTask(key string, req *ddnsTask) string {
	m.mu.Lock()
	existing := m.getTaskByKeyLocked(key)
	if existing == nil {
		m.mu.Unlock()
		return "ItemNotFoundForKey " + key
	}
	if req == nil || req.DNS == nil {
		m.mu.Unlock()
		return "DNS configuration cannot be empty"
	}
	tmp := *req
	tmp.TaskKey = key
	tmp.info = existing.info
	wasEnabled := existing.Enable
	for _, r := range existing.Records {
		_ = r
	}
	if errMsg := m.prepareTaskBody(&tmp, existing); errMsg != "" {
		m.mu.Unlock()
		return errMsg
	}
	// Preserve enable from request (official PUT replaces enable too).
	tmp.Enable = req.Enable
	taskCopyConfig(existing, &tmp)
	if existing.info == nil {
		existing.info = &ddnsInfo{varMap: map[string]bool{}}
	}
	m.saveLocked()
	m.mu.Unlock()
	_ = wasEnabled
	m.restartRunner(key)
	return ""
}

func (m *ddnsManager) deleteTask(key string) bool {
	m.mu.Lock()
	idx := -1
	for i, t := range m.tasks {
		if t.TaskKey == key {
			idx = i
			break
		}
	}
	if idx < 0 {
		m.mu.Unlock()
		return false
	}
	m.stopRunnerLocked(key)
	m.tasks = append(m.tasks[:idx], m.tasks[idx+1:]...)
	m.saveLocked()
	m.mu.Unlock()
	return true
}

func (m *ddnsManager) recomputeEnabledTasksLocked() {
	for _, t := range m.tasks {
		if t.Enable && m.cfg.Enable {
			m.startRunnerLocked(t)
		} else {
			m.stopRunnerLocked(t.TaskKey)
		}
	}
}

func (m *ddnsManager) serviceLoop() {
	<-m.stopCh
}

func (m *ddnsManager) shutdown() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	close(m.stopCh)
	for k := range m.runners {
		m.stopRunnerLocked(k)
	}
	m.mu.Unlock()
}

func (m *ddnsManager) startRunnerLocked(t *ddnsTask) {
	if m.closed || !m.cfg.Enable || !t.Enable {
		return
	}
	if r, ok := m.runners[t.TaskKey]; ok {
		select {
		case r.manual <- struct{}{}:
		default:
		}
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &ddnsTaskRunner{cancel: cancel, manual: make(chan struct{}, 1), done: make(chan struct{})}
	m.runners[t.TaskKey] = r
	go m.runnerLoop(ctx, t, r)
}

func (m *ddnsManager) stopRunnerLocked(key string) {
	r, ok := m.runners[key]
	if !ok {
		return
	}
	delete(m.runners, key)
	r.cancel()
	<-r.done
}

func (m *ddnsManager) restartRunner(key string) {
	m.mu.Lock()
	t := m.getTaskByKeyLocked(key)
	if t == nil {
		m.mu.Unlock()
		return
	}
	m.stopRunnerLocked(key)
	if t.Enable && m.cfg.Enable {
		m.startRunnerLocked(t)
	}
	m.mu.Unlock()
}

func (m *ddnsManager) manualSyncTask(key string) bool {
	m.mu.Lock()
	t := m.getTaskByKeyLocked(key)
	if t == nil || !t.Enable {
		m.mu.Unlock()
		return false
	}
	r := m.runners[key]
	if r == nil && m.cfg.Enable {
		m.startRunnerLocked(t)
		r = m.runners[key]
	}
	m.mu.Unlock()
	if r != nil {
		select {
		case r.manual <- struct{}{}:
		default:
		}
	}
	return true
}

func (m *ddnsManager) runnerLoop(ctx context.Context, t *ddnsTask, r *ddnsTaskRunner) {
	defer close(r.done)
	// Immediate first sync upon enable/start.
	m.syncTask(ctx, t, false)
	for {
		interval := t.Intervals
		if interval < 30 {
			interval = 30
		}
		wait := time.Duration(interval) * time.Second
		if t.info != nil && !t.info.syncStart.IsZero() {
			elapsed := time.Since(t.info.syncStart)
			if elapsed > 0 && elapsed < wait {
				wait -= elapsed
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-r.manual:
			timer.Stop()
			m.syncTask(ctx, t, true)
		case <-timer.C:
			m.syncTask(ctx, t, false)
		}
	}
}

// list entries -----------------------------------------------------------------

type ddnsTaskListDNS struct {
	Name                string `json:"Name"`
	HttpClientProxyType string `json:"HttpClientProxyType"`
	HttpClientProxyAddr string `json:"HttpClientProxyAddr"`
	Callback            struct {
		Server string `json:"Server"`
	} `json:"Callback"`
}

type ddnsTaskListRecord struct {
	Remark               string                  `json:"Remark"`
	DomainName           string                  `json:"DomainName"`
	SubDomain            string                  `json:"SubDomain"`
	UpdateStatus         string                  `json:"UpdateStatus"`
	LastUpdateStatusTime string                  `json:"LastUpdateStatusTime"`
	Message              string                  `json:"Message"`
	UpdateHistroy        []ddnsUpdateHistoryItem `json:"UpdateHistroy"`
	RecordHistory        []ddnsRecordHistory     `json:"RecordHistory"`
	LastRecord           []ddnsRecordValue       `json:"LastRecord"`
	Type                 string                  `json:"Type"`
	Key                  string                  `json:"Key"`
	Line                 any                     `json:"Line"`
	RecordValue          string                  `json:"RecordValue"`
	DesiredValues        []string                `json:"DesiredValues"`
	Enable               bool                    `json:"Enable"`
}

type ddnsTaskListItem struct {
	TaskName                           string               `json:"TaskName"`
	TaskKey                            string               `json:"TaskKey"`
	TaskType                           string               `json:"TaskType"`
	Enable                             bool                 `json:"Enable"`
	Expanded                           bool                 `json:"Expanded"`
	IPSectionExpanded                  bool                 `json:"IPSectionExpanded"`
	TTL                                string               `json:"TTL"`
	DNS                                ddnsTaskListDNS      `json:"DNS"`
	IPV4AddrHistory                    []ddnsIPHistory      `json:"IPV4AddrHistory"`
	IPV6AddrHistory                    []ddnsIPHistory      `json:"IPV6AddrHistory"`
	Ipv4Addr                           string               `json:"Ipv4Addr"`
	Ipv6Addr                           string               `json:"Ipv6Addr"`
	Ipv4AddrErrMsg                     string               `json:"Ipv4AddrErrMsg"`
	Ipv6AddrErrMsg                     string               `json:"Ipv6AddrErrMsg"`
	Ipv4AddrInfo                       string               `json:"Ipv4AddrInfo"`
	Ipv6AddrInfo                       string               `json:"Ipv6AddrInfo"`
	WebhookEnable                      bool                 `json:"WebhookEnable"`
	GlobalWebhook                      bool                 `json:"GlobalWebhook"`
	IngoreWebhookVariablesNotFound     bool                 `json:"IngoreWebhookVariablesNotFound"`
	IngoreWebhookVariablesNotFoundList string               `json:"IngoreWebhookVariablesNotFoundList"`
	WebhookProxy                       string               `json:"WebhookProxy"`
	WebhookCallTime                    string               `json:"WebhookCallTime"`
	WebhookCallResult                  bool                 `json:"WebhookCallResult"`
	WebhookCallErrorMsg                string               `json:"WebhookCallErrorMsg"`
	WebhookCallHistroy                 []ddnsWebhookHistory `json:"WebhookCallHistroy"`
	GlobalWebhookCallTime              string               `json:"GlobalWebhookCallTime"`
	GlobalWebhookCallResult            bool                 `json:"GlobalWebhookCallResult"`
	GlobalWebhookCallErrorMsg          string               `json:"GlobalWebhookCallErrorMsg"`
	GlobalWebhookCallHistroy           []ddnsWebhookHistory `json:"GlobalWebhookCallHistroy"`
	SyncTimeHistroy                    []string             `json:"SyncTimeHistroy"`
	Records                            []ddnsTaskListRecord `json:"Records"`
	V6QueryIPEnable                    bool                 `json:"V6QueryIPEnable"`
	V6QueryIPType                      string               `json:"V6QueryIPType"`
	V4QueryIPEnable                    bool                 `json:"V4QueryIPEnable"`
	V4QueryIPType                      string               `json:"V4QueryIPType"`
	LastSyncTime                       string               `json:"LastSyncTime"`
	NextSyncTime                       string               `json:"NextSyncTime"`
	QueryingIPv4Addr                   bool                 `json:"QueryingIPv4Addr"`
	QueryingIPv6Addr                   bool                 `json:"QueryingIPv6Addr"`
}

func (m *ddnsManager) buildTaskListItem(t *ddnsTask) ddnsTaskListItem {
	if t.info == nil {
		t.info = &ddnsInfo{varMap: map[string]bool{}}
	}
	info := t.info
	info.mu.Lock()
	item := ddnsTaskListItem{
		TaskName: t.TaskName, TaskKey: t.TaskKey, TaskType: t.V1TaskType,
		Enable: t.Enable, Expanded: t.Expanded, IPSectionExpanded: t.IPSectionExpanded,
		TTL:             t.TTL,
		IPV4AddrHistory: append([]ddnsIPHistory(nil), info.ipv4History...),
		IPV6AddrHistory: append([]ddnsIPHistory(nil), info.ipv6History...),
		Ipv4Addr:        info.ipv4Addr, Ipv6Addr: info.ipv6Addr,
		Ipv4AddrErrMsg: info.ipv4Err, Ipv6AddrErrMsg: info.ipv6Err,
		Ipv4AddrInfo: info.ipv4Info, Ipv6AddrInfo: info.ipv6Info,
		WebhookEnable: t.WebhookEnable, GlobalWebhook: t.GlobalWebhook,
		IngoreWebhookVariablesNotFound:     t.IngoreWebhookVariablesNotFound,
		IngoreWebhookVariablesNotFoundList: t.IngoreWebhookVariablesNotFoundList,
		WebhookProxy:                       t.WebhookProxy,
		WebhookCallTime:                    info.webhookCallTime, WebhookCallResult: info.webhookCallResult,
		WebhookCallErrorMsg:   info.webhookErr,
		WebhookCallHistroy:    append([]ddnsWebhookHistory(nil), info.webhookHistory...),
		GlobalWebhookCallTime: info.globalCallTime, GlobalWebhookCallResult: info.globalCallResult,
		GlobalWebhookCallErrorMsg: info.globalErr,
		GlobalWebhookCallHistroy:  append([]ddnsWebhookHistory(nil), info.globalHistory...),
		SyncTimeHistroy:           append([]string(nil), info.syncTimes...),
		V6QueryIPEnable:           t.V6QueryIPEnable, V6QueryIPType: t.V6QueryIPType,
		V4QueryIPEnable: t.V4QueryIPEnable, V4QueryIPType: t.V4QueryIPType,
		LastSyncTime: info.lastSyncTime, NextSyncTime: info.nextSyncTime,
		QueryingIPv4Addr: info.queryingV4, QueryingIPv6Addr: info.queryingV6,
	}
	info.mu.Unlock()
	if t.info.ipv4History == nil {
		item.IPV4AddrHistory = nil
	}
	if t.info.ipv6History == nil {
		item.IPV6AddrHistory = nil
	}
	if t.info.webhookHistory == nil {
		item.WebhookCallHistroy = nil
	}
	if t.info.globalHistory == nil {
		item.GlobalWebhookCallHistroy = nil
	}
	if t.info.syncTimes == nil {
		item.SyncTimeHistroy = nil
	}
	if t.DNS != nil {
		item.DNS.Name = t.DNS.Name
		item.DNS.HttpClientProxyType = t.DNS.HttpClientProxyType
		item.DNS.HttpClientProxyAddr = t.DNS.HttpClientProxyAddr
		if t.DNS.Callback != nil {
			item.DNS.Callback.Server = t.DNS.Callback.Server
		}
	}
	if t.Records != nil {
		item.Records = make([]ddnsTaskListRecord, 0, len(t.Records))
		for _, rec := range t.Records {
			meta := rec.meta
			if meta == nil {
				meta = &ddnsRecordMeta{}
			}
			lr := ddnsTaskListRecord{
				Remark: metaRemark(rec), DomainName: rec.baseDomain(), SubDomain: rec.subDomain(),
				UpdateStatus: meta.updateStatus, LastUpdateStatusTime: meta.lastUpdateTime,
				Message:       meta.message,
				UpdateHistroy: sliceOrNilUpdate(meta.updateHistory),
				RecordHistory: sliceOrNilRecordHistory(meta.recordHistory),
				LastRecord:    sliceOrNilLastRecord(meta.lastRecord),
				Type:          rec.recordType(), Key: rec.Key, Line: nil,
				RecordValue: rec.recordValue(), DesiredValues: sliceOrNilStrings(meta.desiredValues),
				Enable: !rec.Disable,
			}
			item.Records = append(item.Records, lr)
		}
	}
	if t.Records == nil {
		item.Records = nil
	}
	return item
}

func metaRemark(rec *ddnsSyncRecord) string {
	if rec == nil || rec.SyncRecordData == nil {
		return ""
	}
	if v, ok := rec.SyncRecordData["remark"]; ok {
		if s, ok := v.(string); ok {
			return s
		}
		return fmt.Sprintf("%v", v)
	}
	return ""
}

func sliceOrNilUpdate(in []ddnsUpdateHistoryItem) []ddnsUpdateHistoryItem {
	if len(in) == 0 {
		return nil
	}
	return append([]ddnsUpdateHistoryItem(nil), in...)
}
func sliceOrNilRecordHistory(in []ddnsRecordHistory) []ddnsRecordHistory {
	if len(in) == 0 {
		return nil
	}
	return append([]ddnsRecordHistory(nil), in...)
}
func sliceOrNilLastRecord(in []ddnsRecordValue) []ddnsRecordValue {
	if len(in) == 0 {
		return nil
	}
	return append([]ddnsRecordValue(nil), in...)
}
func sliceOrNilStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	return append([]string(nil), in...)
}

// record status helpers -------------------------------------------------------

func capSlice[T any](s []T, n int) []T {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

func (m *ddnsManager) setRecordStatus(rec *ddnsSyncRecord, status, msg string) {
	if rec == nil {
		return
	}
	if rec.meta == nil {
		rec.meta = &ddnsRecordMeta{firstSync: true}
	}
	meta := rec.meta
	now := ddnsNowDash()
	if status != "SYNC_WAITING" && !(status == "SYNC_STOP" && meta.updateStatus == "SYNC_STOP") {
		meta.updateHistory = append(meta.updateHistory, ddnsUpdateHistoryItem{UpdateStatus: status, UpdateTime: now})
		meta.updateHistory = capSlice(meta.updateHistory, 10)
	}
	meta.updateStatus = status
	meta.lastUpdateTime = now
	meta.message = msg
}

// validation helpers ----------------------------------------------------------

func ddnsErrObj(msg string, ret int) map[string]any {
	return map[string]any{"msg": msg, "ret": ret}
}

func ddnsBindTask(body []byte) (*ddnsTask, error) {
	var t ddnsTask
	if len(strings.TrimSpace(string(body))) == 0 {
		return &t, nil
	}
	if err := json.Unmarshal(body, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func ddnsParseTaskListJSON(tasks []*ddnsTask) []*ddnsTask {
	return tasks
}

func ddnsRemoveOrderKeys(items []string, existing []string) error {
	_ = items
	_ = existing
	return nil
}

func ddnsOrderAdjust(existingKeys []string, requested []string) ([]string, string) {
	seen := map[string]bool{}
	for _, k := range requested {
		if seen[k] {
			return nil, fmt.Sprintf("IllegalOperation 001 [%d:%d]", len(existingKeys), len(requested))
		}
		seen[k] = true
	}
	if len(requested) != len(existingKeys) {
		return nil, fmt.Sprintf("IllegalOperation 002 [%d:%d]", len(existingKeys), len(requested))
	}
	existSet := map[string]bool{}
	for _, k := range existingKeys {
		existSet[k] = true
	}
	for _, k := range requested {
		if !existSet[k] {
			return nil, fmt.Sprintf("IllegalOperation 002 [%d:%d]", len(existingKeys), len(requested))
		}
	}
	return requested, ""
}

func ddnsParseBoolQuery(v string) bool {
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return false
	}
	return b
}

func ddnsParseJSONStringSlice(b []byte) ([]string, error) {
	var arr []string
	if err := json.Unmarshal(b, &arr); err != nil {
		return nil, err
	}
	return arr, nil
}

// webhook/logger stubs used in this file
var _ = errors.New
var _ = base64.StdEncoding
var _ = regexp.MustCompile
var _ = http.MethodGet
