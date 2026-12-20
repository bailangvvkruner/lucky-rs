package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	ingressProtectionPrefix = "/api/ingress-protection"
	ingressConfigVersion    = 5
	ingressHistoryPageSize  = 25
)

type ingressLimit struct {
	MaxActive  int   `json:"maxActive,omitempty"`
	RatePerSec int64 `json:"ratePerSecond"`
	Burst      int64 `json:"burst"`
}

type ingressPacketLimit struct {
	MaxPacketBytes int          `json:"maxPacketBytes"`
	Packets        ingressLimit `json:"packets"`
	Bytes          ingressLimit `json:"bytes"`
}

type ingressUDPResponse struct {
	MaxAmplification        int   `json:"maxAmplification"`
	InitialAllowanceBytes   int64 `json:"initialAllowanceBytes"`
	InitialAllowancePackets int64 `json:"initialAllowancePackets"`
}

type ingressProbeLimit struct {
	WindowSeconds    int          `json:"windowSeconds"`
	MaxUniquePaths   int          `json:"maxUniquePaths"`
	AutoBlockSeconds int64        `json:"autoBlockSeconds"`
	Rate             ingressLimit `json:"rate"`
}

type ingressProtocolAbuseLimit struct {
	WindowSeconds    int   `json:"windowSeconds"`
	MaxEvents        int64 `json:"maxEvents"`
	AutoBlockSeconds int64 `json:"autoBlockSeconds"`
}

type ingressClientPolicy struct {
	Transport     ingressLimit              `json:"transport"`
	UDPSession    ingressLimit              `json:"udpSession"`
	UDPPacket     ingressPacketLimit        `json:"udpPacket"`
	UDPEgress     ingressPacketLimit        `json:"udpEgress"`
	Probe         ingressProbeLimit         `json:"probe"`
	ProtocolAbuse ingressProtocolAbuseLimit `json:"protocolAbuse"`
	Work          ingressLimit              `json:"work"`
}

type ingressPrefixPolicy struct {
	Bits          int                       `json:"bits"`
	Transport     ingressLimit              `json:"transport"`
	UDPSession    ingressLimit              `json:"udpSession"`
	UDPPacket     ingressPacketLimit        `json:"udpPacket"`
	UDPEgress     ingressPacketLimit        `json:"udpEgress"`
	Probe         ingressProbeLimit         `json:"probe"`
	ProtocolAbuse ingressProtocolAbuseLimit `json:"protocolAbuse"`
	Work          ingressLimit              `json:"work"`
}

type ingressWorkPolicy struct {
	TLSHandshake   ingressLimit `json:"tlsHandshake"`
	HTTPRequest    ingressLimit `json:"httpRequest"`
	Authentication ingressLimit `json:"authentication"`
	WAF            ingressLimit `json:"waf"`
	Parser         ingressLimit `json:"parser"`
	Decompression  ingressLimit `json:"decompression"`
	OutboundTCP    ingressLimit `json:"outboundTCP"`
	Task           ingressLimit `json:"task"`
	File           ingressLimit `json:"file"`
	Storage        ingressLimit `json:"storage"`
	Process        ingressLimit `json:"process"`
	Transfer       ingressLimit `json:"transfer"`
}

type ingressWorkReserved map[string]map[string]int

type ingressPressurePolicy struct {
	PublicCPUPercent   int `json:"publicCPUPercent"`
	LifelineCPUPercent int `json:"lifelineCPUPercent"`
	PublicGoroutines   int `json:"publicGoroutines"`
	LifelineGoroutines int `json:"lifelineGoroutines"`
}

type ingressStatePolicy struct {
	MaxIdentityEntries          int `json:"maxIdentityEntries"`
	IdentityIdleSeconds         int `json:"identityIdleSeconds"`
	MaxBlockedPrefixes          int `json:"maxBlockedPrefixes"`
	MaxRecentDecisions          int `json:"maxRecentDecisions"`
	MaxRecentDecisionTimestamps int `json:"maxRecentDecisionTimestamps"`
	MaxLoginChallenges          int `json:"maxLoginChallenges"`
	MaxChallengesPerIP          int `json:"maxChallengesPerIP"`
	MaxUDPSessions              int `json:"maxUDPSessions"`
	UDPSessionIdleSeconds       int `json:"udpSessionIdleSeconds"`
}

type ingressHistoryPolicy struct {
	Enabled       bool `json:"enabled"`
	MaxGroups     int  `json:"maxGroups"`
	MaxTimestamps int  `json:"maxTimestamps"`
	RetentionDays int  `json:"retentionDays"`
	MaxDiskMiB    int  `json:"maxDiskMiB"`
}

type ingressIPInfoRule struct {
	Enabled         bool     `json:"enabled"`
	IncludeMode     string   `json:"includeMode"`
	IncludeKeywords []string `json:"includeKeywords"`
	ExcludeKeywords []string `json:"excludeKeywords"`
}

type ingressIPInfo struct {
	Enabled bool                `json:"enabled"`
	Rules   []ingressIPInfoRule `json:"rules"`
}

func (s *ingressIPInfo) UnmarshalJSON(data []byte) error {
	type rawIPInfo struct {
		Enabled         bool                `json:"enabled"`
		Rules           []ingressIPInfoRule `json:"rules"`
		IncludeMode     string              `json:"includeMode"`
		IncludeKeywords []string            `json:"includeKeywords"`
		ExcludeKeywords []string            `json:"excludeKeywords"`
	}
	var raw rawIPInfo
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	s.Enabled = raw.Enabled
	s.Rules = raw.Rules
	if len(s.Rules) == 0 && (raw.IncludeMode != "" || len(raw.IncludeKeywords) > 0 || len(raw.ExcludeKeywords) > 0) {
		mode := raw.IncludeMode
		if mode == "" {
			mode = "all"
		}
		s.Rules = []ingressIPInfoRule{{
			Enabled:         true,
			IncludeMode:     mode,
			IncludeKeywords: raw.IncludeKeywords,
			ExcludeKeywords: raw.ExcludeKeywords,
		}}
	}
	return nil
}

func (r *ingressIPInfoRule) Normalize() error {
	if r.IncludeMode == "" {
		r.IncludeMode = "all"
	}
	if r.IncludeMode != "all" && r.IncludeMode != "any" {
		return fmt.Errorf("invalid IP info exemption match mode")
	}
	r.IncludeKeywords = ingressNormalizeKeywords(r.IncludeKeywords)
	r.ExcludeKeywords = ingressNormalizeKeywords(r.ExcludeKeywords)
	if len(r.IncludeKeywords) > 64 {
		return fmt.Errorf("at most 64 include keywords are allowed")
	}
	if len(r.ExcludeKeywords) > 64 {
		return fmt.Errorf("at most 64 exclude keywords are allowed")
	}
	for _, k := range r.IncludeKeywords {
		if len([]byte(k)) > 128 {
			return fmt.Errorf("IP info exemption keyword exceeds 128 bytes")
		}
	}
	for _, k := range r.ExcludeKeywords {
		if len([]byte(k)) > 128 {
			return fmt.Errorf("IP info exemption keyword exceeds 128 bytes")
		}
	}
	if r.Enabled && len(r.IncludeKeywords) == 0 {
		return fmt.Errorf("enabled IP info exemptions require include keywords")
	}
	return nil
}

func ingressNormalizeKeywords(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, k := range in {
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

func (r *ingressIPInfoRule) MatchText(text string) bool {
	if !r.Enabled {
		return false
	}
	text = strings.ToLower(strings.TrimSpace(text))
	if text == "" {
		return false
	}
	if !ingressMatchKeywords(r.IncludeKeywords, r.IncludeMode, text) {
		return false
	}
	if len(r.ExcludeKeywords) > 0 && ingressMatchKeywords(r.ExcludeKeywords, "any", text) {
		return false
	}
	return true
}

func ingressMatchKeywords(keywords []string, mode, text string) bool {
	if len(keywords) == 0 {
		return false
	}
	if mode == "any" {
		for _, k := range keywords {
			if strings.Contains(text, k) {
				return true
			}
		}
		return false
	}
	for _, k := range keywords {
		if !strings.Contains(text, k) {
			return false
		}
	}
	return true
}

func (s *ingressIPInfo) MatchingRules(text string) []int {
	if !s.Enabled {
		return nil
	}
	var matched []int
	for i := range s.Rules {
		if s.Rules[i].MatchText(text) {
			matched = append(matched, i+1)
		}
	}
	return matched
}

type ingressConfig struct {
	Version            int                           `json:"version"`
	Mode               string                        `json:"mode"`
	Preset             string                        `json:"preset"`
	TotalTCP           ingressLimit                  `json:"totalTCP"`
	Classes            map[string]ingressLimit       `json:"classes"`
	Reserved           map[string]int                `json:"reserved"`
	TotalUDP           ingressLimit                  `json:"totalUDP"`
	UDPClasses         map[string]ingressLimit       `json:"udpClasses"`
	UDPReserved        map[string]int                `json:"udpReserved"`
	UDPPackets         ingressPacketLimit            `json:"udpPackets"`
	UDPPacketClasses   map[string]ingressPacketLimit `json:"udpPacketClasses"`
	UDPEgressPackets   ingressPacketLimit            `json:"udpEgressPackets"`
	UDPEgressClasses   map[string]ingressPacketLimit `json:"udpEgressClasses"`
	UDPResponse        ingressUDPResponse            `json:"udpResponse"`
	SafeEntryProbe     ingressProbeLimit             `json:"safeEntryProbe"`
	Client             ingressClientPolicy           `json:"client"`
	IPv4Prefixes       []ingressPrefixPolicy         `json:"ipv4Prefixes"`
	IPv6Prefixes       []ingressPrefixPolicy         `json:"ipv6Prefixes"`
	Work               ingressWorkPolicy             `json:"work"`
	WorkReserved       ingressWorkReserved           `json:"workReserved"`
	Pressure           ingressPressurePolicy         `json:"pressure"`
	State              ingressStatePolicy            `json:"state"`
	History            ingressHistoryPolicy          `json:"history"`
	SourceExemptCIDRs  []string                      `json:"sourceExemptCIDRs"`
	SourceExemptIPInfo ingressIPInfo                 `json:"sourceExemptIPInfo"`
	TrustedProxyCIDRs  []string                      `json:"trustedProxyCIDRs"`
}

type ingressBlockEntry struct {
	Prefix     string `json:"prefix"`
	Reason     string `json:"reason"`
	CreatedAt  string `json:"createdAt"`
	ExpiresAt  string `json:"expiresAt,omitempty"`
	Persistent bool   `json:"persistent"`
}

type ingressDecisionRecord struct {
	ID              string         `json:"id"`
	At              string         `json:"at"`
	FirstAt         string         `json:"firstAt"`
	Count           int64          `json:"count"`
	Timestamps      []string       `json:"timestamps,omitempty"`
	Decision        map[string]any `json:"decision"`
	Level           string         `json:"level"`
	OwnerDisplay    map[string]any `json:"ownerDisplay"`
	EndpointAddress string         `json:"endpointAddress,omitempty"`
}

type ingressHistorySnapshot struct {
	Records []map[string]any
	Status  map[string]any
}

type ingressConnection struct {
	ID               string
	EndpointID       string
	EndpointModule   string
	EndpointInstance string
	Module           string
	Instance         string
	AttributionMode  string
	Attributions     []map[string]any
	Class            string
	Transport        string
	Direction        string
	Network          string
	LocalAddress     string
	RemoteAddress    string
	DirectIP         string
	LocalIP          string
	Protocol         string
	AcceptedAt       time.Time
	LastActivityAt   time.Time
	BytesReceived    int64
	BytesSent        int64
	PeerIP           string
	RequestSources   []map[string]any
	OwnerDisplay     map[string]any
}

type ingressProtectionManager struct {
	mu                 sync.Mutex
	cfg                *ConfigManager
	ipdb               *ipdbManager
	httpPort           int
	httpsPort          int
	dataDir            string
	historyDir         string
	config             ingressConfig
	blocks             map[string]ingressBlockEntry
	revision           int
	capabilities       map[string]any
	invariants         map[string]any
	presets            map[string]any
	manifests          map[string]any
	startedAt          time.Time
	reasonCounts       map[string]int64
	historyRecords     map[string]*ingressDecisionRecord
	recentRecords      map[string]*ingressDecisionRecord
	recentByKey        map[string]string
	snapshotCache      map[string]*ingressHistorySnapshot
	historyLastSavedAt time.Time
	historyDiskBytes   int64
	connections        map[string]*ingressConnection
	nextConnID         int
	acceptedByEndpoint map[string]int64
	rejectedByEndpoint map[string]int64
}

func newIngressProtectionManager(cfg *ConfigManager, ipdb *ipdbManager, httpPort, httpsPort int) *ingressProtectionManager {
	m := &ingressProtectionManager{
		cfg:                cfg,
		ipdb:               ipdb,
		httpPort:           httpPort,
		httpsPort:          httpsPort,
		dataDir:            cfg.dataDir,
		historyDir:         filepath.Join(cfg.dataDir, "ingress-history"),
		blocks:             map[string]ingressBlockEntry{},
		revision:           1,
		startedAt:          time.Now(),
		reasonCounts:       map[string]int64{},
		historyRecords:     map[string]*ingressDecisionRecord{},
		recentRecords:      map[string]*ingressDecisionRecord{},
		recentByKey:        map[string]string{},
		snapshotCache:      map[string]*ingressHistorySnapshot{},
		connections:        map[string]*ingressConnection{},
		acceptedByEndpoint: map[string]int64{},
		rejectedByEndpoint: map[string]int64{},
	}
	caps := readEmbeddedJSON("ingressprotection_capabilities.json")
	m.capabilities = ingressMapFromAny(caps["capabilities"])
	m.invariants = ingressMapFromAny(caps["invariants"])
	m.presets = readEmbeddedJSON("ingressprotection_presets.json")
	m.manifests = readEmbeddedJSON("ingressprotection_manifests.json")

	m.config = ingressDefaultConfig()
	var rawConfig map[string]any
	if cfg != nil {
		snap := cfg.snapshotBase()
		if raw, ok := snap["IngressProtection"]; ok {
			if b, err := json.Marshal(raw); err == nil {
				_ = json.Unmarshal(b, &rawConfig)
				var loaded ingressConfig
				if json.Unmarshal(b, &loaded) == nil {
					m.config = loaded
				}
			}
		}
	}
	_ = ingressNormalizeIPInfoNoValidate(&m.config.SourceExemptIPInfo)
	if m.config.SourceExemptCIDRs == nil {
		m.config.SourceExemptCIDRs = []string{}
	}
	if m.config.TrustedProxyCIDRs == nil {
		m.config.TrustedProxyCIDRs = []string{}
	}
	if rawConfig != nil {
		if bp, ok := rawConfig["blockedPrefixes"]; ok {
			if b, err := json.Marshal(bp); err == nil {
				var entries []ingressBlockEntry
				if json.Unmarshal(b, &entries) == nil {
					for _, e := range entries {
						p, ok := ingressParsePrefix(e.Prefix)
						if !ok {
							continue
						}
						e.Prefix = p.String()
						if e.Reason == "" {
							e.Reason = "manual"
						}
						e.Persistent = true
						m.blocks[e.Prefix] = e
					}
				}
			}
		}
	}
	m.loadHistoryLocked()
	return m
}

func ingressDefaultConfig() ingressConfig {
	tmpl := readEmbeddedJSON("base_template.json")
	var c ingressConfig
	if raw, ok := tmpl["IngressProtection"]; ok {
		if b, err := json.Marshal(raw); err == nil {
			_ = json.Unmarshal(b, &c)
		}
	}
	_ = ingressNormalizeIPInfoNoValidate(&c.SourceExemptIPInfo)
	if c.SourceExemptCIDRs == nil {
		c.SourceExemptCIDRs = []string{}
	}
	if c.TrustedProxyCIDRs == nil {
		c.TrustedProxyCIDRs = []string{}
	}
	return c
}

func ingressMapFromAny(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	if v == nil {
		return map[string]any{}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if json.Unmarshal(b, &out) != nil || out == nil {
		return map[string]any{}
	}
	return out
}

func ingressNormalizeIPInfoNoValidate(info *ingressIPInfo) error {
	for i := range info.Rules {
		r := &info.Rules[i]
		if r.IncludeMode == "" {
			r.IncludeMode = "all"
		}
		r.IncludeKeywords = ingressNormalizeKeywords(r.IncludeKeywords)
		r.ExcludeKeywords = ingressNormalizeKeywords(r.ExcludeKeywords)
		if r.IncludeKeywords == nil {
			r.IncludeKeywords = []string{}
		}
		if r.ExcludeKeywords == nil {
			r.ExcludeKeywords = []string{}
		}
	}
	if len(info.Rules) == 0 {
		info.Rules = nil
	}
	return nil
}

func (m *ingressProtectionManager) loadHistoryLocked() {
	if !m.config.History.Enabled || m.historyDir == "" {
		return
	}
	path := filepath.Join(m.historyDir, "history.json")
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var wrap struct {
		Records []ingressDecisionRecord `json:"records"`
	}
	if json.Unmarshal(b, &wrap) != nil {
		return
	}
	for i := range wrap.Records {
		r := wrap.Records[i]
		if r.ID == "" {
			continue
		}
		if r.Decision == nil {
			r.Decision = map[string]any{}
		}
		if r.OwnerDisplay == nil {
			r.OwnerDisplay = map[string]any{}
		}
		cp := r
		m.historyRecords[r.ID] = &cp
	}
	m.historyDiskBytes = ingressDirSize(m.historyDir)
	if st, err := os.Stat(path); err == nil {
		m.historyLastSavedAt = st.ModTime()
	}
}

func ingressDirSize(dir string) int64 {
	var total int64
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil {
			total += info.Size()
		}
	}
	return total
}

func (m *ingressProtectionManager) persistLocked() {
	if m.cfg == nil {
		return
	}
	b, err := json.Marshal(m.config)
	if err != nil {
		return
	}
	var mm map[string]any
	if json.Unmarshal(b, &mm) != nil || mm == nil {
		return
	}
	blocks := m.sortedBlocksLocked()
	if len(blocks) > 0 {
		mm["blockedPrefixes"] = blocks
	} else {
		delete(mm, "blockedPrefixes")
	}
	m.cfg.mu.Lock()
	if m.cfg.base == nil {
		m.cfg.base = map[string]any{}
	}
	m.cfg.base["IngressProtection"] = mm
	_ = m.cfg.saveLocked()
	m.cfg.mu.Unlock()
}

func (m *ingressProtectionManager) cleanupExpiredBlocksLocked() bool {
	now := time.Now()
	changed := false
	for prefix, entry := range m.blocks {
		if ingressBlockExpired(entry, now) {
			delete(m.blocks, prefix)
			changed = true
		}
	}
	return changed
}

func ingressBlockExpired(entry ingressBlockEntry, now time.Time) bool {
	if entry.ExpiresAt == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, entry.ExpiresAt)
	if err != nil {
		return false
	}
	return !t.After(now)
}

func (m *ingressProtectionManager) sortedBlocksLocked() []ingressBlockEntry {
	out := make([]ingressBlockEntry, 0, len(m.blocks))
	for _, e := range m.blocks {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Prefix < out[j].Prefix })
	return out
}

func (m *ingressProtectionManager) configResponseLocked() map[string]any {
	b, _ := json.Marshal(m.config)
	var mm map[string]any
	_ = json.Unmarshal(b, &mm)
	if mm == nil {
		mm = map[string]any{}
	}
	if len(m.blocks) > 0 {
		mm["blockedPrefixes"] = m.sortedBlocksLocked()
	}
	return mm
}

func ingressParsePrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		bits := 128
		if a.Is4() {
			bits = 32
		}
		return netip.PrefixFrom(a, bits).Masked(), true
	}
	return netip.Prefix{}, false
}

func ingressPrefixTouchesLoopback(p netip.Prefix) bool {
	return p.Contains(netip.MustParseAddr("127.0.0.1")) || p.Contains(netip.MustParseAddr("::1"))
}

func ingressWidePrefix(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() <= 24
	}
	return p.Bits() <= 64
}

func ingressValidateLimit(name string, l ingressLimit) error {
	if l.MaxActive < 1 || l.MaxActive > (1<<30) {
		return fmt.Errorf("%s.maxActive must be between 1 and 1073741824", name)
	}
	if l.RatePerSec < 0 || l.RatePerSec > (1<<50) || l.Burst < 0 || l.Burst > (1<<50) {
		return fmt.Errorf("%s rate and burst must be between 0 and 1125899906842624", name)
	}
	if (l.RatePerSec == 0) != (l.Burst == 0) {
		return fmt.Errorf("%s rate and burst must both be zero or both be positive", name)
	}
	return nil
}

func ingressValidatePacketLimit(name string, p ingressPacketLimit) error {
	if p.MaxPacketBytes < 512 || p.MaxPacketBytes > 65535 {
		return fmt.Errorf("%s.maxPacketBytes must be between 512 and 65535", name)
	}
	if err := ingressValidatePacketBucket(name+".packets", p.Packets); err != nil {
		return err
	}
	if err := ingressValidatePacketBucket(name+".bytes", p.Bytes); err != nil {
		return err
	}
	return nil
}

func ingressValidatePacketBucket(name string, l ingressLimit) error {
	if l.RatePerSec < 1 || l.RatePerSec > (1<<50) || l.Burst < 1 || l.Burst > (1<<50) {
		return fmt.Errorf("%s rate and burst must be between 1 and 1125899906842624", name)
	}
	if l.Burst < l.RatePerSec/1000 {
		return fmt.Errorf("%s.burst must be at least ratePerSecond/1000", name)
	}
	return nil
}

func ingressValidateProbeLimit(name string, p ingressProbeLimit) error {
	if p.WindowSeconds < 10 || p.WindowSeconds > 3600 {
		return fmt.Errorf("%s.windowSeconds must be between 10 and 3600", name)
	}
	if p.MaxUniquePaths < 4 || p.MaxUniquePaths > 4096 {
		return fmt.Errorf("%s.maxUniquePaths must be between 4 and 4096", name)
	}
	if p.AutoBlockSeconds != 0 && (p.AutoBlockSeconds < 60 || p.AutoBlockSeconds > 168*3600) {
		return fmt.Errorf("%s.autoBlockSeconds must be 0 or between 60 and 604800", name)
	}
	if err := ingressValidatePacketBucket(name+".rate", p.Rate); err != nil {
		return err
	}
	return nil
}

func ingressValidateProtocolAbuse(name string, p ingressProtocolAbuseLimit) error {
	if p.WindowSeconds < 10 || p.WindowSeconds > 3600 {
		return fmt.Errorf("%s.windowSeconds must be between 10 and 3600", name)
	}
	if p.MaxEvents < 1 || p.MaxEvents > 1000000 {
		return fmt.Errorf("%s.maxEvents must be between 1 and 1000000", name)
	}
	if p.AutoBlockSeconds != 0 && (p.AutoBlockSeconds < 60 || p.AutoBlockSeconds > 168*3600) {
		return fmt.Errorf("%s.autoBlockSeconds must be 0 or between 60 and 604800", name)
	}
	return nil
}

func ingressValidatePrefixPolicy(name string, p ingressPrefixPolicy) error {
	if err := ingressValidateLimit(name+".transport", p.Transport); err != nil {
		return err
	}
	if err := ingressValidateLimit(name+".udpSession", p.UDPSession); err != nil {
		return err
	}
	if err := ingressValidatePacketLimit(name+".udpPacket", p.UDPPacket); err != nil {
		return err
	}
	if err := ingressValidatePacketLimit(name+".udpEgress", p.UDPEgress); err != nil {
		return err
	}
	if err := ingressValidateProbeLimit(name+".probe", p.Probe); err != nil {
		return err
	}
	if err := ingressValidateProtocolAbuse(name+".protocolAbuse", p.ProtocolAbuse); err != nil {
		return err
	}
	if err := ingressValidateLimit(name+".work", p.Work); err != nil {
		return err
	}
	return nil
}

func ingressValidateCIDRList(field string, in []string) ([]string, error) {
	if len(in) > 4096 {
		return nil, fmt.Errorf("%s must contain at most 4096 entries", field)
	}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		trimmed := strings.TrimSpace(raw)
		p, err := netip.ParsePrefix(trimmed)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid CIDR %q: %v", field, raw, err)
		}
		out = append(out, p.Masked().String())
	}
	return out, nil
}

func ingressDedupeStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func ingressEqualStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func ingressNormalizeIPInfoForValidation(info *ingressIPInfo) error {
	if len(info.Rules) > 16 {
		return fmt.Errorf("at most 16 IP info exemption rules")
	}
	hasEnabled := false
	for i := range info.Rules {
		r := &info.Rules[i]
		if err := r.Normalize(); err != nil {
			return fmt.Errorf("IP info exemption rule %d: %v", i+1, err)
		}
		if r.Enabled {
			hasEnabled = true
		}
	}
	if info.Enabled && !hasEnabled {
		return fmt.Errorf("enabled IP info exemptions require an enabled rule")
	}
	if len(info.Rules) == 0 {
		info.Rules = nil
	}
	return nil
}

func ingressValidateConfig(c *ingressConfig) error {
	if c.Version != 4 && c.Version != ingressConfigVersion {
		return fmt.Errorf("unsupported ingress protection config version %d", c.Version)
	}
	if c.Mode != "observe" && c.Mode != "enforce" {
		return fmt.Errorf("unsupported mode %q", c.Mode)
	}
	if c.Preset != "balanced" && c.Preset != "high_throughput" && c.Preset != "strict" && c.Preset != "custom" {
		return fmt.Errorf("unsupported preset %q", c.Preset)
	}
	if err := ingressValidateLimit("totalTCP", c.TotalTCP); err != nil {
		return err
	}
	if err := ingressValidateLimit("totalUDP", c.TotalUDP); err != nil {
		return err
	}
	tcpClassNames := []string{"public", "adminClassify", "adminSession", "core", "tunnelControl"}
	var tcpRate, tcpBurst int64
	for _, name := range tcpClassNames {
		cl := c.Classes[name]
		if err := ingressValidateLimit("classes."+name, cl); err != nil {
			return err
		}
		if cl.MaxActive > c.TotalTCP.MaxActive {
			return fmt.Errorf("classes.%s.maxActive must not exceed totalTCP.maxActive", name)
		}
		res := c.Reserved[name]
		if res < 0 || res > cl.MaxActive {
			return fmt.Errorf("reserved slots for class %q exceed its maximum", name)
		}
		tcpRate += cl.RatePerSec
		tcpBurst += cl.Burst
	}
	if c.TotalTCP.RatePerSec > 0 || c.TotalTCP.Burst > 0 {
		if c.TotalTCP.RatePerSec < tcpRate || c.TotalTCP.Burst < tcpBurst {
			return fmt.Errorf("totalTCP rate/burst must cover all class budgets (%d/%d required, %d/%d configured)", tcpRate, tcpBurst, c.TotalTCP.RatePerSec, c.TotalTCP.Burst)
		}
	}
	udpClassNames := []string{"public", "adminClassify", "adminSession", "core", "tunnelControl"}
	var udpRate, udpBurst int64
	for _, name := range udpClassNames {
		cl := c.UDPClasses[name]
		if err := ingressValidateLimit("udpClasses."+name, cl); err != nil {
			return err
		}
		if cl.MaxActive > c.TotalUDP.MaxActive {
			return fmt.Errorf("udpClasses.%s.maxActive must not exceed totalUDP.maxActive", name)
		}
		res := c.UDPReserved[name]
		if res < 0 || res > cl.MaxActive {
			return fmt.Errorf("reserved slots for class %q exceed its maximum", name)
		}
		udpRate += cl.RatePerSec
		udpBurst += cl.Burst
	}
	if c.TotalUDP.RatePerSec > 0 || c.TotalUDP.Burst > 0 {
		if c.TotalUDP.RatePerSec < udpRate || c.TotalUDP.Burst < udpBurst {
			return fmt.Errorf("totalUDP rate/burst must cover all class budgets (%d/%d required, %d/%d configured)", udpRate, udpBurst, c.TotalUDP.RatePerSec, c.TotalUDP.Burst)
		}
	}
	if err := ingressValidatePacketLimit("udpPackets", c.UDPPackets); err != nil {
		return err
	}
	for _, name := range udpClassNames {
		cl := c.UDPPacketClasses[name]
		if err := ingressValidatePacketLimit("udpPacketClasses."+name, cl); err != nil {
			return err
		}
		if cl.MaxPacketBytes > c.UDPPackets.MaxPacketBytes {
			return fmt.Errorf("udpPacketClasses.%s.maxPacketBytes must not exceed udpPackets.maxPacketBytes", name)
		}
	}
	if err := ingressValidatePacketLimit("udpEgressPackets", c.UDPEgressPackets); err != nil {
		return err
	}
	for _, name := range udpClassNames {
		cl := c.UDPEgressClasses[name]
		if err := ingressValidatePacketLimit("udpEgressClasses."+name, cl); err != nil {
			return err
		}
		if cl.MaxPacketBytes > c.UDPEgressPackets.MaxPacketBytes {
			return fmt.Errorf("udpEgressClasses.%s.maxPacketBytes must not exceed udpEgressPackets.maxPacketBytes", name)
		}
	}
	if c.UDPResponse.MaxAmplification < 1 || c.UDPResponse.MaxAmplification > 1024 {
		return fmt.Errorf("udpResponse.maxAmplification must be between 1 and 1024")
	}
	if err := ingressValidateProbeLimit("safeEntryProbe", c.SafeEntryProbe); err != nil {
		return err
	}
	if err := ingressValidateLimit("client.transport", c.Client.Transport); err != nil {
		return err
	}
	if err := ingressValidateLimit("client.udpSession", c.Client.UDPSession); err != nil {
		return err
	}
	if err := ingressValidatePacketLimit("client.udpPacket", c.Client.UDPPacket); err != nil {
		return err
	}
	if err := ingressValidatePacketLimit("client.udpEgress", c.Client.UDPEgress); err != nil {
		return err
	}
	if err := ingressValidateProbeLimit("client.probe", c.Client.Probe); err != nil {
		return err
	}
	if err := ingressValidateProtocolAbuse("client.protocolAbuse", c.Client.ProtocolAbuse); err != nil {
		return err
	}
	if err := ingressValidateLimit("client.work", c.Client.Work); err != nil {
		return err
	}
	if len(c.IPv4Prefixes) > 16 {
		return fmt.Errorf("ipv4Prefixes supports at most 16 entries")
	}
	seen4 := map[int]bool{}
	for i := range c.IPv4Prefixes {
		p := &c.IPv4Prefixes[i]
		if p.Bits < 1 || p.Bits > 31 {
			return fmt.Errorf("ipv4Prefixes[%d].bits must be between 1 and 31", i)
		}
		if seen4[p.Bits] {
			return fmt.Errorf("ipv4Prefixes contains duplicate /%d", p.Bits)
		}
		seen4[p.Bits] = true
		if err := ingressValidatePrefixPolicy(fmt.Sprintf("ipv4Prefixes[%d]", i), *p); err != nil {
			return err
		}
	}
	if len(c.IPv6Prefixes) > 16 {
		return fmt.Errorf("ipv6Prefixes supports at most 16 entries")
	}
	seen6 := map[int]bool{}
	has64 := false
	for i := range c.IPv6Prefixes {
		p := &c.IPv6Prefixes[i]
		if p.Bits < 1 || p.Bits > 127 {
			return fmt.Errorf("ipv6Prefixes[%d].bits must be between 1 and 127", i)
		}
		if seen6[p.Bits] {
			return fmt.Errorf("ipv6Prefixes contains duplicate /%d", p.Bits)
		}
		seen6[p.Bits] = true
		if p.Bits == 64 {
			has64 = true
		}
		if err := ingressValidatePrefixPolicy(fmt.Sprintf("ipv6Prefixes[%d]", i), *p); err != nil {
			return err
		}
	}
	if !has64 {
		return fmt.Errorf("ipv6Prefixes must include a /64 policy")
	}
	workMap := map[string]ingressLimit{
		"tlsHandshake":   c.Work.TLSHandshake,
		"httpRequest":    c.Work.HTTPRequest,
		"authentication": c.Work.Authentication,
		"waf":            c.Work.WAF,
		"parser":         c.Work.Parser,
		"decompression":  c.Work.Decompression,
		"outboundTCP":    c.Work.OutboundTCP,
		"task":           c.Work.Task,
		"file":           c.Work.File,
		"storage":        c.Work.Storage,
		"process":        c.Work.Process,
		"transfer":       c.Work.Transfer,
	}
	for _, name := range []string{"tlsHandshake", "httpRequest", "authentication", "waf", "parser", "decompression", "outboundTCP", "task", "file", "storage", "process", "transfer"} {
		l := workMap[name]
		if err := ingressValidateLimit("work."+name, l); err != nil {
			return err
		}
		for _, r := range c.WorkReserved[name] {
			if r < 0 || r > l.MaxActive {
				return fmt.Errorf("reserved slots for work %q exceed its maximum", name)
			}
		}
	}
	if c.Pressure.PublicCPUPercent < 30 || c.Pressure.PublicCPUPercent > 95 {
		return fmt.Errorf("pressure.publicCPUPercent must be between 30 and 95")
	}
	if c.Pressure.LifelineCPUPercent < 30 || c.Pressure.LifelineCPUPercent > 100 {
		return fmt.Errorf("pressure.lifelineCPUPercent must be between 30 and 100")
	}
	if c.State.MaxIdentityEntries < 128 {
		return fmt.Errorf("state.maxIdentityEntries must be at least 128")
	}
	exempt, err := ingressValidateCIDRList("sourceExemptCIDRs", c.SourceExemptCIDRs)
	if err != nil {
		return err
	}
	c.SourceExemptCIDRs = exempt
	trusted, err := ingressValidateCIDRList("trustedProxyCIDRs", c.TrustedProxyCIDRs)
	if err != nil {
		return err
	}
	c.TrustedProxyCIDRs = trusted
	if err := ingressNormalizeIPInfoForValidation(&c.SourceExemptIPInfo); err != nil {
		return err
	}
	c.Version = ingressConfigVersion
	return nil
}

func ingressRandomToken() string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	b := make([]byte, 26)
	if _, err := rand.Read(b); err != nil {
		now := time.Now().UnixNano()
		for i := range b {
			b[i] = byte(now >> (i % 8))
		}
	}
	out := make([]byte, len(b))
	for i, v := range b {
		out[i] = alphabet[int(v)%len(alphabet)]
	}
	return string(out)
}

func ingressSourceIP(r *http.Request) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "unknown"
	}
	return host
}

func (m *ingressProtectionManager) endpointForRequest(r *http.Request) string {
	if r.TLS != nil {
		port := m.httpsPort
		if port == 0 {
			port = 443
		}
		return fmt.Sprintf("luckyweb/admin/https/:%d", port)
	}
	port := m.httpPort
	if port == 0 {
		port = 80
	}
	return fmt.Sprintf("luckyweb/admin/http/:%d", port)
}

func (m *ingressProtectionManager) touchConnectionLocked(r *http.Request) *ingressConnection {
	remoteAddr := r.RemoteAddr
	if remoteAddr == "" {
		remoteAddr = "unknown"
	}
	localAddr := r.Host
	if localAddr == "" {
		if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && la != nil {
			localAddr = la.String()
		}
	}
	if localAddr == "" {
		localAddr = fmt.Sprintf("127.0.0.1:%d", m.httpPort)
	}
	remoteIP := ingressSourceIP(r)
	localIP := localAddr
	if h, _, err := net.SplitHostPort(localAddr); err == nil {
		localIP = h
	}
	localIP = strings.Trim(localIP, "[]")
	if localIP == "" {
		localIP = "127.0.0.1"
	}
	key := remoteAddr + "|" + localAddr
	now := time.Now()
	if c, ok := m.connections[key]; ok {
		c.LastActivityAt = now
		c.BytesReceived += 256
		c.BytesSent += 512
		return c
	}
	endpointID := m.endpointForRequest(r)
	conn := &ingressConnection{
		ID:               fmt.Sprintf("tcp-%d", m.nextConnID+1),
		EndpointID:       endpointID,
		EndpointModule:   "luckyweb",
		EndpointInstance: "admin",
		Module:           "luckyweb",
		Instance:         "admin",
		AttributionMode:  "routed",
		Attributions: []map[string]any{
			{"module": "luckyweb", "instance": "admin"},
		},
		Class:          "admin_session",
		Transport:      "tcp",
		Direction:      "inbound",
		Network:        "tcp",
		LocalAddress:   localAddr,
		RemoteAddress:  remoteAddr,
		DirectIP:       remoteIP,
		LocalIP:        localIP,
		Protocol:       "TCP",
		AcceptedAt:     now,
		LastActivityAt: now,
		BytesReceived:  256,
		BytesSent:      512,
		PeerIP:         remoteIP,
		OwnerDisplay:   map[string]any{},
	}
	conn.RequestSources = []map[string]any{{
		"clientIP":      remoteIP,
		"source":        "direct",
		"identityScope": "global",
		"identityMode":  "legacy",
		"attribution":   map[string]any{"module": "luckyweb", "instance": "admin"},
		"trustChecks":   []map[string]any{{"ip": remoteIP, "scope": "global_proxy", "trusted": false}},
		"ownerDisplay":  map[string]any{},
	}}
	m.nextConnID++
	m.connections[key] = conn
	m.acceptedByEndpoint[endpointID]++
	return conn
}

func (m *ingressProtectionManager) recordSafeEntryProbeLocked(r *http.Request) {
	ip := ingressSourceIP(r)
	decision := map[string]any{
		"allowed":    true,
		"observed":   true,
		"reason":     "safe_entry_probe",
		"sourceIP":   ip,
		"identity":   ip,
		"endpointId": "luckyweb/admin/probe",
		"class":      "public",
	}
	m.recordDecisionLocked(decision, "important")
}

func ingressCanonicalJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func (m *ingressProtectionManager) recordDecisionLocked(decision map[string]any, level string) {
	now := time.Now()
	at := now.Format(time.RFC3339Nano)
	ts := now.UTC().Format(time.RFC3339Nano)
	key := ingressCanonicalJSON(decision)
	h := sha256.Sum256([]byte(key))
	historyID := "h-" + hex.EncodeToString(h[:])

	maxHistoryTimestamps := m.config.History.MaxTimestamps
	if maxHistoryTimestamps <= 0 {
		maxHistoryTimestamps = 1024
	}
	if existing, ok := m.historyRecords[historyID]; ok {
		existing.Count++
		existing.At = at
		if len(existing.Timestamps) >= maxHistoryTimestamps {
			copy(existing.Timestamps, existing.Timestamps[1:])
			existing.Timestamps[len(existing.Timestamps)-1] = ts
		} else {
			existing.Timestamps = append(existing.Timestamps, ts)
		}
	} else {
		cp := ingressCopyMap(decision)
		m.historyRecords[historyID] = &ingressDecisionRecord{
			ID:           historyID,
			At:           at,
			FirstAt:      at,
			Count:        1,
			Timestamps:   []string{ts},
			Decision:     cp,
			Level:        level,
			OwnerDisplay: map[string]any{},
		}
	}
	if maxGroups := m.config.History.MaxGroups; maxGroups > 0 && len(m.historyRecords) > maxGroups {
		m.trimHistoryGroupsLocked(maxGroups)
	}

	maxRecentTimestamps := m.config.State.MaxRecentDecisionTimestamps
	if maxRecentTimestamps <= 0 {
		maxRecentTimestamps = 1024
	}
	if recentID, ok := m.recentByKey[key]; ok {
		if existing, ok := m.recentRecords[recentID]; ok {
			existing.Count++
			existing.At = at
			if len(existing.Timestamps) >= maxRecentTimestamps {
				copy(existing.Timestamps, existing.Timestamps[1:])
				existing.Timestamps[len(existing.Timestamps)-1] = ts
			} else {
				existing.Timestamps = append(existing.Timestamps, ts)
			}
		}
	} else {
		id := fmt.Sprintf("%s-%d", ingressRandomToken(), len(m.recentRecords)+1)
		m.recentByKey[key] = id
		m.recentRecords[id] = &ingressDecisionRecord{
			ID:           id,
			At:           at,
			FirstAt:      at,
			Count:        1,
			Timestamps:   []string{ts},
			Decision:     ingressCopyMap(decision),
			Level:        level,
			OwnerDisplay: map[string]any{},
		}
	}
	maxRecent := m.config.State.MaxRecentDecisions
	if maxRecent <= 0 {
		maxRecent = 1024
	}
	if len(m.recentRecords) > maxRecent {
		m.trimRecentLocked(maxRecent)
	}
	if m.config.History.Enabled {
		m.saveHistoryLocked()
	}
}

func ingressCopyMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (m *ingressProtectionManager) trimHistoryGroupsLocked(maxGroups int) {
	for len(m.historyRecords) > maxGroups {
		var oldest *ingressDecisionRecord
		for _, rec := range m.historyRecords {
			if oldest == nil || rec.At < oldest.At {
				oldest = rec
			}
		}
		if oldest == nil {
			break
		}
		delete(m.historyRecords, oldest.ID)
	}
}

func (m *ingressProtectionManager) trimRecentLocked(maxRecent int) {
	for len(m.recentRecords) > maxRecent {
		var oldest *ingressDecisionRecord
		for _, rec := range m.recentRecords {
			if oldest == nil || rec.At < oldest.At {
				oldest = rec
			}
		}
		if oldest == nil {
			break
		}
		delete(m.recentRecords, oldest.ID)
		for key, id := range m.recentByKey {
			if id == oldest.ID {
				delete(m.recentByKey, key)
				break
			}
		}
	}
}

func (m *ingressProtectionManager) saveHistoryLocked() {
	if m.historyDir == "" {
		return
	}
	if err := os.MkdirAll(m.historyDir, 0o755); err != nil {
		return
	}
	records := make([]ingressDecisionRecord, 0, len(m.historyRecords))
	for _, r := range m.historyRecords {
		records = append(records, *r)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].At > records[j].At })
	payload, err := json.Marshal(map[string]any{"records": records})
	if err != nil {
		return
	}
	path := filepath.Join(m.historyDir, "history.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return
	}
	m.historyLastSavedAt = time.Now()
	m.historyDiskBytes = ingressDirSize(m.historyDir)
}

func (m *ingressProtectionManager) historyStatusLocked() map[string]any {
	if !m.config.History.Enabled {
		return map[string]any{
			"enabled":         false,
			"state":           "disabled",
			"pending":         0,
			"dropped":         0,
			"lastSavedAt":     "0001-01-01T00:00:00Z",
			"diskBytes":       0,
			"diskLimitBytes":  0,
			"diskTargetBytes": 0,
			"reclaiming":      false,
			"partial":         false,
		}
	}
	limit := int64(m.config.History.MaxDiskMiB) * 1024 * 1024
	if limit < 0 {
		limit = 0
	}
	lastSaved := "0001-01-01T00:00:00Z"
	if !m.historyLastSavedAt.IsZero() {
		lastSaved = m.historyLastSavedAt.Format(time.RFC3339Nano)
	}
	return map[string]any{
		"enabled":         true,
		"state":           "ready",
		"pending":         0,
		"dropped":         0,
		"lastSavedAt":     lastSaved,
		"diskBytes":       m.historyDiskBytes,
		"diskLimitBytes":  limit,
		"diskTargetBytes": limit,
		"reclaiming":      false,
		"partial":         false,
	}
}

func ingressRecordHistoryMap(rec *ingressDecisionRecord, includeTimestamps bool) map[string]any {
	out := map[string]any{
		"id":           rec.ID,
		"at":           rec.At,
		"firstAt":      rec.FirstAt,
		"count":        rec.Count,
		"decision":     ingressCopyMap(rec.Decision),
		"level":        rec.Level,
		"ownerDisplay": ingressCopyMap(rec.OwnerDisplay),
	}
	if includeTimestamps {
		ts := rec.Timestamps
		if ts == nil {
			ts = []string{}
		}
		out["timestamps"] = ts
	}
	if rec.EndpointAddress != "" {
		out["endpointAddress"] = rec.EndpointAddress
	}
	return out
}

func ingressHistorySearchText(rec *ingressDecisionRecord) string {
	var b strings.Builder
	b.WriteString(rec.ID)
	b.WriteByte(' ')
	b.WriteString(rec.EndpointAddress)
	b.WriteByte(' ')
	if b1, err := json.Marshal(rec.Decision); err == nil {
		b.Write(b1)
	}
	b.WriteByte(' ')
	if b2, err := json.Marshal(rec.OwnerDisplay); err == nil {
		b.Write(b2)
	}
	return strings.ToLower(b.String())
}

func ingressHistoryMatchesOwnerTerms(rec *ingressDecisionRecord, ownerTerms []map[string]any) bool {
	if len(ownerTerms) == 0 {
		return true
	}
	for _, term := range ownerTerms {
		if len(term) == 0 {
			return true
		}
		allMatch := true
		for k, v := range term {
			want := strings.ToLower(strings.TrimSpace(fmt.Sprint(v)))
			if want == "" {
				continue
			}
			var got any
			switch k {
			case "module", "instance", "endpointId", "endpointModule", "endpointInstance", "class", "direction", "sourceIP", "address", "exactIP", "owner":
				got = rec.Decision[k]
				if got == nil {
					got = rec.OwnerDisplay[k]
				}
				if got == nil && k == "sourceIP" {
					got = rec.Decision["sourceIP"]
				}
			default:
				return false
			}
			if !strings.Contains(strings.ToLower(fmt.Sprint(got)), want) {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

func (m *ingressProtectionManager) filteredHistoryLocked(level string, terms [][]string, ownerTerms []map[string]any) []map[string]any {
	records := make([]*ingressDecisionRecord, 0, len(m.historyRecords))
	for _, rec := range m.historyRecords {
		if level == "important" && rec.Level != "important" {
			continue
		}
		if level == "general" && rec.Level == "important" {
			continue
		}
		if len(terms) > 0 {
			text := ingressHistorySearchText(rec)
			ok := true
			for _, group := range terms {
				if len(group) == 0 {
					continue
				}
				groupMatch := false
				for _, term := range group {
					term = strings.ToLower(strings.TrimSpace(term))
					if term != "" && strings.Contains(text, term) {
						groupMatch = true
						break
					}
				}
				if !groupMatch {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
		}
		if !ingressHistoryMatchesOwnerTerms(rec, ownerTerms) {
			continue
		}
		records = append(records, rec)
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].At == records[j].At {
			return records[i].ID < records[j].ID
		}
		return records[i].At > records[j].At
	})
	out := make([]map[string]any, 0, len(records))
	for _, rec := range records {
		out = append(out, ingressRecordHistoryMap(rec, false))
	}
	return out
}

func (m *ingressProtectionManager) renderHistorySnapshotLocked(snap *ingressHistorySnapshot, page, pageSize int) map[string]any {
	total := len(snap.Records)
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	records := snap.Records[start:end]
	if records == nil {
		records = []map[string]any{}
	}
	return map[string]any{
		"page":       page,
		"pageSize":   pageSize,
		"records":    records,
		"ret":        0,
		"snapshot":   "",
		"status":     snap.Status,
		"total":      total,
		"totalExact": true,
	}
}

func (m *ingressProtectionManager) handle(w http.ResponseWriter, r *http.Request, path string) {
	rest := strings.TrimPrefix(path, ingressProtectionPrefix)
	m.mu.Lock()
	m.reasonCounts["allowed"]++
	m.touchConnectionLocked(r)
	m.mu.Unlock()

	switch {
	case rest == "/capabilities" && r.Method == http.MethodGet:
		m.mu.Lock()
		resp := map[string]any{"capabilities": m.capabilities, "ret": 0}
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, resp)
		return
	case rest == "/config" && r.Method == http.MethodGet:
		m.handleGetConfig(w, r)
		return
	case rest == "/config" && r.Method == http.MethodPut:
		m.handlePutConfig(w, r)
		return
	case rest == "/blocks" && r.Method == http.MethodPost:
		m.handleBlock(w, r)
		return
	case rest == "/blocks/unblock" && r.Method == http.MethodPost:
		m.handleUnblock(w, r)
		return
	case rest == "/runtime" && r.Method == http.MethodGet:
		m.handleRuntime(w, r)
		return
	case rest == "/manifests" && r.Method == http.MethodGet:
		m.handleManifests(w, r)
		return
	case rest == "/connections" && r.Method == http.MethodGet:
		m.handleConnections(w, r)
		return
	case rest == "/udp-sessions" && r.Method == http.MethodGet:
		m.handleUDPSessions(w, r)
		return
	case rest == "/endpoints/close" && r.Method == http.MethodPost:
		m.handleCloseEndpoint(w, r)
		return
	case rest == "/ip-groups/close" && r.Method == http.MethodPost:
		m.handleCloseIPGroups(w, r)
		return
	case rest == "/exemptions/preview" && r.Method == http.MethodPost:
		m.handlePreviewExemption(w, r)
		return
	case rest == "/history" && r.Method == http.MethodGet:
		m.handleHistory(w, r)
		return
	case rest == "/history/clear" && r.Method == http.MethodPost:
		m.handleHistoryClear(w, r)
		return
	case strings.HasPrefix(rest, "/recent-decisions/") && r.Method == http.MethodGet:
		id := strings.TrimPrefix(rest, "/recent-decisions/")
		if id == "" || strings.Contains(id, "/") {
			m.recordProbeNotFound(w, r)
			return
		}
		m.handleRecentDecision(w, r, id)
		return
	case strings.HasPrefix(rest, "/connections/") && strings.HasSuffix(rest, "/close") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(rest, "/connections/"), "/close")
		if id == "" || strings.Contains(id, "/") {
			m.recordProbeNotFound(w, r)
			return
		}
		m.handleCloseConnection(w, r, id)
		return
	case strings.HasPrefix(rest, "/udp-sessions/") && strings.HasSuffix(rest, "/close") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(rest, "/udp-sessions/"), "/close")
		if id == "" || strings.Contains(id, "/") {
			m.recordProbeNotFound(w, r)
			return
		}
		m.handleCloseUDPSession(w, r, id)
		return
	default:
		m.recordProbeNotFound(w, r)
		return
	}
}

func (m *ingressProtectionManager) recordProbeNotFound(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.reasonCounts["safe_entry_probe"]++
	m.recordSafeEntryProbeLocked(r)
	m.mu.Unlock()
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

func (m *ingressProtectionManager) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	if m.cleanupExpiredBlocksLocked() {
		m.persistLocked()
	}
	resp := map[string]any{
		"capabilities":     m.capabilities,
		"config":           m.configResponseLocked(),
		"invariants":       m.invariants,
		"presets":          m.presets,
		"ret":              0,
		"snapshotRevision": m.revision,
	}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (m *ingressProtectionManager) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "invalid ingress protection request", "ret": 1})
		return
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		raw = []byte("{}")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "invalid ingress protection request", "ret": 1})
		return
	}
	cfgRaw, ok := top["config"]
	if !ok || string(bytesTrimSpace(cfgRaw)) == "null" {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "ingress protection config version is required", "ret": 1})
		return
	}
	var c ingressConfig
	if err := json.Unmarshal(cfgRaw, &c); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "invalid ingress protection request", "ret": 1})
		return
	}
	if c.Version == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "ingress protection config version is required", "ret": 1})
		return
	}
	if c.Version != 4 && c.Version != ingressConfigVersion {
		writeJSON(w, http.StatusOK, map[string]any{"msg": fmt.Sprintf("unsupported ingress protection config version %d", c.Version), "ret": 1})
		return
	}
	revRaw, ok := top["snapshotRevision"]
	if !ok || string(bytesTrimSpace(revRaw)) == "null" {
		writeJSON(w, http.StatusConflict, map[string]any{"msg": "configuration revision is required; reload before saving", "ret": 1})
		return
	}
	var rev int
	if err := json.Unmarshal(revRaw, &rev); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "invalid ingress protection request", "ret": 1})
		return
	}
	confirmSensitive := false
	if rawConfirm, ok := top["confirmSensitiveCIDRs"]; ok && string(bytesTrimSpace(rawConfirm)) != "null" {
		if err := json.Unmarshal(rawConfirm, &confirmSensitive); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"msg": "invalid ingress protection request", "ret": 1})
			return
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if rev != m.revision {
		writeJSON(w, http.StatusConflict, map[string]any{"msg": "configuration changed; reload before saving", "ret": 1})
		return
	}
	if err := ingressValidateConfig(&c); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	sensitive := !ingressEqualStrings(c.SourceExemptCIDRs, m.config.SourceExemptCIDRs) ||
		!ingressEqualStrings(c.TrustedProxyCIDRs, m.config.TrustedProxyCIDRs)
	if sensitive && !confirmSensitive {
		writeJSON(w, http.StatusOK, map[string]any{
			"code":         "sensitive_cidr_confirmation_required",
			"confirmation": "sensitive_cidrs",
			"msg":          "trusted proxy or soft-exemption CIDR changes require explicit confirmation",
			"ret":          2,
		})
		return
	}
	c.SourceExemptCIDRs = ingressDedupeStrings(c.SourceExemptCIDRs)
	c.TrustedProxyCIDRs = ingressDedupeStrings(c.TrustedProxyCIDRs)
	m.config = c
	m.revision++
	m.persistLocked()
	if m.config.History.Enabled {
		m.saveHistoryLocked()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":           m.configResponseLocked(),
		"ret":              0,
		"snapshotRevision": m.revision,
	})
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func (m *ingressProtectionManager) handleBlock(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if len(strings.TrimSpace(string(raw))) == 0 {
		raw = []byte("{}")
	}
	var req struct {
		Prefix            string `json:"prefix"`
		Reason            string `json:"reason"`
		DurationSeconds   int64  `json:"durationSeconds"`
		CloseExisting     bool   `json:"closeExisting"`
		ConfirmWidePrefix bool   `json:"confirmWidePrefix"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "invalid block request", "ret": 1})
		return
	}
	p, ok := ingressParsePrefix(req.Prefix)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "invalid IP address or CIDR", "ret": 1})
		return
	}
	prefix := p.String()
	if ingressPrefixTouchesLoopback(p) {
		writeJSON(w, http.StatusOK, map[string]any{"code": "protected_loopback", "msg": "loopback and local rescue addresses cannot be blocked", "ret": 1})
		return
	}
	if req.DurationSeconds < 0 {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "block duration cannot be negative", "ret": 1})
		return
	}
	if req.DurationSeconds > 365*24*3600 {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "block duration exceeds 365 days", "ret": 1})
		return
	}
	if ingressWidePrefix(p) && !req.ConfirmWidePrefix {
		writeJSON(w, http.StatusOK, map[string]any{
			"code":         "wide_prefix_confirmation_required",
			"confirmation": "wide_prefix",
			"msg":          "wide prefix confirmation is required",
			"prefix":       prefix,
			"ret":          2,
		})
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "manual"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cleanupExpiredBlocksLocked() {
		m.persistLocked()
	}
	now := time.Now()
	entry := ingressBlockEntry{
		Prefix:     prefix,
		Reason:     reason,
		CreatedAt:  now.Format(time.RFC3339Nano),
		Persistent: true,
	}
	if req.DurationSeconds > 0 {
		entry.ExpiresAt = now.Add(time.Duration(req.DurationSeconds) * time.Second).Format(time.RFC3339Nano)
	}
	closed := int64(0)
	if req.CloseExisting {
		for key, conn := range m.connections {
			if addr, err := netip.ParseAddr(conn.DirectIP); err == nil && p.Contains(addr) {
				delete(m.connections, key)
				closed++
			}
		}
	}
	prev := m.revision
	m.blocks[prefix] = entry
	m.revision++
	m.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"closed":                   closed,
		"entry":                    entry,
		"prefix":                   prefix,
		"previousSnapshotRevision": prev,
		"ret":                      0,
		"snapshotRevision":         m.revision,
	})
}

func (m *ingressProtectionManager) handleUnblock(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if len(strings.TrimSpace(string(raw))) == 0 {
		raw = []byte("{}")
	}
	var req struct {
		Prefix string `json:"prefix"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "invalid block request", "ret": 1})
		return
	}
	p, ok := ingressParsePrefix(req.Prefix)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "invalid IP address or CIDR", "ret": 1})
		return
	}
	prefix := p.String()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cleanupExpiredBlocksLocked() {
		m.persistLocked()
	}
	prev := m.revision
	delete(m.blocks, prefix)
	m.revision++
	m.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"prefix":                   prefix,
		"previousSnapshotRevision": prev,
		"ret":                      0,
		"snapshotRevision":         m.revision,
	})
}

func (m *ingressProtectionManager) handleRuntime(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	if m.cleanupExpiredBlocksLocked() {
		m.persistLocked()
	}
	m.touchConnectionLocked(r)
	runtimeMap := m.runtimeResponseLocked()
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0, "runtime": runtimeMap})
}

func (m *ingressProtectionManager) runtimeResponseLocked() map[string]any {
	active := len(m.connections)
	classTCPActive := map[string]int{
		"admin_classify": 0,
		"admin_session":  0,
	}
	activeByEndpoint := map[string]int{}
	for _, c := range m.connections {
		classTCPActive[c.Class]++
		activeByEndpoint[c.EndpointID]++
	}
	workHTTPActive := 0
	workHTTPClass := map[string]int{"admin_classify": 0, "admin_session": 0}
	if active > 0 {
		workHTTPActive = 1
		workHTTPClass["admin_session"] = 1
	}
	httpID := "luckyweb/admin/http/:" + strconv.Itoa(m.httpPort)
	httpsID := "luckyweb/admin/https/:" + strconv.Itoa(m.httpsPort)
	endpoints := []map[string]any{
		ingressRuntimeEndpoint(httpID, "luckyweb", "admin", "tcp", ":"+strconv.Itoa(m.httpPort), "admin_classify", "direct", "partial", []string{"http"}, "admin transport and HTTP protocol limits; authenticated sessions are reclassified separately", activeByEndpoint[httpID], m.acceptedByEndpoint[httpID], 1, false),
		ingressRuntimeEndpoint(httpsID, "luckyweb", "admin", "tcp", ":"+strconv.Itoa(m.httpsPort), "admin_classify", "direct", "partial", []string{"https"}, "admin transport and HTTP protocol limits; authenticated sessions are reclassified separately", activeByEndpoint[httpsID], m.acceptedByEndpoint[httpsID], 1, false),
	}
	adminOps := ingressRuntimeEndpoint("luckyweb/admin/operations", "luckyweb", "admin", "http", "admin-routes", "admin_classify", "logical", "full", []string{"h2", "http/1.1"}, "bounded admission for authentication and other expensive admin operations", 0, 0, 0, true)
	adminOps["workActive"] = map[string]int{"http_request": workHTTPActive}
	endpoints = append(endpoints,
		adminOps,
		ingressRuntimeEndpoint("luckyweb/critical/eventcenter", "eventcenter", "critical-work", "internal", "scheduler", "core", "logical", "partial", nil, "", 0, 0, 0, true),
		ingressRuntimeEndpoint("luckyweb/critical/messagechannels", "messagechannels", "critical-work", "internal", "scheduler", "core", "logical", "partial", nil, "", 0, 0, 0, true),
		ingressRuntimeEndpoint("luckyweb/global/http-outbound", "luckyweb", "global-http-client", "internal", "httputils", "core", "inherited", "partial", []string{"http", "https"}, "default outbound TCP accounting for Lucky HTTP clients without a more specific dial hook", 0, 0, 0, true),
	)
	if rawManifests, ok := m.manifests["manifests"].([]any); ok {
		for _, rawManifest := range rawManifests {
			manifest, _ := rawManifest.(map[string]any)
			name, _ := manifest["module"].(string)
			if name == "" || name == "LuckyWeb" || name == "SharedMux" {
				continue
			}
			h := sha256.Sum256([]byte(name))
			id := "luckyweb/module/" + name + "-" + hex.EncodeToString(h[:])[:12] + "/operations"
			endpoints = append(endpoints, ingressRuntimeEndpoint(id, name, "module-api", "internal", "module-api", "admin_classify", "logical", "partial", []string{"admin-api", "public-api"}, "outer task admission for every module API; deeper module-specific hooks are reported by the coverage manifest", 0, 0, 0, true))
		}
	}
	endpoints = append(endpoints, ingressRuntimeEndpoint("webterminal/operations", "webterminal", "sessions", "internal", "dynamic-terminal-targets", "admin_session", "logical", "partial", []string{"local-process", "ssh", "telnet"}, "active outbound TCP sockets and local terminal processes are held until the driver closes", 0, 0, 0, true))
	reasonCounts := map[string]int64{}
	for k, v := range m.reasonCounts {
		reasonCounts[k] = v
	}
	recent := m.recentDecisionsLocked()
	blocked := m.sortedBlocksLocked()
	earlyCloses := map[string]int64{
		"beforeProtocol":    0,
		"beforeHTTPRequest": 0,
	}
	return map[string]any{
		"earlyCloses":         earlyCloses,
		"mode":                m.config.Mode,
		"preset":              m.config.Preset,
		"totalTCPActive":      active,
		"totalProtocolActive": 0,
		"totalUDPActive":      0,
		"classTCPActive":      classTCPActive,
		"classUDPActive":      map[string]int{},
		"workActive": map[string]int{
			"authentication": 0,
			"http_request":   workHTTPActive,
			"parser":         0,
			"storage":        0,
			"task":           0,
		},
		"workClassActive": map[string]map[string]int{
			"authentication": {"admin_classify": 0, "admin_session": 0},
			"http_request":   workHTTPClass,
			"parser":         {"admin_classify": 0},
			"storage":        {"core": 0},
			"task":           {"core": 0},
		},
		"identityEntries":         0,
		"identityOverflowBuckets": 0,
		"connections":             nil,
		"udpSessions":             nil,
		"endpoints":               endpoints,
		"reasonCounts":            reasonCounts,
		"externalBlockSources": []map[string]any{{
			"source":     "ipfilter/globalblacklist",
			"reason":     "ipfilter-global-blacklist",
			"prefixes":   0,
			"updatedAt":  m.startedAt.Format(time.RFC3339Nano),
			"nextExpiry": "0001-01-01T00:00:00Z",
		}},
		"platformResource":      ingressPlatformResource(),
		"processPressure":       ingressProcessPressure(),
		"incidentEventsDropped": 0,
		"recentDecisions":       recent,
		"blockedPrefixes":       blocked,
	}
}

func ingressRuntimeEndpoint(id, module, instance, network, address, class, protectionKind, coverageLevel string, protocols []string, notes string, active int, accepted int64, ownerCount int, persistent bool) map[string]any {
	ep := map[string]any{
		"id":             id,
		"module":         module,
		"instance":       instance,
		"network":        network,
		"address":        address,
		"class":          class,
		"protectionKind": protectionKind,
		"coverageLevel":  coverageLevel,
		"earlyCloses":    map[string]int64{"beforeProtocol": 0, "beforeHTTPRequest": 0},
		"active":         active,
		"protocolActive": 0,
		"accepted":       accepted,
		"rejected":       0,
		"udpActive":      0,
		"udpAccepted":    0,
		"udpRejected":    0,
		"ownerCount":     ownerCount,
		"persistent":     persistent,
		"retiring":       false,
	}
	if protocols != nil {
		ep["protocols"] = protocols
	}
	if notes != "" {
		ep["notes"] = notes
	}
	return ep
}

func ingressPlatformResource() map[string]any {
	var rl syscall.Rlimit
	supported := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl) == nil
	soft, hard := int64(1024), int64(1024)
	if supported {
		soft = int64(rl.Cur)
		hard = int64(rl.Max)
	}
	current := 0
	if entries, err := os.ReadDir("/proc/self/fd"); err == nil {
		current = len(entries)
	}
	return map[string]any{
		"kind":                   "file_descriptor",
		"supported":              supported,
		"current":                current,
		"softLimit":              soft,
		"hardLimit":              hard,
		"publicAdmissionLimit":   soft * 95 / 100,
		"lifelineAdmissionLimit": soft * 99 / 100,
		"publicEmergency":        false,
		"lifelineEmergency":      false,
		"sampledAt":              time.Now().Format(time.RFC3339Nano),
	}
}

func ingressProcessPressure() map[string]any {
	gomaxprocs := runtime.GOMAXPROCS(0)
	return map[string]any{
		"supported":                true,
		"cpuPercent":               0.0,
		"rawCPUPercent":            0.0,
		"cpuCapacityCores":         gomaxprocs,
		"cpuUsageSource":           "process",
		"cpuCapacitySource":        "cpu_affinity",
		"gomaxprocs":               gomaxprocs,
		"goroutines":               runtime.NumGoroutine(),
		"publicEmergency":          false,
		"lifelineEmergency":        false,
		"publicConnectionShedding": false,
		"sampledAt":                time.Now().Format(time.RFC3339Nano),
	}
}

func (m *ingressProtectionManager) recentDecisionsLocked() []map[string]any {
	records := make([]*ingressDecisionRecord, 0, len(m.recentRecords))
	for _, rec := range m.recentRecords {
		records = append(records, rec)
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].At == records[j].At {
			return records[i].ID < records[j].ID
		}
		return records[i].At > records[j].At
	})
	out := make([]map[string]any, 0, len(records))
	for _, rec := range records {
		out = append(out, ingressRecordHistoryMap(rec, false))
	}
	return out
}

func (m *ingressProtectionManager) handleManifests(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	manifests := m.manifests["manifests"]
	m.mu.Unlock()
	if manifests == nil {
		manifests = []any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"manifests": manifests, "ret": 0})
}

func (m *ingressProtectionManager) handlePreviewExemption(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if len(strings.TrimSpace(string(raw))) == 0 {
		raw = []byte("{}")
	}
	var req struct {
		IP   string          `json:"ip"`
		Rule json.RawMessage `json:"rule"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "invalid ingress protection request", "ret": 1})
		return
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(req.IP))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "invalid IP", "ret": 1})
		return
	}
	var info ingressIPInfo
	if len(req.Rule) > 0 && string(bytesTrimSpace(req.Rule)) != "null" {
		if err := json.Unmarshal(req.Rule, &info); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"msg": "invalid ingress protection request", "ret": 1})
			return
		}
	}
	if err := ingressNormalizeIPInfoForValidation(&info); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	ipInfo := m.lookupIPInfo(addr.String())
	matchedRules := info.MatchingRules(ipInfo)
	matched := len(matchedRules) > 0
	if !matched {
		matchedRules = nil
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ipInfo":       ipInfo,
		"matched":      matched,
		"matchedRules": matchedRules,
		"ret":          0,
	})
}

func (m *ingressProtectionManager) lookupIPInfo(ip string) string {
	if m.ipdb == nil {
		return ""
	}
	m.ipdb.mu.Lock()
	defer m.ipdb.mu.Unlock()
	var results []string
	for _, item := range m.ipdb.items {
		if item == nil {
			continue
		}
		res, country, ok := m.ipdb.queryItemLocked(item, ip)
		if !ok {
			continue
		}
		if res != "" {
			results = append(results, res)
		} else if country != "" {
			results = append(results, country)
		}
	}
	return strings.Join(results, "\n")
}

func (m *ingressProtectionManager) handleConnections(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	offset := ingressQueryInt(q.Get("offset"), 0)
	limit := ingressQueryInt(q.Get("limit"), 50)
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 50
	}
	module := q.Get("module")
	class := q.Get("class")
	direction := strings.ToLower(strings.TrimSpace(q.Get("direction")))
	transport := strings.ToLower(strings.TrimSpace(q.Get("transport")))
	address := strings.ToLower(strings.TrimSpace(q.Get("address")))
	exactIP := strings.TrimSpace(q.Get("exactIP"))
	groupBy := q.Get("groupBy")

	m.mu.Lock()
	m.touchConnectionLocked(r)
	var filtered []*ingressConnection
	for _, c := range m.connections {
		if module != "" && c.Module != module && c.EndpointModule != module {
			continue
		}
		if class != "" && c.Class != class {
			continue
		}
		if direction != "" && direction != "inbound" && direction != "outbound" {
			continue
		}
		if direction != "" && c.Direction != direction {
			continue
		}
		if transport != "" && c.Transport != transport {
			continue
		}
		if address != "" {
			hay := strings.ToLower(c.LocalAddress + " " + c.RemoteAddress + " " + c.DirectIP + " " + c.PeerIP + " " + c.EndpointID)
			if !strings.Contains(hay, address) {
				continue
			}
		}
		if exactIP != "" && c.DirectIP != exactIP && c.PeerIP != exactIP && c.LocalIP != exactIP {
			continue
		}
		filtered = append(filtered, c)
	}
	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].AcceptedAt.Equal(filtered[j].AcceptedAt) {
			return filtered[i].ID > filtered[j].ID
		}
		return filtered[i].AcceptedAt.After(filtered[j].AcceptedAt)
	})
	if groupBy == "ip" {
		type group struct {
			IP             string
			Direction      string
			Count          int
			BytesReceived  int64
			BytesSent      int64
			LastActivityAt time.Time
			Sources        []map[string]any
		}
		groups := map[string]*group{}
		for _, c := range filtered {
			key := c.DirectIP + "|" + c.Direction
			g, ok := groups[key]
			if !ok {
				g = &group{IP: c.DirectIP, Direction: c.Direction, LastActivityAt: c.LastActivityAt}
				groups[key] = g
			}
			g.Count++
			g.BytesReceived += c.BytesReceived
			g.BytesSent += c.BytesSent
			if c.LastActivityAt.After(g.LastActivityAt) {
				g.LastActivityAt = c.LastActivityAt
			}
			if len(g.Sources) < 16 {
				if len(c.RequestSources) > 0 {
					g.Sources = append(g.Sources, c.RequestSources[0])
				} else {
					g.Sources = append(g.Sources, map[string]any{"clientIP": c.DirectIP})
				}
			}
		}
		all := make([]*group, 0, len(groups))
		for _, g := range groups {
			all = append(all, g)
		}
		sort.Slice(all, func(i, j int) bool {
			if all[i].IP == all[j].IP {
				return all[i].Direction < all[j].Direction
			}
			return all[i].IP < all[j].IP
		})
		total := len(all)
		start := offset
		if start > total {
			start = total
		}
		end := start + limit
		if end > total {
			end = total
		}
		items := make([]map[string]any, 0, end-start)
		for _, g := range all[start:end] {
			sources := g.Sources
			if sources == nil {
				sources = []map[string]any{}
			}
			items = append(items, map[string]any{
				"ip":             g.IP,
				"direction":      g.Direction,
				"count":          g.Count,
				"bytesReceived":  g.BytesReceived,
				"bytesSent":      g.BytesSent,
				"lastActivityAt": g.LastActivityAt.Format(time.RFC3339Nano),
				"requestSources": map[string]any{"items": sources, "limit": 32},
			})
		}
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"groupBy": "ip",
			"page":    map[string]any{"items": items, "limit": limit, "offset": offset, "total": total},
			"ret":     0,
		})
		return
	}
	total := len(filtered)
	start := offset
	if start > total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}
	items := make([]map[string]any, 0, end-start)
	for _, c := range filtered[start:end] {
		items = append(items, ingressConnectionJSON(c))
	}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"page": map[string]any{"items": items, "limit": limit, "offset": offset, "total": total},
		"ret":  0,
	})
}

func ingressQueryInt(raw string, def int) int {
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return n
}

func ingressConnectionJSON(c *ingressConnection) map[string]any {
	sources := c.RequestSources
	if sources == nil {
		sources = []map[string]any{}
	}
	attributions := c.Attributions
	if attributions == nil {
		attributions = []map[string]any{}
	}
	owner := c.OwnerDisplay
	if owner == nil {
		owner = map[string]any{}
	}
	proxyTrust := map[string]any{
		"ip":      c.DirectIP,
		"scope":   "ingress_current",
		"trusted": false,
	}
	return map[string]any{
		"id":                  c.ID,
		"endpointId":          c.EndpointID,
		"endpointModule":      c.EndpointModule,
		"endpointInstance":    c.EndpointInstance,
		"module":              c.Module,
		"instance":            c.Instance,
		"attributionMode":     c.AttributionMode,
		"attributions":        attributions,
		"class":               c.Class,
		"transport":           c.Transport,
		"direction":           c.Direction,
		"network":             c.Network,
		"localAddress":        c.LocalAddress,
		"remoteAddress":       c.RemoteAddress,
		"directIP":            c.DirectIP,
		"protocol":            c.Protocol,
		"acceptedAt":          c.AcceptedAt.Format(time.RFC3339Nano),
		"lastActivityAt":      c.LastActivityAt.Format(time.RFC3339Nano),
		"bytesReceived":       c.BytesReceived,
		"bytesSent":           c.BytesSent,
		"peerIP":              c.PeerIP,
		"requestSources":      map[string]any{"items": sources, "limit": 16},
		"attributionDisplays": []map[string]any{{}},
		"ownerDisplay":        owner,
		"proxyTrust":          proxyTrust,
	}
}

func (m *ingressProtectionManager) handleUDPSessions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	offset := ingressQueryInt(q.Get("offset"), 0)
	limit := ingressQueryInt(q.Get("limit"), 50)
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 50
	}
	resp := map[string]any{
		"page": map[string]any{"items": []any{}, "limit": limit, "offset": offset, "total": 0},
		"ret":  0,
	}
	if q.Get("groupBy") == "ip" {
		resp["groupBy"] = "ip"
	}
	writeJSON(w, http.StatusOK, resp)
}

func (m *ingressProtectionManager) handleCloseConnection(w http.ResponseWriter, r *http.Request, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, c := range m.connections {
		if c.ID == id {
			delete(m.connections, key)
			writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]any{"msg": "connection not found", "ret": 1})
}

func (m *ingressProtectionManager) handleCloseUDPSession(w http.ResponseWriter, r *http.Request, id string) {
	writeJSON(w, http.StatusNotFound, map[string]any{"msg": "UDP session not found", "ret": 1})
}

func (m *ingressProtectionManager) handleCloseEndpoint(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var req struct {
		EndpointID string `json:"endpointId"`
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"msg": "invalid endpoint ID", "ret": 1})
			return
		}
	}
	if strings.TrimSpace(req.EndpointID) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"msg": "invalid endpoint ID", "ret": 1})
		return
	}
	m.mu.Lock()
	known := map[string]bool{
		fmt.Sprintf("luckyweb/admin/http/:%d", m.httpPort):   true,
		fmt.Sprintf("luckyweb/admin/https/:%d", m.httpsPort): true,
		"luckyweb/admin/operations":                          true,
		"luckyweb/critical/eventcenter":                      true,
		"luckyweb/critical/messagechannels":                  true,
		"luckyweb/global/http-outbound":                      true,
		"webterminal/operations":                             true,
	}
	if rawManifests, ok := m.manifests["manifests"].([]any); ok {
		for _, rawManifest := range rawManifests {
			manifest, _ := rawManifest.(map[string]any)
			name, _ := manifest["module"].(string)
			if name == "" || name == "LuckyWeb" || name == "SharedMux" {
				continue
			}
			h := sha256.Sum256([]byte(name))
			known["luckyweb/module/"+name+"-"+hex.EncodeToString(h[:])[:12]+"/operations"] = true
		}
	}
	if !known[req.EndpointID] {
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"connectionClosed": 0, "ret": 0, "tcpClosed": 0, "udpClosed": 0})
		return
	}
	tcpClosed := 0
	for key, c := range m.connections {
		if c.EndpointID == req.EndpointID {
			delete(m.connections, key)
			tcpClosed++
		}
	}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"connectionClosed": tcpClosed,
		"ret":              0,
		"tcpClosed":        tcpClosed,
		"udpClosed":        0,
	})
}

func (m *ingressProtectionManager) handleCloseIPGroups(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	exactIP := strings.TrimSpace(q.Get("exactIP"))
	if _, err := netip.ParseAddr(exactIP); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "invalid exact IP", "ret": 1})
		return
	}
	kind := strings.TrimSpace(q.Get("kind"))
	if kind != "connections" && kind != "udp_activity" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "invalid connection kind", "ret": 1})
		return
	}
	direction := strings.ToLower(strings.TrimSpace(q.Get("direction")))
	if direction != "inbound" && direction != "outbound" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"msg": "direction required", "ret": 1})
		return
	}
	if kind == "udp_activity" {
		writeJSON(w, http.StatusOK, map[string]any{"closed": 0, "matched": 0, "ret": 0})
		return
	}
	module := q.Get("module")
	class := q.Get("class")
	transport := strings.ToLower(strings.TrimSpace(q.Get("transport")))
	address := strings.ToLower(strings.TrimSpace(q.Get("address")))
	m.mu.Lock()
	matched := 0
	closed := 0
	for key, c := range m.connections {
		if c.DirectIP != exactIP && c.PeerIP != exactIP && c.LocalIP != exactIP {
			continue
		}
		if c.Direction != direction {
			continue
		}
		if module != "" && c.Module != module && c.EndpointModule != module {
			continue
		}
		if class != "" && c.Class != class {
			continue
		}
		if transport != "" && c.Transport != transport {
			continue
		}
		if address != "" {
			hay := strings.ToLower(c.LocalAddress + " " + c.RemoteAddress + " " + c.DirectIP + " " + c.PeerIP + " " + c.EndpointID)
			if !strings.Contains(hay, address) {
				continue
			}
		}
		matched++
		delete(m.connections, key)
		closed++
	}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"closed": closed, "matched": matched, "ret": 0})
}

func (m *ingressProtectionManager) handleRecentDecision(w http.ResponseWriter, r *http.Request, id string) {
	m.mu.Lock()
	var rec *ingressDecisionRecord
	if r1, ok := m.recentRecords[id]; ok {
		rec = r1
	} else if r2, ok := m.historyRecords[id]; ok {
		rec = r2
	}
	if rec == nil {
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"code": "recent_decision_unavailable", "ret": 1})
		return
	}
	timestampLimit := m.config.State.MaxRecentDecisionTimestamps
	if timestampLimit <= 0 {
		timestampLimit = 1024
	}
	resp := map[string]any{
		"record":         ingressRecordHistoryMap(rec, true),
		"ret":            0,
		"timestampLimit": timestampLimit,
	}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (m *ingressProtectionManager) handleHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := 1
	if raw := q.Get("page"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ret": 1})
			return
		}
		page = n
	}
	if raw := q.Get("pageSize"); raw != "" {
		if _, err := strconv.Atoi(raw); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ret": 1})
			return
		}
	}
	level := q.Get("level")
	if level == "" {
		level = "all"
	}
	var terms [][]string
	if raw, ok := q["terms"]; ok && len(raw) > 0 && raw[0] != "" {
		if err := json.Unmarshal([]byte(raw[0]), &terms); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ret": 1})
			return
		}
	}
	var ownerTerms []map[string]any
	if raw, ok := q["ownerTerms"]; ok && len(raw) > 0 && raw[0] != "" {
		if err := json.Unmarshal([]byte(raw[0]), &ownerTerms); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ret": 1})
			return
		}
	}
	if tz := q.Get("timeZone"); tz != "" {
		if _, err := time.LoadLocation(tz); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"code": "history_invalid_time_zone", "ret": 1})
			return
		}
	}
	snapshotToken := q.Get("snapshot")
	m.mu.Lock()
	if snapshotToken != "" {
		snap, ok := m.snapshotCache[snapshotToken]
		if !ok {
			m.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]any{"code": "history_snapshot_expired", "ret": 1})
			return
		}
		resp := m.renderHistorySnapshotLocked(snap, page, ingressHistoryPageSize)
		resp["snapshot"] = snapshotToken
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	records := m.filteredHistoryLocked(level, terms, ownerTerms)
	status := m.historyStatusLocked()
	token := ingressRandomToken()
	snap := &ingressHistorySnapshot{Records: records, Status: status}
	m.snapshotCache[token] = snap
	if len(m.snapshotCache) > 16 {
		for k := range m.snapshotCache {
			if k != token {
				delete(m.snapshotCache, k)
				break
			}
		}
	}
	resp := m.renderHistorySnapshotLocked(snap, page, ingressHistoryPageSize)
	resp["snapshot"] = token
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (m *ingressProtectionManager) handleHistoryClear(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"code": "invalid_history_clear_request", "ret": 1})
			return
		}
	}
	if !req.Confirm {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "history_clear_confirmation_required", "ret": 1})
		return
	}
	m.mu.Lock()
	m.historyRecords = map[string]*ingressDecisionRecord{}
	m.recentRecords = map[string]*ingressDecisionRecord{}
	m.recentByKey = map[string]string{}
	m.snapshotCache = map[string]*ingressHistorySnapshot{}
	m.historyDiskBytes = 0
	m.historyLastSavedAt = time.Time{}
	if m.historyDir != "" {
		path := filepath.Join(m.historyDir, "history.json")
		if m.config.History.Enabled {
			_ = os.MkdirAll(m.historyDir, 0o755)
			_ = os.WriteFile(path, []byte(`{"records":[]}`), 0o600)
			m.historyDiskBytes = ingressDirSize(m.historyDir)
		} else {
			_ = os.Remove(path)
		}
	}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}
