package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type g25ModuleState struct {
	Enable     bool   `json:"enable"`
	Validated  bool   `json:"validated"`
	HasKey     bool   `json:"hasKey"`
	Key        string `json:"key,omitempty"`
	ErrorCount int    `json:"errorCount,omitempty"`
}

type g25PendingRestore struct {
	File     string
	Data     []byte
	Expires  time.Time
	Revision int
}

type statusOverviewCacheEntry struct {
	at   time.Time
	body []byte
}

type g25State struct {
	mu                     sync.Mutex
	dataDir                string
	path                   string
	ipAllowlistPath        string
	sampler                *sysMetricsSampler
	history                []statusSample
	historyMeta            map[string]any
	clientIdentity         map[string]any
	clientIdentityRevision int
	globalTrustedCIDRs     []string
	moduleStates           map[string]*g25ModuleState
	pendingRestores        map[string]*g25PendingRestore
	firewallStatus         map[string]any
	updateTask             map[string]any
	updateTaskSeq          int
	tipRead                bool
	overviewMu             sync.Mutex
	overviewCache          atomic.Pointer[statusOverviewCacheEntry]
}

type g25PersistedState struct {
	HistoryMeta            map[string]any             `json:"historyMeta,omitempty"`
	ClientIdentity         map[string]any             `json:"clientIdentity,omitempty"`
	ClientIdentityRevision int                        `json:"clientIdentityRevision,omitempty"`
	GlobalTrustedCIDRs     []string                   `json:"globalTrustedCIDRs,omitempty"`
	ModuleStates           map[string]*g25ModuleState `json:"moduleStates,omitempty"`
	TipRead                bool                       `json:"tipRead,omitempty"`
}

func defaultClientIdentityConfig() map[string]any {
	return map[string]any{
		"version": 1,
		"rules":   nil,
		"defaultRule": map[string]any{
			"action":            "allow",
			"ipMode":            "proxy",
			"trustedProxyCIDRs": []any{},
			"clientIPHeaders":   []any{"X-Forwarded-For"},
			"authHeader":        "",
			"secret":            "",
			"secretConfigured":  false,
		},
	}
}

func newG25State(dataDir string) *g25State {
	g := &g25State{
		dataDir:         dataDir,
		path:            filepath.Join(dataDir, "lucky_g25.lkcf"),
		ipAllowlistPath: filepath.Join(dataDir, "ip-allowlist.txt"),
		sampler:         newSysMetricsSampler(),
		historyMeta:     map[string]any{},
		clientIdentity:  defaultClientIdentityConfig(),
		moduleStates:    map[string]*g25ModuleState{},
		pendingRestores: map[string]*g25PendingRestore{},
		firewallStatus:  map[string]any{},
	}
	if hm := historyMeta(); hm != nil {
		if meta, ok := hm["meta"].(map[string]any); ok {
			g.historyMeta = deepCopyMap(meta)
		} else {
			g.historyMeta = deepCopyMap(hm)
		}
	}
	if len(g.historyMeta) == 0 {
		g.historyMeta = map[string]any{
			"enabled": false, "retentionDays": 30, "sampleIntervalSeconds": 60,
			"recordingStartedAt": 0, "lastSampleAt": 0, "lastSampleError": "",
			"earliestRecordAt": 0, "latestRecordAt": 0, "dbSizeBytes": 0,
			"processHistorySupported": true, "processHistoryEnabled": false,
			"processSampleIntervalSeconds": 30, "processRankLimit": 5,
			"processCPUHistoryRetentionDays": 7, "processMemoryHistoryRetentionDays": 7,
			"processCPUEarliestRecordAt": 0, "processCPULatestRecordAt": 0,
			"processMemoryEarliestRecordAt": 0, "processMemoryLatestRecordAt": 0,
		}
	}
	g.clientIdentityRevision = 1
	if b, err := os.ReadFile(g.path); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			var st g25PersistedState
			if json.Unmarshal(plain, &st) == nil {
				if len(st.HistoryMeta) > 0 {
					for k, v := range st.HistoryMeta {
						g.historyMeta[k] = v
					}
				}
				if len(st.ClientIdentity) > 0 {
					g.clientIdentity = st.ClientIdentity
				}
				if st.ClientIdentityRevision > 0 {
					g.clientIdentityRevision = st.ClientIdentityRevision
				}
				if st.GlobalTrustedCIDRs != nil {
					g.globalTrustedCIDRs = st.GlobalTrustedCIDRs
				}
				if st.ModuleStates != nil {
					g.moduleStates = st.ModuleStates
				}
				g.tipRead = st.TipRead
			}
		}
	}
	if _, err := os.Stat(g.ipAllowlistPath); os.IsNotExist(err) {
		_ = writeFileMode0600(g.ipAllowlistPath, []byte{})
	}
	return g
}

func (g *g25State) saveLocked() {
	st := g25PersistedState{
		HistoryMeta:            g.historyMeta,
		ClientIdentity:         g.clientIdentity,
		ClientIdentityRevision: g.clientIdentityRevision,
		GlobalTrustedCIDRs:     g.globalTrustedCIDRs,
		ModuleStates:           g.moduleStates,
		TipRead:                g.tipRead,
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_ = writeLKCFFile(g.path, append(b, '\n'))
}

func (g *g25State) recordSnapshotLocked(snap statusSnapshot) {
	if len(snap.History) > 0 {
		sample := snap.History[len(snap.History)-1]
		if len(g.history) == 0 || g.history[len(g.history)-1].Time != sample.Time {
			g.history = append(g.history, sample)
		} else {
			g.history[len(g.history)-1] = sample
		}
		if len(g.history) > 3600 {
			g.history = g.history[len(g.history)-3600:]
		}
		if boolField(g.historyMeta, "enabled") && sample.Time > 0 {
			if numField(g.historyMeta, "recordingStartedAt", 0) == 0 {
				g.historyMeta["recordingStartedAt"] = sample.Time
			}
			earliest := int64(numField(g.historyMeta, "earliestRecordAt", 0))
			if earliest == 0 || sample.Time < earliest {
				g.historyMeta["earliestRecordAt"] = sample.Time
			}
			if sample.Time > int64(numField(g.historyMeta, "latestRecordAt", 0)) {
				g.historyMeta["latestRecordAt"] = sample.Time
			}
			g.historyMeta["lastSampleAt"] = sample.Time
			g.historyMeta["dbSizeBytes"] = len(g.history) * 64
		}
	}
}

func (g *g25State) snapshot() statusSnapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	snap := g.sampler.snapshot()
	g.recordSnapshotLocked(snap)
	return snap
}

func (g *g25State) currentHistory() []statusSample {
	g.mu.Lock()
	defer g.mu.Unlock()
	snap := g.sampler.snapshot()
	g.recordSnapshotLocked(snap)
	out := make([]statusSample, len(g.history))
	copy(out, g.history)
	return out
}

func (g *g25State) clearHistory() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.history = nil
	g.sampler.history = nil
	for _, k := range []string{"recordingStartedAt", "lastSampleAt", "earliestRecordAt", "latestRecordAt", "dbSizeBytes"} {
		g.historyMeta[k] = int64(0)
	}
	g.saveLocked()
}

func (g *g25State) historyMetaCopy() map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	return deepCopyMap(g.historyMeta)
}

func (g *g25State) updateHistoryMeta(body map[string]any) (map[string]any, bool) {
	if meta, ok := body["meta"].(map[string]any); ok {
		body = meta
	}
	// Official config endpoint uses statusHistory*/enableStatusHistory keys;
	// accept those aliases as well as the concise canonical names.
	if v, ok := body["statusHistoryRetentionDays"]; ok {
		if _, exists := body["retentionDays"]; !exists {
			body["retentionDays"] = v
		}
	}
	if v, ok := body["enableStatusHistory"]; ok {
		if _, exists := body["enabled"]; !exists {
			body["enabled"] = v
		}
	}
	if v, ok := body["enableProcessHistory"]; ok {
		if _, exists := body["processHistoryEnabled"]; !exists {
			body["processHistoryEnabled"] = v
		}
	}
	for _, alias := range []string{"statusHistorySampleIntervalSeconds", "statusHistorySamplingIntervalSeconds", "statusHistorySampleInterval", "statusHistorySamplingInterval"} {
		if v, ok := body[alias]; ok {
			if _, exists := body["sampleIntervalSeconds"]; !exists {
				body["sampleIntervalSeconds"] = v
			}
		}
	}
	for _, alias := range []string{"statusHistoryProcessSampleIntervalSeconds", "statusHistoryProcessSamplingIntervalSeconds", "statusHistoryProcessSampleInterval", "statusHistoryProcessSamplingInterval"} {
		if v, ok := body[alias]; ok {
			if _, exists := body["processSampleIntervalSeconds"]; !exists {
				body["processSampleIntervalSeconds"] = v
			}
		}
	}
	if v, ok := body["statusHistoryProcessRankLimit"]; ok {
		if _, exists := body["processRankLimit"]; !exists {
			body["processRankLimit"] = v
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	changed := false
	intKeys := []string{"retentionDays", "sampleIntervalSeconds", "processSampleIntervalSeconds", "processRankLimit", "processCPUHistoryRetentionDays", "processMemoryHistoryRetentionDays"}
	for _, k := range intKeys {
		v, ok := body[k]
		if !ok {
			continue
		}
		n := int(numField(body, k, 0))
		// Match official behavior: ignore non-positive/out-of-range updates
		// rather than failing the whole request.
		if _, numeric := v.(float64); !numeric {
			if _, isInt := v.(int); !isInt {
				if _, isInt64 := v.(int64); !isInt64 {
					continue
				}
			}
		}
		if n <= 0 {
			continue
		}
		g.historyMeta[k] = n
		changed = true
	}
	boolKeys := []string{"enabled", "processHistoryEnabled"}
	for _, k := range boolKeys {
		if v, ok := body[k]; ok {
			b, ok := v.(bool)
			if !ok {
				continue
			}
			g.historyMeta[k] = b
			changed = true
		}
	}
	if changed {
		g.saveLocked()
	}
	return deepCopyMap(g.historyMeta), true
}
func (g *g25State) ipAllowlistInfo() map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	b, err := os.ReadFile(g.ipAllowlistPath)
	exists := err == nil
	if err != nil {
		b = nil
	}
	content := string(b)
	sum := sha256.Sum256(b)
	active := 0
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		active++
	}
	return map[string]any{
		"file": map[string]any{
			"path":        g.ipAllowlistPath,
			"content":     content,
			"revision":    hex.EncodeToString(sum[:]),
			"exists":      exists,
			"activeCount": active,
			"applied":     true,
		},
		"ret": 0,
	}
}

func parseIPAllowlistLines(content string) ([]string, int, bool) {
	ips := []string{}
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "/") || net.ParseIP(line) == nil {
			return nil, i + 1, false
		}
		ips = append(ips, line)
	}
	return ips, 0, true
}

func (g *g25State) writeIPAllowlist(content string) (map[string]any, string, int) {
	size := int64(len(content))
	if size > 1<<20 {
		return nil, "file_too_large", 0
	}
	ips, badLine, ok := parseIPAllowlistLines(content)
	if !ok {
		return nil, "invalid_address", badLine
	}
	if err := writeFileMode0600(g.ipAllowlistPath, []byte(content)); err != nil {
		return nil, "write_failed", 0
	}
	g.mu.Lock()
	sum := sha256.Sum256([]byte(content))
	info := map[string]any{
		"file": map[string]any{
			"path":        g.ipAllowlistPath,
			"content":     content,
			"revision":    hex.EncodeToString(sum[:]),
			"exists":      true,
			"activeCount": len(ips),
			"applied":     true,
		},
		"ret": 0,
	}
	g.mu.Unlock()
	return info, "", 0
}

func (g *g25State) moduleState(key string) (g25ModuleState, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	st, ok := g.moduleStates[key]
	if !ok || st == nil {
		return g25ModuleState{}, false
	}
	return *st, true
}

func (g *g25State) setModuleState(key string, st g25ModuleState) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.moduleStates == nil {
		g.moduleStates = map[string]*g25ModuleState{}
	}
	cp := st
	g.moduleStates[key] = &cp
	g.saveLocked()
}

func (g *g25State) takePendingRestore(key string) (*g25PendingRestore, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for k, p := range g.pendingRestores {
		if now.After(p.Expires) {
			delete(g.pendingRestores, k)
		}
	}
	p, ok := g.pendingRestores[key]
	if ok {
		delete(g.pendingRestores, key)
	}
	return p, ok
}

func (g *g25State) putPendingRestore(p *g25PendingRestore) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for k, old := range g.pendingRestores {
		if now.After(old.Expires) {
			delete(g.pendingRestores, k)
		}
	}
	var key string
	for {
		key = randomDecimalKey(16)
		if _, exists := g.pendingRestores[key]; !exists {
			break
		}
	}
	g.pendingRestores[key] = p
	return key
}
