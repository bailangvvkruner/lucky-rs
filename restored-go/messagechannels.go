package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/template"
	"time"
)

// -----------------------------------------------------------------------------
// Message channels module (G10)
// -----------------------------------------------------------------------------

const mcStateFormat = "restored.messagechannels.v1"
const mcDefaultTimeout = 30 * time.Second

type mcConfigField struct {
	Name         string       `json:"name"`
	Type         string       `json:"type"`
	Required     bool         `json:"required"`
	Secret       bool         `json:"secret"`
	Default      any          `json:"default"`
	Min          *float64     `json:"min"`
	Max          *float64     `json:"max"`
	MaxLength    int          `json:"maxLength"`
	Options      []mcOption   `json:"options"`
	RequiredWhen *mcCondition `json:"requiredWhen"`
	VisibleWhen  *mcCondition `json:"visibleWhen"`
	GroupKey     string       `json:"groupKey"`
	NameKey      string       `json:"nameKey"`
	Description  string       `json:"descriptionKey"`
	Placeholder  string       `json:"placeholderKey"`
	Advanced     bool         `json:"advanced"`
}

type mcOption struct {
	Value   string `json:"value"`
	NameKey string `json:"nameKey"`
}

type mcCondition struct {
	Field  string   `json:"field"`
	Values []string `json:"values"`
}

type mcTypeInfo struct {
	Type           string          `json:"type"`
	NameKey        string          `json:"nameKey"`
	DescriptionKey string          `json:"descriptionKey"`
	Capabilities   map[string]any  `json:"capabilities"`
	ConfigSchema   []mcConfigField `json:"configSchema"`
	Defaults       map[string]any  `json:"defaults"`
	Origin         any             `json:"origin"`
	ProviderRates  any             `json:"providerRates"`
	EventTemplates any             `json:"eventTemplates"`
	raw            map[string]any
}

type mcSecret struct {
	Value     string    `json:"value"`
	Version   int       `json:"version"`
	RotatedAt time.Time `json:"rotatedAt"`
}

type mcTemplateVariant struct {
	EventType string            `json:"eventType"`
	ProfileID string            `json:"profileId"`
	Locale    string            `json:"locale"`
	Engine    string            `json:"engine"`
	Fields    map[string]string `json:"fields"`
}

type mcTemplateSet struct {
	Revision int                 `json:"revision"`
	Variants []mcTemplateVariant `json:"variants"`
}

type mcChannel struct {
	ID                string                  `json:"id"`
	Name              string                  `json:"name"`
	Type              string                  `json:"type"`
	Enabled           bool                    `json:"enabled"`
	Config            map[string]any          `json:"config"`
	NetworkPolicy     map[string]any          `json:"networkPolicy"`
	DeliveryPolicy    map[string]any          `json:"deliveryPolicy"`
	MessageLocale     string                  `json:"messageLocale"`
	MessagePlanID     string                  `json:"messagePlanId,omitempty"`
	Version           int                     `json:"version"`
	RecipientRevision int                     `json:"recipientRevision"`
	CreatedAt         time.Time               `json:"createdAt"`
	UpdatedAt         time.Time               `json:"updatedAt"`
	Secrets           map[string]*mcSecret    `json:"secrets,omitempty"`
	EventTemplates    mcTemplateSet           `json:"eventTemplates,omitempty"`
	Recipients        []map[string]any        `json:"recipients,omitempty"`
	CommandReplies    *mcCommandReplySettings `json:"commandReplies,omitempty"`
	TrialTarget       map[string]any          `json:"trialTarget,omitempty"`
}

type mcCommandReplySettings struct {
	Revision  int            `json:"revision"`
	Locale    string         `json:"locale"`
	Overrides map[string]any `json:"overrides"`
	Inherited any            `json:"inherited"`
}

type mcPlan struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	Version          int              `json:"version"`
	ChannelType      string           `json:"channelType"`
	SchemaVersion    int              `json:"schemaVersion"`
	DeliveryLocale   string           `json:"deliveryLocale"`
	PreferredFormats map[string]any   `json:"preferredFormats,omitempty"`
	Variants         []map[string]any `json:"variants"`
	CommandReplies   map[string]any   `json:"commandReplies,omitempty"`
}

type mcQueueSettings struct {
	MaxStorageBytes       int64 `json:"maxStorageBytes"`
	MaxMemoryBytes        int64 `json:"maxMemoryBytes"`
	DefaultExpirySeconds  int64 `json:"defaultExpirySeconds"`
	MaxPending            int64 `json:"maxPending"`
	MaxPendingBytes       int64 `json:"maxPendingBytes"`
	ProtectedPending      int64 `json:"protectedPending"`
	ProtectedPendingBytes int64 `json:"protectedPendingBytes"`
	ProtectedWindowSlots  int64 `json:"protectedWindowSlots"`
	MaxReceipts           int64 `json:"maxReceipts"`
	MaxPrincipalPending   int64 `json:"maxPrincipalPending"`
	MaxPrincipalReceipts  int64 `json:"maxPrincipalReceipts"`
	CompletedSeconds      int64 `json:"completedSeconds"`
	FailureSeconds        int64 `json:"failureSeconds"`
	AttemptSeconds        int64 `json:"attemptSeconds"`
}

type mcNetworkState struct {
	Revision    string         `json:"revision"`
	Policy      map[string]any `json:"policy"`
	ProxySecret *mcSecret      `json:"proxySecret,omitempty"`
}

type mcDelivery struct {
	ID           string         `json:"id"`
	ChannelID    string         `json:"channelId"`
	ChannelName  string         `json:"channelName,omitempty"`
	ChannelType  string         `json:"channelType,omitempty"`
	Source       string         `json:"source"`
	Account      string         `json:"account,omitempty"`
	State        string         `json:"state"`
	CreatedAt    time.Time      `json:"createdAt"`
	UpdatedAt    time.Time      `json:"updatedAt"`
	CompletedAt  *time.Time     `json:"completedAt,omitempty"`
	AttemptCount int            `json:"attemptCount"`
	LogicalBytes int64          `json:"logicalBytes"`
	Result       map[string]any `json:"result,omitempty"`
	ErrorKind    string         `json:"errorKind,omitempty"`
	ErrorMessage string         `json:"message,omitempty"`
	Payload      map[string]any `json:"payload,omitempty"`
	RecipientKey string         `json:"recipientKey,omitempty"`
	Receipt      map[string]any `json:"receipt,omitempty"`
	Title        string         `json:"title,omitempty"`
	Body         string         `json:"body,omitempty"`
}

type mcBinding struct {
	ID         string         `json:"id"`
	ChannelID  string         `json:"channelId,omitempty"`
	Type       string         `json:"type,omitempty"`
	Scope      string         `json:"scope,omitempty"`
	Name       string         `json:"name,omitempty"`
	Status     string         `json:"status"`
	Code       string         `json:"code,omitempty"`
	QRCode     string         `json:"qrCode,omitempty"`
	ExpiresAt  time.Time      `json:"expiresAt"`
	CreatedAt  time.Time      `json:"createdAt"`
	Parameters map[string]any `json:"parameters,omitempty"`
}

type mcCancelOp struct {
	ID         string         `json:"id,omitempty"`
	Scope      string         `json:"scope"`
	Planned    int            `json:"planned"`
	Finished   int            `json:"finished"`
	Sending    int            `json:"sending"`
	Expired    int            `json:"expired"`
	Cancelled  int            `json:"cancelled"`
	Remaining  int            `json:"remaining"`
	Phase      string         `json:"phase"`
	ValidUntil time.Time      `json:"validUntil"`
	Filters    map[string]any `json:"filters,omitempty"`
	IDs        []string       `json:"ids,omitempty"`
	ExpiresAt  time.Time      `json:"-"`
}

type mcRenderToken struct {
	Token     string
	ChannelID string
	Target    map[string]any
	Input     map[string]any
	CreatedAt time.Time
}

type mcPersistentState struct {
	Format               string                             `json:"format"`
	Mode                 string                             `json:"mode"`
	IncludeQueueInBackup bool                               `json:"includeQueueInBackup"`
	QueueSettings        mcQueueSettings                    `json:"queueSettings"`
	Network              mcNetworkState                     `json:"network"`
	Channels             map[string]*mcChannel              `json:"channels"`
	ChannelOrder         []string                           `json:"channelOrder"`
	Plans                map[string]*mcPlan                 `json:"plans"`
	Deliveries           map[string]*mcDelivery             `json:"deliveries"`
	Receipts             map[string]string                  `json:"receipts"`
	CommandReplies       map[string]*mcCommandReplySettings `json:"commandReplies"`
	Bindings             map[string]*mcBinding              `json:"bindings,omitempty"`
	CancelOps            map[string]*mcCancelOp             `json:"cancelOps,omitempty"`
	Seeded               bool                               `json:"seeded"`
}

type mcManager struct {
	mu                   sync.Mutex
	dataDir              string
	path                 string
	queueDir             string
	state                mcPersistentState
	typesRaw             []byte
	typesRespRaw         []byte
	types                []mcTypeInfo
	typesByType          map[string]*mcTypeInfo
	typeRawByType        map[string]map[string]any
	catalogRaw           []byte
	catalog              map[string]any
	events               []map[string]any
	eventsByType         map[string]map[string]any
	commands             []map[string]any
	commandsByID         map[string]map[string]any
	commonVars           []any
	catalogChannels      []map[string]any
	catalogChannelByType map[string]map[string]any
	replyChannels        map[string]bool
	labels               map[string]map[string]string
	defaultCfg           map[string]any
	renderTokens         map[string]*mcRenderToken
}

func newMCManager(dataDir string) *mcManager {
	m := &mcManager{
		dataDir:              dataDir,
		path:                 filepath.Join(dataDir, "lucky_messagechannels.lkcf"),
		queueDir:             filepath.Join(dataDir, "messagechannels-gateway-queue"),
		typesByType:          map[string]*mcTypeInfo{},
		typeRawByType:        map[string]map[string]any{},
		eventsByType:         map[string]map[string]any{},
		commandsByID:         map[string]map[string]any{},
		catalogChannelByType: map[string]map[string]any{},
		replyChannels:        map[string]bool{},
		labels:               map[string]map[string]string{},
		renderTokens:         map[string]*mcRenderToken{},
	}
	// Types catalog
	if b, err := embeddedData.ReadFile("data/messagechannels_types.json"); err == nil {
		m.typesRaw = b
		m.typesRespRaw = b
		var resp struct {
			List []json.RawMessage `json:"list"`
		}
		if json.Unmarshal(b, &resp) == nil {
			for _, raw := range resp.List {
				var ti mcTypeInfo
				if json.Unmarshal(raw, &ti) == nil && ti.Type != "" {
					var rm map[string]any
					_ = json.Unmarshal(raw, &rm)
					ti.raw = rm
					m.types = append(m.types, ti)
					cp := ti
					m.typesByType[ti.Type] = &cp
					m.typeRawByType[ti.Type] = rm
				}
			}
		}
	}
	// Native template catalog
	if b, err := embeddedData.ReadFile("data/messagechannels_catalog.json"); err == nil {
		m.catalogRaw = b
		var cat map[string]any
		if json.Unmarshal(b, &cat) == nil {
			m.catalog = cat
			if arr, ok := cat["events"].([]any); ok {
				for _, it := range arr {
					if em, ok := it.(map[string]any); ok {
						m.events = append(m.events, em)
						if et, _ := em["eventType"].(string); et != "" {
							m.eventsByType[et] = em
						}
					}
				}
			}
			if arr, ok := cat["commandReplies"].([]any); ok {
				for _, it := range arr {
					if cm, ok := it.(map[string]any); ok {
						m.commands = append(m.commands, cm)
						if id, _ := cm["id"].(string); id != "" {
							m.commandsByID[id] = cm
						}
					}
				}
			}
			if arr, ok := cat["commonVariables"].([]any); ok {
				m.commonVars = arr
			}
			if arr, ok := cat["channels"].([]any); ok {
				for _, it := range arr {
					if cm, ok := it.(map[string]any); ok {
						m.catalogChannels = append(m.catalogChannels, cm)
						if ct, _ := cm["channelType"].(string); ct != "" {
							m.catalogChannelByType[ct] = cm
						}
					}
				}
			}
			if arr, ok := cat["replyChannels"].([]any); ok {
				for _, it := range arr {
					if s, ok := it.(string); ok {
						m.replyChannels[s] = true
					}
				}
			}
		}
	}
	// Default config (official lucky_messagechannels.json)
	if b, err := embeddedData.ReadFile("data/messagechannels_config.json"); err == nil {
		var cfg map[string]any
		if json.Unmarshal(b, &cfg) == nil {
			m.defaultCfg = cfg
		}
	}
	m.buildLabels()
	// Load persisted state or seed defaults
	loaded := false
	if raw, err := os.ReadFile(m.path); err == nil && len(raw) > 0 {
		plain := raw
		if isLKCF(raw) {
			if dec, err := decodeLKCF(raw); err == nil {
				plain = dec
			}
		}
		var st mcPersistentState
		if json.Unmarshal(plain, &st) == nil && st.Format == mcStateFormat {
			m.state = st
			loaded = true
		}
	}
	if !loaded {
		m.state = m.freshState()
	}
	m.normalizeLoadedState()
	return m
}

func (m *mcManager) freshState() mcPersistentState {
	st := mcPersistentState{
		Format:         mcStateFormat,
		Mode:           "memory",
		QueueSettings:  m.defaultQueueSettings(),
		Network:        mcNetworkState{Policy: map[string]any{"transportNetwork": "tcp", "proxyMode": "direct"}},
		Channels:       map[string]*mcChannel{},
		ChannelOrder:   []string{},
		Plans:          map[string]*mcPlan{},
		Deliveries:     map[string]*mcDelivery{},
		Receipts:       map[string]string{},
		CommandReplies: map[string]*mcCommandReplySettings{},
		Bindings:       map[string]*mcBinding{},
		CancelOps:      map[string]*mcCancelOp{},
	}
	if m.defaultCfg != nil {
		if mode, _ := m.defaultCfg["mode"].(string); mode == "memory" || mode == "persistent" {
			st.Mode = mode
		}
		if cat, ok := m.defaultCfg["catalog"].(map[string]any); ok {
			if dn, ok := cat["DefaultNetwork"].(map[string]any); ok {
				st.Network.Policy = map[string]any{"transportNetwork": "tcp", "proxyMode": "direct"}
				if v, _ := dn["transportNetwork"].(string); v != "" {
					st.Network.Policy["transportNetwork"] = v
				}
				if v, _ := dn["proxyMode"].(string); v != "" {
					st.Network.Policy["proxyMode"] = v
				}
			}
		}
	}
	st.Network.Revision = m.computeNetworkRevision(st.Network)
	return st
}

func (m *mcManager) defaultQueueSettings() mcQueueSettings {
	qs := mcQueueSettings{
		MaxStorageBytes: 4194304, MaxMemoryBytes: 4194304, DefaultExpirySeconds: 900,
		MaxPending: 1000, MaxPendingBytes: 33554432, MaxReceipts: 8192,
		MaxPrincipalPending: 250, MaxPrincipalReceipts: 4096,
		CompletedSeconds: 604800, FailureSeconds: 2592000, AttemptSeconds: 604800,
	}
	if m.defaultCfg != nil {
		if cat, ok := m.defaultCfg["catalog"].(map[string]any); ok {
			if gq, ok := cat["gatewayQueue"].(map[string]any); ok {
				readInt := func(k string, dst *int64) {
					if v, ok := gq[k]; ok {
						if n, ok := mcToInt64(v); ok {
							*dst = n
						}
					}
				}
				readInt("maxStorageBytes", &qs.MaxStorageBytes)
				readInt("maxMemoryBytes", &qs.MaxMemoryBytes)
				readInt("defaultExpirySeconds", &qs.DefaultExpirySeconds)
				readInt("maxPending", &qs.MaxPending)
				readInt("maxPendingBytes", &qs.MaxPendingBytes)
				readInt("protectedPending", &qs.ProtectedPending)
				readInt("protectedPendingBytes", &qs.ProtectedPendingBytes)
				readInt("protectedWindowSlots", &qs.ProtectedWindowSlots)
				readInt("maxReceipts", &qs.MaxReceipts)
				readInt("maxPrincipalPending", &qs.MaxPrincipalPending)
				readInt("maxPrincipalReceipts", &qs.MaxPrincipalReceipts)
				readInt("completedSeconds", &qs.CompletedSeconds)
				readInt("failureSeconds", &qs.FailureSeconds)
				readInt("attemptSeconds", &qs.AttemptSeconds)
			}
		}
	}
	return qs
}

func (m *mcManager) normalizeLoadedState() {
	st := &m.state
	if st.Format == "" {
		st.Format = mcStateFormat
	}
	if st.Mode != "memory" && st.Mode != "persistent" {
		st.Mode = "memory"
	}
	if st.Channels == nil {
		st.Channels = map[string]*mcChannel{}
	}
	if st.Plans == nil {
		st.Plans = map[string]*mcPlan{}
	}
	if st.Deliveries == nil {
		st.Deliveries = map[string]*mcDelivery{}
	}
	if st.Receipts == nil {
		st.Receipts = map[string]string{}
	}
	if st.CommandReplies == nil {
		st.CommandReplies = map[string]*mcCommandReplySettings{}
	}
	if st.Bindings == nil {
		st.Bindings = map[string]*mcBinding{}
	}
	if st.CancelOps == nil {
		st.CancelOps = map[string]*mcCancelOp{}
	}
	if st.ChannelOrder == nil {
		st.ChannelOrder = []string{}
	}
	if st.QueueSettings == (mcQueueSettings{}) {
		st.QueueSettings = m.defaultQueueSettings()
	}
	if st.Network.Policy == nil {
		st.Network.Policy = map[string]any{"transportNetwork": "tcp", "proxyMode": "direct"}
	} else {
		np := map[string]any{"transportNetwork": "tcp", "proxyMode": "direct"}
		for k, v := range st.Network.Policy {
			np[k] = v
		}
		st.Network.Policy = np
	}
	if st.Network.Revision == "" {
		st.Network.Revision = m.computeNetworkRevision(st.Network)
	}
	// Clean order references and add missing channels
	seen := map[string]bool{}
	order := make([]string, 0, len(st.Channels))
	for _, id := range st.ChannelOrder {
		if _, ok := st.Channels[id]; ok && !seen[id] {
			order = append(order, id)
			seen[id] = true
		}
	}
	extra := make([]string, 0)
	for id := range st.Channels {
		if !seen[id] {
			extra = append(extra, id)
		}
	}
	sort.Strings(extra)
	order = append(order, extra...)
	st.ChannelOrder = order
	for _, ch := range st.Channels {
		if ch.NetworkPolicy == nil {
			ch.NetworkPolicy = map[string]any{"transportNetwork": "", "proxyMode": "inherit"}
		}
		if ch.Config == nil {
			ch.Config = map[string]any{}
		}
		if ch.DeliveryPolicy == nil {
			ch.DeliveryPolicy = m.defaultDeliveryPolicy(ch.Type)
		}
		if ch.MessageLocale == "" {
			ch.MessageLocale = "zh-CN"
		}
		if ch.Secrets == nil {
			ch.Secrets = map[string]*mcSecret{}
		}
		if ch.RecipientRevision == 0 && len(ch.Recipients) > 0 {
			ch.RecipientRevision = 1
		}
	}
	if st.Mode == "persistent" {
		_ = os.MkdirAll(m.queueDir, 0o700)
	}
}

func (m *mcManager) saveLocked() {
	b, err := json.Marshal(&m.state)
	if err != nil {
		return
	}
	_ = os.MkdirAll(m.dataDir, 0o700)
	_ = writeLKCFFile(m.path, b)
}

func (m *mcManager) computeNetworkRevision(n mcNetworkState) string {
	secretStamp := "none"
	if n.ProxySecret != nil && n.ProxySecret.Value != "" {
		secretStamp = fmt.Sprintf("%d:%d", n.ProxySecret.Version, n.ProxySecret.RotatedAt.UnixNano())
	}
	payload := map[string]any{"networkPolicy": n.Policy, "proxySecret": secretStamp}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return "delivery-network-v1-" + hex.EncodeToString(sum[:])
}

// utility conversions -----------------------------------------------------------------

func mcToInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case int32:
		return int64(x), true
	case float64:
		if x != float64(int64(x)) {
			return 0, false
		}
		return int64(x), true
	case float32:
		if x != float32(int64(x)) {
			return 0, false
		}
		return int64(x), true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n, err == nil
	}
	return 0, false
}

func mcToFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	}
	return 0, false
}

func mcToString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case json.Number:
		return x.String()
	default:
		return fmt.Sprint(x)
	}
}

func mcToBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true", "1", "yes", "on":
			return true, true
		case "false", "0", "no", "off":
			return false, true
		}
	}
	return false, false
}

func mcAsMap(v any) (map[string]any, bool) {
	if m, ok := v.(map[string]any); ok {
		return m, true
	}
	return nil, false
}

func mcAsSlice(v any) ([]any, bool) {
	if s, ok := v.([]any); ok {
		return s, true
	}
	return nil, false
}

func mcDeepCopyMap(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	b, _ := json.Marshal(in)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func mcDeepCopyAny(in any) any {
	b, _ := json.Marshal(in)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func mcAllStrings(m map[string]any, key string) []string {
	arr, _ := mcAsSlice(m[key])
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		if s, ok := it.(string); ok {
			out = append(out, s)
		} else {
			out = append(out, mcToString(it))
		}
	}
	return out
}

// error response helpers ---------------------------------------------------------------

func mcWriteErr(w http.ResponseWriter, code string, detail string, extra map[string]any) {
	body := map[string]any{"code": code, "msg": code, "ret": 1}
	if detail != "" {
		body["args"] = map[string]any{"detail": detail}
	}
	if extra != nil {
		for k, v := range extra {
			body[k] = v
		}
	}
	writeJSON(w, http.StatusOK, body)
}

func mcWriteErrNoMsg(w http.ResponseWriter, code string) {
	writeJSON(w, http.StatusOK, map[string]any{"code": code, "ret": 1})
}

func mcWriteInvalidRequest(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]any{"code": "invalid_request", "msg": "invalid_request", "ret": 1})
}

func mcWriteVersionConflict(w http.ResponseWriter, deleteConflict bool) {
	key := "eventcenter.deliveryChannels.errors.channel_version_conflict"
	if deleteConflict {
		key = "eventcenter.deliveryChannels.errors.channel_delete_conflict"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code": "channel_version_conflict", "messageKey": key, "msg": "channel_version_conflict",
		"ret": 1, "traceId": randomHex(16),
	})
}

func mcWriteCode(w http.ResponseWriter, code string) {
	writeJSON(w, http.StatusOK, map[string]any{"code": code, "msg": code, "ret": 1})
}

func mcWriteRetOK(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0})
}

func mcReadBodyStrict(r *http.Request, maxBytes int64) (map[string]any, []byte, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, body, fmt.Errorf("body too large")
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return map[string]any{}, body, nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, body, err
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, body, nil
}

// type & schema helpers ---------------------------------------------------------------

func (m *mcManager) channelTypeInfo(t string) *mcTypeInfo {
	return m.typesByType[t]
}

func mcConditionMatches(cond *mcCondition, cfg map[string]any) bool {
	if cond == nil {
		return false
	}
	val := mcToString(cfg[cond.Field])
	for _, want := range cond.Values {
		if val == want {
			return true
		}
	}
	return false
}

func (m *mcManager) defaultDeliveryPolicy(channelType string) map[string]any {
	out := map[string]any{}
	ti := m.channelTypeInfo(channelType)
	if ti != nil {
		for k, v := range ti.Defaults {
			out[k] = mcDeepCopyAny(v)
		}
	}
	if len(out) == 0 {
		out = map[string]any{
			"maxAttempts": 3, "retryBudget": int64(900000000000), "maxAge": int64(86400000000000),
			"initialBackoff": int64(2000000000), "maxBackoff": int64(120000000000),
			"attemptTimeout": int64(30000000000), "minimumInterval": int64(3000000000),
			"maxConcurrency": 2, "maxQueueCount": 1000, "maxQueueBytes": int64(16777216),
			"circuitFailureThreshold": 5, "circuitOpenDuration": int64(120000000000), "circuitHalfOpenMax": 1,
		}
	}
	return out
}

func (m *mcManager) normalizeDeliveryPolicy(channelType string, input map[string]any) (map[string]any, string) {
	out := m.defaultDeliveryPolicy(channelType)
	if input == nil {
		return out, ""
	}
	intKeys := map[string]bool{
		"maxAttempts": true, "retryBudget": true, "maxAge": true, "initialBackoff": true,
		"maxBackoff": true, "attemptTimeout": true, "minimumInterval": true, "maxConcurrency": true,
		"maxQueueCount": true, "maxQueueBytes": true, "circuitFailureThreshold": true,
		"circuitOpenDuration": true, "circuitHalfOpenMax": true,
	}
	for k, v := range input {
		if intKeys[k] {
			n, ok := mcToInt64(v)
			if !ok || n < 0 {
				return nil, fmt.Sprintf("deliveryPolicy.%s must be a non-negative integer", k)
			}
			if k == "maxAttempts" && n < 1 {
				return nil, "deliveryPolicy.maxAttempts must be at least 1"
			}
			if k == "attemptTimeout" && n < 100000000 {
				return nil, "deliveryPolicy.attemptTimeout must be at least 100ms"
			}
			out[k] = n
		} else {
			out[k] = mcDeepCopyAny(v)
		}
	}
	return out, ""
}

func (m *mcManager) normalizeNetworkPolicy(input map[string]any, forDefault bool) (map[string]any, string) {
	out := map[string]any{"transportNetwork": "", "proxyMode": "inherit"}
	if input != nil {
		for k, v := range input {
			out[k] = mcDeepCopyAny(v)
		}
	}
	pm, _ := out["proxyMode"].(string)
	if pm == "" {
		pm = "inherit"
		out["proxyMode"] = pm
	}
	tp, _ := out["transportNetwork"].(string)
	if tp != "" && tp != "tcp" && tp != "tcp4" && tp != "tcp6" {
		return nil, "unsupported transportNetwork"
	}
	switch pm {
	case "inherit":
		if forDefault {
			return nil, "default network proxyMode must be direct or custom"
		}
		if ctx, ok := out["context"]; ok && mcToString(ctx) == "network-default" {
			return nil, "default network proxyMode must be direct or custom"
		}
	case "direct":
	case "custom":
		pt, _ := out["proxyType"].(string)
		if pt == "" {
			pt = "http"
		}
		if pt != "http" && pt != "https" && pt != "socks5" {
			return nil, "unsupported proxyType"
		}
		pa, _ := out["proxyAddr"].(string)
		if strings.TrimSpace(pa) == "" {
			return nil, "proxyAddr is required"
		}
		if err := mcValidateProxyAddr(pt, pa); err != nil {
			return nil, err.Error()
		}
		out["proxyType"] = pt
		out["proxyAddr"] = strings.TrimSpace(pa)
	default:
		return nil, "unsupported proxyMode"
	}
	if _, ok := out["tlsVerification"]; !ok {
		out["tlsVerification"] = true
	}
	return out, ""
}

func mcValidateProxyAddr(proxyType, addr string) error {
	if strings.Contains(addr, "://") {
		u, err := url.Parse(addr)
		if err != nil || u.Host == "" {
			return fmt.Errorf("invalid proxyAddr")
		}
		switch proxyType {
		case "http", "https":
			if u.Scheme != "http" && u.Scheme != "https" {
				return fmt.Errorf("invalid proxyAddr scheme")
			}
		case "socks5":
			if u.Scheme != "socks5" && u.Scheme != "socks5h" {
				return fmt.Errorf("invalid proxyAddr scheme")
			}
		}
		return nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("invalid proxyAddr")
	}
	if _, err := strconv.Atoi(port); err != nil {
		return fmt.Errorf("invalid proxyAddr port")
	}
	return nil
}

// validate & normalize channel config and secrets.
// existingSecrets contains current secret values on update.
func (m *mcManager) validateChannelConfig(ti *mcTypeInfo, rawConfig map[string]any, secretsInput map[string]any, existingSecrets map[string]*mcSecret) (map[string]any, map[string]*mcSecret, string) {
	if ti == nil {
		return nil, nil, "unknown channel type"
	}
	cfg := map[string]any{}
	for k, v := range rawConfig {
		cfg[k] = mcDeepCopyAny(v)
	}
	// Reject secret fields in config
	for _, f := range ti.ConfigSchema {
		if f.Type == "secret" || f.Secret {
			if _, exists := cfg[f.Name]; exists {
				return nil, nil, fmt.Sprintf("%s must be supplied through protected channel secrets", f.Name)
			}
		}
	}
	// Apply defaults
	for _, f := range ti.ConfigSchema {
		if f.Type == "secret" || f.Secret {
			continue
		}
		if _, exists := cfg[f.Name]; !exists && f.Default != nil {
			cfg[f.Name] = mcDeepCopyAny(f.Default)
		}
	}
	// Validate config fields
	for _, f := range ti.ConfigSchema {
		if f.Type == "secret" || f.Secret {
			continue
		}
		required := f.Required
		if f.RequiredWhen != nil && mcConditionMatches(f.RequiredWhen, cfg) {
			required = true
		}
		if f.VisibleWhen != nil && !mcConditionMatches(f.VisibleWhen, cfg) {
			if required {
				return nil, nil, fmt.Sprintf("%s is required", f.Name)
			}
		}
		v, exists := cfg[f.Name]
		if !exists || v == nil {
			if required {
				return nil, nil, fmt.Sprintf("%s is required", f.Name)
			}
			continue
		}
		switch f.Type {
		case "string":
			s, ok := v.(string)
			if !ok {
				return nil, nil, fmt.Sprintf("%s must be a string", f.Name)
			}
			if f.MaxLength > 0 && len(s) > f.MaxLength {
				return nil, nil, fmt.Sprintf("%s is too long", f.Name)
			}
			if required && strings.TrimSpace(s) == "" {
				return nil, nil, fmt.Sprintf("%s is required", f.Name)
			}
			if (f.Name == "serverUrl" || f.Name == "filePullBaseUrl" || f.Name == "clickUrl" || f.Name == "apiBase" || f.Name == "baseUrl") && strings.TrimSpace(s) != "" {
				u, err := url.Parse(s)
				if err != nil || u.Scheme == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
					return nil, nil, fmt.Sprintf("%s must be a valid http(s) URL", f.Name)
				}
				cfg[f.Name] = strings.TrimSpace(s)
			}
		case "number":
			n, ok := mcToFloat(v)
			if !ok {
				return nil, nil, fmt.Sprintf("%s must be a number", f.Name)
			}
			if f.Min != nil && n < *f.Min {
				return nil, nil, fmt.Sprintf("%s is below minimum", f.Name)
			}
			if f.Max != nil && n > *f.Max {
				return nil, nil, fmt.Sprintf("%s exceeds maximum", f.Name)
			}
			cfg[f.Name] = int64(n)
		case "boolean":
			if _, ok := v.(bool); !ok {
				return nil, nil, fmt.Sprintf("%s must be a boolean", f.Name)
			}
		case "select":
			s, ok := v.(string)
			if !ok {
				return nil, nil, fmt.Sprintf("%s must be a string", f.Name)
			}
			if len(f.Options) > 0 {
				found := false
				for _, opt := range f.Options {
					if opt.Value == s {
						found = true
						break
					}
				}
				if !found {
					return nil, nil, fmt.Sprintf("%s has an unsupported value", f.Name)
				}
			}
		case "string_list":
			arr, ok := v.([]any)
			if !ok {
				if ss, ok2 := v.([]string); ok2 {
					arr = make([]any, len(ss))
					for i, s := range ss {
						arr[i] = s
					}
				} else {
					return nil, nil, fmt.Sprintf("%s must be a list of strings", f.Name)
				}
			}
			if f.MaxLength > 0 && len(arr) > f.MaxLength {
				return nil, nil, fmt.Sprintf("%s has too many items", f.Name)
			}
			out := make([]any, 0, len(arr))
			for _, it := range arr {
				s, ok := it.(string)
				if !ok {
					return nil, nil, fmt.Sprintf("%s must be a list of strings", f.Name)
				}
				out = append(out, s)
			}
			cfg[f.Name] = out
		default:
			// any/unknown type accepted as-is
		}
	}
	// Initialize secrets from existing and apply input actions
	secs := map[string]*mcSecret{}
	for k, s := range existingSecrets {
		if s != nil {
			cp := *s
			secs[k] = &cp
		}
	}
	if secretsInput != nil {
		for k, raw := range secretsInput {
			act := "replace"
			val := ""
			if sm, ok := raw.(map[string]any); ok {
				if a, _ := sm["action"].(string); a != "" {
					act = a
				}
				val = mcToString(sm["value"])
			} else if raw == nil {
				act = "clear"
			} else if s, ok := raw.(string); ok {
				val = s
			} else {
				return nil, nil, fmt.Sprintf("invalid secret action for %s", k)
			}
			switch act {
			case "keep":
				// no-op
			case "clear":
				delete(secs, k)
			case "replace":
				now := time.Now().UTC()
				prev := secs[k]
				ver := 1
				if prev != nil {
					ver = prev.Version + 1
				}
				// Validate secret length & type against schema
				secs[k] = &mcSecret{Value: val, Version: ver, RotatedAt: now}
			default:
				return nil, nil, fmt.Sprintf("invalid secret action for %s", k)
			}
		}
	}
	// Remove secrets not belonging to schema? keep only known schema secret fields
	knownSecret := map[string]mcConfigField{}
	for _, f := range ti.ConfigSchema {
		if f.Type == "secret" || f.Secret {
			knownSecret[f.Name] = f
		}
	}
	for k := range secs {
		if _, ok := knownSecret[k]; !ok {
			delete(secs, k)
		}
	}
	// Validate secret schema requirements and values
	for _, f := range ti.ConfigSchema {
		if f.Type != "secret" && !f.Secret {
			continue
		}
		required := f.Required
		if f.RequiredWhen != nil && mcConditionMatches(f.RequiredWhen, cfg) {
			required = true
		}
		s := secs[f.Name]
		if s == nil || strings.TrimSpace(s.Value) == "" {
			if required {
				return nil, nil, fmt.Sprintf("%s is required", f.Name)
			}
			if s != nil && strings.TrimSpace(s.Value) == "" {
				delete(secs, f.Name)
			}
			continue
		}
		if f.MaxLength > 0 && len(s.Value) > f.MaxLength {
			return nil, nil, fmt.Sprintf("%s is too long", f.Name)
		}
	}
	// Type-specific URL & secret validation
	if err := mcValidateTypeSpecific(ti.Type, cfg, secs); err != "" {
		return nil, nil, err
	}
	return cfg, secs, ""
}

func mcValidateTypeSpecific(typ string, cfg map[string]any, secs map[string]*mcSecret) string {
	checkURL := func(raw, field string) string {
		if strings.TrimSpace(raw) == "" {
			return ""
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Sprintf("%s must be a valid http(s) URL", field)
		}
		return ""
	}
	switch typ {
	case "dingtalk", "feishu", "wecom", "synologychatchannel":
		if secs["webhookUrl"] != nil {
			if e := checkURL(secs["webhookUrl"].Value, "webhookUrl"); e != "" {
				return e
			}
			if typ == "dingtalk" {
				u, _ := url.Parse(secs["webhookUrl"].Value)
				if u == nil || u.Query().Get("access_token") == "" {
					return "DingTalk webhook URL must include access_token"
				}
			}
		}
	case "synologychat":
		if secs["incomingUrl"] != nil {
			if e := checkURL(secs["incomingUrl"].Value, "incomingUrl"); e != "" {
				return e
			}
		}
	case "smtp":
		if host, _ := cfg["host"].(string); strings.TrimSpace(host) == "" {
			return "host is required"
		}
		if from, _ := cfg["from"].(string); strings.TrimSpace(from) == "" {
			return "from is required"
		} else if !strings.Contains(from, "@") {
			return "from must be a valid email address"
		}
	}
	return ""
}

// -----------------------------------------------------------------------------
// Template engine & context
// -----------------------------------------------------------------------------

func (m *mcManager) buildLabels() {
	for _, ev := range m.events {
		vars, _ := ev["variables"].([]any)
		for _, vi := range vars {
			vm, ok := vi.(map[string]any)
			if !ok {
				continue
			}
			name, _ := vm["name"].(string)
			kvals, _ := vm["knownValues"].([]any)
			for _, kv := range kvals {
				km, ok := kv.(map[string]any)
				if !ok {
					continue
				}
				val := mcToString(km["value"])
				labels, _ := km["labels"].(map[string]any)
				if _, ok := m.labels[name]; !ok {
					m.labels[name] = map[string]string{}
				}
				if v, ok := labels["zh-CN"].(string); ok {
					m.labels[name][val] = v
				}
				if en, ok := labels["en-US"].(string); ok {
					if _, exists := m.labels[name][val]; !exists {
						m.labels[name][val] = en
					}
				}
			}
		}
	}
}

func mcEmpty(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.String, reflect.Slice, reflect.Map, reflect.Array:
		return rv.Len() == 0
	case reflect.Bool:
		return !rv.Bool()
	case reflect.Int, reflect.Int64, reflect.Int32:
		return rv.Int() == 0
	case reflect.Float64, reflect.Float32:
		return rv.Float() == 0
	}
	return false
}

func mcTemplateFuncs(m *mcManager) template.FuncMap {
	return template.FuncMap{
		"md": func(v any) string {
			if v == nil {
				return ""
			}
			return mcToString(v)
		},
		"text": func(v any) string {
			if v == nil {
				return ""
			}
			return mcToString(v)
		},
		"plainLine": func(v any) string {
			s := mcToString(v)
			s = strings.ReplaceAll(s, "\r\n", " ")
			s = strings.ReplaceAll(s, "\n", " ")
			return s
		},
		"json": func(v any) string {
			b, _ := json.Marshal(v)
			return string(b)
		},
		"jsonText": func(v any) string {
			b, _ := json.Marshal(v)
			return string(b)
		},
		"has": func(v any, key string) bool {
			if v == nil {
				return false
			}
			rv := reflect.ValueOf(v)
			if rv.Kind() == reflect.Map {
				mv := rv.MapIndex(reflect.ValueOf(key))
				return mv.IsValid()
			}
			return false
		},
		"coalesce": func(vals ...any) any {
			for _, v := range vals {
				if !mcEmpty(v) {
					return v
				}
			}
			return nil
		},
		"list": func(vals ...any) []any { return vals },
		"dict": func(vals ...any) map[string]any {
			out := map[string]any{}
			for i := 0; i+1 < len(vals); i += 2 {
				out[mcToString(vals[i])] = vals[i+1]
			}
			return out
		},
		"join": func(v any, sep string) string {
			if v == nil {
				return ""
			}
			rv := reflect.ValueOf(v)
			parts := []string{}
			if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
				for i := 0; i < rv.Len(); i++ {
					parts = append(parts, mcToString(rv.Index(i).Interface()))
				}
				return strings.Join(parts, sep)
			}
			return mcToString(v)
		},
		"take": func(v any, n int) any {
			if v == nil {
				return nil
			}
			rv := reflect.ValueOf(v)
			if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
				if n < 0 {
					n = 0
				}
				if n > rv.Len() {
					n = rv.Len()
				}
				out := make([]any, n)
				for i := 0; i < n; i++ {
					out[i] = rv.Index(i).Interface()
				}
				return out
			}
			s := []rune(mcToString(v))
			if n < 0 {
				n = 0
			}
			if n > len(s) {
				n = len(s)
			}
			return string(s[:n])
		},
		"inc": func(v any) int64 {
			n, _ := mcToInt64(v)
			return n + 1
		},
		"sub": func(a, b any) int64 {
			x, _ := mcToInt64(a)
			y, _ := mcToInt64(b)
			return x - y
		},
		"formatTime": func(v any, layout string, tz ...string) string {
			var t time.Time
			switch x := v.(type) {
			case time.Time:
				t = x
			case string:
				if parsed, err := time.Parse(time.RFC3339Nano, x); err == nil {
					t = parsed
				} else if parsed, err := time.Parse(time.RFC3339, x); err == nil {
					t = parsed
				} else {
					return x
				}
			case int64:
				t = time.Unix(x, 0)
			case float64:
				t = time.Unix(int64(x), 0)
			default:
				return mcToString(v)
			}
			if layout == "" {
				layout = "2006-01-02 15:04:05"
			}
			if len(tz) > 0 && tz[0] != "" {
				if loc, err := time.LoadLocation(tz[0]); err == nil {
					t = t.In(loc)
				}
			}
			return t.Format(layout)
		},
		"duration": func(v any) string {
			var n int64
			switch x := v.(type) {
			case time.Duration:
				return x.String()
			case string:
				if d, err := time.ParseDuration(x); err == nil {
					return d.String()
				}
				n, _ = mcToInt64(x)
			default:
				n, _ = mcToInt64(v)
			}
			return time.Duration(n).String()
		},
		"label": func(category string, value any) string {
			if value == nil {
				return ""
			}
			key := mcToString(value)
			if mp, ok := m.labels[category]; ok {
				if lbl, ok := mp[key]; ok {
					return lbl
				}
			}
			if b, ok := value.(bool); ok {
				if b {
					return "是"
				}
				return "否"
			}
			return key
		},
		"mdLink": func(label, u any) string {
			return fmt.Sprintf("[%s](%s)", mcToString(label), mcToString(u))
		},
		"code": func(v any) string {
			return "`" + mcToString(v) + "`"
		},
	}
}

func (m *mcManager) findSample(eventType, sampleID string) (map[string]any, map[string]any, string) {
	ev := m.eventsByType[eventType]
	if ev == nil {
		return nil, nil, ""
	}
	samples, _ := ev["samples"].([]any)
	var chosen map[string]any
	for _, si := range samples {
		sm, ok := si.(map[string]any)
		if !ok {
			continue
		}
		if sid, _ := sm["id"].(string); sampleID != "" && sid == sampleID {
			chosen = sm
			break
		}
	}
	if chosen == nil && len(samples) > 0 {
		chosen, _ = samples[0].(map[string]any)
	}
	if chosen == nil {
		chosen = map[string]any{"id": "standard", "payload": map[string]any{}}
	}
	payload, _ := chosen["payload"].(map[string]any)
	if payload == nil {
		payload = map[string]any{}
	}
	return ev, mcDeepCopyMap(payload), mcToString(chosen["id"])
}

func (m *mcManager) buildContext(eventType, sampleID, instanceName, locale, timeZone string, sampleOverride map[string]any) (map[string]any, map[string]any, string) {
	if locale == "" {
		locale = "zh-CN"
	}
	if timeZone == "" {
		timeZone = "Asia/Shanghai"
	}
	if instanceName == "" {
		instanceName = "Lucky"
	}
	ev, payload, actualSample := m.findSample(eventType, sampleID)
	if sampleOverride != nil {
		if p, ok := sampleOverride["payload"].(map[string]any); ok {
			for k, v := range p {
				payload[k] = mcDeepCopyAny(v)
			}
		}
		// allow override keys directly if no payload wrapper
		if _, hasPayload := sampleOverride["payload"]; !hasPayload {
			for k, v := range sampleOverride {
				if k != "metadata" && k != "globals" {
					payload[k] = mcDeepCopyAny(v)
				}
			}
		}
	}
	now := time.Now().UTC()
	occurred := now
	severity := "info"
	subjectKey := ""
	if sampleOverride != nil {
		if meta, ok := sampleOverride["metadata"].(map[string]any); ok {
			if s, _ := meta["occurredAt"].(string); s != "" {
				if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
					occurred = t
				}
			}
			if s, _ := meta["severity"].(string); s != "" {
				severity = s
			}
			if s, _ := meta["subjectKey"].(string); s != "" {
				subjectKey = s
			}
		}
	}
	if s, _ := payload["severity"].(string); s != "" && sampleOverride == nil {
		severity = s
	}
	// localized event name
	evName := eventType
	if ev != nil {
		if names, ok := ev["names"].(map[string]any); ok {
			if n, _ := names[locale].(string); n != "" {
				evName = n
			} else if n, _ := names["zh-CN"].(string); n != "" {
				evName = n
			}
		}
	}
	provider := mcToString(payload["authProvider"])
	providerLabel := provider
	if provider != "" {
		if mp, ok := m.labels["authProvider"]; ok {
			if lbl, ok := mp[provider]; ok {
				providerLabel = lbl
			}
		}
	}
	if pn, _ := payload["authProviderName"].(string); pn != "" {
		providerLabel = pn
	}
	title := evName
	summary := evName
	switch eventType {
	case "auth.login_succeeded":
		if locale == "zh-CN" || strings.HasPrefix(locale, "zh") {
			if providerLabel != "" {
				title = "管理后台 · " + providerLabel + " · 登录成功"
			} else {
				title = "管理后台 · 登录成功"
			}
		} else {
			if providerLabel != "" {
				title = "Admin Portal · " + providerLabel + " · Sign-in succeeded"
			} else {
				title = "Admin Portal · Sign-in succeeded"
			}
		}
		summary = title
	case "auth.login_failed":
		if locale == "zh-CN" || strings.HasPrefix(locale, "zh") {
			if providerLabel != "" {
				title = "管理后台 · " + providerLabel + " · 登录失败"
			} else {
				title = "管理后台 · 登录失败"
			}
		} else {
			title = "Admin Portal · Sign-in failed"
		}
		summary = title
	}
	severityLabel := "信息"
	switch severity {
	case "warning", "warn":
		severityLabel = "警告"
	case "error", "critical", "high":
		severityLabel = "错误"
	}
	sourceCategory := "系统"
	prefix := eventType
	if i := strings.Index(eventType, "."); i > 0 {
		prefix = eventType[:i]
	}
	switch prefix {
	case "auth":
		sourceCategory = "登录与认证"
	case "cron":
		sourceCategory = "计划任务"
	case "ddns":
		sourceCategory = "动态域名"
	case "webdav":
		sourceCategory = "WebDAV"
	case "ftpserver":
		sourceCategory = "FTP 服务"
	case "ssl":
		sourceCategory = "SSL 证书"
	}
	root := map[string]any{}
	for k, v := range payload {
		root[k] = mcDeepCopyAny(v)
	}
	root["event"] = map[string]any{
		"class": "occurrence", "id": "sample-" + eventType + "-" + actualSample,
		"occurredAt": occurred.Format(time.RFC3339Nano), "receivedAt": now.Format(time.RFC3339Nano),
		"schemaVersion": 1, "severity": severity, "source": prefix, "subjectKey": subjectKey, "type": eventType,
	}
	if ev != nil {
		if sv, ok := mcToInt64(ev["schemaVersion"]); ok {
			root["event"].(map[string]any)["schemaVersion"] = sv
		}
	}
	root["message"] = map[string]any{
		"isTest": true, "kind": "event",
		"source": map[string]any{
			"id": "sample-local", "instanceId": "sample-instance", "instanceName": instanceName,
			"isLocal": true, "kind": "local_lucky", "name": instanceName,
		},
	}
	root["display"] = map[string]any{
		"frontendEntry": "", "severity": severityLabel, "source": sourceCategory,
		"sourceIPIsIdentity": false, "summary": summary, "title": title, "webLoginMethod": "",
	}
	root["render"] = map[string]any{
		"listLimit": 10, "locale": locale, "renderedAt": now.Format(time.RFC3339Nano),
		"timeFormat": "2006-01-02 15:04:05", "timeZone": timeZone,
	}
	root["global"] = map[string]any{}
	sampleOut := map[string]any{
		"globals": map[string]any{},
		"metadata": map[string]any{
			"occurredAt": occurred.Format(time.RFC3339Nano), "severity": severity, "subjectKey": subjectKey,
		},
		"payload": payload,
	}
	return root, sampleOut, actualSample
}

func (m *mcManager) defaultFieldsForProfile(channelType, profileID string) map[string]string {
	fields := map[string]string{}
	profileFields := []string{}
	if cc, ok := m.catalogChannelByType[channelType]; ok {
		if profs, ok := cc["profiles"].([]any); ok {
			for _, pi := range profs {
				pm, ok := pi.(map[string]any)
				if !ok {
					continue
				}
				if id, _ := pm["id"].(string); id == profileID {
					if fm, ok := pm["fields"].(map[string]any); ok {
						for name := range fm {
							profileFields = append(profileFields, name)
						}
					}
					break
				}
			}
		}
	}
	if len(profileFields) == 0 {
		// fall back to type capabilities or generic fields
		if ti := m.channelTypeInfo(channelType); ti != nil {
			if specs, ok := ti.Capabilities["messageProfileSpecs"].([]any); ok {
				for _, si := range specs {
					sm, _ := si.(map[string]any)
					if id, _ := sm["id"].(string); id == profileID {
						if fs, ok := sm["fields"].([]any); ok {
							for _, fi := range fs {
								fm, _ := fi.(map[string]any)
								if n, _ := fm["name"].(string); n != "" {
									profileFields = append(profileFields, n)
								}
							}
						}
					}
				}
			}
		}
	}
	if len(profileFields) == 0 {
		profileFields = []string{"title", "body"}
	}
	sort.Strings(profileFields)
	for _, name := range profileFields {
		switch name {
		case "title":
			fields[name] = "{{.display.title}}"
		case "subject":
			fields[name] = "{{.display.title}}"
		case "body":
			if profileID == "markdown" {
				fields[name] = "## {{md .display.title}}\n\n{{if .message.source.instanceName}}**Lucky 实例：** {{.message.source.instanceName | md}}\n\n{{end -}}\n> {{.display.summary | md}}\n\n{{if .sourceIP}}**来源 IP:** {{.sourceIP | md}}{{if .sourceIPLocation}} ({{.sourceIPLocation | md}}){{end}}\n\n{{end -}}{{if .account}}**账号:** {{.account | md}}\n\n{{end -}}{{if .authMethod}}**认证方式:** {{label \"authMethod\" .authMethod | md}}\n\n{{end -}}{{if .authProvider}}**第三方登录提供方:** {{label \"authProvider\" .authProvider | md}}\n\n{{end -}}{{if has . \"mfaRequired\"}}**需要二次验证:** {{label \"mfaRequired\" .mfaRequired | md}}\n\n{{end -}}{{if has . \"mfaProvided\"}}**已提交二次验证信息:** {{label \"mfaProvided\" .mfaProvided | md}}\n\n{{end -}}{{if .userAgent}}**客户端:** {{.userAgent | md}}\n\n{{end -}}{{if .event.occurredAt}}**发生时间：** {{formatTime .event.occurredAt .render.timeFormat .render.timeZone}}\n\n{{end -}}"
			} else if profileID == "html" {
				fields[name] = "<b>{{.display.title}}</b>\n\n{{.display.summary}}\n\n{{if .sourceIP}}来源 IP: {{.sourceIP}}\n{{end}}{{if .account}}账号: {{.account}}\n{{end}}"
			} else {
				fields[name] = "{{.display.title}}\n\n{{.display.summary}}\n\n{{if .message.source.instanceName}}Lucky 实例: {{.message.source.instanceName}}\n{{end}}{{if .sourceIP}}来源 IP: {{.sourceIP}}\n{{end}}{{if .account}}账号: {{.account}}\n{{end}}"
			}
		case "text":
			if profileID == "email" {
				fields[name] = "{{.display.title}}\n\n{{.display.summary}}\n\n{{if .message.source.instanceName}}Lucky 实例: {{.message.source.instanceName}}\n{{end}}{{if .sourceIP}}来源 IP: {{.sourceIP}}\n{{end}}{{if .account}}账号: {{.account}}\n{{end}}"
			} else {
				fields[name] = "{{.display.title}}\n\n{{.display.summary}}"
			}
		case "html":
			fields[name] = "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>{{.display.title}}</title></head>\n<body><h1>{{.display.title}}</h1><p>{{.display.summary}}</p>{{if .message.source.instanceName}}<p>Lucky 实例: {{.message.source.instanceName}}</p>{{end}}{{if .sourceIP}}<p>来源 IP: {{.sourceIP}}</p>{{end}}{{if .account}}<p>账号: {{.account}}</p>{{end}}</body></html>"
		default:
			fields[name] = "{{.display.title}}"
		}
	}
	return fields
}

func (m *mcManager) defaultTemplate(channelType, eventType, profileID, locale string) map[string]any {
	fields := m.defaultFieldsForProfile(channelType, profileID)
	for k, v := range fields {
		fields[k] = v
	}
	return map[string]any{
		"engine": "go-template-v1", "version": 11, "channelType": channelType,
		"eventType": eventType, "profileId": profileID, "locale": locale, "fields": fields,
	}
}

func (m *mcManager) renderTemplateFields(rawFields map[string]string, ctx map[string]any) (map[string]string, error) {
	out := map[string]string{}
	names := make([]string, 0, len(rawFields))
	for k := range rawFields {
		names = append(names, k)
	}
	sort.Strings(names)
	funcs := mcTemplateFuncs(m)
	for _, name := range names {
		tplText := rawFields[name]
		t, err := template.New(name).Funcs(funcs).Option("missingkey=zero").Parse(tplText)
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		if err := t.Execute(&buf, ctx); err != nil {
			return nil, err
		}
		out[name] = buf.String()
	}
	return out, nil
}

func (m *mcManager) findVariant(variants []map[string]any, eventType, profileID, locale string) (map[string]string, bool) {
	for _, v := range variants {
		if mcToString(v["eventType"]) == eventType && mcToString(v["profileId"]) == profileID && mcToString(v["locale"]) == locale {
			fmRaw, ok := v["fields"].(map[string]any)
			if !ok {
				if fm2, ok := v["fields"].(map[string]string); ok {
					return fm2, true
				}
				return nil, false
			}
			out := map[string]string{}
			for k, val := range fmRaw {
				out[k] = mcToString(val)
			}
			return out, true
		}
	}
	return nil, false
}

func (m *mcManager) resolveTemplateForChannel(ch *mcChannel, eventType, profileID, locale string) (fields map[string]string, custom bool) {
	if ch != nil {
		for _, v := range ch.EventTemplates.Variants {
			if v.EventType == eventType && v.ProfileID == profileID && v.Locale == locale {
				return v.Fields, true
			}
		}
		if ch.MessagePlanID != "" {
			if pl := m.state.Plans[ch.MessagePlanID]; pl != nil {
				if f, ok := m.findVariant(pl.Variants, eventType, profileID, locale); ok {
					return f, true
				}
			}
		}
	}
	return m.defaultFieldsForProfile(ch.Type, profileID), false
}

// -----------------------------------------------------------------------------
// Public channel conversion
// -----------------------------------------------------------------------------

func (m *mcManager) resolvedNetwork(ch *mcChannel) map[string]any {
	np := ch.NetworkPolicy
	if np == nil {
		np = map[string]any{}
	}
	pm, _ := np["proxyMode"].(string)
	if pm == "" {
		pm = "inherit"
	}
	inherited := pm == "inherit"
	def := m.state.Network.Policy
	if def == nil {
		def = map[string]any{"transportNetwork": "tcp", "proxyMode": "direct"}
	}
	transport := mcToString(def["transportNetwork"])
	if transport == "" {
		transport = "tcp"
	}
	if !inherited {
		if t, _ := np["transportNetwork"].(string); t != "" {
			transport = t
		}
	}
	proxyMode := mcToString(def["proxyMode"])
	if proxyMode == "" {
		proxyMode = "direct"
	}
	if !inherited {
		proxyMode = pm
	}
	proxySecretConfigured := false
	if proxyMode == "custom" {
		if m.state.Network.ProxySecret != nil && m.state.Network.ProxySecret.Value != "" {
			proxySecretConfigured = true
		}
		if ref, _ := np["proxySecretRef"].(string); ref != "" {
			proxySecretConfigured = true
		}
	}
	return map[string]any{
		"inherited": inherited, "transportNetwork": transport, "proxyMode": proxyMode,
		"proxySecretConfigured": proxySecretConfigured, "tlsVerification": true,
	}
}

func (m *mcManager) publicSecrets(ch *mcChannel) map[string]any {
	out := map[string]any{}
	for name, sec := range ch.Secrets {
		if sec == nil || sec.Value == "" {
			continue
		}
		out[name] = map[string]any{
			"secretConfigured": true, "mask": passwordMask,
			"version": sec.Version, "rotatedAt": sec.RotatedAt.UTC(),
		}
	}
	return out
}

func (m *mcManager) channelRequiredSetup(ch *mcChannel) []string {
	ti := m.channelTypeInfo(ch.Type)
	if ti == nil {
		return []string{}
	}
	out := []string{}
	for _, f := range ti.ConfigSchema {
		if f.Type != "secret" && !f.Secret {
			continue
		}
		required := f.Required
		if f.RequiredWhen != nil && mcConditionMatches(f.RequiredWhen, ch.Config) {
			required = true
		}
		if !required {
			continue
		}
		sec := ch.Secrets[f.Name]
		if sec == nil || strings.TrimSpace(sec.Value) == "" {
			out = append(out, f.Name)
		}
	}
	return out
}

func (m *mcManager) channelPublic(ch *mcChannel) map[string]any {
	cfg := mcDeepCopyMap(ch.Config)
	np := mcDeepCopyMap(ch.NetworkPolicy)
	dp := mcDeepCopyMap(ch.DeliveryPolicy)
	out := map[string]any{
		"id": ch.ID, "name": ch.Name, "type": ch.Type, "enabled": ch.Enabled,
		"config": cfg, "networkPolicy": np, "deliveryPolicy": dp,
		"messageLocale": ch.MessageLocale, "version": ch.Version,
		"recipientRevision": ch.RecipientRevision, "createdAt": ch.CreatedAt.UTC(),
		"updatedAt": ch.UpdatedAt.UTC(), "secrets": m.publicSecrets(ch),
		"resolvedNetwork": m.resolvedNetwork(ch),
	}
	if ch.MessagePlanID != "" {
		out["messagePlanId"] = ch.MessagePlanID
	}
	if len(ch.Recipients) > 0 {
		recs := make([]any, 0, len(ch.Recipients))
		for _, r := range ch.Recipients {
			recs = append(recs, mcDeepCopyMap(r))
		}
		out["recipients"] = recs
	}
	if setup := m.channelRequiredSetup(ch); len(setup) > 0 {
		out["setupRequired"] = setup
	}
	return out
}

func (m *mcManager) channelExport(ch *mcChannel) map[string]any {
	cfg := mcDeepCopyMap(ch.Config)
	np := mcDeepCopyMap(ch.NetworkPolicy)
	dp := mcDeepCopyMap(ch.DeliveryPolicy)
	out := map[string]any{
		"id": ch.ID, "type": ch.Type, "name": ch.Name, "enabled": ch.Enabled,
		"config": cfg, "networkPolicy": np, "deliveryPolicy": dp,
		"commandReplies": nil, "messageLocale": ch.MessageLocale,
	}
	if ch.MessagePlanID != "" {
		out["messagePlanId"] = ch.MessagePlanID
	}
	required := []string{}
	ti := m.channelTypeInfo(ch.Type)
	if ti != nil {
		for _, f := range ti.ConfigSchema {
			if f.Type == "secret" || f.Secret {
				required = append(required, f.Name)
			}
		}
	}
	if len(required) > 0 {
		out["requiredSetup"] = required
	}
	return out
}

func (m *mcManager) channelByID(id string) *mcChannel {
	return m.state.Channels[id]
}

func (m *mcManager) nextChannelNameLocked(base string, excludeID string) string {
	exists := func(name string) bool {
		for _, c := range m.state.Channels {
			if c.ID != excludeID && c.Name == name {
				return true
			}
		}
		return false
	}
	if !exists(base) {
		return base
	}
	for i := 2; i < 10000; i++ {
		cand := fmt.Sprintf("%s %d", base, i)
		if !exists(cand) {
			return cand
		}
	}
	return base + " " + randomHex(2)
}

func (m *mcManager) validPlanForChannel(planID, channelType string) bool {
	if planID == "" {
		return true
	}
	pl := m.state.Plans[planID]
	if pl == nil {
		return false
	}
	return pl.ChannelType == channelType
}

// -----------------------------------------------------------------------------
// Channel handlers
// -----------------------------------------------------------------------------

func (m *mcManager) handleTypes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		mcWriteInvalidRequest(w)
		return
	}
	writeRawJSON(w, http.StatusOK, m.typesRespRaw)
}

func (m *mcManager) handleCreateChannel(w http.ResponseWriter, r *http.Request) {
	body, _, err := mcReadBodyStrict(r, 4<<20)
	if err != nil {
		mcWriteInvalidRequest(w)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	typ := mcToString(body["type"])
	ti := m.channelTypeInfo(typ)
	if ti == nil {
		mcWriteErr(w, "invalid_channel", fmt.Sprintf("unknown channel type %q", typ), nil)
		return
	}
	name := strings.TrimSpace(mcToString(body["name"]))
	if name == "" {
		mcWriteErr(w, "invalid_channel", "name is required", nil)
		return
	}
	if len(name) > 256 {
		mcWriteErr(w, "invalid_channel", "name is too long", nil)
		return
	}
	rawCfg, hasCfg := body["config"]
	if !hasCfg {
		mcWriteErr(w, "invalid_channel", "channel config must be valid JSON", nil)
		return
	}
	cfgMap, ok := rawCfg.(map[string]any)
	if !ok || cfgMap == nil {
		mcWriteErr(w, "invalid_channel", "channel config must be valid JSON", nil)
		return
	}
	var secInput map[string]any
	if sv, exists := body["secrets"]; exists && sv != nil {
		sm, ok := sv.(map[string]any)
		if !ok {
			mcWriteErr(w, "invalid_channel", "channel secrets must be valid JSON", nil)
			return
		}
		secInput = sm
	}
	cfg, secs, detail := m.validateChannelConfig(ti, cfgMap, secInput, nil)
	if detail != "" {
		mcWriteErr(w, "invalid_channel", detail, nil)
		return
	}
	np := map[string]any{"transportNetwork": "", "proxyMode": "inherit"}
	if nv, exists := body["networkPolicy"]; exists && nv != nil {
		nm, ok := nv.(map[string]any)
		if !ok {
			mcWriteErr(w, "invalid_channel", "networkPolicy must be valid JSON", nil)
			return
		}
		norm, errDetail := m.normalizeNetworkPolicy(nm, false)
		if errDetail != "" {
			mcWriteErr(w, "invalid_channel", errDetail, nil)
			return
		}
		np = norm
	}
	var dpInput map[string]any
	if dv, exists := body["deliveryPolicy"]; exists && dv != nil {
		dm, ok := dv.(map[string]any)
		if !ok {
			mcWriteErr(w, "invalid_channel", "deliveryPolicy must be valid JSON", nil)
			return
		}
		dpInput = dm
	}
	dp, dpErr := m.normalizeDeliveryPolicy(typ, dpInput)
	if dpErr != "" {
		mcWriteErr(w, "invalid_channel", dpErr, nil)
		return
	}
	enabled := false
	if ev, exists := body["enabled"]; exists {
		b, ok := mcToBool(ev)
		if !ok {
			mcWriteErr(w, "invalid_channel", "enabled must be a boolean", nil)
			return
		}
		enabled = b
	}
	locale := "zh-CN"
	if lv, exists := body["messageLocale"]; exists && lv != nil {
		locale = strings.TrimSpace(mcToString(lv))
		if locale == "" {
			locale = "zh-CN"
		}
	}
	planID := ""
	if pv, exists := body["messagePlanId"]; exists && pv != nil {
		planID = mcToString(pv)
		if !m.validPlanForChannel(planID, typ) {
			mcWriteErr(w, "invalid_channel", "message plan is unavailable for this channel type", nil)
			return
		}
	}
	now := time.Now().UTC()
	uniqueName := m.nextChannelNameLocked(name, "")
	ch := &mcChannel{
		ID: "channel_" + randomHex(8), Name: uniqueName, Type: typ, Enabled: enabled,
		Config: cfg, NetworkPolicy: np, DeliveryPolicy: dp, MessageLocale: locale,
		MessagePlanID: planID, Version: 1, RecipientRevision: 0, CreatedAt: now, UpdatedAt: now,
		Secrets: secs, EventTemplates: mcTemplateSet{Revision: 0, Variants: []mcTemplateVariant{}},
	}
	m.state.Channels[ch.ID] = ch
	m.state.ChannelOrder = append(m.state.ChannelOrder, ch.ID)
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{"channel": m.channelPublic(ch), "ret": 0})
}

func (m *mcManager) handleUpdateChannel(w http.ResponseWriter, r *http.Request, id string) {
	body, _, err := mcReadBodyStrict(r, 4<<20)
	if err != nil {
		mcWriteInvalidRequest(w)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := m.channelByID(id)
	if ch == nil {
		mcWriteVersionConflict(w, false)
		return
	}
	if bid := mcToString(body["id"]); bid != "" && bid != id {
		mcWriteVersionConflict(w, false)
		return
	}
	ver := -1
	if vv, ok := body["version"]; ok {
		if n, ok := mcToInt64(vv); ok {
			ver = int(n)
		}
	} else if vv, ok := body["expectedVersion"]; ok {
		if n, ok := mcToInt64(vv); ok {
			ver = int(n)
		}
	}
	if ver != ch.Version {
		mcWriteVersionConflict(w, false)
		return
	}
	if tv := mcToString(body["type"]); tv != "" && tv != ch.Type {
		mcWriteErr(w, "invalid_channel", "channel type cannot be changed", nil)
		return
	}
	ti := m.channelTypeInfo(ch.Type)
	if ti == nil {
		mcWriteErr(w, "invalid_channel", "unknown channel type", nil)
		return
	}
	cfgMap := mcDeepCopyMap(ch.Config)
	if cv, exists := body["config"]; exists {
		cm, ok := cv.(map[string]any)
		if !ok || cm == nil {
			mcWriteErr(w, "invalid_channel", "channel config must be valid JSON", nil)
			return
		}
		cfgMap = cm
	}
	var secInput map[string]any
	if sv, exists := body["secrets"]; exists && sv != nil {
		sm, ok := sv.(map[string]any)
		if !ok {
			mcWriteErr(w, "invalid_channel", "channel secrets must be valid JSON", nil)
			return
		}
		secInput = sm
	}
	cfg, secs, detail := m.validateChannelConfig(ti, cfgMap, secInput, ch.Secrets)
	if detail != "" {
		mcWriteErr(w, "invalid_channel", detail, nil)
		return
	}
	if nv, exists := body["name"]; exists {
		name := strings.TrimSpace(mcToString(nv))
		if name == "" {
			mcWriteErr(w, "invalid_channel", "name is required", nil)
			return
		}
		for _, other := range m.state.Channels {
			if other.ID != ch.ID && other.Name == name {
				mcWriteErr(w, "invalid_channel", "channel name already exists", nil)
				return
			}
		}
		cfgMapName := name
		ch.Name = cfgMapName
	}
	if ev, exists := body["enabled"]; exists {
		b, ok := mcToBool(ev)
		if !ok {
			mcWriteErr(w, "invalid_channel", "enabled must be a boolean", nil)
			return
		}
		ch.Enabled = b
	}
	if lv, exists := body["messageLocale"]; exists && lv != nil {
		loc := strings.TrimSpace(mcToString(lv))
		if loc == "" {
			loc = "zh-CN"
		}
		ch.MessageLocale = loc
	}
	if pv, exists := body["messagePlanId"]; exists {
		pid := ""
		if pv != nil {
			pid = mcToString(pv)
		}
		if !m.validPlanForChannel(pid, ch.Type) {
			mcWriteErr(w, "invalid_channel", "message plan is unavailable for this channel type", nil)
			return
		}
		ch.MessagePlanID = pid
	}
	if nv, exists := body["networkPolicy"]; exists && nv != nil {
		nm, ok := nv.(map[string]any)
		if !ok {
			mcWriteErr(w, "invalid_channel", "networkPolicy must be valid JSON", nil)
			return
		}
		norm, errDetail := m.normalizeNetworkPolicy(nm, false)
		if errDetail != "" {
			mcWriteErr(w, "invalid_channel", errDetail, nil)
			return
		}
		ch.NetworkPolicy = norm
	}
	if dv, exists := body["deliveryPolicy"]; exists && dv != nil {
		dm, ok := dv.(map[string]any)
		if !ok {
			mcWriteErr(w, "invalid_channel", "deliveryPolicy must be valid JSON", nil)
			return
		}
		dp, dpErr := m.normalizeDeliveryPolicy(ch.Type, dm)
		if dpErr != "" {
			mcWriteErr(w, "invalid_channel", dpErr, nil)
			return
		}
		ch.DeliveryPolicy = dp
	}
	ch.Config = cfg
	ch.Secrets = secs
	ch.Version++
	ch.UpdatedAt = time.Now().UTC()
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{"channel": m.channelPublic(ch), "ret": 0})
}

func (m *mcManager) handleDeleteChannel(w http.ResponseWriter, r *http.Request, id string) {
	q := r.URL.Query()
	expStr := q.Get("expectedVersion")
	expected, ok := mcToInt64(expStr)
	if !ok {
		mcWriteInvalidRequest(w)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := m.channelByID(id)
	if ch == nil || int(expected) != ch.Version {
		mcWriteVersionConflict(w, true)
		return
	}
	// disposition is "cancel" or "dead"; both remove the channel here. Unknown values
	// are treated like cancel to match the official handler's tolerant behavior.
	delete(m.state.Channels, id)
	newOrder := make([]string, 0, len(m.state.ChannelOrder))
	for _, cid := range m.state.ChannelOrder {
		if cid != id {
			newOrder = append(newOrder, cid)
		}
	}
	m.state.ChannelOrder = newOrder
	delete(m.state.CommandReplies, id)
	m.saveLocked()
	mcWriteRetOK(w)
}

func (m *mcManager) handleChannelCredentials(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		mcWriteInvalidRequest(w)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := m.channelByID(id)
	if ch == nil {
		mcWriteInvalidRequest(w)
		return
	}
	if v := r.URL.Query().Get("version"); v != "" {
		if n, ok := mcToInt64(v); ok && int(n) != ch.Version {
			// Official UI sends current version; stale credentials are not returned.
			mcWriteErr(w, "channel_version_conflict", "", map[string]any{
				"messageKey": "eventcenter.deliveryChannels.errors.channel_version_conflict",
				"traceId":    randomHex(16),
			})
			return
		}
	}
	creds := map[string]any{}
	for name, sec := range ch.Secrets {
		if sec != nil && sec.Value != "" {
			creds[name] = sec.Value
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": creds, "ret": 0})
}

func (m *mcManager) handleChannelsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		mcWriteInvalidRequest(w)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	list := make([]any, 0, len(m.state.ChannelOrder))
	for _, id := range m.state.ChannelOrder {
		if ch := m.state.Channels[id]; ch != nil {
			list = append(list, m.channelPublic(ch))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"list": list, "ret": 0})
}

func (m *mcManager) handleChannelsOrder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		mcWriteInvalidRequest(w)
		return
	}
	body, _, err := mcReadBodyStrict(r, 1<<20)
	if err != nil {
		mcWriteInvalidRequest(w)
		return
	}
	idsRaw, ok := mcAsSlice(body["ids"])
	if !ok {
		mcWriteCode(w, "invalid_channel_order")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(idsRaw) != len(m.state.Channels) {
		mcWriteCode(w, "invalid_channel_order")
		return
	}
	seen := map[string]bool{}
	ids := make([]string, 0, len(idsRaw))
	for _, it := range idsRaw {
		id, ok := it.(string)
		if !ok || id == "" || seen[id] || m.state.Channels[id] == nil {
			mcWriteCode(w, "invalid_channel_order")
			return
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(seen) != len(m.state.Channels) {
		mcWriteCode(w, "invalid_channel_order")
		return
	}
	m.state.ChannelOrder = ids
	m.saveLocked()
	list := make([]any, 0, len(ids))
	for _, id := range ids {
		list = append(list, m.channelPublic(m.state.Channels[id]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"list": list, "ret": 0})
}

func (m *mcManager) handleChannelsBulk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		mcWriteInvalidRequest(w)
		return
	}
	body, _, err := mcReadBodyStrict(r, 2<<20)
	if err != nil {
		mcWriteInvalidRequest(w)
		return
	}
	idsRaw, ok := mcAsSlice(body["ids"])
	if !ok || len(idsRaw) == 0 {
		mcWriteCode(w, "invalid_bulk_update")
		return
	}
	ids := make([]string, 0, len(idsRaw))
	for _, it := range idsRaw {
		s, ok := it.(string)
		if !ok || s == "" {
			mcWriteCode(w, "invalid_bulk_update")
			return
		}
		ids = append(ids, s)
	}
	expMap, _ := mcAsMap(body["expectedVersions"])
	var npNorm map[string]any
	if nv, exists := body["networkPolicy"]; exists && nv != nil {
		nm, ok := nv.(map[string]any)
		if !ok {
			mcWriteCode(w, "invalid_bulk_update")
			return
		}
		norm, d := m.normalizeNetworkPolicy(nm, false)
		if d != "" {
			mcWriteCode(w, "invalid_bulk_update")
			return
		}
		npNorm = norm
	}
	var enabledSet *bool
	if ev, exists := body["enabled"]; exists {
		b, ok := mcToBool(ev)
		if !ok {
			mcWriteCode(w, "invalid_bulk_update")
			return
		}
		enabledSet = &b
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	type upd struct {
		ch *mcChannel
		en bool
		np map[string]any
	}
	pending := make([]upd, 0, len(ids))
	for _, id := range ids {
		ch := m.channelByID(id)
		if ch == nil {
			mcWriteVersionConflict(w, false)
			return
		}
		expected := ch.Version
		if expMap != nil {
			if vv, ok := expMap[id]; ok {
				n, ok2 := mcToInt64(vv)
				if !ok2 {
					mcWriteCode(w, "invalid_bulk_update")
					return
				}
				expected = int(n)
			} else {
				mcWriteVersionConflict(w, false)
				return
			}
		}
		if expected != ch.Version {
			mcWriteVersionConflict(w, false)
			return
		}
		en := ch.Enabled
		if enabledSet != nil {
			en = *enabledSet
		}
		np := mcDeepCopyMap(ch.NetworkPolicy)
		if npNorm != nil {
			np = mcDeepCopyMap(npNorm)
		}
		pending = append(pending, upd{ch: ch, en: en, np: np})
	}
	now := time.Now().UTC()
	updated := make([]*mcChannel, 0, len(pending))
	for _, p := range pending {
		p.ch.Enabled = p.en
		p.ch.NetworkPolicy = p.np
		p.ch.Version++
		p.ch.UpdatedAt = now
		updated = append(updated, p.ch)
	}
	m.saveLocked()
	list := make([]any, 0, len(updated))
	for _, ch := range updated {
		list = append(list, m.channelPublic(ch))
	}
	writeJSON(w, http.StatusOK, map[string]any{"list": list, "ret": 0})
}

// -----------------------------------------------------------------------------
// Export / import
// -----------------------------------------------------------------------------

func (m *mcManager) handleChannelsExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		mcWriteInvalidRequest(w)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	chans := make([]any, 0, len(m.state.ChannelOrder))
	for _, id := range m.state.ChannelOrder {
		if ch := m.state.Channels[id]; ch != nil {
			chans = append(chans, m.channelExport(ch))
		}
	}
	doc := map[string]any{
		"format": "lucky.messaging.channels", "version": 1,
		"exportedAt": time.Now().UTC(), "channels": chans,
	}
	writeJSON(w, http.StatusOK, map[string]any{"document": doc, "ret": 0})
}

type mcImportChannel struct {
	SourceID           string   `json:"sourceId"`
	TargetID           string   `json:"targetId,omitempty"`
	SourceName         string   `json:"sourceName"`
	TargetName         string   `json:"targetName,omitempty"`
	Action             string   `json:"action"`
	Eligible           bool     `json:"eligible"`
	Reason             string   `json:"reason,omitempty"`
	SetupRequired      []string `json:"setupRequired,omitempty"`
	EnabledAfterImport bool     `json:"enabledAfterImport"`
	channel            *mcChannel
	raw                map[string]any
	setup              []string
}

type mcImportPreview struct {
	Document         map[string]any
	ConflictStrategy string
	PreviewHash      string
	Items            []mcImportChannel
	CreateCount      int
	UpdateCount      int
	SkipCount        int
	Valid            bool
}

var mcImportStrategies = map[string]bool{"skip": true, "overwrite": true, "rename": true}

func (m *mcManager) parseImportDocument(docRaw any) (map[string]any, []map[string]any, string) {
	doc, ok := docRaw.(map[string]any)
	if !ok || doc == nil {
		return nil, nil, "document is required"
	}
	if format, _ := doc["format"].(string); format != "lucky.messaging.channels" {
		return nil, nil, "unsupported channel document format"
	}
	if v, _ := mcToInt64(doc["version"]); v != 1 {
		return nil, nil, "unsupported channel document version"
	}
	chsRaw, ok := doc["channels"].([]any)
	if !ok {
		return nil, nil, "channels must be an array"
	}
	if len(chsRaw) > 256 {
		return nil, nil, "too many channels"
	}
	chans := make([]map[string]any, 0, len(chsRaw))
	for _, ci := range chsRaw {
		cm, ok := ci.(map[string]any)
		if !ok {
			return nil, nil, "invalid channel entry"
		}
		chans = append(chans, cm)
	}
	return doc, chans, ""
}

func (m *mcManager) buildImportPreviewLocked(doc map[string]any, strategy string, chans []map[string]any) mcImportPreview {
	prev := mcImportPreview{Document: doc, ConflictStrategy: strategy, Valid: true}
	takenNames := map[string]bool{}
	takenIDs := map[string]bool{}
	for _, ch := range m.state.Channels {
		takenNames[ch.Name] = true
		takenIDs[ch.ID] = true
	}
	for _, raw := range chans {
		typ := mcToString(raw["type"])
		sourceName := mcToString(raw["name"])
		sourceID := mcToString(raw["id"])
		if sourceID == "" {
			sum := sha256.Sum256([]byte(typ + "\x00" + sourceName))
			sourceID = "channel_" + hex.EncodeToString(sum[:8])
			raw["id"] = sourceID
		}
		item := mcImportChannel{SourceID: sourceID, SourceName: sourceName, raw: raw, Eligible: true}
		ti := m.channelTypeInfo(typ)
		if ti == nil {
			item.Eligible = false
			item.Reason = "unknown_channel_type"
		}
		action := "create"
		targetID := sourceID
		targetName := sourceName
		existing := m.state.Channels[sourceID]
		if existing != nil {
			switch strategy {
			case "skip":
				action = "skip"
				item.Eligible = false
				item.Reason = "channel_id_exists"
				targetID = existing.ID
				targetName = existing.Name
			case "overwrite":
				action = "update"
				targetID = existing.ID
				if sourceName != "" {
					targetName = sourceName
				} else {
					targetName = existing.Name
				}
			case "rename":
				action = "create"
				baseID := sourceID
				for i := 2; ; i++ {
					cand := fmt.Sprintf("%s-%d", baseID, i)
					if !takenIDs[cand] && m.state.Channels[cand] == nil {
						targetID = cand
						break
					}
				}
				baseName := sourceName
				for i := 2; ; i++ {
					cand := fmt.Sprintf("%s (%d)", baseName, i)
					if !takenNames[cand] {
						targetName = cand
						break
					}
				}
			}
		} else {
			if takenIDs[targetID] || m.state.Channels[targetID] != nil {
				baseID := sourceID
				for i := 2; ; i++ {
					cand := fmt.Sprintf("%s-%d", baseID, i)
					if !takenIDs[cand] && m.state.Channels[cand] == nil {
						targetID = cand
						break
					}
				}
			}
			if takenNames[targetName] {
				baseName := sourceName
				for i := 2; ; i++ {
					cand := fmt.Sprintf("%s (%d)", baseName, i)
					if !takenNames[cand] {
						targetName = cand
						break
					}
				}
			}
		}
		item.Action = action
		item.TargetID = targetID
		item.TargetName = targetName
		// required setup secrets are never exported, imported channels need them configured
		requiredSetup := []string{}
		if ti != nil {
			for _, f := range ti.ConfigSchema {
				if f.Type == "secret" || f.Secret {
					requiredSetup = append(requiredSetup, f.Name)
				}
			}
		}
		if len(requiredSetup) > 0 {
			item.SetupRequired = requiredSetup
		}
		if action == "skip" {
			item.EnabledAfterImport = false
		} else if len(requiredSetup) > 0 {
			item.EnabledAfterImport = false
			if action == "update" && existing != nil && len(m.channelRequiredSetup(existing)) == 0 {
				// overwrite preserves existing secrets; required setup can be satisfied
				item.EnabledAfterImport = existing.Enabled
			}
		} else {
			en, _ := mcToBool(raw["enabled"])
			item.EnabledAfterImport = en
		}
		prev.Items = append(prev.Items, item)
		takenIDs[item.TargetID] = true
		takenNames[item.TargetName] = true
		switch action {
		case "skip":
			prev.SkipCount++
		case "update":
			prev.UpdateCount++
		default:
			prev.CreateCount++
		}
	}
	// stable preview hash over document + strategy
	canon, _ := json.Marshal(map[string]any{"document": doc, "conflictStrategy": strategy})
	sum := sha256.Sum256(canon)
	prev.PreviewHash = hex.EncodeToString(sum[:])
	return prev
}

func (m *mcManager) importPreviewPublic(prev mcImportPreview) map[string]any {
	items := make([]any, 0, len(prev.Items))
	for _, it := range prev.Items {
		im := map[string]any{
			"sourceId": it.SourceID, "targetId": it.TargetID, "sourceName": it.SourceName,
			"targetName": it.TargetName, "action": it.Action, "eligible": it.Eligible,
			"enabledAfterImport": it.EnabledAfterImport,
		}
		if it.Reason != "" {
			im["reason"] = it.Reason
		}
		if len(it.SetupRequired) > 0 {
			im["setupRequired"] = it.SetupRequired
		}
		items = append(items, im)
	}
	return map[string]any{
		"createCount": prev.CreateCount, "items": items, "previewHash": prev.PreviewHash,
		"ret": 0, "skipCount": prev.SkipCount, "updateCount": prev.UpdateCount, "valid": prev.Valid,
	}
}

func (m *mcManager) handleImportPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		mcWriteInvalidRequest(w)
		return
	}
	body, raw, err := mcReadBodyStrict(r, 5<<20)
	if err != nil {
		mcWriteCode(w, "channel_import_invalid")
		return
	}
	if len(raw) > 4*1024*1024 {
		mcWriteCode(w, "channel_import_too_large")
		return
	}
	strategy := mcToString(body["conflictStrategy"])
	if !mcImportStrategies[strategy] {
		mcWriteCode(w, "channel_import_invalid")
		return
	}
	doc, chans, detail := m.parseImportDocument(body["document"])
	if detail != "" {
		mcWriteCode(w, "channel_import_invalid")
		return
	}
	m.mu.Lock()
	prev := m.buildImportPreviewLocked(doc, strategy, chans)
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, m.importPreviewPublic(prev))
}

func (m *mcManager) applyImportedChannelLocked(item mcImportChannel, strategy string, existing *mcChannel, now time.Time) *mcChannel {
	var raw = item.raw
	typ := mcToString(raw["type"])
	ti := m.channelTypeInfo(typ)
	cfg := map[string]any{}
	if cm, ok := raw["config"].(map[string]any); ok {
		cfg = mcDeepCopyMap(cm)
	}
	// apply defaults and basic validation tolerant for imported no-secret channels
	if ti != nil {
		cfg, _, _ = m.validateChannelConfig(ti, cfg, nil, nil)
		if cfg == nil {
			cfg = mcDeepCopyMap(raw["config"].(map[string]any))
		}
	}
	np := map[string]any{"transportNetwork": "", "proxyMode": "inherit"}
	if nm, ok := raw["networkPolicy"].(map[string]any); ok {
		if norm, d := m.normalizeNetworkPolicy(nm, false); d == "" {
			np = norm
		}
	}
	var dpInput map[string]any
	if dm, ok := raw["deliveryPolicy"].(map[string]any); ok {
		dpInput = dm
	}
	dp, _ := m.normalizeDeliveryPolicy(typ, dpInput)
	locale := mcToString(raw["messageLocale"])
	if locale == "" {
		locale = "zh-CN"
	}
	en, _ := mcToBool(raw["enabled"])
	if item.TargetName != "" {
		// preserve imported names
	}
	if existing != nil && item.Action == "update" {
		if item.TargetName != "" {
			existing.Name = item.TargetName
		}
		existing.Config = cfg
		existing.NetworkPolicy = np
		existing.DeliveryPolicy = dp
		existing.MessageLocale = locale
		// If existing has all required secrets, apply enabled flag; otherwise disable.
		if len(m.channelRequiredSetup(existing)) == 0 {
			existing.Enabled = en
		} else {
			existing.Enabled = false
		}
		existing.Version++
		existing.UpdatedAt = now
		return existing
	}
	ch := &mcChannel{
		ID: item.TargetID, Name: item.TargetName, Type: typ, Enabled: false,
		Config: cfg, NetworkPolicy: np, DeliveryPolicy: dp, MessageLocale: locale,
		Version: 1, RecipientRevision: 0, CreatedAt: now, UpdatedAt: now,
		Secrets:        map[string]*mcSecret{},
		EventTemplates: mcTemplateSet{Revision: 0, Variants: []mcTemplateVariant{}},
	}
	if len(m.channelRequiredSetup(ch)) == 0 {
		ch.Enabled = en
	}
	m.state.Channels[ch.ID] = ch
	m.state.ChannelOrder = append(m.state.ChannelOrder, ch.ID)
	return ch
}

func (m *mcManager) handleImportExecute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		mcWriteInvalidRequest(w)
		return
	}
	body, raw, err := mcReadBodyStrict(r, 5<<20)
	if err != nil {
		mcWriteCode(w, "channel_import_invalid")
		return
	}
	if len(raw) > 4*1024*1024 {
		mcWriteCode(w, "channel_import_too_large")
		return
	}
	if confirmed, _ := mcToBool(body["confirmed"]); !confirmed {
		mcWriteCode(w, "channel_import_confirmation_required")
		return
	}
	strategy := mcToString(body["conflictStrategy"])
	if !mcImportStrategies[strategy] {
		mcWriteCode(w, "channel_import_invalid")
		return
	}
	doc, chans, detail := m.parseImportDocument(body["document"])
	if detail != "" {
		mcWriteCode(w, "channel_import_invalid")
		return
	}
	previewHash := mcToString(body["previewHash"])
	m.mu.Lock()
	defer m.mu.Unlock()
	prev := m.buildImportPreviewLocked(doc, strategy, chans)
	if previewHash != prev.PreviewHash {
		mcWriteCode(w, "channel_import_preview_stale")
		return
	}
	now := time.Now().UTC()
	created, updated, skipped := 0, 0, 0
	resultList := make([]any, 0, len(prev.Items))
	for i := range prev.Items {
		item := &prev.Items[i]
		switch item.Action {
		case "skip":
			skipped++
			resultList = append(resultList, map[string]any{
				"sourceId": item.SourceID, "targetId": item.TargetID, "sourceName": item.SourceName,
				"targetName": item.TargetName, "action": item.Action, "eligible": item.Eligible,
				"reason": item.Reason, "enabledAfterImport": false,
			})
			continue
		case "update":
			existing := m.channelByID(item.TargetID)
			ch := m.applyImportedChannelLocked(*item, strategy, existing, now)
			updated++
			resultList = append(resultList, map[string]any{"sourceId": item.SourceID, "targetId": item.TargetID, "action": "update", "channel": m.channelPublic(ch)})
		default:
			ch := m.applyImportedChannelLocked(*item, strategy, nil, now)
			created++
			resultList = append(resultList, map[string]any{"sourceId": item.SourceID, "targetId": item.TargetID, "action": "create", "channel": m.channelPublic(ch)})
		}
	}
	m.saveLocked()
	list := make([]any, 0, len(m.state.ChannelOrder))
	for _, id := range m.state.ChannelOrder {
		if ch := m.state.Channels[id]; ch != nil {
			list = append(list, m.channelPublic(ch))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"created": created, "updated": updated, "skipped": skipped,
		"items": resultList, "list": list, "ret": 0,
	})
}

// -----------------------------------------------------------------------------
// Queue settings, storage, waiting & cleanup
// -----------------------------------------------------------------------------

func (m *mcManager) queueCountsLocked() (pending int, pendingBytes int64, logical int64, terminal int, failed int) {
	for _, d := range m.state.Deliveries {
		lb := d.LogicalBytes
		if lb <= 0 {
			b, _ := json.Marshal(d)
			lb = int64(len(b))
		}
		logical += lb
		switch d.State {
		case "queued", "retry_wait", "paused", "waiting_config":
			pending++
			pendingBytes += lb
		case "failed":
			failed++
			terminal++
		case "succeeded", "dead", "cancelled", "canceled", "expired", "evicted":
			terminal++
		default:
			terminal++
		}
	}
	return
}

func (m *mcManager) queueStatusLocked() map[string]any {
	pending, pendingBytes, logical, terminal, failed := m.queueCountsLocked()
	qs := m.state.QueueSettings
	limit := qs.MaxMemoryBytes
	if m.state.Mode == "persistent" {
		limit = qs.MaxStorageBytes
	}
	if limit <= 0 {
		limit = 4194304
	}
	counts := map[string]int{
		"queued": 0, "retry_wait": 0, "paused": 0, "waiting_config": 0,
		"dead": 0, "expired": 0, "evicted": 0, "unknown": 0,
	}
	for _, d := range m.state.Deliveries {
		switch d.State {
		case "queued", "retry_wait", "paused", "waiting_config":
			counts[d.State]++
		case "dead":
			counts["dead"]++
		case "expired":
			counts["expired"]++
		case "evicted":
			counts["evicted"]++
		}
	}
	attempts := 0
	for _, d := range m.state.Deliveries {
		attempts += d.AttemptCount
	}
	deliveryCount := len(m.state.Deliveries)
	status := map[string]any{
		"capacity": map[string]any{"usedBytes": logical, "limitBytes": limit, "state": "ready"},
		"mode":     m.state.Mode, "eventCount": 0, "pendingEventCount": 0,
		"deliveryCount": deliveryCount, "pendingDeliveryCount": pending,
		"queuedDeliveryCount": counts["queued"], "retryingDeliveryCount": counts["retry_wait"],
		"expiredDeliveryCount": counts["expired"], "evictedDeliveryCount": counts["evicted"],
		"unknownDeliveryCount": counts["unknown"], "failedDeliveryCount": failed,
		"terminalDeliveryCount": terminal, "deadLetterCount": counts["dead"],
		"attemptCount": attempts, "circuitCount": 0, "incidentCount": 0,
		"incidentLogicalBytes": int64(0), "healthCount": 0,
		"logicalBytes": logical, "pendingLogicalBytes": pendingBytes,
		"eventLogicalBytes": int64(0), "physicalBytes": logical,
	}
	if m.state.Mode == "persistent" {
		status["path"] = m.queueDir
	}
	return status
}

func (m *mcManager) queueStorageResponseLocked() map[string]any {
	qs := m.state.QueueSettings
	limit := qs.MaxMemoryBytes
	if m.state.Mode == "persistent" {
		limit = qs.MaxStorageBytes
	}
	pending, pendingBytes, logical, _, _ := m.queueCountsLocked()
	protCount := qs.ProtectedPending
	if protCount <= 0 {
		protCount = qs.MaxPending / 125
		if protCount < 1 {
			protCount = 1
		}
	}
	protBytes := qs.ProtectedPendingBytes
	if protBytes <= 0 {
		protBytes = qs.MaxPendingBytes / 10
	}
	capacity := map[string]any{"usedBytes": logical, "limitBytes": limit, "state": "ready"}
	if logical >= limit {
		capacity["state"] = "full"
	}
	return map[string]any{
		"capacity": capacity, "includeQueueInBackup": m.state.IncludeQueueInBackup,
		"inflight": 0, "mode": m.state.Mode,
		"pendingUsage":      map[string]any{"Count": pending, "Bytes": pendingBytes},
		"protectedCapacity": map[string]any{"Count": protCount, "Bytes": protBytes},
		"retainedReceipts":  len(m.state.Receipts),
		"ret":               0, "settings": qs, "status": m.queueStatusLocked(), "writable": true,
	}
}

func (m *mcManager) handleQueueStorage(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		resp := m.queueStorageResponseLocked()
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, resp)
	case http.MethodPut:
		body, _, err := mcReadBodyStrict(r, 1<<20)
		if err != nil {
			mcWriteErrNoMsg(w, "invalid_request")
			return
		}
		if len(body) == 0 {
			mcWriteErrNoMsg(w, "invalid_request")
			return
		}
		for k := range body {
			if k != "mode" && k != "includeQueueInBackup" {
				mcWriteErrNoMsg(w, "invalid_request")
				return
			}
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if mv, ok := body["mode"]; ok {
			ms, ok := mv.(string)
			if !ok || (ms != "memory" && ms != "persistent") {
				mcWriteErrNoMsg(w, "invalid_request")
				return
			}
			m.state.Mode = ms
			if ms == "persistent" {
				if err := os.MkdirAll(m.queueDir, 0o700); err != nil {
					mcWriteErrNoMsg(w, "queue_storage_unavailable")
					return
				}
			}
		}
		if bv, ok := body["includeQueueInBackup"]; ok {
			b, ok := bv.(bool)
			if !ok {
				mcWriteErrNoMsg(w, "invalid_request")
				return
			}
			m.state.IncludeQueueInBackup = b
		}
		m.saveLocked()
		writeJSON(w, http.StatusOK, map[string]any{
			"includeQueueInBackup": m.state.IncludeQueueInBackup,
			"mode":                 m.state.Mode, "ret": 0, "writable": true,
		})
	default:
		mcWriteInvalidRequest(w)
	}
}

func (m *mcManager) handleQueueSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		mcWriteInvalidRequest(w)
		return
	}
	body, _, err := mcReadBodyStrict(r, 1<<20)
	if err != nil {
		mcWriteErrNoMsg(w, "invalid_request")
		return
	}
	keys := []string{
		"maxStorageBytes", "maxMemoryBytes", "defaultExpirySeconds", "maxPending", "maxPendingBytes",
		"protectedPending", "protectedPendingBytes", "protectedWindowSlots", "maxReceipts",
		"maxPrincipalPending", "maxPrincipalReceipts", "completedSeconds", "failureSeconds", "attemptSeconds",
	}
	vals := map[string]int64{}
	for _, k := range keys {
		v, exists := body[k]
		if !exists {
			mcWriteErrNoMsg(w, "invalid_request")
			return
		}
		n, ok := mcToInt64(v)
		if !ok {
			mcWriteErrNoMsg(w, "invalid_request")
			return
		}
		vals[k] = n
	}
	const minByte = int64(1048576)
	const maxByte = int64(1099511627776)
	const maxSec = int64(31536000)
	inRange := func(k string, lo, hi int64) bool { v := vals[k]; return v >= lo && v <= hi }
	if !inRange("maxStorageBytes", minByte, maxByte) || !inRange("maxMemoryBytes", minByte, maxByte) ||
		!inRange("defaultExpirySeconds", 1, 86400) ||
		!inRange("maxPending", 1, 10000) ||
		!inRange("maxPendingBytes", 65536, 134217728) ||
		vals["protectedPending"] < 0 || vals["protectedPending"] > vals["maxPending"]-1 ||
		vals["protectedPendingBytes"] < 0 || vals["protectedPendingBytes"] > vals["maxPendingBytes"]-1 ||
		!inRange("protectedWindowSlots", 0, 32) ||
		!inRange("maxReceipts", 1, 32768) ||
		!inRange("maxPrincipalPending", 1, vals["maxPending"]) ||
		!inRange("maxPrincipalReceipts", 1, vals["maxReceipts"]) ||
		!inRange("completedSeconds", 60, maxSec) ||
		!inRange("failureSeconds", 60, maxSec) ||
		!inRange("attemptSeconds", 60, maxSec) {
		mcWriteErrNoMsg(w, "invalid_request")
		return
	}
	qs := mcQueueSettings{
		MaxStorageBytes: vals["maxStorageBytes"], MaxMemoryBytes: vals["maxMemoryBytes"],
		DefaultExpirySeconds: vals["defaultExpirySeconds"], MaxPending: vals["maxPending"],
		MaxPendingBytes: vals["maxPendingBytes"], ProtectedPending: vals["protectedPending"],
		ProtectedPendingBytes: vals["protectedPendingBytes"], ProtectedWindowSlots: vals["protectedWindowSlots"],
		MaxReceipts: vals["maxReceipts"], MaxPrincipalPending: vals["maxPrincipalPending"],
		MaxPrincipalReceipts: vals["maxPrincipalReceipts"], CompletedSeconds: vals["completedSeconds"],
		FailureSeconds: vals["failureSeconds"], AttemptSeconds: vals["attemptSeconds"],
	}
	m.mu.Lock()
	m.state.QueueSettings = qs
	m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0, "settings": qs})
}

func (m *mcManager) handleQueueCleanup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		mcWriteInvalidRequest(w)
		return
	}
	body, _, err := mcReadBodyStrict(r, 1<<20)
	if err != nil {
		mcWriteErrNoMsg(w, "invalid_request")
		return
	}
	confirmed, _ := body["confirmed"].(bool)
	if !confirmed {
		mcWriteCode(w, "queue_cleanup_confirmation_required")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	scanned := len(m.state.Deliveries)
	deleted := 0
	attemptsDeleted := 0
	var freed int64
	for id, d := range m.state.Deliveries {
		if d.State == "queued" || d.State == "retry_wait" || d.State == "paused" || d.State == "waiting_config" {
			continue
		}
		lb := d.LogicalBytes
		if lb <= 0 {
			b, _ := json.Marshal(d)
			lb = int64(len(b))
		}
		freed += lb
		attemptsDeleted += d.AttemptCount
		deleted++
		delete(m.state.Deliveries, id)
	}
	// remove receipt pointers whose delivery no longer exists (or all if no delivery)
	for k, did := range m.state.Receipts {
		if _, ok := m.state.Deliveries[did]; !ok {
			delete(m.state.Receipts, k)
		}
	}
	if m.state.Mode == "persistent" {
		if entries, err := os.ReadDir(m.queueDir); err == nil {
			for _, e := range entries {
				if !e.IsDir() {
					_ = os.Remove(filepath.Join(m.queueDir, e.Name()))
				}
			}
		}
	}
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"cleanup": map[string]any{
			"scanned": scanned, "eventsDeleted": 0, "deliveriesDeleted": deleted,
			"attemptsDeleted": attemptsDeleted, "incidentsDeleted": 0, "deadLettersDeleted": 0,
			"healthDeleted": 0, "circuitsDeleted": 0, "done": true,
		},
		"compactionPending": false, "deleted": deleted, "freedBytes": freed, "ret": 0,
	})
}

func (m *mcManager) waitingRowsLocked(filters map[string]string) []map[string]any {
	rows := []map[string]any{}
	for _, d := range m.state.Deliveries {
		switch d.State {
		case "queued", "retry_wait", "paused", "waiting_config":
		default:
			continue
		}
		if fch := filters["channel"]; fch != "" && d.ChannelID != fch && d.ChannelName != fch {
			continue
		}
		if fsrc := filters["source"]; fsrc != "" && d.Source != fsrc {
			continue
		}
		if fst := filters["state"]; fst != "" && d.State != fst {
			continue
		}
		row := map[string]any{
			"id": d.ID, "deliveryId": d.ID, "channelId": d.ChannelID,
			"channelName": d.ChannelName, "channelType": d.ChannelType,
			"source": d.Source, "state": d.State, "attemptCount": d.AttemptCount,
			"createdAt": d.CreatedAt, "updatedAt": d.UpdatedAt,
		}
		if d.Title != "" {
			row["title"] = d.Title
		}
		if d.Body != "" {
			row["body"] = d.Body
		}
		if d.ErrorMessage != "" {
			row["lastError"] = d.ErrorMessage
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		return mcToString(rows[i]["createdAt"]) < mcToString(rows[j]["createdAt"])
	})
	return rows
}

func (m *mcManager) handleQueueWaiting(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		mcWriteInvalidRequest(w)
		return
	}
	q := r.URL.Query()
	stateFilter := q.Get("state")
	if stateFilter != "" {
		switch stateFilter {
		case "queued", "retry_wait", "paused", "waiting_config":
		default:
			mcWriteErrNoMsg(w, "invalid_request")
			return
		}
	}
	before := q.Get("before")
	if before != "" {
		if _, err := strconv.ParseInt(before, 10, 64); err != nil {
			mcWriteErrNoMsg(w, "invalid_request")
			return
		}
	}
	filters := map[string]string{
		"channel": q.Get("channel"), "source": q.Get("source"), "state": stateFilter,
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := m.waitingRowsLocked(filters)
	channels := []any{}
	sourceSet := map[string]bool{}
	chanSet := map[string]bool{}
	for _, row := range rows {
		if src := mcToString(row["source"]); src != "" && !sourceSet[src] {
			sourceSet[src] = true
		}
		if cid := mcToString(row["channelId"]); cid != "" && !chanSet[cid] {
			chanSet[cid] = true
			channels = append(channels, map[string]any{
				"id": cid, "name": mcToString(row["channelName"]), "type": mcToString(row["channelType"]),
			})
		}
	}
	sources := make([]string, 0, len(sourceSet))
	for s := range sourceSet {
		sources = append(sources, s)
	}
	sort.Strings(sources)
	if len(rows) > 200 {
		rows = rows[:200]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"page": map[string]any{"rows": rows, "sources": sources, "channels": channels}, "ret": 0,
	})
}

func (m *mcManager) cancelOpPublic(op *mcCancelOp) map[string]any {
	out := map[string]any{
		"scope": op.Scope, "planned": op.Planned, "finished": op.Finished,
		"sending": op.Sending, "expired": op.Expired, "cancelled": op.Cancelled,
		"remaining": op.Remaining, "phase": op.Phase, "validUntil": op.ValidUntil.UTC(),
	}
	if op.ID != "" {
		out["id"] = op.ID
	}
	return out
}

func (m *mcManager) handleQueueCancellationsPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		mcWriteInvalidRequest(w)
		return
	}
	body, _, err := mcReadBodyStrict(r, 1<<20)
	if err != nil {
		mcWriteErrNoMsg(w, "invalid_request")
		return
	}
	scope, _ := body["scope"].(string)
	if scope == "" {
		scope = "all"
	}
	if scope != "all" && scope != "selected" && scope != "filtered" {
		mcWriteErrNoMsg(w, "invalid_request")
		return
	}
	ids := []string{}
	if scope == "selected" {
		arr, ok := mcAsSlice(body["ids"])
		if !ok {
			mcWriteErrNoMsg(w, "invalid_request")
			return
		}
		for _, it := range arr {
			s, ok := it.(string)
			if !ok || s == "" {
				mcWriteErrNoMsg(w, "invalid_request")
				return
			}
			ids = append(ids, s)
		}
		if len(ids) == 0 {
			mcWriteErrNoMsg(w, "invalid_request")
			return
		}
	}
	filters := map[string]string{}
	if scope == "filtered" {
		if fm, ok := body["filters"].(map[string]any); ok {
			for _, k := range []string{"channel", "source", "state"} {
				if v, ok := fm[k]; ok {
					filters[k] = mcToString(v)
				}
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := m.waitingRowsLocked(filters)
	planned := 0
	if scope == "selected" {
		want := map[string]bool{}
		for _, id := range ids {
			want[id] = true
		}
		for _, row := range rows {
			if want[mcToString(row["id"])] {
				planned++
			}
		}
	} else {
		planned = len(rows)
	}
	op := &mcCancelOp{
		Scope: scope, Planned: planned, Remaining: planned, Phase: "preview",
		Filters: mapAnyFromString(filters), IDs: ids,
	}
	if planned > 0 {
		op.ID = "cancel_" + randomHex(8)
		op.ValidUntil = time.Now().UTC().Add(5 * time.Minute)
		op.ExpiresAt = op.ValidUntil
		m.state.CancelOps[op.ID] = op
		m.saveLocked()
	}
	writeJSON(w, http.StatusOK, map[string]any{"operation": m.cancelOpPublic(op), "ret": 0})
}

func mapAnyFromString(in map[string]string) map[string]any {
	out := map[string]any{}
	for k, v := range in {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

func (m *mcManager) handleQueueCancellationExec(w http.ResponseWriter, r *http.Request, opID string) {
	if opID == "" || opID == "preview" {
		mcWriteInvalidRequest(w)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	op := m.state.CancelOps[opID]
	if op == nil || time.Now().UTC().After(op.ValidUntil) {
		mcWriteErrNoMsg(w, "queue_preview_expired")
		return
	}
	if r.Method == http.MethodPost && op.Phase == "preview" {
		wantIDs := map[string]bool{}
		for _, id := range op.IDs {
			wantIDs[id] = true
		}
		filters := map[string]string{}
		for k, v := range op.Filters {
			filters[k] = mcToString(v)
		}
		rows := m.waitingRowsLocked(filters)
		now := time.Now().UTC()
		for _, row := range rows {
			id := mcToString(row["id"])
			if op.Scope == "selected" && !wantIDs[id] {
				continue
			}
			if d := m.state.Deliveries[id]; d != nil {
				d.State = "cancelled"
				d.UpdatedAt = now
				ct := now
				d.CompletedAt = &ct
				op.Cancelled++
			}
		}
		op.Finished = op.Planned
		op.Remaining = 0
		op.Phase = "completed"
		m.saveLocked()
	}
	writeJSON(w, http.StatusOK, map[string]any{"operation": m.cancelOpPublic(op), "ret": 0})
}

// -----------------------------------------------------------------------------
// Network defaults
// -----------------------------------------------------------------------------

func (m *mcManager) networkSettingsPublicLocked() map[string]any {
	ps := map[string]any{"secretConfigured": false, "rotatedAt": time.Time{}.UTC()}
	if m.state.Network.ProxySecret != nil && m.state.Network.ProxySecret.Value != "" {
		ps = map[string]any{
			"secretConfigured": true, "rotatedAt": m.state.Network.ProxySecret.RotatedAt.UTC(),
		}
	}
	inherited := 0
	for _, ch := range m.state.Channels {
		pm := mcToString(ch.NetworkPolicy["proxyMode"])
		if pm == "" || pm == "inherit" {
			inherited++
		}
	}
	policy := map[string]any{"transportNetwork": mcToString(m.state.Network.Policy["transportNetwork"]), "proxyMode": mcToString(m.state.Network.Policy["proxyMode"])}
	for k, v := range m.state.Network.Policy {
		if k != "context" {
			policy[k] = mcDeepCopyAny(v)
		}
	}
	return map[string]any{
		"revision":      m.state.Network.Revision,
		"networkPolicy": policy,
		"proxySecret":   ps, "inheritedChannelCount": inherited,
	}
}

func (m *mcManager) handleNetworkDefaults(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		s := m.networkSettingsPublicLocked()
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ret": 0, "settings": s})
	case http.MethodPut:
		body, _, err := mcReadBodyStrict(r, 1<<20)
		if err != nil {
			mcWriteInvalidRequest(w)
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		expected := mcToString(body["expectedRevision"])
		if expected != m.state.Network.Revision {
			mcWriteCode(w, "network_defaults_revision_conflict")
			return
		}
		npRaw, ok := body["networkPolicy"].(map[string]any)
		if !ok {
			mcWriteCode(w, "network_defaults_invalid")
			return
		}
		npNorm, detail := m.normalizeNetworkPolicy(npRaw, true)
		if detail != "" {
			mcWriteCode(w, "network_defaults_invalid")
			return
		}
		delete(npNorm, "context")
		next := mcNetworkState{Policy: npNorm, ProxySecret: m.state.Network.ProxySecret, Revision: m.state.Network.Revision}
		if psv, exists := body["proxySecret"]; exists && psv != nil {
			sm, ok := psv.(map[string]any)
			if !ok {
				mcWriteCode(w, "network_defaults_invalid")
				return
			}
			act := mcToString(sm["action"])
			if act == "" {
				act = "replace"
			}
			switch act {
			case "keep":
			case "clear":
				next.ProxySecret = nil
			case "replace":
				val := mcToString(sm["value"])
				ver := 1
				if next.ProxySecret != nil {
					ver = next.ProxySecret.Version + 1
				}
				next.ProxySecret = &mcSecret{Value: val, Version: ver, RotatedAt: time.Now().UTC()}
			default:
				mcWriteCode(w, "network_defaults_invalid")
				return
			}
		}
		next.Revision = m.computeNetworkRevision(next)
		m.state.Network = next
		m.saveLocked()
		writeJSON(w, http.StatusOK, map[string]any{"ret": 0, "settings": m.networkSettingsPublicLocked()})
	default:
		mcWriteInvalidRequest(w)
	}
}

// -----------------------------------------------------------------------------
// Channel event templates
// -----------------------------------------------------------------------------

func (m *mcManager) handleChannelEventTemplates(w http.ResponseWriter, r *http.Request, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := m.channelByID(id)
	if ch == nil {
		mcWriteInvalidRequest(w)
		return
	}
	if ch.EventTemplates.Variants == nil {
		ch.EventTemplates.Variants = []mcTemplateVariant{}
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ret": 0, "templates": ch.EventTemplates})
	case http.MethodPut:
		body, _, err := mcReadBodyStrict(r, 2<<20)
		if err != nil {
			mcWriteInvalidRequest(w)
			return
		}
		expRaw, ok := body["expectedRevision"]
		if !ok {
			mcWriteInvalidRequest(w)
			return
		}
		expected, ok := mcToInt64(expRaw)
		if !ok {
			mcWriteInvalidRequest(w)
			return
		}
		if int(expected) != ch.EventTemplates.Revision {
			mcWriteCode(w, "channel_template_changed")
			return
		}
		varRaw, ok := body["variants"].([]any)
		if !ok {
			mcWriteInvalidRequest(w)
			return
		}
		variants := make([]mcTemplateVariant, 0, len(varRaw))
		seen := map[string]bool{}
		for _, vi := range varRaw {
			vm, ok := vi.(map[string]any)
			if !ok {
				mcWriteInvalidRequest(w)
				return
			}
			v := mcTemplateVariant{
				EventType: mcToString(vm["eventType"]),
				ProfileID: mcToString(vm["profileId"]),
				Locale:    mcToString(vm["locale"]),
				Engine:    mcToString(vm["engine"]),
			}
			if v.Engine == "" {
				v.Engine = "go-template-v1"
			}
			if v.EventType == "" || v.ProfileID == "" || v.Locale == "" || v.Engine != "go-template-v1" {
				mcWriteInvalidRequest(w)
				return
			}
			if _, ok := m.eventsByType[v.EventType]; !ok && !strings.HasPrefix(v.EventType, "eventcenter.") {
				// allow eventcenter delivery push events not in native catalog
				if !strings.HasPrefix(v.EventType, "message.") {
					mcWriteInvalidRequest(w)
					return
				}
			}
			fmRaw, ok := vm["fields"].(map[string]any)
			if !ok {
				mcWriteInvalidRequest(w)
				return
			}
			fields := map[string]string{}
			for fk, fv := range fmRaw {
				s, ok := fv.(string)
				if !ok {
					mcWriteInvalidRequest(w)
					return
				}
				fields[fk] = s
			}
			key := v.EventType + "\x00" + v.ProfileID + "\x00" + v.Locale
			if seen[key] {
				mcWriteInvalidRequest(w)
				return
			}
			seen[key] = true
			v.Fields = fields
			variants = append(variants, v)
		}
		ch.EventTemplates.Revision++
		ch.EventTemplates.Variants = variants
		m.saveLocked()
		writeJSON(w, http.StatusOK, map[string]any{"ret": 0, "templates": ch.EventTemplates})
	default:
		mcWriteInvalidRequest(w)
	}
}

// -----------------------------------------------------------------------------
// Recipients
// -----------------------------------------------------------------------------

func mcValidEmail(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 320 || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	at := strings.LastIndex(s, "@")
	if at <= 0 || at == len(s)-1 {
		return false
	}
	return strings.Contains(s[at+1:], ".")
}

func (m *mcManager) validateRecipient(ch *mcChannel, rec map[string]any, update bool) (map[string]any, string) {
	if rec == nil {
		return nil, "recipient is required"
	}
	name := strings.TrimSpace(mcToString(rec["name"]))
	if name == "" {
		return nil, "name is required"
	}
	if len(name) > 256 {
		return nil, "name is too long"
	}
	out := mcDeepCopyMap(rec)
	out["name"] = name
	// validate email sub-object if provided or required for smtp
	emailRaw, hasEmail := rec["email"]
	if ch.Type == "smtp" && !hasEmail {
		return nil, "email is required"
	}
	if hasEmail {
		em, ok := emailRaw.(map[string]any)
		if !ok {
			return nil, "email must be an object"
		}
		clean := map[string]any{}
		to := strings.TrimSpace(mcToString(em["to"]))
		if to == "" {
			return nil, "email.to is required"
		}
		if !mcValidEmail(to) {
			return nil, "email.to must be a valid email address"
		}
		clean["to"] = to
		for _, fld := range []string{"cc", "bcc"} {
			if v, exists := em[fld]; exists {
				s := strings.TrimSpace(mcToString(v))
				if s == "" {
					return nil, fmt.Sprintf("email.%s must not be empty", fld)
				}
				if !mcValidEmail(s) {
					return nil, fmt.Sprintf("email.%s must be a valid email address", fld)
				}
				clean[fld] = s
			}
		}
		out["email"] = clean
	}
	if loc, exists := rec["locale"]; exists && mcToString(loc) != "" {
		out["locale"] = mcToString(loc)
	} else if update {
		// preserve existing below
	} else {
		out["locale"] = ch.MessageLocale
	}
	return out, ""
}

func (m *mcManager) handleChannelRecipients(w http.ResponseWriter, r *http.Request, id string, rest []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := m.channelByID(id)
	if ch == nil {
		mcWriteInvalidRequest(w)
		return
	}
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			var list any = nil
			if len(ch.Recipients) > 0 {
				arr := make([]any, 0, len(ch.Recipients))
				for _, rec := range ch.Recipients {
					arr = append(arr, mcDeepCopyMap(rec))
				}
				list = arr
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"list": list, "recipientRevision": ch.RecipientRevision, "ret": 0,
			})
		case http.MethodPost:
			body, _, err := mcReadBodyStrict(r, 1<<20)
			if err != nil {
				mcWriteInvalidRequest(w)
				return
			}
			if vv, ok := body["version"]; ok {
				n, ok := mcToInt64(vv)
				if !ok {
					mcWriteInvalidRequest(w)
					return
				}
				if int(n) != ch.Version {
					mcWriteVersionConflict(w, false)
					return
				}
			} else {
				mcWriteInvalidRequest(w)
				return
			}
			recRaw, ok := body["recipient"].(map[string]any)
			if !ok {
				mcWriteErr(w, "invalid_recipient", "recipient is required", nil)
				return
			}
			rec, detail := m.validateRecipient(ch, recRaw, false)
			if detail != "" {
				mcWriteErr(w, "invalid_recipient", detail, nil)
				return
			}
			nameLower := strings.ToLower(mcToString(rec["name"]))
			for _, existing := range ch.Recipients {
				if strings.ToLower(mcToString(existing["name"])) == nameLower {
					mcWriteErr(w, "invalid_recipient", "recipient name already exists", nil)
					return
				}
			}
			rec["key"] = randomHex(16)
			ch.Recipients = append(ch.Recipients, rec)
			ch.RecipientRevision++
			ch.Version++
			ch.UpdatedAt = time.Now().UTC()
			m.saveLocked()
			writeJSON(w, http.StatusOK, map[string]any{"channel": m.channelPublic(ch), "ret": 0})
		default:
			mcWriteInvalidRequest(w)
		}
		return
	}
	key := rest[0]
	if len(rest) >= 2 && rest[1] == "references" {
		if r.Method != http.MethodGet {
			mcWriteInvalidRequest(w)
			return
		}
		refs := []any{}
		writeJSON(w, http.StatusOK, map[string]any{"references": refs, "ret": 0})
		return
	}
	findIdx := func() int {
		for i, rec := range ch.Recipients {
			if mcToString(rec["key"]) == key {
				return i
			}
		}
		return -1
	}
	switch r.Method {
	case http.MethodPut:
		body, _, err := mcReadBodyStrict(r, 1<<20)
		if err != nil {
			mcWriteInvalidRequest(w)
			return
		}
		expRaw, ok := body["expectedRevision"]
		if !ok {
			mcWriteInvalidRequest(w)
			return
		}
		exp, ok := mcToInt64(expRaw)
		if !ok {
			mcWriteInvalidRequest(w)
			return
		}
		if int(exp) != ch.RecipientRevision {
			mcWriteCode(w, "recipient_catalog_changed")
			return
		}
		idx := findIdx()
		if idx < 0 {
			mcWriteCode(w, "recipient_catalog_changed")
			return
		}
		old := ch.Recipients[idx]
		in := map[string]any{}
		if recRaw, ok := body["recipient"].(map[string]any); ok {
			for k, v := range recRaw {
				in[k] = v
			}
		} else {
			for k, v := range body {
				if k != "expectedRevision" && k != "key" {
					in[k] = v
				}
			}
		}
		if _, ok := in["name"]; !ok {
			in["name"] = old["name"]
		}
		if _, ok := in["email"]; !ok {
			if em, exists := old["email"]; exists {
				in["email"] = em
			}
		}
		if _, ok := in["locale"]; !ok {
			if loc, exists := old["locale"]; exists {
				in["locale"] = loc
			}
		}
		rec, detail := m.validateRecipient(ch, in, true)
		if detail != "" {
			mcWriteErr(w, "invalid_recipient", detail, nil)
			return
		}
		nameLower := strings.ToLower(mcToString(rec["name"]))
		for i, existing := range ch.Recipients {
			if i != idx && strings.ToLower(mcToString(existing["name"])) == nameLower {
				mcWriteErr(w, "invalid_recipient", "recipient name already exists", nil)
				return
			}
		}
		rec["key"] = key
		ch.Recipients[idx] = rec
		ch.RecipientRevision++
		ch.Version++
		ch.UpdatedAt = time.Now().UTC()
		m.saveLocked()
		writeJSON(w, http.StatusOK, map[string]any{"channel": m.channelPublic(ch), "ret": 0})
	case http.MethodDelete:
		expRaw := r.URL.Query().Get("expectedRevision")
		exp, ok := mcToInt64(expRaw)
		if !ok {
			mcWriteInvalidRequest(w)
			return
		}
		if int(exp) != ch.RecipientRevision {
			mcWriteCode(w, "recipient_catalog_changed")
			return
		}
		idx := findIdx()
		if idx < 0 {
			mcWriteCode(w, "recipient_catalog_changed")
			return
		}
		ch.Recipients = append(ch.Recipients[:idx], ch.Recipients[idx+1:]...)
		ch.RecipientRevision++
		ch.Version++
		ch.UpdatedAt = time.Now().UTC()
		m.saveLocked()
		writeJSON(w, http.StatusOK, map[string]any{"channel": m.channelPublic(ch), "ret": 0})
	default:
		mcWriteInvalidRequest(w)
	}
}

// -----------------------------------------------------------------------------
// Recipient templates
// -----------------------------------------------------------------------------

func (m *mcManager) catalogChannelForType(typ string) map[string]any {
	if cc, ok := m.catalogChannelByType[typ]; ok {
		return mcDeepCopyMap(cc)
	}
	return nil
}

func (m *mcManager) profileFieldsForChannelType(typ, profileID string) (map[string]any, bool) {
	cc := m.catalogChannelForType(typ)
	if cc == nil {
		return nil, false
	}
	profs, _ := cc["profiles"].([]any)
	for _, pi := range profs {
		pm, ok := pi.(map[string]any)
		if !ok {
			continue
		}
		if id, _ := pm["id"].(string); id == profileID {
			fm, _ := pm["fields"].(map[string]any)
			return fm, true
		}
	}
	return nil, false
}

func (m *mcManager) defaultProfileForType(typ string) string {
	if cc, ok := m.catalogChannelByType[typ]; ok {
		if dp, _ := cc["defaultProfile"].(string); dp != "" {
			return dp
		}
	}
	return "text"
}

func (m *mcManager) handleRecipientTemplates(w http.ResponseWriter, r *http.Request, id string, rest []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := m.channelByID(id)
	if ch == nil {
		mcWriteInvalidRequest(w)
		return
	}
	if len(rest) == 0 {
		if r.Method != http.MethodGet {
			mcWriteInvalidRequest(w)
			return
		}
		cc := m.catalogChannelForType(ch.Type)
		if cc == nil {
			mcWriteInvalidRequest(w)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"channel": cc, "commonVariables": m.commonVars,
			"deliveryProfileId": m.defaultProfileForType(ch.Type),
			"events":            m.events, "ret": 0,
		})
		return
	}
	switch rest[0] {
	case "default":
		if r.Method != http.MethodGet {
			mcWriteInvalidRequest(w)
			return
		}
		q := r.URL.Query()
		eventType := q.Get("eventType")
		profileID := q.Get("profileId")
		locale := q.Get("locale")
		if eventType == "" || profileID == "" || locale == "" {
			mcWriteCode(w, "recipient_template_invalid")
			return
		}
		if _, ok := m.eventsByType[eventType]; !ok {
			mcWriteCode(w, "recipient_template_invalid")
			return
		}
		if _, ok := m.profileFieldsForChannelType(ch.Type, profileID); !ok {
			mcWriteCode(w, "recipient_template_invalid")
			return
		}
		fields := m.defaultFieldsForProfile(ch.Type, profileID)
		tpl := map[string]any{
			"engine": "go-template-v1", "version": 11, "channelType": ch.Type,
			"eventType": eventType, "profileId": profileID, "locale": locale, "fields": fields,
		}
		writeJSON(w, http.StatusOK, map[string]any{"ret": 0, "template": tpl})
	case "preview":
		if r.Method != http.MethodPost {
			mcWriteInvalidRequest(w)
			return
		}
		body, _, err := mcReadBodyStrict(r, 2<<20)
		if err != nil {
			mcWriteInvalidRequest(w)
			return
		}
		eventType := mcToString(body["eventType"])
		profileID := mcToString(body["profileId"])
		locale := mcToString(body["locale"])
		if locale == "" {
			locale = "zh-CN"
		}
		if _, ok := m.eventsByType[eventType]; !ok {
			mcWriteErr(w, "recipient_template_invalid", "eventType is invalid", nil)
			return
		}
		profileFields, ok := m.profileFieldsForChannelType(ch.Type, profileID)
		if !ok {
			mcWriteErr(w, "recipient_template_invalid", "profileId is invalid", nil)
			return
		}
		fmRaw, ok := body["fields"].(map[string]any)
		if !ok {
			mcWriteErr(w, "recipient_template_invalid", "native variant must contain all fields", nil)
			return
		}
		fields := map[string]string{}
		for name := range profileFields {
			v, exists := fmRaw[name]
			if !exists {
				mcWriteErr(w, "recipient_template_invalid", "native variant must contain all fields", nil)
				return
			}
			s, ok := v.(string)
			if !ok {
				mcWriteErr(w, "recipient_template_invalid", "template fields must be strings", nil)
				return
			}
			fields[name] = s
		}
		for name := range fmRaw {
			if _, ok := profileFields[name]; !ok {
				mcWriteErr(w, "recipient_template_invalid", "unknown template field", nil)
				return
			}
		}
		instanceName := mcToString(body["instanceName"])
		sampleID := mcToString(body["sampleId"])
		timeZone := mcToString(body["timeZone"])
		ctx, _, _ := m.buildContext(eventType, sampleID, instanceName, locale, timeZone, nil)
		rendered, err := m.renderTemplateFields(fields, ctx)
		if err != nil {
			mcWriteErr(w, "recipient_template_invalid", "template render failed", nil)
			return
		}
		out := map[string]any{}
		for k, v := range rendered {
			out[k] = v
		}
		writeJSON(w, http.StatusOK, map[string]any{"fields": out, "ret": 0})
	case "import":
		if r.Method != http.MethodPost {
			mcWriteInvalidRequest(w)
			return
		}
		body, raw, err := mcReadBodyStrict(r, 5<<20)
		if err != nil {
			mcWriteCode(w, "recipient_template_import_invalid")
			return
		}
		if len(raw) > 4*1024*1024 {
			mcWriteCode(w, "recipient_template_import_content_too_large")
			return
		}
		doc := body
		if inner, ok := body["document"].(map[string]any); ok {
			doc = inner
		}
		if format, _ := doc["format"].(string); format != "lucky.messaging.template" {
			mcWriteCode(w, "recipient_template_import_invalid")
			return
		}
		if v, _ := mcToInt64(doc["version"]); v != 1 {
			mcWriteCode(w, "recipient_template_import_invalid")
			return
		}
		if ct, _ := doc["channelType"].(string); ct == "" || ct != ch.Type {
			mcWriteCode(w, "recipient_template_import_channel_mismatch")
			return
		}
		varsRaw, ok := doc["variants"].([]any)
		if !ok {
			mcWriteCode(w, "recipient_template_import_invalid")
			return
		}
		items := make([]any, 0, len(varsRaw))
		for _, vi := range varsRaw {
			vm, ok := vi.(map[string]any)
			if !ok {
				mcWriteCode(w, "recipient_template_import_invalid")
				return
			}
			eventType := mcToString(vm["eventType"])
			profileID := mcToString(vm["profileId"])
			locale := mcToString(vm["locale"])
			status := "new"
			valid := true
			if _, ok := m.eventsByType[eventType]; !ok {
				valid = false
			}
			profileFields, ok := m.profileFieldsForChannelType(ch.Type, profileID)
			if !ok {
				valid = false
			}
			if locale == "" {
				valid = false
			}
			fmRaw, ok := vm["fields"].(map[string]any)
			if !ok {
				valid = false
			} else if valid {
				for name := range profileFields {
					if _, exists := fmRaw[name]; !exists {
						valid = false
						break
					}
				}
			}
			if !valid {
				status = "invalid"
			} else {
				found := false
				for _, ev := range ch.EventTemplates.Variants {
					if ev.EventType == eventType && ev.ProfileID == profileID && ev.Locale == locale {
						found = true
						break
					}
				}
				if found {
					status = "custom"
				}
			}
			items = append(items, map[string]any{"variant": mcDeepCopyMap(vm), "status": status})
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items, "ret": 0})
	default:
		mcWriteInvalidRequest(w)
	}
}

// -----------------------------------------------------------------------------
// Command replies
// -----------------------------------------------------------------------------

func (m *mcManager) commandReplyUnavailable(w http.ResponseWriter) {
	mcWriteCode(w, "command_reply_unavailable")
}

func (m *mcManager) handleChannelCommandReplies(w http.ResponseWriter, r *http.Request, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := m.channelByID(id)
	if ch == nil {
		mcWriteInvalidRequest(w)
		return
	}
	if !m.replyChannels[ch.Type] {
		m.commandReplyUnavailable(w)
		return
	}
	settings := m.state.CommandReplies[id]
	if settings == nil {
		settings = &mcCommandReplySettings{Revision: 0, Locale: ch.MessageLocale, Overrides: nil, Inherited: nil}
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"commands": m.commands, "ret": 0, "settings": settings,
		})
	case http.MethodPut:
		body, _, err := mcReadBodyStrict(r, 2<<20)
		if err != nil {
			mcWriteInvalidRequest(w)
			return
		}
		expRaw, ok := body["expectedRevision"]
		if !ok {
			mcWriteInvalidRequest(w)
			return
		}
		exp, ok := mcToInt64(expRaw)
		if !ok {
			mcWriteInvalidRequest(w)
			return
		}
		if int(exp) != settings.Revision {
			mcWriteCode(w, "channel_command_replies_changed")
			return
		}
		var newOverrides map[string]any
		if ov, exists := body["overrides"]; exists && ov != nil {
			om, ok := ov.(map[string]any)
			if !ok {
				mcWriteInvalidRequest(w)
				return
			}
			if len(om) > 0 {
				for k, v := range om {
					if _, ok := v.(string); !ok {
						// allow structured override values as deep-copied maps
						_ = k
					}
				}
				newOverrides = mcDeepCopyMap(om)
			}
		}
		changed := !reflect.DeepEqual(settings.Overrides, newOverrides)
		if changed {
			if len(newOverrides) == 0 && settings.Revision == 0 {
				// clearing untouched settings leaves revision at 0
			} else {
				settings.Revision++
			}
		}
		settings.Locale = ch.MessageLocale
		settings.Overrides = newOverrides
		settings.Inherited = nil
		m.state.CommandReplies[id] = settings
		m.saveLocked()
		writeJSON(w, http.StatusOK, map[string]any{"ret": 0, "settings": settings})
	default:
		mcWriteInvalidRequest(w)
	}
}

// -----------------------------------------------------------------------------
// Message plans
// -----------------------------------------------------------------------------

func (m *mcManager) normalizePlanInputLocked(body map[string]any, excludeID string) (*mcPlan, string) {
	name := strings.TrimSpace(mcToString(body["name"]))
	if name == "" || len(name) > 120 {
		return nil, "plan name is invalid"
	}
	typ := mcToString(body["channelType"])
	if m.channelTypeInfo(typ) == nil {
		return nil, "channelType is invalid"
	}
	for _, pl := range m.state.Plans {
		if pl.ID != excludeID && strings.EqualFold(pl.Name, name) {
			return nil, "plan name already exists"
		}
	}
	schemaVersion := 2
	if sv, ok := body["schemaVersion"]; ok {
		if n, ok := mcToInt64(sv); ok {
			schemaVersion = int(n)
		}
	}
	if schemaVersion <= 0 {
		schemaVersion = 2
	}
	locale := mcToString(body["deliveryLocale"])
	if locale == "" {
		locale = "zh-CN"
	}
	pf := map[string]any{}
	if pfm, ok := body["preferredFormats"].(map[string]any); ok {
		if d, _ := pfm["default"].(string); d != "" {
			pf["default"] = d
		}
		if evs, ok := pfm["events"].(map[string]any); ok && len(evs) > 0 {
			pf["events"] = mcDeepCopyMap(evs)
		}
	}
	variants := []map[string]any{}
	if varsRaw, ok := body["variants"].([]any); ok {
		for _, vi := range varsRaw {
			vm, ok := vi.(map[string]any)
			if !ok {
				return nil, "variant is invalid"
			}
			et := mcToString(vm["eventType"])
			pid := mcToString(vm["profileId"])
			loc := mcToString(vm["locale"])
			if et == "" || pid == "" || loc == "" {
				return nil, "variant is invalid"
			}
			if fm, ok := vm["fields"].(map[string]any); ok {
				for _, fv := range fm {
					if _, ok := fv.(string); !ok {
						return nil, "variant fields must be strings"
					}
				}
			}
			variants = append(variants, mcDeepCopyMap(vm))
		}
	}
	pl := &mcPlan{
		Name: name, ChannelType: typ, SchemaVersion: schemaVersion, DeliveryLocale: locale,
		PreferredFormats: pf, Variants: variants,
	}
	if cr, ok := body["commandReplies"].(map[string]any); ok && len(cr) > 0 {
		pl.CommandReplies = mcDeepCopyMap(cr)
	}
	return pl, ""
}

func (m *mcManager) planPublic(pl *mcPlan) map[string]any {
	out := map[string]any{
		"id": pl.ID, "name": pl.Name, "version": pl.Version, "channelType": pl.ChannelType,
		"schemaVersion": pl.SchemaVersion, "deliveryLocale": pl.DeliveryLocale,
		"variants": pl.Variants,
	}
	if len(pl.PreferredFormats) > 0 {
		out["preferredFormats"] = pl.PreferredFormats
	} else {
		out["preferredFormats"] = map[string]any{}
	}
	if len(pl.CommandReplies) > 0 {
		out["commandReplies"] = pl.CommandReplies
	}
	if out["variants"] == nil {
		out["variants"] = []any{}
	}
	return out
}

func (m *mcManager) planReferencesLocked(planID string) []string {
	refs := []string{}
	for _, id := range m.state.ChannelOrder {
		ch := m.state.Channels[id]
		if ch != nil && ch.MessagePlanID == planID {
			refs = append(refs, ch.Name)
		}
	}
	return refs
}

func (m *mcManager) handleMessagePlans(w http.ResponseWriter, r *http.Request, rest []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			list := make([]any, 0, len(m.state.Plans))
			ids := make([]string, 0, len(m.state.Plans))
			for id := range m.state.Plans {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				pl := m.state.Plans[id]
				chNames := m.planReferencesLocked(id)
				chArr := make([]any, 0, len(chNames))
				for _, n := range chNames {
					chArr = append(chArr, n)
				}
				list = append(list, map[string]any{
					"deliveryLocale": pl.DeliveryLocale, "channelType": pl.ChannelType,
					"references": []any{}, "id": pl.ID, "name": pl.Name, "version": pl.Version,
					"eventCount": len(pl.Variants), "channels": chArr,
				})
			}
			writeJSON(w, http.StatusOK, map[string]any{"list": list, "ret": 0})
		case http.MethodPost:
			body, _, err := mcReadBodyStrict(r, 1<<20)
			if err != nil {
				mcWriteInvalidRequest(w)
				return
			}
			if evRaw, exists := body["expectedVersion"]; exists {
				if n, ok := mcToInt64(evRaw); ok && n != 0 {
					mcWriteCode(w, "message_plan_conflict")
					return
				}
			}
			pl, detail := m.normalizePlanInputLocked(body, "")
			if detail != "" {
				mcWriteCode(w, "native_template_invalid")
				return
			}
			pl.ID = "plan_" + randomHex(8)
			pl.Version = 1
			m.state.Plans[pl.ID] = pl
			m.saveLocked()
			writeJSON(w, http.StatusOK, map[string]any{"plan": m.planPublic(pl), "ret": 0})
		default:
			mcWriteInvalidRequest(w)
		}
		return
	}
	id := rest[0]
	if len(rest) >= 2 && rest[1] == "impact" {
		if r.Method != http.MethodPost {
			mcWriteInvalidRequest(w)
			return
		}
		body, _, err := mcReadBodyStrict(r, 1<<20)
		if err != nil {
			mcWriteInvalidRequest(w)
			return
		}
		planRaw, ok := body["plan"].(map[string]any)
		if !ok {
			mcWriteCode(w, "native_template_invalid")
			return
		}
		draft, detail := m.normalizePlanInputLocked(planRaw, id)
		if detail != "" {
			// impact may be computed for a draft before validation of uniqueness; still reject invalid structure
			mcWriteCode(w, "native_template_invalid")
			return
		}
		existing := m.state.Plans[id]
		planVersion := 0
		if existing != nil {
			planVersion = existing.Version
		}
		if ev, ok := mcToInt64(body["expectedVersion"]); ok && ev > 0 {
			planVersion = int(ev)
		}
		changed := []any{}
		formatChanged := false
		localeChanged := false
		if existing != nil {
			formatChanged = !reflect.DeepEqual(existing.PreferredFormats, draft.PreferredFormats)
			localeChanged = existing.DeliveryLocale != draft.DeliveryLocale
			exKeys := map[string]bool{}
			for _, v := range existing.Variants {
				key := mcToString(v["eventType"]) + "|" + mcToString(v["profileId"]) + "|" + mcToString(v["locale"])
				exKeys[key] = true
			}
			for _, v := range draft.Variants {
				key := mcToString(v["eventType"]) + "|" + mcToString(v["profileId"]) + "|" + mcToString(v["locale"])
				if !exKeys[key] {
					changed = append(changed, key)
				}
				delete(exKeys, key)
			}
			for k := range exKeys {
				changed = append(changed, k)
			}
		} else {
			for _, v := range draft.Variants {
				key := mcToString(v["eventType"]) + "|" + mcToString(v["profileId"]) + "|" + mcToString(v["locale"])
				changed = append(changed, key)
			}
		}
		hashInput := map[string]any{
			"name": draft.Name, "channelType": draft.ChannelType, "schemaVersion": draft.SchemaVersion,
			"deliveryLocale": draft.DeliveryLocale, "preferredFormats": draft.PreferredFormats,
			"variants": draft.Variants, "commandReplies": draft.CommandReplies, "planVersion": planVersion,
		}
		hb, _ := json.Marshal(hashInput)
		sum := sha256.Sum256(hb)
		impact := map[string]any{
			"version": hex.EncodeToString(sum[:]), "planVersion": planVersion,
			"changedVariants": changed, "formatChanged": formatChanged, "localeChanged": localeChanged,
			"references": []any{},
		}
		writeJSON(w, http.StatusOK, map[string]any{"impact": impact, "ret": 0})
		return
	}
	switch r.Method {
	case http.MethodGet:
		pl := m.state.Plans[id]
		if pl == nil {
			mcWriteCode(w, "message_plan_unavailable")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"configurationError": "", "plan": m.planPublic(pl), "ret": 0})
	case http.MethodPut:
		body, _, err := mcReadBodyStrict(r, 1<<20)
		if err != nil {
			mcWriteInvalidRequest(w)
			return
		}
		pl := m.state.Plans[id]
		if pl == nil {
			mcWriteCode(w, "message_plan_conflict")
			return
		}
		expected := -1
		if v, ok := body["expectedVersion"]; ok {
			if n, ok := mcToInt64(v); ok {
				expected = int(n)
			}
		} else if v, ok := body["version"]; ok {
			if n, ok := mcToInt64(v); ok {
				expected = int(n)
			}
		}
		if expected != pl.Version {
			mcWriteCode(w, "message_plan_conflict")
			return
		}
		updated, detail := m.normalizePlanInputLocked(body, id)
		if detail != "" {
			mcWriteCode(w, "native_template_invalid")
			return
		}
		updated.ID = pl.ID
		updated.Version = pl.Version + 1
		m.state.Plans[id] = updated
		m.saveLocked()
		writeJSON(w, http.StatusOK, map[string]any{"plan": m.planPublic(updated), "ret": 0})
	case http.MethodDelete:
		body, _, err := mcReadBodyStrict(r, 1<<20)
		if err != nil {
			mcWriteInvalidRequest(w)
			return
		}
		pl := m.state.Plans[id]
		expected := -1
		if v, ok := body["expectedVersion"]; ok {
			if n, ok := mcToInt64(v); ok {
				expected = int(n)
			}
		}
		if pl == nil || expected != pl.Version {
			mcWriteCode(w, "message_plan_conflict")
			return
		}
		delete(m.state.Plans, id)
		for _, ch := range m.state.Channels {
			if ch.MessagePlanID == id {
				ch.MessagePlanID = ""
			}
		}
		m.saveLocked()
		mcWriteRetOK(w)
	default:
		mcWriteInvalidRequest(w)
	}
}

// -----------------------------------------------------------------------------
// Network dispatch (HTTP webhooks, SMTP, structured storage)
// -----------------------------------------------------------------------------

type mcDispatchReq struct {
	Title     string
	Body      string
	ProfileID string
	Rendered  map[string]string
	Recipient map[string]any
	Target    map[string]any
	EventType string
	Context   map[string]any
	Source    string
	IsTest    bool
}

type mcDispatchResult struct {
	Success            bool
	Duration           int64
	NetworkDiagnostics map[string]any
	ErrorKind          string
	Message            string
	Receipt            map[string]any
}

func (m *mcManager) clientForChannel(ch *mcChannel, timeout time.Duration) *http.Client {
	rn := m.resolvedNetwork(ch)
	transportNetwork := mcToString(rn["transportNetwork"])
	if transportNetwork == "" {
		transportNetwork = "tcp"
	}
	proxyMode := mcToString(rn["proxyMode"])
	var proxyURL *url.URL
	dialer := &net.Dialer{Timeout: timeout}
	if proxyMode == "custom" {
		pi := ch.NetworkPolicy
		if pi == nil || mcToString(pi["proxyMode"]) != "custom" {
			// inherit custom defaults
			pi = m.state.Network.Policy
		}
		pt := mcToString(pi["proxyType"])
		if pt == "" {
			pt = "http"
		}
		pa := mcToString(pi["proxyAddr"])
		if pa != "" {
			if !strings.Contains(pa, "://") {
				if pt == "socks5" {
					pa = "socks5://" + pa
				} else {
					pa = "http://" + pa
				}
			}
			if u, err := url.Parse(pa); err == nil && (pt == "http" || pt == "https") {
				proxyURL = u
			}
		}
	}
	tr := &http.Transport{
		Proxy: func(_ *http.Request) (*url.URL, error) { return proxyURL, nil },
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			n := transportNetwork
			if network == "tcp" && n == "" {
				n = "tcp"
			}
			return dialer.DialContext(ctx, n, addr)
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func mcRedactTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[redacted]"
	}
	return u.Scheme + "://" + u.Host + "/[redacted]"
}

func mcReportedTargetPolicy(raw string) string { return "url_validated" }

func (m *mcManager) networkDiagFor(ch *mcChannel, rawURL string) map[string]any {
	rn := m.resolvedNetwork(ch)
	proxy := mcToString(rn["proxyMode"])
	if proxy == "" {
		proxy = "direct"
	}
	proxyAuth := "none"
	if proxy == "custom" {
		pi := ch.NetworkPolicy
		if pi != nil && (mcToString(pi["proxyUser"]) != "" || mcToString(pi["proxySecretRef"]) != "") {
			proxyAuth = "configured"
		} else if m.state.Network.ProxySecret != nil && m.state.Network.ProxySecret.Value != "" {
			proxyAuth = "configured"
		}
	}
	transportVal := mcToString(rn["transportNetwork"])
	if transportVal == "" {
		transportVal = "tcp"
	}
	return map[string]any{
		"proxy": proxy, "proxyAuth": proxyAuth, "target": mcRedactTarget(rawURL),
		"targetPolicy": "url_validated", "tlsVerification": "enabled", "transport": transportVal,
	}
}

func mcHTTPPostJSON(client *http.Client, target string, headers map[string]string, body []byte) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Lucky/1.0 (restored-go messagechannels)")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, rb, nil
}

func mcProviderStatus(typ string, status int, rb []byte) (bool, string, string) {
	if status < 200 || status >= 300 {
		msg := strings.TrimSpace(string(rb))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", status)
		}
		return false, "http_status", msg
	}
	var obj map[string]any
	if json.Unmarshal(rb, &obj) == nil && obj != nil {
		for _, k := range []string{"errcode", "ErrCode", "code"} {
			if v, exists := obj[k]; exists {
				switch x := v.(type) {
				case float64:
					if x != 0 {
						msg := mcToString(obj["errmsg"])
						if msg == "" {
							msg = mcToString(obj["msg"])
						}
						if msg == "" {
							msg = fmt.Sprintf("provider error %d", int64(x))
						}
						return false, "provider_error", msg
					}
				case int:
					if x != 0 {
						return false, "provider_error", fmt.Sprintf("provider error %d", x)
					}
				}
			}
		}
		if okv, exists := obj["ok"]; exists {
			if b, ok := okv.(bool); ok && !b {
				msg := mcToString(obj["error"])
				if msg == "" {
					msg = "provider returned ok=false"
				}
				return false, "provider_error", msg
			}
		}
	}
	return true, "", ""
}

func mcHMACSHA256Base64(key, data string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(data))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func mcExtractTargetFields(rec map[string]any, target map[string]any) map[string]string {
	out := map[string]string{}
	collect := func(m map[string]any) {
		if m == nil {
			return
		}
		// look into common nested wrappers
		candidates := []map[string]any{m}
		for _, k := range []string{"parameters", "target", "email", "scope", "conversation"} {
			if sub, ok := m[k].(map[string]any); ok {
				candidates = append(candidates, sub)
			}
		}
		for _, cm := range candidates {
			for _, k := range []string{"to", "targetId", "chatId", "chat_id", "conversationId", "id", "userId", "user_id", "ownerUserId", "botId", "token"} {
				if _, exists := out[k]; !exists {
					if v, ok := cm[k]; ok && mcToString(v) != "" {
						out[k] = mcToString(v)
					}
				}
			}
		}
	}
	collect(rec)
	collect(target)
	return out
}

func (m *mcManager) dispatchChannel(ch *mcChannel, req mcDispatchReq) mcDispatchResult {
	timeout := mcDefaultTimeout
	if n, ok := mcToInt64(ch.DeliveryPolicy["attemptTimeout"]); ok && n > 0 {
		timeout = time.Duration(n)
	}
	if timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	if timeout < 100*time.Millisecond {
		timeout = 100 * time.Millisecond
	}
	start := time.Now()
	fail := func(kind, msg string) mcDispatchResult {
		return mcDispatchResult{
			Success: false, Duration: time.Since(start).Nanoseconds(),
			ErrorKind: kind, Message: msg,
		}
	}
	title := req.Title
	body := req.Body
	if title == "" {
		title = "Lucky 通知"
	}
	if body == "" {
		body = title
	}
	cfg := ch.Config
	secretVal := func(name string) string {
		if sec := ch.Secrets[name]; sec != nil {
			return sec.Value
		}
		return ""
	}
	diag := func(target string) map[string]any {
		return m.networkDiagFor(ch, target)
	}
	doPost := func(target string, payload any) (int, []byte, error) {
		b, _ := json.Marshal(payload)
		client := m.clientForChannel(ch, timeout)
		return mcHTTPPostJSON(client, target, nil, b)
	}
	finish := func(target string, status int, rb []byte, err error) mcDispatchResult {
		if err != nil {
			kind := "network_error"
			if strings.Contains(strings.ToLower(err.Error()), "timeout") || strings.Contains(strings.ToLower(err.Error()), "deadline") {
				kind = "timeout"
			}
			return mcDispatchResult{
				Success: false, Duration: time.Since(start).Nanoseconds(),
				NetworkDiagnostics: diag(target), ErrorKind: kind, Message: err.Error(),
			}
		}
		ok, kind, msg := mcProviderStatus(ch.Type, status, rb)
		if !ok {
			return mcDispatchResult{
				Success: false, Duration: time.Since(start).Nanoseconds(),
				NetworkDiagnostics: diag(target), ErrorKind: kind, Message: msg,
			}
		}
		receipt := map[string]any{
			"provider": ch.Type, "accepted": true, "statusCode": status,
		}
		return mcDispatchResult{
			Success: true, Duration: time.Since(start).Nanoseconds(),
			NetworkDiagnostics: diag(target), Receipt: receipt,
		}
	}
	switch ch.Type {
	case "dingtalk":
		target := secretVal("webhookUrl")
		if strings.TrimSpace(target) == "" {
			return fail("configuration_error", "webhookUrl is not configured")
		}
		if sec := secretVal("signingSecret"); sec != "" {
			u, err := url.Parse(target)
			if err == nil {
				ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
				sign := mcHMACSHA256Base64(sec, ts+"\n"+sec)
				q := u.Query()
				q.Set("timestamp", ts)
				q.Set("sign", sign)
				u.RawQuery = q.Encode()
				target = u.String()
			}
		}
		atMobiles := mcAllStrings(cfg, "atMobiles")
		if atMobiles == nil {
			atMobiles = []string{}
		}
		atAll, _ := mcToBool(cfg["atAll"])
		at := map[string]any{"atMobiles": atMobiles, "isAtAll": atAll}
		msgType := req.ProfileID
		if msgType == "" {
			msgType = mcToString(cfg["messageType"])
		}
		if msgType == "" {
			msgType = "markdown"
		}
		var payload map[string]any
		if msgType == "text" {
			content := body
			if content == "" || content == title {
				content = title + "\n" + body
			}
			payload = map[string]any{"msgtype": "text", "text": map[string]any{"content": content}, "at": at}
		} else {
			payload = map[string]any{
				"msgtype": "markdown", "markdown": map[string]any{"title": title, "text": body}, "at": at,
			}
		}
		status, rb, err := doPost(target, payload)
		return finish(target, status, rb, err)
	case "feishu":
		target := secretVal("webhookUrl")
		if strings.TrimSpace(target) == "" {
			return fail("configuration_error", "webhookUrl is not configured")
		}
		msgType := req.ProfileID
		if msgType == "" {
			msgType = mcToString(cfg["messageType"])
		}
		if msgType == "" {
			msgType = "markdown"
		}
		var payload map[string]any
		switch msgType {
		case "text":
			payload = map[string]any{"msg_type": "text", "content": map[string]any{"text": title + "\n" + body}}
		case "card":
			payload = map[string]any{
				"msg_type": "interactive",
				"card": map[string]any{
					"header":   map[string]any{"title": map[string]any{"tag": "plain_text", "content": title}},
					"elements": []any{map[string]any{"tag": "div", "text": map[string]any{"tag": "lark_md", "content": body}}},
				},
			}
		default:
			payload = map[string]any{
				"msg_type": "post",
				"content": map[string]any{"post": map[string]any{"zh_cn": map[string]any{
					"title": title, "content": []any{[]any{map[string]any{"tag": "text", "text": body}}},
				}}},
			}
		}
		if sec := secretVal("secret"); sec != "" {
			ts := strconv.FormatInt(time.Now().Unix(), 10)
			payload["timestamp"] = ts
			payload["sign"] = mcHMACSHA256Base64(ts+"\n"+sec, "")
		}
		status, rb, err := doPost(target, payload)
		return finish(target, status, rb, err)
	case "wecom":
		target := secretVal("webhookUrl")
		if strings.TrimSpace(target) == "" {
			return fail("configuration_error", "webhookUrl is not configured")
		}
		msgType := req.ProfileID
		if msgType == "" {
			msgType = mcToString(cfg["messageType"])
		}
		var payload map[string]any
		if msgType == "text" {
			mentioned := mcAllStrings(cfg, "mentionedList")
			if mentioned == nil {
				mentioned = []string{}
			}
			payload = map[string]any{"msgtype": "text", "text": map[string]any{"content": title + "\n" + body, "mentioned_list": mentioned}}
		} else {
			payload = map[string]any{"msgtype": "markdown", "markdown": map[string]any{"content": title + "\n" + body}}
		}
		status, rb, err := doPost(target, payload)
		return finish(target, status, rb, err)
	case "gotify":
		server := strings.TrimRight(mcToString(cfg["serverUrl"]), "/")
		token := secretVal("appToken")
		if server == "" || token == "" {
			return fail("configuration_error", "serverUrl or appToken is not configured")
		}
		target := server + "/message?token=" + url.QueryEscape(token)
		priority := int64(5)
		if n, ok := mcToInt64(cfg["priority"]); ok {
			priority = n
		}
		payload := map[string]any{"title": title, "message": body, "priority": priority}
		if click, _ := cfg["clickUrl"].(string); click != "" {
			payload["click"] = click
		}
		status, rb, err := doPost(target, payload)
		return finish(target, status, rb, err)
	case "synologychat":
		target := secretVal("incomingUrl")
		if strings.TrimSpace(target) == "" {
			return fail("configuration_error", "incomingUrl is not configured")
		}
		text := title + "\n" + body
		status, rb, err := doPost(target, map[string]any{"text": text})
		return finish(target, status, rb, err)
	case "synologychatchannel":
		target := secretVal("webhookUrl")
		if strings.TrimSpace(target) == "" {
			return fail("configuration_error", "webhookUrl is not configured")
		}
		text := title + "\n" + body
		status, rb, err := doPost(target, map[string]any{"text": text})
		return finish(target, status, rb, err)
	case "telegram":
		token := secretVal("botToken")
		if token == "" {
			return fail("configuration_error", "botToken is not configured")
		}
		apiBase := strings.TrimRight(mcToString(cfg["apiBase"]), "/")
		if apiBase == "" {
			apiBase = "https://api.telegram.org"
		}
		tf := mcExtractTargetFields(req.Recipient, req.Target)
		chatID := tf["chatId"]
		if chatID == "" {
			chatID = tf["chat_id"]
		}
		if chatID == "" {
			chatID = tf["targetId"]
		}
		if chatID == "" {
			chatID = tf["id"]
		}
		if chatID == "" {
			return fail("recipient_required", "telegram target is required")
		}
		target := apiBase + "/bot" + token + "/sendMessage"
		parseMode := mcToString(cfg["parseMode"])
		if parseMode == "none" {
			parseMode = ""
		}
		payload := map[string]any{
			"chat_id": chatID, "text": title + "\n" + body,
			"disable_web_page_preview": true,
		}
		if b, ok := mcToBool(cfg["disableLinkPreview"]); ok {
			payload["disable_web_page_preview"] = b
		}
		if parseMode != "" {
			payload["parse_mode"] = parseMode
		}
		status, rb, err := doPost(target, payload)
		return finish(target, status, rb, err)
	case "smtp":
		return m.dispatchSMTP(ch, req, timeout, start)
	default:
		// Provider-specific connectors (dingtalkapp/feishuapp/qqbot/weixinclaw)
		// are stored in the structured queue as unsupported provider details.
		return fail("provider_not_implemented", fmt.Sprintf("provider %s delivery is not implemented in restored-go", ch.Type))
	}
}

func (m *mcManager) smtpDial(ch *mcChannel, timeout time.Duration) (*smtp.Client, net.Conn, func(), error) {
	host := mcToString(ch.Config["host"])
	port := mcToString(ch.Config["port"])
	if host == "" || port == "" {
		return nil, nil, nil, fmt.Errorf("host or port is not configured")
	}
	addr := net.JoinHostPort(host, port)
	tlsMode := mcToString(ch.Config["tlsMode"])
	if tlsMode == "" {
		tlsMode = "starttls"
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, nil, nil, err
	}
	cleanup := func() { conn.Close() }
	if tlsMode == "implicit" {
		tconn := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := tconn.Handshake(); err != nil {
			cleanup()
			return nil, nil, nil, err
		}
		conn = tconn
		cleanup = func() { conn.Close() }
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		cleanup()
		return nil, nil, nil, err
	}
	if err := c.Hello("localhost"); err != nil {
		_ = c.Close()
		cleanup()
		return nil, nil, nil, err
	}
	if tlsMode == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
				_ = c.Close()
				cleanup()
				return nil, nil, nil, err
			}
		}
	}
	user := mcToString(ch.Config["username"])
	pass := ""
	if sec := ch.Secrets["password"]; sec != nil {
		pass = sec.Value
	}
	if user != "" && pass != "" {
		if ok, _ := c.Extension("AUTH"); ok {
			if err := c.Auth(smtp.PlainAuth("", user, pass, host)); err != nil {
				_ = c.Close()
				cleanup()
				return nil, nil, nil, err
			}
		}
	}
	return c, conn, cleanup, nil
}

func (m *mcManager) dispatchSMTP(ch *mcChannel, req mcDispatchReq, timeout time.Duration, start time.Time) mcDispatchResult {
	fail := func(kind, msg string) mcDispatchResult {
		return mcDispatchResult{Success: false, Duration: time.Since(start).Nanoseconds(), ErrorKind: kind, Message: msg}
	}
	tf := mcExtractTargetFields(req.Recipient, req.Target)
	to := tf["to"]
	if to == "" {
		if req.IsTest {
			// Connection test: dial/auth only.
			c, _, cleanup, err := m.smtpDial(ch, timeout)
			if err != nil {
				return fail("smtp_connection_failed", err.Error())
			}
			if c != nil {
				_ = c.Quit()
			}
			cleanup()
			return mcDispatchResult{
				Success: true, Duration: time.Since(start).Nanoseconds(),
				Receipt: map[string]any{"provider": "smtp", "accepted": true, "connectionTest": true},
			}
		}
		return fail("recipient_required", "email recipient is required")
	}
	c, _, cleanup, err := m.smtpDial(ch, timeout)
	if err != nil {
		return fail("smtp_connection_failed", err.Error())
	}
	defer cleanup()
	defer c.Quit()
	from := mcToString(ch.Config["from"])
	if err := c.Mail(from); err != nil {
		return fail("smtp_send_failed", err.Error())
	}
	recipients := []string{to}
	if cc := tf["cc"]; cc != "" {
		recipients = append(recipients, cc)
	}
	if bcc := tf["bcc"]; bcc != "" {
		recipients = append(recipients, bcc)
	}
	for _, rcpt := range recipients {
		if err := c.Rcpt(rcpt); err != nil {
			return fail("smtp_send_failed", err.Error())
		}
	}
	wc, err := c.Data()
	if err != nil {
		return fail("smtp_send_failed", err.Error())
	}
	subject := req.Title
	if subject == "" {
		subject = "Lucky 通知"
	}
	htmlBody := ""
	if req.Rendered != nil {
		htmlBody = req.Rendered["html"]
	}
	textBody := req.Body
	if req.Rendered != nil {
		if t := req.Rendered["text"]; t != "" {
			textBody = t
		}
	}
	msg := "From: " + from + "\r\n"
	msg += "To: " + to + "\r\n"
	msg += "Subject: " + mcMimeEncode(subject) + "\r\n"
	msg += "MIME-Version: 1.0\r\n"
	if htmlBody != "" {
		boundary := "lucky-" + randomHex(8)
		msg += "Content-Type: multipart/alternative; boundary=\"" + boundary + "\"\r\n\r\n"
		msg += "--" + boundary + "\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + textBody + "\r\n"
		msg += "--" + boundary + "\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + htmlBody + "\r\n"
		msg += "--" + boundary + "--\r\n"
	} else {
		msg += "Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + textBody + "\r\n"
	}
	if _, err := wc.Write([]byte(msg)); err != nil {
		_ = wc.Close()
		return fail("smtp_send_failed", err.Error())
	}
	if err := wc.Close(); err != nil {
		return fail("smtp_send_failed", err.Error())
	}
	return mcDispatchResult{
		Success: true, Duration: time.Since(start).Nanoseconds(),
		Receipt: map[string]any{"provider": "smtp", "accepted": true, "recipients": len(recipients)},
	}
}

func mcMimeEncode(s string) string {
	if strings.ContainsAny(s, "\r\n") {
		s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
	}
	// Use plain UTF-8 when all chars are ASCII; otherwise RFC 2047 base64.
	ascii := true
	for _, r := range s {
		if r > 127 {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	return "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?="
}

func (m *mcManager) dispatchResultMap(res mcDispatchResult) map[string]any {
	if res.Success {
		out := map[string]any{"success": true, "duration": res.Duration}
		if res.NetworkDiagnostics != nil {
			out["networkDiagnostics"] = res.NetworkDiagnostics
		}
		return out
	}
	out := map[string]any{"success": false, "message": res.Message, "errorKind": res.ErrorKind}
	if res.Duration > 0 {
		out["duration"] = res.Duration
	}
	if res.NetworkDiagnostics != nil {
		out["networkDiagnostics"] = res.NetworkDiagnostics
	}
	return out
}

func (m *mcManager) recordDeliveryLocked(ch *mcChannel, source string, req mcDispatchReq, res mcDispatchResult) *mcDelivery {
	now := time.Now().UTC()
	id := "delivery_" + randomHex(8)
	d := &mcDelivery{
		ID: id, ChannelID: ch.ID, ChannelName: ch.Name, ChannelType: ch.Type,
		Source: source, Account: "local", State: "succeeded",
		CreatedAt: now, UpdatedAt: now, AttemptCount: 1,
		Title: req.Title, Body: req.Body, Receipt: res.Receipt,
	}
	ct := now
	d.CompletedAt = &ct
	d.Result = m.dispatchResultMap(res)
	if !res.Success {
		d.State = "failed"
		d.ErrorKind = res.ErrorKind
		d.ErrorMessage = res.Message
	}
	lb, _ := json.Marshal(map[string]any{"title": req.Title, "body": req.Body, "result": d.Result})
	d.LogicalBytes = int64(len(lb))
	if req.Recipient != nil {
		if k, _ := req.Recipient["key"].(string); k != "" {
			d.RecipientKey = k
		}
	}
	d.Payload = map[string]any{"eventType": req.EventType, "profileId": req.ProfileID}
	m.state.Deliveries[id] = d
	return d
}

// -----------------------------------------------------------------------------
// Channel test / type test
// -----------------------------------------------------------------------------

func (m *mcManager) runChannelTest(ch *mcChannel) mcDispatchResult {
	return m.dispatchChannel(ch, mcDispatchReq{
		Title: "Lucky 通道测试", Body: "这是一条来自 Lucky 的测试消息。", IsTest: true,
		Source: "channel_test",
	})
}

func (m *mcManager) handleChannelTest(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		mcWriteInvalidRequest(w)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := m.channelByID(id)
	if ch == nil {
		mcWriteCode(w, "channel_test_failed")
		return
	}
	res := m.runChannelTest(ch)
	m.recordDeliveryLocked(ch, "channel_test", mcDispatchReq{Title: "Lucky 通道测试", IsTest: true}, res)
	m.saveLocked()
	writeJSON(w, http.StatusOK, map[string]any{"result": m.dispatchResultMap(res), "ret": 0})
}

func (m *mcManager) handleTypeTest(w http.ResponseWriter, r *http.Request, typ string) {
	if r.Method != http.MethodPost {
		mcWriteInvalidRequest(w)
		return
	}
	body, _, err := mcReadBodyStrict(r, 2<<20)
	if err != nil {
		mcWriteInvalidRequest(w)
		return
	}
	ti := m.channelTypeInfo(typ)
	if ti == nil {
		mcWriteErr(w, "invalid_channel", fmt.Sprintf("unknown channel type %q", typ), nil)
		return
	}
	if bt := mcToString(body["type"]); bt != "" && bt != typ {
		mcWriteErr(w, "invalid_channel", "channel type mismatch", nil)
		return
	}
	cfgMap, _ := body["config"].(map[string]any)
	if cfgMap == nil {
		cfgMap = map[string]any{}
	}
	var secInput map[string]any
	if sm, ok := body["secrets"].(map[string]any); ok {
		secInput = sm
	}
	cfg, secs, detail := m.validateChannelConfig(ti, cfgMap, secInput, nil)
	if detail != "" {
		mcWriteErr(w, "invalid_channel", detail, nil)
		return
	}
	np := map[string]any{"transportNetwork": "", "proxyMode": "inherit"}
	if nm, ok := body["networkPolicy"].(map[string]any); ok {
		if norm, d := m.normalizeNetworkPolicy(nm, false); d == "" {
			np = norm
		}
	}
	var dpIn map[string]any
	if dm, ok := body["deliveryPolicy"].(map[string]any); ok {
		dpIn = dm
	}
	dp, _ := m.normalizeDeliveryPolicy(typ, dpIn)
	tmp := &mcChannel{
		ID: "channel_type_test", Name: "type-test", Type: typ, Enabled: true,
		Config: cfg, Secrets: secs, NetworkPolicy: np, DeliveryPolicy: dp,
		MessageLocale: "zh-CN",
	}
	res := m.runChannelTest(tmp)
	m.mu.Lock()
	m.recordDeliveryLocked(tmp, "type_test", mcDispatchReq{Title: "Lucky 通道测试", IsTest: true}, res)
	m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"result": m.dispatchResultMap(res), "ret": 0})
}

// -----------------------------------------------------------------------------
// Native templates preview / diagnostics / trial / tests
// -----------------------------------------------------------------------------

type mcNativePreviewInput struct {
	ChannelType   string
	EventType     string
	ProfileID     string
	Locale        string
	PreviewMode   string
	SampleID      string
	SourcePreset  string
	InstanceName  string
	TimeZone      string
	PlanVariants  []map[string]any
	Fields        map[string]any
	Sample        map[string]any
	TestTarget    map[string]any
	TestTargetRaw any
	Raw           map[string]any
}

func mcAllowedKeys(m map[string]any, allowed map[string]bool) bool {
	for k := range m {
		if !allowed[k] {
			return false
		}
	}
	return true
}

func (m *mcManager) parseNativePreviewInput(body map[string]any, allowTestTarget bool) (*mcNativePreviewInput, string, string) {
	allowed := map[string]bool{
		"channelType": true, "eventType": true, "profileId": true, "locale": true,
		"planDraft": true, "previewMode": true, "sampleId": true, "sample": true,
		"sourcePreset": true, "instanceName": true, "timeZone": true, "fields": true,
	}
	if allowTestTarget {
		allowed["testTarget"] = true
	}
	if !mcAllowedKeys(body, allowed) {
		return nil, "invalid_request", ""
	}
	in := &mcNativePreviewInput{Raw: body}
	in.ChannelType = mcToString(body["channelType"])
	in.EventType = mcToString(body["eventType"])
	in.ProfileID = mcToString(body["profileId"])
	in.Locale = mcToString(body["locale"])
	in.PreviewMode = mcToString(body["previewMode"])
	in.SampleID = mcToString(body["sampleId"])
	in.SourcePreset = mcToString(body["sourcePreset"])
	in.InstanceName = mcToString(body["instanceName"])
	in.TimeZone = mcToString(body["timeZone"])
	if in.ChannelType == "" || in.EventType == "" || in.ProfileID == "" || in.Locale == "" || in.PreviewMode == "" {
		return nil, "invalid_request", ""
	}
	if in.PreviewMode != "delivery" && in.PreviewMode != "editing" {
		return nil, "invalid_request", ""
	}
	if in.SampleID == "" {
		in.SampleID = "standard"
	}
	if in.SourcePreset != "" && in.SourcePreset != "local" {
		return nil, "invalid_request", ""
	}
	if m.channelTypeInfo(in.ChannelType) == nil {
		return nil, "native_template_invalid", "channelType is invalid"
	}
	if _, ok := m.eventsByType[in.EventType]; !ok {
		return nil, "native_template_invalid", "eventType is invalid"
	}
	if _, ok := m.profileFieldsForChannelType(in.ChannelType, in.ProfileID); !ok {
		// dingtalk etc have caps fields fallback; validate against messageProfileSpecs
		valid := false
		if ti := m.channelTypeInfo(in.ChannelType); ti != nil {
			if specs, ok := ti.Capabilities["messageProfileSpecs"].([]any); ok {
				for _, si := range specs {
					sm, _ := si.(map[string]any)
					if mcToString(sm["id"]) == in.ProfileID {
						valid = true
						break
					}
				}
			}
		}
		if !valid {
			return nil, "native_template_invalid", "profileId is invalid"
		}
	}
	if pd, ok := body["planDraft"].(map[string]any); ok {
		if vars, ok := pd["variants"].([]any); ok {
			for _, vi := range vars {
				if vm, ok := vi.(map[string]any); ok {
					in.PlanVariants = append(in.PlanVariants, vm)
				}
			}
		}
		if ct := mcToString(pd["channelType"]); ct != "" && ct != in.ChannelType {
			return nil, "native_template_invalid", "planDraft channelType mismatches"
		}
	}
	if fm, ok := body["fields"].(map[string]any); ok {
		in.Fields = fm
	}
	if sm, ok := body["sample"].(map[string]any); ok {
		in.Sample = sm
	}
	if tt, exists := body["testTarget"]; exists && tt != nil {
		in.TestTargetRaw = tt
		tm, ok := tt.(map[string]any)
		if !ok {
			return nil, "invalid_request", ""
		}
		in.TestTarget = tm
	}
	return in, "", ""
}

func (m *mcManager) resolveNativeFields(in *mcNativePreviewInput) (fields map[string]string, custom bool, detail string) {
	// explicit fields override
	if in.Fields != nil {
		out := map[string]string{}
		for k, v := range in.Fields {
			s, ok := v.(string)
			if !ok {
				return nil, false, "template fields must be strings"
			}
			out[k] = s
		}
		return out, true, ""
	}
	if f, ok := m.findVariant(in.PlanVariants, in.EventType, in.ProfileID, in.Locale); ok {
		return f, true, ""
	}
	return m.defaultFieldsForProfile(in.ChannelType, in.ProfileID), false, ""
}

func (m *mcManager) handleNativePreview(w http.ResponseWriter, r *http.Request, allowTestTarget bool) {
	if r.Method != http.MethodPost {
		mcWriteInvalidRequest(w)
		return
	}
	body, _, err := mcReadBodyStrict(r, 2<<20)
	if err != nil {
		mcWriteInvalidRequest(w)
		return
	}
	in, code, detail := m.parseNativePreviewInput(body, allowTestTarget)
	if code != "" {
		if code == "invalid_request" {
			mcWriteInvalidRequest(w)
		} else {
			mcWriteErr(w, code, detail, nil)
		}
		return
	}
	fields, custom, detail := m.resolveNativeFields(in)
	if detail != "" {
		mcWriteErr(w, "native_template_invalid", detail, nil)
		return
	}
	ctx, sampleOut, _ := m.buildContext(in.EventType, in.SampleID, in.InstanceName, in.Locale, in.TimeZone, in.Sample)
	rendered, rerr := m.renderTemplateFields(fields, ctx)
	if rerr != nil {
		mcWriteErr(w, "native_template_invalid", "template render failed", nil)
		return
	}
	renderedAny := map[string]any{}
	for k, v := range rendered {
		renderedAny[k] = v
	}
	tpl := map[string]any{
		"engine": "go-template-v1", "version": 11, "channelType": in.ChannelType,
		"eventType": in.EventType, "profileId": in.ProfileID, "locale": in.Locale,
		"fields": fields,
	}
	resp := map[string]any{
		"context": ctx, "custom": custom, "fields": renderedAny, "rendered": renderedAny,
		"ret": 0, "sample": sampleOut, "styleOnly": !custom, "template": tpl,
	}
	if allowTestTarget && in.TestTargetRaw != nil {
		token := randomHex(16)
		target := in.TestTarget
		channelID := mcToString(target["channelInstanceId"])
		if channelID == "" {
			channelID = mcToString(target["channelId"])
		}
		m.mu.Lock()
		m.renderTokens[token] = &mcRenderToken{Token: token, ChannelID: channelID, Target: target, Input: body, CreatedAt: time.Now().UTC()}
		m.mu.Unlock()
		resp["renderToken"] = token
		resp["target"] = target
	}
	writeJSON(w, http.StatusOK, resp)
}

func (m *mcManager) handleNativeEffective(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		mcWriteInvalidRequest(w)
		return
	}
	q := r.URL.Query()
	ct := q.Get("channelType")
	et := q.Get("eventType")
	pid := q.Get("profileId")
	loc := q.Get("locale")
	if ct == "" || et == "" || pid == "" || loc == "" {
		mcWriteInvalidRequest(w)
		return
	}
	if m.channelTypeInfo(ct) == nil {
		mcWriteErr(w, "native_template_invalid", "channelType is invalid", nil)
		return
	}
	if _, ok := m.eventsByType[et]; !ok {
		mcWriteErr(w, "native_template_invalid", "eventType is invalid", nil)
		return
	}
	fields := m.defaultFieldsForProfile(ct, pid)
	custom := false
	if chID := q.Get("channelId"); chID != "" {
		m.mu.Lock()
		ch := m.channelByID(chID)
		if ch != nil && ch.Type == ct {
			fields, custom = m.resolveTemplateForChannel(ch, et, pid, loc)
		}
		m.mu.Unlock()
	}
	tpl := map[string]any{
		"engine": "go-template-v1", "version": 11, "channelType": ct, "eventType": et,
		"profileId": pid, "locale": loc, "fields": fields,
	}
	writeJSON(w, http.StatusOK, map[string]any{"custom": custom, "ret": 0, "template": tpl})
}

func (m *mcManager) handleNativeDiagnostics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		mcWriteInvalidRequest(w)
		return
	}
	body, _, err := mcReadBodyStrict(r, 2<<20)
	if err != nil {
		mcWriteInvalidRequest(w)
		return
	}
	allowed := map[string]bool{"channelType": true, "eventType": true, "profileId": true, "locale": true, "fields": true}
	if !mcAllowedKeys(body, allowed) {
		mcWriteInvalidRequest(w)
		return
	}
	ct := mcToString(body["channelType"])
	et := mcToString(body["eventType"])
	pid := mcToString(body["profileId"])
	loc := mcToString(body["locale"])
	fieldsRaw, ok := body["fields"].(map[string]any)
	if ct == "" || et == "" || pid == "" || loc == "" || !ok {
		mcWriteInvalidRequest(w)
		return
	}
	ctx, _, _ := m.buildContext(et, "standard", "", loc, "", nil)
	funcs := mcTemplateFuncs(m)
	issues := []any{}
	names := make([]string, 0, len(fieldsRaw))
	for k := range fieldsRaw {
		names = append(names, k)
	}
	sort.Strings(names)
	lineRe := regexp.MustCompile(`line:(\d+)`)
	for _, name := range names {
		s, ok := fieldsRaw[name].(string)
		if !ok {
			issues = append(issues, map[string]any{
				"code": "type", "path": "", "from": 0, "to": 0, "field": name, "line": 1,
			})
			continue
		}
		t, err := template.New(name).Funcs(funcs).Option("missingkey=zero").Parse(s)
		if err != nil {
			line := 1
			if mm := lineRe.FindStringSubmatch(err.Error()); len(mm) == 2 {
				if n, e := strconv.Atoi(mm[1]); e == nil {
					line = n
				}
			}
			issues = append(issues, map[string]any{
				"code": "syntax", "path": "", "from": 0, "to": 0, "field": name, "line": line,
			})
			continue
		}
		var buf bytes.Buffer
		if err := t.Execute(&buf, ctx); err != nil {
			issues = append(issues, map[string]any{
				"code": "execution", "path": "", "from": 0, "to": 0, "field": name, "line": 1,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"issues": issues, "ret": 0, "truncated": false})
}

func mcHex32(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func (m *mcManager) nativeTrialDeliveryLocked(ch *mcChannel, in *mcNativePreviewInput, inputMap map[string]any, recipientKey string, target map[string]any, receiptOnly bool, idem string) (map[string]any, string) {
	if receiptOnly {
		if did, ok := m.state.Receipts[idem]; ok {
			if d := m.state.Deliveries[did]; d != nil {
				return map[string]any{
					"accepted": d.State == "succeeded", "errorKind": d.ErrorKind,
					"receipt": map[string]any{"deliveryId": d.ID, "state": d.State},
					"ret":     0,
				}, ""
			}
		}
		return map[string]any{"code": "trial_receipt_unavailable", "msg": "trial_receipt_unavailable", "ret": 1}, "trial_receipt_unavailable"
	}
	if did, ok := m.state.Receipts[idem]; ok {
		if d := m.state.Deliveries[did]; d != nil {
			return map[string]any{
				"accepted": d.State == "succeeded", "errorKind": d.ErrorKind,
				"receipt": map[string]any{"deliveryId": d.ID, "state": d.State}, "ret": 0,
			}, ""
		}
	}
	fields, custom, detail := m.resolveNativeFields(in)
	_ = custom
	if detail != "" {
		return map[string]any{"code": "native_template_invalid", "msg": "native_template_invalid", "ret": 1}, "native_template_invalid"
	}
	ctx, _, _ := m.buildContext(in.EventType, in.SampleID, in.InstanceName, in.Locale, in.TimeZone, in.Sample)
	rendered, err := m.renderTemplateFields(fields, ctx)
	if err != nil {
		return map[string]any{"code": "native_template_invalid", "msg": "native_template_invalid", "ret": 1}, "native_template_invalid"
	}
	title := rendered["title"]
	if title == "" {
		title = rendered["subject"]
	}
	if title == "" {
		if d, ok := ctx["display"].(map[string]any); ok {
			title = mcToString(d["title"])
		}
	}
	body := rendered["body"]
	if body == "" {
		body = rendered["text"]
	}
	if body == "" {
		body = rendered["html"]
	}
	if body == "" {
		body = title
	}
	var recipient map[string]any
	if recipientKey != "" {
		for _, rec := range ch.Recipients {
			if mcToString(rec["key"]) == recipientKey {
				recipient = rec
				break
			}
		}
		if recipient == nil {
			return map[string]any{"code": "invalid_request", "msg": "invalid_request", "ret": 1}, "invalid_request"
		}
	}
	if target == nil {
		if tt, ok := inputMap["testTarget"].(map[string]any); ok {
			target = tt
		}
	}
	req := mcDispatchReq{
		Title: title, Body: body, ProfileID: in.ProfileID, Rendered: rendered,
		Recipient: recipient, Target: target, EventType: in.EventType, Context: ctx,
		Source: "native_trial",
	}
	if target != nil {
		if rk, _ := target["recipientKey"].(string); rk != "" && recipient == nil {
			for _, rec := range ch.Recipients {
				if mcToString(rec["key"]) == rk {
					req.Recipient = rec
					break
				}
			}
		}
	}
	res := m.dispatchChannel(ch, req)
	d := m.recordDeliveryLocked(ch, "native_trial", req, res)
	m.state.Receipts[idem] = d.ID
	m.saveLocked()
	if !res.Success {
		return map[string]any{
			"accepted": false, "errorKind": res.ErrorKind, "code": "delivery_failed",
			"msg": "delivery_failed", "ret": 1,
			"receipt": map[string]any{"deliveryId": d.ID, "state": d.State},
		}, "delivery_failed"
	}
	return map[string]any{
		"accepted": true, "errorKind": "", "ret": 0,
		"receipt": map[string]any{"deliveryId": d.ID, "state": d.State},
	}, ""
}

func (m *mcManager) handleNativeTrial(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		mcWriteInvalidRequest(w)
		return
	}
	idem := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if !mcHex32(idem) {
		mcWriteInvalidRequest(w)
		return
	}
	body, _, err := mcReadBodyStrict(r, 2<<20)
	if err != nil {
		mcWriteInvalidRequest(w)
		return
	}
	allowed := map[string]bool{"input": true, "channelId": true, "recipientKey": true, "target": true, "receiptOnly": true}
	if !mcAllowedKeys(body, allowed) {
		mcWriteInvalidRequest(w)
		return
	}
	channelID := mcToString(body["channelId"])
	if channelID == "" {
		mcWriteInvalidRequest(w)
		return
	}
	inputMap, ok := body["input"].(map[string]any)
	if !ok {
		mcWriteInvalidRequest(w)
		return
	}
	// input may carry testTarget from preview; parse separately with allowTestTarget
	in, code, detail := m.parseNativePreviewInput(inputMap, true)
	if code != "" {
		if code == "invalid_request" {
			mcWriteInvalidRequest(w)
		} else {
			mcWriteErr(w, code, detail, nil)
		}
		return
	}
	in.InstanceName = mcToString(inputMap["instanceName"])
	receiptOnly, _ := body["receiptOnly"].(bool)
	recipientKey := mcToString(body["recipientKey"])
	if recipientKey == "" && in.TestTarget != nil {
		recipientKey = mcToString(in.TestTarget["recipientKey"])
	}
	var target map[string]any
	if tm, ok := body["target"].(map[string]any); ok {
		target = tm
	} else if in.TestTarget != nil {
		target = in.TestTarget
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := m.channelByID(channelID)
	if ch == nil || !ch.Enabled {
		mcWriteCode(w, "native_test_target_unavailable")
		return
	}
	if len(m.channelRequiredSetup(ch)) > 0 {
		mcWriteCode(w, "native_test_target_unavailable")
		return
	}
	resp, code2 := m.nativeTrialDeliveryLocked(ch, in, inputMap, recipientKey, target, receiptOnly, idem)
	if code2 != "" && code2 != "delivery_failed" {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	if code2 == "delivery_failed" {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (m *mcManager) handleNativeTest(w http.ResponseWriter, r *http.Request, allowEndpoint bool) {
	if r.Method != http.MethodPost {
		mcWriteInvalidRequest(w)
		return
	}
	body, _, err := mcReadBodyStrict(r, 2<<20)
	if err != nil {
		mcWriteInvalidRequest(w)
		return
	}
	allowed := map[string]bool{"renderToken": true, "idempotencyKey": true}
	if !mcAllowedKeys(body, allowed) {
		mcWriteInvalidRequest(w)
		return
	}
	token := mcToString(body["renderToken"])
	idem := mcToString(body["idempotencyKey"])
	if token == "" || idem == "" {
		mcWriteInvalidRequest(w)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rt := m.renderTokens[token]
	if rt == nil {
		mcWriteCode(w, "native_test_target_unavailable")
		return
	}
	ch := m.channelByID(rt.ChannelID)
	if ch == nil || !ch.Enabled || len(m.channelRequiredSetup(ch)) > 0 {
		mcWriteCode(w, "native_test_target_unavailable")
		return
	}
	recipientKey := mcToString(rt.Target["recipientKey"])
	var recipient map[string]any
	if recipientKey != "" {
		for _, rec := range ch.Recipients {
			if mcToString(rec["key"]) == recipientKey {
				recipient = rec
				break
			}
		}
		if recipient == nil {
			mcWriteCode(w, "native_test_target_unavailable")
			return
		}
	}
	in, code, detail := m.parseNativePreviewInput(rt.Input, true)
	if code != "" {
		if code == "invalid_request" {
			mcWriteInvalidRequest(w)
		} else {
			mcWriteErr(w, code, detail, nil)
		}
		return
	}
	recipientKey2 := recipientKey
	resp, code2 := m.nativeTrialDeliveryLocked(ch, in, rt.Input, recipientKey2, rt.Target, false, idem)
	if code2 == "invalid_request" || code2 == "native_template_invalid" || code2 == "trial_receipt_unavailable" {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (m *mcManager) handleNativeTestsGet(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		mcWriteInvalidRequest(w)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.state.Deliveries[id]
	if d == nil {
		mcWriteCode(w, "native_template_test_unavailable")
		return
	}
	state := "succeeded"
	if d.State == "failed" {
		state = "failed"
	}
	test := map[string]any{
		"id": d.ID, "deliveryId": d.ID, "state": state, "channelId": d.ChannelID,
		"createdAt": d.CreatedAt, "updatedAt": d.UpdatedAt, "result": d.Result,
	}
	if d.ErrorKind != "" {
		test["errorKind"] = d.ErrorKind
	}
	if d.ErrorMessage != "" {
		test["message"] = d.ErrorMessage
	}
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0, "test": test})
}

// -----------------------------------------------------------------------------
// Native command replies
// -----------------------------------------------------------------------------

func (m *mcManager) commandReplySample(action string) (map[string]any, string, []any) {
	sample := map[string]any{
		"message": map[string]any{"source": map[string]any{"instanceName": ""}},
		"result":  map[string]any{"module": "lucky", "action": action, "items": []any{}},
	}
	source := "{{.message.source.instanceName}}"
	vars := []any{
		map[string]any{"name": "message.source.instanceName", "type": "string"},
		map[string]any{"name": "result", "type": "object"},
	}
	return sample, source, vars
}

func (m *mcManager) handleNativeCommandReplyGet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		mcWriteInvalidRequest(w)
		return
	}
	q := r.URL.Query()
	ct := q.Get("channelType")
	action := q.Get("action")
	if !m.replyChannels[ct] || m.commandsByID[action] == nil {
		m.commandReplyUnavailable(w)
		return
	}
	sample, source, vars := m.commandReplySample(action)
	writeJSON(w, http.StatusOK, map[string]any{
		"ret": 0, "sample": sample, "source": source, "variables": vars,
	})
}

func (m *mcManager) handleNativeCommandReplyPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		mcWriteInvalidRequest(w)
		return
	}
	body, _, err := mcReadBodyStrict(r, 2<<20)
	if err != nil {
		mcWriteInvalidRequest(w)
		return
	}
	ct := mcToString(body["channelType"])
	action := mcToString(body["action"])
	if !m.replyChannels[ct] || m.commandsByID[action] == nil {
		m.commandReplyUnavailable(w)
		return
	}
	source := mcToString(body["source"])
	if source == "" {
		mcWriteInvalidRequest(w)
		return
	}
	sample, _ := body["sample"].(map[string]any)
	if sample == nil {
		sample, _, _ = m.commandReplySample(action)
	}
	ctx := map[string]any{"message": map[string]any{"source": map[string]any{"instanceName": ""}}, "result": map[string]any{}, "action": action}
	for k, v := range sample {
		ctx[k] = mcDeepCopyAny(v)
	}
	t, err := template.New("command_reply").Funcs(mcTemplateFuncs(m)).Option("missingkey=zero").Parse(source)
	if err != nil {
		mcWriteErr(w, "command_reply_invalid", "template syntax error", nil)
		return
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, ctx); err != nil {
		mcWriteErr(w, "command_reply_invalid", "template render failed", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ret": 0, "text": buf.String()})
}

// -----------------------------------------------------------------------------
// Recipient bindings
// -----------------------------------------------------------------------------

func (m *mcManager) newBindingLocked(ch *mcChannel, scope, name string) *mcBinding {
	now := time.Now().UTC()
	code := fmt.Sprintf("%06d", time.Now().UnixNano()%1000000)
	if code[0] == '-' {
		code = "000000"
	}
	b := &mcBinding{
		ID: "binding_" + randomHex(8), ChannelID: ch.ID, Type: ch.Type, Scope: scope, Name: name,
		Status: "pending", Code: code, QRCode: "lucky://binding/" + randomHex(8),
		ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now,
	}
	m.state.Bindings[b.ID] = b
	m.saveLocked()
	return b
}

func (m *mcManager) bindingPublic(b *mcBinding) map[string]any {
	return map[string]any{
		"id": b.ID, "channelId": b.ChannelID, "type": b.Type, "scope": b.Scope,
		"name": b.Name, "status": b.Status, "code": b.Code, "qrCode": b.QRCode,
		"expiresAt": b.ExpiresAt, "createdAt": b.CreatedAt,
	}
}

func (m *mcManager) handleChannelRecipientBinding(w http.ResponseWriter, r *http.Request, id string, rest []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch := m.channelByID(id)
	if ch == nil {
		mcWriteInvalidRequest(w)
		return
	}
	ti := m.channelTypeInfo(ch.Type)
	if ti == nil {
		mcWriteInvalidRequest(w)
		return
	}
	conn, _ := ti.Capabilities["connector"].(map[string]any)
	if conn == nil {
		mcWriteCode(w, "recipient_binding_unavailable")
		return
	}
	if len(rest) == 0 {
		if r.Method != http.MethodPost {
			mcWriteInvalidRequest(w)
			return
		}
		body, _, err := mcReadBodyStrict(r, 1<<20)
		if err != nil {
			mcWriteInvalidRequest(w)
			return
		}
		if vv, ok := body["version"]; ok {
			if n, ok := mcToInt64(vv); ok && int(n) != ch.Version {
				mcWriteVersionConflict(w, false)
				return
			}
		}
		scope := mcToString(body["scope"])
		if scope == "" {
			scope = "direct"
		}
		name := mcToString(body["name"])
		b := m.newBindingLocked(ch, scope, name)
		writeJSON(w, http.StatusOK, map[string]any{"binding": m.bindingPublic(b), "ret": 0})
		return
	}
	bid := rest[0]
	b := m.state.Bindings[bid]
	if b == nil || b.ChannelID != id {
		mcWriteCode(w, "recipient_binding_unavailable")
		return
	}
	if len(rest) >= 2 && rest[1] == "verify" {
		if r.Method != http.MethodPost {
			mcWriteInvalidRequest(w)
			return
		}
		body, _, err := mcReadBodyStrict(r, 1<<20)
		if err != nil {
			mcWriteInvalidRequest(w)
			return
		}
		code := mcToString(body["verifyCode"])
		if code == "" {
			code = mcToString(body["code"])
		}
		if code != b.Code {
			mcWriteCode(w, "recipient_binding_verify_failed")
			return
		}
		b.Status = "completed"
		m.saveLocked()
		writeJSON(w, http.StatusOK, map[string]any{"binding": m.bindingPublic(b), "ret": 0})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"binding": m.bindingPublic(b), "ret": 0})
	case http.MethodDelete:
		delete(m.state.Bindings, bid)
		m.saveLocked()
		mcWriteRetOK(w)
	default:
		mcWriteInvalidRequest(w)
	}
}

func (m *mcManager) handleTypeBinding(w http.ResponseWriter, r *http.Request, typ string, rest []string) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet && r.Method != http.MethodDelete {
		mcWriteInvalidRequest(w)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(rest) > 0 {
		bid := rest[0]
		b := m.state.Bindings[bid]
		if b == nil {
			mcWriteCode(w, "recipient_binding_unavailable")
			return
		}
		if len(rest) >= 2 && rest[1] == "verify" {
			if r.Method != http.MethodPost {
				mcWriteInvalidRequest(w)
				return
			}
			body, _, _ := mcReadBodyStrict(r, 1<<20)
			code := mcToString(body["verifyCode"])
			if code != b.Code {
				mcWriteCode(w, "recipient_binding_verify_failed")
				return
			}
			b.Status = "completed"
			m.saveLocked()
			writeJSON(w, http.StatusOK, map[string]any{"binding": m.bindingPublic(b), "ret": 0})
			return
		}
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, map[string]any{"binding": m.bindingPublic(b), "ret": 0})
			return
		}
		if r.Method == http.MethodDelete {
			delete(m.state.Bindings, bid)
			m.saveLocked()
			mcWriteRetOK(w)
			return
		}
		mcWriteInvalidRequest(w)
		return
	}
	if r.Method != http.MethodPost {
		mcWriteInvalidRequest(w)
		return
	}
	ti := m.channelTypeInfo(typ)
	if ti == nil {
		mcWriteErr(w, "invalid_channel", fmt.Sprintf("unknown channel type %q", typ), nil)
		return
	}
	conn, _ := ti.Capabilities["connector"].(map[string]any)
	if conn == nil {
		mcWriteCode(w, "recipient_binding_unavailable")
		return
	}
	body, _, err := mcReadBodyStrict(r, 1<<20)
	if err != nil {
		mcWriteInvalidRequest(w)
		return
	}
	tmp := &mcChannel{ID: "", Type: typ}
	b := m.newBindingLocked(tmp, mcToString(body["scope"]), mcToString(body["name"]))
	writeJSON(w, http.StatusOK, map[string]any{"binding": m.bindingPublic(b), "ret": 0})
}

// -----------------------------------------------------------------------------
// Messaging capabilities / health / deliveries
// -----------------------------------------------------------------------------

func (m *mcManager) handleMessagingMisc(w http.ResponseWriter, r *http.Request, rest []string) bool {
	if len(rest) == 0 {
		return false
	}
	switch rest[0] {
	case "capabilities":
		if r.Method != http.MethodGet {
			mcWriteInvalidRequest(w)
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ret": 0,
			"capabilities": map[string]any{
				"channels": true, "nativeTemplates": true, "messagePlans": true,
				"commandReplies": true, "deliveryPush": true, "queueStorage": true,
				"connectorBindings": true, "recipientTemplates": true,
				"contactFields": []any{}, "recipientFields": []any{},
			},
		})
		return true
	case "health":
		if r.Method != http.MethodGet {
			mcWriteInvalidRequest(w)
			return true
		}
		m.mu.Lock()
		chList := make([]any, 0, len(m.state.Channels))
		for _, id := range m.state.ChannelOrder {
			if ch := m.state.Channels[id]; ch != nil {
				chList = append(chList, map[string]any{
					"id": ch.ID, "name": ch.Name, "type": ch.Type, "enabled": ch.Enabled,
					"version": ch.Version, "ready": len(m.channelRequiredSetup(ch)) == 0,
				})
			}
		}
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"channels": chList, "connectors": []any{}, "ok": true, "ret": 0})
		return true
	case "conversations":
		if r.Method != http.MethodGet {
			mcWriteInvalidRequest(w)
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"list": []any{}, "ret": 0})
		return true
	case "deliveries":
		if len(rest) < 2 || r.Method != http.MethodGet {
			mcWriteInvalidRequest(w)
			return true
		}
		id := rest[1]
		m.mu.Lock()
		d := m.state.Deliveries[id]
		var out map[string]any
		if d != nil {
			out = map[string]any{
				"id": d.ID, "channelId": d.ChannelID, "channelName": d.ChannelName,
				"channelType": d.ChannelType, "source": d.Source, "state": d.State,
				"createdAt": d.CreatedAt, "updatedAt": d.UpdatedAt, "attemptCount": d.AttemptCount,
				"result": d.Result,
			}
			if d.CompletedAt != nil {
				out["completedAt"] = *d.CompletedAt
			}
			if d.ErrorKind != "" {
				out["errorKind"] = d.ErrorKind
			}
			if d.ErrorMessage != "" {
				out["message"] = d.ErrorMessage
			}
		}
		m.mu.Unlock()
		if out == nil {
			mcWriteCode(w, "delivery_unavailable")
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"delivery": out, "ret": 0})
		return true
	}
	return false
}

// -----------------------------------------------------------------------------
// Top-level route dispatch
// -----------------------------------------------------------------------------

func mcSplitPath(rest string) []string {
	raw := strings.Split(strings.Trim(rest, "/"), "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg == "" {
			continue
		}
		if dec, err := url.PathUnescape(seg); err == nil {
			seg = dec
		}
		out = append(out, seg)
	}
	return out
}

func (m *mcManager) handle(w http.ResponseWriter, r *http.Request, path string) {
	shared := true
	var rest string
	switch {
	case strings.HasPrefix(path, "/api/message-channels/"):
		rest = strings.TrimPrefix(path, "/api/message-channels/")
	case path == "/api/message-channels":
		rest = ""
	case strings.HasPrefix(path, "/api/messaging/"):
		shared = false
		rest = strings.TrimPrefix(path, "/api/messaging/")
	case path == "/api/messaging":
		shared = false
		rest = ""
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	parts := mcSplitPath(rest)
	if len(parts) == 0 {
		mcWriteInvalidRequest(w)
		return
	}
	if !shared {
		if m.handleMessagingMisc(w, r, parts) {
			return
		}
	}
	switch parts[0] {
	case "types", "channel-types":
		if len(parts) == 1 {
			m.handleTypes(w, r)
			return
		}
		if len(parts) >= 3 && parts[2] == "test" {
			m.handleTypeTest(w, r, parts[1])
			return
		}
		if len(parts) >= 3 && parts[2] == "binding" {
			m.handleTypeBinding(w, r, parts[1], nil)
			return
		}
		if len(parts) >= 3 && parts[2] == "bindings" {
			m.handleTypeBinding(w, r, parts[1], parts[3:])
			return
		}
		mcWriteInvalidRequest(w)
		return
	case "bindings":
		if len(parts) >= 2 {
			m.handleTypeBinding(w, r, "", parts[1:])
			return
		}
		mcWriteInvalidRequest(w)
		return
	case "channel-bindings":
		if len(parts) >= 2 {
			m.handleTypeBinding(w, r, "", parts[1:])
			return
		}
		mcWriteInvalidRequest(w)
		return
	case "network-defaults":
		m.handleNetworkDefaults(w, r)
		return
	case "queue-storage":
		if len(parts) >= 2 && parts[1] == "cleanup" {
			m.handleQueueCleanup(w, r)
			return
		}
		m.handleQueueStorage(w, r)
		return
	case "queue-settings":
		m.handleQueueSettings(w, r)
		return
	case "queue":
		if len(parts) >= 2 && parts[1] == "waiting" {
			if len(parts) >= 3 && parts[2] == "cancellations" {
				if len(parts) >= 4 && parts[3] == "preview" {
					m.handleQueueCancellationsPreview(w, r)
					return
				}
				if len(parts) >= 4 {
					m.handleQueueCancellationExec(w, r, parts[3])
					return
				}
				mcWriteInvalidRequest(w)
				return
			}
			m.handleQueueWaiting(w, r)
			return
		}
		mcWriteInvalidRequest(w)
		return
	case "channels":
		if len(parts) == 1 {
			switch r.Method {
			case http.MethodGet:
				m.handleChannelsList(w, r)
			case http.MethodPost:
				m.handleCreateChannel(w, r)
			default:
				mcWriteInvalidRequest(w)
			}
			return
		}
		if parts[1] == "order" {
			m.handleChannelsOrder(w, r)
			return
		}
		if parts[1] == "bulk" {
			m.handleChannelsBulk(w, r)
			return
		}
		if parts[1] == "export" {
			m.handleChannelsExport(w, r)
			return
		}
		if parts[1] == "import" {
			if len(parts) >= 3 && parts[2] == "preview" {
				m.handleImportPreview(w, r)
			} else {
				m.handleImportExecute(w, r)
			}
			return
		}
		id := parts[1]
		if len(parts) == 2 {
			switch r.Method {
			case http.MethodPut:
				m.handleUpdateChannel(w, r, id)
			case http.MethodDelete:
				m.handleDeleteChannel(w, r, id)
			case http.MethodGet:
				m.mu.Lock()
				ch := m.channelByID(id)
				var out map[string]any
				if ch != nil {
					out = m.channelPublic(ch)
				}
				m.mu.Unlock()
				if out == nil {
					mcWriteInvalidRequest(w)
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"channel": out, "ret": 0})
			default:
				mcWriteInvalidRequest(w)
			}
			return
		}
		sub := parts[2]
		switch sub {
		case "test":
			m.handleChannelTest(w, r, id)
		case "credentials":
			m.handleChannelCredentials(w, r, id)
		case "event-templates":
			m.handleChannelEventTemplates(w, r, id)
		case "recipient-templates":
			m.handleRecipientTemplates(w, r, id, parts[3:])
		case "recipients":
			m.handleChannelRecipients(w, r, id, parts[3:])
		case "recipient-binding":
			m.handleChannelRecipientBinding(w, r, id, parts[3:])
		case "command-replies":
			m.handleChannelCommandReplies(w, r, id)
		default:
			mcWriteInvalidRequest(w)
		}
		return
	case "message-plans":
		m.handleMessagePlans(w, r, parts[1:])
		return
	case "native-templates":
		if len(parts) < 2 {
			mcWriteInvalidRequest(w)
			return
		}
		switch parts[1] {
		case "catalog":
			if r.Method != http.MethodGet {
				mcWriteInvalidRequest(w)
				return
			}
			writeRawJSON(w, http.StatusOK, m.catalogRaw)
		case "effective":
			m.handleNativeEffective(w, r)
		case "diagnostics":
			m.handleNativeDiagnostics(w, r)
		case "preview":
			m.handleNativePreview(w, r, !shared)
		case "trial":
			m.handleNativeTrial(w, r)
		case "command-reply":
			if len(parts) >= 3 && parts[2] == "preview" {
				m.handleNativeCommandReplyPreview(w, r)
			} else {
				m.handleNativeCommandReplyGet(w, r)
			}
		case "test":
			m.handleNativeTest(w, r, !shared)
		case "tests":
			if len(parts) >= 3 {
				m.handleNativeTestsGet(w, r, parts[2])
			} else {
				mcWriteInvalidRequest(w)
			}
		default:
			mcWriteInvalidRequest(w)
		}
		return
	default:
		mcWriteInvalidRequest(w)
	}
}
