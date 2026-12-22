package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// G7 Cron / scheduled task module (behavioral restoration of Lucky 3.10.0)
// ---------------------------------------------------------------------------

type cronLogEntry struct {
	LogContent string `json:"LogContent"`
	LogTime    string `json:"LogTime"`
	ShowTime   bool   `json:"ShowTime"`
	Level      string `json:"Level"`
}

type cronRunProgress struct {
	Stage string `json:"stage"`
}

type cronRunState struct {
	Running           bool             `json:"Running"`
	LastRunAt         int64            `json:"LastRunAt"`
	LastFinishedAt    int64            `json:"LastFinishedAt"`
	LastDurationMs    int64            `json:"LastDurationMs"`
	RunningDurationMs int64            `json:"RunningDurationMs"`
	LastResult        string           `json:"LastResult"`
	LastError         string           `json:"LastError"`
	LastTrigger       string           `json:"LastTrigger"`
	ExecutionProgress cronRunProgress `json:"ExecutionProgress"`
}

type cronJob struct {
	Key     string         `json:"Key"`
	Remark  string         `json:"Remark"`
	Type    string         `json:"Type"`
	Options map[string]any `json:"Options"`
}

type cronItem struct {
	GroupKey          string      `json:"GroupKey"`
	Name              string      `json:"Name"`
	Key               string      `json:"Key"`
	Enable            bool        `json:"Enable"`
	OtherKey          string      `json:"OtherKey"`
	Type              int         `json:"Type"`
	TypeParams        string      `json:"TypeParams"`
	BootEnabled       bool        `json:"BootEnabled,omitempty"`
	LuckyStartEnabled bool        `json:"LuckyStartEnabled,omitempty"`
	BootDelaySeconds  int         `json:"BootDelaySeconds"`
	ExecSecond        int         `json:"ExecSecond"`
	ExecMinute        int         `json:"ExecMinute"`
	ExecHour          int         `json:"ExecHour"`
	Jobs              []cronJob   `json:"Jobs"`
	Parallel          bool        `json:"Parallel"`

	IOTDianDengEnable                          bool   `json:"IOT_DianDeng_Enable"`
	IOTDianDengAUTHKEY                         string `json:"IOT_DianDeng_AUTHKEY"`
	IOTDianDengInsecureSkipVerify              bool   `json:"IOT_DianDeng_InsecureSkipVerify"`
	IOTDianDengBindComponentEnable             bool   `json:"IOT_DianDengBindComponentEnable"`
	IOTDianDengVoiceAssistantTriggerCondition  string `json:"IOT_DianDengVoiceAssistantTriggerCondition"`
	IOTDianDengBindComponent                   string `json:"IOT_DianDengBindComponent"`
	IOTDianDengBindComponentTriggerCondition   string `json:"IOT_DianDengBindComponentTriggerCondition"`
	IOTDianDengBindComponentState              string `json:"IOT_DianDengBindComponentState"`
	IOTDianDengBindComponentType               string `json:"IOT_DianDengBindComponentType"`
	IOTBemfaEnable                             bool   `json:"IOT_Bemfa_Enable"`
	IOTBemfaSecretKey                          string `json:"IOT_Bemfa_SecretKey"`
	IOTBemfaTopic                              string `json:"IOT_Bemfa_Topic"`
	IOTBemfaVoiceAssistantTriggerCondition     string `json:"IOT_BemfaVoiceAssistantTriggerCondition"`
	IOTBemfaInsecureSkipVerify                 bool   `json:"IOT_Bemfa_InsecureSkipVerify"`
	IOTDianDengClientMsg                       string `json:"IOTDianDengClientMsg"`
	IOTBemfaClientMsg                          string `json:"IOTBemfaClientMsg"`
	IOTDianDengOnline                          bool   `json:"IOTDianDengOnline"`
	IOTBemfaOnline                             bool   `json:"IOTBemfaOnline"`
	RunState                                   cronRunState `json:"RunState"`
	NextRunAt                                  int64   `json:"NextRunAt"`

	running   bool  `json:"-"`
	runningAt int64 `json:"-"`
}

type cronGroup struct {
	Key  string `json:"Key"`
	Name string `json:"Name"`
}

type cronManager struct {
	mu          sync.Mutex
	dir         string
	path        string
	items       []*cronItem
	groups      []cronGroup
	collapsed   map[string]bool
	securityCfg map[string]any
	logs        []cronLogEntry
	nextID      int64
	lastFired   map[string]int64
}

const cronMaxLogs = 5000

func cronTypeLabel(t int) string {
	switch t {
	case 0:
		return "ONCE"
	case 1:
		return "EVERY_DAY"
	case 2:
		return "WORKDAYS"
	case 3:
		return "CUSTOM_DAYS"
	case 4:
		return "EVERY_N_SECONDS"
	case 5:
		return "EVERY_N_MINUTES"
	case 6:
		return "EVERY_N_HOURS"
	case 7:
		return "RAW"
	case 8:
		return "MANUAL"
	case 9:
		return "SYSTEM_BOOT"
	case 10:
		return "LUCKY_START"
	}
	return fmt.Sprintf("UNKNOWN(%d)", t)
}

func newCronManager(dataDir string) *cronManager {
	m := &cronManager{
		dir:         dataDir,
		path:        filepath.Join(dataDir, "lucky_cron.lkcf"),
		collapsed:   map[string]bool{},
		securityCfg: map[string]any{"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""},
		lastFired:   map[string]int64{},
	}
	if b, err := os.ReadFile(m.path); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			var wrap struct {
				CronList             []*cronItem   `json:"CronList"`
				CronGroups           []cronGroup   `json:"CronGroups"`
				GroupCollapsedStates map[string]bool `json:"GroupCollapsedStates"`
				SecurityConfig       map[string]any `json:"SecurityConfig"`
			}
			if json.Unmarshal(plain, &wrap) == nil {
				for _, it := range wrap.CronList {
					if it == nil {
						continue
					}
					it.running = false
					it.runningAt = 0
					it.NextRunAt = 0
					it.RunState.Running = false
					it.RunState.RunningDurationMs = 0
					m.items = append(m.items, it)
				}
				if wrap.CronGroups != nil {
					m.groups = append(m.groups, wrap.CronGroups...)
				}
				if wrap.GroupCollapsedStates != nil {
					for k, v := range wrap.GroupCollapsedStates {
						m.collapsed[k] = v
					}
				}
				if wrap.SecurityConfig != nil {
					m.securityCfg = wrap.SecurityConfig
				}
			}
		}
	}
	m.nextID = int64(len(m.items)) + 1
	m.addLogLocked("ServiceStarted [cronTimeCheck]")
	go m.schedulerLoop()
	go m.runStartupTasks()
	return m
}

func (m *cronManager) addLogLocked(content string) {
	m.logs = append([]cronLogEntry{{
		LogContent: content,
		LogTime:    time.Now().Format("2006/01/02 15:04:05"),
		ShowTime:   false,
		Level:      "info",
	}}, m.logs...)
	if len(m.logs) > cronMaxLogs {
		m.logs = m.logs[:cronMaxLogs]
	}
}

func (m *cronManager) saveLocked() error {
	var cronList any
	if len(m.items) > 0 {
		saved := make([]*cronItem, 0, len(m.items))
		for _, it := range m.items {
			cp := *it
			cp.NextRunAt = 0
			cp.running = false
			cp.runningAt = 0
			cp.RunState.Running = false
			cp.RunState.RunningDurationMs = 0
			saved = append(saved, &cp)
		}
		cronList = saved
	}
	var cronGroups any
	if len(m.groups) > 0 {
		cronGroups = m.groups
	}
	var collapsed any
	if len(m.collapsed) > 0 {
		collapsed = m.collapsed
	}
	wrap := map[string]any{
		"CronList":             cronList,
		"CronGroups":           cronGroups,
		"ConVer":               2,
		"GroupCollapsedStates": collapsed,
		"SecurityConfig":       m.securityCfg,
	}
	b, _ := json.MarshalIndent(wrap, "", "  ")
	return writeLKCFFile(m.path, append(b, '\n'))
}

// ---------------------------------------------------------------------------
// Cron expression parser (robfig/cron compatible 5/6-field parser subset)
// ---------------------------------------------------------------------------

type cronSchedule struct {
	second, minute, hour, dom, month, dow uint64
	domStar, dowStar                      bool
}

const cronStarBit = uint64(1) << 63

func cronParseInt(s string, names map[string]int) (int, error) {
	if names != nil {
		if v, ok := names[strings.ToLower(s)]; ok {
			return v, nil
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("failed to parse int from %s: %v", s, err)
	}
	return n, nil
}

func cronParseField(field string, min, max int, names map[string]int) (uint64, bool, error) {
	if field == "*" || field == "?" {
		var bits uint64
		for i := min; i <= max; i++ {
			bits |= 1 << uint(i)
		}
		return bits, true, nil
	}
	var bits uint64
	isStar := false
	for _, part := range strings.Split(field, ",") {
		if part == "" {
			return 0, false, fmt.Errorf("empty field part")
		}
		step := 1
		if idx := strings.Index(part, "/"); idx >= 0 {
			s := part[idx+1:]
			n, err := strconv.Atoi(s)
			if err != nil || n <= 0 {
				return 0, false, fmt.Errorf("failed to parse int from %s: %v", s, err)
			}
			step = n
			part = part[:idx]
			if part == "*" || part == "?" {
				isStar = true
			}
		}
		var lo, hi int
		switch {
		case part == "*" || part == "?":
			lo, hi = min, max
		case strings.Contains(part, "-"):
			seg := strings.SplitN(part, "-", 2)
			a, err := cronParseInt(seg[0], names)
			if err != nil {
				return 0, false, err
			}
			b, err := cronParseInt(seg[1], names)
			if err != nil {
				return 0, false, err
			}
			lo, hi = a, b
			if lo < min || hi > max || lo > hi {
				return 0, false, fmt.Errorf("beginning of range (%d) beyond end of range (%d): %s", lo, hi, part)
			}
		default:
			n, err := cronParseInt(part, names)
			if err != nil {
				return 0, false, err
			}
			if n < min || n > max {
				return 0, false, fmt.Errorf("value %d out of range [%d, %d]", n, min, max)
			}
			lo = n
			if step > 1 {
				hi = max
			} else {
				hi = n
			}
		}
		for v := lo; v <= hi; v += step {
			bits |= 1 << uint(v)
		}
	}
	return bits, isStar, nil
}

var cronMonthNames = map[string]int{
	"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
	"jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

var cronDowNames = map[string]int{
	"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6,
}

func parseCronExpression(spec string) (*cronSchedule, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("empty spec string")
	}
	fields := strings.Fields(spec)
	if len(fields) != 5 && len(fields) != 6 {
		return nil, fmt.Errorf("expected 5 to 6 fields, found %d: [%s]", len(fields), strings.Join(fields, " "))
	}
	withSeconds := len(fields) == 6
	if !withSeconds {
		fields = append([]string{"0"}, fields...)
	}
	sc := &cronSchedule{}
	var err error
	var star bool
	if sc.second, _, err = cronParseField(fields[0], 0, 59, nil); err != nil {
		return nil, err
	}
	if sc.minute, _, err = cronParseField(fields[1], 0, 59, nil); err != nil {
		return nil, err
	}
	if sc.hour, _, err = cronParseField(fields[2], 0, 23, nil); err != nil {
		return nil, err
	}
	if sc.dom, star, err = cronParseField(fields[3], 1, 31, nil); err != nil {
		return nil, err
	}
	sc.domStar = star || fields[3] == "?"
	if sc.month, _, err = cronParseField(fields[4], 1, 12, cronMonthNames); err != nil {
		return nil, err
	}
	if sc.dow, star, err = cronParseField(fields[5], 0, 7, cronDowNames); err != nil {
		return nil, err
	}
	// normalize DOW 7 -> 0
	if sc.dow&(1<<7) != 0 {
		sc.dow |= 1
		sc.dow &^= 1 << 7
	}
	sc.dowStar = star || fields[5] == "?"
	return sc, nil
}

func (sc *cronSchedule) dayMatches(t time.Time) bool {
	domOK := sc.dom&(1<<uint(t.Day())) != 0
	dowOK := sc.dow&(1<<uint(t.Weekday())) != 0
	if sc.domStar && sc.dowStar {
		return true
	}
	if sc.domStar {
		return dowOK
	}
	if sc.dowStar {
		return domOK
	}
	return domOK || dowOK
}

func (sc *cronSchedule) next(after time.Time) time.Time {
	base := after.Truncate(time.Second).Add(time.Second)
	dayStart := time.Date(base.Year(), base.Month(), base.Day(), 0, 0, 0, 0, base.Location())
	for d := 0; d < 366*5; d++ {
		day := dayStart.AddDate(0, 0, d)
		if sc.month&(1<<uint(day.Month())) == 0 {
			continue
		}
		if !sc.dayMatches(day) {
			continue
		}
		for h := 0; h < 24; h++ {
			if sc.hour&(1<<uint(h)) == 0 {
				continue
			}
			for m := 0; m < 60; m++ {
				if sc.minute&(1<<uint(m)) == 0 {
					continue
				}
				for s := 0; s < 60; s++ {
					if sc.second&(1<<uint(s)) == 0 {
						continue
					}
					cand := day.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute + time.Duration(s)*time.Second)
					if !cand.Before(base) {
						return cand
					}
				}
			}
		}
	}
	return time.Time{}
}

func cronExpressionFor(it *cronItem, now time.Time) (string, error) {
	sec := it.ExecSecond
	min := it.ExecMinute
	hour := it.ExecHour
	params := strings.TrimSpace(it.TypeParams)
	switch it.Type {
	case 0: // ONCE
		return fmt.Sprintf("%d %d %d %d %d *", sec, min, hour, now.Day(), int(now.Month())), nil
	case 1: // EVERY_DAY
		return fmt.Sprintf("%d %d %d * * *", sec, min, hour), nil
	case 2: // WORKDAYS
		return fmt.Sprintf("%d %d %d * * 1-5", sec, min, hour), nil
	case 3: // CUSTOM_DAYS
		days := params
		if days == "" {
			days = "*"
		}
		return fmt.Sprintf("%d %d %d * * %s", sec, min, hour, days), nil
	case 4: // EVERY_N_SECONDS
		n := 1
		if v, err := strconv.Atoi(params); err == nil && v > 0 {
			n = v
		}
		return fmt.Sprintf("*/%d * * * * *", n), nil
	case 5: // EVERY_N_MINUTES
		n := 1
		if v, err := strconv.Atoi(params); err == nil && v > 0 {
			n = v
		}
		return fmt.Sprintf("0 */%d * * * *", n), nil
	case 6: // EVERY_N_HOURS
		n := 1
		if v, err := strconv.Atoi(params); err == nil && v > 0 {
			n = v
		}
		return fmt.Sprintf("0 0 */%d * * *", n), nil
	case 7: // RAW
		return params, nil
	case 8, 9, 10:
		return "", nil
	default:
		return "", fmt.Errorf("unsupported cron type %d", it.Type)
	}
}

func (m *cronManager) itemNextRun(it *cronItem, now time.Time) int64 {
	if !it.Enable || it.Type < 0 || it.Type > 7 {
		return 0
	}
	expr, err := cronExpressionFor(it, now)
	if err != nil {
		return 0
	}
	sc, err := parseCronExpression(expr)
	if err != nil {
		return 0
	}
	next := sc.next(now)
	if next.IsZero() {
		return 0
	}
	return next.UnixMilli()
}

// ---------------------------------------------------------------------------
// API handlers
// ---------------------------------------------------------------------------

func (m *cronManager) handle(w http.ResponseWriter, r *http.Request, p string) {
	switch p {
	case "/api/cron/list":
		switch r.Method {
		case http.MethodGet:
			m.handleList(w, r)
		case http.MethodPost:
			m.handleAdd(w, r)
		case http.MethodPut:
			m.handleUpdate(w, r)
		case http.MethodDelete:
			m.handleDelete(w, r)
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
	case "/api/cron/dojobs":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleDoJobs(w, r)
	case "/api/cron/enable":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleEnable(w, r)
	case "/api/cron/expressioncheck":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		expr := r.URL.Query().Get("expression")
		if _, err := parseCronExpression(expr); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0})
	case "/api/cron/logs":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleLogs(w, r)
	case "/api/cron/boot-status":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0, "status": map[string]any{"available": true, "reason": "ready"}})
	case "/api/cron/odhcpdclients":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleOdhcpdClients(w, r)
	case "/api/cron/groups":
		switch r.Method {
		case http.MethodGet:
			m.mu.Lock()
			list := make([]cronGroup, 0, len(m.groups))
			list = append(list, m.groups...)
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"list": list, "ret": 0})
		case http.MethodPost:
			m.handleGroupAdd(w, r)
		case http.MethodPut:
			m.handleGroupUpdate(w, r)
		case http.MethodDelete:
			m.handleGroupDelete(w, r)
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
	case "/api/cron/groups/taskcount":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		gk := r.URL.Query().Get("groupKey")
		if gk == "default" {
			gk = ""
		}
		m.mu.Lock()
		count := 0
		for _, it := range m.items {
			k := it.GroupKey
			if k == "default" {
				k = ""
			}
			if k == gk {
				count++
			}
		}
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"count": count, "ret": 0})
	case "/api/cron/groups/orderadjustment":
		if r.Method != http.MethodPut {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleGroupOrder(w, r)
	case "/api/cron/groups/collapsed":
		if r.Method != http.MethodPut {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleGroupCollapsed(w, r)
	case "/api/cron/groups/collapsed/states":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.mu.Lock()
		states := map[string]bool{}
		for k, v := range m.collapsed {
			states[k] = v
		}
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0, "states": states})
	case "/api/cron/taskgrouporderupdate":
		if r.Method != http.MethodPut {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleTaskGroupOrderUpdate(w, r)
	case "/api/cron/taskorderadjustment":
		if r.Method != http.MethodPut {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleTaskOrderAdjustment(w, r)
	case "/api/cron/jobs/trigger":
		if r.Method != http.MethodPost {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleJobsTrigger(w, r)
	case "/api/cron/group-operation-catalog":
		if r.Method != http.MethodPost {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleGroupOperationCatalog(w, r)
	case "/api/cron/ipv6-selection-test":
		if r.Method != http.MethodPost {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		m.handleIPv6SelectionTest(w, r)
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func (m *cronManager) listItemLocked(it *cronItem, now time.Time) *cronItem {
	out := *it
	if out.running {
		out.RunState.Running = true
		out.RunState.RunningDurationMs = now.UnixMilli() - out.runningAt
	} else {
		out.RunState.Running = false
		out.RunState.RunningDurationMs = 0
	}
	out.NextRunAt = m.itemNextRun(it, now)
	if out.Jobs == nil {
		out.Jobs = []cronJob{}
	}
	return &out
}

func (m *cronManager) handleList(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	var list any
	if len(m.items) > 0 {
		now := time.Now()
		items := make([]*cronItem, 0, len(m.items))
		for _, it := range m.items {
			items = append(items, m.listItemLocked(it, now))
		}
		list = items
	}
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"list": list, "ret": 0, "supportsLuckyStart": true})
}

func cronNormalizeJobOptions(jobType string, opts map[string]any) map[string]any {
	if opts == nil {
		opts = map[string]any{}
	}
	out := map[string]any{}
	switch jobType {
	case "shell_option":
		content := ""
		if v, ok := opts["shell_content"]; ok {
			if s, ok := v.(string); ok {
				content = s
			}
		}
		out["shell_content"] = content
		if v, ok := opts["shell_timeout_seconds"]; ok {
			out["shell_timeout_seconds"] = v
		} else {
			out["shell_timeout_seconds"] = 600
		}
	case "sleep_option":
		if v, ok := opts["sleep_milliseconds"]; ok {
			out["sleep_milliseconds"] = v
		} else {
			out["sleep_milliseconds"] = 1000
		}
	case "callweb_option":
		keys := []string{
			"CallWebHeader", "CallWebInsecureSkipVerify", "CallWebMethod", "CallWebNetwork",
			"CallWebProxy", "CallWebRequestBody", "CallWebResponseOutput", "CallWebSuccessContent",
			"CallWebTimeout", "CallWebURL", "DisableCallbackSuccessContentCheck",
			"ProxyAddr", "ProxyPassword", "ProxyUser",
		}
		for _, k := range keys {
			out[k] = nil
		}
		for _, k := range keys {
			if v, ok := opts[k]; ok {
				out[k] = v
			}
		}
		if s, ok := out["CallWebMethod"].(string); !ok || s == "" {
			out["CallWebMethod"] = "get"
		}
		if out["CallWebURL"] == nil {
			out["CallWebURL"] = ""
		}
	default:
		for k, v := range opts {
			out[k] = v
		}
	}
	return out
}

func cronPrepareItem(in *cronItem, old *cronItem) *cronItem {
	it := *in
	if old != nil {
		it.Key = old.Key
		it.RunState = old.RunState
		it.running = old.running
		it.runningAt = old.runningAt
	}
	if it.Key == "" {
		it.Key = storageRandomKey(16)
	}
	if it.BootDelaySeconds == 0 && old == nil && in.BootDelaySeconds == 0 {
		// keep 0 if the client explicitly sent 0; only default when absent is handled by caller
	}
	if it.Jobs == nil {
		it.Jobs = []cronJob{}
	}
	for i := range it.Jobs {
		if it.Jobs[i].Key == "" {
			it.Jobs[i].Key = cronUUID()
		}
		it.Jobs[i].Options = cronNormalizeJobOptions(it.Jobs[i].Type, it.Jobs[i].Options)
	}
	if it.RunState.ExecutionProgress.Stage == "" {
		it.RunState.ExecutionProgress.Stage = ""
	}
	if it.RunState.Running {
		it.RunState.Running = false
	}
	return &it
}

func cronValidateItem(it *cronItem) (string, int) {
	if it.Type < 0 || it.Type > 10 {
		return "不支持的计划任务执行类型", 4
	}
	if it.Type >= 0 && it.Type <= 7 {
		expr, err := cronExpressionFor(it, time.Now())
		if err != nil {
			return fmt.Sprintf("CronExpressionGenerationError %s", err.Error()), 4
		}
		if _, err := parseCronExpression(expr); err != nil {
			return fmt.Sprintf("CronExpressionGenerationError %s", err.Error()), 4
		}
	}
	return "", 0
}

func cronDecodeItem(r *http.Request) (*cronItem, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var it cronItem
	if err := json.Unmarshal(body, &it); err != nil {
		return nil, err
	}
	// Detect whether BootDelaySeconds was absent and apply the official default 30.
	var raw map[string]any
	if json.Unmarshal(body, &raw) == nil {
		if _, ok := raw["BootDelaySeconds"]; !ok {
			it.BootDelaySeconds = 30
		}
		if _, ok := raw["Parallel"]; !ok {
			it.Parallel = true
		}
	}
	return &it, nil
}

func (m *cronManager) handleAdd(w http.ResponseWriter, r *http.Request) {
	it, err := cronDecodeItem(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	if msg, code := cronValidateItem(it); code != 0 {
		writeJSON(w, 200, map[string]any{"msg": msg, "ret": code})
		return
	}
	prepared := cronPrepareItem(it, nil)
	m.mu.Lock()
	m.nextID++
	id := m.nextID
	m.items = append(m.items, prepared)
	expr, _ := cronExpressionFor(prepared, time.Now())
	if expr != "" {
		m.addLogLocked(fmt.Sprintf("添加计划任务 %s [%s]，ID：%d", prepared.Name, expr, id))
	} else {
		m.addLogLocked(fmt.Sprintf("添加计划任务 %s，ID：%d", prepared.Name, id))
	}
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *cronManager) handleUpdate(w http.ResponseWriter, r *http.Request) {
	in, err := cronDecodeItem(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	m.mu.Lock()
	idx := -1
	for i, it := range m.items {
		if it.Key == in.Key {
			idx = i
			break
		}
	}
	if idx < 0 {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + in.Key, "ret": 4})
		return
	}
	old := m.items[idx]
	if msg, code := cronValidateItem(in); code != 0 {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": msg, "ret": code})
		return
	}
	prepared := cronPrepareItem(in, old)
	// preserve group if client sent empty GroupKey for an existing grouped task? Official keeps provided value.
	if in.GroupKey == "" {
		prepared.GroupKey = ""
	}
	m.items[idx] = prepared
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *cronManager) handleDelete(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	m.mu.Lock()
	for i, it := range m.items {
		if it.Key == key {
			m.addLogLocked(fmt.Sprintf("移除计划任务 %s", it.Name))
			m.items = append(m.items[:i], m.items[i+1:]...)
			break
		}
	}
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *cronManager) handleEnable(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	enable := strings.EqualFold(r.URL.Query().Get("enable"), "true") || r.URL.Query().Get("enable") == "1"
	m.mu.Lock()
	found := false
	for _, it := range m.items {
		if it.Key == key {
			it.Enable = enable
			found = true
			break
		}
	}
	if found {
		_ = m.saveLocked()
	}
	m.mu.Unlock()
	if !found {
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *cronManager) handleDoJobs(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	if _, ok := m.startTask(key, "manual", -1, "手动触发计划任务 %s"); !ok {
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *cronManager) handleJobsTrigger(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	cronKey := stringField(body, "cronKey")
	if cronKey == "" {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError Key: 'CronJobTriggerRequest.CronKey' Error:Field validation for 'CronKey' failed on the 'required' tag", "ret": 1})
		return
	}
	jobIndex := numField(body, "jobIndex", -1)
	m.mu.Lock()
	it := m.findLocked(cronKey)
	if it == nil {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + cronKey, "ret": 2})
		return
	}
	nJobs := len(it.Jobs)
	m.mu.Unlock()
	if jobIndex < -1 || jobIndex >= nJobs {
		writeJSON(w, 200, map[string]any{"msg": "InvalidJobIndex", "ret": 4})
		return
	}
	if _, ok := m.startTask(cronKey, "manual", jobIndex, "手动触发计划任务 %s"); !ok {
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + cronKey, "ret": 2})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *cronManager) findLocked(key string) *cronItem {
	for _, it := range m.items {
		if it.Key == key {
			return it
		}
	}
	return nil
}

func (m *cronManager) handleLogs(w http.ResponseWriter, r *http.Request) {
	page := numField(map[string]any{"v": r.URL.Query().Get("page")}, "v", 1)
	if page < 1 {
		page = 1
	}
	pageSize := numField(map[string]any{"v": r.URL.Query().Get("pageSize")}, "v", 20)
	if pageSize < 1 {
		pageSize = 20
	}
	m.mu.Lock()
	total := len(m.logs)
	var pageLogs any
	start := (page - 1) * pageSize
	if start < total && start >= 0 {
		end := start + pageSize
		if end > total {
			end = total
		}
		if end > start {
			pageLogs = m.logs[start:end]
		}
	}
	m.mu.Unlock()
	loaded := page * pageSize
	if loaded > total {
		loaded = total
	}
	hasMore := page*pageSize < total
	writeJSON(w, 200, map[string]any{
		"hasMore":     hasMore,
		"loadedCount": loaded,
		"logs":        pageLogs,
		"msg":         "",
		"page":        page,
		"pageSize":    pageSize,
		"partial":     false,
		"ret":         0,
		"total":       total,
		"totalExact":  true,
	})
}

func (m *cronManager) handleOdhcpdClients(w http.ResponseWriter, r *http.Request) {
	for _, p := range []string{"/tmp/odhcpd.leases", "/tmp/hosts/odhcpd"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			writeJSON(w, 200, map[string]any{"clients": []any{}, "path": p, "ret": 0})
			return
		}
	}
	writeJSON(w, 200, map[string]any{
		"msg":  "DHCPv6 lease file not found (checked /tmp/odhcpd.leases, /tmp/hosts/odhcpd)",
		"path": "",
		"ret":  1,
	})
}

func (m *cronManager) handleGroupAdd(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	name := strings.TrimSpace(stringField(body, "Name"))
	if name == "" {
		writeJSON(w, 200, map[string]any{"msg": "GroupNameCannotBeEmpty", "ret": 2})
		return
	}
	m.mu.Lock()
	for _, g := range m.groups {
		if g.Name == name {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "GroupNameAlreadyExists", "ret": 3})
			return
		}
	}
	g := cronGroup{Key: storageRandomKey(16), Name: name}
	m.groups = append(m.groups, g)
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"key": g.Key, "ret": 0})
}

func (m *cronManager) handleGroupUpdate(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	key := stringField(body, "Key")
	name := strings.TrimSpace(stringField(body, "Name"))
	m.mu.Lock()
	idx := -1
	for i, g := range m.groups {
		if g.Key == key {
			idx = i
			break
		}
	}
	if idx < 0 {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "GroupNotFound", "ret": 4})
		return
	}
	if name == "" {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "GroupNameCannotBeEmpty", "ret": 2})
		return
	}
	for i, g := range m.groups {
		if i != idx && g.Name == name {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "GroupNameAlreadyExists", "ret": 3})
			return
		}
	}
	m.groups[idx].Name = name
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *cronManager) handleGroupDelete(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	m.mu.Lock()
	idx := -1
	for i, g := range m.groups {
		if g.Key == key {
			idx = i
			break
		}
	}
	if idx < 0 {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "GroupNotFound", "ret": 2})
		return
	}
	m.groups = append(m.groups[:idx], m.groups[idx+1:]...)
	for _, it := range m.items {
		if it.GroupKey == key {
			it.GroupKey = "default"
		}
	}
	delete(m.collapsed, key)
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func cronReadStringArray(r *http.Request) ([]string, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (m *cronManager) handleGroupOrder(w http.ResponseWriter, r *http.Request) {
	list, err := cronReadStringArray(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	m.mu.Lock()
	if len(list) != len(m.groups) {
		msg := fmt.Sprintf("IllegalOperation 002 [%d:%d]", len(m.groups), len(list))
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": msg, "ret": 2})
		return
	}
	byKey := map[string]cronGroup{}
	for _, g := range m.groups {
		byKey[g.Key] = g
	}
	seen := map[string]bool{}
	newGroups := make([]cronGroup, 0, len(list))
	for _, k := range list {
		g, ok := byKey[k]
		if !ok {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + k, "ret": 2})
			return
		}
		if seen[k] {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "DuplicateGroupKey " + k, "ret": 2})
			return
		}
		seen[k] = true
		newGroups = append(newGroups, g)
	}
	m.groups = newGroups
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *cronManager) handleGroupCollapsed(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	key := stringField(body, "key")
	collapsed := boolField(body, "collapsed")
	m.mu.Lock()
	found := false
	for _, g := range m.groups {
		if g.Key == key {
			found = true
			break
		}
	}
	if key == "default" || key == "" {
		found = true
	}
	if !found {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "GroupNotFound", "ret": 2})
		return
	}
	if collapsed {
		m.collapsed[key] = true
	} else {
		delete(m.collapsed, key)
	}
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

type cronTaskGroupOrderRequest struct {
	TasksMap  map[string]string `json:"tasksMap"`
	OrderList []string          `json:"orderList"`
}

func (m *cronManager) handleTaskGroupOrderUpdate(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	var req cronTaskGroupOrderRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeJSON(w, 400, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	m.mu.Lock()
	total := len(m.items)
	if len(req.OrderList) != total {
		msg := fmt.Sprintf("IllegalOperation 002 [%d:%d]", total, len(req.OrderList))
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": msg, "ret": 2})
		return
	}
	byKey := map[string]*cronItem{}
	for _, it := range m.items {
		byKey[it.Key] = it
	}
	for k := range req.TasksMap {
		if _, ok := byKey[k]; !ok {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + k, "ret": 2})
			return
		}
	}
	seen := map[string]bool{}
	newItems := make([]*cronItem, 0, total)
	for _, k := range req.OrderList {
		it, ok := byKey[k]
		if !ok {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + k, "ret": 2})
			return
		}
		if seen[k] {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "IllegalOperation duplicate key " + k, "ret": 2})
			return
		}
		seen[k] = true
		newItems = append(newItems, it)
	}
	for k, gk := range req.TasksMap {
		byKey[k].GroupKey = gk
	}
	m.items = newItems
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *cronManager) handleTaskOrderAdjustment(w http.ResponseWriter, r *http.Request) {
	list, err := cronReadStringArray(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	m.mu.Lock()
	if len(list) != len(m.items) {
		msg := fmt.Sprintf("IllegalOperation 002 [%d:%d]", len(m.items), len(list))
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": msg, "ret": 2})
		return
	}
	byKey := map[string]*cronItem{}
	for _, it := range m.items {
		byKey[it.Key] = it
	}
	newItems := make([]*cronItem, 0, len(list))
	seen := map[string]bool{}
	for _, k := range list {
		it, ok := byKey[k]
		if !ok {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + k, "ret": 2})
			return
		}
		if seen[k] {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "IllegalOperation duplicate key " + k, "ret": 2})
			return
		}
		seen[k] = true
		newItems = append(newItems, it)
	}
	m.items = newItems
	_ = m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *cronManager) handleGroupOperationCatalog(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	typ := stringField(body, "type")
	module, kind := "", ""
	switch typ {
	case "wol_option":
		module, kind = "wol", "device"
	case "portforward_option":
		module, kind = "portforward", "rule"
	case "stun_option":
		module, kind = "stun", "rule"
	case "web_option":
		module, kind = "webservice", "subrule"
	case "cloudflared_option", "frp_option":
		writeJSON(w, 200, map[string]any{"msg": "分组目录不可用：GroupCatalogUnavailable", "ret": 1})
		return
	case "docker_option":
		writeJSON(w, 200, map[string]any{"msg": "分组目录不可用：ModuleNotFoundForControl : docker", "ret": 1})
		return
	default:
		writeJSON(w, 200, map[string]any{"msg": "分组操作配置无效", "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{
		"catalog": map[string]any{
			"groups":  []any{map[string]any{"module": module, "id": "default", "name": "", "kind": kind}},
			"members": []any{},
		},
		"ret": 0,
	})
}

func (m *cronManager) handleIPv6SelectionTest(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "RequestParsingError " + err.Error(), "ret": 1})
		return
	}
	ifname := stringField(body, "interface")
	invalid := map[string]any{
		"data": map[string]any{"ip": "", "addresses": []any{}},
		"msg":  "route ip+net: invalid network interface name",
		"ret":  1,
	}
	if ifname == "" {
		writeJSON(w, 200, invalid)
		return
	}
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		writeJSON(w, 200, invalid)
		return
	}
	addrs, _ := iface.Addrs()
	addresses := []any{}
	selected := ""
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.To4() != nil {
			continue
		}
		ip = ip.To16()
		if ip == nil {
			continue
		}
		reason := ""
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() {
			reason = "notPublic"
		} else if !ip.IsGlobalUnicast() {
			reason = "notPublic"
		}
		entry := map[string]any{
			"ip":                ip.String(),
			"state":             "preferred",
			"temporary":         false,
			"preferredLifetime": uint32(4294967295),
			"validLifetime":     uint32(4294967295),
			"reason":            reason,
			"probe":             "",
		}
		addresses = append(addresses, entry)
		if reason == "" && selected == "" && !ip.IsUnspecified() {
			selected = ip.String()
		}
	}
	data := map[string]any{"ip": selected, "addresses": addresses}
	if selected == "" {
		writeJSON(w, 200, map[string]any{
			"data": data,
			"msg":  "no preferred public IPv6 address matches the selection",
			"ret":  1,
		})
		return
	}
	writeJSON(w, 200, map[string]any{"data": data, "ret": 0})
}

// ---------------------------------------------------------------------------
// Execution engine
// ---------------------------------------------------------------------------

func cronUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func cronJobName(j cronJob) string {
	if strings.TrimSpace(j.Remark) != "" {
		return j.Remark
	}
	if j.Type != "" {
		return j.Type
	}
	return "子任务"
}

func cronShellJob(opts map[string]any) (string, string) {
	content := stringField(opts, "shell_content")
	timeoutSec := 600
	if v, ok := opts["shell_timeout_seconds"]; ok {
		switch n := v.(type) {
		case float64:
			if n >= 1 && n <= 86400 {
				timeoutSec = int(n)
			}
		case int:
			if n >= 1 && n <= 86400 {
				timeoutSec = n
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", content)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return "", "context deadline exceeded"
		}
		msg := err.Error()
		if s := strings.TrimSpace(stderr.String()); s != "" {
			msg = msg + ": " + s
		}
		return "", msg
	}
	return strings.TrimSpace(stdout.String()), ""
}

func cronSleepJob(opts map[string]any) {
	ms := 1000
	if v, ok := opts["sleep_milliseconds"]; ok {
		switch n := v.(type) {
		case float64:
			ms = int(n)
		case int:
			ms = n
		case string:
			if i, err := strconv.Atoi(n); err == nil {
				ms = i
			}
		}
	}
	if ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
}

func cronWebJob(opts map[string]any) (string, string) {
	rawURL := stringField(opts, "CallWebURL")
	if rawURL == "" {
		return "", "callWeb [] error:UrlEmpty"
	}
	method := strings.ToUpper(stringField(opts, "CallWebMethod"))
	if method == "" {
		method = "GET"
	}
	timeout := 10 * time.Second
	if v, ok := opts["CallWebTimeout"]; ok {
		if f, ok := v.(float64); ok && f > 0 {
			timeout = time.Duration(f * float64(time.Second))
		}
	}
	var bodyReader io.Reader
	if v, ok := opts["CallWebRequestBody"]; ok && v != nil {
		switch b := v.(type) {
		case string:
			if b != "" {
				bodyReader = strings.NewReader(b)
			}
		default:
			if jb, err := json.Marshal(b); err == nil {
				bodyReader = bytes.NewReader(jb)
			}
		}
	}
	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		return "", fmt.Sprintf("callWeb [] error:NetworkCallApiFailure %v", err)
	}
	if v, ok := opts["CallWebHeader"]; ok && v != nil {
		switch h := v.(type) {
		case map[string]any:
			for k, val := range h {
				if s, ok := val.(string); ok {
					req.Header.Set(k, s)
				} else {
					req.Header.Set(k, fmt.Sprint(val))
				}
			}
		case []any:
			for _, item := range h {
				if m, ok := item.(map[string]any); ok {
					k := stringField(m, "Key")
					if k == "" {
						k = stringField(m, "Name")
					}
					val := stringField(m, "Value")
					if k != "" {
						req.Header.Set(k, val)
					}
				}
			}
		}
	}
	transport := &http.Transport{}
	if b, ok := opts["CallWebInsecureSkipVerify"].(bool); ok && b {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	if ps := stringField(opts, "ProxyAddr"); ps != "" {
		if pu, err := url.Parse(ps); err == nil {
			user := stringField(opts, "ProxyUser")
			pass := stringField(opts, "ProxyPassword")
			if user != "" || pass != "" {
				pu.User = url.UserPassword(user, pass)
			}
			transport.Proxy = http.ProxyURL(pu)
		}
	} else if ps := stringField(opts, "CallWebProxy"); ps != "" {
		if pu, err := url.Parse(ps); err == nil {
			transport.Proxy = http.ProxyURL(pu)
		}
	}
	client := &http.Client{Timeout: timeout, Transport: transport}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Sprintf("callWeb [] error:NetworkCallApiFailure %v", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Sprintf("callWeb [] error:HttpStatusCode %d", resp.StatusCode)
	}
	if sc := stringField(opts, "CallWebSuccessContent"); sc != "" {
		disable, _ := opts["DisableCallbackSuccessContentCheck"].(bool)
		if !disable && !strings.Contains(string(respBody), sc) {
			return "", "callWeb [] error:CallWebSuccessContentCheckFailed"
		}
	}
	if out, _ := opts["CallWebResponseOutput"].(bool); out {
		return strings.TrimSpace(string(respBody)), ""
	}
	return "", ""
}

// runJob executes one sub job. It returns the output text (for optional
// logging) and a non-empty error string on failure.
func (m *cronManager) runJob(taskName string, j cronJob) (string, string) {
	switch j.Type {
	case "shell_option":
		out, errStr := cronShellJob(j.Options)
		if errStr != "" {
			return "", errStr
		}
		m.mu.Lock()
		m.addLogLocked(fmt.Sprintf("计划任务 %s 的脚本输出：%s", taskName, out))
		m.mu.Unlock()
		return out, ""
	case "sleep_option":
		cronSleepJob(j.Options)
		return "", ""
	case "callweb_option":
		out, errStr := cronWebJob(j.Options)
		if errStr != "" {
			return "", errStr
		}
		if out != "" {
			m.mu.Lock()
			m.addLogLocked(fmt.Sprintf("计划任务 %s 的子任务 %s 输出：%s", taskName, cronJobName(j), out))
			m.mu.Unlock()
		}
		return out, ""
	default:
		return "", fmt.Sprintf("unsupported job type %s", j.Type)
	}
}

func (m *cronManager) jobFailure(taskName string, j cronJob, errStr string) {
	m.mu.Lock()
	m.addLogLocked(fmt.Sprintf("计划任务 %s 的子任务 %s 执行失败：%s", taskName, cronJobName(j), errStr))
	m.mu.Unlock()
}

// startTask launches a task execution. trigger is "manual", "schedule", "boot"
// or "lucky_start". jobIndex >= 0 executes only that single sub job.
func (m *cronManager) startTask(key, trigger string, jobIndex int, triggerLogFmt string) (*cronItem, bool) {
	m.mu.Lock()
	it := m.findLocked(key)
	if it == nil {
		m.mu.Unlock()
		return nil, false
	}
	if it.running {
		m.mu.Unlock()
		return it, true
	}
	snapshot := *it
	snapshot.Jobs = append([]cronJob(nil), it.Jobs...)
	nowMs := time.Now().UnixMilli()
	it.running = true
	it.runningAt = nowMs
	it.RunState.LastRunAt = nowMs
	it.RunState.LastTrigger = trigger
	it.RunState.Running = true
	m.mu.Unlock()

	go m.executeTask(key, &snapshot, trigger, jobIndex, triggerLogFmt)
	return &snapshot, true
}

func (m *cronManager) executeTask(key string, snapshot *cronItem, trigger string, jobIndex int, triggerLogFmt string) {
	start := time.Now()
	startMs := start.UnixMilli()
	m.mu.Lock()
	if trigger == "schedule" {
		expr, _ := cronExpressionFor(snapshot, start)
		m.addLogLocked(fmt.Sprintf("计划任务 %s 按计划触发 [%s]", snapshot.Name, expr))
	} else if trigger == "boot" || trigger == "lucky_start" {
		m.addLogLocked(fmt.Sprintf("计划任务 %s 开机触发", snapshot.Name))
	} else if jobIndex >= 0 && jobIndex < len(snapshot.Jobs) {
		m.addLogLocked(fmt.Sprintf("手动触发计划任务 %s 的第 %d 个子任务", snapshot.Name, jobIndex+1))
	} else {
		m.addLogLocked(fmt.Sprintf("手动触发计划任务 %s", snapshot.Name))
	}
	m.mu.Unlock()

	jobs := snapshot.Jobs
	runAll := true
	if jobIndex >= 0 {
		runAll = false
		if jobIndex < len(jobs) {
			jobs = []cronJob{jobs[jobIndex]}
		} else {
			jobs = nil
		}
	}

	errs := []string{}
	if runAll && snapshot.Parallel && len(jobs) > 1 {
		var wg sync.WaitGroup
		errSlots := make([]string, len(jobs))
		for i, j := range jobs {
			wg.Add(1)
			go func(idx int, job cronJob) {
				defer wg.Done()
				_, errStr := m.runJob(snapshot.Name, job)
				if errStr != "" {
					m.jobFailure(snapshot.Name, job, errStr)
					errSlots[idx] = errStr
				}
			}(i, j)
		}
		wg.Wait()
		for _, e := range errSlots {
			if e != "" {
				errs = append(errs, e)
			}
		}
	} else {
		for _, j := range jobs {
			_, errStr := m.runJob(snapshot.Name, j)
			if errStr != "" {
				m.jobFailure(snapshot.Name, j, errStr)
				errs = append(errs, errStr)
				if runAll && !snapshot.Parallel {
					break
				}
			}
		}
	}

	end := time.Now()
	elapsed := end.Sub(start).Seconds()
	result := "success"
	errStr := ""
	if len(errs) > 0 {
		result = "failed"
		errStr = strings.Join(errs, "; ")
	}
	m.mu.Lock()
	if len(errs) > 0 {
		m.addLogLocked(fmt.Sprintf("任务 %s 执行失败，耗时 %.1f 秒：%s", snapshot.Name, elapsed, errStr))
	} else {
		m.addLogLocked(fmt.Sprintf("任务 %s 执行完成，耗时 %.1f 秒", snapshot.Name, elapsed))
	}
	it := m.findLocked(key)
	if it != nil {
		it.running = false
		it.runningAt = 0
		it.RunState.Running = false
		it.RunState.RunningDurationMs = 0
		it.RunState.LastRunAt = startMs
		it.RunState.LastFinishedAt = end.UnixMilli()
		it.RunState.LastDurationMs = end.UnixMilli() - startMs
		it.RunState.LastResult = result
		it.RunState.LastError = errStr
		it.RunState.LastTrigger = trigger
		it.RunState.ExecutionProgress.Stage = ""
		if trigger == "schedule" && it.Type == 0 && jobIndex < 0 {
			it.Enable = false
		}
		_ = m.saveLocked()
	}
	m.mu.Unlock()
}

func (m *cronManager) schedulerLoop() {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		ref := now.Add(-750 * time.Millisecond)
		m.mu.Lock()
		due := []string{}
		exprs := map[string]string{}
		for _, it := range m.items {
			if !it.Enable || it.Type < 0 || it.Type > 7 || it.running {
				continue
			}
			expr, err := cronExpressionFor(it, now)
			if err != nil || expr == "" {
				continue
			}
			sc, err := parseCronExpression(expr)
			if err != nil {
				continue
			}
			next := sc.next(ref)
			if next.IsZero() || next.After(now) {
				continue
			}
			msg := next.UnixMilli()
			if m.lastFired[it.Key] == msg {
				continue
			}
			m.lastFired[it.Key] = msg
			due = append(due, it.Key)
			exprs[it.Key] = expr
		}
		m.mu.Unlock()
		for _, k := range due {
			m.startTask(k, "schedule", -1, "")
		}
	}
}

func (m *cronManager) runStartupTasks() {
	// Give the server a moment to finish starting up before triggering boot tasks.
	time.Sleep(100 * time.Millisecond)
	m.mu.Lock()
	type bootItem struct {
		key     string
		delay   int
		trigger string
	}
	tasks := []bootItem{}
	for _, it := range m.items {
		if !it.Enable {
			continue
		}
		trigger := ""
		if it.Type == 9 || it.BootEnabled {
			trigger = "boot"
		} else if it.Type == 10 || it.LuckyStartEnabled {
			trigger = "lucky_start"
		}
		if trigger == "" {
			continue
		}
		delay := it.BootDelaySeconds
		if delay < 0 {
			delay = 0
		}
		tasks = append(tasks, bootItem{key: it.Key, delay: delay, trigger: trigger})
	}
	m.mu.Unlock()
	for _, t := range tasks {
		go func(t bootItem) {
			if t.delay > 0 {
				time.Sleep(time.Duration(t.delay) * time.Second)
			}
			m.startTask(t.key, t.trigger, -1, "")
		}(t)
	}
}
