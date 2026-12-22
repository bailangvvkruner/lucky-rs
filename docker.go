package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------- Docker management module (25th module) ----------------
//
// Behavioural port of the Rust rewrite's Docker management surface: a real
// Docker Engine API client over the Unix socket plus the Lucky response shapes
// used by the official panel (containers, files, images/upgrade, volumes,
// compose, tasks, monitor, prune, settings).

type dockerStatPrev struct {
	rx, tx, br, bw float64
	at             int64
}

type dockerManager struct {
	dataDir string
	path    string

	mu   sync.Mutex
	root map[string]any

	tasksMu sync.Mutex
	tasks   []map[string]any

	editMu      sync.Mutex
	editResults map[string]map[string]any

	upgradeMu     sync.Mutex
	upgradeStatus map[string]map[string]any

	regFailMu   sync.Mutex
	regFailMsg  string
	regFailTime time.Time

	statsMu   sync.Mutex
	prevStats map[string]dockerStatPrev

	backupMu   sync.Mutex
	backupJobs []map[string]any
}

func newDockerManager(dataDir string) *dockerManager {
	m := &dockerManager{
		dataDir:       dataDir,
		path:          filepath.Join(dataDir, "lucky_docker.lkcf"),
		root:          map[string]any{},
		editResults:   map[string]map[string]any{},
		upgradeStatus: map[string]map[string]any{},
		prevStats:     map[string]dockerStatPrev{},
	}
	if b, err := os.ReadFile(m.path); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			var r map[string]any
			if json.Unmarshal(plain, &r) == nil && r != nil {
				m.root = r
			}
		}
	}
	return m
}

func (m *dockerManager) saveLocked() {
	b, err := json.Marshal(m.root)
	if err != nil {
		return
	}
	_ = writeLKCFFile(m.path, append(b, '\n'))
}

func (m *dockerManager) updateDockerField(fn func(root map[string]any)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.root == nil {
		m.root = map[string]any{}
	}
	fn(m.root)
	m.saveLocked()
}

func (m *dockerManager) dockerConfigRaw() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := map[string]any{}
	if c, ok := m.root["config"].(map[string]any); ok {
		for k, v := range c {
			cfg[k] = v
		}
	}
	return cfg
}

func (m *dockerManager) updateConfigMerged(fn func(cur map[string]any)) {
	m.updateDockerField(func(root map[string]any) {
		cur, _ := root["config"].(map[string]any)
		if cur == nil {
			cur = map[string]any{}
		}
		cp := map[string]any{}
		for k, v := range cur {
			cp[k] = v
		}
		if _, ok := cp["socket"]; !ok {
			cp["socket"] = "/var/run/docker.sock"
		}
		fn(cp)
		root["config"] = cp
	})
}

func (m *dockerManager) socketPath() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cfg, ok := m.root["config"].(map[string]any); ok {
		if s, ok := cfg["socket"].(string); ok {
			if t := strings.TrimSpace(s); t != "" {
				return t
			}
		}
	}
	return "/var/run/docker.sock"
}

func (m *dockerManager) dataRoot() string {
	return filepath.Join(m.dataDir, "docker-data")
}

func (m *dockerManager) configuredPath(key, defaultSub string) string {
	cfg := m.dockerConfigRaw()
	if s, ok := cfg[key].(string); ok && strings.TrimSpace(s) != "" {
		p := strings.TrimSpace(s)
		_ = os.MkdirAll(p, 0o755)
		return p
	}
	p := filepath.Join(m.dataRoot(), defaultSub)
	_ = os.MkdirAll(p, 0o755)
	return p
}

// ---- tiny JSON helpers over map[string]any ----

func dMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func dArr(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	return nil
}

func dStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func dBool(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func dNum(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case float32:
		return float64(n)
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case uint64:
		return float64(n)
	case json.Number:
		f, _ := n.Float64()
		return f
	}
	return 0
}

func dInt64(v any) int64 {
	return int64(dNum(v))
}

func dMapPath(v any, keys ...string) any {
	cur := v
	for _, k := range keys {
		mm := dMap(cur)
		if mm == nil {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

func dStringList(v any) []string {
	arr := dArr(v)
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		if s, ok := it.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func dAnyStringList(v any) []any {
	arr := dArr(v)
	out := make([]any, 0, len(arr))
	for _, it := range arr {
		if s, ok := it.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func dStringSliceToAny(list []string) []any {
	out := make([]any, 0, len(list))
	for _, s := range list {
		out = append(out, s)
	}
	return out
}

func dFirstString(v any, keys ...string) string {
	m := dMap(v)
	if m == nil {
		return ""
	}
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func dFirstBool(v any, def bool, keys ...string) bool {
	m := dMap(v)
	if m == nil {
		return def
	}
	for _, k := range keys {
		if b, ok := m[k].(bool); ok {
			return b
		}
	}
	return def
}

func dQuery(r *http.Request, keys ...string) string {
	q := r.URL.Query()
	for _, k := range keys {
		if v := q.Get(k); v != "" {
			return v
		}
	}
	return ""
}

func dQueryBool(r *http.Request, def bool, keys ...string) bool {
	q := r.URL.Query()
	for _, k := range keys {
		if _, ok := q[k]; ok {
			v := strings.ToLower(q.Get(k))
			return !(v == "false" || v == "0" || v == "no")
		}
	}
	return def
}

// ---- ids / encoding ----

func dockerUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func dockerEnc(s string) string {
	var b strings.Builder
	const hexDigits = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

func dockerSplitImageTag(key string) (string, string) {
	if i := strings.IndexByte(key, '@'); i >= 0 {
		return key, ""
	}
	slash := strings.LastIndexByte(key, '/')
	if i := strings.LastIndexByte(key, ':'); i > slash {
		return key[:i], key[i+1:]
	}
	return key, ""
}

func dockerRefParts(imageRef string) (string, string) {
	if i := strings.IndexByte(imageRef, '@'); i >= 0 {
		return imageRef[:i], ""
	}
	repo, tag := dockerSplitImageTag(imageRef)
	if tag == "" {
		tag = "latest"
	}
	return repo, tag
}

func dockerRefEquivalent(a, b string) bool {
	norm := func(s string) string {
		s = strings.TrimSpace(s)
		s = strings.TrimPrefix(s, "docker.io/")
		s = strings.TrimPrefix(s, "index.docker.io/")
		s = strings.TrimPrefix(s, "library/")
		return s
	}
	return strings.TrimSpace(a) != "" && strings.TrimSpace(b) != "" && norm(a) == norm(b)
}

// ---- Docker Engine client ----

func dockerHTTPClient(socket string, timeout, headerTimeout time.Duration) *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, "unix", socket)
		},
		DisableCompression:    true,
		MaxIdleConns:          0,
		IdleConnTimeout:       time.Second,
		ResponseHeaderTimeout: headerTimeout,
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func dockerNetErr(socket string, err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if strings.Contains(msg, "context deadline exceeded") || strings.Contains(strings.ToLower(msg), "timeout") {
		if strings.Contains(msg, "awaiting headers") || strings.Contains(msg, "Client.Timeout") {
			return "docker request timeout"
		}
		return "docker socket connect timeout: " + socket
	}
	return "docker socket " + socket + ": " + msg
}

func (m *dockerManager) doBytes(method, path string, body []byte, contentType string) (int, []byte, error) {
	socket := m.socketPath()
	client := dockerHTTPClient(socket, 45*time.Second, 20*time.Second)
	defer client.CloseIdleConnections()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, "http://localhost"+path, rdr)
	if err != nil {
		return 0, nil, fmt.Errorf("docker request build: %v", err)
	}
	req.Host = "localhost"
	req.Header.Set("Connection", "close")
	if len(body) > 0 && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%s", dockerNetErr(socket, err))
	}
	defer resp.Body.Close()
	b, rerr := io.ReadAll(resp.Body)
	if rerr != nil {
		return resp.StatusCode, b, fmt.Errorf("docker response body: %v", rerr)
	}
	return resp.StatusCode, b, nil
}

func (m *dockerManager) doJSON(method, path string, body any) (int, []byte, error) {
	var b []byte
	ct := ""
	if body != nil {
		var err error
		b, err = json.Marshal(body)
		if err != nil {
			return 0, nil, fmt.Errorf("docker request build: %v", err)
		}
		ct = "application/json"
	}
	return m.doBytes(method, path, b, ct)
}

// openStream performs a streaming Docker request. Caller must close body.
func (m *dockerManager) openStream(method, path string, body []byte, contentType string) (int, io.ReadCloser, func(), error) {
	socket := m.socketPath()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	client := dockerHTTPClient(socket, 0, 60*time.Second)
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, rdr)
	if err != nil {
		cancel()
		return 0, nil, nil, fmt.Errorf("docker request build: %v", err)
	}
	req.Host = "localhost"
	req.Header.Set("Connection", "close")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		cancel()
		return 0, nil, nil, fmt.Errorf("%s", dockerNetErr(socket, err))
	}
	cleanup := func() {
		_ = resp.Body.Close()
		client.CloseIdleConnections()
		cancel()
	}
	return resp.StatusCode, resp.Body, cleanup, nil
}

func (m *dockerManager) streamCollect(method, path string, body []byte, contentType string, capBytes int) (int, []byte, error) {
	status, rc, cleanup, err := m.openStream(method, path, body, contentType)
	if err != nil {
		return 0, nil, err
	}
	defer cleanup()
	out := make([]byte, 0, 4096)
	buf := make([]byte, 32*1024)
	for {
		n, rerr := rc.Read(buf)
		if n > 0 {
			if capBytes <= 0 || len(out) < capBytes {
				remain := n
				if capBytes > 0 && len(out)+remain > capBytes {
					remain = capBytes - len(out)
				}
				if remain > 0 {
					out = append(out, buf[:remain]...)
				}
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			return status, out, fmt.Errorf("docker response body: %v", rerr)
		}
	}
	return status, out, nil
}

func dockerJSONAny(status int, b []byte) (any, error) {
	if len(bytes.TrimSpace(b)) == 0 {
		return map[string]any{}, nil
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		text := strings.TrimSpace(string(b))
		if status >= 400 {
			return nil, fmt.Errorf("%s (HTTP %d)", text, status)
		}
		return map[string]any{"raw": string(b)}, nil
	}
	if status >= 400 {
		msg := ""
		if m := dMap(v); m != nil {
			msg = dStr(m["message"])
		}
		if msg == "" {
			msg = "docker api error"
		}
		return nil, fmt.Errorf("%s (HTTP %d)", msg, status)
	}
	return v, nil
}

func dockerJSONMap(status int, b []byte) (map[string]any, error) {
	v, err := dockerJSONAny(status, b)
	if err != nil {
		return nil, err
	}
	if m, ok := v.(map[string]any); ok {
		return m, nil
	}
	return map[string]any{"value": v}, nil
}

func dockerUnavailableWith(err error) map[string]any {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	return map[string]any{
		"ret":        0,
		"available":  false,
		"connected":  false,
		"error":      msg,
		"containers": []any{},
		"list":       []any{},
		"images":     []any{},
		"networks":   []any{},
		"volumes":    []any{},
		"summary": map[string]any{
			"containers": map[string]any{"total": 0, "running": 0, "stopped": 0, "paused": 0},
			"images":     map[string]any{"total": 0, "used": 0, "updates": 0},
			"compose":    map[string]any{"total": 0, "running": 0, "stopped": 0, "partial": 0},
			"networks":   map[string]any{"total": 0},
			"volumes":    map[string]any{"total": 0},
			"tasks":      map[string]any{"total": 0, "running": 0},
			"errors":     map[string]any{},
		},
	}
}

func (m *dockerManager) runtimeProbe() error {
	status, b, err := m.doJSON("GET", "/version", nil)
	if err != nil {
		return err
	}
	if status >= 400 {
		return fmt.Errorf("docker runtime HTTP %d: %s", status, string(b))
	}
	_, jerr := dockerJSONMap(status, b)
	return jerr
}

func (m *dockerManager) inspectContainer(key string) (map[string]any, error) {
	status, b, err := m.doJSON("GET", "/containers/"+dockerEnc(key)+"/json", nil)
	if err != nil {
		return nil, err
	}
	return dockerJSONMap(status, b)
}

func (m *dockerManager) inspectImage(key string) (map[string]any, bool) {
	if strings.TrimSpace(key) == "" {
		return nil, false
	}
	status, b, err := m.doJSON("GET", "/images/"+dockerEnc(key)+"/json", nil)
	if err != nil || status < 200 || status >= 300 {
		return nil, false
	}
	v, jerr := dockerJSONMap(status, b)
	if jerr != nil {
		return nil, false
	}
	return v, true
}

// ---- config map defaults ----

func (m *dockerManager) configMap() map[string]any {
	cfg := m.dockerConfigRaw()
	setDefault := func(k string, v any) {
		if _, ok := cfg[k]; !ok {
			cfg[k] = v
		}
	}
	setDefault("socket", "/var/run/docker.sock")
	setDefault("center_only", false)
	setDefault("quick_access_host", "")
	setDefault("container_view_mode", "compose")
	setDefault("container_show_stopped", true)
	setDefault("container_selected_custom_group", "__all__")
	setDefault("compose_discover_path", "")
	setDefault("work_data_path", "")
	setDefault("temp_operation_path", "")
	setDefault("registry_mirrors", []any{})
	setDefault("volume_backup_path", "")
	setDefault("volume_backup_default_max", float64(5))
	setDefault("volume_backup_max_per_volume", map[string]any{})
	setDefault("volume_backup_stop_containers", false)
	setDefault("volume_backup_stop_containers_per_volume", map[string]any{})
	setDefault("compose_backup_path", "")
	setDefault("compose_backup_default_max", float64(5))
	setDefault("compose_backup_max_per_project", map[string]any{})
	return cfg
}

// ---- task store ----

func (m *dockerManager) newTask(kind, message string) map[string]any {
	now := dockerNowRFC3339()
	return map[string]any{
		"id":               dockerUUID(),
		"type":             kind,
		"status":           "running",
		"progress":         0,
		"message":          message,
		"created_at":       now,
		"started_at":       now,
		"updated_at":       now,
		"finished_at":      nil,
		"cancel_requested": false,
		"can_cancel":       true,
		"can_recover":      false,
		"output":           "",
		"error":            "",
		"result":           map[string]any{},
	}
}

func dockerNowRFC3339() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}

func (m *dockerManager) taskPush(task map[string]any) string {
	id := dStr(task["id"])
	m.tasksMu.Lock()
	defer m.tasksMu.Unlock()
	m.tasks = append([]map[string]any{task}, m.tasks...)
	if len(m.tasks) > 200 {
		m.tasks = m.tasks[:200]
	}
	return id
}

func (m *dockerManager) taskUpdate(id, status string, progress int, message string, result map[string]any) {
	now := dockerNowRFC3339()
	m.tasksMu.Lock()
	defer m.tasksMu.Unlock()
	for _, t := range m.tasks {
		if dStr(t["id"]) != id {
			continue
		}
		t["status"] = status
		t["progress"] = progress
		t["message"] = message
		t["updated_at"] = now
		if status != "running" && status != "pending" {
			t["finished_at"] = now
			t["can_cancel"] = false
		}
		if result != nil {
			t["result"] = result
		}
		return
	}
}

func (m *dockerManager) taskAppendOutput(id, line string) {
	now := dockerNowRFC3339()
	m.tasksMu.Lock()
	defer m.tasksMu.Unlock()
	for _, t := range m.tasks {
		if dStr(t["id"]) != id {
			continue
		}
		prev := dStr(t["output"])
		if prev == "" {
			t["output"] = line + "\n"
		} else {
			t["output"] = prev + "\n" + line
		}
		t["updated_at"] = now
		return
	}
}

func (m *dockerManager) taskSetProgress(id string, progress int, message string) {
	now := dockerNowRFC3339()
	m.tasksMu.Lock()
	defer m.tasksMu.Unlock()
	for _, t := range m.tasks {
		if dStr(t["id"]) != id {
			continue
		}
		t["progress"] = progress
		t["message"] = message
		t["updated_at"] = now
		return
	}
}

func (m *dockerManager) taskFail(id, message string, result map[string]any) {
	now := dockerNowRFC3339()
	m.tasksMu.Lock()
	defer m.tasksMu.Unlock()
	for _, t := range m.tasks {
		if dStr(t["id"]) != id {
			continue
		}
		t["status"] = "failed"
		t["progress"] = 100
		t["message"] = message
		t["error"] = message
		t["updated_at"] = now
		t["finished_at"] = now
		t["can_cancel"] = false
		if result != nil {
			t["result"] = result
		}
		return
	}
}

func (m *dockerManager) taskSnapshot(id string) map[string]any {
	m.tasksMu.Lock()
	defer m.tasksMu.Unlock()
	for _, t := range m.tasks {
		if dStr(t["id"]) == id {
			return dockerDeepCopyMap(t)
		}
	}
	return nil
}

func dockerDeepCopyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	var out map[string]any
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

func dockerDeepCopyAny(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

func (m *dockerManager) taskCompleted(kind, message string, result map[string]any) string {
	now := dockerNowRFC3339()
	t := map[string]any{
		"id":               dockerUUID(),
		"type":             kind,
		"status":           "success",
		"progress":         100,
		"message":          message,
		"created_at":       now,
		"started_at":       now,
		"updated_at":       now,
		"finished_at":      now,
		"cancel_requested": false,
		"can_cancel":       false,
		"can_recover":      false,
		"result":           result,
	}
	return m.taskPush(t)
}

// ---- generic JSON body reader ----

func dockerReadBody(r *http.Request, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = 1 << 30
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit))
	if err != nil {
		return nil, err
	}
	return b, nil
}

func dockerReadBodyMap(r *http.Request) (map[string]any, error) {
	b, err := dockerReadBody(r, 64<<20)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return map[string]any{}, nil
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

func dockerParseJSONBytes(b []byte) map[string]any {
	if len(bytes.TrimSpace(b)) == 0 {
		return map[string]any{}
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil || m == nil {
		return map[string]any{}
	}
	return m
}

// ---- routing ----

func (m *dockerManager) handle(w http.ResponseWriter, r *http.Request, path string) {
	esc := r.URL.EscapedPath()
	rest := strings.TrimPrefix(esc, "/api/docker")
	rest = strings.TrimPrefix(rest, "/")
	var segs []string
	if rest != "" {
		for _, part := range strings.Split(rest, "/") {
			if part == "" {
				continue
			}
			dec, err := url.PathUnescape(part)
			if err != nil {
				dec = part
			}
			segs = append(segs, dec)
		}
	}
	if len(segs) == 0 {
		m.fallback(w, r, "")
		return
	}
	switch segs[0] {
	case "containers":
		if m.handleContainers(w, r, segs[1:]) {
			return
		}
	case "images":
		if m.handleImages(w, r, segs[1:]) {
			return
		}
	case "volumes":
		if m.handleVolumes(w, r, segs[1:]) {
			return
		}
	case "networks":
		m.handleNetworks(w, r, segs[1:])
		return
	case "compose":
		if m.handleCompose(w, r, segs[1:]) {
			return
		}
	case "tasks":
		m.handleTasks(w, r, segs[1:])
		return
	case "container-groups":
		m.handleContainerGroups(w, r, segs[1:])
		return
	case "labels":
		m.handleLabels(w, r, segs[1:])
		return
	case "registry":
		m.handleRegistry(w, r, segs[1:])
		return
	case "settings":
		m.handleSettings(w, r, segs[1:])
		return
	case "monitor":
		m.handleMonitor(w, r, segs[1:])
		return
	}
	switch segs[0] {
	case "config":
		m.handleConfig(w, r)
	case "summary":
		m.handleSummary(w, r)
	case "info", "version":
		m.handleInfo(w, r)
	case "system-info":
		m.handleSystemInfo(w, r)
	case "disk-usage":
		m.handleDiskUsage(w, r)
	case "stats-cached":
		m.handleStatsCachedAll(w, r)
	case "runtime":
		if len(segs) == 2 && segs[1] == "reconnect" && r.Method == http.MethodPost {
			if err := m.runtimeProbe(); err != nil {
				writeJSON(w, 200, map[string]any{"ret": 1, "available": false, "connected": false, "msg": err.Error(), "error": err.Error()})
			} else {
				writeJSON(w, 200, map[string]any{"ret": 0, "available": true, "connected": true})
			}
			return
		}
		m.fallback(w, r, rest)
	case "nodes", "node":
		m.handleNodes(w, r, segs[1:])
	case "self-container":
		m.handleSelfContainer(w, r)
	case "logs":
		writeJSON(w, 200, map[string]any{"ret": 0, "logs": []any{}, "loadedCount": 0, "hasMore": false})
	case "prune":
		m.handlePrune(w, r)
	case "scheduled":
		if len(segs) >= 2 && r.Method == http.MethodGet {
			writeJSON(w, 200, map[string]any{"ret": 0, "list": []any{}})
		} else {
			m.fallback(w, r, rest)
		}
	default:
		m.fallback(w, r, rest)
	}
}

func (m *dockerManager) fallback(w http.ResponseWriter, r *http.Request, rest string) {
	writeJSON(w, 200, map[string]any{"ret": 0, "available": false, "msg": "unsupported docker endpoint", "path": rest})
}

// ---- config / summary / info ----

func (m *dockerManager) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		b, err := dockerReadBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": "保存失败: " + err.Error()})
			return
		}
		incoming := b
		if c, ok := b["config"].(map[string]any); ok {
			incoming = c
		}
		m.updateConfigMerged(func(cur map[string]any) {
			for k, v := range incoming {
				if k == "runtime" {
					continue
				}
				cur[k] = v
			}
		})
	}
	conf := m.configMap()
	root := m.dataRoot()
	if s := strings.TrimSpace(dStr(conf["work_data_path"])); s == "" {
		conf["work_data_path"] = filepath.Join(root, "work")
	}
	if s := strings.TrimSpace(dStr(conf["temp_operation_path"])); s == "" {
		conf["temp_operation_path"] = filepath.Join(root, "tmp")
	}
	if s := strings.TrimSpace(dStr(conf["volume_backup_path"])); s == "" {
		conf["volume_backup_path"] = filepath.Join(root, "backups", "volumes")
	}
	if s := strings.TrimSpace(dStr(conf["compose_backup_path"])); s == "" {
		conf["compose_backup_path"] = filepath.Join(root, "backups", "compose")
	}
	if _, ok := conf["volume_backup_default_max"]; !ok {
		conf["volume_backup_default_max"] = float64(5)
	}
	if _, ok := conf["compose_backup_default_max"]; !ok {
		conf["compose_backup_default_max"] = float64(5)
	}
	if _, ok := conf["volume_backup_stop_containers"]; !ok {
		conf["volume_backup_stop_containers"] = false
	}
	if _, ok := conf["compose_discover_path"]; !ok {
		conf["compose_discover_path"] = ""
	}
	probe := m.runtimeProbe()
	available := probe == nil
	if available {
		conf["runtime"] = map[string]any{"engine_available": true, "engine_error": ""}
	} else {
		conf["runtime"] = map[string]any{"engine_available": false, "engine_error": probe.Error()}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "config": conf, "socket": m.socketPath(), "available": available})
}

func (m *dockerManager) handleSummary(w http.ResponseWriter, r *http.Request) {
	status, b, err := m.doJSON("GET", "/containers/json?all=1", nil)
	if err != nil {
		writeJSON(w, 200, dockerUnavailableWith(err))
		return
	}
	containers, err := dockerJSONAny(status, b)
	if err != nil {
		writeJSON(w, 200, dockerUnavailableWith(err))
		return
	}
	contArr := dArr(containers)
	running, paused := 0, 0
	projects := map[string]bool{}
	projectsRunning := map[string]bool{}
	for _, c := range contArr {
		cm := dMap(c)
		if cm == nil {
			continue
		}
		st := dStr(cm["State"])
		if st == "running" {
			running++
		}
		if st == "paused" {
			paused++
		}
		if labels := dMap(cm["Labels"]); labels != nil {
			if p := dStr(labels["com.docker.compose.project"]); p != "" {
				projects[p] = true
				if st == "running" {
					projectsRunning[p] = true
				}
			}
		}
	}
	total := len(contArr)
	imgCount, netCount, volCount := 0, 0, 0
	if s, b, e := m.doJSON("GET", "/images/json", nil); e == nil {
		if v, e2 := dockerJSONAny(s, b); e2 == nil {
			imgCount = len(dArr(v))
		}
	}
	if s, b, e := m.doJSON("GET", "/networks", nil); e == nil {
		if v, e2 := dockerJSONAny(s, b); e2 == nil {
			netCount = len(dArr(v))
		}
	}
	if s, b, e := m.doJSON("GET", "/volumes", nil); e == nil {
		if v, e2 := dockerJSONAny(s, b); e2 == nil {
			if mm := dMap(v); mm != nil {
				volCount = len(dArr(mm["Volumes"]))
			}
		}
	}
	composeTotal := len(projects)
	composeRunning := len(projectsRunning)
	writeJSON(w, 200, map[string]any{
		"ret":       0,
		"available": true,
		"connected": true,
		"socket":    m.socketPath(),
		"containers": total,
		"running":    running,
		"stopped":    total - running,
		"images":     imgCount,
		"networks":   netCount,
		"volumes":    volCount,
		"summary": map[string]any{
			"containers": map[string]any{"total": total, "running": running, "stopped": total - running, "paused": paused},
			"images":     map[string]any{"total": imgCount, "used": 0, "updates": 0},
			"compose":    map[string]any{"total": composeTotal, "running": composeRunning, "stopped": composeTotal - composeRunning, "partial": 0},
			"networks":   map[string]any{"total": netCount},
			"volumes":    map[string]any{"total": volCount},
			"tasks":      map[string]any{"total": 0, "running": 0},
			"errors":     map[string]any{},
		},
	})
}

func (m *dockerManager) handleInfo(w http.ResponseWriter, r *http.Request) {
	info, infoErr := func() (map[string]any, error) {
		s, b, err := m.doJSON("GET", "/info", nil)
		if err != nil {
			return nil, err
		}
		return dockerJSONMap(s, b)
	}()
	ver, verErr := func() (map[string]any, error) {
		s, b, err := m.doJSON("GET", "/version", nil)
		if err != nil {
			return nil, err
		}
		return dockerJSONMap(s, b)
	}()
	if infoErr != nil {
		writeJSON(w, 200, map[string]any{"ret": 0, "available": false, "connected": false, "error": infoErr.Error(), "info": map[string]any{}, "version": map[string]any{}})
		return
	}
	if verErr != nil {
		writeJSON(w, 200, map[string]any{"ret": 0, "available": false, "connected": false, "error": verErr.Error(), "info": map[string]any{}, "version": map[string]any{}})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "available": true, "connected": true, "info": info, "version": ver})
}

func (m *dockerManager) handleSystemInfo(w http.ResponseWriter, r *http.Request) {
	info, infoErr := func() (map[string]any, error) {
		s, b, err := m.doJSON("GET", "/info", nil)
		if err != nil {
			return nil, err
		}
		return dockerJSONMap(s, b)
	}()
	ver, verErr := func() (map[string]any, error) {
		s, b, err := m.doJSON("GET", "/version", nil)
		if err != nil {
			return nil, err
		}
		return dockerJSONMap(s, b)
	}()
	if infoErr != nil || verErr != nil {
		e := infoErr
		if e == nil {
			e = verErr
		}
		writeJSON(w, 200, map[string]any{"ret": 0, "available": false, "connected": false, "error": e.Error(), "system_info": map[string]any{}, "info": map[string]any{}, "version": map[string]any{}})
		return
	}
	info["version"] = ver
	for _, k := range []string{"ServerVersion", "ApiVersion", "MinAPIVersion", "Os", "Arch", "KernelVersion", "GitCommit"} {
		if v, ok := ver[k]; ok {
			if _, exists := info[k]; !exists {
				info[k] = v
			}
		}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "available": true, "connected": true, "system_info": info, "info": info, "version": ver})
}

func (m *dockerManager) handleDiskUsage(w http.ResponseWriter, r *http.Request) {
	status, b, err := m.doJSON("GET", "/system/df", nil)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 0, "available": false, "error": err.Error(), "LayersSize": 0, "Images": []any{}, "Containers": []any{}, "Volumes": []any{}, "BuildCache": []any{}})
		return
	}
	v, jerr := dockerJSONMap(status, b)
	if jerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 0, "available": false, "error": jerr.Error(), "LayersSize": 0, "Images": []any{}, "Containers": []any{}, "Volumes": []any{}, "BuildCache": []any{}})
		return
	}
	v["ret"] = 0
	v["available"] = true
	writeJSON(w, 200, v)
}

// ---- nodes / self-container ----

func (m *dockerManager) handleNodes(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet {
		m.fallback(w, r, "nodes")
		return
	}
	if len(segs) >= 1 && segs[0] != "" && len(segs) > 1 {
		writeJSON(w, 200, map[string]any{"ret": 0})
		return
	}
	writeJSON(w, 200, map[string]any{
		"ret": 0,
		"capabilities": map[string]any{
			"workspace_target_binding": true,
			"node_management":          true,
			"invitations":              true,
			"proxy":                    true,
		},
		"peers": []any{},
		"nodes": []any{},
		"center": map[string]any{
			"node_id":     "",
			"endpoint_id": "",
			"name":        "本机引擎",
		},
		"identity": map[string]any{"node_id": "", "endpoint_id": ""},
		"local": map[string]any{
			"node_id":     "",
			"endpoint_id": "",
			"name":        "本机引擎",
			"access_host": "",
		},
	})
}

func dockerSelfCandidates() []string {
	var candidates []string
	if b, err := os.ReadFile("/proc/sys/kernel/hostname"); err == nil {
		if h := strings.TrimSpace(string(b)); h != "" {
			candidates = append(candidates, h)
		}
	}
	if b, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		cur := make([]byte, 0, 64)
		flush := func() {
			if len(cur) >= 12 && len(cur) <= 64 {
				candidates = append(candidates, string(cur))
			}
			cur = cur[:0]
		}
		for _, c := range b {
			isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
			if isHex {
				cur = append(cur, c)
			} else {
				flush()
			}
		}
		flush()
	}
	return candidates
}

func (m *dockerManager) selfContainerID() (string, string) {
	candidates := dockerSelfCandidates()
	status, b, err := m.doJSON("GET", "/containers/json?all=1", nil)
	if err != nil {
		return "", ""
	}
	v, jerr := dockerJSONAny(status, b)
	if jerr != nil {
		return "", ""
	}
	for _, it := range dArr(v) {
		c := dMap(it)
		if c == nil {
			continue
		}
		id := dStr(c["Id"])
		name := ""
		if arr := dArr(c["Names"]); len(arr) > 0 {
			name = strings.TrimPrefix(dStr(arr[0]), "/")
		}
		for _, cand := range candidates {
			if cand != "" && (strings.HasPrefix(id, cand) || strings.HasPrefix(cand, id)) {
				return id, name
			}
		}
	}
	return "", ""
}

func (m *dockerManager) selfContainerIDs() []string {
	candidates := dockerSelfCandidates()
	status, b, err := m.doJSON("GET", "/containers/json?all=1", nil)
	if err != nil {
		return nil
	}
	v, jerr := dockerJSONAny(status, b)
	if jerr != nil {
		return nil
	}
	var out []string
	for _, it := range dArr(v) {
		c := dMap(it)
		if c == nil {
			continue
		}
		id := dStr(c["Id"])
		if id == "" {
			continue
		}
		for _, cand := range candidates {
			if cand != "" && (strings.HasPrefix(id, cand) || strings.HasPrefix(cand, id)) {
				out = append(out, id)
				break
			}
		}
	}
	return out
}

func (m *dockerManager) handleSelfContainer(w http.ResponseWriter, r *http.Request) {
	id, name := m.selfContainerID()
	writeJSON(w, 200, map[string]any{
		"ret":                  0,
		"running_in_container": id != "",
		"self_container_id":    id,
		"self_container_name":  name,
	})
}

// ---- container groups / sorted prefs ----

func dockerGroupsFromRoot(root map[string]any) []map[string]any {
	var out []map[string]any
	for _, g := range dArr(root["groups"]) {
		if s, ok := g.(string); ok {
			if s != "" {
				out = append(out, map[string]any{"key": s, "name": s})
			}
			continue
		}
		gm := dMap(g)
		if gm == nil {
			continue
		}
		key := dFirstString(gm, "key", "Key")
		name := dFirstString(gm, "name", "Name")
		if name == "" {
			name = key
		}
		if key != "" {
			out = append(out, map[string]any{"key": key, "name": name})
		}
	}
	return out
}

func (m *dockerManager) handleContainerGroups(w http.ResponseWriter, r *http.Request, segs []string) {
	switch {
	case len(segs) == 0:
		switch r.Method {
		case http.MethodGet:
			m.mu.Lock()
			list := dockerGroupsFromRoot(m.root)
			m.mu.Unlock()
			if list == nil {
				list = []map[string]any{}
			}
			writeJSON(w, 200, map[string]any{"ret": 0, "list": list, "groups": list, "counts": map[string]any{}})
		case http.MethodPost:
			b, _ := dockerReadBodyMap(r)
			name := strings.TrimSpace(dFirstString(b, "Name", "name"))
			if name == "" {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": "group name is required"})
				return
			}
			exists := false
			m.mu.Lock()
			for _, g := range dockerGroupsFromRoot(m.root) {
				if dStr(g["name"]) == name {
					exists = true
					break
				}
			}
			m.mu.Unlock()
			if exists {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": "group name already exists"})
				return
			}
			key := "g" + randomHex(6)
			m.updateDockerField(func(root map[string]any) {
				arr := dArr(root["groups"])
				arr = append(arr, map[string]any{"key": key, "name": name})
				root["groups"] = arr
			})
			writeJSON(w, 200, map[string]any{"ret": 0, "key": key, "name": name, "group": map[string]any{"key": key, "name": name}})
		case http.MethodPut:
			b, _ := dockerReadBodyMap(r)
			key := strings.TrimSpace(dFirstString(b, "Key", "key"))
			name := strings.TrimSpace(dFirstString(b, "Name", "name"))
			if key == "default" {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": "DefaultGroupCannotBeRenamed"})
				return
			}
			if key == "" || name == "" {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": "group key and name are required"})
				return
			}
			found := false
			m.updateDockerField(func(root map[string]any) {
				arr := dArr(root["groups"])
				for _, g := range arr {
					if gm, ok := g.(map[string]any); ok {
						gk := dFirstString(gm, "key", "Key")
						if gk == key {
							gm["key"] = key
							gm["name"] = name
							found = true
							break
						}
					}
				}
			})
			if !found {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": "group not found"})
				return
			}
			writeJSON(w, 200, map[string]any{"ret": 0, "key": key, "name": name})
		case http.MethodDelete:
			key := dQuery(r, "key", "groupKey")
			if key == "default" {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": "DefaultGroupCannotBeDeleted"})
				return
			}
			if key == "" {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": "group key is required"})
				return
			}
			m.updateDockerField(func(root map[string]any) {
				arr := dArr(root["groups"])
				kept := make([]any, 0, len(arr))
				for _, g := range arr {
					switch gv := g.(type) {
					case string:
						if gv != key {
							kept = append(kept, g)
						}
					case map[string]any:
						if dFirstString(gv, "key", "Key") != key {
							kept = append(kept, g)
						}
					}
				}
				root["groups"] = kept
				if cg := dMap(root["container_groups"]); cg != nil {
					for k, v := range cg {
						if dStr(v) == key {
							delete(cg, k)
						}
					}
				}
				if sortMap := dMap(root["sort"]); sortMap != nil {
					if arr2 := dArr(sortMap["custom_group_order"]); len(arr2) > 0 {
						kept2 := make([]any, 0, len(arr2))
						for _, v := range arr2 {
							if dStr(v) != key {
								kept2 = append(kept2, v)
							}
						}
						sortMap["custom_group_order"] = kept2
					}
					if orders := dMap(sortMap["custom_container_orders"]); orders != nil {
						delete(orders, key)
					}
				}
				if states := dMap(root["collapsed_states"]); states != nil {
					delete(states, "custom:"+key)
				}
			})
			writeJSON(w, 200, map[string]any{"ret": 0, "key": key})
		default:
			m.fallback(w, r, "container-groups")
		}
	case len(segs) == 1 && segs[0] == "collapsed":
		if r.Method == http.MethodGet {
			m.mu.Lock()
			states := dockerDeepCopyMap(dMap(m.root["collapsed_states"]))
			m.mu.Unlock()
			if states == nil {
				states = map[string]any{}
			}
			writeJSON(w, 200, map[string]any{"ret": 0, "states": states, "list": []any{}})
			return
		}
		if r.Method == http.MethodPut {
			b, _ := dockerReadBodyMap(r)
			key := dStr(b["key"])
			if key == "" {
				key = dStr(b["Key"])
			}
			collapsed := dBool(b["collapsed"])
			if key == "" {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": "collapsed key is required"})
				return
			}
			m.updateDockerField(func(root map[string]any) {
				states := dMap(root["collapsed_states"])
				if states == nil {
					states = map[string]any{}
					root["collapsed_states"] = states
				}
				if collapsed {
					states[key] = true
				} else {
					delete(states, key)
				}
			})
			writeJSON(w, 200, map[string]any{"ret": 0, "key": key, "collapsed": collapsed})
			return
		}
		m.fallback(w, r, "container-groups/collapsed")
	case len(segs) == 2 && segs[0] == "collapsed" && segs[1] == "states" && r.Method == http.MethodGet:
		m.mu.Lock()
		states := dockerDeepCopyMap(dMap(m.root["collapsed_states"]))
		m.mu.Unlock()
		if states == nil {
			states = map[string]any{}
		}
		writeJSON(w, 200, map[string]any{"ret": 0, "states": states, "list": []any{}})
	case len(segs) == 1 && segs[0] == "count" && r.Method == http.MethodGet:
		m.handleGroupCount(w, r)
	default:
		m.fallback(w, r, "container-groups")
	}
}

func (m *dockerManager) handleGroupCount(w http.ResponseWriter, r *http.Request) {
	groupKey := dQuery(r, "groupKey", "key")
	if groupKey == "" {
		groupKey = "default"
	}
	m.mu.Lock()
	mapping := dockerDeepCopyMap(dMap(m.root["container_groups"]))
	m.mu.Unlock()
	if mapping == nil {
		mapping = map[string]any{}
	}
	var names []string
	if status, b, err := m.doJSON("GET", "/containers/json?all=1", nil); err == nil {
		if v, jerr := dockerJSONAny(status, b); jerr == nil {
			for _, it := range dArr(v) {
				if cv := dockerContainerView(it); cv != nil {
					if n := dStr(cv["name"]); n != "" {
						names = append(names, n)
					}
				}
			}
		}
	}
	count := 0
	if len(names) == 0 {
		if groupKey != "default" {
			for _, v := range mapping {
				if dStr(v) == groupKey {
					count++
				}
			}
		}
	} else if groupKey == "default" {
		for _, n := range names {
			if _, ok := mapping[n]; !ok {
				count++
			}
		}
	} else {
		for _, n := range names {
			if dStr(mapping[n]) == groupKey {
				count++
			}
		}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "count": count, "groupKey": groupKey})
}

// ---- labels / registry / settings / monitor / prune ----

func (m *dockerManager) handleLabels(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 {
		m.mu.Lock()
		list := dArr(m.root["labels"])
		m.mu.Unlock()
		if list == nil {
			list = []any{}
		}
		writeJSON(w, 200, map[string]any{"ret": 0, "list": list, "labels": list})
		return
	}
	if len(segs) == 2 && segs[1] == "containers" && r.Method == http.MethodGet {
		filter := dockerEnc(mapToJSONString(map[string]any{"label": []any{segs[0]}}))
		status, b, err := m.doJSON("GET", "/containers/json?all=1&filters="+filter, nil)
		if err != nil {
			writeJSON(w, 200, dockerUnavailableWith(err))
			return
		}
		v, jerr := dockerJSONAny(status, b)
		if jerr != nil {
			writeJSON(w, 200, dockerUnavailableWith(jerr))
			return
		}
		list := make([]any, 0)
		for _, it := range dArr(v) {
			list = append(list, dockerContainerView(it))
		}
		writeJSON(w, 200, map[string]any{"ret": 0, "list": list, "containers": list})
		return
	}
	m.fallback(w, r, "labels")
}

func mapToJSONString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func (m *dockerManager) handleRegistry(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) >= 1 && segs[0] == "mirrors" {
		if r.Method == http.MethodGet {
			cfg := m.configMap()
			mirrors := cfg["registry_mirrors"]
			if arr, ok := mirrors.([]any); !ok || arr == nil {
				m.mu.Lock()
				mirrors = m.root["registryMirrors"]
				m.mu.Unlock()
				if _, ok := mirrors.([]any); !ok {
					mirrors = []any{}
				}
			}
			writeJSON(w, 200, map[string]any{"ret": 0, "mirrors": mirrors, "registryMirrors": mirrors})
			return
		}
		b, _ := dockerReadBodyMap(r)
		mirror := strings.TrimSpace(dFirstString(b, "mirror", "url"))
		add := r.Method == http.MethodPost || r.Method == http.MethodPut
		if mirror == "" {
			if arr, ok := b["mirrors"].([]any); ok {
				m.updateConfigMerged(func(cur map[string]any) { cur["registry_mirrors"] = arr })
				writeJSON(w, 200, map[string]any{"ret": 0, "mirrors": arr, "registryMirrors": arr})
				return
			}
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": "mirror is required"})
			return
		}
		m.updateConfigMerged(func(cur map[string]any) {
			arr := dArr(cur["registry_mirrors"])
			if add {
				exists := false
				for _, v := range arr {
					if dStr(v) == mirror {
						exists = true
						break
					}
				}
				if !exists {
					arr = append(arr, mirror)
				}
			} else {
				kept := make([]any, 0, len(arr))
				for _, v := range arr {
					if dStr(v) != mirror {
						kept = append(kept, v)
					}
				}
				arr = kept
			}
			cur["registry_mirrors"] = arr
		})
		cfg := m.configMap()
		mirrors := cfg["registry_mirrors"]
		if _, ok := mirrors.([]any); !ok {
			mirrors = []any{}
		}
		writeJSON(w, 200, map[string]any{"ret": 0, "mirrors": mirrors, "registryMirrors": mirrors})
		return
	}
	if len(segs) >= 1 && segs[0] == "credentials" {
		if len(segs) >= 2 && segs[1] == "check" && r.Method == http.MethodPost {
			b, _ := dockerReadBodyMap(r)
			registry := dStr(b["registry"])
			if registry == "" {
				registry = "https://index.docker.io/v1/"
			}
			image := dStr(b["image"])
			auth := map[string]any{"username": "", "password": "", "serveraddress": registry}
			status, bytes, err := m.doJSON("POST", "/auth", auth)
			if err == nil && status >= 200 && status < 300 {
				writeJSON(w, 200, map[string]any{"ret": 0, "valid": true, "registry": registry, "image": image})
			} else if err != nil {
				writeJSON(w, 200, map[string]any{"ret": 1, "valid": false, "msg": err.Error(), "error": err.Error()})
			} else {
				txt := string(bytes)
				writeJSON(w, 200, map[string]any{"ret": 1, "valid": false, "msg": fmt.Sprintf("registry check HTTP %d: %s", status, txt), "error": txt})
			}
			return
		}
		switch r.Method {
		case http.MethodGet:
			m.mu.Lock()
			list := dArr(m.root["registryCredentials"])
			m.mu.Unlock()
			if list == nil {
				list = []any{}
			}
			writeJSON(w, 200, map[string]any{"ret": 0, "list": list, "credentials": list})
		case http.MethodPost, http.MethodPut:
			b, _ := dockerReadBodyMap(r)
			key := dFirstString(b, "key", "Key", "id", "ID")
			if key == "" {
				key = dockerUUID()
			}
			item := map[string]any{}
			for k, v := range b {
				item[k] = v
			}
			item["key"] = key
			item["Key"] = key
			m.updateDockerField(func(root map[string]any) {
				arr := dArr(root["registryCredentials"])
				replaced := false
				for i, it := range arr {
					if im := dMap(it); im != nil && dFirstString(im, "key", "Key", "id", "ID") == key {
						arr[i] = item
						replaced = true
						break
					}
				}
				if !replaced {
					arr = append(arr, item)
				}
				root["registryCredentials"] = arr
			})
			writeJSON(w, 200, map[string]any{"ret": 0, "Key": key, "key": key, "TaskKey": key, "item": item})
		case http.MethodDelete:
			b, _ := dockerReadBodyMap(r)
			key := dFirstString(b, "key", "Key", "id", "ID")
			if key == "" {
				key = dQuery(r, "key", "Key")
			}
			m.updateDockerField(func(root map[string]any) {
				arr := dArr(root["registryCredentials"])
				kept := make([]any, 0, len(arr))
				for _, it := range arr {
					im := dMap(it)
					if key == "" {
						if s := dFirstString(im, "key", "Key", "id", "ID"); s != "" {
							if keys, ok := b["Keys"].([]any); ok {
								drop := false
								for _, kk := range keys {
									if dStr(kk) == s {
										drop = true
									}
								}
								if drop {
									continue
								}
							}
						}
					} else if dFirstString(im, "key", "Key", "id", "ID") == key {
						continue
					}
					kept = append(kept, it)
				}
				root["registryCredentials"] = kept
			})
			writeJSON(w, 200, map[string]any{"ret": 0, "deleted": true, "key": key})
		default:
			m.fallback(w, r, "registry/credentials")
		}
		return
	}
	m.fallback(w, r, "registry")
}

func (m *dockerManager) handleSettings(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 3 && segs[0] == "paths" {
		switch segs[2] {
		case "roots":
			dataRoot := m.dataRoot()
			paths := []string{"/", "/tmp", "/data"}
			has := false
			for _, p := range paths {
				if p == dataRoot {
					has = true
				}
			}
			if !has {
				paths = append(paths, dataRoot)
			}
			roots := make([]any, 0)
			for _, p := range paths {
				if _, err := os.Stat(p); err == nil {
					roots = append(roots, map[string]any{"name": p, "path": p, "label": p})
				}
			}
			writeJSON(w, 200, map[string]any{"ret": 0, "roots": roots, "list": roots})
			return
		case "list":
			defPath := m.dataRoot()
			_ = os.MkdirAll(defPath, 0o755)
			path := dQuery(r, "path")
			if path == "" {
				path = defPath
			}
			entries, err := dockerDirEntries(path)
			if err != nil {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "path": path, "list": []any{}, "entries": []any{}})
				return
			}
			writeJSON(w, 200, map[string]any{"ret": 0, "path": path, "list": entries, "entries": entries})
			return
		}
	}
	m.fallback(w, r, "settings")
}

func dockerDirEntries(path string) ([]any, error) {
	des, err := os.ReadDir(path)
	if err != nil {
		return nil, fmt.Errorf("read directory failed: %v", err)
	}
	type ent struct {
		isDir bool
		name  string
		val   any
	}
	var list []ent
	for _, de := range des {
		full := filepath.Join(path, de.Name())
		info, _ := de.Info()
		size := int64(0)
		modified := ""
		if info != nil {
			size = info.Size()
			modified = info.ModTime().UTC().Format(time.RFC3339)
		}
		isDir := de.IsDir()
		list = append(list, ent{isDir: isDir, name: de.Name(), val: map[string]any{
			"name": de.Name(), "path": full, "is_dir": isDir, "isDir": isDir, "dir": isDir, "size": size, "modified": modified,
		}})
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].isDir != list[j].isDir {
			return list[i].isDir
		}
		return strings.ToLower(list[i].name) < strings.ToLower(list[j].name)
	})
	out := make([]any, 0, len(list))
	for _, e := range list {
		out = append(out, e.val)
	}
	return out, nil
}

func (m *dockerManager) handleMonitor(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 {
		m.fallback(w, r, "monitor")
		return
	}
	switch segs[0] {
	case "status":
		probe := m.runtimeProbe()
		avail := probe == nil
		errTxt := ""
		if probe != nil {
			errTxt = probe.Error()
		}
		writeJSON(w, 200, map[string]any{
			"ret":                  0,
			"available":            avail,
			"engine_available":     avail,
			"running":              avail,
			"enabled":              avail,
			"monitoring":           avail,
			"stats_schema_version": 1,
			"error":                errTxt,
			"interval_ms":          5000,
		})
	case "diagnostics":
		cid := dQuery(r, "container_id")
		probe := m.runtimeProbe()
		avail := probe == nil
		errTxt := ""
		if probe != nil {
			errTxt = probe.Error()
		}
		writeJSON(w, 200, map[string]any{
			"ret":          0,
			"available":    avail,
			"container_id": cid,
			"samples":      0,
			"errors":       []any{},
			"diagnostics":  map[string]any{"available": avail, "stats_schema_version": 1, "error": errTxt},
		})
	default:
		m.fallback(w, r, "monitor")
	}
}

func (m *dockerManager) handlePrune(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	flag := func(names ...string) bool {
		for _, n := range names {
			if v, ok := b[n]; ok {
				if bb, ok := v.(bool); ok && bb {
					return true
				}
			}
		}
		return false
	}
	doContainers := flag("containers", "container")
	doImages := flag("images", "image")
	doNetworks := flag("networks", "network")
	doVolumes := flag("volumes", "volume")
	doBuild := flag("build_cache", "buildCache", "build")
	all := !doContainers && !doImages && !doNetworks && !doVolumes && !doBuild
	results := map[string]any{}
	errors := []string{}
	pruneOne := func(path, key string) {
		s, bytes, err := m.doJSON("POST", path, map[string]any{})
		if err != nil {
			errors = append(errors, key+": "+err.Error())
			return
		}
		v, jerr := dockerJSONAny(s, bytes)
		if jerr != nil {
			errors = append(errors, key+": "+jerr.Error())
			return
		}
		results[key] = v
	}
	if all || doContainers {
		pruneOne("/containers/prune", "containers")
	}
	if all || doImages {
		pruneOne("/images/prune", "images")
	}
	if all || doNetworks {
		pruneOne("/networks/prune", "networks")
	}
	if all || doVolumes {
		pruneOne("/volumes/prune", "volumes")
	}
	if all || doBuild {
		pruneOne("/build/prune", "build_cache")
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "results": results, "errors": errors})
}

// ---- tasks endpoints ----

func (m *dockerManager) handleTasks(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			m.tasksMu.Lock()
			tasks := make([]any, len(m.tasks))
			for i, t := range m.tasks {
				tasks[i] = dockerDeepCopyMap(t)
			}
			m.tasksMu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0, "tasks": tasks, "list": tasks, "can_clear_history": true})
		case http.MethodDelete:
			m.tasksMu.Lock()
			kept := make([]map[string]any, 0, len(m.tasks))
			for _, t := range m.tasks {
				st := dStr(t["status"])
				if st == "running" || st == "pending" {
					kept = append(kept, t)
				}
			}
			m.tasks = kept
			m.tasksMu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0, "cleared": true})
		default:
			m.fallback(w, r, "tasks")
		}
		return
	}
	if segs[0] == "image-pull" && len(segs) == 2 && segs[1] == "active" {
		m.tasksMu.Lock()
		var active map[string]any
		for _, t := range m.tasks {
			if dStr(t["type"]) == "image_pull" && (dStr(t["status"]) == "running" || dStr(t["status"]) == "pending") {
				active = dockerDeepCopyMap(t)
				break
			}
		}
		m.tasksMu.Unlock()
		if active != nil {
			id := active["id"]
			writeJSON(w, 200, map[string]any{"ret": 0, "task": active, "task_id": id, "active": active})
		} else {
			writeJSON(w, 200, map[string]any{"ret": 0, "task": nil, "task_id": "", "active": nil})
		}
		return
	}
	key := segs[0]
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			if t := m.taskSnapshot(key); t != nil {
				writeJSON(w, 200, map[string]any{"ret": 0, "task": t})
			} else {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": "task not found", "key": key})
			}
		case http.MethodDelete:
			m.tasksMu.Lock()
			found := false
			for i, t := range m.tasks {
				if dStr(t["id"]) == key {
					m.tasks = append(m.tasks[:i], m.tasks[i+1:]...)
					found = true
					break
				}
			}
			m.tasksMu.Unlock()
			if !found {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": "task not found", "key": key})
			} else {
				writeJSON(w, 200, map[string]any{"ret": 0, "action": "cancel", "key": key})
			}
		default:
			m.fallback(w, r, "tasks")
		}
		return
	}
	if len(segs) == 2 && r.Method == http.MethodPost {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "task action not supported: " + segs[1], "key": key})
		return
	}
	m.fallback(w, r, "tasks")
}

func dStrOrNum(v any) string {
	switch n := v.(type) {
	case string:
		return n
	case float64:
		if n == float64(int64(n)) {
			return strconv.FormatInt(int64(n), 10)
		}
		return strconv.FormatFloat(n, 'f', -1, 64)
	case int:
		return strconv.Itoa(n)
	case int64:
		return strconv.FormatInt(n, 10)
	}
	return ""
}

func dHex(b []byte) string { return hex.EncodeToString(b) }
