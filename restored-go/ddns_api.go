package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func (s *Server) handleDDNS(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case path == "/api/ddnstasklist" && r.Method == http.MethodGet:
		s.ddnsTaskList(w, r)
		return
	case path == "/api/ddns":
		switch r.Method {
		case http.MethodPost:
			s.ddnsAdd(w, r)
			return
		case http.MethodPut:
			s.ddnsAlter(w, r)
			return
		case http.MethodDelete:
			s.ddnsDeleteTask(w, r)
			return
		}
	case path == "/api/ddns/configure":
		switch r.Method {
		case http.MethodGet:
			s.ddnsGetConfigure(w, r)
			return
		case http.MethodPut, http.MethodPost:
			s.ddnsPutConfigure(w, r)
			return
		}
	case path == "/api/ddns/enable" && r.Method == http.MethodGet:
		s.ddnsEnable(w, r)
		return
	case path == "/api/ddns/expanded" && r.Method == http.MethodGet:
		s.ddnsSetExpanded(w, r, false)
		return
	case path == "/api/ddns/ipsectionexpanded" && r.Method == http.MethodGet:
		s.ddnsSetExpanded(w, r, true)
		return
	case path == "/api/ddns/webhooktest" && r.Method == http.MethodPost:
		s.ddnsWebhookTest(w, r)
		return
	case path == "/api/ddns/getipfromcmdtest" && r.Method == http.MethodGet:
		s.ddnsGetIPFromCmdTest(w, r)
		return
	case path == "/api/ddns/ipv6-selection-test" && r.Method == http.MethodPost:
		s.ddnsIPv6SelectionTest(w, r)
		return
	case path == "/api/ddns/ip-source-defaults" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
		s.ddnsIPSourceDefaults(w, r)
		return
	case path == "/api/ddns/ip-source-test" && r.Method == http.MethodPost:
		s.ddnsIPSourceTest(w, r)
		return
	case path == "/api/ddns/router-providers" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"data": routerProvidersCatalog(), "ret": 0})
		return
	case path == "/api/ddns/router-test" && r.Method == http.MethodPost:
		s.ddnsRouterTest(w, r)
		return
	case path == "/api/ddns/router-ssh-host-key" && r.Method == http.MethodPost:
		s.ddnsRouterSSHHostKey(w, r)
		return
	case path == "/api/ddns/logs" && r.Method == http.MethodGet:
		s.ddnsLogs(w, r)
		return
	case path == "/api/ddns/lastlogs" && r.Method == http.MethodGet:
		s.ddnsLastLogs(w, r)
		return
	case path == "/api/ddns/credential-sources" && r.Method == http.MethodGet:
		s.ddnsCredentialSources(w, r)
		return
	case path == "/api/ddns/odhcpdclients" && r.Method == http.MethodGet:
		s.ddnsOdhcpdClients(w, r)
		return
	case path == "/api/ddns/taskorderadjustment" && r.Method == http.MethodPut:
		s.ddnsTaskOrder(w, r)
		return
	case strings.HasPrefix(path, "/api/ddns/recordOrderadjustment/") && r.Method == http.MethodPut:
		s.ddnsRecordOrder(w, r, strings.TrimPrefix(path, "/api/ddns/recordOrderadjustment/"))
		return
	case strings.HasPrefix(path, "/api/ddns/manualSync/") && r.Method == http.MethodGet:
		s.ddnsManualSync(w, r, strings.TrimPrefix(path, "/api/ddns/manualSync/"))
		return
	case strings.HasPrefix(path, "/api/ddns/task/") && r.Method == http.MethodGet:
		key := strings.TrimPrefix(path, "/api/ddns/task/")
		if key == "" || strings.Contains(key, "/") {
			break
		}
		s.ddnsQueryTask(w, r, key)
		return
	case strings.HasPrefix(path, "/api/ddns/"):
		rest := strings.TrimPrefix(path, "/api/ddns/")
		parts := strings.Split(rest, "/")
		if len(parts) == 4 && parts[2] == "option" && r.Method == http.MethodPut {
			s.ddnsRecordOption(w, r, parts[0], parts[1], parts[3])
			return
		}
		if len(parts) == 2 && parts[1] != "" && r.Method == http.MethodDelete {
			s.ddnsDeleteRecord(w, r, parts[0], parts[1])
			return
		}
	}
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

func (s *Server) ddnsTaskList(w http.ResponseWriter, r *http.Request) {
	m := s.ddns
	m.mu.Lock()
	var items []ddnsTaskListItem
	for _, t := range m.tasks {
		items = append(items, m.buildTaskListItem(t))
	}
	m.mu.Unlock()
	var data any
	if items != nil {
		data = items
	}
	writeJSON(w, 200, map[string]any{"data": data, "ret": 0})
}

func writeDDNSError(w http.ResponseWriter, status int, msg string, ret int) {
	writeJSON(w, status, map[string]any{"msg": msg, "ret": ret})
}

func (s *Server) ddnsAdd(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		writeDDNSError(w, 200, err.Error(), 1)
		return
	}
	req, err := ddnsBindTask(body)
	if err != nil {
		writeDDNSError(w, 200, err.Error(), 1)
		return
	}
	t, errMsg := s.ddns.addTask(req)
	if errMsg != "" {
		writeDDNSError(w, 200, errMsg, 2)
		return
	}
	writeJSON(w, 200, map[string]any{"msg": "", "ret": 0, "taskKey": t.TaskKey, "warning": ""})
}

func (s *Server) ddnsAlter(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	s.ddns.mu.Lock()
	existing := s.ddns.getTaskByKeyLocked(key)
	s.ddns.mu.Unlock()
	if key == "" || existing == nil {
		writeDDNSError(w, 200, "DDNS task not found", 1)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		writeDDNSError(w, 200, err.Error(), 1)
		return
	}
	req, err := ddnsBindTask(body)
	if err != nil {
		writeDDNSError(w, 200, err.Error(), 1)
		return
	}
	errMsg := s.ddns.updateTask(key, req)
	if errMsg != "" {
		writeDDNSError(w, 200, errMsg, 2)
		return
	}
	writeJSON(w, 200, map[string]any{"msg": "", "ret": 0, "warning": ""})
}

func (s *Server) ddnsDeleteTask(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	if key == "" || !s.ddns.deleteTask(key) {
		writeJSON(w, 200, map[string]any{"msg": map[string]any{}, "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{"msg": "", "ret": 0})
}

func ddnsValidLogLevel(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "debug", "info", "warn", "warning", "error":
		return true
	}
	return false
}

func (s *Server) ddnsGetConfigure(w http.ResponseWriter, r *http.Request) {
	s.ddns.mu.Lock()
	cfg := s.ddns.cfg
	s.ddns.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ddnsconfigure": cfg, "ret": 0})
}

func (s *Server) ddnsPutConfigure(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		writeDDNSError(w, 200, err.Error(), 1)
		return
	}
	var cfg ddnsConfigure
	if len(strings.TrimSpace(string(body))) > 0 {
		var wrap map[string]json.RawMessage
		if err := json.Unmarshal(body, &wrap); err != nil {
			writeDDNSError(w, 200, err.Error(), 1)
			return
		}
		if raw, ok := wrap["ddnsconfigure"]; ok && len(raw) > 0 && raw[0] == '{' {
			if err := json.Unmarshal(raw, &cfg); err != nil {
				writeDDNSError(w, 200, err.Error(), 1)
				return
			}
		} else if err := json.Unmarshal(body, &cfg); err != nil {
			writeDDNSError(w, 200, err.Error(), 1)
			return
		}
	}
	if !ddnsValidLogLevel(cfg.LogLevel) {
		cfg.LogLevel = "info"
	}
	if cfg.CustomDomainSuffix == "" {
		cfg.CustomDomainSuffix = ddnsDefaultCustomDomainSuffix
	}
	m := s.ddns
	m.mu.Lock()
	m.cfg = cfg
	m.saveLocked()
	for _, t := range m.tasks {
		m.stopRunnerLocked(t.TaskKey)
	}
	if m.cfg.Enable {
		for _, t := range m.tasks {
			if t.Enable {
				m.startRunnerLocked(t)
			}
		}
	}
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (s *Server) ddnsEnable(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	enable := ddnsParseBoolQuery(r.URL.Query().Get("enable"))
	ok, msg := s.ddns.setTaskEnabled(key, enable)
	if !ok {
		writeDDNSError(w, 200, "开关DDNS任务出错:"+msg, 1)
		return
	}
	writeJSON(w, 200, map[string]any{"msg": "", "ret": 0, "warning": ""})
}

func (s *Server) ddnsSetExpanded(w http.ResponseWriter, r *http.Request, ipSection bool) {
	key := r.URL.Query().Get("key")
	if key == "" {
		writeDDNSError(w, 200, "DDNSTaskKeyCannotBeEmpty", 1)
		return
	}
	expanded := ddnsParseBoolQuery(r.URL.Query().Get("expanded"))
	m := s.ddns
	m.mu.Lock()
	t := m.getTaskByKeyLocked(key)
	if t == nil {
		m.mu.Unlock()
		writeDDNSError(w, 200, "ItemNotFoundForKey "+key, 1)
		return
	}
	if ipSection {
		t.IPSectionExpanded = expanded
	} else {
		t.Expanded = expanded
	}
	m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"msg": "", "ret": 0})
}

func (s *Server) ddnsQueryTask(w http.ResponseWriter, r *http.Request, key string) {
	m := s.ddns
	m.mu.Lock()
	t := m.getTaskByKeyLocked(key)
	m.mu.Unlock()
	if t == nil {
		writeDDNSError(w, 200, "ItemNotFoundForKey "+key, 11)
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "task": t})
}

func (s *Server) ddnsManualSync(w http.ResponseWriter, r *http.Request, key string) {
	m := s.ddns
	m.mu.Lock()
	t := m.getTaskByKeyLocked(key)
	if t == nil {
		m.mu.Unlock()
		writeDDNSError(w, 200, "ItemNotFoundForKey "+key, 2)
		return
	}
	enabled := t.Enable
	m.mu.Unlock()
	if !enabled {
		writeDDNSError(w, 200, "DDNSTaskNotEnable", 3)
		return
	}
	m.manualSyncTask(key)
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (s *Server) ddnsRecordOption(w http.ResponseWriter, r *http.Request, taskKey, recKey, op string) {
	if taskKey == "" {
		writeDDNSError(w, 200, "DDNSTaskKeyCannotBeEmpty", 11)
		return
	}
	if recKey == "" {
		writeDDNSError(w, 200, "DDNSRecordKeyCannotBeEmpty", 11)
		return
	}
	m := s.ddns
	m.mu.Lock()
	t := m.getTaskByKeyLocked(taskKey)
	if t == nil {
		m.mu.Unlock()
		writeDDNSError(w, 200, "ItemNotFoundForKey "+taskKey, 11)
		return
	}
	var rec *ddnsSyncRecord
	for _, rr := range t.Records {
		if rr != nil && rr.Key == recKey {
			rec = rr
			break
		}
	}
	if rec == nil {
		m.mu.Unlock()
		writeDDNSError(w, 200, "ItemNotFoundForKey "+recKey, 11)
		return
	}
	wasDisabled := rec.Disable
	if op == "on" {
		rec.Disable = false
		if wasDisabled && rec.meta != nil {
			m.setRecordStatus(rec, "", "")
		}
	} else {
		rec.Disable = true
		m.setRecordStatus(rec, "SYNC_STOP", "")
	}
	m.recomputeTaskType(t)
	m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func ddnsDeleteResult(msg string, ret int) map[string]any {
	return map[string]any{
		"details":      nil,
		"failCount":    0,
		"msg":          msg,
		"ret":          ret,
		"successCount": 0,
		"totalMatched": 0,
	}
}

func (s *Server) ddnsDeleteRecord(w http.ResponseWriter, r *http.Request, taskKey, recKey string) {
	body, readErr := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	emptyBody := readErr != nil || len(strings.TrimSpace(string(body))) == 0
	deleteFromProvider := false
	if !emptyBody {
		var req struct {
			DeleteFromProvider bool `json:"deleteFromProvider"`
		}
		if err := json.Unmarshal(body, &req); err == nil {
			deleteFromProvider = req.DeleteFromProvider
		}
	}
	m := s.ddns
	m.mu.Lock()
	t := m.getTaskByKeyLocked(taskKey)
	if t == nil {
		m.mu.Unlock()
		writeDDNSError(w, http.StatusBadRequest, "ItemNotFoundForKey "+taskKey, 11)
		return
	}
	idx := -1
	for i, rr := range t.Records {
		if rr != nil && rr.Key == recKey {
			idx = i
			break
		}
	}
	if idx < 0 {
		m.mu.Unlock()
		writeDDNSError(w, 200, "ItemNotFoundForKey "+recKey, 11)
		return
	}
	providerName := ""
	if t.DNS != nil {
		providerName = strings.ToLower(t.DNS.Name)
	}
	t.Records = append(t.Records[:idx], t.Records[idx+1:]...)
	if t.Records == nil {
		t.Records = []*ddnsSyncRecord{}
	}
	m.recomputeTaskType(t)
	m.saveLocked()
	m.mu.Unlock()
	status := 200
	if emptyBody {
		status = http.StatusBadRequest
	}
	if deleteFromProvider && providerName != "" && providerName != "callback" {
		writeJSON(w, status, ddnsDeleteResult("此服务商不支持删除 DNS 记录。", 1))
		return
	}
	if deleteFromProvider && providerName == "callback" {
		writeJSON(w, status, ddnsDeleteResult("此服务商不支持删除 DNS 记录。", 1))
		return
	}
	writeJSON(w, status, ddnsDeleteResult("DeleteSuccess", 0))
}

func (s *Server) ddnsTaskOrder(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeDDNSError(w, 400, err.Error(), 1)
		return
	}
	var keys []string
	if err := json.Unmarshal(body, &keys); err != nil {
		writeDDNSError(w, 400, err.Error(), 1)
		return
	}
	m := s.ddns
	m.mu.Lock()
	existingKeys := make([]string, 0, len(m.tasks))
	byKey := map[string]*ddnsTask{}
	for _, t := range m.tasks {
		existingKeys = append(existingKeys, t.TaskKey)
		byKey[t.TaskKey] = t
	}
	ordered, errMsg := ddnsOrderAdjust(existingKeys, keys)
	if errMsg != "" {
		m.mu.Unlock()
		writeDDNSError(w, 200, errMsg, 2)
		return
	}
	newTasks := make([]*ddnsTask, 0, len(ordered))
	for _, k := range ordered {
		newTasks = append(newTasks, byKey[k])
	}
	m.tasks = newTasks
	m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (s *Server) ddnsRecordOrder(w http.ResponseWriter, r *http.Request, taskKey string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeDDNSError(w, 400, err.Error(), 22)
		return
	}
	var keys []string
	if err := json.Unmarshal(body, &keys); err != nil {
		writeDDNSError(w, 400, err.Error(), 22)
		return
	}
	m := s.ddns
	m.mu.Lock()
	t := m.getTaskByKeyLocked(taskKey)
	if t == nil {
		m.mu.Unlock()
		writeDDNSError(w, 200, "ItemNotFoundForKey "+taskKey, 33)
		return
	}
	existingKeys := make([]string, 0, len(t.Records))
	byKey := map[string]*ddnsSyncRecord{}
	for _, rec := range t.Records {
		if rec != nil {
			existingKeys = append(existingKeys, rec.Key)
			byKey[rec.Key] = rec
		}
	}
	ordered, errMsg := ddnsOrderAdjust(existingKeys, keys)
	if errMsg != "" {
		m.addLogLocked(fmt.Sprintf("DDNS 任务 %s 调整记录顺序失败：%s", taskKey, errMsg), "error")
		m.mu.Unlock()
		writeDDNSError(w, 200, errMsg, 33)
		return
	}
	newRecords := make([]*ddnsSyncRecord, 0, len(ordered))
	for _, k := range ordered {
		newRecords = append(newRecords, byKey[k])
	}
	t.Records = newRecords
	m.saveLocked()
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

// webhook test ----------------------------------------------------------------

func (s *Server) ddnsWebhookTest(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeJSON(w, 200, map[string]any{"Response": "", "msg": err.Error(), "ret": 0})
		return
	}
	var wc ddnsWebhookClient
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &wc); err != nil {
			writeJSON(w, 200, map[string]any{"Response": "", "msg": err.Error(), "ret": 0})
			return
		}
	}
	vars := ddnsWebhookTestVars()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res := ddnsWebhookDo(ctx, &wc, vars)
	msg := res.ErrMsg
	if msg == "" {
		msg = "Webhook接口调用成功"
	}
	writeJSON(w, 200, map[string]any{"Response": res.Response, "msg": msg, "ret": 0})
}

// command test ----------------------------------------------------------------

func (s *Server) ddnsGetIPFromCmdTest(w http.ResponseWriter, r *http.Request) {
	iptype := r.URL.Query().Get("iptype")
	command := r.URL.Query().Get("command")
	family := 0
	switch iptype {
	case "IPv4":
		family = 4
	case "IPv6":
		family = 6
	default:
		writeJSON(w, 200, map[string]any{"msg": "runcommand error:IP类型有误", "ret": 1})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	out, err := ddnsRunShellCommand(ctx, command)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "runcommand error:" + err.Error(), "ret": 1})
		return
	}
	ip := ddnsFirstCommandIP(out, family)
	writeJSON(w, 200, map[string]any{"output": ip, "ret": 0})
}

// ip source endpoints ---------------------------------------------------------

func ddnsValidIPSourceString(src string) bool {
	src = strings.TrimSpace(src)
	if src == "" || len(src) > 32768 {
		return false
	}
	u, err := url.Parse(src)
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "stun":
		return u.Host != ""
	case "dns":
		return u.Host != "" && strings.Trim(u.Path, "/") != ""
	}
	return false
}

func ddnsDefaultIPv6InterfaceName() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	fallback := ""
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if fallback == "" {
			fallback = ifc.Name
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ddnsIsPublicIPv6(ip) {
				return ifc.Name
			}
		}
	}
	return fallback
}

func (s *Server) ddnsIPSourceDefaults(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"data": map[string]any{"ipv6Interface": ddnsDefaultIPv6InterfaceName()}, "ret": 0})
}

func (s *Server) ddnsIPSourceTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Family  int      `json:"family"`
		Sources []string `json:"sources"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || json.Unmarshal(body, &req) != nil {
		writeDDNSError(w, http.StatusBadRequest, "IPSourceInvalidConfig", 1)
		return
	}
	if (req.Family != 4 && req.Family != 6) || len(req.Sources) == 0 {
		writeDDNSError(w, http.StatusBadRequest, "IPSourceInvalidConfig", 1)
		return
	}
	for _, src := range req.Sources {
		if !ddnsValidIPSourceString(src) {
			writeDDNSError(w, http.StatusBadRequest, "IPSourceInvalidConfig", 1)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	synthetic := &ddnsTask{TaskName: "IP source preview", HttpClientTimeout: 15, InsecureSkipVerify: false, DNS: &ddnsDNSConfig{}}
	famLabel := ddnsFamilyLabel(req.Family)
	var errs strings.Builder
	for _, src := range req.Sources {
		ip, err := s.ddns.queryIPSource(ctx, synthetic, req.Family, "url", strings.TrimSpace(src))
		if err == nil && ip != "" {
			writeJSON(w, 200, map[string]any{"ip": ip, "ret": 0})
			return
		}
		if err == nil {
			err = fmt.Errorf("Failed_to_obtain_IP_from_interface [%s][%s][]", src, famLabel)
		}
		errs.WriteString(fmt.Sprintf("[IP source preview][Interface_access_failed [%s][%s]\n]\n", strings.TrimSpace(src), err.Error()))
	}
	errs.WriteString(fmt.Sprintf("All_interfaces_querying_the_public_network_failed [%s][IP source preview]", famLabel))
	msg := errs.String()
	s.ddns.addLog(fmt.Sprintf("所有 %s 公网 IP 查询接口均失败，任务：IP source preview", famLabel), "warn")
	writeJSON(w, 200, map[string]any{"msg": msg, "ret": 1})
}

// ipv6 selection test ---------------------------------------------------------

func (s *Server) ddnsIPv6SelectionTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskKey    string `json:"taskKey"`
		Interface  string `json:"interface"`
		Filter     string `json:"filter"`
		Smart      bool   `json:"smart"`
		Preference string `json:"preference"`
		Verify     bool   `json:"verify"`
		Targets    string `json:"targets"`
		CurrentIP  string `json:"currentIP"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || (len(strings.TrimSpace(string(body))) > 0 && json.Unmarshal(body, &req) != nil) {
		writeDDNSError(w, 200, "invalid IPv6 selection options", 1)
		return
	}
	if req.TaskKey != "" {
		if s.ddns.getTaskByKey(req.TaskKey) == nil {
			writeDDNSError(w, 200, "找不到指定的 DDNS 任务。", 1)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	_ = ctx
	opts := ddnsIPv6Options{
		Interface: req.Interface, Filter: req.Filter, Smart: req.Smart,
		Preference: req.Preference, Verify: req.Verify, Targets: req.Targets,
		CurrentIP: req.CurrentIP,
	}
	res := selectLocalIPv6Address(opts, req.CurrentIP)
	data := map[string]any{"ip": res.IP, "addresses": res.Addresses}
	if res.IP == "" || res.Err != nil {
		msg := res.Message
		if msg == "" && res.Err != nil {
			msg = res.Err.Error()
		}
		if msg == "" {
			msg = "没有符合筛选条件且处于首选状态的公网 IPv6 地址。"
		}
		writeJSON(w, 200, map[string]any{"data": data, "msg": msg, "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{"data": data, "ret": 0})
}

// router endpoints ------------------------------------------------------------

func (s *Server) ddnsRouterTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskKey string              `json:"TaskKey"`
		Family  int                 `json:"Family"`
		Source  *ddnsRouterIPSource `json:"Source"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || json.Unmarshal(body, &req) != nil {
		writeDDNSError(w, http.StatusBadRequest, "RouterInvalidConfig", 1)
		return
	}
	if req.Source == nil {
		writeDDNSError(w, http.StatusBadRequest, "RouterInvalidConfig", 1)
		return
	}
	if req.TaskKey != "" && s.ddns.getTaskByKey(req.TaskKey) == nil {
		writeDDNSError(w, 200, "DDNS task not found", 1)
		return
	}
	if req.Family != 4 && req.Family != 6 {
		writeDDNSError(w, http.StatusBadRequest, "RouterInvalidConfig", 1)
		return
	}
	if err := routerValidateConnection(req.Source.Connection, req.Family); err != nil {
		msg := err.Error()
		writeDDNSError(w, 200, msg, 1)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	insp, err := ddnsInspectRouter(ctx, req.Source.Connection)
	if err != nil {
		writeDDNSError(w, 200, err.Error(), 1)
		return
	}
	writeJSON(w, 200, map[string]any{"data": insp, "msg": "", "ret": 0})
}

func (s *Server) ddnsRouterSSHHostKey(w http.ResponseWriter, r *http.Request) {
	var conn ddnsRouterIPConnection
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || json.Unmarshal(body, &conn) != nil {
		writeDDNSError(w, http.StatusBadRequest, "RouterInvalidConfig", 1)
		return
	}
	if conn.Provider == "" || conn.Protocol != "ssh" || conn.Endpoint == "" {
		writeDDNSError(w, http.StatusBadRequest, "RouterInvalidConfig", 1)
		return
	}
	_, providerExists, protocolExists := routerProviderCatalogInfo(conn.Provider, conn.Protocol)
	if !providerExists || !protocolExists {
		writeDDNSError(w, http.StatusBadRequest, "RouterInvalidConfig", 1)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	key, err := ddnsRouterSSHHostKey(ctx, conn)
	if err != nil {
		writeDDNSError(w, 200, err.Error(), 1)
		return
	}
	writeJSON(w, 200, map[string]any{"hostKey": key, "msg": "", "ret": 0})
}

// logs ------------------------------------------------------------------------

func parseQueryIntDefault(s string, def int) int {
	if strings.TrimSpace(s) == "" {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}

func (s *Server) ddnsLogs(w http.ResponseWriter, r *http.Request) {
	page := parseQueryIntDefault(r.URL.Query().Get("page"), 0)
	pageSize := parseQueryIntDefault(r.URL.Query().Get("pageSize"), 10)
	if pageSize <= 0 {
		pageSize = 10
	}
	s.ddns.logMu.Lock()
	all := make([]ddnsLogEntry, len(s.ddns.logs))
	copy(all, s.ddns.logs)
	s.ddns.logMu.Unlock()
	total := len(all)
	// newest first
	reversed := make([]ddnsLogEntry, total)
	for i := range all {
		reversed[i] = all[total-1-i]
	}
	start := 0
	if page > 1 {
		start = (page - 1) * pageSize
	}
	if start < 0 {
		start = 0
	}
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	var pageLogs []ddnsLogEntry
	if end > start {
		pageLogs = append(pageLogs, reversed[start:end]...)
	}
	loaded := end
	hasMore := loaded < total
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

func (s *Server) ddnsLastLogs(w http.ResponseWriter, r *http.Request) {
	s.ddns.logMu.Lock()
	var out []ddnsLogEntry
	if len(s.ddns.logs) > 0 {
		out = append(out, s.ddns.logs...)
		// keep newest fraction bounded while preserving chronological order
		if len(out) > 500 {
			out = out[len(out)-500:]
		}
	}
	s.ddns.logMu.Unlock()
	writeJSON(w, 200, map[string]any{"lastLogs": out, "msg": "", "partial": false, "ret": 0})
}

// odhcpd ----------------------------------------------------------------------

func (s *Server) ddnsOdhcpdClients(w http.ResponseWriter, r *http.Request) {
	path, clients, err := ddnsLoadODHCPDClients()
	if err != nil {
		s.ddns.addLog("获取 ODHCPD 设备信息失败："+err.Error(), "warn")
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "path": "", "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{"clients": clients, "path": path, "ret": 0})
}

// credential sources ----------------------------------------------------------

type ddnsCredentialSource struct {
	ID             string `json:"id"`
	Kind           string `json:"kind"`
	SourceKey      string `json:"sourceKey"`
	Provider       string `json:"provider"`
	Label          string `json:"label"`
	IDValue        string `json:"idValue"`
	SecretValue    string `json:"secretValue"`
	CallAPINetwork string `json:"callApiNetwork"`
	ProxyType      string `json:"proxyType"`
	ProxyAddr      string `json:"proxyAddr"`
	ProxyUser      string `json:"proxyUser"`
	ProxyPassword  string `json:"proxyPassword"`
}

func (s *Server) ddnsCredentialSources(w http.ResponseWriter, r *http.Request) {
	s.ddns.mu.Lock()
	sources := make([]ddnsCredentialSource, 0)
	for _, t := range s.ddns.tasks {
		if t == nil || t.DNS == nil {
			continue
		}
		src := ddnsCredentialSource{
			ID:             "ddns:" + t.TaskKey,
			Kind:           "ddns",
			SourceKey:      t.TaskKey,
			Provider:       t.DNS.Name,
			Label:          t.TaskName,
			CallAPINetwork: t.DNS.CallAPINetwork,
			ProxyType:      t.DNS.HttpClientProxyType,
			ProxyAddr:      t.DNS.HttpClientProxyAddr,
			ProxyUser:      t.DNS.HttpClientProxyUser,
			ProxyPassword:  t.DNS.HttpClientProxyPassword,
		}
		if !strings.EqualFold(strings.TrimSpace(t.DNS.Name), "callback") {
			src.IDValue = t.DNS.ID
			src.SecretValue = t.DNS.Secret
		}
		sources = append(sources, src)
	}
	s.ddns.mu.Unlock()
	writeJSON(w, 200, map[string]any{"data": sources, "ret": 0})
}
