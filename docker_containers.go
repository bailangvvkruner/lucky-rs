package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// ---------------- Docker containers ----------------

func dockerContainerView(v any) map[string]any {
	m := dMap(v)
	if m == nil {
		return nil
	}
	out := dockerDeepCopyMap(m)
	id := dStr(out["Id"])
	name := ""
	if arr := dArr(out["Names"]); len(arr) > 0 {
		name = strings.TrimPrefix(dStr(arr[0]), "/")
	}
	out["name"] = name
	short := id
	if len(short) > 12 {
		short = short[:12]
	}
	out["shortId"] = short
	project, service := "", ""
	if labels := dMap(out["Labels"]); labels != nil {
		project = dStr(labels["com.docker.compose.project"])
		if project == "" {
			project = dStr(labels["io.podman.compose.project"])
		}
		service = dStr(labels["com.docker.compose.service"])
		if service == "" {
			service = dStr(labels["io.podman.compose.service"])
		}
	}
	out["compose_project"] = project
	out["compose_service"] = service
	return out
}

func dockerDecodeLogs(b []byte) string {
	var out []byte
	i := 0
	framed := 0
	for i+8 <= len(b) {
		stream := b[i]
		l := int(b[i+4])<<24 | int(b[i+5])<<16 | int(b[i+6])<<8 | int(b[i+7])
		if stream <= 2 && b[i+1] == 0 && b[i+2] == 0 && b[i+3] == 0 && i+8+l <= len(b) {
			out = append(out, b[i+8:i+8+l]...)
			i += 8 + l
			framed++
		} else {
			break
		}
	}
	if framed > 0 && i == len(b) {
		return string(out)
	}
	return string(b)
}

func dockerDemuxBytes(b []byte) []byte {
	var out []byte
	i := 0
	framed := 0
	for i+8 <= len(b) {
		stream := b[i]
		l := int(b[i+4])<<24 | int(b[i+5])<<16 | int(b[i+6])<<8 | int(b[i+7])
		if stream <= 2 && b[i+1] == 0 && b[i+2] == 0 && b[i+3] == 0 && i+8+l <= len(b) {
			out = append(out, b[i+8:i+8+l]...)
			i += 8 + l
			framed++
		} else {
			break
		}
	}
	if framed > 0 && i == len(b) {
		return out
	}
	if framed == 0 {
		return b
	}
	out = append(out, b[i:]...)
	return out
}

func dockerDemuxStreams(b []byte) ([]byte, []byte) {
	var out, errOut []byte
	i := 0
	framed := 0
	for i+8 <= len(b) {
		stream := b[i]
		l := int(b[i+4])<<24 | int(b[i+5])<<16 | int(b[i+6])<<8 | int(b[i+7])
		if stream <= 2 && b[i+1] == 0 && b[i+2] == 0 && b[i+3] == 0 && i+8+l <= len(b) {
			if stream == 2 {
				errOut = append(errOut, b[i+8:i+8+l]...)
			} else {
				out = append(out, b[i+8:i+8+l]...)
			}
			i += 8 + l
			framed++
		} else {
			break
		}
	}
	if framed == 0 {
		return b, nil
	}
	if i < len(b) {
		out = append(out, b[i:]...)
	}
	return out, errOut
}

func (m *dockerManager) handleContainers(w http.ResponseWriter, r *http.Request, segs []string) bool {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			m.handleContainersList(w, r)
		case http.MethodPost:
			m.handleContainerCreate(w, r)
		default:
			return false
		}
		return true
	}
	switch segs[0] {
	case "stats-cached":
		if r.Method == http.MethodGet {
			m.handleStatsCachedAll(w, r)
			return true
		}
	case "group":
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, 200, map[string]any{"ret": 0})
		case http.MethodPost, http.MethodPut:
			m.handleGroupSet(w, r)
		default:
			return false
		}
		return true
	case "sort-config":
		if r.Method == http.MethodGet {
			m.handleSortConfig(w, r)
			return true
		}
		if r.Method == http.MethodPut {
			writeJSON(w, 200, map[string]any{"ret": 0})
			return true
		}
	case "sort":
		if len(segs) >= 2 {
			if r.Method == http.MethodGet {
				writeJSON(w, 200, map[string]any{"ret": 0})
				return true
			}
			if r.Method == http.MethodPut {
				m.handleSortUpdate(w, r, segs[1])
				return true
			}
		}
	}
	key := segs[0]
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			v, err := m.inspectContainer(key)
			if err != nil {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "key": key})
				return true
			}
			writeJSON(w, 200, map[string]any{"ret": 0, "available": true, "data": map[string]any{"container": v}, "container": v, "info": v})
			return true
		case http.MethodDelete:
			m.handleContainerDelete(w, r, key)
			return true
		}
		return false
	}
	action := segs[1]
	if action == "files" {
		return m.handleContainerFiles(w, r, key, segs[2:])
	}
	switch action {
	case "edit":
		if r.Method == http.MethodPost {
			b, _ := dockerReadBodyMap(r)
			writeJSON(w, 200, m.editContainer(key, b))
			return true
		}
	case "stats-cached":
		if r.Method == http.MethodGet {
			m.handleStatsCachedContainer(w, r, key)
			return true
		}
	case "compose-config":
		if r.Method == http.MethodGet {
			m.handleContainerComposeConfig(w, r, key)
			return true
		}
	case "copy":
		if r.Method == http.MethodPost {
			m.handleContainerCopy(w, r, key)
			return true
		}
	case "commit":
		if r.Method == http.MethodPost {
			m.handleContainerCommit(w, r, key)
			return true
		}
	case "export":
		if r.Method == http.MethodPost {
			m.handleContainerExport(w, r, key)
			return true
		}
	case "label":
		if r.Method == http.MethodPost || r.Method == http.MethodDelete {
			act := "set label"
			if r.Method == http.MethodDelete {
				act = "remove label"
			}
			writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("cannot %s on container %s: Docker container labels are immutable; use edit/recreate", act, key), "key": key})
			return true
		}
	}
	if r.Method == http.MethodGet || r.Method == http.MethodPost || r.Method == http.MethodDelete {
		m.handleContainerAction(w, r, key, action)
		return true
	}
	return false
}

func (m *dockerManager) handleContainersList(w http.ResponseWriter, r *http.Request) {
	all := dQueryBool(r, true, "all")
	includeNetMode := strings.EqualFold(dQuery(r, "includeNetworkMode"), "true") || dQuery(r, "includeNetworkMode") == "1" || strings.EqualFold(dQuery(r, "includeNetworkMode"), "yes")
	path := "/containers/json?all=0"
	if all {
		path = "/containers/json?all=1"
	}
	status, b, err := m.doJSON("GET", path, nil)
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
		cv := dockerContainerView(it)
		if cv == nil {
			continue
		}
		if includeNetMode {
			if id := dStr(cv["Id"]); id != "" {
				if insp, err := m.inspectContainer(id); err == nil {
					mode := ""
					if hc := dMap(insp["HostConfig"]); hc != nil {
						mode = dStr(hc["NetworkMode"])
					}
					cv["network_mode"] = mode
				}
			}
		}
		list = append(list, cv)
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "available": true, "connected": true, "containers": list, "list": list})
}

func (m *dockerManager) handleContainerCreate(w http.ResponseWriter, r *http.Request) {
	b, err := dockerReadBodyMap(r)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "invalid request body"})
		return
	}
	var config any
	if c, ok := b["config"]; ok {
		config = c
	} else {
		config = b
	}
	cm, ok := config.(map[string]any)
	if !ok || cm == nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "invalid container config"})
		return
	}
	payload := dockerDeepCopyMap(cm)
	var hostConfig any = map[string]any{}
	if hc, ok := b["hostConfig"]; ok {
		hostConfig = hc
	} else if hc, ok := b["HostConfig"]; ok {
		hostConfig = hc
	}
	if _, has := payload["HostConfig"]; !has {
		payload["HostConfig"] = hostConfig
	}
	if net, ok := b["networkingConfig"]; ok {
		if nm := dMap(net); nm != nil && len(nm) > 0 {
			payload["NetworkingConfig"] = net
		}
	}
	name := strings.TrimSpace(dFirstString(b, "name", "Name"))
	path := "/containers/create"
	if name != "" {
		path += "?name=" + dockerEnc(name)
	}
	status, bytesOut, derr := m.doJSON("POST", path, payload)
	if derr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": derr.Error()})
		return
	}
	if status < 200 || status >= 300 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker create HTTP %d: %s", status, string(bytesOut))})
		return
	}
	v, jerr := dockerJSONMap(status, bytesOut)
	if jerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": jerr.Error()})
		return
	}
	id := dStr(v["Id"])
	warnings := v["Warnings"]
	if warnings == nil {
		warnings = []any{}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "container_id": id, "id": id, "name": name, "warnings": warnings})
}

func (m *dockerManager) handleContainerDelete(w http.ResponseWriter, r *http.Request, key string) {
	force := true
	if v := strings.ToLower(dQuery(r, "force")); v != "" {
		force = !(v == "false" || v == "0" || v == "no")
	}
	removeVolumes := false
	rq := dQuery(r, "remove_volumes", "v")
	if rq != "" {
		lv := strings.ToLower(rq)
		removeVolumes = lv == "true" || lv == "1" || lv == "yes"
	}
	path := fmt.Sprintf("/containers/%s?force=%t&v=%d", dockerEnc(key), force, boolToInt(removeVolumes))
	status, b, err := m.doJSON("DELETE", path, nil)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "key": key})
		return
	}
	if (status >= 200 && status < 300) || status == 404 {
		writeJSON(w, 200, map[string]any{"ret": 0, "action": "remove", "status": status, "key": key})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker remove HTTP %d: %s", status, string(b)), "key": key})
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (m *dockerManager) handleContainerAction(w http.ResponseWriter, r *http.Request, key, action string) {
	act := strings.ToLower(action)
	var result map[string]any
	var actErr error
	switch act {
	case "logs", "log":
		tail := 300
		if v := dQuery(r, "tail"); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				tail = n
			}
		}
		if tail > 5000 {
			tail = 5000
		}
		if tail < 0 {
			tail = 0
		}
		timestamps := true
		if v := strings.ToLower(dQuery(r, "timestamps")); v != "" {
			timestamps = !(v == "false" || v == "0" || v == "no")
		}
		ts := 0
		if timestamps {
			ts = 1
		}
		path := fmt.Sprintf("/containers/%s/logs?stdout=1&stderr=1&tail=%d&timestamps=%d", dockerEnc(key), tail, ts)
		status, b, err := m.doJSON("GET", path, nil)
		if err != nil {
			actErr = err
		} else if status >= 400 {
			actErr = fmt.Errorf("docker logs HTTP %d: %s", status, string(b))
		} else {
			logs := dockerDecodeLogs(b)
			result = map[string]any{"ret": 0, "logs": logs, "text": logs}
		}
	case "rename":
		b, _ := dockerReadBodyMap(r)
		name := strings.TrimSpace(dFirstString(b, "name", "Name"))
		if name == "" {
			actErr = fmt.Errorf("container name is required")
		} else {
			status, bytesOut, err := m.doJSON("POST", fmt.Sprintf("/containers/%s/rename?name=%s", dockerEnc(key), dockerEnc(name)), map[string]any{})
			if err != nil {
				actErr = err
			} else if (status >= 200 && status < 300) || status == 204 {
				result = map[string]any{"ret": 0, "action": "rename", "name": name, "status": status}
			} else {
				actErr = fmt.Errorf("docker rename HTTP %d: %s", status, string(bytesOut))
			}
		}
	case "start", "stop", "restart", "kill", "pause", "unpause":
		path := fmt.Sprintf("/containers/%s/%s", dockerEnc(key), act)
		if act == "stop" || act == "restart" {
			path += "?t=10"
		}
		status, bytesOut, err := m.doJSON("POST", path, map[string]any{})
		if err != nil {
			actErr = err
		} else if (status >= 200 && status < 300) || status == 304 || status == 204 {
			result = map[string]any{"ret": 0, "action": act, "status": status}
		} else {
			actErr = fmt.Errorf("docker %s HTTP %d: %s", act, status, string(bytesOut))
		}
	case "remove", "delete", "rm":
		status, bytesOut, err := m.doJSON("DELETE", fmt.Sprintf("/containers/%s?force=true&v=0", dockerEnc(key)), nil)
		if err != nil {
			actErr = err
		} else if status >= 200 && status < 300 {
			result = map[string]any{"ret": 0, "action": "remove", "status": status}
		} else {
			actErr = fmt.Errorf("docker remove HTTP %d: %s", status, string(bytesOut))
		}
	case "inspect":
		v, err := m.inspectContainer(key)
		if err != nil {
			actErr = err
		} else {
			result = map[string]any{"ret": 0, "available": true, "data": map[string]any{"container": v}, "container": v, "info": v}
		}
	case "stats":
		if v := m.fetchStats(key); v != nil {
			result = map[string]any{"ret": 0, "data": v}
		} else {
			result = map[string]any{"ret": 0, "data": map[string]any{}}
		}
	case "processes":
		var found map[string]any
		lastErr := ""
		for _, psArgs := range []string{"aux", "w"} {
			status, b, err := m.doJSON("GET", fmt.Sprintf("/containers/%s/top?ps_args=%s", dockerEnc(key), psArgs), nil)
			if err != nil {
				lastErr = err.Error()
				continue
			}
			if status >= 400 {
				lastErr = fmt.Sprintf("docker top HTTP %d: %s", status, string(b))
				continue
			}
			v, jerr := dockerJSONMap(status, b)
			if jerr == nil {
				found = v
				break
			}
			lastErr = jerr.Error()
		}
		if found == nil {
			actErr = fmt.Errorf("%s", lastErr)
		} else {
			titles := found["Titles"]
			if titles == nil {
				titles = []any{}
			}
			procs := found["Processes"]
			if procs == nil {
				procs = []any{}
			}
			nested := map[string]any{"Titles": titles, "Processes": procs}
			result = map[string]any{"ret": 0, "processes": nested, "titles": titles, "data": map[string]any{"processes": nested, "titles": titles}}
		}
	default:
		actErr = fmt.Errorf("unsupported docker action: %s (method %s)", action, r.Method)
	}
	if actErr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": actErr.Error(), "action": act, "key": key})
		return
	}
	writeJSON(w, 200, result)
}

func (m *dockerManager) handleStatsCachedAll(w http.ResponseWriter, r *http.Request) {
	status, b, err := m.doJSON("GET", "/containers/json?all=1", nil)
	if err != nil {
		writeJSON(w, 200, dockerUnavailableWith(err))
		return
	}
	v, jerr := dockerJSONAny(status, b)
	if jerr != nil {
		writeJSON(w, 200, dockerUnavailableWith(jerr))
		return
	}
	rawList := dArr(v)
	list := make([]any, 0, len(rawList))
	var ids []string
	for _, it := range rawList {
		cv := dockerContainerView(it)
		if cv == nil {
			continue
		}
		list = append(list, cv)
		if dStr(cv["State"]) == "running" {
			if id := dStr(cv["Id"]); id != "" {
				ids = append(ids, id)
			}
		}
	}
	data := map[string]any{}
	for _, id := range ids {
		if st := m.fetchStats(id); st != nil {
			data[id] = st
		}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "available": true, "data": data, "stats": data, "list": list, "containers": list})
}

func (m *dockerManager) handleStatsCachedContainer(w http.ResponseWriter, r *http.Request, key string) {
	st := m.fetchStats(key)
	if st == nil {
		st = map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "data": st})
}

func dockerMetricOK(value float64, unit string) map[string]any {
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
		value = 0
	}
	return map[string]any{"state": "ok", "unit": unit, "value": value}
}

func (m *dockerManager) deltaMetrics(id string, netRx, netTx, blockRead, blockWrite float64) (float64, float64, float64, float64) {
	now := time.Now().UnixMilli()
	m.statsMu.Lock()
	defer m.statsMu.Unlock()
	var sp [4]float64
	if prev, ok := m.prevStats[id]; ok {
		dt := float64(now-prev.at) / 1000.0
		if dt > 0.05 {
			sp[0] = math.Max(netRx-prev.rx, 0) / dt
			sp[1] = math.Max(netTx-prev.tx, 0) / dt
			sp[2] = math.Max(blockRead-prev.br, 0) / dt
			sp[3] = math.Max(blockWrite-prev.bw, 0) / dt
		}
	}
	m.prevStats[id] = dockerStatPrev{rx: netRx, tx: netTx, br: blockRead, bw: blockWrite, at: now}
	return sp[0], sp[1], sp[2], sp[3]
}

func (m *dockerManager) statsNormalized(id string, raw map[string]any) map[string]any {
	cpuStats := dMap(raw["cpu_stats"])
	preCpu := dMap(raw["precpu_stats"])
	totalCPU := dNum(dMapPath(cpuStats, "cpu_usage", "total_usage"))
	preTotalCPU := dNum(dMapPath(preCpu, "cpu_usage", "total_usage"))
	sysCPU := dNum(cpuStats["system_cpu_usage"])
	preSys := dNum(preCpu["system_cpu_usage"])
	online := dNum(cpuStats["online_cpus"])
	if online <= 0 {
		online = float64(len(dArr(dMapPath(cpuStats, "cpu_usage", "percpu_usage"))))
	}
	if online < 1 {
		online = 1
	}
	cpuDelta := totalCPU - preTotalCPU
	sysDelta := sysCPU - preSys
	cpuPercent := 0.0
	if sysDelta > 0 && cpuDelta > 0 {
		cpuPercent = (cpuDelta / sysDelta) * online * 100
	}
	memUsageRaw := dNum(dMapPath(raw, "memory_stats", "usage"))
	cache := dNum(dMapPath(raw, "memory_stats", "stats", "cache"))
	memUsage := memUsageRaw
	if cache > 0 && cache < memUsageRaw {
		memUsage = memUsageRaw - cache
	}
	memLimit := dNum(dMapPath(raw, "memory_stats", "limit"))
	memPercent := 0.0
	if memLimit > 0 {
		memPercent = (memUsage / memLimit) * 100
	}
	netRx, netTx := 0.0, 0.0
	if nets := dMap(raw["networks"]); nets != nil {
		for _, n := range nets {
			nm := dMap(n)
			if nm == nil {
				continue
			}
			netRx += dNum(nm["rx_bytes"])
			netTx += dNum(nm["tx_bytes"])
		}
	}
	blockRead, blockWrite := 0.0, 0.0
	if items := dArr(dMapPath(raw, "blkio_stats", "io_service_bytes_recursive")); items != nil {
		for _, it := range items {
			im := dMap(it)
			if im == nil {
				continue
			}
			op := strings.ToLower(dStr(im["op"]))
			val := dNum(im["value"])
			if op == "read" {
				blockRead += val
			} else if op == "write" {
				blockWrite += val
			}
		}
	}
	rxSpeed, txSpeed, drSpeed, dwSpeed := m.deltaMetrics(id, netRx, netTx, blockRead, blockWrite)
	return map[string]any{
		"id":                   id,
		"stats_stale":          false,
		"metrics_schema_version": 1,
		"metrics": map[string]any{
			"cpu_percent":         dockerMetricOK(cpuPercent, "percent"),
			"memory_usage":        dockerMetricOK(memUsage, "bytes"),
			"memory_percent":      dockerMetricOK(memPercent, "percent"),
			"memory_limit":        dockerMetricOK(memLimit, "bytes"),
			"network_rx":          dockerMetricOK(netRx, "bytes"),
			"network_tx":          dockerMetricOK(netTx, "bytes"),
			"block_read":          dockerMetricOK(blockRead, "bytes"),
			"block_write":         dockerMetricOK(blockWrite, "bytes"),
			"network_rx_speed":    dockerMetricOK(rxSpeed, "bytes_per_second"),
			"network_tx_speed":    dockerMetricOK(txSpeed, "bytes_per_second"),
			"disk_read_speed":     dockerMetricOK(drSpeed, "bytes_per_second"),
			"disk_write_speed":    dockerMetricOK(dwSpeed, "bytes_per_second"),
		},
		"cpu_percent":         cpuPercent,
		"memory_usage":        memUsage,
		"memory_percent":      memPercent,
		"memory_limit":        memLimit,
		"network_rx":          netRx,
		"network_tx":          netTx,
		"block_read":          blockRead,
		"block_write":         blockWrite,
		"network_rx_speed":    rxSpeed,
		"network_tx_speed":    txSpeed,
		"disk_read_speed":     drSpeed,
		"disk_write_speed":    dwSpeed,
	}
}

func (m *dockerManager) fetchStats(id string) map[string]any {
	status, b, err := m.doJSON("GET", fmt.Sprintf("/containers/%s/stats?stream=false", dockerEnc(id)), nil)
	if err != nil || status >= 400 {
		return nil
	}
	raw, jerr := dockerJSONMap(status, b)
	if jerr != nil {
		return nil
	}
	return m.statsNormalized(id, raw)
}

// ---- container edit (recreate) ----

func dockerStringListOf(v any) []string {
	if arr, ok := v.([]any); ok {
		out := make([]string, 0, len(arr))
		for _, it := range arr {
			if s, ok := it.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func dockerRollbackOld(m *dockerManager, oldID, oldName string, oldRunning, oldPaused bool) {
	_, _, _ = m.doJSON("POST", fmt.Sprintf("/containers/%s/rename?name=%s", dockerEnc(oldID), dockerEnc(oldName)), map[string]any{})
	if oldPaused {
		_, _, _ = m.doJSON("POST", fmt.Sprintf("/containers/%s/unpause", dockerEnc(oldID)), map[string]any{})
	}
	if oldRunning {
		_, _, _ = m.doJSON("POST", fmt.Sprintf("/containers/%s/start", dockerEnc(oldID)), map[string]any{})
	}
}

func (m *dockerManager) editContainer(key string, req map[string]any) map[string]any {
	requestKey := dFirstString(req, "request_key", "requestKey")
	if requestKey != "" {
		m.editMu.Lock()
		if cached, ok := m.editResults[requestKey]; ok {
			m.editMu.Unlock()
			return dockerDeepCopyMap(cached)
		}
		m.editMu.Unlock()
	}
	old, err := m.inspectContainer(key)
	if err != nil {
		return map[string]any{"ret": 1, "msg": err.Error(), "key": key}
	}
	oldID := dStr(old["Id"])
	if oldID == "" {
		return map[string]any{"ret": 1, "msg": "container id is empty", "key": key}
	}
	oldName := strings.TrimPrefix(dStr(old["Name"]), "/")
	if oldName == "" {
		short := oldID
		if len(short) > 12 {
			short = short[:12]
		}
		oldName = short
	}
	oldRunning := dBool(dMapPath(old, "State", "Running"))
	oldPaused := dBool(dMapPath(old, "State", "Paused"))
	oldLabels := dMap(dMapPath(old, "Config", "Labels"))
	isCompose := false
	if oldLabels != nil {
		_, isCompose = oldLabels["com.docker.compose.project"]
		if !isCompose {
			_, isCompose = oldLabels["io.podman.compose.project"]
		}
	}
	acknowledge := dFirstBool(req, false, "acknowledge_compose_drift", "acknowledgeComposeDrift")
	if isCompose && !acknowledge {
		return map[string]any{"ret": 1, "code": "compose_drift_unacknowledged", "msg": "compose-managed container change requires acknowledge_compose_drift"}
	}
	newNameRaw := strings.TrimSpace(dFirstString(req, "name", "Name"))
	newName := oldName
	if newNameRaw != "" {
		newName = newNameRaw
	}
	var config map[string]any
	if c, ok := req["config"].(map[string]any); ok {
		config = dockerDeepCopyMap(c)
	} else if c, ok := req["Config"].(map[string]any); ok {
		config = dockerDeepCopyMap(c)
	}
	if config == nil {
		return map[string]any{"ret": 1, "msg": "missing container config"}
	}
	var hostConfig map[string]any
	if hc, ok := req["hostConfig"].(map[string]any); ok {
		hostConfig = dockerDeepCopyMap(hc)
	} else if hc, ok := req["HostConfig"].(map[string]any); ok {
		hostConfig = dockerDeepCopyMap(hc)
	} else {
		hostConfig = map[string]any{}
	}
	autoStart := dFirstBool(req, true, "auto_start", "autoStart")
	removeOld := dFirstBool(req, true, "remove_old", "removeOld")
	oldImage := dStr(dMapPath(old, "Config", "Image"))
	createPayload := map[string]any{}
	for k, v := range config {
		createPayload[k] = v
	}
	if img := dStr(createPayload["Image"]); img == "" {
		createPayload["Image"] = oldImage
	}
	targetImage := strings.TrimSpace(dStr(createPayload["Image"]))
	if targetImage == "" {
		return map[string]any{"ret": 1, "msg": "container image is required"}
	}
	// 换底层镜像: pull a missing target image before touching the old container.
	if targetImage != oldImage {
		if _, ok := m.inspectImage(targetImage); !ok {
			repo, tag := dockerSplitImageTag(targetImage)
			if tag == "" {
				tag = "latest"
			}
			if _, perr := m.pullStream(repo, tag); perr != nil {
				return map[string]any{"ret": 1, "code": "image_pull_failed", "msg": fmt.Sprintf("pull image %s failed: %v", targetImage, perr), "key": key}
			}
		}
	}
	newNetworkMode := dStr(hostConfig["NetworkMode"])
	if newNetworkMode == "" {
		newNetworkMode = "bridge"
	}
	oldNetworkMode := dStr(dMapPath(old, "HostConfig", "NetworkMode"))
	if oldNetworkMode == "" {
		oldNetworkMode = "bridge"
	}
	createPayload["HostConfig"] = hostConfig
	if newNetworkMode != "host" && newNetworkMode != "none" && !strings.HasPrefix(newNetworkMode, "container:") {
		endpoints := map[string]any{}
		if nets := dMap(dMapPath(old, "NetworkSettings", "Networks")); nets != nil {
			for netName, netVal := range nets {
				if netName == "bridge" || netName == "host" || netName == "none" {
					continue
				}
				keep := oldNetworkMode == newNetworkMode || newNetworkMode == "bridge" || newNetworkMode == "default" || newNetworkMode == netName
				if !keep {
					continue
				}
				netMap := dMap(netVal)
				ep := map[string]any{}
				if netMap != nil {
					if ipam, ok := netMap["IPAMConfig"]; ok && ipam != nil {
						if _, isObj := ipam.(map[string]any); isObj {
							ep["IPAMConfig"] = dockerDeepCopyAny(ipam)
						}
					}
					if arr := dArr(netMap["Aliases"]); arr != nil {
						shortID := oldID
						if len(shortID) > 12 {
							shortID = shortID[:12]
						}
						filtered := make([]any, 0)
						for _, a := range arr {
							s := dStr(a)
							if s == "" || strings.HasPrefix(oldID, s) || strings.HasPrefix(s, shortID) || s == oldName {
								continue
							}
							filtered = append(filtered, s)
						}
						if len(filtered) > 0 {
							ep["Aliases"] = filtered
						}
					}
					if links := dArr(netMap["Links"]); len(links) > 0 {
						ep["Links"] = dockerDeepCopyAny(links)
					}
					if dopts := dMap(netMap["DriverOpts"]); len(dopts) > 0 {
						ep["DriverOpts"] = dockerDeepCopyAny(dopts)
					}
					if gwp, ok := netMap["GwPriority"]; ok && gwp != nil {
						ep["GwPriority"] = dockerDeepCopyAny(gwp)
					}
				}
				endpoints[netName] = ep
			}
		}
		if len(endpoints) > 0 {
			createPayload["NetworkingConfig"] = map[string]any{"EndpointsConfig": endpoints}
		}
	}
	shortID := oldID
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	tempName := fmt.Sprintf("lucky-edit-old-%s-%s", shortID, randomHex(4))
	renamePath := fmt.Sprintf("/containers/%s/rename?name=%s", dockerEnc(oldID), dockerEnc(tempName))
	if status, b, err := m.doJSON("POST", renamePath, nil); err != nil {
		return map[string]any{"ret": 1, "msg": err.Error(), "key": key}
	} else if status < 200 || status >= 300 {
		return map[string]any{"ret": 1, "msg": fmt.Sprintf("docker rename old HTTP %d: %s", status, string(b)), "key": key}
	}
	rollback := func() {
		dockerRollbackOld(m, oldID, oldName, oldRunning, oldPaused)
	}
	if oldPaused {
		status, b, err := m.doJSON("POST", fmt.Sprintf("/containers/%s/unpause", dockerEnc(oldID)), map[string]any{})
		if err != nil {
			rollback()
			return map[string]any{"ret": 1, "msg": err.Error(), "key": key}
		}
		if status < 200 || status >= 300 {
			rollback()
			return map[string]any{"ret": 1, "msg": fmt.Sprintf("docker unpause old HTTP %d: %s", status, string(b)), "key": key}
		}
	}
	if oldRunning {
		status, b, err := m.doJSON("POST", fmt.Sprintf("/containers/%s/stop?t=10", dockerEnc(oldID)), map[string]any{})
		if err != nil {
			rollback()
			return map[string]any{"ret": 1, "msg": err.Error(), "key": key}
		}
		if !((status >= 200 && status < 300) || status == 304) {
			rollback()
			return map[string]any{"ret": 1, "msg": fmt.Sprintf("docker stop old HTTP %d: %s", status, string(b)), "key": key}
		}
	}
	createPath := fmt.Sprintf("/containers/create?name=%s", dockerEnc(newName))
	status, bytesOut, err := m.doJSON("POST", createPath, createPayload)
	if err != nil {
		rollback()
		return map[string]any{"ret": 1, "msg": err.Error(), "key": key}
	}
	if status < 200 || status >= 300 {
		rollback()
		return map[string]any{"ret": 1, "msg": fmt.Sprintf("docker create HTTP %d: %s", status, string(bytesOut)), "key": key}
	}
	created, jerr := dockerJSONMap(status, bytesOut)
	if jerr != nil {
		rollback()
		return map[string]any{"ret": 1, "msg": jerr.Error(), "key": key}
	}
	newID := dStr(created["Id"])
	if newID == "" {
		rollback()
		return map[string]any{"ret": 1, "msg": "docker create returned no container id", "key": key}
	}
	shouldStart := oldRunning || autoStart
	var warnings []any
	if arr, ok := created["Warnings"].([]any); ok {
		warnings = arr
	} else {
		warnings = []any{}
	}
	if shouldStart {
		status, b, err := m.doJSON("POST", fmt.Sprintf("/containers/%s/start", dockerEnc(newID)), map[string]any{})
		failed := false
		var failMsg string
		if err != nil {
			failed = true
			failMsg = err.Error()
		} else if !((status >= 200 && status < 300) || status == 304) {
			failed = true
			failMsg = fmt.Sprintf("docker start new HTTP %d: %s", status, string(b))
		}
		if failed {
			_, _, _ = m.doJSON("DELETE", fmt.Sprintf("/containers/%s?force=true&v=0", dockerEnc(newID)), nil)
			rollback()
			return map[string]any{"ret": 1, "msg": failMsg, "key": key, "new_container_id": newID}
		}
	}
	cleanupErrors := []any{}
	cleanupPending := false
	if removeOld {
		status, b, err := m.doJSON("DELETE", fmt.Sprintf("/containers/%s?force=true&v=0", dockerEnc(oldID)), nil)
		if err != nil {
			cleanupErrors = append(cleanupErrors, err.Error())
		} else if !(status >= 200 && status < 300 || status == 404) {
			cleanupErrors = append(cleanupErrors, fmt.Sprintf("docker remove old HTTP %d: %s", status, string(b)))
		}
		cleanupPending = len(cleanupErrors) > 0
	}
	statusText := "success"
	if cleanupPending || len(warnings) > 0 {
		statusText = "success_with_warnings"
	}
	pendingOld := []any{}
	cleanupStatus := "completed"
	if cleanupPending {
		cleanupStatus = "pending"
		pendingOld = append(pendingOld, oldID)
	}
	resp := map[string]any{
		"ret":              0,
		"status":           statusText,
		"container_id":     newID,
		"id":               newID,
		"name":             newName,
		"old_container_id": oldID,
		"old_name":         oldName,
		"warnings":         warnings,
		"cleanup": map[string]any{
			"status":                   cleanupStatus,
			"pending_old_container_ids": pendingOld,
			"errors":                   cleanupErrors,
		},
	}
	if len(warnings) > 0 {
		resp["warnings"] = warnings
	}
	if requestKey != "" {
		m.editMu.Lock()
		m.editResults[requestKey] = dockerDeepCopyMap(resp)
		m.editMu.Unlock()
	}
	return resp
}

// ---- container compose-config / copy / commit / export ----

func (m *dockerManager) handleContainerComposeConfig(w http.ResponseWriter, r *http.Request, key string) {
	insp, err := m.inspectContainer(key)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "key": key})
		return
	}
	name := strings.TrimPrefix(dStr(insp["Name"]), "/")
	image := dStr(dMapPath(insp, "Config", "Image"))
	restart := dStr(dMapPath(insp, "HostConfig", "RestartPolicy", "Name"))
	if restart == "" {
		restart = "no"
	}
	var yaml strings.Builder
	yaml.WriteString("services:\n")
	svc := name
	if svc == "" {
		svc = "container"
	}
	yaml.WriteString("  " + svc + ":\n")
	yaml.WriteString("    image: " + image + "\n")
	if name != "" {
		yaml.WriteString("    container_name: " + name + "\n")
	}
	if restart != "no" {
		yaml.WriteString("    restart: " + restart + "\n")
	}
	if envs := dArr(dMapPath(insp, "Config", "Env")); len(envs) > 0 {
		yaml.WriteString("    environment:\n")
		for _, e := range envs {
			s := dStr(e)
			if k, v, ok := strings.Cut(s, "="); ok {
				yaml.WriteString("      " + k + ": \"" + strings.ReplaceAll(v, "\"", "\\\"") + "\"\n")
			} else if s != "" {
				yaml.WriteString("      " + s + ": \"\"\n")
			}
		}
	}
	if ports := dMap(dMapPath(insp, "HostConfig", "PortBindings")); len(ports) > 0 {
		lines := []string{}
		for cp, binds := range ports {
			for _, b := range dArr(binds) {
				bm := dMap(b)
				hp := dStr(bm["HostPort"])
				cport := cp
				if i := strings.IndexByte(cport, '/'); i >= 0 {
					cport = cport[:i]
				}
				if hp != "" {
					lines = append(lines, "      - \""+hp+":"+cport+"\"\n")
				} else if cport != "" {
					lines = append(lines, "      - \""+cport+"\"\n")
				}
			}
		}
		if len(lines) > 0 {
			yaml.WriteString("    ports:\n")
			for _, ln := range lines {
				yaml.WriteString(ln)
			}
		}
	}
	content := yaml.String()
	writeJSON(w, 200, map[string]any{"ret": 0, "content": content, "config": content, "yaml": content, "name": name})
}

func (m *dockerManager) handleContainerCopy(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	newName := strings.TrimSpace(dFirstString(b, "name", "Name"))
	if newName == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "name is required"})
		return
	}
	old, err := m.inspectContainer(key)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "key": key})
		return
	}
	config, _ := old["Config"].(map[string]any)
	payload := map[string]any{}
	for k, v := range config {
		payload[k] = dockerDeepCopyAny(v)
	}
	payload["HostConfig"] = dockerDeepCopyAny(old["HostConfig"])
	delete(payload, "Domainname")
	status, bytesOut, derr := m.doJSON("POST", fmt.Sprintf("/containers/create?name=%s", dockerEnc(newName)), payload)
	if derr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": derr.Error()})
		return
	}
	if status < 200 || status >= 300 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker create HTTP %d: %s", status, string(bytesOut))})
		return
	}
	v, jerr := dockerJSONMap(status, bytesOut)
	if jerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": jerr.Error()})
		return
	}
	id := dStr(v["Id"])
	wr := v["Warnings"]
	if wr == nil {
		wr = []any{}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "container_id": id, "id": id, "name": newName, "warnings": wr})
}

func (m *dockerManager) handleContainerCommit(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	repo := strings.TrimSpace(dFirstString(b, "repo", "repository", "image"))
	tag := strings.TrimSpace(dFirstString(b, "tag"))
	if tag == "" {
		tag = "latest"
	}
	path := fmt.Sprintf("/commit?container=%s", dockerEnc(key))
	if repo != "" {
		path += "&repo=" + dockerEnc(repo)
		if tag != "" {
			path += "&tag=" + dockerEnc(tag)
		}
	}
	status, bytesOut, err := m.doJSON("POST", path, map[string]any{})
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	if status < 200 || status >= 300 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker commit HTTP %d: %s", status, string(bytesOut))})
		return
	}
	v, jerr := dockerJSONMap(status, bytesOut)
	if jerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": jerr.Error()})
		return
	}
	id := dStr(v["Id"])
	writeJSON(w, 200, map[string]any{"ret": 0, "action": "commit", "image_id": id, "id": id, "repository": repo, "tag": tag})
}

func (m *dockerManager) handleContainerExport(w http.ResponseWriter, r *http.Request, key string) {
	status, rc, cleanup, err := m.openStream("GET", fmt.Sprintf("/containers/%s/export", dockerEnc(key)), nil, "")
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	defer cleanup()
	if status < 200 || status >= 300 {
		b, _ := io.ReadAll(io.LimitReader(rc, 64*1024))
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker export HTTP %d: %s", status, string(b))})
		return
	}
	short := key
	if len(short) > 12 {
		short = short[:12]
	}
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.tar\"", short))
	w.WriteHeader(200)
	_, _ = io.Copy(w, rc)
}

// ---- groups / sort prefs ----

func (m *dockerManager) handleGroupSet(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	container := strings.TrimSpace(dFirstString(b, "containerName", "container_name", "name"))
	group := strings.TrimSpace(dFirstString(b, "groupKey", "group_key"))
	if group == "" {
		group = "default"
	}
	if container == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "container name is required"})
		return
	}
	m.updateDockerField(func(root map[string]any) {
		cm := dMap(root["container_groups"])
		if cm == nil {
			cm = map[string]any{}
			root["container_groups"] = cm
		}
		if group == "" || group == "default" {
			delete(cm, container)
		} else {
			cm[container] = group
		}
	})
	writeJSON(w, 200, map[string]any{"ret": 0, "containerName": container, "groupKey": group})
}

func (m *dockerManager) handleSortConfig(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	sortRaw := dMap(rootSort(m.root))
	var sortOut map[string]any
	if sortRaw == nil {
		sortOut = map[string]any{"flat_order": []any{}, "compose_group_order": []any{}, "compose_container_orders": map[string]any{}, "custom_group_order": []any{}, "custom_container_orders": map[string]any{}}
	} else {
		getArr := func(k string) any {
			if v, ok := sortRaw[k]; ok && v != nil {
				return v
			}
			return []any{}
		}
		getObj := func(k string) any {
			if v, ok := sortRaw[k]; ok && v != nil {
				return v
			}
			return map[string]any{}
		}
		sortOut = map[string]any{
			"flat_order":               getArr("flat_order"),
			"compose_group_order":      getArr("compose_group_order"),
			"compose_container_orders": getObj("compose_container_orders"),
			"custom_group_order":       getArr("custom_group_order"),
			"custom_container_orders":  getObj("custom_container_orders"),
		}
	}
	mapping := dockerDeepCopyMap(dMap(m.root["container_groups"]))
	m.mu.Unlock()
	if mapping == nil {
		mapping = map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "sort": sortOut, "mapping": mapping})
}

func rootSort(root map[string]any) any {
	return root["sort"]
}

func (m *dockerManager) handleSortUpdate(w http.ResponseWriter, r *http.Request, kind string) {
	b, _ := dockerReadBodyMap(r)
	kind = strings.ToLower(kind)
	m.updateDockerField(func(root map[string]any) {
		sortMap := dMap(root["sort"])
		if sortMap == nil {
			sortMap = map[string]any{}
			root["sort"] = sortMap
		}
		switch kind {
		case "flat":
			if v, ok := b["orderList"]; ok {
				sortMap["flat_order"] = v
			} else if v, ok := b["order_list"]; ok {
				sortMap["flat_order"] = v
			} else {
				sortMap["flat_order"] = []any{}
			}
		case "compose":
			if v, ok := b["groupOrder"]; ok {
				sortMap["compose_group_order"] = v
			} else if v, ok := b["group_order"]; ok {
				sortMap["compose_group_order"] = v
			} else {
				sortMap["compose_group_order"] = []any{}
			}
			if v, ok := b["containerOrders"]; ok {
				sortMap["compose_container_orders"] = v
			} else if v, ok := b["container_orders"]; ok {
				sortMap["compose_container_orders"] = v
			} else {
				sortMap["compose_container_orders"] = map[string]any{}
			}
		case "custom":
			if v, ok := b["groupOrder"]; ok {
				sortMap["custom_group_order"] = v
			} else if v, ok := b["group_order"]; ok {
				sortMap["custom_group_order"] = v
			} else {
				sortMap["custom_group_order"] = []any{}
			}
			if v, ok := b["containerOrders"]; ok {
				sortMap["custom_container_orders"] = v
			} else if v, ok := b["container_orders"]; ok {
				sortMap["custom_container_orders"] = v
			} else {
				sortMap["custom_container_orders"] = map[string]any{}
			}
		}
		if cgUpdates := dMap(b["containerGroupMap"]); len(cgUpdates) > 0 {
			cg := dMap(root["container_groups"])
			if cg == nil {
				cg = map[string]any{}
				root["container_groups"] = cg
			}
			for k, v := range cgUpdates {
				s := dStr(v)
				if s == "" || s == "default" {
					delete(cg, k)
				} else {
					cg[k] = v
				}
			}
		}
	})
	writeJSON(w, 200, map[string]any{"ret": 0, "kind": kind})
}

// ---- container files dispatcher (implemented in docker_files.go) ----

func (m *dockerManager) handleContainerFiles(w http.ResponseWriter, r *http.Request, key string, sub []string) bool {
	if len(sub) == 0 {
		if r.Method == http.MethodDelete {
			m.handleFilesDelete(w, r, key)
			return true
		}
		return false
	}
	switch sub[0] {
	case "list":
		if r.Method == http.MethodGet {
			m.handleFilesList(w, r, key)
			return true
		}
	case "read":
		if r.Method == http.MethodGet {
			m.handleFilesRead(w, r, key)
			return true
		}
	case "download.withoutcompression":
		if r.Method == http.MethodGet {
			m.handleFilesDownload(w, r, key)
			return true
		}
	case "write":
		if r.Method == http.MethodPost {
			m.handleFilesWrite(w, r, key)
			return true
		}
	case "upload":
		if r.Method == http.MethodPost {
			m.handleFilesUpload(w, r, key)
			return true
		}
	case "mkdir":
		if r.Method == http.MethodPost {
			m.handleFilesMkdir(w, r, key)
			return true
		}
	case "touch":
		if r.Method == http.MethodPost {
			m.handleFilesTouch(w, r, key)
			return true
		}
	case "rename":
		if r.Method == http.MethodPost {
			m.handleFilesRename(w, r, key)
			return true
		}
	case "chmod":
		if r.Method == http.MethodPost {
			m.handleFilesChmod(w, r, key)
			return true
		}
	case "copy":
		if r.Method == http.MethodPost {
			m.handleFilesCopy(w, r, key)
			return true
		}
	case "search":
		if r.Method == http.MethodPost {
			m.handleFilesSearch(w, r, key)
			return true
		}
	case "resolve-link":
		if r.Method == http.MethodGet {
			m.handleFilesResolve(w, r, key)
			return true
		}
	case "preview-archive":
		if r.Method == http.MethodGet {
			m.handleFilesPreview(w, r, key)
			return true
		}
	case "compress":
		if r.Method == http.MethodPost {
			m.handleFilesCompress(w, r, key)
			return true
		}
	case "compress-async":
		if r.Method == http.MethodPost {
			m.handleFilesCompressAsync(w, r, key)
			return true
		}
	case "decompress":
		if r.Method == http.MethodPost {
			m.handleFilesDecompress(w, r, key)
			return true
		}
	case "decompress-async":
		if r.Method == http.MethodPost {
			m.handleFilesDecompressAsync(w, r, key)
			return true
		}
	}
	return false
}

// ---- import helpers for using encoding/json in this file ----
var _ = json.Marshal
var _ = bytes.NewReader
var _ = os.Stat
