package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

type wolManager struct {
	mu              sync.Mutex
	dir             string
	path            string
	devices         []map[string]any
	groups          []map[string]any
	groupRevision   int
	serverCfg       map[string]any
	clientCfg       map[string]any
	sshConnections  []map[string]any
	logs            []map[string]any
	securityConfig  map[string]any
}

func cloneMapMap(in map[string]any) map[string]any {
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

func cloneAnySlice(in []map[string]any) []map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(in))
	for _, m := range in {
		out = append(out, cloneMapMap(m))
	}
	return out
}

func randomKeyAlphaNum(n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = chars[int(b[i])%len(chars)]
	}
	return string(b)
}

func newWOLManager(dataDir string) *wolManager {
	m := &wolManager{
		dir:            dataDir,
		path:           filepath.Join(dataDir, "lucky_wol.lkcf"),
		groups:         []map[string]any{{"Key": "default", "Name": "", "Collapsed": false}},
		groupRevision:  0,
		serverCfg:      map[string]any{},
		clientCfg:      map[string]any{},
		securityConfig: map[string]any{"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""},
	}
	// Embedded official default config.
	if b, err := embeddedData.ReadFile("data/wol_config.json"); err == nil {
		var tmpl map[string]any
		if json.Unmarshal(b, &tmpl) == nil {
			m.applyConfigMap(tmpl)
		}
	}
	if len(m.groups) == 0 {
		m.groups = []map[string]any{{"Key": "default", "Name": "", "Collapsed": false}}
	}
	if b, err := os.ReadFile(m.path); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			var conf map[string]any
			if json.Unmarshal(plain, &conf) == nil {
				m.applyConfigMap(conf)
			}
		}
	}
	m.ensureGroupDefault()
	return m
}

func (m *wolManager) ensureGroupDefault() {
	for _, g := range m.groups {
		if stringField(g, "Key") == "default" {
			return
		}
	}
	m.groups = append([]map[string]any{{"Key": "default", "Name": "", "Collapsed": false}}, m.groups...)
}

func (m *wolManager) applyConfigMap(conf map[string]any) {
	if list, ok := conf["WOLDeviceList"].([]any); ok {
		m.devices = make([]map[string]any, 0, len(list))
		for _, v := range list {
			if mm, ok := v.(map[string]any); ok {
				m.devices = append(m.devices, normalizeWOLDevice(mm))
			}
		}
	} else if conf["WOLDeviceList"] == nil {
		m.devices = nil
	}
	if groups, ok := conf["DeviceGroups"].([]any); ok && len(groups) > 0 {
		m.groups = make([]map[string]any, 0, len(groups))
		for _, v := range groups {
			if mm, ok := v.(map[string]any); ok {
				m.groups = append(m.groups, map[string]any{
					"Key":       stringField(mm, "Key"),
					"Name":      stringField(mm, "Name"),
					"Collapsed": boolField(mm, "Collapsed"),
				})
			}
		}
	}
	if v, ok := conf["GroupRevision"].(float64); ok {
		m.groupRevision = int(v)
	}
	if svc, ok := conf["WOLServiceConfigure"].(map[string]any); ok {
		if srv, ok := svc["Server"].(map[string]any); ok {
			m.serverCfg = cloneMapMap(srv)
		}
		if cli, ok := svc["Client"].(map[string]any); ok {
			m.clientCfg = cloneMapMap(cli)
		}
	}
	if sc, ok := conf["securityConfig"].(map[string]any); ok {
		m.securityConfig = cloneMapMap(sc)
	}
	if conns, ok := conf["SSHConnections"].([]any); ok {
		m.sshConnections = nil
		for _, v := range conns {
			if mm, ok := v.(map[string]any); ok {
				m.sshConnections = append(m.sshConnections, cloneMapMap(mm))
			}
		}
	}
}

func (m *wolManager) saveLocked() error {
	conf := map[string]any{
		"WOLDeviceList":      nil,
		"WOLServiceConfigure": map[string]any{"Server": m.serverCfg, "Client": m.clientCfg},
		"securityConfig":     m.securityConfig,
		"SSHConnections":     nil,
		"DeviceGroups":       m.groups,
		"GroupRevision":      m.groupRevision,
	}
	if len(m.devices) > 0 {
		list := make([]map[string]any, 0, len(m.devices))
		for _, d := range m.devices {
			list = append(list, stripWOLComputed(d))
		}
		conf["WOLDeviceList"] = list
	}
	if len(m.sshConnections) > 0 {
		conf["SSHConnections"] = m.sshConnections
	}
	b, _ := json.MarshalIndent(conf, "", "  ")
	return writeLKCFFile(m.path, append(b, '\n'))
}

func numField(m map[string]any, key string, def int) int {
	if v, ok := m[key]; ok {
		switch n := v.(type) {
		case float64:
			return int(n)
		case int:
			return n
		case json.Number:
			if i, err := n.Int64(); err == nil {
				return int(i)
			}
		case string:
			if i, err := strconv.Atoi(n); err == nil {
				return i
			}
		}
	}
	return def
}

func boolField(m map[string]any, key string) bool {
	if v, ok := m[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func stringSliceField(m map[string]any, key string) []string {
	out := []string{}
	if v, ok := m[key]; ok {
		switch arr := v.(type) {
		case []any:
			for _, x := range arr {
				s := strings.TrimSpace(fmt.Sprint(x))
				if s != "" {
					out = append(out, s)
				}
			}
		case []string:
			for _, x := range arr {
				if s := strings.TrimSpace(x); s != "" {
					out = append(out, s)
				}
			}
		case string:
			for _, line := range strings.Split(arr, "\n") {
				if s := strings.TrimSpace(line); s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func normalizeWOLDevice(in map[string]any) map[string]any {
	d := cloneMapMap(in)
	if stringField(d, "Key") == "" {
		d["Key"] = randomKeyAlphaNum(8)
	}
	if _, ok := d["GroupKey"]; !ok || stringField(d, "GroupKey") == "" {
		d["GroupKey"] = "default"
	}
	if _, ok := d["DeviceName"]; !ok {
		d["DeviceName"] = ""
	}
	if _, ok := d["MacList"]; !ok {
		d["MacList"] = []string{}
	}
	if _, ok := d["BroadcastIPs"]; !ok {
		d["BroadcastIPs"] = []string{}
	}
	if _, ok := d["ProbeTargets"]; !ok {
		d["ProbeTargets"] = []string{}
	}
	if _, ok := d["ProbeIntervalSeconds"]; !ok || numField(d, "ProbeIntervalSeconds", 0) <= 0 {
		d["ProbeIntervalSeconds"] = 15
	}
	if _, ok := d["ProbeFailureThreshold"]; !ok || numField(d, "ProbeFailureThreshold", 0) <= 0 {
		d["ProbeFailureThreshold"] = 3
	}
	if _, ok := d["Port"]; !ok || numField(d, "Port", 0) <= 0 {
		d["Port"] = 9
	}
	if _, ok := d["Relay"]; !ok {
		d["Relay"] = true
	}
	if _, ok := d["Repeat"]; !ok || numField(d, "Repeat", 0) <= 0 {
		d["Repeat"] = 5
	}
	if _, ok := d["ShutdownMode"]; !ok {
		d["ShutdownMode"] = ""
	}
	if _, ok := d["WakeMode"]; !ok {
		d["WakeMode"] = ""
	}
	if _, ok := d["ProbeMode"]; !ok {
		d["ProbeMode"] = ""
	}
	if sshShutdown, ok := d["SSHShutdown"].(map[string]any); ok {
		sd := cloneMapMap(sshShutdown)
		defaults := map[string]any{
			"Platform": "", "Host": "", "Port": 22, "Username": "", "AuthMode": "password",
			"HostKeyFingerprint": "", "Command": "", "TimeoutSeconds": 15,
		}
		for k, v := range defaults {
			if _, ok := sd[k]; !ok {
				sd[k] = v
			}
		}
		d["SSHShutdown"] = sd
	} else {
		d["SSHShutdown"] = map[string]any{
			"Platform": "", "Host": "", "Port": 22, "Username": "", "AuthMode": "password",
			"HostKeyFingerprint": "", "Command": "", "TimeoutSeconds": 15,
		}
	}
	for _, key := range []string{"SSHWake", "SSHProbe"} {
		sub, ok := d[key].(map[string]any)
		if !ok {
			sub = map[string]any{}
			d[key] = sub
		}
		if key == "SSHWake" {
			if _, ok := sub["ConnectionID"]; !ok {
				sub["ConnectionID"] = ""
			}
			if _, ok := sub["Command"]; !ok {
				sub["Command"] = ""
			}
		} else {
			if _, ok := sub["ConnectionID"]; !ok {
				sub["ConnectionID"] = ""
			}
			if _, ok := sub["Platform"]; !ok {
				sub["Platform"] = ""
			}
		}
	}
	for _, k := range []string{"SSHConnections", "SSHShutdownConnectionID", "UpdateTime"} {
		if _, ok := d[k]; !ok {
			switch k {
			case "SSHConnections":
				d[k] = nil
			case "SSHShutdownConnectionID":
				d[k] = ""
			default:
				d[k] = time.Now().Unix()
			}
		}
	}
	// IoT fields.
	for k, def := range map[string]any{
		"IOT_DianDeng_Enable": false, "IOT_DianDeng_AUTHKEY": "", "IOT_DianDeng_InsecureSkipVerify": false,
		"IOT_DianDengBindComponentEnable": false, "IOT_DianDengBindComponent": "",
		"IOT_Bemfa_Enable": false, "IOT_Bemfa_SecretKey": "", "IOT_Bemfa_Topic": "", "IOT_Bemfa_InsecureSkipVerify": false,
	} {
		if _, ok := d[k]; !ok {
			d[k] = def
		}
	}
	return d
}

func stripWOLComputed(d map[string]any) map[string]any {
	out := cloneMapMap(d)
	for _, k := range []string{
		"State", "OnlineMacList", "ConnectionState", "ConnectedMacList", "ReachabilityState",
		"ReachableTargetList", "Probe", "StateConflict", "CanShutdown", "CanWakeup",
		"DianDengClientState", "BemfaClientState",
	} {
		delete(out, k)
	}
	return out
}

func wolDeviceWithComputed(d map[string]any) map[string]any {
	out := cloneMapMap(d)
	out["State"] = "Unknown"
	out["OnlineMacList"] = nil
	out["ConnectionState"] = "Unknown"
	out["ConnectedMacList"] = nil
	out["ReachabilityState"] = ""
	out["ReachableTargetList"] = nil
	out["Probe"] = map[string]any{
		"Enabled": false, "State": "", "Targets": nil, "ReachableTargets": nil, "FailedTargets": nil,
		"LastCheckedAt": 0, "RTTMs": 0, "Error": "", "ExecutionFailed": false, "LastValidAt": 0,
		"LastValidState": "", "ConsecutiveFailures": 0, "FailureThreshold": 0,
	}
	out["StateConflict"] = false
	out["CanShutdown"] = false
	out["CanWakeup"] = true
	out["DianDengClientState"] = "NotSet"
	out["BemfaClientState"] = "NotSet"
	return out
}

func (m *wolManager) findDeviceLocked(key string) (int, map[string]any) {
	for i, d := range m.devices {
		if stringField(d, "Key") == key {
			return i, d
		}
	}
	return -1, nil
}

func (m *wolManager) handle(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case path == "/api/wol/devices" && r.Method == http.MethodGet:
		m.mu.Lock()
		defer m.mu.Unlock()
		var list any
		if len(m.devices) > 0 {
			arr := make([]map[string]any, 0, len(m.devices))
			for _, d := range m.devices {
				arr = append(arr, wolDeviceWithComputed(d))
			}
			list = arr
		}
		var lastLogs any
		if len(m.logs) > 0 {
			lastLogs = m.logs[len(m.logs)-1]
		}
		writeJSON(w, 200, map[string]any{
			"groupRevision": m.groupRevision,
			"groups":        m.groups,
			"lastLogs":      lastLogs,
			"list":          list,
			"logsError":     "",
			"logsPartial":   false,
			"ret":           0,
		})
		return
	case path == "/api/wol/devices_lite" && r.Method == http.MethodGet:
		m.mu.Lock()
		defer m.mu.Unlock()
		var list any
		if len(m.devices) > 0 {
			arr := make([]map[string]any, 0, len(m.devices))
			for _, d := range m.devices {
				arr = append(arr, map[string]any{
					"Key":         d["Key"],
					"DeviceName":  d["DeviceName"],
					"GroupKey":    d["GroupKey"],
					"MacList":     d["MacList"],
					"BroadcastIPs": d["BroadcastIPs"],
					"Port":        d["Port"],
				})
			}
			list = arr
		}
		writeJSON(w, 200, map[string]any{"list": list, "ret": 0})
		return
	case path == "/api/wol/device" && r.Method == http.MethodPost:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		key := stringField(body, "Key")
		if key == "" {
			for {
				key = randomKeyAlphaNum(8)
				if i, _ := m.findDeviceLocked(key); i < 0 {
					break
				}
			}
		} else if i, _ := m.findDeviceLocked(key); i >= 0 {
			body["Key"] = randomKeyAlphaNum(8)
		}
		body["Key"] = key
		body["UpdateTime"] = time.Now().Unix()
		dev := normalizeWOLDevice(body)
		m.devices = append(m.devices, dev)
		m.groupRevision++
		if err := m.saveLocked(); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0})
		return
	case path == "/api/wol/device" && r.Method == http.MethodPut:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		key := stringField(body, "Key")
		i, old := m.findDeviceLocked(key)
		if i < 0 {
			writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 1})
			return
		}
		merged := cloneMapMap(old)
		for k, v := range body {
			merged[k] = v
		}
		merged["Key"] = key
		merged["UpdateTime"] = time.Now().Unix()
		m.devices[i] = normalizeWOLDevice(merged)
		m.groupRevision++
		if err := m.saveLocked(); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0})
		return
	case path == "/api/wol/device" && r.Method == http.MethodDelete:
		key := r.URL.Query().Get("key")
		m.mu.Lock()
		defer m.mu.Unlock()
		i, _ := m.findDeviceLocked(key)
		if i < 0 {
			writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 1})
			return
		}
		m.devices = append(m.devices[:i], m.devices[i+1:]...)
		m.groupRevision++
		if err := m.saveLocked(); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0})
		return
	case path == "/api/wol/device/wakeup" && r.Method == http.MethodGet:
		key := r.URL.Query().Get("key")
		m.mu.Lock()
		_, dev := m.findDeviceLocked(key)
		if dev == nil {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 1})
			return
		}
		devCopy := cloneMapMap(dev)
		m.mu.Unlock()
		if err := wakeWOLDevice(devCopy); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		m.mu.Lock()
		m.logs = append(m.logs, map[string]any{
			"Time": time.Now().Format("2006-01-02 15:04:05"), "DeviceKey": key,
			"DeviceName": stringField(devCopy, "DeviceName"), "Action": "wakeup", "Message": "唤醒魔术包已发送",
		})
		if len(m.logs) > 200 {
			m.logs = m.logs[len(m.logs)-200:]
		}
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0})
		return
	case path == "/api/wol/device/shutdown" && r.Method == http.MethodPost:
		key := r.URL.Query().Get("key")
		m.mu.Lock()
		_, dev := m.findDeviceLocked(key)
		if dev == nil {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 1})
			return
		}
		devCopy := cloneMapMap(dev)
		conn := m.resolveDeviceSSHShutdownLocked(devCopy)
		m.mu.Unlock()
		if conn == nil {
			writeJSON(w, 200, map[string]any{"msg": "SSHConfigInvalid", "ret": 1})
			return
		}
		if err := wolRunSSHCommand(conn, stringField(devCopy, "DeviceName")); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0})
		return
	case path == "/api/wol/groups" && r.Method == http.MethodPut:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if rev, ok := body["Revision"].(float64); ok {
			if int(rev) != m.groupRevision {
				writeJSON(w, 200, map[string]any{"msg": "Revision conflict", "ret": 1})
				return
			}
		}
		groupsRaw, _ := body["Groups"].([]any)
		if groupsRaw == nil {
			if arr, ok := body["groups"].([]any); ok {
				groupsRaw = arr
			}
		}
		newGroups := make([]map[string]any, 0, len(groupsRaw)+1)
		seen := map[string]bool{}
		for _, gv := range groupsRaw {
			gm, ok := gv.(map[string]any)
			if !ok {
				continue
			}
			key := strings.TrimSpace(stringField(gm, "Key"))
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			newGroups = append(newGroups, map[string]any{
				"Key": key, "Name": stringField(gm, "Name"), "Collapsed": boolField(gm, "Collapsed"),
			})
		}
		if !seen["default"] {
			newGroups = append([]map[string]any{{"Key": "default", "Name": "", "Collapsed": false}}, newGroups...)
		}
		m.groups = newGroups
		validGroups := map[string]bool{}
		for _, g := range m.groups {
			validGroups[stringField(g, "Key")] = true
		}
		for _, d := range m.devices {
			if !validGroups[stringField(d, "GroupKey")] {
				d["GroupKey"] = "default"
			}
		}
		m.groupRevision++
		_ = m.saveLocked()
		writeJSON(w, 200, map[string]any{"groupRevision": m.groupRevision, "ret": 0})
		return
	case path == "/api/wol/group/collapsed" && (r.Method == http.MethodPatch || r.Method == http.MethodPut):
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		key := stringField(body, "Key")
		if key == "" {
			key = stringField(body, "key")
		}
		collapsed := boolField(body, "Collapsed")
		if _, ok := body["collapsed"]; ok {
			collapsed = boolField(body, "collapsed")
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, g := range m.groups {
			if stringField(g, "Key") == key {
				g["Collapsed"] = collapsed
				_ = m.saveLocked()
				writeJSON(w, 200, map[string]any{"ret": 0})
				return
			}
		}
		writeJSON(w, 200, map[string]any{"msg": "WOLGroupMissing", "ret": 1})
		return
	case path == "/api/wol/layout" && r.Method == http.MethodPut:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if groupOrder, ok := body["Groups"].([]any); ok && len(groupOrder) > 0 {
			byKey := map[string]map[string]any{}
			for _, g := range m.groups {
				byKey[stringField(g, "Key")] = g
			}
			ordered := make([]map[string]any, 0, len(m.groups))
			used := map[string]bool{}
			for _, v := range groupOrder {
				k := fmt.Sprint(v)
				if g, ok := byKey[k]; ok && !used[k] {
					ordered = append(ordered, g)
					used[k] = true
				}
			}
			for _, g := range m.groups {
				if !used[stringField(g, "Key")] {
					ordered = append(ordered, g)
				}
			}
			m.groups = ordered
		}
		if devOrder, ok := body["Devices"].([]any); ok {
			newKeys := make([]string, 0, len(devOrder))
			groupByKey := map[string]string{}
			for _, dv := range devOrder {
				dm, ok := dv.(map[string]any)
				if !ok {
					continue
				}
				k := stringField(dm, "Key")
				if k == "" {
					continue
				}
				newKeys = append(newKeys, k)
				if g := stringField(dm, "GroupKey"); g != "" {
					groupByKey[k] = g
				}
			}
			byKey := map[string]map[string]any{}
			for _, d := range m.devices {
				byKey[stringField(d, "Key")] = d
			}
			ordered := make([]map[string]any, 0, len(m.devices))
			used := map[string]bool{}
			for _, k := range newKeys {
				if d, ok := byKey[k]; ok && !used[k] {
					if g, ok := groupByKey[k]; ok {
						d["GroupKey"] = g
					}
					ordered = append(ordered, d)
					used[k] = true
				}
			}
			for _, d := range m.devices {
				if !used[stringField(d, "Key")] {
					ordered = append(ordered, d)
				}
			}
			m.devices = ordered
		}
		m.groupRevision++
		_ = m.saveLocked()
		writeJSON(w, 200, map[string]any{"groupRevision": m.groupRevision, "ret": 0})
		return
	case path == "/api/wol/service/configure" && r.Method == http.MethodGet:
		m.mu.Lock()
		defer m.mu.Unlock()
		writeJSON(w, 200, map[string]any{
			"ClientState": "", "ClientStateMsg": "",
			"configure": map[string]any{"Server": m.serverCfg, "Client": m.clientCfg},
			"ret":       0, "serviceStatus": -1,
		})
		return
	case path == "/api/wol/service/configure" && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		conf := body
		if inner, ok := body["configure"].(map[string]any); ok {
			conf = inner
		}
		m.mu.Lock()
		if srv, ok := conf["Server"].(map[string]any); ok {
			m.serverCfg = cloneMapMap(srv)
		}
		if cli, ok := conf["Client"].(map[string]any); ok {
			m.clientCfg = cloneMapMap(cli)
		}
		err = m.saveLocked()
		m.mu.Unlock()
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0})
		return
	case path == "/api/wol/service/getipv4interface" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"list": listIPv4Interfaces(), "ret": 0})
		return
	case path == "/api/wol/client/state" && r.Method == http.MethodGet:
		m.mu.Lock()
		enabled := boolField(m.clientCfg, "Enable")
		m.mu.Unlock()
		state := ""
		if enabled {
			state = "disconnected"
		}
		writeJSON(w, 200, map[string]any{"enabled": enabled, "msg": "", "ret": 0, "state": state})
		return
	case path == "/api/wol/management" && r.Method == http.MethodGet:
		m.mu.Lock()
		defer m.mu.Unlock()
		writeJSON(w, 200, m.managementResponseLocked())
		return
	case path == "/api/wol/ssh/connection" && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		id := stringField(body, "ID")
		if id == "" {
			id = randomKeyAlphaNum(12)
		}
		conn := cloneMapMap(body)
		conn["ID"] = id
		if _, ok := conn["Port"]; !ok || numField(conn, "Port", 0) <= 0 {
			conn["Port"] = 22
		}
		if _, ok := conn["AuthMode"]; !ok || stringField(conn, "AuthMode") == "" {
			conn["AuthMode"] = "password"
		}
		if _, ok := conn["TimeoutSeconds"]; !ok || numField(conn, "TimeoutSeconds", 0) <= 0 {
			conn["TimeoutSeconds"] = 15
		}
		found := false
		for i, c := range m.sshConnections {
			if stringField(c, "ID") == id {
				m.sshConnections[i] = conn
				found = true
				break
			}
		}
		if !found {
			m.sshConnections = append(m.sshConnections, conn)
		}
		_ = m.saveLocked()
		writeJSON(w, 200, map[string]any{"ID": id, "ret": 0})
		return
	case path == "/api/wol/ssh/connection" && r.Method == http.MethodDelete:
		id := r.URL.Query().Get("id")
		m.mu.Lock()
		defer m.mu.Unlock()
		for i, c := range m.sshConnections {
			if stringField(c, "ID") == id {
				m.sshConnections = append(m.sshConnections[:i], m.sshConnections[i+1:]...)
				_ = m.saveLocked()
				writeJSON(w, 200, map[string]any{"ret": 0})
				return
			}
		}
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + id, "ret": 1})
		return
	case (path == "/api/wol/ssh/test" || path == "/api/wol/ssh/connection/test") && r.Method == http.MethodPost:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "SSHConfigInvalid", "ret": 1})
			return
		}
		// Resolve a connection ID when testing a stored connection.
		if id := stringField(body, "ID"); id != "" {
			m.mu.Lock()
			for _, c := range m.sshConnections {
				if stringField(c, "ID") == id {
					merged := cloneMapMap(c)
					for k, v := range body {
						merged[k] = v
					}
					body = merged
					break
				}
			}
			m.mu.Unlock()
		}
		resp := wolTestSSHConnection(body)
		writeJSON(w, 200, resp)
		return
	case path == "/api/wol/webhooktest" && r.Method == http.MethodPost:
		body, _ := readBodyMap(r)
		writeJSON(w, 200, wolWebhookTest(body))
		return
	case path == "/api/wol/logs" && r.Method == http.MethodGet:
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		pageSize, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
		if pageSize < 1 {
			pageSize = 10
		}
		m.mu.Lock()
		all := append([]map[string]any(nil), m.logs...)
		m.mu.Unlock()
		sort.SliceStable(all, func(i, j int) bool { return i > j })
		total := len(all)
		start := (page - 1) * pageSize
		if start > total {
			start = total
		}
		end := start + pageSize
		if end > total {
			end = total
		}
		var pageLogs any
		if end > start {
			pageLogs = all[start:end]
		}
		writeJSON(w, 200, map[string]any{
			"hasMore": end < total, "loadedCount": end - start, "logs": pageLogs,
			"msg": "", "page": page, "pageSize": pageSize, "partial": false,
			"ret": 0, "total": total, "totalExact": true,
		})
		return
	case path == "/api/wol/lastlogs" && r.Method == http.MethodGet:
		m.mu.Lock()
		var last any
		if len(m.logs) > 0 {
			start := len(m.logs) - 5
			if start < 0 {
				start = 0
			}
			last = append([]map[string]any(nil), m.logs[start:]...)
		}
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"lastLogs": last, "msg": "", "partial": false, "ret": 0})
		return
	}
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

func (m *wolManager) resolveDeviceSSHShutdownLocked(dev map[string]any) map[string]any {
	id := stringField(dev, "SSHShutdownConnectionID")
	if id != "" {
		for _, c := range m.sshConnections {
			if stringField(c, "ID") == id {
				return c
			}
		}
	}
	if sd, ok := dev["SSHShutdown"].(map[string]any); ok {
		if stringField(sd, "Host") != "" {
			return sd
		}
	}
	return nil
}

func (m *wolManager) managementResponseLocked() map[string]any {
	conns := cloneAnySlice(m.sshConnections)
	for _, c := range conns {
		delete(c, "Password")
		delete(c, "PrivateKey")
		delete(c, "Passphrase")
	}
	var connsAny any
	if len(conns) > 0 {
		connsAny = conns
	} else {
		connsAny = nil
	}
	refs := map[string][]map[string]any{}
	for _, d := range m.devices {
		dk := stringField(d, "Key")
		dn := stringField(d, "DeviceName")
		if sw, ok := d["SSHWake"].(map[string]any); ok {
			if cid := stringField(sw, "ConnectionID"); cid != "" {
				refs[cid] = append(refs[cid], map[string]any{"DeviceKey": dk, "DeviceName": dn, "Action": "wakeup"})
			}
		}
		if sp, ok := d["SSHProbe"].(map[string]any); ok {
			if cid := stringField(sp, "ConnectionID"); cid != "" {
				refs[cid] = append(refs[cid], map[string]any{"DeviceKey": dk, "DeviceName": dn, "Action": "probe"})
			}
		}
		if cid := stringField(d, "SSHShutdownConnectionID"); cid != "" {
			refs[cid] = append(refs[cid], map[string]any{"DeviceKey": dk, "DeviceName": dn, "Action": "shutdown"})
		}
	}
	return map[string]any{
		"connections": connsAny, "groupRevision": m.groupRevision, "groups": m.groups,
		"references": refs, "ret": 0, "webTerminalAvailable": true, "webTerminalConnections": []any{},
	}
}

// ---- WOL packet + network helpers ----

func parseMAC(s string) ([]byte, error) {
	clean := strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(strings.TrimSpace(s))
	if len(clean) != 12 {
		return nil, fmt.Errorf("invalid mac address: %s", s)
	}
	out := make([]byte, 6)
	for i := 0; i < 6; i++ {
		v, err := strconv.ParseUint(clean[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil, fmt.Errorf("invalid mac address: %s", s)
		}
		out[i] = byte(v)
	}
	return out, nil
}

func buildMagicPacket(mac []byte) []byte {
	pkt := make([]byte, 0, 102)
	for i := 0; i < 6; i++ {
		pkt = append(pkt, 0xFF)
	}
	for i := 0; i < 16; i++ {
		pkt = append(pkt, mac...)
	}
	return pkt
}

func sendUDPBroadcast(addr string, payload []byte) error {
	d := net.Dialer{Timeout: 2 * time.Second, Control: func(network, address string, c syscall.RawConn) error {
		var sockErr error
		_ = c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
		})
		return sockErr
	}}
	conn, err := d.Dial("udp4", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write(payload)
	return err
}

func wakeWOLDevice(dev map[string]any) error {
	macs := stringSliceField(dev, "MacList")
	if len(macs) == 0 {
		return fmt.Errorf("device has no mac address")
	}
	bcasts := stringSliceField(dev, "BroadcastIPs")
	if len(bcasts) == 0 {
		bcasts = []string{"255.255.255.255"}
	}
	port := numField(dev, "Port", 9)
	if port <= 0 || port > 65535 {
		port = 9
	}
	repeat := numField(dev, "Repeat", 5)
	if repeat < 1 {
		repeat = 1
	}
	if repeat > 10 {
		repeat = 10
	}
	var firstErr error
	sent := 0
	for _, macStr := range macs {
		mac, err := parseMAC(macStr)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		pkt := buildMagicPacket(mac)
		for _, b := range bcasts {
			host := strings.TrimSpace(b)
			if host == "" {
				host = "255.255.255.255"
			}
			addr := net.JoinHostPort(host, strconv.Itoa(port))
			for i := 0; i < repeat; i++ {
				if err := sendUDPBroadcast(addr, pkt); err != nil {
					if firstErr == nil {
						firstErr = err
					}
				} else {
					sent++
				}
			}
		}
	}
	if sent == 0 && firstErr != nil {
		return firstErr
	}
	return nil
}

func listIPv4Interfaces() []map[string]any {
	out := []map[string]any{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		addrList := []map[string]any{}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil {
				continue
			}
			mask := net.IP(ipNet.Mask).To4()
			if mask == nil || len(mask) != 4 {
				continue
			}
			var bcast [4]byte
			for i := 0; i < 4; i++ {
				bcast[i] = ip4[i] | ^mask[i]
			}
			addrList = append(addrList, map[string]any{
				"IP":          ip4.String(),
				"BroadcastIP": net.IP(bcast[:]).String(),
			})
		}
		if len(addrList) == 0 {
			continue
		}
		out = append(out, map[string]any{
			"NetInterfaceName": iface.Name,
			"HardwareAddr":     iface.HardwareAddr.String(),
			"AddressList":      addrList,
		})
	}
	return out
}

// ---- SSH helper (real handshake; used for connection test and shutdown) ----

func sshAuthMethods(m map[string]any) ([]ssh.AuthMethod, int, string, error) {
	host := strings.TrimSpace(stringField(m, "Host"))
	port := numField(m, "Port", 22)
	if port <= 0 {
		port = 22
	}
	user := strings.TrimSpace(stringField(m, "Username"))
	if host == "" || user == "" {
		return nil, 0, "", fmt.Errorf("SSHConfigInvalid")
	}
	mode := strings.ToLower(stringField(m, "AuthMode"))
	var methods []ssh.AuthMethod
	if mode == "key" || mode == "privatekey" || strings.TrimSpace(stringField(m, "PrivateKey")) != "" {
		key := stringField(m, "PrivateKey")
		if key == "" {
			return nil, 0, "", fmt.Errorf("SSHConfigInvalid")
		}
		var signer ssh.Signer
		var err error
		if pass := stringField(m, "Passphrase"); pass != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(key), []byte(pass))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(key))
		}
		if err != nil {
			return nil, 0, "", fmt.Errorf("SSHConfigInvalid")
		}
		methods = append(methods, ssh.PublicKeys(signer))
	} else {
		pw := stringField(m, "Password")
		if pw == "" {
			return nil, 0, "", fmt.Errorf("SSHConfigInvalid")
		}
		methods = append(methods, ssh.Password(pw))
	}
	timeout := numField(m, "TimeoutSeconds", 15)
	if timeout <= 0 {
		timeout = 15
	}
	if timeout > 30 {
		timeout = 30
	}
	return methods, port, host, nil
}

func sshDialFromMap(m map[string]any) (*ssh.Client, error) {
	methods, port, host, err := sshAuthMethods(m)
	if err != nil {
		return nil, err
	}
	timeout := numField(m, "TimeoutSeconds", 15)
	if timeout <= 0 {
		timeout = 15
	}
	if timeout > 30 {
		timeout = 30
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	cfg := &ssh.ClientConfig{
		User:            strings.TrimSpace(stringField(m, "Username")),
		Auth:            methods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         time.Duration(timeout) * time.Second,
	}
	return ssh.Dial("tcp", addr, cfg)
}

func wolTestSSHConnection(m map[string]any) map[string]any {
	client, err := sshDialFromMap(m)
	if err != nil {
		msg := err.Error()
		if msg == "SSHConfigInvalid" {
			return map[string]any{"msg": "SSHConfigInvalid", "ret": 1}
		}
		return map[string]any{"msg": "SSH连接失败: " + msg, "ret": 1}
	}
	_ = client.Close()
	return map[string]any{"msg": "SSH连接测试成功", "ret": 0}
}

func wolRunSSHCommand(m map[string]any, deviceName string) error {
	client, err := sshDialFromMap(m)
	if err != nil {
		return err
	}
	defer client.Close()
	cmd := strings.TrimSpace(stringField(m, "Command"))
	if cmd == "" {
		cmd = strings.TrimSpace(stringField(m, "PowerOffCMD"))
	}
	if cmd == "" {
		cmd = "poweroff"
	}
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	return sess.Run(cmd)
}

// ---- webhook test ----

func wolWebhookTest(body map[string]any) map[string]any {
	u := strings.TrimSpace(stringField(body, "WebhookURL"))
	if u == "" {
		u = strings.TrimSpace(stringField(body, "WebhookUrl"))
	}
	if u == "" {
		return map[string]any{"Response": "", "msg": "WebhookURL 不能为空", "ret": 1}
	}
	method := strings.ToUpper(stringField(body, "WebhookMethod"))
	if method == "" {
		method = http.MethodGet
	}
	reqBody := stringField(body, "WebhookRequestBody")
	req, err := http.NewRequest(method, u, strings.NewReader(reqBody))
	if err != nil {
		return map[string]any{"Response": "", "msg": err.Error(), "ret": 0}
	}
	if raw, ok := body["WebhookHeaders"]; ok {
		switch h := raw.(type) {
		case []any:
			for _, line := range h {
				if k, v, ok := strings.Cut(fmt.Sprint(line), ":"); ok {
					req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
				}
			}
		case map[string]any:
			for k, v := range h {
				req.Header.Set(k, fmt.Sprint(v))
			}
		}
	}
	if reqBody != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	timeout := 5 * time.Second
	if v := numField(body, "WebHookTimeout", 0); v > 0 && v <= 120 {
		timeout = time.Duration(v) * time.Second
	}
	cli := &http.Client{Timeout: timeout}
	resp, err := cli.Do(req)
	if err != nil {
		return map[string]any{"Response": "", "msg": "NetworkCallApiFailure " + err.Error(), "ret": 0}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return map[string]any{"Response": string(b), "msg": "", "ret": 0}
}
