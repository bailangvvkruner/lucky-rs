package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type storageLogEntry struct {
	LogContent string `json:"LogContent"`
	LogTime    string `json:"LogTime"`
	ShowTime   bool   `json:"ShowTime"`
	Level      string `json:"Level"`
}

type storageManager struct {
	mu       sync.Mutex
	dir      string
	path     string
	items    []map[string]any
	authKeys map[string]map[string]any
	logs     []storageLogEntry
	onChange func(action, key string)
}

func newStorageManager(dataDir string) *storageManager {
	m := &storageManager{
		dir: dataDir, path: filepath.Join(dataDir, "lucky_storagemanagement.lkcf"),
		authKeys: map[string]map[string]any{}, logs: []storageLogEntry{},
	}
	if b, err := os.ReadFile(m.path); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			var wrap struct {
				List []map[string]any `json:"List"`
			}
			if json.Unmarshal(plain, &wrap) == nil {
				m.items = wrap.List
			}
		}
	}
	return m
}

func (m *storageManager) saveLocked() error {
	var list any
	if len(m.items) > 0 {
		list = m.items
	}
	wrap := map[string]any{
		"List":           list,
		"AliyunpanConf":  map[string]any{"CurAuthServer": "", "AuthSecret": ""},
		"securityConfig": map[string]any{"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""},
	}
	b, _ := json.MarshalIndent(wrap, "", "  ")
	return writeLKCFFile(m.path, append(b, '\n'))
}

func normalizeStorageItem(in map[string]any, old map[string]any) map[string]any {
	item := map[string]any{}
	if old != nil {
		for k, v := range old {
			item[k] = v
		}
	}
	for k, v := range in {
		if k == "Params" || k == "SystemMount" || k == "Info" || k == "MountMsg" {
			continue
		}
		item[k] = v
	}
	typ := stringField(item, "Type")
	if typ == "" {
		typ = "local"
	}
	item["Type"] = typ
	if _, ok := item["Enable"]; !ok {
		item["Enable"] = true
	}
	if _, ok := item["Writable"]; !ok {
		item["Writable"] = true
	}
	if _, ok := item["Log"]; !ok {
		item["Log"] = false
	}
	if _, ok := item["Remark"]; !ok {
		item["Remark"] = ""
	}
	// Params: keep only known fields / non-empty values like official omitempty.
	rawParams := map[string]any{}
	if p, ok := in["Params"].(map[string]any); ok {
		rawParams = p
	} else if old != nil {
		if p, ok := old["Params"].(map[string]any); ok {
			rawParams = p
		}
	}
	params := map[string]any{}
	known := []string{"LocalPath", "WebDAVURL", "WebDAVUser", "WebDAVPasswd", "WebDAVInsecureSkipVerify",
		"AliyunpanAuthCallbackURL", "AliyunpanRefreshToken", "Proxy", "ProxyAddr", "ProxyUser", "ProxyPasswd", "InsecureSkipVerify"}
	for _, k := range known {
		v, ok := rawParams[k]
		if !ok {
			continue
		}
		switch x := v.(type) {
		case string:
			if x != "" {
				params[k] = x
			}
		case bool:
			if x {
				params[k] = true
			}
		default:
			if v != nil {
				params[k] = v
			}
		}
	}
	// include unknown extra params if non-zero
	for k, v := range rawParams {
		found := false
		for _, kk := range known {
			if kk == k {
				found = true
				break
			}
		}
		if found {
			continue
		}
		if s, ok := v.(string); ok && s == "" {
			continue
		}
		if b, ok := v.(bool); ok && !b {
			continue
		}
		if v != nil {
			params[k] = v
		}
	}
	item["Params"] = params
	rawSM := map[string]any{}
	if sm, ok := in["SystemMount"].(map[string]any); ok {
		rawSM = sm
	} else if old != nil {
		if sm, ok := old["SystemMount"].(map[string]any); ok {
			rawSM = sm
		}
	}
	sm := map[string]any{
		"Enable":     boolField(rawSM, "Enable"),
		"MountType":  stringField(rawSM, "MountType"),
		"MountPoint": stringField(rawSM, "MountPoint"),
		"Label":      stringField(rawSM, "Label"),
	}
	if sm["MountType"] == "" {
		sm["MountType"] = "network"
	}
	if boolField(rawSM, "OnleyCreateVFS") {
		sm["OnleyCreateVFS"] = true
	}
	item["SystemMount"] = sm
	return item
}

func validateStorageItem(item map[string]any) error {
	typ := stringField(item, "Type")
	switch typ {
	case "local", "webdav", "aliyunpan":
	default:
		return fmt.Errorf("UnsupportedStorageType %s", typ)
	}
	params, _ := item["Params"].(map[string]any)
	if typ == "local" && strings.TrimSpace(stringField(params, "LocalPath")) == "" {
		return fmt.Errorf("LocalPathRequired")
	}
	if typ == "webdav" {
		u := strings.TrimSpace(stringField(params, "WebDAVURL"))
		if u == "" {
			return fmt.Errorf("WebDAVURLRequired")
		}
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return fmt.Errorf("InvalidWebDAVURL")
		}
	}
	return nil
}

func storageInfo(item map[string]any) (string, string) {
	typ := stringField(item, "Type")
	params, _ := item["Params"].(map[string]any)
	switch typ {
	case "local":
		return stringField(params, "LocalPath"), ""
	case "webdav":
		return stringField(params, "WebDAVURL"), ""
	case "aliyunpan":
		return "aliyunpan", ""
	}
	return "", ""
}

func storageTypeLabel(typ string) string {
	switch typ {
	case "local":
		return "本地存储"
	case "webdav":
		return "WebDAV"
	case "aliyunpan":
		return "阿里云盘"
	}
	return typ
}

func (m *storageManager) listItemLocked(item map[string]any) map[string]any {
	out := cloneMapMap(item)
	info, msg := storageInfo(item)
	out["Info"] = info
	out["MountMsg"] = msg
	return out
}

func storageRandomKey(n int) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(alpha))))
		if err != nil {
			b[i] = alpha[i%len(alpha)]
		} else {
			b[i] = alpha[idx.Int64()]
		}
	}
	return string(b)
}

func (m *storageManager) handle(w http.ResponseWriter, r *http.Request, p string) {
	switch p {
	case "/api/storagemanagement/list":
		m.handleList(w, r)
		return
	case "/api/storagemanagement/litelist":
		if r.Method == http.MethodGet {
			m.mu.Lock()
			var list any
			if len(m.items) > 0 {
				arr := []map[string]any{}
				for _, item := range m.items {
					if !boolField(item, "Enable") {
						continue
					}
					writable := boolField(item, "Writable")
					rw := "读写"
					if !writable {
						rw = "只读"
					}
					remark := stringField(item, "Remark")
					arr = append(arr, map[string]any{
						"Key": stringField(item, "Key"), "Detail": fmt.Sprintf("[%s]%s (%s)", storageTypeLabel(stringField(item, "Type")), remark, rw),
						"Remark": remark, "Writable": writable,
					})
				}
				if len(arr) > 0 {
					list = arr
				}
			}
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"list": list, "ret": 0})
			return
		}
	case "/api/storagemanagement/enable":
		if r.Method == http.MethodGet || r.Method == http.MethodPut || r.Method == http.MethodPost {
			key := r.URL.Query().Get("key")
			enableStr := r.URL.Query().Get("enable")
			m.mu.Lock()
			i := m.findLocked(key)
			if i < 0 {
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"msg": "OperationFailed :option storage item failed,not found key:" + key, "ret": 1})
				return
			}
			m.items[i]["Enable"] = enableStr == "true" || enableStr == "1"
			_ = m.saveLocked()
			m.mu.Unlock()
			m.onChangeNotify("enable", key)
			writeJSON(w, 200, map[string]any{"ret": 0, "warning": ""})
			return
		}
	case "/api/storagemanagement/logs":
		if r.Method == http.MethodGet {
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			if page < 1 {
				page = 1
			}
			pageSize, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
			if pageSize < 1 {
				pageSize = 10
			}
			m.mu.Lock()
			all := append([]storageLogEntry(nil), m.logs...)
			m.mu.Unlock()
			total := len(all)
			var logs any
			if total > 0 {
				for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
					all[i], all[j] = all[j], all[i]
				}
				start := (page - 1) * pageSize
				if start > total {
					start = total
				}
				end := start + pageSize
				if end > total {
					end = total
				}
				if end > start {
					logs = all[start:end]
				}
			}
			writeJSON(w, 200, map[string]any{"logs": logs, "page": page, "pageSize": pageSize, "ret": 0, "total": total})
			return
		}
	case "/api/storagemanagement/itemorderadjustment":
		if r.Method == http.MethodPut || r.Method == http.MethodPost {
			body, err := readRawBody(r, 2<<20)
			if err != nil {
				writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
				return
			}
			var keys []string
			if err := json.Unmarshal(body, &keys); err != nil {
				writeJSON(w, 400, map[string]any{"msg": "json: cannot unmarshal object into Go value of type []string", "ret": 1})
				return
			}
			m.mu.Lock()
			pos := map[string]int{}
			for i, k := range keys {
				pos[k] = i
			}
			sort.SliceStable(m.items, func(i, j int) bool {
				pi, iok := pos[stringField(m.items[i], "Key")]
				pj, jok := pos[stringField(m.items[j], "Key")]
				if iok && jok {
					return pi < pj
				}
				if iok != jok {
					return iok
				}
				return false
			})
			_ = m.saveLocked()
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
			return
		}
	case "/api/storagemanagement/aliyunpan_auth":
		if r.Method == http.MethodGet {
			key := storageRandomKey(32)
			cb := r.URL.Query().Get("cburl")
			if cb == "" {
				cb = "https://66666.host/aliyun/callback"
			}
			m.mu.Lock()
			m.authKeys[key] = map[string]any{"cburl": cb, "created": time.Now().Unix()}
			m.mu.Unlock()
			u := "https://openapi.alipan.com/oauth/authorize?client_id=39711a00367b490ca1e76912619e429a&redirect_uri=" +
				url.QueryEscape(cb) + "&scope=user:base,file:all:read,file:all:write&response_type=code&relogin=true&state=" +
				url.QueryEscape("api/storagemanagement/aliyunpan_auth_post/"+key)
			writeJSON(w, 200, map[string]any{"key": key, "ret": 0, "url": u})
			return
		}
	}
	if strings.HasPrefix(p, "/api/storagemanagement/aliyunpan_auth_check/") {
		key := strings.TrimPrefix(p, "/api/storagemanagement/aliyunpan_auth_check/")
		m.mu.Lock()
		_, ok := m.authKeys[key]
		m.mu.Unlock()
		if !ok {
			writeJSON(w, 200, map[string]any{"msg": "key isn't exist", "ret": -1})
			return
		}
		writeJSON(w, 200, map[string]any{"msg": "key isn't exist", "ret": -1})
		return
	}
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

func (m *storageManager) getItemByKey(key string) map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.findLocked(key)
	if i < 0 {
		return nil
	}
	return cloneMapMap(m.items[i])
}

func (m *storageManager) onChangeNotify(action, key string) {
	if m.onChange != nil {
		m.onChange(action, key)
	}
}

func (m *storageManager) findLocked(key string) int {
	for i, it := range m.items {
		if stringField(it, "Key") == key {
			return i
		}
	}
	return -1
}

func (m *storageManager) handleList(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		var list any
		if len(m.items) > 0 {
			arr := make([]map[string]any, 0, len(m.items))
			for _, it := range m.items {
				arr = append(arr, m.listItemLocked(it))
			}
			list = arr
		}
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"aliyunpanAuthorizationList": nil, "list": list, "os": runtime.GOOS, "ret": 0})
	case http.MethodPost:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		item := normalizeStorageItem(body, nil)
		if err := validateStorageItem(item); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		m.mu.Lock()
		key := storageRandomKey(16)
		for m.findLocked(key) >= 0 {
			key = storageRandomKey(16)
		}
		item["Key"] = key
		m.items = append(m.items, item)
		_ = m.saveLocked()
		m.mu.Unlock()
		m.onChangeNotify("add", key)
		writeJSON(w, 200, map[string]any{"key": key, "ret": 0, "warning": ""})
	case http.MethodPut:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		key := stringField(body, "Key")
		m.mu.Lock()
		i := m.findLocked(key)
		if i < 0 {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "OperationFailed :option storage item failed,not found key:" + key, "ret": 1})
			return
		}
		item := normalizeStorageItem(body, m.items[i])
		item["Key"] = key
		if err := validateStorageItem(item); err != nil {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		m.items[i] = item
		_ = m.saveLocked()
		m.mu.Unlock()
		m.onChangeNotify("update", key)
		writeJSON(w, 200, map[string]any{"key": key, "ret": 0, "warning": ""})
	case http.MethodDelete:
		key := r.URL.Query().Get("key")
		m.mu.Lock()
		i := m.findLocked(key)
		if i < 0 {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
			return
		}
		m.items = append(m.items[:i], m.items[i+1:]...)
		_ = m.saveLocked()
		m.mu.Unlock()
		m.onChangeNotify("delete", key)
		writeJSON(w, 200, map[string]any{"ret": 0})
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func readRawBody(r *http.Request, limit int64) ([]byte, error) {
	b := make([]byte, 0, 1024)
	buf := make([]byte, 4096)
	var total int64
	for {
		n, err := r.Body.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > limit {
				return nil, fmt.Errorf("body too large")
			}
			b = append(b, buf[:n]...)
		}
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			if strings.Contains(err.Error(), "EOF") {
				break
			}
			return nil, err
		}
	}
	return b, nil
}

// ---- Local path browser ----

func (m *storageManager) handleLocalPathBrowser(w http.ResponseWriter, r *http.Request, p string) {
	switch p {
	case "/api/local-path-browser/roots":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		writeJSON(w, 200, map[string]any{
			"configPath": m.dir, "defaultPath": m.dir, "ret": 0, "rootPath": "",
			"roots": []map[string]any{{"name": "/", "path": "/"}},
		})
		return
	case "/api/local-path-browser/list":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		pathParam := r.URL.Query().Get("path")
		if strings.TrimSpace(pathParam) == "" {
			pathParam = m.dir
		}
		abs, err := filepath.Abs(pathParam)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		fi, err := os.Lstat(abs)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		if !fi.IsDir() {
			writeJSON(w, 200, map[string]any{"msg": "not a directory", "ret": 1})
			return
		}
		showFiles := true
		if sf := r.URL.Query().Get("showFiles"); sf != "" {
			showFiles = sf != "false" && sf != "0"
		}
		entries, err := os.ReadDir(abs)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		dirs := []map[string]any{}
		files := []map[string]any{}
		for _, e := range entries {
			info, eerr := e.Info()
			if eerr != nil {
				continue
			}
			isDir := e.IsDir()
			if !isDir && !showFiles {
				continue
			}
			readable := true
			if isDir {
				if f, e2 := os.Open(filepath.Join(abs, e.Name())); e2 != nil {
					readable = false
				} else {
					_ = f.Close()
				}
			} else {
				if f, e2 := os.Open(filepath.Join(abs, e.Name())); e2 != nil {
					readable = false
				} else {
					_ = f.Close()
				}
			}
			entry := map[string]any{
				"name": e.Name(), "path": filepath.Join(abs, e.Name()), "isDir": isDir,
				"size": info.Size(), "modTime": info.ModTime().Format(time.RFC3339), "readable": readable,
			}
			if isDir {
				dirs = append(dirs, entry)
			} else {
				files = append(files, entry)
			}
		}
		entriesOut := append(dirs, files...)
		if entriesOut == nil {
			entriesOut = []map[string]any{}
		}
		writeJSON(w, 200, map[string]any{"data": map[string]any{
			"path": abs, "parent": filepath.Dir(abs), "rootPath": "", "entries": entriesOut,
		}, "ret": 0})
		return
	case "/api/local-path-browser/mkdir":
		if r.Method != http.MethodPost {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		target := strings.TrimSpace(stringField(body, "path"))
		if target == "" {
			writeJSON(w, 200, map[string]any{"msg": "path is required", "ret": 1})
			return
		}
		abs, err := filepath.Abs(target)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		if err := os.Mkdir(abs, 0o755); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"path": abs, "ret": 0})
		return
	case "/api/local-path-browser/rename":
		if r.Method != http.MethodPut {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		target := strings.TrimSpace(stringField(body, "path"))
		newName := strings.TrimSpace(stringField(body, "newName"))
		if target == "" || newName == "" || newName == "." || newName == ".." ||
			strings.ContainsAny(newName, `/\`) {
			writeJSON(w, 200, map[string]any{"msg": "invalid newName", "ret": 1})
			return
		}
		abs, err := filepath.Abs(target)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		newPath := filepath.Join(filepath.Dir(abs), newName)
		if _, err := os.Lstat(abs); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		if err := os.Rename(abs, newPath); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"path": newPath, "ret": 0})
		return
	case "/api/local-path-browser/path":
		if r.Method != http.MethodDelete {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		target := strings.TrimSpace(stringField(body, "path"))
		confirm := stringField(body, "confirmName")
		if target == "" {
			writeJSON(w, 200, map[string]any{"msg": "path is required", "ret": 1})
			return
		}
		abs, err := filepath.Abs(target)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		if abs == "/" {
			writeJSON(w, 200, map[string]any{"msg": "cannot delete root", "ret": 1})
			return
		}
		if confirm != filepath.Base(abs) {
			writeJSON(w, 200, map[string]any{"msg": "confirmName mismatch", "ret": 1})
			return
		}
		if err := os.RemoveAll(abs); err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0})
		return
	}
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

// avoid unused import if mime is not needed
var _ = mime.TypeByExtension
