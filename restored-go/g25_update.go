package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func g25NewUpdateTask(kind, target string) map[string]any {
	id := randomHex(12)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	return map[string]any{
		"id":        id,
		"kind":      kind,
		"url":       target,
		"state":     "pending",
		"phase":     "queued",
		"error":     "",
		"bytes":     int64(0),
		"total":     int64(0),
		"sequence":  1,
		"createdAt": now,
		"updatedAt": now,
	}
}

func (s *Server) handleUpdateAPI(w http.ResponseWriter, r *http.Request, path string) {
	s.g25.mu.Lock()
	task := s.g25.updateTask
	s.g25.mu.Unlock()

	switch {
	case path == "/api/update" && r.Method == http.MethodPost:
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		if !strings.HasPrefix(ct, "multipart/form-data") {
			writeJSON(w, 200, map[string]any{"code": "upload_failed", "msg": "读取上传文件失败：request Content-Type isn't multipart/form-data", "ret": 1})
			return
		}
		if err := r.ParseMultipartForm(256 << 20); err != nil {
			writeJSON(w, 200, map[string]any{"code": "upload_failed", "msg": "读取上传文件失败：" + err.Error(), "ret": 1})
			return
		}
		file, hdr, err := r.FormFile("file")
		if err != nil {
			writeJSON(w, 200, map[string]any{"code": "upload_failed", "msg": "读取上传文件失败：" + err.Error(), "ret": 1})
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(file, 256<<20))
		_ = file.Close()
		name := ""
		if hdr != nil {
			name = hdr.Filename
		}
		newTask := g25NewUpdateTask("upload", name)
		newTask["filename"] = name
		s.g25.mu.Lock()
		s.g25.updateTask = newTask
		s.g25.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0, "task": newTask})
		return
	case path == "/api/update/cancel" && r.Method == http.MethodGet:
		s.g25.mu.Lock()
		s.g25.updateTask = nil
		s.g25.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0})
		return
	case path == "/api/update/comfire" && r.Method == http.MethodPut:
		body, err := readBodyMap(r)
		if err != nil {
			body = map[string]any{}
		}
		id := stringField(body, "taskId")
		if id == "" {
			id = stringField(body, "id")
		}
		if id == "" {
			id = stringField(body, "TaskID")
		}
		if task == nil || (id != "" && stringField(task, "id") != id) {
			writeJSON(w, 200, map[string]any{"code": "task_changed", "ret": 1})
			return
		}
		s.g25.mu.Lock()
		if s.g25.updateTask != nil {
			s.g25.updateTask["phase"] = "confirmed"
			s.g25.updateTask["state"] = "restarting"
			s.g25.updateTask["updatedAt"] = time.Now().UTC().Format(time.RFC3339Nano)
			s.g25.updateTaskSeq++
			s.g25.updateTask["sequence"] = s.g25.updateTaskSeq
			task = s.g25.updateTask
		}
		s.g25.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0, "task": task})
		return
	case path == "/api/update/download" && r.Method == http.MethodPost:
		body, err := readBodyMap(r)
		if err != nil {
			body = map[string]any{}
		}
		target := strings.TrimSpace(stringField(body, "url"))
		if target == "" {
			target = strings.TrimSpace(stringField(body, "URL"))
		}
		u, err := url.Parse(target)
		if target == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			writeJSON(w, 200, map[string]any{"code": "invalid_url", "ret": 1})
			return
		}
		newTask := g25NewUpdateTask("url", target)
		newTask["host"] = u.Host
		s.g25.mu.Lock()
		s.g25.updateTask = newTask
		s.g25.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0, "task": newTask})
		return
	case path == "/api/update/online/sources" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{
			"ret": 0,
			"sources": map[string]any{
				"domain": "_lucky-update.lucky666.cn",
				"items": []any{
					map[string]any{"v": 1, "id": "server-1", "name": "release.66666.host", "priority": 10, "baseURL": "https://release.66666.host/", "key": "ab6e89bcd73d35cec193a9804e1433961e166fa00821f106ed3705b6599f8864"},
					map[string]any{"v": 1, "id": "server-2", "name": "lucky666.cn", "priority": 20, "baseURL": "https://lucky666.cn/release/", "key": "d8cbf7d49de16bdb9cddad4fc7b6aa8b9937d7245f990bdb95cc57b8a8426744"},
				},
				"stale":     false,
				"expiresAt": time.Now().Add(5 * time.Minute).Format(time.RFC3339Nano),
			},
		})
		return
	case (path == "/api/update/online/probe" || path == "/api/update/online/catalog" || path == "/api/update/online/readme") && r.Method == http.MethodPost:
		body, err := readBodyMap(r)
		if err != nil {
			body = map[string]any{}
		}
		sourceKey := stringField(body, "sourceKey")
		if sourceKey == "" {
			sourceKey = stringField(body, "sourceId")
		}
		if sourceKey == "" {
			sourceKey = stringField(body, "id")
		}
		if sourceKey != "server-1" && sourceKey != "server-2" {
			writeJSON(w, 200, map[string]any{"code": "online_source_changed", "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"code": "online_unavailable", "msg": "在线更新服务不可用", "ret": 1})
		return
	case path == "/api/update/status" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"error": "", "ret": 0, "upgrade": nil})
		return
	case path == "/api/update/storage" && r.Method == http.MethodGet:
		writeJSON(w, 200, s.updateStorageResponse())
		return
	case strings.HasPrefix(path, "/api/update/task/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(path, "/api/update/task/")
		s.g25.mu.Lock()
		if s.g25.updateTask != nil && stringField(s.g25.updateTask, "id") == id {
			delete(s.g25.updateTask, "id")
			s.g25.updateTask = nil
			s.g25.mu.Unlock()
			writeJSON(w, 200, map[string]any{"removed": []string{id}, "ret": 0})
			return
		}
		s.g25.mu.Unlock()
		writeJSON(w, 200, map[string]any{"code": "task_changed", "ret": 1})
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]any{"code": "not_found", "msg": "update route not found", "ret": 1})
}

func g25StatfsAvailable(path string) (uint64, uint64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, false
	}
	bsize := uint64(st.Bsize)
	avail := st.Bavail * bsize
	total := st.Blocks * bsize
	return avail, total, true
}

func (s *Server) updateStorageResponse() map[string]any {
	exe, _ := os.Executable()
	exeDir := filepath.Dir(exe)
	if exeDir == "" {
		exeDir = s.cfg.dataDir
	}
	avail, total, ok := g25StatfsAvailable("/")
	if !ok {
		avail, total = 0, 0
	}
	requiredInstall := uint64(64 << 20)
	if fi, err := os.Stat(exe); err == nil && fi.Size() > 0 {
		requiredInstall = uint64(fi.Size()) + 16<<20
	}
	rootVol := map[string]any{
		"mount":                     "/",
		"paths":                     []any{filepath.Join(os.TempDir(), "lucky-update-0-"+randomHex(8)), filepath.Join(s.cfg.dataDir, ".lucky-update")},
		"purposes":                  []any{"staging", "backup", "state"},
		"availableBytes":            avail,
		"requiredBytes":             requiredInstall,
		"shortfallBytes":            uint64(0),
		"afterUpdateAvailableBytes": avail,
		"lowAfterUpdateSpace":       false,
		"blocking":                  false,
	}
	instAvail, _, instOK := g25StatfsAvailable(exeDir)
	if !instOK {
		instAvail = avail
	}
	instVol := map[string]any{
		"mount":                     exeDir,
		"paths":                     []any{exe},
		"purposes":                  []any{"installation"},
		"availableBytes":            instAvail,
		"requiredBytes":             requiredInstall,
		"shortfallBytes":            uint64(0),
		"afterUpdateAvailableBytes": instAvail,
		"lowAfterUpdateSpace":       false,
		"blocking":                  false,
	}
	_ = total
	return map[string]any{
		"ret": 0,
		"storage": map[string]any{
			"estimated": true,
			"volumes":   []any{rootVol, instVol},
		},
	}
}

// Keep json imported for any future task serialization helpers.
var _ = json.Marshal
