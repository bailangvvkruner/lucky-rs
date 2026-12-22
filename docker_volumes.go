package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ---------------- Docker networks ----------------

func (m *dockerManager) handleNetworks(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			status, b, err := m.doJSON("GET", "/networks", nil)
			if err != nil {
				writeJSON(w, 200, dockerUnavailableWith(err))
				return
			}
			v, jerr := dockerJSONAny(status, b)
			if jerr != nil {
				writeJSON(w, 200, dockerUnavailableWith(jerr))
				return
			}
			list := dArr(v)
			if list == nil {
				list = []any{}
			}
			writeJSON(w, 200, map[string]any{"ret": 0, "available": true, "list": list, "networks": list})
		case http.MethodPost:
			m.networkCreate(w, r)
		default:
			m.fallback(w, r, "networks")
		}
		return
	}
	if segs[0] == "create" {
		if r.Method == http.MethodPost {
			m.networkCreate(w, r)
			return
		}
		m.fallback(w, r, "networks/create")
		return
	}
	key := segs[0]
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			status, b, err := m.doJSON("GET", "/networks/"+dockerEnc(key), nil)
			if err != nil {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "key": key})
				return
			}
			v, jerr := dockerJSONMap(status, b)
			if jerr != nil {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": jerr.Error(), "key": key})
				return
			}
			writeJSON(w, 200, map[string]any{"ret": 0, "available": true, "network": v, "info": v})
		case http.MethodDelete:
			m.networkRemove(w, r, key)
		default:
			m.fallback(w, r, "networks")
		}
		return
	}
	if len(segs) == 2 && r.Method == http.MethodDelete {
		m.networkRemove(w, r, key)
		return
	}
	m.fallback(w, r, "networks")
}

func (m *dockerManager) networkCreate(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	name := strings.TrimSpace(dFirstString(b, "Name", "name"))
	if name == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing network name"})
		return
	}
	driver := dFirstString(b, "Driver", "driver")
	if driver == "" {
		driver = "bridge"
	}
	payload := map[string]any{"Name": name, "Driver": driver, "CheckDuplicate": true}
	status, bytesOut, err := m.doJSON("POST", "/networks/create", payload)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	if status < 200 || status >= 300 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker network create HTTP %d: %s", status, string(bytesOut))})
		return
	}
	v, jerr := dockerJSONMap(status, bytesOut)
	if jerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": jerr.Error(), "name": name})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "action": "create", "name": name, "network": v, "id": v["Id"]})
}

func (m *dockerManager) networkRemove(w http.ResponseWriter, r *http.Request, key string) {
	status, b, err := m.doJSON("DELETE", "/networks/"+dockerEnc(key), nil)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "key": key})
		return
	}
	if status >= 200 && status < 300 {
		writeJSON(w, 200, map[string]any{"ret": 0, "action": "remove", "key": key})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker network remove HTTP %d: %s", status, string(b)), "key": key})
}

// ---------------- Docker volumes ----------------

func (m *dockerManager) handleVolumes(w http.ResponseWriter, r *http.Request, segs []string) bool {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			status, b, err := m.doJSON("GET", "/volumes", nil)
			if err != nil {
				writeJSON(w, 200, dockerUnavailableWith(err))
				return true
			}
			v, jerr := dockerJSONAny(status, b)
			if jerr != nil {
				writeJSON(w, 200, dockerUnavailableWith(jerr))
				return true
			}
			list := dArr(dMap(v)["Volumes"])
			if list == nil {
				list = []any{}
			}
			writeJSON(w, 200, map[string]any{"ret": 0, "available": true, "list": list, "volumes": list})
		case http.MethodPost:
			m.volumeCreate(w, r)
		default:
			return false
		}
		return true
	}
	switch segs[0] {
	case "create":
		if r.Method == http.MethodPost {
			m.volumeCreate(w, r)
			return true
		}
	case "export":
		if r.Method == http.MethodGet {
			m.handleVolumeExport(w, r)
			return true
		}
	case "import":
		if r.Method == http.MethodPost {
			m.handleVolumeImport(w, r)
			return true
		}
	case "backup":
		if len(segs) == 2 && segs[1] == "status" && r.Method == http.MethodGet {
			m.handleBackupStatus(w, r)
			return true
		}
	}
	key := segs[0]
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			status, b, err := m.doJSON("GET", "/volumes/"+dockerEnc(key), nil)
			if err != nil {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "key": key})
				return true
			}
			v, jerr := dockerJSONMap(status, b)
			if jerr != nil {
				writeJSON(w, 200, map[string]any{"ret": 1, "msg": jerr.Error(), "key": key})
				return true
			}
			writeJSON(w, 200, map[string]any{"ret": 0, "available": true, "volume": v, "info": v})
			return true
		case http.MethodDelete:
			m.volumeRemove(w, r, key)
			return true
		}
		return false
	}
	switch segs[1] {
	case "backup":
		if len(segs) == 3 && segs[2] == "cancel" && r.Method == http.MethodDelete {
			writeJSON(w, 200, map[string]any{"ret": 0, "cancelled": true, "status": "idle"})
			return true
		}
		if len(segs) == 2 && r.Method == http.MethodPost {
			m.handleVolumeBackup(w, r, key)
			return true
		}
	case "backups":
		if len(segs) == 2 {
			switch r.Method {
			case http.MethodGet:
				m.handleVolumeBackupsList(w, r, key)
				return true
			case http.MethodDelete:
				m.handleVolumeBackupDelete(w, r, key)
				return true
			}
		}
		if len(segs) == 3 {
			switch segs[2] {
			case "download.tar.gz":
				if r.Method == http.MethodGet {
					m.handleVolumeBackupDownload(w, r, key)
					return true
				}
			case "restore":
				if r.Method == http.MethodPost {
					m.handleVolumeBackupRestore(w, r, key)
					return true
				}
			case "upload":
				if r.Method == http.MethodPost {
					m.handleVolumeBackupUpload(w, r, key)
					return true
				}
			}
		}
	default:
		if len(segs) == 2 && r.Method == http.MethodDelete {
			m.volumeRemove(w, r, key)
			return true
		}
	}
	return false
}

func (m *dockerManager) volumeCreate(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	name := strings.TrimSpace(dFirstString(b, "Name", "name"))
	if name == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing volume name"})
		return
	}
	driver := dFirstString(b, "Driver", "driver")
	if driver == "" {
		driver = "local"
	}
	payload := map[string]any{"Name": name, "Driver": driver}
	status, bytesOut, err := m.doJSON("POST", "/volumes/create", payload)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	if status < 200 || status >= 300 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker volume create HTTP %d: %s", status, string(bytesOut))})
		return
	}
	v, jerr := dockerJSONMap(status, bytesOut)
	if jerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": jerr.Error(), "name": name})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "action": "create", "name": name, "volume": v})
}

func (m *dockerManager) volumeRemove(w http.ResponseWriter, r *http.Request, key string) {
	status, b, err := m.doJSON("DELETE", "/volumes/"+dockerEnc(key)+"?force=true", nil)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "key": key})
		return
	}
	if status >= 200 && status < 300 {
		writeJSON(w, 200, map[string]any{"ret": 0, "action": "remove", "key": key})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker volume remove HTTP %d: %s", status, string(b)), "key": key})
}

// ---- volume backup helpers ----

func dockerSafeComponent(s string) (string, error) {
	t := strings.TrimSpace(s)
	if t == "" || t == "." || t == ".." || strings.ContainsAny(t, "/\\\x00") {
		return "", fmt.Errorf("invalid name: %s", s)
	}
	return t, nil
}

func dockerGzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		return nil, fmt.Errorf("gzip encode failed: %v", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("gzip finish failed: %v", err)
	}
	return buf.Bytes(), nil
}

func dockerGunzipBytes(data []byte) ([]byte, error) {
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return nil, fmt.Errorf("Invalid gzip file format: expected .tar.gz archive")
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("corrupted data: %v", err)
	}
	defer zr.Close()
	out, err := io.ReadAll(zr)
	if err != nil {
		return nil, fmt.Errorf("corrupted data: %v", err)
	}
	return out, nil
}

func (m *dockerManager) helperImage() (string, error) {
	for _, cand := range []string{"alpine:3.20", "alpine:latest"} {
		status, _, err := m.doJSON("GET", "/images/"+dockerEnc(cand)+"/json", nil)
		if err == nil && status < 400 {
			return cand, nil
		}
	}
	if _, err := m.pullRef("alpine", "latest"); err != nil {
		return "", fmt.Errorf("no helper image available (alpine:3.20 / alpine:latest): %v", err)
	}
	return "alpine:latest", nil
}

func (m *dockerManager) helperCreateStart(image string, cmd []any, binds []string, labelKind string) (string, error) {
	name := "lucky-rs-helper-" + randomHex(8)
	var host map[string]any
	if len(binds) > 0 {
		host = map[string]any{"Binds": dStringSliceToAny(binds)}
	} else {
		host = map[string]any{}
	}
	payload := map[string]any{
		"Image":      image,
		"Cmd":        cmd,
		"Labels":     map[string]any{"io.lucky.helper": labelKind},
		"HostConfig": host,
	}
	status, b, err := m.doJSON("POST", fmt.Sprintf("/containers/create?name=%s", dockerEnc(name)), payload)
	if err != nil {
		return "", err
	}
	if status < 200 || status >= 300 {
		return "", fmt.Errorf("helper container create HTTP %d: %s", status, string(b))
	}
	v, jerr := dockerJSONMap(status, b)
	if jerr != nil {
		return "", jerr
	}
	id := dStr(v["Id"])
	if id == "" {
		return "", fmt.Errorf("helper container create returned no id")
	}
	status, b, err = m.doJSON("POST", fmt.Sprintf("/containers/%s/start", dockerEnc(id)), map[string]any{})
	if err != nil {
		m.helperRemove(id)
		return "", err
	}
	if !(status >= 200 && status < 300 || status == 304) {
		m.helperRemove(id)
		return "", fmt.Errorf("helper container start HTTP %d: %s", status, string(b))
	}
	return id, nil
}

func (m *dockerManager) helperRemove(id string) {
	_, _, _ = m.doJSON("DELETE", fmt.Sprintf("/containers/%s?force=true&v=false", dockerEnc(id)), nil)
}

func (m *dockerManager) helperWait(id string) (int64, error) {
	status, b, err := m.doJSON("POST", fmt.Sprintf("/containers/%s/wait", dockerEnc(id)), nil)
	if err != nil {
		return -1, err
	}
	if status < 200 || status >= 300 {
		return -1, fmt.Errorf("helper wait HTTP %d: %s", status, string(b))
	}
	v, jerr := dockerJSONMap(status, b)
	if jerr != nil {
		return -1, nil
	}
	return dInt64(v["StatusCode"]), nil
}

func (m *dockerManager) helperLogsStreams(id string) ([]byte, []byte, error) {
	status, b, err := m.doJSON("GET", fmt.Sprintf("/containers/%s/logs?stdout=1&stderr=1", dockerEnc(id)), nil)
	if err != nil {
		return nil, nil, err
	}
	if status < 200 || status >= 300 {
		return nil, nil, fmt.Errorf("helper logs HTTP %d: %s", status, string(b))
	}
	out, errOut := dockerDemuxStreams(b)
	return out, errOut, nil
}

func (m *dockerManager) exportVolumeGz(vol string) ([]byte, error) {
	image, err := m.helperImage()
	if err != nil {
		return nil, err
	}
	tmpVol := "lucky-rs-export-" + randomHex(8)
	status, b, err := m.doJSON("POST", "/volumes/create", map[string]any{"Name": tmpVol, "Driver": "local"})
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("create temp volume HTTP %d: %s", status, string(b))
	}
	binds := []string{vol + ":/vol:ro", tmpVol + ":/out"}
	id, err := m.helperCreateStart(image, []any{"sh", "-c", "tar -czf /out/volume-export.tar.gz -C /vol ."}, binds, "volume-export")
	if err != nil {
		_, _, _ = m.doJSON("DELETE", "/volumes/"+dockerEnc(tmpVol)+"?force=1", nil)
		return nil, err
	}
	code, werr := m.helperWait(id)
	var gz []byte
	var resErr error
	if werr != nil {
		resErr = werr
	} else if code != 0 {
		_, stderr, _ := m.helperLogsStreams(id)
		resErr = fmt.Errorf("volume export failed (exit %d): %s", code, strings.TrimSpace(string(stderr)))
	} else {
		status, b, err := m.doJSON("GET", fmt.Sprintf("/containers/%s/archive?path=/out/volume-export.tar.gz", dockerEnc(id)), nil)
		if err != nil {
			resErr = err
		} else if status < 200 || status >= 300 {
			resErr = fmt.Errorf("volume export archive HTTP %d: %s", status, string(b))
		} else if data, ok := dockerTarExtractFile(b, "volume-export.tar.gz"); !ok {
			resErr = fmt.Errorf("volume export file missing from helper archive")
		} else {
			gz = data
		}
	}
	m.helperRemove(id)
	_, _, _ = m.doJSON("DELETE", "/volumes/"+dockerEnc(tmpVol)+"?force=1", nil)
	if resErr != nil {
		return nil, resErr
	}
	if len(gz) < 2 || gz[0] != 0x1f || gz[1] != 0x8b {
		return nil, fmt.Errorf("volume export produced invalid gzip archive (%d bytes)", len(gz))
	}
	return gz, nil
}

func (m *dockerManager) ensureVolume(name, driver string) error {
	status, _, err := m.doJSON("GET", "/volumes/"+dockerEnc(name), nil)
	if err == nil && status < 400 {
		return nil
	}
	if driver == "" {
		driver = "local"
	}
	status, b, err := m.doJSON("POST", "/volumes/create", map[string]any{"Name": name, "Driver": driver})
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("volume create HTTP %d: %s", status, string(b))
	}
	return nil
}

func (m *dockerManager) importVolumeTar(vol, driver string, tarBytes []byte) error {
	if err := m.ensureVolume(vol, driver); err != nil {
		return err
	}
	image, err := m.helperImage()
	if err != nil {
		return err
	}
	binds := []string{vol + ":/vol"}
	id, err := m.helperCreateStart(image, []any{"sh", "-c", "sleep 600"}, binds, "volume-import")
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/containers/%s/archive?path=/vol", dockerEnc(id))
	status, b, perr := m.doBytes("PUT", path, tarBytes, "application/x-tar")
	m.helperRemove(id)
	if perr != nil {
		return perr
	}
	if status >= 200 && status < 300 {
		return nil
	}
	text := string(b)
	if strings.Contains(text, "invalid tar header") || strings.Contains(text, "archive/tar") {
		return fmt.Errorf("corrupted data: %s", text)
	}
	return fmt.Errorf("volume import HTTP %d: %s", status, text)
}

func dockerBackupEntries(dir string) []any {
	type item struct {
		name string
		val  map[string]any
	}
	var items []item
	des, err := os.ReadDir(dir)
	if err == nil {
		for _, de := range des {
			name := de.Name()
			if !(strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tgz")) {
				continue
			}
			full := filepath.Join(dir, name)
			info, _ := de.Info()
			size := int64(0)
			modified := ""
			if info != nil {
				size = info.Size()
				modified = info.ModTime().UTC().Format(time.RFC3339)
			}
			items = append(items, item{name: name, val: map[string]any{
				"name": name, "size": size, "created_at": modified, "createdAt": modified, "modified": modified, "path": full,
			}})
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].name > items[j].name })
	out := make([]any, 0, len(items))
	for _, it := range items {
		out = append(out, it.val)
	}
	return out
}

func (m *dockerManager) backupJobAdd(kind, target, message string) string {
	now := dockerNowRFC3339()
	id := dockerUUID()
	job := map[string]any{
		"id": id, "kind": kind, "type": kind, "volumeName": target, "volume_name": target,
		"projectName": target, "project_name": target, "name": target,
		"status": "running", "message": message, "progress": 0, "created_at": now, "started_at": now,
	}
	m.backupMu.Lock()
	m.backupJobs = append([]map[string]any{job}, m.backupJobs...)
	if len(m.backupJobs) > 50 {
		m.backupJobs = m.backupJobs[:50]
	}
	m.backupMu.Unlock()
	return id
}

func (m *dockerManager) backupJobUpdate(id, status string, progress int, message string) {
	m.backupMu.Lock()
	defer m.backupMu.Unlock()
	for _, j := range m.backupJobs {
		if dStr(j["id"]) == id {
			j["status"] = status
			j["progress"] = progress
			j["message"] = message
		}
	}
	if status != "running" && status != "queued" {
		kept := m.backupJobs[:0]
		for _, j := range m.backupJobs {
			if dStr(j["id"]) != id {
				kept = append(kept, j)
			}
		}
		m.backupJobs = kept
	}
}

func dockerParseBackupName(b map[string]any) string {
	for _, k := range []string{"backup", "name"} {
		if s := strings.TrimSpace(dStr(b[k])); s != "" {
			return s
		}
	}
	return ""
}

func dockerConfigMaxFor(m *dockerManager, perKey, mapKey string, fallbackKey string) int {
	cfg := m.configMap()
	if mp := dMap(cfg[mapKey]); mp != nil {
		if v, ok := mp[perKey]; ok && dNum(v) > 0 {
			return int(dNum(v))
		}
	}
	if v := dNum(cfg[fallbackKey]); v > 0 {
		return int(v)
	}
	return 5
}

func (m *dockerManager) volumeBackupDo(jobID, volume string) (map[string]any, error) {
	m.backupJobUpdate(jobID, "running", 10, "exporting volume")
	gz, err := m.exportVolumeGz(volume)
	if err != nil {
		return nil, err
	}
	backupDir := m.configuredPath("volume_backup_path", "backups/volumes")
	vdir := filepath.Join(backupDir, volume)
	if err := os.MkdirAll(vdir, 0o755); err != nil {
		return nil, fmt.Errorf("create backup directory failed: %v", err)
	}
	stamp := time.Now().Format("20060102-150405")
	fname := fmt.Sprintf("%s-backup-%s.tar.gz", volume, stamp)
	fpath := filepath.Join(vdir, fname)
	if _, err := os.Stat(fpath); err == nil {
		fname = fmt.Sprintf("%s-backup-%s-%s.tar.gz", volume, stamp, randomHex(2))
		fpath = filepath.Join(vdir, fname)
	}
	if err := os.WriteFile(fpath, gz, 0o644); err != nil {
		return nil, fmt.Errorf("write backup failed: %v", err)
	}
	maxN := dockerConfigMaxFor(m, volume, "volume_backup_max_per_volume", "volume_backup_default_max")
	if maxN < 1 {
		maxN = 1
	}
	des, _ := os.ReadDir(vdir)
	var names []string
	for _, de := range des {
		if !de.IsDir() {
			names = append(names, de.Name())
		}
	}
	sort.Strings(names)
	for len(names) > maxN {
		_ = os.Remove(filepath.Join(vdir, names[0]))
		names = names[1:]
	}
	m.backupJobUpdate(jobID, "success", 100, "volume backup completed")
	return map[string]any{"name": fname, "volume": volume, "size": len(gz), "path": fpath}, nil
}

func (m *dockerManager) handleVolumeExport(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(dQuery(r, "name", "volume"))
	if name == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "volume name is required"})
		return
	}
	gz, err := m.exportVolumeGz(name)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "volume": name})
		return
	}
	fname := strings.ReplaceAll(name, "\"", "_") + ".tar.gz"
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", fname))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(gz)))
	w.WriteHeader(200)
	_, _ = w.Write(gz)
}

func (m *dockerManager) handleVolumeImport(w http.ResponseWriter, r *http.Request) {
	body, _ := dockerReadBody(r, 0)
	parsed := dockerParseMultipart(r.Header.Get("Content-Type"), body)
	if parsed.file == nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing uploaded archive file"})
		return
	}
	volumeName := strings.TrimSpace(dFirstStringStr(parsed.fields, "volume_name", "name"))
	if volumeName == "" {
		n := strings.TrimSpace(parsed.fileName)
		lower := strings.ToLower(n)
		for _, suffix := range []string{".tar.gz", ".tgz"} {
			if strings.HasSuffix(lower, suffix) {
				n = n[:len(n)-len(suffix)]
				break
			}
		}
		if idx := strings.LastIndex(n, "-backup-"); idx >= 0 {
			tail := n[idx+8:]
			if len(tail) == 15 && tail[8] == '-' {
				n = n[:idx]
			}
		}
		volumeName = n
	}
	safeName, err := dockerSafeComponent(volumeName)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	driver := parsed.fields["driver"]
	if driver == "" {
		driver = "local"
	}
	tarBytes, gerr := dockerGunzipBytes(parsed.file)
	if gerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": gerr.Error(), "volume": safeName})
		return
	}
	if err := m.importVolumeTar(safeName, driver, tarBytes); err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "volume": safeName})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "volume": safeName, "imported": true, "size": len(parsed.file)})
}

func (m *dockerManager) handleVolumeBackup(w http.ResponseWriter, r *http.Request, key string) {
	vol, err := dockerSafeComponent(key)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	jobID := m.backupJobAdd("volume_backup", vol, "volume backup queued")
	go func() {
		if _, berr := m.volumeBackupDo(jobID, vol); berr != nil {
			m.backupJobUpdate(jobID, "failed", 100, "backup failed: "+berr.Error())
		}
	}()
	writeJSON(w, 200, map[string]any{"ret": 0, "status": "queued", "queued": true, "volume": vol, "job_id": jobID, "task_id": jobID})
}

func (m *dockerManager) handleVolumeBackupDownload(w http.ResponseWriter, r *http.Request, key string) {
	vol, err := dockerSafeComponent(key)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	backup, err := dockerSafeComponent(dQuery(r, "backup"))
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	path := filepath.Join(m.configuredPath("volume_backup_path", "backups/volumes"), vol, backup)
	data, rerr := os.ReadFile(path)
	if rerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "backup not found: " + backup, "volume": vol, "backup": backup})
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", strings.ReplaceAll(backup, "\"", "_")))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
	w.WriteHeader(200)
	_, _ = w.Write(data)
}

func (m *dockerManager) handleVolumeBackupUpload(w http.ResponseWriter, r *http.Request, key string) {
	vol, err := dockerSafeComponent(key)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	body, _ := dockerReadBody(r, 0)
	parsed := dockerParseMultipart(r.Header.Get("Content-Type"), body)
	if parsed.file == nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing uploaded backup file"})
		return
	}
	fname := strings.TrimSpace(parsed.fileName)
	if fname == "" {
		fname = fmt.Sprintf("%s-backup-%s.tar.gz", vol, time.Now().Format("20060102-150405"))
	}
	lower := strings.ToLower(fname)
	if !(strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz")) {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "backup file must be .tar.gz or .tgz"})
		return
	}
	safeName, err := dockerSafeComponent(fname)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	dir := filepath.Join(m.configuredPath("volume_backup_path", "backups/volumes"), vol)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "create backup directory failed: " + err.Error()})
		return
	}
	if err := os.WriteFile(filepath.Join(dir, safeName), parsed.file, 0o644); err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "write backup failed: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "volume": vol, "uploaded": true, "backup": map[string]any{"name": safeName, "size": len(parsed.file)}, "name": safeName, "size": len(parsed.file)})
}

func (m *dockerManager) handleVolumeBackupsList(w http.ResponseWriter, r *http.Request, key string) {
	vol, err := dockerSafeComponent(key)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "backups": []any{}, "list": []any{}})
		return
	}
	dir := filepath.Join(m.configuredPath("volume_backup_path", "backups/volumes"), vol)
	backups := dockerBackupEntries(dir)
	writeJSON(w, 200, map[string]any{"ret": 0, "volume": vol, "backups": backups, "list": backups})
}

func (m *dockerManager) handleVolumeBackupDelete(w http.ResponseWriter, r *http.Request, key string) {
	vol, err := dockerSafeComponent(key)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	b, _ := dockerReadBodyMap(r)
	backup := dockerParseBackupName(b)
	dir := filepath.Join(m.configuredPath("volume_backup_path", "backups/volumes"), vol)
	if backup == "" || backup == "all" {
		removed := 0
		des, _ := os.ReadDir(dir)
		for _, de := range des {
			if os.Remove(filepath.Join(dir, de.Name())) == nil {
				removed++
			}
		}
		writeJSON(w, 200, map[string]any{"ret": 0, "deleted": true, "removed": removed, "volume": vol})
		return
	}
	safeBackup, err := dockerSafeComponent(backup)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	if err := os.Remove(filepath.Join(dir, safeBackup)); err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "delete backup failed: " + err.Error(), "backup": safeBackup})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "deleted": true, "backup": safeBackup, "volume": vol})
}

func (m *dockerManager) handleVolumeBackupRestore(w http.ResponseWriter, r *http.Request, key string) {
	vol, err := dockerSafeComponent(key)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	b, _ := dockerReadBodyMap(r)
	backup, err := dockerSafeComponent(dockerParseBackupName(b))
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	path := filepath.Join(m.configuredPath("volume_backup_path", "backups/volumes"), vol, backup)
	data, rerr := os.ReadFile(path)
	if rerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "read backup failed: " + rerr.Error(), "volume": vol, "backup": backup})
		return
	}
	tarBytes, gerr := dockerGunzipBytes(data)
	if gerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": gerr.Error(), "volume": vol, "backup": backup})
		return
	}
	if err := m.importVolumeTar(vol, "local", tarBytes); err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "volume": vol, "backup": backup})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "restored": true, "volume": vol, "backup": backup})
}

func (m *dockerManager) handleBackupStatus(w http.ResponseWriter, r *http.Request) {
	m.backupMu.Lock()
	jobs := make([]map[string]any, len(m.backupJobs))
	for i, j := range m.backupJobs {
		jobs[i] = dockerDeepCopyMap(j)
	}
	m.backupMu.Unlock()
	running := make([]any, 0)
	queued := make([]any, 0)
	for _, j := range jobs {
		switch dStr(j["status"]) {
		case "running":
			running = append(running, j)
		case "queued":
			queued = append(queued, j)
		}
	}
	active := len(running) > 0 || len(queued) > 0
	var current any = nil
	if len(running) > 0 {
		current = running[0]
	} else if len(queued) > 0 {
		current = queued[0]
	}
	progress := 0
	message := ""
	if cm := dMap(current); cm != nil {
		progress = int(dNum(cm["progress"]))
		message = dStr(cm["message"])
	}
	status := "idle"
	if active {
		status = "running"
	}
	ops := make([]any, len(jobs))
	for i, j := range jobs {
		ops[i] = j
	}
	writeJSON(w, 200, map[string]any{
		"ret": 0, "active": active, "running": len(running) > 0, "busy": active, "status": status,
		"progress": progress, "message": message, "current": current, "can_cancel": active,
		"queue": queued, "in_progress": running, "operations": ops, "jobs": ops, "backups": []any{},
	})
}

var _ = json.Marshal
