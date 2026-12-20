package main

import (
	"archive/zip"
	"bytes"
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

func (m *logsCenterManager) supportsTempTicket(path, method string) bool {
	if method != http.MethodGet {
		return false
	}
	if path == "/api/logscenter/export" {
		return true
	}
	if strings.HasPrefix(path, "/api/logscenter/backup/jobs/") && strings.HasSuffix(path, "/download") {
		return true
	}
	return false
}

func (m *logsCenterManager) handleBackup(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case path == "/api/logscenter/backup/export" && r.Method == http.MethodPost:
		m.handleBackupExport(w, r)
	case path == "/api/logscenter/backup/import" && r.Method == http.MethodPost:
		m.handleBackupImport(w, r)
	case path == "/api/logscenter/backup/jobs" && r.Method == http.MethodGet:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	case strings.HasPrefix(path, "/api/logscenter/backup/jobs/"):
		rest := strings.TrimPrefix(path, "/api/logscenter/backup/jobs/")
		if rest == "" {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		if strings.HasSuffix(rest, "/download") {
			id := strings.TrimSuffix(rest, "/download")
			id, _ = urlPathUnescape(id)
			if r.Method != http.MethodGet {
				writePlain(w, http.StatusNotFound, "Are you ok？")
				return
			}
			m.handleBackupJobDownload(w, r, id)
			return
		}
		if strings.HasSuffix(rest, "/cancel") {
			id := strings.TrimSuffix(rest, "/cancel")
			id, _ = urlPathUnescape(id)
			if r.Method != http.MethodPost {
				writePlain(w, http.StatusNotFound, "Are you ok？")
				return
			}
			m.handleBackupJobDelete(w, r, id)
			return
		}
		if strings.Contains(rest, "/") {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		id, _ := urlPathUnescape(rest)
		switch r.Method {
		case http.MethodGet:
			m.handleBackupJobGet(w, r, id)
		case http.MethodDelete:
			m.handleBackupJobDelete(w, r, id)
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func (m *logsCenterManager) handleBackupJobGet(w http.ResponseWriter, r *http.Request, id string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	j := m.findJobLocked(id)
	if j == nil {
		writeLCJSON(w, map[string]any{"msg": "备份任务不存在", "ret": 1})
		return
	}
	writeLCJSON(w, map[string]any{"job": m.jobSnapshotLocked(j), "ret": 0})
}

func (m *logsCenterManager) handleBackupJobDelete(w http.ResponseWriter, r *http.Request, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j := m.findJobLocked(id)
	if j == nil {
		writeLCJSON(w, map[string]any{"msg": "备份任务不存在", "ret": 1})
		return
	}
	if !j.Finished {
		j.Finished = true
		j.Status = "canceled"
		j.UpdatedAt = time.Now().UnixNano()
	}
	writeLCJSON(w, map[string]any{"ret": 0})
}

func (m *logsCenterManager) handleBackupJobDownload(w http.ResponseWriter, r *http.Request, id string) {
	m.mu.RLock()
	j := m.findJobLocked(id)
	var data []byte
	var name string
	if j != nil && (j.Type == "export" || j.Type == "storage-export") {
		data, name, _ = m.jobDownload(j)
	}
	m.mu.RUnlock()
	if j == nil || (j.Type != "export" && j.Type != "storage-export") {
		writeLCJSON(w, map[string]any{"msg": "备份任务不存在", "ret": 1})
		return
	}
	if j.Status != "done" || data == nil {
		writeLCJSON(w, map[string]any{"msg": "备份任务不存在", "ret": 1})
		return
	}
	if name == "" {
		name = "logscenter-backup.zip"
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, name, name))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func buildLCBackupZip(manifest []byte, files map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if manifest != nil {
		fh := &zip.FileHeader{Name: "loghub-backup.json", Method: zip.Deflate}
		fh.SetModTime(time.Now())
		w, err := zw.CreateHeader(fh)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(manifest); err != nil {
			return nil, err
		}
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fh := &zip.FileHeader{Name: n, Method: zip.Deflate}
		fh.SetModTime(time.Now())
		w, err := zw.CreateHeader(fh)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(files[n]); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type lcBackupManifestFile struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

type lcBackupManifest struct {
	Version     int                    `json:"version"`
	CreatedAt   int64                  `json:"createdAt"`
	LocationKey string                 `json:"locationKey"`
	Files       []lcBackupManifestFile `json:"files"`
}

type lcBackupExportRequest struct {
	LocationKey string   `json:"locationKey"`
	Streams     []string `json:"streams"`
}

func (m *logsCenterManager) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	var req lcBackupExportRequest
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if len(bytes.TrimSpace(body)) > 0 {
		_ = json.Unmarshal(body, &req)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.configLocked()
	requestedKey := strings.TrimSpace(req.LocationKey)
	key := requestedKey
	if key == "" {
		key = cfg.Local.DefaultLocation
	}
	job := m.newJobLocked("export", nil)
	job.Progress = logCenterJobProgress{Phase: "exporting"}
	loc, _ := m.locationByKeyLocked(key)
	// Empty default request on a not-yet-initialized default location produces
	// a valid empty archive, matching the official UI behaviour.
	if key == "" {
		key = "default"
	}
	if loc == nil {
		if requestedKey == "" {
			// Empty archive.
			manBytes, _ := json.Marshal(lcBackupManifest{Version: 1, CreatedAt: time.Now().UnixNano(), LocationKey: key, Files: []lcBackupManifestFile{}})
			zipBytes, _ := buildLCBackupZip(manBytes, nil)
			job.download = zipBytes
			job.downloadName = "logscenter-backup.zip"
			job.Status = "done"
			job.Finished = true
			job.UpdatedAt = time.Now().UnixNano()
			writeLCJSON(w, map[string]any{"jobId": job.ID, "ret": 0})
			return
		}
		job.Status = "error"
		job.Finished = true
		job.Error = fmt.Sprintf("读取日志实例 %s 的本地日志失败：logscenter.errors.unknownLocation {\"location\":\"%s\"}", requestedKey, requestedKey)
		job.UpdatedAt = time.Now().UnixNano()
		writeLCJSON(w, map[string]any{"jobId": job.ID, "ret": 0})
		return
	}
	root := m.resolveLocationRoot(loc.Root)
	rootExists := false
	if st, err := os.Stat(root); err == nil && st.IsDir() {
		rootExists = true
	}
	if !logCenterBool(loc.Enabled) || !rootExists {
		if requestedKey == "" {
			manBytes, _ := json.Marshal(lcBackupManifest{Version: 1, CreatedAt: time.Now().UnixNano(), LocationKey: loc.Key, Files: []lcBackupManifestFile{}})
			zipBytes, _ := buildLCBackupZip(manBytes, nil)
			job.download = zipBytes
			job.downloadName = "logscenter-backup.zip"
			job.Status = "done"
			job.Finished = true
			job.UpdatedAt = time.Now().UnixNano()
			writeLCJSON(w, map[string]any{"jobId": job.ID, "ret": 0})
			return
		}
		job.Status = "error"
		job.Finished = true
		job.Error = fmt.Sprintf("读取日志实例 %s 的本地日志失败：logscenter.errors.locationDisabled {\"location\":\"%s\"}", loc.Key, loc.Key)
		job.UpdatedAt = time.Now().UnixNano()
		writeLCJSON(w, map[string]any{"jobId": job.ID, "ret": 0})
		return
	}
	// Collect all regular files, optionally filtered by streams.
	allowedDirs := map[string]bool{}
	if len(req.Streams) > 0 {
		for _, sn := range req.Streams {
			if s := m.findStreamLocked(sn); s != nil {
				allowedDirs[lcStreamRelDir(s)] = true
			}
		}
	}
	var relPaths []string
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		if d.IsDir() {
			if path != root && strings.HasPrefix(d.Name(), ".tmp") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if strings.Contains(rel, ".tmp-") {
			return nil
		}
		if len(allowedDirs) > 0 && rel != "catalog.json" && rel != "catalog.json.bak" {
			ok := false
			for dir := range allowedDirs {
				if strings.HasPrefix(rel, dir+"/") {
					ok = true
					break
				}
			}
			if !ok {
				return nil
			}
		}
		relPaths = append(relPaths, rel)
		return nil
	})
	sort.Strings(relPaths)
	files := make(map[string][]byte)
	manifestFiles := make([]lcBackupManifestFile, 0, len(relPaths))
	var totalBytes int64
	lastFile := ""
	for _, rel := range relPaths {
		full := filepath.Join(root, filepath.FromSlash(rel))
		b, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		files[rel] = b
		manifestFiles = append(manifestFiles, lcBackupManifestFile{Path: rel, Size: int64(len(b))})
		totalBytes += int64(len(b))
		lastFile = rel
	}
	manBytes, _ := json.Marshal(lcBackupManifest{
		Version: 1, CreatedAt: time.Now().UnixNano(), LocationKey: loc.Key, Files: manifestFiles,
	})
	zipBytes, zerr := buildLCBackupZip(manBytes, files)
	if zerr != nil {
		job.Status = "error"
		job.Finished = true
		job.Error = zerr.Error()
		job.UpdatedAt = time.Now().UnixNano()
		writeLCJSON(w, map[string]any{"jobId": job.ID, "ret": 0})
		return
	}
	job.download = zipBytes
	job.downloadName = "logscenter-backup.zip"
	job.Progress.FilesTotal = len(files)
	job.Progress.FilesProcessed = len(files)
	job.Progress.BytesTotal = totalBytes
	job.Progress.BytesProcessed = totalBytes
	job.Progress.CurrentFile = lastFile
	job.Result = logCenterJobResult{Files: len(files), Bytes: totalBytes}
	job.Status = "done"
	job.Finished = true
	job.UpdatedAt = time.Now().UnixNano()
	writeLCJSON(w, map[string]any{"jobId": job.ID, "ret": 0})
}

func (m *logsCenterManager) handleBackupImport(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeLCJSON(w, map[string]any{"msg": "无效的上传请求", "ret": 1})
		return
	}
	locationKey := strings.TrimSpace(r.FormValue("locationKey"))
	var fileData []byte
	if f, _, err := r.FormFile("file"); err == nil {
		fileData, _ = io.ReadAll(io.LimitReader(f, 512<<20))
		_ = f.Close()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.configLocked()
	if locationKey == "" {
		locationKey = cfg.Local.DefaultLocation
	}
	job := m.newJobLocked("import", nil)
	finishErr := func(msg string) {
		job.Status = "error"
		job.Finished = true
		job.Error = msg
		job.Progress = logCenterJobProgress{}
		job.Result = logCenterJobResult{Files: 0, Bytes: 0}
		job.UpdatedAt = time.Now().UnixNano()
		writeLCJSON(w, map[string]any{"jobId": job.ID, "ret": 0})
	}
	loc, _ := m.locationByKeyLocked(locationKey)
	if loc == nil {
		finishErr(fmt.Sprintf("读取日志实例 %s 的本地日志失败：logscenter.errors.unknownLocation {\"location\":\"%s\"}", locationKey, locationKey))
		return
	}
	if len(fileData) == 0 {
		finishErr("zip: not a valid zip file")
		return
	}
	zr, err := zip.NewReader(bytes.NewReader(fileData), int64(len(fileData)))
	if err != nil {
		finishErr(err.Error())
		return
	}
	root := m.resolveLocationRoot(loc.Root)
	if root == "" {
		finishErr("保存位置目录无效")
		return
	}
	oldCat, _ := readLCCatalog(root)
	// Validate every zip path before extracting anything.
	for _, zf := range zr.File {
		name := zf.Name
		clean := filepath.ToSlash(filepath.Clean(strings.ReplaceAll(name, "\\", "/")))
		if clean == "." || clean == "" || strings.HasPrefix(clean, "../") || clean == ".." || strings.HasPrefix(clean, "/") || strings.Contains(clean, "../") {
			finishErr("invalid backup path: " + name)
			return
		}
	}
	// Parse backup manifest if present.
	var manifest *lcBackupManifest
	var manifestRaw []byte
	for _, zf := range zr.File {
		if zf.Name == "loghub-backup.json" {
			rc, err := zf.Open()
			if err == nil {
				manifestRaw, _ = io.ReadAll(io.LimitReader(rc, 8<<20))
				_ = rc.Close()
				var bm lcBackupManifest
				if json.Unmarshal(manifestRaw, &bm) == nil {
					manifest = &bm
				}
			}
			break
		}
	}
	if manifest != nil && manifest.Version != 0 && manifest.Version != 1 {
		finishErr("unsupported backup version")
		return
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		finishErr("保存目录不可写")
		return
	}
	dataFiles := 0
	var recordsImported int64
	var recordsSkipped int64
	var bytesTotal int64
	currentFile := ""
	currentStream := ""
	// Extract.
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		if zf.Name == "loghub-backup.json" {
			continue
		}
		rel := filepath.ToSlash(filepath.Clean(strings.ReplaceAll(zf.Name, "\\", "/")))
		rc, err := zf.Open()
		if err != nil {
			finishErr("Failed to read file in ZIP: " + err.Error())
			return
		}
		data, rerr := io.ReadAll(io.LimitReader(rc, 512<<20))
		_ = rc.Close()
		if rerr != nil {
			finishErr("Failed to read file in ZIP: " + rerr.Error())
			return
		}
		target := filepath.Join(root, filepath.FromSlash(rel))
		if err := writeLCFileAtomic(target, data, 0o600); err != nil {
			finishErr("保存导入文件失败：" + err.Error())
			return
		}
		isNDJSON := strings.HasSuffix(rel, ".ndjson")
		isZst := strings.HasSuffix(rel, ".ndjson.zst")
		if isNDJSON || isZst {
			dataFiles++
			raw := data
			if isZst {
				if dec, derr := lcZstdDecompress(data); derr == nil {
					raw = dec
				}
			}
			bytesTotal += int64(len(raw))
			lines := bytes.Split(raw, []byte{'\n'})
			for _, line := range lines {
				line = bytes.TrimSpace(line)
				if len(line) == 0 {
					continue
				}
				var rec logCenterRecord
				if json.Unmarshal(line, &rec) == nil {
					recordsImported++
				} else {
					recordsSkipped++
				}
			}
			currentFile = rel
		}
	}
	// Read imported catalog (if any) and merge with existing catalog; rewrite
	// locationKey to the target location.
	newCat, _ := readLCCatalog(root)
	if newCat == nil {
		newCat = newLCCatalog(loc.Key)
	}
	if oldCat != nil {
		for k, ent := range oldCat.Streams {
			if ent == nil {
				continue
			}
			if _, ok := newCat.Streams[k]; !ok {
				if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(filepath.Dir(ent.ManifestPath)), "manifest.json")); err == nil {
					newCat.Streams[k] = ent
				}
			}
		}
	}
	newCat.LocationKey = loc.Key
	_ = writeLCCatalog(root, newCat)
	// Derive stream name for progress from catalog.
	if currentFile != "" {
		for _, ent := range newCat.Streams {
			if ent == nil {
				continue
			}
			if currentFile == ent.ActiveFilePath || strings.HasPrefix(currentFile, filepath.ToSlash(filepath.Dir(ent.ManifestPath))+"/") {
				currentStream = ent.Stream
				if currentFile == ent.ActiveFilePath {
					break
				}
			}
		}
		if currentStream == "" {
			parts := strings.Split(currentFile, "/")
			if len(parts) >= 2 {
				currentStream = parts[len(parts)-2]
			}
		}
	}
	m.loadDiskSequences()
	job.Progress = logCenterJobProgress{
		Phase: "importing", FilesTotal: dataFiles, FilesProcessed: dataFiles,
		BytesTotal: bytesTotal, BytesProcessed: bytesTotal, CurrentFile: currentFile,
		CurrentStream: currentStream, RecordsImported: recordsImported, RecordsSkipped: recordsSkipped,
		Errors: 0,
	}
	job.Result = logCenterJobResult{Files: dataFiles, Bytes: 0, RecordsImported: recordsImported}
	job.Status = "done"
	job.Finished = true
	job.UpdatedAt = time.Now().UnixNano()
	writeLCJSON(w, map[string]any{"jobId": job.ID, "ret": 0})
}
