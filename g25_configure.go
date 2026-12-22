package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func g25RequestHostIP(r *http.Request) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "localhost" {
		return "127.0.0.1"
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return "127.0.0.1"
}

func g25TarDirectory(dir string) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil || len(data) > 32<<20 {
			return nil
		}
		hdr := &tar.Header{
			Name:    filepath.ToSlash(rel),
			Mode:    0o600,
			Size:    int64(len(data)),
			ModTime: info.ModTime(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil
		}
		_, _ = tw.Write(data)
		return nil
	})
	_ = tw.Close()
	return buf.Bytes()
}

func (s *Server) buildFullBackupZip() ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, data []byte) {
		f, err := zw.Create(name)
		if err != nil {
			return
		}
		_, _ = f.Write(data)
	}
	dataDir := s.cfg.dataDir
	// Ensure base config is up to date.
	s.cfg.mu.Lock()
	_ = s.cfg.saveLocked()
	s.cfg.mu.Unlock()

	if base, err := os.ReadFile(filepath.Join(dataDir, "lucky_base.lkcf")); err == nil {
		add("lucky_base.lkcf", base)
	}
	entries, _ := os.ReadDir(dataDir)
	names := []string{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if name == "lucky_base.lkcf" {
			continue
		}
		if strings.HasPrefix(name, "lucky_") && strings.HasSuffix(name, ".lkcf") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		b, err := os.ReadFile(filepath.Join(dataDir, name))
		if err != nil {
			continue
		}
		zipName := name
		if name == "lucky_thirdparty.lkcf" {
			zipName = "lucky_thirdPartyAuthManager.lkcf"
		}
		add(zipName, b)
	}
	if b, err := os.ReadFile(filepath.Join(dataDir, "backgrounds", "index.json")); err == nil {
		add("luckyweb/backgrounds/index.json", b)
	} else if b, err := os.ReadFile(filepath.Join(dataDir, "luckyweb", "backgrounds", "index.json")); err == nil {
		add("luckyweb/backgrounds/index.json", b)
	}
	if b, err := os.ReadFile(s.g25.ipAllowlistPath); err == nil {
		add("luckyweb/ip-allowlist.txt", b)
	}
	add("eventcenter/eventcenter.sdb.tar", g25TarDirectory(filepath.Join(dataDir, "eventcenter")))
	// ipfilter tarballs are only included when there is persisted data.
	if st, err := os.Stat(filepath.Join(dataDir, "ipfilter")); err == nil && st.IsDir() {
		add("ipfilter/policydb.tar", g25TarDirectory(filepath.Join(dataDir, "ipfilter")))
		add("ipfilter/porttrapdb.tar", g25TarDirectory(filepath.Join(dataDir, "ipfilter", "porttrap")))
	}
	add("luckypanel/state.tar", g25TarDirectory(filepath.Join(dataDir, "luckypanel")))
	add("luckypanel/history.tar", g25TarDirectory(filepath.Join(dataDir, "luckypanel", "history")))
	meta, _ := json.MarshalIndent(map[string]any{
		"createdAt":    time.Now().Unix(),
		"version":      Version,
		"ip":           g25RequestHostIP(&http.Request{Host: ""}),
		"archiveFiles": append([]string{"lucky_base.lkcf"}, names...),
	}, "", "  ")
	add("backup-result.json", meta)
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (s *Server) handleConfigure(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		data, err := s.buildFullBackupZip()
		if err != nil {
			writeJSON(w, 500, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		host := g25RequestHostIP(r)
		filename := fmt.Sprintf("lucky_%s_%s_%s.zip", host, Version, time.Now().Format("20060102150405"))
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		w.WriteHeader(200)
		_, _ = w.Write(data)
		return
	}
	// POST restore upload
	name, data, err := g25ReadUploadedZip(r)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "读取上传文件失败：" + err.Error(), "ret": 1})
		return
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "读取上传文件失败：" + err.Error(), "ret": 1})
		return
	}
	hasBase := false
	for _, f := range zr.File {
		if f.Name == "lucky_base.lkcf" {
			hasBase = true
			break
		}
	}
	if !hasBase {
		writeJSON(w, 200, map[string]any{"msg": "读取上传文件失败：备份文件中缺少基础配置文件", "ret": 1})
		return
	}
	key := s.g25.putPendingRestore(&g25PendingRestore{
		File:     name,
		Data:     data,
		Expires:  time.Now().Add(5 * time.Minute),
		Revision: s.cfg.revision,
	})
	writeJSON(w, 200, map[string]any{"file": name, "restoreConfigureKey": key, "ret": 0})
}

func (s *Server) handleRestoreConfigureConfirm(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	sourceIdentity := r.URL.Query().Get("sourceIdentity")
	if sourceIdentity == "" {
		sourceIdentity = "preserve"
	}
	if key == "" {
		writeJSON(w, 200, map[string]any{"msg": "还原配置确认密钥错误", "ret": 1})
		return
	}
	pending, ok := s.g25.takePendingRestore(key)
	if !ok || pending == nil {
		writeJSON(w, 200, map[string]any{"msg": "还原配置确认密钥错误", "ret": 1})
		return
	}
	zr, err := zip.NewReader(bytes.NewReader(pending.Data), int64(len(pending.Data)))
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "还原配置确认密钥错误", "ret": 1})
		return
	}
	// Merge base config first, preserving credentials and optionally identity.
	for _, f := range zr.File {
		if f.Name != "lucky_base.lkcf" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		raw, _ := readAllLimit(rc, 16<<20)
		_ = rc.Close()
		plain, err := decodeLKCF(raw)
		if err != nil {
			continue
		}
		var restored map[string]any
		if json.Unmarshal(plain, &restored) != nil || restored == nil {
			continue
		}
		s.cfg.mu.Lock()
		currentAccount := s.cfg.account
		currentPasswordHash := s.cfg.passwordHash
		preserve := sourceIdentity != "new"
		var currentDeviceID any
		var currentKeys any
		if preserve {
			currentDeviceID = s.cfg.base["DeviceID"]
			currentKeys = s.cfg.base["Keys"]
		}
		for k, v := range restored {
			if k == "AdminAccount" || k == "AdminPassword" {
				continue
			}
			if preserve && (k == "DeviceID" || k == "Keys") {
				continue
			}
			s.cfg.base[k] = v
		}
		if preserve {
			if currentDeviceID != nil {
				s.cfg.base["DeviceID"] = currentDeviceID
			}
			if currentKeys != nil {
				s.cfg.base["Keys"] = currentKeys
			}
		}
		s.cfg.account = currentAccount
		s.cfg.passwordHash = currentPasswordHash
		s.cfg.base["AdminAccount"] = currentAccount
		s.cfg.base["AdminPassword"] = currentPasswordHash
		s.cfg.revision++
		_ = s.cfg.saveLocked()
		s.cfg.mu.Unlock()
		break
	}
	// Extract module files etc. Base config already merged above.
	if err := g25ExtractZipToDir(zr, s.cfg.dataDir, true); err != nil {
		writeJSON(w, 200, map[string]any{"msg": "还原配置失败：" + err.Error(), "ret": 1})
		return
	}
	// If the archive contained the official thirdPartyAuthManager file, also
	// keep the restored-go filename in sync.
	if b, err := os.ReadFile(filepath.Join(s.cfg.dataDir, "lucky_thirdPartyAuthManager.lkcf")); err == nil {
		_ = writeFileMode0600(filepath.Join(s.cfg.dataDir, "lucky_thirdparty.lkcf"), b)
	}
	writeJSON(w, 200, map[string]any{
		"backgroundImagesMissing": false,
		"msg":                     "还原配置成功",
		"ret":                     0,
		"safeURL":                 s.cfg.getString("SafeURL"),
		"sourceIdentity":          sourceIdentity,
	})
}

func readAllLimit(r interface{ Read([]byte) (int, error) }, limit int64) ([]byte, error) {
	var out []byte
	buf := make([]byte, 4096)
	var total int64
	for {
		n, err := r.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > limit {
				return out, fmt.Errorf("too large")
			}
			out = append(out, buf[:n]...)
		}
		if err != nil {
			if err.Error() == "EOF" {
				return out, nil
			}
			return out, err
		}
	}
}
