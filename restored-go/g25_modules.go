package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type g25ModuleInventory struct {
	Modules         []string
	DetailedModules []map[string]any
	ExtraModules    []string
	VerifySupported map[string]bool
}

func loadG25ModuleInventory() g25ModuleInventory {
	inv := g25ModuleInventory{VerifySupported: map[string]bool{}}
	b, err := embeddedData.ReadFile("data/modules_list.json")
	if err != nil {
		return inv
	}
	var raw map[string]any
	if json.Unmarshal(b, &raw) != nil {
		return inv
	}
	inv.Modules = g25StringSlice(raw["Modules"])
	inv.ExtraModules = g25StringSlice(raw["extraModules"])
	if arr, ok := raw["detailedModules"].([]any); ok {
		for _, it := range arr {
			if m, ok := it.(map[string]any); ok {
				inv.DetailedModules = append(inv.DetailedModules, m)
				key := stringField(m, "key")
				inv.VerifySupported[key] = boolField(m, "verifySupported")
			}
		}
	}
	return inv
}

func (inv g25ModuleInventory) known(key string) bool {
	for _, m := range inv.Modules {
		if m == key {
			return true
		}
	}
	for _, m := range inv.ExtraModules {
		if m == key {
			return true
		}
	}
	return false
}

func (s *Server) handleModulesList(w http.ResponseWriter, r *http.Request) {
	inv := loadG25ModuleInventory()
	b, err := embeddedData.ReadFile("data/modules_list.json")
	if err != nil {
		writeJSON(w, 200, map[string]any{"Modules": inv.Modules, "ret": 0})
		return
	}
	var out map[string]any
	if json.Unmarshal(b, &out) != nil {
		writeRawJSON(w, 200, b)
		return
	}
	hidden := s.cfg.getStringList("hiddenModules")
	if hidden != nil {
		out["hiddenModules"] = g25AnyStringSlice(hidden)
	}
	out["hideMoreFeatures"] = s.cfg.getBool("hideMoreFeatures", false)
	out["noSetSafeURL"] = normalizeSafeURLValue(s.cfg.getString("SafeURL")) == ""
	out["isDefaultAuthInfo"] = s.cfg.isDefaultAdminCredentials()
	verifyStatus := map[string]any{}
	for _, key := range inv.Modules {
		st, ok := s.g25.moduleState(key)
		if inv.VerifySupported[key] {
			if ok && st.Validated {
				verifyStatus[key] = false
			} else {
				verifyStatus[key] = false
			}
		} else {
			verifyStatus[key] = false
		}
	}
	out["modulesVerifyStatus"] = verifyStatus
	if detail, ok := out["detailedModules"].([]any); ok {
		for _, it := range detail {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			key := stringField(m, "key")
			if st, ok := s.g25.moduleState(key); ok {
				m["verifyEnabled"] = st.Enable
				m["hasKey"] = st.HasKey
				m["verified"] = st.Validated
			}
		}
	}
	out["ret"] = 0
	writeJSON(w, 200, out)
}

func (s *Server) handleModulesHidden(w http.ResponseWriter, r *http.Request) {
	issues := []string{}
	if normalizeSafeURLValue(s.cfg.getString("SafeURL")) == "" {
		issues = append(issues, "未设置安全入口")
	}
	if s.cfg.isDefaultAdminCredentials() {
		issues = append(issues, "仍在使用默认管理员账号和密码")
	}
	if len(issues) > 0 {
		writeJSON(w, 200, map[string]any{
			"issues": issues,
			"msg":    "修改模块显示前必须：设置安全入口、修改默认管理员账号和密码",
			"ret":    6,
		})
		return
	}
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "无效请求", "ret": 1})
		return
	}
	raw, exists := body["hiddenModules"]
	if !exists {
		writeJSON(w, 200, map[string]any{"msg": "无效请求", "ret": 1})
		return
	}
	var hidden []any
	if raw == nil {
		hidden = []any{}
	} else {
		arr, ok := raw.([]any)
		if !ok {
			writeJSON(w, 200, map[string]any{"msg": "无效请求", "ret": 1})
			return
		}
		for _, it := range arr {
			str, ok := it.(string)
			if !ok || strings.TrimSpace(str) == "" {
				writeJSON(w, 200, map[string]any{"msg": "无效请求", "ret": 1})
				return
			}
			hidden = append(hidden, strings.TrimSpace(str))
		}
	}
	s.cfg.updateBase(map[string]any{"hiddenModules": hidden})
	writeJSON(w, 200, map[string]any{"hiddenModules": hidden, "ret": 0})
}

func (s *Server) handleModulesMoreFeatures(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "无效请求", "ret": 1})
		return
	}
	v, ok := body["hideMoreFeatures"]
	if !ok {
		writeJSON(w, 200, map[string]any{"msg": "无效请求", "ret": 1})
		return
	}
	b, ok := v.(bool)
	if !ok {
		writeJSON(w, 200, map[string]any{"msg": "无效请求", "ret": 1})
		return
	}
	s.cfg.updateBase(map[string]any{"hideMoreFeatures": b})
	writeJSON(w, 200, map[string]any{"hideMoreFeatures": b, "ret": 0})
}

func (s *Server) handleModulesResetConfig(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "无效请求", "ret": 1})
		return
	}
	mods := g25StringSlice(body["modules"])
	if len(mods) == 0 {
		writeJSON(w, 400, map[string]any{"msg": "无效请求", "ret": 1})
		return
	}
	inv := loadG25ModuleInventory()
	for _, m := range mods {
		if !inv.known(m) {
			writeJSON(w, 400, map[string]any{"msg": "无效请求", "ret": 1})
			return
		}
	}
	// Reset tracked module verification state; configuration files are left in
	// place so running module managers keep a consistent runtime view.
	for _, m := range mods {
		s.g25.setModuleState(m, g25ModuleState{})
	}
	writeJSON(w, 200, map[string]any{"msg": "模块配置重置成功", "modules": g25AnyStringSlice(mods), "requiresRestart": true, "ret": 0})
}

func (s *Server) handleModuleSubroute(w http.ResponseWriter, r *http.Request, path string) bool {
	rest := strings.TrimPrefix(path, "/api/modules/")
	if rest == "" {
		return false
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 2 {
		return false
	}
	key, _ := url.PathUnescape(parts[0])
	action := strings.Join(parts[1:], "/")
	inv := loadG25ModuleInventory()
	known := inv.known(key)
	switch action {
	case "2fa/status":
		if r.Method != http.MethodGet {
			writeJSON(w, 405, map[string]any{"msg": "method not allowed", "ret": 1})
			return true
		}
		if !known {
			writeJSON(w, 200, map[string]any{"msg": "未找到模块", "ret": 3})
			return true
		}
		if !inv.VerifySupported[key] {
			writeJSON(w, 200, map[string]any{"msg": "模块不支持验证", "ret": 5})
			return true
		}
		st, _ := s.g25.moduleState(key)
		writeJSON(w, 200, map[string]any{"data": map[string]any{"enable": st.Enable, "validated": st.Validated, "hasKey": st.HasKey}, "ret": 0})
		return true
	case "2fa/config":
		if r.Method == http.MethodGet {
			if !known {
				writeJSON(w, 200, map[string]any{"msg": "未找到模块", "ret": 3})
				return true
			}
			if !inv.VerifySupported[key] {
				writeJSON(w, 200, map[string]any{"msg": "模块不支持验证", "ret": 5})
				return true
			}
			st, _ := s.g25.moduleState(key)
			writeJSON(w, 200, map[string]any{"data": map[string]any{"enable": st.Enable, "validated": st.Validated, "hasKey": st.HasKey}, "ret": 0})
			return true
		}
		if r.Method != http.MethodPut {
			writeJSON(w, 405, map[string]any{"msg": "method not allowed", "ret": 1})
			return true
		}
		if !known {
			writeJSON(w, 200, map[string]any{"msg": "未找到模块", "ret": 3})
			return true
		}
		if !inv.VerifySupported[key] {
			writeJSON(w, 200, map[string]any{"msg": "模块不支持验证", "ret": 5})
			return true
		}
		s.handleModule2FAConfigPut(w, r, key)
		return true
	case "verify2fa":
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"msg": "method not allowed", "ret": 1})
			return true
		}
		if !known {
			writeJSON(w, 200, map[string]any{"msg": "未找到模块", "ret": 3})
			return true
		}
		if !inv.VerifySupported[key] {
			writeJSON(w, 200, map[string]any{"msg": "模块不支持验证", "ret": 5})
			return true
		}
		s.handleModuleVerify2FA(w, r, key)
		return true
	case "maintenance":
		if r.Method != http.MethodGet {
			writeJSON(w, 405, map[string]any{"msg": "method not allowed", "ret": 1})
			return true
		}
		if !known {
			writeJSON(w, 404, map[string]any{"msg": "Module not found", "ret": 1})
			return true
		}
		writeJSON(w, 200, map[string]any{"categories": nil, "ret": 0})
		return true
	case "backup":
		if r.Method != http.MethodGet {
			writeJSON(w, 405, map[string]any{"msg": "method not allowed", "ret": 1})
			return true
		}
		if !known {
			writeJSON(w, 404, map[string]any{"msg": "Module not found", "ret": 1})
			return true
		}
		s.handleModuleBackup(w, r, key)
		return true
	case "restore":
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"msg": "method not allowed", "ret": 1})
			return true
		}
		if !known {
			writeJSON(w, 404, map[string]any{"msg": "Module not found", "ret": 1})
			return true
		}
		s.handleModuleRestore(w, r, key)
		return true
	case "reset":
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"msg": "method not allowed", "ret": 1})
			return true
		}
		writeJSON(w, 400, map[string]any{"msg": "Module does not support categorized reset", "ret": 3})
		return true
	}
	return false
}

func (s *Server) handleModule2FAConfigPut(w http.ResponseWriter, r *http.Request, key string) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "无效请求", "ret": 1})
		return
	}
	// Official frontend sends lowercase enable/key/secret/validated/code; the
	// historical camelCase twoFAEnable payload is accepted as a no-op update
	// when no lowercase fields are present.
	_, hasEnable := body["enable"]
	_, hasKey := body["key"]
	_, hasCode := body["code"]
	_, hasSecret := body["secret"]
	_, hasValidated := body["validated"]
	if !hasEnable && !hasKey && !hasCode && !hasSecret && !hasValidated {
		if _, hasCamelEnable := body["twoFAEnable"]; hasCamelEnable {
			writeJSON(w, 200, map[string]any{"msg": "验证配置更新成功", "ret": 0})
			return
		}
		writeJSON(w, 200, map[string]any{"msg": "无效请求", "ret": 1})
		return
	}
	st, _ := s.g25.moduleState(key)
	enable := boolField(body, "enable")
	keyStr := strings.ToUpper(strings.TrimSpace(stringField(body, "key")))
	if keyStr == "" {
		keyStr = strings.ToUpper(strings.TrimSpace(stringField(body, "twoFAKey")))
	}
	code := strings.TrimSpace(stringField(body, "code"))
	if enable {
		effectiveKey := keyStr
		if effectiveKey == "" && st.HasKey {
			effectiveKey = st.Key
		}
		if effectiveKey == "" {
			writeJSON(w, 200, map[string]any{"msg": "验证密钥无效", "ret": 2})
			return
		}
		if _, ok := normalizeTOTPKey(effectiveKey); !ok {
			writeJSON(w, 200, map[string]any{"msg": "验证密钥无效", "ret": 2})
			return
		}
		if keyStr != "" || code != "" {
			if !g25VerifyTOTP(effectiveKey, code) {
				st.ErrorCount++
				s.g25.setModuleState(key, st)
				writeJSON(w, 200, map[string]any{"errorCount": st.ErrorCount, "maxErrors": 10, "msg": "验证码无效", "ret": 4})
				return
			}
		}
		st.Enable = true
		st.HasKey = true
		st.Key = effectiveKey
		st.Validated = true
		st.ErrorCount = 0
		s.g25.setModuleState(key, st)
		writeJSON(w, 200, map[string]any{"msg": "验证配置更新成功", "ret": 0})
		return
	}
	// disabling
	if st.Enable && st.HasKey && code != "" && !g25VerifyTOTP(st.Key, code) {
		st.ErrorCount++
		s.g25.setModuleState(key, st)
		writeJSON(w, 200, map[string]any{"errorCount": st.ErrorCount, "maxErrors": 10, "msg": "验证码无效", "ret": 4})
		return
	}
	st.Enable = false
	st.Validated = false
	if keyStr != "" {
		if _, ok := normalizeTOTPKey(keyStr); ok {
			st.HasKey = true
			st.Key = keyStr
		}
	}
	s.g25.setModuleState(key, st)
	writeJSON(w, 200, map[string]any{"msg": "验证配置更新成功", "ret": 0})
}

func (s *Server) handleModuleVerify2FA(w http.ResponseWriter, r *http.Request, key string) {
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 200, map[string]any{"errorCount": 1, "maxErrors": 10, "msg": "验证码无效", "ret": 4})
		return
	}
	code := strings.TrimSpace(stringField(body, "code"))
	st, _ := s.g25.moduleState(key)
	if st.HasKey && st.Key != "" && g25VerifyTOTP(st.Key, code) {
		st.Validated = true
		st.ErrorCount = 0
		s.g25.setModuleState(key, st)
		writeJSON(w, 200, map[string]any{"ret": 0})
		return
	}
	st.ErrorCount++
	if st.ErrorCount > 10 {
		st.ErrorCount = 1
	}
	s.g25.setModuleState(key, st)
	writeJSON(w, 200, map[string]any{"errorCount": st.ErrorCount, "maxErrors": 10, "msg": "验证码无效", "ret": 4})
}

func g25ModuleFileCandidates(key string) []string {
	switch key {
	case "ingressprotection":
		return []string{"ingressprotection", "lucky_ingressprotection.lkcf"}
	case "logscenter":
		return []string{"logscenter", "lucky_logscenter.lkcf"}
	case "thirdPartyAuthManager":
		return []string{"lucky_thirdparty.lkcf", "lucky_thirdPartyAuthManager.lkcf"}
	case "messagechannels":
		return []string{"lucky_messagechannels.lkcf"}
	case "ssl":
		return []string{"lucky_ssl.lkcf", "ssl"}
	case "acme":
		return []string{"lucky_acme.lkcf", "acme"}
	case "eventcenter":
		return []string{"lucky_eventcenter.lkcf", "eventcenter"}
	case "ipfilter":
		return []string{"lucky_ipfilter.lkcf", "ipfilter"}
	case "securitygroups":
		return []string{"lucky_securitygroups.lkcf"}
	case "nativepasskey":
		return []string{"lucky_nativepasskey.lkcf", "nativepasskey"}
	case "cron":
		return []string{"lucky_cron.lkcf"}
	case "storagemanagement":
		return []string{"lucky_storagemanagement.lkcf"}
	case "webterminal":
		return []string{"lucky_webterminal.lkcf"}
	case "ddns":
		return []string{"lucky_ddns.lkcf"}
	case "wol":
		return []string{"lucky_wol.lkcf"}
	case "ftpserver":
		return []string{"lucky_ftpserver.lkcf"}
	case "webdav":
		return []string{"lucky_webdav.lkcf", "lucky_webdav.lkcf"}
	case "portforward":
		return []string{"lucky_portforward.lkcf"}
	case "iconlib":
		return []string{"lucky_iconlib.lkcf", "iconlib"}
	case "luckyid":
		return []string{"lucky_luckyid.lkcf"}
	case "reverseproxy":
		return []string{"lucky_reverseproxy.lkcf", "lucky_webservice.lkcf"}
	case "stun":
		return []string{"lucky_stun.lkcf"}
	case "luckypanel":
		return []string{"luckypanel", "lucky_luckypanel.lkcf"}
	case "ipdb":
		return []string{"lucky_ipdb.lkcf", "ipdb"}
	case "docker":
		return []string{"lucky_docker.lkcf"}
	}
	return []string{"lucky_" + key + ".lkcf"}
}

func (s *Server) handleModuleBackup(w http.ResponseWriter, r *http.Request, key string) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	added := 0
	addFile := func(zipName string, data []byte) {
		f, err := zw.Create(zipName)
		if err != nil {
			return
		}
		_, _ = f.Write(data)
		added++
	}
	for _, cand := range g25ModuleFileCandidates(key) {
		full := filepath.Join(s.cfg.dataDir, cand)
		st, err := os.Stat(full)
		if err != nil || st.IsDir() {
			continue
		}
		b, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		name := cand
		if key == "thirdPartyAuthManager" && name == "lucky_thirdparty.lkcf" {
			name = "lucky_thirdPartyAuthManager.lkcf"
		}
		addFile(name, b)
	}
	if added == 0 {
		meta, _ := json.MarshalIndent(map[string]any{"module": key, "version": Version, "createdAt": time.Now().Unix()}, "", "  ")
		addFile("backup-result.json", meta)
	}
	_ = zw.Close()

	host := g25RequestHostIP(r)
	filename := fmt.Sprintf("lucky_%s_%s_%s_%s.zip", host, Version, key, time.Now().Format("20060102150405"))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.WriteHeader(200)
	_, _ = w.Write(buf.Bytes())
}

func g25ReadUploadedZip(r *http.Request) (string, []byte, error) {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if !strings.HasPrefix(ct, "multipart/form-data") {
		return "", nil, fmt.Errorf("request Content-Type isn't multipart/form-data")
	}
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		return "", nil, err
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		return "", nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 128<<20))
	if err != nil {
		return "", nil, err
	}
	name := "backup.zip"
	if hdr != nil && hdr.Filename != "" {
		name = hdr.Filename
	}
	return name, data, nil
}

func g25ZipEntryNames(data []byte) ([]string, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(zr.File))
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	return names, nil
}

func (s *Server) handleModuleRestore(w http.ResponseWriter, r *http.Request, key string) {
	name, data, err := g25ReadUploadedZip(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "Read module backup upload failed: " + err.Error(), "ret": 3})
		return
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": "Read module backup upload failed: " + err.Error(), "ret": 3})
		return
	}
	if r.URL.Query().Get("preview") == "1" {
		files := make([]any, 0, len(zr.File))
		for _, f := range zr.File {
			if f.FileInfo().IsDir() {
				continue
			}
			files = append(files, map[string]any{"path": f.Name, "size": f.UncompressedSize64})
		}
		writeJSON(w, 200, map[string]any{"file": name, "files": files, "module": key, "preview": true, "ret": 0})
		return
	}
	if err := g25ExtractZipToDir(zr, s.cfg.dataDir, true); err != nil {
		writeJSON(w, 400, map[string]any{"msg": "Read module backup upload failed: " + err.Error(), "ret": 3})
		return
	}
	writeJSON(w, 200, map[string]any{"file": name, "msg": "模块配置还原成功", "module": key, "ret": 0})
}

func g25ExtractZipToDir(zr *zip.Reader, baseDir string, skipBaseConfig bool) error {
	absBase, _ := filepath.Abs(baseDir)
	for _, f := range zr.File {
		name := strings.TrimPrefix(strings.ReplaceAll(f.Name, "\\", "/"), "/")
		if name == "" {
			continue
		}
		clean := filepath.Clean(filepath.FromSlash(name))
		if clean == "." || strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			continue
		}
		if skipBaseConfig && clean == "lucky_base.lkcf" {
			continue
		}
		target := filepath.Join(absBase, clean)
		absTarget, _ := filepath.Abs(target)
		if absTarget != absBase && !strings.HasPrefix(absTarget, absBase+string(filepath.Separator)) {
			continue
		}
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(absTarget, 0o700)
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		content, readErr := io.ReadAll(io.LimitReader(rc, 128<<20))
		_ = rc.Close()
		if readErr != nil {
			return readErr
		}
		if err := os.MkdirAll(filepath.Dir(absTarget), 0o700); err != nil {
			return err
		}
		if err := writeFileMode0600(absTarget, content); err != nil {
			return err
		}
	}
	return nil
}
