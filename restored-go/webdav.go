package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type webdavLogEntry struct {
	LogContent string `json:"LogContent"`
	LogTime    string `json:"LogTime"`
	ShowTime   bool   `json:"ShowTime"`
	Level      string `json:"Level"`
}

type webdavManager struct {
	mu       sync.Mutex
	dir      string
	path     string
	conf     map[string]any
	logs     []webdavLogEntry
	running  []*http.Server
	status   bool
	errMsg   string
}

func defaultWebDAVConfig() map[string]any {
	return map[string]any{
		"Enable":            false,
		"ListenIP":          "",
		"ListenPort":        float64(18800),
		"Users":             nil,
		"ListenNetwork":     "tcp4",
		"TLSEnable":         false,
		"TLSListenPort":     float64(18800),
		"HTTPEnable":        true,
		"AutoFirewall":      false,
		"TrustHostList":     "",
		"WebDavConfVersion": float64(2),
	}
}

func newWebDAVManager(dataDir string) *webdavManager {
	m := &webdavManager{
		dir:   dataDir,
		path:  filepath.Join(dataDir, "lucky_webdav.lkcf"),
		conf:  defaultWebDAVConfig(),
		logs:  []webdavLogEntry{},
	}
	if b, err := os.ReadFile(m.path); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			var wrap struct {
				WebDavConf map[string]any `json:"WebDavConf"`
			}
			if json.Unmarshal(plain, &wrap) == nil && wrap.WebDavConf != nil {
				m.conf = normalizeWebDAVConf(wrap.WebDavConf)
			}
		}
	}
	m.mu.Lock()
	m.reloadLocked()
	m.mu.Unlock()
	return m
}

func normalizeWebDAVConf(in map[string]any) map[string]any {
	out := defaultWebDAVConfig()
	for k, v := range in {
		if k == "WebDavConf" {
			continue
		}
		out[k] = v
	}
	if _, ok := out["Users"]; !ok {
		out["Users"] = nil
	}
	return out
}

func (m *webdavManager) logLocked(level, content string) {
	m.logs = append(m.logs, webdavLogEntry{
		LogContent: content, LogTime: time.Now().Format("2006/01/02 15:04:05"),
		ShowTime: false, Level: level,
	})
	if len(m.logs) > 500 {
		m.logs = m.logs[len(m.logs)-500:]
	}
}

func (m *webdavManager) saveLocked() error {
	wrap := map[string]any{
		"WebDavConf": m.conf,
		"securityConfig": map[string]any{"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""},
	}
	b, _ := json.MarshalIndent(wrap, "", "  ")
	return writeLKCFFile(m.path, append(b, '\n'))
}

func webdavNodes(users any) []map[string]any {
	arr, _ := users.([]any)
	out := make([]map[string]any, 0, len(arr))
	for _, u := range arr {
		if mm, ok := u.(map[string]any); ok {
			out = append(out, mm)
		}
	}
	return out
}

func webdavMounts(user map[string]any) []map[string]any {
	arr, _ := user["MountList"].([]any)
	out := []map[string]any{}
	for _, v := range arr {
		if mm, ok := v.(map[string]any); ok {
			out = append(out, mm)
		}
	}
	return out
}

func normalizeWebDAVPrefix(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimRight(p, "/")
}

func validateWebDAVConf(conf map[string]any) error {
	httpEnable := boolField(conf, "HTTPEnable")
	tlsEnable := boolField(conf, "TLSEnable")
	network := stringField(conf, "ListenNetwork")
	if network == "" {
		network = "tcp"
		conf["ListenNetwork"] = network
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return fmt.Errorf("UnsupportedListenNetwork %s", network)
	}
	httpPort := int(numField(conf, "ListenPort", 0))
	tlsPort := int(numField(conf, "TLSListenPort", 0))
	if httpEnable && (httpPort < 1 || httpPort > 65535) {
		return fmt.Errorf("InvalidListenPort")
	}
	if tlsEnable && (tlsPort < 1 || tlsPort > 65535) {
		return fmt.Errorf("InvalidTLSListenPort")
	}
	if httpEnable && tlsEnable && httpPort == tlsPort {
		return fmt.Errorf("PortConflict")
	}
	if ext := stringField(conf, "TrustHostList"); ext != "" {
		for _, line := range strings.Split(ext, "\n") {
			_ = line
		}
	}
	if usersVal, ok := conf["Users"]; ok && usersVal != nil {
		arr, ok := usersVal.([]any)
		if !ok {
			if typed, ok2 := usersVal.([]map[string]any); ok2 {
				arr = make([]any, len(typed))
				for i, v := range typed {
					arr[i] = v
				}
				conf["Users"] = arr
			} else {
				return fmt.Errorf("InvalidUsers")
			}
		}
		seen := map[string]bool{}
		for i, v := range arr {
			u, ok := v.(map[string]any)
			if !ok {
				return fmt.Errorf("InvalidUser")
			}
			uname := strings.TrimSpace(stringField(u, "Username"))
			if uname == "" {
				uname = strings.TrimSpace(stringField(u, "UserName"))
			}
			if uname == "" {
				return fmt.Errorf("UsernameRequired")
			}
			if seen[uname] {
				return fmt.Errorf("UsernameDuplicate %s", uname)
			}
			seen[uname] = true
			if _, has := u["Username"]; !has {
				u["Username"] = uname
			}
			ft := int(numField(u, "FrontType", 0))
			if ft < 0 || ft > 2 {
				return fmt.Errorf("InvalidFrontType")
			}
			if _, has := u["Modify"]; !has {
				u["Modify"] = true
			}
			if ml, ok := u["MountList"]; ok && ml != nil {
				if _, ok := ml.([]any); !ok {
					u["MountList"] = []any{}
				}
			} else {
				u["MountList"] = []any{}
			}
			for _, mv := range u["MountList"].([]any) {
				mm, ok := mv.(map[string]any)
				if !ok {
					return fmt.Errorf("InvalidMount")
				}
				if _, has := mm["Type"]; !has {
					mm["Type"] = "local"
				}
				typ := stringField(mm, "Type")
				if typ == "local" && strings.TrimSpace(stringField(mm, "Param")) == "" {
					return fmt.Errorf("MountPathRequired")
				}
				if _, has := mm["Writable"]; !has {
					mm["Writable"] = true
				}
			}
			arr[i] = u
		}
		conf["Users"] = arr
	}
	return nil
}

func (m *webdavManager) reloadLocked() {
	for _, srv := range m.running {
		if srv != nil {
			_ = srv.Close()
		}
	}
	m.running = nil
	m.status = false
	m.errMsg = ""
	if !boolField(m.conf, "Enable") {
		return
	}
	httpEnable := boolField(m.conf, "HTTPEnable")
	tlsEnable := boolField(m.conf, "TLSEnable")
	if !httpEnable && !tlsEnable {
		m.errMsg = "NoProtocolEnabled"
		return
	}
	network := stringField(m.conf, "ListenNetwork")
	if network == "" {
		network = "tcp"
	}
	ip := strings.TrimSpace(stringField(m.conf, "ListenIP"))
	started := 0
	if httpEnable {
		port := int(numField(m.conf, "ListenPort", 18800))
		addr := net.JoinHostPort(ip, strconv.Itoa(port))
		ln, err := net.Listen(network, addr)
		if err != nil {
			m.errMsg = "HTTP listen failed: " + err.Error()
			m.logLocked("error", m.errMsg)
		} else {
			srv := &http.Server{Handler: http.HandlerFunc(m.serveHTTP)}
			m.running = append(m.running, srv)
			started++
			go func() {
				if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
					m.mu.Lock()
					m.errMsg = "HTTP serve error: " + err.Error()
					m.logLocked("error", m.errMsg)
					m.mu.Unlock()
				}
			}()
			m.logLocked("info", fmt.Sprintf("WebDAV HTTP listening on %s", addr))
		}
	}
	if tlsEnable {
		port := int(numField(m.conf, "TLSListenPort", 18800))
		addr := net.JoinHostPort(ip, strconv.Itoa(port))
		ln, err := net.Listen(network, addr)
		if err != nil {
			if m.errMsg != "" {
				m.errMsg += "; "
			}
			m.errMsg += "HTTPS listen failed: " + err.Error()
			m.logLocked("error", "HTTPS listen failed: "+err.Error())
		} else if cert, err := generateSelfSignedCert(); err != nil {
			_ = ln.Close()
			if m.errMsg != "" {
				m.errMsg += "; "
			}
			m.errMsg += "TLS cert failed: " + err.Error()
			m.logLocked("error", "TLS cert failed: "+err.Error())
		} else {
			tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
			srv := &http.Server{Handler: http.HandlerFunc(m.serveHTTP)}
			m.running = append(m.running, srv)
			started++
			go func() {
				if err := srv.Serve(tlsLn); err != nil && err != http.ErrServerClosed {
					m.mu.Lock()
					m.errMsg = "HTTPS serve error: " + err.Error()
					m.logLocked("error", m.errMsg)
					m.mu.Unlock()
				}
			}()
			m.logLocked("info", fmt.Sprintf("WebDAV HTTPS listening on %s", addr))
		}
	}
	m.status = started > 0
}

func (m *webdavManager) handle(w http.ResponseWriter, r *http.Request, p string) {
	switch p {
	case "/api/webdav/configure":
		if r.Method == http.MethodGet {
			m.mu.Lock()
			conf := cloneMapMap(m.conf)
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"configure": conf, "ret": 0})
			return
		}
		if r.Method == http.MethodPut || r.Method == http.MethodPost {
			body, err := readBodyMap(r)
			if err != nil {
				writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
				return
			}
			if inner, ok := body["configure"].(map[string]any); ok {
				body = inner
			}
			conf := normalizeWebDAVConf(body)
			if err := validateWebDAVConf(conf); err != nil {
				writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
				return
			}
			m.mu.Lock()
			m.conf = conf
			_ = m.saveLocked()
			m.reloadLocked()
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
			return
		}
	case "/api/webdav/status":
		if r.Method == http.MethodGet {
			m.mu.Lock()
			st, em := m.status, m.errMsg
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"errMsg": em, "ret": 0, "status": st})
			return
		}
	case "/api/webdav/logs":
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
			all := append([]webdavLogEntry(nil), m.logs...)
			m.mu.Unlock()
			for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
				all[i], all[j] = all[j], all[i]
			}
			total := len(all)
			start := (page - 1) * pageSize
			if start > total {
				start = total
			}
			end := start + pageSize
			if end > total {
				end = total
			}
			var logs any
			if end > start {
				logs = all[start:end]
			}
			writeJSON(w, 200, map[string]any{"logs": logs, "page": page, "pageSize": pageSize, "ret": 0, "total": total})
			return
		}
	}
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

// ---- WebDAV data plane ----

type webdavUserCtx struct {
	user      map[string]any
	prefix    string
	frontType int
	modify    bool
	mounts    []map[string]any
	multi     bool
}

type webdavMountCtx struct {
	root      string
	name      string
	writable  bool
	isVirtual bool
}

func webdavUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)
	w.WriteHeader(http.StatusUnauthorized)
}

func (m *webdavManager) authenticate(r *http.Request) (map[string]any, bool) {
	user, pass, ok := r.BasicAuth()
	if !ok {
		return nil, false
	}
	m.mu.Lock()
	users := webdavNodes(m.conf["Users"])
	m.mu.Unlock()
	for _, u := range users {
		uname := strings.TrimSpace(stringField(u, "Username"))
		if uname == "" {
			uname = strings.TrimSpace(stringField(u, "UserName"))
		}
		if uname == user && stringField(u, "Password") == pass {
			return u, true
		}
	}
	return nil, false
}

func (m *webdavManager) hostAllowed(r *http.Request) bool {
	m.mu.Lock()
	trust := stringField(m.conf, "TrustHostList")
	m.mu.Unlock()
	if strings.TrimSpace(trust) == "" {
		return true
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	for _, line := range strings.Split(trust, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, ","))
		if line == "" {
			continue
		}
		if strings.EqualFold(line, host) || strings.EqualFold(line, r.Host) {
			return true
		}
	}
	return false
}

func (m *webdavManager) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if !m.hostAllowed(r) {
		http.Error(w, "Forbidden host", http.StatusForbidden)
		return
	}
	u, ok := m.authenticate(r)
	if !ok {
		webdavUnauthorized(w)
		return
	}
	uctx := webdavUserCtx{
		user: u, prefix: normalizeWebDAVPrefix(stringField(u, "Prefix")),
		frontType: int(numField(u, "FrontType", 0)), modify: boolField(u, "Modify"),
	}
	if _, has := u["Modify"]; !has {
		uctx.modify = true
	}
	if uctx.frontType == 1 {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	for _, mm := range webdavMounts(u) {
		if stringField(mm, "Type") == "" || stringField(mm, "Type") == "local" {
			uctx.mounts = append(uctx.mounts, mm)
		}
	}
	uctx.multi = len(uctx.mounts) > 1
	rawPath := r.URL.Path
	if rawPath == "" {
		rawPath = "/"
	}
	if uctx.prefix != "" {
		if rawPath != uctx.prefix && !strings.HasPrefix(rawPath, uctx.prefix+"/") {
			http.NotFound(w, r)
			return
		}
		rawPath = strings.TrimPrefix(rawPath, uctx.prefix)
		if rawPath == "" {
			rawPath = "/"
		}
	}
	// decode URL path segments for file system mapping
	if decoded, err := url.PathUnescape(rawPath); err == nil {
		rawPath = decoded
	}
	rel := path.Clean("/" + rawPath)
	if strings.Contains(rel, "\x00") {
		http.Error(w, "Bad path", http.StatusBadRequest)
		return
	}
	mount, mountRel, vpath, ok := resolveWebDAVMount(&uctx, rel)
	if !ok {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	// virtual root / virtual mount directory handling
	if mount == nil || mount.isVirtual {
		m.serveVirtual(w, r, &uctx, rel, mountRel)
		return
	}
	target, ok := safeWebDAVJoin(mount.root, mountRel)
	if !ok {
		http.Error(w, "Bad path", http.StatusForbidden)
		return
	}
	ro := !mount.writable || !uctx.modify
	_ = vpath
	m.dispatch(w, r, &uctx, mount, mountRel, rel, target, ro)
}

func resolveWebDAVMount(u *webdavUserCtx, rel string) (*webdavMountCtx, string, string, bool) {
	if len(u.mounts) == 0 {
		if rel == "/" {
			return &webdavMountCtx{isVirtual: true, name: "/", writable: false}, "/", "/", true
		}
		return nil, "", "", false
	}
	mountName := func(mm map[string]any) string {
		n := strings.Trim(strings.TrimSpace(stringField(mm, "DisplayName")), "/")
		if n == "" {
			p := strings.TrimRight(strings.TrimSpace(stringField(mm, "Param")), "/")
			n = path.Base(strings.ReplaceAll(p, "\\", "/"))
			if n == "." || n == "/" || n == "" {
				n = "mount"
			}
		}
		return n
	}
	mountWritable := func(mm map[string]any) bool {
		w := true
		if v, ok := mm["Writable"]; ok {
			if b, ok2 := v.(bool); ok2 {
				w = b
			}
		}
		return w
	}
	if len(u.mounts) == 1 {
		mm := u.mounts[0]
		root, err := filepath.Abs(strings.TrimSpace(stringField(mm, "Param")))
		if err != nil {
			return nil, "", "", false
		}
		return &webdavMountCtx{root: root, name: mountName(mm), writable: mountWritable(mm)}, strings.TrimPrefix(rel, "/"), rel, true
	}
	// multiple mounts: first path segment selects mount
	trimmed := strings.TrimPrefix(rel, "/")
	if trimmed == "" {
		return &webdavMountCtx{isVirtual: true, name: "/", writable: false}, "/", "/", true
	}
	parts := strings.SplitN(trimmed, "/", 2)
	seg := parts[0]
	rest := ""
	if len(parts) == 2 {
		rest = parts[1]
	}
	for _, mm := range u.mounts {
		if mountName(mm) == seg {
			root, err := filepath.Abs(strings.TrimSpace(stringField(mm, "Param")))
			if err != nil {
				return nil, "", "", false
			}
			return &webdavMountCtx{root: root, name: seg, writable: mountWritable(mm)}, rest, seg + "/" + rest, true
		}
	}
	return nil, "", "", false
}

func safeWebDAVJoin(root, rel string) (string, bool) {
	root = filepath.Clean(root)
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" || rel == "." {
		return root, true
	}
	target := filepath.Join(root, filepath.FromSlash(rel))
	clean := filepath.Clean(target)
	if clean != root && !strings.HasPrefix(clean, root+string(filepath.Separator)) {
		return "", false
	}
	return clean, true
}

func webdavHref(uctx *webdavUserCtx, rel string, isDir bool, virtualName string) string {
	base := uctx.prefix
	if base == "" {
		base = ""
	}
	p := rel
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	// encode path segments
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, s := range segs {
		if s != "" {
			segs[i] = url.PathEscape(s)
		}
	}
	out := base + "/" + strings.Join(segs, "/")
	out = path.Clean(out)
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	if isDir && !strings.HasSuffix(out, "/") {
		out += "/"
	}
	return out
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func webdavETag(fi os.FileInfo) string {
	return fmt.Sprintf(`"%x-%x"`, fi.ModTime().UnixNano(), fi.Size())
}

func webdavLastMod(fi os.FileInfo) string {
	return fi.ModTime().UTC().Format(http.TimeFormat)
}

func webdavModTimeXML(fi os.FileInfo) string {
	return fi.ModTime().UTC().Format(http.TimeFormat)
}

func (m *webdavManager) serveVirtual(w http.ResponseWriter, r *http.Request, uctx *webdavUserCtx, rel, mountRel string) {
	// Virtual root (no mounts or multiple mounts root) / virtual collection.
	switch r.Method {
	case http.MethodOptions:
		w.Header().Set("DAV", "1,2")
		w.Header().Set("Allow", "OPTIONS, GET, HEAD, PROPFIND")
		w.WriteHeader(200)
		return
	case http.MethodGet, http.MethodHead:
		if uctx.frontType == 2 {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if uctx.multi && mountRel != "/" {
			// virtual directory for one of the mounts: allow listing? route is handled below
			m.serveVirtualMount(w, r, uctx, mountRel)
			return
		}
		m.writeHTMLIndex(w, r, uctx, "/", virtualEntries(uctx))
		return
	case "PROPFIND":
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		var b strings.Builder
		b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><D:multistatus xmlns:D="DAV:">`)
		now := time.Now().Format(http.TimeFormat)
		b.WriteString(`<D:response><D:href>` + xmlEscape(webdavHref(uctx, "/", true, "")) + `</D:href><D:propstat><D:prop><D:displayname></D:displayname><D:supportedlock><D:lockentry xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock><D:resourcetype><D:collection xmlns:D="DAV:"/></D:resourcetype><D:getlastmodified>` + now + `</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`)
		depth := strings.ToLower(strings.TrimSpace(r.Header.Get("Depth")))
		if depth == "" || depth == "infinity" || depth == "1" {
			for _, e := range virtualEntries(uctx) {
				href := webdavHref(uctx, "/"+e.name, true, e.name)
				b.WriteString(`<D:response><D:href>` + xmlEscape(href) + `</D:href><D:propstat><D:prop><D:displayname>` + xmlEscape(e.name) + `</D:displayname><D:supportedlock><D:lockentry xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock><D:resourcetype><D:collection xmlns:D="DAV:"/></D:resourcetype><D:getlastmodified>` + now + `</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`)
			}
		}
		b.WriteString(`</D:multistatus>`)
		w.WriteHeader(207)
		_, _ = io.WriteString(w, b.String())
		return
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

type virtualEntry struct { name string }

func virtualEntries(uctx *webdavUserCtx) []virtualEntry {
	out := []virtualEntry{}
	for _, mm := range uctx.mounts {
		n := strings.Trim(strings.TrimSpace(stringField(mm, "DisplayName")), "/")
		if n == "" {
			p := strings.TrimRight(strings.TrimSpace(stringField(mm, "Param")), "/")
			n = path.Base(strings.ReplaceAll(p, "\\", "/"))
			if n == "." || n == "/" || n == "" {
				n = "mount"
			}
		}
		out = append(out, virtualEntry{name: n})
	}
	return out
}

func (m *webdavManager) serveVirtualMount(w http.ResponseWriter, r *http.Request, uctx *webdavUserCtx, mountName string) {
	target := strings.Trim(mountName, "/")
	var mm map[string]any
	for _, cand := range uctx.mounts {
		n := strings.Trim(strings.TrimSpace(stringField(cand, "DisplayName")), "/")
		if n == "" {
			p := strings.TrimRight(strings.TrimSpace(stringField(cand, "Param")), "/")
			n = path.Base(strings.ReplaceAll(p, "\\", "/"))
		}
		if n == target {
			mm = cand
			break
		}
	}
	if mm == nil {
		http.NotFound(w, r)
		return
	}
	root, _ := filepath.Abs(strings.TrimSpace(stringField(mm, "Param")))
	writable := true
	if v, ok := mm["Writable"].(bool); ok {
		writable = v
	}
	ro := !writable || !uctx.modify
	m.dispatch(w, r, uctx, &webdavMountCtx{root: root, name: target, writable: writable}, "", "/"+target, root, ro)
}

func (m *webdavManager) writeHTMLIndex(w http.ResponseWriter, r *http.Request, uctx *webdavUserCtx, href string, entries []virtualEntry) {
	var b strings.Builder
	title := "文件服务 (" + href + ")"
	b.WriteString("<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>" + xmlEscape(title) + "</title></head><body><h1>" + xmlEscape(title) + "</h1><ul>")
	for _, e := range entries {
		b.WriteString(`<li><a href="` + xmlEscape(path.Join(href, e.name)+"/") + `">` + xmlEscape(e.name) + `</a></li>`)
	}
	b.WriteString("</ul></body></html>")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(200)
	_, _ = io.WriteString(w, b.String())
}

func (m *webdavManager) dispatch(w http.ResponseWriter, r *http.Request, uctx *webdavUserCtx, mount *webdavMountCtx, mountRel, rel, target string, ro bool) {
	switch r.Method {
	case http.MethodOptions:
		w.Header().Set("DAV", "1,2")
		w.Header().Set("MS-Author-Via", "DAV")
		w.Header().Set("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH, LOCK, UNLOCK")
		w.WriteHeader(200)
		return
	case "PROPFIND":
		m.handlePropfind(w, r, uctx, mount, mountRel, target)
		return
	case http.MethodGet, http.MethodHead:
		m.handleGet(w, r, uctx, rel, target)
		return
	case http.MethodPut:
		if ro {
			http.Error(w, "Read only", http.StatusForbidden)
			return
		}
		m.handlePut(w, r, uctx, rel, target)
		return
	case http.MethodDelete:
		if ro {
			http.Error(w, "Read only", http.StatusForbidden)
			return
		}
		m.handleDelete(w, r, target)
		return
	case "MKCOL":
		if ro {
			http.Error(w, "Read only", http.StatusForbidden)
			return
		}
		m.handleMkcol(w, r, target)
		return
	case "MOVE", "COPY":
		if ro && r.Method == "MOVE" {
			http.Error(w, "Read only", http.StatusForbidden)
			return
		}
		m.handleMoveCopy(w, r, uctx, mount, rel, target, r.Method == "MOVE", ro)
		return
	case "PROPPATCH":
		if ro {
			http.Error(w, "Read only", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(207)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>`+xmlEscape(webdavHref(uctx, rel, false, ""))+`</D:href><D:propstat><D:prop/><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`)
		return
	case "LOCK":
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Lock-Token", `<opaquelocktoken:lucky-rs-lock-1>`)
		w.WriteHeader(200)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>infinity</D:depth><D:timeout>Second-3600</D:timeout><D:locktoken><D:href>opaquelocktoken:lucky-rs-lock-1</D:href></D:locktoken></D:activelock></D:lockdiscovery></D:prop>`)
		return
	case "UNLOCK":
		w.WriteHeader(204)
		return
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (m *webdavManager) handlePropfind(w http.ResponseWriter, r *http.Request, uctx *webdavUserCtx, mount *webdavMountCtx, mountRel, target string) {
	fi, err := os.Stat(target)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if mountRel == "/" || mountRel == "" {
		// mount root target already root dir
	}
	depth := strings.ToLower(strings.TrimSpace(r.Header.Get("Depth")))
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><D:multistatus xmlns:D="DAV:">`)
	writePropResponse := func(href, name string, fi os.FileInfo, isDir bool) {
		b.WriteString(`<D:response><D:href>` + xmlEscape(href) + `</D:href><D:propstat><D:prop><D:displayname>` + xmlEscape(name) + `</D:displayname><D:supportedlock><D:lockentry xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>`)
		if isDir {
			b.WriteString(`<D:resourcetype><D:collection xmlns:D="DAV:"/></D:resourcetype><D:getlastmodified>` + webdavModTimeXML(fi) + `</D:getlastmodified>`)
		} else {
			b.WriteString(`<D:resourcetype/><D:getcontentlength>` + strconv.FormatInt(fi.Size(), 10) + `</D:getcontentlength><D:getcontenttype>` + xmlEscape(webdavContentType(name)) + `</D:getcontenttype><D:getlastmodified>` + webdavModTimeXML(fi) + `</D:getlastmodified><D:getetag>` + xmlEscape(webdavETag(fi)) + `</D:getetag>`)
		}
		b.WriteString(`<D:getlastmodified>` + webdavModTimeXML(fi) + `</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`)
	}
	// href for current target
	curHref := webdavHref(uctx, "/"+strings.TrimPrefix(mountRel, "/"), fi.IsDir(), "")
	if mountRel == "" || mountRel == "/" || mountRel == "." {
		curHref = webdavHref(uctx, "/", true, "")
		if mount != nil && mount.name != "/" && uctx.multi {
			// mount collection href should include mount name
			curHref = webdavHref(uctx, "/"+mount.name, true, "")
		}
	} else if uctx.multi && mount != nil && mount.name != "/" {
		curHref = webdavHref(uctx, "/"+mount.name+"/"+strings.TrimPrefix(mountRel, "/"), fi.IsDir(), "")
	}
	writePropResponse(curHref, fi.Name(), fi, fi.IsDir())
	if fi.IsDir() && (depth == "" || depth == "1" || depth == "infinity" || depth == "1, noroot") {
		entries, _ := os.ReadDir(target)
		for _, e := range entries {
			info, err := e.Info()
			if err != nil {
				continue
			}
			childRel := e.Name()
			if mountRel != "" && mountRel != "/" && mountRel != "." {
				childRel = path.Join(strings.TrimPrefix(mountRel, "/"), e.Name())
			}
			var href string
			if uctx.multi && mount != nil && mount.name != "/" {
				href = webdavHref(uctx, "/"+mount.name+"/"+childRel, e.IsDir(), "")
			} else {
				href = webdavHref(uctx, "/"+childRel, e.IsDir(), "")
			}
			writePropResponse(href, e.Name(), info, e.IsDir())
		}
	}
	b.WriteString(`</D:multistatus>`)
	w.WriteHeader(207)
	_, _ = io.WriteString(w, b.String())
}

func webdavContentType(name string) string {
	if ct := mime.TypeByExtension(strings.ToLower(filepath.Ext(name))); ct != "" {
		return ct
	}
	return "application/octet-stream"
}

func (m *webdavManager) handleGet(w http.ResponseWriter, r *http.Request, uctx *webdavUserCtx, rel, target string) {
	fi, err := os.Stat(target)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if fi.IsDir() {
		if uctx.frontType == 2 {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		entries, _ := os.ReadDir(target)
		href := rel
		if !strings.HasSuffix(href, "/") {
			href += "/"
		}
		var b strings.Builder
		b.WriteString("<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>文件服务 (" + xmlEscape(href) + ")</title></head><body><h1>文件服务 (" + xmlEscape(href) + ")</h1><ul>")
		if rel != "/" && rel != "" {
			b.WriteString(`<li><a href="../">../</a></li>`)
		}
		for _, e := range entries {
			name := e.Name()
			info, _ := e.Info()
			disp := name
			if e.IsDir() {
				disp += "/"
			} else if info != nil {
				disp += " (" + strconv.FormatInt(info.Size(), 10) + " bytes)"
			}
			link := url.PathEscape(name)
			if e.IsDir() {
				link += "/"
			}
			b.WriteString(`<li><a href="` + link + `">` + xmlEscape(disp) + `</a></li>`)
		}
		b.WriteString("</ul></body></html>")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, b.String())
		}
		return
	}
	f, err := os.Open(target)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", webdavContentType(target))
	w.Header().Set("Last-Modified", webdavLastMod(fi))
	w.Header().Set("ETag", webdavETag(fi))
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Security-Policy", "sandbox")
	// single range support
	if rg := r.Header.Get("Range"); strings.HasPrefix(rg, "bytes=") && !strings.Contains(rg, ",") {
		spec := strings.TrimPrefix(rg, "bytes=")
		parts := strings.SplitN(spec, "-", 2)
		if len(parts) == 2 {
			start, end := int64(0), fi.Size()-1
			if parts[0] != "" {
				start, _ = strconv.ParseInt(parts[0], 10, 64)
			}
			if parts[1] != "" {
				end, _ = strconv.ParseInt(parts[1], 10, 64)
			}
			if start < 0 {
				start = 0
			}
			if end >= fi.Size() {
				end = fi.Size() - 1
			}
			if start <= end && start < fi.Size() {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, fi.Size()))
				w.Header().Set("Content-Length", strconv.FormatInt(end-start+1, 10))
				w.WriteHeader(206)
				if r.Method != http.MethodHead {
					_, _ = f.Seek(start, io.SeekStart)
					_, _ = io.CopyN(w, f, end-start+1)
				}
				return
			}
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", fi.Size()))
			w.WriteHeader(416)
			return
		}
	}
	w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	w.WriteHeader(200)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, f)
	}
}

func (m *webdavManager) handlePut(w http.ResponseWriter, r *http.Request, uctx *webdavUserCtx, rel, target string) {
	if fi, err := os.Stat(target); err == nil && fi.IsDir() {
		http.Error(w, "Conflict", http.StatusConflict)
		return
	}
	parent := filepath.Dir(target)
	if st, err := os.Stat(parent); err != nil || !st.IsDir() {
		http.Error(w, "Conflict", http.StatusConflict)
		return
	}
	_, statErr := os.Stat(target)
	existed := statErr == nil
	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	_, cpErr := io.Copy(f, r.Body)
	_ = f.Close()
	if cpErr != nil {
		http.Error(w, "Write failed", http.StatusInternalServerError)
		return
	}
	m.mu.Lock()
	m.logLocked("info", fmt.Sprintf("%s PUT %s", stringField(uctx.user, "Username"), rel))
	m.mu.Unlock()
	if existed {
		w.WriteHeader(204)
	} else {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(201)
		_, _ = io.WriteString(w, "Created")
	}
}

func (m *webdavManager) handleDelete(w http.ResponseWriter, r *http.Request, target string) {
	if _, err := os.Stat(target); err != nil {
		http.NotFound(w, r)
		return
	}
	if err := os.RemoveAll(target); err != nil {
		http.Error(w, "Delete failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(204)
}

func (m *webdavManager) handleMkcol(w http.ResponseWriter, r *http.Request, target string) {
	if _, err := os.Stat(target); err == nil {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if st, err := os.Stat(filepath.Dir(target)); err != nil || !st.IsDir() {
		http.Error(w, "Conflict", http.StatusConflict)
		return
	}
	if err := os.Mkdir(target, 0o755); err != nil {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(201)
	_, _ = io.WriteString(w, "Created")
}

func (m *webdavManager) handleMoveCopy(w http.ResponseWriter, r *http.Request, uctx *webdavUserCtx, mount *webdavMountCtx, rel, target string, isMove, ro bool) {
	dest := r.Header.Get("Destination")
	if dest == "" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	du, err := url.Parse(dest)
	if err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	dp := du.Path
	if decoded, e := url.PathUnescape(dp); e == nil {
		dp = decoded
	}
	if uctx.prefix != "" {
		if dp != uctx.prefix && !strings.HasPrefix(dp, uctx.prefix+"/") {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		dp = strings.TrimPrefix(dp, uctx.prefix)
	}
	if uctx.multi && mount != nil && mount.name != "/" {
		mname := "/" + mount.name
		if dp != mname && !strings.HasPrefix(dp, mname+"/") {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		dp = strings.TrimPrefix(dp, mname)
	}
	destRel := strings.TrimPrefix(path.Clean("/"+dp), "/")
	destTarget, ok := safeWebDAVJoin(mount.root, destRel)
	if !ok || destTarget == mount.root {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if _, err := os.Stat(target); err != nil {
		http.NotFound(w, r)
		return
	}
	if _, err := os.Stat(destTarget); err == nil {
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("Overwrite")), "F") {
			http.Error(w, "Precondition Failed", http.StatusPreconditionFailed)
			return
		}
		_ = os.RemoveAll(destTarget)
	}
	if st, err := os.Stat(filepath.Dir(destTarget)); err != nil || !st.IsDir() {
		http.Error(w, "Conflict", http.StatusConflict)
		return
	}
	if isMove {
		if ro {
			http.Error(w, "Read only", http.StatusForbidden)
			return
		}
		if err := os.Rename(target, destTarget); err != nil {
			http.Error(w, "Move failed", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(201)
		return
	}
	if err := copyWebDAVPath(target, destTarget); err != nil {
		http.Error(w, "Copy failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(201)
	_, _ = io.WriteString(w, "Created")
}

func copyWebDAVPath(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, info.Mode().Perm()); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyWebDAVPath(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

// ensure context import used for future graceful shutdown hooks
var _ = context.Background
