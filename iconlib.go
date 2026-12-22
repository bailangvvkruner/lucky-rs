package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type iconLogEntry struct {
	LogContent string `json:"LogContent"`
	LogTime    string `json:"LogTime"`
	ShowTime   bool   `json:"ShowTime"`
	Level      string `json:"Level"`
}

type iconManager struct {
	mu      sync.Mutex
	dir     string
	path    string
	sources []map[string]any
	logs    []iconLogEntry
	client  *http.Client
}

func newIconManager(dataDir string) *iconManager {
	m := &iconManager{
		dir:    dataDir,
		path:   filepath.Join(dataDir, "lucky_iconlib.lkcf"),
		client: &http.Client{Timeout: 12 * time.Second},
	}
	if b, err := embeddedData.ReadFile("data/iconlib_config.json"); err == nil {
		var conf map[string]any
		if json.Unmarshal(b, &conf) == nil {
			if arr, ok := conf["Sources"].([]any); ok {
				for _, v := range arr {
					if mm, ok := v.(map[string]any); ok {
						m.sources = append(m.sources, normalizeIconSource(mm))
					}
				}
			}
		}
	}
	if b, err := os.ReadFile(m.path); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			var conf map[string]any
			if json.Unmarshal(plain, &conf) == nil {
				if arr, ok := conf["Sources"].([]any); ok {
					m.sources = nil
					for _, v := range arr {
						if mm, ok := v.(map[string]any); ok {
							m.sources = append(m.sources, normalizeIconSource(mm))
						}
					}
				}
			}
		}
	}
	if len(m.sources) == 0 {
		m.sources = []map[string]any{{
			"Alias": "default_http", "Type": "http", "Path": "https://icons.666666.host/",
			"RcloneKey": "", "RcloneRoot": "", "StoreKey": "", "StoreRoot": "",
			"Enable": true, "Description": "Default HTTP Icon Source",
		}}
	}
	return m
}

func normalizeIconSource(in map[string]any) map[string]any {
	out := cloneMapMap(in)
	for k, def := range map[string]any{
		"Alias": "", "Type": "http", "Path": "", "RcloneKey": "", "RcloneRoot": "",
		"StoreKey": "", "StoreRoot": "", "Enable": true, "Description": "",
	} {
		if _, ok := out[k]; !ok {
			out[k] = def
		}
	}
	return out
}

func (m *iconManager) logf(level, content string) {
	m.logs = append(m.logs, iconLogEntry{
		LogContent: content, LogTime: time.Now().Format("2006/01/02 15:04:05"),
		ShowTime: false, Level: level,
	})
	if len(m.logs) > 500 {
		m.logs = m.logs[len(m.logs)-500:]
	}
}

func (m *iconManager) saveLocked() error {
	conf := map[string]any{
		"Sources": m.sources,
		"securityConfig": map[string]any{"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""},
	}
	b, _ := json.MarshalIndent(conf, "", "  ")
	return writeLKCFFile(m.path, append(b, '\n'))
}

func (m *iconManager) findSourceLocked(alias string) (int, map[string]any) {
	for i, s := range m.sources {
		if stringField(s, "Alias") == alias {
			return i, s
		}
	}
	return -1, nil
}

type iconItem struct {
	Name           string `json:"Name"`
	RelativePath   string `json:"RelativePath"`
	SourceAlias    string `json:"SourceAlias"`
	Folder         string `json:"Folder"`
	Extension      string `json:"Extension"`
	Size           int64  `json:"Size"`
	IsDir          bool   `json:"IsDir"`
	MatchesKeyword bool   `json:"matchesKeyword"`
}

func (m *iconManager) handle(w http.ResponseWriter, r *http.Request, p string) {
	switch {
	case p == "/api/iconlib/sources" && r.Method == http.MethodGet:
		m.mu.Lock()
		src := cloneAnySlice(m.sources)
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0, "sources": src})
		return
	case p == "/api/iconlib/sources" && (r.Method == http.MethodPost || r.Method == http.MethodPut):
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "无效的配置数据", "ret": 1})
			return
		}
		alias := strings.TrimSpace(stringField(body, "Alias"))
		if alias == "" {
			writeJSON(w, 200, map[string]any{"msg": "AliasRequired", "ret": 1})
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		i, _ := m.findSourceLocked(alias)
		src := normalizeIconSource(body)
		if r.Method == http.MethodPost {
			if i >= 0 {
				writeJSON(w, 200, map[string]any{"msg": "IconSourceAliasExists", "ret": 1})
				return
			}
			m.sources = append(m.sources, src)
		} else {
			if i < 0 {
				writeJSON(w, 200, map[string]any{"msg": "IconSourceNotFound", "ret": 1})
				return
			}
			m.sources[i] = src
		}
		_ = m.saveLocked()
		m.logf("info", "IconSourceSaved "+alias)
		writeJSON(w, 200, map[string]any{"ret": 0})
		return
	case strings.HasPrefix(p, "/api/iconlib/sources/"):
		rest := strings.TrimPrefix(p, "/api/iconlib/sources/")
		if strings.HasSuffix(rest, "/enable/true") || strings.HasSuffix(rest, "/enable/false") {
			if r.Method != http.MethodGet && r.Method != http.MethodPut && r.Method != http.MethodPost {
				writePlain(w, http.StatusNotFound, "Are you ok？")
				return
			}
			parts := strings.Split(rest, "/")
			if len(parts) != 3 || parts[1] != "enable" {
				writePlain(w, http.StatusNotFound, "Are you ok？")
				return
			}
			alias, _ := url.PathUnescape(parts[0])
			enabled := parts[2] == "true"
			m.mu.Lock()
			i, _ := m.findSourceLocked(alias)
			if i < 0 {
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"msg": "IconSourceNotFound", "ret": 1})
				return
			}
			m.sources[i]["Enable"] = enabled
			_ = m.saveLocked()
			m.logf("info", fmt.Sprintf("IconSourceEnable %s=%v", alias, enabled))
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
			return
		}
		if r.Method == http.MethodDelete {
			alias, _ := url.PathUnescape(strings.TrimSuffix(rest, "/"))
			m.mu.Lock()
			i, _ := m.findSourceLocked(alias)
			if i < 0 {
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"msg": "IconSourceNotFound", "ret": 1})
				return
			}
			if alias == "default_http" {
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"msg": "DefaultSourceCannotDelete", "ret": 1})
				return
			}
			m.sources = append(m.sources[:i], m.sources[i+1:]...)
			_ = m.saveLocked()
			m.logf("info", "IconSourceDeleted "+alias)
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"ret": 0})
			return
		}
	case p == "/api/iconlib/browse" && r.Method == http.MethodGet:
		m.handleBrowse(w, r)
		return
	case p == "/api/iconlib/icon" && r.Method == http.MethodGet:
		m.handleIcon(w, r)
		return
	case p == "/api/iconlib/logs" && r.Method == http.MethodGet:
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		pageSize, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
		if pageSize < 1 {
			pageSize = 10
		}
		m.mu.Lock()
		all := append([]iconLogEntry(nil), m.logs...)
		m.mu.Unlock()
		// newest first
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
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

func splitIconBrowsePath(p string) (alias, rel string) {
	p = strings.TrimSpace(p)
	p = strings.Trim(p, "/")
	if p == "" {
		return "", ""
	}
	parts := strings.SplitN(p, "/", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return parts[0], ""
}

var hrefRe = regexp.MustCompile(`(?i)href\s*=\s*["']([^"']+)["']`)

func (m *iconManager) handleBrowse(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rawPath := q.Get("path")
	source := q.Get("source")
	if source == "" && rawPath != "" {
		source, rawPath = splitIconBrowsePath(rawPath)
		// When frontend passes source explicitly, rawPath is already relative.
	}
	if source == "" {
		writeJSON(w, 200, map[string]any{"msg": "IconSourceNotFound", "ret": 1})
		return
	}
	sub := strings.Trim(strings.TrimSpace(rawPath), "/")
	keyword := strings.ToLower(strings.TrimSpace(q.Get("keyword")))
	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(q.Get("pageSize"))
	if pageSize < 1 {
		pageSize = 50
	}
	m.mu.Lock()
	_, src := m.findSourceLocked(source)
	if src == nil {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "IconSourceNotFound", "ret": 1})
		return
	}
	src = cloneMapMap(src)
	m.mu.Unlock()
	if !boolField(src, "Enable") {
		writeJSON(w, 200, map[string]any{"msg": "IconSourceDisabled", "ret": 1})
		return
	}
	items, err := m.browseSource(src, sub, keyword)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, 200, map[string]any{"msg": "PathNotFound", "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].IsDir != items[j].IsDir {
			return items[i].IsDir
		}
		return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
	})
	if keyword != "" {
		filtered := items[:0]
		for _, it := range items {
			if strings.Contains(strings.ToLower(it.Name), keyword) || strings.Contains(strings.ToLower(it.RelativePath), keyword) {
				it.MatchesKeyword = true
				filtered = append(filtered, it)
			}
		}
		items = filtered
	}
	total := len(items)
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	pageItems := items[start:end]
	if pageItems == nil {
		pageItems = []iconItem{}
	}
	writeJSON(w, 200, map[string]any{
		"hasMore": end < total, "items": pageItems, "page": page, "pageSize": pageSize,
		"ret": 0, "total": total,
	})
}

func (m *iconManager) browseSource(src map[string]any, sub, keyword string) ([]iconItem, error) {
	alias := stringField(src, "Alias")
	typ := strings.ToLower(stringField(src, "Type"))
	base := strings.TrimSpace(stringField(src, "Path"))
	switch typ {
	case "local", "file", "directory":
		root, err := filepath.Abs(base)
		if err != nil {
			return nil, err
		}
		target := filepath.Join(root, filepath.FromSlash(sub))
		if target != root && !strings.HasPrefix(target, root+string(filepath.Separator)) {
			return nil, fmt.Errorf("invalid path")
		}
		entries, err := os.ReadDir(target)
		if err != nil {
			return nil, err
		}
		out := make([]iconItem, 0, len(entries))
		for _, e := range entries {
			info, _ := e.Info()
			size := int64(0)
			if info != nil {
				size = info.Size()
			}
			rel := path.Join(alias, sub, e.Name())
			if sub == "" {
				rel = path.Join(alias, e.Name())
			}
			ext := ""
			if !e.IsDir() {
				ext = strings.TrimPrefix(filepath.Ext(e.Name()), ".")
			}
			out = append(out, iconItem{
				Name: e.Name(), RelativePath: rel, SourceAlias: alias, Folder: sub,
				Extension: ext, Size: size, IsDir: e.IsDir(), MatchesKeyword: true,
			})
		}
		return out, nil
	case "http", "https", "webdav":
		baseURL := base
		if !strings.HasSuffix(baseURL, "/") {
			baseURL += "/"
		}
		u := baseURL
		if sub != "" {
			parts := strings.Split(sub, "/")
			for i := range parts {
				parts[i] = url.PathEscape(parts[i])
			}
			u += strings.Join(parts, "/") + "/"
		}
		resp, err := m.client.Get(u)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			return nil, fmt.Errorf("upstream status %d", resp.StatusCode)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		// JSON listing: array of names or objects with name/path/size/isDir.
		if strings.Contains(ct, "json") || strings.HasPrefix(strings.TrimSpace(string(body)), "[") {
			var arr []any
			if json.Unmarshal(body, &arr) == nil {
				out := []iconItem{}
				for _, v := range arr {
					switch x := v.(type) {
					case string:
						if x == "" || x == "." || x == ".." || strings.Contains(x, "/") {
							continue
						}
						out = append(out, iconItem{
							Name: x, RelativePath: path.Join(alias, sub, x), SourceAlias: alias,
							Folder: sub, Extension: strings.TrimPrefix(path.Ext(x), "."), MatchesKeyword: true,
						})
					case map[string]any:
						name := stringField(x, "name")
						if name == "" {
							name = stringField(x, "Name")
						}
						if name == "" {
							continue
						}
						isDir := boolField(x, "isDir")
						if _, ok := x["IsDir"]; ok {
							isDir = boolField(x, "IsDir")
						}
						out = append(out, iconItem{
							Name: name, RelativePath: path.Join(alias, sub, name), SourceAlias: alias,
							Folder: sub, Extension: strings.TrimPrefix(path.Ext(name), "."),
							Size: int64(numField(x, "size", numField(x, "Size", 0))), IsDir: isDir, MatchesKeyword: true,
						})
					}
				}
				return out, nil
			}
		}
		// HTML directory listing: parse anchors.
		out := []iconItem{}
		seen := map[string]bool{}
		for _, match := range hrefRe.FindAllStringSubmatch(string(body), -1) {
			href := strings.TrimSpace(match[1])
			if href == "" || strings.HasPrefix(href, "#") || strings.HasPrefix(href, "javascript:") ||
				strings.HasPrefix(href, "http://") || strings.HasPrefix(href, "https://") ||
				strings.HasPrefix(href, "?") || strings.HasPrefix(href, "/") || href == "../" || href == ".." {
				continue
			}
			href, _ = url.QueryUnescape(href)
			isDir := strings.HasSuffix(href, "/")
			name := strings.TrimSuffix(href, "/")
			if name == "" || name == "." || name == ".." || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, iconItem{
				Name: name, RelativePath: path.Join(alias, sub, name), SourceAlias: alias,
				Folder: sub, Extension: strings.TrimPrefix(path.Ext(name), "."), IsDir: isDir, MatchesKeyword: true,
			})
		}
		if len(out) == 0 {
			// Fallback: treat response as a single file item when URL names a file.
			if base, ok := path.Base(sub), sub != ""; ok && base != "." && base != "/" && base != "" {
				out = append(out, iconItem{
					Name: base, RelativePath: path.Join(alias, sub), SourceAlias: alias,
					Folder: path.Dir(sub), Extension: strings.TrimPrefix(path.Ext(base), "."), MatchesKeyword: true,
				})
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("IconSourceTypeUnsupported")
	}
}

func iconContentType(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".webp":
		return "image/webp"
	case ".gif":
		return "image/gif"
	case ".ico":
		return "image/x-icon"
	case ".json":
		return "application/json"
	case ".css":
		return "text/css"
	case ".js":
		return "application/javascript"
	default:
		return "application/octet-stream"
	}
}

func (m *iconManager) handleIcon(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	full := strings.TrimSpace(q.Get("path"))
	if full == "" {
		writeJSON(w, 400, map[string]any{"msg": "PathRequired", "ret": 1})
		return
	}
	alias, rel := splitIconBrowsePath(full)
	if src := q.Get("source"); src != "" {
		alias = src
		rel = strings.TrimPrefix(full, alias+"/")
	}
	if alias == "" || rel == "" {
		writeJSON(w, 400, map[string]any{"msg": "PathRequired", "ret": 1})
		return
	}
	m.mu.Lock()
	_, src := m.findSourceLocked(alias)
	if src == nil {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "IconSourceNotFound", "ret": 1})
		return
	}
	src = cloneMapMap(src)
	m.mu.Unlock()
	if !boolField(src, "Enable") {
		writeJSON(w, 200, map[string]any{"msg": "IconSourceDisabled", "ret": 1})
		return
	}
	typ := strings.ToLower(stringField(src, "Type"))
	base := strings.TrimSpace(stringField(src, "Path"))
	var data []byte
	var err error
	switch typ {
	case "local", "file", "directory":
		root, e := filepath.Abs(base)
		if e != nil {
			err = e
			break
		}
		target := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(rel, "/")))
		if target != root && !strings.HasPrefix(target, root+string(filepath.Separator)) {
			err = fmt.Errorf("invalid path")
			break
		}
		data, err = os.ReadFile(target)
	case "http", "https", "webdav":
		u := base
		if !strings.HasSuffix(u, "/") {
			u += "/"
		}
		parts := strings.Split(strings.TrimPrefix(rel, "/"), "/")
		for i := range parts {
			parts[i] = url.PathEscape(parts[i])
		}
		u += strings.Join(parts, "/")
		req, e := http.NewRequestWithContext(r.Context(), http.MethodGet, u, nil)
		if e != nil {
			err = e
			break
		}
		resp, e := m.client.Do(req)
		if e != nil {
			err = e
			break
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			err = fmt.Errorf("upstream status %d", resp.StatusCode)
			break
		}
		data, err = io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	default:
		err = fmt.Errorf("IconSourceTypeUnsupported")
	}
	if err != nil {
		m.mu.Lock()
		m.logf("error", fmt.Sprintf("IconFetchFailed %s: %v", full, err))
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	m.mu.Lock()
	m.logf("info", "IconFetched "+full)
	m.mu.Unlock()
	w.Header().Set("Content-Type", iconContentType(rel))
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(200)
	_, _ = w.Write(data)
}
