package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ---------------- tar helpers (ustar compatible, matching Rust output) ----------------

func dockerTarOctal(field []byte, value uint64) {
	s := fmt.Sprintf("%0*o", len(field)-1, value) + "\x00"
	for i := range field {
		field[i] = 0
	}
	src := []byte(s)
	if len(src) > len(field) {
		src = src[len(src)-len(field):]
	}
	copy(field[len(field)-len(src):], src)
}

func dockerTarHeader(name string, size int, mode uint32, typeflag byte) []byte {
	h := make([]byte, 512)
	n := len(name)
	if n > 100 {
		n = 100
	}
	copy(h[0:n], name[:n])
	dockerTarOctal(h[100:108], uint64(mode))
	dockerTarOctal(h[108:116], 0)
	dockerTarOctal(h[116:124], 0)
	dockerTarOctal(h[124:136], uint64(size))
	dockerTarOctal(h[136:148], uint64(time.Now().Unix()))
	for i := 148; i < 156; i++ {
		h[i] = ' '
	}
	h[156] = typeflag
	copy(h[257:263], "ustar\x00")
	copy(h[263:265], "00")
	var sum uint32
	for _, b := range h {
		sum += uint32(b)
	}
	copy(h[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return h
}

type dockerTarFile struct {
	name string
	data []byte
}

func dockerTarBuild(files []dockerTarFile) []byte {
	var out bytes.Buffer
	for _, f := range files {
		out.Write(dockerTarHeader(f.name, len(f.data), 0o644, '0'))
		out.Write(f.data)
		if rem := len(f.data) % 512; rem != 0 {
			out.Write(make([]byte, 512-rem))
		}
	}
	out.Write(make([]byte, 1024))
	return out.Bytes()
}

func dockerTarSingleFile(name string, data []byte) []byte {
	return dockerTarBuild([]dockerTarFile{{name: name, data: data}})
}

func dockerTarFieldStr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return strings.TrimSpace(string(b))
}

func dockerTarOctalVal(s string) int {
	s = strings.TrimSpace(strings.Trim(s, "\x00"))
	if s == "" {
		return 0
	}
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '7' {
			break
		}
		n = n*8 + int(c-'0')
	}
	return n
}

type dockerTarEntry struct {
	name     string
	typeflag byte
	size     int
	data     []byte
	link     string
	mode     uint32
	mtime    int64
}

func dockerTarParse(b []byte) []dockerTarEntry {
	var out []dockerTarEntry
	i := 0
	for i+512 <= len(b) {
		h := b[i : i+512]
		allZero := true
		for _, c := range h {
			if c != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			break
		}
		name := dockerTarFieldStr(h[0:100])
		prefix := dockerTarFieldStr(h[345:500])
		if prefix != "" {
			name = prefix + "/" + name
		}
		size := dockerTarOctalVal(dockerTarFieldStr(h[124:136]))
		mode := uint32(dockerTarOctalVal(dockerTarFieldStr(h[100:108])))
		mtime := int64(dockerTarOctalVal(dockerTarFieldStr(h[136:148])))
		typeflag := h[156]
		link := strings.TrimSpace(dockerTarFieldStr(h[157:257]))
		dataStart := i + 512
		dataEnd := dataStart + size
		if dataEnd > len(b) {
			dataEnd = len(b)
		}
		var data []byte
		if size > 0 && dataStart <= len(b) {
			data = append([]byte(nil), b[dataStart:dataEnd]...)
		}
		out = append(out, dockerTarEntry{name: name, typeflag: typeflag, size: size, data: data, link: link, mode: mode, mtime: mtime})
		i = dataStart + ((size + 511) / 512) * 512
	}
	return out
}

func dockerTarExtractFile(b []byte, wantedName string) ([]byte, bool) {
	wanted := strings.Trim(strings.TrimPrefix(wantedName, "./"), "/")
	for _, e := range dockerTarParse(b) {
		name := strings.Trim(strings.TrimPrefix(e.name, "./"), "/")
		if (e.typeflag == '0' || e.typeflag == 0) && (name == wanted || strings.HasSuffix(name, "/"+wanted)) {
			return e.data, true
		}
	}
	return nil, false
}

func dockerTarExtractAll(b []byte) []dockerTarFile {
	var out []dockerTarFile
	for _, e := range dockerTarParse(b) {
		if e.typeflag != '0' && e.typeflag != 0 {
			continue
		}
		clean := strings.Trim(strings.TrimPrefix(e.name, "./"), "/")
		if clean == "" {
			continue
		}
		bad := false
		for _, seg := range strings.Split(clean, "/") {
			if seg == ".." || seg == "" {
				bad = true
				break
			}
		}
		if bad {
			continue
		}
		out = append(out, dockerTarFile{name: clean, data: e.data})
	}
	return out
}

func dockerTarEntriesList(b []byte, base string) []any {
	out := make([]any, 0)
	baseTrim := strings.Trim(base, "/")
	for _, e := range dockerTarParse(b) {
		name := e.name
		clean := strings.Trim(strings.TrimPrefix(name, "./"), "/")
		rel := clean
		if baseTrim != "" && strings.HasPrefix(clean, baseTrim) {
			rel = strings.TrimPrefix(strings.TrimPrefix(clean, baseTrim), "/")
		}
		if rel == "" {
			continue
		}
		kind := "file"
		switch e.typeflag {
		case '5':
			kind = "directory"
		case '2':
			kind = "symlink"
		case '1':
			kind = "hardlink"
		}
		out = append(out, map[string]any{
			"name":  rel,
			"path":  "/" + rel,
			"type":  kind,
			"size":  e.size,
			"mode":  fmt.Sprintf("%o", e.mode),
			"mtime": e.mtime,
			"link":  e.link,
		})
	}
	return out
}

// ---------------- exec / path helpers ----------------

func dockerShQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func dockerPathParent(path string) string {
	p := strings.TrimRight(path, "/")
	if p == "" {
		return "/"
	}
	i := strings.LastIndexByte(p, '/')
	if i < 0 || i == 0 {
		return "/"
	}
	return p[:i]
}

func dockerPathBasename(path string) string {
	p := strings.TrimRight(path, "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func dockerNormalizeContainerPath(path string) (string, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		return "/", nil
	}
	var parts []string
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(parts) == 0 {
				return "", fmt.Errorf("path escapes container root")
			}
			parts = parts[:len(parts)-1]
		} else {
			parts = append(parts, seg)
		}
	}
	return "/" + strings.Join(parts, "/"), nil
}

func (m *dockerManager) execBytes(id, cmd string) (int64, []byte, error) {
	createPath := fmt.Sprintf("/containers/%s/exec", dockerEnc(id))
	payload := map[string]any{"AttachStdout": true, "AttachStderr": true, "Cmd": []any{"sh", "-c", cmd}}
	status, b, err := m.doJSON("POST", createPath, payload)
	if err != nil {
		return -1, nil, err
	}
	created, jerr := dockerJSONMap(status, b)
	if jerr != nil {
		return -1, nil, jerr
	}
	execID := dStr(created["Id"])
	if execID == "" {
		return -1, nil, fmt.Errorf("docker exec create returned no id")
	}
	startPath := fmt.Sprintf("/exec/%s/start", dockerEnc(execID))
	status, bytesOut, err := m.doJSON("POST", startPath, map[string]any{"Detach": false, "Tty": false})
	if err != nil {
		return -1, nil, err
	}
	if status >= 400 {
		return -1, nil, fmt.Errorf("docker exec start HTTP %d: %s", status, string(bytesOut))
	}
	output := dockerDemuxBytes(bytesOut)
	exitCode := int64(0)
	for i := 0; i < 200; i++ {
		ipath := fmt.Sprintf("/exec/%s/json", dockerEnc(execID))
		if s, ib, e := m.doJSON("GET", ipath, nil); e == nil && s < 400 {
			if v, jerr := dockerJSONMap(s, ib); jerr == nil {
				if !dBool(v["Running"]) {
					exitCode = dInt64(v["ExitCode"])
					break
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	return exitCode, output, nil
}

func (m *dockerManager) uploadContainerFile(id, fullPath string, data []byte) error {
	path, err := dockerNormalizeContainerPath(fullPath)
	if err != nil {
		return err
	}
	if path == "/" {
		return fmt.Errorf("invalid target file path")
	}
	parent := dockerPathParent(path)
	name := dockerPathBasename(path)
	if name == "" {
		return fmt.Errorf("invalid target file name")
	}
	_, _, _ = m.execBytes(id, "mkdir -p "+dockerShQuote(parent))
	tar := dockerTarSingleFile(name, data)
	putPath := fmt.Sprintf("/containers/%s/archive?path=%s", dockerEnc(id), dockerEnc(parent))
	status, b, err := m.doBytes("PUT", putPath, tar, "application/x-tar")
	if err != nil {
		return err
	}
	if status >= 200 && status < 300 {
		return nil
	}
	return fmt.Errorf("docker archive upload HTTP %d: %s", status, string(b))
}

type dockerMP struct {
	file     []byte
	fileName string
	fields   map[string]string
}

func dockerParseMultipart(contentType string, body []byte) dockerMP {
	out := dockerMP{fields: map[string]string{}}
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.HasPrefix(mt, "multipart/") || params["boundary"] == "" {
		return out
	}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		data, _ := io.ReadAll(part)
		name := part.FormName()
		fname := part.FileName()
		if fname != "" || name == "file" {
			if out.file == nil {
				out.file = data
				if out.fileName == "" {
					out.fileName = fname
				}
			}
		}
		if name != "" && name != "file" {
			out.fields[name] = string(data)
		}
		_ = part.Close()
	}
	return out
}

func dockerQueryValues(r *http.Request) url.Values { return r.URL.Query() }

func (m *dockerManager) handleFilesList(w http.ResponseWriter, r *http.Request, key string) {
	path := dQuery(r, "path")
	if path == "" {
		path = "/"
	}
	entries, err := m.filesListImpl(key, path)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "path": path})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "path": path, "entries": entries, "list": entries})
}

func dockerParseStatLine(line, path string) map[string]any {
	parts := strings.SplitN(line, "|", 7)
	if len(parts) < 7 {
		return nil
	}
	name := strings.TrimSpace(parts[0])
	name = strings.TrimPrefix(name, "./")
	if name == "" || name == "." || name == ".." {
		return nil
	}
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	size := strings.TrimSpace(parts[1])
	perms := strings.TrimSpace(parts[3])
	ftype := strings.ToLower(strings.TrimSpace(parts[4]))
	isDir := strings.Contains(ftype, "directory")
	isLink := strings.Contains(ftype, "link")
	modTime := strings.TrimSpace(parts[5])
	if i := strings.IndexByte(modTime, '.'); i >= 0 {
		modTime = modTime[:i]
	}
	linkTarget := ""
	rawN := strings.TrimSpace(parts[6])
	if _, rhs, ok := strings.Cut(rawN, " -> "); ok {
		linkTarget = strings.Trim(strings.Trim(strings.TrimSpace(rhs), "'"), "\"")
	}
	fullPath := "/" + name
	if path != "/" {
		fullPath = strings.TrimRight(path, "/") + "/" + name
	}
	return map[string]any{
		"name": name, "path": fullPath, "isDir": isDir, "isLink": isLink, "linkTarget": linkTarget,
		"permissions": perms, "size": size, "modTime": modTime,
	}
}

func (m *dockerManager) filesListImpl(id, path string) ([]any, error) {
	norm, err := dockerNormalizeContainerPath(path)
	if err != nil {
		return nil, err
	}
	cmd := fmt.Sprintf("cd %s 2>/dev/null || exit 2\nfor f in * .[!.]* ..?*; do\n  if [ -e \"$f\" ] || [ -L \"$f\" ]; then\n    stat -c '%%n|%%s|%%a|%%A|%%F|%%y|%%N' \"./$f\" 2>/dev/null\n  fi\ndone", dockerShQuote(norm))
	code, out, err := m.execBytes(id, cmd)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("list directory failed (exit %d): %s", code, string(out))
	}
	var entries []any
	for _, line := range strings.Split(string(out), "\n") {
		if e := dockerParseStatLine(line, norm); e != nil {
			entries = append(entries, e)
		}
	}
	if entries == nil {
		entries = []any{}
	}
	// sort: dirs first, then lowercase name (stable)
	dirOf := func(v any) bool { return dBool(dMap(v)["isDir"]) }
	nameOf := func(v any) string { return strings.ToLower(dStr(dMap(v)["name"])) }
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0; j-- {
			a, b := entries[j-1], entries[j]
			swap := false
			if dirOf(a) != dirOf(b) {
				swap = dirOf(b)
			} else if nameOf(b) < nameOf(a) {
				swap = true
			}
			if !swap {
				break
			}
			entries[j-1], entries[j] = entries[j], entries[j-1]
		}
	}
	return entries, nil
}

func (m *dockerManager) handleFilesRead(w http.ResponseWriter, r *http.Request, key string) {
	path := dQuery(r, "path")
	norm, err := dockerNormalizeContainerPath(path)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "path": path})
		return
	}
	code, out, eerr := m.execBytes(key, "cat "+dockerShQuote(norm))
	if eerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": eerr.Error(), "path": norm})
		return
	}
	if code == 0 {
		content := string(out)
		writeJSON(w, 200, map[string]any{"ret": 0, "path": norm, "content": content, "size": len(content)})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("read file failed (exit %d): %s", code, string(out)), "path": norm})
}

func (m *dockerManager) handleFilesDownload(w http.ResponseWriter, r *http.Request, key string) {
	path := dQuery(r, "path")
	norm, err := dockerNormalizeContainerPath(path)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "path": path})
		return
	}
	archivePath := fmt.Sprintf("/containers/%s/archive?path=%s", dockerEnc(key), dockerEnc(norm))
	status, bytesOut, derr := m.doJSON("GET", archivePath, nil)
	if derr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": derr.Error(), "path": norm})
		return
	}
	if status < 200 || status >= 300 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("docker archive HTTP %d: %s", status, string(bytesOut)), "path": norm})
		return
	}
	base := dockerPathBasename(norm)
	data, _ := dockerTarExtractFile(bytesOut, base)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", strings.ReplaceAll(base, "\"", "")))
	w.WriteHeader(200)
	_, _ = w.Write(data)
}

func (m *dockerManager) handleFilesWrite(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	path := dStr(b["path"])
	content := dStr(b["content"])
	if err := m.uploadContainerFile(key, path, []byte(content)); err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "path": path})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "path": path, "saved": true, "size": len(content)})
}

func (m *dockerManager) handleFilesUpload(w http.ResponseWriter, r *http.Request, key string) {
	body, err := dockerReadBody(r, 0)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "invalid upload body"})
		return
	}
	parsed := dockerParseMultipart(r.Header.Get("Content-Type"), body)
	if parsed.file == nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing uploaded file"})
		return
	}
	pathRaw := parsed.fields["path"]
	if strings.TrimSpace(pathRaw) == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing target path"})
		return
	}
	path := strings.TrimSpace(pathRaw)
	fname := parsed.fileName
	if fname == "" {
		fname = r.Header.Get("x-file-name")
	}
	if fname == "" {
		fname = "upload.bin"
	}
	if strings.HasSuffix(path, "/") {
		path = path + fname
	} else {
		base := dockerPathBasename(path)
		if base != fname {
			path = strings.TrimRight(path, "/") + "/" + fname
		}
	}
	if err := m.uploadContainerFile(key, path, parsed.file); err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "path": path})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "path": path, "size": len(parsed.file), "uploaded": true})
}

func (m *dockerManager) handleFilesMkdir(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	norm, err := dockerNormalizeContainerPath(dStr(b["path"]))
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	code, out, eerr := m.execBytes(key, "mkdir -p "+dockerShQuote(norm))
	if eerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": eerr.Error()})
		return
	}
	if code == 0 {
		writeJSON(w, 200, map[string]any{"ret": 0, "path": norm})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("mkdir failed (exit %d): %s", code, string(out)), "path": norm})
}

func (m *dockerManager) handleFilesTouch(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	norm, err := dockerNormalizeContainerPath(dStr(b["path"]))
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	parent := dockerPathParent(norm)
	cmd := fmt.Sprintf("mkdir -p %s && touch %s", dockerShQuote(parent), dockerShQuote(norm))
	code, out, eerr := m.execBytes(key, cmd)
	if eerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": eerr.Error()})
		return
	}
	if code == 0 {
		writeJSON(w, 200, map[string]any{"ret": 0, "path": norm})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("touch failed (exit %d): %s", code, string(out)), "path": norm})
}

func (m *dockerManager) handleFilesRename(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	oldNorm, err1 := dockerNormalizeContainerPath(dFirstString(b, "old_path", "src_path"))
	newNorm, err2 := dockerNormalizeContainerPath(dFirstString(b, "new_path", "dst_path"))
	if err1 != nil || err2 != nil {
		msg := "invalid path"
		if err1 != nil {
			msg = err1.Error()
		} else {
			msg = err2.Error()
		}
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": msg})
		return
	}
	if oldNorm == "/" || newNorm == "/" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "invalid path"})
		return
	}
	cmd := fmt.Sprintf("mv %s %s", dockerShQuote(oldNorm), dockerShQuote(newNorm))
	code, out, eerr := m.execBytes(key, cmd)
	if eerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": eerr.Error()})
		return
	}
	if code == 0 {
		writeJSON(w, 200, map[string]any{"ret": 0, "old_path": oldNorm, "new_path": newNorm})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("rename failed (exit %d): %s", code, string(out))})
}

func (m *dockerManager) handleFilesChmod(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	perms := strings.TrimSpace(dStr(b["permissions"]))
	valid := perms != ""
	for i := 0; valid && i < len(perms); i++ {
		c := perms[i]
		if !((c >= '0' && c <= '9') || strings.ContainsRune("ugoa+-=rwxXst,", rune(c))) {
			valid = false
		}
	}
	if !valid {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "invalid permissions"})
		return
	}
	norm, err := dockerNormalizeContainerPath(dStr(b["path"]))
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	cmd := fmt.Sprintf("chmod %s %s", dockerShQuote(perms), dockerShQuote(norm))
	code, out, eerr := m.execBytes(key, cmd)
	if eerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": eerr.Error()})
		return
	}
	if code == 0 {
		writeJSON(w, 200, map[string]any{"ret": 0, "path": norm, "permissions": perms})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("chmod failed (exit %d): %s", code, string(out))})
}

func (m *dockerManager) handleFilesDelete(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	norm, err := dockerNormalizeContainerPath(dStr(b["path"]))
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	if norm == "/" || norm == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "refusing to delete container root"})
		return
	}
	recursive := true
	if v, ok := b["recursive"]; ok {
		if bb, ok := v.(bool); ok {
			recursive = bb
		}
	}
	cmd := "rm -rf " + dockerShQuote(norm)
	if !recursive {
		cmd = fmt.Sprintf("rm -f %s 2>/dev/null || rmdir %s", dockerShQuote(norm), dockerShQuote(norm))
	}
	code, out, eerr := m.execBytes(key, cmd)
	if eerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": eerr.Error()})
		return
	}
	if code == 0 {
		writeJSON(w, 200, map[string]any{"ret": 0, "path": norm, "deleted": true})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("delete failed (exit %d): %s", code, string(out)), "path": norm})
}

func (m *dockerManager) handleFilesCopy(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	srcNorm, err1 := dockerNormalizeContainerPath(dStr(b["src_path"]))
	dstNorm, err2 := dockerNormalizeContainerPath(dStr(b["dst_path"]))
	if err1 != nil || err2 != nil {
		msg := "invalid path"
		if err1 != nil {
			msg = err1.Error()
		} else {
			msg = err2.Error()
		}
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": msg})
		return
	}
	cmd := fmt.Sprintf("cp -a %s %s", dockerShQuote(srcNorm), dockerShQuote(dstNorm))
	code, out, eerr := m.execBytes(key, cmd)
	if eerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": eerr.Error()})
		return
	}
	if code == 0 {
		writeJSON(w, 200, map[string]any{"ret": 0, "src_path": srcNorm, "dst_path": dstNorm})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("copy failed (exit %d): %s", code, string(out))})
}

func (m *dockerManager) handleFilesSearch(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	keyword := strings.TrimSpace(dStr(b["keyword"]))
	base := strings.TrimSpace(dStr(b["path"]))
	if base == "" {
		base = "/"
	}
	maxResult := uint64(200)
	if v := dNum(b["max_result"]); v > 0 {
		maxResult = uint64(v)
	}
	if maxResult > 1000 {
		maxResult = 1000
	}
	ftype := dStr(b["file_type"])
	norm, err := dockerNormalizeContainerPath(base)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	if keyword == "" {
		writeJSON(w, 200, map[string]any{"ret": 0, "entries": []any{}, "list": []any{}, "path": norm, "keyword": keyword})
		return
	}
	find := "find " + dockerShQuote(norm)
	switch ftype {
	case "file":
		find += " -type f"
	case "directory", "dir":
		find += " -type d"
	case "link":
		find += " -type l"
	}
	find += " -name " + dockerShQuote("*"+keyword+"*") + fmt.Sprintf(" 2>/dev/null | head -n %d", maxResult)
	code, out, eerr := m.execBytes(key, find)
	if eerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": eerr.Error()})
		return
	}
	if code != 0 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("search failed (exit %d): %s", code, string(out))})
		return
	}
	entries := make([]any, 0)
	for _, line := range strings.Split(string(out), "\n") {
		p := strings.TrimSpace(line)
		if p == "" {
			continue
		}
		entries = append(entries, map[string]any{
			"name": dockerPathBasename(p), "path": p, "isDir": false, "isLink": false, "linkTarget": "",
			"permissions": "", "size": "0", "modTime": "",
		})
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "entries": entries, "list": entries, "path": norm, "keyword": keyword})
}

func (m *dockerManager) handleFilesResolve(w http.ResponseWriter, r *http.Request, key string) {
	norm, err := dockerNormalizeContainerPath(dQuery(r, "path"))
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	code, out, eerr := m.execBytes(key, "readlink -f "+dockerShQuote(norm))
	if eerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": eerr.Error()})
		return
	}
	if code == 0 {
		target := strings.TrimSpace(string(out))
		writeJSON(w, 200, map[string]any{"ret": 0, "path": norm, "target": target, "resolved": target})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("resolve link failed (exit %d): %s", code, string(out))})
}

func (m *dockerManager) handleFilesPreview(w http.ResponseWriter, r *http.Request, key string) {
	norm, err := dockerNormalizeContainerPath(dQuery(r, "path"))
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	code, out, eerr := m.execBytes(key, "tar -tf "+dockerShQuote(norm))
	if eerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": eerr.Error()})
		return
	}
	if code == 0 {
		content := string(out)
		entries := make([]string, 0)
		for _, ln := range strings.Split(content, "\n") {
			if ln != "" {
				entries = append(entries, ln)
			}
		}
		writeJSON(w, 200, map[string]any{"ret": 0, "path": norm, "content": content, "entries": entries, "files": entries})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("preview archive failed (exit %d): %s", code, string(out))})
}

func (m *dockerManager) filesCompressImpl(key string, b map[string]any) (map[string]any, error) {
	paths := dStringList(b["paths"])
	if len(paths) == 0 {
		return nil, fmt.Errorf("paths is required")
	}
	outputDir := strings.TrimSpace(dStr(b["output_path"]))
	outputName := strings.TrimSpace(dStr(b["output_name"]))
	name := outputName
	if name == "" {
		name = "archive_" + time.Now().Format("20060102150405") + ".tar.gz"
	}
	var outDir string
	if outputDir == "" {
		first, err := dockerNormalizeContainerPath(paths[0])
		if err != nil {
			return nil, err
		}
		outDir = dockerPathParent(first)
	} else {
		var err error
		outDir, err = dockerNormalizeContainerPath(outputDir)
		if err != nil {
			return nil, err
		}
	}
	outFile := name
	if !strings.HasPrefix(name, "/") {
		outFile = strings.TrimRight(outDir, "/") + "/" + name
	}
	quoted := make([]string, 0, len(paths))
	for _, p := range paths {
		quoted = append(quoted, dockerShQuote(p))
	}
	cmd := fmt.Sprintf("mkdir -p %s && tar -czf %s %s", dockerShQuote(outDir), dockerShQuote(outFile), strings.Join(quoted, " "))
	code, out, err := m.execBytes(key, cmd)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("compress failed (exit %d): %s", code, string(out))
	}
	return map[string]any{"ret": 0, "output_path": outFile, "output": outFile, "paths": dStringSliceToAny(paths), "name": name}, nil
}

func (m *dockerManager) handleFilesCompress(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	v, err := m.filesCompressImpl(key, b)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	writeJSON(w, 200, v)
}

func (m *dockerManager) handleFilesCompressAsync(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	v, err := m.filesCompressImpl(key, b)
	task := m.newTask("file_compress", "compressing files")
	taskID := m.taskPush(task)
	if err != nil {
		m.taskUpdate(taskID, "failed", 100, err.Error(), map[string]any{"error": err.Error()})
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "task_id": taskID})
		return
	}
	m.taskUpdate(taskID, "success", 100, "compressed", v)
	t := m.taskSnapshot(taskID)
	if t == nil {
		t = task
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "task_id": taskID, "task": t, "result": v, "output_path": v["output_path"]})
}

func (m *dockerManager) filesDecompressImpl(key string, b map[string]any) (map[string]any, error) {
	file := strings.TrimSpace(dStr(b["file_path"]))
	outputDir := strings.TrimSpace(dStr(b["output_path"]))
	if file == "" {
		return nil, fmt.Errorf("file_path is required")
	}
	normFile, err := dockerNormalizeContainerPath(file)
	if err != nil {
		return nil, err
	}
	outDir := ""
	if outputDir == "" {
		outDir = dockerPathParent(normFile)
	} else {
		outDir, err = dockerNormalizeContainerPath(outputDir)
		if err != nil {
			return nil, err
		}
	}
	cmd := fmt.Sprintf("mkdir -p %s && tar -xzf %s -C %s", dockerShQuote(outDir), dockerShQuote(normFile), dockerShQuote(outDir))
	code, out, err := m.execBytes(key, cmd)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("decompress failed (exit %d): %s", code, string(out))
	}
	return map[string]any{"ret": 0, "file_path": normFile, "output_path": outDir}, nil
}

func (m *dockerManager) handleFilesDecompress(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	v, err := m.filesDecompressImpl(key, b)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	writeJSON(w, 200, v)
}

func (m *dockerManager) handleFilesDecompressAsync(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	v, err := m.filesDecompressImpl(key, b)
	task := m.newTask("file_decompress", "decompressing file")
	taskID := m.taskPush(task)
	if err != nil {
		m.taskUpdate(taskID, "failed", 100, err.Error(), map[string]any{"error": err.Error()})
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "task_id": taskID})
		return
	}
	m.taskUpdate(taskID, "success", 100, "decompressed", v)
	t := m.taskSnapshot(taskID)
	if t == nil {
		t = task
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "task_id": taskID, "task": t, "result": v, "output_path": v["output_path"]})
}

var _ = json.Marshal
