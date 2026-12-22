package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ---------------- Docker Compose support (parser, store, preflight, up/down, backups) ----------------

type composeService struct {
	name          string
	image         string
	containerName string
	command       []string
	entrypoint    []string
	environment   []string
	ports         []composePort
	volumes       []string
	networks      []string
	networkMode   string
	restart       string
	labels        [][2]string
	hostname      string
	user          string
	workingDir    string
	privileged    bool
	readOnly      bool
	tty           bool
	stdinOpen     bool
	capAdd        []string
	capDrop       []string
	dependsOn     []string
	extraHosts    []string
	memLimit      *uint64
	cpus          *float64
	hasBuild      bool
}

type composePort struct{ hostIP, hostPort, host2, contPort, proto string }

type composeDoc struct {
	project  string
	services []composeService
	networks [][2]any // name, external bool
	volumes  [][2]any
}

func composeScalar(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if t {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case uint64:
		return strconv.FormatUint(t, 10)
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func composeListStrings(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, it := range t {
			out = append(out, composeScalar(it))
		}
		return out
	case string:
		if t != "" {
			return []string{t}
		}
		return nil
	case nil:
		return nil
	default:
		return []string{composeScalar(t)}
	}
}

func composeEnvList(v any) []string {
	switch t := v.(type) {
	case []any:
		out := []string{}
		for _, it := range t {
			s := composeScalar(it)
			if strings.Contains(s, "=") {
				out = append(out, s)
			}
		}
		return out
	case map[string]any:
		out := make([]string, 0, len(t))
		for k, val := range t {
			out = append(out, k+"="+composeScalar(val))
		}
		return out
	}
	return nil
}

func composeLabels(v any) [][2]string {
	var out [][2]string
	switch t := v.(type) {
	case []any:
		for _, it := range t {
			s := composeScalar(it)
			if k, val, ok := strings.Cut(s, "="); ok {
				out = append(out, [2]string{k, val})
			}
		}
	case map[string]any:
		for k, val := range t {
			out = append(out, [2]string{k, composeScalar(val)})
		}
	}
	return out
}

func composePorts(v any) []composePort {
	var out []composePort
	addStr := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		rest, proto := s, "tcp"
		if i := strings.IndexByte(s, '/'); i >= 0 {
			rest = s[:i]
			proto = strings.TrimSpace(s[i+1:])
		}
		parts := strings.Split(rest, ":")
		switch len(parts) {
		case 1:
			out = append(out, composePort{contPort: strings.TrimSpace(parts[0]), proto: proto})
		case 2:
			out = append(out, composePort{hostPort: strings.TrimSpace(parts[0]), contPort: strings.TrimSpace(parts[1]), proto: proto})
		case 3:
			out = append(out, composePort{hostIP: strings.TrimSpace(parts[0]), hostPort: strings.TrimSpace(parts[1]), contPort: strings.TrimSpace(parts[2]), proto: proto})
		}
	}
	switch t := v.(type) {
	case []any:
		for _, it := range t {
			if m, ok := it.(map[string]any); ok {
				target := composeScalar(m["target"])
				published := composeScalar(m["published"])
				proto := composeScalar(m["protocol"])
				if proto == "" {
					proto = "tcp"
				}
				hostIP := composeScalar(m["host_ip"])
				if target != "" {
					out = append(out, composePort{hostIP: hostIP, hostPort: published, contPort: target, proto: proto})
				}
			} else {
				addStr(composeScalar(it))
			}
		}
	case string:
		addStr(t)
	}
	return out
}

func composeVolumes(v any) []string {
	var out []string
	switch t := v.(type) {
	case []any:
		for _, it := range t {
			if m, ok := it.(map[string]any); ok {
				ty := composeScalar(m["type"])
				if ty == "" {
					ty = "volume"
				}
				source := composeScalar(m["source"])
				target := composeScalar(m["target"])
				ro := false
				if b, ok := m["read_only"].(bool); ok {
					ro = b
				}
				if target == "" {
					continue
				}
				var spec string
				if ty == "tmpfs" || source == "" {
					spec = target
				} else {
					spec = source + ":" + target
				}
				if ro {
					spec += ":ro"
				}
				out = append(out, spec)
			} else {
				out = append(out, composeScalar(it))
			}
		}
	case string:
		out = append(out, t)
	}
	return out
}

func composeParseBytes(s string) *uint64 {
	t := strings.ToLower(strings.TrimSpace(s))
	if t == "" {
		return nil
	}
	num := t
	var mult float64 = 1
	switch {
	case strings.HasSuffix(t, "gb"):
		num, mult = t[:len(t)-2], 1024*1024*1024
	case strings.HasSuffix(t, "g"):
		num, mult = t[:len(t)-1], 1024*1024*1024
	case strings.HasSuffix(t, "mb"):
		num, mult = t[:len(t)-2], 1024*1024
	case strings.HasSuffix(t, "m"):
		num, mult = t[:len(t)-1], 1024*1024
	case strings.HasSuffix(t, "kb"):
		num, mult = t[:len(t)-2], 1024
	case strings.HasSuffix(t, "k"):
		num, mult = t[:len(t)-1], 1024
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(num), 64)
	if err != nil {
		return nil
	}
	v := uint64(f * mult)
	return &v
}

func composeRestartPolicy(s string) map[string]any {
	t := strings.TrimSpace(s)
	if t == "always" || t == "unless-stopped" || t == "on-failure" {
		return map[string]any{"Name": t, "MaximumRetryCount": 0}
	}
	if strings.HasPrefix(t, "on-failure:") {
		n, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(t, "on-failure:")), 10, 64)
		return map[string]any{"Name": "on-failure", "MaximumRetryCount": n}
	}
	return map[string]any{"Name": "no", "MaximumRetryCount": 0}
}

func composeParseService(name string, v any) composeService {
	s := composeService{name: name}
	m, ok := v.(map[string]any)
	if !ok {
		return s
	}
	if x, ok := m["image"]; ok {
		s.image = strings.TrimSpace(composeScalar(x))
	}
	if x, ok := m["container_name"]; ok {
		s.containerName = strings.TrimSpace(composeScalar(x))
	}
	if x, ok := m["command"]; ok {
		switch t := x.(type) {
		case []any:
			for _, it := range t {
				s.command = append(s.command, composeScalar(it))
			}
		case string:
			if t != "" {
				s.command = []string{"sh", "-c", t}
			}
		}
	}
	if x, ok := m["entrypoint"]; ok {
		switch t := x.(type) {
		case []any:
			for _, it := range t {
				s.entrypoint = append(s.entrypoint, composeScalar(it))
			}
		case string:
			if t != "" {
				s.entrypoint = []string{"sh", "-c", t}
			}
		}
	}
	if x, ok := m["environment"]; ok {
		s.environment = composeEnvList(x)
	}
	if x, ok := m["ports"]; ok {
		s.ports = composePorts(x)
	}
	if x, ok := m["volumes"]; ok {
		s.volumes = composeVolumes(x)
	}
	if x, ok := m["networks"]; ok {
		switch t := x.(type) {
		case []any:
			for _, it := range t {
				s.networks = append(s.networks, composeScalar(it))
			}
		case map[string]any:
			for k := range t {
				s.networks = append(s.networks, k)
			}
		}
	}
	if x, ok := m["network_mode"]; ok {
		s.networkMode = strings.TrimSpace(composeScalar(x))
	}
	if x, ok := m["restart"]; ok {
		s.restart = strings.TrimSpace(composeScalar(x))
	}
	if x, ok := m["labels"]; ok {
		s.labels = composeLabels(x)
	}
	if x, ok := m["hostname"]; ok {
		s.hostname = strings.TrimSpace(composeScalar(x))
	}
	if x, ok := m["user"]; ok {
		s.user = strings.TrimSpace(composeScalar(x))
	}
	for _, key := range []string{"working_dir", "workdir"} {
		if x, ok := m[key]; ok {
			s.workingDir = strings.TrimSpace(composeScalar(x))
		}
	}
	if b, ok := m["privileged"].(bool); ok {
		s.privileged = b
	}
	if b, ok := m["read_only"].(bool); ok {
		s.readOnly = b
	}
	if b, ok := m["tty"].(bool); ok {
		s.tty = b
	}
	if b, ok := m["stdin_open"].(bool); ok {
		s.stdinOpen = b
	}
	if x, ok := m["cap_add"]; ok {
		s.capAdd = composeListStrings(x)
	}
	if x, ok := m["cap_drop"]; ok {
		s.capDrop = composeListStrings(x)
	}
	if x, ok := m["depends_on"]; ok {
		switch t := x.(type) {
		case []any:
			for _, it := range t {
				s.dependsOn = append(s.dependsOn, composeScalar(it))
			}
		case map[string]any:
			for k := range t {
				s.dependsOn = append(s.dependsOn, k)
			}
		}
	}
	if x, ok := m["extra_hosts"]; ok {
		switch t := x.(type) {
		case []any:
			for _, it := range t {
				s.extraHosts = append(s.extraHosts, composeScalar(it))
			}
		case map[string]any:
			for k, val := range t {
				s.extraHosts = append(s.extraHosts, k+":"+composeScalar(val))
			}
		}
	}
	if x, ok := m["mem_limit"]; ok {
		s.memLimit = composeParseBytes(composeScalar(x))
	}
	if x, ok := m["cpus"]; ok {
		if f, err := strconv.ParseFloat(composeScalar(x), 64); err == nil {
			s.cpus = &f
		}
	}
	if deploy, ok := m["deploy"].(map[string]any); ok {
		if res, ok := deploy["resources"].(map[string]any); ok {
			if lim, ok := res["limits"].(map[string]any); ok {
				if s.memLimit == nil {
					if x, ok := lim["memory"]; ok {
						s.memLimit = composeParseBytes(composeScalar(x))
					}
				}
				if s.cpus == nil {
					if x, ok := lim["cpus"]; ok {
						if f, err := strconv.ParseFloat(composeScalar(x), 64); err == nil {
							s.cpus = &f
						}
					}
				}
			}
		}
	}
	if x, ok := m["build"]; ok && x != nil {
		s.hasBuild = true
	}
	return s
}

func dockerComposeParseYAML(project, content string) (*composeDoc, error) {
	var root any
	if err := yaml.Unmarshal([]byte(content), &root); err != nil {
		return nil, fmt.Errorf("invalid compose YAML: %v", err)
	}
	mapRoot, ok := root.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("invalid compose YAML: top-level mapping expected")
	}
	doc := &composeDoc{project: project}
	if name := strings.TrimSpace(composeScalar(mapRoot["name"])); name != "" {
		doc.project = name
	}
	servicesRaw, ok := mapRoot["services"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("invalid compose file: missing services mapping")
	}
	if len(servicesRaw) == 0 {
		return nil, fmt.Errorf("invalid compose file: no services defined")
	}
	names := make([]string, 0, len(servicesRaw))
	for n := range servicesRaw {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		doc.services = append(doc.services, composeParseService(n, servicesRaw[n]))
	}
	if nets, ok := mapRoot["networks"].(map[string]any); ok {
		ns := make([]string, 0, len(nets))
		for n := range nets {
			ns = append(ns, n)
		}
		sort.Strings(ns)
		for _, n := range ns {
			ext := false
			if mm, ok := nets[n].(map[string]any); ok {
				if b, ok := mm["external"].(bool); ok {
					ext = b
				}
			}
			doc.networks = append(doc.networks, [2]any{n, ext})
		}
	}
	if vols, ok := mapRoot["volumes"].(map[string]any); ok {
		vs := make([]string, 0, len(vols))
		for n := range vols {
			vs = append(vs, n)
		}
		sort.Strings(vs)
		for _, n := range vs {
			ext := false
			if mm, ok := vols[n].(map[string]any); ok {
				if b, ok := mm["external"].(bool); ok {
					ext = b
				} else if s, ok := mm["external"].(string); ok {
					ext = s == n
				}
			}
			doc.volumes = append(doc.volumes, [2]any{n, ext})
		}
	}
	return doc, nil
}

func composeDocErrors(doc *composeDoc) map[string]any {
	for _, s := range doc.services {
		if s.hasBuild && s.image == "" {
			return map[string]any{
				"state": "unsupported", "reason_code": "compose_build_unsupported", "service": s.name,
				"message": fmt.Sprintf("compose build is not supported without a prebuilt image (service %s)", s.name),
			}
		}
		if s.image == "" {
			return map[string]any{
				"state": "failed", "reason_code": "compose_image_required", "service": s.name,
				"message": fmt.Sprintf("service %s has no image", s.name),
			}
		}
	}
	return nil
}

func (m *dockerManager) composeStoreRoot() string {
	p := filepath.Join(m.dataRoot(), "compose")
	_ = os.MkdirAll(p, 0o755)
	return p
}

func composeStoreDirname(project string) string {
	var b strings.Builder
	for _, c := range strings.TrimSpace(project) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteRune(c)
		} else {
			b.WriteRune('_')
		}
	}
	s := strings.Trim(b.String(), ".")
	if s == "" {
		return "project"
	}
	return s
}

func (m *dockerManager) composeProjectDir(project string) string {
	return filepath.Join(m.composeStoreRoot(), composeStoreDirname(project))
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func (m *dockerManager) composeMetaWrite(project, workingDir, filename string, files []string) {
	dir := m.composeProjectDir(project)
	_ = os.MkdirAll(dir, 0o755)
	meta := map[string]any{
		"project_name":     project,
		"working_dir":      workingDir,
		"config_file_name": filename,
		"files":            dStringSliceToAny(files),
	}
	b, _ := json.MarshalIndent(meta, "", "  ")
	_ = os.WriteFile(filepath.Join(dir, "meta.json"), b, 0o644)
}

func (m *dockerManager) composeMetaRead(project string) map[string]any {
	b, err := os.ReadFile(filepath.Join(m.composeProjectDir(project), "meta.json"))
	if err != nil {
		return nil
	}
	var v map[string]any
	if json.Unmarshal(b, &v) != nil {
		return nil
	}
	return v
}

func composeFilenameOf(v map[string]any, fallback string) string {
	for _, k := range []string{"config_file_name", "filename", "file", "compose_file"} {
		if s := strings.TrimSpace(dStr(v[k])); s != "" {
			return dockerPathBasename(s)
		}
	}
	return fallback
}

func composeWorkingDirOf(v map[string]any) string {
	for _, k := range []string{"working_dir", "workingDir", "project_path", "projectPath", "path"} {
		if s := strings.TrimSpace(dStr(v[k])); s != "" {
			return strings.TrimRight(s, "/")
		}
	}
	return ""
}

func composeProjectNameOf(v map[string]any) string {
	for _, k := range []string{"project_name", "projectName", "name", "Name", "project"} {
		if s := strings.TrimSpace(dStr(v[k])); s != "" {
			return s
		}
	}
	for _, k := range []string{"project_path", "projectPath", "working_dir", "workingDir", "path"} {
		if s := strings.TrimSpace(dStr(v[k])); s != "" {
			p := strings.TrimRight(s, "/")
			if i := strings.LastIndexByte(p, '/'); i >= 0 {
				return p[i+1:]
			}
			return p
		}
	}
	return ""
}

func composeHostRead(workingDir, filename string) (string, bool) {
	if workingDir == "" || filename == "" {
		return "", false
	}
	b, err := os.ReadFile(filepath.Join(workingDir, filename))
	if err != nil {
		return "", false
	}
	return string(b), true
}

func composeHostWrite(workingDir, filename, content string) bool {
	if workingDir == "" || filename == "" || !strings.HasPrefix(workingDir, "/") {
		return false
	}
	if os.MkdirAll(workingDir, 0o755) != nil {
		return false
	}
	return os.WriteFile(filepath.Join(workingDir, filename), []byte(content), 0o644) == nil
}

func (m *dockerManager) composeStoreFind(projectHint, workingDirHint, filename string) (string, bool) {
	root := m.composeStoreRoot()
	fname := filename
	if fname == "" {
		fname = "docker-compose.yml"
	}
	seen := map[string]bool{}
	var candidates []string
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			candidates = append(candidates, p)
		}
	}
	if projectHint != "" {
		add(filepath.Join(m.composeStoreRoot(), composeStoreDirname(projectHint), fname))
	}
	if des, err := os.ReadDir(root); err == nil {
		for _, de := range des {
			if !de.IsDir() {
				continue
			}
			add(filepath.Join(root, de.Name(), fname))
		}
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err != nil {
			continue
		}
		if projectHint != "" && composeStoreDirname(projectHint) == filepath.Base(filepath.Dir(c)) {
			if b, err := os.ReadFile(c); err == nil {
				return string(b), true
			}
		}
		parent := filepath.Dir(c)
		meta := map[string]any{}
		if mb, err := os.ReadFile(filepath.Join(parent, "meta.json")); err == nil {
			var mm map[string]any
			if json.Unmarshal(mb, &mm) == nil {
				meta = mm
			}
		}
		metaProject := dStr(meta["project_name"])
		metaWD := strings.TrimRight(dStr(meta["working_dir"]), "/")
		metaFile := dStr(meta["config_file_name"])
		dirName := filepath.Base(parent)
		nameHit := projectHint != "" && (metaProject == projectHint || dirName == composeStoreDirname(projectHint))
		wdHit := workingDirHint != "" && metaWD == strings.TrimRight(workingDirHint, "/")
		fileHit := filename == "" || metaFile == filename || metaFile == ""
		if nameHit || (wdHit && fileHit) || (wdHit && fileExists(c)) {
			if b, err := os.ReadFile(c); err == nil {
				return string(b), true
			}
		}
	}
	return "", false
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func (m *dockerManager) composeStoreSave(project, workingDir, filename, content string) error {
	project, err := dockerSafeComponent(project)
	if err != nil {
		return err
	}
	if filename == "" {
		filename = "docker-compose.yml"
	}
	filename, err = dockerSafeComponent(filename)
	if err != nil {
		return err
	}
	dir := m.composeProjectDir(project)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create compose store directory failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, filename), []byte(content), 0o644); err != nil {
		return fmt.Errorf("write compose store file failed: %v", err)
	}
	files := []string{filename}
	if old := m.composeMetaRead(project); old != nil {
		for _, f := range dStringList(old["files"]) {
			found := false
			for _, x := range files {
				if x == f {
					found = true
				}
			}
			if !found {
				files = append(files, f)
			}
		}
	}
	metaWD := ""
	if old := m.composeMetaRead(project); old != nil {
		metaWD = dStr(old["working_dir"])
	}
	useWD := metaWD
	if workingDir != "" {
		useWD = workingDir
	}
	m.composeMetaWrite(project, useWD, filename, files)
	if useWD != "" {
		composeHostWrite(useWD, filename, content)
	}
	return nil
}

func (m *dockerManager) composeReadContent(projectHint, workingDir, filename string) (string, bool) {
	if c, ok := composeHostRead(workingDir, filename); ok {
		return c, true
	}
	return m.composeStoreFind(projectHint, workingDir, filename)
}

func (m *dockerManager) composeResolveProject(body map[string]any, fallbackKey string) (string, string, string) {
	workingDir := composeWorkingDirOf(body)
	project := composeProjectNameOf(body)
	if project == "" {
		wd := strings.TrimRight(workingDir, "/")
		if i := strings.LastIndexByte(wd, '/'); i >= 0 {
			project = wd[i+1:]
		} else {
			project = wd
		}
	}
	if project == "" {
		project = fallbackKey
	}
	meta := m.composeMetaRead(project)
	metaWD := ""
	if meta != nil {
		metaWD = dStr(meta["working_dir"])
	}
	wd := workingDir
	if wd == "" {
		wd = metaWD
	}
	filename := composeFilenameOf(body, "")
	if filename == "" {
		if files := dStringList(body["files"]); len(files) > 0 {
			filename = dockerPathBasename(files[0])
		}
	}
	if filename == "" && meta != nil {
		filename = dStr(meta["config_file_name"])
	}
	if filename == "" {
		filename = "docker-compose.yml"
	}
	return project, wd, filename
}

func (m *dockerManager) composeResolveContent(body map[string]any, project, workingDir, filename string) (string, bool) {
	for _, k := range []string{"compose_content", "composeContent", "content", "yaml", "compose"} {
		if s := dStr(body[k]); strings.TrimSpace(s) != "" {
			return s, true
		}
	}
	for _, f := range dStringList(body["files"]) {
		if b, err := os.ReadFile(f); err == nil && strings.TrimSpace(string(b)) != "" {
			return string(b), true
		}
		fname := dockerPathBasename(f)
		if s, ok := m.composeStoreFind(project, workingDir, fname); ok && strings.TrimSpace(s) != "" {
			return s, true
		}
	}
	return m.composeReadContent(project, workingDir, filename)
}

func (m *dockerManager) composeEnsureImage(image string) error {
	status, _, err := m.doJSON("GET", "/images/"+dockerEnc(image)+"/json", nil)
	if err == nil && status < 400 {
		return nil
	}
	if err == nil && status != 404 {
		return fmt.Errorf("image inspect HTTP %d", status)
	}
	if err != nil {
		return err
	}
	repo, tag := dockerSplitImageTag(image)
	path := "/images/create?fromImage=" + dockerEnc(repo)
	if tag != "" {
		path += "&tag=" + dockerEnc(tag)
	}
	status, b, err := m.doJSON("POST", path, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("pull %s HTTP %d: %s", image, status, strings.TrimSpace(string(b)))
	}
	_, errs := dockerStreamLines(b)
	if len(errs) > 0 {
		return fmt.Errorf("pull %s failed: %s", image, strings.Join(errs, "; "))
	}
	return nil
}

func (m *dockerManager) composeEnsureNetwork(name, project, composeName string, external bool) (string, error) {
	status, b, err := m.doJSON("GET", "/networks/"+dockerEnc(name), nil)
	if err == nil && status < 400 {
		if v, jerr := dockerJSONMap(status, b); jerr == nil {
			if id := dStr(v["Id"]); id != "" {
				return id, nil
			}
		}
	}
	if external {
		return "", fmt.Errorf("external network not found: %s", name)
	}
	payload := map[string]any{
		"Name": name, "Driver": "bridge", "CheckDuplicate": true,
		"Labels": map[string]any{"com.docker.compose.project": project, "com.docker.compose.network": composeName},
	}
	status, b, err = m.doJSON("POST", "/networks/create", payload)
	if err != nil {
		return "", err
	}
	if status < 200 || status >= 300 {
		return "", fmt.Errorf("network create %s HTTP %d: %s", name, status, strings.TrimSpace(string(b)))
	}
	v, jerr := dockerJSONMap(status, b)
	if jerr != nil {
		return "", fmt.Errorf("network create %s returned invalid response", name)
	}
	id := dStr(v["Id"])
	if id == "" {
		return "", fmt.Errorf("network create returned no id")
	}
	return id, nil
}

func (m *dockerManager) composeEnsureVolume(name, project, composeName string, external bool) error {
	status, _, err := m.doJSON("GET", "/volumes/"+dockerEnc(name), nil)
	if err == nil && status < 400 {
		return nil
	}
	if external {
		return fmt.Errorf("external volume not found: %s", name)
	}
	payload := map[string]any{
		"Name": name, "Driver": "local",
		"Labels": map[string]any{"com.docker.compose.project": project, "com.docker.compose.volume": composeName},
	}
	status, b, err := m.doJSON("POST", "/volumes/create", payload)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("volume create %s HTTP %d: %s", name, status, strings.TrimSpace(string(b)))
	}
	return nil
}

func (d *composeDoc) networkResolved(net string) (string, string, bool) {
	for _, n := range d.networks {
		if dStr(n[0]) == net {
			if dBool(n[1]) {
				return net, net, true
			}
			return d.project + "_" + net, net, false
		}
	}
	return d.project + "_" + net, net, false
}

func (d *composeDoc) volumeResolved(vol string) (string, string, bool) {
	for _, v := range d.volumes {
		if dStr(v[0]) == vol {
			if dBool(v[1]) {
				return vol, vol, true
			}
			return d.project + "_" + vol, vol, false
		}
	}
	return d.project + "_" + vol, vol, false
}

func composePortsMaps(ports []composePort) (map[string]any, map[string]any) {
	exposed := map[string]any{}
	bindings := map[string]any{}
	for _, p := range ports {
		if p.contPort == "" || strings.Contains(p.contPort, "-") {
			continue
		}
		proto := p.proto
		if proto == "" {
			proto = "tcp"
		}
		key := p.contPort + "/" + proto
		exposed[key] = map[string]any{}
		if p.hostPort != "" && !strings.Contains(p.hostPort, "-") {
			arr := dArr(bindings[key])
			arr = append(arr, map[string]any{"HostIp": p.hostIP, "HostPort": p.hostPort})
			bindings[key] = arr
		}
	}
	return exposed, bindings
}

func (m *dockerManager) composeServicePayload(doc *composeDoc, s composeService, workingDir, filename, image string, networks []string) map[string]any {
	labels := map[string]any{
		"com.docker.compose.project":          doc.project,
		"com.docker.compose.service":          s.name,
		"com.docker.compose.container-number": "1",
		"com.docker.compose.oneoff":           "False",
		"com.docker.compose.version":          "2.0.0-go",
	}
	if workingDir != "" {
		labels["com.docker.compose.project.working_dir"] = workingDir
		labels["com.docker.compose.project.config_files"] = strings.TrimRight(workingDir, "/") + "/" + filename
	}
	for _, kv := range s.labels {
		labels[kv[0]] = kv[1]
	}
	exposed, portBindings := composePortsMaps(s.ports)
	config := map[string]any{"Image": image, "Labels": labels}
	if len(s.environment) > 0 {
		env := make([]any, 0, len(s.environment))
		for _, e := range s.environment {
			if e != "" {
				env = append(env, e)
			}
		}
		if len(env) > 0 {
			config["Env"] = env
		}
	}
	if len(s.command) > 0 {
		config["Cmd"] = dStringSliceToAny(s.command)
	}
	if len(s.entrypoint) > 0 {
		config["Entrypoint"] = dStringSliceToAny(s.entrypoint)
	}
	if s.workingDir != "" {
		config["WorkingDir"] = s.workingDir
	}
	if s.hostname != "" {
		config["Hostname"] = s.hostname
	}
	if s.user != "" {
		config["User"] = s.user
	}
	if s.tty {
		config["Tty"] = true
	}
	if s.stdinOpen {
		config["OpenStdin"] = true
	}
	if len(exposed) > 0 {
		config["ExposedPorts"] = exposed
	}
	var binds []string
	var mounts []any
	for _, spec := range s.volumes {
		parts := strings.Split(spec, ":")
		first := strings.TrimSpace(parts[0])
		second := ""
		mode := ""
		if len(parts) > 1 {
			second = strings.TrimSpace(parts[1])
		}
		if len(parts) > 2 {
			mode = ":" + parts[2]
		}
		if len(parts) > 1 {
			target := strings.TrimRight(second, "/")
			if target == "" {
				continue
			}
			if first == "" {
				mounts = append(mounts, map[string]any{"Type": "volume", "Target": target})
			} else if strings.HasPrefix(first, "/") || strings.HasPrefix(first, ".") || strings.HasPrefix(first, "~") {
				src := first
				if strings.HasPrefix(first, ".") && workingDir != "" {
					src = strings.TrimRight(workingDir, "/") + "/" + strings.TrimPrefix(first, "./")
				}
				binds = append(binds, src+":"+second+mode)
			} else {
				resolved, _, _ := doc.volumeResolved(first)
				binds = append(binds, resolved+":"+second+mode)
			}
		} else if first != "" {
			mounts = append(mounts, map[string]any{"Type": "volume", "Target": first})
		}
	}
	host := map[string]any{}
	if len(binds) > 0 {
		host["Binds"] = dStringSliceToAny(binds)
	}
	if len(mounts) > 0 {
		host["Mounts"] = mounts
	}
	if len(portBindings) > 0 {
		host["PortBindings"] = portBindings
	}
	host["RestartPolicy"] = composeRestartPolicy(s.restart)
	netMode := s.networkMode
	if netMode == "" {
		if len(networks) > 0 {
			netMode = networks[0]
		} else {
			netMode = "bridge"
		}
	}
	host["NetworkMode"] = netMode
	if s.privileged {
		host["Privileged"] = true
	}
	if s.readOnly {
		host["ReadonlyRootfs"] = true
	}
	if len(s.capAdd) > 0 {
		host["CapAdd"] = dStringSliceToAny(s.capAdd)
	}
	if len(s.capDrop) > 0 {
		host["CapDrop"] = dStringSliceToAny(s.capDrop)
	}
	if s.memLimit != nil && *s.memLimit > 0 {
		host["Memory"] = *s.memLimit
	}
	if s.cpus != nil && *s.cpus > 0 {
		host["NanoCpus"] = uint64(*s.cpus * 1_000_000_000)
	}
	if len(s.extraHosts) > 0 {
		host["ExtraHosts"] = dStringSliceToAny(s.extraHosts)
	}
	config["HostConfig"] = host
	return config
}

func (m *dockerManager) composeAllContainers() ([]any, error) {
	status, b, err := m.doJSON("GET", "/containers/json?all=1", nil)
	if err != nil {
		return nil, err
	}
	v, jerr := dockerJSONAny(status, b)
	if jerr != nil {
		return nil, jerr
	}
	var out []any
	for _, it := range dArr(v) {
		if cv := dockerContainerView(it); cv != nil {
			out = append(out, cv)
		}
	}
	return out, nil
}

func (m *dockerManager) composeProjectContainers(project string) ([]any, error) {
	status, b, err := m.doJSON("GET", "/containers/json?all=1", nil)
	if err != nil {
		return nil, err
	}
	v, jerr := dockerJSONAny(status, b)
	if jerr != nil {
		return nil, jerr
	}
	var out []any
	for _, it := range dArr(v) {
		cv := dockerContainerView(it)
		if cv == nil {
			continue
		}
		if dStr(cv["compose_project"]) == project {
			out = append(out, cv)
		}
	}
	return out, nil
}

func (m *dockerManager) composeRemoveContainer(id string) error {
	if insp, err := m.inspectContainer(id); err == nil {
		running := dBool(dMapPath(insp, "State", "Running"))
		paused := dBool(dMapPath(insp, "State", "Paused"))
		if paused {
			_, _, _ = m.doJSON("POST", "/containers/"+dockerEnc(id)+"/unpause", map[string]any{})
		}
		if running || paused {
			_, _, _ = m.doJSON("POST", "/containers/"+dockerEnc(id)+"/stop?t=5", map[string]any{})
		}
	}
	status, b, err := m.doJSON("DELETE", "/containers/"+dockerEnc(id)+"?force=true&v=false", nil)
	if err != nil {
		return err
	}
	if (status >= 200 && status < 300) || status == 404 {
		return nil
	}
	return fmt.Errorf("remove container %s HTTP %d: %s", id, status, strings.TrimSpace(string(b)))
}

func (m *dockerManager) composeApply(project, workingDir, filename, content string, forceRecreate, noStart bool, taskID string) (map[string]any, error) {
	logLine := func(line string) {
		if taskID != "" {
			m.taskAppendOutput(taskID, line)
		}
	}
	logLine("Parsing compose configuration for project " + project)
	doc, err := dockerComposeParseYAML(project, content)
	if err != nil {
		return nil, err
	}
	if derr := composeDocErrors(doc); derr != nil {
		msg := dStr(derr["message"])
		if msg == "" {
			msg = "compose configuration invalid"
		}
		return nil, fmt.Errorf("%s", msg)
	}
	proj := doc.project
	existingAll, err := m.composeAllContainers()
	if err != nil {
		return nil, err
	}
	existingByService := map[string]map[string]any{}
	for _, it := range existingAll {
		c := dMap(it)
		if c == nil || dStr(c["compose_project"]) != proj {
			continue
		}
		svc := dStr(c["compose_service"])
		if svc == "" {
			continue
		}
		if _, ok := existingByService[svc]; !ok {
			existingByService[svc] = c
		}
	}
	if forceRecreate {
		removedCount := 0
		svcKeys := make([]string, 0, len(existingByService))
		for k := range existingByService {
			svcKeys = append(svcKeys, k)
		}
		sort.Strings(svcKeys)
		for _, k := range svcKeys {
			c := existingByService[k]
			id := dStr(c["Id"])
			logLine("Removing existing container " + id)
			if err := m.composeRemoveContainer(id); err != nil {
				return nil, err
			}
			removedCount++
			if taskID != "" {
				m.taskSetProgress(taskID, 5+removedCount, "removing old containers")
			}
		}
		existingByService = map[string]map[string]any{}
	}
	serviceNets := map[string][]string{}
	ensuredNets := map[string]string{}
	for _, s := range doc.services {
		if s.networkMode != "" {
			serviceNets[s.name] = nil
			continue
		}
		if len(s.networks) == 0 {
			resolved, composeName, ext := doc.networkResolved("default")
			if _, ok := ensuredNets[resolved]; !ok {
				id, nerr := m.composeEnsureNetwork(resolved, proj, composeName, ext)
				if nerr != nil {
					return nil, nerr
				}
				ensuredNets[resolved] = id
				logLine("Network ready: " + resolved)
			}
			serviceNets[s.name] = []string{resolved}
		} else {
			var names []string
			for _, n := range s.networks {
				resolved, composeName, ext := doc.networkResolved(n)
				if _, ok := ensuredNets[resolved]; !ok {
					id, nerr := m.composeEnsureNetwork(resolved, proj, composeName, ext)
					if nerr != nil {
						return nil, nerr
					}
					ensuredNets[resolved] = id
					logLine("Network ready: " + resolved)
				}
				names = append(names, resolved)
			}
			serviceNets[s.name] = names
		}
	}
	for _, s := range doc.services {
		for _, spec := range s.volumes {
			parts := strings.Split(spec, ":")
			if len(parts) < 2 {
				continue
			}
			src := strings.TrimSpace(parts[0])
			if src == "" || strings.HasPrefix(src, "/") || strings.HasPrefix(src, ".") || strings.HasPrefix(src, "~") {
				continue
			}
			resolved, composeName, ext := doc.volumeResolved(src)
			marker := "vol:" + resolved
			if _, ok := ensuredNets[marker]; !ok {
				if verr := m.composeEnsureVolume(resolved, proj, composeName, ext); verr != nil {
					return nil, verr
				}
				ensuredNets[marker] = resolved
				logLine("Volume ready: " + resolved)
			}
		}
	}
	for _, s := range doc.services {
		if _, ok := existingByService[s.name]; ok {
			continue
		}
		logLine("Ensuring image: " + s.image)
		if ierr := m.composeEnsureImage(s.image); ierr != nil {
			return nil, ierr
		}
	}
	var results []any
	for idx, s := range doc.services {
		if existing, ok := existingByService[s.name]; ok {
			id := dStr(existing["Id"])
			name := dStr(existing["name"])
			stateStr := dStr(existing["State"])
			action := "reused"
			if !noStart && stateStr != "running" {
				st, b, serr := m.doJSON("POST", "/containers/"+dockerEnc(id)+"/start", map[string]any{})
				if serr != nil {
					return nil, serr
				}
				if (st >= 200 && st < 300) || st == 304 {
					action = "started"
				} else {
					return nil, fmt.Errorf("start container %s HTTP %d: %s", name, st, strings.TrimSpace(string(b)))
				}
			}
			logLine(fmt.Sprintf("Service %s: %s container %s", s.name, action, name))
			results = append(results, map[string]any{"service": s.name, "name": name, "id": id, "action": action, "status": "ok"})
			continue
		}
		nets := serviceNets[s.name]
		payload := m.composeServicePayload(doc, s, workingDir, filename, s.image, nets)
		containerName := s.containerName
		if containerName == "" {
			containerName = proj + "-" + s.name + "-1"
		}
		status, b, cerr := m.doJSON("POST", "/containers/create?name="+dockerEnc(containerName), payload)
		if cerr != nil {
			return nil, cerr
		}
		if status < 200 || status >= 300 {
			return nil, fmt.Errorf("create container %s HTTP %d: %s", containerName, status, strings.TrimSpace(string(b)))
		}
		cv, jerr := dockerJSONMap(status, b)
		if jerr != nil {
			return nil, jerr
		}
		id := dStr(cv["Id"])
		if id == "" {
			return nil, fmt.Errorf("create container %s returned no id", containerName)
		}
		logLine(fmt.Sprintf("Service %s: created container %s", s.name, containerName))
		if len(nets) > 1 {
			for _, net := range nets[1:] {
				st, nb, nerr := m.doJSON("POST", "/networks/"+dockerEnc(net)+"/connect", map[string]any{"Container": id, "EndpointConfig": map[string]any{}})
				if nerr != nil {
					return nil, nerr
				}
				if st < 200 || st >= 300 {
					return nil, fmt.Errorf("connect container to network %s HTTP %d: %s", net, st, strings.TrimSpace(string(nb)))
				}
			}
		}
		started := false
		if !noStart {
			st, sb, serr := m.doJSON("POST", "/containers/"+dockerEnc(id)+"/start", map[string]any{})
			if serr != nil {
				return nil, serr
			}
			if (st >= 200 && st < 300) || st == 304 {
				started = true
			} else {
				return nil, fmt.Errorf("start container %s HTTP %d: %s", containerName, st, strings.TrimSpace(string(sb)))
			}
			logLine(fmt.Sprintf("Service %s: started container %s", s.name, containerName))
		}
		if taskID != "" {
			pct := (idx + 1) * 90 / len(doc.services)
			if pct > 95 {
				pct = 95
			}
			if pct < 10 {
				pct = 10
			}
			m.taskSetProgress(taskID, pct, "service "+s.name+" ready")
		}
		act := "created"
		stateVal := "created"
		if started {
			act = "created_and_started"
			stateVal = "running"
		}
		results = append(results, map[string]any{
			"service": s.name, "name": containerName, "id": id, "action": act, "status": "ok", "state": stateVal,
		})
	}
	logLine(fmt.Sprintf("Compose project %s deployed (%d services)", proj, len(doc.services)))
	svcNames := make([]string, 0, len(doc.services))
	for _, s := range doc.services {
		svcNames = append(svcNames, s.name)
	}
	netNames := []string{}
	for k := range ensuredNets {
		if !strings.HasPrefix(k, "vol:") {
			netNames = append(netNames, k)
		}
	}
	sort.Strings(netNames)
	if results == nil {
		results = []any{}
	}
	return map[string]any{
		"status": "success", "action": "up", "project": proj,
		"services": dStringSliceToAny(svcNames), "containers": results, "networks": dStringSliceToAny(netNames),
	}, nil
}

func (m *dockerManager) composeSpawnApply(kind, project, workingDir, filename, content string, forceRecreate, noStart bool) (string, map[string]any) {
	task := m.newTask(kind, "starting compose project "+project)
	taskID := m.taskPush(task)
	go func() {
		result, err := m.composeApply(project, workingDir, filename, content, forceRecreate, noStart, taskID)
		if err != nil {
			m.taskFail(taskID, err.Error(), map[string]any{"error": err.Error()})
			return
		}
		m.taskUpdate(taskID, "success", 100, "compose project "+project+" deployed", result)
	}()
	snap := m.taskSnapshot(taskID)
	if snap == nil {
		snap = task
	}
	return taskID, snap
}

func (m *dockerManager) composeRemoveProjectNetworks(project string) []string {
	var removed []string
	status, b, err := m.doJSON("GET", "/networks", nil)
	if err != nil || status >= 400 {
		return removed
	}
	v, jerr := dockerJSONAny(status, b)
	if jerr != nil {
		return removed
	}
	for _, it := range dArr(v) {
		n := dMap(it)
		if n == nil {
			continue
		}
		labels := dMap(n["Labels"])
		if labels == nil || dStr(labels["com.docker.compose.project"]) != project {
			continue
		}
		id := dStr(n["Id"])
		if id == "" {
			continue
		}
		st, _, derr := m.doJSON("DELETE", "/networks/"+dockerEnc(id), nil)
		if derr == nil && st >= 200 && st < 300 {
			removed = append(removed, dStr(n["Name"]))
		}
	}
	return removed
}

func (m *dockerManager) composeDo(action, project string, body map[string]any) map[string]any {
	baseAction := strings.TrimSuffix(action, "-async")
	isAsync := strings.HasSuffix(action, "-async")
	if pn := composeProjectNameOf(body); pn != "" {
		project = pn
	}
	if baseAction == "start" || baseAction == "stop" || baseAction == "restart" || baseAction == "up" || baseAction == "down" {
		containers, err := m.composeProjectContainers(project)
		if err != nil {
			return map[string]any{"ret": 1, "msg": err.Error(), "action": action, "project": project}
		}
		explicitContent := false
		for _, k := range []string{"compose_content", "composeContent", "content"} {
			if strings.TrimSpace(dStr(body[k])) != "" {
				explicitContent = true
			}
		}
		forceRecreate := dBool(body["force_recreate"])
		noStart := dBool(body["no_start"]) || dBool(body["preserve_lifecycle"])
		if (baseAction == "up" || baseAction == "start") && (forceRecreate || len(containers) == 0 || explicitContent) {
			resolvedProject, workingDir, filename := m.composeResolveProject(body, project)
			if content, ok := m.composeResolveContent(body, resolvedProject, workingDir, filename); ok {
				if serr := m.composeStoreSave(resolvedProject, workingDir, filename, content); serr != nil {
					return map[string]any{"ret": 1, "msg": serr.Error(), "action": action, "project": resolvedProject}
				}
				if isAsync {
					kind := "compose_create"
					if baseAction == "start" {
						kind = "compose_start"
					}
					taskID, task := m.composeSpawnApply(kind, resolvedProject, workingDir, filename, content, forceRecreate, noStart)
					return map[string]any{"ret": 0, "task_id": taskID, "task": task, "project": resolvedProject}
				}
				res, aerr := m.composeApply(resolvedProject, workingDir, filename, content, forceRecreate, noStart, "")
				if aerr != nil {
					return map[string]any{"ret": 1, "msg": aerr.Error(), "action": baseAction, "project": resolvedProject}
				}
				cs := res["containers"]
				if cs == nil {
					cs = []any{}
				}
				return map[string]any{"ret": 0, "action": baseAction, "project": resolvedProject, "status": "success", "result": res, "containers": cs}
			}
			if len(containers) == 0 {
				return map[string]any{"ret": 1, "msg": "compose config not found for project: " + project, "action": action, "project": project}
			}
		}
		if len(containers) == 0 {
			return map[string]any{"ret": 1, "msg": "compose project not found: " + project, "action": action, "project": project}
		}
		kind := "compose"
		switch baseAction {
		case "start", "up":
			kind = "compose_start"
		case "stop":
			kind = "compose_stop"
		case "restart":
			kind = "compose_restart"
		case "down":
			kind = "compose_down"
		}
		task := m.newTask(kind, baseAction+" compose project "+project)
		taskID := m.taskPush(task)
		results := []any{}
		var errs []string
		for _, it := range containers {
			c := dMap(it)
			id := dStr(c["Id"])
			name := dStr(c["name"])
			stateStr := dStr(c["State"])
			ok := true
			message := ""
			if baseAction == "start" || baseAction == "up" {
				if stateStr != "running" {
					st, b, e := m.doJSON("POST", "/containers/"+dockerEnc(id)+"/start", map[string]any{})
					if e != nil {
						ok, message = false, e.Error()
					} else if !((st >= 200 && st < 300) || st == 304) {
						ok, message = false, fmt.Sprintf("HTTP %d: %s", st, strings.TrimSpace(string(b)))
					}
				}
			} else if baseAction == "stop" || baseAction == "down" {
				if stateStr == "running" || stateStr == "paused" {
					if stateStr == "paused" {
						_, _, _ = m.doJSON("POST", "/containers/"+dockerEnc(id)+"/unpause", map[string]any{})
					}
					st, b, e := m.doJSON("POST", "/containers/"+dockerEnc(id)+"/stop?t=10", map[string]any{})
					if e != nil {
						ok, message = false, e.Error()
					} else if !((st >= 200 && st < 300) || st == 304) {
						ok, message = false, fmt.Sprintf("HTTP %d: %s", st, strings.TrimSpace(string(b)))
					}
				}
				if baseAction == "down" && ok {
					if e := m.composeRemoveContainer(id); e != nil {
						ok, message = false, e.Error()
					}
				}
			} else if baseAction == "restart" {
				st, b, e := m.doJSON("POST", "/containers/"+dockerEnc(id)+"/restart?t=10", map[string]any{})
				if e != nil {
					ok, message = false, e.Error()
				} else if !((st >= 200 && st < 300) || st == 304) {
					ok, message = false, fmt.Sprintf("HTTP %d: %s", st, strings.TrimSpace(string(b)))
				}
			}
			if !ok {
				errs = append(errs, name+": "+message)
			}
			statusTxt := baseAction
			if !ok {
				statusTxt = "failed"
			}
			results = append(results, map[string]any{"id": id, "name": name, "ok": ok, "status": statusTxt, "message": message})
		}
		if baseAction == "down" && len(errs) == 0 {
			if removed := m.composeRemoveProjectNetworks(project); len(removed) > 0 {
				m.taskAppendOutput(taskID, "Removed project networks: "+strings.Join(removed, ", "))
			}
		}
		status := "success"
		if len(errs) > 0 {
			anyOK := false
			for _, it := range results {
				if dBool(dMap(it)["ok"]) {
					anyOK = true
				}
			}
			if anyOK {
				status = "success_with_warnings"
			} else {
				status = "failed"
			}
		}
		result := map[string]any{"status": status, "action": baseAction, "project": project, "containers": results, "errors": dStringSliceToAny(errs)}
		taskStatus := "success"
		if status == "failed" {
			taskStatus = "failed"
		}
		m.taskUpdate(taskID, taskStatus, 100, baseAction+" compose project "+project, result)
		if isAsync {
			t := m.taskSnapshot(taskID)
			if t == nil {
				t = task
			}
			ret := 0
			if status == "failed" {
				ret = 1
			}
			return map[string]any{"ret": ret, "task_id": taskID, "task": t, "status": status, "result": result}
		}
		if status == "failed" {
			msg := "compose action failed"
			if len(errs) > 0 {
				msg = errs[0]
			}
			return map[string]any{"ret": 1, "msg": msg, "action": baseAction, "project": project, "result": result}
		}
		return map[string]any{"ret": 0, "action": baseAction, "project": project, "status": status, "result": result, "containers": results}
	}
	return map[string]any{"ret": 1, "msg": "compose action not available: " + action, "action": action, "project": project}
}

// ---- compose router ----

func (m *dockerManager) handleCompose(w http.ResponseWriter, r *http.Request, segs []string) bool {
	if len(segs) == 0 {
		return false
	}
	switch segs[0] {
	case "projects":
		if r.Method == http.MethodGet {
			m.composeProjects(w, r)
			return true
		}
	case "config":
		if r.Method == http.MethodGet || r.Method == http.MethodPost {
			m.composeConfig(w, r)
			return true
		}
	case "read-file":
		if r.Method == http.MethodPost {
			m.composeConfig(w, r)
			return true
		}
	case "update-config":
		if r.Method == http.MethodPost {
			m.composeUpdateConfig(w, r)
			return true
		}
	case "dockerfile":
		if r.Method == http.MethodPost {
			m.composeReadDockerfile(w, r)
			return true
		}
	case "update-dockerfile":
		if r.Method == http.MethodPost {
			m.composeUpdateDockerfile(w, r)
			return true
		}
	case "discover":
		if r.Method == http.MethodPost {
			m.composeDiscover(w, r)
			return true
		}
	case "containers-for-cron":
		if r.Method == http.MethodGet {
			m.composeContainersForCron(w, r)
			return true
		}
	case "preflight":
		if r.Method == http.MethodPost {
			m.composePreflight(w, r)
			return true
		}
	case "backup":
		if r.Method == http.MethodPost {
			m.composeBackup(w, r)
			return true
		}
		if len(segs) == 2 && segs[1] == "status" && r.Method == http.MethodGet {
			m.handleBackupStatus(w, r)
			return true
		}
		if len(segs) == 2 && segs[1] == "status" {
			if r.Method == http.MethodGet {
				m.handleBackupStatus(w, r)
			} else {
				m.fallback(w, r, "compose/backup/status")
			}
			return true
		}
	case "restore":
		if r.Method == http.MethodPost {
			m.composeRestore(w, r)
			return true
		}
	case "up-async", "down-async", "start-async", "stop-async", "restart", "up", "down", "start", "stop":
		if r.Method == http.MethodPost {
			b, _ := dockerReadBodyMap(r)
			project := composeProjectNameOf(b)
			writeJSON(w, 200, m.composeDo(segs[0], project, b))
			return true
		}
	}
	if segs[0] == "backup" {
		return false
	}
	key := segs[0]
	if len(segs) == 1 {
		m.fallback(w, r, "compose/"+key)
		return true
	}
	switch segs[1] {
	case "backup":
		if len(segs) == 3 && segs[2] == "cancel" && r.Method == http.MethodDelete {
			writeJSON(w, 200, map[string]any{"ret": 0, "cancelled": true, "status": "idle", "project": key})
			return true
		}
	case "backups":
		if len(segs) == 2 {
			switch r.Method {
			case http.MethodGet:
				m.composeBackupsList(w, r, key)
				return true
			case http.MethodDelete:
				m.composeBackupDelete(w, r, key)
				return true
			}
		}
		if len(segs) == 3 {
			switch segs[2] {
			case "all":
				if r.Method == http.MethodDelete {
					m.composeBackupDeleteAll(w, r, key)
					return true
				}
			case "download.tar.gz":
				if r.Method == http.MethodGet {
					m.composeBackupDownload(w, r, key)
					return true
				}
			case "restore":
				if r.Method == http.MethodPost {
					m.composeBackupRestore(w, r, key)
					return true
				}
			case "upload":
				if r.Method == http.MethodPost {
					m.composeBackupUpload(w, r, key)
					return true
				}
			}
		}
	case "logs":
		if r.Method == http.MethodGet || r.Method == http.MethodPost {
			m.composeLogs(w, r, key)
			return true
		}
	case "ps":
		if r.Method == http.MethodGet {
			m.composePS(w, r, key)
			return true
		}
	default:
		if r.Method == http.MethodPost {
			b, _ := dockerReadBodyMap(r)
			pn := composeProjectNameOf(b)
			project := pn
			if project == "" {
				project = key
			}
			writeJSON(w, 200, m.composeDo(segs[1], project, b))
			return true
		}
	}
	return false
}

func (m *dockerManager) composePS(w http.ResponseWriter, r *http.Request, key string) {
	name := dQuery(r, "name")
	if name == "" {
		name = key
	}
	project := name
	if project == "" {
		project = dQuery(r, "path")
	}
	list, err := m.composeProjectContainers(project)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	if list == nil {
		list = []any{}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "project": project, "containers": list, "list": list})
}

func (m *dockerManager) composeLogs(w http.ResponseWriter, r *http.Request, key string) {
	b, _ := dockerReadBodyMap(r)
	project := composeProjectNameOf(b)
	if project == "" {
		project = key
	}
	tail := int64(200)
	if v := dNum(b["tail"]); v > 0 {
		tail = int64(v)
	}
	if tail > 5000 {
		tail = 5000
	}
	containers, err := m.composeProjectContainers(project)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	if len(containers) == 0 {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "compose project not found: " + project})
		return
	}
	var combined strings.Builder
	items := []any{}
	for _, it := range containers {
		c := dMap(it)
		id := dStr(c["Id"])
		name := dStr(c["name"])
		path := fmt.Sprintf("/containers/%s/logs?stdout=1&stderr=1&tail=%d&timestamps=1", dockerEnc(id), tail)
		st, lb, lerr := m.doJSON("GET", path, nil)
		logs := ""
		if lerr == nil && st < 400 {
			logs = dockerDecodeLogs(lb)
		}
		if logs != "" {
			combined.WriteString("==> " + name + " <==\n" + logs + "\n")
		}
		items = append(items, map[string]any{"id": id, "name": name, "logs": logs})
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "project": project, "logs": combined.String(), "containers": items, "list": items})
}

func (m *dockerManager) composeProjects(w http.ResponseWriter, r *http.Request) {
	status, b, err := m.doJSON("GET", "/containers/json?all=1", nil)
	if err != nil {
		writeJSON(w, 200, dockerUnavailableWith(err))
		return
	}
	v, jerr := dockerJSONAny(status, b)
	if jerr != nil {
		writeJSON(w, 200, dockerUnavailableWith(jerr))
		return
	}
	var containers []map[string]any
	for _, it := range dArr(v) {
		if cv := dockerContainerView(it); cv != nil {
			containers = append(containers, cv)
		}
	}
	byProject := map[string][]map[string]any{}
	for _, c := range containers {
		p := dStr(c["compose_project"])
		if p == "" {
			continue
		}
		byProject[p] = append(byProject[p], c)
	}
	names := make([]string, 0, len(byProject))
	for n := range byProject {
		names = append(names, n)
	}
	sort.Strings(names)
	out := []any{}
	seen := map[string]bool{}
	for _, name := range names {
		list := byProject[name]
		seen[name] = true
		total := len(list)
		running := 0
		for _, c := range list {
			if dStr(c["State"]) == "running" {
				running++
			}
		}
		stopped := total - running
		statusTxt := "partial"
		if total > 0 && running == total {
			statusTxt = "running"
		} else if running == 0 {
			statusTxt = "stopped"
		}
		var services, cnames []string
		details := []any{}
		workingDir := ""
		var configFiles []string
		for _, c := range list {
			svc := dStr(c["compose_service"])
			if svc != "" {
				found := false
				for _, s := range services {
					if s == svc {
						found = true
					}
				}
				if !found {
					services = append(services, svc)
				}
			}
			cname := dStr(c["name"])
			cnames = append(cnames, cname)
			if workingDir == "" {
				if labels := dMap(c["Labels"]); labels != nil {
					if wd := dStr(labels["com.docker.compose.project.working_dir"]); wd != "" {
						workingDir = wd
					}
					if cf := dStr(labels["com.docker.compose.project.config_files"]); cf != "" {
						for _, s := range strings.Split(cf, ",") {
							s = strings.TrimSpace(s)
							if s != "" {
								configFiles = append(configFiles, s)
							}
						}
					}
				}
			}
			details = append(details, map[string]any{
				"id": c["Id"], "name": cname, "service": svc, "state": c["State"], "status": c["Status"], "image": c["Image"],
			})
		}
		meta := m.composeMetaRead(name)
		if workingDir == "" && meta != nil {
			workingDir = dStr(meta["working_dir"])
		}
		firstCfg := ""
		if len(configFiles) > 0 {
			firstCfg = configFiles[0]
		}
		cfgName := "docker-compose.yml"
		if firstCfg != "" {
			cfgName = dockerPathBasename(firstCfg)
		} else if meta != nil && dStr(meta["config_file_name"]) != "" {
			cfgName = dStr(meta["config_file_name"])
		}
		projectPath := workingDir
		if projectPath == "" {
			if firstCfg != "" {
				projectPath = dockerPathParent(firstCfg)
			} else if meta != nil {
				projectPath = dStr(meta["working_dir"])
			}
		}
		fileExistsFlag := (firstCfg != "" && fileExists(firstCfg))
		if !fileExistsFlag {
			_, fileExistsFlag = m.composeStoreFind(name, projectPath, cfgName)
		}
		var configAccess any = "ok"
		if !fileExistsFlag {
			p := strings.TrimRight(projectPath, "/") + "/" + cfgName
			if firstCfg != "" {
				p = firstCfg
			}
			configAccess = map[string]any{"available": false, "code": "compose_config_missing", "path": p}
		}
		out = append(out, map[string]any{
			"name": name, "Name": name, "path": projectPath, "Path": projectPath, "working_dir": workingDir,
			"configFileName": cfgName, "configFiles": dStringSliceToAny(configFiles), "compose_files": dStringSliceToAny(configFiles),
			"compose_file": firstCfg, "configAccess": configAccess, "status": statusTxt, "Status": statusTxt,
			"services": dStringSliceToAny(services), "Services": dStringSliceToAny(services),
			"containers": total, "Containers": total, "runningContainers": running, "stoppedContainers": stopped,
			"containerNames": dStringSliceToAny(cnames), "containerDetails": details,
		})
	}
	root := m.composeStoreRoot()
	if des, err := os.ReadDir(root); err == nil {
		for _, de := range des {
			if !de.IsDir() {
				continue
			}
			dir := filepath.Join(root, de.Name())
			meta := map[string]any{}
			if mb, err := os.ReadFile(filepath.Join(dir, "meta.json")); err == nil {
				_ = json.Unmarshal(mb, &meta)
			}
			name := strings.TrimSpace(dStr(meta["project_name"]))
			if name == "" {
				name = de.Name()
			}
			if name == "" || seen[name] {
				continue
			}
			workingDir := strings.TrimRight(dStr(meta["working_dir"]), "/")
			cfgName := dStr(meta["config_file_name"])
			if cfgName == "" {
				cfgName = "docker-compose.yml"
			}
			cfgPath := dir + "/" + cfgName
			pathOut := dir
			if workingDir != "" {
				cfgPath = workingDir + "/" + cfgName
				pathOut = workingDir
			}
			var services []string
			if content, ok := m.composeStoreFind(name, workingDir, cfgName); ok {
				if doc, derr := dockerComposeParseYAML(name, content); derr == nil {
					for _, s := range doc.services {
						services = append(services, s.name)
					}
				}
			}
			out = append(out, map[string]any{
				"name": name, "Name": name, "path": pathOut, "Path": pathOut, "working_dir": workingDir,
				"configFileName": cfgName, "configFiles": []any{cfgPath}, "compose_files": []any{cfgPath},
				"compose_file": cfgPath, "configAccess": "ok", "status": "stopped", "Status": "stopped",
				"services": dStringSliceToAny(services), "Services": dStringSliceToAny(services),
				"containers": 0, "Containers": 0, "runningContainers": 0, "stoppedContainers": 0,
				"containerNames": []any{}, "containerDetails": []any{},
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return dStr(dMap(out[i])["name"]) < dStr(dMap(out[j])["name"])
	})
	writeJSON(w, 200, map[string]any{"ret": 0, "projects": out, "list": out})
}

func (m *dockerManager) composeContainersForCron(w http.ResponseWriter, r *http.Request) {
	status, b, err := m.doJSON("GET", "/containers/json?all=1", nil)
	if err != nil {
		writeJSON(w, 200, dockerUnavailableWith(err))
		return
	}
	v, jerr := dockerJSONAny(status, b)
	if jerr != nil {
		writeJSON(w, 200, dockerUnavailableWith(jerr))
		return
	}
	list := []any{}
	for _, it := range dArr(v) {
		if cv := dockerContainerView(it); cv != nil && dStr(cv["compose_project"]) != "" {
			list = append(list, cv)
		}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "list": list, "containers": list})
}

func (m *dockerManager) composeConfig(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	project, workingDir, filename := m.composeResolveProject(b, "")
	content, ok := m.composeResolveContent(b, project, workingDir, filename)
	if !ok {
		content, ok = m.composeReadContent(project, workingDir, filename)
	}
	if !ok {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": fmt.Sprintf("read compose file failed: not found (project %s)", project), "filename": filename})
		return
	}
	rev := sha256Hex(content)
	path := filename
	if workingDir != "" {
		path = strings.TrimRight(workingDir, "/") + "/" + filename
	}
	writeJSON(w, 200, map[string]any{
		"ret": 0, "path": path, "filename": filename, "content": content, "config": content, "revision": rev,
		"project": map[string]any{"name": project, "path": workingDir},
	})
}

func (m *dockerManager) composeUpdateConfig(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	project, workingDir, filename := m.composeResolveProject(b, "")
	content := dStr(b["content"])
	if content == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "content is required"})
		return
	}
	newRev := sha256Hex(content)
	expected := strings.TrimSpace(dStr(b["expected_revision"]))
	if expected != "" {
		if cur, ok := m.composeReadContent(project, workingDir, filename); ok {
			curRev := sha256Hex(cur)
			if curRev != expected {
				writeJSON(w, 200, map[string]any{"ret": 1, "code": "compose_config_conflict", "msg": "compose config changed since it was loaded", "revision": curRev})
				return
			}
		}
	}
	if err := m.composeStoreSave(project, workingDir, filename, content); err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "project": project})
		return
	}
	path := filename
	if workingDir != "" {
		path = strings.TrimRight(workingDir, "/") + "/" + filename
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "path": path, "filename": filename, "revision": newRev, "saved": true, "project": project})
}

func (m *dockerManager) composeReadDockerfile(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	project, workingDir, _ := m.composeResolveProject(b, "")
	wd := workingDir
	if wd == "" {
		wd = composeWorkingDirOf(b)
	}
	content, ok := m.composeReadContent(project, wd, "Dockerfile")
	if !ok {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "Dockerfile not found"})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "path": strings.TrimRight(wd, "/") + "/Dockerfile", "content": content, "revision": sha256Hex(content)})
}

func (m *dockerManager) composeUpdateDockerfile(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	project, workingDir, _ := m.composeResolveProject(b, "")
	wd := workingDir
	if wd == "" {
		wd = composeWorkingDirOf(b)
	}
	if wd == "" && project == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "project_path is required"})
		return
	}
	content := dStr(b["content"])
	composeHostWrite(wd, "Dockerfile", content)
	pn := project
	if pn == "" {
		pn = "project"
	}
	dir := m.composeProjectDir(pn)
	_ = os.MkdirAll(dir, 0o755)
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(content), 0o644); err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "write Dockerfile failed"})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "path": strings.TrimRight(wd, "/") + "/Dockerfile", "saved": true})
}

func (m *dockerManager) composePreflight(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	project, workingDir, filename := m.composeResolveProject(b, "")
	if f := strings.TrimSpace(dStr(b["filename"])); f != "" {
		filename = dockerPathBasename(f)
	}
	content, ok := m.composeResolveContent(b, project, workingDir, filename)
	if !ok {
		writeJSON(w, 200, map[string]any{
			"ret": 1, "code": "compose_config_missing",
			"msg":     fmt.Sprintf("compose file not found: %s/%s", strings.TrimRight(workingDir, "/"), filename),
			"project": project,
		})
		return
	}
	rev := sha256Hex(content)
	inputRevision := "v2:" + rev
	expectedRev := strings.TrimSpace(dStr(b["expected_revision"]))
	if expectedRev != "" && expectedRev != rev {
		writeJSON(w, 200, map[string]any{"ret": 1, "code": "compose_config_conflict", "msg": "compose config changed since it was loaded", "revision": rev})
		return
	}
	expectedInput := strings.TrimSpace(dStr(b["expected_input_revision"]))
	if expectedInput != "" && expectedInput != inputRevision {
		writeJSON(w, 200, map[string]any{"ret": 1, "code": "compose_config_conflict", "msg": "compose config changed since preflight", "input_revision": inputRevision})
		return
	}
	doc, derr := dockerComposeParseYAML(project, content)
	if derr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "code": "compose_config_invalid", "msg": derr.Error(), "project": project, "revision": rev})
		return
	}
	if errCheck := composeDocErrors(doc); errCheck != nil {
		check := map[string]any{}
		for k, v := range errCheck {
			check[k] = v
		}
		check["provider"] = "builtin"
		check["input_revision"] = inputRevision
		check["input_hash"] = rev
		check["build_runtime"] = map[string]any{"builder": "none", "reason_code": "compose_build_unsupported"}
		check["network_renames"] = []any{}
		check["network_changes"] = []any{}
		check["project_name"] = doc.project
		check["config_files"] = []any{strings.TrimRight(workingDir, "/") + "/" + filename}
		writeJSON(w, 200, map[string]any{"ret": 0, "schema_version": 1, "check": check})
		return
	}
	services := []string{}
	buildServices := []string{}
	allBuildWithImage := true
	for _, s := range doc.services {
		services = append(services, s.name)
		if s.hasBuild {
			buildServices = append(buildServices, s.name)
			if s.image == "" {
				allBuildWithImage = false
			}
		}
	}
	var buildRuntime map[string]any
	switch {
	case len(buildServices) == 0:
		buildRuntime = map[string]any{"builder": "none", "reason_code": "not_required"}
	case allBuildWithImage:
		buildRuntime = map[string]any{"builder": "none", "reason_code": "image_prebuilt"}
	default:
		buildRuntime = map[string]any{"builder": "none", "reason_code": "compose_build_unsupported"}
	}
	filePath := filename
	if workingDir != "" {
		filePath = strings.TrimRight(workingDir, "/") + "/" + filename
	}
	check := map[string]any{
		"state": "validated", "provider": "builtin", "input_revision": inputRevision, "input_hash": rev,
		"project_name": doc.project, "config_file_name": filename, "config_files": []any{filePath},
		"services": dStringSliceToAny(services), "build_runtime": buildRuntime,
		"network_renames": []any{}, "network_changes": []any{}, "errors": []any{}, "warnings": []any{},
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "schema_version": 1, "check": check, "project": doc.project, "revision": rev})
}

func dockerProjectScanFiles(root string, depth int, out *[]map[string]any) {
	if depth > 3 || len(*out) > 200 {
		return
	}
	des, err := os.ReadDir(root)
	if err != nil {
		return
	}
	names := make([]string, 0, len(des))
	for _, de := range des {
		names = append(names, de.Name())
	}
	sort.Strings(names)
	var composeFiles []string
	for _, n := range names {
		p := filepath.Join(root, n)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			switch n {
			case "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml":
				composeFiles = append(composeFiles, p)
			}
		}
	}
	if len(composeFiles) > 0 {
		*out = append(*out, map[string]any{"name": filepath.Base(root), "files": composeFiles})
	}
	for _, n := range names {
		p := filepath.Join(root, n)
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			if n == ".git" || n == "node_modules" || n == ".cache" {
				continue
			}
			dockerProjectScanFiles(p, depth+1, out)
		}
	}
}

func (m *dockerManager) composeDiscover(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	cfg := m.configMap()
	configured := dStr(cfg["compose_discover_path"])
	scanPath := dFirstString(b, "scan_path", "path")
	if scanPath == "" {
		scanPath = configured
	}
	scanPath = strings.TrimSpace(scanPath)
	if scanPath == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "scan_path is required"})
		return
	}
	if !fileExists(scanPath) {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "path does not exist: " + scanPath})
		return
	}
	var found []map[string]any
	dockerProjectScanFiles(scanPath, 0, &found)
	projects := []any{}
	for _, it := range found {
		name := dStr(it["name"])
		files := dStringList(it["files"])
		first := ""
		if len(files) > 0 {
			first = files[0]
		}
		dir := dockerPathParent(first)
		var services []string
		if cb, err := os.ReadFile(first); err == nil {
			if doc, derr := dockerComposeParseYAML(name, string(cb)); derr == nil {
				for _, s := range doc.services {
					services = append(services, s.name)
				}
			}
		}
		projects = append(projects, map[string]any{
			"name": name, "path": dir, "compose_file": first, "compose_files": dStringSliceToAny(files),
			"working_dir": dir, "selected_compose_file": first, "services": dStringSliceToAny(services),
		})
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "projects": projects, "list": projects})
}

// ---- Compose backups ----

func (m *dockerManager) composeBackupDir(project string) string {
	dir := filepath.Join(m.configuredPath("compose_backup_path", "backups/compose"), composeStoreDirname(project))
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

func (m *dockerManager) composeCollectFiles(project, workingDir, filename string) ([]dockerTarFile, error) {
	meta := m.composeMetaRead(project)
	var names []string
	addName := func(n string) {
		if n == "" {
			return
		}
		for _, x := range names {
			if x == n {
				return
			}
		}
		names = append(names, n)
	}
	if meta != nil {
		for _, f := range dStringList(meta["files"]) {
			addName(f)
		}
		addName(dStr(meta["config_file_name"]))
	}
	wd := workingDir
	if wd == "" && meta != nil {
		wd = dStr(meta["working_dir"])
	}
	if len(names) == 0 {
		if filename == "" {
			filename = "docker-compose.yml"
		}
		names = append(names, filename)
	}
	fname := filename
	if fname == "" {
		fname = names[0]
	}
	var files []dockerTarFile
	for _, n := range names {
		if c, ok := m.composeReadContent(project, wd, n); ok {
			files = append(files, dockerTarFile{name: n, data: []byte(c)})
		}
	}
	if len(files) == 0 {
		if c, ok := m.composeReadContent(project, wd, fname); ok {
			files = append(files, dockerTarFile{name: fname, data: []byte(c)})
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("compose config not found for project %s", project)
	}
	fileList := make([]string, 0, len(files))
	for _, f := range files {
		fileList = append(fileList, f.name)
	}
	cfgName := filename
	if cfgName == "" {
		cfgName = files[0].name
	}
	manifest := map[string]any{"project_name": project, "working_dir": wd, "config_file_name": cfgName, "files": dStringSliceToAny(fileList)}
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	files = append(files, dockerTarFile{name: "lucky-compose-manifest.json", data: mb})
	return files, nil
}

func (m *dockerManager) composeBackup(w http.ResponseWriter, r *http.Request) {
	b, _ := dockerReadBodyMap(r)
	project, workingDir, filename := m.composeResolveProject(b, "")
	if project == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "project_name is required"})
		return
	}
	files, err := m.composeCollectFiles(project, workingDir, filename)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error(), "project": project})
		return
	}
	tarBytes := dockerTarBuild(files)
	gz, gerr := dockerGzipBytes(tarBytes)
	if gerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": gerr.Error(), "project": project})
		return
	}
	dir := m.composeBackupDir(project)
	stamp := time.Now().Format("20060102-150405")
	fname := fmt.Sprintf("%s-backup-%s.tar.gz", composeStoreDirname(project), stamp)
	if fileExists(filepath.Join(dir, fname)) {
		fname = fmt.Sprintf("%s-backup-%s-%s.tar.gz", composeStoreDirname(project), stamp, randomHex(2))
	}
	if werr := os.WriteFile(filepath.Join(dir, fname), gz, 0o644); werr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "write compose backup failed: " + werr.Error(), "project": project})
		return
	}
	maxN := dockerConfigMaxFor(m, project, "compose_backup_max_per_project", "compose_backup_default_max")
	if maxN < 1 {
		maxN = 1
	}
	des, _ := os.ReadDir(dir)
	var entries []string
	for _, de := range des {
		if !de.IsDir() {
			entries = append(entries, de.Name())
		}
	}
	sort.Strings(entries)
	for len(entries) > maxN {
		_ = os.Remove(filepath.Join(dir, entries[0]))
		entries = entries[1:]
	}
	now := dockerNowRFC3339()
	writeJSON(w, 200, map[string]any{
		"ret": 0, "status": "queued", "queued": true, "project": project, "project_name": project,
		"backup": map[string]any{"name": fname, "size": len(gz), "created_at": now},
		"name":   fname, "size": len(gz),
	})
}

func (m *dockerManager) composeBackupsList(w http.ResponseWriter, r *http.Request, key string) {
	project := key
	if s, err := dockerSafeComponent(key); err == nil {
		project = s
	}
	dir := m.composeBackupDir(project)
	backups := dockerBackupEntries(dir)
	writeJSON(w, 200, map[string]any{"ret": 0, "project": project, "project_name": project, "backups": backups, "list": backups})
}

func (m *dockerManager) composeBackupDeleteAll(w http.ResponseWriter, r *http.Request, key string) {
	project := key
	if s, err := dockerSafeComponent(key); err == nil {
		project = s
	}
	dir := m.composeBackupDir(project)
	removed := 0
	if des, err := os.ReadDir(dir); err == nil {
		for _, de := range des {
			if os.Remove(filepath.Join(dir, de.Name())) == nil {
				removed++
			}
		}
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "deleted": true, "removed": removed, "project": project})
}

func (m *dockerManager) composeBackupDelete(w http.ResponseWriter, r *http.Request, key string) {
	project := key
	if s, err := dockerSafeComponent(key); err == nil {
		project = s
	}
	b, _ := dockerReadBodyMap(r)
	backup := dockerParseBackupName(b)
	dir := m.composeBackupDir(project)
	if backup == "" || backup == "all" {
		removed := 0
		if des, err := os.ReadDir(dir); err == nil {
			for _, de := range des {
				if os.Remove(filepath.Join(dir, de.Name())) == nil {
					removed++
				}
			}
		}
		writeJSON(w, 200, map[string]any{"ret": 0, "deleted": true, "removed": removed, "project": project})
		return
	}
	safe, err := dockerSafeComponent(backup)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	if err := os.Remove(filepath.Join(dir, safe)); err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "delete backup failed: " + err.Error(), "backup": safe})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "deleted": true, "backup": safe, "project": project})
}

func (m *dockerManager) composeBackupDownload(w http.ResponseWriter, r *http.Request, key string) {
	project := key
	if s, err := dockerSafeComponent(key); err == nil {
		project = s
	}
	backup, err := dockerSafeComponent(dQuery(r, "backup"))
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	path := filepath.Join(m.composeBackupDir(project), backup)
	data, rerr := os.ReadFile(path)
	if rerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "read backup failed: " + rerr.Error(), "project": project, "backup": backup})
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", strings.ReplaceAll(backup, "\"", "_")))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(200)
	_, _ = w.Write(data)
}

func (m *dockerManager) composeBackupUpload(w http.ResponseWriter, r *http.Request, key string) {
	project := key
	if s, err := dockerSafeComponent(key); err == nil {
		project = s
	}
	body, _ := dockerReadBody(r, 0)
	parsed := dockerParseMultipart(r.Header.Get("Content-Type"), body)
	if parsed.file == nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing uploaded backup file"})
		return
	}
	fname := strings.TrimSpace(parsed.fileName)
	if fname == "" {
		fname = fmt.Sprintf("%s-backup-%s.tar.gz", composeStoreDirname(project), time.Now().Format("20060102-150405"))
	}
	lower := strings.ToLower(fname)
	if !(strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz")) {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "backup file must be .tar.gz or .tgz"})
		return
	}
	safe, err := dockerSafeComponent(fname)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	if err := os.WriteFile(filepath.Join(m.composeBackupDir(project), safe), parsed.file, 0o644); err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "write backup failed: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{
		"ret": 0, "project": project, "uploaded": true, "name": safe, "size": len(parsed.file),
		"backup": map[string]any{"name": safe, "size": len(parsed.file)},
	})
}

func (m *dockerManager) composeExtractArchive(project, targetWorkingDir string, archive []byte) (string, string, error) {
	tarBytes, err := dockerGunzipBytes(archive)
	if err != nil {
		return "", "", err
	}
	entries := dockerTarExtractAll(tarBytes)
	if len(entries) == 0 {
		return "", "", fmt.Errorf("corrupted data: archive contains no files")
	}
	manifest := map[string]any{}
	var files []dockerTarFile
	for _, f := range entries {
		if f.name == "lucky-compose-manifest.json" {
			var v map[string]any
			if json.Unmarshal(f.data, &v) == nil {
				manifest = v
			}
		} else {
			files = append(files, f)
		}
	}
	if len(files) == 0 {
		return "", "", fmt.Errorf("corrupted data: no compose files in archive")
	}
	metaWD := dStr(manifest["working_dir"])
	wd := targetWorkingDir
	if wd == "" {
		wd = metaWD
	}
	mainFile := dStr(manifest["config_file_name"])
	if mainFile == "" {
		for _, f := range files {
			switch f.name {
			case "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml":
				mainFile = f.name
			}
			if mainFile != "" {
				break
			}
		}
	}
	if mainFile == "" {
		mainFile = files[0].name
	}
	for _, f := range files {
		clean, cerr := dockerSafeComponent(f.name)
		if cerr != nil {
			return "", "", cerr
		}
		if serr := m.composeStoreSave(project, wd, clean, string(f.data)); serr != nil {
			return "", "", serr
		}
	}
	return mainFile, wd, nil
}

func (m *dockerManager) composeBackupRestore(w http.ResponseWriter, r *http.Request, key string) {
	project := key
	if s, err := dockerSafeComponent(key); err == nil {
		project = s
	}
	b, _ := dockerReadBodyMap(r)
	backup, err := dockerSafeComponent(dockerParseBackupName(b))
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	path := filepath.Join(m.composeBackupDir(project), backup)
	data, rerr := os.ReadFile(path)
	if rerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "read backup failed: " + rerr.Error(), "project": project, "backup": backup})
		return
	}
	meta := m.composeMetaRead(project)
	wd := ""
	if meta != nil {
		wd = dStr(meta["working_dir"])
	}
	file, _, xerr := m.composeExtractArchive(project, wd, data)
	if xerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": xerr.Error(), "project": project, "backup": backup})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "restored": true, "project": project, "backup": backup, "config_file_name": file})
}

func (m *dockerManager) composeRestore(w http.ResponseWriter, r *http.Request) {
	body, _ := dockerReadBody(r, 0)
	parsed := dockerParseMultipart(r.Header.Get("Content-Type"), body)
	if parsed.file == nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "missing uploaded archive file"})
		return
	}
	targetPath := strings.TrimRight(strings.TrimSpace(parsed.fields["target_path"]), "/")
	if targetPath == "" {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": "target_path is required"})
		return
	}
	project := strings.TrimSpace(parsed.fields["project_name"])
	if project == "" {
		project = dockerPathBasename(targetPath)
	}
	safeProject, err := dockerSafeComponent(project)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": err.Error()})
		return
	}
	project = safeProject
	fileName, wd, xerr := m.composeExtractArchive(project, targetPath, parsed.file)
	if xerr != nil {
		writeJSON(w, 200, map[string]any{"ret": 1, "msg": xerr.Error()})
		return
	}
	configFileName := strings.TrimSpace(parsed.fields["config_file_name"])
	if configFileName == "" {
		configFileName = fileName
	}
	autoStart := true
	if v, ok := parsed.fields["auto_start"]; ok {
		t := strings.TrimSpace(v)
		autoStart = t == "true" || t == "1" || t == "yes"
	}
	content, _ := m.composeStoreFind(project, wd, configFileName)
	if autoStart {
		taskID, task := m.composeSpawnApply("compose_restore", project, wd, configFileName, content, false, false)
		writeJSON(w, 200, map[string]any{"ret": 0, "task_id": taskID, "task": task, "project": project})
		return
	}
	taskID := m.taskCompleted("compose_restore", "compose project imported", map[string]any{
		"status": "success", "project": project, "config_file_name": configFileName,
	})
	task := m.taskSnapshot(taskID)
	if task == nil {
		task = map[string]any{"id": taskID, "status": "success"}
	}
	writeJSON(w, 200, map[string]any{
		"ret": 0, "restored": true, "project": project, "config_file_name": configFileName,
		"task_id": taskID, "task": task,
	})
}

var _ = io.EOF
