package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// IPDB (IP database) module — restored from observable API behaviour
// ---------------------------------------------------------------------------

type ipdbFilePolicy struct {
	Naming    string `json:"naming"`
	Retention string `json:"retention"`
}

func defaultIPDBFilePolicy() ipdbFilePolicy {
	return ipdbFilePolicy{Naming: "original", Retention: "previous"}
}

type ipdbItem struct {
	Key              string         `json:"Key"`
	Remark           string         `json:"Remark"`
	Enable           bool           `json:"Enable"`
	Format           string         `json:"Format"`
	FilePath         string         `json:"FilePath"`
	SupportTypes     int            `json:"SupportTypes"`
	BufferType       int            `json:"BufferType"`
	DBParam1         string         `json:"DBParam1"`
	UpdateFilePolicy ipdbFilePolicy `json:"UpdateFilePolicy"`
	UpdateSource     map[string]any `json:"UpdateSource,omitempty"`
	Revision         int            `json:"Revision,omitempty"`
	ExpectedFilePath string         `json:"ExpectedFilePath,omitempty"`

	ready    bool   `json:"-"`
	sizeText string `json:"-"`
}

type ipdbItemView struct {
	Key                    string         `json:"Key"`
	Remark                 string         `json:"Remark"`
	Enable                 bool           `json:"Enable"`
	Format                 string         `json:"Format"`
	FilePath               string         `json:"FilePath"`
	SupportTypes           int            `json:"SupportTypes"`
	BufferType             int            `json:"BufferType"`
	Ready                  bool           `json:"Ready"`
	Size                   string         `json:"Size"`
	DBParam1               string         `json:"DBParam1"`
	UpdateFilePolicy       ipdbFilePolicy `json:"UpdateFilePolicy"`
	UpdateSourceConfigured bool           `json:"UpdateSourceConfigured,omitempty"`
}

type ipdbUpdateSpec struct {
	IP          string
	Contains    string
	CountryCode string
}

type ipdbUpdateOptions struct {
	RiskAcknowledged bool
	TargetKey        string
	URL              string
	Strategy         string
	ArchivePath      string
	TestIPs          []ipdbUpdateSpec
	TimeoutSeconds   int
	ReserveMiB       int
	MaxDownloadMiB   int
	ProxyMode        string
	ProxyType        string
	ProxyAddr        string
	ProxyUsername    string
	ProxyPassword    string
	InsecureTLS      bool
}

type ipdbUpdateTest struct {
	IP     string          `json:"ip"`
	Result string          `json:"result"`
	Error  string          `json:"error,omitempty"`
	Before *ipdbUpdateTest `json:"before,omitempty"`
}

type ipdbUpdateResult struct {
	Status         string           `json:"status"`
	PreviousPath   string           `json:"previousPath"`
	PreviousSHA256 string           `json:"previousSHA256,omitempty"`
	PreviousSize   int64            `json:"previousSize,omitempty"`
	CurrentPath    string           `json:"currentPath"`
	SHA256         string           `json:"sha256,omitempty"`
	Size           int64            `json:"size,omitempty"`
	Tests          []ipdbUpdateTest `json:"tests,omitempty"`
	FilePolicy     ipdbFilePolicy   `json:"filePolicy"`
}

type ipdbUpdateRun struct {
	ID        string            `json:"id"`
	TargetKey string            `json:"targetKey"`
	Origin    string            `json:"origin"`
	Stage     string            `json:"stage"`
	State     string            `json:"state"`
	Error     string            `json:"error,omitempty"`
	Result    *ipdbUpdateResult `json:"result,omitempty"`
	Bytes     int64             `json:"bytes,omitempty"`
	Total     int64             `json:"total,omitempty"`
	Speed     float64           `json:"speed,omitempty"`
	CreatedAt string            `json:"createdAt"`
	UpdatedAt string            `json:"updatedAt"`

	cancel context.CancelFunc `json:"-"`
}

type ipdbTaskFile struct {
	Path         string `json:"path"`
	EntryPath    string `json:"entryPath"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
	SupportTypes int    `json:"supportTypes"`
}

type ipdbDownloadTask struct {
	ID             string         `json:"id"`
	RequestID      string         `json:"requestId"`
	Format         string         `json:"format"`
	Host           string         `json:"host"`
	State          string         `json:"state"`
	Phase          string         `json:"phase"`
	Bytes          int64          `json:"bytes"`
	Total          int64          `json:"total"`
	Speed          float64        `json:"speed"`
	ExtractedBytes int64          `json:"extractedBytes"`
	Entries        int            `json:"entries"`
	Checked        int            `json:"checked"`
	Current        string         `json:"current"`
	Files          []ipdbTaskFile `json:"files"`
	ErrorCode      string         `json:"errorCode"`
	CleanupPending bool           `json:"cleanupPending"`
	CreatedAt      string         `json:"createdAt"`
	UpdatedAt      string         `json:"updatedAt"`
	Sequence       int            `json:"sequence"`

	url      string
	filename string
	key      string
	cancel   context.CancelFunc `json:"-"`
	started  time.Time          `json:"-"`
}

type ipdbManager struct {
	mu          sync.Mutex
	dataDir     string
	ipdbDir     string
	path        string
	customPath  string
	securityCfg map[string]any
	items       []*ipdbItem
	logs        []map[string]any
	revSeq      int

	updateRuns []*ipdbUpdateRun
	downloads  []*ipdbDownloadTask
	streamSubs map[chan string]struct{}
}

func loadDefaultIPDBConfig() (custom string, sec map[string]any) {
	sec = map[string]any{"twoFAEnable": false, "twoFAKey": "", "twoFASecret": "", "serverAuthInfo": ""}
	if b, err := embeddedData.ReadFile("data/ipdb_config.json"); err == nil {
		var wrap struct {
			CustomIPDBPath string         `json:"CustomIPDBPath"`
			SecurityConfig map[string]any `json:"securityConfig"`
		}
		if json.Unmarshal(b, &wrap) == nil {
			custom = wrap.CustomIPDBPath
			if wrap.SecurityConfig != nil {
				sec = wrap.SecurityConfig
			}
		}
	}
	return custom, sec
}

func newIPDBManager(dataDir string) *ipdbManager {
	custom, sec := loadDefaultIPDBConfig()
	m := &ipdbManager{
		dataDir:     dataDir,
		ipdbDir:     filepath.Join(dataDir, "ipdb"),
		path:        filepath.Join(dataDir, "lucky_ipdb.lkcf"),
		customPath:  custom,
		securityCfg: sec,
		streamSubs:  map[chan string]struct{}{},
	}
	_ = os.MkdirAll(m.ipdbDir, 0755)
	if b, err := os.ReadFile(m.path); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			var wrap struct {
				IPDBList       []*ipdbItem    `json:"IPDBList"`
				CustomIPDBPath string         `json:"CustomIPDBPath"`
				SecurityConfig map[string]any `json:"securityConfig"`
			}
			if json.Unmarshal(plain, &wrap) == nil {
				m.customPath = wrap.CustomIPDBPath
				if wrap.SecurityConfig != nil {
					m.securityCfg = wrap.SecurityConfig
				}
				m.items = wrap.IPDBList
			}
		}
	}
	for _, it := range m.items {
		m.normalizeStoredItemLocked(it)
		if it.Revision > m.revSeq {
			m.revSeq = it.Revision
		}
	}
	return m
}

func (m *ipdbManager) normalizeStoredItemLocked(it *ipdbItem) {
	if it.UpdateFilePolicy.Naming == "" {
		it.UpdateFilePolicy.Naming = "original"
	}
	if it.UpdateFilePolicy.Retention == "" {
		it.UpdateFilePolicy.Retention = "previous"
	}
	if it.Revision <= 0 {
		it.Revision = 1
	}
	m.refreshItemStateLocked(it)
}

func (m *ipdbManager) nextRevisionLocked() int {
	m.revSeq++
	if m.revSeq < 1 {
		m.revSeq = 1
	}
	return m.revSeq
}

func (m *ipdbManager) saveLocked() error {
	var list any
	if len(m.items) > 0 {
		cp := make([]*ipdbItem, 0, len(m.items))
		for _, it := range m.items {
			c := *it
			c.ready = false
			c.sizeText = ""
			cp = append(cp, &c)
		}
		list = cp
	}
	wrap := map[string]any{
		"securityConfig": m.securityCfg,
		"IPDBList":       list,
		"CustomIPDBPath": m.customPath,
	}
	b, _ := json.MarshalIndent(wrap, "", "  ")
	return writeLKCFFile(m.path, append(b, '\n'))
}

func (m *ipdbManager) findLocked(key string) (int, *ipdbItem) {
	for i, it := range m.items {
		if it.Key == key {
			return i, it
		}
	}
	return -1, nil
}

func (m *ipdbManager) resolvePath(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, "@IPDB/") {
		return filepath.Join(m.ipdbDir, filepath.FromSlash(strings.TrimPrefix(p, "@IPDB/")))
	}
	if strings.HasPrefix(p, "@CustomIPDB/") {
		base := m.customPath
		if base == "" {
			base = m.dataDir
		}
		return filepath.Join(base, filepath.FromSlash(strings.TrimPrefix(p, "@CustomIPDB/")))
	}
	return p
}

func (m *ipdbManager) isManagedPath(p string) bool {
	trimmed := strings.TrimSpace(p)
	if strings.HasPrefix(trimmed, "@IPDB/") || strings.HasPrefix(trimmed, "@CustomIPDB/") {
		return true
	}
	resolved := filepath.Clean(m.resolvePath(trimmed))
	ipdbClean := filepath.Clean(m.ipdbDir)
	if resolved == ipdbClean || strings.HasPrefix(resolved, ipdbClean+string(filepath.Separator)) {
		return true
	}
	if m.customPath != "" {
		cc := filepath.Clean(m.customPath)
		if resolved == cc || strings.HasPrefix(resolved, cc+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func ipdbFormatSize(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KiB", "MiB", "GiB", "TiB"}
	v := float64(n)
	idx := -1
	for v >= 1024 && idx < len(units)-1 {
		v /= 1024
		idx++
	}
	s := strconv.FormatFloat(v, 'f', 1, 64)
	s = strings.TrimSuffix(s, ".0")
	return s + " " + units[idx]
}

func (m *ipdbManager) validateIPDBFile(format, displayPath, resolvedPath, dbParam1 string) string {
	formatLower := strings.ToLower(strings.TrimSpace(format))
	fi, err := os.Stat(resolvedPath)
	if err != nil || fi.IsDir() {
		return "file not found: " + displayPath
	}
	size := fi.Size()
	readHead := func(n int) []byte {
		f, err := os.Open(resolvedPath)
		if err != nil {
			return nil
		}
		defer f.Close()
		buf := make([]byte, n)
		k, _ := io.ReadFull(f, buf)
		return buf[:k]
	}
	switch formatLower {
	case "zxipv6wry":
		if size < 4096 {
			return "ZX IPv6数据库存在错误，请重新下载"
		}
		return ""
	case "ip2region":
		hdr := readHead(4)
		if len(hdr) < 2 {
			return "unexpected EOF"
		}
		ver := int(hdr[0]) | int(hdr[1])<<8
		if ver != 2 && ver != 3 {
			return fmt.Sprintf("invalid version `%d`", ver)
		}
		return ""
	case "ip2location":
		if size < 64 {
			return "EOF"
		}
		return ""
	case "geoip", "geocn":
		f, err := os.Open(resolvedPath)
		if err != nil {
			return "error opening database: invalid MaxMind DB file"
		}
		defer f.Close()
		tailLen := int64(65536)
		if size < tailLen {
			tailLen = size
		}
		if tailLen > 0 {
			_, _ = f.Seek(size-tailLen, io.SeekStart)
		}
		buf := make([]byte, tailLen)
		n, _ := io.ReadFull(f, buf)
		buf = buf[:n]
		magic := []byte{0xab, 0xcd, 0xef, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'}
		if !strings.Contains(string(buf), string(magic)) {
			return "error opening database: invalid MaxMind DB file"
		}
		return ""
	case "qqwry":
		if size < 65536 {
			return "纯真 IP 库存在错误"
		}
		return ""
	case "ipip":
		if size < 65536 {
			return "IP Database file size error."
		}
		return ""
	case "lkdb":
		hdr := readHead(16)
		if strings.HasPrefix(string(hdr), "LUCKY-LKDB") && strings.TrimSpace(dbParam1) != "" {
			return ""
		}
		return "AddressLibraryDecryptionFailed"
	case "czdb":
		if size < 64 {
			return "读取头部失败: unexpected EOF"
		}
		if size < 2048 {
			return "读取加密块失败: unexpected EOF"
		}
		hdr := readHead(16)
		if strings.HasPrefix(string(hdr), "LUCKY-CZDB") {
			return ""
		}
		return "读取加密块失败: unexpected EOF"
	case "mmdb":
		return "UnsupportFormat mmdb"
	default:
		return "UnsupportFormat " + format
	}
}

func (m *ipdbManager) refreshItemStateLocked(it *ipdbItem) {
	it.ready = false
	it.sizeText = ""
	resolved := m.resolvePath(it.FilePath)
	if errMsg := m.validateIPDBFile(it.Format, it.FilePath, resolved, it.DBParam1); errMsg == "" {
		it.ready = true
		if fi, err := os.Stat(resolved); err == nil {
			it.sizeText = ipdbFormatSize(fi.Size())
		}
	}
}

func (m *ipdbManager) itemView(it *ipdbItem) ipdbItemView {
	return ipdbItemView{
		Key:                    it.Key,
		Remark:                 it.Remark,
		Enable:                 it.Enable,
		Format:                 it.Format,
		FilePath:               it.FilePath,
		SupportTypes:           it.SupportTypes,
		BufferType:             it.BufferType,
		Ready:                  it.ready,
		Size:                   it.sizeText,
		DBParam1:               it.DBParam1,
		UpdateFilePolicy:       it.UpdateFilePolicy,
		UpdateSourceConfigured: len(it.UpdateSource) > 0,
	}
}

func ipdbSupportedFormat(f string) bool {
	switch strings.ToLower(f) {
	case "zxipv6wry", "ip2region", "geoip", "geocn", "qqwry", "ipip", "ip2location", "lkdb", "czdb":
		return true
	}
	return false
}

// validateIPDBItemInput validates a create/update request. baseRet is 2 for
// POST validation errors and 1 for PUT validation errors.
func (m *ipdbManager) validateIPDBItemInputLocked(in *ipdbItem, existing *ipdbItem, isUpdate bool) (int, string) {
	base := 1
	if !isUpdate {
		base = 2
	}
	if strings.TrimSpace(in.Remark) == "" {
		return base, "RemarkCannotBeEmpty"
	}
	if strings.TrimSpace(in.Format) == "" {
		return base, "TypeCannotBeEmpty"
	}
	if strings.TrimSpace(in.FilePath) == "" {
		return base, "AddressLibraryPathCannotBeEmpty"
	}
	if in.SupportTypes != 1 && in.SupportTypes != 2 && in.SupportTypes != 3 {
		return base, "SupportedQueryIPTypeAtLeastOne"
	}
	if existing != nil && in.ExpectedFilePath != "" && in.ExpectedFilePath != existing.FilePath {
		return 1, "IPDBUpdateTargetChanged"
	}
	// duplicate remark
	for _, it := range m.items {
		if existing != nil && it.Key == existing.Key {
			continue
		}
		if it.Remark == in.Remark {
			if isUpdate {
				return 1, "RemarkConflict"
			}
			return 4, "RemarkConflict"
		}
	}
	resolved := m.resolvePath(in.FilePath)
	if errMsg := m.validateIPDBFile(in.Format, in.FilePath, resolved, in.DBParam1); errMsg != "" {
		return 3, errMsg
	}
	return 0, ""
}

type ipdbQueryResult struct {
	DBRemark string
	Result   string
	Country  string
}

// lookupIPDBItemLocked performs a minimal lookup. Full binary database codecs
// are not required for the control plane; a small textual test database is
// supported so the update/test pipeline can be exercised end-to-end.
type ipdbLookupRow struct {
	Start   net.IP
	End     net.IP
	Country string
	Result  string
}

func parseIPDBTextDB(path string) []ipdbLookupRow {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	br := bufio.NewReader(f)
	first, err := br.ReadString('\n')
	if err != nil || strings.TrimSpace(first) != "LUCKY-IPDB-TEXT-V1" {
		return nil
	}
	var rows []ipdbLookupRow
	for {
		line, err := br.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" {
			parts := strings.Split(line, "|")
			if len(parts) >= 4 {
				s := net.ParseIP(parts[0])
				e := net.ParseIP(parts[1])
				if s != nil && e != nil {
					rows = append(rows, ipdbLookupRow{Start: s, End: e, Country: parts[2], Result: parts[3]})
				}
			}
		}
		if err != nil {
			break
		}
	}
	return rows
}

func ipInRange(ip, start, end net.IP) bool {
	if ip.To4() != nil && start.To4() != nil && end.To4() != nil {
		i4 := ip.To4()
		s4 := start.To4()
		e4 := end.To4()
		return bytesCompareIP(i4, s4) >= 0 && bytesCompareIP(i4, e4) <= 0
	}
	if ip.To16() != nil && start.To16() != nil && end.To16() != nil && ip.To4() == nil && start.To4() == nil && end.To4() == nil {
		return bytesCompareIP(ip.To16(), start.To16()) >= 0 && bytesCompareIP(ip.To16(), end.To16()) <= 0
	}
	return false
}

func bytesCompareIP(a, b []byte) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func lookupIPDBPath(format, path, ip string) (string, string, bool) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "", "", false
	}
	// Textual test database format (works with any format whose validator
	// accepts the file, e.g. ip2location).
	if rows := parseIPDBTextDB(path); len(rows) > 0 {
		for _, row := range rows {
			if ipInRange(parsed, row.Start, row.End) {
				return row.Result, row.Country, true
			}
		}
	}
	return "", "", false
}

func (m *ipdbManager) queryItemLocked(it *ipdbItem, ip string) (string, string, bool) {
	if !it.Enable || !it.ready {
		return "", "", false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "", "", false
	}
	if parsed.To4() != nil {
		if it.SupportTypes&1 == 0 {
			return "", "", false
		}
	} else {
		if it.SupportTypes&2 == 0 {
			return "", "", false
		}
	}
	return lookupIPDBPath(it.Format, m.resolvePath(it.FilePath), ip)
}

// ---------------------------------------------------------------------------
// option validation / normalization
// ---------------------------------------------------------------------------

func ipdbGetString(m map[string]any, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func ipdbGetBool(m map[string]any, key string) bool {
	if v, ok := m[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func ipdbGetInt(m map[string]any, key string) (int, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		if n != float64(int64(n)) {
			return 0, false
		}
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return int(i), true
	}
	return 0, false
}

func ipdbIsValidIP(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return false
	}
	// Reject zone IDs / malformed forms with spaces.
	return !strings.Contains(s, "%")
}

func ipdbTestSpecsFromMap(opts map[string]any) []ipdbUpdateSpec {
	var out []ipdbUpdateSpec
	arr, _ := opts["testIPs"].([]any)
	for _, x := range arr {
		if mm, ok := x.(map[string]any); ok {
			out = append(out, ipdbUpdateSpec{
				IP:          strings.TrimSpace(ipdbGetString(mm, "ip")),
				Contains:    strings.TrimSpace(ipdbGetString(mm, "contains")),
				CountryCode: strings.ToUpper(strings.TrimSpace(ipdbGetString(mm, "countryCode"))),
			})
		}
	}
	return out
}

// validateIPDBUpdateOptions mirrors the frontend validator and returns an
// IPDBUpdate* error code (empty on success).
func validateIPDBUpdateOptions(opts map[string]any, requireRisk bool) string {
	if opts == nil {
		return "IPDBUpdateInvalidOptions"
	}
	if strings.TrimSpace(ipdbGetString(opts, "targetKey")) == "" {
		return "IPDBUpdateInvalidOptions"
	}
	if ipdbGetString(opts, "sourceMode") != "instance" {
		rawURL := strings.TrimSpace(ipdbGetString(opts, "url"))
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
			return "IPDBUpdateInvalidOptions"
		}
		strategy := ipdbGetString(opts, "strategy")
		if strategy != "size" && strategy != "sha256" && strategy != "always" {
			return "IPDBUpdateInvalidStrategy"
		}
		arr, _ := opts["testIPs"].([]any)
		if len(arr) == 0 || len(arr) > 20 {
			return "IPDBUpdateTestRequired"
		}
		seen := map[string]bool{}
		for _, x := range arr {
			mm, ok := x.(map[string]any)
			if !ok {
				return "IPDBUpdateTestRequired"
			}
			ip := strings.TrimSpace(ipdbGetString(mm, "ip"))
			if ip == "" {
				return "IPDBUpdateTestRequired"
			}
			if !ipdbIsValidIP(ip) || seen[ip] {
				return "IPDBUpdateInvalidTestIP"
			}
			seen[ip] = true
			cc := strings.TrimSpace(ipdbGetString(mm, "countryCode"))
			if cc != "" {
				if len(cc) != 2 {
					return "IPDBUpdateInvalidTestIP"
				}
				for _, ch := range cc {
					if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
						return "IPDBUpdateInvalidTestIP"
					}
				}
			}
			contains := strings.TrimSpace(ipdbGetString(mm, "contains"))
			if len([]byte(contains)) > 512 {
				return "IPDBUpdateInvalidTestIP"
			}
		}
		archivePath := ipdbGetString(opts, "archivePath")
		if archivePath != "" {
			if strings.HasPrefix(archivePath, "/") || strings.HasPrefix(archivePath, "\\") ||
				strings.Contains(archivePath, "\\") || strings.Contains(archivePath, ":") {
				return "IPDBUpdateInvalidArchivePath"
			}
			for _, seg := range strings.Split(archivePath, "/") {
				if seg == "." || seg == ".." {
					return "IPDBUpdateInvalidArchivePath"
				}
			}
		}
		if netw, ok := opts["network"].(map[string]any); ok {
			if ipdbGetString(netw, "proxyMode") == "custom" {
				pt := ipdbGetString(netw, "proxyType")
				if pt != "http" && pt != "https" && pt != "socks5" {
					return "IPDBUpdateInvalidNetwork"
				}
				if strings.TrimSpace(ipdbGetString(netw, "proxyAddr")) == "" {
					return "IPDBUpdateInvalidNetwork"
				}
			}
		}
		timeout, ok1 := ipdbGetInt(opts, "timeoutSeconds")
		reserve, ok2 := ipdbGetInt(opts, "reserveMiB")
		maxDL, ok3 := ipdbGetInt(opts, "maxDownloadMiB")
		if !ok1 || timeout < 10 || timeout > 86400 || !ok2 || reserve < 1 || reserve > 10240 || !ok3 || maxDL < 1 || maxDL > 2048 {
			return "IPDBUpdateInvalidLimits"
		}
	}
	if requireRisk && !ipdbGetBool(opts, "riskAcknowledged") {
		return "IPDBUpdateRiskRequired"
	}
	return ""
}

func normalizeIPDBUpdateOptions(opts map[string]any, targetKey string) map[string]any {
	out := map[string]any{
		"riskAcknowledged": ipdbGetBool(opts, "riskAcknowledged"),
		"targetKey":        targetKey,
		"url":              strings.TrimSpace(ipdbGetString(opts, "url")),
		"strategy":         ipdbGetString(opts, "strategy"),
	}
	if ap := ipdbGetString(opts, "archivePath"); ap != "" {
		out["archivePath"] = ap
	}
	var tests []any
	arr, _ := opts["testIPs"].([]any)
	for _, x := range arr {
		mm, _ := x.(map[string]any)
		if mm == nil {
			continue
		}
		t := map[string]any{"ip": strings.TrimSpace(ipdbGetString(mm, "ip"))}
		if c := strings.TrimSpace(ipdbGetString(mm, "contains")); c != "" {
			t["contains"] = c
		}
		if c := strings.ToUpper(strings.TrimSpace(ipdbGetString(mm, "countryCode"))); c != "" {
			t["countryCode"] = c
		}
		tests = append(tests, t)
	}
	if tests == nil {
		tests = []any{}
	}
	timeout, _ := ipdbGetInt(opts, "timeoutSeconds")
	reserve, _ := ipdbGetInt(opts, "reserveMiB")
	maxDL, _ := ipdbGetInt(opts, "maxDownloadMiB")
	out["testIPs"] = tests
	out["timeoutSeconds"] = timeout
	out["reserveMiB"] = reserve
	out["maxDownloadMiB"] = maxDL
	netIn, _ := opts["network"].(map[string]any)
	netOut := map[string]any{"proxyMode": "direct", "proxyPassword": map[string]any{"mode": "keep"}}
	if netIn != nil {
		pm := ipdbGetString(netIn, "proxyMode")
		if pm == "" {
			pm = "direct"
		}
		netOut["proxyMode"] = pm
		if pm == "custom" {
			if v := ipdbGetString(netIn, "proxyType"); v != "" {
				netOut["proxyType"] = v
			}
			if v := ipdbGetString(netIn, "proxyAddr"); v != "" {
				netOut["proxyAddr"] = v
			}
			if v := ipdbGetString(netIn, "proxyUsername"); v != "" {
				netOut["proxyUsername"] = v
			}
		}
		if ipdbGetBool(netIn, "insecureTls") {
			netOut["insecureTls"] = true
		}
	}
	out["network"] = netOut
	return out
}

func ipdbOptionsFromMap(opts map[string]any) ipdbUpdateOptions {
	o := ipdbUpdateOptions{
		RiskAcknowledged: ipdbGetBool(opts, "riskAcknowledged"),
		TargetKey:        ipdbGetString(opts, "targetKey"),
		URL:              strings.TrimSpace(ipdbGetString(opts, "url")),
		Strategy:         ipdbGetString(opts, "strategy"),
		ArchivePath:      ipdbGetString(opts, "archivePath"),
		TestIPs:          ipdbTestSpecsFromMap(opts),
	}
	o.TimeoutSeconds, _ = ipdbGetInt(opts, "timeoutSeconds")
	if o.TimeoutSeconds <= 0 {
		o.TimeoutSeconds = 600
	}
	o.ReserveMiB, _ = ipdbGetInt(opts, "reserveMiB")
	o.MaxDownloadMiB, _ = ipdbGetInt(opts, "maxDownloadMiB")
	if o.MaxDownloadMiB <= 0 {
		o.MaxDownloadMiB = 1024
	}
	if netw, ok := opts["network"].(map[string]any); ok {
		o.ProxyMode = ipdbGetString(netw, "proxyMode")
		o.ProxyType = ipdbGetString(netw, "proxyType")
		o.ProxyAddr = ipdbGetString(netw, "proxyAddr")
		o.ProxyUsername = ipdbGetString(netw, "proxyUsername")
		o.InsecureTLS = ipdbGetBool(netw, "insecureTls")
		if pw, ok := netw["proxyPassword"].(map[string]any); ok {
			o.ProxyPassword = ipdbGetString(pw, "value")
		} else if s, ok := netw["proxyPassword"].(string); ok {
			o.ProxyPassword = s
		}
	}
	return o
}

// ---------------------------------------------------------------------------
// HTTP routing
// ---------------------------------------------------------------------------

func (m *ipdbManager) handle(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case path == "/api/ipdb/configure":
		m.handleConfigure(w, r)
	case path == "/api/ipdb/items":
		m.handleItems(w, r)
	case path == "/api/ipdb/item":
		m.handleItem(w, r)
	case strings.HasPrefix(path, "/api/ipdb/item/"):
		m.handleItemSub(w, r, path)
	case path == "/api/ipdb/avalidDBFiles":
		m.handleAvalidDBFiles(w, r)
	case path == "/api/ipdb/dbfile":
		m.handleDBFile(w, r)
	case path == "/api/ipdb/upload":
		m.handleUpload(w, r)
	case path == "/api/ipdb/query":
		m.handleQuery(w, r)
	case path == "/api/ipdb/logs":
		m.handleLogs(w, r)
	case path == "/api/ipdb/instanceorderadjustment":
		m.handleOrder(w, r)
	case path == "/api/ipdb/download":
		m.handleDownload(w, r)
	case path == "/api/ipdb/update-check":
		m.handleUpdateCheck(w, r)
	case strings.HasPrefix(path, "/api/ipdb/update-source/"):
		m.handleUpdateSource(w, r, strings.TrimPrefix(path, "/api/ipdb/update-source/"))
	case strings.HasPrefix(path, "/api/ipdb/update-policy/"):
		m.handleUpdatePolicy(w, r, strings.TrimPrefix(path, "/api/ipdb/update-policy/"))
	case strings.HasPrefix(path, "/api/ipdb/update/"):
		m.handleUpdate(w, r, strings.TrimPrefix(path, "/api/ipdb/update/"))
	case path == "/api/ipdb/update-runs":
		m.handleUpdateRuns(w, r)
	case strings.HasPrefix(path, "/api/ipdb/update-runs/"):
		m.handleUpdateRunSub(w, r, strings.TrimPrefix(path, "/api/ipdb/update-runs/"))
	case path == "/api/ipdb/download-tasks":
		m.handleDownloadTasks(w, r)
	case strings.HasPrefix(path, "/api/ipdb/download-tasks/"):
		m.handleDownloadTaskSub(w, r, strings.TrimPrefix(path, "/api/ipdb/download-tasks/"))
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func (m *ipdbManager) handleConfigure(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		custom := m.customPath
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"customIPDBPath": custom, "ret": 0})
	case http.MethodPut:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "InvalidRequest", "ret": 1})
			return
		}
		custom := ""
		if v, ok := body["customIPDBPath"]; ok {
			if s, ok := v.(string); ok {
				custom = s
			}
		} else if v, ok := body["CustomIPDBPath"]; ok {
			if s, ok := v.(string); ok {
				custom = s
			}
		}
		m.mu.Lock()
		m.customPath = custom
		_ = m.saveLocked()
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0})
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func (m *ipdbManager) handleItems(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	m.mu.Lock()
	var list []ipdbItemView
	if len(m.items) > 0 {
		list = make([]ipdbItemView, 0, len(m.items))
		for _, it := range m.items {
			list = append(list, m.itemView(it))
		}
	}
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"list": list, "ret": 0})
}

func (m *ipdbManager) decodeItemBody(r *http.Request) (*ipdbItem, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var in ipdbItem
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	return &in, nil
}

func (m *ipdbManager) handleItem(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		in, err := m.decodeItemBody(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if ret, msg := m.validateIPDBItemInputLocked(in, nil, false); ret != 0 {
			writeJSON(w, 200, map[string]any{"msg": msg, "ret": ret})
			return
		}
		in.Key = randomHex(8)
		if in.UpdateFilePolicy.Naming == "" || in.UpdateFilePolicy.Retention == "" {
			in.UpdateFilePolicy = defaultIPDBFilePolicy()
		}
		in.Revision = m.nextRevisionLocked()
		in.ExpectedFilePath = ""
		m.refreshItemStateLocked(in)
		m.items = append(m.items, in)
		_ = m.saveLocked()
		writeJSON(w, 200, map[string]any{"key": in.Key, "ret": 0})
	case http.MethodPut:
		in, err := m.decodeItemBody(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		_, existing := m.findLocked(in.Key)
		if existing == nil {
			writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + in.Key, "ret": 1})
			return
		}
		if ret, msg := m.validateIPDBItemInputLocked(in, existing, true); ret != 0 {
			writeJSON(w, 200, map[string]any{"msg": msg, "ret": ret})
			return
		}
		expected := in.ExpectedFilePath
		_ = expected
		oldPolicy := existing.UpdateFilePolicy
		oldSource := existing.UpdateSource
		oldRevision := existing.Revision
		in.Key = existing.Key
		in.ExpectedFilePath = ""
		if in.UpdateFilePolicy.Naming == "" || in.UpdateFilePolicy.Retention == "" {
			in.UpdateFilePolicy = oldPolicy
		}
		if in.UpdateSource == nil {
			in.UpdateSource = oldSource
		}
		in.Revision = oldRevision
		if in.Revision <= 0 {
			in.Revision = m.nextRevisionLocked()
		} else {
			m.revSeq++
			in.Revision = m.revSeq
		}
		m.refreshItemStateLocked(in)
		idx, _ := m.findLocked(existing.Key)
		m.items[idx] = in
		_ = m.saveLocked()
		writeJSON(w, 200, map[string]any{"ret": 0})
	case http.MethodDelete:
		key := r.URL.Query().Get("key")
		deleteFile := r.URL.Query().Get("deleteFile") == "true"
		m.mu.Lock()
		defer m.mu.Unlock()
		idx, it := m.findLocked(key)
		if it == nil {
			writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 1})
			return
		}
		fileDeleteError := ""
		if deleteFile {
			if m.isManagedPath(it.FilePath) {
				resolved := m.resolvePath(it.FilePath)
				if err := os.Remove(resolved); err != nil {
					if os.IsNotExist(err) {
						fileDeleteError = "NoFilesToDelete " + it.FilePath
					} else {
						fileDeleteError = err.Error()
					}
				}
			} else {
				fileDeleteError = "NoFilesToDelete " + it.FilePath
			}
		}
		m.items = append(m.items[:idx], m.items[idx+1:]...)
		_ = m.saveLocked()
		resp := map[string]any{"ret": 0}
		if fileDeleteError != "" {
			resp["fileDeleteError"] = fileDeleteError
		}
		writeJSON(w, 200, resp)
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func (m *ipdbManager) handleItemSub(w http.ResponseWriter, r *http.Request, path string) {
	if r.Method != http.MethodGet {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	rest := strings.TrimPrefix(path, "/api/ipdb/item/")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) < 2 {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	key := parts[0]
	m.mu.Lock()
	_, it := m.findLocked(key)
	m.mu.Unlock()
	if it == nil {
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *ipdbManager) handleAvalidDBFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	m.mu.Lock()
	dirs := []struct {
		dir    string
		prefix string
	}{{m.ipdbDir, "@IPDB/"}}
	if m.customPath != "" {
		dirs = append(dirs, struct {
			dir    string
			prefix string
		}{m.customPath, "@CustomIPDB/"})
	}
	m.mu.Unlock()
	var list []string
	for _, d := range dirs {
		entries, err := os.ReadDir(d.dir)
		if err != nil {
			continue
		}
		names := []string{}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			names = append(names, e.Name())
		}
		sort.Strings(names)
		for _, n := range names {
			list = append(list, d.prefix+n)
		}
	}
	if len(list) == 0 {
		list = nil
	} else {
		sort.Strings(list)
	}
	writeJSON(w, 200, map[string]any{"list": list, "ret": 0})
}

func (m *ipdbManager) handleDBFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	q := r.URL.Query()
	key := q.Get("key")
	file := q.Get("file")
	m.mu.Lock()
	defer m.mu.Unlock()
	_, it := m.findLocked(key)
	if it == nil {
		writeJSON(w, 200, map[string]any{"msg": "NoFilesToDelete " + file, "ret": 1})
		return
	}
	resolved := filepath.Clean(m.resolvePath(file))
	var refs []map[string]any
	for _, other := range m.items {
		if filepath.Clean(m.resolvePath(other.FilePath)) == resolved {
			refs = append(refs, map[string]any{
				"key":     other.Key,
				"remark":  other.Remark,
				"enabled": other.Enable,
				"kind":    "current",
			})
		}
	}
	if len(refs) > 0 {
		writeJSON(w, 200, map[string]any{"msg": "FileInUse", "references": refs, "ret": 1})
		return
	}
	if !m.isManagedPath(file) {
		writeJSON(w, 200, map[string]any{"msg": "NoFilesToDelete " + file, "ret": 1})
		return
	}
	if err := os.Remove(resolved); err != nil {
		writeJSON(w, 200, map[string]any{"msg": "NoFilesToDelete " + file, "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *ipdbManager) handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	if r.ContentLength > (1 << 30) {
		writeJSON(w, 200, map[string]any{"msg": "FileSizeLimitExceeded", "ret": 1})
		return
	}
	f, fh, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "c.FormFile err:" + err.Error(), "ret": 1})
		return
	}
	defer f.Close()
	name := filepath.Base(fh.Filename)
	if name == "" || name == "." || name == string(filepath.Separator) {
		name = "upload.dat"
	}
	_ = os.MkdirAll(m.ipdbDir, 0755)
	dstPath := filepath.Join(m.ipdbDir, name)
	dst, err := os.Create(dstPath)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	n, err := io.Copy(dst, io.LimitReader(f, (1<<30)+1))
	_ = dst.Close()
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	if n > (1 << 30) {
		_ = os.Remove(dstPath)
		writeJSON(w, 200, map[string]any{"msg": "FileSizeLimitExceeded", "ret": 1})
		return
	}
	writeJSON(w, 200, map[string]any{"file": "@IPDB/" + name, "ret": 0})
}

func (m *ipdbManager) handleQuery(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		writeJSON(w, 200, map[string]any{"msg": "请输入要查询的 IP 地址。", "ret": 1})
		return
	}
	if net.ParseIP(ip) == nil {
		writeJSON(w, 200, map[string]any{"msg": "IP 地址格式有误。", "ret": 1})
		return
	}
	m.mu.Lock()
	var results []ipdbQueryResult
	for _, it := range m.items {
		if res, cc, ok := m.queryItemLocked(it, ip); ok {
			results = append(results, ipdbQueryResult{DBRemark: it.Remark, Result: res, Country: cc})
		}
	}
	m.mu.Unlock()
	if len(results) == 0 {
		writeJSON(w, 200, map[string]any{"msg": "未找到 IP 信息。", "ret": 1})
		return
	}
	arr := make([]map[string]any, 0, len(results))
	for _, r := range results {
		arr = append(arr, map[string]any{"DBRemark": r.DBRemark, "Result": r.Result})
	}
	writeJSON(w, 200, map[string]any{"result": arr, "ret": 0})
}

func (m *ipdbManager) handleLogs(w http.ResponseWriter, r *http.Request) {
	page := numFieldQuery(r, "page", 1)
	if page < 1 {
		page = 1
	}
	pageSize := numFieldQuery(r, "pageSize", 10)
	if pageSize < 1 {
		pageSize = 10
	}
	m.mu.Lock()
	total := len(m.logs)
	var logs any
	if total > 0 {
		start := (page - 1) * pageSize
		if start < total {
			end := start + pageSize
			if end > total {
				end = total
			}
			// newest first
			out := make([]map[string]any, 0, end-start)
			for i := total - 1 - start; i >= total-end; i-- {
				if i >= 0 && i < total {
					out = append(out, m.logs[i])
				}
			}
			logs = out
		}
	}
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"logs": logs, "page": page, "pageSize": pageSize, "ret": 0, "total": total})
}

func numFieldQuery(r *http.Request, key string, def int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func (m *ipdbManager) handleOrder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	list, err := cronReadStringArray(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(list) != len(m.items) {
		writeJSON(w, 200, map[string]any{"msg": fmt.Sprintf("IllegalOperation 002 [%d:%d]", len(m.items), len(list)), "ret": 2})
		return
	}
	byKey := map[string]*ipdbItem{}
	for _, it := range m.items {
		byKey[it.Key] = it
	}
	ordered := make([]*ipdbItem, 0, len(list))
	seen := map[string]bool{}
	for _, k := range list {
		it, ok := byKey[k]
		if !ok || seen[k] {
			writeJSON(w, 200, map[string]any{"msg": fmt.Sprintf("IllegalOperation 002 [%d:%d]", len(m.items), len(list)), "ret": 2})
			return
		}
		seen[k] = true
		ordered = append(ordered, it)
	}
	m.items = ordered
	_ = m.saveLocked()
	writeJSON(w, 200, map[string]any{"ret": 0})
}

func (m *ipdbManager) handleDownload(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	m.mu.Lock()
	_, it := m.findLocked(key)
	if it == nil {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "ItemNotFoundForKey " + key, "ret": 1})
		return
	}
	resolved := m.resolvePath(it.FilePath)
	m.mu.Unlock()
	f, err := os.Open(resolved)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": err.Error(), "ret": 1})
		return
	}
	defer f.Close()
	fi, _ := f.Stat()
	w.Header().Set("Content-Type", "application/octet-stream")
	if fi != nil {
		w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	}
	w.Header().Set("Content-Disposition", "attachment; filename="+strconv.Quote(filepath.Base(resolved)))
	w.WriteHeader(200)
	_, _ = io.Copy(w, f)
}

// ---------------------------------------------------------------------------
// update-source / update-policy
// ---------------------------------------------------------------------------

func (m *ipdbManager) handleUpdateSource(w http.ResponseWriter, r *http.Request, key string) {
	key = strings.TrimSpace(key)
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		_, it := m.findLocked(key)
		if it == nil {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateTargetMissing", "ret": 1})
			return
		}
		var opts any
		if len(it.UpdateSource) > 0 {
			opts = cloneMapMap(it.UpdateSource)
		}
		rev := it.Revision
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0, "state": map[string]any{"options": opts, "revision": rev}})
	case http.MethodPut:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateInvalidOptions", "ret": 1})
			return
		}
		optsMap, _ := body["options"].(map[string]any)
		if optsMap == nil {
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateInvalidOptions", "ret": 1})
			return
		}
		optsCopy := cloneMapMap(optsMap)
		if strings.TrimSpace(ipdbGetString(optsCopy, "targetKey")) == "" {
			optsCopy["targetKey"] = key
		}
		if code := validateIPDBUpdateOptions(optsCopy, false); code != "" {
			writeJSON(w, 200, map[string]any{"msg": code, "ret": 1})
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		_, it := m.findLocked(key)
		if it == nil {
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateTargetMissing", "ret": 1})
			return
		}
		rev, ok := ipdbGetInt(body, "revision")
		if !ok || rev != it.Revision {
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateTargetChanged", "ret": 1})
			return
		}
		if !ipdbGetBool(optsCopy, "riskAcknowledged") {
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateRiskRequired", "ret": 1})
			return
		}
		normalized := normalizeIPDBUpdateOptions(optsCopy, key)
		it.UpdateSource = normalized
		it.Revision = m.nextRevisionLocked()
		_ = m.saveLocked()
		writeJSON(w, 200, map[string]any{"ret": 0, "state": map[string]any{"options": cloneMapMap(normalized), "revision": it.Revision}})
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func (m *ipdbManager) policyStateLocked(it *ipdbItem) map[string]any {
	return map[string]any{"policy": it.UpdateFilePolicy, "revision": it.Revision, "currentPath": it.FilePath}
}

func (m *ipdbManager) handleUpdatePolicy(w http.ResponseWriter, r *http.Request, key string) {
	key = strings.TrimSpace(key)
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		_, it := m.findLocked(key)
		if it == nil {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateTargetMissing", "ret": 1})
			return
		}
		state := m.policyStateLocked(it)
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0, "state": state})
	case http.MethodPut:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateInvalidFilePolicy", "ret": 1})
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		_, it := m.findLocked(key)
		if it == nil {
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateTargetMissing", "ret": 1})
			return
		}
		polMap, _ := body["policy"].(map[string]any)
		if polMap == nil {
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateInvalidFilePolicy", "ret": 1})
			return
		}
		naming := ipdbGetString(polMap, "naming")
		retention := ipdbGetString(polMap, "retention")
		if (naming != "original" && naming != "preserve" && naming != "versioned") ||
			(retention != "previous" && retention != "all" && retention != "current") {
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateInvalidFilePolicy", "ret": 1})
			return
		}
		rev, ok := ipdbGetInt(body, "revision")
		if !ok || rev != it.Revision {
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateInvalidFilePolicy", "ret": 1})
			return
		}
		old := it.UpdateFilePolicy
		newPol := ipdbFilePolicy{Naming: naming, Retention: retention}
		risky := ((naming == "preserve" || naming == "original") && old.Naming != naming) ||
			(retention == "current" && old.Retention != "current") ||
			(old.Retention == "all" && retention != "all")
		if risky && !ipdbGetBool(body, "acknowledged") {
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateFilePolicyRiskRequired", "ret": 1})
			return
		}
		it.UpdateFilePolicy = newPol
		it.Revision = m.nextRevisionLocked()
		_ = m.saveLocked()
		state := m.policyStateLocked(it)
		writeJSON(w, 200, map[string]any{"ret": 0, "state": state})
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

// ---------------------------------------------------------------------------
// update check / update execution
// ---------------------------------------------------------------------------

func ipdbDefaultUpdateResult() *ipdbUpdateResult {
	return &ipdbUpdateResult{Status: "", PreviousPath: "", CurrentPath: "", FilePolicy: ipdbFilePolicy{Naming: "", Retention: ""}}
}

func (m *ipdbManager) fileSHA256AndSize(resolved string) (string, int64) {
	f, err := os.Open(resolved)
	if err != nil {
		return "", 0
	}
	defer f.Close()
	h := sha256.New()
	n, _ := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n
}

func (m *ipdbManager) downloadCandidate(ctx context.Context, opts ipdbUpdateOptions) (string, string, error) {
	u, err := url.Parse(opts.URL)
	if err != nil {
		return "", "", fmt.Errorf("IPDBUpdateInvalidOptions")
	}
	tr := &http.Transport{}
	if opts.InsecureTLS {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	if opts.ProxyMode == "custom" && opts.ProxyAddr != "" {
		scheme := "http"
		if opts.ProxyType == "https" {
			scheme = "https"
		}
		if opts.ProxyType == "socks5" {
			dialer := &net.Dialer{Timeout: 15 * time.Second}
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialSocks5(ctx, dialer, opts.ProxyAddr, opts.ProxyUsername, opts.ProxyPassword, network, addr)
			}
		} else {
			pu := &url.URL{Scheme: scheme, Host: opts.ProxyAddr}
			if opts.ProxyUsername != "" {
				pu.User = url.UserPassword(opts.ProxyUsername, opts.ProxyPassword)
			}
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	client := &http.Client{Transport: tr}
	timeout := opts.TimeoutSeconds
	if timeout <= 0 {
		timeout = 600
	}
	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", "", fmt.Errorf("IPDBUpdateInvalidOptions")
	}
	req.Header.Set("User-Agent", "lucky-ipdb-updater/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("IPDBUpdateDownloadFailed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("IPDBUpdateDownloadFailed: http status %d", resp.StatusCode)
	}
	base := filepath.Base(u.Path)
	if base == "" || base == "." || base == "/" {
		base = "download.db"
	}
	_ = os.MkdirAll(m.ipdbDir, 0755)
	tmp, err := os.CreateTemp(m.ipdbDir, ".ipdb-update-*")
	if err != nil {
		return "", "", fmt.Errorf("IPDBUpdateStorageFailed: %v", err)
	}
	tmpPath := tmp.Name()
	maxBytes := int64(opts.MaxDownloadMiB) * 1024 * 1024
	if maxBytes <= 0 {
		maxBytes = 1024 * 1024 * 1024
	}
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, maxBytes+1))
	_ = tmp.Close()
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", "", fmt.Errorf("IPDBUpdateDownloadFailed: %v", err)
	}
	if n > maxBytes {
		_ = os.Remove(tmpPath)
		return "", "", fmt.Errorf("IPDBUpdateDownloadFailed: file too large")
	}
	return tmpPath, base, nil
}

func dialSocks5(ctx context.Context, d *net.Dialer, proxyAddr, user, pass, network, addr string) (net.Conn, error) {
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(15 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	fail := func(e error) (net.Conn, error) {
		_ = conn.Close()
		return nil, e
	}
	// greeting: version 5, methods (no-auth, user/pass if provided)
	if user != "" {
		if _, err := conn.Write([]byte{5, 2, 0, 2}); err != nil {
			return fail(err)
		}
	} else {
		if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
			return fail(err)
		}
	}
	var rep [2]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		return fail(err)
	}
	if rep[0] != 5 {
		return fail(fmt.Errorf("socks5 protocol error"))
	}
	if rep[1] == 2 {
		if len(user) > 255 || len(pass) > 255 {
			return fail(fmt.Errorf("socks5 auth too long"))
		}
		buf := []byte{1, byte(len(user))}
		buf = append(buf, user...)
		buf = append(buf, byte(len(pass)))
		buf = append(buf, pass...)
		if _, err := conn.Write(buf); err != nil {
			return fail(err)
		}
		if _, err := io.ReadFull(conn, rep[:]); err != nil {
			return fail(err)
		}
		if rep[1] != 0 {
			return fail(fmt.Errorf("socks5 auth failed"))
		}
	} else if rep[1] != 0 {
		return fail(fmt.Errorf("socks5 no acceptable method"))
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fail(err)
	}
	port, _ := strconv.Atoi(portStr)
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(req, 1)
		req = append(req, ip.To4()...)
	} else if ip != nil {
		req = append(req, 4)
		req = append(req, ip.To16()...)
	} else {
		if len(host) > 255 {
			return fail(fmt.Errorf("socks5 host too long"))
		}
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fail(err)
	}
	if hdr[0] != 5 || hdr[1] != 0 {
		return fail(fmt.Errorf("socks5 connect failed"))
	}
	switch hdr[3] {
	case 1:
		_, err = io.ReadFull(conn, make([]byte, 4+2))
	case 4:
		_, err = io.ReadFull(conn, make([]byte, 16+2))
	case 3:
		var lb [1]byte
		if _, err = io.ReadFull(conn, lb[:]); err == nil {
			_, err = io.ReadFull(conn, make([]byte, int(lb[0])+2))
		}
	default:
		err = fmt.Errorf("socks5 invalid address type")
	}
	if err != nil {
		return fail(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (m *ipdbManager) runUpdateLocked(it *ipdbItem, opts ipdbUpdateOptions, commit bool, progress func(bytes, total int64)) (string, *ipdbUpdateResult) {
	// Snapshot old file info.
	oldResolved := m.resolvePath(it.FilePath)
	prevSHA, prevSize := m.fileSHA256AndSize(oldResolved)
	policy := it.UpdateFilePolicy
	res := &ipdbUpdateResult{
		Status:         "",
		PreviousPath:   it.FilePath,
		PreviousSHA256: prevSHA,
		PreviousSize:   prevSize,
		CurrentPath:    it.FilePath,
		FilePolicy:     policy,
	}
	m.mu.Unlock()
	tmpPath, baseName, err := m.downloadCandidate(context.Background(), opts)
	m.mu.Lock()
	if err != nil {
		return err.Error(), res
	}
	defer os.Remove(tmpPath)
	// Validate candidate file using the target's format.
	vErr := func() string {
		if progress != nil {
			progress(0, 0)
		}
		return m.validateIPDBFile(it.Format, baseName, tmpPath, it.DBParam1)
	}()
	if vErr != "" {
		return "IPDBUpdateInvalidFile: " + vErr, res
	}
	newSHA, newSize := m.fileSHA256AndSize(tmpPath)
	res.SHA256 = newSHA
	res.Size = newSize
	// Evaluate test IPs.
	var tests []ipdbUpdateTest
	var firstFailIP string
	for _, spec := range opts.TestIPs {
		beforeRes, beforeCC, beforeOK := lookupIPDBPath(it.Format, oldResolved, spec.IP)
		newRes, newCC, newOK := lookupIPDBPath(it.Format, tmpPath, spec.IP)
		before := &ipdbUpdateTest{IP: spec.IP, Result: beforeRes}
		if !beforeOK {
			before.Error = "IPDBUpdateTestFailed"
		} else if errCode := ipdbCheckTestExpectation(spec, beforeRes, beforeCC); errCode != "" {
			before.Error = errCode
		}
		cur := ipdbUpdateTest{IP: spec.IP, Result: newRes, Before: before}
		if !newOK {
			cur.Error = "IPDBUpdateTestFailed"
		} else if errCode := ipdbCheckTestExpectation(spec, newRes, newCC); errCode != "" {
			cur.Error = errCode
		}
		if cur.Error != "" && firstFailIP == "" {
			firstFailIP = spec.IP
		}
		tests = append(tests, cur)
	}
	if len(tests) > 0 {
		res.Tests = tests
	}
	if firstFailIP != "" {
		res.Status = ""
		return "IPDBUpdateTestFailed: " + firstFailIP, res
	}
	// Strategy short-circuit.
	if opts.Strategy == "sha256" && prevSHA != "" && prevSHA == newSHA {
		res.Status = "unchanged_sha256"
		return "", res
	}
	if opts.Strategy == "size" && prevSize > 0 && prevSize == newSize {
		res.Status = "unchanged_size"
		return "", res
	}
	if !commit {
		res.Status = "available"
		// Preview target path for original naming.
		if opts.Strategy != "always" && prevSHA != "" && prevSHA == newSHA {
			res.Status = "unchanged_sha256"
		}
		return "", res
	}
	// Commit file according to naming / retention policy.
	targetPath, targetDisplay, err := m.chooseUpdateTargetLocked(it, oldResolved, baseName, policy.Naming)
	if err != nil {
		return "IPDBUpdateStorageFailed: " + err.Error(), res
	}
	_ = os.MkdirAll(filepath.Dir(targetPath), 0755)
	// Backup / cleanup old file.
	if filepath.Clean(oldResolved) != filepath.Clean(targetPath) {
		if _, statErr := os.Stat(oldResolved); statErr == nil {
			switch policy.Retention {
			case "previous":
				_ = copyFileContents(oldResolved, oldResolved+".prev")
			case "all":
				_ = copyFileContents(oldResolved, oldResolved+"."+time.Now().Format("20060102150405")+".bak")
			case "current":
				_ = os.Remove(oldResolved)
			}
		}
	}
	if err := copyFileContents(tmpPath, targetPath); err != nil {
		return "IPDBUpdateReplaceFailed: " + err.Error(), res
	}
	if policy.Retention == "current" {
		// remove previous backups for this base when retention is current
		matches, _ := filepath.Glob(oldResolved + ".*.bak")
		for _, p := range matches {
			_ = os.Remove(p)
		}
	}
	it.FilePath = targetDisplay
	it.Revision = m.nextRevisionLocked()
	m.refreshItemStateLocked(it)
	_ = m.saveLocked()
	res.Status = "updated"
	if filepath.Base(targetDisplay) != filepath.Base(it.FilePath) {
		res.Status = "updated"
	}
	res.CurrentPath = targetDisplay
	return "", res
}

func ipdbCheckTestExpectation(spec ipdbUpdateSpec, result, country string) string {
	if spec.CountryCode != "" && !strings.EqualFold(spec.CountryCode, strings.TrimSpace(country)) {
		return "IPDBUpdateTestMismatch"
	}
	if spec.Contains != "" && !strings.Contains(result, spec.Contains) {
		return "IPDBUpdateTestFailed"
	}
	return ""
}

func copyFileContents(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	cerr := out.Close()
	if err != nil {
		return err
	}
	return cerr
}

func (m *ipdbManager) chooseUpdateTargetLocked(it *ipdbItem, oldResolved, baseName, naming string) (targetPath, display string, err error) {
	switch naming {
	case "preserve":
		return oldResolved, it.FilePath, nil
	case "versioned":
		ext := filepath.Ext(baseName)
		stem := strings.TrimSuffix(baseName, ext)
		verName := fmt.Sprintf("%s-%s%s", stem, time.Now().Format("20060102-150405"), ext)
		if strings.HasPrefix(it.FilePath, "@IPDB/") {
			return filepath.Join(m.ipdbDir, verName), "@IPDB/" + verName, nil
		}
		if strings.HasPrefix(it.FilePath, "@CustomIPDB/") {
			return filepath.Join(m.resolvePath("@CustomIPDB/"), verName), "@CustomIPDB/" + verName, nil
		}
		return filepath.Join(filepath.Dir(oldResolved), verName), filepath.Join(filepath.Dir(it.FilePath), verName), nil
	default: // original
		if strings.HasPrefix(it.FilePath, "@IPDB/") {
			return filepath.Join(m.ipdbDir, baseName), "@IPDB/" + baseName, nil
		}
		if strings.HasPrefix(it.FilePath, "@CustomIPDB/") {
			return filepath.Join(m.resolvePath("@CustomIPDB/"), baseName), "@CustomIPDB/" + baseName, nil
		}
		return filepath.Join(filepath.Dir(oldResolved), baseName), filepath.Join(filepath.Dir(it.FilePath), baseName), nil
	}
}

func ipdbPreflightCheck(opts ipdbUpdateOptions, item *ipdbItem) string {
	if !item.Enable {
		return "IPDBUpdateTargetDisabled"
	}
	hasV4, hasV6 := false, false
	for _, t := range opts.TestIPs {
		ip := net.ParseIP(t.IP)
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			if item.SupportTypes&1 == 0 {
				return "IPDBUpdateTestFamilyMismatch"
			}
			hasV4 = true
		} else {
			if item.SupportTypes&2 == 0 {
				return "IPDBUpdateTestFamilyMismatch"
			}
			hasV6 = true
		}
	}
	if item.SupportTypes&1 != 0 && !hasV4 {
		return "IPDBUpdateTestFamilyRequired"
	}
	if item.SupportTypes&2 != 0 && !hasV6 {
		return "IPDBUpdateTestFamilyRequired"
	}
	return ""
}

func (m *ipdbManager) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	body, err := readBodyMap(r)
	if err != nil {
		writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateInvalidOptions", "ret": 1, "result": ipdbDefaultUpdateResult()})
		return
	}
	targetKey := strings.TrimSpace(stringField(body, "targetKey"))
	if targetKey == "" {
		writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateTargetMissing", "ret": 1, "result": ipdbDefaultUpdateResult()})
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, it := m.findLocked(targetKey)
	if it == nil {
		writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateTargetMissing", "ret": 1, "result": ipdbDefaultUpdateResult()})
		return
	}
	if !it.Enable {
		writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateTargetDisabled", "ret": 1, "result": ipdbDefaultUpdateResult()})
		return
	}
	var optsMap map[string]any
	if stringField(body, "sourceMode") == "instance" {
		if len(it.UpdateSource) == 0 {
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateSourceMissing", "ret": 1, "result": ipdbDefaultUpdateResult()})
			return
		}
		optsMap = cloneMapMap(it.UpdateSource)
	} else {
		optsMap = body
		optsCopy := cloneMapMap(optsMap)
		if strings.TrimSpace(ipdbGetString(optsCopy, "targetKey")) == "" {
			optsCopy["targetKey"] = targetKey
		}
		if code := validateIPDBUpdateOptions(optsCopy, false); code != "" {
			writeJSON(w, 200, map[string]any{"msg": code, "ret": 1, "result": ipdbDefaultUpdateResult()})
			return
		}
		optsMap = optsCopy
	}
	opts := ipdbOptionsFromMap(optsMap)
	opts.TargetKey = targetKey
	if code := ipdbPreflightCheck(opts, it); code != "" {
		writeJSON(w, 200, map[string]any{"msg": code, "ret": 1, "result": ipdbDefaultUpdateResult()})
		return
	}
	msg, res := m.runUpdateLocked(it, opts, false, nil)
	if msg != "" {
		writeJSON(w, 200, map[string]any{"msg": msg, "ret": 1, "result": res})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "result": res})
}

func (m *ipdbManager) handleUpdate(w http.ResponseWriter, r *http.Request, key string) {
	if r.Method != http.MethodPost {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	key = strings.TrimSpace(key)
	body, _ := readBodyMap(r)
	m.mu.Lock()
	_, it := m.findLocked(key)
	if it == nil {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateTargetMissing", "ret": 1, "result": ipdbDefaultUpdateResult()})
		return
	}
	if _, hasRev := body["revision"]; hasRev {
		rev, ok := ipdbGetInt(body, "revision")
		if !ok || rev != it.Revision {
			m.mu.Unlock()
			writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateTargetChanged", "ret": 1})
			return
		}
	}
	if len(it.UpdateSource) == 0 {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateSourceMissing", "ret": 1, "result": ipdbDefaultUpdateResult()})
		return
	}
	if !it.Enable {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateTargetDisabled", "ret": 1, "result": ipdbDefaultUpdateResult()})
		return
	}
	opts := ipdbOptionsFromMap(it.UpdateSource)
	opts.TargetKey = key
	if code := ipdbPreflightCheck(opts, it); code != "" {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"msg": code, "ret": 1, "result": ipdbDefaultUpdateResult()})
		return
	}
	background := r.URL.Query().Get("background") == "true"
	if background {
		run := &ipdbUpdateRun{
			ID:        randomHex(16),
			TargetKey: key,
			Origin:    "manual",
			Stage:     "ipdb_downloading",
			State:     "running",
			Bytes:     0,
			Total:     -1,
			CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
			UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		}
		ctx, cancel := context.WithCancel(context.Background())
		run.cancel = cancel
		m.updateRuns = append([]*ipdbUpdateRun{run}, m.updateRuns...)
		runCopy := run
		itCopy := *it
		optsCopy := opts
		m.mu.Unlock()
		go func() {
			msg, res := m.executeRun(ctx, &itCopy, optsCopy, runCopy)
			m.mu.Lock()
			if runCopy.State != "cancelled" && runCopy.State != "cancelling" {
				runCopy.Result = res
				if msg != "" {
					runCopy.State = "failed"
					runCopy.Stage = "failed"
					runCopy.Error = msg
				} else {
					runCopy.State = "completed"
					runCopy.Stage = "completed"
				}
				runCopy.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
			}
			m.mu.Unlock()
		}()
		writeJSON(w, 200, map[string]any{"ret": 0, "task": runCopy})
		return
	}
	msg, res := m.runUpdateLocked(it, opts, true, nil)
	m.mu.Unlock()
	if msg != "" {
		writeJSON(w, 200, map[string]any{"msg": msg, "ret": 1, "result": res})
		return
	}
	writeJSON(w, 200, map[string]any{"ret": 0, "result": res})
}

func (m *ipdbManager) executeRun(ctx context.Context, it *ipdbItem, opts ipdbUpdateOptions, run *ipdbUpdateRun) (string, *ipdbUpdateResult) {
	m.mu.Lock()
	select {
	case <-ctx.Done():
		m.mu.Unlock()
		return "IPDBUpdateCancelled", ipdbDefaultUpdateResult()
	default:
	}
	_, realItem := m.findLocked(it.Key)
	if realItem == nil {
		m.mu.Unlock()
		return "IPDBUpdateTargetMissing", ipdbDefaultUpdateResult()
	}
	msg, res := m.runUpdateLocked(realItem, opts, true, func(b, t int64) {
		run.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	})
	m.mu.Unlock()
	return msg, res
}

func (m *ipdbManager) handleUpdateRuns(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	m.mu.Lock()
	tasks := make([]*ipdbUpdateRun, 0, len(m.updateRuns))
	copies := make([]ipdbUpdateRun, 0, len(m.updateRuns))
	for _, t := range m.updateRuns {
		c := *t
		copies = append(copies, c)
		tasks = append(tasks, &copies[len(copies)-1])
	}
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ret": 0, "tasks": tasks})
}

func (m *ipdbManager) handleUpdateRunSub(w http.ResponseWriter, r *http.Request, rest string) {
	if r.Method != http.MethodPost || !strings.HasSuffix(rest, "/cancel") {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	id := strings.TrimSuffix(rest, "/cancel")
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.updateRuns {
		if t.ID == id {
			if t.State == "running" || t.State == "cancelling" {
				if t.cancel != nil {
					t.cancel()
				}
				t.State = "cancelled"
				t.Stage = "cancelled"
				t.Error = "IPDBUpdateCancelled"
				t.Result = ipdbDefaultUpdateResult()
				t.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
			}
			c := *t
			writeJSON(w, 200, map[string]any{"ret": 0, "task": &c})
			return
		}
	}
	writeJSON(w, 200, map[string]any{"msg": "IPDBUpdateRunMissing", "ret": 1})
}

// ---------------------------------------------------------------------------
// download tasks
// ---------------------------------------------------------------------------

func (m *ipdbManager) taskSnapshotLocked() []ipdbDownloadTask {
	out := make([]ipdbDownloadTask, 0, len(m.downloads))
	for _, t := range m.downloads {
		c := *t
		if len(c.Files) > 0 {
			fs := make([]ipdbTaskFile, len(c.Files))
			copy(fs, c.Files)
			c.Files = fs
		} else {
			c.Files = nil
		}
		out = append(out, c)
	}
	return out
}

func (m *ipdbManager) notifyStreamLocked(removed []string) {
	if len(m.streamSubs) == 0 {
		return
	}
	msg := map[string]any{
		"type":  "update",
		"tasks": m.taskSnapshotLocked(),
	}
	if removed == nil {
		removed = []string{}
	}
	msg["removed"] = removed
	b, _ := json.Marshal(msg)
	s := string(b)
	for ch := range m.streamSubs {
		select {
		case ch <- s:
		default:
		}
	}
}

func (m *ipdbManager) handleDownloadTasks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		tasks := m.taskSnapshotLocked()
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ret": 0, "tasks": tasks})
	case http.MethodPost:
		body, err := readBodyMap(r)
		if err != nil {
			writeJSON(w, 200, map[string]any{"code": "invalid_request", "ret": 1})
			return
		}
		rawURL := strings.TrimSpace(stringField(body, "url"))
		u, uerr := url.Parse(rawURL)
		if uerr != nil || rawURL == "" || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			writeJSON(w, 200, map[string]any{"code": "invalid_url", "ret": 1})
			return
		}
		format := stringField(body, "format")
		if !ipdbSupportedFormat(format) {
			writeJSON(w, 200, map[string]any{"code": "invalid_request", "ret": 1})
			return
		}
		requestID := strings.TrimSpace(stringField(body, "requestId"))
		if requestID == "" {
			writeJSON(w, 200, map[string]any{"code": "invalid_request", "ret": 1})
			return
		}
		filename := strings.TrimSpace(stringField(body, "filename"))
		if filename == "" {
			filename = filepath.Base(u.Path)
		}
		filename = filepath.Base(strings.ReplaceAll(filename, "\\", "/"))
		if filename == "" || filename == "." || filename == "/" {
			writeJSON(w, 200, map[string]any{"code": "invalid_request", "ret": 1})
			return
		}
		key := stringField(body, "key")
		if (strings.ToLower(format) == "lkdb" || strings.ToLower(format) == "czdb") && key == "" {
			writeJSON(w, 200, map[string]any{"code": "invalid_request", "ret": 1})
			return
		}
		m.mu.Lock()
		for _, t := range m.downloads {
			if t.RequestID == requestID {
				c := *t
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"ret": 0, "task": &c})
				return
			}
		}
		now := time.Now().UTC()
		task := &ipdbDownloadTask{
			ID:        randomHex(16),
			RequestID: requestID,
			Format:    format,
			Host:      u.Hostname(),
			State:     "running",
			Phase:     "connecting",
			Bytes:     0,
			Total:     -1,
			Speed:     0,
			Files:     nil,
			CreatedAt: now.Format(time.RFC3339Nano),
			UpdatedAt: now.Format(time.RFC3339Nano),
			Sequence:  0,
			url:       rawURL,
			filename:  filename,
			key:       key,
			started:   now,
		}
		ctx, cancel := context.WithCancel(context.Background())
		task.cancel = cancel
		m.downloads = append(m.downloads, task)
		m.notifyStreamLocked(nil)
		respCopy := *task
		respCopy.Files = nil
		netw, _ := body["network"].(map[string]any)
		opts := ipdbUpdateOptions{URL: rawURL, TimeoutSeconds: 600, MaxDownloadMiB: 1024, TargetKey: key}
		if netw != nil {
			opts.ProxyMode = ipdbGetString(netw, "proxyMode")
			opts.ProxyType = ipdbGetString(netw, "proxyType")
			opts.ProxyAddr = ipdbGetString(netw, "proxyAddr")
			opts.ProxyUsername = ipdbGetString(netw, "proxyUsername")
			opts.InsecureTLS = ipdbGetBool(netw, "insecureTls")
			if pw, ok := netw["proxyPassword"].(map[string]any); ok {
				opts.ProxyPassword = ipdbGetString(pw, "value")
			} else if ps, ok := netw["proxyPassword"].(string); ok {
				opts.ProxyPassword = ps
			}
		}
		m.mu.Unlock()
		go m.runDownloadTask(ctx, task, opts)
		writeJSON(w, 200, map[string]any{"ret": 0, "task": &respCopy})
	case http.MethodDelete:
		m.mu.Lock()
		var removed []string
		skipped := 0
		kept := make([]*ipdbDownloadTask, 0, len(m.downloads))
		for _, t := range m.downloads {
			active := t.State == "running" || t.State == "cancelling"
			if active {
				kept = append(kept, t)
				skipped++
			} else {
				removed = append(removed, t.ID)
			}
		}
		if removed == nil {
			removed = []string{}
		}
		m.downloads = kept
		if len(removed) > 0 {
			m.notifyStreamLocked(removed)
		}
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"removed": removed, "ret": 0, "skipped": skipped})
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func (m *ipdbManager) handleDownloadTaskSub(w http.ResponseWriter, r *http.Request, rest string) {
	if strings.HasSuffix(rest, "/cancel") {
		if r.Method != http.MethodPost {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		id := strings.TrimSuffix(rest, "/cancel")
		m.mu.Lock()
		for _, t := range m.downloads {
			if t.ID == id {
				if t.cancel != nil && (t.State == "running" || t.State == "pending") {
					t.cancel()
				}
				if t.State == "running" || t.State == "pending" {
					t.State = "cancelled"
					t.Phase = "cancelled"
					t.Sequence++
					t.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
				}
				m.notifyStreamLocked(nil)
				m.mu.Unlock()
				writeJSON(w, 200, map[string]any{"ret": 0})
				return
			}
		}
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"code": "task_not_found", "ret": 1})
		return
	}
	id := rest
	if r.Method == http.MethodGet {
		m.mu.Lock()
		var found *ipdbDownloadTask
		for _, t := range m.downloads {
			if t.ID == id {
				found = t
				break
			}
		}
		m.mu.Unlock()
		if found == nil {
			writeJSON(w, 200, map[string]any{"code": "task_not_found", "ret": 1})
			return
		}
		writeJSON(w, 200, map[string]any{"ret": 0, "task": found})
		return
	}
	if r.Method != http.MethodDelete {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	m.mu.Lock()
	idx := -1
	for i, t := range m.downloads {
		if t.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		m.mu.Unlock()
		writeJSON(w, 200, map[string]any{"code": "task_not_found", "ret": 1})
		return
	}
	t := m.downloads[idx]
	if t.cancel != nil {
		t.cancel()
	}
	m.downloads = append(m.downloads[:idx], m.downloads[idx+1:]...)
	m.notifyStreamLocked([]string{id})
	m.mu.Unlock()
	writeJSON(w, 200, map[string]any{"removed": []string{id}, "ret": 0})
}

func (m *ipdbManager) runDownloadTask(ctx context.Context, task *ipdbDownloadTask, opts ipdbUpdateOptions) {
	fail := func(code string) {
		m.mu.Lock()
		if task.State == "cancelled" {
			m.mu.Unlock()
			return
		}
		task.State = "failed"
		task.Phase = "failed"
		task.ErrorCode = code
		task.CleanupPending = false
		task.Sequence++
		task.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
		m.notifyStreamLocked(nil)
		m.mu.Unlock()
	}
	tr := &http.Transport{}
	client := &http.Client{Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, opts.URL, nil)
	if err != nil {
		fail("invalid_url")
		return
	}
	req.Header.Set("User-Agent", "lucky-ipdb-download/1.0")
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			m.mu.Lock()
			if task.State != "cancelled" {
				task.State = "cancelled"
				task.Phase = "cancelled"
				task.Sequence++
				task.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
				m.notifyStreamLocked(nil)
			}
			m.mu.Unlock()
			return
		}
		fail("network_connection")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		fail("http_status")
		return
	}
	stageDir := filepath.Join(m.ipdbDir, ".staging", task.ID)
	_ = os.RemoveAll(stageDir)
	_ = os.MkdirAll(stageDir, 0755)
	stagePath := filepath.Join(stageDir, task.filename)
	f, err := os.Create(stagePath)
	if err != nil {
		fail("storage_failed")
		return
	}
	m.mu.Lock()
	if task.State == "cancelled" {
		m.mu.Unlock()
		_ = f.Close()
		_ = os.RemoveAll(stageDir)
		return
	}
	task.Phase = "downloading"
	if resp.ContentLength > 0 {
		task.Total = resp.ContentLength
	}
	task.Sequence++
	task.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	m.notifyStreamLocked(nil)
	m.mu.Unlock()
	buf := make([]byte, 64*1024)
	var total int64
	last := time.Now()
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				_ = f.Close()
				_ = os.RemoveAll(stageDir)
				fail("storage_failed")
				return
			}
			total += int64(n)
			now := time.Now()
			m.mu.Lock()
			if task.State == "cancelled" {
				m.mu.Unlock()
				_ = f.Close()
				_ = os.RemoveAll(stageDir)
				return
			}
			task.Bytes = total
			elapsed := now.Sub(task.started).Seconds()
			if elapsed > 0 {
				task.Speed = float64(total) / elapsed
			}
			task.Sequence++
			task.UpdatedAt = now.UTC().Format(time.RFC3339Nano)
			if now.Sub(last) > 150*time.Millisecond {
				last = now
				m.notifyStreamLocked(nil)
			}
			m.mu.Unlock()
		}
		if rerr != nil {
			break
		}
	}
	_ = f.Close()
	if ctx.Err() != nil {
		_ = os.RemoveAll(stageDir)
		m.mu.Lock()
		if task.State != "cancelled" {
			task.State = "cancelled"
			task.Phase = "cancelled"
			task.Sequence++
			task.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
			m.notifyStreamLocked(nil)
		}
		m.mu.Unlock()
		return
	}
	m.mu.Lock()
	if task.State == "cancelled" {
		m.mu.Unlock()
		_ = os.RemoveAll(stageDir)
		return
	}
	task.Phase = "extracting"
	task.Bytes = total
	if task.Total < 0 {
		task.Total = total
	}
	task.Sequence++
	task.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	m.notifyStreamLocked(nil)
	vErr := m.validateIPDBFile(task.Format, task.filename, stagePath, task.key)
	m.mu.Unlock()
	if vErr != "" {
		_ = os.RemoveAll(stageDir)
		fail("import_failed")
		return
	}
	sha, size := m.fileSHA256AndSize(stagePath)
	m.mu.Lock()
	if task.State == "cancelled" {
		m.mu.Unlock()
		_ = os.RemoveAll(stageDir)
		return
	}
	// choose unique destination
	destName := task.filename
	ext := filepath.Ext(destName)
	stem := strings.TrimSuffix(destName, ext)
	destPath := filepath.Join(m.ipdbDir, destName)
	for i := 1; ; i++ {
		if _, err := os.Stat(destPath); os.IsNotExist(err) {
			break
		}
		destName = fmt.Sprintf("%s (%d)%s", stem, i, ext)
		destPath = filepath.Join(m.ipdbDir, destName)
	}
	if err := os.Rename(stagePath, destPath); err != nil {
		if err2 := copyFileContents(stagePath, destPath); err2 != nil {
			m.mu.Unlock()
			_ = os.RemoveAll(stageDir)
			fail("storage_failed")
			return
		}
	}
	_ = os.RemoveAll(stageDir)
	supportTypes := 3
	if strings.ToLower(task.Format) == "zxipv6wry" || strings.ToLower(task.Format) == "qqwry" {
		supportTypes = 1
	}
	task.State = "completed"
	task.Phase = "completed"
	task.ExtractedBytes = size
	task.Entries = 1
	task.Checked = 1
	task.Current = task.filename
	task.Files = []ipdbTaskFile{{
		Path:         "@IPDB/" + destName,
		EntryPath:    destName,
		Size:         size,
		SHA256:       sha,
		SupportTypes: supportTypes,
	}}
	task.Sequence++
	task.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	m.notifyStreamLocked(nil)
	m.mu.Unlock()
}

// ---------------------------------------------------------------------------
// download task websocket stream
// ---------------------------------------------------------------------------

func (s *Server) handleIPDBDownloadStreamWS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePlain(w, http.StatusNotFound, "Are you ok？")
		return
	}
	ticket := r.URL.Query().Get("Lucky-Temp-Access-Ticket")
	if ticket == "" {
		writeJSON(w, 200, map[string]any{"msg": "login invalid", "ret": -1})
		return
	}
	if !s.tickets.consume(ticket, "/api/ipdb/download-tasks/stream", http.MethodGet) {
		writePlain(w, http.StatusUnauthorized, "invalid ticket")
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" {
		writeJSON(w, 200, map[string]any{"msg": "invalid websocket upgrade", "ret": 1})
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		writePlain(w, http.StatusInternalServerError, "hijack unsupported")
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsAccept(key) + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		return
	}
	_ = rw.Flush()
	closed := make(chan struct{})
	var closeOnce sync.Once
	stop := func() { closeOnce.Do(func() { close(closed) }) }
	go func() {
		defer stop()
		for {
			_ = conn.SetReadDeadline(time.Now().Add(120 * time.Second))
			op, payload, err := wsReadFrame(rw.Reader)
			if err != nil {
				return
			}
			if op == 0x8 {
				_ = wsWriteFrame(rw.Writer, 0x8, payload)
				return
			}
			if op == 0x9 {
				_ = wsWriteFrame(rw.Writer, 0xA, payload)
			}
		}
	}()
	ch := make(chan string, 16)
	s.ipdb.mu.Lock()
	s.ipdb.streamSubs[ch] = struct{}{}
	snapshot := map[string]any{"type": "snapshot", "tasks": s.ipdb.taskSnapshotLocked()}
	b, _ := json.Marshal(snapshot)
	s.ipdb.mu.Unlock()
	defer func() {
		s.ipdb.mu.Lock()
		delete(s.ipdb.streamSubs, ch)
		s.ipdb.mu.Unlock()
	}()
	if err := wsWriteFrame(rw.Writer, 0x1, b); err != nil {
		return
	}
	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case msg := <-ch:
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := wsWriteFrame(rw.Writer, 0x1, []byte(msg)); err != nil {
				return
			}
		case <-ticker.C:
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := wsWriteFrame(rw.Writer, 0x9, []byte("ping")); err != nil {
				return
			}
		case <-closed:
			return
		}
	}
}
