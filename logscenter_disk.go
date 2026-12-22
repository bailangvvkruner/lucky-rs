package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

type lcCatalog struct {
	Version     int                         `json:"version"`
	LocationKey string                      `json:"locationKey"`
	Streams     map[string]*lcCatalogStream `json:"streams"`
}

type lcCatalogStream struct {
	Stream         string `json:"stream"`
	ManifestPath   string `json:"manifestPath"`
	ActiveFilePath string `json:"activeFilePath"`
	LastSeq        uint64 `json:"lastSeq"`
	LocalBytes     int64  `json:"localBytes"`
	LocalFileCount int    `json:"localFileCount"`
}

type lcManifest struct {
	Version             int         `json:"version"`
	Stream              string      `json:"stream"`
	ActiveFile          string      `json:"activeFile"`
	ActiveFormatVersion int         `json:"activeFormatVersion"`
	ActiveDate          string      `json:"activeDate"`
	ActiveStartTs       int64       `json:"activeStartTs"`
	ActiveEndTs         int64       `json:"activeEndTs"`
	ActiveRecords       int         `json:"activeRecords"`
	ActiveSize          int64       `json:"activeSize"`
	LastSeq             uint64      `json:"lastSeq"`
	Segments            []lcSegment `json:"segments,omitempty"`
}

type lcSegment struct {
	Name          string `json:"name"`
	FormatVersion int    `json:"formatVersion"`
	StartTs       int64  `json:"startTs"`
	EndTs         int64  `json:"endTs"`
	TimeZone      string `json:"timeZone"`
	Size          int64  `json:"size"`
	Records       int    `json:"records"`
	LastSeq       uint64 `json:"lastSeq"`
	StatsVerified bool   `json:"statsVerified"`
	Compressed    bool   `json:"compressed,omitempty"`
	RawSize       int64  `json:"rawSize,omitempty"`
	ContentDigest string `json:"contentDigest,omitempty"`
}

type lcFileStat struct {
	Path    string
	Rel     string
	Size    int64
	Mode    os.FileMode
	ModTime int64
}

func lcLocation() *time.Location {
	if appLocation != nil {
		return appLocation
	}
	return time.Local
}

func lcTimeZoneName() string {
	name := lcLocation().String()
	if name == "" || name == "Local" {
		if b, err := os.ReadFile("/etc/timezone"); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
		if tz := strings.TrimSpace(os.Getenv("TZ")); tz != "" {
			return tz
		}
	}
	return name
}

func lcSafePathSegment(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "." || s == ".." {
		return ""
	}
	s = strings.ReplaceAll(s, "\\", "_")
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.ReplaceAll(s, "\x00", "_")
	return s
}

func lcStreamRelDir(s *logCenterStream) string {
	if s == nil {
		return ""
	}
	module := lcSafePathSegment(s.Module)
	if module == "" {
		module = "_unknown"
	}
	name := strings.TrimSpace(s.LocalPathName)
	if name == "" {
		name = s.Stream
	}
	name = filepath.ToSlash(filepath.Clean(strings.ReplaceAll(name, "\\", "/")))
	name = strings.TrimPrefix(name, "/")
	parts := strings.Split(name, "/")
	var clean []string
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			clean = nil
			break
		}
		clean = append(clean, lcSafePathSegment(p))
	}
	if len(clean) == 0 {
		clean = []string{lcSafePathSegment(s.Stream)}
	}
	if clean[0] == module {
		return strings.Join(clean, "/")
	}
	return module + "/" + strings.Join(clean, "/")
}

func newLCCatalog(locationKey string) *lcCatalog {
	return &lcCatalog{Version: 1, LocationKey: locationKey, Streams: map[string]*lcCatalogStream{}}
}

func writeLCFileAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp-" + randomLCAlphaNum(6)
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	_ = os.Chmod(tmp, mode)
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func readLCCatalog(root string) (*lcCatalog, error) {
	for _, name := range []string{"catalog.json", "catalog.json.bak"} {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			continue
		}
		var cat lcCatalog
		if err := json.Unmarshal(b, &cat); err != nil {
			continue
		}
		if cat.Version == 0 {
			cat.Version = 1
		}
		if cat.Streams == nil {
			cat.Streams = map[string]*lcCatalogStream{}
		}
		return &cat, nil
	}
	return nil, os.ErrNotExist
}

func writeLCCatalog(root string, cat *lcCatalog) error {
	if cat == nil {
		return nil
	}
	if cat.Version == 0 {
		cat.Version = 1
	}
	if cat.Streams == nil {
		cat.Streams = map[string]*lcCatalogStream{}
	}
	b, err := json.MarshalIndent(cat, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := writeLCFileAtomic(filepath.Join(root, "catalog.json"), b, 0o600); err != nil {
		return err
	}
	return writeLCFileAtomic(filepath.Join(root, "catalog.json.bak"), b, 0o600)
}

func newLCManifest(stream string) *lcManifest {
	return &lcManifest{
		Version:             1,
		Stream:              stream,
		ActiveFile:          "current.ndjson",
		ActiveFormatVersion: 1,
	}
}

func loadLCManifest(dir, stream string) (*lcManifest, error) {
	for _, name := range []string{"manifest.json", "manifest.json.bak"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		var man lcManifest
		if err := json.Unmarshal(b, &man); err != nil {
			continue
		}
		if man.Version == 0 {
			man.Version = 1
		}
		if man.Stream == "" {
			man.Stream = stream
		}
		if man.ActiveFile == "" {
			man.ActiveFile = "current.ndjson"
		}
		if man.ActiveFormatVersion == 0 {
			man.ActiveFormatVersion = 1
		}
		return &man, nil
	}
	man := newLCManifest(stream)
	// If a previous writer left current.ndjson without a manifest, rebuild
	// basic active-file metadata from it.
	cur := filepath.Join(dir, man.ActiveFile)
	if st, err := os.Stat(cur); err == nil && st.Mode().IsRegular() {
		man.ActiveDate = time.Unix(0, st.ModTime().UnixNano()).In(lcLocation()).Format("2006-01-02")
		man.ActiveSize = st.Size()
		if recs, err := readLCRecordsFromFile(cur, false); err == nil {
			man.ActiveRecords = len(recs)
			if len(recs) > 0 {
				man.ActiveStartTs = recs[0].Ts
				man.ActiveEndTs = recs[len(recs)-1].Ts
				man.LastSeq = recs[len(recs)-1].Seq
			}
		}
	}
	return man, nil
}

func writeLCManifest(dir string, man *lcManifest) error {
	if man == nil {
		return nil
	}
	if man.Version == 0 {
		man.Version = 1
	}
	if man.ActiveFile == "" {
		man.ActiveFile = "current.ndjson"
	}
	b, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := writeLCFileAtomic(filepath.Join(dir, "manifest.json"), b, 0o600); err != nil {
		return err
	}
	return writeLCFileAtomic(filepath.Join(dir, "manifest.json.bak"), b, 0o600)
}

func (m *logsCenterManager) updateCatalogForStreamLocked(loc *logCenterLocationConfig, s *logCenterStream, man *lcManifest) {
	if loc == nil || s == nil || man == nil {
		return
	}
	root := m.resolveLocationRoot(loc.Root)
	if root == "" {
		return
	}
	relDir := lcStreamRelDir(s)
	if relDir == "" {
		return
	}
	cat, err := readLCCatalog(root)
	if err != nil || cat == nil {
		cat = newLCCatalog(loc.Key)
	}
	dir := filepath.Join(root, filepath.FromSlash(relDir))
	var localBytes int64
	fileCount := 0
	if man.ActiveRecords > 0 || man.ActiveSize > 0 {
		if st, err := os.Stat(filepath.Join(dir, man.ActiveFile)); err == nil && st.Mode().IsRegular() {
			localBytes += st.Size()
			fileCount++
		}
	} else if st, err := os.Stat(filepath.Join(dir, man.ActiveFile)); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
		localBytes += st.Size()
		fileCount++
	}
	for _, seg := range man.Segments {
		if st, err := os.Stat(filepath.Join(dir, seg.Name)); err == nil && st.Mode().IsRegular() {
			localBytes += st.Size()
			fileCount++
		}
	}
	if fileCount == 0 {
		delete(cat.Streams, s.Stream)
	} else {
		cat.Streams[s.Stream] = &lcCatalogStream{
			Stream:         s.Stream,
			ManifestPath:   relDir + "/manifest.json",
			ActiveFilePath: relDir + "/" + man.ActiveFile,
			LastSeq:        man.LastSeq,
			LocalBytes:     localBytes,
			LocalFileCount: fileCount,
		}
	}
	_ = writeLCCatalog(root, cat)
}

func (m *logsCenterManager) writeDiskRecordLocked(s *logCenterStream, rec *logCenterRecord) {
	if s == nil || rec == nil || !s.LocalEnabled {
		return
	}
	cfg := m.configLocked()
	if !cfg.Local.Enabled {
		return
	}
	loc, _ := m.locationByKeyLocked(s.LocationKey)
	if loc == nil || !logCenterBool(loc.Enabled) {
		return
	}
	root := m.resolveLocationRoot(loc.Root)
	if root == "" {
		return
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return
	}
	relDir := lcStreamRelDir(s)
	dir := filepath.Join(root, filepath.FromSlash(relDir))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	man, err := loadLCManifest(dir, s.Stream)
	if err != nil || man == nil {
		man = newLCManifest(s.Stream)
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	line = append(line, '\n')
	maxRecords := loc.MaxRecordsPerFile
	if maxRecords <= 0 {
		maxRecords = 100000
	}
	maxBytes := int64(loc.MaxFileSizeMB) * 1024 * 1024
	if maxBytes <= 0 {
		maxBytes = 10 * 1024 * 1024
	}
	activePath := filepath.Join(dir, man.ActiveFile)
	needRotate := man.ActiveRecords >= maxRecords || (man.ActiveRecords > 0 && maxBytes > 0 && man.ActiveSize+int64(len(line)) > maxBytes)
	if needRotate {
		if st, err := os.Stat(activePath); err == nil && st.Mode().IsRegular() {
			if man.ActiveRecords > 0 && man.ActiveSize > 0 {
				date := man.ActiveDate
				if date == "" {
					ts := man.ActiveStartTs
					if ts == 0 {
						ts = time.Now().UnixNano()
					}
					date = time.Unix(0, ts).In(lcLocation()).Format("2006-01-02")
				}
				usedBase := map[string]bool{}
				for _, seg := range man.Segments {
					usedBase[strings.TrimSuffix(seg.Name, ".zst")] = true
				}
				var target string
				for idx := 0; ; idx++ {
					base := fmt.Sprintf("%s.%d.ndjson", date, idx)
					if usedBase[base] {
						continue
					}
					if _, err := os.Stat(filepath.Join(dir, base)); err == nil {
						continue
					}
					if _, err := os.Stat(filepath.Join(dir, base+".zst")); err == nil {
						continue
					}
					target = base
					break
				}
				if err := os.Rename(activePath, filepath.Join(dir, target)); err != nil {
					data, rerr := os.ReadFile(activePath)
					if rerr == nil {
						if werr := writeLCFileAtomic(filepath.Join(dir, target), data, 0o600); werr == nil {
							_ = os.Remove(activePath)
						}
					}
				}
				seg := lcSegment{
					Name: target, FormatVersion: 1, StartTs: man.ActiveStartTs, EndTs: man.ActiveEndTs,
					TimeZone: lcTimeZoneName(), Size: man.ActiveSize, Records: man.ActiveRecords,
					LastSeq: man.LastSeq, StatsVerified: true,
				}
				man.Segments = append(man.Segments, seg)
			} else {
				_ = os.Remove(activePath)
			}
			man.ActiveRecords = 0
			man.ActiveSize = 0
			man.ActiveStartTs = 0
			man.ActiveEndTs = 0
		}
	}
	date := time.Unix(0, rec.Ts).In(lcLocation()).Format("2006-01-02")
	if man.ActiveRecords == 0 {
		man.ActiveDate = date
		man.ActiveStartTs = rec.Ts
		man.ActiveEndTs = rec.Ts
		man.ActiveRecords = 0
		man.ActiveSize = 0
	} else {
		if man.ActiveDate == "" {
			man.ActiveDate = date
		}
		if man.ActiveStartTs == 0 || rec.Ts < man.ActiveStartTs {
			man.ActiveStartTs = rec.Ts
		}
		if rec.Ts > man.ActiveEndTs || man.ActiveEndTs == 0 {
			man.ActiveEndTs = rec.Ts
		}
	}
	f, err := os.OpenFile(activePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, werr := f.Write(line)
	_ = f.Close()
	if werr != nil {
		return
	}
	_ = os.Chmod(activePath, 0o600)
	man.ActiveRecords++
	man.ActiveSize += int64(len(line))
	if rec.Seq > man.LastSeq {
		man.LastSeq = rec.Seq
	}
	_ = writeLCManifest(dir, man)
	m.updateCatalogForStreamLocked(loc, s, man)
}

func lcZstdDecompress(data []byte) ([]byte, error) {
	dec, err := zstd.NewReader(nil)
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	return dec.DecodeAll(data, nil)
}

func lcZstdCompress(data []byte) ([]byte, error) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	return enc.EncodeAll(data, nil), nil
}

func readLCRecordsFromFile(path string, compressed bool) ([]*logCenterRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if compressed || strings.HasSuffix(path, ".zst") {
		data, err = lcZstdDecompress(data)
		if err != nil {
			return nil, err
		}
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 64*1024*1024)
	out := make([]*logCenterRecord, 0, 16)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec logCenterRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		out = append(out, &rec)
	}
	return out, nil
}

func walkLCFiles(root string) ([]lcFileStat, error) {
	var out []lcFileStat
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		out = append(out, lcFileStat{
			Path: path, Rel: filepath.ToSlash(rel), Size: info.Size(),
			Mode: info.Mode(), ModTime: info.ModTime().UnixMilli(),
		})
		return nil
	})
	return out, err
}

func (m *logsCenterManager) loadDiskSequences() {
	cfg := m.configLocked()
	for _, loc := range cfg.Local.Locations {
		if loc == nil {
			continue
		}
		root := m.resolveLocationRoot(loc.Root)
		if root == "" {
			continue
		}
		if st, err := os.Stat(root); err != nil || !st.IsDir() {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d == nil {
				return nil
			}
			if d.IsDir() {
				if path != root {
					name := d.Name()
					if strings.HasPrefix(name, ".") {
						return filepath.SkipDir
					}
				}
				return nil
			}
			if d.Name() == "manifest.json" || d.Name() == "manifest.json.bak" {
				if d.Name() != "manifest.json" {
					return nil
				}
				if b, err := os.ReadFile(path); err == nil {
					var man lcManifest
					if json.Unmarshal(b, &man) == nil && man.Stream != "" {
						if man.LastSeq > m.seqs[man.Stream] {
							m.seqs[man.Stream] = man.LastSeq
						}
					}
				}
			}
			return nil
		})
		if cat, err := readLCCatalog(root); err == nil && cat != nil {
			for _, ent := range cat.Streams {
				if ent == nil || ent.Stream == "" {
					continue
				}
				if ent.LastSeq > m.seqs[ent.Stream] {
					m.seqs[ent.Stream] = ent.LastSeq
				}
			}
		}
	}
}

type lcDiskDataFile struct {
	Path          string
	Name          string
	Size          int64
	StartTs       int64
	EndTs         int64
	Records       int
	LastSeq       uint64
	Current       bool
	Compressed    bool
	RawSize       int64
	ContentDigest string
	Missing       bool
}

type lcStreamInventory struct {
	Stream        *logCenterStream
	LocationKey   string
	Root          string
	Dir           string
	RelDir        string
	Manifest      *lcManifest
	Files         []*lcDiskDataFile
	DataBytes     int64
	MetadataBytes int64
	Known         bool
	UpdatedAt     int64
	MinTs         int64
	MaxTs         int64
}

func (m *logsCenterManager) findStreamLocked(stream string) *logCenterStream {
	if s, ok := m.streams[stream]; ok {
		return s
	}
	if ov, ok := m.state.StreamConfigs[stream]; ok {
		return ov
	}
	return nil
}

func inventoryFromManifest(streamName string, s *logCenterStream, loc *logCenterLocationConfig, root, relDir, dir string, man *lcManifest) *lcStreamInventory {
	inv := &lcStreamInventory{
		Stream: s, LocationKey: loc.Key, Root: root, Dir: dir, RelDir: relDir,
		Manifest: man, Known: true,
	}
	if man == nil {
		return inv
	}
	// active file
	activePath := filepath.Join(dir, man.ActiveFile)
	if st, err := os.Stat(activePath); err == nil && st.Mode().IsRegular() {
		inv.Files = append(inv.Files, &lcDiskDataFile{
			Path: activePath, Name: man.ActiveFile, Size: st.Size(),
			StartTs: man.ActiveStartTs, EndTs: man.ActiveEndTs, Records: man.ActiveRecords,
			LastSeq: man.LastSeq, Current: true,
		})
		inv.DataBytes += st.Size()
		inv.UpdatedAt = maxInt64(inv.UpdatedAt, st.ModTime().UnixMilli())
		if man.ActiveStartTs > 0 {
			inv.MinTs = lcMinNonZero(inv.MinTs, man.ActiveStartTs)
			inv.MaxTs = lcMaxInt64(inv.MaxTs, man.ActiveEndTs)
		}
	}
	for _, seg := range man.Segments {
		p := filepath.Join(dir, seg.Name)
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		inv.Files = append(inv.Files, &lcDiskDataFile{
			Path: p, Name: seg.Name, Size: st.Size(), StartTs: seg.StartTs, EndTs: seg.EndTs,
			Records: seg.Records, LastSeq: seg.LastSeq, Compressed: seg.Compressed || strings.HasSuffix(seg.Name, ".zst"),
			RawSize: seg.RawSize, ContentDigest: seg.ContentDigest,
		})
		inv.DataBytes += st.Size()
		inv.UpdatedAt = maxInt64(inv.UpdatedAt, st.ModTime().UnixMilli())
		if seg.StartTs > 0 {
			inv.MinTs = lcMinNonZero(inv.MinTs, seg.StartTs)
			inv.MaxTs = lcMaxInt64(inv.MaxTs, seg.EndTs)
		}
	}
	// Metadata files.
	for _, name := range []string{"manifest.json", "manifest.json.bak"} {
		if st, err := os.Stat(filepath.Join(dir, name)); err == nil && st.Mode().IsRegular() {
			inv.MetadataBytes += st.Size()
		}
	}
	sort.Slice(inv.Files, func(i, j int) bool {
		if inv.Files[i].StartTs == inv.Files[j].StartTs {
			return inv.Files[i].Name < inv.Files[j].Name
		}
		return inv.Files[i].StartTs < inv.Files[j].StartTs
	})
	return inv
}

func maxInt64(a, b int64) int64 {
	if b > a {
		return b
	}
	return a
}
func lcMaxInt64(a, b int64) int64 {
	if b > a {
		return b
	}
	return a
}
func lcMinNonZero(a, b int64) int64 {
	if a == 0 || (b > 0 && b < a) {
		return b
	}
	return a
}

// buildLocationInventoryLocked scans one configured location and returns all
// known on-disk stream inventories.
func (m *logsCenterManager) buildLocationInventoryLocked(loc *logCenterLocationConfig) map[string]*lcStreamInventory {
	out := map[string]*lcStreamInventory{}
	if loc == nil {
		return out
	}
	root := m.resolveLocationRoot(loc.Root)
	if root == "" {
		return out
	}
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return out
	}
	cat, _ := readLCCatalog(root)
	candidates := map[string]*logCenterStream{}
	if cat != nil {
		for name, ent := range cat.Streams {
			if ent == nil {
				continue
			}
			s := m.findStreamLocked(name)
			if s == nil {
				s = &logCenterStream{Stream: name, Status: "active", MemoryMaxEntries: 256}
			}
			candidates[name] = s
			_ = ent
		}
	}
	for _, s := range m.streams {
		if s == nil {
			continue
		}
		if s.LocationKey == loc.Key {
			candidates[s.Stream] = s
			continue
		}
		for _, hk := range s.HistoryLocationKeys {
			if hk == loc.Key {
				candidates[s.Stream] = s
				break
			}
		}
	}
	// Also discover directories containing manifest.json even if catalog lacks them.
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		if d.IsDir() {
			if path != root && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "manifest.json" {
			dir := filepath.Dir(path)
			rel, rerr := filepath.Rel(root, dir)
			if rerr != nil {
				return nil
			}
			rel = filepath.ToSlash(rel)
			man, merr := loadLCManifest(dir, "")
			if merr != nil || man == nil || man.Stream == "" {
				return nil
			}
			if _, ok := candidates[man.Stream]; !ok {
				s := m.findStreamLocked(man.Stream)
				if s == nil {
					// Try to infer module from the first path segment.
					parts := strings.Split(rel, "/")
					mod := ""
					if len(parts) > 0 {
						mod = parts[0]
					}
					s = &logCenterStream{Stream: man.Stream, Module: mod, Status: "active", MemoryMaxEntries: 256}
				}
				candidates[man.Stream] = s
			}
		}
		return nil
	})
	for name, s := range candidates {
		relDir := lcStreamRelDir(s)
		if relDir == "" {
			continue
		}
		dir := filepath.Join(root, filepath.FromSlash(relDir))
		st, err := os.Stat(dir)
		if err != nil || !st.IsDir() {
			// Catalog might specify a different manifest path.
			if cat != nil {
				if ent := cat.Streams[name]; ent != nil && ent.ManifestPath != "" {
					altDir := filepath.Dir(filepath.Join(root, filepath.FromSlash(strings.TrimSuffix(ent.ManifestPath, "/manifest.json"))))
					if ast, aerr := os.Stat(altDir); aerr == nil && ast.IsDir() {
						dir = altDir
						relDir = filepath.ToSlash(filepath.Dir(ent.ManifestPath))
					} else {
						continue
					}
				} else {
					continue
				}
			} else {
				continue
			}
		}
		man, _ := loadLCManifest(dir, name)
		if man == nil {
			man = newLCManifest(name)
		}
		inv := inventoryFromManifest(name, s, loc, root, relDir, dir, man)
		// Add any extra ndjson/zst files in the directory not listed in manifest.
		knownNames := map[string]bool{}
		for _, fi := range inv.Files {
			knownNames[fi.Name] = true
		}
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				namef := e.Name()
				if namef == "manifest.json" || namef == "manifest.json.bak" || namef == "current.ndjson" || knownNames[namef] {
					continue
				}
				if strings.HasSuffix(namef, ".ndjson") || strings.HasSuffix(namef, ".ndjson.zst") {
					p := filepath.Join(dir, namef)
					if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
						compressed := strings.HasSuffix(namef, ".zst")
						recs, _ := readLCRecordsFromFile(p, compressed)
						var start, end int64
						var last uint64
						if len(recs) > 0 {
							start = recs[0].Ts
							end = recs[len(recs)-1].Ts
							last = recs[len(recs)-1].Seq
						}
						fi := &lcDiskDataFile{Path: p, Name: namef, Size: st.Size(), StartTs: start, EndTs: end, Records: len(recs), LastSeq: last, Compressed: compressed}
						inv.Files = append(inv.Files, fi)
						inv.DataBytes += st.Size()
						inv.UpdatedAt = maxInt64(inv.UpdatedAt, st.ModTime().UnixMilli())
						if start > 0 {
							inv.MinTs = lcMinNonZero(inv.MinTs, start)
							inv.MaxTs = lcMaxInt64(inv.MaxTs, end)
						}
					}
				}
			}
		}
		sort.Slice(inv.Files, func(i, j int) bool {
			if inv.Files[i].StartTs == inv.Files[j].StartTs {
				return inv.Files[i].Name < inv.Files[j].Name
			}
			return inv.Files[i].StartTs < inv.Files[j].StartTs
		})
		out[name] = inv
	}
	return out
}

func (m *logsCenterManager) inventoryWithMetaLocked(loc *logCenterLocationConfig, root string) (map[string]*lcStreamInventory, []*lcStreamInventory) {
	mapping := m.buildLocationInventoryLocked(loc)
	list := make([]*lcStreamInventory, 0, len(mapping))
	keys := make([]string, 0, len(mapping))
	for k := range mapping {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		list = append(list, mapping[k])
	}
	return mapping, list
}

func lcFileRecordBytes(records []*logCenterRecord) int64 {
	var n int64
	for _, r := range records {
		if r == nil {
			continue
		}
		b, _ := json.Marshal(r)
		n += int64(len(b) + 1)
	}
	return n
}

func lcRecordsToNDJSON(records []*logCenterRecord) []byte {
	var buf bytes.Buffer
	for _, r := range records {
		if r == nil {
			continue
		}
		b, err := json.Marshal(r)
		if err != nil {
			continue
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func lcSHA256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func (m *logsCenterManager) streamInventoryFileLocked(locKey, stream string) (*lcStreamInventory, *logCenterLocationConfig) {
	loc, _ := m.locationByKeyLocked(locKey)
	if loc == nil {
		return nil, nil
	}
	mapping := m.buildLocationInventoryLocked(loc)
	return mapping[stream], loc
}

func lcFileBytesForQuery(path string, compressed bool) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if compressed || strings.HasSuffix(path, ".zst") {
		return lcZstdDecompress(data)
	}
	return data, nil
}

// parseLCFileRecordsRaw reads records from an in-memory ndjson payload.
func parseLCNDJSONLines(data []byte) []*logCenterRecord {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 64*1024*1024)
	var out []*logCenterRecord
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec logCenterRecord
		if json.Unmarshal(line, &rec) != nil {
			continue
		}
		out = append(out, &rec)
	}
	return out
}

func lcSnapshotFileForManifest(inv *lcStreamInventory, fi *lcDiskDataFile) *lcSegment {
	if inv == nil || inv.Manifest == nil || fi == nil {
		return nil
	}
	return nil
}
