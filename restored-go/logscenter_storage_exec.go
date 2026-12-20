package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type lcSelectedStorageFile struct {
	inv     *lcStreamInventory
	fi      *lcDiskDataFile
	loc     *logCenterLocationConfig
	records []*logCenterRecord
	matched []*logCenterRecord
	rest    []*logCenterRecord
}

func (m *logsCenterManager) executeStorageLocked(action string, scope logCenterStorageScope, job *logCenterJob, collector exportFilesCollector, startedAt int64) (*logCenterStorageResult, map[string][]byte, error) {
	_ = job
	res := &logCenterStorageResult{StartedAt: startedAt}
	inventories := m.buildStorageInventoryLocked()
	cfg := m.configLocked()
	locOrder := append([]string(nil), scope.Locations...)
	// Dedupe locations preserving order.
	seenLoc := map[string]bool{}
	var locations []string
	for _, lk := range locOrder {
		if seenLoc[lk] {
			continue
		}
		if loc, _ := m.locationByKeyLocked(lk); loc == nil {
			return nil, nil, fmt.Errorf("未知日志保存位置 %s", lk)
		}
		seenLoc[lk] = true
		locations = append(locations, lk)
	}
	streamSelected := func(stream string, invMap map[string]*lcStreamInventory) bool {
		if scope.AllStreams {
			return true
		}
		for _, s := range scope.Streams {
			if s == stream {
				return true
			}
		}
		return false
	}
	var streamNamesForLoc func(lk string, invMap map[string]*lcStreamInventory) []string
	streamNamesForLoc = func(lk string, invMap map[string]*lcStreamInventory) []string {
		if scope.AllStreams {
			keys := make([]string, 0, len(invMap))
			for k := range invMap {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			return keys
		}
		out := make([]string, 0, len(scope.Streams))
		seen := map[string]bool{}
		for _, s := range scope.Streams {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
		return out
	}
	if action == "compress" {
		affected := map[*lcStreamInventory]bool{}
		for _, lk := range locations {
			loc, _ := m.locationByKeyLocked(lk)
			if loc == nil {
				continue
			}
			invMap := inventories[lk]
			if invMap == nil {
				continue
			}
			for _, stream := range streamNamesForLoc(lk, invMap) {
				inv := invMap[stream]
				if inv == nil || inv.Manifest == nil {
					continue
				}
				if !streamSelected(stream, invMap) {
					continue
				}
				// Iterate segments as recorded in the manifest.
				for i := range inv.Manifest.Segments {
					seg := &inv.Manifest.Segments[i]
					if seg.Compressed || strings.HasSuffix(seg.Name, ".zst") || !strings.HasSuffix(seg.Name, ".ndjson") {
						continue
					}
					p := filepath.Join(inv.Dir, seg.Name)
					st, err := os.Stat(p)
					if err != nil || !st.Mode().IsRegular() {
						continue
					}
					raw, err := os.ReadFile(p)
					if err != nil {
						res.Issues = append(res.Issues, logCenterStorageIssue{Kind: "read_failed", Stream: stream, Location: lk, Path: seg.Name, Message: err.Error()})
						continue
					}
					comp, err := lcZstdCompress(raw)
					if err != nil {
						res.Issues = append(res.Issues, logCenterStorageIssue{Kind: "compress_failed", Stream: stream, Location: lk, Path: seg.Name, Message: err.Error()})
						continue
					}
					newName := strings.TrimSuffix(seg.Name, ".ndjson") + ".ndjson.zst"
					newPath := filepath.Join(inv.Dir, newName)
					if err := writeLCFileAtomic(newPath, comp, 0o600); err != nil {
						res.Issues = append(res.Issues, logCenterStorageIssue{Kind: "write_failed", Stream: stream, Location: lk, Path: seg.Name, Message: err.Error()})
						continue
					}
					_ = os.Remove(p)
					seg.Name = newName
					seg.Compressed = true
					seg.RawSize = int64(len(raw))
					seg.Size = int64(len(comp))
					seg.ContentDigest = lcSHA256Hex(raw)
					seg.StatsVerified = true
					res.FilesTotal++
					res.FilesProcessed++
					res.FilesCompressed++
					res.BytesTotal += int64(len(raw))
					savings := int64(len(raw) - len(comp))
					if savings < 0 {
						savings = 0
					}
					res.BytesReleased += savings
					affected[inv] = true
				}
			}
		}
		for inv := range affected {
			_ = writeLCManifest(inv.Dir, inv.Manifest)
			loc, _ := m.locationByKeyLocked(inv.LocationKey)
			m.updateCatalogForStreamLocked(loc, inv.Stream, inv.Manifest)
		}
		if res.Issues == nil {
			res.Issues = nil
		}
		res.IssueCount = len(res.Issues)
		return res, nil, nil
	}
	// preview / clear / export
	var selected []*lcSelectedStorageFile
	for _, lk := range locations {
		loc, _ := m.locationByKeyLocked(lk)
		if loc == nil {
			continue
		}
		invMap := inventories[lk]
		if invMap == nil {
			continue
		}
		for _, stream := range streamNamesForLoc(lk, invMap) {
			if !streamSelected(stream, invMap) {
				continue
			}
			inv := invMap[stream]
			if inv == nil {
				continue
			}
			for _, fi := range inv.Files {
				selected = append(selected, &lcSelectedStorageFile{inv: inv, fi: fi, loc: loc})
			}
		}
	}
	// Read records and apply time/whole-file filters.
	var usable []*lcSelectedStorageFile
	for _, sf := range selected {
		recs, err := readLCRecordsFromFile(sf.fi.Path, sf.fi.Compressed)
		if err != nil {
			res.Issues = append(res.Issues, logCenterStorageIssue{Kind: "read_failed", Stream: sf.inv.Stream.Stream, Location: sf.loc.Key, Path: sf.fi.Name, Message: err.Error()})
			continue
		}
		sf.records = recs
		for _, rec := range recs {
			if lcRecordTimeMatches(rec, scope.StartMs, scope.EndMs) {
				sf.matched = append(sf.matched, rec)
			} else {
				sf.rest = append(sf.rest, rec)
			}
		}
		if len(sf.matched) == 0 {
			continue
		}
		if scope.WholeFiles && len(sf.rest) > 0 {
			res.Issues = append(res.Issues, logCenterStorageIssue{Kind: "crosses_range", Stream: sf.inv.Stream.Stream, Location: sf.loc.Key, Path: sf.fi.Name, Message: "file crosses selected time range"})
			continue
		}
		usable = append(usable, sf)
	}
	entries := make([]lcExportFileEntry, 0)
	fileNo := 0
	affected := map[*lcStreamInventory]bool{}
	remainingByInv := map[*lcStreamInventory]int{}
	for _, inv := range inventories {
		_ = inv
	}
	for _, sf := range usable {
		res.FilesTotal++
		res.FilesProcessed++
		res.BytesTotal += sf.fi.Size
		res.RecordsMatched += int64(len(sf.matched))
		if action == "export" {
			fileNo++
			contentRecs := sf.matched
			if len(sf.rest) == 0 {
				contentRecs = sf.records
			}
			content := lcRecordsToNDJSON(contentRecs)
			path := fmt.Sprintf("logs/%06d.ndjson", fileNo)
			collector[path] = content
			origName := sf.fi.Name
			if sf.fi.Current && sf.inv.Manifest != nil {
				// Official export names the active file as the next date segment.
				date := sf.inv.Manifest.ActiveDate
				if date == "" {
					date = lcLocationDateNow()
				}
				idx := len(sf.inv.Manifest.Segments)
				origName = fmt.Sprintf("%s.%d.ndjson", date, idx)
				for {
					candidate := fmt.Sprintf("%s.%d.ndjson", date, idx)
					taken := false
					for _, seg := range sf.inv.Manifest.Segments {
						if strings.TrimSuffix(seg.Name, ".zst") == candidate {
							taken = true
							break
						}
					}
					if !taken {
						origName = candidate
						break
					}
					idx++
				}
			}
			entries = append(entries, lcExportFileEntry{
				LocationKey: sf.loc.Key, OriginalFile: origName, Path: path, Stream: sf.inv.Stream.Stream,
			})
			res.BytesReleased += sf.fi.Size
			continue
		}
		if len(sf.rest) == 0 {
			// Whole file matches -> delete.
			res.FilesDeleted++
			res.BytesReleased += sf.fi.Size
			if action == "clear" {
				_ = os.Remove(sf.fi.Path)
				m.updateManifestAfterClearLocked(sf, true, 0, 0, nil)
				affected[sf.inv] = true
			}
		} else {
			// Partial rewrite.
			res.FilesRewritten++
			removed := lcFileRecordBytes(sf.matched)
			res.BytesReleased += removed
			if action == "clear" {
				m.rewriteLCFileLocked(sf, sf.rest)
				affected[sf.inv] = true
			}
		}
	}
	_ = remainingByInv
	// Clean up manifest/catalog for affected streams.
	for inv := range affected {
		m.finalizeAfterStorageClearLocked(inv)
	}
	// Memory records.
	if scope.IncludeMemory {
		targetStreams := map[string]bool{}
		if scope.AllStreams {
			for _, s := range activeLCStreamsLocked(m.streams) {
				targetStreams[s.Stream] = true
			}
		} else {
			for _, s := range scope.Streams {
				targetStreams[s] = true
			}
		}
		for stream := range targetStreams {
			buf := m.mem[stream]
			if len(buf) == 0 {
				continue
			}
			kept := make([]*logCenterRecord, 0, len(buf))
			for _, rec := range buf {
				if lcRecordTimeMatches(rec, scope.StartMs, scope.EndMs) {
					res.MemoryMatched++
					if action == "clear" {
						res.MemoryDeleted++
					} else {
						kept = append(kept, rec)
					}
				} else {
					kept = append(kept, rec)
				}
			}
			if action == "clear" {
				m.mem[stream] = kept
			}
		}
	}
	if action == "export" {
		eb, _ := json.Marshal(entries)
		collector["__entries.json"] = eb
	}
	_ = cfg
	res.IssueCount = len(res.Issues)
	return res, collector, nil
}

func lcLocationDateNow() string {
	return time.Now().In(lcLocation()).Format("2006-01-02")
}

func lcRecordTimeMatches(rec *logCenterRecord, startMs, endMs int64) bool {
	if rec == nil {
		return false
	}
	if startMs <= 0 && endMs <= 0 {
		return true
	}
	ms := rec.Ts / 1e6
	if startMs > 0 && ms < startMs {
		return false
	}
	if endMs > 0 && ms > endMs {
		return false
	}
	return true
}

func (m *logsCenterManager) updateManifestAfterClearLocked(sf *lcSelectedStorageFile, deleteWhole bool, newSize int64, newRecords int, unmatched []*logCenterRecord) {
	inv := sf.inv
	if inv == nil || inv.Manifest == nil {
		return
	}
	man := inv.Manifest
	targetBase := strings.TrimSuffix(sf.fi.Name, ".zst")
	if sf.fi.Current {
		if deleteWhole {
			man.ActiveRecords = 0
			man.ActiveSize = 0
			man.ActiveStartTs = 0
			man.ActiveEndTs = 0
		}
	} else {
		out := man.Segments[:0]
		for _, seg := range man.Segments {
			if seg.Name == sf.fi.Name || seg.Name == targetBase || strings.TrimSuffix(seg.Name, ".zst") == targetBase {
				continue
			}
			out = append(out, seg)
		}
		man.Segments = out
	}
}

func (m *logsCenterManager) rewriteLCFileLocked(sf *lcSelectedStorageFile, remaining []*logCenterRecord) {
	inv := sf.inv
	man := inv.Manifest
	raw := lcRecordsToNDJSON(remaining)
	var outBytes []byte
	compressed := sf.fi.Compressed || strings.HasSuffix(sf.fi.Name, ".zst")
	if compressed {
		if comp, err := lcZstdCompress(raw); err == nil {
			outBytes = comp
		} else {
			outBytes = raw
			compressed = false
		}
	} else {
		outBytes = raw
	}
	if len(outBytes) == 0 {
		_ = os.Remove(sf.fi.Path)
		m.updateManifestAfterClearLocked(sf, true, 0, 0, remaining)
		return
	}
	_ = writeLCFileAtomic(sf.fi.Path, outBytes, 0o600)
	var startTs, endTs int64
	var lastSeq uint64
	if len(remaining) > 0 {
		startTs = remaining[0].Ts
		endTs = remaining[len(remaining)-1].Ts
		lastSeq = remaining[len(remaining)-1].Seq
	}
	if sf.fi.Current {
		man.ActiveRecords = len(remaining)
		man.ActiveSize = int64(len(raw))
		man.ActiveStartTs = startTs
		man.ActiveEndTs = endTs
		if lastSeq > 0 {
			man.LastSeq = lastSeq
		}
	} else {
		targetBase := strings.TrimSuffix(sf.fi.Name, ".zst")
		for i := range man.Segments {
			seg := &man.Segments[i]
			if seg.Name == sf.fi.Name || seg.Name == targetBase || strings.TrimSuffix(seg.Name, ".zst") == targetBase {
				seg.Records = len(remaining)
				seg.StartTs = startTs
				seg.EndTs = endTs
				seg.LastSeq = lastSeq
				seg.Size = int64(len(outBytes))
				seg.Compressed = compressed
				if compressed {
					seg.RawSize = int64(len(raw))
					seg.ContentDigest = lcSHA256Hex(raw)
				}
				break
			}
		}
	}
}

func (m *logsCenterManager) finalizeAfterStorageClearLocked(inv *lcStreamInventory) {
	if inv == nil || inv.Manifest == nil {
		return
	}
	// Remove data files that no longer exist from manifest bookkeeping.
	man := inv.Manifest
	// If there are no remaining active records/files and no segments, remove
	// manifest metadata and empty directory.
	activeExists := false
	if st, err := os.Stat(filepath.Join(inv.Dir, man.ActiveFile)); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
		activeExists = true
	}
	segExists := false
	out := man.Segments[:0]
	for _, seg := range man.Segments {
		if st, err := os.Stat(filepath.Join(inv.Dir, seg.Name)); err == nil && st.Mode().IsRegular() {
			out = append(out, seg)
			segExists = true
		}
	}
	man.Segments = out
	if !activeExists && !segExists {
		_ = os.Remove(filepath.Join(inv.Dir, "manifest.json"))
		_ = os.Remove(filepath.Join(inv.Dir, "manifest.json.bak"))
		_ = os.Remove(filepath.Join(inv.Dir, "current.ndjson"))
		_ = os.Remove(inv.Dir)
		_ = os.Remove(filepath.Dir(inv.Dir))
		loc, _ := m.locationByKeyLocked(inv.LocationKey)
		if loc != nil {
			root := m.resolveLocationRoot(loc.Root)
			cat, _ := readLCCatalog(root)
			if cat != nil {
				if _, ok := cat.Streams[inv.Stream.Stream]; ok {
					delete(cat.Streams, inv.Stream.Stream)
					_ = writeLCCatalog(root, cat)
				}
			}
		}
		return
	}
	_ = writeLCManifest(inv.Dir, man)
	loc, _ := m.locationByKeyLocked(inv.LocationKey)
	m.updateCatalogForStreamLocked(loc, inv.Stream, man)
}
