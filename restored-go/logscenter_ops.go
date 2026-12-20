package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

type lcQueryFilter struct {
	Stream      string
	LocationKey string
	Keyword     string
	Level       string
	BeforeSeq   uint64
	StartTs     int64
	EndTs       int64
	Limit       int
	RawLimit    int
}

func parseLCQueryFilter(r *http.Request) lcQueryFilter {
	q := r.URL.Query()
	f := lcQueryFilter{
		Stream:      strings.TrimSpace(q.Get("stream")),
		LocationKey: strings.TrimSpace(q.Get("locationKey")),
		Keyword:     q.Get("keyword"),
		Level:       strings.ToLower(strings.TrimSpace(q.Get("level"))),
	}
	if v, err := strconv.ParseUint(strings.TrimSpace(q.Get("beforeSeq")), 10, 64); err == nil {
		f.BeforeSeq = v
	}
	if v, err := strconv.ParseInt(strings.TrimSpace(q.Get("startTs")), 10, 64); err == nil && v > 0 {
		f.StartTs = v
	}
	if v, err := strconv.ParseInt(strings.TrimSpace(q.Get("endTs")), 10, 64); err == nil && v > 0 {
		f.EndTs = v
	}
	if v, err := strconv.Atoi(strings.TrimSpace(q.Get("limit"))); err == nil {
		f.RawLimit = v
		f.Limit = v
	}
	return f
}

func (f lcQueryFilter) hasContentFilters() bool {
	return strings.TrimSpace(f.Keyword) != "" || f.Level != "" || f.StartTs > 0 || f.EndTs > 0
}

func lcRecordMatchesFilter(rec *logCenterRecord, f lcQueryFilter) bool {
	if rec == nil {
		return false
	}
	if f.Stream != "" && rec.Stream != f.Stream {
		return false
	}
	if f.BeforeSeq > 0 && rec.Seq >= f.BeforeSeq {
		return false
	}
	if f.StartTs > 0 && rec.Ts < f.StartTs {
		return false
	}
	if f.EndTs > 0 && rec.Ts > f.EndTs {
		return false
	}
	if f.Level != "" && strings.ToLower(rec.Level) != f.Level {
		return false
	}
	if kw := strings.ToLower(strings.TrimSpace(f.Keyword)); kw != "" {
		hay := strings.ToLower(rec.Msg)
		if len(rec.Fields) > 0 {
			if b, err := json.Marshal(rec.Fields); err == nil {
				hay += " " + strings.ToLower(string(b))
			}
		}
		if !strings.Contains(hay, kw) {
			return false
		}
	}
	return true
}

func lcRecordDTO(rec *logCenterRecord, source string) logCenterRecordDTO {
	loc := lcLocation()
	t := time.Unix(0, rec.Ts).In(loc)
	return logCenterRecordDTO{
		Seq: strconv.FormatUint(rec.Seq, 10), TsNS: strconv.FormatInt(rec.Ts, 10),
		TsMS: rec.Ts / int64(time.Millisecond), Time: t.Format(time.RFC3339Nano),
		Stream: rec.Stream, Module: rec.Module, Level: rec.Level, Msg: rec.Msg,
		Fields: rec.Fields, Source: source,
	}
}

func emptyLCQueryResponse(ret int, msg string, totalExact bool) map[string]any {
	return map[string]any{
		"hasMore": false, "logs": []logCenterRecordDTO{}, "msg": msg,
		"nextBeforeSeq": "0", "partial": false, "ret": ret, "scannedFiles": 0,
		"total": 0, "totalExact": totalExact,
	}
}

// collectLCQueryLocked gathers matching records (newest first) for query/export.
// Caller holds at least m.mu.RLock.
func (m *logsCenterManager) collectLCQueryLocked(f lcQueryFilter, forExport bool) ([]*logCenterRecord, []string, int, int, string) {
	// Returns records with Source set? Source is stored separately by caller via
	// recordSource map index; instead we use a parallel sources slice.
	_ = forExport
	records := make([]*logCenterRecord, 0)
	sources := make([]string, 0)
	scannedFiles := 0
	cfg := m.configLocked()
	limit := f.Limit
	if !forExport {
		if limit <= 0 {
			limit = cfg.Query.DefaultRecentLimit
		}
		if cfg.Query.MaxQueryLimit > 0 && limit > cfg.Query.MaxQueryLimit {
			limit = cfg.Query.MaxQueryLimit
		}
	} else {
		if limit <= 0 {
			limit = cfg.Export.MaxExportRecords
		}
	}
	if f.Stream == "" {
		return records, sources, scannedFiles, limit, ""
	}
	if f.LocationKey != "" {
		loc, _ := m.locationByKeyLocked(f.LocationKey)
		if loc == nil || !logCenterBool(loc.Enabled) {
			return records, sources, 0, limit, fmt.Sprintf("未知日志保存位置 %s", f.LocationKey)
		}
		if !loc.QueryEnabled {
			return records, sources, 0, limit, fmt.Sprintf("保存位置 %s 未启用本地文件查询", f.LocationKey)
		}
		inv := m.buildLocationInventoryLocked(loc)[f.Stream]
		if inv == nil {
			return records, sources, 0, limit, ""
		}
		// Read files newest to oldest.
		for i := len(inv.Files) - 1; i >= 0; i-- {
			fi := inv.Files[i]
			recs, err := readLCRecordsFromFile(fi.Path, fi.Compressed)
			if err != nil {
				continue
			}
			scannedFiles++
			for j := len(recs) - 1; j >= 0; j-- {
				rec := recs[j]
				if rec.Stream == "" {
					rec.Stream = f.Stream
				}
				if lcRecordMatchesFilter(rec, f) {
					records = append(records, rec)
					sources = append(sources, "local")
				}
			}
		}
		sortLCNewestFirst(records, sources)
		return records, sources, scannedFiles, limit, ""
	}
	// Combined memory + local current location.
	memorySet := map[uint64]bool{}
	for _, rec := range m.mem[f.Stream] {
		if lcRecordMatchesFilter(rec, f) {
			records = append(records, rec)
			sources = append(sources, "memory")
			memorySet[rec.Seq] = true
		}
	}
	// Merge disk records from the stream's current location if local logging is on.
	s := m.streams[f.Stream]
	if s != nil && s.LocalEnabled && s.LocationKey != "" {
		if loc, _ := m.locationByKeyLocked(s.LocationKey); loc != nil && logCenterBool(loc.Enabled) && loc.QueryEnabled {
			if inv := m.buildLocationInventoryLocked(loc)[f.Stream]; inv != nil {
				var diskRecs []*logCenterRecord
				for i := len(inv.Files) - 1; i >= 0; i-- {
					fi := inv.Files[i]
					recs, err := readLCRecordsFromFile(fi.Path, fi.Compressed)
					if err != nil {
						continue
					}
					scannedFiles++
					for j := len(recs) - 1; j >= 0; j-- {
						rec := recs[j]
						if rec.Stream == "" {
							rec.Stream = f.Stream
						}
						if lcRecordMatchesFilter(rec, f) && !memorySet[rec.Seq] {
							diskRecs = append(diskRecs, rec)
						}
					}
				}
				for _, rec := range diskRecs {
					records = append(records, rec)
					sources = append(sources, "local")
				}
			}
		}
	}
	sortLCNewestFirst(records, sources)
	return records, sources, scannedFiles, limit, ""
}

func sortLCNewestFirst(records []*logCenterRecord, sources []string) {
	type pair struct {
		rec *logCenterRecord
		src string
	}
	pairs := make([]pair, len(records))
	for i := range records {
		pairs[i] = pair{records[i], sources[i]}
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		if pairs[i].rec.Seq != pairs[j].rec.Seq {
			return pairs[i].rec.Seq > pairs[j].rec.Seq
		}
		return pairs[i].rec.Ts > pairs[j].rec.Ts
	})
	for i := range pairs {
		records[i] = pairs[i].rec
		sources[i] = pairs[i].src
	}
}

func (m *logsCenterManager) handleQuery(w http.ResponseWriter, r *http.Request) {
	f := parseLCQueryFilter(r)
	m.mu.RLock()
	defer m.mu.RUnlock()
	cfg := m.configLocked()
	limit := f.Limit
	if limit <= 0 {
		limit = cfg.Query.DefaultRecentLimit
	}
	if cfg.Query.MaxQueryLimit > 0 && limit > cfg.Query.MaxQueryLimit {
		limit = cfg.Query.MaxQueryLimit
	}
	if f.Stream == "" {
		writeLCJSON(w, emptyLCQueryResponse(0, "", false))
		return
	}
	records, sources, scannedFiles, _, errMsg := m.collectLCQueryLocked(f, false)
	if errMsg != "" {
		writeLCJSON(w, emptyLCQueryResponse(1, errMsg, false))
		return
	}
	total := len(records)
	hasMore := total > limit
	if limit < 0 {
		limit = 0
	}
	take := total
	if take > limit {
		take = limit
	}
	logs := make([]logCenterRecordDTO, 0, take)
	for i := 0; i < take; i++ {
		logs = append(logs, lcRecordDTO(records[i], sources[i]))
	}
	nextBefore := "0"
	if hasMore && take > 0 {
		nextBefore = strconv.FormatUint(records[take-1].Seq, 10)
	}
	totalExact := !f.hasContentFilters() || total == 0
	if f.BeforeSeq > 0 && !f.hasContentFilters() {
		totalExact = true
	}
	writeLCJSON(w, map[string]any{
		"hasMore": hasMore, "logs": logs, "msg": "", "nextBeforeSeq": nextBefore,
		"partial": false, "ret": 0, "scannedFiles": scannedFiles, "total": total,
		"totalExact": totalExact,
	})
}

func (m *logsCenterManager) handleExportGet(w http.ResponseWriter, r *http.Request) {
	f := parseLCQueryFilter(r)
	m.mu.RLock()
	defer m.mu.RUnlock()
	cfg := m.configLocked()
	if f.StartTs > 0 && f.EndTs > 0 {
		if f.EndTs <= f.StartTs {
			writeLCJSON(w, map[string]any{"msg": "导出结束时间必须大于开始时间", "ret": 1})
			return
		}
		maxNs := int64(cfg.Export.MaxExportRangeDays) * 24 * int64(time.Hour)
		if f.EndTs-f.StartTs > maxNs {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("导出时间范围不能超过 %d 天", cfg.Export.MaxExportRangeDays), "ret": 1})
			return
		}
	}
	if f.RawLimit > cfg.Export.MaxExportRecords {
		writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("导出数量不能超过 %d 条", cfg.Export.MaxExportRecords), "ret": 1})
		return
	}
	if f.Stream == "" {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Disposition", `attachment; filename="logs.ndjson"; filename*=UTF-8''logs.ndjson`)
		w.WriteHeader(http.StatusOK)
		return
	}
	records, sources, _, _, errMsg := m.collectLCQueryLocked(f, true)
	if errMsg != "" {
		writeLCJSON(w, map[string]any{"msg": errMsg, "ret": 1})
		return
	}
	limit := f.Limit
	if limit <= 0 || limit > cfg.Export.MaxExportRecords {
		limit = cfg.Export.MaxExportRecords
	}
	var buf bytes.Buffer
	for i := 0; i < len(records) && i < limit; i++ {
		dto := lcRecordDTO(records[i], sources[i])
		b, err := json.Marshal(dto)
		if err != nil {
			continue
		}
		buf.Write(b)
		buf.WriteByte('\n')
		if int64(buf.Len()) > int64(cfg.Export.MaxExportSizeMB)*1024*1024 {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("导出文件大小不能超过 %d MB", cfg.Export.MaxExportSizeMB), "ret": 1})
			return
		}
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="logs.ndjson"; filename*=UTF-8''logs.ndjson`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// ---- Job registry ----

func (m *logsCenterManager) newJobLocked(jobType string, scope *logCenterStorageScope) *logCenterJob {
	m.jobSeq++
	id := fmt.Sprintf("%d-%s", m.jobSeq, randomLCAlphaNum(12))
	now := time.Now().UnixNano()
	j := &logCenterJob{
		ID: id, Type: jobType, Status: "running", CreatedAt: now, UpdatedAt: now,
		Progress: logCenterJobProgress{Phase: jobType},
	}
	if scope != nil {
		cp := *scope
		cp.Locations = append([]string(nil), scope.Locations...)
		cp.Streams = append([]string(nil), scope.Streams...)
		j.StorageScope = &cp
		j.previewScope = &cp
		b, _ := json.Marshal(cp)
		j.scopeRaw = string(b)
	}
	m.jobs[id] = j
	m.jobOrder = append(m.jobOrder, id)
	return j
}

func (m *logsCenterManager) jobSnapshotLocked(j *logCenterJob) map[string]any {
	if j == nil {
		return nil
	}
	b, _ := json.Marshal(j)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if j.StorageScope == nil {
		delete(out, "storageScope")
	}
	return out
}

func (m *logsCenterManager) findJobLocked(id string) *logCenterJob {
	return m.jobs[id]
}

func (m *logsCenterManager) jobDownload(j *logCenterJob) ([]byte, string, bool) {
	if j == nil || j.download == nil {
		return nil, "", false
	}
	name := j.downloadName
	if name == "" {
		name = "logscenter-backup.zip"
	}
	return j.download, name, true
}

// ---- Storage inventory endpoint ----

func (m *logsCenterManager) handleStorage(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case path == "/api/logscenter/storage" && r.Method == http.MethodGet:
		m.handleStorageGet(w, r)
	case path == "/api/logscenter/storage/jobs" && r.Method == http.MethodGet:
		m.handleStorageJobs(w, r)
	case path == "/api/logscenter/storage/operations" && r.Method == http.MethodPost:
		m.handleStorageOperations(w, r)
	default:
		writePlain(w, http.StatusNotFound, "Are you ok？")
	}
}

func (m *logsCenterManager) buildStorageInventoryLocked() map[string]map[string]*lcStreamInventory {
	out := make(map[string]map[string]*lcStreamInventory)
	cfg := m.configLocked()
	for _, loc := range cfg.Local.Locations {
		if loc == nil {
			continue
		}
		out[loc.Key] = m.buildLocationInventoryLocked(loc)
	}
	return out
}

func lcOwnerObject(s *logCenterStream) map[string]any {
	if s == nil {
		return map[string]any{"module": "", "key": "", "name": "", "state": "module_missing", "canNavigate": false}
	}
	key := s.OwnerKey
	name := s.DisplayName
	if name == "" {
		name = s.Stream
	}
	state := "active"
	if s.Stream == "lucky" || s.Module == "" || s.Module == "luckyweb" {
		state = "module_missing"
	} else if s.Module == "ipfilter" || s.OwnerKey != "" {
		state = "unconfirmed"
	}
	return map[string]any{
		"module": s.Module, "key": key, "name": name, "state": state, "canNavigate": false,
	}
}

func (m *logsCenterManager) locationHealthLocked(loc *logCenterLocationConfig) (health string, writePaused bool, pathExists bool, used int64, trigger int64) {
	if loc == nil {
		return "error", true, false, 0, 0
	}
	root := m.resolveLocationRoot(loc.Root)
	if st, err := os.Stat(root); err == nil && st.IsDir() {
		pathExists = true
		used = lcLocationUsedBytes(root)
	}
	maxTotal := int64(loc.MaxTotalSizeMB) * 1024 * 1024
	cleanupTarget := int64(loc.CleanupTargetSizeMB) * 1024 * 1024
	trigger = cleanupTarget + (maxTotal-cleanupTarget)/2
	if !logCenterBool(loc.Enabled) {
		return "paused", true, pathExists, used, trigger
	}
	if !pathExists {
		return "error", true, false, used, trigger
	}
	if trigger > 0 && used >= trigger {
		return "capacity_exceeded", true, true, used, trigger
	}
	return "ok", false, true, used, trigger
}

func (m *logsCenterManager) handleStorageGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filterStream := strings.TrimSpace(q.Get("stream"))
	filterLocation := strings.TrimSpace(q.Get("location"))
	filterStatus := strings.TrimSpace(q.Get("status"))
	filterKeyword := strings.ToLower(strings.TrimSpace(q.Get("keyword")))
	page := 1
	if v, err := strconv.Atoi(q.Get("page")); err == nil && v > 1 {
		page = v
	}
	pageSize := 25
	if v, err := strconv.Atoi(q.Get("pageSize")); err == nil && v > 0 {
		pageSize = v
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	cfg := m.configLocked()
	inventories := m.buildStorageInventoryLocked()
	// Associations.
	associations := map[string]any{}
	for _, loc := range cfg.Local.Locations {
		if loc == nil {
			continue
		}
		streamSet := map[string]bool{}
		localEnabled := 0
		for _, s := range m.streams {
			if s == nil || s.Status == "orphan" {
				continue
			}
			ref := s.LocationKey == loc.Key
			if !ref {
				for _, hk := range s.HistoryLocationKeys {
					if hk == loc.Key {
						ref = true
						break
					}
				}
			}
			if !ref {
				if invMap := inventories[loc.Key]; invMap != nil {
					if _, ok := invMap[s.Stream]; ok {
						ref = true
					}
				}
			}
			if ref {
				streamSet[s.Stream] = true
				if s.LocalEnabled && s.LocationKey == loc.Key {
					localEnabled++
				}
			}
		}
		if len(streamSet) > 0 {
			associations[loc.Key] = map[string]any{"total": len(streamSet), "localEnabled": localEnabled}
		}
	}
	active := activeLCStreamsLocked(m.streams)
	items := make([]map[string]any, 0, len(active))
	for _, s := range active {
		if filterStream != "" && s.Stream != filterStream {
			continue
		}
		if filterStatus != "" {
			if filterStatus == "orphan" {
				continue
			}
			if filterStatus == "disabled_local" {
				if s.LocalEnabled || s.Status != "active" {
					continue
				}
			} else if s.Status != filterStatus {
				continue
			}
		}
		if filterKeyword != "" {
			parts := []string{s.Stream, s.Module, s.Type, s.DisplayName, s.OwnerKey, s.ParentKey, s.LocalPathName}
			for k, v := range s.Tags {
				parts = append(parts, k, v)
			}
			if !strings.Contains(strings.ToLower(strings.Join(parts, " ")), filterKeyword) {
				continue
			}
		}
		locs := make([]map[string]any, 0)
		var dataBytes, startMs, endMs int64
		fileCount := 0
		for _, loc := range cfg.Local.Locations {
			if loc == nil {
				continue
			}
			invMap := inventories[loc.Key]
			var inv *lcStreamInventory
			if invMap != nil {
				inv = invMap[s.Stream]
			}
			isCurrent := s.LocationKey == loc.Key
			isHistory := false
			for _, hk := range s.HistoryLocationKeys {
				if hk == loc.Key {
					isHistory = true
					break
				}
			}
			hasInv := inv != nil && (len(inv.Files) > 0 || inv.Known && inv.Manifest != nil && len(inv.Manifest.Segments) > 0)
			if !hasInv && !(s.LocalEnabled && isCurrent) {
				continue
			}
			if filterLocation != "" && filterLocation != loc.Key {
				continue
			}
			if filterLocation != "" && !hasInv {
				continue
			}
			health, writePaused, _, _, _ := m.locationHealthLocked(loc)
			entry := map[string]any{
				"writePaused":     writePaused,
				"locationEnabled": logCenterBool(loc.Enabled),
				"health":          health,
				"stream":          s.Stream,
				"locationKey":     loc.Key,
				"dataBytes":       int64(0),
				"metadataBytes":   int64(0),
				"bufferedBytes":   int64(0),
				"fileCount":       0,
				"startMs":         int64(0),
				"endMs":           int64(0),
				"known":           true,
				"updatedAt":       time.Now().UnixMilli(),
				"current":         isCurrent,
				"historical":      isHistory || (!isCurrent && hasInv),
			}
			if inv != nil {
				entry["dataBytes"] = inv.DataBytes
				entry["metadataBytes"] = inv.MetadataBytes
				entry["fileCount"] = len(inv.Files)
				if inv.MinTs > 0 {
					entry["startMs"] = inv.MinTs / int64(time.Millisecond)
				}
				if inv.MaxTs > 0 {
					entry["endMs"] = inv.MaxTs / int64(time.Millisecond)
				}
				if inv.UpdatedAt > 0 {
					entry["updatedAt"] = inv.UpdatedAt
				}
				dataBytes += inv.DataBytes
				fileCount += len(inv.Files)
				if inv.MinTs > 0 && (startMs == 0 || inv.MinTs/int64(time.Millisecond) < startMs) {
					startMs = inv.MinTs / int64(time.Millisecond)
				}
				if inv.MaxTs/int64(time.Millisecond) > endMs {
					endMs = inv.MaxTs / int64(time.Millisecond)
				}
			}
			locs = append(locs, entry)
		}
		if filterLocation != "" && len(locs) == 0 {
			continue
		}
		writeState := "off"
		if s.LocalEnabled {
			writeState = "paused"
			if loc, _ := m.locationByKeyLocked(s.LocationKey); loc != nil {
				health, paused, _, _, _ := m.locationHealthLocked(loc)
				if health == "ok" && !paused {
					writeState = "enabled"
				}
			}
		}
		item := map[string]any{
			"canViewLogs":         true,
			"writeState":          writeState,
			"stream":              s.Stream,
			"module":              s.Module,
			"type":                s.Type,
			"displayName":         s.DisplayName,
			"ownerKey":            s.OwnerKey,
			"localPathName":       s.LocalPathName,
			"localEnabled":        s.LocalEnabled,
			"locationKey":         s.LocationKey,
			"historyLocationKeys": s.HistoryLocationKeys,
			"memoryMaxEntries":    s.MemoryMaxEntries,
			"retentionDays":       s.RetentionDays,
			"archiveEnabled":      s.ArchiveEnabled,
			"status":              s.Status,
			"tags":                s.Tags,
			"owner":               lcOwnerObject(s),
			"locations":           nil,
			"dataBytes":           dataBytes,
			"fileCount":           fileCount,
			"startMs":             startMs,
			"endMs":               endMs,
			"known":               true,
		}
		for _, k := range []string{"ownerKey", "localPathName", "locationKey", "historyLocationKeys", "retentionDays", "tags"} {
			if v, ok := item[k]; ok {
				switch val := v.(type) {
				case string:
					if val == "" {
						delete(item, k)
					}
				case []string:
					if len(val) == 0 {
						delete(item, k)
					}
				case map[string]string:
					if len(val) == 0 {
						delete(item, k)
					}
				}
			}
		}
		if s.ArchiveEnabled == false {
			delete(item, "archiveEnabled")
		}
		if len(locs) > 0 {
			item["locations"] = locs
		}
		items = append(items, item)
	}
	sort.SliceStable(items, func(i, j int) bool {
		return fmt.Sprint(items[i]["stream"]) < fmt.Sprint(items[j]["stream"])
	})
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
		pageItems = []map[string]any{}
	}
	writeLCJSON(w, map[string]any{
		"associations":           associations,
		"items":                  pageItems,
		"locationQuerySupported": true,
		"page":                   page,
		"pageSize":               pageSize,
		"ret":                    0,
		"total":                  total,
		"updatedAt":              time.Now().UnixMilli(),
	})
}

// ---- Storage jobs list ----

func (m *logsCenterManager) handleStorageJobs(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	items := make([]map[string]any, 0)
	for i := len(m.jobOrder) - 1; i >= 0; i-- {
		j := m.jobs[m.jobOrder[i]]
		if j == nil || !strings.HasPrefix(j.Type, "storage-") {
			continue
		}
		items = append(items, m.jobSnapshotLocked(j))
	}
	writeLCJSON(w, map[string]any{"items": items, "ret": 0})
}

// ---- Storage operations ----

type lcStorageOperationRequest struct {
	Action    string                `json:"action"`
	Scope     logCenterStorageScope `json:"scope"`
	PreviewID string                `json:"previewId"`
	Confirm   bool                  `json:"confirm"`
}

func (m *logsCenterManager) handleStorageOperations(w http.ResponseWriter, r *http.Request) {
	var req lcStorageOperationRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 2<<20))
	if err := dec.Decode(&req); err != nil && err != io.EOF {
		writeLCJSON(w, map[string]any{"msg": "invalid storage action", "ret": 1})
		return
	}
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	switch req.Action {
	case "preview", "clear", "export", "compress":
	default:
		writeLCJSON(w, map[string]any{"msg": "invalid storage action", "ret": 1})
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.configLocked()
	scope := req.Scope
	// Basic selection validation.
	if len(scope.Locations) == 0 || (scope.AllStreams && len(scope.Streams) > 0) || (!scope.AllStreams && len(scope.Streams) == 0) {
		writeLCJSON(w, map[string]any{"msg": "invalid storage selection", "ret": 1})
		return
	}
	if scope.StartMs < 0 || scope.EndMs < 0 || (scope.StartMs > 0 && scope.EndMs > 0 && scope.EndMs <= scope.StartMs) {
		writeLCJSON(w, map[string]any{"msg": "invalid storage selection", "ret": 1})
		return
	}
	seenLoc := map[string]bool{}
	for _, lk := range scope.Locations {
		if seenLoc[lk] {
			continue
		}
		seenLoc[lk] = true
		if loc, _ := m.locationByKeyLocked(lk); loc == nil {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("未知日志保存位置 %s", lk), "ret": 1})
			return
		}
	}
	if req.Action == "compress" && (scope.IncludeMemory || scope.WholeFiles || scope.StartMs != 0 || scope.EndMs != 0) {
		writeLCJSON(w, map[string]any{"code": "compression_invalid_scope", "ret": 1})
		return
	}
	var previewJob *logCenterJob
	if req.Action == "clear" {
		pid := strings.TrimSpace(req.PreviewID)
		pj := m.findJobLocked(pid)
		scopeB, _ := json.Marshal(scope)
		if pj == nil || pj.Type != "storage-preview" || pj.Status != "done" || pj.scopeRaw == "" || pj.scopeRaw != string(scopeB) {
			writeLCJSON(w, map[string]any{"code": "storage_preview_required", "ret": 2})
			return
		}
		if time.Since(time.Unix(0, pj.CreatedAt)) > 30*time.Minute {
			writeLCJSON(w, map[string]any{"code": "storage_preview_required", "ret": 2})
			return
		}
		previewJob = pj
	}
	_ = cfg
	job := m.newJobLocked("storage-"+req.Action, &scope)
	startedAt := time.Now().UnixMilli()
	res, exportFiles, err := m.executeStorageLocked(req.Action, scope, job, exportFilesCollector{}, startedAt)
	_ = cfg
	if err != nil {
		job.Finished = true
		job.Status = "error"
		job.Error = err.Error()
		job.UpdatedAt = time.Now().UnixNano()
		writeLCJSON(w, map[string]any{"jobId": job.ID, "ret": 0})
		return
	}
	res.StartedAt = startedAt
	if res.Issues == nil {
		res.Issues = nil
	}
	res.IssueCount = len(res.Issues)
	job.StorageResult = res
	job.Progress.Phase = "storage-" + req.Action
	job.Progress.FilesTotal = res.FilesTotal
	job.Progress.FilesProcessed = res.FilesProcessed
	job.Progress.BytesTotal = res.BytesTotal
	job.Progress.BytesProcessed = 0
	job.Progress.RecordsImported = 0
	job.Progress.RecordsSkipped = 0
	job.Progress.Errors = int64(res.IssueCount)
	switch req.Action {
	case "preview":
		job.Result = logCenterJobResult{Files: res.FilesDeleted, Bytes: res.BytesReleased}
	case "clear":
		job.Result = logCenterJobResult{Files: res.FilesDeleted, Bytes: res.BytesReleased}
		if previewJob != nil {
			previewJob.scopeRaw = ""
		}
	case "export":
		job.Result = logCenterJobResult{Files: res.FilesTotal, Bytes: res.BytesReleased}
		zipBytes, zerr := buildLCStorageExportZip(exportFiles, res, scope)
		if zerr != nil {
			job.Finished = true
			job.Status = "error"
			job.Error = zerr.Error()
			job.UpdatedAt = time.Now().UnixNano()
			writeLCJSON(w, map[string]any{"jobId": job.ID, "ret": 0})
			return
		}
		job.download = zipBytes
		job.downloadName = "logscenter-selection.zip"
	case "compress":
		job.Result = logCenterJobResult{Files: res.FilesCompressed, Bytes: res.BytesReleased}
	}
	job.Finished = true
	job.Status = "done"
	job.UpdatedAt = time.Now().UnixNano()
	writeLCJSON(w, map[string]any{"jobId": job.ID, "ret": 0})
}

type exportFilesCollector map[string][]byte

type lcExportFileEntry struct {
	LocationKey  string `json:"locationKey"`
	OriginalFile string `json:"originalFile"`
	Path         string `json:"path"`
	Stream       string `json:"stream"`
}

func buildLCStorageExportZip(files map[string][]byte, res *logCenterStorageResult, scope logCenterStorageScope) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	var entriesRaw []byte
	if v, ok := files["__entries.json"]; ok {
		entriesRaw = v
		delete(files, "__entries.json")
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(files[n]); err != nil {
			return nil, err
		}
	}
	meta := map[string]any{}
	if entriesRaw != nil {
		meta["files"] = json.RawMessage(entriesRaw)
	} else {
		meta["files"] = []any{}
	}
	meta["result"] = res
	meta["scope"] = scope
	mb, _ := json.Marshal(meta)
	w, err := zw.Create("export.json")
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(mb); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
