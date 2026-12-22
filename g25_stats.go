package main

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

func rpStatisticsSettingsDefault() map[string]any {
	return map[string]any{
		"Enable":                      false,
		"RecordAccessEvents":          true,
		"RecordWAFEvents":             true,
		"PersistStorage":              false,
		"StorageMode":                 "memory",
		"BackendStoragePath":          "",
		"MemoryMaxStorageBytes":       int64(67108864),
		"MaxStorageBytes":             int64(536870912),
		"BackendEarlyFlushBytes":      int64(4194304),
		"RecentAccessEventLimit":      0,
		"RecentWAFEventLimit":         0,
		"RecentIPActivityEnabled":     true,
		"RecentIPActivityIPLimit":     100,
		"RecentIPActivityPerIPLimit":  10,
		"DetailFlushIntervalSeconds":  6,
		"DetailRetentionDays":         7,
		"RetentionDays":               730,
		"SessionTimeoutMinutes":       30,
		"IncludeQueryString":          false,
		"MaxEventPathLength":          512,
		"MaxQueryLength":              512,
		"MaxUserAgentLength":          256,
		"MaxRefererLength":            512,
		"MaskClientIPInUI":            false,
		"AbnormalClient4xxThreshold":  20,
		"AbnormalClient5xxThreshold":  5,
		"BrowserVisitorCookieEnabled": false,
		"VisitorCookieMaxAgeDays":     30,
		"IPv6InfoPrefixBits":          60,
		"DailyRankSamplesEnabled":     true,
		"DailyIPv6GroupEnabled":       false,
		"DailyIPv6PrefixBits":         64,
		"EvidenceEnabled":             false,
		"EvidenceRequestBodyEnabled":  false,
		"EvidenceResponseBodyEnabled": false,
		"EvidenceMaxStorageBytes":     int64(2097152),
		"EvidenceRetentionHours":      24,
	}
}

func (m *reverseproxyManager) g25StatsMeta() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, _ := m.settings["Statistics"].(map[string]any)
	return rpStatisticsMeta(st)
}

const rpStatsTimeZone = "Asia/Shanghai"

func rpStatsLocalNow() time.Time {
	loc, err := time.LoadLocation(rpStatsTimeZone)
	if err != nil {
		loc = appLocation
	}
	return time.Now().In(loc)
}

func rpStatsCapabilities() map[string]any {
	return map[string]any{
		"contractVersion":    "webstats-contract-v1",
		"timeRangeSemantics": "half-open",
		"bucketBoundary":     "unix-epoch",
		"granularities":      []any{"minute", "hour", "day", "mixed"},
		"retention": map[string]any{
			"minuteHours": 48, "hourDays": 90, "dayDays": 730,
		},
		"metrics": []any{
			map[string]any{"key": "pv", "label": "PV"},
			map[string]any{"key": "totalRequests", "label": "Total requests"},
			map[string]any{"key": "uv", "label": "UV", "estimated": true},
			map[string]any{"key": "sessions", "label": "Sessions", "estimated": true},
			map[string]any{"key": "uniqueIPs", "label": "Unique IPs", "estimated": true},
			map[string]any{"key": "wafEvents", "label": "WAF events"},
			map[string]any{"key": "wafBlocks", "label": "WAF blocks"},
		},
		"filters": []any{
			map[string]any{"key": "all", "availability": "complete"},
			map[string]any{"key": "status", "availability": "complete"},
			map[string]any{"key": "method", "availability": "complete"},
			map[string]any{"key": "geo-country", "availability": "capped", "candidateLimit": 50},
			map[string]any{"key": "geo-region", "availability": "capped", "candidateLimit": 50},
			map[string]any{"key": "geo-city", "availability": "capped", "candidateLimit": 50},
			map[string]any{"key": "rule", "availability": "complete"},
			map[string]any{"key": "subrule", "availability": "complete"},
			map[string]any{"key": "wafrule", "availability": "detailOnly"},
			map[string]any{"key": "waf-subrule", "availability": "detailOnly"},
			map[string]any{"key": "host", "availability": "detailOnly"},
			map[string]any{"key": "path", "availability": "detailOnly"},
			map[string]any{"key": "ip", "availability": "detailOnly"},
			map[string]any{"key": "ipInfoKeyword", "availability": "detailOnly"},
			map[string]any{"key": "ipInfoStatus", "availability": "detailOnly"},
			map[string]any{"key": "wafOnly", "availability": "detailOnly"},
		},
		"rankingDimensions": []any{
			map[string]any{"key": "path", "availability": "capped", "candidateLimit": 128},
			map[string]any{"key": "ip", "availability": "capped", "candidateLimit": 5000},
			map[string]any{"key": "host", "availability": "capped", "candidateLimit": 128},
			map[string]any{"key": "rule", "availability": "complete"},
			map[string]any{"key": "subrule", "availability": "complete"},
			map[string]any{"key": "status", "availability": "complete"},
			map[string]any{"key": "method", "availability": "complete"},
			map[string]any{"key": "wafrule", "availability": "capped", "candidateLimit": 5000},
			map[string]any{"key": "waf-subrule", "availability": "capped", "candidateLimit": 5000},
			map[string]any{"key": "waf-ip", "availability": "capped", "candidateLimit": 5000},
			map[string]any{"key": "waf-action", "availability": "complete"},
			map[string]any{"scopeKinds": []any{"all"}, "key": "client-type", "availability": "complete"},
			map[string]any{"scopeKinds": []any{"all"}, "key": "client-browser", "availability": "complete"},
			map[string]any{"scopeKinds": []any{"all"}, "key": "client-os", "availability": "complete"},
		},
		"geoDimensions": []any{
			map[string]any{"key": "country", "availability": "complete"},
			map[string]any{"key": "region", "availability": "complete"},
			map[string]any{"key": "city", "availability": "complete"},
		},
		"breakdownDimensions": []any{
			map[string]any{"key": "status", "availability": "capped", "candidateLimit": 50},
			map[string]any{"key": "response-source", "availability": "complete"},
			map[string]any{"key": "attack-category", "availability": "complete"},
			map[string]any{"key": "risk-level", "availability": "complete"},
			map[string]any{"scopeKinds": []any{"all"}, "key": "client-os", "availability": "complete"},
			map[string]any{"scopeKinds": []any{"all"}, "key": "client-browser", "availability": "complete"},
			map[string]any{"scopeKinds": []any{"all"}, "key": "client-type", "availability": "complete"},
		},
	}
}

func (m *reverseproxyManager) handleStatisticsExtension(w http.ResponseWriter, r *http.Request, segs []string) bool {
	if len(segs) < 2 {
		return false
	}
	sub := segs[1]
	meta := m.g25StatsMeta()
	now := time.Now().Unix()
	switch sub {
	case "capabilities":
		if r.Method != http.MethodGet {
			return false
		}
		writeJSON(w, 200, map[string]any{"capabilities": rpStatsCapabilities(), "meta": meta, "ret": 0})
		return true
	case "connections":
		if len(segs) < 3 {
			writeJSON(w, 200, map[string]any{"msg": "statistics service unavailable", "ret": 1})
			return true
		}
		switch segs[2] {
		case "history":
			writeJSON(w, 200, map[string]any{"points": []any{}, "ret": 0})
		case "realtime":
			writeJSON(w, 200, map[string]any{"ret": 0, "snapshot": map[string]any{"generatedAt": 0, "summary": map[string]any{"timestamp": 0}, "items": []any{}}})
		case "summary":
			writeJSON(w, 200, map[string]any{"ret": 0, "summary": map[string]any{"timestamp": 0}})
		default:
			writeJSON(w, 200, map[string]any{"msg": "statistics service unavailable", "ret": 1})
		}
		return true
	case "clock":
		if len(segs) >= 3 && segs[2] == "confirm" && r.Method == http.MethodPost {
			body, err := readBodyMap(r)
			confirmed := false
			if err == nil {
				for _, k := range []string{"confirmedAt", "serverTime", "clientTime", "requestId", "sampleId"} {
					if _, ok := body[k]; ok {
						confirmed = true
						break
					}
				}
			}
			if !confirmed {
				writeJSON(w, 200, map[string]any{"msg": "invalid time confirmation", "ret": -1})
				return true
			}
			writeJSON(w, 200, map[string]any{"meta": meta, "ret": 0})
			return true
		}
		writeJSON(w, 200, map[string]any{"msg": "invalid time confirmation", "ret": -1})
		return true
	case "daily":
		if len(segs) >= 3 {
			switch segs[2] {
			case "insights":
				m.handleDailyInsights(w, r)
				return true
			case "subnet-details":
				writeJSON(w, 400, map[string]any{"msg": "invalid subnet detail query", "ret": -1})
				return true
			case "samples":
				return false // handled by existing implementation
			}
		}
		m.handleDailyOverview(w, r, meta)
		return true
	case "diagnosis":
		if r.Method != http.MethodGet {
			return false
		}
		// Require an explicit time range; otherwise match official validation error.
		if r.URL.Query().Get("start") == "" || r.URL.Query().Get("end") == "" {
			writeJSON(w, 400, map[string]any{"code": "invalidDiagnosisQuery", "ret": 1})
			return true
		}
		writeJSON(w, 200, map[string]any{"diagnosis": map[string]any{"issues": []any{}}, "ret": 0})
		return true
	case "events":
		if len(segs) >= 3 {
			if r.Method != http.MethodGet {
				return false
			}
			id := segs[2]
			if !g25LooksHexID(id) {
				writeJSON(w, 200, map[string]any{"msg": "invalid request ID", "ret": 1})
			} else {
				writeJSON(w, 200, map[string]any{"msg": "event not found", "ret": 1})
			}
			return true
		}
		writeJSON(w, 200, map[string]any{"list": []any{}, "ret": 0, "total": 0})
		return true
	case "geo":
		if len(segs) >= 3 && segs[2] == "aggregate" {
			q := r.URL.Query()
			writeJSON(w, 200, map[string]any{"page": map[string]any{"items": []any{}, "total": 0, "metric": q.Get("metric"), "geoLevel": firstNonEmpty(q.Get("geoLevel"), q.Get("level"), q.Get("dimension")), "generated": 0}, "ret": 0})
			return true
		}
		if len(segs) >= 4 && segs[2] == "rebuild" {
			if segs[3] == "status" {
				writeJSON(w, 200, map[string]any{"msg": "statistics service unavailable", "ret": 1, "status": map[string]any{"state": "idle"}})
			} else {
				writeJSON(w, 200, map[string]any{"msg": "statistics service unavailable", "ret": 1})
			}
			return true
		}
		writeJSON(w, 200, map[string]any{"msg": "statistics service unavailable", "ret": 1})
		return true
	case "history":
		writeJSON(w, 200, map[string]any{"points": []any{}, "ret": 0})
		return true
	case "import":
		if len(segs) >= 3 && segs[2] == "status" {
			writeJSON(w, 200, map[string]any{"ret": 0, "status": map[string]any{"state": "idle", "canCancel": false}})
			return true
		}
		return false
	case "ip-info-refresh":
		if len(segs) >= 3 && segs[2] == "cancel" {
			writeJSON(w, 200, map[string]any{"msg": "statistics service unavailable", "ret": 1})
			return true
		}
		if r.Method == http.MethodGet {
			writeJSON(w, 200, map[string]any{"msg": "statistics service unavailable", "ret": 1, "status": map[string]any{"state": "idle"}})
		} else {
			writeJSON(w, 200, map[string]any{"msg": "statistics service unavailable", "ret": 1})
		}
		return true
	case "ip-profile":
		writeJSON(w, 200, map[string]any{
			"accessStatus": map[string]any{"available": false, "code": "storeClosed"},
			"geoStatus":    map[string]any{"available": false, "code": "storeClosed"},
			"ip":           r.URL.Query().Get("ip"),
			"ret":          0,
			"wafStatus":    map[string]any{"available": false, "code": "storeClosed"},
		})
		return true
	case "rankings":
		writeJSON(w, 200, map[string]any{"items": []any{}, "ret": 0})
		return true
	case "recent-ips":
		if len(segs) >= 3 && segs[2] == "visits" {
			ip := strings.TrimSpace(r.URL.Query().Get("ip"))
			if ip == "" {
				writeJSON(w, 200, map[string]any{"msg": "ip can't empty", "ret": 1})
				return true
			}
			writeJSON(w, 200, map[string]any{"items": []any{}, "ret": 0, "total": 0})
			return true
		}
		limit := 20
		offset := 0
		if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
			limit = v
		}
		if v, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && v > 0 {
			offset = v
		}
		writeJSON(w, 200, map[string]any{
			"activity": map[string]any{"items": []any{}, "ipLimit": 0, "perIPLimit": 0, "limit": limit, "enabled": false},
			"hasMore":  false,
			"items":    []any{},
			"limit":    limit,
			"offset":   offset,
			"ret":      0,
			"total":    0,
		})
		return true
	case "scopes":
		if len(segs) >= 3 && segs[2] == "summary" {
			writeJSON(w, 200, map[string]any{"ret": 0, "rules": []any{}, "subrules": []any{}})
			return true
		}
		return false
	case "sites":
		writeJSON(w, 200, map[string]any{"hasMore": false, "items": []any{}, "ret": 0})
		return true
	case "waf":
		if len(segs) < 3 {
			return false
		}
		switch segs[2] {
		case "logs":
			return false // existing generic waf logs handling
		case "live":
			writeJSON(w, 200, map[string]any{
				"activity": map[string]any{
					"changeSeq": "", "reset": true, "delete": []any{}, "order": []any{},
					"truncated": false, "upsert": []any{},
				},
				"ret": 0, "storeGeneration": 0,
			})
			return true
		case "summary":
			writeJSON(w, 200, map[string]any{"ret": 0, "summary": map[string]any{}})
			return true
		case "events":
			if len(segs) == 3 {
				writeJSON(w, 200, map[string]any{"list": []any{}, "ret": 0, "total": 0})
				return true
			}
			if len(segs) >= 4 {
				id := segs[3]
				op := ""
				if len(segs) >= 5 {
					op = segs[4]
				}
				if op == "disposition" || op == "export" {
					if !g25LooksHexID(id) {
						writeJSON(w, 200, map[string]any{"msg": "invalid request ID", "ret": 1})
					} else {
						writeJSON(w, 200, map[string]any{"msg": "event not found", "ret": 1})
					}
					return true
				}
			}
		case "transactions":
			writeJSON(w, 400, map[string]any{"code": "invalidTransactionQuery", "ret": 1})
			return true
		}
		return false
	case "realtime":
		qs := r.URL.Query()
		writeJSON(w, 200, map[string]any{
			"connections": 0,
			"generatedAt": 0,
			"lastMinute":  []any{},
			"meta":        meta,
			"point":       map[string]any{"timestamp": now},
			"ret":         0,
			"servedAt":    now,
			"settings":    rpStatisticsSettingsDefault(),
			"traffic":     map[string]any{},
			"waf":         map[string]any{},
		})
		_ = qs
		return true
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func g25LooksHexID(s string) bool {
	if len(s) < 8 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func (m *reverseproxyManager) handleDailyOverview(w http.ResponseWriter, r *http.Request, meta map[string]any) {
	now := rpStatsLocalNow()
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	end := todayStart.AddDate(0, 0, 1).Unix()
	start := todayStart.AddDate(0, 0, -6).Unix()
	days := make([]any, 0, 7)
	for i := 6; i >= 0; i-- {
		d := todayStart.AddDate(0, 0, -i)
		days = append(days, map[string]any{
			"accessStatus":  "missing",
			"wafStatus":     "missing",
			"trafficStatus": "missing",
			"incomplete":    true,
			"missing":       true,
			"date":          d.Format("2006-01-02"),
		})
	}
	writeJSON(w, 200, map[string]any{
		"aggregateGranularity": "",
		"approximate":          true,
		"days":                 days,
		"end":                  end,
		"meta":                 meta,
		"quality": map[string]any{
			"complete": false, "estimated": true, "missingFrom": start,
			"requestedStart": start, "requestedEnd": end,
			"actualStart": start, "actualEnd": end, "boundaryTruncated": true,
		},
		"ret":                0,
		"settings":           rpStatisticsSettingsDefault(),
		"snapshotDelayHours": 48,
		"stale":              true,
		"start":              start,
		"summary":            map[string]any{"date": ""},
		"timeZone":           rpStatsTimeZone,
	})
}

func (m *reverseproxyManager) handleDailyInsights(w http.ResponseWriter, r *http.Request) {
	date := r.URL.Query().Get("date")
	if date == "" {
		date = rpStatsLocalNow().Format("2006-01-02")
	}
	writeJSON(w, 200, map[string]any{
		"date": date,
		"insights": map[string]any{
			"wafGroupsStatus": "", "wafHits": nil, "wafBlocked": nil,
			"wafTotals":        map[string]any{"hits": 0, "blocked": 0},
			"wafGroupsEnabled": false, "wafApproximate": false,
			"start": 0, "end": 0, "timeZone": rpStatsTimeZone,
			"missing": true, "incomplete": true, "archived": false, "approximate": false,
			"candidateLimit": 0, "ipv6PrefixBits": 0, "availableIPv6Prefixes": nil,
			"ipTotals":  map[string]any{"requests": 0, "bytesIn": 0, "bytesOut": 0},
			"ipPartial": false, "storageBytes": 0, "storageLimitBytes": 0,
			"totals":     map[string]any{"requests": 0, "bytesIn": 0, "bytesOut": 0},
			"ipRequests": nil, "ipBytesIn": nil, "ipBytesOut": nil,
			"countries": nil, "provinces": nil,
			"wafMissing": true, "wafIncomplete": true, "wafArchived": false,
		},
		"ret": 0,
	})
}
