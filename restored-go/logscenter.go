package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Restored-go G8: logscenter.
//
// The module follows the official Lucky loghub/logscenter API: a persistent
// LKCF configuration file (lucky_logscenter.lkcf), per-stream memory buffers,
// on-disk NDJSON segment storage with manifests/catalogs and zstd compression,
// query/export endpoints, storage inventory/cleanup operations and backup jobs.

type logCenterMemoryConfig struct {
	Enabled           bool `json:"Enabled"`
	DefaultMaxEntries int  `json:"DefaultMaxEntries"`
	MaxMessageBytes   int  `json:"MaxMessageBytes"`
	MaxFieldsBytes    int  `json:"MaxFieldsBytes"`
	MaxLineBytes      int  `json:"MaxLineBytes"`
}

type logCenterLocationConfig struct {
	SealedSegmentCompression string `json:"SealedSegmentCompression,omitempty"`
	Enabled                  *bool  `json:"Enabled"`
	Key                      string `json:"Key"`
	Name                     string `json:"Name"`
	Root                     string `json:"Root"`
	MaxFileSizeMB            int    `json:"MaxFileSizeMB"`
	MaxRecordsPerFile        int    `json:"MaxRecordsPerFile"`
	MaxOpenWriters           int    `json:"MaxOpenWriters"`
	WriterBufferSizeKB       int    `json:"WriterBufferSizeKB"`
	MaxQueueRecords          int    `json:"MaxQueueRecords"`
	MaxQueueBytesMB          int    `json:"MaxQueueBytesMB"`
	MaxQueueRecordsPerStream int    `json:"MaxQueueRecordsPerStream"`
	MaxQueueBytesPerStreamMB int    `json:"MaxQueueBytesPerStreamMB"`
	DropPolicy               string `json:"DropPolicy"`
	FlushIntervalSeconds     int    `json:"FlushIntervalSeconds"`
	FlushBytesKB             int    `json:"FlushBytesKB"`
	IdleCloseAfterSeconds    int    `json:"IdleCloseAfterSeconds"`
	DefaultRetentionDays     int    `json:"DefaultRetentionDays"`
	MaxTotalSizeMB           int    `json:"MaxTotalSizeMB"`
	CleanupTargetSizeMB      int    `json:"CleanupTargetSizeMB"`
	MinFreeSpaceMB           int    `json:"MinFreeSpaceMB"`
	QueryEnabled             bool   `json:"QueryEnabled"`
	ExactTotalEnabled        *bool  `json:"ExactTotalEnabled,omitempty"`
	ExactTotalMaxFiles       int    `json:"ExactTotalMaxFiles"`
}

type logCenterLocalConfig struct {
	Enabled                     bool                       `json:"Enabled"`
	DefaultLocation             string                     `json:"DefaultLocation"`
	ShutdownDrainTimeoutSeconds int                        `json:"ShutdownDrainTimeoutSeconds"`
	ShutdownFinalSync           bool                       `json:"ShutdownFinalSync"`
	RetentionCheckIntervalHours int                        `json:"RetentionCheckIntervalHours"`
	RetentionCheckJitterMinutes int                        `json:"RetentionCheckJitterMinutes"`
	CleanupMaxFilesPerRun       int                        `json:"CleanupMaxFilesPerRun"`
	CleanupMaxDurationSeconds   int                        `json:"CleanupMaxDurationSeconds"`
	Locations                   []*logCenterLocationConfig `json:"Locations"`
}

type logCenterQueryConfig struct {
	MaxQueryLimit         int  `json:"MaxQueryLimit"`
	DefaultRecentLimit    int  `json:"DefaultRecentLimit"`
	MaxScanFiles          int  `json:"MaxScanFiles"`
	KeywordMaxLength      int  `json:"KeywordMaxLength"`
	IncludeArchiveInQuery bool `json:"IncludeArchiveInQuery"`
}

type logCenterExportConfig struct {
	MaxExportRangeDays   int `json:"MaxExportRangeDays"`
	MaxExportRecords     int `json:"MaxExportRecords"`
	MaxExportSizeMB      int `json:"MaxExportSizeMB"`
	ExportTimeoutSeconds int `json:"ExportTimeoutSeconds"`
	MaxConcurrentExports int `json:"MaxConcurrentExports"`
}

type logCenterArchiveConfig struct {
	Enabled                  bool   `json:"Enabled"`
	CompressAfterDays        int    `json:"CompressAfterDays"`
	DefaultRetentionDays     int    `json:"DefaultRetentionDays"`
	ExternalEnabled          bool   `json:"ExternalEnabled"`
	ExternalBackend          string `json:"ExternalBackend"`
	ExternalEndpoint         string `json:"ExternalEndpoint"`
	KeepLocalAfterUploadDays int    `json:"KeepLocalAfterUploadDays"`
	DeleteLocalAfterUpload   bool   `json:"DeleteLocalAfterUpload"`
	UploadRetryMax           int    `json:"UploadRetryMax"`
}

type logCenterRemoteConfig struct {
	Enabled      bool   `json:"Enabled"`
	Type         string `json:"Type"`
	Endpoint     string `json:"Endpoint"`
	QueryEnabled bool   `json:"QueryEnabled"`
}

type logCenterConfig struct {
	ConfigVersion int                    `json:"ConfigVersion"`
	TimeZone      string                 `json:"TimeZone"`
	Memory        logCenterMemoryConfig  `json:"Memory"`
	Local         logCenterLocalConfig   `json:"Local"`
	Query         logCenterQueryConfig   `json:"Query"`
	Export        logCenterExportConfig  `json:"Export"`
	Archive       logCenterArchiveConfig `json:"Archive"`
	Remote        logCenterRemoteConfig  `json:"Remote"`
}

type logCenterSecurityConfig struct {
	TwoFAEnable    bool   `json:"twoFAEnable"`
	TwoFAKey       string `json:"twoFAKey"`
	TwoFASecret    string `json:"twoFASecret"`
	ServerAuthInfo string `json:"serverAuthInfo"`
}

type logCenterStream struct {
	Stream              string            `json:"stream"`
	Module              string            `json:"module"`
	Type                string            `json:"type"`
	DisplayName         string            `json:"displayName"`
	OwnerKey            string            `json:"ownerKey,omitempty"`
	ParentKey           string            `json:"parentKey,omitempty"`
	LocalPathName       string            `json:"localPathName,omitempty"`
	LocalEnabled        bool              `json:"localEnabled"`
	LocationKey         string            `json:"locationKey,omitempty"`
	HistoryLocationKeys []string          `json:"historyLocationKeys,omitempty"`
	MemoryMaxEntries    int               `json:"memoryMaxEntries,omitempty"`
	RetentionDays       int               `json:"retentionDays,omitempty"`
	ArchiveEnabled      bool              `json:"archiveEnabled,omitempty"`
	Status              string            `json:"status,omitempty"`
	Tags                map[string]string `json:"tags,omitempty"`
}

type logCenterExpectedSettings struct {
	LocalEnabled     bool   `json:"localEnabled"`
	LocationKey      string `json:"locationKey"`
	MemoryMaxEntries int    `json:"memoryMaxEntries"`
	RetentionDays    int    `json:"retentionDays"`
	ArchiveEnabled   bool   `json:"archiveEnabled"`
	Status           string `json:"status"`
}

type logCenterStreamSettingsRequest struct {
	Stream              string                     `json:"stream"`
	Module              string                     `json:"module"`
	Type                string                     `json:"type"`
	DisplayName         string                     `json:"displayName"`
	OwnerKey            string                     `json:"ownerKey"`
	ParentKey           string                     `json:"parentKey"`
	LocalPathName       string                     `json:"localPathName"`
	LocalEnabled        bool                       `json:"localEnabled"`
	LocationKey         string                     `json:"locationKey"`
	HistoryLocationKeys []string                   `json:"historyLocationKeys"`
	MemoryMaxEntries    int                        `json:"memoryMaxEntries"`
	RetentionDays       int                        `json:"retentionDays"`
	ArchiveEnabled      bool                       `json:"archiveEnabled"`
	Status              string                     `json:"status"`
	Tags                map[string]string          `json:"tags"`
	ExpectedSettings    *logCenterExpectedSettings `json:"expectedSettings,omitempty"`
}

type logCenterState struct {
	ConVer         int                         `json:"ConVer"`
	Config         *logCenterConfig            `json:"Config"`
	StreamConfigs  map[string]*logCenterStream `json:"StreamConfigs"`
	SecurityConfig logCenterSecurityConfig     `json:"SecurityConfig"`
}

type logCenterRecord struct {
	Seq    uint64         `json:"seq"`
	Ts     int64          `json:"ts"`
	Stream string         `json:"stream"`
	Module string         `json:"module,omitempty"`
	Level  string         `json:"level,omitempty"`
	Msg    string         `json:"msg"`
	Fields map[string]any `json:"fields,omitempty"`
}

type logCenterRecordDTO struct {
	Seq       string         `json:"seq"`
	TsNS      string         `json:"tsNs"`
	TsMS      int64          `json:"tsMs"`
	Time      string         `json:"time"`
	Stream    string         `json:"stream"`
	Module    string         `json:"module,omitempty"`
	Level     string         `json:"level,omitempty"`
	Msg       string         `json:"msg"`
	Fields    map[string]any `json:"fields,omitempty"`
	Source    string         `json:"source,omitempty"`
	Truncated bool           `json:"truncated,omitempty"`
}

type logCenterJobProgress struct {
	Phase           string `json:"phase"`
	FilesTotal      int    `json:"filesTotal"`
	FilesProcessed  int    `json:"filesProcessed"`
	BytesTotal      int64  `json:"bytesTotal"`
	BytesProcessed  int64  `json:"bytesProcessed"`
	CurrentFile     string `json:"currentFile,omitempty"`
	CurrentStream   string `json:"currentStream,omitempty"`
	RecordsImported int64  `json:"recordsImported"`
	RecordsSkipped  int64  `json:"recordsSkipped"`
	Errors          int64  `json:"errors"`
}

type logCenterJobResult struct {
	Files           int   `json:"files"`
	Bytes           int64 `json:"bytes"`
	RecordsImported int64 `json:"recordsImported,omitempty"`
}

type logCenterStorageScope struct {
	Locations     []string `json:"locations"`
	Streams       []string `json:"streams"`
	AllStreams    bool     `json:"allStreams"`
	StartMs       int64    `json:"startMs"`
	EndMs         int64    `json:"endMs"`
	WholeFiles    bool     `json:"wholeFiles"`
	IncludeMemory bool     `json:"includeMemory"`
}

type logCenterStorageIssue struct {
	Kind     string `json:"kind"`
	Stream   string `json:"stream,omitempty"`
	Location string `json:"location,omitempty"`
	Path     string `json:"path,omitempty"`
	Message  string `json:"message,omitempty"`
}

type logCenterStorageResult struct {
	FilesTotal      int                     `json:"filesTotal"`
	FilesProcessed  int                     `json:"filesProcessed"`
	FilesDeleted    int                     `json:"filesDeleted"`
	FilesRewritten  int                     `json:"filesRewritten"`
	FilesCompressed int                     `json:"filesCompressed,omitempty"`
	BytesTotal      int64                   `json:"bytesTotal"`
	BytesReleased   int64                   `json:"bytesReleased"`
	RecordsMatched  int64                   `json:"recordsMatched"`
	MemoryMatched   int64                   `json:"memoryMatched"`
	MemoryDeleted   int64                   `json:"memoryDeleted"`
	Issues          []logCenterStorageIssue `json:"issues"`
	IssueCount      int                     `json:"issueCount"`
	StartedAt       int64                   `json:"startedAt"`
}

type logCenterJob struct {
	StorageScope  *logCenterStorageScope  `json:"storageScope,omitempty"`
	Finished      bool                    `json:"finished"`
	ID            string                  `json:"id"`
	Type          string                  `json:"type"`
	Status        string                  `json:"status"`
	Error         string                  `json:"error,omitempty"`
	Progress      logCenterJobProgress    `json:"progress"`
	Result        logCenterJobResult      `json:"result"`
	CreatedAt     int64                   `json:"createdAt"`
	UpdatedAt     int64                   `json:"updatedAt"`
	StorageResult *logCenterStorageResult `json:"storageResult,omitempty"`

	download     []byte
	downloadName string
	scopeRaw     string
	previewScope *logCenterStorageScope
}

type logCenterCleanupStats struct {
	State         string `json:"state"`
	LastRunAt     int64  `json:"lastRunAt,omitempty"`
	DeletedFiles  int    `json:"deletedFiles"`
	DeletedBytes  int64  `json:"deletedBytes"`
	TargetReached bool   `json:"targetReached"`
	Error         string `json:"error,omitempty"`
}

type logCenterCleanupResult struct {
	DeletedFiles   int   `json:"DeletedFiles"`
	DeletedBytes   int64 `json:"DeletedBytes"`
	RemainingBytes int64 `json:"RemainingBytes"`
}

func logCenterBoolPtr(v bool) *bool { return &v }
func logCenterBool(p *bool) bool {
	if p == nil {
		return false
	}
	return *p
}

func defaultLogCenterLocation() *logCenterLocationConfig {
	return &logCenterLocationConfig{
		Enabled:                  logCenterBoolPtr(false),
		Key:                      "default",
		Name:                     "Default",
		Root:                     "logs",
		MaxFileSizeMB:            10,
		MaxRecordsPerFile:        100000,
		MaxOpenWriters:           64,
		WriterBufferSizeKB:       16,
		MaxQueueRecords:          1000,
		MaxQueueBytesMB:          32,
		MaxQueueRecordsPerStream: 1000,
		MaxQueueBytesPerStreamMB: 8,
		DropPolicy:               "drop_oldest",
		FlushIntervalSeconds:     1,
		FlushBytesKB:             64,
		IdleCloseAfterSeconds:    60,
		DefaultRetentionDays:     30,
		MaxTotalSizeMB:           512,
		CleanupTargetSizeMB:      450,
		MinFreeSpaceMB:           256,
		QueryEnabled:             true,
		ExactTotalEnabled:        logCenterBoolPtr(true),
		ExactTotalMaxFiles:       200,
	}
}

func defaultLogCenterConfig() *logCenterConfig {
	return &logCenterConfig{
		ConfigVersion: 1,
		TimeZone:      "local",
		Memory: logCenterMemoryConfig{
			Enabled:           true,
			DefaultMaxEntries: 256,
			MaxMessageBytes:   8192,
			MaxFieldsBytes:    16384,
			MaxLineBytes:      32768,
		},
		Local: logCenterLocalConfig{
			Enabled:                     true,
			DefaultLocation:             "default",
			ShutdownDrainTimeoutSeconds: 10,
			ShutdownFinalSync:           true,
			RetentionCheckIntervalHours: 6,
			RetentionCheckJitterMinutes: 30,
			CleanupMaxFilesPerRun:       200,
			CleanupMaxDurationSeconds:   30,
			Locations:                   []*logCenterLocationConfig{defaultLogCenterLocation()},
		},
		Query: logCenterQueryConfig{
			MaxQueryLimit:         1000,
			DefaultRecentLimit:    100,
			MaxScanFiles:          200,
			KeywordMaxLength:      128,
			IncludeArchiveInQuery: true,
		},
		Export: logCenterExportConfig{
			MaxExportRangeDays:   31,
			MaxExportRecords:     200000,
			MaxExportSizeMB:      256,
			ExportTimeoutSeconds: 300,
			MaxConcurrentExports: 2,
		},
		Archive: logCenterArchiveConfig{
			Enabled:                  false,
			CompressAfterDays:        7,
			DefaultRetentionDays:     90,
			ExternalEnabled:          false,
			ExternalBackend:          "webdav",
			ExternalEndpoint:         "",
			KeepLocalAfterUploadDays: 7,
			DeleteLocalAfterUpload:   false,
			UploadRetryMax:           3,
		},
		Remote: logCenterRemoteConfig{
			Enabled:      false,
			Type:         "loki",
			Endpoint:     "",
			QueryEnabled: false,
		},
	}
}

func defaultBuiltinStreams() map[string]*logCenterStream {
	mk := func(stream, module, typ, display, owner, localPath string, mem int, retention int, tags map[string]string) *logCenterStream {
		return &logCenterStream{
			Stream: stream, Module: module, Type: typ, DisplayName: display, OwnerKey: owner,
			LocalPathName: localPath, LocalEnabled: false, MemoryMaxEntries: mem,
			RetentionDays: retention, Status: "active", Tags: tags,
		}
	}
	const hashGlobal = "40af499bb84ee47991f777a6df69c70479590f0ddd9c63f2f0e1350021fdab0e"
	const hashBlack = "d9e9a7da1936e01c92e4f567d3f6f718932217f022353bdce4dda0e206e67788"
	const hashWhite = "edbbba5edfc477e59bbde868b28ad698fa7065378a037737108453dd501a87b1"
	list := []*logCenterStream{
		mk("lucky", "luckyweb", "service", "lucky", "lucky", "", 1024, 0, nil),
		mk("cron_module", "cron", "module", "计划任务", "", "", 256, 0, nil),
		mk("ddns_module", "ddns", "module", "动态域名", "", "", 256, 0, nil),
		mk("ftpserver_module", "ftpserver", "module", "FTP服务", "", "", 256, 0, nil),
		mk("iconlib_module", "iconlib", "module", "IconLib", "", "", 256, 0, nil),
		mk("ipdb_module", "ipdb", "module", "IP地址库", "", "", 256, 0, nil),
		mk("ipfilter_porttrap", "ipfilter", "service", "IP过滤器 / 端口诱捕", "porttrap", "", 256, 0, nil),
		mk("ipfilter_rule_"+hashGlobal, "ipfilter", "rule", "globalblacklist", "globalblacklist", "ipfilter_rule_"+hashGlobal, 256, 0, nil),
		mk("ipfilter_rule_"+hashBlack, "ipfilter", "rule", "blacklist", "blacklist", "ipfilter_rule_"+hashBlack, 256, 0, nil),
		mk("ipfilter_rule_"+hashWhite, "ipfilter", "rule", "whitelist", "whitelist", "ipfilter_rule_"+hashWhite, 256, 0, nil),
		mk("luckyid_module", "luckyid", "module", "LuckyID", "", "", 512, 0, nil),
		mk("nativepasskey_module", "nativepasskey", "module", "Native Passkey", "", "", 512, 0, nil),
		mk("operation.audit", "system", "audit", "操作审计", "", "", 256, 30, map[string]string{
			"displayNameKey": "logscenter.streams.operationAudit",
			"domain":         "operations",
			"structured":     "true",
		}),
		mk("ssl_basemodule", "ssl", "module", "SSL", "", "", 256, 0, nil),
		mk("storagemanagement_module", "storagemanagement", "module", "存储管理", "", "", 256, 0, nil),
		mk("thirdPartyAuthManager_module", "thirdPartyAuthManager", "module", "thirdPartyAuthManager", "", "", 512, 0, nil),
		mk("webdav_module", "webdav", "module", "WebDAV", "", "", 256, 0, nil),
		mk("webservice_module", "webservice", "module", "Web服务", "", "", 64, 0, nil),
		mk("webterminal_module", "webterminal", "module", "Web终端", "", "", 256, 0, nil),
		mk("wol_module", "wol", "module", "网络唤醒", "", "", 256, 0, nil),
	}
	m := make(map[string]*logCenterStream, len(list))
	for _, s := range list {
		m[s.Stream] = s
	}
	return m
}

func cloneLogCenterStream(s *logCenterStream) *logCenterStream {
	if s == nil {
		return nil
	}
	c := *s
	if s.HistoryLocationKeys != nil {
		c.HistoryLocationKeys = append([]string(nil), s.HistoryLocationKeys...)
	}
	if s.Tags != nil {
		c.Tags = make(map[string]string, len(s.Tags))
		for k, v := range s.Tags {
			c.Tags[k] = v
		}
	}
	return &c
}

func cloneLogCenterLocation(l *logCenterLocationConfig) *logCenterLocationConfig {
	if l == nil {
		return nil
	}
	c := *l
	if l.Enabled != nil {
		v := *l.Enabled
		c.Enabled = &v
	}
	if l.ExactTotalEnabled != nil {
		v := *l.ExactTotalEnabled
		c.ExactTotalEnabled = &v
	}
	return &c
}

type logsCenterManager struct {
	mu           sync.RWMutex
	cfgMgr       *ConfigManager
	dataDir      string
	filePath     string
	state        *logCenterState
	streams      map[string]*logCenterStream
	builtins     map[string]*logCenterStream
	mem          map[string][]*logCenterRecord
	seqs         map[string]uint64
	jobs         map[string]*logCenterJob
	jobOrder     []string
	jobSeq       int64
	cleanupStats map[string]*logCenterCleanupStats
	legacyLogs   *LogBuffer
	startedAt    int64
}

func newLogsCenterManager(cfg *ConfigManager, logs *LogBuffer) *logsCenterManager {
	m := &logsCenterManager{
		cfgMgr:       cfg,
		dataDir:      cfg.dataDir,
		filePath:     filepath.Join(cfg.dataDir, "lucky_logscenter.lkcf"),
		builtins:     defaultBuiltinStreams(),
		mem:          make(map[string][]*logCenterRecord),
		seqs:         make(map[string]uint64),
		jobs:         make(map[string]*logCenterJob),
		cleanupStats: make(map[string]*logCenterCleanupStats),
		legacyLogs:   logs,
		startedAt:    time.Now().UnixMilli(),
	}
	m.loadState()
	m.rebuildStreams()
	m.loadDiskSequences()
	if logs != nil {
		for _, e := range logs.List() {
			ts := time.Now().UnixNano()
			if v, err := strconv.ParseInt(e.Timestamp, 10, 64); err == nil && v > 0 {
				ts = v
			}
			m.appendRecordLocked("lucky", "luckyweb", "info", e.Log, nil, ts, true)
		}
		logs.setSink(func(msg string, ts int64) {
			m.AddLog("lucky", "luckyweb", "info", msg, nil, ts)
		})
	}
	_ = m.saveStateLocked()
	return m
}

func (m *logsCenterManager) loadState() {
	st := &logCenterState{
		ConVer:        1,
		Config:        defaultLogCenterConfig(),
		StreamConfigs: map[string]*logCenterStream{},
	}
	if b, err := os.ReadFile(m.filePath); err == nil {
		if plain, err := decodeLKCF(b); err == nil {
			var loaded logCenterState
			if err := json.Unmarshal(plain, &loaded); err == nil {
				if loaded.Config == nil {
					loaded.Config = defaultLogCenterConfig()
				}
				if loaded.StreamConfigs == nil {
					loaded.StreamConfigs = map[string]*logCenterStream{}
				}
				if loaded.ConVer == 0 {
					loaded.ConVer = 1
				}
				st = &loaded
			}
		}
	}
	m.ensureConfigDefaults(st.Config)
	m.state = st
}

func (m *logsCenterManager) ensureConfigDefaults(c *logCenterConfig) {
	if c == nil {
		return
	}
	if c.ConfigVersion == 0 {
		c.ConfigVersion = 1
	}
	if strings.TrimSpace(c.TimeZone) == "" {
		c.TimeZone = "local"
	}
	if c.Memory.DefaultMaxEntries <= 0 {
		c.Memory.DefaultMaxEntries = 256
	}
	if c.Memory.MaxMessageBytes <= 0 {
		c.Memory.MaxMessageBytes = 8192
	}
	if c.Memory.MaxFieldsBytes <= 0 {
		c.Memory.MaxFieldsBytes = 16384
	}
	if c.Memory.MaxLineBytes <= 0 {
		c.Memory.MaxLineBytes = 32768
	}
	if c.Local.DefaultLocation == "" {
		c.Local.DefaultLocation = "default"
	}
	if c.Local.ShutdownDrainTimeoutSeconds <= 0 {
		c.Local.ShutdownDrainTimeoutSeconds = 10
	}
	if c.Local.RetentionCheckIntervalHours <= 0 {
		c.Local.RetentionCheckIntervalHours = 6
	}
	if c.Local.CleanupMaxFilesPerRun <= 0 {
		c.Local.CleanupMaxFilesPerRun = 200
	}
	if c.Local.CleanupMaxDurationSeconds <= 0 {
		c.Local.CleanupMaxDurationSeconds = 30
	}
	if len(c.Local.Locations) == 0 {
		c.Local.Locations = []*logCenterLocationConfig{defaultLogCenterLocation()}
	}
	for _, l := range c.Local.Locations {
		if l == nil {
			continue
		}
		if l.Enabled == nil {
			l.Enabled = logCenterBoolPtr(false)
		}
		if l.ExactTotalEnabled == nil {
			l.ExactTotalEnabled = logCenterBoolPtr(true)
		}
	}
	if c.Query.MaxQueryLimit <= 0 {
		c.Query.MaxQueryLimit = 1000
	}
	if c.Query.DefaultRecentLimit <= 0 {
		c.Query.DefaultRecentLimit = 100
	}
	if c.Query.MaxScanFiles <= 0 {
		c.Query.MaxScanFiles = 200
	}
	if c.Query.KeywordMaxLength <= 0 {
		c.Query.KeywordMaxLength = 128
	}
	if c.Export.MaxExportRangeDays <= 0 {
		c.Export.MaxExportRangeDays = 31
	}
	if c.Export.MaxExportRecords <= 0 {
		c.Export.MaxExportRecords = 200000
	}
	if c.Export.MaxExportSizeMB <= 0 {
		c.Export.MaxExportSizeMB = 256
	}
	if c.Export.ExportTimeoutSeconds <= 0 {
		c.Export.ExportTimeoutSeconds = 300
	}
	if c.Export.MaxConcurrentExports <= 0 {
		c.Export.MaxConcurrentExports = 2
	}
}

func (m *logsCenterManager) rebuildStreams() {
	streams := make(map[string]*logCenterStream, len(m.builtins)+len(m.state.StreamConfigs))
	for k, v := range m.builtins {
		streams[k] = cloneLogCenterStream(v)
	}
	for k, ov := range m.state.StreamConfigs {
		if ov == nil {
			continue
		}
		if base, ok := streams[k]; ok {
			_ = base
			// Overlay user settings while preserving builtin metadata if the
			// persisted descriptor omitted it.
			if ov.Module != "" {
				base.Module = ov.Module
			}
			if ov.Type != "" {
				base.Type = ov.Type
			}
			if ov.DisplayName != "" {
				base.DisplayName = ov.DisplayName
			}
			if ov.OwnerKey != "" {
				base.OwnerKey = ov.OwnerKey
			}
			if ov.ParentKey != "" {
				base.ParentKey = ov.ParentKey
			}
			if ov.LocalPathName != "" {
				base.LocalPathName = ov.LocalPathName
			}
			if ov.LocalEnabled {
				base.LocalEnabled = true
			} else {
				base.LocalEnabled = false
			}
			base.LocationKey = ov.LocationKey
			base.HistoryLocationKeys = append([]string(nil), ov.HistoryLocationKeys...)
			if ov.MemoryMaxEntries > 0 {
				base.MemoryMaxEntries = ov.MemoryMaxEntries
			}
			base.RetentionDays = ov.RetentionDays
			base.ArchiveEnabled = ov.ArchiveEnabled
			if ov.Status != "" {
				base.Status = ov.Status
			}
			if ov.Tags != nil {
				base.Tags = make(map[string]string, len(ov.Tags))
				for tk, tv := range ov.Tags {
					base.Tags[tk] = tv
				}
			}
		} else {
			c := cloneLogCenterStream(ov)
			if c.Stream == "" {
				c.Stream = k
			}
			if c.MemoryMaxEntries <= 0 {
				c.MemoryMaxEntries = 256
			}
			if c.Status == "" {
				c.Status = "active"
			}
			streams[k] = c
		}
	}
	m.streams = streams
}

func (m *logsCenterManager) saveStateLocked() error {
	if m.state == nil {
		return errors.New("logscenter state not initialized")
	}
	if m.state.StreamConfigs == nil {
		m.state.StreamConfigs = map[string]*logCenterStream{}
	}
	plain, err := json.Marshal(m.state)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.dataDir, 0o700); err != nil {
		return err
	}
	return writeLKCFFile(m.filePath, plain)
}

func (m *logsCenterManager) configLocked() *logCenterConfig {
	if m.state == nil || m.state.Config == nil {
		m.state = &logCenterState{ConVer: 1, Config: defaultLogCenterConfig(), StreamConfigs: map[string]*logCenterStream{}}
	}
	return m.state.Config
}

func (m *logsCenterManager) locationByKeyLocked(key string) (*logCenterLocationConfig, int) {
	c := m.configLocked()
	for i, l := range c.Local.Locations {
		if l != nil && l.Key == key {
			return l, i
		}
	}
	return nil, -1
}

func (m *logsCenterManager) resolveLocationRoot(root string) string {
	r := strings.TrimSpace(root)
	if r == "" {
		return ""
	}
	if !filepath.IsAbs(r) {
		r = filepath.Join(m.dataDir, r)
	}
	if abs, err := filepath.Abs(r); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(r)
}

func (m *logsCenterManager) AddLog(stream, module, level, msg string, fields map[string]any, ts int64) {
	if ts <= 0 {
		ts = time.Now().UnixNano()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.appendRecordLocked(stream, module, level, msg, fields, ts, true)
}

func (m *logsCenterManager) appendRecordLocked(stream, module, level, msg string, fields map[string]any, ts int64, writeDisk bool) {
	if stream == "" {
		return
	}
	stream = strings.TrimSpace(stream)
	s := m.streams[stream]
	if s == nil {
		s = &logCenterStream{Stream: stream, MemoryMaxEntries: 256, Status: "active"}
		m.streams[stream] = s
	}
	if module == "" {
		module = s.Module
	}
	if level == "" {
		level = "info"
	}
	if strings.TrimSpace(level) == "" {
		level = "info"
	}
	level = strings.ToLower(level)
	cfg := m.configLocked()
	if cfg.Memory.MaxMessageBytes > 0 && len(msg) > cfg.Memory.MaxMessageBytes {
		msg = msg[:cfg.Memory.MaxMessageBytes]
	}
	seq := m.seqs[stream] + 1
	m.seqs[stream] = seq
	rec := &logCenterRecord{Seq: seq, Ts: ts, Stream: stream, Module: module, Level: level, Msg: msg, Fields: fields}
	// Memory buffer.
	if cfg.Memory.Enabled && cfg.Memory.DefaultMaxEntries != 0 {
		maxEntries := s.MemoryMaxEntries
		if maxEntries <= 0 {
			maxEntries = cfg.Memory.DefaultMaxEntries
		}
		if maxEntries <= 0 {
			maxEntries = 256
		}
		buf := append(m.mem[stream], rec)
		if len(buf) > maxEntries {
			buf = append([]*logCenterRecord(nil), buf[len(buf)-maxEntries:]...)
		}
		m.mem[stream] = buf
	}
	if writeDisk && s.LocalEnabled {
		m.writeDiskRecordLocked(s, rec)
	}
}

func (m *logsCenterManager) trimMemoryLocked(stream string, maxEntries int) {
	if maxEntries <= 0 {
		if c := m.configLocked(); c.Memory.DefaultMaxEntries > 0 {
			maxEntries = c.Memory.DefaultMaxEntries
		} else {
			maxEntries = 256
		}
	}
	if buf := m.mem[stream]; len(buf) > maxEntries {
		m.mem[stream] = append([]*logCenterRecord(nil), buf[len(buf)-maxEntries:]...)
	}
}

func randomLCAlphaNum(n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%0*d", n, time.Now().UnixNano())
	}
	out := make([]byte, n)
	for i := range out {
		out[i] = chars[int(b[i])%len(chars)]
	}
	return string(out)
}

func randomLCLocationKey() string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("loc%013d", time.Now().UnixNano()%1e13)
	}
	out := make([]byte, 16)
	for i := range out {
		out[i] = chars[int(b[i])%len(chars)]
	}
	return string(out)
}

func validLCLocationKey(key string) bool {
	if key == "" || len(key) > 128 {
		return false
	}
	for _, r := range key {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func normalizeLCLocation(loc *logCenterLocationConfig, create bool) {
	if loc == nil {
		return
	}
	if loc.Enabled == nil {
		loc.Enabled = logCenterBoolPtr(false)
	}
	if loc.MaxFileSizeMB <= 0 {
		loc.MaxFileSizeMB = 10
	}
	if loc.MaxRecordsPerFile <= 0 {
		loc.MaxRecordsPerFile = 100000
	}
	if loc.MaxOpenWriters <= 0 {
		loc.MaxOpenWriters = 64
	}
	if loc.WriterBufferSizeKB <= 0 {
		loc.WriterBufferSizeKB = 16
	}
	if loc.MaxQueueRecords <= 0 {
		loc.MaxQueueRecords = 1000
	}
	if loc.MaxQueueBytesMB <= 0 {
		loc.MaxQueueBytesMB = 32
	}
	if loc.MaxQueueRecordsPerStream <= 0 {
		loc.MaxQueueRecordsPerStream = 1000
	}
	if loc.MaxQueueBytesPerStreamMB <= 0 {
		loc.MaxQueueBytesPerStreamMB = 8
	}
	if strings.TrimSpace(loc.DropPolicy) == "" {
		loc.DropPolicy = "drop_oldest"
	}
	if loc.FlushIntervalSeconds <= 0 {
		loc.FlushIntervalSeconds = 1
	}
	if loc.FlushBytesKB <= 0 {
		loc.FlushBytesKB = 64
	}
	if loc.IdleCloseAfterSeconds <= 0 {
		loc.IdleCloseAfterSeconds = 60
	}
	if loc.DefaultRetentionDays <= 0 {
		loc.DefaultRetentionDays = 30
	}
	if loc.MaxTotalSizeMB <= 0 {
		loc.MaxTotalSizeMB = 512
	}
	if loc.CleanupTargetSizeMB <= 0 || loc.CleanupTargetSizeMB >= loc.MaxTotalSizeMB {
		loc.CleanupTargetSizeMB = int(float64(loc.MaxTotalSizeMB) * 0.8)
	}
	if loc.MinFreeSpaceMB <= 0 {
		loc.MinFreeSpaceMB = 256
	}
	if loc.ExactTotalEnabled == nil {
		loc.ExactTotalEnabled = logCenterBoolPtr(true)
	}
	if loc.ExactTotalMaxFiles <= 0 {
		loc.ExactTotalMaxFiles = 200
	}
}

func validateLCCompression(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "none", "zstd":
		return true
	}
	return false
}

type lcValidationError struct {
	Ret int
	Msg string
}

func (e *lcValidationError) Error() string { return e.Msg }

// validateLCLocation validates/normamlizes a location. selfKey is empty on
// create, or the existing path key on update/validate.
func (m *logsCenterManager) validateLCLocation(loc *logCenterLocationConfig, selfKey string, create bool, forConfig bool) *lcValidationError {
	cfg := m.configLocked()
	if !validateLCCompression(loc.SealedSegmentCompression) {
		return &lcValidationError{Ret: 2, Msg: "日志配置请求结构无效，请直接提交完整配置对象，不要外包 config：invalid sealed segment compression"}
	}
	loc.Name = strings.TrimSpace(loc.Name)
	loc.Root = strings.TrimSpace(loc.Root)
	loc.Key = strings.TrimSpace(loc.Key)
	if loc.Name == "" {
		return &lcValidationError{Ret: 2, Msg: "保存位置名称不能为空"}
	}
	if loc.Key == "" {
		if create || selfKey == "" {
			loc.Key = randomLCLocationKey()
		} else {
			loc.Key = selfKey
		}
	}
	if selfKey != "" {
		loc.Key = selfKey
	}
	if !validLCLocationKey(loc.Key) {
		return &lcValidationError{Ret: 2, Msg: "保存位置 Key 仅支持字母、数字、下划线、点和短横线"}
	}
	if loc.Root == "" {
		return &lcValidationError{Ret: 2, Msg: fmt.Sprintf("保存位置 %s 的目录不能为空", loc.Key)}
	}
	normalizeLCLocation(loc, create)
	resolved := m.resolveLocationRoot(loc.Root)
	if resolved == string(filepath.Separator) {
		if forConfig {
			return &lcValidationError{Ret: 2, Msg: "日志保存目录 / 不能是文件系统根目录"}
		}
		return &lcValidationError{Ret: 4, Msg: "日志保存目录 / 不能是文件系统根目录"}
	}
	if loc.MaxTotalSizeMB < 16 {
		if forConfig {
			return &lcValidationError{Ret: 2, Msg: fmt.Sprintf("location %s MaxTotalSizeMB 必须大于或等于 16", loc.Key)}
		}
		return &lcValidationError{Ret: 2, Msg: "保存位置总容量至少为 16 MB，且不能小于单文件大小"}
	}
	if loc.MaxTotalSizeMB < loc.MaxFileSizeMB {
		if forConfig {
			return &lcValidationError{Ret: 2, Msg: fmt.Sprintf("location %s MaxTotalSizeMB 必须大于或等于 MaxFileSizeMB", loc.Key)}
		}
		return &lcValidationError{Ret: 2, Msg: "保存位置总容量至少为 16 MB，且不能小于单文件大小"}
	}
	if loc.MaxQueueRecordsPerStream < 1 || loc.MaxQueueRecordsPerStream > loc.MaxQueueRecords {
		return &lcValidationError{Ret: 5, Msg: fmt.Sprintf("location %s MaxQueueRecordsPerStream 必须在 1 到 MaxQueueRecords 之间", loc.Key)}
	}
	if loc.MaxQueueBytesPerStreamMB < 1 || loc.MaxQueueBytesPerStreamMB > loc.MaxQueueBytesMB {
		return &lcValidationError{Ret: 5, Msg: fmt.Sprintf("location %s MaxQueueBytesPerStreamMB 必须在 1 到 MaxQueueBytesMB 之间", loc.Key)}
	}
	// Duplicate key (create only).
	if create {
		if _, idx := m.locationByKeyLocked(loc.Key); idx >= 0 {
			return &lcValidationError{Ret: 3, Msg: fmt.Sprintf("保存位置 Key %s 已存在", loc.Key)}
		}
	}
	// Duplicate name (case-insensitive), excluding self.
	for _, existing := range cfg.Local.Locations {
		if existing == nil || existing.Key == selfKey || existing.Key == loc.Key {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(existing.Name), loc.Name) {
			if !create && selfKey == "" {
				// validate endpoint uses ret 4 for name conflicts
			}
			return &lcValidationError{Ret: 4, Msg: fmt.Sprintf("保存位置名称 %s 已存在", loc.Name)}
		}
	}
	// Root overlap checks.
	for _, existing := range cfg.Local.Locations {
		if existing == nil || existing.Key == selfKey || existing.Key == loc.Key {
			continue
		}
		otherResolved := m.resolveLocationRoot(existing.Root)
		if otherResolved == "" {
			continue
		}
		if otherResolved == resolved {
			return &lcValidationError{Ret: 4, Msg: fmt.Sprintf("保存目录已被 %s 使用", existing.Key)}
		}
		if strings.HasPrefix(resolved, otherResolved+string(filepath.Separator)) || strings.HasPrefix(otherResolved, resolved+string(filepath.Separator)) {
			return &lcValidationError{Ret: 4, Msg: fmt.Sprintf("保存目录不能与 %s 相互嵌套", existing.Key)}
		}
	}
	return nil
}

func (m *logsCenterManager) ensureLocationDirLocked(loc *logCenterLocationConfig) error {
	if loc == nil || !logCenterBool(loc.Enabled) {
		return nil
	}
	root := m.resolveLocationRoot(loc.Root)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	// Ensure a catalog exists as soon as an enabled location is initialized.
	catPath := filepath.Join(root, "catalog.json")
	if _, err := os.Stat(catPath); os.IsNotExist(err) {
		cat := newLCCatalog(loc.Key)
		_ = writeLCCatalog(root, cat)
	}
	return nil
}

func (m *logsCenterManager) persistLocked() {
	_ = m.saveStateLocked()
}

// ---- Config / location / stream endpoints ----

func writeLCJSON(w http.ResponseWriter, v any) {
	writeJSON(w, http.StatusOK, v)
}

func (m *logsCenterManager) handle(w http.ResponseWriter, r *http.Request, path string) {
	if path == "/api/logscenter/config" {
		switch r.Method {
		case http.MethodGet:
			m.handleConfigGet(w, r)
		case http.MethodPut:
			m.handleConfigPut(w, r)
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
		return
	}
	if path == "/api/logscenter/stats" && r.Method == http.MethodGet {
		m.handleStats(w, r)
		return
	}
	if path == "/api/logscenter/locations" {
		switch r.Method {
		case http.MethodGet:
			m.handleLocationsGet(w, r)
		case http.MethodPost:
			m.handleLocationCreate(w, r)
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
		return
	}
	if path == "/api/logscenter/locations/validate" {
		if r.Method == http.MethodPost {
			m.handleLocationValidate(w, r)
		} else {
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
		return
	}
	if strings.HasPrefix(path, "/api/logscenter/locations/") {
		key := strings.TrimPrefix(path, "/api/logscenter/locations/")
		if key == "" || strings.Contains(key, "/") {
			writePlain(w, http.StatusNotFound, "Are you ok？")
			return
		}
		key, _ = urlPathUnescape(key)
		switch r.Method {
		case http.MethodPut:
			m.handleLocationUpdate(w, r, key)
		case http.MethodDelete:
			m.handleLocationDelete(w, r, key)
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
		return
	}
	if path == "/api/logscenter/streams" && r.Method == http.MethodGet {
		m.handleStreamsList(w, r)
		return
	}
	if path == "/api/logscenter/stream" {
		switch r.Method {
		case http.MethodGet:
			m.handleStreamGet(w, r)
		case http.MethodDelete:
			m.handleStreamDelete(w, r)
		default:
			writePlain(w, http.StatusNotFound, "Are you ok？")
		}
		return
	}
	if path == "/api/logscenter/stream/settings" && r.Method == http.MethodPut {
		m.handleStreamSettings(w, r)
		return
	}
	if path == "/api/logscenter/stream/local-files" && r.Method == http.MethodDelete {
		m.handleStreamLocalFilesDelete(w, r)
		return
	}
	if path == "/api/logscenter/local-path-files" && r.Method == http.MethodDelete {
		m.handleLocalPathFilesDelete(w, r)
		return
	}
	if path == "/api/logscenter/query" && r.Method == http.MethodGet {
		m.handleQuery(w, r)
		return
	}
	if path == "/api/logscenter/export" && r.Method == http.MethodGet {
		m.handleExportGet(w, r)
		return
	}
	if path == "/api/logscenter/cleanup" && r.Method == http.MethodPost {
		m.handleCleanup(w, r)
		return
	}
	if strings.HasPrefix(path, "/api/logscenter/storage") {
		m.handleStorage(w, r, path)
		return
	}
	if strings.HasPrefix(path, "/api/logscenter/backup") {
		m.handleBackup(w, r, path)
		return
	}
	writePlain(w, http.StatusNotFound, "Are you ok？")
}

func urlPathUnescape(s string) (string, error) {
	// net/url is intentionally avoided here to keep helper small; escape only
	// the common %XX form used by clients.
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String(), nil
}

func (m *logsCenterManager) handleConfigGet(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	cfg := cloneLogCenterConfig(m.configLocked())
	m.mu.RUnlock()
	writeLCJSON(w, map[string]any{
		"config":                 cfg,
		"locationQuerySupported": true,
		"ret":                    0,
	})
}

func cloneLogCenterConfig(c *logCenterConfig) *logCenterConfig {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Local.Locations = make([]*logCenterLocationConfig, 0, len(c.Local.Locations))
	for _, l := range c.Local.Locations {
		cp.Local.Locations = append(cp.Local.Locations, cloneLogCenterLocation(l))
	}
	return &cp
}

func (m *logsCenterManager) handleConfigPut(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		writeLCJSON(w, map[string]any{"msg": "日志配置请求结构无效，请直接提交完整配置对象，不要外包 config：" + err.Error(), "ret": 1})
		return
	}
	trimmed := strings.TrimSpace(string(body))
	prefix := "日志配置请求结构无效，请直接提交完整配置对象，不要外包 config："
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		writeLCJSON(w, map[string]any{"msg": prefix + "configuration must be a non-empty configuration object", "ret": 1})
		return
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		writeLCJSON(w, map[string]any{"msg": prefix + err.Error(), "ret": 1})
		return
	}
	if len(raw) == 0 {
		writeLCJSON(w, map[string]any{"msg": prefix + "configuration must be a non-empty configuration object", "ret": 1})
		return
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	var cfg logCenterConfig
	if err := dec.Decode(&cfg); err != nil {
		writeLCJSON(w, map[string]any{"msg": prefix + err.Error(), "ret": 1})
		return
	}
	// Decode-time validation that precedes numeric/location normalization.
	if cfg.Local.Enabled && len(cfg.Local.Locations) == 0 {
		writeLCJSON(w, map[string]any{"msg": prefix + "Local.Locations must not be empty when local logging is enabled", "ret": 1})
		return
	}
	for _, loc := range cfg.Local.Locations {
		if loc == nil {
			writeLCJSON(w, map[string]any{"msg": prefix + "location must not be nil", "ret": 1})
			return
		}
		if !validateLCCompression(loc.SealedSegmentCompression) {
			writeLCJSON(w, map[string]any{"msg": prefix + "invalid sealed segment compression", "ret": 1})
			return
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	oldCfg := m.configLocked()
	// Validate locations before applying.
	seenKeys := map[string]bool{}
	seenNames := map[string]string{}
	seenRoots := map[string]string{}
	for i := range cfg.Local.Locations {
		loc := cfg.Local.Locations[i]
		loc.Key = strings.TrimSpace(loc.Key)
		loc.Name = strings.TrimSpace(loc.Name)
		loc.Root = strings.TrimSpace(loc.Root)
		if loc.Key == "" {
			writeLCJSON(w, map[string]any{"msg": "保存位置 Key 不能为空", "ret": 2})
			return
		}
		if seenKeys[loc.Key] {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("保存位置 Key %s 重复", loc.Key), "ret": 2})
			return
		}
		seenKeys[loc.Key] = true
		if strings.EqualFold(loc.Name, "") {
			writeLCJSON(w, map[string]any{"msg": "保存位置名称不能为空", "ret": 2})
			return
		}
		if prev, ok := seenNames[strings.ToLower(loc.Name)]; ok {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("保存位置名称 %s 与 %s 重复", loc.Name, prev), "ret": 2})
			return
		}
		seenNames[strings.ToLower(loc.Name)] = loc.Key
		if loc.Root == "" {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("保存位置 %s 的目录不能为空", loc.Key), "ret": 2})
			return
		}
		normalizeLCLocation(loc, false)
		resolved := m.resolveLocationRoot(loc.Root)
		if resolved == string(filepath.Separator) {
			writeLCJSON(w, map[string]any{"msg": "日志保存目录 / 不能是文件系统根目录", "ret": 2})
			return
		}
		if loc.MaxTotalSizeMB < 16 {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("location %s MaxTotalSizeMB 必须大于或等于 16", loc.Key), "ret": 2})
			return
		}
		if loc.MaxTotalSizeMB < loc.MaxFileSizeMB {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("location %s MaxTotalSizeMB 必须大于或等于 MaxFileSizeMB", loc.Key), "ret": 2})
			return
		}
		if loc.MaxQueueRecordsPerStream < 1 || loc.MaxQueueRecordsPerStream > loc.MaxQueueRecords {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("location %s MaxQueueRecordsPerStream 必须在 1 到 MaxQueueRecords 之间", loc.Key), "ret": 5})
			return
		}
		if loc.MaxQueueBytesPerStreamMB < 1 || loc.MaxQueueBytesPerStreamMB > loc.MaxQueueBytesMB {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("location %s MaxQueueBytesPerStreamMB 必须在 1 到 MaxQueueBytesMB 之间", loc.Key), "ret": 5})
			return
		}
		if prev, ok := seenRoots[resolved]; ok {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("保存目录 %s 已被 %s 使用", loc.Root, prev), "ret": 4})
			return
		}
		for rp, rk := range seenRoots {
			if strings.HasPrefix(resolved, rp+string(filepath.Separator)) || strings.HasPrefix(rp, resolved+string(filepath.Separator)) {
				writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("保存目录不能与 %s 相互嵌套", rk), "ret": 4})
				return
			}
		}
		seenRoots[resolved] = loc.Key
	}
	// Default location must exist.
	defKey := strings.TrimSpace(cfg.Local.DefaultLocation)
	if defKey == "" {
		writeLCJSON(w, map[string]any{"msg": "默认保存位置不能为空", "ret": 2})
		return
	}
	foundDefault := false
	for _, loc := range cfg.Local.Locations {
		if loc.Key == defKey {
			foundDefault = true
			break
		}
	}
	if !foundDefault {
		writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("默认保存位置 %s 不存在", defKey), "ret": 2})
		return
	}
	// Apply.
	m.ensureConfigDefaults(&cfg)
	m.state.Config = &cfg
	for _, loc := range cfg.Local.Locations {
		_ = m.ensureLocationDirLocked(loc)
	}
	// Update registered streams' runtime defaults if needed.
	m.rebuildStreams()
	_ = oldCfg
	m.persistLocked()
	writeLCJSON(w, map[string]any{"ret": 0})
}

func (m *logsCenterManager) handleLocationsGet(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	cfg := m.configLocked()
	list := make([]*logCenterLocationConfig, 0, len(cfg.Local.Locations))
	for _, l := range cfg.Local.Locations {
		list = append(list, cloneLogCenterLocation(l))
	}
	defaultLoc, _ := m.locationByKeyLocked(cfg.Local.DefaultLocation)
	basePath := m.dataDir
	if abs, err := filepath.Abs(basePath); err == nil {
		basePath = abs
	}
	resolved := ""
	isRelative := true
	if defaultLoc != nil {
		resolved = m.resolveLocationRoot(defaultLoc.Root)
		isRelative = !filepath.IsAbs(strings.TrimSpace(defaultLoc.Root))
	}
	m.mu.RUnlock()
	writeLCJSON(w, map[string]any{
		"defaultLocation": cfg.Local.DefaultLocation,
		"list":            list,
		"pathContext": map[string]any{
			"basePath":     basePath,
			"browsePath":   basePath,
			"resolvedPath": resolved,
			"isRelative":   isRelative,
		},
		"ret":                        0,
		"sealedCompressionSupported": true,
	})
}

func (m *logsCenterManager) handleLocationCreate(w http.ResponseWriter, r *http.Request) {
	var loc logCenterLocationConfig
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&loc); err != nil && err != io.EOF {
		writeLCJSON(w, map[string]any{"msg": "日志配置请求结构无效，请直接提交完整配置对象，不要外包 config：" + err.Error(), "ret": 2})
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.configLocked()
	if loc.Enabled == nil {
		loc.Enabled = logCenterBoolPtr(false)
	}
	if verr := m.validateLCLocation(&loc, "", true, false); verr != nil {
		ret := verr.Ret
		if ret == 4 && strings.HasPrefix(verr.Msg, "保存位置名称") {
			ret = 6
		}
		writeLCJSON(w, map[string]any{"msg": verr.Msg, "ret": ret})
		return
	}
	if logCenterBool(loc.Enabled) {
		if err := m.ensureLocationDirLocked(&loc); err != nil {
			writeLCJSON(w, map[string]any{"msg": "保存目录不可写", "ret": 4})
			return
		}
	}
	cfg.Local.Locations = append(cfg.Local.Locations, &loc)
	m.persistLocked()
	writeLCJSON(w, map[string]any{"key": loc.Key, "ret": 0})
}

func (m *logsCenterManager) handleLocationValidate(w http.ResponseWriter, r *http.Request) {
	var loc logCenterLocationConfig
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&loc); err != nil && err != io.EOF {
		writeLCJSON(w, map[string]any{"msg": "日志配置请求结构无效，请直接提交完整配置对象，不要外包 config：" + err.Error(), "ret": 2})
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.configLocked()
	loc.Name = strings.TrimSpace(loc.Name)
	loc.Root = strings.TrimSpace(loc.Root)
	loc.Key = strings.TrimSpace(loc.Key)
	if loc.Key == "" {
		// Generate a key for diagnostics but do not persist it.
		loc.Key = randomLCLocationKey()
	}
	if loc.Name == "" {
		writeLCJSON(w, map[string]any{"msg": "保存位置名称不能为空", "ret": 2})
		return
	}
	if !validateLCCompression(loc.SealedSegmentCompression) {
		writeLCJSON(w, map[string]any{"msg": "日志配置请求结构无效，请直接提交完整配置对象，不要外包 config：invalid sealed segment compression", "ret": 2})
		return
	}
	if loc.Root == "" {
		writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("保存位置 %s 的目录不能为空", loc.Key), "ret": 2})
		return
	}
	normalizeLCLocation(&loc, false)
	resolved := m.resolveLocationRoot(loc.Root)
	if resolved == string(filepath.Separator) {
		writeLCJSON(w, map[string]any{
			"exists": false, "msg": "日志保存目录 / 不能是文件系统根目录", "nestedWithLocationKey": "",
			"normalizedRoot": "", "ret": 3, "sameAsLocationKey": "", "warnings": nil, "writable": false,
		})
		return
	}
	if loc.MaxTotalSizeMB < 16 || loc.MaxTotalSizeMB < loc.MaxFileSizeMB {
		writeLCJSON(w, map[string]any{"msg": "保存位置总容量至少为 16 MB，且不能小于单文件大小", "ret": 2})
		return
	}
	if loc.MaxQueueRecordsPerStream < 1 || loc.MaxQueueRecordsPerStream > loc.MaxQueueRecords {
		writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("location %s MaxQueueRecordsPerStream 必须在 1 到 MaxQueueRecords 之间", loc.Key), "ret": 5})
		return
	}
	if loc.MaxQueueBytesPerStreamMB < 1 || loc.MaxQueueBytesPerStreamMB > loc.MaxQueueBytesMB {
		writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("location %s MaxQueueBytesPerStreamMB 必须在 1 到 MaxQueueBytesMB 之间", loc.Key), "ret": 5})
		return
	}
	// Duplicate name -> short error response.
	for _, existing := range cfg.Local.Locations {
		if existing == nil || existing.Key == loc.Key {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(existing.Name), loc.Name) {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("保存位置名称 %s 已存在", loc.Name), "ret": 4})
			return
		}
	}
	var sameKey, nestedKey string
	for _, existing := range cfg.Local.Locations {
		if existing == nil || existing.Key == loc.Key {
			continue
		}
		otherResolved := m.resolveLocationRoot(existing.Root)
		if otherResolved == resolved {
			sameKey = existing.Key
			break
		}
		if strings.HasPrefix(resolved, otherResolved+string(filepath.Separator)) || strings.HasPrefix(otherResolved, resolved+string(filepath.Separator)) {
			nestedKey = existing.Key
		}
	}
	exists := false
	writable := false
	var warnings []string
	if st, err := os.Stat(resolved); err == nil {
		exists = true
		if st.IsDir() {
			writable = st.Mode().Perm()&0o222 != 0
			if !writable {
				warnings = append(warnings, "目录不可写")
			}
		} else {
			warnings = append(warnings, "路径不是文件夹")
		}
	} else {
		warnings = append(warnings, "路径尚不存在")
	}
	if sameKey != "" {
		writeLCJSON(w, map[string]any{
			"exists": exists, "msg": fmt.Sprintf("保存目录已被 %s 使用", sameKey), "nestedWithLocationKey": "",
			"normalizedRoot": resolved, "ret": 3, "sameAsLocationKey": sameKey, "warnings": warnings, "writable": writable,
		})
		return
	}
	if nestedKey != "" {
		writeLCJSON(w, map[string]any{
			"exists": exists, "msg": fmt.Sprintf("保存目录不能与 %s 相互嵌套", nestedKey), "nestedWithLocationKey": nestedKey,
			"normalizedRoot": resolved, "ret": 3, "sameAsLocationKey": "", "warnings": warnings, "writable": writable,
		})
		return
	}
	writeLCJSON(w, map[string]any{
		"exists": exists, "normalizedRoot": resolved, "ret": 0,
		"sameAsLocationKey": "", "nestedWithLocationKey": "", "warnings": warnings, "writable": writable,
	})
}

func (m *logsCenterManager) handleLocationUpdate(w http.ResponseWriter, r *http.Request, key string) {
	var loc logCenterLocationConfig
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&loc); err != nil && err != io.EOF {
		writeLCJSON(w, map[string]any{"msg": "日志配置请求结构无效，请直接提交完整配置对象，不要外包 config：" + err.Error(), "ret": 2})
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.configLocked()
	existing, idx := m.locationByKeyLocked(key)
	if existing == nil {
		// Basic request validation still runs before not-found in the official API.
		if strings.TrimSpace(loc.Name) == "" {
			writeLCJSON(w, map[string]any{"msg": "保存位置名称不能为空", "ret": 2})
			return
		}
		if strings.TrimSpace(loc.Root) == "" {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("保存位置 %s 的目录不能为空", key), "ret": 2})
			return
		}
		writeLCJSON(w, map[string]any{"msg": "保存位置不存在", "ret": 3})
		return
	}
	// If fields omitted in partial update, keep existing values for robustness.
	if loc.Name == "" && loc.Root == "" && loc.MaxTotalSizeMB == 0 && loc.Enabled == nil {
		loc = *cloneLogCenterLocation(existing)
	} else {
		if loc.Key == "" {
			loc.Key = key
		}
		if loc.Enabled == nil {
			loc.Enabled = existing.Enabled
		}
		if loc.SealedSegmentCompression == "" {
			loc.SealedSegmentCompression = existing.SealedSegmentCompression
		}
		if loc.Name == "" {
			loc.Name = existing.Name
		}
		if loc.Root == "" {
			// Empty root is explicitly rejected on update.
		}
	}
	oldRoot := m.resolveLocationRoot(existing.Root)
	oldEnabled := logCenterBool(existing.Enabled)
	newEnabled := logCenterBool(loc.Enabled)
	if verr := m.validateLCLocation(&loc, key, false, false); verr != nil {
		if verr.Ret == 4 && strings.HasPrefix(verr.Msg, "保存位置名称") {
			verr.Ret = 6
		}
		writeLCJSON(w, map[string]any{"msg": verr.Msg, "ret": verr.Ret})
		return
	}
	if newEnabled {
		if err := m.ensureLocationDirLocked(&loc); err != nil {
			writeLCJSON(w, map[string]any{"msg": "保存目录不可写", "ret": 4})
			return
		}
	}
	newRoot := m.resolveLocationRoot(loc.Root)
	// Simple local migration when root changes while location stays enabled.
	if logCenterBool(loc.Enabled) && oldRoot != "" && newRoot != "" && oldRoot != newRoot && oldEnabled {
		if st, err := os.Stat(oldRoot); err == nil && st.IsDir() {
			_ = migrateLCDirectory(oldRoot, newRoot)
		}
	}
	cfg.Local.Locations[idx] = &loc
	m.persistLocked()
	writeLCJSON(w, map[string]any{"ret": 0})
}

func (m *logsCenterManager) handleLocationDelete(w http.ResponseWriter, r *http.Request, key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.configLocked()
	loc, idx := m.locationByKeyLocked(key)
	if loc == nil {
		writeLCJSON(w, map[string]any{"msg": "保存位置不存在", "ret": 3})
		return
	}
	if key == cfg.Local.DefaultLocation {
		writeLCJSON(w, map[string]any{"msg": "不能删除默认保存位置", "ret": 2})
		return
	}
	for _, s := range m.streams {
		if s == nil {
			continue
		}
		if s.LocationKey == key {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("保存位置正在被日志流 %s 使用", s.Stream), "ret": 4})
			return
		}
		for _, hk := range s.HistoryLocationKeys {
			if hk == key {
				writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("保存位置正在被日志流 %s 使用", s.Stream), "ret": 4})
				return
			}
		}
	}
	cfg.Local.Locations = append(cfg.Local.Locations[:idx], cfg.Local.Locations[idx+1:]...)
	delete(m.cleanupStats, key)
	m.persistLocked()
	writeLCJSON(w, map[string]any{"ret": 0})
}

func migrateLCDirectory(src, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		sp := filepath.Join(src, e.Name())
		dp := filepath.Join(dst, e.Name())
		if e.IsDir() {
			if err := migrateLCDirectory(sp, dp); err != nil {
				return err
			}
			continue
		}
		data, err := os.ReadFile(sp)
		if err != nil {
			continue
		}
		_ = os.MkdirAll(filepath.Dir(dp), 0o700)
		_ = os.WriteFile(dp, data, 0o600)
	}
	return nil
}

func activeLCStreamsLocked(streams map[string]*logCenterStream) []*logCenterStream {
	out := make([]*logCenterStream, 0, len(streams))
	for _, s := range streams {
		if s == nil || s.Status == "orphan" {
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Stream < out[j].Stream })
	return out
}

func (m *logsCenterManager) handleStreamsList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	module := strings.TrimSpace(q.Get("module"))
	statusFilter := strings.TrimSpace(q.Get("status"))
	locationFilter := strings.TrimSpace(q.Get("locationKey"))
	keyword := strings.ToLower(strings.TrimSpace(q.Get("keyword")))
	page := 1
	if v, err := strconv.Atoi(q.Get("page")); err == nil && v > 1 {
		page = v
	}
	pageSizeRaw := 0
	if v, err := strconv.Atoi(q.Get("pageSize")); err == nil && v > 0 {
		pageSizeRaw = v
	}
	m.mu.RLock()
	all := activeLCStreamsLocked(m.streams)
	filtered := make([]*logCenterStream, 0, len(all))
	for _, s := range all {
		if module != "" && s.Module != module {
			continue
		}
		if statusFilter != "" {
			if statusFilter == "disabled_local" {
				if s.LocalEnabled || s.Status != "active" {
					continue
				}
			} else if s.Status != statusFilter {
				continue
			}
		}
		if locationFilter != "" {
			ok := s.LocationKey == locationFilter
			if !ok {
				for _, hk := range s.HistoryLocationKeys {
					if hk == locationFilter {
						ok = true
						break
					}
				}
			}
			if !ok {
				continue
			}
		}
		if keyword != "" {
			var parts []string
			parts = append(parts, s.Stream, s.Module, s.Type, s.DisplayName, s.OwnerKey, s.ParentKey, s.LocalPathName)
			for k, v := range s.Tags {
				parts = append(parts, k, v)
			}
			if !strings.Contains(strings.ToLower(strings.Join(parts, " ")), keyword) {
				continue
			}
		}
		filtered = append(filtered, cloneLogCenterStream(s))
	}
	m.mu.RUnlock()
	total := len(filtered)
	pageSize := pageSizeRaw
	if pageSize <= 0 {
		if total < 20 {
			if total > 0 {
				pageSize = total
			} else {
				pageSize = 1
			}
		} else {
			pageSize = 20
		}
	}
	if page < 1 {
		page = 1
	}
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	items := make([]*logCenterStream, 0, end-start)
	items = append(items, filtered[start:end]...)
	writeLCJSON(w, map[string]any{
		"hasMore":  end < total,
		"items":    items,
		"page":     page,
		"pageSize": pageSize,
		"ret":      0,
		"total":    total,
	})
}

func (m *logsCenterManager) handleStreamGet(w http.ResponseWriter, r *http.Request) {
	stream := strings.TrimSpace(r.URL.Query().Get("stream"))
	m.mu.RLock()
	s := m.streams[stream]
	var cp *logCenterStream
	if s != nil {
		cp = cloneLogCenterStream(s)
	}
	m.mu.RUnlock()
	if cp == nil {
		writeLCJSON(w, map[string]any{"msg": "日志流不存在", "ret": 1})
		return
	}
	writeLCJSON(w, map[string]any{"ret": 0, "stream": cp})
}

func (m *logsCenterManager) handleStreamSettings(w http.ResponseWriter, r *http.Request) {
	var req logCenterStreamSettingsRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil && err != io.EOF {
		writeLCJSON(w, map[string]any{"msg": "无效的请求参数", "ret": 1})
		return
	}
	req.Stream = strings.TrimSpace(req.Stream)
	if req.Stream == "" && req.Module == "" && req.DisplayName == "" && req.LocationKey == "" && !req.LocalEnabled && req.MemoryMaxEntries == 0 && req.ExpectedSettings == nil {
		// Empty JSON body {} is accepted as a no-op by the official API.
		writeLCJSON(w, map[string]any{"ret": 0})
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.configLocked()
	if req.Stream == "" {
		writeLCJSON(w, map[string]any{"msg": "日志流不能为空", "ret": 2})
		return
	}
	if req.ArchiveEnabled {
		writeLCJSON(w, map[string]any{"msg": "日志流归档是预留功能，将在后续版本支持", "ret": 2})
		return
	}
	cur := m.streams[req.Stream]
	if cur == nil {
		cur = &logCenterStream{Stream: req.Stream, MemoryMaxEntries: 256, Status: "active"}
	}
	if req.ExpectedSettings != nil {
		exp := req.ExpectedSettings
		if exp.LocalEnabled != cur.LocalEnabled ||
			strings.TrimSpace(exp.LocationKey) != strings.TrimSpace(cur.LocationKey) ||
			exp.MemoryMaxEntries != cur.MemoryMaxEntries ||
			exp.RetentionDays != cur.RetentionDays ||
			exp.ArchiveEnabled != cur.ArchiveEnabled ||
			(exp.Status != "" && exp.Status != cur.Status) {
			writeLCJSON(w, map[string]any{"msg": "日志设置已在其他入口修改，请重新加载当前设置后再保存。", "ret": 2})
			return
		}
	}
	newStream := cloneLogCenterStream(cur)
	// Apply metadata from request when provided (important for imported/unknown streams).
	if req.Module != "" {
		newStream.Module = req.Module
	}
	if req.Type != "" {
		newStream.Type = req.Type
	}
	if req.DisplayName != "" {
		newStream.DisplayName = req.DisplayName
	}
	if req.OwnerKey != "" {
		newStream.OwnerKey = req.OwnerKey
	}
	if req.ParentKey != "" {
		newStream.ParentKey = req.ParentKey
	}
	if req.LocalPathName != "" {
		newStream.LocalPathName = req.LocalPathName
	}
	if req.Tags != nil {
		newStream.Tags = make(map[string]string, len(req.Tags))
		for k, v := range req.Tags {
			newStream.Tags[k] = v
		}
	}
	if req.Status != "" {
		newStream.Status = req.Status
	}
	if newStream.Status == "" {
		newStream.Status = "active"
	}
	locKey := strings.TrimSpace(req.LocationKey)
	if req.LocalEnabled {
		if locKey == "" {
			locKey = cfg.Local.DefaultLocation
		}
		loc, _ := m.locationByKeyLocked(locKey)
		if loc == nil {
			writeLCJSON(w, map[string]any{"msg": fmt.Sprintf("未知日志保存位置 %s", locKey), "ret": 2})
			return
		}
		newStream.LocalEnabled = true
		newStream.LocationKey = locKey
		if req.MemoryMaxEntries <= 0 {
			newStream.MemoryMaxEntries = 256
		} else if req.MemoryMaxEntries > 256 {
			newStream.MemoryMaxEntries = 256
		} else {
			newStream.MemoryMaxEntries = req.MemoryMaxEntries
		}
		newStream.RetentionDays = req.RetentionDays
		if locKey != "" && strings.TrimSpace(cur.LocationKey) != "" && strings.TrimSpace(cur.LocationKey) != locKey {
			newStream.HistoryLocationKeys = appendLCUnique(newStream.HistoryLocationKeys, cur.LocationKey)
		}
	} else {
		newStream.LocalEnabled = false
		newStream.LocationKey = locKey
		if strings.TrimSpace(cur.LocationKey) != "" {
			newStream.HistoryLocationKeys = appendLCUnique(newStream.HistoryLocationKeys, cur.LocationKey)
		}
		if req.MemoryMaxEntries <= 0 {
			newStream.MemoryMaxEntries = 256
		} else {
			newStream.MemoryMaxEntries = req.MemoryMaxEntries
		}
		newStream.RetentionDays = req.RetentionDays
	}
	newStream.ArchiveEnabled = false
	m.streams[req.Stream] = newStream
	if m.state.StreamConfigs == nil {
		m.state.StreamConfigs = map[string]*logCenterStream{}
	}
	m.state.StreamConfigs[req.Stream] = cloneLogCenterStream(newStream)
	m.trimMemoryLocked(req.Stream, newStream.MemoryMaxEntries)
	m.persistLocked()
	writeLCJSON(w, map[string]any{"ret": 0})
}

func appendLCUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func (m *logsCenterManager) handleStreamDelete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Stream  string `json:"stream"`
		Confirm bool   `json:"confirm"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	if !body.Confirm {
		writeLCJSON(w, map[string]any{"msg": "请先确认操作", "ret": 2})
		return
	}
	stream := strings.TrimSpace(body.Stream)
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.streams[stream]
	if s == nil {
		writeLCJSON(w, map[string]any{"msg": "只能彻底删除所属实例已删除的日志来源，请刷新来源列表后重试。", "ret": 3})
		return
	}
	if s.Status != "orphan" {
		writeLCJSON(w, map[string]any{"msg": "只能彻底删除所属实例已删除的日志来源，请刷新来源列表后重试。", "ret": 3})
		return
	}
	// Official observed behavior: the orphan descriptor is removed from the
	// persistent stream config, while the response still reports streamNotOrphan.
	delete(m.streams, stream)
	delete(m.state.StreamConfigs, stream)
	delete(m.mem, stream)
	m.removeStreamLocalFilesLocked(s)
	m.persistLocked()
	writeLCJSON(w, map[string]any{"msg": "只能彻底删除所属实例已删除的日志来源，请刷新来源列表后重试。", "ret": 3})
}

func (m *logsCenterManager) removeStreamLocalFilesLocked(s *logCenterStream) {
	if s == nil {
		return
	}
	cfg := m.configLocked()
	for _, loc := range cfg.Local.Locations {
		if loc == nil {
			continue
		}
		root := m.resolveLocationRoot(loc.Root)
		if root == "" {
			continue
		}
		rel := lcStreamRelDir(s)
		if rel == "" {
			continue
		}
		dir := filepath.Join(root, filepath.FromSlash(rel))
		_ = os.RemoveAll(dir)
		// Clean empty module parent.
		_ = os.Remove(filepath.Dir(dir))
		cat, _ := readLCCatalog(root)
		if cat != nil {
			if _, ok := cat.Streams[s.Stream]; ok {
				delete(cat.Streams, s.Stream)
				_ = writeLCCatalog(root, cat)
			}
		}
		// Also drop any catalog entries whose manifestPath is under this dir.
		_ = rel
	}
}

func (m *logsCenterManager) handleStreamLocalFilesDelete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Stream  string `json:"stream"`
		Confirm bool   `json:"confirm"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	if !body.Confirm {
		writeLCJSON(w, map[string]any{"msg": "请先确认操作", "ret": 2})
		return
	}
	stream := strings.TrimSpace(body.Stream)
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.streams[stream]
	if s == nil {
		writeLCJSON(w, map[string]any{"ret": 0})
		return
	}
	m.removeStreamLocalFilesLocked(s)
	for _, loc := range m.configLocked().Local.Locations {
		if loc == nil {
			continue
		}
		root := m.resolveLocationRoot(loc.Root)
		cat, _ := readLCCatalog(root)
		if cat != nil {
			changed := false
			relDir := lcStreamRelDir(s) + "/"
			for k, ent := range cat.Streams {
				if k == stream || strings.HasPrefix(ent.ManifestPath, relDir) || strings.HasPrefix(ent.ActiveFilePath, relDir) {
					delete(cat.Streams, k)
					changed = true
				}
			}
			if changed {
				_ = writeLCCatalog(root, cat)
			}
		}
	}
	writeLCJSON(w, map[string]any{"ret": 0})
}

func (m *logsCenterManager) handleLocalPathFilesDelete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		LocalPath string `json:"localPath"`
		Confirm   bool   `json:"confirm"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	if !body.Confirm {
		writeLCJSON(w, map[string]any{"msg": "请先确认操作", "ret": 2})
		return
	}
	raw := strings.TrimSpace(body.LocalPath)
	if raw == "" {
		writeLCJSON(w, map[string]any{"msg": "localPath 不能为空", "ret": 3})
		return
	}
	if strings.Contains(raw, "..") {
		writeLCJSON(w, map[string]any{"msg": "localPath 无效", "ret": 3})
		return
	}
	hadLeadingSlash := strings.HasPrefix(raw, "/")
	cleaned := strings.TrimPrefix(raw, "/")
	cleaned = strings.TrimSuffix(cleaned, "/")
	parts := strings.Split(cleaned, "/")
	if len(parts) < 2 || parts[0] != "webservice" || parts[1] == "" {
		if !hadLeadingSlash && len(parts) >= 2 && parts[0] != "webservice" {
			writeLCJSON(w, map[string]any{"msg": "此接口只能删除 webservice 本地日志路径", "ret": 3})
			return
		}
		writeLCJSON(w, map[string]any{"msg": "webservice localPath 必须是 webservice/<规则文件夹>", "ret": 3})
		return
	}
	prefix := parts[0] + "/" + parts[1]
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, loc := range m.configLocked().Local.Locations {
		if loc == nil {
			continue
		}
		root := m.resolveLocationRoot(loc.Root)
		if root == "" {
			continue
		}
		_ = os.RemoveAll(filepath.Join(root, filepath.FromSlash(prefix)))
		cat, _ := readLCCatalog(root)
		if cat != nil {
			changed := false
			for k, s := range m.streams {
				if s != nil && s.Module == "webservice" && strings.HasPrefix(s.LocalPathName, prefix) {
					delete(cat.Streams, k)
					changed = true
				}
			}
			if changed {
				_ = writeLCCatalog(root, cat)
			}
		}
	}
	writeLCJSON(w, map[string]any{"ret": 0})
}

// ---- Stats ----

func (m *logsCenterManager) handleStats(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	writeLCJSON(w, m.buildStatsLocked())
}

func (m *logsCenterManager) buildStatsLocked() map[string]any {
	cfg := m.configLocked()
	active := activeLCStreamsLocked(m.streams)
	localEnabled := 0
	orphan := 0
	disabled := 0
	for _, s := range m.streams {
		if s == nil {
			continue
		}
		if s.Status == "orphan" {
			orphan++
		}
		if s.Status == "disabled" || s.Status == "disabled_local" {
			disabled++
		}
	}
	for _, s := range active {
		if s.LocalEnabled {
			localEnabled++
		}
	}
	memRecords := 0
	for _, buf := range m.mem {
		memRecords += len(buf)
	}
	associations := make(map[string]any)
	locStatsList := make([]any, 0, len(cfg.Local.Locations))
	var totalUsed int64
	var totalFiles int
	// Compute per-location associations based on streams and stored inventory.
	inventory := m.buildStorageInventoryLocked()
	for _, loc := range cfg.Local.Locations {
		if loc == nil {
			continue
		}
		root := m.resolveLocationRoot(loc.Root)
		fileCount := 0
		var used int64
		pathExists := false
		if st, err := os.Stat(root); err == nil && st.IsDir() {
			pathExists = true
			files, _ := walkLCFiles(root)
			fileCount = len(files)
			for _, f := range files {
				used += f.Size
			}
		}
		streamSet := map[string]bool{}
		localCount := 0
		for _, s := range active {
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
				if inv, ok := inventory[loc.Key]; ok {
					if _, exists := inv[s.Stream]; exists {
						ref = true
					}
				}
			}
			if ref {
				streamSet[s.Stream] = true
				if s.LocalEnabled && s.LocationKey == loc.Key {
					localCount++
				}
			}
		}
		if len(streamSet) > 0 {
			associations[loc.Key] = map[string]any{"total": len(streamSet), "localEnabled": localCount}
		}
		enabled := logCenterBool(loc.Enabled)
		health := "ok"
		errMsg := ""
		writePaused := false
		if !enabled {
			health = "paused"
			writePaused = true
			errMsg = fmt.Sprintf("日志保存位置 %s 已禁用", loc.Key)
		} else if !pathExists {
			health = "error"
			writePaused = true
			errMsg = fmt.Sprintf("日志保存位置 %s 不存在", loc.Key)
		}
		maxTotal := int64(loc.MaxTotalSizeMB) * 1024 * 1024
		cleanupTarget := int64(loc.CleanupTargetSizeMB) * 1024 * 1024
		trigger := cleanupTarget + (maxTotal-cleanupTarget)/2
		if enabled && pathExists && used >= trigger {
			writePaused = true
		}
		statEntry := map[string]any{
			"usageKnown":                true,
			"cleanupTriggerBytes":       trigger,
			"otherBytes":                int64(0),
			"writePaused":               writePaused,
			"writeBytesPerSecond":       float64(0),
			"estimatedRetentionSeconds": int64(0),
			"key":                       loc.Key,
			"name":                      loc.Name,
			"root":                      root,
			"enabled":                   enabled,
			"queryEnabled":              loc.QueryEnabled,
			"health":                    health,
			"pathExists":                pathExists,
			"usedBytes":                 used,
			"minFreeBytes":              int64(loc.MinFreeSpaceMB) * 1024 * 1024,
			"maxTotalBytes":             maxTotal,
			"cleanupTargetBytes":        cleanupTarget,
			"fileCount":                 fileCount,
			"streamCount":               len(streamSet),
			"queueDepth":                0,
			"droppedRecords":            int64(0),
			"droppedBytes":              int64(0),
		}
		cs := m.cleanupStats[loc.Key]
		if cs == nil {
			cs = &logCenterCleanupStats{}
		}
		cleanup := map[string]any{
			"state":         cs.State,
			"deletedFiles":  cs.DeletedFiles,
			"deletedBytes":  cs.DeletedBytes,
			"targetReached": cs.TargetReached,
		}
		if cs.LastRunAt > 0 {
			cleanup["lastRunAt"] = cs.LastRunAt
		}
		if cs.Error != "" {
			cleanup["error"] = cs.Error
		}
		statEntry["cleanup"] = cleanup
		if errMsg != "" {
			statEntry["error"] = errMsg
		}
		if enabled && pathExists {
			var st syscall.Statfs_t
			if err := syscall.Statfs(root, &st); err == nil {
				bsize := int64(st.Bsize)
				total := int64(st.Blocks) * bsize
				free := int64(st.Bfree) * bsize
				avail := int64(st.Bavail) * bsize
				statEntry["totalBytes"] = total
				statEntry["freeBytes"] = free
				statEntry["availableBytes"] = avail
			}
		} else if !enabled && pathExists {
			statEntry["availableBytes"] = -used
		}
		locStatsList = append(locStatsList, statEntry)
		totalUsed += used
		totalFiles += fileCount
	}
	return map[string]any{
		"associations": associations,
		"ret":          0,
		"stats": map[string]any{
			"streamsTotal":        len(active),
			"streamsLocalEnabled": localEnabled,
			"streamsOrphan":       orphan,
			"streamsDisabled":     disabled,
			"memoryRecords":       memRecords,
			"localUsedBytes":      totalUsed,
			"localFileCount":      totalFiles,
			"locations":           locStatsList,
		},
	}
}

// ---- Cleanup ----

func (m *logsCenterManager) handleCleanup(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	confirm := false
	if v, ok := body["confirm"]; ok {
		switch t := v.(type) {
		case bool:
			confirm = t
		case string:
			confirm = t == "true" || t == "1"
		}
	}
	if !confirm {
		writeLCJSON(w, map[string]any{"msg": "请先确认操作", "ret": 2})
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	res := m.cleanupLocked()
	writeLCJSON(w, map[string]any{"result": res, "ret": 0})
}

func (m *logsCenterManager) cleanupLocked() logCenterCleanupResult {
	cfg := m.configLocked()
	now := time.Now().UnixMilli()
	res := logCenterCleanupResult{}
	for _, loc := range cfg.Local.Locations {
		if loc == nil || !logCenterBool(loc.Enabled) {
			continue
		}
		root := m.resolveLocationRoot(loc.Root)
		if root == "" {
			continue
		}
		cs := m.cleanupStats[loc.Key]
		if cs == nil {
			cs = &logCenterCleanupStats{}
			m.cleanupStats[loc.Key] = cs
		}
		cs.State = "running"
		cs.Error = ""
		locDeletedFiles := 0
		var locDeletedBytes int64
		// Gather stream data files + retention metadata.
		type cleanupFile struct {
			path     string
			size     int64
			endTs    int64
			stream   string
			location *logCenterLocationConfig
		}
		var files []cleanupFile
		_, inventory := m.inventoryWithMetaLocked(loc, root)
		for _, inv := range inventory {
			for _, fi := range inv.Files {
				if fi.Current {
					continue
				}
				retDays := inv.Stream.RetentionDays
				if retDays <= 0 {
					retDays = loc.DefaultRetentionDays
				}
				expired := false
				if retDays > 0 && fi.EndTs > 0 {
					cutoff := time.Now().Add(-time.Duration(retDays) * 24 * time.Hour).UnixNano()
					if fi.EndTs < cutoff {
						expired = true
					}
				}
				if expired {
					files = append(files, cleanupFile{path: fi.Path, size: fi.Size, endTs: fi.EndTs, stream: inv.Stream.Stream, location: loc})
				}
			}
		}
		// Delete expired sealed files.
		for _, f := range files {
			if err := os.Remove(f.path); err == nil {
				res.DeletedFiles++
				res.DeletedBytes += f.size
				locDeletedFiles++
				locDeletedBytes += f.size
				m.removeManifestSegmentByFileLocked(f.location, f.stream, f.path)
			}
		}
		// Enforce capacity target by deleting oldest sealed files.
		target := int64(loc.CleanupTargetSizeMB) * 1024 * 1024
		used := lcLocationUsedBytes(root)
		if target > 0 && used > target {
			var candidates []cleanupFile
			_, inv := m.inventoryWithMetaLocked(loc, root)
			for _, it := range inv {
				for _, fi := range it.Files {
					if fi.Current {
						continue
					}
					candidates = append(candidates, cleanupFile{path: fi.Path, size: fi.Size, endTs: fi.EndTs, stream: it.Stream.Stream, location: loc})
				}
			}
			sort.Slice(candidates, func(i, j int) bool {
				if candidates[i].endTs == candidates[j].endTs {
					return candidates[i].path < candidates[j].path
				}
				return candidates[i].endTs < candidates[j].endTs
			})
			for _, f := range candidates {
				if used <= target {
					break
				}
				if err := os.Remove(f.path); err == nil {
					used -= f.size
					res.DeletedFiles++
					res.DeletedBytes += f.size
					locDeletedFiles++
					locDeletedBytes += f.size
					m.removeManifestSegmentByFileLocked(f.location, f.stream, f.path)
				}
			}
		}
		remaining := lcLocationUsedBytes(root)
		res.RemainingBytes += remaining
		cs.LastRunAt = now
		cs.DeletedFiles = locDeletedFiles
		cs.DeletedBytes = locDeletedBytes
		cs.TargetReached = target <= 0 || remaining <= target
		cs.State = "done"
	}
	// Refresh sequence metadata after cleanup.
	m.persistLocked()
	return res
}

func lcLocationUsedBytes(root string) int64 {
	files, err := walkLCFiles(root)
	if err != nil {
		return 0
	}
	var total int64
	for _, f := range files {
		total += f.Size
	}
	return total
}

func (m *logsCenterManager) removeManifestSegmentByFileLocked(loc *logCenterLocationConfig, stream, path string) {
	if loc == nil || stream == "" {
		return
	}
	s := m.streams[stream]
	if s == nil {
		return
	}
	root := m.resolveLocationRoot(loc.Root)
	relDir := lcStreamRelDir(s)
	dir := filepath.Join(root, filepath.FromSlash(relDir))
	man, err := loadLCManifest(dir, stream)
	if err != nil || man == nil {
		return
	}
	name := filepath.Base(path)
	changed := false
	out := man.Segments[:0]
	for _, seg := range man.Segments {
		if seg.Name == name || strings.TrimSuffix(seg.Name, ".zst") == name {
			changed = true
			continue
		}
		out = append(out, seg)
	}
	man.Segments = out
	if changed {
		_ = writeLCManifest(dir, man)
		m.updateCatalogForStreamLocked(loc, s, man)
	}
}
