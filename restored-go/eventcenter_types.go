package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ecConVer           = 4
	ecQuickStartVer    = 1
	ecDefaultTimeout   = 10 * time.Second
	ecPreviewTTL       = 5 * time.Minute
	ecAsiaShanghaiZone = 8 * 3600
)

var ecCST = time.FixedZone("CST", ecAsiaShanghaiZone)

type ecMasterConfig struct {
	Enabled         bool  `json:"enabled"`
	IntakeCapacity  int   `json:"intakeCapacity"`
	ShutdownTimeout int64 `json:"shutdownTimeout"`
}

type ecStorageConfig struct {
	Mode        string `json:"mode"`
	MaxBytes    int64  `json:"maxBytes"`
	MemoryBytes int64  `json:"memoryBytes"`
}

type ecRetentionBucket struct {
	MaxCount int64 `json:"maxCount,omitempty"`
	MaxAge   int64 `json:"maxAge,omitempty"`
}

type ecRetentionConfig struct {
	Events                  ecRetentionBucket `json:"events"`
	Incidents               ecRetentionBucket `json:"incidents"`
	MaxEventLogicalBytes    int64             `json:"maxEventLogicalBytes"`
	MaxIncidentLogicalBytes int64             `json:"maxIncidentLogicalBytes"`
}

type ecProcessor struct {
	EventType string         `json:"eventType,omitempty"`
	Mode      string         `json:"mode"`
	Options   map[string]any `json:"options,omitempty"`
}

type ecOnboardingState struct {
	QuickStartAcknowledgedVersion int `json:"quickStartAcknowledgedVersion"`
}

type ecLabelMatcher struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type ecAutomationRule struct {
	ID                 string           `json:"id"`
	Name               string           `json:"name"`
	Enabled            bool             `json:"enabled"`
	EventTypes         []string         `json:"eventTypes,omitempty"`
	ExcludedEventTypes []string         `json:"excludedEventTypes,omitempty"`
	Sources            []string         `json:"sources,omitempty"`
	SubjectKeys        []string         `json:"subjectKeys,omitempty"`
	Objects            []map[string]any `json:"objects,omitempty"`
	Labels             []ecLabelMatcher `json:"labels,omitempty"`
	MinimumSeverity    string           `json:"minimumSeverity,omitempty"`
	QuietWindows       []map[string]any `json:"quietWindows,omitempty"`
	MaintenanceWindows []map[string]any `json:"maintenanceWindows,omitempty"`
	Accumulation       map[string]any   `json:"accumulation,omitempty"`
	RepeatInterval     int64            `json:"repeatInterval,omitempty"`
	ExecutionMode      string           `json:"executionMode"`
	Steps              []map[string]any `json:"steps"`
	Version            uint64           `json:"version"`
	CreatedAt          time.Time        `json:"createdAt"`
	UpdatedAt          time.Time        `json:"updatedAt"`
}

type ecDetailField struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	Value string `json:"value"`
}

type ecEvent struct {
	Seq              uint64                     `json:"seq"`
	ID               string                     `json:"id"`
	Type             string                     `json:"type"`
	Source           string                     `json:"source"`
	SchemaVersion    int                        `json:"schemaVersion"`
	Class            string                     `json:"class"`
	Severity         string                     `json:"severity"`
	SubjectKey       string                     `json:"subjectKey"`
	RelatedFaultID   string                     `json:"relatedFaultId,omitempty"`
	LoginGroupKey    string                     `json:"loginGroupKey,omitempty"`
	OccurredAt       time.Time                  `json:"occurredAt"`
	ReceivedAt       time.Time                  `json:"receivedAt"`
	Labels           map[string]string          `json:"labels,omitempty"`
	Payload          map[string]any             `json:"payload,omitempty"`
	AutomationObject map[string]any             `json:"automationObject,omitempty"`
	AutomationLabels map[string]string          `json:"automationLabels,omitempty"`
	Names            map[string]string          `json:"names,omitempty"`
	Titles           map[string]string          `json:"titles,omitempty"`
	Summaries        map[string]string          `json:"summaries,omitempty"`
	Details          map[string][]ecDetailField `json:"details,omitempty"`
	TraceRuleIDs     []string                   `json:"traceRuleIds,omitempty"`
	TraceStepIDs     []string                   `json:"traceStepIds,omitempty"`
	TraceDeliveryIDs []string                   `json:"traceDeliveryIds,omitempty"`
	TraceInvocations []string                   `json:"traceInvocationIds,omitempty"`
}

type ecIncident struct {
	ID        string         `json:"id"`
	Seq       uint64         `json:"seq"`
	Status    string         `json:"status"`
	Severity  string         `json:"severity"`
	Title     string         `json:"title"`
	Summary   string         `json:"summary"`
	EventIDs  []string       `json:"eventIds,omitempty"`
	Version   uint64         `json:"version"`
	CreatedAt time.Time      `json:"createdAt"`
	UpdatedAt time.Time      `json:"updatedAt"`
	Details   map[string]any `json:"details,omitempty"`
}

type ecExecution struct {
	ID                    string     `json:"id"`
	Seq                   string     `json:"seq"`
	EventID               string     `json:"eventId"`
	StepKind              string     `json:"stepKind,omitempty"`
	AutomationRuleID      string     `json:"automationRuleId,omitempty"`
	AutomationStepID      string     `json:"automationStepId,omitempty"`
	AutomationRuleVersion string     `json:"automationRuleVersion,omitempty"`
	LocalActionID         string     `json:"localActionId,omitempty"`
	OperationID           string     `json:"operationId,omitempty"`
	ActionName            string     `json:"actionName,omitempty"`
	ModuleTargetID        string     `json:"moduleTargetId,omitempty"`
	ModuleTargetName      string     `json:"moduleTargetName,omitempty"`
	InvocationID          string     `json:"invocationId,omitempty"`
	DeliveryID            string     `json:"deliveryId,omitempty"`
	Status                string     `json:"status"`
	Code                  string     `json:"code,omitempty"`
	Attempt               uint32     `json:"attempt,omitempty"`
	HTTPStatus            *int       `json:"httpStatus,omitempty"`
	ExitCode              *int       `json:"exitCode,omitempty"`
	OutputSummary         string     `json:"outputSummary,omitempty"`
	OutputTruncated       bool       `json:"outputTruncated,omitempty"`
	RecordedAt            time.Time  `json:"recordedAt"`
	StartedAt             *time.Time `json:"startedAt,omitempty"`
	FinishedAt            *time.Time `json:"finishedAt,omitempty"`
	DurationMS            *int64     `json:"durationMs,omitempty"`
	Legacy                bool       `json:"legacy"`
}

type ecOutboxItem struct {
	ID               string    `json:"id"`
	EventID          string    `json:"eventId"`
	EventType        string    `json:"eventType"`
	AutomationRuleID string    `json:"automationRuleId,omitempty"`
	AutomationStepID string    `json:"automationStepId,omitempty"`
	StepKind         string    `json:"stepKind,omitempty"`
	LocalActionID    string    `json:"localActionId,omitempty"`
	OperationID      string    `json:"operationId,omitempty"`
	StepIndex        int       `json:"stepIndex"`
	StepCount        int       `json:"stepCount"`
	Attempt          uint32    `json:"attempt"`
	State            string    `json:"state"`
	Version          uint64    `json:"version"`
	LastErrorCode    string    `json:"lastErrorCode,omitempty"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
	ExpiresAt        time.Time `json:"expiresAt"`
}

type ecAuditRecord struct {
	Seq          string         `json:"seq"`
	ID           string         `json:"id"`
	CreatedAt    time.Time      `json:"createdAt"`
	UpdatedAt    time.Time      `json:"updatedAt"`
	Actor        string         `json:"actor"`
	IP           string         `json:"ip"`
	UserAgent    string         `json:"userAgent"`
	Action       string         `json:"action"`
	ActionKey    string         `json:"actionKey"`
	ResourceKey  string         `json:"resourceKey"`
	ResourceType string         `json:"resourceType"`
	Outcome      string         `json:"outcome"`
	Data         map[string]any `json:"data,omitempty"`
}

type ecStats struct {
	Accepted         uint64 `json:"accepted"`
	Rejected         uint64 `json:"rejected"`
	IntakeFull       uint64 `json:"intakeFull"`
	StoredEvents     uint64 `json:"storedEvents"`
	ProcessingErrors uint64 `json:"processingErrors"`
}

type ecMigrationJob struct {
	Seq        string    `json:"seq"`
	ID         string    `json:"id"`
	State      string    `json:"state"`
	SourceMode string    `json:"sourceMode"`
	TargetMode string    `json:"targetMode"`
	TargetPath string    `json:"targetPath,omitempty"`
	Strategy   string    `json:"strategy"`
	StartedAt  time.Time `json:"startedAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
	Error      string    `json:"error,omitempty"`
}

type ecCleanupJob struct {
	ID      string `json:"id"`
	State   string `json:"state"`
	Total   int    `json:"total"`
	Deleted int    `json:"deleted"`
	Skipped int    `json:"skipped"`
	Failed  int    `json:"failed"`
}

type ecActionInstance struct {
	ID        string                         `json:"id"`
	Version   uint64                         `json:"version"`
	TypeID    string                         `json:"typeId"`
	Name      string                         `json:"name"`
	Enabled   bool                           `json:"enabled"`
	EventType string                         `json:"eventType,omitempty"`
	Config    map[string]any                 `json:"config"`
	Secrets   map[string]ecActionSecretState `json:"secrets,omitempty"`
	CreatedAt time.Time                      `json:"createdAt"`
	UpdatedAt time.Time                      `json:"updatedAt"`
}

type ecActionSecretState struct {
	Version   uint32    `json:"version"`
	RotatedAt time.Time `json:"rotatedAt"`
}

type ecLocalActionsState struct {
	Version      int                          `json:"version"`
	Instances    []ecActionInstance           `json:"instances,omitempty"`
	SecretValues map[string]map[string]string `json:"secretValues,omitempty"`
}

type ecGatewayConn struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	SenderName   string         `json:"senderName,omitempty"`
	Enabled      bool           `json:"enabled"`
	URL          string         `json:"url"`
	Username     string         `json:"username"`
	Password     string         `json:"password,omitempty"`
	ReceiverID   string         `json:"receiverId,omitempty"`
	Version      uint64         `json:"version"`
	CreatedAt    time.Time      `json:"createdAt"`
	UpdatedAt    time.Time      `json:"updatedAt"`
	Capabilities map[string]any `json:"capabilities,omitempty"`
}

type ecState struct {
	ConVer              int                        `json:"ConVer"`
	Master              ecMasterConfig             `json:"Master"`
	Storage             ecStorageConfig            `json:"Storage"`
	Retention           ecRetentionConfig          `json:"Retention"`
	Processors          map[string]ecProcessor     `json:"Processors"`
	Detectors           map[string]json.RawMessage `json:"Detectors"`
	AutomationRules     []ecAutomationRule         `json:"AutomationRules"`
	IncludeDataInBackup bool                       `json:"IncludeDataInBackup"`
	Onboarding          ecOnboardingState          `json:"Onboarding"`
	LocalActions        ecLocalActionsState        `json:"LocalActions"`
	InstanceName        string                     `json:"InstanceName,omitempty"`
	MaxStorageBytes     int64                      `json:"MaxStorageBytes,omitempty"`
	MaxMemoryBytes      int64                      `json:"MaxMemoryBytes,omitempty"`
	Events              []ecEvent                  `json:"Events,omitempty"`
	Incidents           []ecIncident               `json:"Incidents,omitempty"`
	Executions          []ecExecution              `json:"Executions,omitempty"`
	Outbox              []ecOutboxItem             `json:"Outbox,omitempty"`
	AuditRecords        []ecAuditRecord            `json:"AuditRecords,omitempty"`
	Stats               ecStats                    `json:"Stats,omitempty"`
	Prefix              string                     `json:"Prefix,omitempty"`
	DeliveryPrefix      string                     `json:"DeliveryPrefix,omitempty"`
	Generation          string                     `json:"Generation,omitempty"`
	EventSeq            uint64                     `json:"EventSeq,omitempty"`
	StoreSeq            uint64                     `json:"StoreSeq,omitempty"`
	JobSeq              uint64                     `json:"JobSeq,omitempty"`
	DeliverySeq         uint64                     `json:"DeliverySeq,omitempty"`
	Jobs                []ecMigrationJob           `json:"Jobs,omitempty"`
	CleanupJobs         map[string]*ecCleanupJob   `json:"CleanupJobs,omitempty"`
	GatewayConnections  []ecGatewayConn            `json:"GatewayConnections,omitempty"`
	ReceiverSourceID    string                     `json:"ReceiverSourceID,omitempty"`
	GatewayReceipts     map[string]map[string]any  `json:"GatewayReceipts,omitempty"`
}

type ecEventSpec struct {
	Type                 string                    `json:"type"`
	Source               string                    `json:"source"`
	SchemaVersion        int                       `json:"schemaVersion"`
	Class                string                    `json:"class"`
	DefaultSeverity      string                    `json:"defaultSeverity"`
	NameKey              string                    `json:"nameKey"`
	DescriptionKey       string                    `json:"descriptionKey"`
	Names                map[string]string         `json:"names"`
	Descriptions         map[string]string         `json:"descriptions"`
	ExamplePayloads      map[string]map[string]any `json:"examplePayloads"`
	Variables            []ecSpecVariable          `json:"variables"`
	AutomationCounts     []map[string]any          `json:"automationCounts"`
	AutomationObjectKind string                    `json:"automationObjectKind"`
}

type ecSpecVariable struct {
	Name          string                    `json:"name"`
	Type          string                    `json:"type"`
	Required      bool                      `json:"required"`
	Nullable      bool                      `json:"nullable"`
	MaxLength     int                       `json:"maxLength"`
	Unit          string                    `json:"unit"`
	Documentation map[string]map[string]any `json:"documentation"`
}

type ecCatalogEvent struct {
	EventType     string            `json:"eventType"`
	SchemaVersion int               `json:"schemaVersion"`
	Names         map[string]string `json:"names"`
	Variables     []map[string]any  `json:"variables"`
	Coverage      []struct {
		SampleID        string   `json:"sampleId"`
		ArrayPaths      []string `json:"arrayPaths"`
		EmptyArrayPaths []string `json:"emptyArrayPaths"`
		NullPaths       []string `json:"nullPaths"`
	} `json:"coverage"`
}

type ecTypeDef struct {
	ID             string         `json:"id"`
	NameKey        string         `json:"nameKey"`
	DescriptionKey string         `json:"descriptionKey"`
	Capabilities   []string       `json:"capabilities"`
	ConfigSchema   map[string]any `json:"configSchema"`
	SecretSchema   map[string]any `json:"secretSchema"`
	InputSchema    map[string]any `json:"inputSchema"`
	OutputSchema   map[string]any `json:"outputSchema"`
	Risk           string         `json:"risk"`
	Permissions    []string       `json:"permissions"`
	Confirmation   map[string]any `json:"confirmation"`
	Timeout        int64          `json:"timeout"`
	Idempotency    string         `json:"idempotency"`
	UseContexts    []string       `json:"useContexts"`
}

type ecDraftTicket struct {
	Token        string
	Expires      time.Time
	State        string
	ErrorCode    string
	InvocationID string
	Resource     map[string]any
	TypeID       string
	Config       map[string]any
	Secrets      map[string]string
	Event        map[string]any
	SampleID     string
	EventType    string
	InstanceID   string
}

type ecPreviewTicket struct {
	Token        string
	Expires      time.Time
	Event        map[string]any
	EventType    string
	Previews     []ecPreparedPreview
	Destinations []ecDestination
	Consumed     bool
}

type ecDestination struct {
	ChannelID     string `json:"channelId"`
	RecipientKey  string `json:"recipientKey,omitempty"`
	Locale        string `json:"locale,omitempty"`
	FailurePolicy string `json:"failurePolicy,omitempty"`
}

type ecPreparedPreview struct {
	ChannelID    string            `json:"channelId"`
	RecipientKey string            `json:"recipientKey"`
	Format       string            `json:"format"`
	ContentType  string            `json:"contentType"`
	Fields       map[string]string `json:"fields"`
}

type ecOutboxPreview struct {
	Token      string
	Expires    time.Time
	IntentID   string
	Version    uint64
	Resolution string
}

type ecStoragePreview struct {
	Token       string
	Expires     time.Time
	SourceMode  string
	TargetMode  string
	TargetPath  string
	Fingerprint string
}

type ecCleanupPreview struct {
	ID       string
	Expires  time.Time
	EventIDs []string
	Types    []string
}

type ecManager struct {
	mu      sync.Mutex
	dataDir string
	path    string
	mc      *mcManager
	state   ecState

	specsRaw         []byte
	detectorsRaw     []byte
	actionsTypesRaw  []byte
	catalogRaw       []byte
	moduleDefsRaw    []byte
	moduleTargetsRaw []byte
	specs            []ecEventSpec
	specsByType      map[string]*ecEventSpec
	actionTypes      []ecTypeDef
	actionTypesByID  map[string]*ecTypeDef
	catalogEvents    map[string]*ecCatalogEvent
	commonVariables  map[string]map[string]any
	commonRequired   map[string]bool
	sampleIDs        map[string]map[string]bool

	previews        map[string]*ecPreviewTicket
	draftTickets    map[string]*ecDraftTicket
	outboxPreviews  map[string]*ecOutboxPreview
	storagePreviews map[string]*ecStoragePreview
	cleanupPreviews map[string]*ecCleanupPreview
}

func newECManager(dataDir string, mc *mcManager) *ecManager {
	ec := &ecManager{
		dataDir:         dataDir,
		path:            filepath.Join(dataDir, "lucky_eventcenter.lkcf"),
		mc:              mc,
		specsByType:     map[string]*ecEventSpec{},
		actionTypesByID: map[string]*ecTypeDef{},
		catalogEvents:   map[string]*ecCatalogEvent{},
		commonVariables: map[string]map[string]any{},
		commonRequired:  map[string]bool{},
		sampleIDs:       map[string]map[string]bool{},
		previews:        map[string]*ecPreviewTicket{},
		draftTickets:    map[string]*ecDraftTicket{},
		outboxPreviews:  map[string]*ecOutboxPreview{},
		storagePreviews: map[string]*ecStoragePreview{},
		cleanupPreviews: map[string]*ecCleanupPreview{},
	}
	ec.loadFixtures()
	ec.load()
	if _, err := os.Stat(ec.path); os.IsNotExist(err) && ec.dataDir != "" {
		ec.mu.Lock()
		ec.persistLocked()
		ec.mu.Unlock()
	}
	return ec
}

func (ec *ecManager) loadFixtures() {
	if b, err := embeddedData.ReadFile("data/eventcenter_event_specs.json"); err == nil {
		ec.specsRaw = b
		var wrap struct {
			List []ecEventSpec `json:"list"`
		}
		if json.Unmarshal(b, &wrap) == nil {
			for i := range wrap.List {
				sp := wrap.List[i]
				ec.specs = append(ec.specs, sp)
			}
			for i := range ec.specs {
				ec.specsByType[ec.specs[i].Type] = &ec.specs[i]
			}
		}
	}
	if b, err := embeddedData.ReadFile("data/eventcenter_detector_specs.json"); err == nil {
		ec.detectorsRaw = b
	}
	if b, err := embeddedData.ReadFile("data/eventcenter_actions_types.json"); err == nil {
		ec.actionsTypesRaw = b
		var wrap struct {
			List []ecTypeDef `json:"list"`
		}
		if json.Unmarshal(b, &wrap) == nil {
			ec.actionTypes = wrap.List
			for i := range ec.actionTypes {
				td := ec.actionTypes[i]
				ec.actionTypesByID[td.ID] = &td
			}
		}
	}
	if b, err := embeddedData.ReadFile("data/eventcenter_action_editor_catalog.json"); err == nil {
		ec.catalogRaw = b
		var cat struct {
			CommonVariables []map[string]any `json:"commonVariables"`
			Events          []ecCatalogEvent `json:"events"`
		}
		if json.Unmarshal(b, &cat) == nil {
			for _, cv := range cat.CommonVariables {
				name, _ := cv["name"].(string)
				if name != "" {
					ec.commonVariables[name] = cv
					if req, _ := cv["required"].(bool); req {
						ec.commonRequired[name] = true
					}
				}
			}
			for i := range cat.Events {
				ce := cat.Events[i]
				ec.catalogEvents[ce.EventType] = &ce
				ids := map[string]bool{}
				for _, cov := range ce.Coverage {
					if cov.SampleID != "" {
						ids[cov.SampleID] = true
					}
				}
				ec.sampleIDs[ce.EventType] = ids
			}
		}
	}
	if b, err := embeddedData.ReadFile("data/eventcenter_module_actions_definitions.json"); err == nil {
		ec.moduleDefsRaw = b
	}
	if b, err := embeddedData.ReadFile("data/eventcenter_module_actions_module_targets.json"); err == nil {
		ec.moduleTargetsRaw = b
	}
}

func (ec *ecManager) freshState() ecState {
	procs := map[string]ecProcessor{}
	for _, sp := range ec.specs {
		mode := "disabled"
		if sp.Type == "ingress.safe_entry_probe" {
			mode = "record"
		}
		procs[sp.Type] = ecProcessor{EventType: sp.Type, Mode: mode}
	}
	if len(procs) == 0 {
		procs["ingress.safe_entry_probe"] = ecProcessor{EventType: "ingress.safe_entry_probe", Mode: "record"}
	}
	return ecState{
		ConVer:  ecConVer,
		Master:  ecMasterConfig{Enabled: false, IntakeCapacity: 256, ShutdownTimeout: 10000000000},
		Storage: ecStorageConfig{Mode: "memory", MaxBytes: 4194304, MemoryBytes: 4194304},
		Retention: ecRetentionConfig{
			Events:               ecRetentionBucket{MaxCount: 10000, MaxAge: 2592000000000000},
			Incidents:            ecRetentionBucket{MaxCount: 2000, MaxAge: 7776000000000000},
			MaxEventLogicalBytes: 67108864, MaxIncidentLogicalBytes: 16777216,
		},
		Processors:          procs,
		Detectors:           map[string]json.RawMessage{},
		AutomationRules:     []ecAutomationRule{},
		IncludeDataInBackup: true,
		LocalActions:        ecLocalActionsState{Version: 1, Instances: []ecActionInstance{}, SecretValues: map[string]map[string]string{}},
		MaxStorageBytes:     4194304,
		MaxMemoryBytes:      4194304,
		Events:              []ecEvent{},
		Incidents:           []ecIncident{},
		Executions:          []ecExecution{},
		Outbox:              []ecOutboxItem{},
		AuditRecords:        []ecAuditRecord{},
		Prefix:              randomHex(8),
		DeliveryPrefix:      randomHex(8),
		Generation:          ecNewGeneration(),
		Jobs:                []ecMigrationJob{},
		CleanupJobs:         map[string]*ecCleanupJob{},
		GatewayConnections:  []ecGatewayConn{},
		ReceiverSourceID:    "eventsource_" + randomHex(8),
		GatewayReceipts:     map[string]map[string]any{},
	}
}

func ecNewGeneration() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	return strings.TrimRight(base32.StdEncoding.EncodeToString(raw), "=")
}

func (ec *ecManager) load() {
	st := ec.freshState()
	if b, err := os.ReadFile(ec.path); err == nil && len(b) > 0 {
		if plain, err := decodeLKCF(b); err == nil && len(plain) > 0 {
			var loaded ecState
			if json.Unmarshal(plain, &loaded) == nil {
				// preserve defaults for omitted fields
				if loaded.Master.IntakeCapacity == 0 {
					loaded.Master.IntakeCapacity = 256
				}
				if loaded.Master.ShutdownTimeout == 0 {
					loaded.Master.ShutdownTimeout = 10000000000
				}
				if loaded.Storage.Mode == "" {
					loaded.Storage.Mode = "memory"
				}
				if loaded.Storage.MaxBytes == 0 {
					loaded.Storage.MaxBytes = 4194304
				}
				if loaded.Storage.MemoryBytes == 0 {
					loaded.Storage.MemoryBytes = 4194304
				}
				if loaded.Retention.Events.MaxCount == 0 {
					loaded.Retention.Events.MaxCount = 10000
				}
				if loaded.Retention.Events.MaxAge == 0 {
					loaded.Retention.Events.MaxAge = 2592000000000000
				}
				if loaded.Retention.Incidents.MaxCount == 0 {
					loaded.Retention.Incidents.MaxCount = 2000
				}
				if loaded.Retention.Incidents.MaxAge == 0 {
					loaded.Retention.Incidents.MaxAge = 7776000000000000
				}
				if loaded.Retention.MaxEventLogicalBytes == 0 {
					loaded.Retention.MaxEventLogicalBytes = 67108864
				}
				if loaded.Retention.MaxIncidentLogicalBytes == 0 {
					loaded.Retention.MaxIncidentLogicalBytes = 16777216
				}
				if loaded.MaxStorageBytes == 0 {
					loaded.MaxStorageBytes = 4194304
				}
				if loaded.MaxMemoryBytes == 0 {
					loaded.MaxMemoryBytes = 4194304
				}
				if loaded.Processors == nil {
					loaded.Processors = map[string]ecProcessor{}
				}
				for _, sp := range ec.specs {
					if _, ok := loaded.Processors[sp.Type]; !ok {
						loaded.Processors[sp.Type] = ecProcessor{EventType: sp.Type, Mode: "disabled"}
					}
				}
				if loaded.Prefix == "" {
					loaded.Prefix = randomHex(8)
				}
				if loaded.DeliveryPrefix == "" {
					loaded.DeliveryPrefix = randomHex(8)
				}
				if loaded.Generation == "" {
					loaded.Generation = ecNewGeneration()
				}
				if loaded.ReceiverSourceID == "" {
					loaded.ReceiverSourceID = "eventsource_" + randomHex(8)
				}
				if loaded.LocalActions.SecretValues == nil {
					loaded.LocalActions.SecretValues = map[string]map[string]string{}
				}
				if loaded.CleanupJobs == nil {
					loaded.CleanupJobs = map[string]*ecCleanupJob{}
				}
				if loaded.GatewayReceipts == nil {
					loaded.GatewayReceipts = map[string]map[string]any{}
				}
				if loaded.Events == nil {
					loaded.Events = []ecEvent{}
				}
				if loaded.Incidents == nil {
					loaded.Incidents = []ecIncident{}
				}
				if loaded.Executions == nil {
					loaded.Executions = []ecExecution{}
				}
				if loaded.Outbox == nil {
					loaded.Outbox = []ecOutboxItem{}
				}
				if loaded.AuditRecords == nil {
					loaded.AuditRecords = []ecAuditRecord{}
				}
				if loaded.AutomationRules == nil {
					loaded.AutomationRules = []ecAutomationRule{}
				}
				if loaded.Jobs == nil {
					loaded.Jobs = []ecMigrationJob{}
				}
				if loaded.GatewayConnections == nil {
					loaded.GatewayConnections = []ecGatewayConn{}
				}
				st = loaded
			}
		}
	}
	ec.state = st
	if ec.state.Storage.Mode == "persistent" {
		_ = os.MkdirAll(filepath.Join(ec.dataDir, "eventcenter"), 0o755)
	}
}

func (ec *ecManager) saveLocked() error {
	b, err := json.Marshal(&ec.state)
	if err != nil {
		return err
	}
	enc, err := encodeLKCF(b)
	if err != nil {
		return err
	}
	tmp := ec.path + ".tmp"
	if err := os.WriteFile(tmp, enc, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, ec.path)
}

func (ec *ecManager) persistLocked() {
	_ = ec.saveLocked()
	ec.ecWritePersistentSnapshotLocked()
}

func (ec *ecManager) ecWritePersistentSnapshotLocked() {
	if ec.state.Storage.Mode != "persistent" || ec.dataDir == "" {
		return
	}
	dir := filepath.Join(ec.dataDir, "eventcenter")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	healthCount := len(ec.state.AuditRecords) + len(ec.state.Executions)
	evBytes := ec.ecEventLogicalBytesLocked()
	incBytes := ec.ecIncidentLogicalBytesLocked()
	snap := map[string]any{
		"updatedAt":  time.Now().UTC().Format(time.RFC3339Nano),
		"eventCount": len(ec.state.Events), "pendingEventCount": ec.ecPendingEventCountLocked(),
		"incidentCount": len(ec.state.Incidents), "healthCount": healthCount,
		"logicalBytes":      int64(482) + evBytes + incBytes + int64(healthCount)*256,
		"eventLogicalBytes": evBytes, "incidentLogicalBytes": incBytes,
	}
	b, err := json.Marshal(snap)
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(dir, "store.json"), b, 0o644)
}

func ecErrResp(code string, ret int, msg string, args map[string]any) map[string]any {
	if args == nil {
		args = map[string]any{}
	}
	if msg == "" {
		msg = ecErrorMessage(code)
	}
	return map[string]any{
		"args":       args,
		"code":       code,
		"messageKey": "eventcenter.errors." + code,
		"msg":        msg,
		"ret":        ret,
		"traceId":    randomHex(16),
	}
}

func ecErrorMessage(code string) string {
	switch code {
	case "invalid_config":
		return "渠道配置无效，请检查连接地址、认证信息和其他配置项。"
	case "invalid_request":
		return "部分输入或选择无效，请检查后重试。"
	case "invalid_query":
		return "部分输入或选择无效，请检查后重试。"
	case "invalid_processor":
		return "事件订阅配置无效，请检查后重试。"
	case "invalid_automation_rule":
		return "自动化规则的配置无效，请检查触发条件和执行步骤。"
	case "automation_rule_version_conflict", "automation_rule_not_found", "delete_automation_rule_failed", "invalid_automation_step":
		return "操作失败，请检查配置后重试。"
	case "action_draft_invalid":
		return "草稿配置无效或原操作已变化，请检查地址、脚本、变量、凭据和字段限制。"
	case "action_instance_not_found":
		return "找不到此操作。"
	case "action_version_conflict":
		return "操作或规则引用已变化，请刷新后重试。"
	case "action_instance_referenced":
		return "仍有规则引用此操作，请先解除引用。"
	case "action_sample_invalid":
		return "测试数据与所选事件不匹配，请检查字段类型、必填值和时间，或恢复自动测试数据。"
	case "action_test_confirmation_required":
		return "请确认本次草稿将真实执行。"
	case "action_draft_expired":
		return "草稿预览已过期、原操作已变化或结果已清理，请更新预览。查询不到结果不代表操作没有执行。"
	case "invalid_preview_token", "action_intent_preview_invalid":
		return "预览不存在、已过期或与当前数据不一致，请重新生成预览。"
	case "action_intent_conflict":
		return "数据已被其他操作更新，请刷新后重试。"
	case "preview_test_event_failed", "delivery_push_prepare_failed", "delivery_push_unavailable", "gateway_connection_failed":
		return "操作失败，请检查配置后重试。"
	case "migration_preview_failed":
		return "无法生成存储迁移预览，请检查设置。"
	case "storage_capacity_failed":
		return "操作失败，请检查配置后重试。"
	case "confirmation_required":
		return "请先确认本次操作再继续。"
	case "invalid_event_id":
		return "部分输入或选择无效，请检查后重试。"
	case "invalid_event":
		return "事件数据无效，请检查后重试。"
	case "invalid_incident_id":
		return "部分输入或选择无效，请检查后重试。"
	case "invalid_batch_size":
		return "部分输入或选择无效，请检查后重试。"
	case "invalid_job_id":
		return "部分输入或选择无效，请检查后重试。"
	case "event_cleanup_preview_expired", "event_cleanup_not_started", "cleanup_failed":
		return "操作失败，请检查配置后重试。"
	case "runtime_storage_reset_failed":
		return "可靠运行数据未能清空并重新同步。"
	case "gateway_connection_invalid":
		return "操作失败，请检查配置后重试。"
	case "automation_delivery_destination_invalid":
		return "第 1 步的通知渠道或接收对象无效。请刷新渠道列表并重新选择。"
	}
	return "操作失败，请检查配置后重试。"
}

func ecSeverityRank(s string) int {
	switch s {
	case "info":
		return 0
	case "warning":
		return 1
	case "error":
		return 2
	case "critical":
		return 3
	}
	return -1
}

func ecValidSeverity(s string) bool { return ecSeverityRank(s) >= 0 }

func ecContains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func ecUniqueAppend(list []string, v string) []string {
	if v == "" || ecContains(list, v) {
		return list
	}
	return append(list, v)
}

func ecSHA256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func ecTimePtr(t time.Time) *time.Time { return &t }

func ecParseJSONObject(raw json.RawMessage) (map[string]any, error) {
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

func ecNumberToInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		return int64(x), true
	case int:
		return int64(x), true
	case int64:
		return x, true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case uint64:
		return int64(x), true
	}
	return 0, false
}

func ecStringSlice(v any) ([]string, bool) {
	if v == nil {
		return nil, true
	}
	arr, ok := v.([]any)
	if !ok {
		if s, ok := v.([]string); ok {
			return s, true
		}
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		s, ok := it.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func ecMapStringAny(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func ecJSONCloneMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func ecCopyStringMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (ec *ecManager) sortSpecsIfNeeded() {
	sort.Slice(ec.specs, func(i, j int) bool { return ec.specs[i].Type < ec.specs[j].Type })
}

var ecErrNotFound = errors.New("not found")

func ecFormatInt(n int64) string { return strconv.FormatInt(n, 10) }

func ecJoinURL(base, suffix string) string {
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(suffix, "/")
}

func ecNowUTC() time.Time { return time.Now().UTC() }

func ecFormatCST(t time.Time) string { return t.In(ecCST).Format(time.RFC3339Nano) }

func ecMarshalNoEscape(v any) []byte {
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return []byte(strings.TrimSpace(buf.String()))
}

func ecExecutionToDTO(ex ecExecution) map[string]any {
	out := map[string]any{
		"id":         ex.ID,
		"seq":        ex.Seq,
		"eventId":    ex.EventID,
		"status":     ex.Status,
		"attempt":    ex.Attempt,
		"recordedAt": ex.RecordedAt,
		"legacy":     ex.Legacy,
	}
	if ex.StepKind != "" {
		out["stepKind"] = ex.StepKind
	}
	if ex.AutomationRuleID != "" {
		out["automationRuleId"] = ex.AutomationRuleID
	}
	if ex.AutomationStepID != "" {
		out["automationStepId"] = ex.AutomationStepID
	}
	if ex.AutomationRuleVersion != "" {
		out["automationRuleVersion"] = ex.AutomationRuleVersion
	}
	if ex.LocalActionID != "" {
		out["localActionId"] = ex.LocalActionID
	}
	if ex.OperationID != "" {
		out["operationId"] = ex.OperationID
	}
	if ex.ActionName != "" {
		out["actionName"] = ex.ActionName
	}
	if ex.ModuleTargetID != "" {
		out["moduleTargetId"] = ex.ModuleTargetID
	}
	if ex.ModuleTargetName != "" {
		out["moduleTargetName"] = ex.ModuleTargetName
	}
	if ex.InvocationID != "" {
		out["invocationId"] = ex.InvocationID
	}
	if ex.DeliveryID != "" {
		out["deliveryId"] = ex.DeliveryID
	}
	if ex.Code != "" {
		out["code"] = ex.Code
	}
	if ex.HTTPStatus != nil {
		out["httpStatus"] = *ex.HTTPStatus
	}
	if ex.ExitCode != nil {
		out["exitCode"] = *ex.ExitCode
	}
	if ex.OutputSummary != "" {
		out["outputSummary"] = ex.OutputSummary
	}
	if ex.OutputTruncated {
		out["outputTruncated"] = true
	}
	if ex.StartedAt != nil {
		out["startedAt"] = *ex.StartedAt
	}
	if ex.FinishedAt != nil {
		out["finishedAt"] = *ex.FinishedAt
	}
	if ex.DurationMS != nil {
		out["durationMs"] = *ex.DurationMS
	}
	return out
}

func ecOutboxToDTO(it ecOutboxItem) map[string]any {
	out := map[string]any{
		"id":        it.ID,
		"eventId":   it.EventID,
		"eventType": it.EventType,
		"stepIndex": it.StepIndex,
		"stepCount": it.StepCount,
		"attempt":   it.Attempt,
		"state":     it.State,
		"version":   it.Version,
		"createdAt": it.CreatedAt,
		"updatedAt": it.UpdatedAt,
		"expiresAt": it.ExpiresAt,
	}
	if it.AutomationRuleID != "" {
		out["automationRuleId"] = it.AutomationRuleID
	}
	if it.AutomationStepID != "" {
		out["automationStepId"] = it.AutomationStepID
	}
	if it.StepKind != "" {
		out["stepKind"] = it.StepKind
	}
	if it.LocalActionID != "" {
		out["localActionId"] = it.LocalActionID
	}
	if it.OperationID != "" {
		out["operationId"] = it.OperationID
	}
	if it.LastErrorCode != "" {
		out["lastErrorCode"] = it.LastErrorCode
	}
	return out
}

func ecStatsMapFromOutbox(items []ecOutboxItem) map[string]any {
	m := map[string]uint64{}
	for _, it := range items {
		switch it.State {
		case "pending":
			m["pending"]++
		case "retry_wait", "retryWait":
			m["retryWait"]++
		case "processing":
			m["processing"]++
		case "blocked":
			m["blocked"]++
		case "abandoned":
			m["abandoned"]++
		}
	}
	return map[string]any{
		"pending":    m["pending"],
		"retryWait":  m["retryWait"],
		"processing": m["processing"],
		"blocked":    m["blocked"],
		"abandoned":  m["abandoned"],
	}
}

func ecIsTruthy(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

func ecString(v any) string {
	s, _ := v.(string)
	return s
}

func ecInt(v any, def int) int {
	if n, ok := ecNumberToInt64(v); ok {
		return int(n)
	}
	return def
}

func ecAtou64(s string) (uint64, error) {
	return strconv.ParseUint(strings.TrimSpace(s), 10, 64)
}

func ecTrimToRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) > max {
		return string(r[:max])
	}
	return s
}

func ecFileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

var _ = fmt.Sprintf

func ecSortedUniqueStrings(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	uniq := out[:0]
	for _, v := range out {
		if v == "" {
			continue
		}
		if len(uniq) == 0 || uniq[len(uniq)-1] != v {
			uniq = append(uniq, v)
		}
	}
	return uniq
}

func ecMapNumberInt64Default(m map[string]any, key string) int64 {
	if v, ok := ecMapNumberInt64(m, key); ok {
		return v
	}
	if f, ok := m[key].(float64); ok {
		return int64(f)
	}
	return 0
}
