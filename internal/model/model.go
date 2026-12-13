package model

import "time"

// Version is the single source of truth for the VPSGuard release version.
const Version = "0.7.1"

// ScanSwarm is a Hub-synthesized cross-source event, never an agent rule.
const ScanSwarm = "SCAN_SWARM"

type LogLevel string

const (
	LogSecurity LogLevel = "security"
	LogNormal   LogLevel = "normal"
)

type Severity string

const (
	P0 Severity = "P0"
	P1 Severity = "P1"
	P2 Severity = "P2"
)

// IsBlockedHTTPStatus reports whether an HTTP status counts as blocked scan evidence.
func IsBlockedHTTPStatus(status int) bool {
	switch status {
	case 400, 403, 404, 405, 410, 429, 444, 451:
		return true
	default:
		return false
	}
}

const StaticQuarantine = "STATIC_QUARANTINE"

type EventEvidence struct {
	ObservationID    string    `json:"observation_id,omitempty"`
	RecordID         string    `json:"record_id,omitempty"`
	Result           string    `json:"result,omitempty"`
	Count            int       `json:"count,omitempty"`
	Method           string    `json:"method,omitempty"`
	Path             string    `json:"path,omitempty"`
	Status           int       `json:"status,omitempty"`
	Bytes            int       `json:"bytes,omitempty"`
	Action           string    `json:"action,omitempty"`             // "banned" | "dry_run" | "protected" | "alert_only"
	DeployVerified   bool      `json:"deploy_verified,omitempty"`    // file is git-tracked, HEAD-clean, and non-web-owned
	FileOwner        string    `json:"file_owner,omitempty"`         // OS owner username or numeric UID
	GitCommit        string    `json:"git_commit,omitempty"`         // short HEAD commit hash when DeployVerified
	UniformFallback  bool      `json:"uniform_fallback,omitempty"`   // >=3 distinct probed paths returned identical 2xx/3xx (status, bytes)
	BanFuseUntil     time.Time `json:"ban_fuse_until,omitzero"`      // BAN_FUSE transition's configured window bound
	BanFuseSkippedAt time.Time `json:"ban_fuse_skipped_at,omitzero"` // SQLI/RCE ban attempt skipped by the fuse
}

// ScanSwarmSummary is the in-memory detail of a Hub-generated scan digest.
type ScanSwarmSummary struct {
	BlockedAndBanned  bool
	BlockedDuringFuse bool
	Window            time.Duration
	SourceCount       int
	NodeCount         int
	Rules             []string
	Statuses          []string
	Paths             []string
	PathCount         int
}

type Event struct {
	ID        string            `json:"id,omitempty"`
	At        time.Time         `json:"at"`
	Rule      string            `json:"rule"`
	Severity  Severity          `json:"severity"`
	TargetIP  string            `json:"target_ip,omitempty"`
	TargetGeo string            `json:"-"` // Hub-resolved region/ISP display label for outbound notifications; never accepted from agent JSON
	Message   string            `json:"message"`
	NodeID    string            `json:"node_id,omitempty"`
	Ban       *Ban              `json:"ban,omitempty"`
	Evidence  *EventEvidence    `json:"evidence,omitempty"`
	Swarm     *ScanSwarmSummary `json:"-"` // Hub notification detail, never accepted from agent JSON
}

// HasConfirmedHTTPBlock reports the response codes eligible for SQLI/RCE suppression.
func (ev Event) HasConfirmedHTTPBlock() bool {
	return ev.Evidence != nil && (ev.Evidence.Status == 403 || ev.Evidence.Status == 444)
}

// WithoutBanFuseEvidence keeps the event compatible with the legacy wire schema.
func (ev Event) WithoutBanFuseEvidence() Event {
	if ev.Evidence == nil || (ev.Evidence.BanFuseUntil.IsZero() && ev.Evidence.BanFuseSkippedAt.IsZero()) {
		return ev
	}
	evidence := *ev.Evidence
	evidence.BanFuseUntil, evidence.BanFuseSkippedAt = time.Time{}, time.Time{}
	ev.Evidence = nil
	if evidence != (EventEvidence{}) {
		ev.Evidence = &evidence
	}
	return ev
}

type Ban struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	Rule      string    `json:"rule"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	Permanent bool      `json:"permanent,omitempty"`
	Backend   string    `json:"backend"`
	DryRun    bool      `json:"dry_run"`
}

type Heartbeat struct {
	NodeID           string `json:"node_id"`
	Alias            string `json:"alias"`
	Group            string `json:"group,omitempty"`
	Bans             []Ban  `json:"bans"`
	DryRun           *bool  `json:"dry_run,omitempty"`
	SupportsCommands bool   `json:"supports_commands,omitempty"`
	AllowlistVersion string `json:"allowlist_version,omitempty"`
}

type NodeCommand struct {
	ID          string    `json:"id"`
	NodeID      string    `json:"node_id"`
	Action      string    `json:"action"` // "ban" | "unban"
	TargetIP    string    `json:"target_ip"`
	TTL         string    `json:"ttl,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	RequestedBy string    `json:"requested_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Status      string    `json:"status"` // "pending" | "applied" | "dry_run" | "failed" | "expired"
	Message     string    `json:"message,omitempty"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
}

type HeartbeatResponse struct {
	Commands         []NodeCommand `json:"commands,omitempty"`
	Allowlist        []string      `json:"allowlist,omitempty"`
	AllowlistVersion string        `json:"allowlist_version,omitempty"`
	SyncAllowlist    bool          `json:"sync_allowlist,omitempty"`
}

// BanFuseEvidenceHeader is sent on successful heartbeats by Hubs that accept fuse evidence.
const BanFuseEvidenceHeader = "VPSGuard-Ban-Fuse-Evidence"

type CommandAck struct {
	NodeID    string `json:"node_id"`
	CommandID string `json:"command_id"`
	Status    string `json:"status"` // "applied" | "dry_run" | "failed"
	Message   string `json:"message,omitempty"`
	Bans      []Ban  `json:"bans,omitempty"`
}

type EventBatch struct {
	NodeID string  `json:"node_id"`
	Events []Event `json:"events"`
}
