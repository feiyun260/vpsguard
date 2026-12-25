package model

import (
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Version is the single source of truth for the VPSGuard release version.
const Version = "0.7.2"

var protectedReservedPrefixes = [...]netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// IsProtectedIP is the single source of truth across firewall and Hub for
// non-routable / reserved addresses that must never be banned.
func IsProtectedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return true
	}
	for _, p := range protectedReservedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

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

// HasConfirmedHTTPBlock reports the response evidence eligible for SQLI/RCE suppression.
// HTTP 403 and 444 are accepted directly; HTTP 400 is accepted only for strict, small-body
// (1..1024B) GET single-decoded root-escaping path-traversal RCE requests ending in etc/passwd or etc/shadow.
func (ev Event) HasConfirmedHTTPBlock() bool {
	if ev.Evidence == nil {
		return false
	}
	if ev.Evidence.Status == 403 || ev.Evidence.Status == 444 {
		return true
	}
	return isConfirmedRootTraversal400(ev)
}

const maxConfirmedTraversal400Bytes = 1024

func isConfirmedRootTraversal400(ev Event) bool {
	if ev.Rule != "RCE" || ev.Evidence == nil || ev.Evidence.Status != 400 {
		return false
	}
	if ev.Evidence.Method != "GET" {
		return false
	}
	if ev.Evidence.Bytes <= 0 || ev.Evidence.Bytes > maxConfirmedTraversal400Bytes {
		return false
	}
	raw := ev.Evidence.Path
	if !strings.HasPrefix(raw, "/") || strings.ContainsAny(raw, "?#\\") || strings.HasSuffix(raw, "...") {
		return false
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || !strings.HasPrefix(decoded, "/") || strings.ContainsAny(decoded, "?#\\\x00%") || strings.HasSuffix(decoded, "...") {
		return false
	}
	// Enforce strict 3-phase path shape: /(<safe_prefix>/)*(../)+etc/(passwd|shadow)
	// with dotDotCount > prefixCount (strictly escaping web root on a single URL decode,
	// no empty/dot/interleaved segments, and exact lowercase terminal target).
	segs := strings.Split(decoded[1:], "/")
	if len(segs) < 3 {
		return false
	}
	prefixCount := 0
	dotDotCount := 0
	inTraversal := false
	i := 0
	for ; i < len(segs); i++ {
		seg := segs[i]
		if seg == "" || seg == "." {
			return false
		}
		if seg == ".." {
			inTraversal = true
			dotDotCount++
			continue
		}
		if inTraversal {
			break
		}
		if strings.Contains(seg, "..") || !isSafeTraversalSegment(seg) {
			return false
		}
		lowerSeg := strings.ToLower(seg)
		if strings.Contains(lowerSeg, "invokefunction") || strings.Contains(lowerSeg, "pearcmd") {
			return false
		}
		prefixCount++
	}
	if dotDotCount == 0 || dotDotCount <= prefixCount {
		return false
	}
	rem := segs[i:]
	return len(rem) == 2 && rem[0] == "etc" && (rem[1] == "passwd" || rem[1] == "shadow")
}

func isSafeTraversalSegment(seg string) bool {
	if len(seg) == 0 {
		return false
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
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
