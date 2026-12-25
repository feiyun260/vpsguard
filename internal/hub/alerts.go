package hub

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

const (
	maxAlertStates = 1024
	maxAlertNote   = 256
)

type AlertStatus string

const (
	AlertOpen          AlertStatus = "open"
	AlertInvestigating AlertStatus = "investigating"
	AlertResolved      AlertStatus = "resolved"
	AlertIgnored       AlertStatus = "ignored"
)

type AlertResolution struct {
	Status     AlertStatus `json:"status"`
	Resolution string      `json:"resolution,omitempty"`
	Note       string      `json:"note,omitempty"`
	UpdatedBy  string      `json:"updated_by,omitempty"`
	UpdatedAt  time.Time   `json:"updated_at"`
}

type OverviewEvent struct {
	model.Event
	Status     AlertStatus `json:"status"`
	Resolution string      `json:"resolution,omitempty"`
	Note       string      `json:"note,omitempty"`
	UpdatedBy  string      `json:"updated_by,omitempty"`
	UpdatedAt  *time.Time  `json:"updated_at,omitempty"`
	AI         *AITriage   `json:"ai,omitempty"`
}

var allowedAlertResolutions = []string{
	"",
	"blocked_ip",
	"blocked_scan",
	"verified_safe",
	"normal_deploy",
	"false_positive",
	"other",
}

func validAlertStatus(s AlertStatus) bool {
	return s == AlertOpen || s == AlertInvestigating || s == AlertResolved || s == AlertIgnored
}

func validAlertResolution(code string) bool {
	return slices.Contains(allowedAlertResolutions, code)
}

type TriagePolicy struct {
	AutoArchiveScanNoise          bool `json:"auto_archive_scan_noise"`
	AutoArchiveVerifiedDeploy     bool `json:"auto_archive_verified_deploy"`
	AutoArchiveBanned             bool `json:"auto_archive_banned"`
	AutoArchiveVerifiedDeployP0   bool `json:"auto_archive_verified_deploy_p0"`
	AutoResolveBannedP0           bool `json:"auto_resolve_banned_p0"`
	AutoSuppressBlockedBannedP0   bool `json:"auto_suppress_blocked_banned_p0"`
	AutoSuppressBlockedLoopbackP0 bool `json:"auto_suppress_blocked_loopback_p0"`
}

func triagePolicyFromConfig(cfg config.Hub) TriagePolicy {
	return TriagePolicy{
		AutoArchiveScanNoise:          cfg.AutoArchiveScanNoiseEnabled(),
		AutoArchiveVerifiedDeploy:     cfg.AutoArchiveVerifiedDeployEnabled(),
		AutoArchiveBanned:             cfg.AutoArchiveBannedEnabled(),
		AutoArchiveVerifiedDeployP0:   cfg.AutoArchiveVerifiedDeployP0Enabled(),
		AutoResolveBannedP0:           cfg.AutoResolveBannedP0Enabled(),
		AutoSuppressBlockedBannedP0:   cfg.AutoSuppressBlockedBannedP0Enabled(),
		AutoSuppressBlockedLoopbackP0: cfg.AutoSuppressBlockedLoopbackP0Enabled(),
	}
}

func (h *Hub) loadTriagePolicy() error {
	h.triageMu.Lock()
	defer h.triageMu.Unlock()
	h.triagePolicy = triagePolicyFromConfig(h.cfg.Hub)
	h.triageFromDisk = false
	p := filepath.Join(h.cfg.StateDir, "triage_policy.json")
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var loaded TriagePolicy
	if err := json.Unmarshal(b, &loaded); err != nil {
		return errors.New("invalid stored triage_policy.json")
	}
	h.triagePolicy = loaded
	h.triageFromDisk = true
	return nil
}

func (h *Hub) currentTriagePolicy() TriagePolicy {
	pol, _ := h.currentTriagePolicyGen()
	return pol
}

func (h *Hub) currentTriagePolicyGen() (TriagePolicy, uint64) {
	h.triageMu.Lock()
	defer h.triageMu.Unlock()
	return h.triagePolicyLocked(), h.triageGen
}

func (h *Hub) triagePolicyLocked() TriagePolicy {
	if !h.triageFromDisk {
		return triagePolicyFromConfig(h.cfg.Hub)
	}
	return h.triagePolicy
}

func (h *Hub) saveTriagePolicyLocked(pol TriagePolicy) error {
	b, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		return err
	}
	lock, err := store.Lock(h.cfg.StateDir, "triage_policy")
	if err != nil {
		return err
	}
	defer lock.Close()
	f, err := os.CreateTemp(h.cfg.StateDir, "triage_policy-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err == nil {
		err = os.Rename(tmpPath, filepath.Join(h.cfg.StateDir, "triage_policy.json"))
	}
	if err != nil {
		return err
	}
	if d, derr := os.Open(h.cfg.StateDir); derr == nil {
		if serr := d.Sync(); serr != nil {
			logError(fmt.Errorf("sync triage policy dir: %w", serr))
		}
		_ = d.Close()
	}
	return nil
}

func (h *Hub) getTriageSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"policy": h.currentTriagePolicy()})
}

func (h *Hub) putTriageSettings(w http.ResponseWriter, r *http.Request) {
	var input struct {
		TriagePolicy
		AutoSuppressBlockedBannedP0   *bool `json:"auto_suppress_blocked_banned_p0"`
		AutoSuppressBlockedLoopbackP0 *bool `json:"auto_suppress_blocked_loopback_p0"`
	}
	if !decode(w, r, &input) {
		return
	}
	h.triageMu.Lock()
	cur := h.triagePolicyLocked()
	req := input.TriagePolicy
	req.AutoSuppressBlockedBannedP0 = cur.AutoSuppressBlockedBannedP0
	if input.AutoSuppressBlockedBannedP0 != nil {
		req.AutoSuppressBlockedBannedP0 = *input.AutoSuppressBlockedBannedP0
	}
	req.AutoSuppressBlockedLoopbackP0 = cur.AutoSuppressBlockedLoopbackP0
	if input.AutoSuppressBlockedLoopbackP0 != nil {
		req.AutoSuppressBlockedLoopbackP0 = *input.AutoSuppressBlockedLoopbackP0
	}
	if err := h.saveTriagePolicyLocked(req); err != nil {
		h.triageMu.Unlock()
		http.Error(w, "cannot persist triage policy", http.StatusInternalServerError)
		return
	}
	h.triagePolicy = req
	h.triageFromDisk = true
	h.triageGen++
	gen := h.triageGen
	h.triageMu.Unlock()

	h.appendAudit("security", "TRIAGE_POLICY_UPDATED", retentionActor(h, r), clientIP(r, h.cfg.Hub.TrustProxy), "success",
		fmt.Sprintf("scan_noise=%t verified_deploy=%t banned=%t verified_deploy_p0=%t banned_p0=%t suppress_blocked_banned_p0=%t suppress_blocked_loopback_p0=%t",
			req.AutoArchiveScanNoise, req.AutoArchiveVerifiedDeploy, req.AutoArchiveBanned,
			req.AutoArchiveVerifiedDeployP0, req.AutoResolveBannedP0, req.AutoSuppressBlockedBannedP0,
			req.AutoSuppressBlockedLoopbackP0))

	// Retroactively apply this exact policy snapshot to currently open alerts.
	// Note: AutoResolveBannedP0 only closes live-banned P0s after confirmed notification delivery.
	h.mu.Lock()
	events := append([]model.Event{}, h.state.Events...)
	h.mu.Unlock()
	sweep := req
	sweep.AutoSuppressBlockedBannedP0 = false
	archived, _, _ := h.autoDisposeEventsChecked(events, sweep, gen, false, time.Now().UTC())

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"policy":      req,
		"auto_closed": len(archived),
	})
}

func hasBlockedHTTPEvidence(ev model.Event) bool {
	return ev.Evidence != nil && model.IsBlockedHTTPStatus(ev.Evidence.Status)
}

func hasUniformFallbackEvidence(ev model.Event) bool {
	return ev.Evidence != nil && ev.Evidence.UniformFallback &&
		ev.Evidence.Status >= 200 && ev.Evidence.Status < 400 && ev.Evidence.Bytes > 0
}

func hasVerifiedDeployEvidence(ev model.Event) bool {
	return ev.Evidence != nil && ev.Evidence.DeployVerified &&
		ev.Evidence.GitCommit != "" && ev.Evidence.FileOwner != "" &&
		!hubWebWorkerOwners[strings.ToLower(ev.Evidence.FileOwner)]
}

func hasLiveBannedEvidence(ev model.Event) bool {
	return ev.Evidence != nil && ev.Evidence.Action == "banned" && matchingLiveBan(ev, ev.Ban, ev.At)
}

func matchingLiveBan(ev model.Event, ban *model.Ban, now time.Time) bool {
	return activeIPBan(ev.TargetIP, ban, now) && ban.Rule == ev.Rule
}

func activeIPBan(ip string, ban *model.Ban, now time.Time) bool {
	return ban != nil && !ban.DryRun && ip != "" && ban.IP == ip &&
		ban.Backend != "" && ban.Backend != "noop" && (ban.Permanent || ban.ExpiresAt.After(now))
}

func hasLiveEventBanAt(ev model.Event, now time.Time) bool {
	return hasLiveBannedEvidence(ev) && !ev.Ban.CreatedAt.IsZero() && activeIPBan(ev.TargetIP, ev.Ban, now)
}

func hasCurrentEventBan(ev model.Event, bans []model.Ban, now time.Time) bool {
	return hasLiveEventBanAt(ev, now) &&
		slices.ContainsFunc(bans, func(ban model.Ban) bool {
			return ban.CreatedAt.Equal(ev.Ban.CreatedAt) && ban.Backend == ev.Ban.Backend && matchingLiveBan(ev, &ban, now)
		})
}

func isScan503(ev model.Event) bool {
	return (ev.Rule == "SCAN_404" || ev.Rule == "SENSITIVE_PROBE") && ev.Evidence != nil && ev.Evidence.Status == 503
}

func isP0SQLIOrRCE(ev model.Event) bool {
	return ev.Severity == model.P0 && isSQLIOrRCE(ev.Rule)
}

func isBlockedP0Candidate(ev model.Event) bool {
	return isP0SQLIOrRCE(ev) && ev.NodeID != "" && ev.TargetIP != "" && ev.HasConfirmedHTTPBlock()
}

const (
	loopbackBlockedP0BurstWindow = 10 * time.Minute
	loopbackBlockedP0BurstMax    = 3
)

// isBlockedLoopbackP0 matches a loopback-sourced (127.0.0.0/8 or ::1) P0
// SQLI/RCE request explicitly denied by the web server with HTTP 403 or 444
// and left unbanned by the agent as a protected address. Non-403/444 statuses
// (200/302/400/404/500) and RFC1918 private IPs never match so local SSRF or
// lateral movement stays loudly alerted.
func isBlockedLoopbackP0(ev model.Event) bool {
	if !isP0SQLIOrRCE(ev) || ev.At.IsZero() || ev.NodeID == "" || ev.TargetIP == "" || ev.Ban != nil || ev.Evidence == nil {
		return false
	}
	if ev.Evidence.Action != "protected" || (ev.Evidence.Status != 403 && ev.Evidence.Status != 444) {
		return false
	}
	addr, err := netip.ParseAddr(ev.TargetIP)
	if err != nil || addr.Zone() != "" {
		return false
	}
	return addr.Unmap().IsLoopback()
}

func cloneLoopbackP0s(src map[string][]loopbackP0Sample) map[string][]loopbackP0Sample {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string][]loopbackP0Sample, len(src))
	for k, v := range src {
		dst[k] = slices.Clone(v)
	}
	return dst
}

// recordLoopbackP0Locked tracks per-node loopback 403/444 P0 timestamps in
// durable Hub state independent of the global 512-event history ring so
// high-volume normal events on other nodes cannot evict burst-window history.
func (h *Hub) recordLoopbackP0Locked(events []model.Event) {
	for _, ev := range events {
		if !isBlockedLoopbackP0(ev) || !validEventID(ev.ID) {
			continue
		}
		if h.state.LoopbackP0s == nil {
			h.state.LoopbackP0s = make(map[string][]loopbackP0Sample)
		}
		samples, exists := h.state.LoopbackP0s[ev.NodeID]
		if !exists && len(h.state.LoopbackP0s) >= maxNodes {
			continue
		}
		dup := false
		for _, s := range samples {
			if s.ID == ev.ID {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		samples = append(samples, loopbackP0Sample{ID: ev.ID, At: ev.At.UTC()})
		sort.SliceStable(samples, func(i, j int) bool { return samples[i].At.Before(samples[j].At) })
		if len(samples) > maxLoopbackP0SamplesPerNode {
			samples = append([]loopbackP0Sample(nil), samples[len(samples)-maxLoopbackP0SamplesPerNode:]...)
		}
		h.state.LoopbackP0s[ev.NodeID] = samples
	}
}

// withinLoopbackBlockedP0BurstLocked enforces a strict per-node ceiling
// (at most 3 loopback 403/444 P0 events within ±10 minutes around ev.At) using
// durable per-node samples plus active history. It fails closed whenever
// window evidence may be incomplete (node table at maxNodes capacity, event
// absent from durable per-node samples, or buffer truncated within the window).
func (h *Hub) withinLoopbackBlockedP0BurstLocked(ev model.Event) bool {
	if !isBlockedLoopbackP0(ev) || !validEventID(ev.ID) {
		return false
	}
	samples, ok := h.state.LoopbackP0s[ev.NodeID]
	if !ok || len(samples) == 0 {
		return false
	}
	if len(samples) >= maxLoopbackP0SamplesPerNode && !ev.At.After(samples[0].At.Add(loopbackBlockedP0BurstWindow)) {
		return false
	}
	selfInDurable := false
	seen := make(map[string]struct{}, loopbackBlockedP0BurstMax+1)
	countIfInWindow := func(id string, at time.Time) bool {
		if id == "" || at.IsZero() {
			return true
		}
		if _, dup := seen[id]; dup {
			return true
		}
		diff := at.Sub(ev.At)
		if diff >= -loopbackBlockedP0BurstWindow && diff <= loopbackBlockedP0BurstWindow {
			seen[id] = struct{}{}
			if len(seen) > loopbackBlockedP0BurstMax {
				return false
			}
		}
		return true
	}
	for _, sample := range samples {
		if sample.ID == ev.ID {
			selfInDurable = true
		}
		if !countIfInWindow(sample.ID, sample.At) {
			return false
		}
	}
	if !selfInDurable {
		return false
	}
	for _, other := range h.state.Events {
		if other.NodeID != ev.NodeID || !isBlockedLoopbackP0(other) {
			continue
		}
		if !countIfInWindow(other.ID, other.At) {
			return false
		}
	}
	return true
}

const blockedP0FollowupGrace = 10 * time.Second

// blockedP0NoteLocked verifies real bans against the node's current snapshot.
func (h *Hub) blockedP0NoteLocked(ev model.Event, now time.Time) string {
	if ev.Evidence == nil || !ev.Evidence.BanFuseSkippedAt.IsZero() {
		return ""
	}
	node, exists := h.state.Nodes[ev.NodeID]
	if !exists || node.DryRun == nil || *node.DryRun {
		return ""
	}
	if ev.Ban != nil || ev.Evidence.Action == "banned" {
		if hasCurrentEventBan(ev, node.Bans, now) {
			return "HTTP request denied and source IP live-banned by agent"
		}
		return ""
	}
	if ev.Evidence.Action != "alert_only" || ev.At.IsZero() {
		return ""
	}

	const note = "HTTP request denied and source IP covered by the node's active firewall ban"
	for _, ban := range node.Bans {
		if isSQLIOrRCE(ban.Rule) && !ban.CreatedAt.IsZero() &&
			!ev.At.After(ban.CreatedAt.Add(blockedP0FollowupGrace)) && activeIPBan(ev.TargetIP, &ban, now) {
			return note
		}
	}
	return ""
}

type autoDisposeMatch struct {
	resolution     string
	note           string
	suppressNotify bool
	isP0           bool
}

// evaluateAutoDisposition matches deterministic rules for an event under pol.
// When postNotifyDelivered is false (ingest & PUT sweep), AutoResolveBannedP0 never matches
// so live-banned P0 attacks stay open until at least one P0 notification channel confirms delivery.
// Synthetic rules (SCAN_SWARM) intentionally match nothing: they carry no single source IP, so
// no ban-based or deploy-based disposition may close them automatically.
func evaluateAutoDisposition(ev model.Event, pol TriagePolicy, postNotifyDelivered bool, now time.Time) (autoDisposeMatch, bool) {
	if ev.Severity == model.P0 {
		if postNotifyDelivered {
			if pol.AutoResolveBannedP0 && isP0SQLIOrRCE(ev) && hasLiveBannedEvidence(ev) {
				return autoDisposeMatch{
					resolution:     "blocked_ip",
					note:           "Live-banned P0 attack auto-resolved after P0 notification delivery",
					suppressNotify: false,
					isP0:           true,
				}, true
			}
			return autoDisposeMatch{}, false
		}
		if pol.AutoArchiveVerifiedDeployP0 && ev.Rule == "WEBSHELL_DROP" && hasVerifiedDeployEvidence(ev) {
			return autoDisposeMatch{
				resolution:     "normal_deploy",
				note:           fmt.Sprintf("Agent-attested git-clean deploy P0 auto-archived (%s, owner=%s)", ev.Evidence.GitCommit, ev.Evidence.FileOwner),
				suppressNotify: true,
				isP0:           true,
			}, true
		}
		if pol.AutoSuppressBlockedLoopbackP0 && isBlockedLoopbackP0(ev) {
			return autoDisposeMatch{
				resolution:     "blocked_scan",
				note:           "Loopback HTTP 403/444 probe denied by web server (protected source)",
				suppressNotify: true,
				isP0:           true,
			}, true
		}
		return autoDisposeMatch{}, false
	}
	if postNotifyDelivered {
		return autoDisposeMatch{}, false
	}

	if isScan503(ev) {
		if pol.AutoArchiveScanNoise && hasLiveEventBanAt(ev, now) {
			return autoDisposeMatch{
				resolution:     "blocked_ip",
				note:           "HTTP 503 scan with live IP ban auto-archived",
				suppressNotify: true,
			}, true
		}
		return autoDisposeMatch{}, false
	}

	if pol.AutoArchiveScanNoise && isAutoArchivedScanNoise(ev) {
		match := autoDisposeMatch{
			resolution:     "blocked_scan",
			note:           "Routine blocked scan noise auto-archived",
			suppressNotify: true,
		}
		if ev.Rule == "SENSITIVE_PROBE" && hasUniformFallbackEvidence(ev) {
			match.note = "Uniform fallback stub response across sensitive probes auto-archived"
		}
		if hasLiveBannedEvidence(ev) {
			match.resolution = "blocked_ip"
			match.note += " (source IP live-banned at event time)"
		}
		return match, true
	}

	if pol.AutoArchiveVerifiedDeploy && ev.Rule == "WEBSHELL_DROP" && ev.Severity == model.P2 && hasVerifiedDeployEvidence(ev) {
		return autoDisposeMatch{
			resolution:     "normal_deploy",
			note:           fmt.Sprintf("Agent-attested git-clean deploy auto-archived (%s, owner=%s)", ev.Evidence.GitCommit, ev.Evidence.FileOwner),
			suppressNotify: true,
		}, true
	}

	if pol.AutoArchiveBanned {
		if ev.Rule == "MANUAL_BAN" && ev.Severity == model.P2 {
			return autoDisposeMatch{
				resolution:     "blocked_ip",
				note:           "Manual ban record auto-archived",
				suppressNotify: true,
			}, true
		}
		// Post-facto ban never auto-closes unblocked SENSITIVE_PROBE (which may have already leaked).
		if (ev.Rule == "SSH_BRUTE" || ev.Rule == "ADMIN_BRUTE" || ev.Rule == "SCAN_404") && hasLiveBannedEvidence(ev) {
			return autoDisposeMatch{
				resolution:     "blocked_ip",
				note:           "Source IP auto-banned by agent",
				suppressNotify: true,
			}, true
		}
	}

	return autoDisposeMatch{}, false
}

func isAutoArchivedScanNoise(ev model.Event) bool {
	if ev.Severity == model.P0 {
		return false
	}
	switch ev.Rule {
	case "SCAN_404":
		return ev.Evidence == nil || hasBlockedHTTPEvidence(ev)
	case "SENSITIVE_PROBE":
		return hasBlockedHTTPEvidence(ev) || hasUniformFallbackEvidence(ev)
	default:
		return false
	}
}

func validAlertNote(note string) bool {
	if len(note) > maxAlertNote || !utf8.ValidString(note) {
		return false
	}
	for _, r := range note {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}

func validEventID(id string) bool {
	return len(id) >= 4 && len(id) <= 64 && config.ValidNode(id)
}

func eventSignature(e model.Event) string {
	key := strings.Join([]string{
		e.At.UTC().Format(time.RFC3339Nano),
		e.NodeID,
		e.Rule,
		string(e.Severity),
		e.TargetIP,
		e.Message,
	}, "\x00")
	if ev := e.Evidence; ev != nil {
		// Separate evidence-aware signatures from the legacy timestamp-prefixed format.
		base := fmt.Sprintf("\x00%s\x00%q\x00%q\x00%d\x00%d\x00%q", key, ev.Method, ev.Path, ev.Status, ev.Bytes, ev.Action)
		if ev.DeployVerified || ev.UniformFallback || ev.FileOwner != "" || ev.GitCommit != "" {
			return fmt.Sprintf("%s\x00%t\x00%q\x00%q\x00%t", base, ev.DeployVerified, ev.FileOwner, ev.GitCommit, ev.UniformFallback)
		}
		return base
	}
	return key
}

// ensureEventIDs assigns deterministic, collision-free IDs to any event missing one
// or carrying a duplicate ID, preserving unique existing IDs across restarts.
func ensureEventIDs(events []model.Event) {
	used := make(map[string]bool, len(events))
	sigSeq := make(map[string]int, len(events))
	for i := range events {
		if validEventID(events[i].ID) && !used[events[i].ID] {
			used[events[i].ID] = true
			continue
		}
		sig := eventSignature(events[i])
		for {
			seq := sigSeq[sig]
			sigSeq[sig] = seq + 1
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d", sig, seq)))
			id := "ev-" + hex.EncodeToString(sum[:8])
			if !used[id] {
				events[i].ID = id
				used[id] = true
				break
			}
		}
	}
}

func (h *Hub) loadAlertStates() error {
	h.alertStates = make(map[string]AlertResolution)
	p := filepath.Join(h.cfg.StateDir, "alert_states.json")
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var loaded map[string]AlertResolution
	if err := json.Unmarshal(b, &loaded); err != nil {
		return errors.New("invalid stored alert states")
	}
	if len(loaded) > maxAlertStates {
		return errors.New("stored alert states exceed limit")
	}
	clean := make(map[string]AlertResolution, len(loaded))
	for id, st := range loaded {
		if !validEventID(id) || !validAlertStatus(st.Status) || !validAlertResolution(st.Resolution) || !validAlertNote(st.Note) {
			return errors.New("invalid stored alert state entry")
		}
		clean[id] = st
	}
	h.alertStates = clean
	return nil
}

func (h *Hub) saveAlertStatesLocked(states map[string]AlertResolution) error {
	if states == nil {
		states = map[string]AlertResolution{}
	}
	b, err := json.MarshalIndent(states, "", "  ")
	if err != nil {
		return err
	}
	lock, err := store.Lock(h.cfg.StateDir, "alert_states")
	if err != nil {
		return err
	}
	defer lock.Close()
	f, err := os.CreateTemp(h.cfg.StateDir, "alert_states-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err == nil {
		err = os.Rename(tmpPath, filepath.Join(h.cfg.StateDir, "alert_states.json"))
	}
	if err != nil {
		return err
	}
	// Best-effort directory sync after atomic rename; disk file is already committed.
	if d, derr := os.Open(h.cfg.StateDir); derr == nil {
		if serr := d.Sync(); serr != nil {
			logError(fmt.Errorf("sync alert states dir: %w", serr))
		}
		_ = d.Close()
	}
	return nil
}

func pruneAlertStates(states map[string]AlertResolution, activeIDs map[string]bool) {
	if len(states) <= maxAlertStates {
		return
	}
	type pair struct {
		id string
		at time.Time
	}
	stale := make([]pair, 0)
	for id, st := range states {
		if !activeIDs[id] {
			stale = append(stale, pair{id: id, at: st.UpdatedAt})
		}
	}
	sort.Slice(stale, func(i, j int) bool { return stale[i].at.Before(stale[j].at) })
	for _, p := range stale {
		if len(states) <= maxAlertStates {
			break
		}
		delete(states, p.id)
	}
	if len(states) > maxAlertStates {
		all := make([]pair, 0, len(states))
		for id, st := range states {
			all = append(all, pair{id: id, at: st.UpdatedAt})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].at.Before(all[j].at) })
		for _, p := range all {
			if len(states) <= maxAlertStates {
				break
			}
			delete(states, p.id)
		}
	}
}

func (h *Hub) autoDisposeEvents(events []model.Event, now time.Time, allowBlockedBannedP0 bool) (map[string]bool, map[string]bool) {
	for attempt := 0; attempt < 2; attempt++ {
		pol, gen := h.currentTriagePolicyGen()
		pol.AutoSuppressBlockedBannedP0 = allowBlockedBannedP0 && pol.AutoSuppressBlockedBannedP0
		archived, suppressed, stale := h.autoDisposeEventsChecked(events, pol, gen, false, now)
		if !stale {
			return archived, suppressed
		}
	}
	return nil, nil
}

func (h *Hub) autoResolveDeliveredBannedP0(events []model.Event, now time.Time) map[string]bool {
	for attempt := 0; attempt < 2; attempt++ {
		pol, gen := h.currentTriagePolicyGen()
		if !pol.AutoResolveBannedP0 {
			return nil
		}
		archived, _, stale := h.autoDisposeEventsChecked(events, pol, gen, true, now)
		if !stale {
			return archived
		}
	}
	return nil
}

func (h *Hub) recordP0AutoCloseAuditLocked(ids []string) error {
	// Record every single closed P0 event ID across bounded audit lines (never truncating IDs).
	const chunkSize = 8
	for start := 0; start < len(ids); start += chunkSize {
		end := min(start+chunkSize, len(ids))
		detail := fmt.Sprintf("count=%d total=%d ids=%s", end-start, len(ids), strings.Join(ids[start:end], ","))
		if err := h.appendAuditEntryLocked("security", "AUTO_TRIAGE_P0_CLOSED", "system", "127.0.0.1", "success", detail, nil); err != nil {
			return err
		}
	}
	return nil
}

func (h *Hub) autoDisposeEventsChecked(events []model.Event, pol TriagePolicy, expectedGen uint64, postNotifyDelivered bool, now time.Time) (map[string]bool, map[string]bool, bool) {
	return h.autoDisposeEventsCheckedAt(events, pol, expectedGen, postNotifyDelivered, now, time.Now)
}

func (h *Hub) autoDisposeEventsCheckedAt(events []model.Event, pol TriagePolicy, expectedGen uint64, postNotifyDelivered bool, now time.Time, clock func() time.Time) (map[string]bool, map[string]bool, bool) {
	matches := make(map[string]autoDisposeMatch)
	blockedP0s := make(map[string]model.Event)
	loopbackP0s := make(map[string]model.Event)
	scan503s := make(map[string]model.Event)
	order := make([]string, 0)
	hasP0Candidate := false
	for _, ev := range events {
		if !validEventID(ev.ID) {
			continue
		}
		m, ok := evaluateAutoDisposition(ev, pol, postNotifyDelivered, now)
		loopbackP0 := !postNotifyDelivered && pol.AutoSuppressBlockedLoopbackP0 && isBlockedLoopbackP0(ev)
		blockedP0 := !postNotifyDelivered && pol.AutoSuppressBlockedBannedP0 && isBlockedP0Candidate(ev) && !isBlockedLoopbackP0(ev)
		if blockedP0 {
			m, ok = autoDisposeMatch{resolution: "blocked_ip", suppressNotify: true, isP0: true}, true
		}
		if !ok {
			continue
		}
		// Prerequisite 1: NEVER auto-close a P0 unless its immutable security_events.jsonl record is confirmed persisted.
		if m.isP0 && !h.isSecurityEventLogged(ev.ID) {
			continue
		}
		if _, dup := matches[ev.ID]; !dup {
			order = append(order, ev.ID)
		}
		matches[ev.ID] = m
		hasP0Candidate = hasP0Candidate || m.isP0
		if blockedP0 {
			blockedP0s[ev.ID] = ev
		} else if loopbackP0 {
			loopbackP0s[ev.ID] = ev
		} else if isScan503(ev) {
			scan503s[ev.ID] = ev
		}
	}
	if len(order) == 0 {
		return nil, nil, false
	}

	// Take the audit lock before the final TTL check. Keep the node snapshot
	// stable from that check through audit and disposition commit.
	// Lock order: alertMu -> triageMu -> logMu -> mu. PUT releases triageMu before its sweep.
	h.alertMu.Lock()
	defer h.alertMu.Unlock()
	h.triageMu.Lock()
	defer h.triageMu.Unlock()
	if h.triageGen != expectedGen {
		return nil, nil, true
	}
	if hasP0Candidate {
		h.logMu.Lock()
		defer h.logMu.Unlock()
	}

	next := maps.Clone(h.alertStates)
	if next == nil {
		next = make(map[string]AlertResolution)
	}
	candidateIDs := make([]string, 0, len(order))
	p0CandidateIDs := make([]string, 0)
	h.mu.Lock()
	activeIDs := make(map[string]bool, len(h.state.Events))
	for _, ev := range h.state.Events {
		activeIDs[ev.ID] = true
	}
	checkedAt := clock().UTC()
	for _, id := range order {
		if _, exists := next[id]; exists {
			continue
		}
		if ev, ok := blockedP0s[id]; ok {
			m := matches[id]
			m.note = h.blockedP0NoteLocked(ev, checkedAt)
			if m.note == "" {
				continue
			}
			matches[id] = m
		} else if ev, ok := loopbackP0s[id]; ok && !h.withinLoopbackBlockedP0BurstLocked(ev) {
			continue
		}
		candidateIDs = append(candidateIDs, id)
		if matches[id].isP0 {
			p0CandidateIDs = append(p0CandidateIDs, id)
		}
	}
	if len(blockedP0s) > 0 || len(scan503s) > 0 || len(loopbackP0s) > 0 {
		defer h.mu.Unlock()
	} else {
		h.mu.Unlock()
	}
	if len(candidateIDs) == 0 {
		return nil, nil, false
	}

	// Prerequisite 2: Write complete permanent security audit BEFORE persisting P0 state closures.
	// If security audit write fails (e.g. log cap / disk failure), fail closed on ALL P0 closures.
	allowP0 := true
	if len(p0CandidateIDs) > 0 {
		if err := h.recordP0AutoCloseAuditLocked(p0CandidateIDs); err != nil {
			logError(fmt.Errorf("abort P0 auto-close due to security audit failure: %w", err))
			allowP0 = false
		}
	}

	archivedIDs := make(map[string]bool, len(candidateIDs))
	suppressNotifyIDs := make(map[string]bool, len(candidateIDs))
	for _, id := range candidateIDs {
		m := matches[id]
		if m.isP0 && !allowP0 {
			continue
		}
		if ev, ok := blockedP0s[id]; ok && h.blockedP0NoteLocked(ev, clock().UTC()) == "" {
			continue
		}
		if ev, ok := scan503s[id]; ok {
			node, exists := h.state.Nodes[ev.NodeID]
			if !exists || node.DryRun == nil || *node.DryRun || !hasCurrentEventBan(ev, node.Bans, clock().UTC()) {
				continue
			}
		}
		note := m.note
		if len(note) > maxAlertNote {
			note = note[:maxAlertNote]
		}
		next[id] = AlertResolution{
			Status:     AlertResolved,
			Resolution: m.resolution,
			Note:       note,
			UpdatedBy:  "system",
			UpdatedAt:  now.UTC(),
		}
		archivedIDs[id] = true
		if m.suppressNotify {
			suppressNotifyIDs[id] = true
		}
	}
	if len(archivedIDs) == 0 {
		return nil, nil, false
	}
	pruneAlertStates(next, activeIDs)
	if err := h.saveAlertStatesLocked(next); err != nil {
		logError(fmt.Errorf("persist auto-disposed alert states: %w", err))
		return nil, nil, false
	}
	h.alertStates = next

	for id := range archivedIDs {
		if _, persisted := next[id]; !persisted {
			delete(archivedIDs, id)
			delete(suppressNotifyIDs, id)
		}
	}
	return archivedIDs, suppressNotifyIDs, false
}

func (h *Hub) autoResolveNodeOffline(eventIDs []string, now time.Time) int {
	if len(eventIDs) == 0 {
		return 0
	}
	// Acquire alertMu before a brief h.mu read so fresh activeIDs pruning shares one consistent boundary
	// (lock hierarchy: alertMu -> mu; no path acquires alertMu while holding h.mu).
	h.alertMu.Lock()
	defer h.alertMu.Unlock()

	h.mu.Lock()
	activeIDs := make(map[string]bool, len(h.state.Events))
	for _, ev := range h.state.Events {
		if validEventID(ev.ID) {
			activeIDs[ev.ID] = true
		}
	}
	h.mu.Unlock()

	next := maps.Clone(h.alertStates)
	if next == nil {
		next = make(map[string]AlertResolution)
	}
	updated := 0
	for _, id := range eventIDs {
		if !validEventID(id) {
			continue
		}
		// Never overwrite operator-touched alerts (e.g. investigating / already resolved / ignored).
		if _, exists := next[id]; exists {
			continue
		}
		next[id] = AlertResolution{
			Status:     AlertResolved,
			Resolution: "verified_safe",
			Note:       "Node recovered online (heartbeat resumed)",
			UpdatedBy:  "system",
			UpdatedAt:  now.UTC(),
		}
		updated++
	}
	if updated == 0 {
		return 0
	}
	pruneAlertStates(next, activeIDs)
	if err := h.saveAlertStatesLocked(next); err != nil {
		logError(fmt.Errorf("persist recovered NODE_OFFLINE alert states: %w", err))
		return 0
	}
	h.alertStates = next
	return updated
}

func (h *Hub) autoArchiveNoiseEvents(events []model.Event, now time.Time) map[string]bool {
	archived, _ := h.autoDisposeEvents(events, now, false)
	return archived
}

// autoArchiveOpenLoopbackBlockedP0 sweeps historical open loopback 403/444 P0
// events on startup when AutoSuppressBlockedLoopbackP0 is enabled, without
// touching public blocked P0 events or operator-marked/reopened alerts.
func (h *Hub) autoArchiveOpenLoopbackBlockedP0(now time.Time) map[string]bool {
	if !h.currentTriagePolicy().AutoSuppressBlockedLoopbackP0 {
		return nil
	}
	h.mu.Lock()
	var candidates []model.Event
	for _, ev := range h.state.Events {
		if isBlockedLoopbackP0(ev) {
			candidates = append(candidates, ev)
		}
	}
	h.mu.Unlock()
	if len(candidates) == 0 {
		return nil
	}
	archived, _ := h.autoDisposeEvents(candidates, now, false)
	return archived
}

type alertFilterSpec struct {
	Severities      []model.Severity `json:"severities,omitempty"`
	CurrentStatuses []AlertStatus    `json:"current_statuses,omitempty"`
	NodeIDs         []string         `json:"node_ids,omitempty"`
	Rule            string           `json:"rule,omitempty"`
	TargetIP        string           `json:"target_ip,omitempty"`
	Keyword         string           `json:"keyword,omitempty"`
}

type alertStatusRequest struct {
	EventIDs   []string         `json:"event_ids,omitempty"`
	Filter     *alertFilterSpec `json:"filter,omitempty"`
	Status     AlertStatus      `json:"status"`
	Resolution string           `json:"resolution,omitempty"`
	Note       string           `json:"note,omitempty"`
}

func (h *Hub) updateAlertsStatus(w http.ResponseWriter, r *http.Request) {
	var req alertStatusRequest
	if !decode(w, r, &req) {
		return
	}
	if !validAlertStatus(req.Status) {
		http.Error(w, "invalid alert status", http.StatusBadRequest)
		return
	}
	resCode := strings.TrimSpace(req.Resolution)
	if !validAlertResolution(resCode) {
		http.Error(w, "invalid alert resolution", http.StatusBadRequest)
		return
	}
	note := strings.TrimSpace(req.Note)
	if !validAlertNote(note) {
		http.Error(w, "invalid alert note", http.StatusBadRequest)
		return
	}
	if len(req.EventIDs) == 0 && req.Filter == nil {
		http.Error(w, "event_ids or filter required", http.StatusBadRequest)
		return
	}
	if len(req.EventIDs) > maxHistory {
		http.Error(w, "too many event_ids", http.StatusBadRequest)
		return
	}

	if len(req.EventIDs) == 0 {
		f := req.Filter
		for _, sev := range f.Severities {
			if sev != model.P0 && sev != model.P1 && sev != model.P2 {
				http.Error(w, "invalid filter severity", http.StatusBadRequest)
				return
			}
			if sev == model.P0 && (req.Status == AlertResolved || req.Status == AlertIgnored) {
				http.Error(w, "P0 alerts require explicit selection and resolution", http.StatusBadRequest)
				return
			}
		}
		for _, st := range f.CurrentStatuses {
			if !validAlertStatus(st) {
				http.Error(w, "invalid filter status", http.StatusBadRequest)
				return
			}
		}
		for _, nid := range f.NodeIDs {
			if !config.ValidNode(nid) {
				http.Error(w, "invalid filter node_id", http.StatusBadRequest)
				return
			}
		}
		if f.Rule != "" && !config.ValidNode(f.Rule) {
			http.Error(w, "invalid filter rule", http.StatusBadRequest)
			return
		}
		if f.TargetIP != "" && !validIP(f.TargetIP) {
			http.Error(w, "invalid filter target_ip", http.StatusBadRequest)
			return
		}
	}

	// Snapshot current events and node aliases without holding nested locks.
	h.mu.Lock()
	events := append([]model.Event{}, h.state.Events...)
	aliases := make(map[string]string, len(h.state.Nodes))
	for id, node := range h.state.Nodes {
		aliases[id] = node.Alias
	}
	h.mu.Unlock()

	eventByID := make(map[string]model.Event, len(events))
	activeIDs := make(map[string]bool, len(events))
	for _, ev := range events {
		eventByID[ev.ID] = ev
		activeIDs[ev.ID] = true
	}

	actor := retentionActor(h, r)
	now := time.Now().UTC()

	// Perform target selection, P0 guard validation, persistence, and memory update under one alertMu lock
	// so concurrent filter mutations cannot overwrite intermediate status transitions.
	h.alertMu.Lock()
	targets := make([]model.Event, 0)
	skippedP0 := 0

	if len(req.EventIDs) > 0 {
		seen := make(map[string]bool, len(req.EventIDs))
		for _, id := range req.EventIDs {
			if !validEventID(id) {
				h.alertMu.Unlock()
				http.Error(w, "invalid event_id", http.StatusBadRequest)
				return
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			if ev, ok := eventByID[id]; ok {
				targets = append(targets, ev)
			}
		}
		if len(targets) == 0 {
			h.alertMu.Unlock()
			http.Error(w, "no matching alerts found", http.StatusNotFound)
			return
		}
	} else {
		f := req.Filter
		curStatuses := f.CurrentStatuses
		if len(curStatuses) == 0 {
			curStatuses = []AlertStatus{AlertOpen, AlertInvestigating}
		}
		kw := strings.ToLower(strings.TrimSpace(f.Keyword))

		for _, ev := range events {
			if len(f.Severities) > 0 && !slices.Contains(f.Severities, ev.Severity) {
				continue
			}
			curStatus := AlertOpen
			curNote := ""
			if st, ok := h.alertStates[ev.ID]; ok {
				curStatus = st.Status
				curNote = st.Note
			}
			if !slices.Contains(curStatuses, curStatus) {
				continue
			}
			if len(f.NodeIDs) > 0 && !slices.Contains(f.NodeIDs, ev.NodeID) {
				continue
			}
			if f.Rule != "" && ev.Rule != f.Rule {
				continue
			}
			if f.TargetIP != "" && ev.TargetIP != f.TargetIP {
				continue
			}
			if kw != "" {
				hay := strings.ToLower(strings.Join([]string{ev.Rule, ev.NodeID, aliases[ev.NodeID], ev.TargetIP, ev.Message, curNote}, " "))
				if !strings.Contains(hay, kw) {
					continue
				}
			}
			if ev.Severity == model.P0 && (req.Status == AlertResolved || req.Status == AlertIgnored) {
				skippedP0++
				continue
			}
			targets = append(targets, ev)
		}
	}

	hasP0 := false
	for _, ev := range targets {
		if ev.Severity == model.P0 {
			hasP0 = true
			break
		}
	}
	if hasP0 && (req.Status == AlertResolved || req.Status == AlertIgnored) && resCode == "" && note == "" {
		h.alertMu.Unlock()
		http.Error(w, "P0 alerts require a resolution or note", http.StatusBadRequest)
		return
	}

	next := maps.Clone(h.alertStates)
	if next == nil {
		next = make(map[string]AlertResolution)
	}
	for _, ev := range targets {
		if req.Status == AlertOpen {
			next[ev.ID] = AlertResolution{
				Status:    AlertOpen,
				Note:      note,
				UpdatedBy: actor,
				UpdatedAt: now,
			}
		} else {
			next[ev.ID] = AlertResolution{
				Status:     req.Status,
				Resolution: resCode,
				Note:       note,
				UpdatedBy:  actor,
				UpdatedAt:  now,
			}
		}
	}
	pruneAlertStates(next, activeIDs)
	if len(targets) > 0 {
		if err := h.saveAlertStatesLocked(next); err != nil {
			h.alertMu.Unlock()
			http.Error(w, "cannot persist alert states", http.StatusInternalServerError)
			return
		}
		h.alertStates = next
	}
	h.alertMu.Unlock()

	if len(targets) > 0 {
		level := "normal"
		if hasP0 {
			level = "security"
		}
		p0n, p1n, p2n := 0, 0, 0
		sampleIDs := make([]string, 0, min(5, len(targets)))
		nodeSet := make(map[string]bool)
		allNodes := make([]string, 0, min(len(targets), maxNodes))
		for _, ev := range targets {
			if len(sampleIDs) < 5 {
				sampleIDs = append(sampleIDs, ev.ID)
			}
			if ev.NodeID != "" && !nodeSet[ev.NodeID] {
				nodeSet[ev.NodeID] = true
				allNodes = append(allNodes, ev.NodeID)
			}
			switch ev.Severity {
			case model.P0:
				p0n++
			case model.P1:
				p1n++
			case model.P2:
				p2n++
			}
		}
		detail := fmt.Sprintf("status=%s count=%d(P0:%d,P1:%d,P2:%d)", req.Status, len(targets), p0n, p1n, p2n)
		if len(allNodes) > 0 {
			detail += " nodes=" + strings.Join(allNodes[:min(8, len(allNodes))], ",")
		}
		detail += " ids=" + strings.Join(sampleIDs, ",")
		if resCode != "" {
			detail += " resolution=" + resCode
		}
		if note != "" {
			detail += " note=" + note
		}
		h.appendAuditWithNodes(level, "ALERT_STATUS_UPDATED", actor, clientIP(r, h.cfg.Hub.TrustProxy), "success", detail, allNodes)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"updated":    len(targets),
		"skipped_p0": skippedP0,
	})
}
