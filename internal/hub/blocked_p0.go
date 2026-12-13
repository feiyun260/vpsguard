package hub

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

const blockedP0WaveFile = "blocked_p0_waves.json"
const fusedP0WaveFile = "fused_p0_waves.json"

type blockedP0Observation struct {
	At     time.Time `json:"at"`
	Rule   string    `json:"rule"`
	Status int       `json:"status"`
	Path   string    `json:"path,omitempty"`
}

type blockedP0Wave struct {
	Sources   map[string]blockedP0Observation `json:"sources"`
	AlertedAt time.Time                       `json:"alerted_at,omitzero"`
}

type fusedP0Snapshot struct {
	fuse model.Event
	node Node
}

func (h *Hub) recordBlockedP0Wave(node string, events []model.Event, snapshot *fusedP0Snapshot) error {
	h.blockedP0WaveMu.Lock()
	defer h.blockedP0WaveMu.Unlock()
	duringFuse := snapshot != nil
	filename := blockedP0WaveFile
	if duringFuse {
		filename = fusedP0WaveFile
	}
	lock, err := store.Lock(h.cfg.StateDir, strings.TrimSuffix(filename, ".json"))
	if err != nil {
		return err
	}
	defer lock.Close()
	now := time.Now().UTC()

	path := filepath.Join(h.cfg.StateDir, filename)
	waves := make(map[string]blockedP0Wave)
	if err := store.Read(path, &waves); err != nil {
		return err
	}
	if waves == nil || len(waves) > maxNodes {
		return errors.New("invalid blocked P0 wave state")
	}
	window := h.swarmWindow()
	for key, wave := range waves {
		maps.DeleteFunc(wave.Sources, func(_ string, source blockedP0Observation) bool {
			return now.Sub(source.At) >= window
		})
		if len(wave.Sources) == 0 && now.Sub(wave.AlertedAt) >= window {
			delete(waves, key)
		}
	}
	wave := waves[node]
	if wave.Sources == nil {
		if _, exists := waves[node]; !exists && len(waves) >= maxNodes {
			return errors.New("blocked P0 wave node capacity reached")
		}
		wave.Sources = make(map[string]blockedP0Observation)
	}
	for _, ev := range events {
		ip := swarmSource(ev.TargetIP)
		if _, seen := wave.Sources[ip]; !seen && len(wave.Sources) >= swarmMaxIPs {
			var oldestIP string
			var oldestAt time.Time
			for ip, source := range wave.Sources {
				if oldestIP == "" || source.At.Before(oldestAt) {
					oldestIP, oldestAt = ip, source.At
				}
			}
			delete(wave.Sources, oldestIP)
		}
		path := []rune(swarmPath(ev.Evidence.Path))
		wave.Sources[ip] = blockedP0Observation{
			At: now, Rule: ev.Rule, Status: ev.Evidence.Status, Path: string(path[:min(48, len(path))]),
		}
	}
	waves[node] = wave
	var loggedDigest *model.Event
	defer func() {
		if loggedDigest != nil {
			h.appendSecurityEvent(*loggedDigest)
		}
	}()
	enqueue := h.enqueueNotificationBatch
	if duringFuse {
		h.mu.Lock()
		defer h.mu.Unlock()
		enqueue = h.enqueueNotificationBatchLocked
		current, known := h.state.Nodes[node]
		fuse := h.state.BanFuses[node]
		if !known || !current.LastSeen.Equal(snapshot.node.LastSeen) || current.DryRun != snapshot.node.DryRun ||
			!slices.Equal(current.Bans, snapshot.node.Bans) || fuse != snapshot.fuse ||
			!activeBanFuse(fuse, time.Now().UTC()) {
			return errors.New("node or fuse window changed before folding P0 events")
		}
	}
	// Persist observations before enqueue. A failed enqueue leaves the sources
	// available so the next ingest can retry without consuming the window.
	if err := store.Write(path, waves); err != nil {
		return err
	}
	if len(wave.Sources) < h.swarmMinIPs() || now.Sub(wave.AlertedAt) < window {
		return nil
	}
	summary := wave.summary(window)
	summary.BlockedAndBanned, summary.BlockedDuringFuse = !duringFuse, duringFuse
	description := "Blocked and live-banned scan wave"
	if duringFuse {
		description = "HTTP-blocked scan wave during ban fuse (new sources not banned)"
	}
	message := fmt.Sprintf("%s: %d distinct IPs in %s; rules: %s; HTTP: %s; paths (%d): %s",
		description, summary.SourceCount, swarmWindowLabel(summary.Window), strings.Join(summary.Rules, "/"),
		strings.Join(summary.Statuses, "/"), summary.PathCount, strings.Join(summary.Paths, ", "))
	digest := []model.Event{{At: now, Rule: SwarmRule, Severity: model.P0, NodeID: node, Message: message, Swarm: summary}}
	ensureEventIDs(digest)
	if !enqueue(digest, true) {
		return errors.New("cannot enqueue blocked P0 wave in both notification queues")
	}
	previous := wave
	wave.AlertedAt = now
	waves[node] = wave
	if err := store.Write(path, waves); err != nil {
		// A directory sync error can occur after rename. Restore the prior
		// marker if possible and let the caller send the original events.
		waves[node] = previous
		return errors.Join(err, store.Write(path, waves))
	}
	loggedDigest = &digest[0]
	return nil
}

func (w blockedP0Wave) summary(window time.Duration) *model.ScanSwarmSummary {
	var rules, statuses, paths []string
	for _, source := range w.Sources {
		rules = append(rules, source.Rule)
		statuses = append(statuses, fmt.Sprint(source.Status))
		if source.Path != "" {
			paths = append(paths, source.Path)
		}
	}
	slices.Sort(rules)
	slices.Sort(statuses)
	slices.Sort(paths)
	paths = slices.Compact(paths)
	return &model.ScanSwarmSummary{
		Window:      window,
		SourceCount: len(w.Sources),
		Rules:       slices.Compact(rules),
		Statuses:    slices.Compact(statuses),
		Paths:       paths[:min(3, len(paths))],
		PathCount:   len(paths),
	}
}

// latestBanFuse returns the most recent authenticated transition for this node.
// An absent, expired or legacy transition leaves per-request P0 handling in force.
func latestBanFuse(node string, now time.Time, events []model.Event) model.Event {
	var latest model.Event
	for _, ev := range events {
		if ev.NodeID == node && ev.Rule == "BAN_FUSE" && ev.Severity == model.P0 &&
			!ev.At.After(now) && !ev.At.Before(latest.At) {
			latest = ev
		}
	}
	return latest
}

func activeBanFuse(ev model.Event, now time.Time) bool {
	return ev.Rule == "BAN_FUSE" && ev.Severity == model.P0 && !ev.At.IsZero() && !ev.At.After(now) &&
		ev.Evidence != nil && ev.Evidence.BanFuseUntil.After(now) &&
		ev.Evidence.BanFuseUntil.Sub(ev.At) <= 365*24*time.Hour
}

func isFuseBlockedP0(ev, fuse model.Event, now time.Time) bool {
	if !isP0SQLIOrRCE(ev) || !ev.HasConfirmedHTTPBlock() || ev.Ban != nil || ev.TargetIP == "" ||
		ev.NodeID != fuse.NodeID || !activeBanFuse(fuse, now) {
		return false
	}
	skippedAt := ev.Evidence.BanFuseSkippedAt
	return ev.Evidence.Action == "alert_only" && !skippedAt.IsZero() &&
		!skippedAt.Before(fuse.At) && !skippedAt.After(now)
}

func (h *Hub) foldFusedBlockedP0(node string, events []model.Event) []model.Event {
	h.triageMu.Lock()
	defer h.triageMu.Unlock()
	if !h.triagePolicyLocked().AutoSuppressBlockedBannedP0 {
		return nil
	}
	now := time.Now().UTC()
	h.mu.Lock()
	fuse := h.state.BanFuses[node]
	snapshot, known := h.state.Nodes[node]
	h.mu.Unlock()
	if !known || (snapshot.DryRun != nil && *snapshot.DryRun) {
		return nil
	}
	var folded []model.Event
	for _, ev := range events {
		if isFuseBlockedP0(ev, fuse, now) && h.isSecurityEventLogged(ev.ID) {
			folded = append(folded, ev)
		}
	}
	if len(folded) == 0 {
		return nil
	}
	if err := h.recordBlockedP0Wave(node, folded, &fusedP0Snapshot{fuse: fuse, node: snapshot}); err != nil {
		logError(fmt.Errorf("fused blocked P0 wave: %w", err))
		return nil
	}
	return folded
}
