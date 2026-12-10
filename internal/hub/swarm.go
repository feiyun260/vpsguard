package hub

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

// SwarmRule marks a synthesized event: one request path that many distinct
// source IPs probed inside the aggregation window. It exists because a single
// injection dictionary hit by scanners from a dozen countries is one story, not
// a dozen unrelated P0 alerts.
const SwarmRule = "SCAN_SWARM"

const (
	defaultSwarmWindow = 24 * time.Hour
	defaultSwarmMinIPs = 5
	swarmMaxBuckets    = 64
	swarmMaxIPs        = 64
	swarmMaxNodes      = 16
	swarmPathLimit     = 200
)

// swarmRules lists the request-signature rules whose evidence carries a path and
// is worth folding across sources. Volume rules (SCAN_404, ADMIN_BRUTE) already
// aggregate per source and would only add noise here.
var swarmRules = []string{"SQLI", "RCE"}

type swarmIP struct {
	IP string    `json:"ip"`
	At time.Time `json:"at"`
}

type swarmBucket struct {
	Rule      string     `json:"rule"`
	Path      string     `json:"path"`
	Nodes     []string   `json:"nodes,omitempty"`
	IPs       []swarmIP  `json:"ips"`
	AlertedAt *time.Time `json:"alerted_at,omitempty"`
}

func (h *Hub) swarmWindow() time.Duration {
	if d := config.Duration(h.cfg.Hub.SwarmWindow); d > 0 {
		return d
	}
	return defaultSwarmWindow
}

func (h *Hub) swarmMinIPs() int {
	if n := h.cfg.Hub.SwarmMinIPs; n > 0 {
		return n
	}
	return defaultSwarmMinIPs
}

// swarmPath keeps only the path component so the same target stays one bucket
// no matter which payload suffix a scanner appends.
func swarmPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Path != "" {
		raw = u.Path
	} else if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	if len(raw) > swarmPathLimit {
		raw = raw[:swarmPathLimit]
	}
	return raw
}

func swarmWindowLabel(d time.Duration) string {
	if d >= 24*time.Hour && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	if d >= time.Hour && d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return d.Round(time.Minute).String()
}

// detectSwarmLocked folds the incoming batch into per-path buckets and returns at
// most one synthesized P0 event per bucket per window. Caller must hold h.mu.
func (h *Hub) detectSwarmLocked(events []model.Event, now time.Time) []model.Event {
	if !h.cfg.Hub.SwarmDetectEnabled() {
		return nil
	}
	window := h.swarmWindow()
	minIPs := h.swarmMinIPs()
	if h.state.Swarm == nil {
		h.state.Swarm = make(map[string]swarmBucket)
	}
	var out []model.Event
	for i := range events {
		ev := &events[i]
		if ev.TargetIP == "" || ev.Evidence == nil || !slices.Contains(swarmRules, ev.Rule) {
			continue
		}
		path := swarmPath(ev.Evidence.Path)
		if path == "" {
			continue
		}
		key := ev.Rule + "|" + path
		b := h.state.Swarm[key]
		if b.Rule == "" {
			b.Rule = ev.Rule
			b.Path = path
		}
		b.IPs = swarmRecord(b.IPs, ev.TargetIP, now, window)
		if ev.NodeID != "" && !slices.Contains(b.Nodes, ev.NodeID) {
			if len(b.Nodes) < swarmMaxNodes {
				b.Nodes = append(b.Nodes, ev.NodeID)
			}
		}
		if len(b.IPs) >= minIPs && (b.AlertedAt == nil || now.Sub(*b.AlertedAt) >= window) {
			alerted := now
			b.AlertedAt = &alerted
			out = append(out, model.Event{
				At:       now,
				Rule:     SwarmRule,
				Severity: model.P0,
				NodeID:   ev.NodeID,
				Message: fmt.Sprintf("%d distinct source IPs probed %s within %s (%d nodes)",
					len(b.IPs), path, swarmWindowLabel(window), max(1, len(b.Nodes))),
				Evidence: &model.EventEvidence{Method: ev.Evidence.Method, Path: path},
			})
		}
		h.state.Swarm[key] = b
	}
	h.pruneSwarmLocked(now, window)
	return out
}

// swarmRecord appends one source IP, dropping entries that fell out of the window
// and de-duplicating an IP that keeps hammering the same path.
func swarmRecord(ips []swarmIP, ip string, now time.Time, window time.Duration) []swarmIP {
	kept := make([]swarmIP, 0, len(ips)+1)
	for _, e := range ips {
		if now.Sub(e.At) <= window && e.IP != ip {
			kept = append(kept, e)
		}
	}
	kept = append(kept, swarmIP{IP: ip, At: now})
	if len(kept) > swarmMaxIPs {
		kept = kept[len(kept)-swarmMaxIPs:]
	}
	return kept
}

// pruneSwarmLocked drops buckets whose evidence has expired and enforces the
// bucket cap so the hub state file cannot grow without bound.
func (h *Hub) pruneSwarmLocked(now time.Time, window time.Duration) {
	for key, b := range h.state.Swarm {
		live := false
		for _, e := range b.IPs {
			if now.Sub(e.At) <= window {
				live = true
				break
			}
		}
		staleAlert := b.AlertedAt != nil && now.Sub(*b.AlertedAt) > window
		if !live && (b.AlertedAt == nil || staleAlert) {
			delete(h.state.Swarm, key)
		}
	}
	if len(h.state.Swarm) <= swarmMaxBuckets {
		return
	}
	type aged struct {
		key  string
		last time.Time
	}
	all := make([]aged, 0, len(h.state.Swarm))
	for key, b := range h.state.Swarm {
		last := time.Time{}
		for _, e := range b.IPs {
			if e.At.After(last) {
				last = e.At
			}
		}
		all = append(all, aged{key: key, last: last})
	}
	slices.SortFunc(all, func(a, b aged) int { return a.last.Compare(b.last) })
	for _, item := range all[:len(all)-swarmMaxBuckets] {
		delete(h.state.Swarm, item.key)
	}
}
