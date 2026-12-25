package hub

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"vpsguard/internal/model"
)

const (
	repeatSourceWindow   = 24 * time.Hour
	repeatSourceMinNodes = 3
	repeatSourceMaxIPs   = 256
	repeatSourceMaxHits  = 64
	repeatSourceMaxList  = 16
	repeatSourcesFile    = "repeat_sources.json"
)

// RepeatSource summarizes a public source IP that triggered live-banned P0
// alerts across multiple distinct per-node-token authenticated nodes within
// the rolling 24h window. Count reflects retained hits (capped at 64/IP).
type RepeatSource struct {
	IP       string    `json:"ip"`
	Nodes    []string  `json:"nodes"`
	Rules    []string  `json:"rules"`
	Count    int       `json:"count"`
	LastSeen time.Time `json:"last_seen"`
}

type repeatHit struct {
	EventID string    `json:"event_id,omitempty"`
	NodeID  string    `json:"node_id"`
	Rule    string    `json:"rule"`
	At      time.Time `json:"at"`
}

type repeatSourcesDisk struct {
	PerNodeTokenVerified bool                   `json:"per_node_token_verified"`
	Hits                 map[string][]repeatHit `json:"hits"`
}

func isRealFirewallBackend(backend string) bool {
	switch backend {
	case "ufw", "firewalld", "iptables":
		return true
	default:
		return false
	}
}

func parsePublicRepeatIP(raw string) (netip.Addr, bool) {
	if raw == "" || isHubProtectedIP(raw) {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// isLiveBannedRepeatEvent requires strict, consistent live-ban proof:
// ev.Ban must be present, non-dry-run, use a real Linux firewall backend
// (ufw/firewalld/iptables), carry a non-empty Ban.IP equal to ip, and not
// conflict with ev.Evidence.Action.
func isLiveBannedRepeatEvent(ev model.Event, ip netip.Addr) bool {
	if ev.Severity != model.P0 || ev.NodeID == "" || ev.Rule == "" || ev.Rule == model.ScanSwarm {
		return false
	}
	if ev.Ban == nil || ev.Ban.DryRun || !isRealFirewallBackend(ev.Ban.Backend) || ev.Ban.IP == "" {
		return false
	}
	banAddr, err := netip.ParseAddr(ev.Ban.IP)
	if err != nil || banAddr.Zone() != "" || banAddr.Unmap() != ip {
		return false
	}
	if ev.Evidence != nil && ev.Evidence.Action != "" && ev.Evidence.Action != "banned" {
		return false
	}
	return true
}

// loadRepeatSources restores only Hub-verified per-node-token cross-node hits
// persisted in StateDir/repeat_sources.json. It never derives cross-node trust
// from historical security_events.jsonl (which lacks ingestion auth-mode proof).
func (h *Hub) loadRepeatSources() error {
	h.repeatMu.Lock()
	defer h.repeatMu.Unlock()
	h.repeatHits = make(map[string][]repeatHit)
	if len(h.cfg.Hub.NodeTokens) == 0 {
		return nil
	}
	p := filepath.Join(h.cfg.StateDir, repeatSourcesFile)
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var disk repeatSourcesDisk
	if err := json.Unmarshal(b, &disk); err != nil {
		logError(fmt.Errorf("load repeat_sources.json: %w", err))
		return nil
	}
	if !disk.PerNodeTokenVerified || len(disk.Hits) == 0 {
		return nil
	}
	cutoff := h.startedAt.UTC().Add(-repeatSourceWindow)
	for rawIP, hits := range disk.Hits {
		addr, ok := parsePublicRepeatIP(rawIP)
		if !ok {
			continue
		}
		ipKey := addr.String()
		var kept []repeatHit
		for _, hit := range hits {
			if hit.NodeID == "" || hit.Rule == "" || hit.At.IsZero() || hit.At.Before(cutoff) {
				continue
			}
			kept = append(kept, hit)
		}
		if len(kept) > repeatSourceMaxHits {
			kept = kept[len(kept)-repeatSourceMaxHits:]
		}
		if len(kept) > 0 {
			if len(h.repeatHits) >= repeatSourceMaxIPs {
				break
			}
			h.repeatHits[ipKey] = kept
		}
	}
	return nil
}

func (h *Hub) recordRepeatSource(ev model.Event, now time.Time, authNodeID string) {
	// Cross-node attribution requires BOTH per-node token config AND explicit
	// per-request proof that authNodeID matches ev.NodeID (never empty/shared
	// write_token and never mismatched across concurrent batches).
	if authNodeID == "" || ev.NodeID != authNodeID || len(h.cfg.Hub.NodeTokens) == 0 {
		return
	}
	addr, ok := parsePublicRepeatIP(ev.TargetIP)
	if !ok || !isLiveBannedRepeatEvent(ev, addr) {
		return
	}
	at := ev.At.UTC()
	if at.IsZero() {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.Add(-repeatSourceWindow)
	if at.Before(cutoff) || at.After(now.Add(5*time.Minute)) {
		return
	}
	ipKey := addr.String()

	h.repeatMu.Lock()
	if h.repeatHits == nil {
		h.repeatHits = make(map[string][]repeatHit)
	}
	h.pruneRepeatLocked(cutoff)
	hits := h.repeatHits[ipKey]
	for _, existing := range hits {
		if (ev.ID != "" && existing.EventID == ev.ID) ||
			(existing.NodeID == ev.NodeID && existing.Rule == ev.Rule && existing.At.Equal(at)) {
			h.repeatMu.Unlock()
			return
		}
	}
	if len(hits) == 0 && len(h.repeatHits) >= repeatSourceMaxIPs {
		evictRepeatIPLocked(h.repeatHits)
	}
	hits = append(hits, repeatHit{
		EventID: ev.ID,
		NodeID:  ev.NodeID,
		Rule:    ev.Rule,
		At:      at,
	})
	if len(hits) > repeatSourceMaxHits {
		hits = hits[len(hits)-repeatSourceMaxHits:]
	}
	h.repeatHits[ipKey] = hits
	payload := repeatSourcesDisk{
		PerNodeTokenVerified: true,
		Hits:                 h.repeatHits,
	}
	if err := h.atomicWriteJSON("repeat_sources", repeatSourcesFile, payload); err != nil {
		logError(fmt.Errorf("persist repeat_sources.json: %w", err))
	}
	h.repeatMu.Unlock()
}

func (h *Hub) pruneRepeatLocked(cutoff time.Time) {
	for ip, hits := range h.repeatHits {
		kept := hits[:0]
		for _, hit := range hits {
			if !hit.At.Before(cutoff) {
				kept = append(kept, hit)
			}
		}
		if len(kept) == 0 {
			delete(h.repeatHits, ip)
		} else {
			h.repeatHits[ip] = kept
		}
	}
}

func evictRepeatIPLocked(m map[string][]repeatHit) {
	var oldestIP string
	var oldestAt time.Time
	for ip, hits := range m {
		var latest time.Time
		for _, h := range hits {
			if h.At.After(latest) {
				latest = h.At
			}
		}
		if oldestIP == "" || latest.Before(oldestAt) {
			oldestIP = ip
			oldestAt = latest
		}
	}
	if oldestIP != "" {
		delete(m, oldestIP)
	}
}

func (h *Hub) repeatSourcesSnapshot(now time.Time) []RepeatSource {
	if len(h.cfg.Hub.NodeTokens) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.Add(-repeatSourceWindow)

	h.repeatMu.Lock()
	if len(h.repeatHits) == 0 {
		h.repeatMu.Unlock()
		return nil
	}
	h.pruneRepeatLocked(cutoff)
	type agg struct {
		nodes    map[string]bool
		rules    map[string]bool
		count    int
		lastSeen time.Time
	}
	byIP := make(map[string]*agg)
	for ip, hits := range h.repeatHits {
		a := &agg{nodes: make(map[string]bool), rules: make(map[string]bool)}
		for _, hit := range hits {
			a.nodes[hit.NodeID] = true
			a.rules[hit.Rule] = true
			a.count++
			if hit.At.After(a.lastSeen) {
				a.lastSeen = hit.At
			}
		}
		if len(a.nodes) >= repeatSourceMinNodes {
			byIP[ip] = a
		}
	}
	h.repeatMu.Unlock()

	if len(byIP) == 0 {
		return nil
	}
	out := make([]RepeatSource, 0, len(byIP))
	for ip, a := range byIP {
		if h.isAllowlistedIP(ip) {
			continue
		}
		nodes := make([]string, 0, len(a.nodes))
		for n := range a.nodes {
			nodes = append(nodes, n)
		}
		slices.SortFunc(nodes, compareNodeID)
		rules := make([]string, 0, len(a.rules))
		for r := range a.rules {
			rules = append(rules, r)
		}
		slices.Sort(rules)
		out = append(out, RepeatSource{
			IP:       ip,
			Nodes:    nodes,
			Rules:    rules,
			Count:    a.count,
			LastSeen: a.lastSeen,
		})
	}
	slices.SortFunc(out, func(a, b RepeatSource) int {
		if len(a.Nodes) != len(b.Nodes) {
			if len(a.Nodes) > len(b.Nodes) {
				return -1
			}
			return 1
		}
		if a.Count != b.Count {
			if a.Count > b.Count {
				return -1
			}
			return 1
		}
		if !a.LastSeen.Equal(b.LastSeen) {
			if a.LastSeen.After(b.LastSeen) {
				return -1
			}
			return 1
		}
		if a.IP < b.IP {
			return -1
		}
		if a.IP > b.IP {
			return 1
		}
		return 0
	})
	if len(out) > repeatSourceMaxList {
		out = out[:repeatSourceMaxList]
	}
	return out
}
