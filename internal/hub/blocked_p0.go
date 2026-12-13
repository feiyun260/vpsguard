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

func (h *Hub) recordBlockedP0Wave(node string, events []model.Event) error {
	h.blockedP0WaveMu.Lock()
	defer h.blockedP0WaveMu.Unlock()
	lock, err := store.Lock(h.cfg.StateDir, "blocked_p0_waves")
	if err != nil {
		return err
	}
	defer lock.Close()
	now := time.Now().UTC()

	path := filepath.Join(h.cfg.StateDir, blockedP0WaveFile)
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
	// Persist observations before enqueue. A failed enqueue leaves the sources
	// available so the next ingest can retry without consuming the window.
	if err := store.Write(path, waves); err != nil {
		return err
	}
	if len(wave.Sources) < h.swarmMinIPs() || now.Sub(wave.AlertedAt) < window {
		return nil
	}
	digest := []model.Event{{At: now, Rule: SwarmRule, Severity: model.P0, NodeID: node, Message: wave.message(window)}}
	ensureEventIDs(digest)
	if !h.enqueueNotificationBatch(digest, true) {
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
	h.appendSecurityEvent(digest[0])
	return nil
}

func (w blockedP0Wave) message(window time.Duration) string {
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
	return fmt.Sprintf("Blocked and live-banned scan wave: %d distinct IPs in %s; rules: %s; HTTP: %s; paths (%d): %s",
		len(w.Sources), swarmWindowLabel(window), strings.Join(slices.Compact(rules), "/"),
		strings.Join(slices.Compact(statuses), "/"), len(paths), strings.Join(paths[:min(3, len(paths))], ", "))
}
