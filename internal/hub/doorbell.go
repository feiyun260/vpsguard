package hub

import (
	"strings"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
	"vpsguard/internal/notify"
)

const maxNotifyCooldownEntries = 4096
const maxChannelCooldown = time.Duration(config.MaxChannelCooldownSeconds) * time.Second

func channelUsesOwnCooldown(ch config.Channel) bool {
	return ch.AllowsDoorbellDedup() && (ch.DedupByNodeIP || ch.CooldownSeconds > 0)
}

// channelCooldown is the effective window for non-P0 events. P0 always uses notifyCooldown.
func channelCooldown(ch config.Channel) time.Duration {
	if !ch.AllowsDoorbellDedup() || ch.CooldownSeconds < config.MinChannelCooldownSeconds {
		return notifyCooldown
	}
	// Clamp before converting to a duration in case a direct caller bypassed validation.
	if ch.CooldownSeconds > config.MaxChannelCooldownSeconds {
		return maxChannelCooldown
	}
	return time.Duration(ch.CooldownSeconds) * time.Second
}

const doorbellFoldPrefix = "fold\x00"

// channelDedupKey is only used by the opted-in generic webhook cooldown table.
func channelDedupKey(ch config.Channel, ev model.Event) string {
	key := notify.Key(ev)
	if ev.Severity == model.P0 || ev.Evidence == nil || (ev.Rule != "SCAN_404" && ev.Rule != "SENSITIVE_PROBE") {
		return key
	}
	switch status := ev.Evidence.Status; status {
	case 403, 404, 444:
		if ch.DedupByNodeIP && ev.NodeID != "" && ev.TargetIP != "" {
			return doorbellFoldPrefix + ev.NodeID + "\x00" + ev.TargetIP
		}
		return key
	default:
		// A failed or unknown response must not suppress a later 2xx finding, even without a source IP.
		if 200 <= status && status < 300 {
			return "highrisk2xx\x00" + key
		}
		return "highrisk\x00" + key
	}
}

// notificationCooldownLocked chooses the same table, key and window for lookup and insertion.
func (h *Hub) notificationCooldownLocked(ch config.Channel, ev model.Event) (map[string]time.Time, string, time.Duration, bool) {
	prefix := ch.ID + "\x00" + ev.NodeID + "\x00"
	if ev.Severity != model.P0 && channelUsesOwnCooldown(ch) {
		key := channelDedupKey(ch, ev)
		return h.doorbellCooldown, prefix + key, channelCooldown(ch), strings.HasPrefix(key, doorbellFoldPrefix)
	}
	// The swarm detector already limits repeat aggregates. Keep both reserved
	// coverage streams outside the ordinary notification cooldown.
	if ev.Rule == SwarmRule || (ev.Rule == model.StaticQuarantine && ev.Severity == model.P0) {
		return h.notifyCooldown, prefix + notify.Key(ev), 0, false
	}
	return h.notifyCooldown, prefix + notify.Key(ev), notifyCooldown, false
}

func (h *Hub) evictDoorbellCooldownLocked(now time.Time) {
	if len(h.doorbellCooldown) == 0 {
		return
	}
	windows := make(map[string]time.Duration, len(h.channels))
	for _, ch := range h.channels {
		if channelUsesOwnCooldown(ch) {
			windows[ch.ID] = channelCooldown(ch)
		}
	}
	for key, sentAt := range h.doorbellCooldown {
		id, _, _ := strings.Cut(key, "\x00")
		window := windows[id]
		if window == 0 {
			window = notifyCooldown
		}
		if now.Sub(sentAt) >= window {
			delete(h.doorbellCooldown, key)
		}
	}
}

func evictOldestCooldown(table map[string]time.Time) {
	var oldest string
	var at time.Time
	for key, sentAt := range table {
		if oldest == "" || sentAt.Before(at) {
			oldest, at = key, sentAt
		}
	}
	delete(table, oldest)
}
