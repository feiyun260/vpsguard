package hub

import (
	"fmt"
	"net/netip"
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
const SwarmRule = model.ScanSwarm

const (
	defaultSwarmWindow = 24 * time.Hour
	defaultSwarmMinIPs = 5
	swarmMaxBuckets    = 64
	// swarmMaxIPs is the hard per-bucket source cap; hub.swarm_min_ips is
	// validated against it so a bucket can always reach its threshold.
	swarmMaxIPs    = 64
	swarmMaxNodes  = 16
	swarmPathLimit = 200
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
	// AlertedCount remembers the source count of the last alert so a much
	// larger wave on the same path can escalate instead of staying silent for
	// the whole window. Missing in older state files, which reads as 0.
	AlertedCount int `json:"alerted_count,omitempty"`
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
// no matter which payload suffix a scanner appends. Path parameters and control
// characters are stripped because the value reaches notification cards, audit
// logs, generic webhooks and the UI.
func swarmPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// Bound the request target to its path before anything else: a query or
	// fragment marker (literal or percent-encoded) sitting inside a path parameter
	// segment must not survive parameter stripping and reappear as path content.
	raw = cutTargetBoundary(raw)
	// Reduce absolute-form / network-path request targets to their path. Doing this
	// by hand instead of url.Parse keeps authority semantics out of the picture:
	// after parameter stripping a plain path could otherwise start with "//" and
	// be re-read as a host.
	if i := schemeEnd(raw); i > 0 {
		// Only a real request-target scheme prefix is authority form; a "://"
		// inside an ordinary path or a matrix parameter must stay part of the path.
		rest := raw[i:]
		j := strings.IndexByte(rest, '/')
		if j < 0 {
			return ""
		}
		raw = rest[j:]
	} else if strings.HasPrefix(raw, "//") {
		rest := raw[2:]
		j := strings.IndexByte(rest, '/')
		if j < 0 {
			return ""
		}
		raw = rest[j:]
	}
	// Strip parameters on the raw form first: an encoded slash inside a parameter
	// value must not become a segment boundary.
	raw = stripPathParams(raw)
	// Percent-decoding then normalizes an encoded separator and an encoded query
	// or fragment boundary. A failed decode keeps the already parameter-stripped
	// raw form: upstream evidence truncation can cut a %XX escape in half, and
	// dropping such a target would silently remove a real hit from aggregation.
	if dec, err := url.PathUnescape(raw); err == nil {
		if i := strings.IndexAny(dec, "?#"); i >= 0 {
			dec = dec[:i]
		}
		raw = stripPathParams(dec)
	}
	// Fail closed: anything that is not a plain absolute path could carry
	// credentials or a host into Message, evidence and outbound channels.
	if !strings.HasPrefix(raw, "/") || strings.ContainsAny(raw, "@\\") {
		return ""
	}
	raw = strings.Map(func(r rune) rune {
		// Drop C0/C1 controls, bidi overrides/isolates, line/paragraph separators
		// and invalid UTF-8 replacements: all of them can spoof card or UI text.
		if r < 32 || (r >= 127 && r <= 159) || r == 0x2028 || r == 0x2029 ||
			(r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0xFFFD {
			return -1
		}
		return r
	}, raw)
	if len(raw) > swarmPathLimit {
		cut := swarmPathLimit
		for cut > 0 && !utf8Start(raw[cut]) {
			cut--
		}
		raw = raw[:cut]
	}
	return raw
}

// cutTargetBoundary truncates a raw request target at the first query or fragment
// marker, including its percent-encoded spellings.
func cutTargetBoundary(raw string) string {
	cut := len(raw)
	for _, sep := range []string{"?", "#", "%3f", "%3F", "%23"} {
		if i := strings.Index(raw, sep); i >= 0 && i < cut {
			cut = i
		}
	}
	return raw[:cut]
}

// schemeEnd returns the length of a leading "scheme://" prefix, or 0 when the
// request target does not start with one.
func schemeEnd(raw string) int {
	i := strings.Index(raw, "://")
	if i <= 0 {
		return 0
	}
	for j, r := range raw[:i] {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case j > 0 && (r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.'):
		default:
			return 0
		}
	}
	return i + 3
}

// stripPathParams drops matrix/path parameters (RFC 3986 path params, e.g.
// /app;jsessionid=... ) so session ids and tokens embedded in a path segment never
// reach Message, evidence or generic webhooks. Both the literal and the
// percent-encoded separator are matched on the raw string: the index is computed
// on the original bytes, so no case-folding byte-length drift can shift the cut.
func stripPathParams(path string) string {
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		cut := len(seg)
		for _, sep := range []string{";", "%3b", "%3B"} {
			if j := strings.Index(seg, sep); j >= 0 && j < cut {
				cut = j
			}
		}
		segs[i] = seg[:cut]
	}
	return strings.Join(segs, "/")
}

// utf8Start reports whether b starts a UTF-8 rune (not a continuation byte).
func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

func swarmWindowLabel(d time.Duration) string {
	if d >= time.Hour && d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return d.Round(time.Minute).String()
}

// swarmSource canonicalizes a source address for bucket identity.
func swarmSource(raw string) string {
	if raw == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap().String()
	}
	return strings.TrimSpace(raw)
}

// swarmStamp decides which clock a source observation belongs to. Agents can be
// offline and replay old events on reconnect, so an event older than the window
// is not evidence of a current wave, and any stamp ahead of the hub clock is
// clamped to now instead of poisoning the bucket.
func swarmStamp(ev model.Event, now time.Time, window time.Duration) (time.Time, bool) {
	stamp := ev.At
	if stamp.IsZero() || stamp.After(now) {
		stamp = now
	}
	if now.Sub(stamp) > window {
		return time.Time{}, false
	}
	return stamp, true
}

// detectSwarmLocked folds the incoming batch into per-path buckets and returns at
// most one synthesized P0 event per bucket. Caller must hold h.mu.
//
// The bucket map is cloned before mutation so a failed store.Write can restore
// the previous state: a shallow map copy would share the same buckets.
func (h *Hub) detectSwarmLocked(events []model.Event, now time.Time) []model.Event {
	if !h.cfg.Hub.SwarmDetectEnabled() {
		return nil
	}
	window := h.swarmWindow()
	minIPs := h.swarmMinIPs()
	buckets := make(map[string]swarmBucket, len(h.state.Swarm)+1)
	for key, b := range h.state.Swarm {
		buckets[key] = b
	}
	var out []model.Event
	for i := range events {
		ev := &events[i]
		if ev.Evidence == nil || !slices.Contains(swarmRules, ev.Rule) {
			continue
		}
		// Normalize so 2001:DB8::1 and 2001:db8::0:1 count as one source, and an
		// IPv4-mapped address cannot inflate the wave.
		ip := swarmSource(ev.TargetIP)
		if ip == "" {
			continue
		}
		path := swarmPath(ev.Evidence.Path)
		if path == "" {
			continue
		}
		stamp, ok := swarmStamp(*ev, now, window)
		if !ok {
			continue
		}
		key := ev.Rule + "|" + path
		b := buckets[key]
		if b.Rule == "" {
			b.Rule = ev.Rule
			b.Path = path
		}
		b.IPs = swarmRecord(b.IPs, ip, stamp, now, window)
		if ev.NodeID != "" && !slices.Contains(b.Nodes, ev.NodeID) && len(b.Nodes) < swarmMaxNodes {
			// Clone before append: b.Nodes shares its backing array with the
			// previous bucket, and a rollback must not see half-written state.
			b.Nodes = append(slices.Clone(b.Nodes), ev.NodeID)
		}
		// Escalate when the wave doubles. Beyond 32 sources (swarmMaxIPs/2) the
		// doubling condition can no longer be met; that ceiling is intentional so
		// one path cannot alert every time a new scanner joins.
		due := len(b.IPs) >= minIPs &&
			(b.AlertedAt == nil || now.Sub(*b.AlertedAt) >= window ||
				(b.AlertedCount > 0 && len(b.IPs) >= b.AlertedCount*2))
		if due {
			alerted := now
			b.AlertedAt = &alerted
			b.AlertedCount = len(b.IPs)
			// Keep the triggering node so the event stays visible in that node's
			// archive; the message names how many nodes took part.
			nodes := max(1, len(b.Nodes))
			msg := fmt.Sprintf("%d distinct source IPs probed %s within %s (%d nodes)", len(b.IPs), path, swarmWindowLabel(window), nodes)
			out = append(out, model.Event{
				At:       now,
				Rule:     SwarmRule,
				Severity: model.P0,
				NodeID:   ev.NodeID,
				Message:  msg,
				Evidence: &model.EventEvidence{Method: ev.Evidence.Method, Path: path},
			})
		}
		buckets[key] = b
	}
	h.state.Swarm = buckets
	h.pruneSwarmLocked(now, window)
	return out
}

// swarmRecord appends one source IP, dropping entries that fell out of the window
// and keeping the newest observation for an IP that keeps hammering the path.
func swarmRecord(ips []swarmIP, ip string, stamp, now time.Time, window time.Duration) []swarmIP {
	kept := make([]swarmIP, 0, len(ips)+1)
	for _, e := range ips {
		if now.Sub(e.At) > window || e.IP == ip {
			continue
		}
		kept = append(kept, e)
	}
	// Out-of-order replays must not roll an IP's timestamp backwards.
	latest := stamp
	for _, e := range ips {
		if e.IP == ip && e.At.After(latest) {
			latest = e.At
		}
	}
	kept = append(kept, swarmIP{IP: ip, At: latest})
	if len(kept) > swarmMaxIPs {
		kept = kept[len(kept)-swarmMaxIPs:]
	}
	return kept
}

// pruneSwarmLocked drops buckets with no live evidence and enforces the bucket cap
// so the hub state file cannot grow without bound. Under a path flood the
// buckets that never alerted are evicted first, keeping real findings visible.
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
		key     string
		last    time.Time
		alerted bool
	}
	all := make([]aged, 0, len(h.state.Swarm))
	for key, b := range h.state.Swarm {
		last := time.Time{}
		for _, e := range b.IPs {
			if e.At.After(last) {
				last = e.At
			}
		}
		cooling := b.AlertedAt != nil && now.Sub(*b.AlertedAt) < window
		all = append(all, aged{key: key, last: last, alerted: cooling})
	}
	slices.SortFunc(all, func(a, b aged) int {
		if a.alerted != b.alerted {
			if a.alerted {
				return 1
			}
			return -1
		}
		return a.last.Compare(b.last)
	})
	// When every slot is inside its cooldown, a brand-new path can still be
	// evicted under extreme flooding; that is the accepted cost of the bucket cap.
	for _, item := range all[:len(all)-swarmMaxBuckets] {
		delete(h.state.Swarm, item.key)
	}
}
