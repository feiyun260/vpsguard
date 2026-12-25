package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/detector"
	"vpsguard/internal/firewall"
	"vpsguard/internal/model"
	"vpsguard/internal/notify"
	"vpsguard/internal/store"
)

type state struct {
	Offsets        map[string]detector.Offset     `json:"offsets"`
	Counters       map[string]detector.Counter    `json:"counters"`
	Probes         map[string]detector.ProbeTrack `json:"probes,omitempty"`
	Keys           map[string][]string            `json:"keys"`
	Files          map[string]detector.FileMark   `json:"files"`
	LastWebScan    time.Time                      `json:"last_web_scan,omitempty"`
	StaticCooldown map[string]time.Time           `json:"static_cooldown,omitempty"`
	Cooldown       map[string]time.Time           `json:"cooldown"`
	Events         []model.Event                  `json:"events"`
}

func readState(dir string) (state, error) {
	s := state{
		Offsets: make(map[string]detector.Offset), Counters: make(map[string]detector.Counter),
		Probes: make(map[string]detector.ProbeTrack),
		Keys:   make(map[string][]string), Files: make(map[string]detector.FileMark), Cooldown: make(map[string]time.Time),
	}
	err := store.Read(filepath.Join(dir, "agent.json"), &s)
	if err == nil && (s.Offsets == nil || s.Counters == nil || s.Keys == nil || s.Files == nil || s.Cooldown == nil) {
		err = errors.New("invalid agent state")
	}
	if s.Probes == nil {
		s.Probes = make(map[string]detector.ProbeTrack)
	}
	return s, err
}

func saveEvents(dir string, s state, events []model.Event) error {
	s.Events = append(s.Events, events...)
	if len(s.Events) > 512 {
		s.Events = s.Events[len(s.Events)-512:]
	}
	return store.Write(filepath.Join(dir, "agent.json"), s)
}

type Report struct {
	Pending map[string]firewall.Receipt `json:"pending,omitempty"`
	Events  []model.Event               `json:"events"`
	Bans    []model.Ban                 `json:"bans"`
	DryRun  bool                        `json:"dry_run"`
}

type source struct {
	path string
	ssh  bool
}

func logSources(cfg config.Config) ([]source, error) {
	var sources []source
	for i, list := range [][]string{cfg.NginxLogs, cfg.SSHLogs} {
		seen := make(map[string]bool)
		for _, pattern := range list {
			paths, err := filepath.Glob(pattern)
			if err != nil {
				return nil, err
			}
			for _, path := range paths {
				path = filepath.Clean(path)
				if !seen[path] {
					sources = append(sources, source{path: path, ssh: i == 1})
					seen[path] = true
				}
				if len(sources) > 256 {
					return nil, errors.New("log globs match more than 256 sources")
				}
			}
		}
	}
	return sources, nil
}

func (src source) key() string {
	if src.ssh {
		return "ssh:" + src.path
	}
	return "nginx:" + src.path
}

type findings struct {
	events  []model.Event
	keys    map[string]bool
	dropped bool
}

func (f *findings) add(event model.Event) {
	key := notify.Key(event)
	if f.keys[key] {
		return
	}
	if len(f.events) >= 126 {
		f.dropped = true
		if event.Severity == model.P0 {
			for i := len(f.events) - 1; i >= 0; i-- {
				if f.events[i].Severity != model.P0 {
					delete(f.keys, notify.Key(f.events[i]))
					f.events[i] = event
					f.keys[key] = true
					break
				}
			}
		}
		return
	}
	f.keys[key] = true
	f.events = append(f.events, event)
}

func collect(ctx context.Context, cfg config.Config, s *state, now time.Time, forceWebScan bool) ([]model.Event, error) {
	f := findings{keys: make(map[string]bool)}
	network := detector.Network{Config: cfg, Counters: s.Counters, Probes: s.Probes}
	network.Prune(now)
	var result error
	sources, err := logSources(cfg)
	if err != nil {
		result = errors.Join(result, err)
	}
	current := make(map[string]bool)
	remaining := cfg.MaxLogBytes
	for i, src := range sources {
		if ctx.Err() != nil {
			break
		}
		key := src.key()
		current[key] = true
		offset, used, err := detector.ReadLog(src.path, s.Offsets[key], remaining/(len(sources)-i), true, func(raw string) {
			var events []model.Event
			if src.ssh {
				events = network.SSH(raw, now)
			} else {
				events = network.Web(raw, now)
			}
			for _, event := range events {
				f.add(event)
			}
		})
		remaining -= used
		if err == nil {
			s.Offsets[key] = offset
		} else if !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, fmt.Errorf("read log %s: %w", src.path, err))
		}
	}
	if err == nil && ctx.Err() == nil {
		for key := range s.Offsets {
			if !current[key] {
				delete(s.Offsets, key)
			}
		}
	}
	currentKeys := make(map[string]bool)
	for _, path := range cfg.AuthorizedKeys {
		if ctx.Err() != nil {
			break
		}
		currentKeys[path] = true
		previous := s.Keys[path]
		keys, events, err := detector.KeyChanges(path, previous, previous != nil, cfg.SSHKeyAllow, now)
		if err != nil {
			result = errors.Join(result, fmt.Errorf("inspect keys %s: %w", path, err))
			continue
		}
		if keys != nil {
			s.Keys[path] = keys
		} else {
			// Discard null baselines written by earlier versions.
			delete(s.Keys, path)
		}
		for _, event := range events {
			f.add(event)
		}
	}
	if ctx.Err() == nil {
		for path := range s.Keys {
			if !currentKeys[path] {
				delete(s.Keys, path)
			}
		}
	}
	roots := config.CleanWebRoots(cfg.WebRoots)
	shouldScanWeb := len(roots) > 0 && (forceWebScan ||
		s.LastWebScan.IsZero() ||
		now.Before(s.LastWebScan) ||
		now.Sub(s.LastWebScan) >= cfg.EffectiveWebScanInterval())
	if shouldScanWeb {
		window := config.Duration(cfg.WebWindow)
		scanWindow := window
		// Cover back to the previous successful scan plus one poll interval
		// (bounded at 365 days with overflow-safe comparison) so downtime
		// longer than 24h or slow rounds cannot leave a blind gap.
		if !s.LastWebScan.IsZero() && now.After(s.LastWebScan) {
			pad := config.Duration(cfg.PollInterval)
			if pad < time.Second {
				pad = time.Second
			}
			const maxSpan = 365 * 24 * time.Hour
			elapsed := now.Sub(s.LastWebScan)
			needed := maxSpan
			if pad < maxSpan && elapsed < maxSpan-pad {
				needed = elapsed + pad
			}
			if needed > scanWindow {
				scanWindow = needed
			}
		}
		// Keep dedup marks for the full active scanWindow so previously alerted
		// files are not re-reported after downtime; only cap the map when it
		// exceeds 4000 entries (evicting oldest marks first).
		for key, mark := range s.Files {
			if time.Unix(0, mark.MTime).Before(now.Add(-scanWindow)) {
				delete(s.Files, key)
			}
		}
		pruneFileStateCap(s.Files, 4000)
		// The dedicated static scan emits record-only evidence; do not also send
		// general Web findings containing the same private paths.
		owned := map[string]bool{}
		for _, t := range cfg.QuarantineTargets {
			owned[t.StaticDir] = true
		}
		var truncated int
		scanIncomplete := false
		for _, path := range roots {
			if ctx.Err() != nil {
				break
			}
			if err := detector.ScanWebRedacted(ctx, path, scanWindow, now, s.Files, cfg.WebExcludeDirs, owned, f.add); err != nil {
				scanIncomplete = true
				if errors.Is(err, detector.ErrWebRootTooLarge) {
					truncated++
					continue
				}
				result = errors.Join(result, fmt.Errorf("scan web root %s: %w", path, err))
			}
		}
		// Only advance LastWebScan when every root completed without error or
		// entry-cap truncation and the round was not cancelled.
		if ctx.Err() == nil && !scanIncomplete {
			s.LastWebScan = now
		}
		if truncated > 0 {
			// Report incomplete coverage without forwarding any local root paths.
			f.events = append(f.events, detector.Event(now, detector.WebScanLimit, model.P2, "",
				fmt.Sprintf("Web scan incomplete: %d root(s) exceeded the entry cap; configure narrower web_roots", truncated)))
		}
	}
	if f.dropped {
		f.events = append(f.events, detector.Event(now, "EVENT_LIMIT", model.P0, "", "Findings exceeded the per-round event limit"))
	}
	return f.events, errors.Join(result, ctx.Err())
}

func pruneFileStateCap(files map[string]detector.FileMark, keep int) {
	if len(files) <= keep {
		return
	}
	type item struct {
		key   string
		mtime int64
	}
	all := make([]item, 0, len(files))
	for k, m := range files {
		all = append(all, item{key: k, mtime: m.MTime})
	}
	slices.SortFunc(all, func(a, b item) int {
		if a.mtime < b.mtime {
			return -1
		}
		if a.mtime > b.mtime {
			return 1
		}
		return strings.Compare(a.key, b.key)
	})
	for _, drop := range all[:len(all)-keep] {
		delete(files, drop.key)
	}
}

func agentLock(cfg config.Config) (*os.File, error) {
	if len(cfg.QuarantineTargets) > 0 {
		if e := qTrustState(cfg); e != nil {
			return nil, e
		}
	}
	return store.Lock(cfg.StateDir, "agent")
}
func Round(ctx context.Context, cfg config.Config, forceDry bool, now time.Time) (Report, error) {
	return round(ctx, cfg, forceDry, now, false)
}

// RoundOnce runs a single poll and forces a full web_roots scan regardless of
// web_scan_interval, used by `vpsguard agent --once`.
func RoundOnce(ctx context.Context, cfg config.Config, forceDry bool, now time.Time) (Report, error) {
	return round(ctx, cfg, forceDry, now, true)
}

func round(ctx context.Context, cfg config.Config, forceDry bool, now time.Time, forceWebScan bool) (Report, error) {
	lock, err := agentLock(cfg)
	if err != nil {
		return Report{}, err
	}
	report, roundErr := runLocked(ctx, cfg, forceDry, now, forceWebScan)
	roundErr = errors.Join(roundErr, lock.Close())
	if ctx.Err() != nil || report.Bans == nil {
		return report, roundErr
	}
	return report, errors.Join(roundErr, Deliver(ctx, cfg, report, now))
}

type hubAllowlistState struct {
	Version string   `json:"version"`
	Entries []string `json:"entries"`
	// SyncSeq is the monotonically increasing sync generation last applied.
	// A heartbeat response with a lower generation is stale and discarded.
	SyncSeq uint64 `json:"sync_seq,omitempty"`
}

var errAllowlist = errors.New("Hub allowlist missing or invalid: live bans suspended until a verified sync")

func checkedAllowlist(version string, entries []string) (hubAllowlistState, error) {
	if len(entries) > config.MaxAllowlistEntries {
		return hubAllowlistState{}, errAllowlist
	}
	clean := make([]string, 0, len(entries))
	for _, raw := range entries {
		_, canon, err := config.ParseStrictAllow(raw)
		if err != nil {
			return hubAllowlistState{}, errAllowlist
		}
		clean = append(clean, canon)
	}
	if config.AllowlistVersion(clean) != version {
		return hubAllowlistState{}, errAllowlist
	}
	return hubAllowlistState{Version: version, Entries: clean}, nil
}

func readHubAllowlist(cfg config.Config) (hubAllowlistState, error) {
	path := filepath.Join(cfg.StateDir, "hub_allowlist.json")
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) && (cfg.Hub.URL == "" || cfg.Firewall.DryRun || cfg.Firewall.Backend == "noop") {
		return hubAllowlistState{}, nil
	}
	if err != nil || !fi.Mode().IsRegular() {
		return hubAllowlistState{}, errAllowlist
	}
	return readHubAllowlistFile(path)
}

func readHubAllowlistFile(path string) (hubAllowlistState, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return hubAllowlistState{}, nil
	}
	if err != nil || !fi.Mode().IsRegular() {
		return hubAllowlistState{}, errAllowlist
	}
	var st struct {
		Version *string  `json:"version"`
		Entries []string `json:"entries"`
		SyncSeq *uint64  `json:"sync_seq"`
	}
	if err := store.Read(path, &st); err != nil || st.Version == nil || st.Entries == nil {
		return hubAllowlistState{}, errAllowlist
	}
	result, err := checkedAllowlist(*st.Version, st.Entries)
	if err != nil {
		return result, err
	}
	if st.SyncSeq != nil {
		result.SyncSeq = *st.SyncSeq
	}
	return result, nil
}

func saveHubAllowlist(dir string, version string, entries []string) error {
	st, err := checkedAllowlist(version, entries)
	if err != nil {
		return err
	}
	return store.Write(filepath.Join(dir, "hub_allowlist.json"), st)
}

// applyHubAllowlistSync persists a synced allowlist only when its request
// sequence is strictly greater than the generation already applied, discarding
// stale out-of-order heartbeat responses. It is called while holding the agent
// lock. A missing or unreadable cache carries no trusted generation, so the
// freshly validated sync replaces it (this is how a corrupted cache recovers).
func applyHubAllowlistSync(dir string, version string, entries []string, reqSeq uint64) error {
	st, err := checkedAllowlist(version, entries)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "hub_allowlist.json")
	current, readErr := readHubAllowlistFile(path)
	if readErr == nil && reqSeq <= current.SyncSeq {
		return errors.New("stale allowlist sync response discarded")
	}
	st.SyncSeq = reqSeq
	return store.Write(path, st)
}

// advanceAppliedSeq records that a heartbeat was acknowledged as up-to-date
// (204 / no change) for the given request sequence. Advancing the applied
// generation even on a 204 ensures a later stale SyncAllowlist=true response
// with a lower sequence is strictly discarded instead of overwriting the
// confirmed cache.
//
// The 204 only confirms the version this heartbeat carried (reqVersion). If a
// stale response wrote a different snapshot to disk while the 204 was in
// flight, the on-disk version no longer matches reqVersion, so the applied
// generation must NOT be advanced against that foreign snapshot; it returns
// without writing and lets the next heartbeat re-align from the on-disk
// version.
func advanceAppliedSeq(dir string, reqVersion string, reqSeq uint64) error {
	path := filepath.Join(dir, "hub_allowlist.json")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		// No cache has ever been applied; there is nothing to protect yet.
		return nil
	} else if err != nil {
		return err
	}
	current, err := readHubAllowlistFile(path)
	if err != nil {
		return err
	}
	if current.Version != reqVersion || reqSeq <= current.SyncSeq {
		return nil
	}
	current.SyncSeq = reqSeq
	return store.Write(path, current)
}

// syncSeqCounter is persisted separately from the allowlist cache so that a
// request sequence can be allocated even before the first valid sync lands.
type syncSeqCounter struct {
	Next uint64 `json:"next_seq"`
}

// allocateSyncSeq returns the next strictly-increasing request sequence. It is
// called while holding the agent lock, so concurrent or restarted heartbeats
// never reuse a number; the counter is persisted across process restarts.
func allocateSyncSeq(dir string) (uint64, error) {
	path := filepath.Join(dir, "hub_allowlist_seq.json")
	var counter syncSeqCounter
	if err := store.Read(path, &counter); err != nil {
		return 0, err
	}
	counter.Next++
	if err := store.Write(path, counter); err != nil {
		return 0, err
	}
	return counter.Next, nil
}

// selfHosts lists the Hub hosts this node talks to or advertises. The firewall
// guard resolves them so a node can never ban its own Hub, including the case
// where the Hub address is the node's own NAT public address.
func selfHosts(cfg config.Config) []string {
	var hosts []string
	for _, raw := range []string{cfg.Hub.URL, cfg.Hub.PublicURL} {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Hostname() == "" {
			continue
		}
		hosts = append(hosts, parsed.Hostname())
	}
	return hosts
}

func effectiveFirewallConfig(cfg config.Config, hubEntries []string) config.Firewall {
	fw := cfg.Firewall
	merged := make([]string, 0, len(fw.AllowIPs)+len(cfg.IgnoreIPs)+len(hubEntries))
	merged = append(merged, fw.AllowIPs...)
	merged = append(merged, cfg.IgnoreIPs...)
	merged = append(merged, hubEntries...)
	fw.AllowIPs = merged
	return fw
}

func compileIgnorePrefixes(cfg config.Config, hubEntries []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cfg.IgnoreIPs)+len(hubEntries))
	for _, list := range [][]string{cfg.IgnoreIPs, hubEntries} {
		for _, raw := range list {
			if prefix, _, err := config.ParseStrictAllow(raw); err == nil {
				out = append(out, prefix)
			}
		}
	}
	return out
}

func filterIgnoredEvents(events []model.Event, prefixes []netip.Prefix) []model.Event {
	if len(events) == 0 || len(prefixes) == 0 {
		return events
	}
	out := make([]model.Event, 0, len(events))
	for _, ev := range events {
		if ev.TargetIP != "" {
			if addr, err := netip.ParseAddr(ev.TargetIP); err == nil {
				addr = addr.Unmap()
				ignored := false
				for _, p := range prefixes {
					if p.Contains(addr) {
						ignored = true
						break
					}
				}
				if ignored {
					continue
				}
			}
		}
		out = append(out, ev)
	}
	return out
}

func runLocked(ctx context.Context, cfg config.Config, forceDry bool, now time.Time, forceWebScan bool) (Report, error) {
	s, err := readState(cfg.StateDir)
	if err != nil {
		return Report{}, err
	}
	hubAllow, allowErr := readHubAllowlist(cfg)
	manager, err := firewall.Open(cfg.StateDir, effectiveFirewallConfig(cfg, hubAllow.Entries), forceDry, selfHosts(cfg))
	if err != nil {
		return Report{}, err
	}
	if allowErr != nil {
		manager.Suspend(allowErr)
	}
	result := errors.Join(allowErr, manager.Reap(ctx, now))
	events, err := collect(ctx, cfg, &s, now, forceWebScan)
	result = errors.Join(result, err)
	events = filterIgnoredEvents(events, compileIgnorePrefixes(cfg, hubAllow.Entries))
	qEvents, qErr := quarantineRound(ctx, cfg, manager.FilePreview(), now)
	result = errors.Join(result, qErr)
	if s.StaticCooldown == nil {
		s.StaticCooldown = map[string]time.Time{}
	}
	qEvents = notify.Filter(qEvents, s.StaticCooldown, config.Duration(cfg.Cooldown), now)
	events = append(notify.Filter(events, s.Cooldown, config.Duration(cfg.Cooldown), now), qEvents...)
	if allowErr != nil {
		warning := detector.Event(now, "HUB_ALLOWLIST_INVALID", model.P0, "", errAllowlist.Error())
		events = append(events, notify.Filter([]model.Event{warning}, s.Cooldown, config.Duration(cfg.Cooldown), now)...)
	}
	var fuse *model.Event
	if ctx.Err() != nil {
		return Report{}, result
	}
	for i := range events {
		event := &events[i]
		event.NodeID = cfg.NodeID
		if allowErr != nil || !detector.BanEligible(event.Rule) {
			if event.Evidence != nil && event.Evidence.Action == "" {
				event.Evidence.Action = "alert_only"
			}
			continue
		}
		ban, transition, err := manager.Ban(ctx, event.TargetIP, event.Rule, event.Message, config.Duration(cfg.Firewall.TTL), now)
		if err != nil && !errors.Is(err, firewall.ErrProtected) && !errors.Is(err, firewall.ErrAlreadyBanned) {
			result = errors.Join(result, fmt.Errorf("ban %s: %w", event.TargetIP, err))
		}
		event.Ban = ban
		if event.Evidence == nil {
			event.Evidence = &model.EventEvidence{}
		}
		switch {
		case ban != nil && !ban.DryRun:
			event.Evidence.Action = "banned"
		case ban != nil && ban.DryRun:
			event.Evidence.Action = "dry_run"
		case errors.Is(err, firewall.ErrProtected):
			event.Evidence.Action = "protected"
		default:
			event.Evidence.Action = "alert_only"
			// A nil record with no error means the fuse skipped a new ban.
			if err == nil && (event.Rule == detector.SQLI || event.Rule == detector.RCE) {
				event.Evidence.BanFuseSkippedAt = now
			}
		}
		if transition != nil {
			transition.NodeID = cfg.NodeID
			fuse = transition
		}
	}
	if manager.Suspended() && allowErr == nil {
		warning := detector.Event(now, "FIREWALL_SUSPENDED", model.P0, "", "Live rollback protection unavailable; new bans simulated")
		warning.NodeID = cfg.NodeID
		events = append(events, notify.Filter([]model.Event{warning}, s.Cooldown, config.Duration(cfg.Cooldown), now)...)
	}
	if fuse != nil {
		events = append(events, *fuse)
	}
	if err := saveEvents(cfg.StateDir, s, events); err != nil {
		return Report{}, errors.Join(result, err)
	}
	return Report{Events: events, Bans: manager.Active(), DryRun: manager.Dry(), Pending: manager.Pending()}, result
}

func Status(cfg config.Config) (Report, error) {
	lock, err := agentLock(cfg)
	if err != nil {
		return Report{}, err
	}
	defer lock.Close()
	s, err := readState(cfg.StateDir)
	if err != nil {
		return Report{}, err
	}
	hubAllow, allowErr := readHubAllowlist(cfg)
	m, err := firewall.Open(cfg.StateDir, effectiveFirewallConfig(cfg, hubAllow.Entries), false, selfHosts(cfg))
	if err != nil {
		return Report{}, err
	}
	if allowErr != nil {
		m.Suspend(allowErr)
	}
	bans := m.Active()
	slices.SortFunc(bans, func(a, b model.Ban) int { return b.CreatedAt.Compare(a.CreatedAt) })
	return Report{Events: s.Events, Bans: bans, DryRun: m.Dry(), Pending: m.Pending()}, nil
}

// ChangeMode is an explicit local operation, never invoked by a Hub command.
func ChangeMode(ctx context.Context, cfg config.Config, action, id string) error {
	lock, err := agentLock(cfg)
	if err != nil {
		return err
	}
	defer lock.Close()
	allow, allowErr := readHubAllowlist(cfg)
	if action != "enter-dry-run" && allowErr != nil {
		return allowErr
	}
	m, err := firewall.Open(cfg.StateDir, effectiveFirewallConfig(cfg, allow.Entries), false, selfHosts(cfg))
	if err != nil {
		return err
	}
	switch action {
	case "enter-dry-run":
		return m.EnterDryRun(ctx)
	case "resume-live":
		return m.ResumeLive(ctx)
	case "confirm":
		return m.Confirm(id, time.Now())
	default:
		return errors.New("unknown mode operation")
	}
}

func Manage(ctx context.Context, cfg config.Config, action, ip, reason string, ttl time.Duration) (*model.Ban, error) {
	lock, err := agentLock(cfg)
	if err != nil {
		return nil, err
	}
	hubAllow, allowErr := readHubAllowlist(cfg)
	m, err := firewall.Open(cfg.StateDir, effectiveFirewallConfig(cfg, hubAllow.Entries), false, selfHosts(cfg))
	if err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	if allowErr != nil {
		m.Suspend(allowErr)
	}
	var ban *model.Ban
	var events []model.Event
	now := time.Now()
	switch action {
	case "ban":
		var fuse *model.Event
		ban, fuse, err = m.Ban(ctx, ip, firewall.ManualBanRule, reason, ttl, now)
		if ban != nil {
			event := detector.Event(now, firewall.ManualBanRule, model.P2, ban.IP, reason)
			event.Ban, event.NodeID = ban, cfg.NodeID
			events = append(events, event)
		}
		if fuse != nil {
			fuse.NodeID = cfg.NodeID
			events = append(events, *fuse)
		}
	case "unban":
		err = m.Unban(ctx, ip)
	case "cleanup":
		err = m.Cleanup(ctx)
	}
	if len(events) != 0 {
		s, readErr := readState(cfg.StateDir)
		err = errors.Join(err, readErr)
		if readErr == nil {
			err = errors.Join(err, saveEvents(cfg.StateDir, s, events))
		}
	}
	report := Report{Events: events, Bans: m.Active(), DryRun: m.Dry()}
	if closeErr := lock.Close(); closeErr != nil {
		return ban, errors.Join(err, closeErr)
	}
	if errors.Is(err, firewall.ErrAlreadyBanned) {
		return nil, err
	}
	return ban, errors.Join(err, Deliver(ctx, cfg, report, now))
}
