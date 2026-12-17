package firewall

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

const (
	// PermanentTTL marks an explicit non-expiring ban (still removable via Unban/Cleanup
	// and automatically revoked if the IP later matches an allowlist or active SSH session).
	PermanentTTL time.Duration = -1
	// ManualBanRule identifies the local CLI in persisted ban records.
	ManualBanRule = "MANUAL_BAN"
)

var (
	ErrDryRun        = errors.New("dry-run leaves firewall rules unchanged")
	ErrAlreadyBanned = errors.New("IP is already banned")
)

type registry struct {
	Pending       map[string]Receipt   `json:"pending,omitempty"`
	Simulate      bool                 `json:"simulate,omitempty"`
	Active        map[string]model.Ban `json:"active"`
	Recent        []time.Time          `json:"recent"`
	Fused         bool                 `json:"fused"`
	FirewalldBoot string               `json:"firewalld_boot,omitempty"`
}

// Timed probe and Hub bans carry a rule name distinct from the local CLI.
// Records missing a rule or an expiry keep the independent rollback safeguard.
func usesTTLOnly(ban model.Ban) bool {
	return !ban.Permanent && !ban.ExpiresAt.IsZero() && ban.Rule != "" && ban.Rule != ManualBanRule
}

type Manager struct {
	preview        bool
	checkLive      func(context.Context) error
	arm            func(context.Context, string, string) error
	armed          func(context.Context, string) error
	batch          Receipt
	checked        bool
	guard          Guard
	cfg            config.Firewall
	dry            bool
	suspended      error
	path           string
	state          registry
	selectBackend  func(context.Context, string) (Firewall, error)
	resolve        func(string) (Firewall, error)
	bootID         func() (string, error)
	selected       bool
	backend        Firewall
	backendErr     error
	previewChecked bool
	previewPeers   map[netip.Addr]bool
}

// Open is called only while the caller holds the agent state lock.
// selfHosts lists the Hub hosts whose resolved addresses this node must never
// ban; an empty list still protects the node's own interface addresses.
func Open(dir string, cfg config.Firewall, forceDry bool, selfHosts []string) (*Manager, error) {
	guard, err := NewGuard(cfg.AllowIPs, selfHosts)
	if err != nil {
		return nil, err
	}
	m := &Manager{
		preview: forceDry, guard: guard, cfg: cfg, dry: forceDry || cfg.DryRun || cfg.Backend == "noop",
		path: filepath.Join(dir, "bans.json"), state: registry{Active: make(map[string]model.Ban)},
		selectBackend: Select, resolve: recorded, bootID: readBootID,
		checkLive: livePreflight, arm: armRollback, armed: timerActive,
	}
	if err := store.Read(m.path, &m.state); err != nil {
		return nil, err
	}
	if m.state.Active == nil {
		return nil, errors.New("invalid active ban registry")
	}
	if m.state.Pending == nil {
		m.state.Pending = make(map[string]Receipt)
	}
	for ip, r := range m.state.Pending {
		ban, ok := m.state.Active[ip]
		if !ok || ban.IP != ip || !validBatch(r.ID) || r.Deadline.IsZero() {
			return nil, errors.New("invalid pending rollback")
		}
		// The agent and the independent timer both load through Open. Discard
		// legacy timed receipts without changing the underlying ban or expiry.
		if usesTTLOnly(ban) {
			delete(m.state.Pending, ip)
		}
	}
	if m.state.Simulate {
		m.dry = true
	}
	return m, nil
}

func (m *Manager) Suspended() bool { return m.suspended != nil }

func (m *Manager) FilePreview() bool {
	return m.preview || m.cfg.DryRun || m.state.Simulate || m.Suspended()
}

func (m *Manager) Dry() bool { return m.dry || m.suspended != nil }

// Suspend forbids new rules and reconciliation without blocking safety removals.
func (m *Manager) Suspend(reason error) { m.suspended = reason }

// guarded attaches the protection check to a concrete backend so it can verify
// chain sources against allowlist/self/active peers before moving the shared
// VPSGUARD jump. Wrapped backends are used for the live ban path only.
func (m *Manager) guarded(b Firewall) Firewall {
	if concrete, ok := b.(backend); ok {
		concrete.checkSrc = func(ctx context.Context, ip netip.Addr) error {
			_, err := m.guard.Check(ctx, ip.String(), true)
			return err
		}
		return concrete
	}
	return b
}

func (m *Manager) Active() []model.Ban {
	bans := make([]model.Ban, 0, len(m.state.Active))
	for _, ban := range m.state.Active {
		bans = append(bans, ban)
	}
	return bans
}

func (m *Manager) prune(now time.Time) {
	cutoff := now.Add(-config.Duration(m.cfg.Window))
	keep := m.state.Recent[:0]
	for _, attempt := range m.state.Recent {
		if attempt.After(cutoff) {
			keep = append(keep, attempt)
		}
	}
	m.state.Recent = keep
	if len(keep) < m.cfg.Limit && len(m.state.Active) < 512 {
		m.state.Fused = false
	}
}

// Ban returns a record for newly applied or simulated bans and a one-time
// P0 transition event when the persisted rate fuse opens.
func (m *Manager) Ban(ctx context.Context, raw, rule, reason string, ttl time.Duration, now time.Time) (*model.Ban, *model.Event, error) {
	if !m.dry {
		m.preflight(ctx)
	}
	permanent := ttl == PermanentTTL
	if (!permanent && (ttl < time.Second || ttl > 365*24*time.Hour)) || len(reason) > 512 {
		return nil, nil, errors.New("ban requires TTL 1s–8760h (or permanent) and reason up to 512 bytes")
	}
	ip, err := m.guard.Check(ctx, raw, false)
	if err != nil {
		return nil, nil, err
	}
	// Every caller (automatic rules, manual CLI and remote Hub commands) learns
	// the real state of an existing active ban. Silently returning no record
	// would make the remote ack report an unrelated fuse/back-end failure.
	// A host reboot drops firewalld rules, so refresh that boot marker before
	// trusting a stored record; otherwise a dead rule would be promoted.
	existing, exists := m.state.Active[ip.String()]
	if !m.Dry() && exists && existing.Backend == "firewalld" {
		if err := m.syncFirewalldBoot(); err != nil {
			return nil, nil, err
		}
		existing, exists = m.state.Active[ip.String()]
	}
	// Records past their expiry that the agent has not reaped yet are treated as
	// absent, so a later request re-applies a real kernel rule instead of
	// promoting a stale record into a rule-less permanent ban.
	if exists && (existing.Permanent || existing.ExpiresAt.After(now)) {
		switch {
		case permanent && !existing.Permanent && m.Dry():
			// A simulation never touches the state file; report the widened result
			// without persisting it.
			if !m.previewChecked {
				m.previewChecked = true
				m.previewPeers, _ = m.guard.Peers(ctx)
			}
			if m.previewPeers[ip] {
				return nil, nil, ErrProtected
			}
			simulated := existing
			simulated.Permanent, simulated.ExpiresAt, simulated.DryRun = true, time.Time{}, true
			return &simulated, nil, m.suspended
		case permanent && !existing.Permanent:
			// Widening a live ban to permanent is a new, durable commitment that
			// needs its own pending credential and independent rollback window, so
			// an unconfirmed upgrade can still be revoked. It must NOT reuse an
			// existing batch from the same Manager; a fresh batch ID is required.
			if _, err := m.guard.Check(ctx, ip.String(), true); err != nil {
				return nil, nil, err
			}
			if err := m.removeLegacySSH(ctx, ip, existing.Backend); err != nil {
				return nil, nil, err
			}
			if err := m.newBatch(ctx); err != nil {
				simulated := existing
				simulated.Permanent, simulated.ExpiresAt, simulated.DryRun = true, time.Time{}, true
				return &simulated, nil, err
			}
			// Backend rules carry no TTL (expiry is reaped by the running agent),
			// so widening a live ban to permanent only needs the state record:
			// no duplicate kernel rule and no unban window.
			upgraded := existing
			upgraded.Permanent, upgraded.ExpiresAt = true, time.Time{}
			priorPending, hadPending := m.state.Pending[ip.String()]
			m.state.Pending[ip.String()] = m.batch
			m.state.Active[ip.String()] = upgraded
			if err := store.Write(m.path, m.state); err != nil {
				m.state.Active[ip.String()] = existing
				if hadPending {
					m.state.Pending[ip.String()] = priorPending
				} else {
					delete(m.state.Pending, ip.String())
				}
				m.Suspend(err)
				return nil, nil, err
			}
			return &upgraded, nil, nil
		case existing.Permanent:
			return nil, nil, fmt.Errorf("%w permanently", ErrAlreadyBanned)
		default:
			return nil, nil, fmt.Errorf("%w until %s", ErrAlreadyBanned, existing.ExpiresAt.UTC().Format(time.RFC3339))
		}
	}
	ban := model.Ban{IP: ip.String(), Rule: rule, Reason: reason, CreatedAt: now, Permanent: permanent, Backend: "noop", DryRun: m.Dry()}
	if !permanent {
		ban.ExpiresAt = now.Add(ttl)
	}
	if m.Dry() {
		if !m.previewChecked {
			m.previewChecked = true
			m.previewPeers, _ = m.guard.Peers(ctx)
		}
		if m.previewPeers[ip] {
			return nil, nil, ErrProtected
		}
		return &ban, nil, m.suspended
	}
	m.prune(now)
	if len(m.state.Recent) >= m.cfg.Limit || len(m.state.Active) >= 512 {
		return m.fuse(now)
	}
	if !m.selected {
		m.selected = true
		m.backend, m.backendErr = m.selectBackend(ctx, m.cfg.Backend)
	}
	if m.backendErr != nil {
		return nil, nil, m.backendErr
	}
	target := m.guarded(m.backend)
	if target.Name() == "firewalld" {
		if err := m.syncFirewalldBoot(); err != nil {
			return nil, nil, err
		}
	}
	if _, err := m.guard.Check(ctx, ban.IP, true); err != nil {
		return nil, nil, err
	}
	requiresConfirmation := !usesTTLOnly(ban)
	if requiresConfirmation {
		if err := m.armBatch(ctx); err != nil {
			ban.DryRun = true
			return &ban, nil, err
		}
		m.state.Pending[ban.IP] = m.batch
	} else {
		// An expired record can be replaced before Reap removes its receipt.
		delete(m.state.Pending, ban.IP)
	}
	ban.Backend = target.Name()
	m.state.Recent = append(m.state.Recent, now)
	m.state.Active[ban.IP] = ban
	// Persist the ban and any rollback receipt before invoking a kernel mutation.
	if err := store.Write(m.path, m.state); err != nil {
		m.Suspend(err)
		return nil, nil, err
	}
	// Recheck as close to the IP rule mutation as the backend permits.
	before := func() error {
		if requiresConfirmation {
			if err := m.checkArmed(ctx, m.batch); err != nil {
				return err
			}
		}
		_, err := m.guard.Check(ctx, ban.IP, true)
		return err
	}
	if err := target.ban(ctx, ip, before); err != nil {
		return nil, nil, errors.Join(err, m.remove(ctx, ip.String(), true))
	}
	if len(m.state.Recent) >= m.cfg.Limit || len(m.state.Active) >= 512 {
		_, event, err := m.fuse(now)
		return &ban, event, err
	}
	return &ban, nil, nil
}

func (m *Manager) fuse(now time.Time) (*model.Ban, *model.Event, error) {
	if m.state.Fused {
		return nil, nil, nil
	}
	m.state.Fused = true
	if err := store.Write(m.path, m.state); err != nil {
		return nil, nil, err
	}
	return nil, &model.Event{
		At: now, Rule: "BAN_FUSE", Severity: model.P0,
		Message:  "Automatic and manual bans paused after reaching a rate or active-record limit",
		Evidence: &model.EventEvidence{BanFuseUntil: now.Add(config.Duration(m.cfg.Window))},
	}, nil
}

func (m *Manager) Unban(ctx context.Context, raw string) error {
	if m.dry {
		return ErrDryRun
	}
	return m.remove(ctx, raw, false)
}
func (m *Manager) remove(ctx context.Context, raw string, exact bool) error {
	ip, err := ParseIP(raw)
	if err != nil {
		return err
	}
	ban, exists := m.state.Active[ip.String()]
	if !exists {
		return nil
	}
	if !ban.DryRun {
		target, err := m.resolve(ban.Backend)
		if err != nil {
			return err
		}
		if exact {
			if b, ok := target.(backend); ok {
				if b.Name() == "noop" {
					return errors.New("no rollback backend")
				}
				b.exactOnly = true
				target = b
			}
		}
		if err := target.unban(ctx, ip); err != nil {
			return fmt.Errorf("unban %s via %s: %w", ip, ban.Backend, err)
		}
	}
	receipt, pending := m.state.Pending[ip.String()]
	delete(m.state.Pending, ip.String())
	delete(m.state.Active, ip.String())
	if err := store.Write(m.path, m.state); err != nil {
		m.state.Active[ip.String()] = ban
		if pending {
			m.state.Pending[ip.String()] = receipt
		}
		return err
	}
	return nil
}

func (m *Manager) removeLegacySSH(ctx context.Context, ip netip.Addr, backend string) error {
	target, err := m.resolve(backend)
	if err != nil {
		return err
	}
	if cleaner, ok := target.(interface {
		sweepLegacySSH(context.Context, netip.Addr) error
	}); ok {
		return cleaner.sweepLegacySSH(ctx, ip)
	}
	return nil
}

// reconcilePending revokes any unconfirmed rule whose independent rollback
// guarantee is gone: either its confirmation deadline has passed, or a reboot
// changed the boot ID (or the receipt has no Boot / the current boot ID is
// unreadable). It runs in both live and dry-run modes so a restart can never
// strand a UFW rule that survives the reboot but has no timer to undo it.
func (m *Manager) reconcilePending(ctx context.Context, now time.Time) error {
	if len(m.state.Pending) == 0 {
		return nil
	}
	boot, bootErr := m.bootID()
	var result error
	for ip, r := range m.state.Pending {
		stale := !r.Deadline.After(now)
		if !stale && (r.Boot == "" || bootErr != nil || boot != r.Boot) {
			stale = true
		}
		if stale {
			result = errors.Join(result, m.remove(ctx, ip, true))
		}
	}
	return result
}

// Sweep once per recorded backend, plus the selected backend even with an empty registry.
func (m *Manager) sweepLegacySSH(ctx context.Context) error {
	names := make(map[string]bool)
	for _, ban := range m.state.Active {
		if !ban.DryRun {
			names[ban.Backend] = true
		}
	}
	if !m.selected {
		m.selected = true
		m.backend, m.backendErr = m.selectBackend(ctx, m.cfg.Backend)
	}
	var result error
	if m.backendErr != nil {
		result = m.backendErr
	} else if m.backend != nil {
		names[m.backend.Name()] = true
	}
	for name := range names {
		if err := m.removeLegacySSH(ctx, netip.Addr{}, name); err != nil {
			result = errors.Join(result, fmt.Errorf("sweep legacy TCP/22 rules via %s: %w", name, err))
		}
	}
	return result
}

func (m *Manager) Reap(ctx context.Context, now time.Time) error {
	// Unconfirmed pending rules must be revocable unconditionally: a systemd
	// transient timer does not survive a reboot, and UFW rules do, so a restart
	// (including a dry-run restart) must revoke stale unconfirmed bans instead
	// of leaving a rule with no independent rollback in place.
	reconcileErr := m.reconcilePending(ctx, now)
	if m.dry {
		if !m.preview && len(m.state.Active) > 0 {
			return errors.Join(reconcileErr, errors.New("live rules still tracked: run enter-dry-run to remove and verify them"))
		}
		return reconcileErr
	}
	result := reconcileErr
	// Report a suspension discovered by this reap. A caller that already
	// suspended the manager owns that reason and still needs removal errors.
	if !m.Suspended() {
		m.preflight(ctx)
		result = errors.Join(result, m.suspended)
	}
	if m.suspended == nil {
		result = errors.Join(result, m.sweepLegacySSH(ctx))
	}
	if len(m.state.Active) == 0 {
		return result
	}
	peers, inspectErr := m.guard.Peers(ctx)
	if inspectErr != nil {
		result = errors.Join(result, fmt.Errorf("inspect SSH sessions: %w", inspectErr))
	}
	var candidates []netip.Addr
	for _, ban := range m.Active() {
		ip, err := m.guard.Check(ctx, ban.IP, false)
		expired := !ban.Permanent && !ban.ExpiresAt.After(now)
		if errors.Is(err, ErrProtected) || peers[ip] || expired {
			result = errors.Join(result, m.Unban(ctx, ban.IP))
			continue
		}
		if ban.DryRun || !ip.IsValid() {
			continue
		}
		if m.suspended == nil && err == nil && ban.Backend == "firewalld" && inspectErr == nil {
			candidates = append(candidates, ip)
		}
	}
	if len(candidates) == 0 {
		return result
	}
	if err := m.syncFirewalldBoot(); err != nil {
		return errors.Join(result, err)
	}
	ips := candidates[:0]
	for _, ip := range candidates {
		if _, active := m.state.Active[ip.String()]; active {
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return result
	}
	target, err := m.resolve("firewalld")
	if err != nil {
		return errors.Join(result, err)
	}
	reconciler, ok := target.(interface {
		reconcileRichRules(context.Context, []netip.Addr, func(netip.Addr) error) error
	})
	if !ok {
		return errors.Join(result, errors.New("firewalld reconciliation is unavailable"))
	}
	return errors.Join(result, reconciler.reconcileRichRules(ctx, ips, func(ip netip.Addr) error {
		if err := m.protectRepair(ctx, ip.String()); err != nil {
			return err
		}
		_, err := m.guard.Check(ctx, ip.String(), true)
		return err
	}))
}

func readBootID() (string, error) {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	id := strings.TrimSpace(string(raw))
	if err != nil || len(id) != 36 {
		return "", errors.Join(err, errors.New("cannot verify Linux boot ID"))
	}
	return id, nil
}

// Runtime firewalld bans are recoverable after reload on the same boot.
// A host reboot remains an escape hatch, including when the agent auto-starts.
func (m *Manager) syncFirewalldBoot() error {
	id, err := m.bootID()
	if err != nil {
		return err
	}
	if id == m.state.FirewalldBoot {
		return nil
	}
	next := m.state
	next.FirewalldBoot = id
	if m.state.FirewalldBoot != "" {
		next.Active = maps.Clone(m.state.Active)
		next.Pending = maps.Clone(m.state.Pending)
		for key, ban := range next.Active {
			if ban.Backend == "firewalld" {
				delete(next.Active, key)
				delete(next.Pending, key)
			}
		}
	}
	if err := store.Write(m.path, next); err != nil {
		return err
	}
	m.state = next
	return nil
}

func (m *Manager) Cleanup(ctx context.Context) error {
	if m.dry {
		return ErrDryRun
	}
	result := m.sweepLegacySSH(ctx)
	for _, ban := range m.Active() {
		result = errors.Join(result, m.Unban(ctx, ban.IP))
	}
	return result
}
