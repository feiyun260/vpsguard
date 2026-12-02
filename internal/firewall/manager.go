package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

var ErrDryRun = errors.New("dry-run leaves firewall rules unchanged")

type registry struct {
	Active map[string]model.Ban `json:"active"`
	Recent []time.Time          `json:"recent"`
	Fused  bool                 `json:"fused"`
}

type Manager struct {
	guard          Guard
	cfg            config.Firewall
	dry            bool
	path           string
	state          registry
	selectBackend  func(context.Context, string) (Firewall, error)
	resolve        func(string) (Firewall, error)
	selected       bool
	backend        Firewall
	backendErr     error
	previewChecked bool
	previewPeers   map[netip.Addr]bool
}

// Open is called only while the caller holds the agent state lock.
func Open(dir string, cfg config.Firewall, forceDry bool) (*Manager, error) {
	guard, err := NewGuard(cfg.AllowIPs)
	if err != nil {
		return nil, err
	}
	m := &Manager{
		guard: guard, cfg: cfg, dry: forceDry || cfg.DryRun || cfg.Backend == "noop",
		path: filepath.Join(dir, "bans.json"), state: registry{Active: make(map[string]model.Ban)},
		selectBackend: Select, resolve: recorded,
	}
	if err := store.Read(m.path, &m.state); err != nil {
		return nil, err
	}
	if m.state.Active == nil {
		return nil, errors.New("invalid active ban registry")
	}
	return m, nil
}

func (m *Manager) Dry() bool { return m.dry }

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
	if ttl < time.Second || ttl > 365*24*time.Hour || len(reason) > 512 {
		return nil, nil, errors.New("ban requires TTL 1s–8760h and reason up to 512 bytes")
	}
	ip, err := m.guard.Check(ctx, raw, false)
	if err != nil {
		return nil, nil, err
	}
	if _, exists := m.state.Active[ip.String()]; exists {
		return nil, nil, nil
	}
	ban := model.Ban{IP: ip.String(), Rule: rule, Reason: reason, CreatedAt: now, ExpiresAt: now.Add(ttl), Backend: "noop", DryRun: m.dry}
	if m.dry {
		if !m.previewChecked {
			m.previewChecked = true
			m.previewPeers, _ = m.guard.Peers(ctx)
		}
		if m.previewPeers[ip] {
			return nil, nil, ErrProtected
		}
		return &ban, nil, nil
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
	target := m.backend
	if _, err := m.guard.Check(ctx, ban.IP, true); err != nil {
		return nil, nil, err
	}
	ban.Backend = target.Name()
	m.state.Recent = append(m.state.Recent, now)
	m.state.Active[ban.IP] = ban
	// Persist the rollback record before invoking a kernel mutation.
	if err := store.Write(m.path, m.state); err != nil {
		return nil, nil, err
	}
	// Recheck as close to the IP rule mutation as the backend permits.
	before := func() error {
		_, err := m.guard.Check(ctx, ban.IP, true)
		return err
	}
	if err := target.ban(ctx, ip, before); err != nil {
		return nil, nil, errors.Join(err, m.Unban(ctx, ip.String()))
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
		Message: "Automatic and manual bans paused after reaching a rate or active-record limit",
	}, nil
}

func (m *Manager) Unban(ctx context.Context, raw string) error {
	if m.dry {
		return ErrDryRun
	}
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
		if err := target.unban(ctx, ip); err != nil {
			return fmt.Errorf("unban %s via %s: %w", ip, ban.Backend, err)
		}
	}
	delete(m.state.Active, ip.String())
	if err := store.Write(m.path, m.state); err != nil {
		m.state.Active[ip.String()] = ban
		return err
	}
	return nil
}

func (m *Manager) Reap(ctx context.Context, now time.Time) error {
	if m.dry || len(m.state.Active) == 0 {
		return nil
	}
	peers, inspectErr := m.guard.Peers(ctx)
	var result error
	if inspectErr != nil {
		result = fmt.Errorf("inspect SSH sessions: %w", inspectErr)
	}
	for _, ban := range m.Active() {
		ip, err := m.guard.Check(ctx, ban.IP, false)
		if errors.Is(err, ErrProtected) || peers[ip] || !ban.ExpiresAt.After(now) {
			result = errors.Join(result, m.Unban(ctx, ban.IP))
		}
	}
	return result
}

func (m *Manager) Cleanup(ctx context.Context) error {
	if m.dry {
		return ErrDryRun
	}
	var result error
	for _, ban := range m.Active() {
		result = errors.Join(result, m.Unban(ctx, ban.IP))
	}
	return result
}

func (m *Manager) Inspect(ctx context.Context) (map[netip.Addr]bool, error) {
	return m.guard.Peers(ctx)
}
