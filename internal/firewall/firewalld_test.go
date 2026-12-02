package firewall

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
)

type firewalldMock struct {
	t          *testing.T
	active     string
	configured string
	rules      map[string]map[string]bool
	queried    map[string]int
	added      map[string]int
	failAfter  string
	verifyMiss string
}

func (m *firewalldMock) run(_ context.Context, bin string, args ...string) (string, error) {
	m.t.Helper()
	if bin != "firewall-cmd" {
		m.t.Fatalf("unexpected command %s", bin)
	}
	zone := ""
	if strings.HasPrefix(args[0], "--zone=") {
		zone, args = strings.TrimPrefix(args[0], "--zone="), args[1:]
	}
	if m.rules[zone] == nil {
		m.rules[zone] = make(map[string]bool)
	}
	rules := m.rules[zone]
	switch args[0] {
	case "--get-active-zones":
		return m.active, nil
	case "--get-zones":
		return m.configured, nil
	case "--query-rich-rule":
		m.queried[zone]++
		if rules[args[1]] {
			return "yes\n", nil
		}
		return "no\n", commandStatus(1)
	case "--add-rich-rule":
		m.added[zone]++
		if zone == "" || zone != m.verifyMiss {
			rules[args[1]] = true
		}
		if zone != "" && zone == m.failAfter {
			return "", errors.New("simulated error after rule application")
		}
	case "--remove-rich-rule":
		delete(rules, args[1])
	default:
		m.t.Fatalf("unexpected firewalld arguments: %v", args)
	}
	return "success\n", nil
}

func newFirewalldMock(t *testing.T) *firewalldMock {
	return &firewalldMock{
		t: t, active: "external (default)\n  interfaces: eth0\npublic\n  sources: 192.0.2.0/24\n",
		configured: "external public inactive",
		rules:      make(map[string]map[string]bool), queried: make(map[string]int), added: make(map[string]int),
	}
}

func TestFirewalldMultipleZonesAndRollback(t *testing.T) {
	mock := newFirewalldMock(t)
	fw := backend{name: "firewalld", run: mock.run}
	ctx := context.Background()
	ip := netip.MustParseAddr("2001:db8::123")
	rule := richRule(ip)
	before := func() error { return nil }
	if !strings.Contains(rule, `family="ipv6"`) || !strings.Contains(rule, `address="2001:db8::123"`) ||
		!strings.HasSuffix(rule, `log prefix="VPSGUARD" limit value="1/m" drop`) {
		t.Fatalf("bad IPv6 rich rule: %q", rule)
	}
	mock.failAfter = "public"
	if err := fw.ban(ctx, ip, before); err == nil || mock.rules["external"][rule] || mock.rules["public"][rule] {
		t.Fatalf("partial runtime addition was not rolled back: %v", err)
	}
	mock.failAfter, mock.verifyMiss = "", "public"
	if err := fw.ban(ctx, ip, before); err == nil || mock.rules["external"][rule] || mock.rules["public"][rule] {
		t.Fatalf("missing post-add readback was not rolled back: %v", err)
	}
	mock.verifyMiss = ""
	if err := fw.ban(ctx, ip, before); err != nil || !mock.rules["external"][rule] || !mock.rules["public"][rule] {
		t.Fatalf("multi-zone add: %v", err)
	}
	mock.rules["inactive"] = map[string]bool{rule: true}
	if err := fw.unban(ctx, ip); err != nil || mock.rules["external"][rule] || mock.rules["public"][rule] || mock.rules["inactive"][rule] {
		t.Fatalf("configured-zone cleanup: %v", err)
	}
	mock.active, mock.configured = "", ""
	if err := fw.ban(ctx, ip, before); err != nil || !mock.rules[""][rule] {
		t.Fatalf("default zone fallback: %v", err)
	}
	if err := fw.unban(ctx, ip); err != nil || mock.rules[""][rule] {
		t.Fatalf("default zone cleanup: %v", err)
	}
}

func TestReapRepairsFirewalldReloadAndPreservesRebootEscape(t *testing.T) {
	mock := newFirewalldMock(t)
	fw := backend{name: "firewalld", run: mock.run}
	cfg := config.Defaults().Firewall
	cfg.Backend, cfg.DryRun = "firewalld", false
	dir := t.TempDir()
	boot := "first-boot"
	open := func(dry bool) *Manager {
		t.Helper()
		manager, err := Open(dir, cfg, dry)
		if err != nil {
			t.Fatal(err)
		}
		manager.resolve = func(string) (Firewall, error) { return fw, nil }
		manager.selectBackend = func(context.Context, string) (Firewall, error) { return fw, nil }
		manager.bootID = func() (string, error) { return boot, nil }
		manager.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
		return manager
	}
	ctx := context.Background()
	now := time.Now()
	manager := open(false)
	ip := netip.MustParseAddr("192.0.2.31")
	rule := richRule(ip)
	if ban, _, err := manager.Ban(ctx, ip.String(), "TEST", "test", time.Hour, now); err != nil || ban == nil {
		t.Fatalf("seed runtime rule: %v", err)
	}
	delete(mock.rules["external"], rule)
	delete(mock.rules["public"], rule)
	clear(mock.queried)
	if err := open(true).Reap(ctx, now.Add(time.Minute)); err != nil || len(mock.queried) != 0 {
		t.Fatalf("dry-run inspected or changed firewalld: %v", err)
	}
	manager = open(false)
	calls := 0
	manager.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) {
		calls++
		if calls > 1 {
			return map[netip.Addr]bool{ip: true}, nil
		}
		return nil, nil
	}
	if err := manager.Reap(ctx, now.Add(time.Minute)); !errors.Is(err, ErrProtected) || mock.rules["external"][rule] || mock.rules["public"][rule] {
		t.Fatalf("reconciliation bypassed fresh SSH check: %v", err)
	}
	manager = open(false)
	if err := manager.Reap(ctx, now.Add(time.Minute)); err != nil || !mock.rules["external"][rule] || !mock.rules["public"][rule] {
		t.Fatalf("reload repair: %v", err)
	}
	clear(mock.queried)
	clear(mock.added)
	if err := manager.Reap(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if mock.queried["external"] != 1 || mock.queried["public"] != 1 || len(mock.added) != 0 {
		t.Fatalf("present rules should only be queried: queries=%v adds=%v", mock.queried, mock.added)
	}
	delete(mock.rules["external"], rule)
	delete(mock.rules["public"], rule)
	boot = "second-boot"
	manager = open(false)
	if err := manager.Reap(ctx, now.Add(2*time.Minute)); err != nil || len(manager.Active()) != 0 ||
		mock.rules["external"][rule] || mock.rules["public"][rule] || len(open(false).Active()) != 0 {
		t.Fatalf("old runtime rules were resurrected after reboot: %v", err)
	}
}
