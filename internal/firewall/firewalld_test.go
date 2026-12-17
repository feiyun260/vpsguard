package firewall

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/netip"
	"slices"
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
	failRemove string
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
	case "--list-rich-rules":
		var lines []string
		for rule := range rules {
			lines = append(lines, rule)
		}
		slices.Sort(lines)
		return strings.Join(lines, "\n"), nil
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
		if args[1] == m.failRemove {
			return "", errors.New("simulated removal failure")
		}
		delete(rules, args[1])
	default:
		m.t.Fatalf("unexpected firewalld arguments: %v", args)
	}
	return "success\n", nil
}

func TestFirewalldLogsNonLegacyAllowOnce(t *testing.T) {
	mock := newFirewalldMock(t)
	ip := netip.MustParseAddr("192.0.2.199")
	rule := strings.Replace(legacyRichSSH(ip), `priority="-101"`, `priority="-102"`, 1)
	mock.rules["public"] = map[string]bool{rule: true}
	t.Cleanup(func() { loggedNonLegacyRichSSH.Delete([2]string{"public", rule}) })
	b := backend{name: "firewalld", run: mock.run}
	var output bytes.Buffer
	logger := log.Default()
	saved := logger.Writer()
	t.Cleanup(func() { logger.SetOutput(saved) })
	logger.SetOutput(&output)
	for range 2 {
		if err := b.sweepRichSSH(context.Background(), netip.Addr{}); err != nil {
			t.Fatal(err)
		}
	}
	if !mock.rules["public"][rule] || strings.Count(output.String(), "skipping non-legacy TCP/22") != 1 {
		t.Fatalf("expected the rule left intact and one log: %s", &output)
	}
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
	rules := []string{richRule(ip)}
	before := func() error { return nil }
	if !strings.Contains(rule, `family="ipv6"`) || !strings.Contains(rule, `address="2001:db8::123"`) ||
		!strings.HasSuffix(rule, `log prefix="VPSGUARD" limit value="1/m" drop`) {
		t.Fatalf("bad IPv6 rich rule: %q", rule)
	}
	anyPresent := func(zone string) bool {
		for _, owned := range rules {
			if mock.rules[zone][owned] {
				return true
			}
		}
		return false
	}
	allPresent := func(zone string) bool {
		for _, owned := range rules {
			if !mock.rules[zone][owned] {
				return false
			}
		}
		return true
	}
	mock.failAfter = "public"
	if err := fw.ban(ctx, ip, before); err == nil || anyPresent("external") || anyPresent("public") {
		t.Fatalf("partial runtime addition was not rolled back: %v", err)
	}
	mock.failAfter, mock.verifyMiss = "", "public"
	if err := fw.ban(ctx, ip, before); err == nil || anyPresent("external") || anyPresent("public") {
		t.Fatalf("missing post-add readback was not rolled back: %v", err)
	}
	mock.verifyMiss = ""
	if err := fw.ban(ctx, ip, before); err != nil || !allPresent("external") || !allPresent("public") {
		t.Fatalf("multi-zone add: %v", err)
	}
	mock.rules["inactive"] = map[string]bool{}
	for _, owned := range rules {
		mock.rules["inactive"][owned] = true
	}
	if err := fw.unban(ctx, ip); err != nil || anyPresent("external") || anyPresent("public") || anyPresent("inactive") {
		t.Fatalf("configured-zone cleanup: %v", err)
	}
	mock.active, mock.configured = "", ""
	if err := fw.ban(ctx, ip, before); err != nil || !allPresent("") {
		t.Fatalf("default zone fallback: %v", err)
	}
	if err := fw.unban(ctx, ip); err != nil || anyPresent("") {
		t.Fatalf("default zone cleanup: %v", err)
	}
}

func TestFirewalldUnbanRemovesOnlyExactTrackedRules(t *testing.T) {
	mock := newFirewalldMock(t)
	fw := backend{name: "firewalld", run: mock.run}
	ip := netip.MustParseAddr("192.0.2.31")
	legacy, deny := legacyRichSSH(ip), richRule(ip)
	orphan := legacyRichSSH(netip.MustParseAddr("192.0.2.32"))
	unrelated := strings.Replace(legacy, `priority="-101"`, `priority="-102"`, 1)
	mock.rules["public"] = map[string]bool{legacy: true, deny: true, unrelated: true, orphan: true}
	mock.failRemove = legacy
	if err := fw.unban(context.Background(), ip); err == nil || mock.rules["public"][deny] {
		t.Fatalf("legacy removal failure must surface but not block deletion of the owned deny: %v", err)
	}
	mock.failRemove = ""
	if err := fw.unban(context.Background(), ip); err != nil || mock.rules["public"][legacy] || mock.rules["public"][deny] || !mock.rules["public"][unrelated] || mock.rules["public"][orphan] {
		t.Fatalf("unban must remove both tracked rules and leave another source alone: %v", err)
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
		manager, err := openGuardedTest(dir, cfg, dry, nil)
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
	rules := []string{richRule(ip)}
	if ban, _, err := manager.Ban(ctx, ip.String(), "REMOTE_BAN", "test", time.Hour, now); err != nil || ban == nil {
		t.Fatalf("seed runtime rule: %v", err)
	}
	drop := func() {
		for _, rule := range rules {
			delete(mock.rules["external"], rule)
			delete(mock.rules["public"], rule)
		}
	}
	present := func() bool {
		for _, rule := range rules {
			if !mock.rules["external"][rule] || !mock.rules["public"][rule] {
				return false
			}
		}
		return true
	}
	drop()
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
	if err := manager.Reap(ctx, now.Add(time.Minute)); !errors.Is(err, ErrProtected) || present() {
		t.Fatalf("reconciliation bypassed fresh SSH check: %v", err)
	}
	manager = open(false)
	manager.arm = func(context.Context, string, string) error {
		return errors.New("timed remote repair must not need a timer")
	}
	if err := manager.Reap(ctx, now.Add(3*time.Minute)); err != nil || !present() || len(manager.Pending()) != 0 {
		t.Fatalf("reload repair: pending=%v err=%v", manager.Pending(), err)
	}
	legacy := legacyRichSSH(ip)
	mock.rules["inactive"] = map[string]bool{legacy: true}
	mock.rules["external"][legacy] = true
	mock.failRemove = legacy
	drop()
	if err := manager.Reap(ctx, now.Add(time.Minute)); err == nil || !mock.rules["external"][legacy] || !present() {
		t.Fatalf("failed legacy cleanup must surface and retain the drop: %v", err)
	}
	mock.failRemove = ""
	other := strings.Replace(legacy, `priority="-101"`, `priority="-102"`, 1)
	mock.rules["external"][other] = true
	if err := manager.Reap(ctx, now.Add(time.Minute)); err != nil || !mock.rules["external"][other] || mock.rules["external"][legacy] || !present() {
		t.Fatalf("unrelated allow must survive without blocking cleanup or drop repair: %v", err)
	}
	delete(mock.rules["external"], other)
	clear(mock.queried)
	clear(mock.added)
	if err := manager.Reap(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if mock.rules["external"][legacy] || mock.rules["inactive"][legacy] || !present() || len(mock.added) != 0 {
		t.Fatalf("reap must remove legacy allows, including inactive zones, without recreating grants or dropping bans")
	}
	drop()
	boot = "second-boot"
	manager = open(false)
	if err := manager.Reap(ctx, now.Add(4*time.Minute)); err != nil || len(manager.Active()) != 0 ||
		present() || len(open(false).Active()) != 0 {
		t.Fatalf("old runtime rules were resurrected after reboot: %v", err)
	}
}
