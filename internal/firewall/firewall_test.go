package firewall

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
)

func TestGuardProtectsPrivateLocalCIDRAndSSH(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "192.0.2.140 40012 192.0.2.200 22")
	t.Setenv("SSH_CLIENT", "192.0.2.141 40013 22")
	g, err := NewGuard([]string{"198.51.100.0/24", "2001:db8:1::/48", "::ffff:203.0.113.0/120"})
	if err != nil {
		t.Fatal(err)
	}
	g.Peers = func(context.Context) (map[netip.Addr]bool, error) {
		return map[netip.Addr]bool{netip.MustParseAddr("192.0.2.142"): true}, nil
	}
	ctx := context.Background()
	for _, ip := range []string{"127.9.8.7", "::1", "10.1.2.3", "172.16.5.2", "192.168.1.1", "fd00::1", "169.254.1.1",
		"fe80::24", "198.51.100.123", "2001:db8:1::8", "::ffff:127.0.0.1", "203.0.113.55", "192.0.2.140", "192.0.2.141", "192.0.2.142"} {
		if _, err := g.Check(ctx, ip, true); !errors.Is(err, ErrProtected) {
			t.Errorf("%s should be protected: %v", ip, err)
		}
	}
	for _, ip := range []string{"192.0.2.3;flag", "192.0.2.3/32", "192.0.2.3\nflag", "2001:db8::1%eth0", "--help", " 192.0.2.3"} {
		if _, err := g.Check(ctx, ip, true); err == nil {
			t.Errorf("accepted invalid literal %q", ip)
		}
	}
	if addr, err := g.Check(ctx, "::ffff:192.0.2.3", true); err != nil || addr.String() != "192.0.2.3" {
		t.Fatalf("normalization: %v %v", addr, err)
	}
	g.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, errors.New("unavailable") }
	if _, err := g.Check(ctx, "192.0.2.3", true); err == nil {
		t.Fatal("allowed live ban with unavailable SSH inspection")
	}
}

type memoryFirewall struct {
	active    map[netip.Addr]bool
	failUnban bool
}

func (*memoryFirewall) Name() string { return "iptables" }

func (f *memoryFirewall) ban(_ context.Context, ip netip.Addr, before func() error) error {
	if err := before(); err != nil {
		return err
	}
	f.active[ip] = true
	return nil
}

func (f *memoryFirewall) unban(_ context.Context, ip netip.Addr) error {
	if f.failUnban {
		return errors.New("firewall unavailable")
	}
	delete(f.active, ip)
	return nil
}

func TestManagerPersistenceTTLAndRateFuse(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults().Firewall
	cfg.DryRun, cfg.Backend, cfg.Limit, cfg.Window = false, "iptables", 2, "30s"
	fake := &memoryFirewall{active: make(map[netip.Addr]bool)}
	open := func(dry bool) *Manager {
		t.Helper()
		manager, err := Open(dir, cfg, dry)
		if err != nil {
			t.Fatal(err)
		}
		manager.selectBackend = func(context.Context, string) (Firewall, error) { return fake, nil }
		manager.resolve = func(string) (Firewall, error) { return fake, nil }
		manager.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) {
			return map[netip.Addr]bool{netip.MustParseAddr("192.0.2.9"): true}, nil
		}
		return manager
	}
	now := time.Now()
	ctx := context.Background()
	add := func(m *Manager, ip string, at time.Time) (bool, bool) {
		t.Helper()
		ban, fuse, err := m.Ban(ctx, ip, "TEST", "Example", 2*time.Second, at)
		if err != nil {
			t.Fatal(err)
		}
		return ban != nil, fuse != nil
	}
	m := open(false)
	if ban, fuse := add(m, "192.0.2.1", now); !ban || fuse {
		t.Fatal("first ban should succeed without fuse")
	}
	if ban, fuse := add(m, "192.0.2.2", now); !ban || !fuse {
		t.Fatal("reaching rate threshold should emit one fuse event")
	}
	m = open(false)
	if ban, fuse := add(m, "192.0.2.3", now); ban || fuse || len(m.Active()) != 2 {
		t.Fatal("persistent fuse failed")
	}
	fake.failUnban = true
	if err := m.Reap(ctx, now.Add(3*time.Second)); err == nil || len(m.Active()) != 2 {
		t.Fatalf("failed unban lost retry state: %v", err)
	}
	fake.failUnban = false
	dry := open(true)
	if err := dry.Reap(ctx, now.Add(4*time.Second)); err != nil || len(fake.active) != 2 {
		t.Fatalf("dry-run changed active firewall state: %v", err)
	}
	if err := m.Reap(ctx, now.Add(3*time.Second)); err != nil || len(fake.active) != 0 || len(open(false).Active()) != 0 {
		t.Fatalf("expiry failed: %v", err)
	}
	if ban, fuse := add(m, "192.0.2.3", now.Add(31*time.Second)); !ban || fuse {
		t.Fatal("fuse did not rearm")
	}
	if err := m.Cleanup(ctx); err != nil || len(fake.active) != 0 {
		t.Fatalf("cleanup failed: %v", err)
	}
}

func TestUFWOwnershipAndArguments(t *testing.T) {
	status := "Status: active\n"
	var mutations [][]string
	b := backend{name: "ufw", run: func(_ context.Context, bin string, args ...string) (string, error) {
		if bin != "ufw" {
			t.Errorf("unexpected executable %s", bin)
		}
		if args[0] == "status" {
			return status, nil
		}
		mutations = append(mutations, args)
		return "", nil
	}}
	ctx := context.Background()
	ip := netip.MustParseAddr("192.0.2.21")
	if err := b.ban(ctx, ip, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	status += "[ 1] Anywhere DENY IN 192.0.2.21 # unrelated\n"
	if err := b.unban(ctx, ip); err == nil || len(mutations) != 1 {
		t.Fatal("unowned rule was actionable")
	}
	status = "Status: active\n[ 3] Anywhere DENY IN 192.0.2.21 # VPSGUARD\n"
	if err := b.unban(ctx, ip); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"insert", "1", "deny", "from", "192.0.2.21", "comment", "VPSGUARD"}, {"--force", "delete", "deny", "from", "192.0.2.21", "comment", "VPSGUARD"}}
	if !reflect.DeepEqual(mutations, want) {
		t.Fatalf("arguments: %v", mutations)
	}
}

func TestProcFallbackPeerParsing(t *testing.T) {
	proc := `sl local_address rem_address st
0: 0100007F:0016 2A0200C0:4A56 01
1: 00000000:0000 020200C0:0001 0A
2: 00000000000000000000000001000000:0016 B80D0120000000000000000003000000:A884 01
`
	peers := make(map[netip.Addr]bool)
	if err := readProcPeers(strings.NewReader(proc), peers); err != nil {
		t.Fatal(err)
	}
	if len(peers) != 2 || !peers[netip.MustParseAddr("192.0.2.42")] || !peers[netip.MustParseAddr("2001:db8::3")] {
		t.Fatalf("peer set: %v", peers)
	}
}

func TestFirewalldRichRuleAndIPTablesNamespace(t *testing.T) {
	ctx := context.Background()
	ip := netip.MustParseAddr("2001:db8::123")
	present := false
	rule := ""
	fw := backend{name: "firewalld", run: func(_ context.Context, bin string, args ...string) (string, error) {
		if bin != "firewall-cmd" || len(args) != 2 {
			t.Fatalf("unexpected firewalld call: %s %v", bin, args)
		}
		if rule != "" && rule != args[1] {
			t.Fatal("rich rule identity changed")
		}
		rule = args[1]
		switch args[0] {
		case "--query-rich-rule":
			if present {
				return "yes\n", nil
			}
			return "no\n", commandStatus(1)
		case "--add-rich-rule":
			present = true
		case "--remove-rich-rule":
			present = false
		default:
			t.Fatalf("unexpected firewalld action %q", args[0])
		}
		return "", nil
	}}
	before := func() error { return nil }
	if err := fw.ban(ctx, ip, before); err != nil || !present || !strings.Contains(rule, `family="ipv6"`) ||
		!strings.Contains(rule, `address="2001:db8::123"`) || !strings.Contains(rule, "VPSGUARD") {
		t.Fatalf("rich rule failed: %q %v", rule, err)
	}
	if err := fw.unban(ctx, ip); err != nil || present {
		t.Fatalf("rich rule cleanup failed: %v", err)
	}

	const chainAndHook = "-N VPSGUARD\n-A INPUT -m comment --comment VPSGUARD -j VPSGUARD\n"
	var commands []string
	current := ""
	ipt := backend{name: "iptables", run: func(_ context.Context, bin string, args ...string) (string, error) {
		if bin != "ip6tables" || len(args) < 3 || args[0] != "-w" {
			t.Fatalf("unexpected iptables call: %s %v", bin, args)
		}
		switch args[2] {
		case "-S":
			return current, nil
		case "-C":
			if present {
				return "", nil
			}
			return "", commandStatus(1)
		case "-N", "-I", "-A", "-D":
			commands = append(commands, strings.Join(args[2:], " "))
			switch args[2] {
			case "-A":
				present = true
			case "-D":
				present = false
			}
		default:
			t.Fatalf("unexpected iptables action %q", args[2])
		}
		return "", nil
	}}
	if err := ipt.ban(ctx, ip, before); err != nil {
		t.Fatal(err)
	}
	current = chainAndHook
	if err := ipt.ban(ctx, ip, before); err != nil {
		t.Fatal(err)
	}
	if err := ipt.unban(ctx, ip); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"-N VPSGUARD",
		"-I INPUT 1 -m comment --comment VPSGUARD -j VPSGUARD",
		"-A VPSGUARD -s 2001:db8::123 -m comment --comment VPSGUARD -j DROP",
		"-D VPSGUARD -s 2001:db8::123 -m comment --comment VPSGUARD -j DROP",
	}
	if !reflect.DeepEqual(commands, want) {
		t.Fatalf("iptables mutations: %v", commands)
	}
	current += "-A VPSGUARD -s 2001:db8::50 -j DROP\n"
	if err := ipt.ban(ctx, ip, before); err == nil || len(commands) != len(want) {
		t.Fatal("mutated a chain with an unowned rule")
	}
}
