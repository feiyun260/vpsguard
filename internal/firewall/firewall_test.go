package firewall

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func TestGuardProtectsPrivateLocalCIDRAndSSH(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "192.0.2.140 40012 192.0.2.200 22")
	t.Setenv("SSH_CLIENT", "192.0.2.141 40013 22")
	g, err := NewGuard([]string{"198.51.100.0/24", "2001:db8:1::/48", "::ffff:203.0.113.0/120"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.Peers = func(context.Context) (map[netip.Addr]bool, error) {
		return map[netip.Addr]bool{netip.MustParseAddr("192.0.2.142"): true}, nil
	}
	ctx := context.Background()
	for _, ip := range []string{"127.9.8.7", "::1", "10.1.2.3", "172.16.5.2", "192.168.1.1", "fd00::1", "169.254.1.1",
		"fe80::24", "100.64.0.1", "100.127.255.254", "192.0.0.9", "240.0.0.5", "::ffff:100.64.0.1", "198.51.100.123", "2001:db8:1::8", "::ffff:127.0.0.1", "203.0.113.55", "192.0.2.140", "192.0.2.141", "192.0.2.142"} {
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

func TestSelfAddressesProtectNodeAndHub(t *testing.T) {
	restoreIfaces, restoreLookup := interfaceAddrs, lookupHost
	t.Cleanup(func() { interfaceAddrs, lookupHost = restoreIfaces, restoreLookup })
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("203.0.113.10"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("10.0.0.5"), Mask: net.CIDRMask(8, 32)},
			&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
		}, nil
	}
	lookupHost = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "hub.example" {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}
		return nil, errors.New("no such host")
	}
	ctx := context.Background()
	self, err := SelfAddrs(ctx, []string{"hub.example", "203.0.113.99", "  "})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"203.0.113.10", "198.51.100.7", "203.0.113.99"} {
		if !self[netip.MustParseAddr(want)] {
			t.Fatalf("%s should be a protected self address: %v", want, self)
		}
	}
	for _, skip := range []string{"10.0.0.5", "127.0.0.1"} {
		if self[netip.MustParseAddr(skip)] {
			t.Fatalf("%s is already statically protected: %v", skip, self)
		}
	}
	g, err := NewGuard(nil, []string{"hub.example"})
	if err != nil {
		t.Fatal(err)
	}
	g.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
	for _, own := range []string{"203.0.113.10", "198.51.100.7"} {
		if _, err := g.Check(ctx, own, false); !errors.Is(err, ErrProtected) {
			t.Fatalf("%s should be protected as a self address: %v", own, err)
		}
	}
	if _, err := g.Check(ctx, "192.0.2.77", false); err != nil {
		t.Fatalf("unrelated address must stay bannable: %v", err)
	}
}

func TestSelfResolverFailsClosedAndCaches(t *testing.T) {
	restoreIfaces, restoreLookup := interfaceAddrs, lookupHost
	t.Cleanup(func() { interfaceAddrs, lookupHost = restoreIfaces, restoreLookup })
	interfaceAddrs = func() ([]net.Addr, error) { return nil, nil }
	lookups := 0
	lookupHost = func(context.Context, string) ([]netip.Addr, error) {
		lookups++
		return nil, errors.New("resolver unavailable")
	}
	ctx := context.Background()
	resolve := SelfResolver([]string{"hub.example"})
	if _, err := resolve(ctx); err == nil {
		t.Fatal("resolution failure must surface")
	}
	if _, err := resolve(ctx); err == nil {
		t.Fatal("cached failure must surface")
	}
	if lookups != 1 {
		t.Fatalf("failure was not cached: %d lookups", lookups)
	}
	g, err := NewGuard(nil, []string{"hub.example"})
	if err != nil {
		t.Fatal(err)
	}
	g.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
	if _, err := g.Check(ctx, "192.0.2.77", false); err == nil || errors.Is(err, ErrProtected) {
		t.Fatalf("unknown self addresses must refuse the ban, not protect or allow it: %v", err)
	}
}

type memoryFirewall struct {
	active    map[netip.Addr]bool
	failUnban bool
	bans      int
}

func (*memoryFirewall) Name() string { return "iptables" }

func (f *memoryFirewall) ban(_ context.Context, ip netip.Addr, before func() error) error {
	if err := before(); err != nil {
		return err
	}
	f.bans++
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
		manager, err := openGuardedTest(dir, cfg, dry, nil)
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
		if fuse != nil && (fuse.Evidence == nil || !fuse.Evidence.BanFuseUntil.Equal(at.Add(30*time.Second))) {
			t.Fatalf("fuse event omitted the configured window: %+v", fuse)
		}
		return ban != nil, fuse != nil
	}
	m := open(false)
	if ban, fuse := add(m, "192.0.2.1", now); !ban || fuse {
		t.Fatal("first ban should succeed without fuse")
	}
	if ban, _, err := m.Ban(ctx, "192.0.2.1", "MANUAL_BAN", "Example", time.Hour, now); ban != nil || !errors.Is(err, ErrAlreadyBanned) {
		t.Fatalf("duplicate manual ban: %v %v", ban, err)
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

func TestNewBansNeverInstallAnAllow(t *testing.T) {
	for _, backendName := range []string{"ufw", "firewalld", "iptables"} {
		t.Run(backendName, func(t *testing.T) {
			var rules []string
			b := backend{name: backendName, run: func(_ context.Context, bin string, args ...string) (string, error) {
				cmd := strings.Join(args, " ")
				if strings.Contains(cmd, "insert") && strings.Contains(cmd, "allow") || strings.Contains(cmd, "--add-rich-rule") && strings.HasSuffix(cmd, " accept") || strings.Contains(cmd, "-I VPSGUARD") && strings.HasSuffix(cmd, " ACCEPT") {
					t.Errorf("ban bypasses existing SSH policy: %s %s", bin, cmd)
				}
				switch {
				case cmd == "status numbered":
					return "Status: active\n", nil
				case cmd == "--get-active-zones", cmd == "--get-zones":
					return "public\n", nil
				case strings.Contains(cmd, "--query-rich-rule"):
					for _, rule := range rules {
						if rule == args[len(args)-1] {
							return "yes\n", nil
						}
					}
					return "no\n", commandStatus(1)
				case strings.Contains(cmd, "-C VPSGUARD"):
					return "", commandStatus(1)
				default:
					if strings.Contains(cmd, "--add-rich-rule") {
						rules = append(rules, args[len(args)-1])
					} else if strings.Contains(cmd, "insert") || strings.Contains(cmd, "-A VPSGUARD") {
						rules = append(rules, cmd)
					}
					return "", nil
				}
			}}
			if err := b.ban(context.Background(), netip.MustParseAddr("192.0.2.49"), func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			if len(rules) != 1 || (!strings.Contains(strings.ToLower(rules[0]), "drop") && !strings.Contains(strings.ToLower(rules[0]), "deny")) || strings.Contains(strings.ToLower(rules[0]), "accept") || strings.Contains(strings.ToLower(rules[0]), "allow") {
				t.Fatalf("want one drop or deny and no allow: %v", rules)
			}
		})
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
		if len(args) > 2 && args[1] == "delete" && args[2] == "deny" {
			status = strings.ReplaceAll(status, "[ 3] Anywhere DENY IN 192.0.2.21 # VPSGUARD\n", "")
		}
		if len(args) == 3 && args[1] == "delete" && args[2] == "2" {
			status = strings.ReplaceAll(status, "[ 2] 22/tcp ALLOW IN 192.0.2.22 # VPSGUARD\n", "")
		}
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
	status = "Status: active\n[ 3] Anywhere DENY IN 192.0.2.21 # VPSGUARD\n[ 2] 22/tcp ALLOW IN 192.0.2.22 # VPSGUARD\n[ 1] 22/tcp ALLOW IN 192.0.2.21 # unrelated\n"
	if err := b.unban(ctx, ip); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"insert", "1", "deny", "from", "192.0.2.21", "comment", "VPSGUARD"},
		{"--force", "delete", "2"},
		{"--force", "delete", "deny", "from", "192.0.2.21", "comment", "VPSGUARD"},
	}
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

func TestIPTablesNamespaceAndHookPrecedence(t *testing.T) {
	ctx := context.Background()
	ip := netip.MustParseAddr("2001:db8::123")
	before := func() error { return nil }

	const chainAndHook = "-N VPSGUARD\n-A INPUT -m comment --comment VPSGUARD -j VPSGUARD\n"
	rules := make(map[string]bool)
	var commands []string
	current := ""
	// ruleKey renders a mutation as the rule it writes, ignoring the insert
	// position, so -C, -A, -I and -D all address the same entry.
	ruleKey := func(args []string) string {
		if args[2] == "-I" {
			return strings.Join(append([]string{args[3]}, args[5:]...), " ")
		}
		return strings.Join(args[3:], " ")
	}
	ipt := backend{name: "iptables", run: func(_ context.Context, bin string, args ...string) (string, error) {
		if bin != "ip6tables" || len(args) < 3 || args[0] != "-w" {
			t.Fatalf("unexpected iptables call: %s %v", bin, args)
		}
		switch args[2] {
		case "-S":
			if len(args) == 4 && args[3] == "INPUT" {
				return "-A INPUT -m comment --comment VPSGUARD -j VPSGUARD\n" + current, nil
			}
			return current, nil
		case "-C":
			if rules[ruleKey(args)] {
				return "", nil
			}
			return "", commandStatus(1)
		case "-N":
			commands = append(commands, strings.Join(args[2:], " "))
		case "-I", "-A":
			commands = append(commands, strings.Join(args[2:], " "))
			rules[ruleKey(args)] = true
		case "-D":
			commands = append(commands, strings.Join(args[2:], " "))
			delete(rules, ruleKey(args))
			if strings.HasSuffix(strings.Join(args, " "), " -j ACCEPT") {
				current = strings.ReplaceAll(current, "-A "+strings.Join(args[3:], " ")+"\n", "")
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
	current = strings.Replace(current, "-A INPUT", "-A INPUT -p tcp -j ACCEPT\n-A INPUT", 1)
	current += "-A VPSGUARD -s 2001:db8::50 -p tcp -m tcp --dport 22 -m comment --comment VPSGUARD -j ACCEPT\n"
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
		"-D VPSGUARD -s 2001:db8::50 -p tcp -m tcp --dport 22 -m comment --comment VPSGUARD -j ACCEPT",
		"-I INPUT 1 -m comment --comment VPSGUARD -j VPSGUARD",
		"-D INPUT 3",
		"-D VPSGUARD -s 2001:db8::123 -m comment --comment VPSGUARD -j DROP",
	}
	if !reflect.DeepEqual(commands, want) {
		t.Fatalf("iptables mutations: %v", commands)
	}
	current += "-A VPSGUARD -s 2001:db8::50 -j DROP\n"
	if err := ipt.ban(ctx, ip, before); err == nil || len(commands) != len(want) {
		t.Fatal("mutated a chain with an unowned rule")
	}
	// The exact historical allow is removed even for an unrelated, untracked IP.
	current = chainAndHook + "-A VPSGUARD -s 2001:db8::50 -p tcp -m tcp --dport 22 -m comment --comment VPSGUARD -j ACCEPT\n"
	if err := ipt.ban(ctx, ip, before); err != nil {
		t.Fatalf("legacy allow sweep failed: %v", err)
	}
	if strings.Contains(current, " -j ACCEPT") {
		t.Fatal("untracked historical allow survived")
	}
}

func TestIPTablesHookMoveFailsSafely(t *testing.T) {
	const jump = "-A INPUT -m comment --comment VPSGUARD -j VPSGUARD\n"
	const prior = "-A INPUT -p tcp -j ACCEPT\n"
	const legacy = "-A VPSGUARD -s 192.0.2.50 -p tcp --dport 22 -m comment --comment VPSGUARD -j ACCEPT\n"
	for _, retainLegacy := range []bool{true, false} {
		input := prior + jump
		var changes []string
		b := backend{name: "iptables", run: func(_ context.Context, _ string, args ...string) (string, error) {
			cmd := strings.Join(args[2:], " ")
			switch {
			case cmd == "-S":
				out := "-N VPSGUARD\n" + input
				if retainLegacy {
					out += legacy
				}
				return out, nil
			case cmd == "-S INPUT":
				return input, nil
			case strings.HasPrefix(cmd, "-C "):
				return "", commandStatus(1)
			case strings.HasPrefix(cmd, "-I INPUT 1 "):
				input = jump + input
			case cmd == "-D INPUT 3":
				changes = append(changes, cmd)
				return "", errors.New("old hook delete failed")
			case cmd == "-D INPUT 1":
				input = strings.TrimPrefix(input, jump)
			}
			changes = append(changes, cmd)
			return "", nil
		}}
		if err := b.ban(context.Background(), netip.MustParseAddr("192.0.2.51"), func() error { return nil }); err == nil || input != prior+jump {
			t.Fatalf("original hook must stay in place: %v; %v", err, changes)
		}
		if retainLegacy && (len(changes) != 1 || !strings.HasPrefix(changes[0], "-D VPSGUARD ")) {
			t.Fatalf("unverified sweep must prevent any hook move: %v", changes)
		}
		if !retainLegacy && (len(changes) != 3 || changes[1] != "-D INPUT 3" || changes[2] != "-D INPUT 1") {
			t.Fatalf("failed move must remove only the new hook: %v", changes)
		}
	}
}

func TestIPTablesHookPositionChangedBeforeDeletion(t *testing.T) {
	const jump = "-A INPUT -m comment --comment VPSGUARD -j VPSGUARD\n"
	const prior = "-A INPUT -p tcp -j ACCEPT\n"
	const inserted = "-A INPUT -p udp -j DROP\n"
	input := prior + jump
	b := backend{name: "iptables", run: func(_ context.Context, _ string, args ...string) (string, error) {
		switch cmd := strings.Join(args[2:], " "); {
		case cmd == "-S":
			return "-N VPSGUARD\n" + input, nil
		case cmd == "-S INPUT":
			return input, nil
		case strings.HasPrefix(cmd, "-C "):
			return "", commandStatus(1)
		case strings.HasPrefix(cmd, "-I INPUT 1 "):
			input = jump + prior + inserted + jump
			return "", nil
		default:
			t.Fatalf("unexpected firewall mutation: %s", cmd)
			return "", nil
		}
	}}
	if err := b.ban(context.Background(), netip.MustParseAddr("192.0.2.51"), func() error { return nil }); err == nil || input != jump+prior+inserted+jump {
		t.Fatalf("changed hook position must leave both jumps and return an error: %v", err)
	}
}

func TestIPTablesJumpRefusedWhenProtectedChainDrop(t *testing.T) {
	// An owned DROP for a protected management address sits in the VPSGUARD
	// chain behind an early ACCEPT in INPUT, so it was never active. Moving the
	// jump to position 1 would activate it and lock out that management source.
	input := "-N VPSGUARD\n-A INPUT -p tcp -j ACCEPT\n-A INPUT -m comment --comment VPSGUARD -j VPSGUARD\n-A VPSGUARD -s 203.0.113.77 -m comment --comment VPSGUARD -j DROP\n"
	b := backend{name: "iptables", run: func(_ context.Context, _ string, args ...string) (string, error) {
		cmd := strings.Join(args[2:], " ")
		if cmd == "-S" {
			return input, nil
		}
		if cmd == "-S INPUT" {
			return "-A INPUT -p tcp -j ACCEPT\n-A INPUT -m comment --comment VPSGUARD -j VPSGUARD\n", nil
		}
		if strings.HasPrefix(cmd, "-C ") {
			return "", commandStatus(1)
		}
		if args[2] == "-I" || args[2] == "-A" || args[2] == "-N" {
			return "", errors.New("jump must not move after protected source check")
		}
		t.Fatalf("unexpected command: %s", cmd)
		return "", nil
	}}
	b.checkSrc = func(_ context.Context, ip netip.Addr) error {
		if ip.String() == "203.0.113.77" {
			return ErrProtected
		}
		return nil
	}
	if err := b.ban(context.Background(), netip.MustParseAddr("192.0.2.62"), func() error { return nil }); err == nil || !strings.Contains(err.Error(), "protected source DROP") {
		t.Fatalf("jump move must be refused when chain contains a protected source: %v", err)
	}
}

func TestChainDropSourcesParsesHostPrefixes(t *testing.T) {
	out := "-A VPSGUARD -s 198.51.100.10/32 -m comment --comment VPSGUARD -j DROP\n" +
		"-A VPSGUARD -s 2001:db8::5/128 -m comment --comment VPSGUARD -j DROP\n" +
		"-A VPSGUARD -s 203.0.113.9 -m comment --comment VPSGUARD -j DROP\n" +
		"-A VPSGUARD -s 198.51.100.0/24 -m comment --comment VPSGUARD -j DROP\n"
	got := chainDropSources(out)
	want := []netip.Addr{
		netip.MustParseAddr("198.51.100.10"),
		netip.MustParseAddr("2001:db8::5"),
		netip.MustParseAddr("203.0.113.9"),
	}
	if len(got) != len(want) {
		t.Fatalf("chainDropSources = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("chainDropSources[%d] = %v, want %v (full=%v)", i, got[i], want[i], got)
		}
	}
}

func TestReapIgnoresOnlyUnavailableIPv6Table(t *testing.T) {
	for _, fixture := range []struct {
		name, output string
		wantError    bool
	}{
		{"missing", "ip6tables: table does not exist", false},
		{"permission", "ip6tables: Permission denied (you must be root)", true},
		{"owned-chain", "-N VPSGUARD\nip6tables: table does not exist", true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			cfg := config.Defaults().Firewall
			cfg.Backend, cfg.DryRun = "iptables", false
			m, err := openGuardedTest(t.TempDir(), cfg, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			var ipv6Checked bool
			b := backend{name: "iptables", run: func(_ context.Context, bin string, args ...string) (string, error) {
				if bin == "ip6tables" {
					ipv6Checked = true
					return fixture.output, commandStatus(3)
				}
				return "-P INPUT ACCEPT\n", nil
			}}
			m.selectBackend = func(context.Context, string) (Firewall, error) { return b, nil }
			m.resolve = func(string) (Firewall, error) { return b, nil }
			if err := m.Reap(context.Background(), time.Now()); !ipv6Checked || (err != nil) != fixture.wantError {
				t.Fatalf("IPv6 checked=%v; Reap error=%v, want error=%v", ipv6Checked, err, fixture.wantError)
			}
		})
	}
}

func TestIPTablesRejectsLookalikeOwnership(t *testing.T) {
	for _, rule := range []string{
		"-A VPSGUARD -s 192.0.2.1 -m comment --comment VPSGUARD-other -j DROP",
		"-A VPSGUARD -s 192.0.2.1 -p tcp -m tcp --dport 2200 -m comment --comment VPSGUARD -j ACCEPT",
	} {
		if ownedChainRule(rule) {
			t.Errorf("unowned rule accepted: %s", rule)
		}
	}
}

func TestRemoteBanOnActiveBanReportsExistingTTL(t *testing.T) {
	ctx := context.Background()
	cfg := config.Defaults().Firewall
	cfg.DryRun = false
	cfg.Backend = "iptables"
	m, err := openGuardedTest(t.TempDir(), cfg, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	mem := &memoryFirewall{active: make(map[netip.Addr]bool)}
	m.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
	m.selectBackend = func(context.Context, string) (Firewall, error) { return mem, nil }
	m.resolve = func(string) (Firewall, error) { return mem, nil }

	now := time.Now().UTC()
	first, _, err := m.Ban(ctx, "198.51.100.88", "REMOTE_BAN", "scanner", time.Hour, now)
	if err != nil || first == nil || first.Permanent || first.ExpiresAt.IsZero() {
		t.Fatalf("seed hourly ban failed: %+v %v", first, err)
	}
	// A repeat non-permanent ban must report the real state instead of a silent
	// nil that surfaces as a fuse failure, and must not silently extend the TTL.
	ban, fuse, err := m.Ban(ctx, "198.51.100.88", "REMOTE_BAN", "scanner", time.Hour, now.Add(10*time.Minute))
	if ban != nil || fuse != nil || !errors.Is(err, ErrAlreadyBanned) {
		t.Fatalf("expected ErrAlreadyBanned with no ban record, got ban=%+v fuse=%+v err=%v", ban, fuse, err)
	}
	if !strings.Contains(err.Error(), "until") || !strings.Contains(err.Error(), first.ExpiresAt.UTC().Format(time.RFC3339)) {
		t.Fatalf("expected the original expiry in the error, got %v", err)
	}
	if active := m.Active(); len(active) != 1 || !active[0].ExpiresAt.Equal(first.ExpiresAt) || mem.bans != 1 {
		t.Fatalf("existing ban must keep its TTL and kernel rule: %+v bans=%d", active, mem.bans)
	}
}

func TestRemotePermanentUpgradesLiveBanWithoutDuplicateRule(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Defaults().Firewall
	cfg.DryRun = false
	cfg.Backend = "iptables"
	mem := &memoryFirewall{active: make(map[netip.Addr]bool)}
	open := func() *Manager {
		t.Helper()
		m, err := openGuardedTest(dir, cfg, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		m.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
		m.selectBackend = func(context.Context, string) (Firewall, error) { return mem, nil }
		m.resolve = func(string) (Firewall, error) { return mem, nil }
		return m
	}
	m := open()
	now := time.Now().UTC()
	if _, _, err := m.Ban(ctx, "198.51.100.91", "REMOTE_BAN", "scanner", time.Hour, now); err != nil {
		t.Fatal(err)
	}
	// Remote permanent over a live hourly ban is a real upgrade: the state record
	// becomes permanent without re-applying the (TTL-less) kernel rule.
	upgraded, _, err := m.Ban(ctx, "198.51.100.91", "REMOTE_BAN", "scanner", PermanentTTL, now.Add(time.Minute))
	if err != nil || upgraded == nil || !upgraded.Permanent || !upgraded.ExpiresAt.IsZero() {
		t.Fatalf("expected permanent upgrade, got ban=%+v err=%v", upgraded, err)
	}
	if mem.bans != 1 || !mem.active[netip.MustParseAddr("198.51.100.91")] {
		t.Fatalf("upgrade must not re-apply the kernel rule: bans=%d active=%v", mem.bans, mem.active)
	}
	if err := m.Confirm(m.Pending()[upgraded.IP].ID, now); err != nil {
		t.Fatal(err)
	}
	// The confirmed upgrade must survive a restart and never be reaped by TTL.
	m2 := open()
	if err := m2.Reap(ctx, now.Add(10*365*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if active := m2.Active(); len(active) != 1 || !active[0].Permanent {
		t.Fatalf("permanent upgrade was not persisted: %+v", active)
	}
	if _, _, err := m2.Ban(ctx, "198.51.100.91", "REMOTE_BAN", "dup", PermanentTTL, now); !errors.Is(err, ErrAlreadyBanned) || !strings.Contains(err.Error(), "permanently") {
		t.Fatalf("repeat permanent ban must report ErrAlreadyBanned permanently, got %v", err)
	}
}

func TestDryRunUpgradeKeepsStateUntouched(t *testing.T) {
	ctx := context.Background()
	cfg := config.Defaults().Firewall
	cfg.DryRun = true
	cfg.Backend = "iptables"
	dir := t.TempDir()
	m, err := openGuardedTest(dir, cfg, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }

	now := time.Now().UTC()
	// Seed a live record left over from an earlier real-ban period.
	live := model.Ban{IP: "198.51.100.92", Rule: "REMOTE_BAN", CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(30 * time.Minute), Backend: "iptables"}
	m.state.Active[live.IP] = live

	upgraded, _, err := m.Ban(ctx, live.IP, "REMOTE_BAN", "scanner", PermanentTTL, now)
	if err != nil || upgraded == nil || !upgraded.Permanent || !upgraded.DryRun {
		t.Fatalf("dry-run upgrade must report a simulated permanent ban, got ban=%+v err=%v", upgraded, err)
	}
	if got := m.state.Active[live.IP]; got.Permanent || !got.ExpiresAt.Equal(live.ExpiresAt) {
		t.Fatalf("dry-run upgrade must not mutate the record, state=%+v", got)
	}
	reopened, err := openGuardedTest(dir, cfg, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened.state.Active) != 0 {
		t.Fatalf("dry-run upgrade must never write the state file, got %+v", reopened.state.Active)
	}
}

func TestStaleRecordIsReappliedInsteadOfPromoted(t *testing.T) {
	ctx := context.Background()
	cfg := config.Defaults().Firewall
	cfg.DryRun = false
	cfg.Backend = "iptables"
	mem := &memoryFirewall{active: make(map[netip.Addr]bool)}
	m, err := openGuardedTest(t.TempDir(), cfg, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
	m.selectBackend = func(context.Context, string) (Firewall, error) { return mem, nil }
	m.resolve = func(string) (Firewall, error) { return mem, nil }

	now := time.Now().UTC()
	// A record whose TTL ran out while the agent was down has no kernel rule left.
	stale := model.Ban{IP: "198.51.100.93", Rule: "REMOTE_BAN", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour), Backend: "iptables"}
	m.state.Active[stale.IP] = stale

	upgraded, _, err := m.Ban(ctx, stale.IP, "REMOTE_BAN", "scanner", PermanentTTL, now)
	if err != nil || upgraded == nil || !upgraded.Permanent {
		t.Fatalf("stale record must be re-applied as a real permanent ban, got ban=%+v err=%v", upgraded, err)
	}
	if mem.bans != 1 || !mem.active[netip.MustParseAddr(stale.IP)] {
		t.Fatalf("stale record promotion must install a kernel rule: bans=%d active=%v", mem.bans, mem.active)
	}
}

func TestFirewalldRebootDropsStaleRecordBeforePermanentUpgrade(t *testing.T) {
	ctx := context.Background()
	cfg := config.Defaults().Firewall
	cfg.DryRun = false
	cfg.Backend = "iptables"
	mem := &memoryFirewall{active: make(map[netip.Addr]bool)}
	m, err := openGuardedTest(t.TempDir(), cfg, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
	m.selectBackend = func(context.Context, string) (Firewall, error) { return mem, nil }
	m.resolve = func(string) (Firewall, error) { return mem, nil }
	m.bootID = func() (string, error) { return "boot-new", nil }

	now := time.Now().UTC()
	// A firewalld ban recorded before the host rebooted: the kernel rule is gone.
	stale := model.Ban{IP: "198.51.100.94", Rule: "REMOTE_BAN", CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(30 * time.Minute), Backend: "firewalld"}
	m.state.Active[stale.IP] = stale
	m.state.FirewalldBoot = "boot-old"

	upgraded, _, err := m.Ban(ctx, stale.IP, "REMOTE_BAN", "scanner", PermanentTTL, now)
	if err != nil || upgraded == nil || !upgraded.Permanent {
		t.Fatalf("expected a real permanent ban after reboot, got ban=%+v err=%v", upgraded, err)
	}
	if upgraded.Backend == "firewalld" {
		t.Fatalf("stale firewalld record must be re-applied through a live backend, got %+v", upgraded)
	}
	if mem.bans != 1 || !mem.active[netip.MustParseAddr(stale.IP)] {
		t.Fatalf("rebooted record must install a fresh kernel rule: bans=%d active=%v", mem.bans, mem.active)
	}
}

func TestPermanentBanLifecycleAndAllowlistOverride(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Defaults().Firewall
	cfg.DryRun = false
	cfg.Backend = "iptables"
	m, err := openGuardedTest(dir, cfg, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	mem := &memoryFirewall{active: make(map[netip.Addr]bool)}
	m.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
	m.selectBackend = func(context.Context, string) (Firewall, error) { return mem, nil }
	m.resolve = func(string) (Firewall, error) { return mem, nil }

	now := time.Now().UTC()
	ban, _, err := m.Ban(ctx, "198.51.100.77", "REMOTE_BAN", "persistent scanner", PermanentTTL, now)
	if err != nil || ban == nil || !ban.Permanent || !ban.ExpiresAt.IsZero() {
		t.Fatalf("expected permanent ban without expiry, got ban=%+v err=%v", ban, err)
	}
	// Duplicate manual ban reports permanently.
	if _, _, err := m.Ban(ctx, "198.51.100.77", "MANUAL_BAN", "dup", time.Hour, now); !errors.Is(err, ErrAlreadyBanned) || !strings.Contains(err.Error(), "permanently") {
		t.Fatalf("expected permanent duplicate error, got %v", err)
	}
	// Duplicate remote command must report the existing ban instead of a silent nil.
	if _, _, err := m.Ban(ctx, "198.51.100.77", "REMOTE_BAN", "dup", PermanentTTL, now); !errors.Is(err, ErrAlreadyBanned) || !strings.Contains(err.Error(), "permanently") {
		t.Fatalf("duplicate remote ban over a permanent ban must report ErrAlreadyBanned, got %v", err)
	}
	if err := m.Confirm(m.Pending()[ban.IP].ID, now); err != nil {
		t.Fatal(err)
	}
	// Confirmed permanent bans survive Reap even far in the future.
	if err := m.Reap(ctx, now.Add(10*365*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(m.Active()) != 1 || !mem.active[netip.MustParseAddr("198.51.100.77")] {
		t.Fatalf("permanent ban was prematurely reaped: %+v", m.Active())
	}
	// Adding the IP to allowlist MUST still override and revoke the permanent ban on Reap.
	cfg.AllowIPs = []string{"198.51.100.77"}
	m2, err := openGuardedTest(dir, cfg, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	m2.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
	m2.resolve = func(string) (Firewall, error) { return mem, nil }
	m2.selectBackend = func(context.Context, string) (Firewall, error) { return mem, nil }
	if err := m2.Reap(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(m2.Active()) != 0 || mem.active[netip.MustParseAddr("198.51.100.77")] {
		t.Fatalf("allowlisted permanent ban should have been revoked: %+v", m2.Active())
	}
}

func TestDryRunNeverSyncsFirewalldBoot(t *testing.T) {
	ctx := context.Background()
	cfg := config.Defaults().Firewall
	cfg.DryRun = true
	cfg.Backend = "iptables"
	dir := t.TempDir()
	m, err := openGuardedTest(dir, cfg, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
	m.bootID = func() (string, error) { return "", errors.New("cannot verify Linux boot ID") }

	now := time.Now().UTC()
	// A stored firewalld record must not make the dry-run path write state (or
	// fail on platforms without a boot ID).
	stale := model.Ban{IP: "198.51.100.95", Rule: "REMOTE_BAN", CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(30 * time.Minute), Backend: "firewalld"}
	m.state.Active[stale.IP] = stale
	m.state.FirewalldBoot = "boot-old"

	upgraded, _, err := m.Ban(ctx, stale.IP, "REMOTE_BAN", "scanner", PermanentTTL, now)
	if err != nil || upgraded == nil || !upgraded.Permanent || !upgraded.DryRun {
		t.Fatalf("dry-run upgrade must simulate without touching boot state, got ban=%+v err=%v", upgraded, err)
	}
	if m.state.FirewalldBoot != "boot-old" || m.state.Active[stale.IP].Permanent {
		t.Fatalf("dry-run must not write state: %+v", m.state)
	}
}

func TestUnbanMustVerifyDeletion(t *testing.T) {
	b := backend{name: "ufw", run: func(context.Context, string, ...string) (string, error) {
		return "Status: active\n[ 1] Anywhere DENY IN 192.0.2.20 # VPSGUARD\n", nil
	}}
	if err := b.unban(context.Background(), netip.MustParseAddr("192.0.2.20")); err == nil {
		t.Fatal("unverified removal succeeded")
	}
}

func TestParseSSHPeersFromSSBoundaries(t *testing.T) {
	cmdlines := map[int]string{
		1001: "sshd: root@pts/0",
		1002: "sshd: root [priv]",
		1003: "sshd: root@notty",
		1004: "sshd: deploy@internal-sftp",
		2001: "sshd: [accepted]",
		2002: "sshd: unknown [priv]",
		2003: "sshd: unknown [net]",
		2004: "sshd-session: admin [net]",
		2005: "sshd-auth: root [net]",
		3001: "sshd: root [priv]", // standalone [priv] without [net] -> must protect (fail-closed)
		3002: "dropbear -F",       // non-OpenSSH daemon -> must protect (fail-closed)
		3004: "custom-ssh -p 443", // custom SSH daemon even on port 443 after rebind -> must protect
		3005: "sshd: x [net]",     // spoofed binary name sshd-foo -> must protect (fail-closed)
		// 3003 intentionally missing -> read error -> must protect (fail-closed)
	}
	readCmd := func(pid int) (string, error) {
		if c, ok := cmdlines[pid]; ok {
			return c, nil
		}
		return "", errors.New("enoent")
	}

	ssOut := strings.Join([]string{
		// Authenticated interactive SSH (priv + pts) -> MUST protect
		`0 0 10.0.0.1:22 198.51.100.10:50001 users:(("sshd",pid=1001,fd=4),("sshd",pid=1002,fd=4))`,
		// Authenticated non-interactive SSH (@notty) -> MUST protect
		`0 0 10.0.0.1:22 198.51.100.11:50002 users:(("sshd",pid=1003,fd=4))`,
		// Authenticated SFTP on custom SSH port 2222 -> MUST protect
		`ESTAB 0 0 10.0.0.1:2222 198.51.100.12:50003 users:(("sshd",pid=1004,fd=4))`,
		// Dropbear custom port 2223 (with users AND orphan without users) -> MUST protect
		`0 0 10.0.0.1:2223 198.51.100.13:50004 users:(("dropbear",pid=3002,fd=4))`,
		`0 0 10.0.0.1:2223 198.51.100.14:50005`,
		// Orphan sockets without users:( on port 443/80 (e.g. surviving session after port rebind) -> MUST protect!
		`0 0 10.0.0.1:443 198.51.100.16:50007`,
		`0 0 10.0.0.1:80 198.51.100.24:50010`,
		// Malformed / partial / corrupt PID or missing/duplicate fd= fields -> MUST protect (fail-closed)
		`0 0 10.0.0.1:22 198.51.100.17:50008 users:(("sshd",pid=2001,fd=4),("sshd",fd=5))`,
		`0 0 10.0.0.1:22 198.51.100.26:50012 users:(("sshd",pid=2001garbage,fd=4))`,
		`0 0 10.0.0.1:22 198.51.100.27:50013 users:(("sshd",pid=2001,pid=1001,fd=4))`,
		`0 0 10.0.0.1:22 198.51.100.29:50015 users:(("sshd",pid=2001,junk=abc))`,
		`0 0 10.0.0.1:22 198.51.100.31:50016 users:(("sshd",pid=2001))`,
		`0 0 10.0.0.1:22 198.51.100.32:50017 users:(("sshd",pid=2001,fd=4,fd=5))`,
		// Non-exact OpenSSH prefix name "sshd-foo" on BOTH port 22 and custom non-22 port -> MUST protect (fail-closed)
		`0 0 10.0.0.1:22 198.51.100.28:50014 users:(("sshd-foo",pid=3005,fd=4))`,
		`0 0 10.0.0.1:2225 198.51.100.33:50018 users:(("sshd-foo",pid=3005,fd=4))`,
		// Preauth [accepted] -> MUST NOT protect (bannable)
		`0 0 10.0.0.1:22 203.0.113.10:51001 users:(("sshd",pid=2001,fd=4))`,
		// Preauth [priv] + [net] brute-force -> MUST NOT protect (bannable)
		`0 0 10.0.0.1:22 203.0.113.11:51002 users:(("sshd",pid=2002,fd=4),("sshd",pid=2003,fd=4))`,
		// OpenSSH 9.8+ sshd-session [net] on custom port -> MUST NOT protect
		`0 0 10.0.0.1:2222 203.0.113.12:51003 users:(("sshd-session",pid=2004,fd=4))`,
		// OpenSSH 10+ sshd-auth [net] -> MUST NOT protect
		`0 0 10.0.0.1:22 203.0.113.13:51004 users:(("sshd-auth",pid=2005,fd=4))`,
		// Standalone [priv] with no [net] -> MUST protect (fail-closed)
		`0 0 10.0.0.1:22 198.51.100.20:52001 users:(("sshd",pid=3001,fd=4))`,
		// Non-OpenSSH on port 22 -> MUST protect (fail-closed)
		`0 0 10.0.0.1:22 198.51.100.21:52002 users:(("dropbear",pid=3002,fd=4))`,
		// Unreadable /proc/<pid>/cmdline -> MUST protect (fail-closed)
		`0 0 10.0.0.1:22 198.51.100.22:52003 users:(("sshd",pid=3003,fd=4))`,
		// Hidden process on port 22 -> MUST protect (fail-closed)
		`0 0 10.0.0.1:22 198.51.100.23:52004`,
		// Same IP has BOTH an authenticated session AND a preauth probe -> MUST protect
		`0 0 10.0.0.1:22 198.51.100.10:51999 users:(("sshd",pid=2001,fd=4))`,
		// Normal non-SSH web worker sockets on 443/80 -> MUST NOT protect
		`0 0 10.0.0.1:443 203.0.113.20:53001 users:(("nginx",pid=20,fd=12))`,
		`0 0 10.0.0.1:80 203.0.113.21:53002 users:(("openresty",pid=21,fd=13))`,
		// Known web process on port 22 (edge case) -> MUST still protect (port 22 never skips)
		`0 0 10.0.0.1:22 198.51.100.30:53003 users:(("nginx",pid=20,fd=14))`,
	}, "\n")

	peers, err := parseSSHPeersFromSS(ssOut, readCmd)
	if err != nil {
		t.Fatal(err)
	}
	mustProtect := []string{
		"198.51.100.10", "198.51.100.11", "198.51.100.12", "198.51.100.13",
		"198.51.100.14", "198.51.100.16", "198.51.100.17",
		"198.51.100.20", "198.51.100.21", "198.51.100.22", "198.51.100.23",
		"198.51.100.24", "198.51.100.26", "198.51.100.27",
		"198.51.100.28", "198.51.100.29", "198.51.100.30", "198.51.100.31", "198.51.100.32", "198.51.100.33",
	}
	for _, ip := range mustProtect {
		if !peers[netip.MustParseAddr(ip)] {
			t.Errorf("expected %s to be protected, got peers=%v", ip, peers)
		}
	}
	mustNotProtect := []string{
		"203.0.113.10", "203.0.113.11", "203.0.113.12", "203.0.113.13",
		"203.0.113.20", "203.0.113.21",
	}
	for _, ip := range mustNotProtect {
		if peers[netip.MustParseAddr(ip)] {
			t.Errorf("expected %s NOT to be protected, got peers=%v", ip, peers)
		}
	}
}
