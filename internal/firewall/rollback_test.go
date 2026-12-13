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

func openGuardedTest(dir string, cfg config.Firewall, dry bool, hosts []string) (*Manager, error) {
	m, err := Open(dir, cfg, dry, hosts)
	if err == nil {
		m.checkLive = func(context.Context) error { return nil }
		m.arm = func(context.Context, string, string) error { return nil }
		m.armed = func(context.Context, string) error { return nil }
	}
	return m, err
}

func TestIndependentRollbackOnlyPending(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults().Firewall
	cfg.DryRun = false
	fw := &memoryFirewall{active: map[netip.Addr]bool{}}
	open := func() *Manager {
		m, err := openGuardedTest(dir, cfg, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		m.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
		m.selectBackend = func(context.Context, string) (Firewall, error) { return fw, nil }
		m.resolve = func(string) (Firewall, error) { return fw, nil }
		return m
	}
	ctx := t.Context()
	ban := func(m *Manager, ip string) string {
		if b, _, e := m.Ban(ctx, ip, "TEST", "", time.Hour, time.Now()); e != nil || b == nil || b.DryRun {
			t.Fatalf("ban %v %v", b, e)
		}
		return m.Pending()[ip].ID
	}
	m := open()
	one := ban(m, "192.0.2.1")
	if one == "" || one != ban(m, "192.0.2.2") {
		t.Fatal("one batch per round")
	}
	if e := open().Confirm(one, time.Now()); e != nil {
		t.Fatal(e)
	}
	two := ban(open(), "192.0.2.3")
	if e := open().rollback(ctx, one); e != nil || len(fw.active) != 3 {
		t.Fatal("stale timer changed rules", e)
	}
	if e := open().Confirm(two, time.Now().Add(time.Hour)); e == nil {
		t.Fatal("late confirmation")
	}
	fw.failUnban = true
	if e := open().rollback(ctx, two); e == nil || len(open().Pending()) != 1 {
		t.Fatal("lost failed rollback")
	}
	fw.failUnban = false
	if e := open().rollback(ctx, two); e != nil || len(fw.active) != 2 || len(open().Pending()) != 0 {
		t.Fatal("pending rollback", e)
	}
	newID := ban(open(), "192.0.2.3")
	if e := open().rollback(ctx, two); e != nil || len(fw.active) != 3 || newID == two {
		t.Fatal("old timer removed re-ban")
	}
	fw.failUnban = true
	if e := open().EnterDryRun(ctx); e == nil || open().Dry() || len(open().Active()) != 3 {
		t.Fatal("unverified mode switch")
	}
	fw.failUnban = false
	if e := open().EnterDryRun(ctx); e != nil || !open().Dry() || len(fw.active) != 0 || len(open().Active()) != 0 {
		t.Fatal("mode switch", e)
	}
	if e := open().ResumeLive(ctx); e != nil || open().Dry() {
		t.Fatal("resume", e)
	}
}

func TestNoWatchdogNeverMutates(t *testing.T) {
	cfg := config.Defaults().Firewall
	cfg.DryRun = false
	for _, stage := range []string{"preflight", "timer", "readback"} {
		m, err := openGuardedTest(t.TempDir(), cfg, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		fw := &memoryFirewall{active: map[netip.Addr]bool{}}
		m.selectBackend = func(context.Context, string) (Firewall, error) { return fw, nil }
		m.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
		switch stage {
		case "preflight":
			m.checkLive = func(context.Context) error { return errors.New("failed") }
		case "timer":
			m.arm = func(context.Context, string, string) error { return errors.New("failed") }
		case "readback":
			m.armed = func(context.Context, string) error { return errors.New("failed") }
		}
		b, _, err := m.Ban(t.Context(), "192.0.2.99", "TEST", "", time.Hour, time.Now())
		if err == nil || b == nil || !b.DryRun || !m.Dry() || fw.bans != 0 || len(m.Active()) != 0 {
			t.Fatalf("%s: %v %v", stage, b, err)
		}
	}
}

func TestListenInspection(t *testing.T) {
	got, err := listenPorts("tcp LISTEN 0 128 *:2222 *:*\nudp UNCONN 0 0 [::]:53 [::]:*\ntcp LISTEN 0 8 [::]:2222 *:*\n")
	if err != nil || strings.Join(got, ",") != "tcp/2222,udp/53" {
		t.Fatal(got, err)
	}
	for _, s := range []string{"tcp ?", "udp UNCONN 0 0 *:bad *:*", "tcp ESTAB 0 0 *:22 *:*"} {
		if _, err := listenPorts(s); err == nil {
			t.Fatal("invalid port table")
		}
	}
}
