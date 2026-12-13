package firewall

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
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
		m.bootID = func() (string, error) { return "test-boot", nil }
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
	if e := open().EnterDryRun(ctx); e == nil || !open().Dry() || len(open().Active()) != 3 {
		t.Fatal("failed switch must still latch dry-run and keep tracked rules")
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

func TestRebootedPendingRevokedEvenInDryRun(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults().Firewall
	cfg.DryRun = false
	cfg.Backend = "iptables"
	fw := &memoryFirewall{active: map[netip.Addr]bool{}}
	openLive := func() *Manager {
		m, err := openGuardedTest(dir, cfg, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		m.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
		m.selectBackend = func(context.Context, string) (Firewall, error) { return fw, nil }
		m.resolve = func(string) (Firewall, error) { return fw, nil }
		m.bootID = func() (string, error) { return "boot-a", nil }
		return m
	}
	ctx := t.Context()
	now := time.Now().UTC()
	// A live ban arms a pending batch and records the boot ID at arm time.
	m := openLive()
	if b, _, err := m.Ban(ctx, "192.0.2.60", "TEST", "", time.Hour, now); err != nil || b == nil || b.DryRun {
		t.Fatalf("live ban failed: %v %v", b, err)
	}
	if len(m.Pending()) != 1 || len(fw.active) != 1 {
		t.Fatalf("expected one pending live ban: pending=%d active=%d", len(m.Pending()), len(fw.active))
	}
	// Reboot: the transient systemd timer is gone and the boot ID changed. A
	// dry-run restart must still revoke the unconfirmed rule unconditionally.
	dry, err := openGuardedTest(dir, cfg, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	dry.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
	dry.resolve = func(string) (Firewall, error) { return fw, nil }
	dry.bootID = func() (string, error) { return "boot-b", nil }
	if err := dry.Reap(ctx, now.Add(time.Minute)); err != nil {
		t.Fatalf("dry-run Reap must revoke stale pending: %v", err)
	}
	if len(fw.active) != 0 || len(dry.Active()) != 0 {
		t.Fatalf("stale unconfirmed rule survived reboot: active=%v registry=%v", fw.active, dry.Active())
	}
}

func TestRollbackDirAndMissingStateFailClosed(t *testing.T) {
	// Temporary state directories are rejected (PrivateTmp mismatch), regardless
	// of ownership, because the independent timer cannot share the agent's /tmp.
	fi, err := os.Stat("/tmp")
	if err != nil {
		t.Skip("no /tmp available")
	}
	if err := verifyRollbackDir("/tmp/vpsguard-state", fi); err == nil {
		t.Fatal("temporary state directory accepted")
	}
	// A missing state directory must fail closed, not be silently recreated.
	if err := RollbackBatch(t.Context(), filepath.Join(t.TempDir(), "missing"), strings.Repeat("a", 32)); err == nil {
		t.Fatal("missing state directory accepted")
	}
	// An existing directory without a bans registry must also fail closed.
	if err := RollbackBatch(t.Context(), t.TempDir(), strings.Repeat("a", 32)); err == nil {
		t.Fatal("missing ban registry accepted")
	}
}

func TestRollbackDirRejectsAncestorSymlinkToTmp(t *testing.T) {
	target, err := os.MkdirTemp("/tmp", "vpsguard-target-*")
	if err != nil {
		t.Skip("/tmp unavailable")
	}
	defer os.RemoveAll(target)
	parent := t.TempDir()
	link := filepath.Join(parent, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlink unsupported")
	}
	// The state dir has a literal path outside /tmp, but its ancestor is a
	// symlink resolving into /tmp: it must still be rejected.
	state := filepath.Join(link, "state")
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := checkRollbackDir(state); err == nil || !strings.Contains(err.Error(), "temporary directory") {
		t.Fatalf("ancestor symlink into /tmp must be rejected as a temporary directory, got %v", err)
	}
}

func TestPermanentUpgradeNeedsIndependentRollback(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	cfg := config.Defaults().Firewall
	cfg.DryRun = false
	cfg.Backend = "iptables"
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
	now := time.Now().UTC()
	// Seed a confirmed limited ban.
	m := open()
	first, _, err := m.Ban(ctx, "198.51.100.96", "REMOTE_BAN", "scanner", time.Hour, now)
	if err != nil || first == nil {
		t.Fatal(err)
	}
	firstID := m.Pending()[first.IP].ID
	if err := m.Confirm(firstID, now); err != nil {
		t.Fatal(err)
	}
	if len(m.Pending()) != 0 {
		t.Fatalf("confirmed ban should have no pending, got %v", m.Pending())
	}
	// Upgrading to permanent in a fresh manager must arm its own rollback batch.
	up := open()
	upgraded, _, err := up.Ban(ctx, first.IP, "REMOTE_BAN", "scanner", PermanentTTL, now.Add(time.Minute))
	if err != nil || upgraded == nil || !upgraded.Permanent {
		t.Fatalf("upgrade failed: %+v %v", upgraded, err)
	}
	pid := up.Pending()[upgraded.IP].ID
	if pid == "" || pid == firstID {
		t.Fatalf("upgrade must arm a fresh rollback batch, got %q vs %q", pid, firstID)
	}
	// An unconfirmed upgrade is revoked by its rollback batch.
	if err := open().rollback(ctx, pid); err != nil || len(fw.active) != 0 || len(open().Active()) != 0 {
		t.Fatalf("unconfirmed upgrade not revoked: %v active=%v registry=%v", err, fw.active, open().Active())
	}
}

func TestPermanentUpgradeForcesNewBatchOnSameManager(t *testing.T) {
	ctx := t.Context()
	cfg := config.Defaults().Firewall
	cfg.DryRun = false
	cfg.Backend = "iptables"
	fw := &memoryFirewall{active: map[netip.Addr]bool{}}
	m, err := openGuardedTest(t.TempDir(), cfg, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
	m.selectBackend = func(context.Context, string) (Firewall, error) { return fw, nil }
	m.resolve = func(string) (Firewall, error) { return fw, nil }

	now := time.Now().UTC()
	// A limited ban arms batch A on this same Manager.
	limited, _, err := m.Ban(ctx, "198.51.100.97", "REMOTE_BAN", "scanner", time.Hour, now)
	if err != nil || limited == nil {
		t.Fatal(err)
	}
	batchA := m.Pending()[limited.IP].ID
	// Upgrading to permanent on the SAME Manager must not reuse batch A.
	upgraded, _, err := m.Ban(ctx, limited.IP, "REMOTE_BAN", "scanner", PermanentTTL, now.Add(time.Minute))
	if err != nil || upgraded == nil || !upgraded.Permanent {
		t.Fatalf("upgrade failed: %+v %v", upgraded, err)
	}
	batchB := m.Pending()[upgraded.IP].ID
	if batchB == "" || batchB == batchA {
		t.Fatalf("upgrade must force a fresh batch, got %q (limited) vs %q (permanent)", batchA, batchB)
	}
}

func TestConfirmRejectsCrossBoot(t *testing.T) {
	ctx := t.Context()
	cfg := config.Defaults().Firewall
	cfg.DryRun = false
	cfg.Backend = "iptables"
	fw := &memoryFirewall{active: map[netip.Addr]bool{}}
	dir := t.TempDir()
	m, err := openGuardedTest(dir, cfg, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.guard.Peers = func(context.Context) (map[netip.Addr]bool, error) { return nil, nil }
	m.selectBackend = func(context.Context, string) (Firewall, error) { return fw, nil }
	m.resolve = func(string) (Firewall, error) { return fw, nil }

	now := time.Now().UTC()
	if _, _, err := m.Ban(ctx, "198.51.100.98", "REMOTE_BAN", "scanner", time.Hour, now); err != nil {
		t.Fatal(err)
	}
	id := m.Pending()["198.51.100.98"].ID
	// A manager on a different boot must refuse to confirm the old batch.
	cross, err := openGuardedTest(dir, cfg, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	cross.bootID = func() (string, error) { return "other-boot", nil }
	if err := cross.Confirm(id, now); err == nil {
		t.Fatal("cross-boot confirmation accepted")
	}
	// Confirming on the current boot still works.
	if err := m.Confirm(id, now); err != nil {
		t.Fatalf("same-boot confirmation rejected: %v", err)
	}
}
