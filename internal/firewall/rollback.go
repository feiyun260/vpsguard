package firewall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/store"
)

// A pending receipt and its ban are committed together under the agent lock.
// Never send batch identifiers in the Hub or notification protocols.
const confirmationWindow = 2 * time.Minute

type Receipt struct {
	ID       string    `json:"id"`
	Deadline time.Time `json:"deadline"`
	// Boot records the kernel boot ID when the transient rollback timer was
	// armed. systemd transient timers do not survive a reboot, so a changed
	// boot ID means the independent rollback guarantee was lost and the
	// unconfirmed rules must be revoked unconditionally.
	Boot string `json:"boot,omitempty"`
}

func (m *Manager) Pending() map[string]Receipt { return maps.Clone(m.state.Pending) }

func listenPorts(out string) ([]string, error) {
	ports := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 6 || !(fields[0] == "tcp" && fields[1] == "LISTEN" || fields[0] == "udp" && fields[1] == "UNCONN") {
			return nil, errors.New("unrecognized listener table")
		}
		_, port, err := net.SplitHostPort(fields[4])
		n, e := strconv.ParseUint(port, 10, 16)
		if err != nil || e != nil || n == 0 {
			return nil, errors.New("invalid listener endpoint")
		}
		ports[fields[0]+"/"+port] = true
	}
	return slices.Sorted(maps.Keys(ports)), nil
}

// Listening ports are inventory only. A port is never a blanket allow rule.
func Listeners(ctx context.Context) ([]string, error) {
	out, err := systemRunner(ctx, "ss", "-Hlnut")
	if err != nil {
		return nil, fmt.Errorf("listener preflight: %w", err)
	}
	return listenPorts(out)
}

func livePreflight(ctx context.Context) error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("Linux root required")
	}
	if _, err := Listeners(ctx); err != nil {
		return err
	}
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return err
	}
	_, err := systemRunner(ctx, "systemctl", "show", "--property=Version", "--value")
	return err
}
func (m *Manager) preflight(ctx context.Context) {
	if m.checked || m.suspended != nil {
		return
	}
	m.checked = true
	if err := m.checkLive(ctx); err != nil {
		m.Suspend(fmt.Errorf("live protection unavailable; simulation only: %w", err))
	}
}

func validBatch(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && strings.ToLower(id) == id
}
func timerName(id string) string { return "vpsguard-rollback-" + id }
func timerActive(ctx context.Context, id string) error {
	out, err := systemRunner(ctx, "systemctl", "is-active", timerName(id)+".timer")
	if err != nil || strings.TrimSpace(out) != "active" {
		return errors.New("rollback timer not active")
	}
	return nil
}
func armRollback(ctx context.Context, dir, id string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return err
	}
	// systemd expands specifiers. Do not pass paths whose meaning could change.
	if strings.ContainsAny(exe, "%$\r\n") || !filepath.IsAbs(exe) {
		return errors.New("unsupported rollback path")
	}
	if canonical, e := filepath.EvalSymlinks(exe); e != nil || canonical != exe {
		return errors.New("rollback path must be canonical")
	}
	if err := checkRollbackDir(dir); err != nil {
		return err
	}
	// The transient unit is outside the agent cgroup. It requires neither the
	// original config file nor a running Hub. systemd retries a busy agent lock.
	_, err = systemRunner(ctx, "systemd-run", "--quiet", "--collect", "--unit="+timerName(id),
		"--on-active="+strconv.Itoa(int(confirmationWindow/time.Second))+"s", "--timer-property=AccuracySec=1s",
		"--property=Restart=on-failure", "--property=RestartSec=5s", "--", exe, "rollback-batch", "--state-dir", dir, id)
	return err
}

// checkRollbackDir validates the state directory itself: a real (non-symlink),
// root-owned 0700 directory outside temporary directories. It is used when
// arming the timer, before the first bans.json is persisted.
func checkRollbackDir(dir string) error {
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, "%$\r\n") {
		return errors.New("unsupported rollback path")
	}
	li, err := os.Lstat(dir)
	if err != nil || !li.IsDir() || li.Mode()&os.ModeSymlink != 0 || li.Mode().Perm()&0077 != 0 {
		return errors.New("rollback requires private state directory")
	}
	return verifyRollbackDir(dir, li)
}

// checkRollbackState additionally requires a real bans.json registry, so it is
// used by RollbackBatch where the registry is actually read. Lstat (not Stat)
// rejects a symlinked directory or registry without following it.
func checkRollbackState(dir string) error {
	if err := checkRollbackDir(dir); err != nil {
		return err
	}
	if fi, err := os.Lstat(filepath.Join(dir, "bans.json")); err != nil || !fi.Mode().IsRegular() {
		return errors.New("rollback ban registry missing or invalid")
	}
	return nil
}

// verifyRollbackDir rejects state directories that a PrivateTmp=yes service
// cannot reliably share with the independent systemd timer, or that are not
// owned by root. Both the literal path and its fully-resolved real path are
// checked so a symlinked ancestor cannot redirect the directory into a
// temporary location that the timer cannot see.
func verifyRollbackDir(dir string, fi os.FileInfo) error {
	if err := rejectTempDir(filepath.Clean(dir)); err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return errors.New("rollback state directory cannot be resolved")
	}
	if err := rejectTempDir(real); err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		return errors.New("rollback state directory must be owned by root")
	}
	return nil
}

// rejectTempDir rejects paths that resolve under a temporary directory. A
// transient systemd timer runs outside the agent's PrivateTmp namespace, so
// such a path would resolve to a different location (or be missing) for the
// timer and leave an unconfirmed ban without a rollback.
func rejectTempDir(path string) error {
	for _, tmp := range []string{"/tmp", "/var/tmp", "/dev/shm", "/private/tmp"} {
		if path == tmp || strings.HasPrefix(path, tmp+string(filepath.Separator)) {
			return errors.New("rollback state directory must not be under a temporary directory")
		}
	}
	return nil
}
func (m *Manager) checkArmed(ctx context.Context, r Receipt) error {
	if !time.Now().Before(r.Deadline) {
		m.Suspend(errors.New("rollback confirmation window elapsed"))
	} else if err := m.armed(ctx, r.ID); err != nil {
		m.Suspend(fmt.Errorf("cannot verify independent rollback: %w", err))
	}
	return m.suspended
}

func (m *Manager) armBatch(ctx context.Context) error {
	if m.batch.ID == "" {
		return m.newBatch(ctx)
	}
	return m.checkArmed(ctx, m.batch)
}

// newBatch always arms a fresh, independent rollback batch. The kernel boot ID
// is read BEFORE arming: if it cannot be read, no live ban is permitted and the
// receipt is never persisted with an empty Boot field.
func (m *Manager) newBatch(ctx context.Context) error {
	boot, err := m.bootID()
	if err != nil {
		m.Suspend(fmt.Errorf("cannot verify boot ID for independent rollback; simulation only: %w", err))
		return m.suspended
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		m.Suspend(err)
		return err
	}
	m.batch = Receipt{ID: hex.EncodeToString(nonce[:]), Deadline: time.Now().UTC().Add(confirmationWindow), Boot: boot}
	if err := m.arm(ctx, filepath.Dir(m.path), m.batch.ID); err != nil {
		m.Suspend(fmt.Errorf("cannot arm independent rollback; simulation only: %w", err))
		return m.suspended
	}
	return m.checkArmed(ctx, m.batch)
}

// Restoring a manual or permanent firewalld rule requires rollback protection.
// Timed probe and Hub bans retain their original TTL when restored.
func (m *Manager) protectRepair(ctx context.Context, ip string) error {
	if usesTTLOnly(m.state.Active[ip]) {
		return nil
	}
	if r, ok := m.state.Pending[ip]; ok {
		return m.checkArmed(ctx, r)
	}
	if err := m.armBatch(ctx); err != nil {
		return err
	}
	m.state.Pending[ip] = m.batch
	if err := store.Write(m.path, m.state); err != nil {
		delete(m.state.Pending, ip)
		m.Suspend(err)
		return err
	}
	return nil
}

// Confirm is deliberately local. A heartbeat or a successful rule write
// does not prove an operator can reconnect to this machine. Confirming a batch
// armed on an earlier boot is impossible: the transient timer did not survive
// the reboot, so such a confirmation is always rejected.
func (m *Manager) Confirm(id string, now time.Time) error {
	if m.Dry() || !validBatch(id) {
		return errors.New("confirmation requires a live mode and valid batch")
	}
	boot, bootErr := m.bootID()
	next := m.state
	next.Pending = maps.Clone(m.state.Pending)
	for ip, r := range next.Pending {
		if r.ID != id {
			continue
		}
		if !now.Before(r.Deadline) {
			return errors.New("confirmation expired")
		}
		if r.Boot == "" || bootErr != nil || boot != r.Boot {
			return errors.New("confirmation requires the current boot")
		}
		delete(next.Pending, ip)
	}
	if len(next.Pending) == len(m.state.Pending) {
		return errors.New("unknown rollback batch")
	}
	if err := store.Write(m.path, next); err != nil {
		return err
	}
	m.state = next
	return nil
}

func (m *Manager) rollback(ctx context.Context, id string) error {
	if !validBatch(id) {
		return errors.New("invalid rollback batch")
	}
	var result error
	for ip, r := range m.state.Pending {
		if r.ID == id {
			result = errors.Join(result, m.remove(ctx, ip, true))
		}
	}
	return result
}

// RollbackBatch is the only timer entry point. A stale timer after confirmation,
// cleanup or re-ban is harmless because IDs are never reused. It fails closed:
// a missing state directory or bans registry must not be silently recreated.
func RollbackBatch(ctx context.Context, dir, id string) error {
	if !filepath.IsAbs(dir) || !validBatch(id) {
		return errors.New("invalid rollback target")
	}
	// Verify the state directory and registry before acquiring the lock, and
	// again after, so a concurrent swap cannot race the read.
	if err := checkRollbackState(dir); err != nil {
		return err
	}
	lock, err := store.Lock(dir, "agent")
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := checkRollbackState(dir); err != nil {
		return err
	}
	m, err := Open(dir, config.Firewall{}, false, nil)
	if err != nil {
		return err
	}
	return m.rollback(ctx, id)
}

func (m *Manager) setSimulation(enabled bool) error {
	next := m.state
	next.Simulate = enabled
	if err := store.Write(m.path, next); err != nil {
		return err
	}
	m.state = next
	m.dry = enabled
	return nil
}

// This explicit operation is separate from a read-only --dry-run preview.
// The dry-run latch is persisted FIRST so that even a partial unban failure
// can never leave the node adding new live rules; existing rules are then
// revoked and verified one by one.
func (m *Manager) EnterDryRun(ctx context.Context) error {
	if err := m.setSimulation(true); err != nil {
		return err
	}
	var result error
	for ip := range m.state.Active {
		result = errors.Join(result, m.remove(ctx, ip, true))
	}
	if result != nil {
		return result
	}
	if len(m.state.Active) != 0 || len(m.state.Pending) != 0 {
		return errors.New("unverified active rules remain")
	}
	return nil
}
func (m *Manager) ResumeLive(ctx context.Context) error {
	if m.cfg.DryRun || m.cfg.Backend == "noop" || !m.state.Simulate {
		return errors.New("live configuration and explicit simulation latch required")
	}
	m.preflight(ctx)
	if m.suspended != nil {
		return m.suspended
	}
	if _, err := m.guard.Peers(ctx); err != nil {
		return err
	}
	return m.setSimulation(false)
}
