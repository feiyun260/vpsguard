//go:build linux && (amd64 || arm64)

package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
	"vpsguard/internal/config"
	"vpsguard/internal/detector"
	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

const qDir = syscall.O_DIRECTORY | syscall.O_RDONLY
const qPath = 0x200000

// Linux UAPI: openat2, RESOLVE_BENEATH | NO_SYMLINKS | NO_XDEV.
func qOpen(dir *os.File, name string, flags int) (*os.File, error) {
	p, e := syscall.BytePtrFromString(name)
	if e != nil {
		return nil, e
	}
	if flags&qPath == 0 {
		flags |= syscall.O_NONBLOCK
	}
	how := [3]uint64{uint64(flags | syscall.O_CLOEXEC), 0, 0x0d}
	r, _, eno := syscall.Syscall6(437, dir.Fd(), uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&how)), 24, 0, 0)
	runtime.KeepAlive(dir)
	if eno != 0 {
		return nil, eno
	}
	return os.NewFile(r, name), nil
}
func qRename(from *os.File, a string, to *os.File, b string) error {
	x, e := syscall.BytePtrFromString(a)
	if e != nil {
		return e
	}
	y, e := syscall.BytePtrFromString(b)
	if e != nil {
		return e
	}
	nr := uintptr(316)
	if runtime.GOARCH == "arm64" {
		nr = 276
	}
	_, _, eno := syscall.Syscall6(nr, from.Fd(), uintptr(unsafe.Pointer(x)), to.Fd(), uintptr(unsafe.Pointer(y)), 1, 0)
	runtime.KeepAlive(from)
	runtime.KeepAlive(to)
	if eno != 0 {
		return eno
	}
	return nil
}
func qStat(f *os.File) (s syscall.Stat_t, e error) { e = syscall.Fstat(int(f.Fd()), &s); return }
func qTrustedDir(f *os.File, private bool) error {
	s, e := qStat(f)
	if e != nil || s.Uid != 0 || s.Gid != 0 || s.Mode&syscall.S_IFMT != syscall.S_IFDIR || s.Mode&0022 != 0 || private && s.Mode&07777 != 0700 {
		return qStop
	}
	return nil
}

// Every directory entry leading to the final directory is protected. The
// final static parent may permit the configured account to create files.
func qDirectory(path string, private bool, writer uint32) (*os.File, error) {
	if filepath.Clean(path) != path || !filepath.IsAbs(path) {
		return nil, qStop
	}
	d, e := os.Open("/")
	if e != nil {
		return nil, e
	}
	if path != "/" {
		for _, c := range strings.Split(path[1:], "/") {
			if e = qTrustedDir(d, false); e != nil {
				d.Close()
				return nil, e
			}
			next, e := qOpen(d, c, qDir)
			d.Close()
			if e != nil {
				return nil, e
			}
			d = next
		}
	}
	if writer == 0 {
		e = qTrustedDir(d, private)
	} else {
		s, err := qStat(d)
		if err != nil || (s.Uid != 0 && s.Uid != writer) {
			e = qStop
		}
	}
	if e != nil {
		d.Close()
		return nil, e
	}
	return d, nil
}
func qTrustState(c config.Config) error {
	if os.Geteuid() != 0 {
		return qStop
	}
	d, e := qDirectory(c.StateDir, true, 0)
	if e != nil {
		return e
	}
	return d.Close()
}
func qFile(dir *os.File, name string) (*os.File, syscall.Stat_t, error) {
	var zero syscall.Stat_t
	p, e := qOpen(dir, name, qPath)
	if e != nil {
		return nil, zero, e
	}
	defer p.Close()
	s, e := qStat(p)
	if e != nil || s.Mode&syscall.S_IFMT != syscall.S_IFREG || s.Nlink != 1 {
		return nil, zero, qStop
	}
	f, e := os.Open(fmt.Sprintf("/proc/self/fd/%d", p.Fd()))
	if e != nil {
		return nil, zero, e
	}
	t, e := qStat(f)
	if e != nil || s.Ino != t.Ino || s.Dev != t.Dev {
		f.Close()
		return nil, zero, qStop
	}
	return f, t, nil
}
func qHash(f *os.File, out io.Writer) (string, error) {
	if _, e := f.Seek(0, 0); e != nil {
		return "", e
	}
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(h, out), io.LimitReader(f, qMaxFile+1))
	if e != nil || n > qMaxFile {
		return "", qStop
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func fcntl(f *os.File, cmd, val uintptr) (uintptr, error) {
	r, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), cmd, val)
	runtime.KeepAlive(f)
	if e != 0 {
		return r, e
	}
	return r, nil
}

var leaseMu sync.Mutex // SIGIO delivery is process-wide.
func qLease(f *os.File) (func(), func() bool, error) {
	leaseMu.Lock()
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGIO)
	if _, e := fcntl(f, 1024, syscall.F_RDLCK); e != nil {
		signal.Stop(ch)
		leaseMu.Unlock()
		return nil, nil, e
	}
	return func() { fcntl(f, 1024, syscall.F_UNLCK); signal.Stop(ch); leaseMu.Unlock() }, func() bool {
		select {
		case <-ch:
			return false
		default:
		}
		r, e := fcntl(f, 1025, 0)
		return e == nil && r == syscall.F_RDLCK
	}, nil
}
func qID() string { var b [16]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func qSave(c config.Config, s *qState) error {
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	return store.Write(filepath.Join(c.StateDir, "quarantine.json"), qEnvelope{b, fmt.Sprintf("%x", sha256.Sum256(b))})
}

type qEnvelope struct {
	Body json.RawMessage
	SHA  string
}

func qLoad(c config.Config, now time.Time) (*qState, error) {
	var env qEnvelope
	var s qState
	if e := store.Read(filepath.Join(c.StateDir, "quarantine.json"), &env); e != nil || env.SHA != fmt.Sprintf("%x", sha256.Sum256(env.Body)) || json.Unmarshal(env.Body, &s) != nil || s.Node != c.NodeID || s.Schema != 1 || s.Records == nil || s.Pins == nil || (s.Frozen && !c.QuarantinePaused) {
		return nil, qStop
	}
	if s.Last > now.UnixNano() {
		return nil, qStop // wait until wall time catches up
	}
	for _, r := range s.Records {
		if !c.QuarantinePaused && r.Phase != "moved" && r.Phase != "restored" && r.Phase != "closed_unmoved" && r.Phase != "closed_no_dir" && r.Phase != "verified_unmoved" && r.Phase != "verified_no_dir" {
			return nil, qStop
		}
	}
	return &s, nil
}

type qTarget struct {
	config.QuarantineTarget
	files map[string]string
	pin   qPin
}

func qCheck(q config.QuarantineTarget, now time.Time) (qTarget, error) {
	t := qTarget{QuarantineTarget: q}
	v, e := qDirectory(q.Vault, true, 0)
	if e != nil {
		return t, e
	}
	defer v.Close()
	root, e := qDirectory(q.StaticDir, false, q.ServiceUID)
	if e != nil {
		return t, e
	}
	defer root.Close()
	a, e := qStat(v)
	if e != nil {
		return t, e
	}
	b, e := qStat(root)
	if e != nil || a.Dev != b.Dev {
		return t, qStop
	}
	d, e := qDirectory(filepath.Dir(q.Manifest), false, 0)
	if e != nil {
		return t, e
	}
	defer d.Close()
	f, s, e := qFile(d, filepath.Base(q.Manifest))
	if e != nil {
		return t, e
	}
	defer f.Close()
	if s.Uid != 0 || s.Gid != 0 || s.Mode&07777 != 0444 || s.Size > 4<<20 {
		return t, qStop
	}
	body, e := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if e != nil {
		return t, e
	}
	g, files, e := q.ParseManifest(body, now)
	t.files = files
	t.pin = qPin{g, q.ManifestSHA256}
	return t, e
}
func qInventory(t qTarget, s *qState) error {
	d, e := qDirectory(t.Vault, true, 0)
	if e != nil {
		return e
	}
	defer d.Close()
	names, e := d.Readdirnames(4097)
	if e != nil && !errors.Is(e, io.EOF) {
		return e
	}
	expected := 0
	for _, r := range s.Records {
		if r.Vault == t.Vault && r.Phase != "verified_no_dir" && r.Phase != "closed_no_dir" {
			expected++
		}
	}
	if len(names) != expected {
		return qStop
	}
	for _, id := range names {
		r, ok := s.Records[id]
		if !ok || r.Vault != t.Vault || r.Tree != t.StaticDir || r.Phase == "verified_no_dir" || r.Phase == "closed_no_dir" {
			return qStop
		}
	}
	return nil
}
func qTargets(c config.Config, s *qState, now time.Time) ([]qTarget, error) {
	var ts []qTarget
	for _, q := range c.QuarantineTargets {
		t, e := qCheck(q, now)
		if e != nil {
			return nil, e
		}
		p := s.Pins[q.StaticDir]
		if p.Generation > t.pin.Generation || p.Generation == t.pin.Generation && p != t.pin {
			return nil, qStop
		}
		if e = qInventory(t, s); e != nil {
			return nil, e
		}
		s.Pins[q.StaticDir] = t.pin
		ts = append(ts, t)
	}
	return ts, nil
}
func qSyncDir(path string) error {
	d, e := os.Open(path)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func qNew(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
}

// Probe the actual private filesystem: no fallback if leases or NOREPLACE
// are unsupported. Interrupted probes leave an unknown entry and stop reuse.
func qProbe(t qTarget) error {
	p, e := os.MkdirTemp(t.Vault, "probe-")
	if e != nil {
		return e
	}
	defer os.Remove(p)
	d, e := qDirectory(p, true, 0)
	if e != nil {
		return e
	}
	defer d.Close()
	w, e := qNew(filepath.Join(p, "a"))
	if e != nil {
		return e
	}
	defer os.Remove(filepath.Join(p, "a"))
	if e = w.Close(); e != nil {
		return e
	}
	f, _, e := qFile(d, "a")
	if e != nil {
		return e
	}
	defer f.Close()
	release, ok, e := qLease(f)
	if e != nil {
		return e
	}
	defer release()
	if !ok() || !errors.Is(qRename(d, "a", d, "a"), syscall.EEXIST) {
		return qStop
	}
	if e = qRename(d, "a", d, "b"); e != nil {
		return e
	}
	defer os.Remove(filepath.Join(p, "b"))
	if !ok() {
		return qStop
	}
	return d.Sync()
}
func qAdmin(c config.Config, cmd, id string, now time.Time) error {
	if cmd == "quarantine-init" {
		if _, e := os.Lstat(filepath.Join(c.StateDir, "quarantine.json")); !errors.Is(e, os.ErrNotExist) {
			return qStop
		}
		s := &qState{Schema: 1, Node: c.NodeID, Last: now.UnixNano(), Records: map[string]qRecord{}, Pins: map[string]qPin{}}
		ts, e := qTargets(c, s, now)
		if e != nil {
			return e
		}
		for _, t := range ts {
			if e = qProbe(t); e != nil {
				return e
			}
		}
		return qSave(c, s)
	}
	if !c.QuarantinePaused {
		return qStop
	}
	s, e := qLoad(c, now)
	if e != nil {
		return e
	}
	if cmd == "quarantine-resume" {
		return qResume(c, s, now)
	}
	r, ok := s.Records[id]
	if !ok || !validRecordID(id) || !filepath.IsLocal(r.Path) || filepath.Clean(r.Path) != r.Path {
		return qStop
	}
	for _, target := range c.QuarantineTargets {
		if target.StaticDir != r.Tree || target.Vault != r.Vault {
			continue
		}
		t, e := qCheck(target, now)
		if e != nil {
			return e
		}
		pin := s.Pins[t.StaticDir]
		if pin.Generation == 0 || pin.Generation > t.pin.Generation || pin.Generation == t.pin.Generation && pin != t.pin {
			return qStop
		}
		s.Pins[t.StaticDir] = t.pin
		if cmd == "quarantine-verify" {
			if e = qVerify(t, id, &r); e != nil {
				return e
			}
			s.Records[id] = r
			s.Last = now.UnixNano()
			return qSave(c, s)
		}
		if cmd == "quarantine-restore" && (r.Phase == "moved" || r.Phase == "restoring") {
			return qRestore(c, s, t, id, r, now)
		}
	}
	return qStop
}
func qRun(ctx context.Context, c config.Config, dry bool, now time.Time) (events []model.Event, err error) {
	// 故障后重新从可信静态根做有界只读巡检，不依赖账本、清单或时间窗。
	defer func() {
		if err == nil || ctx.Err() != nil {
			return
		}
		var targets []qTarget
		for _, t := range c.QuarantineTargets {
			targets = append(targets, qTarget{QuarantineTarget: t})
		}
		obs, scanErr := qScan(ctx, c, targets, nil, true, now)
		events = append(events, obs...)
		err = errors.Join(err, scanErr)
	}()
	s, e := qLoad(c, now)
	if e != nil {
		return nil, e
	}
	defer func() {
		if !dry && err != nil && ctx.Err() == nil {
			s.Frozen = true
			err = errors.Join(err, qSave(c, s))
		}
	}()
	ts, e := qTargets(c, s, now)
	if e != nil {
		return nil, e
	}
	s.Last = now.UnixNano()
	if !dry {
		if e = qSave(c, s); e != nil {
			return nil, e
		}
	}
	return qScan(ctx, c, ts, s, dry, now)
}

// s == nil 时只读目录元数据，不申请租约、不调用预留/移动/保存。
func qScan(ctx context.Context, c config.Config, ts []qTarget, s *qState, dry bool, now time.Time) (events []model.Event, err error) {
	observe := s == nil
	count, seen := 0, 0
	var verifiedBytes int64
	for _, t := range ts {
		if !observe && !dry {
			if e := qProbe(t); e != nil {
				return events, e
			}
		}
		var walk func(*os.File, string, int, bool) error
		walk = func(d *os.File, rel string, depth int, safe bool) error {
			if depth > 32 {
				return qStop
			}
			childSafe := safe && qTrustedDir(d, false) == nil
			for {
				batch, e := d.ReadDir(64)
				if e != nil && !errors.Is(e, io.EOF) {
					if observe {
						err = qStop
						return nil
					}
					return e
				}
				for _, entry := range batch {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					seen++
					if seen > 50000 || len(events) > 100 {
						return qStop
					}
					p := filepath.Join(rel, entry.Name())
					emit := func(id, result string, sev model.Severity) {
						ev := qEvent(now, id, "inspect", result, 1, sev)
						if id == "-" {
							var st syscall.Stat_t
							if f, e := qOpen(d, entry.Name(), qPath|syscall.O_NOFOLLOW); e == nil {
								st, _ = qStat(f)
								f.Close()
							}
							ev.Evidence.ObservationID = detector.ObservationID(filepath.Join(t.StaticDir, p), st.Dev, st.Ino, st.Ctim.Nano(), st.Size)
						}
						events = append(events, ev)
					}
					if entry.IsDir() {
						if detector.StaticScript(entry.Name()) {
							emit("-", "script_directory", model.P0)
						}
						if observe && depth >= 32 {
							emit("-", "depth_limit", model.P0)
							continue
						}
						sub, e := qOpen(d, entry.Name(), qDir)
						if e != nil {
							if observe {
								emit("-", "unreadable_directory", model.P0)
								continue
							}
							return e
						}
						e = walk(sub, p, depth+1, childSafe)
						sub.Close()
						if e != nil {
							return e
						}
						continue
					}
					if strings.EqualFold(entry.Name(), ".user.ini") {
						emit("-", "config_present", model.P1)
						continue
					}
					if !detector.StaticScript(entry.Name()) {
						continue
					}
					if observe {
						emit("-", "observe_only", model.P0)
						continue
					}
					if !safe {
						emit("-", "replaceable_parent", model.P0)
						continue
					}
					stDir, err := qStat(d)
					if err != nil {
						return err
					}
					if stDir.Uid != 0 && stDir.Uid != t.ServiceUID {
						emit("-", "untrusted_parent", model.P0)
						continue
					}
					f, st, e := qFile(d, entry.Name())
					if e != nil {
						return e
					}
					id, res, e := func() (string, string, error) {
						defer f.Close()
						if want, ok := t.files[p]; ok {
							if st.Size < 0 || st.Size > qMaxFile || verifiedBytes > qCapacity-st.Size {
								return "-", "verification_limit", qStop
							}
							verifiedBytes += st.Size
							h, e := qHash(f, io.Discard)
							if e != nil || h != want {
								return "-", "release_mismatch", qStop
							}
							return "", "", nil
						}
						if st.Uid != t.ServiceUID {
							return "-", "owner_mismatch", qStop
						}
						if dry {
							return "-", "dry_run", nil
						}
						repeat := false
						for _, r := range s.Records {
							if r.Tree == t.StaticDir && r.Path == p {
								repeat = true
								break
							}
						}
						if e := s.reserve(now, count, st.Size); e != nil {
							return "-", "limit", e
						}
						count++
						id, result, err := qMove(c, s, t, d, f, p, st, now)
						if err != nil {
							if rec, ok := s.Records[id]; ok {
								rec.Phase = result
								s.Records[id] = rec
							}
						}
						if err == nil && repeat {
							result = "recurrence_moved"
						}
						return id, result, err
					}()
					if res != "" {
						sev := model.P1
						if e != nil || res == "recurrence_moved" {
							sev = model.P0
						}
						emit(id, res, sev)
					}
					if e != nil {
						return e
					}
				}
				if errors.Is(e, io.EOF) {
					return nil
				}
			}
		}
		root, e := qDirectory(t.StaticDir, false, t.ServiceUID)
		if e != nil {
			if observe {
				err = qStop
				continue
			}
			return events, e
		}
		e = walk(root, "", 0, true)
		root.Close()
		if e != nil {
			return events, e
		}
	}
	return events, err
}
