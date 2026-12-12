//go:build linux && (amd64 || arm64)

package engine

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"vpsguard/internal/config"
)

func qObject(s syscall.Stat_t, r qRecord) bool {
	return s.Dev == r.Dev && s.Ino == r.Ino && s.Nlink == 1 && s.Mode == r.Mode && s.Uid == r.UID && s.Gid == r.GID && s.Size == r.Size && s.Mtim.Nano() == r.Mtime
}
func qName(d *os.File, name string, r qRecord, before bool) bool {
	f, e := qOpen(d, name, qPath)
	if e != nil {
		return false
	}
	defer f.Close()
	s, e := qStat(f)
	return e == nil && qObject(s, r) && (!before || s.Ctim.Nano() == r.Ctime)
}
func qAbsent(d *os.File, name string) bool {
	f, e := qOpen(d, name, qPath)
	if e == nil {
		f.Close()
	}
	return errors.Is(e, syscall.ENOENT)
}
func qMove(c config.Config, s *qState, t qTarget, d, f *os.File, path string, st syscall.Stat_t, now time.Time) (string, string, error) {
	id := qID()
	r := qRecord{Vault: t.Vault, Tree: t.StaticDir, Path: path, Phase: "reserved", Dev: st.Dev, Ino: st.Ino, UID: st.Uid, GID: st.Gid, Mode: st.Mode, Size: st.Size, Mtime: st.Mtim.Nano(), Ctime: st.Ctim.Nano(), Atime: st.Atim.Nano(), Created: now.UnixNano()}
	release, valid, e := qLease(f)
	if e != nil {
		return id, "lease_unavailable", e
	}
	defer release()
	r.SHA, e = qHash(f, io.Discard)
	if e != nil || !valid() {
		return id, "lease_unavailable", qStop
	}
	s.Records[id] = r
	if e = qSave(c, s); e != nil {
		return id, "reserve_failed", e
	}
	base := filepath.Join(t.Vault, id)
	if e = os.Mkdir(base, 0700); e != nil {
		return id, "vault_error", e
	}
	if e = qSyncDir(t.Vault); e != nil {
		return id, "vault_error", e
	}
	v, e := qDirectory(base, true, 0)
	if e != nil {
		return id, "vault_error", e
	}
	defer v.Close()
	w, e := qNew(filepath.Join(base, "snapshot"))
	if e != nil {
		return id, "snapshot_error", e
	}
	r.SHA, e = qHash(f, w)
	e = errors.Join(e, w.Sync(), w.Close())
	if e != nil {
		return id, "snapshot_error", e
	}
	snap, meta, e := qFile(v, "snapshot")
	if e != nil {
		return id, "snapshot_error", e
	}
	hash, e := qHash(snap, io.Discard)
	snap.Close()
	if e != nil || hash != r.SHA || meta.Size != r.Size || meta.Mode&07777 != 0600 || meta.Uid != 0 || meta.Gid != 0 {
		return id, "snapshot_error", qStop
	}
	r.Phase = "prepared"
	a, e := qNew(filepath.Join(base, "audit.json"))
	if e != nil {
		return id, "audit_error", e
	}
	e = errors.Join(json.NewEncoder(a).Encode(r), a.Sync(), a.Close(), v.Sync())
	if e != nil {
		return id, "audit_error", e
	}
	s.Records[id] = r
	if e = qSave(c, s); e != nil {
		return id, "audit_error", e
	}
	name := filepath.Base(path)
	if !qName(d, name, r, true) || !valid() {
		return id, "conflict", qStop
	}
	if e = qRename(d, name, v, "original"); e != nil {
		return id, "rename_failed", e
	}
	if e = errors.Join(v.Sync(), d.Sync()); e != nil {
		return id, "sync_failed", e
	}
	h, e := qHash(f, io.Discard)
	if e != nil || h != r.SHA || !qName(v, "original", r, false) || !qAbsent(d, name) || !valid() {
		return id, "conflict", qStop
	}
	r.Phase = "moved"
	s.Records[id] = r
	if e = qSave(c, s); e != nil {
		return id, "audit_error", e
	}
	return id, "moved", nil
}
func qRestore(c config.Config, s *qState, t qTarget, id string, r qRecord, now time.Time) error {
	if !filepath.IsLocal(r.Path) || filepath.Clean(r.Path) != r.Path || r.UID != t.ServiceUID || r.UID == 0 {
		return qStop
	}
	if _, published := t.files[r.Path]; published {
		return qStop
	}
	base := filepath.Join(t.Vault, id)
	v, e := qDirectory(base, true, 0)
	if e != nil {
		return e
	}
	defer v.Close()
	d, e := qDirectory(filepath.Dir(filepath.Join(t.StaticDir, r.Path)), false, t.ServiceUID)
	if e != nil {
		return e
	}
	defer d.Close()
	name := filepath.Base(r.Path)
	if !qAbsent(d, name) {
		return qStop
	}
	f, st, e := qFile(v, "snapshot")
	if e != nil {
		return e
	}
	defer f.Close()
	if st.Mode&07777 != 0600 || st.Uid != 0 || st.Gid != 0 || st.Size != r.Size {
		return qStop
	}
	s.Last = now.UnixNano()
	r.Phase = "restoring"
	s.Records[id] = r
	if e = qSave(c, s); e != nil {
		return e
	}
	tmpName := "restore-" + qID()
	w, e := qNew(filepath.Join(base, tmpName))
	if e != nil {
		return e
	}
	h, e := qHash(f, w)
	if e != nil || h != r.SHA {
		w.Close()
		return qStop
	}
	if e = w.Chown(int(r.UID), int(r.GID)); e == nil {
		e = w.Chmod(os.FileMode(r.Mode & 0600))
	}
	st, se := qStat(w)
	e = errors.Join(e, se, w.Sync(), w.Close(), v.Sync())
	if e != nil {
		return e
	}
	if e = qRename(v, tmpName, d, name); e != nil {
		return e
	}
	p, e := qOpen(d, name, qPath)
	if e != nil {
		return e
	}
	defer p.Close()
	after, e := qStat(p)
	if e != nil || after.Dev != st.Dev || after.Ino != st.Ino || after.Nlink != 1 {
		return qStop
	}
	if e = errors.Join(d.Sync(), v.Sync()); e != nil {
		return e
	}
	r.Phase = "restored"
	s.Records[id] = r
	return qSave(c, s)
}
