//go:build linux && (amd64 || arm64)

package engine

import (
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
	"vpsguard/internal/config"
)

func validRecordID(id string) bool {
	b, e := hex.DecodeString(id)
	return len(b) == 16 && e == nil && hex.EncodeToString(b) == id
}

// 核验不修改任何现场文件。源目录内的原件必须连 ctime 一并匹配。
func qVerify(t qTarget, id string, r *qRecord) error {
	if !validRecordID(id) || !filepath.IsLocal(r.Path) || filepath.Clean(r.Path) != r.Path || r.Tree != t.StaticDir || r.Vault != t.Vault || len(r.SHA) != 64 || r.UID != t.ServiceUID {
		return qStop
	}
	parent, e := qDirectory(filepath.Dir(filepath.Join(t.StaticDir, r.Path)), false, t.ServiceUID)
	if e != nil {
		return e
	}
	defer parent.Close()
	name := filepath.Base(r.Path)
	matches := func(d *os.File, n string, original bool) bool {
		f, st, e := qFile(d, n)
		if e != nil {
			return false
		}
		defer f.Close()
		if original && !qObject(st, *r) || !original && (st.Uid != 0 || st.Gid != 0 || st.Mode&07777 != 0600) {
			return false
		}
		release, valid, e := qLease(f)
		if e != nil {
			return false
		}
		defer release()
		h, e := qHash(f, io.Discard)
		return e == nil && h == r.SHA && (!original || qName(d, n, *r, d == parent)) && valid()
	}
	base, e := qDirectory(t.Vault, true, 0)
	if e != nil {
		return e
	}
	defer base.Close()
	v, e := qOpen(base, id, qDir)
	if errors.Is(e, os.ErrNotExist) {
		//预留记录落盘后、创建目录前崩溃。只允许对已知切点显式核销。
		switch r.Phase {
		case "reserved", "vault_error", "reserve_failed", "verified_no_dir":
		default:
			return qStop
		}
		if !matches(parent, name, true) || !qAbsent(base, id) {
			return qStop
		}
		r.Phase = "verified_no_dir"
		return nil
	}
	if e != nil {
		return e
	}
	defer v.Close()
	if qTrustedDir(v, true) != nil || r.Phase == "verified_no_dir" {
		return qStop
	}
	if !qAbsent(v, "original") {
		if !matches(v, "snapshot", false) || !matches(v, "original", true) {
			return qStop
		}
		switch r.Phase {
		case "restored", "moved":
			return nil
		}
		if !qAbsent(parent, name) {
			return qStop
		}
		r.Phase = "moved"
		return nil
	}
	if r.Phase == "moved" || r.Phase == "restored" || r.Phase == "restoring" || !matches(parent, name, true) {
		return qStop
	}
	r.Phase = "verified_unmoved"
	return nil
}

func qResume(c config.Config, s *qState, now time.Time) error {
	ts, e := qTargets(c, s, now)
	if e != nil {
		return e
	}
	checked := 0
	for _, t := range ts {
		for id, r := range s.Records {
			if r.Vault != t.Vault {
				continue
			}
			switch r.Phase {
			case "closed_no_dir", "closed_unmoved":
				// 已解冻核销的预留不是现行源文件；后续隔离不会使其再次变成未决。
				if r.Tree != t.StaticDir || !validRecordID(id) {
					return qStop
				}
				checked++
				continue
			case "moved", "restored", "verified_unmoved", "verified_no_dir":
			default:
				return qStop
			}
			if e = qVerify(t, id, &r); e != nil {
				return e
			}
			switch r.Phase {
			case "verified_no_dir":
				r.Phase = "closed_no_dir"
			case "verified_unmoved":
				r.Phase = "closed_unmoved"
			}
			s.Records[id] = r
			checked++
		}
		if e = qProbe(t); e != nil {
			return e
		}
	}
	if checked != len(s.Records) {
		return qStop
	}
	s.Frozen = false
	s.Last = now.UnixNano()
	return qSave(c, s)
}
