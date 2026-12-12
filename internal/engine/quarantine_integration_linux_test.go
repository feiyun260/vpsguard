//go:build linux && (amd64 || arm64)

package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
	"vpsguard/internal/config"
	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

// Opt in only on a disposable Linux host. The fixture parent must already
// be root:root0700 under protected ancestors, on a lease-capable filesystem.
func TestQuarantineLocalFilesystem(t *testing.T) {
	base := os.Getenv("VPSGUARD_TEST_PRIVATE_ROOT")
	if base == "" || os.Geteuid() != 0 {
		t.Skip("requires explicit private Linux test directory and root")
	}
	d, e := qDirectory(base, true, 0)
	if e != nil {
		t.Fatal(e)
	}
	d.Close()
	for _, scenario := range []string{"restore", "writers", "hardlink", "symlink", "recurrence", "incomplete", "cap", "dry_clock", "unsafe_child", "frozen_retry", "agent_lock", "reserve_crash", "state_trust", "trusted_config", "lease_break", "frozen_round", "reserve_replaced"} {
		t.Run(scenario, func(t *testing.T) {
			tmp, e := os.MkdirTemp(base, "fixture-")
			if e != nil {
				t.Fatal(e)
			}
			defer os.RemoveAll(tmp)
			site := filepath.Join(tmp, "site")
			static := filepath.Join(site, "static")
			vault := filepath.Join(tmp, "vault")
			state := filepath.Join(tmp, "state")
			for _, p := range []string{site, static, vault, state} {
				if e = os.Mkdir(p, 0700); e != nil {
					t.Fatal(e)
				}
			}
			manifest := []byte(fmt.Sprintf(`{"schema":1,"generation":1,"root":%q,"static_dir":%q,"published":"2000-01-01T00:00:00Z","files":[]}`, site, static))
			mp := filepath.Join(tmp, "release.json")
			if e = os.WriteFile(mp, manifest, 0444); e != nil {
				t.Fatal(e)
			}
			target := config.QuarantineTarget{Root: site, StaticDir: static, ServiceUID: 65534, Vault: vault, Manifest: mp, ManifestSHA256: fmt.Sprintf("%x", sha256.Sum256(manifest))}
			c := config.Defaults()
			c.StateDir = state
			c.QuarantineTargets = []config.QuarantineTarget{target}
			c.WebRoots = []string{site}
			c.QuarantinePaused = true
			if e = QuarantineAdmin(c, "quarantine-init", ""); e != nil {
				t.Fatal(e)
			}
			p := filepath.Join(static, "sample.pHP8")
			fixture := []byte("harmless fixture")
			if e = os.WriteFile(p, fixture, 0600); e != nil {
				t.Fatal(e)
			}
			if e = os.Chown(p, 65534, 65534); e != nil {
				t.Fatal(e)
			}
			old := time.Unix(100, 0)
			if e = os.Chtimes(p, old, old); e != nil {
				t.Fatal(e)
			}
			business := filepath.Join(site, "outside.php")
			ini := filepath.Join(static, ".user.ini")
			for _, name := range []string{business, ini} {
				if e = os.WriteFile(name, fixture, 0600); e != nil {
					t.Fatal(e)
				}
			}
			now := time.Now()
			c.QuarantinePaused = false
			run := func(dry bool) error { _, e := quarantineRound(context.Background(), c, dry, now); return e }
			switch scenario {
			case "frozen_round":
				s, e := qLoad(c, now)
				if e != nil {
					t.Fatal(e)
				}
				s.Frozen = true
				if e = qSave(c, s); e != nil {
					t.Fatal(e)
				}
				log := filepath.Join(tmp, "access.log")
				if e = os.WriteFile(log, nil, 0600); e != nil {
					t.Fatal(e)
				}
				c.NginxLogs = []string{log}
				c.Firewall.Backend = "noop"
				ctx := context.Background()
				ledger := filepath.Join(state, "quarantine.json")
				before, e := os.ReadFile(ledger)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.Link(p, filepath.Join(static, "hard.php")); e != nil {
					t.Fatal(e)
				}
				oldFile := filepath.Join(static, "older.phtml")
				if e = os.WriteFile(oldFile, fixture, 0600); e != nil {
					t.Fatal(e)
				}
				if e = os.Chtimes(oldFile, old, old); e != nil {
					t.Fatal(e)
				}
				first, e := Round(ctx, c, false, now)
				if e == nil {
					t.Fatal("missing freeze")
				}
				observed := map[string]bool{}
				for _, ev := range first.Events {
					if ev.Rule == model.StaticQuarantine && ev.Severity == model.P0 && ev.Evidence.Result == "observe_only" {
						observed[ev.Evidence.ObservationID] = true
					}
				}
				if len(observed) != 3 || observed[""] {
					t.Fatal("missing old or linked files", first.Events)
				}
				row := fmt.Sprintf(`192.0.2.20 - - [%s] "GET /?q=union%%20select HTTP/1.1" 403 0`+"\n", now.Format("02/Jan/2006:15:04:05 -0700"))
				if e = os.WriteFile(log, []byte(row+row), 0600); e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(filepath.Join(static, "private-name.php"), fixture, 0600); e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(filepath.Join(static, "another.php"), fixture, 0600); e != nil {
					t.Fatal(e)
				}
				now = time.Now()
				rep, e := Round(ctx, c, true, now)
				if e == nil {
					t.Fatal("missing freeze")
				}
				network := false
				redacted := map[string]bool{}
				fresh := 0
				for _, ev := range rep.Events {
					if ev.Ban != nil && ev.Ban.DryRun {
						network = true
					}
					if ev.Message == "Changed executable in private static tree" {
						redacted[ev.Evidence.ObservationID] = true
					}
					if ev.Rule == model.StaticQuarantine {
						if ev.Evidence.Result != "observe_only" || observed[ev.Evidence.ObservationID] {
							t.Fatal("repeated finding", ev)
						}
						fresh++
					}
				}
				after, e := os.ReadFile(ledger)
				if e != nil || !bytes.Equal(before, after) {
					t.Fatal("changed frozen ledger")
				}
				if !network || len(redacted) != 2 || redacted[""] || fresh != 2 {
					t.Fatal(rep.Events)
				}
				return
			case "lease_break":
				f, e := os.Open(p)
				if e != nil {
					t.Fatal(e)
				}
				defer f.Close()
				release, valid, e := qLease(f)
				if e != nil {
					t.Fatal(e)
				}
				done := make(chan error, 1)
				go func() {
					w, e := os.OpenFile(p, os.O_WRONLY, 0)
					if e == nil {
						e = w.Close()
					}
					done <- e
				}()
				deadline := time.Now().Add(time.Second * 3)
				for valid() {
					if time.Now().After(deadline) {
						release()
						t.Fatal("no lease break")
					}
					time.Sleep(time.Millisecond)
				}
				release()
				select {
				case e := <-done:
					if e != nil {
						t.Fatal(e)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("writer still blocked")
				}
				return
			case "trusted_config":
				cfgPath := filepath.Join(tmp, "config.json")
				b, e := json.Marshal(c)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(cfgPath, b, 0600); e != nil {
					t.Fatal(e)
				}
				if _, e = config.Load(cfgPath); e != nil {
					t.Fatal(e)
				}
				if e = os.Chmod(cfgPath, 0666); e != nil {
					t.Fatal(e)
				}
				if _, e = config.Load(cfgPath); e == nil {
					t.Fatal("writable config accepted")
				}
				if e = os.Chmod(cfgPath, 0600); e != nil {
					t.Fatal(e)
				}
				for _, bad := range []string{static, state, mp, site} {
					c.QuarantineTargets[0].Vault = bad
					if e = c.Validate(); e == nil {
						t.Fatalf("overlap accepted: %s", bad)
					}
				}
				return
			case "state_trust":
				if e = os.Chmod(state, 0777); e != nil {
					t.Fatal(e)
				}
				if _, e = Round(context.Background(), c, true, now); e == nil {
					t.Fatal("untrusted shared state accepted")
				}
				return
			case "reserve_crash", "reserve_replaced":
				// 模拟 durable reserved 已写、尚未创建私有目录的崩溃切点。
				s, e := qLoad(c, now)
				if e != nil {
					t.Fatal(e)
				}
				info, e := os.Stat(p)
				if e != nil {
					t.Fatal(e)
				}
				st := info.Sys().(*syscall.Stat_t)
				id := qID()
				r := qRecord{Phase: "reserved", Vault: vault, Tree: static, Path: filepath.Base(p), SHA: fmt.Sprintf("%x", sha256.Sum256(fixture)), Dev: st.Dev, Ino: st.Ino, UID: st.Uid, GID: st.Gid, Mode: st.Mode, Size: st.Size, Mtime: st.Mtim.Nano(), Ctime: st.Ctim.Nano()}
				s.Frozen = true
				s.Records[id] = r
				if e = qSave(c, s); e != nil {
					t.Fatal(e)
				}
				c.QuarantinePaused = true
				if QuarantineAdmin(c, "quarantine-resume", "") == nil {
					t.Fatal("resumed without verification")
				}
				if scenario == "reserve_replaced" {
					if e = os.Rename(p, p+".old"); e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(p, fixture, 0600); e != nil {
						t.Fatal(e)
					}
					if QuarantineAdmin(c, "quarantine-verify", id) == nil || QuarantineAdmin(c, "quarantine-resume", "") == nil {
						t.Fatal("accepted substituted source")
					}
					return
				}
				writer, e := os.OpenFile(p, os.O_WRONLY, 0)
				if e != nil {
					t.Fatal(e)
				}
				if QuarantineAdmin(c, "quarantine-verify", id) == nil {
					t.Fatal("accepted open writer")
				}
				writer.Close()
				if e = QuarantineAdmin(c, "quarantine-verify", id); e != nil {
					t.Fatal(e)
				}
				if e = QuarantineAdmin(c, "quarantine-resume", ""); e != nil {
					t.Fatal(e)
				}
				c.QuarantinePaused = false
				now = time.Now()
				if e = run(false); e != nil {
					t.Fatal(e)
				}
				c.QuarantinePaused = true
				if e = QuarantineAdmin(c, "quarantine-resume", ""); e != nil {
					t.Fatal("closed reserve prevented later resume", e)
				}
				return
			case "agent_lock":
				l, e := store.Lock(state, "agent")
				if e != nil {
					t.Fatal(e)
				}
				defer l.Close()
				c.QuarantinePaused = true
				if QuarantineAdmin(c, "quarantine-resume", "") == nil {
					t.Fatal("ignored agent lock")
				}
				return
			case "dry_clock":
				statefile := filepath.Join(state, "quarantine.json")
				before, e := os.ReadFile(statefile)
				if e != nil {
					t.Fatal(e)
				}
				if e = run(true); e != nil {
					t.Fatal(e)
				}
				now = now.Add(-time.Hour)
				if run(true) == nil {
					t.Fatal("clock rollback accepted")
				}
				after, e := os.ReadFile(statefile)
				if e != nil || !bytes.Equal(before, after) {
					t.Fatal("dry run modified state")
				}
				now = now.Add(time.Hour)
				if e = run(false); e != nil {
					t.Fatal(e)
				}
				return
			case "unsafe_child":
				if e = os.Chown(static, 65534, 65534); e != nil {
					t.Fatal(e)
				}
				sub := filepath.Join(static, "safe.php")
				if e = os.Mkdir(sub, 0700); e != nil {
					t.Fatal(e)
				}
				for _, name := range []string{"pic.png", "extra.php"} {
					if e = os.WriteFile(filepath.Join(sub, name), fixture, 0600); e != nil {
						t.Fatal(e)
					}
				}
				events, e := quarantineRound(context.Background(), c, false, now)
				if e != nil {
					t.Fatal(e)
				}
				found := map[string]bool{}
				for _, ev := range events {
					found[ev.Evidence.Result] = true
				}
				if !found["replaceable_parent"] || !found["script_directory"] || !found["moved"] {
					t.Fatal(found)
				}
				for _, name := range []string{"pic.png", "extra.php"} {
					if _, e = os.Stat(filepath.Join(sub, name)); e != nil {
						t.Fatal(e)
					}
				}
				return
			case "writers":
				w, e := os.OpenFile(p, os.O_WRONLY, 0)
				if e != nil {
					t.Fatal(e)
				}
				if run(false) == nil {
					t.Fatal("ignored writer")
				}
				w.Close()
				if run(false) == nil {
					t.Fatal("auto-thawed")
				}
				c.QuarantinePaused = true
				if e = QuarantineAdmin(c, "quarantine-resume", ""); e != nil {
					t.Fatal(e)
				}
				c.QuarantinePaused = false
				now = time.Now()
				if e = run(false); e != nil {
					t.Fatal(e)
				}
				if _, e = os.Stat(p); !os.IsNotExist(e) {
					t.Fatal("did not isolate after writer exit")
				}
				return
			case "hardlink":
				if e = os.Link(p, p+".link"); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e = os.Symlink(business, filepath.Join(static, "linked.php")); e != nil {
					t.Fatal(e)
				}
			case "incomplete", "cap":
				s, e := qLoad(c, now)
				if e != nil {
					t.Fatal(e)
				}
				if scenario == "cap" {
					s.Bytes = qCapacity
				} else {
					s.Records[qID()] = qRecord{Phase: "prepared"}
				}
				if e = qSave(c, s); e != nil {
					t.Fatal(e)
				}
			}
			if scenario != "restore" && scenario != "recurrence" && scenario != "frozen_retry" {
				if run(false) == nil {
					t.Fatal("unsafe action accepted")
				}
				if scenario != "symlink" {
					if _, e = os.Stat(p); e != nil {
						t.Fatal("source lost")
					}
				}
				return
			}
			if e = run(true); e != nil {
				t.Fatal(e)
			}
			if _, e = os.Stat(p); e != nil {
				t.Fatal("dry run moved source")
			}
			if e = run(false); e != nil {
				t.Fatal(e)
			}
			s, e := qLoad(c, now)
			if e != nil || len(s.Records) != 1 {
				t.Fatalf("record missing: %v", e)
			}
			//只检查初始记录，冻结测试会在同一映射中插入另一条冲突记录。
			for _, id := range slices.Collect(maps.Keys(s.Records)) {
				if _, e = os.Lstat(p); !os.IsNotExist(e) {
					t.Fatal("source still present")
				}
				if e = os.WriteFile(p, []byte("occupied"), 0600); e != nil {
					t.Fatal(e)
				}
				if scenario == "recurrence" {
					if e = os.Chown(p, 65534, 65534); e != nil {
						t.Fatal(e)
					}
					events, e := quarantineRound(context.Background(), c, false, now)
					found := false
					for _, ev := range events {
						if ev.Severity == model.P0 && ev.Evidence.Result == "recurrence_moved" && ev.Evidence.RecordID != id {
							found = true
						}
					}
					if e != nil || !found {
						t.Fatal("recurrence not re-isolated", e, events)
					}
					return
				}
				c.QuarantinePaused = true
				if QuarantineAdmin(c, "quarantine-restore", id) == nil {
					t.Fatal("overwrote collision")
				}
				if e = os.Remove(p); e != nil {
					t.Fatal(e)
				}
				if scenario == "frozen_retry" {
					s.Frozen = true
					r := s.Records[id]
					r.Phase = "restoring"
					s.Records[id] = r
					s.Records[qID()] = qRecord{Phase: "conflict", Tree: static, Vault: vault}
					if e = qSave(c, s); e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(filepath.Join(vault, id, "restore-old"), fixture, 0600); e != nil {
						t.Fatal(e)
					}
					if QuarantineAdmin(c, "quarantine-resume", "") == nil {
						t.Fatal("unknown conflict cleared")
					}
				}
				if e = QuarantineAdmin(c, "quarantine-restore", id); e != nil {
					t.Fatal(e)
				}
				for _, name := range []string{business, ini, p} {
					b, e := os.ReadFile(name)
					if e != nil || string(b) != string(fixture) {
						t.Fatal("unexpected fixture contents")
					}
				}
			}
		})
	}
}
