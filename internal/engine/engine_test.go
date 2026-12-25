package engine

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/detector"
	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

func TestRoundCheckpointsAndReportsDryRun(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nginx.log")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.StateDir, cfg.NodeID = dir, "test-node"
	cfg.Firewall.Backend = "noop"
	cfg.NginxLogs = []string{path}
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	if report, err := Round(ctx, cfg, true, now); err != nil || len(report.Events) != 0 {
		t.Fatalf("baseline: %+v %v", report, err)
	}
	row := fmt.Sprintf(`192.0.2.20 - - [%s] "GET /?q=union%%20select HTTP/1.1" 403 0`+"\n", now.Format("02/Jan/2006:15:04:05 -0700"))
	if err := os.WriteFile(path, []byte(row+row), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := Round(ctx, cfg, true, now)
	if err != nil || len(report.Events) != 1 || report.Events[0].Ban == nil ||
		!report.Events[0].Ban.DryRun || len(report.Bans) != 0 {
		t.Fatalf("event round: %+v %v", report, err)
	}
	if report, err := Round(ctx, cfg, true, now); err != nil || len(report.Events) != 0 {
		t.Fatalf("already checkpointed: %+v %v", report, err)
	}
	status, err := Status(cfg)
	if err != nil || len(status.Events) != 1 || len(status.Bans) != 0 {
		t.Fatalf("persistent status: %+v %v", status, err)
	}
}

func TestWebScanLimitContinuesWithoutLeakingRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private-site")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= 50000; i++ {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprint(i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "example.php"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.WebRoots = []string{root, other}
	cfg.StateDir = t.TempDir()
	cfg.AuthorizedKeys, cfg.NginxLogs, cfg.SSHLogs = nil, nil, nil
	s, err := readState(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	events, err := collect(context.Background(), cfg, &s, time.Now(), true)
	if err != nil || len(events) != 2 || events[0].Rule != detector.WebshellDrop || events[1].Rule != "WEB_SCAN_LIMIT" || events[1].Severity != model.P2 {
		t.Fatalf("want a finding from the second root and one coverage alert; got %v, %v", events, err)
	}
	if strings.Contains(events[1].Message, "private-site") || events[1].Evidence != nil {
		t.Fatal("coverage alert exposed a private root")
	}
}

func TestSensitiveProbeCooldownKeepsUnblockedResponses(t *testing.T) {
	for _, separateRounds := range []bool{false, true} {
		t.Run(fmt.Sprintf("separate_rounds=%t", separateRounds), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "nginx.log")
			if err := os.WriteFile(path, nil, 0600); err != nil {
				t.Fatal(err)
			}
			cfg := config.Defaults()
			cfg.StateDir, cfg.NodeID = dir, "test-node"
			cfg.Firewall.Backend = "noop"
			cfg.NginxLogs = []string{path}
			cfg.SensitiveThreshold = 1
			now := time.Now().UTC().Truncate(time.Second)
			ctx := context.Background()
			if _, err := Round(ctx, cfg, true, now); err != nil {
				t.Fatal(err)
			}

			row := func(status int) string {
				return fmt.Sprintf(`192.0.2.20 - - [%s] "GET /.env HTTP/1.1" %d 10`+"\n", now.Format("02/Jan/2006:15:04:05 -0700"), status)
			}
			poll := func(rows string, at time.Time, want ...int) {
				t.Helper()
				f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
				if err != nil {
					t.Fatal(err)
				}
				_, err = f.WriteString(rows)
				closeErr := f.Close()
				if err != nil || closeErr != nil {
					t.Fatalf("append log: %v, close: %v", err, closeErr)
				}
				report, err := Round(ctx, cfg, true, at)
				if err != nil || len(report.Events) != len(want) {
					t.Fatalf("got %d findings, want statuses %v: %v", len(report.Events), want, err)
				}
				for i, ev := range report.Events {
					if ev.Rule != detector.SensitiveProbe || ev.Evidence == nil || ev.Evidence.Status != want[i] {
						t.Errorf("finding %d = %+v, want SENSITIVE_PROBE with HTTP %d", i, ev, want[i])
					}
				}
			}
			if separateRounds {
				poll(row(404), now, 404)
				poll(row(200), now.Add(time.Second), 200)
			} else {
				poll(row(403)+row(404)+row(200), now, 403, 200)
			}
		})
	}
}

func TestRoundReleasesLockBeforeDeliver(t *testing.T) {
	started, done := make(chan struct{}), make(chan struct{})
	unblock := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-unblock
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	defer close(unblock)
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.URL, cfg.Hub.WriteToken = server.URL, strings.Repeat("w", 32)
	go func() {
		defer close(done)
		if _, err := Round(t.Context(), cfg, true, time.Now()); err != nil {
			t.Errorf("agent round: %v", err)
		}
	}()
	select {
	case <-started:
	case <-done:
		t.Fatal("agent quit before sending heartbeat")
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not reach network delivery")
	}
	if _, err := Status(cfg); err != nil {
		t.Fatalf("status was blocked by heartbeat delivery: %v", err)
	}
	// Keep the test context alive until the round has finished.
	unblock <- struct{}{}
	<-done
}

func TestConfigPermissionWarning(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.local.json")
	if err := os.WriteFile(p, nil, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	if warning, err := ConfigPermissionWarning(p, cfg); err != nil || warning != "" {
		t.Fatalf("private config: %q %v", warning, err)
	}
	if err := os.Chmod(p, 0640); err != nil {
		t.Fatal(err)
	}
	if warning, err := ConfigPermissionWarning(p, cfg); err != nil || !strings.Contains(warning, "chmod 600") {
		t.Fatalf("missing group permission warning: %q %v", warning, err)
	}
	cfg.Hub.WriteToken = ""
	if warning, err := ConfigPermissionWarning(p, cfg); err != nil || warning != "" {
		t.Fatalf("configuration with no secrets: %q %v", warning, err)
	}
}

func TestAuthorizedKeysBaselineBeginsWhenFileAppears(t *testing.T) {
	for _, mode := range []string{"fresh", "legacy-null"} {
		t.Run(mode, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.StateDir = t.TempDir()
			path := filepath.Join(cfg.StateDir, "authorized_keys")
			cfg.AuthorizedKeys = []string{path}
			now := time.Now()
			poll := func() []model.Event {
				t.Helper()
				report, err := Round(t.Context(), cfg, true, now)
				if err != nil {
					t.Fatal(err)
				}
				now = now.Add(time.Minute)
				return report.Events
			}
			key := func(marker string) string {
				const kind = "ssh-ed25519"
				blob := binary.BigEndian.AppendUint32(nil, uint32(len(kind)))
				blob = append(blob, kind...)
				blob = binary.BigEndian.AppendUint32(blob, 32)
				blob = append(blob, strings.Repeat(marker, 32)...)
				return kind + " " + base64.StdEncoding.EncodeToString(blob) + "\n"
			}
			write := func(contents string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			quiet := func() {
				t.Helper()
				if events := poll(); len(events) != 0 {
					t.Fatalf("unexpected key event: %+v", events)
				}
			}

			quiet()
			s, err := readState(cfg.StateDir)
			if err != nil {
				t.Fatal(err)
			}
			if _, initialized := s.Keys[path]; initialized {
				t.Fatal("a missing file was recorded as initialized")
			}
			if mode == "legacy-null" {
				s.Keys[path] = nil
				if err := saveEvents(cfg.StateDir, s, nil); err != nil {
					t.Fatal(err)
				}
			}

			write(key("a"))
			quiet()
			both := key("a") + key("b")
			write(both)
			events := poll()
			if len(events) != 1 || events[0].Rule != detector.SSHKeyAdded || events[0].Severity != model.P0 {
				t.Fatalf("new key did not produce one P0 alert: %+v", events)
			}

			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			quiet()
			now = now.Add(config.Duration(cfg.Cooldown))
			write(both)
			quiet()
		})
	}
}

func TestBrokenAllowlistRaisesAlertAndRejectsReplacement(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	p := filepath.Join(cfg.StateDir, "hub_allowlist.json")
	for _, bad := range []string{"{", "null", "{}", `{"version":"v1","entries":["not-an-address"]}`} {
		if err := os.WriteFile(p, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		report, err := Round(context.Background(), cfg, false, time.Now())
		if err == nil || !report.DryRun || len(report.Events) != 1 || report.Events[0].Rule != "HUB_ALLOWLIST_INVALID" || report.Events[0].Severity != model.P0 {
			t.Errorf("bad cache not reported: %+v %v", report, err)
		}
		cfg.StateDir = t.TempDir()
		p = filepath.Join(cfg.StateDir, "hub_allowlist.json")
	}
	if err := saveHubAllowlist(cfg.StateDir, config.AllowlistVersion([]string{"192.0.2.1"}), []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(p)
	if err := saveHubAllowlist(cfg.StateDir, "v2", []string{"broken"}); err == nil {
		t.Fatal("invalid update accepted")
	}
	if got, _ := os.ReadFile(p); string(got) != string(original) {
		t.Fatal("valid cache overwritten")
	}
}

func TestAllowlistSyncSeqPreventsStaleOverwrite(t *testing.T) {
	dir := t.TempDir()
	// Seed a valid allowlist with sync seq 5.
	ver := config.AllowlistVersion([]string{"192.0.2.1"})
	st := hubAllowlistState{Version: ver, Entries: []string{"192.0.2.1"}, SyncSeq: 5}
	if err := store.Write(filepath.Join(dir, "hub_allowlist.json"), st); err != nil {
		t.Fatal(err)
	}
	// A stale heartbeat response (seq=3) must be discarded and the on-disk file
	// must remain at seq=5.
	if err := applyHubAllowlistSync(dir, ver, []string{"192.0.2.1"}, 3); err == nil {
		t.Fatal("stale seq accepted")
	}
	read, err := readHubAllowlistFile(filepath.Join(dir, "hub_allowlist.json"))
	if err != nil || read.SyncSeq != 5 {
		t.Fatalf("stale response corrupted state: %+v %v", read, err)
	}
	// A fresher response (seq=7) must be accepted.
	if err := applyHubAllowlistSync(dir, ver, []string{"192.0.2.1"}, 7); err != nil {
		t.Fatal(err)
	}
	read2, err := readHubAllowlistFile(filepath.Join(dir, "hub_allowlist.json"))
	if err != nil || read2.SyncSeq != 7 {
		t.Fatalf("fresher response rejected: %+v %v", read2, err)
	}
}

func TestAllowlistSyncSeqDifferentSnapshotsNeverOverwrite(t *testing.T) {
	dir := t.TempDir()
	verA := config.AllowlistVersion([]string{"192.0.2.1"})
	verB := config.AllowlistVersion([]string{"192.0.2.2"})
	// Apply snapshot A at seq 5.
	if err := applyHubAllowlistSync(dir, verA, []string{"192.0.2.1"}, 5); err != nil {
		t.Fatal(err)
	}
	// A different snapshot with the SAME sequence number must not overwrite.
	if err := applyHubAllowlistSync(dir, verB, []string{"192.0.2.2"}, 5); err == nil {
		t.Fatal("same-seq different snapshot accepted")
	}
	// A lower sequence number must not overwrite either.
	if err := applyHubAllowlistSync(dir, verB, []string{"192.0.2.2"}, 4); err == nil {
		t.Fatal("lower-seq different snapshot accepted")
	}
	read, err := readHubAllowlistFile(filepath.Join(dir, "hub_allowlist.json"))
	if err != nil || len(read.Entries) != 1 || read.Entries[0] != "192.0.2.1" {
		t.Fatalf("snapshot A was overwritten: %+v %v", read, err)
	}
	// A higher sequence applies the new snapshot.
	if err := applyHubAllowlistSync(dir, verB, []string{"192.0.2.2"}, 6); err != nil {
		t.Fatal(err)
	}
	read2, err := readHubAllowlistFile(filepath.Join(dir, "hub_allowlist.json"))
	if err != nil || read2.SyncSeq != 6 || len(read2.Entries) != 1 || read2.Entries[0] != "192.0.2.2" {
		t.Fatalf("snapshot B not applied: %+v %v", read2, err)
	}
}

func TestAdvanceAppliedSeqOn204BlocksLateStaleSync(t *testing.T) {
	dir := t.TempDir()
	verOld := config.AllowlistVersion([]string{"192.0.2.1"})
	verNew := config.AllowlistVersion([]string{"192.0.2.2"})
	// Current cache holds the newer snapshot at applied seq 5.
	if err := applyHubAllowlistSync(dir, verNew, []string{"192.0.2.2"}, 5); err != nil {
		t.Fatal(err)
	}
	// A newer heartbeat (seq 7, verNew) gets a 204 (cache consistent): the
	// applied generation advances even though no sync payload arrived.
	if err := advanceAppliedSeq(dir, verNew, 7); err != nil {
		t.Fatal(err)
	}
	// A late SyncAllowlist=true response (seq 6) carrying the OLD snapshot must
	// be strictly discarded.
	if err := applyHubAllowlistSync(dir, verOld, []string{"192.0.2.1"}, 6); err == nil {
		t.Fatal("late stale sync accepted after 204")
	}
	read, err := readHubAllowlistFile(filepath.Join(dir, "hub_allowlist.json"))
	if err != nil || len(read.Entries) != 1 || read.Entries[0] != "192.0.2.2" || read.SyncSeq != 7 {
		t.Fatalf("confirmed cache regressed: %+v %v", read, err)
	}
}

func TestAdvanceAppliedSeqVersionGuard(t *testing.T) {
	dir := t.TempDir()
	verA := config.AllowlistVersion([]string{"192.0.2.1"})
	verB := config.AllowlistVersion([]string{"192.0.2.2"})
	// Current cache holds snapshot A at seq 7 (written by heartbeat seq 7).
	if err := applyHubAllowlistSync(dir, verA, []string{"192.0.2.1"}, 7); err != nil {
		t.Fatal(err)
	}
	// Meanwhile a stale response (seq 6) with snapshot B arrives and is
	// discarded but the interleaving test still writes B manually to simulate
	// a late write racing before the 204 arrives.
	// Simulate: cache now holds B at seq 6 (a late write that slipped through
	// before the version guard).
	if err := store.Write(filepath.Join(dir, "hub_allowlist.json"), hubAllowlistState{Version: verB, Entries: []string{"192.0.2.2"}, SyncSeq: 6}); err != nil {
		t.Fatal(err)
	}
	// Now the heartbeat seq 7 (sent with verA) gets a 204. The on-disk version
	// is verB, NOT verA, so advanceAppliedSeq must NOT stamp seq 7 onto B.
	if err := advanceAppliedSeq(dir, verA, 7); err != nil {
		t.Fatal(err)
	}
	read, err := readHubAllowlistFile(filepath.Join(dir, "hub_allowlist.json"))
	if err != nil || read.Version != verB || read.SyncSeq != 6 {
		t.Fatalf("version guard failed to protect snapshot B: %+v %v", read, err)
	}
}

func TestDeliver204AdvancesSeq(t *testing.T) {
	// A real hub round-trip: the agent sends a heartbeat, the hub returns 204,
	// and the applied generation is advanced so a late stale sync can't
	// overwrite the confirmed cache.
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	verOne := config.AllowlistVersion([]string{"192.0.2.10"})
	// Pre-seed a valid cache so the heartbeat carries a real version.
	if err := saveHubAllowlist(cfg.StateDir, verOne, []string{"192.0.2.10"}); err != nil {
		t.Fatal(err)
	}
	read, err := readHubAllowlistFile(filepath.Join(cfg.StateDir, "hub_allowlist.json"))
	if err != nil || read.Version != verOne {
		t.Fatalf("seed: %+v %v", read, err)
	}
	report := Report{DryRun: true, Events: nil, Bans: nil}
	ctx := t.Context()
	// Deliver is called inside Round when the lock is released. Round itself
	// will try to open a hub connection; we test the internal 204 path by
	// calling Deliver with a stub hub that returns 204 immediately.
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/heartbeat" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer stub.Close()
	cfg.Hub.URL = stub.URL
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	if err := Deliver(ctx, cfg, report, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	// After a 204, the applied generation must have advanced beyond the
	// original seed.
	read2, err := readHubAllowlistFile(filepath.Join(cfg.StateDir, "hub_allowlist.json"))
	if err != nil || read2.Version != verOne || read2.SyncSeq == 0 || read2.SyncSeq <= read.SyncSeq {
		t.Fatalf("deliver 204 did not advance seq: before=%d after=%d %v", read.SyncSeq, read2.SyncSeq, read2)
	}
	// A late SyncAllowlist=true response with a lower version must be discarded
	// even though it arrives with a different snapshot.
	verTwo := config.AllowlistVersion([]string{"192.0.2.20"})
	if err := applyHubAllowlistSync(cfg.StateDir, verTwo, []string{"192.0.2.20"}, read.SyncSeq+1); err == nil {
		t.Fatal("stale sync accepted after 204 from real deliver")
	}
}

func TestAllocateSyncSeqIsStrictlyMonotonic(t *testing.T) {
	dir := t.TempDir()
	seen := map[uint64]bool{}
	for i := 0; i < 8; i++ {
		seq, err := allocateSyncSeq(dir)
		if err != nil {
			t.Fatal(err)
		}
		if seq == 0 || seen[seq] {
			t.Fatalf("non-monotonic sequence %d", seq)
		}
		seen[seq] = true
	}
}

func TestWebScanIntervalThrottleDedupeAndOnce(t *testing.T) {
	ctx := context.Background()
	webRoot := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(logPath, nil, 0600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.NginxLogs = []string{logPath}
	cfg.SSHLogs = nil
	cfg.AuthorizedKeys = nil
	// Deliberate duplicate entries (with trailing slash) to verify deduplication.
	cfg.WebRoots = []string{webRoot, webRoot + "/"}
	cfg.WebScanInterval = "60s"
	cfg.WebWindow = "10m"

	t0 := time.Now().UTC().Truncate(time.Second)
	// Round 1 (first run): must run web scan and record LastWebScan.
	if _, err := Round(ctx, cfg, true, t0); err != nil {
		t.Fatal(err)
	}

	// Drop a new PHP script 15s later (inside web_scan_interval) and also append a web attack log.
	shell1 := filepath.Join(webRoot, "drop1.php")
	if err := os.WriteFile(shell1, []byte("<?php system($_GET['c']); ?>"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(shell1, t0.Add(15*time.Second), t0.Add(15*time.Second)); err != nil {
		t.Fatal(err)
	}
	logLine := fmt.Sprintf("203.0.113.55 - - [%s] \"GET /index.php?s=/index/\\x5Cthink\\x5Capp/invokefunction&function=call_user_func_array&vars[0]=system HTTP/1.1\" 404 146 \"-\" \"scanner\"\n",
		t0.Add(15*time.Second).Format("02/Jan/2006:15:04:05 -0700"))
	if err := os.WriteFile(logPath, []byte(logLine), 0600); err != nil {
		t.Fatal(err)
	}

	// Round 2 at t0+15s: web scan skipped, but log detection still runs immediately!
	rep2, err := Round(ctx, cfg, true, t0.Add(15*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(rep2.Events) != 1 || rep2.Events[0].Rule != detector.RCE {
		t.Fatalf("t0+15s expected only RCE (web scan throttled), got: %+v", rep2.Events)
	}

	// Round 3 at t0+60s: interval elapsed, web scan runs once (deduped root -> single event).
	rep3, err := Round(ctx, cfg, true, t0.Add(60*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(rep3.Events) != 1 || rep3.Events[0].Rule != detector.WebshellDrop || rep3.Events[0].Severity != model.P0 {
		t.Fatalf("t0+60s expected single P0 WEBSHELL_DROP, got: %+v", rep3.Events)
	}

	// Drop another PHP script at t0+70s (within interval), verify RoundOnce forces immediate scan.
	shell2 := filepath.Join(webRoot, "drop2.php")
	if err := os.WriteFile(shell2, []byte("<?php eval($_POST['x']); ?>"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(shell2, t0.Add(70*time.Second), t0.Add(70*time.Second)); err != nil {
		t.Fatal(err)
	}
	repOnce, err := RoundOnce(ctx, cfg, true, t0.Add(70*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(repOnce.Events) != 1 || repOnce.Events[0].Rule != detector.WebshellDrop {
		t.Fatalf("RoundOnce must force web scan immediately, got: %+v", repOnce.Events)
	}

	// Clock rollback (t0+65s < LastWebScan=t0+70s) must fail-safe and run web scan.
	shell3 := filepath.Join(webRoot, "drop3.php")
	if err := os.WriteFile(shell3, []byte("<?php shell_exec('id'); ?>"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(shell3, t0.Add(65*time.Second), t0.Add(65*time.Second)); err != nil {
		t.Fatal(err)
	}
	repBack, err := Round(ctx, cfg, true, t0.Add(65*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(repBack.Events) != 1 || repBack.Events[0].Rule != detector.WebshellDrop {
		t.Fatalf("clock rollback must fail-safe scan immediately, got: %+v", repBack.Events)
	}
}

func TestWebScanOverlapWindowAndRetryAfterError(t *testing.T) {
	ctx := context.Background()
	webRoot := t.TempDir()
	missingRoot := filepath.Join(t.TempDir(), "not-created-yet")

	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.NginxLogs, cfg.SSHLogs, cfg.AuthorizedKeys = nil, nil, nil
	cfg.PollInterval = "15s"
	cfg.WebWindow = "20s"
	cfg.WebScanInterval = "10s"
	cfg.WebRoots = []string{webRoot, missingRoot}

	t0 := time.Now().UTC().Truncate(time.Second)
	// Round 1 fails on missingRoot: LastWebScan must NOT advance.
	if _, err := Round(ctx, cfg, true, t0); err == nil {
		t.Fatal("expected error for missing web root")
	}
	// Fix missingRoot and drop a script 3s later (well inside 10s interval):
	// because Round 1 errored, Round 2 MUST retry immediately without cooling down.
	if err := os.MkdirAll(missingRoot, 0700); err != nil {
		t.Fatal(err)
	}
	shell := filepath.Join(missingRoot, "retry.php")
	if err := os.WriteFile(shell, []byte("<?php system('id'); ?>"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(shell, t0.Add(3*time.Second), t0.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	rep2, err := Round(ctx, cfg, true, t0.Add(3*time.Second))
	if err != nil || len(rep2.Events) != 1 || rep2.Events[0].Rule != detector.WebshellDrop {
		t.Fatalf("retry after root error must scan immediately, got events=%+v err=%v", rep2.Events, err)
	}

	// Simulate a delayed poll (35s later > WebWindow 20s) with a file created 2s
	// after Round 2: dynamic overlap window must still catch it without a blind gap.
	delayed := filepath.Join(webRoot, "gap.php")
	if err := os.WriteFile(delayed, []byte("<?php eval($_GET['a']); ?>"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(delayed, t0.Add(5*time.Second), t0.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	rep3, err := Round(ctx, cfg, true, t0.Add(38*time.Second))
	if err != nil || len(rep3.Events) != 1 || rep3.Events[0].Rule != detector.WebshellDrop {
		t.Fatalf("delayed poll must cover gap since LastWebScan, got events=%+v err=%v", rep3.Events, err)
	}

	// Simulate >24h downtime (48h) with a webshell dropped 36h ago: must NOT miss it.
	downtimeShell := filepath.Join(webRoot, "downtime.php")
	if err := os.WriteFile(downtimeShell, []byte("<?php system($_POST['x']); ?>"), 0600); err != nil {
		t.Fatal(err)
	}
	dropAt := t0.Add(12 * time.Hour)
	if err := os.Chtimes(downtimeShell, dropAt, dropAt); err != nil {
		t.Fatal(err)
	}
	rep4, err := Round(ctx, cfg, true, t0.Add(48*time.Hour))
	if err != nil || len(rep4.Events) != 1 || rep4.Events[0].Rule != detector.WebshellDrop {
		t.Fatalf("downtime >24h must still detect files written after LastWebScan, got events=%+v err=%v", rep4.Events, err)
	}

	// Seed 5000 entries in s.Files (hitting detector's 5000 cap) and verify
	// pruneFileStateCap recovers cleanly so a new script is still detected.
	s, err := readState(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	atCap := t0.Add(49 * time.Hour)
	for i := 0; i < 5000; i++ {
		s.Files[fmt.Sprintf("synthetic-%04d.php", i)] = detector.FileMark{
			MTime: atCap.Add(-time.Duration(i%10) * time.Second).UnixNano(),
		}
	}
	if err := saveEvents(cfg.StateDir, s, nil); err != nil {
		t.Fatal(err)
	}
	capShell := filepath.Join(webRoot, "aftercap.php")
	if err := os.WriteFile(capShell, []byte("<?php shell_exec('whoami'); ?>"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(capShell, atCap, atCap); err != nil {
		t.Fatal(err)
	}
	rep5, err := Round(ctx, cfg, true, atCap.Add(time.Second))
	if err != nil || len(rep5.Events) != 1 || rep5.Events[0].Rule != detector.WebshellDrop {
		t.Fatalf("full 5000-entry file state must prune and still detect new webshell, got events=%+v err=%v", rep5.Events, err)
	}
}

func TestWebScanRealFilesExceeding5000StateCapStillDetectTailShell(t *testing.T) {
	ctx := context.Background()
	webRoot := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	// Part 1 (deterministic regardless of filesystem ReadDir order): pre-fill
	// previous to the exact 5000-entry cap so ANY newly discovered real script is
	// guaranteed to execute the post-cap path.
	preFilled := make(map[string]detector.FileMark, 5000)
	for i := 0; i < 5000; i++ {
		preFilled[fmt.Sprintf("pre_%05d.php", i)] = detector.FileMark{MTime: now.UnixNano()}
	}
	shellPath := filepath.Join(webRoot, "zzz_shell.php")
	if err := os.WriteFile(shellPath, []byte("<?php system($_GET['c']); ?>"), 0600); err != nil {
		t.Fatal(err)
	}
	var foundPreFilled bool
	if err := detector.ScanWebRedacted(ctx, webRoot, 10*time.Minute, now.Add(time.Second), preFilled, nil, nil, func(ev model.Event) {
		if ev.Rule == detector.WebshellDrop && ev.Severity == model.P0 && strings.Contains(ev.Message, "zzz_shell.php") {
			foundPreFilled = true
		}
	}); err != nil {
		t.Fatalf("ScanWebRedacted aborted when previous was already at 5000 cap: %v", err)
	}
	if !foundPreFilled {
		t.Fatal("P0 webshell missed when previous map was pre-filled to 5000")
	}
	if len(preFilled) != 5000 {
		t.Fatalf("dedup cache exceeded 5000 cap: %d", len(preFilled))
	}

	// Part 2 (scale check): 5010 real benign PHP files + the webshell in one directory.
	benign := []byte("<?php echo 1;\n")
	for i := 0; i < 5010; i++ {
		p := filepath.Join(webRoot, fmt.Sprintf("a_%05d.php", i))
		if err := os.WriteFile(p, benign, 0600); err != nil {
			t.Fatal(err)
		}
	}
	previous := make(map[string]detector.FileMark)
	var foundP0 bool
	err := detector.ScanWebRedacted(ctx, webRoot, 10*time.Minute, now.Add(time.Second), previous, nil, nil, func(ev model.Event) {
		if ev.Rule == detector.WebshellDrop && ev.Severity == model.P0 && strings.Contains(ev.Message, "zzz_shell.php") {
			foundP0 = true
		}
	})
	if err != nil {
		t.Fatalf("ScanWebRedacted aborted on >5000 real files: %v", err)
	}
	if !foundP0 {
		t.Fatal("P0 webshell beyond 5000-entry cache cap was missed")
	}
	if len(previous) > 5000 {
		t.Fatalf("dedup cache exceeded 5000 cap: %d", len(previous))
	}
}
