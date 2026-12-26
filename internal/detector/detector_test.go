package detector

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func wantRule(t *testing.T, events []model.Event, rule string, level model.Severity) {
	t.Helper()
	if len(events) != 1 || events[0].Rule != rule || events[0].Severity != level {
		t.Fatalf("want %s/%s, got %+v", rule, level, events)
	}
}

func TestWebSignatures(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	network := Network{Config: config.Defaults(), Counters: make(map[string]Counter)}
	tests := []struct{ target, rule string }{
		{"/search?q=UNION%20SELECT%201%2C2", SQLI},
		{"/search?q=extractvalue%28", SQLI},
		{"/search?q=updatexml%28", SQLI},
		{"/search?q=INTO+OUTFILE", SQLI},
		{"/search?q=%27+OR+sleep%285%29--", SQLI},
		{"/search?q=1+AND+SLEEP%285%29", SQLI},
		{"/search?q=1%3Bbenchmark%28", SQLI},
		{"/search?q=into+dumpfile", SQLI},
		{"/search?q=unIon%2F%2A%2A%2Fselect", SQLI},
		{"/search?q=select+dining+table+%286+seats%29", ""},
		{"/search?q=select+table+%28with+chairs%29", ""},
		{"/search?q=dining+table+%286%29", ""},
		{"/search?q=round+table%282%29", ""},
		{"/search?q=tips,+sleep%288h%29", ""},
		{"/search?q=select+version%28guide%29", ""},
		{"/search?q=SELECT+VERSION%28%29", SQLI},
		{"/search?q=SELECT+ROW_COUNT%28", SQLI},
		{"/search?q=1%3Bsleep%285%29", SQLI},
		{"/search?q=1,sleep%285%29", SQLI},
		{"/search?q=%27%22+and+sleep%285%29", SQLI},
		{"/search?q=union%2F%2A%2A%0Aabc%2A%2Fselect", SQLI},
		{"/search?q=SELECT+PG_SLEEP%28", SQLI},
		{"/search?q=how+to+use+version(x)", ""},
		{"/search?q=cast(x)+and+convert(y)", ""},
		{"/search?q=invokefunction", RCE},
		{"/search?q=call_user_func%28", RCE},
		{"/search?q=think%5Capp", RCE},
		{"/search?q=eval%28%24_POST%5B1%5D%29", RCE},
		{"/search?q=base64_decode%28", RCE},
		{"/search?q=pearcmd", RCE},
		{"/search?q=%253C%253Fphp", RCE},
		{"/search?q=..%2Fetc%2Fpasswd", RCE},
		{"/search?q=..%2F..%2Fetc%2Fshadow", RCE},
		{"/?q=sleep(8)", ""},
		{"/?q=how+to+read+and+sleep(8)", ""},
		{"/?q=how+to+use+eval(x)", ""},
		{"/?doc=base64_decode", ""},
		{"/?doc=call_user_func", ""},
		{"/search?q=union+selection+asleep+evaluation+pears", ""},
	}
	for _, tc := range tests {
		t.Run(tc.target, func(t *testing.T) {
			events := network.Web(webLine(now, "192.0.2.10", "GET", tc.target, 200), now)
			if tc.rule != "" {
				wantRule(t, events, tc.rule, model.P0)
			} else if len(events) != 0 {
				t.Fatalf("unexpected signature: %+v", events)
			}
		})
	}
}

func webLine(at time.Time, ip, method, target string, status int) string {
	return fmt.Sprintf(`%s - - [%s] "%s %s HTTP/1.1" %d 250 "-" "Mozilla/5.0"`,
		ip, at.Format("02/Jan/2006:15:04:05 -0700"), method, target, status)
}

func TestWebSlidingWindows(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	cfg := config.Defaults()
	cfg.Window, cfg.AdminThreshold, cfg.ScanThreshold, cfg.SensitiveThreshold = "5s", 2, 2, 2
	net := Network{Config: cfg, Counters: make(map[string]Counter)}
	request := func(t time.Time, ip, method, path string, status int) []model.Event {
		return net.Web(webLine(t, ip, method, path, status), t)
	}
	for _, req := range []struct{ ip, method string }{
		{"192.0.2.3", "GET"}, {"192.0.2.3", "POST"}, {"192.0.2.4", "POST"},
	} {
		if e := request(now, req.ip, req.method, "/admin/login", 200); len(e) != 0 {
			t.Fatalf("counted an unrelated attempt: %+v", e)
		}
	}
	wantRule(t, request(now.Add(time.Second), "192.0.2.3", "POST", "/admin/login?from=settings", 200), AdminBrute, model.P1)
	net.Prune(now.Add(6 * time.Second))
	if len(net.Counters) != 0 {
		t.Fatal("old counters were not pruned")
	}
	for _, tc := range []struct {
		path   string
		status int
		rule   string
	}{{"/missing", 404, Scan404}, {"/.git/config", 200, SensitiveProbe}, {"/.env", 200, SensitiveProbe}} {
		net.Counters = make(map[string]Counter)
		if len(request(now, "192.0.2.5", "GET", tc.path, tc.status)) != 0 {
			t.Fatal("alerted before threshold")
		}
		wantRule(t, request(now, "192.0.2.5", "GET", tc.path, tc.status), tc.rule, model.P1)
	}
}

func TestSSH(t *testing.T) {
	now := time.Now()
	cfg := config.Defaults()
	cfg.SSHThreshold, cfg.SSHKeyOnly = 2, true
	known := "SHA256:" + strings.Repeat("A", 43)
	cfg.SSHKeyAllow = []string{known}
	n := Network{Config: cfg, Counters: make(map[string]Counter)}
	const header = "host sshd-session[42]: "
	if len(n.SSH(header+"Invalid user guest from 2001:db8::4 port 1234", now)) != 0 {
		t.Fatal("double counted sshd invalid user marker")
	}
	failure := header + "Failed password for invalid user guest from 2001:db8::4 port 1234 ssh2"
	if len(n.SSH(failure, now)) != 0 {
		t.Fatal("alerted before threshold")
	}
	events := n.SSH(header+"Failed password for invalid user text from 192.0.2.60 port 42 from 2001:db8::4 port 1234 ssh2", now)
	wantRule(t, events, SSHBrute, model.P1)
	if events[0].TargetIP != "2001:db8::4" {
		t.Fatal("used a username fragment as the source address")
	}
	wantRule(t, n.SSH(header+"Accepted password for operator from 192.0.2.6 port 1234 ssh2", now), SSHPassword, model.P0)
	accepted := header + "Accepted publickey for operator from 192.0.2.6 port 1234 ssh2: ED25519 "
	if len(n.SSH(accepted+known, now)) != 0 {
		t.Fatal("alerted on allowlisted key")
	}
	wantRule(t, n.SSH(accepted+"SHA256:"+strings.Repeat("B", 43), now), SSHUnknownKey, model.P0)
	wantRule(t, n.SSH(accepted, now), SSHUnknownKey, model.P0)
}

func TestKeyChangesAndWebFiles(t *testing.T) {
	now := time.Now().Add(time.Second)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "authorized_keys")
	key := func(id byte) string {
		encoded := binary.BigEndian.AppendUint32(nil, uint32(len("ssh-ed25519")))
		encoded = append(encoded, []byte("ssh-ed25519")...)
		encoded = binary.BigEndian.AppendUint32(encoded, 32)
		encoded = append(encoded, []byte(strings.Repeat(string(id), 32))...)
		return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(encoded)
	}
	write(t, keyPath, key('a')+" comment\n")
	before, events, err := KeyChanges(keyPath, nil, false, nil, now)
	if err != nil || len(events) != 0 || len(before) != 1 {
		t.Fatalf("key baseline: %v %v %v", before, events, err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	preserved, events, err := KeyChanges(keyPath, before, true, nil, now)
	if err != nil || len(events) != 0 || !reflect.DeepEqual(preserved, before) {
		t.Fatalf("temporary key file disappearance changed the baseline: %v %v %v", preserved, events, err)
	}
	before = preserved
	write(t, keyPath, key('a')+" edited-comment\ncommand=\"safe operation\" "+key('b')+"\n")
	after, events, err := KeyChanges(keyPath, before, true, nil, now)
	if err != nil || len(after) != 2 || after[0] != before[0] {
		t.Fatalf("updated fingerprint set: %v %v", after, err)
	}
	wantRule(t, events, SSHKeyAdded, model.P0)
	_, events, err = KeyChanges(keyPath, before, true, after[1:], now)
	if err != nil || len(events) != 0 {
		t.Fatalf("allowlisted key addition: %v %v", events, err)
	}
	for _, excluded := range []string{"runtime", "vendor", ".git", "node_modules", "cache"} {
		if err := os.Mkdir(filepath.Join(dir, excluded), 0700); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, excluded, "ignored.php"), "eval(")
	}
	write(t, filepath.Join(dir, "changed.php"), "base64_decode(")
	write(t, filepath.Join(dir, "changed.jsp"), "ordinary markup")
	if err := os.Symlink("changed.php", filepath.Join(dir, "symlink.php")); err != nil {
		t.Fatal(err)
	}
	marks := make(map[string]FileMark)
	var web []model.Event
	if err := ScanWeb(context.Background(), dir, time.Minute, now, marks, nil, func(e model.Event) { web = append(web, e) }); err != nil {
		t.Fatal(err)
	}
	levels := make(map[model.Severity]int)
	for _, e := range web {
		if e.Rule != WebshellDrop {
			t.Fatalf("unexpected rule %s", e.Rule)
		}
		levels[e.Severity]++
	}
	if len(web) != 2 || levels[model.P0] != 1 || levels[model.P2] != 1 {
		t.Fatalf("incorrect file detection: %+v", web)
	}
	if err := ScanWeb(context.Background(), dir, time.Minute, now, marks, nil, func(e model.Event) { t.Errorf("repeated finding: %v", e) }); err != nil {
		t.Fatal(err)
	}
}

func TestScanWebCustomExcludeDirs(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Add(time.Second)

	for _, rel := range []string{
		"site-a/tests/unit.php",
		"site-b/sub/Tests/spec.php",
		"site-a/extend/payments/sdk.php",
		"site-b/extend/payments/evil.php",
		"site-a/public/shell.php",
	} {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		write(t, full, "<?php eval($_POST['x']);")
	}

	marks := make(map[string]FileMark)
	var findings []model.Event
	excludes := []string{"tests", "site-a/extend/payments/"}
	if err := ScanWeb(context.Background(), dir, time.Minute, now, marks, excludes, func(e model.Event) {
		findings = append(findings, e)
	}); err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected exactly 2 findings (site-b payments + site-a public), got %d: %+v", len(findings), findings)
	}
	joined := findings[0].Message + "\n" + findings[1].Message
	if strings.Contains(joined, "tests") || strings.Contains(joined, "Tests") || strings.Contains(joined, "site-a/extend/payments") {
		t.Fatalf("excluded directory leaked into findings: %s", joined)
	}
	if !strings.Contains(joined, "site-b/extend/payments/evil.php") || !strings.Contains(joined, "site-a/public/shell.php") {
		t.Fatalf("expected non-excluded malicious scripts to still alert: %s", joined)
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestReadLogRotationBudgetAndPartialLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	write(t, path, "first\nsecond\n")
	var cursor Offset
	var lines []string
	read := func(budget int, startAtEnd bool) int {
		t.Helper()
		next, used, err := ReadLog(path, cursor, budget, startAtEnd, func(line string) { lines = append(lines, line) })
		if err != nil || used > budget {
			t.Fatalf("read used=%d budget=%d err=%v", used, budget, err)
		}
		cursor = next
		return used
	}
	read(8, false)
	read(5, false)
	if !reflect.DeepEqual(lines, []string{"first", "second"}) || cursor.Position != 13 {
		t.Fatalf("lines=%v cursor=%+v", lines, cursor)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	write(t, path, "rotated with a longer line\n")
	read(100, true)
	write(t, path, "short\n")
	read(100, true)
	if !reflect.DeepEqual(lines, []string{"first", "second", "rotated with a longer line", "short"}) {
		t.Fatalf("lines after rotations: %v", lines)
	}
	cursor, lines = Offset{}, nil
	write(t, path, strings.Repeat("x", maxLine+1)+"\nok\n")
	for read(4096, false) != 0 {
	}
	if !reflect.DeepEqual(lines, []string{"ok"}) {
		t.Fatalf("oversized log line was not discarded: %d lines", len(lines))
	}
	cursor, lines = Offset{}, nil
	read(100, true)
	if cursor.Position == 0 || len(lines) != 0 {
		t.Fatal("new source did not start at EOF")
	}
}

func TestReadLogDrainsMatchingRotatedTailWithinBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	write(t, path, "head\nold-")
	var lines []string
	collect := func(line string) { lines = append(lines, line) }
	previous, _, err := ReadLog(path, Offset{}, 20, false, collect)
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, "head\nold-tail\nsecond-old\n")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	write(t, path, "new-entry\n")

	draining, used, err := ReadLog(path, previous, 6, false, collect)
	if err != nil || used != 6 || draining.Inode != previous.Inode || draining.Position != previous.Position+6 {
		t.Fatalf("old checkpoint: %+v bytes=%d err=%v", draining, used, err)
	}
	current, used, err := ReadLog(path, draining, 25, false, collect)
	want := []string{"head", "old-tail", "second-old", "new-entry"}
	if err != nil || used > 25 || current.Inode == previous.Inode || !reflect.DeepEqual(lines, want) {
		t.Fatalf("new checkpoint: %+v bytes=%d err=%v lines=%v", current, used, err, lines)
	}

	// A candidate rotated filename must match the previously tracked inode.
	lines = nil
	if err := os.Rename(path+".1", path+".old"); err != nil {
		t.Fatal(err)
	}
	write(t, path+".1", "wrong history\n")
	if _, _, err := ReadLog(path, previous, 100, false, collect); err != nil || !reflect.DeepEqual(lines, []string{"new-entry"}) {
		t.Fatalf("unrelated rotated file was consumed: %v %v", lines, err)
	}
}

func TestScanWebContentDedupAndGitCleanDeploy(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git binary not available")
	}
	webRoot := t.TempDir()
	repo := filepath.Join(webRoot, "site-mono")
	if err := os.MkdirAll(filepath.Join(repo, "app"), 0755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command(gitBin, append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "deploy-test")
	normalFile := filepath.Join(repo, "app", "normal.php")
	dangerFile := filepath.Join(repo, "app", "pay.php")
	write(t, normalFile, "<?php echo 'ok';\n")
	write(t, dangerFile, "<?php $x = base64_decode($in);\n")
	runGit("add", "app/normal.php", "app/pay.php")
	runGit("commit", "-m", "initial deploy")

	now := time.Now().Add(time.Second)
	marks := make(map[string]FileMark)
	var events []model.Event
	if err := ScanWeb(context.Background(), webRoot, time.Hour, now, marks, nil, func(e model.Event) { events = append(events, e) }); err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 initial deploy events, got %d (%+v)", len(events), events)
	}
	for _, ev := range events {
		if ev.Evidence == nil || !ev.Evidence.DeployVerified || ev.Evidence.GitCommit == "" || ev.Evidence.FileOwner == "" {
			t.Fatalf("expected git-clean verified deploy evidence, got %+v", ev)
		}
	}

	// Touch mtime without changing content/size -> content-hash dedup must emit 0 events.
	touchAt := now.Add(2 * time.Second)
	if err := os.Chtimes(normalFile, touchAt, touchAt); err != nil {
		t.Fatal(err)
	}
	events = nil
	if err := ScanWeb(context.Background(), webRoot, time.Hour, touchAt.Add(time.Second), marks, nil, func(e model.Event) { events = append(events, e) }); err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatalf("mtime-only touch emitted duplicate events: %+v", events)
	}

	// Modify tracked file in working tree + drop untracked webshell -> BOTH must have DeployVerified == false.
	write(t, normalFile, "<?php echo 'tampered';\n")
	untracked := filepath.Join(repo, "app", "shell.php")
	write(t, untracked, "<?php eval($_POST['x']);\n")
	now2 := touchAt.Add(3 * time.Second)
	if err := os.Chtimes(normalFile, now2, now2); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(untracked, now2, now2); err != nil {
		t.Fatal(err)
	}
	events = nil
	if err := ScanWeb(context.Background(), webRoot, time.Hour, now2.Add(time.Second), marks, nil, func(e model.Event) { events = append(events, e) }); err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 tampered/untracked events, got %d (%+v)", len(events), events)
	}
	for _, ev := range events {
		if ev.Evidence == nil || ev.Evidence.DeployVerified || ev.Evidence.GitCommit != "" {
			t.Fatalf("tampered or untracked file must fail closed (DeployVerified=false): %+v", ev)
		}
		if !strings.Contains(ev.Message, "(deploy_unverified: ") {
			t.Fatalf("fail-closed deploy must carry a diagnostic reason in the message, got %+v", ev)
		}
	}

	// Tail change past 64 KiB with IDENTICAL file size MUST NOT be skipped by content-hash dedup.
	bigFile := filepath.Join(repo, "app", "big.php")
	pad := strings.Repeat("a", 70*1024)
	write(t, bigFile, "<?php // "+pad+"X\n")
	tBig1 := now2.Add(3 * time.Second)
	if err := os.Chtimes(bigFile, tBig1, tBig1); err != nil {
		t.Fatal(err)
	}
	events = nil
	if err := ScanWeb(context.Background(), webRoot, time.Hour, tBig1.Add(time.Second), marks, nil, func(e model.Event) { events = append(events, e) }); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event for initial big.php, got %d", len(events))
	}
	write(t, bigFile, "<?php // "+pad+"Y\n") // exact same length, changed only past 64 KiB
	tBig2 := tBig1.Add(2 * time.Second)
	if err := os.Chtimes(bigFile, tBig2, tBig2); err != nil {
		t.Fatal(err)
	}
	events = nil
	if err := ScanWeb(context.Background(), webRoot, time.Hour, tBig2.Add(time.Second), marks, nil, func(e model.Event) { events = append(events, e) }); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("tail modification past 64 KiB with identical size was swallowed: got %d events", len(events))
	}

	// Group-writable script file must fail closed (DeployVerified == false).
	if err := os.Chmod(dangerFile, 0664); err != nil {
		t.Fatal(err)
	}
	tPerm := tBig2.Add(2 * time.Second)
	if err := os.Chtimes(dangerFile, tPerm, tPerm); err != nil {
		t.Fatal(err)
	}
	marksPerm := make(map[string]FileMark)
	events = nil
	if err := ScanWeb(context.Background(), webRoot, time.Hour, tPerm.Add(time.Second), marksPerm, nil, func(e model.Event) { events = append(events, e) }); err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if strings.Contains(ev.Message, "pay.php") && ev.Evidence != nil && ev.Evidence.DeployVerified {
			t.Fatalf("group-writable script must fail closed: %+v", ev)
		}
	}
	if err := os.Chmod(dangerFile, 0644); err != nil {
		t.Fatal(err)
	}

	// .git/objects/info/alternates or symlinked objects subdirectory must fail closed.
	altPath := filepath.Join(repo, ".git", "objects", "info", "alternates")
	write(t, altPath, "/tmp/untrusted-objects\n")
	marksAlt := make(map[string]FileMark)
	events = nil
	if err := ScanWeb(context.Background(), webRoot, time.Hour, tPerm.Add(time.Second), marksAlt, nil, func(e model.Event) { events = append(events, e) }); err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if ev.Evidence != nil && ev.Evidence.DeployVerified {
			t.Fatalf(".git/objects/info/alternates must fail closed: %+v", ev)
		}
	}
	if err := os.Remove(altPath); err != nil {
		t.Fatal(err)
	}
	symObj := filepath.Join(repo, ".git", "objects", "ff")
	if err := os.Symlink(t.TempDir(), symObj); err != nil {
		t.Fatal(err)
	}
	marksSym := make(map[string]FileMark)
	events = nil
	if err := ScanWeb(context.Background(), webRoot, time.Hour, tPerm.Add(time.Second), marksSym, nil, func(e model.Event) { events = append(events, e) }); err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if ev.Evidence != nil && ev.Evidence.DeployVerified {
			t.Fatalf("symlink inside .git/objects must fail closed: %+v", ev)
		}
		if !strings.Contains(ev.Message, "(deploy_unverified: ") {
			t.Fatalf("fail-closed deploy must carry a diagnostic reason in the message, got %+v", ev)
		}
	}
	if err := os.Remove(symObj); err != nil {
		t.Fatal(err)
	}

	// World-writable .git directory must fail closed even for clean tracked files.
	if err := os.Chmod(filepath.Join(repo, ".git"), 0777); err != nil {
		t.Fatal(err)
	}
	marks2 := make(map[string]FileMark)
	events = nil
	if err := ScanWeb(context.Background(), webRoot, time.Hour, tPerm.Add(2*time.Second), marks2, nil, func(e model.Event) { events = append(events, e) }); err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if ev.Evidence != nil && ev.Evidence.DeployVerified {
			t.Fatalf("world-writable .git must fail closed: %+v", ev)
		}
		if !strings.Contains(ev.Message, "(deploy_unverified: ") {
			t.Fatalf("fail-closed deploy must carry a diagnostic reason in the message, got %+v", ev)
		}
	}
}

func TestUniformFallbackFingerprinting(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	cfg := config.Defaults()
	cfg.SensitiveThreshold = 4
	net := Network{Config: cfg, Counters: make(map[string]Counter)}

	// 4 distinct .env.* probes all returning identical HTTP 200 + 96B -> UniformFallback=true.
	var fired []model.Event
	for i, p := range []string{"/.env", "/.env.development", "/.env.staging", "/.env.bak"} {
		line := fmt.Sprintf(`198.51.100.55 - - [%s] "GET %s HTTP/1.1" 200 96`, now.Add(time.Duration(i)*time.Second).Format("02/Jan/2006:15:04:05 -0700"), p)
		fired = append(fired, net.Web(line, now.Add(time.Duration(i)*time.Second))...)
	}
	if len(fired) != 1 || fired[0].Rule != SensitiveProbe || fired[0].Evidence == nil || !fired[0].Evidence.UniformFallback {
		t.Fatalf("expected SENSITIVE_PROBE with UniformFallback=true, got %+v", fired)
	}

	// Mixed 200 byte sizes (one real 512B .env followed by 12 distinct 96B stubs) ->
	// latched Mixed=true must NEVER be evicted even past the 8-path sample cap.
	net2 := Network{Config: cfg, Counters: make(map[string]Counter)}
	fired = nil
	line0 := fmt.Sprintf(`198.51.100.56 - - [%s] "GET /.env HTTP/1.1" 200 512`, now.Format("02/Jan/2006:15:04:05 -0700"))
	fired = append(fired, net2.Web(line0, now)...)
	for i := 1; i <= 12; i++ {
		p := fmt.Sprintf("/.env.stub%d", i)
		line := fmt.Sprintf(`198.51.100.56 - - [%s] "GET %s HTTP/1.1" 200 96`, now.Add(time.Duration(i)*time.Second).Format("02/Jan/2006:15:04:05 -0700"), p)
		fired = append(fired, net2.Web(line, now.Add(time.Duration(i)*time.Second))...)
	}
	if len(fired) == 0 {
		t.Fatalf("expected SENSITIVE_PROBE events")
	}
	for _, ev := range fired {
		if ev.Evidence != nil && ev.Evidence.UniformFallback {
			t.Fatalf("mixed 200 response sizes must remain latched FALSE across all %d probes: %+v", len(fired), ev)
		}
	}

	// Probe tracking must stay in its own map and NEVER consume main threshold Counter slots.
	for k := range net2.Counters {
		if strings.HasPrefix(k, "PROBE|") {
			t.Fatalf("probe track leaked into main threshold Counters map: %s", k)
		}
	}

	// 3 distinct RCE probe URLs returning identical static homepage 200 7103B -> 3rd sets UniformFallback=true.
	rceTargets := []string{
		"/?s=..%2F%5Cthink%5Capp/invokefunction&function=call_user_func_array&vars%5B0%5D=md5",
		"/?s=%2Findex%2F%5Cthink%5CContainer/invokefunction&function=call_user_func_array&vars%5B0%5D=md5",
		"/?s=%2FHome%2F%5Cthink%5Capp/invokefunction&function=call_user_func_array&vars%5B0%5D=md5",
	}
	var rceEvs []model.Event
	for i, target := range rceTargets {
		line := fmt.Sprintf(`198.51.100.57 - - [%s] "GET %s HTTP/1.1" 200 7103`, now.Add(time.Duration(i)*time.Second).Format("02/Jan/2006:15:04:05 -0700"), target)
		rceEvs = append(rceEvs, net2.Web(line, now.Add(time.Duration(i)*time.Second))...)
	}
	if len(rceEvs) != 3 || rceEvs[0].Evidence.UniformFallback || rceEvs[1].Evidence.UniformFallback || !rceEvs[2].Evidence.UniformFallback {
		t.Fatalf("expected 3rd distinct static-page RCE probe to set UniformFallback=true, got %+v", rceEvs)
	}
}

func TestVerifyWorktreeDirChain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions/symlinks only")
	}
	repo := t.TempDir()
	sub := filepath.Join(repo, "code", "app-php", "application")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(repo)
	if err != nil {
		t.Fatal(err)
	}
	uidCache := make(map[uint32]resolvedOwner)
	owner, ok := resolveFileOwner(info, uidCache)
	if !ok {
		t.Skip("cannot resolve test directory owner")
	}
	webRoot, err := os.OpenRoot(repo)
	if err != nil {
		t.Fatal(err)
	}
	defer webRoot.Close()
	chain, ok := verifyWorktreeDirChain(webRoot, repo, repo, sub, owner.uid, uidCache)
	if !ok || len(chain) != 4 {
		t.Fatalf("expected clean 0755 worktree subdir chain (len 4) to pass, got ok=%v len=%d", ok, len(chain))
	}
	// World-writable intermediate subdir (0777) MUST fail closed.
	if err := os.Chmod(sub, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, ok := verifyWorktreeDirChain(webRoot, repo, repo, sub, owner.uid, uidCache); ok {
		t.Fatalf("world-writable 0777 worktree subdir must fail closed")
	}
	if err := os.Chmod(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	// Symlinked intermediate subdir MUST fail closed.
	targetDir := t.TempDir()
	linkDir := filepath.Join(repo, "code", "linked")
	if err := os.Symlink(targetDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, ok := verifyWorktreeDirChain(webRoot, repo, repo, linkDir, owner.uid, uidCache); ok {
		t.Fatalf("symlinked worktree subdir must fail closed")
	}
	// Repo root itself remains strictly validated (world-writable 0777 repoRoot must fail closed even for root:root).
	if err := os.Chmod(repo, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(repo, 0o755) })
	if _, ok := verifyWorktreeDirChain(webRoot, repo, repo, sub, owner.uid, uidCache); ok {
		t.Fatalf("world-writable repoRoot must fail closed")
	}
}

func TestScanWebDetectsInodeSwapWithIdenticalSizeAndMTime(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix inodes only")
	}
	webRoot := t.TempDir()
	target := filepath.Join(webRoot, "index.php")
	orig := "<?php echo 'safe1234567890';\n"
	evil := "<?php eval($_POST['x']); //!\n"
	if len(orig) != len(evil) {
		t.Fatalf("test setup sizes must match: %d vs %d", len(orig), len(evil))
	}
	write(t, target, orig)
	fixedTime := time.Now().Add(-2 * time.Minute).Truncate(time.Second)
	if err := os.Chtimes(target, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}
	marks := make(map[string]FileMark)
	now := time.Now()
	var events []model.Event
	if err := ScanWeb(context.Background(), webRoot, time.Hour, now, marks, nil, func(e model.Event) { events = append(events, e) }); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Severity != model.P2 {
		t.Fatalf("expected 1 initial P2 event, got %+v", events)
	}
	// Replace file via unlink+create with identical byte length and backdated mtime (even older than scan window) -> new inode MUST trigger rescan.
	tmp := filepath.Join(webRoot, "swap.tmp")
	write(t, tmp, evil)
	oldTime := now.Add(-48 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(tmp, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, target); err != nil {
		t.Fatal(err)
	}
	events = nil
	if err := ScanWeb(context.Background(), webRoot, time.Hour, now.Add(time.Second), marks, nil, func(e model.Event) { events = append(events, e) }); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Severity != model.P0 {
		t.Fatalf("expected backdated inode swap with identical size to trigger P0 scan, got %+v", events)
	}
	// Legacy FileMark with Ino==0 outside the mtime window MUST backfill (Dev, Ino) on first scan without emitting a duplicate alert.
	key := filepath.Join(webRoot, "index.php")
	legacy := marks[key]
	legacy.Dev, legacy.Ino = 0, 0
	marks[key] = legacy
	events = nil
	if err := ScanWeb(context.Background(), webRoot, time.Hour, now.Add(2*time.Second), marks, nil, func(e model.Event) { events = append(events, e) }); err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatalf("legacy Ino==0 backfill emitted duplicate alert: %+v", events)
	}
	if marks[key].Ino == 0 {
		t.Fatalf("legacy Ino==0 mark did not backfill inode: %+v", marks[key])
	}
}

// A root over the entry budget must report a coverage gap, never look like a
// clean scan: an aborted root reports zero webshells and hides real drops.
func TestScanWebReportsEntryCap(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 5; i++ {
		name := filepath.Join(dir, fmt.Sprintf("a%d.php", i))
		if err := os.WriteFile(name, []byte("<?php echo 1;"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := maxWebEntries
	maxWebEntries = 3
	t.Cleanup(func() { maxWebEntries = old })

	err := ScanWeb(context.Background(), dir, time.Minute, time.Now(), map[string]FileMark{}, nil, func(model.Event) {})
	if !errors.Is(err, ErrWebRootTooLarge) {
		t.Fatalf("want ErrWebRootTooLarge, got %v", err)
	}
}

func TestWebshellDropEventJSONCompatibleWithStrictOldHub(t *testing.T) {
	// The agent must not introduce a new JSON evidence field for the deploy
	// diagnostic. The reason is appended to Message so a strict old Hub that
	// uses DisallowUnknownFields still decodes the whole event batch without a
	// 400 error. This mirrors the hub's decode() path.
	ev := model.Event{
		At:       time.Now().UTC(),
		Rule:     "WEBSHELL_DROP",
		Severity: model.P2,
		NodeID:   "node-1",
		Message:  `Recently changed executable script: "app/shell.php" (deploy_unverified: .git repository missing or failed ownership/permission trust checks)`,
		Evidence: &model.EventEvidence{FileOwner: "root", DeployVerified: false},
	}
	batch := model.EventBatch{NodeID: "node-1", Events: []model.Event{ev}}
	raw, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("deploy_unverified_reason")) {
		t.Fatalf("agent event JSON must not introduce a new evidence field: %s", raw)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var decoded model.EventBatch
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("strict old-Hub decode of agent event failed: %v", err)
	}
	if len(decoded.Events) != 1 || !strings.Contains(decoded.Events[0].Message, "(deploy_unverified: ") {
		t.Fatalf("reason not carried in message after strict decode: %+v", decoded)
	}
}

func TestAppendDeployUnverifiedReasonClampsTo2048(t *testing.T) {
	reason := ".git repository missing or failed ownership/permission trust checks"
	suffix := " (deploy_unverified: " + reason + ")"

	// A base message under the limit must remain unchanged.
	short := `Recently changed executable script: "app/shell.php"`
	got := appendDeployUnverifiedReason(short, reason)
	if got != short+suffix {
		t.Fatalf("short message mutated: %q", got)
	}

	// A very long base message must be clamped to <= 2048 bytes with the suffix intact.
	longBase := `Recently changed executable script: "` + strings.Repeat("x", 3000) + `"`
	got = appendDeployUnverifiedReason(longBase, reason)
	if len(got) > 2048 {
		t.Fatalf("message exceeds 2048 bytes: %d", len(got))
	}
	if !strings.HasSuffix(got, suffix) || !utf8.ValidString(got) {
		t.Fatalf("suffix or UTF-8 validity broken: len=%d valid=%v", len(got), utf8.ValidString(got))
	}

	// Multi-byte base: the leading ASCII byte shifts alignment so the truncation
	// point is guaranteed to fall inside a rune, never on a boundary.
	multi := "a" + strings.Repeat("好", 1500) // 1 + 3*1500 bytes
	got = appendDeployUnverifiedReason(multi, reason)
	if len(got) > 2048 || !utf8.ValidString(got) || !strings.HasSuffix(got, suffix) {
		t.Fatalf("multibyte truncation invalid: len=%d valid=%v", len(got), utf8.ValidString(got))
	}
}

func TestWebRootTraversal400BytesBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 17, 19, 56, 30, 0, time.FixedZone("CST", 8*3600))
	ts := now.Format("02/Jan/2006:15:04:05 -0700")
	net := &Network{Config: config.Defaults(), Counters: make(map[string]Counter)}

	cases := []struct {
		name string
		line string
		want bool
	}{
		{
			name: "150 bytes nginx 400 confirmed",
			line: `198.51.100.10 - - [` + ts + `] "GET /static/..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd HTTP/1.1" 400 150 "-" "curl/8.0"`,
			want: true,
		},
		{
			name: "1024 bytes cap confirmed",
			line: `198.51.100.10 - - [` + ts + `] "GET /..%2F..%2Fetc%2Fpasswd HTTP/1.1" 400 1024 "-" "curl/8.0"`,
			want: true,
		},
		{
			name: "1025 bytes over cap rejected",
			line: `198.51.100.10 - - [` + ts + `] "GET /..%2F..%2Fetc%2Fpasswd HTTP/1.1" 400 1025 "-" "curl/8.0"`,
			want: false,
		},
		{
			name: "zero bytes rejected",
			line: `198.51.100.10 - - [` + ts + `] "GET /..%2F..%2Fetc%2Fpasswd HTTP/1.1" 400 0 "-" "curl/8.0"`,
			want: false,
		},
		{
			name: "missing bytes field rejected",
			line: `198.51.100.10 - - [` + ts + `] "GET /..%2F..%2Fetc%2Fpasswd HTTP/1.1" 400`,
			want: false,
		},
		{
			name: "dash unknown bytes rejected",
			line: `198.51.100.10 - - [` + ts + `] "GET /..%2F..%2Fetc%2Fpasswd HTTP/1.1" 400 - "-" "curl/8.0"`,
			want: false,
		},
		{
			name: "overflow bytes rejected",
			line: `198.51.100.10 - - [` + ts + `] "GET /..%2F..%2Fetc%2Fpasswd HTTP/1.1" 400 999999999999999999999999 "-" "curl/8.0"`,
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			events := net.Web(tc.line, now)
			var rceEv *model.Event
			for i := range events {
				if events[i].Rule == RCE {
					rceEv = &events[i]
					break
				}
			}
			if rceEv == nil {
				t.Fatalf("expected RCE event from line: %s", tc.line)
			}
			if got := rceEv.HasConfirmedHTTPBlock(); got != tc.want {
				t.Fatalf("HasConfirmedHTTPBlock() = %v, want %v (evidence=%+v)", got, tc.want, rceEv.Evidence)
			}
		})
	}
}

func TestScanWebAncestorGitDeployVerify(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions/symlinks only")
	}
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git binary not available")
	}
	runGit := func(repo string, args ...string) {
		t.Helper()
		cmd := exec.Command(gitBin, append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	// 1. Monorepo subdirectory 2 levels below .git (e.g. <repo>/code/app-php) verifies cleanly.
	repo := filepath.Join(t.TempDir(), "mono-repo")
	webRoot := filepath.Join(repo, "code", "app-php")
	if err := os.MkdirAll(filepath.Join(webRoot, "test"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(webRoot, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(repo, "init", "-b", "deploy-test")
	guardTest := filepath.Join(webRoot, "test", "perm_tree_guard_test.php")
	payFile := filepath.Join(webRoot, "app", "pay.php")
	write(t, guardTest, "<?php assert(true);\n")
	write(t, payFile, "<?php $x = base64_decode($in);\n")
	runGit(repo, "add", "code/app-php/test/perm_tree_guard_test.php", "code/app-php/app/pay.php")
	runGit(repo, "commit", "-m", "monorepo deploy")

	now := time.Now().Add(time.Second)
	var events []model.Event
	if err := ScanWeb(context.Background(), webRoot, time.Hour, now, make(map[string]FileMark), nil, func(e model.Event) {
		events = append(events, e)
	}); err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 monorepo deploy events, got %d (%+v)", len(events), events)
	}
	for _, ev := range events {
		if ev.Severity != model.P0 {
			t.Fatalf("expected P0 severity preserved for dangerous functions, got %+v", ev)
		}
		if ev.Evidence == nil || !ev.Evidence.DeployVerified || ev.Evidence.GitCommit == "" || ev.Evidence.FileOwner == "" {
			t.Fatalf("expected ancestor git-clean DeployVerified=true, got %+v", ev)
		}
		if strings.Contains(ev.Message, "(deploy_unverified:") {
			t.Fatalf("verified ancestor deploy must not carry deploy_unverified suffix: %+v", ev)
		}
	}

	// 2. Depth boundary: 3 levels below .git succeeds; 4 levels below .git fails closed.
	depth3Root := filepath.Join(repo, "l1", "l2", "l3")
	depth4Root := filepath.Join(repo, "l1", "l2", "l3", "l4")
	if err := os.MkdirAll(depth4Root, 0o755); err != nil {
		t.Fatal(err)
	}
	d3File := filepath.Join(depth3Root, "ok3.php")
	d4File := filepath.Join(depth4Root, "too_deep.php")
	write(t, d3File, "<?php assert(true);\n")
	write(t, d4File, "<?php assert(true);\n")
	runGit(repo, "add", "l1/l2/l3/ok3.php", "l1/l2/l3/l4/too_deep.php")
	runGit(repo, "commit", "-m", "depth boundary")

	events = nil
	if err := ScanWeb(context.Background(), depth3Root, time.Hour, now.Add(2*time.Second), make(map[string]FileMark), nil, func(e model.Event) {
		events = append(events, e)
	}); err != nil {
		t.Fatal(err)
	}
	foundD3 := false
	for _, ev := range events {
		if strings.Contains(ev.Message, "ok3.php") {
			foundD3 = true
			if ev.Evidence == nil || !ev.Evidence.DeployVerified {
				t.Fatalf("depth-3 ancestor git repo must verify cleanly: %+v", ev)
			}
		}
	}
	if !foundD3 {
		t.Fatalf("expected ok3.php event at depth 3, got %+v", events)
	}

	events = nil
	if err := ScanWeb(context.Background(), depth4Root, time.Hour, now.Add(2*time.Second), make(map[string]FileMark), nil, func(e model.Event) {
		events = append(events, e)
	}); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Evidence == nil || events[0].Evidence.DeployVerified {
		t.Fatalf("depth-4 ancestor git repo must fail closed, got %+v", events)
	}
	if !strings.Contains(events[0].Message, "(deploy_unverified:") {
		t.Fatalf("depth-4 fail-closed event must carry deploy_unverified reason: %+v", events[0])
	}

	// 3. Tampered tracked file + untracked webshell inside monorepo webRoot must BOTH fail closed.
	write(t, guardTest, "<?php assert($_POST['cmd']);\n")
	untracked := filepath.Join(webRoot, "test", "drop.php")
	write(t, untracked, "<?php eval($_POST['x']);\n")
	events = nil
	if err := ScanWeb(context.Background(), webRoot, time.Hour, now.Add(3*time.Second), make(map[string]FileMark), nil, func(e model.Event) {
		events = append(events, e)
	}); err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if strings.Contains(ev.Message, "perm_tree_guard_test.php") || strings.Contains(ev.Message, "drop.php") {
			if ev.Evidence == nil || ev.Evidence.DeployVerified || ev.Evidence.GitCommit != "" {
				t.Fatalf("tampered or untracked file in monorepo subdir must fail closed: %+v", ev)
			}
		}
	}
	// Restore clean tracked content and remove untracked file for subsequent negative tests.
	runGit(repo, "checkout", "--", "code/app-php/test/perm_tree_guard_test.php")
	if err := os.Remove(untracked); err != nil {
		t.Fatal(err)
	}

	// 4. Symlinked webRoot pointing into the monorepo must fail closed.
	symWebRoot := filepath.Join(repo, "code", "app-link")
	if err := os.Symlink(webRoot, symWebRoot); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(symWebRoot) })
	events = nil
	if err := ScanWeb(context.Background(), symWebRoot, time.Hour, now.Add(4*time.Second), make(map[string]FileMark), nil, func(e model.Event) {
		events = append(events, e)
	}); err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatalf("expected events through symlinked webRoot")
	}
	for _, ev := range events {
		if ev.Evidence != nil && ev.Evidence.DeployVerified {
			t.Fatalf("symlinked webRoot must fail closed: %+v", ev)
		}
	}

	// 5. Symlinked intermediate ancestor dir between repoRoot and webRoot must fail closed.
	symInter := filepath.Join(repo, "current")
	if err := os.Symlink(filepath.Join(repo, "code"), symInter); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(symInter) })
	events = nil
	if err := ScanWeb(context.Background(), filepath.Join(symInter, "app-php"), time.Hour, now.Add(4*time.Second), make(map[string]FileMark), nil, func(e model.Event) {
		events = append(events, e)
	}); err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatalf("expected events through symlinked intermediate ancestor")
	}
	for _, ev := range events {
		if ev.Evidence != nil && ev.Evidence.DeployVerified {
			t.Fatalf("symlinked intermediate ancestor must fail closed: %+v", ev)
		}
	}

	// 6. World-writable intermediate ancestor (code=0777), cleanWebRoot (0777), or repoRoot (0777) must fail closed.
	for _, chmodTarget := range []string{filepath.Join(repo, "code"), webRoot, repo} {
		if err := os.Chmod(chmodTarget, 0o777); err != nil {
			t.Fatal(err)
		}
		events = nil
		if err := ScanWeb(context.Background(), webRoot, time.Hour, now.Add(5*time.Second), make(map[string]FileMark), nil, func(e model.Event) {
			events = append(events, e)
		}); err != nil {
			_ = os.Chmod(chmodTarget, 0o755)
			t.Fatal(err)
		}
		if err := os.Chmod(chmodTarget, 0o755); err != nil {
			t.Fatal(err)
		}
		if len(events) == 0 {
			t.Fatalf("expected events when %s was 0777", chmodTarget)
		}
		for _, ev := range events {
			if ev.Evidence != nil && ev.Evidence.DeployVerified {
				t.Fatalf("world-writable dir %s must fail closed: %+v", chmodTarget, ev)
			}
		}
	}

	// 7. Untrusted .git inside webRoot MUST NOT be bypassed to reach a trusted ancestor .git.
	innerDotGit := filepath.Join(webRoot, ".git")
	if err := os.Mkdir(innerDotGit, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(innerDotGit, 0o777); err != nil {
		t.Fatal(err)
	}
	events = nil
	if err := ScanWeb(context.Background(), webRoot, time.Hour, now.Add(6*time.Second), make(map[string]FileMark), nil, func(e model.Event) {
		events = append(events, e)
	}); err != nil {
		_ = os.RemoveAll(innerDotGit)
		t.Fatal(err)
	}
	if err := os.RemoveAll(innerDotGit); err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatalf("expected events with untrusted inner .git")
	}
	for _, ev := range events {
		if ev.Evidence != nil && ev.Evidence.DeployVerified {
			t.Fatalf("untrusted inner .git must fail closed and never fall through to ancestor .git: %+v", ev)
		}
	}

	// 8. Untrusted .git at level 1 (code/.git) MUST NOT be bypassed to reach trusted .git at level 2 (repo/.git).
	midDotGit := filepath.Join(repo, "code", ".git")
	write(t, midDotGit, "gitdir: /tmp/evil\n")
	events = nil
	if err := ScanWeb(context.Background(), webRoot, time.Hour, now.Add(7*time.Second), make(map[string]FileMark), nil, func(e model.Event) {
		events = append(events, e)
	}); err != nil {
		_ = os.Remove(midDotGit)
		t.Fatal(err)
	}
	if err := os.Remove(midDotGit); err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatalf("expected events with untrusted level-1 .git file")
	}
	for _, ev := range events {
		if ev.Evidence != nil && ev.Evidence.DeployVerified {
			t.Fatalf("untrusted level-1 .git file must fail closed and never walk past it: %+v", ev)
		}
	}

	// 9. Cross-device / mismatched webRootFID must fail closed in findTrustedGitRepo.
	wrStat, err := os.Stat(webRoot)
	if err != nil {
		t.Fatal(err)
	}
	wrFID, ok := fileIdentity(wrStat)
	if !ok {
		t.Fatal("failed to read webRoot fileID")
	}
	uidCache := make(map[uint32]resolvedOwner)
	owner, ok := resolveFileOwner(wrStat, uidCache)
	if !ok {
		t.Skip("cannot resolve file owner")
	}
	if got := findTrustedGitRepo(webRoot, filepath.Join(webRoot, "test"), fileID{dev: wrFID.dev ^ 1, ino: wrFID.ino}, owner.uid, uidCache); got != "" {
		t.Fatalf("mismatched device ID must fail closed, got repoRoot=%q", got)
	}
}
