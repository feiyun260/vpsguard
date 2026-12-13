package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpsguard/internal/config"
)

func TestAppendCLIAuditSanitizesAndRestrictsPermissions(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	if err := appendCLIAudit(cfg, map[string]any{"action": "CLI_BAN", "level": "security", "detail": sanitizeCLI("safe\nvalue")}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cfg.StateDir, "audit_security.jsonl")
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	s := bufio.NewScanner(mustOpen(t, path))
	if !s.Scan() {
		t.Fatal("missing entry")
	}
	var got map[string]any
	if err := json.Unmarshal(s.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["detail"] != "safevalue" {
		t.Fatalf("unsanitized detail: %v", got)
	}
}
func mustOpen(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRollbackCLIAndSimulationLatch(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.StateDir = dir
	cfg.Firewall.DryRun = false
	file := filepath.Join(dir, "test.json")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	call := func(args ...string) error { out.Reset(); return run(t.Context(), args, &out, io.Discard) }
	if err := call("enter-dry-run", "--config", file); err != nil {
		t.Fatal(err)
	}
	if err := call("status", "--config", file); err != nil || !strings.Contains(out.String(), `"dry_run":true`) {
		t.Fatal(err, out.String())
	}
	if err := call("confirm", "--config", file, "bad"); err == nil {
		t.Fatal("malformed batch confirmation")
	}
	// An empty batch ID is rejected regardless of directory state.
	if err := call("rollback-batch", "--state-dir", dir, ""); err == nil {
		t.Fatal("empty batch")
	}
	// A well-formed batch ID against a non-conforming state directory must fail
	// closed rather than silently succeed.
	if err := call("rollback-batch", "--state-dir", dir, strings.Repeat("a", 32)); err == nil {
		t.Fatal("non-conforming state directory silently accepted")
	}
}
