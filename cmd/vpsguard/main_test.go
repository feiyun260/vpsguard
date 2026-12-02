package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestAppendCLIAuditSanitizesAndRestrictsPermissions(t *testing.T) {
	dir := t.TempDir()
	if err := appendCLIAudit(dir, map[string]any{"action": "CLI_BAN", "level": "security", "detail": sanitizeCLI("safe\nvalue")}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit_security.jsonl")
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
