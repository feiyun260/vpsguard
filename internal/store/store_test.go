package store

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestWriteReplacesFileAtomicallyAndPrivately(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := Write(path, "old"); err != nil {
		t.Fatal(err)
	}
	old, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()

	if err := Write(path, "new"); err != nil {
		t.Fatal(err)
	}
	if snapshot, err := io.ReadAll(old); err != nil || string(snapshot) != `"old"` {
		t.Fatalf("old file handle changed: %q (%v)", snapshot, err)
	}
	var value string
	if err := Read(path, &value); err != nil || value != "new" {
		t.Fatalf("new snapshot: %q (%v)", value, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("state permissions = %o, want 600", got)
	}
}

func TestOversizedStateAndTrailingDataAreRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := Write(path, "old"); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, strings.Repeat("x", maxJSON)); err == nil {
		t.Fatal("oversized write succeeded")
	}
	var value string
	if err := Read(path, &value); err != nil || value != "old" {
		t.Fatalf("rejected write changed existing state: %q (%v)", value, err)
	}
	if err := os.Truncate(path, maxJSON+1); err != nil {
		t.Fatal(err)
	}
	if err := Read(path, &value); err == nil {
		t.Fatal("oversized read succeeded")
	}
	if err := os.WriteFile(path, []byte(`"valid" trailing`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Read(path, &value); err == nil {
		t.Fatal("read accepted trailing garbage")
	}
}

func TestLockContendsAndCanBeReacquired(t *testing.T) {
	dir := t.TempDir()
	first, err := Lock(dir, "agent")
	if err != nil {
		t.Fatal(err)
	}
	contended, err := Lock(dir, "agent")
	if contended != nil {
		contended.Close()
	}
	if closeErr := first.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("contention should return EWOULDBLOCK: %v", err)
	}
	lock, err := Lock(dir, "agent")
	if err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
}
