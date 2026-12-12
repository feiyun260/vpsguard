//go:build linux && (amd64 || arm64)

package engine

import (
	"errors"
	"os"
	"syscall"
	"testing"
)

func TestNoReplaceEvidence(t *testing.T) {
	d := t.TempDir()
	fd, e := os.Open(d)
	if e != nil {
		t.Fatal(e)
	}
	defer fd.Close()
	for _, p := range []string{"a", "b"} {
		if e = os.WriteFile(d+"/"+p, []byte(p), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e = qRename(fd, "a", fd, "b"); !errors.Is(e, syscall.EEXIST) {
		t.Fatalf("unexpected collision result %v", e)
	}
	b, e := os.ReadFile(d + "/b")
	if e != nil || string(b) != "b" {
		t.Fatal("existing evidence overwritten")
	}
}
