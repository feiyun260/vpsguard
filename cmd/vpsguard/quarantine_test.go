package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestRestoreRequiresID(t *testing.T) {
	var b bytes.Buffer
	e := run(context.Background(), []string{"quarantine-restore"}, &b, &b)
	if e == nil || !strings.Contains(e.Error(), "record ID") {
		t.Fatalf("expected record ID requirement: %v", e)
	}
}
