package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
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
