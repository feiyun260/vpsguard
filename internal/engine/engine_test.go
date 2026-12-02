package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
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
