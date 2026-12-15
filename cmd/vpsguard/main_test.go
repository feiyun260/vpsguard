package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/engine"
	"vpsguard/internal/model"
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

func TestAgentInitialHubAllowlist(t *testing.T) {
	// 在支持实封的平台用本地假命令通过环境预检，避免触碰宿主防火墙。
	bin := t.TempDir()
	for _, name := range []string{"ss", "systemd-run", "systemctl", "iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	canRunLive := runtime.GOOS == "linux" && os.Geteuid() == 0
	for _, tc := range []struct {
		name                          string
		entries                       []string
		status                        int
		corrupt, unreachable, preview bool
	}{
		{name: "empty"},
		{name: "nonempty", entries: []string{"192.0.2.1"}},
		{name: "corrupt cache", corrupt: true, entries: []string{"192.0.2.1"}},
		{name: "HTTP 500", status: 500},
		{name: "corrupt cache and HTTP 500", corrupt: true, status: 500},
		{name: "unauthorized", status: 401},
		{name: "missing sync", status: 204},
		{name: "invalid entries", entries: []string{"invalid"}},
		{name: "unreachable", unreachable: true},
		{name: "forced dry-run", preview: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.StateDir = t.TempDir()
			cfg.Firewall.DryRun = false
			cfg.Firewall.Backend = "iptables"
			cache := filepath.Join(cfg.StateDir, "hub_allowlist.json")
			if tc.corrupt {
				if err := os.WriteFile(cache, []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(cfg.StateDir, "hub_allowlist_seq.json"), []byte(`{"next_seq":42}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var heartbeats atomic.Int32
			version := config.AllowlistVersion(tc.entries)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/heartbeat" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				var hb model.Heartbeat
				if err := json.NewDecoder(r.Body).Decode(&hb); err != nil || !hb.SupportsCommands {
					t.Errorf("unexpected heartbeat: %+v, %v", hb, err)
				}
				n := heartbeats.Add(1)
				if tc.status != 0 {
					w.WriteHeader(tc.status)
					return
				}
				if n == 1 {
					if hb.AllowlistVersion != "resync" {
						t.Errorf("first heartbeat version = %q", hb.AllowlistVersion)
					}
					if tc.preview {
						w.WriteHeader(http.StatusNoContent)
						return
					}
					if err := json.NewEncoder(w).Encode(model.HeartbeatResponse{SyncAllowlist: true, AllowlistVersion: version, Allowlist: tc.entries}); err != nil {
						t.Error(err)
					}
					return
				}
				if tc.name != "invalid entries" && hb.AllowlistVersion != version {
					t.Errorf("round heartbeat version = %q, want %q", hb.AllowlistVersion, version)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer srv.Close()
			cfg.Hub.URL = srv.URL
			if tc.unreachable {
				srv.Close()
			}

			var output, logs bytes.Buffer
			err := agent(t.Context(), cfg, true, tc.preview, &output, &logs)
			var report engine.Report
			if decodeErr := json.Unmarshal(output.Bytes(), &report); decodeErr != nil {
				t.Fatal(decodeErr)
			}
			wantFailure := tc.status != 0 || tc.unreachable || tc.name == "invalid entries" || tc.preview
			var alerts int
			for _, event := range report.Events {
				if event.Rule == "HUB_ALLOWLIST_INVALID" {
					alerts++
					if event.Severity != model.P0 {
						t.Fatalf("allowlist alert priority = %s", event.Severity)
					}
				}
			}
			if wantFailure {
				if err == nil || alerts != 1 || !report.DryRun {
					t.Fatalf("expected fail-closed first round: %+v, %v", report, err)
				}
				if tc.corrupt {
					if data, readErr := os.ReadFile(cache); readErr != nil || string(data) != "{" {
						t.Fatalf("failed sync replaced the damaged cache: %q, %v", data, readErr)
					}
				} else if _, statErr := os.Stat(cache); !os.IsNotExist(statErr) {
					t.Fatalf("failed sync created a cache: %v", statErr)
				}
				if tc.preview && heartbeats.Load() != 1 {
					t.Fatalf("forced dry-run sent %d heartbeats", heartbeats.Load())
				}
				return
			}
			if err != nil && strings.Contains(err.Error(), "initial Hub allowlist sync") {
				t.Fatalf("successful startup sync returned an error: %v", err)
			}
			if alerts != 0 || heartbeats.Load() != 2 || (canRunLive && (report.DryRun || err != nil)) {
				t.Fatalf("expected startup sync before first round: %+v, heartbeats=%d, %v", report, heartbeats.Load(), err)
			}
			data, err := os.ReadFile(cache)
			if err != nil {
				t.Fatal(err)
			}
			var saved struct {
				Version string
				Entries []string
				SyncSeq uint64 `json:"sync_seq"`
			}
			wantSeq := uint64(2)
			if tc.corrupt {
				wantSeq = 44
			}
			if err := json.Unmarshal(data, &saved); err != nil || saved.Version != version || saved.Entries == nil || !slices.Equal(saved.Entries, tc.entries) || saved.SyncSeq != wantSeq {
				t.Fatalf("unexpected cache: %+v, %v", saved, err)
			}
		})
	}
}

func TestAgentOnceCanceledDuringInitialHubSync(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		cancel()
		<-r.Context().Done()
	}))
	defer hub.Close()
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Firewall.DryRun = false
	cfg.Hub.URL = hub.URL
	var out bytes.Buffer
	if err := agent(ctx, cfg, true, false, &out, io.Discard); !errors.Is(err, context.Canceled) || out.Len() != 0 {
		t.Fatalf("canceled startup returned result: %v, %s", err, &out)
	}
}
