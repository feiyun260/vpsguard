package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/engine"
	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

func blockedP0Event(now time.Time, ip string, status int) model.Event {
	ev := swarmEvent(now, "SQLI", ip, "/fixtures/search")
	ev.Evidence.Status, ev.Evidence.Action = status, "banned"
	ev.Ban = &model.Ban{IP: ip, Rule: ev.Rule, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Backend: "iptables"}
	return ev
}

func postP0Events(t *testing.T, h *Hub, node string, events ...model.Event) {
	t.Helper()
	postP0Report(t, h, "/api/v1/events", model.EventBatch{NodeID: node, Events: events})
}

func postP0Heartbeat(t *testing.T, h *Hub, node string, bans ...model.Ban) {
	t.Helper()
	dryRun := false
	postP0Report(t, h, "/api/v1/heartbeat", model.Heartbeat{NodeID: node, Bans: bans, DryRun: &dryRun})
}

func postP0Report(t *testing.T, h *Hub, path string, payload any) {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+h.cfg.Hub.WriteToken)
	w := httptest.NewRecorder()
	h.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("POST %s returned %d: %s", path, w.Code, w.Body)
	}
}

func takeP0Batch(q chan []model.Event) []model.Event {
	select {
	case batch := <-q:
		return batch
	default:
		return nil
	}
}

func TestBlockedP0Suppression(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		mutate     func(*model.Event)
		failFile   string
		defaultOff bool
		suppressed bool
		snapshot   string
	}{
		{name: "403 real ban", status: 403, suppressed: true},
		{name: "444 real ban RCE", status: 444, suppressed: true, mutate: func(ev *model.Event) { ev.Rule, ev.Ban.Rule = "RCE", "RCE" }},
		{name: "400 real ban RCE root traversal", status: 400, suppressed: true, mutate: func(ev *model.Event) {
			ev.Rule, ev.Ban.Rule = "RCE", "RCE"
			ev.Evidence.Method = "GET"
			ev.Evidence.Path = "/static/..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd"
			ev.Evidence.Bytes = 150
		}},
		{name: "400 real ban RCE root traversal shadow GET", status: 400, suppressed: true, mutate: func(ev *model.Event) {
			ev.Rule, ev.Ban.Rule = "RCE", "RCE"
			ev.Evidence.Method = "GET"
			ev.Evidence.Path = "/..%2f..%2fetc%2fshadow"
			ev.Evidence.Bytes = 150
		}},
		{name: "400 RCE HEAD never suppressed", status: 400, mutate: func(ev *model.Event) {
			ev.Rule, ev.Ban.Rule = "RCE", "RCE"
			ev.Evidence.Method = "HEAD"
			ev.Evidence.Path = "/..%2f..%2fetc%2fshadow"
			ev.Evidence.Bytes = 150
		}},
		{name: "400 RCE zero or missing bytes never suppressed", status: 400, mutate: func(ev *model.Event) {
			ev.Rule, ev.Ban.Rule = "RCE", "RCE"
			ev.Evidence.Method = "GET"
			ev.Evidence.Path = "/..%2f..%2fetc%2fpasswd"
			ev.Evidence.Bytes = 0
		}},
		{name: "400 RCE oversized body never suppressed", status: 400, mutate: func(ev *model.Event) {
			ev.Rule, ev.Ban.Rule = "RCE", "RCE"
			ev.Evidence.Method = "GET"
			ev.Evidence.Path = "/static/..%2F..%2F..%2Fetc%2Fpasswd"
			ev.Evidence.Bytes = 2048
		}},
		{name: "400 SQLI never suppressed", status: 400, mutate: func(ev *model.Event) {
			ev.Evidence.Method = "GET"
			ev.Evidence.Path = "/..%2F..%2Fetc%2Fpasswd"
		}},
		{name: "400 RCE non-traversal never suppressed", status: 400, mutate: func(ev *model.Event) {
			ev.Rule, ev.Ban.Rule = "RCE", "RCE"
			ev.Evidence.Method = "GET"
			ev.Evidence.Path = "/index.php"
		}},
		{name: "400 RCE double-encoded traversal never suppressed", status: 400, mutate: func(ev *model.Event) {
			ev.Rule, ev.Ban.Rule = "RCE", "RCE"
			ev.Evidence.Method = "GET"
			ev.Evidence.Path = "/download/%252e%252e%252f%252e%252e%252fetc%252fpasswd"
		}},
		{name: "400 RCE POST traversal never suppressed", status: 400, mutate: func(ev *model.Event) {
			ev.Rule, ev.Ban.Rule = "RCE", "RCE"
			ev.Evidence.Method = "POST"
			ev.Evidence.Path = "/..%2F..%2Fetc%2Fpasswd"
		}},
		{name: "400 RCE query traversal never suppressed", status: 400, mutate: func(ev *model.Event) {
			ev.Rule, ev.Ban.Rule = "RCE", "RCE"
			ev.Evidence.Method = "GET"
			ev.Evidence.Path = "/..%2F..%2Fetc%2Fpasswd?s=invokefunction"
		}},
		{name: "400 RCE non-escaping traversal never suppressed", status: 400, mutate: func(ev *model.Event) {
			ev.Rule, ev.Ban.Rule = "RCE", "RCE"
			ev.Evidence.Method = "GET"
			ev.Evidence.Path = "/static/..%2Fetc%2Fpasswd"
		}},
		{name: "permanent ban", status: 403, suppressed: true, mutate: func(ev *model.Event) { ev.Ban.Permanent, ev.Ban.ExpiresAt = true, time.Time{} }},
		{name: "200", status: 200}, {name: "302", status: 302}, {name: "404", status: 404},
		{name: "429", status: 429}, {name: "500", status: 500}, {name: "missing status"},
		{name: "dry run", status: 403, mutate: func(ev *model.Event) { ev.Ban.DryRun = true }},
		{name: "no ban", status: 403, mutate: func(ev *model.Event) { ev.Ban = nil }},
		{name: "noop", status: 403, mutate: func(ev *model.Event) { ev.Ban.Backend = "noop" }},
		{name: "different IP", status: 403, mutate: func(ev *model.Event) { ev.Ban.IP = "203.0.113.21" }},
		{name: "different rule", status: 403, mutate: func(ev *model.Event) { ev.Ban.Rule = "RCE" }},
		{name: "unattested ban", status: 403, mutate: func(ev *model.Event) { ev.Evidence.Action = "alert_only" }},
		{name: "expired replay", status: 403, mutate: func(ev *model.Event) {
			ev.At = ev.At.Add(-2 * time.Hour)
			ev.Ban.CreatedAt, ev.Ban.ExpiresAt = ev.At, ev.At.Add(time.Hour)
		}},
		{name: "missing node snapshot", status: 403, snapshot: "absent"},
		{name: "latest heartbeat removed the ban", status: 403, snapshot: "removed"},
		{name: "other P0", status: 403, mutate: func(ev *model.Event) { ev.Rule, ev.Ban.Rule = "WEBSHELL_DROP", "WEBSHELL_DROP" }},
		{name: "security log write failure", status: 403, failFile: "security_events.jsonl"},
		{name: "audit write failure", status: 403, failFile: "audit_security.jsonl"},
		{name: "alert state write failure", status: 403, failFile: "alert_states.json"},
		{name: "default off", status: 403, defaultOff: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newSwarmHub(t, func(cfg *config.Config) {
				if !tc.defaultOff {
					on := true
					cfg.Hub.AutoSuppressBlockedBannedP0 = &on
				}
			})
			if tc.failFile != "" {
				if err := os.Mkdir(filepath.Join(h.cfg.StateDir, tc.failFile), 0700); err != nil {
					t.Fatal(err)
				}
			}
			ev := blockedP0Event(time.Now().UTC(), "198.51.100.10", tc.status)
			if tc.mutate != nil {
				tc.mutate(&ev)
			}
			if ev.Ban != nil && !ev.Ban.DryRun && tc.snapshot != "absent" {
				postP0Heartbeat(t, h, "node-a", *ev.Ban)
			}
			if tc.snapshot == "removed" {
				postP0Heartbeat(t, h, "node-a")
			}
			postP0Events(t, h, "node-a", ev)
			got := h.snapshot(time.Now()).Events[0]
			for _, q := range []chan []model.Event{h.notifyCh, h.feishuNotifyCh} {
				gotBatch := takeP0Batch(q)
				if tc.suppressed && len(gotBatch) != 0 || !tc.suppressed && (len(gotBatch) != 1 || gotBatch[0].ID != got.ID) {
					t.Fatalf("unexpected notification batch: %+v", gotBatch)
				}
			}
			if tc.suppressed {
				if got.Status != AlertResolved || got.Resolution != "blocked_ip" {
					t.Fatalf("expected archived disposition, got %+v", got)
				}
				for _, name := range []string{"security_events.jsonl", "audit_security.jsonl", "alert_states.json"} {
					b, err := os.ReadFile(filepath.Join(h.cfg.StateDir, name))
					if err != nil || !bytes.Contains(b, []byte(got.ID)) {
						t.Fatalf("missing %s record for %s: %v", name, got.ID, err)
					}
				}
			} else if got.Status != AlertOpen {
				t.Fatalf("expected open alert, got %+v", got)
			}
		})
	}
}

func TestBlockedP0Followup(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		status       int
		mutate       func(*model.Event, *model.Ban, *model.Heartbeat)
		want         bool
	}{
		{name: "snapshot SQLI ban", source: "snapshot", status: 403, want: true},
		{name: "snapshot SCAN_404 ban", source: "snapshot", status: 403, mutate: func(_ *model.Event, ban *model.Ban, _ *model.Heartbeat) { ban.Rule = "SCAN_404" }},
		{name: "snapshot remote ban", source: "snapshot", status: 403, mutate: func(_ *model.Event, ban *model.Ban, _ *model.Heartbeat) { ban.Rule = "REMOTE_BAN" }},
		{name: "snapshot manual ban", source: "snapshot", status: 444, mutate: func(_ *model.Event, ban *model.Ban, _ *model.Heartbeat) { ban.Rule = "MANUAL_BAN" }},
		{name: "snapshot permanent RCE ban", source: "snapshot", status: 444, want: true, mutate: func(_ *model.Event, ban *model.Ban, _ *model.Heartbeat) {
			ban.Rule, ban.Permanent, ban.ExpiresAt = "RCE", true, time.Time{}
		}},
		{name: "preceding live ban", source: "prior", status: 403},
		{name: "later ban", source: "later", status: 403},
		{name: "newer snapshot omits prior ban", source: "stale", status: 403},
		{name: "different node", source: "snapshot", status: 403, mutate: func(_ *model.Event, _ *model.Ban, hb *model.Heartbeat) { hb.NodeID = "node-b" }},
		{name: "unknown dry run", source: "snapshot", status: 403, mutate: func(_ *model.Event, _ *model.Ban, hb *model.Heartbeat) { hb.DryRun = nil }},
		{name: "dry run node", source: "prior", status: 403, mutate: func(_ *model.Event, _ *model.Ban, hb *model.Heartbeat) { *hb.DryRun = true }},
		{name: "dry run ban", source: "prior", status: 403, mutate: func(_ *model.Event, ban *model.Ban, _ *model.Heartbeat) { ban.DryRun = true }},
		{name: "noop ban", source: "snapshot", status: 403, mutate: func(_ *model.Event, ban *model.Ban, _ *model.Heartbeat) { ban.Backend = "noop" }},
		{name: "expired ban", source: "snapshot", status: 403, mutate: func(_ *model.Event, ban *model.Ban, _ *model.Heartbeat) {
			ban.CreatedAt, ban.ExpiresAt = ban.CreatedAt.Add(-time.Hour), ban.CreatedAt.Add(-time.Minute)
		}},
		{name: "different IP", source: "snapshot", status: 403, mutate: func(_ *model.Event, ban *model.Ban, _ *model.Heartbeat) { ban.IP = "203.0.113.21" }},
		{name: "missing IP", source: "snapshot", status: 403, mutate: func(ev *model.Event, _ *model.Ban, _ *model.Heartbeat) { ev.TargetIP = "" }},
		{name: "passed", source: "snapshot", status: 200},
		{name: "missing status", source: "snapshot"},
		{name: "server error", source: "snapshot", status: 500},
		{name: "unconfirmed 404", source: "snapshot", status: 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			on, dryRun := true, false
			h := newSwarmHub(t, func(cfg *config.Config) { cfg.Hub.AutoSuppressBlockedBannedP0 = &on })
			hb := model.Heartbeat{NodeID: "node-a", DryRun: &dryRun}
			now := time.Now().UTC()
			followup := blockedP0Event(now, "198.51.100.10", tc.status)
			followup.Rule, followup.Evidence.Action, followup.Ban = "RCE", "alert_only", nil
			followup.Message = "followup"
			first := blockedP0Event(now, followup.TargetIP, 403)
			ban := *first.Ban
			if tc.mutate != nil {
				tc.mutate(&followup, &ban, &hb)
			}
			if tc.source == "snapshot" {
				hb.Bans = []model.Ban{ban}
			}
			postP0Report(t, h, "/api/v1/heartbeat", hb)

			events := []model.Event{followup}
			if tc.source == "prior" || tc.source == "later" || tc.source == "stale" {
				// Agent-side ban follows the last snapshot and precedes the follow-up in event time.
				first.At = time.Now().UTC()
				if tc.source != "stale" {
					ban.CreatedAt = first.At
				}
				first.Ban = &ban
				events[0].At = first.At.Add(time.Nanosecond)
				if tc.source != "later" {
					events = append([]model.Event{first}, events...)
				} else {
					events = append(events, first)
				}
			}
			postP0Events(t, h, "node-a", events...)
			for _, q := range []chan []model.Event{h.notifyCh, h.feishuNotifyCh} {
				queued := false
				for _, ev := range takeP0Batch(q) {
					queued = queued || ev.Message == "followup"
				}
				if queued == tc.want {
					t.Fatalf("follow-up notification queued = %t", queued)
				}
			}
			for _, ev := range h.snapshot(time.Now()).Events {
				if ev.Message != "followup" {
					continue
				}
				if tc.want && (ev.Status != AlertResolved || ev.Resolution != "blocked_ip" || !strings.Contains(ev.Note, "active firewall")) ||
					!tc.want && ev.Status != AlertOpen {
					t.Fatalf("unexpected follow-up disposition: %+v", ev)
				}
				if tc.want {
					var waves map[string]blockedP0Wave
					if err := store.Read(filepath.Join(h.cfg.StateDir, blockedP0WaveFile), &waves); err != nil {
						t.Fatal(err)
					}
					if got := waves["node-a"].Sources[followup.TargetIP]; got.Rule != followup.Rule || got.Status != tc.status {
						t.Fatalf("follow-up missing from blocked wave: %+v", got)
					}
				}
				return
			}
			t.Fatal("missing follow-up event")
		})
	}
}

func TestAppendLineCheckedReportsSyncFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture.jsonl")
	previous := []byte("{}\n")
	if err := os.WriteFile(path, previous, 0600); err != nil {
		t.Fatal(err)
	}
	syncErr := errors.New("fixture sync failure")
	err := appendLineWithSync(path, []byte("{\"fixture\":true}\n"), func(f *os.File) error {
		got, readErr := os.ReadFile(f.Name())
		if readErr != nil || !bytes.Equal(got, []byte("{}\n{\"fixture\":true}\n")) {
			t.Fatalf("append must reach the file before syncing: %q %v", got, readErr)
		}
		return syncErr
	})
	if !errors.Is(err, syncErr) {
		t.Fatalf("sync error was lost: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, previous) {
		t.Fatalf("failed append changed the previous record: %q %v", got, err)
	}
}

func TestBlockedP0RechecksTTLAfterWaitingForAlertLock(t *testing.T) {
	h := newSwarmHub(t, func(cfg *config.Config) {
		on := true
		cfg.Hub.AutoSuppressBlockedBannedP0 = &on
	})
	now := time.Now().UTC()
	ev := blockedP0Event(now, "198.51.100.10", 403)
	ev.NodeID, ev.ID = "node-a", "ev-wait-ttl"
	ev.Ban.ExpiresAt = now.Add(100 * time.Millisecond)
	postP0Heartbeat(t, h, ev.NodeID, *ev.Ban)
	if !h.appendSecurityEvent(ev) {
		t.Fatal("failed to record fixture security evidence")
	}
	h.alertMu.Lock()
	done := make(chan bool, 1)
	go func() {
		archived, suppressed := h.autoDisposeEvents([]model.Event{ev}, now, true)
		done <- archived[ev.ID] || suppressed[ev.ID]
	}()
	<-time.After(time.Until(ev.Ban.ExpiresAt))
	h.alertMu.Unlock()
	if <-done {
		t.Fatal("expired ban must keep the P0 open and eligible for notification")
	}
}

func TestBlockedP0RejectedRecheckDoesNotWriteSuccessAudit(t *testing.T) {
	h := newSwarmHub(t, func(cfg *config.Config) {
		on := true
		cfg.Hub.AutoSuppressBlockedBannedP0 = &on
	})
	now := time.Now().UTC()
	ev := blockedP0Event(now, "198.51.100.10", 403)
	ev.NodeID, ev.ID = "node-a", "ev-wait-audit"
	ev.Ban.ExpiresAt = now.Add(500 * time.Millisecond)
	postP0Heartbeat(t, h, ev.NodeID, *ev.Ban)
	if !h.appendSecurityEvent(ev) {
		t.Fatal("failed to record fixture security evidence")
	}
	h.mu.Lock()
	done := make(chan bool, 1)
	go func() {
		archived, suppressed := h.autoDisposeEvents([]model.Event{ev}, now, true)
		done <- archived[ev.ID] || suppressed[ev.ID]
	}()
	// Observe the disposition holding the policy lock after it confirmed
	// security evidence and while it cannot access current node state.
	for h.triageMu.TryLock() {
		h.triageMu.Unlock()
		if time.Now().After(ev.Ban.ExpiresAt) {
			h.mu.Unlock()
			<-done
			t.Fatal("disposition did not reach the lock gate before expiry")
		}
		time.Sleep(time.Millisecond)
	}
	// Hold the state lock until the actual wall-clock boundary, even if a
	// timer wakes before the expiry timestamp at the platform's clock resolution.
	for time.Now().Before(ev.Ban.ExpiresAt) {
		time.Sleep(time.Until(ev.Ban.ExpiresAt))
	}
	h.mu.Unlock()

	if <-done {
		t.Fatal("expired ban must not archive or suppress the event")
	}
	for _, entry := range readAudit(h.auditPath("security")) {
		if entry.Action == "AUTO_TRIAGE_P0_CLOSED" && strings.Contains(entry.Detail, ev.ID) {
			t.Fatalf("rejected disposition recorded a successful auto-close: %+v", entry)
		}
	}
}

func TestBlockedP0AppliedUnbanWithOmittedBansKeepsNotification(t *testing.T) {
	h := newSwarmHub(t, func(cfg *config.Config) {
		on := true
		cfg.Hub.AutoSuppressBlockedBannedP0 = &on
	})
	now := time.Now().UTC()
	ev := blockedP0Event(now, "198.51.100.10", 403)
	postP0Heartbeat(t, h, "node-a", *ev.Ban)
	cmd := model.NodeCommand{
		ID: "cmd-fixture", NodeID: "node-a", Action: "unban", TargetIP: "::ffff:198.51.100.10",
		CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Minute), Status: "pending",
	}
	h.commands = []model.NodeCommand{cmd}
	postP0Report(t, h, "/api/v1/commands/ack", model.CommandAck{
		NodeID: cmd.NodeID, CommandID: cmd.ID, Status: "applied", Bans: []model.Ban{},
	})
	for _, node := range h.snapshot(now).Nodes {
		if node.NodeID == cmd.NodeID && len(node.Bans) != 0 {
			t.Fatalf("applied unban left a stale snapshot: %+v", node.Bans)
		}
	}
	reopened, err := Open(h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	postP0Events(t, reopened, cmd.NodeID, ev)
	for _, queue := range []chan []model.Event{reopened.notifyCh, reopened.feishuNotifyCh} {
		if got := takeP0Batch(queue); len(got) != 1 || got[0].TargetIP != ev.TargetIP {
			t.Fatalf("replayed P0 after applied unban must still notify: %+v", got)
		}
	}
	if got := reopened.snapshot(now).Events[0]; got.Status != AlertOpen {
		t.Fatalf("expected an open P0 after unban, got %+v", got)
	}
}

func TestBlockedP0PolicyDisableWhileDispositionWaits(t *testing.T) {
	h := newSwarmHub(t, func(cfg *config.Config) {
		on := true
		cfg.Hub.AutoSuppressBlockedBannedP0 = &on
	})
	now := time.Now().UTC()
	ev := blockedP0Event(now, "198.51.100.10", 403)
	ev.NodeID, ev.ID = "node-a", "ev-wait-policy"
	postP0Heartbeat(t, h, ev.NodeID, *ev.Ban)
	if !h.appendSecurityEvent(ev) {
		t.Fatal("failed to record fixture security evidence")
	}
	policy, generation := h.currentTriagePolicyGen()
	h.alertMu.Lock()
	done := make(chan bool, 1)
	go func() {
		archived, suppressed, stale := h.autoDisposeEventsChecked([]model.Event{ev}, policy, generation, false, now)
		done <- stale && !archived[ev.ID] && !suppressed[ev.ID]
	}()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/settings/triage", strings.NewReader(`{"auto_suppress_blocked_banned_p0":false}`))
	h.putTriageSettings(w, r)
	h.alertMu.Unlock()
	if w.Code != http.StatusOK || !<-done {
		t.Fatal("a stale enabled policy must not archive or suppress the P0")
	}
	postP0Events(t, h, ev.NodeID, ev)
	if got := takeP0Batch(h.notifyCh); len(got) != 1 || got[0].TargetIP != ev.TargetIP {
		t.Fatalf("disabled policy should dispatch the next P0: %+v", got)
	}
}

func TestBlockedP0DoorbellDelivery(t *testing.T) {
	batches := make(chan []model.Event, 3)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct{ Events []model.Event }
		if json.NewDecoder(r.Body).Decode(&payload) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		batches <- payload.Events
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	h := newSwarmHub(t, func(cfg *config.Config) {
		on := true
		cfg.Hub.AutoSuppressBlockedBannedP0 = &on
		cfg.Hub.AllowLocalNotifyURLs = []string{srv.URL}
	})
	h.channels = []config.Channel{{ID: "doorbell", Name: "Doorbell", Type: "webhook", Format: "generic", URL: srv.URL, Severities: []string{"P0"}, DedupByNodeIP: true}}
	now := time.Now().UTC()
	blocked := blockedP0Event(now, "198.51.100.11", 403)
	passed := blockedP0Event(now, "198.51.100.12", 200)
	dry := blockedP0Event(now, "198.51.100.13", 403)
	dry.Ban.DryRun = true
	postP0Heartbeat(t, h, "node-a", *blocked.Ban, *passed.Ban)
	postP0Events(t, h, "node-a", blocked, passed, dry)
	h.dispatchFilteredNotifications(context.Background(), takeP0Batch(h.notifyCh), now, func(err error) { t.Error(err) }, notifyNonFeishuOnly)
	got := takeP0Batch(batches)
	if len(got) != 2 || got[0].TargetIP != passed.TargetIP || got[1].TargetIP != dry.TargetIP || len(batches) != 0 {
		t.Fatalf("unexpected doorbell delivery: %+v", got)
	}
}

func TestBlockedP0PolicyPreservesOmittedFieldAndSkipsSweep(t *testing.T) {
	h, cookie, _ := makeAdminHub(t, nil)
	postP0Events(t, h, "node-a", blockedP0Event(time.Now().UTC(), "198.51.100.11", 403))
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"auto_suppress_blocked_banned_p0":true}`, true},
		{`{"auto_archive_scan_noise":true}`, true},
		{`{"auto_suppress_blocked_banned_p0":false}`, false},
	} {
		r := httptest.NewRequest(http.MethodPut, "/api/v1/settings/triage", strings.NewReader(tc.body))
		r.AddCookie(cookie)
		r.Header.Set("X-VPSGuard-Action", "1")
		w := httptest.NewRecorder()
		h.Handler().ServeHTTP(w, r)
		var got struct {
			Policy     TriagePolicy `json:"policy"`
			AutoClosed int          `json:"auto_closed"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Policy.AutoSuppressBlockedBannedP0 != tc.want || got.AutoClosed != 0 {
			t.Fatalf("PUT %s returned %d: %s", tc.body, w.Code, w.Body)
		}
		reopened, err := Open(h.cfg)
		if err != nil || reopened.currentTriagePolicy().AutoSuppressBlockedBannedP0 != tc.want {
			t.Fatalf("wrong persisted setting after PUT %s: %v", tc.body, err)
		}
		if h.snapshot(time.Now()).Events[0].Status != AlertOpen {
			t.Fatal("policy sweep must leave prior blocked P0 open")
		}
	}
}

func TestBlockedP0Wave(t *testing.T) {
	h := newSwarmHub(t, func(cfg *config.Config) {
		on := true
		cfg.Hub.AutoSuppressBlockedBannedP0 = &on
		cfg.Hub.SwarmMinIPs = 3
	})
	now := time.Now().UTC()
	for i := range 8 {
		ev := blockedP0Event(now, fmt.Sprintf("198.51.100.%d", i+10), 403)
		if i%2 == 0 {
			ev.Rule, ev.Ban.Rule, ev.Evidence.Status = "RCE", "RCE", 444
		}
		if i != 0 && i != 2 {
			ev.Evidence.Path = fmt.Sprintf("/fixtures/path-%d?example=omitted", i)
		}
		postP0Heartbeat(t, h, "node-a", *ev.Ban)
		postP0Events(t, h, "node-a", ev)
		if i == 0 {
			other := blockedP0Event(now, "203.0.113.10", 403)
			postP0Heartbeat(t, h, "node-b", *other.Ban)
			postP0Events(t, h, "node-b", other)
			repeat := blockedP0Event(now, "::ffff:198.51.100.10", 403)
			postP0Heartbeat(t, h, "node-a", *repeat.Ban)
			postP0Events(t, h, "node-a", repeat)
		}
		if got := len(h.swarmNotifyCh); i < 2 && got != 0 || i >= 2 && got != 1 {
			t.Fatalf("unexpected wave count at event %d: %d", i, got)
		}
	}
	if len(h.notifyCh) != 0 || len(h.feishuNotifyCh) != 0 {
		t.Fatal("quiet wave events drained into the raw queues")
	}
	for _, q := range []chan []model.Event{h.swarmNotifyCh, h.swarmFeishuNotifyCh} {
		got := takeP0Batch(q)
		if len(got) != 1 || got[0].Rule != SwarmRule || got[0].NodeID != "node-a" {
			t.Fatalf("unexpected wave: %+v", got)
		}
		for _, want := range []string{"SQLI", "RCE", "403", "444", "3", "/fixtures/search", "/fixtures/path-1"} {
			if !strings.Contains(got[0].Message, want) {
				t.Errorf("wave omits %q: %s", want, got[0].Message)
			}
		}
		if strings.Contains(got[0].Message, "omitted") {
			t.Fatalf("wave exposes query text: %s", got[0].Message)
		}
	}
}

func TestFeishuScanSwarmPresentation(t *testing.T) {
	for _, tc := range []struct {
		name, template string
		status         int
		liveBan        bool
		want           []string
	}{
		{"verified blocked wave", "blue", 403, true, []string{"已拦截扫描汇总", "P2", "过去 24 小时内", "2 个不同 IP", "SQL 注入", "403", "实时封禁", "暂无需处理"}},
		{"status 200", "red", 200, true, []string{"P0 紧急", "尚未确认全部拦截并封禁", "请立即核查"}},
		{"status 302", "red", 302, true, []string{"P0 紧急", "请立即核查"}},
		{"status 404", "red", 404, true, []string{"P0 紧急", "请立即核查"}},
		{"status 500", "red", 500, true, []string{"P0 紧急", "请立即核查"}},
		{"no live ban", "red", 403, false, []string{"P0 紧急", "请立即核查"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cardBodies, webhookBodies := make(chan string, 1), make(chan string, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var raw json.RawMessage
				if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				if r.URL.Path == "/feishu" {
					cardBodies <- string(raw)
				} else {
					webhookBodies <- string(raw)
				}
				_, _ = w.Write([]byte(`{"code":0}`))
			}))
			defer srv.Close()
			h := newSwarmHub(t, func(cfg *config.Config) {
				on := true
				cfg.Hub.AutoSuppressBlockedBannedP0 = &on
				cfg.Hub.SwarmMinIPs = 2
				cfg.Hub.AllowLocalNotifyURLs = []string{srv.URL}
			})
			h.channels = []config.Channel{
				{ID: "feishu", Type: "feishu", URL: srv.URL + "/feishu", Severities: []string{"P0"}, MaxPerHour: 1},
				{ID: "webhook", Type: "webhook", Format: "generic", URL: srv.URL + "/webhook", Severities: []string{"P0"}, MaxPerHour: 1},
			}
			now := time.Now().UTC()
			for _, ip := range []string{"192.0.2.10", "192.0.2.11"} {
				ev := blockedP0Event(now, ip, tc.status)
				ev.Evidence.Path = "/fixtures/search?fixture=omitted"
				if tc.liveBan {
					postP0Heartbeat(t, h, "example-node", *ev.Ban)
				} else {
					ev.Ban, ev.Evidence.Action = nil, "alert_only"
				}
				postP0Events(t, h, "example-node", ev)
			}
			cardBatch, webhookBatch := takeP0Batch(h.swarmFeishuNotifyCh), takeP0Batch(h.swarmNotifyCh)
			if len(cardBatch) != 1 || len(webhookBatch) != 1 {
				t.Fatalf("expected one digest per swarm queue, got %d and %d", len(cardBatch), len(webhookBatch))
			}
			logErr := func(err error) { t.Error(err) }
			h.dispatchFilteredNotifications(context.Background(), cardBatch, now, logErr, notifyFeishuOnly)
			h.dispatchFilteredNotifications(context.Background(), webhookBatch, now, logErr, notifyNonFeishuOnly)
			if len(cardBodies) != 1 || len(webhookBodies) != 1 {
				t.Fatal("missing Feishu or webhook delivery on a P0-only channel")
			}
			cardBody, webhookBody := <-cardBodies, <-webhookBodies
			for _, want := range append(tc.want, `"template":"`+tc.template+`"`, "/fixtures/search") {
				if !strings.Contains(cardBody, want) {
					t.Errorf("card is missing %q: %s", want, cardBody)
				}
			}
			for _, hidden := range []string{"fixture=omitted", "distinct IPs", "distinct source IPs"} {
				if strings.Contains(cardBody, hidden) {
					t.Errorf("card contains %q: %s", hidden, cardBody)
				}
			}
			var webhook struct{ Events []model.Event }
			if err := json.Unmarshal([]byte(webhookBody), &webhook); err != nil || len(webhook.Events) != 1 {
				t.Fatalf("expected compatible webhook digest: %v %s", err, webhookBody)
			}
			if got := webhook.Events[0]; got.Rule != SwarmRule || got.Severity != model.P0 || got.Message != webhookBatch[0].Message {
				t.Fatalf("webhook event changed: %+v", got)
			}
			expectedMessage := "2 distinct source IPs probed /fixtures/search within 24h (1 nodes)"
			if tc.template == "blue" {
				expectedMessage = "Blocked and live-banned scan wave: 2 distinct IPs in 24h; rules: SQLI; HTTP: 403; paths (1): /fixtures/search"
			}
			if webhook.Events[0].Message != expectedMessage || strings.Contains(webhookBody, "BlockedAndBanned") {
				t.Fatalf("webhook wire format changed: %s", webhookBody)
			}
			if !h.isSecurityEventLogged(cardBatch[0].ID) {
				t.Fatal("synthesized event was not recorded in the security event log")
			}
			for _, ch := range h.channels {
				st := h.channelState[ch.ID]
				if st == nil || len(st.swarmSentTimes) != 1 || len(st.sentTimes) != 0 {
					t.Errorf("channel %s did not use the independent swarm budget: %+v", ch.ID, st)
				}
			}
			if tc.template == "blue" && (len(h.notifyCh) != 0 || len(h.feishuNotifyCh) != 0) {
				t.Error("verified blocked wave must retain suppression")
			}
		})
	}
}

func p0TestServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server.URL
}

func TestProbeReportsToLegacyStrictJSON(t *testing.T) {
	type legacyEvent struct {
		At       time.Time      `json:"at"`
		Rule     string         `json:"rule"`
		Severity model.Severity `json:"severity"`
		Message  string         `json:"message"`
		TargetIP string         `json:"target_ip"`
		Evidence *struct {
			Status int    `json:"status"`
			Action string `json:"action"`
		} `json:"evidence"`
	}
	for _, tc := range []struct {
		name            string
		heartbeatStatus int
		rollback        bool
	}{
		{"204", http.StatusNoContent, false},
		{"200", http.StatusOK, false},
		{"rollback-after-heartbeat", http.StatusNoContent, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reports [][]legacyEvent
			var webhook []legacyEvent
			var eventRequests int
			serverURL := p0TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/heartbeat":
					var hb model.Heartbeat
					if !decode(w, r, &hb) {
						return
					}
					if tc.rollback {
						w.Header().Set(model.BanFuseEvidenceHeader, "1")
					}
					w.WriteHeader(tc.heartbeatStatus)
					if tc.heartbeatStatus == http.StatusOK {
						_, _ = w.Write([]byte("{}"))
					}
					return
				case "/api/v1/events":
					eventRequests++
					var batch struct {
						NodeID string        `json:"node_id"`
						Events []legacyEvent `json:"events"`
					}
					if !decode(w, r, &batch) {
						return
					}
					reports = append(reports, batch.Events)
				case "/webhook":
					var batch struct {
						Text   string        `json:"text"`
						Events []legacyEvent `json:"events"`
					}
					if !decode(w, r, &batch) {
						return
					}
					webhook = batch.Events
				default:
					t.Errorf("unexpected outbound path %q", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			cfg := config.Defaults()
			cfg.StateDir, cfg.NodeID = t.TempDir(), "example-node"
			cfg.Hub.URL = serverURL
			cfg.Notifications = []config.Channel{{Type: "webhook", URL: serverURL + "/webhook"}}
			now := time.Now().UTC()
			events := []model.Event{
				{At: now, Rule: "SQLI", Severity: model.P0, TargetIP: "192.0.2.20", Evidence: &model.EventEvidence{
					Status: 403, Action: "alert_only", BanFuseSkippedAt: now,
				}},
				{At: now, Rule: "SSH_KEY_ADDED", Severity: model.P0},
			}
			for len(events) < 128 {
				events = append(events, model.Event{At: now, Rule: "SCAN_404", Severity: model.P1})
			}
			events[127] = model.Event{At: now, Rule: "RCE", Severity: model.P0, Evidence: &model.EventEvidence{
				Status: 444, BanFuseSkippedAt: now,
			}}
			events = append(events, model.Event{At: now, Rule: "BAN_FUSE", Severity: model.P0, Evidence: &model.EventEvidence{
				BanFuseUntil: now.Add(time.Hour),
			}})
			if err := engine.Deliver(t.Context(), cfg, engine.Report{Events: events}, now); err != nil {
				t.Fatal(err)
			}
			if len(reports) != 2 || len(reports[0]) != 128 || len(reports[1]) != 1 {
				t.Fatalf("expected batches of 128 and 1 accepted by legacy Hub: %v", reports)
			}
			wantRequests := 2
			if tc.rollback {
				wantRequests++
			}
			if eventRequests != wantRequests || reports[1][0].Rule != "RCE" {
				t.Fatalf("expected %d event requests and the next batch intact, got %d requests and %+v", wantRequests, eventRequests, reports[1])
			}
			head := reports[0]
			if head[0].Rule != "BAN_FUSE" || head[0].Evidence != nil || head[1].Evidence == nil ||
				head[1].Evidence.Status != 403 || head[2].Rule != "SSH_KEY_ADDED" || head[2].Severity != model.P0 {
				t.Fatalf("legacy Hub lost event order, blocking evidence or unrelated P0: %+v", head[:3])
			}
			if len(webhook) != len(events) || webhook[0].Rule != "SQLI" || webhook[len(webhook)-1].Rule != "BAN_FUSE" {
				t.Fatal("legacy webhook lost events or original order")
			}
			if events[0].Evidence.BanFuseSkippedAt.IsZero() || events[len(events)-1].Evidence.BanFuseUntil.IsZero() {
				t.Fatal("legacy serialization mutated internal evidence")
			}
		})
	}
	t.Run("capable-hub-400-does-not-downgrade", func(t *testing.T) {
		var eventRequests int
		var secondBatch []model.Event
		serverURL := p0TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/heartbeat":
				w.Header().Set(model.BanFuseEvidenceHeader, "1")
				w.WriteHeader(http.StatusNoContent)
			case "/api/v1/events":
				w.Header().Set(model.BanFuseEvidenceHeader, "1")
				eventRequests++
				if eventRequests == 1 {
					http.Error(w, "invalid event", http.StatusBadRequest)
					return
				}
				var batch model.EventBatch
				if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
					t.Errorf("decode second batch: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				secondBatch = batch.Events
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		cfg := config.Defaults()
		cfg.StateDir, cfg.NodeID = t.TempDir(), "example-node"
		cfg.Hub.URL = serverURL
		now := time.Now().UTC()
		events := make([]model.Event, 129)
		events[0] = model.Event{At: now, Rule: "BAN_FUSE", Severity: model.P0, Evidence: &model.EventEvidence{BanFuseUntil: now.Add(time.Hour)}}
		for i := 1; i < 128; i++ {
			events[i] = model.Event{At: now, Rule: "SCAN_404", Severity: model.P1}
		}
		events[128] = model.Event{At: now, Rule: "RCE", Severity: model.P0, Evidence: &model.EventEvidence{Status: 444, BanFuseSkippedAt: now}}
		err := engine.Deliver(t.Context(), cfg, engine.Report{Events: events}, now)
		if err == nil {
			t.Fatal("expected error from capable Hub 400 on first batch")
		}
		if eventRequests != 2 {
			t.Fatalf("capable Hub 400 should not trigger legacy retry; got %d requests", eventRequests)
		}
		if len(secondBatch) != 1 || secondBatch[0].Evidence == nil || secondBatch[0].Evidence.BanFuseSkippedAt.IsZero() {
			t.Fatalf("capable Hub 400 stripped fuse evidence from subsequent batch: %+v", secondBatch)
		}
	})
}

func TestProbeFuseCooldownKeepsSameSourceP0(t *testing.T) {
	// Live firewall + independent rollback guardian require Linux root and
	// systemd; skip elsewhere (e.g. macOS dev hosts).
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("requires Linux root for live firewall rollback guardian")
	}
	for _, status := range []int{404, 200, 302, 500} {
		for _, split := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/split=%t", status, split), func(t *testing.T) {
				h := newSwarmHub(t, func(cfg *config.Config) {
					on := true
					cfg.Hub.AutoSuppressBlockedBannedP0 = &on
				})
				serverURL := p0TestServer(t, h.Handler())

				cfg := config.Defaults()
				cfg.StateDir, cfg.NodeID = t.TempDir(), "example-node"
				cfg.Hub.URL, cfg.Hub.WriteToken = serverURL, h.cfg.Hub.WriteToken
				cfg.Firewall.Backend, cfg.Firewall.DryRun, cfg.Firewall.Limit = "iptables", false, 1
				// 后端只应查询旧链。任何防火墙变更都由桩拒绝。
				bin := filepath.Join(cfg.StateDir, "iptables")
				if err := os.WriteFile(bin, []byte("#!/bin/sh\n[ \"$3\" = \"-S\" ] && exit 0\nexit 2\n"), 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", cfg.StateDir)
				now := time.Now().UTC().Truncate(time.Second)
				if err := store.Write(filepath.Join(cfg.StateDir, "bans.json"), map[string]any{
					"active": map[string]model.Ban{}, "recent": []time.Time{now.Add(-time.Minute)},
				}); err != nil {
					t.Fatal(err)
				}
				// Seed a valid empty allowlist cache so the live-mode agent does not
				// fail-closed suspend (missing cache is a hard error in live mode).
				if err := store.Write(filepath.Join(cfg.StateDir, "hub_allowlist.json"), map[string]any{"version": "", "entries": []string{}}); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(cfg.StateDir, "nginx.log")
				cfg.NginxLogs = []string{path}
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := engine.Round(t.Context(), cfg, false, now); err != nil {
					t.Fatal(err)
				}
				row := func(code int) string {
					return fmt.Sprintf(`192.0.2.20 - - [%s] "GET /?q=union%%20select HTTP/1.1" %d 0`+"\n", now.Format("02/Jan/2006:15:04:05 -0700"), code)
				}
				poll := func(rows string) {
					t.Helper()
					f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
					if err != nil {
						t.Fatal(err)
					}
					_, err = f.WriteString(rows)
					if err = errors.Join(err, f.Close()); err != nil {
						t.Fatal(err)
					}
					if _, err := engine.Round(t.Context(), cfg, false, now); err != nil {
						t.Fatal(err)
					}
				}
				if split {
					poll(row(403))
				} else {
					poll(row(403) + row(status))
				}
				got := takeP0Batch(h.feishuNotifyCh)
				if len(got) == 0 || got[0].Rule != "BAN_FUSE" {
					t.Fatalf("expected BAN_FUSE first: %+v", got)
				}
				got = got[1:]
				if split {
					if len(got) != 0 {
						t.Fatalf("403 should fold during fuse: %+v", got)
					}
					poll(row(status))
					got = takeP0Batch(h.feishuNotifyCh)
				}
				if len(got) != 1 || got[0].Rule != "SQLI" || got[0].Severity != model.P0 || got[0].Evidence.Status != status {
					t.Fatalf("HTTP %d should reach Hub as raw P0: %+v", status, got)
				}
			})
		}
	}
}

func TestFusedBlockedP0WaveRejectsStaleState(t *testing.T) {
	for _, change := range []string{"heartbeat", "fuse replaced", "window expired"} {
		t.Run(change, func(t *testing.T) {
			h := newSwarmHub(t, nil)
			now := time.Now().UTC()
			const node = "example-node"
			postP0Heartbeat(t, h, node)
			fuse := model.Event{At: now.Add(-time.Minute), NodeID: node, Rule: "BAN_FUSE", Severity: model.P0,
				Evidence: &model.EventEvidence{BanFuseUntil: now.Add(time.Hour)}}
			h.state.BanFuses = map[string]model.Event{node: fuse}
			snapshot := fusedP0Snapshot{fuse: fuse, node: h.state.Nodes[node]}
			switch change {
			case "heartbeat":
				dry := true
				postP0Report(t, h, "/api/v1/heartbeat", model.Heartbeat{NodeID: node, DryRun: &dry})
			case "fuse replaced":
				fuse.At = now.Add(-time.Second)
				h.state.BanFuses[node] = fuse
			case "window expired":
				fuse.Evidence = &model.EventEvidence{BanFuseUntil: now}
				h.state.BanFuses[node], snapshot.fuse = fuse, fuse
			}
			ev := blockedP0Event(now, "192.0.2.20", 403)
			ev.NodeID, ev.Ban, ev.Evidence.Action, ev.Evidence.BanFuseSkippedAt = node, nil, "alert_only", now
			if err := h.recordBlockedP0Wave(node, []model.Event{ev}, &snapshot); err == nil {
				t.Fatal("stale state must keep the original P0 notification")
			}
			if _, err := os.Stat(filepath.Join(h.cfg.StateDir, fusedP0WaveFile)); !os.IsNotExist(err) {
				t.Fatalf("stale state must not write wave observations: %v", err)
			}
		})
	}
}

func TestFusedBlockedP0Wave(t *testing.T) {
	for _, mode := range []string{"active", "expired", "other node", "no evidence", "policy off", "unknown mode", "dry run", "active ban overlap"} {
		t.Run(mode, func(t *testing.T) {
			h := newSwarmHub(t, func(cfg *config.Config) {
				on := mode != "policy off"
				cfg.Hub.AutoSuppressBlockedBannedP0 = &on
				cfg.Hub.SwarmMinIPs = 2
			})
			now := time.Now().UTC().Add(-time.Second)
			postP0Heartbeat(t, h, "example-node")
			fuseNode := "example-node"
			if mode == "other node" {
				fuseNode = "other-example"
				postP0Heartbeat(t, h, fuseNode)
			}
			fuseAt := now.Add(-time.Minute)
			if mode == "expired" {
				fuseAt = now.Add(-2 * time.Hour)
			}
			postP0Events(t, h, fuseNode, model.Event{At: fuseAt, Rule: "BAN_FUSE", Severity: model.P0,
				Evidence: &model.EventEvidence{BanFuseUntil: fuseAt.Add(time.Hour)}})
			if batch := takeP0Batch(h.feishuNotifyCh); len(batch) != 1 || batch[0].Rule != "BAN_FUSE" || batch[0].Severity != model.P0 {
				t.Fatalf("fuse transition must still send P0: %+v", batch)
			}
			var bans []model.Ban
			if mode == "active ban overlap" {
				for i := 10; i <= 12; i++ {
					bans = append(bans, *blockedP0Event(now, fmt.Sprintf("192.0.2.%d", i), 403).Ban)
				}
				postP0Heartbeat(t, h, "example-node", bans...)
				live := blockedP0Event(now, bans[2].IP, 403)
				postP0Events(t, h, "example-node", live)
				if batch := takeP0Batch(h.feishuNotifyCh); len(batch) != 0 {
					t.Fatalf("real ban must stay silent: %+v", batch)
				}
			}
			if mode == "unknown mode" || mode == "dry run" {
				hb := model.Heartbeat{NodeID: "example-node"}
				if mode == "dry run" {
					dryRun := true
					hb.DryRun = &dryRun
				}
				postP0Report(t, h, "/api/v1/heartbeat", hb)
			}
			if mode == "active" {
				var err error
				h, err = Open(h.cfg)
				if err != nil {
					t.Fatal(err)
				}
			}
			for i, status := range []int{403, 444, 404, 200, 302, 500} {
				ev := blockedP0Event(now, fmt.Sprintf("192.0.2.%d", i+10), status)
				ev.Ban, ev.Evidence.Action = nil, "alert_only"
				if mode != "no evidence" {
					ev.Evidence.BanFuseSkippedAt = now
				}
				postP0Events(t, h, "example-node", ev)
				batch := takeP0Batch(h.feishuNotifyCh)
				if (mode == "active" || mode == "active ban overlap") && (status == 403 || status == 444) {
					if len(batch) != 0 {
						t.Fatalf("status %d was not folded: %+v", status, batch)
					}
				} else if len(batch) != 1 || batch[0].Severity != model.P0 || batch[0].Evidence.Status != status {
					t.Fatalf("status %d must still send raw P0: %+v", status, batch)
				}
			}
			batch := takeP0Batch(h.swarmFeishuNotifyCh)
			if mode == "active ban overlap" {
				for _, obs := range h.state.Swarm["SQLI|/fixtures/search"].IPs {
					for _, ban := range bans[:2] {
						if obs.IP == ban.IP {
							t.Fatalf("fused source also entered legacy path aggregation: %s", obs.IP)
						}
					}
				}
				var real, fused map[string]blockedP0Wave
				for file, waves := range map[string]*map[string]blockedP0Wave{blockedP0WaveFile: &real, fusedP0WaveFile: &fused} {
					if err := store.Read(filepath.Join(h.cfg.StateDir, file), waves); err != nil {
						t.Fatal(err)
					}
				}
				if sources := real["example-node"].Sources; len(sources) != 1 || sources[bans[2].IP].Status != 403 {
					t.Fatalf("unexpected live ban sources: %+v", sources)
				}
				if sources := fused["example-node"].Sources; len(sources) != 2 || sources[bans[0].IP].Status != 403 || sources[bans[1].IP].Status != 444 {
					t.Fatalf("unexpected fused sources: %+v", sources)
				}
			}
			if mode == "active" || mode == "active ban overlap" {
				if len(batch) != 1 || batch[0].Swarm == nil || !batch[0].Swarm.BlockedDuringFuse ||
					strings.Join(batch[0].Swarm.Statuses, ",") != "403,444" || batch[0].Swarm.SourceCount != 2 {
					t.Fatalf("expected an independent 403/444 fuse digest: %+v", batch)
				}
				batch = takeP0Batch(h.swarmFeishuNotifyCh)
			}
			if len(batch) != 1 || batch[0].Severity != model.P0 || batch[0].Swarm == nil || batch[0].Swarm.BlockedDuringFuse {
				t.Fatalf("expected only the ordinary P0 swarm: %+v", batch)
			}
		})
	}
}

func TestBlockedP0WaveFailOpen(t *testing.T) {
	for _, fault := range []string{"state unavailable", "Feishu queue full"} {
		t.Run(fault, func(t *testing.T) {
			h := newSwarmHub(t, func(cfg *config.Config) {
				on := true
				cfg.Hub.AutoSuppressBlockedBannedP0 = &on
				cfg.Hub.SwarmMinIPs = 2
			})
			path := filepath.Join(h.cfg.StateDir, blockedP0WaveFile)
			now := time.Now().UTC()
			if fault == "state unavailable" {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			} else {
				for range cap(h.swarmFeishuNotifyCh) {
					h.swarmFeishuNotifyCh <- nil
				}
			}
			a, b := blockedP0Event(now, "198.51.100.10", 403), blockedP0Event(now, "198.51.100.11", 403)
			postP0Heartbeat(t, h, "node-a", *a.Ban, *b.Ban)
			postP0Events(t, h, "node-a", a, b)
			for _, q := range []chan []model.Event{h.notifyCh, h.feishuNotifyCh} {
				got := takeP0Batch(q)
				if len(got) != 2 || got[0].TargetIP != a.TargetIP || got[1].TargetIP != b.TargetIP {
					t.Fatalf("failed wave must keep original notifications: %+v", got)
				}
			}
			legacy := takeP0Batch(h.swarmNotifyCh)
			if len(legacy) != 1 || legacy[0].Swarm == nil || legacy[0].Swarm.BlockedAndBanned || legacy[0].Swarm.BlockedDuringFuse {
				t.Fatalf("failed quiet wave must leave both sources for legacy aggregation: %+v", legacy)
			}
			if fault == "state unavailable" {
				legacy = takeP0Batch(h.swarmFeishuNotifyCh)
				if len(legacy) != 1 || legacy[0].Swarm == nil || legacy[0].Swarm.BlockedAndBanned {
					t.Fatalf("expected only the legacy Feishu digest: %+v", legacy)
				}
			}
			if fault == "state unavailable" {
				return
			}
			var waves map[string]blockedP0Wave
			if err := store.Read(path, &waves); err != nil || !waves["node-a"].AlertedAt.IsZero() {
				t.Fatalf("failed enqueue recorded an alerted marker: %+v, %v", waves, err)
			}
			for range cap(h.swarmFeishuNotifyCh) {
				<-h.swarmFeishuNotifyCh
			}
			c := blockedP0Event(now, "198.51.100.12", 403)
			postP0Heartbeat(t, h, "node-a", *a.Ban, *b.Ban, *c.Ban)
			postP0Events(t, h, "node-a", c)
			if len(h.swarmNotifyCh) != 1 || len(h.swarmFeishuNotifyCh) != 1 || len(h.notifyCh) != 0 {
				t.Fatal("subsequent wave did not recover to one digest")
			}
			if err := store.Read(path, &waves); err != nil || waves["node-a"].AlertedAt.IsZero() {
				t.Fatalf("successful enqueue did not persist its marker: %+v, %v", waves, err)
			}
			reopened, err := Open(h.cfg)
			if err != nil {
				t.Fatal(err)
			}
			d := blockedP0Event(now, "198.51.100.13", 403)
			postP0Heartbeat(t, reopened, "node-a", *a.Ban, *b.Ban, *c.Ban, *d.Ban)
			postP0Events(t, reopened, "node-a", d)
			if len(reopened.swarmNotifyCh) != 0 || len(reopened.notifyCh) != 0 {
				t.Fatal("restart reset the wave's notification window")
			}
		})
	}
}

func TestBlockedP0AlertStateFailureStillAggregatesPath(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint("alert_state_failure_", fail), func(t *testing.T) {
			h := newSwarmHub(t, func(cfg *config.Config) {
				on := true
				cfg.Hub.AutoSuppressBlockedBannedP0 = &on
				cfg.Hub.SwarmMinIPs = 2
			})
			if fail {
				if err := os.Mkdir(filepath.Join(h.cfg.StateDir, "alert_states.json"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			now := time.Now().UTC()
			a, b := blockedP0Event(now, "198.51.100.10", 403), blockedP0Event(now, "198.51.100.11", 444)
			postP0Heartbeat(t, h, "node-a", *a.Ban, *b.Ban)
			postP0Events(t, h, "node-a", a, b)
			digest := takeP0Batch(h.swarmNotifyCh)
			if len(digest) != 1 || digest[0].Swarm == nil || digest[0].Swarm.BlockedAndBanned == fail {
				t.Fatalf("unexpected digest: %+v", digest)
			}
			raw := takeP0Batch(h.notifyCh)
			if fail && len(raw) != 2 || !fail && len(raw) != 0 {
				t.Fatalf("unexpected raw batch: %+v", raw)
			}
			for _, ip := range h.state.Swarm["SQLI|/fixtures/search"].IPs {
				if !fail && (ip.IP == a.TargetIP || ip.IP == b.TargetIP) {
					t.Fatalf("quiet event leaked into old path aggregation: %+v", ip)
				}
			}
			if len(h.swarmNotifyCh) != 0 {
				t.Fatal("duplicate digest")
			}
		})
	}
}

func TestBlockedP0FollowupGraceAndAction(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	created := now.Add(-time.Minute)
	ban := *blockedP0Event(created, "198.51.100.10", 403).Ban
	postP0Heartbeat(t, h, "node-a", ban)
	for _, tc := range []struct {
		name   string
		action string
		at     time.Time
		want   bool
	}{
		{"grace boundary", "alert_only", created.Add(10 * time.Second), true},
		{"past grace", "alert_only", created.Add(11 * time.Second), false},
		{"log before ban", "alert_only", created.Add(-time.Second), true},
		{"missing event time", "alert_only", time.Time{}, false},
		{"missing action", "", created, false},
		{"unknown action", "observed", created, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := blockedP0Event(tc.at, ban.IP, 403)
			ev.NodeID, ev.Ban, ev.Evidence.Action = "node-a", nil, tc.action
			h.mu.Lock()
			note := h.blockedP0NoteLocked(ev, now)
			h.mu.Unlock()
			if (note != "") != tc.want {
				t.Fatalf("unexpected follow-up note: %q", note)
			}
		})
	}
}

func TestBlockedP0SameRuleFollowupEvidence(t *testing.T) {
	for _, rule := range []string{"SQLI", "RCE"} {
		for _, tc := range []struct {
			name   string
			delay  time.Duration
			status int
			quiet  bool
		}{
			{"same status within grace", time.Second, 403, true},
			{"past grace", 11 * time.Second, 403, false},
			{"unconfirmed response", time.Second, 500, false},
		} {
			t.Run(rule+"/"+tc.name, func(t *testing.T) {
				h := newSwarmHub(t, func(cfg *config.Config) {
					on := true
					cfg.Hub.AutoSuppressBlockedBannedP0 = &on
				})
				at := time.Now().UTC().Add(-time.Minute)
				first := blockedP0Event(at, "192.0.2.20", 403)
				first.Rule, first.Ban.Rule, first.Message = rule, rule, "first fixture"
				second := blockedP0Event(at.Add(tc.delay), first.TargetIP, tc.status)
				second.Rule, second.Ban, second.Evidence.Action, second.Message = rule, nil, "alert_only", "follow-up fixture"
				postP0Heartbeat(t, h, "node-a", *first.Ban)
				postP0Events(t, h, "node-a", first)
				postP0Events(t, h, "node-a", second)
				events := h.snapshot(time.Now()).Events
				b, err := os.ReadFile(filepath.Join(h.cfg.StateDir, "security_events.jsonl"))
				if err != nil {
					t.Fatal(err)
				}
				if len(events) != 2 || events[0].ID == events[1].ID || bytes.Count(b, []byte("\n")) != 2 {
					t.Fatalf("expected two distinct permanent events: %+v", events)
				}
				for _, ev := range events {
					if !h.isSecurityEventLogged(ev.ID) || !bytes.Contains(b, []byte(ev.ID)) {
						t.Errorf("missing permanent evidence for %s", ev.ID)
					}
					if ev.Message == first.Message || tc.quiet {
						if ev.Status != AlertResolved || ev.Resolution != "blocked_ip" {
							t.Errorf("expected quiet closure: %+v", ev)
						}
					} else if ev.Status != AlertOpen {
						t.Errorf("expected open follow-up: %+v", ev)
					}
				}
				for _, q := range []chan []model.Event{h.notifyCh, h.feishuNotifyCh} {
					got := takeP0Batch(q)
					if tc.quiet && len(got) != 0 || !tc.quiet && (len(got) != 1 || got[0].Message != second.Message) {
						t.Errorf("unexpected notifications: %+v", got)
					}
				}
			})
		}
	}
}

func TestBlockedP0RechecksExpiryAfterAudit(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	ev := blockedP0Event(now, "192.0.2.20", 403)
	ev.NodeID, ev.ID = "node-a", "ev-audit-expiry"
	postP0Heartbeat(t, h, ev.NodeID, *ev.Ban)
	if !h.appendSecurityEvent(ev) {
		t.Fatal("failed to persist fixture evidence")
	}
	pol, gen := h.currentTriagePolicyGen()
	pol.AutoSuppressBlockedBannedP0 = true
	reads := 0
	clock := func() time.Time {
		reads++
		if reads == 1 {
			return now
		}
		for _, entry := range readAudit(h.auditPath("security")) {
			if entry.Action == "AUTO_TRIAGE_P0_CLOSED" && strings.Contains(entry.Detail, ev.ID) {
				return ev.Ban.ExpiresAt
			}
		}
		t.Fatal("expected the second TTL check after the durable audit")
		return time.Time{}
	}
	archived, suppressed, stale := h.autoDisposeEventsCheckedAt([]model.Event{ev}, pol, gen, false, now, clock)
	if stale || reads != 2 || archived[ev.ID] || suppressed[ev.ID] || h.alertStates[ev.ID].Status == AlertResolved {
		t.Fatal("expiry during audit must leave the P0 open and eligible for notification")
	}
}
