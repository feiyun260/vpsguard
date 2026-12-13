package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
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
	body, err := json.Marshal(model.EventBatch{NodeID: node, Events: events})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/events", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+h.cfg.Hub.WriteToken)
	w := httptest.NewRecorder()
	h.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("event POST returned %d: %s", w.Code, w.Body)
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
	}{
		{name: "403 real ban", status: 403, suppressed: true},
		{name: "444 real ban RCE", status: 444, suppressed: true, mutate: func(ev *model.Event) { ev.Rule, ev.Ban.Rule = "RCE", "RCE" }},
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
		postP0Events(t, h, "node-a", ev)
		if i == 0 {
			postP0Events(t, h, "node-b", blockedP0Event(now, "203.0.113.10", 403))
			repeat := blockedP0Event(now, "::ffff:198.51.100.10", 403)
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
			postP0Events(t, h, "node-a", a, b)
			for _, q := range []chan []model.Event{h.notifyCh, h.feishuNotifyCh} {
				got := takeP0Batch(q)
				if len(got) != 2 || got[0].TargetIP != a.TargetIP || got[1].TargetIP != b.TargetIP {
					t.Fatalf("failed wave must keep original notifications: %+v", got)
				}
			}
			if len(h.swarmNotifyCh) != 0 {
				t.Fatal("failed wave was partly enqueued")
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
			postP0Events(t, h, "node-a", blockedP0Event(now, "198.51.100.12", 403))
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
			postP0Events(t, reopened, "node-a", blockedP0Event(now, "198.51.100.13", 403))
			if len(reopened.swarmNotifyCh) != 0 || len(reopened.notifyCh) != 0 {
				t.Fatal("restart reset the wave's notification window")
			}
		})
	}
}
