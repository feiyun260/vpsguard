package hub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func newSwarmHub(t *testing.T, mutate func(*config.Config)) *Hub {
	t.Helper()
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("invalid config: %v", err)
	}
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func swarmEvent(at time.Time, rule, ip, path string) model.Event {
	return model.Event{
		At: at, Rule: rule, Severity: model.P0, TargetIP: ip,
		Message:  "SQL injection signature in HTTP request",
		Evidence: &model.EventEvidence{Method: "GET", Path: path, Status: 200, Bytes: 500},
	}
}

func TestSwarmAggregatesDistinctSources(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	path := "/manage/report/goods.html?thesort=desc,(select+extractvalue(1,concat(0x7e,hex(1))))"
	events := []model.Event{
		swarmEvent(now.Add(-5*time.Minute), "SQLI", "192.0.2.10", path),
		swarmEvent(now.Add(-4*time.Minute), "SQLI", "192.0.2.11", path),
		swarmEvent(now.Add(-3*time.Minute), "SQLI", "192.0.2.12", path),
		swarmEvent(now.Add(-2*time.Minute), "SQLI", "192.0.2.13", path),
		swarmEvent(now.Add(-1*time.Minute), "SQLI", "192.0.2.14", path),
	}
	for i := range events {
		events[i].NodeID = "node-1"
	}
	h.mu.Lock()
	got := h.detectSwarmLocked(events, now)
	h.mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("want 1 swarm event, got %d", len(got))
	}
	ev := got[0]
	if ev.Rule != SwarmRule || ev.Severity != model.P0 {
		t.Fatalf("unexpected swarm event: %+v", ev)
	}
	if ev.Evidence == nil || ev.Evidence.Path != "/manage/report/goods.html" {
		t.Fatalf("swarm evidence must keep the bare path, got %+v", ev.Evidence)
	}
	if !strings.Contains(ev.Message, "5 distinct source IPs") {
		t.Fatalf("message must report the source count: %q", ev.Message)
	}
	if ev.TargetIP != "" {
		t.Fatalf("swarm event must not carry a single target IP: %q", ev.TargetIP)
	}
}

func TestSwarmIgnoresRepeatedSingleSource(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	var events []model.Event
	for i := 0; i < 8; i++ {
		events = append(events, swarmEvent(now.Add(-time.Duration(i)*time.Minute), "SQLI", "192.0.2.10", "/manage/report/goods.html"))
	}
	h.mu.Lock()
	got := h.detectSwarmLocked(events, now)
	h.mu.Unlock()
	if len(got) != 0 {
		t.Fatalf("one source must not aggregate, got %+v", got)
	}
}

func TestSwarmRespectsMinIPs(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	var events []model.Event
	for i, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"} {
		events = append(events, swarmEvent(now.Add(-time.Duration(i)*time.Minute), "SQLI", ip, "/manage/report/goods.html"))
	}
	h.mu.Lock()
	got := h.detectSwarmLocked(events, now)
	h.mu.Unlock()
	if len(got) != 0 {
		t.Fatalf("4 sources are below the default threshold of 5, got %+v", got)
	}
}

func TestSwarmCooldownAndWindow(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	path := "/index.php/manage/report/goods.html"
	var first []model.Event
	for i, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14"} {
		first = append(first, swarmEvent(now.Add(-time.Duration(i)*time.Minute), "SQLI", ip, path))
	}
	h.mu.Lock()
	if got := h.detectSwarmLocked(first, now); len(got) != 1 {
		h.mu.Unlock()
		t.Fatalf("want the first swarm event, got %d", len(got))
	}
	// A sixth source inside the cooldown stays quiet.
	h.mu.Unlock()
	h.mu.Lock()
	if got := h.detectSwarmLocked([]model.Event{swarmEvent(now, "SQLI", "192.0.2.15", path)}, now.Add(time.Hour)); len(got) != 0 {
		h.mu.Unlock()
		t.Fatalf("cooldown must suppress repeats, got %d", len(got))
	}
	h.mu.Unlock()
	// Once the window has fully elapsed the same path may speak again.
	h.mu.Lock()
	later := now.Add(25 * time.Hour)
	if got := h.detectSwarmLocked(first, later); len(got) != 1 {
		h.mu.Unlock()
		t.Fatalf("want a fresh swarm event after the window, got %d", len(got))
	}
	h.mu.Unlock()
}

func TestSwarmExpiresStaleSources(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	var events []model.Event
	for i, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"} {
		events = append(events, swarmEvent(now.Add(-30*time.Hour-time.Duration(i)*time.Minute), "SQLI", ip, "/a.html"))
	}
	h.mu.Lock()
	if got := h.detectSwarmLocked(events, now); len(got) != 0 {
		h.mu.Unlock()
		t.Fatalf("stale sources outside the window must not count, got %d", len(got))
	}
	h.mu.Unlock()
}

func TestSwarmDisabled(t *testing.T) {
	off := false
	h := newSwarmHub(t, func(c *config.Config) { c.Hub.SwarmDetect = &off })
	now := time.Now().UTC()
	var events []model.Event
	for i, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14"} {
		events = append(events, swarmEvent(now.Add(-time.Duration(i)*time.Minute), "SQLI", ip, "/a.html"))
	}
	h.mu.Lock()
	got := h.detectSwarmLocked(events, now)
	h.mu.Unlock()
	if len(got) != 0 {
		t.Fatalf("swarm_detect=false must stay silent, got %d", len(got))
	}
}

func TestSwarmEventPersistsThroughHandler(t *testing.T) {
	h := newSwarmHub(t, nil)
	handler := h.Handler()
	node := "node-1"
	for i, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14"} {
		body, err := json.Marshal(model.EventBatch{NodeID: node, Events: []model.Event{
			swarmEvent(time.Now().UTC().Add(-time.Duration(i)*time.Minute), "SQLI", ip, "/manage/report/goods.html?thesort=desc"),
		}})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/events", strings.NewReader(string(body)))
		req.Header.Set("Authorization", "Bearer "+h.cfg.Hub.WriteToken)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("event post %d failed: %d %s", i, w.Code, w.Body.String())
		}
	}
	h.mu.Lock()
	swarm := h.state.Events[:0]
	for _, ev := range h.state.Events {
		if ev.Rule == SwarmRule {
			swarm = append(swarm, ev)
		}
	}
	buckets := len(h.state.Swarm)
	h.mu.Unlock()
	if len(swarm) != 1 {
		t.Fatalf("want exactly one persisted %s event, got %d", SwarmRule, len(swarm))
	}
	if swarm[0].ID == "" || !validEventID(swarm[0].ID) {
		t.Fatalf("swarm event needs a stable id, got %q", swarm[0].ID)
	}
	if buckets != 1 {
		t.Fatalf("want one swarm bucket, got %d", buckets)
	}
	if !isSecurityEvent(swarm[0]) {
		t.Fatalf("swarm event must be retained as a security event")
	}
}
