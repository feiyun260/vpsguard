package hub

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func TestHubAuthorizationAggregationAndLimits(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.StartupGrace = "0" // this test drives the offline transition directly; disable the grace window
	cfg.Hub.ReadToken, cfg.Hub.WriteToken = strings.Repeat("r", 32), strings.Repeat("w", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler := h.Handler()
	request := func(method, path, token string, body any, want int) *httptest.ResponseRecorder {
		t.Helper()
		var raw string
		switch body := body.(type) {
		case string:
			raw = body
		case nil:
		default:
			bytes, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			raw = string(bytes)
		}
		r := httptest.NewRequest(method, path, strings.NewReader(raw))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w
	}
	now := time.Now()
	ban := model.Ban{IP: "192.0.2.10", CreatedAt: now, ExpiresAt: now.Add(time.Hour), Backend: "iptables", Rule: "SQLI"}
	hb := model.Heartbeat{NodeID: "node-1", Alias: "Demo node", Bans: []model.Ban{ban}}
	batch := model.EventBatch{NodeID: "node-1", Events: []model.Event{{At: now, Severity: model.P0, Rule: "SQLI", TargetIP: ban.IP, Ban: &ban}}}
	const overview = "/api/v1/overview"
	request("GET", overview, "", nil, 401)
	request("GET", overview, cfg.Hub.WriteToken, nil, 401)
	request("POST", "/api/v1/heartbeat", cfg.Hub.ReadToken, hb, 401)
	request("POST", "/api/v1/events", "", batch, 401)
	request("POST", "/api/v1/heartbeat", cfg.Hub.WriteToken, hb, 204)
	request("POST", "/api/v1/events", cfg.Hub.WriteToken, batch, 204)
	request("POST", "/api/v1/events", cfg.Hub.WriteToken, strings.Repeat(" ", maxBody+1), 413)
	request("POST", "/api/v1/events", cfg.Hub.WriteToken, "{}{}", 400)
	w := request("GET", overview, cfg.Hub.ReadToken, nil, 200)
	var got Overview
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Nodes) != 1 || len(got.Events) != 1 ||
		len(got.Nodes[0].Bans) != 1 || !got.Nodes[0].Online || got.Events[0].NodeID != "node-1" {
		t.Fatalf("overview: %+v %v", got, err)
	}

	reopened, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	later := now.Add(2 * time.Minute)
	got = reopened.snapshot(later)
	if len(got.Nodes) != 1 || got.Nodes[0].Online || len(got.Events) != 1 {
		t.Fatalf("restart/expiry: %+v", got)
	}
	events, err := reopened.offlineEvents(later)
	if err != nil || len(events) != 1 || events[0].Rule != "NODE_OFFLINE" {
		t.Fatalf("offline transition: %v %v", events, err)
	}
	reopened, err = Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got = reopened.snapshot(later)
	if len(got.Events) != 2 || got.Events[0].Rule != "NODE_OFFLINE" {
		t.Fatalf("offline event did not survive restart: %v", got.Events)
	}
	if events, err := reopened.offlineEvents(later); err != nil || len(events) != 0 {
		t.Fatalf("offline transition repeated after restart: %v %v", events, err)
	}
	handler = reopened.Handler()
	request("POST", "/api/v1/heartbeat", cfg.Hub.WriteToken, hb, 204)
	reopened, err = Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Heartbeat recovery must auto-resolve the untouched open NODE_OFFLINE alert without closing other alerts.
	gotAfter := reopened.snapshot(now)
	var firstOfflineID string
	var sawOfflineResolved, sawOriginalOpen bool
	for _, ev := range gotAfter.Events {
		if ev.Rule == "NODE_OFFLINE" {
			if ev.Status != AlertResolved || ev.Resolution != "verified_safe" || ev.UpdatedBy != "system" {
				t.Fatalf("expected recovered NODE_OFFLINE auto-resolved, got %+v", ev)
			}
			firstOfflineID = ev.ID
			sawOfflineResolved = true
		}
		if ev.Rule == "SQLI" && ev.Status == AlertOpen {
			sawOriginalOpen = true
		}
	}
	if !sawOfflineResolved || !sawOriginalOpen || firstOfflineID == "" {
		t.Fatalf("unexpected alert states after heartbeat recovery: resolved=%v sqliOpen=%v events=%+v", sawOfflineResolved, sawOriginalOpen, gotAfter.Events)
	}
	// If an operator manually reopens firstOfflineID (deleting its state entry) while node-1 is online,
	// subsequent routine online heartbeats (offline==false) MUST NOT re-close it.
	reopened.alertMu.Lock()
	delete(reopened.alertStates, firstOfflineID)
	if err := reopened.saveAlertStatesLocked(reopened.alertStates); err != nil {
		reopened.alertMu.Unlock()
		t.Fatal(err)
	}
	reopened.alertMu.Unlock()
	handler = reopened.Handler()
	request("POST", "/api/v1/heartbeat", cfg.Hub.WriteToken, hb, 204)
	for _, ev := range reopened.snapshot(now).Events {
		if ev.ID == firstOfflineID && ev.Status != AlertOpen {
			t.Fatalf("routine online heartbeat re-closed manually reopened NODE_OFFLINE alert: %+v", ev)
		}
	}
	// Another node's open NODE_OFFLINE and any synthetic P0 NODE_OFFLINE must NEVER be closed by node-1's recovery.
	reopened.mu.Lock()
	reopened.appendEvents([]model.Event{
		{At: later, Rule: "NODE_OFFLINE", Severity: model.P1, NodeID: "node-2", Message: "other node offline"},
		{At: later, Rule: "NODE_OFFLINE", Severity: model.P0, NodeID: "node-1", Message: "synthetic p0 offline"},
	})
	otherOfflineID := reopened.state.Events[len(reopened.state.Events)-2].ID
	p0OfflineID := reopened.state.Events[len(reopened.state.Events)-1].ID
	reopened.mu.Unlock()
	// If an operator explicitly marks a new NODE_OFFLINE as investigating, subsequent recovery heartbeat must preserve it.
	if events, err := reopened.offlineEvents(later.Add(time.Minute)); err != nil || len(events) != 1 {
		t.Fatalf("heartbeat did not clear persisted offline state: %v %v", events, err)
	}
	invID := reopened.snapshot(later.Add(time.Minute)).Events[0].ID
	reopened.alertMu.Lock()
	if reopened.alertStates == nil {
		reopened.alertStates = make(map[string]AlertResolution)
	}
	reopened.alertStates[invID] = AlertResolution{Status: AlertInvestigating, UpdatedBy: "admin", UpdatedAt: now}
	if err := reopened.saveAlertStatesLocked(reopened.alertStates); err != nil {
		reopened.alertMu.Unlock()
		t.Fatal(err)
	}
	reopened.alertMu.Unlock()
	handler = reopened.Handler()
	request("POST", "/api/v1/heartbeat", cfg.Hub.WriteToken, hb, 204)
	for _, ev := range reopened.snapshot(now).Events {
		if ev.ID == invID && ev.Status != AlertInvestigating {
			t.Fatalf("heartbeat overwrote operator-investigating NODE_OFFLINE alert: %+v", ev)
		}
		if ev.ID == otherOfflineID && ev.Status != AlertOpen {
			t.Fatalf("node-1 recovery closed node-2 NODE_OFFLINE alert: %+v", ev)
		}
		if ev.ID == p0OfflineID && ev.Status != AlertOpen {
			t.Fatalf("node-1 recovery closed P0 NODE_OFFLINE alert: %+v", ev)
		}
		// Even after a second outage+recovery cycle, the operator-reopened firstOfflineID from cycle 1 MUST remain open
		// (OfflineEventID pins recovery strictly to the current outage's alert ID, immune to clock skew).
		if ev.ID == firstOfflineID && ev.Status != AlertOpen {
			t.Fatalf("cycle-2 recovery re-closed cycle-1 reopened NODE_OFFLINE alert: %+v", ev)
		}
	}
}

func TestStartupGraceSuppressesOfflineUntilExpiry(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.StartupGrace = "3m"
	cfg.Hub.OfflineAfter = "1m"
	cfg.Hub.ReadToken, cfg.Hub.WriteToken = strings.Repeat("r", 32), strings.Repeat("w", 32)

	start := time.Now()
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Seed a stale node: its last heartbeat was 10 minutes ago, well past
	// offline_after, so without the grace window it would fire NODE_OFFLINE.
	stale := start.Add(-10 * time.Minute)
	h.mu.Lock()
	h.state.Nodes["node-1"] = Node{Heartbeat: model.Heartbeat{NodeID: "node-1"}, LastSeen: stale}
	h.mu.Unlock()

	// Inside the grace window (just after startup) no offline alert is emitted.
	if events, err := h.offlineEvents(start.Add(time.Second)); err != nil || len(events) != 0 {
		t.Fatalf("grace window must suppress NODE_OFFLINE, got %d events err=%v", len(events), err)
	}

	// After the grace window expires, a genuinely offline node fires normally.
	events, err := h.offlineEvents(start.Add(4 * time.Minute))
	if err != nil || len(events) != 1 || events[0].Rule != "NODE_OFFLINE" || events[0].NodeID != "node-1" {
		t.Fatalf("post-grace offline must fire NODE_OFFLINE, got %+v err=%v", events, err)
	}
}

func TestStartupGraceDisabledAllowsImmediateOffline(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.StartupGrace = "0"
	cfg.Hub.OfflineAfter = "1m"
	cfg.Hub.ReadToken, cfg.Hub.WriteToken = strings.Repeat("r", 32), strings.Repeat("w", 32)

	start := time.Now()
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.state.Nodes["node-1"] = Node{Heartbeat: model.Heartbeat{NodeID: "node-1"}, LastSeen: start.Add(-10 * time.Minute)}
	h.mu.Unlock()

	if events, err := h.offlineEvents(start.Add(time.Second)); err != nil || len(events) != 1 {
		t.Fatalf("disabled grace must fire immediately, got %d events err=%v", len(events), err)
	}
}

func TestUIServingAndCSP(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken, cfg.Hub.WriteToken = strings.Repeat("r", 32), strings.Repeat("w", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler := h.Handler()
	const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	for _, tc := range []struct{ path, mime, content string }{
		{"/", "text/html", `id="password-form"`},
		{"/", "text/html", `id="toggle-scan-noise" class="group-pill" aria-pressed="true"`},
		{"/app.js", "javascript", "/api/v1/session"},
		{"/style.css", "text/css", "prefers-color-scheme: dark"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", tc.path, nil))
			if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), tc.mime) || !strings.Contains(w.Body.String(), tc.content) {
				t.Fatalf("unexpected asset response: %d %v", w.Code, w.Header())
			}
			if tc.path == "/app.js" {
				for _, copy := range []string{
					`HUB_ALLOWLIST_INVALID:["白名单同步异常","Hub allowlist invalid"]`,
					"已暂停新增实际封禁",
					"has paused new live bans",
					`hideScanNoise: ["隐藏已拦常规噪音", "Hide blocked scan noise"]`,
					`e.updated_by==="system"`,
					`setAttribute("aria-pressed",String(hideScanNoise))`,
					"{0} routine blocked scans hidden",
					"All matching routine scans are hidden. Use the button above to show them.",
				} {
					if !strings.Contains(w.Body.String(), copy) {
						t.Errorf("missing embedded UI copy: %q", copy)
					}
				}
			}
			if w.Header().Get("Content-Security-Policy") != csp || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("unexpected asset security headers: %v", w.Header())
			}
		})
	}
}

func TestNodeTokensBindHeartbeatAndEvents(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken, cfg.Hub.WriteToken = strings.Repeat("r", 32), strings.Repeat("w", 32)
	token := strings.Repeat("a", 32)
	cfg.Hub.NodeTokens = map[string]string{"node-a": token, "node-b": strings.Repeat("b", 32)}
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler := h.Handler()
	for _, tc := range []struct {
		path     string
		makeBody func(string) any
	}{
		{"/api/v1/heartbeat", func(id string) any { return model.Heartbeat{NodeID: id} }},
		{"/api/v1/events", func(id string) any {
			return model.EventBatch{NodeID: id, Events: []model.Event{{At: time.Now(), Rule: "TEST", Severity: model.P2, NodeID: "ignored"}}}
		}},
	} {
		for _, claim := range []struct {
			id, token string
			want      int
		}{
			{"node-b", token, 403},
			{"node-a", cfg.Hub.WriteToken, 401},
			{"node-a", cfg.Hub.ReadToken, 401},
			{"node-a", token, 204},
		} {
			body, err := json.Marshal(tc.makeBody(claim.id))
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("POST", tc.path, strings.NewReader(string(body)))
			req.Header.Set("Authorization", "Bearer "+claim.token)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != claim.want {
				t.Fatalf("%s claiming %s: HTTP %d, want %d", tc.path, claim.id, w.Code, claim.want)
			}
		}
	}
	got := h.snapshot(time.Now())
	if len(got.Nodes) != 1 || got.Nodes[0].NodeID != "node-a" ||
		len(got.Events) != 1 || got.Events[0].NodeID != "node-a" {
		t.Fatalf("invalid events or heartbeats were accepted: %+v", got)
	}
}

func TestFaviconEndpointsReturnOK(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler := h.Handler()
	for _, path := range []string{"/favicon.svg", "/favicon.ico"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || w.Body.Len() == 0 {
			t.Fatalf("GET %s: status=%d len=%d", path, w.Code, w.Body.Len())
		}
	}
}
