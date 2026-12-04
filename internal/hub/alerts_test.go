package hub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func TestAlertStatusLifecycleP0GuardFilterAndPersistence(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, "testpass")}}

	// Pre-seed hub.json with legacy events lacking IDs to verify backwards compatibility.
	now := time.Now().UTC().Truncate(time.Second)
	legacy := data{
		Nodes: map[string]Node{
			"node-1": {Heartbeat: model.Heartbeat{NodeID: "node-1", Alias: "API Gateway"}, LastSeen: now, Online: true},
		},
		Events: []model.Event{
			{At: now.Add(-3 * time.Minute), NodeID: "node-1", Rule: "SQLI", Severity: model.P0, TargetIP: "198.51.100.10", Message: "SQLi probe"},
			{At: now.Add(-2 * time.Minute), NodeID: "node-1", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.10", Message: "High 404 scan"},
			{At: now.Add(-1 * time.Minute), NodeID: "node-1", Rule: "WEBSHELL_DROP", Severity: model.P2, Message: "Routine deploy change"},
		},
	}
	rawLegacy, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.StateDir, "hub.json"), rawLegacy, 0600); err != nil {
		t.Fatal(err)
	}

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Seed permanent security_events.jsonl to confirm alert resolution never deletes forensic logs.
	h.appendSecurityEvent(legacy.Events[0])
	handler := h.Handler()

	// Read-only token cannot mutate alert status.
	roReq := httptest.NewRequest("PUT", "/api/v1/alerts/status", strings.NewReader(`{"filter":{"severities":["P2"]},"status":"resolved"}`))
	roReq.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
	roReq.Header.Set("X-VPSGuard-Action", "1")
	roW := httptest.NewRecorder()
	handler.ServeHTTP(roW, roReq)
	if roW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read token, got %d", roW.Code)
	}

	// Sign in as admin.
	loginReq := httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(`{"username":"admin","password":"testpass"}`))
	loginW := httptest.NewRecorder()
	handler.ServeHTTP(loginW, loginReq)
	if loginW.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginW.Code)
	}
	var cookie *http.Cookie
	for _, c := range loginW.Result().Cookies() {
		if c.Name == "vpsguard_session" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing session cookie")
	}

	adminCall := func(method, path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.AddCookie(cookie)
		if method != "GET" {
			req.Header.Set("X-VPSGuard-Action", "1")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w
	}

	// Overview assigns deterministic IDs and default "open" status to legacy events.
	ovW := adminCall("GET", "/api/v1/overview", "", http.StatusOK)
	var ov Overview
	if err := json.Unmarshal(ovW.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	if len(ov.Events) != 3 {
		t.Fatalf("expected 3 events, got %d", len(ov.Events))
	}
	var p0ID, p1ID, p2ID string
	for _, ev := range ov.Events {
		if ev.ID == "" || ev.Status != AlertOpen {
			t.Fatalf("expected deterministic ID and open status, got %+v", ev)
		}
		switch ev.Severity {
		case model.P0:
			p0ID = ev.ID
		case model.P1:
			p1ID = ev.ID
		case model.P2:
			p2ID = ev.ID
		}
	}

	// P0 cannot be resolved via filter or without resolution/note.
	adminCall("PUT", "/api/v1/alerts/status", `{"filter":{"severities":["P0"]},"status":"resolved","resolution":"blocked_ip"}`, http.StatusBadRequest)
	adminCall("PUT", "/api/v1/alerts/status", `{"event_ids":["`+p0ID+`"],"status":"resolved"}`, http.StatusBadRequest)

	// Filter batch resolve for target IP resolves P1 and skips P0 safely.
	w := adminCall("PUT", "/api/v1/alerts/status", `{"filter":{"target_ip":"198.51.100.10"},"status":"resolved","resolution":"blocked_ip"}`, http.StatusOK)
	var res map[string]int
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || res["updated"] != 1 || res["skipped_p0"] != 1 {
		t.Fatalf("unexpected filter resolve response: %s %v", w.Body.String(), err)
	}

	// One-click confirm all P2 via filter.
	w = adminCall("PUT", "/api/v1/alerts/status", `{"filter":{"severities":["P2"]},"status":"resolved","resolution":"normal_deploy"}`, http.StatusOK)
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || res["updated"] != 1 {
		t.Fatalf("unexpected P2 confirm response: %s", w.Body.String())
	}

	// Move P0 to investigating (no note required), then resolve with resolution + note.
	adminCall("PUT", "/api/v1/alerts/status", `{"event_ids":["`+p0ID+`"],"status":"investigating"}`, http.StatusOK)
	adminCall("PUT", "/api/v1/alerts/status", `{"event_ids":["`+p0ID+`"],"status":"resolved","resolution":"blocked_ip","note":"Blocked at edge firewall"}`, http.StatusOK)

	// Reopen P1 back to open and confirm status resets.
	adminCall("PUT", "/api/v1/alerts/status", `{"event_ids":["`+p1ID+`"],"status":"open"}`, http.StatusOK)

	// Reopen Hub and verify deterministic IDs still map to persisted statuses across restart.
	reopened, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ov2 := reopened.snapshot(now)
	statusByID := map[string]OverviewEvent{}
	for _, ev := range ov2.Events {
		statusByID[ev.ID] = ev
	}
	if statusByID[p0ID].Status != AlertResolved || statusByID[p0ID].Resolution != "blocked_ip" || statusByID[p0ID].Note != "Blocked at edge firewall" || statusByID[p0ID].UpdatedBy != "admin" {
		t.Fatalf("P0 state did not persist: %+v", statusByID[p0ID])
	}
	if statusByID[p1ID].Status != AlertOpen {
		t.Fatalf("P1 reopen did not persist: %+v", statusByID[p1ID])
	}
	if statusByID[p2ID].Status != AlertResolved || statusByID[p2ID].Resolution != "normal_deploy" {
		t.Fatalf("P2 state did not persist: %+v", statusByID[p2ID])
	}

	// Permanent forensic security_events.jsonl must remain intact.
	secBytes, err := os.ReadFile(filepath.Join(cfg.StateDir, "security_events.jsonl"))
	if err != nil || !strings.Contains(string(secBytes), "SQLi probe") {
		t.Fatalf("security_events.jsonl altered or missing: %v", err)
	}

	// P0 status change must be recorded in security audit log.
	secAudit := readAudit(reopened.auditPath("security"))
	foundSecAudit := false
	for _, row := range secAudit {
		if row.Action == "ALERT_STATUS_UPDATED" && strings.Contains(row.Detail, "P0:1") {
			foundSecAudit = true
			break
		}
	}
	if !foundSecAudit {
		t.Fatalf("missing security audit for P0 resolution: %+v", secAudit)
	}
}
