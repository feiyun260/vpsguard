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
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func TestHubAutoArchivesBlockedScanNoise(t *testing.T) {
	for _, optOut := range []bool{false, true} {
		t.Run(fmt.Sprintf("opt-out=%t", optOut), func(t *testing.T) {
			delivered := make(chan []model.Event, 2)
			webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload struct{ Events []model.Event }
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					http.Error(w, "bad payload", http.StatusBadRequest)
					return
				}
				delivered <- payload.Events
				w.WriteHeader(http.StatusNoContent)
			}))
			defer webhook.Close()

			h, cookie, cfg := makeAdminHub(t, []string{webhook.URL + "/"})
			if optOut {
				if err := json.Unmarshal([]byte(`{"auto_archive_scan_noise":false}`), &h.cfg.Hub); err != nil {
					t.Fatal(err)
				}
			}
			h.channels = []config.Channel{{ID: "test-webhook", Type: "webhook", URL: webhook.URL + "/", Severities: []string{"P0", "P1", "P2"}}}
			h.aiCfg = AIConfig{AutoAnalyze: true, AutoSeverities: []string{"P0", "P1", "P2"}, Providers: []AIProvider{{Enabled: true}}}

			now := time.Now().UTC()
			var events []model.Event
			wantArchived := map[string]bool{}
			add := func(rule string, sev model.Severity, status int, archive bool) {
				ev := model.Event{At: now, Rule: rule, Severity: sev, Message: fmt.Sprintf("%s/%s/%d", rule, sev, status), TargetIP: "192.0.2.23"}
				if status >= 0 {
					ev.Evidence = &model.EventEvidence{Status: status}
				}
				wantArchived[ev.Message] = archive && !optOut
				events = append(events, ev)
			}
			for _, status := range []int{404, 403, -1} {
				add("SCAN_404", model.P1, status, true)
			}
			for _, status := range []int{404, 403, 400, 405, 444} {
				add("SENSITIVE_PROBE", model.P1, status, true)
			}
			for _, status := range []int{200, 206, 301, 302, 499, 500, 0, -1} {
				add("SENSITIVE_PROBE", model.P1, status, false)
			}
			add("SCAN_404", model.P1, 200, false)
			add("SCAN_404", model.P2, 404, true)
			for _, rule := range []string{"RCE", "SQLI", "WEBSHELL_DROP", "SCAN_404", "SENSITIVE_PROBE"} {
				add(rule, model.P0, 404, false)
			}
			for _, rule := range []string{"SSH_BRUTE", "ADMIN_BRUTE", "NODE_OFFLINE", "UNKNOWN_RULE"} {
				add(rule, model.P1, 404, false)
			}

			handler := h.Handler()
			call := func(method, path string, body []byte, want int) *httptest.ResponseRecorder {
				t.Helper()
				req := httptest.NewRequest(method, path, bytes.NewReader(body))
				if method == "POST" {
					req.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
				} else {
					req.AddCookie(cookie)
					req.Header.Set("X-VPSGuard-Action", "1")
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, req)
				if w.Code != want {
					t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, want, w.Body.String())
				}
				return w
			}
			post := func(batch []model.Event) {
				t.Helper()
				body, err := json.Marshal(model.EventBatch{NodeID: "node-1", Events: batch})
				if err != nil {
					t.Fatal(err)
				}
				call("POST", "/api/v1/events", body, http.StatusNoContent)
			}
			checkDispatch := func(batch []model.Event) {
				t.Helper()
				var want []string
				for _, ev := range batch {
					if !wantArchived[ev.Message] {
						want = append(want, ev.Message)
					}
				}
				var gotAI []string
				select {
				case triage := <-h.aiCh:
					for _, ev := range triage {
						gotAI = append(gotAI, ev.Message)
					}
				default:
				}
				if !slices.Equal(gotAI, want) {
					t.Errorf("auto-AI input = %v, want %v", gotAI, want)
				}
				select {
				case pending := <-h.notifyCh:
					h.dispatchNotifications(context.Background(), pending, now, func(err error) { t.Error(err) })
				default:
				}
				var gotDelivery []string
				select {
				case delivery := <-delivered:
					for _, ev := range delivery {
						gotDelivery = append(gotDelivery, ev.Message)
					}
				default:
				}
				if !slices.Equal(gotDelivery, want) {
					t.Errorf("notification payload = %v, want %v", gotDelivery, want)
				}
			}

			if !optOut {
				post(events[:1])
				checkDispatch(events[:1])
				select {
				case ip := <-h.ipGeoCh:
					if ip != events[0].TargetIP {
						t.Fatalf("unexpected GeoIP lookup: %s", ip)
					}
				default:
					t.Fatal("archived scan did not enqueue GeoIP lookup")
				}
				post(events[1:])
				checkDispatch(events[1:])
			} else {
				post(events)
				checkDispatch(events)
			}
			getOverview := func() map[string]OverviewEvent {
				t.Helper()
				var ov Overview
				if err := json.Unmarshal(call("GET", "/api/v1/overview", nil, http.StatusOK).Body.Bytes(), &ov); err != nil {
					t.Fatal(err)
				}
				if len(ov.Events) != len(events) {
					t.Fatalf("overview got %d events, want %d", len(ov.Events), len(events))
				}
				byMsg := make(map[string]OverviewEvent, len(ov.Events))
				for _, ev := range ov.Events {
					byMsg[ev.Message] = ev
				}
				return byMsg
			}
			checkOverview := func() {
				t.Helper()
				got := getOverview()
				for _, ev := range events {
					row := got[ev.Message]
					if row.ID == "" || !reflect.DeepEqual(row.Evidence, ev.Evidence) {
						t.Errorf("event ID or evidence lost: %+v", row)
					}
					if wantArchived[ev.Message] {
						if row.Status != AlertResolved || row.Resolution != "false_positive" || row.UpdatedBy != "system" || row.UpdatedAt == nil || row.Note != "Routine blocked scan noise auto-archived" {
							t.Errorf("%s: not auto-archived: %+v", ev.Message, row)
						}
					} else if row.Status != AlertOpen || row.Resolution != "" {
						t.Errorf("%s: expected open: %+v", ev.Message, row)
					}
				}
			}
			checkOverview()
			if optOut {
				return
			}
			securityLog, err := os.ReadFile(filepath.Join(cfg.StateDir, "security_events.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			for _, ev := range events {
				if ev.Severity == model.P0 && !strings.Contains(string(securityLog), ev.Message) {
					t.Errorf("P0 evidence missing from security log: %s", ev.Message)
				}
			}

			restarted, err := Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			handler = restarted.Handler()
			checkOverview()
			got := getOverview()
			call("PUT", "/api/v1/alerts/status", fmt.Appendf(nil, `{"event_ids":[%q],"status":"resolved","resolution":"false_positive","note":"Reviewed"}`, got[events[0].Message].ID), http.StatusOK)
			if row := getOverview()[events[0].Message]; row.Resolution != "false_positive" || row.Note != "Reviewed" {
				t.Errorf("editing the note lost the resolution: %+v", row)
			}
			p0 := got["SCAN_404/P0/404"].ID
			call("PUT", "/api/v1/alerts/status", fmt.Appendf(nil, `{"event_ids":[%q],"status":"resolved","resolution":"auto_archived"}`, p0), http.StatusBadRequest)
			for i, status := range []AlertStatus{AlertOpen, AlertInvestigating} {
				message := events[i].Message
				call("PUT", "/api/v1/alerts/status", fmt.Appendf(nil, `{"event_ids":[%q],"status":%q}`, got[message].ID, status), http.StatusOK)
				if ev := getOverview()[message]; ev.Status != status || ev.Resolution != "" {
					t.Errorf("manual transition to %s failed: %+v", status, ev)
				}
			}
		})
	}
}

func TestAutoArchiveNoiseEventsPreservesExistingState(t *testing.T) {
	h, _, _ := makeAdminHub(t, nil)
	now := time.Now()
	manual := AlertResolution{Status: AlertInvestigating, UpdatedBy: "admin", UpdatedAt: now}
	const manualID = "ev-existing"
	h.alertStates[manualID] = manual
	archived := h.autoArchiveNoiseEvents([]model.Event{
		{ID: manualID, Rule: "SCAN_404", Severity: model.P1},
		{ID: "!invalid", Rule: "SCAN_404", Severity: model.P1},
		{ID: "ev-new", Rule: "SCAN_404", Severity: model.P1},
	}, now)
	if len(archived) != 1 || !archived["ev-new"] {
		t.Errorf("only the newly persisted event should skip dispatch: %v", archived)
	}
	if len(h.alertStates) != 2 || h.alertStates[manualID] != manual || h.alertStates["ev-new"].Status != AlertResolved {
		t.Fatalf("expected only the new valid event to be archived: %+v", h.alertStates)
	}
}

func TestAutoArchiveNoiseEventsDoesNotCommitOnSaveFailure(t *testing.T) {
	h, _, cfg := makeAdminHub(t, nil)
	if err := os.Mkdir(filepath.Join(cfg.StateDir, "alert_states.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if archived := h.autoArchiveNoiseEvents([]model.Event{{ID: "ev-new", Rule: "SCAN_404", Severity: model.P1}}, time.Now()); len(archived) != 0 {
		t.Errorf("failed save must not suppress dispatch: %v", archived)
	}
	if len(h.alertStates) != 0 {
		t.Fatalf("failed save changed alert states: %+v", h.alertStates)
	}
}

func TestHubScanArchiveFailureKeepsDispatch(t *testing.T) {
	h, _, cfg := makeAdminHub(t, nil)
	h.aiCfg = AIConfig{AutoAnalyze: true, AutoSeverities: []string{"P1"}, Providers: []AIProvider{{Enabled: true}}}
	if err := os.Mkdir(filepath.Join(cfg.StateDir, "alert_states.json"), 0700); err != nil {
		t.Fatal(err)
	}
	ev := model.Event{Rule: "SCAN_404", Severity: model.P1, At: time.Now()}
	body, err := json.Marshal(model.EventBatch{NodeID: "node-1", Events: []model.Event{ev}})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/api/v1/events", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	w := httptest.NewRecorder()
	h.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("ingestion returned %d: %s", w.Code, w.Body.String())
	}
	ov := h.snapshot(time.Now())
	if len(ov.Events) != 1 || ov.Events[0].Status != AlertOpen {
		t.Fatalf("scan with failed archive must stay open: %+v", ov.Events)
	}
	for name, queue := range map[string]chan []model.Event{"notify": h.notifyCh, "auto-AI": h.aiCh} {
		select {
		case events := <-queue:
			if len(events) != 1 || events[0].ID != ov.Events[0].ID {
				t.Errorf("%s got wrong event: %+v", name, events)
			}
		default:
			t.Errorf("scan with failed archive was dropped by %s", name)
		}
	}
}

func TestEventIDSeparatesHTTPEvidence(t *testing.T) {
	original := model.Event{
		At: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), NodeID: "node-1", Rule: "SENSITIVE_PROBE", Severity: model.P1,
		TargetIP: "192.0.2.23", Message: "Sensitive path probe",
	}
	legacySignature := strings.Join([]string{"2026-01-02T03:04:05Z", "node-1", "SENSITIVE_PROBE", "P1", "192.0.2.23", "Sensitive path probe"}, "\x00")
	if got := eventSignature(original); got != legacySignature {
		t.Fatalf("legacy signature changed: %q", got)
	}
	seen := map[string]bool{}
	baseline := model.EventEvidence{Method: "GET", Path: "/demo", Status: 404, Bytes: 10, Action: "dry_run"}
	for _, evidence := range []*model.EventEvidence{
		nil, &baseline,
		{Method: "HEAD", Path: "/demo", Status: 404, Bytes: 10, Action: "dry_run"},
		{Method: "GET", Path: "/demo-2", Status: 404, Bytes: 10, Action: "dry_run"},
		{Method: "GET", Path: "/demo", Status: 200, Bytes: 10, Action: "dry_run"},
		{Method: "GET", Path: "/demo", Status: 404, Bytes: 11, Action: "dry_run"},
		{Method: "GET", Path: "/demo", Status: 404, Bytes: 10, Action: "alert_only"},
	} {
		batch := []model.Event{original}
		batch[0].Evidence = evidence
		// Derive each ID independently, as when the previous event has aged out of history.
		ensureEventIDs(batch)
		if seen[batch[0].ID] {
			t.Errorf("ID %s reused with evidence %+v", batch[0].ID, evidence)
		}
		seen[batch[0].ID] = true
	}
}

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
