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
			h.cfg.Hub.IPGeoEnabled = true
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
						if row.Status != AlertResolved || row.Resolution != "blocked_scan" || row.UpdatedBy != "system" || row.UpdatedAt == nil || row.Note != "Routine blocked scan noise auto-archived" {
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
			restarted, err = Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			handler = restarted.Handler()
			if row := getOverview()[events[0].Message]; row.Resolution != "false_positive" || row.Note != "Reviewed" {
				t.Errorf("restarting lost the false-positive disposition: %+v", row)
			}
			call("PUT", "/api/v1/alerts/status", fmt.Appendf(nil, `{"event_ids":[%q],"status":"resolved","resolution":"blocked_scan"}`, got[events[0].Message].ID), http.StatusOK)
			if row := getOverview()[events[0].Message]; row.Resolution != "blocked_scan" {
				t.Errorf("manual blocked scan disposition was not saved: %+v", row)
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

func TestScanNoiseDispositionWithLiveBan(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name     string
		rule     string
		evidence model.EventEvidence
		note     string
	}{
		{"scan", "SCAN_404", model.EventEvidence{Status: 404}, "Routine blocked scan noise auto-archived"},
		{"sensitive", "SENSITIVE_PROBE", model.EventEvidence{Status: 403}, "Routine blocked scan noise auto-archived"},
		{"fallback", "SENSITIVE_PROBE", model.EventEvidence{Status: 200, Bytes: 96, UniformFallback: true}, "Uniform fallback stub response across sensitive probes auto-archived"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := model.Event{At: now, Rule: tc.rule, Severity: model.P1, TargetIP: "198.51.100.10", Evidence: &tc.evidence}
			pol := TriagePolicy{AutoArchiveScanNoise: true}
			want := autoDisposeMatch{resolution: "blocked_scan", note: tc.note, suppressNotify: true}
			if got, ok := evaluateAutoDisposition(ev, pol, false, now); !ok || got != want {
				t.Fatalf("unbanned scan: got %+v (%t), want %+v", got, ok, want)
			}
			ev.Ban = &model.Ban{IP: ev.TargetIP, Rule: ev.Rule, Backend: "firewalld", ExpiresAt: now.Add(time.Hour)}
			ev.Evidence.Action = "banned"
			want.resolution = "blocked_ip"
			want.note += " (source IP live-banned at event time)"
			if got, ok := evaluateAutoDisposition(ev, pol, false, now); !ok || got != want {
				t.Fatalf("live-banned scan: got %+v (%t), want %+v", got, ok, want)
			}
		})
	}
}

func TestScanArchiveSweepUsesBanAtEventTime(t *testing.T) {
	h, cookie, _ := makeAdminHub(t, nil)
	putPolicy := func(payload string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/triage", strings.NewReader(payload))
		req.AddCookie(cookie)
		req.Header.Set("X-VPSGuard-Action", "1")
		w := httptest.NewRecorder()
		h.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("PUT triage: %d %s", w.Code, w.Body)
		}
	}
	putPolicy(`{"auto_archive_scan_noise":false}`)

	now := time.Now().UTC()
	ev := model.Event{
		At: now.Add(-2 * time.Hour), Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.10",
		Evidence: &model.EventEvidence{Status: 403, Action: "banned"},
	}
	ev.Ban = &model.Ban{IP: ev.TargetIP, Rule: ev.Rule, Backend: "firewalld", CreatedAt: ev.At, ExpiresAt: now.Add(-time.Hour)}
	postP0Events(t, h, "node-1", ev)
	if got := h.snapshot(now).Events[0]; got.Status != AlertOpen {
		t.Fatalf("scan archived before policy was enabled: %+v", got)
	}

	putPolicy(`{"auto_archive_scan_noise":true}`)
	if got := h.snapshot(now).Events[0]; got.Status != AlertResolved || got.Resolution != "blocked_ip" ||
		!strings.HasSuffix(got.Note, "(source IP live-banned at event time)") {
		t.Fatalf("sweep did not use the ban at event time: %+v", got)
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
	adminPass := syntheticTestCredential(15)
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, adminPass)}}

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
	loginReq := httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(testRequestJSON(t, testLoginPayload{Username: "admin", Credential: adminPass})))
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

func TestAutoDispositionEngineAndTriageSettingsAPI(t *testing.T) {
	adminPass := syntheticTestCredential(15)
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, adminPass)}}

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler := h.Handler()

	// Reject spoofed deploy_verified evidence or impossible uniform_fallback evidence.
	now := time.Now().UTC().Truncate(time.Second)
	for _, badEv := range []*model.EventEvidence{
		{DeployVerified: true, FileOwner: "www", GitCommit: "40395d26"},
		{DeployVerified: true, FileOwner: "root", GitCommit: ""},
		{DeployVerified: true, FileOwner: "root", GitCommit: "not-hex!"},
		{UniformFallback: true, Status: 404, Bytes: 96},
		{UniformFallback: true, Status: 200, Bytes: 0},
	} {
		raw, _ := json.Marshal(model.EventBatch{
			NodeID: "node-1",
			Events: []model.Event{{At: now, Rule: "WEBSHELL_DROP", Severity: model.P2, Message: "spoof", Evidence: badEv}},
		})
		req := httptest.NewRequest("POST", "/api/v1/events", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("spoofed evidence %+v was not rejected: %d", badEv, w.Code)
		}
	}

	// Post a mixed batch covering all deterministic auto-disposition rules.
	liveBan := &model.Ban{IP: "198.51.100.70", Rule: "SSH_BRUTE", Backend: "firewalld", DryRun: false, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	dryBan := &model.Ban{IP: "198.51.100.71", Rule: "SSH_BRUTE", Backend: "noop", DryRun: true, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	p0Ban := &model.Ban{IP: "198.51.100.72", Rule: "SQLI", Backend: "firewalld", DryRun: false, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	sensBan := &model.Ban{IP: "198.51.100.74", Rule: "SENSITIVE_PROBE", Backend: "firewalld", DryRun: false, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	badIPBan := &model.Ban{IP: "198.51.100.99", Rule: "SSH_BRUTE", Backend: "firewalld", DryRun: false, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	batch := model.EventBatch{
		NodeID: "node-1",
		Events: []model.Event{
			{At: now.Add(-9 * time.Second), Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.60", Message: "410 blocked", Evidence: &model.EventEvidence{Method: "GET", Path: "/.env.preview", Status: 410, Bytes: 538}},
			{At: now.Add(-8 * time.Second), Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.61", Message: "stub fallback", Evidence: &model.EventEvidence{Method: "GET", Path: "/.env.development", Status: 200, Bytes: 96, UniformFallback: true}},
			{At: now.Add(-7 * time.Second), Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.74", Message: "unblocked env banned later", Ban: sensBan, Evidence: &model.EventEvidence{Method: "GET", Path: "/.env", Status: 200, Bytes: 512, Action: "banned"}},
			{At: now.Add(-6 * time.Second), Rule: "SSH_BRUTE", Severity: model.P1, TargetIP: "198.51.100.75", Message: "mismatched ban ip", Ban: badIPBan, Evidence: &model.EventEvidence{Action: "banned"}},
			{At: now.Add(-5 * time.Second), Rule: "WEBSHELL_DROP", Severity: model.P2, Message: "clean p2 deploy", Evidence: &model.EventEvidence{FileOwner: "root", DeployVerified: true, GitCommit: "40395d26"}},
			{At: now.Add(-4 * time.Second), Rule: "WEBSHELL_DROP", Severity: model.P2, Message: "dirty p2 script", Evidence: &model.EventEvidence{FileOwner: "www", DeployVerified: false}},
			{At: now.Add(-3 * time.Second), Rule: "MANUAL_BAN", Severity: model.P2, TargetIP: "198.51.100.62", Message: "manual ban"},
			{At: now.Add(-2 * time.Second), Rule: "SSH_BRUTE", Severity: model.P1, TargetIP: "198.51.100.70", Message: "live banned ssh", Ban: liveBan, Evidence: &model.EventEvidence{Action: "banned"}},
			{At: now.Add(-1 * time.Second), Rule: "SSH_BRUTE", Severity: model.P1, TargetIP: "198.51.100.71", Message: "dryrun ssh", Ban: dryBan, Evidence: &model.EventEvidence{Action: "dry_run"}},
			{At: now, Rule: "WEBSHELL_DROP", Severity: model.P0, Message: "clean p0 deploy", Evidence: &model.EventEvidence{FileOwner: "root", DeployVerified: true, GitCommit: "40395d26"}},
			{At: now.Add(time.Second), Rule: "WEBSHELL_DROP", Severity: model.P0, Message: "clean p0 deploy 2", Evidence: &model.EventEvidence{FileOwner: "root", DeployVerified: true, GitCommit: "40395d26"}},
			{At: now.Add(2 * time.Second), Rule: "SQLI", Severity: model.P0, TargetIP: "198.51.100.72", Message: "live banned sqli", Ban: p0Ban, Evidence: &model.EventEvidence{Method: "GET", Path: "/report", Status: 200, Action: "banned"}},
		},
	}
	rawBatch, _ := json.Marshal(batch)
	evReq := httptest.NewRequest("POST", "/api/v1/events", bytes.NewReader(rawBatch))
	evReq.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	evW := httptest.NewRecorder()
	handler.ServeHTTP(evW, evReq)
	if evW.Code != http.StatusNoContent {
		t.Fatalf("POST /api/v1/events failed: %d %s", evW.Code, evW.Body.String())
	}

	// Verify default policy outcomes: 5 auto-resolved, 7 still open (including unblocked SENSITIVE_PROBE banned later & mismatched ban IP).
	ov := h.snapshot(now.Add(3 * time.Second))
	byMsg := map[string]OverviewEvent{}
	for _, ev := range ov.Events {
		byMsg[ev.Message] = ev
	}
	for msg, wantRes := range map[string]string{
		"410 blocked":     "blocked_scan",
		"stub fallback":   "blocked_scan",
		"clean p2 deploy": "normal_deploy",
		"manual ban":      "blocked_ip",
		"live banned ssh": "blocked_ip",
	} {
		got := byMsg[msg]
		if got.Status != AlertResolved || got.Resolution != wantRes || got.UpdatedBy != "system" {
			t.Fatalf("event %q expected auto-resolved/%s, got %+v", msg, wantRes, got)
		}
	}
	for _, openMsg := range []string{"unblocked env banned later", "mismatched ban ip", "dirty p2 script", "dryrun ssh", "clean p0 deploy", "clean p0 deploy 2", "live banned sqli"} {
		if byMsg[openMsg].Status != AlertOpen {
			t.Fatalf("event %q should remain open under default policy, got %+v", openMsg, byMsg[openMsg])
		}
	}

	// Read-only token must be forbidden from PUT /api/v1/settings/triage (both WITH and WITHOUT UIUsers).
	roPut := httptest.NewRequest("PUT", "/api/v1/settings/triage", strings.NewReader(`{"auto_archive_verified_deploy_p0":true}`))
	roPut.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
	roPut.Header.Set("X-VPSGuard-Action", "1")
	roW := httptest.NewRecorder()
	handler.ServeHTTP(roW, roPut)
	if roW.Code != http.StatusForbidden {
		t.Fatalf("read token PUT triage expected 403, got %d", roW.Code)
	}
	cfgNoUsers := config.Defaults()
	cfgNoUsers.StateDir = t.TempDir()
	cfgNoUsers.Hub.WriteToken = strings.Repeat("w", 32)
	cfgNoUsers.Hub.ReadToken = strings.Repeat("r", 32)
	hNoUsers, err := Open(cfgNoUsers)
	if err != nil {
		t.Fatal(err)
	}
	roNoUsers := httptest.NewRequest("PUT", "/api/v1/settings/triage", strings.NewReader(`{"auto_archive_verified_deploy_p0":true}`))
	roNoUsers.Header.Set("Authorization", "Bearer "+cfgNoUsers.Hub.ReadToken)
	roNoUsers.Header.Set("X-VPSGuard-Action", "1")
	roNoUsersW := httptest.NewRecorder()
	hNoUsers.Handler().ServeHTTP(roNoUsersW, roNoUsers)
	if roNoUsersW.Code != http.StatusForbidden {
		t.Fatalf("read token PUT triage without UIUsers expected 403, got %d", roNoUsersW.Code)
	}

	// Sign in as admin and enable opt-in P0 toggles ->
	// MUST retroactively close BOTH distinct verified-deploy P0s (both logged to security_events.jsonl!),
	// while keeping live-banned P0 SQLI OPEN until a P0 notification actually delivers!
	loginReq := httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(testRequestJSON(t, testLoginPayload{Username: "admin", Credential: adminPass})))
	loginW := httptest.NewRecorder()
	handler.ServeHTTP(loginW, loginReq)
	var cookie *http.Cookie
	for _, c := range loginW.Result().Cookies() {
		if c.Name == "vpsguard_session" {
			cookie = c
		}
	}
	putReq := httptest.NewRequest("PUT", "/api/v1/settings/triage", strings.NewReader(`{"auto_archive_scan_noise":true,"auto_archive_verified_deploy":true,"auto_archive_banned":true,"auto_archive_verified_deploy_p0":true,"auto_resolve_banned_p0":true}`))
	putReq.AddCookie(cookie)
	putReq.Header.Set("X-VPSGuard-Action", "1")
	putW := httptest.NewRecorder()
	handler.ServeHTTP(putW, putReq)
	if putW.Code != http.StatusOK {
		t.Fatalf("PUT triage failed: %d %s", putW.Code, putW.Body.String())
	}
	var putResp struct {
		Policy     TriagePolicy `json:"policy"`
		AutoClosed int          `json:"auto_closed"`
	}
	if err := json.Unmarshal(putW.Body.Bytes(), &putResp); err != nil || putResp.AutoClosed != 2 || !putResp.Policy.AutoArchiveVerifiedDeployP0 || !putResp.Policy.AutoResolveBannedP0 {
		t.Fatalf("unexpected PUT triage response (want 2 verified-deploy P0s closed, live-banned P0 still open): %s", putW.Body.String())
	}

	// Live-banned P0 SQLI MUST STILL BE OPEN before confirmed P0 notification delivery.
	sqliEv := byMsg["live banned sqli"].Event
	if h.snapshot(now.Add(4 * time.Second)).Events[0].ID == "" {
		t.Fatal("missing overview events")
	}
	for _, ev := range h.snapshot(now.Add(4 * time.Second)).Events {
		if ev.ID == sqliEv.ID && ev.Status != AlertOpen {
			t.Fatalf("live-banned P0 must stay open before notification delivery, got %+v", ev)
		}
	}

	// Notification failure MUST keep live-banned P0 open; confirmed delivery closes it as blocked_ip.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer failSrv.Close()
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer okSrv.Close()
	h.cfg.Hub.AllowLocalNotifyURLs = []string{failSrv.URL, okSrv.URL}

	// 1) Failing channel -> P0 MUST remain open.
	h.notifyMu.Lock()
	h.channels = []config.Channel{{ID: "ch-fail", Name: "fail", Type: "webhook", Format: "generic", URL: failSrv.URL, Severities: []string{"P0"}}}
	h.notifyMu.Unlock()
	h.dispatchNotifications(context.Background(), []model.Event{sqliEv}, now.Add(5*time.Second), nil)
	for _, ev := range h.snapshot(now.Add(6 * time.Second)).Events {
		if ev.ID == sqliEv.ID && ev.Status != AlertOpen {
			t.Fatalf("failed P0 notification must keep live-banned P0 open, got %+v", ev)
		}
	}

	// 2) Succeeding channel -> P0 closes AFTER delivery succeeds!
	h.notifyMu.Lock()
	h.channels = []config.Channel{{ID: "ch-ok", Name: "ok", Type: "webhook", Format: "generic", URL: okSrv.URL, Severities: []string{"P0"}}}
	h.notifyMu.Unlock()
	h.dispatchNotifications(context.Background(), []model.Event{sqliEv}, now.Add(7*time.Second), nil)
	foundResolvedSQLI := false
	for _, ev := range h.snapshot(now.Add(8 * time.Second)).Events {
		if ev.ID == sqliEv.ID {
			if ev.Status != AlertResolved || ev.Resolution != "blocked_ip" {
				t.Fatalf("delivered live-banned P0 expected resolved/blocked_ip, got %+v", ev)
			}
			foundResolvedSQLI = true
		}
	}
	if !foundResolvedSQLI {
		t.Fatal("live-banned P0 missing from overview")
	}

	// Prerequisite check: P0 NOT logged in security_events.jsonl MUST NEVER auto-close.
	unloggedP0 := model.Event{ID: "ev-unlogged999", At: now.Add(9 * time.Second), Rule: "WEBSHELL_DROP", Severity: model.P0, Message: "unlogged p0", Evidence: &model.EventEvidence{FileOwner: "root", DeployVerified: true, GitCommit: "40395d26"}}
	archived, suppressed := h.autoDisposeEvents([]model.Event{unloggedP0}, now.Add(10*time.Second), false)
	if archived[unloggedP0.ID] || suppressed[unloggedP0.ID] {
		t.Fatalf("P0 without confirmed security_events.jsonl record must NEVER auto-close: archived=%v suppressed=%v", archived, suppressed)
	}

	// Verify ALL closed P0 IDs are recorded in permanent security audit & security_events.jsonl is intact.
	secAudit := readAudit(h.auditPath("security"))
	hasPolicyAudit := false
	auditText := ""
	for _, row := range secAudit {
		if row.Action == "TRIAGE_POLICY_UPDATED" {
			hasPolicyAudit = true
		}
		if row.Action == "AUTO_TRIAGE_P0_CLOSED" {
			auditText += " " + row.Detail
		}
	}
	if !hasPolicyAudit || !strings.Contains(auditText, byMsg["clean p0 deploy"].ID) || !strings.Contains(auditText, byMsg["clean p0 deploy 2"].ID) || !strings.Contains(auditText, sqliEv.ID) {
		t.Fatalf("missing complete P0 closure audit records (policy=%v auditText=%q)", hasPolicyAudit, auditText)
	}
	secEvBytes, err := os.ReadFile(filepath.Join(cfg.StateDir, "security_events.jsonl"))
	if err != nil || !strings.Contains(string(secEvBytes), "clean p0 deploy") || !strings.Contains(string(secEvBytes), "clean p0 deploy 2") || !strings.Contains(string(secEvBytes), "live banned sqli") {
		t.Fatalf("security_events.jsonl missing P0 forensic records: %v", err)
	}
}

func TestScan503RequiresLiveBan(t *testing.T) {
	now := time.Now()
	for _, rule := range []string{"SENSITIVE_PROBE", "SCAN_404"} {
		for _, tc := range []struct {
			name, action string
			status       int
			severity     model.Severity
			dryRun, want bool
		}{
			{"real ban", "banned", 503, model.P1, false, true},
			{"alert only", "alert_only", 503, model.P1, false, false},
			{"dry run", "banned", 503, model.P1, true, false},
			{"passed", "banned", 200, model.P1, false, false},
			{"server error", "banned", 500, model.P1, false, false},
			{"P0", "banned", 503, model.P0, false, false},
		} {
			t.Run(rule+"/"+tc.name, func(t *testing.T) {
				ev := model.Event{
					At: now, Rule: rule, Severity: tc.severity, TargetIP: "198.51.100.10",
					Evidence: &model.EventEvidence{Status: tc.status, Action: tc.action},
					Ban:      &model.Ban{IP: "198.51.100.10", Rule: rule, Backend: "iptables", CreatedAt: now, ExpiresAt: now.Add(time.Hour), DryRun: tc.dryRun},
				}
				got, ok := evaluateAutoDisposition(ev, TriagePolicy{AutoArchiveScanNoise: true, AutoArchiveBanned: rule == "SENSITIVE_PROBE"}, false, now)
				if ok != tc.want || ok && (got.resolution != "blocked_ip" || !got.suppressNotify || !strings.Contains(got.note, "503")) {
					t.Fatalf("unexpected scan disposition: %+v (%t)", got, ok)
				}
			})
		}
	}
}

func TestScan503RejectsInvalidCurrentBan(t *testing.T) {
	now := time.Now().UTC()
	for _, rule := range []string{"SCAN_404", "SENSITIVE_PROBE"} {
		for name, mutate := range map[string]func(*model.Ban){
			"expired at hub": func(ban *model.Ban) { ban.ExpiresAt = now },
			"wrong rule":     func(ban *model.Ban) { ban.Rule = "MANUAL_BAN" },
			"noop":           func(ban *model.Ban) { ban.Backend = "noop" },
			"zero creation":  func(ban *model.Ban) { ban.CreatedAt = time.Time{} },
		} {
			t.Run(rule+"/"+name, func(t *testing.T) {
				at := now.Add(-time.Minute)
				ev := model.Event{At: at, Rule: rule, Severity: model.P1, TargetIP: "198.51.100.10",
					Evidence: &model.EventEvidence{Status: 503, Action: "banned"},
					Ban:      &model.Ban{IP: "198.51.100.10", Rule: rule, Backend: "iptables", CreatedAt: at, ExpiresAt: now.Add(time.Hour)}}
				mutate(ev.Ban)
				pol := TriagePolicy{AutoArchiveScanNoise: true, AutoArchiveBanned: true}
				if got, ok := evaluateAutoDisposition(ev, pol, false, now); ok {
					t.Fatalf("invalid 503 ban led to disposition: %+v", got)
				}
			})
		}
	}
}

func TestScan503RechecksBanAfterWaitingForAlertLock(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	ev := swarmEvent(now, "SCAN_404", "198.51.100.10", "/fixtures/scan")
	ev.NodeID, ev.ID, ev.Severity = "node-a", "ev-scan-503-ttl", model.P1
	ev.Evidence.Status, ev.Evidence.Action = 503, "banned"
	ev.Ban = &model.Ban{
		IP: ev.TargetIP, Rule: ev.Rule, Backend: "iptables",
		CreatedAt: now, ExpiresAt: now.Add(25 * time.Millisecond),
	}
	postP0Heartbeat(t, h, ev.NodeID, *ev.Ban)

	h.alertMu.Lock()
	done := make(chan bool, 1)
	go func() {
		archived, suppressed := h.autoDisposeEvents([]model.Event{ev}, now, false)
		done <- archived[ev.ID] || suppressed[ev.ID]
	}()
	// Release only after expiry. The initial check always receives the pre-expiry time.
	for time.Now().Before(ev.Ban.ExpiresAt) {
		time.Sleep(time.Until(ev.Ban.ExpiresAt))
	}
	h.alertMu.Unlock()
	if <-done {
		t.Fatal("503 archived or suppressed after the ban expired")
	}
}

func TestScan503UsesCurrentBanForNotification(t *testing.T) {
	for _, tc := range []struct {
		name, rule                                                    string
		bannedOnly, unban, missingEvidence, unknownMode, wantArchived bool
	}{
		{name: "active scan ban", rule: "SCAN_404", wantArchived: true},
		{name: "active sensitive probe ban", rule: "SENSITIVE_PROBE", wantArchived: true},
		{name: "applied unban", rule: "SCAN_404", unban: true},
		{name: "applied unban with banned-only policy", rule: "SCAN_404", bannedOnly: true, unban: true},
		{name: "scan archive off for SCAN_404", rule: "SCAN_404", bannedOnly: true},
		{name: "scan archive off for SENSITIVE_PROBE", rule: "SENSITIVE_PROBE", bannedOnly: true},
		{name: "unknown dry-run mode", rule: "SENSITIVE_PROBE", unknownMode: true},
		{name: "missing event evidence", rule: "SENSITIVE_PROBE", missingEvidence: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSwarmHub(t, func(cfg *config.Config) {
				archiveNoise := !tc.bannedOnly
				cfg.Hub.AutoArchiveScanNoise = &archiveNoise
			})
			now := time.Now().UTC()
			ev := swarmEvent(now, tc.rule, "198.51.100.10", "/fixtures/scan")
			ev.Severity = model.P1
			ev.Evidence.Status, ev.Evidence.Action = 503, "banned"
			ban := model.Ban{
				IP: ev.TargetIP, Rule: ev.Rule, Backend: "iptables",
				CreatedAt: now, ExpiresAt: now.Add(time.Hour),
			}
			ev.Ban = &ban
			if tc.unknownMode {
				postP0Report(t, h, "/api/v1/heartbeat", model.Heartbeat{NodeID: "node-a", Bans: []model.Ban{ban}})
			} else {
				postP0Heartbeat(t, h, "node-a", ban)
			}
			if tc.unban {
				h.commands = []model.NodeCommand{{
					ID: "cmd-fixture", NodeID: "node-a", Action: "unban", TargetIP: ev.TargetIP,
					CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Minute), Status: "pending",
				}}
				postP0Report(t, h, "/api/v1/commands/ack", model.CommandAck{
					NodeID: "node-a", CommandID: "cmd-fixture", Status: "applied",
				})
			}
			if tc.missingEvidence {
				ev.Ban = nil
				ev.Evidence.Action = "alert_only"
			}
			postP0Events(t, h, "node-a", ev)
			got := h.snapshot(time.Now()).Events[0]
			if tc.wantArchived && (got.Status != AlertResolved || got.Resolution != "blocked_ip") ||
				!tc.wantArchived && got.Status != AlertOpen {
				t.Fatalf("unexpected 503 disposition: %s / %s", got.Status, got.Resolution)
			}
			for _, queue := range []chan []model.Event{h.notifyCh, h.feishuNotifyCh} {
				if got := takeP0Batch(queue); (len(got) == 0) != tc.wantArchived {
					t.Fatalf("unexpected 503 notification batch: %+v", got)
				}
			}
		})
	}
}
