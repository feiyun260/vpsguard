package hub

import (
	"bytes"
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
)

func TestBlockedLoopbackP0AutoArchiveBoundaries(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	mk := func(ip, rule, action string, status int, withBan bool) model.Event {
		ev := model.Event{
			ID:       "ev-lb-test",
			At:       now,
			NodeID:   "node-1",
			Rule:     rule,
			Severity: model.P0,
			TargetIP: ip,
			Message:  "probe",
			Evidence: &model.EventEvidence{Method: "GET", Path: "/index.php?invokefunction", Status: status, Bytes: 146, Action: action},
		}
		if withBan {
			ev.Ban = &model.Ban{IP: ip, Rule: rule, Backend: "ufw", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		}
		return ev
	}

	// Positive cases: IPv4 loopback, IPv6 ::1, IPv4-mapped loopback, 403 and 444, RCE and SQLI.
	for _, ev := range []model.Event{
		mk("127.0.0.1", "RCE", "protected", 403, false),
		mk("127.0.0.42", "SQLI", "protected", 444, false),
		mk("::1", "RCE", "protected", 403, false),
		mk("::ffff:127.0.0.1", "SQLI", "protected", 403, false),
	} {
		if !isBlockedLoopbackP0(ev) {
			t.Fatalf("expected loopback 403/444 protected P0 to match: %+v", ev)
		}
		pol := TriagePolicy{AutoSuppressBlockedLoopbackP0: true}
		m, ok := evaluateAutoDisposition(ev, pol, false, now)
		if !ok || m.resolution != "blocked_scan" || !m.suppressNotify || !m.isP0 {
			t.Fatalf("unexpected auto disposition for %+v: ok=%v m=%+v", ev, ok, m)
		}
		// Enabling only AutoSuppressBlockedBannedP0 MUST NOT suppress loopback P0s.
		if _, ok := evaluateAutoDisposition(ev, TriagePolicy{AutoSuppressBlockedBannedP0: true}, false, now); ok {
			t.Fatalf("AutoSuppressBlockedBannedP0 alone must not match loopback P0: %+v", ev)
		}
	}

	zeroTime := mk("127.0.0.1", "RCE", "protected", 403, false)
	zeroTime.At = time.Time{}

	// Negative cases: non-403/444 (SSRF/200/302/400/404/500), RFC1918, public IP, non-protected, banned, non-SQLI/RCE, zero At.
	for _, ev := range []model.Event{
		zeroTime,
		mk("127.0.0.1", "RCE", "protected", 200, false),
		mk("127.0.0.1", "RCE", "protected", 302, false),
		mk("127.0.0.1", "RCE", "protected", 400, false),
		mk("127.0.0.1", "RCE", "protected", 404, false),
		mk("127.0.0.1", "RCE", "protected", 500, false),
		mk("10.0.0.5", "RCE", "protected", 403, false),
		mk("172.16.1.9", "SQLI", "protected", 403, false),
		mk("192.168.1.20", "RCE", "protected", 403, false),
		mk("198.51.100.10", "RCE", "protected", 403, false),
		mk("::ffff:10.0.0.1", "RCE", "protected", 403, false),
		mk("::1%lo0", "RCE", "protected", 403, false),
		mk("127.0.0.1", "RCE", "alert_only", 403, false),
		mk("127.0.0.1", "RCE", "banned", 403, false),
		mk("127.0.0.1", "RCE", "protected", 403, true),
		mk("127.0.0.1", "WEBSHELL_DROP", "protected", 403, false),
	} {
		if isBlockedLoopbackP0(ev) {
			t.Fatalf("expected event NOT to match loopback blocked P0: %+v", ev)
		}
	}
}

func TestBlockedLoopbackP0IngestSuppressesNotifyAndSkipsWave(t *testing.T) {
	dir := t.TempDir()
	cfg := testNodeTokenHubConfig(dir)
	on := true
	cfg.Hub.AutoSuppressBlockedBannedP0 = &on
	cfg.Hub.AutoSuppressBlockedLoopbackP0 = &on
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)

	lb403 := model.Event{
		At: now, NodeID: "node-1", Rule: "RCE", Severity: model.P0, TargetIP: "127.0.0.1",
		Message:  "local nginx rule self-test",
		Evidence: &model.EventEvidence{Method: "GET", Path: "/index.php?s=index", Status: 403, Bytes: 146, Action: "protected"},
	}
	lb200 := model.Event{
		At: now.Add(time.Second), NodeID: "node-1", Rule: "RCE", Severity: model.P0, TargetIP: "127.0.0.1",
		Message:  "suspicious local ssrf 200",
		Evidence: &model.EventEvidence{Method: "GET", Path: "/index.php?s=index", Status: 200, Bytes: 512, Action: "protected"},
	}
	body, _ := json.Marshal(model.EventBatch{NodeID: "node-1", Events: []model.Event{lb403, lb200}})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/events", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+cfg.Hub.NodeTokens["node-1"])
	w := httptest.NewRecorder()
	h.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("POST /api/v1/events got %d: %s", w.Code, w.Body.String())
	}

	ov := h.snapshot(now.Add(2 * time.Second))
	byMsg := make(map[string]OverviewEvent, len(ov.Events))
	for _, ev := range ov.Events {
		byMsg[ev.Message] = ev
	}
	got403 := byMsg["local nginx rule self-test"]
	if got403.Status != AlertResolved || got403.Resolution != "blocked_scan" || got403.UpdatedBy != "system" {
		t.Fatalf("expected loopback 403 P0 auto-resolved/blocked_scan, got %+v", got403)
	}
	got200 := byMsg["suspicious local ssrf 200"]
	if got200.Status != AlertOpen {
		t.Fatalf("expected loopback 200 P0 to stay open, got %+v", got200)
	}

	// Only loopback 200 should be queued for notification (403 is suppressed).
	var notified []string
	for {
		select {
		case batch := <-h.notifyCh:
			for _, ev := range batch {
				notified = append(notified, ev.Message)
			}
		default:
			goto doneNotify
		}
	}
doneNotify:
	if len(notified) != 1 || notified[0] != "suspicious local ssrf 200" {
		t.Fatalf("expected only loopback 200 in notify queue, got %v", notified)
	}

	// Loopback 403 must NOT pollute blocked_p0_waves.json.
	if _, err := os.Stat(filepath.Join(dir, blockedP0WaveFile)); err == nil {
		t.Fatal("loopback blocked P0 must not create blocked_p0_waves.json")
	}

	// Permanent security_events.jsonl and AUTO_TRIAGE_P0_CLOSED audit must contain got403.ID.
	secLog, err := os.ReadFile(filepath.Join(dir, "security_events.jsonl"))
	if err != nil || !strings.Contains(string(secLog), got403.ID) {
		t.Fatalf("missing security_events.jsonl record for %s (err=%v)", got403.ID, err)
	}
	auditLog, err := os.ReadFile(filepath.Join(dir, "audit_security.jsonl"))
	if err != nil || !strings.Contains(string(auditLog), "AUTO_TRIAGE_P0_CLOSED") || !strings.Contains(string(auditLog), got403.ID) {
		t.Fatalf("missing AUTO_TRIAGE_P0_CLOSED audit for %s (err=%v)", got403.ID, err)
	}
}

func TestBlockedLoopbackP0BurstCeilingEscapesSuppression(t *testing.T) {
	dir := t.TempDir()
	cfg := testNodeTokenHubConfig(dir)
	cfg.Hub.NodeTokens["node-2"] = strings.Repeat("b", 32)
	cfg.Hub.NodeTokens["node-3"] = strings.Repeat("c", 32)
	on := true
	cfg.Hub.AutoSuppressBlockedLoopbackP0 = &on
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Truncate(time.Second)

	post := func(nodeID, token string, evs ...model.Event) {
		t.Helper()
		body, _ := json.Marshal(model.EventBatch{NodeID: nodeID, Events: evs})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/events", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("POST /api/v1/events (%s) got %d: %s", nodeID, w.Code, w.Body.String())
		}
	}
	mk := func(nodeID string, offset time.Duration, msg string) model.Event {
		return model.Event{
			At: base.Add(offset), NodeID: nodeID, Rule: "RCE", Severity: model.P0, TargetIP: "127.0.0.1",
			Message:  msg,
			Evidence: &model.EventEvidence{Method: "GET", Path: "/index.php?s=" + msg, Status: 403, Bytes: 146, Action: "protected"},
		}
	}

	// Sequential: 1..3 within 10m on node-1 are suppressed; 4th within 10m breaks out and alerts!
	for i := 1; i <= 4; i++ {
		post("node-1", cfg.Hub.NodeTokens["node-1"], mk("node-1", time.Duration(i)*time.Minute, fmt.Sprintf("n1-%d", i)))
	}
	// Separate node (node-3) has its own budget and is suppressed.
	post("node-3", cfg.Hub.NodeTokens["node-3"], mk("node-3", 2*time.Minute, "n3-1"))
	// Simultaneous 4-event burst on node-2: all 4 exceed the ceiling and stay open + notify.
	post("node-2", cfg.Hub.NodeTokens["node-2"],
		mk("node-2", 0, "n2-1"),
		mk("node-2", time.Second, "n2-2"),
		mk("node-2", 2*time.Second, "n2-3"),
		mk("node-2", 3*time.Second, "n2-4"),
	)

	ov := h.snapshot(base.Add(5 * time.Minute))
	byMsg := make(map[string]OverviewEvent, len(ov.Events))
	for _, ev := range ov.Events {
		byMsg[ev.Message] = ev
	}
	for _, msg := range []string{"n1-1", "n1-2", "n1-3", "n3-1"} {
		if byMsg[msg].Status != AlertResolved || byMsg[msg].Resolution != "blocked_scan" {
			t.Fatalf("expected %s to be auto-archived, got %+v", msg, byMsg[msg])
		}
	}
	for _, msg := range []string{"n1-4", "n2-1", "n2-2", "n2-3", "n2-4"} {
		if byMsg[msg].Status != AlertOpen {
			t.Fatalf("expected burst-overflow event %s to stay open, got %+v", msg, byMsg[msg])
		}
	}

	notified := make(map[string]bool)
	for {
		select {
		case batch := <-h.notifyCh:
			for _, ev := range batch {
				notified[ev.Message] = true
			}
		default:
			goto doneBurstNotify
		}
	}
doneBurstNotify:
	for _, msg := range []string{"n1-4", "n2-1", "n2-2", "n2-3", "n2-4"} {
		if !notified[msg] {
			t.Fatalf("expected burst-overflow event %s to trigger notification, got %v", msg, notified)
		}
	}
	for _, msg := range []string{"n1-1", "n1-2", "n1-3", "n3-1"} {
		if notified[msg] {
			t.Fatalf("expected within-budget event %s to be suppressed, got %v", msg, notified)
		}
	}
}

func TestBlockedLoopbackP0ReopenAndStartupSweep(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	adminPass := syntheticTestCredential(15)
	adminHash := makeTestPasswordHash(t, adminPass)

	mkCfg := func(enabled bool) config.Config {
		cfg := testNodeTokenHubConfig(dir)
		cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: adminHash}}
		cfg.Hub.AutoSuppressBlockedLoopbackP0 = &enabled
		return cfg
	}
	loginAdmin := func(h *Hub) *http.Cookie {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(testRequestJSON(t, testLoginPayload{Username: "admin", Credential: adminPass})))
		w := httptest.NewRecorder()
		h.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK || len(w.Result().Cookies()) == 0 {
			t.Fatalf("admin login failed: %d %s", w.Code, w.Body.String())
		}
		return w.Result().Cookies()[0]
	}

	// Phase 1: Hub starts with AutoSuppressBlockedLoopbackP0 OFF and ingests 3 loopback 403 P0s + 1 public 403 P0.
	cfgOff := mkCfg(false)
	h1, err := Open(cfgOff)
	if err != nil {
		t.Fatal(err)
	}
	adminCookie := loginAdmin(h1)
	adminPut := func(h *Hub, cookie *http.Cookie, path, payload string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, path, strings.NewReader(payload))
		req.AddCookie(cookie)
		req.Header.Set("X-VPSGuard-Action", "1")
		w := httptest.NewRecorder()
		h.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("PUT %s returned %d: %s", path, w.Code, w.Body.String())
		}
		return w
	}

	evs := []model.Event{
		{
			At: now, NodeID: "node-1", Rule: "RCE", Severity: model.P0, TargetIP: "127.0.0.1",
			Message:  "open loopback 403",
			Evidence: &model.EventEvidence{Method: "GET", Path: "/index.php?a=1", Status: 403, Bytes: 146, Action: "protected"},
		},
		{
			At: now.Add(time.Second), NodeID: "node-1", Rule: "RCE", Severity: model.P0, TargetIP: "127.0.0.1",
			Message:  "investigating loopback 403",
			Evidence: &model.EventEvidence{Method: "GET", Path: "/index.php?a=2", Status: 403, Bytes: 146, Action: "protected"},
		},
		{
			At: now.Add(2 * time.Second), NodeID: "node-1", Rule: "RCE", Severity: model.P0, TargetIP: "127.0.0.1",
			Message:  "reopened loopback 403",
			Evidence: &model.EventEvidence{Method: "GET", Path: "/index.php?a=3", Status: 403, Bytes: 146, Action: "protected"},
		},
		{
			At: now.Add(3 * time.Second), NodeID: "node-1", Rule: "RCE", Severity: model.P0, TargetIP: "198.51.100.77",
			Message:  "open public 403",
			Evidence: &model.EventEvidence{Method: "GET", Path: "/index.php?a=4", Status: 403, Bytes: 146, Action: "alert_only"},
		},
	}
	body, _ := json.Marshal(model.EventBatch{NodeID: "node-1", Events: evs})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/events", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+cfgOff.Hub.NodeTokens["node-1"])
	w := httptest.NewRecorder()
	h1.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("POST /api/v1/events got %d: %s", w.Code, w.Body.String())
	}

	ov1 := h1.snapshot(now.Add(5 * time.Second))
	idByMsg := make(map[string]string, len(ov1.Events))
	for _, ev := range ov1.Events {
		idByMsg[ev.Message] = ev.ID
	}

	// Mark one loopback alert as investigating, and resolve+reopen another as open.
	adminPut(h1, adminCookie, "/api/v1/alerts/status", fmt.Sprintf(`{"event_ids":[%q],"status":"investigating"}`, idByMsg["investigating loopback 403"]))
	adminPut(h1, adminCookie, "/api/v1/alerts/status", fmt.Sprintf(`{"event_ids":[%q],"status":"resolved","resolution":"blocked_scan","note":"checked"}`, idByMsg["reopened loopback 403"]))
	adminPut(h1, adminCookie, "/api/v1/alerts/status", fmt.Sprintf(`{"event_ids":[%q],"status":"open","note":"need follow-up"}`, idByMsg["reopened loopback 403"]))

	// Phase 2: Re-open Hub with AutoSuppressBlockedLoopbackP0 ON.
	h2, err := Open(mkCfg(true))
	if err != nil {
		t.Fatal(err)
	}
	ov2 := h2.snapshot(now.Add(10 * time.Second))
	byMsg := make(map[string]OverviewEvent, len(ov2.Events))
	for _, ev := range ov2.Events {
		byMsg[ev.Message] = ev
	}
	if byMsg["open loopback 403"].Status != AlertResolved || byMsg["open loopback 403"].Resolution != "blocked_scan" {
		t.Fatalf("expected untouched open loopback 403 to be archived on startup, got %+v", byMsg["open loopback 403"])
	}
	if byMsg["investigating loopback 403"].Status != AlertInvestigating {
		t.Fatalf("expected operator-marked investigating alert to be preserved, got %+v", byMsg["investigating loopback 403"])
	}
	if byMsg["reopened loopback 403"].Status != AlertOpen || byMsg["reopened loopback 403"].Resolution != "" {
		t.Fatalf("expected operator-reopened open P0 to survive restart without re-archiving, got %+v", byMsg["reopened loopback 403"])
	}
	if byMsg["open public 403"].Status != AlertOpen {
		t.Fatalf("expected public 403 P0 to remain open, got %+v", byMsg["open public 403"])
	}

	// Phase 3: Omitting auto_suppress_blocked_loopback_p0 in PUT preserves current value and never closes reopened alert.
	adminCookie2 := loginAdmin(h2)
	putResp := adminPut(h2, adminCookie2, "/api/v1/settings/triage", `{"auto_archive_scan_noise":true,"auto_archive_verified_deploy":true,"auto_archive_banned":true}`)
	var got struct {
		Policy     TriagePolicy `json:"policy"`
		AutoClosed int          `json:"auto_closed"`
	}
	if err := json.Unmarshal(putResp.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Policy.AutoSuppressBlockedLoopbackP0 || got.AutoClosed != 0 {
		t.Fatalf("expected omitted field to stay true and auto_closed=0, got %+v", got)
	}
	ov3 := h2.snapshot(now.Add(15 * time.Second))
	for _, ev := range ov3.Events {
		if ev.Message == "reopened loopback 403" && ev.Status != AlertOpen {
			t.Fatalf("PUT triage must not re-close operator-reopened loopback P0: %+v", ev)
		}
	}
}

func TestBlockedLoopbackP0BurstSurvivesGlobalEvictionAndRestart(t *testing.T) {
	dir := t.TempDir()
	cfg := testNodeTokenHubConfig(dir)
	cfg.Hub.NodeTokens["node-2"] = strings.Repeat("d", 32)
	on := true
	cfg.Hub.AutoSuppressBlockedLoopbackP0 = &on
	h1, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Truncate(time.Second)

	post := func(h *Hub, nodeID, token string, evs ...model.Event) {
		t.Helper()
		body, _ := json.Marshal(model.EventBatch{NodeID: nodeID, Events: evs})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/events", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("POST /api/v1/events (%s) got %d: %s", nodeID, w.Code, w.Body.String())
		}
	}
	mkLB := func(offset time.Duration, msg string) model.Event {
		return model.Event{
			At: base.Add(offset), NodeID: "node-1", Rule: "RCE", Severity: model.P0, TargetIP: "127.0.0.1",
			Message:  msg,
			Evidence: &model.EventEvidence{Method: "GET", Path: "/index.php?s=" + msg, Status: 403, Bytes: 146, Action: "protected"},
		}
	}

	// 1. node-1 posts 3 loopback 403 P0s within 10 minutes -> all 3 auto-archived.
	for i := 1; i <= 3; i++ {
		post(h1, "node-1", cfg.Hub.NodeTokens["node-1"], mkLB(time.Duration(i)*time.Minute, fmt.Sprintf("lb-%d", i)))
	}

	// 2. node-2 floods >512 normal events, completely evicting node-1's 3 events from h.state.Events.
	noise := make([]model.Event, 0, 520)
	for i := 0; i < 520; i++ {
		noise = append(noise, model.Event{
			At: base.Add(3*time.Minute + time.Duration(i)*time.Millisecond), NodeID: "node-2",
			Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.99",
			Message:  fmt.Sprintf("noise-%d", i),
			Evidence: &model.EventEvidence{Method: "GET", Path: fmt.Sprintf("/scan/%d", i), Status: 404, Bytes: 100, Action: "alert_only"},
		})
	}
	for start := 0; start < len(noise); start += 100 {
		end := min(start+100, len(noise))
		post(h1, "node-2", cfg.Hub.NodeTokens["node-2"], noise[start:end]...)
	}

	// Confirm node-1's earlier loopback events were evicted from global 512-entry history.
	for _, ev := range h1.snapshot(base.Add(4 * time.Minute)).Events {
		if ev.NodeID == "node-1" {
			t.Fatalf("expected node-1 events evicted from global history, still saw %+v", ev)
		}
	}

	// 3. Restart Hub to verify per-node burst window survives restart as well as eviction.
	h2, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// 4. node-1 posts a 4th loopback 403 P0 within 10 minutes -> MUST escape suppression and notify!
	post(h2, "node-1", cfg.Hub.NodeTokens["node-1"], mkLB(5*time.Minute, "lb-4-after-eviction"))

	var got4 *OverviewEvent
	for _, ev := range h2.snapshot(base.Add(6 * time.Minute)).Events {
		if ev.Message == "lb-4-after-eviction" {
			cp := ev
			got4 = &cp
			break
		}
	}
	if got4 == nil || got4.Status != AlertOpen {
		t.Fatalf("expected 4th loopback P0 after eviction+restart to stay open, got %+v", got4)
	}
	notified := false
	for {
		select {
		case batch := <-h2.notifyCh:
			for _, ev := range batch {
				if ev.Message == "lb-4-after-eviction" {
					notified = true
				}
			}
		default:
			goto checkedNotify
		}
	}
checkedNotify:
	if !notified {
		t.Fatal("expected 4th loopback P0 after eviction+restart to trigger P0 notification")
	}
}

func TestBlockedLoopbackP0FailClosedOnIncompleteWindowEvidence(t *testing.T) {
	t.Run("node table full", func(t *testing.T) {
		dir := t.TempDir()
		cfg := testNodeTokenHubConfig(dir)
		on := true
		cfg.Hub.AutoSuppressBlockedLoopbackP0 = &on
		h, err := Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		base := time.Now().UTC().Truncate(time.Second)

		// Fill LoopbackP0s map to maxNodes (64) with other nodes.
		h.mu.Lock()
		h.state.LoopbackP0s = make(map[string][]loopbackP0Sample, maxNodes)
		for i := 0; i < maxNodes; i++ {
			nid := fmt.Sprintf("other-%02d", i)
			h.state.LoopbackP0s[nid] = []loopbackP0Sample{{ID: fmt.Sprintf("ev-%016x", i+1), At: base}}
		}
		h.mu.Unlock()

		// node-1 cannot be recorded in LoopbackP0s -> MUST fail closed (stay open + notify).
		ev := model.Event{
			At: base.Add(time.Minute), NodeID: "node-1", Rule: "RCE", Severity: model.P0, TargetIP: "127.0.0.1",
			Message:  "node-table-full-probe",
			Evidence: &model.EventEvidence{Method: "GET", Path: "/index.php?s=full", Status: 403, Bytes: 146, Action: "protected"},
		}
		body, _ := json.Marshal(model.EventBatch{NodeID: "node-1", Events: []model.Event{ev}})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/events", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+cfg.Hub.NodeTokens["node-1"])
		w := httptest.NewRecorder()
		h.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("POST /api/v1/events got %d: %s", w.Code, w.Body.String())
		}
		got := h.snapshot(base.Add(2 * time.Minute)).Events[0]
		if got.Status != AlertOpen {
			t.Fatalf("expected fail-closed open status when LoopbackP0s is full, got %+v", got)
		}
		select {
		case batch := <-h.notifyCh:
			if len(batch) != 1 || batch[0].Message != "node-table-full-probe" {
				t.Fatalf("unexpected notify batch: %+v", batch)
			}
		default:
			t.Fatal("expected fail-closed P0 notification when LoopbackP0s is full")
		}
	})

	t.Run("sample buffer truncated before startup sweep", func(t *testing.T) {
		dir := t.TempDir()
		cfg := testNodeTokenHubConfig(dir)
		on := true
		cfg.Hub.AutoSuppressBlockedLoopbackP0 = &on
		h1, err := Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		base := time.Now().UTC().Truncate(time.Second).Add(-24 * time.Hour)

		// Seed an older open burst event in h1.state.Events + security_events.jsonl,
		// then push 32 later loopback samples so the durable 32-sample buffer trims old evidence.
		oldEv := model.Event{
			At: base, NodeID: "node-1", Rule: "RCE", Severity: model.P0, TargetIP: "127.0.0.1",
			Message:  "old-overflow-p0",
			Evidence: &model.EventEvidence{Method: "GET", Path: "/index.php?s=old", Status: 403, Bytes: 146, Action: "protected"},
		}
		evs := []model.Event{oldEv}
		for i := 1; i <= maxLoopbackP0SamplesPerNode; i++ {
			evs = append(evs, model.Event{
				At: base.Add(time.Duration(i) * 15 * time.Minute), NodeID: "node-1", Rule: "RCE", Severity: model.P0, TargetIP: "127.0.0.1",
				Message:  fmt.Sprintf("later-%02d", i),
				Evidence: &model.EventEvidence{Method: "GET", Path: fmt.Sprintf("/index.php?s=later-%02d", i), Status: 403, Bytes: 146, Action: "protected"},
			})
		}
		h1.mu.Lock()
		h1.appendEvents(evs)
		h1.recordLoopbackP0Locked(h1.state.Events)
		if err := os.WriteFile(h1.path, mustMarshalHubData(t, h1.state), 0600); err != nil {
			h1.mu.Unlock()
			t.Fatal(err)
		}
		persisted := append([]model.Event(nil), h1.state.Events...)
		h1.mu.Unlock()
		for _, ev := range persisted {
			if !h1.appendSecurityEvent(ev) {
				t.Fatalf("failed to log fixture event %s", ev.ID)
			}
		}

		// Restart Hub: old-overflow-p0 was trimmed from the 32-sample durable buffer,
		// AND later-01 is at the oldest edge of the truncated 32-sample buffer -> BOTH must stay open!
		h2, err := Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		byMsg := make(map[string]OverviewEvent)
		for _, ev := range h2.snapshot(time.Now().UTC()).Events {
			byMsg[ev.Message] = ev
		}
		if byMsg["old-overflow-p0"].Status != AlertOpen {
			t.Fatalf("expected trimmed old event to stay open on startup sweep, got %+v", byMsg["old-overflow-p0"])
		}
		if byMsg["later-01"].Status != AlertOpen {
			t.Fatalf("expected buffer-edge event within truncation window to stay open, got %+v", byMsg["later-01"])
		}
		// A later sample safely >10m past samples[0].At (later-02 is 15m after later-01) can still archive.
		if byMsg["later-02"].Status != AlertResolved || byMsg["later-02"].Resolution != "blocked_scan" {
			t.Fatalf("expected non-truncated later-02 to archive cleanly, got %+v", byMsg["later-02"])
		}
	})

	t.Run("legacy v0.7.2 upgrade without durable window fails closed", func(t *testing.T) {
		dir := t.TempDir()
		base := time.Now().UTC().Truncate(time.Second)

		// Simulate a legacy hub.json written before v0.7.3 (no loopback_p0s field),
		// where earlier events of a 4-event burst could already have been evicted.
		legacyEv := model.Event{
			At: base, NodeID: "node-1", Rule: "RCE", Severity: model.P0, TargetIP: "127.0.0.1",
			Message:  "legacy-v072-loopback-403",
			Evidence: &model.EventEvidence{Method: "GET", Path: "/index.php?s=legacy", Status: 403, Bytes: 146, Action: "protected"},
		}
		evs := []model.Event{legacyEv}
		ensureEventIDs(evs)
		legacyState := data{
			Nodes:  map[string]Node{"node-1": {Heartbeat: model.Heartbeat{NodeID: "node-1"}, LastSeen: base, Online: true}},
			Events: evs,
		}
		if err := os.WriteFile(filepath.Join(dir, "hub.json"), mustMarshalHubData(t, legacyState), 0600); err != nil {
			t.Fatal(err)
		}
		secLine, err := json.Marshal(evs[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "security_events.jsonl"), append(secLine, '\n'), 0600); err != nil {
			t.Fatal(err)
		}

		cfg := testNodeTokenHubConfig(dir)
		on := true
		cfg.Hub.AutoSuppressBlockedLoopbackP0 = &on
		h, err := Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		got := h.snapshot(base.Add(time.Minute)).Events[0]
		if got.Status != AlertOpen {
			t.Fatalf("expected legacy event without durable loopback_p0s to fail closed and stay open, got %+v", got)
		}
	})
}

func mustMarshalHubData(t *testing.T, d data) []byte {
	t.Helper()
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
