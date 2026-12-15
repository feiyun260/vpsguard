package hub

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func TestNodeRecordsEndpointAndIsolation(t *testing.T) {
	adminPass := syntheticTestCredential(15)
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, adminPass)}}
	off := false
	cfg.Hub.AutoArchiveScanNoise = &off
	cfg.Hub.AutoArchiveVerifiedDeploy = &off
	cfg.Hub.AutoArchiveBanned = &off

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h.Handler())
	defer srv.Close()

	now := time.Now().UTC()
	postJSON := func(path, token string, body any) *http.Response {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Register node-1 and node-10 to explicitly verify zero substring prefix leakage.
	hb1 := model.Heartbeat{
		NodeID:           "node-1",
		Alias:            "East API",
		Group:            "prod",
		SupportsCommands: true,
		Bans: []model.Ban{
			{
				IP:        "203.0.113.10",
				Rule:      "SQLI",
				Reason:    "sql injection probe",
				Backend:   "firewalld",
				CreatedAt: now.Add(-10 * time.Minute),
				ExpiresAt: now.Add(23 * time.Hour),
			},
			{
				IP:        "203.0.113.11",
				Rule:      "SCAN_404",
				Reason:    "expired ban should be excluded",
				Backend:   "firewalld",
				CreatedAt: now.Add(-3 * time.Hour),
				ExpiresAt: now.Add(-1 * time.Hour),
			},
		},
	}
	resp := postJSON("/api/v1/heartbeat", cfg.Hub.WriteToken, hb1)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		t.Fatalf("hb1 status=%d", resp.StatusCode)
	}

	hb10 := model.Heartbeat{
		NodeID:           "node-10",
		Alias:            "West Worker",
		Group:            "staging",
		SupportsCommands: true,
		Bans: []model.Ban{
			{
				IP:        "198.51.100.88",
				Rule:      "SSH_BRUTE",
				Reason:    "other node ban",
				Backend:   "iptables",
				CreatedAt: now.Add(-5 * time.Minute),
				ExpiresAt: now.Add(12 * time.Hour),
			},
		},
	}
	resp = postJSON("/api/v1/heartbeat", cfg.Hub.WriteToken, hb10)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		t.Fatalf("hb10 status=%d", resp.StatusCode)
	}

	// Ingest events for node-1 (P0, P1, P2) and node-10 (P0).
	resp = postJSON("/api/v1/events", cfg.Hub.WriteToken, model.EventBatch{
		NodeID: "node-1",
		Events: []model.Event{
			{At: now.Add(-4 * time.Minute), Rule: "SQLI", Severity: model.P0, TargetIP: "203.0.113.10", Message: "union select attempt"},
			{At: now.Add(-3 * time.Minute), Rule: "SSH_BRUTE", Severity: model.P1, TargetIP: "203.0.113.20", Message: "24 failed ssh logins"},
			{At: now.Add(-2 * time.Minute), Rule: "WEBSHELL_DROP", Severity: model.P2, Message: "script changed during deploy"},
		},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("events node-1 status=%d", resp.StatusCode)
	}

	resp = postJSON("/api/v1/events", cfg.Hub.WriteToken, model.EventBatch{
		NodeID: "node-10",
		Events: []model.Event{
			{At: now.Add(-1 * time.Minute), Rule: "RCE", Severity: model.P0, TargetIP: "198.51.100.99", Message: "node-10 rce attempt"},
		},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("events node-10 status=%d", resp.StatusCode)
	}

	// Also append an older archived P0 security event for node-1 in security_events.jsonl (outside hub.json).
	archivedEv := model.Event{
		ID:       "ev-archived0001",
		At:       now.Add(-48 * time.Hour),
		NodeID:   "node-1",
		Rule:     "RCE",
		Severity: model.P0,
		TargetIP: "192.0.2.77",
		Message:  "historical forensic rce record",
	}
	line, _ := json.Marshal(archivedEv)
	secFile := filepath.Join(cfg.StateDir, "security_events.jsonl")
	f, err := os.OpenFile(secFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	h.aiMu.Lock()
	h.aiTriages[archivedEv.ID] = AITriage{Verdict: "routine_noise", SuggestedRes: "blocked_scan", SuggestedAct: "resolved"}
	h.aiMu.Unlock()

	// Admin cookie session for alert resolution & remote action commands.
	loginBody, _ := json.Marshal(testLoginPayload{Username: "admin", Credential: adminPass})
	loginResp, err := srv.Client().Post(srv.URL+"/api/v1/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK && loginResp.StatusCode != http.StatusNoContent {
		t.Fatalf("login status=%d", loginResp.StatusCode)
	}
	var cookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == "vpsguard_session" {
			cookie = c
			break
		}
	}
	if cookie == nil {
		t.Fatalf("missing session cookie after login")
	}

	// Read overview to obtain event IDs.
	ovReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/overview", nil)
	ovReq.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
	ovResp, err := srv.Client().Do(ovReq)
	if err != nil {
		t.Fatal(err)
	}
	var ov Overview
	if err := json.NewDecoder(ovResp.Body).Decode(&ov); err != nil {
		t.Fatal(err)
	}
	ovResp.Body.Close()

	var node1P2ID string
	for _, ev := range ov.Events {
		if ev.NodeID == "node-1" && ev.Severity == model.P2 {
			node1P2ID = ev.ID
		}
	}
	if node1P2ID == "" {
		t.Fatalf("missing node-1 P2 event id in overview")
	}

	// Resolve node-1's P2 alert -> writes ALERT_STATUS_UPDATED audit.
	resBody, _ := json.Marshal(map[string]any{
		"event_ids":  []string{node1P2ID},
		"status":     "resolved",
		"resolution": "normal_deploy",
		"note":       "release verified",
	})
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/v1/alerts/status", bytes.NewReader(resBody))
	req.AddCookie(cookie)
	req.Header.Set("X-VPSGuard-Action", "1")
	req.Header.Set("Content-Type", "application/json")
	r2, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("resolve status=%d", r2.StatusCode)
	}

	// Queue remote ban on node-1 AND on node-10, then ACK node-10 only.
	queueBan := func(nodeID, ip string) string {
		b, _ := json.Marshal(map[string]any{
			"action":    "ban",
			"target_ip": ip,
			"ttl":       "24h",
			"reason":    "test ban on " + nodeID,
		})
		qReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/nodes/"+nodeID+"/actions", bytes.NewReader(b))
		qReq.AddCookie(cookie)
		qReq.Header.Set("X-VPSGuard-Action", "1")
		qReq.Header.Set("Content-Type", "application/json")
		qResp, err := srv.Client().Do(qReq)
		if err != nil {
			t.Fatal(err)
		}
		defer qResp.Body.Close()
		if qResp.StatusCode != http.StatusCreated {
			t.Fatalf("queue ban %s status=%d", nodeID, qResp.StatusCode)
		}
		var out struct {
			Command model.NodeCommand `json:"command"`
		}
		if err := json.NewDecoder(qResp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out.Command.ID
	}
	cmd1ID := queueBan("node-1", "203.0.113.55")
	cmd10ID := queueBan("node-10", "198.51.100.55")

	// ACK node-10 command -> audit actor is node:node-10, must NOT leak into node-1.
	ackResp := postJSON("/api/v1/commands/ack", cfg.Hub.WriteToken, model.CommandAck{
		NodeID:    "node-10",
		CommandID: cmd10ID,
		Status:    "applied",
		Message:   "banned on node-10",
	})
	ackResp.Body.Close()
	if ackResp.StatusCode != http.StatusNoContent {
		t.Fatalf("ack node-10 status=%d", ackResp.StatusCode)
	}

	// 1) Unauthenticated request -> 401
	unauthResp, err := srv.Client().Get(srv.URL + "/api/v1/nodes/node-1/records")
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", unauthResp.StatusCode)
	}

	// 2) Validation checks (400 / 404)
	getRec := func(path string) *http.Response {
		gReq, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		gReq.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
		gResp, err := srv.Client().Do(gReq)
		if err != nil {
			t.Fatal(err)
		}
		return gResp
	}
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/api/v1/nodes/bad$node/records", http.StatusBadRequest},
		{"/api/v1/nodes/node-missing/records", http.StatusNotFound},
		{"/api/v1/nodes/node-1/records?severity=P9", http.StatusBadRequest},
		{"/api/v1/nodes/node-1/records?status=weird", http.StatusBadRequest},
		{"/api/v1/nodes/node-1/records?limit=0", http.StatusBadRequest},
		{"/api/v1/nodes/node-1/records?limit=501", http.StatusBadRequest},
	} {
		r := getRec(tc.path)
		r.Body.Close()
		if r.StatusCode != tc.want {
			t.Fatalf("path %s: got %d, want %d", tc.path, r.StatusCode, tc.want)
		}
	}

	// 3) Full node-1 records: verify complete isolation from node-10, accurate summary, archived forensic event.
	r := getRec("/api/v1/nodes/node-1/records")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("node-1 records status=%d", r.StatusCode)
	}
	var rec NodeRecordsResponse
	if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
		t.Fatal(err)
	}
	r.Body.Close()

	if rec.Node.NodeID != "node-1" || rec.Node.Alias != "East API" {
		t.Fatalf("unexpected node: %+v", rec.Node)
	}
	// Total events: 3 live + 1 archived P0 = 4.
	if rec.Summary.TotalEvents != 4 || rec.Summary.P0Total != 2 || rec.Summary.P0Pending != 1 ||
		rec.Summary.P1Pending != 1 || rec.Summary.P2Total != 1 || rec.Summary.P2Pending != 0 ||
		rec.Summary.HandledEvents != 1 || rec.Summary.PendingEvents != 2 {
		t.Fatalf("unexpected summary: %+v", rec.Summary)
	}
	if len(rec.Bans) != 1 || rec.Bans[0].IP != "203.0.113.10" {
		t.Fatalf("unexpected active bans: %+v", rec.Bans)
	}
	if len(rec.Commands) != 1 || rec.Commands[0].ID != cmd1ID {
		t.Fatalf("unexpected commands (must not leak node-10): %+v", rec.Commands)
	}
	var sawArchived bool
	for _, ev := range rec.Events {
		if ev.NodeID != "node-1" {
			t.Fatalf("leaked event from %s", ev.NodeID)
		}
		if ev.ID == "ev-archived0001" {
			sawArchived = true
			if !ev.Archived {
				t.Fatalf("archived event missing Archived=true")
			}
			if ev.AI == nil || ev.AI.SuggestedRes != "verified_safe" || ev.AI.SuggestedAct != "investigating" {
				t.Fatalf("archived event has an inconsistent AI suggestion: %+v", ev.AI)
			}
		}
	}
	if !sawArchived {
		t.Fatalf("missing archived forensic event in node-1 records")
	}

	var sawAlertAudit, sawRemoteBanAudit bool
	for _, a := range rec.Audits {
		if strings.Contains(a.Detail, "node-10") || a.Actor == "node:node-10" || strings.Contains(a.Detail, cmd10ID) {
			t.Fatalf("leaked node-10 audit into node-1: %+v", a)
		}
		if a.Action == "ALERT_STATUS_UPDATED" {
			sawAlertAudit = true
		}
		if a.Action == "REMOTE_BAN_REQUESTED" && strings.Contains(a.Detail, cmd1ID) {
			sawRemoteBanAudit = true
		}
	}
	if !sawAlertAudit || !sawRemoteBanAudit {
		t.Fatalf("expected alert & remote ban audits for node-1, got: %+v", rec.Audits)
	}

	// 4) Filtered query keeps full summary intact while narrowing returned events.
	rf := getRec("/api/v1/nodes/node-1/records?severity=P0&status=pending&q=union")
	if rf.StatusCode != http.StatusOK {
		t.Fatalf("filtered status=%d", rf.StatusCode)
	}
	var filt NodeRecordsResponse
	if err := json.NewDecoder(rf.Body).Decode(&filt); err != nil {
		t.Fatal(err)
	}
	rf.Body.Close()
	if filt.Summary.TotalEvents != 4 || filt.Summary.P0Pending != 1 {
		t.Fatalf("filtered query must keep full node summary, got %+v", filt.Summary)
	}
	if len(filt.Events) != 1 || filt.Events[0].Rule != "SQLI" {
		t.Fatalf("expected 1 matching SQLI event, got %+v", filt.Events)
	}
	if len(filt.Node.Bans) != 0 {
		t.Fatalf("node.Bans should be omitted from DTO to avoid duplicating uncapped bans, got %d", len(filt.Node.Bans))
	}

	// 5) Cookie session succeeds; write token MUST be rejected (401).
	cookieReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/nodes/node-1/records?limit=1", nil)
	cookieReq.AddCookie(cookie)
	cookieResp, err := srv.Client().Do(cookieReq)
	if err != nil {
		t.Fatal(err)
	}
	var capped NodeRecordsResponse
	if err := json.NewDecoder(cookieResp.Body).Decode(&capped); err != nil {
		t.Fatal(err)
	}
	cookieResp.Body.Close()
	if cookieResp.StatusCode != http.StatusOK {
		t.Fatalf("cookie session status=%d", cookieResp.StatusCode)
	}
	if capped.Truncated == nil || !capped.Truncated.Events {
		t.Fatalf("expected truncated.events=true when limit=1, got %+v", capped.Truncated)
	}

	writeTokReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/nodes/node-1/records", nil)
	writeTokReq.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	writeTokResp, err := srv.Client().Do(writeTokReq)
	if err != nil {
		t.Fatal(err)
	}
	writeTokResp.Body.Close()
	if writeTokResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("write token must be rejected with 401, got %d", writeTokResp.StatusCode)
	}
}

func TestNodeRecordsAuditSpoofGuardOversizedJSONLAndReadOnlyGet(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h.Handler())
	defer srv.Close()

	now := time.Now().UTC()
	postHB := func(id string) {
		b, _ := json.Marshal(model.Heartbeat{NodeID: id, Alias: id, SupportsCommands: true})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/heartbeat", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	postHB("node-1")
	postHB("node-2")

	// Inject:
	// 1) node-2 alert status audit whose free-text note contains "node=node-1" -> MUST NOT match node-1!
	// 2) Global NOTIFY_CHANNEL_CREATED audit whose name contains "node=node-1" -> MUST NOT match node-1!
	h.appendAudit("normal", "ALERT_STATUS_UPDATED", "admin", "127.0.0.1", "success",
		"status=resolved count=1(P0:0,P1:1,P2:0) nodes=node-2 ids=ev-other9999 note=checked node=node-1")
	h.appendAudit("security", "NOTIFY_CHANNEL_CREATED", "admin", "127.0.0.1", "success",
		"id=ch-1 name=node=node-1 type=webhook severities=P0")

	// Write an oversized (>1 MiB) JSONL line followed by a valid archived event for node-1.
	secFile := filepath.Join(cfg.StateDir, "security_events.jsonl")
	oversized := strings.Repeat("x", maxJSONLLineBytes+4096) + "\n"
	validArchived, _ := json.Marshal(model.Event{
		ID:       "ev-afteroversize",
		At:       now.Add(-2 * time.Hour),
		NodeID:   "node-1",
		Rule:     "SQLI",
		Severity: model.P0,
		TargetIP: "192.0.2.44",
		Message:  "valid line after oversized line",
	})
	if err := os.WriteFile(secFile, append([]byte(oversized), append(validArchived, '\n')...), 0600); err != nil {
		t.Fatal(err)
	}

	// Put an already-expired pending command in memory and on disk; GET must not mutate either.
	h.cmdMu.Lock()
	h.commands = []model.NodeCommand{{
		ID:        "cmd-exp001",
		NodeID:    "node-1",
		Action:    "ban",
		TargetIP:  "192.0.2.55",
		Status:    "pending",
		CreatedAt: now.Add(-30 * time.Minute),
		ExpiresAt: now.Add(-20 * time.Minute),
	}}
	if err := h.atomicWriteJSON("commands", "commands.json", h.commands); err != nil {
		h.cmdMu.Unlock()
		t.Fatal(err)
	}
	h.cmdMu.Unlock()
	cmdsFile := filepath.Join(cfg.StateDir, "commands.json")
	beforeBytes, err := os.ReadFile(cmdsFile)
	if err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/nodes/node-1/records", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var rec NodeRecordsResponse
	if err := json.NewDecoder(resp.Body).Decode(&rec); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if len(rec.Audits) != 0 {
		t.Fatalf("spoofed free-text/global audits leaked into node-1: %+v", rec.Audits)
	}
	if len(rec.Events) != 1 || rec.Events[0].ID != "ev-afteroversize" {
		t.Fatalf("expected valid event after oversized JSONL line, got %+v", rec.Events)
	}
	if !slices.Contains(rec.Warnings, "security_events_oversized_lines_skipped") {
		t.Fatalf("expected oversized line warning, got %+v", rec.Warnings)
	}
	if len(rec.Commands) != 1 || rec.Commands[0].Status != "expired" {
		t.Fatalf("expected derived expired status in response, got %+v", rec.Commands)
	}
	h.cmdMu.Lock()
	inMemStatus := h.commands[0].Status
	h.cmdMu.Unlock()
	if inMemStatus != "pending" {
		t.Fatalf("GET /records must not mutate in-memory command status, got %q", inMemStatus)
	}
	afterBytes, err := os.ReadFile(cmdsFile)
	if err != nil || !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("GET /records must not modify commands.json on disk")
	}
}

func TestNodeRecordsMultiNodeBatchAuditAndIndependentDispositions(t *testing.T) {
	adminPass := syntheticTestCredential(15)
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, adminPass)}}
	off := false
	cfg.Hub.AutoArchiveScanNoise = &off
	cfg.Hub.AutoArchiveVerifiedDeploy = &off
	cfg.Hub.AutoArchiveBanned = &off

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h.Handler())
	defer srv.Close()

	now := time.Now().UTC()
	postJSON := func(path string, body any) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s status=%d", path, resp.StatusCode)
		}
	}

	// Register 12 nodes (exceeds the 8-node sample in detail string) and send 1 P2 event each.
	for i := 1; i <= 12; i++ {
		id := "node-" + string(rune('a'+i-1))
		postJSON("/api/v1/heartbeat", model.Heartbeat{NodeID: id, Alias: id, SupportsCommands: true})
		postJSON("/api/v1/events", model.EventBatch{
			NodeID: id,
			Events: []model.Event{{
				At:       now.Add(-time.Duration(20-i) * time.Minute),
				Rule:     "WEBSHELL_DROP",
				Severity: model.P2,
				Message:  "deploy on " + id,
			}},
		})
	}

	// Login and batch-resolve ALL 12 P2 alerts in one call.
	loginBody, _ := json.Marshal(testLoginPayload{Username: "admin", Credential: adminPass})
	loginResp, err := srv.Client().Post(srv.URL+"/api/v1/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatal(err)
	}
	var cookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == "vpsguard_session" {
			cookie = c
			break
		}
	}
	loginResp.Body.Close()
	if cookie == nil {
		t.Fatalf("missing session cookie")
	}

	batchBody, _ := json.Marshal(map[string]any{
		"filter":     map[string]any{"severities": []string{"P2"}, "current_statuses": []string{"open"}},
		"status":     "resolved",
		"resolution": "normal_deploy",
	})
	putReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/v1/alerts/status", bytes.NewReader(batchBody))
	putReq.AddCookie(cookie)
	putReq.Header.Set("X-VPSGuard-Action", "1")
	putReq.Header.Set("Content-Type", "application/json")
	putResp, err := srv.Client().Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("batch resolve status=%d", putResp.StatusCode)
	}

	// Add 10 newer open events on node-l (12th node) so limit=3 caps Events before the older resolved P2.
	newer := make([]model.Event, 0, 10)
	for i := 0; i < 10; i++ {
		newer = append(newer, model.Event{
			At:       now.Add(time.Duration(i+1) * time.Second),
			Rule:     "SCAN_404",
			Severity: model.P1,
			TargetIP: "198.51.100.12",
			Message:  "newer open scan",
		})
	}
	postJSON("/api/v1/events", model.EventBatch{NodeID: "node-l", Events: newer})

	// Query node-l with status=pending&limit=3:
	// 1) Structured audit MUST match node-l even though node-l was the 12th node in the batch.
	// 2) Dispositions MUST still contain the older resolved P2 even though Events is capped & filtered to pending.
	gReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/nodes/node-l/records?status=pending&limit=3", nil)
	gReq.AddCookie(cookie)
	gResp, err := srv.Client().Do(gReq)
	if err != nil {
		t.Fatal(err)
	}
	var rec NodeRecordsResponse
	if err := json.NewDecoder(gResp.Body).Decode(&rec); err != nil {
		t.Fatal(err)
	}
	gResp.Body.Close()

	if gResp.StatusCode != http.StatusOK {
		t.Fatalf("node-l records status=%d", gResp.StatusCode)
	}
	if len(rec.Events) != 3 || rec.Truncated == nil || !rec.Truncated.Events {
		t.Fatalf("expected 3 truncated pending events, got len=%d trunc=%+v", len(rec.Events), rec.Truncated)
	}
	if len(rec.Dispositions) != 1 || rec.Dispositions[0].Severity != model.P2 || rec.Dispositions[0].Status != AlertResolved {
		t.Fatalf("expected older resolved P2 preserved in independent dispositions list, got %+v", rec.Dispositions)
	}
	foundBatchAudit := false
	for _, a := range rec.Audits {
		if a.Action == "ALERT_STATUS_UPDATED" && slices.Contains(a.Nodes, "node-l") {
			foundBatchAudit = true
			break
		}
	}
	if !foundBatchAudit {
		t.Fatalf("expected structured ALERT_STATUS_UPDATED audit for 12th node node-l, got %+v", rec.Audits)
	}

	// Also verify WITHOUT status filter: limit=3 pushes older resolved P2 out of Events, yet Dispositions still returns it.
	gReq2, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/nodes/node-l/records?limit=3", nil)
	gReq2.AddCookie(cookie)
	gResp2, err := srv.Client().Do(gReq2)
	if err != nil {
		t.Fatal(err)
	}
	var rec2 NodeRecordsResponse
	if err := json.NewDecoder(gResp2.Body).Decode(&rec2); err != nil {
		t.Fatal(err)
	}
	gResp2.Body.Close()
	if gResp2.StatusCode != http.StatusOK {
		t.Fatalf("unfiltered limit=3 status=%d", gResp2.StatusCode)
	}
	if len(rec2.Events) != 3 || rec2.Truncated == nil || !rec2.Truncated.Events {
		t.Fatalf("expected 3 truncated events, got len=%d trunc=%+v", len(rec2.Events), rec2.Truncated)
	}
	for _, ev := range rec2.Events {
		if ev.Severity == model.P2 {
			t.Fatalf("expected older resolved P2 to be outside latest-3 events window")
		}
	}
	if len(rec2.Dispositions) != 1 || rec2.Dispositions[0].Severity != model.P2 || rec2.Dispositions[0].Status != AlertResolved {
		t.Fatalf("expected older resolved P2 preserved in dispositions even when pushed out of events window, got %+v", rec2.Dispositions)
	}
}

func TestReadJSONLLinesBoundedRawByteBudgetAndCRLF(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sample.jsonl")
	// Exact CRLF content: "aaa\r\nbbb\r\n" = 10 raw bytes.
	content := []byte("aaa\r\nbbb\r\n")
	if err := os.WriteFile(p, content, 0600); err != nil {
		t.Fatal(err)
	}

	// Exact budget (10 bytes): must read both lines with budgetHit=false.
	var exactLines []string
	skipped, budgetHit, err := readJSONLLinesBoundedMax(t.Context(), p, int64(len(content)), func(b []byte) {
		exactLines = append(exactLines, string(b))
	})
	if err != nil || skipped != 0 || budgetHit {
		t.Fatalf("exact budget: err=%v skipped=%d budgetHit=%v", err, skipped, budgetHit)
	}
	if !slices.Equal(exactLines, []string{"aaa", "bbb"}) {
		t.Fatalf("exact budget lines=%v", exactLines)
	}

	// File larger than budget (10 bytes > 9 bytes): tail-seek skips split first line and returns newest complete line "bbb" with budgetHit=true.
	var tailLines []string
	_, budgetHit, err = readJSONLLinesBoundedMax(t.Context(), p, int64(len(content)-1), func(b []byte) {
		tailLines = append(tailLines, string(b))
	})
	if err != nil || !budgetHit || !slices.Equal(tailLines, []string{"bbb"}) {
		t.Fatalf("tail budget: expected budgetHit=true and newest line [bbb], got err=%v budgetHit=%v lines=%v", err, budgetHit, tailLines)
	}

	// Non-seekable stream over budget (9 bytes): drops truncated trailing line "bbb\r" and keeps only "aaa" with budgetHit=true.
	var streamLines []string
	_, budgetHit, err = readJSONLLinesReader(t.Context(), bytes.NewReader(content), int64(len(content)-1), func(b []byte) {
		streamLines = append(streamLines, string(b))
	})
	if err != nil || !budgetHit || !slices.Equal(streamLines, []string{"aaa"}) {
		t.Fatalf("stream over budget: expected budgetHit=true and lines=[aaa], got err=%v budgetHit=%v lines=%v", err, budgetHit, streamLines)
	}

	// Real EOF without trailing newline: must preserve the final line with budgetHit=false.
	p2 := filepath.Join(dir, "no_newline.jsonl")
	content2 := []byte("aaa\r\nbbb")
	if err := os.WriteFile(p2, content2, 0600); err != nil {
		t.Fatal(err)
	}
	var eofLines []string
	_, budgetHit, err = readJSONLLinesBoundedMax(t.Context(), p2, int64(len(content2)), func(b []byte) {
		eofLines = append(eofLines, string(b))
	})
	if err != nil || budgetHit || !slices.Equal(eofLines, []string{"aaa", "bbb"}) {
		t.Fatalf("real EOF no newline: err=%v budgetHit=%v lines=%v", err, budgetHit, eofLines)
	}

	// Non-EOF read error after a complete line + partial line: must discard partial line and return error.
	errBoom := errors.New("disk read boom")
	errReader := &failAfterReader{data: []byte("aaa\npartial"), err: errBoom}
	var errLines []string
	_, _, err = readJSONLLinesReader(t.Context(), errReader, 1024, func(b []byte) {
		errLines = append(errLines, string(b))
	})
	if !errors.Is(err, errBoom) || !slices.Equal(errLines, []string{"aaa"}) {
		t.Fatalf("read error: expected errBoom and lines=[aaa], got err=%v lines=%v", err, errLines)
	}
}

type failAfterReader struct {
	data []byte
	pos  int
	err  error
}

func (f *failAfterReader) Read(p []byte) (int, error) {
	if f.pos < len(f.data) {
		n := copy(p, f.data[f.pos:])
		f.pos += n
		return n, nil
	}
	return 0, f.err
}

func TestNodeRecordsSearchMatchesAllowlistWarningCopy(t *testing.T) {
	event := NodeRecordEvent{OverviewEvent: OverviewEvent{Event: model.Event{
		Rule: "HUB_ALLOWLIST_INVALID", Message: "Hub allowlist missing or invalid: live bans suspended until a verified sync",
	}}}
	for _, query := range []string{
		"白名单同步异常", "探针缺少可用的中控白名单", "已暂停新增实际封禁", "同步日志", "同步成功后会恢复",
		"hub allowlist invalid", "the probe has no usable hub allowlist", "has paused new live bans", "the sync logs", "live bans resume after a verified sync",
	} {
		if !eventMatchesQuery(event, query, nil) {
			t.Errorf("allowlist warning is missing from search results for %q", query)
		}
	}
	event.Rule = "NODE_OFFLINE"
	if eventMatchesQuery(event, "白名单同步异常", nil) {
		t.Error("allowlist search matched an unrelated rule")
	}
}
