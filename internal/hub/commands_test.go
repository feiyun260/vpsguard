package hub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/detector"
	"vpsguard/internal/model"
)

func TestDetectorEvidenceAndSanitization(t *testing.T) {
	cfg := config.Defaults()
	now := time.Date(2026, 12, 4, 2, 49, 0, 0, time.FixedZone("CST", 8*3600))
	net := detector.Network{Config: cfg, Counters: map[string]detector.Counter{}}

	line := `198.51.100.44 - - [04/Dec/2026:02:48:55 +0800] "GET /index.php?token=fake-query-token&s=1%27%20UNION%20SELECT%201 HTTP/2.0" 200 86 "-" "curl/8.0"`
	evs := net.Web(line, now)
	if len(evs) != 1 || evs[0].Rule != detector.SQLI {
		t.Fatalf("expected 1 SQLI event, got %+v", evs)
	}
	if evs[0].Evidence == nil {
		t.Fatalf("expected evidence on SQLI event")
	}
	if evs[0].Evidence.Method != "GET" || evs[0].Evidence.Status != 200 || evs[0].Evidence.Bytes != 86 {
		t.Fatalf("unexpected evidence metadata: %+v", evs[0].Evidence)
	}
	if strings.Contains(evs[0].Evidence.Path, "fake-query-token") || !strings.Contains(evs[0].Evidence.Path, "token=[REDACTED]") {
		t.Fatalf("token was not redacted in evidence path: %q", evs[0].Evidence.Path)
	}
}

func TestRemoteNodeActionsHeartbeatCompatibilityAndAck(t *testing.T) {
	adminPass := syntheticTestCredential(15)
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.NodeTokens = map[string]string{
		"node-1": strings.Repeat("a", 32),
		"node-2": strings.Repeat("b", 32),
	}
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, adminPass)}}

	h, err := Open(cfg)
	if err != nil {
		t.Fatalf("open hub: %v", err)
	}
	handler := h.Handler()

	// Seed node-1 as legacy agent first (no supports_commands).
	hbLegacy := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", strings.NewReader(`{"node_id":"node-1","alias":"Web1","bans":[]}`))
	hbLegacy.Header.Set("Authorization", "Bearer "+cfg.Hub.NodeTokens["node-1"])
	recHB := httptest.NewRecorder()
	handler.ServeHTTP(recHB, hbLegacy)
	if recHB.Code != http.StatusNoContent {
		t.Fatalf("legacy heartbeat expected 204, got %d", recHB.Code)
	}

	// Admin login.
	loginW := httptest.NewRecorder()
	handler.ServeHTTP(loginW, httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(testRequestJSON(t, testLoginPayload{Username: "admin", Credential: adminPass}))))
	cookie := loginW.Result().Cookies()[0]

	// 1. Read token cannot queue remote actions.
	roReq := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/node-1/actions", strings.NewReader(`{"action":"ban","target_ip":"198.51.100.55","ttl":"1h"}`))
	roReq.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
	roReq.Header.Set("X-VPSGuard-Action", "1")
	roRec := httptest.NewRecorder()
	handler.ServeHTTP(roRec, roReq)
	if roRec.Code != http.StatusForbidden {
		t.Fatalf("read token expected 403, got %d", roRec.Code)
	}

	// 2. Protected private/loopback/CGNAT IPs must be rejected at Hub before queueing.
	for _, badIP := range []string{"127.0.0.1", "10.0.0.5", "192.168.1.2", "100.64.0.9"} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/node-1/actions", strings.NewReader(`{"action":"ban","target_ip":"`+badIP+`","ttl":"1h"}`))
		req.Header.Set("X-VPSGuard-Action", "1")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("protected IP %s expected 400, got %d", badIP, rec.Code)
		}
	}

	// 3. Queue ban for public IP.
	banReq := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/node-1/actions", strings.NewReader(`{"action":"ban","target_ip":"198.51.100.55","ttl":"24h","reason":"SQLI attack"}`))
	banReq.Header.Set("X-VPSGuard-Action", "1")
	banReq.AddCookie(cookie)
	banRec := httptest.NewRecorder()
	handler.ServeHTTP(banRec, banReq)
	if banRec.Code != http.StatusCreated {
		t.Fatalf("queue ban expected 201, got %d %s", banRec.Code, banRec.Body.String())
	}
	var queued struct {
		Command model.NodeCommand `json:"command"`
	}
	_ = json.Unmarshal(banRec.Body.Bytes(), &queued)
	if queued.Command.ID == "" || queued.Command.Status != "pending" {
		t.Fatalf("unexpected queued command: %+v", queued.Command)
	}

	// 4. Legacy agent heartbeat MUST still get 204 (not 200) so old agents never fail!
	hbLegacy2 := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", strings.NewReader(`{"node_id":"node-1","alias":"Web1","bans":[]}`))
	hbLegacy2.Header.Set("Authorization", "Bearer "+cfg.Hub.NodeTokens["node-1"])
	recHB2 := httptest.NewRecorder()
	handler.ServeHTTP(recHB2, hbLegacy2)
	if recHB2.Code != http.StatusNoContent {
		t.Fatalf("legacy heartbeat with pending cmd expected 204, got %d", recHB2.Code)
	}

	// 5. v0.4.0+ agent heartbeat (supports_commands=true) gets 200 + pending command!
	hbNew := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", strings.NewReader(`{"node_id":"node-1","alias":"Web1","bans":[],"dry_run":false,"supports_commands":true}`))
	hbNew.Header.Set("Authorization", "Bearer "+cfg.Hub.NodeTokens["node-1"])
	recNew := httptest.NewRecorder()
	handler.ServeHTTP(recNew, hbNew)
	if recNew.Code != http.StatusOK {
		t.Fatalf("modern heartbeat expected 200 with commands, got %d %s", recNew.Code, recNew.Body.String())
	}
	var hbResp model.HeartbeatResponse
	if err := json.Unmarshal(recNew.Body.Bytes(), &hbResp); err != nil || len(hbResp.Commands) != 1 || hbResp.Commands[0].ID != queued.Command.ID {
		t.Fatalf("unexpected heartbeat commands response: %s", recNew.Body.String())
	}

	// 6. Node-2 token cannot ack node-1's command.
	badAck := httptest.NewRequest(http.MethodPost, "/api/v1/commands/ack", strings.NewReader(`{"node_id":"node-1","command_id":"`+queued.Command.ID+`","status":"applied"}`))
	badAck.Header.Set("Authorization", "Bearer "+cfg.Hub.NodeTokens["node-2"])
	badAckRec := httptest.NewRecorder()
	handler.ServeHTTP(badAckRec, badAck)
	if badAckRec.Code != http.StatusForbidden {
		t.Fatalf("cross-node ack expected 403, got %d", badAckRec.Code)
	}

	// 7. Node-1 acks command as applied with active ban snapshot.
	now := time.Now().UTC()
	ackPayload, _ := json.Marshal(model.CommandAck{
		NodeID:    "node-1",
		CommandID: queued.Command.ID,
		Status:    "applied",
		Message:   "banned via ufw",
		Bans: []model.Ban{{
			IP:        "198.51.100.55",
			Reason:    "SQLI attack",
			Rule:      "REMOTE_BAN",
			CreatedAt: now,
			ExpiresAt: now.Add(24 * time.Hour),
			Backend:   "ufw",
		}},
	})
	okAck := httptest.NewRequest(http.MethodPost, "/api/v1/commands/ack", strings.NewReader(string(ackPayload)))
	okAck.Header.Set("Authorization", "Bearer "+cfg.Hub.NodeTokens["node-1"])
	okAckRec := httptest.NewRecorder()
	handler.ServeHTTP(okAckRec, okAck)
	if okAckRec.Code != http.StatusNoContent {
		t.Fatalf("ack expected 204, got %d %s", okAckRec.Code, okAckRec.Body.String())
	}

	// Next heartbeat has no pending commands -> back to 204!
	hbAfter := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", strings.NewReader(`{"node_id":"node-1","alias":"Web1","bans":[],"dry_run":false,"supports_commands":true}`))
	hbAfter.Header.Set("Authorization", "Bearer "+cfg.Hub.NodeTokens["node-1"])
	recAfter := httptest.NewRecorder()
	handler.ServeHTTP(recAfter, hbAfter)
	if recAfter.Code != http.StatusNoContent {
		t.Fatalf("heartbeat after ack expected 204, got %d", recAfter.Code)
	}

	// Overview includes applied command + refreshed ban!
	ovReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	ovReq.AddCookie(cookie)
	ovRec := httptest.NewRecorder()
	handler.ServeHTTP(ovRec, ovReq)
	var ov Overview
	if err := json.Unmarshal(ovRec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if len(ov.Commands) != 1 || ov.Commands[0].Status != "applied" {
		t.Fatalf("expected applied command in overview, got %+v", ov.Commands)
	}
}
