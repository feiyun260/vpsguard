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

func TestAllowlistSuppressionSyncAndPermanentBan(t *testing.T) {
	adminPass := syntheticTestCredential(15)
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, adminPass)}}

	h, err := Open(cfg)
	if err != nil {
		t.Fatalf("open hub: %v", err)
	}
	handler := h.Handler()

	// Seed node-1 via heartbeat (empty allowlist -> 204).
	hbRaw, _ := json.Marshal(model.Heartbeat{NodeID: "node-1", Alias: "Web1", SupportsCommands: true})
	hbReq := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", strings.NewReader(string(hbRaw)))
	hbReq.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	hbRec := httptest.NewRecorder()
	handler.ServeHTTP(hbRec, hbReq)
	if hbRec.Code != http.StatusNoContent {
		t.Fatalf("initial heartbeat expected 204, got %d", hbRec.Code)
	}

	// Admin login.
	loginW := httptest.NewRecorder()
	handler.ServeHTTP(loginW, httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(testRequestJSON(t, testLoginPayload{Username: "admin", Credential: adminPass}))))
	cookie := loginW.Result().Cookies()[0]

	// Overly broad CIDR MUST be rejected.
	badReq := httptest.NewRequest(http.MethodPost, "/api/v1/settings/allowlist", strings.NewReader(`{"cidr":"0.0.0.0/0","note":"too broad"}`))
	badReq.Header.Set("X-VPSGuard-Action", "1")
	badReq.AddCookie(cookie)
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 0.0.0.0/0, got %d %s", badRec.Code, badRec.Body.String())
	}

	// Add valid allowlist IP.
	addReq := httptest.NewRequest(http.MethodPost, "/api/v1/settings/allowlist", strings.NewReader(`{"cidr":"198.51.100.42","note":"Office egress"}`))
	addReq.Header.Set("X-VPSGuard-Action", "1")
	addReq.AddCookie(cookie)
	addRec := httptest.NewRecorder()
	handler.ServeHTTP(addRec, addReq)
	if addRec.Code != http.StatusCreated {
		t.Fatalf("add allowlist failed: %d %s", addRec.Code, addRec.Body.String())
	}
	var addOut struct {
		Entry AllowlistEntry `json:"entry"`
	}
	if err := json.Unmarshal(addRec.Body.Bytes(), &addOut); err != nil || addOut.Entry.CIDR != "198.51.100.42" {
		t.Fatalf("unexpected add output: %s %v", addRec.Body.String(), err)
	}

	// Duplicate returns 409.
	dupReq := httptest.NewRequest(http.MethodPost, "/api/v1/settings/allowlist", strings.NewReader(`{"cidr":"198.51.100.42"}`))
	dupReq.Header.Set("X-VPSGuard-Action", "1")
	dupReq.AddCookie(cookie)
	dupRec := httptest.NewRecorder()
	handler.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate allowlist entry, got %d", dupRec.Code)
	}

	// Allowlisted IP MUST be rejected from remote ban.
	banAllowReq := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/node-1/actions", strings.NewReader(`{"action":"ban","target_ip":"198.51.100.42","ttl":"permanent"}`))
	banAllowReq.Header.Set("X-VPSGuard-Action", "1")
	banAllowReq.AddCookie(cookie)
	banAllowRec := httptest.NewRecorder()
	handler.ServeHTTP(banAllowRec, banAllowReq)
	if banAllowRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 banning allowlisted IP, got %d %s", banAllowRec.Code, banAllowRec.Body.String())
	}

	// Events from allowlisted IP MUST be suppressed; non-allowlisted events pass through.
	now := time.Now().UTC()
	evRaw, _ := json.Marshal(model.EventBatch{
		NodeID: "node-1",
		Events: []model.Event{
			{At: now, Rule: "RCE", Severity: model.P0, TargetIP: "198.51.100.42", Message: "trusted probe"},
			{At: now, Rule: "RCE", Severity: model.P0, TargetIP: "198.51.100.99", Message: "real scanner"},
		},
	})
	evReq := httptest.NewRequest(http.MethodPost, "/api/v1/events", strings.NewReader(string(evRaw)))
	evReq.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	evRec := httptest.NewRecorder()
	handler.ServeHTTP(evRec, evReq)
	if evRec.Code != http.StatusNoContent {
		t.Fatalf("events post failed: %d %s", evRec.Code, evRec.Body.String())
	}
	ov := h.snapshot(now)
	if len(ov.Events) != 1 || ov.Events[0].TargetIP != "198.51.100.99" {
		t.Fatalf("allowlisted IP event was not suppressed cleanly: %+v", ov.Events)
	}

	// Queue permanent remote ban for non-allowlisted scanner IP.
	permReq := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/node-1/actions", strings.NewReader(`{"action":"ban","target_ip":"198.51.100.99","ttl":"permanent","reason":"repeat scanner"}`))
	permReq.Header.Set("X-VPSGuard-Action", "1")
	permReq.AddCookie(cookie)
	permRec := httptest.NewRecorder()
	handler.ServeHTTP(permRec, permReq)
	if permRec.Code != http.StatusCreated || !strings.Contains(permRec.Body.String(), `"ttl":"permanent"`) {
		t.Fatalf("permanent remote ban failed: %d %s", permRec.Code, permRec.Body.String())
	}

	// Node heartbeat syncs both the permanent ban command AND allowlist.
	hb2Rec := httptest.NewRecorder()
	hb2Req := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", strings.NewReader(string(hbRaw)))
	hb2Req.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	handler.ServeHTTP(hb2Rec, hb2Req)
	if hb2Rec.Code != http.StatusOK {
		t.Fatalf("heartbeat expected 200 with allowlist + command, got %d", hb2Rec.Code)
	}
	var hbResp model.HeartbeatResponse
	if err := json.Unmarshal(hb2Rec.Body.Bytes(), &hbResp); err != nil {
		t.Fatalf("decode heartbeat response: %v", err)
	}
	if !hbResp.SyncAllowlist || hbResp.AllowlistVersion == "" || len(hbResp.Allowlist) != 1 || hbResp.Allowlist[0] != "198.51.100.42" {
		t.Fatalf("unexpected allowlist sync payload: %+v", hbResp)
	}
	if len(hbResp.Commands) != 1 || hbResp.Commands[0].TTL != "permanent" {
		t.Fatalf("unexpected remote command: %+v", hbResp.Commands)
	}

	// Ack permanent ban and report Permanent: true ban snapshot.
	ackRaw, _ := json.Marshal(model.CommandAck{
		NodeID:    "node-1",
		CommandID: hbResp.Commands[0].ID,
		Status:    "applied",
		Message:   "banned via ufw",
		Bans: []model.Ban{{
			IP:        "198.51.100.99",
			Reason:    "repeat scanner",
			Rule:      "REMOTE_BAN",
			CreatedAt: now,
			Permanent: true,
			Backend:   "ufw",
		}},
	})
	ackReq := httptest.NewRequest(http.MethodPost, "/api/v1/commands/ack", strings.NewReader(string(ackRaw)))
	ackReq.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	ackRec := httptest.NewRecorder()
	handler.ServeHTTP(ackRec, ackReq)
	if ackRec.Code != http.StatusNoContent {
		t.Fatalf("ack permanent ban failed: %d %s", ackRec.Code, ackRec.Body.String())
	}

	// Next heartbeat with matching allowlist_version and Permanent ban returns 204!
	hbSyncRaw, _ := json.Marshal(model.Heartbeat{
		NodeID:           "node-1",
		Alias:            "Web1",
		SupportsCommands: true,
		AllowlistVersion: hbResp.AllowlistVersion,
		Bans: []model.Ban{{
			IP:        "198.51.100.99",
			Reason:    "repeat scanner",
			Rule:      "REMOTE_BAN",
			CreatedAt: now,
			Permanent: true,
			Backend:   "ufw",
		}},
	})
	hb3Req := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", strings.NewReader(string(hbSyncRaw)))
	hb3Req.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	hb3Rec := httptest.NewRecorder()
	handler.ServeHTTP(hb3Rec, hb3Req)
	if hb3Rec.Code != http.StatusNoContent {
		t.Fatalf("synced heartbeat expected 204, got %d %s", hb3Rec.Code, hb3Rec.Body.String())
	}

	// Delete allowlist entry -> node heartbeat gets sync_allowlist=true with empty allowlist.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/settings/allowlist/"+addOut.Entry.ID, nil)
	delReq.Header.Set("X-VPSGuard-Action", "1")
	delReq.AddCookie(cookie)
	delRec := httptest.NewRecorder()
	handler.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete allowlist failed: %d %s", delRec.Code, delRec.Body.String())
	}
	hb4Req := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", strings.NewReader(string(hbSyncRaw)))
	hb4Req.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	hb4Rec := httptest.NewRecorder()
	handler.ServeHTTP(hb4Rec, hb4Req)
	if hb4Rec.Code != http.StatusOK {
		t.Fatalf("post-delete heartbeat expected 200 sync, got %d", hb4Rec.Code)
	}
	var hb4Resp model.HeartbeatResponse
	if err := json.Unmarshal(hb4Rec.Body.Bytes(), &hb4Resp); err != nil || !hb4Resp.SyncAllowlist || hb4Resp.AllowlistVersion != "" || len(hb4Resp.Allowlist) != 0 {
		t.Fatalf("expected empty allowlist sync after delete, got %+v err=%v", hb4Resp, err)
	}
}
