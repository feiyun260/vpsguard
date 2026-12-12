package hub

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func makeTestPasswordHash(t *testing.T, password string) string {
	t.Helper()
	salt := []byte("0123456789abcdef")
	dk, err := pbkdf2.Key(sha256.New, password, salt, 100000, 32)
	if err != nil {
		t.Fatal(err)
	}
	return "pbkdf2-sha256$100000$" + hex.EncodeToString(salt) + "$" + hex.EncodeToString(dk)
}

func TestGroupsCRUDAssignPersistenceAndFallback(t *testing.T) {
	adminPass := syntheticTestCredential(15)
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, adminPass)}}

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler := h.Handler()

	// Report three nodes in non-lexicographic order, one with agent default group.
	for _, hb := range []model.Heartbeat{
		{NodeID: "node-10", Alias: "Node Ten"},
		{NodeID: "node-2", Alias: "Node Two", Group: "Edge Nodes"},
		{NodeID: "node-1", Alias: "Node One"},
	} {
		raw, _ := json.Marshal(hb)
		req := httptest.NewRequest("POST", "/api/v1/heartbeat", strings.NewReader(string(raw)))
		req.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("heartbeat %s: %d %s", hb.NodeID, w.Code, w.Body.String())
		}
	}

	// Reject invalid heartbeat group with control characters.
	badHB, _ := json.Marshal(model.Heartbeat{NodeID: "node-1", Group: "bad\ngroup"})
	badReq := httptest.NewRequest("POST", "/api/v1/heartbeat", strings.NewReader(string(badHB)))
	badReq.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	badW := httptest.NewRecorder()
	handler.ServeHTTP(badW, badReq)
	if badW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid heartbeat group, got %d", badW.Code)
	}

	// Read-only token cannot mutate groups when password login is enabled.
	roReq := httptest.NewRequest("POST", "/api/v1/settings/groups", strings.NewReader(`{"name":"Cluster A"}`))
	roReq.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
	roReq.Header.Set("X-VPSGuard-Action", "1")
	roW := httptest.NewRecorder()
	handler.ServeHTTP(roW, roReq)
	if roW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read token mutation, got %d", roW.Code)
	}

	// Sign in as admin to obtain session cookie.
	loginReq := httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(testRequestJSON(t, testLoginPayload{Username: "admin", Credential: adminPass})))
	loginW := httptest.NewRecorder()
	handler.ServeHTTP(loginW, loginReq)
	if loginW.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", loginW.Code, loginW.Body.String())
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

	// Create groups and reject case-insensitive duplicate.
	w := adminCall("POST", "/api/v1/settings/groups", `{"name":"Core API"}`, http.StatusCreated)
	var gd groupsData
	if err := json.Unmarshal(w.Body.Bytes(), &gd); err != nil || len(gd.Groups) != 1 || gd.Groups[0].Name != "Core API" {
		t.Fatalf("create group response: %s %v", w.Body.String(), err)
	}
	coreID := gd.Groups[0].ID

	adminCall("POST", "/api/v1/settings/groups", `{"name":"core api"}`, http.StatusConflict)
	adminCall("POST", "/api/v1/settings/groups", `{"name":"   "}`, http.StatusBadRequest)

	w = adminCall("POST", "/api/v1/settings/groups", `{"name":"Data Tier"}`, http.StatusCreated)
	if err := json.Unmarshal(w.Body.Bytes(), &gd); err != nil || len(gd.Groups) != 2 {
		t.Fatalf("second group response: %s %v", w.Body.String(), err)
	}
	dataID := gd.Groups[1].ID

	// Batch assign node-1 and node-10 to Core API, and explicitly ungroup node-2 (overriding agent group).
	adminCall("PUT", "/api/v1/settings/groups/assign", `{"group_id":"`+coreID+`","node_ids":["node-1","node-10"]}`, http.StatusOK)
	adminCall("PUT", "/api/v1/settings/groups/assign", `{"group_id":"","node_ids":["node-2"]}`, http.StatusOK)

	// Rename Core API -> Production Core.
	adminCall("PUT", "/api/v1/settings/groups/"+coreID, `{"name":"Production Core"}`, http.StatusOK)

	// Overview should return natural node order (node-1, node-2, node-10) and resolved groups.
	ovW := adminCall("GET", "/api/v1/overview", "", http.StatusOK)
	var ov Overview
	if err := json.Unmarshal(ovW.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	if len(ov.Nodes) != 3 || ov.Nodes[0].NodeID != "node-1" || ov.Nodes[1].NodeID != "node-2" || ov.Nodes[2].NodeID != "node-10" {
		t.Fatalf("unexpected natural order: %+v", ov.Nodes)
	}
	if ov.Nodes[0].Group != "Production Core" || ov.Nodes[0].GroupID != coreID || ov.Nodes[0].GroupSource != "hub" {
		t.Fatalf("node-1 group mismatch: %+v", ov.Nodes[0])
	}
	if ov.Nodes[1].Group != "" || ov.Nodes[1].GroupID != "" || ov.Nodes[1].GroupSource != "hub" {
		t.Fatalf("node-2 explicit ungroup failed to override agent group: %+v", ov.Nodes[1])
	}
	if ov.Nodes[2].Group != "Production Core" {
		t.Fatalf("node-10 group mismatch: %+v", ov.Nodes[2])
	}

	// Reset node-2 should restore agent reported group.
	adminCall("PUT", "/api/v1/settings/groups/assign", `{"node_ids":["node-2"],"reset":true}`, http.StatusOK)
	ov = h.snapshot(time.Now())
	if ov.Nodes[1].Group != "Edge Nodes" || ov.Nodes[1].GroupSource != "agent" {
		t.Fatalf("node-2 reset did not restore agent group: %+v", ov.Nodes[1])
	}

	// Reopen hub and verify persistence.
	reopened, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ov = reopened.snapshot(time.Now())
	if len(ov.Groups) != 2 || ov.Nodes[0].Group != "Production Core" {
		t.Fatalf("groups did not persist across restart: %+v", ov)
	}

	// Delete group clears assignments referencing it.
	handler = reopened.Handler()
	adminCall("DELETE", "/api/v1/settings/groups/"+coreID, "", http.StatusOK)
	adminCall("DELETE", "/api/v1/settings/groups/"+dataID, "", http.StatusOK)
	ov = reopened.snapshot(time.Now())
	if len(ov.Groups) != 0 || ov.Nodes[0].Group != "" || ov.Nodes[2].Group != "" {
		t.Fatalf("group deletion did not clear assignments: %+v", ov)
	}

	// Verify audit trail recorded group actions.
	auditRows := readAudit(reopened.auditPath("normal"))
	seenActions := map[string]bool{}
	for _, row := range auditRows {
		seenActions[row.Action] = true
	}
	for _, wantAction := range []string{"GROUP_CREATED", "GROUP_UPDATED", "GROUP_DELETED", "NODE_GROUP_ASSIGNED"} {
		if !seenActions[wantAction] {
			t.Fatalf("missing audit action %s in %+v", wantAction, seenActions)
		}
	}
}
