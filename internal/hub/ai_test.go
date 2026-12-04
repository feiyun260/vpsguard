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

func TestAIProvidersSSRFProtocolsTriageAndBudget(t *testing.T) {
	// Spin up local mock endpoints for OpenAI, Anthropic, and Gemini protocols.
	mockAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/chat/completions"):
			if r.Header.Get("Authorization") != "Bearer testkey01" {
				http.Error(w, "bad auth", http.StatusUnauthorized)
				return
			}
			var body struct {
				Messages []struct{ Content string } `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Messages) > 1 && body.Messages[1].Content == "Ping" {
				_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"OK"}}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verdict\":\"true_positive\",\"confidence\":\"high\",\"summary\":\"Confirmed SQL injection probe against API endpoint.\",\"suggested_resolution\":\"blocked_ip\",\"suggested_status\":\"resolved\",\"steps\":[\"Verify firewall ban\",\"Inspect web access logs\"]}"}}]}`))
		case strings.HasSuffix(r.URL.Path, "/messages"):
			if r.Header.Get("x-api-key") != "antkey01" || r.Header.Get("anthropic-version") == "" {
				http.Error(w, "bad auth", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"content":[{"type":"text","text":"{\"verdict\":\"likely_false_positive\",\"confidence\":\"medium\",\"summary\":\"Routine deploy update.\",\"suggested_resolution\":\"normal_deploy\",\"suggested_status\":\"resolved\",\"steps\":[\"Confirm release commit\"]}"}]}`))
		case strings.Contains(r.URL.Path, ":generateContent"):
			if r.URL.RawQuery != "" || r.Header.Get("x-goog-api-key") != "gemkey01" {
				http.Error(w, "gemini key must be header-only", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"{\"verdict\":\"suspicious\",\"confidence\":\"medium\",\"summary\":\"Suspicious scanner traffic.\",\"suggested_resolution\":\"false_positive\",\"suggested_status\":\"ignored\",\"steps\":[\"Monitor source IP\"]}"}]}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockAI.Close()

	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, "testpass")}}
	cfg.Hub.AllowLocalAIURLs = []string{mockAI.URL}

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler := h.Handler()

	// Seed one node + two alerts via write token.
	now := time.Now().UTC()
	hbRaw, _ := json.Marshal(model.Heartbeat{NodeID: "node-1", Alias: "Edge API"})
	reqHB := httptest.NewRequest("POST", "/api/v1/heartbeat", strings.NewReader(string(hbRaw)))
	reqHB.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	wHB := httptest.NewRecorder()
	handler.ServeHTTP(wHB, reqHB)
	if wHB.Code != http.StatusNoContent {
		t.Fatalf("heartbeat failed: %d", wHB.Code)
	}
	evRaw, _ := json.Marshal(model.EventBatch{
		NodeID: "node-1",
		Events: []model.Event{
			{At: now.Add(-2 * time.Minute), Rule: "SQLI", Severity: model.P0, TargetIP: "198.51.100.12", Message: "SQLi attempt"},
			{At: now.Add(-1 * time.Minute), Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.13", Message: "404 scan"},
		},
	})
	reqEv := httptest.NewRequest("POST", "/api/v1/events", strings.NewReader(string(evRaw)))
	reqEv.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	wEv := httptest.NewRecorder()
	handler.ServeHTTP(wEv, reqEv)
	if wEv.Code != http.StatusNoContent {
		t.Fatalf("events failed: %d", wEv.Code)
	}

	// Admin login.
	loginW := httptest.NewRecorder()
	handler.ServeHTTP(loginW, httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(`{"username":"admin","password":"testpass"}`)))
	if loginW.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginW.Code)
	}
	var cookie *http.Cookie
	for _, c := range loginW.Result().Cookies() {
		if c.Name == "vpsguard_session" {
			cookie = c
		}
	}

	adminJSON := func(method, path string, body any, want int) *httptest.ResponseRecorder {
		t.Helper()
		var raw string
		if body != nil {
			b, _ := json.Marshal(body)
			raw = string(b)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(raw))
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

	// Default AI state is off (ai_ready=false).
	ov0W := adminJSON("GET", "/api/v1/overview", nil, http.StatusOK)
	var ov0 Overview
	if err := json.Unmarshal(ov0W.Body.Bytes(), &ov0); err != nil || ov0.AIReady {
		t.Fatalf("expected ai_ready=false by default: %+v %v", ov0, err)
	}
	p0ID := ov0.Events[1].ID
	p1ID := ov0.Events[0].ID

	// SSRF guard blocks metadata & non-allowlisted local addresses.
	adminJSON("POST", "/api/v1/settings/ai/providers", map[string]any{
		"name": "Bad Meta", "protocol": "openai", "base_url": "http://169.254.169.254/latest", "model": "gpt-4o-mini",
	}, http.StatusBadRequest)
	adminJSON("POST", "/api/v1/settings/ai/providers", map[string]any{
		"name": "Bad Local", "protocol": "openai", "base_url": "http://127.0.0.1:9999/v1", "model": "gpt-4o-mini",
	}, http.StatusBadRequest)

	// Read-only token cannot mutate AI providers.
	roReq := httptest.NewRequest("POST", "/api/v1/settings/ai/providers", strings.NewReader(`{"name":"x","protocol":"openai","base_url":"https://api.openai.com/v1","model":"gpt-4o-mini"}`))
	roReq.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
	roReq.Header.Set("X-VPSGuard-Action", "1")
	roW := httptest.NewRecorder()
	handler.ServeHTTP(roW, roReq)
	if roW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read token AI mutation, got %d", roW.Code)
	}

	// Create OpenAI, Anthropic, and Gemini providers against allowlisted mock server.
	w1 := adminJSON("POST", "/api/v1/settings/ai/providers", map[string]any{
		"name": "OpenAI Mock", "preset": "openai", "protocol": "openai",
		"base_url": mockAI.URL + "/v1", "api_key": "testkey01", "model": "gpt-4o-mini",
	}, http.StatusCreated)
	if strings.Contains(w1.Body.String(), "testkey01") {
		t.Fatal("API key plaintext leaked in response")
	}
	var cfgResp struct {
		Providers []aiProviderView `json:"providers"`
	}
	_ = json.Unmarshal(w1.Body.Bytes(), &cfgResp)
	oaiID := cfgResp.Providers[0].ID

	w2 := adminJSON("POST", "/api/v1/settings/ai/providers", map[string]any{
		"name": "Anthropic Mock", "preset": "anthropic", "protocol": "anthropic",
		"base_url": mockAI.URL + "/v1", "api_key": "antkey01", "model": "claude-3-5-haiku-latest",
	}, http.StatusCreated)
	_ = json.Unmarshal(w2.Body.Bytes(), &cfgResp)
	antID := cfgResp.Providers[1].ID

	w3 := adminJSON("POST", "/api/v1/settings/ai/providers", map[string]any{
		"name": "Gemini Mock", "preset": "gemini", "protocol": "gemini",
		"base_url": mockAI.URL + "/v1beta", "api_key": "gemkey01", "model": "gemini-2.0-flash",
	}, http.StatusCreated)
	_ = json.Unmarshal(w3.Body.Bytes(), &cfgResp)
	gemID := cfgResp.Providers[2].ID

	// Update provider with blank api_key preserves saved key.
	adminJSON("PUT", "/api/v1/settings/ai/providers/"+oaiID, map[string]any{
		"name": "OpenAI Primary", "preset": "openai", "protocol": "openai",
		"base_url": mockAI.URL + "/v1", "api_key": "", "model": "gpt-4o-mini", "enabled": true,
	}, http.StatusOK)

	// Connectivity test succeeds on preserved key.
	testW := adminJSON("POST", "/api/v1/settings/ai/providers/"+oaiID+"/test", map[string]any{}, http.StatusOK)
	if !strings.Contains(testW.Body.String(), `"ok":true`) {
		t.Fatalf("expected ok connectivity test, got %s", testW.Body.String())
	}

	// Set tight hourly cap = 3 to test budget fuse after 3 analyses.
	adminJSON("PUT", "/api/v1/settings/ai", map[string]any{
		"default_provider_id": oaiID, "auto_analyze": false, "auto_severities": []string{"P0"}, "max_per_hour": 3, "language": "zh-CN",
	}, http.StatusOK)

	// 1) Analyze P0 with default OpenAI provider.
	an1 := adminJSON("POST", "/api/v1/alerts/"+p0ID+"/analyze", map[string]any{}, http.StatusOK)
	if !strings.Contains(an1.Body.String(), `"verdict":"true_positive"`) || !strings.Contains(an1.Body.String(), `"suggested_res":"blocked_ip"`) {
		t.Fatalf("unexpected OpenAI triage: %s", an1.Body.String())
	}
	// 2) Re-analyze P0 with Anthropic provider (force=true).
	an2 := adminJSON("POST", "/api/v1/alerts/"+p0ID+"/analyze", map[string]any{"provider_id": antID, "force": true}, http.StatusOK)
	if !strings.Contains(an2.Body.String(), `"verdict":"likely_false_positive"`) {
		t.Fatalf("unexpected Anthropic triage: %s", an2.Body.String())
	}
	// 3) Analyze P1 with Gemini provider (verifies header-only auth).
	an3 := adminJSON("POST", "/api/v1/alerts/"+p1ID+"/analyze", map[string]any{"provider_id": gemID}, http.StatusOK)
	if !strings.Contains(an3.Body.String(), `"verdict":"suspicious"`) {
		t.Fatalf("unexpected Gemini triage: %s", an3.Body.String())
	}
	// 4) Fourth call exceeds max_per_hour=3 -> 429 rate limited.
	adminJSON("POST", "/api/v1/alerts/"+p1ID+"/analyze", map[string]any{"force": true}, http.StatusTooManyRequests)

	// Reopen Hub and verify AI config + triage persisted and alert status remained untouched ("open").
	reopened, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ov1 := reopened.snapshot(now)
	if !ov1.AIReady {
		t.Fatal("expected ai_ready=true after reopen")
	}
	foundTriaged := 0
	for _, ev := range ov1.Events {
		if ev.Status != AlertOpen {
			t.Fatalf("AI triage must not mutate alert status automatically: %+v", ev)
		}
		if ev.AI != nil && ev.AI.Summary != "" {
			foundTriaged++
		}
	}
	if foundTriaged != 2 {
		t.Fatalf("expected 2 persisted AI triages, got %d", foundTriaged)
	}

	// Verify security audit captured AI config changes.
	secRows := readAudit(reopened.auditPath("security"))
	seen := map[string]bool{}
	for _, r := range secRows {
		seen[r.Action] = true
	}
	for _, want := range []string{"AI_PROVIDER_CREATED", "AI_PROVIDER_UPDATED", "AI_PROVIDER_TESTED", "AI_SETTINGS_UPDATED"} {
		if !seen[want] {
			t.Fatalf("missing security audit action %s", want)
		}
	}
}
