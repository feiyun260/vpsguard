package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func TestAIProvidersSSRFProtocolsTriageAndBudget(t *testing.T) {
	adminPass := syntheticTestCredential(15)
	openAIKey := syntheticTestCredential(15)
	anthropicKey := syntheticTestCredential(18)
	geminiKey := syntheticTestCredential(15)
	// Spin up local mock endpoints for OpenAI, Anthropic, and Gemini protocols.
	mockAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/chat/completions"):
			if r.Header.Get("Authorization") != "Bearer "+openAIKey {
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
			if r.Header.Get("x-api-key") != anthropicKey || r.Header.Get("anthropic-version") == "" {
				http.Error(w, "bad auth", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"content":[{"type":"text","text":"{\"verdict\":\"likely_false_positive\",\"confidence\":\"medium\",\"summary\":\"Routine deploy update.\",\"suggested_resolution\":\"normal_deploy\",\"suggested_status\":\"resolved\",\"steps\":[\"Confirm release commit\"]}"}]}`))
		case strings.Contains(r.URL.Path, ":generateContent"):
			if r.URL.RawQuery != "" || r.Header.Get("x-goog-api-key") != geminiKey {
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
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, adminPass)}}
	cfg.Hub.AllowLocalAIURLs = []string{mockAI.URL}
	// Keep scan fixtures open so these tests exercise the AI path.
	cfg.Hub.AutoArchiveScanNoise = new(bool)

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
	handler.ServeHTTP(loginW, httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(testRequestJSON(t, testLoginPayload{Username: "admin", Credential: adminPass}))))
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
	w1 := adminJSON("POST", "/api/v1/settings/ai/providers", testAIRequest{
		Name: "OpenAI Mock", Preset: "openai", Protocol: "openai",
		BaseURL: mockAI.URL + "/v1", Credential: openAIKey, Model: "gpt-4o-mini",
	}, http.StatusCreated)
	if strings.Contains(w1.Body.String(), openAIKey) {
		t.Fatal("API key plaintext leaked in response")
	}
	var cfgResp struct {
		Providers []aiProviderView `json:"providers"`
	}
	_ = json.Unmarshal(w1.Body.Bytes(), &cfgResp)
	oaiID := cfgResp.Providers[0].ID

	w2 := adminJSON("POST", "/api/v1/settings/ai/providers", testAIRequest{
		Name: "Anthropic Mock", Preset: "anthropic", Protocol: "anthropic",
		BaseURL: mockAI.URL + "/v1", Credential: anthropicKey, Model: "claude-3-5-haiku-latest",
	}, http.StatusCreated)
	_ = json.Unmarshal(w2.Body.Bytes(), &cfgResp)
	antID := cfgResp.Providers[1].ID

	w3 := adminJSON("POST", "/api/v1/settings/ai/providers", testAIRequest{
		Name: "Gemini Mock", Preset: "gemini", Protocol: "gemini",
		BaseURL: mockAI.URL + "/v1beta", Credential: geminiKey, Model: "gemini-2.0-flash",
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

func TestAIListModelsProtocolsAutoV1AndSecurity(t *testing.T) {
	adminPass := syntheticTestCredential(15)
	openAIKey := syntheticTestCredential(15)
	anthropicKey := syntheticTestCredential(18)
	geminiKey := syntheticTestCredential(15)
	mockA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/models" && r.Header.Get("Authorization") == "Bearer "+openAIKey:
			_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4o-mini"},{"id":"deepseek-chat"},{"id":"gpt-4o-mini"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/models" && r.Header.Get("x-api-key") == anthropicKey:
			_, _ = w.Write([]byte(`{"data":[{"id":"claude-3-5-sonnet-latest"},{"id":"claude-3-5-haiku-latest"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1beta/models" && r.Header.Get("x-goog-api-key") == geminiKey:
			_, _ = w.Write([]byte(`{"models":[{"name":"models/gemini-2.5-flash","supportedGenerationMethods":["generateContent"]},{"name":"models/text-embedding-004","supportedGenerationMethods":["embedContent"]}]}`))
		default:
			http.Error(w, "unauthorized or not found", http.StatusUnauthorized)
		}
	}))
	defer mockA.Close()

	var otherHostGotAuth string
	mockB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHostGotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"other-model"}]}`))
	}))
	defer mockB.Close()

	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, adminPass)}}
	cfg.Hub.AllowLocalAIURLs = []string{mockA.URL, mockB.URL}

	h, err := Open(cfg)
	if err != nil {
		t.Fatalf("open hub: %v", err)
	}
	handler := h.Handler()
	loginW := httptest.NewRecorder()
	handler.ServeHTTP(loginW, httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(testRequestJSON(t, testLoginPayload{Username: "admin", Credential: adminPass}))))
	if loginW.Code != http.StatusOK || len(loginW.Result().Cookies()) == 0 {
		t.Fatalf("login failed: %d", loginW.Code)
	}
	cookie := loginW.Result().Cookies()[0]

	postModels := func(body string) *httptest.ResponseRecorder {
		h.aiMu.Lock()
		h.aiLastModels = time.Time{}
		h.aiMu.Unlock()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/settings/ai/models", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-VPSGuard-Action", "1")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Read-only bearer token must be rejected.
	roReq := httptest.NewRequest(http.MethodPost, "/api/v1/settings/ai/models", strings.NewReader(testRequestJSON(t, testAIRequest{Protocol: "openai", BaseURL: mockA.URL, Credential: openAIKey})))
	roReq.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
	roReq.Header.Set("X-VPSGuard-Action", "1")
	roRec := httptest.NewRecorder()
	handler.ServeHTTP(roRec, roReq)
	if roRec.Code != http.StatusForbidden {
		t.Fatalf("read token expected 403, got %d", roRec.Code)
	}

	// 2. SSRF private/loopback URL outside allow_local_ai_urls must be rejected.
	ssrfRec := postModels(testRequestJSON(t, testAIRequest{Protocol: "openai", BaseURL: "http://169.254.169.254/latest", Credential: openAIKey}))
	if ssrfRec.Code != http.StatusBadRequest {
		t.Fatalf("ssrf expected 400, got %d: %s", ssrfRec.Code, ssrfRec.Body.String())
	}

	// 3. Bare OpenAI host auto-discovers /v1/models and returns suggested_base_url + deduped sorted models.
	rec := postModels(testRequestJSON(t, testAIRequest{Protocol: "openai", BaseURL: mockA.URL, Credential: openAIKey}))
	if rec.Code != http.StatusOK {
		t.Fatalf("openai models status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		OK               bool     `json:"ok"`
		Models           []string `json:"models"`
		SuggestedBaseURL string   `json:"suggested_base_url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || !out.OK {
		t.Fatalf("unexpected response: %s", rec.Body.String())
	}
	if out.SuggestedBaseURL != mockA.URL+"/v1" {
		t.Fatalf("expected suggested_base_url=%s/v1, got %q", mockA.URL, out.SuggestedBaseURL)
	}
	if len(out.Models) != 2 || out.Models[0] != "deepseek-chat" || out.Models[1] != "gpt-4o-mini" {
		t.Fatalf("unexpected openai models: %#v", out.Models)
	}

	// 4. Anthropic /v1/models works.
	antRec := postModels(testRequestJSON(t, testAIRequest{Protocol: "anthropic", BaseURL: mockA.URL, Credential: anthropicKey}))
	if antRec.Code != http.StatusOK || !strings.Contains(antRec.Body.String(), "claude-3-5-sonnet-latest") {
		t.Fatalf("anthropic models failed: %d %s", antRec.Code, antRec.Body.String())
	}

	// 5. Gemini filters generateContent models and strips models/ prefix.
	gemRec := postModels(testRequestJSON(t, testAIRequest{Protocol: "gemini", BaseURL: mockA.URL, Credential: geminiKey}))
	if gemRec.Code != http.StatusOK {
		t.Fatalf("gemini models status=%d body=%s", gemRec.Code, gemRec.Body.String())
	}
	var gemOut struct {
		OK               bool     `json:"ok"`
		Models           []string `json:"models"`
		SuggestedBaseURL string   `json:"suggested_base_url"`
	}
	_ = json.Unmarshal(gemRec.Body.Bytes(), &gemOut)
	if !gemOut.OK || len(gemOut.Models) != 1 || gemOut.Models[0] != "gemini-2.5-flash" || gemOut.SuggestedBaseURL != mockA.URL+"/v1beta" {
		t.Fatalf("unexpected gemini models: %#v", gemOut)
	}

	// 6. Create provider on mockA; verify same-origin key reuse works, while cross-origin to mockB NEVER leaks stored key.
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/settings/ai/providers", strings.NewReader(testRequestJSON(t, testAIRequest{Name: "MockA", Preset: "custom", Protocol: "openai", BaseURL: mockA.URL + "/v1", Credential: openAIKey, Model: "gpt-4o-mini", Enabled: true})))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("X-VPSGuard-Action", "1")
	createReq.AddCookie(cookie)
	createRec := httptest.NewRecorder()
	handler.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create provider failed: %d %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		Providers []aiProviderView `json:"providers"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	pid := created.Providers[0].ID

	sameRec := postModels(`{"provider_id":"` + pid + `","protocol":"openai","base_url":"` + mockA.URL + `/v1"}`)
	if sameRec.Code != http.StatusOK || !strings.Contains(sameRec.Body.String(), "gpt-4o-mini") {
		t.Fatalf("same-origin stored key reuse failed: %d %s", sameRec.Code, sameRec.Body.String())
	}

	otherHostGotAuth = ""
	_ = postModels(`{"provider_id":"` + pid + `","protocol":"openai","base_url":"` + mockB.URL + `"}`)
	if otherHostGotAuth != "" {
		t.Fatalf("cross-origin request leaked stored Authorization header: %q", otherHostGotAuth)
	}
}

func TestAIAutoDismissRequiresBlockedEvidenceForSensitiveProbes(t *testing.T) {
	triage := AITriage{Verdict: "routine_noise", Confidence: "high", SuggestedAct: "resolved", SuggestedRes: "false_positive"}
	for _, tc := range []struct {
		rule   string
		status int
		want   bool
	}{
		{"SSH_BRUTE", 404, false},
		{"ADMIN_BRUTE", 403, false},
		{"SENSITIVE_PROBE", -1, false},
		{"SENSITIVE_PROBE", 200, false},
		{"SENSITIVE_PROBE", 499, false},
		{"SENSITIVE_PROBE", 404, true},
		{"SENSITIVE_PROBE", 405, true},
		{"SCAN_404", -1, true},
	} {
		t.Run(fmt.Sprintf("%s/%d", tc.rule, tc.status), func(t *testing.T) {
			ev := model.Event{Rule: tc.rule, Severity: model.P1}
			if tc.status >= 0 {
				ev.Evidence = &model.EventEvidence{Status: tc.status}
			}
			if _, _, ok := canAutoDismissLowRisk(ev, triage); ok != tc.want {
				t.Fatalf("AI auto-dismiss = %t, want %t", ok, tc.want)
			}
		})
	}
}

func TestAIAutoDismissResolution(t *testing.T) {
	scan := model.Event{Rule: "SCAN_404", Severity: model.P1}
	scan404 := model.Event{Rule: "SCAN_404", Severity: model.P1, Evidence: &model.EventEvidence{Status: 404}}
	scan403 := model.Event{Rule: "SCAN_404", Severity: model.P1, Evidence: &model.EventEvidence{Status: 403}}
	script := model.Event{Rule: "WEBSHELL_DROP", Severity: model.P2}
	passedScan := model.Event{Rule: "SCAN_404", Severity: model.P1, Evidence: &model.EventEvidence{Status: 200}}
	for _, tc := range []struct {
		name, verdict, suggestion, status, want string
		ev                                      model.Event
	}{
		{"legacy scan missing", "routine_noise", "", "resolved", "verified_safe", scan},
		{"routine invalid with HTTP 404", "routine_noise", "invalid", "ignored", "blocked_scan", scan404},
		{"false positive missing", "likely_false_positive", "", "ignored", "false_positive", scan},
		{"false positive invalid", "likely_false_positive", "invalid", "resolved", "false_positive", scan},
		{"legacy scan explicit blocked scan", "routine_noise", "blocked_scan", "resolved", "verified_safe", scan},
		{"legacy scan false positive", "likely_false_positive", "blocked_scan", "ignored", "false_positive", scan},
		{"explicit blocked scan with HTTP 403", "routine_noise", "blocked_scan", "resolved", "blocked_scan", scan403},
		{"explicit other", "routine_noise", "other", "resolved", "other", scan},
		{"script missing", "routine_noise", "", "resolved", "verified_safe", script},
		{"script explicit blocked scan", "routine_noise", "blocked_scan", "resolved", "verified_safe", script},
		{"script false positive", "likely_false_positive", "blocked_scan", "ignored", "false_positive", script},
		{"scan without block", "routine_noise", "blocked_scan", "resolved", "verified_safe", passedScan},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := fmt.Sprintf(`{"verdict":%q,"confidence":"high","summary":"Review","suggested_resolution":%q,"suggested_status":%q}`, tc.verdict, tc.suggestion, tc.status)
			triage, err := parseAITriage(raw, AIProvider{})
			if err != nil {
				t.Fatal(err)
			}
			if got := normalizeAITriageForEvent(tc.ev, triage).SuggestedRes; got != tc.want {
				t.Fatalf("normalized suggestion = %q, want %q", got, tc.want)
			}
			if status, res, ok := canAutoDismissLowRisk(tc.ev, triage); !ok || status != AlertStatus(tc.status) || res != tc.want {
				t.Fatalf("auto-dismiss = %q/%q (%t), want %s/%s", status, res, ok, tc.status, tc.want)
			}
		})
	}
}

func TestAIAutoResolveLowRiskAndBatchGuardrails(t *testing.T) {
	adminPass := syntheticTestCredential(15)
	openAIKey := syntheticTestCredential(15)
	mockAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var body struct {
			Messages []struct{ Content string } `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		userMsg := ""
		if len(body.Messages) > 1 {
			userMsg = body.Messages[1].Content
		}
		switch {
		case strings.Contains(userMsg, "SCAN_404"):
			// P1 routine noise with high confidence -> eligible for auto-dismiss.
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verdict\":\"routine_noise\",\"confidence\":\"high\",\"summary\":\"公网机器人在瞎扫目录，不用管。\",\"suggested_resolution\":\"invalid\",\"suggested_status\":\"resolved\",\"steps\":[\"无需人工操作\"]}"}}]}`))
		case strings.Contains(userMsg, "SENSITIVE_PROBE"):
			// P1 medium confidence -> MUST stay open for human review.
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verdict\":\"suspicious\",\"confidence\":\"medium\",\"summary\":\"有人反复探测敏感文件，建议看一眼。\",\"suggested_resolution\":\"other\",\"suggested_status\":\"investigating\",\"steps\":[\"核对网站目录权限\"]}"}}]}`))
		case strings.Contains(userMsg, "SQLI"):
			// Maliciously tries to auto-dismiss P0 -> Go code MUST hard-block auto-dismiss!
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verdict\":\"routine_noise\",\"confidence\":\"high\",\"summary\":\"试图误导关闭 P0。\",\"suggested_resolution\":\"verified_safe\",\"suggested_status\":\"resolved\",\"steps\":[\"忽略\"]}"}}]}`))
		default:
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"OK"}}]}`))
		}
	}))
	defer mockAI.Close()

	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, adminPass)}}
	cfg.Hub.AllowLocalAIURLs = []string{mockAI.URL}
	// Keep scan fixtures open so these tests exercise the AI path.
	cfg.Hub.AutoArchiveScanNoise = new(bool)

	h, err := Open(cfg)
	if err != nil {
		t.Fatalf("open hub: %v", err)
	}
	handler := h.Handler()

	// Seed 3 alerts: P1 SCAN_404, P1 SENSITIVE_PROBE, P0 SQLI.
	now := time.Now().UTC()
	hbRaw, _ := json.Marshal(model.Heartbeat{NodeID: "node-1", Alias: "Web1"})
	reqHB := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", strings.NewReader(string(hbRaw)))
	reqHB.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	handler.ServeHTTP(httptest.NewRecorder(), reqHB)

	evRaw, _ := json.Marshal(model.EventBatch{
		NodeID: "node-1",
		Events: []model.Event{
			{At: now.Add(-3 * time.Minute), Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.1", Message: "Repeated HTTP 404", Evidence: &model.EventEvidence{Status: 404}},
			{At: now.Add(-2 * time.Minute), Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.2", Message: "Sensitive path probe"},
			{At: now.Add(-1 * time.Minute), Rule: "SQLI", Severity: model.P0, TargetIP: "198.51.100.3", Message: "SQL injection signature"},
		},
	})
	reqEv := httptest.NewRequest(http.MethodPost, "/api/v1/events", strings.NewReader(string(evRaw)))
	reqEv.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	handler.ServeHTTP(httptest.NewRecorder(), reqEv)

	loginW := httptest.NewRecorder()
	handler.ServeHTTP(loginW, httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(testRequestJSON(t, testLoginPayload{Username: "admin", Credential: adminPass}))))
	cookie := loginW.Result().Cookies()[0]

	// Add provider + enable auto_resolve_low_risk.
	pReq := httptest.NewRequest(http.MethodPost, "/api/v1/settings/ai/providers", strings.NewReader(testRequestJSON(t, testAIRequest{Name: "MockAI", Preset: "custom", Protocol: "openai", BaseURL: mockAI.URL, Credential: openAIKey, Model: "mock-1", Enabled: true})))
	pReq.Header.Set("X-VPSGuard-Action", "1")
	pReq.AddCookie(cookie)
	pRec := httptest.NewRecorder()
	handler.ServeHTTP(pRec, pReq)
	if pRec.Code != http.StatusCreated {
		t.Fatalf("create provider: %d %s", pRec.Code, pRec.Body.String())
	}

	sReq := httptest.NewRequest(http.MethodPut, "/api/v1/settings/ai", strings.NewReader(`{"auto_resolve_low_risk":true,"max_per_hour":10}`))
	sReq.Header.Set("X-VPSGuard-Action", "1")
	sReq.AddCookie(cookie)
	sRec := httptest.NewRecorder()
	handler.ServeHTTP(sRec, sReq)
	if sRec.Code != http.StatusOK || !strings.Contains(sRec.Body.String(), `"auto_resolve_low_risk":true`) {
		t.Fatalf("update settings: %d %s", sRec.Code, sRec.Body.String())
	}

	// Run batch AI triage.
	bReq := httptest.NewRequest(http.MethodPost, "/api/v1/alerts/analyze-batch", strings.NewReader(`{"limit":10,"auto_resolve_low_risk":true}`))
	bReq.Header.Set("X-VPSGuard-Action", "1")
	bReq.AddCookie(cookie)
	bRec := httptest.NewRecorder()
	handler.ServeHTTP(bRec, bReq)
	if bRec.Code != http.StatusOK {
		t.Fatalf("batch triage failed: %d %s", bRec.Code, bRec.Body.String())
	}
	var bOut struct {
		Processed        int  `json:"processed"`
		AutoHandled      int  `json:"auto_handled"`
		NeedsHuman       int  `json:"needs_human"`
		RemainingPending int  `json:"remaining_pending"`
		BudgetReached    bool `json:"budget_reached"`
	}
	if err := json.Unmarshal(bRec.Body.Bytes(), &bOut); err != nil {
		t.Fatalf("decode batch: %v", err)
	}
	if bOut.Processed != 3 || bOut.AutoHandled != 1 || bOut.NeedsHuman != 2 || bOut.RemainingPending != 2 {
		t.Fatalf("unexpected batch result: %+v", bOut)
	}

	// Verify overview statuses: SCAN_404 auto-resolved, SENSITIVE_PROBE open, P0 SQLI MUST stay open!
	ovReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	ovReq.AddCookie(cookie)
	ovRec := httptest.NewRecorder()
	handler.ServeHTTP(ovRec, ovReq)
	var ov struct {
		Events []OverviewEvent `json:"events"`
	}
	if err := json.Unmarshal(ovRec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	byRule := map[string]OverviewEvent{}
	for _, ev := range ov.Events {
		byRule[ev.Rule] = ev
	}
	if byRule["SCAN_404"].Status != AlertResolved || byRule["SCAN_404"].Resolution != "blocked_scan" || byRule["SCAN_404"].AI == nil || !byRule["SCAN_404"].AI.AutoHandled {
		t.Fatalf("expected P1 SCAN_404 auto-resolved, got %+v", byRule["SCAN_404"])
	}
	if byRule["SENSITIVE_PROBE"].Status != AlertOpen || byRule["SENSITIVE_PROBE"].AI == nil || byRule["SENSITIVE_PROBE"].AI.AutoHandled {
		t.Fatalf("expected P1 SENSITIVE_PROBE kept open for human, got %+v", byRule["SENSITIVE_PROBE"])
	}
	if byRule["SQLI"].Status != AlertOpen || byRule["SQLI"].AI == nil || byRule["SQLI"].AI.AutoHandled || byRule["SQLI"].AI.SuggestedAct != "investigating" {
		t.Fatalf("SECURITY VIOLATION: P0 SQLI must NEVER be auto-dismissed, got %+v", byRule["SQLI"])
	}

	scan := byRule["SCAN_404"]
	req := httptest.NewRequest(http.MethodPost, "/api/v1/alerts/"+scan.ID+"/analyze", strings.NewReader(`{}`))
	req.Header.Set("X-VPSGuard-Action", "1")
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	var result struct{ Triage AITriage }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil ||
		result.Triage.SuggestedRes != scan.Resolution || scan.AI.SuggestedRes != scan.Resolution {
		t.Fatalf("suggestion differs from saved disposition %q: overview=%q analyze=%d %s", scan.Resolution, scan.AI.SuggestedRes, w.Code, w.Body)
	}

}

func TestAIUpstreamHTMLErrorIsSummarized(t *testing.T) {
	adminPass := syntheticTestCredential(15)
	openAIKey := syntheticTestCredential(15)
	nginx504 := "<html>\r\n<head><title>504 Gateway Time-out</title></head>\r\n<body>\r\n<center><h1>504 Gateway Time-out</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n<!-- a padding to disable MSIE and Chrome friendly error page -->"
	mockAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusGatewayTimeout)
		_, _ = w.Write([]byte(nginx504))
	}))
	defer mockAI.Close()

	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, adminPass)}}
	cfg.Hub.AllowLocalAIURLs = []string{mockAI.URL}
	// Keep scan fixtures open so these tests exercise the AI path.
	cfg.Hub.AutoArchiveScanNoise = new(bool)

	h, err := Open(cfg)
	if err != nil {
		t.Fatalf("open hub: %v", err)
	}
	handler := h.Handler()

	now := time.Now().UTC()
	hbRaw, _ := json.Marshal(model.Heartbeat{NodeID: "node-1", Alias: "Web1"})
	reqHB := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", strings.NewReader(string(hbRaw)))
	reqHB.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	handler.ServeHTTP(httptest.NewRecorder(), reqHB)

	evRaw, _ := json.Marshal(model.EventBatch{
		NodeID: "node-1",
		Events: []model.Event{
			{At: now, Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.9", Message: "Repeated HTTP 404"},
		},
	})
	reqEv := httptest.NewRequest(http.MethodPost, "/api/v1/events", strings.NewReader(string(evRaw)))
	reqEv.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	handler.ServeHTTP(httptest.NewRecorder(), reqEv)

	loginW := httptest.NewRecorder()
	handler.ServeHTTP(loginW, httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(testRequestJSON(t, testLoginPayload{Username: "admin", Credential: adminPass}))))
	cookie := loginW.Result().Cookies()[0]

	pReq := httptest.NewRequest(http.MethodPost, "/api/v1/settings/ai/providers", strings.NewReader(testRequestJSON(t, testAIRequest{Name: "Mock504", Preset: "custom", Protocol: "openai", BaseURL: mockAI.URL, Credential: openAIKey, Model: "mock-1", Enabled: true})))
	pReq.Header.Set("X-VPSGuard-Action", "1")
	pReq.AddCookie(cookie)
	pRec := httptest.NewRecorder()
	handler.ServeHTTP(pRec, pReq)
	if pRec.Code != http.StatusCreated {
		t.Fatalf("create provider: %d %s", pRec.Code, pRec.Body.String())
	}

	bReq := httptest.NewRequest(http.MethodPost, "/api/v1/alerts/analyze-batch", strings.NewReader(`{"limit":5}`))
	bReq.Header.Set("X-VPSGuard-Action", "1")
	bReq.AddCookie(cookie)
	bRec := httptest.NewRecorder()
	handler.ServeHTTP(bRec, bReq)
	if bRec.Code != http.StatusOK {
		t.Fatalf("batch request status = %d, body = %s", bRec.Code, bRec.Body.String())
	}
	var bOut struct {
		Failed int    `json:"failed"`
		Error  string `json:"error"`
	}
	if err := json.Unmarshal(bRec.Body.Bytes(), &bOut); err != nil {
		t.Fatalf("decode batch: %v", err)
	}
	if bOut.Failed != 1 {
		t.Fatalf("expected failed=1, got %+v", bOut)
	}
	if strings.Contains(strings.ToLower(bOut.Error), "<html") || strings.Contains(bOut.Error, "padding") {
		t.Fatalf("expected raw HTML to be stripped from error, got %q", bOut.Error)
	}
	if !strings.Contains(bOut.Error, "504 Gateway Time-out") {
		t.Fatalf("expected concise 504 title summary, got %q", bOut.Error)
	}
}

func TestAIBatchRespectsSoftBudgetAndReturnsPartial(t *testing.T) {
	adminPass := syntheticTestCredential(15)
	openAIKey := syntheticTestCredential(15)
	origSoft, origHard := aiBatchSoftBudget, aiBatchHardTimeout
	aiBatchSoftBudget = 80 * time.Millisecond
	aiBatchHardTimeout = 400 * time.Millisecond
	defer func() {
		aiBatchSoftBudget = origSoft
		aiBatchHardTimeout = origHard
	}()

	mockAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(110 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verdict\":\"routine_noise\",\"confidence\":\"high\",\"summary\":\"常规扫描，无需处理。\",\"suggested_resolution\":\"verified_safe\",\"suggested_status\":\"resolved\",\"steps\":[\"无需操作\"]}"}}]}`))
	}))
	defer mockAI.Close()

	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, adminPass)}}
	cfg.Hub.AllowLocalAIURLs = []string{mockAI.URL}
	// Keep scan fixtures open so these tests exercise the AI path.
	cfg.Hub.AutoArchiveScanNoise = new(bool)

	h, err := Open(cfg)
	if err != nil {
		t.Fatalf("open hub: %v", err)
	}
	handler := h.Handler()

	now := time.Now().UTC()
	hbRaw, _ := json.Marshal(model.Heartbeat{NodeID: "node-1", Alias: "Web1"})
	reqHB := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat", strings.NewReader(string(hbRaw)))
	reqHB.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	handler.ServeHTTP(httptest.NewRecorder(), reqHB)

	events := make([]model.Event, 0, 6)
	for i := range 6 {
		events = append(events, model.Event{
			At:       now.Add(-time.Duration(i+1) * time.Minute),
			Rule:     "SCAN_404",
			Severity: model.P1,
			TargetIP: "198.51.100." + string(rune('1'+i)),
			Message:  "Repeated HTTP 404",
		})
	}
	evRaw, _ := json.Marshal(model.EventBatch{NodeID: "node-1", Events: events})
	reqEv := httptest.NewRequest(http.MethodPost, "/api/v1/events", strings.NewReader(string(evRaw)))
	reqEv.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	handler.ServeHTTP(httptest.NewRecorder(), reqEv)

	loginW := httptest.NewRecorder()
	handler.ServeHTTP(loginW, httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(testRequestJSON(t, testLoginPayload{Username: "admin", Credential: adminPass}))))
	cookie := loginW.Result().Cookies()[0]

	pReq := httptest.NewRequest(http.MethodPost, "/api/v1/settings/ai/providers", strings.NewReader(testRequestJSON(t, testAIRequest{Name: "SlowMock", Preset: "custom", Protocol: "openai", BaseURL: mockAI.URL, Credential: openAIKey, Model: "mock-1", Enabled: true})))
	pReq.Header.Set("X-VPSGuard-Action", "1")
	pReq.AddCookie(cookie)
	pRec := httptest.NewRecorder()
	handler.ServeHTTP(pRec, pReq)
	if pRec.Code != http.StatusCreated {
		t.Fatalf("create provider: %d %s", pRec.Code, pRec.Body.String())
	}

	bReq := httptest.NewRequest(http.MethodPost, "/api/v1/alerts/analyze-batch", strings.NewReader(`{"limit":10,"auto_resolve_low_risk":true}`))
	bReq.Header.Set("X-VPSGuard-Action", "1")
	bReq.AddCookie(cookie)
	bRec := httptest.NewRecorder()
	handler.ServeHTTP(bRec, bReq)
	if bRec.Code != http.StatusOK {
		t.Fatalf("batch request status = %d, body = %s", bRec.Code, bRec.Body.String())
	}
	var bOut struct {
		Processed        int  `json:"processed"`
		AutoHandled      int  `json:"auto_handled"`
		Failed           int  `json:"failed"`
		RemainingPending int  `json:"remaining_pending"`
		Partial          bool `json:"partial"`
	}
	if err := json.Unmarshal(bRec.Body.Bytes(), &bOut); err != nil {
		t.Fatalf("decode batch: %v", err)
	}
	if !bOut.Partial {
		t.Fatalf("expected partial=true when soft budget exceeded, got %+v", bOut)
	}
	if bOut.Processed != 3 || bOut.AutoHandled != 3 || bOut.Failed != 0 || bOut.RemainingPending != 3 {
		t.Fatalf("expected first wave of 3 to succeed cleanly and stop before wave 2, got %+v", bOut)
	}
}

func TestAutoAITimeoutIsolation(t *testing.T) {
	if aiRequestTimeout != 30*time.Second || aiAutoRequestTimeout != 90*time.Second || aiBatchSoftBudget != 35*time.Second || aiBatchHardTimeout != 48*time.Second {
		t.Fatal("AI timeout defaults changed")
	}
	oldSync, oldAuto := aiRequestTimeout, aiAutoRequestTimeout
	aiRequestTimeout, aiAutoRequestTimeout = 80*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { aiRequestTimeout, aiAutoRequestTimeout = oldSync, oldAuto })
	canceled := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		delay := 160 * time.Millisecond
		if strings.Contains(string(b), "SLOW_AUTO") {
			delay = 600 * time.Millisecond
		}
		select {
		case <-time.After(delay):
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"verdict\":\"suspicious\",\"confidence\":\"medium\",\"summary\":\"Review\",\"suggested_resolution\":\"false_positive\",\"suggested_status\":\"ignored\",\"steps\":[]}"}}]}`))
		case <-r.Context().Done():
			canceled <- struct{}{}
		}
	}))
	defer srv.Close()
	h, cookie, _ := makeAdminHub(t, nil)
	h.cfg.Hub.AllowLocalAIURLs = []string{srv.URL}
	h.aiCfg = AIConfig{Providers: []AIProvider{{ID: "test", Name: "test", Protocol: "openai", BaseURL: srv.URL, Model: "test", Enabled: true}}, AutoAnalyze: true, AutoSeverities: []string{"P0"}, MaxPerHour: 30}
	h.state.Events = []model.Event{{ID: "sync-event", Severity: model.P0}}
	handler := h.Handler()
	call := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(`{}`))
		req.AddCookie(cookie)
		req.Header.Set("X-VPSGuard-Action", "1")
		w := httptest.NewRecorder()
		start := time.Now()
		handler.ServeHTTP(w, req)
		if elapsed := time.Since(start); elapsed < 50*time.Millisecond || elapsed > 250*time.Millisecond {
			t.Errorf("unexpected synchronous timeout %s", elapsed)
		}
		return w
	}
	if w := call("/api/v1/alerts/sync-event/analyze"); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "deadline exceeded") {
		t.Fatalf("analyze: %d %s", w.Code, w.Body.String())
	}
	if w := call("/api/v1/settings/ai/providers/test/test"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ok":false`) || !strings.Contains(w.Body.String(), "deadline exceeded") {
		t.Fatalf("test provider: %d %s", w.Code, w.Body.String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	errs := make(chan error, 2)
	go func() { defer close(done); h.aiWorker(ctx, func(err error) { errs <- err }) }()
	defer func() { cancel(); <-done }()
	h.enqueueAutoAI([]model.Event{{ID: "auto-event", Severity: model.P0}})
	deadline := time.After(time.Second)
	for {
		h.aiMu.Lock()
		_, ok := h.aiTriages["auto-event"]
		h.aiMu.Unlock()
		if ok {
			break
		}
		select {
		case <-deadline:
			t.Fatal("auto request did not finish")
		case <-time.After(10 * time.Millisecond):
		}
	}
	h.enqueueAutoAI([]model.Event{{ID: "slow-event", Rule: "SLOW_AUTO", Severity: model.P0}})
	select {
	case err := <-errs:
		if !strings.Contains(err.Error(), "deadline exceeded") {
			t.Fatalf("auto cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("auto request was not canceled")
	}
	for range 3 {
		select {
		case <-canceled:
		case <-time.After(time.Second):
			t.Fatal("server did not observe cancellation")
		}
	}
}

type testAIRequest struct {
	Name       string `json:"name,omitempty"`
	Preset     string `json:"preset,omitempty"`
	Protocol   string `json:"protocol"`
	BaseURL    string `json:"base_url"`
	Credential string `json:"api_key"`
	Model      string `json:"model,omitempty"`
	Enabled    bool   `json:"enabled,omitempty"`
}
