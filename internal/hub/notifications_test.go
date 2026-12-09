package hub

import (
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func makeAdminHub(t *testing.T, allowLocal []string) (*Hub, *http.Cookie, config.Config) {
	t.Helper()
	salt := []byte("0123456789abcdef")
	dk, err := pbkdf2.Key(sha256.New, "TestPass9!", salt, 100000, 32)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.AllowLocalNotifyURLs = allowLocal
	cfg.Hub.UIUsers = []config.UIUser{{
		Username:     "admin",
		PasswordHash: "pbkdf2-sha256$100000$" + hex.EncodeToString(salt) + "$" + hex.EncodeToString(dk),
	}}
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(`{"username":"admin","password":"TestPass9!"}`))
	req.RemoteAddr = "198.51.100.10:1234"
	w := httptest.NewRecorder()
	h.Handler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("login failed: %d %s", w.Code, w.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == "vpsguard_session" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing session cookie")
	}
	return h, cookie, cfg
}

func TestNotificationsCRUDMaskingRBACAndAudit(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer srv.Close()

	h, cookie, cfg := makeAdminHub(t, []string{srv.URL + "/"})
	handler := h.Handler()

	// 1. Read-token Bearer cannot create a channel when password login is enabled.
	denyReq := httptest.NewRequest("POST", "/api/v1/settings/notifications", strings.NewReader(`{"name":"Ops","type":"feishu","url":"`+srv.URL+`/hook/supersecretvalue12345"}`))
	denyReq.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
	denyReq.Header.Set("X-VPSGuard-Action", "1")
	dw := httptest.NewRecorder()
	handler.ServeHTTP(dw, denyReq)
	if dw.Code != 401 && dw.Code != 403 {
		t.Fatalf("expected 401/403 for read-token write, got %d", dw.Code)
	}

	// 2. SSRF block on un-allowlisted private IP / cloud metadata.
	ssrfReq := httptest.NewRequest("POST", "/api/v1/settings/notifications", strings.NewReader(`{"name":"Bad","type":"webhook","url":"http://169.254.169.254/latest/meta-data"}`))
	ssrfReq.AddCookie(cookie)
	ssrfReq.Header.Set("X-VPSGuard-Action", "1")
	sw := httptest.NewRecorder()
	handler.ServeHTTP(sw, ssrfReq)
	if sw.Code != 400 {
		t.Fatalf("expected 400 for SSRF URL, got %d %s", sw.Code, sw.Body.String())
	}

	// 3. Create allowlisted Feishu channel with signing secret.
	createReq := httptest.NewRequest("POST", "/api/v1/settings/notifications", strings.NewReader(`{"name":"Ops Feishu","type":"feishu","url":"`+srv.URL+`/hook/supersecretvalue12345","secret":"sign-demo","severities":["P0","P1"],"max_per_hour":30}`))
	createReq.AddCookie(cookie)
	createReq.Header.Set("X-VPSGuard-Action", "1")
	cw := httptest.NewRecorder()
	handler.ServeHTTP(cw, createReq)
	if cw.Code != 200 {
		t.Fatalf("create failed: %d %s", cw.Code, cw.Body.String())
	}
	if strings.Contains(cw.Body.String(), "supersecretvalue12345") || strings.Contains(cw.Body.String(), "sign-demo") {
		t.Fatalf("secret leaked in GET/POST response: %s", cw.Body.String())
	}
	var resp struct {
		Channels []channelView `json:"channels"`
	}
	if err := json.Unmarshal(cw.Body.Bytes(), &resp); err != nil || len(resp.Channels) != 1 {
		t.Fatalf("bad response: %s %v", cw.Body.String(), err)
	}
	chID := resp.Channels[0].ID
	if !resp.Channels[0].SecretSet || !resp.Channels[0].URLSet {
		t.Fatalf("expected secret_set & url_set true: %+v", resp.Channels[0])
	}

	// Verify file permission 0600 and reload persistence across Hub restart.
	st, err := os.Stat(filepath.Join(cfg.StateDir, "notifications.json"))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("notifications.json stat err=%v mode=%v", err, st)
	}
	reopened, err := Open(cfg)
	if err != nil || len(reopened.channels) != 1 || reopened.channels[0].Secret != "sign-demo" {
		t.Fatalf("reopen failed: err=%v channels=%+v", err, reopened)
	}

	// 4. Update name/severities with blank URL & blank secret preserves stored credentials.
	updReq := httptest.NewRequest("PUT", "/api/v1/settings/notifications/"+chID, strings.NewReader(`{"name":"Ops Renamed","type":"feishu","severities":["P0"],"max_per_hour":10}`))
	updReq.AddCookie(cookie)
	updReq.Header.Set("X-VPSGuard-Action", "1")
	uw := httptest.NewRecorder()
	handler.ServeHTTP(uw, updReq)
	if uw.Code != 200 {
		t.Fatalf("update failed: %d %s", uw.Code, uw.Body.String())
	}
	if h.channels[0].URL != srv.URL+"/hook/supersecretvalue12345" || h.channels[0].Secret != "sign-demo" {
		t.Fatalf("update lost preserved secrets: %+v", h.channels[0])
	}

	// 5. Test endpoint delivers live test message and rate-limits rapid second click.
	testReq := httptest.NewRequest("POST", "/api/v1/settings/notifications/"+chID+"/test", strings.NewReader(`{}`))
	testReq.AddCookie(cookie)
	testReq.Header.Set("X-VPSGuard-Action", "1")
	tw := httptest.NewRecorder()
	handler.ServeHTTP(tw, testReq)
	if tw.Code != 200 || !strings.Contains(tw.Body.String(), `"ok":true`) || hits.Load() != 1 {
		t.Fatalf("test failed: code=%d body=%s hits=%d", tw.Code, tw.Body.String(), hits.Load())
	}
	testReq2 := httptest.NewRequest("POST", "/api/v1/settings/notifications/"+chID+"/test", strings.NewReader(`{}`))
	testReq2.AddCookie(cookie)
	testReq2.Header.Set("X-VPSGuard-Action", "1")
	tw2 := httptest.NewRecorder()
	handler.ServeHTTP(tw2, testReq2)
	if tw2.Code != 429 {
		t.Fatalf("expected 429 for rapid repeat test, got %d", tw2.Code)
	}

	// 6. Delete channel and verify security audit recorded all lifecycle actions without secrets.
	delReq := httptest.NewRequest("DELETE", "/api/v1/settings/notifications/"+chID, nil)
	delReq.AddCookie(cookie)
	delReq.Header.Set("X-VPSGuard-Action", "1")
	delW := httptest.NewRecorder()
	handler.ServeHTTP(delW, delReq)
	if delW.Code != 200 || len(h.channels) != 0 {
		t.Fatalf("delete failed: %d len=%d", delW.Code, len(h.channels))
	}
	auditRaw, _ := os.ReadFile(h.auditPath("security"))
	auditText := string(auditRaw)
	for _, act := range []string{"NOTIFY_CHANNEL_CREATED", "NOTIFY_CHANNEL_UPDATED", "NOTIFY_TEST", "NOTIFY_CHANNEL_DELETED"} {
		if !strings.Contains(auditText, act) {
			t.Fatalf("missing security audit action %s in %s", act, auditText)
		}
	}
	if strings.Contains(auditText, "supersecretvalue12345") || strings.Contains(auditText, "sign-demo") {
		t.Fatalf("secret leaked into audit log: %s", auditText)
	}
}

func TestHubDispatchSeverityCooldownAndHourlyFuse(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	h, _, _ := makeAdminHub(t, []string{srv.URL + "/"})
	en := true
	h.channels = []config.Channel{{
		ID:         "ch-sms",
		Name:       "SMS P0",
		Enabled:    &en,
		Type:       "sms",
		Format:     "json",
		URL:        srv.URL + "/sms",
		Severities: []string{"P0"},
		MaxPerHour: 1,
	}}
	now := time.Now().UTC()
	// P1 event must be filtered out for P0-only SMS channel.
	h.dispatchNotifications(context.Background(), []model.Event{{At: now, NodeID: "n1", Rule: "SSH_BRUTE", Severity: model.P1, TargetIP: "198.51.100.1", Message: "p1"}}, now, nil)
	if hits.Load() != 0 {
		t.Fatalf("P1 should not trigger P0-only channel, hits=%d", hits.Load())
	}
	// First P0 triggers delivery.
	p0 := model.Event{At: now, NodeID: "n1", Rule: "SQLI", Severity: model.P0, TargetIP: "198.51.100.1", Message: "sqli"}
	h.dispatchNotifications(context.Background(), []model.Event{p0}, now, nil)
	if hits.Load() != 1 {
		t.Fatalf("expected 1 hit, got %d", hits.Load())
	}
	// Duplicate P0 within 5m cooldown is suppressed.
	h.dispatchNotifications(context.Background(), []model.Event{p0}, now.Add(2*time.Minute), nil)
	if hits.Load() != 1 {
		t.Fatalf("cooldown failed, hits=%d", hits.Load())
	}
	// Distinct P0 within the same hour hits MaxPerHour=1 fuse.
	p0b := model.Event{At: now.Add(3 * time.Minute), NodeID: "n2", Rule: "RCE", Severity: model.P0, TargetIP: "198.51.100.2", Message: "rce"}
	h.dispatchNotifications(context.Background(), []model.Event{p0b}, now.Add(3*time.Minute), nil)
	if hits.Load() != 1 || h.channelState["ch-sms"].lastStatus != "rate_limited" {
		t.Fatalf("hourly fuse failed: hits=%d status=%q", hits.Load(), h.channelState["ch-sms"].lastStatus)
	}
}

func TestFeishuAppChannelCRUDAndMasking(t *testing.T) {
	h, cookie, _ := makeAdminHub(t, nil)
	handler := h.Handler()
	req := httptest.NewRequest("POST", "/api/v1/settings/notifications", strings.NewReader(`{"name":"Air App","type":"feishu","format":"app","token":"cli_demo1234","secret":"appsec01","chat_id":"oc_testchat123","severities":["P0","P1"],"max_per_hour":60}`))
	req.AddCookie(cookie)
	req.Header.Set("X-VPSGuard-Action", "1")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("create feishu app failed: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if strings.Contains(body, "cli_demo1234") || strings.Contains(body, "appsec01") || !strings.Contains(body, `"token_set":true`) || !strings.Contains(body, `"secret_set":true`) {
		t.Fatalf("bad masking in response: %s", body)
	}
	id := h.channels[0].ID
	// Update severities leaving token & secret blank preserves both credentials.
	upd := httptest.NewRequest("PUT", "/api/v1/settings/notifications/"+id, strings.NewReader(`{"name":"Air Renamed","type":"feishu","format":"app","chat_id":"oc_testchat123","severities":["P0"],"max_per_hour":30}`))
	upd.AddCookie(cookie)
	upd.Header.Set("X-VPSGuard-Action", "1")
	uw := httptest.NewRecorder()
	handler.ServeHTTP(uw, upd)
	if uw.Code != 200 || h.channels[0].Token != "cli_demo1234" || h.channels[0].Secret != "appsec01" {
		t.Fatalf("update failed or dropped creds: code=%d ch=%+v", uw.Code, h.channels[0])
	}
}

func TestLegacyP1WebshellDropNormalizedToP2(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer srv.Close()

	h, _, cfg := makeAdminHub(t, []string{srv.URL + "/"})
	en := true
	h.channels = []config.Channel{{
		ID:         "ch-feishu",
		Name:       "Feishu",
		Enabled:    &en,
		Type:       "feishu",
		URL:        srv.URL + "/hook/demo",
		Severities: []string{"P0", "P1"},
		MaxPerHour: 60,
	}}
	now := time.Now().UTC()
	payload := `{"node_id":"node-8","events":[{"at":"` + now.Format(time.RFC3339) + `","rule":"WEBSHELL_DROP","severity":"P1","message":"Recently changed executable script: \"Goods.php\""}]}`
	req := httptest.NewRequest("POST", "/api/v1/events", strings.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	w := httptest.NewRecorder()
	h.Handler().ServeHTTP(w, req)
	if w.Code != 204 {
		t.Fatalf("events status=%d body=%s", w.Code, w.Body.String())
	}
	snap := h.snapshot(now)
	if len(snap.Events) != 1 || snap.Events[0].Severity != model.P2 {
		t.Fatalf("expected P1 WEBSHELL_DROP normalized to P2, got %+v", snap.Events)
	}
	// Draining the enqueued batch must NOT notify the P0+P1 Feishu channel.
	select {
	case batch := <-h.notifyCh:
		h.dispatchNotifications(context.Background(), batch, now, nil)
	default:
		t.Fatal("expected event batch in notifyCh")
	}
	if hits.Load() != 0 {
		t.Fatalf("normalized P2 WEBSHELL_DROP must not trigger P0/P1 channel, hits=%d", hits.Load())
	}
	secPath := filepath.Join(cfg.StateDir, "security_events.jsonl")
	if _, err := os.Stat(secPath); !os.IsNotExist(err) {
		t.Fatalf("normalized P2 WEBSHELL_DROP must not write security_events.jsonl, err=%v", err)
	}
	// Real P0 WEBSHELL_DROP (dangerous function) MUST still trigger notification and security log.
	payloadP0 := `{"node_id":"node-8","events":[{"at":"` + now.Format(time.RFC3339) + `","rule":"WEBSHELL_DROP","severity":"P0","message":"Recently changed executable script contains a dangerous function: \"shell.php\""}]}`
	reqP0 := httptest.NewRequest("POST", "/api/v1/events", strings.NewReader(payloadP0))
	reqP0.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	wP0 := httptest.NewRecorder()
	h.Handler().ServeHTTP(wP0, reqP0)
	if wP0.Code != 204 {
		t.Fatalf("P0 events status=%d", wP0.Code)
	}
	batchP0 := <-h.notifyCh
	h.dispatchNotifications(context.Background(), batchP0, now, nil)
	if hits.Load() != 1 {
		t.Fatalf("expected P0 WEBSHELL_DROP to notify Feishu, hits=%d", hits.Load())
	}
	secBytes, err := os.ReadFile(secPath)
	if err != nil || !strings.Contains(string(secBytes), "shell.php") {
		t.Fatalf("expected P0 WEBSHELL_DROP recorded in security_events.jsonl, err=%v content=%s", err, string(secBytes))
	}
}

func TestHMACSMSSecretKeptAndMasked(t *testing.T) {
	original := config.Channel{ID: "sms1", Type: "sms", Format: "hmac-json", URL: "https://sms.example.com/api/v1/messages/send", Secret: "demo-" + "secret", Body: `{"message":"{{message}}"}`, Severities: []string{"P0"}, MaxPerHour: 20}
	updated := buildChannel(channelPayload{Type: "sms", Format: "hmac-json", Body: original.Body}, &original)
	if updated.Secret != original.Secret {
		t.Fatal("secret was not retained")
	}
	h, _, _ := makeAdminHub(t, nil)
	if err := h.validateChannelForHub(updated); err != nil {
		t.Fatal(err)
	}
	h.notifyMu.Lock()
	h.channels = []config.Channel{updated}
	views := h.channelViewsLocked(time.Now())
	h.notifyMu.Unlock()
	b, err := json.Marshal(views)
	if err != nil || strings.Contains(string(b), "demo-secret") || !strings.Contains(string(b), `"secret_set":true`) {
		t.Fatalf("secret view: %s %v", b, err)
	}
}

func TestSMSBodyAccessAndSecretClearRoutes(t *testing.T) {
	h, cookie, cfg := makeAdminHub(t, nil)
	body := `{"mobile":"YOUR_MOBILE","message":"{{message}}"}`
	h.notifyMu.Lock()
	h.channels = []config.Channel{{ID: "sms1", Type: "sms", Format: "hmac-json", URL: "https://sms.example.com/api/v1/messages/send", Secret: "demo-" + "secret", Body: body, Severities: []string{"P0"}, MaxPerHour: 20}}
	h.notifyMu.Unlock()
	get := func(admin bool) string {
		req := httptest.NewRequest("GET", "/api/v1/settings/notifications", nil)
		if admin {
			req.AddCookie(cookie)
		} else {
			req.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
		}
		w := httptest.NewRecorder()
		h.Handler().ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("GET: %d", w.Code)
		}
		return w.Body.String()
	}
	if result := get(false); strings.Contains(result, "YOUR_MOBILE") || strings.Contains(result, `"body":`) || !strings.Contains(result, `"body_set":true`) {
		t.Fatalf("read-only response: %s", result)
	}
	if result := get(true); !strings.Contains(result, "YOUR_MOBILE") {
		t.Fatal("admin did not receive template")
	}
	for _, payload := range []string{`{"type":"sms","format":"hmac-json","clear_secret":true}`, `{"type":"feishu","clear_secret":true,"secret":"testval"}`} {
		req := httptest.NewRequest("PUT", "/api/v1/settings/notifications/sms1", strings.NewReader(payload))
		req.AddCookie(cookie)
		req.Header.Set("X-VPSGuard-Action", "1")
		w := httptest.NewRecorder()
		h.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("clear request accepted: %d", w.Code)
		}
	}
}
