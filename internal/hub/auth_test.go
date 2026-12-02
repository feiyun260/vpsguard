package hub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vpsguard/internal/config"
)

func TestLoginRateLimitLocksAfterFiveFailures(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler := h.Handler()
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(`{"username":"nobody","password":"wrong"}`))
		req.RemoteAddr = "192.0.2.3:1234"
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if i < 4 && w.Code != 401 {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
		if i == 4 && (w.Code != 429 || w.Header().Get("Retry-After") == "") {
			t.Fatalf("lock response: %d %v", w.Code, w.Header())
		}
	}
	rows := readAudit(h.auditPath("security"))
	if len(rows) == 0 || rows[len(rows)-1].Action != "LOGIN_LOCKED" {
		t.Fatalf("missing lock audit: %+v", rows)
	}
}

func TestAuditAllIncludesFailedAndLockedLoginAttempts(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		r := httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(`{"username":"operator","password":"incorrect"}`))
		w := httptest.NewRecorder()
		h.Handler().ServeHTTP(w, r)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/audit", nil)
	r.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
	h.Handler().ServeHTTP(w, r)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, `"action":"LOGIN_FAIL"`) || !strings.Contains(body, `"action":"LOGIN_LOCKED"`) {
		t.Fatalf("audit all omitted login events: status=%d body=%s", w.Code, body)
	}
}

func TestSessionUnauthenticatedAndLogin(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken, cfg.Hub.WriteToken = strings.Repeat("r", 32), strings.Repeat("w", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRecorder()
	h.Handler().ServeHTTP(r, httptest.NewRequest("GET", "/api/v1/session", nil))
	if r.Code != 200 {
		t.Fatalf("session: %d", r.Code)
	}
	var got map[string]any
	if err := json.Unmarshal(r.Body.Bytes(), &got); err != nil || got["authenticated"] != false {
		t.Fatalf("body=%s err=%v", r.Body.String(), err)
	}
}
