package hub

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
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
	wrongPass := syntheticTestCredential(15)
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		r := httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(testRequestJSON(t, testLoginPayload{Username: "operator", Credential: wrongPass})))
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
	if err := json.Unmarshal(r.Body.Bytes(), &got); err != nil || got["authenticated"] != false || got["version"] != model.Version {
		t.Fatalf("body=%s err=%v wantVersion=%s", r.Body.String(), err, model.Version)
	}
}

func TestConcurrentLoginsPreserveSessions(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler := h.Handler()
	const n = 12
	cookies := make([]*http.Cookie, n)
	errs := make(chan error, n)
	done := make(chan struct{})
	for i := 0; i < n; i++ {
		go func(idx int) {
			<-done
			req := httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(`{"token":"`+cfg.Hub.ReadToken+`"}`))
			req.RemoteAddr = "192.0.2.10:1234"
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				errs <- http.ErrAbortHandler
				return
			}
			for _, c := range w.Result().Cookies() {
				if c.Name == "vpsguard_session" {
					cookies[idx] = c
				}
			}
			errs <- nil
		}(i)
	}
	close(done)
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("login %d failed: %v", i, err)
		}
	}
	for i, c := range cookies {
		if c == nil {
			t.Fatalf("missing cookie %d", i)
		}
		req := httptest.NewRequest("GET", "/api/v1/session", nil)
		req.AddCookie(c)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		var got map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got["authenticated"] != true {
			t.Fatalf("session %d lost: %s", i, w.Body.String())
		}
	}
}

func TestLockoutPersistsFullFifteenMinutesAndUnknownUsersDoNotEvict(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: "pbkdf2-sha256$600000$" + strings.Repeat("a", 32) + "$" + strings.Repeat("b", 64)}}
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	for i := 0; i < 5; i++ {
		h.loginFailure("198.51.100.7", "admin", t0.Add(time.Duration(i)*time.Second))
	}
	// Still locked at +6 minutes (past 5-minute window, within 15-minute lockout).
	if retry := h.locked("198.51.100.7", "admin", t0.Add(6*time.Minute)); retry <= 0 {
		t.Fatalf("expected lockout to persist at +6m, got retry=%d", retry)
	}
	// Flooding 1500 distinct IPs must NOT evict configured user lockout or crash eviction.
	for i := 0; i < 1500; i++ {
		h.loginFailure(fmt.Sprintf("203.0.%d.%d", i/256, i%256), "", t0.Add(6*time.Minute))
	}
	if retry := h.locked("203.0.113.99", "admin", t0.Add(7*time.Minute)); retry <= 0 {
		t.Fatalf("configured user lockout was evicted or cleared early: retry=%d", retry)
	}
	// Unlocked after 15m + 5s.
	if retry := h.locked("198.51.100.7", "admin", t0.Add(16*time.Minute)); retry != 0 {
		t.Fatalf("expected unlock after 16m, got retry=%d", retry)
	}
}

func TestClientIPRightmostPublicXFF(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/v1/login", nil)
	req.RemoteAddr = "127.0.0.1:4567"
	req.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.9, 10.0.0.2")
	if got := clientIP(req, true); got != "203.0.113.9" {
		t.Fatalf("want rightmost public IP 203.0.113.9, got %q", got)
	}
	// Untrusted proxy ignores XFF and uses RemoteAddr.
	if got := clientIP(req, false); got != "127.0.0.1" {
		t.Fatalf("untrusted proxy should return 127.0.0.1, got %q", got)
	}
	// Private X-Real-IP is ignored in favor of rightmost public XFF.
	req.Header.Set("X-Real-IP", "10.0.0.5")
	if got := clientIP(req, true); got != "203.0.113.9" {
		t.Fatalf("private X-Real-IP must fall back to rightmost public XFF, got %q", got)
	}
}

func TestLockedRateTableFailsClosedInsteadOfEvicting(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < 1024; i++ {
		ip := fmt.Sprintf("2001:db8::%x", i) // documentation IPv6 range (RFC 3849)
		h.ipRate[ip] = &rateEntry{lockedUntil: now.Add(15 * time.Minute), lastSeen: now}
	}
	if retry := h.loginFailure("203.0.113.200", "", now.Add(time.Second)); retry <= 0 {
		t.Fatalf("expected saturated locked table to fail closed, got retry=%d", retry)
	}
	if retry := h.locked("2001:db8::0", "", now.Add(time.Second)); retry <= 0 {
		t.Fatalf("existing locked IP was evicted: retry=%d", retry)
	}
}

// syntheticTestCredential returns an independent fixture of the requested length (at most26).
func syntheticTestCredential(length int) string { return rand.Text()[:length] }

func testRequestJSON(t *testing.T, payload any) string {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatal("cannot encode test request")
	}
	return string(b)
}

type testLoginPayload struct {
	Username   string `json:"username"`
	Credential string `json:"password"`
}

func TestReadOnlyWithoutAdmin(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken, cfg.Hub.WriteToken = strings.Repeat("r", 32), strings.Repeat("w", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler := h.Handler()
	login := httptest.NewRecorder()
	handler.ServeHTTP(login, httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(`{"token":"`+cfg.Hub.ReadToken+`"}`)))
	if login.Code != 200 || len(login.Result().Cookies()) == 0 {
		t.Fatal(login.Code)
	}
	for _, route := range []string{"POST /api/v1/nodes/node-1/actions", "POST /api/v1/nodes/batch-actions", "POST /api/v1/settings/allowlist", "DELETE /api/v1/settings/allowlist/al-1", "POST /api/v1/settings/notifications", "PUT /api/v1/settings/triage", "PUT /api/v1/settings/retention", "POST /api/v1/settings/retention/cleanup"} {
		method, path, _ := strings.Cut(route, " ")
		for _, bearer := range []bool{true, false} {
			r := httptest.NewRequest(method, path, strings.NewReader("{}"))
			r.Header.Set("X-VPSGuard-Action", "1")
			if bearer {
				r.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
			} else {
				r.AddCookie(login.Result().Cookies()[0])
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Errorf("%s bearer=%t: got %d", route, bearer, w.Code)
			}
		}
	}
}
