package hub

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func TestAuditLevelAndSanitizeUTF8(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	h, e := Open(cfg)
	if e != nil {
		t.Fatal(e)
	}
	h.appendAudit("normal", "N", "", "", "", strings.Repeat("中", 100))
	h.appendAudit("security", "S", "", "", "", "")
	if x := sanitizeAudit(strings.Repeat("中", 100), 63); !utf8.ValidString(x) {
		t.Fatal("invalid UTF-8")
	}
	for _, tc := range []struct{ level, want string }{{"normal", "N"}, {"security", "S"}} {
		r := httptest.NewRequest("GET", "/api/v1/audit?level="+tc.level, nil)
		w := httptest.NewRecorder()
		h.audit(w, r)
		var got struct {
			Entries []auditEntry `json:"entries"`
		}
		if e := json.Unmarshal(w.Body.Bytes(), &got); e != nil || len(got.Entries) != 1 || got.Entries[0].Action != tc.want {
			t.Fatalf("%s: %s %v", tc.level, w.Body.String(), e)
		}
	}
}

func TestTrimAuditNewestWithinBudget(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	h, e := Open(cfg)
	if e != nil {
		t.Fatal(e)
	}
	f, e := os.Create(h.auditPath("normal"))
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 20*1024*1024/100; i++ {
		fmt.Fprintf(f, "{\"at\":%q,\"level\":\"normal\",\"action\":\"%08d\",\"actor\":\"\",\"source_ip\":\"\",\"result\":\"\",\"detail\":\"%070d\"}\n", time.Now().UTC().Format(time.RFC3339Nano), i, i)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	start := time.Now()
	_, _, e = h.trimAudit("normal", time.Time{}, 16*1024*1024)
	elapsed := time.Since(start)
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(h.auditPath("normal"))
	if e != nil || len(b) > 16*1024*1024 {
		t.Fatalf("trim size %d %v", len(b), e)
	}
	if !strings.Contains(string(b), "00020000") {
		t.Fatal("newest records were not preserved")
	}
	t.Logf("20 MB trim elapsed: %s", elapsed)
}

func TestSecurityEventsDeduplicateAndCap(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.policy.SecurityMaxTotalMB = 10
	e := model.Event{At: time.Now(), NodeID: "n", Rule: "SQLI", Severity: model.P0, TargetIP: "192.0.2.1", Message: "safe"}
	h.appendSecurityEvent(e)
	h.appendSecurityEvent(e)
	b, err := os.ReadFile(filepath.Join(cfg.StateDir, "security_events.jsonl"))
	if err != nil || strings.Count(string(b), "\n") != 1 {
		t.Fatalf("dedup: %d %v", strings.Count(string(b), "\n"), err)
	}
}

func TestSecurityEventsDeduplicateByConfirmedHTTPBlock(t *testing.T) {
	for _, status := range []int{200, 302, 500, 404} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			cfg := config.Defaults()
			cfg.StateDir = t.TempDir()
			cfg.Hub.ReadToken = strings.Repeat("r", 32)
			cfg.Hub.WriteToken = strings.Repeat("w", 32)
			h, err := Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			event := model.Event{At: time.Now(), NodeID: "n", Rule: "SQLI", Severity: model.P0, TargetIP: "192.0.2.1"}
			event.ID, event.Evidence = "blocked", &model.EventEvidence{Status: 403}
			if !h.appendSecurityEvent(event) {
				t.Fatal("expected 403 to be archived")
			}
			event.ID, event.Evidence = "blocked-again", &model.EventEvidence{Status: 444}
			if h.appendSecurityEvent(event) {
				t.Fatal("expected 444 to deduplicate with 403")
			}
			event.ID, event.Evidence = "other-response", &model.EventEvidence{Status: status}
			if !h.appendSecurityEvent(event) {
				t.Fatalf("expected %d to be archived after 403", status)
			}
			b, err := os.ReadFile(filepath.Join(cfg.StateDir, "security_events.jsonl"))
			if err != nil || strings.Count(string(b), "\n") != 2 || !strings.Contains(string(b), `"id":"other-response"`) {
				t.Fatalf("expected both response groups in security_events.jsonl, got %s (%v)", b, err)
			}
		})
	}
}

func TestSecurityRotationGzipIntegrity(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	h, e := Open(cfg)
	if e != nil {
		t.Fatal(e)
	}
	h.policy.SecurityRotateMB = 1
	path := filepath.Join(cfg.StateDir, "security_events.jsonl")
	if e = os.WriteFile(path, []byte(strings.Repeat("x", 1024*1024)), 0600); e != nil {
		t.Fatal(e)
	}
	h.rotateSecurity(path, "security_events")
	files, e := filepath.Glob(filepath.Join(cfg.StateDir, "archives", "*.jsonl.gz"))
	if e != nil || len(files) != 1 {
		t.Fatalf("archives %v %v", files, e)
	}
	f, e := os.Open(files[0])
	if e != nil {
		t.Fatal(e)
	}
	z, e := gzip.NewReader(f)
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(z)
	if e != nil || len(b) != 1024*1024 {
		t.Fatalf("archive data size %d %v", len(b), e)
	}
}

func TestRetentionImmutableAndCleanupPreservesSecurity(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	h, e := Open(cfg)
	if e != nil {
		t.Fatal(e)
	}
	h.appendAudit("security", "KEEP", "", "", "", "")
	h.appendAudit("security", "KEEP", "", "", "", "")
	n, _, cleanErr := h.clean(time.Now().Add(4000 * 24 * time.Hour))
	if cleanErr != nil || n != 0 {
		t.Fatalf("cleanup removed security entries: n=%d err=%v", n, cleanErr)
	}
	if _, e = os.Stat(filepath.Join(cfg.StateDir, "audit_security.jsonl")); e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("PUT", "/api/v1/settings/retention", strings.NewReader(`{"keep_security_forever":false}`))
	r.Header.Set("X-VPSGuard-Action", "1")
	w := httptest.NewRecorder()
	h.putRetention(w, r)
	if w.Code != 403 {
		t.Fatalf("want 403 got %d", w.Code)
	}
}

func TestRetentionZeroCleanupAndRealActor(t *testing.T) {
	h, cookie, cfg := makeAdminHub(t, nil)
	handler := h.Handler()
	// GET before any cleanup returns null last_cleanup_at and JSON Content-Type.
	req := httptest.NewRequest("GET", "/api/v1/settings/retention", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("getRetention status=%d ct=%q", w.Code, w.Header().Get("Content-Type"))
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got["last_cleanup_at"] != nil {
		t.Fatalf("expected null last_cleanup_at before first cleanup, got %v (body=%s)", got["last_cleanup_at"], w.Body.String())
	}
	// Read-only Bearer token is forbidden from changing retention.
	ro := httptest.NewRequest("PUT", "/api/v1/settings/retention", strings.NewReader(`{"normal_days":14}`))
	ro.Header.Set("Authorization", "Bearer "+cfg.Hub.ReadToken)
	ro.Header.Set("X-VPSGuard-Action", "1")
	roW := httptest.NewRecorder()
	handler.ServeHTTP(roW, ro)
	if roW.Code != http.StatusForbidden {
		t.Fatalf("read token PUT retention expected 403, got %d body=%s", roW.Code, roW.Body.String())
	}
	// Admin password session records actor as the username.
	put := httptest.NewRequest("PUT", "/api/v1/settings/retention", strings.NewReader(`{"normal_days":14}`))
	put.Header.Set("X-VPSGuard-Action", "1")
	put.AddCookie(cookie)
	pw := httptest.NewRecorder()
	handler.ServeHTTP(pw, put)
	if pw.Code != 200 {
		t.Fatalf("putRetention status=%d body=%s", pw.Code, pw.Body.String())
	}
	rows := readAudit(h.auditPath("security"))
	if len(rows) == 0 || rows[len(rows)-1].Actor != "admin" || rows[len(rows)-1].Action != "RETENTION_UPDATED" {
		t.Fatalf("expected real actor admin in RETENTION_UPDATED, got %+v", rows)
	}
}

func TestConcurrentSecurityLogCapAndCleanup(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.policy.SecurityRotateMB = 1
	h.policy.SecurityMaxTotalMB = 10
	done := make(chan struct{})
	for i := 0; i < 4; i++ {
		go func(id int) {
			for j := 0; j < 25; j++ {
				h.appendAudit("normal", "LOGIN_SUCCESS", fmt.Sprintf("u%d", id), "192.0.2.1", "success", "ok")
				h.appendAudit("security", "LOGIN_LOCKED", fmt.Sprintf("u%d", id), "192.0.2.1", "locked", "cap test")
				h.appendSecurityEvent(model.Event{At: time.Now(), NodeID: fmt.Sprintf("n%d", id), Rule: "SQLI", Severity: model.P0, TargetIP: fmt.Sprintf("198.51.100.%d", j+1), Message: "test"})
				if j%5 == 0 {
					_, _, _ = h.clean(time.Now())
				}
			}
			done <- struct{}{}
		}(i)
	}
	for i := 0; i < 4; i++ {
		<-done
	}
	total, _, err := h.securityBytes()
	if err != nil || total == 0 {
		t.Fatalf("securityBytes=%d err=%v", total, err)
	}
}

func TestCleanRollbackOnWriteFailure(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-60 * 24 * time.Hour)
	h.state.Events = []model.Event{
		{At: oldTime, NodeID: "n1", Rule: "SCAN_404", Severity: model.P2, Message: "old normal"},
		{At: oldTime, NodeID: "n1", Rule: "SQLI", Severity: model.P0, Message: "old security"},
	}
	// Point h.path at a nonexistent subdirectory to force store.Write error.
	h.path = filepath.Join(cfg.StateDir, "missing-dir", "hub.json")
	if _, _, cleanErr := h.clean(time.Now()); cleanErr == nil {
		t.Fatal("expected clean error on write failure")
	}
	if !h.lastCleanup.IsZero() {
		t.Fatalf("lastCleanup should remain zero when clean fails, got %v", h.lastCleanup)
	}
	if len(h.state.Events) != 2 || h.state.Events[0].Rule != "SCAN_404" || h.state.Events[1].Rule != "SQLI" {
		t.Fatalf("expected intact rollback of events on write failure, got %+v", h.state.Events)
	}
}

func TestAppendSecurityAuditEnforcesCap(t *testing.T) {
	dir := t.TempDir()
	p := defaultRetention()
	p.SecurityMaxTotalMB = 1
	p.SecurityRotateMB = 10
	if err := os.WriteFile(filepath.Join(dir, "audit_security.jsonl"), make([]byte, 1024*1024), 0600); err != nil {
		t.Fatal(err)
	}
	err := AppendSecurityAudit(dir, p, map[string]any{"action": "CLI_BAN", "level": "security"})
	if err == nil || !strings.Contains(err.Error(), "SECURITY_LOG_CAP_REACHED") {
		t.Fatalf("expected cap error, got %v", err)
	}
}
