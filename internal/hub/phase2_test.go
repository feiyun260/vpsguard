package hub

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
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
	n, _ := h.clean(time.Now().Add(4000 * 24 * time.Hour))
	if n != 0 {
		t.Fatalf("cleanup removed security entries: %d %v", n, e)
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
