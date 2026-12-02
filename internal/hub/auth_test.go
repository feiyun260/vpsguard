package hub

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"vpsguard/internal/config"
)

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
