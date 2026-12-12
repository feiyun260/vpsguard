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

func TestIngestRejectsReservedSwarmRule(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(model.EventBatch{NodeID: "example-node", Events: []model.Event{{At: time.Now().UTC(), Rule: "SCAN_SWARM", Severity: model.P0, Message: "reserved rule fixture"}}})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/events", strings.NewReader(string(body)))
	r.Header.Set("Authorization", "Bearer "+cfg.Hub.WriteToken)
	w := httptest.NewRecorder()
	h.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || len(h.state.Events) != 0 {
		t.Fatalf("want reserved rule rejected without persisting any event, got %d", w.Code)
	}
}
