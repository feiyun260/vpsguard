package hub

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func TestHubAuthorizationAggregationAndLimits(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken, cfg.Hub.WriteToken = strings.Repeat("r", 32), strings.Repeat("w", 32)
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler := h.Handler()
	request := func(method, path, token string, body any, want int) *httptest.ResponseRecorder {
		t.Helper()
		var raw string
		switch body := body.(type) {
		case string:
			raw = body
		case nil:
		default:
			bytes, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			raw = string(bytes)
		}
		r := httptest.NewRequest(method, path, strings.NewReader(raw))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w
	}
	now := time.Now()
	ban := model.Ban{IP: "192.0.2.10", CreatedAt: now, ExpiresAt: now.Add(time.Hour), Backend: "iptables", Rule: "SQLI"}
	hb := model.Heartbeat{NodeID: "node-1", Alias: "Demo node", Bans: []model.Ban{ban}}
	batch := model.EventBatch{NodeID: "node-1", Events: []model.Event{{At: now, Severity: model.P0, Rule: "SQLI", TargetIP: ban.IP, Ban: &ban}}}
	const overview = "/api/v1/overview"
	request("GET", overview, "", nil, 401)
	request("GET", overview, cfg.Hub.WriteToken, nil, 401)
	request("POST", "/api/v1/heartbeat", cfg.Hub.ReadToken, hb, 401)
	request("POST", "/api/v1/events", "", batch, 401)
	request("POST", "/api/v1/heartbeat", cfg.Hub.WriteToken, hb, 204)
	request("POST", "/api/v1/events", cfg.Hub.WriteToken, batch, 204)
	request("POST", "/api/v1/events", cfg.Hub.WriteToken, strings.Repeat(" ", maxBody+1), 413)
	request("POST", "/api/v1/events", cfg.Hub.WriteToken, "{}{}", 400)
	w := request("GET", overview, cfg.Hub.ReadToken, nil, 200)
	var got Overview
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Nodes) != 1 || len(got.Events) != 1 ||
		len(got.Nodes[0].Bans) != 1 || !got.Nodes[0].Online || got.Events[0].NodeID != "node-1" {
		t.Fatalf("overview: %+v %v", got, err)
	}
	w = request("GET", "/", "", nil, 200)
	if !strings.Contains(w.Body.String(), "Read token") || w.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing embedded dashboard or content security policy")
	}
	request("GET", "/app.js", "", nil, 200)
	request("GET", "/style.css", "", nil, 200)

	reopened, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	later := now.Add(2 * time.Minute)
	got = reopened.snapshot(later)
	if len(got.Nodes) != 1 || got.Nodes[0].Online || len(got.Events) != 1 {
		t.Fatalf("restart/expiry: %+v", got)
	}
	if len(reopened.offlineEvents(later)) != 1 || len(reopened.offlineEvents(later)) != 0 {
		t.Fatal("offline transition repeated")
	}
}
