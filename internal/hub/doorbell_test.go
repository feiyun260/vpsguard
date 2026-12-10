package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
	"vpsguard/internal/notify"
)

func TestMixedSeverityDoorbell(t *testing.T) {
	batches := make(chan []model.Event, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct{ Events []model.Event }
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		batches <- payload.Events
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	h, cookie, _ := makeAdminHub(t, []string{srv.URL + "/"})
	req := httptest.NewRequest("POST", "/api/v1/settings/notifications", strings.NewReader(
		`{"name":"Doorbell","type":"webhook","format":"generic","url":"`+srv.URL+`/hook",`+
			`"severities":["P0","P1"],"dedup_by_node_ip":true,"cooldown_seconds":3600}`))
	req.AddCookie(cookie)
	req.Header.Set("X-VPSGuard-Action", "1")
	w := httptest.NewRecorder()
	h.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("create mixed-severity webhook: HTTP %d: %s", w.Code, w.Body)
	}

	now := time.Now().UTC()
	scan := model.Event{ID: "scan", At: now, NodeID: "node-a", Rule: "SCAN_404", Severity: model.P1,
		TargetIP: "198.51.100.1", Evidence: &model.EventEvidence{Status: 404}}
	probe := scan
	probe.ID, probe.Rule = "probe", "SENSITIVE_PROBE"
	critical := scan
	critical.ID, critical.Severity = "critical", model.P0
	criticalProbe := probe
	criticalProbe.ID, criticalProbe.Severity = "critical-probe", model.P0
	check := func(minute int, want []string, events ...model.Event) {
		t.Helper()
		h.dispatchFilteredNotifications(context.Background(), events, now.Add(time.Duration(minute)*time.Minute), func(err error) {
			t.Errorf("dispatch at minute %d: %v", minute, err)
		}, notifyNonFeishuOnly)
		select {
		case batch := <-batches:
			if len(batch) != len(want) {
				t.Fatalf("minute %d: got %d events, want %d", minute, len(batch), len(want))
			}
			for i, id := range want {
				if batch[i].ID != id {
					t.Fatalf("minute %d: event %d is %q, want %q", minute, i, batch[i].ID, id)
				}
			}
		default:
			if len(want) > 0 {
				t.Fatalf("minute %d: no delivery, want %v", minute, want)
			}
		}
	}
	check(0, []string{"scan", "critical"}, scan, probe, critical)
	check(1, []string{"critical-probe"}, probe, criticalProbe)
	check(2, nil, critical, scan)
	check(6, []string{"critical"}, critical, probe, scan)
	check(61, []string{"probe"}, probe)

	// Inspect both tables after a fresh mixed batch to pin the original P0 key.
	check(122, []string{"critical", "scan"}, critical, scan)
	h.notifyMu.Lock()
	defer h.notifyMu.Unlock()
	legacyKey := h.channels[0].ID + "\x00" + critical.NodeID + "\x00" + notify.Key(critical)
	if _, ok := h.notifyCooldown[legacyKey]; !ok {
		t.Fatal("P0 must use the original key in the legacy table")
	}
}

func TestChannelCooldownDefaultsToGlobalWhenUnset(t *testing.T) {
	if got := channelCooldown(config.Channel{}); got != notifyCooldown {
		t.Fatalf("unset cooldown must fall back to %v, got %v", notifyCooldown, got)
	}
	if got := channelCooldown(config.Channel{CooldownSeconds: 0}); got != notifyCooldown {
		t.Fatalf("zero cooldown must fall back to %v, got %v", notifyCooldown, got)
	}
	if got := channelCooldown(config.Channel{CooldownSeconds: -5}); got != notifyCooldown {
		t.Fatalf("negative cooldown must fall back to %v, got %v", notifyCooldown, got)
	}
}

func TestChannelCooldownHonorsConfiguredWindow(t *testing.T) {
	ch := config.Channel{Type: "webhook", Severities: []string{"P1"}, CooldownSeconds: 3600}
	if got := channelCooldown(ch); got != time.Hour {
		t.Fatalf("expected 1h, got %v", got)
	}

	if got := channelCooldown(config.Channel{Type: "webhook", Severities: []string{"P1"}, CooldownSeconds: 999999}); got != maxChannelCooldown {
		t.Fatalf("expected clamp to %v, got %v", maxChannelCooldown, got)
	}
}

func TestChannelDedupKeyDefaultUnchangedForLegacyChannels(t *testing.T) {
	ev := model.Event{NodeID: "n1", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.1"}
	legacy := config.Channel{ID: "ch-feishu"}
	if got := channelDedupKey(legacy, ev); got != notify.Key(ev) {
		t.Fatalf("legacy channel dedup key must equal notify.Key, got %q want %q", got, notify.Key(ev))
	}
}

func TestChannelDedupKeyFoldsAcrossRulesForDoorbellChannel(t *testing.T) {
	doorbell := config.Channel{ID: "ch-doorbell", DedupByNodeIP: true}
	scan := model.Event{NodeID: "n1", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.1", Evidence: &model.EventEvidence{Status: 404}}
	probe := model.Event{NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.1", Evidence: &model.EventEvidence{Status: 404}}
	if channelDedupKey(doorbell, scan) != channelDedupKey(doorbell, probe) {
		t.Fatalf("same node+IP must fold across rules for doorbell channel")
	}
	other := model.Event{NodeID: "n1", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.2", Evidence: &model.EventEvidence{Status: 404}}
	if channelDedupKey(doorbell, scan) == channelDedupKey(doorbell, other) {
		t.Fatalf("different IP must not fold")
	}
	otherNode := model.Event{NodeID: "n2", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.1", Evidence: &model.EventEvidence{Status: 404}}
	if channelDedupKey(doorbell, scan) == channelDedupKey(doorbell, otherNode) {
		t.Fatalf("different node must not fold")
	}
}

func TestChannelDedupKeyNeverFoldsP0OrFilelessEvents(t *testing.T) {
	doorbell := config.Channel{ID: "ch-doorbell", DedupByNodeIP: true}

	p0a := model.Event{NodeID: "n1", Rule: "SCAN_404", Severity: model.P0, TargetIP: "198.51.100.1", Evidence: &model.EventEvidence{Status: 404}}
	p0b := model.Event{NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P0, TargetIP: "198.51.100.1", Evidence: &model.EventEvidence{Status: 404}}
	if channelDedupKey(doorbell, p0a) == channelDedupKey(doorbell, p0b) {
		t.Fatalf("P0 events must never fold across rules")
	}
	if got := channelDedupKey(doorbell, p0a); got != notify.Key(p0a) {
		t.Fatalf("P0 must fall back to notify.Key, got %q", got)
	}

	ws1 := model.Event{NodeID: "n1", Rule: "WEBSHELL_DROP", Severity: model.P1, Message: "a.php"}
	ws2 := model.Event{NodeID: "n1", Rule: "WEBSHELL_DROP", Severity: model.P1, Message: "b.php"}
	if channelDedupKey(doorbell, ws1) == channelDedupKey(doorbell, ws2) {
		t.Fatalf("distinct WEBSHELL_DROP findings must not fold")
	}
	key1 := model.Event{NodeID: "n1", Rule: "SSH_KEY_ADDED", Severity: model.P1, Message: "key-a"}
	key2 := model.Event{NodeID: "n1", Rule: "SSH_KEY_ADDED", Severity: model.P1, Message: "key-b"}
	if channelDedupKey(doorbell, key1) == channelDedupKey(doorbell, key2) {
		t.Fatalf("distinct SSH_KEY_ADDED findings must not fold")
	}

	noIP := model.Event{NodeID: "n1", Rule: "SCAN_404", Severity: model.P1, Evidence: &model.EventEvidence{Status: 404}}
	noNode := model.Event{Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.1", Evidence: &model.EventEvidence{Status: 404}}
	if got := channelDedupKey(doorbell, noIP); got != notify.Key(noIP) {
		t.Fatalf("missing IP must fall back to notify.Key, got %q", got)
	}
	if got := channelDedupKey(doorbell, noNode); got != notify.Key(noNode) {
		t.Fatalf("missing node must fall back to notify.Key, got %q", got)
	}
}

func TestDispatchLegacyChannelUnaffectedByDoorbellDedup(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	h, _, _ := makeAdminHub(t, []string{srv.URL + "/"})
	en := true
	h.channels = []config.Channel{{
		ID:         "ch-legacy",
		Name:       "Legacy Webhook",
		Enabled:    &en,
		Type:       "webhook",
		Format:     "generic",
		URL:        srv.URL + "/hook",
		Severities: []string{"P0", "P1"},
		MaxPerHour: 60,
	}}
	now := time.Now().UTC()
	scan := model.Event{At: now, NodeID: "n1", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.1", Message: "scan"}
	probe := model.Event{At: now, NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.1", Message: "probe"}
	h.dispatchNotifications(context.Background(), []model.Event{scan}, now, nil)
	if hits.Load() != 1 {
		t.Fatalf("first event must deliver, hits=%d", hits.Load())
	}
	h.dispatchNotifications(context.Background(), []model.Event{probe}, now.Add(time.Minute), nil)
	if hits.Load() != 2 {
		t.Fatalf("legacy channel must still deliver rule change within 5m, hits=%d", hits.Load())
	}
}

func TestDispatchDoorbellChannelFoldsAcrossRules(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	h, _, _ := makeAdminHub(t, []string{srv.URL + "/"})
	en := true
	h.channels = []config.Channel{{
		ID:              "ch-doorbell",
		Name:            "AI triage doorbell",
		Enabled:         &en,
		Type:            "webhook",
		Format:          "generic",
		URL:             srv.URL + "/hook",
		Severities:      []string{"P1"},
		MaxPerHour:      60,
		DedupByNodeIP:   true,
		CooldownSeconds: 3600,
	}}
	now := time.Now().UTC()

	scan := model.Event{At: now, NodeID: "n1", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.1", Message: "scan", Evidence: &model.EventEvidence{Status: 404}}
	probe := model.Event{At: now, NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.1", Message: "probe", Evidence: &model.EventEvidence{Status: 404}}

	h.dispatchNotifications(context.Background(), []model.Event{scan}, now, nil)
	if hits.Load() != 1 {
		t.Fatalf("first event must deliver, hits=%d", hits.Load())
	}

	h.dispatchNotifications(context.Background(), []model.Event{probe}, now.Add(5*time.Minute), nil)
	if hits.Load() != 1 {
		t.Fatalf("doorbell channel must fold rule change within window, hits=%d", hits.Load())
	}

	h.dispatchNotifications(context.Background(), []model.Event{scan}, now.Add(10*time.Minute), nil)
	if hits.Load() != 1 {
		t.Fatalf("doorbell channel must fold same rule within window, hits=%d", hits.Load())
	}

	other := model.Event{At: now, NodeID: "n1", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.9", Message: "scan"}
	h.dispatchNotifications(context.Background(), []model.Event{other}, now.Add(12*time.Minute), nil)
	if hits.Load() != 2 {
		t.Fatalf("different IP must not fold, hits=%d", hits.Load())
	}

	h.dispatchNotifications(context.Background(), []model.Event{probe}, now.Add(61*time.Minute), nil)
	if hits.Load() != 3 {
		t.Fatalf("doorbell channel must deliver after window expiry, hits=%d", hits.Load())
	}
}

func TestDispatchRespectsPerChannelCooldownWindow(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	h, _, _ := makeAdminHub(t, []string{srv.URL + "/"})
	en := true
	h.channels = []config.Channel{{
		ID:              "ch-long",
		Name:            "Long window",
		Enabled:         &en,
		Type:            "webhook",
		Format:          "generic",
		URL:             srv.URL + "/hook",
		Severities:      []string{"P1"},
		MaxPerHour:      60,
		CooldownSeconds: 3600,
	}}
	now := time.Now().UTC()
	ev := model.Event{At: now, NodeID: "n1", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.1", Message: "scan", Evidence: &model.EventEvidence{Status: 404}}
	h.dispatchNotifications(context.Background(), []model.Event{ev}, now, nil)
	h.dispatchNotifications(context.Background(), []model.Event{ev}, now.Add(6*time.Minute), nil)
	if hits.Load() != 1 {
		t.Fatalf("configured 1h window must suppress at 6m, hits=%d", hits.Load())
	}

	h.dispatchNotifications(context.Background(), []model.Event{ev}, now.Add(7*time.Minute), nil)
	if hits.Load() != 1 {
		t.Fatalf("cooldown entry was pruned too early, hits=%d", hits.Load())
	}
	h.dispatchNotifications(context.Background(), []model.Event{ev}, now.Add(61*time.Minute), nil)
	if hits.Load() != 2 {
		t.Fatalf("must deliver after configured window, hits=%d", hits.Load())
	}
}

func TestUpdateNotificationPreservesDedupSettingsWhenOmitted(t *testing.T) {
	h, cookie, _ := makeAdminHub(t, nil)
	handler := h.Handler()
	create := httptest.NewRequest("POST", "/api/v1/settings/notifications", strings.NewReader(`{"name":"Doorbell","type":"webhook","format":"generic","url":"https://example.com/hook","severities":["P1"],"max_per_hour":60,"dedup_by_node_ip":true,"cooldown_seconds":3600}`))
	create.AddCookie(cookie)
	create.Header.Set("X-VPSGuard-Action", "1")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, create)
	if w.Code != 200 {
		t.Fatalf("create failed: %d %s", w.Code, w.Body.String())
	}
	if !h.channels[0].DedupByNodeIP || h.channels[0].CooldownSeconds != 3600 {
		t.Fatalf("create did not persist dedup settings: %+v", h.channels[0])
	}
	id := h.channels[0].ID

	upd := httptest.NewRequest("PUT", "/api/v1/settings/notifications/"+id, strings.NewReader(`{"name":"Doorbell Renamed","type":"webhook","format":"generic","url":"https://example.com/hook","severities":["P1"],"max_per_hour":60}`))
	upd.AddCookie(cookie)
	upd.Header.Set("X-VPSGuard-Action", "1")
	uw := httptest.NewRecorder()
	handler.ServeHTTP(uw, upd)
	if uw.Code != 200 {
		t.Fatalf("update failed: %d %s", uw.Code, uw.Body.String())
	}
	if h.channels[0].Name != "Doorbell Renamed" {
		t.Fatalf("name not updated: %+v", h.channels[0])
	}
	if !h.channels[0].DedupByNodeIP || h.channels[0].CooldownSeconds != 3600 {
		t.Fatalf("omitted dedup fields must be preserved, got %+v", h.channels[0])
	}

	upd2 := httptest.NewRequest("PUT", "/api/v1/settings/notifications/"+id, strings.NewReader(`{"name":"Doorbell Renamed","type":"webhook","format":"generic","url":"https://example.com/hook","severities":["P1"],"max_per_hour":60,"dedup_by_node_ip":false,"cooldown_seconds":0}`))
	upd2.AddCookie(cookie)
	upd2.Header.Set("X-VPSGuard-Action", "1")
	uw2 := httptest.NewRecorder()
	handler.ServeHTTP(uw2, upd2)
	if uw2.Code != 200 {
		t.Fatalf("update2 failed: %d %s", uw2.Code, uw2.Body.String())
	}
	if h.channels[0].DedupByNodeIP || h.channels[0].CooldownSeconds != 0 {
		t.Fatalf("explicit false/0 must clear dedup settings, got %+v", h.channels[0])
	}
}

func TestUpdateNotificationRejectsOutOfRangeCooldown(t *testing.T) {
	h, cookie, _ := makeAdminHub(t, nil)
	handler := h.Handler()
	create := httptest.NewRequest("POST", "/api/v1/settings/notifications", strings.NewReader(`{"name":"Doorbell","type":"webhook","format":"generic","url":"https://example.com/hook","severities":["P1"],"max_per_hour":60}`))
	create.AddCookie(cookie)
	create.Header.Set("X-VPSGuard-Action", "1")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, create)
	if w.Code != 200 {
		t.Fatalf("create failed: %d %s", w.Code, w.Body.String())
	}
	id := h.channels[0].ID
	for _, body := range []string{
		`{"name":"D","type":"webhook","format":"generic","url":"https://example.com/hook","severities":["P1"],"max_per_hour":60,"cooldown_seconds":86401}`,
		`{"name":"D","type":"webhook","format":"generic","url":"https://example.com/hook","severities":["P1"],"max_per_hour":60,"cooldown_seconds":-1}`,
	} {
		req := httptest.NewRequest("PUT", "/api/v1/settings/notifications/"+id, strings.NewReader(body))
		req.AddCookie(cookie)
		req.Header.Set("X-VPSGuard-Action", "1")
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, req)
		if rw.Code != 400 {
			t.Fatalf("expected 400 for out-of-range cooldown, got %d %s", rw.Code, rw.Body.String())
		}
	}
}

func TestNotificationsViewExposesDedupAndEffectiveCooldown(t *testing.T) {
	h, cookie, _ := makeAdminHub(t, nil)
	handler := h.Handler()
	create := httptest.NewRequest("POST", "/api/v1/settings/notifications", strings.NewReader(`{"name":"Doorbell","type":"webhook","format":"generic","url":"https://example.com/hook","severities":["P1"],"max_per_hour":60,"dedup_by_node_ip":true,"cooldown_seconds":3600}`))
	create.AddCookie(cookie)
	create.Header.Set("X-VPSGuard-Action", "1")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, create)
	if w.Code != 200 {
		t.Fatalf("create failed: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, want := range []string{`"dedup_by_node_ip":true`, `"cooldown_seconds":3600`, `"cooldown_effective_seconds":3600`} {
		if !strings.Contains(body, want) {
			t.Fatalf("response missing %s: %s", want, body)
		}
	}

	en := true
	h.notifyMu.Lock()
	h.channels = append(h.channels, config.Channel{ID: "ch-plain", Name: "Plain", Enabled: &en, Type: "webhook", Format: "generic", URL: "https://example.com/hook2", Severities: []string{"P1"}, MaxPerHour: 60})
	h.notifyMu.Unlock()
	get := httptest.NewRequest("GET", "/api/v1/settings/notifications", nil)
	get.AddCookie(cookie)
	gw := httptest.NewRecorder()
	handler.ServeHTTP(gw, get)
	if gw.Code != 200 {
		t.Fatalf("get failed: %d %s", gw.Code, gw.Body.String())
	}
	gb := gw.Body.String()
	if !strings.Contains(gb, `"cooldown_seconds":0`) || !strings.Contains(gb, `"cooldown_effective_seconds":300`) {
		t.Fatalf("plain channel must report configured=0 effective=300: %s", gb)
	}
}

func TestDoorbellFullTableNeverAffectsLegacyChannel(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	h, _, _ := makeAdminHub(t, []string{srv.URL + "/"})
	en := true
	h.channels = []config.Channel{
		{ID: "ch-legacy", Name: "Legacy", Enabled: &en, Type: "webhook", Format: "generic",
			URL: srv.URL + "/feishu", Severities: []string{"P0", "P1"}, MaxPerHour: 600},
		{ID: "ch-doorbell", Name: "Doorbell", Enabled: &en, Type: "webhook", Format: "generic",
			URL: srv.URL + "/doorbell", Severities: []string{"P1"}, MaxPerHour: 600,
			DedupByNodeIP: true, CooldownSeconds: 86400},
	}
	now := time.Now().UTC()

	h.doorbellCooldown = make(map[string]time.Time, maxNotifyCooldownEntries)
	for i := 0; i < maxNotifyCooldownEntries; i++ {
		h.doorbellCooldown["ch-doorbell\x00n"+strconv.Itoa(i)+"\x00198.51.100."+strconv.Itoa(i%250)] = now
	}
	legacyBefore := len(h.notifyCooldown)

	p0 := model.Event{At: now, NodeID: "n1", Rule: "RCE", Severity: model.P0, TargetIP: "203.0.113.1", Message: "rce"}
	p1 := p0
	p1.Severity = model.P1

	h.dispatchNotifications(context.Background(), []model.Event{p0, p1}, now, nil)
	if hits.Load() != 2 {
		t.Fatalf("first batch must hit both channels, hits=%d", hits.Load())
	}

	h.dispatchNotifications(context.Background(), []model.Event{p0}, now.Add(2*time.Minute), nil)
	if hits.Load() != 2 {
		t.Fatalf("legacy channel dedup must survive doorbell full table, hits=%d", hits.Load())
	}

	legacyKey := "ch-legacy\x00n1\x00RCE|203.0.113.1"
	if _, ok := h.notifyCooldown[legacyKey]; !ok {
		t.Fatal("legacy cooldown entry must be recorded even when doorbell table is full")
	}
	if len(h.notifyCooldown) < legacyBefore {
		t.Fatalf("legacy table must not shrink: before=%d after=%d", legacyBefore, len(h.notifyCooldown))
	}

	h.dispatchNotifications(context.Background(), []model.Event{p0}, now.Add(6*time.Minute), nil)
	if hits.Load() != 3 {
		t.Fatalf("legacy channel must deliver after its own 5m window, hits=%d", hits.Load())
	}
}

func TestDoorbellTableEvictsOnlyItsOwnEntries(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	h, _, _ := makeAdminHub(t, []string{srv.URL + "/"})
	en := true
	h.channels = []config.Channel{
		{ID: "ch-legacy", Name: "Legacy", Enabled: &en, Type: "webhook", Format: "generic",
			URL: srv.URL + "/feishu", Severities: []string{"P0", "P1"}, MaxPerHour: 600},
		{ID: "ch-doorbell", Name: "Doorbell", Enabled: &en, Type: "webhook", Format: "generic",
			URL: srv.URL + "/doorbell", Severities: []string{"P1"}, MaxPerHour: 600,
			DedupByNodeIP: true, CooldownSeconds: 86400},
	}
	now := time.Now().UTC()
	h.notifyCooldown["ch-legacy\x00keep\x00RCE|203.0.113.9"] = now
	h.doorbellCooldown = make(map[string]time.Time, maxNotifyCooldownEntries)
	for i := 0; i < maxNotifyCooldownEntries; i++ {
		h.doorbellCooldown["ch-doorbell\x00n"+strconv.Itoa(i)+"\x00198.51.100."+strconv.Itoa(i%250)] = now.Add(-time.Duration(i) * time.Second)
	}
	ev := model.Event{At: now, NodeID: "n-new", Rule: "SCAN_404", Severity: model.P1, TargetIP: "203.0.113.77", Message: "scan"}
	h.dispatchNotifications(context.Background(), []model.Event{ev}, now, nil)
	if _, ok := h.notifyCooldown["ch-legacy\x00keep\x00RCE|203.0.113.9"]; !ok {
		t.Fatal("doorbell eviction must never touch legacy table")
	}
	if len(h.doorbellCooldown) != maxNotifyCooldownEntries {
		t.Fatalf("doorbell table must stay bounded, got %d", len(h.doorbellCooldown))
	}
	last := maxNotifyCooldownEntries - 1
	oldestKey := "ch-doorbell\x00n" + strconv.Itoa(last) + "\x00198.51.100." + strconv.Itoa(last%250)
	if _, ok := h.doorbellCooldown[oldestKey]; ok {
		t.Fatal("oldest doorbell record must be evicted at capacity")
	}
}

func TestDedupOnlyFoldsScanRules(t *testing.T) {
	doorbell := config.Channel{ID: "ch-doorbell", DedupByNodeIP: true}
	scan := model.Event{NodeID: "n1", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.1", Evidence: &model.EventEvidence{Status: 404}}
	probe := model.Event{NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.1", Evidence: &model.EventEvidence{Status: 404}}
	if channelDedupKey(doorbell, scan) != channelDedupKey(doorbell, probe) {
		t.Fatal("SCAN_404 and SENSITIVE_PROBE must fold when both are blocked (404)")
	}
	for _, rule := range []string{"SSH_BRUTE", "ADMIN_BRUTE", "SQLI", "RCE", "NODE_OFFLINE", "SSH_PASSWORD_LOGIN", "SSH_UNKNOWN_KEY"} {
		ev := model.Event{NodeID: "n1", Rule: rule, Severity: model.P1, TargetIP: "198.51.100.1", Evidence: &model.EventEvidence{Status: 404}}
		if got := channelDedupKey(doorbell, ev); got != notify.Key(ev) {
			t.Fatalf("rule %s must not fold, got %q want %q", rule, got, notify.Key(ev))
		}
	}
}

func TestChannelUsesOwnCooldownOnlyWhenConfigured(t *testing.T) {
	if channelUsesOwnCooldown(config.Channel{}) {
		t.Fatal("plain channel must use legacy path")
	}
	if channelUsesOwnCooldown(config.Channel{Type: "webhook", Severities: []string{"P1"}, CooldownSeconds: 0, DedupByNodeIP: false}) {
		t.Fatal("zero-valued channel must use legacy path")
	}
	if !channelUsesOwnCooldown(config.Channel{Type: "webhook", Severities: []string{"P1"}, DedupByNodeIP: true}) {
		t.Fatal("dedup_by_node_ip channel must use own table")
	}
	if !channelUsesOwnCooldown(config.Channel{Type: "webhook", Severities: []string{"P1"}, CooldownSeconds: 3600}) {
		t.Fatal("cooldown_seconds channel must use own table")
	}
}

func TestChannelCooldownNoOverflow(t *testing.T) {
	huge := config.Channel{Type: "webhook", Severities: []string{"P1"}, CooldownSeconds: int(^uint32(0))}
	if got := channelCooldown(huge); got <= 0 || got > maxChannelCooldown {
		t.Fatalf("overflow guard failed, got %v", got)
	}
	if got := channelCooldown(config.Channel{Type: "webhook", Severities: []string{"P1"}, CooldownSeconds: 1 << 62}); got <= 0 {
		t.Fatalf("overflow produced non-positive window: %v", got)
	}
}

func TestSensitiveProbeWith2xxNeverFoldedByScan404(t *testing.T) {
	doorbell := config.Channel{ID: "ch-doorbell", DedupByNodeIP: true}
	scan404 := model.Event{NodeID: "n1", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.1",
		Evidence: &model.EventEvidence{Status: 404}}
	probe200 := model.Event{NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.1",
		Evidence: &model.EventEvidence{Status: 200, Path: "/.env.dev"}}
	if channelDedupKey(doorbell, probe200) == channelDedupKey(doorbell, scan404) {
		t.Fatal("SENSITIVE_PROBE with 2xx evidence must never share a dedup key with a 404 scan")
	}

	if got := channelDedupKey(doorbell, probe200); !strings.HasPrefix(got, "highrisk2xx\x00") {
		t.Fatalf("2xx probe must use independent highrisk key, got %q", got)
	}

	for _, st := range []int{0, 301, 302, 410, 500, 502} {
		ev := model.Event{NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.1",
			Evidence: &model.EventEvidence{Status: st}}
		got := channelDedupKey(doorbell, ev)
		if !strings.HasPrefix(got, "highrisk\x00") {
			t.Fatalf("status %d must use highrisk key, got %q", st, got)
		}
		if got == channelDedupKey(doorbell, scan404) {
			t.Fatalf("status %d must not collide with fold key", st)
		}
	}

	noEv := model.Event{NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.1"}
	if got := channelDedupKey(doorbell, noEv); got != notify.Key(noEv) {
		t.Fatalf("missing evidence must fall back to notify.Key, got %q", got)
	}

	for _, st := range []int{403, 404, 444} {
		a := model.Event{NodeID: "n1", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.1",
			Evidence: &model.EventEvidence{Status: st}}
		b := model.Event{NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.1",
			Evidence: &model.EventEvidence{Status: st}}
		if channelDedupKey(doorbell, a) != channelDedupKey(doorbell, b) {
			t.Fatalf("blocked status %d must fold", st)
		}
	}
}

func TestDispatchDelivers2xxProbeAfterPlainScan(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	h, _, _ := makeAdminHub(t, []string{srv.URL + "/"})
	en := true
	h.channels = []config.Channel{{
		ID: "ch-doorbell", Name: "Doorbell", Enabled: &en, Type: "webhook", Format: "generic",
		URL: srv.URL + "/hook", Severities: []string{"P1"}, MaxPerHour: 600,
		DedupByNodeIP: true, CooldownSeconds: 3600,
	}}
	now := time.Now().UTC()
	scan := model.Event{At: now, NodeID: "n1", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.1",
		Message: "scan", Evidence: &model.EventEvidence{Status: 404}}
	probe200 := model.Event{At: now, NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.1",
		Message: "probe", Evidence: &model.EventEvidence{Status: 200, Path: "/.env.dev"}}

	h.dispatchNotifications(context.Background(), []model.Event{scan}, now, nil)
	if hits.Load() != 1 {
		t.Fatalf("plain scan must deliver, hits=%d", hits.Load())
	}
	h.dispatchNotifications(context.Background(), []model.Event{probe200}, now.Add(time.Minute), nil)
	if hits.Load() != 2 {
		t.Fatalf("2xx sensitive probe must NOT be suppressed by earlier 404 scan, hits=%d", hits.Load())
	}
}

func TestDispatchDelivers2xxProbeAfterFailedProbe(t *testing.T) {
	for _, tc := range []struct {
		status   int
		fold     bool
		targetIP string
	}{
		{500, true, "198.51.100.1"}, {0, true, "198.51.100.1"}, {500, false, "198.51.100.1"}, {0, false, "198.51.100.1"},
		{500, true, ""}, {0, true, ""}, {500, false, ""}, {0, false, ""},
	} {
		t.Run(strconv.Itoa(tc.status)+"/fold="+strconv.FormatBool(tc.fold)+"/with_ip="+strconv.FormatBool(tc.targetIP != ""), func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			h, _, _ := makeAdminHub(t, []string{srv.URL + "/"})
			h.channels = []config.Channel{{
				ID: "ch-doorbell", Type: "webhook", URL: srv.URL + "/hook", Severities: []string{"P1"},
				DedupByNodeIP: tc.fold, CooldownSeconds: 3600,
			}}
			now := time.Now().UTC()
			failed := model.Event{At: now, NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: tc.targetIP,
				Evidence: &model.EventEvidence{Status: tc.status}}
			success := failed
			success.Evidence = &model.EventEvidence{Status: 200}
			for _, step := range []struct {
				event model.Event
				want  int32
			}{{failed, 1}, {failed, 1}, {success, 2}, {success, 2}} {
				h.dispatchNotifications(context.Background(), []model.Event{step.event}, now, nil)
				if got := hits.Load(); got != step.want {
					t.Fatalf("状态 %d：收到 %d 条通知，期望 %d 条", step.event.Evidence.Status, got, step.want)
				}
				now = now.Add(time.Second)
			}
		})
	}
}

func TestHighRiskProbeNotSuppressedBySameRuleWeakEvent(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	h, _, _ := makeAdminHub(t, []string{srv.URL + "/"})
	en := true
	h.channels = []config.Channel{{
		ID: "ch-doorbell", Name: "Doorbell", Enabled: &en, Type: "webhook", Format: "generic",
		URL: srv.URL + "/hook", Severities: []string{"P1"}, MaxPerHour: 600,
		DedupByNodeIP: true, CooldownSeconds: 3600,
	}}
	now := time.Now().UTC()

	weak := model.Event{At: now, NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P1,
		TargetIP: "198.51.100.1", Message: "weak"}

	strong := model.Event{At: now, NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P1,
		TargetIP: "198.51.100.1", Message: "strong", Evidence: &model.EventEvidence{Status: 200, Path: "/.env"}}

	h.dispatchNotifications(context.Background(), []model.Event{weak}, now, nil)
	if hits.Load() != 1 {
		t.Fatalf("weak event must deliver, hits=%d", hits.Load())
	}
	h.dispatchNotifications(context.Background(), []model.Event{strong}, now.Add(time.Minute), nil)
	if hits.Load() != 2 {
		t.Fatalf("2xx probe must NOT be suppressed by earlier same-rule weak event, hits=%d", hits.Load())
	}

	h.dispatchNotifications(context.Background(), []model.Event{strong}, now.Add(2*time.Minute), nil)
	if hits.Load() != 2 {
		t.Fatalf("high-risk event must still dedup within its own window, hits=%d", hits.Load())
	}

	weak404 := model.Event{At: now, NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P1,
		TargetIP: "198.51.100.2", Message: "w", Evidence: &model.EventEvidence{Status: 404}}
	h.dispatchNotifications(context.Background(), []model.Event{weak404}, now.Add(3*time.Minute), nil)
	before := hits.Load()
	h.dispatchNotifications(context.Background(), []model.Event{weak404}, now.Add(4*time.Minute), nil)
	if hits.Load() != before {
		t.Fatalf("same weak 404 event must dedup, hits %d -> %d", before, hits.Load())
	}
}

func TestDedupKeyNamespacesDoNotCollide(t *testing.T) {
	doorbell := config.Channel{ID: "ch-doorbell", DedupByNodeIP: true}
	foldable := model.Event{NodeID: "n1", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.1",
		Evidence: &model.EventEvidence{Status: 404}}
	highrisk := model.Event{NodeID: "n1", Rule: "SENSITIVE_PROBE", Severity: model.P1, TargetIP: "198.51.100.1",
		Evidence: &model.EventEvidence{Status: 500}}
	noEvidence := model.Event{NodeID: "n1", Rule: "SCAN_404", Severity: model.P1, TargetIP: "198.51.100.1"}
	p0 := model.Event{NodeID: "n1", Rule: "SCAN_404", Severity: model.P0, TargetIP: "198.51.100.1",
		Evidence: &model.EventEvidence{Status: 404}}

	keys := map[string]string{
		"fold":     channelDedupKey(doorbell, foldable),
		"highrisk": channelDedupKey(doorbell, highrisk),
		"default":  channelDedupKey(doorbell, noEvidence),
	}

	seen := map[string]string{}
	for _, name := range []string{"fold", "highrisk", "default"} {
		k := keys[name]
		if other, dup := seen[k]; dup {
			t.Fatalf("key collision: %s and %s both = %q", name, other, k)
		}
		seen[k] = name
	}
	if !strings.HasPrefix(keys["fold"], "fold\x00") {
		t.Fatalf("fold key must be namespaced, got %q", keys["fold"])
	}
	if !strings.HasPrefix(keys["highrisk"], "highrisk\x00") {
		t.Fatalf("highrisk key must be namespaced, got %q", keys["highrisk"])
	}
	if keys["default"] != notify.Key(noEvidence) {
		t.Fatalf("no-evidence event must keep notify.Key, got %q", keys["default"])
	}
	if channelDedupKey(doorbell, p0) != notify.Key(p0) {
		t.Fatalf("P0 must keep notify.Key, got %q", channelDedupKey(doorbell, p0))
	}
}

func TestChannelCooldownClampsShortMemoryValues(t *testing.T) {
	for _, secs := range []int{-1, 1, 299, 300} {
		ch := config.Channel{Type: "webhook", CooldownSeconds: secs}
		if got := channelCooldown(ch); got != 5*time.Minute {
			t.Fatalf("cooldown %d seconds: got %s, want5m", secs, got)
		}
	}
}

func TestLegacyDeliverySeparatesProbeResponseClasses(t *testing.T) {
	for _, tc := range []struct {
		kind, format, reply string
		severity            model.Severity
	}{
		{"feishu", "", `{"code":0}`, model.P1}, {"sms", "raw", "", model.P1}, {"webhook", "generic", "", model.P0},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); _, _ = w.Write([]byte(tc.reply)) }))
			defer srv.Close()
			h, _, _ := makeAdminHub(t, []string{srv.URL + "/"})
			h.channels = []config.Channel{{ID: "ch-test", Type: tc.kind, Format: tc.format, URL: srv.URL + "/hook"}}
			if tc.kind == "webhook" {
				h.channels[0].DedupByNodeIP = true
				h.channels[0].CooldownSeconds = 3600
			}
			start := time.Now().UTC()
			for _, ip := range []string{"198.51.100.1", ""} {
				for _, status := range []int{500, 0} {
					before := hits.Load()
					ev := model.Event{NodeID: "node-a", At: start, Severity: tc.severity, Rule: "SENSITIVE_PROBE", TargetIP: ip}
					for i, st := range []int{status, 200, 200} {
						ev.Evidence = &model.EventEvidence{Status: st}
						h.dispatchNotifications(context.Background(), []model.Event{ev}, start.Add(time.Duration(i)*time.Second), func(err error) { t.Error(err) })
					}
					if hits.Load()-before != 2 {
						t.Fatalf("IP present=%t/status=%d: failed and first successful probes must both deliver", ip != "", status)
					}
					start = start.Add(6 * time.Minute)
				}
			}
			if len(h.doorbellCooldown) != 0 {
				t.Fatal("legacy delivery must not write to the doorbell table")
			}
		})
	}
}

func TestProtectedNotificationsKeepLegacyWindow(t *testing.T) {
	for _, tc := range []struct{ kind, format, reply string }{
		{"feishu", "", `{"code":0}`}, {"sms", "raw", ""}, {"webhook", "slack", ""},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			for _, secs := range []int{300, 86400} {
				t.Run(strconv.Itoa(secs), func(t *testing.T) {
					var hits atomic.Int32
					srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						hits.Add(1)
						_, _ = w.Write([]byte(tc.reply))
					}))
					defer srv.Close()
					h, _, _ := makeAdminHub(t, []string{srv.URL + "/"})
					// Exercise the runtime guard even if a direct caller bypasses file/API validation.
					h.channels = []config.Channel{{ID: "ch-test", Type: tc.kind, Format: tc.format, URL: srv.URL + "/hook", DedupByNodeIP: true, CooldownSeconds: secs}}
					now := time.Now().UTC()
					scan := model.Event{At: now, NodeID: "node-a", Severity: model.P1, Rule: "SCAN_404", TargetIP: "198.51.100.1", Evidence: &model.EventEvidence{Status: 404}}
					probe := scan
					probe.Rule = "SENSITIVE_PROBE"
					for _, step := range []struct {
						minute int
						event  model.Event
						want   int32
					}{
						{0, scan, 1}, {1, probe, 2}, {2, scan, 2}, {6, scan, 3},
					} {
						h.dispatchNotifications(context.Background(), []model.Event{step.event}, now.Add(time.Duration(step.minute)*time.Minute), func(err error) { t.Error(err) })
						if got := hits.Load(); got != step.want {
							t.Fatalf("minute %d: sent %d, want %d", step.minute, got, step.want)
						}
					}
					if len(h.doorbellCooldown) != 0 {
						t.Fatal("ineligible channel wrote to the doorbell table")
					}
				})
			}
		})
	}
}

func requestNotificationJSON(h *Hub, cookie *http.Cookie, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.AddCookie(cookie)
	req.Header.Set("X-VPSGuard-Action", "1")
	w := httptest.NewRecorder()
	h.Handler().ServeHTTP(w, req)
	return w
}

func TestDoorbellOptionsOnChannelUpdate(t *testing.T) {
	const base = "/api/v1/settings/notifications"
	for _, tc := range []struct {
		name, kind, format string
		keep               bool
	}{
		{"rename", "webhook", "generic", true}, {"feishu", "feishu", "", false}, {"sms", "sms", "raw", false}, {"slack", "webhook", "slack", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, cookie, cfg := makeAdminHub(t, nil)
			w := requestNotificationJSON(h, cookie, "POST", base, `{"name":"Doorbell","type":"webhook","format":"generic","url":"https://example.com/alerts","dedup_by_node_ip":true,"cooldown_seconds":21600}`)
			if w.Code != http.StatusOK {
				t.Fatalf("create: HTTP %d %s", w.Code, w.Body)
			}
			path := base + "/" + h.channels[0].ID
			body := fmt.Sprintf(`{"name":"Updated","type":%q,"format":%q,"url":"https://example.com/updated"`, tc.kind, tc.format)
			if !tc.keep {
				for _, explicit := range []string{`,"dedup_by_node_ip":true`, `,"cooldown_seconds":600`} {
					w := requestNotificationJSON(h, cookie, "PUT", path, body+explicit+"}")
					if w.Code != http.StatusBadRequest {
						t.Fatalf("explicit %s: HTTP %d %s", explicit, w.Code, w.Body)
					}
				}
			}
			w = requestNotificationJSON(h, cookie, "PUT", path, body+"}")
			if w.Code != http.StatusOK {
				t.Fatalf("omitted options: HTTP %d %s", w.Code, w.Body)
			}
			reloaded, err := Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			wantSeconds := 0
			if tc.keep {
				wantSeconds = 21600
			}
			ch := reloaded.channels[0]
			if ch.Type != tc.kind || ch.Format != tc.format || ch.DedupByNodeIP != tc.keep || ch.CooldownSeconds != wantSeconds || ch.Name != "Updated" || ch.URL != "https://example.com/updated" {
				t.Fatalf("unexpected persisted channel: type=%s format=%s dedup=%t cooldown=%d name=%s", ch.Type, ch.Format, ch.DedupByNodeIP, ch.CooldownSeconds, ch.Name)
			}
		})
	}
}

func TestNotificationValidationMatchesAcrossInputs(t *testing.T) {
	const base = "/api/v1/settings/notifications"
	for _, channel := range []struct {
		name, spec string
		eligible   bool
	}{
		{"generic", `"type":"webhook","format":"generic"`, true},
		{"default-format", `"type":"webhook"`, true},
		{"feishu", `"type":"feishu"`, false},
		{"sms", `"type":"sms","format":"raw"`, false},
		{"slack", `"type":"webhook","format":"slack"`, false},
	} {
		t.Run(channel.name, func(t *testing.T) {
			h, cookie, _ := makeAdminHub(t, nil)
			for _, tc := range []struct {
				name, options, wantErr string
				genericOnly            bool
			}{
				{"default", "", "", false},
				{"minimum", `,"cooldown_seconds":300`, "", true},
				{"maximum", `,"cooldown_seconds":86400`, "", true},
				{"negative", `,"cooldown_seconds":-1`, "cooldown_seconds", false},
				{"one", `,"cooldown_seconds":1`, "cooldown_seconds", false},
				{"ten", `,"cooldown_seconds":10`, "cooldown_seconds", false},
				{"below-minimum", `,"cooldown_seconds":299`, "cooldown_seconds", false},
				{"above-maximum", `,"cooldown_seconds":86401`, "cooldown_seconds", false},
				{"overflow", `,"cooldown_seconds":9223372036854775808`, "cooldown_seconds", false},
				{"fractional", `,"cooldown_seconds":3.5`, "cooldown_seconds", false},
				{"exponential", `,"cooldown_seconds":1e3`, "cooldown_seconds", false},
				{"string", `,"cooldown_seconds":"100"`, "cooldown_seconds", false},
				{"dedup", `,"dedup_by_node_ip":true`, "", true},
				{"unknown", `,"unknown_channel_field":true`, "unknown_channel_field", false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					wantErr := tc.wantErr
					if tc.genericOnly && !channel.eligible {
						wantErr = "require a generic webhook"
					}
					for _, source := range []string{"config", "dynamic"} {
						t.Run(source, func(t *testing.T) {
							loaded, err := openWithNotificationFile(t, source, channel.spec, tc.options)
							if wantErr != "" {
								if err == nil || !strings.Contains(err.Error(), wantErr) {
									t.Fatalf("want %q validation error, got %v", wantErr, err)
								}
								return
							}
							if err != nil {
								t.Fatal(err)
							}
							if loaded.notifySource != source || len(loaded.channels) != 1 {
								t.Fatalf("unexpected channel source/count: %s/%d", loaded.notifySource, len(loaded.channels))
							}
						})
					}
					for _, method := range []string{"POST", "PUT"} {
						t.Run(method, func(t *testing.T) {
							path := base
							if method == "PUT" {
								path += "/" + h.channels[0].ID
							}
							body := "{" + channel.spec + `,"url":"https://example.com/alerts","severities":["P0","P1"]` + tc.options + "}"
							w := requestNotificationJSON(h, cookie, method, path, body)
							want := http.StatusOK
							if wantErr != "" {
								want = http.StatusBadRequest
							}
							if w.Code != want {
								t.Fatalf("HTTP %d, want %d: %s", w.Code, want, w.Body)
							}
							if (tc.name == "one" || tc.name == "below-minimum") && !strings.Contains(w.Body.String(), "300..86400") {
								t.Fatalf("missing range in HTTP error: %s", w.Body)
							}
						})
					}
				})
			}
		})
	}
}

func TestStoredNotificationsRejectTrailingValues(t *testing.T) {
	_, _, cfg := makeAdminHub(t, nil)
	path := filepath.Join(cfg.StateDir, "notifications.json")
	if err := os.WriteFile(path, []byte("[] {}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(cfg); err == nil {
		t.Fatal("trailing value accepted")
	}
}

func openWithNotificationFile(t *testing.T, source, spec, options string) (*Hub, error) {
	t.Helper()
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	data := []byte("[{" + spec + `,"id":"ch-test"` + `,"url":"https://example.com/hook","severities":["P0","P1"]` + options + "}]")
	path := filepath.Join(cfg.StateDir, "notifications.json")
	if source == "config" {
		path = filepath.Join(cfg.StateDir, "hub.json")
		cfgBytes, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		data = bytes.Replace(cfgBytes, []byte(`"notifications":null`), append([]byte(`"notifications":`), data...), 1)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if source == "config" {
		loaded, err := config.Load(path)
		if err != nil {
			return nil, err
		}
		cfg = loaded
	}
	return Open(cfg)
}
