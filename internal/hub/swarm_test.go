package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

func newSwarmHub(t *testing.T, mutate func(*config.Config)) *Hub {
	t.Helper()
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("invalid config: %v", err)
	}
	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func swarmEvent(at time.Time, rule, ip, path string) model.Event {
	return model.Event{
		At: at, Rule: rule, Severity: model.P0, TargetIP: ip,
		Message:  "SQL injection signature in HTTP request",
		Evidence: &model.EventEvidence{Method: "GET", Path: path, Status: 200, Bytes: 500},
	}
}

func TestSwarmAggregatesDistinctSources(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	path := "/fixtures/search.html?fixture=synthetic"
	events := []model.Event{
		swarmEvent(now.Add(-5*time.Minute), "SQLI", "192.0.2.10", path),
		swarmEvent(now.Add(-4*time.Minute), "SQLI", "192.0.2.11", path),
		swarmEvent(now.Add(-3*time.Minute), "SQLI", "192.0.2.12", path),
		swarmEvent(now.Add(-2*time.Minute), "SQLI", "192.0.2.13", path),
		swarmEvent(now.Add(-1*time.Minute), "SQLI", "192.0.2.14", path),
	}
	for i := range events {
		events[i].NodeID = "node-1"
	}
	h.mu.Lock()
	got := h.detectSwarmLocked(events, now)
	h.mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("want 1 swarm event, got %d", len(got))
	}
	ev := got[0]
	if ev.Rule != SwarmRule || ev.Severity != model.P0 {
		t.Fatalf("unexpected swarm event: %+v", ev)
	}
	if ev.Evidence == nil || ev.Evidence.Path != "/fixtures/search.html" {
		t.Fatalf("swarm evidence must keep the bare path, got %+v", ev.Evidence)
	}
	if !strings.Contains(ev.Message, "5 distinct source IPs") {
		t.Fatalf("message must report the source count: %q", ev.Message)
	}
	if ev.TargetIP != "" {
		t.Fatalf("swarm event must not carry a single target IP: %q", ev.TargetIP)
	}
}

func TestSwarmIgnoresRepeatedSingleSource(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	var events []model.Event
	for i := 0; i < 8; i++ {
		events = append(events, swarmEvent(now.Add(-time.Duration(i)*time.Minute), "SQLI", "192.0.2.10", "/fixtures/search.html"))
	}
	h.mu.Lock()
	got := h.detectSwarmLocked(events, now)
	h.mu.Unlock()
	if len(got) != 0 {
		t.Fatalf("one source must not aggregate, got %+v", got)
	}
}

func TestSwarmRespectsMinIPs(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	var events []model.Event
	for i, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"} {
		events = append(events, swarmEvent(now.Add(-time.Duration(i)*time.Minute), "SQLI", ip, "/fixtures/search.html"))
	}
	h.mu.Lock()
	got := h.detectSwarmLocked(events, now)
	h.mu.Unlock()
	if len(got) != 0 {
		t.Fatalf("4 sources are below the default threshold of 5, got %+v", got)
	}
}

func TestSwarmCooldownAndWindow(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	path := "/index.php/fixtures/search.html"
	var first []model.Event
	for i, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14"} {
		first = append(first, swarmEvent(now.Add(-time.Duration(i)*time.Minute), "SQLI", ip, path))
	}
	h.mu.Lock()
	if got := h.detectSwarmLocked(first, now); len(got) != 1 {
		h.mu.Unlock()
		t.Fatalf("want the first swarm event, got %d", len(got))
	}
	// A sixth source inside the cooldown stays quiet.
	h.mu.Unlock()
	h.mu.Lock()
	if got := h.detectSwarmLocked([]model.Event{swarmEvent(now, "SQLI", "192.0.2.15", path)}, now.Add(time.Hour)); len(got) != 0 {
		h.mu.Unlock()
		t.Fatalf("cooldown must suppress repeats, got %d", len(got))
	}
	h.mu.Unlock()
	// Once the window has fully elapsed the same path may speak again.
	h.mu.Lock()
	later := now.Add(25 * time.Hour)
	var fresh []model.Event
	for i, ip := range []string{"192.0.2.30", "192.0.2.31", "192.0.2.32", "192.0.2.33", "192.0.2.34"} {
		fresh = append(fresh, swarmEvent(later.Add(-time.Duration(i)*time.Minute), "SQLI", ip, path))
	}
	if got := h.detectSwarmLocked(fresh, later); len(got) != 1 {
		h.mu.Unlock()
		t.Fatalf("want a fresh swarm event after the window, got %d", len(got))
	}
	h.mu.Unlock()
}

func TestSwarmExpiresStaleSources(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	old := now.Add(-25 * time.Hour)
	// Four sources seen 25h ago are already outside the 24h window.
	var first []model.Event
	for i, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"} {
		first = append(first, swarmEvent(old.Add(-time.Duration(i)*time.Minute), "SQLI", ip, "/a.html"))
	}
	h.mu.Lock()
	if got := h.detectSwarmLocked(first, old); len(got) != 0 {
		h.mu.Unlock()
		t.Fatalf("four sources are below the threshold, got %d", len(got))
	}
	// A fifth source now must not resurrect the four expired ones.
	got := h.detectSwarmLocked([]model.Event{swarmEvent(now, "SQLI", "192.0.2.14", "/a.html?x=1")}, now)
	if len(got) != 0 {
		h.mu.Unlock()
		t.Fatalf("expired sources must be pruned instead of completed into a swarm, got %d", len(got))
	}
	if len(h.state.Swarm) != 1 {
		h.mu.Unlock()
		t.Fatalf("want one live bucket carrying only the fresh source, got %+v", h.state.Swarm)
	}
	for _, b := range h.state.Swarm {
		if len(b.IPs) != 1 {
			h.mu.Unlock()
			t.Fatalf("expired sources must be pruned, got %d ips", len(b.IPs))
		}
	}
	h.mu.Unlock()
}

func TestSwarmDisabled(t *testing.T) {
	off := false
	h := newSwarmHub(t, func(c *config.Config) { c.Hub.SwarmDetect = &off })
	now := time.Now().UTC()
	var events []model.Event
	for i, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14"} {
		events = append(events, swarmEvent(now.Add(-time.Duration(i)*time.Minute), "SQLI", ip, "/a.html"))
	}
	h.mu.Lock()
	got := h.detectSwarmLocked(events, now)
	h.mu.Unlock()
	if len(got) != 0 {
		t.Fatalf("swarm_detect=false must stay silent, got %d", len(got))
	}
}

func TestSwarmEventPersistsThroughHandler(t *testing.T) {
	h := newSwarmHub(t, nil)
	handler := h.Handler()
	node := "node-1"
	for i, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14"} {
		body, err := json.Marshal(model.EventBatch{NodeID: node, Events: []model.Event{
			swarmEvent(time.Now().UTC().Add(-time.Duration(i)*time.Minute), "SQLI", ip, "/fixtures/search.html?fixture=example"),
		}})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/events", strings.NewReader(string(body)))
		req.Header.Set("Authorization", "Bearer "+h.cfg.Hub.WriteToken)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("event post %d failed: %d %s", i, w.Code, w.Body.String())
		}
	}
	h.mu.Lock()
	var swarm []model.Event
	for _, ev := range h.state.Events {
		if ev.Rule == SwarmRule {
			swarm = append(swarm, ev)
		}
	}
	buckets := len(h.state.Swarm)
	h.mu.Unlock()
	if len(swarm) != 1 {
		t.Fatalf("want exactly one persisted %s event, got %d", SwarmRule, len(swarm))
	}
	if swarm[0].ID == "" || !validEventID(swarm[0].ID) {
		t.Fatalf("swarm event needs a stable id, got %q", swarm[0].ID)
	}
	if buckets != 1 {
		t.Fatalf("want one swarm bucket, got %d", buckets)
	}
	if !isSecurityEvent(swarm[0]) {
		t.Fatalf("swarm event must be retained as a security event")
	}
}

func TestSwarmIgnoresReplayedOldEvents(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	// Four sources replayed from a 25h-old backlog plus one live source must not
	// fabricate a wave: offline agents may resend historical events on reconnect.
	var replay []model.Event
	for i, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"} {
		replay = append(replay, swarmEvent(now.Add(-25*time.Hour-time.Duration(i)*time.Minute), "SQLI", ip, "/a.html"))
	}
	h.mu.Lock()
	if got := h.detectSwarmLocked(replay, now); len(got) != 0 {
		h.mu.Unlock()
		t.Fatalf("replayed backlog must not alert, got %d", len(got))
	}
	if got := h.detectSwarmLocked([]model.Event{swarmEvent(now, "SQLI", "192.0.2.14", "/a.html")}, now); len(got) != 0 {
		h.mu.Unlock()
		t.Fatalf("replayed backlog must not count toward the threshold, got %d", len(got))
	}
	for _, b := range h.state.Swarm {
		if len(b.IPs) != 1 {
			h.mu.Unlock()
			t.Fatalf("only the live source may be recorded, got %d", len(b.IPs))
		}
	}
	h.mu.Unlock()
}

func TestSwarmClampsFutureTimestamps(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	var events []model.Event
	for i, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14"} {
		// A skewed agent clock one hour ahead must not create a bucket that lives
		// 25 hours or that hides the current wave.
		events = append(events, swarmEvent(now.Add(time.Hour+time.Duration(i)*time.Minute), "SQLI", ip, "/a.html"))
	}
	h.mu.Lock()
	got := h.detectSwarmLocked(events, now)
	h.mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("future stamps must be clamped to now and still alert, got %d", len(got))
	}
}

func TestSwarmEscalatesLargerWave(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	path := "/b.html"
	var first []model.Event
	for i, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14"} {
		first = append(first, swarmEvent(now.Add(-time.Duration(i)*time.Minute), "SQLI", ip, path))
	}
	h.mu.Lock()
	if got := h.detectSwarmLocked(first, now); len(got) != 1 {
		h.mu.Unlock()
		t.Fatalf("want the first alert, got %d", len(got))
	}
	var wave []model.Event
	for i, ip := range []string{"192.0.2.20", "192.0.2.21", "192.0.2.22", "192.0.2.23", "192.0.2.24"} {
		wave = append(wave, swarmEvent(now.Add(time.Duration(i)*time.Second), "SQLI", ip, path))
	}
	// Ten sources inside the cooldown is a doubling of the first wave and must escalate.
	got := h.detectSwarmLocked(wave, now.Add(5*time.Minute))
	h.mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("a doubled wave must escalate inside the cooldown, got %d", len(got))
	}
	if !strings.Contains(got[0].Message, "10 distinct source IPs") {
		t.Fatalf("escalation must report the larger count: %q", got[0].Message)
	}
}

func TestSwarmRollbackLeavesPreviousBucketsIntact(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	h.mu.Lock()
	if got := h.detectSwarmLocked([]model.Event{swarmEvent(now, "SQLI", "192.0.2.10", "/keep.html")}, now); len(got) != 0 {
		h.mu.Unlock()
		t.Fatalf("single source must not alert")
	}
	snapshot := h.state.Swarm
	// Simulate a failed store.Write: the handler restores the previous map, which
	// must not have been mutated in place by the detection pass.
	if got := h.detectSwarmLocked([]model.Event{swarmEvent(now, "RCE", "192.0.2.11", "/new.html")}, now); len(got) != 0 {
		h.mu.Unlock()
		t.Fatalf("single source must not alert")
	}
	if len(snapshot) != 1 {
		h.mu.Unlock()
		t.Fatalf("previous bucket map must stay untouched for rollback, got %d buckets", len(snapshot))
	}
	h.state.Swarm = snapshot
	if _, ok := h.state.Swarm["RCE|/new.html"]; ok {
		h.mu.Unlock()
		t.Fatalf("rollback must drop the in-flight bucket")
	}
	h.mu.Unlock()
}

func TestSwarmPathSanitizesControlChars(t *testing.T) {
	if got := swarmPath("/a\r\nInject: x?q=1"); strings.ContainsAny(got, "\r\n") {
		t.Fatalf("control characters must be stripped: %q", got)
	}
	if got := swarmPath("/fixtures/search.html?fixture=example,(select 1)"); got != "/fixtures/search.html" {
		t.Fatalf("query must be dropped: %q", got)
	}
	long := "/" + strings.Repeat("界", 300)
	if got := swarmPath(long); len(got) > swarmPathLimit || !utf8ValidString(got) {
		t.Fatalf("truncation must keep valid UTF-8 within the limit: len=%d", len(got))
	}
}

func utf8ValidString(s string) bool {
	for _, r := range s {
		if r == '\uFFFD' {
			return false
		}
	}
	return true
}

func TestSwarmBucketCapHolds(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	h.mu.Lock()
	for i := 0; i < swarmMaxBuckets+8; i++ {
		path := fmt.Sprintf("/scan-%02d.html", i)
		var batch []model.Event
		for j, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14"} {
			batch = append(batch, swarmEvent(now.Add(-time.Duration(j)*time.Second), "SQLI", ip, path))
		}
		h.detectSwarmLocked(batch, now.Add(time.Duration(i)*time.Minute))
	}
	total := len(h.state.Swarm)
	h.mu.Unlock()
	if total > swarmMaxBuckets {
		t.Fatalf("bucket cap must hold, got %d", total)
	}
}

func TestSwarmTreatsEquivalentAddressesAsOneSource(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	// The same IPv6 source in three spellings plus an IPv4-mapped pair must count
	// as two sources, not five.
	ips := []string{"2001:db8::1", "2001:DB8:0:0:0:0:0:1", "2001:0db8::0001", "::ffff:192.0.2.10", "192.0.2.10"}
	var events []model.Event
	for i, ip := range ips {
		events = append(events, swarmEvent(now.Add(-time.Duration(i)*time.Minute), "SQLI", ip, "/a.html"))
	}
	h.mu.Lock()
	got := h.detectSwarmLocked(events, now)
	h.mu.Unlock()
	if len(got) != 0 {
		t.Fatalf("equivalent source spellings must not fabricate a wave, got %d", len(got))
	}
}

func TestSwarmPathDropsHostAndUserinfo(t *testing.T) {
	if got := swarmPath("http://user:secret@example.invalid/fixtures/search.html?x=1"); got != "/fixtures/search.html" {
		t.Fatalf("absolute-form target must keep only the path, got %q", got)
	}
	if got := swarmPath("https://host/manage/a.html"); strings.Contains(got, "host") || strings.Contains(got, "secret") {
		t.Fatalf("host or credentials leaked into path: %q", got)
	}
}

func TestSwarmAlertBypassesChannelCooldown(t *testing.T) {
	h := newSwarmHub(t, nil)
	ch := config.Channel{ID: "ch-1", Type: "webhook"}
	ev := model.Event{Rule: SwarmRule, Severity: model.P0, NodeID: "node-1", Evidence: &model.EventEvidence{Path: "/a.html"}}
	_, _, window, _ := h.notificationCooldownLocked(ch, ev)
	if window != 0 {
		t.Fatalf("aggregate alerts must not be suppressed by the channel cooldown, got %s", window)
	}
	other := model.Event{Rule: "SQLI", Severity: model.P0, NodeID: "node-1", TargetIP: "192.0.2.10"}
	if _, _, window, _ := h.notificationCooldownLocked(ch, other); window <= 0 {
		t.Fatalf("raw P0 events must keep the standard cooldown, got %s", window)
	}
}

func TestSwarmPruneReleasesExpiredCooldownBuckets(t *testing.T) {
	h := newSwarmHub(t, nil)
	now := time.Now().UTC()
	h.mu.Lock()
	h.state.Swarm = make(map[string]swarmBucket, swarmMaxBuckets+1)
	// Fill every slot with an alerted-but-expired bucket.
	for i := 0; i < swarmMaxBuckets; i++ {
		alerted := now.Add(-25 * time.Hour)
		h.state.Swarm[fmt.Sprintf("SQLI|/old-%02d.html", i)] = swarmBucket{
			Rule: "SQLI", Path: fmt.Sprintf("/old-%02d.html", i),
			IPs:       []swarmIP{{IP: "192.0.2.10", At: now.Add(-time.Minute)}},
			AlertedAt: &alerted, AlertedCount: 5,
		}
	}
	// A brand-new path must survive the eviction pass.
	got := h.detectSwarmLocked([]model.Event{swarmEvent(now, "SQLI", "192.0.2.99", "/fresh.html")}, now)
	if len(got) != 0 {
		h.mu.Unlock()
		t.Fatalf("a single source must not alert")
	}
	if _, ok := h.state.Swarm["SQLI|/fresh.html"]; !ok {
		h.mu.Unlock()
		t.Fatalf("a fresh bucket must not be starved by buckets whose cooldown already expired")
	}
	h.mu.Unlock()
}

func TestSwarmPathFailClosed(t *testing.T) {
	for _, raw := range []string{"//user:secret@host", "//host", "", "?q=1"} {
		if got := swarmPath(raw); got != "" {
			t.Fatalf("input %q must fail closed, got %q", raw, got)
		}
	}
}

func TestSwarmPathDropsFragment(t *testing.T) {
	if got := swarmPath("/a/b#token=secret"); got != "/a/b" {
		t.Fatalf("fragment must be dropped: %q", got)
	}
	if got := swarmPath("/a/b?x=1#tok"); got != "/a/b" {
		t.Fatalf("query and fragment must be dropped: %q", got)
	}
}

func TestSwarmPathStripsPathParams(t *testing.T) {
	cases := map[string]string{
		"/app;jsessionid=SECRET/x":   "/app/x",
		"/app%3bjsessionid=SECRET/x": "/app/x",
		"/a;token=abc/b;sid=1":       "/a/b",
	}
	for in, want := range cases {
		if got := swarmPath(in); got != want {
			t.Fatalf("path params must be stripped: %q -> %q (want %q)", in, got, want)
		}
	}
}

func TestSwarmUsesSeparateChannelBudget(t *testing.T) {
	h := newSwarmHub(t, nil)
	swarm := model.Event{Rule: SwarmRule, Severity: model.P0, NodeID: "node-1", Evidence: &model.EventEvidence{Path: "/a.html"}}
	raw := model.Event{Rule: "SQLI", Severity: model.P0, NodeID: "node-1", TargetIP: "192.0.2.10"}
	if !isSwarmOnlyBatch([]model.Event{swarm}) || isSwarmOnlyBatch([]model.Event{swarm, raw}) {
		t.Fatal("batch classification must be all-or-nothing")
	}

	var mu sync.Mutex
	deliveries := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		deliveries++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	h.cfg.Hub.AllowLocalNotifyURLs = []string{srv.URL}
	h.notifyMu.Lock()
	h.channels = []config.Channel{{ID: "ch-1", Name: "cap1", Type: "webhook", Format: "generic", URL: srv.URL, Severities: []string{"P0"}, MaxPerHour: 1}}
	h.notifyMu.Unlock()

	now := time.Now().UTC()
	// The aggregate spends its own budget slot; the raw P0 must still go out even
	// though the channel allows only one non-swarm delivery per hour.
	h.dispatchNotifications(context.Background(), []model.Event{swarm}, now, nil)
	h.dispatchNotifications(context.Background(), []model.Event{raw}, now.Add(time.Second), nil)
	mu.Lock()
	got := deliveries
	mu.Unlock()
	if got != 2 {
		t.Fatalf("swarm digest must not consume the raw P0 channel budget, deliveries=%d", got)
	}
	// A second raw P0 in the same hour is still rate-limited by the shared budget.
	h.dispatchNotifications(context.Background(), []model.Event{raw}, now.Add(2*time.Second), nil)
	mu.Lock()
	got = deliveries
	mu.Unlock()
	if got != 2 {
		t.Fatalf("raw P0 hourly limit must still apply, deliveries=%d", got)
	}
}

func TestSwarmPathParamSegmentsDoNotSurvive(t *testing.T) {
	cases := map[string]string{
		"/app;jsessionid=SECRET/x":          "/app/x",
		"/app;jsessionid=SECRET%2Fhidden/x": "/app/x",
		"/app%3Bjsessionid=SECRET/x":        "/app/x",
		"/app%3bjsessionid=SECRET/x":        "/app/x",
		"/ünïcode;token=abc/x":              "/ünïcode/x",
		"/a;t=1/b;t=2/c;t=3":                "/a/b/c",
	}
	for in, want := range cases {
		got := swarmPath(in)
		if got != want {
			t.Fatalf("path params must not survive: %q -> %q (want %q)", in, got, want)
		}
		if strings.Contains(strings.ToLower(got), "secret") || strings.Contains(got, ";") {
			t.Fatalf("parameter value leaked: %q", got)
		}
	}
}

func TestSwarmQueuesAreSeparate(t *testing.T) {
	h := newSwarmHub(t, nil)
	swarm := model.Event{Rule: SwarmRule, Severity: model.P0, NodeID: "node-1", Evidence: &model.EventEvidence{Path: "/a.html"}}
	raw := model.Event{Rule: "SQLI", Severity: model.P0, NodeID: "node-1", TargetIP: "192.0.2.10"}
	h.enqueueNotify([]model.Event{raw})
	h.enqueueNotify([]model.Event{swarm})
	if got := len(h.notifyCh); got != 1 {
		t.Fatalf("raw batch must use the raw queue, got %d", got)
	}
	if got := len(h.swarmNotifyCh); got != 1 {
		t.Fatalf("aggregate batch must use the swarm queue, got %d", got)
	}
	if got := len(h.feishuNotifyCh); got != 1 {
		t.Fatalf("raw feishu batch must use the raw queue, got %d", got)
	}
	if got := len(h.swarmFeishuNotifyCh); got != 1 {
		t.Fatalf("aggregate feishu batch must use the swarm queue, got %d", got)
	}
}

func TestSwarmPathEncodedAndTruncatedTargets(t *testing.T) {
	cases := map[string]string{
		// Encoded query/fragment separators must not survive decoding into the path.
		"/app%3Fsecret=1/x": "/app",
		"/app%23frag/x":     "/app",
		"/app%3fa=1/x":      "/app",
		// Upstream evidence truncation can cut a %XX escape in half; the hit must
		// still aggregate instead of being dropped.
		"/app%2": "/app%2",
		"/app%":  "/app%",
		// Encoded path parameter plus an encoded slash inside its value.
		"/app%3ba=1%2Fhidden/y": "/app/y",
		"/app%3ba=1%2fhidden/y": "/app/y",
		"/app%3Ba=1%2Fhidden/y": "/app/y",
		// Encoded query marker plus a half-cut escape: still no query content.
		"/app%3Fsecret=1%2": "/app",
	}
	for in, want := range cases {
		if got := swarmPath(in); got != want {
			t.Fatalf("%q -> %q (want %q)", in, got, want)
		}
	}
}

func TestSwarmPathBoundaryInsidePathParam(t *testing.T) {
	cases := map[string]string{
		// The encoded query marker sits inside a path parameter segment.
		"/app;x=1%3Fq=2%2": "/app",
		"/app;x=1%3Fq=2":   "/app",
		// The cut must happen before parameter stripping: the trailing "/c" sits
		// after the encoded boundary and belongs to the query, not to the path.
		"/a;x=1%3Fb/c":      "/a",
		"/a;x=1%23b/c":      "/a",
		"/http://h%3Fq=1%2": "/http://h",
	}
	for in, want := range cases {
		if got := swarmPath(in); got != want {
			t.Fatalf("%q -> %q (want %q)", in, got, want)
		}
	}
}

func TestPathSwarmWriteFailurePreservesRawEventsAndNotification(t *testing.T) {
	h := newSwarmHub(t, func(cfg *config.Config) { cfg.Hub.SwarmMinIPs = 2 })
	now := time.Now().UTC()
	path := "/fixtures/search"
	first := swarmEvent(now, "SQLI", "192.0.2.20", path)
	postP0Events(t, h, "node-a", first)
	takeP0Batch(h.notifyCh)
	takeP0Batch(h.feishuNotifyCh)

	second := swarmEvent(now, "SQLI", "192.0.2.21", path)
	scan := swarmEvent(now, "SCAN_404", "192.0.2.22", "/fixtures/scan")
	scan.Severity, scan.Evidence.Status = model.P1, 404
	h.alertMu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		postP0Events(t, h, "node-a", second, scan)
	}()

	// The scan requires disposition, keeping this request at alertMu after
	// its raw events are durable and before it can write a path digest.
	var raw []model.Event
	originalPath := h.path
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		if len(h.state.Events) == 3 {
			raw = slices.Clone(h.state.Events)
			h.path = filepath.Join(h.cfg.StateDir, "missing-dir", "hub.json")
		}
		h.mu.Unlock()
		if raw != nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	h.alertMu.Unlock()
	<-done
	if raw == nil {
		t.Fatal("raw events never reached the disposition gate")
	}
	if !slices.Equal(h.state.Events, raw) {
		t.Fatalf("failed path write changed raw event history: %+v", h.state.Events)
	}
	if got := h.state.Swarm["SQLI|"+path].IPs; len(got) != 1 || got[0].IP != first.TargetIP {
		t.Fatalf("failed path write changed the existing bucket: %+v", got)
	}
	var disk data
	if err := store.Read(originalPath, &disk); err != nil || len(disk.Events) != 3 || disk.Events[1].ID != raw[1].ID {
		t.Fatalf("expected durable raw events: %+v, %v", disk.Events, err)
	}
	for _, queue := range []chan []model.Event{h.notifyCh, h.feishuNotifyCh} {
		if got := takeP0Batch(queue); len(got) != 1 || got[0].ID != raw[1].ID {
			t.Fatalf("raw notification lost after aggregate write failure: %+v", got)
		}
	}
	if len(h.swarmNotifyCh) != 0 || len(h.swarmFeishuNotifyCh) != 0 {
		t.Fatal("unpersisted aggregate was notified")
	}
}

func TestPathSwarmReturnsDigestAfterRenameSyncError(t *testing.T) {
	h := newSwarmHub(t, func(cfg *config.Config) { cfg.Hub.SwarmMinIPs = 2 })
	now := time.Now().UTC()
	path := "/fixtures/search"
	first := swarmEvent(now, "SQLI", "192.0.2.20", path)
	second := swarmEvent(now, "SQLI", "192.0.2.21", path)
	digests := h.persistPathSwarmWithWrite([]model.Event{first, second}, func(file string, value any) error {
		if err := store.Write(file, value); err != nil {
			t.Fatalf("could not publish fixture generation: %v", err)
		}
		return fmt.Errorf("fixture directory sync failure")
	})
	if len(digests) != 1 || digests[0].ID == "" {
		t.Fatalf("a published digest must remain eligible for notification: %+v", digests)
	}
	var disk data
	if err := store.Read(h.path, &disk); err != nil || len(disk.Events) != 1 || disk.Events[0].ID != digests[0].ID {
		t.Fatalf("expected published digest: %+v, %v", disk.Events, err)
	}
	key := "SQLI|" + path
	if len(h.state.Events) != 1 || h.state.Events[0].ID != digests[0].ID ||
		h.state.Swarm[key].AlertedAt == nil || disk.Swarm[key].AlertedAt == nil ||
		!h.state.Swarm[key].AlertedAt.Equal(*disk.Swarm[key].AlertedAt) {
		t.Fatalf("published events and alert marker must match in memory and on disk")
	}
	if !h.enqueueNotify(digests) {
		t.Fatal("published digest failed to enqueue")
	}
	for _, q := range []chan []model.Event{h.swarmNotifyCh, h.swarmFeishuNotifyCh} {
		if got := takeP0Batch(q); len(got) != 1 || got[0].ID != digests[0].ID {
			t.Fatalf("published digest missing from notification queue: %+v", got)
		}
	}
}
