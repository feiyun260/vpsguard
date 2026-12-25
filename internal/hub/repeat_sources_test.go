package hub

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func testNodeTokenHubConfig(dir string) config.Config {
	cfg := config.Defaults()
	cfg.StateDir = dir
	cfg.Hub.ReadToken = "rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr"
	cfg.Hub.NodeTokens = map[string]string{
		"node-1":  "t1111111111111111111111111111111",
		"node-2":  "t2222222222222222222222222222222",
		"node-3":  "t3333333333333333333333333333333",
		"node-10": "t1010101010101010101010101010101",
	}
	return cfg
}

func TestRepeatSourcesAggregationAndFilters(t *testing.T) {
	h, err := Open(testNodeTokenHubConfig(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)

	makeP0 := func(id, node, ip, rule string, at time.Time, dry bool) model.Event {
		ev := model.Event{
			ID:       id,
			At:       at,
			NodeID:   node,
			Rule:     rule,
			Severity: model.P0,
			TargetIP: ip,
			Message:  "attack",
			Ban:      &model.Ban{IP: ip, Rule: rule, Backend: "ufw", DryRun: dry, CreatedAt: at, ExpiresAt: at.Add(time.Hour)},
			Evidence: &model.EventEvidence{Action: "banned"},
		}
		if dry {
			ev.Evidence.Action = "dry_run"
		}
		return ev
	}

	// 1. Cross-node public scanner hitting 3 distinct nodes -> MUST appear.
	h.recordRepeatSource(makeP0("ev-1", "node-10", "203.0.113.10", "RCE", now.Add(-2*time.Hour), false), now, "node-10")
	h.recordRepeatSource(makeP0("ev-2", "node-2", "203.0.113.10", "SQLI", now.Add(-time.Hour), false), now, "node-2")
	h.recordRepeatSource(makeP0("ev-3", "node-1", "203.0.113.10", "RCE", now.Add(-10*time.Minute), false), now, "node-1")
	// Duplicate event ID AND HTTP retry with a brand-new event ID but same (node, rule, at) must not double-count.
	h.recordRepeatSource(makeP0("ev-3", "node-1", "203.0.113.10", "RCE", now.Add(-10*time.Minute), false), now, "node-1")
	h.recordRepeatSource(makeP0("ev-3-retry", "node-1", "203.0.113.10", "RCE", now.Add(-10*time.Minute), false), now, "node-1")
	// Empty authNodeID OR mismatched authNodeID MUST be ignored even when NodeTokens is configured.
	h.recordRepeatSource(makeP0("ev-unver", "node-3", "203.0.113.10", "RCE", now.Add(-5*time.Minute), false), now, "")
	h.recordRepeatSource(makeP0("ev-mismatch", "node-3", "203.0.113.10", "RCE", now.Add(-4*time.Minute), false), now, "node-1")

	// 2. Only 2 distinct nodes (even with 3 hits) -> MUST NOT appear.
	h.recordRepeatSource(makeP0("ev-4", "node-1", "203.0.113.20", "RCE", now.Add(-time.Hour), false), now, "node-1")
	h.recordRepeatSource(makeP0("ev-5", "node-1", "203.0.113.20", "RCE", now.Add(-50*time.Minute), false), now, "node-1")
	h.recordRepeatSource(makeP0("ev-6", "node-2", "203.0.113.20", "RCE", now.Add(-40*time.Minute), false), now, "node-2")

	// 3. Invalid/contradictory ban proofs -> MUST NOT appear:
	//    dry-run, nil Ban, empty Ban.IP, bogus backend, uppercase/spaced backend.
	for i, n := range []string{"node-1", "node-2", "node-3"} {
		dryBad := makeP0("ev-dry-"+n, n, "203.0.113.30", "RCE", now.Add(-time.Duration(i+1)*time.Minute), true)
		dryBad.Evidence.Action = "banned"
		h.recordRepeatSource(dryBad, now, n)

		nilBan := makeP0("ev-nil-"+n, n, "203.0.113.31", "RCE", now.Add(-time.Duration(i+1)*time.Minute), false)
		nilBan.Ban = nil
		h.recordRepeatSource(nilBan, now, n)

		emptyBanIP := makeP0("ev-eip-"+n, n, "203.0.113.32", "RCE", now.Add(-time.Duration(i+1)*time.Minute), false)
		emptyBanIP.Ban.IP = ""
		h.recordRepeatSource(emptyBanIP, now, n)

		bogusBackend := makeP0("ev-bogus-"+n, n, "203.0.113.33", "RCE", now.Add(-time.Duration(i+1)*time.Minute), false)
		bogusBackend.Ban.Backend = "bogus"
		h.recordRepeatSource(bogusBackend, now, n)

		weirdBackend := makeP0("ev-weird-"+n, n, "203.0.113.34", "RCE", now.Add(-time.Duration(i+1)*time.Minute), false)
		weirdBackend.Ban.Backend = " UFW "
		h.recordRepeatSource(weirdBackend, now, n)
	}

	// 4. Private IP -> MUST NOT appear.
	h.recordRepeatSource(makeP0("ev-10", "node-1", "10.0.0.5", "RCE", now.Add(-time.Minute), false), now, "node-1")
	h.recordRepeatSource(makeP0("ev-11", "node-2", "10.0.0.5", "RCE", now.Add(-time.Minute), false), now, "node-2")
	h.recordRepeatSource(makeP0("ev-12", "node-3", "10.0.0.5", "RCE", now.Add(-time.Minute), false), now, "node-3")

	// 5. Expired (>24h) hits -> MUST NOT count.
	h.recordRepeatSource(makeP0("ev-13", "node-1", "203.0.113.40", "RCE", now.Add(-25*time.Hour), false), now, "node-1")
	h.recordRepeatSource(makeP0("ev-14", "node-2", "203.0.113.40", "RCE", now.Add(-time.Minute), false), now, "node-2")
	h.recordRepeatSource(makeP0("ev-15", "node-3", "203.0.113.40", "RCE", now.Add(-time.Minute), false), now, "node-3")

	got := h.repeatSourcesSnapshot(now)
	if len(got) != 1 {
		t.Fatalf("want 1 repeat source, got %+v", got)
	}
	if got[0].IP != "203.0.113.10" || got[0].Count != 3 || len(got[0].Nodes) != 3 {
		t.Fatalf("unexpected repeat source: %+v", got[0])
	}
	if got[0].Nodes[0] != "node-1" || got[0].Nodes[1] != "node-2" || got[0].Nodes[2] != "node-10" {
		t.Fatalf("nodes not naturally sorted: %v", got[0].Nodes)
	}
	if len(got[0].Rules) != 2 || got[0].Rules[0] != "RCE" || got[0].Rules[1] != "SQLI" {
		t.Fatalf("unexpected rules: %v", got[0].Rules)
	}

	// Allowlisting the IP must immediately hide it from repeat sources.
	h.allowMu.Lock()
	h.allowPrefixes = append(h.allowPrefixes, netip.MustParsePrefix("203.0.113.10/32"))
	h.allowMu.Unlock()
	if after := h.repeatSourcesSnapshot(now); len(after) != 0 {
		t.Fatalf("allowlisted IP still appeared in repeat sources: %+v", after)
	}
}

func TestRepeatSourcesDisabledUnderSharedWriteTokenAndNoHistoryPromotion(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	// Phase 1: Hub runs with shared write_token and writes 3 P0 events with 3 node_ids
	// to security_events.jsonl.
	var lines []byte
	for i, n := range []string{"node-1", "node-2", "node-3"} {
		ev := model.Event{
			ID: "ev-shared-" + n, At: now.Add(-time.Duration(i+1) * time.Minute), NodeID: n, Rule: "RCE", Severity: model.P0, TargetIP: "198.51.100.77",
			Ban:      &model.Ban{IP: "198.51.100.77", Rule: "RCE", Backend: "ufw", CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
			Evidence: &model.EventEvidence{Action: "banned"},
		}
		b, _ := json.Marshal(ev)
		lines = append(lines, b...)
		lines = append(lines, '\n')
	}
	if err := os.WriteFile(filepath.Join(dir, "security_events.jsonl"), lines, 0600); err != nil {
		t.Fatal(err)
	}
	sharedCfg := config.Defaults()
	sharedCfg.StateDir = dir
	sharedCfg.Hub.ReadToken = "rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr"
	sharedCfg.Hub.WriteToken = "wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww"
	hShared, err := Open(sharedCfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := hShared.repeatSourcesSnapshot(now); len(got) != 0 {
		t.Fatalf("shared write_token mode must not emit repeat sources: %+v", got)
	}

	// Phase 2: Operator migrates to per-node tokens and restarts Hub.
	// Unverified historical security_events.jsonl entries MUST NOT be promoted.
	hNodeTok, err := Open(testNodeTokenHubConfig(dir))
	if err != nil {
		t.Fatal(err)
	}
	if got := hNodeTok.repeatSourcesSnapshot(now); len(got) != 0 {
		t.Fatalf("historical shared-token events must not promote after switching to node_tokens: %+v", got)
	}

	// Phase 3: Verified per-node-token hits persist to repeat_sources.json and survive restart.
	for i, n := range []string{"node-1", "node-2", "node-3"} {
		hNodeTok.recordRepeatSource(model.Event{
			ID: "ev-ver-" + n, At: now.Add(-time.Duration(i+1) * time.Minute), NodeID: n, Rule: "RCE", Severity: model.P0, TargetIP: "198.51.100.88",
			Ban:      &model.Ban{IP: "198.51.100.88", Rule: "RCE", Backend: "firewalld", CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
			Evidence: &model.EventEvidence{Action: "banned"},
		}, now, n)
	}
	hRestarted, err := Open(testNodeTokenHubConfig(dir))
	if err != nil {
		t.Fatal(err)
	}
	ov := hRestarted.snapshot(now)
	if len(ov.RepeatSources) != 1 || ov.RepeatSources[0].IP != "198.51.100.88" || len(ov.RepeatSources[0].Nodes) != 3 {
		t.Fatalf("verified repeat_sources.json must restore across restart, got %+v", ov.RepeatSources)
	}
}

func TestRepeatSourcesRejectsSpoofedEventNodeIDViaHTTP(t *testing.T) {
	h, err := Open(testNodeTokenHubConfig(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	batch := model.EventBatch{
		NodeID: "node-1",
		Events: []model.Event{
			{At: now, NodeID: "node-1", Rule: "RCE", Severity: model.P0, TargetIP: "198.51.100.91", Message: "m",
				Ban:      &model.Ban{IP: "198.51.100.91", Rule: "RCE", Backend: "ufw", CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
				Evidence: &model.EventEvidence{Action: "banned"}},
			{At: now.Add(time.Second), NodeID: "node-2", Rule: "RCE", Severity: model.P0, TargetIP: "198.51.100.91", Message: "m",
				Ban:      &model.Ban{IP: "198.51.100.91", Rule: "RCE", Backend: "ufw", CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
				Evidence: &model.EventEvidence{Action: "banned"}},
			{At: now.Add(2 * time.Second), NodeID: "node-3", Rule: "RCE", Severity: model.P0, TargetIP: "198.51.100.91", Message: "m",
				Ban:      &model.Ban{IP: "198.51.100.91", Rule: "RCE", Backend: "ufw", CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
				Evidence: &model.EventEvidence{Action: "banned"}},
		},
	}
	body, _ := json.Marshal(batch)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/events", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer t1111111111111111111111111111111")
	rr := httptest.NewRecorder()
	h.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d: %s", rr.Code, rr.Body.String())
	}
	if got := h.repeatSourcesSnapshot(now.Add(5 * time.Second)); len(got) != 0 {
		t.Fatalf("single node forged cross-node repeat source: %+v", got)
	}
}

func TestLoadSecurityLoggedIDsContinuesPastOversizedLine(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	evBefore, _ := json.Marshal(model.Event{ID: "ev-before", At: now, Rule: "RCE", Severity: model.P0, Message: "ok"})
	evAfter, _ := json.Marshal(model.Event{ID: "ev-after", At: now, Rule: "RCE", Severity: model.P0, Message: "ok"})
	hugeLine := []byte(`{"id":"ev-huge","message":"` + strings.Repeat("A", (1<<20)+64) + `"}`)

	var buf bytes.Buffer
	buf.Write(evBefore)
	buf.WriteByte('\n')
	buf.Write(hugeLine)
	buf.WriteByte('\n')
	buf.Write(evAfter)
	buf.WriteByte('\n')
	if err := os.WriteFile(filepath.Join(dir, "security_events.jsonl"), buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	h, err := Open(testNodeTokenHubConfig(dir))
	if err != nil {
		t.Fatal(err)
	}
	if !h.isSecurityEventLogged("ev-before") || !h.isSecurityEventLogged("ev-after") {
		t.Fatalf("loadSecurityLoggedIDs must recover IDs both before and after an oversized line")
	}
}

func TestBatchAndSingleCommandQueueHardening(t *testing.T) {
	dir := t.TempDir()
	h, err := Open(testNodeTokenHubConfig(dir))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	// 1. Request-level validation error MUST report Failed=1 (not 0).
	badResp := h.createBatchActionsWithActor(BatchActionRequest{
		NodeIDs: []string{"node-1"}, Action: "ban", TargetIP: "127.0.0.1", TTL: "24h",
	}, "admin", "198.51.100.1")
	if badResp.Failed != 1 || badResp.Succeeded != 0 {
		t.Fatalf("request-level error must report Failed=1, got %+v", badResp)
	}

	// 2. Expired or dry-run bans on node snapshot must NOT be skipped as already_banned.
	h.mu.Lock()
	h.state.Nodes["node-1"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID: "node-1",
			Bans: []model.Ban{
				{IP: "203.0.113.77", Rule: "RCE", Backend: "ufw", DryRun: false, CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Minute)},
				{IP: "203.0.113.78", Rule: "RCE", Backend: "noop", DryRun: true, CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
			},
		},
		LastSeen: now,
	}
	h.mu.Unlock()
	for _, ip := range []string{"203.0.113.77", "203.0.113.78"} {
		resp := h.createBatchActionsWithActor(BatchActionRequest{
			NodeIDs: []string{"node-1"}, Action: "ban", TargetIP: ip, TTL: "24h", Reason: "test",
		}, "admin", "198.51.100.1")
		if resp.Succeeded != 1 || resp.Skipped != 0 || resp.Results[0].Command.RequestedBy != "admin" {
			t.Fatalf("expired/dry-run ban for %s should queue new command by admin, got %+v", ip, resp)
		}
	}

	// 3. Shared queue full of pending commands must reject BOTH batch AND single-node
	//    additions without evicting active pending commands, and audit "failure".
	h.cmdMu.Lock()
	h.commands = make([]model.NodeCommand, 0, maxStoredCommands)
	for i := 0; i < maxStoredCommands; i++ {
		h.commands = append(h.commands, model.NodeCommand{
			ID: "cmd-p", NodeID: "node-2", Action: "ban", TargetIP: "198.51.100.2",
			Status: "pending", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		})
	}
	h.cmdMu.Unlock()
	fullResp := h.createBatchActionsWithActor(BatchActionRequest{
		NodeIDs: []string{"node-1"}, Action: "ban", TargetIP: "203.0.113.79", TTL: "24h",
	}, "admin", "198.51.100.1")
	if fullResp.Failed != 1 || fullResp.Succeeded != 0 || len(h.commands) != maxStoredCommands {
		t.Fatalf("full pending queue must reject without dropping pending cmds, got %+v", fullResp)
	}
	if _, ok := appendCommandWithCap(h.commands, model.NodeCommand{ID: "single-1", Status: "pending"}); ok {
		t.Fatal("single-node queue helper must refuse eviction when every slot is pending")
	}
	auditData, err := os.ReadFile(filepath.Join(dir, "audit_security.jsonl"))
	if err != nil || !strings.Contains(string(auditData), `"result":"failure"`) {
		t.Fatalf("all-failed batch must record failure audit result, got err=%v body=%s", err, string(auditData))
	}

	// 4. Persistence failure rolls back in-memory queue and reports failure.
	h.cmdMu.Lock()
	h.commands = nil
	h.cmdMu.Unlock()
	// Make commands.json a directory so atomic rename fails deterministically.
	if err := os.RemoveAll(filepath.Join(dir, "commands.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "commands.json"), 0700); err != nil {
		t.Fatal(err)
	}
	persistFail := h.createBatchActionsWithActor(BatchActionRequest{
		NodeIDs: []string{"node-1"}, Action: "ban", TargetIP: "203.0.113.80", TTL: "24h",
	}, "admin", "198.51.100.1")
	if persistFail.Succeeded != 0 || persistFail.Failed != 1 || len(h.commands) != 0 {
		t.Fatalf("persist failure must roll back memory and report failure, got resp=%+v cmds=%d", persistFail, len(h.commands))
	}
}
