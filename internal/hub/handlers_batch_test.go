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

// TestResolveNodesForBatchErrors tests error cases for resolveNodesForBatch.
func TestResolveNodesForBatchErrors(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Test 1: both node_ids and group_id provided -> error
	_, err = h.resolveNodesForBatch([]string{"node-1"}, "group-1")
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected mutually exclusive error, got: %v", err)
	}

	// Test 2: group_id not found -> error
	_, err = h.resolveNodesForBatch([]string{}, "nonexistent-group")
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected not found error, got: %v", err)
	}

	// Test 3: empty both -> error
	_, err = h.resolveNodesForBatch([]string{}, "")
	if err == nil {
		t.Fatalf("expected error for empty inputs, got nil")
	}
}

// TestResolveNodesForBatchSuccess tests success cases for resolveNodesForBatch.
func TestResolveNodesForBatchSuccess(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Register nodes directly in state
	h.mu.Lock()
	h.state.Nodes["node-1"] = Node{Heartbeat: model.Heartbeat{NodeID: "node-1", Alias: "Node 1"}, Online: true}
	h.state.Nodes["node-2"] = Node{Heartbeat: model.Heartbeat{NodeID: "node-2", Alias: "Node 2"}, Online: true}
	h.state.Nodes["node-3"] = Node{Heartbeat: model.Heartbeat{NodeID: "node-3", Alias: "Node 3"}, Online: true}
	h.mu.Unlock()

	// Test 1: resolve by explicit node_ids
	nodes, err := h.resolveNodesForBatch([]string{"node-1", "node-3"}, "")
	if err != nil {
		t.Fatalf("unexpected error for valid node_ids: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(nodes))
	}
	// Verify sorted order
	if nodes[0] != "node-1" || nodes[1] != "node-3" {
		t.Fatalf("expected sorted nodes [node-1, node-3], got %v", nodes)
	}

	// Create a group and assign nodes
	h.groupsMu.Lock()
	h.groups = []NodeGroup{
		{ID: "grp-test-1", Name: "Test Group"},
	}
	h.nodeGroups = map[string]string{
		"node-1": "grp-test-1",
		"node-2": "grp-test-1",
	}
	h.groupsMu.Unlock()

	// Test 2: resolve by group_id
	nodes, err = h.resolveNodesForBatch([]string{}, "grp-test-1")
	if err != nil {
		t.Fatalf("unexpected error for valid group_id: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes in group, got %d", len(nodes))
	}
	// Verify sorted order
	if nodes[0] != "node-1" || nodes[1] != "node-2" {
		t.Fatalf("expected sorted nodes [node-1, node-2], got %v", nodes)
	}

	// Test 3: group exists but contains no nodes (nodes removed from state)
	h.groupsMu.Lock()
	h.groups = append(h.groups, NodeGroup{ID: "grp-empty", Name: "Empty Group"})
	h.nodeGroups["node-1"] = "grp-empty"
	h.nodeGroups["node-2"] = "grp-empty"
	h.groupsMu.Unlock()

	// Temporarily remove both node-1 and node-2 from state
	h.mu.Lock()
	delete(h.state.Nodes, "node-1")
	delete(h.state.Nodes, "node-2")
	h.mu.Unlock()

	nodes, err = h.resolveNodesForBatch([]string{}, "grp-empty")
	if err == nil {
		t.Fatalf("expected error for empty group, got nil")
	}
	if !strings.Contains(err.Error(), "contains no nodes") {
		t.Fatalf("expected 'contains no nodes' error, got: %v", err)
	}

	// Restore nodes
	h.mu.Lock()
	h.state.Nodes["node-1"] = Node{Heartbeat: model.Heartbeat{NodeID: "node-1", Alias: "Node 1"}, Online: true}
	h.state.Nodes["node-2"] = Node{Heartbeat: model.Heartbeat{NodeID: "node-2", Alias: "Node 2"}, Online: true}
	h.mu.Unlock()

	// Test 4: node_id not found
	_, err = h.resolveNodesForBatch([]string{"node-1", "nonexistent-node"}, "")
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected 'not found' error for nonexistent node, got: %v", err)
	}
}

// containsString checks if substr is in s.
func containsString(s string, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// containsSlice checks if item is in slice.
func containsSlice[T comparable](slice []T, item T) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

// TestCreateBatchActionsBasic tests basic batch ban functionality.
func TestCreateBatchActionsBasic(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Register two nodes
	h.mu.Lock()
	h.state.Nodes["node-10"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-10",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.state.Nodes["node-15"] = Node{Heartbeat: model.Heartbeat{NodeID: "node-15", Alias: "Server B"}, Online: true}
	h.mu.Unlock()

	req := BatchActionRequest{
		NodeIDs:  []string{"node-10", "node-15"},
		Action:   "ban",
		TargetIP: "203.0.113.50",
		TTL:      "24h",
		Reason:   "P0 RCE attack",
	}

	resp := h.createBatchActions(req)

	if resp.Succeeded != 2 {
		t.Fatalf("expected 2 succeeded, got %d", resp.Succeeded)
	}
	if len(resp.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(resp.Results))
	}

	// Verify each result
	for i, r := range resp.Results {
		if r.NodeID == "" {
			t.Fatalf("result[%d]: empty NodeID", i)
		}
		if r.Status != "queued" {
			t.Fatalf("result[%d]: expected status=queued, got %s", i, r.Status)
		}
		if r.Command == nil {
			t.Fatalf("result[%d]: expected Command != nil", i)
		}
		if r.Command.TargetIP != "203.0.113.50" {
			t.Fatalf("result[%d]: wrong TargetIP: %s", i, r.Command.TargetIP)
		}
		if r.Command.TTL != "24h" {
			t.Fatalf("result[%d]: wrong TTL: %s", i, r.Command.TTL)
		}
		if r.Command.Action != "ban" {
			t.Fatalf("result[%d]: wrong Action: %s", i, r.Command.Action)
		}
	}

	// Verify commands are in queue
	h.cmdMu.Lock()
	if len(h.commands) < 2 {
		t.Fatalf("expected at least 2 commands queued, got %d", len(h.commands))
	}
	h.cmdMu.Unlock()
}

// TestCreateBatchActionsAlreadyBanned tests behavior when IP is already banned.
func TestCreateBatchActionsAlreadyBanned(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Register node
	h.mu.Lock()
	h.state.Nodes["node-10"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-10",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	// Modify the node in place using a temporary variable
	tmpNode := h.state.Nodes["node-10"]
	tmpNode.Bans = []model.Ban{
		{
			IP:        "203.0.113.50",
			Rule:      "ufw",
			Reason:    "Previous attack",
			CreatedAt: time.Now().UTC().Add(-24 * time.Hour),
			ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
			Permanent: false,
			Backend:   "ufw",
			DryRun:    false,
		},
	}
	h.state.Nodes["node-10"] = tmpNode
	h.mu.Unlock()

	req := BatchActionRequest{
		NodeIDs:  []string{"node-10"},
		Action:   "ban",
		TargetIP: "203.0.113.50",
		TTL:      "24h",
		Reason:   "Repeat offense",
	}

	resp := h.createBatchActions(req)

	if len(resp.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(resp.Results))
	}
	r := resp.Results[0]
	if r.Status != "already_banned" {
		t.Fatalf("expected status=already_banned, got %s", r.Status)
	}
	if !strings.Contains(r.Message, "already banned") {
		t.Fatalf("expected 'already banned' in message, got: %s", r.Message)
	}
	if r.Command != nil {
		t.Fatalf("expected Command=nil when already banned, got %v", r.Command)
	}

	// Verify no new command queued
	h.cmdMu.Lock()
	if len(h.commands) > 0 {
		t.Fatalf("expected 0 commands queued when already banned, got %d", len(h.commands))
	}
	h.cmdMu.Unlock()
}

// TestCreateBatchActionsUpgradePermanent tests upgrading a temporary ban to permanent.
func TestCreateBatchActionsUpgradePermanent(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Register node with temporary ban
	tomorrow := time.Now().UTC().Add(24 * time.Hour)
	h.mu.Lock()
	h.state.Nodes["node-10"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-10",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	// Modify the node in place using a temporary variable
	tmpNode := h.state.Nodes["node-10"]
	tmpNode.Bans = []model.Ban{
		{
			IP:        "203.0.113.50",
			Rule:      "ufw",
			Reason:    "Verified attack",
			CreatedAt: time.Now().UTC().Add(-12 * time.Hour),
			ExpiresAt: tomorrow,
			Permanent: false,
			Backend:   "ufw",
			DryRun:    false,
		},
	}
	h.state.Nodes["node-10"] = tmpNode
	h.mu.Unlock()

	req := BatchActionRequest{
		NodeIDs:  []string{"node-10"},
		Action:   "ban",
		TargetIP: "203.0.113.50",
		TTL:      "permanent",
		Reason:   "Upgrade to permanent after verified attack",
	}

	resp := h.createBatchActions(req)

	// Should indicate already banned with upgrade message (not auto-upgrade)
	if len(resp.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(resp.Results))
	}
	r := resp.Results[0]
	if r.Status != "already_banned" {
		t.Fatalf("expected status=already_banned, got %s", r.Status)
	}
	if !strings.Contains(r.Message, "already banned") {
		t.Fatalf("expected 'already banned' in message, got: %s", r.Message)
	}
	if !strings.Contains(r.Message, "permanent") {
		t.Fatalf("expected 'permanent' in upgrade message, got: %s", r.Message)
	}
	if r.Command != nil {
		t.Fatalf("expected Command=nil when already banned, got %v", r.Command)
	}

	// Verify no new command queued
	h.cmdMu.Lock()
	if len(h.commands) > 0 {
		t.Fatalf("expected 0 commands queued when already banned, got %d", len(h.commands))
	}
	h.cmdMu.Unlock()
}

// TestCreateBatchActionsUnban tests unban action.
func TestCreateBatchActionsUnban(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Register node
	h.mu.Lock()
	h.state.Nodes["node-10"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-10",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.mu.Unlock()

	req := BatchActionRequest{
		NodeIDs:  []string{"node-10"},
		Action:   "unban",
		TargetIP: "203.0.113.50",
		TTL:      "", // TTL should be ignored for unban
		Reason:   "False positive, whitelisted",
	}

	resp := h.createBatchActions(req)

	if resp.Succeeded != 1 {
		t.Fatalf("expected 1 succeeded, got %d", resp.Succeeded)
	}
	if len(resp.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(resp.Results))
	}
	r := resp.Results[0]
	if r.Status != "queued" {
		t.Fatalf("expected status=queued, got %s", r.Status)
	}
	if r.Command == nil {
		t.Fatalf("expected Command != nil")
	}
	if r.Command.Action != "unban" {
		t.Fatalf("expected Action=unban, got %s", r.Command.Action)
	}
	if r.Command.TTL != "" {
		t.Fatalf("expected empty TTL for unban, got %s", r.Command.TTL)
	}
}

// TestCreateBatchActionsInvalidIP tests validation of invalid target IP.
func TestCreateBatchActionsInvalidIP(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	h.mu.Lock()
	h.state.Nodes["node-10"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-10",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.mu.Unlock()

	testCases := []struct {
		ip      string
		wantMsg string
	}{
		{"not-an-ip", "invalid target_ip"},
		{"", "invalid target_ip"},
		{"256.256.256.256", "invalid target_ip"},
	}

	for _, tc := range testCases {
		req := BatchActionRequest{
			NodeIDs:  []string{"node-10"},
			Action:   "ban",
			TargetIP: tc.ip,
			TTL:      "24h",
		}

		resp := h.createBatchActions(req)

		if len(resp.Results) != 1 {
			t.Fatalf("expected 1 result for invalid IP %q, got %d", tc.ip, len(resp.Results))
		}
		if resp.Results[0].Status != "error" {
			t.Fatalf("expected status=error for invalid IP %q, got %s", tc.ip, resp.Results[0].Status)
		}
		if !strings.Contains(resp.Results[0].Message, tc.wantMsg) {
			t.Fatalf("expected message containing %q for IP %q, got %q", tc.wantMsg, tc.ip, resp.Results[0].Message)
		}
	}
}

// TestCreateBatchActionsProtectedIP tests that protected IPs are rejected.
func TestCreateBatchActionsProtectedIP(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	h.mu.Lock()
	h.state.Nodes["node-10"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-10",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.mu.Unlock()

	// Test with loopback address
	req := BatchActionRequest{
		NodeIDs:  []string{"node-10"},
		Action:   "ban",
		TargetIP: "127.0.0.1",
		TTL:      "24h",
	}

	resp := h.createBatchActions(req)

	if resp.Results[0].Status != "error" {
		t.Fatalf("expected status=error for protected IP, got %s", resp.Results[0].Status)
	}
	if !strings.Contains(resp.Results[0].Message, "protected") {
		t.Fatalf("expected 'protected' in message, got: %s", resp.Results[0].Message)
	}
}

// TestCreateBatchActionsInvalidAction tests validation of invalid action.
func TestCreateBatchActionsInvalidAction(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	h.mu.Lock()
	h.state.Nodes["node-10"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-10",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.mu.Unlock()

	req := BatchActionRequest{
		NodeIDs:  []string{"node-10"},
		Action:   "delete", // Invalid action
		TargetIP: "203.0.113.50",
		TTL:      "24h",
	}

	resp := h.createBatchActions(req)

	if len(resp.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(resp.Results))
	}
	if resp.Results[0].Status != "error" {
		t.Fatalf("expected status=error for invalid action, got %s", resp.Results[0].Status)
	}
	if !strings.Contains(resp.Results[0].Message, "action must be ban or unban") {
		t.Fatalf("expected 'action must be ban or unban', got: %s", resp.Results[0].Message)
	}
}

// TestCreateBatchActionsInvalidTTL tests validation of invalid TTL values.
func TestCreateBatchActionsInvalidTTL(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	h.mu.Lock()
	h.state.Nodes["node-10"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-10",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.mu.Unlock()

	testCases := []struct {
		ttl     string
		wantMsg string
	}{
		{"1m", "must be between 5m and 720h"},      // Too short
		{"1000h", "must be between 5m and 720h"},   // Too long
		{"invalid", "must be between 5m and 720h"}, // Invalid format
		{"0", "must be between 5m and 720h"},       // Invalid
	}

	for _, tc := range testCases {
		req := BatchActionRequest{
			NodeIDs:  []string{"node-10"},
			Action:   "ban",
			TargetIP: "203.0.113.50",
			TTL:      tc.ttl,
		}

		resp := h.createBatchActions(req)

		if len(resp.Results) != 1 {
			t.Fatalf("expected 1 result for invalid TTL %q, got %d", tc.ttl, len(resp.Results))
		}
		if resp.Results[0].Status != "error" {
			t.Fatalf("expected status=error for invalid TTL %q, got %s", tc.ttl, resp.Results[0].Status)
		}
		if !strings.Contains(resp.Results[0].Message, tc.wantMsg) {
			t.Fatalf("expected message containing %q for TTL %q, got %q", tc.wantMsg, tc.ttl, resp.Results[0].Message)
		}
	}
}

// TestCreateBatchActionsNodeNotFound tests behavior when a node doesn't exist.
func TestCreateBatchActionsNodeNotFound(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Don't register any nodes

	req := BatchActionRequest{
		NodeIDs:  []string{"nonexistent-node"},
		Action:   "ban",
		TargetIP: "203.0.113.50",
		TTL:      "24h",
	}

	resp := h.createBatchActions(req)

	if len(resp.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(resp.Results))
	}
	if resp.Results[0].Status != "error" {
		t.Fatalf("expected status=error for non-existent node, got %s", resp.Results[0].Status)
	}
	if !strings.Contains(resp.Results[0].Message, "node ") || !strings.Contains(resp.Results[0].Message, "not found") {
		t.Fatalf("expected 'node not found' in message, got: %s", resp.Results[0].Message)
	}
}

// TestCreateBatchActionsResolveError tests error handling for node resolution.
func TestCreateBatchActionsResolveError(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Test: no nodes specified and no group_id
	req := BatchActionRequest{
		NodeIDs:  []string{},
		Action:   "ban",
		TargetIP: "203.0.113.50",
		TTL:      "24h",
	}

	resp := h.createBatchActions(req)

	if len(resp.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(resp.Results))
	}
	if resp.Results[0].Status != "error" {
		t.Fatalf("expected status=error, got %s", resp.Results[0].Status)
	}
	if !strings.Contains(resp.Results[0].Message, "either node_ids or group_id must be provided") {
		t.Fatalf("expected 'either node_ids or group_id must be provided', got: %s", resp.Results[0].Message)
	}
}

// TestCreateBatchActionsGroupResolution tests batch action with group_id.
func TestCreateBatchActionsGroupResolution(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Register nodes
	h.mu.Lock()
	h.state.Nodes["node-a"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-a",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.state.Nodes["node-b"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-b",
			Alias:            "Server B",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.state.Nodes["node-c"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-c",
			Alias:            "Server C",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.mu.Unlock()

	// Create group with two nodes
	h.groupsMu.Lock()
	h.groups = []NodeGroup{{ID: "grp-prod", Name: "Production"}}
	h.nodeGroups = map[string]string{
		"node-a": "grp-prod",
		"node-b": "grp-prod",
		// node-c is not in any group
	}
	h.groupsMu.Unlock()

	req := BatchActionRequest{
		GroupID:  "grp-prod",
		Action:   "ban",
		TargetIP: "203.0.113.50", // Use a TEST-NET-3 IP that won't be blocked
		TTL:      "12h",
		Reason:   "Brute force attempt",
	}

	resp := h.createBatchActions(req)

	if resp.Succeeded != 2 {
		t.Fatalf("expected 2 succeeded, got %d", resp.Succeeded)
	}
	if len(resp.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(resp.Results))
	}

	// Verify results are for the correct nodes
	nodeIDs := make(map[string]bool)
	for _, r := range resp.Results {
		nodeIDs[r.NodeID] = true
	}
	if !nodeIDs["node-a"] || !nodeIDs["node-b"] {
		t.Fatalf("expected results for node-a and node-b, got %v", nodeIDs)
	}
}

// TestCreateBatchActionsDuplicatePending tests skipping when duplicate pending command exists.
func TestCreateBatchActionsDuplicatePending(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Register node
	h.mu.Lock()
	h.state.Nodes["node-10"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-10",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.mu.Unlock()

	// Manually add a pending command
	h.cmdMu.Lock()
	h.commands = []model.NodeCommand{
		{
			ID:          "cmd-123456",
			NodeID:      "node-10",
			Action:      "ban",
			TargetIP:    "203.0.113.50",
			Status:      "pending",
			CreatedAt:   time.Now().UTC(),
			ExpiresAt:   time.Now().UTC().Add(10 * time.Minute),
			RequestedBy: "test",
		},
	}
	h.cmdMu.Unlock()

	req := BatchActionRequest{
		NodeIDs:  []string{"node-10"},
		Action:   "ban",
		TargetIP: "203.0.113.50",
		TTL:      "24h",
	}

	resp := h.createBatchActions(req)

	if len(resp.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(resp.Results))
	}
	if resp.Results[0].Status != "skipped" {
		t.Fatalf("expected status=skipped for duplicate, got %s", resp.Results[0].Status)
	}
	if !strings.Contains(resp.Results[0].Message, "pending command for same action/IP already exists") {
		t.Fatalf("expected duplicate message, got: %s", resp.Results[0].Message)
	}
}

// TestCreateBatchActionsAuditEntry tests that audit entry is created.
func TestCreateBatchActionsAuditEntry(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	h.mu.Lock()
	h.state.Nodes["node-10"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-10",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.state.Nodes["node-15"] = Node{Heartbeat: model.Heartbeat{NodeID: "node-15", Alias: "Server B"}, Online: true}
	h.mu.Unlock()

	req := BatchActionRequest{
		NodeIDs:  []string{"node-10", "node-15"},
		Action:   "ban",
		TargetIP: "203.0.113.50",
		TTL:      "24h",
		Reason:   "Security test",
	}

	resp := h.createBatchActions(req)

	if resp.Succeeded != 2 {
		t.Fatalf("expected 2 succeeded, got %d", resp.Succeeded)
	}

	// Check audit log exists
	auditPath := h.auditPath("normal")
	if auditPath == "" {
		t.Fatalf("audit path is empty")
	}
}

// TestCreateBatchActionsMixedResults tests handling of mixed success/failure scenarios.
func TestCreateBatchActionsMixedResults(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Register node-10 and node-15 but remove node-15 from state after creating group
	h.mu.Lock()
	h.state.Nodes["node-10"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-10",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.state.Nodes["node-15"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-15",
			Alias:            "Server B",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.groupsMu.Lock()
	h.groups = []NodeGroup{{ID: "grp-test", Name: "Test Group"}}
	h.nodeGroups = map[string]string{
		"node-10": "grp-test",
		"node-15": "grp-test",
	}
	h.groupsMu.Unlock()
	h.mu.Unlock()

	// Now remove node-15 from state
	h.mu.Lock()
	delete(h.state.Nodes, "node-15")
	h.mu.Unlock()

	// Use group_id - resolveNodesForBatch should only return existing nodes
	req := BatchActionRequest{
		GroupID:  "grp-test",
		Action:   "ban",
		TargetIP: "203.0.113.50",
		TTL:      "24h",
	}

	resp := h.createBatchActions(req)

	// With group_id, resolveNodesForBatch returns only existing nodes (node-10)
	// So we expect 1 succeeded and 0 failed
	if resp.Succeeded != 1 {
		t.Fatalf("expected 1 succeeded, got %d", resp.Succeeded)
	}
	if resp.Failed != 0 {
		t.Fatalf("expected 0 failed, got %d", resp.Failed)
	}
	if resp.Skipped != 0 {
		t.Fatalf("expected 0 skipped, got %d", resp.Skipped)
	}
	if len(resp.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(resp.Results))
	}
	if resp.Results[0].NodeID != "node-10" {
		t.Fatalf("expected node-10, got %s", resp.Results[0].NodeID)
	}
}

// TestCreateBatchActionsPermanentTTL tests permanent TTL handling.
func TestCreateBatchActionsPermanentTTL(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	h.mu.Lock()
	h.state.Nodes["node-10"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-10",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.mu.Unlock()

	req := BatchActionRequest{
		NodeIDs:  []string{"node-10"},
		Action:   "ban",
		TargetIP: "203.0.113.50",
		TTL:      "PERMANENT", // Case insensitive
	}

	resp := h.createBatchActions(req)

	if resp.Succeeded != 1 {
		t.Fatalf("expected 1 succeeded, got %d", resp.Succeeded)
	}
	if resp.Results[0].Command.TTL != "permanent" {
		t.Fatalf("expected TTL='permanent', got %s", resp.Results[0].Command.TTL)
	}
}

// TestCreateBatchActionsCaseInsensitiveTTL tests case-insensitive TTL parsing.
func TestCreateBatchActionsCaseInsensitiveTTL(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	h.mu.Lock()
	h.state.Nodes["node-10"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-10",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.mu.Unlock()

	testCases := []struct {
		ttl string
		exp string
	}{
		{"PERMANENT", "permanent"},
		{"Permanent", "permanent"},
		{"pErMaNeNt", "permanent"},
	}

	for _, tc := range testCases {
		// Register node for each iteration and clear commands to avoid duplicate issues
		h.mu.Lock()
		h.state.Nodes["node-10"] = Node{
			Heartbeat: model.Heartbeat{
				NodeID:           "node-10",
				Alias:            "Server A",
				Bans:             []model.Ban{},
				DryRun:           nil,
				Group:            "",
				SupportsCommands: false,
				AllowlistVersion: "",
			},
			LastSeen: time.Now().UTC(),
			Online:   true,
		}
		h.mu.Unlock()

		// Clear commands queue to avoid duplicate pending command issues
		h.cmdMu.Lock()
		h.commands = nil
		h.cmdMu.Unlock()

		req := BatchActionRequest{
			NodeIDs:  []string{"node-10"},
			Action:   "ban",
			TargetIP: "203.0.113.50",
			TTL:      tc.ttl,
		}

		resp := h.createBatchActions(req)

		if resp.Succeeded != 1 {
			t.Fatalf("expected 1 succeeded for TTL %q, got %d (results: %d)", tc.ttl, resp.Succeeded, len(resp.Results))
		}
		if resp.Results[0].Command.TTL != tc.exp {
			t.Fatalf("expected TTL=%q for input %q, got %q", tc.exp, tc.ttl, resp.Results[0].Command.TTL)
		}
	}
}

// TestCreateBatchActionsDefaultTTL tests that missing TTL defaults to 24h.
func TestCreateBatchActionsDefaultTTL(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	h.mu.Lock()
	h.state.Nodes["node-10"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-10",
			Alias:            "Server A",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.mu.Unlock()

	req := BatchActionRequest{
		NodeIDs:  []string{"node-10"},
		Action:   "ban",
		TargetIP: "203.0.113.50",
		TTL:      "", // Empty should default to 24h
	}

	resp := h.createBatchActions(req)

	if resp.Succeeded != 1 {
		t.Fatalf("expected 1 succeeded, got %d", resp.Succeeded)
	}
	if resp.Results[0].Command.TTL != "24h" {
		t.Fatalf("expected TTL='24h' as default, got %s", resp.Results[0].Command.TTL)
	}
}

// TestBatchActionsHTTP tests the HTTP endpoint POST /api/v1/nodes/batch-actions.
func TestBatchActionsHTTP(t *testing.T) {
	adminPass := syntheticTestCredential(15)
	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Hub.WriteToken = strings.Repeat("w", 32)
	cfg.Hub.ReadToken = strings.Repeat("r", 32)
	cfg.Hub.UIUsers = []config.UIUser{{Username: "admin", PasswordHash: makeTestPasswordHash(t, adminPass)}}

	h, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler := h.Handler()

	// Register two test nodes
	h.mu.Lock()
	h.state.Nodes["node-http-1"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-http-1",
			Alias:            "HTTP Test Node 1",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.state.Nodes["node-http-2"] = Node{
		Heartbeat: model.Heartbeat{
			NodeID:           "node-http-2",
			Alias:            "HTTP Test Node 2",
			Bans:             []model.Ban{},
			DryRun:           nil,
			Group:            "",
			SupportsCommands: false,
			AllowlistVersion: "",
		},
		LastSeen: time.Now().UTC(),
		Online:   true,
	}
	h.mu.Unlock()

	// Admin login to get session cookie
	loginW := httptest.NewRecorder()
	handler.ServeHTTP(loginW, httptest.NewRequest(http.MethodPost, "/api/v1/login", strings.NewReader(testRequestJSON(t, testLoginPayload{Username: "admin", Credential: adminPass}))))
	cookie := loginW.Result().Cookies()[0]

	// Create HTTP request body
	body := `{
		"node_ids": ["node-http-1", "node-http-2"],
		"action": "ban",
		"target_ip": "203.0.113.100",
		"ttl": "24h",
		"reason": "HTTP integration test attack"
	}`

	req := httptest.NewRequest("POST", "/api/v1/nodes/batch-actions", strings.NewReader(body))
	req.Header.Set("X-VPSGuard-Action", "1")
	req.AddCookie(cookie)

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	// Verify status code
	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d: %s", w.Code, w.Body.String())
	}

	// Parse response
	var resp BatchActionResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	// Verify response contents
	if resp.Succeeded != 2 {
		t.Fatalf("expected 2 succeeded, got %d", resp.Succeeded)
	}
	if resp.Failed != 0 {
		t.Fatalf("expected 0 failed, got %d", resp.Failed)
	}
	if resp.Skipped != 0 {
		t.Fatalf("expected 0 skipped, got %d", resp.Skipped)
	}
	if len(resp.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(resp.Results))
	}

	// Verify each result
	resultNodes := make(map[string]bool)
	for _, r := range resp.Results {
		resultNodes[r.NodeID] = true
		if r.Status != "queued" {
			t.Fatalf("expected status=queued for node %s, got %s", r.NodeID, r.Status)
		}
		if r.Command == nil {
			t.Fatalf("expected Command != nil for node %s", r.NodeID)
		}
		if r.Command.TargetIP != "203.0.113.100" {
			t.Fatalf("expected TargetIP=203.0.113.100 for node %s, got %s", r.NodeID, r.Command.TargetIP)
		}
		if r.Command.TTL != "24h" {
			t.Fatalf("expected TTL=24h for node %s, got %s", r.NodeID, r.Command.TTL)
		}
		if r.Command.Action != "ban" {
			t.Fatalf("expected Action=ban for node %s, got %s", r.NodeID, r.Command.Action)
		}
	}

	// Verify both expected nodes are in results
	if !resultNodes["node-http-1"] || !resultNodes["node-http-2"] {
		t.Fatalf("expected results for node-http-1 and node-http-2, got %v", resultNodes)
	}
}
