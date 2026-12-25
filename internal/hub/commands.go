package hub

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

const (
	maxStoredCommands = 256
	commandTTLWindow  = 10 * time.Minute
	maxRecentCmdsView = 60
)

func isHubProtectedIP(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" {
		return true
	}
	return model.IsProtectedIP(ip)
}

var hubWebWorkerOwners = map[string]bool{
	"www": true, "www-data": true, "_www": true, "nginx": true,
	"apache": true, "apache2": true, "httpd": true, "http": true,
	"php": true, "php-fpm": true, "caddy": true, "lighttpd": true,
	"nobody": true, "daemon": true,
}

func validFileOwner(raw string) bool {
	if raw == "" {
		return true
	}
	if len(raw) > 64 {
		return false
	}
	for _, r := range raw {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

func validGitCommitHex(raw string) bool {
	if raw == "" {
		return true
	}
	if len(raw) < 7 || len(raw) > 40 {
		return false
	}
	for _, r := range raw {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func validEventEvidence(rule string, ev *model.EventEvidence) bool {
	if ev == nil {
		return rule != model.StaticQuarantine
	}
	if len(ev.Method) > 16 || len(ev.Path) > 256 || ev.Status < 0 || ev.Status > 599 || ev.Bytes < 0 {
		return false
	}
	if (!ev.BanFuseUntil.IsZero() && rule != "BAN_FUSE") ||
		(!ev.BanFuseSkippedAt.IsZero() && (!isSQLIOrRCE(rule) || ev.Action != "alert_only")) {
		return false
	}
	if ev.ObservationID != "" {
		b, e := hex.DecodeString(ev.ObservationID)
		if (rule != model.StaticQuarantine && rule != "WEBSHELL_DROP") || e != nil || len(b) != 16 || hex.EncodeToString(b) != ev.ObservationID {
			return false
		}
	}
	if rule == model.StaticQuarantine {
		if (ev.Action != "stop" && ev.Action != "inspect") ||
			(ev.RecordID != "-" && (len(ev.RecordID) != 32 || strings.Trim(ev.RecordID, "0123456789abcdef") != "")) ||
			len(ev.Result) == 0 || len(ev.Result) > 32 || strings.Trim(ev.Result, "abcdefghijklmnopqrstuvwxyz_") != "" ||
			ev.Count < 1 || ev.Count > 1000 {
			return false
		}
	} else if ev.RecordID != "" || ev.Result != "" || ev.Count != 0 || !slices.Contains([]string{"", "banned", "dry_run", "protected", "alert_only"}, ev.Action) {
		return false
	}
	if !validFileOwner(ev.FileOwner) || !validGitCommitHex(ev.GitCommit) {
		return false
	}
	if ev.DeployVerified {
		if ev.FileOwner == "" || ev.GitCommit == "" || hubWebWorkerOwners[strings.ToLower(ev.FileOwner)] {
			return false
		}
	}
	if ev.UniformFallback && (ev.Status < 200 || ev.Status >= 400 || ev.Bytes <= 0) {
		return false
	}
	return true
}

func newCommandID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "cmd-" + hex.EncodeToString(b), nil
}

func (h *Hub) loadCommands() error {
	h.cmdMu.Lock()
	defer h.cmdMu.Unlock()
	h.commands = nil
	p := filepath.Join(h.cfg.StateDir, "commands.json")
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var loaded []model.NodeCommand
	if err := json.Unmarshal(b, &loaded); err != nil {
		return errors.New("invalid stored commands.json")
	}
	if len(loaded) > maxStoredCommands {
		loaded = loaded[len(loaded)-maxStoredCommands:]
	}
	h.commands = loaded
	return nil
}

func (h *Hub) expireCommandsLocked(now time.Time) bool {
	changed := false
	for i := range h.commands {
		if h.commands[i].Status == "pending" && !h.commands[i].ExpiresAt.IsZero() && now.After(h.commands[i].ExpiresAt) {
			h.commands[i].Status = "expired"
			h.commands[i].Message = "node did not pick up command before expiry"
			h.commands[i].UpdatedAt = now
			changed = true
		}
	}
	return changed
}

func (h *Hub) pendingCommandsForNode(nodeID string, now time.Time) []model.NodeCommand {
	h.cmdMu.Lock()
	defer h.cmdMu.Unlock()
	if h.expireCommandsLocked(now) {
		_ = h.atomicWriteJSON("commands", "commands.json", h.commands)
	}
	var out []model.NodeCommand
	for _, cmd := range h.commands {
		if cmd.NodeID == nodeID && cmd.Status == "pending" {
			out = append(out, cmd)
			if len(out) >= 16 {
				break
			}
		}
	}
	return out
}

func (h *Hub) recentCommandsSnapshot(now time.Time) []model.NodeCommand {
	h.cmdMu.Lock()
	defer h.cmdMu.Unlock()
	if h.expireCommandsLocked(now) {
		_ = h.atomicWriteJSON("commands", "commands.json", h.commands)
	}
	n := len(h.commands)
	if n == 0 {
		return []model.NodeCommand{}
	}
	start := max(0, n-maxRecentCmdsView)
	out := make([]model.NodeCommand, 0, n-start)
	for i := n - 1; i >= start; i-- {
		out = append(out, h.commands[i])
	}
	return out
}

func (h *Hub) getNodeActions(w http.ResponseWriter, r *http.Request) {
	cmds := h.recentCommandsSnapshot(time.Now().UTC())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"commands": cmds})
}

func (h *Hub) createNodeAction(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	if !config.ValidNode(nodeID) {
		http.Error(w, "invalid node id", http.StatusBadRequest)
		return
	}
	var req struct {
		Action   string `json:"action"` // "ban" | "unban"
		TargetIP string `json:"target_ip"`
		TTL      string `json:"ttl"`
		Reason   string `json:"reason"`
	}
	if !decode(w, r, &req) {
		return
	}
	action := strings.TrimSpace(req.Action)
	if action != "ban" && action != "unban" {
		http.Error(w, "action must be ban or unban", http.StatusBadRequest)
		return
	}
	ipRaw := strings.TrimSpace(req.TargetIP)
	if !validIP(ipRaw) {
		http.Error(w, "invalid target_ip", http.StatusBadRequest)
		return
	}
	if action == "ban" && isHubProtectedIP(ipRaw) {
		http.Error(w, "target_ip is a protected loopback/private/reserved address", http.StatusBadRequest)
		return
	}
	if action == "ban" && h.isAllowlistedIP(ipRaw) {
		http.Error(w, "target_ip is in Hub allowlist", http.StatusBadRequest)
		return
	}
	ttl := strings.TrimSpace(req.TTL)
	if action == "ban" {
		if ttl == "" {
			ttl = "24h"
		}
		if strings.EqualFold(ttl, "permanent") {
			ttl = "permanent"
		} else {
			d, err := time.ParseDuration(ttl)
			if err != nil || d < 5*time.Minute || d > 720*time.Hour {
				http.Error(w, "ttl must be between 5m and 720h, or permanent", http.StatusBadRequest)
				return
			}
		}
	} else {
		ttl = ""
	}
	reason := sanitizeAudit(strings.TrimSpace(req.Reason), 200)

	h.mu.Lock()
	node, exists := h.state.Nodes[nodeID]
	h.mu.Unlock()
	if !exists {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}

	now := time.Now().UTC()
	actor := retentionActor(h, r)

	h.cmdMu.Lock()
	h.expireCommandsLocked(now)
	// Avoid queueing duplicate pending command for the same (node, action, target_ip).
	for _, existing := range h.commands {
		if existing.NodeID == nodeID && existing.Action == action && existing.TargetIP == ipRaw && existing.Status == "pending" {
			h.cmdMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"command":           existing,
				"supports_commands": node.SupportsCommands,
				"node_dry_run":      node.DryRun,
			})
			return
		}
	}
	id, err := newCommandID()
	if err != nil {
		h.cmdMu.Unlock()
		http.Error(w, "cannot generate command id", http.StatusInternalServerError)
		return
	}
	cmd := model.NodeCommand{
		ID:          id,
		NodeID:      nodeID,
		Action:      action,
		TargetIP:    ipRaw,
		TTL:         ttl,
		Reason:      reason,
		RequestedBy: actor,
		CreatedAt:   now,
		ExpiresAt:   now.Add(commandTTLWindow),
		Status:      "pending",
	}
	next := slices.Clone(h.commands)
	next, ok := appendCommandWithCap(next, cmd)
	if !ok {
		h.cmdMu.Unlock()
		http.Error(w, "command queue is full of pending commands", http.StatusServiceUnavailable)
		return
	}
	if err := h.atomicWriteJSON("commands", "commands.json", next); err != nil {
		h.cmdMu.Unlock()
		http.Error(w, "cannot persist command", http.StatusInternalServerError)
		return
	}
	h.commands = next
	h.cmdMu.Unlock()

	auditAct := "REMOTE_BAN_REQUESTED"
	if action == "unban" {
		auditAct = "REMOTE_UNBAN_REQUESTED"
	}
	h.appendAudit("security", auditAct, actor, clientIP(r, h.cfg.Hub.TrustProxy), "success",
		fmt.Sprintf("id=%s node=%s ip=%s ttl=%s", cmd.ID, nodeID, ipRaw, ttl))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"command":           cmd,
		"supports_commands": node.SupportsCommands,
		"node_dry_run":      node.DryRun,
	})
}

func (h *Hub) ackCommand(w http.ResponseWriter, r *http.Request, nodeID string) {
	var ack model.CommandAck
	if !decode(w, r, &ack) {
		return
	}
	if nodeID != "" && nodeID != ack.NodeID {
		http.Error(w, "token is not valid for this node", http.StatusForbidden)
		return
	}
	if !config.ValidNode(ack.NodeID) || !config.ValidNode(ack.CommandID) ||
		!slices.Contains([]string{"applied", "dry_run", "failed"}, ack.Status) ||
		len(ack.Message) > 512 || len(ack.Bans) > 512 {
		http.Error(w, "invalid command ack", http.StatusBadRequest)
		return
	}
	for _, ban := range ack.Bans {
		if !validBan(ban) || ban.DryRun {
			http.Error(w, "invalid active ban in ack", http.StatusBadRequest)
			return
		}
	}

	now := time.Now().UTC()
	h.cmdMu.Lock()
	idx := -1
	for i := range h.commands {
		if h.commands[i].ID == ack.CommandID && h.commands[i].NodeID == ack.NodeID {
			idx = i
			break
		}
	}
	if idx < 0 {
		h.cmdMu.Unlock()
		http.Error(w, "command not found", http.StatusNotFound)
		return
	}
	next := slices.Clone(h.commands)
	next[idx].Status = ack.Status
	next[idx].Message = sanitizeAudit(strings.TrimSpace(ack.Message), 240)
	next[idx].UpdatedAt = now
	if err := h.atomicWriteJSON("commands", "commands.json", next); err != nil {
		h.cmdMu.Unlock()
		http.Error(w, "cannot persist command ack", http.StatusInternalServerError)
		return
	}
	cmd := next[idx]
	h.commands = next
	h.cmdMu.Unlock()

	// An applied unban also updates the snapshot when an empty bans list was omitted.
	unbanned := cmd.Action == "unban" && ack.Status == "applied"
	if ack.Bans != nil || unbanned {
		h.mu.Lock()
		if node, ok := h.state.Nodes[ack.NodeID]; ok {
			if ack.Bans != nil {
				node.Bans = ack.Bans
			}
			if unbanned {
				target, err := netip.ParseAddr(cmd.TargetIP)
				if err == nil {
					node.Bans = slices.DeleteFunc(slices.Clone(node.Bans), func(ban model.Ban) bool {
						ip, err := netip.ParseAddr(ban.IP)
						return err == nil && ip.Unmap() == target.Unmap()
					})
				}
			}
			node.LastSeen = now
			node.Online = true
			h.state.Nodes[ack.NodeID] = node
			_ = store.Write(h.path, h.state)
		}
		h.mu.Unlock()
	}

	h.appendAudit("security", "REMOTE_ACTION_ACK", "node:"+ack.NodeID, clientIP(r, h.cfg.Hub.TrustProxy), ack.Status,
		fmt.Sprintf("id=%s action=%s ip=%s msg=%s", cmd.ID, cmd.Action, cmd.TargetIP, cmd.Message))
	w.WriteHeader(http.StatusNoContent)
}

// BatchActionRequest represents a batch action request for multiple nodes.
type BatchActionRequest struct {
	NodeIDs  []string `json:"node_ids,omitempty"` // Explicit node list
	GroupID  string   `json:"group_id,omitempty"` // Group ID (mutually exclusive with node_ids)
	Action   string   `json:"action"`             // "ban" | "unban"
	TargetIP string   `json:"target_ip"`
	TTL      string   `json:"ttl,omitempty"` // For ban actions; "" for unban
	Reason   string   `json:"reason,omitempty"`
}

// BatchActionResult is the result of a single node action in a batch.
type BatchActionResult struct {
	NodeID  string             `json:"node_id"`
	Status  string             `json:"status"` // "queued" | "already_banned" | "already_banned_permanent" | "error"
	Message string             `json:"message,omitempty"`
	Command *model.NodeCommand `json:"command,omitempty"` // If status == "queued"
}

// BatchActionResponse aggregates results for all nodes.
type BatchActionResponse struct {
	Results   []BatchActionResult `json:"results"`
	Succeeded int                 `json:"succeeded"`
	Failed    int                 `json:"failed"`
	Skipped   int                 `json:"skipped"`
}

// createBatchActions preserves the test-friendly entry point with default actor.
func (h *Hub) createBatchActions(req BatchActionRequest) *BatchActionResponse {
	return h.createBatchActionsWithActor(req, "batch-action", "0.0.0.0")
}

// createBatchActionsWithActor generates and persists multiple NodeCommand objects
// atomically (rolling back memory state if disk write fails) and records a single
// security audit entry attributed to the real actor and source IP.
func (h *Hub) createBatchActionsWithActor(req BatchActionRequest, actor, sourceIP string) *BatchActionResponse {
	if actor == "" {
		actor = "batch-action"
	}
	if sourceIP == "" {
		sourceIP = "0.0.0.0"
	}
	reqErr := func(msg string) *BatchActionResponse {
		h.appendAudit("security", "BATCH_ACTION_REQUESTED", actor, sourceIP,
			"failure", fmt.Sprintf("action=%s target_ip=%s err=%s", sanitizeAudit(strings.TrimSpace(req.Action), 32), sanitizeAudit(strings.TrimSpace(req.TargetIP), 64), sanitizeAudit(msg, 120)))
		return &BatchActionResponse{
			Results: []BatchActionResult{{Status: "error", Message: msg}},
			Failed:  1,
		}
	}
	// Step 1: Validate action
	action := strings.TrimSpace(req.Action)
	if action != "ban" && action != "unban" {
		return reqErr("action must be ban or unban")
	}

	// Step 2: Validate target IP
	ipRaw := strings.TrimSpace(req.TargetIP)
	if !validIP(ipRaw) {
		return reqErr("invalid target_ip")
	}
	if action == "ban" && isHubProtectedIP(ipRaw) {
		return reqErr("target_ip is protected (loopback/private/reserved)")
	}
	if action == "ban" && h.isAllowlistedIP(ipRaw) {
		return reqErr("target_ip is in Hub allowlist")
	}

	// Step 3: Validate & normalize TTL (only for ban)
	ttl := strings.TrimSpace(req.TTL)
	if action == "ban" {
		if ttl == "" {
			ttl = "24h"
		} else if strings.EqualFold(ttl, "permanent") {
			ttl = "permanent"
		} else {
			d, err := time.ParseDuration(ttl)
			if err != nil || d < 5*time.Minute || d > 720*time.Hour {
				return reqErr("ttl must be between 5m and 720h, or permanent")
			}
		}
	} else {
		ttl = ""
	}

	reason := sanitizeAudit(strings.TrimSpace(req.Reason), 200)

	// Step 4: Resolve target nodes
	nodes, err := h.resolveNodesForBatch(req.NodeIDs, req.GroupID)
	if err != nil {
		return reqErr(err.Error())
	}

	// Step 5: Prepare node snapshot for iteration
	now := time.Now().UTC()
	h.mu.Lock()
	nodeMap := make(map[string]Node)
	for k, v := range h.state.Nodes {
		v.Bans = append([]model.Ban{}, v.Bans...)
		nodeMap[k] = v
	}
	h.mu.Unlock()

	// Step 6: Process each node and collect results
	var results []BatchActionResult
	var succeeded, failed, skipped int

	h.cmdMu.Lock()
	h.expireCommandsLocked(now)
	oldCommands := slices.Clone(h.commands)
	queuedIndices := make([]int, 0, len(nodes))

	for _, nodeID := range nodes {
		node, exists := nodeMap[nodeID]
		if !exists {
			results = append(results, BatchActionResult{
				NodeID:  nodeID,
				Status:  "error",
				Message: "node not found",
			})
			failed++
			continue
		}

		// Step 6a: Check for active (non-dry-run, non-expired) ban
		if action == "ban" {
			existingBan := findActiveBanForIP(node.Bans, ipRaw, now)
			if existingBan != nil {
				isPermanent := existingBan.Permanent || existingBan.ExpiresAt.IsZero()

				if strings.EqualFold(ttl, "permanent") && !isPermanent {
					results = append(results, BatchActionResult{
						NodeID:  nodeID,
						Status:  "already_banned",
						Message: fmt.Sprintf("IP is already banned until %s; request permanent to upgrade", existingBan.ExpiresAt.Format(time.RFC3339)),
					})
					skipped++
					continue
				}

				expiresStr := "permanently"
				if !isPermanent {
					expiresStr = fmt.Sprintf("until %s", existingBan.ExpiresAt.Format(time.RFC3339))
				}
				results = append(results, BatchActionResult{
					NodeID:  nodeID,
					Status:  "already_banned",
					Message: fmt.Sprintf("IP is already banned %s", expiresStr),
				})
				skipped++
				continue
			}
		}

		// Step 6b: Check for duplicate pending command
		hasPendingDupe := false
		for _, existing := range h.commands {
			if existing.NodeID == nodeID && existing.Action == action &&
				existing.TargetIP == ipRaw && existing.Status == "pending" {
				hasPendingDupe = true
				break
			}
		}
		if hasPendingDupe {
			results = append(results, BatchActionResult{
				NodeID:  nodeID,
				Status:  "skipped",
				Message: "pending command for same action/IP already exists",
			})
			skipped++
			continue
		}

		// Step 6c: Generate new command while preserving pending queue capacity
		if !h.ensureCommandCapacityLocked() {
			results = append(results, BatchActionResult{
				NodeID:  nodeID,
				Status:  "error",
				Message: "command queue is full of pending commands",
			})
			failed++
			continue
		}
		cmdID, err := newCommandID()
		if err != nil {
			results = append(results, BatchActionResult{
				NodeID:  nodeID,
				Status:  "error",
				Message: fmt.Sprintf("cannot generate command id: %v", err),
			})
			failed++
			continue
		}
		cmd := model.NodeCommand{
			ID:          cmdID,
			NodeID:      nodeID,
			Action:      action,
			TargetIP:    ipRaw,
			TTL:         ttl,
			Reason:      reason,
			RequestedBy: actor,
			CreatedAt:   now,
			ExpiresAt:   now.Add(commandTTLWindow),
			Status:      "pending",
		}
		h.commands = append(h.commands, cmd)
		queuedIndices = append(queuedIndices, len(results))
		results = append(results, BatchActionResult{
			NodeID:  nodeID,
			Status:  "queued",
			Message: "",
			Command: &cmd,
		})
		succeeded++
	}

	// Step 7: Persist commands (roll back memory state if write fails)
	if len(queuedIndices) > 0 {
		if err := h.atomicWriteJSON("commands", "commands.json", h.commands); err != nil {
			h.commands = oldCommands
			h.cmdMu.Unlock()
			logError(fmt.Errorf("batch actions: persist commands failed: %w", err))
			for _, idx := range queuedIndices {
				results[idx].Status = "error"
				results[idx].Message = "failed to persist commands"
				results[idx].Command = nil
			}
			failed += succeeded
			succeeded = 0
			h.appendAudit("security", "BATCH_ACTION_REQUESTED", actor, sourceIP,
				"failure", fmt.Sprintf("action=%s target_ip=%s nodes=%s err=persist", action, ipRaw, strings.Join(nodes, ",")))
			return &BatchActionResponse{
				Results:   results,
				Succeeded: succeeded,
				Failed:    failed,
				Skipped:   skipped,
			}
		}
	}
	h.cmdMu.Unlock()

	// Step 8: Record single security audit entry attributed to the real actor
	nodeIDsList := strings.Join(nodes, ",")
	auditResult := "success"
	if succeeded == 0 && failed > 0 {
		auditResult = "failure"
	} else if succeeded > 0 && failed > 0 {
		auditResult = "partial"
	}
	h.appendAudit("security", "BATCH_ACTION_REQUESTED", actor, sourceIP,
		auditResult, fmt.Sprintf("action=%s target_ip=%s queued=%d skipped=%d failed=%d nodes=%s", action, ipRaw, succeeded, skipped, failed, nodeIDsList))

	return &BatchActionResponse{
		Results:   results,
		Succeeded: succeeded,
		Failed:    failed,
		Skipped:   skipped,
	}
}

// appendCommandWithCap appends cmd while keeping len <= maxStoredCommands by
// evicting the oldest non-pending command first. It never drops a pending
// command; if every slot is pending, it returns ok=false.
func appendCommandWithCap(cmds []model.NodeCommand, cmd model.NodeCommand) ([]model.NodeCommand, bool) {
	if len(cmds) < maxStoredCommands {
		return append(cmds, cmd), true
	}
	for i, c := range cmds {
		if c.Status != "pending" {
			cmds = append(cmds[:i], cmds[i+1:]...)
			return append(cmds, cmd), true
		}
	}
	return cmds, false
}

// ensureCommandCapacityLocked evicts the oldest non-pending command when the
// command buffer reaches maxStoredCommands. It never drops an active pending
// command; if every slot is pending, it returns false.
func (h *Hub) ensureCommandCapacityLocked() bool {
	if len(h.commands) < maxStoredCommands {
		return true
	}
	for i, c := range h.commands {
		if c.Status != "pending" {
			h.commands = append(h.commands[:i], h.commands[i+1:]...)
			return true
		}
	}
	return false
}

// findActiveBanForIP searches node.Bans for an active (non-dry-run, non-expired)
// ban matching ip, returning nil if none is currently active.
func findActiveBanForIP(bans []model.Ban, ip string, now time.Time) *model.Ban {
	for i := range bans {
		b := &bans[i]
		if b.IP != ip || b.DryRun {
			continue
		}
		if !b.Permanent && !b.ExpiresAt.IsZero() && !b.ExpiresAt.After(now) {
			continue
		}
		return b
	}
	return nil
}

// resolveNodesForBatch returns list of node IDs from explicit list or group.
// If both node_ids and group_id are provided, returns error.
// If group_id provided but not found, returns error.
// If group_id is provided but contains no nodes, returns error.
// Returned node IDs are sorted for deterministic ordering.
func (h *Hub) resolveNodesForBatch(nodeIDs []string, groupID string) ([]string, error) {
	hasNodeIDs := len(nodeIDs) > 0
	hasGroupID := groupID != ""

	// Validation: node_ids and group_id are mutually exclusive
	if hasNodeIDs && hasGroupID {
		return nil, errors.New("node_ids and group_id are mutually exclusive")
	}

	// Validation: at least one must be provided
	if !hasNodeIDs && !hasGroupID {
		return nil, errors.New("either node_ids or group_id must be provided")
	}

	if hasNodeIDs {
		// Validate all node_ids exist in h.state.Nodes
		h.mu.Lock()
		defer h.mu.Unlock()

		for _, nid := range nodeIDs {
			if _, exists := h.state.Nodes[nid]; !exists {
				return nil, fmt.Errorf("node %q not found", nid)
			}
		}

		// Return a sorted and deduplicated clone of the input node IDs
		result := slices.Clone(nodeIDs)
		slices.Sort(result)
		result = slices.Compact(result)
		return result, nil
	}

	// Query group_id for assigned nodes
	h.groupsMu.Lock()
	var groupFound bool
	for _, g := range h.groups {
		if g.ID == groupID {
			groupFound = true
			break
		}
	}
	h.groupsMu.Unlock()

	if !groupFound {
		return nil, fmt.Errorf("group %q not found", groupID)
	}

	// Collect all nodes assigned to this group, verifying they exist in h.state.Nodes
	h.mu.Lock()
	defer h.mu.Unlock()

	var result []string
	for nid, gid := range h.nodeGroups {
		if gid == groupID {
			if _, exists := h.state.Nodes[nid]; exists {
				result = append(result, nid)
			}
		}
	}

	if len(result) == 0 {
		return nil, fmt.Errorf("group %q contains no nodes", groupID)
	}

	slices.Sort(result)
	return result, nil
}
