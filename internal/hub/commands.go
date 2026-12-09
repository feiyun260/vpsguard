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

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isHubProtectedIP(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || cgnatPrefix.Contains(ip) {
		return true
	}
	return false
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

func validEventEvidence(ev *model.EventEvidence) bool {
	if ev == nil {
		return true
	}
	if len(ev.Method) > 16 || len(ev.Path) > 256 || ev.Status < 0 || ev.Status > 599 || ev.Bytes < 0 {
		return false
	}
	if !slices.Contains([]string{"", "banned", "dry_run", "protected", "alert_only"}, ev.Action) {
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
	next := append(slices.Clone(h.commands), cmd)
	if len(next) > maxStoredCommands {
		next = next[len(next)-maxStoredCommands:]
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

	// Refresh the node's active bans snapshot immediately when provided.
	if ack.Bans != nil {
		h.mu.Lock()
		if node, ok := h.state.Nodes[ack.NodeID]; ok {
			node.Bans = ack.Bans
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
