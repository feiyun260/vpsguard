package hub

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"vpsguard/internal/config"
	"vpsguard/internal/store"
)

const (
	maxNodeGroups       = 32
	maxGroupAssignments = 256
)

type NodeGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type groupsData struct {
	Groups      []NodeGroup       `json:"groups"`
	Assignments map[string]string `json:"assignments"`
}

func (h *Hub) loadGroups() error {
	h.groups = nil
	h.nodeGroups = make(map[string]string)
	p := filepath.Join(h.cfg.StateDir, "groups.json")
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var gd groupsData
	if err := json.Unmarshal(b, &gd); err != nil {
		return errors.New("invalid stored groups")
	}
	if len(gd.Groups) > maxNodeGroups || len(gd.Assignments) > maxGroupAssignments {
		return errors.New("stored groups exceed limit")
	}
	seenID := make(map[string]bool, len(gd.Groups))
	seenName := make(map[string]bool, len(gd.Groups))
	cleanGroups := make([]NodeGroup, 0, len(gd.Groups))
	for _, g := range gd.Groups {
		g.ID = strings.TrimSpace(g.ID)
		g.Name = strings.TrimSpace(g.Name)
		if !config.ValidNode(g.ID) || seenID[g.ID] || !config.ValidGroupName(g.Name) {
			return errors.New("invalid or duplicate stored group")
		}
		lower := strings.ToLower(g.Name)
		if seenName[lower] {
			return errors.New("duplicate stored group name")
		}
		seenID[g.ID] = true
		seenName[lower] = true
		cleanGroups = append(cleanGroups, g)
	}
	cleanAssign := make(map[string]string, len(gd.Assignments))
	for nodeID, groupID := range gd.Assignments {
		if !config.ValidNode(nodeID) {
			return errors.New("invalid stored group assignment node_id")
		}
		if groupID != "" && !seenID[groupID] {
			return errors.New("invalid stored group assignment group_id")
		}
		cleanAssign[nodeID] = groupID
	}
	h.groups = cleanGroups
	h.nodeGroups = cleanAssign
	return nil
}

func (h *Hub) saveGroupsLocked(groups []NodeGroup, assignments map[string]string) error {
	payload := groupsData{
		Groups:      groups,
		Assignments: assignments,
	}
	if payload.Groups == nil {
		payload.Groups = []NodeGroup{}
	}
	if payload.Assignments == nil {
		payload.Assignments = map[string]string{}
	}
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	lock, err := store.Lock(h.cfg.StateDir, "groups")
	if err != nil {
		return err
	}
	defer lock.Close()
	f, err := os.CreateTemp(h.cfg.StateDir, "groups-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err == nil {
		err = os.Rename(tmpPath, filepath.Join(h.cfg.StateDir, "groups.json"))
	}
	if err == nil {
		d, derr := os.Open(h.cfg.StateDir)
		if derr != nil {
			err = derr
		} else {
			err = d.Sync()
			if ce := d.Close(); err == nil {
				err = ce
			}
		}
	}
	return err
}

func newGroupID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "grp-" + hex.EncodeToString(b), nil
}

func (h *Hub) resolveNodeGroupLocked(nodeID, agentGroup string) (name, id, source string) {
	if assignedID, ok := h.nodeGroups[nodeID]; ok {
		if assignedID == "" {
			return "", "", "hub"
		}
		for _, g := range h.groups {
			if g.ID == assignedID {
				return g.Name, g.ID, "hub"
			}
		}
	}
	ag := strings.TrimSpace(agentGroup)
	if ag != "" {
		for _, g := range h.groups {
			if strings.EqualFold(g.Name, ag) {
				return g.Name, g.ID, "agent"
			}
		}
		return ag, "", "agent"
	}
	return "", "", ""
}

func (h *Hub) writeGroupsResponse(w http.ResponseWriter, status int, groups []NodeGroup, assignments map[string]string) {
	if groups == nil {
		groups = []NodeGroup{}
	}
	if assignments == nil {
		assignments = map[string]string{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(groupsData{
		Groups:      groups,
		Assignments: assignments,
	})
}

func (h *Hub) getGroups(w http.ResponseWriter, r *http.Request) {
	h.groupsMu.Lock()
	groups := slices.Clone(h.groups)
	assignments := maps.Clone(h.nodeGroups)
	h.groupsMu.Unlock()
	h.writeGroupsResponse(w, http.StatusOK, groups, assignments)
}

func (h *Hub) createGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if !config.ValidGroupName(name) {
		http.Error(w, "invalid group name", http.StatusBadRequest)
		return
	}
	h.groupsMu.Lock()
	if len(h.groups) >= maxNodeGroups {
		h.groupsMu.Unlock()
		http.Error(w, "too many groups", http.StatusBadRequest)
		return
	}
	for _, g := range h.groups {
		if strings.EqualFold(g.Name, name) {
			h.groupsMu.Unlock()
			http.Error(w, "group name already exists", http.StatusConflict)
			return
		}
	}
	id, err := newGroupID()
	if err != nil {
		h.groupsMu.Unlock()
		http.Error(w, "cannot generate group id", http.StatusInternalServerError)
		return
	}
	next := append(slices.Clone(h.groups), NodeGroup{ID: id, Name: name})
	if err := h.saveGroupsLocked(next, h.nodeGroups); err != nil {
		h.groupsMu.Unlock()
		http.Error(w, "cannot persist groups", http.StatusInternalServerError)
		return
	}
	h.groups = next
	groups := slices.Clone(h.groups)
	assignments := maps.Clone(h.nodeGroups)
	h.groupsMu.Unlock()
	h.appendAudit("normal", "GROUP_CREATED", retentionActor(h, r), clientIP(r, h.cfg.Hub.TrustProxy), "success", fmt.Sprintf("id=%s name=%s", id, name))
	h.writeGroupsResponse(w, http.StatusCreated, groups, assignments)
}

func (h *Hub) updateGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !config.ValidNode(id) {
		http.Error(w, "invalid group id", http.StatusBadRequest)
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if !config.ValidGroupName(name) {
		http.Error(w, "invalid group name", http.StatusBadRequest)
		return
	}
	h.groupsMu.Lock()
	idx := -1
	for i, g := range h.groups {
		if g.ID == id {
			idx = i
		} else if strings.EqualFold(g.Name, name) {
			h.groupsMu.Unlock()
			http.Error(w, "group name already exists", http.StatusConflict)
			return
		}
	}
	if idx < 0 {
		h.groupsMu.Unlock()
		http.Error(w, "group not found", http.StatusNotFound)
		return
	}
	oldName := h.groups[idx].Name
	next := slices.Clone(h.groups)
	next[idx].Name = name
	if err := h.saveGroupsLocked(next, h.nodeGroups); err != nil {
		h.groupsMu.Unlock()
		http.Error(w, "cannot persist groups", http.StatusInternalServerError)
		return
	}
	h.groups = next
	groups := slices.Clone(h.groups)
	assignments := maps.Clone(h.nodeGroups)
	h.groupsMu.Unlock()
	h.appendAudit("normal", "GROUP_UPDATED", retentionActor(h, r), clientIP(r, h.cfg.Hub.TrustProxy), "success", fmt.Sprintf("id=%s %s -> %s", id, oldName, name))
	h.writeGroupsResponse(w, http.StatusOK, groups, assignments)
}

func (h *Hub) deleteGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !config.ValidNode(id) {
		http.Error(w, "invalid group id", http.StatusBadRequest)
		return
	}
	h.groupsMu.Lock()
	idx := -1
	for i, g := range h.groups {
		if g.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		h.groupsMu.Unlock()
		http.Error(w, "group not found", http.StatusNotFound)
		return
	}
	removedName := h.groups[idx].Name
	nextGroups := make([]NodeGroup, 0, len(h.groups)-1)
	nextGroups = append(nextGroups, h.groups[:idx]...)
	nextGroups = append(nextGroups, h.groups[idx+1:]...)
	nextAssign := maps.Clone(h.nodeGroups)
	for nodeID, gid := range nextAssign {
		if gid == id {
			delete(nextAssign, nodeID)
		}
	}
	if err := h.saveGroupsLocked(nextGroups, nextAssign); err != nil {
		h.groupsMu.Unlock()
		http.Error(w, "cannot persist groups", http.StatusInternalServerError)
		return
	}
	h.groups = nextGroups
	h.nodeGroups = nextAssign
	groups := slices.Clone(h.groups)
	assignments := maps.Clone(h.nodeGroups)
	h.groupsMu.Unlock()
	h.appendAudit("normal", "GROUP_DELETED", retentionActor(h, r), clientIP(r, h.cfg.Hub.TrustProxy), "success", fmt.Sprintf("id=%s name=%s", id, removedName))
	h.writeGroupsResponse(w, http.StatusOK, groups, assignments)
}

func (h *Hub) assignNodesGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GroupID string   `json:"group_id"`
		NodeIDs []string `json:"node_ids"`
		Reset   bool     `json:"reset"`
	}
	if !decode(w, r, &req) {
		return
	}
	if len(req.NodeIDs) == 0 || len(req.NodeIDs) > maxNodes {
		http.Error(w, "node_ids must contain 1..64 entries", http.StatusBadRequest)
		return
	}
	uniqueNodes := make([]string, 0, len(req.NodeIDs))
	seen := make(map[string]bool, len(req.NodeIDs))
	for _, nodeID := range req.NodeIDs {
		if !config.ValidNode(nodeID) {
			http.Error(w, "invalid node_id", http.StatusBadRequest)
			return
		}
		if !seen[nodeID] {
			seen[nodeID] = true
			uniqueNodes = append(uniqueNodes, nodeID)
		}
	}
	groupID := strings.TrimSpace(req.GroupID)
	h.groupsMu.Lock()
	targetLabel := "ungrouped"
	if req.Reset {
		targetLabel = "agent_default"
	} else if groupID != "" {
		found := false
		for _, g := range h.groups {
			if g.ID == groupID {
				found = true
				targetLabel = g.Name
				break
			}
		}
		if !found {
			h.groupsMu.Unlock()
			http.Error(w, "group not found", http.StatusNotFound)
			return
		}
	}
	nextAssign := maps.Clone(h.nodeGroups)
	if nextAssign == nil {
		nextAssign = make(map[string]string)
	}
	for _, nodeID := range uniqueNodes {
		if req.Reset {
			delete(nextAssign, nodeID)
		} else {
			nextAssign[nodeID] = groupID
		}
	}
	if len(nextAssign) > maxGroupAssignments {
		h.groupsMu.Unlock()
		http.Error(w, "too many group assignments", http.StatusBadRequest)
		return
	}
	if err := h.saveGroupsLocked(h.groups, nextAssign); err != nil {
		h.groupsMu.Unlock()
		http.Error(w, "cannot persist groups", http.StatusInternalServerError)
		return
	}
	h.nodeGroups = nextAssign
	groups := slices.Clone(h.groups)
	assignments := maps.Clone(h.nodeGroups)
	h.groupsMu.Unlock()
	h.appendAudit("normal", "NODE_GROUP_ASSIGNED", retentionActor(h, r), clientIP(r, h.cfg.Hub.TrustProxy), "success", fmt.Sprintf("group=%s nodes=%s", targetLabel, strings.Join(uniqueNodes, ",")))
	h.writeGroupsResponse(w, http.StatusOK, groups, assignments)
}

func compareNodeID(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) && ib < len(b) {
		da := a[ia] >= '0' && a[ia] <= '9'
		db := b[ib] >= '0' && b[ib] <= '9'
		if da && db {
			ea, eb := ia, ib
			for ea < len(a) && a[ea] >= '0' && a[ea] <= '9' {
				ea++
			}
			for eb < len(b) && b[eb] >= '0' && b[eb] <= '9' {
				eb++
			}
			na := strings.TrimLeft(a[ia:ea], "0")
			nb := strings.TrimLeft(b[ib:eb], "0")
			if len(na) != len(nb) {
				if len(na) < len(nb) {
					return -1
				}
				return 1
			}
			if na != nb {
				return strings.Compare(na, nb)
			}
			ia, ib = ea, eb
			continue
		}
		if a[ia] != b[ib] {
			if a[ia] < b[ib] {
				return -1
			}
			return 1
		}
		ia++
		ib++
	}
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}
