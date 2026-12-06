package hub

import (
	"crypto/rand"
	"crypto/sha256"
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
	"unicode/utf8"

	"vpsguard/internal/config"
)

const (
	maxAllowlistEntries = 256
	maxAllowlistNote    = 120
)

type AllowlistEntry struct {
	ID        string    `json:"id"`
	CIDR      string    `json:"cidr"`
	Note      string    `json:"note,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func newAllowlistID() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "al-" + hex.EncodeToString(buf[:]), nil
}

func validAllowlistNote(note string) bool {
	if len(note) > maxAllowlistNote || !utf8.ValidString(note) {
		return false
	}
	for _, r := range note {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}

func compileAllowlist(entries []AllowlistEntry) ([]netip.Prefix, string) {
	if len(entries) == 0 {
		return nil, ""
	}
	prefixes := make([]netip.Prefix, 0, len(entries))
	cidrs := make([]string, 0, len(entries))
	for _, e := range entries {
		if p, canon, err := config.ParseStrictAllow(e.CIDR); err == nil {
			prefixes = append(prefixes, p)
			cidrs = append(cidrs, canon)
		}
	}
	if len(cidrs) == 0 {
		return nil, ""
	}
	slices.Sort(cidrs)
	sum := sha256.Sum256([]byte(strings.Join(cidrs, "\n")))
	return prefixes, hex.EncodeToString(sum[:8])
}

func (h *Hub) loadAllowlist() error {
	path := filepath.Join(h.cfg.StateDir, "allowlist.json")
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		h.allowlist = []AllowlistEntry{}
		h.allowPrefixes = nil
		h.allowVer = ""
		return nil
	}
	if err != nil {
		return err
	}
	var entries []AllowlistEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return errors.New("invalid allowlist state")
	}
	if len(entries) > maxAllowlistEntries {
		return errors.New("allowlist exceeds limit")
	}
	clean := make([]AllowlistEntry, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		_, canon, err := config.ParseStrictAllow(e.CIDR)
		if err != nil || !config.ValidNode(e.ID) || seen[canon] {
			continue
		}
		e.CIDR = canon
		seen[canon] = true
		clean = append(clean, e)
	}
	h.allowlist = clean
	h.allowPrefixes, h.allowVer = compileAllowlist(clean)
	return nil
}

func (h *Hub) isAllowlistedIP(raw string) bool {
	if raw == "" {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	h.allowMu.Lock()
	defer h.allowMu.Unlock()
	for _, p := range h.allowPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (h *Hub) allowlistSnapshot() []AllowlistEntry {
	h.allowMu.Lock()
	defer h.allowMu.Unlock()
	out := slices.Clone(h.allowlist)
	if out == nil {
		return []AllowlistEntry{}
	}
	return out
}

func (h *Hub) allowlistSyncPayload() (string, []string) {
	h.allowMu.Lock()
	defer h.allowMu.Unlock()
	if len(h.allowlist) == 0 {
		return "", nil
	}
	cidrs := make([]string, 0, len(h.allowlist))
	for _, e := range h.allowlist {
		cidrs = append(cidrs, e.CIDR)
	}
	return h.allowVer, cidrs
}

func (h *Hub) getAllowlist(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"entries": h.allowlistSnapshot()})
}

func (h *Hub) addAllowlistEntry(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CIDR string `json:"cidr"`
		Note string `json:"note"`
	}
	if !decode(w, r, &req) {
		return
	}
	_, canon, err := config.ParseStrictAllow(req.CIDR)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	note := strings.TrimSpace(req.Note)
	if !validAllowlistNote(note) {
		http.Error(w, "invalid note", http.StatusBadRequest)
		return
	}

	h.allowMu.Lock()
	if len(h.allowlist) >= maxAllowlistEntries {
		h.allowMu.Unlock()
		http.Error(w, "allowlist limit reached", http.StatusBadRequest)
		return
	}
	for _, existing := range h.allowlist {
		if existing.CIDR == canon {
			h.allowMu.Unlock()
			http.Error(w, "IP or CIDR is already in allowlist", http.StatusConflict)
			return
		}
	}
	id, err := newAllowlistID()
	if err != nil {
		h.allowMu.Unlock()
		http.Error(w, "cannot generate allowlist id", http.StatusInternalServerError)
		return
	}
	actor := retentionActor(h, r)
	entry := AllowlistEntry{
		ID:        id,
		CIDR:      canon,
		Note:      note,
		CreatedBy: actor,
		CreatedAt: time.Now().UTC(),
	}
	next := append(slices.Clone(h.allowlist), entry)
	if err := h.atomicWriteJSON("allowlist", "allowlist.json", next); err != nil {
		h.allowMu.Unlock()
		http.Error(w, "cannot persist allowlist", http.StatusInternalServerError)
		return
	}
	h.allowlist = next
	h.allowPrefixes, h.allowVer = compileAllowlist(next)
	snapshot := slices.Clone(next)
	h.allowMu.Unlock()

	if !strings.Contains(canon, "/") {
		h.enqueueIPGeo(canon)
	}
	h.appendAudit("security", "ALLOWLIST_ADDED", actor, clientIP(r, h.cfg.Hub.TrustProxy), "success",
		fmt.Sprintf("id=%s cidr=%s note=%s", entry.ID, entry.CIDR, sanitizeAudit(note, 80)))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"entry": entry, "entries": snapshot})
}

func (h *Hub) deleteAllowlistEntry(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !config.ValidNode(id) {
		http.Error(w, "invalid allowlist id", http.StatusBadRequest)
		return
	}

	h.allowMu.Lock()
	idx := -1
	for i, e := range h.allowlist {
		if e.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		h.allowMu.Unlock()
		http.Error(w, "allowlist entry not found", http.StatusNotFound)
		return
	}
	removed := h.allowlist[idx]
	next := append(slices.Clone(h.allowlist[:idx]), h.allowlist[idx+1:]...)
	if err := h.atomicWriteJSON("allowlist", "allowlist.json", next); err != nil {
		h.allowMu.Unlock()
		http.Error(w, "cannot persist allowlist", http.StatusInternalServerError)
		return
	}
	h.allowlist = next
	h.allowPrefixes, h.allowVer = compileAllowlist(next)
	snapshot := slices.Clone(next)
	h.allowMu.Unlock()

	h.appendAudit("security", "ALLOWLIST_DELETED", retentionActor(h, r), clientIP(r, h.cfg.Hub.TrustProxy), "success",
		fmt.Sprintf("id=%s cidr=%s", removed.ID, removed.CIDR))

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"entries": snapshot})
}
