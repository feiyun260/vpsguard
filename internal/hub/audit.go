package hub

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"vpsguard/internal/store"
)

type auditEntry struct {
	At       time.Time `json:"at"`
	Level    string    `json:"level"`
	Action   string    `json:"action"`
	Actor    string    `json:"actor"`
	SourceIP string    `json:"source_ip"`
	Result   string    `json:"result"`
	Detail   string    `json:"detail"`
	Nodes    []string  `json:"nodes,omitempty"`
}

func logError(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}

func (h *Hub) auditPath(level string) string {
	n := "audit_normal.jsonl"
	if level == "security" {
		n = "audit_security.jsonl"
	}
	return filepath.Join(h.cfg.StateDir, n)
}
func sanitizeAudit(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r < 32 || r == 127 {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > max {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
func (h *Hub) appendAudit(level, action, actor, ip, result, detail string) {
	if err := h.appendAuditChecked(level, action, actor, ip, result, detail); err != nil {
		logError(err)
	}
}

func (h *Hub) appendAuditWithNodes(level, action, actor, ip, result, detail string, nodes []string) {
	if err := h.appendAuditEntryChecked(level, action, actor, ip, result, detail, nodes); err != nil {
		logError(err)
	}
}

func (h *Hub) appendAuditChecked(level, action, actor, ip, result, detail string) error {
	return h.appendAuditEntryChecked(level, action, actor, ip, result, detail, nil)
}

func (h *Hub) appendAuditEntryChecked(level, action, actor, ip, result, detail string, nodes []string) error {
	h.logMu.Lock()
	defer h.logMu.Unlock()
	return h.appendAuditEntryLocked(level, action, actor, ip, result, detail, nodes)
}

func (h *Hub) appendAuditEntryLocked(level, action, actor, ip, result, detail string, nodes []string) error {
	var cleanNodes []string
	if len(nodes) > 0 {
		cleanNodes = make([]string, 0, len(nodes))
		seen := make(map[string]bool, len(nodes))
		for _, n := range nodes {
			n = sanitizeAudit(n, 64)
			if n != "" && !seen[n] {
				seen[n] = true
				cleanNodes = append(cleanNodes, n)
			}
		}
	}
	e := auditEntry{time.Now().UTC(), level, sanitizeAudit(action, 64), sanitizeAudit(actor, 64), sanitizeAudit(ip, 64), sanitizeAudit(result, 64), sanitizeAudit(detail, 256), cleanNodes}
	lock, lockErr := store.Lock(h.cfg.StateDir, "audit")
	if lockErr != nil {
		return lockErr
	}
	defer lock.Close()
	dedupKey := ""
	dedupNow := time.Time{}
	if level == "normal" && action == "OVERVIEW_VIEW" {
		dedupKey = e.Actor + "\x00" + e.SourceIP
		dedupNow = time.Now()
		for x, t := range h.overviewDedup {
			if dedupNow.Sub(t) >= 10*time.Minute {
				delete(h.overviewDedup, x)
			}
		}
		if t, ok := h.overviewDedup[dedupKey]; ok && dedupNow.Sub(t) < 10*time.Minute {
			return nil
		}
	}
	b, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("marshal audit: %w", err)
	}
	b = append(b, '\n')
	p := h.auditPath(level)
	if level == "security" {
		h.policyMu.RLock()
		cap := int64(h.policy.SecurityMaxTotalMB) * 1024 * 1024
		h.policyMu.RUnlock()
		if total, _, err := h.securityBytes(); err != nil {
			return err
		} else if total+int64(len(b)) > cap {
			return fmt.Errorf("SECURITY_LOG_CAP_REACHED: security log cap reached")
		}
	}
	if err := appendLineChecked(p, b); err != nil {
		return fmt.Errorf("write audit: %w", err)
	}
	if dedupKey != "" {
		if len(h.overviewDedup) >= 1024 {
			var oldest string
			var at time.Time
			for x, t := range h.overviewDedup {
				if oldest == "" || t.Before(at) {
					oldest, at = x, t
				}
			}
			delete(h.overviewDedup, oldest)
		}
		h.overviewDedup[dedupKey] = dedupNow
	}
	if level == "security" {
		h.rotateSecurityLocked(p, "audit_security")
	} else if level == "normal" {
		h.policyMu.RLock()
		cap := int64(h.policy.NormalMaxMB) * 1024 * 1024
		h.policyMu.RUnlock()
		if st, err := os.Stat(p); err != nil {
			logError(err)
		} else if st.Size() > cap {
			if _, _, err = h.trimAudit("normal", time.Time{}, cap*8/10); err != nil {
				logError(err)
			}
		}
	}
	return nil
}
func readAudit(p string) []auditEntry {
	f, e := os.Open(p)
	if e != nil {
		return nil
	}
	defer f.Close()
	var rows []auditEntry
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 4096), 1<<20)
	for s.Scan() {
		var v auditEntry
		if json.Unmarshal(s.Bytes(), &v) == nil {
			rows = append(rows, v)
		}
	}
	if e := s.Err(); e != nil {
		logError(e)
	}
	return rows
}
func (h *Hub) trimAudit(level string, before time.Time, maxBytes int64) (int, int64, error) {
	p := h.auditPath(level)
	src, e := os.ReadFile(p)
	if os.IsNotExist(e) {
		return 0, 0, nil
	}
	if e != nil {
		return 0, 0, e
	}
	type line struct {
		start, end int
		at         time.Time
		hasAt      bool
	}
	lines := make([]line, 0, bytes.Count(src, []byte{'\n'})+1)
	for start := 0; start < len(src); {
		i := bytes.IndexByte(src[start:], '\n')
		end := len(src)
		if i >= 0 {
			end = start + i + 1
		}
		var v struct {
			At time.Time `json:"at"`
		}
		hasAt := json.Unmarshal(src[start:end], &v) == nil && !v.At.IsZero()
		lines = append(lines, line{start, end, v.At, hasAt})
		start = end
	}
	keep := make([]bool, len(lines))
	var budget int64
	for i := len(lines) - 1; i >= 0; i-- {
		ln := lines[i]
		size := int64(ln.end - ln.start)
		if maxBytes >= 0 && budget+size > maxBytes {
			break
		}
		if ln.hasAt && !before.IsZero() && ln.at.Before(before) {
			continue
		}
		keep[i] = true
		budget += size
	}
	var out []byte
	removed := 0
	var freed int64
	for i, ln := range lines {
		size := int64(ln.end - ln.start)
		if keep[i] {
			out = append(out, src[ln.start:ln.end]...)
		} else {
			removed++
			freed += size
		}
	}
	if e := atomicAuditWrite(h.cfg.StateDir, p, out); e != nil {
		return 0, 0, e
	}
	return removed, freed, nil
}
func (h *Hub) auditStats() map[string]int64 {
	h.logMu.Lock()
	defer h.logMu.Unlock()
	return h.auditStatsLocked()
}
func (h *Hub) auditStatsLocked() map[string]int64 {
	stats := map[string]int64{}
	for _, level := range []string{"security", "normal"} {
		p := h.auditPath(level)
		if st, err := os.Stat(p); err == nil {
			stats[level+"_bytes"] = st.Size()
		}
		stats[level+"_count"] = int64(len(readAudit(p)))
	}
	for _, name := range []string{"security_events.jsonl", "archives"} {
		p := filepath.Join(h.cfg.StateDir, name)
		if name == "archives" {
			p = filepath.Join(p, "*.gz")
		}
		files, _ := filepath.Glob(p)
		for _, f := range files {
			if st, err := os.Stat(f); err == nil {
				stats[map[bool]string{true: "archives", false: "security_events"}[name == "archives"]+"_bytes"] += st.Size()
				if name == "archives" {
					stats["archives_count"]++
				} else {
					stats["security_events_count"] += int64(len(readAudit(f)))
				}
			}
		}
	}
	return stats
}
func (h *Hub) audit(w http.ResponseWriter, r *http.Request) {
	level := r.URL.Query().Get("level")
	if level == "" {
		level = "all"
	}
	if level != "all" && level != "normal" && level != "security" {
		http.Error(w, "invalid level", 400)
		return
	}
	limit := 200
	if x := r.URL.Query().Get("limit"); x != "" {
		if _, e := fmt.Sscanf(x, "%d", &limit); e != nil || limit < 1 || limit > 1000 {
			http.Error(w, "invalid limit", 400)
			return
		}
	}
	h.logMu.Lock()
	var rows []auditEntry
	if level != "normal" {
		for _, e := range readAudit(h.auditPath("security")) {
			if e.Level == "security" || level == "all" {
				rows = append(rows, e)
			}
		}
	}
	if level != "security" {
		for _, e := range readAudit(h.auditPath("normal")) {
			if e.Level == "normal" || level == "all" {
				rows = append(rows, e)
			}
		}
	}
	stats := h.auditStatsLocked()
	h.logMu.Unlock()
	sort.Slice(rows, func(i, j int) bool { return rows[i].At.After(rows[j].At) })
	if len(rows) > limit {
		rows = rows[:limit]
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"entries": rows, "stats": stats})
}
