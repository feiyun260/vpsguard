package hub

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type auditEntry struct {
	At       time.Time `json:"at"`
	Level    string    `json:"level"`
	Action   string    `json:"action"`
	Actor    string    `json:"actor"`
	SourceIP string    `json:"source_ip"`
	Result   string    `json:"result"`
	Detail   string    `json:"detail"`
}

func (h *Hub) auditPath(level string) string {
	n := "audit_normal.jsonl"
	if level == "security" {
		n = "audit_security.jsonl"
	}
	return filepath.Join(h.cfg.StateDir, n)
}
func (h *Hub) appendAudit(level, action, actor, ip, result, detail string) {
	clean := func(s string, max int) string {
		s = strings.Map(func(r rune) rune {
			if r < 32 || r == 127 {
				return -1
			}
			return r
		}, s)
		if len(s) > max {
			s = s[:max]
		}
		return s
	}
	e := auditEntry{time.Now().UTC(), level, clean(action, 64), clean(actor, 64), clean(ip, 64), clean(result, 64), clean(detail, 256)}
	f, err := os.OpenFile(h.auditPath(level), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	_ = json.NewEncoder(f).Encode(e)
	_ = f.Close()
}
func (h *Hub) audit(w http.ResponseWriter, r *http.Request) {
	level := r.URL.Query().Get("level")
	if level == "" {
		level = "all"
	}
	limit := 200
	var rows []auditEntry
	for _, l := range []string{"security", "normal"} {
		if level != "all" && level != l {
			continue
		}
		f, e := os.Open(h.auditPath(l))
		if e != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var v auditEntry
			if json.Unmarshal(sc.Bytes(), &v) == nil {
				rows = append(rows, v)
			}
		}
		_ = f.Close()
	}
	if len(rows) > limit {
		rows = rows[len(rows)-limit:]
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"entries": rows, "stats": map[string]int{"entries": len(rows)}})
}
