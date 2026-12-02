package hub

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"vpsguard/internal/model"
)

func atomicAuditWrite(dir, path string, b []byte) error {
	f, e := os.CreateTemp(dir, "audit-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e == nil {
		e = os.Rename(f.Name(), path)
	}
	return e
}
func (h *Hub) appendSecurityEvent(event model.Event) {
	p := filepath.Join(h.cfg.StateDir, "security_events.jsonl")
	key := event.NodeID + "\x00" + event.Rule + "\x00" + event.TargetIP
	now := time.Now()
	securityDedup.Lock()
	defer securityDedup.Unlock()
	h.policyMu.RLock()
	capBytes := int64(h.policy.SecurityMaxTotalMB) * 1024 * 1024
	h.policyMu.RUnlock()
	b, e := json.Marshal(event)
	if e != nil {
		logError(e)
		return
	}
	if total, _ := h.securityBytes(); total+int64(len(b))+1 > capBytes {
		logError(fmt.Errorf("SECURITY_LOG_CAP_REACHED: security log cap reached"))
		return
	}
	for k, t := range securityDedup.m {
		if now.Sub(t) >= time.Minute {
			delete(securityDedup.m, k)
		}
	}
	if t, ok := securityDedup.m[key]; ok && now.Sub(t) < time.Minute {
		return
	}
	securityDedup.m[key] = now
	b = append(b, '\n')
	f, e := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		logError(e)
		return
	}
	_, e = f.Write(b)
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		logError(e)
		return
	}
	h.rotateSecurity(p, "security_events")
}

var securityDedup = struct {
	sync.Mutex
	m map[string]time.Time
}{m: make(map[string]time.Time)}

func (h *Hub) rotateSecurity(path, name string) {
	h.policyMu.RLock()
	p := h.policy
	h.policyMu.RUnlock()
	st, e := os.Stat(path)
	if e != nil {
		logError(e)
		return
	}
	if st.Size() >= int64(p.SecurityRotateMB)*1024*1024 {
		archiveDir := filepath.Join(h.cfg.StateDir, "archives")
		if e = os.MkdirAll(archiveDir, 0700); e != nil {
			logError(e)
			return
		}
		target := filepath.Join(archiveDir, fmt.Sprintf("%s-%s.jsonl.gz", name, time.Now().UTC().Format("20060102T150405.000000000Z")))
		tmp, e := os.CreateTemp(archiveDir, "rotate-*")
		if e != nil {
			logError(e)
			return
		}
		_ = tmp.Chmod(0600)
		gz := gzip.NewWriter(tmp)
		src, e := os.Open(path)
		if e == nil {
			_, e = io.Copy(gz, src)
			_ = src.Close()
		}
		if ce := gz.Close(); e == nil {
			e = ce
		}
		if ce := tmp.Close(); e == nil {
			e = ce
		}
		if e == nil {
			e = os.Rename(tmp.Name(), target)
		}
		if e == nil {
			e = os.WriteFile(path, nil, 0600)
		}
		if e != nil {
			logError(e)
		}
		_ = os.Remove(tmp.Name())
	}
	// A cap warning is emitted on the next append attempt; existing archives are never pruned.
}
func (h *Hub) securityBytes() (int64, int) {
	var total int64
	count := 0
	for _, name := range []string{"audit_security.jsonl", "security_events.jsonl"} {
		if s, e := os.Stat(filepath.Join(h.cfg.StateDir, name)); e == nil {
			total += s.Size()
		}
	}
	files, _ := filepath.Glob(filepath.Join(h.cfg.StateDir, "archives", "*.jsonl.gz"))
	for _, f := range files {
		if s, e := os.Stat(f); e == nil {
			total += s.Size()
			count++
		}
	}
	return total, count
}
func (h *Hub) trimEventFile(_ time.Time) (int, int64) { return 0, 0 }
