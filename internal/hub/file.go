package hub

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

func EffectiveRetention(cfg config.Config) config.RetentionPolicy {
	return policyFromConfig(cfg.Hub.Retention)
}

func appendLineChecked(path string, b []byte) error {
	return appendLineWithSync(path, b, (*os.File).Sync)
}

func appendLineWithSync(path string, b []byte, syncFile func(*os.File) error) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	var origSize int64
	if st, statErr := f.Stat(); statErr == nil {
		origSize = st.Size()
	}
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = syncFile(f)
	}
	if err != nil {
		_ = f.Truncate(origSize)
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	return err
}

func AppendSecurityAudit(dir string, policy config.RetentionPolicy, entry any) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	lock, err := store.Lock(dir, "audit")
	if err != nil {
		return err
	}
	defer lock.Close()
	capBytes := int64(policy.SecurityMaxTotalMB) * 1024 * 1024
	if capBytes <= 0 {
		capBytes = int64(defaultRetention().SecurityMaxTotalMB) * 1024 * 1024
	}
	total, _, err := securityBytesDir(dir)
	if err != nil {
		return err
	}
	if total+int64(len(b)) > capBytes {
		return fmt.Errorf("SECURITY_LOG_CAP_REACHED: security log cap reached")
	}
	p := filepath.Join(dir, "audit_security.jsonl")
	if err := appendLineChecked(p, b); err != nil {
		return err
	}
	rotateSecurityDir(dir, policy, p, "audit_security")
	return nil
}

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
func (h *Hub) loadSecurityLoggedIDs() {
	h.logMu.Lock()
	defer h.logMu.Unlock()
	if h.securityLoggedIDs == nil {
		h.securityLoggedIDs = make(map[string]bool)
	}
	p := filepath.Join(h.cfg.StateDir, "security_events.jsonl")
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	const maxSecurityLineBytes = 1 << 20
	rd := bufio.NewReaderSize(f, 64<<10)
	skippedOversized := 0
	for {
		var lineBuf []byte
		oversized := false
		for {
			chunk, readErr := rd.ReadSlice('\n')
			if len(lineBuf)+len(chunk) > maxSecurityLineBytes {
				oversized = true
				lineBuf = nil
			} else if !oversized {
				lineBuf = append(lineBuf, chunk...)
			}
			if readErr == nil {
				break
			}
			if readErr == bufio.ErrBufferFull {
				continue
			}
			if readErr == io.EOF {
				break
			}
			logError(fmt.Errorf("read security_events.jsonl: %w", readErr))
			return
		}
		if oversized {
			skippedOversized++
			continue
		}
		line := bytes.TrimSpace(lineBuf)
		if len(line) == 0 {
			if len(lineBuf) == 0 {
				break
			}
			continue
		}
		var ev model.Event
		if json.Unmarshal(line, &ev) == nil && ev.ID != "" {
			h.securityLoggedIDs[ev.ID] = true
		}
		if len(lineBuf) == 0 || lineBuf[len(lineBuf)-1] != '\n' {
			break
		}
	}
	if skippedOversized > 0 {
		logError(fmt.Errorf("security_events.jsonl: skipped %d oversized line(s) >1MiB during startup index load", skippedOversized))
	}
}

func (h *Hub) isSecurityEventLogged(id string) bool {
	if id == "" {
		return false
	}
	h.logMu.Lock()
	defer h.logMu.Unlock()
	return h.securityLoggedIDs[id]
}

func (h *Hub) appendSecurityEvent(event model.Event) bool {
	h.logMu.Lock()
	defer h.logMu.Unlock()
	if h.securityLoggedIDs == nil {
		h.securityLoggedIDs = make(map[string]bool)
	}
	if event.ID != "" && h.securityLoggedIDs[event.ID] {
		return true
	}
	lock, err := store.Lock(h.cfg.StateDir, "audit")
	if err != nil {
		logError(err)
		return false
	}
	defer func() { lock.Close() }()
	p := filepath.Join(h.cfg.StateDir, "security_events.jsonl")
	key := event.NodeID + "\x00" + event.Rule + "\x00" + event.TargetIP
	if event.HasConfirmedHTTPBlock() {
		if event.Evidence != nil && event.Evidence.Status == 400 {
			key += "\x00blocked_400"
		} else {
			key += "\x00blocked"
		}
	} else {
		key += "\x00other"
	}
	if event.TargetIP == "" {
		// Distinct IP-less security events (e.g. WEBSHELL_DROP, SSH_KEY_ADDED) must not collapse under a 1-minute dedup key.
		if event.ID != "" {
			key += "\x00" + event.ID
		} else {
			key += "\x00" + event.Message
		}
	} else if event.ID != "" && ((isBlockedP0Candidate(event) &&
		(event.Evidence.Action == "banned" || event.Evidence.Action == "alert_only")) ||
		isBlockedLoopbackP0(event)) {
		// A quiet closure requires permanent evidence for each individual event.
		key += "\x00" + event.ID
	}
	now := time.Now()
	h.policyMu.RLock()
	capBytes := int64(h.policy.SecurityMaxTotalMB) * 1024 * 1024
	h.policyMu.RUnlock()
	b, e := json.Marshal(event)
	if e != nil {
		logError(e)
		return false
	}
	if total, _, err := h.securityBytes(); err != nil {
		logError(err)
		return false
	} else if total+int64(len(b))+1 > capBytes {
		logError(fmt.Errorf("SECURITY_LOG_CAP_REACHED: security log cap reached"))
		return false
	}
	for k, t := range h.securityDedup {
		if now.Sub(t) >= time.Minute {
			delete(h.securityDedup, k)
		}
	}
	if t, ok := h.securityDedup[key]; ok && now.Sub(t) < time.Minute {
		return false
	}
	b = append(b, '\n')
	if e := appendLineChecked(p, b); e != nil {
		logError(e)
		return false
	}
	if event.ID != "" {
		if len(h.securityLoggedIDs) >= 8192 {
			h.securityLoggedIDs = make(map[string]bool, 1024)
		}
		h.securityLoggedIDs[event.ID] = true
	}
	if len(h.securityDedup) >= 4096 {
		var oldest string
		var at time.Time
		for k, t := range h.securityDedup {
			if oldest == "" || t.Before(at) {
				oldest, at = k, t
			}
		}
		delete(h.securityDedup, oldest)
	}
	h.securityDedup[key] = now
	h.rotateSecurityLocked(p, "security_events")
	return true
}

func (h *Hub) rotateSecurity(path, name string) {
	h.logMu.Lock()
	defer h.logMu.Unlock()
	lock, err := store.Lock(h.cfg.StateDir, "audit")
	if err != nil {
		logError(err)
		return
	}
	defer lock.Close()
	h.rotateSecurityLocked(path, name)
}
func (h *Hub) rotateSecurityLocked(path, name string) {
	h.policyMu.RLock()
	p := h.policy
	h.policyMu.RUnlock()
	rotateSecurityDir(h.cfg.StateDir, p, path, name)
}
func rotateSecurityDir(stateDir string, p config.RetentionPolicy, path, name string) {
	rotateMB := p.SecurityRotateMB
	if rotateMB <= 0 {
		rotateMB = defaultRetention().SecurityRotateMB
	}
	st, e := os.Stat(path)
	if e != nil {
		logError(e)
		return
	}
	if st.Size() >= int64(rotateMB)*1024*1024 {
		archiveDir := filepath.Join(stateDir, "archives")
		if e = os.MkdirAll(archiveDir, 0700); e != nil {
			logError(e)
			return
		}
		stagePath := filepath.Join(stateDir, fmt.Sprintf(".%s-%s.stage", name, time.Now().UTC().Format("20060102T150405.000000000Z")))
		if e = os.Rename(path, stagePath); e != nil {
			logError(e)
			return
		}
		target := filepath.Join(archiveDir, fmt.Sprintf("%s-%s.jsonl.gz", name, time.Now().UTC().Format("20060102T150405.000000000Z")))
		tmp, e := os.CreateTemp(archiveDir, "rotate-*")
		if e != nil {
			_ = os.Rename(stagePath, path)
			logError(e)
			return
		}
		tmpPath := tmp.Name()
		_ = tmp.Chmod(0600)
		gz := gzip.NewWriter(tmp)
		src, e := os.Open(stagePath)
		if e == nil {
			_, e = io.Copy(gz, src)
			_ = src.Close()
		}
		if ce := gz.Close(); e == nil {
			e = ce
		}
		if e == nil {
			e = tmp.Sync()
		}
		if ce := tmp.Close(); e == nil {
			e = ce
		}
		renamed := false
		if e == nil {
			e = os.Rename(tmpPath, target)
			renamed = e == nil
		}
		if e != nil {
			if !renamed {
				if restoreErr := os.Rename(stagePath, path); restoreErr == nil {
					_ = os.Remove(tmpPath)
				} else {
					logError(restoreErr)
				}
			}
			logError(e)
			return
		}
		if _, statErr := os.Stat(target); statErr == nil {
			if e = os.Remove(stagePath); e != nil {
				logError(e)
			}
		}
	}
	// A cap warning is emitted on the next append attempt; existing archives are never pruned.
}
func (h *Hub) securityBytes() (int64, int, error) {
	return securityBytesDir(h.cfg.StateDir)
}
func securityBytesDir(stateDir string) (int64, int, error) {
	var total int64
	count := 0
	for _, name := range []string{"audit_security.jsonl", "security_events.jsonl"} {
		if s, e := os.Stat(filepath.Join(stateDir, name)); e == nil {
			total += s.Size()
		} else if !os.IsNotExist(e) {
			return total, count, e
		}
	}
	if staged, err := filepath.Glob(filepath.Join(stateDir, ".*.stage")); err == nil {
		for _, f := range staged {
			if s, e := os.Stat(f); e == nil {
				total += s.Size()
			}
		}
	}
	files, err := filepath.Glob(filepath.Join(stateDir, "archives", "*.jsonl.gz"))
	if err != nil {
		return total, count, err
	}
	for _, f := range files {
		if s, e := os.Stat(f); e == nil {
			total += s.Size()
			count++
		} else if !os.IsNotExist(e) {
			return total, count, e
		}
	}
	return total, count, nil
}
