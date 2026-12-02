package hub

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

func defaultRetention() config.RetentionPolicy {
	return config.RetentionPolicy{NormalDays: 30, NormalMaxMB: 20, CleanupInterval: "1h", KeepSecurityForever: true, SecurityDays: 365, SecurityRotateMB: 20, SecurityMaxTotalMB: 200}
}
func policyFromConfig(cfg *config.RetentionPolicy) config.RetentionPolicy {
	p := defaultRetention()
	if cfg != nil {
		p.NormalDays = cfg.NormalDays
		p.NormalMaxMB = cfg.NormalMaxMB
		p.CleanupInterval = cfg.CleanupInterval
		p.KeepSecurityForever = cfg.KeepSecurityForever
		p.SecurityDays = cfg.SecurityDays
		if cfg.SecurityRotateMB > 0 {
			p.SecurityRotateMB = cfg.SecurityRotateMB
		}
		if cfg.SecurityMaxTotalMB > 0 {
			p.SecurityMaxTotalMB = cfg.SecurityMaxTotalMB
		}
	}
	return p
}
func validatePolicy(p config.RetentionPolicy) error {
	if p.NormalDays < 1 || p.NormalDays > 3650 || p.NormalMaxMB < 1 || p.NormalMaxMB > 500 || p.SecurityDays < 7 || p.SecurityDays > 3650 || p.SecurityRotateMB < 1 || p.SecurityRotateMB > 200 || p.SecurityMaxTotalMB < 10 || p.SecurityMaxTotalMB > 2000 {
		return errors.New("retention values out of range")
	}
	d, e := time.ParseDuration(p.CleanupInterval)
	if e != nil || d < 5*time.Minute || d > 168*time.Hour {
		return errors.New("invalid cleanup_interval")
	}
	return nil
}
func (h *Hub) savePolicy(p config.RetentionPolicy) error {
	b, e := json.Marshal(p)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(h.cfg.StateDir, "retention-*")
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
		e = os.Rename(f.Name(), filepath.Join(h.cfg.StateDir, "retention.json"))
	}
	return e
}
func (h *Hub) getRetention(w http.ResponseWriter, r *http.Request) {
	h.policyMu.RLock()
	p, at, rm, fb := h.policy, h.lastCleanup, h.cleanupRemoved, h.cleanupFreed
	h.policyMu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	stats := h.auditStats()
	if st, e := os.Stat(filepath.Join(h.cfg.StateDir, "hub.json")); e == nil {
		stats["hub_bytes"] = st.Size()
	}
	var last any
	if !at.IsZero() {
		last = at
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"policy": p, "stats": stats, "last_cleanup_at": last, "last_cleanup_removed": rm, "last_cleanup_freed_bytes": fb})
}
func retentionActor(h *Hub, r *http.Request) string {
	if user, method, ok := h.session(r); ok {
		if user != "" {
			return user
		}
		if method == "token" {
			return "read_token"
		}
	}
	if got, ok := authorizationDigest(r); ok {
		want := sha256.Sum256([]byte("Bearer " + h.cfg.Hub.ReadToken))
		if subtle.ConstantTimeCompare(got[:], want[:]) == 1 {
			return "read_token"
		}
	}
	return "unknown"
}
func (h *Hub) putRetention(w http.ResponseWriter, r *http.Request) {
	if !actionAllowed(w, r) {
		return
	}
	var v struct {
		NormalDays          *int    `json:"normal_days"`
		NormalMaxMB         *int    `json:"normal_max_mb"`
		CleanupInterval     *string `json:"cleanup_interval"`
		KeepSecurityForever *bool   `json:"keep_security_forever"`
		SecurityRotateMB    *int    `json:"security_rotate_mb"`
		SecurityMaxTotalMB  *int    `json:"security_max_total_mb"`
		SecurityDays        *int    `json:"security_days"`
	}
	if !decode(w, r, &v) {
		return
	}
	h.policyMu.RLock()
	before := h.policy
	h.policyMu.RUnlock()
	if v.SecurityRotateMB != nil || v.SecurityMaxTotalMB != nil || v.SecurityDays != nil {
		http.Error(w, "security retention is read-only", 403)
		return
	}
	if v.KeepSecurityForever != nil && *v.KeepSecurityForever && !before.KeepSecurityForever {
		http.Error(w, "security retention is read-only", 403)
		return
	}
	if v.KeepSecurityForever != nil && !*v.KeepSecurityForever && before.KeepSecurityForever {
		http.Error(w, "security retention is read-only", 403)
		return
	}
	after := before
	if v.NormalDays != nil {
		after.NormalDays = *v.NormalDays
	}
	if v.NormalMaxMB != nil {
		after.NormalMaxMB = *v.NormalMaxMB
	}
	if v.CleanupInterval != nil {
		after.CleanupInterval = *v.CleanupInterval
	}
	if e := validatePolicy(after); e != nil {
		http.Error(w, "invalid retention policy", 400)
		return
	}
	if e := h.savePolicy(after); e != nil {
		http.Error(w, "cannot save policy", 500)
		return
	}
	h.policyMu.Lock()
	h.policy = after
	h.policyMu.Unlock()
	if v.CleanupInterval != nil {
		select {
		case h.cleanupReset <- struct{}{}:
		default:
		}
	}
	h.appendAudit("security", "RETENTION_UPDATED", retentionActor(h, r), clientIP(r, h.cfg.Hub.TrustProxy), "success", fmt.Sprintf("normal_days %d -> %d; normal_max_mb %d -> %d; cleanup_interval %s -> %s", before.NormalDays, after.NormalDays, before.NormalMaxMB, after.NormalMaxMB, before.CleanupInterval, after.CleanupInterval))
	h.getRetention(w, r)
}
func (h *Hub) manualCleanup(w http.ResponseWriter, r *http.Request) {
	if !actionAllowed(w, r) {
		return
	}
	n, b, err := h.clean(time.Now())
	if err != nil {
		h.appendAudit("security", "MANUAL_CLEANUP", retentionActor(h, r), clientIP(r, h.cfg.Hub.TrustProxy), "failure", "cleanup failed")
		http.Error(w, "cleanup failed", 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	h.appendAudit("security", "MANUAL_CLEANUP", retentionActor(h, r), clientIP(r, h.cfg.Hub.TrustProxy), "success", "cleanup completed")
	_ = json.NewEncoder(w).Encode(map[string]any{"removed": n, "freed_bytes": b})
}
func (h *Hub) cleanupDuration() time.Duration {
	h.policyMu.RLock()
	defer h.policyMu.RUnlock()
	return config.Duration(h.policy.CleanupInterval)
}
func isSecurityEvent(x model.Event) bool {
	return x.Severity == model.P0 || x.Rule == "SQLI" || x.Rule == "RCE" || x.Rule == "WEBSHELL_DROP" || x.Rule == "SSH_PASSWORD_LOGIN" || x.Rule == "SSH_UNKNOWN_KEY" || x.Rule == "SSH_KEY_ADDED" || x.Rule == "BAN_FUSE"
}
func (h *Hub) clean(now time.Time) (int, int64, error) {
	h.policyMu.RLock()
	p := h.policy
	h.policyMu.RUnlock()
	cutoff := now.Add(-time.Duration(p.NormalDays) * 24 * time.Hour)
	var n int
	var b int64
	var errs []error
	h.logMu.Lock()
	lock, lockErr := store.Lock(h.cfg.StateDir, "audit")
	if lockErr != nil {
		logError(lockErr)
		errs = append(errs, lockErr)
	} else {
		var e error
		n, b, e = h.trimAudit("normal", cutoff, int64(p.NormalMaxMB)*1024*1024)
		if e != nil {
			logError(e)
			errs = append(errs, e)
		}
		lock.Close()
	}
	h.logMu.Unlock()
	h.mu.Lock()
	old := h.state.Events
	out := make([]model.Event, 0, len(old))
	removedEvents := 0
	for _, x := range old {
		if !isSecurityEvent(x) && x.At.Before(cutoff) {
			removedEvents++
		} else {
			out = append(out, x)
		}
	}
	if removedEvents > 0 {
		h.state.Events = out
		if e := store.Write(h.path, h.state); e != nil {
			logError(e)
			h.state.Events = old
			errs = append(errs, e)
		} else {
			n += removedEvents
		}
	}
	h.mu.Unlock()
	joined := errors.Join(errs...)
	if joined == nil {
		h.policyMu.Lock()
		h.lastCleanup = now
		h.cleanupRemoved = n
		h.cleanupFreed = b
		h.policyMu.Unlock()
	}
	return n, b, joined
}
func actionAllowed(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-VPSGuard-Action") != "1" {
		http.Error(w, "action required", 403)
		return false
	}
	if o := r.Header.Get("Origin"); o != "" && !sameOrigin(o, r.Host) {
		http.Error(w, "origin mismatch", 403)
		return false
	}
	return true
}
