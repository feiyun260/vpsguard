package hub

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

type rateEntry struct {
	failures    []time.Time
	lockedUntil time.Time
	lastSeen    time.Time
}

type sessionRecord struct {
	Username string    `json:"username"`
	Method   string    `json:"method"`
	Expires  time.Time `json:"expires"`
}

func (h *Hub) sessions() (map[string]sessionRecord, error) {
	m := map[string]sessionRecord{}
	b, e := os.ReadFile(filepath.Join(h.cfg.StateDir, "sessions.json"))
	if os.IsNotExist(e) {
		return m, nil
	}
	if e != nil {
		return nil, e
	}
	e = json.Unmarshal(b, &m)
	return m, e
}
func (h *Hub) saveSessions(m map[string]sessionRecord) error {
	b, e := json.Marshal(m)
	if e != nil {
		return e
	}
	p := filepath.Join(h.cfg.StateDir, "sessions.json")
	f, e := os.CreateTemp(h.cfg.StateDir, "sessions-*")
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
		e = os.Rename(f.Name(), p)
	}
	return e
}
func sameOrigin(origin, host string) bool {
	u, e := url.Parse(origin)
	return e == nil && u.Host == host && (u.Scheme == "http" || u.Scheme == "https")
}
func (h *Hub) session(r *http.Request) (string, string, bool) {
	c, e := r.Cookie("vpsguard_session")
	if e != nil {
		return "", "", false
	}
	sum := sha256.Sum256([]byte(c.Value))
	h.sessionMu.Lock()
	defer h.sessionMu.Unlock()
	m, e := h.sessions()
	if e != nil {
		return "", "", false
	}
	v, ok := m[hex.EncodeToString(sum[:])]
	return v.Username, v.Method, ok && v.Expires.After(time.Now())
}
func (h *Hub) sessionEndpoint(w http.ResponseWriter, r *http.Request) {
	user, method, ok := h.session(r)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"authenticated": ok, "username": func() string {
		if ok {
			return user
		}
		return ""
	}(), "auth_method": func() string {
		if ok {
			return method
		}
		return ""
	}(), "password_login_enabled": len(h.cfg.Hub.UIUsers) > 0, "version": model.Version})
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Token    string `json:"token"`
	Remember bool   `json:"remember"`
}

func (h *Hub) login(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" && !sameOrigin(origin, r.Host) {
		http.Error(w, "origin mismatch", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var v loginRequest
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	ip := clientIP(r, h.cfg.Hub.TrustProxy)
	auditActor := v.Username
	if v.Token != "" {
		auditActor = "read_token"
	}
	trackUser := ""
	if v.Token == "" && h.hasConfiguredUser(v.Username) {
		trackUser = v.Username
	}
	if retry := h.locked(ip, trackUser, time.Now()); retry > 0 {
		h.loginLocked(w, r, auditActor, retry)
		return
	}
	var user, method string
	valid := false
	if v.Token != "" {
		sum := sha256.Sum256([]byte("Bearer " + v.Token))
		want := sha256.Sum256([]byte("Bearer " + h.cfg.Hub.ReadToken))
		valid = subtle.ConstantTimeCompare(sum[:], want[:]) == 1
		method = "token"
	} else {
		found := false
		for _, u := range h.cfg.Hub.UIUsers {
			if u.Username == v.Username {
				found = true
				user = u.Username
				parts := strings.Split(u.PasswordHash, "$")
				if len(parts) == 4 && parts[0] == "pbkdf2-sha256" {
					salt, errSalt := hex.DecodeString(parts[2])
					want, errWant := hex.DecodeString(parts[3])
					iter, errIter := strconv.Atoi(parts[1])
					if errSalt == nil && errWant == nil && errIter == nil && iter >= 100000 && iter <= 2000000 && len(salt) >= 16 && len(want) == 32 {
						got, errKey := pbkdf2.Key(sha256.New, v.Password, salt, iter, 32)
						valid = errKey == nil && subtle.ConstantTimeCompare(got, want) == 1
					}
				}
			}
		}
		if !found {
			salt := make([]byte, 16)
			_, _ = rand.Read(salt)
			_, _ = pbkdf2.Key(sha256.New, v.Password, salt, 600000, 32)
		}
		method = "password"
	}
	if !valid {
		retry := h.loginFailure(ip, trackUser, time.Now())
		h.appendAudit("normal", "LOGIN_FAIL", auditActor, ip, "failure", "authentication failed")
		if retry > 0 {
			h.loginLocked(w, r, auditActor, retry)
			return
		}
		http.Error(w, "unauthorized", 401)
		return
	}
	h.clearFailures(ip, trackUser)
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		http.Error(w, "internal error", 500)
		return
	}
	id := hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(id))
	h.sessionMu.Lock()
	lock, lockErr := store.Lock(h.cfg.StateDir, "sessions")
	if lockErr != nil {
		h.sessionMu.Unlock()
		http.Error(w, "internal error", 500)
		return
	}
	m, e := h.sessions()
	if e != nil {
		lock.Close()
		h.sessionMu.Unlock()
		http.Error(w, "internal error", 500)
		return
	}
	for k, s := range m {
		if !s.Expires.After(time.Now()) {
			delete(m, k)
		}
	}
	ttl := h.cfg.Hub.SessionTTL
	if ttl == "" {
		ttl = "168h"
	}
	dur, _ := time.ParseDuration(ttl)
	m[hex.EncodeToString(sum[:])] = sessionRecord{user, method, time.Now().Add(dur)}
	for len(m) > 128 {
		oldest := ""
		var expires time.Time
		for key, record := range m {
			if oldest == "" || record.Expires.Before(expires) {
				oldest, expires = key, record.Expires
			}
		}
		delete(m, oldest)
	}
	if h.saveSessions(m) != nil {
		lock.Close()
		h.sessionMu.Unlock()
		http.Error(w, "internal error", 500)
		return
	}
	lock.Close()
	h.sessionMu.Unlock()
	h.appendAudit("normal", "LOGIN_SUCCESS", auditActor, ip, "success", "authentication succeeded")
	secure := r.TLS != nil || h.cfg.Hub.TrustProxy && r.Header.Get("X-Forwarded-Proto") == "https"
	c := &http.Cookie{Name: "vpsguard_session", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: secure}
	if v.Remember {
		c.MaxAge = int(dur.Seconds())
	}
	http.SetCookie(w, c)
	w.WriteHeader(200)
}
func (h *Hub) logout(w http.ResponseWriter, r *http.Request) {
	if !actionAllowed(w, r) {
		return
	}
	actor := "unknown"
	if c, e := r.Cookie("vpsguard_session"); e == nil {
		sum := sha256.Sum256([]byte(c.Value))
		key := hex.EncodeToString(sum[:])
		h.sessionMu.Lock()
		lock, lockErr := store.Lock(h.cfg.StateDir, "sessions")
		if lockErr != nil {
			h.sessionMu.Unlock()
			http.Error(w, "internal error", 500)
			return
		}
		m, err := h.sessions()
		if err != nil {
			lock.Close()
			h.sessionMu.Unlock()
			http.Error(w, "internal error", 500)
			return
		}
		if rec, ok := m[key]; ok {
			if rec.Username != "" {
				actor = rec.Username
			} else if rec.Method == "token" {
				actor = "read_token"
			}
			delete(m, key)
			if saveErr := h.saveSessions(m); saveErr != nil {
				lock.Close()
				h.sessionMu.Unlock()
				http.Error(w, "internal error", 500)
				return
			}
		}
		lock.Close()
		h.sessionMu.Unlock()
	}
	h.appendAudit("normal", "LOGOUT", actor, clientIP(r, h.cfg.Hub.TrustProxy), "success", "")
	http.SetCookie(w, &http.Cookie{Name: "vpsguard_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(204)
}
func clientIP(r *http.Request, trust bool) string {
	host, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		host = r.RemoteAddr
	}
	if parsed, err := netip.ParseAddr(host); err == nil {
		host = parsed.Unmap().String()
	}
	remote, err := netip.ParseAddr(host)
	if trust && err == nil && (remote.IsLoopback() || remote.IsPrivate()) {
		var candidate string
		if raw := strings.TrimSpace(r.Header.Get("X-Real-IP")); raw != "" {
			if ip, e := netip.ParseAddr(raw); e == nil && ip.Zone() == "" && !ip.IsLoopback() && !ip.IsPrivate() {
				candidate = ip.String()
			}
		}
		if candidate == "" {
			xff := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
			for i := len(xff) - 1; i >= 0; i-- {
				ip, e := netip.ParseAddr(strings.TrimSpace(xff[i]))
				if e == nil && ip.Zone() == "" && !ip.IsLoopback() && !ip.IsPrivate() {
					candidate = ip.String()
					break
				}
			}
		}
		if candidate != "" {
			host = candidate
		}
	}
	return sanitizeAudit(host, 64)
}
func (h *Hub) hasConfiguredUser(username string) bool {
	if username == "" {
		return false
	}
	for _, u := range h.cfg.Hub.UIUsers {
		if u.Username == username {
			return true
		}
	}
	return false
}
func (h *Hub) locked(ip, user string, now time.Time) int {
	h.authMu.Lock()
	defer h.authMu.Unlock()
	retry := 0
	if entry := h.ipRate[ip]; entry != nil && entry.lockedUntil.After(now) {
		retry = int(entry.lockedUntil.Sub(now).Seconds()) + 1
	}
	if user != "" {
		if entry := h.userRate[user]; entry != nil && entry.lockedUntil.After(now) {
			if r := int(entry.lockedUntil.Sub(now).Seconds()) + 1; r > retry {
				retry = r
			}
		}
	}
	return retry
}
func recordRateFailure(m map[string]*rateEntry, key string, now time.Time, maxKeys int) int {
	entry := m[key]
	if entry == nil {
		if maxKeys > 0 && len(m) >= maxKeys {
			var oldestUnlocked string
			var atUnlocked time.Time
			for k, v := range m {
				if !v.lockedUntil.After(now) && (oldestUnlocked == "" || v.lastSeen.Before(atUnlocked)) {
					oldestUnlocked, atUnlocked = k, v.lastSeen
				}
			}
			if oldestUnlocked == "" {
				// All slots hold active lockouts: fail closed rather than evicting an active lock.
				return int((15 * time.Minute).Seconds())
			}
			delete(m, oldestUnlocked)
		}
		entry = &rateEntry{}
		m[key] = entry
	}
	entry.lastSeen = now
	entry.failures = append(entry.failures, now)
	filtered := entry.failures[:0]
	for _, t := range entry.failures {
		if now.Sub(t) < 5*time.Minute {
			filtered = append(filtered, t)
		}
	}
	entry.failures = filtered
	if len(filtered) >= 5 && !entry.lockedUntil.After(now) {
		entry.lockedUntil = now.Add(15 * time.Minute)
	}
	if entry.lockedUntil.After(now) {
		return int(entry.lockedUntil.Sub(now).Seconds()) + 1
	}
	return 0
}
func (h *Hub) loginFailure(ip, user string, now time.Time) int {
	h.authMu.Lock()
	defer h.authMu.Unlock()
	retry := recordRateFailure(h.ipRate, ip, now, 1024)
	if user != "" {
		if r := recordRateFailure(h.userRate, user, now, 0); r > retry {
			retry = r
		}
	}
	return retry
}
func (h *Hub) clearFailures(ip, user string) {
	h.authMu.Lock()
	delete(h.ipRate, ip)
	if user != "" {
		delete(h.userRate, user)
	}
	h.authMu.Unlock()
}
func (h *Hub) loginLocked(w http.ResponseWriter, r *http.Request, actor string, retry int) {
	if actor == "" {
		actor = "unknown"
	}
	h.appendAudit("security", "LOGIN_LOCKED", actor, clientIP(r, h.cfg.Hub.TrustProxy), "locked", "login rate limit")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	w.WriteHeader(429)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "too many login attempts; try again later"})
}
