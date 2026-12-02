package hub

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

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
	}(), "password_login_enabled": len(h.cfg.Hub.UIUsers) > 0, "version": "0.2.0"})
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Token    string `json:"token"`
	Remember bool   `json:"remember"`
}

func (h *Hub) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var v loginRequest
	if d.Decode(&v) != nil {
		http.Error(w, "invalid request", 400)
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
				parts := strings.Split(u.PasswordHash, "$")
				salt, _ := hex.DecodeString(parts[2])
				want, _ := hex.DecodeString(parts[3])
				iter, _ := strconv.Atoi(parts[1])
				got, _ := pbkdf2.Key(sha256.New, v.Password, salt, iter, 32)
				valid = subtle.ConstantTimeCompare(got, want) == 1
				user = u.Username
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
		http.Error(w, "unauthorized", 401)
		return
	}
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		http.Error(w, "internal error", 500)
		return
	}
	id := hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(id))
	m, e := h.sessions()
	if e != nil {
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
	if len(m) > 128 {
		http.Error(w, "too many sessions", 503)
		return
	}
	if h.saveSessions(m) != nil {
		http.Error(w, "internal error", 500)
		return
	}
	secure := r.TLS != nil || h.cfg.Hub.TrustProxy && r.Header.Get("X-Forwarded-Proto") == "https"
	c := &http.Cookie{Name: "vpsguard_session", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: secure}
	if v.Remember {
		c.MaxAge = int(dur.Seconds())
	}
	http.SetCookie(w, c)
	w.WriteHeader(200)
}
func (h *Hub) logout(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-VPSGuard-Action") != "1" {
		http.Error(w, "action required", 403)
		return
	}
	if o := r.Header.Get("Origin"); o != "" && !sameOrigin(o, r.Host) {
		http.Error(w, "origin mismatch", 403)
		return
	}
	if c, e := r.Cookie("vpsguard_session"); e == nil {
		sum := sha256.Sum256([]byte(c.Value))
		m, _ := h.sessions()
		delete(m, hex.EncodeToString(sum[:]))
		_ = h.saveSessions(m)
	}
	http.SetCookie(w, &http.Cookie{Name: "vpsguard_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(204)
}
