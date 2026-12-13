package hub

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
	"vpsguard/internal/notify"
	"vpsguard/internal/store"
)

const (
	maxNotifyChannels = 32
	notifyCooldown    = 5 * time.Minute
	notifyTestGap     = 10 * time.Second
)

type channelRuntime struct {
	lastSent   time.Time
	lastStatus string
	lastError  string
	sentTimes  []time.Time
	// swarmSentTimes is a separate budget for synthesized SCAN_SWARM digests so an
	// aggregate can never spend a slot that a raw P0 notification needs.
	swarmSentTimes []time.Time
	lastTest       time.Time
}

type channelView struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Enabled       bool              `json:"enabled"`
	Type          string            `json:"type"`
	Format        string            `json:"format"`
	URLMasked     string            `json:"url_masked,omitempty"`
	URLSet        bool              `json:"url_set"`
	SecretSet     bool              `json:"secret_set"`
	TokenSet      bool              `json:"token_set"`
	ChatID        string            `json:"chat_id,omitempty"`
	HeadersMasked map[string]string `json:"headers_masked,omitempty"`
	Body          string            `json:"body,omitempty"`
	BodySet       bool              `json:"body_set"`
	Severities    []string          `json:"severities"`
	MaxPerHour    int               `json:"max_per_hour"`
	LastSentAt    *time.Time        `json:"last_sent_at"`
	LastStatus    string            `json:"last_status"`
	LastError     string            `json:"last_error,omitempty"`
	SentThisHour  int               `json:"sent_this_hour"`
	// SwarmSentThisHour reports the separate aggregate budget, so the channel's
	// total can reach up to 2x max_per_hour by design.
	SwarmSentThisHour int `json:"swarm_sent_this_hour,omitempty"`

	DedupByNodeIP            bool `json:"dedup_by_node_ip"`
	CooldownSeconds          int  `json:"cooldown_seconds"`
	CooldownEffectiveSeconds int  `json:"cooldown_effective_seconds"` // Non-P0 window; P0 uses the top-level default.
}

type channelPayload struct {
	Name        string            `json:"name"`
	Enabled     *bool             `json:"enabled"`
	Type        string            `json:"type"`
	Format      string            `json:"format"`
	URL         string            `json:"url"`
	Secret      string            `json:"secret"`
	ClearSecret bool              `json:"clear_secret"`
	Token       string            `json:"token"`
	ChatID      string            `json:"chat_id"`
	Headers     map[string]string `json:"headers"`
	Body        string            `json:"body"`
	Severities  []string          `json:"severities"`
	MaxPerHour  *int              `json:"max_per_hour"`

	DedupByNodeIP   *bool `json:"dedup_by_node_ip"` // Omission on PUT preserves the stored value.
	CooldownSeconds *int  `json:"cooldown_seconds"`
}

func (h *Hub) loadNotifications() error {
	h.channelState = make(map[string]*channelRuntime)
	h.notifyCooldown = make(map[string]time.Time)
	h.doorbellCooldown = make(map[string]time.Time)
	p := filepath.Join(h.cfg.StateDir, "notifications.json")
	b, err := os.ReadFile(p)
	if err == nil {
		var list []config.Channel
		decoder := json.NewDecoder(bytes.NewReader(b))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&list); err != nil {
			return fmt.Errorf("invalid stored notifications: %w", err)
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			return errors.New("stored notifications must contain only one JSON array")
		}
		if len(list) > maxNotifyChannels {
			return errors.New("too many stored notification channels")
		}
		seen := map[string]bool{}
		for i := range list {
			if list[i].ID == "" || seen[list[i].ID] {
				return errors.New("invalid or duplicate notification channel id")
			}
			if err := list[i].Validate(); err != nil {
				return fmt.Errorf("invalid stored notification channel: %w", err)
			}
			seen[list[i].ID] = true
		}
		h.channels = list
		h.notifySource = "dynamic"
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	list := make([]config.Channel, 0, len(h.cfg.Notifications))
	for i, ch := range h.cfg.Notifications {
		if ch.ID == "" {
			ch.ID = fmt.Sprintf("cfg-%d", i+1)
		}
		if ch.Name == "" {
			ch.Name = ch.Type
		}
		if ch.Enabled == nil {
			en := true
			ch.Enabled = &en
		}
		if len(ch.Severities) == 0 {
			ch.Severities = config.DefaultSeverities(ch.Type)
		}
		if ch.MaxPerHour == 0 {
			ch.MaxPerHour = config.DefaultMaxPerHour(ch.Type)
		}
		list = append(list, ch)
	}
	h.channels = list
	h.notifySource = "config"
	return nil
}

func (h *Hub) saveNotificationsLocked(list []config.Channel) error {
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	lock, err := store.Lock(h.cfg.StateDir, "notifications")
	if err != nil {
		return err
	}
	defer lock.Close()
	f, err := os.CreateTemp(h.cfg.StateDir, "notifications-*")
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
		err = os.Rename(tmpPath, filepath.Join(h.cfg.StateDir, "notifications.json"))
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

func maskTail(v string) string {
	if v == "" {
		return ""
	}
	if len(v) <= 6 {
		return "****"
	}
	return "****" + v[len(v)-4:]
}

func maskURL(raw string) string {
	if raw == "" {
		return ""
	}
	sample := strings.NewReplacer("{{message}}", "__MSG__", "{{node}}", "__NODE__", "{{severity}}", "__SEV__", "{{rule}}", "__RULE__").Replace(raw)
	u, err := url.Parse(sample)
	if err != nil {
		return "****"
	}
	u.User = nil
	segs := strings.Split(u.Path, "/")
	for i, s := range segs {
		if len(s) >= 16 && !strings.Contains(s, "__") {
			segs[i] = maskTail(s)
		}
	}
	u.Path = strings.Join(segs, "/")
	if u.RawQuery != "" {
		q := u.Query()
		for k, vals := range q {
			for i, v := range vals {
				if strings.Contains(v, "__") {
					vals[i] = strings.NewReplacer("__MSG__", "{{message}}", "__NODE__", "{{node}}", "__SEV__", "{{severity}}", "__RULE__", "{{rule}}").Replace(v)
				} else {
					vals[i] = maskTail(v)
				}
			}
			q[k] = vals
		}
		u.RawQuery = q.Encode()
	}
	return strings.NewReplacer("__MSG__", "{{message}}", "__NODE__", "{{node}}", "__SEV__", "{{severity}}", "__RULE__", "{{rule}}", "%2A", "*").Replace(u.String())
}

func maskHeaders(hdrs map[string]string) map[string]string {
	if len(hdrs) == 0 {
		return nil
	}
	out := make(map[string]string, len(hdrs))
	for k, v := range hdrs {
		out[k] = maskTail(v)
	}
	return out
}

func newChannelID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "ch-" + hex.EncodeToString(b), nil
}

func (h *Hub) channelViewsLocked(now time.Time) []channelView {
	out := make([]channelView, 0, len(h.channels))
	for _, ch := range h.channels {
		sevs := ch.Severities
		if len(sevs) == 0 {
			sevs = config.DefaultSeverities(ch.Type)
		}
		maxH := ch.MaxPerHour
		if maxH == 0 {
			maxH = config.DefaultMaxPerHour(ch.Type)
		}
		v := channelView{
			ID:            ch.ID,
			Name:          ch.Name,
			Enabled:       ch.IsEnabled(),
			Type:          ch.Type,
			Format:        ch.Format,
			URLMasked:     maskURL(ch.URL),
			URLSet:        ch.URL != "",
			SecretSet:     ch.Secret != "",
			TokenSet:      ch.Token != "",
			ChatID:        ch.ChatID,
			HeadersMasked: maskHeaders(ch.Headers),
			Body:          ch.Body,
			BodySet:       ch.Body != "",
			Severities:    slices.Clone(sevs),
			MaxPerHour:    maxH,

			DedupByNodeIP:            ch.DedupByNodeIP,
			CooldownSeconds:          ch.CooldownSeconds,
			CooldownEffectiveSeconds: int(channelCooldown(ch).Seconds()),
		}
		if st := h.channelState[ch.ID]; st != nil {
			if !st.lastSent.IsZero() {
				ts := st.lastSent
				v.LastSentAt = &ts
			}
			v.LastStatus = st.lastStatus
			v.LastError = st.lastError
			count := 0
			for _, t := range st.sentTimes {
				if now.Sub(t) < time.Hour {
					count++
				}
			}
			v.SentThisHour = count
			swarmCount := 0
			for _, t := range st.swarmSentTimes {
				if now.Sub(t) < time.Hour {
					swarmCount++
				}
			}
			v.SwarmSentThisHour = swarmCount
		}
		out = append(out, v)
	}
	return out
}

func (h *Hub) passwordAdminWrite(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !actionAllowed(w, r) {
			return
		}
		if len(h.cfg.Hub.UIUsers) == 0 || len(r.Header.Values("Authorization")) > 0 {
			http.Error(w, "admin password session required", http.StatusForbidden)
			return
		}
		_, method, ok := h.session(r)
		if !ok {
			unauthorized(w)
			return
		}
		if method != "password" {
			http.Error(w, "admin password session required", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (h *Hub) adminWrite(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !actionAllowed(w, r) {
			return
		}
		if len(h.cfg.Hub.UIUsers) > 0 {
			if len(r.Header.Values("Authorization")) > 0 {
				http.Error(w, "admin password session required", http.StatusForbidden)
				return
			}
			_, method, ok := h.session(r)
			if !ok {
				unauthorized(w)
				return
			}
			if method != "password" {
				http.Error(w, "admin password session required", http.StatusForbidden)
				return
			}
		} else {
			if vals := r.Header.Values("Authorization"); len(vals) > 0 {
				got, ok := authorizationDigest(r)
				want := h.readTokenDigest()
				if !ok || !constantEqualDigest(got, want) {
					unauthorized(w)
					return
				}
			} else if _, _, ok := h.session(r); !ok {
				unauthorized(w)
				return
			}
		}
		next(w, r)
	}
}

func (h *Hub) getNotifications(w http.ResponseWriter, r *http.Request) {
	h.notifyMu.Lock()
	views := h.channelViewsLocked(time.Now())
	src := h.notifySource
	h.notifyMu.Unlock()
	canEdit := false
	if len(r.Header.Values("Authorization")) > 0 {
		if len(h.cfg.Hub.UIUsers) == 0 {
			got, ok := authorizationDigest(r)
			canEdit = ok && constantEqualDigest(got, h.readTokenDigest())
		}
	} else {
		_, method, ok := h.session(r)
		canEdit = ok && (len(h.cfg.Hub.UIUsers) == 0 || method == "password")
	}
	if !canEdit {
		for i := range views {
			if views[i].Type == "sms" {
				views[i].Body = ""
			}
		}
	}
	prefixes := make([]string, 0, len(h.cfg.Hub.AllowLocalNotifyURLs))
	for _, raw := range h.cfg.Hub.AllowLocalNotifyURLs {
		prefixes = append(prefixes, maskURL(raw))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"channels":             views,
		"source":               src,
		"allow_local_prefixes": prefixes,
		"cooldown_seconds":     int(notifyCooldown.Seconds()),
	})
}

func validateChannelPayload(req channelPayload) error {
	if req.ClearSecret && (strings.TrimSpace(req.Secret) != "" || (strings.TrimSpace(req.Type) == "sms" && strings.TrimSpace(req.Format) == "hmac-json")) {
		return errors.New("invalid secret clear request")
	}
	return nil
}

func buildChannel(req channelPayload, existing *config.Channel) config.Channel {
	var ch config.Channel
	sameKind := existing != nil && existing.Type == strings.TrimSpace(req.Type) && existing.Format == strings.TrimSpace(req.Format)
	if sameKind {
		ch = *existing
		if existing.Headers != nil {
			ch.Headers = make(map[string]string, len(existing.Headers))
			for k, v := range existing.Headers {
				ch.Headers[k] = v
			}
		}
	} else if existing != nil {
		ch.ID = existing.ID
		ch.Enabled = existing.Enabled
		ch.Severities = slices.Clone(existing.Severities)
		ch.MaxPerHour = existing.MaxPerHour
		ch.DedupByNodeIP = existing.DedupByNodeIP
		ch.CooldownSeconds = existing.CooldownSeconds
	}
	ch.Name = strings.TrimSpace(req.Name)
	ch.Type = strings.TrimSpace(req.Type)
	ch.Format = strings.TrimSpace(req.Format)
	if req.Enabled != nil {
		en := *req.Enabled
		ch.Enabled = &en
	} else if ch.Enabled == nil {
		en := true
		ch.Enabled = &en
	}
	if u := strings.TrimSpace(req.URL); u != "" {
		ch.URL = u
	}
	if req.ClearSecret {
		ch.Secret = ""
	} else if s := strings.TrimSpace(req.Secret); s != "" {
		ch.Secret = s
	}
	if tok := strings.TrimSpace(req.Token); tok != "" {
		ch.Token = tok
	}
	if ch.Type == "telegram" {
		ch.URL = ""
		ch.Format = ""
		ch.Secret = ""
		ch.Body = ""
		ch.Headers = nil
		if cid := strings.TrimSpace(req.ChatID); cid != "" {
			ch.ChatID = cid
		}
	} else if ch.Type == "feishu" && ch.Format == "app" {
		ch.URL = ""
		ch.Body = ""
		ch.Headers = nil
		if cid := strings.TrimSpace(req.ChatID); cid != "" {
			ch.ChatID = cid
		}
	} else {
		ch.Token = ""
		ch.ChatID = ""
		if ch.Type == "sms" {
			ch.Body = req.Body
		} else {
			ch.Body = ""
		}
		if req.Headers != nil {
			merged := make(map[string]string, len(req.Headers))
			for k, v := range req.Headers {
				k = strings.TrimSpace(k)
				if k == "" {
					continue
				}
				if (v == "" || (existing != nil && existing.Headers != nil && v == maskTail(existing.Headers[k]))) && existing != nil && existing.Headers[k] != "" {
					merged[k] = existing.Headers[k]
				} else {
					merged[k] = v
				}
			}
			ch.Headers = merged
		}
	}
	if len(req.Severities) > 0 {
		ch.Severities = slices.Clone(req.Severities)
	} else if existing == nil {
		ch.Severities = config.DefaultSeverities(ch.Type)
	}
	if req.MaxPerHour != nil {
		ch.MaxPerHour = *req.MaxPerHour
	} else if existing == nil || ch.MaxPerHour == 0 {
		ch.MaxPerHour = config.DefaultMaxPerHour(ch.Type)
	}
	// A type/format change clears only omitted options that no longer apply.
	// Explicit values still go through Channel.Validate.
	if req.DedupByNodeIP != nil {
		ch.DedupByNodeIP = *req.DedupByNodeIP
	} else if !ch.AllowsDoorbellDedup() {
		ch.DedupByNodeIP = false
	}
	if req.CooldownSeconds != nil {
		ch.CooldownSeconds = *req.CooldownSeconds
	} else if !ch.AllowsDoorbellDedup() {
		ch.CooldownSeconds = 0
	}
	if ch.Name == "" {
		ch.Name = ch.Type
	}
	return ch
}

func (h *Hub) validateChannelForHub(ch config.Channel) error {
	if err := ch.Validate(); err != nil {
		return err
	}
	if ch.MaxPerHour < 1 || ch.MaxPerHour > 1000 {
		return errors.New("max_per_hour must be 1..1000")
	}
	if len(ch.Severities) == 0 {
		return errors.New("at least one severity is required")
	}
	if ch.Type != "telegram" && !(ch.Type == "feishu" && ch.Format == "app") {
		if err := notify.ValidateTargetURL(ch.URL, h.cfg.Hub.AllowLocalNotifyURLs); err != nil {
			return err
		}
	}
	return nil
}

func (h *Hub) createNotification(w http.ResponseWriter, r *http.Request) {
	var req channelPayload
	if !decode(w, r, &req) {
		return
	}
	if err := validateChannelPayload(req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ch := buildChannel(req, nil)
	id, err := newChannelID()
	if err != nil {
		http.Error(w, "internal error", 500)
		return
	}
	ch.ID = id
	if err := h.validateChannelForHub(ch); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.notifyMu.Lock()
	if len(h.channels) >= maxNotifyChannels {
		h.notifyMu.Unlock()
		http.Error(w, "notification channel limit reached", http.StatusBadRequest)
		return
	}
	next := append(slices.Clone(h.channels), ch)
	if err := h.saveNotificationsLocked(next); err != nil {
		h.notifyMu.Unlock()
		http.Error(w, "cannot save notifications", http.StatusInternalServerError)
		return
	}
	h.channels = next
	h.notifySource = "dynamic"
	h.notifyMu.Unlock()
	h.appendAudit("security", "NOTIFY_CHANNEL_CREATED", retentionActor(h, r), clientIP(r, h.cfg.Hub.TrustProxy), "success", fmt.Sprintf("id=%s name=%s type=%s severities=%s dedup_by_node_ip=%t cooldown_seconds=%d", ch.ID, ch.Name, ch.Type, strings.Join(ch.Severities, ","), ch.DedupByNodeIP, ch.CooldownSeconds))
	h.getNotifications(w, r)
}

func (h *Hub) updateNotification(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !config.ValidNode(id) {
		http.Error(w, "invalid channel id", http.StatusBadRequest)
		return
	}
	var req channelPayload
	if !decode(w, r, &req) {
		return
	}
	if err := validateChannelPayload(req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.notifyMu.Lock()
	idx := -1
	for i := range h.channels {
		if h.channels[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		h.notifyMu.Unlock()
		http.Error(w, "notification channel not found", http.StatusNotFound)
		return
	}
	existing := h.channels[idx]
	updated := buildChannel(req, &existing)
	updated.ID = id
	if err := h.validateChannelForHub(updated); err != nil {
		h.notifyMu.Unlock()
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	next := slices.Clone(h.channels)
	next[idx] = updated
	if err := h.saveNotificationsLocked(next); err != nil {
		h.notifyMu.Unlock()
		http.Error(w, "cannot save notifications", http.StatusInternalServerError)
		return
	}
	h.channels = next
	h.notifySource = "dynamic"
	h.notifyMu.Unlock()
	h.appendAudit("security", "NOTIFY_CHANNEL_UPDATED", retentionActor(h, r), clientIP(r, h.cfg.Hub.TrustProxy), "success", fmt.Sprintf("id=%s name=%s type=%s enabled=%t severities=%s dedup_by_node_ip=%t cooldown_seconds=%d", updated.ID, updated.Name, updated.Type, updated.IsEnabled(), strings.Join(updated.Severities, ","), updated.DedupByNodeIP, updated.CooldownSeconds))
	h.getNotifications(w, r)
}

func (h *Hub) deleteNotification(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !config.ValidNode(id) {
		http.Error(w, "invalid channel id", http.StatusBadRequest)
		return
	}
	h.notifyMu.Lock()
	idx := -1
	var removed config.Channel
	for i := range h.channels {
		if h.channels[i].ID == id {
			idx = i
			removed = h.channels[i]
			break
		}
	}
	if idx < 0 {
		h.notifyMu.Unlock()
		http.Error(w, "notification channel not found", http.StatusNotFound)
		return
	}
	next := make([]config.Channel, 0, len(h.channels)-1)
	next = append(next, h.channels[:idx]...)
	next = append(next, h.channels[idx+1:]...)
	if err := h.saveNotificationsLocked(next); err != nil {
		h.notifyMu.Unlock()
		http.Error(w, "cannot save notifications", http.StatusInternalServerError)
		return
	}
	h.channels = next
	h.notifySource = "dynamic"
	delete(h.channelState, id)
	h.notifyMu.Unlock()
	h.appendAudit("security", "NOTIFY_CHANNEL_DELETED", retentionActor(h, r), clientIP(r, h.cfg.Hub.TrustProxy), "success", fmt.Sprintf("id=%s name=%s type=%s", removed.ID, removed.Name, removed.Type))
	h.getNotifications(w, r)
}

func (h *Hub) testNotification(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !config.ValidNode(id) {
		http.Error(w, "invalid channel id", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	h.notifyMu.Lock()
	var target *config.Channel
	for i := range h.channels {
		if h.channels[i].ID == id {
			c := h.channels[i]
			target = &c
			break
		}
	}
	if target == nil {
		h.notifyMu.Unlock()
		http.Error(w, "notification channel not found", http.StatusNotFound)
		return
	}
	st := h.channelState[id]
	if st == nil {
		st = &channelRuntime{}
		h.channelState[id] = st
	}
	if !st.lastTest.IsZero() && now.Sub(st.lastTest) < notifyTestGap {
		h.notifyMu.Unlock()
		http.Error(w, "test rate limit; wait 10s", http.StatusTooManyRequests)
		return
	}
	recent := st.sentTimes[:0]
	for _, t := range st.sentTimes {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	st.sentTimes = recent
	maxH := target.MaxPerHour
	if maxH <= 0 {
		maxH = config.DefaultMaxPerHour(target.Type)
	}
	if len(st.sentTimes) >= maxH {
		st.lastStatus = "rate_limited"
		st.lastError = fmt.Sprintf("hourly limit (%d/h) reached", maxH)
		h.notifyMu.Unlock()
		http.Error(w, "hourly channel limit reached", http.StatusTooManyRequests)
		return
	}
	st.lastTest = now
	st.sentTimes = append(st.sentTimes, now)
	h.notifyMu.Unlock()

	// Always allow testing even if channel is currently toggled off.
	en := true
	testCh := *target
	testCh.Enabled = &en
	testEvent := model.Event{
		At:       now,
		NodeID:   "hub",
		Rule:     "TEST_NOTIFY",
		Severity: model.P2,
		Message:  "VPSGuard Hub notification test (" + testCh.Name + ")",
	}
	sendCtx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	err := notify.SendChannelSafeWithDashboard(sendCtx, testCh, []model.Event{testEvent}, now, h.cfg.Hub.AllowLocalNotifyURLs, h.cfg.Hub.PublicURL)
	cancel()

	h.notifyMu.Lock()
	if st := h.channelState[id]; st != nil {
		st.lastSent = now
		if err != nil {
			st.lastStatus = "error"
			st.lastError = sanitizeAudit(err.Error(), 120)
		} else {
			st.lastStatus = "ok"
			st.lastError = ""
		}
	}
	h.notifyMu.Unlock()

	resStr := "success"
	detail := fmt.Sprintf("id=%s name=%s", testCh.ID, testCh.Name)
	if err != nil {
		resStr = "failure"
		detail = fmt.Sprintf("id=%s name=%s err=%s", testCh.ID, testCh.Name, sanitizeAudit(err.Error(), 120))
	}
	h.appendAudit("security", "NOTIFY_TEST", retentionActor(h, r), clientIP(r, h.cfg.Hub.TrustProxy), resStr, detail)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": sanitizeAudit(err.Error(), 120)})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func isFeishuChannelType(t string) bool {
	return t == "feishu" || t == "feishu_app"
}

func (h *Hub) enqueueNotify(events []model.Event) bool {
	return h.enqueueNotificationBatch(events, false)
}

func (h *Hub) enqueueNotificationBatch(events []model.Event, requireBothSwarmQueues bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.enqueueNotificationBatchLocked(events, requireBothSwarmQueues)
}

func (h *Hub) enqueueNotificationBatchLocked(events []model.Event, requireBothSwarmQueues bool) bool {
	if len(events) == 0 {
		return false
	}
	swarmOnly := isSwarmOnlyBatch(events) && h.swarmNotifyCh != nil && h.swarmFeishuNotifyCh != nil
	plainCh, feishuCh := h.notifyCh, h.feishuNotifyCh
	if swarmOnly {
		plainCh, feishuCh = h.swarmNotifyCh, h.swarmFeishuNotifyCh
	}
	if plainCh == nil && feishuCh == nil {
		return false
	}
	// All producers share this mutex; consumers can only free slots. Reserve
	// room in both queues before dispatch so failure leaves both untouched.
	if requireBothSwarmQueues && (!swarmOnly || len(plainCh) == cap(plainCh) || len(feishuCh) == cap(feishuCh)) {
		return false
	}
	cloned := make([]model.Event, len(events))
	for i, ev := range events {
		if node, ok := h.state.Nodes[ev.NodeID]; ok && node.Alias != "" && node.Alias != ev.NodeID {
			ev.NodeID = node.Alias + " (" + ev.NodeID + ")"
		}
		cloned[i] = ev
	}
	ok := true
	if plainCh != nil {
		select {
		case plainCh <- cloned:
		default:
			ok = false
			logError(errors.New("notification queue full; dropping event batch"))
		}
	}
	if feishuCh != nil {
		feishuCopy := append([]model.Event(nil), cloned...)
		select {
		case feishuCh <- feishuCopy:
		default:
			ok = false
			logError(errors.New("feishu notification queue full; dropping event batch"))
		}
	}
	return ok
}

func (h *Hub) notifyWorker(ctx context.Context, logFn func(error)) {
	for {
		select {
		case <-ctx.Done():
			return
		case batch := <-h.notifyCh:
			h.dispatchFilteredNotifications(ctx, batch, time.Now().UTC(), logFn, notifyNonFeishuOnly)
		case batch := <-h.swarmNotifyCh:
			h.dispatchFilteredNotifications(ctx, batch, time.Now().UTC(), logFn, notifyNonFeishuOnly)
		}
	}
}

func (h *Hub) feishuNotifyWorker(ctx context.Context, logFn func(error)) {
	for {
		select {
		case <-ctx.Done():
			return
		case batch := <-h.feishuNotifyCh:
			h.dispatchFilteredNotifications(ctx, batch, time.Now().UTC(), logFn, notifyFeishuOnly)
		case batch := <-h.swarmFeishuNotifyCh:
			h.dispatchFilteredNotifications(ctx, batch, time.Now().UTC(), logFn, notifyFeishuOnly)
		}
	}
}

type notifyChannelFilter int

const (
	notifyAllChannels notifyChannelFilter = iota
	notifyNonFeishuOnly
	notifyFeishuOnly
)

// isSwarmOnlyBatch reports whether every event in the batch is a synthesized
// aggregate, which is charged to the channel's separate swarm budget.
func isSwarmOnlyBatch(events []model.Event) bool {
	if len(events) == 0 {
		return false
	}
	for _, ev := range events {
		if ev.Rule != SwarmRule {
			return false
		}
	}
	return true
}

func (h *Hub) dispatchNotifications(ctx context.Context, events []model.Event, now time.Time, logFn func(error)) {
	h.dispatchFilteredNotifications(ctx, events, now, logFn, notifyAllChannels)
}

func (h *Hub) dispatchFilteredNotifications(ctx context.Context, events []model.Event, now time.Time, logFn func(error), filter notifyChannelFilter) {
	if len(events) == 0 {
		return
	}
	h.notifyMu.Lock()
	// Prune expired cooldown entries
	for k, t := range h.notifyCooldown {
		if now.Sub(t) >= notifyCooldown {
			delete(h.notifyCooldown, k)
		}
	}
	if filter != notifyFeishuOnly {
		h.evictDoorbellCooldownLocked(now)
	}
	type task struct {
		ch     config.Channel
		events []model.Event
	}
	var tasks []task
	for _, ch := range h.channels {
		if !ch.IsEnabled() {
			continue
		}
		if filter == notifyNonFeishuOnly && isFeishuChannelType(ch.Type) {
			continue
		}
		if filter == notifyFeishuOnly && !isFeishuChannelType(ch.Type) {
			continue
		}
		var matched []model.Event
		var folded map[string]bool
		for _, ev := range events {
			if !ch.AcceptsSeverity(string(ev.Severity)) {
				continue
			}
			table, key, window, fold := h.notificationCooldownLocked(ch, ev)
			if sentAt, ok := table[key]; ok && now.Sub(sentAt) < window {
				continue
			}
			// Fold eligible scans in the same delivery without changing legacy batches.
			if fold {
				if folded[key] {
					continue
				}
				if folded == nil {
					folded = make(map[string]bool)
				}
				folded[key] = true
			}
			matched = append(matched, ev)
		}
		if len(matched) == 0 {
			continue
		}
		st := h.channelState[ch.ID]
		if st == nil {
			st = &channelRuntime{}
			h.channelState[ch.ID] = st
		}
		bucket := &st.sentTimes
		if isSwarmOnlyBatch(matched) {
			bucket = &st.swarmSentTimes
		}
		recent := (*bucket)[:0]
		for _, t := range *bucket {
			if now.Sub(t) < time.Hour {
				recent = append(recent, t)
			}
		}
		*bucket = recent
		maxH := ch.MaxPerHour
		if maxH <= 0 {
			maxH = config.DefaultMaxPerHour(ch.Type)
		}
		if len(*bucket) >= maxH {
			st.lastStatus = "rate_limited"
			st.lastError = fmt.Sprintf("hourly limit (%d/h) reached", maxH)
			continue
		}
		// Reserve the hourly slot before releasing notifyMu so concurrent batches cannot exceed maxH.
		*bucket = append(*bucket, now)
		tasks = append(tasks, task{ch: ch, events: matched})
	}
	h.notifyMu.Unlock()

	// Dispatch non-Feishu channels (such as urgent SMS) first so GeoIP lookups never delay them;
	// resolve GeoIP lazily only when sending the first Feishu channel.
	orderedTasks := make([]task, 0, len(tasks))
	var feishuTasks []task
	for _, t := range tasks {
		if t.ch.Type == "feishu" || t.ch.Type == "feishu_app" {
			feishuTasks = append(feishuTasks, t)
		} else {
			orderedTasks = append(orderedTasks, t)
		}
	}
	orderedTasks = append(orderedTasks, feishuTasks...)

	var geoByIP map[string]string
	geoResolved := false

	var deliveredP0 []model.Event
	deliveredP0Seen := make(map[string]bool)
	for _, t := range orderedTasks {
		if ctx.Err() != nil {
			return
		}
		sendEvents := t.events
		if t.ch.Type == "feishu" || t.ch.Type == "feishu_app" {
			if !geoResolved {
				geoResolved = true
				var feishuIPs []string
				for _, ft := range feishuTasks {
					for _, ev := range ft.events {
						if ev.TargetIP != "" {
							feishuIPs = append(feishuIPs, ev.TargetIP)
						}
					}
				}
				if len(feishuIPs) > 0 {
					geoByIP = h.resolveIPGeoForNotify(ctx, feishuIPs)
				}
			}
			if len(geoByIP) > 0 {
				sendEvents = append([]model.Event(nil), t.events...)
				for i := range sendEvents {
					if geo := geoByIP[sendEvents[i].TargetIP]; geo != "" {
						sendEvents[i].TargetGeo = geo
					}
				}
			}
		}
		sendCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
		err := notify.SendChannelSafeWithDashboard(sendCtx, t.ch, sendEvents, now, h.cfg.Hub.AllowLocalNotifyURLs, h.cfg.Hub.PublicURL)
		cancel()
		h.notifyMu.Lock()
		st := h.channelState[t.ch.ID]
		if st == nil {
			st = &channelRuntime{}
			h.channelState[t.ch.ID] = st
		}
		st.lastSent = now
		if err != nil {
			st.lastStatus = "error"
			st.lastError = sanitizeAudit(err.Error(), 120)
			if logFn != nil && ctx.Err() == nil {
				logFn(fmt.Errorf("notify %s (%s): %w", t.ch.Name, t.ch.Type, err))
			}
		} else {
			st.lastStatus = "ok"
			st.lastError = ""
			for _, ev := range t.events {
				table, key, cw, _ := h.notificationCooldownLocked(t.ch, ev)
				if cw <= 0 {
					// Zero-window events (SCAN_SWARM) must not consume cooldown slots.
					continue
				}
				if len(table) >= maxNotifyCooldownEntries {
					_, exists := table[key]
					if !exists || ev.Severity == model.P0 || !channelUsesOwnCooldown(t.ch) {
						evictOldestCooldown(table)
					}
				}
				table[key] = now
				if ev.Severity == model.P0 && ev.ID != "" && !deliveredP0Seen[ev.ID] {
					deliveredP0Seen[ev.ID] = true
					deliveredP0 = append(deliveredP0, ev)
				}
			}
		}
		h.notifyMu.Unlock()
	}
	if len(deliveredP0) > 0 {
		h.autoResolveDeliveredBannedP0(deliveredP0, now)
	}
}
