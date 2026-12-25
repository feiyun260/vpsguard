package hub

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
	"vpsguard/internal/store"
)

//go:embed ui/*
var assets embed.FS

const (
	maxBody                     = 1 << 20
	maxNodes                    = 64
	maxHistory                  = 512
	maxLoopbackP0SamplesPerNode = 32
)

type loopbackP0Sample struct {
	ID string    `json:"id"`
	At time.Time `json:"at"`
}

type Node struct {
	model.Heartbeat
	LastSeen    time.Time `json:"last_seen"`
	Online      bool      `json:"online"`
	GroupID     string    `json:"group_id,omitempty"`
	GroupSource string    `json:"group_source,omitempty"`
}

type data struct {
	Nodes          map[string]Node               `json:"nodes"`
	Events         []model.Event                 `json:"events"`
	Swarm          map[string]swarmBucket        `json:"swarm,omitempty"`
	BanFuses       map[string]model.Event        `json:"ban_fuses,omitempty"`
	OfflineSent    map[string]bool               `json:"offline_sent,omitempty"`
	OfflineEventID map[string]string             `json:"offline_event_id,omitempty"`
	LoopbackP0s    map[string][]loopbackP0Sample `json:"loopback_p0s,omitempty"`
}

type Overview struct {
	Nodes         []Node              `json:"nodes"`
	Events        []OverviewEvent     `json:"events"`
	Groups        []NodeGroup         `json:"groups"`
	AIReady       bool                `json:"ai_ready"`
	Commands      []model.NodeCommand `json:"commands"`
	Allowlist     []AllowlistEntry    `json:"allowlist"`
	RepeatSources []RepeatSource      `json:"repeat_sources,omitempty"`
	IPGeo         map[string]IPGeo    `json:"ip_geo,omitempty"`
}

type Hub struct {
	cfg               config.Config
	path              string
	startedAt         time.Time
	mu                sync.Mutex
	state             data
	authMu            sync.Mutex
	ipRate            map[string]*rateEntry
	userRate          map[string]*rateEntry
	sessionMu         sync.Mutex
	logMu             sync.Mutex
	overviewDedup     map[string]time.Time
	securityDedup     map[string]time.Time
	securityLoggedIDs map[string]bool
	policyMu          sync.RWMutex
	policy            config.RetentionPolicy
	lastCleanup       time.Time
	cleanupRemoved    int
	cleanupFreed      int64
	cleanupReset      chan struct{}
	notifyMu          sync.Mutex
	channels          []config.Channel
	notifySource      string
	channelState      map[string]*channelRuntime
	notifyCooldown    map[string]time.Time
	doorbellCooldown  map[string]time.Time // Non-P0 generic webhook cooldowns; guarded by notifyMu.
	notifyCh          chan []model.Event
	feishuNotifyCh    chan []model.Event
	// Synthesized aggregates get their own queues so a flood of digests can never
	// occupy the slot a raw P0 notification needs.
	swarmNotifyCh       chan []model.Event
	swarmFeishuNotifyCh chan []model.Event
	blockedP0WaveMu     sync.Mutex
	groupsMu            sync.Mutex
	groups              []NodeGroup
	nodeGroups          map[string]string
	alertMu             sync.Mutex
	alertStates         map[string]AlertResolution
	aiMu                sync.Mutex
	aiCfg               AIConfig
	aiTriages           map[string]AITriage
	aiCallTimes         []time.Time
	aiInFlight          map[string]bool
	aiLastTest          map[string]time.Time
	aiLastModels        time.Time
	aiCh                chan []model.Event
	cmdMu               sync.Mutex
	commands            []model.NodeCommand
	allowMu             sync.Mutex
	allowlist           []AllowlistEntry
	allowPrefixes       []netip.Prefix
	allowVer            string
	geoMu               sync.Mutex
	ipGeo               map[string]IPGeo
	ipGeoQueued         map[string]bool
	ipGeoCh             chan string
	ipGeoLookupFn       func(context.Context, string) (IPGeo, error)
	triageMu            sync.Mutex
	triagePolicy        TriagePolicy
	triageFromDisk      bool
	triageGen           uint64
	repeatMu            sync.Mutex
	repeatHits          map[string][]repeatHit
	nodeRecordsSem      chan struct{}
}

func Open(cfg config.Config) (*Hub, error) {
	if err := cfg.Hub.ValidateServer(); err != nil {
		return nil, err
	}
	h := &Hub{
		cfg: cfg, path: filepath.Join(cfg.StateDir, "hub.json"), cleanupReset: make(chan struct{}, 1),
		startedAt:           time.Now(),
		notifyCh:            make(chan []model.Event, 256),
		feishuNotifyCh:      make(chan []model.Event, 256),
		swarmNotifyCh:       make(chan []model.Event, 64),
		swarmFeishuNotifyCh: make(chan []model.Event, 64),
		aiCh:                make(chan []model.Event, 64),
		ipGeoCh:             make(chan string, 256),
		nodeRecordsSem:      make(chan struct{}, 4),
		state: data{
			Nodes:          make(map[string]Node),
			OfflineSent:    make(map[string]bool),
			OfflineEventID: make(map[string]string),
		},
	}
	if err := store.Read(h.path, &h.state); err != nil {
		return nil, err
	}
	if h.state.Nodes == nil || len(h.state.Nodes) > maxNodes || len(h.state.Events) > maxHistory || len(h.state.BanFuses) > maxNodes || len(h.state.LoopbackP0s) > maxNodes {
		return nil, errors.New("invalid stored hub state")
	}
	for _, samples := range h.state.LoopbackP0s {
		if len(samples) > maxLoopbackP0SamplesPerNode {
			return nil, errors.New("invalid stored hub state")
		}
	}
	if h.state.OfflineSent == nil {
		h.state.OfflineSent = make(map[string]bool)
	}
	if h.state.OfflineEventID == nil {
		h.state.OfflineEventID = make(map[string]string)
	}
	ensureEventIDs(h.state.Events)
	h.ipRate = make(map[string]*rateEntry)
	h.userRate = make(map[string]*rateEntry)
	h.overviewDedup = make(map[string]time.Time)
	h.securityDedup = make(map[string]time.Time)
	h.securityLoggedIDs = make(map[string]bool)
	h.loadSecurityLoggedIDs()
	h.policy = defaultRetention()
	if b, err := os.ReadFile(filepath.Join(cfg.StateDir, "retention.json")); err == nil {
		if json.Unmarshal(b, &h.policy) != nil || validatePolicy(h.policy) != nil {
			return nil, errors.New("invalid retention policy")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	} else if cfg.Hub.Retention != nil {
		h.policy = policyFromConfig(cfg.Hub.Retention)
	}
	if err := h.loadNotifications(); err != nil {
		return nil, err
	}
	if err := h.loadGroups(); err != nil {
		return nil, err
	}
	if err := h.loadAlertStates(); err != nil {
		return nil, err
	}
	if err := h.loadTriagePolicy(); err != nil {
		return nil, err
	}
	if err := h.loadAI(); err != nil {
		return nil, err
	}
	if err := h.loadCommands(); err != nil {
		return nil, err
	}
	if err := h.loadRepeatSources(); err != nil {
		return nil, err
	}
	if err := h.loadAllowlist(); err != nil {
		return nil, err
	}
	if err := h.loadIPGeo(); err != nil {
		return nil, err
	}
	h.autoArchiveOpenLoopbackBlockedP0(h.startedAt.UTC())
	return h, nil
}

func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	ui, err := fs.Sub(assets, "ui")
	if err != nil {
		panic(err)
	}
	files := http.FileServerFS(ui)
	mux.Handle("GET /{$}", files)
	mux.Handle("GET /app.js", files)
	mux.Handle("GET /style.css", files)
	mux.Handle("GET /favicon.svg", files)
	mux.Handle("GET /favicon.ico", files)
	mux.Handle("POST /api/v1/heartbeat", h.writeAuth(h.heartbeat))
	mux.Handle("POST /api/v1/events", h.writeAuth(h.events))
	mux.Handle("POST /api/v1/commands/ack", h.writeAuth(h.ackCommand))
	mux.HandleFunc("GET /api/v1/actions", h.protected(h.getNodeActions))
	mux.HandleFunc("GET /api/v1/nodes/{id}/records", h.protected(h.getNodeRecords))
	mux.HandleFunc("POST /api/v1/nodes/{id}/actions", h.adminWrite(h.createNodeAction))
	mux.HandleFunc("POST /api/v1/nodes/batch-actions", h.adminWrite(h.handleBatchActions))
	mux.HandleFunc("GET /api/v1/settings/allowlist", h.protected(h.getAllowlist))
	mux.HandleFunc("POST /api/v1/settings/allowlist", h.adminWrite(h.addAllowlistEntry))
	mux.HandleFunc("DELETE /api/v1/settings/allowlist/{id}", h.adminWrite(h.deleteAllowlistEntry))
	mux.HandleFunc("GET /api/v1/session", h.sessionEndpoint)
	mux.HandleFunc("GET /api/v1/audit", h.protected(h.audit))
	mux.HandleFunc("GET /api/v1/settings/retention", h.protected(h.getRetention))
	mux.HandleFunc("PUT /api/v1/settings/retention", h.adminWrite(h.putRetention))
	mux.HandleFunc("POST /api/v1/settings/retention/cleanup", h.adminWrite(h.manualCleanup))
	mux.HandleFunc("GET /api/v1/settings/triage", h.protected(h.getTriageSettings))
	mux.HandleFunc("PUT /api/v1/settings/triage", h.adminWrite(h.putTriageSettings))
	mux.HandleFunc("GET /api/v1/settings/notifications", h.protected(h.getNotifications))
	mux.HandleFunc("POST /api/v1/settings/notifications", h.adminWrite(h.createNotification))
	mux.HandleFunc("PUT /api/v1/settings/notifications/{id}", h.adminWrite(h.updateNotification))
	mux.HandleFunc("DELETE /api/v1/settings/notifications/{id}", h.adminWrite(h.deleteNotification))
	mux.HandleFunc("POST /api/v1/settings/notifications/{id}/test", h.adminWrite(h.testNotification))
	mux.HandleFunc("GET /api/v1/settings/groups", h.protected(h.getGroups))
	mux.HandleFunc("POST /api/v1/settings/groups", h.adminWrite(h.createGroup))
	mux.HandleFunc("PUT /api/v1/settings/groups/assign", h.adminWrite(h.assignNodesGroup))
	mux.HandleFunc("PUT /api/v1/settings/groups/{id}", h.adminWrite(h.updateGroup))
	mux.HandleFunc("DELETE /api/v1/settings/groups/{id}", h.adminWrite(h.deleteGroup))
	mux.HandleFunc("PUT /api/v1/alerts/status", h.adminWrite(h.updateAlertsStatus))
	mux.HandleFunc("POST /api/v1/alerts/analyze-batch", h.adminWrite(h.analyzeAlertsBatch))
	mux.HandleFunc("POST /api/v1/alerts/{id}/analyze", h.adminWrite(h.analyzeAlert))
	mux.HandleFunc("GET /api/v1/settings/ai", h.protected(h.getAISettings))
	mux.HandleFunc("PUT /api/v1/settings/ai", h.adminWrite(h.updateAISettings))
	mux.HandleFunc("POST /api/v1/settings/ai/models", h.adminWrite(h.listAIModels))
	mux.HandleFunc("POST /api/v1/settings/ai/providers", h.adminWrite(h.createAIProvider))
	mux.HandleFunc("PUT /api/v1/settings/ai/providers/{id}", h.adminWrite(h.updateAIProvider))
	mux.HandleFunc("DELETE /api/v1/settings/ai/providers/{id}", h.adminWrite(h.deleteAIProvider))
	mux.HandleFunc("POST /api/v1/settings/ai/providers/{id}/test", h.adminWrite(h.testAIProvider))
	mux.HandleFunc("POST /api/v1/login", h.login)
	mux.HandleFunc("POST /api/v1/logout", h.logout)
	mux.HandleFunc("GET /api/v1/overview", h.overviewAuth)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func auth(token string, next http.HandlerFunc) http.Handler {
	want := sha256.Sum256([]byte("Bearer " + token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := authorizationDigest(r)
		if !ok || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			unauthorized(w)
			return
		}
		next(w, r)
	})
}

func authorizationDigest(r *http.Request) ([sha256.Size]byte, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256([]byte(values[0])), true
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

func (h *Hub) writeAuth(next func(http.ResponseWriter, *http.Request, string)) http.Handler {
	if len(h.cfg.Hub.NodeTokens) == 0 {
		return auth(h.cfg.Hub.WriteToken, func(w http.ResponseWriter, r *http.Request) {
			next(w, r, "")
		})
	}
	tokens := make(map[string][sha256.Size]byte, len(h.cfg.Hub.NodeTokens))
	for id, token := range h.cfg.Hub.NodeTokens {
		tokens[id] = sha256.Sum256([]byte("Bearer " + token))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := authorizationDigest(r)
		if !ok {
			unauthorized(w)
			return
		}
		var nodeID string
		for id, want := range tokens {
			if subtle.ConstantTimeCompare(got[:], want[:]) == 1 {
				nodeID = id
			}
		}
		if nodeID == "" {
			unauthorized(w)
			return
		}
		next(w, r, nodeID)
	})
}

func decode(w http.ResponseWriter, r *http.Request, dest any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	err := decoder.Decode(dest)
	if err == nil {
		err = decoder.Decode(new(any))
		if err == io.EOF {
			return true
		}
	}
	var tooLarge *http.MaxBytesError
	if r.ContentLength > maxBody || errors.As(err, &tooLarge) {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
	} else {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
	}
	return false
}

func validIP(text string) bool {
	ip, err := netip.ParseAddr(text)
	return err == nil && ip.Zone() == ""
}

func validBan(b model.Ban) bool {
	return validIP(b.IP) && len(b.Reason) <= 512 && config.ValidNode(b.Rule) &&
		!b.CreatedAt.IsZero() && (b.Permanent && (b.ExpiresAt.IsZero() || b.ExpiresAt.After(b.CreatedAt)) || !b.Permanent && b.ExpiresAt.After(b.CreatedAt)) &&
		slices.Contains([]string{"ufw", "firewalld", "iptables", "noop"}, b.Backend)
}

func (h *Hub) heartbeat(w http.ResponseWriter, r *http.Request, nodeID string) {
	var hb model.Heartbeat
	if !decode(w, r, &hb) {
		return
	}
	if nodeID != "" && nodeID != hb.NodeID {
		http.Error(w, "token is not valid for this node", http.StatusForbidden)
		return
	}
	if !config.ValidNode(hb.NodeID) || len(hb.Alias) > 256 || (hb.Group != "" && !config.ValidGroupName(hb.Group)) || len(hb.Bans) > 512 {
		http.Error(w, "invalid heartbeat", http.StatusBadRequest)
		return
	}
	hb.Group = strings.TrimSpace(hb.Group)
	for _, ban := range hb.Bans {
		if !validBan(ban) || ban.DryRun {
			http.Error(w, "invalid active ban", http.StatusBadRequest)
			return
		}
	}
	now := time.Now().UTC()
	h.mu.Lock()
	old, exists := h.state.Nodes[hb.NodeID]
	if !exists && len(h.state.Nodes) >= maxNodes {
		h.mu.Unlock()
		http.Error(w, "node capacity reached", http.StatusInsufficientStorage)
		return
	}
	h.state.Nodes[hb.NodeID] = Node{Heartbeat: hb, LastSeen: now, Online: true}
	offline := h.state.OfflineSent[hb.NodeID]
	offlineEventID := h.state.OfflineEventID[hb.NodeID]
	delete(h.state.OfflineSent, hb.NodeID)
	delete(h.state.OfflineEventID, hb.NodeID)
	if err := store.Write(h.path, h.state); err != nil {
		if exists {
			h.state.Nodes[hb.NodeID] = old
		} else {
			delete(h.state.Nodes, hb.NodeID)
		}
		if offline {
			h.state.OfflineSent[hb.NodeID] = true
		}
		if offlineEventID != "" {
			h.state.OfflineEventID[hb.NodeID] = offlineEventID
		}
		h.mu.Unlock()
		http.Error(w, "cannot persist heartbeat", http.StatusInsufficientStorage)
		return
	}
	var recoveredOfflineIDs []string
	if offline && validEventID(offlineEventID) {
		recoveredOfflineIDs = []string{offlineEventID}
	}
	h.mu.Unlock()
	// Only auto-resolve the exact untouched NODE_OFFLINE IDs from this offline -> online transition
	// so neither manually reopened alerts nor a later offline wave can be closed by an earlier recovery.
	if len(recoveredOfflineIDs) > 0 {
		h.autoResolveNodeOffline(recoveredOfflineIDs, now)
	}

	w.Header().Set(model.BanFuseEvidenceHeader, "1")
	if hb.SupportsCommands {
		pending := h.pendingCommandsForNode(hb.NodeID, now)
		allowVer, allowCIDRs := h.allowlistSyncPayload()
		syncAllow := hb.AllowlistVersion != allowVer
		if len(pending) > 0 || syncAllow {
			w.Header().Set("Content-Type", "application/json")
			resp := model.HeartbeatResponse{Commands: pending}
			if syncAllow {
				resp.SyncAllowlist = true
				resp.AllowlistVersion = allowVer
				resp.Allowlist = allowCIDRs
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Hub) events(w http.ResponseWriter, r *http.Request, nodeID string) {
	w.Header().Set(model.BanFuseEvidenceHeader, "1")
	var batch model.EventBatch
	if !decode(w, r, &batch) {
		return
	}
	if nodeID != "" && nodeID != batch.NodeID {
		http.Error(w, "token is not valid for this node", http.StatusForbidden)
		return
	}
	if !config.ValidNode(batch.NodeID) || len(batch.Events) == 0 || len(batch.Events) > 128 {
		http.Error(w, "invalid event batch", http.StatusBadRequest)
		return
	}
	filtered := make([]model.Event, 0, len(batch.Events))
	for i := range batch.Events {
		event := &batch.Events[i]
		event.ID = ""
		if !config.ValidNode(event.Rule) || len(event.Message) > 2048 || event.At.IsZero() ||
			(event.TargetIP != "" && !validIP(event.TargetIP)) || (event.Ban != nil && !validBan(*event.Ban)) ||
			!validEventEvidence(event.Rule, event.Evidence) ||
			!slices.Contains([]model.Severity{model.P0, model.P1, model.P2}, event.Severity) {
			http.Error(w, "invalid event", http.StatusBadRequest)
			return
		}
		event.NodeID = batch.NodeID
		if event.Rule == SwarmRule {
			// SCAN_SWARM is synthesized by the hub from cross-source evidence; an agent
			// must not be able to mint it and bypass the aggregation threshold.
			http.Error(w, "reserved rule", http.StatusBadRequest)
			return
		}
		if event.Rule == "WEBSHELL_DROP" && event.Severity == model.P1 {
			// Legacy v0.1/v0.2 agents report ordinary non-dangerous script edits as P1;
			// normalize them to P2 so routine code deployments do not spam P0/P1 alerts.
			event.Severity = model.P2
		}
		if event.TargetIP != "" && h.isAllowlistedIP(event.TargetIP) {
			continue
		}
		filtered = append(filtered, *event)
	}
	if len(filtered) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	now := time.Now().UTC()
	allowBlockedBannedP0 := h.currentTriagePolicy().AutoSuppressBlockedBannedP0
	h.mu.Lock()
	oldFuses := h.state.BanFuses
	_, known := h.state.Nodes[batch.NodeID]
	fuse := oldFuses[batch.NodeID]
	if incoming := latestBanFuse(batch.NodeID, now, filtered); known && incoming.At.After(fuse.At) {
		h.state.BanFuses = maps.Clone(oldFuses)
		maps.DeleteFunc(h.state.BanFuses, func(_ string, ev model.Event) bool { return !activeBanFuse(ev, now) })
		delete(h.state.BanFuses, batch.NodeID)
		if activeBanFuse(incoming, now) && len(h.state.BanFuses) < maxNodes {
			if h.state.BanFuses == nil {
				h.state.BanFuses = make(map[string]model.Event)
			}
			h.state.BanFuses[batch.NodeID] = incoming
		}
	}
	old := h.state.Events
	oldLoopbackP0s := cloneLoopbackP0s(h.state.LoopbackP0s)
	h.appendEvents(filtered)
	persistedTail := h.state.Events[max(0, len(h.state.Events)-len(filtered)):]
	h.recordLoopbackP0Locked(persistedTail)
	if err := store.Write(h.path, h.state); err != nil {
		h.state.Events = old
		h.state.BanFuses = oldFuses
		h.state.LoopbackP0s = oldLoopbackP0s
		h.mu.Unlock()
		http.Error(w, "cannot persist events", http.StatusInsufficientStorage)
		return
	}
	persisted := append([]model.Event{}, persistedTail...)
	h.mu.Unlock()
	now = time.Now().UTC()
	for _, event := range persisted {
		if isSecurityEvent(event) {
			h.appendSecurityEvent(event)
		}
		h.recordRepeatSource(event, now, nodeID)
		if event.TargetIP != "" {
			h.enqueueIPGeo(event.TargetIP)
		}
	}
	archivedIDs, suppressNotifyIDs := h.autoDisposeEvents(persisted, now, allowBlockedBannedP0)
	var blockedP0s, fuseCandidates []model.Event
	for _, event := range persisted {
		if suppressNotifyIDs[event.ID] {
			if isP0SQLIOrRCE(event) && !isBlockedLoopbackP0(event) {
				blockedP0s = append(blockedP0s, event)
			}
		} else if allowBlockedBannedP0 && event.Evidence != nil && !event.Evidence.BanFuseSkippedAt.IsZero() {
			fuseCandidates = append(fuseCandidates, event)
		}
	}
	if len(blockedP0s) > 0 {
		if err := h.recordBlockedP0Wave(batch.NodeID, blockedP0s, nil); err != nil {
			logError(fmt.Errorf("blocked P0 wave: %w", err))
			for _, event := range blockedP0s {
				delete(suppressNotifyIDs, event.ID)
			}
		}
	}
	if len(fuseCandidates) > 0 {
		folded := h.foldFusedBlockedP0(batch.NodeID, fuseCandidates)
		if len(folded) > 0 && suppressNotifyIDs == nil {
			suppressNotifyIDs = make(map[string]bool, len(folded))
		}
		for _, ev := range folded {
			suppressNotifyIDs[ev.ID] = true
		}
	}
	notifyBatch := persisted
	if len(suppressNotifyIDs) > 0 {
		notifyBatch = make([]model.Event, 0, len(persisted))
		for _, event := range persisted {
			if !suppressNotifyIDs[event.ID] {
				notifyBatch = append(notifyBatch, event)
			}
		}
	}
	aiBatch := persisted
	if len(archivedIDs) > 0 {
		aiBatch = make([]model.Event, 0, len(persisted))
		for _, event := range persisted {
			if !archivedIDs[event.ID] {
				aiBatch = append(aiBatch, event)
			}
		}
	}
	if len(notifyBatch) > 0 {
		// Only events still eligible for individual notification feed the old path digest.
		swarmBatch := h.persistPathSwarm(notifyBatch)
		for _, event := range swarmBatch {
			h.appendSecurityEvent(event)
		}
		h.enqueueNotify(notifyBatch)
		if len(swarmBatch) > 0 {
			h.enqueueNotify(swarmBatch)
			aiBatch = append(slices.Clone(aiBatch), swarmBatch...)
		}
	}
	if len(aiBatch) > 0 {
		h.enqueueAutoAI(aiBatch)
	}
	w.WriteHeader(http.StatusNoContent)
}

// Persist path observations and any generated events together. The raw events
// are already durable, so a failed aggregate write must not stop notification.
func (h *Hub) persistPathSwarm(events []model.Event) []model.Event {
	return h.persistPathSwarmWithWrite(events, store.Write)
}

func (h *Hub) persistPathSwarmWithWrite(events []model.Event, write func(string, any) error) []model.Event {
	if !h.cfg.Hub.SwarmDetectEnabled() || !slices.ContainsFunc(events, func(ev model.Event) bool {
		return ev.Evidence != nil && isSQLIOrRCE(ev.Rule)
	}) {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	oldEvents, oldSwarm := h.state.Events, h.state.Swarm
	digests := h.detectSwarmLocked(events, time.Now().UTC())
	if len(digests) > 0 {
		// appendEvents assigns IDs in place. Keep the rollback history isolated.
		h.state.Events = slices.Clone(oldEvents)
		h.appendEvents(digests)
	}
	persisted := h.state.Events[len(h.state.Events)-len(digests):]
	if err := write(h.path, h.state); err != nil {
		logError(fmt.Errorf("persist path swarm: %w", err))
		// A directory sync error can arrive after rename. Keep the visible
		// generation and notify its digest so the saved marker cannot hide it.
		if len(persisted) > 0 {
			var disk data
			if err := store.Read(h.path, &disk); err == nil && len(disk.Events) > 0 &&
				disk.Events[len(disk.Events)-1].ID == persisted[len(persisted)-1].ID {
				return slices.Clone(persisted)
			}
		}
		h.state.Events, h.state.Swarm = oldEvents, oldSwarm
		return nil
	}
	return slices.Clone(persisted)
}

func (h *Hub) snapshot(now time.Time) Overview {
	h.mu.Lock()
	nodes := make([]Node, 0, len(h.state.Nodes))
	for _, node := range h.state.Nodes {
		node.Online = h.online(now, node)
		nodes = append(nodes, node)
	}
	events := append([]model.Event{}, h.state.Events...)
	h.mu.Unlock()

	h.groupsMu.Lock()
	groups := slices.Clone(h.groups)
	if groups == nil {
		groups = []NodeGroup{}
	}
	for i := range nodes {
		name, id, source := h.resolveNodeGroupLocked(nodes[i].NodeID, nodes[i].Group)
		nodes[i].Group = name
		nodes[i].GroupID = id
		nodes[i].GroupSource = source
	}
	h.groupsMu.Unlock()

	h.alertMu.Lock()
	ovEvents := make([]OverviewEvent, len(events))
	for i, ev := range events {
		oe := OverviewEvent{Event: ev, Status: AlertOpen}
		if st, ok := h.alertStates[ev.ID]; ok {
			oe.Status = st.Status
			oe.Resolution = st.Resolution
			oe.Note = st.Note
			oe.UpdatedBy = st.UpdatedBy
			if !st.UpdatedAt.IsZero() {
				ts := st.UpdatedAt
				oe.UpdatedAt = &ts
			}
		}
		ovEvents[i] = oe
	}
	h.alertMu.Unlock()

	h.aiMu.Lock()
	aiReady := h.aiReadyLocked()
	for i := range ovEvents {
		if tr, ok := h.aiTriages[ovEvents[i].ID]; ok {
			copyTr := tr
			ovEvents[i].AI = &copyTr
		}
	}
	h.aiMu.Unlock()

	slices.SortFunc(nodes, func(a, b Node) int { return compareNodeID(a.NodeID, b.NodeID) })
	slices.Reverse(ovEvents)
	cmds := h.recentCommandsSnapshot(now)
	var geoIPs []string
	for _, ev := range ovEvents {
		if ev.TargetIP != "" {
			geoIPs = append(geoIPs, ev.TargetIP)
		}
	}
	for _, n := range nodes {
		for _, b := range n.Bans {
			if b.IP != "" {
				geoIPs = append(geoIPs, b.IP)
			}
		}
	}
	for _, c := range cmds {
		if c.TargetIP != "" {
			geoIPs = append(geoIPs, c.TargetIP)
		}
	}
	allowlist := h.allowlistSnapshot()
	for _, a := range allowlist {
		if a.CIDR != "" && !strings.Contains(a.CIDR, "/") {
			geoIPs = append(geoIPs, a.CIDR)
		}
	}
	repeatSources := h.repeatSourcesSnapshot(now)
	for _, src := range repeatSources {
		if src.IP != "" {
			geoIPs = append(geoIPs, src.IP)
		}
	}
	ipGeo := h.ipGeoSnapshotFor(geoIPs)
	return Overview{Nodes: nodes, Events: ovEvents, Groups: groups, AIReady: aiReady, Commands: cmds, Allowlist: allowlist, RepeatSources: repeatSources, IPGeo: ipGeo}
}

func (h *Hub) protected(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if vals := r.Header.Values("Authorization"); len(vals) > 0 {
			got, ok := authorizationDigest(r)
			want := sha256.Sum256([]byte("Bearer " + h.cfg.Hub.ReadToken))
			if !ok || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
				unauthorized(w)
				return
			}
		} else if _, _, ok := h.session(r); !ok {
			unauthorized(w)
			return
		}
		next(w, r)
	}
}

func (h *Hub) overviewAuth(w http.ResponseWriter, r *http.Request) {
	if vals := r.Header.Values("Authorization"); len(vals) > 0 {
		got, ok := authorizationDigest(r)
		want := sha256.Sum256([]byte("Bearer " + h.cfg.Hub.ReadToken))
		if !ok || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			unauthorized(w)
			return
		}
	} else {
		user, method, ok := h.session(r)
		if !ok {
			unauthorized(w)
			return
		}
		actor := user
		if actor == "" && method == "token" {
			actor = "read_token"
		}
		h.appendAudit("normal", "OVERVIEW_VIEW", actor, clientIP(r, h.cfg.Hub.TrustProxy), "success", "")
	}
	h.overview(w, r)
}

func (h *Hub) overview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(h.snapshot(time.Now()))
}

func (h *Hub) online(now time.Time, node Node) bool {
	return now.Sub(node.LastSeen) < config.Duration(h.cfg.Hub.OfflineAfter)
}

func (h *Hub) appendEvents(events []model.Event) {
	h.state.Events = append(h.state.Events, events...)
	ensureEventIDs(h.state.Events)
	if len(h.state.Events) > maxHistory {
		h.state.Events = slices.Clone(h.state.Events[len(h.state.Events)-maxHistory:])
	}
}

func (h *Hub) offlineEvents(now time.Time) ([]model.Event, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	// Post-startup grace: a migration/restart briefly makes every node look
	// stale before agents re-heartbeat. Suppress NODE_OFFLINE during that window
	// so a short restart does not batch-fire false offline alerts; genuinely
	// offline nodes still fire after the grace expires.
	if grace := h.cfg.Hub.StartupGraceDuration(); grace > 0 && now.Sub(h.startedAt) < grace {
		return nil, nil
	}
	var events []model.Event
	for id, node := range h.state.Nodes {
		if !h.online(now, node) && !h.state.OfflineSent[id] {
			h.state.OfflineSent[id] = true
			events = append(events, model.Event{
				At: now, Rule: "NODE_OFFLINE", Severity: model.P1, NodeID: id,
				Message: "No heartbeat received within the configured interval",
			})
		}
	}
	if len(events) == 0 {
		return nil, nil
	}
	old := h.state.Events
	h.appendEvents(events)
	tailStart := len(h.state.Events) - len(events)
	if tailStart < 0 {
		tailStart = 0
	}
	for i := tailStart; i < len(h.state.Events); i++ {
		ev := h.state.Events[i]
		if ev.Rule == "NODE_OFFLINE" && validEventID(ev.ID) {
			h.state.OfflineEventID[ev.NodeID] = ev.ID
		}
	}
	if err := store.Write(h.path, h.state); err != nil {
		for _, event := range events {
			delete(h.state.OfflineSent, event.NodeID)
			delete(h.state.OfflineEventID, event.NodeID)
		}
		h.state.Events = old
		return nil, err
	}
	return events, nil
}

func (h *Hub) Run(ctx context.Context, logError func(error)) error {
	server := &http.Server{
		Addr: h.cfg.Hub.Listen, Handler: h.Handler(), ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	go h.notifyWorker(ctx, logError)
	go h.feishuNotifyWorker(ctx, logError)
	go h.aiWorker(ctx, logError)
	if h.cfg.Hub.IPGeoEnabled {
		go h.ipGeoWorker(ctx)
	}
	ticker := time.NewTicker(min(15*time.Second, config.Duration(h.cfg.Hub.OfflineAfter)))
	cleanupTicker := time.NewTicker(config.Duration(h.policy.CleanupInterval))
	defer ticker.Stop()
	defer cleanupTicker.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-h.cleanupReset:
			d := h.cleanupDuration()
			cleanupTicker.Stop()
			select {
			case <-cleanupTicker.C:
			default:
			}
			cleanupTicker.Reset(d)
		case <-cleanupTicker.C:
			if _, _, err := h.clean(time.Now()); err != nil {
				logError(fmt.Errorf("scheduled cleanup: %w", err))
			}
		case now := <-ticker.C:
			events, err := h.offlineEvents(now)
			if err != nil {
				logError(fmt.Errorf("persist offline alerts: %w", err))
			} else if len(events) > 0 {
				h.enqueueNotify(events)
			}
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := server.Shutdown(shutdown)
			cancel()
			if err != nil {
				_ = server.Close()
			}
			return err
		}
	}
}
