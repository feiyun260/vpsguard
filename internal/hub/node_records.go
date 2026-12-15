package hub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

const (
	defaultNodeRecordsLimit = 200
	maxNodeRecordsLimit     = 500
	maxJSONLLineBytes       = 1 << 20
	maxJSONLScanBytes       = 32 << 20
)

type NodeRecordEvent struct {
	OverviewEvent
	Archived bool `json:"archived,omitempty"`
}

type NodeRecordsSummary struct {
	TotalEvents   int `json:"total_events"`
	PendingEvents int `json:"pending_events"`
	HandledEvents int `json:"handled_events"`
	P0Total       int `json:"p0_total"`
	P0Pending     int `json:"p0_pending"`
	P1Total       int `json:"p1_total"`
	P1Pending     int `json:"p1_pending"`
	P2Total       int `json:"p2_total"`
	P2Pending     int `json:"p2_pending"`
	ActiveBans    int `json:"active_bans"`
	CommandCount  int `json:"command_count"`
	AuditCount    int `json:"audit_count"`
	HandledCount  int `json:"handled_count"`
}

type NodeRecordsTruncated struct {
	Events       bool `json:"events,omitempty"`
	Dispositions bool `json:"dispositions,omitempty"`
	Bans         bool `json:"bans,omitempty"`
	Commands     bool `json:"commands,omitempty"`
	Audits       bool `json:"audits,omitempty"`
}

type NodeRecordsResponse struct {
	Node         Node                  `json:"node"`
	Summary      NodeRecordsSummary    `json:"summary"`
	Events       []NodeRecordEvent     `json:"events"`
	Dispositions []NodeRecordEvent     `json:"dispositions"`
	Bans         []model.Ban           `json:"bans"`
	Commands     []model.NodeCommand   `json:"commands"`
	Audits       []auditEntry          `json:"audits"`
	IPGeo        map[string]IPGeo      `json:"ip_geo,omitempty"`
	Truncated    *NodeRecordsTruncated `json:"truncated,omitempty"`
	Warnings     []string              `json:"warnings,omitempty"`
}

var nodeScopedAuditActions = map[string]bool{
	"REMOTE_BAN_REQUESTED":   true,
	"REMOTE_UNBAN_REQUESTED": true,
	"REMOTE_ACTION_ACK":      true,
	"NODE_GROUP_ASSIGNED":    true,
	"ALERT_STATUS_UPDATED":   true,
	"AUTO_TRIAGE_P0_CLOSED":  true,
	"ALERT_AI_ANALYZED":      true,
	"ALERT_AI_AUTO_HANDLED":  true,
}

var errScanBudgetReached = errors.New("scan budget reached")

type countingLimitReader struct {
	r      io.Reader
	limit  int64
	read   int64
	hitCap bool
}

func (c *countingLimitReader) Read(p []byte) (int, error) {
	if c.read >= c.limit {
		var probe [1]byte
		n, err := c.r.Read(probe[:])
		if n > 0 {
			c.hitCap = true
			return 0, errScanBudgetReached
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	rem := c.limit - c.read
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := c.r.Read(p)
	c.read += int64(n)
	return n, err
}

// readJSONLLinesBounded scans up to maxJSONLScanBytes raw bytes from the newest
// tail of an append-only JSONL file (if file size exceeds maxJSONLScanBytes, it
// seeks to the tail window and skips the split first line so newest records are
// always returned), while skipping oversized single lines without failing.
func readJSONLLinesBounded(ctx context.Context, path string, onLine func([]byte)) (skippedOversized int, budgetHit bool, err error) {
	return readJSONLLinesBoundedMax(ctx, path, maxJSONLScanBytes, onLine)
}

func readJSONLLinesBoundedMax(ctx context.Context, path string, maxBytes int64, onLine func([]byte)) (skippedOversized int, budgetHit bool, err error) {
	f, openErr := os.Open(path)
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, openErr
	}
	defer f.Close()

	var tailClipped bool
	var src io.Reader = f
	if st, statErr := f.Stat(); statErr == nil && st.Size() > maxBytes {
		if _, seekErr := f.Seek(st.Size()-maxBytes, io.SeekStart); seekErr == nil {
			tailClipped = true
			// Skip the potentially split line at the seek boundary before reading complete tail lines.
			br := bufio.NewReaderSize(f, 16*1024)
			for {
				if ctx != nil && ctx.Err() != nil {
					return 0, true, ctx.Err()
				}
				_, skipErr := br.ReadSlice('\n')
				if errors.Is(skipErr, bufio.ErrBufferFull) {
					continue
				}
				if skipErr != nil {
					if errors.Is(skipErr, io.EOF) {
						return 0, true, nil
					}
					return 0, true, skipErr
				}
				break
			}
			src = br
		}
	}

	skipped, hitCap, err := readJSONLLinesReader(ctx, src, maxBytes, onLine)
	return skipped, tailClipped || hitCap, err
}

func readJSONLLinesReader(ctx context.Context, src io.Reader, maxBytes int64, onLine func([]byte)) (skippedOversized int, budgetHit bool, err error) {
	lr := &countingLimitReader{r: src, limit: maxBytes}
	r := bufio.NewReaderSize(lr, 16*1024)
	var buf []byte
	discarding := false

	for {
		if ctx != nil && ctx.Err() != nil {
			return skippedOversized, lr.hitCap, ctx.Err()
		}
		chunk, readErr := r.ReadSlice('\n')
		if errors.Is(readErr, errScanBudgetReached) {
			// Drop any unterminated trailing line truncated by the raw-byte budget.
			return skippedOversized, true, nil
		}
		isPartial := errors.Is(readErr, bufio.ErrBufferFull)
		if readErr != nil && !isPartial && !errors.Is(readErr, io.EOF) {
			// Drop any partial trailing line preceding an I/O read error.
			return skippedOversized, lr.hitCap, readErr
		}
		if len(chunk) > 0 && !discarding {
			if len(buf)+len(chunk) > maxJSONLLineBytes {
				discarding = true
				buf = buf[:0]
				skippedOversized++
			} else {
				buf = append(buf, chunk...)
			}
		}
		if !isPartial {
			if !discarding && len(buf) > 0 {
				line := bytes.TrimSuffix(bytes.TrimSuffix(buf, []byte("\n")), []byte("\r"))
				if len(line) > 0 {
					onLine(line)
				}
			}
			buf = buf[:0]
			discarding = false
		}
		if errors.Is(readErr, io.EOF) {
			return skippedOversized, lr.hitCap, nil
		}
	}
}

func (h *Hub) readNodeSecurityEvents(ctx context.Context, nodeID string) ([]model.Event, []string) {
	p := filepath.Join(h.cfg.StateDir, "security_events.jsonl")
	var rows []model.Event
	skipped, budgetHit, err := readJSONLLinesBounded(ctx, p, func(line []byte) {
		var ev model.Event
		if json.Unmarshal(line, &ev) == nil && ev.NodeID == nodeID {
			rows = append(rows, ev)
		}
	})
	var warnings []string
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		logError(err)
		warnings = append(warnings, "security_events_read_error")
	}
	if skipped > 0 {
		warnings = append(warnings, "security_events_oversized_lines_skipped")
	}
	if budgetHit {
		warnings = append(warnings, "security_events_scan_budget_reached")
	}
	return rows, warnings
}

func (h *Hub) readAuditMatching(ctx context.Context, level string, match func(auditEntry) bool) ([]auditEntry, []string) {
	p := h.auditPath(level)
	var rows []auditEntry
	skipped, budgetHit, err := readJSONLLinesBounded(ctx, p, func(line []byte) {
		var v auditEntry
		if json.Unmarshal(line, &v) == nil && match(v) {
			rows = append(rows, v)
		}
	})
	var warnings []string
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		logError(err)
		warnings = append(warnings, "audit_"+level+"_read_error")
	}
	if skipped > 0 {
		warnings = append(warnings, "audit_"+level+"_oversized_lines_skipped")
	}
	if budgetHit {
		warnings = append(warnings, "audit_"+level+"_scan_budget_reached")
	}
	return rows, warnings
}

func auditMatchesNode(e auditEntry, nodeID string, nodeEventIDs, nodeCmdIDs map[string]bool) bool {
	if !nodeScopedAuditActions[e.Action] {
		return false
	}
	if len(e.Nodes) > 0 {
		return slices.Contains(e.Nodes, nodeID)
	}
	if e.Actor == "node:"+nodeID {
		return true
	}
	if e.Detail == "" {
		return false
	}
	for _, tok := range strings.Fields(e.Detail) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		// Stop before free-text fields (note=/msg=) so user-authored text can never spoof node association.
		if k == "note" || k == "msg" {
			break
		}
		if v == "" {
			continue
		}
		switch k {
		case "node":
			if v == nodeID {
				return true
			}
		case "nodes":
			for _, item := range strings.Split(v, ",") {
				if item == nodeID {
					return true
				}
			}
		case "id":
			if nodeEventIDs[v] || nodeCmdIDs[v] {
				return true
			}
		case "ids":
			for _, item := range strings.Split(v, ",") {
				if nodeEventIDs[item] || nodeCmdIDs[item] {
					return true
				}
			}
		}
	}
	return false
}

func isPendingRecord(ev NodeRecordEvent) bool {
	if ev.Archived {
		return false
	}
	return ev.Status == AlertOpen || ev.Status == AlertInvestigating
}

func isHandledRecord(ev NodeRecordEvent) bool {
	return ev.Status == AlertResolved || ev.Status == AlertIgnored
}

func eventMatchesQuery(ev NodeRecordEvent, q string, ipGeo map[string]IPGeo) bool {
	if q == "" {
		return true
	}
	check := func(s string) bool {
		return s != "" && strings.Contains(strings.ToLower(s), q)
	}
	if check(ev.Rule) || check(ev.Message) || check(ev.TargetIP) || check(ev.Note) ||
		check(ev.UpdatedBy) || check(ev.Resolution) || check(string(ev.Status)) || check(ev.ID) {
		return true
	}
	// Match the full titles and descriptions in ui/app.js when node records are truncated.
	if ev.Rule == "HUB_ALLOWLIST_INVALID" &&
		(check("白名单同步异常") || check("Hub allowlist invalid") ||
			check("探针缺少可用的中控白名单，已暂停新增实际封禁。请检查探针与中控的连接和同步日志。同步成功后会恢复。") ||
			check("The probe has no usable Hub allowlist and has paused new live bans. Check the connection to the Hub and the sync logs. Live bans resume after a verified sync.")) {
		return true
	}
	if ev.Evidence != nil {
		if check(ev.Evidence.Path) || check(ev.Evidence.Method) || check(ev.Evidence.FileOwner) || check(ev.Evidence.GitCommit) {
			return true
		}
	}
	if ev.AI != nil && check(ev.AI.Summary) {
		return true
	}
	if ev.TargetIP != "" {
		if g, ok := ipGeo[ev.TargetIP]; ok {
			if check(g.Country) || check(g.CountryCode) || check(g.Region) || check(g.City) || check(g.ISP) || check(g.ASN) {
				return true
			}
		}
	}
	return false
}

func banMatchesQuery(b model.Ban, q string, ipGeo map[string]IPGeo) bool {
	if q == "" {
		return true
	}
	check := func(s string) bool {
		return s != "" && strings.Contains(strings.ToLower(s), q)
	}
	if check(b.IP) || check(b.Rule) || check(b.Reason) || check(b.Backend) {
		return true
	}
	if g, ok := ipGeo[b.IP]; ok {
		if check(g.Country) || check(g.CountryCode) || check(g.Region) || check(g.City) || check(g.ISP) || check(g.ASN) {
			return true
		}
	}
	return false
}

func commandMatchesQuery(c model.NodeCommand, q string, ipGeo map[string]IPGeo) bool {
	if q == "" {
		return true
	}
	check := func(s string) bool {
		return s != "" && strings.Contains(strings.ToLower(s), q)
	}
	if check(c.ID) || check(c.Action) || check(c.TargetIP) || check(c.Status) ||
		check(c.Reason) || check(c.Message) || check(c.RequestedBy) || check(c.TTL) {
		return true
	}
	if g, ok := ipGeo[c.TargetIP]; ok {
		if check(g.Country) || check(g.CountryCode) || check(g.Region) || check(g.City) || check(g.ISP) || check(g.ASN) {
			return true
		}
	}
	return false
}

func auditMatchesQuery(a auditEntry, q string) bool {
	if q == "" {
		return true
	}
	check := func(s string) bool {
		return s != "" && strings.Contains(strings.ToLower(s), q)
	}
	return check(a.Action) || check(a.Actor) || check(a.SourceIP) || check(a.Result) || check(a.Detail) || check(a.Level)
}

func (h *Hub) buildNodeRecords(ctx context.Context, nodeID, severity, status, query string, limit int, now time.Time) (NodeRecordsResponse, bool) {
	h.mu.Lock()
	node, exists := h.state.Nodes[nodeID]
	var rawBans []model.Ban
	var liveEvents []model.Event
	if exists {
		node.Online = h.online(now, node)
		rawBans = slices.Clone(node.Bans)
		node.Bans = nil // Returned cleanly in top-level capped Bans field without duplicating uncapped snapshot.
		for _, ev := range h.state.Events {
			if ev.NodeID == nodeID {
				liveEvents = append(liveEvents, ev)
			}
		}
	}
	h.mu.Unlock()
	if !exists {
		return NodeRecordsResponse{}, false
	}

	h.groupsMu.Lock()
	name, id, source := h.resolveNodeGroupLocked(node.NodeID, node.Group)
	node.Group = name
	node.GroupID = id
	node.GroupSource = source
	h.groupsMu.Unlock()

	// Strictly read-only: derive expired view state on local copies without mutating state or disk.
	h.cmdMu.Lock()
	cmds := make([]model.NodeCommand, 0)
	nodeCmdIDs := make(map[string]bool)
	for i := len(h.commands) - 1; i >= 0; i-- {
		if h.commands[i].NodeID != nodeID {
			continue
		}
		c := h.commands[i]
		if c.Status == "pending" && !c.ExpiresAt.IsZero() && now.After(c.ExpiresAt) {
			c.Status = "expired"
			c.Message = "node did not pick up command before expiry"
			c.UpdatedAt = now
		}
		cmds = append(cmds, c)
		if c.ID != "" {
			nodeCmdIDs[c.ID] = true
		}
	}
	h.cmdMu.Unlock()

	// POSIX atomic rename + append-only JSONL allows bounded read without holding logMu across disk I/O.
	var warnings []string
	secEvents, w1 := h.readNodeSecurityEvents(ctx, nodeID)
	warnings = append(warnings, w1...)

	h.alertMu.Lock()
	allEvents := make([]NodeRecordEvent, 0, len(liveEvents)+len(secEvents))
	seenIDs := make(map[string]bool, len(liveEvents)+len(secEvents))
	seenSigs := make(map[string]bool, len(liveEvents)+len(secEvents))
	nodeEventIDs := make(map[string]bool, len(liveEvents)+len(secEvents))

	for _, ev := range liveEvents {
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
		if ev.ID != "" {
			seenIDs[ev.ID] = true
			nodeEventIDs[ev.ID] = true
		}
		seenSigs[eventSignature(ev)] = true
		allEvents = append(allEvents, NodeRecordEvent{OverviewEvent: oe})
	}
	for _, ev := range secEvents {
		if ev.ID != "" {
			if seenIDs[ev.ID] {
				continue
			}
			seenIDs[ev.ID] = true
			nodeEventIDs[ev.ID] = true
		} else {
			sig := eventSignature(ev)
			if seenSigs[sig] {
				continue
			}
			seenSigs[sig] = true
		}
		oe := OverviewEvent{Event: ev}
		if ev.ID != "" {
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
		}
		allEvents = append(allEvents, NodeRecordEvent{OverviewEvent: oe, Archived: true})
	}
	h.alertMu.Unlock()

	h.aiMu.Lock()
	for i := range allEvents {
		if allEvents[i].ID == "" {
			continue
		}
		if tr, ok := h.aiTriages[allEvents[i].ID]; ok {
			copyTr := normalizeAITriageForEvent(allEvents[i].Event, tr)
			copyTr.Steps = slices.Clone(tr.Steps)
			allEvents[i].AI = &copyTr
		}
	}
	h.aiMu.Unlock()

	sort.Slice(allEvents, func(i, j int) bool {
		if !allEvents[i].At.Equal(allEvents[j].At) {
			return allEvents[i].At.After(allEvents[j].At)
		}
		return allEvents[i].ID > allEvents[j].ID
	})

	activeBans := make([]model.Ban, 0, len(rawBans))
	for _, b := range rawBans {
		if !b.DryRun && (b.Permanent || b.ExpiresAt.After(now)) {
			activeBans = append(activeBans, b)
		}
	}
	sort.Slice(activeBans, func(i, j int) bool {
		return activeBans[i].CreatedAt.After(activeBans[j].CreatedAt)
	})

	// Stream-filter audits while reading JSONL so non-matching fleet entries are discarded immediately.
	matchAudit := func(a auditEntry) bool {
		return auditMatchesNode(a, nodeID, nodeEventIDs, nodeCmdIDs)
	}
	secAudits, w2 := h.readAuditMatching(ctx, "security", matchAudit)
	warnings = append(warnings, w2...)
	normAudits, w3 := h.readAuditMatching(ctx, "normal", matchAudit)
	warnings = append(warnings, w3...)
	matchedAudits := make([]auditEntry, 0, len(secAudits)+len(normAudits))
	matchedAudits = append(matchedAudits, secAudits...)
	matchedAudits = append(matchedAudits, normAudits...)
	sort.Slice(matchedAudits, func(i, j int) bool {
		return matchedAudits[i].At.After(matchedAudits[j].At)
	})

	allDispositions := make([]NodeRecordEvent, 0)
	summary := NodeRecordsSummary{
		TotalEvents:  len(allEvents),
		ActiveBans:   len(activeBans),
		CommandCount: len(cmds),
		AuditCount:   len(matchedAudits),
	}
	for _, ev := range allEvents {
		pending := isPendingRecord(ev)
		handled := isHandledRecord(ev)
		if pending {
			summary.PendingEvents++
		}
		if handled {
			summary.HandledEvents++
		}
		if handled || ev.Status == AlertInvestigating {
			allDispositions = append(allDispositions, ev)
		}
		switch ev.Severity {
		case model.P0:
			summary.P0Total++
			if pending {
				summary.P0Pending++
			}
		case model.P1:
			summary.P1Total++
			if pending {
				summary.P1Pending++
			}
		case model.P2:
			summary.P2Total++
			if pending {
				summary.P2Pending++
			}
		}
	}
	dispositionTime := func(ev NodeRecordEvent) time.Time {
		if ev.UpdatedAt != nil && !ev.UpdatedAt.IsZero() {
			return *ev.UpdatedAt
		}
		return ev.At
	}
	sort.Slice(allDispositions, func(i, j int) bool {
		ti, tj := dispositionTime(allDispositions[i]), dispositionTime(allDispositions[j])
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return allDispositions[i].ID > allDispositions[j].ID
	})
	summary.HandledCount = len(allDispositions) + summary.CommandCount + summary.ActiveBans + summary.AuditCount

	qLower := strings.ToLower(strings.TrimSpace(query))

	// Only load full geo snapshot up front when keyword filtering needs geo matching;
	// final response ip_geo is strictly narrowed to IPs present in returned records.
	var searchGeo map[string]IPGeo
	if qLower != "" {
		allGeoIPs := make([]string, 0, len(allEvents)+len(activeBans)+len(cmds))
		for _, ev := range allEvents {
			if ev.TargetIP != "" {
				allGeoIPs = append(allGeoIPs, ev.TargetIP)
			}
		}
		for _, b := range activeBans {
			if b.IP != "" {
				allGeoIPs = append(allGeoIPs, b.IP)
			}
		}
		for _, c := range cmds {
			if c.TargetIP != "" {
				allGeoIPs = append(allGeoIPs, c.TargetIP)
			}
		}
		searchGeo = h.ipGeoSnapshotFor(allGeoIPs)
	}

	var trunc NodeRecordsTruncated

	filteredEvents := make([]NodeRecordEvent, 0, min(len(allEvents), limit))
	for _, ev := range allEvents {
		if severity != "" && string(ev.Severity) != severity {
			continue
		}
		switch status {
		case "":
		case "pending":
			if !isPendingRecord(ev) {
				continue
			}
		case "handled":
			if !isHandledRecord(ev) {
				continue
			}
		default:
			if string(ev.Status) != status {
				continue
			}
		}
		if !eventMatchesQuery(ev, qLower, searchGeo) {
			continue
		}
		if len(filteredEvents) >= limit {
			trunc.Events = true
			break
		}
		filteredEvents = append(filteredEvents, ev)
	}

	filteredDispositions := make([]NodeRecordEvent, 0, min(len(allDispositions), limit))
	for _, ev := range allDispositions {
		if !eventMatchesQuery(ev, qLower, searchGeo) {
			continue
		}
		if len(filteredDispositions) >= limit {
			trunc.Dispositions = true
			break
		}
		filteredDispositions = append(filteredDispositions, ev)
	}

	filteredBans := make([]model.Ban, 0, min(len(activeBans), limit))
	for _, b := range activeBans {
		if qLower != "" && !banMatchesQuery(b, qLower, searchGeo) {
			continue
		}
		if len(filteredBans) >= limit {
			trunc.Bans = true
			break
		}
		filteredBans = append(filteredBans, b)
	}

	filteredCmds := make([]model.NodeCommand, 0, min(len(cmds), limit))
	for _, c := range cmds {
		if qLower != "" && !commandMatchesQuery(c, qLower, searchGeo) {
			continue
		}
		if len(filteredCmds) >= limit {
			trunc.Commands = true
			break
		}
		filteredCmds = append(filteredCmds, c)
	}

	filteredAudits := make([]auditEntry, 0, min(len(matchedAudits), limit))
	for _, a := range matchedAudits {
		if qLower != "" && !auditMatchesQuery(a, qLower) {
			continue
		}
		if len(filteredAudits) >= limit {
			trunc.Audits = true
			break
		}
		filteredAudits = append(filteredAudits, a)
	}

	retGeoIPs := make([]string, 0, len(filteredEvents)+len(filteredDispositions)+len(filteredBans)+len(filteredCmds))
	for _, ev := range filteredEvents {
		if ev.TargetIP != "" {
			retGeoIPs = append(retGeoIPs, ev.TargetIP)
		}
	}
	for _, ev := range filteredDispositions {
		if ev.TargetIP != "" {
			retGeoIPs = append(retGeoIPs, ev.TargetIP)
		}
	}
	for _, b := range filteredBans {
		if b.IP != "" {
			retGeoIPs = append(retGeoIPs, b.IP)
		}
	}
	for _, c := range filteredCmds {
		if c.TargetIP != "" {
			retGeoIPs = append(retGeoIPs, c.TargetIP)
		}
	}
	ipGeo := h.ipGeoSnapshotFor(retGeoIPs)

	var truncPtr *NodeRecordsTruncated
	if trunc.Events || trunc.Dispositions || trunc.Bans || trunc.Commands || trunc.Audits {
		truncPtr = &trunc
	}

	return NodeRecordsResponse{
		Node:         node,
		Summary:      summary,
		Events:       filteredEvents,
		Dispositions: filteredDispositions,
		Bans:         filteredBans,
		Commands:     filteredCmds,
		Audits:       filteredAudits,
		IPGeo:        ipGeo,
		Truncated:    truncPtr,
		Warnings:     warnings,
	}, true
}

func (h *Hub) getNodeRecords(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	if !config.ValidNode(nodeID) {
		http.Error(w, "invalid node id", http.StatusBadRequest)
		return
	}
	q := r.URL.Query()
	severity := strings.TrimSpace(q.Get("severity"))
	if severity != "" && !slices.Contains([]string{"P0", "P1", "P2"}, severity) {
		http.Error(w, "invalid severity", http.StatusBadRequest)
		return
	}
	status := strings.TrimSpace(q.Get("status"))
	if status != "" && !slices.Contains([]string{"pending", "handled", "open", "investigating", "resolved", "ignored"}, status) {
		http.Error(w, "invalid status", http.StatusBadRequest)
		return
	}
	keyword := strings.TrimSpace(q.Get("q"))
	if len(keyword) > 128 {
		http.Error(w, "query too long", http.StatusBadRequest)
		return
	}
	limit := defaultNodeRecordsLimit
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 1 || n > maxNodeRecordsLimit {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = n
	}

	if h.nodeRecordsSem != nil {
		timer := time.NewTimer(2 * time.Second)
		select {
		case h.nodeRecordsSem <- struct{}{}:
			timer.Stop()
			defer func() { <-h.nodeRecordsSem }()
		case <-r.Context().Done():
			timer.Stop()
			return
		case <-timer.C:
			w.Header().Set("Retry-After", "2")
			http.Error(w, "node records query busy, retry shortly", http.StatusServiceUnavailable)
			return
		}
	}

	resp, ok := h.buildNodeRecords(r.Context(), nodeID, severity, status, keyword, limit, time.Now().UTC())
	if !ok {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
