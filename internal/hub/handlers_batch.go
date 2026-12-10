package hub

import (
	"encoding/json"
	"net/http"
)

// handleBatchActions processes POST /api/v1/nodes/batch-actions.
// Accepts a BatchActionRequest with either node_ids (explicit list) or group_id,
// generates batch commands for ban/unban actions, and returns aggregated per-node results.
func (h *Hub) handleBatchActions(w http.ResponseWriter, r *http.Request) {
	var req BatchActionRequest
	if !decode(w, r, &req) {
		return
	}

	// Generate batch actions
	resp := h.createBatchActions(req)

	// Update the placeholder "batch-action" actor with real actor from request context
	actor := retentionActor(h, r)
	if actor != "batch-action" && resp.Succeeded > 0 {
		// Re-write the audit entry with correct actor
		h.appendAudit("security", "BATCH_ACTION_REQUESTED", actor, clientIP(r, h.cfg.Hub.TrustProxy),
			"success", "batch")
	}

	// Return response
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}
