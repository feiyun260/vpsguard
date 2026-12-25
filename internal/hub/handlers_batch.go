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

	actor := retentionActor(h, r)
	resp := h.createBatchActionsWithActor(req, actor, clientIP(r, h.cfg.Hub.TrustProxy))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}
