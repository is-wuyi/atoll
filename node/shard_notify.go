package node

import (
	"net/http"
	"time"

	"atoll/pkg/access"
	"atoll/pkg/types"
)

func (n *Node) handleShardPull(w http.ResponseWriter, r *http.Request, id uint64) {
	epoch, resume, err := requestWriteEpoch(r)
	_, attemptErr := access.WriteAttemptID(r)
	if err != nil || attemptErr != nil || resume || epoch == 0 || r.Header.Get(types.WriteShardPullHeader) != "true" || r.ContentLength != 0 {
		httpError(w, http.StatusBadRequest, "invalid shard pull notification")
		return
	}
	plan, err := n.replicationPlan(r.Context(), id)
	if err != nil || admitWriteEpoch(plan.Object, epoch) != nil || plan.WriteShards == nil || !time.Now().Before(plan.WriteShards.ExpiresAt) {
		httpError(w, http.StatusConflict, "shard plan is missing or expired")
		return
	}
	assigned := false
	self := uint64(n.nodeID.Load())
	for _, leg := range plan.WriteShards.Legs {
		assigned = assigned || leg.ToNodeID == self
	}
	if !assigned {
		httpError(w, http.StatusForbidden, "shard target is not assigned")
		return
	}
	go n.pullAssignedShards(id)
	w.WriteHeader(http.StatusAccepted)
}
