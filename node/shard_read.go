package node

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"atoll/pkg/types"
)

func (n *Node) handleShardGet(w http.ResponseWriter, r *http.Request, id uint64) {
	epoch, resume, err := requestWriteEpoch(r)
	sourceEpoch, parseErr := strconv.ParseUint(r.Header.Get(types.WriteShardSourceHeader), 10, 64)
	if err != nil || parseErr != nil || resume || sourceEpoch == 0 {
		httpError(w, http.StatusBadRequest, "invalid shard source epoch")
		return
	}
	plan, err := n.replicationPlan(r.Context(), id)
	if err != nil || admitWriteEpoch(plan.Object, epoch) != nil || plan.WriteShards == nil || !time.Now().Before(plan.WriteShards.ExpiresAt) {
		httpError(w, http.StatusConflict, "shard source plan is missing or expired")
		return
	}
	start, end, ok := parseRange(r.Header.Get("Range"), plan.Object.Size)
	if !ok {
		httpError(w, http.StatusRequestedRangeNotSatisfiable, "invalid shard range")
		return
	}
	assigned := false
	self := uint64(n.nodeID.Load())
	for _, leg := range plan.WriteShards.Legs {
		if leg.FromNodeID == self && leg.SourceEpoch == sourceEpoch && leg.Offset == start && leg.Size == end-start+1 {
			assigned = true
			break
		}
	}
	if !assigned {
		httpError(w, http.StatusForbidden, "shard range is not assigned to this source")
		return
	}
	stage, err := n.openShardStage(id, sourceEpoch, plan)
	if err != nil {
		if _, statErr := os.Stat(n.objectPath(id)); statErr == nil {
			clone := r.Clone(r.Context())
			clone.Header.Del(types.WriteShardSourceHeader)
			n.handleGet(w, clone)
			return
		}
		httpError(w, http.StatusConflict, "shard source is not verified")
		return
	}
	stage.mu.Lock()
	defer stage.mu.Unlock()
	file, err := os.Open(filepath.Join(stage.dir, shardPartName(start, end-start+1)))
	if err != nil {
		httpError(w, http.StatusNotFound, "shard range is not present")
		return
	}
	defer file.Close()
	reader, release, err := n.sendWithBudget(r.Context(), file, 0)
	if err != nil {
		httpError(w, http.StatusServiceUnavailable, "transfer upload budget unavailable")
		return
	}
	defer release()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, plan.Object.Size))
	w.Header().Set("Content-Length", strconv.FormatInt(end-start+1, 10))
	w.WriteHeader(http.StatusPartialContent)
	_, _ = io.Copy(w, reader)
}
