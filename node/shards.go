package node

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"atoll/pkg/access"
	"atoll/pkg/types"
)

func parseShardContentRange(value string) (offset, size, total int64, err error) {
	if !strings.HasPrefix(value, "bytes ") {
		return 0, 0, 0, errShardRange
	}
	parts := strings.Split(strings.TrimPrefix(value, "bytes "), "/")
	if len(parts) != 2 {
		return 0, 0, 0, errShardRange
	}
	bounds := strings.Split(parts[0], "-")
	if len(bounds) != 2 {
		return 0, 0, 0, errShardRange
	}
	start, err1 := strconv.ParseInt(bounds[0], 10, 64)
	end, err2 := strconv.ParseInt(bounds[1], 10, 64)
	total, err3 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || start < 0 || end < start || total <= 0 || end >= total {
		return 0, 0, 0, errShardRange
	}
	return start, end - start + 1, total, nil
}

func (n *Node) shardProgressLock(id uint64) *sync.Mutex {
	return &n.shardProgressLocks[id%objectLockStripes]
}

func (n *Node) shardClientLeg(plan *types.WriteShardPlan, offset, size int64) (types.WriteShardLeg, bool) {
	self := uint64(n.nodeID.Load())
	for _, leg := range plan.Legs {
		if leg.FromNodeID == 0 && leg.ToNodeID == self && leg.Offset == offset && leg.Size == size && leg.BPS > 0 {
			return leg, true
		}
	}
	return types.WriteShardLeg{}, false
}

func (n *Node) acceptShard(ctx context.Context, id, writeEpoch uint64, plan types.ReplicationPlan, leg types.WriteShardLeg, total int64, body io.Reader) (int64, bool, error) {
	if total != plan.Object.Size || leg.Offset < 0 || leg.Size <= 0 || leg.Offset > total-leg.Size {
		return 0, false, errShardRange
	}
	stage, err := n.openShardStage(id, writeEpoch, plan)
	if err != nil {
		return 0, false, err
	}
	stage.mu.Lock()
	defer stage.mu.Unlock()
	fence, err := n.readFence(id)
	if err != nil {
		return 0, false, err
	}
	if fence != nil {
		return 0, false, errObjectRetired
	}
	newPart := !stage.contains(leg)
	if newPart {
		if err := n.reserveCapacity(leg.Size); err != nil {
			return 0, false, err
		}
	}
	stageStarted := time.Now()
	if err := stage.add(leg, body); err != nil {
		if newPart && !stage.contains(leg) {
			n.settleCapacity(0, leg.Size)
		}
		return 0, false, err
	}
	stageMS := time.Since(stageStarted).Milliseconds()
	proofStarted := time.Now()
	if err := n.reportShardCoverage(ctx, stage, id, writeEpoch); err != nil {
		return 0, false, err
	}
	proofMS := time.Since(proofStarted).Milliseconds()
	publishStarted := time.Now()
	size, complete, err := n.completeShard(ctx, id, writeEpoch, plan, stage)
	log.Printf("write shard stage object=%d target=%d source=%d offset=%d stage_ms=%d proof_ms=%d publish_ms=%d complete=%t", id, leg.ToNodeID, leg.FromNodeID, leg.Offset, stageMS, proofMS, time.Since(publishStarted).Milliseconds(), complete)
	return size, complete, err
}

func (n *Node) finishShardReceipt(ctx context.Context, object types.ObjectIntegrity) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := n.reportStored(ctx, object); err != nil {
		return err
	}
	// Keep the restart journal until Master has accepted the verified object.
	if err := n.removeShardStages(object.ObjectID); err != nil {
		log.Printf("clean completed shard staging object=%d: %v", object.ObjectID, err)
	}
	return nil
}

func (n *Node) completeShard(ctx context.Context, id, writeEpoch uint64, plan types.ReplicationPlan, stage *shardStage) (int64, bool, error) {
	reader, count, complete, err := stage.reader()
	if err != nil || !complete {
		return count, false, err
	}
	closer := reader.(io.Closer)
	defer closer.Close()
	checksum := &plan.Object.Checksum
	size, _, err := n.storeVerifiedObjectFenced(id, &contextReader{ctx: ctx, r: reader}, checksum, plan.Object.Size, n.writeEpochFenceWithin(ctx, id, writeEpoch))
	if err != nil {
		return count, false, err
	}
	if err := closer.Close(); err != nil {
		return count, false, err
	}
	return size, true, nil
}

func (n *Node) handleShardPut(w http.ResponseWriter, r *http.Request, id uint64) {
	writeEpoch, resume, err := requestWriteEpoch(r)
	if err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeAttempt, err := access.WriteAttemptID(r)
	if err != nil || writeAttempt != "" && (writeEpoch == 0 || resume) {
		httpError(w, http.StatusBadRequest, "invalid write attempt id")
		return
	}
	if resume || writeEpoch == 0 || n.nodeID.Load() == 0 || id < types.StagingInodeBase<<8 {
		httpError(w, http.StatusConflict, "shard write is not applicable to this object")
		return
	}
	plan, err := n.replicationPlan(r.Context(), id)
	if err != nil {
		httpError(w, http.StatusConflict, err.Error())
		return
	}
	if err := admitWriteEpoch(plan.Object, writeEpoch); err != nil {
		httpError(w, http.StatusConflict, err.Error())
		return
	}
	if plan.WriteShards == nil || plan.WriteTransfer == nil || !time.Now().Before(plan.WriteShards.ExpiresAt) {
		httpError(w, http.StatusConflict, "shard plan is missing or expired")
		return
	}
	offset, size, total, err := parseShardContentRange(r.Header.Get("Content-Range"))
	if err != nil || total != plan.Object.Size {
		httpError(w, http.StatusBadRequest, "invalid shard content range")
		return
	}
	leg, ok := n.shardClientLeg(plan.WriteShards, offset, size)
	if !ok {
		httpError(w, http.StatusConflict, "shard range is not assigned to this client")
		return
	}
	ctx := r.Context()
	if plan.WriteTransfer != nil {
		var cancel context.CancelFunc
		ctx, cancel, err = receiveDeadline(w, r, plan.WriteTransfer.ExpiresAt)
		if err != nil {
			httpError(w, http.StatusServiceUnavailable, "transfer read deadline unavailable")
			return
		}
		defer cancel()
	}
	body, release, err := n.receiveWithBudget(ctx, r.Body, leg.BPS)
	if err != nil {
		httpError(w, http.StatusServiceUnavailable, "transfer download budget unavailable")
		return
	}
	defer release()
	var progress *writeProgressReporter
	if plan.WriteProgress != nil {
		progressLock := n.shardProgressLock(id)
		progressLock.Lock()
		latestPlan, latestErr := n.replicationPlan(ctx, id)
		if latestErr == nil {
			latestErr = admitWriteEpoch(latestPlan.Object, writeEpoch)
		}
		if latestErr == nil && (latestPlan.WriteShards == nil || !time.Now().Before(latestPlan.WriteShards.ExpiresAt)) {
			latestErr = errWriteEpochSuperseded
		}
		if latestErr == nil {
			plan = latestPlan
			progress, err = n.beginWriteProgress(ctx, plan, writeAttempt)
		}
		progressLock.Unlock()
		if latestErr != nil {
			httpError(w, http.StatusConflict, "write progress plan is no longer current")
			return
		}
	} else {
		progress, err = n.beginWriteProgress(ctx, plan, writeAttempt)
	}
	if err != nil {
		httpError(w, http.StatusConflict, "write progress attempt could not be registered")
		return
	}
	defer progress.Finish()
	if progress != nil {
		body = &progressCountingReader{src: body, counter: progress}
	}
	size, complete, err := n.acceptShard(ctx, id, writeEpoch, plan, leg, total, body)
	if err != nil {
		if errors.Is(err, errCapacityExceeded) {
			httpError(w, http.StatusInsufficientStorage, err.Error())
			return
		}
		if errors.Is(err, errShardProof) {
			httpError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		if errors.Is(err, errShardRange) {
			httpError(w, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, errObjectRetired) || errors.Is(err, errWriteEpochSuperseded) {
			httpError(w, http.StatusConflict, err.Error())
			return
		}
		httpError(w, http.StatusInternalServerError, "write shard failed")
		return
	}
	if !complete {
		writeJSON(w, http.StatusPartialContent, map[string]int64{"size": size})
		n.startShardPull(id)
		return
	}
	if err := n.finishShardReceipt(context.WithoutCancel(ctx), plan.Object); err != nil {
		if errors.Is(err, errReceiptRejected) || errors.Is(err, errWriteEpochSuperseded) {
			httpError(w, http.StatusConflict, err.Error())
			return
		}
		httpError(w, http.StatusServiceUnavailable, "write receipt failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]int64{"size": size})
	n.startShardPull(id)
}
