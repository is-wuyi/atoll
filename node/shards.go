package node

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"atoll/pkg/access"
	"atoll/pkg/types"
)

var errShardRange = errors.New("invalid shard range")

type shardInterval struct {
	offset, size int64
}

type shardStage struct {
	mu       sync.Mutex
	data     []byte
	received []shardInterval
}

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

func (n *Node) shardClientLeg(plan *types.WriteShardPlan, offset, size int64) (types.WriteShardLeg, bool) {
	self := uint64(n.nodeID.Load())
	for _, leg := range plan.Legs {
		if leg.FromNodeID == 0 && leg.ToNodeID == self && leg.Offset == offset && leg.Size == size && leg.BPS > 0 {
			return leg, true
		}
	}
	return types.WriteShardLeg{}, false
}

func (n *Node) acceptShard(id, writeEpoch uint64, plan types.ReplicationPlan, leg types.WriteShardLeg, total int64, body io.Reader) (int64, bool, error) {
	value, _ := n.shardStages.LoadOrStore(id, &shardStage{data: make([]byte, total)})
	stage := value.(*shardStage)
	stage.mu.Lock()
	defer stage.mu.Unlock()
	part := make([]byte, leg.Size)
	if _, err := io.ReadFull(body, part); err != nil {
		return 0, false, err
	}
	var extra [1]byte
	if count, err := body.Read(extra[:]); count != 0 || err != io.EOF {
		return 0, false, errShardRange
	}
	for _, current := range stage.received {
		if current.offset == leg.Offset && current.size == leg.Size {
			if !bytes.Equal(part, stage.data[current.offset:current.offset+current.size]) {
				return 0, false, errShardRange
			}
			return n.completeShard(id, writeEpoch, plan, stage)
		}
		if current.offset < leg.Offset+leg.Size && leg.Offset < current.offset+current.size {
			return 0, false, errShardRange
		}
	}
	copy(stage.data[leg.Offset:leg.Offset+leg.Size], part)
	stage.received = append(stage.received, shardInterval{offset: leg.Offset, size: leg.Size})
	return n.completeShard(id, writeEpoch, plan, stage)
}

func (n *Node) completeShard(id, writeEpoch uint64, plan types.ReplicationPlan, stage *shardStage) (int64, bool, error) {
	received := append([]shardInterval(nil), stage.received...)
	sort.Slice(received, func(i, j int) bool { return received[i].offset < received[j].offset })
	var end, count int64
	for _, current := range received {
		if current.offset != end {
			return count, false, nil
		}
		end += current.size
		count += current.size
	}
	if end != int64(len(stage.data)) {
		return count, false, nil
	}
	checksum := &plan.Object.Checksum
	size, _, err := n.storeVerifiedObjectFenced(id, bytes.NewReader(stage.data), checksum, plan.Object.Size, n.writeEpochFence(id, writeEpoch))
	n.shardStages.Delete(id)
	return size, err == nil, err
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
	progress, err := n.beginWriteProgress(ctx, plan, writeAttempt)
	if err != nil {
		httpError(w, http.StatusConflict, "write progress attempt could not be registered")
		return
	}
	defer progress.Finish()
	if progress != nil {
		body = &progressCountingReader{src: body, counter: progress}
	}
	size, complete, err := n.acceptShard(id, writeEpoch, plan, leg, total, body)
	if err != nil {
		if errors.Is(err, errCapacityExceeded) {
			httpError(w, http.StatusInsufficientStorage, err.Error())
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
		go n.pullAssignedShards(id)
		return
	}
	captured := plan.Object
	captured.WriteEpoch = writeEpoch
	receiptCtx, cancelReceipt := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancelReceipt()
	if err := n.reportStored(receiptCtx, captured); err != nil {
		if errors.Is(err, errReceiptRejected) || errors.Is(err, errWriteEpochSuperseded) {
			httpError(w, http.StatusConflict, err.Error())
			return
		}
		httpError(w, http.StatusServiceUnavailable, "write receipt failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]int64{"size": size})
	go n.pullAssignedShards(id)
}
