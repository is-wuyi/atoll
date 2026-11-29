package node

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

func (n *Node) fetchShard(ctx context.Context, source types.NodeInfo, plan types.ReplicationPlan, leg types.WriteShardLeg) error {
	ctx = peerhttp.WithPath(ctx, peerhttp.Path(leg.Path))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s://%s/objects/%d", n.scheme(), source.Addr, plan.Object.ObjectID), nil)
	if err != nil {
		return err
	}
	end := leg.Offset + leg.Size - 1
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", leg.Offset, end))
	if leg.SourceEpoch > 0 {
		req.Header.Set(types.WriteEpochHeader, strconv.FormatUint(plan.Object.WriteEpoch, 10))
		req.Header.Set(types.WriteShardSourceHeader, strconv.FormatUint(leg.SourceEpoch, 10))
	}
	resp, err := n.bulkClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent {
		return errors.New("shard source did not return partial content")
	}
	wantRange := fmt.Sprintf("bytes %d-%d/%d", leg.Offset, end, plan.Object.Size)
	if resp.Header.Get("Content-Range") != wantRange {
		return errors.New("shard source returned a different content range")
	}
	body, release, err := n.receiveWithBudget(ctx, resp.Body, leg.BPS)
	if err != nil {
		return err
	}
	defer release()
	_, complete, err := n.acceptShard(ctx, plan.Object.ObjectID, plan.Object.WriteEpoch, plan, leg, plan.Object.Size, body)
	if err != nil || !complete {
		return err
	}
	receiptCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	return n.reportStored(receiptCtx, plan.Object)
}

type shardPullHandle struct {
	epoch  uint64
	cancel context.CancelFunc
}

func (n *Node) pullAssignedShards(objectID uint64) {
	plan, err := n.replicationPlan(context.Background(), objectID)
	if err != nil || plan.WriteShards == nil {
		return
	}
	ctx, cancel := context.WithDeadline(context.Background(), plan.WriteShards.ExpiresAt)
	handle := &shardPullHandle{epoch: plan.Object.WriteEpoch, cancel: cancel}
	actual, loaded := n.pulling.LoadOrStore(objectID, handle)
	if loaded {
		old, shardPull := actual.(*shardPullHandle)
		if !shardPull || old.epoch == handle.epoch || !n.pulling.CompareAndSwap(objectID, actual, handle) {
			cancel()
			return
		}
		old.cancel()
	}
	defer n.pulling.CompareAndDelete(objectID, handle)
	defer cancel()
	for _, leg := range plan.WriteShards.Legs {
		if leg.FromNodeID == 0 || leg.FromNodeID == uint64(n.nodeID.Load()) || leg.ToNodeID != uint64(n.nodeID.Load()) {
			continue
		}
		var source types.NodeInfo
		for _, candidate := range plan.Sources {
			if candidate.ID == leg.FromNodeID && !types.ContainsUint64(plan.Object.Suspect, candidate.ID) {
				source = candidate
				break
			}
		}
		if source.ID == 0 {
			return
		}
		var err error
		for attempt := 1; attempt <= 3; attempt++ {
			err = n.fetchShard(ctx, source, plan, leg)
			if err == nil {
				break
			}
			if attempt < 3 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(attempt) * time.Second):
				}
			}
		}
		if err != nil {
			if ctx.Err() == nil {
				n.reportShardFailure(context.WithoutCancel(ctx), plan, leg)
			}
			return
		}
	}
}
