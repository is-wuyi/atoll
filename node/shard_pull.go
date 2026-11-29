package node

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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
	_, complete, err := n.acceptShard(plan.Object.ObjectID, plan.Object.WriteEpoch, plan, leg, plan.Object.Size, body)
	if err != nil || !complete {
		return err
	}
	receiptCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	return n.reportStored(receiptCtx, plan.Object)
}

func (n *Node) pullAssignedShards(objectID uint64) {
	if _, loaded := n.pulling.LoadOrStore(objectID, "shards"); loaded {
		return
	}
	defer n.pulling.Delete(objectID)
	plan, err := n.replicationPlan(context.Background(), objectID)
	if err != nil || plan.WriteShards == nil {
		return
	}
	ctx, cancel := context.WithDeadline(context.Background(), plan.WriteShards.ExpiresAt)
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
		if err := n.fetchShard(ctx, source, plan, leg); err != nil {
			return
		}
	}
}
