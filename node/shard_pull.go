package node

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"

	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

var errShardSourceNotReady = errors.New("shard source range is not ready")

func (n *Node) fetchShard(ctx context.Context, source types.NodeInfo, plan types.ReplicationPlan, leg types.WriteShardLeg, attempt int) (resultErr error) {
	trace := newShardTransferTrace()
	if n.sec == nil {
		trace.path.Store(n.scheme())
	}
	defer func() { trace.finish(plan, leg, attempt, resultErr) }()
	ctx = trace.context(ctx)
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
	if resp.StatusCode == http.StatusNotFound {
		return errShardSourceNotReady
	}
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
	epoch := plan.Object.WriteEpoch
	self := uint64(n.nodeID.Load())
	if types.ContainsUint64(plan.Object.Done, self) {
		return
	}
	if value, ok := n.shardPullFailures.Load(objectID); ok {
		failedEpoch, valid := value.(uint64)
		if valid && failedEpoch == epoch {
			return
		}
		n.shardPullFailures.CompareAndDelete(objectID, value)
	}
	ctx, cancel := context.WithDeadline(context.Background(), plan.WriteShards.ExpiresAt)
	handle := &shardPullHandle{epoch: epoch, cancel: cancel}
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
	remoteAssigned := false
	for _, leg := range plan.WriteShards.Legs {
		if leg.FromNodeID != 0 && leg.FromNodeID != self && leg.ToNodeID == self {
			remoteAssigned = true
			break
		}
	}
	if !remoteAssigned {
		return
	}
	stage, err := n.openShardStage(objectID, epoch, plan)
	if err != nil {
		return
	}
	type pair struct {
		source types.NodeInfo
		path   string
		legs   []types.WriteShardLeg
	}
	pairs := map[string]pair{}
	for _, leg := range plan.WriteShards.Legs {
		if leg.FromNodeID == 0 || leg.FromNodeID == self || leg.ToNodeID != self || stage.has(leg) {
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
		key := strconv.FormatUint(leg.FromNodeID, 10) + "/" + leg.Path
		current := pairs[key]
		current.source, current.path = source, leg.Path
		current.legs = append(current.legs, leg)
		pairs[key] = current
	}
	keys := make([]string, 0, len(pairs))
	for key := range pairs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	var wg sync.WaitGroup
	var failed sync.Once
	terminalFailed := false
	for _, key := range keys {
		current := pairs[key]
		sort.Slice(current.legs, func(i, j int) bool { return current.legs[i].Offset < current.legs[j].Offset })
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, leg := range current.legs {
				var err error
				for attempt := 1; attempt <= 3; attempt++ {
					err = n.fetchShard(runCtx, current.source, plan, leg, attempt)
					if err == nil {
						break
					}
					if attempt < 3 {
						delay := time.Duration(attempt) * time.Second
						if errors.Is(err, errShardSourceNotReady) {
							delay = 25 * time.Millisecond
						}
						select {
						case <-runCtx.Done():
							return
						case <-time.After(delay):
						}
					}
				}
				if err != nil {
					failed.Do(func() {
						terminalFailed = true
						reported := false
						if ctx.Err() == nil {
							reported = n.reportShardFailure(context.WithoutCancel(ctx), plan, leg) == nil
						}
						stop()
						if current, ok := n.pulling.Load(objectID); reported && ok && current == handle {
							n.shardPullFailures.Store(objectID, epoch)
						}
					})
					return
				}
			}
		}()
	}
	wg.Wait()
	if !terminalFailed {
		if current, ok := n.pulling.Load(objectID); ok && current == handle {
			n.shardPullFailures.Delete(objectID)
		}
	}
}
