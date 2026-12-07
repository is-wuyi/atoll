package node

import (
	"context"
	"errors"
	"fmt"
	"log"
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
	if _, peer := n.transferBase().(*peerhttp.Transport); !peer {
		trace.path.Store(n.scheme())
		if n.sec != nil && (leg.Path == string(peerhttp.PathDirect) || leg.Path == string(peerhttp.PathRelay)) {
			return errors.New("P2P shard plan requires a configured peer transport")
		}
	}
	defer func() {
		if !errors.Is(resultErr, errShardSourceNotReady) {
			trace.finish(plan, leg, attempt, resultErr)
		}
	}()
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
	if resp.StatusCode != http.StatusPartialContent {
		return fmt.Errorf("shard source returned status %d instead of 206", resp.StatusCode)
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
	return n.finishShardReceipt(ctx, plan.Object)
}

func (n *Node) fetchShardWithRetry(ctx context.Context, source types.NodeInfo, plan types.ReplicationPlan, leg types.WriteShardLeg) error {
	var err error
	readyDelay := 50 * time.Millisecond
	for attempt := 1; attempt <= 3; {
		err = n.fetchShard(ctx, source, plan, leg, attempt)
		if err == nil {
			return nil
		}
		var delay time.Duration
		if errors.Is(err, errShardSourceNotReady) {
			// Client ingress can still be in flight; wait within the existing lease
			// without spending the three attempts for a proven but failed source.
			delay = readyDelay
			readyDelay = min(2*readyDelay, time.Second)
		} else {
			delay = time.Duration(attempt) * time.Second
			attempt++
			if attempt > 3 {
				break
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
	return err
}

type shardPullHandle struct {
	epoch  uint64
	cancel context.CancelFunc
}

func (n *Node) startShardPull(objectID uint64) {
	n.goLife(func(ctx context.Context) { n.pullAssignedShards(ctx, objectID, false) })
}

func (n *Node) pullAssignedShards(parent context.Context, objectID uint64, restarting bool) {
	plan, err := n.replicationPlan(parent, objectID)
	if err != nil || plan.WriteShards == nil {
		return
	}
	epoch := plan.Object.WriteEpoch
	self := uint64(n.nodeID.Load())
	if types.ContainsUint64(plan.Object.Done, self) && !types.ContainsUint64(plan.Object.Suspect, self) {
		if restarting {
			if err := n.removeShardStages(objectID); err != nil {
				log.Printf("clean completed shard staging object=%d: %v", objectID, err)
			}
		}
		return
	}
	if value, ok := n.shardPullFailures.Load(objectID); ok {
		failedEpoch, valid := value.(uint64)
		if valid && failedEpoch == epoch {
			return
		}
		n.shardPullFailures.CompareAndDelete(objectID, value)
	}
	ctx, cancel := context.WithDeadline(parent, plan.WriteShards.ExpiresAt)
	handle := &shardPullHandle{epoch: epoch, cancel: cancel}
	actual, loaded := n.pulling.LoadOrStore(objectID, handle)
	if loaded {
		old, shardPull := actual.(*shardPullHandle)
		if !shardPull || old.epoch >= handle.epoch || !n.pulling.CompareAndSwap(objectID, actual, handle) {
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
	if !remoteAssigned && !restarting {
		return
	}
	stage, err := n.openShardStage(objectID, epoch, plan)
	if err != nil {
		return
	}
	if restarting {
		complete, err := n.resumeShardReceipt(ctx, plan, stage)
		if err != nil || complete {
			if err != nil && ctx.Err() == nil {
				log.Printf("resume shard publication object=%d epoch=%d: %v", objectID, epoch, err)
			}
			return
		}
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
				if err := n.fetchShardWithRetry(runCtx, current.source, plan, leg); err != nil {
					failed.Do(func() {
						terminalFailed = true
						reported := false
						if ctx.Err() == nil {
							reported = n.reportShardFailure(ctx, plan, leg) == nil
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
