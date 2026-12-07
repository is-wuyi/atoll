package master

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"time"

	"atoll/internal/scheduler"
	"atoll/pkg/types"
)

func (s *Server) supportsWriteShardSwarm(r *http.Request) bool {
	return s.shardRecoveryEnabled() && supportsFeature(r, types.WriteShardSwarmFeature) && supportsFeature(r, types.WriteShardRecoveryFeature)
}

func formatShardNodeID(id uint64) string { return strconv.FormatUint(id, 10) }

// Initial shard legs name the current epoch explicitly. Range proofs then make
// the same staging data usable by a later retry without treating liveness as coverage.
func planInitialShardSwarm(network *scheduler.ShardRecoveryNetwork, plan types.WriteChunkPlan, now time.Time) (*types.WriteShardPlan, error) {
	if plan.Recovery == nil || plan.Recovery.Epoch != 1 || plan.Layout.Epoch != 1 || plan.Transfer == nil {
		return nil, errors.New("initial shard swarm requires an epoch-one recovery lease")
	}
	if !plan.Recovery.HardUntil.Equal(plan.Transfer.ExpiresAt) {
		return nil, errors.New("initial shard swarm transfer and recovery deadlines differ")
	}
	input, err := shardRecoveryInput(plan, nil)
	if err != nil {
		return nil, err
	}
	if len(input.Shards) < 2 || len(input.Targets) < 2 {
		return nil, nil
	}
	if !types.SameUint64Set(plan.Layout.Nodes, plan.Confirmations) {
		return nil, errors.New("initial shard swarm currently requires confirmed ingress at every target")
	}
	output, err := scheduler.PlanShardSwarmAt(network, input, plan.Layout.Epoch, now)
	if err != nil {
		return nil, err
	}
	out := &types.WriteShardPlan{Version: output.Version, ExpiresAt: plan.Recovery.HardUntil, EstimatedSeconds: output.EstimatedSeconds}
	for _, leg := range output.Legs {
		from, err := strconv.ParseUint(leg.From, 10, 64)
		if leg.From == "client" {
			from = 0
		} else if err != nil {
			return nil, errors.New("invalid initial shard source identity")
		}
		to, err := strconv.ParseUint(leg.To, 10, 64)
		if err != nil || to == 0 || leg.Offset > uint64(^uint64(0)>>1) || leg.Size > uint64(^uint64(0)>>1) {
			return nil, errors.New("invalid initial shard target identity")
		}
		out.Legs = append(out.Legs, types.WriteShardLeg{FromNodeID: from, ToNodeID: to, Offset: int64(leg.Offset), Size: int64(leg.Size), Path: leg.Path, BPS: leg.BPS, SourceEpoch: leg.SourceEpoch})
	}
	if len(initialShardRoots(types.WriteChunkPlan{Shards: out})) < 2 {
		return nil, errors.New("initial shard swarm requires multiple client ingress nodes")
	}
	return out, nil
}

func initialShardRoots(plan types.WriteChunkPlan) []uint64 {
	if plan.Shards == nil {
		return nil
	}
	seen := map[uint64]bool{}
	var roots []uint64
	for _, leg := range plan.Shards.Legs {
		if leg.FromNodeID == 0 && !seen[leg.ToNodeID] {
			seen[leg.ToNodeID] = true
			roots = append(roots, leg.ToNodeID)
		}
	}
	sort.Slice(roots, func(i, j int) bool { return roots[i] < roots[j] })
	return roots
}

// initialShardCoversLayout requires a client ingress leg for every accepted
// target. A target served only by peers cannot be reached through the client's
// own measured path when it has to pull on notification, so such a swarm would
// not be executable by the current client protocol.
func initialShardCoversLayout(plan types.WriteChunkPlan, shards *types.WriteShardPlan) bool {
	if shards == nil {
		return false
	}
	return types.SameUint64Set(initialShardRoots(types.WriteChunkPlan{Shards: shards}), plan.Layout.Nodes)
}

// selectInitialShardSwarm keeps a swarm only when it is executable by the
// client. Otherwise the caller retains the prevalidated whole-object transfer
// and records why the swarm was skipped.
func selectInitialShardSwarm(plan types.WriteChunkPlan, shards *types.WriteShardPlan, planningErr error) (*types.WriteShardPlan, string) {
	if planningErr != nil {
		return nil, "initial shard swarm unavailable: " + planningErr.Error()
	}
	if shards == nil {
		return nil, ""
	}
	if !initialShardCoversLayout(plan, shards) {
		return nil, "initial shard swarm skipped: every target requires a measured client ingress"
	}
	return shards, ""
}
