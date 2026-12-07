package types

import (
	"errors"
	"math"
	"sort"
)

func validateWriteShardRecovery(plan WriteChunkPlan, completed, targets map[uint64]bool) error {
	if plan.Recovery == nil || plan.Recovery.Shards == nil {
		return nil
	}
	r := plan.Recovery
	shards := r.Shards
	if plan.Transfer == nil || (!r.RetryShards && len(r.AvoidPaths) != 1) || (r.RetryShards && len(r.AvoidPaths) > 1) || shards.Version != WriteShardRecoveryVersion || len(shards.Legs) == 0 || len(shards.Legs) > 65536 || !shards.ExpiresAt.Equal(plan.Transfer.ExpiresAt) || shards.EstimatedSeconds <= 0 || math.IsNaN(shards.EstimatedSeconds) || math.IsInf(shards.EstimatedSeconds, 0) {
		return errors.New("invalid shard recovery geometry")
	}
	coverage := map[uint64][]WriteShardLeg{}
	for _, leg := range shards.Legs {
		if !targets[leg.ToNodeID] || completed[leg.ToNodeID] || leg.FromNodeID == leg.ToNodeID || leg.FromNodeID != 0 && !targets[leg.FromNodeID] || !ValidWriteShardRange(plan.Object, leg.Offset, leg.Size) || leg.BPS == 0 || leg.BPS > 1<<40 || leg.Path != "http" && leg.Path != "https" && leg.Path != "direct" && leg.Path != "circuit" || len(r.AvoidPaths) == 1 && leg.Path == r.AvoidPaths[0] || leg.SourceEpoch >= plan.Layout.Epoch && leg.SourceEpoch != 0 || (leg.FromNodeID == 0 || completed[leg.FromNodeID]) && leg.SourceEpoch != 0 {
			return errors.New("invalid shard recovery leg")
		}
		coverage[leg.ToNodeID] = append(coverage[leg.ToNodeID], leg)
	}
	for target := range targets {
		if completed[target] {
			continue
		}
		legs := coverage[target]
		if len(legs) == 0 {
			return errors.New("pending shard target has no source")
		}
		sort.Slice(legs, func(i, j int) bool { return legs[i].Offset < legs[j].Offset })
		var end int64
		for _, leg := range legs {
			if leg.Offset != end {
				return errors.New("shard target has a gap or overlap")
			}
			end += leg.Size
		}
		if end != plan.Object.StoredSize {
			return errors.New("shard target is not fully covered")
		}
	}
	return nil
}
