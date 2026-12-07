package types

import (
	"errors"
	"math"
	"sort"
)

func validateWriteShardSwarm(plan WriteChunkPlan, targets map[uint64]bool) error {
	if plan.Shards == nil {
		return nil
	}
	if plan.Recovery == nil || plan.Layout.Epoch != 1 || plan.Recovery.Epoch != 1 || plan.Recovery.Attempts != 0 || plan.Transfer == nil {
		return errors.New("initial shard swarm requires an epoch-one recovery lease")
	}
	shards := plan.Shards
	if shards.Version != WriteShardSwarmVersion || len(shards.Legs) < 2 || len(shards.Legs) > 65536 || !shards.ExpiresAt.Equal(plan.Recovery.HardUntil) || shards.EstimatedSeconds <= 0 || math.IsNaN(shards.EstimatedSeconds) || math.IsInf(shards.EstimatedSeconds, 0) {
		return errors.New("invalid initial shard swarm geometry")
	}
	coverage := map[uint64][]WriteShardLeg{}
	clientTargets := map[uint64]bool{}
	clientSources := map[WriteShardRange]uint64{}
	var clientRanges []WriteShardRange
	for _, leg := range shards.Legs {
		if !targets[leg.ToNodeID] || leg.FromNodeID == leg.ToNodeID || leg.FromNodeID != 0 && !targets[leg.FromNodeID] || !ValidWriteShardRange(plan.Object, leg.Offset, leg.Size) || leg.BPS == 0 || leg.BPS > 1<<40 || leg.Path != "http" && leg.Path != "https" && leg.Path != "direct" && leg.Path != "circuit" {
			return errors.New("invalid initial shard swarm leg")
		}
		if leg.FromNodeID == 0 {
			if leg.SourceEpoch != 0 {
				return errors.New("client shard has a source epoch")
			}
			rangeKey := WriteShardRange{Offset: leg.Offset, Size: leg.Size}
			if clientSources[rangeKey] != 0 {
				return errors.New("client range is assigned to multiple ingress nodes")
			}
			clientSources[rangeKey] = leg.ToNodeID
			clientRanges = append(clientRanges, rangeKey)
			clientTargets[leg.ToNodeID] = true
		} else if leg.SourceEpoch != plan.Layout.Epoch {
			return errors.New("initial shard source epoch differs from the write epoch")
		}
		coverage[leg.ToNodeID] = append(coverage[leg.ToNodeID], leg)
	}
	if len(clientTargets) < 2 {
		return errors.New("initial shard swarm requires multiple client ingress nodes")
	}
	sort.Slice(clientRanges, func(i, j int) bool { return clientRanges[i].Offset < clientRanges[j].Offset })
	var clientEnd int64
	for _, rng := range clientRanges {
		if rng.Offset != clientEnd {
			return errors.New("client shard ranges must cover each byte exactly once")
		}
		clientEnd += rng.Size
	}
	if clientEnd != plan.Object.StoredSize {
		return errors.New("client did not supply the whole object")
	}
	for target := range targets {
		legs := coverage[target]
		if len(legs) == 0 {
			return errors.New("initial shard target has no source")
		}
		sort.Slice(legs, func(i, j int) bool { return legs[i].Offset < legs[j].Offset })
		var end int64
		for _, leg := range legs {
			if leg.Offset != end {
				return errors.New("initial shard target has a gap or overlap")
			}
			end += leg.Size
			if leg.FromNodeID != 0 && clientSources[WriteShardRange{Offset: leg.Offset, Size: leg.Size}] != leg.FromNodeID {
				return errors.New("initial shard source has no assigned range")
			}
		}
		if end != plan.Object.StoredSize {
			return errors.New("initial shard target is not fully covered")
		}
	}
	return nil
}
