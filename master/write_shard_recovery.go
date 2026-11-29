package master

import (
	"errors"
	"sort"
	"strconv"
	"time"

	"atoll/internal/scheduler"
	"atoll/pkg/types"
)

type VerifiedShardCoverage struct {
	NodeID uint64
	Ranges []types.WriteShardRange
}

func shardRecoveryInputWithCoverage(old types.WriteChunkPlan, completed []uint64, coverage []VerifiedShardCoverage) (scheduler.ShardRecoveryInput, error) {
	input := scheduler.ShardRecoveryInput{ObjectID: strconv.FormatUint(old.Object.ID, 10)}
	ranges, err := types.WriteShardRanges(old.Object)
	if err != nil {
		return input, err
	}
	for _, r := range ranges {
		input.Shards = append(input.Shards, scheduler.ByteRange{Offset: uint64(r.Offset), Size: uint64(r.Size)})
	}
	completedSet := map[uint64]bool{}
	for _, id := range completed {
		if !types.ContainsUint64(old.Layout.Nodes, id) || completedSet[id] {
			return input, errors.New("invalid completed shard source")
		}
		completedSet[id] = true
	}
	full := scheduler.ByteRange{Offset: 0, Size: uint64(old.Object.StoredSize)}
	input.Sources = append(input.Sources, scheduler.ShardSource{ID: "client", Available: []scheduler.ByteRange{full}})
	for _, id := range old.Layout.Nodes {
		idString := strconv.FormatUint(id, 10)
		if completedSet[id] {
			input.Sources = append(input.Sources, scheduler.ShardSource{ID: idString, Available: []scheduler.ByteRange{full}})
		} else {
			input.Targets = append(input.Targets, idString)
		}
	}
	seenCoverage := map[uint64]bool{}
	for _, source := range coverage {
		if source.NodeID == 0 || !types.ContainsUint64(old.Layout.Nodes, source.NodeID) || completedSet[source.NodeID] || seenCoverage[source.NodeID] || len(source.Ranges) == 0 {
			return input, errors.New("invalid verified shard coverage")
		}
		seenCoverage[source.NodeID] = true
		ranges := append([]types.WriteShardRange(nil), source.Ranges...)
		sort.Slice(ranges, func(i, j int) bool { return ranges[i].Offset < ranges[j].Offset })
		available := scheduler.ShardSource{ID: strconv.FormatUint(source.NodeID, 10)}
		var end int64
		for i, r := range ranges {
			if !types.ValidWriteShardRange(old.Object, r.Offset, r.Size) || i > 0 && r.Offset < end {
				return input, errors.New("invalid verified shard range")
			}
			end = r.Offset + r.Size
			available.Available = append(available.Available, scheduler.ByteRange{Offset: uint64(r.Offset), Size: uint64(r.Size)})
		}
		input.Sources = append(input.Sources, available)
	}
	if old.Recovery != nil {
		input.AvoidPaths = append([]string(nil), old.Recovery.AvoidPaths...)
	}
	return input, nil
}

func shardRecoveryInput(old types.WriteChunkPlan, completed []uint64) (scheduler.ShardRecoveryInput, error) {
	return shardRecoveryInputWithCoverage(old, completed, nil)
}

func schedulerShardPlanToTypes(plan *scheduler.ShardRecoveryPlan) (*types.WriteShardPlan, error) {
	if plan == nil || plan.Version != types.WriteShardRecoveryVersion || len(plan.Legs) == 0 {
		return nil, errors.New("invalid scheduler shard plan")
	}
	out := &types.WriteShardPlan{Version: plan.Version, ExpiresAt: plan.ExpiresAt, EstimatedSeconds: plan.EstimatedSeconds}
	for _, leg := range plan.Legs {
		from, err := strconv.ParseUint(leg.From, 10, 64)
		if leg.From == "client" {
			from = 0
		} else if err != nil {
			return nil, errors.New("invalid shard source identity")
		}
		to, err := strconv.ParseUint(leg.To, 10, 64)
		if err != nil || to == 0 || leg.Offset > uint64(^uint64(0)>>1) || leg.Size > uint64(^uint64(0)>>1) {
			return nil, errors.New("invalid shard target identity")
		}
		out.Legs = append(out.Legs, types.WriteShardLeg{FromNodeID: from, ToNodeID: to, Offset: int64(leg.Offset), Size: int64(leg.Size), Path: leg.Path, BPS: leg.BPS})
	}
	return out, nil
}

func planWriteShardRecoveryWithCoverageAt(network *scheduler.ShardRecoveryNetwork, old types.WriteChunkPlan, completed []uint64, coverage []VerifiedShardCoverage, now time.Time) (*types.WriteShardPlan, error) {
	input, err := shardRecoveryInputWithCoverage(old, completed, coverage)
	if err != nil {
		return nil, err
	}
	plan, err := scheduler.PlanShardRecoveryAt(network, input, now)
	if err != nil {
		return nil, err
	}
	out, err := schedulerShardPlanToTypes(plan)
	if err != nil {
		return nil, err
	}
	if old.Transfer == nil {
		return nil, errors.New("shard recovery requires an accepted transfer lease")
	}
	if out.EstimatedSeconds > old.Transfer.ExpiresAt.Sub(now).Seconds() {
		return nil, errors.New("shard recovery exceeds the remaining transfer lease")
	}
	out.ExpiresAt = old.Transfer.ExpiresAt
	return out, nil
}

func planWriteShardRecoveryAt(network *scheduler.ShardRecoveryNetwork, old types.WriteChunkPlan, completed []uint64, now time.Time) (*types.WriteShardPlan, error) {
	return planWriteShardRecoveryWithCoverageAt(network, old, completed, nil, now)
}
