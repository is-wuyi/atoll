package master

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"atoll/internal/scheduler"
	"atoll/pkg/types"
)

func (s *Server) shardRecoveryEnabled() bool {
	return s.writePlanner != nil && s.writePlanner.config.TransferPlanning && s.writePlanner.config.RelayBudget.UploadBPS > 0 && s.writePlanner.config.RelayBudget.DownloadBPS > 0 && s.writePlanner.config.RelayBudget.MaxConcurrent > 0
}

func (s *Server) shardRecoveryNetwork(transfer *scheduler.TransferNetwork) *scheduler.ShardRecoveryNetwork {
	budget := s.writePlanner.config.RelayBudget
	return &scheduler.ShardRecoveryNetwork{Transfer: transfer, Relay: &scheduler.EndpointBandwidth{ID: "master", UploadBPS: budget.UploadBPS, DownloadBPS: budget.DownloadBPS, MaxConcurrent: budget.MaxConcurrent}}
}

type VerifiedShardCoverage struct {
	NodeID      uint64
	SourceEpoch uint64
	Ranges      []types.WriteShardRange
}

func shardRecoveryInputWithCoverage(old types.WriteChunkPlan, completed []uint64, coverage []VerifiedShardCoverage) (scheduler.ShardRecoveryInput, error) {
	return shardRecoveryInputWithFailures(old, completed, coverage, nil)
}

func shardRecoveryInputWithFailures(old types.WriteChunkPlan, completed []uint64, coverage []VerifiedShardCoverage, failedSources []uint64) (scheduler.ShardRecoveryInput, error) {
	input := scheduler.ShardRecoveryInput{ObjectID: strconv.FormatUint(old.Object.ID, 10)}
	failedSet := map[uint64]bool{}
	for _, id := range failedSources {
		if id == 0 || !types.ContainsUint64(old.Layout.Nodes, id) || failedSet[id] {
			return input, errors.New("invalid failed shard source")
		}
		failedSet[id] = true
	}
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
			if !failedSet[id] {
				input.Sources = append(input.Sources, scheduler.ShardSource{ID: idString, Available: []scheduler.ByteRange{full}})
			}
		} else {
			input.Targets = append(input.Targets, idString)
		}
	}
	selected := map[uint64]map[types.WriteShardRange]uint64{}
	seenCoverage := map[string]bool{}
	for _, source := range coverage {
		if failedSet[source.NodeID] {
			continue
		}
		key := fmt.Sprintf("%d/%d", source.NodeID, source.SourceEpoch)
		if source.NodeID == 0 || !types.ContainsUint64(old.Layout.Nodes, source.NodeID) || completedSet[source.NodeID] || source.SourceEpoch == 0 || source.SourceEpoch > old.Recovery.Epoch || seenCoverage[key] || len(source.Ranges) == 0 {
			return input, errors.New("invalid verified shard coverage")
		}
		seenCoverage[key] = true
		ranges := append([]types.WriteShardRange(nil), source.Ranges...)
		sort.Slice(ranges, func(i, j int) bool { return ranges[i].Offset < ranges[j].Offset })
		var end int64
		for i, r := range ranges {
			if !types.ValidWriteShardRange(old.Object, r.Offset, r.Size) || i > 0 && r.Offset < end {
				return input, errors.New("invalid verified shard range")
			}
			end = r.Offset + r.Size
			if selected[source.NodeID] == nil {
				selected[source.NodeID] = map[types.WriteShardRange]uint64{}
			}
			if source.SourceEpoch >= selected[source.NodeID][r] {
				selected[source.NodeID][r] = source.SourceEpoch
			}
		}
	}
	nodeIDs := make([]uint64, 0, len(selected))
	for id := range selected {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Slice(nodeIDs, func(i, j int) bool { return nodeIDs[i] < nodeIDs[j] })
	for _, id := range nodeIDs {
		available := scheduler.ShardSource{ID: strconv.FormatUint(id, 10)}
		for r := range selected[id] {
			available.Available = append(available.Available, scheduler.ByteRange{Offset: uint64(r.Offset), Size: uint64(r.Size)})
		}
		sort.Slice(available.Available, func(i, j int) bool { return available.Available[i].Offset < available.Available[j].Offset })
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

func (s *Server) verifiedShardCoverage(old types.WriteChunkPlan, completed []uint64) ([]VerifiedShardCoverage, error) {
	if old.Recovery == nil {
		return nil, nil
	}
	reports, err := s.store.WriteShardCoverageBefore(old.Object.ID, old.Recovery.Epoch+1)
	if err != nil {
		return nil, err
	}
	out := make([]VerifiedShardCoverage, 0, len(reports))
	for _, report := range reports {
		if len(report.Ranges) == 0 || !types.ContainsUint64(old.Layout.Nodes, report.NodeID) || types.ContainsUint64(completed, report.NodeID) {
			continue
		}
		coverage := VerifiedShardCoverage{NodeID: report.NodeID, SourceEpoch: report.Epoch}
		for _, proof := range report.Ranges {
			if !types.ValidWriteShardRange(old.Object, proof.Offset, proof.Size) {
				return nil, errors.New("persisted shard proof differs from object geometry")
			}
			coverage.Ranges = append(coverage.Ranges, types.WriteShardRange{Offset: proof.Offset, Size: proof.Size})
		}
		out = append(out, coverage)
	}
	return out, nil
}

func (s *Server) failedShardSources(old types.WriteChunkPlan) ([]uint64, error) {
	if old.Recovery == nil {
		return nil, nil
	}
	reports, err := s.store.WriteShardCoverageBefore(old.Object.ID, old.Recovery.Epoch+1)
	if err != nil {
		return nil, err
	}
	seen := map[uint64]bool{}
	var out []uint64
	for _, report := range reports {
		if report.Epoch != old.Recovery.Epoch {
			continue
		}
		for _, failure := range report.FailedSources {
			if types.ContainsUint64(old.Layout.Nodes, failure.NodeID) && !seen[failure.NodeID] {
				seen[failure.NodeID] = true
				out = append(out, failure.NodeID)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func schedulerShardPlanToTypes(plan *scheduler.ShardRecoveryPlan, coverage []VerifiedShardCoverage) (*types.WriteShardPlan, error) {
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
		converted := types.WriteShardLeg{FromNodeID: from, ToNodeID: to, Offset: int64(leg.Offset), Size: int64(leg.Size), Path: leg.Path, BPS: leg.BPS}
		for _, source := range coverage {
			if source.NodeID != from {
				continue
			}
			for _, r := range source.Ranges {
				if r.Offset == converted.Offset && r.Size == converted.Size && source.SourceEpoch > converted.SourceEpoch {
					converted.SourceEpoch = source.SourceEpoch
				}
			}
		}
		out.Legs = append(out.Legs, converted)
	}
	return out, nil
}

func planWriteShardRecoveryWithFailuresAt(network *scheduler.ShardRecoveryNetwork, old types.WriteChunkPlan, completed []uint64, coverage []VerifiedShardCoverage, failedSources []uint64, now time.Time) (*types.WriteShardPlan, error) {
	input, err := shardRecoveryInputWithFailures(old, completed, coverage, failedSources)
	if err != nil {
		return nil, err
	}
	plan, err := scheduler.PlanShardRecoveryAt(network, input, now)
	if err != nil {
		return nil, err
	}
	out, err := schedulerShardPlanToTypes(plan, coverage)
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

func planWriteShardRecoveryWithCoverageAt(network *scheduler.ShardRecoveryNetwork, old types.WriteChunkPlan, completed []uint64, coverage []VerifiedShardCoverage, now time.Time) (*types.WriteShardPlan, error) {
	return planWriteShardRecoveryWithFailuresAt(network, old, completed, coverage, nil, now)
}

func planWriteShardRecoveryAt(network *scheduler.ShardRecoveryNetwork, old types.WriteChunkPlan, completed []uint64, now time.Time) (*types.WriteShardPlan, error) {
	return planWriteShardRecoveryWithCoverageAt(network, old, completed, nil, now)
}
