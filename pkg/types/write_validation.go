package types

import (
	"errors"
	"strings"
)

// ValidRecoveryAvoidPaths limits the first path-only recovery protocol to a
// single direct-to-circuit replan. Unknown or compound avoid sets are rejected.
func ValidRecoveryAvoidPaths(paths []string) bool {
	return len(paths) == 0 || len(paths) == 1 && paths[0] == "direct"
}

func ValidateWriteChunkPlan(req PlanWriteChunkRequest, plan WriteChunkPlan) error {
	if req.UploadID < StagingInodeBase || req.UploadID > MaxStagingInode || req.Revision != 1 || req.PlanID == "" || len(req.PlanID) > 128 || strings.ContainsAny(req.PlanID, " \t\r\n") {
		return errors.New("invalid write binding")
	}
	if req.Index < 0 || req.Index >= MaxChunksPerFile || req.LogicalSize <= 0 || req.LogicalSize > ChunkSize {
		return errors.New("unsupported write object geometry")
	}
	if err := ValidateChunkGeometry(req.Encoding, req.LogicalSize, req.StoredSize); err != nil {
		return errors.New("unsupported write object geometry: " + err.Error())
	}
	o := plan.Object
	if plan.Index != req.Index || o.ID != ChunkID(req.UploadID, req.Index) || o.Version != 1 || o.LogicalSize != req.LogicalSize || o.StoredSize != req.StoredSize || o.Encoding != req.Encoding || !o.ChecksumKnown || o.Checksum != req.Checksum {
		return errors.New("write object differs from requested content")
	}
	if plan.Layout.ObjectID != o.ID || plan.Layout.Epoch == 0 || plan.Layout.Scheme != "replicate" || len(plan.Layout.Nodes) == 0 || len(plan.Layout.Nodes) > 32 {
		return errors.New("unsupported write layout")
	}
	if plan.Recovery == nil {
		if plan.Layout.Epoch != 1 {
			return errors.New("write recovery state required")
		}
	} else {
		r := plan.Recovery
		if r.Epoch != plan.Layout.Epoch || r.Attempts > MaxWriteRecoveries || r.Epoch != uint64(r.Attempts)+1 || r.HardUntil.IsZero() || len(r.Excluded) > 32*MaxWriteRecoveries {
			return errors.New("invalid write recovery state")
		}
		if r.Attempts == 0 && (r.OperationID != "" || r.RequestHash != "" || len(r.Excluded) > 0 || len(r.FailedNodes) > 0 || len(r.AvoidPaths) > 0 || len(r.CompletedNodes) > 0 || r.RetryShards || r.Shards != nil) {
			return errors.New("unexpected initial write recovery operation")
		}
		if r.Attempts > 0 && (r.OperationID == "" || len(r.OperationID) > 128 || strings.ContainsAny(r.OperationID, " \t\r\n") || len(r.RequestHash) != 64 || len(r.FailedNodes) > 32 || len(r.FailedNodes) == 0 && len(r.AvoidPaths) == 0 && !r.RetryShards || len(r.FailedNodes) > 0 && len(r.AvoidPaths) > 0 || !ValidRecoveryAvoidPaths(r.AvoidPaths) || len(r.AvoidPaths) == 0 && len(r.CompletedNodes) > 0 && !r.RetryShards || r.RetryShards && (len(r.FailedNodes) > 0 || len(r.AvoidPaths) > 1 || r.Shards == nil)) {
			return errors.New("invalid write recovery operation")
		}
		failed := map[uint64]bool{}
		for _, id := range r.FailedNodes {
			if failed[id] || !ContainsUint64(r.Excluded, id) {
				return errors.New("invalid recovery failure nodes")
			}
			failed[id] = true
		}
		excluded := map[uint64]bool{}
		for _, id := range r.Excluded {
			if id == 0 || excluded[id] || ContainsUint64(plan.Layout.Nodes, id) {
				return errors.New("invalid excluded write node")
			}
			excluded[id] = true
		}
		if plan.Transfer != nil && plan.Transfer.ExpiresAt.After(r.HardUntil) {
			return errors.New("write transfer exceeds recovery deadline")
		}
	}
	completedRecovery := map[uint64]bool{}
	if plan.Recovery != nil {
		for _, id := range plan.Recovery.CompletedNodes {
			if id == 0 || completedRecovery[id] {
				return errors.New("invalid completed recovery node")
			}
			completedRecovery[id] = true
		}
	}
	targets := make(map[uint64]bool, len(plan.Layout.Nodes))
	for _, id := range plan.Layout.Nodes {
		if id == 0 || targets[id] {
			return errors.New("write targets must be distinct nodes")
		}
		targets[id] = true
	}
	for id := range completedRecovery {
		if !targets[id] {
			return errors.New("completed recovery node is outside the accepted layout")
		}
	}
	if plan.RequiredConfirmations < 1 || plan.RequiredConfirmations != len(plan.Confirmations) {
		return errors.New("every named confirmation must be required")
	}
	seen := make(map[uint64]bool, len(plan.Confirmations))
	for _, id := range plan.Confirmations {
		if !targets[id] || seen[id] {
			return errors.New("write confirmation is duplicated or outside layout")
		}
		seen[id] = true
	}
	if !seen[plan.Layout.Nodes[0]] {
		return errors.New("primary target must be a required confirmation")
	}
	if len(completedRecovery) > 0 && plan.Transfer == nil {
		return errors.New("completed recovery nodes require a pending transfer plan")
	}
	if plan.Transfer != nil {
		p := plan.Transfer
		if len(p.UploadTargets) < 1 || len(p.UploadTargets) > 4 || len(p.Legs)+len(completedRecovery) != len(targets) || p.ExpiresAt.IsZero() {
			return errors.New("invalid write transfer geometry")
		}
		roots := map[uint64]bool{}
		uploadTargets := p.UploadTargets
		if plan.Shards != nil {
			uploadTargets = nil
			seenRoots := map[uint64]bool{}
			for _, leg := range plan.Shards.Legs {
				if leg.FromNodeID == 0 && !seenRoots[leg.ToNodeID] {
					seenRoots[leg.ToNodeID] = true
					uploadTargets = append(uploadTargets, leg.ToNodeID)
				}
			}
			if !SameUint64Set(uploadTargets, p.UploadTargets) {
				return errors.New("initial shard roots differ from transfer upload targets")
			}
		}
		for _, id := range uploadTargets {
			if !seen[id] || roots[id] {
				return errors.New("upload ingress must be a distinct required replica")
			}
			roots[id] = true
		}
		completed := map[uint64]bool{}
		if plan.Recovery != nil && len(plan.Recovery.AvoidPaths) > 0 {
			for _, leg := range p.Legs {
				if leg.Path == plan.Recovery.AvoidPaths[0] {
					return errors.New("recovery plan uses avoided path")
				}
			}
		}
		for _, leg := range p.Legs {
			if !targets[leg.ToNodeID] || completedRecovery[leg.ToNodeID] || completed[leg.ToNodeID] || leg.FromNodeID == leg.ToNodeID || leg.BPS == 0 || leg.BPS > 1<<40 || (leg.Path != "http" && leg.Path != "https" && leg.Path != "direct" && leg.Path != "circuit") || roots[leg.ToNodeID] != (leg.FromNodeID == 0) || leg.FromNodeID != 0 && !roots[leg.FromNodeID] {
				return errors.New("invalid write transfer leg")
			}
			completed[leg.ToNodeID] = true
		}
		if plan.Shards != nil && len(p.Legs) != len(roots) {
			return errors.New("initial shard legacy legs must contain only client ingress")
		}
	}
	if err := validateWriteShardRecovery(plan, completedRecovery, targets); err != nil {
		return err
	}
	return validateWriteShardSwarm(plan, targets)
}
