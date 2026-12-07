package types

import "time"

// ActiveWriteShardPlan selects the authorized shard plan for the current write
// epoch. Recovery.Shards stays an alternative plan so legacy request hashes and
// initial plans keep their original meaning.
func ActiveWriteShardPlan(plan WriteChunkPlan) *WriteShardPlan {
	if plan.Recovery != nil && plan.Recovery.Epoch == plan.Layout.Epoch && plan.Recovery.Shards != nil {
		return plan.Recovery.Shards
	}
	return plan.Shards
}

func WriteShardPlanExpiry(plan WriteChunkPlan) time.Time {
	if shards := ActiveWriteShardPlan(plan); shards != nil {
		return shards.ExpiresAt
	}
	if plan.Recovery != nil {
		return plan.Recovery.HardUntil
	}
	if plan.Transfer != nil {
		return plan.Transfer.ExpiresAt
	}
	return time.Time{}
}

// PendingWriteConnections is shared by admission and replan subtraction so one
// range pipeline is charged once and the compatibility plan is not double counted.
func PendingWriteConnections(plan WriteChunkPlan, done, suspect []uint64, now time.Time) []WriteTransferLeg {
	if plan.Transfer == nil || !now.Before(plan.Transfer.ExpiresAt) {
		return nil
	}
	pending := func(id uint64) bool { return !ContainsUint64(done, id) || ContainsUint64(suspect, id) }
	var legs []WriteTransferLeg
	if shards := ActiveWriteShardPlan(plan); shards != nil {
		if !now.Before(shards.ExpiresAt) {
			return nil
		}
		indices := make(map[WriteTransferLeg]int)
		for _, leg := range shards.Legs {
			if !pending(leg.ToNodeID) {
				continue
			}
			key := WriteTransferLeg{FromNodeID: leg.FromNodeID, ToNodeID: leg.ToNodeID, Path: leg.Path}
			if i, ok := indices[key]; ok {
				legs[i].BPS = max(legs[i].BPS, leg.BPS)
				continue
			}
			indices[key] = len(legs)
			key.BPS = leg.BPS
			legs = append(legs, key)
		}
	} else {
		for _, leg := range plan.Transfer.Legs {
			if pending(leg.ToNodeID) {
				legs = append(legs, leg)
			}
		}
	}
	return legs
}
