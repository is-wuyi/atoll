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
	if plan.Recovery != nil {
		return plan.Recovery.HardUntil
	}
	if plan.Transfer != nil {
		return plan.Transfer.ExpiresAt
	}
	return time.Time{}
}
