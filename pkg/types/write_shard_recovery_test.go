package types

import "testing"

func shardRecoveryTypeFixture() (PlanWriteChunkRequest, WriteChunkPlan) {
	req, plan := pathRecoveryPlanFixture()
	plan.Recovery.CompletedNodes = []uint64{1}
	plan.Transfer.UploadTargets = []uint64{2}
	plan.Transfer.Legs = []WriteTransferLeg{{ToNodeID: 2, Path: "circuit", BPS: 1}}
	plan.Recovery.Shards = &WriteShardPlan{Version: WriteShardRecoveryVersion, ExpiresAt: plan.Transfer.ExpiresAt, EstimatedSeconds: 1, Legs: []WriteShardLeg{
		{FromNodeID: 0, ToNodeID: 2, Offset: 0, Size: 4, Path: "circuit", BPS: 1},
		{FromNodeID: 1, ToNodeID: 2, Offset: 4, Size: 4, Path: "circuit", BPS: 1},
	}}
	return req, plan
}

func TestWriteShardRecoveryValidation(t *testing.T) {
	req, plan := shardRecoveryTypeFixture()
	if err := ValidateWriteChunkPlan(req, plan); err != nil {
		t.Fatalf("client and done source were rejected: %v", err)
	}
	plan.Recovery.Shards = nil
	if err := ValidateWriteChunkPlan(req, plan); err != nil {
		t.Fatalf("legacy path recovery changed: %v", err)
	}
}

func TestWriteShardRecoveryRejectsInvalidGeometry(t *testing.T) {
	mutations := map[string]func(*WriteChunkPlan){
		"initial": func(p *WriteChunkPlan) { p.Layout.Epoch = 1; p.Recovery.Epoch = 1; p.Recovery.Attempts = 0 },
		"legacy-cause": func(p *WriteChunkPlan) {
			p.Recovery.AvoidPaths = nil
			p.Recovery.FailedNodes = []uint64{3}
			p.Recovery.Excluded = []uint64{3}
		},
		"without-transfer":  func(p *WriteChunkPlan) { p.Transfer = nil },
		"version":           func(p *WriteChunkPlan) { p.Recovery.Shards.Version++ },
		"zero-estimate":     func(p *WriteChunkPlan) { p.Recovery.Shards.EstimatedSeconds = 0 },
		"negative-estimate": func(p *WriteChunkPlan) { p.Recovery.Shards.EstimatedSeconds = -1 },
		"deadline":          func(p *WriteChunkPlan) { p.Recovery.Shards.ExpiresAt = p.Recovery.Shards.ExpiresAt.Add(1) },
		"missing-legs":      func(p *WriteChunkPlan) { p.Recovery.Shards.Legs = nil },
		"target-completed":  func(p *WriteChunkPlan) { p.Recovery.Shards.Legs[1].ToNodeID = 1 },
		"outside-source":    func(p *WriteChunkPlan) { p.Recovery.Shards.Legs[1].FromNodeID = 3 },
		"self-source":       func(p *WriteChunkPlan) { p.Recovery.Shards.Legs[1].FromNodeID = 2 },
		"gap":               func(p *WriteChunkPlan) { p.Recovery.Shards.Legs[0].Size = 2 },
		"overlap":           func(p *WriteChunkPlan) { p.Recovery.Shards.Legs[1].Offset = 2 },
		"out-of-bounds":     func(p *WriteChunkPlan) { p.Recovery.Shards.Legs[1].Offset = 6 },
		"zero-size":         func(p *WriteChunkPlan) { p.Recovery.Shards.Legs[0].Size = 0 },
		"negative-offset":   func(p *WriteChunkPlan) { p.Recovery.Shards.Legs[0].Offset = -1 },
		"avoided-path":      func(p *WriteChunkPlan) { p.Recovery.Shards.Legs[0].Path = "direct" },
		"zero-rate":         func(p *WriteChunkPlan) { p.Recovery.Shards.Legs[0].BPS = 0 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			req, plan := shardRecoveryTypeFixture()
			mutate(&plan)
			if err := ValidateWriteChunkPlan(req, plan); err == nil {
				t.Fatalf("invalid shard recovery accepted: %+v", plan.Recovery.Shards)
			}
		})
	}
}
