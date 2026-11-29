package scheduler

import (
	"strings"
	"testing"
	"time"
)

func shardRecoveryFixture() (*ShardRecoveryNetwork, ShardRecoveryInput, time.Time) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	network := &TransferNetwork{Origin: "client", MaxUploadTargets: 4, MaxConcurrent: 4, PlanTTLSeconds: 300, MinConfidence: .7}
	for _, id := range []string{"client", "a", "b", "c"} {
		network.Endpoints = append(network.Endpoints, EndpointBandwidth{ID: id, UploadBPS: 1000, DownloadBPS: 1000, MaxConcurrent: 4})
	}
	ids := []string{"client", "a", "b", "c"}
	for _, from := range ids {
		for _, to := range ids {
			if from != to {
				network.Links = append(network.Links, LinkObservation{From: from, To: to, Path: TransferDirect, Available: true, RTTMs: 1, Confidence: 1, ObservedAt: now, ValidUntil: now.Add(5 * time.Minute)})
			}
		}
	}
	input := ShardRecoveryInput{ObjectID: "obj-1", Targets: []string{"b"}, Sources: []ShardSource{{ID: "client", Available: []ByteRange{{Offset: 0, Size: 100}}}, {ID: "a", Available: []ByteRange{{Offset: 0, Size: 100}}}}, Shards: []ByteRange{{Offset: 0, Size: 25}, {Offset: 25, Size: 25}, {Offset: 50, Size: 25}, {Offset: 75, Size: 25}}}
	return &ShardRecoveryNetwork{Transfer: network}, input, now
}

func mustShardPlan(t *testing.T, network *ShardRecoveryNetwork, input ShardRecoveryInput, now time.Time) *ShardRecoveryPlan {
	t.Helper()
	plan, err := PlanShardRecoveryAt(network, input, now)
	if err != nil {
		t.Fatalf("plan shard recovery: %v", err)
	}
	if err := ValidateShardRecoveryPlan(network, input, plan, now); err != nil {
		t.Fatalf("validate shard recovery: %v", err)
	}
	return plan
}

func TestShardRecoveryUsesClientAndDoneSourceInParallel(t *testing.T) {
	network, input, now := shardRecoveryFixture()
	plan := mustShardPlan(t, network, input, now)
	used := map[string]int{}
	for _, leg := range plan.Legs {
		used[leg.From]++
		if leg.To != "b" || leg.From == leg.To || leg.Path != TransferDirect {
			t.Fatalf("invalid leg: %+v", leg)
		}
	}
	if used["client"] == 0 || used["a"] == 0 || plan.EstimatedSeconds != .2 {
		t.Fatalf("sources were not used in parallel: used=%v plan=%+v", used, plan)
	}
}

func TestShardRecoveryCoversEveryTargetAndSupportsPartialSources(t *testing.T) {
	network, input, now := shardRecoveryFixture()
	input.Targets = []string{"b", "c"}
	input.Sources[1].Available = []ByteRange{{Offset: 50, Size: 50}}
	plan := mustShardPlan(t, network, input, now)
	coverage := map[string]uint64{}
	usedA := false
	for _, leg := range plan.Legs {
		coverage[leg.To] += leg.Size
		if leg.From == "a" {
			usedA = true
			if leg.Offset < 50 {
				t.Fatalf("partial source supplied unavailable bytes: %+v", leg)
			}
		}
	}
	if !usedA || coverage["b"] != 100 || coverage["c"] != 100 {
		t.Fatalf("incomplete multi-target coverage: %+v usedA=%t", coverage, usedA)
	}
}

func TestShardRecoveryAvoidsDirectAndRequiresRelayBudget(t *testing.T) {
	network, input, now := shardRecoveryFixture()
	for i := range network.Transfer.Links {
		link := network.Transfer.Links[i]
		network.Transfer.Links = append(network.Transfer.Links, LinkObservation{From: link.From, To: link.To, Path: TransferRelay, Available: true, RTTMs: 2, Confidence: 1, ObservedAt: now, ValidUntil: now.Add(5 * time.Minute)})
	}
	input.AvoidPaths = []string{TransferDirect}
	network.Relay = &EndpointBandwidth{ID: "master", UploadBPS: 1000, DownloadBPS: 1000, MaxConcurrent: 4}
	plan := mustShardPlan(t, network, input, now)
	for _, leg := range plan.Legs {
		if leg.Path != TransferRelay {
			t.Fatalf("avoided direct leg survived: %+v", leg)
		}
	}
	network.Relay = nil
	if _, err := PlanShardRecoveryAt(network, input, now); err == nil {
		t.Fatal("circuit plan was accepted without a relay budget")
	}
}

func TestShardRecoveryAllowsPipelinedRangesBeyondShardCount(t *testing.T) {
	network, input, now := shardRecoveryFixture()
	network.Transfer.MaxConcurrent = 2
	for i := range network.Transfer.Endpoints {
		network.Transfer.Endpoints[i].MaxConcurrent = 2
	}
	input.Shards = nil
	for i := 0; i < 40; i++ {
		input.Shards = append(input.Shards, ByteRange{Offset: uint64(i * 25), Size: 25})
	}
	for i := range input.Sources {
		input.Sources[i].Available = []ByteRange{{Offset: 0, Size: 1000}}
	}
	plan := mustShardPlan(t, network, input, now)
	if len(plan.Legs) != 40 {
		t.Fatalf("pipelined ranges were not preserved: %+v", plan)
	}
}

func TestShardRecoveryRejectsExcessConcurrency(t *testing.T) {
	network, input, now := shardRecoveryFixture()
	network.Transfer.MaxConcurrent = 1
	for i := range network.Transfer.Endpoints {
		network.Transfer.Endpoints[i].MaxConcurrent = 1
	}
	if _, err := PlanShardRecoveryAt(network, input, now); err == nil || !strings.Contains(err.Error(), "directional budgets") {
		t.Fatalf("excess endpoint concurrency accepted: %v", err)
	}
}

func TestShardRecoveryRejectsMissingNonSelfSource(t *testing.T) {
	network, input, now := shardRecoveryFixture()
	input.Targets = []string{"a"}
	input.Sources = input.Sources[1:]
	if _, err := PlanShardRecoveryAt(network, input, now); err == nil || !strings.Contains(err.Error(), "no budgeted shard source") {
		t.Fatalf("self-supply was accepted: %v", err)
	}
}

func TestShardRecoveryRejectsTampering(t *testing.T) {
	mutations := map[string]func(*ShardRecoveryPlan){
		"missing-leg": func(p *ShardRecoveryPlan) { p.Legs = p.Legs[1:] },
		"overlap":     func(p *ShardRecoveryPlan) { p.Legs[1].Offset = p.Legs[0].Offset },
		"size":        func(p *ShardRecoveryPlan) { p.Legs[0].Size++ },
		"rate":        func(p *ShardRecoveryPlan) { p.Legs[0].BPS++ },
		"estimate":    func(p *ShardRecoveryPlan) { p.EstimatedSeconds = 0 },
		"object":      func(p *ShardRecoveryPlan) { p.ObjectID = "other" },
		"version":     func(p *ShardRecoveryPlan) { p.Version++ },
		"deadline":    func(p *ShardRecoveryPlan) { p.ExpiresAt = p.ExpiresAt.Add(time.Hour) },
		"source":      func(p *ShardRecoveryPlan) { p.Legs[0].From = "unknown" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			network, input, now := shardRecoveryFixture()
			plan := mustShardPlan(t, network, input, now)
			mutate(plan)
			if err := ValidateShardRecoveryPlan(network, input, plan, now); err == nil {
				t.Fatalf("tampered plan passed validation: %+v", plan)
			}
		})
	}
}

func TestShardRecoveryRejectsInvalidInputCoverage(t *testing.T) {
	network, input, now := shardRecoveryFixture()
	input.Shards[1].Offset++
	if _, err := PlanShardRecoveryAt(network, input, now); err == nil {
		t.Fatal("input shard gap was accepted")
	}
	network, input, now = shardRecoveryFixture()
	input.Sources[1].Available = []ByteRange{{Offset: 0, Size: 60}, {Offset: 50, Size: 50}}
	if _, err := PlanShardRecoveryAt(network, input, now); err == nil {
		t.Fatal("overlapping source coverage was accepted")
	}
}
