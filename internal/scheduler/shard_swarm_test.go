package scheduler

import (
	"strconv"
	"testing"
	"time"
)

func TestPlanShardSwarmUsesDistinctClientIngressAndPeerCompletion(t *testing.T) {
	now := time.Now()
	network := masterSwarmTestNetwork([]uint64{2, 3}, now)
	input := ShardRecoveryInput{ObjectID: "42", Targets: []string{"2", "3"}, Sources: []ShardSource{{ID: "client", Available: []ByteRange{{Size: 100000}}}}, Shards: []ByteRange{{Offset: 0, Size: 65536}, {Offset: 65536, Size: 34464}}}
	plan, err := PlanShardSwarmAt(network, input, 1, now)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	t.Logf("legs=%+v", plan.Legs)
	clientRanges := map[uint64]string{}
	for _, leg := range plan.Legs {
		if leg.From == "client" {
			if previous, exists := clientRanges[leg.Offset]; exists {
				t.Fatalf("client range duplicated: %s and %s", previous, leg.To)
			}
			clientRanges[leg.Offset] = leg.To
		}
	}
	if len(clientRanges) != 2 || clientRanges[0] == clientRanges[65536] {
		t.Fatalf("client ranges did not use two distinct ingress nodes: %v", clientRanges)
	}
	if err := ValidateShardSwarmPlan(network, input, plan, now); err != nil {
		t.Fatalf("validation: %v", err)
	}
}

func TestShardSwarmBudgetsAllFourCircuitConnectionsTogether(t *testing.T) {
	now := time.Now()
	network := masterSwarmTestNetwork([]uint64{2, 3}, now)
	input := ShardRecoveryInput{ObjectID: "42", Targets: []string{"2", "3"}, Sources: []ShardSource{{ID: "client", Available: []ByteRange{{Size: 100000}}}}, Shards: []ByteRange{{Size: 65536}, {Offset: 65536, Size: 34464}}}
	network.Relay.MaxConcurrent = 5
	network.Relay.InFlightConcurrent = 1
	network.Relay.InFlightUploadBPS = 100000
	plan, err := PlanShardSwarmAt(network, input, 1, now)
	if err != nil || len(plan.Legs) != 4 {
		t.Fatalf("four remaining slots: plan=%+v err=%v", plan, err)
	}
	for _, leg := range plan.Legs {
		if want := (network.Relay.UploadBPS - network.Relay.InFlightUploadBPS) / 4; leg.Path != TransferRelay || leg.BPS != want {
			t.Fatalf("circuit leg ignored reserved uplink: leg=%+v want=%d B/s", leg, want)
		}
	}
	network.Relay.InFlightConcurrent++
	if _, err := PlanShardSwarmAt(network, input, 1, now); err == nil {
		t.Fatal("the entire graph has four circuit connections, not three")
	}
	if err := ValidateShardSwarmPlan(network, input, plan, now); err == nil {
		t.Fatal("validator did not recheck the shared relay reservation")
	}
}

func TestShardRecoveryStillRejectsGapsInObjectGeometry(t *testing.T) {
	network, input, now := shardRecoveryFixture()
	input.Shards = append(input.Shards[:1], input.Shards[2:]...)
	if _, err := PlanShardRecoveryAt(network, input, now); err == nil {
		t.Fatal("a sparse selection is not a full recovery object")
	}
}

func masterSwarmTestNetwork(ids []uint64, now time.Time) *ShardRecoveryNetwork {
	network := &TransferNetwork{Origin: "client", MaxUploadTargets: 4, MaxConcurrent: 4, PlanTTLSeconds: 300, MinConfidence: .7}
	names := []string{"client"}
	for _, id := range ids {
		names = append(names, strconv.FormatUint(id, 10))
	}
	for _, id := range names {
		network.Endpoints = append(network.Endpoints, EndpointBandwidth{ID: id, UploadBPS: 1 << 20, DownloadBPS: 4 << 20, MaxConcurrent: 4})
	}
	for _, from := range names {
		for _, to := range names {
			if from != to {
				network.Links = append(network.Links, LinkObservation{From: from, To: to, Path: "circuit", Available: true, RTTMs: 1, Confidence: 1, ObservedAt: now, ValidUntil: now.Add(5 * time.Minute)})
			}
		}
	}
	return &ShardRecoveryNetwork{Transfer: network, Relay: &EndpointBandwidth{ID: "master", UploadBPS: 1 << 20, DownloadBPS: 4 << 20, MaxConcurrent: 4}}
}
