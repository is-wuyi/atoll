package master

import (
	"strconv"
	"testing"
	"time"

	"atoll/internal/scheduler"
	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

func masterShardRecoveryNetwork(nodeIDs []uint64, now time.Time) *scheduler.ShardRecoveryNetwork {
	network := &scheduler.TransferNetwork{Origin: "client", MaxUploadTargets: 4, MaxConcurrent: 4, PlanTTLSeconds: 300, MinConfidence: .7}
	ids := []string{"client"}
	for _, id := range nodeIDs {
		ids = append(ids, strconv.FormatUint(id, 10))
	}
	for _, id := range ids {
		network.Endpoints = append(network.Endpoints, scheduler.EndpointBandwidth{ID: id, UploadBPS: 1000, DownloadBPS: 1000, MaxConcurrent: 4})
	}
	for _, from := range ids {
		for _, to := range ids {
			if from != to {
				network.Links = append(network.Links, scheduler.LinkObservation{From: from, To: to, Path: "circuit", Available: true, RTTMs: 1, Confidence: 1, ObservedAt: now, ValidUntil: now.Add(5 * time.Minute)})
			}
		}
	}
	return &scheduler.ShardRecoveryNetwork{Transfer: network, Relay: &scheduler.EndpointBandwidth{ID: "master", UploadBPS: 1000, DownloadBPS: 1000, MaxConcurrent: 4}}
}

func TestMasterShardRecoveryPlanPreservesAcceptedGeometry(t *testing.T) {
	f := newWritePathRecoveryHTTPFixture(t)
	old := f.plan
	old.Layout.Epoch = 2
	old.Object.LogicalSize, old.Object.StoredSize = 100000, 100000
	old.Recovery.Epoch = 2
	old.Recovery.Attempts = 1
	old.Recovery.OperationID = "shard-recovery-test"
	old.Recovery.RequestHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	old.Recovery.AvoidPaths = []string{string(peerhttp.PathDirect)}
	completed := []uint64{f.nodes[0]}
	now := time.Now()
	old.Transfer.ExpiresAt = now.Add(5 * time.Minute)
	old.Transfer.UploadTargets = []uint64{f.nodes[1]}
	old.Transfer.Legs = []types.WriteTransferLeg{{ToNodeID: f.nodes[1], Path: "circuit", BPS: 100}}
	shards, err := planWriteShardRecoveryAt(masterShardRecoveryNetwork(f.nodes, now), old, completed, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(shards.Legs) != 2 || !shards.ExpiresAt.Equal(old.Transfer.ExpiresAt) {
		t.Fatalf("wrong shard plan: %+v", shards)
	}
	used := map[uint64]bool{}
	for _, leg := range shards.Legs {
		used[leg.FromNodeID] = true
		if leg.ToNodeID != f.nodes[1] || leg.Path != "circuit" {
			t.Fatalf("invalid shard leg: %+v", leg)
		}
	}
	if !used[0] || !used[f.nodes[0]] {
		t.Fatalf("client and done source were not both selected: %+v", shards.Legs)
	}
	choice := old
	choice.Recovery.CompletedNodes = completed
	choice.Recovery.Shards = shards
	geometry := types.PlanWriteChunkRequest{WriteBinding: types.WriteBinding{UploadID: f.upload.ID, PlanID: f.upload.PlanID, Revision: f.upload.Revision}, Index: old.Index, LogicalSize: 100000, StoredSize: 100000, Encoding: types.PlainEncoding, Checksum: old.Object.Checksum}
	if err := types.ValidateWriteChunkPlan(geometry, choice); err != nil {
		t.Fatalf("scheduler output is not persistable: %v", err)
	}
}

func TestMasterShardRecoveryUsesVerifiedPartialCoverage(t *testing.T) {
	f := newWritePathRecoveryHTTPFixture(t)
	old := f.plan
	old.Layout.Epoch = 2
	old.Object.LogicalSize, old.Object.StoredSize = 100000, 100000
	old.Recovery.Epoch = 2
	old.Recovery.Attempts = 1
	old.Recovery.AvoidPaths = []string{string(peerhttp.PathDirect)}
	partialID := uint64(99)
	old.Layout.Nodes = append(old.Layout.Nodes, partialID)
	old.Confirmations = append(old.Confirmations, partialID)
	old.RequiredConfirmations = 3
	old.Transfer.ExpiresAt = time.Now().Add(1000 * time.Second)
	completed := []uint64{f.nodes[0]}
	coverage := []VerifiedShardCoverage{{NodeID: partialID, Ranges: []types.WriteShardRange{{Offset: 65536, Size: 34464}}}}
	nodes := append(append([]uint64(nil), f.nodes...), partialID)
	network := masterShardRecoveryNetwork(nodes, time.Now())
	network.Transfer.PlanTTLSeconds = 1000
	for i := range network.Transfer.Endpoints {
		if network.Transfer.Endpoints[i].ID == "99" {
			network.Transfer.Endpoints[i].UploadBPS = 4000
		}
	}
	shards, err := planWriteShardRecoveryWithCoverageAt(network, old, completed, coverage, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	usedPartial := false
	for _, leg := range shards.Legs {
		if leg.FromNodeID == partialID {
			usedPartial = true
			if leg.ToNodeID == partialID || leg.Offset != 65536 {
				t.Fatalf("partial source supplied an invalid range: %+v", leg)
			}
		}
	}
	if !usedPartial {
		t.Fatalf("verified partial source was not selected: %+v", shards.Legs)
	}
	coverage[0].Ranges = []types.WriteShardRange{{Offset: 0, Size: 50000}, {Offset: 40000, Size: 50000}}
	if _, err := planWriteShardRecoveryWithCoverageAt(network, old, completed, coverage, time.Now()); err == nil {
		t.Fatal("overlapping verified coverage accepted")
	}
}

func TestShardRecoveryInputRejectsOutsideCompletedSource(t *testing.T) {
	f := newWritePathRecoveryHTTPFixture(t)
	if _, err := shardRecoveryInput(f.plan, []uint64{999}); err == nil {
		t.Fatal("outside completed source accepted")
	}
}
