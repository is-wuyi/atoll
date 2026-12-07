package meta

import (
	"errors"
	"testing"
	"time"

	"atoll/pkg/types"
)

func TestInitialShardSwarmPersistsAndAuthorizesPeerSource(t *testing.T) {
	s, nodes := writeTestStore(t)
	if err := s.EnableTransferPlanning(); err != nil {
		t.Fatal(err)
	}
	for _, id := range nodes[:2] {
		if err := s.SetNodePlacementProfile(NodePlacementProfile{NodeID: id, UploadBPS: 1000, DownloadBPS: 1000, MaxTransferConcurrency: 4}); err != nil {
			t.Fatal(err)
		}
	}
	u := beginWriteTest(t, s, RootID, "initial-swarm", 8, false)
	req, plan := writeChoice(u, 0, []byte("abcdefgh"), nodes[:2], nodes[:2])
	plan.Recovery = &types.WriteRecovery{Epoch: 1, HardUntil: time.Now().Add(time.Minute)}
	plan.Transfer = &types.WriteTransferPlan{UploadTargets: []uint64{nodes[0], nodes[1]}, ExpiresAt: plan.Recovery.HardUntil}
	plan.Transfer.UploadTargets = []uint64{nodes[0], nodes[1]}
	plan.Transfer.Legs = []types.WriteTransferLeg{{ToNodeID: nodes[0], Path: "circuit", BPS: 100}, {ToNodeID: nodes[1], Path: "circuit", BPS: 100}}
	plan.Shards = &types.WriteShardPlan{Version: types.WriteShardSwarmVersion, ExpiresAt: plan.Recovery.HardUntil, EstimatedSeconds: 1, Legs: []types.WriteShardLeg{
		{FromNodeID: 0, ToNodeID: nodes[0], Offset: 0, Size: 4, Path: "circuit", BPS: 100},
		{FromNodeID: 0, ToNodeID: nodes[1], Offset: 4, Size: 4, Path: "circuit", BPS: 100},
		{FromNodeID: nodes[0], ToNodeID: nodes[1], Offset: 0, Size: 4, Path: "circuit", BPS: 100, SourceEpoch: 1},
		{FromNodeID: nodes[1], ToNodeID: nodes[0], Offset: 4, Size: 4, Path: "circuit", BPS: 100, SourceEpoch: 1},
	}}
	snapshot, err := s.AutonomySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := types.ValidateWriteChunkPlan(req, plan); err != nil {
		t.Fatalf("fixture plan invalid: %v", err)
	}
	if _, _, err := s.ReserveWriteChunk(WriteActor{}, req, plan, snapshot.ProfileRevision, time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	stored, err := s.WriteShardRecoveryForObject(plan.Object.ID)
	if err != nil || stored == nil || stored.Version != types.WriteShardSwarmVersion {
		t.Fatalf("initial swarm was not persisted: %+v %v", stored, err)
	}
	loads, err := s.WriteTransferLoads(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if loads[nodes[0]].Uploads != 1 || loads[nodes[1]].Uploads != 1 || loads[nodes[0]].Downloads != 2 || loads[nodes[1]].Downloads != 2 {
		t.Fatalf("initial swarm budgets were not charged by direction: %+v", loads)
	}
}

func TestInitialShardSwarmRejectsDuplicateClientRange(t *testing.T) {
	s, nodes := writeTestStore(t)
	if err := s.EnableTransferPlanning(); err != nil {
		t.Fatal(err)
	}
	for _, id := range nodes[:2] {
		if err := s.SetNodePlacementProfile(NodePlacementProfile{NodeID: id, UploadBPS: 1000, DownloadBPS: 1000, MaxTransferConcurrency: 4}); err != nil {
			t.Fatal(err)
		}
	}
	u := beginWriteTest(t, s, RootID, "duplicate-swarm", 8, false)
	req, plan := writeChoice(u, 0, []byte("abcdefgh"), nodes[:2], nodes[:2])
	plan.Recovery = &types.WriteRecovery{Epoch: 1, HardUntil: time.Now().Add(time.Minute)}
	plan.Transfer = &types.WriteTransferPlan{UploadTargets: []uint64{nodes[0], nodes[1]}, ExpiresAt: plan.Recovery.HardUntil}
	plan.Transfer.Legs = []types.WriteTransferLeg{{ToNodeID: nodes[0], Path: "circuit", BPS: 100}, {ToNodeID: nodes[1], Path: "circuit", BPS: 100}}
	plan.Shards = &types.WriteShardPlan{Version: types.WriteShardSwarmVersion, ExpiresAt: plan.Recovery.HardUntil, EstimatedSeconds: 1, Legs: []types.WriteShardLeg{
		{FromNodeID: 0, ToNodeID: nodes[0], Offset: 0, Size: 8, Path: "circuit", BPS: 100},
		{FromNodeID: 0, ToNodeID: nodes[1], Offset: 0, Size: 8, Path: "circuit", BPS: 100},
	}}
	if err := types.ValidateWriteChunkPlan(req, plan); err == nil {
		t.Fatal("duplicated full-object client upload was accepted as a swarm")
	}
}

func TestInitialShardSwarmRejectsTamperedRangeProof(t *testing.T) {
	s, nodes := writeTestStore(t)
	if err := s.EnableTransferPlanning(); err != nil {
		t.Fatal(err)
	}
	for _, id := range nodes[:2] {
		if err := s.SetNodePlacementProfile(NodePlacementProfile{NodeID: id, UploadBPS: 1000, DownloadBPS: 1000, MaxTransferConcurrency: 4}); err != nil {
			t.Fatal(err)
		}
	}
	u := beginWriteTest(t, s, RootID, "tampered-swarm", 8, false)
	req, plan := writeChoice(u, 0, []byte("abcdefgh"), nodes[:2], nodes[:2])
	plan.Recovery = &types.WriteRecovery{Epoch: 1, HardUntil: time.Now().Add(time.Minute)}
	plan.Transfer = &types.WriteTransferPlan{UploadTargets: []uint64{nodes[0], nodes[1]}, ExpiresAt: plan.Recovery.HardUntil}
	plan.Transfer.Legs = []types.WriteTransferLeg{{ToNodeID: nodes[0], Path: "circuit", BPS: 100}, {ToNodeID: nodes[1], Path: "circuit", BPS: 100}}
	plan.Shards = &types.WriteShardPlan{Version: types.WriteShardSwarmVersion, ExpiresAt: plan.Recovery.HardUntil, EstimatedSeconds: 1, Legs: []types.WriteShardLeg{
		{FromNodeID: 0, ToNodeID: nodes[0], Offset: 0, Size: 4, Path: "circuit", BPS: 100},
		{FromNodeID: 0, ToNodeID: nodes[1], Offset: 4, Size: 4, Path: "circuit", BPS: 100},
		{FromNodeID: nodes[0], ToNodeID: nodes[1], Offset: 0, Size: 4, Path: "circuit", BPS: 100, SourceEpoch: 1},
		{FromNodeID: nodes[1], ToNodeID: nodes[0], Offset: 4, Size: 4, Path: "circuit", BPS: 100, SourceEpoch: 1},
	}}
	snapshot, err := s.AutonomySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := types.ValidateWriteChunkPlan(req, plan); err != nil {
		t.Fatalf("fixture plan invalid: %v", err)
	}
	if _, _, err := s.ReserveWriteChunk(WriteActor{}, req, plan, snapshot.ProfileRevision, time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	report := types.WriteShardCoverageReport{ObjectID: plan.Object.ID, NodeID: nodes[0], Epoch: 1, Ranges: []types.WriteShardProof{{Offset: 0, Size: 4, Checksum: types.CRC32C([]byte("abcd"))}}}
	if err := s.RecordWriteShardCoverage(report, time.Now()); err != nil {
		t.Fatal(err)
	}
	report.Ranges[0].Checksum ^= 1
	if err := s.RecordWriteShardCoverage(report, time.Now()); !errors.Is(err, ErrWritePlanConflict) {
		t.Fatalf("tampered range proof was accepted: %v", err)
	}
}
