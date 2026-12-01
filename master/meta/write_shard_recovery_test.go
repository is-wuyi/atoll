package meta

import (
	"errors"
	"testing"
	"time"

	"atoll/pkg/types"
)

func shardRecoveryMetaFixture(t *testing.T, done bool) (*Store, []uint64, types.WriteUpload, types.WriteChunkPlan, types.RecoverWriteChunkRequest, types.WriteChunkPlan, uint64, time.Time) {
	t.Helper()
	s, nodes, u, old, req, choice, revision, now := pathRecoveryMetaFixture(t)
	if done {
		descriptor, err := s.ObjectIntegrity(old.Object.ID)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := s.MarkVerifiedObjectDone(descriptor, nodes[0]); err != nil || !ok {
			t.Fatalf("complete source rejected: marked=%v err=%v", ok, err)
		}
		choice.Recovery.CompletedNodes = []uint64{nodes[0]}
		choice.Transfer.UploadTargets = []uint64{nodes[1]}
		choice.Transfer.Legs = []types.WriteTransferLeg{{ToNodeID: nodes[1], Path: "circuit", BPS: 100}}
	}
	choice.Recovery.Shards = &types.WriteShardPlan{Version: types.WriteShardRecoveryVersion, ExpiresAt: choice.Transfer.ExpiresAt, EstimatedSeconds: 1}
	return s, nodes, u, old, req, choice, revision, now
}

func TestWriteShardRecoveryForObjectInitialPlanIsEmpty(t *testing.T) {
	s, nodes := writeTestStore(t)
	u := beginWriteTest(t, s, RootID, "initial-without-recovery", 8, false)
	req, plan := writeChoice(u, 0, []byte("abcdefgh"), nodes[:2], nodes[:2])
	plan.Recovery = nil
	snapshot, err := s.AutonomySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ReserveWriteChunk(WriteActor{}, req, plan, snapshot.ProfileRevision, time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	shards, err := s.WriteShardRecoveryForObject(plan.Object.ID)
	if err != nil || shards != nil {
		t.Fatalf("initial plan must have no shard plan: %+v %v", shards, err)
	}
}

func TestShardRecoveryPersistsClientAndDoneSources(t *testing.T) {
	s, nodes, u, old, req, choice, revision, now := shardRecoveryMetaFixture(t, true)
	choice.Recovery.Shards.Legs = []types.WriteShardLeg{
		{FromNodeID: 0, ToNodeID: nodes[1], Offset: 0, Size: 32, Path: "circuit", BPS: 100},
		{FromNodeID: nodes[0], ToNodeID: nodes[1], Offset: 32, Size: 32, Path: "circuit", BPS: 100},
	}
	out, chunk, err := s.RecoverWriteChunk(WriteActor{}, req, old, choice, revision, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Recovery.Shards.Legs) != 2 || out.Recovery.Shards.Legs[1].FromNodeID != nodes[0] || !types.ContainsUint64(chunk.Done, nodes[0]) {
		t.Fatalf("done source was not preserved: %+v %+v", out.Recovery.Shards, chunk)
	}
	replayed, _, err := s.RecoverWriteChunk(WriteActor{}, req, old, choice, revision, time.Hour, now)
	if err != nil || !sameRecoveryPlan(replayed, out) {
		t.Fatalf("shard recovery replay differs: %+v %v", replayed, err)
	}
	current, err := s.GetPlannedWrite(WriteActor{}, writeBinding(u), now)
	if err != nil || current.Chunks[0].Recovery.Shards == nil {
		t.Fatalf("persisted shard plan missing: %+v %v", current, err)
	}
	forObject, err := s.WriteShardRecoveryForObject(old.Object.ID)
	if err != nil || forObject == nil || len(forObject.Legs) != 2 {
		t.Fatalf("object shard plan missing: %+v %v", forObject, err)
	}
	if retired, _ := s.ListRetirements(); len(retired) != 0 {
		t.Fatalf("done source was retired: %+v", retired)
	}
	loads, err := s.WriteTransferLoads(now)
	if err != nil {
		t.Fatal(err)
	}
	if loads[nodes[1]].DownloadBPS != 200 || loads[nodes[1]].Downloads != 2 || loads[nodes[0]].UploadBPS != 100 || loads[nodes[0]].Uploads != 1 {
		t.Fatalf("shard loads were missing or double-counted: %+v", loads)
	}
}

func TestShardRecoveryCountsSharedConnectionsNotRanges(t *testing.T) {
	s, nodes, _, old, req, choice, revision, now := shardRecoveryMetaFixture(t, true)
	for i := 0; i < 8; i++ {
		from := uint64(0)
		if i%2 == 1 {
			from = nodes[0]
		}
		choice.Recovery.Shards.Legs = append(choice.Recovery.Shards.Legs, types.WriteShardLeg{FromNodeID: from, ToNodeID: nodes[1], Offset: int64(i * 8), Size: 8, Path: "circuit", BPS: 100})
	}
	if _, _, err := s.RecoverWriteChunk(WriteActor{}, req, old, choice, revision, time.Hour, now); err != nil {
		t.Fatalf("pipelined ranges exceeded the connection budget: %v", err)
	}
	loads, err := s.WriteTransferLoads(now)
	if err != nil {
		t.Fatal(err)
	}
	if loads[nodes[1]].Downloads != 2 || loads[nodes[1]].DownloadBPS != 200 || loads[nodes[0]].Uploads != 1 || loads[nodes[0]].UploadBPS != 100 {
		t.Fatalf("ranges were charged as independent connections: %+v", loads)
	}
}

func TestShardRecoveryBudgetRejectsOversubscription(t *testing.T) {
	s, nodes, _, old, req, choice, revision, now := shardRecoveryMetaFixture(t, true)
	if err := s.SetNodePlacementProfile(NodePlacementProfile{NodeID: nodes[1], UploadBPS: 1000, DownloadBPS: 150, MaxTransferConcurrency: 4}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := s.AutonomySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	revision = snapshot.ProfileRevision
	choice.Recovery.Shards.Legs = []types.WriteShardLeg{
		{FromNodeID: 0, ToNodeID: nodes[1], Offset: 0, Size: 32, Path: "circuit", BPS: 100},
		{FromNodeID: nodes[0], ToNodeID: nodes[1], Offset: 32, Size: 32, Path: "circuit", BPS: 100},
	}
	if _, _, err := s.RecoverWriteChunk(WriteActor{}, req, old, choice, revision, time.Hour, now); !errors.Is(err, ErrWriteBudget) {
		t.Fatalf("shard download oversubscription accepted: %v", err)
	}
}

func TestShardRecoveryRejectsUnverifiedSources(t *testing.T) {
	s, nodes, u, old, req, choice, revision, now := shardRecoveryMetaFixture(t, false)
	choice.Recovery.Shards.Legs = []types.WriteShardLeg{
		{FromNodeID: 0, ToNodeID: nodes[0], Offset: 0, Size: 32, Path: "circuit", BPS: 100},
		{FromNodeID: nodes[1], ToNodeID: nodes[0], Offset: 32, Size: 32, Path: "circuit", BPS: 100},
		{FromNodeID: 0, ToNodeID: nodes[1], Offset: 0, Size: 32, Path: "circuit", BPS: 100},
		{FromNodeID: nodes[0], ToNodeID: nodes[1], Offset: 32, Size: 32, Path: "circuit", BPS: 100},
	}
	if _, _, err := s.RecoverWriteChunk(WriteActor{}, req, old, choice, revision, time.Hour, now); !errors.Is(err, ErrWritePlanConflict) {
		t.Fatalf("unverified source accepted: %v", err)
	}
	current, err := s.GetPlannedWrite(WriteActor{}, writeBinding(u), now)
	if err != nil || current.Chunks[0].Recovery.Attempts != 0 {
		t.Fatalf("rejected shard recovery consumed an attempt: %+v %v", current, err)
	}
}

func TestShardRecoveryUsesOnlyPersistedRangeProofs(t *testing.T) {
	s, nodes, u, old, req, choice, revision, now := shardRecoveryMetaFixture(t, false)
	choice.Recovery.Shards.Legs = nil
	for _, target := range nodes[:2] {
		choice.Recovery.Shards.Legs = append(choice.Recovery.Shards.Legs,
			types.WriteShardLeg{FromNodeID: 0, ToNodeID: target, Offset: 0, Size: 32, Path: "circuit", BPS: 100},
			types.WriteShardLeg{FromNodeID: 0, ToNodeID: target, Offset: 32, Size: 32, Path: "circuit", BPS: 100})
	}
	current, _, err := s.RecoverWriteChunk(WriteActor{}, req, old, choice, revision, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	proof := types.WriteShardCoverageReport{ObjectID: old.Object.ID, NodeID: nodes[1], Epoch: current.Recovery.Epoch, Ranges: []types.WriteShardProof{{Offset: 32, Size: 32, Checksum: 1234}}}
	if err := s.RecordWriteShardCoverage(proof, now); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordWriteShardCoverage(proof, now); err != nil {
		t.Fatalf("identical proof replay rejected: %v", err)
	}
	conflict := proof
	conflict.Ranges = append([]types.WriteShardProof(nil), proof.Ranges...)
	conflict.Ranges[0].Checksum++
	if err := s.RecordWriteShardCoverage(conflict, now); !errors.Is(err, ErrWritePlanConflict) {
		t.Fatalf("conflicting proof replay accepted: %v", err)
	}
	next := current
	next.Layout.Epoch++
	recovery := *current.Recovery
	next.Recovery = &recovery
	shards := *current.Recovery.Shards
	recovery.Shards = &shards
	next.Recovery.Epoch = next.Layout.Epoch
	next.Recovery.Attempts++
	next.Recovery.OperationID = "partial-source"
	nextReq := types.RecoverWriteChunkRequest{WriteBinding: writeBinding(u), Index: old.Index, ExpectedEpoch: current.Layout.Epoch, OpID: next.Recovery.OperationID, AvoidPaths: []string{"direct"}}
	next.Recovery.RequestHash = RecoveryRequestHash(nextReq)
	next.Recovery.Shards.Legs = []types.WriteShardLeg{
		{FromNodeID: 0, ToNodeID: nodes[0], Offset: 0, Size: 32, Path: "circuit", BPS: 100},
		{FromNodeID: nodes[1], ToNodeID: nodes[0], Offset: 32, Size: 32, Path: "circuit", BPS: 100, SourceEpoch: current.Layout.Epoch},
		{FromNodeID: 0, ToNodeID: nodes[1], Offset: 0, Size: 32, Path: "circuit", BPS: 100},
		{FromNodeID: 0, ToNodeID: nodes[1], Offset: 32, Size: 32, Path: "circuit", BPS: 100},
	}
	if _, _, err := s.RecoverWriteChunk(WriteActor{}, nextReq, current, next, revision, time.Hour, now); err != nil {
		t.Fatalf("verified partial source rejected: %v", err)
	}
	coverage, err := s.WriteShardCoverageBefore(old.Object.ID, next.Layout.Epoch)
	if err != nil || len(coverage) != 1 || coverage[0].Epoch != current.Layout.Epoch {
		t.Fatalf("persisted coverage missing: %+v %v", coverage, err)
	}
	bad := next
	badLayout := next.Layout
	badLayout.Epoch++
	bad.Layout = badLayout
	badRecovery := *next.Recovery
	bad.Recovery = &badRecovery
	bad.Recovery.Epoch = bad.Layout.Epoch
	bad.Recovery.Attempts++
	bad.Recovery.OperationID = "unproven-source"
	badReq := types.RecoverWriteChunkRequest{WriteBinding: writeBinding(u), Index: old.Index, ExpectedEpoch: next.Layout.Epoch, OpID: bad.Recovery.OperationID, AvoidPaths: []string{"direct"}}
	bad.Recovery.RequestHash = RecoveryRequestHash(badReq)
	badShards := *next.Recovery.Shards
	badShards.Legs = append([]types.WriteShardLeg(nil), next.Recovery.Shards.Legs...)
	badShards.Legs[1].SourceEpoch++
	bad.Recovery.Shards = &badShards
	if _, _, err := s.RecoverWriteChunk(WriteActor{}, badReq, next, bad, revision, time.Hour, now); !errors.Is(err, ErrWritePlanConflict) {
		t.Fatalf("source from a different epoch accepted: %v", err)
	}
}

func TestRecoverWriteChunkRetainsOfflineDoneSource(t *testing.T) {
	s, nodes, _, old, req, choice, revision, now := shardRecoveryMetaFixture(t, true)
	backdateHeartbeatTest(t, s, nodes[0], time.Hour)
	choice.Recovery.Shards.Legs = []types.WriteShardLeg{
		{FromNodeID: 0, ToNodeID: nodes[1], Offset: 0, Size: 32, Path: "circuit", BPS: 100},
		{FromNodeID: 0, ToNodeID: nodes[1], Offset: 32, Size: 32, Path: "circuit", BPS: 100},
	}
	out, chunk, err := s.RecoverWriteChunk(WriteActor{}, req, old, choice, revision, time.Hour, now)
	if err != nil {
		t.Fatalf("offline done source blocked recovery persistence: %v", err)
	}
	if out.Recovery.Epoch != old.Recovery.Epoch+1 || !types.ContainsUint64(chunk.Done, nodes[0]) || !types.SameUint64Set(out.Layout.Nodes, old.Layout.Nodes) || !types.SameUint64Set(out.Confirmations, old.Confirmations) {
		t.Fatalf("offline done source changed accepted state: %+v %+v", out, chunk)
	}
}

func TestShardRecoveryRejectsEstimateBeyondRemainingLease(t *testing.T) {
	s, nodes, _, old, req, choice, revision, now := shardRecoveryMetaFixture(t, true)
	choice.Recovery.Shards.EstimatedSeconds = choice.Recovery.Shards.ExpiresAt.Sub(now).Seconds() + 1
	choice.Recovery.Shards.Legs = []types.WriteShardLeg{
		{FromNodeID: 0, ToNodeID: nodes[1], Offset: 0, Size: 32, Path: "circuit", BPS: 100},
		{FromNodeID: nodes[0], ToNodeID: nodes[1], Offset: 32, Size: 32, Path: "circuit", BPS: 100},
	}
	if _, _, err := s.RecoverWriteChunk(WriteActor{}, req, old, choice, revision, time.Hour, now); !errors.Is(err, ErrWritePlanConflict) {
		t.Fatalf("expired shard estimate accepted: %v", err)
	}
}

func TestShardRecoveryRetriesLateTargetCompletion(t *testing.T) {
	s, nodes, _, old, req, choice, revision, now := shardRecoveryMetaFixture(t, false)
	descriptor, err := s.ObjectIntegrity(old.Object.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.MarkVerifiedObjectDone(descriptor, nodes[1]); err != nil || !ok {
		t.Fatalf("complete target rejected: marked=%v err=%v", ok, err)
	}
	choice.Recovery.Shards.Legs = []types.WriteShardLeg{
		{FromNodeID: 0, ToNodeID: nodes[0], Offset: 0, Size: 32, Path: "circuit", BPS: 100},
		{FromNodeID: nodes[1], ToNodeID: nodes[0], Offset: 32, Size: 32, Path: "circuit", BPS: 100},
		{FromNodeID: 0, ToNodeID: nodes[1], Offset: 0, Size: 32, Path: "circuit", BPS: 100},
		{FromNodeID: nodes[0], ToNodeID: nodes[1], Offset: 32, Size: 32, Path: "circuit", BPS: 100},
	}
	if _, _, err := s.RecoverWriteChunk(WriteActor{}, req, old, choice, revision, time.Hour, now); !errors.Is(err, ErrWriteRecoveryRetry) {
		t.Fatalf("late target completion was not retried: %v", err)
	}
}
