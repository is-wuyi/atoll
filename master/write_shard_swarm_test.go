package master

import (
	"errors"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"atoll/internal/scheduler"
	"atoll/pkg/types"
)

func newInitialShardSwarmFixture(t *testing.T, size int, features string) *writePathRecoveryHTTPFixture {
	t.Helper()
	f := newWritePathRecoveryHTTPFixtureSize(t, 1)
	f.srv.writePlanner.config.RelayBudget = types.TransferBudget{UploadBPS: 1 << 20, DownloadBPS: 4 << 20, MaxConcurrent: 4}
	f.addCircuitObservations(t)
	begin := types.BeginWriteRequest{Path: "/initial-shard-swarm", Size: int64(size), OpID: "begin-initial-shard-swarm"}
	var started types.BeginWriteResponse
	if rec := f.post(t, "/writes", features, begin, &started); rec.Code != http.StatusCreated {
		t.Fatalf("begin swarm: status=%d body=%s", rec.Code, rec.Body.String())
	}
	f.upload = started.Upload
	return f
}

func initialShardSwarmGeometry(f *writePathRecoveryHTTPFixture, size int) types.PlanWriteChunkRequest {
	data := make([]byte, size)
	network := writePathRecoveryClientNetwork(f.nodes, "circuit", time.Now())
	network.Budget.MaxConcurrent = 2
	return types.PlanWriteChunkRequest{WriteBinding: types.WriteBinding{UploadID: f.upload.ID, PlanID: f.upload.PlanID, Revision: f.upload.Revision}, LogicalSize: int64(size), StoredSize: int64(size), Encoding: types.PlainEncoding, Checksum: types.CRC32C(data), Network: network}
}

func TestWriteInitialShardSwarmHTTPPersistsAlternativePlan(t *testing.T) {
	features := writePathRecoveryFeatures() + "," + types.WriteShardRecoveryFeature + "," + types.WriteShardSwarmFeature
	f := newInitialShardSwarmFixture(t, 100000, features)
	geometry := initialShardSwarmGeometry(f, 100000)
	var planned types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks", features, geometry, &planned); rec.Code != http.StatusOK {
		t.Fatalf("initial shard swarm: status=%d body=%s", rec.Code, rec.Body.String())
	}
	shards := planned.Plan.Shards
	if shards == nil || len(shards.Legs) != 4 || shards.EstimatedSeconds <= 0 || !shards.ExpiresAt.Equal(planned.Plan.Recovery.HardUntil) {
		t.Fatalf("invalid initial shard swarm: %+v", shards)
	}
	clientTargets := map[uint64]bool{}
	nodeSupplied := map[uint64]bool{}
	for _, leg := range shards.Legs {
		if leg.FromNodeID == 0 {
			clientTargets[leg.ToNodeID] = true
			if leg.SourceEpoch != 0 {
				t.Fatalf("client leg has a source epoch: %+v", leg)
			}
		} else {
			nodeSupplied[leg.FromNodeID] = true
			if leg.SourceEpoch != 1 {
				t.Fatalf("initial source epoch=%d: %+v", leg.SourceEpoch, leg)
			}
		}
	}
	if len(clientTargets) != 2 || len(nodeSupplied) != 2 || !types.SameUint64Set(planned.Plan.Transfer.UploadTargets, initialShardRoots(planned.Plan)) {
		t.Fatalf("not a two-node swarm: client=%v sources=%v legs=%+v", clientTargets, nodeSupplied, shards.Legs)
	}
	if !reflect.DeepEqual(planned.Plan.Layout.Nodes, f.plan.Layout.Nodes) || !reflect.DeepEqual(planned.Plan.Confirmations, f.plan.Confirmations) {
		t.Fatalf("initial swarm changed accepted layout: %+v", planned.Plan)
	}
	var replay types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks", features, geometry, &replay); rec.Code != http.StatusOK || !reflect.DeepEqual(replay.Plan, planned.Plan) {
		t.Fatalf("initial swarm replay differs: status=%d old=%+v new=%+v", rec.Code, planned.Plan, replay.Plan)
	}
	stored, err := f.store.WriteShardRecoveryForObject(planned.Plan.Object.ID)
	if err != nil || !reflect.DeepEqual(stored, shards) {
		t.Fatalf("initial shard plan was not persisted: %+v %v", stored, err)
	}
}

func TestWriteInitialShardSwarmRetriesWithoutReplacingLayout(t *testing.T) {
	features := writePathRecoveryFeatures() + "," + types.WriteShardRecoveryFeature + "," + types.WriteShardSwarmFeature
	f := newInitialShardSwarmFixture(t, 100000, features)
	geometry := initialShardSwarmGeometry(f, 100000)
	var first types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks", features, geometry, &first); rec.Code != http.StatusOK || first.Plan.Shards == nil {
		t.Fatalf("initial swarm: status=%d body=%s", rec.Code, rec.Body.String())
	}
	ranges := assertInitialShardSwarmPlan(t, geometry, first.Plan)
	if len(ranges) < 2 {
		t.Fatalf("initial swarm used %d canonical ranges, want at least 2", len(ranges))
	}
	var failed *types.WriteShardLeg
	for i := range first.Plan.Shards.Legs {
		if first.Plan.Shards.Legs[i].FromNodeID != 0 {
			failed = &first.Plan.Shards.Legs[i]
			break
		}
	}
	if failed == nil {
		t.Fatal("initial swarm assigned no node-supplied leg to fail")
	}
	// Persist real evidence: the source proved the range it received, and the
	// target reported that same source failed to serve it. Both records belong to
	// the accepted epoch so the retry has to replan from them, not from liveness.
	proof := types.WriteShardCoverageReport{ObjectID: first.Plan.Object.ID, NodeID: failed.FromNodeID, Epoch: first.Plan.Layout.Epoch,
		Ranges: []types.WriteShardProof{{Offset: failed.Offset, Size: failed.Size, Checksum: types.CRC32C(make([]byte, failed.Size))}}}
	if err := f.store.RecordWriteShardCoverage(proof, time.Now()); err != nil {
		t.Fatalf("persist range proof: %v", err)
	}
	failure := types.WriteShardCoverageReport{ObjectID: first.Plan.Object.ID, NodeID: failed.ToNodeID, Epoch: first.Plan.Layout.Epoch,
		FailedSources: []types.WriteShardSourceFailure{{NodeID: failed.FromNodeID, Offset: failed.Offset, Size: failed.Size}}}
	if err := f.store.RecordWriteShardCoverage(failure, time.Now()); err != nil {
		t.Fatalf("persist failed-source report: %v", err)
	}
	coverage, err := f.srv.verifiedShardCoverage(first.Plan, nil, nil)
	if err != nil || len(coverage) != 1 || coverage[0].NodeID != failed.FromNodeID || !reflect.DeepEqual(coverage[0].Ranges, []types.WriteShardRange{{Offset: failed.Offset, Size: failed.Size}}) {
		t.Fatalf("persisted range proof was not verified: coverage=%+v err=%v", coverage, err)
	}
	sources, err := f.srv.failedShardSources(first.Plan)
	if err != nil || !reflect.DeepEqual(sources, []uint64{failed.FromNodeID}) {
		t.Fatalf("persisted failed source was not selected: sources=%v err=%v", sources, err)
	}
	withoutFailure, err := shardRecoveryInputWithFailures(first.Plan, nil, coverage, nil)
	if err != nil || !shardInputHasSource(withoutFailure, failed.FromNodeID) {
		t.Fatalf("range proof was not an eligible source without the failure report: input=%+v err=%v", withoutFailure, err)
	}
	withFailure, err := shardRecoveryInputWithFailures(first.Plan, nil, coverage, sources)
	if err != nil || shardInputHasSource(withFailure, failed.FromNodeID) {
		t.Fatalf("failed-source report did not exclude the proven source: input=%+v err=%v", withFailure, err)
	}
	req := types.RecoverWriteChunkRequest{WriteBinding: types.WriteBinding{UploadID: f.upload.ID, PlanID: f.upload.PlanID, Revision: f.upload.Revision}, ExpectedEpoch: first.Plan.Layout.Epoch, OpID: "initial-shard-retry", RetryShards: true, Network: initialShardSwarmGeometry(f, 100000).Network}
	var next types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks/recover", features, req, &next); rec.Code != http.StatusOK {
		t.Fatalf("initial shard retry: status=%d body=%s", rec.Code, rec.Body.String())
	}
	assertShardRetryPreservedSafety(t, geometry, first.Plan, next.Plan)
	if rec := f.post(t, "/files/writes/shards", features, proof, nil); rec.Code != http.StatusConflict {
		t.Fatalf("old-epoch proof survived replan: status=%d body=%s", rec.Code, rec.Body.String())
	}
	assertExactShardGeometry(t, next.Plan, next.Plan.Recovery.Shards, next.Plan.Recovery.CompletedNodes, false)
	for _, leg := range next.Plan.Recovery.Shards.Legs {
		if leg.FromNodeID == failed.FromNodeID {
			t.Fatalf("failed source was selected again: %+v", leg)
		}
		if leg.FromNodeID != 0 {
			t.Fatalf("retry used an unproven node source after the only proof failed: %+v", leg)
		}
	}
	var replay types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks/recover", features, req, &replay); rec.Code != http.StatusOK || !reflect.DeepEqual(replay.Plan, next.Plan) {
		t.Fatalf("initial shard retry replay differs: status=%d old=%+v next=%+v", rec.Code, next.Plan, replay.Plan)
	}
	req.ExpectedEpoch = next.Plan.Layout.Epoch
	req.OpID = "initial-shard-second-retry"
	var third types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks/recover", features, req, &third); rec.Code != http.StatusOK || third.Plan.Layout.Epoch != first.Plan.Layout.Epoch+2 {
		t.Fatalf("second shard retry did not advance exactly one epoch: status=%d body=%s", rec.Code, rec.Body.String())
	}
	assertShardRetryPreservedSafety(t, geometry, next.Plan, third.Plan)
	assertExactShardGeometry(t, third.Plan, third.Plan.Recovery.Shards, third.Plan.Recovery.CompletedNodes, false)
}

func assertInitialShardSwarmPlan(t *testing.T, geometry types.PlanWriteChunkRequest, plan types.WriteChunkPlan) []types.WriteShardRange {
	t.Helper()
	if err := types.ValidateWriteChunkPlan(geometry, plan); err != nil {
		t.Fatalf("initial swarm plan is not a legal write plan: %v", err)
	}
	ranges := assertExactShardGeometry(t, plan, plan.Shards, nil, true)
	type assignment struct {
		node         uint64
		offset, size int64
	}
	clientRanges := map[types.WriteShardRange]int{}
	fromClient := map[assignment]bool{}
	roots := map[uint64]bool{}
	for _, leg := range plan.Shards.Legs {
		if leg.FromNodeID != 0 {
			continue
		}
		fromClient[assignment{node: leg.ToNodeID, offset: leg.Offset, size: leg.Size}] = true
		clientRanges[types.WriteShardRange{Offset: leg.Offset, Size: leg.Size}]++
		roots[leg.ToNodeID] = true
	}
	for _, r := range ranges {
		if clientRanges[r] != 1 {
			t.Fatalf("client range %+v assigned %d times, want exactly once", r, clientRanges[r])
		}
	}
	if len(roots) < 2 || !types.SameUint64Set(plan.Transfer.UploadTargets, mapUint64Keys(roots)) {
		t.Fatalf("client ingress roots=%v differ from upload targets=%v", mapUint64Keys(roots), plan.Transfer.UploadTargets)
	}
	for _, id := range plan.Transfer.UploadTargets {
		if !types.ContainsUint64(plan.Confirmations, id) {
			t.Fatalf("client ingress %d is outside the confirmation set %v", id, plan.Confirmations)
		}
	}
	for _, leg := range plan.Shards.Legs {
		if leg.FromNodeID == 0 {
			continue
		}
		if leg.SourceEpoch != plan.Layout.Epoch {
			t.Fatalf("initial node source has epoch %d, want %d: %+v", leg.SourceEpoch, plan.Layout.Epoch, leg)
		}
		if !fromClient[assignment{node: leg.FromNodeID, offset: leg.Offset, size: leg.Size}] {
			t.Fatalf("initial node source never received that range from the client: %+v", leg)
		}
	}
	return ranges
}

func assertShardRetryPreservedSafety(t *testing.T, geometry types.PlanWriteChunkRequest, old, next types.WriteChunkPlan) {
	t.Helper()
	if next.Shards != nil || next.Recovery == nil || next.Recovery.Shards == nil {
		t.Fatalf("shard retry replaced the initial plan instead of using recovery shards: %+v", next)
	}
	if next.Layout.Epoch != old.Layout.Epoch+1 || next.Recovery.Epoch != next.Layout.Epoch || next.Recovery.Attempts != old.Recovery.Attempts+1 {
		t.Fatalf("shard retry did not advance exactly one recovery epoch: old=%+v next=%+v", old, next)
	}
	if !types.SameUint64Set(next.Layout.Nodes, old.Layout.Nodes) || !types.SameUint64Set(next.Confirmations, old.Confirmations) || next.RequiredConfirmations != old.RequiredConfirmations {
		t.Fatalf("shard retry changed the accepted layout: old=%+v next=%+v", old, next)
	}
	if !next.Recovery.HardUntil.Equal(old.Recovery.HardUntil) || !next.Recovery.RetryShards || len(next.Recovery.FailedNodes) != 0 {
		t.Fatalf("shard retry changed the accepted recovery lease: old=%+v next=%+v", old, next)
	}
	if !reflect.DeepEqual(next.Recovery.AvoidPaths, old.Recovery.AvoidPaths) {
		t.Fatalf("shard retry did not preserve inherited avoid paths: old=%+v next=%+v", old.Recovery.AvoidPaths, next.Recovery.AvoidPaths)
	}
	if err := types.ValidateWriteChunkPlan(geometry, next); err != nil {
		t.Fatalf("shard retry plan is not legal: %v", err)
	}
}

func assertExactShardGeometry(t *testing.T, plan types.WriteChunkPlan, shards *types.WriteShardPlan, completed []uint64, initial bool) []types.WriteShardRange {
	t.Helper()
	ranges, err := types.WriteShardRanges(plan.Object)
	if err != nil {
		t.Fatal(err)
	}
	canonical := map[types.WriteShardRange]bool{}
	for _, r := range ranges {
		canonical[r] = true
	}
	covered := map[uint64][]types.WriteShardLeg{}
	for _, leg := range shards.Legs {
		if !types.ContainsUint64(plan.Layout.Nodes, leg.ToNodeID) || types.ContainsUint64(completed, leg.ToNodeID) || leg.FromNodeID == leg.ToNodeID {
			t.Fatalf("invalid shard leg target/source: %+v", leg)
		}
		if !canonical[types.WriteShardRange{Offset: leg.Offset, Size: leg.Size}] {
			t.Fatalf("shard leg is not an exact canonical range: %+v canonical=%+v", leg, ranges)
		}
		if leg.BPS == 0 || leg.BPS > 1<<40 || leg.Path != "http" && leg.Path != "https" && leg.Path != "direct" && leg.Path != "circuit" {
			t.Fatalf("invalid shard leg rate or path: %+v", leg)
		}
		if leg.FromNodeID == 0 {
			if leg.SourceEpoch != 0 {
				t.Fatalf("client shard leg has a source epoch: %+v", leg)
			}
			if !types.ContainsUint64(plan.Confirmations, leg.ToNodeID) {
				t.Fatalf("client ingress %d is outside the confirmation set %v", leg.ToNodeID, plan.Confirmations)
			}
		} else if initial {
			if leg.SourceEpoch != plan.Layout.Epoch {
				t.Fatalf("initial node source has epoch %d, want %d: %+v", leg.SourceEpoch, plan.Layout.Epoch, leg)
			}
		} else if leg.SourceEpoch == 0 || leg.SourceEpoch >= plan.Layout.Epoch {
			t.Fatalf("node source epoch is not a prior verified epoch: %+v", leg)
		}
		covered[leg.ToNodeID] = append(covered[leg.ToNodeID], leg)
	}
	for target := range covered {
		if types.ContainsUint64(completed, target) {
			t.Fatalf("completed target %d still has shard legs", target)
		}
	}
	for _, target := range plan.Layout.Nodes {
		if types.ContainsUint64(completed, target) {
			continue
		}
		legs := covered[target]
		if len(legs) != len(ranges) {
			t.Fatalf("target %d has %d shard legs, want %d", target, len(legs), len(ranges))
		}
		sort.Slice(legs, func(i, j int) bool { return legs[i].Offset < legs[j].Offset })
		for i, leg := range legs {
			if leg.Offset != ranges[i].Offset || leg.Size != ranges[i].Size {
				t.Fatalf("target %d shard geometry differs at %d: %+v want %+v", target, i, leg, ranges[i])
			}
		}
	}
	return ranges
}

func mapUint64Keys(set map[uint64]bool) []uint64 {
	out := make([]uint64, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func shardInputHasSource(input scheduler.ShardRecoveryInput, id uint64) bool {
	want := strconv.FormatUint(id, 10)
	for _, source := range input.Sources {
		if source.ID == want {
			return true
		}
	}
	return false
}

func TestSelectInitialShardSwarmRequiresClientRootForEveryTarget(t *testing.T) {
	plan := types.WriteChunkPlan{Layout: types.ReplicaLayout{Nodes: []uint64{1, 2, 3}}, Confirmations: []uint64{1, 2, 3}, RequiredConfirmations: 3}
	shards := &types.WriteShardPlan{Version: types.WriteShardSwarmVersion, ExpiresAt: time.Now().Add(time.Minute), EstimatedSeconds: 1, Legs: []types.WriteShardLeg{
		{FromNodeID: 0, ToNodeID: 1, Offset: 0, Size: 8, Path: "circuit", BPS: 1},
		{FromNodeID: 0, ToNodeID: 2, Offset: 0, Size: 8, Path: "circuit", BPS: 1},
		{FromNodeID: 1, ToNodeID: 3, Offset: 0, Size: 8, Path: "circuit", BPS: 1, SourceEpoch: 1},
		{FromNodeID: 2, ToNodeID: 3, Offset: 0, Size: 8, Path: "circuit", BPS: 1, SourceEpoch: 1},
	}}
	if kept, reason := selectInitialShardSwarm(plan, shards, nil); kept != nil || !strings.Contains(reason, "measured client ingress") {
		t.Fatalf("remote-only target was accepted: kept=%+v reason=%q", kept, reason)
	}
	plan.Layout.Nodes = []uint64{1, 2}
	shards.Legs = shards.Legs[:2]
	if kept, reason := selectInitialShardSwarm(plan, shards, nil); kept == nil || reason != "" {
		t.Fatalf("fully client-ingressed swarm was rejected: kept=%+v reason=%q", kept, reason)
	}
	if kept, reason := selectInitialShardSwarm(plan, nil, errors.New("no feasible swarm")); kept != nil || !strings.Contains(reason, "unavailable") {
		t.Fatalf("planning error was not turned into a fallback reason: kept=%+v reason=%q", kept, reason)
	}
	if kept, reason := selectInitialShardSwarm(plan, nil, nil); kept != nil || reason != "" {
		t.Fatalf("optional swarm absence was reported as a fallback: kept=%+v reason=%q", kept, reason)
	}
}

func TestWriteInitialShardSwarmFallsBackToWholeObjectTransfer(t *testing.T) {
	features := writePathRecoveryFeatures() + "," + types.WriteShardRecoveryFeature + "," + types.WriteShardSwarmFeature
	f := newInitialShardSwarmFixture(t, 100000, features)
	geometry := initialShardSwarmGeometry(f, 100000)
	// Only one measured client ingress: the client cannot drive a two-root
	// swarm, and the third-party notify path is not executable yet.
	geometry.Network.Links = geometry.Network.Links[:1]
	geometry.Network.Budget.MaxConcurrent = 1
	var planned types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks", features, geometry, &planned); rec.Code != http.StatusOK {
		t.Fatalf("initial plan fallback: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if planned.Plan.Shards != nil || planned.Plan.Recovery == nil || planned.Plan.Transfer == nil || len(planned.Plan.Transfer.UploadTargets) != 1 {
		t.Fatalf("fallback did not keep the prevalidated whole-object transfer: %+v", planned.Plan)
	}
	if len(planned.Plan.Transfer.Legs) != 2 {
		t.Fatalf("fallback transfer does not cover both targets: %+v", planned.Plan.Transfer.Legs)
	}
	if !strings.Contains(strings.Join(planned.Plan.Reasons, "; "), "initial shard swarm") {
		t.Fatalf("fallback omitted a clear reason: %+v", planned.Plan.Reasons)
	}
	stored, err := f.store.WriteShardRecoveryForObject(planned.Plan.Object.ID)
	if err != nil || stored != nil {
		t.Fatalf("fallback persisted an unexecutable shard plan: %+v %v", stored, err)
	}
}

func TestWriteInitialShardSwarmRequiresFeatureAndUsefulGeometry(t *testing.T) {
	f := newInitialShardSwarmFixture(t, 100000, writePathRecoveryFeatures())
	geometry := initialShardSwarmGeometry(f, 100000)
	var planned types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks", writePathRecoveryFeatures(), geometry, &planned); rec.Code != http.StatusOK || planned.Plan.Shards != nil {
		t.Fatalf("initial shards were not feature gated: status=%d plan=%+v", rec.Code, planned.Plan)
	}
	// A swarm without the recovery protocol cannot replan a failed source, so it
	// must not be negotiated even when the swarm feature alone is offered.
	swarmOnly := writePathRecoveryFeatures() + "," + types.WriteShardSwarmFeature
	f2 := newInitialShardSwarmFixture(t, 100000, swarmOnly)
	geometry = initialShardSwarmGeometry(f2, 100000)
	if rec := f2.post(t, "/writes/chunks", swarmOnly, geometry, &planned); rec.Code != http.StatusOK || planned.Plan.Shards != nil {
		t.Fatalf("swarm without recovery capability was negotiated: status=%d plan=%+v", rec.Code, planned.Plan)
	}
}
