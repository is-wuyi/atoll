package master

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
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
	coverage := []VerifiedShardCoverage{{NodeID: partialID, SourceEpoch: old.Layout.Epoch, Ranges: []types.WriteShardRange{{Offset: 65536, Size: 34464}}}}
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
			if leg.ToNodeID == partialID || leg.Offset != 65536 || leg.SourceEpoch != old.Layout.Epoch {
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

func TestWriteShardRecoveryHTTPGeneratesAlternativePlan(t *testing.T) {
	f := newWritePathRecoveryHTTPFixtureSize(t, 100000)
	f.srv.writePlanner.config.RelayBudget = types.TransferBudget{UploadBPS: 1 << 20, DownloadBPS: 4 << 20, MaxConcurrent: 4}
	f.addCircuitObservations(t)
	descriptor, err := f.store.ObjectIntegrity(f.plan.Object.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := f.store.MarkVerifiedObjectDone(descriptor, f.nodes[0]); err != nil || !ok {
		t.Fatalf("complete source rejected: marked=%v err=%v", ok, err)
	}
	req := f.recoveryRequest(peerhttp.PathRelay, "shard-http-recovery")
	features := f.features + "," + types.WriteShardRecoveryFeature
	var recovered types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks/recover", features, req, &recovered); rec.Code != http.StatusOK {
		t.Fatalf("shard recovery: status=%d body=%s", rec.Code, rec.Body.String())
	}
	next := recovered.Plan
	shards := next.Recovery.Shards
	if shards == nil || len(shards.Legs) != 2 || shards.EstimatedSeconds <= 0 {
		t.Fatalf("missing shard alternative plan: %+v", next)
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
	if !types.SameUint64Set(next.Layout.Nodes, f.plan.Layout.Nodes) || !types.SameUint64Set(next.Confirmations, f.plan.Confirmations) || !next.Recovery.HardUntil.Equal(f.plan.Recovery.HardUntil) {
		t.Fatalf("shard recovery changed accepted safety: %+v", next)
	}
	var replayed types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks/recover", features, req, &replayed); rec.Code != http.StatusOK || !reflect.DeepEqual(replayed.Plan.Recovery.Shards, shards) {
		t.Fatalf("shard replay differs: status=%d old=%+v replay=%+v", rec.Code, shards, replayed.Plan.Recovery.Shards)
	}
}

func TestWriteShardRetryExcludesFailedSourceWithoutChangingLayout(t *testing.T) {
	f := newWritePathRecoveryHTTPFixtureSize(t, 100000)
	f.srv.writePlanner.config.RelayBudget = types.TransferBudget{UploadBPS: 1 << 20, DownloadBPS: 4 << 20, MaxConcurrent: 4}
	f.addCircuitObservations(t)
	descriptor, err := f.store.ObjectIntegrity(f.plan.Object.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := f.store.MarkVerifiedObjectDone(descriptor, f.nodes[0]); err != nil || !ok {
		t.Fatalf("complete source rejected: marked=%v err=%v", ok, err)
	}
	features := f.features + "," + types.WriteShardRecoveryFeature
	var first types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks/recover", features, f.recoveryRequest(peerhttp.PathRelay, "shard-before-retry"), &first); rec.Code != http.StatusOK || first.Plan.Recovery.Shards == nil {
		t.Fatalf("initial shard recovery failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var failedLeg *types.WriteShardLeg
	for i := range first.Plan.Recovery.Shards.Legs {
		if first.Plan.Recovery.Shards.Legs[i].FromNodeID == f.nodes[0] {
			failedLeg = &first.Plan.Recovery.Shards.Legs[i]
			break
		}
	}
	if failedLeg == nil {
		t.Fatal("test plan did not assign the done source")
	}
	report := types.WriteShardCoverageReport{ObjectID: first.Plan.Object.ID, NodeID: failedLeg.ToNodeID, Epoch: first.Plan.Recovery.Epoch, FailedSources: []types.WriteShardSourceFailure{{NodeID: f.nodes[0], Offset: failedLeg.Offset, Size: failedLeg.Size}}}
	if err := f.store.RecordWriteShardCoverage(report, time.Now()); err != nil {
		t.Fatal(err)
	}
	req := f.recoveryRequest(peerhttp.PathRelay, "shard-retry")
	for i := range req.Network.Links {
		req.Network.Links[i].ThroughputBPS = 1 << 20
	}
	req.ExpectedEpoch = first.Plan.Recovery.Epoch
	req.AvoidPaths = nil
	req.RetryShards = true
	var next types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks/recover", features, req, &next); rec.Code != http.StatusOK {
		t.Fatalf("shard retry failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !types.SameUint64Set(next.Plan.Layout.Nodes, first.Plan.Layout.Nodes) || !types.SameUint64Set(next.Plan.Confirmations, first.Plan.Confirmations) || !next.Plan.Recovery.HardUntil.Equal(first.Plan.Recovery.HardUntil) || !next.Plan.Recovery.RetryShards {
		t.Fatalf("shard retry changed accepted safety: %+v", next.Plan)
	}
	// The legacy retry carries no request-level avoid set (RetryShards is its only
	// cause), so the plan must inherit the direct-path exclusion from the accepted
	// recovery it replaces.
	if !reflect.DeepEqual(first.Plan.Recovery.AvoidPaths, []string{string(peerhttp.PathDirect)}) || !reflect.DeepEqual(next.Plan.Recovery.AvoidPaths, first.Plan.Recovery.AvoidPaths) {
		t.Fatalf("shard retry did not preserve inherited avoid paths: old=%+v next=%+v", first.Plan.Recovery.AvoidPaths, next.Plan.Recovery.AvoidPaths)
	}
	for _, leg := range next.Plan.Recovery.Shards.Legs {
		if leg.Path == string(peerhttp.PathDirect) {
			t.Fatalf("inherited avoided path was used after retry: %+v", leg)
		}
	}
	for _, leg := range next.Plan.Recovery.Shards.Legs {
		if leg.FromNodeID == f.nodes[0] {
			t.Fatalf("failed source was selected again: %+v", leg)
		}
	}
	var replay types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks/recover", features, req, &replay); rec.Code != http.StatusOK || !reflect.DeepEqual(replay.Plan, next.Plan) {
		t.Fatalf("shard retry replay differs: status=%d old=%+v replay=%+v", rec.Code, next.Plan, replay.Plan)
	}
}

func TestWriteShardRecoveryRequiresRelayBudgetAndFeature(t *testing.T) {
	f := newWritePathRecoveryHTTPFixtureSize(t, 100000)
	f.addCircuitObservations(t)
	req := f.recoveryRequest(peerhttp.PathRelay, "shard-without-budget")
	var recovered types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks/recover", f.features+","+types.WriteShardRecoveryFeature, req, &recovered); rec.Code != http.StatusOK || recovered.Plan.Recovery.Shards != nil {
		t.Fatalf("shards were generated without a relay budget: status=%d plan=%+v", rec.Code, recovered.Plan)
	}
	f2 := newWritePathRecoveryHTTPFixtureSize(t, 100000)
	f2.srv.writePlanner.config.RelayBudget = types.TransferBudget{UploadBPS: 1 << 20, DownloadBPS: 4 << 20, MaxConcurrent: 4}
	f2.addCircuitObservations(t)
	req = f2.recoveryRequest(peerhttp.PathRelay, "shard-without-feature")
	if rec := f2.post(t, "/writes/chunks/recover", f2.features, req, &recovered); rec.Code != http.StatusOK || recovered.Plan.Recovery.Shards != nil {
		t.Fatalf("shards were generated without feature negotiation: status=%d plan=%+v", rec.Code, recovered.Plan)
	}
	rec := httptest.NewRecorder()
	f2.srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/capabilities", nil))
	var capabilities struct {
		Features []string `json:"features"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &capabilities); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, feature := range capabilities.Features {
		found = found || feature == types.WriteShardRecoveryFeature
	}
	if !found {
		t.Fatalf("configured relay budget did not advertise shard recovery: %+v", capabilities.Features)
	}
}

func TestReplicationSourceIncludesOnlyDoneOrVerifiedPartial(t *testing.T) {
	const nodeID = uint64(7)
	partial := &types.WriteShardPlan{Legs: []types.WriteShardLeg{{FromNodeID: nodeID, SourceEpoch: 2}}}
	for _, test := range []struct {
		name   string
		object types.ObjectIntegrity
		shards *types.WriteShardPlan
		want   bool
	}{
		{name: "done", object: types.ObjectIntegrity{Done: []uint64{nodeID}}, want: true},
		{name: "partial", shards: partial, want: true},
		{name: "pending"},
		{name: "done-suspect", object: types.ObjectIntegrity{Done: []uint64{nodeID}, Suspect: []uint64{nodeID}}},
		{name: "partial-suspect", object: types.ObjectIntegrity{Suspect: []uint64{nodeID}}, shards: partial},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := eligibleReplicationSource(test.object, test.shards, nodeID); got != test.want {
				t.Fatalf("eligible source=%t want=%t", got, test.want)
			}
		})
	}
}

func TestShardRecoveryInputRejectsOutsideCompletedSource(t *testing.T) {
	f := newWritePathRecoveryHTTPFixture(t)
	if _, err := shardRecoveryInput(f.plan, []uint64{999}); err == nil {
		t.Fatal("outside completed source accepted")
	}
}
