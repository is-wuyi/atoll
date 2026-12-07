package master

import (
	"net/http"
	"reflect"
	"testing"
	"time"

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
	features := writePathRecoveryFeatures() + "," + types.WriteShardSwarmFeature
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

func TestWriteInitialShardSwarmRequiresFeatureAndUsefulGeometry(t *testing.T) {
	f := newInitialShardSwarmFixture(t, 100000, writePathRecoveryFeatures())
	geometry := initialShardSwarmGeometry(f, 100000)
	var planned types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks", writePathRecoveryFeatures(), geometry, &planned); rec.Code != http.StatusOK || planned.Plan.Shards != nil {
		t.Fatalf("initial shards were not feature gated: status=%d plan=%+v", rec.Code, planned.Plan)
	}
}
