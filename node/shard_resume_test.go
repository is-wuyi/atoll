package node

import (
	"bytes"
	"testing"
	"time"

	"atoll/pkg/types"
)

func TestResumeShardPullsReentersPersistedInitialSwarm(t *testing.T) {
	data := []byte("abcdefgh")
	f := newShardNodeFixture(t, data)
	f.updatePlan(func() {
		f.plan.Object.WriteEpoch = 1
		f.plan.WriteShards = &types.WriteShardPlan{Version: types.WriteShardSwarmVersion, ExpiresAt: time.Now().Add(time.Minute), EstimatedSeconds: 1, Legs: []types.WriteShardLeg{
			{FromNodeID: 0, ToNodeID: 1, Offset: 0, Size: 4, Path: "http", BPS: 100},
			{FromNodeID: 2, ToNodeID: 1, Offset: 4, Size: 4, Path: "http", BPS: 100, SourceEpoch: 1},
		}}
		f.plan.Sources = []types.NodeInfo{{ID: 2, Addr: "127.0.0.1:1"}}
	})
	stage, err := f.node.openShardStage(f.objectID, 1, f.plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.add(types.WriteShardLeg{Offset: 0, Size: 4}, bytes.NewReader(data[:4])); err != nil {
		t.Fatal(err)
	}
	if err := f.node.ResumeShardPulls(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for f.node.ShardPullIdleForTest(f.objectID) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if f.planReads.Load() == 0 {
		t.Fatal("restart did not re-read the authoritative shard plan")
	}
}
