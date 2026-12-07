package meta

import (
	"errors"
	"testing"
	"time"

	"atoll/pkg/types"
)

func TestRelayReservationSharesBothDirectionsAndSlotsAcrossWrites(t *testing.T) {
	for _, tc := range []struct {
		name string
		cap  types.TransferBudget
	}{
		{"upload", types.TransferBudget{UploadBPS: 700, DownloadBPS: 1000, MaxConcurrent: 8}},
		{"download", types.TransferBudget{UploadBPS: 1000, DownloadBPS: 700, MaxConcurrent: 8}},
		{"shared slots", types.TransferBudget{UploadBPS: 1000, DownloadBPS: 1000, MaxConcurrent: 7}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, allNodes := writeTestStore(t)
			nodes := allNodes[:2]
			if err := s.EnableTransferPlanning(); err != nil {
				t.Fatal(err)
			}
			for _, id := range nodes {
				if err := s.SetNodePlacementProfile(NodePlacementProfile{NodeID: id, UploadBPS: 2000, DownloadBPS: 2000, MaxTransferConcurrency: 8}); err != nil {
					t.Fatal(err)
				}
			}
			snapshot, err := s.AutonomySnapshot()
			if err != nil {
				t.Fatal(err)
			}
			data := []byte("abcdefghijklmnop")
			now := time.Now()
			lease := now.Add(time.Minute)
			var requests [2]types.PlanWriteChunkRequest
			var plans [2]types.WriteChunkPlan
			for i, name := range []string{"relay-first", "relay-second"} {
				u := beginWriteTest(t, s, RootID, name, int64(len(data)), false)
				req, plan := writeChoice(u, 0, data, nodes, nodes)
				plan.Recovery = &types.WriteRecovery{Epoch: 1, HardUntil: lease}
				plan.Transfer = &types.WriteTransferPlan{UploadTargets: nodes, ExpiresAt: lease,
					Legs: []types.WriteTransferLeg{{ToNodeID: nodes[0], Path: "circuit", BPS: 100}, {ToNodeID: nodes[1], Path: "circuit", BPS: 100}}}
				plan.Shards = &types.WriteShardPlan{Version: types.WriteShardSwarmVersion, ExpiresAt: lease, EstimatedSeconds: 1}
				for k := range 4 {
					plan.Shards.Legs = append(plan.Shards.Legs, types.WriteShardLeg{ToNodeID: nodes[k%2], Offset: int64(k * 4), Size: 4, Path: "circuit", BPS: 100})
				}
				for k := range 4 {
					plan.Shards.Legs = append(plan.Shards.Legs, types.WriteShardLeg{FromNodeID: nodes[k%2], ToNodeID: nodes[1-k%2], Offset: int64(k * 4), Size: 4, Path: "circuit", BPS: 100, SourceEpoch: 1})
				}
				requests[i], plans[i] = req, plan
			}
			reserve := func(i int) error {
				_, _, err := s.ReserveWriteChunk(WriteActor{}, requests[i], plans[i], snapshot.ProfileRevision, time.Hour, time.Now(), tc.cap)
				return err
			}
			type result struct {
				index int
				err   error
			}
			started := make(chan struct{})
			results := make(chan result, 2)
			for i := range plans {
				go func() {
					<-started
					results <- result{i, reserve(i)}
				}()
			}
			close(started)
			accepted, rejected := -1, -1
			for range plans {
				r := <-results
				switch {
				case r.err == nil:
					accepted = r.index
				case errors.Is(r.err, ErrWriteBudget):
					rejected = r.index
				default:
					t.Fatalf("reservation: %v", r.err)
				}
			}
			if accepted == -1 || rejected == -1 {
				t.Fatalf("two writes did not contend for one relay: accepted=%d rejected=%d", accepted, rejected)
			}
			_, relay, err := s.WriteTransferUsage(time.Now())
			if err != nil || relay != (TransferLoad{UploadBPS: 400, DownloadBPS: 400, Uploads: 4, Downloads: 4}) {
				t.Fatalf("relay charged per range or double charged: %+v, %v", relay, err)
			}
			if _, _, _, _, err := s.RecoverableWriteChunk(WriteActor{}, types.RecoverWriteChunkRequest{WriteBinding: requests[rejected].WriteBinding, ExpectedEpoch: 1, OpID: "rejected-reservation", RetryShards: true}, time.Now()); !errors.Is(err, ErrNotExist) {
				t.Fatalf("failed reservation left a chunk: %v", err)
			}
			confirmWriteTest(t, s, plans[accepted].Object.ID, nodes...)
			if err := reserve(rejected); err != nil {
				t.Fatalf("a confirmed target did not release its relay load: %v", err)
			}
		})
	}
}
