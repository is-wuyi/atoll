package meta

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"atoll/pkg/access"
	"atoll/pkg/types"
)

func TestInitialShardSwarmSecureTicketsBindRangeAndProof(t *testing.T) {
	securityFastHash(t)
	s := newTestStore(t)
	user, space := bootstrapAdmin(t, s)
	if err := s.EnableWritePlanning(); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableTransferPlanning(); err != nil {
		t.Fatal(err)
	}
	const firstAddr = "127.0.0.1:59001"
	first := auditLoginDevice(t, s, firstAddr, "")
	second := auditLoginDevice(t, s, "127.0.0.1:59002", "")
	third := auditLoginDevice(t, s, "127.0.0.1:59003", "")
	nodes := []uint64{first.NodeID, second.NodeID}
	for _, id := range nodes {
		if err := s.SetNodePlacementProfile(NodePlacementProfile{NodeID: id, UploadBPS: 1 << 20, DownloadBPS: 2 << 20, MaxTransferConcurrency: 4}); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := s.AutonomySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	data := bytes.Repeat([]byte("atoll"), 20000)
	actor := WriteActor{UserID: user.ID, SpaceID: space.ID}
	u, err := s.BeginPlannedWrite(actor, space.RootID, "swarm", types.BeginWriteRequest{Path: space.InternalPath + "/swarm", Size: int64(len(data)), OpID: "begin-swarm"}, now)
	if err != nil {
		t.Fatal(err)
	}
	req, plan := writeChoice(u, 0, data, nodes, nodes)
	ranges, err := types.WriteShardRanges(plan.Object)
	if err != nil || len(ranges) != 2 {
		t.Fatalf("test ranges: %v, %v", ranges, err)
	}
	until := now.Add(20 * time.Second)
	plan.Recovery = &types.WriteRecovery{Epoch: 1, HardUntil: until}
	plan.Transfer = &types.WriteTransferPlan{UploadTargets: nodes, ExpiresAt: until}
	plan.Shards = &types.WriteShardPlan{Version: types.WriteShardSwarmVersion, ExpiresAt: until, EstimatedSeconds: 1}
	for i, rng := range ranges {
		source, target := nodes[i], nodes[1-i]
		plan.Transfer.Legs = append(plan.Transfer.Legs, types.WriteTransferLeg{ToNodeID: source, Path: "https", BPS: 128 << 10})
		plan.Shards.Legs = append(plan.Shards.Legs,
			types.WriteShardLeg{ToNodeID: source, Offset: rng.Offset, Size: rng.Size, Path: "https", BPS: 128 << 10},
			types.WriteShardLeg{FromNodeID: source, ToNodeID: target, Offset: rng.Offset, Size: rng.Size, Path: "https", BPS: 128 << 10, SourceEpoch: 1})
	}
	if _, _, err := s.ReserveWriteChunk(actor, req, plan, snapshot.ProfileRevision, time.Hour, now); err != nil {
		t.Fatal(err)
	}
	rng := ranges[0]
	request := access.TicketRequest{NodeAddr: firstAddr, Method: http.MethodGet, Path: fmt.Sprintf("/objects/%d", plan.Object.ID), WriteEpoch: 1, SourceEpoch: 1, ShardOffset: rng.Offset, ShardSize: rng.Size}
	if _, err := s.IssueDeviceTicket(second.Token, request, now); !errors.Is(err, ErrShardSourceNotReady) {
		t.Fatalf("unproven range: %v", err)
	}
	if _, err := s.IssueDeviceTicket(third.Token, request, now); !errors.Is(err, ErrAccessTicket) {
		t.Fatalf("unassigned requester learned readiness: %v", err)
	}
	unassigned := types.WriteShardCoverageReport{ObjectID: plan.Object.ID, NodeID: first.NodeID, Epoch: 1,
		FailedSources: []types.WriteShardSourceFailure{{NodeID: second.NodeID, Offset: rng.Offset, Size: rng.Size}}}
	if err := s.RecordWriteShardCoverage(unassigned, now); !errors.Is(err, ErrWritePlanConflict) {
		t.Fatalf("failure was recorded for a range never assigned to that source: %v", err)
	}
	proof := types.WriteShardProof{Offset: rng.Offset, Size: rng.Size, Checksum: types.CRC32C(data[:rng.Size])}
	if err := s.RecordWriteShardCoverage(types.WriteShardCoverageReport{ObjectID: plan.Object.ID, NodeID: first.NodeID, Epoch: 1, Ranges: []types.WriteShardProof{proof}}, now); err != nil {
		t.Fatal(err)
	}
	ticket, err := s.IssueDeviceTicket(second.Token, request, now)
	if err != nil {
		t.Fatalf("same-epoch ticket with durable proof: %v", err)
	}
	check := access.CheckRequest{Token: ticket.Token, Method: request.Method, Path: request.Path, WriteEpoch: request.WriteEpoch, SourceEpoch: request.SourceEpoch, ShardOffset: rng.Offset, ShardSize: rng.Size}
	if result, err := s.CheckAccessTicket(first.Token, check, now); err != nil || !result.Allowed {
		t.Fatalf("check proven source range: allowed=%t err=%v", result.Allowed, err)
	}
	for name, mutate := range map[string]func(*access.CheckRequest){
		"range":       func(r *access.CheckRequest) { r.ShardOffset++ },
		"size":        func(r *access.CheckRequest) { r.ShardSize-- },
		"write epoch": func(r *access.CheckRequest) { r.WriteEpoch++ },
		"source epoch": func(r *access.CheckRequest) {
			r.SourceEpoch = 0
			r.ShardSize = 0
			r.WriteEpoch = 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			altered := check
			mutate(&altered)
			if _, err := s.CheckAccessTicket(first.Token, altered, now); !errors.Is(err, ErrAccessTicket) {
				t.Fatalf("changed request passed the online check: %v", err)
			}
		})
	}
	altered := request
	altered.ShardOffset, altered.ShardSize = ranges[1].Offset, ranges[1].Size
	if _, err := s.IssueDeviceTicket(second.Token, altered, now); !errors.Is(err, ErrAccessTicket) {
		t.Fatalf("unassigned range got a ticket: %v", err)
	}
	if _, err := s.IssueControlTicket(request, now); !errors.Is(err, ErrAccessTicket) {
		t.Fatalf("control credential issued a shard ticket: %v", err)
	}
	if _, err := s.CheckAccessTicket(third.Token, check, now); !errors.Is(err, ErrAccessTicket) {
		t.Fatalf("ticket accepted at the wrong source: %v", err)
	}
	if _, err := s.CheckAccessTicket(first.Token, check, until); !errors.Is(err, ErrAccessTicket) {
		t.Fatalf("shard lease expired inside the ticket lifetime: %v", err)
	}
	d, err := s.ObjectIntegrity(plan.Object.ID)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := s.MarkPhysicalObjectSuspect(d, first.NodeID); err != nil || !changed {
		t.Fatalf("mark source suspect: changed=%t err=%v", changed, err)
	}
	if _, err := s.CheckAccessTicket(first.Token, check, now); !errors.Is(err, ErrAccessTicket) {
		t.Fatalf("existing ticket survived source suspect state: %v", err)
	}
}
