package client

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

func shardAssemblyPlan(data []byte) types.WriteChunkPlan {
	upload := types.WriteUpload{ID: types.StagingInodeBase + 7, PlanID: "shard-assembly", Revision: 1}
	plan := pathRecoveryFlowPlan(upload, data, peerhttp.PathRelay, time.Now().Add(time.Minute), 2, 1, "shard-recovery")
	plan.Recovery.Shards = &types.WriteShardPlan{Version: types.WriteShardRecoveryVersion, ExpiresAt: plan.Transfer.ExpiresAt, EstimatedSeconds: 1}
	return plan
}

func rangeServer(data []byte, truncate bool, calls *atomic.Int64) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var start, end int64
		if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil {
			http.Error(w, "invalid range", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
		w.WriteHeader(http.StatusPartialContent)
		if truncate {
			end--
		}
		_, _ = w.Write(data[start : end+1])
	}))
}

func TestAssembleRecoveryShardsUsesClientAndRemoteSources(t *testing.T) {
	data := []byte("abcdefgh")
	var calls1, calls2 atomic.Int64
	node1 := rangeServer(data, false, &calls1)
	defer node1.Close()
	node2 := rangeServer(data, false, &calls2)
	defer node2.Close()
	plan := shardAssemblyPlan(data)
	plan.Layout.Nodes = []uint64{1, 2, 3}
	plan.Recovery.CompletedNodes = []uint64{1, 3}
	plan.Recovery.Shards.Legs = []types.WriteShardLeg{
		{FromNodeID: 0, ToNodeID: 2, Offset: 0, Size: 2, Path: "circuit", BPS: 1},
		{FromNodeID: 1, ToNodeID: 2, Offset: 2, Size: 2, Path: "circuit", BPS: 1},
		{FromNodeID: 3, ToNodeID: 2, Offset: 4, Size: 4, Path: "circuit", BPS: 1},
	}
	c := New("http://master.test")
	out, err := c.assembleRecoveryShards(context.Background(), plan, data, map[uint64]string{1: node1.Listener.Addr().String(), 3: node2.Listener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	if string(out[2]) != string(data) || calls1.Load() != 1 || calls2.Load() != 1 {
		t.Fatalf("wrong assembled content or range calls: %q %d %d", out[2], calls1.Load(), calls2.Load())
	}
}

func TestAssembleRecoveryShardsRejectsTruncatedAndWrongContent(t *testing.T) {
	for _, test := range []struct {
		name     string
		truncate bool
		mutate   func([]byte)
	}{
		{name: "truncated", truncate: true},
		{name: "wrong-content", mutate: func(data []byte) { data[7] ^= 0xff }},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := []byte("abcdefgh")
			plan := shardAssemblyPlan(data)
			var calls atomic.Int64
			node := rangeServer(data, test.truncate, &calls)
			defer node.Close()
			if test.mutate != nil {
				test.mutate(data)
			}
			plan.Recovery.Shards.Legs = []types.WriteShardLeg{{FromNodeID: 1, ToNodeID: 2, Offset: 0, Size: 8, Path: "circuit", BPS: 1}}
			c := New("http://master.test")
			if _, err := c.assembleRecoveryShards(context.Background(), plan, data, map[uint64]string{1: node.Listener.Addr().String()}); err == nil {
				t.Fatal("invalid remote shard accepted")
			}
		})
	}
}

func TestPutRecoveryShardUsesContentRange(t *testing.T) {
	data := []byte("abcdefgh")
	var ranges []string
	var connections []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connections = append(connections, r.RemoteAddr)
		ranges = append(ranges, r.Header.Get("Content-Range"))
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get(types.WriteEpochHeader) != "2" || r.Header.Get(types.WriteAttemptHeader) == "" {
			t.Errorf("missing write identity")
		}
		if r.Header.Get("Content-Range") == "bytes 0-3/8" {
			if string(body) != "abcd" {
				t.Errorf("wrong first shard: %q", body)
			}
			w.WriteHeader(http.StatusPartialContent)
			_, _ = io.WriteString(w, `{"size":4}`)
			return
		}
		if r.Header.Get("Content-Range") != "bytes 4-7/8" || string(body) != "efgh" {
			t.Errorf("wrong second shard: range=%s body=%q", r.Header.Get("Content-Range"), body)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"size":8}`)
	}))
	defer server.Close()
	plan := shardAssemblyPlan(data)
	plan.Recovery.Shards.Legs = []types.WriteShardLeg{{FromNodeID: 0, ToNodeID: 2, Offset: 0, Size: 4, Path: "http", BPS: 1}, {FromNodeID: 0, ToNodeID: 2, Offset: 4, Size: 4, Path: "http", BPS: 1}}
	c := New("http://master.test")
	for _, leg := range plan.Recovery.Shards.Legs {
		if err := c.putRecoveryShard(peerhttp.WithPath(context.Background(), peerhttp.PathHTTP), types.WriteUpload{ID: types.StagingInodeBase + 7, PlanID: "shard-put", Revision: 1}, plan, leg, server.Listener.Addr().String(), data); err != nil {
			t.Fatal(err)
		}
	}
	if len(ranges) != 2 || ranges[0] != "bytes 0-3/8" || ranges[1] != "bytes 4-7/8" {
		t.Fatalf("wrong content ranges: %v", ranges)
	}
	if len(connections) != 2 || connections[0] != connections[1] {
		t.Fatalf("range responses were not drained for connection reuse: %v", connections)
	}
}

func TestUploadRecoveryShardsNotifiesRemoteOnlyTarget(t *testing.T) {
	data := []byte("abcdefgh")
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPut || r.Header.Get(types.WriteShardPullHeader) != "true" || r.Header.Get(types.WriteEpochHeader) != "2" {
			t.Errorf("invalid pull notification: method=%s headers=%v", r.Method, r.Header)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	plan := shardAssemblyPlan(data)
	plan.Layout.Nodes = []uint64{1, 2}
	plan.Recovery.CompletedNodes = []uint64{1}
	plan.Recovery.Shards.Legs = []types.WriteShardLeg{{FromNodeID: 1, ToNodeID: 2, Offset: 0, Size: 8, Path: "circuit", BPS: 1}}
	c := New("http://master.test")
	failed, err := c.uploadRecoveryShards(context.Background(), types.WriteUpload{ID: types.StagingInodeBase + 7, PlanID: "remote-only", Revision: 1}, types.PlanWriteChunkResponse{Plan: plan, Nodes: []types.NodeInfo{{ID: 2, Addr: server.Listener.Addr().String()}}}, data)
	if err != nil || len(failed) != 0 || calls.Load() != 1 {
		t.Fatalf("remote-only target was not notified: failed=%v calls=%d err=%v", failed, calls.Load(), err)
	}
}

func TestValidateRecoveredWritePlanRetryShardsDoesNotIndexEmptyAvoidPaths(t *testing.T) {
	data := []byte("abcdefgh")
	upload := types.WriteUpload{ID: types.StagingInodeBase + 7, PlanID: "retry-shards", Revision: 1}
	old := pathRecoveryFlowPlan(upload, data, peerhttp.PathRelay, time.Now().Add(time.Minute), 2, 1, "before-retry")
	next := pathRecoveryFlowPlan(upload, data, peerhttp.PathRelay, old.Recovery.HardUntil, 3, 2, "retry")
	next.Recovery.RetryShards = true
	req := types.RecoverWriteChunkRequest{WriteBinding: plannedBinding(upload), ExpectedEpoch: 2, OpID: "retry", RetryShards: true}
	if err := validateRecoveredWritePlanWithCompleted(old, next, req, true, []uint64{1}); err != nil {
		t.Fatalf("valid retry shard plan rejected: %v", err)
	}
}

func TestWritePlanningNegotiatesShardRecovery(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/capabilities" {
			_, _ = io.WriteString(w, `{"features":["write-plan-v1","write-shard-recovery-v1"],"write_planning":true}`)
			return
		}
		_, _ = io.WriteString(w, `{"plan":{"index":0,"object":{"id":1,"version":1,"logical_size":1,"stored_size":1,"encoding":"plain-v1","checksum_known":true},"layout":{"object_id":1,"epoch":1,"scheme":"replicate","nodes":[1]},"confirmations":[1],"required_confirmations":1,"recovery":{"epoch":1,"hard_until":"2026-11-30T01:00:00Z"}},"chunk":{},"nodes":[]}`)
	}))
	defer server.Close()
	c := New(server.URL)
	ok, err := c.WritePlanning(context.Background())
	if err != nil || !ok || !c.writeShardRecovery {
		t.Fatalf("shard recovery was not negotiated: ok=%t enabled=%t err=%v", ok, c.writeShardRecovery, err)
	}
}

func TestAssembleRecoveryShardsRejectsMissingPendingTarget(t *testing.T) {
	data := []byte("abcdefgh")
	plan := shardAssemblyPlan(data)
	plan.Layout.Nodes = []uint64{1, 2, 3}
	plan.Recovery.Shards.Legs = []types.WriteShardLeg{{FromNodeID: 0, ToNodeID: 2, Offset: 0, Size: 8, Path: "circuit", BPS: 1}}
	c := New("http://master.test")
	if _, err := c.assembleRecoveryShards(context.Background(), plan, data, nil); err == nil || !strings.Contains(err.Error(), "accepted content") {
		t.Fatalf("missing pending target accepted: %v", err)
	}
}
