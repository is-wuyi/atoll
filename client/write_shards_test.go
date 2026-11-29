package client

import (
	"context"
	"fmt"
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
