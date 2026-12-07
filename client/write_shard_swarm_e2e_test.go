package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"atoll/node"
	"atoll/pkg/types"
)

const swarmTestRangeSize = 64 << 10

func initialSwarmExecutionPlan(data []byte) types.WriteChunkPlan {
	objectID := uint64(types.StagingInodeBase<<8 + 101)
	expires := time.Now().Add(time.Minute)
	return types.WriteChunkPlan{Index: 0, Object: types.ContentObject{ID: objectID, Version: 1, LogicalSize: int64(len(data)), StoredSize: int64(len(data)), Encoding: types.PlainEncoding, Checksum: types.CRC32C(data), ChecksumKnown: true}, Layout: types.ReplicaLayout{ObjectID: objectID, Epoch: 1, Scheme: "replicate", Nodes: []uint64{1, 2}}, Confirmations: []uint64{1, 2}, RequiredConfirmations: 2,
		Transfer: &types.WriteTransferPlan{UploadTargets: []uint64{1, 2}, ExpiresAt: expires, Legs: []types.WriteTransferLeg{{ToNodeID: 1, Path: "https", BPS: 4 << 20}, {ToNodeID: 2, Path: "https", BPS: 4 << 20}}},
		Recovery: &types.WriteRecovery{Epoch: 1, HardUntil: expires},
		Shards: &types.WriteShardPlan{Version: types.WriteShardSwarmVersion, ExpiresAt: expires, EstimatedSeconds: 1, Legs: []types.WriteShardLeg{
			{ToNodeID: 1, Offset: 0, Size: swarmTestRangeSize, Path: "https", BPS: 4 << 20},
			{ToNodeID: 2, Offset: swarmTestRangeSize, Size: swarmTestRangeSize, Path: "https", BPS: 4 << 20},
			{ToNodeID: 1, Offset: 2 * swarmTestRangeSize, Size: swarmTestRangeSize, Path: "https", BPS: 4 << 20},
			{FromNodeID: 1, ToNodeID: 2, Offset: 0, Size: swarmTestRangeSize, Path: "https", BPS: 4 << 20, SourceEpoch: 1},
			{FromNodeID: 2, ToNodeID: 1, Offset: swarmTestRangeSize, Size: swarmTestRangeSize, Path: "https", BPS: 4 << 20, SourceEpoch: 1},
			{FromNodeID: 1, ToNodeID: 2, Offset: 2 * swarmTestRangeSize, Size: swarmTestRangeSize, Path: "https", BPS: 4 << 20, SourceEpoch: 1},
		}}}
}

type swarmTestGate struct {
	base               http.RoundTripper
	pending, peerProof chan struct{}
	once               sync.Once
}

func (g *swarmTestGate) RoundTrip(r *http.Request) (*http.Response, error) {
	want := fmt.Sprintf("bytes %d-%d/%d", 2*swarmTestRangeSize, 3*swarmTestRangeSize-1, 3*swarmTestRangeSize)
	if r.Method == http.MethodPut && r.Header.Get("Content-Range") == want {
		r = r.Clone(r.Context())
		r.Body = &swarmTestBody{ReadCloser: r.Body, gate: g, ctx: r.Context(), beforeGate: swarmTestRangeSize / 2}
	}
	return g.base.RoundTrip(r)
}

type swarmTestBody struct {
	io.ReadCloser
	gate       *swarmTestGate
	ctx        context.Context
	beforeGate int
}

func (b *swarmTestBody) Read(p []byte) (int, error) {
	if b.beforeGate > 0 {
		n, err := b.ReadCloser.Read(p[:min(len(p), b.beforeGate)])
		b.beforeGate -= n
		return n, err
	}
	b.gate.once.Do(func() { close(b.gate.pending) })
	select {
	case <-b.gate.peerProof:
		return b.ReadCloser.Read(p)
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	}
}

func TestUploadInitialShardSwarmClientAndPeerCompletionEndToEnd(t *testing.T) {
	data := bytes.Repeat([]byte("atoll-shard!"), 3*swarmTestRangeSize/12)
	plan := initialSwarmExecutionPlan(data)
	servers := []*httptest.Server{httptest.NewUnstartedServer(nil), httptest.NewUnstartedServer(nil)}
	addresses := []types.NodeInfo{{ID: 1, Addr: servers[0].Listener.Addr().String()}, {ID: 2, Addr: servers[1].Listener.Addr().String()}}
	gate := &swarmTestGate{pending: make(chan struct{}), peerProof: make(chan struct{})}
	var done [2]atomic.Int64
	var clientBytes [2]atomic.Int64
	var proofOnce sync.Once
	master := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/files/replication":
			id, _ := strconv.ParseUint(r.URL.Query().Get("node_id"), 10, 64)
			if id != 1 && id != 2 {
				http.Error(w, "missing node id", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(types.ReplicationPlan{Protocol: types.WriteIntegrityProtocol,
				Object:        types.ObjectIntegrity{ObjectID: plan.Object.ID, Size: plan.Object.StoredSize, ChecksumKnown: true, Checksum: plan.Object.Checksum, Replicas: []uint64{1, 2}, WriteEpoch: 1},
				WriteTransfer: plan.Transfer, WriteShards: plan.Shards, Sources: []types.NodeInfo{addresses[2-id]}})
		case "/files/writes/shards":
			var report types.WriteShardCoverageReport
			if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
				http.Error(w, "invalid proof", http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `{"recorded":true}`)
			for _, shard := range report.Ranges {
				if report.NodeID == 2 && shard.Offset == 0 && shard.Size == swarmTestRangeSize && shard.Checksum == types.CRC32C(data[:swarmTestRangeSize]) {
					proofOnce.Do(func() { close(gate.peerProof) })
				}
			}
		case "/files/replicated/verified":
			var receipt struct {
				NodeID uint64 `json:"node_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&receipt); err != nil || receipt.NodeID != 1 && receipt.NodeID != 2 {
				http.Error(w, "invalid receipt", http.StatusBadRequest)
				return
			}
			done[receipt.NodeID-1].Add(1)
			_, _ = io.WriteString(w, `{"marked":true}`)
		case "/security/tickets":
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "swarm-ticket", "expires_at": time.Now().Add(time.Minute)})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(master.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	pool := x509.NewCertPool()
	pool.AddCert(master.Certificate())
	var nodes []*node.Node
	for i, server := range servers {
		n := node.New(t.TempDir(), master.URL, "", 1<<30)
		n.SetTLS(&tls.Config{RootCAs: pool})
		if err := n.ConfigureTransferBudget(types.TransferBudget{UploadBPS: 8 << 20, DownloadBPS: 8 << 20, MaxConcurrent: 4}); err != nil {
			t.Fatal(err)
		}
		n.SetNodeIDForTest(uint64(i + 1))
		nodes = append(nodes, n)
		base := n.Handler()
		server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if i == 0 && r.Method == http.MethodGet && r.Header.Get("Range") == fmt.Sprintf("bytes=0-%d", swarmTestRangeSize-1) {
				// This peer must supply an already staged range while the client
				// is still sending the last range to the same source node.
				select {
				case <-gate.pending:
				case <-ctx.Done():
					return
				}
			}
			if r.Method == http.MethodPut {
				clientBytes[i].Add(r.ContentLength)
			}
			base.ServeHTTP(w, r)
		})
		server.StartTLS()
		pool.AddCert(server.Certificate())
		t.Cleanup(server.Close)
		t.Cleanup(func() { _ = n.CloseP2P() })
	}
	c, err := NewSecure(master.URL, &tls.Config{RootCAs: pool}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetTransferBudget(types.TransferBudget{UploadBPS: 8 << 20, DownloadBPS: 8 << 20, MaxConcurrent: 2}); err != nil {
		t.Fatal(err)
	}
	if err := c.SetSession("swarm-test-session"); err != nil {
		t.Fatal(err)
	}
	if err := c.UseSpace(1); err != nil {
		t.Fatal(err)
	}
	gate.base = c.HTTP.Transport
	c.HTTP.Transport = gate
	out := types.PlanWriteChunkResponse{Plan: plan, Chunk: types.ChunkInfo{ID: plan.Object.ID, Size: plan.Object.StoredSize, Checksum: plan.Object.Checksum, ChecksumKnown: true, Replicas: []uint64{1, 2}}, Nodes: addresses}
	upload := types.WriteUpload{ID: types.StagingInodeBase + 7, PlanID: "swarm-e2e", Revision: 1}
	if failed, err := c.uploadRecoveryShards(ctx, upload, out, data); err != nil || len(failed) != 0 {
		t.Fatalf("overlapping transfer failed: targets=%v err=%v", failed, err)
	}
	select {
	case <-gate.peerProof:
	default:
		t.Fatal("the client finished without a successful peer range during upload")
	}
	for done[0].Load() == 0 || done[1].Load() == 0 || !nodes[0].ShardPullIdleForTest(plan.Object.ID) || !nodes[1].ShardPullIdleForTest(plan.Object.ID) {
		select {
		case <-ctx.Done():
			t.Fatalf("peer completion did not finish: receipts=%d/%d", done[0].Load(), done[1].Load())
		case <-time.After(5 * time.Millisecond):
		}
	}
	for i, n := range nodes {
		file := filepath.Join(n.DataDirForTest(), "objects", fmt.Sprintf("%02x", plan.Object.ID%256), fmt.Sprint(plan.Object.ID))
		got, err := os.ReadFile(file)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("node %d assembled bytes=%d err=%v", i+1, len(got), err)
		}
	}
	if first, second := clientBytes[0].Load(), clientBytes[1].Load(); first != 2*swarmTestRangeSize || second != swarmTestRangeSize {
		t.Fatalf("client did not upload exactly one object distributed across two ingress nodes: %d/%d", first, second)
	}
}
