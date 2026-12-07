package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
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
	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

func initialSwarmExecutionPlan(data []byte) types.WriteChunkPlan {
	objectID := uint64(types.StagingInodeBase<<8 + 101)
	expires := time.Now().Add(time.Minute)
	return types.WriteChunkPlan{Index: 0, Object: types.ContentObject{ID: objectID, Version: 1, LogicalSize: int64(len(data)), StoredSize: int64(len(data)), Encoding: types.PlainEncoding, Checksum: types.CRC32C(data), ChecksumKnown: true}, Layout: types.ReplicaLayout{ObjectID: objectID, Epoch: 1, Scheme: "replicate", Nodes: []uint64{1, 2}}, Confirmations: []uint64{1, 2}, RequiredConfirmations: 2,
		Transfer: &types.WriteTransferPlan{UploadTargets: []uint64{1, 2}, ExpiresAt: expires, Legs: []types.WriteTransferLeg{{ToNodeID: 1, Path: "circuit", BPS: 100}, {ToNodeID: 2, Path: "circuit", BPS: 100}}},
		Recovery: &types.WriteRecovery{Epoch: 1, HardUntil: expires},
		Shards: &types.WriteShardPlan{Version: types.WriteShardSwarmVersion, ExpiresAt: expires, EstimatedSeconds: 1, Legs: []types.WriteShardLeg{
			{FromNodeID: 0, ToNodeID: 1, Offset: 0, Size: 4, Path: "circuit", BPS: 100},
			{FromNodeID: 0, ToNodeID: 2, Offset: 4, Size: 4, Path: "circuit", BPS: 100},
			{FromNodeID: 1, ToNodeID: 2, Offset: 0, Size: 4, Path: "circuit", BPS: 100, SourceEpoch: 1},
			{FromNodeID: 2, ToNodeID: 1, Offset: 4, Size: 4, Path: "circuit", BPS: 100, SourceEpoch: 1},
		}}}
}

func TestUploadInitialShardSwarmClientAndPeerCompletionEndToEnd(t *testing.T) {
	data := []byte("abcdefgh")
	plan := initialSwarmExecutionPlan(data)
	var nodes []*node.Node
	var servers []*httptest.Server
	var doneMu sync.Mutex
	done := map[uint64]int{}
	var pulls atomic.Int64
	var clientBytes [2]atomic.Int64
	peerStarted := make(chan struct{})
	releasePeer := make(chan struct{})
	var peerOnce sync.Once
	master := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/files/replication":
			id, _ := strconv.ParseUint(r.URL.Query().Get("node_id"), 10, 64)
			var sources []types.NodeInfo
			for i, n := range nodes {
				if n.NodeIDForTest() != id {
					sources = append(sources, types.NodeInfo{ID: n.NodeIDForTest(), Addr: servers[i].Listener.Addr().String()})
				}
			}
			_ = json.NewEncoder(w).Encode(types.ReplicationPlan{Protocol: types.WriteIntegrityProtocol, Object: types.ObjectIntegrity{ObjectID: plan.Object.ID, Size: plan.Object.StoredSize, ChecksumKnown: true, Checksum: plan.Object.Checksum, Replicas: []uint64{1, 2}, WriteEpoch: 1}, WriteTransfer: plan.Transfer, WriteShards: plan.Shards, Sources: sources})
		case "/files/writes/shards":
			_, _ = io.WriteString(w, `{"recorded":true}`)
		case "/files/replicated/verified":
			var receipt struct {
				NodeID uint64 `json:"node_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&receipt); err != nil {
				http.Error(w, "invalid receipt", http.StatusBadRequest)
				return
			}
			doneMu.Lock()
			done[receipt.NodeID]++
			doneMu.Unlock()
			_, _ = io.WriteString(w, `{"marked":true}`)
		case "/security/tickets":
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "swarm-ticket", "expires_at": time.Now().Add(time.Minute)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer master.Close()
	pool := x509.NewCertPool()
	pool.AddCert(master.Certificate())
	for i := uint64(1); i <= 2; i++ {
		n := node.New(t.TempDir(), master.URL, "", 1<<30)
		if err := n.ConfigureTransferBudget(types.TransferBudget{UploadBPS: 1000, DownloadBPS: 1000, MaxConcurrent: 4}); err != nil {
			t.Fatal(err)
		}
		n.SetNodeIDForTest(i)
		server := httptest.NewTLSServer(n.Handler())
		pool.AddCert(server.Certificate())
		nodes = append(nodes, n)
		servers = append(servers, server)
	}
	for _, n := range nodes {
		n.SetTLS(&tls.Config{RootCAs: pool})
	}
	for i, server := range servers {
		base := server.Config.Handler
		server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && r.Header.Get("Content-Range") != "" {
				body, _ := io.ReadAll(r.Body)
				clientBytes[i].Add(int64(len(body)))
				r.Body = io.NopCloser(bytes.NewReader(body))
				r.ContentLength = int64(len(body))
			}
			if r.Method == http.MethodGet && r.Header.Get(types.WriteShardSourceHeader) != "" {
				pulls.Add(1)
				peerOnce.Do(func() { close(peerStarted) })
				<-releasePeer
			}
			base.ServeHTTP(w, r)
		})
	}
	for _, server := range servers {
		defer server.Close()
	}
	c, err := NewSecure(master.URL, &tls.Config{RootCAs: pool}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetTransferBudget(types.TransferBudget{UploadBPS: 1000, DownloadBPS: 1000, MaxConcurrent: 2}); err != nil {
		t.Fatal(err)
	}
	if err := c.SetSession("swarm-test-session"); err != nil {
		t.Fatal(err)
	}
	if err := c.UseSpace(1); err != nil {
		t.Fatal(err)
	}
	if err := c.SetPeerResolver(func(_ context.Context, addr string) (peerhttp.PeerDialer, error) {
		return func(ctx context.Context) peerhttp.PeerDial {
			path, _ := peerhttp.RequiredPath(ctx)
			conn, err := net.Dial("tcp", addr)
			return peerhttp.PeerDial{Conn: conn, Err: err, Path: path, Identity: "swarm-e2e"}
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		failed, uploadErr := c.uploadRecoveryShards(context.Background(), types.WriteUpload{ID: types.StagingInodeBase + 7, PlanID: "swarm-e2e", Revision: 1}, types.PlanWriteChunkResponse{Plan: plan, Chunk: types.ChunkInfo{ID: plan.Object.ID, Size: plan.Object.StoredSize, Checksum: plan.Object.Checksum, ChecksumKnown: true, Replicas: []uint64{1, 2}}, Nodes: []types.NodeInfo{{ID: 1, Addr: servers[0].Listener.Addr().String()}, {ID: 2, Addr: servers[1].Listener.Addr().String()}}}, data)
		if uploadErr == nil && len(failed) > 0 {
			uploadErr = fmt.Errorf("failed targets: %v", failed)
		}
		result <- uploadErr
	}()
	select {
	case <-peerStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("node-to-peer range fetch did not start")
	}
	// The peer fetch is held while the client's remaining range can still arrive.
	close(releasePeer)
	if err := <-result; err != nil {
		t.Fatalf("initial swarm upload failed: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		first, firstErr := os.ReadFile(filepath.Join(nodes[0].DataDirForTest(), "objects", fmt.Sprintf("%02x", plan.Object.ID%256), fmt.Sprint(plan.Object.ID)))
		second, secondErr := os.ReadFile(filepath.Join(nodes[1].DataDirForTest(), "objects", fmt.Sprintf("%02x", plan.Object.ID%256), fmt.Sprint(plan.Object.ID)))
		doneMu.Lock()
		bothDone := done[1] > 0 && done[2] > 0
		doneMu.Unlock()
		if firstErr == nil && secondErr == nil && bothDone && nodes[0].ShardPullIdleForTest(plan.Object.ID) && nodes[1].ShardPullIdleForTest(plan.Object.ID) {
			if !bytes.Equal(first, data) || !bytes.Equal(second, data) {
				t.Fatalf("assembled content differs: %q / %q", first, second)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("peer completion did not finish: first=%v second=%v done=%v", firstErr, secondErr, done)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := clientBytes[0].Load() + clientBytes[1].Load(); got != int64(len(data)) {
		t.Fatalf("client uploaded %d bytes, want exactly one object worth %d", got, len(data))
	}
	if clientBytes[0].Load() == 0 || clientBytes[1].Load() == 0 {
		t.Fatalf("client did not use both ingress nodes: %d/%d", clientBytes[0].Load(), clientBytes[1].Load())
	}
	if pulls.Load() == 0 {
		t.Fatal("no node-to-node completion request was observed")
	}
}
