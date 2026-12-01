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
	"testing"
	"time"

	"atoll/node"
	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

func shardExecutionPlan(data []byte) types.WriteChunkPlan {
	objectID := uint64(types.StagingInodeBase<<8 + 99)
	expires := time.Now().Add(time.Minute)
	return types.WriteChunkPlan{Index: 0, Object: types.ContentObject{ID: objectID, Version: 1, LogicalSize: int64(len(data)), StoredSize: int64(len(data)), Encoding: types.PlainEncoding, Checksum: types.CRC32C(data), ChecksumKnown: true}, Layout: types.ReplicaLayout{ObjectID: objectID, Epoch: 2, Scheme: "replicate", Nodes: []uint64{1, 2}}, Confirmations: []uint64{1, 2}, RequiredConfirmations: 2, Transfer: &types.WriteTransferPlan{UploadTargets: []uint64{2}, ExpiresAt: expires, Legs: []types.WriteTransferLeg{{ToNodeID: 2, Path: "circuit", BPS: 100}}}, Recovery: &types.WriteRecovery{Epoch: 2, Attempts: 1, HardUntil: expires, AvoidPaths: []string{"direct"}, CompletedNodes: []uint64{1}, Shards: &types.WriteShardPlan{Version: types.WriteShardRecoveryVersion, ExpiresAt: expires, EstimatedSeconds: 1, Legs: []types.WriteShardLeg{{FromNodeID: 0, ToNodeID: 2, Offset: 0, Size: 4, Path: "circuit", BPS: 100}, {FromNodeID: 1, ToNodeID: 2, Offset: 4, Size: 4, Path: "circuit", BPS: 100}}}}}
}

func TestUploadRecoveryShardsClientAndDoneSourceEndToEnd(t *testing.T) {
	data := []byte("abcdefgh")
	plan := shardExecutionPlan(data)
	var nodes []*node.Node
	var servers []*httptest.Server
	var doneMu sync.Mutex
	done := map[uint64]int{}
	master := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/files/replication" {
			sourceAddr := ""
			if len(servers) > 0 {
				sourceAddr = servers[0].Listener.Addr().String()
			}
			transfer := plan.Transfer
			if id, _ := strconv.ParseUint(r.URL.Query().Get("node_id"), 10, 64); id == 1 {
				transfer = &types.WriteTransferPlan{UploadTargets: []uint64{1}, ExpiresAt: plan.Transfer.ExpiresAt, Legs: []types.WriteTransferLeg{{ToNodeID: 1, Path: "circuit", BPS: 100}}}
			}
			_ = json.NewEncoder(w).Encode(types.ReplicationPlan{Protocol: types.WriteIntegrityProtocol, Object: types.ObjectIntegrity{ObjectID: plan.Object.ID, Size: plan.Object.StoredSize, ChecksumKnown: true, Checksum: plan.Object.Checksum, Replicas: []uint64{1, 2}, Done: []uint64{1}, WriteEpoch: 2}, WriteTransfer: transfer, WriteShards: plan.Recovery.Shards, Sources: []types.NodeInfo{{ID: 1, Addr: sourceAddr}}})
			return
		}
		if r.URL.Path == "/files/writes/shards" {
			_, _ = io.WriteString(w, `{"recorded":true}`)
			return
		}
		if r.URL.Path == "/files/replicated/verified" {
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
			return
		}
		if r.URL.Path == "/security/tickets" {
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "shard-ticket", "expires_at": time.Now().Add(time.Minute)})
			return
		}
		http.NotFound(w, r)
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
	for _, server := range servers {
		defer server.Close()
	}
	put, err := http.NewRequest(http.MethodPut, fmt.Sprintf("%s/objects/%d", servers[0].URL, plan.Object.ID), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	put.Header.Set(types.WriteEpochHeader, "2")
	put.Header.Set(types.WriteAttemptHeader, "0123456789abcdef0123456789abcdef")
	put.Header.Set(types.ChecksumHeader, fmt.Sprintf("%08x", plan.Object.Checksum))
	resp, err := servers[0].Client().Do(put)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("source write status=%d", resp.StatusCode)
	}
	c, err := NewSecure(master.URL, &tls.Config{RootCAs: pool}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetTransferBudget(types.TransferBudget{UploadBPS: 1000, DownloadBPS: 1000, MaxConcurrent: 2}); err != nil {
		t.Fatal(err)
	}
	if err := c.SetSession("shard-test-session"); err != nil {
		t.Fatal(err)
	}
	if err := c.UseSpace(1); err != nil {
		t.Fatal(err)
	}
	if err := c.SetPeerResolver(func(_ context.Context, addr string) (peerhttp.PeerDialer, error) {
		return func(ctx context.Context) peerhttp.PeerDial {
			path, _ := peerhttp.RequiredPath(ctx)
			conn, err := net.Dial("tcp", addr)
			return peerhttp.PeerDial{Conn: conn, Err: err, Path: path, Identity: "shard-e2e"}
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	failed, err := c.uploadRecoveryShards(context.Background(), types.WriteUpload{ID: types.StagingInodeBase + 7, PlanID: "shard-e2e", Revision: 1}, types.PlanWriteChunkResponse{Plan: plan, Chunk: types.ChunkInfo{ID: plan.Object.ID, Size: plan.Object.StoredSize, Checksum: plan.Object.Checksum, ChecksumKnown: true, Replicas: []uint64{1, 2}, Done: []uint64{1}}, Nodes: []types.NodeInfo{{ID: 1, Addr: servers[0].Listener.Addr().String()}, {ID: 2, Addr: servers[1].Listener.Addr().String()}}}, data)
	if err != nil || len(failed) != 0 {
		t.Fatalf("range upload failed: failed=%v err=%v", failed, err)
	}
	// The fixture waits for both receipts and worker exit, not just the visible file.
	deadline := time.Now().Add(10 * time.Second)
	for {
		content, readErr := os.ReadFile(filepath.Join(nodes[1].DataDirForTest(), "objects", fmt.Sprintf("%02x", plan.Object.ID%256), fmt.Sprint(plan.Object.ID)))
		doneMu.Lock()
		bothDone := done[1] > 0 && done[2] > 0
		doneMu.Unlock()
		if readErr == nil && bothDone && nodes[1].ShardPullIdleForTest(plan.Object.ID) {
			if !bytes.Equal(content, data) {
				t.Fatalf("assembled content=%q", content)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("done source was not pulled: content_err=%v done=%v", readErr, done)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
