package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

func TestUploadRecoverableChunkFailedNodesKeepNormalProbe(t *testing.T) {
	health := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer health.Close()
	c, err := NewSecure("https://master.test", health.Client().Transport.(*http.Transport).TLSClientConfig.Clone(), false)
	if err != nil {
		t.Fatal(err)
	}
	c.SetPutTimeout(40 * time.Millisecond)
	c.writePathRecovery = true
	c.transferEnabled = true
	if err := c.SetTransferBudget(types.TransferBudget{UploadBPS: 1024, DownloadBPS: 1024, MaxConcurrent: 1}); err != nil {
		t.Fatal(err)
	}
	var probeRequired []bool
	if err := c.SetPeerResolver(func(context.Context, string) (peerhttp.PeerDialer, error) {
		return func(ctx context.Context) peerhttp.PeerDial {
			_, required := peerhttp.RequiredPath(ctx)
			probeRequired = append(probeRequired, required)
			conn, err := net.Dial("tcp", health.Listener.Addr().String())
			return peerhttp.PeerDial{Conn: conn, Err: err, Path: peerhttp.PathDirect, Identity: "recovery-fixture"}
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	defer c.secTransport.base.(*peerhttp.Transport).Close()

	upload := types.WriteUpload{ID: types.StagingInodeBase + 7, PlanID: "failed-node-probe", Revision: 1}
	data := bytes.Repeat([]byte("p"), 1024)
	hardUntil := time.Now().Add(5 * time.Second)
	initial := pathRecoveryFlowPlan(upload, data, peerhttp.PathDirect, hardUntil, 1, 0, "")
	chunk := types.ChunkInfo{ID: initial.Object.ID, Index: 0, Size: initial.Object.StoredSize, Checksum: initial.Object.Checksum, ChecksumKnown: true, Replicas: []uint64{1, 2}, Done: []uint64{2}}
	nodes := []types.NodeInfo{{ID: 1, Addr: "node1.test:80"}, {ID: 2, Addr: "node2.test:80"}, {ID: 3, Addr: "node3.test:80"}}
	var epoch atomic.Uint64
	epoch.Store(1)
	var recoveries atomic.Int64
	c.HTTP.Transport = plannedTestTransport(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/objects/"):
			if epoch.Load() == 1 && strings.HasPrefix(r.Host, "node1.test") {
				return nil, fmt.Errorf("fixture source failed")
			}
			if r.Body != nil {
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()
			}
			return pathRecoveryFlowResponse(r, http.StatusCreated, map[string]int64{"size": int64(len(data))})
		case r.URL.Path == "/writes/status":
			state := types.WriteChunkStatus{Index: 0, Epoch: epoch.Load()}
			if epoch.Load() == 2 {
				state.Ready = true
				state.Done = []uint64{2, 3}
			}
			return pathRecoveryFlowResponse(r, http.StatusOK, types.WriteStatus{UploadID: upload.ID, Chunks: []types.WriteChunkStatus{state}})
		case r.URL.Path == "/writes/transfer-nodes":
			return pathRecoveryFlowResponse(r, http.StatusOK, types.WriteTransferNodes{Nodes: []types.NodeInfo{{ID: 2, Addr: health.Listener.Addr().String()}}, ObservationTTLSeconds: 30})
		case r.URL.Path == "/writes/chunks/recover":
			var req types.RecoverWriteChunkRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				return nil, err
			}
			recoveries.Add(1)
			if !reflect.DeepEqual(req.FailedNodes, []uint64{1}) || len(req.AvoidPaths) != 0 || req.Network == nil || len(req.Network.Links) != 1 || !req.Network.Links[0].Available || req.Network.Links[0].Path != string(peerhttp.PathDirect) {
				return nil, fmt.Errorf("failed-node recovery changed path discovery: %+v", req)
			}
			next := pathRecoveryFlowPlan(upload, data, peerhttp.PathDirect, hardUntil, 2, 1, req.OpID)
			next.Layout.Nodes = []uint64{2, 3}
			next.Confirmations = []uint64{2, 3}
			next.Transfer.UploadTargets = []uint64{2}
			next.Transfer.Legs = []types.WriteTransferLeg{{ToNodeID: 2, Path: string(peerhttp.PathDirect), BPS: 1}, {FromNodeID: 2, ToNodeID: 3, Path: string(peerhttp.PathDirect), BPS: 1}}
			next.Recovery.FailedNodes = []uint64{1}
			next.Recovery.AvoidPaths = nil
			next.Recovery.CompletedNodes = nil
			next.Recovery.Excluded = []uint64{1}
			recovered := chunk
			recovered.Replicas = []uint64{2, 3}
			recovered.Done = []uint64{2}
			epoch.Store(2)
			return pathRecoveryFlowResponse(r, http.StatusOK, types.PlanWriteChunkResponse{Plan: next, Chunk: recovered, Nodes: nodes[1:]})
		default:
			return nil, fmt.Errorf("unexpected request %s %s", r.Method, r.URL.String())
		}
	})
	geometry := types.PlanWriteChunkRequest{WriteBinding: plannedBinding(upload), LogicalSize: int64(len(data)), StoredSize: int64(len(data)), Encoding: types.PlainEncoding, Checksum: types.CRC32C(data)}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.uploadRecoverableChunk(ctx, upload, geometry, types.PlanWriteChunkResponse{Plan: initial, Chunk: chunk, Nodes: nodes}, data); err != nil {
		t.Fatalf("failed-node recovery changed ordinary discovery semantics: %v", err)
	}
	if recoveries.Load() != 1 || !reflect.DeepEqual(probeRequired, []bool{false}) {
		t.Fatalf("failed-node recovery forced a circuit probe: recoveries=%d required=%v", recoveries.Load(), probeRequired)
	}
}

func TestUploadRecoverableChunkUnavailablePeerProbeContinues(t *testing.T) {
	c := New("http://master.test")
	c.SetPutTimeout(40 * time.Millisecond)
	c.writePathRecovery = true
	c.transferEnabled = true
	if err := c.SetTransferBudget(types.TransferBudget{UploadBPS: 1024, DownloadBPS: 1024, MaxConcurrent: 1}); err != nil {
		t.Fatal(err)
	}
	upload := types.WriteUpload{ID: types.StagingInodeBase + 7, PlanID: "missing-peer-fallback", Revision: 1}
	data := bytes.Repeat([]byte("p"), 1024)
	hardUntil := time.Now().Add(5 * time.Second)
	initial := pathRecoveryFlowPlan(upload, data, peerhttp.PathDirect, hardUntil, 1, 0, "")
	chunk := types.ChunkInfo{ID: initial.Object.ID, Index: 0, Size: initial.Object.StoredSize, Checksum: initial.Object.Checksum, ChecksumKnown: true, Replicas: []uint64{1, 2}, Done: []uint64{1}}
	nodes := []types.NodeInfo{{ID: 1, Addr: "node1.test:80"}, {ID: 2, Addr: "node2.test:80"}}
	var statusCalls atomic.Int64
	c.HTTP.Transport = plannedTestTransport(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/objects/"):
			if r.Body != nil {
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()
			}
			return pathRecoveryFlowResponse(r, http.StatusCreated, map[string]int64{"size": int64(len(data))})
		case r.URL.Path == "/writes/status":
			calls := statusCalls.Add(1)
			state := types.WriteChunkStatus{Index: 0, Epoch: 1}
			if calls >= 8 {
				state.Ready = true
				state.Done = []uint64{1, 2}
			} else {
				state.Progress = []types.WriteNodeProgress{{NodeID: 1, Attempt: 1, Bytes: calls, UpdatedAt: time.Now()}, {NodeID: 2, Attempt: 1, Bytes: calls, UpdatedAt: time.Now()}}
			}
			return pathRecoveryFlowResponse(r, http.StatusOK, types.WriteStatus{UploadID: upload.ID, Chunks: []types.WriteChunkStatus{state}})
		default:
			return nil, fmt.Errorf("missing peer transport must not issue %s %s", r.Method, r.URL.String())
		}
	})
	geometry := types.PlanWriteChunkRequest{WriteBinding: plannedBinding(upload), LogicalSize: int64(len(data)), StoredSize: int64(len(data)), Encoding: types.PlainEncoding, Checksum: types.CRC32C(data)}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.uploadRecoverableChunk(ctx, upload, geometry, types.PlanWriteChunkResponse{Plan: initial, Chunk: chunk, Nodes: nodes}, data); err != nil {
		t.Fatalf("unavailable circuit probe abandoned the progressing original plan: %v", err)
	}
	if statusCalls.Load() < 8 {
		t.Fatalf("original plan did not finish after the probe error: %d", statusCalls.Load())
	}
}
