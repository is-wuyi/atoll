package node

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"atoll/pkg/access"
	"atoll/pkg/peerauth"
	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

func TestTransferProbeReportsRequiredCircuit(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer target.Close()
	reports := make(chan types.TransferObservation, 1)
	master := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nodes/transfer-peers":
			_ = json.NewEncoder(w).Encode(types.WriteTransferNodes{Nodes: []types.NodeInfo{{ID: 2, Addr: target.Listener.Addr().String()}}})
		case "/nodes/transfer-observation":
			var observation types.TransferObservation
			if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&observation); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			reports <- observation
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer master.Close()
	n := New(t.TempDir(), master.URL, "", 1<<30)
	n.SetTLS(master.Client().Transport.(*http.Transport).TLSClientConfig.Clone())
	if err := n.ConfigureTransferBudget(types.TransferBudget{UploadBPS: 1 << 20, DownloadBPS: 1 << 20, MaxConcurrent: 1}); err != nil {
		t.Fatal(err)
	}
	if err := n.EnableSecurity(filepath.Join(t.TempDir(), "identity.key"), "", false); err != nil {
		t.Fatal(err)
	}
	var requiredCircuit bool
	if err := n.SetPeerResolver(func(_ context.Context, addr string) (peerhttp.PeerDialer, error) {
		return func(ctx context.Context) peerhttp.PeerDial {
			if addr != target.Listener.Addr().String() {
				return peerhttp.PeerDial{Err: fmt.Errorf("probe used an unapproved target address"), Path: peerhttp.PathUnknown}
			}
			path, required := peerhttp.RequiredPath(ctx)
			requiredCircuit = required && path == peerhttp.PathRelay
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", target.Listener.Addr().String())
			return peerhttp.PeerDial{Conn: conn, Err: err, Identity: "probe-fixture", Path: peerhttp.PathRelay}
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	defer n.sec.base.(*peerhttp.Transport).Close()
	n.httpClient = master.Client()
	n.SetNodeIDForTest(1)
	n.p2p = &nodeP2P{directory: peerauth.Directory{Endpoints: []peerauth.Endpoint{{NodeID: 2, Addr: target.Listener.Addr().String(), Role: peerauth.RoleNode, PeerID: "probe-fixture", ValidUntil: time.Now().Add(time.Minute)}}}}
	rec := httptest.NewRecorder()
	n.handleTransferProbe(rec, httptest.NewRequest(http.MethodPost, "/transfer-probe", bytes.NewBufferString(`{"target_id":2}`)))
	if rec.Code != http.StatusOK || !requiredCircuit {
		t.Fatalf("probe did not require a real circuit: status=%d required=%v", rec.Code, requiredCircuit)
	}
	select {
	case observation := <-reports:
		if observation.FromNodeID != 1 || observation.ToNodeID != 2 || observation.Path != string(peerhttp.PathRelay) || !observation.Available || observation.ThroughputBPS != 0 {
			t.Fatalf("invalid signed circuit observation: %+v", observation)
		}
	case <-time.After(time.Second):
		t.Fatal("circuit probe was not reported")
	}
}

func TestTransferProbeBodyHashThroughSecurityHandler(t *testing.T) {
	fm := newFakeSecMaster(t)
	n := newSecureNode(t, fm, "127.0.0.1:9181", "")
	if err := n.ConfigureTransferBudget(types.TransferBudget{UploadBPS: 1, DownloadBPS: 1, MaxConcurrent: 1}); err != nil {
		t.Fatal(err)
	}
	mustRegister(t, n)
	body := []byte(`{"target_id":2}`)
	ticket := fm.mintTicket(access.TicketRequest{Method: http.MethodPost, Path: "/transfer-probe", BodyHash: sha256Hex(body)}, time.Time{})
	req := httptest.NewRequest(http.MethodPost, "/transfer-probe", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+ticket)
	rec := httptest.NewRecorder()
	n.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("body-bound ticket did not reach the peer guard: status=%d", rec.Code)
	}
	fm.mu.Lock()
	if len(fm.checks) == 0 || fm.checks[len(fm.checks)-1].BodyHash != sha256Hex(body) {
		fm.mu.Unlock()
		t.Fatal("security check did not bind the transfer probe body")
	}
	fm.mu.Unlock()
	other := []byte(`{"target_id":3}`)
	tampered := fm.mintTicket(access.TicketRequest{Method: http.MethodPost, Path: "/transfer-probe", BodyHash: sha256Hex(other)}, time.Time{})
	req = httptest.NewRequest(http.MethodPost, "/transfer-probe", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tampered)
	rec = httptest.NewRecorder()
	n.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("tampered transfer probe body was not rejected: status=%d", rec.Code)
	}
}
