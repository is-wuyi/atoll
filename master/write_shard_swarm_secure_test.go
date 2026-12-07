package master

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"atoll/client"
	"atoll/master/meta"
	"atoll/node"
	"atoll/pkg/contentcrypto"
	"atoll/pkg/types"
)

type shardResponse struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *shardResponse) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *shardResponse) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *shardResponse) Write(p []byte) (int, error) {
	count, err := r.ResponseWriter.Write(p)
	r.bytes += int64(count)
	return count, err
}

type shardBody struct {
	io.ReadCloser
	bytes int64
}

func (r *shardBody) Read(p []byte) (int, error) {
	count, err := r.ReadCloser.Read(p)
	r.bytes += int64(count)
	return count, err
}

type swarmTLSNode struct {
	*node.Node
	server                  *httptest.Server
	ingressBytes, peerBytes atomic.Int64
	retryBytes, sourceFails atomic.Int64
	fullPUTs                atomic.Int64
}

func startSwarmTLSNode(t *testing.T, store *meta.Store, masterURL string, tlsCfg *tls.Config, failFirstSource bool) *swarmTLSNode {
	t.Helper()
	s := &swarmTLSNode{server: httptest.NewUnstartedServer(nil)}
	t.Cleanup(s.server.Close)
	dir := t.TempDir()
	s.Node = node.New(dir, masterURL, s.server.Listener.Addr().String(), 1<<30)
	s.SetTLS(tlsCfg)
	if err := s.ConfigureTransferBudget(types.TransferBudget{UploadBPS: 4 << 20, DownloadBPS: 16 << 20, MaxConcurrent: 4}); err != nil {
		t.Fatal(err)
	}
	invite, err := store.CreateDeviceInvite(time.Now().Add(time.Minute), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.EnableSecurity(filepath.Join(dir, "device.key"), invite, false); err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	s.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.Header.Get("Content-Range") != "":
			body := &shardBody{ReadCloser: r.Body}
			r.Body = body
			response := &shardResponse{ResponseWriter: w}
			handler.ServeHTTP(response, r)
			if response.status == http.StatusCreated || response.status == http.StatusPartialContent {
				if r.Header.Get(types.WriteEpochHeader) == "1" {
					s.ingressBytes.Add(body.bytes)
				} else {
					s.retryBytes.Add(body.bytes)
				}
			}
		case r.Method == http.MethodGet && r.Header.Get(types.WriteShardSourceHeader) != "":
			if failFirstSource && r.Header.Get(types.WriteEpochHeader) == "1" {
				s.sourceFails.Add(1)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			response := &shardResponse{ResponseWriter: w}
			handler.ServeHTTP(response, r)
			if response.status == http.StatusPartialContent {
				s.peerBytes.Add(response.bytes)
			}
		default:
			if r.Method == http.MethodPut && r.ContentLength != 0 {
				s.fullPUTs.Add(1)
			}
			handler.ServeHTTP(w, r)
		}
	})
	s.server.StartTLS()
	t.Cleanup(func() { _ = s.CloseP2P() })
	return s
}

func TestSecureInitialShardSwarmAcrossTwoNodes(t *testing.T) {
	testSecureInitialShardSwarm(t, false)
}

func TestSecureInitialShardSwarmRetriesFailedPeer(t *testing.T) {
	testSecureInitialShardSwarm(t, true)
}

func testSecureInitialShardSwarm(t *testing.T, failSource bool) {
	t.Helper()
	store, err := meta.Open(filepath.Join(t.TempDir(), "meta.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	_, space, err := store.BootstrapSecurity("admin", secAdminPassword, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	tlsCfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	srv := NewServer(store, time.Minute)
	srv.SetTLS(tlsCfg)
	if err := srv.EnableSecurity(SecurityConfig{ControlToken: secControlToken}); err != nil {
		t.Fatal(err)
	}
	kek, err := contentcrypto.NewKEK("swarm-test")
	if err != nil {
		t.Fatal(err)
	}
	srv.SetContentKEK(kek)
	cfg := WritePlanningConfig{MaxReplicas: 2, TransferPlanning: true, RelayBudget: types.TransferBudget{UploadBPS: 4 << 20, DownloadBPS: 16 << 20, MaxConcurrent: 8}}
	if err := srv.EnableWritePlanning(cfg); err != nil {
		t.Fatal(err)
	}
	var first, retry atomic.Pointer[types.PlanWriteChunkResponse]
	handler := srv.Handler()
	master := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/writes/chunks" && r.URL.Path != "/writes/chunks/recover" {
			handler.ServeHTTP(w, r)
			return
		}
		recorded := httptest.NewRecorder()
		handler.ServeHTTP(recorded, r)
		if recorded.Code == http.StatusOK {
			var out types.PlanWriteChunkResponse
			if err := json.Unmarshal(recorded.Body.Bytes(), &out); err != nil {
				t.Errorf("record executed plan: %v", err)
			} else if r.URL.Path == "/writes/chunks" {
				first.Store(&out)
			} else {
				retry.Store(&out)
			}
		}
		for key, values := range recorded.Header() {
			w.Header()[key] = values
		}
		w.WriteHeader(recorded.Code)
		_, _ = io.Copy(w, recorded.Body)
	}))
	t.Cleanup(master.Close)
	pool.AddCert(master.Certificate())
	peers := []*swarmTLSNode{
		startSwarmTLSNode(t, store, master.URL, tlsCfg, failSource),
		startSwarmTLSNode(t, store, master.URL, tlsCfg, false),
	}
	for _, peer := range peers {
		pool.AddCert(peer.server.Certificate())
	}
	for i, peer := range peers {
		if err := peer.Register(); err != nil {
			t.Fatal(err)
		}
		profile := meta.NodePlacementProfile{NodeID: peer.NodeIDForTest(), FailureDomains: map[string]string{"host": fmt.Sprint(i)}, UploadBPS: 4 << 20, DownloadBPS: 16 << 20, MaxTransferConcurrency: 4}
		if err := store.SetNodePlacementProfile(profile); err != nil {
			t.Fatal(err)
		}
	}
	// Bootstrap only reachability; the client discovers its own HTTPS links.
	prober := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}, Timeout: 3 * time.Second}
	defer prober.CloseIdleConnections()
	for i, peer := range peers {
		other := peers[1-i]
		started := time.Now()
		resp, err := prober.Get(other.server.URL + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("node health status %d", resp.StatusCode)
		}
		if err := srv.RecordTransferObservation(types.TransferObservation{FromNodeID: peer.NodeIDForTest(), ToNodeID: other.NodeIDForTest(), Path: "https", Available: true, RTTMs: float64(time.Since(started).Microseconds()) / 1000, ObservedAt: time.Now()}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	cl, err := client.NewSecure(master.URL, tlsCfg, false)
	if err != nil {
		t.Fatal(err)
	}
	cl.SetRequireEncryption()
	if failSource {
		cl.SetPutTimeout(6 * time.Second)
	}
	if err := cl.SetTransferBudget(types.TransferBudget{UploadBPS: 2 << 20, DownloadBPS: 8 << 20, MaxConcurrent: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Login(t.Context(), "admin", secAdminPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.SetProtection("/", types.ProtectionSecurity); err != nil {
		t.Fatal(err)
	}

	data := make([]byte, 4*types.AeadRecordPlaintext)
	for i := range data {
		data[i] = byte(i*31 + (i >> 16))
	}
	if err := cl.PutReader("/swarm", int64(len(data)), bytes.NewReader(data), 2); err != nil {
		t.Fatal(err)
	}
	in, err := store.ResolvePath(space.InternalPath + "/swarm")
	if err != nil || in.Content == nil || len(in.Content.Extents) != 1 {
		t.Fatalf("committed manifest missing: %v", err)
	}
	object := in.Content.Extents[0].Object
	if object.Encoding != types.AeadRecordEncoding {
		t.Fatalf("expected AEAD, got %q", object.Encoding)
	}
	gotFirst := first.Load()
	if gotFirst == nil || gotFirst.Plan.Shards == nil || gotFirst.Plan.Layout.Epoch != 1 || gotFirst.Plan.RequiredConfirmations != 2 {
		t.Fatal("first execution did not use a two-confirmation shard swarm")
	}
	wantEpoch := uint64(1)
	if failSource {
		wantEpoch = 2
		next := retry.Load()
		if next == nil || next.Plan.Recovery == nil || next.Plan.Recovery.Shards == nil || !next.Plan.Recovery.RetryShards ||
			!types.SameUint64Set(gotFirst.Plan.Layout.Nodes, next.Plan.Layout.Nodes) || !types.SameUint64Set(gotFirst.Plan.Confirmations, next.Plan.Confirmations) ||
			!gotFirst.Plan.Recovery.HardUntil.Equal(next.Plan.Recovery.HardUntil) || gotFirst.Plan.RequiredConfirmations != next.Plan.RequiredConfirmations {
			t.Fatal("failed source was not reassigned with unchanged safety conditions")
		}
		if peers[0].sourceFails.Load() != 3 || peers[0].retryBytes.Load() != 0 || peers[1].retryBytes.Load() != object.StoredSize {
			t.Fatalf("bounded source failure or retry accounting: failed GETs=%d retry bytes=%d/%d", peers[0].sourceFails.Load(), peers[0].retryBytes.Load(), peers[1].retryBytes.Load())
		}
		for _, leg := range next.Plan.Recovery.Shards.Legs {
			if leg.FromNodeID != 0 || leg.ToNodeID != peers[1].NodeIDForTest() {
				t.Fatalf("retry included an unavailable source or completed target: %+v", leg)
			}
		}
	} else if retry.Load() != nil {
		t.Fatal("healthy sample replanned")
	}
	d, err := store.ObjectIntegrity(object.ID)
	if err != nil || !types.SameUint64Set(d.Done, []uint64{peers[0].NodeIDForTest(), peers[1].NodeIDForTest()}) || d.WriteEpoch != wantEpoch {
		t.Fatalf("expected two verified receipts at epoch %d: done=%v epoch=%d err=%v", wantEpoch, d.Done, d.WriteEpoch, err)
	}
	var clientBytes, peerBytes int64
	for _, peer := range peers {
		ingress, sent := peer.ingressBytes.Load(), peer.peerBytes.Load()
		if ingress == 0 || peer.fullPUTs.Load() != 0 || !failSource && sent == 0 {
			t.Fatalf("node %d did not participate in a two-ingress swarm: ingress=%d peer=%d full_puts=%d", peer.NodeIDForTest(), ingress, sent, peer.fullPUTs.Load())
		}
		clientBytes, peerBytes = clientBytes+ingress, peerBytes+sent
	}
	if clientBytes != object.StoredSize || !failSource && peerBytes != object.StoredSize || failSource && (peerBytes <= 0 || peerBytes >= object.StoredSize) {
		t.Fatalf("ciphertext accounting: client=%d peers=%d stored=%d", clientBytes, peerBytes, object.StoredSize)
	}
	path := filepath.Join(t.TempDir(), "readback")
	if err := cl.Get("/swarm", path); err != nil {
		t.Fatal(err)
	}
	readback, err := os.ReadFile(path)
	if err != nil || sha256.Sum256(readback) != sha256.Sum256(data) {
		t.Fatalf("plaintext SHA-256 did not match: bytes=%d err=%v", len(readback), err)
	}
	t.Logf("verified swarm: plaintext_bytes=%d stored_bytes=%d client_first_bytes=%d peer_bytes=%d client_retry_bytes=%d relay_bytes=0 path=https epoch=%d done=%v source_failures=%d plaintext_sha256=%x", len(data), object.StoredSize, clientBytes, peerBytes, peers[0].retryBytes.Load()+peers[1].retryBytes.Load(), d.WriteEpoch, d.Done, peers[0].sourceFails.Load(), sha256.Sum256(readback))
}
