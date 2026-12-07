package peer

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"atoll/pkg/contentcrypto"
	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

type circuitShardEvent struct {
	method, path, rangeHeader string
	source                    string
	circuit, tls              bool
	status                    int
	bytes                     int64
}

type circuitShardCapture struct {
	mu     sync.Mutex
	events []circuitShardEvent
}

type circuitShardBody struct {
	io.ReadCloser
	bytes int64
}

func (b *circuitShardBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.bytes += int64(n)
	return n, err
}

func (c *circuitShardCapture) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		put := r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/objects/")
		fetch := r.Method == http.MethodGet && r.Header.Get(types.WriteShardSourceHeader) != ""
		if !put && !fetch {
			next.ServeHTTP(w, r)
			return
		}
		sw := &transferClosureStatusWriter{ResponseWriter: w}
		body := &circuitShardBody{ReadCloser: r.Body}
		if put {
			r.Body = body
		}
		next.ServeHTTP(sw, r)
		n, rangeHeader := sw.bytes, r.Header.Get("Range")
		if put {
			n, rangeHeader = body.bytes, r.Header.Get("Content-Range")
		}
		e := circuitShardEvent{method: r.Method, path: r.URL.Path, rangeHeader: rangeHeader, status: sw.status, bytes: n, tls: r.TLS != nil}
		if conn, _ := r.Context().Value(transferClosureFactsKey{}).(*transferClosureConnFacts); conn != nil {
			e.source, e.circuit = conn.source, strings.Contains(conn.remote, "/p2p-circuit")
		}
		c.mu.Lock()
		c.events = append(c.events, e)
		c.mu.Unlock()
	})
}

func (c *circuitShardCapture) snapshot() []circuitShardEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]circuitShardEvent(nil), c.events...)
}

func TestInitialShardSwarmUsesRealCircuitForIngressAndPeerRanges(t *testing.T) {
	pki := newTestPKI(t)
	kek, err := contentcrypto.NewKEK("swarm-circuit")
	if err != nil {
		t.Fatal(err)
	}
	m := newPeerMasterOpts(t, pki, masterOpts{contentKEK: kek, transferPlanning: true, maxReplicas: 2, relayBudget: types.TransferBudget{UploadBPS: 4 << 20, DownloadBPS: 16 << 20, MaxConcurrent: 8}})
	m.createUser("alice")
	budget := &types.TransferBudget{UploadBPS: 4 << 20, DownloadBPS: 8 << 20, MaxConcurrent: 4}
	var captures [2]circuitShardCapture
	var facts [2]transferClosureReceiver
	var nodes [2]*peerNode
	for i := range nodes {
		nodes[i] = m.startNodeOpts(filepath.Join(t.TempDir(), fmt.Sprint(i)), m.nodeInvite(), nodeOpts{
			hideTransportAddrs: true, transferBudget: budget, handlerWrapper: captures[i].wrap, receiverConnContext: facts[i].connContext,
		})
		transferClosureSetProfile(t, m, nodes[i].node.NodeIDForTest(), budget.UploadBPS, budget.DownloadBPS, fmt.Sprint(i))
		endpoint, _ := transferClosureEndpoint(t, m, nodes[i].nodeDataAddr())
		if len(endpoint.Addresses) != 0 || endpoint.PeerID != nodes[i].rt.PeerID() {
			t.Fatalf("node %d is not a relay-only endpoint", i)
		}
	}
	// Seed only the two measured inter-node links, using successful real probes.
	// The client discovers its own paths normally and the write planner picks the graph.
	directory, err := m.store.PeerDirectory(time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for i, n := range nodes {
		if err := n.rt.SetDirectory(directory); err != nil {
			t.Fatal(err)
		}
		other := nodes[1-i]
		endpoint, infrastructure := transferClosureEndpoint(t, m, other.nodeDataAddr())
		observed, _ := transferClosureProbe(t, m, n.rt, endpoint, infrastructure, peerhttp.PathRelay, 20*time.Second)
		transferClosureAssertObservedConn(t, observed, other.rt.PeerID(), peerhttp.PathRelay, true)
		now := time.Now()
		if err := m.srv.RecordTransferObservation(types.TransferObservation{FromNodeID: n.node.NodeIDForTest(), ToNodeID: other.node.NodeIDForTest(), Path: "circuit", Available: true, ObservedAt: now}, now); err != nil {
			t.Fatal(err)
		}
	}
	cl, login := m.login("alice")
	cs := &clientSecure{c: cl, res: login}
	cs.rt = m.startClientPeer(cs)
	if err := cl.SetTransferBudget(types.TransferBudget{UploadBPS: 2 << 20, DownloadBPS: 8 << 20, MaxConcurrent: 2}); err != nil {
		t.Fatal(err)
	}
	cl.SetRequireEncryption()
	if _, err := cl.SetProtection("/", types.ProtectionSecurity); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 4*types.AeadRecordPlaintext)
	for i := range data {
		data[i] = byte(i*31 + (i >> 16))
	}
	if err := cl.PutReader("/swarm-circuit", int64(len(data)), bytes.NewReader(data), 2); err != nil {
		t.Fatal(err)
	}
	in := findFile(t, m.store, "swarm-circuit")
	if in.Content == nil || len(in.Chunks) != 1 || len(in.Content.Extents) != 1 || in.Content.Extents[0].Object.Encoding != types.AeadRecordEncoding {
		t.Fatal("upload did not commit exactly one AEAD object")
	}
	object := in.Content.Extents[0].Object
	ids := []uint64{nodes[0].node.NodeIDForTest(), nodes[1].node.NodeIDForTest()}
	if !types.SameUint64Set(in.Chunks[0].Done, ids) || in.Chunks[0].WriteEpoch != 1 {
		t.Fatalf("unexpected replicas for first epoch: %+v", in.Chunks[0])
	}
	shards, err := m.store.WriteShardRecoveryForObject(object.ID)
	if err != nil || shards == nil || shards.Version != types.WriteShardSwarmVersion || len(shards.Legs) != 8 {
		t.Fatalf("expected persisted initial swarm: plan=%+v err=%v", shards, err)
	}
	for _, leg := range shards.Legs {
		if leg.Path != "circuit" {
			t.Fatalf("non-circuit path in relay-only plan: %+v", leg)
		}
	}
	var clientBytes, peerBytes int64
	for i := range nodes {
		if _, err := facts[i].snapshot(); err != nil {
			t.Fatal(err)
		}
		var ingress, sent int64
		for _, e := range captures[i].snapshot() {
			if e.path != fmt.Sprintf("/objects/%d", object.ID) {
				continue
			}
			if !e.tls || !e.circuit || e.rangeHeader == "" || e.bytes <= 0 {
				t.Fatalf("object request did not carry a range on a verified circuit: %+v", e)
			}
			if e.method == http.MethodPut && e.source == cs.rt.PeerID() && (e.status == http.StatusPartialContent || e.status == http.StatusCreated) {
				ingress += e.bytes
			} else if e.method == http.MethodGet && e.source == nodes[1-i].rt.PeerID() && e.status == http.StatusPartialContent {
				sent += e.bytes
			} else {
				t.Fatalf("unexpected shard receipt or source: %+v", e)
			}
		}
		if ingress == 0 || sent == 0 {
			t.Fatalf("node %d did not receive and provide a shard: ingress=%d source=%d", ids[i], ingress, sent)
		}
		clientBytes, peerBytes = clientBytes+ingress, peerBytes+sent
	}
	if clientBytes != object.StoredSize || peerBytes != object.StoredSize {
		t.Fatalf("circuit payload accounting: client=%d peers=%d stored=%d", clientBytes, peerBytes, object.StoredSize)
	}
	path := filepath.Join(t.TempDir(), "readback")
	if err := cl.Get("/swarm-circuit", path); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || sha256.Sum256(got) != sha256.Sum256(data) {
		t.Fatalf("relayed swarm readback does not match: %v", err)
	}
	t.Logf("verified circuit swarm: plaintext_bytes=%d stored_bytes=%d client_bytes=%d peer_bytes=%d relay_payload_each_direction=%d done=%v sha256=%x", len(data), object.StoredSize, clientBytes, peerBytes, clientBytes+peerBytes, in.Chunks[0].Done, sha256.Sum256(got))
}
