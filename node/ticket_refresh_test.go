package node

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"atoll/pkg/access"
	"atoll/pkg/peerauth"
)

func TestAuthorizePeerRefreshesDirectoryOnceAfterForbidden(t *testing.T) {
	peerID, pub := nodePeerIdentity(t)
	dir, _, _ := nodeValidDirectory(t)
	dir.Endpoints[0].PeerID = peerID
	dir.Endpoints[0].PublicKey = append([]byte(nil), pub...)
	dir.Endpoints[0].BindingRevision = 3
	dirRaw := nodeDirectoryJSON(t, dir)
	var ticketCalls, directoryCalls atomic.Int64
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/peers/directory":
			directoryCalls.Add(1)
			_, _ = w.Write(dirRaw)
		case "/peers/self":
			writeTestJSON(w, http.StatusOK, peerauth.NodeState{EndpointRevision: 0})
		case "/security/tickets":
			if ticketCalls.Add(1) == 1 {
				http.Error(w, "stale revision", http.StatusForbidden)
				return
			}
			writeTestJSON(w, http.StatusOK, access.Ticket{Token: "fresh-ticket", ExpiresAt: time.Now().Add(time.Minute)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	n := &Node{masterURL: ts.URL, httpClient: ts.Client()}
	rt := &firstSetupRuntime{stubNodeRuntime: stubNodeRuntime{peerID: peerID, pubKey: pub}}
	n.sec = &nodeSecurity{node: n, masterScheme: "https"}
	n.sec.setPeerRuntime(rt)
	n.sec.peerBinding = &peerauth.Binding{PeerID: peerID, PublicKey: append([]byte(nil), pub...), Revision: 3}
	n.p2p = &nodeP2P{n: n, runtime: rt, negative: make(map[string]time.Time)}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://127.0.0.1:9001/objects/42", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.sec.authorizePeer(req); err != nil {
		t.Fatalf("directory revision retry failed: %v", err)
	}
	if ticketCalls.Load() != 2 || directoryCalls.Load() != 1 {
		t.Fatalf("ticket calls=%d directory refreshes=%d, want 2/1", ticketCalls.Load(), directoryCalls.Load())
	}
	if got := req.Header.Get("Authorization"); got != "Bearer fresh-ticket" {
		t.Fatalf("authorization was not refreshed")
	}
}
