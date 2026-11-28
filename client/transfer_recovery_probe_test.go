package client

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

func TestPathRecoveryProbeRejectsNonPeerTransport(t *testing.T) {
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("non-peer guard allowed transfer discovery")
		_ = json.NewEncoder(w).Encode(types.WriteTransferNodes{})
	}))
	defer master.Close()
	c := New(master.URL)
	if err := c.SetTransferBudget(types.TransferBudget{UploadBPS: 1, DownloadBPS: 1, MaxConcurrent: 1}); err != nil {
		t.Fatal(err)
	}
	observation, err := c.observeWriteTransferOnPath(context.Background(), types.WriteUpload{ID: 1, PlanID: "probe", Revision: 1}, peerhttp.PathRelay)
	if err == nil || observation != nil {
		t.Fatalf("ordinary HTTPS became a forced circuit candidate: %+v, %v", observation, err)
	}
}

func TestPathRecoveryProbeVerifiesCircuitRequirement(t *testing.T) {
	for _, test := range []struct {
		name         string
		required     peerhttp.Path
		actual       peerhttp.Path
		wantRequired bool
		wantError    bool
	}{
		{name: "ordinary-remains-direct-first", required: peerhttp.PathUnknown, actual: peerhttp.PathDirect},
		{name: "path-recovery-requires-circuit", required: peerhttp.PathRelay, actual: peerhttp.PathRelay, wantRequired: true},
		{name: "direct-cannot-impersonate-circuit", required: peerhttp.PathRelay, actual: peerhttp.PathDirect, wantRequired: true, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			node := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
			defer node.Close()
			master := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/writes/transfer-nodes" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(types.WriteTransferNodes{Nodes: []types.NodeInfo{{ID: 2, Addr: node.Listener.Addr().String()}}, ObservationTTLSeconds: 30})
			}))
			defer master.Close()
			c, err := NewSecure(master.URL, master.Client().Transport.(*http.Transport).TLSClientConfig.Clone(), false)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.SetTransferBudget(types.TransferBudget{UploadBPS: 1 << 20, DownloadBPS: 1 << 20, MaxConcurrent: 1}); err != nil {
				t.Fatal(err)
			}
			if err := c.SetPeerResolver(func(context.Context, string) (peerhttp.PeerDialer, error) {
				return func(ctx context.Context) peerhttp.PeerDial {
					path, required := peerhttp.RequiredPath(ctx)
					if required != test.wantRequired || required && path != peerhttp.PathRelay {
						return peerhttp.PeerDial{Err: errors.New("incorrect probe path requirement"), Path: peerhttp.PathUnknown}
					}
					conn, err := net.Dial("tcp", node.Listener.Addr().String())
					return peerhttp.PeerDial{Conn: conn, Err: err, Path: test.actual, Identity: "recovery-fixture"}
				}, nil
			}); err != nil {
				t.Fatal(err)
			}
			defer c.secTransport.base.(*peerhttp.Transport).Close()
			var cached *types.WriteTransferObservation
			if test.required == peerhttp.PathRelay && !test.wantError {
				cached = &types.WriteTransferObservation{Links: []types.TransferObservation{{ToNodeID: 2, Path: string(peerhttp.PathDirect), Available: true, ObservedAt: time.Now()}}}
				c.transferObservation, c.transferValidUntil = cached, time.Now().Add(time.Minute)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			observation, err := c.observeWriteTransferOnPath(ctx, types.WriteUpload{ID: 1, PlanID: "probe", Revision: 1}, test.required)
			if test.wantError {
				if observation == nil || len(observation.Links) != 1 || observation.Links[0].Available || observation.Links[0].Path != string(peerhttp.PathUnknown) || observation.Links[0].ThroughputBPS != 0 {
					t.Fatalf("required %s accepted actual %s: %+v (probe error %v)", test.required, test.actual, observation.Links, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(observation.Links) != 1 || !observation.Links[0].Available || observation.Links[0].Path != string(test.actual) || observation.Links[0].ThroughputBPS != 0 {
				t.Fatalf("incorrect measured recovery candidate: %+v", observation.Links)
			}
			if cached != nil && c.transferObservation != cached {
				t.Fatal("forced circuit-only result polluted the ordinary direct-first cache")
			}
		})
	}
}
