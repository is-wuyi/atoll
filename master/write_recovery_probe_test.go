package master

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

func TestRecoveryProbeCooldown(t *testing.T) {
	s := &Server{}
	now := time.Now()
	if !s.allowRecoveryProbe(2, 3, now) || s.allowRecoveryProbe(2, 3, now) || s.allowRecoveryProbe(2, 3, now.Add(time.Second)) {
		t.Fatal("repeated recovery probes bypassed the per-leg cooldown")
	}
	if !s.allowRecoveryProbe(2, 3, now.Add(3*time.Second)) {
		t.Fatal("recovery probe cooldown did not expire")
	}
}

func TestRecoveryProbeIncludesDoneSourceWithoutLegacyNodeLeg(t *testing.T) {
	f := newWritePathRecoveryHTTPFixture(t)
	f.srv.nodeHTTPClient(time.Second)
	addresses := map[string]uint64{}
	for _, id := range f.nodes {
		node, err := f.store.GetNode(id)
		if err != nil {
			t.Fatal(err)
		}
		addresses[node.Addr] = id
	}
	var probes []string
	f.srv.nodeTransport.Fallback = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var input struct {
			TargetID uint64 `json:"target_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			return nil, err
		}
		sourceID := addresses[r.URL.Host]
		probes = append(probes, fmt.Sprintf("%d>%d", sourceID, input.TargetID))
		now := time.Now()
		if err := f.srv.RecordTransferObservation(types.TransferObservation{FromNodeID: sourceID, ToNodeID: input.TargetID, Path: string(peerhttp.PathRelay), Available: true, RTTMs: 1, ObservedAt: now}, now); err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"recorded":true}`)), Request: r}, nil
	})
	plan := f.plan
	plan.Transfer.Legs = []types.WriteTransferLeg{{ToNodeID: f.nodes[0], Path: "direct", BPS: 100}, {ToNodeID: f.nodes[1], Path: "direct", BPS: 100}}
	f.srv.probeRecoveryCircuit(context.Background(), plan, []uint64{f.nodes[0]})
	want := fmt.Sprintf("%d>%d", f.nodes[0], f.nodes[1])
	if len(probes) != 1 || probes[0] != want {
		t.Fatalf("done source was not probed without a legacy node leg: got=%v want=%s", probes, want)
	}
}

func TestWritePathRecoveryProbesNodeCircuit(t *testing.T) {
	f := newWritePathRecoveryHTTPFixture(t)
	f.srv.nodeHTTPClient(time.Second)
	addresses := map[string]uint64{}
	for _, id := range f.nodes {
		node, err := f.store.GetNode(id)
		if err != nil {
			t.Fatal(err)
		}
		addresses[node.Addr] = id
	}
	var mu sync.Mutex
	var probes []string
	f.srv.nodeTransport.Fallback = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost || r.URL.Path != "/transfer-probe" {
			return nil, fmt.Errorf("unexpected probe request %s %s", r.Method, r.URL.String())
		}
		var input struct {
			TargetID uint64 `json:"target_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			return nil, err
		}
		sourceID := addresses[r.URL.Host]
		if sourceID == 0 || input.TargetID == 0 {
			return nil, fmt.Errorf("unregistered probe source or target")
		}
		// A completed probe publishes observations later than the request's initial planning timestamp.
		time.Sleep(1500 * time.Millisecond)
		now := time.Now()
		if err := f.srv.RecordTransferObservation(types.TransferObservation{FromNodeID: sourceID, ToNodeID: input.TargetID, Path: string(peerhttp.PathRelay), Available: true, RTTMs: 1, ObservedAt: now}, now); err != nil {
			return nil, err
		}
		mu.Lock()
		probes = append(probes, fmt.Sprintf("%d>%d", sourceID, input.TargetID))
		mu.Unlock()
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"recorded":true}`)), Request: r}, nil
	})
	var expected []string
	for _, leg := range f.plan.Transfer.Legs {
		if leg.FromNodeID != 0 {
			expected = append(expected, fmt.Sprintf("%d>%d", leg.FromNodeID, leg.ToNodeID))
		}
	}
	var recovered types.PlanWriteChunkResponse
	if rec := f.post(t, "/writes/chunks/recover", f.features, f.recoveryRequest(peerhttp.PathRelay, "probe-node-circuit"), &recovered); rec.Code != http.StatusOK {
		t.Fatalf("on-demand circuit recovery: status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, leg := range recovered.Plan.Transfer.Legs {
		if leg.Path != string(peerhttp.PathRelay) {
			t.Fatalf("recovery retained a direct leg: %+v", recovered.Plan.Transfer.Legs)
		}
	}
	if !types.SameUint64Set(recovered.Plan.Layout.Nodes, f.plan.Layout.Nodes) || !types.SameUint64Set(recovered.Plan.Confirmations, f.plan.Confirmations) || recovered.Plan.RequiredConfirmations != f.plan.RequiredConfirmations || recovered.Plan.Layout.Epoch != f.plan.Layout.Epoch+1 {
		t.Fatalf("probe changed accepted write geometry: old=%+v new=%+v", f.plan, recovered.Plan)
	}
	sort.Strings(expected)
	mu.Lock()
	sort.Strings(probes)
	got := append([]string(nil), probes...)
	mu.Unlock()
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("wrong node circuit probes: got=%v want=%v", got, expected)
	}
}
