package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"atoll/pkg/peerauth"
	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

func (n *Node) scheduleTransferObservation() {
	if n.uploadBudget == nil || !n.observationBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer n.observationBusy.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		n.observeRegisteredTransferPeers(ctx)
	}()
}

func (n *Node) registeredTransferPeers(ctx context.Context) ([]types.NodeInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.masterURL+"/nodes/transfer-peers", nil)
	if err != nil {
		return nil, err
	}
	resp, err := n.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("transfer peer discovery: status %d", resp.StatusCode)
	}
	var out types.WriteTransferNodes
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil || len(out.Nodes) > 256 {
		return nil, errors.New("invalid transfer peer discovery")
	}
	return out.Nodes, nil
}

func (n *Node) observeRegisteredTransferPeers(ctx context.Context) {
	if n.uploadBudget == nil {
		return
	}
	peers, err := n.registeredTransferPeers(ctx)
	if err != nil {
		return
	}
	n.observeTransferPeers(ctx, types.ReplicationPlan{Sources: peers})
}

func (n *Node) observeTransferPeers(ctx context.Context, plan types.ReplicationPlan) {
	if n.uploadBudget == nil {
		return
	}
	peers := append(append([]types.NodeInfo(nil), plan.Targets...), plan.Sources...)
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, peer := range peers {
		if peer.ID == uint64(n.nodeID.Load()) {
			continue
		}
		n.observationMu.Lock()
		if n.observedPeers == nil {
			n.observedPeers = map[uint64]time.Time{}
		}
		if time.Now().Before(n.observedPeers[peer.ID]) {
			n.observationMu.Unlock()
			continue
		}
		n.observedPeers[peer.ID] = time.Now().Add(10 * time.Second)
		n.observationMu.Unlock()
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Add(1)
		go func(peer types.NodeInfo) {
			defer wg.Done()
			defer func() { <-slots }()
			n.probeTransferPeer(ctx, peer, peerhttp.PathUnknown)
		}(peer)
	}
	wg.Wait()
}

func (n *Node) probeTransferPeer(ctx context.Context, peer types.NodeInfo, requiredPath peerhttp.Path) {
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	started := time.Now()
	if requiredPath != peerhttp.PathUnknown {
		probeCtx = peerhttp.WithPath(probeCtx, requiredPath)
	}
	link := types.TransferObservation{FromNodeID: uint64(n.nodeID.Load()), ToNodeID: peer.ID, Path: n.scheme(), ObservedAt: started}
	base := n.transferBase()
	if _, peer := base.(*peerhttp.Transport); peer {
		link.Path = string(peerhttp.PathUnknown)
	}
	var path, failureKind atomic.Value
	path.Store(link.Path)
	failureKind.Store("")
	probeCtx = peerhttp.WithReporter(probeCtx, &peerhttp.Reporter{Observe: func(observation peerhttp.Observation) {
		if observation.Phase == peerhttp.PhaseResponse && !observation.Master {
			path.Store(string(observation.Path))
		}
		if observation.ErrorKind != "" {
			failureKind.Store(observation.ErrorKind)
		}
	}})
	var probeErr error
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, n.scheme()+"://"+peer.Addr+"/healthz", nil)
	if err == nil {
		var resp *http.Response
		resp, probeErr = base.RoundTrip(req)
		link.RTTMs = float64(time.Since(started).Microseconds()) / 1000
		if probeErr == nil {
			_, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
			resp.Body.Close()
			link.Available = resp.StatusCode == http.StatusOK && readErr == nil
		}
	}
	cancel()
	link.Path = path.Load().(string)
	if link.Path == "" || link.Path == string(peerhttp.PathUnknown) {
		link.Available = false
	}
	if requiredPath != peerhttp.PathUnknown {
		link.ObservedAt = time.Now()
	}
	if link.Available && link.Path == string(peerhttp.PathRelay) {
		n.observationMu.Lock()
		if n.observedPeers == nil {
			n.observedPeers = map[uint64]time.Time{}
		}
		n.observedPeers[peer.ID] = time.Now().Add(3 * time.Second)
		n.observationMu.Unlock()
	}
	body, _ := json.Marshal(link)
	reportCtx, reportCancel := context.WithTimeout(ctx, 3*time.Second)
	defer reportCancel()
	req, err = http.NewRequestWithContext(reportCtx, http.MethodPost, n.masterURL+"/nodes/transfer-observation", bytes.NewReader(body))
	reportStatus := 0
	var reportErr error
	if err == nil {
		req.Header.Set("Content-Type", "application/json")
		resp, err := n.httpClient.Do(req)
		reportErr = err
		if err == nil {
			reportStatus = resp.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
			_ = resp.Body.Close()
		}
	}
	if requiredPath != peerhttp.PathUnknown {
		log.Printf("transfer probe complete source=%d target=%d path=%s available=%t report_status=%d report_error=%v probe_error=%v observation_error=%s", link.FromNodeID, link.ToNodeID, link.Path, link.Available, reportStatus, reportErr, probeErr, failureKind.Load())
	}
}

func (n *Node) handleTransferProbe(w http.ResponseWriter, r *http.Request) {
	if n.sec == nil || n.uploadBudget == nil {
		httpError(w, http.StatusConflict, "transfer probing requires secure P2P")
		return
	}
	if _, ok := n.transferBase().(*peerhttp.Transport); !ok {
		httpError(w, http.StatusConflict, "transfer probing requires a peer resolver")
		return
	}
	var req struct {
		TargetID uint64 `json:"target_id"`
	}
	if err := peerauth.DecodeJSONLimit(r.Body, &req, 4096); err != nil || req.TargetID == 0 || req.TargetID == uint64(n.nodeID.Load()) {
		httpError(w, http.StatusBadRequest, "invalid transfer probe target")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	peers, err := n.registeredTransferPeers(ctx)
	if err != nil {
		httpError(w, http.StatusBadGateway, err.Error())
		return
	}
	for _, peer := range peers {
		if peer.ID != req.TargetID {
			continue
		}
		if err := n.validateTransferPeerTarget(peer.ID, peer.Addr); err != nil {
			httpError(w, http.StatusForbidden, "transfer probe target identity mismatch")
			return
		}
		log.Printf("transfer probe source=%d target=%d required_path=circuit", n.nodeID.Load(), peer.ID)
		n.probeTransferPeer(ctx, peer, peerhttp.PathRelay)
		// This ACK only means the bounded probe finished; the signed observation
		// report is the evidence consumed by the master.
		writeJSON(w, http.StatusOK, map[string]bool{"recorded": true})
		return
	}
	httpError(w, http.StatusNotFound, "transfer probe target is not registered")
}

func (n *Node) transferBase() http.RoundTripper {
	if n.sec != nil {
		return n.sec.base
	}
	return n.bulkClient.Transport
}

func payloadObservationPath(path string) bool {
	switch peerhttp.Path(path) {
	case peerhttp.PathHTTP, peerhttp.PathHTTPS, peerhttp.PathDirect, peerhttp.PathRelay:
		return true
	}
	return false
}

func payloadGoodput(size int64, elapsed time.Duration) uint64 {
	if size <= 0 || elapsed <= 0 {
		return 0
	}
	bps := float64(size) / elapsed.Seconds()
	if bps <= 0 || bps > 1<<40 {
		return 0 // beyond the observation protocol ceiling; never overclaim
	}
	return uint64(bps)
}

// queuePayloadObservation is best-effort and non-blocking: the data path must
// not wait for the control report. At most eight reports are outstanding.
func (n *Node) queuePayloadObservation(observation types.TransferObservation) {
	self := uint64(n.nodeID.Load())
	now := time.Now()
	if n.payloadObsSlots == nil || self == 0 || observation.FromNodeID != self || observation.ToNodeID == 0 ||
		observation.ToNodeID == self || !observation.Available || observation.ThroughputBPS == 0 ||
		observation.ThroughputBPS > 1<<40 || observation.ObservedAt.IsZero() ||
		observation.ObservedAt.After(now.Add(time.Second)) || !payloadObservationPath(observation.Path) {
		return
	}
	select {
	case n.payloadObsSlots <- struct{}{}:
	default:
		return // bounded queue full: drop this report
	}
	if !n.goLife(func(ctx context.Context) {
		defer func() { <-n.payloadObsSlots }()
		n.reportPayloadObservation(ctx, observation)
	}) {
		<-n.payloadObsSlots
	}
}

func (n *Node) reportPayloadObservation(ctx context.Context, observation types.TransferObservation) {
	body, err := json.Marshal(observation)
	if err != nil {
		return
	}
	reportCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reportCtx, http.MethodPost, n.masterURL+"/nodes/transfer-observation", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.httpClient.Do(req)
	if err != nil {
		return
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	resp.Body.Close()
}
