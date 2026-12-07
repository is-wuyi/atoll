package master

import (
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"atoll/internal/scheduler"
	"atoll/master/meta"
	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

func supportsFeature(r *http.Request, wanted string) bool {
	for _, header := range r.Header.Values(types.FeaturesHeader) {
		for _, feature := range strings.FieldsFunc(header, func(c rune) bool { return c == ',' || c == ' ' || c == '\t' }) {
			if feature == wanted {
				return true
			}
		}
	}
	return false
}

func supportsWriteRecovery(r *http.Request) bool {
	return supportsFeature(r, types.WriteRecoveryFeature)
}

func supportsWritePathRecovery(r *http.Request) bool {
	return supportsFeature(r, types.WritePathRecoveryFeature)
}

func (s *Server) supportsWriteShardRecovery(r *http.Request) bool {
	return s.shardRecoveryEnabled() && supportsFeature(r, types.WriteShardRecoveryFeature)
}

func writeRecoveryExclusions(plan types.WriteChunkPlan, failed []uint64) []uint64 {
	out := append([]uint64(nil), plan.Recovery.Excluded...)
	for _, id := range failed {
		if !types.ContainsUint64(out, id) {
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func removeRecoveryTransferLoad(network *scheduler.TransferNetwork, old types.WriteChunkPlan, chunk types.ChunkInfo, now time.Time) {
	if network == nil {
		return
	}
	for _, leg := range types.PendingWriteConnections(old, chunk.Done, chunk.Suspect, now) {
		from, to := strconv.FormatUint(leg.FromNodeID, 10), strconv.FormatUint(leg.ToNodeID, 10)
		for i := range network.Endpoints {
			e := &network.Endpoints[i]
			if leg.FromNodeID != 0 && e.ID == from {
				e.InFlightUploadBPS -= min(e.InFlightUploadBPS, leg.BPS)
			}
			if e.ID == to {
				e.InFlightDownloadBPS -= min(e.InFlightDownloadBPS, leg.BPS)
			}
		}
		if relay := network.Relay; relay != nil && leg.Path == scheduler.TransferRelay {
			relay.InFlightUploadBPS -= min(relay.InFlightUploadBPS, leg.BPS)
			relay.InFlightDownloadBPS -= min(relay.InFlightDownloadBPS, leg.BPS)
			relay.InFlightConcurrent = max(0, relay.InFlightConcurrent-1)
		}
	}
}

func removedWriteNodes(old, next []uint64) []uint64 {
	var removed []uint64
	for _, id := range old {
		if !types.ContainsUint64(next, id) {
			removed = append(removed, id)
		}
	}
	return removed
}

func (s *Server) handleRecoverWriteChunk(w http.ResponseWriter, r *http.Request) {
	if !supportsWriteRecovery(r) {
		writePlanningError(w, http.StatusUpgradeRequired, types.WritePlanRequired, types.WriteRecoveryFeature+" client feature required")
		return
	}
	var req types.RecoverWriteChunkRequest
	if err := decodeWriteJSON(w, r, &req); err != nil {
		writePlanningError(w, http.StatusBadRequest, "invalid_write_request", "invalid recovery request")
		return
	}
	if len(req.AvoidPaths) > 0 && !supportsWritePathRecovery(r) || req.RetryShards && !s.supportsWriteShardRecovery(r) {
		writePlanningError(w, http.StatusUpgradeRequired, types.WritePlanRequired, "requested recovery feature required")
		return
	}
	actor, err := s.writeActor(r)
	if err != nil {
		writePlanningMetaError(w, err)
		return
	}
	now := time.Now()
	upload, old, current, replay, err := s.store.RecoverableWriteChunk(actor, req, now)
	if err != nil {
		writePlanningMetaError(w, err)
		return
	}
	if replay {
		if err := s.store.EnsureDurable(); err != nil {
			writePlanningMetaError(w, err)
			return
		}
		s.writeChunkResponse(w, old, current)
		return
	}
	pathOnly := len(req.AvoidPaths) == 1 && req.AvoidPaths[0] == string(peerhttp.PathDirect)
	log.Printf("write recovery request object=%d expected_epoch=%d failed_nodes=%v avoid_paths=%v retry_shards=%t", old.Object.ID, req.ExpectedEpoch, req.FailedNodes, req.AvoidPaths, req.RetryShards)
	sameLayout := pathOnly || req.RetryShards
	avoidPaths := req.AvoidPaths
	if req.RetryShards {
		avoidPaths = old.Recovery.AvoidPaths
	}
	if sameLayout && old.Transfer == nil {
		writePlanningMetaError(w, meta.ErrWritePlanConflict)
		return
	}
	done := make([]uint64, 0, len(current.Done))
	for _, id := range current.Done {
		if !types.ContainsUint64(current.Suspect, id) {
			done = append(done, id)
		}
	}
	if sameLayout && len(avoidPaths) == 1 {
		log.Printf("write path recovery probe requested")
		s.probeRecoveryCircuit(r.Context(), old, done)
		now = time.Now()
	}
	snapshot, err := s.store.AutonomySnapshot()
	if err != nil {
		writePlanningMetaError(w, err)
		return
	}
	snapshot.Capacity, err = s.store.RecoveryPlanningCapacity(snapshot.Capacity, old.Object.ID, old.Layout.Nodes, done, old.Object.StoredSize)
	if err != nil {
		writePlanningMetaError(w, err)
		return
	}
	world, err := s.newWriteSnapshot(r.Context(), snapshot, now)
	if err == nil && old.Transfer != nil {
		world.Network, err = s.writeTransferNetwork(req.Network, snapshot, now)
		removeRecoveryTransferLoad(world.Network, old, current, now)
	}
	if err != nil {
		writePlanningMetaError(w, err)
		return
	}
	if sameLayout && len(avoidPaths) == 1 {
		links := world.Network.Links[:0]
		for _, link := range world.Network.Links {
			if link.Path != avoidPaths[0] {
				links = append(links, link)
			}
		}
		world.Network.Links = links
	}
	excluded := writeRecoveryExclusions(old, req.FailedNodes)
	var retained []string
	for i := range world.Nodes {
		n := &world.Nodes[i]
		id, parseErr := strconv.ParseUint(n.ID, 10, 64)
		if parseErr != nil {
			writePlanningMetaError(w, meta.ErrWritePlanConflict)
			return
		}
		if types.ContainsUint64(excluded, id) {
			n.Online = false
		}
		if sameLayout {
			if (n.Online || types.ContainsUint64(done, id)) && types.ContainsUint64(old.Layout.Nodes, id) {
				retained = append(retained, n.ID)
			}
		} else if n.Online && types.ContainsUint64(current.Done, id) && !types.ContainsUint64(current.Suspect, id) {
			retained = append(retained, n.ID)
		}
	}
	if sameLayout {
		world.Policy.MaxReplicaCount = len(old.Layout.Nodes)
	}
	obj := scheduler.ObjectRequirement{ObjectID: strconv.FormatUint(old.Object.ID, 10), ContentVersion: old.Object.Version, SizeBytes: uint64(old.Object.StoredSize), Intent: scheduler.ProtectionIntent{Tier: string(upload.Policy.Tier)}}
	var decision scheduler.WriteDecision
	if sameLayout {
		confirmations := make([]string, 0, len(old.Confirmations))
		for _, id := range old.Confirmations {
			confirmations = append(confirmations, strconv.FormatUint(id, 10))
		}
		completed := make([]string, 0, len(done))
		for _, id := range done {
			completed = append(completed, strconv.FormatUint(id, 10))
		}
		states := make([]string, 0, len(world.Nodes))
		for _, n := range world.Nodes {
			free, ok := scheduler.FreeBytes(n)
			states = append(states, fmt.Sprintf("%s/online=%t/free=%d/capacity=%t", n.ID, n.Online, free, ok))
		}
		log.Printf("write path recovery snapshot nodes=%v retained=%v confirmations=%v completed=%v size=%d", states, retained, confirmations, completed, old.Object.StoredSize)
		decision, err = scheduler.PlanWriteRecoveryExactAt(&world, obj, len(old.Layout.Nodes), confirmations, retained, completed, now)
	} else {
		decision, err = scheduler.PlanWriteRecoveryAt(&world, obj, len(old.Layout.Nodes), old.RequiredConfirmations, retained, now)
	}
	if err != nil || decision.Status != scheduler.StatusPlanProposed || decision.Plan == nil {
		if sameLayout {
			links := make([]string, 0, len(world.Network.Links))
			for _, link := range world.Network.Links {
				links = append(links, fmt.Sprintf("%s>%s/%s/available=%t/throughput=%d", link.From, link.To, link.Path, link.Available, link.ThroughputBPS))
			}
			log.Printf("write path recovery no feasible: err=%v status=%s done=%v reasons=%v links=%v", err, decision.Status, done, decision.Reasons, links)
		}
		writePlanningMetaError(w, meta.ErrWriteNoFeasible)
		return
	}
	geometry := types.PlanWriteChunkRequest{WriteBinding: req.WriteBinding, Index: req.Index, LogicalSize: old.Object.LogicalSize, StoredSize: old.Object.StoredSize, Encoding: old.Object.Encoding, Checksum: old.Object.Checksum}
	choice, err := writeChunkChoice(geometry, old.Object.ID, decision)
	if err != nil {
		writePlanningMetaError(w, meta.ErrWritePlanConflict)
		return
	}
	if sameLayout {
		if !types.SameUint64Set(choice.Layout.Nodes, old.Layout.Nodes) || !types.SameUint64Set(choice.Confirmations, old.Confirmations) || choice.RequiredConfirmations != old.RequiredConfirmations {
			writePlanningMetaError(w, meta.ErrWriteNoFeasible)
			return
		}
		if choice.Transfer == nil {
			writePlanningMetaError(w, meta.ErrWritePlanConflict)
			return
		}
		for _, leg := range choice.Transfer.Legs {
			if len(avoidPaths) == 1 && leg.Path == avoidPaths[0] || types.ContainsUint64(done, leg.ToNodeID) {
				writePlanningMetaError(w, meta.ErrWritePlanConflict)
				return
			}
		}
	}
	choice.Layout.Epoch = old.Layout.Epoch + 1
	for _, id := range removedWriteNodes(old.Layout.Nodes, choice.Layout.Nodes) {
		if !types.ContainsUint64(excluded, id) {
			excluded = append(excluded, id)
		}
	}
	sort.Slice(excluded, func(i, j int) bool { return excluded[i] < excluded[j] })
	choice.Recovery = &types.WriteRecovery{Epoch: choice.Layout.Epoch, Attempts: old.Recovery.Attempts + 1, HardUntil: old.Recovery.HardUntil, Excluded: excluded, OperationID: req.OpID, RequestHash: meta.RecoveryRequestHash(req), FailedNodes: append([]uint64(nil), req.FailedNodes...), AvoidPaths: append([]string(nil), avoidPaths...), RetryShards: req.RetryShards}
	if sameLayout {
		choice.Recovery.CompletedNodes = append([]uint64(nil), done...)
	}
	if choice.Transfer != nil {
		choice.Transfer.ExpiresAt = old.Recovery.HardUntil
	}
	if sameLayout && s.supportsWriteShardRecovery(r) {
		coverage, coverageErr := s.verifiedShardCoverage(old, done, current.Suspect)
		if coverageErr != nil {
			writePlanningMetaError(w, coverageErr)
			return
		}
		failedSources, failureErr := s.failedShardSources(old)
		if failureErr != nil {
			writePlanningMetaError(w, failureErr)
			return
		}
		shards, shardErr := planWriteShardRecoveryWithFailuresAt(s.shardRecoveryNetwork(world.Network), old, done, coverage, failedSources, now)
		if shardErr != nil {
			log.Printf("write shard recovery no feasible: %v", shardErr)
			writePlanningMetaError(w, meta.ErrWriteNoFeasible)
			return
		}
		choice.Recovery.Shards = shards
	}
	plan, chunk, err := s.store.RecoverWriteChunk(actor, req, old, choice, snapshot.ProfileRevision, s.nodeMaxAge, time.Now(), s.writePlanner.config.RelayBudget)
	if err != nil {
		writePlanningMetaError(w, err)
		return
	}
	if s.scanner != nil {
		s.scanner.wakeRetirements()
	}
	s.writeChunkResponse(w, plan, chunk)
}
