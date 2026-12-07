package meta

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"atoll/pkg/types"
	bolt "go.etcd.io/bbolt"
)

func writeShardCoverageKey(objectID, nodeID, epoch uint64) []byte {
	return []byte(fmt.Sprintf("shard-proof/%d/%d/%d", objectID, nodeID, epoch))
}

func writeChunkShardPlan(plan types.WriteChunkPlan, epoch uint64) *types.WriteShardPlan {
	if plan.Shards != nil && epoch == plan.Layout.Epoch {
		return plan.Shards
	}
	if plan.Recovery != nil && epoch == plan.Recovery.Epoch {
		return plan.Recovery.Shards
	}
	return nil
}

func validateShardProofAssignment(plan types.WriteChunkPlan, epoch, nodeID uint64, proof types.WriteShardProof) bool {
	shards := writeChunkShardPlan(plan, epoch)
	if shards == nil || proof.Size <= 0 || !types.ValidWriteShardRange(plan.Object, proof.Offset, proof.Size) {
		return false
	}
	for _, leg := range shards.Legs {
		if leg.ToNodeID == nodeID && leg.Offset == proof.Offset && leg.Size == proof.Size {
			return true
		}
	}
	return false
}

// Range proofs are content attestations, separate from best-effort byte progress.
func (s *Store) RecordWriteShardCoverage(report types.WriteShardCoverageReport, now time.Time) error {
	if len(report.Ranges)+len(report.FailedSources) == 0 || len(report.Ranges) > 4096 || len(report.FailedSources) > 4096 {
		return ErrWritePlanConflict
	}
	err := s.write(func(w *txw) error {
		plan, err := progressPlanTx(w.tx, report.ObjectID, report.NodeID, report.Epoch, now)
		shards := writeChunkShardPlan(plan, report.Epoch)
		if err != nil || shards == nil {
			return ErrWritePlanConflict
		}
		failed := map[types.WriteShardSourceFailure]bool{}
		for _, failure := range report.FailedSources {
			if failure.NodeID == 0 || failed[failure] {
				return ErrWritePlanConflict
			}
			valid := false
			for _, leg := range shards.Legs {
				if leg.FromNodeID == failure.NodeID && leg.ToNodeID == report.NodeID && leg.Offset == failure.Offset && leg.Size == failure.Size {
					valid = true
					break
				}
			}
			if !valid {
				return ErrWritePlanConflict
			}
			failed[failure] = true
		}
		incoming := map[types.WriteShardRange]uint32{}
		for _, proof := range report.Ranges {
			key := types.WriteShardRange{Offset: proof.Offset, Size: proof.Size}
			if _, duplicate := incoming[key]; duplicate || !validateShardProofAssignment(plan, report.Epoch, report.NodeID, proof) {
				return ErrWritePlanConflict
			}
			incoming[key] = proof.Checksum
		}
		key := writeShardCoverageKey(report.ObjectID, report.NodeID, report.Epoch)
		persisted := types.WriteShardCoverageReport{ObjectID: report.ObjectID, NodeID: report.NodeID, Epoch: report.Epoch}
		seen := map[types.WriteShardRange]uint32{}
		if raw := w.tx.Bucket(bucketWrites).Get(key); raw != nil {
			if err := json.Unmarshal(raw, &persisted); err != nil || persisted.ObjectID != report.ObjectID || persisted.NodeID != report.NodeID || persisted.Epoch != report.Epoch {
				return ErrWritePlanConflict
			}
			for _, proof := range persisted.Ranges {
				rng := types.WriteShardRange{Offset: proof.Offset, Size: proof.Size}
				if _, duplicate := seen[rng]; duplicate || !validateShardProofAssignment(plan, report.Epoch, report.NodeID, proof) {
					return ErrWritePlanConflict
				}
				seen[rng] = proof.Checksum
			}
		}
		for rng, checksum := range incoming {
			if previous, ok := seen[rng]; ok && previous != checksum {
				return ErrWritePlanConflict
			}
			seen[rng] = checksum
		}
		for _, previous := range persisted.FailedSources {
			failed[previous] = true
		}
		persisted.FailedSources = nil
		for failure := range failed {
			persisted.FailedSources = append(persisted.FailedSources, failure)
		}
		sort.Slice(persisted.FailedSources, func(i, j int) bool {
			if persisted.FailedSources[i].NodeID != persisted.FailedSources[j].NodeID {
				return persisted.FailedSources[i].NodeID < persisted.FailedSources[j].NodeID
			}
			return persisted.FailedSources[i].Offset < persisted.FailedSources[j].Offset
		})
		persisted.Ranges = nil
		for rng, checksum := range seen {
			persisted.Ranges = append(persisted.Ranges, types.WriteShardProof{Offset: rng.Offset, Size: rng.Size, Checksum: checksum})
		}
		sort.Slice(persisted.Ranges, func(i, j int) bool { return persisted.Ranges[i].Offset < persisted.Ranges[j].Offset })
		raw, err := json.Marshal(persisted)
		if err != nil {
			return err
		}
		return w.put(bcWrites, bucketWrites, key, raw)
	})
	if err == nil {
		err = s.EnsureDurable()
	}
	return err
}

func writeShardCoverageTx(tx *bolt.Tx, objectID, nodeID, epoch uint64, offset, size int64) bool {
	raw := tx.Bucket(bucketWrites).Get(writeShardCoverageKey(objectID, nodeID, epoch))
	if raw == nil {
		return false
	}
	var report types.WriteShardCoverageReport
	if json.Unmarshal(raw, &report) != nil || report.ObjectID != objectID || report.NodeID != nodeID || report.Epoch != epoch {
		return false
	}
	for _, proof := range report.Ranges {
		if proof.Offset == offset && proof.Size == size {
			return true
		}
	}
	return false
}

func (s *Store) WriteShardCoverageBefore(objectID, epoch uint64) ([]types.WriteShardCoverageReport, error) {
	var out []types.WriteShardCoverageReport
	prefix := fmt.Sprintf("shard-proof/%d/", objectID)
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketWrites).ForEach(func(key, raw []byte) error {
			if !strings.HasPrefix(string(key), prefix) {
				return nil
			}
			var report types.WriteShardCoverageReport
			if err := json.Unmarshal(raw, &report); err != nil {
				return err
			}
			if report.ObjectID != objectID || report.NodeID == 0 || report.Epoch == 0 || report.Epoch >= epoch || len(report.Ranges)+len(report.FailedSources) == 0 {
				return ErrWritePlanConflict
			}
			sort.Slice(report.Ranges, func(i, j int) bool { return report.Ranges[i].Offset < report.Ranges[j].Offset })
			out = append(out, report)
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].NodeID != out[j].NodeID {
			return out[i].NodeID < out[j].NodeID
		}
		return out[i].Epoch < out[j].Epoch
	})
	return out, err
}
