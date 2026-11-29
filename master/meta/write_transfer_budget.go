package meta

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"atoll/pkg/types"
	bolt "go.etcd.io/bbolt"
)

type TransferLoad struct {
	UploadBPS   uint64
	DownloadBPS uint64
	Uploads     int
	Downloads   int
}

func addTransferRate(current, next uint64) (uint64, error) {
	if next > 1<<40 || current > ^uint64(0)-next {
		return 0, errors.New("transfer bandwidth accounting overflow")
	}
	return current + next, nil
}

func addTransferLoad(loads map[uint64]TransferLoad, fromID, toID, bps uint64) error {
	if fromID != 0 {
		from := loads[fromID]
		var err error
		from.UploadBPS, err = addTransferRate(from.UploadBPS, bps)
		if err != nil {
			return err
		}
		from.Uploads++
		loads[fromID] = from
	}
	to := loads[toID]
	var err error
	to.DownloadBPS, err = addTransferRate(to.DownloadBPS, bps)
	if err != nil {
		return err
	}
	to.Downloads++
	loads[toID] = to
	return nil
}

// Ranges on the same source/target/path share one multiplexed stream and one budgeted connection.
func addShardTransferLoads(loads map[uint64]TransferLoad, legs []types.WriteShardLeg) error {
	type connection struct {
		from, to uint64
		path     string
	}
	connections := map[connection]uint64{}
	for _, leg := range legs {
		key := connection{from: leg.FromNodeID, to: leg.ToNodeID, path: leg.Path}
		connections[key] = max(connections[key], leg.BPS)
	}
	for key, bps := range connections {
		if err := addTransferLoad(loads, key.from, key.to, bps); err != nil {
			return err
		}
	}
	return nil
}

func writeTransferLoadsTx(tx *bolt.Tx, now time.Time) (map[uint64]TransferLoad, error) {
	loads := map[uint64]TransferLoad{}
	b := tx.Bucket(bucketWrites)
	if b == nil {
		return loads, nil
	}
	err := b.ForEach(func(key, raw []byte) error {
		if !strings.HasPrefix(string(key), "upload/") {
			return nil
		}
		var rec plannedWriteRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.Upload.State != types.WritePending && rec.Upload.State != types.WriteCommitted {
			return nil
		}
		inodeID := rec.Upload.ID
		if rec.Upload.State == types.WriteCommitted {
			if rec.Upload.Result == nil {
				return ErrWritePlanConflict
			}
			inodeID = rec.Upload.Result.ID
		}
		in, err := getInodeTx(tx, inodeID)
		if err != nil {
			if rec.Upload.State == types.WriteCommitted && errors.Is(err, ErrNotExist) {
				in = *rec.Upload.Result
			} else {
				return err
			}
		}
		for _, plan := range rec.Upload.Chunks {
			if plan.Transfer == nil || !now.Before(plan.Transfer.ExpiresAt) {
				continue
			}
			var chunk types.ChunkInfo
			for _, current := range in.Chunks {
				if current.ID == plan.Object.ID {
					chunk = current
					break
				}
			}
			if chunk.ID == 0 && rec.Upload.State == types.WriteCommitted {
				for _, previous := range rec.Upload.Result.Chunks {
					if previous.ID == plan.Object.ID {
						chunk = previous
						break
					}
				}
			}
			if chunk.ID == 0 {
				return ErrWritePlanConflict
			}
			if plan.Recovery != nil && plan.Recovery.Shards != nil {
				pending := make([]types.WriteShardLeg, 0, len(plan.Recovery.Shards.Legs))
				for _, leg := range plan.Recovery.Shards.Legs {
					if !types.ContainsUint64(chunk.Done, leg.ToNodeID) || types.ContainsUint64(chunk.Suspect, leg.ToNodeID) {
						pending = append(pending, leg)
					}
				}
				if err := addShardTransferLoads(loads, pending); err != nil {
					return err
				}
				continue
			}
			for _, leg := range plan.Transfer.Legs {
				if types.ContainsUint64(chunk.Done, leg.ToNodeID) && !types.ContainsUint64(chunk.Suspect, leg.ToNodeID) {
					continue
				}
				if err := addTransferLoad(loads, leg.FromNodeID, leg.ToNodeID, leg.BPS); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return loads, err
}

func (s *Store) WriteTransferLoads(now time.Time) (map[uint64]TransferLoad, error) {
	var out map[uint64]TransferLoad
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = writeTransferLoadsTx(tx, now)
		if err != nil {
			return err
		}
		protection, _, err := protectionLeaseLoadTx(tx, now)
		if err != nil {
			return err
		}
		return mergeTransferLoads(out, protection)
	})
	return out, err
}

func validateWriteTransferBudgetTx(tx *bolt.Tx, choice types.WriteChunkPlan, now time.Time) error {
	if choice.Transfer == nil {
		return nil
	}
	loads, err := writeTransferLoadsTx(tx, now)
	if err != nil {
		return err
	}
	protection, _, err := protectionLeaseLoadTx(tx, now)
	if err != nil {
		return err
	}
	if err := mergeTransferLoads(loads, protection); err != nil {
		return err
	}
	if choice.Recovery != nil && choice.Recovery.Shards != nil {
		if err := addShardTransferLoads(loads, choice.Recovery.Shards.Legs); err != nil {
			return err
		}
	} else {
		for _, leg := range choice.Transfer.Legs {
			if err := addTransferLoad(loads, leg.FromNodeID, leg.ToNodeID, leg.BPS); err != nil {
				return err
			}
		}
	}
	return validateTransferLoadsTx(tx, loads)
}

func validateCurrentWriteTransferBudgetTx(tx *bolt.Tx, now time.Time) error {
	loads, err := writeTransferLoadsTx(tx, now)
	if err != nil {
		return err
	}
	protection, _, err := protectionLeaseLoadTx(tx, now)
	if err != nil {
		return err
	}
	if err := mergeTransferLoads(loads, protection); err != nil {
		return err
	}
	return validateTransferLoadsTx(tx, loads)
}

func validateTransferLoadsTx(tx *bolt.Tx, loads map[uint64]TransferLoad) error {
	for id, load := range loads {
		var profile NodePlacementProfile
		if err := readAutonomy(tx, "profile", fmt.Sprint(id), &profile); err != nil {
			return ErrWriteBudget
		}
		if profile.UploadBPS == 0 || profile.DownloadBPS == 0 || profile.MaxTransferConcurrency < 1 || load.UploadBPS > profile.UploadBPS || load.DownloadBPS > profile.DownloadBPS || load.Uploads > profile.MaxTransferConcurrency || load.Downloads > profile.MaxTransferConcurrency {
			return ErrWriteBudget
		}
	}
	return nil
}
