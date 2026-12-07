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

type writeTransferLedger struct {
	nodes map[uint64]TransferLoad
	relay TransferLoad
}

func (l *writeTransferLedger) add(legs []types.WriteTransferLeg) (bool, error) {
	usesRelay := false
	for _, leg := range legs {
		if err := addTransferLoad(l.nodes, leg.FromNodeID, leg.ToNodeID, leg.BPS); err != nil {
			return false, err
		}
		if leg.Path == "circuit" {
			// Each circuit stream consumes both relay directions but one shared slot.
			bps, err := addTransferRate(l.relay.UploadBPS, leg.BPS)
			if err != nil {
				return false, err
			}
			l.relay.UploadBPS, l.relay.DownloadBPS = bps, bps
			l.relay.Uploads++
			l.relay.Downloads++
			usesRelay = true
		}
	}
	return usesRelay, nil
}

func writeTransferLedgerTx(tx *bolt.Tx, now time.Time) (writeTransferLedger, error) {
	ledger := writeTransferLedger{nodes: map[uint64]TransferLoad{}}
	b := tx.Bucket(bucketWrites)
	if b == nil {
		return ledger, nil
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
			if _, err := ledger.add(types.PendingWriteConnections(plan, chunk.Done, chunk.Suspect, now)); err != nil {
				return err
			}
		}
		return nil
	})
	return ledger, err
}

func writeTransferLoadsTx(tx *bolt.Tx, now time.Time) (map[uint64]TransferLoad, error) {
	ledger, err := writeTransferLedgerTx(tx, now)
	return ledger.nodes, err
}

func (s *Store) WriteTransferLoads(now time.Time) (map[uint64]TransferLoad, error) {
	nodes, _, err := s.WriteTransferUsage(now)
	return nodes, err
}

func (s *Store) WriteTransferUsage(now time.Time) (map[uint64]TransferLoad, TransferLoad, error) {
	var ledger writeTransferLedger
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		ledger, err = writeTransferLedgerTx(tx, now)
		if err != nil {
			return err
		}
		return ledger.mergeProtection(tx, now)
	})
	return ledger.nodes, ledger.relay, err
}

func (l *writeTransferLedger) mergeProtection(tx *bolt.Tx, now time.Time) error {
	protection, _, err := protectionLeaseLoadTx(tx, now)
	if err != nil {
		return err
	}
	return mergeTransferLoads(l.nodes, protection)
}

func validateWriteTransferBudgetTx(tx *bolt.Tx, choice types.WriteChunkPlan, now time.Time, relayBudget ...types.TransferBudget) error {
	if choice.Transfer == nil {
		return nil
	}
	ledger, err := writeTransferLedgerTx(tx, now)
	if err != nil {
		return err
	}
	usesRelay, err := ledger.add(types.PendingWriteConnections(choice, nil, nil, now))
	if err != nil {
		return err
	}
	if usesRelay && !relayFits(ledger.relay, relayBudget) {
		return ErrWriteBudget
	}
	return validateWriteTransferLedgerTx(tx, ledger, now)
}

func validateCurrentWriteTransferBudgetTx(tx *bolt.Tx, choice types.WriteChunkPlan, chunk types.ChunkInfo, now time.Time, relayBudget ...types.TransferBudget) error {
	ledger, err := writeTransferLedgerTx(tx, now)
	if err != nil {
		return err
	}
	for _, leg := range types.PendingWriteConnections(choice, chunk.Done, chunk.Suspect, now) {
		if leg.Path == "circuit" && !relayFits(ledger.relay, relayBudget) {
			return ErrWriteBudget
		}
	}
	return validateWriteTransferLedgerTx(tx, ledger, now)
}

func relayFits(load TransferLoad, configured []types.TransferBudget) bool {
	if len(configured) == 0 || configured[0] == (types.TransferBudget{}) {
		return true
	}
	budget := configured[0]
	return load.UploadBPS <= budget.UploadBPS && load.DownloadBPS <= budget.DownloadBPS && load.Uploads <= budget.MaxConcurrent
}

func validateWriteTransferLedgerTx(tx *bolt.Tx, ledger writeTransferLedger, now time.Time) error {
	if err := ledger.mergeProtection(tx, now); err != nil {
		return err
	}
	return validateTransferLoadsTx(tx, ledger.nodes)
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
