package node

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"atoll/pkg/types"
)

func (n *Node) resumeShardReceipt(ctx context.Context, plan types.ReplicationPlan, stage *shardStage) (bool, error) {
	stage.mu.Lock()
	_, _, complete, err := stage.reader()
	if err == nil && complete {
		id, epoch := plan.Object.ObjectID, plan.Object.WriteEpoch
		if err = n.reportShardCoverage(ctx, stage, id, epoch); err == nil {
			_, complete, err = n.completeShard(ctx, id, epoch, plan, stage)
		}
	}
	stage.mu.Unlock()
	if err != nil || !complete {
		return false, err
	}
	return true, n.finishShardReceipt(ctx, plan.Object)
}

func (n *Node) startShardResume() {
	n.goLife(func(ctx context.Context) {
		if err := n.resumeShardPulls(ctx); err != nil && ctx.Err() == nil {
			log.Printf("resume shard staging: %v", err)
		}
	})
}

func (n *Node) resumeShardPulls(ctx context.Context) error {
	root := filepath.Join(n.dataDir, "shard-staging")
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// Limit restart discovery while keeping one unavailable source from blocking
	// registration or all of the other staged objects.
	jobs := make(chan uint64)
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			for id := range jobs {
				n.pullAssignedShards(ctx, id, true)
			}
		})
	}
	defer func() {
		close(jobs)
		workers.Wait()
	}()
	seen := map[uint64]bool{}
	for _, bucket := range entries {
		if !bucket.IsDir() {
			continue
		}
		stages, err := os.ReadDir(filepath.Join(root, bucket.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, stage := range stages {
			if !stage.IsDir() {
				continue
			}
			object, generation, ok := strings.Cut(stage.Name(), "-")
			id, idErr := strconv.ParseUint(object, 10, 64)
			epoch, epochErr := strconv.ParseUint(generation, 10, 64)
			if !ok || idErr != nil || epochErr != nil || id == 0 || epoch == 0 || seen[id] {
				continue
			}
			seen[id] = true
			select {
			case jobs <- id:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return nil
}
