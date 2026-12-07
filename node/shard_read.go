package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"atoll/pkg/access"
	"atoll/pkg/types"
)

func (n *Node) handleShardGet(w http.ResponseWriter, r *http.Request, id uint64) {
	epoch, resume, err := requestWriteEpoch(r)
	sourceEpoch, rng, parseErr := access.ShardSource(r)
	if err != nil || parseErr != nil || resume || sourceEpoch == 0 || sourceEpoch > epoch {
		httpError(w, http.StatusBadRequest, "invalid shard source request")
		return
	}
	plan, err := n.replicationPlan(r.Context(), id)
	if err != nil || admitWriteEpoch(plan.Object, epoch) != nil || !plan.Object.ChecksumKnown || plan.WriteShards == nil || !time.Now().Before(plan.WriteShards.ExpiresAt) {
		httpError(w, http.StatusConflict, "shard source plan is missing or expired")
		return
	}
	if rng.Size > plan.Object.Size || rng.Offset > plan.Object.Size-rng.Size {
		httpError(w, http.StatusRequestedRangeNotSatisfiable, "invalid shard range")
		return
	}
	self := uint64(n.nodeID.Load())
	assigned := false
	for _, leg := range plan.WriteShards.Legs {
		if leg.FromNodeID == self && leg.SourceEpoch == sourceEpoch && leg.Offset == rng.Offset && leg.Size == rng.Size {
			assigned = true
			break
		}
	}
	if !assigned || types.ContainsUint64(plan.Object.Suspect, self) {
		httpError(w, http.StatusForbidden, "shard range is not assigned to this source")
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), plan.WriteShards.ExpiresAt)
	defer cancel()
	file, offset, err := n.openShardSource(ctx, sourceEpoch, plan.Object, rng)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			httpError(w, http.StatusNotFound, "shard range is not present")
			return
		}
		httpError(w, http.StatusConflict, "shard source is not verified")
		return
	}
	defer file.Close()
	reader, release, err := n.sendWithBudget(ctx, io.NewSectionReader(file, offset, rng.Size), 0)
	if err != nil {
		httpError(w, http.StatusServiceUnavailable, "transfer upload budget unavailable")
		return
	}
	defer release()
	if fence, err := n.readFence(id); err != nil || fence != nil || ctx.Err() != nil {
		httpError(w, http.StatusConflict, "shard source is retired or expired")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", rng.Offset, rng.Offset+rng.Size-1, plan.Object.Size))
	w.Header().Set("Content-Length", strconv.FormatInt(rng.Size, 10))
	w.WriteHeader(http.StatusPartialContent)
	_, _ = io.Copy(w, &contextReader{ctx: ctx, r: reader})
}

func (n *Node) openShardSource(ctx context.Context, sourceEpoch uint64, object types.ObjectIntegrity, rng types.WriteShardRange) (*os.File, int64, error) {
	if fence, err := n.readFence(object.ObjectID); err != nil {
		return nil, 0, err
	} else if fence != nil {
		return nil, 0, errObjectRetired
	}
	file, err := n.openShardPart(sourceEpoch, object, rng)
	if !errors.Is(err, fs.ErrNotExist) {
		return file, 0, err
	}
	// Cleanup does not revoke an active source assignment. Open the immutable
	// published file without recreating an empty stage.
	if types.ContainsUint64(object.Done, uint64(n.nodeID.Load())) {
		file, err = openSizedShardFile(n.objectPath(object.ObjectID), object.Size)
	} else {
		file, err = n.verifiedSource(ctx, object)
	}
	return file, rng.Offset, err
}

func (n *Node) openShardPart(sourceEpoch uint64, object types.ObjectIntegrity, rng types.WriteShardRange) (*os.File, error) {
	dir := n.shardStageDir(object.ObjectID, sourceEpoch)
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var persisted shardManifest
	want := shardManifest{Version: 1, ObjectID: object.ObjectID, Epoch: sourceEpoch, Size: object.Size, Checksum: object.Checksum}
	if err := json.Unmarshal(raw, &persisted); err != nil || persisted != want {
		return nil, errShardRange
	}
	return openSizedShardFile(filepath.Join(dir, shardPartName(rng.Offset, rng.Size)), rng.Size)
}

func openSizedShardFile(path string, size int64) (*os.File, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		file.Close()
		return nil, errShardRange
	}
	return file, nil
}
