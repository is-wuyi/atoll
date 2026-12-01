package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"atoll/pkg/types"
)

var errShardProof = errors.New("shard coverage proof was not recorded")

func (n *Node) postShardReport(ctx context.Context, report types.WriteShardCoverageReport) error {
	raw, err := json.Marshal(report)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < 3; attempt++ {
		attemptCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		req, requestErr := http.NewRequestWithContext(attemptCtx, http.MethodPost, n.masterURL+"/files/writes/shards", bytes.NewReader(raw))
		if requestErr == nil {
			req.Header.Set("Content-Type", "application/json")
			var resp *http.Response
			resp, requestErr = n.httpClient.Do(req)
			if requestErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					requestErr = fmt.Errorf("status %d", resp.StatusCode)
				}
			}
		}
		cancel()
		if requestErr == nil {
			return nil
		}
		err = requestErr
		if ctx.Err() != nil {
			break
		}
	}
	return errors.Join(errShardProof, err)
}

func (n *Node) reportShardCoverage(ctx context.Context, stage *shardStage, objectID, epoch uint64) error {
	report, err := stage.coverage(objectID, uint64(n.nodeID.Load()), epoch)
	if err != nil {
		return err
	}
	return n.postShardReport(ctx, report)
}

func (n *Node) reportShardFailure(ctx context.Context, plan types.ReplicationPlan, leg types.WriteShardLeg) error {
	report := types.WriteShardCoverageReport{ObjectID: plan.Object.ObjectID, NodeID: uint64(n.nodeID.Load()), Epoch: plan.Object.WriteEpoch, FailedSources: []types.WriteShardSourceFailure{{NodeID: leg.FromNodeID, Offset: leg.Offset, Size: leg.Size}}}
	return n.postShardReport(ctx, report)
}
