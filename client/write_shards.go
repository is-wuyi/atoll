package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"

	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

func (c *Client) fetchRecoveryShard(ctx context.Context, addr string, plan types.WriteChunkPlan, leg types.WriteShardLeg) ([]byte, error) {
	if addr == "" || leg.Offset < 0 || leg.Size <= 0 || leg.Offset > plan.Object.StoredSize-leg.Size {
		return nil, errors.New("invalid shard source or range")
	}
	requestCtx, cancel := context.WithTimeout(ctx, c.ioTimeout(leg.Size))
	defer cancel()
	requestCtx = peerhttp.WithPath(requestCtx, peerhttp.Path(leg.Path))
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, fmt.Sprintf("%s://%s/objects/%d", c.scheme(), addr, plan.Object.ID), nil)
	if err != nil {
		return nil, err
	}
	end := leg.Offset + leg.Size - 1
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", leg.Offset, end))
	if leg.SourceEpoch > 0 {
		req.Header.Set(types.WriteEpochHeader, strconv.FormatUint(plan.Layout.Epoch, 10))
		req.Header.Set(types.WriteShardSourceHeader, strconv.FormatUint(leg.SourceEpoch, 10))
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent {
		return nil, fmt.Errorf("shard source returned %d instead of 206", resp.StatusCode)
	}
	wantRange := fmt.Sprintf("bytes %d-%d/%d", leg.Offset, end, plan.Object.StoredSize)
	if resp.Header.Get("Content-Range") != wantRange {
		return nil, errors.New("shard source returned a different content range")
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, leg.Size+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) != leg.Size {
		return nil, errors.New("shard source returned a truncated range")
	}
	return out, nil
}

func (c *Client) assembleRecoveryShards(ctx context.Context, plan types.WriteChunkPlan, data []byte, addresses map[uint64]string) (map[uint64][]byte, error) {
	if plan.Recovery == nil || plan.Recovery.Shards == nil || int64(len(data)) != plan.Object.StoredSize {
		return nil, errors.New("shard recovery requires a shard plan and original content")
	}
	out := map[uint64][]byte{}
	for _, leg := range plan.Recovery.Shards.Legs {
		var part []byte
		if leg.FromNodeID == 0 {
			if leg.Offset < 0 || leg.Size <= 0 || leg.Offset > int64(len(data))-leg.Size {
				return nil, errors.New("client shard range is out of bounds")
			}
			part = append([]byte(nil), data[leg.Offset:leg.Offset+leg.Size]...)
		} else {
			var err error
			part, err = c.fetchRecoveryShard(ctx, addresses[leg.FromNodeID], plan, leg)
			if err != nil {
				return nil, fmt.Errorf("fetch shard from node %d: %w", leg.FromNodeID, err)
			}
		}
		if leg.Offset < 0 || leg.Size <= 0 || leg.Offset > plan.Object.StoredSize-leg.Size {
			return nil, errors.New("shard target range is out of bounds")
		}
		assembled := out[leg.ToNodeID]
		if assembled == nil {
			assembled = make([]byte, plan.Object.StoredSize)
		}
		copy(assembled[leg.Offset:leg.Offset+leg.Size], part)
		out[leg.ToNodeID] = assembled
	}
	for _, id := range plan.Layout.Nodes {
		if types.ContainsUint64(plan.Recovery.CompletedNodes, id) {
			continue
		}
		content, ok := out[id]
		if !ok || int64(len(content)) != plan.Object.StoredSize || types.CRC32C(content) != plan.Object.Checksum {
			return nil, errors.New("assembled object does not match the accepted content")
		}
		out[id] = content
	}
	return out, nil
}

func logShardUpload(observed *transferUploadObservation, leg types.WriteShardLeg, started time.Time, attempt, status int, resultErr error) {
	path := string(peerhttp.PathUnknown)
	fallback, upgraded := false, false
	if observed != nil {
		observed.mu.Lock()
		response := observed.response
		ordinary := observed.ordinary
		observed.mu.Unlock()
		path = ordinary
		if response.Phase == peerhttp.PhaseResponse {
			path = string(response.Path)
			fallback, upgraded = response.Fallback, response.FallbackUpgraded
		}
		if path == "" {
			path = string(peerhttp.PathUnknown)
		}
	}
	elapsed := time.Since(started)
	var goodput uint64
	if resultErr == nil && elapsed > 0 {
		goodput = uint64(float64(leg.Size) / elapsed.Seconds())
	}
	log.Printf("write shard client target=%d source=%d offset=%d size=%d path=%s fallback=%t fallback_upgraded=%t attempt=%d total_ms=%d goodput_bps=%d status=%d success=%t error=%v", leg.ToNodeID, leg.FromNodeID, leg.Offset, leg.Size, path, fallback, upgraded, attempt, elapsed.Milliseconds(), goodput, status, resultErr == nil, resultErr)
}

func (c *Client) putRecoveryShard(ctx context.Context, upload types.WriteUpload, plan types.WriteChunkPlan, leg types.WriteShardLeg, addr string, data []byte) error {
	if leg.FromNodeID != 0 || leg.Offset < 0 || leg.Size <= 0 || leg.Offset > int64(len(data))-leg.Size {
		return errors.New("invalid client shard assignment")
	}
	if path, required := peerhttp.RequiredPath(ctx); required && (path == peerhttp.PathDirect || path == peerhttp.PathRelay) {
		if c.secTransport == nil {
			return errors.New("P2P shard plan requires a configured secure peer transport")
		}
		if _, ok := c.secTransport.base.(*peerhttp.Transport); !ok {
			return errors.New("P2P shard plan requires a configured peer resolver")
		}
	}
	c.transferMu.Lock()
	limiter := c.transferUpload
	c.transferMu.Unlock()
	if limiter != nil {
		release, err := limiter.Acquire(ctx)
		if err != nil {
			return err
		}
		defer release()
	}
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		remaining := time.Until(types.WriteShardPlanExpiry(plan))
		if remaining <= 0 {
			return context.DeadlineExceeded
		}
		putCtx, progress, cancel := newWriteProgressContext(ctx, remaining, c.recoveryIdleTimeout())
		putCtx, observed := c.observeTransferUpload(putCtx, addr, plan.Object.ID)
		started := time.Now()
		status := 0
		requestID := newOpID()
		stopProgress := c.observeActiveWrite(putCtx, progress, upload, plan, leg.ToNodeID, requestID)
		var body io.Reader = bytes.NewReader(data[leg.Offset : leg.Offset+leg.Size])
		if limiter != nil {
			body = limiter.Reader(putCtx, body, leg.BPS)
		}
		body = progress.Reader(body)
		req, err := http.NewRequestWithContext(putCtx, http.MethodPut, fmt.Sprintf("%s://%s/objects/%d", c.scheme(), addr, plan.Object.ID), body)
		if err == nil {
			req.ContentLength = leg.Size
			req.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", leg.Offset, leg.Offset+leg.Size-1, plan.Object.StoredSize))
			req.Header.Set(types.WriteEpochHeader, strconv.FormatUint(plan.Layout.Epoch, 10))
			req.Header.Set(types.WriteAttemptHeader, requestID)
			var resp *http.Response
			resp, err = c.HTTP.Do(req)
			if err == nil {
				status = resp.StatusCode
				if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusPartialContent {
					err = statusError(resp)
				} else if resp.StatusCode == http.StatusCreated {
					var result struct {
						Size *int64 `json:"size"`
					}
					err = decodePlannedResponse(resp.Body, &result)
					if err == nil && (result.Size == nil || *result.Size != plan.Object.StoredSize) {
						err = errors.New("node acknowledged incorrect stored length")
					}
				}
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
				resp.Body.Close()
			}
		}
		if err == nil {
			c.finishTransferUpload(observed, addr, leg.Size, started, status)
		}
		cancel()
		stopProgress()
		logShardUpload(observed, leg, started, attempt+1, status, err)
		if err == nil {
			return nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return last
}

func (c *Client) notifyRemoteShardTargets(ctx context.Context, out types.PlanWriteChunkResponse, addresses map[uint64]string) error {
	clientTargets := map[uint64]bool{}
	paths := map[uint64]string{}
	for _, leg := range types.ActiveWriteShardPlan(out.Plan).Legs {
		paths[leg.ToNodeID] = leg.Path
		clientTargets[leg.ToNodeID] = clientTargets[leg.ToNodeID] || leg.FromNodeID == 0
	}
	for _, target := range out.Plan.Layout.Nodes {
		if clientTargets[target] || types.ContainsUint64(out.Chunk.Done, target) || out.Plan.Recovery != nil && types.ContainsUint64(out.Plan.Recovery.CompletedNodes, target) {
			continue
		}
		requestCtx, cancel := context.WithTimeout(peerhttp.WithPath(ctx, peerhttp.Path(paths[target])), c.ioTimeout(1))
		req, err := http.NewRequestWithContext(requestCtx, http.MethodPut, fmt.Sprintf("%s://%s/objects/%d", c.scheme(), addresses[target], out.Plan.Object.ID), nil)
		if err == nil {
			req.Header.Set(types.WriteEpochHeader, strconv.FormatUint(out.Plan.Layout.Epoch, 10))
			req.Header.Set(types.WriteShardPullHeader, "true")
			var resp *http.Response
			resp, err = c.HTTP.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				resp.Body.Close()
				if resp.StatusCode != http.StatusAccepted {
					err = fmt.Errorf("shard pull notification returned %d", resp.StatusCode)
				}
			}
		}
		cancel()
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) uploadRecoveryShards(ctx context.Context, upload types.WriteUpload, out types.PlanWriteChunkResponse, data []byte) ([]uint64, error) {
	shards := types.ActiveWriteShardPlan(out.Plan)
	if shards == nil {
		return nil, errors.New("shard plan is missing")
	}
	addresses := map[uint64]string{}
	for _, node := range out.Nodes {
		addresses[node.ID] = node.Addr
	}
	type pair struct {
		target uint64
		path   string
	}
	byPair := map[pair][]types.WriteShardLeg{}
	var pairs []pair
	for _, leg := range shards.Legs {
		if leg.FromNodeID != 0 {
			continue
		}
		key := pair{target: leg.ToNodeID, path: leg.Path}
		if len(byPair[key]) == 0 {
			pairs = append(pairs, key)
		}
		byPair[key] = append(byPair[key], leg)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	failedTargets := map[uint64]bool{}
	var firstErr error
	for _, key := range pairs {
		legs := byPair[key]
		sort.Slice(legs, func(i, j int) bool { return legs[i].Offset < legs[j].Offset })
		wg.Go(func() {
			putCtx := peerhttp.WithPath(ctx, peerhttp.Path(key.path))
			// A budgeted pair denotes one stream, even when it carries many ranges.
			for _, leg := range legs {
				if err := c.putRecoveryShard(putCtx, upload, out.Plan, leg, addresses[key.target], data); err != nil {
					mu.Lock()
					failedTargets[key.target] = true
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					return
				}
			}
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if firstErr == nil {
		firstErr = c.notifyRemoteShardTargets(ctx, out, addresses)
	}
	failed := make([]uint64, 0, len(failedTargets))
	for id := range failedTargets {
		failed = append(failed, id)
	}
	sort.Slice(failed, func(i, j int) bool { return failed[i] < failed[j] })
	return failed, firstErr
}
