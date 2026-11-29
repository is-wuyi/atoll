package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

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
