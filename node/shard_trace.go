package node

import (
	"context"
	"crypto/tls"
	"log"
	"net/http/httptrace"
	"sync/atomic"
	"time"

	"atoll/pkg/peerhttp"
	"atoll/pkg/types"
)

type shardTransferTrace struct {
	started        time.Time
	path           atomic.Value
	remote         atomic.Value
	stream         atomic.Value
	fallback       atomic.Bool
	upgraded       atomic.Bool
	connectStarted atomic.Int64
	connectMS      atomic.Int64
	tlsStarted     atomic.Int64
	tlsMS          atomic.Int64
	firstByteMS    atomic.Int64
}

func newShardTransferTrace() *shardTransferTrace {
	t := &shardTransferTrace{started: time.Now()}
	t.path.Store(string(peerhttp.PathUnknown))
	t.remote.Store("")
	t.stream.Store("")
	return t
}

func (t *shardTransferTrace) context(ctx context.Context) context.Context {
	ctx = peerhttp.WithResponseReporter(ctx, func(observation peerhttp.Observation) {
		if observation.Path != peerhttp.PathUnknown {
			t.path.Store(string(observation.Path))
		}
		if observation.RemoteAddress != "" {
			t.remote.Store(observation.RemoteAddress)
		}
		if observation.StreamID != "" {
			t.stream.Store(observation.StreamID)
		}
		t.fallback.Store(observation.Fallback)
		t.upgraded.Store(observation.FallbackUpgraded)
	})
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectStart: func(_, _ string) { t.connectStarted.Store(time.Since(t.started).Milliseconds()) },
		ConnectDone: func(_, _ string, _ error) {
			t.connectMS.Store(time.Since(t.started).Milliseconds() - t.connectStarted.Load())
		},
		TLSHandshakeStart: func() { t.tlsStarted.Store(time.Since(t.started).Milliseconds()) },
		TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
			t.tlsMS.Store(time.Since(t.started).Milliseconds() - t.tlsStarted.Load())
		},
		GotFirstResponseByte: func() { t.firstByteMS.Store(time.Since(t.started).Milliseconds()) },
	})
}

func (t *shardTransferTrace) finish(plan types.ReplicationPlan, leg types.WriteShardLeg, attempt int, resultErr error) {
	elapsed := time.Since(t.started)
	var goodput uint64
	if resultErr == nil && elapsed > 0 {
		goodput = uint64(float64(leg.Size) / elapsed.Seconds())
	}
	path, _ := t.path.Load().(string)
	remote, _ := t.remote.Load().(string)
	stream, _ := t.stream.Load().(string)
	log.Printf("write shard transfer object=%d target=%d source=%d offset=%d size=%d path=%s fallback=%t fallback_upgraded=%t attempt=%d connect_ms=%d tls_ms=%d first_byte_ms=%d total_ms=%d goodput_bps=%d remote=%q stream=%q success=%t error=%v", plan.Object.ObjectID, leg.ToNodeID, leg.FromNodeID, leg.Offset, leg.Size, path, t.fallback.Load(), t.upgraded.Load(), attempt, t.connectMS.Load(), t.tlsMS.Load(), t.firstByteMS.Load(), elapsed.Milliseconds(), goodput, remote, stream, resultErr == nil, resultErr)
}
