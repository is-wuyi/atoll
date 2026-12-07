package node

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"atoll/pkg/types"
)

func TestResumeShardPullsReportsPublishedObjectAfterLostReceipt(t *testing.T) {
	data := []byte("abcdefgh")
	f := newShardNodeFixture(t, data)
	f.rejectReceipts.Store(true)
	if code, _ := f.put(t, 0, 4, 8, data[:4], 2); code != http.StatusPartialContent {
		t.Fatalf("first range status=%d", code)
	}
	if code, _ := f.put(t, 4, 4, 8, data[4:], 2); code != http.StatusServiceUnavailable {
		t.Fatalf("receipt failure status=%d", code)
	}
	if _, err := os.Stat(f.node.shardStageDir(f.objectID, 2)); err != nil || !f.objectExists() || f.done.Load() != 0 {
		t.Fatalf("lost receipt did not preserve publication and staging: %v", err)
	}
	f.restart(t)
	f.rejectReceipts.Store(false)
	if err := f.node.Register(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for f.done.Load() == 0 || !f.node.ShardPullIdleForTest(f.objectID) {
		if time.Now().After(deadline) {
			t.Fatal("restart did not retry the verified receipt")
		}
		time.Sleep(5 * time.Millisecond)
	}
	got, err := os.ReadFile(f.node.objectPath(f.objectID))
	if err != nil || !bytes.Equal(got, data) || f.done.Load() != 1 || f.node.inflightForTest() != 0 {
		t.Fatalf("reconciled object=%q receipts=%d staged=%d err=%v", got, f.done.Load(), f.node.inflightForTest(), err)
	}
}

func TestResumeShardPullsCompletesAfterNewNodeOpensStaging(t *testing.T) {
	data := []byte("abcdefgh")
	f := newShardNodeFixture(t, data)
	f.updatePlan(func() {
		f.plan.Object.WriteEpoch = 1
		f.plan.WriteShards.Version = types.WriteShardSwarmVersion
	})
	if code, _ := f.put(t, 0, 4, 8, data[:4], 1); code != http.StatusPartialContent {
		t.Fatalf("initial range PUT status=%d", code)
	}
	f.restart(t)
	if f.objectExists() || f.done.Load() != 0 || f.node.inflightForTest() != 4 {
		t.Fatal("expected only the client range to survive restart")
	}
	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	allow := func() { releaseOnce.Do(func() { close(release) }) }
	var pulls atomic.Int64
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get(types.WriteEpochHeader) != "1" || r.Header.Get(types.WriteShardSourceHeader) != "1" || r.Header.Get("Range") != "bytes=4-7" {
			http.Error(w, "unexpected assignment", http.StatusBadRequest)
			return
		}
		if pulls.Add(1) == 1 {
			close(started)
		}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Range", "bytes 4-7/8")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = io.WriteString(w, "efgh")
	}))
	t.Cleanup(source.Close)
	t.Cleanup(allow)
	f.updatePlan(func() {
		f.plan.Object.Replicas = []uint64{1, 2}
		f.plan.WriteShards.Legs[1].FromNodeID = 2
		f.plan.WriteShards.Legs[1].SourceEpoch = 1
		f.plan.WriteShards.Legs[1].Path = "http"
		f.plan.Sources = []types.NodeInfo{{ID: 2, Addr: strings.TrimPrefix(source.URL, "http://")}}
	})
	registered := make(chan error, 1)
	go func() { registered <- f.node.Register() }()
	select {
	case err := <-registered:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("registration blocked on the shard pull")
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("new node did not resume the missing peer range")
	}
	allow()
	deadline := time.Now().Add(3 * time.Second)
	for f.done.Load() == 0 || !f.node.ShardPullIdleForTest(f.objectID) {
		if time.Now().After(deadline) {
			t.Fatal("persisted staging did not reach a verified receipt")
		}
		time.Sleep(5 * time.Millisecond)
	}
	got, err := os.ReadFile(f.node.objectPath(f.objectID))
	if err != nil || !bytes.Equal(got, data) || pulls.Load() != 1 || f.done.Load() != 1 || f.node.inflightForTest() != 0 {
		t.Fatalf("resumed object=%q pulls=%d receipts=%d staged=%d err=%v", got, pulls.Load(), f.done.Load(), f.node.inflightForTest(), err)
	}
}
