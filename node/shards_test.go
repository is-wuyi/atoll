package node

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"atoll/pkg/access"
	"atoll/pkg/types"
)

type shardNodeFixture struct {
	node           *Node
	server         *httptest.Server
	masterURL      string
	objectID       uint64
	done           *atomic.Int64
	proofs         *atomic.Int64
	failures       *atomic.Int64
	rejectFailures atomic.Bool
	rejectReceipts atomic.Bool
	beginAttempts  *atomic.Int64
	planReads      *atomic.Int64
	releasePlans   chan struct{}
	planMu         sync.RWMutex
	plan           types.ReplicationPlan
}

func newShardNodeFixture(t *testing.T, data []byte) *shardNodeFixture {
	t.Helper()
	objectID := uint64(types.StagingInodeBase<<8 + 17)
	f := &shardNodeFixture{objectID: objectID, done: &atomic.Int64{}, proofs: &atomic.Int64{}, failures: &atomic.Int64{}, beginAttempts: &atomic.Int64{}, planReads: &atomic.Int64{}}
	expires := time.Now().Add(time.Minute)
	f.plan = types.ReplicationPlan{Protocol: types.WriteIntegrityProtocol, Object: types.ObjectIntegrity{ObjectID: objectID, Size: int64(len(data)), ChecksumKnown: true, Checksum: types.CRC32C(data), Replicas: []uint64{1}, WriteEpoch: 2}, WriteTransfer: &types.WriteTransferPlan{UploadTargets: []uint64{1}, ExpiresAt: expires, Legs: []types.WriteTransferLeg{{ToNodeID: 1, Path: "circuit", BPS: 100}}}, WriteShards: &types.WriteShardPlan{Version: types.WriteShardRecoveryVersion, ExpiresAt: expires, EstimatedSeconds: 1, Legs: []types.WriteShardLeg{{FromNodeID: 0, ToNodeID: 1, Offset: 0, Size: 4, Path: "circuit", BPS: 100}, {FromNodeID: 0, ToNodeID: 1, Offset: 4, Size: 4, Path: "circuit", BPS: 100}}}}
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nodes/register":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":1}`)
		case "/files/replication":
			read := f.planReads.Add(1)
			if f.releasePlans != nil && read <= 2 {
				<-f.releasePlans
			}
			f.planMu.RLock()
			raw, _ := json.Marshal(f.plan)
			f.planMu.RUnlock()
			var plan types.ReplicationPlan
			if err := json.Unmarshal(raw, &plan); err != nil {
				t.Errorf("clone replication plan: %v", err)
			}
			if plan.WriteProgress != nil {
				plan.WriteProgress.Attempt = uint64(f.beginAttempts.Load())
			}
			_ = json.NewEncoder(w).Encode(plan)
		case "/files/writes/progress/begin":
			var req types.BeginWriteProgressRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("invalid progress begin: %v", err)
			}
			expected := f.beginAttempts.Load()
			if req.ExpectedAttempt != uint64(expected) || !f.beginAttempts.CompareAndSwap(expected, expected+1) {
				http.Error(w, "attempt conflict", http.StatusConflict)
				return
			}
			_ = json.NewEncoder(w).Encode(types.BeginWriteProgressResponse{Attempt: uint64(expected + 1), AttemptToken: fmt.Sprintf("wp1_%032x", expected+1)})
		case "/files/writes/progress":
			_, _ = io.WriteString(w, `{"recorded":true}`)
		case "/files/writes/shards":
			var report types.WriteShardCoverageReport
			if err := json.NewDecoder(r.Body).Decode(&report); err != nil || report.ObjectID != objectID || report.NodeID != 1 || len(report.Ranges)+len(report.FailedSources) == 0 {
				t.Errorf("invalid shard proof: %+v %v", report, err)
			}
			f.proofs.Add(1)
			if len(report.FailedSources) > 0 {
				f.failures.Add(1)
				if f.rejectFailures.Load() {
					http.Error(w, "master unavailable", http.StatusServiceUnavailable)
					return
				}
			}
			_, _ = io.WriteString(w, `{"recorded":true}`)
		case "/files/replicated/verified":
			if f.rejectReceipts.Load() {
				http.Error(w, "receipt unavailable", http.StatusServiceUnavailable)
				return
			}
			f.done.Add(1)
			_, _ = io.WriteString(w, `{"marked":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(master.Close)
	f.masterURL = master.URL
	n := New(t.TempDir(), master.URL, "", 1<<30)
	if err := n.ConfigureTransferBudget(types.TransferBudget{UploadBPS: 1000, DownloadBPS: 1000, MaxConcurrent: 4}); err != nil {
		t.Fatal(err)
	}
	n.SetNodeIDForTest(1)
	f.node = n
	f.server = httptest.NewServer(n.Handler())
	t.Cleanup(f.server.Close)
	t.Cleanup(func() { _ = n.CloseP2P() })
	return f
}

func (f *shardNodeFixture) updatePlan(update func()) {
	f.planMu.Lock()
	update()
	f.planMu.Unlock()
}

func (f *shardNodeFixture) restart(t *testing.T) {
	t.Helper()
	f.server.Close()
	if err := f.node.CloseP2P(); err != nil {
		t.Fatal(err)
	}
	n := New(f.node.DataDirForTest(), f.masterURL, "", 1<<30)
	if err := n.ConfigureTransferBudget(types.TransferBudget{UploadBPS: 1000, DownloadBPS: 1000, MaxConcurrent: 4}); err != nil {
		t.Fatal(err)
	}
	n.SetNodeIDForTest(1)
	if err := n.InitUsedBytes(); err != nil {
		t.Fatal(err)
	}
	f.node = n
	f.server = httptest.NewServer(n.Handler())
	t.Cleanup(f.server.Close)
	t.Cleanup(func() { _ = n.CloseP2P() })
}

func (f *shardNodeFixture) put(t *testing.T, offset, size, total int64, body []byte, epoch uint64) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, fmt.Sprintf("%s/objects/%d", f.server.URL, f.objectID), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, offset+size-1, total))
	req.Header.Set(types.WriteEpochHeader, fmt.Sprint(epoch))
	req.Header.Set(types.WriteAttemptHeader, "0123456789abcdef0123456789abcdef")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(raw)
}

func (f *shardNodeFixture) objectExists() bool {
	_, err := os.Stat(f.node.objectPath(f.objectID))
	return err == nil
}

func TestShardPutPublishesOnlyAfterCompleteCoverage(t *testing.T) {
	data := []byte("abcdefgh")
	f := newShardNodeFixture(t, data)
	if code, _ := f.put(t, 0, 4, 8, data[:4], 2); code != http.StatusPartialContent {
		t.Fatalf("partial write status=%d", code)
	}
	if f.objectExists() || f.done.Load() != 0 {
		t.Fatal("partial shard was published")
	}
	if code, _ := f.put(t, 4, 4, 8, data[4:], 2); code != http.StatusCreated {
		t.Fatalf("completing write status=%d", code)
	}
	content, err := os.ReadFile(f.node.objectPath(f.objectID))
	if err != nil || !bytes.Equal(content, data) || f.done.Load() != 1 {
		t.Fatalf("published content=%q done=%d err=%v", content, f.done.Load(), err)
	}
}

func TestShardPutResumesDurableStageAfterRestart(t *testing.T) {
	data := []byte("abcdefgh")
	f := newShardNodeFixture(t, data)
	if code, _ := f.put(t, 0, 4, 8, data[:4], 2); code != http.StatusPartialContent {
		t.Fatalf("initial partial status=%d", code)
	}
	f.restart(t)
	if f.objectExists() || f.done.Load() != 0 || f.node.inflightForTest() != 4 {
		t.Fatalf("restart did not reconcile staging: object=%t done=%d inflight=%d", f.objectExists(), f.done.Load(), f.node.inflightForTest())
	}
	if code, body := f.put(t, 4, 4, 8, data[4:], 2); code != http.StatusCreated {
		t.Fatalf("resumed completion status=%d body=%s", code, body)
	}
	content, err := os.ReadFile(f.node.objectPath(f.objectID))
	if err != nil || !bytes.Equal(content, data) || f.done.Load() != 1 || f.node.inflightForTest() != 0 {
		t.Fatalf("resumed content=%q done=%d inflight=%d err=%v", content, f.done.Load(), f.node.inflightForTest(), err)
	}
	if _, err := os.Stat(f.node.shardStageDir(f.objectID, 2)); !os.IsNotExist(err) {
		t.Fatalf("published staging was not removed: %v", err)
	}
}

func TestShardSourceServesOnlyAssignedPersistedEpoch(t *testing.T) {
	f := newShardNodeFixture(t, []byte("abcdefgh"))
	if code, _ := f.put(t, 0, 4, 8, []byte("abcd"), 2); code != http.StatusPartialContent {
		t.Fatalf("initial partial status=%d", code)
	}
	f.restart(t)
	f.updatePlan(func() {
		f.plan.Object.WriteEpoch = 3
		f.plan.WriteShards.Legs = []types.WriteShardLeg{{FromNodeID: 1, ToNodeID: 2, Offset: 0, Size: 4, Path: "circuit", BPS: 100, SourceEpoch: 2}}
	})
	for _, test := range []struct {
		name        string
		rangeHeader string
		want        int
		body        string
	}{
		{name: "assigned", rangeHeader: "bytes=0-3", want: http.StatusPartialContent, body: "abcd"},
		{name: "unassigned", rangeHeader: "bytes=4-7", want: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/objects/%d", f.server.URL, f.objectID), nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Range", test.rangeHeader)
			req.Header.Set(types.WriteEpochHeader, "3")
			req.Header.Set(types.WriteShardSourceHeader, "2")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != test.want || test.body != "" && string(body) != test.body {
				t.Fatalf("status=%d body=%q err=%v", resp.StatusCode, body, err)
			}
		})
	}
	if f.proofs.Load() == 0 {
		t.Fatal("persisted shard was not attested")
	}
}

func TestShardSourceServesPublishedObjectAfterStageCleanup(t *testing.T) {
	data := []byte("abcdefgh")
	f := newShardNodeFixture(t, data)
	for offset, body := range map[int64][]byte{0: data[:4], 4: data[4:]} {
		if code, response := f.put(t, offset, 4, 8, body, 2); code != http.StatusPartialContent && code != http.StatusCreated {
			t.Fatalf("write offset %d status=%d body=%s", offset, code, response)
		}
	}
	if _, err := os.Stat(f.node.shardStageDir(f.objectID, 2)); !os.IsNotExist(err) {
		t.Fatalf("published stage was not cleaned: %v", err)
	}
	f.updatePlan(func() {
		f.plan.Object.WriteEpoch = 3
		f.plan.WriteShards.Legs = []types.WriteShardLeg{{FromNodeID: 1, ToNodeID: 2, Offset: 0, Size: 4, Path: "circuit", BPS: 100, SourceEpoch: 2}}
	})
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/objects/%d", f.server.URL, f.objectID), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Range", "bytes=0-3")
	req.Header.Set(types.WriteEpochHeader, "3")
	req.Header.Set(types.WriteShardSourceHeader, "2")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusPartialContent || string(body) != "abcd" || resp.Header.Get("Content-Range") != "bytes 0-3/8" {
		t.Fatalf("published source status=%d range=%q body=%q err=%v", resp.StatusCode, resp.Header.Get("Content-Range"), body, err)
	}
	if _, err := os.Stat(f.node.shardStageDir(f.objectID, 2)); !os.IsNotExist(err) {
		t.Fatalf("read recreated a published stage: %v", err)
	}
}

func TestShardStageDoesNotMixEpochs(t *testing.T) {
	f := newShardNodeFixture(t, []byte("abcdefgh"))
	if code, _ := f.put(t, 0, 4, 8, []byte("abcd"), 2); code != http.StatusPartialContent {
		t.Fatalf("initial partial status=%d", code)
	}
	f.restart(t)
	next := []byte("ijklmnop")
	f.updatePlan(func() {
		f.plan.Object.WriteEpoch = 3
		f.plan.Object.Checksum = types.CRC32C(next)
	})
	if code, _ := f.put(t, 0, 4, 8, next[:4], 3); code != http.StatusPartialContent {
		t.Fatalf("new epoch partial status=%d", code)
	}
	if code, body := f.put(t, 4, 4, 8, next[4:], 3); code != http.StatusCreated {
		t.Fatalf("new epoch completion status=%d body=%s", code, body)
	}
	content, err := os.ReadFile(f.node.objectPath(f.objectID))
	if err != nil || !bytes.Equal(content, next) {
		t.Fatalf("epochs were mixed: content=%q err=%v", content, err)
	}
}

func (f *shardNodeFixture) putStatus(t *testing.T, offset int64, body []byte) int {
	t.Helper()
	code, _ := f.put(t, offset, int64(len(body)), 8, body, 2)
	return code
}

func TestShardPutSerializesConcurrentProgressAttempts(t *testing.T) {
	data := []byte("abcdefgh")
	f := newShardNodeFixture(t, data)
	f.updatePlan(func() {
		f.plan.WriteProgress = &types.WriteProgressState{HardUntil: time.Now().Add(time.Minute)}
	})
	f.releasePlans = make(chan struct{})
	var wg sync.WaitGroup
	statuses := make([]int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses[i] = f.putStatus(t, int64(i*4), data[i*4:i*4+4])
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for f.planReads.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	close(f.releasePlans)
	wg.Wait()
	for _, status := range statuses {
		if status != http.StatusPartialContent && status != http.StatusCreated {
			t.Fatalf("concurrent progress registration failed: statuses=%v", statuses)
		}
	}
	if f.beginAttempts.Load() != 2 || f.done.Load() != 1 {
		t.Fatalf("attempts=%d done=%d, want 2/1", f.beginAttempts.Load(), f.done.Load())
	}
}

func TestShardPutSupportsOutOfOrderAndIdempotentRetry(t *testing.T) {
	data := []byte("abcdefgh")
	f := newShardNodeFixture(t, data)
	for i := 0; i < 2; i++ {
		if code, _ := f.put(t, 4, 4, 8, data[4:], 2); code != http.StatusPartialContent {
			t.Fatalf("out-of-order partial status=%d", code)
		}
	}
	if code, _ := f.put(t, 0, 4, 8, data[:4], 2); code != http.StatusCreated {
		t.Fatalf("out-of-order completion status=%d", code)
	}
	content, err := os.ReadFile(f.node.objectPath(f.objectID))
	if err != nil || !bytes.Equal(content, data) {
		t.Fatalf("out-of-order content=%q err=%v", content, err)
	}
}

func TestShardPutRejectsConflictOverlapAndEpoch(t *testing.T) {
	data := []byte("abcdefgh")
	for _, test := range []struct {
		name   string
		offset int64
		body   []byte
		epoch  uint64
		want   int
	}{
		{name: "conflicting-retry", offset: 0, body: []byte("wxyz"), epoch: 2, want: http.StatusBadRequest},
		{name: "overlap", offset: 2, body: []byte("cdef"), epoch: 2, want: http.StatusConflict},
		{name: "old-epoch", offset: 0, body: data[:4], epoch: 1, want: http.StatusConflict},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newShardNodeFixture(t, data)
			if code, _ := f.put(t, 0, 4, 8, data[:4], 2); code != http.StatusPartialContent {
				t.Fatalf("initial partial status=%d", code)
			}
			size := int64(len(test.body))
			if code, _ := f.put(t, test.offset, size, 8, test.body, test.epoch); code != test.want {
				t.Fatalf("status=%d want=%d", code, test.want)
			}
			if f.objectExists() || f.done.Load() != 0 {
				t.Fatal("rejected shard was published")
			}
		})
	}
}

func TestParseShardContentRangeStrict(t *testing.T) {
	if offset, size, total, err := parseShardContentRange("bytes 2-5/8"); err != nil || offset != 2 || size != 4 || total != 8 {
		t.Fatalf("valid content range rejected: %d %d %d %v", offset, size, total, err)
	}
	for _, value := range []string{"bytes=2-5/8", "bytes 2-5", "bytes 2-5/*", "bytes 5-2/8", "bytes 2-9/8", "bytes 2-5x/8", "bytes 2-5/8x", "bytes 2-5/0"} {
		if _, _, _, err := parseShardContentRange(value); err == nil {
			t.Fatalf("invalid content range accepted: %q", value)
		}
	}
}

func TestShardPullCompletesDoneSource(t *testing.T) {
	data := []byte("abcdefgh")
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var start, end int64
		if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil {
			http.Error(w, "invalid range", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(data[start : end+1])
	}))
	defer source.Close()
	f := newShardNodeFixture(t, data)
	f.updatePlan(func() {
		f.plan.Object.Replicas = []uint64{1, 2}
		f.plan.Sources = []types.NodeInfo{{ID: 2, Addr: strings.TrimPrefix(source.URL, "http://")}}
		f.plan.WriteShards.Legs[1].FromNodeID = 2
	})
	if code, _ := f.put(t, 0, 4, 8, data[:4], 2); code != http.StatusPartialContent {
		t.Fatalf("client partial status=%d", code)
	}
	deadline := time.Now().Add(3 * time.Second)
	for !f.objectExists() || f.done.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("done source was not pulled and published")
		}
		time.Sleep(10 * time.Millisecond)
	}
	content, err := os.ReadFile(f.node.objectPath(f.objectID))
	if err != nil || !bytes.Equal(content, data) {
		t.Fatalf("done-source content=%q err=%v", content, err)
	}
}

func TestShardPullRetriesDoneSource(t *testing.T) {
	data := []byte("abcdefgh")
	var calls atomic.Int64
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "temporary failure", http.StatusInternalServerError)
			return
		}
		var start, end int64
		if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil {
			http.Error(w, "invalid range", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(data[start : end+1])
	}))
	defer source.Close()
	f := newShardNodeFixture(t, data)
	f.updatePlan(func() {
		f.plan.Object.Replicas = []uint64{1, 2}
		f.plan.Sources = []types.NodeInfo{{ID: 2, Addr: strings.TrimPrefix(source.URL, "http://")}}
		f.plan.WriteShards.Legs[1].FromNodeID = 2
	})
	if code, _ := f.put(t, 0, 4, 8, data[:4], 2); code != http.StatusPartialContent {
		t.Fatalf("client partial status=%d", code)
	}
	deadline := time.Now().Add(4 * time.Second)
	for !f.objectExists() || f.done.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("temporary done-source failure was not retried")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if calls.Load() != 2 {
		t.Fatalf("source calls=%d want=2", calls.Load())
	}
}

func TestShardPullReportsFailedSourceAfterBoundedAttempts(t *testing.T) {
	data := []byte("abcdefgh")
	var calls atomic.Int64
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "offline", http.StatusServiceUnavailable)
	}))
	defer source.Close()
	f := newShardNodeFixture(t, data)
	f.updatePlan(func() {
		f.plan.Object.Replicas = []uint64{1, 2}
		f.plan.Sources = []types.NodeInfo{{ID: 2, Addr: strings.TrimPrefix(source.URL, "http://")}}
		f.plan.WriteShards.Legs[1].FromNodeID = 2
	})
	if code, _ := f.put(t, 0, 4, 8, data[:4], 2); code != http.StatusPartialContent {
		t.Fatalf("client partial status=%d", code)
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.failures.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("failed source was not reported")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if calls.Load() != 3 || f.objectExists() {
		t.Fatalf("unbounded retry or partial publication: calls=%d object=%t", calls.Load(), f.objectExists())
	}
	f.node.pullAssignedShards(t.Context(), f.objectID, false)
	f.node.pullAssignedShards(t.Context(), f.objectID, false)
	if calls.Load() != 3 || f.failures.Load() != 1 {
		t.Fatalf("duplicate notifications restarted a failed epoch: calls=%d reports=%d", calls.Load(), f.failures.Load())
	}
	f.updatePlan(func() { f.plan.Object.WriteEpoch = 3 })
	f.node.pullAssignedShards(t.Context(), f.objectID, false)
	if calls.Load() != 6 || f.failures.Load() != 2 {
		t.Fatalf("new epoch did not permit a bounded replan: calls=%d reports=%d", calls.Load(), f.failures.Load())
	}
}

func TestShardPullDoesNotCacheUnreportedFailure(t *testing.T) {
	data := []byte("abcdefgh")
	var calls atomic.Int64
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "offline", http.StatusServiceUnavailable)
	}))
	defer source.Close()
	f := newShardNodeFixture(t, data)
	f.rejectFailures.Store(true)
	f.updatePlan(func() {
		f.plan.Object.Replicas = []uint64{1, 2}
		f.plan.Sources = []types.NodeInfo{{ID: 2, Addr: strings.TrimPrefix(source.URL, "http://")}}
		f.plan.WriteShards.Legs[1].FromNodeID = 2
	})
	if code, _ := f.put(t, 0, 4, 8, data[:4], 2); code != http.StatusPartialContent {
		t.Fatalf("client partial status=%d", code)
	}
	deadline := time.Now().Add(5 * time.Second)
	for (f.failures.Load() == 0 || !f.node.ShardPullIdleForTest(f.objectID)) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if f.failures.Load() != 3 || calls.Load() != 3 {
		t.Fatalf("initial bounded attempts did not finish: reports=%d calls=%d", f.failures.Load(), calls.Load())
	}
	f.node.pullAssignedShards(t.Context(), f.objectID, false)
	if f.failures.Load() != 6 || calls.Load() != 6 {
		t.Fatalf("unreported failure blocked a new bounded attempt: reports=%d calls=%d", f.failures.Load(), calls.Load())
	}
}

func TestShardPullSkipsPersistedRanges(t *testing.T) {
	data := []byte("abcdefgh")
	var calls atomic.Int64
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if got := r.Header.Get("Range"); got != "bytes=4-7" {
			t.Errorf("persisted range was fetched again: %s", got)
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 4-7/%d", len(data)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(data[4:])
	}))
	defer source.Close()
	f := newShardNodeFixture(t, data)
	f.updatePlan(func() {
		f.plan.Object.Replicas = []uint64{1, 2}
		f.plan.Sources = []types.NodeInfo{{ID: 2, Addr: strings.TrimPrefix(source.URL, "http://")}}
		for i := range f.plan.WriteShards.Legs {
			f.plan.WriteShards.Legs[i].FromNodeID = 2
		}
	})
	stage, err := f.node.openShardStage(f.objectID, 2, f.plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.add(f.plan.WriteShards.Legs[0], bytes.NewReader(data[:4])); err != nil {
		t.Fatal(err)
	}
	f.node.pullAssignedShards(t.Context(), f.objectID, false)
	if calls.Load() != 1 || !f.objectExists() || f.done.Load() != 1 {
		t.Fatalf("pull did not resume from persisted coverage: calls=%d object=%t done=%d", calls.Load(), f.objectExists(), f.done.Load())
	}
}

func TestShardPullNewEpochCancelsOldSource(t *testing.T) {
	data := []byte("abcdefgh")
	started := make(chan int, 4)
	canceled := make(chan int, 4)
	var calls atomic.Int64
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := int(calls.Add(1))
		started <- id
		<-r.Context().Done()
		canceled <- id
	}))
	defer source.Close()
	f := newShardNodeFixture(t, data)
	f.updatePlan(func() {
		f.plan.Object.Replicas = []uint64{1, 2}
		f.plan.Sources = []types.NodeInfo{{ID: 2, Addr: strings.TrimPrefix(source.URL, "http://")}}
		f.plan.WriteShards.Legs[1].FromNodeID = 2
	})
	if code, _ := f.put(t, 0, 4, 8, data[:4], 2); code != http.StatusPartialContent {
		t.Fatalf("initial partial status=%d", code)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("old source did not start")
	}
	f.updatePlan(func() { f.plan.Object.WriteEpoch = 3 })
	if code, _ := f.put(t, 0, 4, 8, data[:4], 3); code != http.StatusPartialContent {
		t.Fatalf("new epoch partial status=%d", code)
	}
	select {
	case id := <-canceled:
		if id != 1 {
			t.Fatalf("canceled request=%d want=1", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("old source was not canceled by the new epoch")
	}
	if f.objectExists() {
		t.Fatal("blocked sources published an object")
	}
}

func TestShardPullRunsDifferentPairsConcurrently(t *testing.T) {
	data := []byte("abcdefgh")
	started := make(chan uint64, 2)
	release := make(chan struct{})
	newSource := func(id uint64, offset int64, part []byte) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			started <- id
			<-release
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, offset+int64(len(part))-1, len(data)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(part)
		}))
	}
	source2 := newSource(2, 0, data[:4])
	defer source2.Close()
	source3 := newSource(3, 4, data[4:])
	defer source3.Close()
	f := newShardNodeFixture(t, data)
	f.updatePlan(func() {
		f.plan.Object.Replicas = []uint64{1, 2, 3}
		f.plan.Sources = []types.NodeInfo{{ID: 2, Addr: strings.TrimPrefix(source2.URL, "http://")}, {ID: 3, Addr: strings.TrimPrefix(source3.URL, "http://")}}
		f.plan.WriteShards.Legs[0].FromNodeID = 2
		f.plan.WriteShards.Legs[1].FromNodeID = 3
	})
	req, err := http.NewRequest(http.MethodPut, fmt.Sprintf("%s/objects/%d", f.server.URL, f.objectID), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(types.WriteEpochHeader, "2")
	req.Header.Set(types.WriteShardPullHeader, "true")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("pull notification status=%d", resp.StatusCode)
	}
	seen := map[uint64]bool{}
	for len(seen) < 2 {
		select {
		case id := <-started:
			seen[id] = true
		case <-time.After(2 * time.Second):
			close(release)
			t.Fatalf("pairs started serially: %v", seen)
		}
	}
	close(release)
	deadline := time.Now().Add(3 * time.Second)
	for !f.objectExists() || f.done.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("parallel sources did not complete the object")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestShardPullNotificationStartsRemoteOnlyPlan(t *testing.T) {
	data := []byte("abcdefgh")
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var start, end int64
		if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil {
			http.Error(w, "invalid range", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(data[start : end+1])
	}))
	defer source.Close()
	f := newShardNodeFixture(t, data)
	f.updatePlan(func() {
		f.plan.Object.Replicas = []uint64{1, 2}
		f.plan.Sources = []types.NodeInfo{{ID: 2, Addr: strings.TrimPrefix(source.URL, "http://")}}
		for i := range f.plan.WriteShards.Legs {
			f.plan.WriteShards.Legs[i].FromNodeID = 2
		}
	})
	req, err := http.NewRequest(http.MethodPut, fmt.Sprintf("%s/objects/%d", f.server.URL, f.objectID), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(types.WriteEpochHeader, "2")
	req.Header.Set(types.WriteShardPullHeader, "true")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("pull notification status=%d", resp.StatusCode)
	}
	deadline := time.Now().Add(3 * time.Second)
	for !f.objectExists() || f.done.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("remote-only plan did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestShardRetirementRemovesStagingAndRejectsLateWrite(t *testing.T) {
	f := newShardNodeFixture(t, []byte("abcdefgh"))
	if code, _ := f.put(t, 0, 4, 8, []byte("abcd"), 2); code != http.StatusPartialContent {
		t.Fatalf("initial partial status=%d", code)
	}
	retirement := retireTestReq(f.objectID, retireTestAtt1, 8)
	retirement.NodeID = 1
	raw, err := json.Marshal(retirement)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/retire/%d", f.server.URL, f.objectID), bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(access.PlanHeader, retirement.FenceID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	retireBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || f.node.inflightForTest() != 0 {
		t.Fatalf("retirement status=%d inflight=%d body=%s", resp.StatusCode, f.node.inflightForTest(), retireBody)
	}
	if _, err := os.Stat(f.node.shardStageDir(f.objectID, 2)); !os.IsNotExist(err) {
		t.Fatalf("retired staging survived: %v", err)
	}
	if code, _ := f.put(t, 4, 4, 8, []byte("efgh"), 2); code != http.StatusConflict {
		t.Fatalf("late shard write status=%d", code)
	}
}

func TestShardPutRejectsWrongTotal(t *testing.T) {
	f := newShardNodeFixture(t, []byte("abcdefgh"))
	if code, _ := f.put(t, 0, 4, 16, []byte("abcd"), 2); code != http.StatusBadRequest {
		t.Fatalf("wrong total status=%d", code)
	}
	if f.objectExists() {
		t.Fatal("wrong total was published")
	}
}
