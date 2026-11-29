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
	"sync/atomic"
	"testing"
	"time"

	"atoll/pkg/types"
)

type shardNodeFixture struct {
	node     *Node
	server   *httptest.Server
	objectID uint64
	done     *atomic.Int64
	plan     types.ReplicationPlan
}

func newShardNodeFixture(t *testing.T, data []byte) *shardNodeFixture {
	t.Helper()
	objectID := uint64(types.StagingInodeBase<<8 + 17)
	f := &shardNodeFixture{objectID: objectID, done: &atomic.Int64{}}
	expires := time.Now().Add(time.Minute)
	f.plan = types.ReplicationPlan{Protocol: types.WriteIntegrityProtocol, Object: types.ObjectIntegrity{ObjectID: objectID, Size: int64(len(data)), ChecksumKnown: true, Checksum: types.CRC32C(data), Replicas: []uint64{1}, WriteEpoch: 2}, WriteTransfer: &types.WriteTransferPlan{UploadTargets: []uint64{1}, ExpiresAt: expires, Legs: []types.WriteTransferLeg{{ToNodeID: 1, Path: "circuit", BPS: 100}}}, WriteShards: &types.WriteShardPlan{Version: types.WriteShardRecoveryVersion, ExpiresAt: expires, EstimatedSeconds: 1, Legs: []types.WriteShardLeg{{FromNodeID: 0, ToNodeID: 1, Offset: 0, Size: 4, Path: "circuit", BPS: 100}, {FromNodeID: 0, ToNodeID: 1, Offset: 4, Size: 4, Path: "circuit", BPS: 100}}}}
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/files/replication":
			_ = json.NewEncoder(w).Encode(f.plan)
		case "/files/replicated/verified":
			f.done.Add(1)
			_, _ = io.WriteString(w, `{"marked":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(master.Close)
	n := New(t.TempDir(), master.URL, "", 1<<30)
	if err := n.ConfigureTransferBudget(types.TransferBudget{UploadBPS: 1000, DownloadBPS: 1000, MaxConcurrent: 4}); err != nil {
		t.Fatal(err)
	}
	n.SetNodeIDForTest(1)
	f.node = n
	f.server = httptest.NewServer(n.Handler())
	t.Cleanup(f.server.Close)
	return f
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
	f.plan.Object.Replicas = []uint64{1, 2}
	f.plan.Sources = []types.NodeInfo{{ID: 2, Addr: strings.TrimPrefix(source.URL, "http://")}}
	f.plan.WriteShards.Legs[1].FromNodeID = 2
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

func TestShardPutRejectsWrongTotal(t *testing.T) {
	f := newShardNodeFixture(t, []byte("abcdefgh"))
	if code, _ := f.put(t, 0, 4, 16, []byte("abcd"), 2); code != http.StatusBadRequest {
		t.Fatalf("wrong total status=%d", code)
	}
	if f.objectExists() {
		t.Fatal("wrong total was published")
	}
}
