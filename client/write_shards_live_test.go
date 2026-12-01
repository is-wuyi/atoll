package client

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"atoll/pkg/peerhttp"
	"atoll/pkg/peertransport"
	"atoll/pkg/types"
)

type shardLiveConfig struct {
	Master      string   `json:"master"`
	CA          string   `json:"ca"`
	Session     string   `json:"session"`
	Space       uint64   `json:"space"`
	Input       string   `json:"input"`
	Remote      string   `json:"remote"`
	Identity    string   `json:"identity"`
	Report      string   `json:"report"`
	Listen      []string `json:"listen"`
	UploadBPS   uint64   `json:"upload_bps"`
	DownloadBPS uint64   `json:"download_bps"`
}

type shardLiveReport struct {
	Remote            string                   `json:"remote"`
	InitialEpoch      uint64                   `json:"initial_epoch"`
	RecoveryEpoch     uint64                   `json:"recovery_epoch"`
	FinalEpoch        uint64                   `json:"final_epoch"`
	SourceNode        uint64                   `json:"source_node"`
	PendingNode       uint64                   `json:"pending_node"`
	InitialSeconds    float64                  `json:"initial_seconds"`
	RecoverySeconds   float64                  `json:"recovery_seconds"`
	CommitSeconds     float64                  `json:"commit_seconds"`
	ReadbackSeconds   float64                  `json:"readback_seconds"`
	PlaintextSHA256OK bool                     `json:"plaintext_sha256_ok"`
	LayoutUnchanged   bool                     `json:"layout_unchanged"`
	HardUntilSame     bool                     `json:"hard_until_unchanged"`
	DoubleDone        bool                     `json:"double_done"`
	LateEpochFenced   bool                     `json:"late_epoch_fenced"`
	LateEpochFence    string                   `json:"late_epoch_fence"`
	InitialLegs       []types.WriteTransferLeg `json:"initial_legs"`
	ShardLegs         []types.WriteShardLeg    `json:"shard_legs"`
	Done              []uint64                 `json:"done"`
}

func TestWriteShardRecoveryLive(t *testing.T) {
	configPath := os.Getenv("ATOLL_SHARD_LIVE_CONFIG")
	if configPath == "" {
		t.Skip("private live acceptance is not configured")
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg shardLiveConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	plain, err := os.ReadFile(cfg.Input)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(cfg.CA)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("invalid live CA")
	}
	c, err := NewSecure(cfg.Master, &tls.Config{RootCAs: pool}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetSession(cfg.Session); err != nil {
		t.Fatal(err)
	}
	if err := c.UseSpace(cfg.Space); err != nil {
		t.Fatal(err)
	}
	if err := c.SetTransferBudget(types.TransferBudget{UploadBPS: cfg.UploadBPS, DownloadBPS: cfg.DownloadBPS, MaxConcurrent: 2}); err != nil {
		t.Fatal(err)
	}
	rt, err := peertransport.New(context.Background(), peertransport.Config{IdentityPath: cfg.Identity, ListenAddresses: cfg.Listen, DirectTimeout: 10 * time.Second, RelayTimeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = c.CloseP2P()
		_ = rt.Close()
	}()
	if err := c.EnableP2P(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	if ok, err := c.WritePlanning(context.Background()); err != nil || !ok || !c.writeShardRecovery {
		t.Fatalf("shard recovery was not negotiated: ok=%t enabled=%t err=%v", ok, c.writeShardRecovery, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	upload, err := c.beginPlannedWrite(ctx, cfg.Remote, int64(len(plain)), true, newOpID())
	if err != nil {
		t.Fatal(err)
	}
	defer c.abortPlannedWrite(upload)
	aead := newAeadUpload()
	if err := aead.probe(ctx, c, upload); err != nil {
		t.Fatal(err)
	}
	dek, err := aead.chunkDEK(ctx, c, upload, 0)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealChunk(dek, upload, 0, plain)
	if err != nil {
		t.Fatal(err)
	}
	geometry := types.PlanWriteChunkRequest{WriteBinding: plannedBinding(upload), Index: 0, LogicalSize: int64(len(plain)), StoredSize: int64(len(sealed)), Encoding: types.AeadRecordEncoding, Checksum: types.CRC32C(sealed)}
	var initial types.PlanWriteChunkResponse
	if err := c.planWriteChunk(ctx, upload, &geometry, &initial); err != nil {
		t.Fatal(err)
	}
	if err := validatePlannedChunk(geometry, initial); err != nil {
		t.Fatal(err)
	}
	if len(initial.Plan.Layout.Nodes) != 2 || initial.Plan.Recovery == nil || initial.Plan.Transfer == nil {
		t.Fatalf("unexpected initial plan: %+v", initial.Plan)
	}
	sourceID := initial.Plan.Layout.Nodes[0]
	pendingID := initial.Plan.Layout.Nodes[1]
	addresses := map[uint64]string{}
	for _, node := range initial.Nodes {
		addresses[node.ID] = node.Addr
	}
	started := time.Now()
	if err := c.putRecoveryObject(peerhttp.WithPath(ctx, peerhttp.PathDirect), upload, sourceID, addresses[sourceID], initial.Plan, sealed, 0); err != nil {
		t.Fatalf("initial source was not completed: %v", err)
	}
	initialSeconds := time.Since(started).Seconds()
	observation, err := c.observeWriteTransferOnPath(ctx, upload, peerhttp.PathRelay)
	if err != nil {
		t.Fatal(err)
	}
	req := types.RecoverWriteChunkRequest{WriteBinding: plannedBinding(upload), Index: 0, ExpectedEpoch: initial.Plan.Recovery.Epoch, OpID: newOpID(), AvoidPaths: []string{string(peerhttp.PathDirect)}, Network: observation}
	var recovered types.PlanWriteChunkResponse
	if err := c.recoverWritePlan(ctx, req, &recovered); err != nil {
		t.Fatal(err)
	}
	if err := validatePlannedChunk(geometry, recovered); err != nil {
		t.Fatal(err)
	}
	if err := validateRecoveredWritePlanWithCompleted(initial.Plan, recovered.Plan, req, true, []uint64{sourceID}); err != nil {
		t.Fatal(err)
	}
	if recovered.Plan.Recovery.Shards == nil {
		t.Fatalf("master returned no shard plan: %+v", recovered.Plan)
	}
	started = time.Now()
	if err := c.uploadRecoverableChunk(ctx, upload, geometry, recovered, sealed); err != nil {
		t.Fatal(err)
	}
	recoverySeconds := time.Since(started).Seconds()
	started = time.Now()
	if _, err := c.commitPlannedWrite(ctx, upload, int64(len(plain)), 1, newOpID()); err != nil {
		t.Fatal(err)
	}
	commitSeconds := time.Since(started).Seconds()
	lateErr := c.putRecoveryObject(peerhttp.WithPath(ctx, peerhttp.PathDirect), upload, sourceID, addresses[sourceID], initial.Plan, sealed, 0)
	var lateHTTP *HTTPError
	lateEpochFence := ""
	if errors.As(lateErr, &lateHTTP) && lateHTTP.StatusCode == http.StatusConflict {
		lateEpochFence = "node_http_409"
	} else if lateErr != nil && strings.Contains(lateErr.Error(), "申请节点票据: http 403: access denied") {
		lateEpochFence = "ticket_http_403"
	}
	output := filepath.Join(filepath.Dir(cfg.Report), "readback.bin")
	started = time.Now()
	if err := c.Get(cfg.Remote, output); err != nil {
		t.Fatal(err)
	}
	readbackSeconds := time.Since(started).Seconds()
	readback, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = c.Lookup(cfg.Remote)
	if err != nil {
		t.Fatal(err)
	}
	query := url.Values{}
	query.Set("upload_id", fmt.Sprint(upload.ID))
	query.Set("plan_id", upload.PlanID)
	query.Set("revision", fmt.Sprint(upload.Revision))
	var committed types.WriteStatus
	if err := c.writeJSON(ctx, http.MethodGet, "/writes/status?"+query.Encode(), nil, &committed); err != nil {
		t.Fatal(err)
	}
	if len(committed.Chunks) != 1 || !committed.Chunks[0].Ready || committed.Chunks[0].Epoch < recovered.Plan.Recovery.Epoch {
		t.Fatalf("final write is not confirmed: %+v", committed)
	}
	status := committed.Chunks[0]
	report := shardLiveReport{Remote: cfg.Remote, InitialEpoch: initial.Plan.Layout.Epoch, RecoveryEpoch: recovered.Plan.Layout.Epoch, FinalEpoch: status.Epoch, SourceNode: sourceID, PendingNode: pendingID, InitialSeconds: initialSeconds, RecoverySeconds: recoverySeconds, CommitSeconds: commitSeconds, ReadbackSeconds: readbackSeconds, PlaintextSHA256OK: sha256.Sum256(plain) == sha256.Sum256(readback), LayoutUnchanged: types.SameUint64Set(initial.Plan.Layout.Nodes, recovered.Plan.Layout.Nodes) && types.SameUint64Set(initial.Plan.Confirmations, recovered.Plan.Confirmations), HardUntilSame: initial.Plan.Recovery.HardUntil.Equal(recovered.Plan.Recovery.HardUntil), DoubleDone: types.ContainsUint64(status.Done, sourceID) && types.ContainsUint64(status.Done, pendingID), LateEpochFenced: lateEpochFence != "", LateEpochFence: lateEpochFence, InitialLegs: initial.Plan.Transfer.Legs, ShardLegs: recovered.Plan.Recovery.Shards.Legs, Done: status.Done}
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Report, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if !report.PlaintextSHA256OK || !report.LayoutUnchanged || !report.HardUntilSame || !report.DoubleDone || !report.LateEpochFenced {
		t.Fatalf("live acceptance failed: %s", encoded)
	}
	fmt.Printf("live shard recovery complete initial=%.3fs recovery=%.3fs readback=%.3fs\n", initialSeconds, recoverySeconds, readbackSeconds)
}
