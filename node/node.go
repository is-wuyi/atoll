// Package node 实现存储节点：接收客户端直连的对象读写，并向 master 注册与心跳。
package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"atoll/pkg/access"
	"atoll/pkg/auth"
	"atoll/pkg/transferbudget"
	"atoll/pkg/types"
)

// Node 是一个存储节点实例。
type Node struct {
	dataDir               string // 对象文件根目录
	used                  atomic.Int64
	masterURL             string
	advertise             string // 注册到 master 的直连地址 host:port
	nodeID                atomic.Int64
	totalBytes            int64
	heartbeatInterval     time.Duration
	writeProgressInterval time.Duration
	httpClient            *http.Client  // 与 master 交互（小请求，60s 全程超时）
	bulkClient            *http.Client  // 对等节点大对象传输（push/pull，不设全程超时）
	pulling               sync.Map      // object ID -> pullKey
	token                 auth.Token    // 集群认证；空 = 兼容模式
	sec                   *nodeSecurity // 独立身份+在线票据模式；nil = legacy 行为
	p2pMu                 sync.Mutex
	p2p                   *nodeP2P
	uploadBudget          *transferbudget.Limiter
	downloadBudget        *transferbudget.Limiter
	observationMu         sync.Mutex
	observedPeers         map[uint64]time.Time
	observationBusy       atomic.Bool
	// payloadObsSlots bounds best-effort /replicate payload observations.
	// Filled non-blocking by pushWithPlan; full queue drops rather than
	// delaying save confirmation.
	payloadObsSlots chan struct{}

	capMu              sync.Mutex // 容量闸：保护 inflight 与「used 结算 + 预留归还」的原子性
	usageOnce          sync.Once
	usageEpoch         string
	usageSeq           uint64
	inflight           int64 // 在飞临时写已预留的字节（rename 前的 temp 占用）
	objectLocks        [objectLockStripes]sync.Mutex
	activeObjectWrites sync.Map // object ID -> count, guarded by its object lock
	shardStages        sync.Map // (object ID, epoch) -> *shardStage; bytes live on private disk
	shardPullFailures  sync.Map // object ID -> terminally failed epoch, until a newer plan or cleanup
	shardProgressLocks [objectLockStripes]sync.Mutex

	// Register 启动的后台循环生命周期：heartbeatLoop / 设备会话 renewLoop /
	// 401 kickRenewFor 都挂在这条 ctx 上，CloseP2P 取消并 join。legacy 部署从不
	// 调 CloseP2P，ctx 永不取消，行为与旧版完全一致。
	lifeMu     sync.Mutex
	lifeCtx    context.Context
	lifeCancel context.CancelFunc
	lifeWG     sync.WaitGroup
	lifeOn     bool // Register 已启动生命周期
	lifeClosed bool // CloseP2P 已开始：拒绝新循环与新 Register

	// legacyUncommittedWait 覆盖 legacy 直写「未提交」的有界等待预算（0 = 默认
	// 30s）。仅测试注入短值加速，生产恒为 0。
	legacyUncommittedWait time.Duration
}

// errNodeClosed 表示节点生命周期已关停（CloseP2P 之后）：拒绝 Register 与一切
// 新的设备会话建立，旧节点绝不继续续期/踢新 session。
var errNodeClosed = errors.New("node is closed")

func New(dataDir, masterURL, advertise string, totalBytes int64) *Node {
	bulkTransport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
	}
	n := &Node{
		dataDir:           dataDir,
		masterURL:         strings.TrimRight(masterURL, "/"),
		advertise:         advertise,
		totalBytes:        totalBytes,
		heartbeatInterval: 5 * time.Second,
		payloadObsSlots:   make(chan struct{}, 8),
		// 大对象传输不能设全程超时：http.Client 的 Timeout 覆盖读 body，
		// 3GB 文件按内网实际带宽可能要数分钟，60s 超时会让每次 pull/push
		// 都在半途被掐死（曾导致 inode 114 副本自 8/21 起从未同步成功）。
		// 改为只在连接/握手/响应头阶段限时，body 传输不限时。
		bulkClient: &http.Client{Transport: &auth.Transport{Fallback: bulkTransport}},
	}
	n.httpClient = &http.Client{
		Timeout:   60 * time.Second,
		Transport: &auth.Transport{Token: n.token},
	}
	n.bulkClient.Transport.(*auth.Transport).Token = n.token
	return n
}

// SetToken 设置集群认证 token：出站请求注入。空 token = 兼容模式。
// 必须在 Handler()/Register() 之前调用。
func (n *Node) SetToken(t auth.Token) {
	n.token = t
	if tr, ok := n.httpClient.Transport.(*auth.Transport); ok {
		tr.Token = t
	}
	if tr, ok := n.bulkClient.Transport.(*auth.Transport); ok {
		tr.Token = t
	}
}

// SetTLS 给出站请求（master 交互 + 对等节点传输）装上 TLS 客户端配置。
// 必须在 Register() 之前调用。cfg 为空则不启用（普通 HTTP）。
// security 模式下两端共享同一原始传输，这里解包各授权包装层设置一次即可。
func (n *Node) SetTLS(cfg *tls.Config) {
	if cfg == nil {
		return
	}
	setTLSOnTransport(n.httpClient.Transport, cfg)
	setTLSOnTransport(n.bulkClient.Transport, cfg)
}

func setTLSOnTransport(rt http.RoundTripper, cfg *tls.Config) {
	switch t := rt.(type) {
	case *auth.Transport:
		base, ok := t.Fallback.(*http.Transport)
		if !ok {
			base = http.DefaultTransport.(*http.Transport).Clone()
			t.Fallback = base
		}
		base.TLSClientConfig = cfg
	case *deviceTransport: // security 模式：master 控制面（与 peer 共享底层）
		if base, ok := t.base.(*http.Transport); ok {
			base.TLSClientConfig = cfg
		}
	case *access.Transport: // security 模式：peer 数据面（同一底层）
		if base, ok := t.Base.(*http.Transport); ok {
			base.TLSClientConfig = cfg
		}
	}
}

// scheme 返回直连对等节点/源节点用的 URL scheme，从 masterURL 推导。
// security 模式直接复用 EnableSecurity 经 url.Parse 归一的 masterScheme（大小写
// 已归一），与 authorizePeer 的 safePeerURL scheme 复核两端判定必须一致；legacy
// 模式保持原前缀推导行为不变。
func (n *Node) scheme() string {
	if n.sec != nil {
		return n.sec.masterScheme
	}
	if strings.HasPrefix(n.masterURL, "https://") {
		return "https"
	}
	return "http"
}

// ---- 对象存储 HTTP API ----

// Handler 返回对象存储路由（整体经 auth 包装，healthz 豁免）。
// 对象以 inode ID 命名，直接落盘。
func (n *Node) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("PUT /objects/{id}", n.handlePut)
	mux.HandleFunc("GET /objects/{id}", n.handleGet)
	mux.HandleFunc("DELETE /objects/{id}", n.handleDelete)
	mux.HandleFunc("POST /retire/{id}", n.handleRetirement)
	mux.HandleFunc("PUT /replicate/{id}", n.handleReplicate)
	mux.HandleFunc("POST /verify/{id}", n.handleVerifyObject)
	mux.HandleFunc("POST /pull", n.handlePull)
	mux.HandleFunc("GET /admin/objects", n.handleAdminObjects)
	mux.HandleFunc("POST /transfer-probe", n.handleTransferProbe)
	// 元数据备份 blob（master HA 灾备后端）：独立目录、字符串 key，与 objects/ 物理隔离。
	mux.HandleFunc("PUT /meta-backup/{key}", n.handleMetaPut)
	mux.HandleFunc("GET /meta-backup/{key}", n.handleMetaGet)
	mux.HandleFunc("DELETE /meta-backup/{key}", n.handleMetaDelete)
	mux.HandleFunc("GET /meta-backup", n.handleMetaList)
	// security 模式：默认全拒 + 在线 check 裁决（/healthz 豁免）。
	// 无 security 但 dataDir 带安全标记（重启忘带 --secure / 标记不可读）：
	// fail-closed，绝不静默退回 legacy 暴露既有数据；无标记 → 原 legacy 行为。
	if n.sec != nil {
		return n.sec.wrapHandler(mux)
	}
	if securityMarkerPresent(n.dataDir) {
		return securityRequiredHandler(mux)
	}
	return auth.Wrap(mux, n.token)
}

// handlePut 写入对象：先写临时文件再原子改名，避免读到半份数据。
func (n *Node) handlePut(w http.ResponseWriter, r *http.Request) {
	id, ok := parseObjectID(w, r)
	if !ok {
		return
	}
	if r.Header.Get("Content-Range") != "" {
		n.handleShardPut(w, r, id)
		return
	}
	if r.Header.Get(types.WriteShardPullHeader) != "" {
		n.handleShardPull(w, r, id)
		return
	}
	checksum, err := checksumHeader(r)
	if err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeEpoch, resume, epochErr := requestWriteEpoch(r)
	if epochErr != nil {
		httpError(w, http.StatusBadRequest, epochErr.Error())
		return
	}
	writeAttempt, epochErr := access.WriteAttemptID(r)
	if epochErr != nil || writeAttempt != "" && (writeEpoch == 0 || resume) {
		httpError(w, http.StatusBadRequest, "invalid write attempt id")
		return
	}
	// 世代与 resume 只对计划写入对象有意义。落到 legacy 路径时必须显式拒绝，
	// 否则零长度 resume 会被当成一次空对象写入。
	if resume || writeEpoch != 0 {
		if !(n.nodeID.Load() > 0 && id >= types.StagingInodeBase<<8) {
			httpError(w, http.StatusConflict, "write epoch is not applicable to this object")
			return
		}
	}
	expectedSize := int64(-1)
	var flowBPS uint64
	ctx := r.Context()
	if n.nodeID.Load() > 0 && id >= types.StagingInodeBase<<8 {
		plan, err := n.replicationPlan(r.Context(), id)
		if err != nil {
			httpError(w, http.StatusConflict, err.Error())
			return
		}
		// 世代闸：请求必须携带 descriptor 当前世代。replan 前取到的 descriptor
		// 与 replan 后的请求在此处被拒，in-flight 请求不会以旧布局发布。
		if err := admitWriteEpoch(plan.Object, writeEpoch); err != nil {
			httpError(w, http.StatusConflict, err.Error())
			return
		}
		if plan.WriteTransfer != nil {
			leg, err := n.writeTransferLeg(plan.WriteTransfer, 0, uint64(n.nodeID.Load()))
			if err != nil {
				httpError(w, http.StatusConflict, err.Error())
				return
			}
			flowBPS = leg.BPS
			var cancel context.CancelFunc
			ctx, cancel, err = receiveDeadline(w, r, plan.WriteTransfer.ExpiresAt)
			if err != nil {
				httpError(w, http.StatusServiceUnavailable, "transfer read deadline unavailable")
				return
			}
			defer cancel()
		}
		if resume {
			n.handleResumeObject(w, r, id, plan, writeEpoch)
			return
		}
		expectedSize = plan.Object.Size
		if plan.Object.ChecksumKnown {
			checksum = &plan.Object.Checksum
		}
		// 捕获本次请求被授权的世代：回执必须用它，不能用之后重新取到的
		// descriptor，否则旧世代请求会被“升级”成新世代而绕过世代闸。
		captured := plan.Object
		captured.WriteEpoch = writeEpoch
		body, release, err := n.receiveWithBudget(ctx, r.Body, flowBPS)
		if err != nil {
			httpError(w, http.StatusServiceUnavailable, "transfer download budget unavailable")
			return
		}
		defer release()
		// payload 进度只在实际读到字节时前进；无世代的 legacy 写入不上报。
		progress, err := n.beginWriteProgress(ctx, plan, writeAttempt)
		if err != nil {
			httpError(w, http.StatusConflict, "write progress attempt could not be registered")
			return
		}
		defer progress.Finish()
		if progress != nil {
			body = &progressCountingReader{src: body, counter: progress}
		}
		size, _, err := n.storeVerifiedObjectFenced(id, body, checksum, expectedSize, n.writeEpochFence(id, writeEpoch))
		if err != nil {
			log.Printf("put object %d: %v", id, err)
			// 容量硬闸拒绝 ≠ 内部错误：507 让调用方能区分「节点满」与「节点坏」。
			if errors.Is(err, errCapacityExceeded) {
				httpError(w, http.StatusInsufficientStorage, err.Error())
				return
			}
			if errors.Is(err, errObjectRetired) {
				httpError(w, http.StatusConflict, err.Error())
				return
			}
			if errors.Is(err, errWriteEpochSuperseded) {
				httpError(w, http.StatusConflict, err.Error())
				return
			}
			httpError(w, http.StatusInternalServerError, "write object failed")
			return
		}
		// 回执同步发送且与客户端断连解耦：字节已落盘且通过校验，客户端断开
		// 不应导致回执丢失；但回执被拒必须显式失败，不能当成成功。
		if writeEpoch > 0 {
			receiptCtx, cancelReceipt := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancelReceipt()
			if err := n.reportStored(receiptCtx, captured); err != nil {
				log.Printf("put object %d receipt: %v", id, err)
				if errors.Is(err, errReceiptRejected) || errors.Is(err, errWriteEpochSuperseded) {
					httpError(w, http.StatusConflict, err.Error())
					return
				}
				httpError(w, http.StatusServiceUnavailable, "write receipt failed")
				return
			}
		}
		writeJSON(w, http.StatusCreated, map[string]int64{"size": size})
		// 客户端直写视为"我是主副本"：成功后异步推送到其余副本节点。
		if n.nodeID.Load() != 0 {
			go n.replicateToPeers(id)
		}
		return
	}
	body, release, err := n.receiveWithBudget(ctx, r.Body, flowBPS)
	if err != nil {
		httpError(w, http.StatusServiceUnavailable, "transfer download budget unavailable")
		return
	}
	defer release()
	size, _, err := n.storeVerifiedObject(id, body, checksum, expectedSize)
	if err != nil {
		log.Printf("put object %d: %v", id, err)
		// 容量硬闸拒绝 ≠ 内部错误：507 让调用方能区分「节点满」与「节点坏」。
		if errors.Is(err, errCapacityExceeded) {
			httpError(w, http.StatusInsufficientStorage, err.Error())
			return
		}
		if errors.Is(err, errObjectRetired) {
			httpError(w, http.StatusConflict, err.Error())
			return
		}
		httpError(w, http.StatusInternalServerError, "write object failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]int64{"size": size})
	// 客户端直写视为"我是主副本"：成功后异步推送到其余副本节点。
	if n.nodeID.Load() != 0 {
		go n.replicateToPeers(id)
	}
}

// errUncommittedBudgetExhausted 表示 precommit 等待预算耗尽（终局返回，不消耗
// 也不受网络/内容/授权类错误原 3 次预算约束）。
var errUncommittedBudgetExhausted = errors.New("legacy replication wait budget exhausted")

// legacyUncommittedWaitDefault 是 legacy「未提交」sentinel 的元数据等待预算：
// legacy 直写先 PUT 后 commit，主副本取复制计划可能先于 commit 到达。仅该
// sentinel 状态等待；等待不消耗网络/内容/授权类错误的原 3 次预算，也不给
// payload 推送套总超时（大块/WAN 不受影响）。预算自首次观察到 sentinel 起算、
// 硬生效：其后取计划请求按剩余预算收窄 ctx，截止后不再发起新请求；拿到合法
// committed plan 即终止等待阶段，其后普通错误只受原 3 次预算约束。
const legacyUncommittedWaitDefault = 30 * time.Second

// legacyUncommittedBackoffCap 是等待 commit 的退避上限：及时复查、预算到期即退出。
const legacyUncommittedBackoffCap = 2 * time.Second

// legacyUncommittedWaitBudget 返回未提交等待预算（0 = 默认）。
func (n *Node) legacyUncommittedWaitBudget() time.Duration {
	if n.legacyUncommittedWait > 0 {
		return n.legacyUncommittedWait
	}
	return legacyUncommittedWaitDefault
}

// replicateToPeers 把指定对象推送到 master 分配的其余副本节点（带重试）。
// 目标列表实时从 master 获取，已完成的节点会被 master 过滤掉，因此重试天然幂等。
// 回执使用本次取到的 descriptor 的世代：世代推进后旧回执会被 master 拒，
// 此时不再重试（该世代已被取代），而不是把旧世代“升级”成新世代。
func (n *Node) replicateToPeers(objectID uint64) {
	var uncommittedDeadline time.Time // 首次 sentinel 时设定；committed plan 后清零
	waitLogged := false
	attempts := 0 // 网络/内容/授权类错误的原 3 次预算；pre-commit 等待不计入
	for {
		plan, err := n.committedPlanOrWait(objectID, &uncommittedDeadline, &waitLogged)
		if errors.Is(err, errUncommittedBudgetExhausted) {
			return
		}
		if err == nil {
			var f *os.File
			f, err = n.verifiedSource(context.Background(), plan.Object)
			if err == nil {
				f.Close()
				err = n.reportStored(context.Background(), plan.Object)
			}
			if err == nil {
				for _, peer := range plan.Targets {
					if pushErr := n.pushWithPlan(context.Background(), peer.Addr, plan); pushErr != nil {
						log.Printf("replicate %d to %s: %v", objectID, peer.Addr, pushErr)
						err = pushErr
					}
				}
			}
		}
		if err == nil {
			return
		}
		if errors.Is(err, errReceiptRejected) || errors.Is(err, errWriteEpochSuperseded) {
			// 世代已被取代：重试只会重复被拒。
			log.Printf("replicate %d superseded: %v", objectID, err)
			return
		}
		attempts++
		log.Printf("replicate %d attempt %d: %v", objectID, attempts, err)
		if attempts >= 3 {
			return
		}
		time.Sleep(time.Duration(attempts) * time.Second)
	}
}

// committedPlanOrWait 取一份可推送的复制计划。legacy 未提交 sentinel 在预算内
// 等待 commit：预算自首次 sentinel 起算，其后取计划请求按 remaining 收窄 ctx、
// 截止后不再发起新请求；拿到合法 committed plan 即清零截止并返回（等待阶段
// 终止，后续普通错误只受调用方的 3 次预算约束）。其余错误原样上交。
func (n *Node) committedPlanOrWait(objectID uint64, deadline *time.Time, waitLogged *bool) (types.ReplicationPlan, error) {
	for {
		remaining := time.Until(*deadline)
		if !deadline.IsZero() && remaining <= 0 {
			log.Printf("replicate %d: legacy content still uncommitted after %s budget", objectID, n.legacyUncommittedWaitBudget())
			return types.ReplicationPlan{}, errUncommittedBudgetExhausted
		}
		planCtx := context.Background()
		var planCancel context.CancelFunc
		if !deadline.IsZero() {
			planCtx, planCancel = context.WithTimeout(context.Background(), remaining)
		}
		plan, err := n.replicationPlan(planCtx, objectID)
		if planCancel != nil {
			planCancel()
		}
		if errors.Is(err, errLegacyContentUncommitted) {
			if deadline.IsZero() {
				*deadline = time.Now().Add(n.legacyUncommittedWaitBudget())
			}
			remaining = time.Until(*deadline)
			if remaining <= 0 {
				return types.ReplicationPlan{}, errUncommittedBudgetExhausted
			}
			if !*waitLogged {
				*waitLogged = true
				log.Printf("replicate %d: legacy content not committed yet; waiting up to %s for client commit", objectID, n.legacyUncommittedWaitBudget())
			}
			time.Sleep(min(legacyUncommittedBackoffCap, remaining))
			continue
		}
		if !deadline.IsZero() && errors.Is(err, context.DeadlineExceeded) {
			// 收窄的元数据请求随预算到期：预算耗尽，不再重试。
			return types.ReplicationPlan{}, errUncommittedBudgetExhausted
		}
		if err == nil {
			*deadline = time.Time{} // committed plan 到手：终止 precommit 等待阶段
		}
		return plan, err
	}
}

func (n *Node) pushObject(peerAddr string, objectID uint64) error {
	plan, err := n.replicationPlan(context.Background(), objectID)
	if err != nil {
		return err
	}
	return n.pushWithPlan(context.Background(), peerAddr, plan)
}

func (n *Node) handleReplicate(w http.ResponseWriter, r *http.Request) {
	id, ok := parseObjectID(w, r)
	if !ok {
		return
	}
	writeEpoch, resume, epochErr := requestWriteEpoch(r)
	if epochErr != nil || resume {
		httpError(w, http.StatusBadRequest, "invalid replication write intent")
		return
	}
	writeAttempt, epochErr := access.WriteAttemptID(r)
	if epochErr != nil || writeAttempt != "" && writeEpoch == 0 {
		httpError(w, http.StatusBadRequest, "invalid write attempt id")
		return
	}
	plan, err := n.replicationPlan(r.Context(), id)
	if err != nil {
		httpError(w, http.StatusConflict, err.Error())
		return
	}
	// 世代闸：旧 relay 复制腿在 replan 之后必须被拒，不能按当前布局改派后
	// 继续写同一对象。
	if err := admitWriteEpoch(plan.Object, writeEpoch); err != nil {
		httpError(w, http.StatusConflict, err.Error())
		return
	}
	var flowBPS uint64
	ctx := r.Context()
	if plan.WriteTransfer != nil {
		leg, err := n.incomingWriteLeg(plan.WriteTransfer, uint64(n.nodeID.Load()))
		if err != nil {
			httpError(w, http.StatusConflict, err.Error())
			return
		}
		flowBPS = leg.BPS
		var cancel context.CancelFunc
		ctx, cancel, err = receiveDeadline(w, r, plan.WriteTransfer.ExpiresAt)
		if err != nil {
			httpError(w, http.StatusServiceUnavailable, "transfer read deadline unavailable")
			return
		}
		defer cancel()
	}
	body, release, err := n.receiveWithBudget(ctx, r.Body, flowBPS)
	if err != nil {
		httpError(w, http.StatusServiceUnavailable, "transfer download budget unavailable")
		return
	}
	defer release()
	progress, err := n.beginWriteProgress(ctx, plan, writeAttempt)
	if err != nil {
		httpError(w, http.StatusConflict, "write progress attempt could not be registered")
		return
	}
	defer progress.Finish()
	if progress != nil {
		body = &progressCountingReader{src: body, counter: progress}
	}
	var crc *uint32
	if plan.Object.ChecksumKnown {
		crc = &plan.Object.Checksum
	}
	size, _, err := n.storeVerifiedObjectFenced(id, body, crc, plan.Object.Size, n.writeEpochFence(id, writeEpoch))
	if err != nil {
		log.Printf("replicate object %d: %v", id, err)
		if errors.Is(err, errObjectRetired) {
			httpError(w, http.StatusConflict, err.Error())
			return
		}
		if errors.Is(err, errWriteEpochSuperseded) {
			httpError(w, http.StatusConflict, err.Error())
			return
		}
		httpError(w, http.StatusUnprocessableEntity, "object does not match metadata or could not be stored")
		return
	}
	// 回执使用本次请求被授权的世代。
	captured := plan.Object
	captured.WriteEpoch = writeEpoch
	if err := n.reportStored(ctx, captured); err != nil {
		if errors.Is(err, errReceiptRejected) || errors.Is(err, errWriteEpochSuperseded) {
			httpError(w, http.StatusConflict, err.Error())
			return
		}
		httpError(w, http.StatusServiceUnavailable, "write receipt failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]int64{"size": size})
}

func (n *Node) handlePull(w http.ResponseWriter, r *http.Request) {
	var req struct {
		InodeID    uint64                 `json:"inode_id"`
		SourceAddr string                 `json:"source_addr"`
		Checksum   uint32                 `json:"checksum"`
		PlanID     string                 `json:"plan_id"`
		Attempt    uint32                 `json:"attempt"`
		Object     *types.ObjectIntegrity `json:"object,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.InodeID == 0 || req.SourceAddr == "" {
		httpError(w, http.StatusBadRequest, "inode_id and source_addr are required")
		return
	}
	// 同一物理对象并发去重；plan_id 仅增保护计划授权下从计划源拉取。
	// 去重身份是 (对象, 计划, 尝试)：完全相同 = 幂等重复派工，返回 202；
	// 计划/尝试不同（旧租约的飞行、另一计划的拉取）必须显式 409，master 的
	// executeTarget 会把它当派工失败记录，而不是误以为新传输已启动。
	key := pullKey{PlanID: req.PlanID, Attempt: req.Attempt}
	current, loaded := n.pulling.LoadOrStore(req.InodeID, key)
	if !loaded {
		go n.pullObject(req.InodeID, req.SourceAddr, req.Checksum, req.PlanID, req.Attempt, req.Object)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if current == key {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	httpError(w, http.StatusConflict, "object transfer already in flight for a different plan or attempt")
}

// planPullTimeout 计划拉取的整体上界：master 控制器对 plan claim 持久化 retryAt
// （默认 5min），node 侧同步给整个计划传输（元数据 GET + 大对象 GET + 落盘 + 回执）
// 加上界，取消/过时计划不会无限占用；body 读中断由 storeVerifiedObject 清理 temp。
// 普通 pull（无 plan_id）保持原无全程超时风格。
// 注意：ctx 无法打断 fsync/目录 fsync（OS 限制），上界只约束网络与 body 读写；
// 计划拉取还会按 descriptor 的 PlanLeaseUntil 进一步收窄（见 pullObject）。
const planPullTimeout = 5 * time.Minute

// errLeaseExpired 表示计划租约缺失或已过期（descriptor/回执校验用）。
var errLeaseExpired = errors.New("plan lease is missing or expired")

// planDeadline 计划流程的总 ctx 截止：min(基础超时, 租约截止)。
// d 为零值（descriptor 未带租约）时按过期处理，fail-closed 不回退。
func planDeadline(base time.Duration, lease time.Time) (time.Time, error) {
	if lease.IsZero() || !time.Now().Before(lease) {
		return time.Time{}, errLeaseExpired
	}
	d := time.Now().Add(base)
	if lease.Before(d) {
		return lease, nil
	}
	return d, nil
}

// pullKey 是 /pull 去重命中时在飞传输的计划/尝试身份。
type pullKey struct {
	PlanID  string
	Attempt uint32
}

func (n *Node) pullObject(objectID uint64, sourceAddr string, expectCRC uint32, planID string, attempt uint32, dispatched ...*types.ObjectIntegrity) {
	wantPlan, wantAttempt := planID, attempt
	defer n.pulling.Delete(objectID)
	started := time.Now()
	metadataCtx, metadataCancel := context.WithTimeout(context.Background(), 60*time.Second)
	plan, err := n.replicationPlan(metadataCtx, objectID, wantPlan)
	metadataCancel()
	var ctx context.Context = context.Background()
	var cancel context.CancelCauseFunc
	var pullDeadlineCancel context.CancelFunc
	report := func(bytes int64, kind, message string) {
		d := plan.Object
		if len(dispatched) > 0 && dispatched[0] != nil {
			d = *dispatched[0]
		}
		if d.PlanID == wantPlan && d.PlanAttempt == wantAttempt && d.ObjectID == objectID {
			n.reportPullFeedbackFor(d, objectID, bytes, kind, message)
		}
	}
	if err != nil {
		log.Printf("pull %d metadata: %v", objectID, err)
		report(0, "failed", err.Error())
		return
	}
	if wantAttempt != plan.Object.PlanAttempt || len(dispatched) > 0 && dispatched[0] != nil && !samePullAttempt(*dispatched[0], plan.Object) {
		log.Printf("pull %d: mismatched dispatched attempt", objectID)
		report(0, "failed", "mismatched dispatched attempt")
		return
	}
	if wantPlan != "" {
		deadline := minTime(started.Add(planPullTimeout), plan.Object.PlanLeaseUntil)
		if plan.Object.PlanAttempt > 0 {
			deadline = minTime(started.Add(feedbackPullMaxTime), plan.Object.PlanHardUntil)
		}
		ctx, pullDeadlineCancel = context.WithDeadline(ctx, deadline)
		defer pullDeadlineCancel()
	}
	ctx, cancel = context.WithCancelCause(ctx)
	defer cancel(nil)
	counter := &progressCounter{}
	stopWatch := make(chan struct{})
	var lease *pullLease
	if plan.Object.PlanAttempt > 0 {
		lease = newPullLease(plan.Object.PlanLeaseUntil, plan.Object.PlanHardUntil, feedbackPullIdleTime, counter, cancel)
		go lease.watch(ctx, stopWatch)
		defer close(stopWatch)
	}
	var sourceID uint64
	for _, src := range plan.Sources {
		if src.Addr == sourceAddr && src.ID != uint64(n.nodeID.Load()) && !types.ContainsUint64(plan.Object.Suspect, src.ID) {
			sourceID = src.ID
		}
	}
	if sourceID == 0 || (plan.Transfer != nil && plan.Transfer.SourceID != sourceID) || (expectCRC != 0 && (!plan.Object.ChecksumKnown || expectCRC != plan.Object.Checksum)) {
		log.Printf("pull %d: stale or unassigned source", objectID)
		report(0, "failed", "stale or unassigned source")
		return
	}
	if plan.Transfer != nil && n.downloadBudget == nil && (plan.Transfer.DownloadBPS != 0 || plan.Transfer.UploadBPS != 0) {
		log.Printf("pull %d: configured local download budget required", objectID)
		report(0, "failed", "configured local download budget required")
		return
	}
	var downloadRelease func()
	if n.downloadBudget != nil {
		downloadRelease, err = n.downloadBudget.Acquire(ctx)
		if err != nil {
			log.Printf("pull %d: download slot: %v", objectID, err)
			report(0, "failed", err.Error())
			return
		}
		defer downloadRelease()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s://%s/objects/%d", n.scheme(), sourceAddr, objectID), nil)
	if err != nil {
		log.Printf("pull %d: %v", objectID, err)
		report(0, "failed", err.Error())
		return
	}
	// 计划拉取把 plan 绑到出站票据上（security 模式换票时一并核验；
	// legacy 模式该头无消费者，原样携带）。
	if wantPlan != "" {
		req.Header.Set(access.PlanHeader, wantPlan)
		if plan.Object.PlanAttempt > 0 {
			req.Header.Set(access.PlanAttemptHeader, strconv.FormatUint(uint64(plan.Object.PlanAttempt), 10))
			req.Header.Set(access.PlanAttemptTokenHeader, plan.Object.PlanAttemptToken)
		}
	}
	resp, err := n.bulkClient.Do(req)
	if err != nil {
		log.Printf("pull %d: %v", objectID, err)
		report(0, "failed", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("pull %d: source status %d", objectID, resp.StatusCode)
		report(0, "failed", fmt.Sprintf("source status %d", resp.StatusCode))
		return
	}
	var crc *uint32
	if plan.Object.ChecksumKnown {
		crc = &plan.Object.Checksum
	}
	var flowBPS uint64
	if plan.Transfer != nil {
		t := plan.Transfer
		if t.TargetID != uint64(n.nodeID.Load()) || t.SourceID != sourceID || !time.Now().Before(t.ExpiresAt) {
			log.Printf("pull %d: transfer source or lease mismatch", objectID)
			report(0, "failed", "transfer source or lease mismatch")
			return
		}
		flowBPS = t.DownloadBPS
		if t.UploadBPS != 0 && (flowBPS == 0 || t.UploadBPS < flowBPS) {
			flowBPS = t.UploadBPS
		}
	}
	// 字节计数只统计实际读到的对象 payload；HTTP 头/框架不计入。周期进度报告
	// 携带测量 goodput（累计字节/累计耗时），master 用它决定是否续租。
	counter.last.Store(time.Now().UnixNano())
	if lease != nil {
		lease.signal()
	}
	var body io.Reader = &contextReader{ctx: ctx, r: resp.Body}
	if n.downloadBudget != nil {
		body = n.downloadBudget.Reader(ctx, body, flowBPS)
	}
	body = io.TeeReader(body, counter)
	stopProgress := make(chan struct{})
	progressDone := make(chan struct{})
	if plan.Object.PlanAttempt > 0 {
		go func() {
			defer close(progressDone)
			n.progressLoopFor(ctx, stopProgress, plan.Object, counter, lease)
		}()
	} else {
		close(progressDone)
	}
	_, _, serr := n.storeVerifiedObject(objectID, body, crc, plan.Object.Size)
	close(stopProgress)
	<-progressDone
	if serr != nil {
		kind := "failed"
		if errors.Is(serr, errIntegrityMismatch) {
			kind = "corrupt"
			suspectCtx, suspectCancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = n.reportIntegrityFor(suspectCtx, "/files/objects/suspect", plan.Object, sourceID)
			suspectCancel()
		} else if cause := context.Cause(ctx); cause != nil {
			serr = cause
		}
		log.Printf("pull %d: %v", objectID, serr)
		report(counter.n.Load(), kind, serr.Error())
		return
	}
	receiptCtx, receiptCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer receiptCancel()
	if plan.Object.PlanAttempt > 0 {
		fresh, err := n.replicationPlan(receiptCtx, objectID, wantPlan)
		if err != nil || !samePullAttempt(plan.Object, fresh.Object) {
			log.Printf("pull %d receipt: attempt or object changed", objectID)
			return
		}
		plan.Object = fresh.Object
	}
	if err := n.reportStored(receiptCtx, plan.Object); err != nil {
		log.Printf("pull %d receipt: %v", objectID, err)
	}
}

// progressCounter 统计流过的对象字节（原子，供进度 goroutine 无锁读取）。
type progressCounter struct {
	n    atomic.Int64
	last atomic.Int64
}

func (p *progressCounter) Write(b []byte) (int, error) {
	p.n.Add(int64(len(b)))
	if len(b) > 0 {
		p.last.Store(time.Now().UnixNano())
	}
	return len(b), nil
}

// progressReportInterval 是计划拉取的进度心跳周期：足够密以支撑续租判断，
// 足够疏以免进度请求本身成为 master 负载。测试可注入缩短。
var progressReportInterval = types.ProtectionProgressInterval

// progressLoop 周期上报进度；上报失败只记日志（进度是尽力而为的续租心跳，
// 真正的授权闸在 descriptor 与回执两处）。stop 关闭或 ctx 结束即退出。
func (n *Node) progressLoop(ctx context.Context, stop <-chan struct{}, planID string, attempt uint32, objectID uint64, counter *progressCounter) {
	n.progressLoopFor(ctx, stop, types.ObjectIntegrity{PlanID: planID, PlanAttempt: attempt, ObjectID: objectID}, counter, nil)
}

func (n *Node) progressLoopFor(ctx context.Context, stop <-chan struct{}, d types.ObjectIntegrity, counter *progressCounter, lease *pullLease) {
	started := time.Now()
	ticker := time.NewTicker(progressReportInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			bytesDone := counter.n.Load()
			elapsed := time.Since(started).Seconds()
			var goodput uint64
			if bytesDone > 0 && elapsed > 0 {
				goodput = uint64(float64(bytesDone) / elapsed)
			}
			result, err := n.sendPullProgress(ctx, types.ProtectionProgress{PlanID: d.PlanID, ObjectID: d.ObjectID, Generation: d.Generation, IntegrityEpoch: d.IntegrityEpoch, NodeID: uint64(n.nodeID.Load()), Attempt: d.PlanAttempt, AttemptToken: d.PlanAttemptToken, BytesDone: bytesDone, GoodputBPS: goodput})
			if err != nil {
				log.Printf("pull %d progress report: %v", d.ObjectID, err)
				continue
			}
			if lease != nil {
				if !result.Recorded || result.Action == "reassign" {
					lease.cancel(errLeaseExpired)
					return
				}
				if err := lease.extend(result.LeaseUntil, result.HardUntil); err != nil {
					lease.cancel(err)
					return
				}
			}
		}
	}
}

// reportPullFeedback 在一次计划拉取结束时上报失败类别与读到的字节数。仅
// feedback 计划上报（attempt>0 且计划 ID 已知）；legacy 计划保持日志-only。
// 用独立短 ctx——传输 ctx 可能已取消。best-effort：失败仅日志。
func (n *Node) reportPullFeedback(planID string, attempt uint32, objectID uint64, bytes int64, kind, message string) {
	if planID == "" || attempt == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	n.reportPullProgress(ctx, planID, attempt, objectID, bytes, 0, kind, message)
}

// reportPullProgress 发一条进度/失败反馈到 master。节点上报走自身控制通道
// （legacy 集群 token / secure 设备会话由 n.httpClient 的 transport 注入）。
func (n *Node) reportPullFeedbackFor(d types.ObjectIntegrity, objectID uint64, bytesDone int64, kind, message string) {
	if d.PlanID == "" || d.PlanAttempt == 0 || d.PlanAttemptToken == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if len(message) > 512 {
		message = message[:512]
	}
	if _, err := n.sendPullProgress(ctx, types.ProtectionProgress{PlanID: d.PlanID, ObjectID: objectID, Generation: d.Generation, IntegrityEpoch: d.IntegrityEpoch, NodeID: uint64(n.nodeID.Load()), Attempt: d.PlanAttempt, AttemptToken: d.PlanAttemptToken, BytesDone: bytesDone, FailureKind: kind, Message: message}); err != nil {
		log.Printf("pull %d failure report: %v", objectID, err)
	}
}

func (n *Node) reportPullProgress(ctx context.Context, planID string, attempt uint32, objectID uint64, bytesDone int64, goodput uint64, kind, message string) {
	_, err := n.sendPullProgress(ctx, types.ProtectionProgress{PlanID: planID, ObjectID: objectID, NodeID: uint64(n.nodeID.Load()), Attempt: attempt, BytesDone: bytesDone, GoodputBPS: goodput, FailureKind: kind, Message: message})
	if err != nil {
		log.Printf("pull %d progress report: %v", objectID, err)
	}
}

func (n *Node) sendPullProgress(ctx context.Context, report types.ProtectionProgress) (types.ProtectionProgressResult, error) {
	var result types.ProtectionProgressResult
	if report.PlanID == "" || report.Attempt == 0 {
		return result, errors.New("missing feedback attempt")
	}
	ctx, cancel := context.WithTimeout(ctx, types.ProtectionProgressTimeout)
	defer cancel()
	body, err := json.Marshal(report)
	if err != nil {
		return result, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.masterURL+"/files/protection/progress", bytes.NewReader(body))
	if err != nil {
		return result, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.httpClient.Do(req)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return result, fmt.Errorf("progress report rejected: status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result); err != nil {
		return result, err
	}
	return result, nil
}

func (n *Node) storeObject(id uint64, r io.Reader, expectCRC uint32) (int64, uint32, error) {
	var checksum *uint32
	if expectCRC != 0 {
		checksum = &expectCRC
	}
	return n.storeVerifiedObject(id, r, checksum, -1)
}

// ---- 本地容量硬闸 ----
// master 的 admission 是基于心跳/元数据/复制计划的预算；这里是数据面本地的第二道闸，
// 防普通直写与计划写并发超卖。meta-backup blob 走 metabackup.go 的独立路径、不计入
// used、也不受本闸约束（独立预算边界：并非宣称节点上一切路径都硬限）。

const objectLockStripes = 64

// objectLock 返回对象分片锁（有界条带）：同一物理对象的 store/delete 串行化，
// 避免「取旧大小 → 改名 → used 记差值」与并发 delete/store 交错产生的差值竞态。
func (n *Node) objectLock(id uint64) *sync.Mutex {
	return &n.objectLocks[id%objectLockStripes]
}

// errCapacityExceeded 表示本次写被本地容量硬闸拒绝（含非法预留值）。
// 独立类型供 HTTP 层映射 507/400，避免与网络/IO 错误混淆。
var errCapacityExceeded = errors.New("local capacity budget exceeded")

// reserveCapacity 锁内检查 used+inflight+next<=totalBytes 并预留 next 字节。
// totalBytes<=0 一律 fail-closed：无可用预算即拒写，绝不视作无限。
//
// 溢出安全：全程不做三项 int64 直接加法（大 used+大 inflight 会回绕成负数绕过
// 上限）。改用短路减法链：每个子式只会拿 total 减去已验证非负且 ≤total 的值，
// 中间结果单调收窄、始终落在 [0,total] 内，无任何回绕可能。
func (n *Node) reserveCapacity(next int64) error {
	if next < 0 {
		return fmt.Errorf("%w: negative reservation %d", errCapacityExceeded, next)
	}
	n.capMu.Lock()
	defer n.capMu.Unlock()
	// 锁内快照（非 atomic：used 只随本锁结算/增删原子路径变化，见 settleCapacity、
	// handleDelete；此处的 Load 与后续 n.inflight += next 在同一临界区，无 TOCTOU）。
	used, inflight, total := n.used.Load(), n.inflight, n.totalBytes
	// fail-closed：totalBytes 未配置（=0）或配置为负，一律拒写。
	if total <= 0 {
		return fmt.Errorf("%w: node storage capacity is not configured (total_bytes=%d)",
			errCapacityExceeded, total)
	}
	// 短路减法边界检查（不做任何三项 int64 加法，杜绝回绕绕过）：
	// 每个子式只出现 total-used / total-used-inflight 的单调收窄，且各操作数
	// 已由前面的检查保证 0<=used,inflight,next<=total，故所有中间值均在
	// [0,total] 内，无符号下溢/上溢都不可能发生。任一违例 fail-closed 拒绝。
	if used < 0 || inflight < 0 || used > total || inflight > total-used || next > total-used-inflight {
		return fmt.Errorf("%w: used %d + inflight %d + %d > total %d (or accounting invariant violated)",
			errCapacityExceeded, used, inflight, next, total)
	}
	// 通过后 used+inflight+next<=total 且各项非负，加法不回绕。
	n.inflight += next
	return nil
}

// settleCapacity 结束一次落盘：rename 成功后 committedDelta 记入 used 并全额归还预留；
// 失败时 committedDelta=0、只归还预留。锁内结算保证 used+inflight 不出现低估窗口。
func (n *Node) settleCapacity(committedDelta, reserved int64) {
	n.capMu.Lock()
	if committedDelta != 0 {
		n.used.Add(committedDelta)
	}
	n.inflight -= reserved
	n.capMu.Unlock()
}

// reservingReader 用于未知大小的写入（expectedSize==-1 的普通直写）：
// 按实际流过的字节增量预留，超预算立即让写入失败。
type reservingReader struct {
	n        *Node
	r        io.Reader
	reserved int64
}

func (rr *reservingReader) Read(p []byte) (int, error) {
	m, err := rr.r.Read(p)
	if m > 0 {
		if rerr := rr.n.reserveCapacity(int64(m)); rerr != nil {
			return 0, rerr
		}
		rr.reserved += int64(m)
	}
	return m, err
}

// reservedSoFar 返回当前已预留字节（已知大小为整笔预付；未知大小看增量累计）。
func reservedSoFar(rr *reservingReader, fixed int64) int64 {
	if rr != nil {
		return rr.reserved
	}
	return fixed
}

func (n *Node) storeVerifiedObject(id uint64, r io.Reader, expectCRC *uint32, expectSize int64) (written int64, checksum uint32, resultErr error) {
	return n.storeVerifiedObjectFenced(id, r, expectCRC, expectSize, nil)
}

// storeVerifiedObjectFenced 是 storeVerifiedObject 的带世代闸变体。fence 非 nil
// 时，在持有对象锁、原子改名之前重新校验该世代仍然有效；世代已推进（replan）
// 或本节点已被移出新布局时拒绝发布，且不留下已改名的目标文件。
func (n *Node) storeVerifiedObjectFenced(id uint64, r io.Reader, expectCRC *uint32, expectSize int64, fence publishFence) (written int64, checksum uint32, resultErr error) {
	if expectSize < -1 || expectSize == int64(^uint64(0)>>1) {
		return 0, 0, fmt.Errorf("invalid expected object size")
	}
	if err := n.beginObjectWrite(id); err != nil {
		return 0, 0, err
	}
	cleanupCertain := true
	defer func() {
		if cleanupCertain {
			n.endObjectWrite(id)
		}
	}()
	var rr *reservingReader
	reserved := int64(0)
	if expectSize >= 0 {
		if err := n.reserveCapacity(expectSize); err != nil {
			if expectCRC != nil && errors.Is(err, errCapacityExceeded) {
				matched, replayErr := n.verifyStoredReplay(id, r, expectSize, *expectCRC, fence)
				if replayErr != nil {
					return 0, 0, replayErr
				}
				if matched {
					return expectSize, *expectCRC, nil
				}
			}
			return 0, 0, err
		}
		reserved = expectSize
	} else {
		if err := n.reserveCapacity(0); err != nil {
			return 0, 0, err
		}
		rr = &reservingReader{n: n, r: r}
		r = rr
	}
	objPath := n.objectPath(id)
	if err := os.MkdirAll(filepath.Dir(objPath), 0o755); err != nil {
		n.settleCapacity(0, reservedSoFar(rr, reserved))
		return 0, 0, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(objPath), ".tmp-*")
	if err != nil {
		n.settleCapacity(0, reservedSoFar(rr, reserved))
		return 0, 0, err
	}
	settled := false
	defer func() {
		if settled {
			return
		}
		// Do not expose the budget as free before the temporary bytes are gone.
		closeErr := tmp.Close()
		if errors.Is(closeErr, os.ErrClosed) {
			closeErr = nil
		}
		removeErr := os.Remove(tmp.Name())
		if errors.Is(removeErr, os.ErrNotExist) {
			removeErr = nil
		}
		if closeErr == nil && removeErr == nil {
			removeErr = syncObjectDirectories(tmp.Name())
		}
		if closeErr != nil || removeErr != nil {
			cleanupCertain = false
			resultErr = errors.Join(resultErr, closeErr, removeErr)
			return // Uncertain cleanup stays charged until restart reconciliation.
		}
		n.settleCapacity(0, reservedSoFar(rr, reserved))
	}()
	crc := types.NewCRC32C()
	var size int64
	if expectSize >= 0 {
		size, err = io.Copy(tmp, io.TeeReader(io.LimitReader(r, expectSize), crc))
		if err == nil {
			var probe [1]byte
			_, probeErr := io.ReadFull(r, probe[:])
			if probeErr == nil {
				err = fmt.Errorf("%w: body exceeds expected size %d", errIntegrityMismatch, expectSize)
			} else if probeErr != io.EOF {
				err = probeErr
			}
		}
	} else {
		size, err = io.Copy(tmp, io.TeeReader(r, crc))
	}
	if err != nil {
		return 0, 0, err
	}
	got := crc.Sum32()
	if expectSize >= 0 && size != expectSize {
		return 0, 0, fmt.Errorf("%w: size got %d want %d", errIntegrityMismatch, size, expectSize)
	}
	if expectCRC != nil && got != *expectCRC {
		return 0, 0, fmt.Errorf("%w: checksum got %08x want %08x", errIntegrityMismatch, got, *expectCRC)
	}
	if err := tmp.Sync(); err != nil {
		return 0, 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, 0, err
	}
	lock := n.objectLock(id)
	lock.Lock()
	if err := n.checkObjectFence(id); err != nil {
		lock.Unlock()
		return 0, 0, err
	}
	// 世代闸在改名之前、持有对象锁时执行：此刻若 replan 已经推进世代（或
	// 本节点已被移出新布局），本次写入不发布，临时文件由 defer 清理。
	if fence != nil {
		if err := fence(); err != nil {
			lock.Unlock()
			return 0, 0, err
		}
	}
	var oldSize int64
	if st, err := os.Stat(objPath); err == nil {
		oldSize = st.Size()
	} else if !errors.Is(err, os.ErrNotExist) {
		lock.Unlock()
		return 0, 0, err
	}
	if err := os.Rename(tmp.Name(), objPath); err != nil {
		lock.Unlock()
		return 0, 0, err
	}
	n.settleCapacity(size-oldSize, reservedSoFar(rr, reserved))
	settled = true
	lock.Unlock()
	if err := syncObjectDirectories(objPath); err != nil {
		return 0, 0, err
	}
	return size, got, nil
}

// parseChecksumHeader 读取请求里的期望 CRC32C（缺失/非法返回 0 = 不校验）。
func parseChecksumHeader(r *http.Request) uint32 {
	v := r.Header.Get(types.ChecksumHeader)
	if v == "" {
		return 0
	}
	n, err := strconv.ParseUint(v, 16, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

// handleAdminObjects 返回本机全部对象的 ID 和大小，跳过 .tmp-* 临时文件。
func (n *Node) handleAdminObjects(w http.ResponseWriter, _ *http.Request) {
	type objInfo struct {
		ID   uint64 `json:"id"`
		Size int64  `json:"size"`
	}
	var objects []objInfo
	objectsDir := filepath.Join(n.dataDir, "objects")
	entries, err := os.ReadDir(objectsDir)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusOK, []objInfo{})
			return
		}
		httpError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, bucket := range entries {
		if !bucket.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(objectsDir, bucket.Name()))
		if err != nil {
			continue
		}
		for _, f := range files {
			if f.IsDir() || strings.HasPrefix(f.Name(), ".tmp-") {
				continue
			}
			info, err := f.Info()
			if err != nil {
				continue
			}
			id, err := strconv.ParseUint(f.Name(), 10, 64)
			if err != nil {
				continue
			}
			objects = append(objects, objInfo{ID: id, Size: info.Size()})
		}
	}
	sort.Slice(objects, func(i, j int) bool { return objects[i].ID < objects[j].ID })
	writeJSON(w, http.StatusOK, objects)
}

// handleGet 读出对象内容。支持单区间 Range 请求（206 部分内容），
// 供 FUSE 客户端按偏移读取，避免拉取整个对象。
func (n *Node) handleGet(w http.ResponseWriter, r *http.Request) {
	id, ok := parseObjectID(w, r)
	if !ok {
		return
	}
	if r.Header.Get(types.WriteShardSourceHeader) != "" {
		n.handleShardGet(w, r, id)
		return
	}
	f, err := os.Open(n.objectPath(id))
	if err != nil {
		if os.IsNotExist(err) {
			httpError(w, http.StatusNotFound, "object not found")
			return
		}
		httpError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		httpError(w, http.StatusInternalServerError, err.Error())
		return
	}
	reader, release, budgetErr := n.sendWithBudget(r.Context(), f, 0)
	if budgetErr != nil {
		httpError(w, http.StatusServiceUnavailable, "transfer upload budget unavailable")
		return
	}
	defer release()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Accept-Ranges", "bytes")

	if rng := r.Header.Get("Range"); rng != "" {
		start, end, ok := parseRange(rng, st.Size())
		if !ok {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", st.Size()))
			httpError(w, http.StatusRequestedRangeNotSatisfiable, "invalid range")
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, st.Size()))
		w.WriteHeader(http.StatusPartialContent)
		if _, err := f.Seek(start, io.SeekStart); err == nil {
			if _, err := io.CopyN(w, reader, end-start+1); err != nil {
				log.Printf("serve object %d range: %v", id, err)
			}
		}
		return
	}
	// 整对象读：显式给出 Content-Length，客户端才能预知长度、检测截断。
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	if _, err := io.Copy(w, reader); err != nil {
		log.Printf("serve object %d: %v", id, err)
	}
}

// parseRange 解析 "bytes=start-end"（end 可省略；后缀式 bytes=-N 也支持）。
// 返回闭区间 [start, end]；非法、多区间或越界返回 ok=false。
func parseRange(h string, size int64) (start, end int64, ok bool) {
	const prefix = "bytes="
	if !strings.HasPrefix(h, prefix) {
		return 0, 0, false
	}
	spec := h[len(prefix):]
	if strings.Contains(spec, ",") {
		return 0, 0, false // 多区间不支持
	}
	dash := strings.Index(spec, "-")
	if dash < 0 {
		return 0, 0, false
	}
	left, right := spec[:dash], spec[dash+1:]
	if left == "" {
		// 后缀长度：bytes=-N，取最后 N 字节（N 超过文件大小则整个文件）。
		// 用 ParseInt 而非 Sscanf：Sscanf 会接受 "10zz" 这类尾部带垃圾的输入。
		n, err := strconv.ParseInt(right, 10, 64)
		if err != nil || n <= 0 {
			return 0, 0, false
		}
		start = size - n
		if start < 0 {
			start = 0
		}
		return start, size - 1, true
	}
	start, err := strconv.ParseInt(left, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	if right == "" {
		end = size - 1
	} else if e, err := strconv.ParseInt(right, 10, 64); err != nil {
		return 0, 0, false
	} else {
		end = e
	}
	if start < 0 || end < start || start >= size {
		return 0, 0, false
	}
	if end >= size {
		end = size - 1
	}
	return start, end, true
}

// handleDelete 删除对象。与同对象 store 经分片锁串行化，保证 used 差值不错算。
func (n *Node) handleDelete(w http.ResponseWriter, r *http.Request) {
	if n.nodeID.Load() != 0 {
		httpError(w, http.StatusUpgradeRequired, "registered nodes require durable object retirement")
		return
	}
	id, ok := parseObjectID(w, r)
	if !ok {
		return
	}
	lock := n.objectLock(id)
	lock.Lock()
	objPath := n.objectPath(id)
	if st, err := os.Stat(objPath); err == nil {
		if err := os.Remove(objPath); err != nil {
			lock.Unlock()
			httpError(w, http.StatusInternalServerError, err.Error())
			return
		}
		n.settleCapacity(-st.Size(), 0)
	}
	lock.Unlock()
	// 不存在视为幂等成功。
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (n *Node) objectPath(id uint64) string {
	// 按 ID 前 2 位分桶，避免单目录文件过多。
	sub := fmt.Sprintf("%02x", id%256)
	return filepath.Join(n.dataDir, "objects", sub, strconv.FormatUint(id, 10))
}

func parseObjectID(w http.ResponseWriter, r *http.Request) (uint64, bool) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || id == 0 {
		httpError(w, http.StatusBadRequest, "invalid object id")
		return 0, false
	}
	return id, true
}

// ---- 与 master 交互 ----

// 节点重加入行为说明：
// 节点重启后幂等注册复用原 ID（同一地址重复注册时 master 返回原 ID），
// 心跳恢复即回池；其上旧对象不校验、不裁剪。
// 若该节点曾被修复扫描替换（Replicas 中被新节点替代），其旧副本成为额外副本，
// GC 不删除仍在元数据 inode 集合中的对象（即文件仍存活则不删）。

// Register 向 master 注册并启动心跳循环（阻塞直到首次注册成功）。
// security 模式下注册即设备挑战换会话，并启动到期前主动续期循环。
// 首次注册与心跳/续期循环都挂节点生命周期（lifeWG 占位 + ctx 贯穿）：CloseP2P
// 取消并 join，之后 Register 被拒、会话不再重建。legacy 不调 CloseP2P，行为不变。
func (n *Node) Register() error {
	n.lifeMu.Lock()
	if n.lifeClosed {
		n.lifeMu.Unlock()
		return errNodeClosed
	}
	if !n.lifeOn {
		n.lifeCtx, n.lifeCancel = context.WithCancel(context.Background())
		n.lifeOn = true
	}
	ctx := n.lifeCtx
	// 占位计数在 lifeMu 内 Add：与 CloseP2P 的 lifeClosed 写互斥，Close 的
	// Wait 绝不漏掉尚未返回的首次注册。
	n.lifeWG.Add(1)
	n.lifeMu.Unlock()
	if err := n.registerOnceCtx(ctx); err != nil {
		n.lifeWG.Done()
		return err
	}
	if n.sec != nil {
		n.goLife(func(ctx context.Context) { n.sec.renewLoop(ctx) })
	}
	n.goLife(func(ctx context.Context) { n.heartbeatLoop(ctx) })
	n.p2pMu.Lock()
	peerEnabled := n.p2p != nil
	n.p2pMu.Unlock()
	if !peerEnabled {
		n.startShardResume()
	}
	n.lifeWG.Done()
	return nil
}

// anchorLifeContext 把节点生命周期锚到调用方 ctx（P2P 模式下 EnableP2P 的参数，
// CLI 传 signal ctx）：SIGTERM 在 Register 期间取消即中止在途注册，不必等退出
// 时 defer 的 CloseP2P。已有生命周期（或已关停）时为 no-op；legacy 无 P2P 不锚，
// 保持 background 行为。CloseP2P 仍可经 lifeCancel 提前取消。
func (n *Node) anchorLifeContext(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	n.lifeMu.Lock()
	defer n.lifeMu.Unlock()
	if n.lifeOn || n.lifeClosed {
		return
	}
	n.lifeCtx, n.lifeCancel = context.WithCancel(ctx)
	n.lifeOn = true
}

// goLife 在节点生命周期上启动一条被跟踪的 goroutine：ctx 随 CloseP2P 取消、
// CloseP2P join 它，关停后拒绝再启动。401 kick 等路径可能先于 Register 触发，
// 因此生命周期 ctx 在此惰性创建——kick goroutine 一样可被取消并 join。
// 返回 false = 生命周期已关停，fn 未启动。
func (n *Node) goLife(fn func(ctx context.Context)) bool {
	n.lifeMu.Lock()
	if n.lifeClosed {
		n.lifeMu.Unlock()
		return false
	}
	if !n.lifeOn {
		n.lifeCtx, n.lifeCancel = context.WithCancel(context.Background())
		n.lifeOn = true
	}
	ctx := n.lifeCtx
	n.lifeWG.Add(1)
	n.lifeMu.Unlock()
	go func() {
		defer n.lifeWG.Done()
		fn(ctx)
	}()
	return true
}

// lifeIsClosed 报告节点生命周期是否已关停（CloseP2P 开始后为真）。
func (n *Node) lifeIsClosed() bool {
	n.lifeMu.Lock()
	defer n.lifeMu.Unlock()
	return n.lifeClosed
}

func (n *Node) registerOnce() error {
	return n.registerOnceCtx(context.Background())
}

// registerOnceCtx 执行一次注册：security 模式走设备挑战（ctx 贯穿，关停即中止）；
// legacy 走 /nodes/register。ctx 仅约束本次注册的网络等待。
func (n *Node) registerOnceCtx(ctx context.Context) error {
	// security 模式：设备挑战注册/续期（master 报 unknown node 走到这里时
	// 强制重建会话，重新绑定 identity→addr）。已持有未临期会话时为 no-op。
	if n.sec != nil {
		return n.sec.establishSession(ctx, n.sec.hasSession())
	}
	body, _ := json.Marshal(map[string]any{
		"addr":        n.advertise,
		"total_bytes": n.totalBytes,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.masterURL+"/nodes/register", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("register: %w", err)
	}
	resp, err := n.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("register: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("register: status %d", resp.StatusCode)
	}
	var out struct {
		ID uint64 `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return fmt.Errorf("register: decode: %w", err)
	}
	n.nodeID.Store(int64(out.ID))
	log.Printf("node registered: id=%d addr=%s", out.ID, n.advertise)
	return nil
}

// heartbeatLoop 定期心跳；master 重启后重新注册。生命周期 ctx 取消即退出
// （CloseP2P join）；未调 CloseP2P 的 legacy 部署 ctx 永不取消，行为不变。
func (n *Node) heartbeatLoop(ctx context.Context) {
	t := time.NewTicker(n.heartbeatInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := n.heartbeatOnce(ctx); err != nil {
				if errors.Is(err, errUnknownNode) {
					// master 丢了注册信息（比如 master 数据被清空），重新注册。
					// ctx 沿用循环生命周期：关停后不会继续重注册。
					log.Printf("heartbeat: unknown node, re-registering: %v", err)
					if rerr := n.registerOnceCtx(ctx); rerr != nil {
						log.Printf("re-register failed: %v", rerr)
					}
					continue
				}
				log.Printf("heartbeat: %v", err)
			}
		}
	}
}

var errUnknownNode = errors.New("master: node not found")

func (n *Node) usageSnapshot() *types.NodeUsage {
	n.usageOnce.Do(func() {
		var epoch [16]byte
		if _, err := rand.Read(epoch[:]); err == nil {
			n.usageEpoch = hex.EncodeToString(epoch[:])
		}
	})
	n.capMu.Lock()
	defer n.capMu.Unlock()
	if n.usageEpoch == "" || n.usageSeq == ^uint64(0) {
		return nil
	}
	n.usageSeq++
	return &types.NodeUsage{Epoch: n.usageEpoch, Sequence: n.usageSeq, UsedBytes: n.used.Load()}
}

func (n *Node) heartbeatOnce(ctx context.Context) error {
	usage := n.usageSnapshot()
	used := n.used.Load()
	if usage != nil {
		used = usage.UsedBytes
	}
	body, _ := json.Marshal(map[string]any{
		"node_id":    n.nodeID.Load(),
		"used_bytes": used,
		"usage":      usage,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.masterURL+"/nodes/heartbeat", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("heartbeat: %w", err)
	}
	resp, err := n.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("heartbeat: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errUnknownNode
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("heartbeat: status %d", resp.StatusCode)
	}
	n.scheduleTransferObservation()
	return nil
}

// InitUsedBytes 启动时统计已有数据量（对象目录遍历一次），并清理上次崩溃残留的临时文件。
func (n *Node) InitUsedBytes() error {
	if err := n.cleanupTmpFiles(); err != nil {
		return err
	}
	if err := n.reconcileFences(); err != nil {
		return err
	}
	var total int64
	err := filepath.WalkDir(filepath.Join(n.dataDir, "objects"), func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil // objects 目录还不存在
			}
			return err
		}
		if !d.IsDir() && !strings.HasPrefix(d.Name(), ".tmp-") {
			info, err := d.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() || info.Size() < 0 || total > int64(^uint64(0)>>1)-info.Size() {
				return errors.New("invalid stored object during usage reconciliation")
			}
			total += info.Size()
		}
		return nil
	})
	if err != nil {
		return err
	}
	staged, err := n.shardStagingBytes()
	if err != nil {
		return err
	}
	n.capMu.Lock()
	n.inflight = staged
	n.capMu.Unlock()
	n.used.Store(total)
	return nil
}

// cleanupTmpFiles 删除对象目录下全部 .tmp-* 残留（写一半的半成品，重启后已无意义）。
func (n *Node) cleanupTmpFiles() error {
	objectsDir := filepath.Join(n.dataDir, "objects")
	entries, err := os.ReadDir(objectsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // 尚无数据
		}
		return err
	}
	removed := 0
	for _, bucket := range entries {
		if !bucket.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(objectsDir, bucket.Name()))
		if err != nil {
			return err
		}
		for _, f := range files {
			if f.IsDir() || !strings.HasPrefix(f.Name(), ".tmp-") {
				continue
			}
			path := filepath.Join(objectsDir, bucket.Name(), f.Name())
			if err := os.Remove(path); err != nil {
				return err
			}
			if err := syncObjectDirectories(path); err != nil {
				return err
			}
			removed++
		}
	}
	if removed > 0 {
		log.Printf("启动清理：删除 %d 个残留临时文件", removed)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// ---- 测试辅助（导出仅供集成测试使用） ----

// SetNodeIDForTest 直接设置节点 ID（绕过注册流程，用于测试）。
func (n *Node) SetNodeIDForTest(id uint64) { n.nodeID.Store(int64(id)) }

// NodeIDForTest 返回节点 ID（供测试发送心跳用）。
func (n *Node) NodeIDForTest() uint64 { return uint64(n.nodeID.Load()) }

// DataDirForTest 返回数据目录路径。
func (n *Node) DataDirForTest() string { return n.dataDir }

func (n *Node) ShardPullIdleForTest(objectID uint64) bool {
	_, active := n.pulling.Load(objectID)
	return !active
}

// objectPathForTest 返回对象的磁盘路径（供测试直接检查文件内容）。
func (n *Node) objectPathForTest(id uint64) string { return n.objectPath(id) }

func httpError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
