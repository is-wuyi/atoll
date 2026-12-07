# 拓扑感知传输（开发批次）

本批把存储布局、保存确认和数据传输路径明确分开。Master 负责规划、授权和发布，非空文件数据由客户端与存储端点、存储端点彼此传输。新增功能默认关闭，未替换正式部署，也未更改 EasyTier。

## 新写入闭环

在隔离数据库启用 `atoll master -write-planning -write-transfer-planning`。启用状态写入数据库和 WAL；重启漏掉开关、标记或配置损坏均拒绝服务。新能力 `write-transfer-v1` 防止旧客户端忽略上传入口字段。

计划包含：

- `Layout`：最终复制目标。
- `Confirmations`：必须真实完成的指定节点，不是任取若干节点。
- `Transfer.UploadTargets`：客户端实际上传的一个或多个入口。
- `Transfer.Legs`：客户端到入口、入口到其他副本的有界数据腿，绑定路径、每流 bytes/s 和租约期限。

第一版传输拓扑是多个入口及其直接复制分支，不执行任意长度、多跳递归转发。入口必须是必要确认节点，每个目标只有一条入边。连接关系是方向性的，不能把 A 能连接 B 推导为客户端能连接 B。

客户端上传入口后查询块确认状态；指定确认到齐才释放流水线工作槽。最终 Commit 再核对内容、权限、CAS、指定节点 Done、非 Suspect 与身份，按原同步 WAL 策略发布。路径失败不会减少确认节点。

`write-path-recovery-v1` 允许客户端在真实目标进度持续很慢时，以 `avoid_paths:["direct"]` 请求有界路径恢复。Master 只在完全相同的 layout、confirmations、RequiredConfirmations、排除集合和原 `HardUntil` 下生成 epoch+1 计划，最多三次恢复，WriteEpoch 与迟到回执 fence 不变；没有可用 circuit 时返回 422，不消耗 epoch/attempt，客户端继续旧计划。Master 的按需 circuit probe 是同步的，probe 后必须刷新规划时间，避免把新观测误判成未来观测。`Recovery.CompletedNodes` 由真实 Done 快照生成并在事务内复核，新传输腿不得指向已完成副本。标准 failed-node 恢复不走该分支，AEAD 和内容确认条件不变。

`write-shard-recovery-v1` 增加可选的 `Recovery.Shards` 替代计划，旧 `Transfer.Legs` 与请求哈希保持不变。plain 按 64 KiB 分片，AEAD 按完整 record 分片；同一 pending 目标可从客户端和多个已验证来源并行接收不重叠区间，Done 节点可供货但不能成为重复写入目标。scheduler 与 types 独立重算完整覆盖、路径、上下行/中继预算和连接数；同一 `(source,target,path)` 上的 range 复用一条流水线连接，不按分片数增加连接。`EstimatedSeconds` 随计划持久化，并不得超过剩余租约。存在 Shards 时 Master 按分片替代计划计账，不与 legacy Transfer 重复预留。

`VerifiedShardCoverage` 是 planner 的显式输入，不是节点活性进度证明。节点在分片持久化后单独上报对象、节点、epoch、精确 range 与 range CRC，Master 经 WAL 保存并校验分配关系；同 range 重放必须一致。部分来源腿携带 `SourceEpoch`，恢复事务只接受当前真实 Done、非 Suspect 来源，或与持久证明精确匹配的部分来源。失败来源记录只影响后续可调度性，不撤销真实 Done，也不等同于内容损坏。

执行层通过 `ReplicationPlan.WriteShards` 接收授权范围，Range PUT 以不可覆盖的分片文件写入私有磁盘 staging，manifest 绑定对象、epoch、总长度和 CRC。重复 range 必须内容一致，重叠、不同内容和跨 epoch 混用拒绝；普通 `Recovery == nil` 计划不携带 Shards。新分片计入本地容量预留，重启按磁盘对账，完整发布或对象退休回收 staging。节点逐文件流式组装，不在内存中再保存一整份对象；只有完整覆盖并通过现有 CRC、WriteEpoch fence 和原子发布路径后才返回 201 和上报 Done，部分写入返回 206。

Done-source 与已证明部分来源通过现有 secure peer transport 提供 Range；部分来源票据绑定当前写入 epoch、来源 epoch、指定接收设备和精确 range。真正失败的拉取最多尝试三次并持久报告；`retry_shards` 只在新 epoch 重新分配供货，保留原 layout、confirmations、RequiredConfirmations 和 HardUntil。失败来源不再参与该轮选源，不等同于目标失效或内容损坏。

### 首传分片 swarm

`write-shard-swarm-v1` 和 `write-shard-recovery-v1` 一起协商时，epoch 1 可携带顶层 `Shards`（version 2）。调度器给每个分片只分配一个客户端入口，任何节点出边都必须来自收到该分片的入口；节点可在客户端继续发送后续分片时补齐副本。若布局、可达路径或预算不支持当前版本的多入口执行，保留同一安全布局的整对象计划并记录原因；不把回退算成 swarm。当前首传执行要求每个布局目标都有已验证的客户端入口，且都是必要确认节点。

部分源没有持久 range 证明时，Master 只对恰好匹配的接收方返回“尚未就绪”，不发票据。节点在原租约内退避等待，尚未就绪不消耗网络失败的三次额度。票据签发与在线核验均执行精确分配检查，普通 GET 的授权语义不变。完整对象发布后仍可按旧的合法分片分配继续供货；读路径不重建 staging。staging 保留至 Master 接受回执，节点重启后可补拉缺失分片，或验证完整文件后补交丢失的回执。

## 网络观测与预算

- 客户端只上报自身到发现节点的连接观测，绑定当前上传和用户空间。传输模式下节点存活以新鲜心跳与有效设备身份判定，Master 到节点的探测不能替代端点间可达关系。
- 节点只上报自己作为源的观测，secure 模式绑定设备会话。观测短 TTL、限数量；进程重启不把旧连接视为永久可用。
- `http`/`https` 表示普通 HTTP 传输；`direct` 表示 peer 连接非 circuit；`circuit` 表示实际授权中继。`direct` **不证明底层没有 EasyTier/Tailscale**。
- 同一方向、同一目标的 direct 与 circuit 分别保留观测。路径选择先比较 `transferRate` 有效速率（端点可用预算与历史 payload goodput 的较小值），只有有效速率相同才以 direct 作为平局偏好；不会把未测 circuit 当成 0，也不会因 direct 标签坚持一条已测得更慢的路径。失败、unknown 和旧测量不得合并成可用直连证据。
- 测量 `/healthz` 得到请求完成时延与可达性，不把它称成精确 RTT，也不从小响应推算带宽。未知 `ThroughputBPS=0`，此时仅按配置预算估算。
- 节点放置 profile 配 `upload_bps`、`download_bps`、`max_transfer_concurrency`；节点本地配相同或更保守的对象传输预算。它们是预算，不是测速结果，不能将家宽“上行低下行高”硬编码为所有节点的事实。
- 持久待执行写计划与后台复制租约共享节点上下行账，事务内复核，不能并发卖出同一预算。已发布但未 Done 的复制腿在原租约内仍保留；旧内容被覆盖时不凭失去活块表就清账。Done、租约与真实执行的区别保留；节点本地共享限速器是额外执行闸。
- 配置 Master 中继预算后，各个在租的新写/写恢复计划共用同一额度：每条 `circuit` 连接同时占用 Master 上行、下行和一个共享槽位。多 range 同一 pair 只计一份，整对象兼容腿不与分片腿双算。快照用于计算可用额度，实际预留在同一事务内复核；换代替换而不是叠加旧计划。这里记的是已授权的写入 payload 预算，不是中继网卡实测字节，也不涵盖普通读、后台保护流量或协议开销。

新写计划每个候选最多检查 128 个入口组合，按方向性索引取链路；当前每流预留并发份额，单流并不保证吃满套餐带宽。已提交写入的初始路线租约过期后，既有复制/修复走兼容路径与节点本地总预算，尚无统一的后台路由重规划器。

CLI 的节点、客户端 put 和 mount 支持 `-upload-bps`、`-download-bps`、`-transfer-concurrency`。预算未配置不伪称无限带宽；启用新写传输计划后必须提供可用预算，不静默退回旧上传规则。暂不提供自动宽带套餐识别。

## 多源协作补副本

仍是一块不可变对象一份保护计划，不改变既有布局、确认和退隐契约。恢复任务可把同一对象的授权区间分散到客户端与多个已校验来源；目标并发接收不同分片后，完成整对象 CRC、临时文件同步、原子发布和目录同步，再由目标自己上报。

来源、上下行分配和租约在 claim 事务内持久保存。活跃任务按来源上行与目标下行分别核算；首任务不能占满全部目标预算阻止其他来源。来源失效必须先结束旧尝试，再经新有效租约重新分配，不在执行器内偷偷换掉绑定来源。完成文件的副本布局仍按实际块表描述，不虚称一半数据已是一个完整副本。

在 `-protection-feedback` 显式启用的计划中，目标节点通过 `POST /files/protection/progress` 反馈实际 payload 字节。Master 按自己的 claim 时钟计算应用 goodput，并调用纯函数 `DecideTransferFlight` 和独立 `ValidateTransferDecision`：持续前进且能在硬总截止内完成的尝试，在租约接近截止时可有界续租；未知测量不伪装成速度。节点分开执行授权租约、body 空闲界和最高 30 分钟硬总截止，不再以旧 5 分钟截止掐断 feedback 慢流。见 [AUTONOMY.md](AUTONOMY.md)。

方向性实测与失败进入短 TTL 观测，新 claim 据此选择健康来源；配置预算仍是速率分配硬边界，不随测量被改写。没有测量时退化为明确未知的保守预算估算。失败终止本尝试授权，并设置有界指数退避；容量预留不释放。健康探测不覆盖新鲜的 payload 速度或失败证据。`/pull` 按 (对象, 计划, 尝试) 原子去重，不同尝试 409，换源只发生在旧尝试结束后的合法 claim。此批不改变布局、确认集合、CRC 或发布条件。

新写计划腿的授权 BPS 只由配置预算、在途预留和并发份额决定；历史 payload goodput 仅用于路径/来源选择与 `EstimatedSeconds`，不再直接成为下一腿的硬限速，避免包含握手和既有 pacing 的慢样本形成自我降速。独立验证器分别重算配置授权速率和实测估值，任一维度被篡改都拒绝计划。

`SetTransferBudget.MaxConcurrent` 还作为**单个 Client 的活动计划文件数上限**。Reader 与 `BeginStreamUpload` 在 Master 建档前先取得文件准入，超出者按调用上下文等待；Finish、Close、读失败和 abort 后幂等释放。该 limiter 独立于对象 PUT limiter，避免文件槽与块槽相互死锁。它不协调多个 Client，也不改变每文件两个块流水槽；多块文件或其它客户端仍可能遇到真实的共享预算拒绝，不重试容量/BPS/并发共用的 507。

强制 circuit 的已保留计划不在 payload 中盲目切换路径。客户端 circuit 观测缓存缩短为至多 3 秒，节点 circuit 结果在 3 秒后可参与下一次现有心跳探测；direct、普通 HTTPS、失败/unknown 仍走原期限。后续探测继续使用 normal direct-first 策略，只有真实 direct 观测才能让新计划切回，NAT 持续失败时仍如实保留 circuit。

路径恢复解决的是有界安全换路，不保证节省流量或提速。恢复规划可让客户端、Done-source 和具有持久 range 证明的部分来源共同供货；普通读取没有同等的慢路径恢复。连续并发、持续慢链路和跨 Client 性能仍需单独验收。

首传和恢复现均可在一个不可变对象内用授权 Range 拼装；首传分片未触发时保留整对象分支，不能用这个分支的成功替代分片验收。没有 EC/COW 编码器，也没有公开 BT 发现。小对象可保持单源，不为并行制造重复流量。

## HTTPS-over-peer 接缝

`pkg/peerhttp` 是无 libp2p 依赖的 `net/http` 适配器，保留 `https://nodeAddr`、Host 与票据 audience。Peer stream 上进行**真实外层 TLS 握手**，不伪造 `r.TLS`，不放宽节点在线授权。

`client.SetPeerResolver` 与 `node.SetPeerResolver` 仅接受 secure HTTPS 装配，Resolver 必须绑定实际期待的 peer 身份与地址。单请求可要求 `direct` 或 `circuit`，不满足则失败；路径未知不能冒称直连。Master 控制换票保持原精确 origin，并剥离数据路径要求和数据观测回调。

当前 `atoll` CLI 尚未自动建立 libp2p host、发布 peer 地址或完成设备身份到 PeerID 的生产发现与撤销同步。libp2p 仍在独立原型模块，生产栈接线在 `prototypes/peertransport-production` 的隔离真实组件测试中验证；不能因此说正式部署已经去 EasyTier。Peer HTTP 连接按 `direct`、`circuit`、普通 HTTPS 和未指定路径分池复用，目标地址仍由 `net/http` 隔离；`GotConn` 将每次响应绑定到实际连接，不能让 pinned direct 复用 circuit 空闲连接。分片 worker 在同一 pair 内顺序使用连接，不同 pair 有界并行。

分片拉取先跳过持久 staging 中已有的 Range，避免重复通知造成重复下载。每个来源最多三次尝试；只有 Master 成功记录失败后才阻断同 epoch 的后续通知，防止“每个 206 都重新三轮”的伪有界重试。新 epoch 或 staging 清理会解除该阻断，报告未持久化时仍允许新的有界尝试。逐腿日志分别记录实际 path、fallback、fallback_upgraded、首字节/总耗时和成功 goodput，失败字节不换算吞吐。

## 测速修正

`wanrunner perf` 区分冷连接、稳态请求、已确认上传和已校验下载。策略传入真实拨号，统计取实际使用的连接；上传/下载分别计时，生成随机测试数据不进入带宽计时，失败输出结构化错误与非零退出码，不能算作高速成功。

旧 `e42836e` 输出的“10.9MB/s”“亚毫秒”“快250倍”等结论作废。本批本地测试不是新的跨 NAS 性能测量；尚无可靠的 27119↔28425 无 overlay 公网直连双向基准。

## 成熟机制对照

| 参考机制 | 本批对应验收要求 |
| --- | --- |
| BitTorrent 的分片、多来源、未完成任务重分配 | 恢复对象可按授权 range 多源供货，失败源经新 epoch 重分配；慢/断源不能带来重复确认或半对象发布，不引入公开发现协议 |
| Tahoe-LAFS 的不可信存储与内容完整性边界 | 只复制密文，节点不取得内容密钥；CRC 是故障检测，不当作恶意节点持有证明 |
| Storj/Sia 的端点资源与修复约束 | 节点预算、明确来源、有效租约和真实目标回执，不把预测当持久确认 |
| Syncthing 的块级协作与版本边界 | 来源必须属于当前不可变对象/版本，不能混旧版本补齐新内容 |
| RedundaNet 的边缘设备互助目标 | 不依赖中心搬运正常 payload，不引入代币市场或任意 NAS 通用转发权限 |

上表是机制借鉴与 Atoll 验收约束，不声称上述项目内部都采用本批的中心、票据或调度算法；具体协议兼容不在范围内。
