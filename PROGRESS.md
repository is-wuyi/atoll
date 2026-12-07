# 最终计划进度与验收门

本文跟踪“个人与受邀团队使用、跨地域边缘主存储、零配置且能自治优化调度”的剩余能力。它不是功能清单或完工百分比：**代码存在、测试通过、真机通过和默认自治是不同阶段。**

## 当前结论

- 当前主阶段：**#7 首传分片 swarm 通过本地真实组件闭环（L2），包含实际 libp2p circuit；隔离 NAS 尚未验收**。M1、同布局慢路径恢复与 M3.2 多源分片恢复保留各自的限定 L3；没有新的 WAN 吞吐结论。
- 已验真机基线（#6）：`363717a7b1e1294bd624e1101930681294d15c15`（多源分片恢复并行、断源有界重试及限定 L3）。
- 当前位置：全部小文件档及 64/128 MiB 已闭合，单 Client 并发 8 全部双 Done。恢复执行层已覆盖真实 Range、多源供货、私有磁盘 staging、重启续传、容量/退休回收、持久 range 证明、失败来源有界重分配和纯远端目标拉取；16 MiB 真机断源后完成 epoch 3 双 Done 与完整明文哈希，提交后旧计划换票被 403 围栏。**这些不构成首传 swarm、持续慢链路吞吐或默认自治完成。**
- 不把各能力状态平均成百分比，也不根据代码量估计发布日期。距离由下面尚未通过的验收门表示。

## 管理与执行入口

- [项目管理与证据约定](docs/PROJECT_MANAGEMENT.md)：仓库保存技术事实，[Atoll Roadmap](https://github.com/users/is-wuyi/projects/2) 管理工作流，Milestones 管理验收门。
- [ADR 索引](docs/adr/README.md)：分片 swarm、确定性安全内核与有界学习、方向性中继成本、单主灾备等长期决定。
- [M3.2 恢复场景多源分片补副本](https://github.com/is-wuyi/atoll/milestone/2)：#4 计划与验证器、#5 执行器 L2、#6 指定 NAS 限定 L3 均已完成；后续由 #7 首传 swarm、#8 连续性能推进。

## 状态定义

| 等级 | 含义 |
| --- | --- |
| L0 | 未实现，或只有方向性结论 |
| L1 | 有生产代码及定点测试，但尚无完整真实组件闭环 |
| L2 | 本地真实组件/集成验收通过，尚无对应隔离真机证据 |
| L3 | 指定拓扑、期限和安全条件下的隔离真机验收通过；不外推其它路径、规模或 NAS |
| L4 | 默认配置下无需人工提供拓扑/带宽资料，能持续观测、调整、恢复，并通过真机故障注入和回归 |

L3 是限定证据，不等于可默认开启。发生回归时记录当前阻塞并保留旧证据，不用后续一次成功擦除失败。

## 里程碑验收门

| 里程碑 | 必须通过的验收门 | 当前状态与主要缺口 |
| --- | --- | --- |
| M0 安全对象基线 | 不可变对象、AEAD、精确确认集合、完整回读、权限和撤销在后续修改中持续通过 | 已有多轮 L3 证据；作为每批回归前置，不视为永久免检 |
| M1 连续数据面 | 同一客户端连续多份 1 MiB 的 1/2/4/8 文件并发上传与下载，以及 64/128 MiB 完整上传/下载；记录实际路径、完整哈希、指定 Done，失败不计速度 | **限定 L3 已通过**。29663/29651 配对全部小文件档及 64/128 MiB 完整，35 上传双 Done、35 下载哈希合格，97 direct/2 circuit，507=0；仍需重复样本和 direct/中继对照 |
| M2 零配置资源模型 | 无需手填 announce、故障域、headroom 或带宽套餐；自动发现候选并校准能力，未知时保守降级且不虚报独立性/吞吐 | 自动候选与中心接线已有 L3；故障域、保护余量和预算仍需人工资料，整体未闭环 |
| M3 文件级传输调度 | 文件任务、块、入口、下载选源和跨客户端公平性分层协调；根据实测完成成本调整并发，不降低确认条件 | 单 Client 文件准入、同布局 direct→circuit 恢复与多源分片恢复取得限定 L3；首传 swarm 取得本地 L2（含真实 circuit）。隔离 NAS、连续并发性能、跨 Client、多块准入和下载文件级调度仍未完成 |
| M4 自治保护生命周期 | 默认安全的增加/缩减/迁移、冷数据 EC/COW、容量对账、不确定预留释放、回滚和长期扫描；全程保持旧对象可恢复 | 当前自动保护默认关闭且仅增加副本；EC/COW、缩减、回滚和对账执行器未完成 |
| M5 中心容灾与自动接管 | 加密备份、用户恢复包、全损重建之后，单主故障可自动接管且不会出现双主写入 | 加密备份与全损恢复已有验收；自动选主/接管未实现 |
| M6 默认自治总验收 | M0–M5 在目标规模的混合 NAS、离线/重启/慢链路和中心故障下连续通过；新安装无需人工调度资料 | 未达到。只有 M1–M5 都有对应证据后才能进入此阶段 |

## 能力账本

| 能力 | 当前最高证据 | 下一项可验证缺口 | 证据入口 |
| --- | --- | --- | --- |
| 受邀账号、个人/团队空间、AEAD 与不可变对象 | L3，限定隔离集群 | 在每批传输/自治修改后持续回归 | [P2P 验收](P2P_ACCEPTANCE.md)、[安全验收](SECURITY_ACCEPTANCE.md) |
| 连续小文件与大文件读写 | L3：全部小文件档与 64/128 MiB 完整，35 上传双 Done、35 下载哈希合格，direct 为主 | 重复样本、direct/EasyTier/raw-TCP 逐跳对照及尾延迟 | [P2P 验收](P2P_ACCEPTANCE.md)、[全链路验收证据](scripts/transferlab/evidence/2026-11-25-upload-admission-accepted.json) |
| 自动 P2P 候选、直连、打洞与中继 | 限定 L3：direct 已可用，实测选择改为 goodput 优先；同布局 direct→circuit 恢复已完成双 Done 和哈希验收 | 恢复数据源复用、连续并发性能、扩大 NAT 配对；不将受控窗口或单次 circuit/direct 速度外推普遍最优 | [P2P 验收](P2P_ACCEPTANCE.md)、[路径恢复证据](scripts/transferlab/evidence/2026-11-29-write-path-recovery.json) |
| 新写布局与精确确认 | L3，限定计划写入 | 连续负载下保持可行规划和双确认闭环 | [计划写入](WRITE_PLANNING.md)、[拓扑传输](TRANSFER_PLANNING.md) |
| 同布局慢路径恢复 | 限定 L3：epoch 2 circuit、精确 layout/confirmations、原 HardUntil、双 Done 和明文哈希通过 | 首传 swarm、连续并发和更多 NAT 配对；普通读取恢复未闭合 | [P2P 验收](P2P_ACCEPTANCE.md)、[脱敏证据](scripts/transferlab/evidence/2026-11-29-write-path-recovery.json) |
| 多源分片恢复 | 限定 L3：16 MiB 客户端/Done-source 各 128 腿，断源后 epoch 3 双 Done、明文哈希及同 epoch 三次有界失败通过；旧计划换票 403 | #7 首传 swarm；持续慢源、连续性能与更多 NAS/NAT 配对 | [拓扑传输](TRANSFER_PLANNING.md)、[P2P 验收](P2P_ACCEPTANCE.md)、[L3 脱敏证据](scripts/transferlab/evidence/2026-12-01-write-shard-recovery.json) |
| 首传分片 swarm | L2：严格 TLS、两个入口、成功的节点互传与客户端供货重叠；实际 libp2p circuit、断源同布局重规划、重启、双 Done/哈希通过 | 隔离 NAS 新构建完整验收及连续慢链路对照；不把整对象回退计为分片成功 | [脱敏样本](scripts/transferlab/evidence/2026-12-08-initial-shard-swarm.json)、[P2P 验收](P2P_ACCEPTANCE.md) |
| 文件级上传/下载调度 | L3：单 Client 并发 8 全部双 Done，两个准入波次；Reader/挂载释放已覆盖 | 补跨 Client、多块准入、下载观测/选源与公平性 | [拓扑传输](TRANSFER_PLANNING.md)、[全链路验收证据](scripts/transferlab/evidence/2026-11-25-upload-admission-accepted.json) |
| 传输中反馈、有界续租与换源 | 指定慢链路/断源场景有 L3 | 在连续多文件和大文件中验证尾延迟、恢复及跨客户端预算 | [自治说明](AUTONOMY.md) |
| 节点故障域、headroom 与带宽资料 | 自动网络候选有 L3；资源资料仍为人工输入 | 自动校准及未知输入的保守策略 | [自治说明](AUTONOMY.md)、[拓扑传输](TRANSFER_PLANNING.md) |
| 已发布对象的自动保护 | L2，默认关闭、add-only | 真机灰度、缩减/迁移、回滚、容量对账与不确定预留释放 | [自治说明](AUTONOMY.md) |
| 冷数据 EC/COW | L0 | 先冻结版本、发布、回收与恢复契约，再实现后台转换及读恢复 | [自治说明](AUTONOMY.md) |
| 中心加密备份与全损恢复 | L3，限定恢复演练（`9e596c7`） | 自动接管、脑裂防护和恢复后的持续自治 | [安全说明](SECURITY.md) |

## 更新规则

1. 每个批次只提升有退出码、提交、测试拓扑和明确成功口径支撑的状态；日志中个别 PASS 不代表整包通过。
2. 真机记录必须保留源码清单、实际 path/fallback/fallback_upgraded、对象 stored size、确认集合和完整内容校验。`direct` 只表示非 circuit，不证明非 overlay。
3. 快速拒绝、部分字节、空下载任务和测试编排失败都不算吞吐；单次成功不能替代连续样本。
4. 状态可以回退并注明回归；旧失败和更正持续留在验收文档，不改写历史。
5. 每个开发批次结束后更新“当前结论”、能力证据和下一验收门；只有用户明确批准默认开启或部署时，才可把 L3 写成 L4。

## 批次日志

### 2026-12-08：首传分片 swarm 本地闭环

- 严格 TLS + AEAD 的健康样本为 262,144 字节明文，客户端与两节点互传各 262,276 字节；epoch 1 双 Done，无整对象 PUT。断源样本有三次注入的 GET 失败，epoch 2 保留原布局、确认和 HardUntil，额外由客户端按 Range 补传一份密文，双 Done 和明文 SHA-256 均匹配。
- 定点 race 用例覆盖客户端供货与一次成功的节点互传重叠、部分 staging 重启续拉、回执丢失后重启补交、篡改/失效票据与旧 epoch 证明拒绝。中继并发预留事务分别验证上下行及共享槽位不超配。见 [结构化证据](scripts/transferlab/evidence/2026-12-08-initial-shard-swarm.json)。
- `f8ce2058e786c641e984a665eddcbecfa6fb35af` 的真实本地 circuit 样本确认四个客户端 PUT 和四个节点 GET 均在真实 `/p2p-circuit` 连接上成功。客户端/节点各 262,276 字节，中继写入 payload 出入各 524,552 字节，不含协议开销、回读或控制面流量。根模块 23 包全量 race、vet 和两个独立模块 race 通过；加入 circuit 用例后重新执行整个 `integration/peer` race 与 vet，均通过。
- 隔离部署尚未完成注册，后续只读 SSH 未建立，旧测试目录未核实归属或清理。没有新的 WAN 吞吐，#7 仍开放，未改变正式服务、主分支或 EasyTier。

### 2026-12-01：多源分片恢复限定 L3 与断源有界重试

- `363717a7b1e1294bd624e1101930681294d15c15` 完成 pair 级并行、实际路径/逐腿计时、离线 Done 保留、票据目录刷新和断源有界重试。真机发现重复 206 通知会重启三轮失败并重复拉取后，增加同 epoch 失败屏障和持久 Range 跳过；只有 Master 记录失败才阻断，新 epoch 或清理解除，未持久化报告不造成永久停滞。
- r23 的 16 MiB 对象在 epoch 2 由客户端与 Done-source 各供 128 个 AEAD record 分片。真实停源后仅一组三次失败，`retry_shards` 进入 epoch 3，恢复源进程后提交；恢复 595.042 秒、回读 4.997 秒，layout/confirmations/HardUntil 不变，双 Done 和完整明文 SHA-256 通过。`3f31953f165f6153d0b2feb6696af5cc013da0d6` 增加 r25 旧 epoch 重放，实际为换票层 `ticket_http_403`，随后同 session 回读和状态查询通过，不冒称节点 409。
- 全部 23 个根模块包最终分组 race 与 `go vet ./...` 通过；Master 409.479 秒、integration/peer 438.829 秒、cmd/atoll 52.808 秒、node 60.871 秒。早期竞争条件下的超时、r22 的 21 次失败调用及 r24 的围栏分类失败均保留在 [脱敏证据](scripts/transferlab/evidence/2026-12-01-write-shard-recovery.json)。
- #6 达到指定隔离 NAS 的限定 L3，下一门是 #7 首传 swarm；持续慢链路吞吐、连续性能、普通读取恢复、跨 Client 和默认自治未完成。三台隔离目录、临时凭据入口及 runtime 规则已清理，未合并 main、未部署现网。

### 2026-11-30：多源分片恢复形成 L2 执行闭环

- `62fd12a5b137fc4c6472bb3d72ce626853325d23` 完成特性协商、客户端与 Done-source 真实 Range 执行、私有磁盘 staging、容量对账、重启续传、退休回收、持久 range 证明和 `SourceEpoch` 部分来源读取。失败来源最多三次拉取并留痕，`retry_shards` 保持 exact layout/confirmations/HardUntil；纯远端目标可收到拉取通知，新 epoch 取消旧 source。
- 真实组件测试覆盖双节点分片补全、重启后续传、证明重放/冲突、跨 epoch 拒绝、断源重分配和旧 source 取消。最终 race：node 57.213s、client 85.368s、types 1.037s、meta 197.967s、Master 346.529s，全部退出 0；`go vet ./...` 退出 0。
- 根模块全量运行中 `integration/peer` 两个 CLI 构建曾被系统 `signal: killed`，该包单独重跑 203.376s 通过；其余根包退出 0。中间退休清理自死锁及测试夹具计划读写 race 均已定位、修复并重新验证，未通过删除断言或关闭检查取得绿色。
- #5 达到本地 L2，#6 将验证指定 NAS 的限定 L3、实际分片路径和完整明文 SHA-256。首传 swarm、连续性能、跨 Client 和默认自治仍未完成；未合并 main、未部署现网。

### 2026-11-29：分片 Range 执行首个增量

- `440e36c` 增加客户端 Range 组装、节点 Range PUT staging、Done-source secure peer 拉取和 `ReplicationPlan.WriteShards`。部分写入返回 206，完整覆盖并通过现有 CRC/原子发布后才返回 201/上报 Done；重复 range 必须内容一致，重叠和错误 epoch 拒绝。
- 普通 `Recovery == nil` 初始写入的分片查询返回空计划，曾造成 404 的回归已修复并加入回归；节点、Master/meta、Master、client 整包全部通过（43.477s / 109.809s / 191.383s / 97.618s），node/client race 通过（46.091s / 86.857s），vet 通过。
- #5 继续保持 In Progress：handler 特性协商、更多来源、真实 range 证明回填和完整多目标验收未完成，不以本增量宣称 L2 或完整 swarm 完成。

### 2026-11-29：多源分片恢复计划与验证达到 L1

- `9b946c0` 新增 `Recovery.Shards` 替代计划：plain 64 KiB、AEAD 完整 record、同目标多来源、客户端与 Done-source 并行供货、已验证部分覆盖，以及 `(source,target,path)` 流水线连接聚合。
- 独立 scheduler/types 重算覆盖、路径、预算、并发和估值；Master/meta 负责真实 Done 来源、幂等持久化、预算不双算和剩余租约校验。40 分片不再被 32 连接上限误拒，8 分片/两连接按两条连接计账。
- 受影响整包全部通过：Master 184.345s、meta 111.056s；scheduler/types 与 meta race 通过（meta 206.223s），vet 通过。独立复核确认预算、并发、期限和 legacy 无阻断。
- 本批仅为 L1 计划与持久化契约；`VerifiedShardCoverage` 的真实证明回填、handler、客户端/节点执行和特性协商进入 #5，随后才是 #6 限定 L3，不能宣称 swarm 或性能已完成。

### 2026-11-29：同布局慢路径恢复限定 L3

- `990d95c` 补齐按需 circuit probe、真实 Done 快照和 post-probe 规划时间。延迟 1.5 秒 probe 在旧实现上复现 422，修复后通过；全部 23 个根模块包分组 race 与全量 vet 通过。
- 真机 16 MiB 用例完成 `avoid_paths:["direct"]` → epoch 2 circuit，layout/confirmations 恒为 `[2,3]`，原 `HardUntil` 不变，上传双 Done、下载明文 SHA-256 一致；direct/circuit PUT 都是真实 201，迟到 epoch 1 复制被 409 fence。
- 本轮代理在 360 秒时从 64 KiB/s 升至 1 MiB/s，上传 336.446 秒、下载 37.904 秒只描述受控窗口。成功腿是客户端 `0→3 circuit`，不是节点 `2→3 circuit`；持续 64 KiB/s 的两轮读取失败保留，normal 并发 8 提速未证明。
- 下一门是 Done-source circuit 复用、连续并发与持续慢链路、普通读取恢复和跨 Client。隔离目录及 VPS 测试端口规则均已清理，未合并 main、未部署现网。见 [P2P 验收](P2P_ACCEPTANCE.md) 和 [结构化证据](scripts/transferlab/evidence/2026-11-29-write-path-recovery.json)。

### 2026-11-26：有效速率评分与首段慢路径边界

- `4190f8b` 用 `transferRate` 同时考虑预算和实测，修正 direct=1、circuit=0 时错误坚持 direct 的评分缺陷；根模块全量 race/vet 通过。
- 真机并发 8 为 8/8 双 Done，但耗时 396.024 秒，较上一版 344.936 秒没有提速；direct 仅约 2.7 KiB/s，后续 circuit 约 401 KiB/s。严格 circuit 仍为 12.645 秒。
- 结论：评分逻辑已修正，首次慢传前缺少路径质量和 optimistic fallback 仍未解决。下一项是慢进展恢复研究，不宣称最优调度或性能达标。详见 [P2P 验收](P2P_ACCEPTANCE.md) 和 [有效评分证据](scripts/transferlab/evidence/2026-11-26-effective-rate-comparison.json)。

### 2026-11-26：路径成本对照与实测选路修正

- `bc9419c` 改为先比较真实 goodput，测量相同/未知时才优先 direct；根模块全量 race/vet 通过。恢复测试让 fresh circuit 测量自然过期后再期待 direct，并按 `(remote, streamID)` 判断实际流身份。
- VPS 同位置 A/B：纯 EasyTier 并发 8 为 299.040 秒，旧 normal 308.179 秒，严格 circuit 12.645 秒，新排序 normal 344.936 秒；均为 8/8 双 Done 且清理完成。
- 旧 normal 同向复制 direct 仅约 3.5 KiB/s、circuit 为 247–305 KiB/s，证明 direct 并非总是最优。新排序仍无法避免首次慢 direct 在形成完整测量前拖到租约/恢复边界，**功能通过但性能目标未完成**。
- 下一门是慢进展的有界重规划/回退，而非继续宣称最优调度已完成。详见 [P2P 验收](P2P_ACCEPTANCE.md) 和 [路径对照证据](scripts/transferlab/evidence/2026-11-26-path-cost-comparison.json)。

### 2026-11-25：文件准入与全链路限定 L3 验收通过

- 专项并发 8 上传达到 8/8 双 Done、507=0、18.770 秒、0.426 MiB/s；完整运行随后闭合全部小文件档及 64/128 MiB。
- 完整运行 `bench-20261125-634e54d5e4226d86`：35 上传全部双 Done、35 下载全部哈希合格，36 个计划全部确认 `[2,3]`，97 direct/2 circuit，失败为 0。并发 8 上传为 16.374 秒、0.489 MiB/s。
- 原始清理由 SSH 中断后按 owner 恢复，最终三台目录和 runtime 规则均确认清理。旧单副本、非收敛和未决记录继续保留，不由新成功擦除。
- M1 与单 Client 文件准入标为限定 L3；下一门为重复样本、direct/EasyTier/raw-TCP 逐跳对照、跨 Client/多块准入和默认零配置自治。详见 [P2P 验收](P2P_ACCEPTANCE.md) 和 [全链路结构化证据](scripts/transferlab/evidence/2026-11-25-upload-admission-accepted.json)。

### 2026-11-25：文件任务准入实现与真机未决

- `7099f07` 为单 Client 增加独立文件准入 limiter，覆盖 Reader 和挂载流式生命周期；修前 8 个计划抢先预留的回归已复现，修后定点三轮、相关整包和根模块全量 race/vet 通过。
- 多组 NAS 真机中未再出现 `507 write_budget`，并在 29663/29651 配对取得并发 1/2/4 全部双 Done、批次完成时全 direct；但并发 8 最佳只有 5/8，后续读取及 64 MiB 失败，不能标记真机准入通过或报告修后速度。
- 另一轮 36 个计划全部只确认 `[3]`，明确记为单副本无效样本。两轮非收敛均按 owner/PID 终止并清理，一次 SSH 清理中断已按 owner 恢复并确认三台目录不存在。
- 文件准入当前为本地 L2；真机 8/8、稳定双入口、大文件、跨 Client 和多块准入仍开放。详见 [P2P 验收](P2P_ACCEPTANCE.md) 和 [未决结构化证据](scripts/transferlab/evidence/2026-11-25-upload-admission-unresolved.json)。

### 2026-11-25：分离授权速率与实测估值

- `147ee20` 切断历史 goodput 对下一计划授权 BPS 的钳制，估值仍使用实测；独立验证器重算授权 BPS 与 measured-aware ETA。circuit 后客户端/节点以 3 秒资格复用 normal direct-first 重探，不伪造 direct。
- 新增回归先证明旧实现失败，再通过定点三轮、相关整包 race/vet 和根模块全量 race/vet。修后真机 `bench-20261125-b9b42e797a0b3b96` 与 `9e8f7cb` 基线同条件对照，31 个成功上传全部双 Done、35 个下载全部哈希合格。
- 1 MiB 并发 1/2/4 上传提速至 0.188/0.274/0.561 MiB/s；64/128 MiB 上传为 2.705/3.352 MiB/s，下载为 2.793/3.182 MiB/s。计划 BPS 不再跌到几十 KiB/s。
- 并发 8 上传仍 4/8；全部完成对象流仍 circuit，direct/打洞失败保留。大下载本轮无读/连接失败，不能将其改善全部归因于上传 pacing 修复；尚无 EasyTier/原始 TCP 对照。
- M1 保持限定 L3，下一门为文件任务准入、重复样本及 direct/中继逐跳对照。详见 [P2P 验收](P2P_ACCEPTANCE.md) 和 [修后结构化证据](scripts/transferlab/evidence/2026-11-25-rate-recovery-benchmark.json)。

### 2026-11-24：租约余量与连续传输复测

- `9e8f7cb` 为客户端/NAS 签名请求预留 10 秒，解决约 0.19 秒时钟差导致的中心 409 登记循环；中心校验、生产超时和确认条件未放宽。
- 相关 peerauth/client/node/integration race 与 vet 已通过，详见 [P2P 验收](P2P_ACCEPTANCE.md)。
- 正常自动路径真机复测 `bench-20261124-915c50e29d5f2542` 已完成并清理。12 次登记 POST 全部 200、请求租期约 110 秒；31 个上传全部双 Done，35 个下载全部哈希合格。
- 1 MiB 并发 1/2/4 上传和 1/2/4/8 下载取得完整样本；并发 8 上传有 4 个 `507 write_budget`，与每节点四路方向预算饱和对应。64/128 MiB 均完整读写；128 MiB 下载经历一次 circuit read 和一次 connect 后重试完成，`fallback_upgraded=0`，全部完成对象响应仍为 circuit。
- 因此 M1 从“没有有效连续基准”推进到“限定 L3”，但未标全通过。下一门是文件任务排队/准入、读取尾延迟与重复样本；详见 [P2P 验收](P2P_ACCEPTANCE.md) 和 [结构化证据](scripts/transferlab/evidence/2026-11-24-lease-margin-continuous-benchmark.json)。
