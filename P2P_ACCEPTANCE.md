# 内置 P2P：分阶段本地、Linux CI 与隔离公网验收

## 首传分片 swarm 本地闭环（2026-12-08）

- 真实 Client、Master、两台本地 Node，使用校验证书的 HTTPS、真实设备会话和在线票据。256 KiB 明文经 AEAD 划为四个 record，健康样本客户端只发送一份密文，两个节点互传合计一份；epoch 1 双 Done，解密读回 SHA-256 匹配，没有整对象 PUT。独立屏障测试确认一段节点互传成功落盘并上报 CRC 时，客户端仍有该对象的后续字节未发送。
- 隔离故障用例只让一个源的 epoch 1 分片 GET 失败。三次失败后同布局进入 epoch 2，客户端只给未完成节点补传一份密文；原确认集合及 HardUntil 不变，双 Done、明文 SHA-256 匹配。补传字节单独计账，不计入健康样本吞吐。旧 epoch Range 证明在新计划尚未提交时被 Master 拒绝；未证明、非接收者、范围篡改、过期及 Suspect 源均不能通过 secure 分片授权。
- 重启回归覆盖已有部分 staging 后继续拉取，以及已发布但回执失败后补交。方向预算并发测试验证两个各自可行的计划不能重复预留同一 Master 的上行、下行或共享中继槽位；计划预留测试不等于实测中继字节。
- 普通 HTTPS 样本的 Master 中继 payload 为 0。另有同一实现的真实 libp2p circuit 样本：在服务端从实际流连接核实 `/p2p-circuit`、TLS 和对端身份；四段客户端 PUT 与四段节点 GET 的成功 payload 各 262,276 字节，归因到 Master 的 payload 入/出各 524,552 字节，epoch 1 双 Done 与明文 SHA-256 匹配。中继数值不包括封装、控制流量或回读，不是网卡字节或 WAN 吞吐。
- 隔离 NAS 部署仍停在注册阶段，后续只读 SSH 连接关闭，归属及清理未核实；未修改远端，不把部署失败算入测速或外推 L3。#7 保持开放，未部署正式服务。见 [脱敏结构化证据](scripts/transferlab/evidence/2026-12-08-initial-shard-swarm.json)。

## 多源分片恢复限定 L3（2026-12-01）

提交 `363717a7b1e1294bd624e1101930681294d15c15` 补齐 pair 级并行、实际连接路径观测、离线 Done 保留、票据目录刷新和有界断源重试。节点先跳过持久 staging 已有的 Range；同一来源三次失败后，只有 Master 持久化失败报告才阻断同 epoch 的重复通知，新 epoch 或清理解除阻断。该修复来自真机发现：旧实现会让每条客户端 206 通知重新启动三轮失败并从头拉取，最终哈希虽正确，但重试并非真正有界。

16 MiB 的 r23 使用同一 VPS Client、会话、peer 和隔离 Master/NAS，layout/confirmations 恒为 `[2,3]`。epoch 2 共有 256 个 AEAD record 分片，客户端与 Done 节点 2 各承担 128 个，成功分片均为 circuit、`fallback=false`、`fallback_upgraded=false`。目标真实拉到 offset 2,229,346 后停止隔离源进程，随后同一失败 range 只出现三次失败：一次实际 circuit stream reset、两次 relay dial 失败，goodput 均为 0。Master 收到 `expected_epoch=2 / retry_shards=true`，epoch 3 由客户端补供缺失范围，源进程恢复后完成提交。最终恢复 595.042 秒、提交 0.008 秒、回读 4.997 秒，双 Done、原 HardUntil 和完整明文 SHA-256 全部通过；严格编排同时断言 `failed_fetch_calls=3`、`final_epoch=3`。

1 MiB 的 r25 进一步在提交后重放 epoch 1 全对象 PUT。Master 换票层返回 `ticket_http_403`，请求未到达节点，因此**不写成节点 409**；随后同一 session 的完整读回、状态查询、双 Done 和哈希均通过，排除会话失效假阳性。验收测试提交为 `3f31953f165f6153d0b2feb6696af5cc013da0d6`。r24 曾误把该 403 当成预期节点 409 而提前失败，已保留并纠正证据分类。

全部 23 个根模块包最终分组 race 与 `go vet ./...` 通过；此前高负载下的 Master/E2E 和 CLI 目录等待超时均单独复跑并保留记录。595 秒包含真实断源与重规划，不是提速证据，也不外推其它 NAS/NAT、连续文件或默认自治。三台隔离目录、本地临时凭据入口和六条 runtime 规则均已清理，permanent 规则未改；未合并 main、未部署现网。见 [脱敏结构化证据](scripts/transferlab/evidence/2026-12-01-write-shard-recovery.json)。

## 多源分片恢复 L2 执行闭环（2026-11-30）

本批实现 `write-shard-recovery-v1` 的真实执行器：客户端与 Done-source 向 pending 目标提供不同 Range，私有磁盘 staging 绑定对象/epoch/总长度/CRC，完整覆盖后仍经完整 CRC、WriteEpoch fence 和原子发布。重复 Range 幂等，冲突、重叠、跨 epoch 混用和未授权来源拒绝；分片计入容量预留，重启对账，完整发布或退休回收。没有客户端分片的目标通过既有 `PUT /objects` 授权通道启动拉取。

节点对实际落盘 Range 独立上报内容证明，Master 经 WAL 持久化；部分来源腿绑定 `SourceEpoch`，活性 `Bytes` 不能替代覆盖证明。Done-source 拉取最多三次，失败有界上报；`retry_shards` 在相同 layout、confirmations、RequiredConfirmations 和 HardUntil 下生成新 epoch，排除上一轮失败来源而不排除健康目标。新 epoch 会取消旧 source 上下文，避免晚到执行继续占用预算。

真实组件测试覆盖客户端与 Done-source 分片补全、重启后续传、纯远端供货通知、来源失败三次后重分配、Range 证明重放与冲突、退休清理及旧 epoch 取消。该证据限定为本地 L2；没有首传 swarm、指定 NAS 的 L3、持续慢链路吞吐或默认自治结论。最终测试退出码与提交信息记录于 `PROGRESS.md`，不把某次系统构建被杀或中间竞态失败擦除。

## 同布局慢路径恢复限定 L3（2026-11-29）

提交 `990d95c86beca0881eeeda8853597013871f39f9` 补齐 `write-path-recovery-v1` 的按需 circuit probe、真实 Done 快照和 post-probe 规划时间。延迟 1.5 秒的 probe 回归在旧实现上稳定复现 `invalid directional link observation`/422，刷新 probe 后 `now` 通过；没有放宽未来观测校验、生产超时、AEAD 或确认条件。全部 23 个根模块包分组 race 通过，`go vet ./...` 通过。

隔离真机 `bench-20261129-skew-sync36016m-local-bcb006270f01-r14` 使用同一进程、会话、peer 和 Client。epoch 1 为 layout/confirmations `[2,3]`，腿为 `0→2 direct`、`2→3 direct`；`avoid_paths:["direct"]` 返回 200 后，epoch 2 仍保持相同集合及原 `HardUntil`，`completed_nodes=[2]`，唯一新腿为 `0→3 circuit`。direct PUT 与 circuit PUT 均真实返回 201，`fallback=false`、`fallback_upgraded=false`；旧 epoch 1 复制随后被 409 fence。最终上传双 Done，16 MiB 明文读回 SHA-256 一致。

本轮两端用户态 TCP 代理从 64 KiB/s 起步，并在 360 秒时升至 1 MiB/s；上传 336.446 秒、下载 37.904 秒只描述该受控窗口，**不是持续慢链路吞吐或 normal 并发 8 提速证据**。成功 payload 腿是客户端向未完成节点 3 的 circuit，不是节点 2→3 circuit；当前实现还会重传完整对象，未完成 Done-source circuit 复用。两轮持续 64 KiB/s 的旧测试均在 epoch 2 双 Done 后读取超时，保留为失败，不与本轮哈希成功合并。普通读取慢路径恢复、连续并发性能及跨 Client 仍未完成。

最终源 NAS、目标 NAS 与 VPS 的 owner 隔离目录均确认不存在，本轮 VPS 端口 runtime 规则不存在，正式服务和 EasyTier 未改，未合并 main、未部署现网。见 [脱敏结构化证据](scripts/transferlab/evidence/2026-11-29-write-path-recovery.json)。

## 有效速率评分与首段慢路径边界（2026-11-26）

`4190f8b7c836994e767d9b92b6980ab490c7a699` 进一步把候选比较改为 `transferRate` 有效速率：同时考虑端点预算与历史 goodput，不再把未测 circuit 当成 0。新增 direct=1、circuit=0 的回归在旧实现上错误选 direct，修正后选 circuit；direct/circuit 同成本、direct 更快、双方未知和超预算测量仍保留 direct 平局偏好。scheduler 三轮 race 与根模块全量 race/vet 均通过。

同一 VPS 客户端和 29663/29651 配对下，`bench-20261126-3e44e6d108bdae2b` 取得完整并发 8：**8/8 双 Done，396.024 秒、0.020 MiB/s**。计划为 direct 7、circuit 11；direct 实测仅 2.7 KiB/s，后续 circuit 实测 401,265 B/s。预热上传/下载为 4.528/0.436 秒，36 个计划全部要求双确认，507=0，所有隔离目录和 runtime 规则已清理。

**这次没有提速**：上一版 normal 为 344.936 秒，严格 circuit 仍为 12.645 秒。有效评分能在测量出现后选择更优路径，却无法追回第一次慢 direct 已消耗的时间。当前瓶颈已从“排序错误”进一步收敛为“首次慢传前缺少可用路径质量与有界 optimistic fallback”，不能把本结果称为最优调度完成。下一项需要单独研究慢进展恢复，不伪造同布局换路或增加生产超时。见 [有效评分证据](scripts/transferlab/evidence/2026-11-26-effective-rate-comparison.json) 与 [前序 A/B](scripts/transferlab/evidence/2026-11-26-path-cost-comparison.json)。

## 路径成本对照与实测选路修正（2026-11-26）

`bc9419c42c87cbd46878fa6f1cd17a294fd34bf1` 将同向 direct/circuit 的排序改为先比较真实 goodput，测量相同或未知时才以 direct 作为平局偏好。修前回归证明 direct=100、circuit=200 或 direct 未知时仍错误选择 direct；修后 scheduler 三轮 race、相关整包和根模块全量 race/vet 均通过。旧恢复用例改为让 fresh circuit 测量自然过期后再期待 direct，并以 `(remote, streamID)` 元组判断实际流身份，未注入观测或改变生产 TTL。

为排除客户端位置差异，验收统一在 VPS 上运行测速客户端，NAS 为 29663/29651，预热和并发 8 均要求双 Done。纯 EasyTier 模式禁用 Master、NAS、客户端三端 P2P，18 条计划腿全部为 `https`；之前混入 direct 的 EasyTier 轮次不作为纯对照。严格 circuit 的 18 条腿全部为 circuit。

| 模式 | 预热上传 / 下载（秒） | 并发 8 上传（秒 / MiB/s） | 结果 |
| --- | ---: | ---: | --- |
| 纯 EasyTier HTTPS | 1.965 / 0.413 | 299.040 / 0.027 | 8/8 双 Done，全清理 |
| normal，旧路径排序 | 4.275 / 0.440 | 308.179 / 0.026 | 8/8 双 Done，全清理 |
| 严格 circuit | 2.993 / 0.600 | **12.645 / 0.633** | 8/8 双 Done，全清理 |
| normal，实测成本优先 | 4.305 / 0.441 | 344.936 / 0.023 | 8/8 双 Done，全清理 |

旧 normal 的同向复制腿实测 direct 仅 3.5 KiB/s、circuit 为 247–305 KiB/s；四条 direct 复制耗时 289.990–295.894 秒，而后两条 circuit 仅 2.201/2.691 秒。纯 EasyTier 的复制也拖到约 166–300 秒，说明 NAS→NAS 的直接路径是主要尾延迟来源，不是 VPS 标称带宽不足。严格 circuit 在该配对显著更快，但**不能推广成所有 NAT 下 circuit 都优于 direct**。

新排序没有带来本轮提速：首次慢 direct 可能在形成完整测量之前就拖到租约/恢复边界，后续 circuit 选择无法追回这些时间。另一轮 `35b536526b9502b8` 只完成两个并发 8 文件后退出，控制轮询日志达到 12,000 条上限；过滤 `/writes/status` 日志后，后续 `deaf77397fe20241` 取得完整 8/8。失败与成功均保留，不把日志截断当作产品错误，也不把重试通过当作性能达标。

因此本批结论是：**功能闭环和实测排序修正通过，性能目标尚未完成**。下一步需要慢进展的有界重规划/回退，而非只改路径排名。完整 A/B、旧失败及限制见 [结构化证据](scripts/transferlab/evidence/2026-11-26-path-cost-comparison.json)。direct 仍只表示非 circuit，不证明非 overlay；没有声称 EasyTier 或 circuit 在所有环境更快。

## 文件准入与全链路真机验收通过（2026-11-25）

在保留前一批未决记录的基础上，`7099f07d575e19fb321bfcc99f75c591e02fc7a7` 于 29663/29651 配对取得限定 L3 验收。专项 `bench-20261125-8e81005a0bb12244` 的并发 8 上传为 **8/8 双 Done、507=0、18.770 秒、0.426 MiB/s**；随后完整运行 `bench-20261125-634e54d5e4226d86` 使用同一源码清单 `4e67b06c6b8b100144eef91c6bc348ec6bcba6228f36e53236eddb291cdd6d27`，全部小文件档与 64/128 MiB 均闭合。

完整运行共 35 个上传全部双 Done、35 个下载全部明文哈希合格，失败为 0；36 个持久计划全部要求并确认 `[2,3]`，计划腿为 direct 70、circuit 2，实际对象响应为 **direct 97、circuit 2**，`fallback_upgraded=0`，`write_budget=0`。登记 POST 12 次全部 200，事件无丢失。批次如下，单轮结果不外推稳定性能：

| 操作 | 并发 1 | 并发 2 | 并发 4 | 并发 8 |
| --- | ---: | ---: | ---: | ---: |
| 1 MiB 上传：秒 / MiB/s | 51.860 / 0.154 | 30.682 / 0.261 | 18.414 / 0.434 | 16.374 / 0.489 |
| 1 MiB 下载：秒 / MiB/s | 25.176 / 0.318 | 11.485 / 0.697 | 5.864 / 1.364 | 3.367 / 2.376 |

| 大文件 | 上传：秒 / MiB/s | 下载：秒 / MiB/s |
| --- | ---: | ---: |
| 64 MiB | 74.947 / 0.854 | 55.805 / 1.147 |
| 128 MiB | 160.899 / 0.796 | 289.489 / 0.442 |

完整运行主体 820.205 秒、退出 0；总耗时不作为文件速度。并发 8 是两个最多四文件准入波次，不与旧的 4/8 部分批次比较吞吐。NAS 配对及 direct 为主的路径均不同于旧基线，不能据此计算 EasyTier 或 circuit 的固定倍数；direct 不证明非 overlay，尚无 EasyTier/raw-TCP 对照。

原始清理在 29651 管理 SSH 处中断，恢复时两台 NAS 先确认清理，中心再按已移除 runtime 规则标记完成清理；最终三台 owner 目录均确认不存在，runtime 规则查询 absent。未修改 NAT/DNS、EasyTier、生产超时或确认条件。完整验收事实见 [结构化证据](scripts/transferlab/evidence/2026-11-25-upload-admission-accepted.json)。文件准入与本轮小/大文件读写标为**限定 L3**；跨 Client、多块准入、重复样本和默认零配置自治仍未覆盖。

## 文件准入实现与真机未决验收（2026-11-25）

提交 `7099f07d575e19fb321bfcc99f75c591e02fc7a7` 为单个 Client 增加独立文件准入 limiter，覆盖 Reader 和挂载 `BeginStreamUpload`；超额文件在 Master 建档前等待，取消、读失败、Finish/Close 后幂等释放。修前测试证明对象 PUT 尚未释放时 8 个文件已全部预留计划；修后准入及终态三轮 race、相关整包和根模块全量 race/vet 均通过。该实现不是跨 Client 公平调度，也不覆盖多块文件的所有共享预算约束。

真机验收没有取得并发 8 全部双 Done，不能标记通过或报告修后吞吐：

| 运行 / NAS 配对 | 结果 | 判定 |
| --- | --- | --- |
| `c9bcf7a586442eb3`，29078/29156 | 35 个上传 API 成功但 0 个双 Done；36 个计划全部只确认 `[3]`，3→2 共 16 次 unknown/unavailable | 单副本，不是有效准入样本 |
| `08d602cf78615c8c`，29078/29038 | 预热双 Done，出现 direct/circuit；并发 1 为 3/8（742.244 秒） | 非收敛，owner 校验后终止并清理 |
| `2609c45f4b208d33`，29663/29651 | 并发 1/2/4 均 8/8 双 Done，批次完成时全 direct；并发 8 为 5/8（279.233 秒），后续读取及 64 MiB 上传失败 | 关键档未通过，非收敛，终止并清理 |

完成的配对运行中 `507 write_budget` 均为 0，但单副本、`422 write_no_feasible`、读取 deadline 和非收敛仍然存在，不能仅凭 507 消失推导端到端准入成功。29663/29651 的串行至四并发耗时分别为 866.068/838.083/716.523 秒，速度异常且拓扑不同于旧基线，不与旧 circuit 样本计算提速。direct 只证明非 circuit，不证明非 overlay；没有 EasyTier/raw-TCP 对照，也没有修后大文件合格结果。

部署失败轮 `42859789313d103a`、`2935d3481434c85c`、`b8c584e7956b18d9`、`c787f49eaab031cc` 未进入对象传输且均清理完成。`9c24499d4491f17c` 清理曾被 SSH banner 中断，随后按 run_id/UID/实体路径和 owner 恢复清理，三台目录均确认不存在。大载荷无落盘诊断曾以 349.041 秒完成 26,256,802 字节且哈希一致，说明管理通道缓慢，不作为对象速度。

测速工具后续增加预热双 Done 硬门槛，单副本环境不再跑完整批次；产品调度与确认策略未改。最终两轮主动终止均核对本地 owner/PID/start/cwd/exe 后执行，远端 owner 目录和 runtime 规则全部清理。完整未决证据见 [结构化记录](scripts/transferlab/evidence/2026-11-25-upload-admission-unresolved.json)。文件准入当前仅有本地 L2 证据，真机 8/8、稳定双入口、大文件、跨 Client 和多块准入仍待完成。

## 自我限速修复与真机对照（2026-11-25）

修复提交 `147ee2098632760cba837bd7bc2720e56462cd0f`，固定清单 `c7ff1b463c13b87794cbf1eaf34c77ba4d37d0644dac297ea6bb13f2de7ecddd`；修后运行 `bench-20261125-b9b42e797a0b3b96`，与 2026-11-24 的 `9e8f7cb` 基线使用同一测速驱动、双 NAS、AEAD、精确双 Done 和文件并发档。新回归在旧实现上确认授权腿被压到 100/25 B/s、Master 授权腿被压到 4096 B/s；修复后定点三轮、相关整包 race/vet、根模块全量 race/vet 均通过。

授权 BPS 现在只由配置预算、在途预留和并发份额决定；历史 goodput 仍用于选路和 `EstimatedSeconds`，但不再直接限制下一腿发送速度。独立验证器分别重算授权 BPS 与 measured-aware 估值，低速历史下的 BPS 篡改、聚合超预算和错误 ETA 仍被拒绝。客户端/节点 circuit 后改为 3 秒重探资格，复用 normal direct-first 探测，不在 payload 中 racing。

| 操作 | 修前：秒 / MiB/s | 修后：秒 / MiB/s | 完整样本 |
| --- | ---: | ---: | --- |
| 1 MiB 上传，并发 1 | 91.004 / 0.088 | 42.517 / 0.188 | 均为 8/8 |
| 1 MiB 上传，并发 2 | 43.335 / 0.185 | 29.162 / 0.274 | 均为 8/8 |
| 1 MiB 上传，并发 4 | 50.589 / 0.158 | 14.272 / 0.561 | 均为 8/8 |
| 1 MiB 上传，并发 8 | 13.331 / 不排名 | 10.009 / 不排名 | 均为 4/8、4 个预算拒绝 |
| 1 MiB 下载，并发 1 | 73.150 / 0.109 | 72.965 / 0.110 | 均为 8/8 |
| 1 MiB 下载，并发 2 | 35.671 / 0.224 | 34.933 / 0.229 | 均为 8/8 |
| 1 MiB 下载，并发 4 | 18.488 / 0.433 | 17.480 / 0.458 | 均为 8/8 |
| 1 MiB 下载，并发 8 | 12.033 / 0.665 | 10.365 / 0.772 | 均为 8/8 |
| 64 MiB 上传 | 38.804 / 1.649 | 23.656 / 2.705 | 均为双 Done |
| 64 MiB 下载 | 25.765 / 2.484 | 22.911 / 2.793 | 均哈希一致 |
| 128 MiB 上传 | 63.587 / 2.013 | 38.181 / 3.352 | 均为双 Done |
| 128 MiB 下载 | 197.071 / 0.650 | 40.220 / 3.182 | 均哈希一致 |

修前 32 个计划最低授权 BPS 为 80,754，修后 32 个计划保持在 7,077,888–16,777,216；串行小文件前多次计划均保持 16 MiB/s，不再随历史慢样本逐轮下降。两轮均有 31 个上传 API 成功且全部双 Done、4 个八并发上传预算拒绝、35 个下载全部哈希合格。修后登记 POST 7 次全 200，测速主体 379.449 秒，修前为 682.742 秒；总时长只作运行事实，不代替逐档速度。

修后 94 次对象建流与 94 次完整对象响应全部为 circuit，`fallback_upgraded=0`，没有 direct 完成样本；两端仍有 `direct_dial_failed`、`holepunch_failed` 和 Private reachability。缩短重探不等于 NAT 必然可穿透。修后没有上轮 128 MiB 下载的 response read / dial connect 错误，因此其 4.90 倍速度比包含运行路径差异，**不能全部归因于上传 pacing 修复**。本轮没有 EasyTier 或原始 TCP 对照，也不声称达到 EasyTier 速度。

最终三台 owner 目录均确认不存在，runtime 三端口规则移除并查询确认，未改 NAT/DNS、EasyTier、生产超时或确认条件。完整对照和解释边界见 [结构化证据](scripts/transferlab/evidence/2026-11-25-rate-recovery-benchmark.json)。并发 8 准入、直连未成功和单轮外推限制仍保留，M1 不标全部通过。

## 租约修复后的连续真机复测（2026-11-24）

固定源码 `9e8f7cbde0f071e3d15441455d1a1a4ea00e7853`，清单 SHA-256 `f500eef8f71f7416e6167c9b28f5631ffcb65e861c0a671ebc346870be6330bf`；有效运行 `bench-20261124-915c50e29d5f2542`。一个进程、一个 session、一个 peer、一个共享 Client，两台 NAS 为节点 2/3；每档 8 份 1 MiB，文件并发由测速队列提供。AEAD 必需，上传 API 成功后另核两台块表的精确 Done `[2,3]`，下载核对完整明文 SHA-256。声明预算是 64 MiB/s、客户端流上限 4，不是实测带宽。正常自动路径、无 mesh/LAN announce、无强制 circuit、无旧签名等待，生产超时与确认条件不变。

中心登记中间件记录 12 次 `/peers/client` POST 全部 200，实际请求租期 109.934–109.947 秒，409 为 0。测速客户端退出 0、事件丢弃 0；总共 35 个上传结果中 31 个 API 成功且全部双 Done，4 个预算拒绝；35 个下载结果全部明文哈希合格。

| 操作 | 文件并发 | 完整合格 / 总数 | 批耗时（秒） | 有效聚合 MiB/s |
| --- | ---: | ---: | ---: | ---: |
| 1 MiB 上传 | 1 | 8/8 | 91.004 | 0.088 |
| 1 MiB 上传 | 2 | 8/8 | 43.335 | 0.185 |
| 1 MiB 上传 | 4 | 8/8 | 50.589 | 0.158 |
| 1 MiB 上传 | 8 | 4/8 | 13.331 | **不排名** |
| 1 MiB 下载 | 1 | 8/8 | 73.150 | 0.109 |
| 1 MiB 下载 | 2 | 8/8 | 35.671 | 0.224 |
| 1 MiB 下载 | 4 | 8/8 | 18.488 | 0.433 |
| 1 MiB 下载 | 8 | 8/8 | 12.033 | 0.665 |
| 64 MiB 上传 | 1 | 1/1 | 38.804 | 1.649 |
| 64 MiB 下载 | 1 | 1/1 | 25.765 | 2.484 |
| 128 MiB 上传 | 1 | 1/1 | 63.587 | 2.013 |
| 128 MiB 下载 | 1 | 1/1 | 197.071 | 0.650 |

预热 1 MiB 双 Done 上传 6.474 秒、完整下载 6.239 秒。上传计时包含规划、票据、握手、限流、payload 和所需确认；下载包含读取、解密和输出，事后哈希另计。单轮结果不是稳定性能承诺。

并发 8 上传的另外四份在约 3.08 秒返回 `507 write_budget`，不能把 13.331 秒当作完整八文件吞吐。拒绝前恰有四份持久计划，每份均让节点 2/3 各承担一条上行和一条下行；下一计划会超过每节点 4 路方向上限，确认集合仍保持 `[2,3]`。这证明需要文件任务排队/准入协调，而不是放宽预算。容量、BPS 与并发目前共用该错误码，HTTP 文本单独不能区分原因。

128 MiB 下载第一块先出现 circuit response read 失败，重试后完整返回；第二块先出现 unknown dial connect 失败，随后 circuit 重试成功。最终明文哈希正确，但 `fallback_upgraded=0`。所有已完成的应用对象响应均为 circuit，未获得 direct 完成样本；不得把本轮速度称为公网直连或打洞速度。

前置编排失败不计传输样本：前三次 `ae5f9b2cb669ca31`、`b8cf146732d52ebc`、`76464de01c7f460c` 均在第二台 NAS 的 25 MiB 安装载荷阶段达到 300 秒管理 SSH 窗口，目录已按 owner 清理。无落盘诊断证明同类载荷 138.750 秒完成且 Base64/gzip 合计不足 0.4 秒，随后仅将安装管理窗口有界调整为 900 秒，未改任何对象/生产超时。第四次 `f8887d93cf05ae15` 完成安装，但本机 Python 严格拒绝测试叶证书缺少 AKID；测试 CA/叶证书补齐 SKID/AKID 后，回环、Python 公网及 curl 公网严格 HTTPS 对照通过。所有诊断与失败轮均确认清理，未关闭 TLS 验证。

最终运行三台 owner 目录均确认不存在，检查文件数为 NAS 各 43、中心 12；runtime 三端口规则移除并查询确认，既有规则未触碰。结构化事实见 [本轮验收摘要](scripts/transferlab/evidence/2026-11-24-lease-margin-continuous-benchmark.json)。连续并发 8 的排队缺口、128 MiB 读取尾延迟及单轮外推限制仍保留，不能据此把 M1 标成全部通过。

## 连续传输复核与租约请求余量（2026-11-24）

2026-11-10 基于 `8bbe121b9f165a3a284b6b21f9b84929cca8bc58` 的两轮隔离 NAS 测速没有取得可用的并发吞吐排名或大文件速度：第一轮 16 份 1 MiB 的四个文件并发档共出现 59 次 `422 write_no_feasible`，下载没有完整校验样本；第二轮 64 MiB 在已有双确认计划后只接收到 2,080,768/67,142,656 密文字节便断流，128 MiB 未取得完整计划闭环。部分 API 成功但仅一份确认的新计划没有与双副本样本合并，失败耗时和部分字节均不换算成吞吐；已完成应用流均为 circuit。原报告和失败保留在本地私有测速归档，本轮隔离资源均已清理。

登记计时取证还发现：客户端签名的 `NotAfter` 相对中心时钟约为 120.188 秒，超过中心严格的 120 秒窗口，导致 `/peers/client` 反复返回 409。测速客户端曾只在签名前等待 500ms 作为测试绕行，没有修改系统时间、中心校验或生产期限；该绕行不是产品修复。

现新增 `peerauth.RequestNotAfter`，客户端登记、释放和节点地址发布统一只请求 110 秒，预留 10 秒给轻微时钟偏差和请求传输。中心仍严格拒绝超过自身 `now+120s` 的请求；没有延长租约、放宽签名/撤销检查或改变保存确认条件。伪中心时钟落后 200ms 的回归能复现旧代码的 409 重试耗尽，修复后登记一次 POST 成功；共享 helper 同时校验请求期限严格小于中心窗口且保持 UTC。

- `go test -race -p 1 ./pkg/peerauth ./client -run 'TestRequestNotAfter|TestClientPeerRegistration' -count=3` 通过。
- 相关整包 race 首轮中 `peerauth`、`client`、`node` 分别通过；`integration/peer` 的真实 CLI 构建在测试自身两分钟期限被终止（`signal: killed`），该失败不擦除。相同源码单独复跑 `TestPeerCLIDiagnosticsResultFailure` 通过（51.817 秒），未修改构建期限或断言。
- `go vet ./pkg/peerauth ./client ./node ./integration/peer` 通过；`go test -race -p 1 ./integration/peer -count=1 -timeout=20m` 整包通过（333.844 秒）。这里的包级 watchdog 不是生产超时调整。

**修复后的代码尚未重新执行隔离 NAS 连续小文件/大文件测速，也未部署到其它测试集群。** 因此目前只能确认登记租约兼容性及本地真实组件回归，不能宣称此前的断流、规划拒绝或吞吐问题已经解决。

## 当前批次状态（2026-11-09）

当前批次的候选观测与实际 TCP 中继连接分离已完成分阶段验收，基线 `4aadbe837e760bf75e52144d5696de4e80403a44`。中心保留 TCP+QUIC 默认，主 host 保留直连和原生 DCUtR；同身份独立 QUIC 观测借主 UDP 套接字，中继两跳选具体 TCP 连接。r7 完整本机串行回归、vet、两独立模块、Linux 四项和双平台构建均通过，跨 NAS 连续两次新客户端 8 MiB AEAD 写入、双确认与完整回读、普通及严格 TCP 中继读取通过。第二客户端首次短探测拒绝后真实重探测成功，未降低确认条件。**该 NAS 配对的公网 direct/打洞仍未通过**，不称全场景公网验收或生产部署完成。结构化证据见 [2026-11-09 候选/中继分离](scripts/transferlab/evidence/2026-11-09-candidate-relay-separation.json)。

### 本批固定快照回归

- `p2p-split-r1-jd7nppnk`：真实 TCP/QUIC 接线能够构造，但本地模式把回环候选当作应等待的公网 DCUtR 地址，准备超时；定点 race 退出 1。修复只在等待条件中区分公网候选，不提高期限、不将回环标为 Public。
- `p2p-split-r2-iphg1ytd`，清单 SHA-256 `07ab0082fef2f25c6906fc953cc781919ff31596d1db454ac7c7c5c3190afaab`：14 项定点测试连续三轮 race 退出 0；真实 TCP 预约、主 UDP 同端口 QUIC 观测、辅助 host 关闭后 QUIC 直传、旧 QUIC-only 连接池拒绝且不关闭均通过。`peertransport/peerhttp/peerauth/cmd/atoll` 整包 race 退出 0（107.933 秒）。
- `p2p-split-r3-xdnug5rk`：新增真实 caller→center TCP hop 与 center→target TCP stop，加实际 connection/stream/transport 事件；空/截断/超长、DNS/circuit/零端口观测拒绝，首帧读取不合并后续大记录，失败观测不删除有效候选，Close 取消并 join 等待流。相关定点测试连续三轮 race 退出 0（35.985 秒）。这是 loopback 组件证据，不证明公网打洞或逐对象吞吐。
- `p2p-split-r4-xj1nw8z9` / `p2p-split-r5-wgknh_z7` 均退出 1：前者的新节点探测夹具没有控制面设备会话，后者在 TCP Identify 写响应后立刻 Reset，导致 QUIC 等待屏障未到达。两次失败保留，夹具修正为独立验证 TLS 控制请求及完成后 Close；不修改生产认证/超时。
- `p2p-split-r6-thklnogw`，清单 `652de759561ea31a38050971e5c2ed771d044d20a341e2ad313252df5138f56d`：连接/握手取消、成功 tunnel 在 dial ctx 取消后仍双向传 payload、续期新 Identify、候选隔离和客户端/节点未知失败探测连续三轮 race 退出 0（60.779 秒）；相关传输/client/node/master/CLI 整包 race 退出 0（579.384 秒），相关 vet 退出 0且清单未变。
- 增加 Identify 内存配额时曾错误地先 `SetService` 后 `SetProtocol`，真实 StartP2P 回归报 `stream scope not attached to a protocol`。修正顺序后 `p2p-split-scope-order-gdoug8c6` 定点三轮 race 退出 0（22.602 秒）；不能用修前 r6 的通过覆盖这个后续改动。
- `p2p-split-feedback-r1-t_gjft46`：追加响应 observer 不替换原诊断；确认成功、正确 stored size 和完整响应之后才计应用层确认吞吐，未知路径不猜测，payload 采样不被健康探测延长，客户端缓存按服务端 TTL 截止。定点三轮 race 退出 0（45.172 秒），peerhttp/client 整包两轮 race 退出 0（199.244 秒）且清单未变。
- `p2p-split-pre-final-7lnw_0_5`：peerhttp/client/master 整包 race 退出 0（457.658 秒），清单未变。未纳入正在完善的自动认证观测闭环与节点 payload 反馈测试，**不是最终整批快照**。
- `p2p-split-final-20261109-r4`：广泛 recovery/对象闭环两轮 race 退出 1（768.837 秒），旧慢进度夹具首轮在 80ms idle 窗口得到 422，第二轮通过；此夹具未启用 transfer planning，新测量接线是 no-op。相同源码随后单独三轮通过，但不据此擦掉首次失败，也未证明只有 fsync 导致。没有改 Sync、确认数、生产期限或该断言。
- 阶段生产快照 `p2p-split-final-20261109-r5`，清单 SHA-256 `8f504278e3ec688b2dab4154de639dd1ae8a8d44ad10b5676aef26b44876f487`：普通直拨使用原调用期限内的共享子预算，静默 direct 候选不再耗尽 relay 兜底时间；修前确定性失败和修后三轮 race 通过均保留，总调用/strict-path 期限不变。全根 `go test -race -p 1 ./... -count=1 -timeout=20m` 退出 0（1330.977 秒），全根 vet 退出 0；两独立原型 race 退出 0，production 原型显式 `-tags integration`。所有执行后清单一致，Darwin/Linux CLI 构建均通过。
- [Linux 四项验证 42512880074](https://github.com/is-wuyi/atoll/actions/runs/42512880074) 对应 `ci/p2p-validation-20261109-split` 预验收提交 `0ff0362f7549c7c8051d2e86ff3b4ec2c165d358`；commit tree 与 r5 固定清单逐文件一致，下载诊断的四个 `.exit` 均为 0。此提交不是开发分支最终验收或现网部署。

### 本批跨 NAS 失败与后续接线缺口（2026-11-09）

- 中心当前 EasyTier CLI 清单里 29663 已离线，改用当时在线的 29078、29156；mesh 地址仅用于管理 SSH，不进入对象 URL 或 peer 公布配置。
- 首轮 `split-20261109-7cd7833ce37a95a9` 未进入对象传输：Python/OpenSSL 严格校验拒绝测试 CA 缺少 `keyUsage`；补齐同测试密钥的 CA 扩展后原叶证书严格验证成功，未关闭认证。节点启动又因 NAS `/tmp` 挂载 `noexec` 被拒；未改 NAS 挂载或登录目录。该轮是编排失败，不计 P2P 性能。
- 第二轮 `split-20261109-79f401a2cc9b730c` 使用既有可写、可执行的 NAS `/volume1/@tmp` 下独立 owner 目录。两台安全登记、自动 TCP 公网候选和实际 TCP 预约/两端 relay 控制流均有记录；同身份辅助 QUIC 观测却在约 3–4ms 立即失败，未取得 QUIC 候选，不据 UDP 缓冲警告归因。
- 初始节点互探收到真实 circuit 成功，后来多次 3 秒探测先超时，runtime 在约 3.085 秒才复用同 circuit 连接开流。主审核对 Go 1.26.7 `net/http/transport.go:1524–1529`：拨号上下文保留 values 但以 `context.WithoutCancel` 剥离原请求 Deadline；此前仅依赖拨号 ctx 的直拨子预算不能为真实短请求留兜底时间。这是后续接线缺口，r5 的纯 runtime 预算回归未覆盖实际 HTTP 的这一契约。
- 8 MiB 加密计划写入在 10.182 秒返回 `422 no feasible write plan`，未取得对象计划、未发送对象 payload、未产生保存确认；失败保留，不计算吞吐。拒绝规划避免将未知/失败路径当作安全可用路径，但不代表传输已通过。
- 两轮目录、进程和临时 runtime 规则都已精确清理并查询确认。第二轮中心退出后命令字段消失曾触发严格清理护栏，主审再读验证原 PID 不存在后完成；未绕过 PID 重用校验。没有替换其它部署、改 NAT/DNS、停 EasyTier 或迁移数据。
- QUIC 即时拒绝的主审复现：辅助 host 错用只读黑洞检测器；新 host 初始 `Probing` 被只读模式视为 `Blocked`，公网 UDP 在实际拨号前被剔除且永远无法采样。`127.0.0.1` 不走此过滤，旧测试空过了这条政策。新增实际辅助 swarm 的 `CanDial` 验证（不向外部地址发包）修前退出 1；移除只读误用、保留默认学习器/授权后，公网 IPv4/IPv6、共享套接字与 TCP 两跳相关三轮 race 退出 0（6.686 秒）。
- HTTP 主审复现与修后：原请求的绝对期限/取消通过私有 context value 送入建立阶段，resolver、peer/ordinary 拨号与真实 TLS 握手共同受限；已建立流不绑定旧请求。控制请求清除私有数据 bounds，TLS 原配置的更短握手期限仍保留。修前真实 HTTP 回归失败；修后 peerhttp 整包三轮 race 退出 0（15.996 秒），真实 HTTP 三秒内静默 direct→relay 完整响应及第二次已连接/打洞路径复用三轮通过（23.062 秒）。首次测试错误地要求第二次也必须 fallback，随后改为核验当次实际 peer stream：首个请求必须 fallback，后续可复用已完成直连而不伪造 fallback；原失败保留。生产总期限、保存条件和内容字节未改。

### r6 完整回归与双 NAS 对象流（2026-11-09）

r6 清单 SHA-256 `25e2ef7b8bb589df06e0c0912c9bc727cd4020007e62f1b7463ea7740ea2ac24`。本机首次全根 race 退出 1（1786.031 秒）：旧 planned CLI 节点登记等待、peer CLI readiness、peer CLI 两分钟构建与闭环第二客户端目录出现失败。未放宽期限或修改断言；相同源码 planned CLI 三轮通过（38.052 秒）、P2P 集成整包独立通过（328.963 秒），随后同源码全根串行复跑退出 0（1105.759 秒）。全根 vet 与两独立原型 race 均退出 0；[Linux 四项 42518215678](https://github.com/is-wuyi/atoll/actions/runs/42518215678)（预验收 `dce641bd8279ef7a1be8e28ff6292ef6d334c264`）下载的四个退出码为 0。首次失败保留，未归因为“都是 fsync/负载”。

两个本轮独立窗口 `split-20261109-c02c1d760d95dae0`、`split-20261109-6d43d6861049cf53` 均使用当时在线 29078/29156，NAS 不填 announce。独立 Linux 取证程序绑定 r6 source，SHA-256 `719335afa16758fe1d680b8c03b290d7db9004879dcdb7f2dc960b0f2b809195`。

| 完整操作 | 窗口一 | 窗口二 |
| --- | --- | --- |
| 8 MiB AEAD 写入，两份 Done | 26.559 秒 | 23.974 秒 |
| 完整明文回读，SHA-256 一致 | 25.813 秒 | 21.710 秒 |
| NAS 上独立 client 读取完整密文，两次 | 22.398 / 21.786 秒 | 23.625 / 21.985 秒 |
| 严格 circuit 完整密文读取 | 19.007 秒 | 19.047 秒 |
| 严格 direct | 0 字节失败，6.080 秒 | 0 字节失败，6.076 秒 |

- 主审逐对象核对：持久化图 client→node2→node3 两腿均 circuit、唯一入口 node2、确认集合 `[2,3]` 且 required=2；入口 `/objects/<id>` 和目标 `/replicate/<id>` 实际认证 peer/connection/stream、完整 stored size/CRC、201 回执、commit 200 与块表两份 Done 对应，明文 readback 一致。中心控制请求不接收对象，但 relay 两跳确实搬运 payload；不是“Master 不搬运所以没经中心”。
- 两台均有自动 TCP+QUIC 公网候选和 QUIC 主 UDP 同端口观测；预约、caller hop、center stop 实际选 TCP。native DCUtR 使用 TCP/QUIC 候选但该配对未成功，不把候选、打洞尝试或中继成功算 direct 性能。
- 窗口一 live sampler 曾在 process exit 前最后日志未采齐，误写 strict circuit/direct 空结果；主审读最终完整日志另存更正，circuit 的 200/EOF/CRC 完整，direct 真正失败。原 live-sample 文件未覆盖。窗口二已修采样终止前重读，结果直接闭合。
- 窗口一第二写、窗口二第二写及第三次 fresh CLI 复试均在约 4.1 秒以 422 拒绝；仅因所有 client 入口短探测不可用，没有产生新对象确认。旧 node→node 可用观测不能替代新的 client→node 首跳。当前追加一次同绑定真实重观测，只对 `422 + write_no_feasible + 全部入口不可用` 生效，清探测缓存但不清/延寿测量，不改变 AEAD/对象几何/确认数，不增加单探针 3 秒或 metadata 30 秒期限；已有可用入口的其它硬约束失败不自动重复。
- 两窗口结束都已精确核对 owner、PID/start/cwd/exe、实体路径和 UID 清理，runtime 三规则移除并查询确认；未修改 NAT/DNS/挂载配置或其它服务。

### r7 最终限定验收（2026-11-09）

r7 固定清单 `ba7b659c53151b8eedb7366fdf77f2f4e6980597844034d0a9257eba39b27858`。新增同绑定重探测/缓存/会话/期限三轮 race 通过（13.475 秒），客户端整包 race 通过（101.143 秒）。首次本机全根 race 退出 1（1649.778 秒）：peer CLI directory 初始化、CLI 两分钟构建和 NATretry 客户端登记超时；原日志保留。未改源码、超时或断言的同清单全根串行复跑退出 0（1012.395 秒），vet/两独立原型 race 均退出 0。[Linux 四项 42524544059](https://github.com/is-wuyi/atoll/actions/runs/42524544059)（预验收 `65db76b2f61522da1832738842c0cffff411e56a`）四个下载退出码为 0；Darwin/Linux 主程序和严格绑定 r7 的取证程序均构建通过。

最终隔离 `split-20261109-426b1d92a1bdd639`（29078/29156）两次新客户端写入均按计划闭合：

| 操作 | 文件一 | 文件二 |
| --- | --- | --- |
| 8 MiB AEAD 双确认写入 | 26.375 秒 | 29.522 秒 |
| 完整明文回读且 SHA-256 一致 | 23.064 秒 | 17.071 秒 |
| 主审对象 ID | 1099511627776 | 1099511628032 |
| 权威确认集合 / 下限 | `[2,3]` / 2 | `[2,3]` / 2 |

第二文件首计划确实返回 422（Master 最终日志第 132 行），新实际健康探测后第 133 行持久化同对象图；没有重封 AEAD 或用旧测量复活失败。两文件的实际入口 `/objects/`、复制目标 `/replicate/` 各只有一条完整 201 接收流，stored size 8,392,832 字节、CRC 与权威块表一致，真实 source PeerID 对应唯一入口 node2，commit 200 后 Done `[2,3]`。节点成功后反馈的应用确认速率为 732,737 / 771,091 bytes/s，属于请求到完整确认的测量而非线速。

NAS29078 上独立客户端到29156的普通完整密文读取两次为22.483/21.878秒，严格 circuit为18.919秒；路径事实与reader/服务端实际 stream对应，CRC与长度一致。严格 direct零字节6.084秒失败，TCP/QUIC原生打洞尝试均不计成功；不扩大 direct 的验收口径。所有本轮owner目录、进程及runtime规则已核对清理，EasyTier与其它服务未更换。最终主审强断言结果和有界原始事实另存本地私有归档；公开只提交上述 [结构化验收摘要](scripts/transferlab/evidence/2026-11-09-candidate-relay-separation.json)。

快照和日志在本地私有 `.atoll-realtests` 目录保存，测试期间不修改 source；源码工作树位于 SMB，构建不在 SMB 原树执行。

## 2026-11-03 自动公网批次历史

自动公网接线已实现，隔离第三方 NAS 无手填 announce、无 NAT/DNS 修改：已确认自动公网候选、双侧 QUIC DCUtR 成功与后续同连接 stream、256 KiB/1 MiB 双副本 AEAD 完整读写，以及读中真实节点退出后的故障转移。

2026-11-03 又修复并验证了一个真实的大文件放大缺陷：活动计划写入期间，Master 仍把同一对象下发给后台节点复制，修复扫描也会向正在上传的副本触发 pull，与客户端直写争用同一慢链路。修复后 8 MiB 双副本上传首次在隔离公网完成（442 秒，两副本确认）；但同一文件的回读在两个副本上都在客户端固定 46 秒读取总期限处超时。**该读期限问题尚未修复，完整自动公网批次仍未验收。**

另有一条 8 MiB 复测的迟到日志显示中心运行态防火墙规则已到期、控制面不可达。日志尾部时间不等于上传开始时间，缺少请求开始时的规则查询；此前直接将 900 秒超时判为“TTL 已到期的夹具失效”证据不足，撤回该归因，失败记录保留。

历史预验收提交和其失败保留；随后实现已提交并推送开发分支 `62fc4dc`，TCP-only 中心默认已提交 `4aadbe8`。这些 Git 交付事实不等于完整公网验收通过；当前分离接线的限定验收见本文最前章节。历史两个 NAS 和中心的隔离目录、进程及运行态防火墙规则均已核对清理；未拆除 EasyTier、迁移数据或合并 main。

## 2026-11-08 TCP 中继对照与此前结论更正

既有隔离对照中 TCP 中继明显快于受测 QUIC 中继，但各轮含重启、缓冲/副本条件与路径差异，并非完整单变量实验。此前“416 KiB UDP 缓冲就是全部根因”“排除带宽/读取期限”的绝对结论撤回；QUIC 直连吞吐尚无可信跨独立 NAS 证据。

- QUIC 中继默认缓冲：8 MiB 双副本写入约 991 秒未完成。计量采样是读事件触发且混合两个未标明请求的计数器，不能从其序列得出逐流每十秒 128 KiB、精确 13 KB/s 或线上的有效吞吐。
- QUIC 中继缓冲 128 KiB 一轮约 147 秒完成，1 MiB 一轮约 280 秒失败。保留两次结果，不据此排除缓冲或宣判其为唯一主因。
- TCP 中继对照：8 MiB 写入 23.7–36.6 秒、一次读取 23.9 秒且 SHA-256 一致。这些完成记录不证明 mixed TCP+QUIC 连接池下预约及两端 hop 自动选 TCP。
- NAS 上有 `got 416 KiB, wanted 7168 KiB` 的 UDP 接收缓冲警告；EasyTier 的 UDP 正常，不能笼统断言运营商封 UDP，也不能由警告独自证明所有停顿/重传的原因。
- 本机 loopback 对照是约 11.3 毫秒直传和 34.4 毫秒 circuit 的 8 MiB 传输；它只说明零 RTT 条件下的该实现表现，不外推 WAN 或 NAS。

历史 `4aadbe8` 把中心默认改成 TCP-only，并只按地址筛选 TCP；主审新回归已复现：已有 QUIC 连接仍被预约复用。这一默认也削弱 QUIC 自动候选，不符合直连优先目标，当前批次已改为候选观测与真实 TCP hop 分离。**TCP 本身支持 simultaneous-open NAT 打洞，libp2p DCUtR 支持 TCP 和 QUIC；“TCP 无法打洞”的旧表述错误。** 成功依赖 NAT/防火墙，不降低保存或读取安全条件。

历史真机新二进制 TCP-only 中心、29663 单节点、performance 单副本复测：8 MiB 写入 **3.4 秒**、读取 **7.6 秒**且 SHA-256 一致。29038 当时离线；不同副本条件的这次结果不能代替双 NAS 确认与自动直连闭环验收。

## 2026-10-31 最小接线历史结论

**生产 P2P 最小接线已通过本地与 Linux CI 验收，可交付开发分支。** [Linux 完整验证 41182185516](https://github.com/is-wuyi/atoll/actions/runs/41182185516) 的根模块竞态、vet 和两个独立模块均退出 0；macOS 已提交源码快照的带取证全根竞态也退出 0（1143.411 秒）。真实 TLS、授权发现、AEAD、多块恢复、节点复制、直连/中继、同身份重启和完整 CLI 进程用例均已覆盖。历史失败、预验收提交及其修正保留在下文，不宣称所有轮次全绿。

历史目录初始化超时在最终 Linux/macOS 回归中未复现，两端阶段取证保留；其根因仍未证实，不能把这次通过表述为“目录超时已修复”。本批验收不包含公网、跨 NAS 或内核 FUSE。

本批没有部署现网、访问 NAS 创建隔离资源、迁移数据、合并 main 或修改 EasyTier。验收源码在专用 CI 分支留有预验收提交，完整批次按授权交付 `feat/admin-console`。结构化结果见 [本地与 CI 验收证据](scripts/transferlab/evidence/2026-10-31-production-p2p-local.json)；原始日志和源码清单另存私有持久归档，不提交凭据或二进制。

## 范围与基线

基线为 `cab4ed6299f13ad91b651767460fd64e10193f77`，开发分支 `feat/admin-console`。本批把独立 peer runtime、设备双身份证明、HTTPS 授权目录、客户端登记与退出、真实 TLS 数据面接入生产 Master、节点、CLI 和挂载客户端；默认关闭，显式 `-p2p`。

本报告记录本机及 GitHub Actions Linux 隔离验收。没有替换正式服务、合并 main、迁移正式数据、修改 EasyTier 或在 NAS 创建隔离资源。既有 WAN 原型结果不能当作本批生产接线的公网证明。`direct` 只表示实际连接不含 circuit，不保证非 overlay。

运行环境为 Go 1.26.7、macOS/amd64；根模块要求仍为 Go 1.26.0。源码工作区位于 SMB 挂载，测试对象、临时数据库和 CLI 子进程数据使用本地临时目录。不同命令是否通过以其退出码为准，不以子任务完成状态或日志中个别 PASS 推导全量成功。

## 安全与兼容契约

- 设备私钥、peer 私钥、内容 KEK/DEK 相互独立。数字 NodeID 不替换成 libp2p PeerID；双签绑定同一设备挑战和确切 Master HTTPS origin。
- Master 在 WAL 中持久保存 peer 配置、设备绑定、地址发布和撤销；计划写配置升级到版本 4，持久标记或配置缺失、开关不匹配时拒绝运行。用户 client peer 和访问票据不进入 WAL。
- 节点地址租期最多两分钟，每个地址集合最多 16 项；目录最多 512 个端点、8 MiB。登记/发布/释放请求仍独立限制为 64 KiB，并拒绝重复 JSON 键、别名、null 和未知字段。
- 客户端登记的 CAS 修订与授权代次分离。同会话同空间续租保留在途票据；切换、过期和退出后重新登记推进授权代次，旧票据不能复活。
- 每用户最多四个有效 client peer。正常退出有界签名释放；失败交由租期到期兜底。持久 peer 身份可以用当前修订和新签名重新登记，不被永久封死。
- HTTP 节点请求只携带短期票据。真实 SourcePeerID 从已认证连接取得，用户会话和设备凭据只发固定 Master origin。
- runtime 返回前完成协议协商。指定 direct/circuit 时校验实际连接；严格 circuit 使用独立拨号 host，禁止为了切路径关闭其它活跃上传。中继尝试、实际路径、内容完成分别记录。
- 连接数由有限资源管理器硬拒新连接，不使用会关闭活跃流的连接管理器裁剪。授权回调与负缓存有界，回调代次变化、调用取消和 runtime 关闭均拒绝陈旧授权。

## 已执行的真实组件用例

`integration/peer` 使用真实 bbolt Master、用户邀请/登录、设备挑战/双签、地址发布、目录读取、生产 runtime、证书链验证、在线访问票据和生产上传/读取逻辑。没有手工地址到 PeerID 的 resolver 表，没有 `InsecureSkipVerify` 或伪造的 TLS 请求状态。

### 完整 CLI 进程

`TestPeerCLIProcessesAndRelease` 构建带 race 检测的实际 `atoll` 二进制，依次运行：

- 离线 `auth init`、`content-key-init`；启动安全 Master 和节点；真实 CLI 登录。
- 三轮 `put/get`，共六个临时 peer 命令。每个命令结束后立即读权威目录，断言没有残留有效 client peer；每轮读回字节一致。
- 查询已发布 manifest，断言 AEAD 编码、CRC 已知和完整副本 Done。
- 同一持久客户端 peer 身份重复执行命令，验证退出后合法重新登记。
- 节点 SIGTERM 退出后以相同数据目录、NodeID、PeerID、逻辑地址重启，传输端口改变，旧文件仍可读取。Master 的显式 `-p2p-identity` 确实被使用。

首轮独立执行 `-race` 通过（97.578 秒）。后续完整回归中曾因测试辅助控制请求仅给五秒窗口，在 `/auth/invites` 超时；保留该失败，将测试辅助窗口与生产控制请求的三十秒上限对齐后重新验收。不把该超时记作网络测速或功能通过。

### 真实接收中断与 AEAD 块恢复

`TestPeerAEADRecoveryPreservesCiphertext` 使用三个真实节点、128 KiB 测试块、192 KiB 文件和明确 `MaxReplicas=1` 的夹具上限。这个上限仅为确定性安排替代节点，不改变生产调度规则。

第二块的第一个接收节点在生产 Handler 实际读取 32 KiB 后返回读错误；同目标三次完整块尝试均中断，然后由 Master 重规划到其它节点。没有预读 body 后伪造接收活性。

断言包括：

- UploadID、PlanID、Revision、内容对象、编码、长度、CRC 和 HardUntil 不变。
- 第二块 epoch 1→2、恢复次数恰为 1；第一块仍 epoch 1、只传一次。
- 失败目标被排除，副本数和必要确认数没有降低。
- 三次失败请求的实际密文前缀等于最终完整落盘密文前缀；来源是该客户端真实 PeerID。
- 每块完整 Done、落盘尺寸/CRC、KEK 解包后的逐 AEAD 记录解密，以及最终文件读回一致。
- 出站路径 reporter 与 required-direct 约束都指向真实 peer 数据面。

独立 `-race` 通过（13.015 秒）。这是块级重传，不是块内 byte-range 续传。

### 节点复制、路径与负向测试

- `TestPeerNodeReplicateDirect` 显式设置安全保护偏好，客户端并发预算为 1，实际落库传输计划必须为单入口且含节点复制腿。目标节点 ledger 必须记录 `/replicate/` 且真实源 PeerID 为该腿源节点；不能用客户端多 PUT 替代证明。
- `TestPeerDirectRoundTrip` 在立即上传和读取时要求 direct，并核对实际路径 reporter。
- `TestPeerStrictRelayCircuit` 校验真实 circuit 请求；runtime 另覆盖同 peer 的 direct 与 circuit 同时打开、两流各自双向交换字节，不互相关闭。
- `TestPeerNodeRestartSameIdentity` 关闭旧节点后重启，复用同一客户端缓存，验证地址失效后的重新发现，不使用新客户端掩盖缓存问题。
- `TestPeerPlannedAEADMultiBlock` 为 1.5 MiB 文件、1 MiB 测试块，恰好两块；逐块核对 AEAD、CRC、Done、落盘密文及解密内容。
- 错误证书被真实 TLS 拒绝；未登记来源在连接/流授权层拒绝；已登记但无票据的 PUT 到达 Handler 后 401；注销会话后请求失效。
- 明文负向先建立授权 peer stream，再发送明文 HTTP，真实外层 TLS 拒绝且 Handler ledger 不变。裸 TCP 上 Noise 拒绝仅作为不同层的旁证。

## 定点协议与并发回归

`pkg/peerauth`、`master/meta`、`master`、`client`、`node`、`pkg/peertransport` 包覆盖：双签篡改、CAS 竞争、WAL 重放、撤销、短租期、配额与退出墓碑、固定源凭据、后台和在途注册关闭、初次目录强刷、真实协议协商取消、回调替换代次、负缓存上限、连接预算与并行路径。

主审独立结果包括：Master peer 元数据 `-race` 通过（81.559 秒），Master peer HTTP `-race` 通过（41.885 秒），冻结后的 runtime `-race -count=3` 通过（14.579 秒）。这些定点结果不替代最终完整包回归。

## 回归中发现并修复的旧兼容提交窗口

第一轮完整回归中的 `TestMultiChunkPutGet` 曾在第一次提交可能成功后，重试收到 `not a staging inode`。单独重跑三次通过，但源码仍存在明确的两事务窗口：`CommitStagingFile` 已发布文件，随后 `PutOpResult` 才记录幂等结果。

新增 `TestLegacyChunkCommitRecordsReplayBeforeDurabilityFailure` 通过 post-commit 钩子确定性复现“文件已发布、幂等结果缺失”。修复后非 secure 的分块提交也把请求指纹与结果放进同一个发布事务；事务内再次判断重放，避免两个请求同时通过 HTTP 前置查询。重放仍必须经过 `EnsureDurable`，同 op 不同请求冲突。旧 secure 的精确指纹检查未放宽。

`TestCommitStagingConcurrentReplayIsAtomic` 对新建、覆盖各用八路同步起跑，验证同结果、同代次、只有一次旧对象返回、每个结果都经过持久确认，并从 WAL 重建发布与幂等记录。两组相关 `-race -count=3` 定点回归通过。

第一轮完整回归另暴露旧保护拉取的续租缺口：报告末字节时决策与验证器均禁止续租，尚未完成的校验/回执可能跨过租约；三十秒续租窗口只提前十秒判断，又短于节点十五秒进度周期。日志显示末字节报告距旧租约仅 299 微秒，节点即使收到延长答复也可能已按旧租约取消。

本批同步修正决策和验证器，末字节仍可利用已有的校验/回执余量申请一次有界续租；重复字节、零增长、到期租约、次数上限和 HardUntil 继续拒绝延期。Master 提前窗覆盖现有十五秒上报周期与十秒控制超时，并仍限制在续租窗口和一分钟以内。共享常量保持节点原有周期不变。纯函数和元数据时间线定点 `-race -count=3` 通过；真实慢传 E2E 保留原夹具和完整回执断言，`-race -count=2` 通过（79.042 秒）。

## 第一阶段：完整回归与构建记录

本节保留第二阶段修改之前的结果；这里的“最终快照”仅指第一阶段末尾快照。

第一阶段最后一轮完整根模块回归退出码为 1：旧 400 毫秒故障注入用例失败，P2P 直连用例在目录初始化阶段超时。其余根模块包全部通过，包括 Master 440.261 秒、元数据 144.833 秒、节点 31.804 秒；没有竞态检测报告。**该轮不是全根回归通过，后续成功不能抹去它。**

最终发布快照完整 `integration/peer -race` 单独通过（233.834 秒），含真实 CLI 子进程、全部负向用例和节点复制硬断言；节点整包通过（52.949 秒），旧并发上传、CRC 故障转移与多块提交定点三轮通过。各轮失败与本机完整同步延迟证据见下文，不使用定点结果覆盖完整回归的失败结论。

此前完整 `integration/peer -race` 亦通过一轮（206.567 秒）。之后统一快照回归的证书负向用例曾在 `EnableP2P` 的目录读取阶段超时，尚未进入证书断言；同快照该用例单独 `-race -count=3` 通过（24.185 秒）。各轮失败仍保留，不能以重跑抹去。

已完成的独立模块回归：

```sh
go -C prototypes/peertransport test ./... -count=1 -timeout=300s
go -C prototypes/peertransport-production test -tags integration ./... -count=1 -timeout=300s
```

两者通过。第一阶段末尾快照的 `go vet ./...` 通过；`CGO_ENABLED=0` 的 Linux/amd64 和 Darwin/amd64 CLI 均构建成功。该阶段源码清单 SHA-256 为 `59dc9b738d5b5d45d5e9acde677636e3feda8aaf60ec2a90e19ef4bdd28f5c31`，当时拟提交源码和测试逐项一致；不用于描述第二阶段增量。

构建产物 SHA-256（仅作本地构建记录，不作为源码提交标识）：

- Linux/amd64：`7b643e05286ddad3caf15c9780e303566fbfb81ff1f58f55f347a5f82ce2d2d4`。
- Darwin/amd64：`fd03b3382654ed79489236771fe7fcc08e6fb0c6df53847aa8f25898e59a4793`。

第一轮完整根模块命令为：

```sh
GOMAXPROCS=2 go test -race -p 1 ./... -count=1 -timeout=600s
```

该轮保留的失败：上述旧兼容提交窗口、CLI 夹具控制请求超时，以及 `TestProtectionFlightE2ESlowPayloadCrossesInitialLease` 失败和 Master 包总时限超时。末字节续租问题由日志和源码交叉确认后修复；Master 超时是包累计用时到达十分钟，不宣称某个测试死锁。

第一次本地快照回归另在旧 `TestGetChecksumFailover` 的损坏注入之前，等待三个完整副本超时。日志确认主副本的三次复制尝试都发生在 legacy commit 可见之前，均得到 `legacy content is not committed`；commit 最终成功，但之后没有新的复制请求，两个从副本从未收到 payload。该项不是延长 `waitDone` 能修复的测试时限问题。

节点现对“未提交”使用独立 sentinel 和最多三十秒元数据等待；拿到已提交计划后结束该等待，真实网络/内容/授权错误仍最多三次，不给大对象 payload 套三十秒总时限。回归覆盖延迟提交后两份真实副本与回执、永不提交不发 payload、普通错误保持三次，以及普通传输重试跨过等待预算仍不被截断。最终节点整包 `-race` 通过（52.949 秒）。

最后关联补跑曾在旧并发分块上传的 `/files`、`/files/chunks` 元数据请求阶段超时，CLI 用例亦曾在 `/auth/login` 超时，均发生在数据面校验之前。停止额外并行长包后，未修改代码、生产超时或断言，旧并发上传、CRC 故障转移和多块提交三项在最终快照上 `-race -count=3` 通过。全部失败日志保留，不把它们记成成功。

较早快照在续租修复落盘后主动停止，不记作完整通过。最终全根回归使用固定本地源码快照，逐文件 SHA-256 与工作树核对，`-p 1` 串行执行；包级 watchdog 改为二十分钟，仅允许完整套件执行完，不修改测试内部的租约、确认或失败条件。结果如本节记录，未获得全根稳定通过。

## 第一阶段：本机验证稳定性限制

最后串行全根回归仍出现过旧 `TestFaultStalledNodeReassignsToHealthy` 失败，以及 P2P 目录初始化超时。因此不能将本批描述为“所有完整回归轮次全绿”。旧故障用例把健康节点的整个 PUT 限为 400 毫秒，包含真实文件同步。

主审核对 Go 1.26.7 的 `internal/poll/fd_fsync_darwin.go` 与 bbolt 1.3.11：macOS 的 `File.Sync()` 实际调用 `F_FULLFSYNC`。本机同系统调用的六次独立测量为 3.442、0.378、0.345、1.775、2.278、1.847 秒；稍后四次测量又恢复到 0.018～0.025 秒，显示时变持久化延迟。普通 `fsync` 的约 0.0001 秒不代表 Go 实际使用的完整同步。该证据能解释健康节点在 400 毫秒夹具中被判超时，但不把所有目录停顿未经逐项证明都归于磁盘。

没有修改 `NoSync`、没有替换 Go 标准库、没有放宽生产网络超时或删除安全断言来获取通过。重复运行产生的真实失败与后续通过均归档。旧 400 毫秒故障用例随后在相同最终快照上独立 `-race -count=3` 通过（13.667 秒）。

目录停顿的只读调用链检查未发现明确锁回路或授权递归，但静态分析不能代替故障当时的线程栈。主审使用仅增加请求计时和三秒阻塞栈触发器的本地 overlay 运行十次直连测试，全部通过（58.037 秒），目录 Handler 耗时约 0.67～2.14 毫秒，没有触发三秒阻塞采集。该运行没有复现原停顿，**不能据此将目录超时归因为刷盘或宣布已修复**。更早一轮 overlay 使用了 `/var` 别名而未命中 Go 的 `/private/var` 实路径，不能算作带诊断取证；修正路径后已确认计时日志真实输出。

第一阶段结束时验收状态固定为“本地功能用例通过、全量稳定性仍受阻”。随后增加确定性故障、两端取证和 Linux 对照，而不是无改动地反复重跑选择最好一次。

## 第二阶段：确定性故障与两端诊断

第一阶段的完整根模块失败记录、源码清单和构建哈希保留在上文；它们只对应当时快照，不代表下面这些增量的当前源码或新构建。

`TestFaultStalledNodeReassignsToHealthy` 现在由三个节点共享同步屏障：首个实际到达 Handler 的 PUT 选定故障节点，测试确认请求在途后以 `http.ErrAbortHandler` 中止连接；该节点在本文件剩余尝试中继续失败。健康节点使用原默认超时，不再把真实持久化限定为 400 毫秒。八个文件逐个验证恢复请求明确排除故障节点、恰好一次重分配和拦截、权威块表仅有健康完整副本，以及完整读回一致。唯一节点超时失败和读取超时用例未放宽。

主审独立 `go test -race -p 1 ./client -run 'TestFault|TestProbeCache' -count=1 -timeout=240s` 通过（17.227 秒）。收紧单副本与 Done 断言后，使用 Go overlay 仅对隔离副本移除 `reassignChunk` 的 `exclude`：首个文件在 0.929 秒内以“恢复请求 exclude 应包含被拦节点”失败；原生产文件未修改，对照版本通过（7.098 秒）。这证明测试能确定性识别缺失排除名单，不依赖随机重选坏节点。

新增 opt-in `internal/peertrace`：客户端记录连接取得、DNS、TCP、TLS、请求发送、首响应字节和正文读取；Master 记录配置检查、授权、目录读库和响应写出，以独立诊断 ID 关联。诊断头不参与授权，未装 observer 时不改变请求。事件不采集查询串、请求正文、凭据、证书或原始错误文本。

真实组件夹具为每次测试保留最多 512 个阶段事件；三秒慢请求或期限错误触发最多三份、每份最多 512 KiB 的 goroutine 栈。采集关闭、上限和落盘已有竞态测试；连接拒绝、TLS 证书拒绝和 Handler 等待分别有区分阶段的测试。正式 CLI 子进程尚未装 observer，因此这些 JSON 不覆盖其所有控制请求。

带诊断的直连、错误证书和同身份重启三场景各执行五次，全部通过（156.448 秒）；15 份 JSON 中有 50 个目录客户端完成事件与 50 个服务端完成事件。客户端中位 1.450 毫秒、最大 5.924 毫秒，服务端最大 2.163 毫秒；无目录错误或慢请求栈。**这轮未复现自然目录超时，不能据此宣布其根因已消失。**

新增 `.github/workflows/p2p-validation.yml` 只在专用 `ci/p2p-validation-*` 分支 push 或手动触发：Linux/amd64、Go 1.26.7，完整根模块 race、根 vet、两个独立模块 race（第二个带 integration tag）。每步保存真实退出码和完整日志，失败后仍收集诊断，最后聚合闸门拒绝缺失或非零退出码。Actions 只有仓库读取权限，不使用私有凭据、不部署、不自动写回或开 PR。实际运行链接、失败和通过记录见下文。

## Linux 对照：已保留的失败与修正

- [运行 41180940609](https://github.com/is-wuyi/atoll/actions/runs/41180940609)，提交 `ddba3c2`：工作流在分配 runner 前被拒绝，未执行测试。原因是 job 级 `env` 不允许使用 `runner.temp`。主审初次 YAML/bash 语法检查也未覆盖这一语义；随后 actionlint 对旧版明确报错、修正版通过，改为 Prepare 步骤通过 `RUNNER_TEMP` 和 `GITHUB_ENV` 设置诊断目录。
- [运行 41181286044](https://github.com/is-wuyi/atoll/actions/runs/41181286044)，提交 `0bed2a0`：Go 1.26.7、Linux/amd64、CGO=1，完整根模块退出 1；唯一失败为既有 `TestApplyDNSOverrideProxyCache`。`integration/peer` 完整竞态通过（69.905 秒），其它生产包通过；根 vet、两个原型模块竞态均退出 0。聚合 Guard 正确拒绝，不因各步骤 `continue-on-error` 而假绿。
- 失败日志中的查询 flags 为 `0x0120`（RD+AD）。Go resolver 会继承系统 `trust-ad`，而 lab DNS 代理明确对 AD/CD 查询旁路、不缓存；旧测试错误地要求所有平台缓存命中。修正仅在两个测试文件中：真实 resolver 用例依据实际 AD 标志检查准确上游次数，新增真实 UDP 普通/AD/CD/再普通序列，证明普通查询仍缓存、安全标志原样转发且不误用普通缓存。`dnsproxy.go`、系统 DNS、代理安全策略和超时均未修改。
- 相关 DNS 竞态测试三轮通过（6.169 秒）。反向 overlay 仅允许 AD 误入普通缓存，新测试在 AD 子用例以“上游 got 1 want 3”失败，正常生产文件保持不变。提交 `054a2d5` 重新触发完整 Linux 验证，结果单独记录，不覆盖前轮失败。

首轮 Linux 产物已下载并核验四个 `.exit`、完整日志和十份真实组件诊断 JSON。目录请求客户端完成 38 次、服务端完成 38 次，最大约 2.133 毫秒，无三秒慢请求栈；正式 CLI 子进程依然不在这套 JSON 覆盖内。

## 最终验收与源码对应

[Linux 最终运行 41182185516](https://github.com/is-wuyi/atoll/actions/runs/41182185516) 测试提交为 `054a2d5ff9a64c02e5e8b5f095bc6fd341691a1f`，Go 1.26.7、Linux/amd64、CGO=1。主审下载 `p2p-diag-41182185516-1`，逐项核对四个 `.exit`、全部日志、成功的 Guard 与诊断 JSON：

| 验证 | 退出码 | 执行记录 |
| --- | --- | --- |
| Linux 根模块 `go test -race -p 1 ./... -count=1 -timeout=20m` | 0 | CI 步骤 590 秒，22 个测试包通过、1 个包无测试；完整 P2P 组件 79.176 秒 |
| Linux 根 `go vet ./...` | 0 | CI 步骤 6 秒 |
| 独立 `prototypes/peertransport` 竞态 | 0 | CI 步骤 38 秒 |
| 独立 `prototypes/peertransport-production -tags integration` 竞态 | 0 | CI 步骤 8 秒 |
| macOS 全根竞态，`GOMAXPROCS=2`、同样 `-p 1 -timeout=20m` | 0 | 总用时 1143.411 秒，完整 P2P 组件 221.063 秒 |
| macOS 最终 `cmd/transferlab` 整包竞态、根 vet | 0 | DNS 测试增量整包 7.816 秒，根 vet 通过 |

上述 CI 步骤时间包括构建/准备，不是网络传输耗时；未使用 `-short`，真实 CLI 进程测试没有跳过。

macOS 全根及双平台 CLI 构建来自精确提交 `ddba3c21ae45d9b6ca7fcdecb8ae22027d3cc671` 的本地源码快照。到 Linux 验收提交 `054a2d5` 之间只变化了 CI YAML 和两个 DNS 测试文件；340 项非测试 Go 文件及根 go.mod/go.sum 的逐项摘要完全一致，合并摘要为 `85997a7b482682554ad7d8ddbbd06b949c81490daf5e2e7f01ac1a2c216dafab`。最新 DNS 测试增量另在 macOS 整包和 Linux 全根验证，不把不同提交直接冒称同一快照。

当前验收构建 SHA-256（CGO=0，仅验证可构建，不是现网二进制）：

- Linux/amd64：`f4891a6f51fe601a778f6ca6051dae742fb43178ed35d7be1b81a489bd5c6543`。
- Darwin/amd64：`44d49d0427d1a831e2b32929300875b2a31f7be7f4a0d622cd879583b9dabce0`。

最终 Linux/macOS 各有十份真实组件阶段 JSON。目录客户端/服务端完成事件分别为 Linux 38/38、macOS 37/37；客户端最大约 2.282/6.182 毫秒，无目录错误、无三秒慢请求栈、无 race 检测报告。它们证明这两轮完整回归通过，不证明历史目录停顿根因已修复。

本批代码与验收记录交付 `feat/admin-console`；仅文档/证据的收尾提交不改变经过上述检查的生产代码。main、正式服务和 EasyTier 保持不变。

## 隔离跨 NAS 验收（2026-11-01）

在 EasyTier 网内使用独立端口、独立数据库、独立 TLS CA 和独立进程，对 `b61167e` 的生产二进制完成真实 secure + P2P 闭环。中心 `26666.et.net:29570`（peer 29573），节点 `28425/27472/29038.et.net:29571`（peer 29572，后一次重启改为 29574）。每个隔离目录带 `run_id/uid/path` 三字段 `owner.json`；停止前按 `/proc/PID/cwd` 与 uid 精确校验，未操作正式 9420/9421 服务或 EasyTier。27119、27348 离线，未猜测地址。

结构化证据见 [隔离跨 NAS 证据](scripts/transferlab/evidence/2026-11-01-p2p-nas.json)。以下时间均为端到端应用耗时，不是链路吞吐。

### 通过的场景

- 授权发现：目录返回真实 PeerID、`/dns4` 地址、绑定修订与两分钟租期；中心 relay 作为 infrastructure 发布。未认证请求 401，用户无空间头 403。
- 8 MiB 计划写（f1）：14 秒完成，节点落盘 8,392,832 字节，以 `ATCR` 开头；每条记录含 17 字节头和 16 字节认证标签，128 条共增加 4,224 字节。块表 `aead-record-v1`、CRC 已知、Done 与副本一致。
- 读回 f1：首次因中心 DNS 超时被节点 fail-closed 503；随后两次连接失败；最终 7 秒成功，SHA-256 一致。
- 连接观测：采样 GET f2 时，29038 的 peer 端口出现来自 `10.126.126.5`（本机 EasyTier 地址）的 TCP 连接。未将连接与具体 HTTP stream、对象和 payload 关联，不能把它当作上传走 direct 的证据；该地址也不能证明非 overlay。
- 多副本与故障读（f3）：`security` 档位落成两个副本且均 Done；整文件 7 秒读回一致。停掉 27472 的隔离节点后，5 秒从另一副本完整读回，字节一致。
- 同身份重启：27472 复用持久设备与 peer 密钥，目录中 PeerID `12D3KooWNE6…` 不变，地址由 `tcp/29572` 变为 `tcp/29574`；重启后的多副本文件 4 秒读回一致。但未关联具体服务节点，也未复用同一客户端缓存，不能据此证明客户端从旧地址重发现到该节点。
- 中继兜底尝试：把 28425 的公布地址改为不可达端口后，一次失败 GET 窗口内中心与该节点的 TCP 接收计数由 2,138 增至 6,327,194，支持中继确有流量；另一次 GET 用 41 秒完成且 SHA-256 一致。没有将成功请求与那个 socket/stream 关联，也没有 required-circuit 或路径 reporter，因此不能把成功请求当作严格中继验收。恢复公布地址后的新客户端 5 秒读回，同样没有记录实际路径。

### 保留的失败与限制

- 中继读取 4 次尝试中 1 次 stream reset、2 次约 50 秒超时，仅 1 次成功。这是该测试窗口的结果，不能用后来节点离线或另一时刻的 EasyTier 丢包比例给这些失败定根因。8 MiB 密文单目标 GET 的总请求期限约 46 秒，包含换票、目录/拨号及读取；未采集逐请求阶段，因此 relay 稳定性原因仍未确定。
- 单副本文件 f2 落在 29038，日志有心跳失效，保存的 GET 失败且本地输出为 0 字节；没有“节点恢复后该文件成功读回”的证据。节点随时关机是预期条件，不能据此称设备为“坏节点”，也不能把保护偏好等同固定副本保证。
- `security` 档位上传恢复收到 422 `no feasible write layout`，后续新上传获得两个完整副本。该错误只证明当时恢复规划不可行；未保存完整失败布局，不能仅按在线节点数量推断原因。
- 本轮临时防火墙规则 TTL 设为 7200 秒，到期后所有节点心跳与客户端连接同时中断，Master 在 23:26 将三节点全部判死。重新以 21600 秒 runtime 规则恢复。该事件由本批规则过期造成，不是产品缺陷；未新增 permanent 规则（前后均为 0）。
- 节点日志确有 `.et.net` DNS 解析超时，影响目录刷新、心跳与在线验票。它们只定位到这些具体请求，不代表所有 reset/timeout 都由 DNS 或网络造成；未修改 NAS 系统 DNS、hosts 或 EasyTier。

### 清理

隔离进程全部停止、四个隔离目录删除、runtime 防火墙规则移除且 permanent 计数为 0。清理前后正式 Master 9420 为 200，28425/27472 的 9421 为 200；29038 的正式节点在本轮开始前就未运行，非本批造成。

本批是 overlay 上的隔离验收，不包含公网 NAT 打洞、现网替换或正式数据迁移。

## 公网候选与证据口径复核（2026-11-01）

用户明确 NAS 随时离线/关机属于正常运行条件，全部设备均为测试用途。不能因某节点后来不在 EasyTier 表里给之前的失败定根因，也不能要求用户更改 NAS 路由器 NAT 才完成自动 P2P。中心公网 `193.134.209.37` 可作为固定 HTTPS 控制 origin 和 relay；动态 EasyTier IP 不应成为生产 P2P 公布配置。管理 SSH 使用 `.et.net` 不证明数据面使用相同路径。

第二轮曾把节点 transport 地址先改成固定 EasyTier IP，再改成各站私网 IP；这是测试编排错误，不能作为非 overlay 公网打洞验收。四副本 `four.bin` 的 AEAD 块表与整体 SHA-256 读回有有效证据；仅有完成日志、同期 netstat 公网连接、相同私网段或中继 TCP 累积字节都不能绑定具体对象 stream 的路径。另一次所谓在途停节点只有完整读回，无正字节屏障与受该请求使用的 victim 证据，不计入传输中故障验收。私网公布地址下的一次上传输出 132 秒包含 SSH 采样等待，不能作准确 PUT 耗时。后续 DNS 修改调用被用户拒绝，未执行。

源码与本机隔离对照确认：

- `pkg/peertransport/host.go` 的显式 `AnnounceAddresses` 经 `AddrsFactory` 覆盖发布集合，目录和 Identify 使用该集合。无显式 announce 时，libp2p 的地址可达性结果经 `Host.Addrs()` 间接影响发布，不能说完全没有消费。
- go-libp2p v0.50.0 的 `HolePunchAddrs()` 仍追加单观察者的公网 observed 候选；因此私网 announce 遮住发布面，不等于完全阻断 DCUtR。DCUtR 在入站中继连接触发候选交换与同时拨号，实际是否成功仍需事件与对应 stream 的连接证据。
- AutoNAT v2 使用独立随机身份回拨，而当前 `mainGate` 在安全握手/连接升级处只允许登记身份。三次本机对照均记录该确切临时身份被拒，回拨流返回 `E_DIAL_BACK_ERROR`；在测试中仅允许同一临时身份，同端点与 nonce 的回拨变为 `OK`。这确认授权闸与可达性确认机制冲突，不允许直接放开未登记数据面连接。
- 该对照只用两个 loopback runtime、库公开 `AllowPrivateAddrs` 测试选项、私有 Go overlay；生产代码和模块缓存未改。`-race -count=3` 退出 0（1.648 秒）。初次尝试覆盖模块缓存被 Go 拒绝，未执行；另一次错误预设 `E_DIAL_ERROR` 的断言失败后，按真实协议状态和精确身份证据修正。不把失败码硬推导成所有节点始终 Private。
- 首次 relay 预约错误会使 `node.StartP2P` 启动终止，后台重预约不会覆盖这个窗口。8 MiB GET 单目标总期限约 46 秒，含授权、拨号、回退和正文读取。两项都影响异常链路表现，不能单凭一次丢包采样宣称是环境原因。

第二轮五个运行中隔离进程已按 owner JSON 三字段、uid、cwd、可执行文件与开始时间精确核对后 SIGTERM，并确认退出；29570/29573/29580/29583/29590/29593 的 runtime 规则已移除，permanent 未增加。日志、owner 与 Master 数据库先保存到本地私有归档，再复核无活跃进程、无符号链接和物理路径后删除五台 NAS 与中心三个隔离目录。中心 mesh SSH 的一次超时保留，改用公网入口完成清理；本轮目录已全部清理，不触及其它测试目录。本段是复核与纠正，不是新的公网通过结果；后续应补自动公网候选、授权可达性探测及逐请求路径取证后再进行验收。

## 自动公网接线与隔离 NAS（2026-11-02）

### 架构硬约束与实现

第三方 NAS 不由用户控制，不能要求节点主人修改 NAT、端口映射、UPnP/NAT-PMP 或系统 DNS；设备随时离线是正常条件。普通节点和客户端不填 `-p2p-announce`，控制面固定到证书验证的公网中心，数据面自动发现候选、协商 DCUtR，失败后仅走授权 relay。

- 同登记身份的 dial-only AutoNAT 回拨 host 使用独立 peerstore/连接池，关闭 Identify 地址发布、无监听和对象服务；保留请求方授权、nonce、速率和资源限额，不放行未知 peer，不因探测结束关闭主数据连接。通过 libp2p v0.50.0 公开 Fx/AutoNAT 接缝保留原生可达性 tracker。
- 受信中心的真实 Identify 观测必须匹配当前 PeerID/公钥、授权代次和租期、连接、监听端口、地址族与传输类型；候选仍不是 Public 确认，不伪造多个观察者或降低全局阈值。回拨 nonce 负向、候选更新/撤销/过期、关停与部分构造失败有回归。
- CLI 默认 TCP+QUIC、公网地址政策开启；首次中心准备和 relay 预约有界重试，永久身份/授权错误立即拒绝。caller 取消约束已打开的预约流，并 join Reset 回调。
- opt-in 逐请求诊断关联实际 PeerID、connection/stream、multiaddr、请求 ID、方法和路径；dial、HTTP 正文结束、CLI 结果分别记录，保留 `path`/`fallback`/`fallback_upgraded`。JSON 只新建 0600、8192 事件/4 MiB，不采 query、body、凭据、私钥或原始错误文本。
- 主审确定性复现并修复诊断/传输的 Master 域名大小写及默认 `:443` 分类分歧。只改同源比较，不重写已签名逻辑节点地址；无效/非 HTTPS 的诊断 origin 不注入观察。修前 sentinel 回归失败、修后通过。

本地故障夹具另修失败清理与全局 `ChunkSize` 竞争：真实 worker 先取消并 join，响应 body EOF/Close 前不释放请求登记。CLI 夹具的 30 秒命令计时移到编译完成之后，构建自身的两分钟限额与命令三十秒限额均未放宽。loopback-only 组件不再监听 `0.0.0.0`，避免将本机 EasyTier/Tailscale/代理接口公布成“本地”候选；生产默认监听不变。主审真实 TCP runtime 对照确认当前 macOS 默认 reuseport 的出站端口等于监听端口，既有端口过滤没有放宽，不能外推所有平台/NAT。

### 精确源码与本地/Linux 结果

基线 `73dc7c2e71a7d2c3ac6b4e5fa0c2a0d27c9c58eb`。仅预验收分支提交：

| 提交 | Linux run | 结果与范围 |
| --- | --- | --- |
| `926bf659d748bb5d311aa98e38d9c99c022e66e9` | [41368592139](https://github.com/is-wuyi/atoll/actions/runs/41368592139) | 四项全部退出 0；尚未含同源分类/CLI 计时/读取清理补强 |
| `8cf1f319d80f4aaf85978ce1c44f3e7ff62948d9` | [41370272035](https://github.com/is-wuyi/atoll/actions/runs/41370272035) | 四项全部退出 0，含上述补强 |
| `7aa598ebbf15b028465438549fe3dbf69dc97baf` | [41374454040](https://github.com/is-wuyi/atoll/actions/runs/41374454040) | 最终代码与测试，增加纯 loopback 夹具；四项全部退出 0 |

主审把每次 Actions artifact 下载到独立新目录，逐项核对 `.exit`、完整日志和 Guard。最终 Linux `integration/peer` 为 109.217 秒，`pkg/peertransport` 10.648 秒，无 race/FAIL；仓库当前代码逐文件与最终 CI 相同，只有之后的验收文档/证据更新不在该代码测试提交内。根 Go 要求保持 `1.26.0`，工具链为 `1.26.7`。

Darwin 的固定本地快照结果不合并成全绿：

- 修正后的核心、五项故障/恢复定点、TLS 原型新观测断言、三个 NAT 真实组件定点均通过。
- 第二轮 `cmd/atoll -race` 整包退出 0（108.059 秒），`integration/peer -race` 整包退出 0（377.827 秒）；最终 loopback 夹具整包再次退出 0（253.125 秒，命令含构建共 272.799 秒）。
- 第二轮全根仍退出 1（1329.399 秒）：`TestPlannedWriteRecoverySlowProgressOutlivesLegacyTimeout` 得到 422 无可行布局；`TestPeerNATRestartSameIdentityCachedRediscovery` 旧地址拨号后目录强刷超过期限。没有 race。后者的 wildcard 本机接口污染已改为 loopback 并整包通过，未再进行最终代码全根；前者仍未定因或修复，不把 Linux 通过、孤立复跑通过当作 Darwin 全量通过。
- 第二轮 root vet 与两个独立原型模块 race 均退出 0；最初一轮存在夹具 race、CLI 构建期限和旧原型“两条观察”断言失败，原始失败与不同快照哈希保留。

2026-11-03 在包含传输所有权修复、持久化复制图回归、中继断流重试证据和回执计数竞态修正的固定快照上，完整 `go test -race -p 1 ./...` 退出 0（1081.974 秒），`go vet ./...` 退出 0，两个独立原型模块 race 也退出 0；随后仅证据口径（允许同一请求的传输层重拨）和备份夹具存活窗口再改测试文件，最终树再次完整回归退出 0（1415.503 秒），vet 退出 0，两个独立原型模块 race 退出 0。[最终 Linux 验证 41621258482](https://github.com/is-wuyi/atoll/actions/runs/41621258482)（`d2eed36980045ba8dd881eaaae9c6fe7cd275921`）四项闸门全部退出 0。此前 [41617238306](https://github.com/is-wuyi/atoll/actions/runs/41617238306) 与 [41374454040](https://github.com/is-wuyi/atoll/actions/runs/41374454040) 的通过记录保留。

第二轮曾失败的 `TestPlannedWriteRecoverySlowProgressOutlivesLegacyTimeout` 与旧地址重发现用例在完整回归中通过。`TestWriteEpochHappyPath` 的“恰一条回执”断言在修复前快照上 2/6 次失败（异步复制重报同一对象的幂等回执），已改为要求至少一条且对象/epoch 全部匹配，修正后 15/15 通过。`TestRecoverRebuildMultiChunkOrdering` 在慢盘满载的完整回归中曾报 `metabackup: 无存活节点`：夹具存活窗口仅一分钟，构造成 200 个文件超过窗口后备份器正确拒绝；改为三十分钟并在整包 race 中通过，不视为产品缺陷。

### 隔离公网与内容证据

中心使用新隔离 HTTPS origin `https://193.134.209.37:29600`，仅中心声明 TCP/QUIC 的真实公网监听；NAS 29038、29663 来自中心 EasyTier 当前清单，SSH 通过中心管理，但对象数据只使用自动公网候选和内置 relay。逻辑 HTTPS 节点名为本轮证书匹配的稳定测试名称，没有把 mesh/LAN IP 注入 peer 公布配置。

真机二进制来自 `8cf1f319` 等价的固定源码清单 `d2e7dfb7d2b259fe124736ea0093f871e7d0af618e9122222a511a803d54df88`；最终 `7aa598e` 只改本地测试监听，不改生产实现。Linux/amd64 SHA-256 `c8929bc5645085f7b15725e3632f1977a59bb2f32dbd4d1a7ddd0164d6718f44`，Darwin/amd64 `6f55e2cd633b8a64f5898d24e571ffbc9169b81f68155ebbf2eee31506e8fee6`。

- `normal256`：256 KiB，两个实际 PUT 为 circuit、`fallback=true`；权威 AEAD 块 replicas/Done 均为节点 2、3，完整 GET 内容校验一致。GET 使用已认证公网 QUIC direct，但客户端没有同请求 DCUtR 成功事件，不称为客户端打洞成功。
- `strictrelay256` 与 `strictrelay1MiB`：主动严格 circuit 的双副本上传和完整回读均通过，所有对象观察保持 `fallback=false`。strict relay 成功不意味着自动打洞成功。
- `crossnas256`：客户端实际运行在隔离 NAS 内，无手填 announce，两个 circuit PUT、完整 circuit GET 和内容校验通过；失败打洞事件如实保留。
- 独立从两台 NAS 取回 `1099511628032` 的实际密文，均 262276 字节、SHA-256 `164eaaecea33a560d53a4aea077852e997d458a84cdae7e41860580aee7cad50`；CRC32C 595829710 与块表一致。主审逐 AEAD 记录解密比对完整明文，篡改被拒绝，不以 socket EOF 或复制进度代替校验。
- 两个节点最终 runtime 诊断均有一次对应对端的 `holepunch_finished success=true`：公网 QUIC 候选分别为 `49.76.119.132:3445` 与 `161.142.150.94:24558`。双方的实际 connection ID 与随后本节点 direct dial/stream 对上，证明该轮 NAS↔NAS DCUtR 成功及连接复用；节点默认诊断未装逐对象 HTTP 观察，不能仅由这些 dial 事件绑定具体成功对象或宣称大文件复制完成。
- 读中节点退出：1 MiB 已发布文件有两个 Done。客户端先读到 512 个真实字节，再按 owner/PID/start ticks 精确 SIGTERM 29663；同对象首 GET 在原 circuit 上读失败，随后 29038 的独立连接/请求完成，最终 SHA-256 一致。客户端屏障不能证明服务端未多缓冲，但真实首请求失败与第二请求完成使本轮故障转移成立。

### 未通过的公网大文件场景

8 MiB 双副本上传已修复，读取仍受固定期限限制：

- 2026-11-02 的失败（首个 CLI 300 秒 guard 终止；100 秒诊断取消；十分钟外层复测仍有 read/reset 且未完成两个确认）保留为历史。已定位其中一个放大因素：活动计划写入期间 Master 仍下发未计划的节点复制，修复扫描也对同一副本触发 pull，与客户端直写争用慢链路。
- 修复后新增四类确定性回归（真实慢接收屏障、修复扫描不抢活动写入、显式复制腿保留、发布后修复恢复），均连续三轮 `-race` 通过；把两处所有权修复撤掉后，真实慢接收用例立即报 `duplicate data paths: pull=1`。
- 2026-11-03 隔离公网实际 CLI：8 MiB 双副本上传成功（442.19 秒），Master 权威块表为 `aead-record-v1`、replicas `[2,3]`、done `[3,2]`。同一文件回读在两个副本上都先返回 200 头，然后在客户端固定读取总期限（`30s + size/512KiB`，8 MiB 为 46 秒）超时，CLI 退出 1，未读回完整内容。
- 该读取期限是既有生产参数，本批没有为了通过而放宽。是否改为按实际字节进度续期需要单独决策与完整回归，当前记为**未解决的读路径限制**，不把上传成功当成大文件验收完成。
- 另有一轮 8 MiB 复测在中心运行态防火墙规则 TTL（7200 秒）到期后进行，节点持续 `i/o timeout` 到中心；该轮 900 秒超时是夹具失效，不计产品证据。后续轮次已恢复带 TTL 的 runtime 规则并确认心跳回池后才重跑。
- 仍不能仅按丢包采样、UDP 缓冲警告、`DirectDial`、公网 multiaddr 或暂存文件增长给失败定根因。

### 清理与交付状态

本轮两台节点及中心全部按 owner JSON 三字段、uid、真实物理路径、PID/cwd/executable/start ticks 精确核验后 SIGTERM，已退出。中心数据库、恢复材料与诊断先保存到私有持久归档，不发布凭据；删除前再次遍历 `/proc` 确认没有活跃进程占用隔离目录，再删除三个目录。29600/tcp、29602/tcp、29603/udp 的 runtime TTL 规则已移除并查询确认为不存在，未修改 permanent 或 EasyTier。27119 原有离线残留不属于本轮，未操作。

最终代码留在 CI 预验收分支，`feat/admin-console` 本轮尚未提交推送；原授权以完整可独立验收批次通过为条件，大文件和 Darwin 全量边界仍阻塞，不能自行把预验收升级为最终交付。

## 未覆盖的边界

- 只证明本轮列出的公网候选、NAS↔NAS QUIC 打洞、有限内容闭环和读故障转移，不覆盖所有 NAT 组合、TCP 公网打洞、公网地址变化或大文件稳定性。
- 未执行内核 FUSE 挂载；挂载侧仅复用同一生产客户端 transport。
- 未替换其它测试部署、迁移恢复材料或执行全损灾备演练；没有合并 main。
- 断流后的安全由既有块级重传与重规划契约负责，已经打开的流不会被透明迁移。
- 调度输入中的注入 RTT/路径只用于确定性选路，不能作为实测延迟或吞吐；没有公布网络吞吐数字。
