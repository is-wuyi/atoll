# ADR-0001：首传与恢复采用私有分片写入 swarm

- Status: accepted
- Date: 2026-11-29

## Context

单入边整对象 PUT 和客户端全量补写不能利用多个来源，也不能降低客户端稀缺上行。未完成副本需要由客户端和其他副本并行供货；首次上传也应允许客户端向多个节点分发不同分片，节点在客户端继续供货时彼此补全。

## Decision

首传与恢复共用调度器驱动的私有分片 swarm。调度器按目标分配来源集合、分片范围、direct/circuit、上下行预算、并发和租约，并根据真实进度进行有界重分配。客户端是一个数据源，不是必须向每个入口发送完整对象的特殊执行器；Done 副本不能成为重复写入目标，但可以成为数据来源。

先在恢复场景验证客户端与 Done 节点并行供货，再将同一模型扩展到首次上传。

## Invariants

- 只组合同一不可变对象和版本的密文分片，优先按 AEAD record 边界划分。
- 节点无需取得明文或内容密钥；不开放公共 peer 发现。
- 部分分片不能 Done。完整对象校验、原子发布和精确确认集合保持不变。
- layout、RequiredConfirmations、原 HardUntil、WriteEpoch、迟到回执 fence 和有界尝试不被换源或并发削弱。
- 失败、部分数据和快速拒绝不得换算成吞吐。

## Consequences

`UploadTargets` 与每目标单入边不能表达该模型，需要显式分片任务、持久进度和独立验证。调度器需要处理稀缺分片、慢源、断源和共享瓶颈。实现与验收记录见 `TRANSFER_PLANNING.md`、`P2P_ACCEPTANCE.md` 和 `PROGRESS.md`。
