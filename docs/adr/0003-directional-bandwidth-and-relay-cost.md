# ADR-0003：方向性非对称带宽与 Master 中继成本

- Status: accepted
- Date: 2026-11-29

## Context

客户端、存储节点和 Master 都应按上行低于下行的方向性先验建模。客户端重复上传和 Master 中继都消耗稀缺上行；只比较 direct/circuit 标签或单一 BPS 会做出错误选择。

## Decision

每个端点分别维护上行、下行和并发预算，并以同方向实测 goodput 修正。direct 的成本受源上行、目标下行和实测共同约束。circuit 还必须把 Master 的下行、上行、共享中继带宽和并发纳入同一计划。

具体带宽比例不硬编码为所有设备相同数值；先验、配置预算和实测共同收敛。安全可行性之后依次优化整体完成时间、客户端与 Master 的稀缺上行消耗，以及路径稳定性。

## Invariants

- 上行预算不能用下行带宽代替，反向可达与吞吐不能互相推导。
- Master 默认不搬运正常 payload；使用 circuit 时必须计价，不能视为免费路径。
- direct 只表示非 circuit，不证明非 overlay 或一定更快。
- 路径与来源变化不得降低确认条件、内容校验或原 HardUntil。

## Consequences

调度快照和验证器需要显式表示 Master 中继资源及共享占用。缺少中继预算或可靠观测时必须保守降级，不能用 VPS 标称带宽推算实际吞吐。
