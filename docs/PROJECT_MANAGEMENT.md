# 项目管理与证据约定

## 唯一事实来源

- `docs/adr/`：长期技术决策。
- 设计与协议文档：当前可执行契约。
- GitHub Issues：执行任务与阻塞状态。
- GitHub Milestones：独立验收门。
- `PROGRESS.md`：发布级能力状态和下一验收门摘要。
- `scripts/transferlab/evidence/`：脱敏验收事实。

GitHub Projects 只提供工作流视图，不复制设计正文。执行状态无需每天同步到 `PROGRESS.md`；后者只在独立批次验收后更新。

## Issue 粒度与完成口径

一个 Issue 必须是可以独立验收的纵向切片，并写清目标、非目标、安全不变量、验收步骤、证据和清理要求。不能仅按修改某个模块拆成无法独立验证的任务。

代码合并不等于 Done。只有对应 PR、测试、脱敏证据、文档和清理均完成，Issue 才能关闭。Evidence 字段使用 L0–L4，与 `PROGRESS.md` 的定义一致。

## Milestones

Milestone 按结果而非日期或关闭比例划分。关闭前必须确认：开发分支已包含实现、指定测试通过、验收证据已入库、文档已更新、隔离环境已清理、剩余限制已记录。

GitHub 的 issues closed 百分比只表示任务数量，不能表示最终计划距离，也不能把不同难度的 Issue 平均成完成率。

## 当前远程入口

- [M3.1 同布局路径恢复](https://github.com/is-wuyi/atoll/milestone/1)：已完成，验收 Issue #2。
- [M3.2 恢复场景多源分片补副本](https://github.com/is-wuyi/atoll/milestone/2)：#4 已达 L1，当前为 #5 执行器，随后 #6 限定 L3。
- [M3.3 首传分片 swarm 与中继预算](https://github.com/is-wuyi/atoll/milestone/3)：#7。
- [M3.4 连续性能、普通读取与跨 Client](https://github.com/is-wuyi/atoll/milestone/4)：#8。
- [M4 自治保护生命周期](https://github.com/is-wuyi/atoll/milestone/5)。

- [Atoll Roadmap](https://github.com/users/is-wuyi/projects/2)：Evidence、Area、Status 和 Evidence link 字段已配置；#2 为 L3/Done，#4 为 L1/Done，#5 为 L2/In Progress，#6–#8 为 Todo。

#3 是 #4 的重复项，已按 duplicate 关闭，不进入 Roadmap。
