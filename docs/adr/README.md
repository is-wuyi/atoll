# 架构决策记录

ADR 记录会影响多个批次、且推翻成本较高的决定。普通 bug、临时测速方法和实现细节不建立 ADR。

每篇只保留：

- Context：当时的问题与约束；
- Decision：确定的方向；
- Invariants：实现和验收不得削弱的条件；
- Consequences：成本、限制和后续工作；
- Status：`accepted` 或 `superseded by ...`。

ADR 不复制协议全文。可执行契约由对应设计与验收文档持续维护；执行状态查 GitHub Issues，能力进度查 `PROGRESS.md`。推翻旧决定时新增 ADR 并标记旧文件被取代，不改写当时的历史背景。
