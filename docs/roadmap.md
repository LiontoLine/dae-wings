# Dae-Wings / Daedalus 路线图

本文区分当前 v0.8.2 已落地能力、已识别工程边界以及下一阶段演进方向，不以单次测试计数或模型输出替代独立验证与部署安全验收。

设计原则：先保障安全边界、崩溃可恢复性与审计可追溯性，再扩展自动化能力与生态接入；不以放宽门禁换取功能交付速度。

## 1. 当前已实现能力（v0.8.2）

| 能力领域 | 当前实现 | 关键源码入口 | 适用边界 |
| --- | --- | --- | --- |
| 领域契约与 FSM | 冻结规格、DAG 校验、显式状态机、不可自改 `MetaSpec` | [spec.py](../src/daedalus/domain/spec.py)、[fsm.py](../src/daedalus/domain/fsm.py) | 摘要绑定内容，不替代人工审批或部署验收 |
| 事件存储与 Schema v9 | 追加式 `events` 日志、Schema v9 统一收编全部 8 张 Harness 业务表、v4–v8 幂等迁移、高频复合索引 | [event_store.py](../src/daedalus/infrastructure/store/event_store.py)、[schema.py](../src/daedalus/infrastructure/store/schema.py) | 依赖可信本地存储，不抵抗恶意管理员篡改 |
| 内容寻址存储与 GC | SHA-256 去重压缩 `BlobStore`、全量引用盘点与低峰安全 GC（恢复/活跃任务期自动延期） | [blob_store.py](../src/daedalus/infrastructure/blob_store.py)、[runtime.py](../src/daedalus/harness/runtime.py) | 需在持有工作区写锁且无活跃任务窗口下回收 |
| L0–L3 门禁与事务 Outbox | 四级风险评估、粘性污点隔离、幂等 `tool_outbox`、任务取消事务互斥、崩溃不重放 | [policy.py](../src/daedalus/harness/policy.py)、[outbox.py](../src/daedalus/harness/outbox.py) | 无法覆盖非受控外部进程绕过控制面的直接操作 |
| 出站 SSRF 与凭据防泄 | `web_fetch` 重定向逐跳校验与 DNS fail-closed、`ConnectorVault` Keychain 集成、长生命周期 `SecretBroker` 一次性授权、双向脱敏补盲 | [egress.py](../src/daedalus/security/egress.py)、[connectors.py](../src/daedalus/security/connectors.py)、[secrets.py](../src/daedalus/security/secrets.py)、[outbound.py](../src/daedalus/security/outbound.py)、[redact.py](../src/daedalus/infrastructure/redact.py) | 规则与动态登记降低泄密风险，但不替代人工保密审查 |
| 热力学记忆与混合语义检索 | 四层热力学温度记忆、增量维护与节流、染毒全局作用域隔离、星云缓存、按需懒加载离线向量检索（无依赖平滑退化） | [memory.py](../src/daedalus/harness/memory.py)、[memory_nebula.py](../src/daedalus/harness/memory_nebula.py)、[vector_index.py](../src/daedalus/infrastructure/vector_index.py) | 本地语义编码依赖可选 `retrieval` 扩展与预置模型文件，离线默认零下载 |
| 主动服务与跨端伴侣 | 定时巡检与真实交付核验、事项/提醒三态分离、分享收件箱、成果雷达、`dwdev_` 双轨权限隔离、Android 同构独立内核与安全配对 | [triggers.py](../src/daedalus/harness/triggers.py)、[verifier.py](../src/daedalus/harness/verifier.py)、[proactive_actions.py](../src/daedalus/harness/proactive_actions.py)、[access.py](../src/daedalus/service/access.py) | Android 端 JVM 单测需在具备 JDK 17 + Android SDK 的 CI 环境运行 |
| 崩溃可恢复原子备份 | 在线 SQLite 快照、全受管表内容变更感知、伴随库 SHA-256 校验、撤销墓碑 fail-closed、`.restore-journal.json` 中断自动回滚 | [backup.py](../src/daedalus/application/backup.py)、[fs_atomic.py](../src/daedalus/infrastructure/fs_atomic.py) | 备份恢复拒绝并发写锁并强制围栏历史外部动作 |
| 隔离探测与受控编码 | `host-process` / `seatbelt` / `container` 能力探测、诚实网络策略上报、结构化 `coding_repo` 编码与提交树校验 | [probe.py](../src/daedalus/infrastructure/sandbox/probe.py)、[container.py](../src/daedalus/infrastructure/sandbox/container.py)、[coding_worker.py](../src/daedalus/application/coding_worker.py) | `host-process` 无内核隔离；域名级容器网络 allowlist 尚未实现 |

完整职责边界见[架构](architecture.md)与[设计决策](design-decisions.md)。

## 2. 近期演进方向（P2 规划）

### 2.1 运行时模块化减重与异常处理收口

- 将 `DotsRuntime`、路由层（[dots_routes.py](../src/daedalus/service/dots_routes.py)）、`AgentLoop` 与多源证据采集器（[proactive_sources.py](../src/daedalus/harness/proactive_sources.py)）按子域拆分为更低复杂度的协作组件，保持对外公共 API 与确定性等价基准（`scripts/benchmark_equivalence.py`）零退化。
- 将非致命路径中的静默异常收敛为结构化诊断日志，保持信任边界路径严格 fail-closed。

### 2.2 零构建前端原生 ES Modules 与严格 CSP

- 在坚持零前端构建工具与零外部 CDN 约束下，将 `src/daedalus/service/static/dots.js` 拆分为原生 ES Modules，收敛 DOM 拼接渲染为安全节点构造。
- 为工作台 HTML 响应启用 `script-src 'self'` 内容安全策略，并将静态前端资产纳入 `MetaSpec` 防自修改受保护路径。

### 2.3 自动记忆与上下文治理深化

- 扩展 [memory_auto.py](../src/daedalus/harness/memory_auto.py) 对长文本消息中显式偏好声明的提取能力，引入主题键归并使同主题冲突习惯自动单活演化。
- 优化单轮超长输入的首尾保真与按需 Blob 读取回退，并进一步降低授权 Blob 集合检索开销。

### 2.4 跨平台凭据后端、严格类型门禁与隔离透明度

- 在保持可信路径零重型第三方 SDK 前提下，规划 Windows/Linux 跨平台安全凭据持久化契约与可选静态加密方案。
- 渐进推动 `domain/` 与 `security/` 达到 `mypy --strict` 零错误并接入 CI 门禁。
- 持续保持预检与运行报告对真实隔离驱动能力（尤其是容器网络 allowlist 与宿主机进程限制）的诚实披露。

### 2.5 Phase 5.5：外部协作交付闭环与声明式 MCP 接入

- 基于既有 [channels/](../src/daedalus/harness/channels/base.py) 与事务 [ToolOutbox](../src/daedalus/harness/outbox.py) 打通外部协作通知渠道（优先飞书：正文摘要绑定审批、远端回执对账、崩溃不重放）。
- 基于 [mcp_client.py](../src/daedalus/harness/tools/mcp_client.py) 提供声明式零 SDK MCP 工具加载配置，默认套用外部写风险级别与强制污点继承。

## 3. 长期后置边界

以下能力不会先于基础安全、恢复与单机确定性前提提前开放：

- **分布式多机调度与跨主机锁**：当前 `WorkspaceWriterLock` 与 SQLite WAL 面向单机本地主权部署，不直接等同于分布式一致性协议。
- **无人值守自修改控制面**：始终维持 `MetaSpec` 的 `allow_gatekeeper_self_modification = False` 与 `allow_control_plane_self_modification = False`。
- **无人值守资金或不可逆高危自动执行**：所有外部变更与高危操作必须保持明确人工确认与审计留痕。

## 4. 维护约定

- 区分“功能实现”“离线回归通过”“独立隔离盲测通过”“部署安全验收通过”，不混用指标。
- 变更安全边界、持久化表结构或核心模块清单时，同步更新 [backup.py](../src/daedalus/application/backup.py)、[startup_manifest.py](../src/daedalus/service/startup_manifest.py) 与对应文档。
- 详见 [运维手册](runbook.md)、[服务控制](service-control.md) 与 [CONTRIBUTING.md](../CONTRIBUTING.md)。
