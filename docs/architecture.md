# Dae-Wings / Daedalus 架构

Dae-Wings（内核包 `daedalus` v0.7.1）是本地主权的个人常驻代理与确定性控制面：模型提出工具调用、编辑和建议，控制面与 Harness 负责冻结契约、L0–L3 动作策略门禁、粘性污点隔离、事务 Outbox、原子备份恢复、热力学记忆、混合语义检索与审计。本文描述当前 v0.7.1 代码的职责与限制，不将摘要、测试通过或模型审查等同于形式化证明，也不构成生产就绪声明。

## 1. 信任边界与单向分层

| 层次 | 主要模块 | 权限与职责 |
| --- | --- | --- |
| 领域契约 | `src/daedalus/domain/` | 定义规格（`spec.py`）、状态机（`fsm.py`）、事件（`events.py`）、制品（`artifacts.py`）、路径规则（`pathglob.py`）和审批身份契约（`identity.py`），不承担外部 I/O |
| 基础设施 | `src/daedalus/infrastructure/` | 实现 SQLite 事件库与 Schema v9（`store/event_store.py`、`store/schema.py`）、内容寻址 `BlobStore`（`blob_store.py`）、原子持久化/写锁/撤销墓碑（`fs_atomic.py`）、Git worktree（`git_sandbox.py`）、OS 沙箱驱动（`sandbox/`）、本地向量索引（`vector_index.py`）、脱敏（`redact.py`）和系统钥匙串（`keychain.py`）；不反向依赖 `security/` 或上层 |
| 安全边界 | `src/daedalus/security/` | 写入边界（`boundary.py`）、出站 SSRF/DNS 守卫（`egress.py`）、连接器凭据隔离（`connectors.py`）、出站防泄（`outbound.py`）与一次性能力凭据代理（`secrets.py`） |
| 模型适配 | `src/daedalus/model/` | 通过零第三方 SDK 的标准库统一协议调用多供应商模型（`base.py`、`multi_provider.py`、`openai_compatible.py`、`tls.py`）；模型返回内容始终是不可信输入 |
| 应用控制面 | `src/daedalus/application/` | 身份验签（`identity.py`）、崩溃可恢复原子备份（`backup.py`）、环境预检（`preflight.py`）、模型配置与凭据管理（`model_settings.py`、`model_profiles.py`、`saved_models.py`）、服务生命周期（`service_lifecycle.py`）与受控编码 Worker（`worker.py`、`coding_worker.py`）；不反向依赖 `harness/` 或 `service/` |
| 个人代理内核 | `src/daedalus/harness/` | 运行时编排（`runtime.py`）、ReAct 主循环（`loop.py`）、L0–L3 策略与污点引擎（`policy.py`）、事务幂等 Outbox（`outbox.py`）、任务交接与防漂移（`handoff.py`）、热力学记忆与星云（`memory.py`、`memory_auto.py`、`memory_nebula.py`）、上下文治理（`context_engine.py`）、定时触发守护（`triggers.py`）、真实性核验（`verifier.py`）、主动服务与分享收件箱（`proactive_actions.py`、`proactive_sources.py`、`share_inbox.py`、`share_service.py`）、活动雷达（`radar.py`）、移动伴侣桥接（`mobile_bridge.py`）及受控工具集（`tools/`） |
| 接口与客户端 | `src/daedalus/cli.py`、`src/daedalus/service/`、`android/` | 将终端（`terminal.py`）、本地 HTTP/SSE（`app.py`、`dots_routes.py`、`model_routes.py`、`console_routes.py`）、零构建工作台与 Android 同构内核/伴侣端接入控制面；操作员与 `dwdev_` 伴侣设备严格双轨隔离（`access.py`、`access_config.py`） |

依赖方向严格保持单向无环：`domain` 仅依赖标准库与 `errors`；`infrastructure` 不反向导入 `security`/`application`/`harness`/`service`；`application` 不反向导入 `harness`/`service`。模型输出始终只表示建议，不能绕过策略门禁、扩大白名单或批准自己的外部变更。

```mermaid
flowchart TB
    CLIENT["CLI / Web 工作台 / Android 同构与伴侣端"]
    SERVICE["service/ · HTTP/SSE、双轨鉴权、启动源码清单"]
    HARNESS["harness/ · DotsRuntime、AgentLoop、Policy、Outbox、Memory、Triggers"]
    APP["application/ · Identity、Backup、Preflight、ModelSettings、CodingWorker"]
    MODEL["model/ · 零 SDK 标准库多供应商客户端"]
    SEC["security/ · Boundary、Egress、Connectors、Outbound、SecretBroker"]
    INFRA["infrastructure/ · EventStore(Schema v9)、BlobStore、fs_atomic、Sandbox、VectorIndex、Redact、Keychain"]
    DOMAIN["domain/ · Spec、FSM、Events、Identity、PathGlob、Artifacts"]

    CLIENT --> SERVICE
    SERVICE --> HARNESS
    SERVICE --> APP
    SERVICE --> SEC
    HARNESS --> APP
    HARNESS --> MODEL
    HARNESS --> SEC
    HARNESS --> INFRA
    HARNESS --> DOMAIN
    APP --> MODEL
    APP --> SEC
    APP --> INFRA
    APP --> DOMAIN
    SEC --> INFRA
    SEC --> DOMAIN
    MODEL --> SEC
    MODEL --> INFRA
    MODEL --> DOMAIN
    INFRA --> DOMAIN
```

这里的“可信”指威胁模型中的信任前提，不表示控制面无缺陷。系统依赖可信的服务账号、控制面进程、操作系统和持久化存储；事件追加约定不提供抵抗恶意数据库管理员篡改的保证。

## 2. 冻结规格与不可自改边界

[规格模型](../src/daedalus/domain/spec.py) 冻结任务目标、执行计划、写入边界与 Meta-Spec 保护规则：

- **SPEC-01 / Goal**：目标、风险等级与不可破坏约束。
- **SPEC-02 / Plan**：经 DAG 校验的节点、依赖、预期产物与尝试策略。
- **SPEC-03 / Boundary**：可写路径、只读路径、允许工具、网络策略、依赖与资源限制。
- **Meta-Spec**：控制面自身不得自行放宽的保护边界，默认保护 `domain/`、`application/`、`security/`、`model/`、`infrastructure/`、`harness/` 与核心门禁配置；`allow_gatekeeper_self_modification` 与 `allow_control_plane_self_modification` 保持为 `False`。

统一规范化摘要（[canonical.py](../src/daedalus/domain/canonical.py)）绑定规格内容与版本关系，但摘要本身不构成身份认证或授权。高风险动作与审批由 [身份服务](../src/daedalus/application/identity.py) 和 [策略门禁](../src/daedalus/harness/policy.py) 共同约束。

## 3. 状态机、Schema v9 与事件存储

### 3.1 权威状态机与事件日志

[状态机](../src/daedalus/domain/fsm.py) 是合法状态迁移的唯一声明位置。核心持久化原则是：先校验前置条件，再在单次 SQLite `BEGIN IMMEDIATE` 事务中依次追加事件并更新状态投影。

[事件存储](../src/daedalus/infrastructure/store/event_store.py) 的 `events` 表是审计与状态溯源的权威记录，按 `(aggregate_id, sequence)` 保持单调连续并支持序列完整性核验；投影表均为可重建状态视图。

### 3.2 统一 Schema v9 与伴随存储

[Schema v9](../src/daedalus/infrastructure/store/schema.py) 将原运行时按需创建的全部 8 张业务表（`harness_meta`、`mission_archive_index`、`trigger_plans`、`trigger_runs`、`commitments`、`action_feedback`、`action_executions`、`share_items`）收编入统一版本迁移管线，并内置覆盖空库与 v4–v8 历史库的幂等无损升级路径，同时为 `memories` 同键冲突检索与 `tool_outbox` 任务/状态过滤提供复合索引。

主库与伴随 SQLite 库（`mobile/mobile.db`、`radar/radar.db`）统一启用 WAL、5000 ms `busy_timeout`，在 POSIX 平台上收敛库文件与敏感目录权限至 `0o600`/`0o700`。大文本、压缩归档与工具回执由内容寻址 [BlobStore](../src/daedalus/infrastructure/blob_store.py) 负责 SHA-256 去重压缩存储，并在 [DotsRuntime](../src/daedalus/harness/runtime.py) 的低峰周期维护中按全量引用盘点安全回收孤儿对象（存在恢复日志或活跃任务时自动延期）。

## 4. 个人代理内核（Harness）

### 4.1 编排门面、有界主循环与防漂移交接

- **[DotsRuntime](../src/daedalus/harness/runtime.py)**：线程安全的个人代理运行时门面，统一协调任务生命周期、工作区排他写锁（[fs_atomic.py](../src/daedalus/infrastructure/fs_atomic.py)）、可重放 SSE 事件总线（[event_bus.py](../src/daedalus/harness/event_bus.py)）、审批放行、周期核验、Blob GC 与通道通知。
- **[AgentLoop](../src/daedalus/harness/loop.py)**：有界多轮 ReAct 主循环，受轮次、Token、墙钟时间与能力白名单约束，支持思考强度分级、运行中纠偏与结构化工具观察截断。
- **[MissionManager](../src/daedalus/harness/handoff.py)** 与 **[ContextEngine](../src/daedalus/harness/context_engine.py)**：管理任务/会话状态、跨会话进度摘要防漂移、4 级渐进上下文压缩及长文本 Blob 归档回捞。
- **[LocalDirWorkspace](../src/daedalus/harness/workspace.py)** 与受控工具集（`src/daedalus/harness/tools/`）：将用户素材隔离在只读 `sources/`、可写草稿限定在 `drafts/`，提供目录/文件操作（[filesystem.py](../src/daedalus/harness/tools/filesystem.py)）、只读检索（[sources.py](../src/daedalus/harness/tools/sources.py)）、隔离 Blob 读取（[blobs.py](../src/daedalus/harness/tools/blobs.py)）、受控联网抓取（[web.py](../src/daedalus/harness/tools/web.py)）、受控终端（[shell.py](../src/daedalus/harness/tools/shell.py)）、受控代码仓协同（[coding_repo.py](../src/daedalus/harness/tools/coding_repo.py)）与零 SDK MCP 协议骨架（[mcp_client.py](../src/daedalus/harness/tools/mcp_client.py)）。

### 4.2 非旁路策略门禁、粘性污点与事务 Outbox

- **[ActionPolicyEngine](../src/daedalus/harness/policy.py)**：按 L0（只读）→ L1（可逆本地写）→ L2（外部写）→ L3（高危不可逆）四级分级评估每次工具调用。任何读取外部网页、第三方结果或不可信来源的会话都会被贴上粘性污点标记；污点上下文自动升级高风险动作审批门槛，并阻断向全局记忆或特权偏好写入。
- **[ToolOutbox](../src/daedalus/harness/outbox.py)**：所有 L2/L3 外部或高危动作在触及外部系统前，先在同一 SQLite 事务中写入不可变意图与 `args_digest` 摘要。已执行的幂等键直接回放去重结果；崩溃遗留的 `PENDING` 意图按执行阶段诚实收敛（已启动执行则记为 `OUTCOME_UNKNOWN`，绝不静默重放）；任务取消与工具派发通过同一 `BEGIN IMMEDIATE` 事务互斥，杜绝取消与新派发并发交错。

### 4.3 四层热力学个人记忆与离线混合语义检索

- **[PersonalMemoryStore](../src/daedalus/harness/memory.py)** 实现 `working` / `episodic` / `semantic` / `procedural` 四层热力学记忆：
  - 温度 $T \in [0, 1]$ 结合重要性、间隔效应半衰期与命中次数计算，支持增量阈值写回（`min_delta`）与周期节流维护；
  - 持久层拒绝明文凭据（`assert_outbound_clean`），特权偏好需人类显式确认后才生效，受污会话不可写入全局作用域；
  - 记忆星云视图（[memory_nebula.py](../src/daedalus/harness/memory_nebula.py)）通过变更版本与数据指纹缓存避免无变更重算。
- **[SQLiteVectorIndex](../src/daedalus/infrastructure/vector_index.py)** 提供可选的离线精确余弦向量检索：`DotsRuntime` 默认按需懒加载本地编码后端（`download=False`，绝不在运行期联网下载权重），可用时融合语义与词法排序召回零字面重合相关记忆，不可用时无缝退化为离线词法检索。详见[按需检索策略](retrieval-strategy.md)与[项目记忆与检索说明](agentic-rag.md)。

### 4.4 主动服务、定时巡检、核验与跨端协作

- **[TriggerDaemon](../src/daedalus/harness/triggers.py)** 与 **[PeriodicVerifier](../src/daedalus/harness/verifier.py)**：负责 Cron/间隔/Webhook/文件监听调度、IANA 时区日程、防风暴配额、全局急停与六级真实交付核验。
- **[ProactiveActionEngine](../src/daedalus/harness/proactive_actions.py)** 与 **[ShareInboxStore](../src/daedalus/harness/share_inbox.py)**：将待办事项/提醒（`commitments`）与长期记忆解耦，提供跨任务授权分享收件箱与单遍索引简报生成（[share_service.py](../src/daedalus/harness/share_service.py)）。
- **[ActivityRadar](../src/daedalus/harness/radar.py)** 与 **[MobileBridge](../src/daedalus/harness/mobile_bridge.py)**：聚合本地/远端动态，并通过严格受限的伴侣协议与 Android 客户端协同。

## 5. 安全边界、凭据隔离与双轨鉴权

### 5.1 边界、出站与凭据防泄

- **[PathBoundary](../src/daedalus/security/boundary.py)**：写入前先校验整批路径、符号链接逃逸、依赖锁配对与 `ALWAYS_DENIED_PATHS`（含 `.env`、`.ssh`、密钥与证书文件）；`fs_list` 与目录列举同样执行敏感路径过滤。
- **[EgressGuard](../src/daedalus/security/egress.py)**：`web_fetch` 默认启用 `resolve_dns=True`，对初始请求与重定向链每一跳重跑域名白名单和解析 IP 校验（拦截回环、私网、链路本地、保留、多播与 CGNAT `100.64.0.0/10`），DNS 异常一律 fail-closed。
- **[SecretBroker](../src/daedalus/security/secrets.py)**、**[ConnectorVault](../src/daedalus/security/connectors.py)**、**[OutboundGuard](../src/daedalus/security/outbound.py)** 与 **[Redact](../src/daedalus/infrastructure/redact.py)**：服务层维护长生命周期 `SecretBroker`，强制 `CapabilityGrant` 一次性核销与过期清理；连接器凭据经 macOS Keychain（[keychain.py](../src/daedalus/infrastructure/keychain.py)）或环境变量隔离解析，并联动动态敏感值集合，在事件落盘、日志脱敏与模型出站全链路拦截明文私钥块、`dwdev_` 令牌与自定义 API Key。详见[凭证存储](model-credential-storage.md)。

### 5.2 审批身份与操作员/设备双轨访问控制

- **[OwnerRegistry](../src/daedalus/application/identity.py)**：使用用途隔离的 HMAC-SHA256 校验审批主体、角色与撤销状态；一旦登记过主体或开启强制身份模式，高风险 Outbox 审批与移动端动作审批均不得退回无验签宽松模式。
- **[AccessControl](../src/daedalus/service/access.py)**：将访问主体严格拆分为全权操作员与受限 `dwdev_` 伴侣设备。设备令牌仅可访问移动端白名单接口，逐项校验授权能力位与 `device_id` 身份绑定，具备默认 TTL、安全轮换与独立撤销墓碑（`.service/revoked_devices.json`）。
- **Android 端安全边界**：配对深链（`daewings://pair`）必须先通过协议与地址白名单校验并弹出模态确认；内置 WebView 禁用 `file://` 及本地文件直接访问；伴侣令牌仅存于 `EncryptedSharedPreferences`，失败时安全清空并引导重新配对；网络安全配置默认禁止公网明文 HTTP。

## 6. 执行隔离与预检诚实声明

[隔离驱动选择](../src/daedalus/infrastructure/sandbox/probe.py) 与 [环境预检](../src/daedalus/application/preflight.py) 依据宿主机真实能力与 `BoundarySpec` 策略选择驱动；显式请求的隔离级别不可用时拒绝，不静默降级。

| 驱动 | 实现位置 | 已实现机制与必须保留的限制 |
| --- | --- | --- |
| `host-process` | [host.py](../src/daedalus/infrastructure/sandbox/host.py) | worktree、净化环境、部分 rlimit、超时与进程组清理（[process.py](../src/daedalus/infrastructure/process.py)）；**不提供内核级文件系统、网络或进程隔离** |
| `seatbelt` | [seatbelt.py](../src/daedalus/infrastructure/sandbox/seatbelt.py) | macOS Seatbelt profile，限制写出范围并支持运行期禁网；不保证宿主读保密，不支持域名级 allowlist |
| `container` | [container.py](../src/daedalus/infrastructure/sandbox/container.py) | 容器只读根、受限挂载、权限与禁网参数、定向回收；`probe_for_network(ALLOWLIST)` 如实报告当前容器网络驱动不支持域名级白名单，可用性探测不等于逃逸防护验收 |

## 7. 崩溃恢复、原子备份与启动完整性

- **[原子备份与恢复](../src/daedalus/application/backup.py)**：使用 SQLite 在线备份 API 快照主库及全部伴随库/目录（`mobile.db`、`radar.db`、`mobile_devices.json`、`blobs/`、`.dots_pending/`），对全部受管表执行内容变更感知与逐文件 SHA-256 校验；恢复阶段先核验写锁与撤销墓碑（损坏即 fail-closed）、在隔离暂存区完成外部动作围栏与完整性校验，再经 `.restore-journal.json` 执行崩溃可回滚切换，服务启动时自动调用 `reconcile_interrupted_restore()` 清理中断现场。
- **[服务生命周期](../src/daedalus/application/service_lifecycle.py)** 与 **[服务控制](../src/daedalus/service/control.py)**：正常退出在安全边界停车并保留断点；重启只做孤儿状态对账与提醒，不静默重放未确认外部动作。详见[服务控制](service-control.md)与[运维手册](runbook.md)。
- **[启动源码清单](../src/daedalus/service/startup_manifest.py)**：服务启动时核对核心安全、存储、Harness 与路由模块完整存在并计算源码 SHA-256 摘要，缺失即失败关闭。

更多实现取舍与演进边界见[设计决策](design-decisions.md)与[路线图](roadmap.md)。
