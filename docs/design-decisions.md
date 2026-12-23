# 设计决策与实现边界

本文说明 Dae-Wings / Daedalus v0.7.1 当前实现中的关键架构取舍与能力边界。它不是安全认证报告，也不替代源码、持久化契约或目标环境的部署评审。整体结构见[架构](architecture.md)，后续规划见[路线图](roadmap.md)。

## 1. 模型提供建议，控制面与 Harness 决定状态与副作用

**选择**：模型客户端统一放在 `src/daedalus/model/` 的零 SDK 标准库传输层后方，所有模型返回均视为不可信输入；合法状态迁移由 FSM 声明，所有工具调用统一经过策略引擎与工具执行器，无旁路通道。

**理由**：把模型生成内容与执行权限、状态迁移彻底分离，防止提示词注入或模型幻觉直接越权写入文件或触发外部副作用。

**边界**：确定性控制面不代表模型输出准确，也不能替代人工对高风险外部变更的最终判断。

实现：[状态机](../src/daedalus/domain/fsm.py)、[策略引擎](../src/daedalus/harness/policy.py)、[工具执行器](../src/daedalus/harness/tools/registry.py)。

## 2. 事务性幂等 Outbox 与任务级取消互斥

**选择**：L2/L3 外部或高危动作先在 SQLite `BEGIN IMMEDIATE` 事务中写入不可变意图、参数摘要与审计事件，再进入审批或执行；任务取消与工具派发共享同一数据库事务互斥锁。

**理由**：SQLite 事务无法覆盖远程 HTTP/外部系统。显式拆分 `AWAITING_APPROVAL`、`PENDING`、`EXECUTED`、`REJECTED`、`FAILED` 与 `OUTCOME_UNKNOWN`，才能在进程崩溃后诚实对账而不重复发送外部消息。

**边界**：已跨过执行起点但崩溃的外部动作记为 `OUTCOME_UNKNOWN`，必须由人工核对外部状态后再决定，系统绝不静默重放。

实现：[事务 Outbox](../src/daedalus/harness/outbox.py)、[任务交接](../src/daedalus/harness/handoff.py)、[运行时门面](../src/daedalus/harness/runtime.py)。

## 3. 粘性污点隔离与记忆防投毒

**选择**：一旦会话接触外部网页、第三方检索或未验真外部输入，即贴上粘性污点标记；污点会话升级敏感工具风险级别，且禁止向全局记忆作用域或特权偏好层写入。

**理由**：日常代理高频阅读外部网页和转发资料，若不隔离输入可信度，外部内容中的隐式指令可能污染长期个人偏好或触发未授权外发。

**边界**：污点隔离是确定性防线，但不构成形式化信息流安全证明；经人工显式确认的偏好才会激活为可信规则。

实现：[策略门禁](../src/daedalus/harness/policy.py)、[热力学个人记忆](../src/daedalus/harness/memory.py)、[自动记忆维护](../src/daedalus/harness/memory_auto.py)。

## 4. 四层热力学温度记忆与可选离线向量检索

**选择**：记忆按 `working` / `episodic` / `semantic` / `procedural` 四层存储并计算实时温度，采用增量阈值写回与周期节流维护；向量检索默认按需懒加载（`download=False`），无可选依赖时无缝退化为离线词法检索。

**理由**：消除每轮对话的全表温度写放大，同时保证零外网、零权重下载环境下开箱即用；具备本地编码后端时则自动获得跨表述语义召回能力。

**边界**：向量检索仅作召回排序增强，不放宽污点默认过滤或未验真特权记忆隔离；向量库 `memory_vectors.sqlite` 为可重建投影，不是权威状态源。

实现：[个人记忆](../src/daedalus/harness/memory.py)、[记忆星云](../src/daedalus/harness/memory_nebula.py)、[本地向量索引](../src/daedalus/infrastructure/vector_index.py)。

## 5. 统一 Schema v9、内容寻址 Blob 与崩溃可恢复备份

**选择**：将全部 8 张 Harness 业务表纳入统一 Schema v9 迁移体系；大文本与工具结果经内容寻址 `BlobStore` 去重压缩并在低峰安全回收；备份恢复使用 SQLite 在线备份 API、全受管表内容变更感知、暂存区预验证与 `.restore-journal.json` 中断自动回滚。

**理由**：避免业务表游离于版本迁移与备份感知之外；避免简单拷贝 WAL 文件导致撕裂副本，并确保备份恢复中任意节点崩溃都可自动回滚而非留下混合残局。

**边界**：历史备份恢复出的待执行外部动作会被自动围栏为待人工核对，且已吊销设备墓碑文件损坏时直接失败关闭拒绝恢复。

实现：[Schema v9](../src/daedalus/infrastructure/store/schema.py)、[BlobStore](../src/daedalus/infrastructure/blob_store.py)、[原子备份恢复](../src/daedalus/application/backup.py)、[原子文件与写锁](../src/daedalus/infrastructure/fs_atomic.py)。

## 6. 出站 SSRF Fail-Closed 与凭据最小暴露

**选择**：`web_fetch` 默认启用域名解析 IP 校验并对重定向链每一跳复检，DNS 解析异常一律 fail-closed；服务层维护长生命周期 `SecretBroker` 强制授权一次性核销并联动动态脱敏集合；连接器凭据经系统钥匙串或环境变量隔离解析，不向模型上下文或事件日志回显明文。

**理由**：单次初始 URL 检查会被 3xx 重定向或 DNS 失败绕过；自定义模型 Key 缺乏固定前缀，唯有运行期动态登记才能在事件脱敏与出站扫描两道关口可靠拦截。

**边界**：脱敏与出站拒绝大幅降低误泄风险，但不能替代操作员对待处理工作区和远端模型端点的保密判断。

实现：[出站守卫](../src/daedalus/security/egress.py)、[抓取工具](../src/daedalus/harness/tools/web.py)、[凭据代理](../src/daedalus/security/secrets.py)、[连接器凭据库](../src/daedalus/security/connectors.py)、[出站检查](../src/daedalus/security/outbound.py)、[脱敏模块](../src/daedalus/infrastructure/redact.py)。

## 7. HMAC 审批身份与操作员/设备双轨隔离

**选择**：高风险审批通过用途隔离的 HMAC-SHA256 绑定主体、角色与签名对象；HTTP 访问控制将全权操作员与 `dwdev_` 伴侣设备严格隔离，设备令牌仅限移动端白名单端点并校验能力位、设备身份绑定、有效期与轮换撤销墓碑。

**理由**：防止单台移动伴侣设备令牌泄露后横向接管主机控制台、修改模型凭据或自批高风险动作。

**边界**：HMAC 属于共享密钥认证，控制面持有验签密钥，不提供第三方不可否认性；一旦登记过 Owner 或开启强制身份模式，系统拒绝退回无验签宽松模式。

实现：[身份服务](../src/daedalus/application/identity.py)、[双轨访问控制](../src/daedalus/service/access.py)、[路由层](../src/daedalus/service/dots_routes.py)。

## 8. 诚实探测隔离能力，不以配置名承诺安全

**选择**：按宿主机真实能力与 `BoundarySpec` 策略选择 `host-process`、`seatbelt` 或 `container`；显式请求不可用的隔离级别或不支持的网络白名单模式时明确拒绝，不静默降级。

**理由**：Git worktree 与本地目录边界只能约束受控工具路径，不等于内核级进程或网络隔离；诚实暴露能力限制是安全控制面的基本前提。

**边界**：`host-process` 无内核隔离；Seatbelt 与当前容器驱动均不支持域名级运行期网络 allowlist；可用性探测不等于目标生产环境的逃逸防护验收。

实现：[驱动契约](../src/daedalus/infrastructure/sandbox/base.py)、[探测选择](../src/daedalus/infrastructure/sandbox/probe.py)、[容器驱动](../src/daedalus/infrastructure/sandbox/container.py)、[环境预检](../src/daedalus/application/preflight.py)。

## 9. 零 SDK 可信路径与四端同构兼容

**选择**：模型客户端、MCP 协议骨架与核心控制面仅依赖 Python 标准库（`urllib`、`sqlite3`、`hmac` 等），FastAPI 模型字段列表约束统一经 `_pydantic_compat.py` 适配 Pydantic v1/v2，前端采用零构建原生静态资产。

**理由**：降低供应链攻击面，确保同一套 `daedalus` 确定性引擎可以直接打包进 macOS/Windows/Linux 独立桌面包与 Android Chaquopy APK（`pydantic==1.10.22`）。

**边界**：零构建与轻量依赖优先保证可控性与四端一致性，复杂前端模块化与可选语义模型仍按渐进路线演进。

实现：[多供应商客户端](../src/daedalus/model/multi_provider.py)、[Pydantic 兼容层](../src/daedalus/service/_pydantic_compat.py)、[启动源码清单](../src/daedalus/service/startup_manifest.py)。
