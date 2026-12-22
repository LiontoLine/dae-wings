# Dae-Wings / Daedalus 项目导航

## 从这里开始

| 目标 | 入口 |
| --- | --- |
| 理解用途、安装并启动本地工作台 | [README.md](README.md) |
| 查看最新修复、版本演进与结果边界 | [CHANGELOG.md](CHANGELOG.md) |
| 查找使用和架构文档 | [docs/README.md](docs/README.md) |
| 配置本地模型连接 | [模型设置](docs/model-settings.md)与[凭证保存](docs/model-credential-storage.md) |
| 启停服务、处理断点与备份恢复 | [服务控制](docs/service-control.md)与[运维手册](docs/runbook.md) |
| 阅读系统设计背景与实现限制 | [系统实施规格](Daedalus_System_Implementation_Spec_v2.1.md)；实现限制见[设计差异](docs/design-decisions.md) |
| 修改代码与编写测试 | [CONTRIBUTING.md](CONTRIBUTING.md)；代理约定见 [AGENTS.md](AGENTS.md) |
| 理解安全前提与报告漏洞 | [SECURITY.md](SECURITY.md) |
| 准备公开源码副本 | [发布指南](docs/publishing.md) |
| 查许可与设计来源 | [LICENSE](LICENSE)与[来源记录](docs/agentpanelx-reuse.md) |

## 源码分层

| 路径 | 职责 |
| --- | --- |
| `src/daedalus/domain/` | 纯领域契约、FSM、规格、事件、身份、路径规则与制品；不承担 I/O |
| `src/daedalus/infrastructure/` | SQLite 事件库与 Schema、内容寻址 BlobStore、原子文件/锁/撤销墓碑（`fs_atomic.py`）、Git worktree、OS 沙箱驱动、本地向量索引、脱敏与系统钥匙串 |
| `src/daedalus/security/` | 写入边界（`boundary.py`）、出站 SSRF 守卫（`egress.py`）、连接器凭据库（`connectors.py`）、出站防泄（`outbound.py`）与能力凭据代理（`secrets.py`） |
| `src/daedalus/model/` | 不可信模型面的零 SDK 标准库传输协议与多供应商客户端 |
| `src/daedalus/application/` | 身份验签、原子备份恢复、环境预检、模型配置持久化、服务生命周期与编码 Worker |
| `src/daedalus/harness/` | Dae-Wings 个人常驻代理核心：运行时编排、ReAct 主循环、L0–L3 策略门禁与粘性污点隔离、事务 Outbox、热力学记忆与星云、上下文治理、触发器、活动雷达、移动伴侣桥接、主动建议与受控工具集 |
| `src/daedalus/service/` | 本地 HTTP/SSE API、单操作员/设备双轨鉴权、启动源码哈希清单、服务端模板与零构建前端静态资产 |
| `src/daedalus/cli.py` | 命令行入口；`python3 -m daedalus` 使用同一入口 |
| `android/` | Android 同构独立内核与远程伴侣客户端（Chaquopy + Kotlin + EncryptedSharedPreferences） |
| `scripts/` | 桌面/全平台启动与打包脚本（`wings_launcher.py`、`build_release.py`、`benchmark_equivalence.py`、`check_installed_console.py`） |
| `tests/` | 离线行为、安全对抗、跨链不变量、记忆与服务回归测试 |
| `pyproject.toml` | Python 环境、依赖、构建、Ruff 与 Pytest/Coverage 配置 |

公开源码不应包含个人工作区、模型凭证、运行数据库、日志、执行 worktree 或备份。文档中的相对路径用于说明项目结构，不表示这些运行资料应上传；发布前请按发布指南审查导出副本。
