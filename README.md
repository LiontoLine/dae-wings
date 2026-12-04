<div align="center">

<img src="src/daedalus/service/static/wings-icon.svg" width="96" height="96" alt="Dae-Wings Logo" />

# Dae-Wings

**你的本地主权个人 AI 协作搭子（Personal Agent / Dots）**  
*A local-first, verifiable Personal Agent (Dots) for everyday collaboration, productivity, work summaries, and reporting — with transparent thermodynamic memory and deterministic safety guardrails.*

[![CI](https://github.com/LiontoLine/dae-wings/actions/workflows/ci.yml/badge.svg)](https://github.com/LiontoLine/dae-wings/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-4C66FF?logo=python&logoColor=white)
![Local-First](https://img.shields.io/badge/local--first-zero--CDN-17B897)
![Version v0.5.0-p5.1](https://img.shields.io/badge/version-v0.5.0--p5.1-5364FF)
[![License: MIT](https://img.shields.io/badge/license-MIT-E69B38)](LICENSE)

[✨ 为什么是 Dae-Wings](#-为什么是-dae-wings) · [🪶 核心特性](#-核心特性) · [🔥 热力学个人记忆](#-四层热力学个人记忆) · [⚡ 30 秒上手](#-30-秒本地上手) · [🗺️ 路线图](#️-演进路线图) · [🛡️ 安全边界](#️-安全与使用边界)

</div>

---

> **专注日常工作提效，把“不乱来”写进确定性代码。**  
> **Dae-Wings** 是一款运行在你自己电脑上的个人常驻代理（Personal Agent / Dots），专为**日常协作、信息整理、会议纪要、日报/周报/复盘生成与受控代码辅助**打造（默认不做高风险金融交易自动化）。不绑定昂贵云端订阅、不把隐私锁进黑盒，自由接入任意 OpenAI 兼容 / DeepSeek / Claude / Gemini / Ollama 模型，开箱即用。

---

## ✨ 为什么是 Dae-Wings

市面上的云端 Dots / Personal Agent 很酷，但在真实日常办公中往往有三个痛点：**记忆像黑盒（不能单条看/改/遗忘）、监工税太重（容易虚报进度或跑偏）、数据与账号完全受制于云端订阅**。Dae-Wings 正面解决这三个问题：

| 对比维度 | 常见云端 Dots / 聊天机器人 | **Dae-Wings（本地主权 Personal Agent）** |
| --- | --- | --- |
| **数据与模型主权** | 强绑定单一厂商高价订阅，工作文档全上云 | **本地运行时 + SQLite 私有存储**，工作台与审批全留本机；接入 Ollama/vLLM 全程不出机，使用云端模型时仅所选对话上下文发往你配置的端点 |
| **个人记忆体验** | 黑盒记忆，记错了只能整库清空重来 | **透明四层热力学温度记忆**：高温核心底色永久保底、习得偏好随用升温演化、低温临时记录按需遗忘 |
| **任务防漂移与防失控** | 跨轮次常失忆、重做或口头宣称“已完成” | **防漂移进度交接 + 独立真实性核验**，敏感操作先签批后执行、幂等防重发、一键全局暂停 |
| **界面与上手门槛** | 聊天窗堆满长文或偏硬核开发后台 | **零外链离线四板块轻盈工作台**（对话 / 简报 / 跟进 / 关于你），浅/深双主题，点卡片开箱即聊 |
| **存储整洁度** | 长周期运行易产生重复大日志与冗余快照 | **内容寻址去重存储（SHA-256 + 自动压缩）**，自动清理无引用快照，杜绝磁盘膨胀 |

---

## 🪶 核心特性

### 1. 开箱即用的四板块轻盈工作台
融合 **小豆、Grok Bot、Codex Bot、Meta Muse** 等新一代 Personal Agent 的交互精华，采用零 CDN、零构建的纯原生前端，单进程即开即用：

- **💬 对话**：无复杂表单，点击 **「+ 新对话」** 或欢迎区场景卡直接开聊；支持连续多轮追问与重启历史复原；顶部一键切换 **🪶 主助理 / 📊 汇报官 / 📝 纪要官 / 💻 工程官**；底部集成 **📎 添加本地文件**、**思考强度（⚡ 快速 / ⚖️ 均衡 / 🧠 深度）** 与细粒度 **能力开关（📖 读文件 / ✍️ 写草稿 / 🧠 记习惯 / 🌐 联网）**，可在「⋯ 更多」限定仅允许写入的子目录（如 `drafts/**`）并随时查看模型数据外发范围。
- **✨ 简报**：自动汇总当日任务进展、待你确认事项、Token 消耗与记忆温度分布，一键推送通知或导出日报 `.md`。
- **📌 跟进**：支持工作日晨报、周五周报、每小时巡检、文件夹变动监听与 Webhook；提供傻瓜式频率预设、真实进度核对与**一键暂停全部后台任务**护栏。
- **🪪 关于你**：可视化管理 AI 对你的每一条记忆与偏好，随时搜索、钉选底色、升温、演化更新或清理遗忘。
- **📂 可折叠右侧抽屉**：按需滑出查看生成文件树、实时 Markdown 预览、敏感动作签批卡与跨会话进度备忘。

### 2. 🔥 四层热力学个人记忆

Dae-Wings 引入了可数学解释的**四层热力学记忆模型**（`长期原则` / `工作偏好` / `历史经历` / `临时备忘`），每条记忆都有实时温度 $T \in [0, 1]$：

- **🔥 核心底色（HOT, $T \ge 0.70$）**：你钉选的原则与核心汇报口径享有保底温度，**永久不会被自动遗忘**，每次对话自动轻装上阵。
- **🌤️ 习得偏好（WARM, $0.30 \le T < 0.70$）**：随着你在日常协作中反复命中，遵循间隔强化自然升温；当你修改习惯时，通过 `evolve` 生成新记忆并将旧版本自动降温归档。
- **❄️ 低温遗忘（COLD, $T < 0.15$）**：过时的临时信息自然降温，支持先预览再一键清理，让代理越用越清爽而不是越来越臃肿。
- **🛡️ 防投毒隔离**：来自外部网页或不可信来源的内容严禁自动写入高权限核心原则。

### 3. 🛡️ 面向日常协作的确定性安全护栏

```mermaid
flowchart LR
    UI["🪶 Dae-Wings 工作台<br/>对话 · 简报 · 跟进 · 关于你"] --> LOOP["有界 AgentLoop<br/>思考强度 · 能力白名单 · 防漂移交接"]
    LOOP <--> MEM[("🔥 热力学个人记忆<br/>HOT 底色 · WARM 习得 · COLD 遗忘")]
    LOOP --> GATE["🛡️ 非旁路安全门禁<br/>L0–L3 分级 · 污点隔离 · SSRF 防护"]
    GATE --> OUTBOX["事务性幂等 Outbox<br/>防重发 · 敏感动作先签批后执行"]
    OUTBOX --> TOOLS["本地文件 · 受控终端 · 隔离浏览器 · MCP 生态"]
    DAEMON["📌 常驻巡检 & 独立核验<br/>定时简报 · 假进度拦截 · 全局急停"] --> LOOP
```

- **四级动作分级（L0–L3）**：只读整理直接流畅完成；涉及外部写操作、重要变更或特权动作自动暂停冻结，进入抽屉等待你核对摘要后一键放行。
- **外部内容防注入（Taint Tracking）**：一旦读取外部网页或第三方工具返回，上下文自动标为温和隔离态，严防恶意网页中的隐藏提示词诱导 AI 偷偷外发文件或修改系统偏好。
- **事务性幂等防重发**：即使中途断电或崩溃恢复，同一外部动作也严格最多执行一次，绝不重复发送通知或消息。
- **凭据最小权限与 100% 脱敏**：模型密钥安全存入 macOS 系统钥匙串（绝不明文落盘），连接器按工具与域名双作用域隔离，日志、事件与输出自动脱敏。

---

## ⚡ 30 秒本地上手

### 环境要求
- **Python 3.12+** 与 **Git**（macOS / Linux 均可，零 Node 前端构建依赖）

### 1. 克隆并安装

```bash
git clone https://github.com/LiontoLine/dae-wings.git
cd dae-wings

python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
```

### 2. 初始化工作区并启动

```bash
daedalus init --path daedalus.toml --workspace ./.daedalus
daedalus serve --config daedalus.toml --host 127.0.0.1 --port 13475
```

### 3. 打开浏览器即可使用

访问 **<http://127.0.0.1:13475>**：
1. 点击左下角 **「⚙️ 模型」**（或输入框右下角模型胶囊），选择常用服务商（DeepSeek / OpenAI / Claude / Gemini / Ollama 等），填入 API Key 测试连通并保存至系统钥匙串；
2. 点击欢迎页任意场景卡（如 **「📊 写一份本周周报」** 或 **「📝 提炼会议纪要」**），或直接输入想法并选择思考强度，即可开始协作！

> 💡 提示：`daedalus.toml` 与 `.daedalus/` 均已默认加入 `.gitignore`，所有本地对话、记忆与凭据均保存在本机，不会意外提交到 Git。

---

## 🗺️ 演进路线图

面向 **本地 Word / Excel / Markdown / Obsidian + Git + Notion + 飞书 / 企微 / 钉钉** 日常协作套装持续迭代：

- [x] **Phase 0–1**：防冗余内容寻址存储、Schema v8、通用 Tool / 零 SDK MCP 客户端、L0–L3 安全门禁、SSRF 与污点隔离、幂等 Outbox
- [x] **Phase 2**：有界多轮 `AgentLoop`、SHA-256 跨会话防漂移交接、Live Steering 中途纠偏、四层热力学温度个人记忆与低温遗忘
- [x] **Phase 3–4**：零丢失 SSE 实时推送、常驻触发守护（Cron / 间隔 / 文件夹监听 / Webhook）、独立真实性核验与每日摘要、全局急停、隔离浏览器与凭据隔离
- [x] **Phase 5.1**：迷宫回纹飞翼 `D` 图标体系、彻底独立全屏 C 端四板块工作台、晨曦浅色/静谧深色双主题、防 XSS Markdown 引擎、思考强度与常用功能开关、真本地文件附件与内置模型弹窗
- [x] **Phase 5.2**：打通每日必经主路径——异步正文与失败回显交付、SQLite 持久化时间线与重启复原、多轮连续追问、诚实模型探测、细粒度读写拆分与 `writable_paths` 子目录隔离、诚实外发与守护状态标注
- [x] **Phase 5.3**：可溯源草稿引擎（拖拽上传至强制只读 `sources/` + 独立 `drafts/` 草稿箱 + `source_search` 只读工具 + 可点击 `[来源: 文件#标题 @短哈希]` 溯源与版本漂移告警 + `obsidian://` URI 回跳 + 改稿偏好分流 + 业务化今日简报与缺证据扫描）
- [ ] **Phase 5.4**：可靠主动跟进与本地时区调度（`Schedule` 与执行解耦、IANA 本地时区与休眠补跑、基于待确认事项的克制提醒）
- [ ] **Phase 5.5**：单点外部交付闭环（飞书优先：绑定正文版本哈希的最小授权审批、远端 `message_id` 回执对账与长连接回调；验证后再按需扩展 Office / Notion / 企微 / 钉钉）

---

## 🧪 开发与离线验证

无需联网、无需真实 API Key，即可在本地跑通全量行为、安全对抗与实机联调：

```bash
python -m ruff check src tests --select E9,F63,F7,F82   # 阻塞级静态检查
python -m pytest tests/harness -v                       # Dae-Wings 核心与安全对抗测试
python -m pytest -q                                     # 全仓行为与控制面回归
python scripts/dots_live_check.py                       # Dae-Wings 端到端实机联调
python scripts/check_installed_console.py               # 全路由与静态资源体检
```

---

## 🛡️ 安全与使用边界

- **日常办公定位**：专注于个人协作、信息整理、汇报写作与受监督代码交付；**不推荐也不内置**任何无人值守的资金转账、金融交易自动化能力。
- **诚实的数据外发边界**：SQLite 数据库、文件工作区、记忆与审批全保存在本机；使用本地模型（如 Ollama / vLLM）时全程不出机，使用远程模型 API 时仅本轮所选对话与工具结果发往你配置的端点（详见 [SECURITY.md](SECURITY.md)）。
- **默认本地隔离**：默认不开放任意外联域名；启用「🌐 联网」时仍受域名白名单、私网/元数据 SSRF 防护与外部污点隔离保护。
- **门禁不替代人类最终判断**：涉及对外发送消息、发布文档或不可逆变更的动作，请务必在右侧「🛡️ 待确认」抽屉核对摘要后再批准。详见 [SECURITY.md](SECURITY.md)。

---

## 🏛️ 致谢与底层内核

- **Dae-Wings** 基于开源项目 **Daedalus** 的确定性控制平面二次开发（为确保底层包导入与测试 100% 兼容，内部 Python 包名与命令行入口保留为 `daedalus`），并借鉴了同为 MIT 许可的 [AgentPanelX](https://github.com/aowo-1345/AgentPanelX) 的部分工程思路。
- 本项目基于 [MIT License](LICENSE) 开源；内置离线字体 `Inter` 保留原始 OFL-1.1 许可声明（见 `src/daedalus/service/static/vendor/`）。
