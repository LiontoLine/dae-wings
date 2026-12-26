<div align="center">

<img src="src/daedalus/service/static/wings-icon.svg" width="96" height="96" alt="Dae-Wings Logo" />

# Dae-Wings

**你的本地主权个人 AI 协作搭子（Personal Agent / Dots）**  
*A local-first, verifiable Personal Agent (Dots) for everyday collaboration, productivity, work summaries, and reporting — with transparent thermodynamic memory and deterministic safety guardrails.*

[![CI](https://github.com/LiontoLine/dae-wings/actions/workflows/ci.yml/badge.svg)](https://github.com/LiontoLine/dae-wings/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-4C66FF?logo=python&logoColor=white)
![Local-First](https://img.shields.io/badge/local--first-zero--CDN-17B897)
![Version v0.8.2](https://img.shields.io/badge/version-v0.8.2-5364FF)
[![License: MIT](https://img.shields.io/badge/license-MIT-E69B38)](LICENSE)

[🚀 最新更新亮点](#-最新更新亮点v082) · [📦 全平台独立安装包](#-安装与下载v082-全平台独立同构版) · [📸 动态演示与截图](#-动态演示与实机截图) · [✨ 为什么是 Dae-Wings](#-为什么是-dae-wings) · [🪶 核心特性](#-核心特性) · [🔥 热力学个人记忆](#-四层热力学个人记忆) · [⚡ 30 秒上手](#-30-秒本地上手) · [🗺️ 路线图](#️-演进路线图) · [🛡️ 安全边界](#️-安全与使用边界)

</div>

---

> **专注日常工作提效，把“不乱来”写进确定性代码。**  
> **Dae-Wings** 是一款运行在你自己电脑上的个人常驻代理（Personal Agent / Dots），专为**日常协作、信息整理、会议纪要、日报/周报/复盘生成与受控代码辅助**打造（默认不做高风险金融交易自动化）。不绑定昂贵云端订阅、不把隐私锁进黑盒，自由接入任意 OpenAI 兼容 / DeepSeek / Claude / Gemini / Ollama 模型，开箱即用。

---

## 🚀 最新更新亮点（v0.8.2）

> 🎉 **v0.8.2 Phase 2 信任协作与复利成长版（2026-12-26）**：基于放行候选 `4250c6f` 经审阅者人工特批豁免放行（详情与非阻塞治理待办见 [CHANGELOG.md](CHANGELOG.md)），完整落地 `C09`–`C16`、桌面托盘与 **Schema v10**——零 SDK stdlib SSE 流式响应与中途止损、`StandingGrant` 渐进信任、安全控制台与 8 个后端接口全曝光、多渠道 HMAC 回执与只读标毒采集、轨迹炼金与配方工作室、星云 2.0 与 2K 脱敏名片。

### 🔐 v0.8.2 核心升级（Phase 2 · C09–C16 + 桌面托盘 + Schema v10）

- **流式 SSE、中途止损与跨平台凭据/流式脱敏（C09 · C11）**：零 SDK stdlib SSE 与帧级派发/工具前 `steer_mission` 止损；增强 `StreamingRedactor` 流式分片脱敏与 ReDoS 防护，补强 Windows/Linux 凭据管理。
- **渐进信任、安全控制台与桌面托盘快捕（C10 · C16 · 桌面托盘）**：`StandingGrant` 物理禁授 L3/`shell`/`files_delete` 且染毒瞬时熔断；安全控制台曝光 8 个隐藏接口并支持原子批量签批与死信对账；桌面托盘支持主动单次剪贴板快捕。
- **多渠道卡片、只读采集、配方工作室与星云 2.0（C12 · C13 · C14 · C15）**：HMAC 防重放多渠道回执、只读 MCP/RSS/IMAP 强制标毒采集、轨迹炼金与零密钥胶囊、持久化快照栈与改稿即驯化、星云 2.0 与 2K PNG+SVG 脱敏名片；Schema v10 与备份恢复围栏同步封板（`131/131` 清单）。

### ⚡ v0.8.1 核心升级（Phase 1 · 筑底与破冰）

- **零构建原生 ES Modules、严格 CSP 与效率主舞台（C01 · C04）**：新增 `static/js/` 模块化骨架、安全 DOM 构造层、外置 `android_preview_bridge.js`、严格 `script-src 'self'` CSP 与小屏断链修复；引入 `Cmd/Ctrl+K`、`@`/`/` 瞬时引用、`icons.svg`、Toast+Undo、自定义 Persona 与 SSE 驱动活体小鸮状态机。
- **执行引擎提速与韧性层（C03）**：`AgentLoop` 同轮纯 L0 有界并发扇出与粘性污点保守归并、`McpHub` 按 `(server_id, auth_digest)` 隔离常驻连接池与凭据轮换销毁、快/深双模型路由与静态前缀缓存亲和、`multi_provider` `429/5xx` 退避与主备 Failover。
- **30 秒免 Key 沙盒、多格式 FTS5 与双栏红队交付（C02 · C05 · C06 · C07 · C08）**：基于 `fake_gateway` 与隔离域提供免 Key 三幕剧场与 5 组防投毒靶场；纯 Python stdlib 直读 `.docx/.xlsx/.pptx/.eml/.srt`（含 Zip-bomb 熔断）与 SQLite FTS5 增量索引；支持实用 CLI（`doctor/brief/ingest/recipe/approvals`）、双栏证据工作室与真相印章、多格式证据包导出以及零写权限只读红队挑刺官。

### 🛡️ v0.7.1 核心升级（安全加固 · Schema v9 · 性能与 GC）

- **P0+P1 安全边界纵深加固**：
  - `web_fetch` 重定向逐跳 SSRF 校验与 DNS fail-closed，阻断私网 / CGNAT（`100.64.0.0/10`）绕过；安全重定向结果强制保留污点标记。
  - `dwdev_` 移动伴侣设备令牌强化能力隔离、有效期/轮转、恢复防复活（独立撤销墓碑损坏 fail-closed），敏感无障碍动作强制要求所有者签名审批。
  - 修复 `ConnectorVault` macOS Keychain `.get()` 读取路径并支持回退；`fs_list` 过滤并拒绝遍历 `ALWAYS_DENIED_PATHS` 敏感路径；`SecretBroker` 增强 PEM / `dwdev_` 精准脱敏（无前缀误伤）、一次性授权过期清理与动态脱敏联动。
  - **Android 凭据存储与防备份加固**：完善 `PrefsStore` 加密存储及配对协议校验，新增 `backup_rules.xml` 与 `data_extraction_rules.xml`（排除 `sharedpref` 云备份与设备迁移）并挂载至 `AndroidManifest.xml`。
- **统一 Schema v9 与架构分层纯度**：
  - 将原运行时按需建表的 8 张 Harness 业务表（`harness_meta`、`mission_archive_index`、`trigger_plans`、`trigger_runs`、`commitments`、`action_feedback`、`action_executions`、`share_items`）全部收编至 [schema.py](src/daedalus/infrastructure/store/schema.py) 统一版本迁移管线，移除各模块重复 DDL，补齐空库与 v4–v8 幂等迁移、高频复合索引及全受管表备份指纹。
  - `startup_manifest.py` 扩展核心模块防篡改摘要覆盖，`companion_db` 启用 `busy_timeout` 与 POSIX 严格权限；强化单向分层约束检查（零跨层非法导入）。
- **记忆性能、离线向量召回与安全 GC**：
  - 热力学记忆引入增量温度写回与周期节流、星云构建缓存与 `build_work_brief` 单遍素材索引，降低长周期读写放大。
  - `SQLiteVectorIndex` 默认按需懒加载（`download=False`），在无可选 `retrieval` 依赖或离线环境下平滑退化为词法检索。
  - `ContentAddressedBlobStore` GC 覆盖全部 6 类引用保护，仅回收孤立对象并在活跃任务/恢复窗口自动延期。
- **CI 阻断门禁与文档对齐**：
  - `ci.yml` 将 `ruff check .` 升级为全量阻断检查，新增 pytest 覆盖率输出与 `android-tests` JVM 单测作业；同步修复无 Docker runner 容器探测桩与 DNS 解析测试确定性，全面校齐 `docs/` 架构、路线图与设计文档。

### 🌟 v0.7.0 核心升级（可靠性封板 · 主动服务闭环 · 架构瘦身）

- **💡 Chatbox 主动服务微卡片与事项 / 提醒闭环**：
  - **Memory / Commitment / Mission 三态分离**：待办事项、截止时间与清单不再混入长期个人记忆；内置零 LLM 中英文日期/分钟/多事件解析与纯百科问答静默过滤（避免无效打扰）。
  - **多事项独立卡片与跨端状态同步**：同轮提取多个截止事项自动拆卡并支持各自修改 `due_at` / `reminder_at`、`[不用了]` 整卡冷却并严格按任务（`mission_id`）隔离；历史卡片按 `action_key -> target_id -> commitment_id` 稳定绑定并在重载后精准恢复状态；本地写入单事务原子幂等，跨存储动作支持崩溃后接管。
  - **全链路状态追踪提醒与 `.ics` 导出**：支持 `scheduled -> dispatching -> delivered | retryable | unavailable | unknown | attention | cancelled`，具备版本乐观锁防旧回执覆盖、多渠道部分失败去重重试、诚实无外部渠道提示与 RFC 5545 `VALARM` 提前提醒导出。
- **📥 可靠分享收件箱与跨任务授权回捞**：
  - 独立 `share_items` 持久化队列，支持快速连续分享无 422 冲突批量合并整理、按不可变 `blob_sha256` 隔离同名不同内容文档，以及按每条 `share_id` 校验真实 `fs_read` 原文内容读取（拒绝 `fs_list` 与标题复述虚报完成）。
  - 跨任务收藏回捞先校验边界/拒绝符号链接并只读挂载至当前任务 `sources/` 再累计使用次数，异步返回不覆盖已切换会话或用户草稿。
- **🛡️ 任务级事务互斥、崩溃可恢复备份与确定性编码门禁**：
  - **任务级取消互斥**：将 `missions.status`、会话所有权与 Outbox 状态统一纳入 SQLite `BEGIN IMMEDIATE` 派发事务，同时覆盖 L2/L3 外部工具与 L1 本地写入；Outbox 结果写回失败显式报错不静默吞掉。
  - **原子暂存备份恢复与崩溃事务日志**：引入 `.restore-journal.json` 与启动前 `reconcile_interrupted_restore()` 自动回滚，备份校验全量伴随文件（`mobile.db`、`radar.db`、`mobile_devices.json`、`blobs/`、`.dots_pending/`）的逐文件 SHA-256 与 JSON 合法性；历史备份中的外部动作自动隔离并要求二次确认 `confirm_restored=true`，独立设备撤销清单防旧备份复权。
  - **统一 `SessionExecutionProfile` 与长指令跨会话保真**：普通聊天、定时任务、`/resume` 与审批恢复统一承接权限、自定义 `LoopConfig` 与定时交付契约；超 4,000 字长指令完整存入内容寻址 Blob 并在跨会话压缩时首尾保真，Web 端结构化 `attached_sources` 与 Unicode 码点计数彻底消除静默截断，Android 端同步对齐 Unicode 码点截取与 `attempt_id` SQLite 离线重传队。
  - **结构化文件操作与提交树强校验**：`coding_repo` 彻底移除自然语言删除正则，改用结构化 `target_operations`（`create`/`modify`/`delete`/`rename_from`/`rename_to`）并写入 `SpecBundle` 摘要，在 `git` 晋升前逐文件核验字节 SHA-256、Git 文件模式（`100644`/`100755`）与声明操作 1:1 一致。
  - **架构瘦身与等价基线保障**：剥离冗余旧工程控制面代码（净瘦身超 7 万行），经 24 项确定性等价基准（对比重构前 `c97cb9c`）与隔离 Wheel 34 路由冒烟全项验证。

### 📦 v0.6.x 里程碑能力（均完整保留）

- **🦉 立体小鸮 3D 互动搭子（默认极简 · 点击弹出 · 记忆/提醒/小技巧联动）**：
  - **默认无框极简舞台**：以纯手工去背的透明 3D 立体小鸮取代静态四宫格卡片，日常保持干净留白；**仅在点击小鸮时**于其上方无位移弹出毛玻璃气泡（点击 `✕`、点空白、按 `Esc` 或在输入框打字即自动收起，不遮挡、不顶跑页面）。
  - **7 套角色动作 + 3D 空间交互**：内置「扑棱起飞、左右歪头好奇、立体转身转圈（高光扫过）、抖抖羽毛、凑近看你（绯红腮红）、软糯回弹」与 **2.4 秒三连击「🌟 精力爆棚」星光彩蛋**，搭配同步缩放地面影、粒子特效与桌面端鼠标 3D 视差倾斜。
  - **真正接入个人记忆与工作上下文**：首次点击优先根据实时数据向你汇报**待签批动作 / 进行中事项 / 定时跟进 / 跨端动态雷达 / 个人热力学记忆**，并与 **7 条操作小技巧**（只读拖入素材、专岗切换、深度模式、运行中插话纠偏等）及一键场景任务智能轮换。
- **📱 本机安卓多屏调试工坊（`/wings/mobile-preview`）与移动端零空白适配修复**：新增仅限本机回环访问的多尺寸手机调试页，可直接对比小屏/大屏安卓与模拟软键盘弹出状态；同时修复窄屏下右侧抽屉占位导致的首页上方大块留白与底部输入区被挤压问题。
- **全尺寸自适应与桌面主流排版（ChatGPT / Grok / Meta Muse 风格比例）**：
  - **安卓端真正全面屏沉浸体验**：彻底移除原生硬编码顶部大按钮栏，改由系统沉浸式状态栏/导航栏 + 键盘避让自适应与 Web 工作台原生融合（通过 `DaeWingsNative` 桥接同步深浅色状态栏与手机权限入口）。
  - **全屏幕尺寸流体布局**：桌面端采用 `780px` 居中阅读流 + 悬浮胶囊输入框 + 可一键折叠历史侧栏；平板与手机窄屏下历史侧栏自动转为左滑抽屉（不再上下挤压对话框），修复了底部导航遮挡问题，并在超窄屏下自动将输入框与顶栏收拢为紧凑图标胶囊、杜绝横向裁切或溢出。
- **全平台真正独立同构运行（No Browser Wrapper · 无需连接电脑也能跑）**：macOS、Windows、Linux 与 Android 四端运行同一套 `daedalus` 确定性引擎、SQLite 存储、热力学记忆、3D 记忆星云与安全门禁：
  - **macOS / Windows / Linux 原生独立桌面应用**：内置完整 Python 运行时与 `pywebview` 原生系统窗口（macOS WKWebView / Windows Edge WebView2 / Linux WebKit2GTK），双击即开专属应用窗口（不再弹出系统外部浏览器），同时保留 `--server` 无头模式供 Tailscale/局域网联动。
  - **Android 独立嵌入式内核 APK（默认本机运行，不依赖电脑）**：通过 Chaquopy 16.1 在 APK 内直嵌完整 **Python 3.12 + FastAPI + `daedalus` 内核**，手机装上即可直接在本机读写工作区、使用全部功能；同时也完整保留 4 项跨 App 能力与可选的电脑端联动切换：
    1. **系统分享一键喂给 Dae-Wings**：直接投递给本机（或已绑定主机）工作区与收件箱。
    2. **白名单通知自动捕捉并汇总进昨日复盘**：脱敏去重后汇总进入手机本地或同步后的「昨日复盘」。
    3. **安卓系统级透明贴边泡泡 🫧**：系统级悬浮毛玻璃泡泡，轻触查看实时状态与快速跳转。
    4. **审批制跨 App 无障碍操作**：所有点击/输入需经明确审批后执行，自动跳过密码框。
- **本地/线上 Git 与本机 Agent 成果雷达 + 透明贴边泡泡 🫧 + C 端可视化重构**：精简「今日简报 / 自动跟进 / 关于你」为直观图文卡片，开发者向控制收拢至「⚙️ 高级配置中心」。

## 📦 安装与下载（v0.8.2 全平台独立同构版）

前往 [GitHub Releases v0.8.2](https://github.com/LiontoLine/dae-wings/releases/tag/v0.8.2) 下载对应平台独立安装包（均免安装 Python 环境，各自完整独立运行）：

- **Android（独立内嵌 Python 3.12 内核）**：`Dae-Wings-v0.8.2-android-release.apk`（支持 `arm64-v8a` / `x86_64`，装完即独立可用，系统分享/通知雷达/透明泡泡/无障碍一体化）
- **macOS (Apple Silicon 原生窗口版)**：`Dae-Wings-v0.8.2-macos-arm64.dmg` / `.zip`（拖入 Applications，双击打开独立 Cocoa 原生窗口）
- **Windows (x86_64 原生窗口版)**：`Dae-Wings-v0.8.2-windows-x86_64.zip`（双击 `Dae-Wings.exe` / `Launch-Dae-Wings.bat` 打开独立窗口，另附 `Launch-Dae-Wings-LAN-Server.bat` 供可选远程连接）
- **Linux (x86_64 原生窗口版)**：`Dae-Wings-v0.8.2-linux-x86_64.tar.gz`（解压运行 `./install.sh` 或 `./Dae-Wings` 启动 WebKit2GTK 独立窗口；依赖宿主机 `gir1.2-webkit2-4.1`）

### 📱 （可选）跨设备与电脑联动配对

Android 版**默认纯本机独立运行**；如果你也希望把手机动态汇总到电脑主机：
1. 在电脑端启动无头联机端口（`Dae-Wings.exe --server --host 0.0.0.0 --port 13475` 或 `daedalus serve --host 0.0.0.0`），并在 `/wings` → **「⚙️ 高级配置中心」→「📱 安卓联动」** 签发 `dwdev_...` 令牌。
2. 在手机端右上角 **「设置与权限」** 将运行模式切为「🖥️ 连接电脑主机」，填入电脑局域网 / Tailscale 地址与令牌即可。

## 🧭 之前版本亮点（v0.5.4）

相较早期版本，本次大版本完成了从“能聊天的本地代理”到“**可溯源、编辑器级手感、纵深安全加固、3D 体积记忆星云可视化**”的全面跃迁：

- **🌌 南冕座风格 3D 体积「记忆星云」数据观察台（`/wings/nebula`）**：零依赖离线 Canvas 程序化 3D 体积渲染——深邃黑场底图上以真实 3D 深度排序呈现**暗分子尘埃带遮挡、深钴/冰蓝反射星云与暖琥珀核心囊**；支持 **3D 旋转 / 左右上下平移**（模式切换、右键/`Shift`+拖拽、方向键 `↑↓←→`）与滚轮推近深入星云团内部（前景云雾自动柔化并逐级揭示标签）；明确标注「`记忆数据模拟观测图 · 3D`」与「`相对信号强度`」色阶（不编造天文单位），支持 `信号增益` 与选中云团 `3D 等值轮廓`；点击亮核以 `easeOutQuart` 飞入落定、锁定细十字准线并仅高亮直接关联边，按 `Esc`/空白处平滑回到先前 3D 视角；静止时零自动旋转、零空转 rAF，内置一键载入 / 一键无痕清空且严格隔离的示例星云。
- **✨ 编辑器级工作台手感与 6 项克制动效**：坚持「**平时安静，点下去有弹性，交付时有漂亮收尾**」——发送按钮「展翼」微动、拖入素材边缘磁吸与逐文件状态标签（`待发送` / `已入库 · 只读` / 单文件重试）、单槽位任务进度卡在文件落盘后平滑**收束为成果交付卡**（直接露出 `预览 · 改稿 · 导出`）、出处胶囊精确命中小节时 `620ms` 浅色点亮（未命中诚实提示不误亮）、四板块共用滑动指示条且切回恢复滚动位置，并严守「**上翻阅读与划选正文时不抢滚动**」与系统「减少动态效果」偏好。
- **🧠 全自动自组织热力学记忆**：无需再手动分类或调温——对话中自动区分长期背景事实（`semantic`，冲突时自动 `evolve` 演化并降温旧版）与长期习惯规则（`procedural`，生成 1 键确认提案）；每轮按 `任务目标 + 最新消息` 动态召回升温，后台静默淡忘长期未用低温项（`T < 0.15`），只读简报查询严禁误改记忆温度，外部受污上下文严禁自动写入。
- **🧭 确定性上下文治理与可溯源草稿引擎**：中英/JSON 校准 Token 估算 + 4 级渐进降级压缩 + U 型尾部 `<WORKING_STATE_ANCHOR>` 与**关键证据账本**、`blob_read` 隔离精查；拖拽上传至强制只读 `sources/`、独立 `drafts/` 草稿箱、`source_search` 只读检索、可点击 `[来源: 文件#标题 @短哈希]` 原文对照与版本漂移检测、`obsidian://` URI 回跳与业务化今日简报，完整承接多轮追问上下文。
- **🛡️ 纵深安全与可靠性加固**：强化出站重定向每跳 SSRF 与 DNS 校验、回环 CSRF 来源检查、`//` 协议相对链接拦截、受污上下文禁止隐式升级终端/代码写权限、审批放行完整继承授权快照并支持失败回滚、触发器防风暴与防误重启，以及推理模型输出上限自动扩容与 API/模型自动识别。

---

## 📸 动态演示与实机截图

### 1. 🦉 立体小鸮 3D 互动搭子 · 动态示意（`/wings`）
> 默认保持极简悬浮，点击小鸮即在其上方无位移弹出气泡：**左歪头、扑棱跳跃、3D 旋转与星光连击**随机切换，并智能联动你的「个人记忆偏好」「待办 / 事项 / 定时提醒」与「操作小技巧」，点击即可接续聊天或一键开工。

![Dae-Wings 立体小鸮 3D 互动动态示意](docs/screenshots/wings-owlet-demo.gif)

### 2. 🌌 3D 体积记忆星云 · 星光动态演示（`/wings/nebula`）
> 零依赖离线 Canvas 程序化 3D 体积渲染，呈现深邃对比度的暗分子尘埃带遮挡、蓝白反射星云与高热暖琥珀核心囊；支持 `3D 旋转`、`左右上下平移` 与点击亮核 `easeOutQuart` 飞入落定，叠加细十字准线并仅高亮直接关联证据，按 `Esc` 或点击空白平滑退回原视角，静止时零空转。

![Dae-Wings 3D 记忆星云星光动态演示](docs/screenshots/wings-nebula-demo.gif)

<details>
<summary>📷 展开查看 3D 星云高清静态原图（全景 & 星团近景精览）</summary>

| 3D 记忆星云观测全景 | 飞入星云团内部 · 准线与关联追溯 |
| :---: | :---: |
| ![Dae-Wings 3D 记忆星云全景](docs/screenshots/wings-nebula-3d.png) | ![Dae-Wings 3D 记忆星云星团近景精览](docs/screenshots/wings-nebula-cluster.png) |

</details>

### 3. 💬 对话工作台 · 任务成果卡、原文出处点亮与极简输入
> 左侧简洁导航与对话历史，中间流畅渲染 Markdown 表格、单槽位任务进度/交付成果卡与可点击 `📎 出处胶囊`；点击出处在右侧抽屉短滑入并精确点亮命中的原文段落，校验 `@短哈希` 版本一致性，支持 `在 Obsidian 中打开 ↗`。

![Dae-Wings 对话工作台与出处对照](docs/screenshots/wings-workbench.png)

### 4. 🪪 关于你 · 自动整理建议与热力学记忆温度卡
> 顶部集中呈现对话中自动识别的长期习惯提案与高频升温升格建议，下方展示每条记忆的实时温度条、命中次数与一键升温/演化/遗忘操作，右上角直达 3D 记忆星云。

![Dae-Wings 自动记忆建议与热力学记忆卡](docs/screenshots/wings-about-memory.png)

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

- **💬 对话**：无复杂表单，点击 **「+ 新对话」** 后以居中的 **3D 立体小鸮互动搭子** 迎接你——默认保持极简无气泡，点一下小鸮触发动作并弹出个性化推荐（串联你的热力学记忆、待签批/进行中事项、定时提醒与操作小技巧），也可直接在下方输入框随时开口；支持连续多轮追问（完整承接前文工具结果与中断现场）、上翻阅读智能不抢滚动与 SQLite 持久化历史复原；单槽位任务进度卡在草稿落盘后自动收束为带 `预览 · 改稿 · 导出` 的成果卡；顶部一键切换 **🪶 主助理 / 📊 汇报官 / 📝 纪要官 / 💻 工程官**；底部采用单行轻盈输入框（兼容中文输入法的 `Enter` 发送 / `Shift + Enter` 换行与发送展翼动效），集成 **📎 磁吸添素材（强制只读 `sources/`，支持单文件状态与重试）**、**思考强度（⚡ 快速 / ⚖️ 均衡 / 🧠 深度）** 与独立居中 **「⚙️ 高级」** 权限设置弹窗。
- **✨ 简报 & 昨日全量复盘**：面向普通用户设计的直观简报与动态成果雷达——一眼看清最新进展与昨日复盘（自动聚合本地/线上 Git 与本机 Agent 成果）、待决定事项与引用提醒，开发者向细节全部收拢至统一「⚙️ 高级配置中心」（全程严格只读，绝不污染记忆温度）。
- **📌 跟进 & 📱 安卓联动**：支持工作日晨报、周五周报、每小时巡检、文件夹监听与 Webhook；提供防风暴、真实进度核对与**一键暂停全部后台任务**护栏；内置 **「📱 安卓联动」**，可签发设备配对令牌并在主机侧统一审批手机端无障碍跨 App 操作。
- **🪪 关于你 & 🌌 3D 记忆星云 & 🫧 透明贴边泡泡**：日常聊天自动识别背景与习惯、自动升温演化与静默遗忘；点击左侧 **「🌌 星云」** 可进入独立 `/wings/nebula` 南冕座风格 3D 体积星云数据观察台；屏幕侧栏常驻半透明可拖动泡泡 **🫧**，悬停自动探出并展示实时动态与昨日复盘入口。
- **📂 可折叠右侧抽屉**：按需滑出查看生成文件树、实时 Markdown 预览、可点击 **📎 原文出处对照**（精确命中小节时 `620ms` 浅色点亮、含 `obsidian://` 回跳）、敏感动作签批卡与跨会话进度备忘。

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
- **凭据最小权限与 100% 脱敏**：macOS 上模型密钥可安全存入系统钥匙串（绝不明文落盘；Linux/无系统钥匙串环境可使用会话内存或受控环境变量），连接器按工具与域名双作用域隔离，日志、事件与输出自动脱敏。

---

## ⚡ 30 秒本地上手

### 环境要求
- **macOS / Linux / Windows / Android 全端支持**（直接下载上方 [Releases v0.8.2](https://github.com/LiontoLine/dae-wings/releases/tag/v0.8.2) 独立安装包即装即用；源码开发运行需 **Python 3.12+** 与 **Git**，零 Node 前端构建依赖）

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
1. 点击左下角 **「⚙️ 模型」**（或输入框右下角模型胶囊），选择常用服务商（DeepSeek / OpenAI / Claude / Gemini / Ollama 等），填入 API Key 测试连通（macOS 可勾选保存至系统钥匙串，Linux 可在当前会话使用或经标准环境变量注入）；
2. 点击欢迎页中心的 **3D 立体小鸮** 解锁动作与个性化记忆/事项推荐（如「写周报」「接着做原事项」「操作小技巧」），或直接在底部输入框交代需求即可开始协作；本机调试多尺寸安卓布局可访问 `http://127.0.0.1:13475/wings/mobile-preview`。

> 💡 提示：`daedalus.toml` 与 `.daedalus/` 均已默认加入 `.gitignore`，所有本地对话、记忆与凭据均保存在本机，不会意外提交到 Git。当工作区持有写锁且存在已启用的主动任务计划或未到期的一次性提醒时，后台调度守护会自动按本机时区运行（也可通过设置 `DAEDALUS_DOTS_TRIGGERS_ENABLED=0` 或界面内的全局急停 Kill Switch 随时暂停）；零 SDK MCP 客户端可通过运行时 `register_tool_plugin` 挂载。

---

## 🗺️ 演进路线图

面向 **本地 Word / Excel / Markdown / Obsidian + Git + Notion + 飞书 / 企微 / 钉钉** 日常协作套装持续迭代：

- [x] **Phase 0–1**：防冗余内容寻址存储、Schema v8、通用 Tool / 零 SDK MCP 客户端、L0–L3 安全门禁、SSRF 与污点隔离、幂等 Outbox
- [x] **Phase 2**：有界多轮 `AgentLoop`、SHA-256 跨会话防漂移交接、Live Steering 中途纠偏、四层热力学温度个人记忆与低温遗忘
- [x] **Phase 3–4**：零丢失 SSE 实时推送、常驻触发守护（Cron / 间隔 / 文件夹监听 / Webhook）、独立真实性核验与每日摘要、全局急停、隔离浏览器与凭据隔离
- [x] **Phase 5.1**：迷宫回纹飞翼 `D` 图标体系、彻底独立全屏 C 端四板块工作台、晨曦浅色/静谧深色双主题、防 XSS Markdown 引擎、思考强度与常用功能开关、真本地文件附件与内置模型弹窗
- [x] **Phase 5.2**：打通每日必经主路径——异步正文与失败回显交付、SQLite 持久化时间线与重启复原、多轮连续追问、诚实模型探测、细粒度读写拆分与 `writable_paths` 子目录隔离、诚实外发与守护状态标注
- [x] **Phase 5.3**：可溯源草稿引擎（拖拽上传至强制只读 `sources/` + 独立 `drafts/` 草稿箱 + `source_search` 只读工具 + 可点击 `[来源: 文件#标题 @短哈希]` 溯源与版本漂移告警 + `obsidian://` URI 回跳 + 改稿偏好分流 + 业务化今日简报与缺证据扫描）
- [x] **v0.5.4（上下文治理 + 自动记忆 + 3D 体积记忆星云 + 编辑器级手感 & 安全加固）**：
  - 确定性上下文治理引擎（中英/JSON 校准 Token 估算、4 级渐进降级压缩、U 型尾部状态锚点防 Lost-in-the-Middle、自动关键证据账本、`blob_read` 隔离按需精查）
  - 自组织自动记忆系统（自动分类背景/习惯、冲突自动演化、每轮动态召回升温、静默淡忘超低温旧记、示例记忆严格隔离）与跨轮工具上下文完整续接
  - 独立南冕座风格 3D 体积「记忆星云」观察台（`/wings/nebula`，程序化暗分子尘埃遮挡 + 深蓝反射星云 + 暖琥珀亮核、3D 旋转/左右上下平移/推近深入云团、3D 等值轮廓与细十字准线、飞入落定与返回原视角、默认静止零空转 rAF）
  - 编辑器级工作台体验与 6 项克制动效（发送展翼、磁吸素材标签、任务卡收束为成果交付卡、`620ms` 精确出处点亮、四板块滑动指示条、上翻阅读不抢滚动、`prefers-reduced-motion` 完整适配）
  - 纵深安全与可靠性加固（重定向每跳 SSRF + DNS 校验、回环 CSRF 来源防护、受污上下文禁止隐式提权、审批放行快照继承与失败回滚、只读简报温度保护、触发器防风暴与真实进度核验）
- [x] **v0.5.5（成果动态雷达 + 透明贴边泡泡 + C 端可视化重构 + 安卓伴侣 App & 全平台 Release 打包）**：
  - 本地/线上 Git 与本机 Agent 成果动态雷达及昨日全量复盘报告
  - C 端轻盈可视化「今日简报 / 跟进 / 关于你」重构、统一「⚙️ 高级配置中心」与侧边动态透明贴边泡泡 🫧
  - 路线 A 原生 Kotlin 安卓伴侣 App（系统分享一键喂入、白名单通知雷达、系统级透明贴边泡泡、审批制无障碍跨 App 协作）与 `/wings` PWA 移动端适配
  - Tailscale `100.64.0.0/10` + 哈希 `dwdev_` 设备令牌认证，以及 Android APK / macOS / Linux / Windows / Python 四端 Release 自动化发布流水线
- [x] **v0.6.0–v0.6.2（全平台独立同构运行 + ChatGPT/Grok/Muse 级多屏响应式与安卓全面屏升级）**：
  - 桌面三端（macOS / Windows / Linux）全面升级为内置 `pywebview` 原生桌面应用窗口，采用 `780px` 居中阅读流与悬浮胶囊输入框，支持一键折叠/展开历史侧栏
  - Android 端通过 Chaquopy 16.1 直嵌完整 Python 3.12 + `daedalus` 引擎免电脑独立运行，并彻底移除原生突兀顶栏、升级为全面屏 `WindowInsets` 沉浸适配与滑出式历史抽屉
  - 新增 Pydantic v1/v2 兼容层（`_pydantic_compat.py`）与全屏幕尺寸流体断点，保证手机/平板/宽屏零遮挡、零裁切一致体验
  - 新增立体 3D 小鸮互动迎宾搭子（7 套角色动作 + 星光三连击彩蛋 + 点击才弹出气泡 + 接入个人记忆/事项/定时/雷达提醒与操作小技巧）与仅限本机的 `/wings/mobile-preview` 安卓多屏预览工坊
- [x] **v0.7.0（控制面可靠性封板 · 主动服务闭环 · 架构瘦身收敛）**：
  - 任务级取消互斥、会话所有权事务校验、Outbox 写回失败显式报错，以及基于 `.restore-journal.json` 的崩溃可恢复原子暂存备份与历史审批二次确认
  - 结构化 `target_operations` 与提交树 SHA-256 / Git 文件模式强校验、统一 `SessionExecutionProfile` 契约与 8,000 字长指令跨会话 Blob 首尾保真、Web/Android Unicode 码点对齐
  - 可靠主动任务（IANA 时区 + `proactive_sources` 五态数据源 + 六级交付分级）、主动服务微卡片（`Memory / Commitment / Mission` 分离 + 独立多事项卡片 + 全链路提醒与 `VALARM`）与 `ShareInbox` 不可变版本回捞
  - 架构瘦身（净减超 7 万行旧工程代码）并通过 24 项确定性等价基准与全平台独立打包流水线验证
- [x] **v0.7.1（P0+P1 安全纵深加固 · Schema v9 统一收编 · 性能与 GC）**：
  - `IMP-01~IMP-10`：`web_fetch` 逐跳 SSRF 与 DNS fail-closed、`dwdev_` 令牌隔离与撤销墓碑 fail-closed、`ConnectorVault` Keychain 修复、`fs_list` 敏感目录过滤、`SecretBroker` 动态脱敏与一次性授权、Android 凭据防备份规则
  - 统一 Schema v9 收编全部 8 张 Harness 业务表并清除重复 DDL；热力学记忆增量写回/星云缓存/单遍素材索引、离线混合向量召回平滑退化、6 类引用保护 `BlobStore` GC、全量阻断级 Ruff/覆盖率/Android 单测 CI 门禁
- [x] **v0.8.1（Phase 1 筑底与破冰 · 原生 ES Modules/CSP · 引擎提速 · 免 Key 沙盒 · 多格式 FTS5 · 红队审校）**：
  - 前端拆分原生 ES Modules 与严格 `script-src 'self'` CSP、小屏断链修复、`Cmd/Ctrl+K` / `@` / `/` 与活体小鸮状态机
  - 纯 L0 并发扇出、MCP 热池按凭据摘要隔离、快/深模型路由与 429 Failover；免 Key 三幕沙盒与防投毒实弹靶场；零依赖 OOXML/EML/SRT + FTS5 增量索引、双栏证据真相印章、多格式导出与只读红队挑刺官
- [x] **v0.8.2（Phase 2 信任协作与复利成长 · C09–C16 · 桌面托盘 · Schema v10）**：
  - 零 SDK stdlib SSE 与中途止损、`StreamingRedactor` 与 Win/Linux 凭据、`StandingGrant` 渐进信任、安全控制台曝光 8 个隐藏接口、桌面托盘主动快捕、多渠道 HMAC 回执、只读标毒采集、轨迹炼金/配方工作室、星云 2.0 与 2K 脱敏名片（基于候选 `4250c6f` 人工特批豁免放行，见 [CHANGELOG.md](CHANGELOG.md)）
- [ ] **Phase 5.5**：单点外部交付闭环（飞书优先：绑定正文版本哈希的最小授权审批、远端 `message_id` 回执对账与长连接回调；验证后再按需扩展 Office / Notion / 企微 / 钉钉）

---

## 🧪 开发与离线验证

无需联网、无需真实 API Key，即可在本地跑通全量行为、安全对抗与实机联调：

```bash
python3 -m ruff check .                                 # 全量阻断级静态检查
python3 -m pytest tests/harness -v                      # Dae-Wings 核心与安全对抗测试
python3 -m pytest -q                                    # 全仓行为与控制面回归
python3 scripts/benchmark_equivalence.py                # 确定性等价性基准验证
python3 scripts/dots_live_check.py                      # Dae-Wings 端到端实机联调
python3 scripts/check_installed_console.py              # 全路由与静态资源体检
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
