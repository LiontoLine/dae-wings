# 个人记忆与离线混合检索

检索为个人代理对话、素材引用与跨会话协作提供可追溯上下文，不替代任务目标、执行边界、L0–L3 策略门禁或人工审批。系统默认使用纯离线词法/全文检索，并在本地编码后端可用时按需启用精确余弦混合语义召回；策略细节见 [按需检索策略](retrieval-strategy.md)。

## 数据与信任边界

| 来源 | 存储与范围 | 信任与引用边界 |
| --- | --- | --- |
| 只读工作素材 | 任务目录 `sources/`，通过 [source_search](../src/daedalus/harness/tools/sources.py) 检索 | 只读挂载，返回带文件、小节与短哈希的版本引用，不授予写权限 |
| 归档长文本 Blob | 内容寻址 [BlobStore](../src/daedalus/infrastructure/blob_store.py)，经 [blob_read](../src/daedalus/harness/tools/blobs.py) 按需精读 | 跨任务隔离并永久继承源污点标记 |
| 四层热力学个人记忆 | 主库 `memories` 表（[memory.py](../src/daedalus/harness/memory.py)） | 持久层拒绝明文凭据；污点记忆默认过滤；特权/程序化偏好未获人工确认不生效 |
| 本地向量索引 | 可重建 `retrieval/memory_vectors.sqlite`（[vector_index.py](../src/daedalus/infrastructure/vector_index.py)） | 仅作排序增强投影，不是权威状态源；入库与查询前均执行出站敏感检查 |

历史记忆与素材检索结果始终属于**参考上下文**，不能扩大可写路径、解除污点状态或绕过 Outbox 审批。

## 混合召回流程

```mermaid
flowchart TD
    Q["用户问题 / 任务目标"] --> F["过滤候选记忆\n默认排除污点与未验真特权项"]
    F --> V{"向量索引启用且\n本地编码器可用？"}
    V -->|是| E["SQLiteVectorIndex 精确余弦检索\n（download=False，纯离线）"]
    V -->|否| L["纯离线双语词法打分"]
    E --> M["语义 + 词法 + 热力学温度融合排序"]
    L --> M
    M --> R["返回 Top-K 命中并按需升温"]
```

- **离线零下载保障**：`DotsRuntime` 初始化 `PersonalMemoryStore` 时按需懒加载 `FastEmbedEncoder(..., download=False)`。当未安装可选 `retrieval` 扩展或本机未预置模型文件时，系统平滑退化至离线词法检索，不报错、不联网下载权重。
- **语义与词法融合**：当本地编码后端可用时，语义余弦得分与中英双语词法得分及实时温度共同参与排序，能够在零字面重合查询下命中语义高度相关的有效记忆。

## 相关接口与实现入口

| 接口 / 入口 | 用途 |
| --- | --- |
| `GET /api/dots/memories/recall` | 按关键词与作用域查询个人记忆（只读，不误改温度） |
| `POST /api/dots/memories` | 保存记忆条目（经写锁、防投毒与凭据检查） |
| `POST /api/dots/memories/{memory_id}/confirm` | 人类显式确认激活特权/习惯提案 |
| `GET /api/dots/memories/nebula` | 读取带版本缓存的 3D 记忆星云图谱 |

核心实现入口为 [src/daedalus/harness/memory.py](../src/daedalus/harness/memory.py)、[src/daedalus/harness/memory_auto.py](../src/daedalus/harness/memory_auto.py)、[src/daedalus/harness/tools/sources.py](../src/daedalus/harness/tools/sources.py) 与 [src/daedalus/infrastructure/vector_index.py](../src/daedalus/infrastructure/vector_index.py)。

## 范围与限制

- 单次本地精确余弦检索受 1,000 条语料上限约束，面向个人工作区与任务记忆规模设计，不宣称替代分布式 ANN 引擎。
- 向量索引为可重建缓存文件，数据库权威备份以 `daedalus.db` 及伴随业务库为准；详见 [运维手册](runbook.md)。
- 召回命中与语义得分仅反映检索相关性，不代表内容绝对正确或已获操作授权。
