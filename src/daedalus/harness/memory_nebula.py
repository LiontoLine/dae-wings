"""Memory Nebula graph builder, automatic clustering, and reversible demo seeder.

Projects Dae-Wings' 4-layer thermodynamic memory store into a relational starfield graph:
- **Mission Origin Nodes** (`kind="mission"`): tasks/conversations that spawned memories.
- **Memory Star Nodes** (`kind="memory"`): memories sized by importance/hits and colored by
  live thermodynamic temperature (`hot`, `warm`, `cold`, `pending`, `superseded`, `tainted`).
- **4 Authentic Edge Types**:
  1. `origin`: mission -> memory grown from that conversation/task.
  2. `evolution`: old memory -> new memory (`superseded_by` cognitive evolution chain).
  3. `semantic`: CJK-bigram + keyword similarity entanglement between related memories.
  4. `co_domain`: shared key-family resonance (`profile.*`, `pref.*`, `okr.*`, `arch.*`, etc.).
- **Nebula Clouds (`clusters`)**: automatic thematic & thermodynamic clustering with
  counts, average temperature, and per-cloud visual palette.
"""

from __future__ import annotations

import copy
import json
import math
import re
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from daedalus.domain.ids import utc_now
from daedalus.harness.contracts import MemoryLayer
from daedalus.harness.memory import MemoryRecord, PersonalMemoryStore, classify_temperature
from daedalus.infrastructure.store.event_store import EventStore

DEMO_SOURCE_PREFIX = "demo_nebula:"
DEMO_MEMORY_SCOPE = "demo_nebula"

_MISSION_ID_RE = re.compile(r"\b(mission_[A-Za-z0-9_]+|msn_[A-Za-z0-9_]+)\b")
_SESSION_REF_RE = re.compile(r"session:([A-Za-z0-9_-]+)")
_ASCII_WORD_RE = re.compile(r"[a-z0-9_]{2,}", re.IGNORECASE)
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]{2,}")

_STOP_TOKENS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "have",
        "will",
        "into",
        "我们",
        "目前",
        "使用",
        "需要",
        "进行",
        "必须",
        "已经",
        "或者",
        "以及",
        "用于",
        "一个",
        "通过",
        "不要",
        "所有",
        "明确",
        "直接",
        "优先",
        "记录",
        "记忆",
        "任务",
        "工作",
    }
)

_CLUSTER_DEFS: dict[str, dict[str, str]] = {
    "core_principles": {
        "name": "核心底色与原则",
        "icon": "🔥",
        "color": "#ff9f43",
        "glow": "rgba(255, 159, 67, 0.24)",
        "description": "钉选底色与长期生效的沟通/汇报准则",
    },
    "identity_org": {
        "name": "个人画像与团队",
        "icon": "🏢",
        "color": "#54a0ff",
        "glow": "rgba(84, 160, 255, 0.24)",
        "description": "组织归属、角色分工、常用工具与协作节奏",
    },
    "reports_metrics": {
        "name": "周报与业务指标",
        "icon": "📊",
        "color": "#a29bfe",
        "glow": "rgba(162, 155, 254, 0.24)",
        "description": "周报结构、OKR 风险口径与计划/交付边界",
    },
    "meetings_docs": {
        "name": "纪要与知识溯源",
        "icon": "📝",
        "color": "#00d2d3",
        "glow": "rgba(0, 210, 211, 0.24)",
        "description": "会议纪要拆分、只读素材保护与原文引用规范",
    },
    "engineering_arch": {
        "name": "工程架构与安全",
        "icon": "⚙️",
        "color": "#7c6cff",
        "glow": "rgba(124, 108, 255, 0.24)",
        "description": "上下文治理、Blob 存证、模型预算与本地安全边界",
    },
    "fading_traces": {
        "name": "已演化与渐冷旧轨",
        "icon": "❄️",
        "color": "#74b9ff",
        "glow": "rgba(116, 185, 255, 0.17)",
        "description": "已被新认知替代的历史版本或长期未命中的低温记录",
    },
    "general_working": {
        "name": "近期协作轨迹",
        "icon": "✨",
        "color": "#48dbfb",
        "glow": "rgba(72, 219, 251, 0.20)",
        "description": "日常对话沉淀的通用背景与临时经历",
    },
}


def _extract_tokens(text: str) -> set[str]:
    """Extract normalized Latin words + CJK bigrams for deterministic bilingual similarity."""
    raw = str(text or "").strip().lower()
    if not raw:
        return set()
    tokens: set[str] = set()
    for word in _ASCII_WORD_RE.findall(raw):
        if word not in _STOP_TOKENS and len(word) <= 32:
            tokens.add(word)
    for run in _CJK_RUN_RE.findall(raw):
        if len(run) <= 4 and run not in _STOP_TOKENS:
            tokens.add(run)
        for idx in range(len(run) - 1):
            bg = run[idx : idx + 2]
            if bg not in _STOP_TOKENS:
                tokens.add(bg)
    return tokens


def _weighted_overlap(
    a: set[str],
    b: set[str],
    idf: dict[str, float],
) -> tuple[float, list[str]]:
    if not a or not b:
        return 0.0, []
    shared = a & b
    if not shared:
        return 0.0, []
    dot = sum(idf.get(t, 1.0) ** 2 for t in shared)
    norm_a = math.sqrt(sum(idf.get(t, 1.0) ** 2 for t in a))
    norm_b = math.sqrt(sum(idf.get(t, 1.0) ** 2 for t in b))
    if norm_a <= 0 or norm_b <= 0:
        return 0.0, []
    score = dot / (norm_a * norm_b)
    # Sort shared terms by highest IDF (most informative concepts first!)
    readable = sorted(shared, key=lambda t: (-idf.get(t, 1.0), -len(t), t))[:4]
    return round(score, 4), readable


def _classify_cluster_id(rec: MemoryRecord, live_temp: float) -> str:
    """Assign each memory record to a meaningful semantic/thermodynamic nebula cloud."""
    if rec.superseded_by or (live_temp < 0.25 and not rec.pinned and not rec.is_protected_from_forgetting):
        return "fading_traces"

    key = (rec.memory_key or "").lower()
    hay = f"{key} {rec.content}".lower()

    if key.startswith("profile.") or any(kw in hay for kw in ("研发效能", "基础架构", "团队", "部门", "转到", "obsidian", "飞书", "常用工具")):
        if key.startswith("pref.") or rec.layer is MemoryLayer.PROCEDURAL:
            pass
        else:
            return "identity_org"

    if key.startswith(("arch.", "security.", "code.")) or any(
        kw in hay
        for kw in (
            "上下文",
            "lost-in-the-middle",
            "blob",
            "token",
            "ollama",
            "脱敏",
            "安全",
            "模型",
            "架构",
            "滑动窗口",
            "扩容",
        )
    ):
        return "engineering_arch"

    if key.startswith(("notes.", "pref.notes")) or any(
        kw in hay for kw in ("纪要", "会议", "drafts/", "sources/", "短哈希", "来源:", "行动项", "未明确")
    ):
        return "meetings_docs"

    if key.startswith(("okr.", "report.", "pref.report", "ep.w")) or any(
        kw in hay for kw in ("周报", "okr", "指标", "已交付", "计划", "里程碑", "红黄绿", "管理层")
    ):
        if rec.pinned and rec.layer is MemoryLayer.PROCEDURAL:
            return "core_principles"
        return "reports_metrics"

    if rec.pinned or rec.layer is MemoryLayer.PROCEDURAL or key.startswith(("core.", "pref.")):
        return "core_principles"

    return "general_working"


def _resolve_origin_mission(
    rec: MemoryRecord,
    missions_by_id: dict[str, dict[str, Any]],
    session_to_mission: dict[str, str],
) -> tuple[str, str, str, bool]:
    """Return `(origin_node_id, origin_title, real_mission_id, is_demo)` or empty tuple."""
    src = str(rec.source_ref or "").strip()

    # 1. Virtual demo origin encoded cleanly in source_ref (never pollutes real chat sidebar!)
    if src.startswith(DEMO_SOURCE_PREFIX):
        # Format: demo_nebula:origin:<slug>|<title>
        parts = src.split(":", 2)
        if len(parts) == 3 and parts[1] == "origin":
            slug_and_title = parts[2]
            if "|" in slug_and_title:
                slug, title = slug_and_title.split("|", 1)
            else:
                slug, title = slug_and_title, slug_and_title
            return (f"origin:demo:{slug.strip()}", title.strip(), "", True)

    # 2. Direct mission scope (`mission:<id>`)
    if rec.scope.startswith("mission:"):
        mid = rec.scope.split(":", 1)[1].strip()
        if mid:
            meta = missions_by_id.get(mid)
            title = str(meta["title"] or meta["objective"][:28]) if meta else mid
            return (f"origin:mission:{mid}", title, mid, False)

    # 3. Mission ID embedded in source_ref (`auto_learned:<mid>`, `revision_rule:<mid>`, etc.)
    m_match = _MISSION_ID_RE.search(src)
    if m_match:
        mid = m_match.group(1)
        meta = missions_by_id.get(mid)
        title = str(meta["title"] or meta["objective"][:28]) if meta else mid
        return (f"origin:mission:{mid}", title, mid, False)

    # 4. Session reference (`session:<sid>`) -> map via sessions table
    s_match = _SESSION_REF_RE.search(src)
    if s_match:
        sid = s_match.group(1)
        mid = session_to_mission.get(sid, "")
        if mid:
            meta = missions_by_id.get(mid)
            title = str(meta["title"] or meta["objective"][:28]) if meta else mid
            return (f"origin:mission:{mid}", title, mid, False)

    return ("", "", "", False)


def _key_domain_prefix(memory_key: str) -> str:
    clean = str(memory_key or "").strip().lower()
    if "." not in clean:
        return ""
    head = clean.split(".", 1)[0]
    if head in {"ep", "session", "mem"}:
        return ""
    return head


def _nebula_data_fingerprint(
    memory: PersonalMemoryStore,
    store: EventStore,
    *,
    now_iso: str,
) -> tuple[Any, ...]:
    """Compute a fast SQLite + in-memory change fingerprint to safely cache Nebula graphs."""
    mem_sig: tuple[Any, ...] = (0, "", 0, 0, 0, 0, 0.0)
    mission_sig: tuple[Any, ...] = (0, "")
    try:
        row = store.connection.execute(
            """
            SELECT COUNT(*),
                   COALESCE(MAX(updated_at), ''),
                   COALESCE(SUM(access_count), 0),
                   COALESCE(SUM(CASE WHEN superseded_by != '' THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN verified != 0 THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN pinned != 0 THEN 1 ELSE 0 END), 0),
                   COALESCE(ROUND(SUM(temperature), 4), 0.0)
            FROM memories
            """
        ).fetchone()
        if row is not None:
            mem_sig = (int(row[0]), str(row[1]), int(row[2]), int(row[3]), int(row[4]), int(row[5]), float(row[6]))
    except Exception:  # noqa: BLE001 - resilient if table absent
        pass
    try:
        mrow = store.connection.execute(
            "SELECT COUNT(*), COALESCE(MAX(updated_at), '') FROM missions"
        ).fetchone()
        if mrow is not None:
            mission_sig = (int(mrow[0]), str(mrow[1]))
    except Exception:  # noqa: BLE001 - resilient if table absent
        pass
    time_bucket = now_iso if now_iso else utc_now()[:16]  # 1-minute bucket for live temperature decay
    return (memory.mutation_version, mem_sig, mission_sig, time_bucket)


def build_memory_nebula(
    memory: PersonalMemoryStore,
    store: EventStore,
    *,
    include_superseded: bool = True,
    include_tainted: bool = True,
    now_iso: str = "",
) -> dict[str, Any]:
    """Build the full relational Memory Nebula graph (nodes, edges, clusters, summary)."""
    cache_key = (bool(include_superseded), bool(include_tainted), str(now_iso or ""))
    fingerprint = _nebula_data_fingerprint(memory, store, now_iso=now_iso)
    cache_store = getattr(memory, "_nebula_cache", None)
    cache_lock = getattr(memory, "_state_lock", None)
    if isinstance(cache_store, dict) and cache_lock is not None:
        with cache_lock:
            cached = cache_store.get(cache_key)
            if cached is not None and cached[0] == fingerprint:
                return copy.deepcopy(cached[1])
    now = now_iso or utc_now()
    records = memory.list_memories(
        scopes=(),
        include_unverified=True,
        include_tainted=include_tainted,
        include_superseded=include_superseded,
        limit=500,
    )

    missions_by_id: dict[str, dict[str, Any]] = {}
    session_to_mission: dict[str, str] = {}
    try:
        for row in store.connection.execute(
            "SELECT mission_id, title, objective, status, created_at, updated_at FROM missions ORDER BY updated_at DESC LIMIT 250"
        ).fetchall():
            d = dict(row)
            missions_by_id[str(d["mission_id"])] = d
        for row in store.connection.execute("SELECT session_id, mission_id FROM sessions").fetchall():
            session_to_mission[str(row["session_id"])] = str(row["mission_id"])
    except Exception:  # noqa: BLE001 - resilient if table absent in isolated store tests
        pass

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    edge_keys: set[tuple[str, str, str]] = set()
    origin_nodes: dict[str, dict[str, Any]] = {}
    origin_cluster_votes: dict[str, Counter[str]] = {}
    rec_by_id: dict[str, MemoryRecord] = {r.memory_id: r for r in records}
    tokens_by_id: dict[str, set[str]] = {}
    cluster_members: dict[str, list[dict[str, Any]]] = {}

    hot_count = 0
    warm_count = 0
    cold_count = 0
    demo_count = 0
    temp_sum = 0.0

    for rec in records:
        live_temp = rec.live_temperature(now_iso=now)
        band = classify_temperature(live_temp).value
        if band == "hot":
            hot_count += 1
        elif band == "warm":
            warm_count += 1
        else:
            cold_count += 1
        temp_sum += live_temp

        is_demo = rec.scope == DEMO_MEMORY_SCOPE or str(rec.source_ref or "").startswith(DEMO_SOURCE_PREFIX)
        if is_demo:
            demo_count += 1

        cluster_id = _classify_cluster_id(rec, live_temp)
        origin_id, origin_title, real_mid, origin_is_demo = _resolve_origin_mission(rec, missions_by_id, session_to_mission)

        # Short display label for star canvas
        short_label = (rec.memory_key or "").strip()
        if not short_label or short_label.startswith(("pref.auto.", "pref.rule.", "session.")):
            short_label = rec.content.strip()[:16] + ("…" if len(rec.content.strip()) > 16 else "")
        elif len(short_label) > 22:
            short_label = short_label[:21] + "…"

        mem_node = {
            "id": rec.memory_id,
            "kind": "memory",
            "label": short_label,
            "memory_key": rec.memory_key,
            "content": rec.content,
            "layer": rec.layer.value,
            "scope": rec.scope,
            "cluster_id": cluster_id,
            "temperature": round(live_temp, 4),
            "temperature_band": band,
            "importance": round(rec.importance, 3),
            "access_count": rec.access_count,
            "pinned": rec.pinned,
            "verified": rec.verified,
            "tainted": rec.tainted,
            "superseded_by": rec.superseded_by,
            "source_ref": rec.source_ref,
            "origin_id": origin_id,
            "origin_title": origin_title,
            "origin_mission_id": real_mid,
            "is_demo": is_demo,
            "created_at": rec.created_at,
            "updated_at": rec.updated_at,
            "last_accessed_at": rec.last_accessed_at,
            "radius": round(
                7.5 + min(10.0, rec.importance * 5.0 + math.log1p(rec.access_count) * 2.4 + (2.5 if rec.pinned else 0.0)),
                2,
            ),
        }
        nodes.append(mem_node)
        cluster_members.setdefault(cluster_id, []).append(mem_node)
        tokens_by_id[rec.memory_id] = _extract_tokens(f"{rec.memory_key} {rec.content}")

        # 1. Mission Origin Node + `origin` edge
        if origin_id:
            if origin_id not in origin_nodes:
                mission_meta = missions_by_id.get(real_mid) if real_mid else None
                origin_nodes[origin_id] = {
                    "id": origin_id,
                    "kind": "mission",
                    "label": origin_title[:24] + ("…" if len(origin_title) > 24 else ""),
                    "title": origin_title,
                    "mission_id": real_mid,
                    "mission_url": f"/wings?mission={quote(real_mid, safe='')}" if real_mid else "",
                    "status": str(mission_meta["status"]) if mission_meta else "ORIGIN",
                    "cluster_id": cluster_id,
                    "spawned_count": 0,
                    "is_demo": origin_is_demo,
                    "radius": 13.0,
                }
            origin_nodes[origin_id]["spawned_count"] += 1
            origin_cluster_votes.setdefault(origin_id, Counter())[cluster_id] += 1
            ekey = (origin_id, rec.memory_id, "origin")
            if ekey not in edge_keys:
                edge_keys.add(ekey)
                edges.append(
                    {
                        "source": origin_id,
                        "target": rec.memory_id,
                        "kind": "origin",
                        "weight": 0.92,
                        "directed": True,
                        "label": "由该任务长出",
                    }
                )

    # Assign each Mission Origin Node to the dominant nebula cloud it spawned
    for oid, onode in origin_nodes.items():
        votes = origin_cluster_votes.get(oid)
        if votes:
            # Prefer non-fading cluster when mission spawned both active and fading memories
            non_fading = [(cid, cnt) for cid, cnt in votes.most_common() if cid != "fading_traces"]
            onode["cluster_id"] = non_fading[0][0] if non_fading else votes.most_common(1)[0][0]
        onode["radius"] = round(11.5 + min(7.0, onode["spawned_count"] * 1.1), 2)
        nodes.append(onode)

    # 2. `evolution` edges (authentic superseded_by chains)
    for rec in records:
        if rec.superseded_by and rec.superseded_by in rec_by_id:
            ekey = (rec.memory_id, rec.superseded_by, "evolution")
            if ekey not in edge_keys:
                edge_keys.add(ekey)
                edges.append(
                    {
                        "source": rec.memory_id,
                        "target": rec.superseded_by,
                        "kind": "evolution",
                        "weight": 1.0,
                        "directed": True,
                        "label": "认知演化更新",
                    }
                )

    # 3. `semantic` entanglement edges (IDF-weighted bilingual overlap, top-3 per memory)
    mem_ids = [r.memory_id for r in records]
    doc_freq: Counter[str] = Counter()
    for mid in mem_ids:
        for tok in tokens_by_id[mid]:
            doc_freq[tok] += 1
    n_docs = max(1, len(mem_ids))
    idf: dict[str, float] = {tok: math.log((n_docs + 1.0) / (df + 1.0)) + 1.0 for tok, df in doc_freq.items()}

    pair_candidates: dict[str, list[tuple[float, str, list[str]]]] = {mid: [] for mid in mem_ids}
    for i in range(len(mem_ids)):
        id_a = mem_ids[i]
        tok_a = tokens_by_id[id_a]
        if not tok_a:
            continue
        for j in range(i + 1, len(mem_ids)):
            id_b = mem_ids[j]
            tok_b = tokens_by_id[id_b]
            if not tok_b:
                continue
            score, shared = _weighted_overlap(tok_a, tok_b, idf)
            if (len(shared) >= 2 and score >= 0.055) or (len(shared) == 1 and score >= 0.08):
                pair_candidates[id_a].append((score, id_b, shared))
                pair_candidates[id_b].append((score, id_a, shared))

    for mid, cands in pair_candidates.items():
        cands.sort(key=lambda item: (-item[0], item[1]))
        for score, other_id, shared in cands[:3]:
            a, b = (mid, other_id) if mid < other_id else (other_id, mid)
            if (a, b, "evolution") in edge_keys or (b, a, "evolution") in edge_keys:
                continue
            ekey = (a, b, "semantic")
            if ekey not in edge_keys:
                edge_keys.add(ekey)
                edges.append(
                    {
                        "source": a,
                        "target": b,
                        "kind": "semantic",
                        "weight": round(min(1.0, score * 3.2), 3),
                        "directed": False,
                        "shared_terms": shared,
                        "label": "语义缠绕 · " + " / ".join(shared[:3]),
                    }
                )

    # 4. `co_domain` resonance edges (shared key domain prefix when not already linked)
    domain_buckets: dict[str, list[str]] = {}
    for rec in records:
        if rec.superseded_by:
            continue
        dom = _key_domain_prefix(rec.memory_key)
        if dom:
            domain_buckets.setdefault(dom, []).append(rec.memory_id)

    for dom, members in domain_buckets.items():
        if len(members) < 2:
            continue
        for idx in range(len(members) - 1):
            a, b = sorted((members[idx], members[idx + 1]))
            if (a, b, "semantic") in edge_keys or (a, b, "evolution") in edge_keys or (b, a, "evolution") in edge_keys:
                continue
            ekey = (a, b, "co_domain")
            if ekey not in edge_keys:
                edge_keys.add(ekey)
                edges.append(
                    {
                        "source": a,
                        "target": b,
                        "kind": "co_domain",
                        "weight": 0.48,
                        "directed": False,
                        "label": f"同域共振 · {dom}.*",
                    }
                )

    # Build cluster catalog with stats & deterministic radial anchor hints
    clusters: list[dict[str, Any]] = []
    sorted_cluster_ids = sorted(
        cluster_members.keys(),
        key=lambda cid: (-len(cluster_members[cid]), cid),
    )
    for cid in sorted_cluster_ids:
        members = cluster_members[cid]
        meta = _CLUSTER_DEFS.get(cid, _CLUSTER_DEFS["general_working"])
        c_temps = [m["temperature"] for m in members]
        c_hot = sum(1 for m in members if m["temperature_band"] == "hot")
        c_missions = sorted({m["origin_id"] for m in members if m.get("origin_id")})
        clusters.append(
            {
                "cluster_id": cid,
                "name": meta["name"],
                "icon": meta["icon"],
                "color": meta["color"],
                "glow": meta["glow"],
                "description": meta["description"],
                "memory_count": len(members),
                "hot_count": c_hot,
                "avg_temperature": round(sum(c_temps) / max(1, len(c_temps)), 3),
                "node_ids": [m["id"] for m in members],
                "mission_origin_ids": c_missions,
            }
        )

    origin_edges = sum(1 for e in edges if e["kind"] == "origin")
    evo_edges = sum(1 for e in edges if e["kind"] == "evolution")
    sem_edges = sum(1 for e in edges if e["kind"] == "semantic")
    dom_edges = sum(1 for e in edges if e["kind"] == "co_domain")

    result = {
        "generated_at": now,
        "summary": {
            "cluster_count": len(clusters),
            "memory_count": len(records),
            "mission_origin_count": len(origin_nodes),
            "edge_count": len(edges),
            "origin_edge_count": origin_edges,
            "evolution_edge_count": evo_edges,
            "semantic_edge_count": sem_edges,
            "co_domain_edge_count": dom_edges,
            "avg_temperature": round(temp_sum / len(records), 3) if records else 0.0,
            "hot_count": hot_count,
            "warm_count": warm_count,
            "cold_count": cold_count,
            "demo_count": demo_count,
            "has_demo": demo_count > 0,
        },
        "clusters": clusters,
        "nodes": nodes,
        "edges": edges,
    }
    if isinstance(cache_store, dict) and cache_lock is not None:
        with cache_lock:
            if len(cache_store) >= 8:
                cache_store.clear()
            cache_store[cache_key] = (fingerprint, copy.deepcopy(result))
    return result


def clear_demo_nebula(memory: PersonalMemoryStore, *, actor: str = "owner") -> dict[str, Any]:
    """Surgically delete ONLY reversible `demo_nebula`-scoped memories, leaving real memories untouched."""
    target_ids = memory.list_memory_ids_matching(exact_scopes=(DEMO_MEMORY_SCOPE,))
    removed_ids: list[str] = []
    for mid in target_ids:
        if memory.forget(mid, actor=actor):
            removed_ids.append(mid)
    return {"cleared": True, "removed_count": len(removed_ids), "removed_ids": removed_ids}


def _collect_demo_seeder_memory_ids(memory: PersonalMemoryStore, *, scope: str = "global") -> set[str]:
    """Query authoritative EventStore (`events_for('memory:<scope>')`, `MemoryRecorded`) for `demo_seeder` provenance."""
    import sqlite3

    store = getattr(memory, "store", None)
    if store is None or not hasattr(store, "events_for"):
        return set()
    ids: set[str] = set()
    try:
        events = store.events_for(f"memory:{scope}", after_sequence=0)
    except (OSError, sqlite3.Error):
        return set()
    for evt in events:
        if (
            evt.event_type == "MemoryRecorded"
            and str(evt.actor or "") == "demo_seeder"
            and isinstance(evt.payload, dict)
            and str(evt.payload.get("source_ref") or "").startswith(DEMO_SOURCE_PREFIX)
        ):
            mid = str(evt.payload.get("memory_id") or "")
            if mid:
                ids.add(mid)
    return ids


def _is_verified_legacy_demo_record(
    rec: MemoryRecord,
    *,
    referenced_ids: set[str],
    demo_seeder_ids: set[str],
) -> bool:
    """True ONLY when a pre-v0.7 global row has verifiable demo provenance and no evolution chain."""
    if rec.scope != "global":
        return False
    # Never delete or disturb any record participating in a real cognitive evolution chain.
    if rec.superseded_by or rec.memory_id in referenced_ids:
        return False
    # 1. Authoritative EventStore provenance (`memory:global` / `MemoryRecorded` / `actor == 'demo_seeder'`).
    if rec.memory_id in demo_seeder_ids:
        return True
    # 2. Exact narrow pre-v0.7 compatibility sentinel (`legacy.demo.item` + `demo_nebula:legacy`).
    return rec.source_ref == f"{DEMO_SOURCE_PREFIX}legacy" and rec.memory_key == "legacy.demo.item"


def seed_demo_nebula(
    memory: PersonalMemoryStore,
    *,
    reset: bool = False,
    actor: str = "demo_seeder",
) -> dict[str, Any]:
    """Populate a rich, reversible demo constellation strictly inside `scope='demo_nebula'`.

    Keeping demo records inside `scope='demo_nebula'` guarantees real conversations
    (which recall only `global` + `mission:<id>`) NEVER absorb synthetic demo facts
    or preferences. Unverified non-demo records are NEVER deleted even if they happen
    to carry a `demo_nebula:` prefix in `source_ref`.
    """
    existing_demo = memory.list_memories(
        scopes=(DEMO_MEMORY_SCOPE,),
        include_unverified=True,
        include_tainted=True,
        include_superseded=True,
        limit=500,
    )
    global_rows = memory.list_memories(
        scopes=("global",),
        include_unverified=True,
        include_tainted=True,
        include_superseded=True,
        limit=500,
    )
    referenced_ids = {r.superseded_by for r in global_rows if r.superseded_by}
    demo_seeder_ids = _collect_demo_seeder_memory_ids(memory, scope="global")
    verified_legacy = [
        r
        for r in global_rows
        if _is_verified_legacy_demo_record(
            r,
            referenced_ids=referenced_ids,
            demo_seeder_ids=demo_seeder_ids,
        )
    ]
    for legacy_rec in verified_legacy:
        memory.forget(legacy_rec.memory_id, actor=actor)

    if existing_demo and not reset:
        return {
            "seeded": False,
            "already_present": True,
            "demo_count": len(existing_demo),
            "created_count": 0,
        }
    if existing_demo and reset:
        clear_demo_nebula(memory, actor=actor)

    origin_weekly = f"{DEMO_SOURCE_PREFIX}origin:weekly_w48|第 48 周项目周报整理"
    origin_profile = f"{DEMO_SOURCE_PREFIX}origin:org_align|工作习惯与团队背景对齐"
    origin_notes = f"{DEMO_SOURCE_PREFIX}origin:q4_arch_notes|Q4 架构评审会议纪要"
    origin_pilot = f"{DEMO_SOURCE_PREFIX}origin:local_pilot|本地模型与安全边界实测"

    now_dt = datetime.now(UTC)
    ts_warm_3d = (now_dt - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_warm_5d = (now_dt - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_warm_7d = (now_dt - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_warm_9d = (now_dt - timedelta(days=9)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cold_ts_1 = (now_dt - timedelta(days=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cold_ts_2 = (now_dt - timedelta(days=28)).strftime("%Y-%m-%dT%H:%M:%SZ")

    created = 0

    def _add(
        *,
        layer: MemoryLayer,
        memory_key: str,
        content: str,
        source_ref: str,
        importance: float = 0.65,
        pinned: bool = False,
        confirmed_by: str = "",
        hits: int = 0,
        now_iso: str = "",
    ) -> MemoryRecord:
        nonlocal created
        outcome = memory.remember(
            layer=layer,
            scope=DEMO_MEMORY_SCOPE,
            memory_key=memory_key,
            content=content,
            importance=importance,
            pinned=pinned,
            confirmed_by=confirmed_by,
            source_ref=source_ref,
            actor=actor,
            now_iso=now_iso,
        )
        if outcome.created:
            created += 1
        rec = outcome.record
        for _ in range(max(0, hits)):
            rec = memory.reinforce_memory(rec.memory_id, actor=actor, now_iso=now_iso)
        return rec

    # --- Origin 1: Weekly Report & Metrics ---
    _add(
        layer=MemoryLayer.PROCEDURAL,
        memory_key="pref.report.lead",
        content="周报一律结论先行：先用 3 条核心结论总结本周交付，再用表格列出产出指标、风险与下周优先级",
        source_ref=origin_weekly,
        importance=0.92,
        pinned=True,
        confirmed_by="owner",
        hits=7,
    )
    _add(
        layer=MemoryLayer.PROCEDURAL,
        memory_key="pref.report.plan_vs_done",
        content="绝不要把下周计划写成已交付进展，未验收事项必须明确标注「计划」或「进行中」并保留出处",
        source_ref=origin_weekly,
        importance=0.90,
        pinned=True,
        confirmed_by="owner",
        hits=6,
    )
    _add(
        layer=MemoryLayer.SEMANTIC,
        memory_key="okr.risk_colors",
        content="季度 OKR 周报风险统一使用红黄绿三色标注，并在风险表里注明负责人与预计恢复日期",
        source_ref=origin_weekly,
        importance=0.62,
        hits=2,
        now_iso=ts_warm_5d,
    )
    _add(
        layer=MemoryLayer.EPISODIC,
        memory_key="ep.w48_summary",
        content="第 48 周周报完成上下文治理引擎与证据溯源上线汇报，草稿已落盘至 drafts/weekly-w48.md",
        source_ref=origin_weekly,
        importance=0.55,
        hits=1,
        now_iso=ts_warm_3d,
    )

    # --- Origin 2: Personal Identity, Org & Evolution Chain 1 ---
    old_org = _add(
        layer=MemoryLayer.SEMANTIC,
        memory_key="profile.org",
        content="我在研发效能组负责周报自动化与项目效能度量指标建设",
        source_ref=origin_profile,
        importance=0.65,
        hits=2,
    )
    _, new_org = memory.evolve_memory(
        old_org.memory_id,
        new_content="我现在转到了基础架构与 AI 平台组，主要负责个人助理内核、记忆系统与上下文治理",
        actor=actor,
        source_ref=origin_profile,
    )
    created += 1
    for _ in range(4):
        memory.reinforce_memory(new_org.memory_id, actor=actor)

    _add(
        layer=MemoryLayer.SEMANTIC,
        memory_key="profile.tools",
        content="日常知识沉淀用 Obsidian 与 Markdown，周报与纪要同步发飞书群前必须经人工签批确认",
        source_ref=origin_profile,
        importance=0.60,
        hits=2,
        now_iso=ts_warm_7d,
    )
    _add(
        layer=MemoryLayer.SEMANTIC,
        memory_key="profile.team",
        content="目前所在 AI 平台小组共 8 人，每周五 17:00 固定对齐周报交付与下周里程碑",
        source_ref=origin_profile,
        importance=0.58,
        hits=1,
        now_iso=ts_warm_7d,
    )
    # Pending procedural proposal (shows amber unverified star in Nebula!)
    prop = memory.propose_preference(
        memory_key="pref.exec_brief",
        content="向管理层汇报时控制在一页以内，先讲业务收益与风险敞口再附技术细节",
        scope=DEMO_MEMORY_SCOPE,
        source_ref=origin_profile,
        actor=actor,
    )
    if prop.created:
        created += 1

    # --- Origin 3: Meeting Notes, Citations & Evolution Chain 2 ---
    _add(
        layer=MemoryLayer.PROCEDURAL,
        memory_key="pref.notes.structure",
        content="会议纪要必须按「已决定」「待确认」「行动项」三段拆分，缺负责人或截止日期时统一写「未明确」",
        source_ref=origin_notes,
        importance=0.90,
        pinned=True,
        confirmed_by="owner",
        hits=6,
    )
    _add(
        layer=MemoryLayer.SEMANTIC,
        memory_key="notes.readonly_sources",
        content="所有原始会议笔记挂载在只读 sources/ 目录，生成纪要草稿一律写入 drafts/ 目录防止覆盖原件",
        source_ref=origin_notes,
        importance=0.60,
        hits=1,
        now_iso=ts_warm_5d,
    )
    _add(
        layer=MemoryLayer.SEMANTIC,
        memory_key="notes.citation_format",
        content="会议纪要与周报中的关键决策和量化数据需附带 [来源: 文件#小标题 @短哈希] 以便回溯原文出处",
        source_ref=origin_notes,
        importance=0.66,
        hits=2,
        now_iso=ts_warm_3d,
    )

    old_ctx = _add(
        layer=MemoryLayer.SEMANTIC,
        memory_key="arch.context_policy",
        content="早期长任务仅用固定 20 条滑动窗口按字符粗略截断历史消息",
        source_ref=origin_notes,
        importance=0.62,
        hits=1,
    )
    _, new_ctx = memory.evolve_memory(
        old_ctx.memory_id,
        new_content="长任务上下文采用 4 级渐进压缩、U 型尾部状态锚点与确定性证据账本，防止 Lost-in-the-Middle",
        actor=actor,
        source_ref=origin_notes,
    )
    created += 1
    for _ in range(3):
        memory.reinforce_memory(new_ctx.memory_id, actor=actor)

    # --- Origin 4: Local Model Pilot, Provenance & Fading Cold Traces ---
    _add(
        layer=MemoryLayer.SEMANTIC,
        memory_key="security.local_first",
        content="涉及未公开的内部周报或原始会议记录时，优先使用脱敏副本或本地 Ollama 模型处理",
        source_ref=origin_pilot,
        importance=0.60,
        hits=1,
        now_iso=ts_warm_9d,
    )
    _add(
        layer=MemoryLayer.SEMANTIC,
        memory_key="arch.blob_provenance",
        content="超长工具输出经内容寻址 blob_sha256 落盘存证，模型可通过受控只读 blob_read 按需精查原文片段",
        source_ref=origin_pilot,
        importance=0.62,
        hits=1,
        now_iso=ts_warm_5d,
    )
    _add(
        layer=MemoryLayer.EPISODIC,
        memory_key="ep.output_budget_fix",
        content="完成推理模型输出预算扩容实测：均衡档提升至 4096 tokens、深度档 8192 tokens 并支持自动倍增重试",
        source_ref=origin_pilot,
        importance=0.56,
        hits=1,
        now_iso=ts_warm_3d,
    )
    # Cold fading memories (relative timestamps so they reliably stay in the cool blue COLD band!)
    _add(
        layer=MemoryLayer.EPISODIC,
        memory_key="ep.legacy_export",
        content="早期测试过旧版静态周报 CSV 导出脚本，现已由 Markdown 草稿与今日简报替代",
        source_ref=origin_pilot,
        importance=0.28,
        now_iso=cold_ts_1,
    )
    _add(
        layer=MemoryLayer.EPISODIC,
        memory_key="ep.old_proxy_probe",
        content="上个月临时排查过本地回环代理端口与网关超时参数记录",
        source_ref=origin_pilot,
        importance=0.24,
        now_iso=cold_ts_2,
    )

    memory.evaluate_temperatures()
    return {
        "seeded": True,
        "already_present": False,
        "created_count": created,
        "demo_count": created,
    }


# ---------------------------------------------------------------------------
# P2-REQ-12 / Spec v2 Appendix A.11: Nebula 2.0 living dossiers, conflicts,
# 30-day read-only timeline & 2K sanitized PNG/SVG card data
# ---------------------------------------------------------------------------


def _memory_temp_band(temp: float) -> str:
    if temp >= 0.72:
        return "hot"
    if temp >= 0.35:
        return "warm"
    return "cold"


def build_living_dossiers(memory_store: Any, *, include_tainted: bool = False) -> list[dict[str, Any]]:
    """Aggregate memories by `memory_key` into living topic dossiers across all scopes."""
    from daedalus.infrastructure.redact import redact_text

    records = memory_store.list_memories(
        scopes=(),
        include_unverified=True,
        include_tainted=include_tainted,
        include_superseded=True,
        limit=500,
    )
    groups: dict[str, list[Any]] = {}
    for rec in records:
        key = str(rec.memory_key or "").strip() or f"anon:{rec.memory_id[:10]}"
        groups.setdefault(key, []).append(rec)

    dossiers: list[dict[str, Any]] = []
    for topic_key, recs in sorted(groups.items()):
        active = [r for r in recs if not getattr(r, "superseded_by", "")]
        active.sort(key=lambda r: (getattr(r, "updated_at", ""), r.live_temperature()), reverse=True)
        chosen = active[0] if active else sorted(recs, key=lambda r: getattr(r, "updated_at", ""), reverse=True)[0]
        missions = sorted({str(r.source_ref) for r in recs if getattr(r, "source_ref", "")})
        temp = float(chosen.live_temperature())
        dossiers.append(
            {
                "topic_key": redact_text(topic_key),
                "active_memory": {
                    "memory_id": chosen.memory_id,
                    "content": redact_text(chosen.content),
                    "layer": chosen.layer.value,
                    "temperature": round(temp, 3),
                    "verified": bool(chosen.verified),
                    "tainted": bool(chosen.tainted),
                },
                "history_count": len(recs),
                "source_missions": [redact_text(m) for m in missions[:20]],
                "band": _memory_temp_band(temp),
                "updated_at": str(getattr(chosen, "updated_at", "") or ""),
            }
        )
    dossiers.sort(key=lambda d: d["active_memory"]["temperature"], reverse=True)
    return dossiers


def detect_decision_conflicts(memory_store: Any, *, store: Any = None) -> list[dict[str, Any]]:
    """Detect unresolved same-`topic_key` conflicts (pure read + optional ledger merge).

    Flags a topic as conflicted when either:
    1. Multiple active (non-superseded) clean memories hold conflicting contents on the same key, OR
    2. An unverified (`verified=False`) active memory auto-superseded an earlier conflicting clean
       statement on the same key without explicit human confirmation.
    """
    from daedalus.infrastructure.redact import redact_text

    records = memory_store.list_memories(
        scopes=(),
        include_unverified=True,
        include_tainted=False,
        include_superseded=True,
        limit=500,
    )
    by_key: dict[str, list[Any]] = {}
    for rec in records:
        key = str(rec.memory_key or "").strip()
        if not key:
            continue
        by_key.setdefault(key, []).append(rec)

    conflicts: list[dict[str, Any]] = []
    for key, all_recs in sorted(by_key.items()):
        active_recs = [r for r in all_recs if not getattr(r, "superseded_by", "")]
        active_contents = {r.content.strip() for r in active_recs}
        all_contents = {r.content.strip() for r in all_recs}
        if len(active_recs) >= 2 and len(active_contents) >= 2:
            conflict_entries = active_recs
        elif len(active_recs) == 1 and not bool(getattr(active_recs[0], "verified", False)) and len(all_contents) >= 2:
            conflict_entries = all_recs
        else:
            continue
        conflicts.append(
            {
                "conflict_id": f"cmp:{key}",
                "topic_key": key,
                "status": "OPEN",
                "count": len(conflict_entries),
                "entries": [
                    {
                        "memory_id": r.memory_id,
                        "content": redact_text(r.content)[:300],
                        "updated_at": str(getattr(r, "updated_at", "") or ""),
                    }
                    for r in conflict_entries[:10]
                ],
            }
        )
    if store is not None:
        try:
            rows = store.connection.execute(
                "SELECT conflict_id, topic_key, status, detail_json, created_at "
                "FROM decision_conflicts WHERE status = 'OPEN' ORDER BY created_at DESC",
            ).fetchall()
            seen = {c["conflict_id"] for c in conflicts}
            for row in rows:
                cid = str(row[0])
                if cid in seen:
                    continue
                try:
                    detail = json.loads(str(row[3] or "{}"))
                except ValueError:
                    detail = {}
                conflicts.append(
                    {
                        "conflict_id": cid,
                        "topic_key": str(row[1]),
                        "status": str(row[2]),
                        "count": int(detail.get("count", 2)) if isinstance(detail, dict) else 2,
                        "entries": detail.get("entries", []) if isinstance(detail, dict) else [],
                        "created_at": str(row[4] or ""),
                    }
                )
        except Exception:  # noqa: BLE001
            pass
    return conflicts


def build_nebula_timeline(memory_store: Any, *, days: int = 30, as_of: str = "") -> dict[str, Any]:
    """Read-only 30-day memory evolution timeline (never mutates store state)."""
    from datetime import UTC, datetime, timedelta

    safe_days = max(1, min(int(days), 365))
    if as_of.strip():
        try:
            anchor = datetime.fromisoformat(as_of.strip().replace("Z", "+00:00"))
            if anchor.tzinfo is None:
                anchor = anchor.replace(tzinfo=UTC)
        except ValueError:
            anchor = datetime.now(UTC)
    else:
        anchor = datetime.now(UTC)

    records = memory_store.list_memories(
        scopes=(),
        include_unverified=True,
        include_tainted=False,
        include_superseded=True,
        limit=500,
    )
    snapshots: list[dict[str, Any]] = []
    for offset in range(safe_days - 1, -1, -1):
        day_dt = anchor - timedelta(days=offset)
        day_str = day_dt.strftime("%Y-%m-%d")
        day_cutoff = day_dt.replace(hour=23, minute=59, second=59, tzinfo=UTC).isoformat().replace("+00:00", "Z")
        count = 0
        for rec in records:
            ts = str(getattr(rec, "created_at", "") or getattr(rec, "updated_at", "") or "")
            if (ts and ts[:10] <= day_str) or (ts and ts <= day_cutoff):
                count += 1
        snapshots.append({"date": day_str, "memory_count": count})
    return {
        "days": safe_days,
        "snapshots": snapshots,
        "read_only": True,
    }


def _xml_escape(text: str) -> str:
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def _scrub_privacy_text(text: str, *, max_len: int = 0) -> str:
    """Redact secrets and strip local absolute privacy paths (POSIX & Windows)."""
    import re

    from daedalus.infrastructure.redact import redact_text

    s = redact_text(str(text or ""))
    s = re.sub(r"/(?:Users|home|root|private/var|var/folders|var|tmp|etc|opt|srv)/[^\s\"'<>]+", "[PATH_REDACTED]", s)
    s = re.sub(r"~/[^\s\"'<>]+", "[PATH_REDACTED]", s)
    s = re.sub(r"[A-Za-z]:[\\/](?:Users|Documents and Settings|Windows|ProgramData|Temp)[\\/][^\s\"'<>]+", "[PATH_REDACTED]", s, flags=re.IGNORECASE)
    s = re.sub(r"[A-Za-z]:\\[^\s\"'<>]+", "[PATH_REDACTED]", s)
    return s[:max_len] if max_len > 0 else s


def build_sanitized_card_data(
    memory_store: Any,
    *,
    width: int = 2048,
    height: int = 1152,
    title: str = "Dae-Wings Memory Nebula",
) -> dict[str, Any]:
    """Build 2K (`width >= 2048`) sanitized nebula share card data with native SVG output."""
    eff_width = max(2048, int(width))
    eff_height = max(1024, int(height))
    safe_title = _scrub_privacy_text(str(title or "Dae-Wings Memory Nebula"), max_len=100)

    raw_dossiers = build_living_dossiers(memory_store, include_tainted=False)
    sanitized_dossiers: list[dict[str, Any]] = []
    for dos in raw_dossiers:
        active_mem = dict(dos.get("active_memory") or {})
        if active_mem.get("tainted"):
            continue
        sanitized_dossiers.append(
            {
                "topic_key": _scrub_privacy_text(str(dos.get("topic_key") or ""), max_len=120),
                "active_memory": {
                    "memory_id": str(active_mem.get("memory_id") or ""),
                    "content": _scrub_privacy_text(str(active_mem.get("content") or ""), max_len=300),
                    "layer": str(active_mem.get("layer") or ""),
                    "temperature": float(active_mem.get("temperature") or 0.0),
                    "verified": bool(active_mem.get("verified", False)),
                    "tainted": False,
                },
                "history_count": int(dos.get("history_count") or 0),
                "source_missions": [
                    _scrub_privacy_text(str(m), max_len=120)
                    for m in (dos.get("source_missions") or [])[:20]
                ],
                "band": str(dos.get("band") or "warm"),
                "updated_at": str(dos.get("updated_at") or ""),
            }
        )

    nodes: list[dict[str, Any]] = []
    visible_dossiers = sanitized_dossiers[:24]
    for idx, dos in enumerate(visible_dossiers):
        cx = int(eff_width * (0.14 + 0.72 * ((idx % 6) / 5.0)))
        cy = int(eff_height * (0.28 + 0.52 * ((idx // 6) / max(1, (len(visible_dossiers) - 1) // 6))))
        temp = float(dos["active_memory"]["temperature"])
        nodes.append(
            {
                "id": f"node_{idx}",
                "topic_key": _scrub_privacy_text(dos["topic_key"], max_len=80),
                "label": _scrub_privacy_text(dos["active_memory"]["content"], max_len=80),
                "band": dos["band"],
                "temperature": temp,
                "x": cx,
                "y": cy,
                "r": int(26 + temp * 30),
            }
        )

    svg_circles: list[str] = []
    for node in nodes:
        color = "#f97316" if node["band"] == "hot" else ("#38bdf8" if node["band"] == "cold" else "#a855f7")
        svg_circles.append(
            f'<circle cx="{node["x"]}" cy="{node["y"]}" r="{node["r"]}" fill="{color}" fill-opacity="0.72" />'
            f'<text x="{node["x"]}" y="{node["y"] + node["r"] + 26}" fill="#e2e8f0" font-size="20" text-anchor="middle">'
            f'{_xml_escape(node["topic_key"])}</text>'
        )
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{eff_width}" height="{eff_height}" viewBox="0 0 {eff_width} {eff_height}">'
        f'<rect width="100%" height="100%" fill="#0b1020"/>'
        f'<text x="80" y="96" fill="#f8fafc" font-size="48" font-family="sans-serif">{_xml_escape(safe_title)}</text>'
        f'<text x="80" y="142" fill="#94a3b8" font-size="24" font-family="sans-serif">'
        f"Sanitized · {len(sanitized_dossiers)} living dossiers · zero tainted nodes</text>"
        + "".join(svg_circles)
        + "</svg>"
    )
    stats = {
        "dossier_count": len(sanitized_dossiers),
        "node_count": len(nodes),
        "hot_count": sum(1 for d in sanitized_dossiers if d["band"] == "hot"),
        "warm_count": sum(1 for d in sanitized_dossiers if d["band"] == "warm"),
        "cold_count": sum(1 for d in sanitized_dossiers if d["band"] == "cold"),
    }
    return {
        "width": eff_width,
        "height": eff_height,
        "title": safe_title,
        "nodes": nodes,
        "dossiers": visible_dossiers,
        "stats": stats,
        "svg": svg,
    }
