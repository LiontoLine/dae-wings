"""Self-organizing thermodynamic memory automation for Dae-Wings.

Automatically:
1. Classifies durable personal context (`semantic`) vs standing habits/rules (`procedural`)
   from clean user turns while ignoring one-off dated task instructions.
2. Auto-evolves conflicting `semantic` facts under canonical profile keys (cooling superseded
   entries by 0.25x automatically).
3. Proposes standing `procedural` preferences as lightweight 1-click confirmation cards
   (strictly preserving anti-poisoning human sign-off).
4. Runs background temperature refresh and silent cold-memory GC (`T < 0.15`) so users
   never have to manually manage memory layers or click prune buttons.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from daedalus.domain.canonical import sha256_hex
from daedalus.harness.contracts import MemoryLayer
from daedalus.harness.memory import (
    DEFAULT_FORGET_THRESHOLD,
    PersonalMemoryStore,
)
from daedalus.security.outbound import scan_text

_SENTENCE_CAPTURE_RE = re.compile(r"[^。！？?!\n;；]+[。！？?!\n;；]*")
_TRAILING_NON_Q_PUNCT_RE = re.compile(r"[。！!\n;；\s]+$")
_ONE_OFF_MARKERS = (
    "只改这次",
    "仅本次",
    "仅这次",
    "这次先",
    "今天先",
    "暂时先",
    "临时先",
    "just this once",
    "only this time",
)
_QUESTION_ENDINGS = ("?", "？", "吗", "呢", "么")
_INTERROGATIVE_RE = re.compile(
    r"(?:哪[个些位里儿块条家一门边项种]|哪方面|哪部分|什么|怎么|怎样|为何|为什么|多少|几[个项条位次家]|谁|"
    r"是否|是不是|有没有|能不能|可不可以|对不对|对吗|行吗|还是|或者说|请问|帮我确认|请确认|确认一下|帮我查|"
    r"\b(?:what|which|who|where|when|why|how|whether)\b|"
    r"\b(?:can|could|would|will|do|does|did|am|is|are)\s+(?:you|i|we|my|our)\b|"
    r"\b(?:please\s+)?confirm\b)",
    re.IGNORECASE,
)
_HYPOTHETICAL_OR_NEGATED_RE = re.compile(
    r"(?:假设|假如|如果|万一|比如|比方说|举例|例如|譬如|假如说|"
    r"不再负责|已经不负责|不是负责|并非负责|"
    r"\b(?:for example|e\.g\.|suppose|what if|imagine|pretend|let'?s say|if i were)\b)",
    re.IGNORECASE,
)
_FRAMING_PREFIX_RE = re.compile(
    r"^(?:请问|如果|要是|倘若|假设|假如|万一|比如|比方说|举例|例如|帮我确认|请确认|确认一下|"
    r"if|when|should|assuming|supposing|suppose|what if|can you confirm|could you confirm|"
    r"please confirm|for example|e\.g\.|let'?s say)(?:[\s，,:：]|$)",
    re.IGNORECASE,
)
_CHOICE_CONTINUATION_RE = re.compile(
    r"^(?:还是|或者说?|或|\bor\b)",
    re.IGNORECASE,
)
_QUOTED_OR_REPORTED_RE = re.compile(
    r"(?:^[\"“「『].*[\"”」』]$|^(?:他说|她说|别人说|同事说|原文说|文档里写|he said|she said|they said))",
    re.IGNORECASE,
)
_TAG_QUESTION_RE = re.compile(
    r"^(?:对吗|是吗|对不对|是不是|行吗|好吗|可以吗|没错吧|对吧|是吧|"
    r"right|correct|isn'?t it|aren'?t i|don'?t i|am i right)[?？\s]*$",
    re.IGNORECASE,
)


def _is_question_clause(clause: str) -> bool:
    stripped = str(clause or "").strip()
    if not stripped:
        return False
    if stripped.endswith(_QUESTION_ENDINGS):
        return True
    if "?" in stripped or "？" in stripped:
        return True
    if _INTERROGATIVE_RE.search(stripped):
        return True
    return bool(_HYPOTHETICAL_OR_NEGATED_RE.search(stripped))


_PROCEDURAL_CUES = re.compile(
    r"(?:以后|今后|每次|以后每次|一律|请记住|记住|不要把|绝不要|绝不把|"
    r"习惯上|我喜欢|我偏好|我的习惯是|汇报时请|周报请|纪要请|"
    r"请默认|默认用|默认使用|默认按|默认以|默认输出|默认采用|"
    r"始终用|始终使用|始终按|始终保持|请始终|请一直|一直保持|"
    r"\bfrom now on\b|\bby default\b|\bi prefer\b|\bremember that\b|"
    r"\b(?:please\s+|you\s+should\s+|i\s+)?always\s+(?:use|write|format|put|include|reply|respond|keep|start|lead)\b|"
    r"\b(?:please\s+|you\s+should\s+)?never\s+(?:use|write|put|include|claim|state|push|delete|send)\b)",
    re.IGNORECASE,
)

_FIRST_PERSON_RE = re.compile(r"(?:^|[，,；;：:\s])(?:我(?:们)?|本人|i\b|my\b|we\b)", re.IGNORECASE)

_SEMANTIC_PROFILE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "profile.org",
        re.compile(
            r"(?:我(?:现在|目前|已经|刚)?(?:在|属于|换到了?|转到了?|调到了?|加入了?)|刚转到)"
            r"\s*[\u4e00-\u9fffA-Za-z0-9_\- ]{2,28}(?:组|部门|团队|中心|事业部|BU|工作室)"
        ),
    ),
    (
        "profile.role",
        re.compile(
            r"(?:我(?:现在|目前|已经|刚)?(?:主要)?负责|我的角色是|我的岗位是|我(?:现在|目前)?主要做"
            r"|my role is|i am (?:now |currently )?responsible for)\s*[\u4e00-\u9fffA-Za-z0-9_\-、，, ]{2,45}",
            re.IGNORECASE,
        ),
    ),
    (
        "profile.team",
        re.compile(r"(?:我们团队|我带了?|团队有|小组有)\s*[\u4e00-\u9fffA-Za-z0-9_\- ]{2,35}"),
    ),
    (
        "profile.tools",
        re.compile(
            r"(?:我平时用|我们平时用|我主要用|我们常用|常用工具是|我用)\s*[^，,。！？\n]{0,20}"
            r"(?:Obsidian|飞书|钉钉|企微|企业微信|Notion|Git|Word|Excel|Markdown|Cursor|VSCode)",
            re.IGNORECASE,
        ),
    ),
    (
        "profile.project",
        re.compile(
            r"(?:我的主项目是|当前负责的项目是|我做的项目叫|正在推进的项目叫|my main project is)\s*[\u4e00-\u9fffA-Za-z0-9_\- ]{2,40}",
            re.IGNORECASE,
        ),
    ),
)

_OMITTED_SUBJECT_PROFILE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "profile.role",
        re.compile(r"^(?:现在|目前|已经|刚)?(?:主要)?(?:负责|做)\s*[\u4e00-\u9fffA-Za-z0-9_\-、 ]{2,45}"),
    ),
    (
        "profile.tools",
        re.compile(
            r"^(?:平时用|主要用|常用)\s*[^，,。！？\n]{0,20}"
            r"(?:Obsidian|飞书|钉钉|企微|企业微信|Notion|Git|Word|Excel|Markdown|Cursor|VSCode)",
            re.IGNORECASE,
        ),
    ),
)


@dataclass(frozen=True, slots=True)
class AutoMemoryCandidate:
    layer: MemoryLayer
    memory_key: str
    content: str
    reason: str


_SOURCE_REF_BLOCK_RE = re.compile(r"\[已挂载只读素材:[^\]]*\]", re.DOTALL)


def _strip_attached_source_metadata(raw: str) -> str:
    """Remove host-appended source attachment metadata blocks BEFORE sentence splitting.

    Prevents first-person statements inside uploaded filenames or Markdown headings
    from ever being misattributed as the user's own profile/preferences.
    """
    return _SOURCE_REF_BLOCK_RE.sub(" ", str(raw or "")).strip()


def _clean_clause(raw: str) -> str:
    text = " ".join(_strip_attached_source_metadata(raw).split())
    return text


_SCHEDULED_OR_SYSTEM_PREFIXES = (
    "[TRIGGER:",
    "[SCHEDULED_TASK:",
)
_SYSTEM_SNAPSHOT_MARKER = "=== SYSTEM HARVESTED EVIDENCE SNAPSHOT ==="


def is_scheduled_or_system_prompt(raw: str, *, actor: str = "") -> bool:
    """True when text originates from an automated trigger/evidence snapshot rather than user chat."""
    if str(actor or "").strip().lower().startswith("trigger:"):
        return True
    text = str(raw or "").strip()
    if not text:
        return False
    if text.startswith(_SCHEDULED_OR_SYSTEM_PREFIXES):
        return True
    return _SYSTEM_SNAPSHOT_MARKER in text


def classify_and_extract_candidates(user_message: str) -> list[AutoMemoryCandidate]:
    """Deterministically classify durable background facts vs standing preference rules."""
    raw = _strip_attached_source_metadata(user_message)
    if not raw or is_scheduled_or_system_prompt(raw) or len(raw) > 2000:
        return []
    if scan_text(raw):
        return []

    candidates: list[AutoMemoryCandidate] = []
    seen_keys: set[tuple[str, str]] = set()

    for part in _SENTENCE_CAPTURE_RE.findall(raw):
        raw_clause = _clean_clause(part)
        if not raw_clause:
            continue
        if len(raw_clause) < 4 or len(raw_clause) > 280:
            continue
        if raw_clause.startswith("[已挂载只读素材:"):
            continue
        lowered_raw = raw_clause.lower()
        if any(marker in lowered_raw for marker in _ONE_OFF_MARKERS):
            continue

        # Split comma subclauses BEFORE dropping on sentence-ending '?' so mixed sentences like
        # "我现在负责支付平台，以后周报怎么写？" keep the clean declarative fact while rejecting the question.
        if _QUOTED_OR_REPORTED_RE.search(raw_clause):
            continue
        raw_subclauses = [s.strip() for s in re.split(r"[，,]+", raw_clause) if s.strip()]
        if not raw_subclauses:
            continue
        if len(raw_subclauses) == 1:
            if _is_question_clause(raw_subclauses[0]):
                continue
        else:
            # Framing prefixes ("如果/假设/If ..."), choice continuations ("..., 还是...？"),
            # or tag questions ("..., 对吗？") qualify the ENTIRE sentence as ambiguous/non-assertive.
            if _FRAMING_PREFIX_RE.search(raw_subclauses[0]):
                continue
            if any(_CHOICE_CONTINUATION_RE.search(sub) for sub in raw_subclauses[1:]):
                continue
            if any(_TAG_QUESTION_RE.match(sub) for sub in raw_subclauses[1:]):
                continue

        proc_parts: list[str] = []
        in_proc_span = False
        has_first_person = bool(_FIRST_PERSON_RE.search(raw_clause))
        for sub_idx, sub_raw in enumerate(raw_subclauses):
            if _is_question_clause(sub_raw):
                in_proc_span = False
                continue
            sub = _TRAILING_NON_Q_PUNCT_RE.sub("", sub_raw).strip()
            if not sub or any(marker in sub.lower() for marker in _ONE_OFF_MARKERS):
                in_proc_span = False
                continue
            if _PROCEDURAL_CUES.search(sub):
                in_proc_span = True
                proc_parts.append(sub)
                continue
            if in_proc_span:
                # Continuation of a declarative standing rule clause (e.g. "，不要把计划写成已交付")
                proc_parts.append(sub)
                continue
            # Durable personal/work background -> semantic (auto-saved & auto-evolved)
            if len(sub) < 4 or len(sub) > 160:
                continue
            matched_profile = False
            for profile_key, pattern in _SEMANTIC_PROFILE_PATTERNS:
                if pattern.search(sub):
                    sig = (MemoryLayer.SEMANTIC.value, profile_key)
                    if sig not in seen_keys:
                        seen_keys.add(sig)
                        candidates.append(
                            AutoMemoryCandidate(
                                layer=MemoryLayer.SEMANTIC,
                                memory_key=profile_key,
                                content=sub,
                                reason=f"detected_{profile_key}",
                            )
                        )
                    matched_profile = True
                    break
            if not matched_profile and has_first_person and sub_idx > 0:
                for profile_key, pattern in _OMITTED_SUBJECT_PROFILE_PATTERNS:
                    if pattern.search(sub):
                        sig = (MemoryLayer.SEMANTIC.value, profile_key)
                        if sig not in seen_keys:
                            seen_keys.add(sig)
                            candidates.append(
                                AutoMemoryCandidate(
                                    layer=MemoryLayer.SEMANTIC,
                                    memory_key=profile_key,
                                    content=sub,
                                    reason=f"detected_{profile_key}",
                                )
                            )
                        break

        if proc_parts:
            proc_text = "，".join(proc_parts).strip()
            if 6 <= len(proc_text) <= 220 and not _is_question_clause(proc_text):
                key = f"pref.auto.{sha256_hex(proc_text.encode('utf-8'))[:10]}"
                sig = (MemoryLayer.PROCEDURAL.value, key)
                if sig not in seen_keys:
                    seen_keys.add(sig)
                    candidates.append(
                        AutoMemoryCandidate(
                            layer=MemoryLayer.PROCEDURAL,
                            memory_key=key,
                            content=proc_text,
                            reason="detected_standing_preference",
                        )
                    )

    return candidates[:6]


def run_auto_memory_maintenance(
    memory: PersonalMemoryStore,
    *,
    user_message: str,
    mission_id: str,
    session_tainted: bool,
    actor: str = "user",
    maintenance_interval_sec: float = 300.0,
    force_maintenance: bool = False,
) -> dict[str, Any]:
    """Run post-session auto-classification, conflict evolution, temperature sync, and cold GC."""
    learned: list[dict[str, Any]] = []
    evolved: list[dict[str, Any]] = []
    proposed: list[dict[str, Any]] = []

    if not session_tainted and user_message.strip() and not is_scheduled_or_system_prompt(user_message, actor=actor):
        candidates = classify_and_extract_candidates(user_message)
        existing_global_semantic = memory.list_memories(
            scopes=("global",),
            layers=(MemoryLayer.SEMANTIC,),
            include_unverified=True,
            include_tainted=False,
            include_superseded=False,
            limit=200,
        )
        by_key = {rec.memory_key: rec for rec in existing_global_semantic if rec.memory_key}

        for cand in candidates:
            try:
                if cand.layer is MemoryLayer.SEMANTIC:
                    prev = by_key.get(cand.memory_key)
                    if prev is not None:
                        if prev.content.strip() == cand.content.strip():
                            memory.reinforce_memory(prev.memory_id, actor="auto_memory")
                            continue
                        old_rec, new_rec = memory.evolve_memory(
                            prev.memory_id,
                            new_content=cand.content,
                            actor="auto_memory",
                            source_ref=f"auto_evolve:{mission_id}",
                        )
                        by_key[cand.memory_key] = new_rec
                        evolved.append(
                            {
                                "memory_id": new_rec.memory_id,
                                "superseded_id": old_rec.memory_id,
                                "memory_key": new_rec.memory_key,
                                "previous_content": old_rec.content,
                                "content": new_rec.content,
                                "layer": new_rec.layer.value,
                            }
                        )
                    else:
                        outcome = memory.remember(
                            layer=MemoryLayer.SEMANTIC,
                            scope="global",
                            memory_key=cand.memory_key,
                            content=cand.content,
                            importance=0.62,
                            source_ref=f"auto_learned:{mission_id}",
                            tainted=False,
                            actor="auto_memory",
                        )
                        if outcome.created:
                            by_key[cand.memory_key] = outcome.record
                            learned.append(
                                {
                                    "memory_id": outcome.record.memory_id,
                                    "memory_key": outcome.record.memory_key,
                                    "content": outcome.record.content,
                                    "layer": outcome.record.layer.value,
                                }
                            )
                elif cand.layer is MemoryLayer.PROCEDURAL:
                    outcome = memory.propose_preference(
                        memory_key=cand.memory_key,
                        content=cand.content,
                        scope="global",
                        source_ref=f"auto_proposed:{mission_id}",
                        tainted=False,
                        actor=actor,
                    )
                    if outcome.created and not outcome.record.verified:
                        proposed.append(
                            {
                                "memory_id": outcome.record.memory_id,
                                "memory_key": outcome.record.memory_key,
                                "content": outcome.record.content,
                                "layer": outcome.record.layer.value,
                            }
                        )
            except Exception:  # noqa: BLE001 - auto memory is best-effort and never breaks chat
                continue

    # Throttled incremental thermodynamic refresh & silent cold-memory forgetting.
    maint = memory.maybe_run_thermodynamic_maintenance(
        min_interval_sec=maintenance_interval_sec,
        threshold=DEFAULT_FORGET_THRESHOLD,
        force=force_maintenance,
        actor="auto_memory_gc",
    )
    promo = memory.promotion_candidates(
        scopes=("global",),
        min_access_count=3,
        min_temperature=0.65,
    )
    return {
        "learned": learned,
        "evolved": evolved,
        "proposed": proposed,
        "auto_pruned_count": int(maint["auto_pruned_count"]),
        "temperature_updates": int(maint["updated"]),
        "maintenance_throttled": bool(maint["throttled"]),
        "promotion_candidates": [
            {
                "memory_id": rec.memory_id,
                "memory_key": rec.memory_key,
                "content": rec.content,
                "access_count": rec.access_count,
                "temperature": round(rec.live_temperature(), 3),
            }
            for rec in promo[:5]
        ],
    }
