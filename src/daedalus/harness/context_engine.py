"""Deterministic Context Governance Engine for Dae-Wings AgentLoop.

Solves five core long-horizon agent reliability problems deterministically:
1. **Input Token Governance**: CJK + JSON calibrated token estimator with per-call
   slot budgets and 4-stage progressive compaction before every model call.
2. **Priority-Aware Pinning**: Never drops the current turn's user ask, active
   `HUMAN_LIVE_STEERING` directives, or verified evidence — fixing naive FIFO
   `messages[:2]` truncation on resumed multi-turn missions.
3. **U-Shaped Anti-Lost-in-the-Middle Layout**: Keeps static rules/core memory at the
   cache-friendly prompt head and injects a compact `<WORKING_STATE_ANCHOR>` right at
   the prompt tail (immediately preceding the latest `TOOL_RESULTS:` or user ask).
4. **Deterministic Evidence Ledger**: Automatically extracts citations
   (`[来源: path#heading @hash]`), written artifacts, truncated `blob_sha256` handles,
   and failure reasons from every tool observation without relying on model compliance,
   and auto-syncs them into persisted `ProgressArtifact.verified_facts`.
5. **Mission-Scoped Blob Provenance**: Tracks every `blob_sha256` produced in the
   mission along with its taint bit so `blob_read` can retrieve truncated details
   safely without cross-mission leakage or taint laundering.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from daedalus.harness.contracts import ProgressArtifact, ToolCall
from daedalus.infrastructure.redact import redact_text
from daedalus.model.base import Message

_CITE_TAG_RE = re.compile(r"\[来源:\s*[^\]]+\]")
_SHA256_RE = re.compile(r"\b[0-9a-f]{64}\b")
_LEDGER_TAG_PREFIX_RE = re.compile(
    r"^(?:\[(?:已写入|证据|失败教训|已读文件|工具结果|长输出索引|记录|TAINTED)\]\s*)+"
)
_JSON_STRUCT_CHARS = frozenset('{}[]":,')


def estimate_tokens(text: str) -> int:
    """Estimate LLM prompt tokens with CJK and JSON structural calibration.

    Intentionally slightly conservative for Chinese and dense JSON so pre-flight
    budgets prevent context overflows across GPT, Claude, DeepSeek, Qwen, and Gemini.
    """
    if not text:
        return 0
    cjk_count = 0
    json_struct_count = 0
    other_count = 0
    for ch in text:
        code = ord(ch)
        if 0x4E00 <= code <= 0x9FFF or 0x3400 <= code <= 0x4DBF or 0x3000 <= code <= 0x303F or 0xFF00 <= code <= 0xFFEF:
            cjk_count += 1
        elif ch in _JSON_STRUCT_CHARS:
            json_struct_count += 1
        else:
            other_count += 1
    estimated = cjk_count * 1.35 + json_struct_count * 0.65 + other_count * 0.28
    return max(1, math.ceil(estimated))


def estimate_messages_tokens(messages: Sequence[Message]) -> int:
    """Estimate total input tokens for a sequence of chat messages."""
    total = 4  # request framing overhead
    for msg in messages:
        total += 6 + estimate_tokens(msg.content)
    return total


@dataclass(frozen=True, slots=True)
class ContextBudgetPolicy:
    """Per-call input token ceilings and slot shares."""

    max_input_tokens: int = 24_000
    max_history_messages: int = 20
    max_history_chars: int = 40_000
    output_reserve_tokens: int = 4096
    anchor_max_tokens: int = 1600
    evidence_max_tokens: int = 1000
    prior_history_max_tokens: int = 4500


@dataclass(frozen=True, slots=True)
class EvidenceEntry:
    """Single deterministic verified fact, citation, artifact, or error record."""

    entry_id: str
    kind: str  # "artifact" | "citation" | "error" | "file_read" | "tool_fact" | "blob"
    label: str
    summary: str
    blob_sha256: str = ""
    tainted: bool = False
    turn: int = 0
    priority: int = 70

    def render_line(self) -> str:
        prefix_map = {
            "artifact": "[已写入]",
            "citation": "[证据]",
            "error": "[失败教训]",
            "file_read": "[已读文件]",
            "tool_fact": "[工具结果]",
            "blob": "[长输出索引]",
        }
        tag = prefix_map.get(self.kind, "[记录]")
        taint_mark = " [TAINTED]" if self.tainted else ""
        blob_mark = f" (blob:{self.blob_sha256[:12]})" if self.blob_sha256 else ""
        body = f"{self.label}: {self.summary}" if self.label and self.summary else (self.label or self.summary)
        return f"- {tag}{taint_mark} {body}{blob_mark}".strip()

    def to_verified_fact(self) -> str:
        text = self.render_line().lstrip("- ").strip()
        return text[:380]


def _compact_one_line(raw: str, max_chars: int = 200) -> str:
    clean = " ".join(redact_text(str(raw or "")).split())
    if len(clean) <= max_chars:
        return clean
    return clean[: max(16, max_chars - 1)] + "…"


class EvidenceLedger:
    """Deterministic key-evidence and mission-scoped blob ledger.

    Captures source citations, written artifacts, read file summaries, truncated
    blob handles, and tool errors automatically after every tool execution.
    """

    def __init__(
        self,
        *,
        max_entries: int = 24,
        initial_authorized_blobs: dict[str, bool] | None = None,
    ) -> None:
        self._max_entries = max(4, int(max_entries))
        self._entries: dict[str, EvidenceEntry] = {}
        self._authorized_blobs: dict[str, bool] = dict(initial_authorized_blobs or {})
        self._written_artifacts: list[str] = []

    @property
    def entries(self) -> list[EvidenceEntry]:
        ordered = sorted(
            self._entries.values(),
            key=lambda e: (-e.priority, -e.turn, e.entry_id),
        )
        return ordered

    @property
    def written_artifacts(self) -> list[str]:
        return list(self._written_artifacts)

    def authorized_blobs(self) -> dict[str, bool]:
        """Return mission-authorized `blob_sha256 -> tainted` mapping."""
        return dict(self._authorized_blobs)

    def register_blob(self, blob_sha256: str, *, tainted: bool = False) -> None:
        digest = str(blob_sha256 or "").strip().lower()
        if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
            # Taint is sticky: once tainted, always tainted.
            self._authorized_blobs[digest] = bool(self._authorized_blobs.get(digest, False) or tainted)

    def add_entry(self, entry: EvidenceEntry) -> None:
        if entry.blob_sha256:
            self.register_blob(entry.blob_sha256, tainted=entry.tainted)
        self._entries[entry.entry_id] = entry
        if len(self._entries) > self._max_entries:
            # Drop lowest-priority oldest entry
            ranked = sorted(
                self._entries.values(),
                key=lambda e: (e.priority, e.turn, e.entry_id),
            )
            for drop in ranked[: len(self._entries) - self._max_entries]:
                self._entries.pop(drop.entry_id, None)

    def hydrate_from_progress(
        self,
        progress: ProgressArtifact | None,
        *,
        tainted: bool = False,
    ) -> None:
        """Seed ledger and mission blob authorization from persisted `ProgressArtifact.verified_facts`."""
        if progress is None:
            return
        # Surface full 64-hex progress archive markers strictly as navigation hints.
        # Actual `blob_read` authorization is granted ONLY by control-plane `mission_archive_index`
        # (never by text inside model-editable `verified_facts`).
        for fact in progress.verified_facts:
            raw = str(fact or "").strip()
            if raw.startswith("archive_blob:"):
                digest = raw[len("archive_blob:") :].strip().lower()
                if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
                    self.add_entry(
                        EvidenceEntry(
                            entry_id=f"archive:{digest[:16]}",
                            kind="archive",
                            label="progress_archive",
                            summary=f"compacted progress archive [blob:{digest}]",
                            blob_sha256="",
                            tainted=tainted,
                            priority=94,
                            turn=0,
                        )
                    )
        for idx, fact in enumerate(progress.verified_facts[:16]):
            clean = _compact_one_line(fact, 240)
            if not clean or clean.startswith("archive_blob:"):
                continue
            entry_tainted = bool(tainted or "[TAINTED]" in clean[:48])
            kind = "citation" if "[来源:" in clean or clean.startswith("[证据]") else "tool_fact"
            if clean.startswith("[已写入]"):
                kind = "artifact"
            elif clean.startswith("[失败教训]"):
                kind = "error"
            elif clean.startswith("[已读文件]"):
                kind = "file_read"
            elif clean.startswith("[长输出索引]"):
                kind = "blob"
            body = _LEDGER_TAG_PREFIX_RE.sub("", clean).strip() or clean
            priority = 92 if kind == "citation" else (96 if kind == "artifact" else 76)
            self.add_entry(
                EvidenceEntry(
                    entry_id=f"handoff:{idx}:{body[:48]}",
                    kind=kind,
                    label="",
                    summary=body,
                    tainted=entry_tainted,
                    priority=priority,
                    turn=0,
                )
            )

    def record_tool_observation(
        self,
        call: ToolCall,
        result: Any,
        *,
        turn: int,
    ) -> None:
        """Deterministically extract verified evidence, artifacts, errors, and blobs."""
        tool_name = str(call.tool_name or result.tool_name or "")
        args = call.arguments if isinstance(call.arguments, dict) else {}
        ok = bool(getattr(result, "ok", False))
        tainted = bool(getattr(result, "tainted", False))
        blob_sha = str(getattr(result, "blob_sha256", "") or "").strip().lower()
        raw_out = str(getattr(result, "output", "") or "")
        raw_err = str(getattr(result, "error", "") or "")

        if blob_sha:
            self.register_blob(blob_sha, tainted=tainted)

        if not ok:
            target = str(
                args.get("path")
                or args.get("url")
                or args.get("query")
                or args.get("command")
                or args.get("repo_path")
                or ""
            ).strip()
            target_key = target[:40]
            if len(target) > 40:
                target_key = f"{target[:31]}:{hashlib.sha256(target.encode('utf-8')).hexdigest()[:8]}"
            label = f"{tool_name}({target[:64]})" if target else tool_name
            self.add_entry(
                EvidenceEntry(
                    entry_id=f"err:{tool_name}:{target_key}",
                    kind="error",
                    label=label,
                    summary=_compact_one_line(raw_err or "execution failed", 180),
                    blob_sha256=blob_sha,
                    tainted=tainted,
                    turn=turn,
                    priority=85,
                )
            )
            return

        # 1. Written / rolled-back workspace artifacts (highest priority!)
        if tool_name in {"fs_write", "fs_rollback"}:
            path = str(args.get("path") or "").strip()
            if path:
                if path not in self._written_artifacts:
                    self._written_artifacts.append(path)
                content = str(args.get("content") or "")
                first_heading = ""
                for line in content.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("#"):
                        first_heading = stripped[:80]
                        break
                summary = f"{first_heading} ({len(content)} chars)" if first_heading else _compact_one_line(raw_out or f"updated {path}", 140)
                self.add_entry(
                    EvidenceEntry(
                        entry_id=f"artifact:{path}",
                        kind="artifact",
                        label=path,
                        summary=summary,
                        blob_sha256=blob_sha,
                        tainted=tainted,
                        turn=turn,
                        priority=100,
                    )
                )
            return

        # 2. Structured source_search citations & tasks
        if tool_name == "source_search":
            try:
                parsed = json.loads(raw_out)
            except (json.JSONDecodeError, TypeError):
                parsed = None
            if isinstance(parsed, dict):
                if "cite_tag" in parsed:
                    cite = str(parsed.get("cite_tag") or "").strip()
                    snip = _compact_one_line(str(parsed.get("snippet") or ""), 200)
                    self.add_entry(
                        EvidenceEntry(
                            entry_id=f"cite:{cite[:80]}",
                            kind="citation",
                            label=cite,
                            summary=snip,
                            blob_sha256=blob_sha,
                            tainted=tainted,
                            turn=turn,
                            priority=96,
                        )
                    )
                    return
                if isinstance(parsed.get("hits"), list):
                    for hit in parsed["hits"][:4]:
                        if not isinstance(hit, dict):
                            continue
                        cite = str(hit.get("cite_tag") or "").strip()
                        snip = _compact_one_line(
                            str(hit.get("snippet") or hit.get("excerpt") or hit.get("line") or ""),
                            180,
                        )
                        if cite:
                            self.add_entry(
                                EvidenceEntry(
                                    entry_id=f"cite:{cite[:80]}",
                                    kind="citation",
                                    label=cite,
                                    summary=snip,
                                    blob_sha256=blob_sha,
                                    tainted=tainted,
                                    turn=turn,
                                    priority=95,
                                )
                            )
                    return
                if isinstance(parsed.get("sources"), list):
                    listed = [
                        f"{s.get('path')} @{s.get('short_hash', '')}".strip() for s in parsed["sources"][:8] if isinstance(s, dict) and s.get("path")
                    ]
                    if listed:
                        self.add_entry(
                            EvidenceEntry(
                                entry_id="source_list",
                                kind="citation",
                                label="已发现只读素材",
                                summary=", ".join(listed),
                                blob_sha256=blob_sha,
                                tainted=tainted,
                                turn=turn,
                                priority=88,
                            )
                        )
                    return
                if isinstance(parsed.get("open_tasks"), list) and parsed["open_tasks"]:
                    tasks = [f"{t.get('path', '')}: {t.get('text', '')}".strip(": ") for t in parsed["open_tasks"][:5] if isinstance(t, dict)]
                    self.add_entry(
                        EvidenceEntry(
                            entry_id="source_open_tasks",
                            kind="citation",
                            label="素材未完成待办",
                            summary=_compact_one_line("; ".join(tasks), 210),
                            blob_sha256=blob_sha,
                            tainted=tainted,
                            turn=turn,
                            priority=90,
                        )
                    )
                    return

        # 3. File reads (preserve path + headings/key preview + blob handle)
        if tool_name == "fs_read":
            path = str(args.get("path") or "").strip() or "file"
            preview_lines = [ln.strip() for ln in raw_out.splitlines() if ln.strip()][:3]
            summary = _compact_one_line(" | ".join(preview_lines) or raw_out, 200)
            self.add_entry(
                EvidenceEntry(
                    entry_id=f"read:{path}",
                    kind="file_read",
                    label=path,
                    summary=summary,
                    blob_sha256=blob_sha,
                    tainted=tainted,
                    turn=turn,
                    priority=84,
                )
            )
            return

        # 4. Blob slices read back on demand
        if tool_name == "blob_read":
            target_sha = str(args.get("blob_sha256") or blob_sha)[:12]
            self.add_entry(
                EvidenceEntry(
                    entry_id=f"blob_read:{target_sha}:{args.get('offset', 0)}",
                    kind="blob",
                    label=f"blob:{target_sha}",
                    summary=_compact_one_line(raw_out, 180),
                    blob_sha256=str(args.get("blob_sha256") or blob_sha),
                    tainted=tainted,
                    turn=turn,
                    priority=82,
                )
            )
            return

        # 5. Any other tool: extract inline cite tags or compact summary + blob handle
        cites = _CITE_TAG_RE.findall(raw_out)
        if cites or blob_sha or len(raw_out) > 20:
            target = str(args.get("url") or args.get("query") or args.get("path") or args.get("tag") or "")
            label = f"{tool_name}({target[:40]})" if target else tool_name
            summary = _compact_one_line(raw_out, 180)
            if cites:
                summary = f"{' '.join(cites[:2])} {summary}"[:210]
            self.add_entry(
                EvidenceEntry(
                    entry_id=f"tool:{tool_name}:{target[:40] or turn}",
                    kind="citation" if cites else "tool_fact",
                    label=label,
                    summary=summary,
                    blob_sha256=blob_sha,
                    tainted=tainted,
                    turn=turn,
                    priority=80 if blob_sha or cites else 70,
                )
            )

    def render_for_anchor(self, *, max_tokens: int = 900, max_items: int = 12) -> str:
        """Render top-priority evidence entries within a strict token budget."""
        lines: list[str] = []
        used = 0
        for entry in self.entries[:max_items]:
            line = entry.render_line()
            cost = estimate_tokens(line) + 1
            if lines and used + cost > max_tokens:
                break
            lines.append(line)
            used += cost
        return "\n".join(lines)

    def to_verified_facts(self, *, limit: int = 12) -> tuple[str, ...]:
        """Export deterministic verified fact strings for `ProgressArtifact` persistence."""
        facts: list[str] = []
        for entry in self.entries:
            if entry.kind in {"artifact", "citation", "file_read", "error"}:
                fact = entry.to_verified_fact()
                if fact and fact not in facts:
                    facts.append(fact)
            if len(facts) >= limit:
                break
        return tuple(facts)


@dataclass(slots=True)
class WorkingTurnRecord:
    """Structured record of one completed turn inside the active session."""

    turn: int
    assistant_content: str
    thought: str
    tool_names: tuple[str, ...] = ()
    tool_observations: list[dict[str, Any]] = field(default_factory=list)
    protocol_error: str = ""

    def render_tool_results_message(self, *, distilled: bool = False) -> str:
        if self.protocol_error:
            return f"PROTOCOL_ERROR: {self.protocol_error}. Reply with a single valid JSON object matching the protocol."
        if not distilled:
            return "TOOL_RESULTS:\n" + json.dumps(self.tool_observations, ensure_ascii=False, separators=(",", ":"))
        compact_obs: list[dict[str, Any]] = []
        for obs in self.tool_observations:
            raw_out = str(obs.get("output") or "")
            cite_tags = _CITE_TAG_RE.findall(raw_out)
            distilled_out = _compact_one_line(raw_out, 240)
            if cite_tags and cite_tags[0] not in distilled_out:
                distilled_out = f"{' '.join(cite_tags[:2])} {distilled_out}"[:260]
            item: dict[str, Any] = {
                "call_id": obs.get("call_id", ""),
                "tool_name": obs.get("tool_name", ""),
                "ok": obs.get("ok", True),
                "output": distilled_out,
                "error": obs.get("error", ""),
                "tainted": obs.get("tainted", False),
                "blob_sha256": obs.get("blob_sha256", ""),
                "distilled": True,
            }
            if item["blob_sha256"]:
                item["hint"] = "use blob_read(blob_sha256) if full text is needed"
            compact_obs.append(item)
        return "TOOL_RESULTS:\n" + json.dumps(compact_obs, ensure_ascii=False, separators=(",", ":"))

    def folded_one_line(self) -> str:
        if self.protocol_error:
            return f"- Turn {self.turn}: [protocol_error] {_compact_one_line(self.protocol_error, 100)}"
        statuses: list[str] = []
        for obs in self.tool_observations:
            name = str(obs.get("tool_name") or "tool")
            ok_str = "ok" if obs.get("ok", True) else "failed"
            sha = str(obs.get("blob_sha256") or "")
            sha_part = f" blob:{sha[:12]}" if sha else ""
            statuses.append(f"{name}({ok_str}{sha_part})")
        thought_snip = _compact_one_line(self.thought, 90)
        return f"- Turn {self.turn}: {', '.join(statuses) or 'step'}" + (f" — {thought_snip}" if thought_snip else "")


@dataclass(frozen=True, slots=True)
class AssembledContext:
    """Final per-turn model messages plus full budget & compaction telemetry."""

    messages: list[Message]
    estimated_input_tokens: int
    input_token_budget: int
    compaction_stage: int
    dropped_turns: int
    distilled_observations: int
    folded_history_count: int
    evidence_count: int
    slot_tokens: dict[str, int]
    budget_exceeded: bool = False
    static_prefix_sha256: str = ""


STATIC_PREFIX_SEPARATOR = "\n\n=== COLD START HANDOFF ==="


def extract_static_system_prefix(system_prompt: str) -> str:
    """Return the immutable cache-affinity head of `system_prompt` before dynamic session sections."""
    for marker in (
        "\n\n=== COLD START HANDOFF ===",
        "\n\n=== RELEVANT PERSONAL MEMORIES ===",
    ):
        idx = system_prompt.find(marker)
        if idx != -1:
            return system_prompt[:idx]
    return system_prompt


def static_prefix_digest(system_prompt: str) -> str:
    """Compute SHA-256 over the immutable static system prefix for prompt cache affinity verification."""
    return hashlib.sha256(extract_static_system_prefix(system_prompt).encode("utf-8")).hexdigest()


def _trim_relevant_memories_section(system_prompt: str) -> str:
    """Emergency Stage-4 trim: remove optional relevant memories while preserving core & tools."""
    marker = "=== RELEVANT PERSONAL MEMORIES ==="
    if marker not in system_prompt:
        return system_prompt
    before, rest = system_prompt.split(marker, 1)
    next_idx = rest.find("\n\n=== ")
    if next_idx == -1:
        return before.rstrip()
    return before.rstrip() + rest[next_idx:]


def _build_working_state_anchor(
    *,
    objective: str,
    current_user_ask: str,
    progress: ProgressArtifact,
    steering_directives: Sequence[str],
    ledger: EvidenceLedger,
    max_evidence_tokens: int,
    max_evidence_items: int,
) -> str:
    """Build U-shaped tail recency anchor placed right beside the latest model input."""
    lines: list[str] = ["<WORKING_STATE_ANCHOR>"]
    if objective.strip():
        lines.append(f"OBJECTIVE: {_compact_one_line(objective, 200)}")
    if current_user_ask.strip():
        lines.append(f"CURRENT_ASK: {_compact_one_line(current_user_ask, 220)}")

    completed = progress.completed_items[-8:]
    pending = progress.pending_items[:8]
    blockers = progress.open_blockers[:5]
    if completed:
        lines.append("COMPLETED: " + " | ".join(_compact_one_line(c, 80) for c in completed))
    if pending:
        lines.append("PENDING: " + " | ".join(_compact_one_line(p, 80) for p in pending))
    if blockers:
        lines.append("BLOCKERS: " + " | ".join(_compact_one_line(b, 100) for b in blockers))
    if steering_directives:
        lines.append("ACTIVE_HUMAN_STEERING: " + " ; ".join(_compact_one_line(s, 140) for s in steering_directives[-4:]))

    evidence_block = ledger.render_for_anchor(
        max_tokens=max_evidence_tokens,
        max_items=max_evidence_items,
    )
    if evidence_block:
        lines.append("PINNED_EVIDENCE_LEDGER:")
        lines.append(evidence_block)
    lines.append("</WORKING_STATE_ANCHOR>")
    return "\n".join(lines)


def _fold_prior_history(history: Sequence[tuple[str, str]]) -> str:
    """Fold older cross-session turns into a compact deterministic summary block preserving head & tail."""
    bullets: list[str] = []
    for role, text in history:
        tag = "用户" if role == "user" else "助手"
        clean = " ".join(str(text or "").split())
        snippet = f"{clean[:100]} … {clean[-100:]}" if len(clean) > 220 and role == "user" else _compact_one_line(clean, 160)
        bullets.append(f"- [{tag}] {snippet}")
    return "[PRIOR_HISTORY_SUMMARY]\n" + "\n".join(bullets[-8:])


class ContextAssembler:
    """Assembles bounded, U-shaped, token-governed messages before every model turn."""

    def __init__(self, policy: ContextBudgetPolicy | None = None) -> None:
        self.policy = policy or ContextBudgetPolicy()

    def assemble(
        self,
        *,
        system_prompt: str,
        objective: str,
        current_user_ask: str,
        current_task_content: str,
        prior_history: Sequence[tuple[str, str]],
        working_turns: Sequence[WorkingTurnRecord],
        steering_directives: Sequence[str],
        progress: ProgressArtifact,
        ledger: EvidenceLedger,
        remaining_session_tokens: int | None = None,
    ) -> AssembledContext:
        pol = self.policy
        sys_tokens = estimate_tokens(system_prompt) + 10
        # Derive active per-call input token budget: bounded by policy.max_input_tokens,
        # and gracefully tightened when remaining session tokens get low (while never dropping
        # below a realistic floor if a test configures a tiny synthetic budget).
        effective_input_budget = max(1024, pol.max_input_tokens)
        if remaining_session_tokens is not None and remaining_session_tokens > 0:
            headroom = min(pol.output_reserve_tokens, max(512, remaining_session_tokens // 3))
            tightened = remaining_session_tokens - headroom
            min_viable = sys_tokens + 600
            if tightened >= min_viable:
                effective_input_budget = min(effective_input_budget, tightened)

        # Normalize prior cross-session history (newest first within prior_history_max_tokens).
        # Preserve head AND tail constraints on long user instructions so pause/resume never drops tail rules (`P1.2`).
        clean_prior: list[tuple[str, str]] = []
        prior_budget = pol.prior_history_max_tokens
        for role, text in reversed(list(prior_history)[-10:]):
            clean_role = "assistant" if str(role).strip().lower() == "assistant" else "user"
            raw_clean = redact_text(str(text or "").strip())
            if not raw_clean:
                continue
            max_entry_chars = 9000 if clean_role == "user" else 2800
            clean_text = raw_clean
            if len(clean_text) > max_entry_chars:
                head_n = max(400, int(max_entry_chars * 0.55))
                tail_n = max(400, max_entry_chars - head_n - 64)
                clean_text = (
                    clean_text[:head_n]
                    + "\n...[长消息中间已压缩，首尾关键约束已保留]...\n"
                    + clean_text[-tail_n:]
                )
            cost = estimate_tokens(clean_text) + 6
            has_user_kept = any(r == "user" for r, _ in clean_prior)
            # Never drop the most recent user instruction just because an assistant tool summary came after it (`P1.2`).
            if clean_prior and cost > prior_budget and not (clean_role == "user" and not has_user_kept and prior_budget >= 240):
                break
            if cost > prior_budget:
                # Fit oversized entry into remaining budget while preserving BOTH head and tail constraints!
                ratio = max(0.15, (prior_budget - 16) / max(1, cost))
                keep_chars = max(320, int(len(clean_text) * ratio))
                if len(clean_text) > keep_chars:
                    head_n = max(160, int(keep_chars * 0.55))
                    tail_n = max(160, keep_chars - head_n - 64)
                    clean_text = (
                        clean_text[:head_n]
                        + "\n...[长消息中间按预算压缩，首尾关键约束已保留]...\n"
                        + clean_text[-tail_n:]
                    )
                cost = estimate_tokens(clean_text) + 6
            clean_prior.append((clean_role, clean_text))
            prior_budget = max(0, prior_budget - cost)
        clean_prior.reverse()

        def _render_candidate(
            *,
            sys_text: str,
            prior_items: list[tuple[str, str]],
            prior_summary: str,
            turns_kept: list[WorkingTurnRecord],
            folded_turns_summary: str,
            distill_older_obs: bool,
            emergency_clamp_obs_chars: int | None,
            emergency_clamp_assistant_chars: int | None = None,
            anchor_evidence_tokens: int,
            anchor_evidence_items: int,
        ) -> tuple[list[Message], int, dict[str, int]]:
            msgs: list[Message] = [Message(role="system", content=sys_text)]
            slot_sys = estimate_tokens(sys_text) + 6
            slot_prior = 0
            slot_task = 0
            slot_steer = 0
            slot_turns = 0
            slot_anchor = 0

            # 1. Prior cross-session history (optionally folded cleanly)
            if prior_summary and prior_items:
                # Prefix onto first prior user message when possible to preserve user/assistant alternation
                first_r, first_t = prior_items[0]
                if first_r == "user":
                    msgs.append(Message(role="user", content=f"{prior_summary}\n\n{first_t}"))
                    slot_prior += estimate_tokens(prior_summary) + estimate_tokens(first_t) + 6
                    for r, t in prior_items[1:]:
                        msgs.append(Message(role=r, content=t))
                        slot_prior += estimate_tokens(t) + 6
                else:
                    msgs.append(Message(role="user", content=prior_summary))
                    slot_prior += estimate_tokens(prior_summary) + 6
                    for r, t in prior_items:
                        msgs.append(Message(role=r, content=t))
                        slot_prior += estimate_tokens(t) + 6
            else:
                for r, t in prior_items:
                    msgs.append(Message(role=r, content=t))
                    slot_prior += estimate_tokens(t) + 6

            # 2. Pinned current session task message (NEVER dropped!)
            anchor_text = ""
            # Only inject <WORKING_STATE_ANCHOR> when there is meaningful state/history/turns
            # so Turn 1 of a fresh mission stays ultra-clean, while resumed or multi-turn
            # tasks always get the U-shaped recency anchor!
            needs_anchor = bool(
                working_turns or clean_prior or steering_directives or ledger.entries or progress.completed_items or progress.pending_items
            )
            if needs_anchor:
                anchor_text = _build_working_state_anchor(
                    objective=objective,
                    current_user_ask=current_user_ask,
                    progress=progress,
                    steering_directives=steering_directives,
                    ledger=ledger,
                    max_evidence_tokens=anchor_evidence_tokens,
                    max_evidence_items=anchor_evidence_items,
                )
                slot_anchor = estimate_tokens(anchor_text)

            task_sections: list[str] = []
            if prior_summary and not prior_items:
                task_sections.append(prior_summary)
                slot_prior += estimate_tokens(prior_summary)
            if not turns_kept and anchor_text:
                task_sections.append(anchor_text)
            task_sections.append(current_task_content)
            if folded_turns_summary:
                task_sections.append(folded_turns_summary)
                slot_turns += estimate_tokens(folded_turns_summary)
            if steering_directives and not turns_kept:
                steer_body = "HUMAN_LIVE_STEERING (AUTHORITATIVE CONSTRAINTS):\n" + "\n".join(f"- {d}" for d in steering_directives[-6:])
                task_sections.append(steer_body)
                slot_steer += estimate_tokens(steer_body)

            task_body = "\n\n".join(task_sections)
            msgs.append(Message(role="user", content=task_body))
            slot_task += estimate_tokens(current_task_content) + 6

            # 5. Active working turns (assistant + tool_results)
            distilled_count = 0
            for idx, rec in enumerate(turns_kept):
                is_recent = idx >= len(turns_kept) - 2
                asst_text = rec.assistant_content
                if distill_older_obs and not is_recent and len(asst_text) > 700:
                    asst_text = asst_text[:680] + "…[assistant turn trimmed]"
                elif emergency_clamp_assistant_chars is not None and len(asst_text) > emergency_clamp_assistant_chars:
                    keep_n = max(200, emergency_clamp_assistant_chars - 40)
                    asst_text = asst_text[:keep_n] + "…[assistant turn emergency-clamped]"
                msgs.append(Message(role="assistant", content=asst_text))
                slot_turns += estimate_tokens(asst_text) + 6

                should_distill = bool(distill_older_obs and not is_recent and not rec.protocol_error)
                if should_distill:
                    distilled_count += len(rec.tool_observations)
                tr_text = rec.render_tool_results_message(distilled=should_distill)
                if emergency_clamp_obs_chars is not None and len(tr_text) > emergency_clamp_obs_chars:
                    # Keep TOOL_RESULTS JSON valid even during emergency clamp!
                    clamped_obs: list[dict[str, Any]] = []
                    for obs in rec.tool_observations:
                        clamped_obs.append(
                            {
                                "call_id": obs.get("call_id", ""),
                                "tool_name": obs.get("tool_name", ""),
                                "ok": obs.get("ok", True),
                                "output": _compact_one_line(
                                    str(obs.get("output") or ""),
                                    max(120, emergency_clamp_obs_chars // max(1, len(rec.tool_observations)) - 120),
                                ),
                                "error": obs.get("error", ""),
                                "tainted": obs.get("tainted", False),
                                "blob_sha256": obs.get("blob_sha256", ""),
                                "clamped": True,
                            }
                        )
                    tr_text = (
                        rec.render_tool_results_message(distilled=True)
                        if rec.protocol_error
                        else "TOOL_RESULTS:\n" + json.dumps(clamped_obs, ensure_ascii=False, separators=(",", ":"))
                    )

                is_last_turn = idx == len(turns_kept) - 1
                if is_last_turn:
                    prefix_blocks: list[str] = []
                    if steering_directives:
                        steer_body = "HUMAN_LIVE_STEERING (AUTHORITATIVE CONSTRAINTS):\n" + "\n".join(f"- {d}" for d in steering_directives[-6:])
                        prefix_blocks.append(steer_body)
                        slot_steer += estimate_tokens(steer_body)
                    if anchor_text:
                        prefix_blocks.append(anchor_text)
                    if prefix_blocks:
                        # IMPORTANT: Place anchor BEFORE `TOOL_RESULTS:\n` so any parser splitting
                        # on `TOOL_RESULTS:\n` still gets 100% pure valid JSON!
                        tr_text = "\n\n".join(prefix_blocks) + "\n\n" + tr_text

                msgs.append(Message(role="user", content=tr_text))
                slot_turns += estimate_tokens(tr_text) + 6

            return (
                msgs,
                distilled_count,
                {
                    "system": slot_sys,
                    "prior_history": slot_prior,
                    "pinned_task": slot_task,
                    "steering": slot_steer,
                    "working_turns": slot_turns,
                    "anchor": slot_anchor,
                },
            )

        def _within_limits(msgs: list[Message], *, allow_marker: bool = False) -> bool:
            max_msgs = pol.max_history_messages + (1 if allow_marker else 0)
            if len(msgs) > max_msgs:
                return False
            if sum(len(m.content) for m in msgs) > pol.max_history_chars:
                return False
            return estimate_messages_tokens(msgs) <= effective_input_budget

        sys_text = system_prompt
        prior_items = list(clean_prior)
        prior_summary = ""
        turns_kept = list(working_turns)
        folded_turns: list[WorkingTurnRecord] = []
        folded_turns_summary = ""
        distill_older_obs = False
        emergency_clamp: int | None = None
        anchor_ev_tokens = pol.evidence_max_tokens
        anchor_ev_items = 12
        compaction_stage = 0
        folded_history_count = 0

        # Stage 0: Full fidelity
        msgs, distilled_obs, slots = _render_candidate(
            sys_text=sys_text,
            prior_items=prior_items,
            prior_summary=prior_summary,
            turns_kept=turns_kept,
            folded_turns_summary=folded_turns_summary,
            distill_older_obs=distill_older_obs,
            emergency_clamp_obs_chars=emergency_clamp,
            anchor_evidence_tokens=anchor_ev_tokens,
            anchor_evidence_items=anchor_ev_items,
        )

        # Stage 1: Distill older tool observations (keeping latest 2 turns verbatim + blob_sha256!)
        if not _within_limits(msgs) and len(turns_kept) > 2:
            compaction_stage = 1
            distill_older_obs = True
            msgs, distilled_obs, slots = _render_candidate(
                sys_text=sys_text,
                prior_items=prior_items,
                prior_summary=prior_summary,
                turns_kept=turns_kept,
                folded_turns_summary=folded_turns_summary,
                distill_older_obs=distill_older_obs,
                emergency_clamp_obs_chars=emergency_clamp,
                anchor_evidence_tokens=anchor_ev_tokens,
                anchor_evidence_items=anchor_ev_items,
            )

        # Stage 2: Fold older cross-session history into compact summary (keep latest 2 prior turns)
        if not _within_limits(msgs) and len(prior_items) > 2:
            compaction_stage = max(compaction_stage, 2)
            old_prior = prior_items[:-2]
            prior_items = prior_items[-2:]
            folded_history_count = len(old_prior)
            prior_summary = _fold_prior_history(old_prior)
            msgs, distilled_obs, slots = _render_candidate(
                sys_text=sys_text,
                prior_items=prior_items,
                prior_summary=prior_summary,
                turns_kept=turns_kept,
                folded_turns_summary=folded_turns_summary,
                distill_older_obs=distill_older_obs,
                emergency_clamp_obs_chars=emergency_clamp,
                anchor_evidence_tokens=anchor_ev_tokens,
                anchor_evidence_items=anchor_ev_items,
            )

        # Stage 3: Fold older active working turns into deterministic rolling summary
        # (NEVER drops pinned current_task_content or steering directives!)
        while not _within_limits(msgs, allow_marker=bool(folded_turns)) and len(turns_kept) > 1:
            compaction_stage = max(compaction_stage, 3)
            distill_older_obs = True
            folded_turns.append(turns_kept.pop(0))
            folded_turns_summary = (
                "[CONTEXT_COMPACTED] Earlier turns were folded to stay within input token budget. "
                "Pinned objective, steering, and verified evidence remain in <WORKING_STATE_ANCHOR>:\n"
                + "\n".join(r.folded_one_line() for r in folded_turns[-10:])
            )
            msgs, distilled_obs, slots = _render_candidate(
                sys_text=sys_text,
                prior_items=prior_items,
                prior_summary=prior_summary,
                turns_kept=turns_kept,
                folded_turns_summary=folded_turns_summary,
                distill_older_obs=distill_older_obs,
                emergency_clamp_obs_chars=emergency_clamp,
                anchor_evidence_tokens=anchor_ev_tokens,
                anchor_evidence_items=anchor_ev_items,
            )

        # Stage 4: Emergency clamp (trim optional relevant memories, tighten anchor, clamp huge single obs)
        if not _within_limits(msgs, allow_marker=bool(folded_turns)):
            compaction_stage = 4
            if prior_items:
                folded_history_count += len(prior_items)
                prior_summary = _fold_prior_history(clean_prior)[:1200]
                prior_items = []
            if folded_turns:
                folded_turns_summary = "[CONTEXT_COMPACTED] Earlier turns folded:\n" + "\n".join(r.folded_one_line() for r in folded_turns[-4:])
            sys_text = _trim_relevant_memories_section(sys_text)
            anchor_ev_tokens = min(anchor_ev_tokens, 420)
            anchor_ev_items = 5
            emergency_clamp = 900
            msgs, distilled_obs, slots = _render_candidate(
                sys_text=sys_text,
                prior_items=prior_items,
                prior_summary=prior_summary,
                turns_kept=turns_kept,
                folded_turns_summary=folded_turns_summary,
                distill_older_obs=True,
                emergency_clamp_obs_chars=emergency_clamp,
                emergency_clamp_assistant_chars=2500,
                anchor_evidence_tokens=anchor_ev_tokens,
                anchor_evidence_items=anchor_ev_items,
            )

        final_est = estimate_messages_tokens(msgs)
        return AssembledContext(
            messages=msgs,
            estimated_input_tokens=final_est,
            input_token_budget=effective_input_budget,
            compaction_stage=compaction_stage,
            dropped_turns=len(folded_turns),
            distilled_observations=distilled_obs,
            folded_history_count=folded_history_count,
            evidence_count=len(ledger.entries),
            slot_tokens=slots,
            budget_exceeded=final_est > effective_input_budget,
            static_prefix_sha256=static_prefix_digest(sys_text),
        )
