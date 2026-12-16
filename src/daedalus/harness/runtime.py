# ruff: noqa: RUF001
"""Dots personal agent runtime facade: mission orchestration, SSE bus, and signed approvals.

Keeps HTTP routing (`service/dots_routes.py`) strictly thin by concentrating all
mission lifecycle orchestration, non-Git workspace allocation, tool registration,
per-mission replayable SSE streaming, owner-signed outbox approvals, thermodynamic
memory operations, and async channel notifications inside `src/daedalus/harness/`.
"""

from __future__ import annotations

import json
import os
import sys
import threading
from collections.abc import Callable, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from daedalus.application.identity import (
    ApprovalOutcome,
    OwnerNotRegistered,
    OwnerRegistry,
    OwnerRevoked,
)
from daedalus.application.worker import CodingWorker
from daedalus.domain.fsm import RUN_TERMINAL, RunState
from daedalus.domain.ids import new_id, utc_now
from daedalus.domain.spec import BoundarySpec, NetworkPolicy, RiskLevel
from daedalus.errors import BoundaryViolation, DaedalusError, ModelResponseIncomplete
from daedalus.harness.channels import (
    ChannelDispatcher,
    MacOSNotifyChannel,
    NotificationMessage,
    NotificationSeverity,
    WebhookChannel,
)
from daedalus.harness.contracts import (
    ActionRiskLevel,
    MemoryLayer,
    MissionConstraints,
    OutboxStatus,
    ToolCall,
    TriggerKind,
    WorkspaceKind,
)
from daedalus.harness.evidence import (
    MAX_SOURCE_UPLOAD_BYTES,
    MAX_SOURCES_PER_BATCH,
    SourceEvidenceError,
    audit_draft_evidence,
    build_obsidian_uri,
    extract_source_snippet,
    find_obsidian_vault,
    index_workspace_sources,
    parse_markdown_document,
    read_utf8_exact,
    sanitize_source_filename,
    sha256_text,
    short_hash,
    validate_source_content,
)
from daedalus.harness.handoff import (
    MissionAutoResumeBlockedError,
    MissionManager,
    MissionRecord,
    SessionRecord,
)
from daedalus.harness.loop import AgentLoop, LoopConfig, LoopResult, build_effort_loop_config
from daedalus.harness.memory import PersonalMemoryStore, register_memory_tools
from daedalus.harness.memory_auto import run_auto_memory_maintenance
from daedalus.harness.memory_nebula import (
    DEMO_MEMORY_SCOPE,
    build_memory_nebula,
    clear_demo_nebula,
    seed_demo_nebula,
)
from daedalus.harness.outbox import OutboxError, OutboxRecord, ToolOutbox
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.mobile_bridge import MobileBridge, MobileBridgeError, MobileNotFoundError
from daedalus.harness.proactive_actions import ProactiveActionEngine, ProactiveActionError
from daedalus.harness.proactive_sources import harvest_proactive_evidence
from daedalus.harness.radar import (
    ActivityRadar,
    RadarError,
    RadarNotFoundError,
    _to_local_day_and_utc_iso,
    local_day_iso,
    resolve_report_day,
)
from daedalus.harness.share_inbox import ShareInboxStore
from daedalus.harness.tools.blobs import register_blob_read_tool
from daedalus.harness.tools.browser import BrowserBackend, register_browser_tools
from daedalus.harness.tools.coding_repo import register_coding_repo_tool
from daedalus.harness.tools.filesystem import register_filesystem_tools
from daedalus.harness.tools.registry import ToolExecutor, ToolRegistry
from daedalus.harness.tools.shell import register_shell_tool
from daedalus.harness.tools.sources import register_source_tools
from daedalus.harness.tools.web import register_web_fetch_tool
from daedalus.harness.triggers import (
    TASK_PLAN_TEMPLATES,
    FireDecision,
    TriggerDaemon,
    TriggerRecord,
    detect_local_timezone_name,
    render_trigger_task_prompt,
)
from daedalus.harness.verifier import (
    DELIVERY_GRADE_LABELS,
    DeliveryAssessment,
    DeliveryGrade,
    PeriodicVerifier,
    VerificationStatus,
)
from daedalus.harness.workspace import LocalDirWorkspace
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.knowledge import atomic_json
from daedalus.infrastructure.redact import redact, redact_text
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.model.base import ModelClient
from daedalus.security.boundary import ALWAYS_DENIED_PATHS, matches_any, normalize_path
from daedalus.security.connectors import ConnectorVault

ModelFactory = Callable[[], ModelClient]
ToolPluginRegistrar = Callable[[ToolRegistry, MissionRecord], None]
CodingWorkerFactory = Callable[[Path, str], CodingWorker]

_RISK_MAP: dict[str, RiskLevel] = {
    ActionRiskLevel.READ_ONLY.value: RiskLevel.LOW,
    ActionRiskLevel.REVERSIBLE_LOCAL.value: RiskLevel.NORMAL,
    ActionRiskLevel.EXTERNAL_MUTATING.value: RiskLevel.HIGH,
    ActionRiskLevel.PRIVILEGED_IRREVERSIBLE.value: RiskLevel.CRITICAL,
}


class DotsRuntimeError(DaedalusError):
    code = "dots_runtime_error"


class DotsMissionNotFound(DotsRuntimeError):
    code = "dots_mission_not_found"


class DotsApprovalNotFound(DotsRuntimeError):
    code = "dots_approval_not_found"


class DotsFileNotFound(DotsRuntimeError):
    code = "dots_file_not_found"


_CAPABILITY_TOOL_MAP: dict[str, tuple[str, ...]] = {
    "files": ("fs_read", "fs_list", "source_search", "blob_read", "fs_write", "fs_delete", "fs_rollback"),
    "files_read": ("fs_read", "fs_list", "source_search", "blob_read"),
    "files_write": ("fs_write", "fs_rollback"),
    "files_delete": ("fs_delete",),
    "memory": ("memory_recall", "memory_save", "memory_propose_preference"),
    "web": ("web_fetch", "browser_browse", "browser_interact"),
    "shell": ("safe_shell",),
    "code": ("coding_repo",),
}


def _session_error_hint(error: Exception) -> str:
    """Turn a runtime or model exception into an actionable, user-facing hint."""
    from daedalus.model.tls import connection_hint

    if isinstance(error, ModelResponseIncomplete):
        return (
            "本轮输出（含推理链）触及单轮 Token 上限，已自动扩容重试仍被截断；"
            "建议要求分章节输出，或在模型设置切换常规对话模型后重试。"
        )
    if isinstance(error, DaedalusError):
        hint = connection_hint(error)
        if hint:
            return hint
    text = str(error).lower()
    if "401" in text or "403" in text or "api key" in text or "unauthorized" in text:
        return "请点击右上角模型设置检查 API Key 是否有效、模型名称是否有权限。"
    if "timeout" in text or "timed out" in text:
        return "模型响应超时，可在模型设置调大超时时间或切换到更轻量的思考强度后重试。"
    if "json" in text or "protocol" in text:
        return "模型返回格式不符合协议要求，建议切换兼容 OpenAI / Anthropic 协议的模型后重试。"
    if "connection" in text or "refused" in text or "unreachable" in text:
        return "无法连接到模型地址，请确认接口地址可访问或本地模型服务已启动。"
    return "本轮执行遇到异常，对话已安全恢复，可直接重试或调整配置后再发。"


def resolve_capability_tools(
    capabilities: list[str] | tuple[str, ...] | None,
    *,
    fallback: tuple[str, ...],
) -> tuple[str, ...]:
    """Map high-level UI capability toggles to concrete harness tool names."""
    if capabilities is None:
        return fallback
    selected: list[str] = []
    for raw in capabilities:
        key = str(raw).strip().lower()
        for tool_name in _CAPABILITY_TOOL_MAP.get(key, ()):
            if tool_name not in selected:
                selected.append(tool_name)
    # Keep only tools permitted by mission constraints when a mission specifies an allowlist.
    if fallback:
        allowed = set(fallback)
        selected = [t for t in selected if t in allowed]
    return tuple(selected)


_IGNORED_WORKSPACE_DIRS = frozenset(
    {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache", ".mypy_cache"}
)
_PREVIEWABLE_SUFFIXES = frozenset(
    {
        ".md",
        ".markdown",
        ".txt",
        ".json",
        ".toml",
        ".yaml",
        ".yml",
        ".csv",
        ".tsv",
        ".py",
        ".js",
        ".ts",
        ".html",
        ".css",
        ".sql",
        ".log",
        ".rst",
        ".xml",
        ".sh",
        ".ini",
        ".cfg",
    }
)


@dataclass(frozen=True, slots=True)
class StreamEvent:
    seq: int
    mission_id: str
    event_type: str
    payload: dict[str, Any]
    created_at: str = field(default_factory=utc_now)

    def to_sse(self) -> str:
        body = json.dumps(
            {
                "seq": self.seq,
                "mission_id": self.mission_id,
                "type": self.event_type,
                "created_at": self.created_at,
                **self.payload,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        return f"id: {self.seq}\nevent: {self.event_type}\ndata: {body}\n\n"

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "mission_id": self.mission_id,
            "type": self.event_type,
            "created_at": self.created_at,
            "payload": dict(self.payload),
        }


class MissionEventBus:
    """SQLite-backed monotonic per-mission event bus supporting zero-drop SSE & restarts."""

    def __init__(
        self,
        *,
        store: EventStore | None = None,
        max_events_per_mission: int = 500,
    ) -> None:
        self._store = store
        self._max_events = max(20, int(max_events_per_mission))
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._seqs: dict[str, int] = {}
        self._buffers: dict[str, list[StreamEvent]] = {}
        self._loaded_missions: set[str] = set()

    @staticmethod
    def _aggregate_id(mission_id: str) -> str:
        return f"dots_timeline:{mission_id}"

    @staticmethod
    def _from_stored_event(mission_id: str, ev: Any) -> StreamEvent:
        envelope = dict(ev.payload)
        inner_type = str(envelope.get("stream_event_type") or ev.event_type)
        inner_data = envelope.get("data")
        payload = dict(inner_data) if isinstance(inner_data, dict) else envelope
        return StreamEvent(
            seq=ev.sequence,
            mission_id=mission_id,
            event_type=inner_type,
            payload=payload,
            created_at=ev.timestamp,
        )

    def _ensure_loaded_locked(self, mission_id: str) -> None:
        if self._store is None or mission_id in self._loaded_missions:
            return
        rows = self._store.events_for(self._aggregate_id(mission_id), after_sequence=0)
        events = [self._from_stored_event(mission_id, ev) for ev in rows]
        if events:
            self._seqs[mission_id] = events[-1].seq
            self._buffers[mission_id] = events[-self._max_events :]
        else:
            self._seqs.setdefault(mission_id, 0)
            self._buffers.setdefault(mission_id, [])
        self._loaded_missions.add(mission_id)

    def publish(
        self,
        mission_id: str,
        event_type: str,
        payload: dict[str, Any],
        *,
        actor: str = "dots",
    ) -> StreamEvent:
        safe_payload = redact(payload)
        if not isinstance(safe_payload, dict):
            safe_payload = {"value": str(safe_payload)}
        with self._cond:
            self._ensure_loaded_locked(mission_id)
            if self._store is not None:
                stored = self._store.append(
                    aggregate_id=self._aggregate_id(mission_id),
                    execution_id=mission_id,
                    event_type="DotsTimelineEvent",
                    actor=actor,
                    payload={"stream_event_type": event_type, "data": safe_payload},
                )
                event = self._from_stored_event(mission_id, stored)
                seq = event.seq
            else:
                seq = self._seqs.get(mission_id, 0) + 1
                event = StreamEvent(
                    seq=seq,
                    mission_id=mission_id,
                    event_type=event_type,
                    payload=safe_payload,
                    created_at=utc_now(),
                )
            self._seqs[mission_id] = seq
            buf = self._buffers.setdefault(mission_id, [])
            buf.append(event)
            if len(buf) > self._max_events:
                del buf[: len(buf) - self._max_events]
            self._cond.notify_all()
            return event

    def events_after(self, mission_id: str, after_seq: int = 0) -> list[StreamEvent]:
        with self._lock:
            self._ensure_loaded_locked(mission_id)
            buf = self._buffers.get(mission_id, ())
            if (
                self._store is not None
                and buf
                and after_seq < buf[0].seq - 1
            ):
                rows = self._store.events_for(
                    self._aggregate_id(mission_id),
                    after_sequence=after_seq,
                )
                return [self._from_stored_event(mission_id, ev) for ev in rows]
            return [e for e in buf if e.seq > after_seq]

    def wait_for_events(
        self,
        mission_id: str,
        *,
        after_seq: int = 0,
        timeout_sec: float = 15.0,
    ) -> list[StreamEvent]:
        with self._cond:
            self._ensure_loaded_locked(mission_id)
            pending = [e for e in self._buffers.get(mission_id, ()) if e.seq > after_seq]
            if pending:
                return pending
            self._cond.wait(timeout=max(0.05, float(timeout_sec)))
            return [e for e in self._buffers.get(mission_id, ()) if e.seq > after_seq]

    def conversation_history(
        self,
        mission_id: str,
        *,
        max_messages: int = 12,
    ) -> list[tuple[str, str]]:
        """Extract complete persisted conversation turns INCLUDING prior tool calls & failures.

        Preserving prior tool observations and interrupted-turn errors guarantees that
        follow-up messages in the same conversation pick up seamlessly without re-running
        already-completed `fs_list`/`source_search`/`memory_recall` steps from scratch.
        """
        turns: list[tuple[str, str]] = []
        pending_tools: list[str] = []

        def _flush_pending_tools(note: str = "") -> None:
            nonlocal pending_tools
            parts: list[str] = []
            if pending_tools:
                parts.append(
                    "[上一轮已执行工具与结果摘要，无需重复调用]\n"
                    + "\n".join(pending_tools[-10:])
                )
            if note:
                parts.append(note)
            if parts:
                turns.append(("assistant", "\n\n".join(parts)))
            pending_tools = []

        for evt in self.events_after(mission_id, 0):
            etype = evt.event_type
            p = evt.payload
            if etype == "user_message":
                if pending_tools:
                    _flush_pending_tools()
                msg = str(p.get("message") or "").strip()
                if msg:
                    turns.append(("user", msg))
            elif etype == "tool_result":
                tname = str(p.get("tool_name") or "tool")
                ok = bool(p.get("ok", True))
                blob_sha = str(p.get("blob_sha256") or "").strip().lower()
                preview = str(p.get("output_preview") or p.get("error") or "").strip()
                preview = " ".join(preview.split())[:320]
                status = "ok" if ok else "failed"
                blob_part = f" [blob:{blob_sha}]" if len(blob_sha) == 64 else ""
                pending_tools.append(
                    f"- {tname} ({status}){blob_part}" + (f": {preview}" if preview else "")
                )
            elif etype == "session_finished":
                ans = str(p.get("answer") or "").strip()
                written = p.get("artifacts_written") or []
                chunks: list[str] = []
                if pending_tools:
                    chunks.append(
                        "[本轮已执行工具摘要]\n" + "\n".join(pending_tools[-10:])
                    )
                    pending_tools = []
                if isinstance(written, list) and written:
                    chunks.append("[已写入产物: " + ", ".join(str(x) for x in written) + "]")
                if ans:
                    chunks.append(ans)
                if chunks:
                    turns.append(("assistant", "\n\n".join(chunks)))
            elif etype == "session_failed":
                err = str(p.get("error") or "").strip()[:220]
                _flush_pending_tools(
                    f"[上一轮在最后一步因异常中断：{err}；请承接以上已有工具结果继续完成]"
                    if err
                    else ""
                )
        if pending_tools:
            _flush_pending_tools()
        return turns[-max(1, int(max_messages)) :]

    def mission_authorized_blobs(self, mission_id: str) -> dict[str, bool]:
        """Collect all `blob_sha256 -> tainted` handles created by this mission across sessions."""
        authorized: dict[str, bool] = {}
        for evt in self.events_after(mission_id, 0):
            p = evt.payload
            if evt.event_type == "tool_result":
                digest = str(p.get("blob_sha256") or "").strip().lower()
                if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
                    tainted = bool(p.get("tainted", False))
                    authorized[digest] = bool(authorized.get(digest, False) or tainted)
            elif evt.event_type == "session_finished":
                digest = str(p.get("answer_blob_sha256") or "").strip().lower()
                if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
                    tainted = bool(p.get("tainted", False))
                    authorized[digest] = bool(authorized.get(digest, False) or tainted)
        return authorized


class _WorkspaceWriterLock:
    """Cross-platform non-blocking advisory OS lock establishing single-writer ownership per workspace.

    Guarantees startup crash reconciliation ONLY runs when no live sibling runtime holds the
    workspace; OS releases the lock automatically on abrupt crash / SIGKILL.
    """

    def __init__(self, lock_path: Path, *, instance_id: str) -> None:
        self.lock_path = lock_path
        self.instance_id = instance_id
        self._fp: Any | None = None
        self.acquired = False

    def try_acquire(self) -> bool:
        if self.acquired:
            return True
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fp = open(self.lock_path, "a+", encoding="utf-8")
        try:
            if sys.platform == "win32":
                import msvcrt

                fp.seek(0)
                msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fp.close()
            return False
        self._fp = fp
        self.acquired = True
        try:
            fp.seek(0)
            fp.truncate()
            fp.write(
                json.dumps(
                    {
                        "instance_id": self.instance_id,
                        "pid": os.getpid(),
                        "started_at": utc_now(),
                    },
                    ensure_ascii=False,
                )
            )
            fp.flush()
        except OSError:
            pass
        return True

    def release(self) -> None:
        fp = self._fp
        self._fp = None
        was_acquired = self.acquired
        self.acquired = False
        if fp is None:
            return
        try:
            if was_acquired:
                if sys.platform == "win32":
                    import msvcrt

                    fp.seek(0)
                    msvcrt.locking(fp.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            try:
                fp.close()
            except OSError:
                pass

    def __del__(self) -> None:
        self.release()


def approval_sign_subject(outbox_id: str, args_digest: str) -> str:
    """Canonical subject signed by `OwnerRegistry` for an outbox approval."""
    return f"outbox:{outbox_id}:{args_digest}"


def _build_default_channels() -> ChannelDispatcher:
    macos_enabled = os.environ.get("DAEDALUS_DOTS_MACOS_NOTIFY", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    webhook_url = os.environ.get("DAEDALUS_DOTS_WEBHOOK_URL", "").strip()
    webhook_secret_env = os.environ.get("DAEDALUS_DOTS_WEBHOOK_SECRET_ENV", "").strip()
    webhook_domains = tuple(
        d.strip()
        for d in os.environ.get("DAEDALUS_DOTS_WEBHOOK_DOMAINS", "").split(",")
        if d.strip()
    )
    loopback_env = os.environ.get("DAEDALUS_DOTS_WEBHOOK_ALLOW_LOOPBACK", "").strip().lower()
    webhook_loopback = loopback_env in {
        "1",
        "true",
        "yes",
    }
    return ChannelDispatcher(
        channels=(
            MacOSNotifyChannel(enabled=macos_enabled),
            WebhookChannel(
                url=webhook_url,
                allowed_domains=webhook_domains,
                allow_loopback=webhook_loopback,
                secret_env=webhook_secret_env,
            ),
        )
    )


class DotsRuntime:
    """Thread-safe service runtime connecting Dots harness engines to HTTP/SSE & channels."""

    def __init__(
        self,
        *,
        store: EventStore,
        workspace_root: Path,
        identity: OwnerRegistry,
        model_factory: ModelFactory,
        coding_worker_factory: CodingWorkerFactory | None = None,
        channels: ChannelDispatcher | None = None,
        allow_loopback_egress: bool | None = None,
        dns_resolver: Callable[[str], list[str]] | None = None,
        console_base_url: str = "",
        max_workers: int = 2,
        connectors: ConnectorVault | None = None,
        browser_backend: BrowserBackend | None = None,
        weekly_token_limit: int = 0,
    ) -> None:
        self.store = store
        self.workspace_root = Path(workspace_root).resolve()
        self.identity = identity
        self.instance_id = new_id("rt")
        self._model_factory = model_factory
        self._coding_worker_factory = coding_worker_factory
        self.blob_store = ContentAddressedBlobStore(self.workspace_root / "blobs")
        self.outbox = ToolOutbox(store, self.blob_store)
        self._writer_lock = _WorkspaceWriterLock(
            self.workspace_root / ".runtime_writer.lock",
            instance_id=self.instance_id,
        )
        self.has_workspace_writer_lock = self._writer_lock.try_acquire()
        self._reconciled_on_ownership = False
        self.missions = MissionManager(store, self.blob_store, outbox=self.outbox)
        self.memory = PersonalMemoryStore(store)
        self.channels = channels or _build_default_channels()
        self.connectors = connectors or ConnectorVault(dns_resolver=dns_resolver)
        self._browser_backend = browser_backend
        self.events = MissionEventBus(store=store)
        self.console_base_url = console_base_url.rstrip("/")
        if allow_loopback_egress is None:
            env_flag = os.environ.get("DAEDALUS_DOTS_ALLOW_LOOPBACK_EGRESS", "").strip().lower()
            self.allow_loopback_egress = env_flag in {"1", "true", "yes"}
        else:
            self.allow_loopback_egress = bool(allow_loopback_egress)
        self._dns_resolver = dns_resolver
        self._pending_calls_dir = self.workspace_root / ".dots_pending"
        self._missions_ws_root = self.workspace_root / "dots_missions"
        self._tool_plugins: list[ToolPluginRegistrar] = []
        self._linked_runs: dict[str, list[str]] = {}
        self._latest_delivery: dict[str, dict[str, Any] | None] = {}
        self._active_futures: dict[str, Future[LoopResult | None]] = {}
        self._reserved_missions: set[str] = set()
        self._lock = threading.RLock()
        self._pool = ThreadPoolExecutor(
            max_workers=max(1, int(max_workers)),
            thread_name_prefix="dots-worker",
        )
        self.shares = ShareInboxStore(store)
        self.proactive = ProactiveActionEngine(store)
        self._share_drain_lock = threading.RLock()
        self._closed = False
        self.triggers = TriggerDaemon(
            store=store,
            missions=self.missions,
            workspace_root=self.workspace_root,
            on_fire=self._handle_trigger_fire,
            channels=self.channels,
            weekly_token_limit=weekly_token_limit,
            timezone=detect_local_timezone_name(),
            can_dispatch=self._can_dispatch_triggers,
            on_tick_hook=self._tick_due_commitments,
        )
        self.verifier = PeriodicVerifier(
            store=store,
            missions=self.missions,
            memory=self.memory,
            channels=self.channels,
            kill_switch_probe=lambda: self.triggers.kill_switch_active,
        )
        self.radar = ActivityRadar(
            self.workspace_root,
            scrubber=self.connectors.scrub_text,
        )
        self.mobile = MobileBridge(
            self.workspace_root,
            scrubber=self.connectors.scrub_text,
        )
        if self.has_workspace_writer_lock:
            self._reconcile_workspace_on_ownership(start_triggers=False)
        env_triggers = os.environ.get("DAEDALUS_DOTS_TRIGGERS_ENABLED", "").strip().lower()
        if self.has_workspace_writer_lock and (
            env_triggers in {"1", "true", "yes"}
            or (
                env_triggers not in {"0", "false", "no"}
                and (
                    any(t.enabled for t in self.triggers.list_triggers())
                    or self.proactive.has_active_reminders()
                )
            )
        ):
            self.triggers.start()

    def _in_process_active_mission_ids(self) -> set[str]:
        with self._lock:
            active = set(self._reserved_missions)
            for mid, fut in self._active_futures.items():
                if not fut.done():
                    active.add(mid)
            return active

    def _reconcile_workspace_on_ownership(self, *, start_triggers: bool = False) -> dict[str, Any]:
        """Atomically reconcile orphaned outbox, triggers, reminders, shares, and RUNNING missions."""
        with self._lock:
            if not self.has_workspace_writer_lock or self._reconciled_on_ownership:
                return {"reconciled": False}
            self._reconciled_on_ownership = True
        actor = f"startup_reconcile:{self.instance_id}"
        exclude_mids = self._in_process_active_mission_ids()
        outbox_rec = self.outbox.reconcile_orphaned_pending(
            actor=actor,
            active_mission_ids=exclude_mids,
        )
        trigger_rec = self.triggers.reconcile_orphaned_dispatched(actor=actor)
        mission_rec = self.missions.reconcile_orphaned_running_missions(
            actor=actor,
            exclude_mission_ids=exclude_mids,
        )
        rem_rec = self.proactive.reconcile_orphaned_dispatching_reminders()
        inprog_rec = self.proactive.reconcile_orphaned_in_progress_actions(
            active_instance_id=self.instance_id
        )
        share_rec = self.shares.recover_orphaned_processing()
        for sid in share_rec:
            self.radar.update_item_status_by_ref(
                sid,
                status="pending_sync",
                outcome="重启恢复排队中，稍后继续整理",
            )
        queued_share_mids = self.shares.missions_with_queued_shares()
        for q_mid in queued_share_mids:
            try:
                self._drain_share_inbox_queue(q_mid, actor="recovery")
            except Exception:  # noqa: BLE001
                pass
        if start_triggers and (
            any(t.enabled for t in self.triggers.list_triggers())
            or self.proactive.has_active_reminders()
        ):
            self._ensure_triggers_daemon_started()
        return {
            "reconciled": True,
            "outbox": outbox_rec,
            "triggers": trigger_rec,
            "missions": mission_rec,
            "dispatching_reminders_recovered": rem_rec,
            "in_progress_actions_recovered": inprog_rec,
            "processing_shares_recovered": share_rec,
        }

    def _ensure_workspace_writer_ownership(self) -> None:
        """Acquire exclusive workspace writer lock (reconciling crash leftovers on takeover) or raise."""
        with self._lock:
            already_owned = self.has_workspace_writer_lock
        if not already_owned:
            acquired = self._writer_lock.try_acquire()
            if not acquired:
                raise DotsRuntimeError(
                    "workspace is owned by another active Dae-Wings instance; refusing concurrent write"
                )
            with self._lock:
                self.has_workspace_writer_lock = True
            self._reconcile_workspace_on_ownership(start_triggers=True)

    def _can_dispatch_triggers(self) -> bool:
        """Allow trigger dispatch ONLY when this instance owns the exclusive workspace writer lock."""
        with self._lock:
            already_owned = self.has_workspace_writer_lock
        if already_owned:
            return True
        acquired = self._writer_lock.try_acquire()
        if not acquired:
            return False
        with self._lock:
            self.has_workspace_writer_lock = True
        self._reconcile_workspace_on_ownership(start_triggers=False)
        return True

    def _tick_due_commitments(self, now_dt: datetime) -> list[FireDecision]:
        """Dispatch due commitment reminders and settle real channel delivery receipts."""
        due_items = self.proactive.claim_due_reminders(now_dt)
        decisions: list[FireDecision] = []
        for cmt in due_items:
            chk_note = f"｜清单：{'、'.join(cmt.checklist[:4])}" if cmt.checklist else ""
            ics_url = f"/api/dots/commitments/{cmt.commitment_id}/ics"
            receipts = self.channels.notify(
                NotificationMessage(
                    severity=NotificationSeverity.INFO,
                    title=f"事项提醒 · {cmt.title}",
                    summary=f"预计截止：{cmt.due_at or cmt.reminder_at}{chk_note}",
                    mission_id=cmt.mission_id or None,
                    action_url=ics_url,
                ),
                exclude_channels=set(cmt.reminder_delivered_channels),
            )
            newly_delivered = [r.channel_name for r in receipts if r.ok and not r.skipped]
            all_delivered = list(dict.fromkeys([*cmt.reminder_delivered_channels, *newly_delivered]))
            failed = [r for r in receipts if not r.ok and not r.skipped]
            if all_delivered and not failed:
                updated, applied = self.proactive.record_reminder_outcome_checked(
                    cmt.commitment_id,
                    outcome="delivered",
                    expected_version=cmt.reminder_version,
                    delivered_channels=all_delivered,
                    now_dt=now_dt,
                )
                eff_outcome = "delivered"
                ev_type = "commitment_reminder_delivered"
            elif failed:
                err_msg = "; ".join(f"{r.channel_name}:{r.detail}" for r in failed[:2])
                updated, applied = self.proactive.record_reminder_outcome_checked(
                    cmt.commitment_id,
                    outcome="retryable",
                    error=err_msg,
                    expected_version=cmt.reminder_version,
                    delivered_channels=all_delivered,
                    now_dt=now_dt,
                )
                eff_outcome = updated.reminder_status if updated is not None else "retryable"
                ev_type = "commitment_reminder_failed"
            else:
                updated, applied = self.proactive.record_reminder_outcome_checked(
                    cmt.commitment_id,
                    outcome="unavailable",
                    error="no_enabled_channel",
                    expected_version=cmt.reminder_version,
                    now_dt=now_dt,
                )
                eff_outcome = "unavailable"
                ev_type = "commitment_reminder_unavailable"

            if not applied:
                decisions.append(
                    FireDecision(
                        trigger_id=f"commitment:{cmt.commitment_id}",
                        mission_id=cmt.mission_id or "commitment",
                        fired=False,
                        reason="commitment_reminder_stale_version",
                        dedup_key=f"cmt:{cmt.commitment_id}:{cmt.reminder_at}:v{cmt.reminder_version}",
                        fires_today=0,
                        run_id=cmt.commitment_id,
                    )
                )
                continue

            payload = (updated or cmt).to_dict()
            payload["ics_url"] = ics_url
            payload["delivery_outcome"] = eff_outcome
            if cmt.mission_id:
                try:
                    self.events.publish(
                        cmt.mission_id,
                        ev_type,
                        payload,
                        actor="commitment_scheduler",
                    )
                except Exception:  # noqa: BLE001
                    pass
            decisions.append(
                FireDecision(
                    trigger_id=f"commitment:{cmt.commitment_id}",
                    mission_id=cmt.mission_id or "commitment",
                    fired=(eff_outcome == "delivered"),
                    reason=f"commitment_reminder_{eff_outcome}",
                    dedup_key=f"cmt:{cmt.commitment_id}:{cmt.reminder_at}:a{cmt.reminder_attempt_count}",
                    fires_today=1,
                    run_id=cmt.commitment_id,
                )
            )
        return decisions

    def _ensure_triggers_daemon_started(self) -> None:
        """Auto-start scheduler ONLY when this instance owns the exclusive workspace writer lock."""
        env_triggers = os.environ.get("DAEDALUS_DOTS_TRIGGERS_ENABLED", "").strip().lower()
        if env_triggers in {"0", "false", "no"}:
            return
        if self.has_workspace_writer_lock:
            self.triggers.start()

    # ------------------------------------------------------------ Proactive Actions & Commitments
    def create_commitment(
        self,
        *,
        title: str,
        due_at: str = "",
        checklist: Sequence[str] = (),
        reminder_at: str = "",
        source_ref: str = "",
        source_excerpt: str = "",
        mission_id: str = "",
    ) -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        rec = self.proactive.create_commitment(
            title=title,
            due_at=due_at,
            checklist=checklist,
            reminder_at=reminder_at,
            source_ref=source_ref,
            source_excerpt=source_excerpt,
            mission_id=mission_id,
        )
        if rec.reminder_status in {"scheduled", "retryable"}:
            self._ensure_triggers_daemon_started()
        return rec.to_dict()

    def update_commitment(
        self,
        commitment_id: str,
        *,
        status: str | None = None,
        checklist: Sequence[str] | None = None,
        due_at: str | None = None,
        reminder_at: str | None = None,
    ) -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        rec = self.proactive.update_commitment(
            commitment_id,
            status=status,
            checklist=checklist,
            due_at=due_at,
            reminder_at=reminder_at,
        )
        if rec.reminder_status in {"scheduled", "retryable"}:
            self._ensure_triggers_daemon_started()
        return rec.to_dict()

    def accept_proactive_action(
        self,
        *,
        action_type: str,
        action_key: str = "",
        payload: dict[str, Any] | None = None,
        actor: str = "owner",
    ) -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        out = self.proactive.accept_action(
            self,
            action_type=action_type,
            action_key=action_key,
            payload=payload,
            actor=actor,
        )
        cmt = out.get("commitment") if isinstance(out, dict) else None
        if isinstance(cmt, dict) and str(cmt.get("reminder_status") or "") in {
            "scheduled",
            "retryable",
        }:
            self._ensure_triggers_daemon_started()
        return out

    def create_trigger(
        self,
        *,
        mission_id: str = "",
        kind: TriggerKind | None = None,
        schedule_or_pattern: str = "",
        min_interval_sec: int | None = None,
        max_fires_per_day: int | None = None,
        enabled: bool = True,
        actor: str = "owner",
        template_id: str = "",
        name: str = "",
        timezone: str = "",
        task_goal: str = "",
        data_sources: list[str] | tuple[str, ...] = (),
        output_path: str = "",
        completion_criteria: str = "",
        notify_mode: str = "",
        token_budget: int = 0,
        reuse_mission: bool = False,
    ) -> dict[str, Any]:
        """Register a scheduled task plan, isolating a dedicated mission per plan by default."""
        tpl = TASK_PLAN_TEMPLATES.get(str(template_id or "").strip())
        target_mid = str(mission_id or "").strip()
        if not target_mid or target_mid.lower() == "auto":
            plan_title = f"[自动计划] {str(name or (tpl['name'] if tpl else '') or '定时任务').strip()}"
            plan_obj = str(
                task_goal
                or (tpl["task_goal"] if tpl else "")
                or f"按计划自动执行定时任务（{schedule_or_pattern or 'scheduled'}）"
            ).strip()
            existing = (
                next(
                    (
                        m
                        for m in self.list_missions(limit=100)
                        if str(m.get("title") or "") == plan_title
                        and str(m.get("status") or "") != RunState.CANCELLED.value
                    ),
                    None,
                )
                if reuse_mission
                else None
            )
            if existing is not None:
                target_mid = str(existing["mission_id"])
            else:
                daily_limit = int(token_budget or (tpl["token_budget"] if tpl else 0) or 100_000)
                created_m = self.create_mission(
                    title=plan_title,
                    objective=plan_obj,
                    constraints=MissionConstraints(
                        allowed_tools=(
                            "fs_read",
                            "fs_list",
                            "fs_write",
                            "source_search",
                            "source_read",
                            "blob_read",
                            "memory_search",
                            "memory_recall",
                        ),
                        max_daily_tokens=max(10_000, daily_limit),
                    ),
                    actor=actor,
                )
                target_mid = created_m.mission_id

        eff_tz = str(timezone or "").strip() or self.triggers.timezone_name
        trg = self.triggers.register_trigger(
            mission_id=target_mid,
            kind=kind,
            schedule_or_pattern=schedule_or_pattern,
            min_interval_sec=min_interval_sec,
            max_fires_per_day=max_fires_per_day,
            enabled=enabled,
            actor=actor,
            template_id=template_id,
            name=name,
            timezone=eff_tz,
            task_goal=task_goal,
            data_sources=tuple(data_sources or ()),
            output_path=output_path,
            completion_criteria=completion_criteria,
            notify_mode=notify_mode,
            token_budget=token_budget,
        )
        if trg.enabled:
            self._ensure_triggers_daemon_started()
        return self.triggers.describe_trigger(trg)

    def toggle_trigger(self, trigger_id: str, enabled: bool) -> dict[str, Any]:
        trg = self.triggers.set_enabled(trigger_id, enabled)
        if trg.enabled:
            self._ensure_triggers_daemon_started()
        return self.triggers.describe_trigger(trg)

    def _handle_trigger_fire(
        self,
        trigger: TriggerRecord,
        dedup_key: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        plan = self.triggers.get_plan(trigger.trigger_id)
        run_id = str(payload.get("_run_id") or "")
        local_date = str(payload.get("_local_date") or utc_now()[:10])
        pack = harvest_proactive_evidence(
            self,
            mission_id=trigger.mission_id,
            plan=plan,
            local_date=local_date,
            run_id=run_id,
        )
        prompt, expected_output = render_trigger_task_prompt(
            trigger,
            plan,
            dedup_key=dedup_key,
            payload=payload,
            local_date=local_date,
            evidence_context=pack.rendered_context,
        )
        self.events.publish(
            trigger.mission_id,
            "trigger_fired",
            {
                "run_id": run_id,
                "trigger_id": trigger.trigger_id,
                "kind": trigger.kind.value,
                "dedup_key": dedup_key[:64],
                "template_id": plan.template_id if plan else "custom",
                "expected_output": expected_output,
                "checked_sources": list(pack.checked_sources),
                "missing_sources": list(pack.missing_sources),
                "failed_sources": list(pack.failed_sources),
                "unavailable_sources": list(pack.unavailable_sources),
                "required_missing_sources": list(pack.required_missing_sources),
                "truncated_sources": list(pack.truncated_sources),
                "source_results": [r.to_dict() for r in pack.source_results],
                "detected_anomalies_count": len(pack.detected_anomalies),
                "snapshot_rel_path": pack.snapshot_rel_path,
                "snapshot_short_hash": pack.snapshot_short_hash,
                "payload": self.connectors.scrub_payload(payload),
            },
        )
        self.run_chat(
            trigger.mission_id,
            message=prompt,
            wait=False,
            actor=f"trigger:{trigger.trigger_id}",
            record_memory=False,
            trigger_run_id=run_id,
            trigger_expected_output=expected_output,
            trigger_notify_mode=plan.notify_mode if plan else "attention_only",
            trigger_name=(plan.name if plan and plan.name else trigger.trigger_id),
            trigger_template_id=pack.template_id,
            trigger_checked_sources=pack.checked_sources,
            trigger_missing_sources=pack.required_missing_sources,
            trigger_failed_sources=pack.failed_sources,
            trigger_truncated_sources=pack.truncated_sources,
            trigger_detected_anomalies=pack.detected_anomalies,
        )
        return {"async": True, "run_id": run_id}

    def register_tool_plugin(self, registrar: ToolPluginRegistrar) -> None:
        with self._lock:
            self._tool_plugins.append(registrar)

    def set_model_factory(self, factory: ModelFactory) -> None:
        with self._lock:
            self._model_factory = factory

    def set_coding_worker_factory(self, factory: CodingWorkerFactory | None) -> None:
        with self._lock:
            self._coding_worker_factory = factory

    def close(self) -> None:
        with self._lock:
            self._closed = True
        self.triggers.stop()
        self._pool.shutdown(wait=True)
        self.radar.close()
        self.mobile.close()
        self._writer_lock.release()

    # ----------------------------------------------------- pending approval call persistence
    def _pending_call_path(self, outbox_id: str) -> Path:
        safe_id = "".join(ch for ch in outbox_id if ch.isalnum() or ch in "_-")
        return self._pending_calls_dir / f"{safe_id}.json"

    def _save_pending_call(
        self,
        outbox_id: str,
        call: ToolCall,
        *,
        auth_snapshot: dict[str, Any] | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "outbox_id": outbox_id,
            "call_id": call.call_id,
            "tool_name": call.tool_name,
            "arguments": dict(call.arguments),
            "idempotency_key": call.idempotency_key,
            "args_digest": call.args_digest(),
        }
        if auth_snapshot is not None:
            payload["auth_snapshot"] = dict(auth_snapshot)
        atomic_json(self._pending_call_path(outbox_id), payload)

    def _load_pending_envelope(
        self,
        outbox_id: str,
    ) -> tuple[ToolCall | None, dict[str, Any] | None]:
        path = self._pending_call_path(outbox_id)
        if not path.exists():
            return None, None
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None, None
        call = ToolCall(
            call_id=str(raw.get("call_id") or new_id("call")),
            tool_name=str(raw["tool_name"]),
            arguments=dict(raw.get("arguments") or {}),
            idempotency_key=str(raw.get("idempotency_key") or ""),
        )
        raw_snap = raw.get("auth_snapshot")
        snap = dict(raw_snap) if isinstance(raw_snap, dict) else None
        return call, snap

    def _load_pending_call(self, outbox_id: str) -> ToolCall | None:
        return self._load_pending_envelope(outbox_id)[0]

    def _delete_pending_call(self, outbox_id: str) -> None:
        self._pending_call_path(outbox_id).unlink(missing_ok=True)

    @staticmethod
    def _is_mission_tainted(mission: MissionRecord, sessions: list[SessionRecord]) -> bool:
        if not sessions:
            return False
        latest = sessions[-1]
        return bool(latest.tainted and mission.taint_cleared_at_session != latest.session_id)

    def _require_enrolled_owner(self, actor: str, *, action: str) -> None:
        if not self.identity.enforced:
            return
        owner_id = str(actor or "").strip()
        owner = self.identity.get(owner_id) if owner_id else None
        if owner is None:
            raise OwnerNotRegistered(
                f"action {action!r} requires a registered owner when identity enforcement is active; "
                f"got {owner_id!r}"
            )
        if owner.revoked:
            raise OwnerRevoked(
                f"owner {owner_id!r} was revoked at {owner.revoked_at} and may not perform {action!r}"
            )

    # ------------------------------------------------------------------ mission CRUD & read
    def list_missions(
        self,
        *,
        limit: int = 50,
        statuses: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        clean_statuses = [str(s).strip() for s in (statuses or ()) if str(s).strip()]
        if clean_statuses:
            placeholders = ",".join("?" for _ in clean_statuses)
            rows = self.store.connection.execute(
                f"SELECT * FROM missions WHERE status IN ({placeholders}) ORDER BY updated_at DESC, mission_id DESC LIMIT ?",
                (*clean_statuses, max(1, int(limit))),
            ).fetchall()
        else:
            rows = self.store.connection.execute(
                "SELECT * FROM missions ORDER BY updated_at DESC, mission_id DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            mission = MissionRecord.from_row(row)
            pending_count = self.store.connection.execute(
                "SELECT COUNT(*) FROM tool_outbox WHERE mission_id = ? AND status = ?",
                (mission.mission_id, OutboxStatus.AWAITING_APPROVAL.value),
            ).fetchone()[0]
            sessions = self.missions.list_sessions(mission.mission_id)
            items.append(
                {
                    **mission.to_dict(),
                    "session_count": len(sessions),
                    "tainted": self._is_mission_tainted(mission, sessions),
                    "pending_approvals": int(pending_count),
                    "running_in_background": self.is_mission_busy(mission.mission_id),
                }
            )
        return items

    def is_mission_busy(self, mission_id: str) -> bool:
        with self._lock:
            if mission_id in self._reserved_missions:
                return True
            fut = self._active_futures.get(mission_id)
            return fut is not None and not fut.done()

    def _validate_mission_workspace_root(self, raw_path: str) -> Path:
        raw = str(raw_path or "").strip()
        if not raw or "\x00" in raw:
            raise DotsRuntimeError("workspace_root contains invalid characters")
        resolved = Path(raw).expanduser().resolve()
        if resolved == resolved.parent:
            raise DotsRuntimeError("refusing filesystem root as mission workspace_root")
        system_denied = (
            "/etc",
            "/private/etc",
            "/System",
            "/usr",
            "/bin",
            "/sbin",
            "/Library",
            "/dev",
            "/proc",
            "/sys",
            "/boot",
            "/root",
            "/var/db",
            "/private/var/db",
            "/var/run",
            "/private/var/run",
            "/var/log",
            "/private/var/log",
            "/var/root",
            "/private/var/root",
        )
        for prefix in system_denied:
            blocked = Path(prefix)
            if resolved == blocked or resolved.is_relative_to(blocked):
                raise DotsRuntimeError(
                    f"workspace_root points to protected system directory: {resolved}"
                )
        home = Path.home().resolve()
        for cred_rel in (".ssh", ".aws", ".gnupg", ".kube", ".config/gcloud"):
            blocked = (home / cred_rel).resolve()
            if resolved == blocked or resolved.is_relative_to(blocked):
                raise DotsRuntimeError(
                    f"workspace_root points to protected credential directory: {resolved}"
                )
        daedalus_root = self.workspace_root.resolve()
        missions_root = self._missions_ws_root.resolve()
        if (resolved == daedalus_root or resolved.is_relative_to(daedalus_root)) and not (
            resolved == missions_root or resolved.is_relative_to(missions_root)
        ):
            raise DotsRuntimeError(
                "workspace_root cannot point inside Daedalus internal state directory"
            )
        return resolved

    def create_mission(
        self,
        *,
        objective: str,
        title: str = "",
        workspace_root: str = "",
        workspace_kind: WorkspaceKind = WorkspaceKind.LOCAL_DIR,
        constraints: MissionConstraints | None = None,
        actor: str = "user",
    ) -> MissionRecord:
        mission_id = new_id("mission")
        if workspace_root.strip():
            resolved_ws = str(self._validate_mission_workspace_root(workspace_root))
        elif workspace_kind is WorkspaceKind.EPHEMERAL:
            resolved_ws = ""
        else:
            auto_dir = self._missions_ws_root / mission_id
            auto_dir.mkdir(parents=True, exist_ok=True)
            resolved_ws = str(auto_dir)

        cfg = constraints or MissionConstraints(
            allowed_tools=(
                "fs_read",
                "fs_list",
                "source_search",
                "blob_read",
                "fs_write",
                "fs_delete",
                "fs_rollback",
                "safe_shell",
                "web_fetch",
                "browser_browse",
                "browser_interact",
                "memory_recall",
                "memory_save",
                "memory_propose_preference",
                "coding_repo",
            )
        )
        mission = self.missions.create_mission(
            mission_id=mission_id,
            title=title or objective.strip()[:60],
            objective=objective,
            workspace_root=resolved_ws,
            workspace_kind=workspace_kind,
            constraints=cfg,
            actor=actor,
        )
        self.events.publish(
            mission.mission_id,
            "mission_created",
            {
                "title": mission.title,
                "objective": mission.objective,
                "status": mission.status.value,
                "constraints_version": mission.constraints_version,
            },
        )
        return mission

    def _latest_delivery_for_mission(self, mission_id: str) -> dict[str, Any] | None:
        """Return latest DeliveryAssessment, hydrating from persisted timeline events after restart."""
        with self._lock:
            if mission_id in self._latest_delivery:
                cached = self._latest_delivery[mission_id]
                return dict(cached) if isinstance(cached, dict) else None

        row = self.store.connection.execute(
            """
            SELECT payload
            FROM events
            WHERE aggregate_id = ?
              AND event_type = 'DotsTimelineEvent'
              AND payload LIKE '%"delivery_verified"%'
            ORDER BY sequence DESC
            LIMIT 1
            """,
            (f"dots_timeline:{mission_id}",),
        ).fetchone()
        recovered: dict[str, Any] | None = None
        if row is not None:
            try:
                env = json.loads(str(row["payload"] or "{}"))
                if (
                    isinstance(env, dict)
                    and env.get("stream_event_type") == "delivery_verified"
                    and isinstance(env.get("data"), dict)
                ):
                    recovered = dict(env["data"])
            except json.JSONDecodeError:
                recovered = None
        with self._lock:
            self._latest_delivery[mission_id] = dict(recovered) if recovered is not None else None
        return recovered

    def describe_mission(self, mission_id: str) -> dict[str, Any]:
        # Sample running_in_background BEFORE reading SQLite projections & timeline so that
        # once a worker thread finishes (`running_in_background=False`), mission status,
        # sessions, and session_finished/session_failed events are guaranteed consistent.
        busy = self.is_mission_busy(mission_id)
        mission = self.missions.get_mission(mission_id)
        if mission is None:
            raise DotsMissionNotFound(f"unknown mission {mission_id!r}")
        sessions = self.missions.list_sessions(mission_id)
        latest_progress = None
        for sess in reversed(sessions):
            loaded = self.missions.load_progress(sess)
            if loaded is not None:
                latest_progress = loaded.to_dict()
                break
        approvals = self.list_approvals(mission_id=mission_id)
        stream_events = [e.to_dict() for e in self.events.events_after(mission_id, 0)]
        with self._lock:
            coding_runs = list(self._linked_runs.get(mission_id, ()))
        latest_delivery = self._latest_delivery_for_mission(mission_id)
        return {
            "mission": mission.to_dict(),
            "sessions": [s.to_dict() for s in sessions],
            "tainted": self._is_mission_tainted(mission, sessions),
            "latest_progress": latest_progress,
            "latest_delivery": latest_delivery,
            "approvals": approvals,
            "events": stream_events,
            "linked_coding_runs": coding_runs,
            "running_in_background": busy,
        }

    # ------------------------------------------------------------ tool & loop construction
    def _mission_authorized_blobs(self, mission_id: str) -> dict[str, bool]:
        """Authoritative mission blob ACL merging event blobs and compacted progress archives."""
        merged = self.events.mission_authorized_blobs(mission_id)
        for sha, tainted in self.missions.authorized_archive_blobs(mission_id).items():
            merged[sha] = bool(merged.get(sha, False) or tainted)
        return merged

    def _build_loop_for_mission(
        self,
        mission: MissionRecord,
        *,
        config: LoopConfig | None = None,
        allowed_tools_override: tuple[str, ...] | None = None,
        auth_snapshot: dict[str, Any] | None = None,
        is_scheduled: bool = False,
        on_session_started: Callable[[str], None] | None = None,
    ) -> AgentLoop:
        ws_path = (
            Path(mission.workspace_root)
            if mission.workspace_root
            else (self._missions_ws_root / mission.mission_id)
        )
        ws_path.mkdir(parents=True, exist_ok=True)
        writable_globs = (
            tuple(mission.constraints.writable_paths)
            if mission.constraints.writable_paths
            else ("**",)
        )
        workspace = LocalDirWorkspace(
            ws_path,
            blob_store=self.blob_store,
            writable_globs=writable_globs,
        )

        registry = ToolRegistry()
        register_filesystem_tools(registry, workspace)
        register_source_tools(registry, workspace)
        shell_boundary = BoundarySpec(
            boundary_id="dots-shell-boundary",
            goal_id="dots-shell",
            fs_whitelist=writable_globs,
            network_policy=NetworkPolicy.DENY,
            max_runtime_sec=60,
            isolation="auto",
        )
        register_shell_tool(registry, workspace, boundary=shell_boundary)
        register_web_fetch_tool(
            registry,
            allowed_domains=mission.constraints.allowed_egress_domains,
            allowed_methods=mission.constraints.allowed_egress_methods,
            allow_loopback=self.allow_loopback_egress,
            dns_resolver=self._dns_resolver,
        )
        register_browser_tools(
            registry,
            backend=self._browser_backend,
            connectors=self.connectors,
            allowed_domains=mission.constraints.allowed_egress_domains,
            allow_loopback=self.allow_loopback_egress,
            dns_resolver=self._dns_resolver,
        )
        if self._coding_worker_factory is not None:
            register_coding_repo_tool(
                registry,
                store=self.store,
                blob_store=self.blob_store,
                worker_provider=self._coding_worker_factory,
                allowed_repo_roots=(ws_path,),
                isolation="auto",
                identity=self.identity,
            )

        with self._lock:
            plugins = list(self._tool_plugins)
        for registrar in plugins:
            registrar(registry, mission)

        policy = ActionPolicyEngine(
            allow_loopback_egress=self.allow_loopback_egress,
            dns_resolver=self._dns_resolver,
        )
        executor = ToolExecutor(
            registry,
            policy,
            outbox=self.outbox,
            blob_store=self.blob_store,
        )

        def _on_loop_event(evt: dict[str, Any]) -> None:
            etype = str(evt.get("type") or "loop_event")
            cleaned = {k: v for k, v in evt.items() if k != "type"}
            if etype == "session_started":
                sid = str(cleaned.get("session_id") or "")
                if sid and on_session_started is not None:
                    on_session_started(sid)
            elif etype == "approved_tool_executed":
                done_outbox = str(cleaned.get("outbox_id") or "")
                if done_outbox:
                    outbox_rec = self.outbox.get(done_outbox)
                    # Only discard saved call arguments once the outbox reached a terminal state.
                    if outbox_rec is not None and outbox_rec.status in {
                        OutboxStatus.EXECUTED,
                        OutboxStatus.REJECTED,
                        OutboxStatus.FAILED,
                    }:
                        self._delete_pending_call(done_outbox)
            elif etype == "approval_parked":
                raw_args = cleaned.pop("call_arguments", None)
                outbox_id = str(cleaned.get("outbox_id") or "")
                if outbox_id and isinstance(raw_args, dict):
                    call = ToolCall(
                        call_id=str(cleaned.get("call_id") or new_id("call")),
                        tool_name=str(cleaned.get("tool_name") or ""),
                        arguments=raw_args,
                        idempotency_key=str(cleaned.get("idempotency_key") or ""),
                    )
                    self._save_pending_call(
                        outbox_id,
                        call,
                        auth_snapshot=auth_snapshot,
                    )
                    cleaned["arguments_preview"] = redact(raw_args)
                self._notify_approval_required(
                    mission=mission,
                    outbox_id=outbox_id,
                    tool_name=str(cleaned.get("tool_name") or ""),
                    risk_level=str(cleaned.get("risk_level") or ""),
                    tainted=bool(cleaned.get("tainted", False)),
                )
            elif etype == "tool_result" and cleaned.get("tool_name") == "coding_repo":
                self._record_coding_runs_from_events(mission.mission_id)
            self.events.publish(mission.mission_id, etype, cleaned)

        loop = AgentLoop(
            model=self._model_factory(),
            executor=executor,
            missions=self.missions,
            memory=self.memory,
            config=config or LoopConfig(),
            on_event=_on_loop_event,
        )
        register_memory_tools(
            registry,
            self.memory,
            default_scope=f"mission:{mission.mission_id}" if is_scheduled else "global",
            allow_global_write=not is_scheduled,
            allowed_write_scopes=(f"mission:{mission.mission_id}",) if is_scheduled else None,
            taint_provider=lambda: loop.current_tainted,
        )
        register_blob_read_tool(
            registry,
            self.blob_store,
            authorized_blobs_provider=lambda: {
                **self._mission_authorized_blobs(mission.mission_id),
                **loop.authorized_blobs(),
            },
        )
        if allowed_tools_override is not None:
            registry.retain_only(allowed_tools_override)
        return loop

    def _record_coding_runs_from_events(self, mission_id: str) -> None:
        rows = self.store.connection.execute(
            "SELECT run_id FROM runs ORDER BY created_at DESC LIMIT 5"
        ).fetchall()
        with self._lock:
            linked = self._linked_runs.setdefault(mission_id, [])
            for row in rows:
                rid = str(row["run_id"])
                if rid and rid not in linked:
                    linked.append(rid)

    def _notify_approval_required(
        self,
        *,
        mission: MissionRecord,
        outbox_id: str,
        tool_name: str,
        risk_level: str,
        tainted: bool,
    ) -> None:
        action_url = (
            f"{self.console_base_url}/dots?mission={mission.mission_id}&outbox={outbox_id}"
            if self.console_base_url
            else f"/dots?mission={mission.mission_id}&outbox={outbox_id}"
        )
        taint_label = " [TAINTED CONTEXT]" if tainted else ""
        self.channels.notify(
            NotificationMessage(
                severity=NotificationSeverity.APPROVAL_REQUIRED,
                title=f"Dots 审批待确认：{tool_name}",
                summary=(
                    f"任务 {mission.title or mission.mission_id} 触发 {risk_level or 'L2/L3'} "
                    f"动作 {tool_name}{taint_label}，已冻结等待签批。"
                ),
                mission_id=mission.mission_id,
                outbox_id=outbox_id,
                risk_level=risk_level,
                tainted=tainted,
                action_url=action_url,
            )
        )

    # ------------------------------------------------------------ chat / steer / lifecycle
    def run_chat(
        self,
        mission_id: str,
        *,
        message: str = "",
        user_text: str | None = None,
        approved_calls: list[tuple[str, ToolCall]] | None = None,
        wait: bool = False,
        actor: str = "user",
        config: LoopConfig | None = None,
        thinking_effort: str = "medium",
        role_preset: str = "general",
        enabled_capabilities: list[str] | None = None,
        allow_reopen: bool = True,
        record_memory: bool | None = None,
        save_preference: bool = False,
        preference_rule: str = "",
        trigger_run_id: str = "",
        trigger_expected_output: str = "",
        trigger_notify_mode: str = "",
        trigger_name: str = "",
        trigger_template_id: str = "",
        trigger_checked_sources: tuple[str, ...] = (),
        trigger_missing_sources: tuple[str, ...] = (),
        trigger_failed_sources: tuple[str, ...] = (),
        trigger_truncated_sources: tuple[str, ...] = (),
        trigger_detected_anomalies: tuple[str, ...] = (),
        is_scheduled: bool | None = None,
        share_batch_ids: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        with self._lock:
            fut = self._active_futures.get(mission_id)
            if mission_id in self._reserved_missions or (fut is not None and not fut.done()):
                raise DotsRuntimeError(f"mission {mission_id!r} already has a running session")
            self._reserved_missions.add(mission_id)

        submitted_bg = False
        try:
            mission = self.missions.get_mission(mission_id)
            if mission is None:
                raise DotsMissionNotFound(f"unknown mission {mission_id!r}")
            if mission.status in {RunState.COMPLETED, RunState.FAILED}:
                is_trigger_actor = str(actor).startswith("trigger:")
                can_reopen = allow_reopen and (
                    mission.status is RunState.COMPLETED or not is_trigger_actor
                )
                if can_reopen:
                    reopen_reason = (
                        "trigger_scheduled_run"
                        if is_trigger_actor
                        else (
                            "user_retry_after_failure"
                            if mission.status is RunState.FAILED
                            else "user_followup"
                        )
                    )
                    mission = self.missions.reopen_mission(
                        mission_id,
                        actor=actor,
                        reason=reopen_reason,
                    )
                    self.events.publish(
                        mission_id,
                        "mission_reopened",
                        {
                            "actor": actor,
                            "reason": reopen_reason,
                            "status": mission.status.value,
                        },
                        actor=actor,
                    )
                else:
                    raise DotsRuntimeError(
                        f"mission {mission_id!r} is terminal ({mission.status.value})"
                    )
            elif mission.status in RUN_TERMINAL:
                raise DotsRuntimeError(
                    f"mission {mission_id!r} is terminal ({mission.status.value})"
                )

            eff_config = config or build_effort_loop_config(
                thinking_effort=thinking_effort,
                role_preset=role_preset,
            )
            auto_recall = eff_config.auto_recall_memory
            auto_record = eff_config.auto_record_episodic
            if enabled_capabilities is not None:
                normalized_caps = [
                    str(c).strip().lower() for c in enabled_capabilities if str(c).strip()
                ]
                if "memory" not in normalized_caps:
                    auto_recall = False
                    auto_record = False
            else:
                normalized_caps = None
            if record_memory is not None:
                auto_record = bool(record_memory)
            if (
                auto_recall != eff_config.auto_recall_memory
                or auto_record != eff_config.auto_record_episodic
            ):
                eff_config = LoopConfig(
                    max_turns=eff_config.max_turns,
                    max_tokens=eff_config.max_tokens,
                    max_wall_sec=eff_config.max_wall_sec,
                    max_tool_calls_per_turn=eff_config.max_tool_calls_per_turn,
                    max_identical_failures=eff_config.max_identical_failures,
                    max_consecutive_error_turns=eff_config.max_consecutive_error_turns,
                    max_history_messages=eff_config.max_history_messages,
                    max_history_chars=eff_config.max_history_chars,
                    max_input_tokens=eff_config.max_input_tokens,
                    max_observation_chars=eff_config.max_observation_chars,
                    temperature=eff_config.temperature,
                    max_completion_tokens=eff_config.max_completion_tokens,
                    max_adaptive_completion_tokens=eff_config.max_adaptive_completion_tokens,
                    thinking_effort=eff_config.thinking_effort,
                    role_preset=eff_config.role_preset,
                    auto_recall_memory=auto_recall,
                    auto_record_episodic=auto_record,
                    auto_clear_working_memory=eff_config.auto_clear_working_memory,
                )

            is_scheduled_run = (
                bool(is_scheduled)
                or bool(trigger_run_id)
                or str(actor or "").strip().lower().startswith("trigger:")
            )
            resumed_paused_ids: tuple[str, ...] = ()
            if (
                not is_scheduled_run
                and not share_batch_ids
                and str(actor or "").strip().lower() not in {"mobile", "recovery"}
            ):
                paused_shares = self.shares.list_paused_for_mission(mission_id)
                resumed_paused_ids = tuple(it.share_id for it in paused_shares)
            auth_snapshot: dict[str, Any] = {
                "enabled_capabilities": list(normalized_caps) if normalized_caps is not None else None,
                "thinking_effort": eff_config.thinking_effort,
                "role_preset": eff_config.role_preset,
                "record_memory": auto_record,
                "auto_recall_memory": auto_recall,
                "is_scheduled": is_scheduled_run,
                "share_batch_ids": list(share_batch_ids) if share_batch_ids else [],
                "resumed_paused_share_ids": list(resumed_paused_ids) if resumed_paused_ids else [],
            }
            memory_input_text = user_text if user_text is not None else message
            prior_history = self.events.conversation_history(mission_id)

            saved_preference: dict[str, Any] | None = None
            if save_preference:
                rule_text = (preference_rule.strip() or memory_input_text.strip())[:600]
                if rule_text:
                    try:
                        outcome = self.memory.remember(
                            layer=MemoryLayer.SEMANTIC,
                            scope="global",
                            memory_key=f"pref.rule.{sha256_text(rule_text)[:10]}",
                            content=rule_text,
                            importance=0.8,
                            pinned=False,
                            confirmed_by=actor,
                            tainted=False,
                            source_ref=f"revision_rule:{mission_id}",
                            actor=actor,
                        )
                        saved_preference = outcome.record.to_dict()
                        self.events.publish(
                            mission_id,
                            "preference_saved",
                            {
                                "memory_id": outcome.record.memory_id,
                                "memory_key": outcome.record.memory_key,
                                "content": outcome.record.content,
                                "actor": actor,
                            },
                            actor=actor,
                        )
                    except Exception as pref_err:  # noqa: BLE001 - memory capacity/write error must never block chat
                        self.events.publish(
                            mission_id,
                            "preference_save_skipped",
                            {
                                "reason": redact_text(str(pref_err))[:240],
                                "actor": actor,
                            },
                            actor=actor,
                        )

            if message.strip():
                msg_payload: dict[str, Any] = {
                    "actor": actor,
                    "message": redact_text(message.strip())[:4000],
                    "thinking_effort": eff_config.thinking_effort,
                    "role_preset": eff_config.role_preset,
                }
                if normalized_caps is not None:
                    msg_payload["enabled_capabilities"] = normalized_caps
                if saved_preference is not None:
                    msg_payload["saved_preference_id"] = saved_preference["memory_id"]
                self.events.publish(mission_id, "user_message", msg_payload, actor=actor)

            owned_session_id = [""]

            latest_assessment_holder: list[DeliveryAssessment | None] = [None]
            latest_opportunities_holder: list[list[dict[str, Any]]] = [[]]

            def _execute() -> LoopResult:
                latest = self.missions.get_mission(mission_id) or mission
                tools_override = (
                    resolve_capability_tools(
                        normalized_caps,
                        fallback=latest.constraints.allowed_tools,
                    )
                    if normalized_caps is not None
                    else None
                )
                loop = self._build_loop_for_mission(
                    latest,
                    config=eff_config,
                    allowed_tools_override=tools_override,
                    auth_snapshot=auth_snapshot,
                    is_scheduled=is_scheduled_run,
                    on_session_started=lambda sid: owned_session_id.__setitem__(0, sid),
                )
                result = loop.run_mission_session(
                    mission_id,
                    user_message=message,
                    approved_calls=approved_calls or (),
                    conversation_history=prior_history,
                    initial_authorized_blobs=self._mission_authorized_blobs(mission_id),
                    actor=actor,
                )
                for trace in result.traces:
                    for tres in trace.tool_results:
                        if tres.get("tool_name") == "coding_repo" and tres.get("ok"):
                            try:
                                parsed = json.loads(str(tres.get("output") or "{}"))
                            except json.JSONDecodeError:
                                parsed = {}
                            rid = str(parsed.get("run_id") or "")
                            if rid:
                                with self._lock:
                                    bucket = self._linked_runs.setdefault(mission_id, [])
                                    if rid not in bucket:
                                        bucket.append(rid)
                # Use LoopResult's authoritative turn-scoped counts & artifacts directly
                # (including human-approved outbox executions) without scanning full history.
                tools_executed = result.tools_executed
                tools_succeeded = result.tools_succeeded
                written_artifacts = list(result.artifacts_written)

                # P3: Deterministic post-session delivery grading (zero extra LLM call)
                expected_files_tuple = (trigger_expected_output,) if trigger_expected_output else ()
                try:
                    ws_dir = self._mission_workspace_dir(mission_id)
                except DotsMissionNotFound:
                    ws_dir = None
                try:
                    assessment = self.verifier.evaluate_session_delivery(
                        mission_id,
                        session_id=result.session_id,
                        session_status=result.status,
                        answer=result.answer,
                        user_request=memory_input_text,
                        workspace_root=ws_dir,
                        expected_files=expected_files_tuple,
                        artifacts_written=tuple(written_artifacts),
                        tools_executed=tools_executed,
                        tools_succeeded=tools_succeeded,
                        pending_items=result.progress.pending_items,
                        open_blockers=result.progress.open_blockers,
                        template_id=trigger_template_id,
                        checked_sources=trigger_checked_sources,
                        missing_sources=trigger_missing_sources,
                        failed_sources=trigger_failed_sources,
                        truncated_sources=trigger_truncated_sources,
                        detected_anomalies=trigger_detected_anomalies,
                        auto_pause_on_drift=False,
                    )
                except Exception as ver_err:  # noqa: BLE001 - never break reply, NEVER claim SUCCEEDED on verifier crash!
                    assessment = DeliveryAssessment(
                        mission_id=mission_id,
                        session_id=result.session_id,
                        grade=DeliveryGrade.NEEDS_CONFIRMATION,
                        grade_label=DELIVERY_GRADE_LABELS[DeliveryGrade.NEEDS_CONFIRMATION.value],
                        verification_status=VerificationStatus.INCONCLUSIVE,
                        verified_files=tuple(written_artifacts),
                        checked_sources=trigger_checked_sources,
                        failed_sources=trigger_failed_sources,
                        required_missing_sources=trigger_missing_sources,
                        truncated_sources=trigger_truncated_sources,
                        detected_anomalies=trigger_detected_anomalies,
                        reasons=(
                            f"交付核验发生异常，结果需人工确认（{type(ver_err).__name__}: "
                            f"{redact_text(str(ver_err))[:160]}）",
                        ),
                    )
                latest_assessment_holder[0] = assessment
                with self._lock:
                    self._latest_delivery[mission_id] = assessment.to_dict()
                self.events.publish(
                    mission_id,
                    "delivery_verified",
                    assessment.to_dict(),
                    actor="delivery_verifier",
                )

                # P2: Record async trigger execution receipt & low-noise notification
                if trigger_run_id:
                    run_ok = result.status not in {RunState.FAILED, RunState.CANCELLED}
                    grade_val = assessment.grade.value
                    grade_lbl = assessment.grade_label
                    out_files = assessment.verified_files
                    self.triggers.record_run_outcome(
                        trigger_run_id,
                        ok=run_ok,
                        session_id=result.session_id,
                        execution_status="COMPLETED" if run_ok else "FAILED",
                        delivery_grade=grade_val,
                        output_paths=out_files,
                        summary=(redact_text(result.answer or "")[:240] or f"状态：{grade_lbl}"),
                        error=(result.stop_reason if not run_ok else ""),
                    )
                    needs_attn = (
                        not run_ok
                        or assessment.grade in {DeliveryGrade.PARTIAL, DeliveryGrade.NEEDS_CONFIRMATION}
                        or bool(result.pending_outbox_ids)
                    )
                    if trigger_notify_mode == "always" or (
                        trigger_notify_mode == "attention_only" and needs_attn
                    ):
                        sev = NotificationSeverity.ALERT if needs_attn else NotificationSeverity.INFO
                        file_note = f"｜产物：{'、'.join(out_files[:3])}" if out_files else ""
                        self.channels.notify(
                            NotificationMessage(
                                severity=sev,
                                title=f"Dae-Wings 主动计划回执 · {trigger_name or trigger_run_id}",
                                summary=f"交付等级：{grade_lbl}{file_note}",
                                mission_id=mission_id,
                            )
                        )
                if eff_config.auto_record_episodic and not save_preference and not is_scheduled_run:
                    try:
                        mem_summary = run_auto_memory_maintenance(
                            self.memory,
                            user_message=memory_input_text,
                            mission_id=mission_id,
                            session_tainted=result.tainted,
                            actor=actor,
                        )
                        if (
                            mem_summary["learned"]
                            or mem_summary["evolved"]
                            or mem_summary["proposed"]
                            or mem_summary["auto_pruned_count"] > 0
                        ):
                            self.events.publish(
                                mission_id,
                                "memory_auto_updated",
                                mem_summary,
                                actor="auto_memory",
                            )
                    except Exception as mem_error:  # noqa: BLE001 - never fail chat on auto-memory maintenance error
                        self.events.publish(
                            mission_id,
                            "memory_maintenance_skipped",
                            {"reason": redact_text(str(mem_error))[:240]},
                            actor="auto_memory",
                        )

                if not is_scheduled_run and not share_batch_ids and result.status is RunState.COMPLETED:
                    try:
                        ops = self.proactive.evaluate_opportunities(
                            self,
                            mission_id=mission_id,
                            message=memory_input_text,
                            answer=result.answer,
                            limit=2,
                        )
                        if ops:
                            latest_opportunities_holder[0] = ops
                            self.events.publish(
                                mission_id,
                                "proactive_opportunities",
                                {
                                    "mission_id": mission_id,
                                    "session_id": result.session_id,
                                    "opportunities": ops,
                                },
                                actor="proactive_engine",
                            )
                    except Exception:  # noqa: BLE001 - opportunities are non-critical
                        pass
                return result

            def _handle_failure(error: Exception) -> None:
                # Release any approved outbox intents that NEVER entered tool execution so async
                # pre-run failures (e.g. model quota/auth errors) never wedge approvals in PENDING.
                for pending_oid, _pending_call in (approved_calls or ()):
                    try:
                        rec_after = self.outbox.release_to_awaiting(
                            pending_oid,
                            reason=f"async_resume_failed:{type(error).__name__}: {redact_text(str(error))[:200]}",
                            actor="harness.runtime",
                        )
                        if rec_after.status is OutboxStatus.AWAITING_APPROVAL:
                            self.events.publish(
                                mission_id,
                                "approval_released",
                                {
                                    "outbox_id": pending_oid,
                                    "tool_name": rec_after.tool_name,
                                    "reason": rec_after.error,
                                    "execution_phase": self.outbox.execution_phase(rec_after),
                                },
                                actor="runtime",
                            )
                        elif rec_after.status is OutboxStatus.FAILED and str(rec_after.error).startswith(
                            "outcome_unknown:"
                        ):
                            self.events.publish(
                                mission_id,
                                "approval_outcome_unknown",
                                {
                                    "outbox_id": pending_oid,
                                    "tool_name": rec_after.tool_name,
                                    "reason": rec_after.error,
                                    "execution_phase": self.outbox.execution_phase(rec_after),
                                },
                                actor="runtime",
                            )
                    except Exception:  # noqa: BLE001 - best-effort release
                        pass
                sid = owned_session_id[0]
                if sid:
                    current = self.missions.get_mission(mission_id)
                    if (
                        current is not None
                        and current.status is RunState.RUNNING
                        and current.active_session_id == sid
                    ):
                        try:
                            self.missions.recover_crashed_session(
                                mission_id,
                                actor="runtime_error_recovery",
                                reason=f"session_error:{type(error).__name__}",
                                expected_session_id=sid,
                            )
                        except Exception:  # noqa: BLE001 - best-effort recovery
                            pass
                if trigger_run_id:
                    if isinstance(error, MissionAutoResumeBlockedError):
                        self.triggers.record_run_outcome(
                            trigger_run_id,
                            ok=False,
                            session_id=owned_session_id[0],
                            execution_status="SKIPPED",
                            delivery_grade="",
                            error=f"auto_resume_blocked:{redact_text(str(error))[:180]}",
                            rollback_fire_count=True,
                            skipped=True,
                        )
                    else:
                        self.triggers.record_run_outcome(
                            trigger_run_id,
                            ok=False,
                            session_id=owned_session_id[0],
                            execution_status="FAILED",
                            delivery_grade=DeliveryGrade.PARTIAL.value,
                            error=f"{type(error).__name__}: {redact_text(str(error))[:240]}",
                        )
                self.events.publish(
                    mission_id,
                    "session_failed",
                    {
                        "error": redact_text(str(error))[:1500],
                        "error_type": type(error).__name__,
                        "error_code": str(getattr(error, "code", "session_error")),
                        "hint": _session_error_hint(error),
                    },
                    actor="runtime",
                )

            if wait:
                try:
                    result = _execute()
                except Exception as error:
                    _handle_failure(error)
                    if share_batch_ids or resumed_paused_ids:
                        self._finalize_share_batch(
                            share_batch_ids,
                            resumed_paused_ids=resumed_paused_ids,
                            result=None,
                            error=error,
                        )
                    raise
                if share_batch_ids or resumed_paused_ids:
                    self._finalize_share_batch(
                        share_batch_ids,
                        resumed_paused_ids=resumed_paused_ids,
                        result=result,
                    )
                with self._lock:
                    self._reserved_missions.discard(mission_id)
                if result.status is RunState.COMPLETED and self.shares.count_queued_for_mission(mission_id) > 0:
                    try:
                        self._drain_share_inbox_queue(mission_id, actor="mobile")
                    except Exception:  # noqa: BLE001
                        pass
                out: dict[str, Any] = {
                    "accepted": True,
                    "completed": True,
                    "result": result.to_dict(),
                }
                if latest_assessment_holder[0] is not None:
                    out["delivery"] = latest_assessment_holder[0].to_dict()
                if saved_preference is not None:
                    out["saved_preference"] = saved_preference
                if latest_opportunities_holder[0]:
                    out["opportunities"] = latest_opportunities_holder[0]
                return out

            def _execute_bg() -> LoopResult | None:
                bg_result: LoopResult | None = None
                bg_err: Exception | None = None
                try:
                    bg_result = _execute()
                    return bg_result
                except Exception as error:  # noqa: BLE001 - surface error over SSE instead of silent drop
                    bg_err = error
                    _handle_failure(error)
                    return None
                finally:
                    if share_batch_ids or resumed_paused_ids:
                        try:
                            self._finalize_share_batch(
                                share_batch_ids,
                                resumed_paused_ids=resumed_paused_ids,
                                result=bg_result,
                                error=bg_err,
                            )
                        except Exception:  # noqa: BLE001
                            pass
                    with self._lock:
                        self._reserved_missions.discard(mission_id)

            future = self._pool.submit(_execute_bg)
            with self._lock:
                self._active_futures[mission_id] = future

            def _on_bg_session_done(_f: Any) -> None:
                with self._lock:
                    is_closed = self._closed
                if is_closed:
                    return
                bg_res: LoopResult | None = None
                try:
                    if not _f.cancelled() and _f.exception() is None:
                        bg_res = _f.result()
                except Exception:  # noqa: BLE001
                    bg_res = None
                if (
                    bg_res is not None
                    and bg_res.status is RunState.COMPLETED
                    and self.shares.count_queued_for_mission(mission_id) > 0
                ):
                    try:
                        self._drain_share_inbox_queue(mission_id, actor="mobile")
                    except Exception:  # noqa: BLE001
                        pass

            future.add_done_callback(_on_bg_session_done)
            submitted_bg = True
            bg_out: dict[str, Any] = {
                "accepted": True,
                "completed": False,
                "mission_id": mission_id,
                "message": "session started in background; subscribe to SSE stream for live updates",
            }
            if saved_preference is not None:
                bg_out["saved_preference"] = saved_preference
            return bg_out
        finally:
            if not submitted_bg:
                with self._lock:
                    self._reserved_missions.discard(mission_id)

    def steer_mission(
        self,
        mission_id: str,
        *,
        actor: str,
        instruction: str,
        updated_constraints: MissionConstraints | None = None,
    ) -> dict[str, Any]:
        if updated_constraints is not None and self.identity.enforced:
            current = self.missions.get_mission(mission_id)
            if current is not None:
                cur_c = current.constraints
                loosens_auto = (
                    not cur_c.auto_approve_external_writes
                    and updated_constraints.auto_approve_external_writes
                )
                loosens_domains = not set(updated_constraints.allowed_egress_domains).issubset(
                    set(cur_c.allowed_egress_domains)
                )
                loosens_methods = not set(updated_constraints.allowed_egress_methods).issubset(
                    set(cur_c.allowed_egress_methods)
                )
                loosens_tools = (
                    bool(cur_c.allowed_tools)
                    and (
                        not updated_constraints.allowed_tools
                        or not set(updated_constraints.allowed_tools).issubset(
                            set(cur_c.allowed_tools)
                        )
                    )
                )
                if loosens_auto or loosens_domains or loosens_methods or loosens_tools:
                    self._require_enrolled_owner(actor, action="steer_mission_loosen_constraints")
        mission, directive = self.missions.steer_mission(
            mission_id,
            actor=actor,
            instruction=instruction,
            updated_constraints=updated_constraints,
        )
        self.events.publish(mission_id, "mission_steered", directive.to_dict())
        return {"mission": mission.to_dict(), "directive": directive.to_dict()}

    def pause_mission(self, mission_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        mission = self.missions.pause_mission(mission_id, actor=actor, reason=reason)
        self.events.publish(
            mission_id,
            "mission_paused",
            {"actor": actor, "reason": reason, "status": mission.status.value},
        )
        return mission.to_dict()

    def cancel_mission(self, mission_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        mission = self.missions.cancel_mission(mission_id, actor=actor, reason=reason)
        self.events.publish(
            mission_id,
            "mission_cancelled",
            {"actor": actor, "reason": reason, "status": mission.status.value},
        )
        return mission.to_dict()

    def recover_mission(self, mission_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        session, mission = self.missions.recover_crashed_session(
            mission_id,
            actor=actor,
            reason=reason,
        )
        self.events.publish(
            mission_id,
            "mission_recovered",
            {"session_id": session.session_id, "status": mission.status.value, "reason": reason},
        )
        return {"mission": mission.to_dict(), "session": session.to_dict()}

    def clear_taint(self, mission_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        if self.is_mission_busy(mission_id):
            raise DotsRuntimeError(
                f"cannot clear taint while mission {mission_id!r} has a running session"
            )
        current = self.missions.get_mission(mission_id)
        if current is not None and current.status is RunState.RUNNING:
            raise DotsRuntimeError(
                f"cannot clear taint while mission {mission_id!r} is RUNNING; pause or wait first"
            )
        self._require_enrolled_owner(actor, action="clear_taint")
        mission = self.missions.clear_taint(mission_id, actor=actor, reason=reason)
        self.events.publish(
            mission_id,
            "taint_cleared",
            {"actor": actor, "reason": reason},
        )
        return mission.to_dict()

    def confirm_memory(
        self,
        memory_id: str,
        *,
        confirmed_by: str,
        pin: bool | None = None,
        promote_layer: MemoryLayer | None = None,
        importance: float | None = None,
    ):
        self._require_enrolled_owner(confirmed_by, action="confirm_memory")
        return self.memory.confirm_memory(
            memory_id,
            confirmed_by=confirmed_by,
            pin=pin,
            promote_layer=promote_layer,
            importance=importance,
        )

    def set_kill_switch(self, *, active: bool, actor: str, reason: str) -> dict[str, Any]:
        if active:
            return self.triggers.activate_kill_switch(actor=actor, reason=reason)
        self._require_enrolled_owner(actor, action="deactivate_kill_switch")
        return self.triggers.deactivate_kill_switch(actor=actor, reason=reason)

    # -------------------------------------------------------- asynchronous signed approvals
    def _describe_outbox_record(self, rec: OutboxRecord) -> dict[str, Any]:
        pending_call, auth_snapshot = self._load_pending_envelope(rec.outbox_id)
        preview = redact(pending_call.arguments) if pending_call is not None else {}
        return {
            "outbox_id": rec.outbox_id,
            "idempotency_key": rec.idempotency_key,
            "mission_id": rec.mission_id,
            "session_id": rec.session_id,
            "tool_name": rec.tool_name,
            "risk_level": rec.risk_level,
            "args_digest": rec.args_digest,
            "sign_subject": approval_sign_subject(rec.outbox_id, rec.args_digest),
            "tainted_context": rec.tainted_context,
            "status": rec.status.value,
            "execution_phase": self.outbox.execution_phase(rec),
            "approval_id": rec.approval_id,
            "arguments_preview": preview,
            "auth_snapshot": auth_snapshot,
            "error": rec.error,
            "created_at": rec.created_at,
            "executed_at": rec.executed_at,
            "updated_at": rec.updated_at,
            "signature_required": self.identity.enforced,
        }

    def list_approvals(
        self,
        *,
        mission_id: str = "",
        status: str = "",
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if mission_id:
            clauses.append("mission_id = ?")
            params.append(mission_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.store.connection.execute(
            f"SELECT * FROM tool_outbox {where} ORDER BY created_at DESC LIMIT ?",
            [*params, max(1, int(limit))],
        ).fetchall()
        return [self._describe_outbox_record(OutboxRecord.from_row(r)) for r in rows]

    def approve_outbox(
        self,
        outbox_id: str,
        *,
        approved_by: str,
        signature: str = "",
        expected_args_digest: str = "",
        auto_resume: bool = True,
        wait: bool = False,
    ) -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        record = self.outbox.get(outbox_id)
        if record is None:
            raise DotsApprovalNotFound(f"unknown outbox approval {outbox_id!r}")
        if record.status is not OutboxStatus.AWAITING_APPROVAL:
            raise OutboxError(
                f"outbox {outbox_id!r} is {record.status.value}, not AWAITING_APPROVAL"
            )
        if expected_args_digest and expected_args_digest.strip() != record.args_digest:
            raise OutboxError(
                f"args_digest mismatch for {outbox_id!r}; refusing tampered approval"
            )

        if auto_resume and record.mission_id and self.is_mission_busy(record.mission_id):
            raise DotsRuntimeError(
                f"mission {record.mission_id!r} already has a running session"
            )

        frozen_call, auth_snapshot = self._load_pending_envelope(outbox_id)
        if auto_resume and record.mission_id and frozen_call is None:
            raise DotsRuntimeError(
                f"pending call payload missing for outbox {outbox_id!r}; cannot auto-resume safely"
            )

        risk = _RISK_MAP.get(record.risk_level, RiskLevel.CRITICAL)
        subject = approval_sign_subject(outbox_id, record.args_digest)
        outcome: ApprovalOutcome = self.identity.authorise(
            approved_by=approved_by,
            risk=risk,
            spec_digest=subject,
            signature=signature,
        )
        approval_id = new_id("appr")
        claimed = self.outbox.approve_and_claim(
            outbox_id,
            approval_id=approval_id,
            expected_args_digest=record.args_digest,
            actor=outcome.owner_id,
            instance_id=self.instance_id,
        )

        if claimed.mission_id:
            self.events.publish(
                claimed.mission_id,
                "approval_approved",
                {
                    "outbox_id": outbox_id,
                    "tool_name": claimed.tool_name,
                    "approved_by": outcome.owner_id,
                    "verified": outcome.verified,
                    "approval_id": approval_id,
                    "inherited_capabilities": (
                        auth_snapshot.get("enabled_capabilities")
                        if isinstance(auth_snapshot, dict)
                        else None
                    ),
                },
            )

        resume_payload: dict[str, Any] | None = None
        if auto_resume and claimed.mission_id and frozen_call is not None:
            snap_caps = (
                auth_snapshot.get("enabled_capabilities")
                if isinstance(auth_snapshot, dict)
                else None
            )
            snap_effort = (
                str(auth_snapshot.get("thinking_effort") or "medium")
                if isinstance(auth_snapshot, dict)
                else "medium"
            )
            snap_role = (
                str(auth_snapshot.get("role_preset") or "general")
                if isinstance(auth_snapshot, dict)
                else "general"
            )
            snap_record = (
                auth_snapshot.get("record_memory")
                if isinstance(auth_snapshot, dict)
                and "record_memory" in auth_snapshot
                else None
            )
            snap_scheduled = (
                bool(auth_snapshot.get("is_scheduled", False))
                if isinstance(auth_snapshot, dict)
                else False
            )
            raw_batch_ids = (
                auth_snapshot.get("share_batch_ids")
                if isinstance(auth_snapshot, dict)
                else None
            )
            snap_share_batch_ids = (
                tuple(str(sid).strip() for sid in raw_batch_ids if str(sid).strip())
                if isinstance(raw_batch_ids, (list, tuple))
                else ()
            )
            try:
                resume_payload = self.run_chat(
                    claimed.mission_id,
                    message="",
                    approved_calls=[(outbox_id, frozen_call)],
                    wait=wait,
                    actor=outcome.owner_id,
                    thinking_effort=snap_effort,
                    role_preset=snap_role,
                    enabled_capabilities=snap_caps,
                    record_memory=snap_record,
                    is_scheduled=snap_scheduled,
                    share_batch_ids=snap_share_batch_ids,
                )
            except Exception as error:
                self.outbox.release_to_awaiting(
                    outbox_id,
                    reason=f"auto_resume_failed: {error}",
                    actor="harness.runtime",
                )
                raise

        return {
            "approval": self._describe_outbox_record(claimed),
            "verification": outcome.to_payload(),
            "resumed": resume_payload,
        }

    def reject_outbox(
        self,
        outbox_id: str,
        *,
        rejected_by: str,
        reason: str = "rejected_by_operator",
    ) -> dict[str, Any]:
        record = self.outbox.get(outbox_id)
        if record is None:
            raise DotsApprovalNotFound(f"unknown outbox approval {outbox_id!r}")
        if self.identity.enforced:
            owner = self.identity.get(rejected_by.strip())
            if owner is None or owner.revoked:
                raise DotsRuntimeError(
                    f"owner {rejected_by!r} is not an active registered principal"
                )
        rejected = self.outbox.reject(
            outbox_id,
            reason=reason,
            actor=rejected_by.strip() or "owner",
        )
        self._delete_pending_call(outbox_id)
        if rejected.mission_id:
            self.events.publish(
                rejected.mission_id,
                "approval_rejected",
                {
                    "outbox_id": outbox_id,
                    "tool_name": rejected.tool_name,
                    "rejected_by": rejected_by,
                    "reason": redact_text(reason)[:240],
                },
            )
        return {"approval": self._describe_outbox_record(rejected)}

    # ------------------------------------------------------------ thermodynamic memory API
    def memory_snapshot(
        self,
        *,
        scopes: tuple[str, ...] = (),
        layer: str = "",
        include_tainted: bool = False,
        include_superseded: bool = False,
        limit: int = 100,
    ) -> dict[str, Any]:
        layers = (MemoryLayer(layer),) if layer else ()
        records = self.memory.list_memories(
            scopes=scopes,
            layers=layers,
            include_unverified=True,
            include_tainted=include_tainted,
            include_superseded=include_superseded,
            limit=limit,
        )
        if not scopes:
            records = [rec for rec in records if rec.scope != DEMO_MEMORY_SCOPE]
        now = utc_now()
        core = self.memory.core_memories(scopes=scopes or ("global",), now_iso=now)
        promos = self.memory.promotion_candidates(scopes=scopes or ("global",), now_iso=now)
        return {
            "memories": [rec.to_dict(now_iso=now) for rec in records],
            "core_count": len(core),
            "promotion_candidates": [rec.to_dict(now_iso=now) for rec in promos],
        }

    def memory_nebula(
        self,
        *,
        include_superseded: bool = True,
        include_tainted: bool = True,
    ) -> dict[str, Any]:
        return build_memory_nebula(
            self.memory,
            self.store,
            include_superseded=include_superseded,
            include_tainted=include_tainted,
        )

    def seed_demo_nebula(self, *, reset: bool = False, actor: str = "owner") -> dict[str, Any]:
        return seed_demo_nebula(self.memory, reset=reset, actor=actor)

    def clear_demo_nebula(self, *, actor: str = "owner") -> dict[str, Any]:
        return clear_demo_nebula(self.memory, actor=actor)

    # -------------------------------------------------------- read-only workspace artifacts
    def _mission_workspace_dir(self, mission_id: str) -> Path:
        mission = self.missions.get_mission(mission_id)
        if mission is None:
            raise DotsMissionNotFound(f"unknown mission {mission_id!r}")
        if mission.workspace_root:
            return Path(mission.workspace_root).expanduser().resolve()
        return (self._missions_ws_root / mission.mission_id).resolve()

    def list_workspace_files(
        self,
        mission_id: str,
        *,
        max_files: int = 120,
    ) -> dict[str, Any]:
        root = self._mission_workspace_dir(mission_id)
        if not root.is_dir():
            return {"mission_id": mission_id, "workspace_root": str(root), "files": []}
        cap = max(1, min(int(max_files), 500))
        entries: list[tuple[float, dict[str, Any]]] = []
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(
                d for d in dirnames if d not in _IGNORED_WORKSPACE_DIRS and not d.startswith(".")
            )
            cur = Path(dirpath)
            for fname in sorted(filenames):
                if fname.startswith("."):
                    continue
                candidate = cur / fname
                try:
                    if candidate.is_symlink():
                        continue
                    resolved = candidate.resolve()
                    if not resolved.is_relative_to(root) or not resolved.is_file():
                        continue
                    st = resolved.stat()
                    rel = resolved.relative_to(root).as_posix()
                    if matches_any(ALWAYS_DENIED_PATHS, normalize_path(rel)):
                        continue
                except OSError:
                    continue
                suffix = resolved.suffix.lower()
                entries.append(
                    (
                        st.st_mtime,
                        {
                            "path": rel,
                            "name": fname,
                            "size_bytes": int(st.st_size),
                            "modified_at": datetime.fromtimestamp(
                                st.st_mtime, tz=UTC
                            ).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "is_markdown": suffix in {".md", ".markdown"},
                            "previewable": suffix in _PREVIEWABLE_SUFFIXES or suffix == "",
                        },
                    )
                )
        entries.sort(key=lambda item: (-item[0], item[1]["path"]))
        return {
            "mission_id": mission_id,
            "workspace_root": str(root),
            "files": [item[1] for item in entries[:cap]],
            "truncated": len(entries) > cap,
        }

    def read_workspace_file(
        self,
        mission_id: str,
        rel_path: str,
        *,
        max_bytes: int = 200_000,
    ) -> dict[str, Any]:
        root = self._mission_workspace_dir(mission_id)
        clean = rel_path.strip().replace("\\", "/")
        if not clean or "\x00" in clean or clean.startswith("/"):
            raise DotsRuntimeError(f"invalid workspace file path: {rel_path!r}")
        parts = [p for p in clean.split("/") if p]
        if not parts or any(p in {".", ".."} for p in parts):
            raise DotsRuntimeError(f"workspace path traversal refused: {rel_path!r}")
        candidate = root.joinpath(*parts)
        if candidate.is_symlink():
            raise DotsRuntimeError(f"symlink read refused: {rel_path!r}")
        resolved = candidate.resolve()
        if not resolved.is_relative_to(root):
            raise DotsRuntimeError(f"workspace path escape refused: {rel_path!r}")
        rel_posix = resolved.relative_to(root).as_posix()
        if matches_any(ALWAYS_DENIED_PATHS, normalize_path(rel_posix)):
            raise DotsRuntimeError(f"workspace path denied by security policy: {rel_posix!r}")
        if not resolved.exists() or not resolved.is_file():
            raise DotsFileNotFound(f"workspace file not found: {clean!r}")
        st = resolved.stat()
        cap = max(1024, min(int(max_bytes), 500_000))
        with resolved.open("rb") as fh:
            raw = fh.read(cap + 1)
        truncated = len(raw) > cap
        if truncated:
            raw = raw[:cap]
        is_binary = b"\x00" in raw
        text = "" if is_binary else redact_text(raw.decode("utf-8", errors="replace"))
        suffix = resolved.suffix.lower()
        return {
            "mission_id": mission_id,
            "path": resolved.relative_to(root).as_posix(),
            "size_bytes": int(st.st_size),
            "truncated": truncated,
            "binary": is_binary,
            "is_markdown": suffix in {".md", ".markdown"},
            "content": text,
            "obsidian_uri": build_obsidian_uri(root, resolved.relative_to(root).as_posix()),
        }

    # ---------------------------------------------- read-only source ingestion & provenance
    def ingest_sources(
        self,
        mission_id: str,
        files: list[dict[str, str]],
        *,
        actor: str = "user",
    ) -> dict[str, Any]:
        """Safely upload user files into the agent-immutable `sources/` folder."""
        if not files:
            raise SourceEvidenceError("请至少提供一个素材文件")
        if len(files) > MAX_SOURCES_PER_BATCH:
            raise SourceEvidenceError(f"单次最多上传 {MAX_SOURCES_PER_BATCH} 个素材文件")
        root = self._mission_workspace_dir(mission_id)
        ws = LocalDirWorkspace(root, blob_store=self.blob_store)
        ingested: list[dict[str, Any]] = []
        for item in files:
            safe_name = sanitize_source_filename(str(item.get("name") or ""))
            clean_content = validate_source_content(safe_name, str(item.get("content") or ""))
            existing_target = root / "sources" / safe_name
            previous_sha = ""
            if existing_target.is_symlink():
                raise SourceEvidenceError(f"拒绝通过符号链接读取或覆盖素材：{safe_name!r}")
            if existing_target.is_file():
                try:
                    prev_bytes = existing_target.read_bytes()
                    previous_sha = self.blob_store.put_bytes(
                        prev_bytes,
                        media_type="text/plain; charset=utf-8",
                    ).sha256
                except OSError:
                    previous_sha = ""
            rel, target = ws.ingest_source(safe_name, clean_content)
            full_sha = sha256_text(clean_content)
            parsed = parse_markdown_document(clean_content)
            ingested.append(
                {
                    "path": rel,
                    "name": safe_name,
                    "size_bytes": len(clean_content.encode("utf-8")),
                    "sha256": full_sha,
                    "short_hash": short_hash(full_sha),
                    "previous_sha256": previous_sha,
                    "readonly_protected": True,
                    "headings": parsed["headings"][:20],
                    "tags": parsed["tags"][:15],
                    "open_tasks_count": len(parsed["open_tasks"]),
                    "obsidian_uri": build_obsidian_uri(root, rel),
                }
            )
        self.events.publish(
            mission_id,
            "sources_ingested",
            {
                "actor": actor,
                "count": len(ingested),
                "sources": [
                    {
                        "path": s["path"],
                        "sha256": s["sha256"],
                        "previous_sha256": s["previous_sha256"],
                        "short_hash": s["short_hash"],
                        "size_bytes": s["size_bytes"],
                        "headings": [h["text"] for h in s["headings"][:6]],
                    }
                    for s in ingested
                ],
            },
            actor=actor,
        )
        vault_info = find_obsidian_vault(root)
        return {
            "mission_id": mission_id,
            "obsidian_vault": vault_info[1] if vault_info else "",
            "sources": ingested,
        }

    def list_sources(self, mission_id: str, *, max_files: int = 120) -> dict[str, Any]:
        root = self._mission_workspace_dir(mission_id)
        report = index_workspace_sources(root, include_drafts=False, max_files=max_files)
        return {"mission_id": mission_id, **report}

    def mount_shared_sources_to_mission(
        self,
        target_mission_id: str,
        share_ids: Sequence[str],
        *,
        actor: str = "owner",
    ) -> list[dict[str, Any]]:
        """Safely mount authorized ShareItems read-only into `target_mission_id/sources/`."""
        clean_target = str(target_mission_id or "").strip()
        if not clean_target:
            raise ProactiveActionError("target mission_id must be non-empty")
        self._mission_workspace_dir(clean_target)
        requested_ids = list(dict.fromkeys(str(s).strip() for s in share_ids if str(s).strip()))
        if not requested_ids:
            raise ProactiveActionError("未指定可挂载的收藏记录")
        found = self.shares.get_shares_by_ids(requested_ids)
        by_id = {it.share_id: it for it in found}
        missing = [sid for sid in requested_ids if sid not in by_id]
        if missing:
            raise ProactiveActionError(f"收藏记录不存在：{missing[0]}")

        results: list[dict[str, Any]] = []
        for sid in requested_ids:
            item = by_id[sid]
            rel_clean = str(item.rel_path or "").strip().replace("\\", "/").lstrip("./")
            if not rel_clean or "\x00" in rel_clean or rel_clean.startswith("/"):
                raise ProactiveActionError(f"收藏素材路径无效：{item.rel_path!r}")
            parts = [p for p in rel_clean.split("/") if p]
            if len(parts) < 2 or parts[0] != "sources" or any(p in {".", ".."} for p in parts):
                raise ProactiveActionError(f"收藏素材不在受保护 sources/ 目录内：{item.rel_path!r}")
            if matches_any(ALWAYS_DENIED_PATHS, normalize_path(rel_clean)):
                raise ProactiveActionError(f"安全策略禁止读取该路径：{rel_clean!r}")

            src_root = self._mission_workspace_dir(item.mission_id)
            src_sources = src_root / "sources"
            if src_sources.is_symlink():
                raise ProactiveActionError(f"拒绝通过符号链接读取源目录：{item.mission_id}")
            cur = src_root
            for part in parts:
                cur = cur / part
                if cur.is_symlink():
                    raise ProactiveActionError(f"拒绝通过符号链接挂载素材：{rel_clean!r}")
            resolved = cur.resolve()
            if not resolved.is_relative_to(src_sources.resolve()) or not resolved.is_file():
                raise ProactiveActionError(f"源分享文件不存在或不可读取：{rel_clean!r}")
            st = resolved.stat()
            if st.st_size > MAX_SOURCE_UPLOAD_BYTES:
                raise ProactiveActionError(
                    f"源分享文件过大（{st.st_size} bytes），超出只读挂载上限"
                )
            raw_text = read_utf8_exact(resolved)
            canonical_disk = redact_text(raw_text)
            disk_sha = sha256_text(canonical_disk)
            expected_sha = str(item.blob_sha256 or "").strip()
            version_drifted = bool(expected_sha and disk_sha != expected_sha)

            if item.mission_id == clean_target and not version_drifted:
                results.append(
                    {
                        **item.to_dict(),
                        "mounted_rel_path": rel_clean,
                        "mounted": True,
                        "already_in_mission": True,
                        "source_mission_id": item.mission_id,
                        "mounted_sha256": disk_sha,
                    }
                )
                continue

            mount_text = raw_text
            if version_drifted:
                try:
                    mount_text = self.blob_store.get_text(expected_sha)
                except (FileNotFoundError, ValueError) as blob_err:
                    raise ProactiveActionError(
                        f"源分享不可变版本缺失或已损坏（{expected_sha[:8]}）：{blob_err}"
                    ) from blob_err
            source_sha = expected_sha or disk_sha
            disp_name = Path(item.original_filename or rel_clean).name
            mounted_name = sanitize_source_filename(f"recalled_{item.share_id}_{disp_name}")
            header = (
                "<!-- Daedalus Authorized Cross-Mission Share Mount\n"
                f"share_id: {item.share_id}\n"
                f"source_mission_id: {item.mission_id}\n"
                f"source_rel_path: {rel_clean}\n"
                f"source_sha256: {source_sha}\n"
                f"source_app: {item.source_app}\n"
                "-->\n\n"
            )
            mounted_content = header + mount_text
            if len(mounted_content.encode("utf-8")) > MAX_SOURCE_UPLOAD_BYTES:
                mounted_content = mount_text
            ing_report = self.ingest_sources(
                clean_target,
                [{"name": mounted_name, "content": mounted_content}],
                actor=actor,
            )
            ing_items = ing_report.get("sources") or []
            mounted_info = ing_items[0] if ing_items else {}
            mounted_rel = str(mounted_info.get("path") or f"sources/{mounted_name}")
            results.append(
                {
                    **item.to_dict(),
                    "mounted_rel_path": mounted_rel,
                    "mounted": True,
                    "already_in_mission": False,
                    "source_mission_id": item.mission_id,
                    "mounted_sha256": str(mounted_info.get("sha256") or sha256_text(mounted_content)),
                }
            )
        return results

    def _resolve_historical_source_text(
        self,
        mission_id: str,
        rel_path: str,
        expected_hash: str,
    ) -> str:
        prefix = expected_hash.strip().lower()
        if len(prefix) < 6 or any(c not in "0123456789abcdef" for c in prefix):
            return ""
        norm_rel = rel_path.strip().replace("\\", "/").lstrip("/")
        preferred: list[str] = []
        fallback: list[str] = []
        for evt in self.events.events_after(mission_id, 0):
            if evt.event_type != "sources_ingested":
                continue
            for src in evt.payload.get("sources") or ():
                if not isinstance(src, dict):
                    continue
                src_path = str(src.get("path") or "").strip().replace("\\", "/").lstrip("/")
                for key in ("sha256", "previous_sha256"):
                    cand = str(src.get(key) or "").strip().lower()
                    if len(cand) == 64 and cand.startswith(prefix):
                        if src_path == norm_rel:
                            preferred.append(cand)
                        else:
                            fallback.append(cand)
        for full_sha in (*preferred, *fallback):
            try:
                return self.blob_store.get_text(full_sha)
            except (FileNotFoundError, ValueError, OSError):
                continue
        return ""

    def get_source_snippet(
        self,
        mission_id: str,
        rel_path: str,
        *,
        heading: str = "",
        expected_hash: str = "",
    ) -> dict[str, Any]:
        root = self._mission_workspace_dir(mission_id)
        historical_text = (
            self._resolve_historical_source_text(mission_id, rel_path, expected_hash)
            if expected_hash.strip()
            else ""
        )
        try:
            snip = extract_source_snippet(
                root,
                rel_path,
                heading=heading,
                expected_hash=expected_hash,
                historical_text=historical_text,
            )
        except FileNotFoundError as error:
            raise DotsFileNotFound(str(error)) from error
        except BoundaryViolation as error:
            raise DotsRuntimeError(str(error)) from error
        return {"mission_id": mission_id, **snip}

    def read_authorized_blob(
        self,
        mission_id: str,
        digest: str,
        *,
        offset: int = 0,
        limit: int = 128_000,
    ) -> dict[str, Any]:
        """Read a mission-authorized blob (e.g. full >32K answer or archived tool payload)."""
        mission = self.missions.get_mission(mission_id)
        if mission is None:
            raise DotsMissionNotFound(f"unknown mission {mission_id!r}")
        raw = digest.strip().lower()
        if not (8 <= len(raw) <= 64) or any(c not in "0123456789abcdef" for c in raw):
            raise DotsRuntimeError("invalid blob digest")
        authorized = self._mission_authorized_blobs(mission_id)
        matches = [full for full in authorized if full.startswith(raw)]
        if not matches:
            raise DotsFileNotFound(f"blob {raw!r} is not authorized for mission {mission_id!r}")
        if len(matches) > 1:
            raise DotsRuntimeError(f"ambiguous blob prefix {raw!r}")
        full_sha = matches[0]
        try:
            text = self.blob_store.get_text(full_sha)
        except (FileNotFoundError, ValueError, OSError) as error:
            raise DotsFileNotFound(f"blob not found: {full_sha}") from error
        start = max(0, int(offset))
        cap = max(256, min(int(limit), 256_000))
        chunk = redact_text(text[start : start + cap])
        return {
            "mission_id": mission_id,
            "sha256": full_sha,
            "tainted": bool(authorized[full_sha]),
            "offset": start,
            "total_chars": len(text),
            "truncated": (start + len(chunk)) < len(text),
            "content": chunk,
        }

    # ------------------------------------------------- business-oriented daily work brief
    def build_work_brief(self, *, day_iso: str = "") -> dict[str, Any]:
        """Produce a user-centric work brief (changes, decisions, drafts, evidence gaps) + diagnostics."""
        target_day = (day_iso.strip() or utc_now()[:10])[:10]
        missions = self.list_missions(limit=25)
        approvals = self.list_approvals(status=OutboxStatus.AWAITING_APPROVAL.value, limit=30)

        changed_sources: list[dict[str, Any]] = []
        recent_drafts: list[dict[str, Any]] = []
        pending_decisions: list[dict[str, Any]] = []
        evidence_gaps: list[dict[str, Any]] = []

        for appr in approvals:
            pending_decisions.append(
                {
                    "kind": "approval",
                    "mission_id": appr["mission_id"],
                    "outbox_id": appr["outbox_id"],
                    "title": f"待签批外部/敏感动作：{appr['tool_name']}",
                    "detail": f"风险级别 {appr['risk_level']} · {'含外部内容隔离' if appr['tainted_context'] else '本地发起'}",
                    "created_at": appr["created_at"],
                }
            )

        seen_source_keys: set[tuple[str, str]] = set()
        seen_draft_keys: set[tuple[str, str]] = set()

        for m in missions:
            mid = str(m["mission_id"])
            m_title = str(m.get("title") or mid)
            try:
                ws_root = self._mission_workspace_dir(mid)
            except DotsMissionNotFound:
                continue
            if not ws_root.is_dir():
                continue

            # 1. Indexed sources
            src_idx = index_workspace_sources(ws_root, include_drafts=False, max_files=30)
            for src in src_idx["sources"]:
                key = (str(ws_root), src["path"])
                if key in seen_source_keys:
                    continue
                seen_source_keys.add(key)
                changed_sources.append(
                    {
                        "mission_id": mid,
                        "mission_title": m_title,
                        "path": src["path"],
                        "name": src["name"],
                        "role": src["role"],
                        "short_hash": src["short_hash"],
                        "modified_at": src["modified_at"],
                        "open_tasks_count": src["open_tasks_count"],
                        "obsidian_uri": src["obsidian_uri"],
                        "changed_today": str(src["modified_at"]).startswith(target_day),
                    }
                )

            # 2. Recent drafts under drafts/ or reports/
            draft_idx = index_workspace_sources(ws_root, include_drafts=True, max_files=60)
            for item in draft_idx["sources"]:
                if item["role"] != "draft":
                    continue
                dkey = (str(ws_root), item["path"])
                if dkey in seen_draft_keys:
                    continue
                seen_draft_keys.add(dkey)
                try:
                    full_text = (ws_root / item["path"]).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                audit = audit_draft_evidence(ws_root, item["path"], full_text)
                recent_drafts.append(
                    {
                        "mission_id": mid,
                        "mission_title": m_title,
                        "path": item["path"],
                        "name": item["name"],
                        "modified_at": item["modified_at"],
                        "short_hash": item["short_hash"],
                        "obsidian_uri": item["obsidian_uri"],
                        "citations_count": audit["citations_count"],
                        "cited_claims": audit["cited_claims"],
                        "uncited_claims_count": audit["uncited_claims_count"],
                        "coverage_ratio": audit["coverage_ratio"],
                        "evaluated": audit["evaluated"],
                        "version_verified_count": audit["version_verified_count"],
                        "heading_verified_count": audit["heading_verified_count"],
                        "human_verified": audit["human_verified"],
                        "conflicts_count": len(audit["conflicts"]),
                        "unresolved_count": len(audit["unresolved_items"]),
                        "broken_citations_count": len(audit["broken_citations"]),
                        "stale_citations_count": len(audit["stale_citations"]),
                        "missing_heading_citations_count": len(audit["missing_heading_citations"]),
                    }
                )
                for conflict in audit["conflicts"]:
                    pending_decisions.append(
                        {
                            "kind": "conflict",
                            "mission_id": mid,
                            "mission_title": m_title,
                            "draft_path": item["path"],
                            "title": f"草稿存在信息冲突：{item['name']}",
                            "detail": conflict["text"],
                            "line": conflict["line"],
                        }
                    )
                for gap in audit["uncited_claims"]:
                    evidence_gaps.append(
                        {
                            "kind": "uncited_claim",
                            "mission_id": mid,
                            "mission_title": m_title,
                            "draft_path": item["path"],
                            "heading": gap["heading"],
                            "line": gap["line"],
                            "text": gap["text"],
                            "reason": "缺少 [来源: ...] 出处标注（或引用已过期/小节未命中）",
                        }
                    )
                for stale in audit["stale_citations"]:
                    evidence_gaps.append(
                        {
                            "kind": "stale_citation",
                            "mission_id": mid,
                            "mission_title": m_title,
                            "draft_path": item["path"],
                            "heading": stale.get("heading", ""),
                            "line": stale["line"],
                            "text": stale["raw"],
                            "reason": f"源文档已更新（引用 @{stale['short_hash']} → 当前 @{stale['current_hash']}）",
                        }
                    )
                for missing_h in audit["missing_heading_citations"]:
                    evidence_gaps.append(
                        {
                            "kind": "missing_heading",
                            "mission_id": mid,
                            "mission_title": m_title,
                            "draft_path": item["path"],
                            "heading": missing_h.get("heading", ""),
                            "line": missing_h["line"],
                            "text": missing_h["raw"],
                            "reason": f"源文档中未找到引用小节「{missing_h.get('heading', '')}」",
                        }
                    )
                for broken in audit["broken_citations"]:
                    evidence_gaps.append(
                        {
                            "kind": "broken_citation",
                            "mission_id": mid,
                            "mission_title": m_title,
                            "draft_path": item["path"],
                            "heading": broken.get("heading", ""),
                            "line": broken["line"],
                            "text": broken["raw"],
                            "reason": f"引用的源文件不存在：{broken['path']}",
                        }
                    )
                for unres in audit["unresolved_items"]:
                    evidence_gaps.append(
                        {
                            "kind": "unresolved_item",
                            "mission_id": mid,
                            "mission_title": m_title,
                            "draft_path": item["path"],
                            "heading": unres["heading"],
                            "line": unres["line"],
                            "text": unres["text"],
                            "reason": "待确认或未明确负责人/日期",
                        }
                    )

            # 3. Open blockers from latest verified ProgressArtifact
            sessions = self.missions.list_sessions(mid)
            for sess in reversed(sessions):
                prog = self.missions.load_progress(sess)
                if prog is not None:
                    for blocker in prog.open_blockers:
                        if not blocker.startswith("awaiting_approval:"):
                            pending_decisions.append(
                                {
                                    "kind": "blocker",
                                    "mission_id": mid,
                                    "mission_title": m_title,
                                    "title": f"任务阻塞：{m_title}",
                                    "detail": blocker,
                                }
                            )
                    break

        changed_sources.sort(key=lambda r: (not r["changed_today"], r["modified_at"]), reverse=False)
        changed_sources.sort(key=lambda r: r["modified_at"], reverse=True)
        recent_drafts.sort(key=lambda r: r["modified_at"], reverse=True)

        diagnostics = self.verifier.generate_daily_digest(
            day_iso=target_day,
            record_event=False,
        ).to_dict()

        md_lines = [
            f"# Dae-Wings 工作简报 · {target_day}",
            "",
            f"- 近期草稿：{len(recent_drafts)} 份",
            f"- 待决策/审批/冲突：{len(pending_decisions)} 项",
            f"- 证据缺口（缺出处/版本过期/小节失配/待确认）：{len(evidence_gaps)} 项",
            f"- 关联素材：{len(changed_sources)} 份",
            "",
            "> 注：机器核验仅覆盖「源文件版本一致」与「引用小节精确命中」，事实正确性仍需人工核对。",
        ]
        if recent_drafts:
            md_lines.extend(["", "## 近期草稿与出处核验"])
            for d in recent_drafts[:12]:
                cov = (
                    f"{round(float(d['coverage_ratio']) * 100)}%"
                    if d.get("evaluated") and d.get("coverage_ratio") is not None
                    else "未评估"
                )
                md_lines.append(
                    f"- `{d['path']}`（出处定位覆盖：{cov} · 有效 {d['cited_claims']} / 缺口 {d['uncited_claims_count']}"
                    + (
                        f" · 过期 {d['stale_citations_count']}"
                        if d.get("stale_citations_count")
                        else ""
                    )
                    + (
                        f" · 小节未命中 {d['missing_heading_citations_count']}"
                        if d.get("missing_heading_citations_count")
                        else ""
                    )
                    + " · 待人核对）"
                )
        if pending_decisions:
            md_lines.extend(["", "## 待决策与审批事项"])
            for p in pending_decisions[:12]:
                md_lines.append(f"- {p['title']}：{p.get('detail', '')}")
        if evidence_gaps:
            md_lines.extend(["", "## 证据缺口与版本漂移"])
            for g in evidence_gaps[:15]:
                md_lines.append(
                    f"- `{g.get('draft_path', '')}` L{g.get('line', '?')} · {g['reason']}：{g.get('text', '')[:120]}"
                )
        if changed_sources:
            md_lines.extend(["", "## 关联素材动态"])
            for s in changed_sources[:12]:
                tag = "今日更新" if s.get("changed_today") else "历史素材"
                md_lines.append(
                    f"- [{tag}] `{s['path']}` @{s['short_hash']}（待办 {s.get('open_tasks_count', 0)}）"
                )
        rendered_markdown = "\n".join(md_lines)

        return {
            "day": target_day,
            "summary": {
                "changed_sources_count": len(changed_sources),
                "recent_drafts_count": len(recent_drafts),
                "pending_decisions_count": len(pending_decisions),
                "evidence_gaps_count": len(evidence_gaps),
            },
            "changed_sources": changed_sources[:20],
            "recent_drafts": recent_drafts[:20],
            "pending_decisions": pending_decisions[:20],
            "evidence_gaps": evidence_gaps[:30],
            "rendered_markdown": rendered_markdown,
            "diagnostics": diagnostics,
        }

    def push_work_brief(self, *, day_iso: str = "") -> dict[str, Any]:
        """Build the business work brief and push its business summary via enabled channels."""
        brief = self.build_work_brief(day_iso=day_iso)
        s = brief["summary"]
        headline = (
            f"草稿 {s['recent_drafts_count']} 份 · 待决策 {s['pending_decisions_count']} 项 · "
            f"证据缺口 {s['evidence_gaps_count']} 项 · 素材 {s['changed_sources_count']} 份"
        )
        top_drafts = [d["name"] for d in brief["recent_drafts"][:3]]
        if top_drafts:
            headline += "｜近期草稿：" + "、".join(top_drafts)
        receipts = self.channels.notify(
            NotificationMessage(
                severity=NotificationSeverity.INFO,
                title=f"Dae-Wings 工作简报 · {brief['day']}",
                summary=headline,
                action_url=(
                    f"{self.console_base_url}/wings"
                    if self.console_base_url
                    else "/wings"
                ),
            )
        )
        delivered = [r for r in receipts if r.ok and not r.skipped]
        failed = [r for r in receipts if not r.ok and not r.skipped]
        push_ok = len(delivered) > 0 and len(failed) == 0
        push_status = "sent" if push_ok else ("failed" if failed else "no_enabled_channel")
        return {
            **brief,
            "push_ok": push_ok,
            "push_status": push_status,
            "push_receipts": [r.to_dict() for r in receipts],
        }

    # ------------------------------------------------- local/remote Git + Agent Activity Radar
    def _live_mission_radar_items(self, *, day_iso: str = "") -> list[dict[str, Any]]:
        """Project recent Dae-Wings missions as concise outcome-oriented radar items."""
        results: list[dict[str, Any]] = []
        missions = self.list_missions(limit=20)
        for m in missions:
            mid = str(m["mission_id"])
            updated = str(m.get("updated_at") or m.get("created_at") or "")
            local_day, utc_obs = _to_local_day_and_utc_iso(updated)
            if day_iso and local_day != day_iso:
                continue
            status_raw = str(m.get("status") or "PENDING")
            delivery_info = self._latest_delivery_for_mission(mid)
            running = bool(m.get("running_in_background")) or status_raw == "RUNNING"
            if status_raw == "AWAITING_APPROVAL":
                radar_status = "attention"
            elif running and (
                bool(m.get("running_in_background")) or int(m.get("session_count") or 0) > 0
            ):
                radar_status = "running"
            elif status_raw in {"FAILED", "PAUSED", "CANCELLED", "WAITING_EVENT"}:
                # Never map paused/cancelled/waiting/failed missions into "completed"!
                radar_status = "attention"
            elif status_raw == "COMPLETED":
                d_grade = str((delivery_info or {}).get("grade") or "")
                radar_status = "attention" if d_grade in {"PARTIAL", "NEEDS_CONFIRMATION"} else "completed"
            else:
                radar_status = "attention"

            # Skip brand-new empty missions that have never run a session
            if int(m.get("session_count") or 0) == 0 and not m.get("running_in_background"):
                continue

            deliverables: list[str] = []
            try:
                ws_root = self._mission_workspace_dir(mid)
                if ws_root.is_dir():
                    idx = index_workspace_sources(ws_root, include_drafts=True, max_files=30)
                    deliverables = [
                        Path(it["path"]).name
                        for it in idx["sources"]
                        if it.get("role") == "draft"
                    ][:6]
            except DotsMissionNotFound:
                pass

            latest_summary = ""
            sessions = self.missions.list_sessions(mid)
            for sess in reversed(sessions):
                prog = self.missions.load_progress(sess)
                if prog is not None:
                    parts = [
                        *(f"已完成：{x}" for x in prog.completed_items[:2]),
                        *(f"待办：{x}" for x in prog.pending_items[:2]),
                    ]
                    if parts:
                        latest_summary = " · ".join(parts)[:160]
                        break

            if radar_status == "attention":
                if status_raw == "AWAITING_APPROVAL":
                    outcome = f"待签批 {int(m.get('pending_approvals') or 0)} 项"
                elif status_raw == "PAUSED":
                    outcome = "任务已暂停，可随时继续"
                elif status_raw == "CANCELLED":
                    outcome = "任务已取消"
                elif status_raw == "WAITING_EVENT":
                    outcome = "等待外部事件触发"
                elif status_raw == "COMPLETED" and delivery_info:
                    outcome = f"{delivery_info.get('grade_label') or '待确认'} · 需核对产物"
                else:
                    outcome = "任务失败待处理"
            elif radar_status == "running":
                outcome = "正在后台执行中"
            elif deliverables:
                g_lbl = (delivery_info or {}).get("grade_label") or "已生成"
                outcome = f"{g_lbl} {len(deliverables)} 份草稿（{'、'.join(deliverables[:3])}）"
            else:
                g_lbl = (delivery_info or {}).get("grade_label") or "已回复"
                outcome = f"{g_lbl} · 对话交付"

            results.append(
                {
                    "item_id": f"mission:{mid}",
                    "source_id": "dae_wings",
                    "source_kind": "dots_mission",
                    "source_label": "Dae-Wings 对话",
                    "status": radar_status,
                    "title": str(m.get("title") or m.get("objective") or mid)[:80],
                    "summary": latest_summary or str(m.get("objective") or "")[:140],
                    "outcome": outcome,
                    "deliverables": deliverables,
                    "ref_id": mid,
                    "workspace_path": str(m.get("workspace_root") or ""),
                    "day_iso": local_day,
                    "observed_at": utc_obs,
                    "dismissed": False,
                    "promoted_mission_id": mid,
                    "updated_at": updated,
                }
            )
        return results

    def get_radar_snapshot(
        self,
        *,
        scan: bool = False,
        include_remote: bool = False,
        day_iso: str = "",
        source_kind: str = "",
        status: str = "",
        include_dismissed: bool = False,
    ) -> dict[str, Any]:
        scan_result: dict[str, Any] | None = None
        if scan:
            scan_result = self.radar.scan(include_remote=include_remote)

        resolved_day = resolve_report_day(day_iso) if day_iso.strip() else ""
        all_captured = self.radar.list_items(
            day_iso=resolved_day,
            include_dismissed=False,
            limit=250,
        )
        live_missions = self._live_mission_radar_items(day_iso=resolved_day)
        if include_dismissed:
            captured = self.radar.list_items(
                day_iso=resolved_day,
                source_kind="" if source_kind == "dots_mission" else source_kind,
                status=status,
                include_dismissed=True,
                limit=120,
            )
        else:
            captured = [
                it
                for it in all_captured
                if (
                    not source_kind
                    or (source_kind != "dots_mission" and it.get("source_kind") == source_kind)
                )
                and (not status or it.get("status") == status)
            ][:120]
        if source_kind == "dots_mission":
            captured = []
        mission_items = (
            []
            if source_kind and source_kind != "dots_mission"
            else (
                [it for it in live_missions if it.get("status") == status]
                if status
                else list(live_missions)
            )
        )

        rank = {"running": 0, "attention": 1, "pending_sync": 2, "completed": 3}
        merged = [*captured, *mission_items]
        merged.sort(
            key=lambda it: (
                rank.get(str(it.get("status") or ""), 9),
                -datetime.fromisoformat(
                    str(it.get("observed_at") or utc_now()).replace("Z", "+00:00")
                ).timestamp(),
            )
        )

        # Compute summary counts across ALL non-dismissed items using the single scan above.
        all_items = [*all_captured, *live_missions]
        sources = self.radar.list_sources()
        summary = {
            "total": len(all_items),
            "running": sum(1 for it in all_items if it["status"] == "running"),
            "completed": sum(1 for it in all_items if it["status"] == "completed"),
            "pending_sync": sum(1 for it in all_items if it["status"] == "pending_sync"),
            "attention": sum(1 for it in all_items if it["status"] == "attention"),
            "local_git": sum(1 for it in all_items if it["source_kind"] == "local_git"),
            "remote_git": sum(1 for it in all_items if it["source_kind"] == "remote_git"),
            "local_agent": sum(1 for it in all_items if it["source_kind"] == "local_agent"),
            "dots_mission": sum(1 for it in all_items if it["source_kind"] == "dots_mission"),
            "sources_count": len(sources),
            "enabled_sources_count": sum(1 for s in sources if s["enabled"]),
        }
        return {
            "summary": summary,
            "items": merged[:80],
            "sources": sources,
            "scan_result": scan_result,
            "yesterday_day": local_day_iso(-1),
            "today_day": local_day_iso(0),
        }

    def promote_radar_item_to_mission(
        self,
        item_id: str,
        *,
        actor: str = "user",
    ) -> dict[str, Any]:
        item = self.radar.get_item(item_id)
        if item is None:
            raise RadarNotFoundError(f"未找到雷达条目：{item_id!r}")
        if item.get("promoted_mission_id"):
            existing = self.missions.get_mission(item["promoted_mission_id"])
            if existing is not None:
                return {"item": item, "mission": existing.to_dict(), "already_promoted": True}

        ws_candidate = str(item.get("workspace_path") or "").strip()
        ws_root = ""
        ws_kind = WorkspaceKind.LOCAL_DIR
        if ws_candidate and Path(ws_candidate).is_dir() and item["source_kind"] in {"local_git", "remote_git"}:
            try:
                resolved = self._validate_mission_workspace_root(ws_candidate)
                if (resolved / ".git").exists():
                    ws_root = str(resolved)
                    ws_kind = WorkspaceKind.GIT_REPO
            except DotsRuntimeError:
                ws_root = ""

        deliv_txt = "、".join(item.get("deliverables") or [])
        objective_lines = [
            f"跟进来源（{item['source_label']} · {item['source_kind']}）：{item['title']}",
        ]
        if item.get("summary"):
            objective_lines.append(f"摘要：{item['summary']}")
        if item.get("outcome"):
            objective_lines.append(f"当前结果：{item['outcome']}")
        if deliv_txt:
            objective_lines.append(f"关联产物/文件：{deliv_txt}")
        objective_lines.append("请先梳理现状与未完成事项，给出清晰可执行的跟进建议或直接完成后续整理。")

        mission = self.create_mission(
            title=f"跟进：{item['title'][:58]}",
            objective="\n".join(objective_lines),
            workspace_root=ws_root,
            workspace_kind=ws_kind,
            actor=actor,
        )
        updated = self.radar.mark_promoted(item_id, mission.mission_id)
        return {"item": updated, "mission": mission.to_dict(), "already_promoted": False}

    def build_daily_report(
        self,
        *,
        day_iso: str = "yesterday",
        scan: bool = False,
        include_remote: bool = False,
        push: bool = False,
    ) -> dict[str, Any]:
        """Generate a consolidated previous-day (or target-day) work report across Git, Local Agents & Dae-Wings."""
        target_day = resolve_report_day(day_iso)
        yesterday_iso = local_day_iso(-1)
        is_yesterday = target_day == yesterday_iso

        if scan:
            self.radar.scan(include_remote=include_remote)

        work_brief = self.build_work_brief(day_iso=target_day)
        day_items = self.radar.list_items(day_iso=target_day, include_dismissed=False, limit=120)
        mission_items = self._live_mission_radar_items(day_iso=target_day)

        local_git = [it for it in day_items if it["source_kind"] == "local_git"]
        remote_git = [it for it in day_items if it["source_kind"] == "remote_git"]
        local_agents = [it for it in day_items if it["source_kind"] == "local_agent"]

        # Always include active attention/pending_sync alerts (unpulled remote / unpushed commits)
        active_alerts = [
            it
            for it in self.radar.list_items(include_dismissed=False, limit=60)
            if it["status"] in {"running", "attention", "pending_sync"}
        ]
        open_followups: list[dict[str, Any]] = []
        seen_followup_ids: set[str] = set()
        for it in [*day_items, *mission_items, *active_alerts]:
            if it["status"] in {"running", "attention", "pending_sync"} and it["item_id"] not in seen_followup_ids:
                seen_followup_ids.add(it["item_id"])
                open_followups.append(
                    {
                        "kind": "radar_item",
                        "item_id": it["item_id"],
                        "source_kind": it["source_kind"],
                        "status": it["status"],
                        "title": it["title"],
                        "detail": it["outcome"] or it["summary"],
                        "workspace_path": it.get("workspace_path", ""),
                    }
                )
        for pd in work_brief.get("pending_decisions") or []:
            open_followups.append(
                {
                    "kind": pd.get("kind", "decision"),
                    "mission_id": pd.get("mission_id", ""),
                    "title": pd.get("title", ""),
                    "detail": pd.get("detail", ""),
                }
            )

        highlights: list[str] = []
        for it in [*local_git, *remote_git, *local_agents, *mission_items][:8]:
            tail = it["outcome"] or it["summary"]
            highlights.append(f"[{it['source_label']}] {it['title']}" + (f" — {tail}" if tail else ""))

        title_prefix = "昨日全域工作复盘" if is_yesterday else "全域工作复盘"
        summary = {
            "day": target_day,
            "is_yesterday": is_yesterday,
            "local_git_count": len(local_git),
            "remote_git_count": len(remote_git),
            "local_agent_count": len(local_agents),
            "dots_mission_count": len(mission_items),
            "recent_drafts_count": work_brief["summary"]["recent_drafts_count"],
            "open_followups_count": len(open_followups),
            "total_activities": len(local_git) + len(remote_git) + len(local_agents) + len(mission_items),
        }

        md_lines = [
            f"# Dae-Wings {title_prefix} · {target_day}",
            "",
            f"- 本地 Git 改动/提交：{len(local_git)} 项",
            f"- 线上 Git 动态：{len(remote_git)} 项",
            f"- 本机 Agent 任务摘要：{len(local_agents)} 项",
            f"- Dae-Wings 对话协作：{len(mission_items)} 项（草稿 {summary['recent_drafts_count']} 份）",
            f"- 待跟进事项：{len(open_followups)} 项",
        ]

        def _append_group(heading: str, items_group: list[dict[str, Any]]) -> None:
            if not items_group:
                return
            md_lines.extend(["", f"## {heading}"])
            for it in items_group[:15]:
                delivs = "、".join(it.get("deliverables") or [])
                line = f"- **{it['title']}**（{it['source_label']}）"
                if it.get("outcome"):
                    line += f"：{it['outcome']}"
                elif it.get("summary"):
                    line += f"：{it['summary']}"
                if delivs:
                    line += f" 〔文件: {delivs}〕"
                md_lines.append(line)

        _append_group("本地 Git 改动与提交", local_git)
        _append_group("线上 Git 动态", remote_git)
        _append_group("本机 Agent 任务成果", local_agents)
        _append_group("Dae-Wings 对话推进", mission_items)

        if open_followups:
            md_lines.extend(["", "## 待跟进与待确认"])
            for f in open_followups[:15]:
                md_lines.append(f"- {f['title']}：{f.get('detail', '')}")

        md_lines.extend(["", "---", "", work_brief.get("rendered_markdown", "")])
        rendered_markdown = "\n".join(md_lines)

        report: dict[str, Any] = {
            "day": target_day,
            "is_yesterday": is_yesterday,
            "summary": summary,
            "highlights": highlights,
            "local_git": local_git[:25],
            "remote_git": remote_git[:25],
            "local_agents": local_agents[:25],
            "dots_missions": mission_items[:20],
            "open_followups": open_followups[:25],
            "work_brief": work_brief,
            "rendered_markdown": rendered_markdown,
        }
        if push:
            headline = (
                f"Git 本地 {len(local_git)} / 线上 {len(remote_git)} · "
                f"本机 Agent {len(local_agents)} · 待跟进 {len(open_followups)}"
            )
            receipts = self.channels.notify(
                NotificationMessage(
                    severity=NotificationSeverity.INFO,
                    title=f"Dae-Wings {title_prefix} · {target_day}",
                    summary=headline,
                    action_url=(
                        f"{self.console_base_url}/wings"
                        if self.console_base_url
                        else "/wings"
                    ),
                )
            )
            delivered = [r for r in receipts if r.ok and not r.skipped]
            failed = [r for r in receipts if not r.ok and not r.skipped]
            report["push_ok"] = len(delivered) > 0 and len(failed) == 0
            report["push_status"] = (
                "sent"
                if report["push_ok"]
                else ("failed" if failed else "no_enabled_channel")
            )
            report["push_receipts"] = [r.to_dict() for r in receipts]
        return report

    # ------------------------------------------------- Android Companion & Cross-App Bridge
    def _finalize_share_batch(
        self,
        share_batch_ids: tuple[str, ...],
        *,
        resumed_paused_ids: tuple[str, ...] = (),
        result: LoopResult | None,
        error: Exception | None = None,
    ) -> str:
        """Bind each `ShareItem` & radar entry to real execution status + content-version read evidence."""
        if not share_batch_ids and not resumed_paused_ids:
            return ""
        if isinstance(error, MissionAutoResumeBlockedError):
            if share_batch_ids:
                self.shares.mark_status(share_batch_ids, "paused")
                for sid in share_batch_ids:
                    self.radar.update_item_status_by_ref(
                        sid,
                        status="attention",
                        outcome="任务已被人工暂停，等待恢复",
                    )
            return "paused"
        if error is not None or result is None or result.status in {RunState.FAILED, RunState.CANCELLED}:
            if share_batch_ids:
                self.shares.mark_status(share_batch_ids, "failed")
                for sid in share_batch_ids:
                    self.radar.update_item_status_by_ref(
                        sid,
                        status="attention",
                        outcome="整理执行失败，待重试",
                    )
            return "failed"
        if result.status in {RunState.PAUSED, RunState.WAITING_EVENT}:
            if share_batch_ids:
                self.shares.mark_status(share_batch_ids, "paused")
                for sid in share_batch_ids:
                    self.radar.update_item_status_by_ref(
                        sid,
                        status="attention",
                        outcome="会话已暂停，等待人工恢复整理",
                    )
            return "paused"
        if result.status is RunState.AWAITING_APPROVAL:
            if share_batch_ids:
                self.shares.mark_status(share_batch_ids, "awaiting_approval")
                for sid in share_batch_ids:
                    self.radar.update_item_status_by_ref(
                        sid,
                        status="attention",
                        outcome="待人工签批后继续整理",
                    )
            return "awaiting_approval"
        if result.status is RunState.COMPLETED:
            content_read_tools = {"fs_read", "source_read"}
            observed_reads: list[tuple[str, str]] = []
            for trace in result.traces:
                call_paths_by_id: dict[str, tuple[str, str]] = {}
                for tc in trace.tool_calls:
                    cid = str(tc.get("call_id") or "").strip()
                    tname = str(tc.get("tool_name") or "").strip()
                    tpath = str(tc.get("path") or "").strip()
                    if cid:
                        call_paths_by_id[cid] = (tname, tpath)
                for idx, tres in enumerate(trace.tool_results):
                    if not bool(tres.get("ok")):
                        continue
                    tname = str(tres.get("tool_name") or "").strip()
                    if tname not in content_read_tools:
                        continue
                    cid = str(tres.get("call_id") or "").strip()
                    raw_path = str(tres.get("path") or "").strip()
                    if not raw_path and cid and cid in call_paths_by_id:
                        _, raw_path = call_paths_by_id[cid]
                    if (
                        not raw_path
                        and not cid
                        and idx < len(trace.tool_calls)
                        and str(trace.tool_calls[idx].get("tool_name") or "").strip() == tname
                    ):
                        raw_path = str(trace.tool_calls[idx].get("path") or "").strip()
                    norm = raw_path.replace("\\", "/").strip().lstrip("./").lstrip("/")
                    if not norm:
                        continue
                    obs_sha = str(tres.get("blob_sha256") or "").strip()
                    if not obs_sha and not bool(tres.get("truncated")):
                        out_txt = str(tres.get("output") or "")
                        if out_txt:
                            obs_sha = sha256_text(out_txt)
                    observed_reads.append((norm, obs_sha))

            def _item_read_with_version(it: Any) -> bool:
                rel_norm = str(it.rel_path or "").replace("\\", "/").strip().lstrip("./").lstrip("/")
                if not rel_norm:
                    return False
                fname = Path(rel_norm).name
                expected_sha = str(getattr(it, "blob_sha256", "") or "").strip()
                for norm, obs_sha in observed_reads:
                    path_ok = norm == rel_norm or (
                        bool(fname)
                        and norm == f"sources/{fname}"
                        and (rel_norm == f"sources/{fname}" or rel_norm.endswith(f"/{fname}"))
                    )
                    if not path_ok:
                        continue
                    if expected_sha and obs_sha and obs_sha != expected_sha:
                        continue
                    if expected_sha and not obs_sha:
                        continue
                    return True
                return False

            items = self.shares.get_shares_by_ids(share_batch_ids) if share_batch_ids else []
            all_read = bool(items)
            for it in items:
                if _item_read_with_version(it):
                    self.shares.mark_status((it.share_id,), "processed")
                    self.radar.update_item_status_by_ref(
                        it.share_id,
                        status="completed",
                        outcome="已读取对应版本原文并提炼重点",
                    )
                else:
                    all_read = False
                    self.shares.mark_status((it.share_id,), "needs_review")
                    self.radar.update_item_status_by_ref(
                        it.share_id,
                        status="attention",
                        outcome="未读取该版本分享原文，请人工核对",
                    )

            if resumed_paused_ids:
                paused_items = self.shares.get_shares_by_ids(resumed_paused_ids)
                for p_it in paused_items:
                    if p_it.processing_status != "paused":
                        continue
                    if _item_read_with_version(p_it):
                        self.shares.mark_status((p_it.share_id,), "processed")
                        self.radar.update_item_status_by_ref(
                            p_it.share_id,
                            status="completed",
                            outcome="人工恢复并读取原文完成整理",
                        )
            return ("processed" if all_read else "needs_review") if items else "resumed"

        if share_batch_ids:
            share_st, radar_st, radar_out = "needs_review", "attention", "处理状态待确认"
            self.shares.mark_status(share_batch_ids, share_st)
            for sid in share_batch_ids:
                self.radar.update_item_status_by_ref(sid, status=radar_st, outcome=radar_out)
            return share_st
        return ""

    def _drain_share_inbox_queue(
        self,
        mission_id: str,
        *,
        actor: str = "mobile",
    ) -> dict[str, Any]:
        """Claim queued inbound shares and dispatch them as one merged session when inbox is idle."""
        with self._share_drain_lock:
            with self._lock:
                if self._closed:
                    return {"dispatched": False, "reason": "runtime_closed", "batch_ids": []}
            if self.is_mission_busy(mission_id):
                return {"dispatched": False, "reason": "mission_busy", "batch_ids": []}
            mission = self.missions.get_mission(mission_id)
            if mission is not None and mission.status in {
                RunState.AWAITING_APPROVAL,
                RunState.WAITING_EVENT,
                RunState.CANCELLED,
            }:
                return {
                    "dispatched": False,
                    "reason": f"mission_{mission.status.value.lower()}",
                    "batch_ids": [],
                }
            pause_reason = self.missions.pause_block_reason(mission_id)
            if pause_reason:
                return {"dispatched": False, "reason": pause_reason, "batch_ids": []}
            batch = self.shares.claim_queued(mission_id, limit=12)
            if not batch:
                return {"dispatched": False, "reason": "queue_empty", "batch_ids": []}
            batch_ids = tuple(item.share_id for item in batch)
            if len(batch) == 1:
                only = batch[0]
                fname = Path(only.rel_path).name or only.share_id
                prompt = (
                    f"我刚从手机（{only.source_app}）分享了一份内容，已存入只读素材 `{fname}`。"
                    "请帮我快速提炼核心重点、行动建议或待确认事项（标注出处）。"
                )
            else:
                listing = "\n".join(
                    f"- [{it.source_app}] `{Path(it.rel_path).name}`（{it.title or it.topic or it.share_id}）"
                    for it in batch
                )
                prompt = (
                    f"我连续从手机分享了 {len(batch)} 份新素材，已全部存入只读 `sources/` 目录：\n"
                    f"{listing}\n"
                    "请按主题合并梳理核心重点、行动清单或待确认事项（每条标注对应出处）。"
                )
            try:
                self.run_chat(
                    mission_id,
                    message=prompt,
                    wait=False,
                    actor=actor,
                    share_batch_ids=batch_ids,
                )
                return {
                    "dispatched": True,
                    "reason": "dispatched",
                    "batch_ids": list(batch_ids),
                }
            except (DotsRuntimeError, RuntimeError):
                self.shares.mark_status(batch_ids, "queued")
                return {
                    "dispatched": False,
                    "reason": "queued_while_busy",
                    "batch_ids": list(batch_ids),
                }

    def handle_mobile_share(
        self,
        *,
        title: str = "",
        text: str = "",
        url: str = "",
        filename: str = "",
        content_base64: str = "",
        source_app: str = "Android",
        auto_chat: bool = True,
        mission_id: str = "",
        actor: str = "mobile",
        client_share_id: str = "",
    ) -> dict[str, Any]:
        """Receive Android Share Sheet payload -> store durably in ShareInbox + sources/ + radar (+ queued batch)."""
        import base64 as _b64

        decoded_body = ""
        if content_base64.strip():
            try:
                raw_bytes = _b64.b64decode(content_base64.strip(), validate=True)
                decoded_body = raw_bytes[:524_288].decode("utf-8", errors="replace")
            except (ValueError, UnicodeDecodeError) as error:
                raise DotsRuntimeError(f"分享文件内容解码失败：{error}") from error

        parts = []
        clean_title = self.connectors.scrub_text(title.strip())[:120]
        clean_url = self.connectors.scrub_text(url.strip())[:500]
        clean_text = self.connectors.scrub_text(text.strip())
        if clean_title:
            parts.append(f"# {clean_title}\n")
        clean_app = self.connectors.scrub_text(source_app.strip() or "Android")[:60]
        parts.append(f"- 来源设备/应用：{clean_app}")
        if clean_url:
            parts.append(f"- 来源链接：{clean_url}")
        parts.append("")
        if clean_text:
            parts.append(clean_text)
        if decoded_body:
            parts.append("\n" + decoded_body)
        doc_content = "\n".join(parts).strip()
        if not doc_content:
            raise DotsRuntimeError("分享内容不能为空")

        target_mid = mission_id.strip()
        if not target_mid:
            inbox_missions = [
                m for m in self.list_missions(limit=30) if m.get("title") == "📱 手机分享收件箱"
            ]
            if inbox_missions:
                target_mid = str(inbox_missions[0]["mission_id"])
            else:
                created = self.create_mission(
                    title="📱 手机分享收件箱",
                    objective="接收并整理从手机各 App 分享过来的网页、文本与文件，提炼重点与待办事项。",
                    actor=actor,
                )
                target_mid = created.mission_id

        content_hash = sha256_text(doc_content)
        dup = self.shares.find_duplicate(
            content_hash,
            client_share_id=client_share_id,
            mission_id=target_mid,
        )
        if dup is not None:
            if auto_chat and dup.processing_status == "saved":
                upgraded = self.shares.upgrade_saved_to_queued(dup.share_id) or dup
                drain_res = self._drain_share_inbox_queue(upgraded.mission_id, actor=actor)
                dispatched = bool(drain_res.get("dispatched"))
                live_dup = self.shares.get_shares_by_ids([upgraded.share_id])[0]
                return {
                    "saved": True,
                    "deduplicated": True,
                    "share_id": live_dup.share_id,
                    "mission_id": live_dup.mission_id,
                    "mission_url": f"/wings?mission={live_dup.mission_id}",
                    "saved_file": {"path": live_dup.rel_path},
                    "processing_status": live_dup.processing_status,
                    "dispatched": dispatched,
                    "message": "已在收件箱找到相同内容，已加入整理" if dispatched else "已收下，稍后一起整理",
                    "share": live_dup.to_dict(),
                }
            return {
                "saved": True,
                "deduplicated": True,
                "share_id": dup.share_id,
                "mission_id": dup.mission_id,
                "mission_url": f"/wings?mission={dup.mission_id}",
                "saved_file": {"path": dup.rel_path},
                "processing_status": dup.processing_status,
                "dispatched": False,
                "message": "已收下过相同内容，无需重复发送",
                "share": dup.to_dict(),
            }

        app_slug = (
            "".join(ch for ch in (source_app or "android").lower() if ch.isalnum() or ch in "-_")[:14]
            or "android"
        )
        raw_name = filename.strip() or f"share-{app_slug}-{new_id('f')[-6:]}.md"
        if not Path(raw_name).suffix:
            raw_name += ".md"
        orig_safe_name = sanitize_source_filename(raw_name)
        canonical_text = redact_text(doc_content)
        blob_sha = self.blob_store.put_text(canonical_text, redact_secrets=False).sha256
        target_name = orig_safe_name
        ws_root = self._mission_workspace_dir(target_mid)
        existing_source = ws_root / "sources" / orig_safe_name
        if existing_source.is_file() and not existing_source.is_symlink():
            try:
                existing_canonical = redact_text(read_utf8_exact(existing_source))
                if sha256_text(existing_canonical) != blob_sha:
                    stem = Path(orig_safe_name).stem[:96]
                    suffix = Path(orig_safe_name).suffix or ".md"
                    target_name = sanitize_source_filename(f"{stem}__{blob_sha[:8]}{suffix}")
            except Exception:  # noqa: BLE001
                pass
        ingested_report = self.ingest_sources(
            target_mid,
            [{"name": target_name, "content": doc_content}],
            actor=actor,
        )
        ingested_list = ingested_report.get("sources") or []
        saved_file = ingested_list[0] if ingested_list else {"path": f"sources/{target_name}"}
        saved_rel = str(saved_file.get("path") or f"sources/{target_name}")
        saved_name = Path(saved_rel).name

        share_item, created = self.shares.record_share(
            source_app=clean_app,
            title=clean_title or (clean_text.splitlines()[0][:60] if clean_text else orig_safe_name),
            url=clean_url,
            text_preview=(clean_text or decoded_body or clean_url)[:600],
            content_hash=content_hash,
            client_share_id=client_share_id,
            rel_path=saved_rel,
            mission_id=target_mid,
            processing_status="queued" if auto_chat else "saved",
            original_filename=orig_safe_name,
            blob_sha256=blob_sha,
        )
        if not created:
            return {
                "saved": True,
                "deduplicated": True,
                "share_id": share_item.share_id,
                "mission_id": share_item.mission_id,
                "mission_url": f"/wings?mission={share_item.mission_id}",
                "saved_file": {"path": share_item.rel_path},
                "processing_status": share_item.processing_status,
                "dispatched": False,
                "message": "已收下过相同内容，无需重复发送",
                "share": share_item.to_dict(),
            }

        headline = clean_title or (clean_text.splitlines()[0][:60] if clean_text else saved_name)
        radar_item = self.radar.ingest_item(
            title=f"[手机分享] {headline}"[:120],
            summary=clean_text[:160] or clean_url[:160] or f"来自 {source_app}",
            status="running" if auto_chat else "completed",
            outcome=f"已存入只读素材 sources/{saved_name}",
            deliverables=[saved_name],
            source_kind="local_agent",
            source_label=f"📱 {source_app[:24]}",
            ref_id=share_item.share_id,
            day_iso=local_day_iso(0),
        )

        dispatched = False
        message = "已收下只读素材"
        if auto_chat:
            drain_res = self._drain_share_inbox_queue(target_mid, actor=actor)
            dispatched = bool(drain_res.get("dispatched"))
            message = "已收下并开始整理" if dispatched else "已收下，稍后一起整理"

        live_share = (
            self.shares.find_duplicate(
                content_hash,
                client_share_id=client_share_id,
                mission_id=target_mid,
            )
            or share_item
        )
        return {
            "saved": True,
            "deduplicated": False,
            "share_id": live_share.share_id,
            "mission_id": target_mid,
            "mission_url": f"/wings?mission={target_mid}",
            "saved_file": saved_file,
            "radar_item": radar_item,
            "processing_status": live_share.processing_status,
            "dispatched": dispatched,
            "message": message,
            "share": live_share.to_dict(),
        }

    def get_mobile_status(self) -> dict[str, Any]:
        """Compact live status projection for Android edge bubble 🫧 without double radar aggregation."""
        captured = self.radar.list_items(include_dismissed=False, limit=250)
        live_missions = self._live_mission_radar_items()
        all_items = [*captured, *live_missions]
        rank = {"running": 0, "attention": 1, "pending_sync": 2, "completed": 3}
        all_items.sort(
            key=lambda it: (
                rank.get(str(it.get("status") or ""), 9),
                -datetime.fromisoformat(
                    str(it.get("observed_at") or utc_now()).replace("Z", "+00:00")
                ).timestamp(),
            )
        )
        pending_approvals = len(
            self.list_approvals(status=OutboxStatus.AWAITING_APPROVAL.value, limit=30)
        )
        pending_actions = self.mobile.list_actions(status="AWAITING_APPROVAL", limit=20)
        approved_actions = self.mobile.list_actions(status="APPROVED", limit=20)
        reconcile_actions = self.mobile.list_actions(status="RECONCILE_REQUIRED", limit=20)
        queued_shares_count = self.shares.count_by_status("queued")
        pending_commitments_count = len(self.proactive.list_commitments(status="pending", limit=200))
        running_n = sum(1 for it in all_items if it.get("status") == "running")
        radar_attn = sum(1 for it in all_items if it.get("status") == "attention")
        pending_sync_n = sum(1 for it in all_items if it.get("status") == "pending_sync")
        total_n = len(all_items)
        attn_n = (
            radar_attn
            + pending_sync_n
            + pending_approvals
            + len(pending_actions)
            + len(reconcile_actions)
            + pending_commitments_count
        )
        if running_n > 0:
            headline = f"正在推进 {running_n} 项任务"
        elif attn_n > 0:
            headline = f"有 {attn_n} 项动态与待办等你留意"
        else:
            headline = f"共记录 {total_n} 项成果"
        return {
            "running_count": running_n,
            "attention_count": attn_n,
            "total_count": total_n,
            "pending_approvals": pending_approvals,
            "pending_actions_count": len(pending_actions),
            "approved_actions_count": len(approved_actions),
            "reconcile_actions_count": len(reconcile_actions),
            "queued_shares_count": queued_shares_count,
            "pending_commitments_count": pending_commitments_count,
            "headline": headline,
            "top_items": all_items[:8],
            "yesterday_day": local_day_iso(-1),
            "today_day": local_day_iso(0),
        }
