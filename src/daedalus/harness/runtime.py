"""Dots personal agent runtime facade: mission orchestration, SSE bus, and signed approvals.

Keeps HTTP routing (`service/dots_routes.py`) strictly thin by concentrating all
mission lifecycle orchestration, non-Git workspace allocation, tool registration,
per-mission replayable SSE streaming, owner-signed outbox approvals, thermodynamic
memory operations, and async channel notifications inside `src/daedalus/harness/`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from daedalus.application.backup import RESTORE_JOURNAL_NAME
from daedalus.application.identity import (
    ApprovalOutcome,
    OwnerNotRegistered,
    OwnerRegistry,
    OwnerRevoked,
)
from daedalus.application.worker import CodingWorker
from daedalus.domain.fsm import RUN_TERMINAL, RunState
from daedalus.domain.ids import new_id, utc_now
from daedalus.domain.spec import BoundarySpec, MetaSpec, NetworkPolicy, RiskLevel
from daedalus.errors import BoundaryViolation, DaedalusError, ModelResponseIncomplete
from daedalus.harness import share_service as _share_service
from daedalus.harness import workspace_io as _ws_io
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
from daedalus.harness.event_bus import (
    MissionEventBus,
)
from daedalus.harness.event_bus import (
    StreamEvent as StreamEvent,
)
from daedalus.harness.event_bus import (
    _WorkspaceWriterLock as _WorkspaceWriterLock,
)
from daedalus.harness.evidence import sha256_text
from daedalus.harness.handoff import (
    MissionAutoResumeBlockedError,
    MissionManager,
    MissionRecord,
    SessionRecord,
)
from daedalus.harness.loop import AgentLoop, LoopConfig, LoopResult, build_effort_loop_config
from daedalus.harness.mcp_hub import LayeredConnectorEnv, McpConnectorHub
from daedalus.harness.memory import PersonalMemoryStore, register_memory_tools
from daedalus.harness.memory_auto import run_auto_memory_maintenance
from daedalus.harness.memory_nebula import (
    DEMO_MEMORY_SCOPE,
    build_memory_nebula,
    clear_demo_nebula,
    seed_demo_nebula,
)
from daedalus.harness.mobile_bridge import MobileBridge, MobileNotFoundError
from daedalus.harness.outbox import OutboxError, OutboxRecord, ToolOutbox
from daedalus.harness.policy import ActionPolicyEngine
from daedalus.harness.proactive_actions import ProactiveActionEngine
from daedalus.harness.proactive_sources import harvest_proactive_evidence
from daedalus.harness.radar import ActivityRadar
from daedalus.harness.recipes import (
    RecipeCatalog,
    bind_recipe_to_trigger,
    execute_stale_citation_sync,
    run_workflow_recipe,
)
from daedalus.harness.share_inbox import ShareInboxStore
from daedalus.harness.tools.blobs import register_blob_read_tool
from daedalus.harness.tools.browser import BrowserBackend, register_browser_tools
from daedalus.harness.tools.coding_repo import register_coding_repo_tool
from daedalus.harness.tools.filesystem import SnapshotLedger, register_filesystem_tools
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
from daedalus.harness.workspace import LocalDirWorkspace, workspace_edit_lock
from daedalus.harness.workspace_io import (
    DotsApprovalNotFound as DotsApprovalNotFound,
)
from daedalus.harness.workspace_io import (
    DotsFileNotFound as DotsFileNotFound,
)
from daedalus.harness.workspace_io import (
    DotsMissionNotFound as DotsMissionNotFound,
)
from daedalus.harness.workspace_io import (
    DotsRuntimeError as DotsRuntimeError,
)
from daedalus.infrastructure import vector_index as _vector_index_mod
from daedalus.infrastructure.blob_store import BlobRef, ContentAddressedBlobStore
from daedalus.infrastructure.fs_atomic import atomic_json
from daedalus.infrastructure.redact import redact, redact_text
from daedalus.infrastructure.sandbox.probe import DriverRegistry
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.infrastructure.vector_index import FastEmbedEncoder, SQLiteVectorIndex
from daedalus.model.base import ModelClient
from daedalus.security.connectors import ConnectorVault
from daedalus.security.outbound import assert_outbound_clean

_ORIG_FAST_EMBED_ENCODER = FastEmbedEncoder
_ORIG_SQLITE_VECTOR_INDEX = SQLiteVectorIndex

_SHA256_HEX_RE = re.compile(r"\b[0-9a-f]{64}\b")

ModelFactory = Callable[[], ModelClient]
ToolPluginRegistrar = Callable[[ToolRegistry, MissionRecord], None]
CodingWorkerFactory = Callable[[Path, str], CodingWorker]

_RISK_MAP: dict[str, RiskLevel] = {
    ActionRiskLevel.READ_ONLY.value: RiskLevel.LOW,
    ActionRiskLevel.REVERSIBLE_LOCAL.value: RiskLevel.NORMAL,
    ActionRiskLevel.EXTERNAL_MUTATING.value: RiskLevel.HIGH,
    ActionRiskLevel.PRIVILEGED_IRREVERSIBLE.value: RiskLevel.CRITICAL,
}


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


_PREF_FILE_CMD_RE = re.compile(
    r"(?:drafts/|sources/|\.[a-z0-9]{1,6}\b|更新为|落盘到|改成新文件|重新生成一份|请按这个风格把|请帮我把)",
    re.IGNORECASE,
)
_PREF_PRAISE_RE = re.compile(r"^(?:这份|这篇|上面|当前).{0,8}(?:很好|不错|可以|行)$")
_PREF_CUE_RE = re.compile(r"(?:以后|每次|默认|都希望|习惯|风格|格式|开头|不要|务必|统一|优先|尽量|简洁|结论先行|表格)")


def _sanitize_preference_rule(raw_text: str) -> str:
    """Strip one-off file-edit commands from a chat prompt before storing as a standing preference."""
    raw = " ".join(str(raw_text or "").split()).strip()
    if not raw:
        return ""
    sentences = [s.strip() for s in re.split(r"[。！？；;\n]+", raw) if s.strip()]
    kept: list[str] = []
    for sent in sentences:
        clauses = [c.strip() for c in re.split(r"[，,]+", sent) if c.strip()]
        clean_clauses = [c for c in clauses if not _PREF_FILE_CMD_RE.search(c) and not _PREF_PRAISE_RE.match(c)]
        joined = "，".join(clean_clauses).strip()
        if joined and (_PREF_CUE_RE.search(joined) or len(sentences) == 1):
            kept.append(joined)
    result = "；".join(kept).strip() if kept else _PREF_FILE_CMD_RE.sub("", raw).strip()
    return (result or raw)[:240]


def _session_error_hint(error: Exception) -> str:
    """Turn a runtime or model exception into an actionable, user-facing hint."""
    from daedalus.model.tls import connection_hint

    if isinstance(error, ModelResponseIncomplete):
        return "本轮输出（含推理链）触及单轮 Token 上限，已自动扩容重试仍被截断；建议要求分章节输出，或在模型设置切换常规对话模型后重试。"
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


def _tool_matches_fallback(tool_name: str, allowed: set[str]) -> bool:
    if tool_name in allowed:
        return True
    if tool_name.startswith("mcp."):
        for pat in allowed:
            if pat == "mcp.*":
                return True
            if pat.endswith(".*") and pat.startswith("mcp.") and tool_name.startswith(pat[:-1]):
                return True
    return False


def resolve_capability_tools(
    capabilities: list[str] | tuple[str, ...] | None,
    *,
    fallback: tuple[str, ...],
    extra_mcp_tools: tuple[str, ...] = (),
) -> tuple[str, ...]:
    """Map high-level UI capability toggles to concrete harness tool names."""
    if capabilities is None:
        return fallback
    selected: list[str] = []
    for raw in capabilities:
        key = str(raw).strip().lower()
        if key == "mcp":
            for mcp_tool in extra_mcp_tools:
                if mcp_tool not in selected:
                    selected.append(mcp_tool)
            continue
        for tool_name in _CAPABILITY_TOOL_MAP.get(key, ()):
            if tool_name not in selected:
                selected.append(tool_name)
    # Keep only tools permitted by mission constraints when a mission specifies an allowlist.
    if fallback:
        allowed = set(fallback)
        selected = [t for t in selected if _tool_matches_fallback(t, allowed)]
    return tuple(selected)


def approval_sign_subject(outbox_id: str, args_digest: str) -> str:
    """Canonical subject signed by `OwnerRegistry` for an outbox approval."""
    return f"outbox:{outbox_id}:{args_digest}"


def rejection_sign_subject(outbox_id: str, args_digest: str) -> str:
    """A rejection signature must never authorize execution of the same intent."""
    return f"outbox_reject:{outbox_id}:{args_digest}"


def mobile_action_sign_subject(action_id: str) -> str:
    """Canonical subject signed by `OwnerRegistry` for a mobile companion action approval."""
    return f"mobile_action:{action_id}"


def _build_default_channels() -> ChannelDispatcher:
    macos_enabled = os.environ.get("DAEDALUS_DOTS_MACOS_NOTIFY", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    webhook_url = os.environ.get("DAEDALUS_DOTS_WEBHOOK_URL", "").strip()
    webhook_secret_env = os.environ.get("DAEDALUS_DOTS_WEBHOOK_SECRET_ENV", "").strip()
    webhook_domains = tuple(d.strip() for d in os.environ.get("DAEDALUS_DOTS_WEBHOOK_DOMAINS", "").split(",") if d.strip())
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


def _clean_str_tuple(raw: Any) -> tuple[str, ...]:
    if not isinstance(raw, (list, tuple)):
        return ()
    out: list[str] = []
    for item in raw:
        text = str(item or "").strip()
        if text and text not in out:
            out.append(text)
    return tuple(out)


@dataclass(frozen=True, slots=True)
class SessionExecutionProfile:
    """Single source of truth for session permissions, LoopConfig overrides, and scheduled delivery contracts (`P1.3`)."""

    enabled_capabilities: tuple[str, ...] | None = None
    thinking_effort: str = "medium"
    role_preset: str = "general"
    record_memory: bool | None = None
    auto_recall_memory: bool | None = None
    is_scheduled: bool = False
    custom_max_turns: int | None = None
    custom_max_tokens: int | None = None
    custom_max_wall_sec: float | None = None
    share_batch_ids: tuple[str, ...] = ()
    resumed_paused_share_ids: tuple[str, ...] = ()
    trigger_run_id: str = ""
    trigger_expected_output: str = ""
    trigger_notify_mode: str = ""
    trigger_name: str = ""
    trigger_template_id: str = ""
    trigger_checked_sources: tuple[str, ...] = ()
    trigger_missing_sources: tuple[str, ...] = ()
    trigger_failed_sources: tuple[str, ...] = ()
    trigger_truncated_sources: tuple[str, ...] = ()
    trigger_detected_anomalies: tuple[str, ...] = ()

    def build_loop_config(self, base_config: LoopConfig | None = None) -> LoopConfig:
        cfg = base_config or build_effort_loop_config(
            thinking_effort=self.thinking_effort,
            role_preset=self.role_preset,
        )
        auto_recall = cfg.auto_recall_memory if self.auto_recall_memory is None else bool(self.auto_recall_memory)
        auto_record = cfg.auto_record_episodic
        if self.enabled_capabilities is not None and "memory" not in self.enabled_capabilities:
            auto_recall = False
            auto_record = False
        if self.record_memory is not None:
            auto_record = bool(self.record_memory)
        updates: dict[str, Any] = {}
        if auto_recall != cfg.auto_recall_memory:
            updates["auto_recall_memory"] = auto_recall
        if auto_record != cfg.auto_record_episodic:
            updates["auto_record_episodic"] = auto_record
        if base_config is None:
            if self.custom_max_turns is not None and self.custom_max_turns > 0:
                updates["max_turns"] = int(self.custom_max_turns)
            if self.custom_max_tokens is not None and self.custom_max_tokens > 0:
                updates["max_tokens"] = int(self.custom_max_tokens)
            if self.custom_max_wall_sec is not None and self.custom_max_wall_sec > 0:
                updates["max_wall_sec"] = float(self.custom_max_wall_sec)
        return replace(cfg, **updates) if updates else cfg

    def to_snapshot(self, eff_config: LoopConfig) -> dict[str, Any]:
        snap: dict[str, Any] = {
            "enabled_capabilities": list(self.enabled_capabilities) if self.enabled_capabilities is not None else None,
            "thinking_effort": eff_config.thinking_effort,
            "role_preset": eff_config.role_preset,
            "record_memory": eff_config.auto_record_episodic,
            "auto_recall_memory": eff_config.auto_recall_memory,
            "is_scheduled": self.is_scheduled,
            "share_batch_ids": list(self.share_batch_ids),
            "resumed_paused_share_ids": list(self.resumed_paused_share_ids),
        }
        loop_overrides: dict[str, Any] = {}
        if self.custom_max_turns is not None:
            loop_overrides["max_turns"] = int(self.custom_max_turns)
        if self.custom_max_tokens is not None:
            loop_overrides["max_tokens"] = int(self.custom_max_tokens)
        if self.custom_max_wall_sec is not None:
            loop_overrides["max_wall_sec"] = float(self.custom_max_wall_sec)
        if loop_overrides:
            snap["loop_overrides"] = loop_overrides
        if self.is_scheduled or self.trigger_run_id or self.trigger_expected_output or self.trigger_template_id:
            snap["trigger_contract"] = {
                "trigger_run_id": self.trigger_run_id,
                "trigger_expected_output": self.trigger_expected_output,
                "trigger_notify_mode": self.trigger_notify_mode,
                "trigger_name": self.trigger_name,
                "trigger_template_id": self.trigger_template_id,
                "trigger_checked_sources": list(self.trigger_checked_sources),
                "trigger_missing_sources": list(self.trigger_missing_sources),
                "trigger_failed_sources": list(self.trigger_failed_sources),
                "trigger_truncated_sources": list(self.trigger_truncated_sources),
                "trigger_detected_anomalies": list(self.trigger_detected_anomalies),
            }
        return snap

    @classmethod
    def from_snapshot(cls, snap: dict[str, Any] | None) -> SessionExecutionProfile:
        if not isinstance(snap, dict):
            return cls()
        raw_caps = snap.get("enabled_capabilities")
        caps = tuple(str(c).strip().lower() for c in raw_caps if str(c).strip()) if isinstance(raw_caps, list) else None
        tc = snap.get("trigger_contract") if isinstance(snap.get("trigger_contract"), dict) else {}
        lo = snap.get("loop_overrides") if isinstance(snap.get("loop_overrides"), dict) else {}
        return cls(
            enabled_capabilities=caps,
            thinking_effort=str(snap.get("thinking_effort") or "medium"),
            role_preset=str(snap.get("role_preset") or "general"),
            record_memory=bool(snap["record_memory"]) if "record_memory" in snap and snap["record_memory"] is not None else None,
            auto_recall_memory=(
                bool(snap["auto_recall_memory"])
                if "auto_recall_memory" in snap and snap["auto_recall_memory"] is not None
                else None
            ),
            is_scheduled=bool(snap.get("is_scheduled", False)),
            custom_max_turns=int(lo["max_turns"]) if lo.get("max_turns") else None,
            custom_max_tokens=int(lo["max_tokens"]) if lo.get("max_tokens") else None,
            custom_max_wall_sec=float(lo["max_wall_sec"]) if lo.get("max_wall_sec") else None,
            share_batch_ids=_clean_str_tuple(snap.get("share_batch_ids")),
            resumed_paused_share_ids=_clean_str_tuple(snap.get("resumed_paused_share_ids")),
            trigger_run_id=str(tc.get("trigger_run_id") or ""),
            trigger_expected_output=str(tc.get("trigger_expected_output") or ""),
            trigger_notify_mode=str(tc.get("trigger_notify_mode") or ""),
            trigger_name=str(tc.get("trigger_name") or ""),
            trigger_template_id=str(tc.get("trigger_template_id") or ""),
            trigger_checked_sources=_clean_str_tuple(tc.get("trigger_checked_sources")),
            trigger_missing_sources=_clean_str_tuple(tc.get("trigger_missing_sources")),
            trigger_failed_sources=_clean_str_tuple(tc.get("trigger_failed_sources")),
            trigger_truncated_sources=_clean_str_tuple(tc.get("trigger_truncated_sources")),
            trigger_detected_anomalies=_clean_str_tuple(tc.get("trigger_detected_anomalies")),
        )

    def to_run_chat_kwargs(self, *, include_share_batch: bool = False) -> dict[str, Any]:
        has_custom_loop = (
            self.auto_recall_memory is False
            or self.custom_max_turns is not None
            or self.custom_max_tokens is not None
            or self.custom_max_wall_sec is not None
        )
        kwargs: dict[str, Any] = {
            "config": self.build_loop_config() if has_custom_loop else None,
            "thinking_effort": self.thinking_effort,
            "role_preset": self.role_preset,
            "enabled_capabilities": list(self.enabled_capabilities) if self.enabled_capabilities is not None else None,
            "record_memory": self.record_memory,
            "is_scheduled": self.is_scheduled,
            "trigger_run_id": self.trigger_run_id,
            "trigger_expected_output": self.trigger_expected_output,
            "trigger_notify_mode": self.trigger_notify_mode,
            "trigger_name": self.trigger_name,
            "trigger_template_id": self.trigger_template_id,
            "trigger_checked_sources": self.trigger_checked_sources,
            "trigger_missing_sources": self.trigger_missing_sources,
            "trigger_failed_sources": self.trigger_failed_sources,
            "trigger_truncated_sources": self.trigger_truncated_sources,
            "trigger_detected_anomalies": self.trigger_detected_anomalies,
        }
        if include_share_batch:
            merged = list(dict.fromkeys((*self.share_batch_ids, *self.resumed_paused_share_ids)))
            kwargs["share_batch_ids"] = tuple(merged)
        return kwargs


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
        enable_vector_memory: bool | None = None,
        vector_index: SQLiteVectorIndex | None = None,
        memory_encoder: Any = None,
        writer_lock: _WorkspaceWriterLock | None = None,
    ) -> None:
        self.store = store
        self.workspace_root = Path(workspace_root).resolve()
        self.identity = identity
        self.instance_id = writer_lock.instance_id if writer_lock is not None else new_id("rt")
        lock_path = self.workspace_root / ".runtime_writer.lock"
        if writer_lock is not None and (writer_lock.lock_path != lock_path or not writer_lock.owns_lock()):
            raise DotsRuntimeError("invalid workspace writer lock")
        self._borrowed_writer = writer_lock is not None
        self._writer_lock = writer_lock or _WorkspaceWriterLock(lock_path, instance_id=self.instance_id)
        self.has_workspace_writer_lock = self._writer_lock.try_acquire()
        # A caller-supplied store is already open. Swapping underneath it is unsafe.
        if (self.workspace_root / RESTORE_JOURNAL_NAME).exists():
            if not self._borrowed_writer:
                self._writer_lock.release()
            raise DotsRuntimeError("interrupted restore: recover the workspace before opening EventStore")
        self._standby_db = None if self.has_workspace_writer_lock else store.path.stat()
        self._model_factory = model_factory
        self._coding_worker_factory = coding_worker_factory
        self.blob_store = ContentAddressedBlobStore(
            self.workspace_root / "blobs",
            on_put=self._register_blob_ref,
        )
        self.outbox = ToolOutbox(store, self.blob_store)
        self._reconciled_on_ownership = False
        from daedalus.harness.standing_grants import StandingGrantEvaluator, StandingGrantStore
        from daedalus.infrastructure.store.schema import ensure_v10_schema_complete

        ensure_v10_schema_complete(store.connection)
        self._standing_grant_secret = self._load_or_create_standing_grant_secret()
        self.standing_grants = StandingGrantStore(store, signing_secret=lambda: self._standing_grant_secret)
        self.standing_grant_evaluator = StandingGrantEvaluator(self.standing_grants)
        self._reload_custom_redaction_rules()
        self.missions = MissionManager(store, self.blob_store, outbox=self.outbox)
        if vector_index is not None or memory_encoder is not None:
            vec_enabled = True
        elif enable_vector_memory is not None:
            vec_enabled = bool(enable_vector_memory)
        else:
            vec_enabled = os.environ.get("DAEDALUS_DOTS_VECTOR_MEMORY", "1").strip().lower() not in {"0", "false", "no"}
        resolved_vec_index = vector_index
        if vec_enabled and resolved_vec_index is None:
            vec_cls = (
                SQLiteVectorIndex
                if SQLiteVectorIndex is not _ORIG_SQLITE_VECTOR_INDEX
                else _vector_index_mod.SQLiteVectorIndex
            )
            resolved_vec_index = vec_cls(
                self.workspace_root / "retrieval" / "memory_vectors.sqlite",
                content_guard=lambda text, where: assert_outbound_clean(text, where=where),
            )

        def _default_encoder_factory() -> Any:
            enc_cls = (
                FastEmbedEncoder
                if FastEmbedEncoder is not _ORIG_FAST_EMBED_ENCODER
                else _vector_index_mod.FastEmbedEncoder
            )
            return enc_cls(self.workspace_root / "retrieval" / "models", download=False)

        encoder_factory = _default_encoder_factory if (vec_enabled and memory_encoder is None) else None
        self.memory = PersonalMemoryStore(
            store,
            vector_index=resolved_vec_index,
            encoder=memory_encoder,
            encoder_factory=encoder_factory,
        )
        self._snapshot_ledgers: list[SnapshotLedger] = []
        self._blob_gc_lock = threading.RLock()
        self._last_blob_gc_mono: float = 0.0
        self._blob_gc_interval_sec: float = 6 * 3600.0
        self.channels = channels or _build_default_channels()
        self._connector_env = LayeredConnectorEnv()
        self.connectors = connectors or ConnectorVault(
            environ=self._connector_env,
            dns_resolver=dns_resolver,
        )
        self.mcp_hub = McpConnectorHub(
            workspace_root=self.workspace_root,
            connectors=self.connectors,
            layered_env=self._connector_env,
            dns_resolver=dns_resolver,
        )
        self.recipes = RecipeCatalog(workspace_root=self.workspace_root)
        self._browser_backend = browser_backend
        self.events = MissionEventBus(store=store, blob_store=self.blob_store)
        self.console_base_url = console_base_url.rstrip("/")
        if allow_loopback_egress is None:
            env_flag = os.environ.get("DAEDALUS_DOTS_ALLOW_LOOPBACK_EGRESS", "").strip().lower()
            self.allow_loopback_egress = env_flag in {"1", "true", "yes"}
        else:
            self.allow_loopback_egress = bool(allow_loopback_egress)
        self._dns_resolver = dns_resolver
        self._pending_calls_dir = self.workspace_root / ".dots_pending"
        self._snapshots_dir = self.workspace_root / ".dots_snapshots"
        self._webhook_secrets_path = self.workspace_root / ".service" / "webhook_secrets.json"
        self._archived_source_versions: set[tuple[str, str, str]] = set()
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
        self.sandbox_lock = threading.RLock()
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
                and (any(t.enabled for t in self.triggers.list_triggers()) or self.proactive.has_active_reminders())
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

    def active_mission_ids(self) -> list[str]:
        """Public sorted snapshot of missions currently executing in this process."""
        return sorted(self._in_process_active_mission_ids())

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
        inprog_rec = self.proactive.reconcile_orphaned_in_progress_actions(active_instance_id=self.instance_id)
        share_rec = self.shares.recover_orphaned_processing()
        for sid in share_rec:
            self.radar.update_item_status_by_ref(
                sid,
                status="pending_sync",
                outcome="重启恢复排队中，稍后继续整理",
            )
        queued_share_mids = self.shares.missions_with_queued_shares()
        for q_mid in queued_share_mids:
            with suppress(Exception):
                self._drain_share_inbox_queue(q_mid, actor="recovery")
        if start_triggers and (any(t.enabled for t in self.triggers.list_triggers()) or self.proactive.has_active_reminders()):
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

    def _claim_workspace_writer(self, *, start_triggers: bool) -> bool:
        with self._lock:
            if self._closed:
                return False
            if self.has_workspace_writer_lock:
                return self._writer_lock.owns_lock()
            if not self._writer_lock.try_acquire():
                return False
            try:
                if self._standby_db is None or (self.workspace_root / RESTORE_JOURNAL_NAME).exists():
                    return False
                try:
                    if not os.path.samestat(self._standby_db, self.store.path.stat()):
                        return False
                except OSError:
                    return False
                self.has_workspace_writer_lock = True
                try:
                    self._reconcile_workspace_on_ownership(start_triggers=start_triggers)
                except Exception:
                    self.has_workspace_writer_lock = False
                    self._standby_db = None
                    raise
                return True
            finally:
                if not self.has_workspace_writer_lock:
                    self._writer_lock.release()

    def _ensure_workspace_writer_ownership(self) -> None:
        if not self._claim_workspace_writer(start_triggers=True):
            raise DotsRuntimeError("workspace is owned by another active Dae-Wings instance or the writer is stale; refusing concurrent write")

    def _can_dispatch_triggers(self) -> bool:
        return self._claim_workspace_writer(start_triggers=False)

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
                with suppress(Exception):
                    self.events.publish(
                        cmt.mission_id,
                        ev_type,
                        payload,
                        actor="commitment_scheduler",
                    )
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
        self._maybe_run_background_maintenance(now_dt)
        return decisions

    def _register_blob_ref(self, ref: BlobRef) -> None:
        """Record every blob write in SQLite `blobs` metadata table safely across nested transactions."""
        now = utc_now()
        sql = """
            INSERT INTO blobs (
                blob_sha256, media_type, raw_bytes, stored_bytes, compressed,
                created_at, last_accessed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(blob_sha256) DO UPDATE SET last_accessed_at = excluded.last_accessed_at
        """
        params = (
            ref.sha256,
            ref.media_type,
            int(ref.raw_bytes),
            int(ref.stored_bytes),
            1 if ref.compressed else 0,
            now,
            now,
        )
        if getattr(self.store.connection, "in_transaction", False):
            self.store.connection.execute(sql, params)
        else:
            with self.store.transaction() as conn:
                conn.execute(sql, params)

    def collect_referenced_blob_digests(self) -> set[str]:
        """Inventory all live Blob SHA-256 references across every persisted & active source."""
        refs: set[str] = set()

        def _add_digest(val: Any) -> None:
            clean = str(val or "").strip().lower()
            if len(clean) == 64 and all(c in "0123456789abcdef" for c in clean):
                refs.add(clean)

        conn = self.store.connection
        present = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}

        # 1. Active & historical session progress blobs (+ any nested digests inside progress JSON)
        if "sessions" in present:
            for row in conn.execute("SELECT progress_blob_sha256 FROM sessions WHERE progress_blob_sha256 != ''").fetchall():
                sha = str(row[0] or "").strip().lower()
                _add_digest(sha)
                if len(sha) == 64:
                    with suppress(FileNotFoundError, ValueError, OSError):
                        for nested in _SHA256_HEX_RE.findall(self.blob_store.get_text(sha).lower()):
                            refs.add(nested)

        # 2. Tool Outbox execution result blobs
        if "tool_outbox" in present:
            for row in conn.execute("SELECT result_blob_sha256 FROM tool_outbox WHERE result_blob_sha256 != ''").fetchall():
                _add_digest(row[0])

        # 3. Mission compacted archive index blobs
        if "mission_archive_index" in present:
            for row in conn.execute("SELECT blob_sha256 FROM mission_archive_index WHERE blob_sha256 != ''").fetchall():
                _add_digest(row[0])

        # 4. Share inbox source blobs
        if "share_items" in present:
            for row in conn.execute("SELECT blob_sha256 FROM share_items WHERE blob_sha256 != ''").fetchall():
                _add_digest(row[0])

        # 5. Event log payloads (long prompts, long answers, tool results, coding receipts, source history, undo snapshots)
        if "events" in present:
            for row in conn.execute("SELECT payload FROM events").fetchall():
                payload_txt = str(row[0] or "").lower()
                if len(payload_txt) >= 64:
                    for match in _SHA256_HEX_RE.findall(payload_txt):
                        refs.add(match)

        # 6. Live in-memory workspace undo snapshots & pending call envelopes
        with self._lock:
            ledgers = list(self._snapshot_ledgers)
        for ledger in ledgers:
            refs.update(ledger.all_blob_digests())
        if self._pending_calls_dir.is_dir():
            for p in self._pending_calls_dir.glob("*.json"):
                with suppress(OSError):
                    for match in _SHA256_HEX_RE.findall(p.read_text(encoding="utf-8", errors="ignore").lower()):
                        refs.add(match)
        if self._snapshots_dir.is_dir():
            for p in self._snapshots_dir.glob("*.json"):
                with suppress(OSError):
                    for match in _SHA256_HEX_RE.findall(p.read_text(encoding="utf-8", errors="ignore").lower()):
                        refs.add(match)

        return refs

    def gc_blobs(
        self,
        *,
        min_age_sec: float = 0.0,
        allow_while_active: bool = False,
    ) -> dict[str, Any]:
        """Safely prune unreferenced orphan blobs while preserving 100% of active references."""
        self._ensure_workspace_writer_ownership()
        with self._blob_gc_lock:
            if (self.workspace_root / ".restore-journal.json").exists():
                return {
                    "ran": False,
                    "reason": "restore_in_progress",
                    "referenced_count": 0,
                    "removed_files": 0,
                    "reclaimed_bytes": 0,
                    "removed_digests": [],
                }
            if not allow_while_active:
                running_in_db = int(
                    self.store.connection.execute(
                        "SELECT COUNT(*) FROM missions WHERE status = 'RUNNING'"
                    ).fetchone()[0]
                )
                if self.active_mission_ids() or running_in_db > 0:
                    return {
                        "ran": False,
                        "reason": "active_missions_running",
                        "referenced_count": 0,
                        "removed_files": 0,
                        "reclaimed_bytes": 0,
                        "removed_digests": [],
                    }
            referenced = self.collect_referenced_blob_digests()
            before = set(self.blob_store.list_digests())
            pruned = self.blob_store.prune_unreferenced(referenced, min_age_sec=min_age_sec)
            after = set(self.blob_store.list_digests())
            removed_digests = sorted(before - after)
            if removed_digests:
                with self.store.transaction() as conn:
                    conn.executemany(
                        "DELETE FROM blobs WHERE blob_sha256 = ?",
                        [(d,) for d in removed_digests],
                    )
            return {
                "ran": True,
                "reason": "ok",
                "referenced_count": len(referenced),
                "removed_files": int(pruned["removed_files"]),
                "reclaimed_bytes": int(pruned["reclaimed_bytes"]),
                "removed_digests": removed_digests,
            }

    def _maybe_run_background_maintenance(self, now_dt: datetime) -> None:
        """Periodic low-frequency maintenance during trigger ticks (temperature sync + Blob GC)."""
        del now_dt
        if not self.has_workspace_writer_lock or self._closed:
            return
        with suppress(Exception):
            self.memory.maybe_run_thermodynamic_maintenance(
                min_interval_sec=1800.0,
                actor="periodic_memory_gc",
            )
        now_mono = time.monotonic()
        if (
            self._last_blob_gc_mono == 0.0
            or (now_mono - self._last_blob_gc_mono) >= self._blob_gc_interval_sec
        ) and not self.active_mission_ids():
            with suppress(Exception):
                res = self.gc_blobs(min_age_sec=300.0, allow_while_active=False)
                if res.get("ran"):
                    self._last_blob_gc_mono = now_mono

    def _ensure_triggers_daemon_started(self) -> None:
        """Auto-start scheduler ONLY when this instance owns the exclusive workspace writer lock."""
        env_triggers = os.environ.get("DAEDALUS_DOTS_TRIGGERS_ENABLED", "").strip().lower()
        if env_triggers in {"0", "false", "no"}:
            return
        if self.has_workspace_writer_lock:
            self.triggers.start()

    def _maybe_start_reminder_daemon(self, reminder_status: str) -> None:
        if reminder_status in {"scheduled", "retryable"}:
            self._ensure_triggers_daemon_started()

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
        self._maybe_start_reminder_daemon(rec.reminder_status)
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
        self._maybe_start_reminder_daemon(rec.reminder_status)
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
        if isinstance(cmt, dict):
            self._maybe_start_reminder_daemon(str(cmt.get("reminder_status") or ""))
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
        self._ensure_workspace_writer_ownership()
        tpl = TASK_PLAN_TEMPLATES.get(str(template_id or "").strip())
        target_mid = str(mission_id or "").strip()
        if not target_mid or target_mid.lower() == "auto":
            plan_title = f"[自动计划] {str(name or (tpl['name'] if tpl else '') or '定时任务').strip()}"
            plan_obj = str(
                task_goal or (tpl["task_goal"] if tpl else "") or f"按计划自动执行定时任务（{schedule_or_pattern or 'scheduled'}）"
            ).strip()
            existing = (
                next(
                    (
                        m
                        for m in self.list_missions(limit=100)
                        if str(m.get("title") or "") == plan_title and str(m.get("status") or "") != RunState.CANCELLED.value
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
        self._ensure_workspace_writer_ownership()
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
        self.mcp_hub.close()
        self.triggers.stop()
        self._pool.shutdown(wait=True)
        # Second idempotent sweep guarantees zero MCP connections survive background worker drain (A-03).
        self.mcp_hub.close()
        self.radar.close()
        self.mobile.close()
        self.has_workspace_writer_lock = False
        if not self._borrowed_writer:
            self._writer_lock.release()

    # ----------------------------------------------------- pending approval call persistence
    def _pending_call_path(self, outbox_id: str) -> Path:
        safe_id = "".join(ch for ch in outbox_id if ch.isalnum() or ch in "_-")
        return self._pending_calls_dir / f"{safe_id}.json"

    def _mission_snapshots_path(self, mission_id: str) -> Path:
        safe_id = "".join(ch for ch in mission_id if ch.isalnum() or ch in "_-")
        return self._snapshots_dir / f"{safe_id}.json"

    def _sandbox_summary_for_mission(self, mission: MissionRecord, shell_boundary: BoundarySpec) -> str:
        allowed = set(mission.constraints.allowed_tools)
        if not ({"safe_shell", "coding_repo"} & allowed):
            return ""
        try:
            choice = DriverRegistry.default().select(shell_boundary, requested=shell_boundary.isolation)
            driver_name = choice.report.driver
            if driver_name == "container":
                image = getattr(choice.driver, "image", "") or os.environ.get("DAEDALUS_SANDBOX_IMAGE", "python:3.12-slim")
                return (
                    f"driver=container image={image} "
                    "(isolated Linux container; host .venv unavailable; prefer stdlib unittest unless image provides pytest)"
                )
            return f"driver={driver_name}"
        except Exception:  # noqa: BLE001
            return ""

    # ----------------------------------------------------- webhook secret store (operator-local, 0o600)
    def _load_webhook_secrets(self) -> dict[str, str]:
        path = self._webhook_secrets_path
        if not path.is_file() or path.is_symlink() or path.parent.is_symlink():
            return {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8") or "{}")
            return {str(k): str(v) for k, v in raw.items() if str(k).strip() and str(v).strip()} if isinstance(raw, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_webhook_secrets(self, mapping: dict[str, str]) -> None:
        path = self._webhook_secrets_path
        if path.parent.is_symlink() or path.is_symlink():
            raise DotsRuntimeError("webhook secrets path cannot be a symlink")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic_json(path, mapping)
        if os.name == "posix":
            with suppress(OSError):
                os.chmod(path, 0o600)

    def set_webhook_secret(self, trigger_id: str, secret: str = "") -> str:
        self._ensure_workspace_writer_ownership()
        tok = secret.strip() or f"whsec_{secrets.token_urlsafe(24)}"
        with self._lock:
            mapping = self._load_webhook_secrets()
            mapping[str(trigger_id)] = tok
            self._save_webhook_secrets(mapping)
        return tok

    def has_webhook_secret(self, trigger_id: str) -> bool:
        with self._lock:
            return str(trigger_id) in self._load_webhook_secrets()

    def verify_webhook_request(
        self,
        trigger_id: str,
        *,
        raw_body: bytes,
        secret_header: str = "",
        signature_header: str = "",
    ) -> bool:
        with self._lock:
            expected = self._load_webhook_secrets().get(str(trigger_id), "")
        if not expected:
            return True
        if secret_header and hmac.compare_digest(secret_header.strip(), expected):
            return True
        sig_clean = signature_header.strip()
        if sig_clean:
            if sig_clean.lower().startswith("sha256="):
                sig_clean = sig_clean[7:].strip()
            expected_sig = hmac.new(expected.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
            if hmac.compare_digest(sig_clean.lower(), expected_sig.lower()):
                return True
        return False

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

    def _load_or_create_standing_grant_secret(self) -> str:
        """Persist a 256-bit local signing key under `.service/standing_grant.key` (0o600)."""
        import secrets as _secrets

        key_path = self.workspace_root / ".service" / "standing_grant.key"
        if key_path.parent.is_symlink() or key_path.is_symlink():
            raise DotsRuntimeError("standing_grant.key path must not be a symlink")
        key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if key_path.is_file():
            fd_read = os.open(key_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                with os.fdopen(fd_read, "r", encoding="utf-8") as fh:
                    fd_read = -1
                    existing = fh.read().strip()
            finally:
                if fd_read >= 0:
                    os.close(fd_read)
            if len(existing) >= 32:
                return existing
        generated = _secrets.token_hex(32)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd_write = os.open(key_path, flags, 0o600)
        try:
            with os.fdopen(fd_write, "w", encoding="utf-8") as fh:
                fd_write = -1
                fh.write(generated)
        finally:
            if fd_write >= 0:
                os.close(fd_write)
        with suppress(OSError):
            os.chmod(key_path, 0o600)
        return generated

    def _reload_custom_redaction_rules(self) -> int:
        """Idempotently reload persisted custom redaction rules from SQLite into memory (B2)."""
        from daedalus.infrastructure.redact import register_custom_redaction_rule

        rows = self.store.connection.execute(
            "SELECT rule_id, profile_id, pattern, label FROM custom_redaction_rules WHERE enabled = 1 ORDER BY profile_id, rule_id",
        ).fetchall()
        loaded = 0
        for row in rows:
            rule_id, profile_id, pattern, label = str(row[0]), str(row[1]), str(row[2]), str(row[3])
            try:
                register_custom_redaction_rule(rule_id, pattern, label=label, profile_id=profile_id)
                loaded += 1
            except ValueError as err:
                # Fail-closed: log invalid persisted rule without silently accepting ReDoS patterns.
                self.store.append(
                    aggregate_id="security:redaction_rules",
                    execution_id="startup",
                    event_type="AuditNote",
                    actor="runtime.startup",
                    payload={"kind": "custom_redaction_rule_rejected", "rule_id": rule_id, "profile_id": profile_id, "error": str(err)[:200]},
                )
        return loaded

    def _require_enrolled_owner(self, actor: str, *, action: str) -> None:
        if not self.identity.enforced:
            return
        owner_id = str(actor or "").strip()
        owner = self.identity.get(owner_id) if owner_id else None
        if owner is None:
            raise OwnerNotRegistered(f"action {action!r} requires a registered owner when identity enforcement is active; got {owner_id!r}")
        if owner.revoked:
            raise OwnerRevoked(f"owner {owner_id!r} was revoked at {owner.revoked_at} and may not perform {action!r}")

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
        def _is_same_or_under_ci(target: Path, prefix_path: Path) -> bool:
            if target == prefix_path or target.is_relative_to(prefix_path):
                return True
            t_cf = target.as_posix().rstrip("/").casefold()
            p_cf = prefix_path.as_posix().rstrip("/").casefold()
            return t_cf == p_cf or t_cf.startswith(p_cf + "/")

        for prefix in system_denied:
            blocked = Path(prefix)
            if _is_same_or_under_ci(resolved, blocked):
                raise DotsRuntimeError(f"workspace_root points to protected system directory: {resolved}")
        home = Path.home().resolve()
        for cred_rel in (".ssh", ".aws", ".gnupg", ".kube", ".config/gcloud"):
            blocked = (home / cred_rel).resolve()
            if _is_same_or_under_ci(resolved, blocked):
                raise DotsRuntimeError(f"workspace_root points to protected credential directory: {resolved}")
        daedalus_root = self.workspace_root.resolve()
        missions_root = self._missions_ws_root.resolve()
        if _is_same_or_under_ci(resolved, daedalus_root) and not _is_same_or_under_ci(resolved, missions_root):
            raise DotsRuntimeError("workspace_root cannot point inside Daedalus internal state directory")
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
                "mcp.*",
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
              AND payload NOT LIKE '%"manual_verification":true%'
            ORDER BY sequence DESC
            LIMIT 1
            """,
            (f"dots_timeline:{mission_id}",),
        ).fetchone()
        recovered: dict[str, Any] | None = None
        if row is not None:
            try:
                env = json.loads(str(row["payload"] or "{}"))
                if isinstance(env, dict) and env.get("stream_event_type") == "delivery_verified" and isinstance(env.get("data"), dict):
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
        coding_runs = self._collect_linked_coding_runs(mission_id, stream_events)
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

    def _mission_taint_oracle(self, mission_id: str, ws_root: Path) -> Callable[[str, str, str], bool]:
        """Authoritative EventStore-backed taint cross-check immune to workspace ledger tampering."""
        from daedalus.domain.pathglob import normalize_path
        from daedalus.harness.evidence import _load_source_taint_ledger, sha256_text

        def _check(rel_path: str, content: str, content_sha256: str) -> bool:
            try:
                events = self.events.events_after(mission_id, 0)
            except Exception:  # noqa: BLE001
                return True

            tainted_paths: set[str] = set()
            tainted_hashes: set[str] = set()
            for evt in events:
                payload = evt.payload if isinstance(evt.payload, dict) else {}
                if evt.event_type == "sources_ingested":
                    top_tainted = bool(payload.get("tainted"))
                    for src in payload.get("sources") or ():
                        if not isinstance(src, dict):
                            continue
                        if top_tainted or bool(src.get("tainted")):
                            sp = normalize_path(str(src.get("path") or "").strip().replace("\\", "/").lstrip("/"))
                            if sp:
                                tainted_paths.add(sp)
                            for hk in ("sha256", "raw_sha256"):
                                hv = str(src.get(hk) or "").strip().lower()
                                if len(hv) == 64:
                                    tainted_hashes.add(hv)
                elif evt.event_type == "capture_clipped":
                    if payload.get("tainted", True) is not False:
                        sp = normalize_path(str(payload.get("path") or "").strip().replace("\\", "/").lstrip("/"))
                        if sp:
                            tainted_paths.add(sp)
                        hv = str(payload.get("sha256") or "").strip().lower()
                        if len(hv) == 64:
                            tainted_hashes.add(hv)
                elif evt.event_type == "source_snapshot_archived" and bool(payload.get("tainted")):
                    sp = normalize_path(str(payload.get("path") or "").strip().replace("\\", "/").lstrip("/"))
                    if sp:
                        tainted_paths.add(sp)
                    for hk in ("sha256", "blob_sha256"):
                        hv = str(payload.get(hk) or "").strip().lower()
                        if len(hv) == 64:
                            tainted_hashes.add(hv)

            if not tainted_paths and not tainted_hashes:
                return False

            tainted_paths_cf = {tp.casefold() for tp in tainted_paths}
            norm_rel = normalize_path(str(rel_path or "").strip().replace("\\", "/").lstrip("/"))
            if norm_rel:
                norm_cf = norm_rel.casefold()
                if norm_cf in tainted_paths_cf:
                    return True
                if "/" not in norm_cf and f"sources/{norm_cf}" in tainted_paths_cf:
                    return True
            clean_sha = str(content_sha256 or "").strip().lower()
            if clean_sha and clean_sha in tainted_hashes:
                return True
            if content and tainted_hashes and sha256_text(content) in tainted_hashes:
                return True

            # Fail closed if the workspace taint ledger was deleted, symlinked, or stripped of
            # any tainted source recorded in the authoritative SQLite EventStore.
            try:
                ledger_path = ws_root / ".service" / "source_taint.json"
                if not ledger_path.is_file() or ledger_path.is_symlink():
                    return True
                ledger = _load_source_taint_ledger(ws_root)
                ledger_paths_cf = {normalize_path(str(k)).casefold() for k in (ledger.get("paths") or {})}
                if any(tp not in ledger_paths_cf for tp in tainted_paths_cf):
                    return True
            except Exception:  # noqa: BLE001
                return True
            return False

        return _check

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
        ws_path = Path(mission.workspace_root) if mission.workspace_root else (self._missions_ws_root / mission.mission_id)
        ws_path.mkdir(parents=True, exist_ok=True)
        writable_globs = tuple(mission.constraints.writable_paths) if mission.constraints.writable_paths else ("**",)
        workspace = LocalDirWorkspace(
            ws_path,
            blob_store=self.blob_store,
            writable_globs=writable_globs,
        )

        registry = ToolRegistry()
        snap_ledger = SnapshotLedger(
            persist_path=self._mission_snapshots_path(mission.mission_id),
            store=self.store,
            mission_id=mission.mission_id,
        )

        def _on_source_read(rel_path: str, text: str) -> None:
            _ws_io.archive_workspace_source(self, mission.mission_id, rel_path, text)

        taint_oracle = self._mission_taint_oracle(mission.mission_id, ws_path)
        ledger = register_filesystem_tools(
            registry,
            workspace,
            snapshots=snap_ledger,
            on_source_read=_on_source_read,
            authoritative_taint_check=taint_oracle,
        )
        with self._lock:
            self._snapshot_ledgers.append(ledger)
            if len(self._snapshot_ledgers) > 64:
                del self._snapshot_ledgers[:-64]
        register_source_tools(
            registry,
            workspace,
            on_source_read=_on_source_read,
            authoritative_taint_check=taint_oracle,
        )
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
            resolve_dns=True,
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
        mcp_scope = mission.constraints.allowed_tools if allowed_tools_override is None else allowed_tools_override
        self.mcp_hub.register_enabled_tools(registry, allowed_tools=mcp_scope)

        policy = ActionPolicyEngine(
            allow_loopback_egress=self.allow_loopback_egress,
            dns_resolver=self._dns_resolver,
            standing_grants=self.standing_grant_evaluator,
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
            if etype in {"session_tainted", "taint_detected", "tool_call_completed", "tool_result", "approved_tool_executed"} and (
                etype == "session_tainted" or cleaned.get("tainted") is True
            ):
                with suppress(Exception):
                    self.standing_grants.tripwire_on_taint(
                        mission_id=mission.mission_id,
                        reason=f"taint_event:{etype}",
                    )
            if etype == "session_started":
                if isinstance(auth_snapshot, dict):
                    cleaned["auth_snapshot"] = {
                        k: auth_snapshot[k]
                        for k in (
                            "enabled_capabilities",
                            "thinking_effort",
                            "role_preset",
                            "record_memory",
                            "auto_recall_memory",
                            "is_scheduled",
                            "loop_overrides",
                            "trigger_contract",
                        )
                        if k in auth_snapshot
                    }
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
                if cleaned.get("tool_name") == "coding_repo":
                    rid = self._extract_coding_run_id(cleaned)
                    if rid:
                        cleaned["coding_run_id"] = rid
                        self._record_coding_run(mission.mission_id, rid)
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
                rid = self._extract_coding_run_id(cleaned)
                if rid:
                    cleaned["coding_run_id"] = rid
                    self._record_coding_run(mission.mission_id, rid)
            self.events.publish(mission.mission_id, etype, cleaned)

        effective_config = config or LoopConfig()
        sandbox_summary = effective_config.sandbox_summary or self._sandbox_summary_for_mission(mission, shell_boundary)
        if sandbox_summary and sandbox_summary != effective_config.sandbox_summary:
            effective_config = replace(effective_config, sandbox_summary=sandbox_summary)

        loop = AgentLoop(
            model=self._model_factory(),
            executor=executor,
            missions=self.missions,
            memory=self.memory,
            config=effective_config,
            on_event=_on_loop_event,
        )
        register_memory_tools(
            registry,
            self.memory,
            default_scope=f"mission:{mission.mission_id}" if is_scheduled else "global",
            allow_global_write=not is_scheduled,
            allowed_write_scopes=(f"mission:{mission.mission_id}",) if is_scheduled else None,
            tainted_fallback_scope=f"mission:{mission.mission_id}",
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

    def _extract_coding_run_id(self, payload: dict[str, Any]) -> str:
        rid = str(payload.get("coding_run_id") or payload.get("run_id") or "").strip()
        if rid:
            return rid
        sha = str(payload.get("blob_sha256") or "").strip()
        if sha:
            try:
                blob = self.blob_store.get_json(sha)
                if isinstance(blob, dict):
                    return str(blob.get("run_id") or "").strip()
            except Exception:  # noqa: BLE001
                return ""
        return ""

    def _record_coding_run(self, mission_id: str, run_id: str) -> None:
        rid = str(run_id or "").strip()
        if not rid:
            return
        with self._lock:
            linked = self._linked_runs.setdefault(mission_id, [])
            if rid not in linked:
                linked.append(rid)

    def _collect_linked_coding_runs(self, mission_id: str, stream_events: list[dict[str, Any]]) -> list[str]:
        seen: list[str] = []
        for evt in stream_events:
            etype = str(evt.get("type") or evt.get("event_type") or "")
            if etype not in {"tool_result", "approved_tool_executed"}:
                continue
            payload = evt.get("payload")
            if not isinstance(payload, dict) or payload.get("tool_name") != "coding_repo":
                continue
            rid = self._extract_coding_run_id(payload)
            if rid and rid not in seen:
                seen.append(rid)
        with self._lock:
            for rid in self._linked_runs.get(mission_id, ()):
                if rid and rid not in seen:
                    seen.append(rid)
            if seen:
                self._linked_runs[mission_id] = list(seen)
        return seen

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
                summary=(f"任务 {mission.title or mission.mission_id} 触发 {risk_level or 'L2/L3'} 动作 {tool_name}{taint_label}，已冻结等待签批。"),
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
        attached_sources: Sequence[str] = (),
        approved_calls: list[tuple[str, ToolCall]] | None = None,
        wait: bool = False,
        actor: str = "user",
        config: LoopConfig | None = None,
        thinking_effort: str | None = None,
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
        resumed_event_payload: dict[str, Any] | None = None,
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
            role = (config.role_preset if config is not None else role_preset).strip().lower() or "general"
            persona = _share_service.resolve_persona(self.workspace_root, role, fallback_general=True)
            role = str(persona["persona_id"])
            guidance = "" if persona["builtin"] else persona["system_guidance"]
            if guidance:
                assert_outbound_clean(guidance, where="custom_persona")
            if thinking_effort is None:
                thinking_effort = "medium" if persona["builtin"] else persona["default_effort"]
            if mission.status in {RunState.COMPLETED, RunState.FAILED}:
                is_trigger_actor = str(actor).startswith("trigger:")
                can_reopen = allow_reopen and (mission.status is RunState.COMPLETED or not is_trigger_actor)
                if can_reopen:
                    reopen_reason = (
                        "trigger_scheduled_run"
                        if is_trigger_actor
                        else ("user_retry_after_failure" if mission.status is RunState.FAILED else "user_followup")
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
                    raise DotsRuntimeError(f"mission {mission_id!r} is terminal ({mission.status.value})")
            elif mission.status in RUN_TERMINAL:
                raise DotsRuntimeError(f"mission {mission_id!r} is terminal ({mission.status.value})")

            normalized_caps = (
                [str(c).strip().lower() for c in enabled_capabilities if str(c).strip()]
                if enabled_capabilities is not None
                else None
            )
            is_scheduled_run = bool(is_scheduled) or bool(trigger_run_id) or str(actor or "").strip().lower().startswith("trigger:")
            resumed_paused_ids: tuple[str, ...] = ()
            if not is_scheduled_run and not share_batch_ids and str(actor or "").strip().lower() not in {"mobile", "recovery"}:
                paused_shares = self.shares.list_paused_for_mission(mission_id)
                resumed_paused_ids = tuple(it.share_id for it in paused_shares)
            default_effort_cfg = build_effort_loop_config(
                thinking_effort=(config.thinking_effort if config is not None else thinking_effort),
                role_preset=role,
            )
            profile = SessionExecutionProfile(
                enabled_capabilities=tuple(normalized_caps) if normalized_caps is not None else None,
                thinking_effort=(config.thinking_effort if config is not None else thinking_effort),
                role_preset=role,
                record_memory=record_memory,
                auto_recall_memory=(config.auto_recall_memory if config is not None else None),
                is_scheduled=is_scheduled_run,
                custom_max_turns=(
                    config.max_turns if config is not None and config.max_turns != default_effort_cfg.max_turns else None
                ),
                custom_max_tokens=(
                    config.max_tokens if config is not None and config.max_tokens != default_effort_cfg.max_tokens else None
                ),
                custom_max_wall_sec=(
                    config.max_wall_sec if config is not None and config.max_wall_sec != default_effort_cfg.max_wall_sec else None
                ),
                share_batch_ids=tuple(share_batch_ids),
                resumed_paused_share_ids=resumed_paused_ids,
                trigger_run_id=str(trigger_run_id or ""),
                trigger_expected_output=str(trigger_expected_output or ""),
                trigger_notify_mode=str(trigger_notify_mode or ""),
                trigger_name=str(trigger_name or ""),
                trigger_template_id=str(trigger_template_id or ""),
                trigger_checked_sources=tuple(trigger_checked_sources),
                trigger_missing_sources=tuple(trigger_missing_sources),
                trigger_failed_sources=tuple(trigger_failed_sources),
                trigger_truncated_sources=tuple(trigger_truncated_sources),
                trigger_detected_anomalies=tuple(trigger_detected_anomalies),
            )
            eff_config = profile.build_loop_config(base_config=config)
            if guidance or eff_config.persona_guidance:
                eff_config = replace(eff_config, role_preset=role, persona_guidance=guidance)
            auth_snapshot = profile.to_snapshot(eff_config)
            clean_attached_sources = [str(s).strip()[:800] for s in (attached_sources or ()) if str(s).strip()][:32]
            prompt_message = message
            if clean_attached_sources:
                ref_block = "\n".join(clean_attached_sources)
                prompt_message = f"{message}\n\n{ref_block}" if message.strip() else ref_block
            memory_input_text = user_text if user_text is not None else message
            prior_history = self.events.conversation_history(mission_id)

            saved_preference: dict[str, Any] | None = None
            if save_preference:
                rule_text = _sanitize_preference_rule(preference_rule.strip() or memory_input_text.strip())
                if rule_text:
                    try:
                        outcome = self.memory.remember(
                            layer=MemoryLayer.SEMANTIC,
                            scope="global",
                            memory_key=f"pref.rule.{sha256_text(rule_text)[:10]}",
                            content=rule_text,
                            importance=0.55,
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

            if prompt_message.strip():
                redacted_full_prompt = redact_text(prompt_message.strip())
                msg_payload: dict[str, Any] = {
                    "actor": actor,
                    "message": redacted_full_prompt[:4000],
                    "message_full_chars": len(redacted_full_prompt),
                    "thinking_effort": eff_config.thinking_effort,
                    "role_preset": eff_config.role_preset,
                }
                if len(redacted_full_prompt) > 4000:
                    full_ref = self.blob_store.put_text(redacted_full_prompt, redact_secrets=False)
                    msg_payload["message_blob_sha256"] = full_ref.sha256
                if clean_attached_sources:
                    msg_payload["attached_sources"] = clean_attached_sources
                if normalized_caps is not None:
                    msg_payload["enabled_capabilities"] = normalized_caps
                if saved_preference is not None:
                    msg_payload["saved_preference_id"] = saved_preference["memory_id"]
                self.events.publish(mission_id, "user_message", msg_payload, actor=actor)

            owned_session_id = [""]

            latest_assessment_holder: list[DeliveryAssessment | None] = [None]
            latest_opportunities_holder: list[list[dict[str, Any]]] = [[]]

            def _on_started(sid: str) -> None:
                owned_session_id[0] = sid
                if resumed_event_payload is not None:
                    self.events.publish(
                        mission_id,
                        "mission_resumed",
                        {**resumed_event_payload, "session_id": sid},
                        actor=str(resumed_event_payload.get("actor") or actor),
                    )

            def _execute() -> LoopResult:
                latest = self.missions.get_mission(mission_id) or mission
                tools_override = (
                    resolve_capability_tools(
                        normalized_caps,
                        fallback=latest.constraints.allowed_tools,
                        extra_mcp_tools=self.mcp_hub.enabled_tool_names(),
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
                    on_session_started=_on_started,
                )
                result = loop.run_mission_session(
                    mission_id,
                    user_message=prompt_message,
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
                                self._record_coding_run(mission_id, rid)
                # Use LoopResult's authoritative turn-scoped counts & artifacts directly
                # (including human-approved outbox executions) without scanning full history.
                tools_executed = result.tools_executed
                tools_succeeded = result.tools_succeeded
                written_artifacts = list(result.artifacts_written)

                # P3: Deterministic post-session delivery grading (zero extra LLM call)
                delivery_context = {"session_id": result.session_id, "status": result.status.value, "tainted": result.tainted}
                self.events.publish(mission_id, "verification_started", delivery_context, actor="delivery_verifier")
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
                        reasons=(f"交付核验发生异常，结果需人工确认（{type(ver_err).__name__}: {redact_text(str(ver_err))[:160]}）",),
                    )
                latest_assessment_holder[0] = assessment
                delivery = {**assessment.to_dict(), **delivery_context}
                with self._lock:
                    self._latest_delivery[mission_id] = delivery
                self.events.publish(mission_id, "delivery_verified", delivery, actor="delivery_verifier")

                # P2: Record async trigger execution receipt & low-noise notification
                if trigger_run_id:
                    run_ok = result.status is RunState.COMPLETED
                    exec_status_map = {
                        RunState.COMPLETED: "COMPLETED",
                        RunState.PAUSED: "INTERRUPTED",
                        RunState.WAITING_EVENT: "WAITING_EVENT",
                        RunState.AWAITING_APPROVAL: "AWAITING_APPROVAL",
                        RunState.CANCELLED: "CANCELLED",
                        RunState.FAILED: "FAILED",
                    }
                    exec_status = exec_status_map.get(result.status, "FAILED")
                    grade_val = assessment.grade.value
                    grade_lbl = assessment.grade_label
                    out_files = assessment.verified_files
                    self.triggers.record_run_outcome(
                        trigger_run_id,
                        ok=run_ok,
                        session_id=result.session_id,
                        execution_status=exec_status,
                        delivery_grade=grade_val,
                        output_paths=out_files,
                        summary=(redact_text(result.answer or "")[:240] or f"状态：{grade_lbl}"),
                        error=(result.stop_reason if not run_ok else ""),
                        rollback_fire_count=False,
                    )
                    needs_attn = (
                        not run_ok or assessment.grade in {DeliveryGrade.PARTIAL, DeliveryGrade.NEEDS_CONFIRMATION} or bool(result.pending_outbox_ids)
                    )
                    if trigger_notify_mode == "always" or (trigger_notify_mode == "attention_only" and needs_attn):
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
                        if mem_summary["learned"] or mem_summary["evolved"] or mem_summary["proposed"] or mem_summary["auto_pruned_count"] > 0:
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
                # Settle approved outbox intents that NEVER entered tool execution:
                # reject if mission is CANCELLED, else release back to AWAITING_APPROVAL.
                live_m = self.missions.get_mission(mission_id)
                is_cancelled = live_m is not None and live_m.status is RunState.CANCELLED
                for pending_oid, _pending_call in approved_calls or ():
                    try:
                        if is_cancelled:
                            self.outbox.cancel_for_mission_cancellation(
                                pending_oid,
                                reason=f"mission_cancelled_async_failure:{type(error).__name__}",
                                actor="harness.runtime",
                            )
                            self._delete_pending_call(pending_oid)
                            continue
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
                        elif rec_after.status is OutboxStatus.FAILED and str(rec_after.error).startswith("outcome_unknown:"):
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
                    if current is not None and current.status is RunState.RUNNING and current.active_session_id == sid:
                        with suppress(Exception):
                            self.missions.recover_crashed_session(
                                mission_id,
                                actor="runtime_error_recovery",
                                reason=f"session_error:{type(error).__name__}",
                                expected_session_id=sid,
                            )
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
                    with suppress(Exception):
                        self._drain_share_inbox_queue(mission_id, actor="mobile")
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
                        with suppress(Exception):
                            self._finalize_share_batch(
                                share_batch_ids,
                                resumed_paused_ids=resumed_paused_ids,
                                result=bg_result,
                                error=bg_err,
                            )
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
                if bg_res is not None and bg_res.status is RunState.COMPLETED and self.shares.count_queued_for_mission(mission_id) > 0:
                    with suppress(Exception):
                        self._drain_share_inbox_queue(mission_id, actor="mobile")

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
                loosens_auto = not cur_c.auto_approve_external_writes and updated_constraints.auto_approve_external_writes
                loosens_domains = not set(updated_constraints.allowed_egress_domains).issubset(set(cur_c.allowed_egress_domains))
                loosens_methods = not set(updated_constraints.allowed_egress_methods).issubset(set(cur_c.allowed_egress_methods))
                loosens_tools = bool(cur_c.allowed_tools) and (
                    not updated_constraints.allowed_tools or not set(updated_constraints.allowed_tools).issubset(set(cur_c.allowed_tools))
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

    def _lifecycle_transition(self, fn: Any, event_name: str, mission_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        mission = fn(mission_id, actor=actor, reason=reason)
        self.events.publish(mission_id, event_name, {"actor": actor, "reason": reason, "status": mission.status.value})
        return mission.to_dict()

    def pause_mission(self, mission_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        return self._lifecycle_transition(self.missions.pause_mission, "mission_paused", mission_id, actor=actor, reason=reason)

    def cancel_mission(self, mission_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        cancelled = self._lifecycle_transition(self.missions.cancel_mission, "mission_cancelled", mission_id, actor=actor, reason=reason)
        # Clean up BOTH AWAITING_APPROVAL and unstarted PENDING outbox rows so cancelled missions never leak alerts or wedged claims (`P1.2`).
        for target_status in (OutboxStatus.AWAITING_APPROVAL.value, OutboxStatus.PENDING.value):
            for pending in self.list_approvals(mission_id=mission_id, status=target_status, limit=200):
                oid = str(pending.get("outbox_id") or "")
                if not oid:
                    continue
                try:
                    settled = self.outbox.cancel_for_mission_cancellation(oid, reason=f"mission_cancelled: {reason}", actor=actor)
                    if settled.status in {OutboxStatus.REJECTED, OutboxStatus.FAILED, OutboxStatus.EXECUTED}:
                        self._delete_pending_call(oid)
                except OutboxError:
                    pass
        cancelled_share_ids = self.shares.fail_active_for_mission(mission_id)
        for sid in cancelled_share_ids:
            self.radar.update_item_status_by_ref(sid, status="attention", outcome="所属任务已取消")
        return cancelled

    def recover_mission(self, mission_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        if self.is_mission_busy(mission_id):
            raise DotsRuntimeError(f"mission {mission_id!r} is actively running in background; pause or wait before recovering")
        current = self.missions.get_mission(mission_id)
        if current is None:
            raise DotsMissionNotFound(f"unknown mission {mission_id!r}")
        if current.status is not RunState.RUNNING:
            raise DotsRuntimeError(
                f"mission {mission_id!r} is {current.status.value}, not an unrecovered RUNNING session; use resume for PAUSED missions"
            )
        session, mission = self.missions.recover_crashed_session(
            mission_id,
            actor=actor,
            reason=reason,
        )
        # Reconcile mission-scoped orphaned sub-states consistently with startup recovery.
        reconciled_outbox = self.outbox.reconcile_orphaned_pending(mission_id=mission_id, actor=actor)
        reconciled_triggers = self.triggers.reconcile_orphaned_dispatched(mission_id=mission_id, actor=actor)
        recovered_shares = self.shares.recover_orphaned_processing(mission_id=mission_id, target_status="paused")
        for sid in recovered_shares:
            self.radar.update_item_status_by_ref(sid, status="attention", outcome="崩溃恢复后已暂停，等待人工 /resume 继续")
        self.events.publish(
            mission_id,
            "mission_recovered",
            {
                "session_id": session.session_id,
                "status": mission.status.value,
                "reason": reason,
                "reconciled_outbox": len(reconciled_outbox),
                "reconciled_triggers": len(reconciled_triggers),
                "recovered_shares": len(recovered_shares),
            },
        )
        return {
            "mission": mission.to_dict(),
            "session": session.to_dict(),
            "reconciled_outbox": reconciled_outbox,
            "reconciled_triggers": reconciled_triggers,
            "recovered_shares": recovered_shares,
        }

    def _latest_session_auth_snapshot(self, mission_id: str) -> dict[str, Any]:
        """Recover the latest session's persisted permission & execution profile so `/resume` never resets permissions (`P1.1`)."""
        for evt in reversed(self.events.events_after(mission_id, 0)):
            if evt.event_type == "session_started" and isinstance(evt.payload, dict):
                snap = evt.payload.get("auth_snapshot")
                if isinstance(snap, dict):
                    return dict(snap)
        return {}

    def resume_mission(
        self,
        mission_id: str,
        *,
        actor: str,
        reason: str = "operator_resumed",
        instruction: str = "",
        wait: bool = False,
    ) -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        if self.is_mission_busy(mission_id):
            raise DotsRuntimeError(f"mission {mission_id!r} is already running in background")
        current = self.missions.get_mission(mission_id)
        if current is None:
            raise DotsMissionNotFound(f"unknown mission {mission_id!r}")
        if current.status is RunState.RUNNING:
            raise DotsRuntimeError(
                f"mission {mission_id!r} is stuck in RUNNING without an active worker; run recover first before resuming"
            )
        if current.status is RunState.AWAITING_APPROVAL:
            raise DotsRuntimeError(f"mission {mission_id!r} is AWAITING_APPROVAL; approve or reject pending actions first")
        if current.status not in {RunState.PAUSED, RunState.WAITING_EVENT}:
            raise DotsRuntimeError(f"mission {mission_id!r} is {current.status.value} and cannot be resumed")
        profile = SessionExecutionProfile.from_snapshot(self._latest_session_auth_snapshot(mission_id))
        prompt = instruction.strip() or "请承接上次暂停的进度继续完成任务。"
        return self.run_chat(
            mission_id,
            message=prompt,
            actor=actor,
            wait=wait,
            allow_reopen=False,
            resumed_event_payload={"actor": actor, "reason": reason, "from_status": current.status.value},
            **profile.to_run_chat_kwargs(),
        )

    def clear_taint(self, mission_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        if self.is_mission_busy(mission_id):
            raise DotsRuntimeError(f"cannot clear taint while mission {mission_id!r} has a running session")
        current = self.missions.get_mission(mission_id)
        if current is not None and current.status is RunState.RUNNING:
            raise DotsRuntimeError(f"cannot clear taint while mission {mission_id!r} is RUNNING; pause or wait first")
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
        self._ensure_workspace_writer_ownership()
        if active:
            return self.triggers.activate_kill_switch(actor=actor, reason=reason)
        self._require_enrolled_owner(actor, action="deactivate_kill_switch")
        return self.triggers.deactivate_kill_switch(actor=actor, reason=reason)

    # -------------------------------------------------------- asynchronous signed approvals
    def _describe_outbox_record(self, rec: OutboxRecord) -> dict[str, Any]:
        pending_call, auth_snapshot = self._load_pending_envelope(rec.outbox_id)
        preview = redact(pending_call.arguments) if pending_call is not None else {}
        restored_from_backup = rec.status is OutboxStatus.AWAITING_APPROVAL and rec.error.startswith("restored_from_backup:")
        return {
            "outbox_id": rec.outbox_id,
            "idempotency_key": rec.idempotency_key,
            "mission_id": rec.mission_id,
            "session_id": rec.session_id,
            "tool_name": rec.tool_name,
            "risk_level": rec.risk_level,
            "args_digest": rec.args_digest,
            "sign_subject": approval_sign_subject(rec.outbox_id, rec.args_digest),
            "reject_sign_subject": rejection_sign_subject(rec.outbox_id, rec.args_digest),
            "tainted_context": rec.tainted_context,
            "status": rec.status.value,
            "execution_phase": self.outbox.execution_phase(rec),
            "approval_id": rec.approval_id,
            "arguments_preview": preview,
            "auth_snapshot": auth_snapshot,
            "error": rec.error,
            "restored_from_backup": restored_from_backup,
            "approval_warning": (
                "此待审批动作来自历史备份恢复，请先核对外部系统是否已执行，确认未执行后再批准。"
                if restored_from_backup
                else ""
            ),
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
        confirm_restored: bool = False,
    ) -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        record = self.outbox.get(outbox_id)
        if record is None:
            raise DotsApprovalNotFound(f"unknown outbox approval {outbox_id!r}")
        if record.status is not OutboxStatus.AWAITING_APPROVAL:
            raise OutboxError(f"outbox {outbox_id!r} is {record.status.value}, not AWAITING_APPROVAL")
        if record.error.startswith("restored_from_backup:") and not confirm_restored:
            raise DotsRuntimeError(
                f"outbox {outbox_id!r} was restored from a historical backup; verify the external side effect "
                "did not already occur and pass confirm_restored=True to approve"
            )
        if expected_args_digest and expected_args_digest.strip() != record.args_digest:
            raise OutboxError(f"args_digest mismatch for {outbox_id!r}; refusing tampered approval")

        if record.mission_id:
            target_mission = self.missions.get_mission(record.mission_id)
            if target_mission is None:
                raise DotsMissionNotFound(f"unknown mission {record.mission_id!r}")
            if target_mission.status in RUN_TERMINAL:
                raise DotsRuntimeError(
                    f"cannot approve outbox {outbox_id!r}: mission {record.mission_id!r} is already terminal ({target_mission.status.value})"
                )
        if auto_resume and record.mission_id and self.is_mission_busy(record.mission_id):
            raise DotsRuntimeError(f"mission {record.mission_id!r} already has a running session")

        frozen_call, auth_snapshot = self._load_pending_envelope(outbox_id)
        if auto_resume and record.mission_id and frozen_call is None:
            raise DotsRuntimeError(f"pending call payload missing for outbox {outbox_id!r}; cannot auto-resume safely")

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
                    "inherited_capabilities": (auth_snapshot.get("enabled_capabilities") if isinstance(auth_snapshot, dict) else None),
                },
            )

        resume_payload: dict[str, Any] | None = None
        if auto_resume and claimed.mission_id and frozen_call is not None:
            profile = SessionExecutionProfile.from_snapshot(auth_snapshot)
            try:
                resume_payload = self.run_chat(
                    claimed.mission_id,
                    message="",
                    approved_calls=[(outbox_id, frozen_call)],
                    wait=wait,
                    actor=outcome.owner_id,
                    **profile.to_run_chat_kwargs(include_share_batch=True),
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
        signature: str = "",
    ) -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        record = self.outbox.get(outbox_id)
        if record is None:
            raise DotsApprovalNotFound(f"unknown outbox approval {outbox_id!r}")
        outcome = self.identity.authorise(
            approved_by=rejected_by,
            risk=_RISK_MAP.get(record.risk_level, RiskLevel.CRITICAL),
            spec_digest=rejection_sign_subject(outbox_id, record.args_digest),
            signature=signature,
        )
        rejected_by = outcome.owner_id
        assert_outbound_clean(reason, where="outbox_rejection")
        _, auth_snapshot = self._load_pending_envelope(outbox_id)
        rejected = self.outbox.reject(
            outbox_id,
            reason=reason,
            actor=rejected_by.strip() or "owner",
        )
        self._delete_pending_call(outbox_id)
        if isinstance(auth_snapshot, dict):
            share_ids: list[str] = []
            for key in ("share_batch_ids", "resumed_paused_share_ids"):
                raw_ids = auth_snapshot.get(key)
                if isinstance(raw_ids, (list, tuple)):
                    for sid in raw_ids:
                        clean_sid = str(sid).strip()
                        if clean_sid and clean_sid not in share_ids:
                            share_ids.append(clean_sid)
            if share_ids:
                waiting_ids = [
                    it.share_id
                    for it in self.shares.get_shares_by_ids(share_ids)
                    if it.processing_status in {"awaiting_approval", "processing"}
                ]
                if waiting_ids:
                    self.shares.mark_status(waiting_ids, "needs_review")
                    for sid in waiting_ids:
                        self.radar.update_item_status_by_ref(sid, status="attention", outcome="关联动作审批已拒绝，请人工核对")
        updated_mission = None
        if rejected.mission_id:
            remaining = self.list_approvals(
                mission_id=rejected.mission_id,
                status=OutboxStatus.AWAITING_APPROVAL.value,
                limit=1,
            )
            prev_mission = self.missions.get_mission(rejected.mission_id)
            was_awaiting = prev_mission is not None and prev_mission.status is RunState.AWAITING_APPROVAL
            updated_mission = self.missions.resolve_rejected_approval_blocker(
                rejected.mission_id,
                outbox_id=outbox_id,
                actor=rejected_by.strip() or "owner",
                reason=f"approval_rejected:{redact_text(reason)[:160]}",
                transition_to_paused=(len(remaining) == 0),
            )
            mission_status = updated_mission.status.value if updated_mission is not None else ""
            self.events.publish(
                rejected.mission_id,
                "approval_rejected",
                {
                    "outbox_id": outbox_id,
                    "tool_name": rejected.tool_name,
                    "rejected_by": rejected_by,
                    "verified": outcome.verified,
                    "reason": redact_text(reason)[:240],
                    "mission_status": mission_status,
                },
            )
            if was_awaiting and updated_mission is not None and updated_mission.status is RunState.PAUSED:
                self.events.publish(
                    rejected.mission_id,
                    "mission_paused",
                    {
                        "actor": rejected_by.strip() or "owner",
                        "reason": f"approval_rejected:{redact_text(reason)[:160]}",
                        "from_status": RunState.AWAITING_APPROVAL.value,
                        "status": RunState.PAUSED.value,
                    },
                )
        payload_out: dict[str, Any] = {
            "approval": self._describe_outbox_record(rejected),
            "verification": outcome.to_payload(),
        }
        if updated_mission is not None:
            payload_out["mission_status"] = updated_mission.status.value
        return payload_out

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

    def save_memory(
        self,
        *,
        layer: MemoryLayer,
        content: str,
        scope: str = "global",
        memory_key: str = "",
        importance: float | None = None,
        pinned: bool = False,
        confirmed_by: str = "",
        tainted: bool = False,
        source_ref: str = "console",
    ) -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        outcome = self.memory.remember(
            layer=layer,
            content=content,
            scope=scope,
            memory_key=memory_key,
            importance=importance,
            pinned=pinned,
            confirmed_by=confirmed_by,
            tainted=tainted,
            source_ref=source_ref,
        )
        return {
            "memory": outcome.record.to_dict(),
            "created": outcome.created,
            "deduplicated": outcome.deduplicated,
            "requires_confirmation": outcome.requires_confirmation,
        }

    def reinforce_memory(self, memory_id: str, *, actor: str = "owner") -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        return self.memory.reinforce_memory(memory_id, actor=actor).to_dict()

    def evolve_memory(
        self,
        memory_id: str,
        *,
        new_content: str,
        actor: str = "owner",
        confirmed_by: str = "",
        source_ref: str = "console_evolve",
    ) -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        old_rec, new_rec = self.memory.evolve_memory(
            memory_id,
            new_content=new_content,
            actor=actor,
            confirmed_by=confirmed_by,
            source_ref=source_ref,
        )
        return {"superseded": old_rec.to_dict(), "evolved": new_rec.to_dict()}

    def delete_memory(self, memory_id: str, *, actor: str = "owner") -> bool:
        self._ensure_workspace_writer_ownership()
        return self.memory.forget(memory_id, actor=actor)

    def prune_memories(
        self,
        *,
        scopes: tuple[str, ...] = (),
        threshold: float = 0.15,
        dry_run: bool = True,
        actor: str = "owner",
    ) -> dict[str, Any]:
        if not dry_run:
            self._ensure_workspace_writer_ownership()
        r = self.memory.forget_cold_memories(scopes=scopes, threshold=threshold, dry_run=dry_run, actor=actor)
        return {
            "evaluated": r.evaluated,
            "forgotten_ids": list(r.forgotten_ids),
            "forgotten_count": len(r.forgotten_ids),
            "protected_count": r.protected_count,
            "threshold": r.threshold,
            "dry_run": r.dry_run,
        }

    def seed_demo_nebula(self, *, reset: bool = False, actor: str = "owner") -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        with self.sandbox_lock:
            return seed_demo_nebula(self.memory, reset=reset, actor=actor)

    def clear_demo_nebula(self, *, actor: str = "owner") -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        with self.sandbox_lock:
            return clear_demo_nebula(self.memory, actor=actor)

    # -------------------------------------------------------- delegated workspace / share / radar I/O
    def _mission_workspace_dir(self, mission_id: str) -> Path:
        return _ws_io.mission_workspace_dir(self, mission_id)

    def list_workspace_files(self, mission_id: str, *, max_files: int = 120) -> dict[str, Any]:
        return _ws_io.list_workspace_files(self, mission_id, max_files=max_files)

    def read_workspace_file(self, mission_id: str, rel_path: str, *, max_bytes: int = 200_000) -> dict[str, Any]:
        return _ws_io.read_workspace_file(self, mission_id, rel_path, max_bytes=max_bytes)

    def ingest_sources(self, mission_id: str, files: list[dict[str, str]], *, actor: str = "user") -> dict[str, Any]:
        return _ws_io.ingest_sources(self, mission_id, files, actor=actor)

    def list_sources(self, mission_id: str, *, max_files: int = 120) -> dict[str, Any]:
        from daedalus.harness.evidence import SourceEvidenceError, extract_source_document, safe_read_bounded_file
        from daedalus.security.outbound import SecretInPayload, scan_text

        root = _ws_io.mission_workspace_dir(self, mission_id)
        idx = _ws_io.index_workspace_sources(root, include_drafts=False, max_files=max_files)
        for item in idx.get("sources") or ():
            rel = str(item.get("path") or "")
            if not rel or item.get("role") == "draft":
                continue
            try:
                raw, _st = safe_read_bounded_file(
                    root,
                    rel,
                    max_bytes=_ws_io.MAX_SOURCE_UPLOAD_BYTES,
                    check_policy=True,
                )
                doc = extract_source_document(raw, filename=Path(rel).name, scan_secrets=True)
                body = str(doc.get("text") or "")
                if body and "\x00" not in body and not scan_text(body):
                    _ws_io.archive_workspace_source(self, mission_id, rel, body)
            except (OSError, BoundaryViolation, SourceEvidenceError, SecretInPayload):
                continue
        return {
            "mission_id": mission_id,
            **idx,
        }

    def list_mission_snapshots(self, mission_id: str, *, rel_path: str = "", limit: int = 50) -> dict[str, Any]:
        if self.missions.get_mission(mission_id) is None:
            raise DotsMissionNotFound(f"unknown mission {mission_id!r}")
        ledger = SnapshotLedger(persist_path=self._mission_snapshots_path(mission_id))
        records = ledger.list_records(rel_path=rel_path, limit=limit)
        return {
            "mission_id": mission_id,
            "path": rel_path,
            "snapshots": [rec.to_dict() for rec in records],
        }

    def rollback_mission_snapshot(self, mission_id: str, snapshot_id: str, *, actor: str = "owner") -> dict[str, Any]:
        self._ensure_workspace_writer_ownership()
        mission = self.missions.get_mission(mission_id)
        if mission is None:
            raise DotsMissionNotFound(f"unknown mission {mission_id!r}")
        ledger = SnapshotLedger(persist_path=self._mission_snapshots_path(mission_id))
        snap = ledger.get(snapshot_id)
        if snap is None:
            raise DotsFileNotFound(f"unknown snapshot_id {snapshot_id!r} for mission {mission_id!r}")
        meta = MetaSpec.default()
        if meta.is_protected(snap.relative_path) or not meta.is_agent_writable(snap.relative_path):
            raise DotsRuntimeError(f"snapshot path is protected and cannot be rolled back: {snap.relative_path!r}")
        root = _ws_io.mission_workspace_dir(self, mission_id)
        writable_globs = tuple(mission.constraints.writable_paths) if mission.constraints.writable_paths else ("**",)
        ws = LocalDirWorkspace(root, blob_store=self.blob_store, writable_globs=writable_globs)
        with self._blob_gc_lock, workspace_edit_lock:
            cur_path = ws.resolve_path(snap.relative_path, for_write=True)
            if cur_path != root / snap.relative_path:
                raise BoundaryViolation("snapshot path changed through a symbolic link")
            pre_rollback_snap = ws._capture_snapshot(cur_path, snap.relative_path)
            ledger.record(pre_rollback_snap)
            ws.rollback_snapshot(snap)
        self.events.publish(
            mission_id,
            "file_rolled_back",
            {
                "actor": actor,
                "snapshot_id": snap.snapshot_id,
                "path": snap.relative_path,
                "existed_before": snap.existed,
                "undo_snapshot_id": pre_rollback_snap.snapshot_id,
            },
            actor=actor,
        )
        file_view: dict[str, Any] | None = None
        if snap.existed:
            with suppress(DotsFileNotFound):
                file_view = self.read_workspace_file(mission_id, snap.relative_path)
        return {
            "mission_id": mission_id,
            "rolled_back": snap.snapshot_id,
            "path": snap.relative_path,
            "existed_before": snap.existed,
            "undo_snapshot_id": pre_rollback_snap.snapshot_id,
            "file": file_view,
        }

    def mount_shared_sources_to_mission(self, target_mission_id: str, share_ids: Sequence[str], *, actor: str = "owner") -> list[dict[str, Any]]:
        return _ws_io.mount_shared_sources_to_mission(self, target_mission_id, share_ids, actor=actor)

    def _resolve_historical_source_text(self, mission_id: str, rel_path: str, expected_hash: str) -> str:
        return _ws_io.resolve_historical_source_text(self, mission_id, rel_path, expected_hash)

    def get_source_snippet(self, mission_id: str, rel_path: str, *, heading: str = "", expected_hash: str = "") -> dict[str, Any]:
        return _ws_io.get_source_snippet(self, mission_id, rel_path, heading=heading, expected_hash=expected_hash)

    def read_authorized_blob(self, mission_id: str, digest: str, *, offset: int = 0, limit: int = 128_000) -> dict[str, Any]:
        return _ws_io.read_authorized_blob(self, mission_id, digest, offset=offset, limit=limit)

    def run_recipe(
        self,
        recipe_id: str,
        *,
        mission_id: str = "",
        workspace_root: str = "",
        extra_input: str = "",
        wait: bool = False,
        actor: str = "owner",
    ) -> dict[str, Any]:
        return run_workflow_recipe(
            self,
            recipe_id,
            mission_id=mission_id,
            workspace_root=workspace_root,
            extra_input=extra_input,
            wait=wait,
            actor=actor,
        )

    def bind_recipe_to_trigger(
        self,
        recipe_id: str,
        *,
        mission_id: str = "auto",
        kind: TriggerKind | None = None,
        schedule_or_pattern: str = "",
        max_fires_per_day: int = 8,
        timezone: str = "",
        require_secret: bool = False,
        actor: str = "owner",
    ) -> dict[str, Any]:
        return bind_recipe_to_trigger(
            self,
            recipe_id,
            mission_id=mission_id,
            kind=kind,
            schedule_or_pattern=schedule_or_pattern,
            max_fires_per_day=max_fires_per_day,
            timezone=timezone,
            require_secret=require_secret,
            actor=actor,
        )

    def sync_stale_citation(
        self,
        mission_id: str,
        *,
        draft_path: str,
        source_path: str,
        heading: str = "",
        expected_hash: str = "",
        wait: bool = False,
        actor: str = "owner",
    ) -> dict[str, Any]:
        return execute_stale_citation_sync(
            self,
            mission_id,
            draft_path=draft_path,
            source_path=source_path,
            heading=heading,
            expected_hash=expected_hash,
            wait=wait,
            actor=actor,
        )

    def build_work_brief(self, *, day_iso: str = "") -> dict[str, Any]:
        return _share_service.build_work_brief(self, day_iso=day_iso)

    def push_work_brief(self, *, day_iso: str = "") -> dict[str, Any]:
        return _share_service.push_work_brief(self, day_iso=day_iso)

    def _live_mission_radar_items(self, *, day_iso: str = "") -> list[dict[str, Any]]:
        return _share_service.live_mission_radar_items(self, day_iso=day_iso)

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
        return _share_service.get_radar_snapshot(
            self,
            scan=scan,
            include_remote=include_remote,
            day_iso=day_iso,
            source_kind=source_kind,
            status=status,
            include_dismissed=include_dismissed,
        )

    def promote_radar_item_to_mission(self, item_id: str, *, actor: str = "user") -> dict[str, Any]:
        return _share_service.promote_radar_item_to_mission(self, item_id, actor=actor)

    def build_daily_report(
        self,
        *,
        day_iso: str = "yesterday",
        scan: bool = False,
        include_remote: bool = False,
        push: bool = False,
    ) -> dict[str, Any]:
        return _share_service.build_daily_report(
            self,
            day_iso=day_iso,
            scan=scan,
            include_remote=include_remote,
            push=push,
        )

    def _finalize_share_batch(
        self,
        share_batch_ids: tuple[str, ...],
        *,
        resumed_paused_ids: tuple[str, ...] = (),
        result: LoopResult | None,
        error: Exception | None = None,
    ) -> str:
        return _share_service.finalize_share_batch(
            self,
            share_batch_ids,
            resumed_paused_ids=resumed_paused_ids,
            result=result,
            error=error,
        )

    def _drain_share_inbox_queue(self, mission_id: str, *, actor: str = "mobile") -> dict[str, Any]:
        return _share_service.drain_share_inbox_queue(self, mission_id, actor=actor)

    def handle_mobile_share(self, **kwargs: Any) -> dict[str, Any]:
        return _share_service.handle_mobile_share(self, **kwargs)

    def get_mobile_status(self) -> dict[str, Any]:
        return _share_service.get_mobile_status(self)

    def approve_mobile_action(
        self,
        action_id: str,
        *,
        approved_by: str = "owner",
        signature: str = "",
    ) -> dict[str, Any]:
        """Approve a pending mobile companion action, enforcing OwnerRegistry role & signature."""
        self._ensure_workspace_writer_ownership()
        existing = self.mobile.get_action(action_id)
        if existing is None:
            raise MobileNotFoundError(f"未找到跨 App 动作：{action_id!r}")
        risk = _RISK_MAP.get(str(existing.get("risk_level") or ""), RiskLevel.HIGH)
        subject = mobile_action_sign_subject(action_id)
        outcome: ApprovalOutcome = self.identity.authorise(
            approved_by=approved_by,
            risk=risk,
            spec_digest=subject,
            signature=signature,
        )
        return self.mobile.approve_action(action_id, approved_by=outcome.owner_id)

    def reconcile_mobile_action(
        self,
        action_id: str,
        *,
        outcome: str,
        actor: str = "owner",
        note: str = "",
        expected_claim_token: str = "",
        signature: str = "",
    ) -> dict[str, Any]:
        """Reconcile a RECONCILE_REQUIRED mobile action; REAPPROVE enforces OwnerRegistry auth."""
        self._ensure_workspace_writer_ownership()
        clean_outcome = str(outcome or "").strip().upper()
        effective_actor = actor
        if clean_outcome == "REAPPROVE":
            existing = self.mobile.get_action(action_id)
            if existing is None:
                raise MobileNotFoundError(f"未找到跨 App 动作：{action_id!r}")
            risk = _RISK_MAP.get(str(existing.get("risk_level") or ""), RiskLevel.HIGH)
            subject = mobile_action_sign_subject(action_id)
            auth_outcome: ApprovalOutcome = self.identity.authorise(
                approved_by=actor,
                risk=risk,
                spec_digest=subject,
                signature=signature,
            )
            effective_actor = auth_outcome.owner_id
        return self.mobile.resolve_reconcile_action(
            action_id,
            outcome=clean_outcome,
            actor=effective_actor,
            note=note,
            expected_claim_token=expected_claim_token,
        )
