"""Four-layer thermodynamic personal memory with anti-poisoning gates and adaptive forgetting.

Layers (persisted in SQLite Schema v8 `memories` with `UNIQUE(scope, layer, content_sha256)`):
- `working`: ephemeral session scratchpad, rapidly cools and cleans up between sessions.
- `episodic`: chronological task outcomes and verified run/tool receipts.
- `semantic`: durable learned facts, project notes, and evolving user context.
- `procedural`: foundational user preferences, identity/baseline rules, and playbooks.

Thermodynamic Temperature Model (`T in [0.0, 1.0]`):
- **HOT (`T >= 0.70`, 底层性记忆 / 记忆底色)**: foundational/pinned/verified core rules and
  frequently reinforced high-importance facts. Protected by a foundational floor so core
  identity & verified rules never decay away.
- **WARM (`0.30 <= T < 0.70`, 活跃习得记忆)**: active learned semantic/episodic knowledge.
  Each verified recall hit or explicit reinforcement increases `access_count` and expands the
  effective half-life (spacing effect), allowing repeatedly useful learned memories to heat up
  and surface as promotion candidates.
- **COLD (`T < 0.30`, 临时 / 衰变 / 已取代记忆)**: ephemeral `working` notes, stale unaccessed
  entries, or superseded old facts (`superseded_by != ''` applies a 0.25x cooling multiplier).
  Once `T < threshold` (default `0.15`), unprotected entries enter the adaptive forgetting queue
  (`forget_cold_memories`).

Exact deterministic formula at evaluation time `t_now`:
    delta_h  = max(0.0, (t_now - t_last_access) / 3600)
    H_eff    = stability_hours * (1 + 0.65 * ln(1 + access_count))
    R(dt)    = 2 ** (-delta_h / H_eff)
    R_core   = 2 ** (-delta_h / (4 * H_eff))
    F(n)     = 1 - exp(-access_count / 4.0)
    C        = clamp(0.55 * importance + 0.45 * layer_base)
    T_raw    = 0.38 * C * R_core + 0.42 * R(dt) + 0.20 * F(n) * sqrt(R(dt))
    T_adj    = T_raw * (0.25 if superseded else 1.0) * (0.50 if tainted else 1.0)
    T        = clamp(max(T_adj, floor), 0.0, 1.0)

Security invariants:
1. Durable layers refuse plaintext secrets (`assert_outbound_clean`).
2. Privileged/procedural memories NEVER activate (`verified=1`) without explicit human sign-off.
3. Tainted sources (`tainted=True`) are strictly blocked from writing or evolving privileged
   memories (`MemoryPoisoningBlocked`) and receive a 0.50x temperature cap so untrusted inputs
   can never become hot core memory.
"""

from __future__ import annotations

import json
import math
import re
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from daedalus.domain.canonical import sha256_hex
from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import DaedalusError
from daedalus.harness.contracts import ActionRiskLevel, MemoryLayer, ToolResult, ToolSpec, parse_iso_utc
from daedalus.harness.policy import wrap_tainted_output
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.infrastructure.redact import redact_text
from daedalus.infrastructure.store.event_store import EventStore
from daedalus.infrastructure.vector_index import EmbeddingUnavailable, SQLiteVectorIndex
from daedalus.security.outbound import assert_outbound_clean

#: Key prefixes treated as high-privilege preferences/rules even inside `semantic` layer.
PRIVILEGED_KEY_PREFIXES: tuple[str, ...] = (
    "pref.",
    "preference.",
    "policy.",
    "rule.",
    "system.",
    "instruction.",
)

#: Temperature thresholds dividing hot core baseline, warm learned memory, and cold decay.
HOT_TEMPERATURE_THRESHOLD = 0.70
WARM_TEMPERATURE_THRESHOLD = 0.30
DEFAULT_FORGET_THRESHOLD = 0.15

#: Default `(importance, stability_hours, layer_base_weight)` per cognitive layer.
LAYER_THERMO_DEFAULTS: dict[MemoryLayer, tuple[float, float, float]] = {
    MemoryLayer.WORKING: (0.25, 6.0, 0.20),
    MemoryLayer.EPISODIC: (0.40, 72.0, 0.38),
    MemoryLayer.SEMANTIC: (0.55, 336.0, 0.55),
    MemoryLayer.PROCEDURAL: (0.90, 4320.0, 0.95),
}

_ASCII_TOKEN_RE = re.compile(r"[a-z0-9_]{2,}")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")


class TemperatureBand(StrEnum):
    HOT = "hot"
    WARM = "warm"
    COLD = "cold"


class MemoryError(DaedalusError):
    code = "memory_error"


class MemoryPoisoningBlocked(MemoryError):
    code = "memory_poisoning_blocked"


class MemoryCapacityError(MemoryError):
    code = "memory_capacity_exceeded"


def is_privileged_memory(
    layer: MemoryLayer,
    memory_key: str = "",
    *,
    privileged: bool = False,
) -> bool:
    """Return True when a memory entry governs standing preferences or agent behavior."""
    if privileged or layer is MemoryLayer.PROCEDURAL:
        return True
    lowered = memory_key.strip().lower()
    return any(lowered.startswith(prefix) for prefix in PRIVILEGED_KEY_PREFIXES)


def _normalize_content(text: str) -> str:
    return "\n".join(line.rstrip() for line in str(text).strip().splitlines()).strip()


def _canonical_scope(raw: Any, fallback: str = "global") -> str:
    """Normalize blank or whitespace-only memory scopes consistently across storage and tools."""
    fb = str(fallback or "").strip() or "global"
    return str(raw or "").strip() or fb


def _tokenize(text: str) -> set[str]:
    """Extract ASCII words plus CJK unigrams/bigrams for bilingual offline matching."""
    lowered = text.lower()
    tokens: set[str] = set(_ASCII_TOKEN_RE.findall(lowered))
    for run in _CJK_RUN_RE.findall(text):
        for ch in run:
            tokens.add(ch)
        for idx in range(len(run) - 1):
            tokens.add(run[idx : idx + 2])
    return tokens


_parse_iso = parse_iso_utc


def classify_temperature(temp: float) -> TemperatureBand:
    if temp >= HOT_TEMPERATURE_THRESHOLD:
        return TemperatureBand.HOT
    if temp >= WARM_TEMPERATURE_THRESHOLD:
        return TemperatureBand.WARM
    return TemperatureBand.COLD


def compute_memory_temperature(
    *,
    layer: MemoryLayer,
    importance: float,
    stability_hours: float,
    access_count: int,
    last_accessed_at: str,
    verified: bool = False,
    tainted: bool = False,
    pinned: bool = False,
    superseded_by: str = "",
    now_iso: str = "",
) -> float:
    """Deterministically compute memory temperature in `[0.0, 1.0]` at timestamp `now_iso`."""
    now_dt = _parse_iso(now_iso or utc_now()) or datetime.now(UTC)
    ref_dt = _parse_iso(last_accessed_at) or now_dt
    delta_hours = max(0.0, (now_dt - ref_dt).total_seconds() / 3600.0)

    default_imp, default_stab, base_weight = LAYER_THERMO_DEFAULTS[layer]
    imp = max(0.0, min(1.0, float(importance if importance is not None else default_imp)))
    stab = max(0.5, float(stability_hours if stability_hours > 0 else default_stab))
    hits = max(0, int(access_count))

    # Unverified procedural proposals do not receive the foundational base weight.
    effective_base = base_weight if (layer is not MemoryLayer.PROCEDURAL or verified) else 0.40

    # Spacing effect: repeated verified hits lengthen the effective half-life.
    effective_half_life = stab * (1.0 + 0.65 * math.log1p(hits))
    recency = math.pow(2.0, -delta_hours / effective_half_life)
    core_retention = math.pow(2.0, -delta_hours / (4.0 * effective_half_life))
    freq_heat = 1.0 - math.exp(-hits / 4.0)

    core_weight = max(0.0, min(1.0, 0.55 * imp + 0.45 * effective_base))
    raw_temp = 0.38 * core_weight * core_retention + 0.42 * recency + 0.20 * freq_heat * math.sqrt(recency)

    adjusted = raw_temp
    if superseded_by:
        adjusted *= 0.25
    if tainted:
        adjusted *= 0.50

    floor = 0.0
    if not tainted and not superseded_by:
        if pinned:
            floor = 0.85
        elif layer is MemoryLayer.PROCEDURAL and verified:
            floor = 0.70
        elif verified and imp >= 0.85:
            floor = 0.65

    final_temp = max(adjusted, floor)
    return round(max(0.0, min(1.0, final_temp)), 6)


@dataclass(frozen=True, slots=True)
class MemoryRecord:
    memory_id: str
    scope: str
    layer: MemoryLayer
    memory_key: str
    content: str
    content_sha256: str
    source_ref: str = ""
    confidence: float = 1.0
    importance: float = 0.5
    temperature: float = 0.5
    stability_hours: float = 168.0
    access_count: int = 0
    pinned: bool = False
    superseded_by: str = ""
    last_accessed_at: str = ""
    verified: bool = False
    tainted: bool = False
    created_at: str = ""
    updated_at: str = ""

    @property
    def is_privileged(self) -> bool:
        return is_privileged_memory(self.layer, self.memory_key)

    @property
    def is_protected_from_forgetting(self) -> bool:
        if self.superseded_by:
            return False
        if self.pinned and not self.tainted:
            return True
        return self.layer is MemoryLayer.PROCEDURAL and self.verified and not self.tainted

    def live_temperature(self, *, now_iso: str = "") -> float:
        return compute_memory_temperature(
            layer=self.layer,
            importance=self.importance,
            stability_hours=self.stability_hours,
            access_count=self.access_count,
            last_accessed_at=self.last_accessed_at or self.updated_at or self.created_at,
            verified=self.verified,
            tainted=self.tainted,
            pinned=self.pinned,
            superseded_by=self.superseded_by,
            now_iso=now_iso,
        )

    def temperature_band(self, *, now_iso: str = "") -> TemperatureBand:
        return classify_temperature(self.live_temperature(now_iso=now_iso))

    def to_dict(self, *, now_iso: str = "") -> dict[str, Any]:
        live_temp = self.live_temperature(now_iso=now_iso) if now_iso else self.temperature
        return {
            "memory_id": self.memory_id,
            "scope": self.scope,
            "layer": self.layer.value,
            "memory_key": self.memory_key,
            "content": self.content,
            "content_sha256": self.content_sha256,
            "source_ref": self.source_ref,
            "confidence": self.confidence,
            "importance": self.importance,
            "temperature": live_temp,
            "temperature_band": classify_temperature(live_temp).value,
            "stability_hours": self.stability_hours,
            "access_count": self.access_count,
            "pinned": self.pinned,
            "superseded_by": self.superseded_by,
            "last_accessed_at": self.last_accessed_at,
            "verified": self.verified,
            "tainted": self.tainted,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @staticmethod
    def from_row(row: Any) -> MemoryRecord:
        data = dict(row)
        layer = MemoryLayer(str(data["layer"]))
        default_imp, default_stab, _ = LAYER_THERMO_DEFAULTS[layer]
        return MemoryRecord(
            memory_id=str(data["memory_id"]),
            scope=str(data["scope"]),
            layer=layer,
            memory_key=str(data["memory_key"] or ""),
            content=str(data["content"]),
            content_sha256=str(data["content_sha256"]),
            source_ref=str(data["source_ref"] or ""),
            confidence=float(data["confidence"]),
            importance=float(data.get("importance", default_imp)),
            temperature=float(data.get("temperature", 0.5)),
            stability_hours=float(data.get("stability_hours", default_stab)),
            access_count=int(data.get("access_count", 0)),
            pinned=bool(data.get("pinned", 0)),
            superseded_by=str(data.get("superseded_by") or ""),
            last_accessed_at=str(data.get("last_accessed_at") or data.get("updated_at") or ""),
            verified=bool(data["verified"]),
            tainted=bool(data["tainted"]),
            created_at=str(data["created_at"] or ""),
            updated_at=str(data["updated_at"] or ""),
        )


@dataclass(frozen=True, slots=True)
class MemoryWriteOutcome:
    record: MemoryRecord
    created: bool
    deduplicated: bool
    requires_confirmation: bool


@dataclass(frozen=True, slots=True)
class MemoryRecallHit:
    record: MemoryRecord
    score: float
    lexical_score: float
    vector_score: float
    temperature: float
    rendered_content: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "record": self.record.to_dict(),
            "score": round(self.score, 6),
            "lexical_score": round(self.lexical_score, 6),
            "vector_score": round(self.vector_score, 6),
            "temperature": round(self.temperature, 6),
            "temperature_band": classify_temperature(self.temperature).value,
            "rendered_content": self.rendered_content,
        }


@dataclass(frozen=True, slots=True)
class ForgettingReport:
    evaluated: int
    forgotten_ids: tuple[str, ...]
    protected_count: int
    threshold: float
    dry_run: bool


class PersonalMemoryStore:
    """SQLite-backed 4-layer thermodynamic personal memory with anti-poisoning & forgetting."""

    def __init__(
        self,
        store: EventStore,
        *,
        vector_index: SQLiteVectorIndex | None = None,
        encoder: Any = None,
        encoder_factory: Callable[[], Any] | None = None,
        max_content_chars: int = 16_000,
        max_records_per_scope: int = 500,
    ) -> None:
        self.store = store
        if vector_index is None and (encoder is not None or encoder_factory is not None) and str(store.path) != ":memory:":
            vector_index = SQLiteVectorIndex(
                store.path.parent / "retrieval" / "memory_vectors.sqlite",
                content_guard=lambda text, where: assert_outbound_clean(text, where=where),
            )
        self.vector_index = vector_index
        self.encoder = encoder
        self._encoder_factory = encoder_factory
        self._encoder_unavailable = False
        self.max_content_chars = max(256, int(max_content_chars))
        self.max_records_per_scope = max(10, int(max_records_per_scope))
        self._state_lock = threading.RLock()
        self._mutation_version: int = 0
        self._last_thermo_maintenance_mono: float = 0.0
        self._nebula_cache: dict[tuple[bool, bool, str], tuple[tuple[Any, ...], dict[str, Any]]] = {}

    def _resolve_encoder(self) -> Any:
        """Lazily load optional offline vector encoder; latch unavailable cleanly on failure."""
        if self.encoder is not None:
            return self.encoder
        if self._encoder_factory is None or self._encoder_unavailable:
            return None
        with self._state_lock:
            if self.encoder is not None:
                return self.encoder
            if self._encoder_unavailable:
                return None
            try:
                self.encoder = self._encoder_factory()
            except Exception:  # noqa: BLE001 - optional offline encoder degrades silently to lexical recall
                self._encoder_unavailable = True
                return None
            return self.encoder

    def retrieval_status(self) -> dict[str, Any]:
        """Honest readiness summary of hybrid vector vs offline lexical memory recall."""
        vector_configured = self.vector_index is not None and (self.encoder is not None or self._encoder_factory is not None)
        mode = "hybrid_vector" if (self.vector_index is not None and self.encoder is not None) else "lexical_offline"
        return {
            "mode": mode,
            "vector_configured": vector_configured,
            "encoder_loaded": self.encoder is not None,
            "degraded_to_lexical": bool(vector_configured and self.encoder is None and self._encoder_unavailable),
        }

    @property
    def mutation_version(self) -> int:
        with self._state_lock:
            return self._mutation_version

    def _bump_mutation(self) -> None:
        with self._state_lock:
            self._mutation_version += 1
            self._nebula_cache.clear()

    def _audit(
        self,
        *,
        scope: str,
        event_type: str,
        actor: str,
        payload: dict[str, Any],
        execution_id: str = "",
    ) -> None:
        self.store.append_in_transaction(
            aggregate_id=f"memory:{scope}",
            execution_id=execution_id or f"memory:{scope}",
            event_type=event_type,
            actor=actor,
            payload=payload,
        )

    def get(self, memory_id: str) -> MemoryRecord | None:
        row = self.store.connection.execute(
            "SELECT * FROM memories WHERE memory_id = ?",
            (memory_id,),
        ).fetchone()
        return MemoryRecord.from_row(row) if row else None

    def remember(
        self,
        *,
        layer: MemoryLayer,
        content: str,
        scope: str = "global",
        memory_key: str = "",
        source_ref: str = "",
        confidence: float = 1.0,
        importance: float | None = None,
        stability_hours: float | None = None,
        pinned: bool = False,
        tainted: bool = False,
        privileged: bool = False,
        confirmed_by: str = "",
        allow_tainted_promotion: bool = False,
        actor: str = "harness",
        execution_id: str = "",
        now_iso: str = "",
    ) -> MemoryWriteOutcome:
        """Persist a memory entry with thermodynamic scoring, deduplication & poisoning checks."""
        clean_scope = _canonical_scope(scope)
        clean_key = memory_key.strip()[:120]
        normalized = _normalize_content(content)
        if not normalized:
            raise MemoryError("memory content must be non-empty")
        if len(normalized) > self.max_content_chars:
            raise MemoryError(f"memory content exceeds maximum length ({self.max_content_chars} chars)")

        if layer is MemoryLayer.WORKING:
            normalized = redact_text(normalized)
        else:
            assert_outbound_clean(normalized, where=f"personal memory ({layer.value})")

        clamped_conf = max(0.0, min(1.0, float(confidence)))
        default_imp, default_stab, _ = LAYER_THERMO_DEFAULTS[layer]
        eff_imp = max(0.0, min(1.0, default_imp if importance is None else float(importance)))
        eff_stab = max(0.5, default_stab if stability_hours is None else float(stability_hours))

        is_priv = is_privileged_memory(layer, clean_key, privileged=privileged) or bool(pinned)
        has_human_confirm = bool(confirmed_by.strip())

        if tainted and is_priv and not (has_human_confirm and allow_tainted_promotion):
            with self.store.transaction():
                self._audit(
                    scope=clean_scope,
                    event_type="MemoryRejected",
                    actor=actor,
                    execution_id=execution_id,
                    payload={
                        "reason": "tainted_privileged_memory_blocked",
                        "layer": layer.value,
                        "memory_key": clean_key,
                        "pinned": bool(pinned),
                        "source_ref": source_ref,
                    },
                )
            raise MemoryPoisoningBlocked("tainted input cannot write privileged, procedural, or pinned memory without explicit human confirmation")

        verified = False
        requires_confirmation = False
        effective_tainted = bool(tainted)
        effective_pinned = bool(pinned and has_human_confirm and not tainted)
        if is_priv:
            if has_human_confirm:
                verified = True
                effective_tainted = False
            else:
                verified = False
                requires_confirmation = True
        elif not tainted and has_human_confirm:
            verified = True

        digest = sha256_hex(normalized.encode("utf-8"))
        now = now_iso or utc_now()

        with self.store.transaction() as conn:
            outcome = self._remember_in_tx(
                conn,
                layer=layer,
                clean_scope=clean_scope,
                clean_key=clean_key,
                normalized=normalized,
                digest=digest,
                source_ref=source_ref,
                clamped_conf=clamped_conf,
                eff_imp=eff_imp,
                eff_stab=eff_stab,
                verified=verified,
                effective_tainted=effective_tainted,
                effective_pinned=effective_pinned,
                requires_confirmation=requires_confirmation,
                is_priv=is_priv,
                has_human_confirm=has_human_confirm,
                confirmed_by=confirmed_by,
                actor=actor,
                execution_id=execution_id,
                now=now,
            )
        self._bump_mutation()
        return outcome

    def _remember_in_tx(
        self,
        conn: Any,
        *,
        layer: MemoryLayer,
        clean_scope: str,
        clean_key: str,
        normalized: str,
        digest: str,
        source_ref: str,
        clamped_conf: float,
        eff_imp: float,
        eff_stab: float,
        verified: bool,
        effective_tainted: bool,
        effective_pinned: bool,
        requires_confirmation: bool,
        is_priv: bool,
        has_human_confirm: bool,
        confirmed_by: str,
        actor: str,
        execution_id: str,
        now: str,
        protected_memory_ids: tuple[str, ...] = (),
    ) -> MemoryWriteOutcome:
        existing_row = conn.execute(
            """
            SELECT * FROM memories
            WHERE scope = ? AND layer = ? AND content_sha256 = ?
            """,
            (clean_scope, layer.value, digest),
        ).fetchone()
        if existing_row is not None:
            existing = MemoryRecord.from_row(existing_row)
            merged_verified = existing.verified or verified
            if merged_verified and has_human_confirm:
                merged_tainted = False
            elif not existing.tainted and effective_tainted and not has_human_confirm:
                # Never let an unconfirmed tainted write poison an existing clean memory.
                merged_tainted = False
            else:
                merged_tainted = existing.tainted or effective_tainted
            merged_pinned = existing.pinned or effective_pinned
            merged_conf = max(existing.confidence, clamped_conf)
            merged_imp = max(existing.importance, eff_imp)
            merged_stab = max(existing.stability_hours, eff_stab)
            merged_key = clean_key or existing.memory_key
            merged_hits = existing.access_count + (0 if effective_tainted else 1)
            # Enforce unified trust priority BEFORE reactivating over a conflicting active fact.
            self._assert_can_supersede_active_in_tx(
                conn,
                scope=clean_scope,
                layer=layer,
                memory_key=merged_key,
                active_memory_id=existing.memory_id,
                previous_holder_id=existing.superseded_by,
                incoming_verified=merged_verified,
                incoming_tainted=merged_tainted,
                allow_privileged=has_human_confirm,
            )
            # Reactivate if a previously superseded memory is explicitly re-asserted/reverted to.
            merged_temp = compute_memory_temperature(
                layer=layer,
                importance=merged_imp,
                stability_hours=merged_stab,
                access_count=merged_hits,
                last_accessed_at=now,
                verified=merged_verified,
                tainted=merged_tainted,
                pinned=merged_pinned,
                superseded_by="",
                now_iso=now,
            )
            conn.execute(
                """
                UPDATE memories
                SET memory_key = ?, confidence = ?, importance = ?, temperature = ?,
                    stability_hours = ?, access_count = ?, pinned = ?, superseded_by = '',
                    last_accessed_at = ?, verified = ?, tainted = ?, updated_at = ?
                WHERE memory_id = ?
                """,
                (
                    merged_key,
                    merged_conf,
                    merged_imp,
                    merged_temp,
                    merged_stab,
                    merged_hits,
                    1 if merged_pinned else 0,
                    now,
                    1 if merged_verified else 0,
                    1 if merged_tainted else 0,
                    now,
                    existing.memory_id,
                ),
            )
            # Enforce single active version on reactivation (keyed or unkeyed evolution chain).
            self._supersede_conflicting_active_in_tx(
                conn,
                scope=clean_scope,
                layer=layer,
                memory_key=merged_key,
                active_memory_id=existing.memory_id,
                previous_holder_id=existing.superseded_by,
                now=now,
                allow_privileged=has_human_confirm,
                incoming_verified=merged_verified,
                incoming_tainted=merged_tainted,
            )
            updated_row = conn.execute(
                "SELECT * FROM memories WHERE memory_id = ?",
                (existing.memory_id,),
            ).fetchone()
            return MemoryWriteOutcome(
                record=MemoryRecord.from_row(updated_row),
                created=False,
                deduplicated=True,
                requires_confirmation=is_priv and not merged_verified,
            )

        # Enforce unified trust priority BEFORE inserting a new active record on the same key.
        self._assert_can_supersede_active_in_tx(
            conn,
            scope=clean_scope,
            layer=layer,
            memory_key=clean_key,
            active_memory_id="",
            previous_holder_id="",
            incoming_verified=verified,
            incoming_tainted=effective_tainted,
            allow_privileged=has_human_confirm,
        )

        self._ensure_scope_capacity_in_tx(
            conn,
            clean_scope,
            now=now,
            protected_memory_ids=protected_memory_ids,
        )

        initial_temp = compute_memory_temperature(
            layer=layer,
            importance=eff_imp,
            stability_hours=eff_stab,
            access_count=0,
            last_accessed_at=now,
            verified=verified,
            tainted=effective_tainted,
            pinned=effective_pinned,
            now_iso=now,
        )
        memory_id = new_id("mem")
        conn.execute(
            """
            INSERT INTO memories (
                memory_id, scope, layer, memory_key, content, content_sha256,
                source_ref, confidence, importance, temperature, stability_hours,
                access_count, pinned, superseded_by, last_accessed_at,
                verified, tainted, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, '', ?, ?, ?, ?, ?)
            """,
            (
                memory_id,
                clean_scope,
                layer.value,
                clean_key,
                normalized,
                digest,
                source_ref[:240],
                clamped_conf,
                eff_imp,
                initial_temp,
                eff_stab,
                1 if effective_pinned else 0,
                now,
                1 if verified else 0,
                1 if effective_tainted else 0,
                now,
                now,
            ),
        )
        event_type = "MemoryConfirmationRequested" if requires_confirmation else "MemoryRecorded"
        self._audit(
            scope=clean_scope,
            event_type=event_type,
            actor=confirmed_by.strip() or actor,
            execution_id=execution_id,
            payload={
                "memory_id": memory_id,
                "layer": layer.value,
                "memory_key": clean_key,
                "content_sha256": digest,
                "importance": eff_imp,
                "temperature": initial_temp,
                "pinned": effective_pinned,
                "verified": verified,
                "tainted": effective_tainted,
                "source_ref": source_ref[:240],
            },
        )
        self._supersede_conflicting_active_in_tx(
            conn,
            scope=clean_scope,
            layer=layer,
            memory_key=clean_key,
            active_memory_id=memory_id,
            now=now,
            allow_privileged=has_human_confirm,
            incoming_verified=verified,
            incoming_tainted=effective_tainted,
        )
        inserted = conn.execute(
            "SELECT * FROM memories WHERE memory_id = ?",
            (memory_id,),
        ).fetchone()
        return MemoryWriteOutcome(
            record=MemoryRecord.from_row(inserted),
            created=True,
            deduplicated=False,
            requires_confirmation=requires_confirmation,
        )

    def _collect_active_conflicts_in_tx(
        self,
        conn: Any,
        *,
        scope: str,
        layer: MemoryLayer,
        memory_key: str,
        active_memory_id: str,
        previous_holder_id: str = "",
    ) -> dict[str, MemoryRecord]:
        candidates: dict[str, MemoryRecord] = {}
        clean_key = str(memory_key or "").strip()
        if clean_key:
            rows = conn.execute(
                """
                SELECT * FROM memories
                WHERE scope = ? AND layer = ? AND memory_key = ?
                  AND memory_id != ? AND superseded_by = ''
                """,
                (scope, layer.value, clean_key, active_memory_id),
            ).fetchall()
            for r in rows:
                rec = MemoryRecord.from_row(r)
                candidates[rec.memory_id] = rec

        if previous_holder_id and previous_holder_id != active_memory_id:
            holder_row = conn.execute(
                """
                SELECT * FROM memories
                WHERE memory_id = ? AND scope = ? AND layer = ? AND superseded_by = ''
                """,
                (previous_holder_id, scope, layer.value),
            ).fetchone()
            if holder_row is not None:
                holder = MemoryRecord.from_row(holder_row)
                candidates[holder.memory_id] = holder
        return candidates

    def _assert_can_supersede_active_in_tx(
        self,
        conn: Any,
        *,
        scope: str,
        layer: MemoryLayer,
        memory_key: str,
        active_memory_id: str,
        previous_holder_id: str,
        incoming_verified: bool,
        incoming_tainted: bool,
        allow_privileged: bool,
    ) -> None:
        """Unified trust priority: tainted/unverified inputs cannot overwrite verified/pinned facts."""
        if not incoming_tainted and (incoming_verified or allow_privileged):
            return
        conflicts = self._collect_active_conflicts_in_tx(
            conn,
            scope=scope,
            layer=layer,
            memory_key=memory_key,
            active_memory_id=active_memory_id,
            previous_holder_id=previous_holder_id,
        )
        for conflict in conflicts.values():
            if incoming_tainted and (conflict.verified or conflict.is_privileged or conflict.pinned):
                raise MemoryPoisoningBlocked("tainted source cannot supersede verified, privileged, or pinned memory")

    def _supersede_conflicting_active_in_tx(
        self,
        conn: Any,
        *,
        scope: str,
        layer: MemoryLayer,
        memory_key: str,
        active_memory_id: str,
        now: str,
        previous_holder_id: str = "",
        allow_privileged: bool = False,
        incoming_verified: bool = False,
        incoming_tainted: bool = False,
    ) -> list[str]:
        """Authoritative single-active-version guard within a transaction.

        Ensures at most ONE active version exists for a non-empty `(scope, layer, memory_key)`
        while honoring unified trust priority (tainted/unverified never silently replaces verified/pinned).
        """
        candidates = self._collect_active_conflicts_in_tx(
            conn,
            scope=scope,
            layer=layer,
            memory_key=memory_key,
            active_memory_id=active_memory_id,
            previous_holder_id=previous_holder_id,
        )
        superseded_ids: list[str] = []
        for conflict in candidates.values():
            if incoming_tainted and not allow_privileged:
                continue
            if (conflict.pinned or conflict.is_privileged) and not allow_privileged:
                continue
            if conflict.verified and not incoming_verified and not allow_privileged:
                continue
            cooled = compute_memory_temperature(
                layer=conflict.layer,
                importance=conflict.importance,
                stability_hours=conflict.stability_hours,
                access_count=conflict.access_count,
                last_accessed_at=conflict.last_accessed_at or conflict.updated_at,
                verified=conflict.verified,
                tainted=conflict.tainted,
                pinned=False,
                superseded_by=active_memory_id,
                now_iso=now,
            )
            conn.execute(
                """
                UPDATE memories
                SET superseded_by = ?, pinned = 0, temperature = ?, updated_at = ?
                WHERE memory_id = ?
                """,
                (active_memory_id, cooled, now, conflict.memory_id),
            )
            superseded_ids.append(conflict.memory_id)
        return superseded_ids

    def _ensure_scope_capacity_in_tx(
        self,
        conn: Any,
        clean_scope: str,
        *,
        now: str,
        protected_memory_ids: tuple[str, ...] = (),
    ) -> None:
        """Authoritative scope capacity manager with LIVE temperature recomputation."""
        count = int(
            conn.execute(
                "SELECT COUNT(*) FROM memories WHERE scope = ?",
                (clean_scope,),
            ).fetchone()[0]
        )
        if count < self.max_records_per_scope:
            return

        protected = {str(mid) for mid in protected_memory_ids if mid}
        rows = conn.execute(
            """
            SELECT * FROM memories
            WHERE scope = ? AND pinned = 0 AND layer != ?
            """,
            (clean_scope, MemoryLayer.PROCEDURAL.value),
        ).fetchall()
        reclaimable: list[tuple[int, float, str, str]] = []
        for r in rows:
            rec = MemoryRecord.from_row(r)
            if rec.memory_id in protected:
                continue
            live_t = rec.live_temperature(now_iso=now)
            if rec.superseded_by or live_t < DEFAULT_FORGET_THRESHOLD:
                priority = 0 if rec.superseded_by else (1 if rec.tainted else 2)
                reclaimable.append((priority, live_t, rec.updated_at, rec.memory_id))

        reclaimable.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
        needed = max(8, count - self.max_records_per_scope + 1)
        evict_ids = [item[3] for item in reclaimable[:needed]]
        if evict_ids:
            placeholders = ",".join("?" for _ in evict_ids)
            conn.execute(
                f"DELETE FROM memories WHERE memory_id IN ({placeholders})",
                evict_ids,
            )
            count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM memories WHERE scope = ?",
                    (clean_scope,),
                ).fetchone()[0]
            )
        if count >= self.max_records_per_scope:
            raise MemoryCapacityError(f"memory scope {clean_scope!r} reached capacity ({self.max_records_per_scope})")

    def propose_preference(
        self,
        *,
        memory_key: str,
        content: str,
        scope: str = "global",
        source_ref: str = "",
        importance: float = 0.90,
        tainted: bool = False,
        actor: str = "harness",
        execution_id: str = "",
    ) -> MemoryWriteOutcome:
        """Park an unverified procedural preference proposal for human review."""
        clean_scope = _canonical_scope(scope)
        clean_key = memory_key.strip()[:120]
        if not clean_key:
            raise MemoryError("preference proposal requires a non-empty memory_key")
        normalized = _normalize_content(content)
        if not normalized:
            raise MemoryError("preference proposal content must be non-empty")
        if len(normalized) > self.max_content_chars:
            raise MemoryError(f"memory content exceeds maximum length ({self.max_content_chars} chars)")
        assert_outbound_clean(normalized, where="personal preference proposal")
        digest = sha256_hex(normalized.encode("utf-8"))
        now = utc_now()
        eff_imp = max(0.0, min(1.0, float(importance)))
        _, default_stab, _ = LAYER_THERMO_DEFAULTS[MemoryLayer.PROCEDURAL]
        init_temp = compute_memory_temperature(
            layer=MemoryLayer.PROCEDURAL,
            importance=eff_imp,
            stability_hours=default_stab,
            access_count=0,
            last_accessed_at=now,
            verified=False,
            tainted=bool(tainted),
            pinned=False,
            now_iso=now,
        )

        with self.store.transaction() as conn:
            existing_row = conn.execute(
                """
                SELECT * FROM memories
                WHERE scope = ? AND layer = ? AND content_sha256 = ?
                """,
                (clean_scope, MemoryLayer.PROCEDURAL.value, digest),
            ).fetchone()
            if existing_row is not None:
                rec = MemoryRecord.from_row(existing_row)
                return MemoryWriteOutcome(
                    record=rec,
                    created=False,
                    deduplicated=True,
                    requires_confirmation=not rec.verified,
                )

            self._ensure_scope_capacity_in_tx(conn, clean_scope, now=now)

            memory_id = new_id("mem")
            conn.execute(
                """
                INSERT INTO memories (
                    memory_id, scope, layer, memory_key, content, content_sha256,
                    source_ref, confidence, importance, temperature, stability_hours,
                    access_count, pinned, superseded_by, last_accessed_at,
                    verified, tainted, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, '', ?, 0, ?, ?, ?)
                """,
                (
                    memory_id,
                    clean_scope,
                    MemoryLayer.PROCEDURAL.value,
                    clean_key,
                    normalized,
                    digest,
                    source_ref[:240],
                    0.5 if tainted else 0.8,
                    eff_imp,
                    init_temp,
                    default_stab,
                    now,
                    1 if tainted else 0,
                    now,
                    now,
                ),
            )
            self._audit(
                scope=clean_scope,
                event_type="MemoryConfirmationRequested",
                actor=actor,
                execution_id=execution_id,
                payload={
                    "memory_id": memory_id,
                    "layer": MemoryLayer.PROCEDURAL.value,
                    "memory_key": clean_key,
                    "content_sha256": digest,
                    "tainted": bool(tainted),
                    "source_ref": source_ref[:240],
                },
            )
            row = conn.execute(
                "SELECT * FROM memories WHERE memory_id = ?",
                (memory_id,),
            ).fetchone()
            outcome = MemoryWriteOutcome(
                record=MemoryRecord.from_row(row),
                created=True,
                deduplicated=False,
                requires_confirmation=True,
            )
        self._bump_mutation()
        return outcome

    def confirm_memory(
        self,
        memory_id: str,
        *,
        confirmed_by: str,
        pin: bool | None = None,
        promote_layer: MemoryLayer | None = None,
        importance: float | None = None,
        execution_id: str = "",
        now_iso: str = "",
    ) -> MemoryRecord:
        """Human attestation activating a parked preference, clearing taint, or pinning core."""
        actor = confirmed_by.strip()
        if not actor:
            raise MemoryError("confirmed_by must be a non-empty human identifier")
        now = now_iso or utc_now()
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM memories WHERE memory_id = ?",
                (memory_id,),
            ).fetchone()
            if row is None:
                raise MemoryError(f"unknown memory_id: {memory_id!r}")
            record = MemoryRecord.from_row(row)
            target_layer = promote_layer or record.layer
            default_imp, default_stab, _ = LAYER_THERMO_DEFAULTS[target_layer]
            next_imp = max(record.importance, default_imp) if importance is None else max(0.0, min(1.0, float(importance)))
            next_stab = max(record.stability_hours, default_stab)
            next_pinned = record.pinned if pin is None else bool(pin)
            heated_temp = compute_memory_temperature(
                layer=target_layer,
                importance=next_imp,
                stability_hours=next_stab,
                access_count=record.access_count,
                last_accessed_at=now,
                verified=True,
                tainted=False,
                pinned=next_pinned,
                superseded_by="",
                now_iso=now,
            )
            conn.execute(
                """
                UPDATE memories
                SET layer = ?, verified = 1, tainted = 0, confidence = 1.0,
                    importance = ?, stability_hours = ?, pinned = ?, superseded_by = '',
                    temperature = ?, last_accessed_at = ?, updated_at = ?
                WHERE memory_id = ?
                """,
                (
                    target_layer.value,
                    next_imp,
                    next_stab,
                    1 if next_pinned else 0,
                    heated_temp,
                    now,
                    now,
                    memory_id,
                ),
            )
            # Human confirmation activates this rule as the sole active version for `(scope, layer, memory_key)`.
            superseded_conflicts = self._supersede_conflicting_active_in_tx(
                conn,
                scope=record.scope,
                layer=target_layer,
                memory_key=record.memory_key,
                active_memory_id=memory_id,
                previous_holder_id=record.superseded_by,
                now=now,
                allow_privileged=True,
                incoming_verified=True,
                incoming_tainted=False,
            )
            self._audit(
                scope=record.scope,
                event_type="MemoryConfirmed",
                actor=actor,
                execution_id=execution_id,
                payload={
                    "memory_id": memory_id,
                    "layer": target_layer.value,
                    "memory_key": record.memory_key,
                    "pinned": next_pinned,
                    "temperature": heated_temp,
                    "content_sha256": record.content_sha256,
                    "superseded_ids": superseded_conflicts,
                },
            )
            updated = conn.execute(
                "SELECT * FROM memories WHERE memory_id = ?",
                (memory_id,),
            ).fetchone()
            confirmed = MemoryRecord.from_row(updated)
        self._bump_mutation()
        return confirmed

    def reinforce_memory(
        self,
        memory_id: str,
        *,
        importance_delta: float = 0.05,
        stability_multiplier: float = 1.25,
        actor: str = "harness",
        now_iso: str = "",
    ) -> MemoryRecord:
        """Heat an untainted memory upon confirmed usefulness (spacing-effect reinforcement)."""
        now = now_iso or utc_now()
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM memories WHERE memory_id = ?",
                (memory_id,),
            ).fetchone()
            if row is None:
                raise MemoryError(f"unknown memory_id: {memory_id!r}")
            record = MemoryRecord.from_row(row)
            if record.tainted:
                raise MemoryPoisoningBlocked("cannot reinforce tainted memory before explicit human confirmation")
            next_hits = record.access_count + 1
            next_imp = max(0.0, min(1.0, record.importance + float(importance_delta)))
            next_stab = min(
                8760.0 * 2,
                max(
                    record.stability_hours,
                    record.stability_hours * max(1.0, stability_multiplier),
                ),
            )
            heated = compute_memory_temperature(
                layer=record.layer,
                importance=next_imp,
                stability_hours=next_stab,
                access_count=next_hits,
                last_accessed_at=now,
                verified=record.verified,
                tainted=False,
                pinned=record.pinned,
                superseded_by=record.superseded_by,
                now_iso=now,
            )
            conn.execute(
                """
                UPDATE memories
                SET access_count = ?, importance = ?, stability_hours = ?,
                    temperature = ?, last_accessed_at = ?, updated_at = ?
                WHERE memory_id = ?
                """,
                (next_hits, next_imp, next_stab, heated, now, now, memory_id),
            )
            self._audit(
                scope=record.scope,
                event_type="MemoryRecorded",
                actor=actor,
                payload={
                    "kind": "reinforced",
                    "memory_id": memory_id,
                    "access_count": next_hits,
                    "temperature": heated,
                },
            )
            updated = conn.execute(
                "SELECT * FROM memories WHERE memory_id = ?",
                (memory_id,),
            ).fetchone()
            reinforced = MemoryRecord.from_row(updated)
        self._bump_mutation()
        return reinforced

    def evolve_memory(
        self,
        old_memory_id: str,
        *,
        new_content: str,
        actor: str = "harness",
        confirmed_by: str = "",
        tainted: bool = False,
        source_ref: str = "",
        now_iso: str = "",
    ) -> tuple[MemoryRecord, MemoryRecord]:
        """Atomically evolve a memory inside ONE transaction (capacity check + insert/dedup + supersede).

        Protects `old_memory_id` from inline capacity eviction during its own evolution so
        the database and caller never observe split-brain half-commits.
        """
        normalized = _normalize_content(new_content)
        if not normalized:
            raise MemoryError("memory content must be non-empty")
        if len(normalized) > self.max_content_chars:
            raise MemoryError(f"memory content exceeds maximum length ({self.max_content_chars} chars)")
        assert_outbound_clean(normalized, where="personal memory evolution")
        digest = sha256_hex(normalized.encode("utf-8"))
        now = now_iso or utc_now()
        has_human_confirm = bool(confirmed_by.strip())

        with self.store.transaction() as conn:
            old_row = conn.execute(
                "SELECT * FROM memories WHERE memory_id = ?",
                (old_memory_id,),
            ).fetchone()
            if old_row is None:
                raise MemoryError(f"unknown memory_id: {old_memory_id!r}")
            existing = MemoryRecord.from_row(old_row)
            if tainted and (existing.verified or existing.is_privileged or existing.pinned):
                raise MemoryPoisoningBlocked("tainted source cannot supersede verified, privileged, or pinned memory")
            if (existing.is_privileged or existing.pinned) and not has_human_confirm:
                raise MemoryPoisoningBlocked("evolving privileged or pinned memory requires explicit human confirmation")

            is_priv = is_privileged_memory(existing.layer, existing.memory_key) or existing.is_privileged
            eff_pinned = bool(existing.pinned and has_human_confirm and not tainted)
            if tainted and (is_priv or eff_pinned) and not has_human_confirm:
                raise MemoryPoisoningBlocked(
                    "tainted input cannot write privileged, procedural, or pinned memory without explicit human confirmation"
                )
            eff_verified = bool(has_human_confirm and not tainted) or (existing.verified and not tainted)
            eff_tainted = bool(tainted and not has_human_confirm)
            req_confirm = is_priv and not eff_verified

            outcome = self._remember_in_tx(
                conn,
                layer=existing.layer,
                clean_scope=existing.scope,
                clean_key=existing.memory_key,
                normalized=normalized,
                digest=digest,
                source_ref=source_ref or f"evolved_from:{old_memory_id}",
                clamped_conf=max(existing.confidence, 0.9),
                eff_imp=existing.importance,
                eff_stab=existing.stability_hours,
                verified=eff_verified,
                effective_tainted=eff_tainted,
                effective_pinned=eff_pinned,
                requires_confirmation=req_confirm,
                is_priv=is_priv,
                has_human_confirm=has_human_confirm,
                confirmed_by=confirmed_by,
                actor=actor,
                execution_id="",
                now=now,
                protected_memory_ids=(old_memory_id,),
            )
            new_record = outcome.record
            if new_record.memory_id == old_memory_id:
                return existing, new_record

            cooled_temp = compute_memory_temperature(
                layer=existing.layer,
                importance=existing.importance,
                stability_hours=existing.stability_hours,
                access_count=existing.access_count,
                last_accessed_at=existing.last_accessed_at or existing.updated_at,
                verified=existing.verified,
                tainted=existing.tainted,
                pinned=False,
                superseded_by=new_record.memory_id,
                now_iso=now,
            )
            conn.execute(
                """
                UPDATE memories
                SET superseded_by = '', updated_at = ?
                WHERE memory_id = ?
                """,
                (now, new_record.memory_id),
            )
            conn.execute(
                """
                UPDATE memories
                SET superseded_by = ?, pinned = 0, temperature = ?, updated_at = ?
                WHERE memory_id = ?
                """,
                (new_record.memory_id, cooled_temp, now, old_memory_id),
            )
            self._supersede_conflicting_active_in_tx(
                conn,
                scope=existing.scope,
                layer=existing.layer,
                memory_key=existing.memory_key,
                active_memory_id=new_record.memory_id,
                now=now,
                allow_privileged=has_human_confirm,
                incoming_verified=new_record.verified,
                incoming_tainted=new_record.tainted,
            )
            self._audit(
                scope=existing.scope,
                event_type="MemoryEvolved",
                actor=confirmed_by.strip() or actor,
                payload={
                    "old_memory_id": old_memory_id,
                    "new_memory_id": new_record.memory_id,
                    "memory_key": existing.memory_key,
                    "old_cooled_temperature": cooled_temp,
                    "new_temperature": new_record.temperature,
                },
            )
            old_updated = MemoryRecord.from_row(
                conn.execute(
                    "SELECT * FROM memories WHERE memory_id = ?",
                    (old_memory_id,),
                ).fetchone()
            )
            new_refreshed = MemoryRecord.from_row(
                conn.execute(
                    "SELECT * FROM memories WHERE memory_id = ?",
                    (new_record.memory_id,),
                ).fetchone()
            )
        self._bump_mutation()
        return old_updated, new_refreshed

    def reject_memory(
        self,
        memory_id: str,
        *,
        rejected_by: str,
        reason: str = "",
        execution_id: str = "",
    ) -> bool:
        """Reject and delete a proposed or tainted memory record."""
        actor = rejected_by.strip() or "owner"
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM memories WHERE memory_id = ?",
                (memory_id,),
            ).fetchone()
            if row is None:
                return False
            record = MemoryRecord.from_row(row)
            conn.execute("DELETE FROM memories WHERE memory_id = ?", (memory_id,))
            self._audit(
                scope=record.scope,
                event_type="MemoryRejected",
                actor=actor,
                execution_id=execution_id,
                payload={
                    "memory_id": memory_id,
                    "layer": record.layer.value,
                    "memory_key": record.memory_key,
                    "reason": reason[:240],
                },
            )
        self._bump_mutation()
        return True

    def forget(self, memory_id: str, *, actor: str = "user", execution_id: str = "") -> bool:
        """Delete a memory record, restoring ONLY the single most recent predecessor cleanly."""
        now = utc_now()
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM memories WHERE memory_id = ?",
                (memory_id,),
            ).fetchone()
            if row is None:
                return False
            record = MemoryRecord.from_row(row)
            predecessor_rows = conn.execute(
                """
                SELECT * FROM memories
                WHERE superseded_by = ?
                ORDER BY updated_at DESC, created_at DESC, memory_id DESC
                """,
                (memory_id,),
            ).fetchall()
            conn.execute("DELETE FROM memories WHERE memory_id = ?", (memory_id,))

            # Determine if another active version already exists for this key/chain.
            survivor_id = ""
            if record.superseded_by:
                sup_row = conn.execute(
                    "SELECT memory_id FROM memories WHERE memory_id = ?",
                    (record.superseded_by,),
                ).fetchone()
                if sup_row is not None:
                    survivor_id = str(sup_row["memory_id"])
            if not survivor_id and record.memory_key:
                active_row = conn.execute(
                    """
                    SELECT memory_id FROM memories
                    WHERE scope = ? AND layer = ? AND memory_key = ? AND superseded_by = ''
                    ORDER BY updated_at DESC LIMIT 1
                    """,
                    (record.scope, record.layer.value, record.memory_key),
                ).fetchone()
                if active_row is not None:
                    survivor_id = str(active_row["memory_id"])

            restored_ids: list[str] = []
            if predecessor_rows:
                if survivor_id:
                    # Another active version already exists; re-point predecessors to it instead of dual-activating.
                    for pred_row in predecessor_rows:
                        conn.execute(
                            "UPDATE memories SET superseded_by = ?, updated_at = ? WHERE memory_id = ?",
                            (survivor_id, now, str(pred_row["memory_id"])),
                        )
                else:
                    # Restore ONLY the single most recent predecessor; chain older predecessors onto it.
                    primary = MemoryRecord.from_row(predecessor_rows[0])
                    restored_temp = compute_memory_temperature(
                        layer=primary.layer,
                        importance=primary.importance,
                        stability_hours=primary.stability_hours,
                        access_count=primary.access_count,
                        last_accessed_at=now,
                        verified=primary.verified,
                        tainted=primary.tainted,
                        pinned=primary.pinned,
                        superseded_by="",
                        now_iso=now,
                    )
                    conn.execute(
                        """
                        UPDATE memories
                        SET superseded_by = '', temperature = ?, last_accessed_at = ?, updated_at = ?
                        WHERE memory_id = ?
                        """,
                        (restored_temp, now, now, primary.memory_id),
                    )
                    restored_ids.append(primary.memory_id)
                    for older_row in predecessor_rows[1:]:
                        conn.execute(
                            "UPDATE memories SET superseded_by = ?, updated_at = ? WHERE memory_id = ?",
                            (primary.memory_id, now, str(older_row["memory_id"])),
                        )
            self._audit(
                scope=record.scope,
                event_type="MemoryDeleted",
                actor=actor,
                execution_id=execution_id,
                payload={
                    "memory_id": memory_id,
                    "layer": record.layer.value,
                    "memory_key": record.memory_key,
                    "restored_predecessor_ids": restored_ids,
                },
            )
        self._bump_mutation()
        return True

    def clear_working(self, scope: str, *, actor: str = "harness") -> int:
        """Remove all ephemeral working-layer scratchpad notes for a finished session."""
        with self.store.transaction() as conn:
            cursor = conn.execute(
                "DELETE FROM memories WHERE scope = ? AND layer = ?",
                (scope, MemoryLayer.WORKING.value),
            )
            deleted = int(cursor.rowcount or 0)
            if deleted:
                self._audit(
                    scope=scope,
                    event_type="MemoryDeleted",
                    actor=actor,
                    payload={"layer": MemoryLayer.WORKING.value, "deleted_count": deleted},
                )
        if deleted:
            self._bump_mutation()
        return deleted

    def list_memories(
        self,
        *,
        scopes: Sequence[str] = (),
        layers: Sequence[MemoryLayer] = (),
        include_unverified: bool = True,
        include_tainted: bool = True,
        include_superseded: bool = False,
        limit: int = 100,
    ) -> list[MemoryRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if scopes:
            placeholders = ",".join("?" for _ in scopes)
            clauses.append(f"scope IN ({placeholders})")
            params.extend(scopes)
        if layers:
            placeholders = ",".join("?" for _ in layers)
            clauses.append(f"layer IN ({placeholders})")
            params.extend(layer.value for layer in layers)
        if not include_unverified:
            clauses.append("verified = 1")
        if not include_tainted:
            clauses.append("tainted = 0")
        if not include_superseded:
            clauses.append("superseded_by = ''")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM memories {where} ORDER BY temperature DESC, updated_at DESC, memory_id DESC LIMIT ?"
        params.append(max(1, int(limit)))
        rows = self.store.connection.execute(sql, params).fetchall()
        return [MemoryRecord.from_row(row) for row in rows]

    def list_memory_ids_matching(
        self,
        *,
        exact_scopes: Sequence[str] = (),
        scope_prefixes: Sequence[str] = (),
        source_ref_prefixes: Sequence[str] = (),
        memory_ids: Sequence[str] = (),
    ) -> list[str]:
        """Unbounded SQL lookup of owned memory IDs strictly within controlled scopes.

        Controlled scope predicates (`exact_scopes` / `scope_prefixes`) are MANDATORY;
        untrusted/caller-supplied metadata (`source_ref_prefixes`, `memory_ids`) may ONLY
        narrow within those scopes (AND), never widen deletion into `global` or normal missions.
        """
        scope_clauses: list[str] = []
        params: list[Any] = []
        clean_scopes = [str(s) for s in exact_scopes if str(s)]
        if clean_scopes:
            placeholders = ",".join("?" for _ in clean_scopes)
            scope_clauses.append(f"scope IN ({placeholders})")
            params.extend(clean_scopes)
        for sprefix in scope_prefixes:
            sp = str(sprefix or "")
            if sp:
                escaped = sp.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                scope_clauses.append("scope LIKE ? ESCAPE '\\'")
                params.append(f"{escaped}%")
        if not scope_clauses:
            return []
        where_expr = f"({' OR '.join(scope_clauses)})"
        ref_clauses: list[str] = []
        for prefix in source_ref_prefixes:
            p = str(prefix or "")
            if p:
                escaped = p.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                ref_clauses.append("source_ref LIKE ? ESCAPE '\\'")
                params.append(f"{escaped}%")
        if ref_clauses:
            where_expr = f"{where_expr} AND ({' OR '.join(ref_clauses)})"
        clean_ids = [str(m) for m in memory_ids if str(m)]
        if clean_ids:
            placeholders = ",".join("?" for _ in clean_ids)
            where_expr = f"{where_expr} AND memory_id IN ({placeholders})"
            params.extend(clean_ids)
        sql = f"SELECT memory_id FROM memories WHERE {where_expr} ORDER BY memory_id ASC"
        rows = self.store.connection.execute(sql, params).fetchall()
        return [str(r["memory_id"]) for r in rows]

    def count_memories_matching(
        self,
        *,
        exact_scopes: Sequence[str] = (),
        scope_prefixes: Sequence[str] = (),
        source_ref_prefixes: Sequence[str] = (),
        memory_ids: Sequence[str] = (),
    ) -> int:
        """Exhaustive SQL count of matching owned memories without any row limit."""
        return len(
            self.list_memory_ids_matching(
                exact_scopes=exact_scopes,
                scope_prefixes=scope_prefixes,
                source_ref_prefixes=source_ref_prefixes,
                memory_ids=memory_ids,
            )
        )

    @staticmethod
    def _is_isolated_demo_record(rec: MemoryRecord) -> bool:
        return rec.scope in {"demo_nebula", "demo_sandbox"} or rec.scope.startswith("mission:demo_")

    def core_memories(
        self,
        *,
        scopes: Sequence[str] = ("global",),
        min_temperature: float = HOT_TEMPERATURE_THRESHOLD,
        limit: int = 12,
        now_iso: str = "",
    ) -> list[MemoryRecord]:
        """Return hot foundational/core memories (记忆底色) ordered by live temperature."""
        allow_demo = any(s in {"demo_nebula", "demo_sandbox"} or s.startswith("mission:demo_") for s in scopes)
        candidates = self.list_memories(
            scopes=scopes,
            include_unverified=True,
            include_tainted=False,
            include_superseded=False,
            limit=self.max_records_per_scope * max(1, len(scopes)),
        )
        hot: list[tuple[float, MemoryRecord]] = []
        for rec in candidates:
            if not allow_demo and self._is_isolated_demo_record(rec):
                continue
            if rec.is_privileged and not rec.verified:
                continue
            temp = rec.live_temperature(now_iso=now_iso)
            if temp >= min_temperature:
                hot.append((temp, rec))
        hot.sort(key=lambda item: (-item[0], -item[1].importance, item[1].memory_id))
        return [rec for _temp, rec in hot[: max(1, int(limit))]]

    def promotion_candidates(
        self,
        *,
        scopes: Sequence[str] = ("global",),
        min_temperature: float = 0.72,
        min_access_count: int = 3,
        now_iso: str = "",
    ) -> list[MemoryRecord]:
        """Surface learned semantic/episodic memories heated enough for human core promotion."""
        candidates = self.list_memories(
            scopes=scopes,
            layers=(MemoryLayer.SEMANTIC, MemoryLayer.EPISODIC),
            include_unverified=True,
            include_tainted=False,
            include_superseded=False,
            limit=self.max_records_per_scope * max(1, len(scopes)),
        )
        promoted: list[tuple[float, MemoryRecord]] = []
        for rec in candidates:
            if rec.pinned:
                continue
            temp = rec.live_temperature(now_iso=now_iso)
            if rec.access_count >= min_access_count and temp >= min_temperature:
                promoted.append((temp, rec))
        promoted.sort(key=lambda item: (-item[0], -item[1].access_count, item[1].memory_id))
        return [rec for _t, rec in promoted]

    def evaluate_temperatures(
        self,
        *,
        scopes: Sequence[str] = (),
        now_iso: str = "",
        forget_threshold: float = DEFAULT_FORGET_THRESHOLD,
        persist: bool = True,
        min_delta: float = 0.01,
    ) -> dict[str, Any]:
        """Recompute live temperatures across stored memories with delta-threshold incremental writes."""
        now = now_iso or utc_now()
        delta_floor = max(0.0, float(min_delta))
        records = self.list_memories(
            scopes=scopes,
            include_unverified=True,
            include_tainted=True,
            include_superseded=True,
            limit=10_000,
        )
        counts = {"hot": 0, "warm": 0, "cold": 0, "forgetting_candidates": 0}
        updates: list[tuple[float, str]] = []
        for rec in records:
            live = rec.live_temperature(now_iso=now)
            band = classify_temperature(live)
            counts[band.value] += 1
            if live < forget_threshold and not rec.is_protected_from_forgetting:
                counts["forgetting_candidates"] += 1
            if abs(live - rec.temperature) >= delta_floor:
                updates.append((live, rec.memory_id))
        if persist and updates:
            with self.store.transaction() as conn:
                conn.executemany(
                    "UPDATE memories SET temperature = ? WHERE memory_id = ?",
                    updates,
                )
            self._bump_mutation()
        return {"evaluated": len(records), "updated": len(updates), "now": now, **counts}

    def maybe_run_thermodynamic_maintenance(
        self,
        *,
        min_interval_sec: float = 300.0,
        threshold: float = DEFAULT_FORGET_THRESHOLD,
        now_iso: str = "",
        force: bool = False,
        min_delta: float = 0.01,
        actor: str = "auto_memory_gc",
    ) -> dict[str, Any]:
        """Throttled thermodynamic temperature refresh + cold-memory forgetting."""
        interval = max(0.0, float(min_interval_sec))
        now_mono = time.monotonic()
        with self._state_lock:
            if (
                not force
                and not now_iso
                and interval > 0.0
                and self._last_thermo_maintenance_mono > 0.0
                and (now_mono - self._last_thermo_maintenance_mono) < interval
            ):
                return {
                    "throttled": True,
                    "evaluated": 0,
                    "updated": 0,
                    "auto_pruned_count": 0,
                    "forgotten_ids": (),
                }
            self._last_thermo_maintenance_mono = now_mono
        eval_res = self.evaluate_temperatures(
            now_iso=now_iso,
            forget_threshold=threshold,
            persist=True,
            min_delta=min_delta,
        )
        prune_report = self.forget_cold_memories(
            threshold=threshold,
            now_iso=now_iso,
            dry_run=False,
            actor=actor,
        )
        return {
            "throttled": False,
            "evaluated": int(eval_res["evaluated"]),
            "updated": int(eval_res["updated"]),
            "auto_pruned_count": len(prune_report.forgotten_ids),
            "forgotten_ids": prune_report.forgotten_ids,
        }

    def forget_cold_memories(
        self,
        *,
        scopes: Sequence[str] = (),
        threshold: float = DEFAULT_FORGET_THRESHOLD,
        now_iso: str = "",
        dry_run: bool = False,
        actor: str = "memory_gc",
    ) -> ForgettingReport:
        """Adaptive temperature-driven forgetting: prune cold unprotected/superseded memories."""
        now = now_iso or utc_now()
        records = self.list_memories(
            scopes=scopes,
            include_unverified=True,
            include_tainted=True,
            include_superseded=True,
            limit=10_000,
        )
        to_forget: list[MemoryRecord] = []
        protected = 0
        for rec in records:
            if rec.is_protected_from_forgetting:
                protected += 1
                continue
            live = rec.live_temperature(now_iso=now)
            if live < threshold:
                to_forget.append(rec)

        forgotten_ids = tuple(rec.memory_id for rec in to_forget)
        if not dry_run and to_forget:
            by_scope: dict[str, list[str]] = {}
            with self.store.transaction() as conn:
                for rec in to_forget:
                    conn.execute("DELETE FROM memories WHERE memory_id = ?", (rec.memory_id,))
                    by_scope.setdefault(rec.scope, []).append(rec.memory_id)
                for scope_name, ids in by_scope.items():
                    self._audit(
                        scope=scope_name,
                        event_type="MemoryPruned",
                        actor=actor,
                        payload={
                            "threshold": float(threshold),
                            "now": now,
                            "pruned_count": len(ids),
                            "pruned_ids": ids[:50],
                        },
                    )
            self._bump_mutation()
        return ForgettingReport(
            evaluated=len(records),
            forgotten_ids=forgotten_ids,
            protected_count=protected,
            threshold=float(threshold),
            dry_run=dry_run,
        )

    def recall(
        self,
        query: str,
        *,
        scopes: Sequence[str] = ("global",),
        layers: Sequence[MemoryLayer] = (),
        limit: int = 8,
        include_tainted: bool = False,
        include_unverified_privileged: bool = False,
        include_superseded: bool = False,
        min_score: float = 0.05,
        reinforce_hits: bool = True,
        now_iso: str = "",
    ) -> list[MemoryRecallHit]:
        """Hybrid lexical + vector + thermodynamic retrieval with optional hit-heating."""
        clean_query = query.strip()
        if not clean_query:
            return []
        now = now_iso or utc_now()

        allow_demo = any(s in {"demo_nebula", "demo_sandbox"} or s.startswith("mission:demo_") for s in scopes)
        candidates = self.list_memories(
            scopes=scopes,
            layers=layers,
            include_unverified=True,
            include_tainted=include_tainted,
            include_superseded=include_superseded,
            limit=self.max_records_per_scope * max(1, len(scopes)),
        )
        eligible: list[MemoryRecord] = []
        for rec in candidates:
            if not allow_demo and self._is_isolated_demo_record(rec):
                continue
            if rec.tainted and not include_tainted:
                continue
            if rec.is_privileged and not rec.verified and not include_unverified_privileged:
                continue
            eligible.append(rec)
        if not eligible:
            return []

        vector_scores: dict[str, float] = {}
        active_encoder = self._resolve_encoder() if self.vector_index is not None else None
        if self.vector_index is not None and active_encoder is not None and len(eligible) <= 1000:
            corpus = [
                {
                    "id": rec.memory_id,
                    "title": rec.memory_key or rec.layer.value,
                    "text": rec.content,
                    "kind": rec.layer.value,
                }
                for rec in eligible
            ]
            scope_key = "|".join(sorted(set(scopes))) or "global"
            scope_uri = f"memory://{self.store.path.resolve()}::{scope_key}"
            try:
                vec_hits, _meta = self.vector_index.retrieve(
                    scope_uri,
                    corpus,
                    clean_query,
                    active_encoder,
                    limit=len(eligible),
                )
                for hit in vec_hits:
                    vector_scores[str(hit["id"])] = max(0.0, float(hit.get("vector_score", 0.0)))
            except (EmbeddingUnavailable, OSError, RuntimeError):
                # Optional vector recall never breaks offline retrieval; degrade cleanly to lexical scoring.
                vector_scores = {}

        query_tokens = _tokenize(clean_query)
        query_lower = clean_query.lower()
        has_vec_signal = any(score > 0.0 for score in vector_scores.values())

        scored: list[MemoryRecallHit] = []
        for rec in eligible:
            doc_tokens = _tokenize(f"{rec.memory_key} {rec.content}")
            overlap = len(query_tokens & doc_tokens)
            lex = (overlap / len(query_tokens)) if query_tokens else 0.0
            if rec.memory_key and rec.memory_key.lower() in query_lower:
                lex = min(1.0, lex + 0.35)
            elif query_lower in rec.content.lower():
                lex = min(1.0, lex + 0.25)

            vec = vector_scores.get(rec.memory_id, 0.0)
            base = max(0.65 * vec + 0.35 * lex, 0.50 * lex) if has_vec_signal else lex
            if base < min_score:
                continue

            live_temp = rec.live_temperature(now_iso=now)
            bonus = 0.12 * live_temp
            if rec.verified:
                bonus += 0.05
            if rec.pinned and not rec.tainted:
                bonus += 0.04
            final_score = base * (0.75 + 0.25 * rec.confidence) + bonus
            rendered = wrap_tainted_output(f"memory:{rec.memory_id}", rec.content) if rec.tainted else rec.content
            scored.append(
                MemoryRecallHit(
                    record=rec,
                    score=final_score,
                    lexical_score=lex,
                    vector_score=vec,
                    temperature=live_temp,
                    rendered_content=rendered,
                )
            )

        scored.sort(key=lambda hit: (-hit.score, -hit.temperature, hit.record.memory_id))
        top_hits = scored[: max(1, int(limit))]

        if reinforce_hits and top_hits:
            heatable = [h for h in top_hits if not h.record.tainted and not h.record.superseded_by]
            if heatable:
                with self.store.transaction() as conn:
                    for hit in heatable:
                        rec = hit.record
                        next_hits = rec.access_count + 1
                        heated = compute_memory_temperature(
                            layer=rec.layer,
                            importance=rec.importance,
                            stability_hours=rec.stability_hours,
                            access_count=next_hits,
                            last_accessed_at=now,
                            verified=rec.verified,
                            tainted=False,
                            pinned=rec.pinned,
                            superseded_by=rec.superseded_by,
                            now_iso=now,
                        )
                        conn.execute(
                            """
                            UPDATE memories
                            SET access_count = ?, temperature = ?, last_accessed_at = ?
                            WHERE memory_id = ?
                            """,
                            (next_hits, heated, now, rec.memory_id),
                        )
                self._bump_mutation()

        return top_hits


def register_memory_tools(
    registry: ToolRegistry,
    memory_store: PersonalMemoryStore,
    *,
    default_scope: str = "global",
    allow_global_write: bool = True,
    allowed_write_scopes: tuple[str, ...] | None = None,
    tainted_fallback_scope: str = "",
    taint_provider: Callable[[], bool] | None = None,
) -> None:
    """Register controlled memory tools onto a `ToolRegistry`."""
    eff_default_scope = _canonical_scope(default_scope)
    if allowed_write_scopes is not None:
        allowed_scope_set: set[str] | None = {_canonical_scope(s, eff_default_scope) for s in allowed_write_scopes}
    elif not allow_global_write and eff_default_scope.lower() != "global":
        allowed_scope_set = {eff_default_scope}
    else:
        allowed_scope_set = None

    def _scope_write_denied(scope: str, *, tool_name: str) -> ToolResult | None:
        if not allow_global_write and scope.lower() == "global":
            return ToolResult(
                call_id="",
                tool_name=tool_name,
                ok=False,
                error=("scheduled_global_memory_write_denied: scheduled tasks may only write mission-scoped memory"),
            )
        if allowed_scope_set is not None and scope not in allowed_scope_set:
            return ToolResult(
                call_id="",
                tool_name=tool_name,
                ok=False,
                error=(f"scheduled_memory_scope_denied: scope {scope!r} is outside allowed write scopes {sorted(allowed_scope_set)}"),
            )
        return None

    def _recall(args: dict[str, Any]) -> ToolResult:
        query = str(args["query"])
        scopes = tuple(_canonical_scope(s, eff_default_scope) for s in args.get("scopes", (eff_default_scope,))) or (eff_default_scope,)
        raw_layers = args.get("layers") or ()
        layers = tuple(MemoryLayer(str(item)) for item in raw_layers)
        limit = min(max(1, int(args.get("limit", 6))), 20)
        hits = memory_store.recall(query, scopes=scopes, layers=layers, limit=limit)
        payload = [
            {
                "memory_id": h.record.memory_id,
                "layer": h.record.layer.value,
                "key": h.record.memory_key,
                "verified": h.record.verified,
                "temperature": round(h.temperature, 4),
                "temperature_band": classify_temperature(h.temperature).value,
                "score": round(h.score, 4),
                "content": h.rendered_content,
            }
            for h in hits
        ]
        return ToolResult(
            call_id="",
            tool_name="memory_recall",
            ok=True,
            output=json.dumps(payload, ensure_ascii=False),
            extra={"hit_count": len(payload)},
        )

    def _save(args: dict[str, Any]) -> ToolResult:
        layer = MemoryLayer(str(args.get("layer", MemoryLayer.SEMANTIC.value)))
        key = str(args.get("memory_key", ""))
        explicit_scope = str(args.get("scope") or "").strip()
        scope = _canonical_scope(explicit_scope, eff_default_scope)
        content = str(args["content"])
        importance = args.get("importance")
        tainted = bool(args.get("tainted", False)) or (bool(taint_provider()) if taint_provider is not None else False)
        if is_privileged_memory(layer, key):
            return ToolResult(
                call_id="",
                tool_name="memory_save",
                ok=False,
                error=("privileged_memory_denied: use memory_propose_preference with human approval for procedural/preference memories"),
            )
        if tainted and not scope.lower().startswith("mission:"):
            clean_fallback = str(tainted_fallback_scope or "").strip()
            if not explicit_scope and clean_fallback.lower().startswith("mission:"):
                scope = clean_fallback
            else:
                return ToolResult(
                    call_id="",
                    tool_name="memory_save",
                    ok=False,
                    error=(
                        "tainted_global_memory_write_denied: tainted sessions cannot write to global "
                        "or non-mission memory scope; use a mission-isolated scope (mission:<id>)"
                    ),
                )
        denied = _scope_write_denied(scope, tool_name="memory_save")
        if denied is not None:
            return denied
        raw_source_ref = str(args.get("source_ref", "agent_tool")).strip()
        if scope.lower() in {"demo_nebula", "demo_sandbox"} or scope.lower().startswith("mission:demo_"):
            return ToolResult(
                call_id="",
                tool_name="memory_save",
                ok=False,
                error=f"demo_memory_scope_reserved: cannot write agent memories into reserved demo scope {scope!r}",
            )
        if raw_source_ref.lower().startswith(("demo_nebula:", "demo_sandbox:")):
            return ToolResult(
                call_id="",
                tool_name="memory_save",
                ok=False,
                error="demo_source_ref_reserved: reserved demo source_ref prefix is forbidden for agent writes",
            )
        outcome = memory_store.remember(
            layer=layer,
            content=content,
            scope=scope,
            memory_key=key,
            importance=float(importance) if importance is not None else None,
            source_ref=raw_source_ref or "agent_tool",
            tainted=tainted,
        )
        return ToolResult(
            call_id="",
            tool_name="memory_save",
            ok=True,
            output=json.dumps(
                {
                    "memory_id": outcome.record.memory_id,
                    "deduplicated": outcome.deduplicated,
                    "verified": outcome.record.verified,
                    "temperature": outcome.record.temperature,
                    "temperature_band": classify_temperature(outcome.record.temperature).value,
                },
                ensure_ascii=False,
            ),
            extra={"memory_id": outcome.record.memory_id},
        )

    def _propose_pref(args: dict[str, Any]) -> ToolResult:
        scope = _canonical_scope(args.get("scope"), eff_default_scope)
        denied = _scope_write_denied(scope, tool_name="memory_propose_preference")
        if denied is not None:
            return denied
        raw_source_ref = str(args.get("source_ref", "agent_proposal")).strip()
        if scope.lower() in {"demo_nebula", "demo_sandbox"} or scope.lower().startswith("mission:demo_"):
            return ToolResult(
                call_id="",
                tool_name="memory_propose_preference",
                ok=False,
                error=f"demo_memory_scope_reserved: cannot propose preference inside reserved demo scope {scope!r}",
            )
        if raw_source_ref.lower().startswith(("demo_nebula:", "demo_sandbox:")):
            return ToolResult(
                call_id="",
                tool_name="memory_propose_preference",
                ok=False,
                error="demo_source_ref_reserved: reserved demo source_ref prefix is forbidden for agent proposals",
            )
        outcome = memory_store.propose_preference(
            memory_key=str(args["memory_key"]),
            content=str(args["content"]),
            scope=scope,
            source_ref=raw_source_ref or "agent_proposal",
            tainted=bool(args.get("tainted", False)) or (bool(taint_provider()) if taint_provider is not None else False),
        )
        return ToolResult(
            call_id="",
            tool_name="memory_propose_preference",
            ok=True,
            output=json.dumps(
                {
                    "memory_id": outcome.record.memory_id,
                    "status": "AWAITING_HUMAN_CONFIRMATION",
                    "verified": outcome.record.verified,
                    "temperature": outcome.record.temperature,
                },
                ensure_ascii=False,
            ),
            extra={"memory_id": outcome.record.memory_id},
        )

    registry.register(
        ToolSpec(
            name="memory_recall",
            description="Search verified personal memories ranked by relevance and temperature.",
            risk_level=ActionRiskLevel.READ_ONLY,
            input_schema={
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": {"type": "string", "minLength": 1},
                    "scopes": {"type": "array", "items": {"type": "string"}},
                    "layers": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": [m.value for m in MemoryLayer],
                        },
                    },
                    "limit": {"type": "integer", "minimum": 1, "maximum": 20},
                },
                "additionalProperties": False,
            },
        ),
        _recall,
    )
    registry.register(
        ToolSpec(
            name="memory_save",
            description="Save a non-privileged fact or note to working/episodic/semantic memory.",
            risk_level=ActionRiskLevel.REVERSIBLE_LOCAL,
            input_schema={
                "type": "object",
                "required": ["content"],
                "properties": {
                    "content": {"type": "string", "minLength": 1},
                    "layer": {
                        "type": "string",
                        "enum": [
                            MemoryLayer.WORKING.value,
                            MemoryLayer.EPISODIC.value,
                            MemoryLayer.SEMANTIC.value,
                        ],
                    },
                    "scope": {"type": "string"},
                    "memory_key": {"type": "string"},
                    "importance": {"type": "number", "minimum": 0.0, "maximum": 1.0},
                    "source_ref": {"type": "string"},
                    "tainted": {"type": "boolean"},
                },
                "additionalProperties": False,
            },
        ),
        _save,
    )
    registry.register(
        ToolSpec(
            name="memory_propose_preference",
            description=("Propose a standing procedural preference or rule requiring human approval."),
            risk_level=ActionRiskLevel.PRIVILEGED_IRREVERSIBLE,
            input_schema={
                "type": "object",
                "required": ["memory_key", "content"],
                "properties": {
                    "memory_key": {"type": "string", "minLength": 1},
                    "content": {"type": "string", "minLength": 1},
                    "scope": {"type": "string"},
                    "source_ref": {"type": "string"},
                    "tainted": {"type": "boolean"},
                },
                "additionalProperties": False,
            },
        ),
        _propose_pref,
    )
