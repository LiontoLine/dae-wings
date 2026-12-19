# ruff: noqa: RUF001
"""SQLite-backed mission event bus (`StreamEvent`, `MissionEventBus`) and cross-process writer lock."""

from __future__ import annotations

import json
import os
import sys
import threading
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from daedalus.domain.ids import utc_now
from daedalus.infrastructure.redact import redact
from daedalus.infrastructure.store.event_store import EventStore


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
        blob_store: Any | None = None,
        max_events_per_mission: int = 500,
    ) -> None:
        self._store = store
        self._blob_store = blob_store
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
            if self._store is not None and buf and after_seq < buf[0].seq - 1:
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
        """Extract complete persisted conversation turns INCLUDING prior tool calls & failures."""
        turns: list[tuple[str, str]] = []
        pending_tools: list[str] = []

        def _flush_pending_tools(note: str = "") -> None:
            nonlocal pending_tools
            parts: list[str] = []
            if pending_tools:
                parts.append("[上一轮已执行工具与结果摘要，无需重复调用]\n" + "\n".join(pending_tools[-10:]))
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
                msg = ""
                blob_sha = str(p.get("message_blob_sha256") or "").strip().lower()
                if blob_sha and self._blob_store is not None:
                    with suppress(Exception):
                        loaded = self._blob_store.get_text(blob_sha)
                        if isinstance(loaded, str) and loaded.strip():
                            msg = loaded.strip()
                if not msg:
                    msg = str(p.get("message") or "").strip()
                    attached = p.get("attached_sources")
                    if isinstance(attached, list) and attached:
                        missing_refs = [str(ref).strip() for ref in attached if str(ref).strip() and str(ref).strip() not in msg]
                        if missing_refs:
                            msg = f"{msg}\n\n" + "\n".join(missing_refs) if msg else "\n".join(missing_refs)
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
                pending_tools.append(f"- {tname} ({status}){blob_part}" + (f": {preview}" if preview else ""))
            elif etype == "session_finished":
                ans = str(p.get("answer") or "").strip()
                written = p.get("artifacts_written") or []
                chunks: list[str] = []
                if pending_tools:
                    chunks.append("[本轮已执行工具摘要]\n" + "\n".join(pending_tools[-10:]))
                    pending_tools = []
                if isinstance(written, list) and written:
                    chunks.append("[已写入产物: " + ", ".join(str(x) for x in written) + "]")
                if ans:
                    chunks.append(ans)
                if chunks:
                    turns.append(("assistant", "\n\n".join(chunks)))
            elif etype == "session_failed":
                err = str(p.get("error") or "").strip()[:220]
                _flush_pending_tools(f"[上一轮在最后一步因异常中断：{err}；请承接以上已有工具结果继续完成]" if err else "")
        if pending_tools:
            _flush_pending_tools()
        return turns[-max(1, int(max_messages)) :]

    def mission_authorized_blobs(self, mission_id: str) -> dict[str, bool]:
        """Collect all `blob_sha256 -> tainted` handles created by this mission across sessions."""
        authorized: dict[str, bool] = {}
        for evt in self.events_after(mission_id, 0):
            p = evt.payload
            if evt.event_type in {"tool_result", "approved_tool_executed"}:
                digest = str(p.get("blob_sha256") or "").strip().lower()
                if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
                    tainted = bool(p.get("tainted", False))
                    authorized[digest] = bool(authorized.get(digest, False) or tainted)
            elif evt.event_type == "user_message":
                digest = str(p.get("message_blob_sha256") or "").strip().lower()
                if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
                    authorized[digest] = bool(authorized.get(digest, False))
            elif evt.event_type == "session_finished":
                digest = str(p.get("answer_blob_sha256") or "").strip().lower()
                if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
                    tainted = bool(p.get("tainted", False))
                    authorized[digest] = bool(authorized.get(digest, False) or tainted)
        return authorized


class _WorkspaceWriterLock:
    """Cross-platform non-blocking advisory OS lock establishing single-writer ownership per workspace."""

    def __init__(self, lock_path: Path, *, instance_id: str) -> None:
        self.lock_path = lock_path
        self.instance_id = instance_id
        self._fp: Any | None = None
        self.acquired = False

    def try_acquire(self) -> bool:
        if self.acquired:
            return True
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fp = self.lock_path.open("a+", encoding="utf-8")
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
        with suppress(OSError):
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
                with suppress(OSError):
                    if sys.platform == "win32":
                        import msvcrt

                        fp.seek(0)
                        msvcrt.locking(fp.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
        finally:
            with suppress(OSError):
                fp.close()

    def __del__(self) -> None:
        self.release()
