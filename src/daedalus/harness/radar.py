"""Task- and deliverable-oriented Local/Remote Git & Local Agent Activity Radar.

Maintains its own SQLite WAL store at `<workspace_root>/radar/radar.db` (never touching
the core schema v9 tables) to capture concise, outcome-focused work signals:
- Local Git working-tree WIP (`running`), commits (`completed`), and unpushed heads (`pending_sync`).
- Remote Git unpulled commits (`attention`) and remote branch updates (`completed`).
- Local AI agent session task summaries, status, and produced/edited deliverables (`local_agent`).
- Cross-source daily reports defaulting to yesterday (`resolve_report_day("yesterday")`).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import threading
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import DaedalusError

_SOURCE_KINDS = frozenset({"git_repo", "agent_dir", "custom_feed"})
_ITEM_SOURCE_KINDS = frozenset({"local_git", "remote_git", "local_agent", "dots_mission"})
_ITEM_STATUSES = frozenset({"running", "completed", "pending_sync", "attention"})

_NOISE_DIR_PREFIXES = (
    ".daedalus/",
    ".git/",
    "__pycache__/",
    "node_modules/",
    ".pytest_cache/",
    ".mypy_cache/",
    ".ruff_cache/",
    ".venv/",
    "venv/",
)
_NOISE_FILENAMES = frozenset({".DS_Store", "Thumbs.db"})
_NOISE_SUFFIXES = (".pyc", ".pyo", ".swp", ".tmp")
_WRITE_TOOL_HINTS = (
    "write_file",
    "edit_file",
    "apply_edits",
    "create_file",
    "replace_file",
    "multi_edit",
    "fs_write",
    "coding_repo",
    "write",
    "edit",
)

_TAG_BLOCK_RE = re.compile(
    r"<(?:CONTEXT_SUMMARY|ADDITIONAL_METADATA|SYSTEM_MESSAGE|environment_context|instructions)>.*?</(?:CONTEXT_SUMMARY|ADDITIONAL_METADATA|SYSTEM_MESSAGE|environment_context|instructions)>",
    re.DOTALL | re.IGNORECASE,
)
_XML_TAG_RE = re.compile(r"</?[A-Za-z0-9_:-]+(?:\s+[^>]*)?>")
_WS_RE = re.compile(r"\s+")


class RadarError(DaedalusError):
    """Raised on invalid radar source, filter, or report request."""

    code = "radar_error"


class RadarNotFoundError(RadarError):
    """Raised when a radar source or captured item does not exist."""

    code = "radar_not_found"


def local_day_iso(offset_days: int = 0) -> str:
    """Return local calendar date YYYY-MM-DD shifted by `offset_days`."""
    return (datetime.now().astimezone().date() + timedelta(days=offset_days)).isoformat()


def resolve_report_day(day: str = "") -> str:
    """Resolve '' / 'yesterday' / 'today' / YYYY-MM-DD into canonical YYYY-MM-DD."""
    raw = str(day or "").strip()
    low = raw.lower()
    if low in ("", "yesterday"):
        return local_day_iso(-1)
    if low == "today":
        return local_day_iso(0)
    try:
        return date.fromisoformat(raw).isoformat()
    except ValueError as error:
        raise RadarError(f"无效日期格式：{raw!r}，请使用 YYYY-MM-DD、yesterday 或 today") from error


def _short_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _to_local_day_and_utc_iso(iso_text: str) -> tuple[str, str]:
    raw = str(iso_text or "").strip()
    if not raw:
        now_local = datetime.now().astimezone()
        return now_local.date().isoformat(), now_local.astimezone(UTC).isoformat().replace("+00:00", "Z")
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.now().astimezone().tzinfo or UTC)
        return (
            dt.astimezone().date().isoformat(),
            dt.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        )
    except ValueError:
        return local_day_iso(0), utc_now()


def _is_noise_rel_path(path_text: str) -> bool:
    norm = str(path_text or "").strip().strip('"').replace("\\", "/")
    while norm.startswith("./") or norm.startswith("/"):
        norm = norm[2:] if norm.startswith("./") else norm[1:]
    if not norm:
        return True
    name = norm.rsplit("/", 1)[-1]
    if name in _NOISE_FILENAMES or norm.endswith(_NOISE_SUFFIXES):
        return True
    return any(norm.startswith(prefix) or f"/{prefix}" in norm for prefix in _NOISE_DIR_PREFIXES)


def _strip_prompt_noise(text: str) -> str:
    cleaned = _TAG_BLOCK_RE.sub(" ", str(text or ""))
    cleaned = cleaned.replace("<USER_REQUEST>", " ").replace("</USER_REQUEST>", " ")
    cleaned = _XML_TAG_RE.sub(" ", cleaned)
    return _WS_RE.sub(" ", cleaned).strip()


def _clean_snippet(text: str, max_len: int = 160) -> str:
    compact = _WS_RE.sub(" ", str(text or "")).strip()
    if len(compact) <= max_len:
        return compact
    return compact[: max(1, max_len - 1)].rstrip() + "…"


def _parse_shortstat(stat_text: str) -> tuple[int, int]:
    ins = 0
    dels = 0
    m_ins = re.search(r"(\d+)\s+insertion", stat_text)
    m_del = re.search(r"(\d+)\s+deletion", stat_text)
    if m_ins:
        ins = int(m_ins.group(1))
    if m_del:
        dels = int(m_del.group(1))
    return ins, dels


def _run_git(repo_path: Path, args: list[str], *, timeout: int = 8) -> tuple[int, str, str]:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_path), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"git {' '.join(args[:2])} timed out ({timeout}s)"
    except OSError as error:
        return 127, "", str(error)


def _parse_git_log_records(raw_out: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for chunk in raw_out.split("\x1e"):
        part = chunk.strip()
        if not part:
            continue
        fields = part.split("\x1f")
        if len(fields) < 5:
            continue
        sha = fields[0].strip()
        if len(sha) < 7:
            continue
        author_iso = fields[1].strip()
        author = fields[2].strip() or "unknown"
        subject = fields[3].strip() or sha[:8]
        body = fields[4].strip()
        numstat_block = fields[5] if len(fields) > 5 else ""

        files: list[str] = []
        ins_total = 0
        del_total = 0
        for line in numstat_block.splitlines():
            cols = line.split("\t")
            if len(cols) < 3:
                continue
            path_part = cols[2].strip()
            if "=>" in path_part:
                # Handle `{old => new}` or `old => new` rename formats cleanly
                path_part = re.sub(r"\{[^{}]*=>\s*([^{}]*)\}", r"\1", path_part)
                if " => " in path_part:
                    path_part = path_part.split(" => ", 1)[1].strip()
            if _is_noise_rel_path(path_part):
                continue
            files.append(path_part)
            if cols[0].isdigit():
                ins_total += int(cols[0])
            if cols[1].isdigit():
                del_total += int(cols[1])

        if not files:
            continue
        day_iso, utc_ts = _to_local_day_and_utc_iso(author_iso)
        first_body = ""
        for bline in body.splitlines():
            s = bline.strip()
            if s:
                first_body = s
                break
        records.append(
            {
                "sha": sha,
                "day_iso": day_iso,
                "observed_at": utc_ts,
                "author": author,
                "subject": _clean_snippet(subject, 120),
                "body_line": _clean_snippet(first_body, 140),
                "files": files,
                "ins": ins_total,
                "dels": del_total,
            }
        )
    return records


def _extract_text_fragments(value: Any, *, max_depth: int = 5) -> list[str]:
    if max_depth <= 0 or value is None:
        return []
    if isinstance(value, str):
        s = value.strip()
        return [s] if s else []
    if isinstance(value, list):
        out: list[str] = []
        for item in value[:20]:
            out.extend(_extract_text_fragments(item, max_depth=max_depth - 1))
        return out
    if isinstance(value, dict):
        # Skip tool outputs / thinking blocks so summaries reflect actual task intent & results
        kind = str(value.get("type") or "").lower()
        if kind in {"tool_use", "tool_result", "thinking", "function_call", "function_response"}:
            return []
        if "text" in value and isinstance(value["text"], str):
            t = value["text"].strip()
            return [t] if t else []
        out = []
        for key in ("content", "parts", "message", "payload"):
            if key in value:
                out.extend(_extract_text_fragments(value[key], max_depth=max_depth - 1))
        return out
    return []


def _collect_paths_from_obj(value: Any, bucket: list[str], *, max_depth: int = 5) -> None:
    if max_depth <= 0 or value is None:
        return
    if isinstance(value, list):
        for item in value[:24]:
            _collect_paths_from_obj(item, bucket, max_depth=max_depth - 1)
        return
    if isinstance(value, dict):
        for key in ("Path", "path", "file_path", "target_file", "TargetFile", "filepath"):
            raw = value.get(key)
            if isinstance(raw, str) and raw.strip():
                p = raw.strip()
                if not _is_noise_rel_path(p) and p not in bucket:
                    bucket.append(p)
        for key in ("arguments", "input", "edits", "args", "Arguments"):
            if key in value:
                _collect_paths_from_obj(value[key], bucket, max_depth=max_depth - 1)


def _extract_tool_events_and_deliverables(
    entry: dict[str, Any],
    deliverables: list[str],
    *,
    max_depth: int = 5,
) -> bool:
    """Return True if entry contains tool activity; append any file deliverables found."""
    has_tool = False
    if max_depth <= 0 or not isinstance(entry, dict):
        return False

    etype = str(entry.get("type") or entry.get("kind") or "").lower()
    if etype in {"tool_use", "function_call", "tool_call", "response_item"}:
        has_tool = True

    name_cand = str(
        entry.get("name") or entry.get("tool_name") or (entry.get("function") or {}).get("name", "")
        if isinstance(entry.get("function"), dict)
        else entry.get("name") or entry.get("tool_name") or ""
    ).lower()
    if any(hint in name_cand for hint in _WRITE_TOOL_HINTS):
        _collect_paths_from_obj(entry, deliverables)
        has_tool = True
    elif name_cand:
        has_tool = True

    for key in ("tool_calls", "toolCalls", "content", "parts", "message", "payload"):
        sub = entry.get(key)
        if isinstance(sub, list):
            for item in sub[:24]:
                if isinstance(item, dict) and _extract_tool_events_and_deliverables(item, deliverables, max_depth=max_depth - 1):
                    has_tool = True
        elif isinstance(sub, dict) and _extract_tool_events_and_deliverables(sub, deliverables, max_depth=max_depth - 1):
            has_tool = True
    return has_tool


def _parse_agent_jsonl_summary(path: Path, *, now_ts: float) -> dict[str, Any] | None:
    """Bounded read of a local agent transcript/session JSONL into a task summary."""
    try:
        stat = path.stat()
    except OSError:
        return None
    if stat.st_size < 32:
        return None

    try:
        with path.open("rb") as fh:
            if stat.st_size <= 96_000:
                raw_bytes = fh.read()
            else:
                head = fh.read(32_768)
                fh.seek(-65_536, os.SEEK_END)
                tail = fh.read(65_536)
                raw_bytes = head + b"\n" + tail
    except OSError:
        return None

    text = raw_bytes.decode("utf-8", errors="replace")
    user_prompts: list[str] = []
    assistant_msgs: list[str] = []
    deliverables: list[str] = []
    last_role = ""
    last_has_tool = False
    last_status = ""

    for line in text.splitlines():
        raw_line = line.strip()
        if not raw_line or not raw_line.startswith("{"):
            continue
        try:
            obj = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue

        msg = obj.get("message") if isinstance(obj.get("message"), dict) else {}
        payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
        role = str(obj.get("role") or obj.get("author") or msg.get("role") or payload.get("role") or obj.get("type") or "").lower()
        status_hint = str(obj.get("status") or payload.get("status") or "").lower()
        if status_hint:
            last_status = status_hint

        has_tool = _extract_tool_events_and_deliverables(obj, deliverables)
        frags = _extract_text_fragments(msg if msg else (payload if payload else obj))
        joined = _strip_prompt_noise(" ".join(frags))

        if role in {"user", "human"}:
            if joined:
                user_prompts.append(joined)
            last_role = "user"
            last_has_tool = False
        elif role in {"assistant", "model"}:
            if joined:
                assistant_msgs.append(joined)
            last_role = "assistant"
            last_has_tool = has_tool
        elif has_tool:
            last_role = "tool"
            last_has_tool = True

    first_prompt = user_prompts[0] if user_prompts else ""
    latest_prompt = user_prompts[-1] if user_prompts else ""
    chosen_prompt = latest_prompt if len(latest_prompt) >= 8 else first_prompt
    if not chosen_prompt and not deliverables:
        return None
    if len(chosen_prompt) < 8 and not deliverables:
        return None

    # Deduplicate deliverables while preserving basenames cleanly
    short_delivs: list[str] = []
    for d in deliverables:
        label = Path(d).name or d
        if label not in short_delivs:
            short_delivs.append(label)
        if len(short_delivs) >= 8:
            break

    age_sec = max(0.0, now_ts - stat.st_mtime)
    is_running = age_sec <= 240.0 and (last_status in {"running", "in_progress", "pending"} or last_role in {"user", "tool"} or last_has_tool)

    dt_local = datetime.fromtimestamp(stat.st_mtime).astimezone()
    day_iso = dt_local.date().isoformat()
    observed_at = dt_local.astimezone(UTC).isoformat().replace("+00:00", "Z")

    last_reply = assistant_msgs[-1] if assistant_msgs else ""
    title = _clean_snippet(chosen_prompt or (short_delivs[0] if short_delivs else path.parent.name), 78)
    summary = _clean_snippet(last_reply, 180) if last_reply else _clean_snippet(chosen_prompt, 140)
    if is_running:
        outcome = f"进行中 · 已产出 {'、'.join(short_delivs[:3])}" if short_delivs else "进行中 · 正在执行任务"
    elif short_delivs:
        outcome = f"已完成 · 产出/修改 {len(short_delivs)} 项（{'、'.join(short_delivs[:3])}）"
    elif last_reply:
        outcome = _clean_snippet(last_reply, 90)
    else:
        outcome = "已完成对话任务"

    rel_hint = (
        path.parents[2].name
        if path.name == "transcript.jsonl" and ".system_generated" in path.parts and len(path.parents) >= 3
        else (path.stem if path.parent.name in {"logs", "sessions"} else path.parent.name)
    )
    return {
        "title": title,
        "summary": summary,
        "outcome": outcome,
        "status": "running" if is_running else "completed",
        "deliverables": short_delivs,
        "day_iso": day_iso,
        "observed_at": observed_at,
        "rel_hint": rel_hint,
    }


def _parse_generic_agent_file_summary(path: Path, *, now_ts: float) -> dict[str, Any] | None:
    """Bounded read of generic `.json` or `.md` local agent session logs into a task summary."""
    try:
        stat = path.stat()
    except OSError:
        return None
    if stat.st_size < 12 or stat.st_size > 2_000_000:
        return None
    try:
        raw = path.read_bytes()[:65_536]
    except OSError:
        return None
    if b"\x00" in raw:
        return None
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return None

    dt_local = datetime.fromtimestamp(stat.st_mtime).astimezone()
    day_iso = dt_local.date().isoformat()
    observed_at = dt_local.astimezone(UTC).isoformat().replace("+00:00", "Z")
    age_sec = max(0.0, now_ts - stat.st_mtime)

    suffix = path.suffix.lower()
    if suffix == ".json":
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return None
        if not isinstance(obj, dict):
            return None
        raw_title = str(obj.get("title") or obj.get("task") or obj.get("objective") or obj.get("prompt") or "").strip()
        raw_summary = str(obj.get("summary") or obj.get("outcome") or obj.get("result") or obj.get("answer") or "").strip()
        status_hint = str(obj.get("status") or obj.get("state") or "").strip().lower()
        deliverables: list[str] = []
        raw_delivs = obj.get("deliverables") or obj.get("files") or obj.get("artifacts") or ()
        if isinstance(raw_delivs, list):
            for d in raw_delivs[:8]:
                s = str(d).strip()
                if s:
                    deliverables.append(Path(s).name or s)
        if not raw_title and isinstance(obj.get("messages"), list):
            for msg in obj["messages"]:
                if isinstance(msg, dict) and str(msg.get("role") or "").lower() in {"user", "human"}:
                    frags = _extract_text_fragments(msg)
                    raw_title = _strip_prompt_noise(" ".join(frags))
                    if raw_title:
                        break
        if not raw_summary and isinstance(obj.get("messages"), list):
            for msg in reversed(obj["messages"]):
                if isinstance(msg, dict) and str(msg.get("role") or "").lower() in {"assistant", "model"}:
                    frags = _extract_text_fragments(msg)
                    raw_summary = _strip_prompt_noise(" ".join(frags))
                    if raw_summary:
                        break
        if not raw_title and not raw_summary and not deliverables:
            return None
        is_running = age_sec <= 240.0 and status_hint in {"running", "in_progress", "pending"}
        title = _clean_snippet(raw_title or path.stem, 78)
        summary = _clean_snippet(raw_summary or raw_title, 180)
        outcome = (
            f"进行中 · {summary[:80]}"
            if is_running
            else (
                f"已完成 · 产出 {len(deliverables)} 项（{'、'.join(deliverables[:3])}）"
                if deliverables
                else (_clean_snippet(raw_summary, 90) or "已记录会话")
            )
        )
        return {
            "title": title,
            "summary": summary,
            "outcome": outcome,
            "status": "running" if is_running else ("failed" if status_hint in {"failed", "error"} else "completed"),
            "deliverables": deliverables,
            "day_iso": day_iso,
            "observed_at": observed_at,
            "rel_hint": path.stem,
        }

    if suffix in {".md", ".markdown"}:
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if not lines:
            return None
        heading = ""
        body_lines: list[str] = []
        for ln in lines:
            if not heading and ln.startswith("#"):
                heading = ln.lstrip("#").strip()
            else:
                body_lines.append(ln)
            if len(body_lines) >= 4:
                break
        title = _clean_snippet(heading or path.stem, 78)
        summary = _clean_snippet(" ".join(body_lines) or title, 180)
        return {
            "title": title,
            "summary": summary,
            "outcome": _clean_snippet(summary, 90) or "本地 Agent 笔记记录",
            "status": "completed",
            "deliverables": [path.name],
            "day_iso": day_iso,
            "observed_at": observed_at,
            "rel_hint": path.stem,
        }
    return None


class ActivityRadar:
    """Task- & deliverable-oriented capture store for Git & Local Agent sessions."""

    def __init__(
        self,
        workspace_root: Path,
        *,
        scrubber: Callable[[str], str] | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self._scrub = scrubber or (lambda s: s)
        self._radar_dir = self.workspace_root / "radar"
        self._radar_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(self._radar_dir, 0o700)
        self._db_path = self._radar_dir / "radar.db"
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self._db_path), timeout=5.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = NORMAL")
        self._conn.execute("PRAGMA busy_timeout = 5000")
        self._init_schema()
        if os.name == "posix":
            for target in (
                self._db_path,
                self._db_path.with_name(self._db_path.name + "-wal"),
                self._db_path.with_name(self._db_path.name + "-shm"),
            ):
                if target.is_file():
                    with contextlib.suppress(OSError):
                        os.chmod(target, 0o600)

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS radar_sources (
                    source_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL CHECK (kind IN ('git_repo', 'agent_dir', 'custom_feed')),
                    label TEXT NOT NULL,
                    path TEXT NOT NULL DEFAULT '',
                    agent_type TEXT NOT NULL DEFAULT 'auto',
                    fetch_remote INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_scanned_at TEXT NOT NULL DEFAULT '',
                    last_error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS radar_items (
                    item_id TEXT PRIMARY KEY,
                    source_id TEXT NOT NULL,
                    source_kind TEXT NOT NULL
                        CHECK (source_kind IN ('local_git', 'remote_git', 'local_agent', 'dots_mission')),
                    source_label TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL
                        CHECK (status IN ('running', 'completed', 'pending_sync', 'attention')),
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL DEFAULT '',
                    outcome TEXT NOT NULL DEFAULT '',
                    deliverables_json TEXT NOT NULL DEFAULT '[]',
                    ref_id TEXT NOT NULL DEFAULT '',
                    workspace_path TEXT NOT NULL DEFAULT '',
                    day_iso TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    dismissed INTEGER NOT NULL DEFAULT 0,
                    promoted_mission_id TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute("CREATE INDEX IF NOT EXISTS radar_items_day_idx ON radar_items (day_iso, dismissed, status, observed_at)")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _scrub_clean(self, value: str, max_len: int = 240) -> str:
        return _clean_snippet(self._scrub(str(value or "")), max_len)

    # ------------------------------------------------------------------ sources CRUD
    @staticmethod
    def _row_to_source(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "source_id": str(row["source_id"]),
            "kind": str(row["kind"]),
            "label": str(row["label"]),
            "path": str(row["path"]),
            "agent_type": str(row["agent_type"]),
            "fetch_remote": bool(row["fetch_remote"]),
            "enabled": bool(row["enabled"]),
            "last_scanned_at": str(row["last_scanned_at"] or ""),
            "last_error": str(row["last_error"] or ""),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    @staticmethod
    def _row_to_item(row: sqlite3.Row) -> dict[str, Any]:
        try:
            deliverables = json.loads(str(row["deliverables_json"] or "[]"))
            if not isinstance(deliverables, list):
                deliverables = []
        except json.JSONDecodeError:
            deliverables = []
        return {
            "item_id": str(row["item_id"]),
            "source_id": str(row["source_id"]),
            "source_kind": str(row["source_kind"]),
            "source_label": str(row["source_label"]),
            "status": str(row["status"]),
            "title": str(row["title"]),
            "summary": str(row["summary"]),
            "outcome": str(row["outcome"]),
            "deliverables": [str(x) for x in deliverables[:12]],
            "ref_id": str(row["ref_id"]),
            "workspace_path": str(row["workspace_path"]),
            "day_iso": str(row["day_iso"]),
            "observed_at": str(row["observed_at"]),
            "dismissed": bool(row["dismissed"]),
            "promoted_mission_id": str(row["promoted_mission_id"] or ""),
            "updated_at": str(row["updated_at"]),
        }

    def list_sources(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM radar_sources ORDER BY created_at ASC").fetchall()
        return [self._row_to_source(r) for r in rows]

    def get_source(self, source_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM radar_sources WHERE source_id = ?",
                (source_id,),
            ).fetchone()
        return self._row_to_source(row) if row is not None else None

    def add_source(
        self,
        *,
        kind: str,
        label: str = "",
        path: str = "",
        agent_type: str = "auto",
        fetch_remote: bool = False,
        enabled: bool = True,
    ) -> dict[str, Any]:
        kind_clean = str(kind or "").strip()
        if kind_clean not in _SOURCE_KINDS:
            raise RadarError(f"不支持的监控源类型：{kind_clean!r}")

        resolved_path = ""
        if kind_clean in {"git_repo", "agent_dir"}:
            raw_path = str(path or "").strip()
            if not raw_path or "\x00" in raw_path:
                raise RadarError("监控路径不能为空")
            target = Path(raw_path).expanduser().resolve()
            if not target.is_dir():
                raise RadarError(f"目录不存在：{target}")
            if kind_clean == "git_repo":
                rc, out, _ = _run_git(target, ["rev-parse", "--is-inside-work-tree"])
                if rc != 0 or out.strip().lower() != "true":
                    raise RadarError(f"该目录不是 Git 仓库：{target}")
            resolved_path = str(target)

        clean_label = self._scrub_clean(
            label.strip() or (Path(resolved_path).name if resolved_path else "自定义源"),
            80,
        )
        now = utc_now()
        with self._lock, self._conn:
            if resolved_path:
                existing = self._conn.execute(
                    "SELECT * FROM radar_sources WHERE kind = ? AND path = ?",
                    (kind_clean, resolved_path),
                ).fetchone()
                if existing is not None:
                    self._conn.execute(
                        """
                        UPDATE radar_sources
                        SET label = ?, agent_type = ?, fetch_remote = ?, enabled = ?, updated_at = ?
                        WHERE source_id = ?
                        """,
                        (
                            clean_label,
                            str(agent_type or "auto"),
                            1 if fetch_remote else 0,
                            1 if enabled else 0,
                            now,
                            str(existing["source_id"]),
                        ),
                    )
                    updated = self._conn.execute(
                        "SELECT * FROM radar_sources WHERE source_id = ?",
                        (str(existing["source_id"]),),
                    ).fetchone()
                    assert updated is not None
                    return self._row_to_source(updated)

            source_id = new_id("rsrc")
            self._conn.execute(
                """
                INSERT INTO radar_sources (
                    source_id, kind, label, path, agent_type, fetch_remote,
                    enabled, last_scanned_at, last_error, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, '', '', ?, ?)
                """,
                (
                    source_id,
                    kind_clean,
                    clean_label,
                    resolved_path,
                    str(agent_type or "auto"),
                    1 if fetch_remote else 0,
                    1 if enabled else 0,
                    now,
                    now,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM radar_sources WHERE source_id = ?",
                (source_id,),
            ).fetchone()
        assert row is not None
        return self._row_to_source(row)

    def update_source(
        self,
        source_id: str,
        *,
        enabled: bool | None = None,
        fetch_remote: bool | None = None,
        label: str | None = None,
    ) -> dict[str, Any]:
        existing = self.get_source(source_id)
        if existing is None:
            raise RadarNotFoundError(f"未找到监控源：{source_id!r}")
        next_enabled = existing["enabled"] if enabled is None else bool(enabled)
        next_remote = existing["fetch_remote"] if fetch_remote is None else bool(fetch_remote)
        next_label = existing["label"] if label is None else (self._scrub_clean(label.strip(), 80) or existing["label"])
        now = utc_now()
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE radar_sources
                SET enabled = ?, fetch_remote = ?, label = ?, updated_at = ?
                WHERE source_id = ?
                """,
                (1 if next_enabled else 0, 1 if next_remote else 0, next_label, now, source_id),
            )
        refreshed = self.get_source(source_id)
        assert refreshed is not None
        return refreshed

    def delete_source(self, source_id: str) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM radar_sources WHERE source_id = ?",
                (source_id,),
            )
            self._conn.execute("DELETE FROM radar_items WHERE source_id = ?", (source_id,))
        return cur.rowcount > 0

    def discover_local_candidates(
        self,
        *,
        extra_roots: list[Path] | None = None,
        auto_add: bool = False,
    ) -> list[dict[str, Any]]:
        """Explicitly discover common local Git repos and Agent directories without auto-mutating."""
        existing = {(s["kind"], s["path"]) for s in self.list_sources()}
        candidates: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()

        def _consider_git(candidate_dir: Path, label_hint: str = "") -> None:
            try:
                resolved = candidate_dir.expanduser().resolve()
            except OSError:
                return
            if not resolved.is_dir() or not (resolved / ".git").exists():
                return
            key = ("git_repo", str(resolved))
            if key in seen:
                return
            seen.add(key)
            candidates.append(
                {
                    "kind": "git_repo",
                    "label": label_hint or resolved.name,
                    "path": str(resolved),
                    "agent_type": "auto",
                    "already_added": key in existing,
                }
            )

        def _consider_agent(candidate_dir: Path, agent_type: str, label: str) -> None:
            try:
                resolved = candidate_dir.expanduser().resolve()
            except OSError:
                return
            if not resolved.is_dir():
                return
            key = ("agent_dir", str(resolved))
            if key in seen:
                return
            seen.add(key)
            candidates.append(
                {
                    "kind": "agent_dir",
                    "label": label,
                    "path": str(resolved),
                    "agent_type": agent_type,
                    "already_added": key in existing,
                }
            )

        _consider_git(self.workspace_root.parent)
        _consider_git(Path.cwd())
        for extra in extra_roots or ():
            _consider_git(extra)

        home = Path.home()
        _consider_agent(home / ".gemini" / "antigravity-cli" / "brain", "antigravity", "Antigravity CLI 会话")
        _consider_agent(home / ".claude" / "projects", "claude_code", "Claude Code 会话")
        _consider_agent(home / ".codex" / "sessions", "codex", "Codex CLI 会话")

        if auto_add:
            for item in candidates:
                if not item["already_added"]:
                    self.add_source(
                        kind=item["kind"],
                        label=item["label"],
                        path=item["path"],
                        agent_type=item["agent_type"],
                        fetch_remote=(item["kind"] == "git_repo"),
                    )
                    item["already_added"] = True
        return candidates

    # ------------------------------------------------------------------ items CRUD / capture
    def _upsert_item(
        self,
        *,
        item_id: str,
        source_id: str,
        source_kind: str,
        source_label: str,
        status: str,
        title: str,
        summary: str,
        outcome: str,
        deliverables: list[str],
        ref_id: str,
        workspace_path: str,
        day_iso: str,
        observed_at: str,
    ) -> None:
        if source_kind not in _ITEM_SOURCE_KINDS:
            raise RadarError(f"invalid source_kind: {source_kind}")
        if status not in _ITEM_STATUSES:
            raise RadarError(f"invalid status: {status}")

        safe_title = self._scrub_clean(title, 120) or "未命名动态"
        safe_summary = self._scrub_clean(summary, 220)
        safe_outcome = self._scrub_clean(outcome, 160)
        safe_delivs = [self._scrub_clean(d, 100) for d in deliverables[:8] if str(d).strip()]
        now = utc_now()

        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO radar_items (
                    item_id, source_id, source_kind, source_label, status,
                    title, summary, outcome, deliverables_json, ref_id,
                    workspace_path, day_iso, observed_at, dismissed, promoted_mission_id, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?)
                ON CONFLICT(item_id) DO UPDATE SET
                    source_label = excluded.source_label,
                    status = excluded.status,
                    title = excluded.title,
                    summary = excluded.summary,
                    outcome = excluded.outcome,
                    deliverables_json = excluded.deliverables_json,
                    ref_id = excluded.ref_id,
                    workspace_path = excluded.workspace_path,
                    day_iso = excluded.day_iso,
                    observed_at = excluded.observed_at,
                    updated_at = excluded.updated_at
                """,
                (
                    item_id,
                    source_id,
                    source_kind,
                    self._scrub_clean(source_label, 80),
                    status,
                    safe_title,
                    safe_summary,
                    safe_outcome,
                    json.dumps(safe_delivs, ensure_ascii=False),
                    ref_id[:80],
                    workspace_path[:512],
                    day_iso[:10],
                    observed_at,
                    now,
                ),
            )

    def ingest_item(
        self,
        *,
        title: str,
        summary: str = "",
        status: str = "completed",
        outcome: str = "",
        deliverables: list[str] | tuple[str, ...] = (),
        source_kind: str = "local_agent",
        source_label: str = "本机上报",
        ref_id: str = "",
        workspace_path: str = "",
        day_iso: str = "",
    ) -> dict[str, Any]:
        """Explicitly ingest a task-oriented event from local scripts/hooks or other agents."""
        clean_title = str(title or "").strip()
        if not clean_title:
            raise RadarError("上报任务标题不能为空")
        if source_kind not in _ITEM_SOURCE_KINDS:
            raise RadarError(f"unsupported source_kind: {source_kind!r}")
        if status not in _ITEM_STATUSES:
            raise RadarError(f"unsupported status: {status!r}")

        obs_day = resolve_report_day(day_iso) if day_iso.strip() else local_day_iso(0)
        obs_at = utc_now()
        item_key = ref_id.strip() or _short_hash(f"{source_kind}:{source_label}:{clean_title}:{obs_day}")
        item_id = f"ingest:{item_key}"
        self._upsert_item(
            item_id=item_id,
            source_id="custom_ingest",
            source_kind=source_kind,
            source_label=source_label or "本机上报",
            status=status,
            title=clean_title,
            summary=summary,
            outcome=outcome or ("进行中" if status == "running" else "已完成"),
            deliverables=list(deliverables),
            ref_id=ref_id.strip(),
            workspace_path=workspace_path.strip(),
            day_iso=obs_day,
            observed_at=obs_at,
        )
        item = self.get_item(item_id)
        assert item is not None
        return item

    def get_item(self, item_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM radar_items WHERE item_id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_item(row) if row is not None else None

    def update_item_status_by_ref(
        self,
        ref_id: str,
        *,
        status: str,
        outcome: str = "",
    ) -> bool:
        """Synchronize an ingested radar card status with its authoritative backend item state."""
        clean_ref = str(ref_id or "").strip()
        if not clean_ref:
            return False
        if status not in _ITEM_STATUSES:
            raise RadarError(f"unsupported status: {status!r}")
        item_id = f"ingest:{clean_ref}"
        now = utc_now()
        with self._lock, self._conn:
            if outcome.strip():
                cur = self._conn.execute(
                    "UPDATE radar_items SET status = ?, outcome = ?, updated_at = ? WHERE item_id = ?",
                    (status, self._scrub_clean(outcome, 160), now, item_id),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE radar_items SET status = ?, updated_at = ? WHERE item_id = ?",
                    (status, now, item_id),
                )
            return int(cur.rowcount or 0) > 0

    def list_items(
        self,
        *,
        day_iso: str = "",
        source_kind: str = "",
        status: str = "",
        include_dismissed: bool = False,
        limit: int = 80,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if not include_dismissed:
            clauses.append("dismissed = 0")
        if day_iso.strip():
            clauses.append("day_iso = ?")
            params.append(day_iso.strip()[:10])
        if source_kind.strip():
            clauses.append("source_kind = ?")
            params.append(source_kind.strip())
        if status.strip():
            clauses.append("status = ?")
            params.append(status.strip())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT * FROM radar_items
            {where_sql}
            ORDER BY
                CASE status
                    WHEN 'running' THEN 0
                    WHEN 'attention' THEN 1
                    WHEN 'pending_sync' THEN 2
                    ELSE 3
                END ASC,
                observed_at DESC
            LIMIT ?
        """
        params.append(max(1, min(500, int(limit))))
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_item(r) for r in rows]

    def dismiss_item(self, item_id: str, *, dismissed: bool = True) -> dict[str, Any]:
        existing = self.get_item(item_id)
        if existing is None:
            raise RadarNotFoundError(f"未找到雷达条目：{item_id!r}")
        now = utc_now()
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE radar_items SET dismissed = ?, updated_at = ? WHERE item_id = ?",
                (1 if dismissed else 0, now, item_id),
            )
        refreshed = self.get_item(item_id)
        assert refreshed is not None
        return refreshed

    def mark_promoted(self, item_id: str, mission_id: str) -> dict[str, Any]:
        existing = self.get_item(item_id)
        if existing is None:
            raise RadarNotFoundError(f"未找到雷达条目：{item_id!r}")
        now = utc_now()
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE radar_items SET promoted_mission_id = ?, updated_at = ? WHERE item_id = ?",
                (mission_id, now, item_id),
            )
        refreshed = self.get_item(item_id)
        assert refreshed is not None
        return refreshed

    # ------------------------------------------------------------------ scanning
    def scan(self, *, include_remote: bool = False, lookback_days: int = 7) -> dict[str, Any]:
        sources = self.list_sources()
        scanned_sources = 0
        errors: list[dict[str, str]] = []
        cutoff_days = max(1, min(30, int(lookback_days)))

        for src in sources:
            if not src["enabled"]:
                continue
            scanned_sources += 1
            err_msg = ""
            try:
                if src["kind"] == "git_repo":
                    err_msg = self._scan_git_source(
                        src,
                        include_remote=include_remote,
                        lookback_days=cutoff_days,
                    )
                elif src["kind"] == "agent_dir":
                    err_msg = self._scan_agent_dir_source(src, lookback_days=cutoff_days)
            except Exception as exc:  # noqa: BLE001 - isolate failing source without aborting others
                err_msg = self._scrub_clean(str(exc), 180)

            now = utc_now()
            with self._lock, self._conn:
                self._conn.execute(
                    "UPDATE radar_sources SET last_scanned_at = ?, last_error = ?, updated_at = ? WHERE source_id = ?",
                    (now, err_msg, now, src["source_id"]),
                )
            if err_msg:
                errors.append({"source_id": src["source_id"], "label": src["label"], "error": err_msg})

        return {
            "scanned_sources": scanned_sources,
            "include_remote": bool(include_remote),
            "errors": errors,
        }

    def _scan_git_source(
        self,
        src: dict[str, Any],
        *,
        include_remote: bool,
        lookback_days: int,
    ) -> str:
        repo = Path(src["path"])
        if not repo.is_dir():
            return f"仓库目录不存在：{repo}"

        source_id = src["source_id"]
        label = src["label"]
        err_parts: list[str] = []

        rc_br, out_br, _ = _run_git(repo, ["rev-parse", "--abbrev-ref", "HEAD"])
        branch = (out_br.strip() if rc_br == 0 else "") or "HEAD"

        # 1. Consolidated WIP in working tree
        rc_st, out_st, _ = _run_git(repo, ["status", "--porcelain=v1", "-uall"])
        wip_files: list[str] = []
        if rc_st == 0 and out_st.strip():
            for line in out_st.splitlines():
                if len(line) < 4:
                    continue
                raw_path = line[3:].strip()
                if " -> " in raw_path:
                    raw_path = raw_path.split(" -> ", 1)[1].strip()
                raw_path = raw_path.strip('"')
                if not _is_noise_rel_path(raw_path) and raw_path not in wip_files:
                    wip_files.append(raw_path)

        active_wip_id = f"git_wip:{source_id}:{branch}"
        if wip_files:
            _, u_stat, _ = _run_git(repo, ["diff", "--shortstat"])
            _, c_stat, _ = _run_git(repo, ["diff", "--cached", "--shortstat"])
            ins1, del1 = _parse_shortstat(u_stat)
            ins2, del2 = _parse_shortstat(c_stat)
            ins = ins1 + ins2
            dels = del1 + del2
            short_names = [Path(p).name for p in wip_files[:4]]
            summary_txt = "正在修改 " + "、".join(short_names) + (" 等文件" if len(wip_files) > 4 else "")
            outcome_txt = f"{len(wip_files)} 个文件未提交" + (f" (+{ins}/-{dels})" if (ins or dels) else "")
            self._upsert_item(
                item_id=active_wip_id,
                source_id=source_id,
                source_kind="local_git",
                source_label=label,
                status="running",
                title=f"正在改动 {label} ({branch})",
                summary=summary_txt,
                outcome=outcome_txt,
                deliverables=wip_files[:8],
                ref_id=branch,
                workspace_path=str(repo),
                day_iso=local_day_iso(0),
                observed_at=utc_now(),
            )
            with self._lock, self._conn:
                self._conn.execute(
                    "DELETE FROM radar_items WHERE source_id = ? AND item_id LIKE 'git_wip:%' AND item_id != ?",
                    (source_id, active_wip_id),
                )
        else:
            with self._lock, self._conn:
                self._conn.execute(
                    "DELETE FROM radar_items WHERE source_id = ? AND item_id LIKE 'git_wip:%'",
                    (source_id,),
                )

        # 2. Recent local commits (last `lookback_days`, task-oriented)
        since_arg = f"{lookback_days} days ago"
        log_fmt = "--pretty=format:%x1e%H%x1f%aI%x1f%an%x1f%s%x1f%b%x1f"
        rc_log, out_log, _ = _run_git(
            repo,
            ["log", f"--since={since_arg}", "--max-count=25", "--no-merges", "--date=iso-strict", log_fmt, "--numstat"],
        )
        if rc_log == 0 and out_log.strip():
            for rec in _parse_git_log_records(out_log):
                cid = rec["sha"][:12]
                file_count = len(rec["files"])
                summary = rec["body_line"] or f"{branch} · 提交人 {rec['author']}"
                outcome = f"本地已提交 · {file_count} 个文件 (+{rec['ins']}/-{rec['dels']})"
                self._upsert_item(
                    item_id=f"git_commit:{source_id}:{cid}",
                    source_id=source_id,
                    source_kind="local_git",
                    source_label=label,
                    status="completed",
                    title=rec["subject"],
                    summary=summary,
                    outcome=outcome,
                    deliverables=rec["files"][:8],
                    ref_id=cid,
                    workspace_path=str(repo),
                    day_iso=rec["day_iso"],
                    observed_at=rec["observed_at"],
                )

        # 3. Optional online remote fetch + upstream sync checks
        if src["fetch_remote"] and include_remote:
            rc_fetch, _, err_fetch = _run_git(
                repo,
                ["fetch", "--quiet", "--no-tags", "--prune"],
                timeout=12,
            )
            if rc_fetch != 0 and err_fetch.strip():
                err_parts.append(self._scrub_clean(err_fetch.strip(), 140))

        upstream_ref = ""
        rc_up, out_up, _ = _run_git(
            repo,
            ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"],
        )
        if rc_up == 0 and out_up.strip():
            upstream_ref = out_up.strip()
        elif branch != "HEAD":
            rc_alt, _, _ = _run_git(repo, ["rev-parse", "--verify", "--quiet", f"refs/remotes/origin/{branch}"])
            if rc_alt == 0:
                upstream_ref = f"origin/{branch}"

        active_ahead_id = f"git_ahead:{source_id}:{branch}"
        active_behind_ids: list[str] = []

        if upstream_ref:
            rc_cnt, out_cnt, _ = _run_git(
                repo,
                ["rev-list", "--left-right", "--count", f"HEAD...{upstream_ref}"],
            )
            if rc_cnt == 0 and out_cnt.strip():
                parts = out_cnt.strip().split()
                ahead = int(parts[0]) if len(parts) >= 1 and parts[0].isdigit() else 0
                if ahead > 0:
                    self._upsert_item(
                        item_id=active_ahead_id,
                        source_id=source_id,
                        source_kind="local_git",
                        source_label=label,
                        status="pending_sync",
                        title=f"{label} ({branch}) 有 {ahead} 个本地提交待推送",
                        summary=f"本地分支领先线上 {upstream_ref} 共 {ahead} 次提交",
                        outcome=f"待推送至 {upstream_ref}",
                        deliverables=[],
                        ref_id=upstream_ref,
                        workspace_path=str(repo),
                        day_iso=local_day_iso(0),
                        observed_at=utc_now(),
                    )
                else:
                    with self._lock, self._conn:
                        self._conn.execute(
                            "DELETE FROM radar_items WHERE source_id = ? AND item_id LIKE 'git_ahead:%'",
                            (source_id,),
                        )

            # Unpulled remote commits (`HEAD..upstream_ref`)
            rc_beh, out_beh, _ = _run_git(
                repo,
                [
                    "log",
                    f"HEAD..{upstream_ref}",
                    "--max-count=15",
                    "--no-merges",
                    "--date=iso-strict",
                    log_fmt,
                    "--numstat",
                ],
            )
            if rc_beh == 0 and out_beh.strip():
                for rec in _parse_git_log_records(out_beh):
                    cid = rec["sha"][:12]
                    bid = f"git_remote_behind:{source_id}:{cid}"
                    active_behind_ids.append(bid)
                    self._upsert_item(
                        item_id=bid,
                        source_id=source_id,
                        source_kind="remote_git",
                        source_label=label,
                        status="attention",
                        title=f"[线上新增] {rec['subject']}",
                        summary=f"远端 {upstream_ref} 新提交 · 作者 {rec['author']}",
                        outcome=f"待拉取 · {len(rec['files'])} 个文件变更 (+{rec['ins']}/-{rec['dels']})",
                        deliverables=rec["files"][:8],
                        ref_id=cid,
                        workspace_path=str(repo),
                        day_iso=rec["day_iso"],
                        observed_at=rec["observed_at"],
                    )

        # Clean stale unpulled markers once pulled
        with self._lock, self._conn:
            if active_behind_ids:
                placeholders = ",".join("?" for _ in active_behind_ids)
                self._conn.execute(
                    f"DELETE FROM radar_items WHERE source_id = ? AND item_id LIKE 'git_remote_behind:%' AND item_id NOT IN ({placeholders})",
                    (source_id, *active_behind_ids),
                )
            else:
                self._conn.execute(
                    "DELETE FROM radar_items WHERE source_id = ? AND item_id LIKE 'git_remote_behind:%'",
                    (source_id,),
                )

        # Other remote branches on `origin/*` updated recently (`--not HEAD`)
        rc_refs, out_refs, _ = _run_git(
            repo,
            ["for-each-ref", "--sort=-committerdate", "--format=%(refname:short)", "refs/remotes/origin"],
        )
        if rc_refs == 0 and out_refs.strip():
            checked = 0
            for ref in out_refs.splitlines():
                rname = ref.strip()
                if not rname or rname == "origin/HEAD" or rname == upstream_ref:
                    continue
                checked += 1
                if checked > 6:
                    break
                rc_rlog, out_rlog, _ = _run_git(
                    repo,
                    [
                        "log",
                        rname,
                        "--not",
                        "HEAD",
                        f"--since={since_arg}",
                        "--max-count=8",
                        "--no-merges",
                        "--date=iso-strict",
                        log_fmt,
                        "--numstat",
                    ],
                )
                if rc_rlog == 0 and out_rlog.strip():
                    for rec in _parse_git_log_records(out_rlog):
                        cid = rec["sha"][:12]
                        if f"git_remote_behind:{source_id}:{cid}" in active_behind_ids:
                            continue
                        self._upsert_item(
                            item_id=f"git_remote_branch:{source_id}:{cid}",
                            source_id=source_id,
                            source_kind="remote_git",
                            source_label=label,
                            status="completed",
                            title=f"[线上 {rname}] {rec['subject']}",
                            summary=f"远端分支更新 · 作者 {rec['author']}",
                            outcome=f"{len(rec['files'])} 个文件变更 (+{rec['ins']}/-{rec['dels']})",
                            deliverables=rec["files"][:8],
                            ref_id=cid,
                            workspace_path=str(repo),
                            day_iso=rec["day_iso"],
                            observed_at=rec["observed_at"],
                        )

        return "；".join(err_parts)

    def _scan_agent_dir_source(self, src: dict[str, Any], *, lookback_days: int) -> str:
        root = Path(src["path"])
        if not root.is_dir():
            return f"Agent 目录不存在：{root}"

        now_dt = datetime.now().astimezone()
        now_ts = now_dt.timestamp()
        cutoff_ts = now_ts - max(1, lookback_days) * 86400.0
        agent_type = src.get("agent_type") or "auto"

        candidates: list[tuple[float, Path]] = []
        if agent_type == "antigravity" or (root / ".system_generated").is_dir() or root.name == "brain":
            for p in root.glob("*/.system_generated/logs/transcript.jsonl"):
                try:
                    st = p.stat()
                    if st.st_mtime >= cutoff_ts and st.st_size >= 32:
                        candidates.append((st.st_mtime, p))
                except OSError:
                    continue
        if not candidates:
            # Generic bounded depth walk for Claude Code / Codex / custom JSONL transcripts
            for dirpath, dirnames, filenames in os.walk(root):
                rel_depth = len(Path(dirpath).relative_to(root).parts)
                if rel_depth > 3:
                    dirnames[:] = []
                    continue
                dirnames[:] = [
                    d for d in dirnames if d == ".system_generated" or (not d.startswith(".") and d not in {"node_modules", "__pycache__"})
                ]
                for fname in filenames:
                    if not fname.endswith(".jsonl"):
                        continue
                    fpath = Path(dirpath) / fname
                    try:
                        st = fpath.stat()
                        if st.st_mtime >= cutoff_ts and st.st_size >= 32:
                            candidates.append((st.st_mtime, fpath))
                    except OSError:
                        continue

        candidates.sort(key=lambda pair: pair[0], reverse=True)
        captured = 0
        for _mtime, jsonl_path in candidates[:40]:
            parsed = _parse_agent_jsonl_summary(jsonl_path, now_ts=now_ts)
            if parsed is None:
                continue
            try:
                rel_id = jsonl_path.relative_to(root).as_posix()
            except ValueError:
                rel_id = jsonl_path.name
            self._upsert_item(
                item_id=f"agent:{src['source_id']}:{_short_hash(rel_id)}",
                source_id=src["source_id"],
                source_kind="local_agent",
                source_label=src["label"],
                status=parsed["status"],
                title=parsed["title"],
                summary=parsed["summary"],
                outcome=parsed["outcome"],
                deliverables=parsed["deliverables"],
                ref_id=parsed["rel_hint"],
                workspace_path=str(root),
                day_iso=parsed["day_iso"],
                observed_at=parsed["observed_at"],
            )
            captured += 1

        if captured == 0 and agent_type in {"auto", "generic", "custom"}:
            generic_candidates: list[tuple[float, Path]] = []
            for dirpath, dirnames, filenames in os.walk(root):
                rel_depth = len(Path(dirpath).relative_to(root).parts)
                if rel_depth > 3:
                    dirnames[:] = []
                    continue
                dirnames[:] = [
                    d for d in dirnames if not d.startswith(".") and d not in {"node_modules", "__pycache__", ".git", ".venv"}
                ]
                for fname in filenames:
                    low = fname.lower()
                    if not (low.endswith(".json") or low.endswith(".md") or low.endswith(".markdown")):
                        continue
                    fpath = Path(dirpath) / fname
                    try:
                        st = fpath.stat()
                        if st.st_mtime >= cutoff_ts and 12 <= st.st_size <= 2_000_000:
                            generic_candidates.append((st.st_mtime, fpath))
                    except OSError:
                        continue
            generic_candidates.sort(key=lambda pair: pair[0], reverse=True)
            for _mtime, gpath in generic_candidates[:30]:
                parsed = _parse_generic_agent_file_summary(gpath, now_ts=now_ts)
                if parsed is None:
                    continue
                try:
                    rel_id = gpath.relative_to(root).as_posix()
                except ValueError:
                    rel_id = gpath.name
                self._upsert_item(
                    item_id=f"agent:{src['source_id']}:{_short_hash(rel_id)}",
                    source_id=src["source_id"],
                    source_kind="local_agent",
                    source_label=src["label"],
                    status=parsed["status"],
                    title=parsed["title"],
                    summary=parsed["summary"],
                    outcome=parsed["outcome"],
                    deliverables=parsed["deliverables"],
                    ref_id=parsed["rel_hint"],
                    workspace_path=str(root),
                    day_iso=parsed["day_iso"],
                    observed_at=parsed["observed_at"],
                )
                captured += 1

        if captured == 0:
            return (
                f"近 {max(1, lookback_days)} 天未发现可识别的 Agent 会话日志"
                "（支持 Antigravity/Claude/Codex .jsonl 或通用 .json/.md 会话记录）"
            )
        return ""
