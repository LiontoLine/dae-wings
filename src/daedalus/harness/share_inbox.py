# ruff: noqa: RUF001
"""Reliable Share Inbox (`ShareItem`) persisted in `EventStore` SQLite.

Separates durable share ingestion from asynchronous LLM summarization:
- Every inbound share receives its own `share_id` (no radar `ref_id` collisions).
- Content-hash + `client_share_id` deduplication guarantees idempotent retries.
- Rapid back-to-back shares queue cleanly (`queued` -> atomic `claim_queued` batch)
  without HTTP 422 contention, then update back to `processed` / `failed`.
- Zero-LLM bilingual keyword retrieval surfaces relevant saved shares on follow-up.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from daedalus.domain.ids import new_id, utc_now
from daedalus.errors import DaedalusError
from daedalus.infrastructure.store.event_store import EventStore

SHARE_STATUSES = frozenset(
    {
        "saved",
        "queued",
        "processing",
        "processed",
        "failed",
        "needs_review",
        "paused",
        "awaiting_approval",
    }
)

_ASCII_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,31}")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]{2,}")

_STOP_WORDS = frozenset(
    {
        "what",
        "when",
        "where",
        "which",
        "how",
        "why",
        "the",
        "and",
        "for",
        "with",
        "this",
        "that",
        "from",
        "about",
        "区别",
        "什么",
        "怎么",
        "如何",
        "为什么",
        "请问",
        "帮我",
        "一下",
        "一下下",
        "这个",
        "那个",
        "可以",
        "能够",
        "需要",
        "分享",
        "内容",
        "来源",
        "链接",
        "设备",
        "应用",
        "整理",
        "记录",
        "今天",
        "昨天",
        "明天",
    }
)


class ShareInboxError(DaedalusError):
    code = "share_inbox_error"


def _extract_tokens(text: str) -> set[str]:
    lowered = str(text or "").lower()
    tokens: set[str] = {t for t in _ASCII_RE.findall(lowered) if t not in _STOP_WORDS}
    for run in _CJK_RE.findall(text or ""):
        if len(run) <= 4 and run not in _STOP_WORDS:
            tokens.add(run)
        for idx in range(len(run) - 1):
            bg = run[idx : idx + 2]
            if bg not in _STOP_WORDS:
                tokens.add(bg)
    return tokens


def _derive_topic(title: str, text_preview: str, explicit_topic: str = "") -> str:
    clean_exp = str(explicit_topic or "").strip()[:80]
    if clean_exp:
        return clean_exp
    title_clean = str(title or "").strip()
    if title_clean:
        parts = [p.strip() for p in re.split(r"[\s·|/—\-:：,，]+", title_clean) if len(p.strip()) >= 2]
        filtered = [p for p in parts if p.lower() not in _STOP_WORDS][:3]
        if filtered:
            return " · ".join(filtered)[:80]
    cjk_phrases = [p for p in _CJK_RE.findall(text_preview or "") if p not in _STOP_WORDS][:3]
    if cjk_phrases:
        return " · ".join(cjk_phrases)[:80]
    ascii_words = [w for w in _ASCII_RE.findall((text_preview or "").lower()) if w not in _STOP_WORDS][:3]
    return " · ".join(ascii_words)[:80]


@dataclass(frozen=True, slots=True)
class ShareItem:
    """First-class persisted mobile/external share entry."""

    share_id: str
    source_app: str
    title: str
    url: str
    text_preview: str
    content_hash: str
    client_share_id: str
    rel_path: str
    topic: str
    mission_id: str
    processing_status: str
    received_at: str
    last_used_at: str = ""
    used_count: int = 0
    original_filename: str = ""
    blob_sha256: str = ""

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> ShareItem:
        keys = set(row.keys())
        return cls(
            share_id=str(row["share_id"]),
            source_app=str(row["source_app"]),
            title=str(row["title"]),
            url=str(row["url"]),
            text_preview=str(row["text_preview"]),
            content_hash=str(row["content_hash"]),
            client_share_id=str(row["client_share_id"]),
            rel_path=str(row["rel_path"]),
            topic=str(row["topic"]),
            mission_id=str(row["mission_id"]),
            processing_status=str(row["processing_status"]),
            received_at=str(row["received_at"]),
            last_used_at=str(row["last_used_at"]),
            used_count=int(row["used_count"] or 0),
            original_filename=str(row["original_filename"] or "") if "original_filename" in keys else "",
            blob_sha256=str(row["blob_sha256"] or "") if "blob_sha256" in keys else "",
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "share_id": self.share_id,
            "source_app": self.source_app,
            "title": self.title,
            "url": self.url,
            "text_preview": self.text_preview,
            "content_hash": self.content_hash,
            "client_share_id": self.client_share_id,
            "rel_path": self.rel_path,
            "topic": self.topic,
            "mission_id": self.mission_id,
            "processing_status": self.processing_status,
            "received_at": self.received_at,
            "last_used_at": self.last_used_at,
            "used_count": self.used_count,
            "original_filename": self.original_filename,
            "blob_sha256": self.blob_sha256,
        }


class ShareInboxStore:
    """SQLite-backed Share Inbox sharing `EventStore`'s connection and transactions."""

    def __init__(self, store: EventStore) -> None:
        self.store = store
        self._ensure_tables()

    def _ensure_tables(self) -> None:
        with self.store.transaction() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS share_items (
                    share_id TEXT PRIMARY KEY,
                    source_app TEXT NOT NULL DEFAULT 'Android',
                    title TEXT NOT NULL DEFAULT '',
                    url TEXT NOT NULL DEFAULT '',
                    text_preview TEXT NOT NULL DEFAULT '',
                    content_hash TEXT NOT NULL,
                    client_share_id TEXT NOT NULL DEFAULT '',
                    rel_path TEXT NOT NULL DEFAULT '',
                    topic TEXT NOT NULL DEFAULT '',
                    mission_id TEXT NOT NULL,
                    processing_status TEXT NOT NULL DEFAULT 'saved',
                    received_at TEXT NOT NULL,
                    last_used_at TEXT NOT NULL DEFAULT '',
                    used_count INTEGER NOT NULL DEFAULT 0,
                    original_filename TEXT NOT NULL DEFAULT '',
                    blob_sha256 TEXT NOT NULL DEFAULT ''
                )
                """
            )
            cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(share_items)").fetchall()}
            for col_name, col_ddl in (
                ("original_filename", "TEXT NOT NULL DEFAULT ''"),
                ("blob_sha256", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in cols:
                    conn.execute(f"ALTER TABLE share_items ADD COLUMN {col_name} {col_ddl}")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_share_items_hash ON share_items (content_hash)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_share_items_client ON share_items (client_share_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_share_items_queue ON share_items (mission_id, processing_status, received_at)")

    def _find_duplicate_in_tx(
        self,
        conn: sqlite3.Connection,
        content_hash: str,
        client_share_id: str = "",
        mission_id: str = "",
    ) -> ShareItem | None:
        clean_cid = str(client_share_id or "").strip()
        clean_mid = str(mission_id or "").strip()
        if clean_cid:
            if clean_mid:
                row = conn.execute(
                    "SELECT * FROM share_items WHERE client_share_id = ? AND mission_id = ? LIMIT 1",
                    (clean_cid, clean_mid),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM share_items WHERE client_share_id = ? LIMIT 1",
                    (clean_cid,),
                ).fetchone()
            if row is not None:
                return ShareItem.from_row(row)
        clean_hash = str(content_hash or "").strip()
        if clean_hash:
            if clean_mid:
                row = conn.execute(
                    "SELECT * FROM share_items WHERE content_hash = ? AND mission_id = ? ORDER BY received_at DESC LIMIT 1",
                    (clean_hash, clean_mid),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM share_items WHERE content_hash = ? ORDER BY received_at DESC LIMIT 1",
                    (clean_hash,),
                ).fetchone()
            if row is not None:
                return ShareItem.from_row(row)
        return None

    def find_duplicate(
        self,
        content_hash: str,
        client_share_id: str = "",
        *,
        mission_id: str = "",
    ) -> ShareItem | None:
        return self._find_duplicate_in_tx(
            self.store.connection,
            content_hash,
            client_share_id=client_share_id,
            mission_id=mission_id,
        )

    def record_share(
        self,
        *,
        source_app: str,
        title: str,
        url: str,
        text_preview: str,
        content_hash: str,
        client_share_id: str = "",
        rel_path: str,
        mission_id: str,
        topic: str = "",
        processing_status: str = "saved",
        original_filename: str = "",
        blob_sha256: str = "",
    ) -> tuple[ShareItem, bool]:
        """Persist a new `ShareItem` idempotently within target mission scope. Returns `(item, created)`."""
        st = str(processing_status or "saved").strip().lower()
        if st not in SHARE_STATUSES:
            raise ShareInboxError(f"unsupported share status: {processing_status!r}")
        now = utc_now()
        clean_title = str(title or "").strip()[:200]
        clean_preview = str(text_preview or "").strip()[:600]
        eff_topic = _derive_topic(clean_title, clean_preview, explicit_topic=topic)
        clean_cid = str(client_share_id or "").strip()[:120]
        clean_mid = str(mission_id).strip()

        with self.store.transaction() as conn:
            dup = self._find_duplicate_in_tx(
                conn,
                content_hash,
                client_share_id=clean_cid,
                mission_id=clean_mid,
            )
            if dup is not None:
                return dup, False
            sid = new_id("shr")
            conn.execute(
                """
                INSERT INTO share_items (
                    share_id, source_app, title, url, text_preview,
                    content_hash, client_share_id, rel_path, topic,
                    mission_id, processing_status, received_at, last_used_at, used_count,
                    original_filename, blob_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, ?, ?)
                """,
                (
                    sid,
                    str(source_app or "Android").strip()[:60] or "Android",
                    clean_title,
                    str(url or "").strip()[:1000],
                    clean_preview,
                    str(content_hash).strip()[:128],
                    clean_cid,
                    str(rel_path or "").strip()[:300],
                    eff_topic,
                    str(mission_id).strip(),
                    st,
                    now,
                    str(original_filename or "").strip()[:200],
                    str(blob_sha256 or "").strip()[:128],
                ),
            )
            row = conn.execute(
                "SELECT * FROM share_items WHERE share_id = ?",
                (sid,),
            ).fetchone()
            assert row is not None
            return ShareItem.from_row(row), True

    def list_shares(
        self,
        *,
        limit: int = 50,
        processing_status: str = "",
        query: str = "",
        topic: str = "",
        mission_id: str = "",
    ) -> list[ShareItem]:
        clauses: list[str] = []
        params: list[Any] = []
        if processing_status.strip():
            clauses.append("processing_status = ?")
            params.append(processing_status.strip().lower())
        if mission_id.strip():
            clauses.append("mission_id = ?")
            params.append(mission_id.strip())
        if topic.strip():
            clauses.append("topic LIKE ?")
            params.append(f"%{topic.strip()}%")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.store.connection.execute(
            f"SELECT * FROM share_items {where} ORDER BY received_at DESC LIMIT ?",
            [*params, min(max(1, int(limit)), 250)],
        ).fetchall()
        items = [ShareItem.from_row(r) for r in rows]
        clean_q = str(query or "").strip()
        if not clean_q:
            return items
        q_tokens = _extract_tokens(clean_q)
        lowered_q = clean_q.lower()
        matched: list[tuple[int, ShareItem]] = []
        for it in items:
            haystack = f"{it.title}\n{it.topic}\n{it.text_preview}\n{it.url}".lower()
            score = 0
            if lowered_q in haystack:
                score += 10
            if q_tokens:
                score += len(q_tokens & _extract_tokens(haystack))
            if score > 0:
                matched.append((score, it))
        matched.sort(key=lambda pair: (-pair[0], pair[1].received_at), reverse=False)
        return [pair[1] for pair in matched]

    def count_by_status(self, processing_status: str = "") -> int:
        if processing_status.strip():
            row = self.store.connection.execute(
                "SELECT COUNT(*) FROM share_items WHERE processing_status = ?",
                (processing_status.strip().lower(),),
            ).fetchone()
        else:
            row = self.store.connection.execute("SELECT COUNT(*) FROM share_items").fetchone()
        return int(row[0]) if row else 0

    def claim_queued(self, mission_id: str, *, limit: int = 12) -> list[ShareItem]:
        """Atomically transition queued shares for `mission_id` into `processing`."""
        with self.store.transaction() as conn:
            rows = conn.execute(
                """
                SELECT * FROM share_items
                WHERE mission_id = ? AND processing_status = 'queued'
                ORDER BY received_at ASC
                LIMIT ?
                """,
                (mission_id, max(1, int(limit))),
            ).fetchall()
            if not rows:
                return []
            ids = [str(r["share_id"]) for r in rows]
            placeholders = ",".join("?" for _ in ids)
            conn.execute(
                f"""
                UPDATE share_items
                SET processing_status = 'processing'
                WHERE share_id IN ({placeholders}) AND processing_status = 'queued'
                """,
                ids,
            )
            claimed_rows = conn.execute(
                f"SELECT * FROM share_items WHERE share_id IN ({placeholders}) ORDER BY received_at ASC",
                ids,
            ).fetchall()
        return [ShareItem.from_row(r) for r in claimed_rows]

    def count_queued_for_mission(self, mission_id: str) -> int:
        row = self.store.connection.execute(
            "SELECT COUNT(*) FROM share_items WHERE mission_id = ? AND processing_status = 'queued'",
            (str(mission_id).strip(),),
        ).fetchone()
        return int(row[0]) if row else 0

    def missions_with_queued_shares(self) -> list[str]:
        rows = self.store.connection.execute("SELECT DISTINCT mission_id FROM share_items WHERE processing_status = 'queued'").fetchall()
        return [str(r["mission_id"]) for r in rows if str(r["mission_id"]).strip()]

    def list_paused_for_mission(self, mission_id: str, *, limit: int = 50) -> list[ShareItem]:
        """Return shares on `mission_id` currently held in `paused` state awaiting resume."""
        rows = self.store.connection.execute(
            """
            SELECT * FROM share_items
            WHERE mission_id = ? AND processing_status = 'paused'
            ORDER BY received_at ASC
            LIMIT ?
            """,
            (str(mission_id).strip(), max(1, int(limit))),
        ).fetchall()
        return [ShareItem.from_row(r) for r in rows]

    def recover_orphaned_processing(self, *, mission_id: str = "", target_status: str = "queued") -> list[str]:
        """Recover crash-orphaned `processing` shares back to `target_status` (`queued` or `paused`)."""
        clean_mid = str(mission_id or "").strip()
        next_status = target_status if target_status in {"queued", "paused"} else "queued"
        with self.store.transaction() as conn:
            if clean_mid:
                rows = conn.execute(
                    "SELECT share_id FROM share_items WHERE processing_status = 'processing' AND mission_id = ?",
                    (clean_mid,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT share_id FROM share_items WHERE processing_status = 'processing'").fetchall()
            if not rows:
                return []
            ids = [str(r["share_id"]) for r in rows]
            if clean_mid:
                conn.execute(
                    "UPDATE share_items SET processing_status = ? WHERE processing_status = 'processing' AND mission_id = ?",
                    (next_status, clean_mid),
                )
            else:
                conn.execute("UPDATE share_items SET processing_status = ? WHERE processing_status = 'processing'", (next_status,))
            return ids

    def fail_active_for_mission(self, mission_id: str) -> list[str]:
        """Mark all non-terminal (`queued`/`paused`/`awaiting_approval`/`processing`) shares on a cancelled mission as `failed`."""
        clean_mid = str(mission_id or "").strip()
        if not clean_mid:
            return []
        with self.store.transaction() as conn:
            rows = conn.execute(
                """
                SELECT share_id FROM share_items
                WHERE mission_id = ? AND processing_status IN ('queued', 'paused', 'awaiting_approval', 'processing')
                """,
                (clean_mid,),
            ).fetchall()
            if not rows:
                return []
            ids = [str(r["share_id"]) for r in rows]
            conn.execute(
                """
                UPDATE share_items
                SET processing_status = 'failed'
                WHERE mission_id = ? AND processing_status IN ('queued', 'paused', 'awaiting_approval', 'processing')
                """,
                (clean_mid,),
            )
            return ids

    def upgrade_saved_to_queued(self, share_id: str) -> ShareItem | None:
        """Promote a previously saved share to `queued` when the user re-submits with auto_chat=True."""
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE share_items SET processing_status = 'queued' WHERE share_id = ? AND processing_status = 'saved'",
                (share_id,),
            )
            row = conn.execute(
                "SELECT * FROM share_items WHERE share_id = ?",
                (share_id,),
            ).fetchone()
            return ShareItem.from_row(row) if row is not None else None

    def get_shares_by_ids(self, share_ids: Sequence[str]) -> list[ShareItem]:
        ids = [str(s).strip() for s in share_ids if str(s).strip()]
        if not ids:
            return []
        placeholders = ",".join("?" for _ in ids)
        rows = self.store.connection.execute(
            f"SELECT * FROM share_items WHERE share_id IN ({placeholders})",
            ids,
        ).fetchall()
        return [ShareItem.from_row(r) for r in rows]

    def mark_status(self, share_ids: Sequence[str], status: str) -> int:
        st = str(status or "").strip().lower()
        if st not in SHARE_STATUSES:
            raise ShareInboxError(f"unsupported share status: {status!r}")
        ids = [str(s).strip() for s in share_ids if str(s).strip()]
        if not ids:
            return 0
        placeholders = ",".join("?" for _ in ids)
        with self.store.transaction() as conn:
            cur = conn.execute(
                f"UPDATE share_items SET processing_status = ? WHERE share_id IN ({placeholders})",
                [st, *ids],
            )
            return int(cur.rowcount or 0)

    def search_relevant(self, query: str, *, limit: int = 5) -> list[ShareItem]:
        """Zero-LLM relevance matching across saved ShareItems (title/topic/text overlap)."""
        clean_q = str(query or "").strip()
        if not clean_q:
            return []
        q_tokens = _extract_tokens(clean_q)
        if not q_tokens:
            return []
        rows = self.store.connection.execute("SELECT * FROM share_items ORDER BY received_at DESC LIMIT 250").fetchall()
        scored: list[tuple[float, str, ShareItem]] = []
        for r in rows:
            it = ShareItem.from_row(r)
            title_tokens = _extract_tokens(f"{it.title} {it.topic}")
            body_tokens = _extract_tokens(f"{it.text_preview} {it.url}")
            title_hits = len(q_tokens & title_tokens)
            body_hits = len(q_tokens & body_tokens)
            # Require at least one meaningful overlap; boost title/topic hits 2x.
            if title_hits == 0 and body_hits < 2:
                continue
            score = title_hits * 2.5 + body_hits * 1.0
            scored.append((score, it.received_at, it))
        scored.sort(key=lambda t: (t[0], t[1]), reverse=True)
        return [t[2] for t in scored[: max(1, int(limit))]]

    def mark_used(self, share_ids: Sequence[str]) -> int:
        ids = [str(s).strip() for s in share_ids if str(s).strip()]
        if not ids:
            return 0
        now = utc_now()
        placeholders = ",".join("?" for _ in ids)
        with self.store.transaction() as conn:
            cur = conn.execute(
                f"""
                UPDATE share_items
                SET last_used_at = ?, used_count = used_count + 1
                WHERE share_id IN ({placeholders})
                """,
                [now, *ids],
            )
            return int(cur.rowcount or 0)
