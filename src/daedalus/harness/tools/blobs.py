# ruff: noqa: RUF001
"""L0 read-only mission-scoped `blob_read` tool for inspecting truncated tool outputs."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.infrastructure.blob_store import ContentAddressedBlobStore
from daedalus.infrastructure.redact import redact_text


def register_blob_read_tool(
    registry: ToolRegistry,
    blob_store: ContentAddressedBlobStore,
    *,
    authorized_blobs_provider: Callable[[], dict[str, bool]],
) -> None:
    """Register mission-scoped L0 read-only `blob_read` for truncated/distilled tool outputs.

    Security invariants:
    - Strictly refuses any `blob_sha256` not present in `authorized_blobs_provider()`
      (prevents cross-mission blob enumeration or reading unrelated workspace snapshots).
    - Preserves `tainted=True` whenever the source blob originated from untrusted external
      data (prevents taint laundering via blob round-trip).
    - Redacts output text and bounds every returned slice to <= 12,000 characters.
    """

    def _handle_blob_read(args: dict[str, Any]) -> ToolResult:
        raw_digest = str(args.get("blob_sha256") or "").strip().lower()
        if not (8 <= len(raw_digest) <= 64) or any(
            c not in "0123456789abcdef" for c in raw_digest
        ):
            return ToolResult(
                call_id="",
                tool_name="blob_read",
                ok=False,
                error="blob_sha256 must be an 8-64 character lowercase SHA-256 hex digest or prefix",
            )

        authorized = authorized_blobs_provider() or {}
        if len(raw_digest) == 64:
            if raw_digest not in authorized:
                return ToolResult(
                    call_id="",
                    tool_name="blob_read",
                    ok=False,
                    error=f"blob_sha256 {raw_digest[:16]}... is not authorized for this mission",
                )
            digest = raw_digest
        else:
            matches = [full for full in authorized if full.startswith(raw_digest)]
            if not matches:
                return ToolResult(
                    call_id="",
                    tool_name="blob_read",
                    ok=False,
                    error=f"blob_sha256 prefix {raw_digest!r} is not authorized for this mission",
                )
            if len(matches) > 1:
                return ToolResult(
                    call_id="",
                    tool_name="blob_read",
                    ok=False,
                    error=(
                        f"blob_sha256 prefix {raw_digest!r} matched {len(matches)} mission blobs; "
                        "provide more hex characters"
                    ),
                )
            digest = matches[0]

        source_tainted = bool(authorized[digest])
        try:
            full_text = redact_text(blob_store.get_text(digest))
        except (FileNotFoundError, ValueError, UnicodeDecodeError) as err:
            return ToolResult(
                call_id="",
                tool_name="blob_read",
                ok=False,
                error=f"unable to read blob {digest[:16]}...: {err}",
                tainted=source_tainted,
            )

        query = str(args.get("query") or "").strip()
        offset = max(0, int(args.get("offset", 0)))
        limit = max(100, min(int(args.get("limit", 3000)), 12_000))

        if query:
            lowered = query.lower()
            lines = full_text.splitlines()
            matched_blocks: list[dict[str, Any]] = []
            for idx, line in enumerate(lines):
                if lowered in line.lower():
                    start_ln = max(0, idx - 1)
                    end_ln = min(len(lines), idx + 3)
                    matched_blocks.append(
                        {
                            "line": idx + 1,
                            "excerpt": "\n".join(lines[start_ln:end_ln])[:600],
                        }
                    )
                    if len(matched_blocks) >= 12:
                        break
            payload = {
                "blob_sha256": digest,
                "mode": "query",
                "query": query,
                "total_chars": len(full_text),
                "match_count": len(matched_blocks),
                "matches": matched_blocks,
                "tainted": source_tainted,
            }
            return ToolResult(
                call_id="",
                tool_name="blob_read",
                ok=True,
                output=json.dumps(payload, ensure_ascii=False),
                tainted=source_tainted,
            )

        chunk = full_text[offset : offset + limit]
        next_offset = offset + len(chunk)
        has_more = next_offset < len(full_text)
        payload = {
            "blob_sha256": digest,
            "mode": "slice",
            "offset": offset,
            "limit": limit,
            "total_chars": len(full_text),
            "has_more": has_more,
            "next_offset": next_offset if has_more else None,
            "content": chunk,
            "tainted": source_tainted,
        }
        return ToolResult(
            call_id="",
            tool_name="blob_read",
            ok=True,
            output=json.dumps(payload, ensure_ascii=False),
            tainted=source_tainted,
            truncated=has_more,
        )

    registry.register(
        ToolSpec(
            name="blob_read",
            description=(
                "Read a bounded slice or search inside a previously truncated/distilled tool "
                "output blob belonging to this mission using its 64-char `blob_sha256` or "
                "unique 8-64 char hex prefix."
            ),
            risk_level=ActionRiskLevel.READ_ONLY,
            input_schema={
                "type": "object",
                "required": ["blob_sha256"],
                "properties": {
                    "blob_sha256": {
                        "type": "string",
                        "description": (
                            "64-char SHA-256 blob handle or unique 8-64 char hex prefix "
                            "from an earlier tool result or context anchor."
                        ),
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 0,
                        "description": "Character offset to start reading from.",
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 100,
                        "maximum": 12000,
                        "default": 3000,
                        "description": "Maximum characters to return in this slice.",
                    },
                    "query": {
                        "type": "string",
                        "description": "Optional substring filter to return matching lines directly.",
                    },
                },
                "additionalProperties": False,
            },
        ),
        _handle_blob_read,
    )
