"""L0 read-only source discovery, Obsidian/Markdown search, and citation snippet tool."""

from __future__ import annotations

import json
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any

from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.evidence import (
    MAX_SOURCE_UPLOAD_BYTES,
    SourceIndex,
    extract_source_document,
    extract_source_snippet,
    index_workspace_sources,
    is_source_tainted,
    parse_markdown_document,
    safe_read_bounded_file,
)
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.harness.workspace import ExecutionWorkspace, workspace_edit_lock
from daedalus.security.outbound import scan_text


def register_source_tools(
    registry: ToolRegistry,
    workspace: ExecutionWorkspace,
    *,
    on_source_read: Callable[[str, str], None] | None = None,
    authoritative_taint_check: Callable[[str, str, str], bool] | None = None,
) -> None:
    """Register the L0 read-only `source_search` tool for cited Markdown/Obsidian retrieval."""

    def _is_tainted(rel_path: str, *, content: str = "", content_sha256: str = "") -> bool:
        if is_source_tainted(workspace.root, rel_path, content=content, content_sha256=content_sha256):
            return True
        if authoritative_taint_check is not None:
            return bool(authoritative_taint_check(rel_path, content, content_sha256))
        return False

    def _archive_path(rel_path: str, text: str | None = None) -> None:
        if on_source_read is None or not rel_path:
            return
        with suppress(Exception):
            if text is not None:
                body = text
            else:
                # Never archive a truncated slice; read complete bounded file and run full format-aware secret check (SEC-06).
                raw_bytes, _st = safe_read_bounded_file(
                    workspace.root,
                    rel_path,
                    max_bytes=MAX_SOURCE_UPLOAD_BYTES,
                    check_policy=True,
                )
                doc = extract_source_document(raw_bytes, filename=Path(rel_path).name, scan_secrets=True)
                body = doc["text"]
            if body and "\x00" not in body and not scan_text(body):
                on_source_read(rel_path, body)

    def _handle_source_search(args: dict[str, Any]) -> ToolResult:
        action = str(args.get("action") or "list").strip().lower()
        query = str(args.get("query") or "").strip()
        path = str(args.get("path") or "").strip()
        heading = str(args.get("heading") or "").strip()
        max_results = max(1, min(int(args.get("max_results", 25)), 60))

        if action == "list":
            with workspace_edit_lock:
                idx = index_workspace_sources(workspace.root, include_drafts=False, max_files=max_results)
                any_tainted = False
                for item in idx["sources"]:
                    item_path = str(item.get("path") or "")
                    _archive_path(item_path)
                    if _is_tainted(item_path, content_sha256=str(item.get("sha256") or "")):
                        any_tainted = True
            compact = [
                {
                    "path": item["path"],
                    "role": item["role"],
                    "short_hash": item["short_hash"],
                    "headings": [h["text"] for h in item["headings"][:12]],
                    "tags": item["tags"][:8],
                    "open_tasks_count": item["open_tasks_count"],
                }
                for item in idx["sources"]
            ]
            return ToolResult(
                call_id="",
                tool_name="source_search",
                ok=True,
                output=json.dumps(
                    {
                        "obsidian_vault": idx["obsidian_vault"],
                        "count": len(compact),
                        "sources": compact,
                    },
                    ensure_ascii=False,
                ),
                tainted=any_tainted,
            )

        if action == "snippet":
            if not path:
                return ToolResult(
                    call_id="",
                    tool_name="source_search",
                    ok=False,
                    error="source_search(action='snippet') requires 'path'",
                )
            blob_store = getattr(workspace, "blob_store", None)
            with workspace_edit_lock:
                snip = extract_source_snippet(workspace.root, path, heading=heading, blob_store=blob_store)
                snip_path = str(snip.get("path") or path)
                _archive_path(snip_path)
                snip_tainted = _is_tainted(
                    snip_path,
                    content=str(snip.get("snippet") or ""),
                    content_sha256=str(snip.get("sha256") or ""),
                )
            return ToolResult(
                call_id="",
                tool_name="source_search",
                ok=True,
                output=json.dumps(
                    {
                        "path": snip["path"],
                        "heading": snip["heading"],
                        "line_start": snip["line_start"],
                        "line_end": snip["line_end"],
                        "short_hash": snip["short_hash"],
                        "cite_tag": (
                            f"[来源: {snip['path']}#{snip['heading']} @{snip['short_hash']}]"
                            if snip["heading"]
                            else f"[来源: {snip['path']} @{snip['short_hash']}]"
                        ),
                        "snippet": snip["snippet"],
                    },
                    ensure_ascii=False,
                ),
                tainted=snip_tainted,
            )

        if action == "search":
            if not query:
                return ToolResult(
                    call_id="",
                    tool_name="source_search",
                    ok=False,
                    error="source_search(action='search') requires non-empty 'query'",
                )
            blob_store = getattr(workspace, "blob_store", None)
            with workspace_edit_lock:
                with SourceIndex(workspace.root, blob_store=blob_store) as sidx:
                    sidx.sync(include_drafts=False)
                    res = sidx.search(query, max_results=max_results)
                any_tainted = False
                for hit in res["hits"]:
                    hit_path = str(hit.get("path") or "")
                    _archive_path(hit_path)
                    if _is_tainted(hit_path, content=str(hit.get("excerpt") or "")):
                        any_tainted = True
            return ToolResult(
                call_id="",
                tool_name="source_search",
                ok=True,
                output=json.dumps(
                    {
                        "query": query,
                        "index_engine": res["index_engine"],
                        "count": res["count"],
                        "hits": res["hits"],
                    },
                    ensure_ascii=False,
                ),
                tainted=any_tainted,
            )

        if action == "tasks":
            tasks: list[dict[str, Any]] = []
            any_tainted = False
            with workspace_edit_lock:
                idx = index_workspace_sources(workspace.root, include_drafts=False, max_files=100)
                for item in idx["sources"]:
                    try:
                        raw_bytes, _st = safe_read_bounded_file(workspace.root, item["path"], check_policy=True)
                        doc = extract_source_document(raw_bytes, filename=Path(item["path"]).name, scan_secrets=True)
                        text = doc["text"]
                    except Exception:  # noqa: BLE001
                        continue
                    item_path = str(item["path"])
                    _archive_path(item_path, text)
                    item_tainted = _is_tainted(
                        item_path,
                        content=text,
                        content_sha256=str(doc.get("sha256") or ""),
                    )
                    parsed = parse_markdown_document(text)
                    for task in parsed["open_tasks"]:
                        if item_tainted:
                            any_tainted = True
                        cite_target = f"{item['path']}#{task['heading']}" if task["heading"] else item["path"]
                        tasks.append(
                            {
                                "path": item["path"],
                                "heading": task["heading"],
                                "line": task["line"],
                                "text": task["text"],
                                "cite_tag": f"[来源: {cite_target} @{item['short_hash']}]",
                            }
                        )
                        if len(tasks) >= max_results:
                            break
                    if len(tasks) >= max_results:
                        break
            return ToolResult(
                call_id="",
                tool_name="source_search",
                ok=True,
                output=json.dumps({"count": len(tasks), "open_tasks": tasks}, ensure_ascii=False),
                tainted=any_tainted,
            )

        return ToolResult(
            call_id="",
            tool_name="source_search",
            ok=False,
            error=f"unsupported source_search action: {action!r}; use list/search/snippet/tasks",
        )

    registry.register(
        ToolSpec(
            name="source_search",
            description=(
                "Read-only provenance tool for authorized Markdown/Obsidian notes and uploaded "
                "`sources/`. Actions: 'list' (all sources with headings & @short_hash), "
                "'search' (keyword search returning ready-to-paste [来源: path#heading @hash] tags), "
                "'snippet' (read one heading section), or 'tasks' (collect open `- [ ]` items)."
            ),
            risk_level=ActionRiskLevel.READ_ONLY,
            input_schema={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "search", "snippet", "tasks"],
                    },
                    "query": {"type": "string"},
                    "path": {"type": "string"},
                    "heading": {"type": "string"},
                    "max_results": {"type": "integer"},
                },
                "required": ["action"],
            },
        ),
        _handle_source_search,
    )
