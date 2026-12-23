"""L0 read-only source discovery, Obsidian/Markdown search, and citation snippet tool."""

from __future__ import annotations

import json
from collections.abc import Callable
from contextlib import suppress
from typing import Any

from daedalus.harness.contracts import ActionRiskLevel, ToolResult, ToolSpec
from daedalus.harness.evidence import (
    MAX_SOURCE_UPLOAD_BYTES,
    extract_source_snippet,
    index_workspace_sources,
    parse_markdown_document,
    sha256_text,
    short_hash,
)
from daedalus.harness.tools.registry import ToolRegistry
from daedalus.harness.workspace import ExecutionWorkspace


def register_source_tools(
    registry: ToolRegistry,
    workspace: ExecutionWorkspace,
    *,
    on_source_read: Callable[[str, str], None] | None = None,
) -> None:
    """Register the L0 read-only `source_search` tool for cited Markdown/Obsidian retrieval."""

    def _archive_path(rel_path: str, text: str | None = None) -> None:
        if on_source_read is None or not rel_path:
            return
        with suppress(Exception):
            body = text if text is not None else workspace.read_text(rel_path, max_bytes=MAX_SOURCE_UPLOAD_BYTES)
            if body:
                on_source_read(rel_path, body)

    def _handle_source_search(args: dict[str, Any]) -> ToolResult:
        action = str(args.get("action") or "list").strip().lower()
        query = str(args.get("query") or "").strip()
        path = str(args.get("path") or "").strip()
        heading = str(args.get("heading") or "").strip()
        max_results = max(1, min(int(args.get("max_results", 25)), 60))

        if action == "list":
            idx = index_workspace_sources(workspace.root, include_drafts=False, max_files=max_results)
            for item in idx["sources"]:
                _archive_path(str(item.get("path") or ""))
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
            )

        if action == "snippet":
            if not path:
                return ToolResult(
                    call_id="",
                    tool_name="source_search",
                    ok=False,
                    error="source_search(action='snippet') requires 'path'",
                )
            snip = extract_source_snippet(workspace.root, path, heading=heading)
            _archive_path(str(snip.get("path") or path))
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
            )

        idx = index_workspace_sources(workspace.root, include_drafts=False, max_files=100)

        if action == "tasks":
            tasks: list[dict[str, Any]] = []
            for item in idx["sources"]:
                try:
                    text = workspace.read_text(item["path"], max_bytes=MAX_SOURCE_UPLOAD_BYTES)
                except Exception:  # noqa: BLE001
                    continue
                _archive_path(str(item["path"]), text)
                parsed = parse_markdown_document(text)
                for task in parsed["open_tasks"]:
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
            )

        if action == "search":
            if not query:
                return ToolResult(
                    call_id="",
                    tool_name="source_search",
                    ok=False,
                    error="source_search(action='search') requires non-empty 'query'",
                )
            needle = query.lower()
            hits: list[dict[str, Any]] = []
            for item in idx["sources"]:
                try:
                    text = workspace.read_text(item["path"], max_bytes=MAX_SOURCE_UPLOAD_BYTES)
                except Exception:  # noqa: BLE001
                    continue
                _archive_path(str(item["path"]), text)
                sh = str(item.get("short_hash") or short_hash(sha256_text(text)))
                parsed = parse_markdown_document(text)
                headings = parsed["headings"]
                lines = text.replace("\r\n", "\n").split("\n")
                for line_idx, line in enumerate(lines):
                    if needle not in line.lower():
                        continue
                    line_no = line_idx + 1
                    enclosing = ""
                    for h in headings:
                        if h["line_start"] <= line_no <= h["line_end"]:
                            enclosing = h["text"]
                    cite_target = f"{item['path']}#{enclosing}" if enclosing else item["path"]
                    hits.append(
                        {
                            "path": item["path"],
                            "heading": enclosing,
                            "line": line_no,
                            "excerpt": line.strip()[:260],
                            "cite_tag": f"[来源: {cite_target} @{sh}]",
                        }
                    )
                    if len(hits) >= max_results:
                        break
                if len(hits) >= max_results:
                    break
            return ToolResult(
                call_id="",
                tool_name="source_search",
                ok=True,
                output=json.dumps(
                    {"query": query, "count": len(hits), "hits": hits},
                    ensure_ascii=False,
                ),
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
