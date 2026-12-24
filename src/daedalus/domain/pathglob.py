"""Glob matching for SPEC-03 filesystem boundaries.

Deliberately implemented here rather than with `fnmatch`/`pathlib.match`, because
`Path.match` treats `**` inconsistently across platforms and we cannot have a
security boundary that behaves differently on macOS and Linux.

Supported syntax:

    *    any run of characters except "/"
    ?    exactly one character except "/"
    **   any run of characters including "/" (only as a whole path segment)
"""

from __future__ import annotations

import re
import unicodedata

_CACHE: dict[tuple[str, bool], re.Pattern[str]] = {}


def _casefold_norm(value: str) -> str:
    return unicodedata.normalize("NFC", normalize_path(value)).casefold()


def _compile(pattern: str, *, case_sensitive: bool = True) -> re.Pattern[str]:
    norm_pat = normalize_path(pattern) if case_sensitive else _casefold_norm(pattern)
    key = (norm_pat, bool(case_sensitive))
    cached = _CACHE.get(key)
    if cached is not None:
        return cached

    out: list[str] = ["^"]
    segments = norm_pat.split("/")
    for index, segment in enumerate(segments):
        last = index == len(segments) - 1
        if segment == "**":
            # `**/` may match zero segments, so it must not force a slash.
            out.append("(?:[^/]+/)*" if not last else ".*")
            continue
        out.append(_compile_segment(segment))
        if not last:
            out.append("/")
    out.append("$")
    compiled = re.compile("".join(out))
    _CACHE[key] = compiled
    return compiled


def _compile_segment(segment: str) -> str:
    pieces: list[str] = []
    for char in segment:
        if char == "*":
            pieces.append("[^/]*")
        elif char == "?":
            pieces.append("[^/]")
        else:
            pieces.append(re.escape(char))
    return "".join(pieces)


def normalize_path(path: str) -> str:
    """Repo-relative, forward-slash, no leading `./`, no `..` escape."""
    cleaned = path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    parts: list[str] = []
    for part in cleaned.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "/".join(parts)


def path_matches(pattern: str, path: str, *, case_sensitive: bool = True) -> bool:
    """True when `path` (repo-relative) is covered by `pattern`."""
    target = normalize_path(path) if case_sensitive else _casefold_norm(path)
    return bool(_compile(pattern, case_sensitive=case_sensitive).match(target))


def matches_any(patterns: list[str] | tuple[str, ...], path: str, *, case_sensitive: bool = True) -> bool:
    return any(path_matches(pattern, path, case_sensitive=case_sensitive) for pattern in patterns)


def glob_depth(pattern: str) -> int:
    """Number of literal path segments a pattern constrains (for diagnostics)."""
    return sum(1 for part in normalize_path(pattern).split("/") if part not in ("*", "**"))
