"""redact — secret redaction for anything that can leave the process.

Spec §8: secrets must never reach Git, event payloads, execution logs, LLM prompts
or artifacts. This module is the single choke point that makes that claim testable.
"""

from __future__ import annotations

import ast
import json
import re
import re._parser as _re_parser
import threading
import time
from contextlib import suppress
from typing import Any

REDACTED = "***REDACTED***"

_DYNAMIC_SECRETS_LOCK = threading.RLock()
_DYNAMIC_SECRETS: set[str] = set()
_MIN_DYNAMIC_SECRET_LEN = 8

_CUSTOM_RULES_LOCK = threading.RLock()
_CUSTOM_RULES: dict[tuple[str, str], dict[str, Any]] = {}
MAX_CUSTOM_PATTERN_LEN = 256
MAX_CUSTOM_RULES_PER_PROFILE = 100
_REDOS_PROBE_MAX_SEC = 0.05


def register_secret_value(value: str) -> None:
    """Register a runtime-resolved secret so redaction and outbound guards mask/refuse it."""
    clean = str(value or "").strip()
    if len(clean) < _MIN_DYNAMIC_SECRET_LEN or clean == REDACTED:
        return
    with _DYNAMIC_SECRETS_LOCK:
        _DYNAMIC_SECRETS.add(clean)


def unregister_secret_value(value: str) -> None:
    clean = str(value or "").strip()
    if not clean:
        return
    with _DYNAMIC_SECRETS_LOCK:
        _DYNAMIC_SECRETS.discard(clean)


def registered_secret_values() -> frozenset[str]:
    """Snapshot of all dynamically registered runtime secret values."""
    with _DYNAMIC_SECRETS_LOCK:
        return frozenset(_DYNAMIC_SECRETS)

# A key name is secret when it *ends with* one of these, or contains one of the
# unambiguous multi-word markers below. Suffix matching rather than substring matching is
# deliberate: `tokens_used`, `max_tokens` and `token_budget` are ordinary metric names,
# and redacting them would hide real evidence while protecting nothing.
#: Suffixes that are secret-shaped on their own.
SECRET_KEY_SUFFIXES = (
    "_TOKEN",
    "_SECRET",
    "_PASSWORD",
    "_PASSWD",
    "_CREDENTIAL",
    "_CREDENTIALS",
    "_APIKEY",
)

#: Unambiguous markers: safe to match anywhere in the name. Note that a bare `_KEY`
#: suffix is deliberately NOT here: it would mask `reuse_key`, `cache_key`,
#: `idempotency_key` and `sort_key`, which are ordinary vocabulary. A credential is
#: named by a *concept* (`api_key`, `access_key`, `signing_key`), not by the word "key".
SECRET_NAME_MARKERS = (
    "API_KEY",
    "APIKEY",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "PRIVATE_KEY",
    "PUBLIC_KEY_PATH",
    "ACCESS_KEY",
    "SESSION_KEY",
    "SIGNING_KEY",
    "ENCRYPTION_KEY",
)

#: Bare names that are unambiguously a credential.
SECRET_EXACT_NAMES = frozenset(
    {
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "APIKEY",
        "AUTH",
        "BEARER",
    }
)

#: Names that look secret by suffix but are ordinary accounting vocabulary.
NON_SECRET_NAMES = frozenset(
    {
        "MAX_TOKENS",
        "MAX_TOKENS_PER_STEP",
        "MAX_TOKENS_PER_RUN",
        "TOTAL_TOKENS",
        "PROMPT_TOKENS",
        "COMPLETION_TOKENS",
        "LLM_TOKENS",
        "TOKENS_USED",
        "TOKEN_BUDGET",
        "TOKEN_COUNT",
        "TOKENS_PER_CHAR",
        "MAX_LLM_REQUESTS",
        "MONKEY",
        "KEY",
        "KEYFILE",
        # Ordinary identifiers that end in `_KEY` but name no credential.
        "REUSE_KEY",
        "CACHE_KEY",
        "IDEMPOTENCY_KEY",
        "SORT_KEY",
        "PRIMARY_KEY",
        "FOREIGN_KEY",
        "SHARD_KEY",
        "GROUP_KEY",
        "PARTITION_KEY",
        "LOOKUP_KEY",
    }
)

# Value-shaped patterns, applied even when the key name looks innocent.
# Use ASCII word boundaries `(?<![A-Za-z0-9_])` / `(?![A-Za-z0-9_])` instead of Unicode `\b`
# so credentials placed directly adjacent to CJK characters (e.g. `密钥sk-...`) are never missed.
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|(?:\s+[A-Za-z0-9+/=]{16,})+)"
        ),
    ),
    ("device_token", re.compile(r"(?<![A-Za-z0-9_])dwdev_[A-Za-z0-9_\-]{12,}(?![A-Za-z0-9_])")),
    ("openai_key", re.compile(r"(?<![A-Za-z0-9_])sk-[A-Za-z0-9_\-]{12,}(?![A-Za-z0-9_])")),
    ("anthropic_key", re.compile(r"(?<![A-Za-z0-9_])sk-ant-[A-Za-z0-9_\-]{12,}(?![A-Za-z0-9_])")),
    ("github_token", re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{16,})(?![A-Za-z0-9_])")),
    ("aws_key", re.compile(r"(?<![A-Za-z0-9_])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9_])")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9_])xox[baprs]-[A-Za-z0-9\-]{10,}(?![A-Za-z0-9_])")),
    ("google_key", re.compile(r"(?<![A-Za-z0-9_])AIza[0-9A-Za-z_\-]{35}(?![A-Za-z0-9_])")),
    ("jwt", re.compile(r"(?<![A-Za-z0-9_])eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}(?![A-Za-z0-9_])")),
    ("bearer", re.compile(r"(?i)(?<![A-Za-z0-9_])Bearer\s+[A-Za-z0-9._\-]{12,}")),
    (
        "key_value",
        re.compile(
            r"(?i)(?<![A-Za-z0-9_])("
            r"(?:[A-Za-z0-9]+[_-])*"
            r"(?:api[ _-]?key|access[ _-]?key|secret[ _-]?key|private[ _-]?key|"
            r"signing[ _-]?key|encryption[ _-]?key|secret|token|password|passwd|credential)"
            r")(?![A-Za-z0-9_])\s*[:=：]\s*"
            # A quoted literal remains credential-shaped even with punctuation.
            # An unquoted Python call/subscript is a computed value, not a
            # hard-coded credential. Requiring a complete bare value prevents
            # matching just `self._peek` in `token = self._peek()`.
            r"(?:[\"'][^\r\n\"']{8,}[\"']|"
            r"[^\s\"',;()\[\]{}]{8,}(?=$|[\s\"',;]))"
            r"(?:[ \t]+(?:or|and)[ \t]+(?:[\"'][^\r\n\"']{8,}[\"']|"
            r"[^\s\"',;()\[\]{}]{8,}(?=$|[\s\"',;])))*"
        ),
    ),
    (
        "url_credentials",
        re.compile(r"(?P<scheme>[a-z][a-z0-9+.\-]*)://[^/\s:@]+:[^/\s@]+@"),
    ),
)


def is_secret_key(name: str) -> bool:
    """True when an environment variable or payload key must be treated as secret.

    Precedence: explicit safe names win, then exact credential names, then unambiguous
    markers, then secret-shaped suffixes. The safe list exists so that metric and budget
    keys such as `tokens_used` are never masked — over-redaction silently destroys the
    audit trail this system exists to produce.
    """
    upper = re.sub(r"[\s\-]+", "_", name.upper().strip())
    if not upper or upper in NON_SECRET_NAMES:
        return False
    if upper in SECRET_EXACT_NAMES:
        return True
    if any(marker in upper for marker in SECRET_NAME_MARKERS):
        return True
    return upper.endswith(SECRET_KEY_SUFFIXES)


def json_objects(text: str):
    """Decode complete bounded JSON lines while retaining their original offsets."""
    offset = 0
    for line in text.splitlines(keepends=True):
        value = line.rstrip("\r\n")
        if value.lstrip().startswith(("{", "[")) and len(value) <= 131072:
            with suppress(ValueError, RecursionError):
                yield offset, offset + len(value), json.loads(value)
        offset += len(line)


def is_symbolic_secret_reference(text: str, match: re.Match[str]) -> bool:
    """Distinguish Python attribute reads from literal credential assignments.

    Bare names, strings, comments and malformed source stay secret-shaped. A
    fallback containing a literal is not exempt just because it starts with self.
    """
    start = text.rfind("\n", 0, match.start()) + 1
    end = text.find("\n", match.end())
    line = text[start : end if end >= 0 else len(text)]
    stripped = line.lstrip()
    if len(line) > 4096:
        return False
    column = len(line[: match.start() - start].encode()) - len(line[: len(line) - len(stripped)].encode())

    def reference(value):
        if isinstance(value, ast.Attribute):
            while isinstance(value, ast.Attribute):
                value = value.value
            return isinstance(value, ast.Name)
        if isinstance(value, ast.BoolOp):
            return all(reference(item) for item in value.values)
        if isinstance(value, ast.Tuple) and len(value.elts) == 1:
            return reference(value.elts[0])
        return isinstance(value, ast.Constant) and value.value is None

    try:
        tree = ast.parse(stripped)
    except (SyntaxError, RecursionError):
        return False
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(
                isinstance(target, (ast.Name, ast.Attribute)) and target.end_col_offset - len(match.group(1).encode()) == column for target in targets
            ) and reference(node.value):
                return True
        elif isinstance(node, ast.keyword) and node.col_offset == column and reference(node.value):
            return True
    return False


def redact_text(text: str) -> str:
    """Scrub value-shaped secrets from arbitrary text."""
    result = text
    objects = list(json_objects(text))
    if objects:
        parts, offset = [], 0
        for start, end, value in objects:
            parts.append(redact_text(text[offset:start]))
            scrubbed = redact(value)
            parts.append(text[start:end] if scrubbed == value else json.dumps(scrubbed, ensure_ascii=False))
            offset = end
        parts.append(redact_text(text[offset:]))
        return "".join(parts)
    for name, pattern in _PATTERNS:
        if name == "url_credentials":
            result = pattern.sub(lambda m: f"{m.group('scheme')}://{REDACTED}@", result)
        elif name == "bearer":
            result = pattern.sub(f"Bearer {REDACTED}", result)
        elif name == "key_value":
            result = pattern.sub(
                lambda m, source=result: (
                    m.group(0)
                    if (not is_secret_key(m.group(1)) or is_symbolic_secret_reference(source, m))
                    else f"{m.group(1)}={REDACTED}"
                ),
                result,
            )
        else:
            result = pattern.sub(REDACTED, result)
    dynamic_secrets = registered_secret_values()
    if dynamic_secrets:
        for secret in sorted(dynamic_secrets, key=len, reverse=True):
            if secret in result:
                result = result.replace(secret, REDACTED)
    custom_compiled = _snapshot_custom_patterns()
    for compiled in custom_compiled:
        result = compiled.sub(REDACTED, result)
    return result


BUILTIN_REDACTION_RULE_IDS: frozenset[str] = frozenset(name for name, _ in _PATTERNS)


def _snapshot_custom_patterns() -> tuple[re.Pattern[str], ...]:
    with _CUSTOM_RULES_LOCK:
        return tuple(entry["compiled"] for entry in _CUSTOM_RULES.values())


def _is_unbounded_or_variable_repeat(op: Any, av: Any) -> bool:
    if op in (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT, _re_parser.POSSESSIVE_REPEAT):
        min_c, max_c, _ = av
        if max_c is _re_parser.MAXREPEAT:
            return True
        if int(max_c) > 256:
            return True
        return int(max_c) > int(min_c) and int(max_c) >= 2
    return False


def _ast_has_redos_risk(parsed: Any, *, repeat_depth: int = 0) -> str | None:
    """Inspect parsed regex AST for catastrophic backtracking (including `?` optional quantifiers)."""
    for op, av in parsed:
        if op in (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT, _re_parser.POSSESSIVE_REPEAT):
            min_c, max_c, sub = av
            if max_c is not _re_parser.MAXREPEAT and int(max_c) > 1000:
                return f"quantifier upper bound {max_c} exceeds safe limit"
            is_variable = max_c is _re_parser.MAXREPEAT or int(max_c) > int(min_c)
            # Treat `?` (min=0, max=1) inside a repeat loop as contributing quantifier nesting risk.
            is_optional_or_multi = is_variable or (int(max_c) > 1)
            next_depth = repeat_depth + (1 if is_optional_or_multi else 0)
            if repeat_depth >= 1 and is_variable and int(min_c) == 0 and max_c == 1:
                # e.g. `(a?)+` or `(x+a?)+` — optional inside outer repeat
                return "nested optional quantifier inside repetition"
            if repeat_depth >= 1 and is_optional_or_multi:
                return "nested quantifier detected (ReDoS risk)"
            nested_err = _ast_has_redos_risk(sub, repeat_depth=next_depth)
            if nested_err:
                return nested_err
            if next_depth >= 1 and _repeat_contains_branch_overlap(sub):
                return "overlapping alternation inside repetition (ReDoS risk)"
        elif op is _re_parser.SUBPATTERN:
            _gid, _add_flags, _del_flags, sub = av
            nested_err = _ast_has_redos_risk(sub, repeat_depth=repeat_depth)
            if nested_err:
                return nested_err
        elif op is _re_parser.BRANCH:
            _none, branches = av
            for branch in branches:
                nested_err = _ast_has_redos_risk(branch, repeat_depth=repeat_depth)
                if nested_err:
                    return nested_err
        elif op is _re_parser.GROUPREF and repeat_depth >= 1:
            return "backreference inside repetition (ReDoS risk)"
        elif op in (_re_parser.ASSERT, _re_parser.ASSERT_NOT):
            _dir, sub = av
            nested_err = _ast_has_redos_risk(sub, repeat_depth=repeat_depth)
            if nested_err:
                return nested_err
    return None


def _repeat_contains_branch_overlap(sub: Any) -> bool:
    for op, av in sub:
        if op is _re_parser.BRANCH:
            _none, branches = av
            if len(branches) >= 2:
                signatures: list[tuple[bool, set[str]]] = []
                for br in branches:
                    can_empty = _branch_matches_empty(br)
                    first_chars = _branch_first_class(br)
                    if can_empty:
                        return True
                    signatures.append((can_empty, first_chars))
                for i in range(len(signatures)):
                    for j in range(i + 1, len(signatures)):
                        s1, s2 = signatures[i][1], signatures[j][1]
                        if not s1 or not s2 or (s1 & s2) or ("*" in s1) or ("*" in s2):
                            return True
        elif op is _re_parser.SUBPATTERN and _repeat_contains_branch_overlap(av[3]):
            return True
    return False


def _branch_matches_empty(branch: Any) -> bool:
    for op, av in branch:
        if op in (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT, _re_parser.POSSESSIVE_REPEAT):
            if int(av[0]) > 0 and not _branch_matches_empty(av[2]):
                return False
        elif op is _re_parser.SUBPATTERN:
            if not _branch_matches_empty(av[3]):
                return False
        else:
            return False
    return True


def _branch_first_class(branch: Any) -> set[str]:
    if not branch:
        return {"*"}
    op, av = branch[0]
    if op is _re_parser.LITERAL:
        return {chr(av)}
    if op is _re_parser.IN:
        chars: set[str] = set()
        for sub_op, sub_av in av:
            if sub_op is _re_parser.LITERAL:
                chars.add(chr(sub_av))
            elif sub_op is _re_parser.RANGE:
                lo, hi = sub_av
                if hi - lo <= 64:
                    chars.update(chr(c) for c in range(lo, hi + 1))
                else:
                    return {"*"}
            else:
                return {"*"}
        return chars or {"*"}
    if op is _re_parser.SUBPATTERN:
        return _branch_first_class(av[3])
    if op in (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT, _re_parser.POSSESSIVE_REPEAT):
        return _branch_first_class(av[2])
    return {"*"}


def validate_custom_redaction_pattern(pattern: str) -> re.Pattern[str]:
    """Validate and compile a custom redaction regex with static + dynamic ReDoS guards."""
    raw = str(pattern or "")
    if not raw.strip():
        raise ValueError("custom redaction pattern must be non-empty")
    if len(raw) > MAX_CUSTOM_PATTERN_LEN:
        raise ValueError(f"custom redaction pattern exceeds {MAX_CUSTOM_PATTERN_LEN} characters")
    if re.search(r"(\([^()]*[+*?][^()]*\)|\[[^\]]+\])[+*{?]", raw):
        # Catch common nested constructs quickly before full AST inspection
        if re.search(r"\([^()]*([+*]|\{\d+,?\d*\})[^()]*\)\s*([+*?]|\{\d+,?\d*\})", raw):
            raise ValueError("custom redaction pattern rejected: nested quantifier (ReDoS risk)")
        if re.search(r"\([^()]*\?[^()]*\)\s*([+*]|\{\d+,?\d*\})", raw):
            raise ValueError("custom redaction pattern rejected: optional quantifier inside repetition (ReDoS risk)")
    try:
        parsed = _re_parser.parse(raw)
    except re.error as err:
        raise ValueError(f"invalid custom redaction regex: {err}") from err
    risk = _ast_has_redos_risk(parsed)
    if risk:
        raise ValueError(f"custom redaction pattern rejected: {risk}")
    try:
        compiled = re.compile(raw)
    except re.error as err:
        raise ValueError(f"invalid custom redaction regex: {err}") from err
    if compiled.search("") is not None:
        raise ValueError("custom redaction pattern must not match the empty string")

    probes = (
        "a" * 28 + "!",
        "a" * 28 + "b",
        "0" * 28 + "X",
        "ab" * 16 + "!",
        "x-" * 16 + "Z",
        " " * 28 + "!",
    )
    for sample in probes:
        t0 = time.monotonic()
        compiled.search(sample)
        if time.monotonic() - t0 > _REDOS_PROBE_MAX_SEC:
            raise ValueError("custom redaction pattern rejected: exceeded ReDoS timing probe")
    return compiled


def register_custom_redaction_rule(
    rule_id: str,
    pattern: str,
    *,
    label: str = "",
    profile_id: str = "default",
) -> dict[str, Any]:
    """Add an additive custom redaction rule; built-in rules can never be overridden or disabled."""
    clean_id = str(rule_id or "").strip()
    clean_profile = str(profile_id or "default").strip() or "default"
    if not clean_id:
        raise ValueError("rule_id is required")
    if clean_id in BUILTIN_REDACTION_RULE_IDS:
        raise ValueError("builtin_redaction_rule_immutable")
    compiled = validate_custom_redaction_pattern(pattern)
    entry = {
        "rule_id": clean_id,
        "pattern": str(pattern),
        "label": str(label or clean_id).strip()[:120],
        "profile_id": clean_profile,
        "builtin": False,
        "enabled": True,
        "compiled": compiled,
    }
    with _CUSTOM_RULES_LOCK:
        key = (clean_profile, clean_id)
        if key not in _CUSTOM_RULES:
            count_in_profile = sum(1 for (p, _) in _CUSTOM_RULES if p == clean_profile)
            if count_in_profile >= MAX_CUSTOM_RULES_PER_PROFILE:
                raise ValueError(f"maximum custom redaction rules ({MAX_CUSTOM_RULES_PER_PROFILE}) reached for profile {clean_profile!r}")
        _CUSTOM_RULES[key] = entry
    return {k: v for k, v in entry.items() if k != "compiled"}


def unregister_custom_redaction_rule(rule_id: str, *, profile_id: str = "default") -> bool:
    """Remove a custom redaction rule. Built-in rules are strictly immutable and rejected."""
    clean_id = str(rule_id or "").strip()
    clean_profile = str(profile_id or "default").strip() or "default"
    if clean_id in BUILTIN_REDACTION_RULE_IDS:
        raise ValueError("builtin_redaction_rule_immutable")
    with _CUSTOM_RULES_LOCK:
        return _CUSTOM_RULES.pop((clean_profile, clean_id), None) is not None


def list_redaction_rules(*, profile_id: str = "default", include_builtin: bool = True) -> list[dict[str, Any]]:
    """List immutable built-in rules plus registered custom rules for `profile_id`."""
    clean_profile = str(profile_id or "default").strip() or "default"
    items: list[dict[str, Any]] = []
    if include_builtin:
        for name, pat in _PATTERNS:
            items.append(
                {
                    "rule_id": name,
                    "pattern": pat.pattern,
                    "label": name,
                    "profile_id": "builtin",
                    "builtin": True,
                    "enabled": True,
                }
            )
    with _CUSTOM_RULES_LOCK:
        for (prof, _rid), entry in sorted(_CUSTOM_RULES.items()):
            if prof == clean_profile or (clean_profile == "default" and prof == "default"):
                items.append({k: v for k, v in entry.items() if k != "compiled"})
    return items


def clear_custom_redaction_rules(*, profile_id: str | None = None) -> None:
    """Reset custom rules (used by test isolation / runtime reload)."""
    with _CUSTOM_RULES_LOCK:
        if profile_id is None:
            _CUSTOM_RULES.clear()
        else:
            clean_profile = str(profile_id).strip() or "default"
            for key in [k for k in _CUSTOM_RULES if k[0] == clean_profile]:
                del _CUSTOM_RULES[key]


_PEM_OPEN_PREFIX = "-----BEGIN"
_PEM_END_MARKER = "PRIVATE KEY-----"
_PEM_BLOCK_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")


class StreamingRedactor:
    """Chunk-safe sliding-window secret redactor for SSE/streaming model output.

    Holds back potential cross-chunk secret prefixes (and latches open PEM private-key
    blocks until their closing marker or flush) so split secrets never emit in plaintext.
    """

    def __init__(self, *, window_chars: int = 256) -> None:
        self._window_chars = max(64, int(window_chars))
        self._buffer = ""
        self._in_pem_block = False

    def _effective_window(self) -> int:
        dyn = registered_secret_values()
        longest_dyn = max((len(s) for s in dyn), default=0)
        return max(self._window_chars, longest_dyn + 16)

    def feed(self, chunk: str) -> str:
        """Accept a streaming text chunk and return only the safely-redacted prefix."""
        if not chunk:
            return ""
        self._buffer += str(chunk)

        if self._in_pem_block:
            end_match = _PEM_END_RE.search(self._buffer)
            if end_match is None:
                return ""
            self._in_pem_block = False
            # Redact the complete PEM block now that its closing line arrived.
            self._buffer = redact_text(self._buffer)

        pem_start = _PEM_BLOCK_RE.search(self._buffer)
        if pem_start is not None:
            end_match = _PEM_END_RE.search(self._buffer, pem_start.end())
            if end_match is None:
                safe_prefix = self._buffer[: pem_start.start()]
                self._buffer = self._buffer[pem_start.start() :]
                self._in_pem_block = True
                return redact_text(safe_prefix) if safe_prefix else ""

        # Check for partial `-----BEGIN` marker at the tail of the buffer.
        partial_pem_idx = self._partial_marker_index(self._buffer, _PEM_OPEN_PREFIX)
        win = self._effective_window()
        safe_cut = min(partial_pem_idx, max(0, len(self._buffer) - win)) if partial_pem_idx is not None else max(0, len(self._buffer) - win)

        if safe_cut <= 0:
            return ""

        # Scrub the full buffer first so secrets straddling the cut boundary are already masked.
        scrubbed = redact_text(self._buffer)
        if len(scrubbed) <= win:
            self._buffer = scrubbed
            return ""
        emit_len = max(0, len(scrubbed) - win)
        if partial_pem_idx is not None:
            recheck = _partial_marker_pos(scrubbed, _PEM_OPEN_PREFIX)
            if recheck is not None:
                emit_len = min(emit_len, recheck)
        # Avoid splitting an inserted REDACTED marker or open PEM block across emit boundary.
        pem_after = _PEM_BLOCK_RE.search(scrubbed)
        if pem_after is not None and _PEM_END_RE.search(scrubbed, pem_after.end()) is None:
            emit_len = min(emit_len, pem_after.start())
            self._in_pem_block = True
        if emit_len <= 0:
            self._buffer = scrubbed
            return ""
        out = scrubbed[:emit_len]
        self._buffer = scrubbed[emit_len:]
        return out

    def flush(self) -> str:
        """Flush and fully redact any remaining buffered text at end of stream."""
        remaining = self._buffer
        self._buffer = ""
        self._in_pem_block = False
        if not remaining:
            return ""
        if _PEM_BLOCK_RE.search(remaining) is not None and _PEM_END_RE.search(remaining) is None:
            return _PEM_BLOCK_RE.sub(REDACTED, remaining[: remaining.find("-----BEGIN")] + REDACTED)
        return redact_text(remaining)

    @staticmethod
    def _partial_marker_index(text: str, marker: str) -> int | None:
        return _partial_marker_pos(text, marker)


def _partial_marker_pos(text: str, marker: str) -> int | None:
    max_k = min(len(marker) - 1, len(text))
    for k in range(max_k, 0, -1):
        if text.endswith(marker[:k]):
            return len(text) - k
    return None


def redact(value: Any, *, _key: str = "") -> Any:
    """Recursively redact a JSON-like structure.

    Keys whose *name* is secret have their value replaced wholesale, so a secret with
    an unrecognisable shape still never reaches a log or an event payload.
    """
    if isinstance(value, dict):
        return {
            str(key): (REDACTED if is_secret_key(str(key)) and item not in (None, "") else redact(item, _key=str(key))) for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def redact_env(environ: dict[str, str]) -> dict[str, str]:
    """Project an environment mapping into something safe to persist."""
    return {key: (REDACTED if is_secret_key(key) else redact_text(str(value))) for key, value in environ.items()}


def assert_clean(payload: Any, *, where: str) -> None:
    """Fail loudly if a supposedly-clean payload still contains a secret shape.

    Used by the tests and by the audit/artifact writers as a last line of defence.
    """
    pending = [payload]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            for key, item in value.items():
                name = str(key)
                if is_secret_key(name) and item not in (None, "", REDACTED):
                    raise ValueError(f"unredacted secret field detected in {where}")
                pending.extend((name, item))
        elif isinstance(value, (list, tuple)):
            pending.extend(value)
        elif isinstance(value, str) and redact_text(value) != value:
            # Inspect actual strings with the same JSON/Python-reference semantics
            # as redaction. repr(container) is not the source and changes its syntax.
            raise ValueError(f"unredacted secret detected in {where}")
