"""redact — secret redaction for anything that can leave the process.

Spec §8: secrets must never reach Git, event payloads, execution logs, LLM prompts
or artifacts. This module is the single choke point that makes that claim testable.
"""

from __future__ import annotations

import ast
import json
import re
import threading
from contextlib import suppress
from typing import Any

REDACTED = "***REDACTED***"

_DYNAMIC_SECRETS_LOCK = threading.RLock()
_DYNAMIC_SECRETS: set[str] = set()
_MIN_DYNAMIC_SECRET_LEN = 8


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
    return result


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
