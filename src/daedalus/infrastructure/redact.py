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
    ("bearer", re.compile(r"(?i)(?<![A-Za-z0-9_])Bearer\s+[A-Za-z0-9._\-+/=]{12,}")),
    (
        "key_value",
        re.compile(
            r"(?i)(?<![A-Za-z0-9_])("
            r"(?:[A-Za-z0-9]+[_-]){0,8}"
            r"(?:api[ _-]?key|access[ _-]?key|secret[ _-]?key|private[ _-]?key|"
            r"signing[ _-]?key|encryption[ _-]?key|secret|token|password|passwd|credential)"
            r")(?![A-Za-z0-9_])\s*[:=：]\s*"
            # A quoted literal remains credential-shaped even with punctuation.
            # An unquoted Python call/subscript is a computed value, not a
            # hard-coded credential. Requiring a complete bare value prevents
            # matching just `self._peek` in `token = self._peek()`.
            r"(?:[\"'][^\r\n\"']{8,}[\"']|"
            r"[^\s\"',;()\[\]{}]{8,}(?=$|[\s\"',;)\]}]))"
            r"(?:[ \t]+(?:or|and)[ \t]+(?:[\"'][^\r\n\"']{8,}[\"']|"
            r"[^\s\"',;()\[\]{}]{8,}(?=$|[\s\"',;)\]}])))*"
        ),
    ),
    (
        "url_credentials",
        re.compile(r"(?<![A-Za-z0-9+.\-])(?P<scheme>[a-z][a-z0-9+.\-]{0,15})://[^/\s:@]+:[^/\s@]+@"),
    ),
)

_QUOTED_KV_RE = re.compile(
    r"(?i)(?P<kq>[\"']?)"
    r"(?<![A-Za-z0-9_])(?P<key>(?:[A-Za-z0-9]+[_-]){0,8}"
    r"(?:api[ _-]?key|access[ _-]?key|secret[ _-]?key|private[ _-]?key|"
    r"signing[ _-]?key|encryption[ _-]?key|secret|token|password|passwd|credential))"
    r"(?P<kq2>[\"'])\s*:\s*"
    r"(?:"
    r"\"(?P<val_d>(?:[^\"\r\n\\]|\\.)+)\""
    r"|'(?P<val_s>(?:[^'\r\n\\]|\\.)+)'"
    r")"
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


def redact_text(text: str, *, profile_id: str | None = None) -> str:
    """Scrub value-shaped secrets from arbitrary text."""
    result = text
    objects = list(json_objects(text))
    if objects:
        parts, offset = [], 0
        try:
            for start, end, value in objects:
                parts.append(redact_text(text[offset:start], profile_id=profile_id))
                scrubbed = redact(value, profile_id=profile_id)
                parts.append(text[start:end] if scrubbed == value else json.dumps(scrubbed, ensure_ascii=False))
                offset = end
            parts.append(redact_text(text[offset:], profile_id=profile_id))
            return "".join(parts)
        except RecursionError:
            pass
    for name, pattern in _PATTERNS:
        if name == "url_credentials":
            if "://" in result:
                result = pattern.sub(lambda m: f"{m.group('scheme')}://{REDACTED}@", result)
        elif name == "bearer":
            result = pattern.sub(f"Bearer {REDACTED}", result)
        elif name == "key_value":
            if ":" in result or "=" in result or "：" in result:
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
    if ":" in result and ('"' in result or "'" in result):
        def _sub_quoted_kv(m: re.Match[str]) -> str:
            if m.group("kq") and m.group("kq") != m.group("kq2"):
                return m.group(0)
            if not is_secret_key(m.group("key")):
                return m.group(0)
            val_d = m.group("val_d")
            vq = '"' if val_d is not None else "'"
            val = val_d if val_d is not None else (m.group("val_s") or "")
            if len(val) < 4 or val == REDACTED:
                return m.group(0)
            return f'{m.group("kq")}{m.group("key")}{m.group("kq2")}: {vq}{REDACTED}{vq}'

        result = _QUOTED_KV_RE.sub(_sub_quoted_kv, result)
    dynamic_secrets = registered_secret_values()
    if dynamic_secrets:
        for secret in sorted(dynamic_secrets, key=len, reverse=True):
            if secret in result:
                result = result.replace(secret, REDACTED)
    custom_compiled = _snapshot_custom_patterns(profile_id=profile_id)
    for compiled in custom_compiled:
        result = compiled.sub(REDACTED, result)
    return result


BUILTIN_REDACTION_RULE_IDS: frozenset[str] = frozenset(name for name, _ in _PATTERNS)


def _snapshot_custom_patterns(*, profile_id: str | None = None) -> tuple[re.Pattern[str], ...]:
    with _CUSTOM_RULES_LOCK:
        if profile_id is None:
            return tuple(entry["compiled"] for entry in _CUSTOM_RULES.values())
        clean_prof = str(profile_id or "default").strip() or "default"
        return tuple(
            entry["compiled"]
            for (prof, _rid), entry in _CUSTOM_RULES.items()
            if prof == clean_prof or prof == "default"
        )


def _classes_overlap(s1: set[str], s2: set[str]) -> bool:
    return not s1 or not s2 or ("*" in s1) or ("*" in s2) or bool(s1 & s2)


def _ast_has_redos_risk(parsed: Any, *, repeat_depth: int = 0) -> str | None:
    """Inspect parsed regex AST for exponential and polynomial ReDoS backtracking."""
    prev_unbounded_class: set[str] | None = None
    optional_chain_class: set[str] | None = None
    optional_chain_len = 0
    for op, av in parsed:
        if op in (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT, _re_parser.POSSESSIVE_REPEAT):
            min_c, max_c, sub = av
            if max_c is not _re_parser.MAXREPEAT and int(max_c) > 1000:
                return f"quantifier upper bound {max_c} exceeds safe limit"
            is_unbounded = max_c is _re_parser.MAXREPEAT
            is_variable = is_unbounded or int(max_c) > int(min_c)
            is_optional_only = (not is_unbounded) and int(min_c) == 0 and int(max_c) == 1
            # Any repeat with upper bound >= 2 (including fixed `{2}`/`{5}`) increases repeat_depth
            # so inner variable quantifiers like `(a+){5}` are caught while fixed-in-fixed like
            # `([0-9]{3}-){2}` remains allowed.
            is_multi_repeat = is_unbounded or int(max_c) >= 2

            if repeat_depth >= 1 and is_variable:
                if is_optional_only:
                    return "nested optional quantifier inside repetition (ReDoS risk)"
                return "nested quantifier detected (ReDoS risk)"

            if is_optional_only:
                cur_opt_class = _branch_first_class(sub)
                if optional_chain_class is not None and _classes_overlap(optional_chain_class, cur_opt_class):
                    optional_chain_len += 1
                    if optional_chain_len >= 8:
                        return "excessive chained optional quantifiers (ReDoS risk)"
                else:
                    optional_chain_class = cur_opt_class
                    optional_chain_len = 1
            else:
                optional_chain_class = None
                optional_chain_len = 0

            if is_unbounded or (is_variable and (int(max_c) - int(min_c)) >= 16):
                cur_class = _branch_first_class(sub)
                if prev_unbounded_class is not None and _classes_overlap(prev_unbounded_class, cur_class):
                    return "adjacent overlapping unbounded quantifiers (polynomial ReDoS risk)"
                prev_unbounded_class = cur_class
            elif int(min_c) > 0:
                prev_unbounded_class = None
            # Note: nullable/optional atoms (`min_c == 0`, e.g. `x?`) do NOT clear `prev_unbounded_class`,
            # preventing bypasses like `a+x?a+x?b` from slipping past static AST checks.

            next_depth = repeat_depth + (1 if is_multi_repeat else 0)
            nested_err = _ast_has_redos_risk(sub, repeat_depth=next_depth)
            if nested_err:
                return nested_err
            if next_depth >= 1 and _repeat_contains_branch_overlap(sub):
                return "overlapping alternation inside repetition (ReDoS risk)"
        elif op is _re_parser.SUBPATTERN:
            _gid, _add_flags, _del_flags, sub = av
            optional_chain_class = None
            optional_chain_len = 0
            nested_err = _ast_has_redos_risk(sub, repeat_depth=repeat_depth)
            if nested_err:
                return nested_err
            if not _branch_matches_empty(sub):
                prev_unbounded_class = None
        elif op is _re_parser.BRANCH:
            _none, branches = av
            optional_chain_class = None
            optional_chain_len = 0
            for branch in branches:
                nested_err = _ast_has_redos_risk(branch, repeat_depth=repeat_depth)
                if nested_err:
                    return nested_err
            prev_unbounded_class = None
        elif op is _re_parser.GROUPREF and repeat_depth >= 1:
            return "backreference inside repetition (ReDoS risk)"
        elif op in (_re_parser.ASSERT, _re_parser.ASSERT_NOT):
            _dir, sub = av
            nested_err = _ast_has_redos_risk(sub, repeat_depth=repeat_depth)
            if nested_err:
                return nested_err
        else:
            prev_unbounded_class = None
            optional_chain_class = None
            optional_chain_len = 0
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


_CAT_SPACE_CHARS: frozenset[str] = frozenset(" \t\r\n\f\v")
_CAT_DIGIT_CHARS: frozenset[str] = frozenset("0123456789")
_CAT_WORD_CHARS: frozenset[str] = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")


def _category_chars(cat: Any) -> set[str]:
    if cat is _re_parser.CATEGORY_SPACE:
        return set(_CAT_SPACE_CHARS)
    if cat is _re_parser.CATEGORY_DIGIT:
        return set(_CAT_DIGIT_CHARS)
    if cat is _re_parser.CATEGORY_WORD:
        return set(_CAT_WORD_CHARS)
    return {"*"}


def _branch_first_class(branch: Any) -> set[str]:
    if not branch:
        return {"*"}
    op, av = branch[0]
    if op is _re_parser.LITERAL:
        return {chr(av)}
    if op is _re_parser.CATEGORY:
        return _category_chars(av)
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
            elif sub_op is _re_parser.CATEGORY:
                sub_chars = _category_chars(sub_av)
                if "*" in sub_chars:
                    return {"*"}
                chars.update(sub_chars)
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
        "a" * 32 + "!",
        "a" * 256 + "!",
        "0" * 256 + "X",
        "ab" * 128 + "!",
        "x-" * 128 + "Z",
        " " * 256 + "!",
    )
    for sample in probes:
        t0 = time.monotonic()
        compiled.search(sample)
        if time.monotonic() - t0 > 0.02:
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
    if clean_id in BUILTIN_REDACTION_RULE_IDS or clean_id.lower() in BUILTIN_REDACTION_RULE_IDS:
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
    if clean_id in BUILTIN_REDACTION_RULE_IDS or clean_id.lower() in BUILTIN_REDACTION_RULE_IDS:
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

_STREAM_FIXED_PREFIXES: tuple[str, ...] = (
    "dwdev_",
    "sk-",
    "sk-ant-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxa-",
    "xoxp-",
    "xoxr-",
    "xoxs-",
    "AIza",
    "eyJ",
)
_STREAM_LOWER_KEYWORDS: tuple[str, ...] = (
    "bearer",
    "api",
    "access",
    "secret",
    "private",
    "signing",
    "encryption",
    "token",
    "password",
    "passwd",
    "credential",
)
_STREAM_URL_SCHEMES: tuple[str, ...] = (
    "http://",
    "https://",
    "ftp://",
    "ftps://",
    "smtp://",
    "smtps://",
    "imap://",
    "imaps://",
    "postgres://",
    "postgresql://",
    "postgres+psycopg://",
    "postgresql+asyncpg://",
    "mysql://",
    "redis://",
    "rediss://",
    "mongodb://",
    "mongodb+srv://",
    "amqp://",
    "ws://",
    "wss://",
    "ssh://",
    "sftp://",
    "ldap://",
    "ldaps://",
)
_STREAM_BEARER_TAIL_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])bearer(?:\s+[A-Za-z0-9._\-+/=]*)?$")
_STREAM_JWT_TAIL_RE = re.compile(r"(?<![A-Za-z0-9_])eyJ[A-Za-z0-9_\-.]*$")
_STREAM_KV_TAIL_RE = re.compile(
    r"(?i)[\"']?(?<![A-Za-z0-9_])(?:[A-Za-z0-9]+[_-]){0,8}"
    r"(?:"
    r"(?:api|access|secret|private|signing|encryption)(?:[ \t]+(?:k(?:e(?:y)?)?)?)?"
    r"|(?:api[ _-]?key|access[ _-]?key|secret[ _-]?key|private[ _-]?key|"
    r"signing[ _-]?key|encryption[ _-]?key|secret|token|password|passwd|credential)"
    r"(?:[\"']?[ \t]*|[\"']?\s*[:=：]\s*(?:"
    r"\"(?:[^\"\r\n\\]|\\.)*\\?"
    r"|'(?:[^'\r\n\\]|\\.)*\\?"
    r"|[^\s\"',;()\[\]{}]*"
    r")?)"
    r")$"
)
_STREAM_KV_CONT_TAIL_RE = re.compile(
    r"(?i)^[ \t]+(?:o(?:r(?:[ \t]+(?:[\"'][^\r\n\"']*|[^\s\"',;()\[\]{}]*)?)?)?"
    r"|a(?:n(?:d(?:[ \t]+(?:[\"'][^\r\n\"']*|[^\s\"',;()\[\]{}]*)?)?)?)?)?$"
)
_STREAM_URL_TAIL_RE = re.compile(r"[a-z][a-z0-9+.\-]{0,15}:(?:/(?:/[^\s@\"'<>]*)?)?$", re.IGNORECASE)
_STREAM_WORD_TAIL_RE = re.compile(r"[A-Za-z0-9_\-]+$")

_UNICODE_WHITESPACE_CODEPOINTS: tuple[int, ...] = (
    0x09,
    0x0A,
    0x0B,
    0x0C,
    0x0D,
    0x1C,
    0x1D,
    0x1E,
    0x1F,
    0x20,
    0x85,
    0xA0,
    0x1680,
    0x2000,
    0x2001,
    0x2002,
    0x2003,
    0x2004,
    0x2005,
    0x2006,
    0x2007,
    0x2008,
    0x2009,
    0x200A,
    0x2028,
    0x2029,
    0x202F,
    0x205F,
    0x3000,
)


def _extract_ast_literal_prefixes(parsed: Any) -> list[str]:
    """Extract leading literal prefixes from parsed regex AST (supports SUBPATTERN & BRANCH)."""
    chars: list[str] = []
    for op, av in parsed:
        if op == _re_parser.LITERAL:
            chars.append(chr(av))
        elif op == _re_parser.AT:
            continue
        elif op == _re_parser.SUBPATTERN and not chars:
            if av[1] or av[2]:
                # Scoped inline flags like `(?i:...)` or `(?-i:...)` cannot rely on top-level `pat.flags`.
                return []
            return _extract_ast_literal_prefixes(av[3])
        elif op == _re_parser.BRANCH and not chars:
            prefixes: list[str] = []
            for br in av[1]:
                br_prefs = _extract_ast_literal_prefixes(br)
                if not br_prefs or any(len(p) < 2 for p in br_prefs):
                    return []
                prefixes.extend(br_prefs)
            return prefixes
        else:
            break
    pref = "".join(chars)
    return [pref] if len(pref) >= 2 else []


def _extract_regex_literal_prefixes(pattern: str) -> list[str]:
    """Extract leading literal prefixes (length >= 2) of a regex pattern, or empty list."""
    try:
        parsed = _re_parser.parse(pattern)
    except re.error:
        return []
    return _extract_ast_literal_prefixes(parsed)


def _ast_may_match_whitespace(parsed: Any) -> bool:
    """Conservative AST walk: True unless every atom is provably non-whitespace."""
    for op, av in parsed:
        if op is _re_parser.LITERAL:
            if chr(av).isspace():
                return True
        elif op is _re_parser.AT:
            continue
        elif op is _re_parser.CATEGORY:
            if av not in (_re_parser.CATEGORY_WORD, _re_parser.CATEGORY_DIGIT, _re_parser.CATEGORY_NOT_SPACE):
                return True
        elif op is _re_parser.IN:
            if av and av[0][0] is _re_parser.NEGATE:
                return True
            for sub_op, sub_av in av:
                if sub_op is _re_parser.LITERAL:
                    if chr(sub_av).isspace():
                        return True
                elif sub_op is _re_parser.RANGE:
                    lo, hi = sub_av
                    if (hi - lo) > 64 or any(lo <= cp <= hi for cp in _UNICODE_WHITESPACE_CODEPOINTS):
                        return True
                elif sub_op is _re_parser.CATEGORY:
                    if sub_av not in (_re_parser.CATEGORY_WORD, _re_parser.CATEGORY_DIGIT, _re_parser.CATEGORY_NOT_SPACE):
                        return True
                else:
                    return True
        elif op is _re_parser.SUBPATTERN:
            if _ast_may_match_whitespace(av[3]):
                return True
        elif op in (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT, _re_parser.POSSESSIVE_REPEAT):
            if _ast_may_match_whitespace(av[2]):
                return True
        elif op is _re_parser.BRANCH:
            if any(_ast_may_match_whitespace(br) for br in av[1]):
                return True
        else:
            # ANY (`.`), NOT_LITERAL, GROUPREF, ASSERT, unknown -> conservative True
            return True
    return False


def _pattern_may_match_whitespace(pattern: str) -> bool:
    """Conservative check whether a custom regex pattern can match any whitespace character."""
    try:
        parsed = _re_parser.parse(pattern)
    except re.error:
        return True
    return _ast_may_match_whitespace(parsed)


class StreamingRedactor:
    """Chunk-safe prefix-aware secret redactor for SSE/streaming model output.

    - Never mutates the trailing buffer with prematurely redacted placeholders while a
      secret may still be growing across chunks (prevents split-token suffix leaks).
    - Emits provably safe normal text immediately so streaming TTFT stays low, while
      holding back potential secret prefixes, open PEM blocks, and dynamic/custom matches.
    """

    def __init__(self, *, window_chars: int = 256) -> None:
        self._window_chars = max(16, int(window_chars))
        self._buffer = ""
        self._in_pem_block = False
        self._prev_emitted_alnum = False

    def _effective_window(self) -> int:
        dyn = registered_secret_values()
        longest_dyn = max((len(s) for s in dyn), default=0)
        return max(self._window_chars, longest_dyn + 16)

    def _redact_segment(self, segment: str) -> str:
        if not segment:
            return ""
        if self._prev_emitted_alnum and (segment[0] in {"_", "-"} or segment.startswith("://")):
            redacted = redact_text("x" + segment)
            out = redacted[1:] if redacted.startswith("x") else redacted
        else:
            out = redact_text(segment)
        if out:
            self._prev_emitted_alnum = out[-1].isalnum() or out[-1] == "_"
        return out

    def _tail_safe_cut(self, text: str) -> int:
        """Compute the largest prefix length of `text` that cannot split or prematurely emit a secret."""
        n = len(text)
        safe_cut = n

        # 1. Partial or unclosed `-----BEGIN` PEM header.
        partial_pem = _partial_marker_pos(text, _PEM_OPEN_PREFIX)
        if partial_pem is not None:
            safe_cut = min(safe_cut, partial_pem)
        open_begin = text.rfind(_PEM_OPEN_PREFIX)
        if open_begin != -1 and _PEM_END_RE.search(text, open_begin) is None:
            safe_cut = min(safe_cut, open_begin)

        # 2. Custom redaction rules: hold only potentially-matching tails so unrelated safe chunks stream promptly.
        custom_pats = _snapshot_custom_patterns()
        if custom_pats:
            win = self._effective_window()
            text_lower = text.lower()
            for pat in custom_pats:
                for m in pat.finditer(text):
                    if m.end() >= n or (m.start() < safe_cut < m.end()):
                        safe_cut = min(safe_cut, m.start())
                lit_prefs = _extract_regex_literal_prefixes(pat.pattern)
                if lit_prefs:
                    ci = bool(pat.flags & re.IGNORECASE)
                    haystack = text_lower if ci else text
                    for pref in lit_prefs:
                        needle = pref.lower() if ci else pref
                        p_idx = _partial_marker_pos(haystack, needle)
                        if p_idx is not None:
                            safe_cut = min(safe_cut, p_idx)
                        last_pref = haystack.rfind(needle)
                        if (
                            last_pref != -1
                            and (n - last_pref) < win
                            and not any(m.start() == last_pref and m.end() < n for m in pat.finditer(text, last_pref))
                        ):
                            safe_cut = min(safe_cut, last_pref)
                elif not _pattern_may_match_whitespace(pat.pattern):
                    # Cannot span whitespace -> holding only the trailing non-whitespace token suffices.
                    m_tail = re.search(r"\S+$", text)
                    if m_tail is not None:
                        safe_cut = min(safe_cut, m_tail.start())
                else:
                    safe_cut = min(safe_cut, max(0, n - win))

        # 3. Dynamic registered secrets: hold any trailing proper prefix or spanning occurrence.
        for sec in registered_secret_values():
            if not sec:
                continue
            p_idx = _partial_marker_pos(text, sec)
            if p_idx is not None:
                safe_cut = min(safe_cut, p_idx)
            start_pos = 0
            while True:
                found = text.find(sec, start_pos)
                if found == -1:
                    break
                end_pos = found + len(sec)
                if end_pos >= n or (found < safe_cut < end_pos):
                    safe_cut = min(safe_cut, found)
                start_pos = found + 1

        # 4. Built-in regex patterns: never cut inside or emit a still-growing tail match.
        # Mirror `_redact_segment` leading-alnum context so compound keys split after their prefix
        # (e.g. `db` emitted, buffer starts with `_password=` or `_password": "..."` or `-api-key=`)
        # and arbitrary URL schemes (`bolt` emitted, buffer starts with `://user:pass@`) stay held.
        use_alnum_ctx = bool(self._prev_emitted_alnum and text and (text[0] in {"_", "-"} or text.startswith("://")))
        ctx_text = ("x" + text) if use_alnum_ctx else text
        ctx_offset = 1 if use_alnum_ctx else 0

        for _name, pat in _PATTERNS:
            if _name == "pem_private_key" and "-----BEGIN " not in ctx_text:
                continue
            if _name == "device_token" and "dwdev_" not in ctx_text:
                continue
            if _name in {"openai_key", "anthropic_key"} and "sk-" not in ctx_text:
                continue
            if _name == "github_token" and "_" not in ctx_text:
                continue
            if _name == "aws_key" and "AKIA" not in ctx_text and "ASIA" not in ctx_text:
                continue
            if _name == "slack_token" and "xox" not in ctx_text:
                continue
            if _name == "google_key" and "AIza" not in ctx_text:
                continue
            if _name == "jwt" and "eyJ" not in ctx_text:
                continue
            if _name == "url_credentials" and "://" not in ctx_text:
                continue
            if _name == "key_value" and ":" not in ctx_text and "=" not in ctx_text and "：" not in ctx_text:
                continue
            for m in pat.finditer(ctx_text):
                m_start = max(0, m.start() - ctx_offset)
                m_end = m.end() - ctx_offset
                if (
                    m_end >= n
                    or (m_start < safe_cut < m_end)
                    or (_name == "key_value" and _STREAM_KV_CONT_TAIL_RE.match(ctx_text[m.end() :]))
                ):
                    safe_cut = min(safe_cut, m_start)
        if ":" in ctx_text and ('"' in ctx_text or "'" in ctx_text):
            for m in _QUOTED_KV_RE.finditer(ctx_text):
                m_start = max(0, m.start() - ctx_offset)
                m_end = m.end() - ctx_offset
                if m_end >= n or (m_start < safe_cut < m_end):
                    safe_cut = min(safe_cut, m_start)

        # 5. Unfinished secret prefixes at the tail (before minimum regex length is reached).
        m_bearer = _STREAM_BEARER_TAIL_RE.search(text)
        if m_bearer is not None:
            safe_cut = min(safe_cut, m_bearer.start())

        m_jwt = _STREAM_JWT_TAIL_RE.search(text)
        if m_jwt is not None:
            safe_cut = min(safe_cut, m_jwt.start())

        ctx_lower = ctx_text.lower()
        if any(kw in ctx_lower for kw in _STREAM_LOWER_KEYWORDS):
            m_kv = _STREAM_KV_TAIL_RE.search(ctx_text)
            if m_kv is not None:
                safe_cut = min(safe_cut, max(0, m_kv.start() - ctx_offset))

        use_url_ctx = bool(
            self._prev_emitted_alnum and text and (text in {":", ":/"} or text.startswith("://"))
        )
        url_ctx_text = ("x" + text) if use_url_ctx else text
        url_ctx_offset = 1 if use_url_ctx else 0
        if ":" in url_ctx_text:
            m_url = _STREAM_URL_TAIL_RE.search(url_ctx_text)
            if m_url is not None:
                safe_cut = min(safe_cut, max(0, m_url.start() - url_ctx_offset))

        m_word = _STREAM_WORD_TAIL_RE.search(text)
        if m_word is not None:
            word = m_word.group(0)
            word_lower = word.lower()
            hyphen_tail = word.rsplit("-", 1)[-1] if "-" in word else word
            hold_word = False
            compound_only = False
            for pref in _STREAM_FIXED_PREFIXES:
                if (
                    pref.startswith(word)
                    or word.startswith(pref)
                    or (hyphen_tail and (pref.startswith(hyphen_tail) or hyphen_tail.startswith(pref)))
                    or pref in word
                ):
                    hold_word = True
                    break
            if not hold_word:
                for kw in _STREAM_LOWER_KEYWORDS:
                    if kw.startswith(word_lower) or word_lower.endswith(kw):
                        hold_word = True
                        break
            if not hold_word:
                for scheme in _STREAM_URL_SCHEMES:
                    if scheme.startswith(word_lower):
                        hold_word = True
                        break
            if not hold_word and (word.endswith(("_", "-")) or "_" in word or "-" in word):
                # Could be compound key_value prefix like `my_api`, `my_key`, or `sk-`
                tail_seg = word_lower.rsplit("_", 1)[-1].rsplit("-", 1)[-1]
                if not tail_seg or any(kw.startswith(tail_seg) or tail_seg.endswith(kw) for kw in (*_STREAM_LOWER_KEYWORDS, "key")):
                    hold_word = True
                    compound_only = True
            if hold_word:
                hold_start = m_word.start()
                if compound_only and len(word) > 32:
                    # Keep at most the last two separator-delimited segments (e.g. `_api_key`)
                    # so long non-secret hyphen chains (`a-a-a-...`) stay O(1) bounded.
                    sep_positions = [i for i, ch in enumerate(word) if ch in {"_", "-"}]
                    if len(sep_positions) >= 2:
                        hold_start = m_word.start() + sep_positions[-2]
                safe_cut = min(safe_cut, hold_start)

        return max(0, safe_cut)

    def feed(self, chunk: str) -> str:
        """Accept a streaming text chunk and return only the safely-redacted prefix."""
        if not chunk:
            return ""
        self._buffer += str(chunk)
        emitted_parts: list[str] = []

        if self._in_pem_block:
            end_match = _PEM_END_RE.search(self._buffer)
            if end_match is None:
                return ""
            self._in_pem_block = False
            emitted_parts.append(self._redact_segment(self._buffer[: end_match.end()]))
            self._buffer = self._buffer[end_match.end() :]

        # Flush any complete PEM blocks first, and latch on any open PEM block.
        while True:
            pem_start = _PEM_BLOCK_RE.search(self._buffer)
            if pem_start is None:
                break
            end_match = _PEM_END_RE.search(self._buffer, pem_start.end())
            if end_match is None:
                safe_prefix = self._buffer[: pem_start.start()]
                self._buffer = self._buffer[pem_start.start() :]
                self._in_pem_block = True
                if safe_prefix:
                    emitted_parts.append(self._redact_segment(safe_prefix))
                return "".join(emitted_parts)
            emitted_parts.append(self._redact_segment(self._buffer[: end_match.end()]))
            self._buffer = self._buffer[end_match.end() :]

        if not self._buffer:
            return "".join(emitted_parts)

        safe_cut = self._tail_safe_cut(self._buffer)
        if safe_cut > 0:
            emitted_parts.append(self._redact_segment(self._buffer[:safe_cut]))
            self._buffer = self._buffer[safe_cut:]
        return "".join(emitted_parts)

    def flush(self) -> str:
        """Flush and fully redact any remaining buffered text at end of stream."""
        remaining = self._buffer
        self._buffer = ""
        self._in_pem_block = False
        if not remaining:
            self._prev_emitted_alnum = False
            return ""
        pem_match = _PEM_BLOCK_RE.search(remaining)
        if pem_match is not None and _PEM_END_RE.search(remaining, pem_match.end()) is None:
            prefix_redacted = self._redact_segment(remaining[: pem_match.start()])
            self._prev_emitted_alnum = False
            return prefix_redacted + REDACTED
        out = self._redact_segment(remaining)
        self._prev_emitted_alnum = False
        return out

    @staticmethod
    def _partial_marker_index(text: str, marker: str) -> int | None:
        return _partial_marker_pos(text, marker)


def _partial_marker_pos(text: str, marker: str) -> int | None:
    max_k = min(len(marker) - 1, len(text))
    for k in range(max_k, 0, -1):
        if text.endswith(marker[:k]):
            return len(text) - k
    return None


def redact(value: Any, *, _key: str = "", profile_id: str | None = None) -> Any:
    """Recursively redact a JSON-like structure.

    Keys whose *name* is secret have their value replaced wholesale, so a secret with
    an unrecognisable shape still never reaches a log or an event payload.
    """
    if isinstance(value, dict):
        return {
            str(key): (REDACTED if is_secret_key(str(key)) and item not in (None, "") else redact(item, _key=str(key), profile_id=profile_id))
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item, profile_id=profile_id) for item in value]
    if isinstance(value, str):
        return redact_text(value, profile_id=profile_id)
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
