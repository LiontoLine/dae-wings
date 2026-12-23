"""Zero-LLM Chinese/ISO deadline, checklist & multi-event parser for Dae-Wings Commitments."""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta, tzinfo
from typing import Any

from daedalus.harness.triggers import detect_local_timezone_name, resolve_tzinfo

PURE_QA_RE = re.compile(
    r"(什么是|有什么区别|区别是什么|怎么理解|为什么叫|工作原理|介绍一下|"
    r"difference\s+between|what\s+is|how\s+does)",
    re.IGNORECASE,
)

_NEGATION_OR_DONE_RE = re.compile(
    r"(不用|不需要|无需|不必|取消|作废|改期了|已经交|交过|已完成|已提交|办完|提交过|"
    r"不用提醒|别提醒|如果|假如|假设)"
)

_AI_REQUEST_OR_PREF_RE = re.compile(
    r"(?:请?帮我(?:把|整理|总结|列出|生成|写|起草|改写|更新|分析|对比|汇总|查|搜|抓取|翻译|解释|规划|看下|看看)|"
    r"请(?:你)?(?:把|按|帮|根据|基于|用|帮我)|"
    r"以后(?:我|所有|每次|默认|都)|"
    r"默认(?:用|按|以)|"
    r"不要超过)"
)

_USER_COMMITMENT_OVERRIDE_RE = re.compile(
    r"(?:提醒我|别忘了|记得|务必|截止|前要|前交|前提交|前发|报销|开会|汇报|面试|预约|办理|携带|带上|要带|需要带|材料清单|准备材料|材料包括|材料有)"
)

_TODAY_ACTION_CUE_RE = re.compile(
    r"(?:提醒我|别忘了|记得|务必|前|之前|截止|提交|交齐|交材料|交报告|报销|开会|汇报|面试|预约|办理|参加|发送|核对|要交|要发|要办|要开)"
)

_EXPLICIT_CHECKLIST_CUE_RE = re.compile(
    r"(?:清单|材料包括|材料有|所需材料|必备材料|准备材料|携带|带上|要带|需要带|需准备|需要准备|需提供|需要提供)"
)
_BAD_CHECKLIST_TOKEN_RE = re.compile(
    r"(?:/|\.md\b|\.txt\b|\.py\b|\.json\b|\.csv\b|"
    r"^(?:把|将|让|请|但|如果|希望|然后|标注|落盘|更新|整理|总结|确认|讨论|查看|排查|处理|分析|修改|核对|评估|了解|研究|完成|继续|注意|考虑|去|先|再))",
    re.IGNORECASE,
)

_CN_DIGIT = {
    "零": 0,
    "一": 1,
    "二": 2,
    "两": 2,
    "三": 3,
    "四": 4,
    "五": 5,
    "六": 6,
    "七": 7,
    "八": 8,
    "九": 9,
}
_WEEKDAY_MAP = {"一": 0, "二": 1, "三": 2, "四": 3, "五": 4, "六": 5, "日": 6, "天": 6}

_HOUR_PATTERN = r"(?P<hour>\d{1,2}|十二|十一|十|[一二两三四五六七八九])"
_MIN_PATTERN = (
    r"(?:"
    r":(?P<colon_min>\d{1,2})"
    r"|：(?P<fcolon_min>\d{1,2})"
    r"|点(?P<half>半)"
    r"|点(?P<cn_min>\d{1,2}|[二三四五]?十[一二三四五六七八九]?|零?[一二三四五六七八九])分?"
    r"|点整?"
    r")"
)
_TIME_EXPR = (
    r"(?P<period>上午|早上|清晨|中午|下午|傍晚|晚上)?\s*"
    rf"(?:{_HOUR_PATTERN}\s*{_MIN_PATTERN})?"
)

_DEADLINE_WEEKDAY_RE = re.compile(rf"(?P<prefix>本|这|下)?周(?P<wd>[一二三四五六日天])\s*{_TIME_EXPR}\s*(?:前|之前|截止)?")
_DEADLINE_REL_DAY_RE = re.compile(rf"(?P<day>今天|今日|明日|明天|后天)\s*{_TIME_EXPR}\s*(?:前|之前|截止)?")
_DEADLINE_MONTH_DAY_RE = re.compile(rf"(?:(?P<year>\d{{4}})年)?(?P<month>\d{{1,2}})月(?P<day>\d{{1,2}})[日号]\s*{_TIME_EXPR}\s*(?:前|之前|截止)?")
_CHECKLIST_CLAUSE_RE = re.compile(
    r"(?:(?<![不主纪概重必摘提])(?:需准备|需要准备|需提供|需要提供|请准备|准备材料|材料包括|材料有|所需材料|必备材料|携带|带上|附上|要带|需要带|清单(?:如下|包括|有|为)?)|"
    r"(?<![不无])(?:准备|需要)(?=[：:]|\s*[\u4e00-\u9fffA-Za-z0-9]{1,12}[、,，和与及]))[:：]?\s*([^\n。！？；]+)"
)
_DEADLINE_NEED_ITEM_RE = re.compile(r"(?<![不无])(?:需要|准备)[:：]?\s*([^\n，,。！？；]{2,20})")
_ACTION_TITLE_RE = re.compile(
    r"(?:请|记得|务必|要|需)?(?P<act>提交|交齐|交|完成|填报|办理|预约|参加|发送|核对|确认|报销|整理|开)"
    r"(?P<obj>[^\n，,。！？；:：]{1,28})"
)


def parse_iso_utc(raw: str) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_cn_number(raw: str | None) -> int | None:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    if s.isdigit():
        return int(s)
    if s in _CN_DIGIT:
        return _CN_DIGIT[s]
    if s.startswith("零") and len(s) == 2 and s[1] in _CN_DIGIT:
        return _CN_DIGIT[s[1]]
    if "十" in s:
        parts = s.split("十", 1)
        tens = 1 if parts[0] == "" else _CN_DIGIT.get(parts[0], -1)
        ones = 0 if parts[1] == "" else _CN_DIGIT.get(parts[1], -1)
        if tens >= 0 and ones >= 0:
            return tens * 10 + ones
    return None


def _resolve_hm(match: re.Match[str]) -> tuple[int, int, bool]:
    period = match.group("period")
    hour_raw = match.group("hour")
    colon_min = match.group("colon_min") or match.group("fcolon_min")
    cn_min = match.group("cn_min")
    half = match.group("half")

    ambiguous = hour_raw is None
    if hour_raw is None:
        if period in {"上午", "早上", "清晨"}:
            return 9, 0, True
        if period == "中午":
            return 12, 0, True
        if period == "下午":
            return 15, 0, True
        if period == "傍晚":
            return 17, 30, True
        if period == "晚上":
            return 20, 0, True
        return 18, 0, True

    hr = _parse_cn_number(hour_raw)
    if hr is None:
        hr = 9
        ambiguous = True
    if (period in {"下午", "傍晚", "晚上"} and 1 <= hr <= 11) or (period == "中午" and 1 <= hr <= 10):
        hr += 12
    hr = max(0, min(23, hr))

    mn = 0
    if half:
        mn = 30
    elif colon_min:
        mn = max(0, min(59, int(colon_min)))
    elif cn_min:
        parsed_mn = _parse_cn_number(cn_min)
        if parsed_mn is not None:
            mn = max(0, min(59, parsed_mn))
    return hr, mn, ambiguous


def _extract_matches_in_clause(
    clause: str,
    *,
    now_dt: datetime,
    tz: tzinfo,
) -> list[tuple[int, int, datetime, bool]]:
    local_now = now_dt.astimezone(tz)
    found: list[tuple[int, int, datetime, bool]] = []

    for m_wd in _DEADLINE_WEEKDAY_RE.finditer(clause):
        wd_idx = _WEEKDAY_MAP[m_wd.group("wd")]
        prefix = m_wd.group("prefix") or ""
        monday = local_now.date() - timedelta(days=local_now.date().weekday())
        target_date = monday + timedelta(days=wd_idx)
        if prefix == "下" or (not prefix and target_date < local_now.date()):
            target_date += timedelta(days=7)
        hr, mn, ambig = _resolve_hm(m_wd)
        dt_utc = datetime(target_date.year, target_date.month, target_date.day, hr, mn, 0, tzinfo=tz).astimezone(UTC)
        found.append((m_wd.start(), m_wd.end(), dt_utc, ambig))

    for m_rel in _DEADLINE_REL_DAY_RE.finditer(clause):
        delta = {"今天": 0, "今日": 0, "明天": 1, "明日": 1, "后天": 2}[m_rel.group("day")]
        target_date = local_now.date() + timedelta(days=delta)
        hr, mn, ambig = _resolve_hm(m_rel)
        dt_utc = datetime(target_date.year, target_date.month, target_date.day, hr, mn, 0, tzinfo=tz).astimezone(UTC)
        found.append((m_rel.start(), m_rel.end(), dt_utc, ambig))

    for m_md in _DEADLINE_MONTH_DAY_RE.finditer(clause):
        yr = int(m_md.group("year") or local_now.year)
        mo = max(1, min(12, int(m_md.group("month"))))
        dy = max(1, min(31, int(m_md.group("day"))))
        hr, mn, ambig = _resolve_hm(m_md)
        try:
            cand = datetime(yr, mo, dy, hr, mn, 0, tzinfo=tz)
        except ValueError:
            continue
        if not m_md.group("year") and cand < local_now - timedelta(days=30):
            try:
                cand = cand.replace(year=yr + 1)
            except ValueError:
                continue
        found.append((m_md.start(), m_md.end(), cand.astimezone(UTC), ambig))

    found.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    deduped: list[tuple[int, int, datetime, bool]] = []
    for item in found:
        if any(not (item[1] <= prev[0] or item[0] >= prev[1]) for prev in deduped):
            continue
        deduped.append(item)
    return deduped


def extract_checklist(text: str, *, allow_single_need: bool = False) -> list[str]:
    items: list[str] = []
    patterns = (_CHECKLIST_CLAUSE_RE, _DEADLINE_NEED_ITEM_RE) if allow_single_need else (_CHECKLIST_CLAUSE_RE,)
    for pat in patterns:
        for m in pat.finditer(text or ""):
            chunk = m.group(1).strip()
            chunk = re.sub(r"(?:即可|别忘了|请知悉|谢谢|等)$", "", chunk).strip()
            for raw_part in re.split(r"[、,，+＋]|(?:\s+|[与及和])", chunk):
                part = re.sub(r"^(?:准备|携带|带上|提供|一份|一张|两张)", "", raw_part).strip()
                part = re.sub(r"(?:即可|等)$", "", part).strip()
                if not (2 <= len(part) <= 24):
                    continue
                if _BAD_CHECKLIST_TOKEN_RE.search(part):
                    continue
                if part not in items:
                    items.append(part)
    return items[:8]


def extract_title(text: str, checklist: Sequence[str], *, fallback_snippet: str = "") -> str:
    m = _ACTION_TITLE_RE.search(text or "")
    if m is not None:
        act = m.group("act")
        if act in {"交", "交齐"}:
            act = "提交"
        obj = m.group("obj").strip()
        obj = re.sub(r"(?:即可|哦|吧)$", "", obj).strip()
        if obj and not _NEGATION_OR_DONE_RE.search(obj):
            return f"{act}{obj}"[:60]
    if fallback_snippet:
        cleaned = re.sub(
            r"^(?:本|这|下)?周[一二三四五六日天]|^(?:今天|今日|明天|明日|后天)|^(?:\d{1,2}月\d{1,2}[日号])",
            "",
            fallback_snippet.strip(),
        ).strip()
        cleaned = re.sub(r"^(?:各有一次|有一次|要|需要|准备|记得)\s*", "", cleaned).strip()
        if len(cleaned) >= 2:
            return cleaned[:48]
    first_line = str(text or "").strip().splitlines()[0] if str(text or "").strip() else ""
    if checklist:
        return f"准备：{checklist[0]}"[:60]
    return first_line[:48]


def extract_commitment_candidates(
    text: str,
    *,
    now_dt: datetime | None = None,
    timezone_name: str = "",
) -> list[dict[str, Any]]:
    """Extract zero-LLM open commitment candidates, filtering negations, done clauses & past times."""
    clean = str(text or "").strip()
    if len(clean) < 5:
        return []
    tz = resolve_tzinfo(timezone_name or detect_local_timezone_name(), fallback=UTC)
    ref_now = now_dt.astimezone(UTC) if now_dt is not None else datetime.now(UTC)

    sentences = [s.strip() for s in re.split(r"[\n。！？；]+", clean) if s.strip()]
    candidates: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    for sent in sentences:
        if _NEGATION_OR_DONE_RE.search(sent):
            continue
        if _AI_REQUEST_OR_PREF_RE.search(sent) and not _USER_COMMITMENT_OVERRIDE_RE.search(sent):
            continue
        if PURE_QA_RE.search(sent) and not _ACTION_TITLE_RE.search(sent):
            matches = _extract_matches_in_clause(sent, now_dt=ref_now, tz=tz)
            if not matches:
                continue
        else:
            matches = _extract_matches_in_clause(sent, now_dt=ref_now, tz=tz)

        # Drop casual "今天/今日..." mentions with no explicit clock time and no user-commitment verb.
        filtered_matches: list[tuple[int, int, datetime, bool]] = []
        for item in matches:
            s_pos, e_pos, dt_utc, ambig = item
            matched_txt = sent[s_pos:e_pos]
            if ambig and matched_txt.startswith(("今天", "今日")) and not _TODAY_ACTION_CUE_RE.search(sent):
                continue
            filtered_matches.append(item)
        matches = filtered_matches

        future_matches = [m for m in matches if m[2] > ref_now]
        if matches and not future_matches:
            # Explicit time(s) mentioned were strictly in the past (e.g. "本周一交过...") -> skip!
            continue
        checklist = extract_checklist(sent, allow_single_need=bool(future_matches))

        if len(future_matches) > 1:
            # Multi-event sentence: preserve per-clause actions when distinct, or share tail context ("明天和周五各有一次会议").
            per_match_after: list[str] = []
            for idx, (_s_pos, e_pos, _dt_utc, _ambig) in enumerate(future_matches):
                next_s = future_matches[idx + 1][0] if idx + 1 < len(future_matches) else len(sent)
                per_match_after.append(sent[e_pos:next_s].strip(" 、和与及，,"))
            has_per_clause_text = any(len(per_match_after[i]) >= 2 for i in range(len(future_matches) - 1))
            tail_context = per_match_after[-1]
            for idx, (s_pos, e_pos, dt_utc, ambig) in enumerate(future_matches):
                local_label = dt_utc.astimezone(tz).strftime("%Y-%m-%d %H:%M")
                if has_per_clause_text:
                    prev_e = future_matches[idx - 1][1] if idx > 0 else 0
                    clause_slice = per_match_after[idx] or sent[prev_e:s_pos].strip(" 、和与及，,")
                    clause_checklist = extract_checklist(clause_slice)
                    seg = sent[s_pos:e_pos] + (" " + clause_slice if clause_slice else "")
                    title = extract_title(
                        seg,
                        clause_checklist,
                        fallback_snippet=clause_slice or seg,
                    )
                else:
                    clause_checklist = checklist if idx == 0 else []
                    seg = sent[s_pos:e_pos] + (" " + tail_context if tail_context else "")
                    title = extract_title(seg, checklist, fallback_snippet=tail_context or seg)
                    if title and tail_context:
                        day_lbl = dt_utc.astimezone(tz).strftime("%m-%d")
                        if day_lbl not in title:
                            title = f"{title}（{day_lbl}）"[:60]
                due_iso = format_utc(dt_utc)
                k = (title, due_iso)
                if k in seen_keys:
                    continue
                seen_keys.add(k)
                candidates.append(
                    {
                        "title": title,
                        "due_at": due_iso,
                        "due_local_label": local_label,
                        "checklist": clause_checklist,
                        "time_ambiguous": ambig,
                        "source_excerpt": sent[:240],
                    }
                )
            continue

        due_dt = future_matches[0][2] if future_matches else None
        ambig = future_matches[0][3] if future_matches else False
        if due_dt is None and (not checklist or (len(checklist) < 2 and not _EXPLICIT_CHECKLIST_CUE_RE.search(sent))):
            continue
        if PURE_QA_RE.search(sent) and due_dt is None:
            continue

        title = extract_title(sent, checklist)
        due_iso = format_utc(due_dt) if due_dt is not None else ""
        due_local = due_dt.astimezone(tz).strftime("%Y-%m-%d %H:%M") if due_dt is not None else ""
        k = (title, due_iso)
        if k in seen_keys:
            continue
        seen_keys.add(k)
        candidates.append(
            {
                "title": title,
                "due_at": due_iso,
                "due_local_label": due_local,
                "checklist": checklist,
                "time_ambiguous": ambig,
                "source_excerpt": sent[:240],
            }
        )

    return candidates


def extract_commitment_candidate(
    text: str,
    *,
    now_dt: datetime | None = None,
    timezone_name: str = "",
) -> dict[str, Any] | None:
    """Backward-compatible single-candidate helper returning the primary extracted commitment."""
    cands = extract_commitment_candidates(
        text,
        now_dt=now_dt,
        timezone_name=timezone_name,
    )
    return cands[0] if cands else None
