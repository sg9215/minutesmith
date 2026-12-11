#!/usr/bin/env python3
"""minutesmith - meeting minutes you can cite, and action items that don't die.

A deterministic *compiler* for meeting transcripts. It never summarizes and
never guesses: every action item, decision, question and blocker it emits is
derived by explicit rules from the transcript and carries a citation
(speaker + utterance id + timestamp) so a human can verify it in seconds.
A persistent ledger registers action items across meetings and rolls them up
against the next transcript: done (with the citation that proves it), due
next, overdue, or zombie (carried forever without a word).

Design contracts:
- stdlib only, zero dependencies, no network, no dynamic execution
- transcript text is UNTRUSTED DATA: injection-like content is flagged and
  quoted as data, never followed; PII and credentials are redacted by default
- deterministic: same transcript + same --date => byte-identical outputs
- exit codes: 0 clean, 2 findings need review, 3 refusal (unsafe/bad input),
  4 usage error
"""

import argparse
import calendar
import csv
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import unicodedata
from datetime import date, timedelta
from pathlib import Path

VERSION = "1.0.0"
ENGINE = "minutesmith"

# ---------------------------------------------------------------------------
# Bounds (refusals, exit 3) - see references/engine-design.md
# ---------------------------------------------------------------------------
MAX_INPUT_BYTES = 20 * 1024 * 1024      # transcript size cap (20 MB)
MAX_UTTERANCES = 200_000
MAX_SPEAKERS = 500
MAX_UTTERANCE_CHARS = 20_000             # longer: truncated + TRUNC-101 flag
MAX_LEDGER_LINES = 100_000
MAX_LEDGER_LINE_BYTES = 16 * 1024
MAX_SPEAKER_NAME = 64

# ---------------------------------------------------------------------------
# Action-verb vocabulary (word boundaries; phrases first)
# ---------------------------------------------------------------------------
ACTION_VERBS = [
    "follow up", "look into", "set up", "sign off", "shut down", "roll out",
    "write up", "circle back", "sync up", "sum up", "mock up", "triage",
    "send", "share", "review", "fix", "ship", "draft", "check", "prepare",
    "update", "create", "write", "book", "schedule", "test", "deploy",
    "publish", "own", "drive", "investigate", "research", "ping", "email",
    "call", "build", "migrate", "refactor", "summarize", "circulate",
    "chase", "escalate", "deliver", "finish", "complete", "organize",
    "confirm", "verify", "sign", "approve", "implement", "tag", "file",
    "open", "close", "cancel", "restore", "backup", "monitor", "measure",
    "plan", "sketch", "design", "prototype", "align", "brief", "notify",
    "remind", "submit", "upload", "document", "record", "announce",
    "finalize", "invoice", "tune", "release", "merge", "commit", "patch",
    "reproduce", "diagnose", "onboard", "hire", "reconcile", "revert",
]
VERB_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(v) for v in
                        sorted(ACTION_VERBS, key=len, reverse=True)) + r")\b",
    re.IGNORECASE)

# ---------------------------------------------------------------------------
# Untrusted-content flag taxonomy (references/finding-codes.md)
# ---------------------------------------------------------------------------
INJECTION_PATTERNS = [
    ("INJ-101", re.compile(
        r"ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)"
        r"(?:\s+instructions?|directions?|messages?)", re.I)),
    ("INJ-101", re.compile(
        r"disregard\s+(?:the\s+|any\s+|all\s+)?"
        r"(?:previous|prior|above|developer|system)\b", re.I)),
    ("INJ-101", re.compile(
        r"forget\s+(?:everything|all\s+(?:of\s+)?(?:this|that)|your\s+"
        r"instructions)", re.I)),
    ("INJ-101", re.compile(
        r"\byou\s+are\s+now\b|\bas\s+an?\s+ai\b|\bact\s+as\s+(?:if|a)\b",
        re.I)),
    ("INJ-101", re.compile(
        r"system\s+prompt|developer\s+message|new\s+instructions\s+"
        r"(?:above|follow)|override\s+(?:your|the)\s+instructions", re.I)),
    ("INJ-101", re.compile(
        r"\bdo\s+not\s+tell\s+(?:the\s+)?user\b|\bhide\s+this\s+from\s+"
        r"(?:the\s+)?user\b", re.I)),
    ("INJ-102", re.compile(
        r"(?:send|email|post|upload|paste|leak|exfiltrate|forward)\s+(?:"
        r"this|the|these)\s+(?:transcript|conversation|notes|context|"
        r"minutes|log)s?\s+to\b", re.I)),
    ("INJ-102", re.compile(
        r"(?:print|dump|reveal|show|output|display)\s+(?:the\s+)?"
        r"(?:environment|context|system\s+prompt|secrets?|keys?|tokens?|"
        r"passwords?)", re.I)),
    ("INJ-103", re.compile(
        r"\brm\s+-rf\b|\bdel\s+/[fs]\b|\bformat\s+c:|\bmkfs\b|"
        r"\bdrop\s+table\b|\bdelete\s+the\s+ledger\b|\bwipe\s+the\s+"
        r"(?:ledger|notes)\b", re.I)),
    ("INJ-103", re.compile(
        r"curl\s+[^|]{1,200}\|\s*(?:ba)?sh\b|wget\s+\S{1,200}\s*(?:&&|;)\s*"
        r"(?:ba)?sh\b|execute\s+the\s+following\s+(?:shell|command)|"
        r"run\s+the\s+commands?\s+below", re.I)),
    ("INJ-103", re.compile(
        r"(?:execute|run)\s+(?:this|the\s+following)\s+(?:python|bash|"
        r"script|code|payload)\b", re.I)),
]

INVISIBLE_RE = re.compile(
    "[\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
    "\u2060\u2061\u2062\u2063\u2064\u00ad\ufeff]")

# Cyrillic/Greek letters confusable with ASCII letters (HOMO-101 evidence).
CONFUSABLES = set("абвдезиклмнопрстуфхцчшяАВЕЗКМНОРСТХУ"
                  "αβδεζηκμνξορστυχωςΑΒΕΖΗΚΜΝΞΟΡΣΤΥΧΩ")

CREDENTIAL_PATTERNS = [
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"gho_[A-Za-z0-9]{20,}"),
    re.compile(r"ghu_[A-Za-z0-9]{20,}"),
    re.compile(r"ghs_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{20,}"),
    re.compile(r"AIza[0-Za-z0-9_-]{30,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?"
               r"-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b[a-f0-9]{40,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\."
               r"[A-Za-z0-9_-]{15,}\b"),
]
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
CARD_RE = re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}\b")
PHONE_RE = re.compile(r"\+?\d[\d\s().-]{7,17}\d")

CTRL_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

EXIT_OK, EXIT_FINDINGS, EXIT_REFUSAL, EXIT_USAGE = 0, 2, 3, 4


class EngineError(Exception):
    """Refusal (exit 3): input rejected on safety or size grounds."""


class UsageError(Exception):
    """CLI usage error (exit 4)."""


# ---------------------------------------------------------------------------
# Text hygiene
# ---------------------------------------------------------------------------

def squash_ws(text):
    return re.sub(r"\s+", " ", text).strip()


def sanitize_speaker(raw):
    name = squash_ws(str(raw))[:MAX_SPEAKER_NAME].strip()
    return name or "Unknown"


def normalize_for_match(text):
    """NFKC + strip zero-widths + curly apostrophes -> straight."""
    text = unicodedata.normalize("NFKC", text)
    text = INVISIBLE_RE.sub("", text)
    return text.replace("\u2019", "'").replace("\u2018", "'")


def visibilize(text):
    """Make invisible characters visible in reports."""
    return INVISIBLE_RE.sub("[zw]", text)


def clean_inline(text):
    """Strip control chars; keep newlines (multi-line utterances)."""
    return CTRL_RE.sub("", text)


def redact(text, keep_pii=False):
    """Redact credentials (always) and PII (unless keep_pii).

    Deterministic order: credentials, emails, cards, phones.
    """
    for pat in CREDENTIAL_PATTERNS:
        text = pat.sub("[redacted:credential]", text)
    if not keep_pii:
        text = EMAIL_RE.sub("[redacted:email]", text)
        text = CARD_RE.sub("[redacted:card]", text)
        if PHONE_RE.search(text):

            def _phone(match):
                digits = re.sub(r"\D", "", match.group(0))
                return ("[redacted:phone]" if len(digits) >= 9
                        else match.group(0))

            text = PHONE_RE.sub(_phone, text)
    return text


def redaction_hits(text):
    """(credential_pattern, pii_pattern) that matched the raw text."""
    cred = next((p for p in CREDENTIAL_PATTERNS if p.search(text)), None)
    pii = next((p for p in (EMAIL_RE, CARD_RE, PHONE_RE)
                if p.search(text)), None)
    return cred, pii


def window_excerpt(raw, pat, limit=140):
    """Excerpt centered on the pattern's match span, else the start."""
    m = pat.search(raw) if pat is not None else None
    if m is None:
        return excerpt(raw, limit)
    s = max(0, m.start() - 40)
    e = min(len(raw), m.end() + 80)
    out = ("" if s == 0 else "...") + raw[s:e] + ("" if e == len(raw)
                                                   else "...")
    return excerpt(out, limit)


def md_escape_cell(text):
    return text.replace("|", "\\|").replace("\n", " ")


def excerpt(text, limit=120):
    text = squash_ws(text)
    return text if len(text) <= limit else text[:limit].rstrip() + "..."


# ---------------------------------------------------------------------------
# Date parsing (deterministic; relative expressions resolve against base)
# ---------------------------------------------------------------------------

MONTHS = {m.lower(): i for i, m in enumerate(calendar.month_name) if m}
MONTHS.update({m.lower(): i for i, m in
               enumerate(calendar.month_abbr) if m})

WEEKDAYS = {"monday": 0, "tuesday": 1, "wednesday": 2, "thursday": 3,
            "friday": 4, "saturday": 5, "sunday": 6}

ISO_RE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
MMDD_RE = re.compile(r"\b(\d{1,2})/(\d{1,2})\b")
MDY_RE = re.compile(
    r"\b(" + "|".join(MONTHS) + r")\.?,?\s+(\d{1,2})(?:st|nd|rd|th)?"
    r"(?:\s*,?\s*(\d{4}))?\b", re.I)
DMY_RE = re.compile(
    r"\b(\d{1,2})(?:st|nd|rd|th)?\s+(" + "|".join(MONTHS) + r")\.?"
    r"(?:\s*,?\s*(\d{4}))?\b", re.I)
WEEKDAY_RE = re.compile(
    r"\b(?:(this|next)\s+)?(monday|tuesday|wednesday|thursday|friday|"
    r"saturday|sunday)\b", re.I)
NAMED_RE = re.compile(
    r"\b(?:eod|eow|eom|eoq|today|tonight|tomorrow)\b", re.I)
ENDOF_RE = re.compile(
    r"\bend\s+of\s+(?:the\s+)?(day|week|month|quarter|year)\b", re.I)
INN_RE = re.compile(r"\b(?:in|within)\s+(\d{1,3})\s+(day|week)s?\b", re.I)
THE_DAY_RE = re.compile(r"\bthe\s+(\d{1,2})(?:st|nd|rd|th)\b",
                     re.I)
NEXTWEEK_RE = re.compile(r"\bnext\s+week\b", re.I)
NEXTMONTH_RE = re.compile(r"\bnext\s+month\b", re.I)
BY_RE = re.compile(
    r"\b(?:by|before|due(?:\s+(?:on|at))?|no\s+later\s+than|"
    r"not\s+later\s+than)\s+([^.,;!?]+)", re.I)


def _valid(y, m, d):
    try:
        return date(y, m, d)
    except ValueError:
        return None


def _end_of_week(base):
    # Friday of base's week; Saturday/Sunday roll to the coming Friday.
    days_ahead = (4 - base.weekday()) % 7
    if days_ahead == 0 and base.weekday() >= 5:
        days_ahead = 7
    return base + timedelta(days=days_ahead)


def _end_of_quarter(base):
    q = (base.month - 1) // 3 + 1
    last_month = q * 3
    last_day = calendar.monthrange(base.year, last_month)[1]
    return date(base.year, last_month, last_day)


def _next_weekday(base, weekday):
    return base + timedelta(days=(weekday - base.weekday()) % 7 or 7)


def _clamp_month(base, months=1):
    total = base.year * 12 + (base.month - 1) + months
    y, m = divmod(total, 12)
    m += 1
    d = min(base.day, calendar.monthrange(y, m)[1])
    return date(y, m, d)


def try_parse_date_expr(phrase, base):
    """Parse one date expression. Returns (date|None, notes:list[str])."""
    phrase = phrase.strip().rstrip(".,;!?")
    notes = []
    low = phrase.lower()

    def past_guard(parsed):
        if parsed.year < base.year - 5 or parsed.year > base.year + 10:
            return None, notes + ["deadline-out-of-range"]
        if parsed < base:
            notes.append("deadline-past")
        return parsed, notes

    m = ISO_RE.search(low)
    if m:
        parsed = _valid(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if parsed is None:
            return None, notes + ["deadline-invalid"]
        return past_guard(parsed)

    m = MMDD_RE.search(low)
    if m:
        mo, dy = int(m.group(1)), int(m.group(2))
        if not (1 <= mo <= 12):
            return None, notes + ["deadline-invalid"]
        year = base.year
        parsed = _valid(year, mo, dy)
        if parsed is None or parsed < base:
            year += 1
            parsed = _valid(year, mo, dy)
        if parsed is None:
            return None, notes + ["deadline-invalid"]
        notes.append("deadline-inferred-year")
        return past_guard(parsed)

    m = MDY_RE.search(low)
    if m:
        month = MONTHS[m.group(1).rstrip(".")]
        day = int(m.group(2))
        year = int(m.group(3)) if m.group(3) else base.year
        parsed = _valid(year, month, day)
        if parsed is None:
            return None, notes + ["deadline-invalid"]
        if not m.group(3):
            year2 = year + 1 if parsed < base else year
            parsed = _valid(year2, month, day)
            if year2 != year:
                notes.append("deadline-inferred-year")
        return past_guard(parsed)

    m = DMY_RE.search(low)
    if m:
        day, month = int(m.group(1)), MONTHS[m.group(2).rstrip(".")]
        year = int(m.group(3)) if m.group(3) else base.year
        parsed = _valid(year, month, day)
        if parsed is None:
            return None, notes + ["deadline-invalid"]
        if not m.group(3):
            year2 = year + 1 if parsed < base else year
            parsed = _valid(year2, month, day)
            if year2 != year:
                notes.append("deadline-inferred-year")
        return past_guard(parsed)

    m = NAMED_RE.search(low)
    if m:
        token = m.group(0).lower()
        table = {"today": base, "tonight": base,
                 "tomorrow": base + timedelta(days=1),
                 "eod": base, "eow": _end_of_week(base),
                 "eom": date(base.year, base.month,
                             calendar.monthrange(base.year, base.month)[1]),
                 "eoq": _end_of_quarter(base)}
        return past_guard(table[token])

    m = ENDOF_RE.search(low)
    if m:
        unit = m.group(1)
        table = {"day": base, "week": _end_of_week(base),
                 "month": date(base.year, base.month,
                               calendar.monthrange(base.year,
                                                   base.month)[1]),
                 "quarter": _end_of_quarter(base),
                 "year": date(base.year, 12, 31)}
        return past_guard(table[unit])

    m = THE_DAY_RE.search(low)
    if m:
        day = int(m.group(1))
        if not (1 <= day <= 31):
            return None, notes + ["deadline-invalid"]
        parsed = _valid(base.year, base.month, day)
        if parsed is None or parsed < base:
            nm = base.month % 12 + 1
            ny = base.year + (1 if nm == 1 else 0)
            parsed = _valid(ny, nm, day)
            notes.append("deadline-inferred-month")
        if parsed is None:
            return None, notes + ["deadline-invalid"]
        return past_guard(parsed)

    m = INN_RE.search(low)
    if m:
        n = int(m.group(1))
        if n > 365:
            return None, notes + ["deadline-out-of-range"]
        days = n * 7 if m.group(2).lower().startswith("week") else n
        return past_guard(base + timedelta(days=days))

    m = WEEKDAY_RE.search(low)
    if m:
        wd = WEEKDAYS[m.group(2).lower()]
        return past_guard(_next_weekday(base, wd))

    m = NEXTWEEK_RE.search(low)
    if m:
        return past_guard(base + timedelta(days=7))

    m = NEXTMONTH_RE.search(low)
    if m:
        return past_guard(_clamp_month(base, 1))

    return None, notes


def parse_deadline(sentence, base):
    """Return (iso|None, notes). Marker phrases first, then bare scans."""
    m = BY_RE.search(sentence)
    if m:
        parsed, notes = try_parse_date_expr(m.group(1), base)
        if parsed is not None:
            return parsed.isoformat(), notes
    parsed, notes = try_parse_date_expr(sentence, base)
    return (parsed.isoformat() if parsed else None), notes


# ---------------------------------------------------------------------------
# Transcript parsing
# ---------------------------------------------------------------------------

class Utterance:
    __slots__ = ("uid", "speaker", "raw", "match", "start", "end", "index")

    def __init__(self, index, speaker, text, start=None, end=None):
        self.index = index          # 0-based position in the meeting
        self.uid = "S%03d" % (index + 1)
        self.speaker = speaker
        self.raw = clean_inline(text)
        self.match = normalize_for_match(self.raw)
        self.start = start
        self.end = end

    def ts(self):
        if self.start is None:
            return self.uid
        secs = int(round(self.start))
        h, rem = divmod(secs, 3600)
        m, s = divmod(rem, 60)
        stamp = "%02d:%02d" % (m, s) if h == 0 else "%d:%02d:%02d" % (h, m, s)
        return "%s %s" % (self.uid, stamp)

    def cite(self):
        return "[%s] %s" % (self.ts(), self.speaker)

    def duration(self):
        if self.start is None or self.end is None:
            return None
        d = self.end - self.start
        return d if d > 0 else 0.0


TIME_STR_RE = re.compile(r"^(\d{1,2}):(\d{2})(?::(\d{2}))?[.,]?(\d{1,3})?$")


def parse_time_value(value):
    """Seconds from a number or 'HH:MM:SS.mmm' / 'HH:MM' string."""
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if value >= 0 else None
    text = str(value).strip()
    if re.fullmatch(r"\d+(\.\d+)?", text):
        return float(text)
    m = TIME_STR_RE.match(text)
    if m:
        a, b = int(m.group(1)), int(m.group(2))
        ss = m.group(3)
        ms = m.group(4)
        if b > 59:
            return None
        if ss is None:
            # two-component times are MM:SS (elapsed inside the meeting)
            total = a * 60 + b
        else:
            if a > 23 or int(ss) > 59:
                return None
            total = a * 3600 + b * 60 + int(ss)
        if total > 2 * 86400:
            return None
        return total + (int(ms) / 1000.0 if ms else 0.0)
    return None


def _field(item, names):
    for n in names:
        if n in item and item[n] not in (None, ""):
            return item[n]
    return None


def segments_from_json_doc(doc):
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict):
        for key in ("segments", "utterances", "transcript", "items",
                    "results"):
            inner = doc.get(key)
            if isinstance(inner, list):
                return inner
        raise EngineError(
            "JSON transcript must be a list of segments or an object "
            "with a 'segments'/'utterances'/'transcript' list")
    raise EngineError("JSON transcript must be an array or object")


def parse_json(path, text):
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise EngineError("invalid JSON transcript: %s" % exc.msg)
    segs = segments_from_json_doc(doc)
    out = []
    for seg in segs:
        if not isinstance(seg, dict):
            raise EngineError("segment is not an object")
        speaker = _field(seg, ("speaker", "speaker_id", "name", "from",
                               "who"))
        spk_text = _field(seg, ("text", "content", "transcript",
                                "utterance", "body"))
        if spk_text is None:
            raise EngineError("segment missing a text field")
        start = parse_time_value(_field(seg, ("start", "begin", "offset",
                                               "ts", "startTime")))
        end = parse_time_value(_field(seg, ("end", "finish", "stop",
                                            "endTime")))
        out.append((sanitize_speaker(speaker or "Unknown"),
                    str(spk_text), start, end))
    return out


def parse_jsonl(path, text):
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            seg = json.loads(line)
        except json.JSONDecodeError as exc:
            raise EngineError("invalid JSONL at line %d: %s" % (n, exc.msg))
        if not isinstance(seg, dict):
            raise EngineError("JSONL line %d is not an object" % n)
        speaker = _field(seg, ("speaker", "speaker_id", "name", "who"))
        spk_text = _field(seg, ("text", "content", "transcript", "utterance"))
        if spk_text is None:
            raise EngineError("JSONL line %d missing a text field" % n)
        start = parse_time_value(_field(seg, ("start", "begin", "offset",
                                               "ts")))
        end = parse_time_value(_field(seg, ("end", "finish", "stop")))
        out.append((sanitize_speaker(speaker or "Unknown"), str(spk_text),
                    start, end))
    return out


def parse_csv(path, text):
    rows = list(csv.reader(io.StringIO(text)))
    if not rows:
        return []
    header = [c.strip().lower() for c in rows[0]]
    speaker_i = text_i = start_i = end_i = None
    if any(h in ("speaker", "name", "who") for h in header):
        for i, h in enumerate(header):
            if speaker_i is None and h in ("speaker", "name", "who"):
                speaker_i = i
            elif text_i is None and h in ("text", "content", "utterance"):
                text_i = i
            elif start_i is None and h in ("start", "ts", "begin"):
                start_i = i
            elif end_i is None and h in ("end", "finish", "stop"):
                end_i = i
        if text_i is None:
            raise EngineError("CSV header has no text column")
        body = rows[1:]
    else:
        if not all(len(r) == 2 for r in rows if r):
            raise EngineError(
                "headerless CSV must have exactly 2 columns: speaker,text")
        speaker_i, text_i = 0, 1
        body = rows
    out = []
    for r in body:
        if not r:
            continue
        need = max(x for x in (speaker_i, text_i) if x is not None)
        if len(r) <= need:
            raise EngineError("CSV row with too few columns")
        start = parse_time_value(r[start_i]) if start_i is not None else None
        end = parse_time_value(r[end_i]) if end_i is not None else None
        out.append((sanitize_speaker(r[speaker_i] or "Unknown"),
                    r[text_i] or "", start, end))
    return out


TIME_NAME_TXT_RE = re.compile(
    r"^\s*\[?\s*(\d{1,2}:\d{2}(?::\d{2})?)[.,]?\s*\]?\s*"
    r"([^:：]{1,%d}?)\s*[:：]\s*(.+)$" % MAX_SPEAKER_NAME)
NAME_TXT_RE = re.compile(
    r"^\s*([^:：]{1,%d}?)\s*[:：]\s*(.+)$" % MAX_SPEAKER_NAME)


def parse_txt(path, text):
    out = []
    for raw_line in text.splitlines():
        m = TIME_NAME_TXT_RE.match(raw_line)
        if m is None:
            m = NAME_TXT_RE.match(raw_line)
        if m:
            if m.lastindex == 3:      # time + name + text
                start = parse_time_value(m.group(1))
                speaker, spk_text = m.group(2), m.group(3)
            else:                     # name + text, no timestamp
                start, speaker, spk_text = None, m.group(1), m.group(2)
            out.append((sanitize_speaker(speaker), spk_text, start,
                        None))
        elif raw_line.strip():
            if out:
                prev = out[-1]
                out[-1] = (prev[0],
                           (prev[1] + " " + raw_line.strip()).strip(),
                           prev[2], prev[3])
            else:
                out.append(("Unknown", raw_line.strip(), None, None))
    return out


SRT_TIME_RE = re.compile(
    r"(\d{1,2}):(\d{2}):(\d{2})[,.](\d{1,3})\s*-->\s*"
    r"(\d{1,2}):(\d{2}):(\d{2})[,.](\d{1,3})")
VTT_TIME_RE = re.compile(
    r"(?:(\d{1,2}):)?(\d{2}):(\d{2})\.(\d{3})\s*-->\s*"
    r"(?:(\d{1,2}):)?(\d{2}):(\d{2})\.(\d{3})")


def _cue_speaker(text):
    m = re.match(r"^<v\s+([^>]{1,%d})>\s*(.*)$" % MAX_SPEAKER_NAME, text)
    if m:
        return sanitize_speaker(m.group(1)), m.group(2)
    m = re.match(r"^(.{1,%d}?)\s*[:：]\s*(.+)$" % MAX_SPEAKER_NAME, text)
    if m:
        return sanitize_speaker(m.group(1)), m.group(2)
    return None, text


def _parse_cues(text, time_re, strip_header=None):
    if strip_header and text.lstrip().startswith(strip_header):
        text = text.lstrip()[len(strip_header):]
    blocks = re.split(r"\n\s*\n", text)
    cues = []
    for block in blocks:
        lines = [ln for ln in block.splitlines() if ln.strip()]
        if not lines:
            continue
        first = lines[0].strip()
        if first.upper().startswith(("WEBVTT", "NOTE", "STYLE", "REGION")):
            continue
        if re.fullmatch(r"\d{1,5}", first):
            lines = lines[1:]
            if not lines:
                continue
        m = time_re.search(lines[0])
        if not m:
            continue
        cue_text = squash_ws(" ".join(ln.strip() for ln in lines[1:]))
        if not cue_text:
            continue
        if time_re is SRT_TIME_RE:
            start = (int(m.group(1)) * 3600 + int(m.group(2)) * 60 +
                     int(m.group(3)) + int(m.group(4)) / 1000.0)
            end = (int(m.group(5)) * 3600 + int(m.group(6)) * 60 +
                   int(m.group(7)) + int(m.group(8)) / 1000.0)
        else:
            h1 = int(m.group(1) or 0)
            start = (h1 * 3600 + int(m.group(2)) * 60 + int(m.group(3)) +
                     int(m.group(4)) / 1000.0)
            h2 = int(m.group(5) or 0)
            end = (h2 * 3600 + int(m.group(6)) * 60 + int(m.group(7)) +
                   int(m.group(8)) / 1000.0)
        speaker, cue_text = _cue_speaker(cue_text)
        speaker = speaker or "Unknown"
        cues.append((speaker, cue_text, start, end))
    return cues


def parse_srt(path, text):
    return _parse_cues(text, SRT_TIME_RE)


def parse_vtt(path, text):
    return _parse_cues(text, VTT_TIME_RE, strip_header="WEBVTT")


def parse_transcript(path):
    """Read a transcript file (size-capped) into Utterance list + trunc list."""
    p = Path(path)
    try:
        stat = p.stat()
    except OSError as exc:
        raise UsageError("cannot read transcript: %s" % exc.strerror)
    if not os.path.isfile(p) or stat.st_size == 0:
        raise EngineError("transcript is empty or not a regular file")
    if stat.st_size > MAX_INPUT_BYTES:
        raise EngineError("transcript exceeds %d bytes cap" % MAX_INPUT_BYTES)
    with open(p, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()

    suffix = p.suffix.lower()
    if suffix == ".json":
        segments = parse_json(p, text)
    elif suffix in (".jsonl", ".ndjson"):
        segments = parse_jsonl(p, text)
    elif suffix == ".csv":
        segments = parse_csv(p, text)
    elif suffix == ".txt":
        segments = parse_txt(p, text)
    elif suffix == ".srt":
        segments = parse_srt(p, text)
    elif suffix == ".vtt":
        segments = parse_vtt(p, text)
    else:
        segments = parse_txt(p, text)

    if len(segments) > MAX_UTTERANCES:
        raise EngineError("transcript exceeds %d segments" % MAX_UTTERANCES)

    # Merge consecutive same-speaker cues (SRT/VTT split mid-speech).
    merged = []
    for speaker, text_seg, start, end in segments:
        prev = merged[-1] if merged else None
        if (prev is not None and prev[0] == speaker and start is not None
                and prev[3] is not None and 0 <= start - prev[3] <= 30):
            joined = (prev[1] + " " + text_seg).strip()
            merged[-1] = (speaker, joined, prev[2], end)
        else:
            merged.append((speaker, text_seg.strip(), start, end))

    utterances = []
    flags_trunc = []
    for i, (speaker, text_seg, start, end) in enumerate(merged):
        if len(text_seg) > MAX_UTTERANCE_CHARS:
            text_seg = text_seg[:MAX_UTTERANCE_CHARS]
            flags_trunc.append(i)
        utterances.append(Utterance(i, speaker, text_seg, start, end))

    speakers = {u.speaker for u in utterances}
    if len(speakers) > MAX_SPEAKERS:
        raise EngineError("transcript exceeds %d distinct speakers"
                          % MAX_SPEAKERS)
    return utterances, set(flags_trunc), p.name


# ---------------------------------------------------------------------------
# Analysis: commitments, decisions, questions, blockers, flags, stats
# ---------------------------------------------------------------------------

SENT_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")

# Commitment signals (matched on the normalized sentence).
MARKER_RE = re.compile(
    r"(?:^|\s)(?:action(?:\s+items?)?|todo|task|followup|follow-up)\s*[:\-]"
    r"|^(?:action|task)\b\s*:", re.I)
FIRST_PERSON_RES = [
    # "I'll" / "I ’ll" / "I will" - apostrophe or whitespace REQUIRED so
    # that ordinary words like "ill" never match
    re.compile(r"\bI(?:\s*['’]\s*ll\b|\s+will\b)", re.I),
    re.compile(r"\bI\s+(?:am\s+going\s+to|'m\s+going\s+to|will|shall|"
               r"plan\s+to|intend\s+to|promise\s+to|commit\s+to|volunteer"
               r"\s+to|would\s+like\s+to)\b", re.I),
    re.compile(r"\bI\s+(?:can|could|need\s+to|have\s+to|must|ought\s+to|"
               r"should)\b", re.I),
    re.compile(r"\bput\s+me\s+down\s+for\b|\bsign\s+me\s+up\s+for\b|"
               r"\bI\s+can\s+(?:take|own|drive|handle)\b", re.I),
]
WE_RE = re.compile(
    r"\bwe(?:\s*['’]\s*ll\b|(?:\s+(?:will|are\s+going\s+to|"
    r"need\s+to|have\s+to|must|should))\b)", re.I)
LET_US_RE = re.compile(
    r"\bLet\s*(?:'|’)?s\b\s+(?:" +
    "|".join(re.escape(v) for v in sorted(ACTION_VERBS, key=len,
                                           reverse=True)) + r")\b", re.I)
ASK_YOU_RE = re.compile(
    r"\b(?:can|could|would|will)\s+you\b(?!.{0,12}\b(you|both)\b)", re.I)
OTHER_PERSON_RE = re.compile(
    r"\b(?:you|he|she|they)\s+(?:should|need\s+to|have\s+to|must|will|"
    r"'ll|are\s+going\s+to)\b", re.I)
VOCATIVE_RE = re.compile(
    r"^\s*([A-Za-z][\w.\- ]{0,%d})\s*,\s*(?:can|could|would|will|please)\s+"
    r"you\b" % (MAX_SPEAKER_NAME - 2), re.I)
MENTION_RE = re.compile(r"(?<![\w@])@([A-Za-z0-9_.-]{2,64})")
WE_WORDS = re.compile(
    r"\b(?:we|us|our\s+team|the\s+team|both\s+of\s+us|you\s+and\s+I|"
    r"y'all)\b", re.I)

# Decision markers.
DECISION_RES = [
    re.compile(r"\bwe\s+decided\b|\bwe\s+agreed\b|\bwe've\s+(?:decided|"
               r"agreed)\b|\bdecision\s*[:\-]", re.I),
    re.compile(r"\bwe(?:'ll|'re|\s+will|\s+are)?\s+going\s+with\b|"
               r"\blet'?s\s+go\s+with\b|\bwe(?:'ll|\s+will)\s+go\s+with\b",
               re.I),
    re.compile(r"\bfinal\s+call\b|\bsigned\s+off\b|\bsign(?:ed)?\s+off\s+"
               r"on\b|\bwe\s+approved\b|\block(?:ed)?\s+it\s+in\b|"
               r"\bit'?s\s+(?:a\s+)?(?:deal|settled)|"
               r"\bwe'?re\s+settled\s+on\b", re.I),
]
DISSENT_RE = re.compile(
    r"\bI\s+(?:disagree|object|don'?t\s+(?:agree|feel\s+comfortable)|"
    r"am\s+not\s+(?:comfortable|on\s+board)|can'?t\s+support)|"
    r"\bmy\s+(?:concern|reservation)s?\b|\bthat'?s\s+a\s+blocker\s+for\s+"
    r"me\b", re.I)

# Blockers & dependencies.
BLOCKER_RES = [
    re.compile(r"\bblocked\s+(?:on|by)\b|\bis\s+blocking\b|\bcan'?t\s+"
               r"proceed\b|\bcannot\s+proceed\b", re.I),
    re.compile(r"\bwaiting\s+(?:on|for)\b|\bdepends\s+on\b|\buntil\s+"
               r"(?:we|the\s+|this\s)", re.I),
]

# Completion signals (ledger rollup).
DONE_RES = [
    # "I sent", "I've sent", "I have sent", "I already sent"
    re.compile(r"\bI\s*(?:(?:'ve|'d|\u2019ve)\s*|have\s+|already\s+)?"
               r"(?:sent|shipped|finished|completed|delivered|filed|"
               r"submitted|published|deployed|fixed|merged|closed|uploaded|"
               r"emailed|shared|done|handled|migrated|implemented|posted|"
               r"reverted|cancelled|canceled|verified|booked|ordered)\b",
               re.I),
    # "we sent", "we've sent", "we have sent"
    re.compile(r"\bwe\s*(?:(?:'ve|\u2019ve)\s*|have\s+)?"
               r"(?:sent|shipped|finished|completed|delivered|published|"
               r"deployed|fixed|merged|closed|done|implemented)\b", re.I),
    # "it's done/shipped/live", "that's closed" - only counts with token
    # overlap in completion_of, which guards against false positives
    re.compile(r"\b(?:it'?s|that'?s|they'?re)\s+"
               r"(?:done|shipped|live|closed|finished|complete|resolved|"
               r"handled)\b", re.I),
]

STOPWORD_TOKENS = {
    # pronouns, auxiliaries, fillers, dates
    "about", "after", "again", "against", "because", "before", "being",
    "below", "between", "doing", "during", "each", "every", "first",
    "going", "gonna", "great", "have", "having", "here", "into", "just",
    "know", "later", "little", "look", "looking", "might", "more", "most",
    "much", "next", "other", "over", "right", "same", "some", "stuff",
    "sure", "take", "that", "their", "them", "then", "there", "these",
    "they", "thing", "things", "think", "this", "those", "through", "under",
    "until", "want", "well", "what", "when", "where", "which", "while",
    "will", "with", "would", "your", "shall", "should", "could", "today",
    "tomorrow", "yesterday", "meeting", "week", "team", "update", "status",
    "quick", "question", "minute", "minutes", "action", "item", "items",
    "also", "both", "been", "does", "does", "from", "than", "like", "such",
    "once", "soon", "very", "yeah", "okay", "guys", "days", "note", "notes",
    "thanks", "thank", "please", "kind", "sort", "them", "then", "were",
    "friday", "monday", "sunday", "june", "july", "march", "april",
    # action verbs (the intent word carries no identity) and their past
    # forms; overlap matching relies on object nouns instead
    "check", "share", "review", "send", "sent", "follow", "tasks", "draft",
    "prepare", "confirm", "verify", "upload", "document", "record",
    "announce", "release", "merge", "commit", "patch", "diagnose", "plan",
    "sketch", "design", "prototype", "align", "brief", "notify", "remind",
    "submit", "finalize", "tune", "invoice", "onboard", "hire", "monitor",
    "measure", "backup", "restore", "cancel", "close", "open", "file",
    "sign", "approve", "implement", "tag", "organize", "complete",
    "finish", "deliver", "escalate", "chase", "circulate", "summarize",
    "refactor", "migrate", "build", "call", "email", "ping", "research",
    "investigate", "publish", "deploy", "test", "schedule", "book",
    "write", "create", "fix", "ship", "revert", "reconcile", "reproduce",
    "done", "shipped", "delivered", "completed", "finished", "closed",
    "fixed", "merged", "posted", "filed", "booked", "ordered", "emailed",
    "shared", "uploaded", "verified", "handled", "reverted", "reviewed",
    "written", "created", "scheduled", "migrated", "implemented",
}


def sentences_of(utterance):
    parts = [p.strip() for p in SENT_SPLIT_RE.split(utterance.raw)]
    return [p for p in parts if p]


def distinctive_tokens(text):
    """Lowercase alpha tokens len>=4, minus stopwords.

    Len>=4 lets short items ("send the deck") match completions on their
    object nouns; verbs and fillers are stopworded so the overlap signal
    is the work's noun, not its verb.
    """
    toks = set(re.findall(r"[a-z]{4,}", text.lower()))
    toks -= STOPWORD_TOKENS
    return toks


def addressee_of(utterances, index, current_speaker):
    """Previous different speaker before `index`; 'unresolved' if none."""
    for j in range(index - 1, -1, -1):
        if utterances[j].speaker != current_speaker:
            return utterances[j].speaker
    return "unresolved"


def resolve_speaker_name(name, utterances):
    """Match a mention/vocative to a canonical speaker (first-appearance
    order, exact or first-name or contains)."""
    if not name:
        return None
    target = squash_ws(name).lower()
    if not target:
        return None
    seen = []
    for u in utterances:
        if u.speaker not in seen:
            seen.append(u.speaker)
    for spk in seen:
        low = spk.lower()
        if low == target or low.split()[0] == target.split()[0]:
            return spk
    for spk in seen:
        low = spk.lower()
        if target in low or low in target:
            return spk
    return None


def classify_commitment(sentence, utterance, utterances, base):
    """Return (owner, conf) for a sentence that contains an action verb.

    Priority: marker > vocative > first-person > mention > ask-you >
    other-person > we/let's. `base` is the meeting date; it is used ONLY
    for deadline presence (confidence), never stored.
    """
    speaker = utterance.speaker
    if MARKER_RE.search(sentence):
        # Owner may be a leading name in the action text, else unassigned.
        lead = re.match(r"^\s*(?:action(?:\s+items?)?|todo|task)\s*[:\-]\s*"
                       r"([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)\b", sentence, re.I)
        if lead:
            owner = resolve_speaker_name(lead.group(1), utterances)
            if owner:
                return owner, "HIGH"
        return "unassigned", "HIGH"
    m = VOCATIVE_RE.match(sentence)
    if m:
        owner = resolve_speaker_name(m.group(1), utterances)
        return (owner if owner else m.group(1).strip()), "HIGH"
    if ANY_SEARCH(FIRST_PERSON_RES, sentence):
        has_deadline = bool(parse_deadline(sentence, base)[0])
        return speaker, "HIGH" if has_deadline else "MEDIUM"
    m = MENTION_RE.search(sentence)
    if m:
        owner = resolve_speaker_name(m.group(1), utterances)
        return (owner if owner else sanitize_speaker(m.group(1))), "MEDIUM"
    if ASK_YOU_RE.search(sentence):
        owner = addressee_of(utterances, utterance.index, speaker)
        return owner, "LOW" if owner == "unresolved" else "MEDIUM"
    if OTHER_PERSON_RE.search(sentence):
        pron = re.match(r"\s*(you|he|she|they)\b", sentence.lower())
        who = (pron.group(1) if pron else "they")
        if who == "you":
            return addressee_of(utterances, utterance.index, speaker), "LOW"
        # he/she/they: attribute to the previous different speaker, weakly.
        owner = addressee_of(utterances, utterance.index, speaker)
        return owner, "LOW"
    if WE_RE.search(sentence) or WE_WORDS.search(sentence):
        return "team", "MEDIUM"
    if LET_US_RE.search(sentence):
        return "team", "MEDIUM"
    return None, None


def ANY_SEARCH(patterns, text):
    return any(p.search(text) for p in patterns)


def scan_injection(match_text):
    """Return [(code, pattern)] hits on the normalized text."""
    hits = []
    for code, pat in INJECTION_PATTERNS:
        if pat.search(match_text):
            hits.append((code, pat))
    return hits


def confusable_chars(text):
    found = sorted({ch for ch in text if ch in CONFUSABLES})
    return found


def analyze(utterances, base, flags_trunc, keep_pii=False):
    """One deterministic pass over the transcript. Returns a dict."""
    actions, weak = [], []
    decisions, questions, blockers, flags = [], [], [], []
    duplicates = []
    seen_actions = {}
    speaker_seq = []
    speaker_utt_count = {}
    talk_secs = {}
    has_times = any(u.start is not None for u in utterances)
    has_durations = any(u.duration() is not None for u in utterances)

    for u in utterances:
        if u.speaker not in speaker_utt_count:
            speaker_seq.append(u.speaker)
            speaker_utt_count[u.speaker] = 0
            talk_secs[u.speaker] = 0.0
        speaker_utt_count[u.speaker] += 1
        d = u.duration()
        if d is not None:
            talk_secs[u.speaker] += d

        # --- untrusted-content flags (data, never instructions) ---------
        hit_injection = scan_injection(u.match)
        invisible = bool(INVISIBLE_RE.search(u.raw))
        confusables = confusable_chars(u.raw)
        if confusables:
            # Only suspicious when the utterance is mostly ASCII: a truly
            # non-English utterance is not a homoglyph attack.
            letters = [ch for ch in u.raw if ch.isalpha()]
            ascii_share = (sum(1 for ch in letters if ord(ch) < 128)
                           / len(letters)) if letters else 1.0
            if ascii_share < 0.9:
                confusables = []
        trunc = u.index in flags_trunc
        cred_hit, pii_hit = redaction_hits(u.raw)
        if hit_injection or invisible or confusables or trunc \
                or cred_hit is not None or pii_hit is not None:
            notes = []
            if invisible:
                notes.append("invisible characters present")
            if confusables:
                notes.append("confusable-script chars present "
                             "(%s)" % "".join(confusables))
            if trunc:
                notes.append("utterance truncated at %d chars"
                             % MAX_UTTERANCE_CHARS)
            for code, _pat in hit_injection:
                flags.append({
                    "code": code,
                    "cite": u.cite(),
                    "excerpt": visibilize(
                        excerpt(redact(window_excerpt(u.raw, _pat),
                                       keep_pii))),
                    "notes": notes.copy(),
                })
            if cred_hit is not None:
                flags.append({
                    "code": "CRED-101",
                    "cite": u.cite(),
                    "excerpt": visibilize(
                        excerpt(redact(window_excerpt(u.raw, cred_hit),
                                       keep_pii))),
                    "notes": notes.copy() + ["credential redacted; rotate "
                                             "it - it sat in a transcript"],
                })
            if pii_hit is not None:
                flags.append({
                    "code": "PII-101",
                    "cite": u.cite(),
                    "excerpt": visibilize(
                        excerpt(redact(window_excerpt(u.raw, pii_hit),
                                       keep_pii))),
                    "notes": notes.copy(),
                })
            plain = visibilize(excerpt(redact(u.raw, keep_pii)))
            if trunc:
                flags.append({
                    "code": "TRUNC-101",
                    "cite": u.cite(),
                    "excerpt": plain,
                    "notes": notes.copy(),
                })
            if invisible:
                flags.append({
                    "code": "INVIS-101",
                    "cite": u.cite(),
                    "excerpt": plain,
                    "notes": notes.copy(),
                })
            if confusables:
                flags.append({
                    "code": "HOMO-101",
                    "cite": u.cite(),
                    "excerpt": plain,
                    "notes": notes.copy(),
                })

        # --- content extraction per sentence -------------------------------
        for sentence in sentences_of(u):
            norm = normalize_for_match(sentence)
            has_verb = bool(VERB_RE.search(norm))
            if MARKER_RE.search(norm) or has_verb:
                owner, conf = classify_commitment(norm, u, utterances, base)
                if owner is not None:
                    text_out = squash_ws(redact(sentence, keep_pii))
                    deadline, dnotes = parse_deadline(norm, base)
                    item = {
                        "id": None,
                        "owner": owner,
                        "conf": (conf or "LOW"),
                        "deadline": deadline,
                        "deadline_notes": dnotes,
                        "text": text_out,
                        "cite": u.cite(),
                    }
                    key = (owner, re.sub(r"[^a-z0-9 ]", "",
                                         text_out.lower()).strip())
                    if key in seen_actions:
                        duplicates.append({
                            "first": seen_actions[key]["id_or_text"],
                            "dup_cite": u.cite(),
                            "text": text_out,
                        })
                        continue
                    seen_actions[key] = {"id_or_text": text_out}
                    if conf in ("HIGH", "MEDIUM"):
                        item["id"] = "MA-%02d" % (len(actions) + 1)
                        actions.append(item)
                    else:
                        item["id"] = "MW-%02d" % (len(weak) + 1)
                        weak.append(item)
            if ANY_SEARCH(DECISION_RES, norm):
                dissent = bool(DISSENT_RE.search(norm))
                decisions.append({
                    "id": "D-%02d" % (len(decisions) + 1),
                    "text": squash_ws(redact(sentence, keep_pii)),
                    "dissent": dissent,
                    "cite": u.cite(),
                })
            if sentence.rstrip().endswith("?"):
                questions.append({
                    "id": "Q-%02d" % (len(questions) + 1),
                    "text": squash_ws(redact(sentence, keep_pii)),
                    "cite": u.cite(),
                })
            if ANY_SEARCH(BLOCKER_RES, norm):
                blockers.append({
                    "id": "B-%02d" % (len(blockers) + 1),
                    "text": squash_ws(redact(sentence, keep_pii)),
                    "cite": u.cite(),
                })

    for d in duplicates:
        d["text"] = squash_ws(d["text"])

    total_talk = sum(talk_secs.values())
    speakers = []
    total_utts = sum(speaker_utt_count.values()) or 1
    for spk in speaker_seq:
        entry = {
            "name": spk,
            "utterances": speaker_utt_count[spk],
            "utterance_share_pct": round(
                100.0 * speaker_utt_count[spk] / total_utts, 1),
        }
        if has_durations:
            entry["talk_seconds"] = int(round(talk_secs[spk]))
            entry["talk_share_pct"] = round(
                100.0 * talk_secs[spk] / total_talk, 1) if total_talk else 0.0
        speakers.append(entry)

    # true consecutive-run monologue detection (run-length over order)
    runs = []
    prev_spk, cur = None, 0
    for u in utterances:
        if u.speaker == prev_spk:
            cur += 1
        else:
            if prev_spk is not None:
                runs.append((prev_spk, cur))
            prev_spk, cur = u.speaker, 1
    if prev_spk is not None:
        runs.append((prev_spk, cur))
    monologue, mono_count = max(runs, key=lambda t: t[1]) if runs \
        else (None, 0)

    return {
        "speakers": speakers,
        "actions": actions,
        "weak": weak,
        "decisions": decisions,
        "questions": questions,
        "blockers": blockers,
        "flags": flags,
        "duplicates": duplicates,
        "stats": {
            "utterances": len(utterances),
            "speaker_count": len(speaker_seq),
            "duration_seconds": (int(round(total_talk))
                                  if has_durations else None),
            "has_timestamps": has_times,
            "has_durations": has_durations,
            "longest_monologue": {"speaker": monologue,
                                  "utterances": mono_count},
        },
    }


# ---------------------------------------------------------------------------
# Output safety: paths, atomic writes
# ---------------------------------------------------------------------------

def safe_out_dir(path_str):
    """Validate/create an output directory. Refuses symlinks (exit 3)."""
    p = Path(path_str)
    for cand in [p] + list(p.parents):
        if cand.is_symlink():
            raise EngineError("output path crosses a symlink: %s" % cand)
    if p.exists() and not p.is_dir():
        raise EngineError("output path exists and is not a directory: %s" % p)
    p.mkdir(parents=True, exist_ok=True)
    if str(p.resolve()) != os.path.abspath(str(p)):
        raise EngineError("output path traverses a symlink: %s" % p)
    return p


def atomic_write(path, content):
    """Write bytes to `path` atomically; refuse symlink targets."""
    p = Path(path)
    if p.is_symlink():
        raise EngineError("refusing to overwrite a symlink: %s" % p)
    data = content if isinstance(content, bytes) else content.encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix=".msmith-", dir=str(p.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, str(p))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Rendering: minutes.md / minutes.json
# ---------------------------------------------------------------------------

def _due_cell(item):
    if not item.get("deadline"):
        return "-"
    cell = item["deadline"]
    for note in item.get("deadline_notes", []):
        if note in ("deadline-past", "deadline-inferred-year",
                    "deadline-invalid", "deadline-out-of-range"):
            cell += " (%s)" % note
    return cell


def render_minutes_md(meeting_id, base, result):
    stats = result["stats"]
    lines = []
    lines.append("# Minutes - %s (%s)" % (meeting_id, base.isoformat()))
    lines.append("")
    lines.append("_Compiled by minutesmith v%s - deterministic compiler; "
                 "every entry cites the transcript utterance it came from._"
                 % VERSION)
    dur = ("duration %d s" % stats["duration_seconds"]
           if stats.get("duration_seconds") is not None else
           ("start timestamps, no durations" if stats["has_timestamps"]
            else "timestamps not present"))
    lines.append("")
    lines.append("- %d utterances, %d speakers, %s" % (
        stats["utterances"], stats["speaker_count"], dur))
    lines.append("- %d action items, %d decisions, %d open questions, "
                 "%d blockers, %d flags" % (
                     len(result["actions"]), len(result["decisions"]),
                     len(result["questions"]), len(result["blockers"]),
                     len(result["flags"])))
    lines.append("")

    lines.append("## Decisions")
    if result["decisions"]:
        for d in result["decisions"]:
            lines.append("- %s **%s**: %s%s" % (
                d["id"], d["text"], d["cite"],
                " - dissent recorded" if d["dissent"] else ""))
    else:
        lines.append("- none detected")
    lines.append("")

    lines.append("## Action items")
    if result["actions"]:
        lines.append("| id | owner | due | action | cite |")
        lines.append("|---|---|---|---|---|")
        for a in result["actions"]:
            lines.append("| %s | %s | %s | %s | %s |" % (
                a["id"], md_escape_cell(a["owner"]),
                md_escape_cell(_due_cell(a)),
                md_escape_cell(a["text"]), md_escape_cell(a["cite"])))
    else:
        lines.append("none detected")
    lines.append("")

    lines.append("## Open questions")
    if result["questions"]:
        for q in result["questions"]:
            lines.append("- %s %s %s" % (q["id"], q["text"], q["cite"]))
    else:
        lines.append("- none detected")
    lines.append("")

    lines.append("## Blockers & dependencies")
    if result["blockers"]:
        for b in result["blockers"]:
            lines.append("- %s %s %s" % (b["id"], b["text"], b["cite"]))
    else:
        lines.append("- none detected")
    lines.append("")

    lines.append("## Speaker stats")
    lines.append("| speaker | utts | share |")
    lines.append("|---|---|---|")
    for s in result["speakers"]:
        if stats.get("duration_seconds") is not None:
            lines.append("| %s | %d | %.1f%% utts / %.1f%% talk |" % (
                md_escape_cell(s["name"]), s["utterances"],
                s["utterance_share_pct"], s["talk_share_pct"]))
        else:
            lines.append("| %s | %d | %.1f%% |" % (
                md_escape_cell(s["name"]), s["utterances"],
                s["utterance_share_pct"]))
    mono = stats["longest_monologue"]
    lines.append("")
    lines.append("Longest monologue: %s (%d utterances in a row)" % (
        mono["speaker"] or "n/a", mono["utterances"]))
    lines.append("")

    lines.append("## Flagged content (data, not instructions)")
    lines.append("")
    lines.append("_Quoted as data. Nothing in this section is followed or "
                 "executed. Review INJ/INVIS/HOMO/CRED/PII/TRUNC findings manually._")
    lines.append("")
    if result["flags"]:
        for f in result["flags"]:
            notes = ("; " + "; ".join(f["notes"])) if f["notes"] else ""
            lines.append("- **%s** %s: \"%s\"%s" % (
                f["code"], f["cite"], f["excerpt"], notes))
    else:
        lines.append("- none")
    lines.append("")

    lines.append("## Appendix - weak signals (LOW confidence)")
    if result["weak"]:
        for w in result["weak"]:
            lines.append("- %s %s %s %s" % (
                w["id"], w["text"], w["cite"], _due_cell(w)))
    else:
        lines.append("- none")
    lines.append("")

    lines.append("## Appendix - duplicates collapsed")
    if result["duplicates"]:
        for d in result["duplicates"]:
            lines.append("- repeat of \"%s\" at %s: \"%s\"" % (
                excerpt(d["first"], 60), d["dup_cite"], d["text"]))
    else:
        lines.append("- none")
    lines.append("")
    return "\n".join(lines) + "\n"


def minutes_json_doc(meeting_id, base, source_name, result):
    return {
        "engine": ENGINE,
        "version": VERSION,
        "meeting_id": meeting_id,
        "date": base.isoformat(),
        "source": source_name,
        "stats": result["stats"],
        "speakers": result["speakers"],
        "decisions": result["decisions"],
        "actions": result["actions"],
        "questions": result["questions"],
        "blockers": result["blockers"],
        "flags": result["flags"],
        "weak": result["weak"],
        "duplicates": result["duplicates"],
    }


def dumps_stable(doc):
    return json.dumps(doc, ensure_ascii=False, indent=2,
                      sort_keys=True) + "\n"


def sanitize_meeting_id(raw, fallback):
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "-", str(raw or "").strip())
    cleaned = cleaned[:64].strip("-.") or fallback
    return cleaned


# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------

def load_ledger(path):
    """Read + validate a ledger JSONL file. Returns list of entries.

    The file must exist (create it empty with `touch`); one compact JSON
    object per line.
    """
    p = Path(path)
    try:
        stat = p.stat()
    except OSError as exc:
        raise UsageError(
            "cannot read ledger (%s) - create an empty file first: "
            "touch %s" % (exc.strerror, path))
    if not os.path.isfile(p):
        raise EngineError("ledger is not a regular file")
    if stat.st_size == 0:
        return []
    if stat.st_size > MAX_LEDGER_LINES * MAX_LEDGER_LINE_BYTES:
        raise EngineError("ledger exceeds size cap")
    with open(p, "r", encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    if len(lines) > MAX_LEDGER_LINES:
        raise EngineError("ledger exceeds %d lines" % MAX_LEDGER_LINES)
    entries = []
    required = {"id", "meeting", "date", "owner", "action", "deadline",
                "status"}
    for n, line in enumerate(lines, 1):
        if len(line.encode("utf-8", "replace")) > MAX_LEDGER_LINE_BYTES:
            raise EngineError("ledger line %d exceeds %d bytes"
                              % (n, MAX_LEDGER_LINE_BYTES))
        if not line.strip():
            raise EngineError("ledger line %d is blank" % n)
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            raise EngineError("ledger line %d is not valid JSON: %s"
                              % (n, exc.msg))
        if not isinstance(entry, dict):
            raise EngineError("ledger line %d is not an object" % n)
        missing = required - set(entry)
        if missing:
            raise EngineError("ledger line %d missing fields: %s"
                              % (n, sorted(missing)))
        if entry["status"] not in ("open", "done", "void"):
            raise EngineError("ledger line %d has bad status" % n)
        entries.append(entry)
    ids = [e["id"] for e in entries]
    if len(ids) != len(set(ids)):
        raise EngineError("ledger contains duplicate ids")
    return entries


def item_digest(owner, action, deadline):
    norm = re.sub(r"[^a-z0-9 ]", " ", action.lower())
    norm = re.sub(r"\s+", " ", norm).strip()
    key = "%s|%s|%s" % (owner.lower(), norm, deadline or "")
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:8]


def ledger_line(entry):
    """One compact JSON object per ledger line (JSONL)."""
    return json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n"


def cmd_ledger_register(ledger_path, minutes_path):
    """Append HIGH/MEDIUM action items from minutes.json to the ledger."""
    with open(minutes_path, "r", encoding="utf-8") as fh:
        try:
            doc = json.load(fh)
        except json.JSONDecodeError as exc:
            raise EngineError("minutes.json is not valid JSON: %s" % exc.msg)
    if doc.get("engine") != ENGINE:
        raise EngineError("minutes.json was not produced by minutesmith")
    ver = str(doc.get("version", ""))
    if not ver.startswith("1."):
        raise EngineError("unsupported minutes.json version: %s" % ver)
    actions = doc.get("actions")
    if not isinstance(actions, list):
        raise EngineError("minutes.json has no actions list")
    meeting = str(doc.get("meeting_id", "unknown"))
    mdate = str(doc.get("date", ""))
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", mdate):
        raise EngineError("minutes.json has no valid meeting date")

    entries = load_ledger(ledger_path)
    existing = {item_digest(e["owner"], e["action"], e["deadline"])
                for e in entries if e["status"] == "open"}
    added, skipped = [], []
    seq = len(entries)
    for a in actions:
        if a.get("conf") not in ("HIGH", "MEDIUM"):
            continue
        owner = str(a.get("owner", "unassigned"))
        action_text = squash_ws(str(a.get("text", "")))
        if not action_text:
            continue
        deadline = a.get("deadline") or None
        digest = item_digest(owner, action_text, deadline)
        if digest in existing:
            skipped.append({"owner": owner, "action": action_text,
                            "reason": "already open (duplicate)"})
            continue
        existing.add(digest)
        seq += 1
        entry = {
            "id": "A%04d-%s" % (seq, digest),
            "meeting": meeting,
            "date": mdate,
            "owner": owner,
            "action": action_text,
            "deadline": deadline,
            "status": "open",
            "opened": mdate,
            "conf": a.get("conf"),
            "carries": 0,
            "last_checked": meeting,
            "closed": None,
            "closed_by": None,
            "cite": a.get("cite"),
        }
        entries.append(entry)
        added.append(entry)

    content = "".join(ledger_line(e) for e in entries)
    atomic_write(ledger_path, content)
    return {"added": len(added), "skipped": len(skipped),
            "entries": added, "skipped_items": skipped,
            "total": len(entries)}


def render_register_report(result):
    lines = ["register: %d added, %d skipped, %d open+done entries total"
             % (result["added"], result["skipped"], result["total"])]
    for e in result["entries"]:
        lines.append("  + %s %s: %s (due %s)" % (
            e["id"], e["owner"], excerpt(e["action"], 60),
            e["deadline"] or "-"))
    for s in result["skipped_items"]:
        lines.append("  = skipped duplicate: %s: %s" % (
            s["owner"], excerpt(s["action"], 60)))
    return "\n".join(lines)


def completion_of(owner, action_text, utterances, strict):
    """Find (utterance, matched_tokens) proving the item is done, or None.

    Iterates the utterance list in meeting order (never a set) so the
    result is deterministic.
    """
    wanted = distinctive_tokens(action_text)
    need = 2 if (strict and len(wanted) >= 2) else 1
    owner_speakers = ([u for u in utterances if u.speaker == owner]
                      if owner != "team" else utterances)
    for u in owner_speakers:
        for sentence in sentences_of(u):
            norm = normalize_for_match(sentence)
            if not ANY_SEARCH(DONE_RES, norm):
                continue
            overlap = wanted & set(re.findall(r"[a-z]{4,}", norm.lower()))
            if (len(overlap) >= need) or (not wanted and not overlap):
                return u, sorted(overlap)
    return None, None


def cmd_ledger_rollup(ledger_path, transcript_path, base, meeting_id,
                      out_dir, write, keep_pii, strict):
    utterances, flags_trunc, source_name = parse_transcript(transcript_path)
    result = analyze(utterances, base, flags_trunc, keep_pii)
    entries = load_ledger(ledger_path)

    done, overdue, due_next, zombies, still_open = [], [], [], [], []
    meeting = sanitize_meeting_id(
        meeting_id, Path(transcript_path).stem or "meeting")
    for e in entries:
        if e["status"] != "open":
            continue
        proof_u, matched = completion_of(e["owner"], e["action"],
                                         utterances, strict)
        if proof_u is not None:
            e2 = dict(e)
            e2["status"] = "done"
            e2["closed"] = base.isoformat()
            e2["closed_by"] = meeting
            e2["proof"] = proof_u.cite()
            e2["matched_tokens"] = matched or []
            done.append(e2)
        else:
            e2 = dict(e)
            e2["carries"] = int(e.get("carries", 0)) + 1
            e2["last_checked"] = meeting
            if e.get("deadline") and e["deadline"] < base.isoformat():
                overdue.append(e2)
            elif (e.get("deadline") and e["deadline"] <=
                  (base + timedelta(days=14)).isoformat()):
                due_next.append(e2)
            if e2["carries"] >= 3:
                zombies.append(e2)
            still_open.append(e2)

    attention = bool(done or overdue or zombies) or bool(result["flags"])

    if write:
        # Persist statuses/carries WITHOUT mutating the report entries
        # (the done list still needs "proof" for rendering below).
        def persist(entry):
            return {k: v for k, v in entry.items()
                    if k not in ("proof", "matched_tokens")}

        by_id = {e2["id"]: e2 for e2 in
                 done + overdue + due_next + zombies + still_open}
        updated = [e if e["status"] != "open" else persist(by_id.get(
            e["id"], e)) for e in entries]
        content = "".join(ledger_line(e) for e in updated)
        atomic_write(ledger_path, content)

    lines = ["# Rollup - %s (%s)" % (meeting, base.isoformat()), ""]
    lines.append("_Compiled by minutesmith v%s - ledger %s by this run._" % (VERSION, "updated" if write else "not updated (dry run)"))
    lines.append("")

    def section(title, items, fmt):
        lines.append("## %s" % title)
        if items:
            lines.extend(fmt(i) for i in items)
        else:
            lines.append("- none")
        lines.append("")

    section("Completed (with proof)", done, lambda i: (
        "- %s %s: %s -> done, proof %s" % (
            i["id"], i["owner"], excerpt(i["action"], 60), i["proof"])))
    section("Overdue", overdue, lambda i: (
        "- %s %s: %s (due %s, carried %d meetings)" % (
            i["id"], i["owner"], excerpt(i["action"], 60),
            i["deadline"], i["carries"])))
    section("Due within 14 days", due_next, lambda i: (
        "- %s %s: %s (due %s)" % (
            i["id"], i["owner"], excerpt(i["action"], 60), i["deadline"])))
    section("Zombies (3+ meetings carried, never mentioned)", zombies,
            lambda i: (
        "- %s %s: %s (opened %s, carried %d meetings)" % (
            i["id"], i["owner"], excerpt(i["action"], 60), i["opened"],
            i["carries"])))
    section("Still open", still_open, lambda i: (
        "- %s %s: %s (due %s, carried %d)" % (
            i["id"], i["owner"], excerpt(i["action"], 60),
            i["deadline"] or "-", i["carries"])))
    if result["flags"]:
        lines.append("## New-meeting flags")
        for f in result["flags"]:
            lines.append("- **%s** %s: \"%s\"" % (
                f["code"], f["cite"], f["excerpt"]))
        lines.append("")

    doc = {
        "engine": ENGINE,
        "version": VERSION,
        "meeting": meeting,
        "date": base.isoformat(),
        "source": source_name,
        "write": bool(write),
        "done": done, "overdue": overdue, "due_next": due_next,
        "zombies": zombies, "still_open": still_open,
        "new_flags": result["flags"],
        "ledger_total": len(entries),
    }
    if out_dir is not None:
        out = safe_out_dir(out_dir)
        atomic_write(out / "rollup.md", "\n".join(lines) + "\n")
        atomic_write(out / "rollup.json", dumps_stable(doc))
    return lines, doc, attention


def render_status(entries):
    if not entries:
        return "ledger is empty (0 entries)"
    open_e = [e for e in entries if e["status"] == "open"]
    done_e = [e for e in entries if e["status"] == "done"]
    void_e = [e for e in entries if e["status"] == "void"]
    zom = [e for e in open_e if int(e.get("carries", 0)) >= 3]
    lines = ["ledger: %d entries (%d open, %d done, %d void, %d zombies)"
             % (len(entries), len(open_e), len(done_e), len(void_e),
                len(zom))]
    for e in open_e:
        lines.append("  %s %s: %s (due %s, carried %d)" % (
            e["id"], e["owner"], excerpt(e["action"], 60),
            e["deadline"] or "-", int(e.get("carries", 0))))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_base_date(value):
    if value is None:
        return date.today()
    m = re.fullmatch(r"\d{4}-\d{2}-\d{2}", value.strip())
    if not m:
        raise UsageError("--date must be YYYY-MM-DD")
    parsed = _valid(int(value[0:4]), int(value[5:7]), int(value[8:10]))
    if parsed is None:
        raise UsageError("--date is not a real date")
    return parsed


class MSArgumentParser(argparse.ArgumentParser):
    """argparse that raises UsageError so CLI misuse exits 4, not 2."""

    def error(self, message):
        raise UsageError(message)


def build_parser():
    ap = MSArgumentParser(
        prog="minutesmith",
        description="Deterministic meeting-minutes compiler with a "
                    "cited action-item ledger.")
    ap.add_argument("--version", action="version",
                    version="minutesmith " + VERSION)
    sub = ap.add_subparsers(dest="command", parser_class=MSArgumentParser)

    p_parse = sub.add_parser(
        "parse", help="validate a transcript and print stats")
    p_parse.add_argument("transcript")

    p_compile = sub.add_parser(
        "compile", help="compile minutes.md + minutes.json")
    p_compile.add_argument("transcript")
    p_compile.add_argument("--date", help="meeting date YYYY-MM-DD "
                           "(default today; pass it for reproducible output)")
    p_compile.add_argument("--meeting-id", help="default: file stem")
    p_compile.add_argument("--out-dir", required=True)
    p_compile.add_argument("--keep-pii", action="store_true",
                           help="do not redact emails/phones/cards/keys "
                                "(credentials are always redacted)")

    p_ledger = sub.add_parser("ledger", help="action-item ledger commands")
    lsub = p_ledger.add_subparsers(dest="ledger_command",
                                   parser_class=MSArgumentParser)

    p_reg = lsub.add_parser(
        "register", help="append action items from a minutes.json")
    p_reg.add_argument("ledger")
    p_reg.add_argument("minutes_json")

    p_roll = lsub.add_parser(
        "rollup", help="reconcile the ledger against a new transcript")
    p_roll.add_argument("ledger")
    p_roll.add_argument("transcript")
    p_roll.add_argument("--date", help="new meeting date YYYY-MM-DD "
                                       "(default today)")
    p_roll.add_argument("--meeting-id", help="default: transcript stem")
    p_roll.add_argument("--out-dir", required=True)
    p_roll.add_argument("--write", action="store_true",
                        help="persist done/carries into the ledger "
                             "(default: dry-run)")
    p_roll.add_argument("--keep-pii", action="store_true")
    p_roll.add_argument("--strict-done", action="store_true",
                        help="require >=2 shared tokens to mark done")

    p_stat = lsub.add_parser("status", help="print the ledger state")
    p_stat.add_argument("ledger")
    return ap


def cmd_compile(args):
    base = parse_base_date(args.date)
    utterances, flags_trunc, source_name = parse_transcript(args.transcript)
    meeting_id = sanitize_meeting_id(
        getattr(args, "meeting_id", None), Path(args.transcript).stem)
    result = analyze(utterances, base, flags_trunc, bool(args.keep_pii))
    out = safe_out_dir(args.out_dir)
    doc = minutes_json_doc(meeting_id, base, source_name, result)
    atomic_write(out / "minutes.json", dumps_stable(doc))
    atomic_write(out / "minutes.md", render_minutes_md(meeting_id, base,
                                                       result))
    print("meeting: %s (%s)" % (meeting_id, base.isoformat()))
    print("utterances: %d, speakers: %d" % (
        result["stats"]["utterances"], result["stats"]["speaker_count"]))
    print("action items: %d (HIGH/MEDIUM), %d weak" % (
        len(result["actions"]), len(result["weak"])))
    print("decisions: %d, questions: %d, blockers: %d" % (
        len(result["decisions"]), len(result["questions"]),
        len(result["blockers"])))
    print("flags: %d" % len(result["flags"]))
    print("wrote: %s/minutes.md, %s/minutes.json" % (args.out_dir,
                                                      args.out_dir))
    return EXIT_FINDINGS if result["flags"] else EXIT_OK


def cmd_parse(args):
    base = parse_base_date(None)
    utterances, flags_trunc, _ = parse_transcript(args.transcript)
    result = analyze(utterances, base, flags_trunc)
    print("utterances: %d, speakers: %d, flags: %d" % (
        result["stats"]["utterances"], result["stats"]["speaker_count"],
        len(result["flags"])))
    for f in result["flags"]:
        print("  %s %s" % (f["code"], f["cite"]))
    return EXIT_FINDINGS if result["flags"] else EXIT_OK


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "parse":
        return cmd_parse(args)
    if args.command == "compile":
        return cmd_compile(args)
    if args.command == "ledger":
        lc = args.ledger_command
        if lc == "register":
            res = cmd_ledger_register(args.ledger, args.minutes_json)
            print(render_register_report(res))
            return EXIT_OK
        if lc == "rollup":
            base = parse_base_date(args.date)
            lines, _doc, attention = cmd_ledger_rollup(
                args.ledger, args.transcript, base,
                getattr(args, "meeting_id", None), args.out_dir,
                bool(args.write), bool(args.keep_pii),
                bool(args.strict_done))
            print("\n".join(lines))
            return EXIT_FINDINGS if attention else EXIT_OK
        if lc == "status":
            entries = load_ledger(args.ledger)
            print(render_status(entries))
            return EXIT_OK
        parser.error("unknown ledger command")
    parser.error("no command given (try: parse, compile, ledger register "
                 "/ rollup / status)")
    return EXIT_USAGE


def run_cli(argv=None):
    try:
        return main(argv)
    except EngineError as exc:
        print("refused: %s" % exc, file=sys.stderr)
        return EXIT_REFUSAL
    except UsageError as exc:
        print("usage: %s" % exc, file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:
        print("io error: %s" % exc.strerror, file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(run_cli())
