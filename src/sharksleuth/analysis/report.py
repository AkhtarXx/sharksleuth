"""Self-contained report rendering for SharkSleuth findings.

Public API
----------
``render_markdown(data)``
    Render a complete Markdown report.
``render_html(data)``
    Render a self-contained, single-file HTML report (inline CSS only, no
    scripts, no external assets; every dynamic value is escaped).
``render_json(data)``
    Pretty-printed, stable JSON (``indent=2``, ``ensure_ascii=False``).
``write_reports(data, out_dir, basename="report")``
    Write ``<basename>.md``, ``<basename>.html`` and ``<basename>.json`` into
    ``out_dir`` and return a mapping of absolute paths keyed
    ``"markdown"``, ``"html"`` and ``"json"``.
``derive_wireshark_commands(data)``
    Derive one ``wireshark -r <capture> -Y "frame.number == N || ..."``
    command per finding that cites frames.

The renderers never mutate ``data`` and tolerate missing, empty, or
unexpectedly typed sections.  They only present values that are present in
``data`` (or are directly derived from it); absent facts are shown as
"not recorded" rather than guessed.
"""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

__all__ = [
    "render_markdown",
    "render_html",
    "render_json",
    "write_reports",
    "derive_wireshark_commands",
]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEVERITY_TOKENS = ("critical", "high", "medium", "low", "info")

_FINDING_STATUS_LABELS = {
    "confirmed": "confirmed",
    "likely": "likely",
    "unresolved": "unresolved",
    "ruled_out": "ruled out",
}

_COVERAGE_LABELS = {
    "complete": "complete",
    "partial": "partial",
    "not_applicable": "not applicable",
    "not_run": "not run",
    "failed": "failed",
}
_COVERAGE_ALIASES = {"na": "not_applicable", "n_a": "not_applicable"}

_VERIFIER_LABELS = {
    "passed": "passed",
    "rejected": "rejected",
    "unresolved": "unresolved",
    "not_run": "not run",
}

_ARGV_LIMIT = 180

_HOW_TO_READ_BASE: tuple[tuple[str, str], ...] = (
    (
        "Coverage ledger",
        "records what was checked, over which scope, and where gaps remain. "
        "A complete row means the check ran over its stated scope; partial and "
        "not-run rows are disclosed gaps. A clean ledger is not proof that every "
        "possible issue was examined.",
    ),
    (
        "Confidence",
        "is the strength of the evidence behind a finding (a percentage or label "
        "as recorded). It is not the same as severity, which reflects impact if "
        "the finding is true.",
    ),
    (
        "Status",
        "is the assessment state recorded for a finding: confirmed, likely, "
        "unresolved, or ruled out.",
    ),
    (
        "No silent misses",
        "every required check either appears in the coverage ledger or is "
        "recorded as a gap, and findings cite frames, streams, fields, and query "
        "IDs so claims can be traced back to the capture.",
    ),
)
_HOW_TO_READ_VERIFIER: tuple[str, str] = (
    "Verifier",
    "is an independent check of the cited evidence; its status, checked "
    "findings, and notes are shown near the top of this report.",
)


def _how_to_read_items(has_verifier: bool) -> list[tuple[str, str]]:
    items = list(_HOW_TO_READ_BASE)
    if has_verifier:
        items.append(_HOW_TO_READ_VERIFIER)
    return items


# ---------------------------------------------------------------------------
# Defensive coercion helpers
# ---------------------------------------------------------------------------


def _is_present(value: Any) -> bool:
    """True when *value* carries information (0 and False count as present)."""
    if value is None:
        return False
    if isinstance(value, str):
        return value.strip() != ""
    if isinstance(value, (list, tuple, dict, set)):
        return len(value) > 0
    return True


def _as_items(value: Any) -> list[Any]:
    """Coerce a list-ish value into a list without iterating strings/chars."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, dict):
        return [value]
    return []


def _json_compact(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=False)
    except (TypeError, ValueError):
        return _text(value)


def _text(value: Any, default: str = "") -> str:
    """Convert any scalar/container into display text (never raises)."""
    if value is None:
        return default
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, (list, tuple)):
        return ", ".join(_text(v) for v in value if v is not None)
    if isinstance(value, dict):
        return _json_compact(value)
    return str(value)


def _one_line(value: Any) -> str:
    """Collapse all whitespace (including newlines) into single spaces."""
    return " ".join(_text(value).split())


def _clean_multiline(value: Any) -> str:
    """Normalise newlines and trailing whitespace while keeping paragraphs."""
    if value is None:
        return ""
    if not isinstance(value, str):
        value = _text(value)
    text = value.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip() for line in text.split("\n")]
    return "\n".join(lines).strip()


def _paragraphs(text: Any) -> list[str]:
    cleaned = _clean_multiline(text)
    if not cleaned:
        return []
    paras: list[str] = []
    current: list[str] = []
    for line in cleaned.split("\n"):
        if line.strip() == "":
            if current:
                paras.append("\n".join(current).strip())
                current = []
        else:
            current.append(line.rstrip())
    if current:
        paras.append("\n".join(current).strip())
    return paras


def _str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for item in value:
            if item is None:
                continue
            s = _clean_multiline(item) if isinstance(item, str) else _text(item).strip()
            if s:
                out.append(s)
        return out
    s = _text(value).strip()
    return [s] if s else []


def _to_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return None
        return int(value) if value.is_integer() else None
    if isinstance(value, str):
        s = value.strip().replace(",", "")
        if not s:
            return None
        try:
            return int(s, 10)
        except ValueError:
            try:
                f = float(s)
            except ValueError:
                return None
            if f == f and f not in (float("inf"), float("-inf")) and f.is_integer():
                return int(f)
            return None
    return None


def _to_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        f = float(value)
    elif isinstance(value, str):
        s = value.strip().replace(",", "")
        if not s:
            return None
        try:
            f = float(s)
        except ValueError:
            return None
    else:
        return None
    if f != f or f in (float("inf"), float("-inf")):
        return None
    return f


def _int_list(value: Any) -> list[int]:
    """Deduplicated, ascending list of ints (strings like ``"20"`` accepted)."""
    if value is None:
        return []
    raw_items = list(value) if isinstance(value, (list, tuple, set)) else [value]
    seen: set[int] = set()
    out: list[int] = []
    for item in raw_items:
        n = _to_int(item)
        if n is not None and n not in seen:
            seen.add(n)
            out.append(n)
    return sorted(out)


def _norm_token(value: Any, default: str) -> str:
    if value is None:
        return default
    s = _text(value).strip().lower()
    if not s:
        return default
    for ch in ("-", "/", ".", " "):
        s = s.replace(ch, "_")
    parts = [p for p in s.split("_") if p]
    return "_".join(parts) if parts else default


def _slug(value: Any, default: str = "unknown") -> str:
    """ASCII-safe token for CSS class names and element ids."""
    s = _text(value).strip().lower()
    chars: list[str] = []
    for ch in s:
        if ("a" <= ch <= "z") or ("0" <= ch <= "9"):
            chars.append(ch)
        elif ch in (" ", "_", "-", "/"):
            chars.append("_")
    slug = "".join(chars).strip("_")
    while "__" in slug:
        slug = slug.replace("__", "_")
    return slug or default


def _plural(n: int, singular: str, plural: str | None = None) -> str:
    word = singular if n == 1 else (plural if plural is not None else singular + "s")
    return f"{n:,} {word}"


# ---------------------------------------------------------------------------
# Display formatters
# ---------------------------------------------------------------------------


def _fmt_number(value: Any) -> str:
    if not _is_present(value):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    n = _to_int(value)
    if n is not None:
        return f"{n:,}"
    f = _to_float(value)
    if f is not None:
        if f.is_integer():
            return f"{int(f):,}"
        return f"{f:,.2f}"
    return _one_line(value)


def _fmt_bytes(value: Any) -> str:
    if not _is_present(value) or isinstance(value, bool):
        return ""
    num = _to_float(value)
    if num is None:
        return _one_line(value)
    neg = num < 0
    num = abs(num)
    sign = "-" if neg else ""
    if num < 1024:
        raw = f"{num:,.0f} bytes" if num.is_integer() else f"{num:,.2f} bytes"
        return sign + raw
    units = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"]
    val = num
    idx = -1
    while val >= 1024 and idx < len(units) - 1:
        val /= 1024.0
        idx += 1
    raw_bytes = f"{num:,.0f} bytes" if num.is_integer() else f"{num:,.2f} bytes"
    return f"{sign}{val:.2f} {units[idx]} ({raw_bytes})"


def _fmt_duration(value: Any) -> str:
    if not _is_present(value):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    num = _to_float(value)
    if num is None or num < 0:
        return _one_line(value)
    if num == 0:
        return "0 s"
    if num < 0.001:
        return f"{num * 1000:.3f} ms"
    if num < 1:
        return f"{num * 1000:.1f} ms"
    if num < 60:
        return f"{num:.2f} s"
    if num < 3600:
        minutes = int(num // 60)
        seconds = num - minutes * 60
        return f"{minutes}m {seconds:.1f}s"
    hours = int(num // 3600)
    rem = num - hours * 3600
    minutes = int(rem // 60)
    seconds = rem - minutes * 60
    return f"{hours}h {minutes}m {seconds:.0f}s"


def _fmt_ms(value: Any) -> str:
    if not _is_present(value):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    n = _to_int(value)
    if n is not None:
        return f"{n:,} ms"
    f = _to_float(value)
    if f is not None:
        return f"{f:,.1f} ms"
    return _one_line(value)


def _epoch_to_dt(num: float) -> datetime | None:
    try:
        if abs(num) > 1e14:
            num = num / 1_000_000.0
        elif abs(num) > 1e11:
            num = num / 1_000.0
        return datetime.fromtimestamp(num, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _fmt_timestamp(value: Any) -> str:
    """Format ISO strings or Unix epochs without inventing missing time zones."""
    if not _is_present(value):
        return ""
    raw = value
    dt: datetime | None = None
    frac_digits: int | None = None
    if isinstance(raw, bool):
        return _one_line(raw)
    if isinstance(raw, (int, float)):
        dt = _epoch_to_dt(float(raw))
        frac_digits = 3
    elif isinstance(raw, str):
        s = raw.strip()
        if len(s) == 10 and s[4:5] == "-" and s[7:8] == "-":
            return s  # date only: do not invent a time of day
        iso = s
        if iso.endswith(("Z", "z")):
            iso = iso[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(iso)
        except ValueError:
            try:
                num = float(s)
            except ValueError:
                return _one_line(s)
            dt = _epoch_to_dt(num)
            frac_digits = 3
    else:
        return _one_line(raw)
    if dt is None:
        return _one_line(raw)
    aware = dt.tzinfo is not None
    if aware:
        dt = dt.astimezone(timezone.utc)
    base = dt.strftime("%Y-%m-%d %H:%M:%S")
    frac = ""
    if frac_digits is not None:
        if dt.microsecond:
            frac = "." + f"{dt.microsecond // 1000:03d}"
    elif dt.microsecond:
        frac = "." + f"{dt.microsecond:06d}".rstrip("0")
    return base + frac + (" UTC" if aware else "")


def _fmt_confidence(value: Any) -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        return "—"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        f = float(value)
        if 0.0 <= f <= 1.0:
            pct = f * 100.0
            if abs(pct - round(pct)) < 0.05:
                return f"{pct:.0f}%"
            return f"{pct:.1f}%"
        return _fmt_number(f)
    s = _one_line(value)
    try:
        f = float(s)
    except ValueError:
        return s
    if 0.0 <= f <= 1.0:
        return _fmt_confidence(f)
    return s


def _fmt_scalar(value: Any) -> str:
    if not _is_present(value):
        return ""
    if isinstance(value, (dict, list, tuple, set)):
        return _json_compact(value)
    return _one_line(value)


def _fmt_drops(value: Any) -> str:
    if not _is_present(value):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _fmt_number(value)
    if isinstance(value, (dict, list, tuple, set)):
        return _json_compact(value)
    return _one_line(value)


def _fmt_interface_item(item: Any) -> str:
    if isinstance(item, dict):
        name = _one_line(item.get("name"))
        ident = _one_line(item.get("id"))
        desc = _one_line(item.get("description"))
        if name and ident and ident != name:
            base = f"{name} (id {ident})"
        elif name:
            base = name
        elif ident:
            base = f"id {ident}"
        else:
            return _json_compact(item)
        if desc:
            base = f"{base} — {desc}"
        return base
    if isinstance(item, (list, tuple)):
        return ", ".join(_one_line(x) for x in item if _is_present(x))
    return _one_line(item)


def _fmt_interfaces(value: Any) -> str:
    if not _is_present(value):
        return ""
    if isinstance(value, (list, tuple)):
        parts: list[str] = []
        for item in value:
            piece = _fmt_interface_item(item)
            if piece:
                parts.append(piece)
        return ", ".join(parts)
    return _fmt_interface_item(value)


def _field_value(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, (list, tuple, dict, set)):
        return _json_compact(value)
    return _text(value)


def _argv_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        parts: list[str] = []
        for item in value:
            s = _text(item)
            if s == "":
                parts.append('""')
            elif any(ch.isspace() for ch in s) or '"' in s:
                parts.append('"' + s.replace('"', '\\"') + '"')
            else:
                parts.append(s)
        return " ".join(parts).strip()
    return _one_line(value)


def _truncate(text: str, limit: int) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    cut = text[: max(1, limit - 1)].rstrip()
    return cut + "…", True


def _quote_arg(value: str) -> str:
    if value == "":
        return '""'
    if any(ch.isspace() for ch in value) or '"' in value:
        return '"' + value.replace('"', '\\"') + '"'
    return value


def _footer_text(view: dict) -> str:
    version = view["version_label"]
    if version:
        return f"Generated by SharkSleuth v{version}"
    return "Generated by SharkSleuth"


# ---------------------------------------------------------------------------
# Public helper: derive Wireshark display-filter commands
# ---------------------------------------------------------------------------


def derive_wireshark_commands(data: dict) -> list[str]:
    """Return one Wireshark command per finding that cites frames.

    Commands are ordered like the report (severity, then original order) and
    look like::

        wireshark -r captures/demo.pcap -Y "frame.number == 20 || frame.number == 21"

    The capture path is taken from ``capture.path`` (falling back to
    ``capture.name``, then the placeholder ``<capture>``).
    """
    d = data if isinstance(data, dict) else {}
    cap_raw = d.get("capture") if isinstance(d.get("capture"), dict) else {}
    path = _one_line(cap_raw.get("path")) or _one_line(cap_raw.get("name")) or "<capture>"
    r_arg = _quote_arg(path)

    ranked: list[tuple[int, int, list[int]]] = []
    for order, raw in enumerate(_as_items(d.get("findings"))):
        if not isinstance(raw, dict):
            continue
        frames = _int_list(raw.get("frames"))
        if not frames:
            continue
        token = _norm_token(raw.get("severity"), "unspecified")
        rank = _SEVERITY_ORDER.get(token, 5)
        ranked.append((rank, order, frames))
    ranked.sort(key=lambda item: (item[0], item[1]))

    commands: list[str] = []
    for _, _, frames in ranked:
        expr = " || ".join(f"frame.number == {n}" for n in frames)
        commands.append(f'wireshark -r {r_arg} -Y "{expr}"')
    return commands


# ---------------------------------------------------------------------------
# View model (shared by Markdown and HTML renderers)
# ---------------------------------------------------------------------------


def _build_view(data: Any) -> dict:
    d = data if isinstance(data, dict) else {}

    case_id = _one_line(d.get("case_id"))
    tool_version = _one_line(d.get("tool_version"))
    version_label = tool_version
    if len(version_label) > 1 and version_label[0] in ("v", "V") and version_label[1].isdigit():
        version_label = version_label[1:]
    generated_at = _fmt_timestamp(d.get("generated_at")) or "not recorded"
    question = _clean_multiline(d.get("question"))
    summary = _clean_multiline(d.get("executive_summary"))

    # -- capture ----------------------------------------------------------
    cap_raw = d.get("capture") if isinstance(d.get("capture"), dict) else {}

    def cap(key: str) -> Any:
        return cap_raw.get(key)

    def cap_first(*keys: str) -> Any:
        for key in keys:
            value = cap_raw.get(key)
            if _is_present(value):
                return value
        return None

    first_ts_raw = cap_first("first_ts", "start_time")
    last_ts_raw = cap_first("last_ts", "end_time")
    format_raw = cap_first("format", "file_type")
    interfaces_raw = cap_first("interfaces", "encapsulation")
    link_type_raw = cap_first("link_type")
    drops_raw = cap_first("drops")

    capture = {
        "name": _one_line(cap("name")),
        "path": _one_line(cap("path")),
        "sha256": _one_line(cap("sha256")),
        "size": _fmt_bytes(cap("size_bytes")) if _is_present(cap("size_bytes")) else "",
        "packets": _fmt_number(cap("packets")) if _is_present(cap("packets")) else "",
        "duration": _fmt_duration(cap("duration_s")) if _is_present(cap("duration_s")) else "",
        "first_ts": _fmt_timestamp(first_ts_raw) if first_ts_raw is not None else "",
        "last_ts": _fmt_timestamp(last_ts_raw) if last_ts_raw is not None else "",
        "format": _one_line(format_raw),
        "snaplen": _fmt_number(cap("snaplen")) if _is_present(cap("snaplen")) else "",
        "interfaces": _fmt_interfaces(interfaces_raw) if interfaces_raw is not None else "",
        "link_type": _fmt_scalar(link_type_raw) if link_type_raw is not None else "",
        "drops": _fmt_drops(drops_raw) if drops_raw is not None else "",
    }
    capture_present = any(capture.values())

    # -- findings ---------------------------------------------------------
    findings: list[dict] = []
    for order, raw in enumerate(_as_items(d.get("findings"))):
        if isinstance(raw, dict):
            item = raw
        elif raw is None:
            continue
        else:
            item = {"title": _text(raw)}
        sev_token = _norm_token(item.get("severity"), "unspecified")
        status_token = _norm_token(item.get("status"), "unknown")
        fields_raw = item.get("fields")
        fields: list[tuple[str, str]] = []
        if isinstance(fields_raw, dict):
            for fk, fv in fields_raw.items():
                fields.append((_one_line(fk) or "(empty)", _field_value(fv)))
        elif _is_present(fields_raw):
            fields.append(("value", _field_value(fields_raw)))
        findings.append(
            {
                "id": _one_line(item.get("id")),
                "title": _one_line(item.get("title")) or "(untitled finding)",
                "severity_token": sev_token,
                "severity_label": sev_token.replace("_", " ").upper(),
                "severity_slug": _slug(sev_token, "unspecified"),
                "rank": _SEVERITY_ORDER.get(sev_token, 5),
                "order": order,
                "status_token": status_token,
                "status_label": _FINDING_STATUS_LABELS.get(
                    status_token, status_token.replace("_", " ")
                ),
                "status_slug": _slug(status_token, "unknown"),
                "category": _one_line(item.get("category")),
                "confidence": _fmt_confidence(item.get("confidence")),
                "explanation": _clean_multiline(item.get("explanation")),
                "frames": _int_list(item.get("frames")),
                "streams": _int_list(item.get("streams")),
                "fields": fields,
                "evidence": [_one_line(x) for x in _str_list(item.get("evidence"))],
                "query_ids": [_one_line(x) for x in _str_list(item.get("query_ids"))],
                "limitations": [_one_line(x) for x in _str_list(item.get("limitations"))],
                "recommendation": _clean_multiline(item.get("recommendation")),
            }
        )
    findings.sort(key=lambda f: (f["rank"], f["order"]))

    severity_counts: dict[str, int] = {}
    for f in findings:
        tok = f["severity_token"]
        severity_counts[tok] = severity_counts.get(tok, 0) + 1
    severity_parts: list[str] = []
    for tok in _SEVERITY_TOKENS:
        cnt = severity_counts.get(tok, 0)
        if cnt:
            severity_parts.append(f"{cnt} {tok}")
    for tok, cnt in severity_counts.items():
        if tok not in _SEVERITY_ORDER and cnt:
            severity_parts.append(f"{cnt} {tok.replace('_', ' ')}")
    severity_summary = " · ".join(severity_parts)

    # -- ruled out --------------------------------------------------------
    ruled_out: list[dict] = []
    for raw in _as_items(d.get("ruled_out")):
        if isinstance(raw, dict):
            item = raw
        elif raw is None:
            continue
        else:
            item = {"title": _text(raw)}
        ruled_out.append(
            {
                "title": _one_line(item.get("title")) or "(untitled hypothesis)",
                "reason": _clean_multiline(item.get("reason")),
                "frames": _int_list(item.get("frames")),
                "query_ids": [_one_line(x) for x in _str_list(item.get("query_ids"))],
            }
        )

    # -- coverage ---------------------------------------------------------
    coverage: list[dict] = []
    coverage_counts = {
        "complete": 0,
        "partial": 0,
        "not_applicable": 0,
        "not_run": 0,
        "failed": 0,
    }
    coverage_other = 0
    coverage_gaps = 0
    for raw in _as_items(d.get("coverage")):
        if isinstance(raw, dict):
            item = raw
        elif raw is None:
            continue
        else:
            item = {"check": _text(raw)}
        token = _norm_token(item.get("status"), "unknown")
        token = _COVERAGE_ALIASES.get(token, token)
        label = _COVERAGE_LABELS.get(token, token.replace("_", " "))
        gap = _one_line(item.get("gap"))
        # Standing caveats on a 'complete' row are shown in the ledger but do not count as gaps.
        has_gap = token in ("partial", "not_run", "failed")
        if has_gap:
            coverage_gaps += 1
        if token in coverage_counts:
            coverage_counts[token] += 1
        else:
            coverage_other += 1
        coverage.append(
            {
                "check": _one_line(item.get("check")),
                "scope": _one_line(item.get("scope")),
                "status_token": token,
                "status_label": label,
                "status_slug": _slug(token, "unknown"),
                "result": _one_line(item.get("result")),
                "gap": gap,
                "has_gap": has_gap,
            }
        )
    coverage_total = len(coverage)
    gap_only = max(
        0,
        coverage_gaps
        - coverage_counts["partial"]
        - coverage_counts["not_run"]
        - coverage_counts["failed"],
    )
    gap_bits: list[str] = []
    if coverage_counts["partial"]:
        gap_bits.append(f"{coverage_counts['partial']} partial")
    if coverage_counts["not_run"]:
        gap_bits.append(f"{coverage_counts['not_run']} not run")
    if coverage_counts["failed"]:
        gap_bits.append(f"{coverage_counts['failed']} failed")
    if gap_only:
        gap_bits.append(f"{gap_only} other gap{'s' if gap_only != 1 else ''}")
    coverage_gap_breakdown = " · ".join(gap_bits)

    # -- queries ----------------------------------------------------------
    queries: list[dict] = []
    for raw in _as_items(d.get("queries")):
        if not isinstance(raw, dict):
            continue
        argv_full = _argv_text(raw.get("argv"))
        argv_display, argv_truncated = _truncate(argv_full, _ARGV_LIMIT)
        exit_raw = raw.get("exit_code")
        exit_text = _one_line(exit_raw) if _is_present(exit_raw) else ""
        exit_num = _to_int(exit_raw)
        queries.append(
            {
                "id": _one_line(raw.get("id")),
                "tool": _one_line(raw.get("tool")),
                "argv_full": argv_full,
                "argv_display": argv_display,
                "argv_truncated": argv_truncated,
                "exit_code": exit_text,
                "exit_bad": exit_num is not None and exit_num != 0,
                "duration": _fmt_ms(raw.get("duration_ms")) if _is_present(raw.get("duration_ms")) else "",
                "summary": _one_line(raw.get("summary")),
            }
        )

    # -- lists ------------------------------------------------------------
    next_steps = [_one_line(x) for x in _str_list(d.get("next_steps"))]
    limitations = [_one_line(x) for x in _str_list(d.get("limitations"))]
    has_finding_limitations = any(f["limitations"] for f in findings)

    # -- provider / mode / skill -----------------------------------------
    provider = None
    prov_raw = d.get("provider")
    if isinstance(prov_raw, str) and prov_raw.strip():
        prov_raw = {"name": prov_raw}
    if isinstance(prov_raw, dict) and any(
        _is_present(prov_raw.get(k)) for k in ("name", "model", "mode")
    ):
        p_name = _one_line(prov_raw.get("name"))
        p_model = _one_line(prov_raw.get("model"))
        p_mode = _one_line(prov_raw.get("mode"))
        base = " / ".join(x for x in (p_name, p_model) if x)
        if base and p_mode:
            p_label = f"{base} ({p_mode})"
        elif base:
            p_label = base
        elif p_mode:
            p_label = f"mode: {p_mode}"
        else:
            p_label = ""
        provider = {"name": p_name, "model": p_model, "mode": p_mode, "label": p_label}
    provider_label = provider["label"] if provider else ""
    mode = _one_line(d.get("mode")) or (provider["mode"] if provider else "") or "not recorded"
    skill = _one_line(d.get("skill"))

    # -- verifier ---------------------------------------------------------
    verifier = None
    ver_raw = d.get("verifier")
    if isinstance(ver_raw, str) and ver_raw.strip():
        ver_raw = {"status": ver_raw}
    if isinstance(ver_raw, dict) and ver_raw:
        token = _norm_token(ver_raw.get("status"), "unknown")
        label = _VERIFIER_LABELS.get(token, token.replace("_", " "))
        cf = ver_raw.get("checked_findings")
        checked_count: int | None = None
        checked_ids: list[str] = []
        checked_raw = ""
        if isinstance(cf, (list, tuple)):
            checked_ids = [_one_line(x) for x in cf if _one_line(x)]
            checked_count = len(checked_ids)
        elif isinstance(cf, dict):
            checked_count = len(cf)
        elif isinstance(cf, bool) or cf is None:
            pass
        else:
            n = _to_int(cf)
            if n is not None:
                checked_count = n
            else:
                checked_raw = _one_line(cf)
        checked_text = ""
        if checked_count is not None:
            if checked_ids and len(checked_ids) <= 8:
                checked_text = f"{checked_count} ({', '.join(checked_ids)})"
            else:
                checked_text = f"{checked_count}"
        elif checked_raw:
            checked_text = checked_raw
        checked_phrase = ""
        if checked_count is not None:
            checked_phrase = f"{_plural(checked_count, 'finding')} checked"
        elif checked_raw:
            checked_phrase = f"{checked_raw} checked"
        verifier = {
            "status_token": token,
            "label": label,
            "slug": _slug(token, "unknown"),
            "notes": _clean_multiline(ver_raw.get("notes")),
            "checked_text": checked_text,
            "checked_phrase": checked_phrase,
        }
    verifier_label = verifier["label"] if verifier else "not recorded"

    # -- Wireshark commands ----------------------------------------------
    raw_cmds = d.get("wireshark_commands")
    commands: list[str] = []
    if isinstance(raw_cmds, str):
        raw_text = raw_cmds.replace("\r\n", "\n").replace("\r", "\n")
        commands = [ln.strip() for ln in raw_text.split("\n") if ln.strip()]
    elif isinstance(raw_cmds, (list, tuple)):
        for c in raw_cmds:
            line = _one_line(c)
            if line:
                commands.append(line)
    wireshark_derived = False
    if not commands:
        commands = derive_wireshark_commands(d)
        wireshark_derived = bool(commands)

    raw_eng = d.get("engagement") if isinstance(d.get("engagement"), dict) else {}
    engagement = {k: _one_line(raw_eng.get(k)) for k in ("client", "engagement", "analyst", "scope")
                  if _is_present(raw_eng.get(k))}

    return {
        "case_id": case_id,
        "tool_version": tool_version,
        "version_label": version_label,
        "generated_at": generated_at,
        "question": question,
        "capture": capture,
        "capture_present": capture_present,
        "summary": summary,
        "findings": findings,
        "severity_summary": severity_summary,
        "ruled_out": ruled_out,
        "coverage": coverage,
        "coverage_counts": coverage_counts,
        "coverage_other": coverage_other,
        "coverage_total": coverage_total,
        "coverage_gaps": coverage_gaps,
        "coverage_gap_breakdown": coverage_gap_breakdown,
        "queries": queries,
        "next_steps": next_steps,
        "limitations": limitations,
        "has_finding_limitations": has_finding_limitations,
        "provider": provider,
        "provider_label": provider_label,
        "mode": mode,
        "verifier": verifier,
        "verifier_label": verifier_label,
        "wireshark_commands": commands,
        "wireshark_derived": wireshark_derived,
        "skill": skill,
        "engagement": engagement,
    }


# ---------------------------------------------------------------------------
# Markdown helpers
# ---------------------------------------------------------------------------


def _md_safe(text: str) -> str:
    """Neutralise tag-like ``<`` in plain Markdown text (defence in depth).

    ``<script>`` becomes ``&lt;script>`` so a Markdown renderer that passes raw
    HTML through cannot execute tag-like text coming from capture data, while
    ordinary comparisons such as ``rtt < 5 ms`` are left untouched.  Content
    inside inline code spans is already inert and is not altered.
    """
    out: list[str] = []
    n = len(text)
    for i, ch in enumerate(text):
        if ch == "<" and i + 1 < n:
            nxt = text[i + 1]
            if nxt.isalpha() or nxt in "/!?":
                out.append("&lt;")
                continue
        out.append(ch)
    safe = "".join(out)
    # Neutralise Markdown links/images such as [x](javascript:...) in untrusted/caller text.
    safe = re.sub(r"\[([^\]]*)\]\(([^)]*)\)", lambda m: "\\[" + m.group(1) + "\\](" + m.group(2).replace(")", "\\)") + ")", safe)
    return safe


def _md_code(value: Any) -> str:
    """Render *value* as a CommonMark code span, safe for embedded backticks."""
    s = _one_line(value)
    if s == "":
        return "—"
    longest = 0
    run = 0
    for ch in s:
        if ch == "`":
            run += 1
            if run > longest:
                longest = run
        else:
            run = 0
    fence = "`" * (longest + 1)
    pad = ""
    if s.startswith("`") or s.endswith("`") or (s.startswith(" ") and s.endswith(" ")):
        pad = " "
    return f"{fence}{pad}{s}{pad}{fence}"


def _md_inline(value: Any) -> str:
    return _md_safe(_one_line(value))


def _md_cell(value: Any) -> str:
    s = _md_safe(_one_line(value))
    if s == "":
        return "—"
    return s.replace("|", "\\|")


def _md_cell_code(value: Any) -> str:
    s = _one_line(value)
    if s == "":
        return "—"
    return _md_code(s.replace("|", "\\|"))


def _md_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    out = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join(["---"] * len(headers)) + "|",
    ]
    for row in rows:
        out.append("| " + " | ".join(row) + " |")
    return out


def _md_paragraphs(text: Any) -> str:
    paras = _paragraphs(text)
    rendered: list[str] = []
    for para in paras:
        safe = _md_safe(para)
        rendered.append("  \n".join(safe.split("\n")))
    return "\n\n".join(rendered)


def _md_blockquote(text: Any, lead: str = "") -> str:
    cleaned = _clean_multiline(text)
    if not cleaned:
        return ""
    out: list[str] = []
    for i, line in enumerate(cleaned.split("\n")):
        safe_line = _md_safe(line)
        if i == 0 and lead:
            out.append(f"> **{lead}:** {safe_line}".rstrip())
        elif line.strip():
            out.append(f"> {safe_line}".rstrip())
        else:
            out.append(">")
    return "\n".join(out)


def _md_code_block(text: str, lang: str = "") -> str:
    longest = 0
    run = 0
    for ch in text:
        if ch == "`":
            run += 1
            if run > longest:
                longest = run
        else:
            run = 0
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{text}\n{fence}"


# ---------------------------------------------------------------------------
# Markdown renderer
# ---------------------------------------------------------------------------


def render_markdown(data: dict) -> str:
    """Render *data* as a complete, self-contained Markdown report."""
    v = _build_view(data)
    lines: list[str] = []
    add = lines.append

    # Title + badges line
    add("# SharkSleuth Investigation Report")
    add("")
    badges = [
        f"**Case:** {_md_code(v['case_id'] or 'not recorded')}",
        f"**Generated:** {_md_inline(v['generated_at'])}",
        f"**Mode:** {_md_inline(v['mode'])}",
        f"**Provider:** {_md_inline(v['provider_label'] or 'not recorded')}",
        f"**Verifier:** {_md_inline(v['verifier_label'])}",
    ]
    if v["skill"]:
        badges.append(f"**Skill:** {_md_code(v['skill'])}")
    add(" · ".join(badges))
    add("")

    if v.get("engagement"):
        eng = v["engagement"]
        eng_bits = []
        for key, label in (("client", "Prepared for"), ("engagement", "Engagement"), ("analyst", "Analyst"), ("scope", "Scope")):
            if eng.get(key):
                eng_bits.append(f"**{label}:** {_md_inline(eng[key])}")
        add(" · ".join(eng_bits))
        add("")

    if v["question"]:
        add(f"> **Question:** {_md_inline(v['question'])}")
        add("")

    # Table of contents
    add("## Contents")
    add("")
    for label, anchor in (
        ("Executive summary", "executive-summary"), ("Capture facts", "capture-facts"), ("Findings", "findings"),
        ("Ruled out", "ruled-out"), ("Coverage & evidence ledger", "coverage--evidence-ledger"),
        ("Next steps", "next-steps"), ("Open cited frames (Wireshark / TShark)", "open-cited-frames-wireshark--tshark"),
        ("Appendix: Queries", "appendix-queries"), ("Limitations", "limitations"), ("How to read this report", "how-to-read-this-report"),
    ):
        add(f"- [{label}](#{anchor})")
    add("")

    # Executive summary
    add("## Executive summary")
    add("")
    if v["summary"]:
        add(_md_paragraphs(v["summary"]))
    else:
        add("_No executive summary was provided._")
    add("")

    # Verifier callout
    ver = v["verifier"]
    if ver:
        ver_line = f"**Verifier:** {_md_inline(ver['label'])}"
        if ver["checked_text"]:
            ver_line += f" · **Checked findings:** {_md_inline(ver['checked_text'])}"
        add(ver_line)
        if ver["notes"]:
            add("")
            add(_md_blockquote(ver["notes"], "Verifier notes"))
        add("")

    # Capture facts
    add("## Capture facts")
    add("")
    cap = v["capture"]
    if not v["capture_present"]:
        add("_No capture metadata was provided._")
        add("")
    else:
        if cap["name"] and cap["path"] and cap["name"] != cap["path"]:
            file_cell = f"{_md_cell_code(cap['name'])} ({_md_cell_code(cap['path'])})"
        elif cap["name"]:
            file_cell = _md_cell_code(cap["name"])
        elif cap["path"]:
            file_cell = _md_cell_code(cap["path"])
        else:
            file_cell = "not recorded"
        cap_rows = [
            ["File", file_cell],
            ["SHA-256", _md_cell_code(cap["sha256"]) if cap["sha256"] else "not recorded"],
            ["Size", _md_cell(cap["size"]) if cap["size"] else "not recorded"],
            ["Packets", _md_cell(cap["packets"]) if cap["packets"] else "not recorded"],
            ["Duration", _md_cell(cap["duration"]) if cap["duration"] else "not recorded"],
            ["First packet (UTC)", _md_cell(cap["first_ts"]) if cap["first_ts"] else "not recorded"],
            ["Last packet (UTC)", _md_cell(cap["last_ts"]) if cap["last_ts"] else "not recorded"],
            ["Format", _md_cell_code(cap["format"]) if cap["format"] else "not recorded"],
            ["Snaplen", _md_cell(cap["snaplen"]) if cap["snaplen"] else "not recorded"],
            ["Interfaces", _md_cell(cap["interfaces"]) if cap["interfaces"] else "not recorded"],
            ["Link type", _md_cell(cap["link_type"]) if cap["link_type"] else "not recorded"],
            ["Drops", _md_cell(cap["drops"]) if cap["drops"] else "not recorded"],
        ]
        lines.extend(_md_table(["Fact", "Value"], cap_rows))
        add("")

    # Findings
    add("## Findings")
    add("")
    findings = v["findings"]
    if not findings:
        add("No confirmed findings; see coverage and limitations.")
        if v["ruled_out"]:
            add("")
            ruled_n = _plural(len(v["ruled_out"]), "hypothesis", "hypotheses")
            add(f"{ruled_n} listed under **Ruled out** below.")
        add("")
    else:
        lead = f"**{_plural(len(findings), 'finding')}**"
        if v["severity_summary"]:
            lead += f" · {_md_inline(v['severity_summary'])}"
        add(lead)
        add("")
        for num, f in enumerate(findings, 1):
            heading = f"### {num}. [{_md_inline(f['severity_label'])}] {_md_inline(f['title'])}"
            if f["id"]:
                heading += f" ({_md_code(f['id'])})"
            add(heading)
            add("")

            frames_cell = (
                ", ".join(_md_cell_code(f"frame {n}") for n in f["frames"])
                if f["frames"]
                else "—"
            )
            streams_cell = (
                ", ".join(_md_cell_code(f"stream {n}") for n in f["streams"])
                if f["streams"]
                else "—"
            )
            queries_cell = (
                ", ".join(_md_cell_code(q) for q in f["query_ids"])
                if f["query_ids"]
                else "—"
            )
            meta_rows = [
                [
                    _md_cell_code(f["severity_label"]),
                    _md_cell(f["status_label"]),
                    _md_cell_code(f["category"]) if f["category"] else "—",
                    _md_cell(f["confidence"]),
                    frames_cell,
                    streams_cell,
                    queries_cell,
                ]
            ]
            lines.extend(
                _md_table(
                    ["Severity", "Status", "Category", "Confidence", "Frames", "Streams", "Queries"],
                    meta_rows,
                )
            )
            add("")

            add("**Explanation**")
            add("")
            if f["explanation"]:
                add(_md_paragraphs(f["explanation"]))
            else:
                add("_No explanation was recorded for this finding._")
            add("")

            if f["fields"]:
                add("**Fields**")
                add("")
                field_rows = [[_md_cell_code(k), _md_cell_code(val)] for k, val in f["fields"]]
                lines.extend(_md_table(["Field", "Value"], field_rows))
                add("")

            add("**Evidence**")
            add("")
            if f["evidence"]:
                for ev in f["evidence"]:
                    add(f"- {_md_inline(ev)}")
            else:
                add("_No evidence items were recorded for this finding._")
            add("")

            add("**Recommendation**")
            add("")
            if f["recommendation"]:
                add(_md_paragraphs(f["recommendation"]))
            else:
                add("_No recommendation was recorded for this finding._")
            add("")

            if f["limitations"]:
                add("**Limitations**")
                add("")
                for lim in f["limitations"]:
                    add(f"- {_md_inline(lim)}")
                add("")

    # Ruled out
    add("## Ruled out")
    add("")
    if not v["ruled_out"]:
        add("_No ruled-out hypotheses were recorded._")
        add("")
    else:
        for i, r in enumerate(v["ruled_out"], 1):
            add(f"### {i}. {_md_inline(r['title'])}")
            add("")
            add("**Reason**")
            add("")
            if r["reason"]:
                add(_md_paragraphs(r["reason"]))
            else:
                add("_No reason was recorded._")
            if r["frames"] or r["query_ids"]:
                add("")
                if r["frames"]:
                    cites = ", ".join(_md_code(f"frame {n}") for n in r["frames"])
                    add(f"- **Frames:** {cites}")
                if r["query_ids"]:
                    qcites = ", ".join(_md_code(q) for q in r["query_ids"])
                    add(f"- **Queries:** {qcites}")
            add("")

    # Coverage ledger
    add("## Coverage & evidence ledger")
    add("")
    if not v["coverage"]:
        add("_No coverage ledger entries were recorded. Treat coverage as unknown rather than complete._")
        add("")
    else:
        cc = v["coverage_counts"]
        summary_bits = [
            f"**{_plural(v['coverage_total'], 'check')} recorded**",
            f"{cc['complete']} complete",
            f"{cc['partial']} partial",
            f"{cc['not_applicable']} not applicable",
            f"{cc['not_run']} not run",
        ]
        if cc["failed"]:
            summary_bits.append(f"{cc['failed']} failed")
        if v["coverage_other"]:
            summary_bits.append(f"{v['coverage_other']} other")
        gap_text = f"{_plural(v['coverage_gaps'], 'gap')} flagged"
        if v["coverage_gap_breakdown"]:
            gap_text += f" ({v['coverage_gap_breakdown']})"
        summary_bits.append(f"**{gap_text}**")
        add(" · ".join(summary_bits))
        add("")
        cov_rows: list[list[str]] = []
        for c in v["coverage"]:
            if c["gap"]:
                gap_cell = _md_cell(c["gap"])
            elif c["status_token"] in ("partial", "not_run", "failed"):
                gap_cell = "_not recorded_"
            else:
                gap_cell = "—"
            cov_rows.append(
                [
                    _md_cell(c["check"]) if c["check"] else "—",
                    _md_cell(c["scope"]) if c["scope"] else "—",
                    _md_cell_code(c["status_label"]),
                    _md_cell(c["result"]) if c["result"] else "—",
                    gap_cell,
                ]
            )
        lines.extend(_md_table(["Check", "Scope", "Status", "Result", "Gap"], cov_rows))
        add("")

    # Next steps
    add("## Next steps")
    add("")
    if not v["next_steps"]:
        add("_No next steps were recorded._")
    else:
        for i, step in enumerate(v["next_steps"], 1):
            add(f"{i}. {_md_inline(step)}")
    add("")

    # Wireshark commands
    add("## Open cited frames (Wireshark / TShark)")
    add("")
    if not v["wireshark_commands"]:
        add("_No Wireshark commands were recorded or derived (no frame citations were available)._")
    else:
        if v["wireshark_derived"]:
            add("_Derived from the frame citations in this report._")
            add("")
        add(_md_code_block("\n".join(v["wireshark_commands"]), "bash"))
        add("")
        add("_If `wireshark` is not on PATH, open the capture in Wireshark and paste the `-Y` filter into the display-filter bar; the `tshark` commands do not need the GUI._")
    add("")

    # Queries appendix
    add("## Appendix: Queries")
    add("")
    if not v["queries"]:
        add("_No queries were recorded._")
    else:
        q_rows: list[list[str]] = []
        for q in v["queries"]:
            if q["argv_full"]:
                argv_cell = _md_cell_code(q["argv_display"])
                if q["argv_truncated"]:
                    argv_cell += " _(truncated)_"
            else:
                argv_cell = "—"
            q_rows.append(
                [
                    _md_cell_code(q["id"]) if q["id"] else "—",
                    _md_cell_code(q["tool"]) if q["tool"] else "—",
                    argv_cell,
                    _md_cell_code(q["exit_code"]) if q["exit_code"] else "—",
                    _md_cell(q["duration"]) if q["duration"] else "—",
                    _md_cell(q["summary"]) if q["summary"] else "—",
                ]
            )
        lines.extend(
            _md_table(["ID", "Tool", "Command (argv)", "Exit", "Duration", "Summary"], q_rows)
        )
    add("")

    # Limitations
    add("## Limitations")
    add("")
    if v["limitations"]:
        for lim in v["limitations"]:
            add(f"- {_md_inline(lim)}")
    else:
        add("_No top-level limitations were recorded._")
        if v["has_finding_limitations"]:
            add("")
            add("_Per-finding limitations are listed with the findings above._")
    add("")

    # How to read
    add("## How to read this report")
    add("")
    for lead, body in _how_to_read_items(v["verifier"] is not None):
        add(f"- **{lead}** — {body}")
    add("")

    # Footer
    add("---")
    add("")
    add(f"*{_md_safe(_footer_text(v))}*")

    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# HTML helpers
# ---------------------------------------------------------------------------


def _esc(value: Any) -> str:
    """Escape any dynamic value for HTML text or attribute context."""
    return html.escape(_text(value), quote=True)


def _html_chip(label: Any, cls: str) -> str:
    return '<span class="chip ' + _esc(cls) + '">' + _esc(label) + "</span>"


def _html_cites(items: Sequence[str], extra_class: str = "") -> str:
    cls = "cite" + (" " + extra_class if extra_class else "")
    cls_attr = _esc(cls)
    parts = ['<code class="' + cls_attr + '">' + _esc(item) + "</code>" for item in items]
    return " ".join(parts)


def _html_paragraphs(text: Any, empty: str = "") -> str:
    paras = _paragraphs(text)
    if not paras:
        return '<p class="placeholder">' + _esc(empty) + "</p>"
    out: list[str] = []
    for para in paras:
        body = "<br>\n".join(_esc(line) for line in para.split("\n"))
        out.append("<p>" + body + "</p>")
    return "\n".join(out)


def _html_kv_table(rows: Sequence[tuple[str, str]]) -> str:
    body = "".join(
        '<tr><th scope="row">' + _esc(key) + "</th><td>" + value_html + "</td></tr>"
        for key, value_html in rows
    )
    return '<div class="table-wrap"><table class="kv"><tbody>' + body + "</tbody></table></div>"


def _html_table(headers: Sequence[str], rows: Sequence[Sequence[str]], table_class: str = "") -> str:
    cls_attr = ' class="' + _esc(table_class) + '"' if table_class else ""
    head_cells = "".join('<th scope="col">' + _esc(h) + "</th>" for h in headers)
    body_rows = [
        "<tr>" + "".join("<td>" + cell_html + "</td>" for cell_html in row) + "</tr>"
        for row in rows
    ]
    return (
        '<div class="table-wrap">'
        "<table" + cls_attr + ">"
        "<thead><tr>" + head_cells + "</tr></thead>"
        "<tbody>" + "".join(body_rows) + "</tbody>"
        "</table></div>"
    )


def _meta_item(label: str, value_html: str) -> str:
    return (
        '<div class="meta-item"><span class="meta-label">'
        + _esc(label)
        + '</span><span class="meta-value">'
        + value_html
        + "</span></div>"
    )


def _html_panel(panel_id: str, heading_html: str, inner_html: str, extra_class: str = "") -> str:
    cls = "panel" + (" " + extra_class if extra_class else "")
    return (
        '<section class="' + _esc(cls) + '" id="' + _esc(panel_id) + '">'
        "<h2>" + heading_html + "</h2>"
        + inner_html
        + "</section>"
    )


def _stat_tile(label: str, value_html: str, sub: str) -> str:
    return (
        '<div class="stat">'
        '<p class="stat-label">' + _esc(label) + "</p>"
        '<p class="stat-value">' + value_html + "</p>"
        '<p class="stat-sub">' + _esc(sub) + "</p>"
        "</div>"
    )


def _html_finding_card(f: dict, number: int) -> str:
    sev_slug = f["severity_slug"]
    sev_cls = "sev-" + sev_slug
    sev_chip = _html_chip(f["severity_label"], sev_cls)

    id_html = ""
    if f["id"]:
        id_html = '<span class="finding-id">' + _esc(f["id"]) + "</span>"
    head = (
        '<div class="finding-head">'
        + sev_chip
        + "<h3>" + _esc(f["title"]) + "</h3>"
        + id_html
        + "</div>"
    )

    st_cls = "st-" + f["status_slug"]
    st_chip = _html_chip(f["status_label"], st_cls)
    if f["category"]:
        cat_html = "<code>" + _esc(f["category"]) + "</code>"
    else:
        cat_html = '<span class="muted">not recorded</span>'

    if f["frames"]:
        frames_html = _html_cites(["frame " + str(n) for n in f["frames"]])
    else:
        frames_html = '<span class="muted">none cited</span>'
    if f["streams"]:
        streams_html = _html_cites(["stream " + str(n) for n in f["streams"]])
    else:
        streams_html = '<span class="muted">none cited</span>'
    if f["query_ids"]:
        queries_html = _html_cites(f["query_ids"], "q")
    else:
        queries_html = '<span class="muted">none cited</span>'

    meta = (
        '<div class="meta-grid">'
        + _meta_item("Status", st_chip)
        + _meta_item("Category", cat_html)
        + _meta_item("Confidence", _esc(f["confidence"]))
        + _meta_item("Frames", frames_html)
        + _meta_item("Streams", streams_html)
        + _meta_item("Queries", queries_html)
        + "</div>"
    )

    body: list[str] = ['<div class="finding-body">']
    body.append("<h4>Explanation</h4>")
    body.append(_html_paragraphs(f["explanation"], "No explanation was recorded for this finding."))
    if f["fields"]:
        body.append("<h4>Fields</h4>")
        frows: list[tuple[str, str]] = []
        for fk, fv in f["fields"]:
            frows.append((fk, '<code class="field-value">' + _esc(fv) + "</code>"))
        body.append(_html_kv_table(frows))
    body.append("<h4>Evidence</h4>")
    if f["evidence"]:
        ev_lis = "".join("<li>" + _esc(ev) + "</li>" for ev in f["evidence"])
        body.append('<ul class="clean evidence">' + ev_lis + "</ul>")
    else:
        body.append('<p class="placeholder">No evidence items were recorded for this finding.</p>')
    body.append("<h4>Recommendation</h4>")
    body.append(
        _html_paragraphs(f["recommendation"], "No recommendation was recorded for this finding.")
    )
    if f["limitations"]:
        body.append("<h4>Limitations</h4>")
        lim_lis = "".join("<li>" + _esc(lim) + "</li>" for lim in f["limitations"])
        body.append('<ul class="clean limitations">' + lim_lis + "</ul>")
    body.append("</div>")

    return (
        '<article class="finding ' + _esc(sev_cls) + '" id="finding-' + str(number) + '">'
        + head
        + meta
        + "".join(body)
        + "</article>"
    )


_BRAND_MARK = (
    '<svg class="mark" viewBox="0 0 48 48" width="52" height="52" role="img" aria-label="SharkSleuth">'
    '<rect width="48" height="48" rx="12" fill="#0e7490"/>'
    '<path d="M7 32c5-2.5 9-2.5 14 0s10 2.5 20-1.5" fill="none" stroke="#a5f3fc" '
    'stroke-width="2.6" stroke-linecap="round"/>'
    '<path d="M18 30.5c2.8-9 8-14.5 15.5-17.5-2 6-2.2 12.2-1.2 17.5z" fill="#e0f2fe"/>'
    "</svg>"
)


# ---------------------------------------------------------------------------
# Inline stylesheet (no external resources, no scripts)
# ---------------------------------------------------------------------------

_CSS = """
:root {
  --bg: #f2f5f9;
  --surface: #ffffff;
  --surface-alt: #f8fafc;
  --text: #17212e;
  --muted: #5b6979;
  --border: #dbe2ea;
  --border-strong: #c3cedb;
  --accent: #0e7490;
  --accent-dark: #155e75;
  --radius: 14px;
  --shadow: 0 1px 2px rgba(15, 23, 42, 0.05), 0 8px 22px rgba(15, 23, 42, 0.06);
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
}
*, *::before, *::after { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--bg); color: var(--text); font-family: var(--sans); font-size: 15.5px; line-height: 1.6; }
.wrap { width: 100%; max-width: 1100px; margin: 0 auto; padding: 0 22px; }
p { margin: 0 0 10px; overflow-wrap: anywhere; }
p:last-child { margin-bottom: 0; }
code { font-family: var(--mono); font-size: 0.88em; background: #eef2f7; border: 1px solid #e1e7ef; border-radius: 5px; padding: 1px 5px; overflow-wrap: anywhere; }
pre { margin: 0; padding: 14px 16px; background: #0f1c2b; color: #e6eef7; border-radius: 10px; overflow-x: auto; font-size: 13px; line-height: 1.55; }
pre code { background: transparent; border: 0; padding: 0; color: inherit; white-space: pre; font-size: inherit; }
.muted { color: var(--muted); }
.missing { color: #6b7785; font-style: italic; }
.placeholder { color: var(--muted); font-style: italic; margin: 0; }
.note { color: var(--muted); font-size: 13px; margin: 0 0 10px; }

/* Header */
.masthead { background: linear-gradient(135deg, #0b1c2e 0%, #10344b 58%, #0d4c5a 100%); color: #eef5fb; padding: 34px 0 26px; border-bottom: 4px solid #0e7490; }
.masthead-top { display: flex; align-items: flex-start; justify-content: space-between; gap: 18px; }
.eyebrow { margin: 0 0 8px; font-size: 12px; font-weight: 700; letter-spacing: 0.14em; text-transform: uppercase; color: #9fd8e6; }
.masthead h1 { margin: 0; font-size: clamp(1.55rem, 3.2vw, 2.2rem); line-height: 1.2; font-weight: 750; letter-spacing: -0.01em; overflow-wrap: anywhere; }
.lede { margin: 10px 0 0; color: #c9dcec; max-width: 80ch; font-size: 1rem; overflow-wrap: anywhere; }
.mark { flex: 0 0 auto; width: 52px; height: 52px; border-radius: 14px; box-shadow: 0 6px 18px rgba(0, 0, 0, 0.25); }
.badges { list-style: none; display: flex; flex-wrap: wrap; gap: 8px; margin: 20px 0 0; padding: 0; }
.badges li { display: inline-flex; align-items: center; gap: 6px; max-width: 100%; padding: 5px 11px; border-radius: 999px; background: rgba(255, 255, 255, 0.09); border: 1px solid rgba(255, 255, 255, 0.2); color: #e8f1fa; font-size: 12.5px; line-height: 1.35; overflow-wrap: anywhere; }
.badges .b-label { color: #a7c0d6; font-weight: 700; text-transform: uppercase; letter-spacing: 0.07em; font-size: 10.5px; }
.badges li code { background: rgba(255, 255, 255, 0.12); border-color: rgba(255, 255, 255, 0.18); color: #f3f8fd; }
.badges li.b-passed { background: rgba(22, 163, 74, 0.28); border-color: rgba(134, 239, 172, 0.55); }
.badges li.b-rejected { background: rgba(220, 38, 38, 0.3); border-color: rgba(252, 165, 165, 0.6); }
.badges li.b-unresolved { background: rgba(217, 119, 6, 0.3); border-color: rgba(253, 186, 116, 0.6); }

/* Layout */
.main { padding-top: 22px; padding-bottom: 34px; }
.glance { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px; margin: 0 0 18px; }
.stat { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 13px 15px; box-shadow: var(--shadow); min-width: 0; }
.stat-label { margin: 0; font-size: 11px; font-weight: 700; letter-spacing: 0.09em; text-transform: uppercase; color: var(--muted); }
.stat-value { margin: 4px 0 0; font-size: 1.45rem; font-weight: 750; line-height: 1.25; overflow-wrap: anywhere; }
.stat-value .chip { font-size: 12px; }
.stat-sub { margin: 4px 0 0; font-size: 12px; color: var(--muted); overflow-wrap: anywhere; }
.panel { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 22px 24px; margin: 0 0 18px; box-shadow: var(--shadow); }
.panel > h2 { margin: 0 0 12px; font-size: 1.22rem; line-height: 1.3; letter-spacing: -0.005em; }
.section { margin: 0 0 18px; }
.section-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 14px; margin: 26px 2px 12px; }
.section-head h2 { margin: 0; font-size: 1.3rem; line-height: 1.3; }
.section-note { color: var(--muted); font-size: 13px; overflow-wrap: anywhere; }

/* Chips */
.chip { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.05em; line-height: 1.5; text-transform: uppercase; border: 1px solid #cbd5e1; background: #f1f5f9; color: #475569; white-space: nowrap; vertical-align: middle; }
.chip.sev-critical { background: #991b1b; color: #ffffff; border-color: #7f1d1d; }
.chip.sev-high { background: #ffedd5; color: #9a3412; border-color: #fdba74; }
.chip.sev-medium { background: #fef3c7; color: #854d0e; border-color: #fcd34d; }
.chip.sev-low { background: #dbeafe; color: #1e40af; border-color: #93c5fd; }
.chip.sev-info { background: #e5e7eb; color: #374151; border-color: #cbd5e1; }
.chip.sev-unspecified { background: #f3f4f6; color: #4b5563; border-color: #d1d5db; }
.chip.st-confirmed, .chip.cov-complete, .chip.v-passed { background: #dcfce7; color: #166534; border-color: #86efac; }
.chip.st-likely { background: #dbeafe; color: #1e40af; border-color: #93c5fd; }
.chip.st-unresolved, .chip.cov-partial, .chip.v-unresolved { background: #fef3c7; color: #92400e; border-color: #fcd34d; }
.chip.st-ruled_out, .chip.cov-not_applicable, .chip.v-not_run, .chip.v-not_recorded, .chip.v-unknown { background: #f1f5f9; color: #475569; border-color: #cbd5e1; }
.chip.cov-not_run, .chip.cov-failed, .chip.v-rejected { background: #fee2e2; color: #991b1b; border-color: #fca5a5; }

/* Tables */
.table-wrap { width: 100%; overflow-x: auto; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
thead th { background: #f1f5f9; color: #334155; font-size: 11.5px; letter-spacing: 0.06em; text-transform: uppercase; font-weight: 700; padding: 9px 12px; text-align: left; border-bottom: 1px solid var(--border); white-space: nowrap; }
td { padding: 9px 12px; text-align: left; vertical-align: top; border-bottom: 1px solid var(--border); overflow-wrap: anywhere; word-break: break-word; }
tbody tr:last-child td, tbody tr:last-child th { border-bottom: 0; }
tbody tr:nth-child(even) td { background: #fafcfe; }
table.coverage { min-width: 760px; }
table.queries { min-width: 900px; table-layout: fixed; }
table.queries th:nth-child(1), table.queries td:nth-child(1) { width: 78px; }
table.queries th:nth-child(2), table.queries td:nth-child(2) { width: 88px; }
table.queries th:nth-child(4), table.queries td:nth-child(4) { width: 64px; }
table.queries th:nth-child(5), table.queries td:nth-child(5) { width: 100px; }
table.queries th:nth-child(6), table.queries td:nth-child(6) { width: 22%; }
table.kv tbody th { background: transparent; color: #475569; font-weight: 650; font-size: 13px; letter-spacing: 0; text-transform: none; white-space: normal; width: 24%; min-width: 118px; padding: 9px 12px; text-align: left; vertical-align: top; border-bottom: 1px solid var(--border); overflow-wrap: anywhere; }
table.kv tbody tr:nth-child(even) th { background: #fafcfe; }
.hash { word-break: break-all; }
.field-value { white-space: pre-wrap; word-break: break-word; }
.argv { white-space: normal; word-break: break-word; }
.exit-bad { background: #fee2e2; border-color: #fca5a5; color: #991b1b; font-weight: 700; }
.trunc-note { color: var(--muted); font-size: 11.5px; font-style: italic; white-space: nowrap; }

/* Verifier callout */
.callout { background: var(--surface); border: 1px solid var(--border); border-left: 5px solid #64748b; border-radius: 12px; padding: 14px 18px; margin: 0 0 18px; box-shadow: var(--shadow); }
.callout.v-passed { border-left-color: #16a34a; }
.callout.v-rejected { border-left-color: #dc2626; }
.callout.v-unresolved { border-left-color: #d97706; }
.callout.v-not_run, .callout.v-not_recorded, .callout.v-unknown { border-left-color: #64748b; }
.callout-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 8px; }
.callout-body p { margin: 0 0 6px; }

/* Findings */
.finding { background: var(--surface); border: 1px solid var(--border); border-left: 5px solid #94a3b8; border-radius: 12px; padding: 18px 20px 20px; margin: 0 0 16px; box-shadow: var(--shadow); }
.finding.sev-critical { border-left-color: #991b1b; }
.finding.sev-high { border-left-color: #ea580c; }
.finding.sev-medium { border-left-color: #d97706; }
.finding.sev-low { border-left-color: #2563eb; }
.finding.sev-info { border-left-color: #6b7280; }
.finding.sev-unspecified { border-left-color: #9ca3af; }
.finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 10px; margin-bottom: 12px; }
.finding-head h3 { margin: 0; flex: 1 1 240px; min-width: 0; font-size: 1.08rem; line-height: 1.35; overflow-wrap: anywhere; }
.finding-id { font-family: var(--mono); font-size: 12px; color: var(--muted); background: #f1f5f9; border: 1px solid var(--border); border-radius: 6px; padding: 2px 7px; white-space: nowrap; }
.meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 9px 14px; padding: 12px 14px; background: var(--surface-alt); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 14px; }
.meta-item { min-width: 0; }
.meta-label { display: block; font-size: 10.5px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); margin-bottom: 3px; }
.meta-value { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; font-size: 13.5px; overflow-wrap: anywhere; }
.cite { font-family: var(--mono); font-size: 12px; background: #ecfeff; border: 1px solid #a5f3fc; color: #155e75; border-radius: 5px; padding: 1px 6px; white-space: nowrap; }
.cite.q { background: #eef2ff; border-color: #c7d2fe; color: #3730a3; }
.finding-body h4 { margin: 16px 0 6px; font-size: 12px; letter-spacing: 0.08em; text-transform: uppercase; color: #475569; }
.finding-body h4:first-child { margin-top: 0; }
.finding-body > .table-wrap { margin-bottom: 4px; }
.finding-body p { margin: 0 0 8px; }
ul.clean, ol.clean { margin: 0 0 8px; padding-left: 22px; }
ul.clean li, ol.clean li { margin: 3px 0; overflow-wrap: anywhere; }
ul.clean li::marker, ol.clean li::marker { color: var(--accent); }
ul.evidence li { padding-left: 2px; }
.empty-state { background: var(--surface); border: 1px dashed var(--border-strong); border-radius: 12px; padding: 18px 20px; }
.empty-state p { margin: 0 0 6px; }
.empty-state p:last-child { margin-bottom: 0; }

/* Ruled out */
.ruled-item { background: var(--surface-alt); border: 1px solid var(--border); border-radius: 10px; padding: 13px 15px; margin: 0 0 10px; }
.ruled-item:last-child { margin-bottom: 0; }
.ruled-item h3 { margin: 0 0 6px; font-size: 1rem; line-height: 1.4; overflow-wrap: anywhere; }
.ruled-item p { margin: 0 0 6px; }
.cite-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-top: 7px; }
.cite-row .meta-label { display: inline; margin: 0 4px 0 0; }

/* Coverage ledger summary */
.ledger-summary { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; margin: 0 0 12px; }
.ledger-total { font-size: 13px; font-weight: 650; color: #334155; margin-right: 2px; }
.gap-pill { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 11.5px; font-weight: 700; letter-spacing: 0.03em; border: 1px solid #cbd5e1; background: #f1f5f9; color: #475569; }
.gap-pill.gap-yes { background: #fff7ed; border-color: #fdba74; color: #9a3412; }

/* Queries */
details.queries { border: 1px solid var(--border); border-radius: 10px; background: var(--surface-alt); }
details.queries > summary { cursor: pointer; padding: 11px 14px; font-weight: 650; user-select: none; }
details.queries > summary:hover { color: var(--accent-dark); }
details.queries > summary:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 8px; }
details.queries[open] > summary { border-bottom: 1px solid var(--border); }
.summary-count { color: var(--muted); font-weight: 500; }
details.queries .table-wrap { border: 0; border-radius: 0 0 10px 10px; }

/* Commands */
pre.commands code { white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; }

/* Footer */
.site-footer { background: #0f1c2b; color: #b9c9da; padding: 18px 0; font-size: 13px; margin-top: 10px; }
.footer-inner { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px 16px; }
.footer-meta { color: #8ea3b8; overflow-wrap: anywhere; }

/* Responsive */
@media (max-width: 900px) {
  .glance { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
@media (max-width: 640px) {
  .wrap { padding: 0 15px; }
  .masthead { padding: 26px 0 20px; }
  .mark { display: none; }
  .glance { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 9px; }
  .panel { padding: 17px 15px; }
  .finding { padding: 15px 14px 16px; }
  .meta-grid { grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); padding: 10px 11px; }
  .section-head { margin-top: 20px; }
}
@media (max-width: 340px) {
  .glance { grid-template-columns: 1fr; }
}

/* Print */
@media print {
  @page { margin: 13mm; }
  body { background: #ffffff; font-size: 10.5pt; line-height: 1.45; }
  .wrap { max-width: none; padding: 0; }
  .masthead { background: #ffffff; color: #111111; padding: 0 0 10px; border-bottom: 2px solid #111111; }
  .eyebrow { color: #333333; }
  .lede { color: #333333; }
  .mark { display: none; }
  .badges li { background: #ffffff; border-color: #999999; color: #111111; }
  .badges li.b-passed, .badges li.b-rejected, .badges li.b-unresolved { background: #ffffff; border-color: #999999; }
  .badges .b-label { color: #333333; }
  .badges li code { background: #f3f4f6; border-color: #cccccc; color: #111111; }
  .main { padding-top: 10px; padding-bottom: 10px; }
  .glance { grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 6px; margin-bottom: 10px; }
  .stat { padding: 8px 10px; box-shadow: none; border-color: #bbbbbb; }
  .stat-value { font-size: 1.15rem; }
  .panel { padding: 12px 14px; margin-bottom: 10px; box-shadow: none; border-color: #bbbbbb; }
  .section-head { margin: 14px 2px 8px; }
  .finding { padding: 12px 14px; margin-bottom: 10px; box-shadow: none; border-color: #bbbbbb; }
  .callout { box-shadow: none; border-color: #bbbbbb; padding: 10px 14px; margin-bottom: 10px; }
  .table-wrap { overflow: visible; border-color: #bbbbbb; }
  table { font-size: 9.5pt; }
  table.coverage, table.queries { min-width: 0; }
  thead { display: table-header-group; }
  tr, .finding, .stat, .ruled-item, .empty-state { break-inside: avoid; }
  pre { background: #f6f8fa; color: #111111; border: 1px solid #cccccc; }
  details.queries { border-color: #bbbbbb; background: #ffffff; }
  .site-footer { background: #ffffff; color: #333333; border-top: 1px solid #999999; padding: 10px 0 0; margin-top: 8px; }
  .footer-meta { color: #333333; }
  .chip, .cite, .finding-id, code { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
.toc { display: flex; flex-wrap: wrap; gap: 6px 14px; align-items: center; margin: 10px 0 16px; padding: 10px 14px;
       background: #ffffff; border: 1px solid #d9dee5; border-radius: 10px; font-size: 13px; }
.toc-label { font-weight: 700; color: #475569; text-transform: uppercase; letter-spacing: .05em; font-size: 11px; margin-right: 4px; }
.toc a { color: #0f5ea8; text-decoration: none; font-weight: 600; }
.toc a:hover { text-decoration: underline; }
@media print { .toc { display: none; } }
"""


# ---------------------------------------------------------------------------
# HTML renderer
# ---------------------------------------------------------------------------


def render_html(data: dict) -> str:
    """Render *data* as a polished, self-contained, single-file HTML report."""
    v = _build_view(data)
    cap = v["capture"]
    case_id = v["case_id"]

    # -- document head ----------------------------------------------------
    if case_id:
        page_title = "SharkSleuth report — " + case_id
    else:
        page_title = "SharkSleuth report"

    # -- masthead ---------------------------------------------------------
    h1_text = case_id if case_id else "Network Investigation Report"
    if v["question"]:
        lede_text = _one_line(v["question"])
    elif cap["name"]:
        lede_text = "Capture: " + cap["name"]
    else:
        lede_text = ""
    lede_html = '<p class="lede">' + _esc(lede_text) + "</p>" if lede_text else ""
    if v.get("engagement"):
        eng = v["engagement"]
        eng_bits = []
        for key, label in (("client", "Prepared for"), ("engagement", "Engagement"), ("analyst", "Analyst"), ("scope", "Scope")):
            if eng.get(key):
                eng_bits.append(f"<strong>{_esc(label)}:</strong> {_esc(eng[key])}")
        lede_html += '<p class="lede">' + " · ".join(eng_bits) + "</p>"

    badge_items = [
        '<li><span class="b-label">Case</span> <code>' + _esc(case_id or "not recorded") + "</code></li>",
        '<li><span class="b-label">Generated</span> ' + _esc(v["generated_at"]) + "</li>",
        '<li><span class="b-label">Mode</span> ' + _esc(v["mode"]) + "</li>",
        '<li><span class="b-label">Provider</span> ' + _esc(v["provider_label"] or "not recorded") + "</li>",
    ]
    if v["verifier"]:
        verifier_badge_cls = "b-" + v["verifier"]["slug"]
    else:
        verifier_badge_cls = "b-not_recorded"
    badge_items.append(
        '<li class="' + _esc(verifier_badge_cls) + '"><span class="b-label">Verifier</span> '
        + _esc(v["verifier_label"]) + "</li>"
    )
    if v["skill"]:
        badge_items.append(
            '<li><span class="b-label">Skill</span> <code>' + _esc(v["skill"]) + "</code></li>"
        )
    masthead = (
        '<header class="masthead">'
        '<div class="wrap">'
        '<div class="masthead-top">'
        "<div>"
        '<p class="eyebrow">SharkSleuth · Network investigation report</p>'
        "<h1>" + _esc(h1_text) + "</h1>"
        + lede_html
        + "</div>"
        + _BRAND_MARK
        + "</div>"
        '<ul class="badges" aria-label="Report badges">'
        + "".join(badge_items)
        + "</ul>"
        "</div>"
        "</header>"
    )

    # -- at a glance ------------------------------------------------------
    packets_val = cap["packets"] if cap["packets"] else "—"
    if cap["packets"]:
        packets_sub = cap["format"] + " capture" if cap["format"] else "capture metadata"
    else:
        packets_sub = "not recorded"
    duration_val = cap["duration"] if cap["duration"] else "—"
    duration_sub = "capture span" if cap["duration"] else "not recorded"

    findings_total = len(v["findings"])
    if findings_total:
        findings_sub = v["severity_summary"] or "severity not recorded"
    else:
        findings_sub = "none recorded"

    if v["coverage_total"]:
        cov_val = str(v["coverage_gaps"])
        cov_sub = "of " + _plural(v["coverage_total"], "check")
        if v["coverage_gaps"] and v["coverage_gap_breakdown"]:
            cov_sub += " (" + v["coverage_gap_breakdown"] + ")"
        elif not v["coverage_gaps"]:
            cov_sub += " · 0 gaps flagged"
    else:
        cov_val = "—"
        cov_sub = "no ledger entries"

    if v["verifier"]:
        ver = v["verifier"]
        ver_tile_val = _html_chip(ver["label"], "v-" + ver["slug"])
        ver_tile_sub = ver["checked_phrase"] or "checked count not recorded"
    else:
        ver_tile_val = _html_chip("not recorded", "v-not_recorded")
        ver_tile_sub = "no verifier record"

    glance = (
        '<section class="glance" aria-label="At a glance">'
        + _stat_tile("Packets", _esc(packets_val), packets_sub)
        + _stat_tile("Duration", _esc(duration_val), duration_sub)
        + _stat_tile("Findings", _esc(str(findings_total)), findings_sub)
        + _stat_tile("Coverage gaps", _esc(cov_val), cov_sub)
        + _stat_tile("Verifier", ver_tile_val, ver_tile_sub)
        + "</section>"
    )

    toc_items = [
        ("findings", "Findings"), ("summary", "Executive summary"), ("capture", "Capture facts"),
        ("verifier", "Verifier"), ("ruled-out", "Ruled out"), ("coverage", "Coverage ledger"),
        ("next-steps", "Next steps"), ("wireshark", "Open frames"), ("queries", "Queries"),
        ("limitations", "Limitations"),
    ]
    toc_html = (
        '<nav class="toc" aria-label="Report contents"><span class="toc-label">On this page</span>'
        + "".join('<a href="#' + _esc(anchor) + '">' + _esc(label) + "</a>" for anchor, label in toc_items)
        + "</nav>"
    )
    main_parts: list[str] = [glance, toc_html]

    # -- findings (placed directly under the at-a-glance tiles) -----------
    findings = v["findings"]
    if findings:
        findings_note = _plural(len(findings), "finding")
        if v["severity_summary"]:
            findings_note += " · " + v["severity_summary"]
        cards = "\n".join(_html_finding_card(f, num) for num, f in enumerate(findings, 1))
        findings_inner = cards
    else:
        findings_note = "none recorded"
        ruled_hint = ""
        if v["ruled_out"]:
            ruled_hint = (
                ' <span class="muted">'
                + _esc(_plural(len(v["ruled_out"]), "hypothesis", "hypotheses"))
                + " listed under Ruled out.</span>"
            )
        findings_inner = (
            '<div class="empty-state">'
            "<p><strong>No confirmed findings; see coverage and limitations.</strong></p>"
            '<p class="muted">The findings list is empty.'
            + ruled_hint
            + " Check the coverage ledger, ruled-out hypotheses, and limitations before drawing "
            "conclusions.</p>"
            "</div>"
        )
    main_parts.append(
        '<section class="section" id="findings" aria-label="Findings">'
        '<div class="section-head"><h2>Findings</h2>'
        '<span class="section-note">' + _esc(findings_note) + "</span></div>"
        + findings_inner
        + "</section>"
    )

    # -- executive summary ------------------------------------------------
    summary_inner = (
        _html_paragraphs(v["summary"], "No executive summary was provided.")
        if v["summary"]
        else '<p class="placeholder">No executive summary was provided.</p>'
    )
    main_parts.append(_html_panel("summary", "Executive summary", summary_inner))

    # -- capture facts ----------------------------------------------------
    if not v["capture_present"]:
        cap_inner = '<p class="placeholder">No capture metadata was provided.</p>'
    else:
        missing = '<span class="missing">not recorded</span>'
        if cap["name"] and cap["path"] and cap["name"] != cap["path"]:
            file_html = (
                "<code>" + _esc(cap["name"]) + "</code> "
                '<span class="file-path">(' + _esc(cap["path"]) + ")</span>"
            )
        elif cap["name"]:
            file_html = "<code>" + _esc(cap["name"]) + "</code>"
        elif cap["path"]:
            file_html = "<code>" + _esc(cap["path"]) + "</code>"
        else:
            file_html = missing
        cap_rows: list[tuple[str, str]] = [
            ("File", file_html),
            ("SHA-256", '<code class="hash">' + _esc(cap["sha256"]) + "</code>" if cap["sha256"] else missing),
            ("Size", _esc(cap["size"]) if cap["size"] else missing),
            ("Packets", _esc(cap["packets"]) if cap["packets"] else missing),
            ("Duration", _esc(cap["duration"]) if cap["duration"] else missing),
            ("First packet (UTC)", _esc(cap["first_ts"]) if cap["first_ts"] else missing),
            ("Last packet (UTC)", _esc(cap["last_ts"]) if cap["last_ts"] else missing),
            ("Format", "<code>" + _esc(cap["format"]) + "</code>" if cap["format"] else missing),
            ("Snaplen", _esc(cap["snaplen"]) if cap["snaplen"] else missing),
            ("Interfaces", _esc(cap["interfaces"]) if cap["interfaces"] else missing),
            ("Link type", _esc(cap["link_type"]) if cap["link_type"] else missing),
            ("Drops", _esc(cap["drops"]) if cap["drops"] else missing),
        ]
        cap_inner = _html_kv_table(cap_rows)
    main_parts.append(_html_panel("capture", "Capture facts", cap_inner))

    # -- verifier callout -------------------------------------------------
    ver = v["verifier"]
    if ver:
        v_slug = ver["slug"]
        checked_html = ""
        if ver["checked_text"]:
            checked_html = (
                ' <span class="muted">· Checked findings: ' + _esc(ver["checked_text"]) + "</span>"
            )
        callout_parts = [
            '<section class="callout v-' + _esc(v_slug) + '" id="verifier" aria-label="Verifier">',
            '<div class="callout-head">'
            + _html_chip(ver["label"], "v-" + v_slug)
            + " <strong>Verifier</strong>"
            + checked_html
            + "</div>",
            '<div class="callout-body">'
            + _html_paragraphs(ver["notes"], "No verifier notes were recorded.")
            + "</div>",
            "</section>",
        ]
        main_parts.append("\n".join(callout_parts))

    # -- ruled out --------------------------------------------------------
    if not v["ruled_out"]:
        ruled_inner = '<p class="placeholder">No ruled-out hypotheses were recorded.</p>'
    else:
        ruled_cards: list[str] = []
        for i, r in enumerate(v["ruled_out"], 1):
            rparts = [
                '<div class="ruled-item">',
                "<h3>" + str(i) + ". " + _esc(r["title"]) + "</h3>",
                _html_paragraphs(r["reason"], "No reason was recorded."),
            ]
            if r["frames"]:
                rparts.append(
                    '<div class="cite-row"><span class="meta-label">Frames</span> '
                    + _html_cites(["frame " + str(n) for n in r["frames"]])
                    + "</div>"
                )
            if r["query_ids"]:
                rparts.append(
                    '<div class="cite-row"><span class="meta-label">Queries</span> '
                    + _html_cites(r["query_ids"], "q")
                    + "</div>"
                )
            rparts.append("</div>")
            ruled_cards.append("\n".join(rparts))
        ruled_inner = "\n".join(ruled_cards)
    main_parts.append(_html_panel("ruled-out", "Ruled out", ruled_inner))

    # -- coverage & evidence ledger --------------------------------------
    if not v["coverage"]:
        cov_inner = (
            '<p class="placeholder">No coverage ledger entries were recorded. '
            "Treat coverage as unknown rather than complete.</p>"
        )
    else:
        cc = v["coverage_counts"]
        ledger_chips = [
            '<span class="ledger-total">'
            + _esc(_plural(v["coverage_total"], "check"))
            + " recorded</span>",
            _html_chip(f"{cc['complete']} complete", "cov-complete"),
            _html_chip(f"{cc['partial']} partial", "cov-partial"),
            _html_chip(f"{cc['not_applicable']} not applicable", "cov-not_applicable"),
            _html_chip(f"{cc['not_run']} not run", "cov-not_run"),
        ]
        if cc["failed"]:
            ledger_chips.append(_html_chip(f"{cc['failed']} failed", "cov-failed"))
        if v["coverage_other"]:
            ledger_chips.append(_html_chip(f"{v['coverage_other']} other", "cov-unknown"))
        if v["coverage_gaps"]:
            gap_label = _plural(v["coverage_gaps"], "gap") + " flagged"
            if v["coverage_gap_breakdown"]:
                gap_label += " (" + v["coverage_gap_breakdown"] + ")"
            ledger_chips.append('<span class="gap-pill gap-yes">' + _esc(gap_label) + "</span>")
        else:
            ledger_chips.append('<span class="gap-pill gap-none">0 gaps flagged</span>')
        ledger_summary_html = (
            '<div class="ledger-summary">' + "".join(ledger_chips) + "</div>"
        )
        dash = '<span class="muted">—</span>'
        cov_table_rows: list[list[str]] = []
        for c in v["coverage"]:
            st_cls = "cov-" + c["status_slug"]
            st_chip = _html_chip(c["status_label"], st_cls)
            check_html = _esc(c["check"]) if c["check"] else dash
            scope_html = _esc(c["scope"]) if c["scope"] else dash
            result_html = _esc(c["result"]) if c["result"] else dash
            if c["gap"]:
                gap_html = _esc(c["gap"])
            elif c["status_token"] in ("partial", "not_run", "failed"):
                gap_html = '<span class="missing">not recorded</span>'
            else:
                gap_html = dash
            cov_table_rows.append([check_html, scope_html, st_chip, result_html, gap_html])
        cov_inner = ledger_summary_html + _html_table(
            ["Check", "Scope", "Status", "Result", "Gap"], cov_table_rows, "coverage"
        )
    main_parts.append(_html_panel("coverage", "Coverage &amp; evidence ledger", cov_inner))

    # -- next steps -------------------------------------------------------
    if not v["next_steps"]:
        steps_inner = '<p class="placeholder">No next steps were recorded.</p>'
    else:
        step_lis = "".join("<li>" + _esc(step) + "</li>" for step in v["next_steps"])
        steps_inner = '<ol class="clean steps">' + step_lis + "</ol>"
    main_parts.append(_html_panel("next-steps", "Next steps", steps_inner))

    # -- wireshark commands ----------------------------------------------
    if not v["wireshark_commands"]:
        ws_inner = (
            '<p class="placeholder">No Wireshark commands were recorded or derived '
            "(no frame citations were available).</p>"
        )
    else:
        ws_note = (
            '<p class="note">Derived from the frame citations in this report.</p>'
            if v["wireshark_derived"]
            else ""
        )
        cmd_text = "\n".join(v["wireshark_commands"])
        ws_inner = (ws_note + '<pre class="commands"><code>' + _esc(cmd_text) + "</code></pre>"
                    + '<p class="note">If <code>wireshark</code> is not on PATH, open the capture in Wireshark and paste the '
                    + '<code>-Y</code> filter into the display-filter bar; the <code>tshark</code> commands do not need the GUI.</p>')
    main_parts.append(_html_panel("wireshark", "Open cited frames (Wireshark / TShark)", ws_inner))

    # -- queries appendix -------------------------------------------------
    if not v["queries"]:
        q_inner = '<p class="placeholder">No queries were recorded.</p>'
    else:
        q_table_rows: list[list[str]] = []
        for q in v["queries"]:
            id_html = "<code>" + _esc(q["id"]) + "</code>" if q["id"] else dash
            tool_html = "<code>" + _esc(q["tool"]) + "</code>" if q["tool"] else dash
            if q["argv_full"]:
                argv_html = (
                    '<code class="argv" title="'
                    + _esc(q["argv_full"])
                    + '">'
                    + _esc(q["argv_display"])
                    + "</code>"
                )
                if q["argv_truncated"]:
                    argv_html += (
                        ' <span class="trunc-note" title="Full command is shown on hover; '
                        'the complete argv is in the JSON export.">(truncated)</span>'
                    )
            else:
                argv_html = dash
            if q["exit_code"]:
                if q["exit_bad"]:
                    exit_html = '<code class="exit-bad">' + _esc(q["exit_code"]) + "</code>"
                else:
                    exit_html = "<code>" + _esc(q["exit_code"]) + "</code>"
            else:
                exit_html = dash
            dur_html = _esc(q["duration"]) if q["duration"] else dash
            sum_html = _esc(q["summary"]) if q["summary"] else dash
            q_table_rows.append([id_html, tool_html, argv_html, exit_html, dur_html, sum_html])
        q_table = _html_table(
            ["ID", "Tool", "Command (argv)", "Exit", "Duration", "Summary"],
            q_table_rows,
            "queries",
        )
        q_count = _plural(len(v["queries"]), "query", "queries")
        q_inner = (
            '<details class="queries" open>'
            "<summary>Query log <span class=\"summary-count\">("
            + _esc(q_count)
            + ")</span></summary>"
            + q_table
            + "</details>"
        )
    main_parts.append(_html_panel("queries", "Appendix: Queries", q_inner))

    # -- limitations ------------------------------------------------------
    if v["limitations"]:
        lim_lis = "".join("<li>" + _esc(lim) + "</li>" for lim in v["limitations"])
        lim_inner = '<ul class="clean">' + lim_lis + "</ul>"
    else:
        lim_msg = "No top-level limitations were recorded."
        if v["has_finding_limitations"]:
            lim_msg += " Per-finding limitations are listed with the findings above."
        lim_inner = '<p class="placeholder">' + _esc(lim_msg) + "</p>"
    main_parts.append(_html_panel("limitations", "Limitations", lim_inner))

    # -- how to read ------------------------------------------------------
    howto_lis = "".join(
        "<li><strong>" + _esc(lead) + "</strong> — " + _esc(body) + "</li>"
        for lead, body in _how_to_read_items(v["verifier"] is not None)
    )
    howto_inner = '<ul class="clean howto-list">' + howto_lis + "</ul>"
    main_parts.append(_html_panel("how-to-read", "How to read this report", howto_inner))

    # -- footer -----------------------------------------------------------
    footer_text = _footer_text(v)
    footer_meta_bits: list[str] = []
    if case_id:
        footer_meta_bits.append(case_id)
    if v["generated_at"] and v["generated_at"] != "not recorded":
        footer_meta_bits.append(v["generated_at"])
    footer_meta = " · ".join(footer_meta_bits)
    footer = (
        '<footer class="site-footer"><div class="wrap footer-inner">'
        "<span>" + _esc(footer_text) + "</span>"
        + ('<span class="footer-meta">' + _esc(footer_meta) + "</span>" if footer_meta else "")
        + "</div></footer>"
    )

    csp_meta = (
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
        "base-uri 'none'; form-action 'none'\">"
    )

    doc_lines = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        csp_meta,
        "<title>" + _esc(page_title) + "</title>",
        "<style>" + _CSS + "</style>",
        "</head>",
        "<body>",
        masthead,
        '<main class="wrap main">',
        "\n".join(main_parts),
        "</main>",
        footer,
        "</body>",
        "</html>",
    ]
    return "\n".join(doc_lines) + "\n"


# ---------------------------------------------------------------------------
# JSON + file output
# ---------------------------------------------------------------------------


def render_json(data: dict) -> str:
    """Return stable, pretty-printed JSON for *data* (key order preserved)."""
    return json.dumps(data, indent=2, ensure_ascii=False, sort_keys=False)


def write_reports(data: dict, out_dir: str | Path, basename: str = "report") -> dict[str, str]:
    """Write ``<basename>.md``, ``.html`` and ``.json`` into *out_dir*.

    Parent directories are created as needed.  Returns absolute file paths
    keyed ``"markdown"``, ``"html"`` and ``"json"``.
    """
    out_path = Path(out_dir).expanduser()
    out_path.mkdir(parents=True, exist_ok=True)

    base = Path(str(basename or "report")).name
    if base in ("", ".", ".."):
        base = "report"

    targets = {
        "markdown": out_path / f"{base}.md",
        "html": out_path / f"{base}.html",
        "json": out_path / f"{base}.json",
    }
    # Render everything before touching disk so a failure cannot leave a
    # half-written report set behind.
    payloads = {
        "markdown": render_markdown(data),
        "html": render_html(data),
        "json": render_json(data),
    }
    for key in ("markdown", "html", "json"):
        targets[key].write_text(payloads[key], encoding="utf-8", newline="\n")

    return {key: str(targets[key].resolve()) for key in ("markdown", "html", "json")}
