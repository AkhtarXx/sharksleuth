"""Data shapes used across SharkSleuth.

Findings and coverage rows are plain JSON-serialisable dicts so they can be
rendered, stored, validated, and passed to an LLM without hidden state.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
STATUSES = ("confirmed", "likely", "unresolved", "ruled_out")
COVERAGE_STATUSES = ("complete", "partial", "not_applicable", "not_run", "failed")
VERIFIER_STATUSES = ("passed", "rejected", "unresolved", "not_run")


def _as_int_list(value: Any, *, minimum: int = 1) -> list[int]:
    out: list[int] = []
    if value is None:
        return out
    if not isinstance(value, (list, tuple, set)):
        value = [value]
    for v in value:
        try:
            n = int(v)
            if n >= minimum and n not in out:
                out.append(n)
        except (TypeError, ValueError):
            continue
    return out


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value if str(v).strip()]
    return [str(value)]


def normalize_finding(raw: dict[str, Any], *, index: int = 1,
                      prefix: str = "F") -> dict[str, Any]:
    """Return a complete, predictable finding dict from partial input."""
    severity = str(raw.get("severity", "info")).lower().strip()
    if severity not in SEVERITIES:
        severity = "info"
    status = str(raw.get("status", "unresolved")).lower().strip()
    if status not in STATUSES:
        status = "unresolved"
    confidence = raw.get("confidence", 0.5)
    try:
        if isinstance(confidence, str) and confidence.endswith("%"):
            confidence = float(confidence[:-1]) / 100.0
        confidence = max(0.0, min(1.0, float(confidence)))
    except (TypeError, ValueError):
        confidence = 0.5
    fields_raw = raw.get("fields") or {}
    if not isinstance(fields_raw, dict):
        fields_raw = {"value": str(fields_raw)}
    frames = _as_int_list(raw.get("frames"), minimum=1)
    streams = _as_int_list(raw.get("streams"), minimum=0)
    fid = str(raw.get("id") or f"{prefix}-{index:03d}")
    return {
        "id": fid,
        "title": str(raw.get("title") or "Untitled finding").strip(),
        "severity": severity,
        "category": str(raw.get("category") or "general").strip(),
        "confidence": round(confidence, 2),
        "status": status,
        "explanation": str(raw.get("explanation") or "").strip(),
        "frames": frames,
        "streams": streams,
        "fields": {str(k): fields_raw[k] for k in fields_raw},
        "evidence": _as_str_list(raw.get("evidence")),
        "query_ids": _as_str_list(raw.get("query_ids")),
        "limitations": _as_str_list(raw.get("limitations")),
        "recommendation": str(raw.get("recommendation") or "").strip(),
        "verified": bool(raw.get("verified", False)),
        "verifier_note": str(raw.get("verifier_note") or ""),
        "validator": raw.get("validator") if isinstance(raw.get("validator"), dict) else {},
        # Trusted marker for engine-generated capture-level structural findings only.
        # Agent-created findings must never carry this flag (stripped in merge).
        "_engine_structural": bool(raw.get("_engine_structural", False)),
        # Stable detector key used to merge per-chunk findings in large-capture mode.
        "_merge_key": str(raw.get("_merge_key") or ""),
    }


def renumber_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort by severity/status and assign sequential F-001.. IDs in display order."""
    out = sort_findings([dict(f) for f in findings])
    for i, f in enumerate(out, start=1):
        f["id"] = f"F-{i:03d}"
    return out


def normalize_coverage(raw: dict[str, Any]) -> dict[str, Any]:
    status = str(raw.get("status", "not_run")).lower().strip()
    if status not in COVERAGE_STATUSES:
        status = "not_run"
    return {
        "check": str(raw.get("check") or "unnamed check"),
        "scope": str(raw.get("scope") or ""),
        "status": status,
        "result": str(raw.get("result") or ""),
        "gap": str(raw.get("gap") or ""),
    }


def sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        findings,
        key=lambda f: (
            SEVERITY_ORDER.get(f.get("severity", "info"), 99),
            0 if f.get("status") == "confirmed" else 1 if f.get("status") == "likely" else 2,
            f.get("id", ""),
        ),
    )


@dataclass
class QueryRecord:
    id: str
    tool: str
    argv: list[str]
    exit_code: int
    duration_ms: int
    started_at: str
    stdout_sha256: str = ""
    summary: str = ""
    matched: int | None = None
    returned: int | None = None
    truncated: bool = False
    error: str | None = None
    rows: list[dict[str, Any]] = field(default_factory=list)
    actor: str = "engine"
    prev_hash: str = ""
    chain_hash: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self, *, include_rows: bool = False) -> dict[str, Any]:
        d = asdict(self)
        if not include_rows:
            d.pop("rows", None)
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "QueryRecord":
        if not isinstance(d, dict):
            raise ValueError("query record must be a JSON object")
        allowed = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in d.items() if k in allowed})


def compact_query_for_report(q: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": q.get("id", ""),
        "tool": q.get("tool", ""),
        "argv": q.get("argv", []),
        "exit_code": q.get("exit_code", 0),
        "duration_ms": q.get("duration_ms", 0),
        "summary": q.get("summary", ""),
        "matched": q.get("matched"),
        "returned": q.get("returned"),
        "truncated": q.get("truncated", False),
    }
