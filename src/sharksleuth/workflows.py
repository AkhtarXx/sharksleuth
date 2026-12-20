"""Batch analysis and before/after case comparison (stdlib only)."""

from __future__ import annotations

import csv
import json
import shutil
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Callable

from .analysis.pipeline import assemble_report_data, run_analysis, write_report_files
from .case import Case, SavedCase, validate_capture_file_basic
from .util import SharkSleuthError, safe_slug, sha256_file

_CAPTURE_SUFFIXES = {".pcap", ".pcapng", ".cap"}
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_METRIC_FIELDS = (
    "retransmission_frames", "zero_window_frames", "rst_frames", "error_rows", "slow_rows", "long_rows",
    "alerts_total", "nak_transactions", "auth_requests", "one_sided_tcp_flows", "sample_short_conversations",
)


def discover_captures(paths: list[str | Path], *, pattern: str = "*.pcap*", recursive: bool = False) -> list[Path]:
    out: list[Path] = []
    for raw in paths:
        p = Path(raw).expanduser().resolve()
        if p.is_dir():
            it = p.rglob(pattern) if recursive else p.glob(pattern)
            for f in sorted(it):
                if f.is_file() and f.suffix.lower() in _CAPTURE_SUFFIXES:
                    out.append(f)
            # Also accept .cap files when the default pcap* glob misses them.
            if pattern == "*.pcap*":
                for f in sorted((p.rglob("*.cap") if recursive else p.glob("*.cap"))):
                    if f.is_file() and f not in out:
                        out.append(f)
        elif p.is_file():
            out.append(p)
        else:
            raise SharkSleuthError(f"Path not found: {p}")
    # Dedupe preserving order.
    seen: set[Path] = set()
    uniq: list[Path] = []
    for f in out:
        if f not in seen:
            seen.add(f)
            uniq.append(f)
    return uniq


def _highest_severity(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "none"
    return max((str(f.get("severity", "info")).lower() for f in findings), key=lambda s: _SEVERITY_RANK.get(s, 0))


def run_batch(paths: list[str | Path], out_dir: str | Path, *, tools: Any, config: dict[str, Any],
              pattern: str = "*.pcap*", recursive: bool = False, fail_on: str = "none",
              max_rows: int = 200, timeout: float = 300.0, chunk_size: int = 100000, workers: int = 8,
              keep_chunks: bool = False, progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    captures = discover_captures(paths, pattern=pattern, recursive=recursive)
    if not captures:
        raise SharkSleuthError(f"No pcap/pcapng/cap files found in: {', '.join(str(p) for p in paths)}")
    out = Path(out_dir).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    threshold = _SEVERITY_RANK.get(fail_on, 99) if fail_on and fail_on != "none" else 99
    rows: list[dict[str, Any]] = []
    gate_count = 0
    error_count = 0
    for idx, cap in enumerate(captures, 1):
        name = cap.name
        if progress:
            progress(f"[{idx}/{len(captures)}] {name}")
        row: dict[str, Any] = {"capture": str(cap), "name": name, "ok": False, "error": None,
                               "case_id": None, "packets": None, "findings": 0, "highest_severity": "none",
                               "coverage_gaps": 0, "gate_triggered": False, "report_md": None, "report_html": None,
                               "report_json": None, "case_dir": None}
        try:
            validate_capture_file_basic(cap)
            digest = sha256_file(cap)[:8]
            cdir = out / f"{safe_slug(cap.stem)}-{digest}"
            n = 2
            while cdir.exists() and any(cdir.iterdir()):
                cdir = out / f"{safe_slug(cap.stem)}-{digest}-{n}"
                n += 1
            case = Case.create(cap, case_dir=cdir, tools=tools, config=config)
            analysis = run_analysis(case, max_rows=max_rows, timeout=timeout, parallel="auto",
                                    chunk_packets=chunk_size, workers=workers, keep_chunks=keep_chunks)
            mode = "deterministic_large" if analysis.get("large_capture") else "deterministic"
            data = assemble_report_data(case, analysis, mode=mode)
            paths = write_report_files(case, data)
            findings = data.get("findings") or []
            gaps = [c for c in (data.get("coverage") or [])
                    if c.get("status") in {"partial", "failed", "not_run"} and c.get("gap")]
            triggered = any(_SEVERITY_RANK.get(str(f.get("severity", "info")).lower(), 0) >= threshold for f in findings)
            if triggered:
                gate_count += 1
            row.update({
                "ok": True, "case_id": case.case_id, "packets": (data.get("capture") or {}).get("packets"),
                "findings": len(findings), "highest_severity": _highest_severity(findings),
                "coverage_gaps": len(gaps), "gate_triggered": triggered, "report_md": paths.get("markdown"),
                "report_html": paths.get("html"), "report_json": paths.get("json"), "case_dir": str(cdir),
            })
        except Exception as exc:  # noqa: BLE001 - one bad capture must not abort a batch
            error_count += 1
            row["error"] = str(exc)[:500]
        rows.append(row)
    summary = {
        "out_dir": str(out), "total": len(rows), "ok": sum(1 for r in rows if r["ok"]),
        "failed": error_count, "gate_triggered": gate_count, "fail_on": fail_on,
        "results": rows,
    }
    (out / "batch-summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    csv_fields = ["name", "capture", "ok", "error", "case_id", "packets", "findings", "highest_severity",
                  "coverage_gaps", "gate_triggered", "report_md", "report_html", "report_json", "case_dir"]
    def _csv_safe(v: Any) -> Any:
        if isinstance(v, str) and v and v[0] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + v
        return v

    with open(out / "batch-summary.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=csv_fields)
        w.writeheader()
        for r in rows:
            w.writerow({k: _csv_safe(r.get(k)) for k in csv_fields})
    return summary


def _case_data(path: str | Path, *, tools: Any, config: dict[str, Any], temp_dirs: list[Path],
               timeout: float = 300.0) -> tuple[str, dict[str, Any], str]:
    """Load a saved case directory or analyze a capture into a temp case. Returns (label, report_data, capture_path)."""
    p = Path(path).expanduser().resolve()
    if p.is_dir() and (p / "manifest.json").exists():
        sc = SavedCase(p)
        ok, msg = sc.check_artifact_anchors()
        if not ok:
            raise SharkSleuthError(f"Saved case failed artifact integrity check: {msg}")
        ok, msg = sc.verify_query_chain()
        if not ok:
            raise SharkSleuthError(f"Saved case failed query ledger integrity check: {msg}")
        prev = json.loads((p / "artifacts" / "report-data.json").read_text(encoding="utf-8")) if (p / "artifacts" / "report-data.json").exists() else None
        # Reuse SavedCase narrative rebuild if available; otherwise read the saved report data.
        if isinstance(prev, dict) and prev.get("findings") is not None:
            return sc.case_id, prev, str(sc.capture_meta.get("path") or "")
        raise SharkSleuthError(f"Saved case has no readable artifacts/report-data.json: {p}")
    if not p.exists():
        raise SharkSleuthError(f"Path not found: {p}")
    validate_capture_file_basic(p)
    td = Path(tempfile.mkdtemp(prefix="sharksleuth-compare-"))
    temp_dirs.append(td)
    case = Case.create(p, case_dir=td / "case", tools=tools, config=config)
    analysis = run_analysis(case, timeout=timeout)
    mode = "deterministic_large" if analysis.get("large_capture") else "deterministic"
    data = assemble_report_data(case, analysis, mode=mode)
    write_report_files(case, data)
    return case.case_id, data, str(p)


def _finding_key(f: dict[str, Any]) -> str:
    return f"{str(f.get('category') or 'general').lower()}::{str(f.get('title') or '').strip()}"


def _metrics(findings: list[dict[str, Any]]) -> dict[str, int]:
    totals: Counter[str] = Counter()
    for f in findings:
        fields = f.get("fields") or {}
        for k in _METRIC_FIELDS:
            if k in fields:
                try:
                    totals[k] += int(fields.get(k) or 0)
                except (TypeError, ValueError):
                    pass
    return {k: int(totals.get(k, 0)) for k in _METRIC_FIELDS if totals.get(k, 0)}


def compare_cases(left: str | Path, right: str | Path, *, tools: Any, config: dict[str, Any],
                  timeout: float = 300.0) -> dict[str, Any]:
    """Compare two saved cases or captures and return added/removed findings + metric deltas."""
    temp_dirs: list[Path] = []
    try:
        left_id, left_data, left_cap = _case_data(left, tools=tools, config=config, temp_dirs=temp_dirs, timeout=timeout)
        right_id, right_data, right_cap = _case_data(right, tools=tools, config=config, temp_dirs=temp_dirs, timeout=timeout)
    finally:
        for td in temp_dirs:
            shutil.rmtree(td, ignore_errors=True)
    lf = { _finding_key(f): f for f in (left_data.get("findings") or []) }
    rf = { _finding_key(f): f for f in (right_data.get("findings") or []) }
    added = [rf[k] for k in rf if k not in lf]
    removed = [lf[k] for k in lf if k not in rf]
    changed: list[dict[str, Any]] = []
    for k in rf:
        if k in lf and str(lf[k].get("severity", "")).lower() != str(rf[k].get("severity", "")).lower():
            changed.append({"key": k, "left_severity": lf[k].get("severity"), "right_severity": rf[k].get("severity"),
                            "title": rf[k].get("title")})
    lm = _metrics(list(lf.values()))
    rm = _metrics(list(rf.values()))
    metric_deltas = []
    for k in sorted(set(lm) | set(rm)):
        delta = rm.get(k, 0) - lm.get(k, 0)
        if delta != 0:
            metric_deltas.append({"metric": k, "left": lm.get(k, 0), "right": rm.get(k, 0), "delta": delta})
    regressions: list[str] = []
    for f in added:
        if _SEVERITY_RANK.get(str(f.get("severity", "info")).lower(), 0) >= _SEVERITY_RANK["medium"]:
            regressions.append(f"New {str(f.get('severity')).upper()} finding: {f.get('title')}")
    for ch in changed:
        if _SEVERITY_RANK.get(str(ch["right_severity"]).lower(), 0) > _SEVERITY_RANK.get(str(ch["left_severity"]).lower(), 0):
            regressions.append(f"Severity increased ({ch['left_severity']} -> {ch['right_severity']}): {ch['title']}")
    for d in metric_deltas:
        if d["delta"] > 0 and d["metric"] not in {"sample_short_conversations"}:
            regressions.append(f"Metric increased: {d['metric']} {d['left']} -> {d['right']} (+{d['delta']})")
    left_cov = left_data.get("coverage") or []
    right_cov = right_data.get("coverage") or []
    return {
        "left": {"case_id": left_id, "capture": left_cap, "packets": (left_data.get("capture") or {}).get("packets"),
                 "findings": len(lf), "coverage_gaps": sum(1 for c in left_cov if c.get("status") in {"partial", "failed", "not_run"} and c.get("gap"))},
        "right": {"case_id": right_id, "capture": right_cap, "packets": (right_data.get("capture") or {}).get("packets"),
                  "findings": len(rf), "coverage_gaps": sum(1 for c in right_cov if c.get("status") in {"partial", "failed", "not_run"} and c.get("gap"))},
        "added_findings": [{"id": f.get("id"), "severity": f.get("severity"), "title": f.get("title"), "frames": f.get("frames")} for f in added],
        "removed_findings": [{"id": f.get("id"), "severity": f.get("severity"), "title": f.get("title"), "frames": f.get("frames")} for f in removed],
        "severity_changes": changed,
        "metric_deltas": metric_deltas,
        "regressions": regressions,
    }


def _md_text(value: Any) -> str:
    s = str(value if value is not None else "")
    return s.replace("[", "\\[").replace("]", "\\]").replace("<", "&lt;").replace("\r", " ").replace("\n", " ")


def format_compare_markdown(res: dict[str, Any]) -> str:
    L, R = res["left"], res["right"]
    lines = [
        "# SharkSleuth comparison", "",
        f"- **Left:** `{L['case_id']}` — {L['packets']} packets, {L['findings']} findings, {L['coverage_gaps']} coverage gap(s)",
        f"- **Right:** `{R['case_id']}` — {R['packets']} packets, {R['findings']} findings, {R['coverage_gaps']} coverage gap(s)",
        "",
        f"## Added findings ({len(res['added_findings'])})", "",
    ]
    for f in res["added_findings"]:
        lines.append(f"- **[{str(f.get('severity')).upper()}]** {_md_text(f.get('title'))} (frames: {', '.join(str(x) for x in (f.get('frames') or [])[:12]) or 'none'})")
    if not res["added_findings"]:
        lines.append("- none")
    lines += ["", f"## Removed findings ({len(res['removed_findings'])})", ""]
    for f in res["removed_findings"]:
        lines.append(f"- [{str(f.get('severity')).upper()}] {_md_text(f.get('title'))}")
    if not res["removed_findings"]:
        lines.append("- none")
    lines += ["", "## Severity changes", ""]
    for ch in res["severity_changes"]:
        lines.append(f"- {_md_text(ch['title'])}: {_md_text(ch['left_severity'])} -> {_md_text(ch['right_severity'])}")
    if not res["severity_changes"]:
        lines.append("- none")
    lines += ["", "## Metric deltas (right - left)", "", "| Metric | Left | Right | Delta |", "|---|---:|---:|---:|"]
    for d in res["metric_deltas"]:
        lines.append(f"| {d['metric']} | {d['left']} | {d['right']} | {d['delta']:+d} |")
    if not res["metric_deltas"]:
        lines.append("| (no metric deltas) | | | |")
    lines += ["", f"## Regressions ({len(res['regressions'])})", ""]
    for r in res["regressions"]:
        lines.append(f"- {_md_text(r)}")
    if not res["regressions"]:
        lines.append("- none detected")
    return "\n".join(lines) + "\n"
