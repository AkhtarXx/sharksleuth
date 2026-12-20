"""End-to-end deterministic pipeline and report assembly."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .. import __version__
from ..case import Case
from ..models import normalize_finding, renumber_findings, sort_findings
from ..util import now_iso, truncate_text
from .census import run_census
from .detectors import run_detectors
from .evidence import validate_findings
from .report import write_reports


def run_analysis(case: Case, *, keylog: str | Path | None = None, max_rows: int = 200,
                 timeout: float = 300, reverify_queries: bool = False,
                 parallel: str = "auto", chunk_packets: int = 100_000, workers: int = 8,
                 keep_chunks: bool = False, progress: Any = None) -> dict[str, Any]:
    """Run decryption (optional) -> census -> detectors -> deterministic validation.

    Persists coverage.json and findings.json; does not render a report yet.
    For captures >= 300k packets (parallel='auto'), splits into chunks and runs
    the same single-pass pipeline in parallel, merging original frame numbers.
    """
    if keylog:
        case.prepare_decrypted(keylog)
    packets = int(case.capture_meta.get("packets") or 0)
    if parallel != "off":
        from ..large_capture import LARGE_THRESHOLD_PACKETS, analyze_large_capture
        if parallel == "on" or packets >= LARGE_THRESHOLD_PACKETS:
            try:
                return analyze_large_capture(case, chunk_packets=chunk_packets, workers=workers, max_rows=max_rows,
                                             timeout=max(timeout, 600), keep_chunks=keep_chunks,
                                             reverify_queries=reverify_queries, progress=progress)
            except Exception as exc:  # noqa: BLE001
                if "too small to benefit" not in str(exc):
                    raise
                # e.g. --chunk-size larger than the whole capture: fall back to single-pass mode.
                pass
    census = run_census(case, timeout=max(timeout, 600))
    prefetched = {
        "rows": census.pop("_anomaly_rows", []),
        "query_id": census.pop("_anomaly_query_id", None),
        "truncated": census.pop("_anomaly_truncated", False),
        "total": census.pop("_anomaly_total", 0),
    }
    det = run_detectors(case, census, max_rows=max_rows, timeout=timeout, prefetched=prefetched)
    val = validate_findings(case, det["findings"], reverify_queries=reverify_queries, timeout=timeout)
    findings = renumber_findings(val["findings"])
    coverage = [c for c in det["coverage"] if c.get("check") != "Evidence validation (deterministic)"]
    vs = val["summary"]
    skipped = vs.get("skipped_queries") or []
    fr_info = vs.get("frame_recheck")
    fr_text = f"; frame re-check: {fr_info.get('found_frames', 0)}/{fr_info.get('checked_frames', 0)}" if isinstance(fr_info, dict) else ""
    val_ok = bool(vs["chain_ok"] and vs["passed"] == vs["total"])
    gap_parts = []
    if not val_ok:
        gap_parts.append("One or more findings failed deterministic validation and are withheld from the verified report.")
    if skipped:
        gap_parts.append(f"{len(skipped)} cited query(ies) could not be re-executed (no re-run metadata); citation checks still passed.")
    coverage.append({
        "check": "Evidence validation (deterministic)",
        "scope": "All deterministic findings' cited queries and frame citations",
        "status": "partial" if val_ok and skipped else ("complete" if val_ok else "failed"),
        "result": f"{vs['passed']}/{vs['total']} findings passed; chain: {vs['chain_message']}; reverified queries: {len(vs['reverified_queries'])}; skipped re-execution: {len(skipped)}{fr_text}",
        "gap": " ".join(gap_parts),
    })
    coverage.append({
        "check": "Second-pass LLM audit (Verifier)",
        "scope": "Not run in deterministic mode",
        "status": "not_run",
        "result": "Deterministic engine only; evidence validator passed",
        "gap": "No second-pass LLM Verifier was run. Use `sharksleuth ask` with a configured provider for adversarial review." if vs["total"] else "",
    })
    case.write_coverage(coverage)
    case.write_findings(findings)
    case.add_artifact_json("ruled_out.json", det.get("ruled_out", []))
    case.update_manifest(status="analyzed", mode="deterministic", last_analysis_at=now_iso(),
                         findings_count=sum(1 for f in findings if f.get("verified")),
                         withheld_count=sum(1 for f in findings if not f.get("verified")))
    return {
        "census": census,
        "findings": findings,
        "coverage": coverage,
        "ruled_out": det.get("ruled_out", []),
        "observations": det.get("observations", {}),
        "validation": val,
    }


def _capture_for_report(case: Case) -> dict[str, Any]:
    meta = dict(case.capture_meta)
    meta.setdefault("format", meta.get("file_type"))
    meta.setdefault("interfaces", meta.get("encapsulation"))
    dec = case.manifest.get("decryption") or {}
    meta["decryption_enabled"] = bool(dec.get("enabled"))
    if dec.get("enabled"):
        meta["decryption_note"] = dec.get("note", "")
    return meta


def _q(s: str) -> str:
    """Quote a command argument for display in both POSIX shells and cmd.exe."""
    return '"' + str(s).replace('"', '\\"') + '"'


def _derive_commands(case: Case, findings: list[dict[str, Any]]) -> list[str]:
    path = str(case.original_capture)
    cmds = [f"wireshark -r {_q(path)}"]
    for f in findings:
        frames = [n for n in f.get("frames", []) if isinstance(n, int) and n > 0][:12]
        if not frames:
            continue
        dfilter = " || ".join(f"frame.number == {n}" for n in frames)
        cmds.append(f"wireshark -r {_q(path)} -Y {_q(dfilter)}   # {f.get('id')}")
        cmds.append(f"tshark -n -r {_q(path)} -Y {_q(dfilter)} -T fields -e frame.number -e frame.time_epoch -e _ws.col.protocol -e _ws.col.info   # {f.get('id')}")
    return cmds


_EVIDENCE_FIELDS = (
    "_ws.expert.message", "tcp.analysis.zero_window", "tcp.analysis.retransmission", "tcp.analysis.fast_retransmission",
    "tcp.analysis.duplicate_ack", "tcp.flags.reset", "dns.qry.name", "dns.flags.rcode", "dns.time",
    "tls.alert_message.desc", "dhcp.option.dhcp", "dhcp.hw.mac_addr", "dhcp.ip.your",
    "dhcp.option.requested_ip_address", "http.request.method", "http.host", "http.response.code", "http.time",
    "arp.src.hw_mac", "arp.src.proto_ipv4", "arp.duplicate-address-frame",
)


def _inline_evidence(case: Case, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach compact, human-readable evidence rows from cited query rows to each finding."""
    queries = {q["id"]: q for q in case.load_queries(include_rows=True)}
    out: list[dict[str, Any]] = []
    for f in findings:
        f2 = dict(f)
        existing = []
        for e in f2.get("evidence") or []:
            s = str(e).strip().replace("Q Q-", "Q-")  # fix historical double-Q typo
            if s and s not in existing:
                existing.append(s)
        rows_by_frame: dict[int, dict[str, Any]] = {}
        for qid in f2.get("query_ids") or []:
            q = queries.get(qid)
            if not q:
                continue
            for r in q.get("rows") or []:
                try:
                    n = int(str(r.get("frame.number", "")).strip())
                except (TypeError, ValueError):
                    continue
                rows_by_frame.setdefault(n, r)
        lines: list[str] = []
        cited_frames = list(f2.get("frames") or [])
        inline_frames = cited_frames[:8]
        for n in inline_frames:
            r = rows_by_frame.get(n)
            if not r:
                continue
            bits = [f"frame {n}"]
            src, dst = r.get("ip.src"), r.get("ip.dst")
            if src or dst:
                sp, dp = r.get("tcp.srcport") or "", r.get("tcp.dstport") or ""
                bits.append(f"{src}{':' + sp if sp else ''} -> {dst}{':' + dp if dp else ''}")
            if r.get("tcp.stream") not in (None, ""):
                bits.append(f"stream {r.get('tcp.stream')}")
            for k in _EVIDENCE_FIELDS:
                v = str(r.get(k, "") or "").strip()
                if not v or v.lower() == "false":
                    continue
                if k == "tls.alert_message.desc":
                    from ..analysis.detectors import TLS_ALERTS
                    v = TLS_ALERTS.get(int(v), v) if v.isdigit() else v
                bits.append(f"{k.split('.')[-1]}={v}")
            line = " | ".join(bits)
            if line not in existing and line not in lines:
                lines.append(line)
        if len(cited_frames) > len(inline_frames):
            lines.append(f"… (+{len(cited_frames) - len(inline_frames)} more cited frame(s); full list in Frames metadata and open-frame commands)")
        # Inline rows first (most useful), then human evidence notes.
        f2["evidence"] = lines + [e for e in existing if e not in lines]
        out.append(f2)
    return out


def assemble_report_data(case: Case, analysis: dict[str, Any], *, question: str | None = None,
                         mode: str = "deterministic", provider: dict[str, Any] | None = None,
                         verifier: dict[str, Any] | None = None, answer: str | None = None,
                         findings: list[dict[str, Any]] | None = None,
                         withheld: list[dict[str, Any]] | None = None,
                         coverage: list[dict[str, Any]] | None = None,
                         ruled_out: list[dict[str, Any]] | None = None,
                         next_steps: list[str] | None = None,
                         limitations: list[str] | None = None) -> dict[str, Any]:
    """Build the report renderer's data dict from an analysis/agent result."""
    all_findings = findings if findings is not None else analysis.get("findings", [])
    verified = sort_findings([f for f in all_findings if f.get("verified")])
    unverified = withheld if withheld is not None else [f for f in all_findings if not f.get("verified")]
    cov = coverage if coverage is not None else analysis.get("coverage", [])
    ro = ruled_out if ruled_out is not None else analysis.get("ruled_out", [])
    lims = list(limitations or [])
    for f in unverified:
        prefix = f"Withheld unverified finding {f['id']} "
        if not any(str(x).startswith(prefix) for x in lims):
            lims.append(f"Withheld unverified finding {f['id']} ({f['title']}): " + "; ".join((f.get("validator") or {}).get("reasons", []) or [f.get("verifier_note", "not verified")])[:300])
    # Include coverage gaps in limitations so they are impossible to miss.
    for c in cov:
        if c.get("status") in {"partial", "failed", "not_run"} and c.get("gap"):
            entry = f"{c.get('check')}: {c.get('gap')}"
            if entry not in lims:
                lims.append(entry)
    ns = list(next_steps or [])
    for f in verified:
        rec = f.get("recommendation")
        if rec and rec not in ns:
            ns.append(rec)
    if not verified:
        ns.append("Review the coverage ledger and limitations; capture additional evidence if the question remains unanswered.")
    ns = list(dict.fromkeys(ns))[:12]
    if answer:
        summary = answer.strip()
    elif verified:
        top = "; ".join(f"{f['title']} ({f['severity']})" for f in verified[:4])
        summary = (f"Deterministic analysis produced {len(verified)} finding(s) with validator-verified citations: {top}. "
                   "Review the cited frames and coverage gaps before acting.")
    else:
        summary = ("No findings passed validation for the deterministic checks. This is not proof that the capture is healthy: "
                   "review the coverage ledger and disclosed gaps (encrypted traffic, sampled rows, missing handshakes) and consider the next steps.")
    verified = _inline_evidence(case, verified)
    if verifier is None:
        verifier = {"status": "not_run", "checked_findings": len(verified),
                    "notes": "Deterministic engine only; evidence validator passed; second-pass LLM Verifier was not run."}
    return {
        "case_id": case.case_id,
        "tool_version": __version__,
        "generated_at": now_iso(),
        "question": question,
        "skill": None,
        "mode": mode,
        "capture": _capture_for_report(case),
        "executive_summary": summary,
        "findings": verified,
        "ruled_out": ro,
        "coverage": cov,
        "queries": case.report_queries(),
        "next_steps": ns,
        "limitations": list(dict.fromkeys(lims))[:25],
        "provider": provider,
        "verifier": verifier,
        "wireshark_commands": _derive_commands(case, verified),
    }


def write_report_files(case: Case, data: dict[str, Any], basename: str = "report") -> dict[str, str]:
    paths = write_reports(data, case.report_dir, basename)
    case.add_artifact_json("report-data.json", data)
    return paths
