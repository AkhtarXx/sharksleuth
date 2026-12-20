"""Deterministic evidence validator.

This gate runs before any LLM Verifier and before a report may label a finding
"verified". It checks the query-ledger hash chain, query IDs, frame/stream
citations, and (optionally) re-executes cited field queries to compare rows.
"""

from __future__ import annotations

import json
from typing import Any

from ..case import Case
from ..models import normalize_finding
from ..util import sanitize_rows
from ..wireshark import extract_fields, validate_filter


def _frame_set(rows: list[dict[str, Any]]) -> set[int]:
    out: set[int] = set()
    for r in rows:
        try:
            out.add(int(str(r.get("frame.number", "")).strip()))
        except (TypeError, ValueError):
            continue
    return out


def _stream_set(rows: list[dict[str, Any]]) -> set[int]:
    out: set[int] = set()
    for r in rows:
        v = str(r.get("tcp.stream", "")).strip()
        if v == "":
            continue
        try:
            out.add(int(v))
        except ValueError:
            continue
    return out


def _compare_rows(original: list[dict[str, Any]], fresh: list[dict[str, Any]]) -> tuple[bool, str]:
    orig_frames = _frame_set(original)
    fresh_frames = _frame_set(fresh)
    if orig_frames != fresh_frames:
        missing = sorted(orig_frames - fresh_frames)[:5]
        extra = sorted(fresh_frames - orig_frames)[:5]
        return False, f"re-run frame set differs (missing={missing}, extra={extra})"
    # Compare all supplied rows on keys present in both (stable projection).
    for a, b in zip(original, fresh):
        for k in a:
            if k in b and str(a[k]) != str(b[k]):
                return False, f"re-run row value differs for {k} at frame {a.get('frame.number')}"
    return True, "re-run rows match"


def validate_findings(case: Case, findings: list[dict[str, Any]], *, reverify_queries: bool = False,
                      timeout: float = 300) -> dict[str, Any]:
    chain_ok, chain_msg = case.verify_query_chain()
    queries = {q["id"]: q for q in case.load_queries(include_rows=True)}
    updated: list[dict[str, Any]] = []
    reverified: set[str] = set()
    skipped: set[str] = set()
    rerun_cache: dict[str, tuple[bool, str]] = {}
    validator_checks: list[dict[str, Any]] = []

    def rerun(qid: str) -> tuple[bool, str]:
        nonlocal reverified
        if qid in rerun_cache:
            return rerun_cache[qid]
        q = queries.get(qid)
        if not q:
            return False, "query not found"
        meta = q.get("meta") or {}
        dfilter, fields = meta.get("filter"), meta.get("fields")
        if meta.get("non_reverifiable_reason"):
            skipped.add(qid)
            rerun_cache[qid] = (True, f"skipped: {meta['non_reverifiable_reason']}")
            return rerun_cache[qid]
        if not dfilter or not fields:
            skipped.add(qid)
            rerun_cache[qid] = (True, "skipped: no re-run metadata")
            return rerun_cache[qid]
        try:
            validation = validate_filter(case.tools, dfilter, case.working_capture())
            if not validation["valid"]:
                rerun_cache[qid] = (False, f"filter no longer valid: {validation['message'][:200]}")
                return rerun_cache[qid]
            orig_rows = q.get("rows") or []
            # For a truncated original query, compare the stored prefix; for a complete
            # query, read a few extra rows to detect newly appeared matches. Compare all
            # stored rows (up to the combined-row cap), not just the first 20/500.
            limit = len(orig_rows) if q.get("truncated") else max(len(orig_rows) + 5, 20)
            limit = max(1, min(limit, 60000))
            fresh = extract_fields(case.tools, case.working_capture(), dfilter, fields, max_rows=limit, timeout=timeout)
            fresh_safe = sanitize_rows(fresh.rows[:limit])
            ok, msg = _compare_rows(orig_rows[:limit], fresh_safe)
            reverified.add(qid)
            # Audit the validator's own re-execution in the append-only ledger.
            try:
                case.log_query("validator re-run", fresh.argv, exit_code=fresh.result.returncode,
                               duration_ms=fresh.result.duration_ms, stdout="",
                               summary=f"re-run of {qid}: {'match' if ok else 'MISMATCH'}: {msg}",
                               matched=len(orig_rows) if q.get("truncated") else len(fresh.rows),
                               returned=len(fresh.rows), truncated=bool(q.get("truncated")), rows=fresh_safe,
                               actor="validator", meta={**meta, "redact_values": True},
                               error=(fresh.result.stderr[:300] if fresh.result.returncode != 0 else None))
            except Exception:  # noqa: BLE001
                pass
            validator_checks.append({"query_id": qid, "ok": ok, "message": msg})
            rerun_cache[qid] = (ok, msg)
            return rerun_cache[qid]
        except Exception as exc:  # noqa: BLE001
            rerun_cache[qid] = (False, f"re-run failed: {str(exc)[:200]}")
            return rerun_cache[qid]

    # Combined census+evidence queries have no per-class filter metadata to re-run cheaply.
    # For findings that cite only such queries, re-check all cited frames exist in one
    # targeted frame-number query against the working capture (still a fresh TShark pass).
    frame_recheck: dict[str, Any] | None = None
    if reverify_queries:
        check_frames: list[int] = []
        for raw in findings:
            f0 = normalize_finding(raw, index=1)
            q0 = f0["query_ids"]
            if q0 and f0["frames"] and all(q in queries and not (queries[q].get("meta") or {}).get("filter") for q in q0):
                check_frames.extend(f0["frames"])
        check_frames = sorted(set(check_frames))[:200]
        if check_frames:
            dfilter = " || ".join(f"frame.number == {n}" for n in check_frames)
            try:
                fresh = extract_fields(case.tools, case.working_capture(), dfilter, ["frame.number"],
                                       max_rows=len(check_frames) + 5, timeout=timeout)
                found = _frame_set(fresh.rows)
                missing = [n for n in check_frames if n not in found]
                frame_recheck = {"checked_frames": len(check_frames), "found_frames": len(found),
                                 "missing_frames": missing, "ok": not missing,
                                 "query_id": None}
                try:
                    rec = case.log_query("validator frame re-check", fresh.argv, exit_code=fresh.result.returncode,
                                         duration_ms=fresh.result.duration_ms, stdout="",
                                         summary=f"frame existence re-check: {len(found)}/{len(check_frames)} found"
                                                 + (f"; missing={missing[:5]}" if missing else ""),
                                         returned=len(fresh.rows), rows=fresh.rows, actor="validator",
                                         error=(fresh.result.stderr[:300] if fresh.result.returncode != 0 else None))
                    frame_recheck["query_id"] = rec.id
                except Exception:  # noqa: BLE001
                    pass
            except Exception as exc:  # noqa: BLE001
                frame_recheck = {"checked_frames": len(check_frames), "found_frames": 0, "missing_frames": check_frames,
                                 "ok": False, "query_id": None, "error": str(exc)[:200]}

    for raw in findings:
        f = normalize_finding(raw, index=len(updated) + 1)
        f["id"] = raw.get("id") or f["id"]
        reasons: list[str] = []
        checked_frames = 0
        if not chain_ok:
            reasons.append(f"query ledger chain invalid: {chain_msg}")
        if not f["title"] or not f["explanation"]:
            reasons.append("finding is missing a title or explanation")
        qids = f["query_ids"]
        missing_q = [q for q in qids if q not in queries]
        if missing_q:
            reasons.append(f"cited query IDs not found: {missing_q}")
        failed_q = [q for q in qids if q in queries and queries[q].get("exit_code", 0) != 0]
        if failed_q:
            reasons.append(f"cited queries failed: {failed_q}")

        # Only engine-generated structural findings (e.g. empty capture, out-of-order timestamps)
        # may omit frames/queries. Agent-created findings never carry this trusted flag.
        structural_ok = (bool(f.get("_engine_structural")) and f["category"] == "capture"
                         and not f["frames"] and not qids)
        if not structural_ok:
            if not f["frames"]:
                reasons.append("non-capture finding has no cited frame numbers")
            if not qids:
                reasons.append("non-capture finding has no cited query IDs")
            cited_rows: list[dict[str, Any]] = []
            for q in qids:
                if q in queries:
                    cited_rows.extend(queries[q].get("rows") or [])
            row_frames = _frame_set(cited_rows)
            if f["frames"] and row_frames:
                missing_frames = [n for n in f["frames"] if n not in row_frames]
                if missing_frames:
                    reasons.append(f"cited frames not present in cited query rows: {missing_frames[:5]}")
                checked_frames = len(f["frames"]) - len(missing_frames)
            elif f["frames"] and not row_frames:
                reasons.append("cited queries contain no frame rows to support the cited frames")
            if f["streams"]:
                row_streams = _stream_set(cited_rows)
                if not row_streams:
                    reasons.append("finding cites streams but cited query rows contain no tcp.stream values to verify them")
                else:
                    missing_streams = [s for s in f["streams"] if s not in row_streams]
                    if missing_streams:
                        reasons.append(f"cited streams not present in cited query rows: {missing_streams[:5]}")
        frame_recheck_note = ""
        if reverify_queries:
            for q in qids:
                if q in queries:
                    ok, msg = rerun(q)
                    if not ok:
                        reasons.append(f"query {q} re-run failed: {msg}")
            if frame_recheck is not None and qids and f["frames"] and all(
                    q in queries and not (queries[q].get("meta") or {}).get("filter") for q in qids):
                missing = [n for n in f["frames"] if n in set(frame_recheck.get("missing_frames", []))]
                if missing:
                    reasons.append(f"frame existence re-check missing frames: {missing[:5]}")
                    frame_recheck_note = "fail"
                else:
                    frame_recheck_note = "pass"
        passed = not reasons
        f["verified"] = bool(passed)
        f["validator"] = {"result": "pass" if passed else "fail", "reasons": reasons,
                          "checked_frames": checked_frames, "reverified_queries": sorted(reverified & set(qids)),
                          "skipped_queries": sorted(skipped & set(qids)),
                          "frame_recheck": frame_recheck_note or "not_run"}
        updated.append(f)

    passed_n = sum(1 for f in updated if f["verified"])
    summary = {
        "total": len(updated),
        "passed": passed_n,
        "failed": len(updated) - passed_n,
        "reverified_queries": sorted(reverified),
        "skipped_queries": sorted(skipped),
        "chain_ok": chain_ok,
        "chain_message": chain_msg,
        "reverify_queries": bool(reverify_queries),
        "frame_recheck": frame_recheck,
    }
    return {"findings": updated, "summary": summary, "validator_checks": validator_checks}
