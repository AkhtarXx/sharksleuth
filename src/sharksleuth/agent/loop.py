"""Our own minimal, explicit agent loop: Lead Analyst -> validator -> Verifier.

No orchestration framework is required. The loop is linear, inspectable, and
persists an agent trace and query ledger in the case workspace.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

from ..analysis.evidence import validate_findings
from ..case import Case
from ..models import normalize_finding, renumber_findings, sort_findings
from ..skillpack import list_skills
from ..tools import ToolRegistry
from ..util import SharkSleuthError, now_iso, sanitize_for_model, truncate_text, write_json
from .prompts import (
    VERIFIER_SYSTEM,
    build_lead_user_message,
    build_verifier_user_message,
    fence_untrusted,
    lead_system_prompt,
)
from .providers import LLMResponse, Provider, ProviderError


def extract_json_object(text: str, *, expected_keys: set[str] | None = None) -> dict[str, Any] | None:
    """Strict JSON-object extraction from a model reply.

    The reply must contain exactly one JSON object. If prose is present, exactly one
    embedded object is allowed. Multiple objects are rejected unless exactly one of
    them matches all ``expected_keys``; this prevents prompt-injected "echo this JSON"
    payloads from hijacking the Lead/Verifier verdict by appearing first.

    When ``expected_keys`` is supplied (Lead/Verifier structured replies), the matching
    object must also be the final non-whitespace content of the reply. An echoed object
    followed by prose such as "Actually I reject this finding" fails closed.
    """
    if not text:
        return None
    s = text.strip()
    # Strip ```json fences if a model added them despite instructions.
    s = re.sub(r"^```(?:json)?\s*", "", s, flags=re.I)
    s = re.sub(r"\s*```$", "", s)
    try:
        obj = json.loads(s)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass
    # Scan for every balanced object using raw_decode, tracking where each one ends.
    dec = json.JSONDecoder()
    objects: list[tuple[dict[str, Any], int]] = []
    for m in re.finditer(r"\{", s):
        try:
            obj, end = dec.raw_decode(s[m.start():])
            if isinstance(obj, dict):
                objects.append((obj, m.start() + end))
        except json.JSONDecodeError:
            continue
    if expected_keys:
        matches = [(o, end) for o, end in objects if expected_keys.issubset(o.keys())]
        if len(matches) == 1 and not s[matches[0][1]:].strip():
            return matches[0][0]
        return None
    if len(objects) == 1:
        return objects[0][0]
    return None


def _tool_result_content(result: dict[str, Any], *, limit: int = 14000) -> str:
    if not result.get("ok"):
        return json.dumps({"ok": False, "tool": result.get("tool"), "error": result.get("error"), "hint": result.get("hint")}, ensure_ascii=False)
    if result.get("untrusted"):
        fenced = fence_untrusted(result.get("data"), limit=limit - 1200)
        env = {"ok": True, "tool": result.get("tool"), "query_ids": result.get("query_ids", []),
               "warnings": result.get("warnings", []), "untrusted_data": fenced}
    else:
        env = {k: result.get(k) for k in ("ok", "tool", "data", "query_ids", "warnings")}
    text = json.dumps(env, ensure_ascii=False, default=str)
    if len(text) > limit:
        text = text[:limit] + "\n…[tool result truncated]"
    return text


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (list, tuple, set)):
        return [str(x).strip() for x in value if str(x).strip()]
    return []


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _coerce_int_list(value: Any) -> list[int]:
    """Accept a list/tuple/set (or a single int) from untrusted model JSON without iterating ints."""
    if value is None:
        return []
    if isinstance(value, bool):
        return []
    if isinstance(value, (int, float, str)):
        value = [value]
    if not isinstance(value, (list, tuple, set)):
        return []
    out: list[int] = []
    for v in value:
        try:
            n = int(v)
            if n > 0 and n not in out:
                out.append(n)
        except (TypeError, ValueError):
            continue
    return out


_URL_RE = re.compile(r"(?i)\b(?:https?|ftp|file|javascript|data):[^\s<>\]\[()\"']+")
_WWW_RE = re.compile(r"(?i)\bwww\.[^\s<>\]\[()\"']+")
_MD_LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)]*)\)")


def _sanitize_narrative(value: Any, *, max_len: int = 2000) -> str:
    """Neutralize links/control characters in LLM-authored prose before it reaches a report."""
    s = str(value or "")
    s = _MD_LINK_RE.sub(r"\1", s)
    s = _URL_RE.sub("[link removed]", s)
    s = _WWW_RE.sub("[link removed]", s)
    s = "".join(ch for ch in s if ch == "\n" or ch == "\t" or ord(ch) >= 32)
    s = s.strip()
    return s[:max_len] + ("…" if len(s) > max_len else "")


def _sanitize_finding_prose(f: dict[str, Any]) -> dict[str, Any]:
    f = dict(f)
    f["title"] = _sanitize_narrative(f.get("title"), max_len=300)
    f["explanation"] = _sanitize_narrative(f.get("explanation"), max_len=6000)
    f["recommendation"] = _sanitize_narrative(f.get("recommendation"), max_len=1200)
    f["evidence"] = [_sanitize_narrative(e, max_len=1000) for e in (f.get("evidence") or []) if str(e).strip()]
    f["limitations"] = [_sanitize_narrative(x, max_len=1000) for x in (f.get("limitations") or []) if str(x).strip()]
    return f


def _valid_ruled_out(case: Case, ruled_out: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Keep ruled-out items whose citations exist; drop fabricated/uncited claims."""
    queries = {q["id"]: q for q in case.load_queries(include_rows=True)}
    kept: list[dict[str, Any]] = []
    dropped = 0
    for item in ruled_out:
        if not isinstance(item, dict) or not item.get("title"):
            dropped += 1
            continue
        qids = _as_str_list(item.get("query_ids"))
        frames = _coerce_int_list(item.get("frames"))
        ok = True
        if not qids:
            # Ruled-out hypotheses must cite at least one logged query; uncited prose is dropped.
            ok = False
        if ok:
            rows: list[dict[str, Any]] = []
            for qid in qids:
                q = queries.get(qid)
                if not q or q.get("exit_code", 0) != 0:
                    ok = False
                    break
                rows.extend(q.get("rows") or [])
            if ok and frames:
                row_frames = set()
                for r in rows:
                    try:
                        row_frames.add(int(str(r.get("frame.number", "")).strip()))
                    except (TypeError, ValueError):
                        pass
                if any(n not in row_frames for n in frames):
                    ok = False
        if ok:
            kept.append({"title": _sanitize_narrative(item.get("title"), max_len=300),
                         "reason": _sanitize_narrative(item.get("reason") or "", max_len=1500),
                         "frames": frames, "query_ids": qids})
        else:
            dropped += 1
    return kept, dropped


def _run_tool_loop(provider: Provider, *, system: str, user_message: str, registry: ToolRegistry,
                   actor: str, max_steps: int, max_tool_calls: int, trace: list[dict[str, Any]],
                   usage: dict[str, int]) -> dict[str, Any]:
    if int(max_steps) < 1:
        raise SharkSleuthError("max_steps must be >= 1")
    if int(max_tool_calls) < 0:
        raise SharkSleuthError("max_tool_calls must be >= 0")
    messages: list[dict[str, Any]] = [{"role": "user", "content": user_message}]
    tool_calls_used = 0
    last_text = ""
    truncated = False
    step = 0
    tools = registry.specs()
    for step in range(1, max_steps + 1):
        resp: LLMResponse = provider.chat(messages, tools=tools, system=system)
        for k, v in (resp.usage or {}).items():
            if isinstance(v, (int, float)):
                usage[k] = usage.get(k, 0) + int(v)
        if resp.tool_calls:
            calls_payload = [{"id": tc.id, "name": tc.name, "arguments": tc.arguments} for tc in resp.tool_calls]
            messages.append({"role": "assistant", "content": resp.text or "", "tool_calls": calls_payload})
            for tc in resp.tool_calls:
                if tool_calls_used >= max_tool_calls:
                    truncated = True
                    result = {"ok": False, "tool": tc.name, "error": "Tool-call budget exhausted", "hint": "Return your final JSON now using evidence already gathered."}
                else:
                    t0 = time.monotonic()
                    result = registry.call(tc.name, tc.arguments)
                    tool_calls_used += 1
                    trace.append({
                        "actor": actor, "step": step, "tool": tc.name,
                        "arguments": truncate_text(json.dumps(tc.arguments, ensure_ascii=False, default=str), 500),
                        "ok": bool(result.get("ok")), "query_ids": result.get("query_ids", []),
                        "duration_ms": int((time.monotonic() - t0) * 1000),
                        "error": truncate_text(result.get("error") or "", 300) if not result.get("ok") else "",
                    })
                messages.append({"role": "tool", "tool_call_id": tc.id, "name": tc.name, "content": _tool_result_content(result)})
            if truncated:
                break
            continue
        last_text = resp.text or ""
        break
    else:
        truncated = True
    if not last_text.strip():
        # One nudge if the model stopped without content.
        messages.append({"role": "user", "content": "Return ONLY the required JSON object now using the evidence gathered. Do not call more tools."})
        try:
            resp = provider.chat(messages, tools=None, system=system)
            last_text = resp.text or ""
            for k, v in (resp.usage or {}).items():
                if isinstance(v, (int, float)):
                    usage[k] = usage.get(k, 0) + int(v)
        except ProviderError:
            last_text = ""
    return {"text": last_text, "steps": step, "tool_calls": tool_calls_used, "truncated": truncated, "messages": messages}


def _merge_lead_findings(det_findings: list[dict[str, Any]], lead_obj: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    merged: dict[str, dict[str, Any]] = {f["id"]: dict(f) for f in det_findings}
    ruled_out: list[dict[str, Any]] = []
    drop_ids = lead_obj.get("drop_finding_ids") or []
    drop_reasons = lead_obj.get("drop_reasons") or {}
    if isinstance(drop_ids, list):
        for fid in drop_ids:
            if not isinstance(fid, str):
                continue
            if fid in merged:
                if merged[fid].get("_engine_structural"):
                    continue  # structural engine findings cannot be dropped by the model
                old = merged.pop(fid)
                ruled_out.append({
                    "title": old.get("title", fid),
                    "reason": str(drop_reasons.get(fid) if isinstance(drop_reasons, dict) and drop_reasons.get(fid) else "Rejected by Lead Analyst as unsupported by the evidence."),
                    "frames": old.get("frames", []), "query_ids": old.get("query_ids", []),
                })
    raw_findings = lead_obj.get("findings")
    if isinstance(raw_findings, list):
        next_new = 1
        for raw in raw_findings:
            if not isinstance(raw, dict):
                continue
            fid = str(raw.get("id") or "").strip()
            if fid and fid in merged:
                # Structural engine findings (e.g. empty capture / out-of-order timestamps)
                # cannot be rewritten by the model.
                if merged[fid].get("_engine_structural"):
                    continue
                base = dict(merged[fid])
                # Deterministic candidates already carry validator-verified citations. A Lead
                # refinement may rewrite prose/severity/status, but it must not replace the
                # cited frames/streams/query IDs/fields/evidence with unverified citations
                # (real models often cite a broad census query ID for frames it did not return).
                protected = {k: base.get(k) for k in ("frames", "streams", "query_ids", "fields", "evidence")}
                base_lims = list(base.get("limitations") or [])
                base.update(raw)
                for k, v in protected.items():
                    base[k] = v
                lead_lims = raw.get("limitations") if isinstance(raw.get("limitations"), list) else []
                base["limitations"] = list(dict.fromkeys([str(x) for x in base_lims + lead_lims if str(x).strip()]))
                # Preserve the original identity and reset verification for re-validation.
                base["id"] = fid
                base["verified"] = False
                base["validator"] = {}
                base.pop("_engine_structural", None)
                merged[fid] = base
            else:
                # Only existing deterministic IDs may be reused; every new agent finding gets A-xxx.
                if not fid or fid not in merged:
                    while f"A-{next_new:03d}" in merged:
                        next_new += 1
                    fid = f"A-{next_new:03d}"
                    next_new += 1
                raw = dict(raw)
                raw["id"] = fid
                raw["verified"] = False
                raw.pop("_engine_structural", None)
                if str(raw.get("status", "")).lower() == "ruled_out":
                    ruled_out.append({"title": raw.get("title", fid), "reason": raw.get("explanation", ""),
                                      "frames": raw.get("frames", []), "query_ids": raw.get("query_ids", [])})
                    continue
                merged[fid] = normalize_finding(raw)
    raw_ruled = lead_obj.get("ruled_out")
    if isinstance(raw_ruled, list):
        for item in raw_ruled:
            if isinstance(item, dict) and item.get("title"):
                ruled_out.append({"title": str(item.get("title")), "reason": str(item.get("reason") or ""),
                                  "frames": item.get("frames") if isinstance(item.get("frames"), list) else [],
                                  "query_ids": item.get("query_ids") if isinstance(item.get("query_ids"), list) else []})
    return sort_findings(list(merged.values())), ruled_out


def _apply_verifier(findings: list[dict[str, Any]], verifier_obj: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    overall = str(verifier_obj.get("verdict", "unresolved")).lower()
    if overall not in {"passed", "rejected", "unresolved"}:
        overall = "unresolved"
    per = verifier_obj.get("per_finding") if isinstance(verifier_obj.get("per_finding"), list) else []
    verdicts: dict[str, tuple[str, str]] = {}
    for item in per:
        if isinstance(item, dict) and item.get("id"):
            v = str(item.get("verdict", "unresolved")).lower()
            if v not in {"pass", "reject", "unresolved"}:
                v = "unresolved"
            verdicts[str(item["id"])] = (v, _sanitize_narrative(item.get("reason") or "", max_len=800))
    any_reject = any(v[0] == "reject" for v in verdicts.values())
    any_unresolved = any(v[0] == "unresolved" for v in verdicts.values())
    updated: list[dict[str, Any]] = []
    missing_any = False
    for f in findings:
        fid = f["id"]
        if fid in verdicts:
            v, reason = verdicts[fid]
        else:
            v, reason = "unresolved", "Verifier did not explicitly check this finding."
            missing_any = True
        f = dict(f)
        f["verifier_note"] = reason
        if v == "pass" and overall == "passed":
            # Keep deterministic validator's verified flag (must already be true to remain verified).
            pass
        else:
            f["verified"] = False
            if v == "reject" or (overall != "passed" and v == "pass"):
                f["status"] = "unresolved"
                note = reason if v == "reject" else f"Verifier overall verdict was '{overall}', so this finding is withheld."
                f["limitations"] = list(f.get("limitations") or []) + [("Rejected by second-pass LLM Verifier: " if v == "reject" else "Withheld by second-pass LLM Verifier: ") + note]
        updated.append(f)
    # Fail closed: no finding may remain verified unless the overall verdict is 'passed'.
    if overall != "passed":
        for f in updated:
            f["verified"] = False
    if overall == "passed" and (any_reject or any_unresolved or missing_any):
        overall = "rejected" if any_reject else "unresolved"
        for f in updated:
            f["verified"] = False
    if overall == "passed" and any(not f.get("verified") for f in updated):
        overall = "unresolved"
    if any_reject:
        overall = "rejected"
    checked_raw = verifier_obj.get("checked_findings")
    checked = _safe_int(checked_raw, len(verdicts)) if checked_raw is not None else len(verdicts)
    summary = {
        "status": overall,
        "checked_findings": checked,
        "notes": _sanitize_narrative(verifier_obj.get("notes") or "", max_len=1500),
        "per_finding": [{"id": fid, "verdict": v, "reason": r} for fid, (v, r) in verdicts.items()],
    }
    return updated, summary


def run_agent(case: Case, registry: ToolRegistry, question: str, provider: Provider, *,
              verifier_provider: Provider | None = None, max_steps: int = 10, max_tool_calls: int = 20,
              verify: bool = True, reverify_queries: bool = True,
              verifier_max_steps: int = 6, verifier_max_tool_calls: int = 12) -> dict[str, Any]:
    """Run Lead Analyst, deterministic validator, optional second-pass LLM Verifier.

    Returns dict with findings, coverage, ruled_out, answer, verifier, usage, trace.
    """
    det_findings = list(registry.findings or [])
    det_coverage = list(registry.coverage or [])
    det_ruled = list(registry.ruled_out or [])
    overview = registry.call("capture_overview", {}).get("data", {})
    trace: list[dict[str, Any]] = []
    usage: dict[str, int] = {}

    # ---------- Lead Analyst ----------
    system = lead_system_prompt(list_skills(), max_steps=max_steps, max_tool_calls=max_tool_calls)
    user_msg = build_lead_user_message(question, overview)
    lead_run = _run_tool_loop(provider, system=system, user_message=user_msg, registry=registry,
                              actor="lead", max_steps=max_steps, max_tool_calls=max_tool_calls,
                              trace=trace, usage=usage)
    lead_obj = extract_json_object(lead_run["text"], expected_keys={"answer"})
    lead_parse_ok = lead_obj is not None
    if lead_obj is None:
        lead_obj = {"answer": truncate_text(lead_run["text"].strip(), 1200) if lead_run["text"].strip() else
                    "The Lead Analyst did not return a parseable answer; deterministic findings are reported for review.",
                    "findings": [], "ruled_out": [], "next_steps": [], "limitations": ["Lead Analyst final response was not valid JSON."]}
    merged, ruled_out = _merge_lead_findings(det_findings, lead_obj)
    ruled_out = det_ruled + ruled_out
    # Renumber in severity/status order before validation so IDs are stable and
    # severity-ordered for both the Verifier and the report.
    merged = [_sanitize_finding_prose(f) for f in renumber_findings(merged)]

    # ---------- Deterministic evidence validator ----------
    val = validate_findings(case, merged, reverify_queries=reverify_queries)
    findings = val["findings"]
    val_summary = val["summary"]
    fr_info = val_summary.get("frame_recheck")
    fr_text = f"; frame re-check: {fr_info.get('found_frames', 0)}/{fr_info.get('checked_frames', 0)}" if isinstance(fr_info, dict) else ""
    val_ok = bool(val_summary["chain_ok"] and val_summary["passed"] == val_summary["total"])
    val_check = {
        "check": "Evidence validation (deterministic)",
        "scope": "All findings' cited queries and frame citations",
        "status": "complete" if val_ok else "failed",
        "result": f"{val_summary['passed']}/{val_summary['total']} findings passed; chain: {val_summary['chain_message']}; "
                  f"reverified queries: {len(val_summary['reverified_queries'])}{fr_text}",
        "gap": "" if val_ok else "One or more findings failed deterministic validation and are withheld from the verified report.",
    }

    # ---------- second-pass LLM Verifier ----------
    verifier_summary: dict[str, Any] = {"status": "not_run", "checked_findings": 0, "notes": "second-pass LLM Verifier was not run.", "per_finding": []}
    if verify:
        vp = verifier_provider or provider
        v_user = build_verifier_user_message(question, overview, findings, det_coverage)
        try:
            v_run = _run_tool_loop(vp, system=VERIFIER_SYSTEM, user_message=v_user, registry=registry,
                                   actor="verifier", max_steps=verifier_max_steps, max_tool_calls=verifier_max_tool_calls,
                                   trace=trace, usage=usage)
            v_obj = extract_json_object(v_run["text"], expected_keys={"verdict", "per_finding"})
            if v_obj is None:
                # Fail closed: malformed/missing Verifier output withholds every finding.
                findings, verifier_summary = _apply_verifier(findings, {
                    "verdict": "unresolved", "checked_findings": 0,
                    "notes": "Verifier did not return valid JSON; all findings are withheld pending independent review.",
                    "per_finding": [],
                })
            else:
                findings, verifier_summary = _apply_verifier(findings, v_obj)
        except ProviderError as exc:
            verifier_summary = {"status": "unresolved", "checked_findings": 0,
                                "notes": f"Verifier provider error: {exc}", "per_finding": []}
            for f in findings:
                f["verified"] = False
                f["verifier_note"] = "Verifier provider error"
                f["limitations"] = list(f.get("limitations") or []) + ["Withheld: second-pass LLM Verifier provider error."]
    # Withhold unverified findings from the verified findings list; preserve in all_findings for transparency.
    verified_findings = [f for f in findings if f.get("verified")]
    withheld = [f for f in findings if not f.get("verified")]

    coverage = [c for c in det_coverage if c.get("check") not in {"Evidence validation (deterministic)"}
                and not str(c.get("check", "")).startswith("Second-pass LLM audit")]
    coverage.append(val_check)
    coverage.append({
        "check": "Second-pass LLM audit (Verifier)",
        "scope": "All findings that passed deterministic validation" if verify else "Not run",
        "status": "complete" if verify and verifier_summary["status"] == "passed" else ("failed" if verify and verifier_summary["status"] == "rejected" else ("partial" if verify else "not_run")),
        "result": f"status={verifier_summary['status']}; checked={verifier_summary.get('checked_findings', 0)}; {truncate_text(verifier_summary.get('notes', ''), 300)}",
        "gap": "" if verify and verifier_summary["status"] == "passed" else ("second-pass LLM Verifier did not run; report is a validated deterministic/agent preview." if not verify else "Second-pass LLM audit did not pass for every finding; withheld findings are listed in limitations."),
    })
    lead_answer = _sanitize_narrative(lead_obj.get("answer") or "", max_len=2000)
    limitations = [_sanitize_narrative(x, max_len=1000) for x in _as_str_list(lead_obj.get("limitations"))]
    if not lead_parse_ok:
        limitations.append("Lead Analyst final response was not valid JSON; no new agent findings were accepted.")
    if verify and verifier_summary["status"] != "passed":
        limitations.append(f"second-pass LLM Verifier status: {verifier_summary['status']}. {verifier_summary.get('notes', '')}".strip())
        limitations.append("Lead Analyst narrative and next steps were withheld because second-pass LLM audit did not pass.")
    if not verify:
        limitations.append("second-pass LLM Verifier was not run (--no-verify); findings passed deterministic validation only and the Lead narrative is an unverified preview.")
    for f in withheld:
        limitations.append(f"Withheld unverified finding {f['id']} ({f['title']}): " + "; ".join((f.get("validator") or {}).get("reasons", []) or [f.get("verifier_note", "not verified")])[:300])
    # Ruled-out items with fabricated/unknown citations are dropped rather than rendered.
    ruled_out, dropped_ruled = _valid_ruled_out(case, ruled_out)
    if dropped_ruled:
        limitations.append(f"{dropped_ruled} ruled-out item(s) were dropped because their frame/query citations could not be verified.")
    # Gate the Lead's bottom-line prose and next steps on the second-pass LLM Verifier.
    # Even on a pass, links/control characters are neutralized before report rendering.
    if verify and verifier_summary["status"] == "passed":
        answer = lead_answer
        lead_next_steps = [_sanitize_narrative(x, max_len=500) for x in _as_str_list(lead_obj.get("next_steps"))]
    elif verify:
        if verified_findings:
            answer = (f"Second-pass LLM audit did not pass ({verifier_summary['status']}). "
                      f"{len(verified_findings)} finding(s) remain verified after withholding unverified items; "
                      "review the withheld findings and limitations before acting.")
        else:
            answer = (f"Second-pass LLM audit did not pass ({verifier_summary['status']}). "
                      "No findings passed both deterministic validation and second-pass LLM audit; review the limitations and coverage ledger.")
        lead_next_steps = []
    else:
        answer = ("Unverified preview (no second-pass LLM Verifier): " + lead_answer) if lead_answer else ""
        lead_next_steps = [_sanitize_narrative(x, max_len=500) for x in _as_str_list(lead_obj.get("next_steps"))]
    next_steps = list(lead_next_steps)
    for f in verified_findings:
        if f.get("recommendation") and f["recommendation"] not in next_steps:
            next_steps.append(f["recommendation"])
    if verify and verifier_summary["status"] != "passed":
        next_steps = [s for s in next_steps if s in {f.get("recommendation") for f in verified_findings}] + [
            "Review the withheld findings and the second-pass LLM Verifier notes before acting."
        ]
    result = {
        "answer": answer or "Investigation complete; see verified findings, coverage, and limitations.",
        "findings": verified_findings,
        "all_findings": findings,
        "withheld_findings": withheld,
        "ruled_out": ruled_out,
        "coverage": coverage,
        "next_steps": list(dict.fromkeys(next_steps))[:10],
        "limitations": list(dict.fromkeys(limitations))[:15],
        "verifier": verifier_summary,
        "lead_parse_ok": lead_parse_ok,
        "usage": usage,
        "trace": trace,
        "agent_meta": {"lead_steps": lead_run["steps"], "lead_tool_calls": lead_run["tool_calls"],
                       "lead_truncated": lead_run["truncated"], "provider": getattr(provider, "name", "unknown"),
                       "model": getattr(provider, "model", "unknown"), "verified_mode": bool(verify)},
    }
    write_json(case.artifacts_dir / "agent-trace.json", {"generated_at": now_iso(), "question": question,
                                                         "trace": trace, "usage": usage,
                                                         "agent_meta": result["agent_meta"],
                                                         "verifier": verifier_summary})
    return result
