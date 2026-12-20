"""SharkSleuth command-line interface."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import __version__
from .agent.loop import run_agent
from .agent.providers import ProviderError, create_provider
from .analysis.pipeline import assemble_report_data, run_analysis, write_report_files
from .capture import build_capture_plan, execute_capture
from .case import Case, SavedCase
from .ci_formats import build_junit, build_sarif
from .config import check_privacy_policy, load_config, resolve_profile, write_example_config
from .doctor import format_doctor, run_doctor
from .filters import build_and_validate_filter
from .mcp_server import serve_stdio
from .skillpack import get_skill, install_skills, list_skills
from .tls_readiness import check_tls_readiness, validate_keylog_file
from .tools import ToolRegistry
from .util import SharkSleuthError, ToolNotFoundError, now_iso, read_json, truncate_text, write_json
from .wireshark import discover_tools, require_tools
from .workflows import compare_cases, format_compare_markdown, run_batch


def _positive_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer") from None
    if n < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return n


def _nonneg_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer") from None
    if n < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return n


def _positive_float(value: str) -> float:
    try:
        n = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number") from None
    if not (n > 0) or n == float("inf"):
        raise argparse.ArgumentTypeError("must be a positive finite number")
    return n


def _bounded_int(lo: int, hi: int):
    def parse(value: str) -> int:
        try:
            n = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError("must be an integer") from None
        if not (lo <= n <= hi):
            raise argparse.ArgumentTypeError(f"must be between {lo} and {hi}")
        return n
    return parse


class _ArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises our error type so --json can return a JSON error envelope."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise SharkSleuthError(message)


_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _apply_engagement(data: dict[str, Any], args: argparse.Namespace) -> None:
    eng = {k: getattr(args, k, None) for k in ("client", "engagement", "analyst", "scope") if getattr(args, k, None)}
    if eng:
        data["engagement"] = eng


def _findings_gate(data: dict[str, Any], fail_on: str | None) -> dict[str, Any] | None:
    """Return a gate summary when a verified finding meets/exceeds the requested severity."""
    if not fail_on or fail_on == "none":
        return None
    threshold = _SEVERITY_RANK.get(fail_on, 99)
    hits = [f for f in (data.get("findings") or [])
            if _SEVERITY_RANK.get(str(f.get("severity", "info")).lower(), 0) >= threshold]
    if not hits:
        return None
    return {"fail_on": fail_on, "triggered": True, "exit_code": 3,
            "matching_findings": [str(f.get("id")) for f in hits],
            "highest_severity": max((str(f.get("severity", "info")).lower() for f in hits),
                                    key=lambda s: _SEVERITY_RANK.get(s, 0))}


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))


def _human_int(n: Any) -> str:
    try:
        return f"{int(n):,}"
    except (TypeError, ValueError):
        return str(n)


def _print_case_summary(case: Case, data: dict[str, Any], paths: dict[str, str], *, result: dict[str, Any] | None = None) -> None:
    cap = data.get("capture") or {}
    print("")
    print("SharkSleuth — " + ("Agentic investigation" if data.get("mode") == "agent" else "Deterministic analysis"))
    print("=" * 64)
    print(f"Case:     {data.get('case_id')}")
    print(f"Capture:  {cap.get('name')} | {_human_int(cap.get('packets'))} frames | {cap.get('duration_s')} s | sha256 {str(cap.get('sha256', ''))[:12]}…")
    if data.get("question"):
        print(f"Question: {data.get('question')}")
    if data.get("provider"):
        p = data["provider"]
        print(f"Provider: {p.get('name')} / {p.get('model')} ({p.get('mode', 'api_key')})")
    print(f"Verifier: {(data.get('verifier') or {}).get('status', 'not_run')}")
    print("-" * 64)
    print("BOTTOM LINE")
    print(truncate_text(str(data.get("executive_summary") or ""), 1400))
    findings = data.get("findings") or []
    print("")
    print(f"VERIFIED FINDINGS ({len(findings)})")
    if not findings:
        print("  None passed validation. This is not proof of health — see coverage gaps below.")
    for f in findings[:8]:
        all_frames = f.get("frames", [])
        shown_frames = all_frames[:12]
        frames = ", ".join(str(n) for n in shown_frames) or "—"
        if len(all_frames) > len(shown_frames):
            frames += f" (+{len(all_frames) - len(shown_frames)} more; full list in report)"
        all_qids = f.get("query_ids", [])
        qids = ", ".join(all_qids[:6]) or "—"
        if len(all_qids) > 6:
            qids += f" (+{len(all_qids) - 6} more)"
        print(f"  [{str(f.get('severity', 'info')).upper()}] {f.get('id')} {f.get('title')}")
        print(f"       frames: {frames} | streams: {f.get('streams') or '—'} | queries: {qids}")
        if f.get("recommendation"):
            print(f"       next: {truncate_text(f['recommendation'], 180)}")
    if len(findings) > 8:
        print(f"  … and {len(findings) - 8} more in the report")
    ro = data.get("ruled_out") or []
    if ro:
        print(f"\nRULED OUT / REJECTED ({len(ro)})")
        for item in ro[:4]:
            print(f"  - {item.get('title')}: {truncate_text(item.get('reason', ''), 160)}")
    cov = data.get("coverage") or []
    counts = {k: sum(1 for c in cov if c.get("status") == k) for k in ("complete", "partial", "not_applicable", "not_run", "failed")}
    gaps = [c for c in cov if c.get("status") in {"partial", "failed", "not_run"} and c.get("gap")]
    print("")
    print(f"COVERAGE: {counts['complete']} complete, {counts['partial']} partial, {counts['not_applicable']} n/a, {counts['not_run']} not run, {counts['failed']} failed")
    for c in gaps[:5]:
        print(f"  GAP — {c.get('check')}: {truncate_text(c.get('gap', ''), 200)}")
    lims = data.get("limitations") or []
    if lims:
        print("LIMITATIONS")
        for l in lims[:5]:
            print(f"  - {truncate_text(l, 200)}")
    print("")
    print("REPORTS")
    print(f"  Markdown: {paths.get('markdown')}")
    print(f"  HTML:     {paths.get('html')}")
    print(f"  JSON:     {paths.get('json')}")
    cmds = data.get("wireshark_commands") or []
    if cmds:
        print("OPEN IN WIRESHARK")
        print(f"  {cmds[0]}")
        if len(cmds) > 1:
            print(f"  {cmds[1]}")
    print("")


def _opt_tshark(args: argparse.Namespace) -> str | None:
    return getattr(args, "tshark", None) or getattr(args, "global_tshark", None)


def _opt_config(args: argparse.Namespace) -> str | None:
    return getattr(args, "config", None) or getattr(args, "global_config", None)


def _load_ctx(args: argparse.Namespace) -> tuple[dict[str, Any], Any]:
    config = load_config(_opt_config(args))
    tshark = _opt_tshark(args) or (config.get("tools") or {}).get("tshark_path")
    tools = discover_tools(tshark)
    return config, tools


def _open_existing_case(args: argparse.Namespace, tools: Any, *, allow_broken_ledger: bool = False) -> Case:
    cdir = Path(args.case_dir).expanduser().resolve()
    manifest = read_json(cdir / "manifest.json", None)
    if not manifest:
        raise SharkSleuthError(f"No case manifest found in {cdir}")
    cap = (manifest.get("capture") or {}).get("path")
    if not cap or not Path(cap).exists():
        raise SharkSleuthError(f"Original capture recorded in the manifest is missing: {cap}")
    # `verify` opens even a tampered-ledger case so it can report the integrity failure
    # and write failed coverage; all other resume paths remain fail-closed.
    return Case.create(cap, case_dir=cdir, tools=tools, resume=True, allow_broken_ledger=allow_broken_ledger)


def _profile_from_args(args: argparse.Namespace, config: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
    pname, prof = resolve_profile(config, getattr(args, "profile", None))
    if prof is None:
        if (getattr(args, "provider", None) or getattr(args, "model", None) or getattr(args, "base_url", None)
                or getattr(args, "script_file", None)):
            prof = {"name": "cli", "provider": getattr(args, "provider", None) or "openai_compatible", "mode": "api_key",
                    "protocol": getattr(args, "protocol", None) or "chat_completions", "model": getattr(args, "model", None) or "",
                    "base_url": getattr(args, "base_url", None) or "", "api_key_env": "OPENAI_API_KEY", "privacy": "internal"}
            pname = "cli"
        else:
            return None, None
    if getattr(args, "provider", None):
        prof["provider"] = args.provider
    if getattr(args, "model", None):
        prof["model"] = args.model
    if getattr(args, "base_url", None):
        prof["base_url"] = args.base_url
    if getattr(args, "protocol", None):
        prof["protocol"] = args.protocol
    if getattr(args, "script_file", None):
        sp = Path(args.script_file).expanduser()
        if not sp.exists() or not sp.is_file():
            raise SharkSleuthError(f"Script file not found: {sp}")
        try:
            script = json.loads(sp.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SharkSleuthError(f"Invalid mock script JSON in {sp}: {exc}") from exc
        if not isinstance(script, list):
            raise SharkSleuthError("Mock script file must contain a JSON list of scripted responses")
        prof["name"] = "mock"
        prof["provider"] = "mock"
        prof["mode"] = "local"
        prof["model"] = prof.get("model") or "scripted-mock"
        prof["privacy"] = "local_only"
        prof["script"] = script
    return pname, prof


def _saved_report_data(case: Any, *, prev: dict[str, Any] | None = None,
                       findings: list[dict[str, Any]] | None = None,
                       coverage: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Rebuild report data from saved findings/coverage while preserving narrative context."""
    prev = prev if isinstance(prev, dict) else {}
    all_findings = findings if findings is not None else case.load_findings()
    cov = coverage if coverage is not None else case.load_coverage()
    ruled = read_json(case.artifacts_dir / "ruled_out.json", None)
    if ruled is None:
        ruled = prev.get("ruled_out") if isinstance(prev.get("ruled_out"), list) else []
    current_verified = sorted(str(f.get("id")) for f in all_findings if f.get("verified"))
    prev_verified = sorted(str(f.get("id")) for f in (prev.get("findings") or []) if isinstance(f, dict))
    context_ok = bool(prev) and current_verified == prev_verified
    mode = case.manifest.get("mode") or prev.get("mode") or "deterministic"
    verifier = prev.get("verifier") if isinstance(prev.get("verifier"), dict) else None
    if verifier and verifier.get("status") == "passed" and not context_ok:
        verifier = dict(verifier)
        verifier["status"] = "unresolved"
        verifier["notes"] = (str(verifier.get("notes") or "") + " Saved verified findings changed after verification; re-run `sharksleuth verify` or `ask`.").strip()
    answer = None
    if context_ok and isinstance(prev.get("executive_summary"), str):
        if mode == "agent" or (verifier or {}).get("status") == "passed":
            answer = prev["executive_summary"]
    ledger_ok, ledger_msg = case.verify_query_chain() if hasattr(case, "verify_query_chain") else (True, "")
    extra_lim: list[str] = []
    if not ledger_ok:
        extra_lim.append(f"Query ledger integrity check failed for this saved case: {ledger_msg}")
    base_lims = list(prev.get("limitations") or []) if context_ok and isinstance(prev.get("limitations"), list) else []
    data = assemble_report_data(
        case,
        {"findings": all_findings, "coverage": cov, "ruled_out": ruled},
        question=prev.get("question") if isinstance(prev.get("question"), str) else None,
        mode=mode,
        provider=prev.get("provider") if isinstance(prev.get("provider"), dict) else None,
        verifier=verifier,
        answer=answer,
        findings=all_findings,
        coverage=cov,
        ruled_out=ruled,
        next_steps=prev.get("next_steps") if context_ok and isinstance(prev.get("next_steps"), list) else None,
        limitations=base_lims + extra_lim,
    )
    if isinstance(prev.get("engagement"), dict):
        data["engagement"] = prev["engagement"]
    return data


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


def cmd_doctor(args: argparse.Namespace) -> int:
    report = run_doctor(tshark_path=_opt_tshark(args), config_path=_opt_config(args), check_interfaces=not args.no_interfaces)
    if args.json:
        _print_json(report)
    else:
        print(format_doctor(report))
    return 0 if report.get("ok") else 1


def cmd_init(args: argparse.Namespace) -> int:
    p = write_example_config(_opt_config(args), force=args.force)
    print(f"Wrote example config: {p}")
    print("Next: install Wireshark, run `sharksleuth doctor`, then `sharksleuth analyze <capture>`.")
    print("To use an LLM, edit a profile (e.g. openai or ollama_local) and pass `--profile <name>` to `sharksleuth ask`.")
    return 0


def cmd_skills(args: argparse.Namespace) -> int:
    if args.skills_cmd == "list":
        skills = list_skills()
        if getattr(args, "json", False):
            _print_json(skills)
            return 0
        width = max((len(s["name"]) for s in skills), default=10)
        print(f"Bundled skills ({len(skills)}; * = core workflow):")
        for s in skills:
            marker = "*" if s.get("mvp") else " "
            print(f"  {marker} {s['name']:<{width}}  {s.get('description', '')}")
        return 0
    if args.skills_cmd == "show":
        s = get_skill(args.name)
        if getattr(args, "json", False):
            _print_json(s)
            return 0
        print(f"# {s['name']}\n\n{s['description']}\n\n{s['body']}")
        return 0
    if args.skills_cmd == "install":
        paths = install_skills(args.dest)
        if getattr(args, "json", False):
            _print_json({"installed": [str(p) for p in paths], "dest": str(Path(args.dest).resolve())})
            return 0
        print(f"Installed {len(paths)} skill(s) into {Path(args.dest).resolve()}")
        return 0
    return 2


def cmd_analyze(args: argparse.Namespace) -> int:
    captures = list(args.capture) if isinstance(args.capture, list) else [args.capture]
    if len(captures) > 1:
        raise SharkSleuthError(
            "SharkSleuth analyzes one capture per case. Run `analyze` separately for each file, "
            "or merge them first with: mergecap -w merged.pcapng file1.pcapng file2.pcapng"
        )
    capture = captures[0]
    if args.keylog:
        validate_keylog_file(args.keylog)
    config, tools = _load_ctx(args)
    require_tools(tools)
    if not args.json:
        print(f"Analyzing {Path(capture).name} …", file=sys.stderr, flush=True)
    case = Case.create(capture, case_dir=args.case_dir, tools=tools, config=config, resume=args.resume)
    packets = (case.manifest.get("capture") or {}).get("packets")
    try:
        packets = int(packets)
    except (TypeError, ValueError):
        packets = 0
    if (not args.no_parallel and packets and packets < 300000
            and (args.chunk_size != 100000 or args.workers != 8)):
        print(f"Warning: capture has {packets:,} packets; parallel chunking starts at 300,000, "
              "so --chunk-size/--workers were not used (single-pass mode).", file=sys.stderr)
    progress = None if args.json else (lambda msg: print(f"[sharksleuth] {msg}", file=sys.stderr, flush=True))
    analysis = run_analysis(case, keylog=args.keylog, max_rows=args.max_rows, timeout=args.timeout, reverify_queries=args.reverify,
                            parallel=("off" if args.no_parallel else "auto"), chunk_packets=args.chunk_size,
                            workers=args.workers, keep_chunks=args.keep_chunks, progress=progress)
    mode = "deterministic_large" if analysis.get("large_capture") else "deterministic"
    data = assemble_report_data(case, analysis, question=args.question, mode=mode)
    _apply_engagement(data, args)
    paths = write_report_files(case, data)
    gate = _findings_gate(data, getattr(args, "fail_on", None))
    ci_paths: dict[str, str] = {}
    if getattr(args, "sarif", None):
        sp = Path(args.sarif).expanduser().resolve()
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(json.dumps(build_sarif(data, capture), ensure_ascii=False, indent=2), encoding="utf-8")
        ci_paths["sarif"] = str(sp)
    if getattr(args, "junit", None):
        jp = Path(args.junit).expanduser().resolve()
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(build_junit(data, fail_on=getattr(args, "fail_on", "none")), encoding="utf-8")
        ci_paths["junit"] = str(jp)
    if args.json:
        payload: dict[str, Any] = {"case_id": case.case_id, "reports": paths, "report": data}
        if ci_paths:
            payload["ci"] = ci_paths
        if gate:
            payload["gate"] = gate
        _print_json(payload)
    else:
        _print_case_summary(case, data, paths)
        for kind, p in ci_paths.items():
            print(f"{kind.upper()}: {p}")
    if gate:
        print(f"Findings gate triggered: {len(gate['matching_findings'])} finding(s) at or above '{gate['fail_on']}' "
              f"({', '.join(gate['matching_findings'])}).", file=sys.stderr)
        return 3
    return 0


def cmd_ask(args: argparse.Namespace) -> int:
    if args.keylog:
        validate_keylog_file(args.keylog)
    config, tools = _load_ctx(args)
    require_tools(tools)
    question = " ".join(args.question).strip()
    # Resolve the profile BEFORE creating a case directory so a bad profile leaves no orphan case.
    if args.offline:
        if getattr(args, "require_llm", False):
            raise SharkSleuthError("--require-llm cannot be combined with --offline")
        pname, prof = None, None
    else:
        pname, prof = _profile_from_args(args, config)
        if prof is None and getattr(args, "require_llm", False):
            raise SharkSleuthError(
                "No LLM profile selected and --require-llm was given. Pass --profile <name> (or set SHARKSLEUTH_PROFILE), "
                "or run `sharksleuth init` and edit a profile. For subscription logins use the MCP server inside your AI client."
            )
    if not args.json:
        print(f"Analyzing {Path(args.capture).name} …", file=sys.stderr, flush=True)
    case = Case.create(args.capture, case_dir=args.case_dir, tools=tools, config=config, resume=args.resume)
    analysis = run_analysis(case, keylog=args.keylog, max_rows=args.max_rows, timeout=args.timeout, reverify_queries=False)
    offline_answer = (
        "Offline deterministic mode: no LLM was called. "
        + (f"Deterministic checks produced {len([f for f in analysis['findings'] if f.get('verified')])} verified finding(s) relevant to this capture. "
           if analysis["findings"] else "Deterministic checks produced no confirmed findings. ")
        + "Review the cited frames and coverage gaps; configure a provider profile for interactive investigation."
    )
    if args.offline or prof is None:
        data = assemble_report_data(case, analysis, question=question, mode="deterministic", answer=offline_answer,
                                    verifier={"status": "not_run", "checked_findings": len(analysis["findings"]),
                                              "notes": "Offline deterministic mode; no LLM Verifier was run."})
        _apply_engagement(data, args)
        paths = write_report_files(case, data)
        if not args.offline:
            print("No provider profile configured (or no profile selected). Running deterministic offline mode.\n"
                  "To use an LLM: `sharksleuth init`, edit a profile, then `sharksleuth ask ... --profile ollama_local`.\n"
                  "Using ChatGPT Plus / Claude Pro? Use the MCP server inside Claude Code / Codex CLI instead of an API key.", file=sys.stderr)
        gate = _findings_gate(data, getattr(args, "fail_on", None))
        if args.json:
            payload: dict[str, Any] = {"case_id": case.case_id, "reports": paths, "report": data}
            if gate:
                payload["gate"] = gate
            _print_json(payload)
        else:
            _print_case_summary(case, data, paths)
        if gate:
            print(f"Findings gate triggered: {len(gate['matching_findings'])} finding(s) at or above '{gate['fail_on']}'.",
                  file=sys.stderr)
            return 3
        return 0
    try:
        check_privacy_policy(config, prof)
        provider = create_provider(prof, timeout_s=120.0)
    except (ProviderError, SharkSleuthError, TypeError, ValueError) as exc:
        print(f"Provider configuration error: {exc}", file=sys.stderr)
        data = assemble_report_data(case, analysis, question=question, mode="deterministic",
                                    answer="Provider unavailable; showing deterministic analysis only. " + str(exc)[:300])
        paths = write_report_files(case, data)
        if args.json:
            _print_json({"case_id": case.case_id, "reports": paths, "report": data,
                         "error": f"Provider configuration error: {exc}"})
        else:
            _print_case_summary(case, data, paths)
        return 1
    registry = ToolRegistry(case, census=analysis["census"], findings=analysis["findings"], coverage=analysis["coverage"],
                            ruled_out=analysis["ruled_out"], observations=analysis["observations"],
                            max_rows=args.max_rows, timeout=args.timeout)
    try:
        result = run_agent(case, registry, question, provider, max_steps=args.max_steps, max_tool_calls=args.max_tool_calls,
                           verify=not args.no_verify, reverify_queries=not args.no_reverify)
    except Exception as exc:  # noqa: BLE001 - provider/model failures must fall back cleanly
        kind = "Provider error during investigation" if isinstance(exc, ProviderError) else "Investigation error"
        print(f"{kind}: {exc}", file=sys.stderr)
        data = assemble_report_data(case, analysis, question=question, mode="deterministic",
                                    answer=f"The LLM investigation failed ({kind}); deterministic analysis is shown instead. " + str(exc)[:300])
        paths = write_report_files(case, data)
        if args.json:
            _print_json({"case_id": case.case_id, "reports": paths, "report": data,
                         "error": f"{kind}: {exc}"})
        else:
            _print_case_summary(case, data, paths)
        return 1
    # Persist all findings (verified + withheld) and updated coverage.
    case.write_findings(result["all_findings"])
    case.write_coverage(result["coverage"])
    case.add_artifact_json("ruled_out.json", result["ruled_out"])
    case.add_artifact_json("agent-result.json", {k: v for k, v in result.items() if k not in {"all_findings", "trace"}})
    provider_info = {"name": prof.get("name", pname or prof.get("provider")), "provider": prof.get("provider"),
                     "model": prof.get("model"), "mode": prof.get("mode", "api_key"), "protocol": prof.get("protocol")}
    case.update_manifest(status="investigated", mode="agent", provider=provider_info, last_analysis_at=now_iso(),
                         findings_count=len(result["findings"]), withheld_count=len(result["withheld_findings"]),
                         verifier=result["verifier"].get("status"))
    data = assemble_report_data(case, analysis, question=question, mode="agent", provider=provider_info,
                                verifier=result["verifier"], answer=result["answer"], findings=result["all_findings"],
                                withheld=result["withheld_findings"], coverage=result["coverage"], ruled_out=result["ruled_out"],
                                next_steps=result["next_steps"], limitations=result["limitations"])
    _apply_engagement(data, args)
    paths = write_report_files(case, data)
    gate = _findings_gate(data, getattr(args, "fail_on", None))
    if args.json:
        payload = {"case_id": case.case_id, "reports": paths, "report": data, "agent_meta": result.get("agent_meta")}
        if gate:
            payload["gate"] = gate
        _print_json(payload)
    else:
        _print_case_summary(case, data, paths, result=result)
        if not result.get("lead_parse_ok"):
            print("Warning: the Lead Analyst did not return valid JSON; no new agent findings were accepted.\n", file=sys.stderr)
    if gate:
        print(f"Findings gate triggered: {len(gate['matching_findings'])} finding(s) at or above '{gate['fail_on']}'.",
              file=sys.stderr)
        return 3
    return 0


def cmd_batch(args: argparse.Namespace) -> int:
    config, tools = _load_ctx(args)
    require_tools(tools)
    out = args.out or str(Path.cwd() / "sharksleuth-batch")
    progress = None if args.json else (lambda msg: print(f"[sharksleuth] {msg}", file=sys.stderr, flush=True))
    summary = run_batch(args.paths, out, tools=tools, config=config, pattern=args.pattern, recursive=args.recursive,
                        fail_on=args.fail_on, max_rows=args.max_rows, timeout=args.timeout,
                        chunk_size=args.chunk_size, workers=args.workers, keep_chunks=args.keep_chunks, progress=progress)
    if args.json:
        _print_json(summary)
    else:
        print(f"Batch: {summary['ok']}/{summary['total']} analyzed, {summary['failed']} failed, {summary['gate_triggered']} gate-triggered")
        print(f"Output: {summary['out_dir']}")
        for r in summary["results"]:
            status = "OK" if r["ok"] else "FAIL"
            print(f"  [{status}] {r['name']}: {r['findings']} finding(s), highest={r['highest_severity']}, gaps={r['coverage_gaps']}"
                  + (f" — {r['error']}" if r.get("error") else ""))
        print(f"Summary: {Path(summary['out_dir']) / 'batch-summary.csv'}")
    if summary["gate_triggered"]:
        return 3
    return 1 if summary["failed"] else 0


def cmd_compare(args: argparse.Namespace) -> int:
    config, tools = _load_ctx(args)
    require_tools(tools)
    res = compare_cases(args.left, args.right, tools=tools, config=config, timeout=args.timeout)
    if args.json:
        _print_json(res)
    else:
        print(format_compare_markdown(res), end="")
    if args.fail_on_regression and res["regressions"]:
        return 3
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    # Offline report rendering: needs only the saved case artifacts, not the capture or TShark.
    case = SavedCase(args.case_dir)
    anchors_ok, anchors_msg = case.check_artifact_anchors()
    if not anchors_ok and not getattr(args, "allow_modified", False):
        raise SharkSleuthError(
            f"Case artifact integrity check failed: {anchors_msg}. "
            "Re-run `sharksleuth verify` or pass --allow-modified to render anyway (the report will disclose this)."
        )
    prev = read_json(case.artifacts_dir / "report-data.json", None)
    data = _saved_report_data(case, prev=prev)
    if not anchors_ok:
        data.setdefault("limitations", []).append(f"Artifact integrity check failed for this saved case: {anchors_msg}")
    paths = write_report_files(case, data)
    if args.json:
        _print_json({"case_id": case.case_id, "reports": paths, "artifact_anchors_ok": anchors_ok})
    else:
        print(f"Case {case.case_id}: reports regenerated\n  Markdown: {paths['markdown']}\n  HTML:     {paths['html']}\n  JSON:     {paths['json']}")
        if not anchors_ok:
            print(f"WARNING: {anchors_msg}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    config, tools = _load_ctx(args)
    case = _open_existing_case(args, tools, allow_broken_ledger=True)
    anchors_ok, anchors_msg = case.check_artifact_anchors()
    if not anchors_ok:
        summary = {"chain_ok": False, "artifact_anchors_ok": False, "passed": 0, "failed": 0,
                   "total": 0, "message": anchors_msg}
        if args.json:
            _print_json({"case_id": case.case_id, "summary": summary, "error": f"Case artifact integrity check failed: {anchors_msg}"})
        else:
            print(f"Case artifact integrity check failed: {anchors_msg}", file=sys.stderr)
        return 1
    findings = case.load_findings()
    coverage = case.load_coverage()
    previous = {str(f.get("id")): f for f in findings if isinstance(f, dict)}
    from .analysis.evidence import validate_findings
    val = validate_findings(case, findings, reverify_queries=True, timeout=args.timeout)
    new_findings: list[dict[str, Any]] = []
    blocked_promotions = 0
    for f in val["findings"]:
        f = dict(f)
        prev_f = previous.get(str(f.get("id")), {})
        was_verified = bool(prev_f.get("verified"))
        if f.get("verified") and not was_verified:
            # verify is a monotonic integrity gate: it may withhold, never promote.
            f["verified"] = False
            blocked_promotions += 1
            if str(prev_f.get("status", "")).lower() == "unresolved":
                f["status"] = "unresolved"
            validator = dict(f.get("validator") or {})
            reasons = list(validator.get("reasons") or [])
            reasons.append("Previously withheld finding was not promoted by verify; re-run `ask` for second-pass LLM audit.")
            validator["result"] = "withheld"
            validator["reasons"] = reasons
            validator["promotion_blocked"] = True
            f["validator"] = validator
            f["limitations"] = list(f.get("limitations") or []) + [
                "Re-validation passed citation checks, but this finding was previously withheld and is not re-promoted by `verify`."
            ]
        new_findings.append(f)
    case.write_findings(new_findings)
    vs = val["summary"]
    vs["promotion_blocked"] = blocked_promotions
    skipped = vs.get("skipped_queries") or []
    val_ok = bool(vs["chain_ok"] and vs["passed"] == vs["total"])
    cov = [c for c in coverage if c.get("check") != "Evidence validation (re-run)"]
    gap_parts: list[str] = []
    if not val_ok:
        gap_parts.append("One or more findings failed re-validation and are withheld.")
    if blocked_promotions:
        gap_parts.append(f"{blocked_promotions} previously withheld finding(s) passed citation checks but were not promoted; re-run `ask` for second-pass LLM audit.")
    if skipped:
        gap_parts.append(f"{len(skipped)} cited query(ies) could not be re-executed (combined census or chunk-local stream query; not re-runnable as a field query); their citation checks still passed.")
    cov.append({"check": "Evidence validation (re-run)", "scope": "All saved findings' cited queries and frames",
                "status": "failed" if not val_ok else ("partial" if (skipped or blocked_promotions) else "complete"),
                "result": f"{vs['passed']}/{vs['total']} findings passed citation checks; chain: {vs['chain_message']}; "
                          f"reverified queries: {len(vs['reverified_queries'])}; skipped: {len(skipped)}; non-promoted: {blocked_promotions}",
                "gap": " ".join(gap_parts)})
    case.write_coverage(cov)
    prev = read_json(case.artifacts_dir / "report-data.json", None)
    data = _saved_report_data(case, prev=prev if isinstance(prev, dict) else None,
                              findings=new_findings, coverage=cov)
    paths = write_report_files(case, data)
    if args.json:
        _print_json({"case_id": case.case_id, "summary": vs, "reports": paths,
                     "promotion_blocked": blocked_promotions})
    else:
        print(f"Re-validated {vs['total']} finding(s): {vs['passed']} passed citation checks, {vs['failed']} failed, "
              f"{blocked_promotions} previously withheld not promoted; {vs['chain_message']}")
        print(f"Report: {paths['html']}")
    return 0 if val_ok else 1


def cmd_filter(args: argparse.Namespace) -> int:
    desc = " ".join(args.description).strip()
    if getattr(args, "examples", False):
        from .filters import _EXAMPLES
        if args.json:
            _print_json({"examples": [{"request": r, "note": n} for r, n in _EXAMPLES]})
        else:
            print("Example filter requests (offline rule set):")
            for r, n in _EXAMPLES:
                print(f'  "{r}"  — {n}')
        return 0
    if not desc:
        raise SharkSleuthError("Provide a filter request, or use `sharksleuth filter --examples`.")
    config, tools = _load_ctx(args)
    require_tools(tools)
    provider = None
    if args.profile:
        _, prof = resolve_profile(config, args.profile)
        if prof:
            check_privacy_policy(config, prof)
            provider = create_provider(prof, timeout_s=120.0)
    capture = str(Path(args.capture).expanduser().resolve()) if args.capture else None
    if capture and not Path(capture).exists():
        raise SharkSleuthError(f"Capture not found: {capture}")
    res = build_and_validate_filter(desc, tools=tools, capture=capture, provider=provider)
    if args.json:
        _print_json(res)
    else:
        print(f"Request:   {desc}")
        print(f"Source:    {res['source']}")
        print(f"Filter:    {res['filter']}")
        print(f"Valid:     {res['valid']} ({res['validation'].get('message', '')[:160]})")
        if res.get("explanation"):
            print(f"Explain:   {res['explanation']}")
        if "matched" in res:
            print(f"Matched:   {res['matched']} frame(s) in this capture" + (" — no matches; not proof of absence." if res["matched"] == 0 else ""))
        for w in res.get("warnings", []):
            print(f"Warning:   {w}")
        print(f"TShark:    {res.get('tshark_command', 'n/a')}")
        print(f"Wireshark: {res.get('wireshark_command', 'n/a')}")
    return 0 if res.get("valid") else 1


def _tls_next_steps(res: dict[str, Any], capture: str) -> list[str]:
    status = str(res.get("status") or "")
    cmd = f'sharksleuth tls check "{capture}" --keylog <keys.log>'
    if status == "keylog_required":
        steps = [
            "A TLS keylog (NSS key log) is needed to decrypt; the handshake is present in this capture.",
            "Get a keylog from the client: start the client with the SSLKEYLOGFILE environment variable pointing to a local file "
            "(supported by curl/OpenSSL-based apps and many browsers; set it before launching the client, reproduce the traffic, then stop the client).",
            f"Re-run: {cmd}",
            "The capture must include the ClientHello from the same session as the keylog (decrypt the whole connection, not a mid-stream slice).",
        ]
    elif status == "not_decryptable":
        steps = [
            "The keylog did not match any Client Random in this capture (0 matches), or the handshake is missing/partial.",
            "Make sure the keylog was written by the same client session that produced the capture, and capture from before the TCP/TLS handshake.",
            f"Retry with a fresh keylog: {cmd}",
        ]
    elif status == "handshake_missing":
        steps = [
            "The capture does not contain the TLS ClientHello (capture started mid-connection or after handshake).",
            "Start the capture before the client connects, then reproduce the failure and retry with a keylog.",
        ]
    elif status == "quic_only":
        steps = [
            "QUIC/HTTP3 traffic is present and no TLS-over-TCP handshake was found; SharkSleuth does not decrypt QUIC.",
            "Capture at an endpoint/proxy that terminates QUIC, or disable QUIC in the client to test over TLS/TCP.",
        ]
    elif status == "keys_match_but_no_http":
        steps = [
            "Keys matched but no HTTP/2 or HTTP/3 plaintext was decoded; the TLS may carry HTTP/1.1 or a non-HTTP protocol.",
            "Inspect decrypted frames in Wireshark, or run `sharksleuth analyze <capture> --keylog <keys.log>` for plaintext-aware findings.",
        ]
    elif status == "decryptable":
        steps = ["Decryption verified with the supplied keylog; run `sharksleuth analyze <capture> --keylog <keys.log>` to include plaintext-aware findings."]
    else:
        steps = ["No TLS traffic was found in this capture; nothing to decrypt."]
    if res.get("alerts"):
        steps.append("Visible non-benign TLS alerts were found; inspect their SNI/direction above or run: sharksleuth filter \"TLS alerts\" --capture <capture>")
    return steps


def cmd_tls(args: argparse.Namespace) -> int:
    # Validate keylog up front (before creating any case directory or running TShark).
    if args.keylog:
        validate_keylog_file(args.keylog)
    config, tools = _load_ctx(args)
    require_tools(tools)
    temp_dir: Path | None = None
    try:
        if args.case_dir:
            case = Case.create(args.capture, case_dir=args.case_dir, tools=tools, config=config)
        else:
            # Read-only readiness check: keep the transient case in the temp directory and remove it.
            temp_dir = Path(tempfile.mkdtemp(prefix="sharksleuth-tls-"))
            case = Case.create(args.capture, case_dir=temp_dir, tools=tools, config=config)
        res = check_tls_readiness(case, keylog=args.keylog, timeout=args.timeout)
        res["case_id"] = case.case_id if args.case_dir else None
        res["temporary_case"] = args.case_dir is None
        res["next_steps"] = _tls_next_steps(res, args.capture)
        if args.json:
            _print_json(res)
        else:
            print(f"TLS readiness — {res['status']}")
            print(f"TLS frames: {res['tls_frames']} | ClientHellos: {res['client_hellos']} | QUIC frames: {res['quic_frames']}")
            if res.get("snis"):
                print("SNIs (sample): " + ", ".join(res["snis"][:12]))
            alerts = res.get("alerts") or []
            if alerts:
                print(f"Visible non-benign TLS alerts: {len(alerts)}")
                for a in alerts[:8]:
                    print(f"  ALERT frame {a.get('frame')} {a.get('alert_name')} ({a.get('direction')}) SNI={a.get('sni') or 'unknown'} stream={a.get('stream') or '?'}")
            if res.get("keylog"):
                print(f"Keylog: {res['keylog']['entries']} entries; matched Client Randoms: {res['keylog']['matched_client_randoms']}/{res['keylog']['capture_client_randoms_sampled']} sampled")
                print(f"Plaintext HTTP/2/3 frames decoded with keylog: {res['plaintext_frames']}")
            for r in res.get("reasons", []):
                print(f"  - {r}")
            print("NEXT STEPS")
            for step in res["next_steps"]:
                print(f"  - {step}")
            print(f"Case: {case.case_id if args.case_dir else '(temporary; pass --case-dir to keep)'}")
        if getattr(args, "fail_on_alerts", False) and res.get("alerts"):
            return 3
        ok_statuses = {"decryptable", "keys_match_but_no_http", "keylog_required", "no_tls"}
        return 0 if res.get("status") in ok_statuses else 1
    finally:
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)


def cmd_capture(args: argparse.Namespace) -> int:
    config, tools = _load_ctx(args)
    plan = build_capture_plan(interface=args.interface, out=args.out, duration_s=args.duration, max_packets=args.max_packets,
                              bpf_filter=args.filter, ring_files=args.ring_files, ring_size_mb=args.ring_size_mb,
                              snaplen=args.snaplen, remote=args.remote, tools=tools)
    if args.dry_run or not args.yes:
        if args.json:
            _print_json({"plan": plan, "executed": False, "dry_run": bool(args.dry_run),
                         **({} if args.dry_run else {"error": "Refusing to capture without --yes"})})
        else:
            print("Capture plan (bounded; requires --yes to execute):")
            print(f"  Command: {plan['display_command']}")
            print(f"  Output:  {plan['out']}")
            ring = f"{plan['ring_files']}x{plan['ring_size_mb']}MB" if plan.get("ring_files") else "disabled"
            mp = plan.get("max_packets") if plan.get("max_packets") is not None else "unlimited"
            print(f"  Limits:  duration={plan['duration_s']}s, max_packets={mp}, ring={ring}")
            print("Dry run only." if args.dry_run else "Refusing to capture without --yes. Re-run with --yes to execute (or --dry-run to preview).")
        return 0 if args.dry_run else 2
    result = execute_capture(plan, yes=True, tools=tools)
    if args.json:
        _print_json(result)
    else:
        print(f"Capture finished: exit={result['exit_code']}, {len(result.get('files', []))} file(s), {result['duration_s']} s")
        for f in result.get("files", []):
            print(f"  {f['path']} ({f['size_bytes']} bytes)")
        if result.get("stderr"):
            print(f"  stderr: {result['stderr'][:300]}")
    return 0 if result.get("exit_code") == 0 else 1


def cmd_mcp(args: argparse.Namespace) -> int:
    config = load_config(_opt_config(args))
    tshark = _opt_tshark(args) or (config.get("tools") or {}).get("tshark_path")
    return serve_stdio(allow_dirs=args.allow_dir, tshark_path=tshark, case_root=args.case_root,
                       max_rows=args.max_rows, timeout=args.timeout, config=config,
                       max_capture_mb=args.max_capture_mb)


def build_parser() -> argparse.ArgumentParser:
    p = _ArgumentParser(prog="sharksleuth", description="SharkSleuth — local-first, evidence-grounded agentic Wireshark analyst")
    p.add_argument("--version", action="version", version=f"SharkSleuth {__version__}")
    # Global options are accepted before the subcommand as well as after it.
    p.add_argument("--config", dest="global_config", help="Path to sharksleuth.toml")
    p.add_argument("--tshark", dest="global_tshark", help="Path to tshark executable (or directory)")
    sub = p.add_subparsers(dest="command", required=True)

    def add_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--config", help="Path to sharksleuth.toml")
        sp.add_argument("--tshark", help="Path to tshark executable (or directory)")

    # doctor
    sp = sub.add_parser("doctor", help="Check Wireshark tools, permissions, config, and providers")
    add_common(sp)
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--no-interfaces", action="store_true")
    sp.set_defaults(func=cmd_doctor)

    # init
    sp = sub.add_parser("init", help="Write an example config with provider profiles")
    sp.add_argument("--config", help="Destination config path")
    sp.add_argument("--force", action="store_true")
    sp.set_defaults(func=cmd_init)

    # analyze
    sp = sub.add_parser("analyze", help="Deterministic full-file triage + evidence-validated report (no LLM needed)")
    add_common(sp)
    sp.add_argument("capture", nargs="+", help="pcap/pcapng file (one capture per case)")
    sp.add_argument("--case-dir", help="Case workspace directory (default: ./sharksleuth-cases/<name>-<timestamp>)")
    sp.add_argument("--keylog", help="TLS keylog file; creates a decrypted working copy (keep local)")
    sp.add_argument("--question", "-q", help="Optional question to show on the report")
    sp.add_argument("--resume", action="store_true", help="Resume an existing case directory for the same capture")
    sp.add_argument("--reverify", action="store_true", help="Re-execute cited queries during validation (slower)")
    sp.add_argument("--no-parallel", action="store_true", help="Disable parallel chunking for large captures")
    sp.add_argument("--chunk-size", type=_bounded_int(5000, 500000), default=100000, help="Packets per chunk in large-capture mode (5000-500000; default 100000)")
    sp.add_argument("--workers", type=_bounded_int(1, 12), default=8, help="Parallel workers for large captures (1-12; default 8)")
    sp.add_argument("--keep-chunks", action="store_true", help="Keep chunk files after large-capture analysis")
    sp.add_argument("--max-rows", type=_bounded_int(1, 5000), default=200, help="Evidence row cap per targeted query (1-5000; default 200)")
    sp.add_argument("--timeout", type=_positive_float, default=300.0, help="Per-query timeout seconds (default 300)")
    sp.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="none",
                    help="Exit 3 when a verified finding meets/exceeds this severity (CI gate; default none)")
    sp.add_argument("--sarif", help="Write a SARIF 2.1.0 log for code scanning/CI")
    sp.add_argument("--junit", help="Write a JUnit XML report for CI test dashboards")
    sp.add_argument("--client", help="Client/organization shown in the report header")
    sp.add_argument("--engagement", help="Engagement/ticket reference shown in the report header")
    sp.add_argument("--analyst", help="Analyst name shown in the report header")
    sp.add_argument("--scope", help="Scope note shown in the report header")
    sp.add_argument("--json", action="store_true", help="Print JSON summary")
    sp.set_defaults(func=cmd_analyze)

    # ask
    sp = sub.add_parser("ask", help="Investigate a capture with the Lead Analyst + second-pass LLM Verifier")
    add_common(sp)
    sp.add_argument("capture", help="pcap/pcapng file")
    sp.add_argument("question", nargs="+", help="Natural-language question (quote it)")
    sp.add_argument("--case-dir")
    sp.add_argument("--keylog")
    sp.add_argument("--profile", "-p", help="Provider profile name from config (or set SHARKSLEUTH_PROFILE)")
    sp.add_argument("--provider", help="Override provider type (openai, openai_compatible, anthropic, ollama, lmstudio, mock)")
    sp.add_argument("--protocol", help="Override protocol (chat_completions, responses, anthropic_messages)")
    sp.add_argument("--model", help="Override model name")
    sp.add_argument("--base-url", help="Override provider base URL")
    sp.add_argument("--script-file", help="Mock provider script JSON file (testing/offline demos only)")
    sp.add_argument("--offline", action="store_true", help="Skip LLM; deterministic analysis only")
    sp.add_argument("--require-llm", action="store_true", help="Fail instead of silently falling back to offline deterministic mode")
    sp.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="none",
                    help="Exit 3 when a verified finding meets/exceeds this severity (CI gate; default none)")
    sp.add_argument("--no-verify", action="store_true", help="Skip the second-pass LLM Verifier (preview only)")
    sp.add_argument("--no-reverify", action="store_true", help="Skip re-executing cited queries in the validator")
    sp.add_argument("--max-steps", type=_positive_int, default=10)
    sp.add_argument("--max-tool-calls", type=_nonneg_int, default=20)
    sp.add_argument("--max-rows", type=_bounded_int(1, 5000), default=200)
    sp.add_argument("--timeout", type=_positive_float, default=300.0)
    sp.add_argument("--resume", action="store_true")
    sp.add_argument("--client")
    sp.add_argument("--engagement")
    sp.add_argument("--analyst")
    sp.add_argument("--scope")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_ask)

    # batch
    sp = sub.add_parser("batch", help="Analyze many captures into one batch summary (CSV + JSON + per-case reports)")
    add_common(sp)
    sp.add_argument("paths", nargs="+", help="Directories and/or capture files")
    sp.add_argument("--out", help="Batch output directory (default ./sharksleuth-batch)")
    sp.add_argument("--pattern", default="*.pcap*", help="Glob for directory inputs (default *.pcap*; .cap also discovered)")
    sp.add_argument("--recursive", action="store_true", help="Recurse into subdirectories")
    sp.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="none")
    sp.add_argument("--max-rows", type=_bounded_int(1, 5000), default=200)
    sp.add_argument("--timeout", type=_positive_float, default=300.0)
    sp.add_argument("--chunk-size", type=_bounded_int(5000, 500000), default=100000)
    sp.add_argument("--workers", type=_bounded_int(1, 12), default=8)
    sp.add_argument("--keep-chunks", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_batch)

    # compare
    sp = sub.add_parser("compare", help="Compare two saved cases or captures (added/removed findings + metric deltas)")
    add_common(sp)
    sp.add_argument("left", help="Saved case directory or capture file (before)")
    sp.add_argument("right", help="Saved case directory or capture file (after)")
    sp.add_argument("--fail-on-regression", action="store_true", help="Exit 3 when new/worsened findings or increased metrics are detected")
    sp.add_argument("--timeout", type=_positive_float, default=300.0)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_compare)

    # report / verify
    for name, fn, help_text in (("report", cmd_report, "Regenerate reports from a saved case (offline; no capture/TShark needed)"), ("verify", cmd_verify, "Re-run deterministic evidence validation on a saved case")):
        sp = sub.add_parser(name, help=help_text)
        add_common(sp)
        sp.add_argument("--case-dir", required=True)
        sp.add_argument("--timeout", type=_positive_float, default=300.0)
        if name == "report":
            sp.add_argument("--allow-modified", action="store_true",
                            help="Render even if findings.json/coverage.json do not match manifest anchors (disclosed in report)")
        sp.add_argument("--json", action="store_true")
        sp.set_defaults(func=fn)

    # filter
    sp = sub.add_parser("filter", help="Turn a plain-English request into a validated Wireshark display filter")
    add_common(sp)
    sp.add_argument("description", nargs="*", help="e.g. \"DNS NXDOMAIN for example.com\"")
    sp.add_argument("--capture", "-c", help="Optional capture to test match count")
    sp.add_argument("--profile", "-p", help="Optional LLM profile for filter generation (validated before use)")
    sp.add_argument("--examples", action="store_true", help="Show example filter requests")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_filter)

    # tls check
    sp = sub.add_parser("tls", help="TLS helpers")
    tls_sub = sp.add_subparsers(dest="tls_cmd", required=True)
    tsp = tls_sub.add_parser("check", help="Check handshake presence, keylog match, and decryption readiness")
    add_common(tsp)
    tsp.add_argument("capture")
    tsp.add_argument("--keylog")
    tsp.add_argument("--case-dir")
    tsp.add_argument("--timeout", type=_positive_float, default=300.0)
    tsp.add_argument("--fail-on-alerts", action="store_true", help="Exit 3 if visible non-benign TLS alerts are present")
    tsp.add_argument("--json", action="store_true")
    tsp.set_defaults(func=cmd_tls)

    # capture
    sp = sub.add_parser("capture", help="Bounded live/remote capture via dumpcap or key-only SSH")
    add_common(sp)
    sp.add_argument("--interface", "-i", required=True)
    sp.add_argument("--out", "-o", required=True)
    sp.add_argument("--filter", "-f", help="BPF capture filter (not a display filter)")
    sp.add_argument("--duration", type=int, default=30, help="Seconds (1-3600; default 30)")
    sp.add_argument("--max-packets", type=int, help="Packet cap (1-5,000,000)")
    sp.add_argument("--ring-files", type=int, help="Ring buffer file count (local only)")
    sp.add_argument("--ring-size-mb", type=int, help="Ring buffer size per file in MB (local only)")
    sp.add_argument("--snaplen", type=int)
    sp.add_argument("--remote", help="user@host for key-only SSH remote capture")
    sp.add_argument("--dry-run", action="store_true")
    sp.add_argument("--yes", action="store_true", help="Execute the bounded capture plan")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_capture)

    # skills
    sp = sub.add_parser("skills", help="List, show, or install the bundled skill pack")
    ssub = sp.add_subparsers(dest="skills_cmd", required=True)
    skl = ssub.add_parser("list"); skl.add_argument("--json", action="store_true")
    ssh = ssub.add_parser("show"); ssh.add_argument("name"); ssh.add_argument("--json", action="store_true")
    ssi = ssub.add_parser("install"); ssi.add_argument("dest"); ssi.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_skills)

    # mcp
    sp = sub.add_parser("mcp", help="Run the MCP stdio server for Claude Code / Codex / Cursor / LM Studio")
    add_common(sp)
    sp.add_argument("--allow-dir", action="append", required=True, help="Directory the server may read captures from (repeatable)")
    sp.add_argument("--case-root", help="Where MCP cases are created (default ./sharksleuth-cases)")
    sp.add_argument("--max-capture-mb", type=_bounded_int(1, 102400), default=2048,
                    help="MCP open_capture size cap in MiB (default 2048; use the CLI for larger captures)")
    sp.add_argument("--max-rows", type=_bounded_int(1, 500), default=200)
    sp.add_argument("--timeout", type=_positive_float, default=300.0)
    sp.set_defaults(func=cmd_mcp)

    return p


def main(argv: list[str] | None = None) -> int:
    # Windows consoles default to a legacy code page; force UTF-8 for consistent I/O.
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Accept the extra `--` separator some MCP hosts insert before server flags:
    # `sharksleuth mcp -- --allow-dir <dir>`.
    if "mcp" in raw_argv:
        i = raw_argv.index("mcp")
        raw_argv = raw_argv[:i + 1] + [a for a in raw_argv[i + 1:] if a != "--"]
    json_mode = "--json" in raw_argv

    def _fail(exc: Exception, code: int) -> int:
        if json_mode:
            _print_json({"ok": False, "error": str(exc), "exit_code": code})
        print(f"Error: {exc}", file=sys.stderr)
        return code

    try:
        parser = build_parser()
        args = parser.parse_args(raw_argv)
        return int(args.func(args) or 0)
    except (ToolNotFoundError, ProviderError, SharkSleuthError) as exc:
        return _fail(exc, 2)
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
