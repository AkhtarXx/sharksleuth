"""CI-consumable report formats: SARIF 2.1.0 and JUnit XML (stdlib only)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

from . import __version__

_SEVERITY_TO_SARIF = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_REPO_URL = "https://github.com/AkhtarXx/sharksleuth"


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")
    return s[:60] or "finding"


def build_sarif(data: dict[str, Any], capture_path: str | None = None) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log from report data (one result per verified finding)."""
    capture = data.get("capture") or {}
    uri = str(capture_path or capture.get("path") or capture.get("name") or "capture.pcap").replace("\\", "/")
    findings = data.get("findings") or []
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    for f in findings:
        category = str(f.get("category") or "general")
        rule_id = f"sharksleuth/{_slug(category)}/{_slug(f.get('title', 'finding'))}"
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append({
                "id": rule_id,
                "name": str(f.get("title") or rule_id)[:120],
                "shortDescription": {"text": str(f.get("title") or "SharkSleuth finding")[:200]},
                "help": {"text": str(f.get("recommendation") or "Review the cited frames and evidence in the SharkSleuth report.")[:1000]},
                "properties": {"category": category, "tags": ["network", "pcap", category]},
            })
        frames = f.get("frames") or []
        streams = f.get("streams") or []
        qids = f.get("query_ids") or []
        text = f"{f.get('title', 'Finding')}\n{f.get('explanation', '')}".strip()
        text += f"\nFrames: {', '.join(str(x) for x in frames[:24]) or 'none'}"
        if streams:
            text += f"\nStreams: {', '.join(str(x) for x in streams[:12])}"
        if qids:
            text += f"\nQuery IDs: {', '.join(str(x) for x in qids[:12])}"
        if f.get("limitations"):
            text += "\nLimitations: " + "; ".join(str(x) for x in f["limitations"][:4])
        results.append({
            "ruleId": rule_id,
            "level": _SEVERITY_TO_SARIF.get(str(f.get("severity", "info")).lower(), "note"),
            "message": {"text": text[:4000]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 1},
                }
            }],
            "properties": {
                "findingId": f.get("id"),
                "severity": f.get("severity"),
                "status": f.get("status"),
                "confidence": f.get("confidence"),
                "frames": frames,
                "streams": streams,
                "queryIds": qids,
                "verified": bool(f.get("verified")),
            },
        })
    coverage = data.get("coverage") or []
    gaps = [c for c in coverage if c.get("status") in {"partial", "failed", "not_run"} and c.get("gap")]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SharkSleuth",
                    "version": __version__,
                    "informationUri": _REPO_URL,
                    "rules": rules,
                }
            },
            "automationDetails": {"id": str(data.get("case_id") or "sharksleuth-case")},
            "artifacts": [{"location": {"uri": uri}}],
            "results": results,
            "properties": {
                "caseId": data.get("case_id"),
                "captureSha256": capture.get("sha256"),
                "verifier": data.get("verifier"),
                "coverageGapCount": len(gaps),
                "coverageGaps": [f"{c.get('check')}: {c.get('gap')}" for c in gaps[:20]],
            },
        }],
    }


def build_junit(data: dict[str, Any], *, fail_on: str = "none") -> str:
    """Build JUnit XML; each verified finding is a testcase, marked failed only when fail_on triggers."""
    findings = data.get("findings") or []
    threshold = _SEVERITY_RANK.get(fail_on, 99) if fail_on and fail_on != "none" else 99
    suite = ET.Element("testsuite", {
        "name": f"SharkSleuth {data.get('case_id') or 'case'}",
        "tests": str(max(1, len(findings))),
        "failures": str(sum(1 for f in findings if _SEVERITY_RANK.get(str(f.get("severity", "info")).lower(), 0) >= threshold)),
        "errors": "0",
        "skipped": "0",
    })
    props = ET.SubElement(suite, "properties")
    ET.SubElement(props, "property", {"name": "capture", "value": str((data.get("capture") or {}).get("name") or "")})
    ET.SubElement(props, "property", {"name": "capture_sha256", "value": str((data.get("capture") or {}).get("sha256") or "")})
    ET.SubElement(props, "property", {"name": "verifier_status", "value": str((data.get("verifier") or {}).get("status") or "not_run")})
    ET.SubElement(props, "property", {"name": "fail_on", "value": fail_on or "none"})
    if not findings:
        tc = ET.SubElement(suite, "testcase", {"classname": "sharksleuth.findings", "name": "no verified findings"})
        ET.SubElement(tc, "system-out").text = "No verified findings; review coverage gaps and limitations."
    for f in findings:
        sev = str(f.get("severity", "info")).lower()
        name = f"[{sev.upper()}] {f.get('id', '')} {f.get('title', '')} (frames: {', '.join(str(x) for x in (f.get('frames') or [])[:12]) or 'none'})"
        tc = ET.SubElement(suite, "testcase", {"classname": f"sharksleuth.{f.get('category') or 'general'}", "name": name[:400]})
        if _SEVERITY_RANK.get(sev, 0) >= threshold:
            fail = ET.SubElement(tc, "failure", {"message": f"{f.get('title', 'Finding')} ({sev})", "type": "sharksleuth-finding"})
            fail.text = (f"{f.get('explanation', '')}\n\nRecommendation: {f.get('recommendation', '')}\n"
                         f"Frames: {', '.join(str(x) for x in (f.get('frames') or [])[:24])}\n"
                         f"Query IDs: {', '.join(str(x) for x in (f.get('query_ids') or [])[:12])}")
        else:
            ET.SubElement(tc, "system-out").text = str(f.get("explanation") or "")
    root = ET.Element("testsuites")
    root.append(suite)
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode")
