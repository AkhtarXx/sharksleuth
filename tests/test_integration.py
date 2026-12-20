"""Integration tests against synthetic PCAP fixtures using TShark 5.0.1."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from sharksleuth.analysis.evidence import validate_findings
from sharksleuth.analysis.pipeline import assemble_report_data, run_analysis, write_report_files
from sharksleuth.case import Case
from sharksleuth.tls_readiness import check_tls_readiness


def _case_for(fixture: Path, tmp_path: Path, tools) -> Case:
    return Case.create(fixture, case_dir=tmp_path / fixture.stem, tools=tools)


@pytest.mark.parametrize(
    "fixture,expected",
    [
        ("slow_http", {"cats": {"tcp", "http"}, "frames": {21, 34, 36, 16, 46}}),
        ("dhcp", {"cats": {"dhcp"}, "frames": {8}}),
        ("dns", {"cats": {"dns"}, "frames": {4, 6, 8, 10}}),
        ("tls", {"cats": {"tls"}, "frames": {21, 34}}),
        # Scan-closing RSTs are folded into the SYN fan-out context, so no separate tcp RST finding remains.
        ("security", {"cats": {"security", "arp", "dns"}, "frames": {16, 20, 13, 12, 1, 2, 4, 6, 7, 9}}),
        ("arp_conflict", {"cats": {"arp"}, "frames": {3}}),
    ],
)
def test_fixture_deterministic_findings(fixture, expected, fixtures_dir, tmp_path, tools):
    cap = fixtures_dir / f"{fixture}.pcap"
    case = _case_for(cap, tmp_path, tools)
    a = run_analysis(case)
    findings = a["findings"]
    assert findings, f"expected findings for {fixture}"
    assert all(f["verified"] for f in findings)
    cats = {f["category"] for f in findings}
    assert expected["cats"] <= cats
    all_frames = {n for f in findings for n in f["frames"]}
    assert expected["frames"] <= all_frames
    ok, msg = case.verify_query_chain()
    assert ok, msg
    # Every verified finding must cite frames and query IDs that exist.
    qids = {q["id"] for q in case.load_queries()}
    for f in findings:
        assert f["frames"], f
        assert f["query_ids"] and set(f["query_ids"]) <= qids, f
        assert (f.get("validator") or {}).get("result") == "pass", f
    # Required coverage rows exist and no check failed.
    checks = {c["check"]: c for c in a["coverage"]}
    assert checks["Capture manifest"]["status"] == "complete"
    assert checks["Protocol hierarchy"]["status"] == "complete"
    assert checks["Evidence validation (deterministic)"]["status"] == "complete"
    assert not [c for c in a["coverage"] if c["status"] == "failed"]


def test_security_fixture_specific_findings(fixtures_dir, tmp_path, tools):
    case = _case_for(fixtures_dir / "security.pcap", tmp_path, tools)
    a = run_analysis(case)
    titles = " | ".join(f["title"] for f in a["findings"])
    assert "SYN fan-out" in titles and "10.0.0.99" in titles and "10.0.0.20" in titles
    assert "HTTP Authorization" in titles
    assert "ARP duplicate" in titles
    assert "long DNS query" in titles
    # No duplicate SYN-scan findings.
    assert sum(1 for f in a["findings"] if "SYN fan-out" in f["title"]) == 1
    # Credential value must never appear in findings or query rows.
    raw = (case.queries_path.read_text(encoding="utf-8") + json.dumps(a["findings"]))
    assert "supersecret" not in raw


def test_report_generation_and_verifier_placeholder(fixtures_dir, tmp_path, tools):
    case = _case_for(fixtures_dir / "slow_http.pcap", tmp_path, tools)
    a = run_analysis(case)
    data = assemble_report_data(case, a, question="Why is the app slow?")
    paths = write_report_files(case, data)
    for key in ("markdown", "html", "json"):
        assert Path(paths[key]).exists() and Path(paths[key]).stat().st_size > 500
    assert len(data["findings"]) == len(a["findings"]) and data["findings"]
    assert data["verifier"]["status"] == "not_run"
    assert any("Second-pass LLM audit" in c["check"] and c["status"] == "not_run" for c in data["coverage"])
    assert data["wireshark_commands"] and "wireshark -r" in data["wireshark_commands"][0]
    md = Path(paths["markdown"]).read_text(encoding="utf-8")
    assert "Coverage" in md and "F-001" in md and "frame 21" in md
    html = Path(paths["html"]).read_text(encoding="utf-8")
    assert "<script" not in html.lower() and "F-001" in html
    loaded = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert loaded["case_id"] == case.case_id


def test_validator_rejects_fabricated_frame_and_tampered_chain(fixtures_dir, tmp_path, tools):
    case = _case_for(fixtures_dir / "slow_http.pcap", tmp_path, tools)
    a = run_analysis(case)
    good = a["findings"]
    qid = good[0]["query_ids"][0]
    fake = {"id": "F-999", "title": "Fabricated", "severity": "high", "category": "tcp", "status": "confirmed",
            "confidence": 0.9, "explanation": "Invented frame.", "frames": [99999], "streams": [], "fields": {},
            "evidence": [], "query_ids": [qid], "limitations": [], "recommendation": ""}
    val = validate_findings(case, good + [fake], reverify_queries=False)
    bad = [f for f in val["findings"] if f["id"] == "F-999"][0]
    assert bad["verified"] is False
    assert any("not present in cited query rows" in r for r in bad["validator"]["reasons"])
    # Tamper with the append-only ledger: chain verification must fail.
    lines = case.queries_path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec["summary"] = "tampered"
    lines[0] = json.dumps(rec)
    case.queries_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, msg = case.verify_query_chain()
    assert ok is False and "chain" in msg.lower()


def test_tls_readiness_states(fixtures_dir, tmp_path, tools):
    case = _case_for(fixtures_dir / "tls.pcap", tmp_path, tools)
    res = check_tls_readiness(case)
    assert res["status"] == "keylog_required"
    assert res["client_hellos"] == 3 and res["tls_frames"] > 0
    assert "reset.example.test" in res["snis"]
    keylog = tmp_path / "bad.keys"
    keylog.write_text("CLIENT_RANDOM " + "0" * 64 + " " + "1" * 64 + "\n", encoding="utf-8")
    res2 = check_tls_readiness(case, keylog=keylog)
    assert res2["status"] == "not_decryptable"
    assert res2["keylog"]["matched_client_randoms"] == 0
    assert any("No Client Random" in r for r in res2["reasons"])


def test_edge_captures_empty_and_invalid(tmp_path, tools):
    import struct
    from sharksleuth.util import SharkSleuthError

    empty = tmp_path / "empty.pcap"
    empty.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    case = Case.create(empty, case_dir=tmp_path / "empty-case", tools=tools)
    a = run_analysis(case)
    titles = " | ".join(f["title"] for f in a["findings"])
    assert "no packets" in titles.lower()
    assert all(f["verified"] for f in a["findings"])
    data = assemble_report_data(case, a)
    assert data["findings"] and "no confirmed" not in data["executive_summary"].lower()
    # Not a capture at all: capinfos/TShark must fail cleanly, not crash.
    bad = tmp_path / "notpcap.txt"
    bad.write_text("this is not a capture", encoding="utf-8")
    with pytest.raises(SharkSleuthError):
        Case.create(bad, case_dir=tmp_path / "bad-case", tools=tools)
    # Invalid large-capture tuning is rejected explicitly.
    case2 = Case.create(tmp_path / "empty.pcap", case_dir=tmp_path / "empty-case2", tools=tools)
    from sharksleuth.large_capture import analyze_large_capture
    with pytest.raises(SharkSleuthError):
        analyze_large_capture(case2, chunk_packets=10, workers=2)
    with pytest.raises(SharkSleuthError):
        analyze_large_capture(case2, chunk_packets=10000, workers=0)


def test_cli_analyze_json_and_filter(cli_env, fixtures_dir, tmp_path):
    case_dir = tmp_path / "cli-case"
    cap = fixtures_dir / "slow_http.pcap"
    p = subprocess.run([sys.executable, "-m", "sharksleuth", "analyze", str(cap), "--case-dir", str(case_dir), "--json"],
                       capture_output=True, text=True, encoding="utf-8", env=cli_env, timeout=120)
    assert p.returncode == 0, p.stderr
    out = json.loads(p.stdout)
    assert out["report"]["findings"] and Path(out["reports"]["html"]).exists()
    assert out["report"]["verifier"]["status"] == "not_run"

    p2 = subprocess.run([sys.executable, "-m", "sharksleuth", "filter", "DNS NXDOMAIN", "--capture", str(fixtures_dir / "dns.pcap"), "--json"],
                        capture_output=True, text=True, encoding="utf-8", env=cli_env, timeout=60)
    assert p2.returncode == 0, p2.stderr
    fres = json.loads(p2.stdout)
    assert fres["valid"] is True and fres["matched"] == 1
    assert "display filter" in fres["warnings"][0].lower() or "DISPLAY filter" in fres["warnings"][0]


def test_cli_filter_zero_matches_warns(cli_env, fixtures_dir):
    p = subprocess.run([sys.executable, "-m", "sharksleuth", "filter", "DNS NXDOMAIN for never.example", "--capture",
                        str(fixtures_dir / "dns.pcap"), "--json"], capture_output=True, text=True, encoding="utf-8", env=cli_env, timeout=60)
    assert p.returncode == 0, p.stderr
    res = json.loads(p.stdout)
    assert res["valid"] is True and res["matched"] == 0
    assert any("No matching frames" in w for w in res["warnings"])


def test_cli_capture_dry_run(cli_env, tmp_path):
    out = tmp_path / "cap.pcapng"
    p = subprocess.run([sys.executable, "-m", "sharksleuth", "capture", "--interface", "eth0", "--out", str(out),
                        "--duration", "5", "--max-packets", "100", "--dry-run", "--json"],
                       capture_output=True, text=True, encoding="utf-8", env=cli_env, timeout=30)
    assert p.returncode == 0, p.stderr
    res = json.loads(p.stdout)
    assert res["executed"] is False and res["plan"]["max_packets"] == 100
    assert not out.exists()
