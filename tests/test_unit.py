"""Fast unit tests: models, filters, config, capture plan, skills, report escaping."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from sharksleuth.analysis.report import render_html, render_markdown
from sharksleuth.capture import build_capture_plan, execute_capture
from sharksleuth.config import check_privacy_policy, resolve_profile
from sharksleuth.filters import rule_based_filter
from sharksleuth.models import normalize_finding
from sharksleuth.skillpack import get_skill, install_skills, list_skills
from sharksleuth.util import PolicyError, SharkSleuthError, parse_int
from sharksleuth.wireshark import count_matches, validate_filter


def test_normalize_finding_keeps_stream_zero():
    f = normalize_finding({"title": "t", "explanation": "e", "frames": [0, 5, 5, -1], "streams": [0, 2, -1]})
    assert f["frames"] == [5]
    assert f["streams"] == [0, 2]


def test_parse_int_units():
    assert parse_int("1,234") == 1234
    assert parse_int("12 kB") == 12000
    assert parse_int("n/a", None) is None


def test_privacy_policy_blocks_cloud_for_confidential():
    config = {"privacy": {"data_class": "confidential", "block_cloud_for_confidential": True}}
    cloud = {"name": "openai", "provider": "openai", "mode": "api_key", "base_url": "https://api.openai.com/v1"}
    local = {"name": "ollama", "provider": "ollama", "mode": "local", "base_url": "http://127.0.0.1:11434/v1"}
    with pytest.raises(SharkSleuthError):
        check_privacy_policy(config, cloud)
    check_privacy_policy(config, local)  # must not raise


def test_resolve_profile_unknown():
    cfg = {"profiles": {"ollama_local": {"provider": "ollama", "model": "x"}}}
    name, prof = resolve_profile(cfg, "ollama_local")
    assert name == "ollama_local" and prof["provider"] == "ollama"
    with pytest.raises(SharkSleuthError):
        resolve_profile(cfg, "nope")


def test_rule_based_filters_common_patterns():
    nx = rule_based_filter("DNS NXDOMAIN for example.com")
    assert "dns.flags.response == 1" in nx["filter"] and "dns.flags.rcode == 3" in nx["filter"]
    assert 'dns.qry.name contains "example.com"' in nx["filter"]
    zw = rule_based_filter("show tcp zero window on stream")
    assert zw["filter"] == "tcp.analysis.zero_window"
    alert = rule_based_filter("TLS handshake failures and alerts")
    assert "tls.alert_message.desc" in alert["filter"]
    dhcp = rule_based_filter("DHCP NAK packets")
    assert "dhcp.option.dhcp == 6" in dhcp["filter"]
    scan = rule_based_filter("SYN scan attempts from 10.0.0.99")
    assert "tcp.flags.syn == 1 && tcp.flags.ack == 0" in scan["filter"]
    assert "ip.src == 10.0.0.99" in scan["filter"]  # "from X" is directional
    with pytest.raises(SharkSleuthError):
        rule_based_filter("something completely unmappable zzz")


def test_filter_validation_and_count(tshark_path, fixtures_dir):
    tools = __import__("sharksleuth.wireshark", fromlist=["discover_tools"]).discover_tools(tshark_path)
    good = rule_based_filter("DNS NXDOMAIN")["filter"]
    val = validate_filter(tools, good, fixtures_dir / "dns.pcap")
    assert val["valid"] is True
    assert count_matches(tools, fixtures_dir / "dns.pcap", good)["matched"] == 1
    bad = validate_filter(tools, "ip.addr ==", fixtures_dir / "dns.pcap")
    assert bad["valid"] is False
    assert validate_filter(tools, "host 10.0.0.1", fixtures_dir / "dns.pcap")["valid"] is False  # BPF in display-filter slot


def test_capture_plan_bounds_and_approval(tmp_path, tools):
    out = tmp_path / "cap.pcapng"
    plan = build_capture_plan(interface="eth0", out=out, duration_s=10, max_packets=100, bpf_filter="tcp port 443",
                              ring_files=3, ring_size_mb=1, tools=tools)
    assert plan["duration_s"] == 10 and plan["max_packets"] == 100 and plan["ring_files"] == 3
    assert "-b" in plan["argv"] and "filesize:1024" in plan["argv"]
    # Without --yes it only returns the plan; no capture is started.
    res = execute_capture(plan, yes=False, tools=tools)
    assert res["executed"] is False and res["requires_approval"] is True
    assert not out.exists()
    # Reject shell metacharacters and out-of-range values.
    with pytest.raises(SharkSleuthError):
        build_capture_plan(interface="eth0; rm -rf /", out=tmp_path / "x.pcap", duration_s=5, tools=tools)
    with pytest.raises(SharkSleuthError):
        build_capture_plan(interface="eth0", out=tmp_path / "x.pcap", duration_s=5, bpf_filter='tcp port 443"; rm', tools=tools)
    with pytest.raises(SharkSleuthError):
        build_capture_plan(interface="eth0", out=tmp_path / "x.pcap", duration_s=999999, tools=tools)
    with pytest.raises(SharkSleuthError):
        build_capture_plan(interface="eth0", out=tmp_path / "x.pcap", duration_s=5, ring_files=3, tools=tools)
    # Never overwrite an existing file.
    out.write_bytes(b"x")
    with pytest.raises(PolicyError):
        build_capture_plan(interface="eth0", out=out, duration_s=5, tools=tools)
    # Remote plan uses key-only SSH and excludes SSH traffic.
    rplan = build_capture_plan(interface="eth0", out=tmp_path / "remote.pcapng", duration_s=5, remote="sensor@example.net", tools=tools)
    assert rplan["argv"][0] == "ssh" and "BatchMode=yes" in rplan["argv"] and "not tcp port 22" in rplan["effective_filter"]


def test_skill_pack_manifest_and_install(tmp_path):
    skills = list_skills()
    assert len(skills) == 14
    assert sum(1 for s in skills if s.get("mvp")) == 7
    for s in skills:
        full = get_skill(s["name"])
        assert full["body"].strip() and len(full["body"]) > 300
        assert full["name"] == s["name"]
    installed = install_skills(tmp_path / "skills")
    assert len(installed) == 14
    assert (tmp_path / "skills" / "tcp-health" / "SKILL.md").exists()


def test_export_objects_guardrails(tshark_path, fixtures_dir, tmp_path):
    from sharksleuth.wireshark import discover_tools, export_objects

    tools = discover_tools(tshark_path)
    root = tmp_path / "export-root"
    root.mkdir()
    with pytest.raises(PolicyError):
        export_objects(tools, fixtures_dir / "slow_http.pcap", "http", tmp_path / "outside", root)
    existing = root / "already"
    existing.mkdir()
    with pytest.raises(PolicyError):
        export_objects(tools, fixtures_dir / "slow_http.pcap", "http", existing, root)
    with pytest.raises(PolicyError):
        export_objects(tools, fixtures_dir / "slow_http.pcap", "exe", root / "x", root)
    res = export_objects(tools, fixtures_dir / "slow_http.pcap", "http", root / "fresh", root)
    assert res["exit_code"] == 0 and res["files"]
    assert all(f["sha256"] and len(f["sha256"]) == 64 for f in res["files"])
    assert all(Path(f["path"]).resolve().is_relative_to(root.resolve()) for f in res["files"])


def test_report_html_escapes_untrusted_text():
    data = {
        "case_id": "x", "tool_version": "0.1.0", "generated_at": "2026-01-01T00:00:00Z",
        "executive_summary": "<script>alert(1)</script>",
        "capture": {"name": "a.pcap", "packets": 1, "path": "<img src=x onerror=alert(1)>"},
        "findings": [{"id": "F-001", "title": "<script>alert('x')</script>", "severity": "high", "status": "confirmed",
                      "category": "tcp", "confidence": 0.9, "explanation": "<b>bad</b>", "frames": [1], "streams": [0],
                      "fields": {"k": "<svg onload=alert(1)>"}, "evidence": [], "query_ids": ["Q-001"], "limitations": [],
                      "recommendation": "<iframe src=javascript:alert(1)>"}],
        "coverage": [], "queries": [], "ruled_out": [], "limitations": [], "next_steps": [],
    }
    html = render_html(data)
    assert "<script>alert" not in html
    assert "<svg onload" not in html and "<iframe" not in html
    assert "&lt;script&gt;" in html
    md = render_markdown(data)
    assert "F-001" in md and "frame 1" in md
