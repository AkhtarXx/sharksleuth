"""Large-capture parallel-mode test (20k packets, 4 chunks) using the enterprise generator."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from sharksleuth.analysis.pipeline import assemble_report_data, run_analysis, write_report_files
from sharksleuth.case import Case

ROOT = Path(__file__).resolve().parents[1]


def test_parallel_chunk_merge_maps_original_frames(tmp_path, tools, cli_env):
    pcap = tmp_path / "enterprise20k.pcap"
    manifest_path = tmp_path / "enterprise20k.manifest.json"
    gen = subprocess.run([sys.executable, str(ROOT / "scripts" / "generate_large_pcap.py"),
                          "--out", str(pcap), "--packets", "20000", "--seed", "42", "--manifest", str(manifest_path)],
                         capture_output=True, text=True, encoding="utf-8", env=cli_env, timeout=120)
    assert gen.returncode == 0, gen.stderr
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["packets"] == 20000

    case = Case.create(pcap, case_dir=tmp_path / "case", tools=tools)
    a = run_analysis(case, parallel="on", chunk_packets=5000, workers=4, reverify_queries=True)
    assert a.get("large_capture") and a["large_capture"]["chunks"] == 4
    assert a["large_capture"]["failures"] == 0
    # Primary-scoped census taps must not double-count overlap frames.
    frame_row = [p for p in a["census"]["protocol_hierarchy"] if p["protocol"] == "frame"][0]
    assert frame_row["frames"] == 20000
    assert a["census"]["dns"]["total_packets"] == 2392 and a["census"]["http"]["total_packets"] == 1311
    findings = a["findings"]
    assert findings and all(f["verified"] for f in findings)
    frames = {n for f in findings for n in f["frames"]}
    # Known injected frames across all four chunks (original frame numbering preserved).
    assert 5407 in frames and 12807 in frames and 16005 in frames  # TLS alerts
    assert {14401, 14402, 14403, 14404} <= frames                  # DHCP NAK
    assert 6203 in frames or 6204 in frames                        # ARP conflict
    assert 3602 in frames and 3606 in frames                       # DNS NXDOMAIN/SERVFAIL
    assert 17601 in frames                                         # long DNS tunnel query
    assert {8401, 8403, 8405, 8407} <= frames                      # SYN scan
    assert 11017 in frames or 11019 in frames                      # zero window (slow app, 20k layout)
    titles = " | ".join(f["title"] for f in findings)
    for needle in ("TLS alerts", "DHCP NAK", "ARP duplicate", "SYN fan-out", "DNS error", "zero-window", "long DNS query"):
        assert needle.lower() in titles.lower(), needle
    # Stream IDs are omitted in chunked mode and disclosed.
    assert all(f["streams"] == [] for f in findings)
    assert any("Parallel large-capture analysis" == c["check"] for c in a["coverage"])
    assert all(any("chunk-local" in l for l in f["limitations"]) for f in findings)
    ok, msg = case.verify_query_chain()
    assert ok, msg
    # Large-mode findings are merged/deduped by class and never expose chunk-local stream IDs in prose/fields.
    import re
    blob = json.dumps(findings)
    assert not re.search(r"\bstream\s+\d", blob, re.I), blob[:500]
    assert all("stream" not in k.lower() for f in findings for k in f["fields"])
    arp = [f for f in findings if f["category"] == "arp"][0]
    assert {"00:1b:21:3c:4d:5e", "02:de:ad:be:ef:01"} <= set(arp["fields"]["macs"])
    tls_f = [f for f in findings if "TLS alerts" in f["title"]][0]
    assert "3 total" in tls_f["title"] and "handshake_failure (desc 40) x2" in tls_f["explanation"]
    assert "unknown_ca (desc 48) x1" in tls_f["explanation"]
    assert {d["frame"] for d in tls_f["fields"]["alert_details"]} == {"5407", "12807", "16005"}
    # run_analysis(reverify_queries=True) re-executes chunk-scoped queries against the original capture.
    vs = a["validation"]["summary"]
    assert vs["reverify_queries"] is True and vs["chain_ok"] is True
    assert vs["passed"] == vs["total"] == len(findings)
    assert len(vs["reverified_queries"]) >= 3
    # Chunk-negative "No DNS anomalies" ruled-out entries are reconciled away when DNS findings exist.
    assert not [r for r in a["ruled_out"] if r["title"].startswith("No DNS ")]
    data = assemble_report_data(case, a, question="Triage this enterprise capture", mode="deterministic_large")
    paths = write_report_files(case, data)
    assert Path(paths["html"]).exists()
    assert len(data["findings"]) == len(findings)
