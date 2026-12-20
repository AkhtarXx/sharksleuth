"""MCP stdio protocol and CLI end-to-end tests."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from sharksleuth import __version__


class MCPClient:
    def __init__(self, cli_env, allow_dir: Path, case_root: Path):
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "sharksleuth", "mcp", "--allow-dir", str(allow_dir), "--case-root", str(case_root)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", env=cli_env,
        )
        self._id = 0

    def rpc(self, method: str, params=None):
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}}
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        assert line, f"no response; stderr={self.proc.stderr.read() if self.proc.stderr else ''}"
        return json.loads(line)

    def notify(self, method: str, params=None):
        assert self.proc.stdin
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method, "params": params or {}}) + "\n")
        self.proc.stdin.flush()

    def call(self, name: str, arguments=None):
        r = self.rpc("tools/call", {"name": name, "arguments": arguments or {}})
        return r["result"]

    def close(self):
        if self.proc.stdin:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def test_mcp_stdio_flow(cli_env, fixtures_dir, tmp_path):
    client = MCPClient(cli_env, fixtures_dir, tmp_path / "mcp-cases")
    try:
        init = client.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "1"}})
        assert init["result"]["serverInfo"] == {"name": "sharksleuth", "version": __version__}
        assert "tools" in init["result"]["capabilities"]
        client.notify("notifications/initialized")
        assert client.rpc("ping")["result"] == {}

        tools = client.rpc("tools/list")["result"]["tools"]
        names = {t["name"] for t in tools}
        assert len(tools) >= 18
        assert {"open_capture", "capture_overview", "query_packets", "frame_inspect", "tcp_health", "case_report", "load_skill"} <= names
        # No raw shell, live capture, export, or keylog tools exposed to the host model.
        forbidden = {"run_tshark", "export_objects", "capture_start", "capture_stop", "decrypt_with_keylog", "redact_capture", "slice_capture"}
        assert not (names & forbidden)
        for t in tools:
            assert t["inputSchema"]["type"] == "object"

        res = client.call("capture_overview")  # before open_capture
        assert res["isError"] is True

        opened = client.call("open_capture", {"path": str(fixtures_dir / "slow_http.pcap")})
        assert opened["isError"] is False, opened["content"][0]["text"][:500]
        data = opened["structuredContent"]["data"]
        assert data["capture"]["packets"] == 51
        assert len(data["candidate_findings"]) >= 3

        q = client.call("query_packets", {"display_filter": "tcp.stream == 0 && tcp.analysis.zero_window",
                                          "fields": ["frame.number", "tcp.stream"], "max_rows": 10})
        assert q["isError"] is False
        qd = q["structuredContent"]["data"]
        assert qd["matched"] == 3 and qd["truncated"] is False
        assert [int(r["frame.number"]) for r in qd["rows"]] == [21, 34, 36]
        assert all(r["tcp.stream"] == "0" for r in qd["rows"])

        # Invalid filter -> structured tool error, not a crash.
        bad = client.call("query_packets", {"display_filter": "ip.addr ==", "fields": ["frame.number"]})
        assert bad["isError"] is True and bad["structuredContent"]["ok"] is False

        # Path outside allowlist is denied (fail closed).
        denied = client.call("open_capture", {"path": str(Path(__file__).resolve().parents[1] / "RESEARCH_REPORT.md")})
        assert denied["isError"] is True and denied["structuredContent"]["ok"] is False
        assert "allow" in denied["structuredContent"]["error"].lower()

        # Resources expose the 14 skills.
        resources = client.rpc("resources/list")["result"]["resources"]
        assert len(resources) == 14 and any(r["uri"] == "shark://skills/tcp-health" for r in resources)
        read = client.rpc("resources/read", {"uri": "shark://skills/tcp-health"})["result"]["contents"][0]["text"]
        assert "tcp.analysis" in read

        rep = client.call("case_report")
        assert rep["isError"] is False
        paths = rep["structuredContent"]["data"]["reports"]
        assert Path(paths["html"]).exists() and Path(paths["markdown"]).exists()
        report_data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
        assert report_data["findings"] and all(f["verified"] for f in report_data["findings"])
        assert report_data["verifier"]["status"] == "not_run"  # MCP host mode cannot verify chat prose
    finally:
        client.close()


def test_mcp_requires_allow_dir(cli_env, tmp_path):
    p = subprocess.run([sys.executable, "-m", "sharksleuth", "mcp"], capture_output=True, text=True, encoding="utf-8", env=cli_env, timeout=30)
    assert p.returncode != 0
    assert "allow-dir" in (p.stderr + p.stdout)


def test_cli_ask_offline_and_doctor(cli_env, fixtures_dir, tmp_path):
    p = subprocess.run([sys.executable, "-m", "sharksleuth", "ask", str(fixtures_dir / "slow_http.pcap"),
                        "Why is the app slow?", "--offline", "--case-dir", str(tmp_path / "ask-offline"), "--json"],
                       capture_output=True, text=True, encoding="utf-8", env=cli_env, timeout=120)
    assert p.returncode == 0, p.stderr
    out = json.loads(p.stdout)
    assert "Offline deterministic mode" in out["report"]["executive_summary"]
    assert out["report"]["findings"] and Path(out["reports"]["html"]).exists()

    d = subprocess.run([sys.executable, "-m", "sharksleuth", "doctor", "--json"], capture_output=True, text=True, encoding="utf-8", env=cli_env, timeout=60)
    assert d.returncode == 0, d.stderr
    rep = json.loads(d.stdout)
    assert rep["ok"] is True and any(c["name"] == "TShark" and c["status"] == "pass" for c in rep["checks"])


def test_cli_tls_check_and_report_regenerate(cli_env, fixtures_dir, tmp_path):
    case_dir = tmp_path / "tls-case"
    p = subprocess.run([sys.executable, "-m", "sharksleuth", "tls", "check", str(fixtures_dir / "tls.pcap"),
                        "--case-dir", str(case_dir), "--json"], capture_output=True, text=True, encoding="utf-8", env=cli_env, timeout=120)
    assert p.returncode == 0, p.stderr
    res = json.loads(p.stdout)
    assert res["status"] == "keylog_required" and res["client_hellos"] == 3
    # Analyze the case, then regenerate report from saved artifacts.
    a = subprocess.run([sys.executable, "-m", "sharksleuth", "analyze", str(fixtures_dir / "tls.pcap"),
                        "--case-dir", str(tmp_path / "tls-analyze"), "--json"], capture_output=True, text=True, encoding="utf-8", env=cli_env, timeout=120)
    assert a.returncode == 0, a.stderr
    r = subprocess.run([sys.executable, "-m", "sharksleuth", "report", "--case-dir", str(tmp_path / "tls-analyze"), "--json"],
                       capture_output=True, text=True, encoding="utf-8", env=cli_env, timeout=60)
    assert r.returncode == 0, r.stderr
    assert Path(json.loads(r.stdout)["reports"]["markdown"]).exists()
