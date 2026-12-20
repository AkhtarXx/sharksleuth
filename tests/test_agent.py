"""Agent-loop tests: Lead -> deterministic validator -> independent Verifier."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from sharksleuth.agent.loop import run_agent
from sharksleuth.agent.providers import MockProvider, create_provider
from sharksleuth.analysis.pipeline import assemble_report_data, run_analysis
from sharksleuth.case import Case
from sharksleuth.tools import ToolRegistry, build_tool_specs


def _setup(fixtures_dir: Path, tmp_path: Path, tools):
    case = Case.create(fixtures_dir / "slow_http.pcap", case_dir=tmp_path / "case", tools=tools)
    a = run_analysis(case)
    reg = ToolRegistry(case, census=a["census"], findings=a["findings"], coverage=a["coverage"],
                       ruled_out=a["ruled_out"], observations=a["observations"])
    return case, reg


def _lead_final(extra_findings=None, drop=None):
    return {"text": json.dumps({
        "answer": "Receiver zero-window on stream 0 (frames 21, 34, 36) is the strongest explanation; retransmissions and a slow HTTP response co-occur.",
        "findings": extra_findings or [],
        "drop_finding_ids": drop or [],
        "ruled_out": [{"title": "Pure WAN loss", "reason": "Zero-window is advertised by the receiver.", "frames": [21, 34, 36], "query_ids": ["Q-002"]}],
        "next_steps": ["Capture receiver application metrics."], "limitations": ["Capture-point dependent."]})}


def _verifier(per_finding, verdict="passed"):
    return {"text": json.dumps({"verdict": verdict, "checked_findings": len(per_finding),
                                "notes": "Audited against cited rows.", "per_finding": per_finding})}


def test_agent_pass_path_with_tool_call(fixtures_dir, tmp_path, tools):
    case, reg = _setup(fixtures_dir, tmp_path, tools)
    script = [
        {"tool_calls": [{"id": "call_1", "name": "tcp_health", "arguments": {"stream": 0, "max_rows": 50}}]},
        _lead_final([{"id": "A-001", "title": "Stream 0 zero-window with following activity", "severity": "high", "category": "tcp",
                      "status": "likely", "confidence": 0.8, "explanation": "Frames 21, 34, 36 advertise zero window on stream 0.",
                      "frames": [21, 34, 36], "streams": [0], "fields": {"zero_window_frames": 3}, "evidence": ["Q-002 rows"],
                      "query_ids": ["Q-002"], "limitations": ["Host metrics needed."], "recommendation": "Check receiver app."}]),
        _verifier([{"id": "F-001", "verdict": "pass", "reason": "Zero-window/retransmission rows support it."},
                   {"id": "F-002", "verdict": "pass", "reason": "Q-002 rows include frames 21/34/36."},
                   {"id": "F-003", "verdict": "pass", "reason": "Retransmissions cited with caveats."},
                   {"id": "F-004", "verdict": "pass", "reason": "http.time caveat included."}]),
    ]
    provider = MockProvider({"provider": "mock", "script": script})
    res = run_agent(case, reg, "Why is the app slow?", provider, verify=True, reverify_queries=True)
    assert res["lead_parse_ok"] is True
    assert res["verifier"]["status"] == "passed"
    assert len(res["findings"]) == 4
    assert [f["id"] for f in res["findings"]] == ["F-001", "F-002", "F-003", "F-004"]
    a001 = [f for f in res["findings"] if "Stream 0 zero-window" in f["title"]][0]
    assert a001["verified"] is True and a001["frames"] == [21, 34, 36]
    assert any(c["check"] == "Second-pass LLM audit (Verifier)" and c["status"] == "complete" for c in res["coverage"])
    assert any("Second-pass LLM audit" not in c["check"] and c["status"] == "complete" for c in res["coverage"])
    assert res["trace"] and res["trace"][0]["tool"] == "tcp_health" and res["trace"][0]["ok"] is True
    # Provider actually received canonical tool schemas.
    assert provider.calls and "tools" in provider.calls[0]
    assert any(t["name"] == "tcp_health" for t in provider.calls[0]["tools"])


def test_verifier_rejection_withholds_finding(fixtures_dir, tmp_path, tools):
    case, reg = _setup(fixtures_dir, tmp_path, tools)
    script = [
        _lead_final(),
        _verifier([{"id": "F-001", "verdict": "reject", "reason": "Wrong direction claimed for zero window."},
                   {"id": "F-002", "verdict": "pass", "reason": "Caveated."},
                   {"id": "F-003", "verdict": "pass", "reason": "Caveated."}], verdict="rejected"),
    ]
    provider = MockProvider({"provider": "mock", "script": script})
    res = run_agent(case, reg, "Why is the app slow?", provider, verify=True, reverify_queries=True)
    assert res["verifier"]["status"] == "rejected"
    assert "F-001" not in {f["id"] for f in res["findings"]}
    assert "F-001" in {f["id"] for f in res["withheld_findings"]}
    data = assemble_report_data(case, {"census": reg.census, "findings": res["all_findings"], "coverage": res["coverage"], "ruled_out": res["ruled_out"]},
                                mode="agent", verifier=res["verifier"], answer=res["answer"], findings=res["all_findings"],
                                withheld=res["withheld_findings"], coverage=res["coverage"], ruled_out=res["ruled_out"],
                                next_steps=res["next_steps"], limitations=res["limitations"])
    assert "F-001" not in {f["id"] for f in data["findings"]}
    assert any("Withheld unverified finding F-001" in l for l in data["limitations"])
    assert any(c["check"] == "Second-pass LLM audit (Verifier)" and c["status"] == "failed" for c in data["coverage"])


def test_fabricated_citation_is_withheld_even_if_verifier_passes(fixtures_dir, tmp_path, tools):
    case, reg = _setup(fixtures_dir, tmp_path, tools)
    bad_finding = {"id": "A-001", "title": "Fabricated frame claim", "severity": "high", "category": "tcp",
                   "status": "confirmed", "confidence": 0.9, "explanation": "Invented.", "frames": [99999], "streams": [],
                   "fields": {}, "evidence": [], "query_ids": ["Q-001"], "limitations": [], "recommendation": ""}
    script = [
        _lead_final([bad_finding]),
        _verifier([{"id": "F-001", "verdict": "pass", "reason": "rubber stamp"},
                   {"id": "F-002", "verdict": "pass", "reason": "ok"}, {"id": "F-003", "verdict": "pass", "reason": "ok"},
                   {"id": "F-004", "verdict": "pass", "reason": "ok"}]),
    ]
    provider = MockProvider({"provider": "mock", "script": script})
    res = run_agent(case, reg, "Why is the app slow?", provider, verify=True, reverify_queries=True)
    assert "Fabricated frame claim" not in {f["title"] for f in res["findings"]}
    withheld = [f for f in res["withheld_findings"] if f["title"] == "Fabricated frame claim"][0]
    assert withheld["verified"] is False
    assert any("not present in cited query rows" in r for r in withheld["validator"]["reasons"])
    assert res["verifier"]["status"] in {"unresolved", "rejected"}


def test_malformed_tool_call_returns_structured_error_and_continues(fixtures_dir, tmp_path, tools):
    case, reg = _setup(fixtures_dir, tmp_path, tools)
    script = [
        {"tool_calls": [{"id": "call_bad", "name": "query_packets", "arguments": {"display_filter": "ip.addr =="}}]},
        _lead_final(),
    ]
    provider = MockProvider({"provider": "mock", "script": script})
    res = run_agent(case, reg, "Why slow?", provider, verify=False, reverify_queries=False)
    assert res["lead_parse_ok"] is True
    err_trace = [t for t in res["trace"] if t["tool"] == "query_packets"][0]
    assert err_trace["ok"] is False and "Invalid display filter" in err_trace["error"]
    assert res["verifier"]["status"] == "not_run"
    assert any("second-pass LLM Verifier was not run" in l for l in res["limitations"])


def test_http_openai_compatible_provider_end_to_end(fixtures_dir, tmp_path, tools):
    case, reg = _setup(fixtures_dir, tmp_path, tools)
    responses = [
        {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": [
            {"id": "call_http_1", "type": "function", "function": {"name": "tcp_health", "arguments": json.dumps({"stream": 0})}}]},
            "finish_reason": "tool_calls"}], "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}},
        {"choices": [{"message": {"role": "assistant", "content": _lead_final([{"id": "A-001", "title": "HTTP provider finding",
                      "severity": "high", "category": "tcp", "status": "likely", "confidence": 0.8,
                      "explanation": "Zero window on stream 0 at frames 21, 34, 36.", "frames": [21, 34, 36], "streams": [0],
                      "fields": {}, "evidence": ["Q-002"], "query_ids": ["Q-002"], "limitations": [], "recommendation": "Check receiver."}])["text"]},
            "finish_reason": "stop"}], "usage": {"prompt_tokens": 20, "completion_tokens": 30, "total_tokens": 50}},
        {"choices": [{"message": {"role": "assistant", "content": _verifier([
            {"id": "F-001", "verdict": "pass", "reason": "ok"}, {"id": "F-002", "verdict": "pass", "reason": "Q-002 supports frames."},
            {"id": "F-003", "verdict": "pass", "reason": "ok"}, {"id": "F-004", "verdict": "pass", "reason": "ok"}])["text"]},
            "finish_reason": "stop"}], "usage": {"prompt_tokens": 20, "completion_tokens": 20, "total_tokens": 40}},
    ]
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # noqa: D401
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            calls.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
            payload = responses[min(len(calls) - 1, len(responses) - 1)]
            data = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        provider = create_provider({"provider": "openai_compatible", "protocol": "chat_completions",
                                    "base_url": f"http://127.0.0.1:{port}/v1", "api_key": "test-key-123",
                                    "model": "mock-http-model", "mode": "api_key", "privacy": "internal"})
        res = run_agent(case, reg, "Why is the app slow?", provider, verify=True, reverify_queries=True)
        assert len(calls) == 3
        assert calls[0]["path"] == "/v1/chat/completions"
        assert calls[0]["auth"] == "Bearer test-key-123"
        assert any(t["function"]["name"] == "tcp_health" for t in calls[0]["body"]["tools"])
        assert res["verifier"]["status"] == "passed"
        assert "HTTP provider finding" in {f["title"] for f in res["findings"]}
        assert res["usage"].get("total_tokens") == 105
    finally:
        server.shutdown()
        server.server_close()
