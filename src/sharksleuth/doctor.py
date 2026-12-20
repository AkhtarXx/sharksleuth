"""Environment doctor: detect Wireshark tools, versions, permissions, config, and providers."""

from __future__ import annotations

import os
import platform
import shutil
import sys
import urllib.error
import urllib.request
from typing import Any

from . import __version__
from .config import find_config_path, load_config
from .util import ToolNotFoundError, run_subprocess
from .wireshark import discover_tools, feature_probe, tool_version_line, version_info


def _probe_local_provider(base_url: str, timeout: float = 0.6) -> tuple[bool, str]:
    """Quickly check whether a local Ollama/LM Studio OpenAI-compatible endpoint is listening."""
    if not base_url:
        return False, "no base_url configured"
    url = base_url.rstrip("/") + "/models"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 - local configured URL
            return True, f"HTTP {getattr(resp, 'status', 200)}"
    except urllib.error.HTTPError as exc:
        # Any HTTP response (even 401/404) means something is listening at the endpoint.
        return True, f"HTTP {exc.code}"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)[:120]


def run_doctor(*, tshark_path: str | None = None, config_path: str | None = None,
               check_interfaces: bool = True) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(name: str, status: str, detail: str, fix: str = "") -> None:
        checks.append({"name": name, "status": status, "detail": detail, "fix": fix})

    py_ok = sys.version_info >= (3, 11)
    add("Python", "pass" if py_ok else "fail", platform.python_version() + f" on {platform.system()} {platform.release()}",
        "" if py_ok else "Install Python 3.11 or newer.")
    tools = discover_tools(tshark_path)
    if not tools.tshark:
        add("TShark", "fail", "Not found on PATH or common install locations.",
            "Install Wireshark (includes tshark/dumpcap/capinfos/editcap), or pass --tshark /path/to/tshark, "
            "or set SHARKSLEUTH_TSHARK. Windows default: C:\\Program Files\\Wireshark\\tshark.exe")
    else:
        line = tool_version_line(tools)
        feats = feature_probe(tools)
        add("TShark", "pass", f"{line} — {tools.tshark}")
        add("TShark features", "pass",
            "json_compact={json_compact}, process_info={process_info}, distribution={distribution}, fields_prefix={fields_prefix}".format(**feats),
            "" if feats.get("json_compact") else "Wireshark 5.0+ is recommended; 4.6 works with reduced features.")
        for name in ("capinfos", "editcap", "dumpcap"):
            p = tools.get(name)
            add(name, "pass" if p else "warn", p or "Not found next to tshark / on PATH",
                "" if p else "Install the full Wireshark package; capinfos/editcap/dumpcap are needed for metadata, decryption, and capture.")
        add("dftest (optional)", "pass" if tools.dftest else "warn", tools.dftest or "Not found (filter validation falls back to tshark)",
            "" if tools.dftest else "Optional; filters are still validated by tshark against the capture or an empty pcap.")
        # Interface listing is a useful permission probe (does not start a capture).
        if check_interfaces and tools.dumpcap:
            res = run_subprocess([tools.dumpcap, "-D"], timeout=20)
            if res.returncode == 0 and res.stdout.strip():
                ifaces = [l for l in res.stdout.splitlines() if l.strip()]
                add("Capture interfaces (dumpcap -D)", "pass", f"{len(ifaces)} interface(s) listed; live capture still requires Npcap/capabilities.")
            else:
                add("Capture interfaces (dumpcap -D)", "warn", (res.stderr or res.stdout or "No interfaces listed").strip()[:300],
                    "Windows: install/start Npcap. Linux: add user to wireshark group / check dumpcap capabilities. macOS: install ChmodBPF.")
    # Config / providers
    try:
        cfg_path = find_config_path(config_path)
        config = load_config(config_path)
        profiles = config.get("profiles") or {}
        if cfg_path:
            add("Config", "pass", f"{cfg_path} — {len(profiles)} profile(s): {', '.join(sorted(profiles)) or '(none)'}")
        else:
            add("Config", "warn", "No config file found; deterministic analysis works without one.",
                "Run `sharksleuth init` to create ~/.sharksleuth/config.toml (or ./sharksleuth.toml).")
        for pname, prof in sorted(profiles.items()):
            provider = str(prof.get("provider", "")).lower()
            mode = str(prof.get("mode", "")).lower()
            env_name = str(prof.get("api_key_env") or "")
            local = provider in {"ollama", "lmstudio", "mock", "scripted"} or mode == "local"
            if local or not env_name:
                if provider in {"ollama", "lmstudio"}:
                    base_url = str(prof.get("base_url") or "").strip()
                    reachable, probe_msg = _probe_local_provider(base_url)
                    if reachable:
                        add(f"Profile: {pname}", "pass", f"{provider} / {prof.get('model', '?')} (no cloud key required; local endpoint reachable)")
                    else:
                        add(f"Profile: {pname}", "warn",
                            f"{provider} / {prof.get('model', '?')} (no cloud key required; local endpoint not reachable: {probe_msg})",
                            f"Start {provider} at {base_url or 'its default URL'} before using `sharksleuth ask --profile {pname}`, or use `--offline`.")
                else:
                    add(f"Profile: {pname}", "pass", f"{provider} / {prof.get('model', '?')} (no cloud key required)")
            elif os.environ.get(env_name):
                add(f"Profile: {pname}", "pass", f"{provider} / {prof.get('model', '?')} — {env_name} is set")
            else:
                add(f"Profile: {pname}", "warn", f"{provider} / {prof.get('model', '?')} — {env_name} is NOT set",
                    f"Set {env_name} in your environment before using `sharksleuth ask --profile {pname}`.")
    except Exception as exc:  # noqa: BLE001
        add("Config", "fail", f"Could not load config: {exc}", "Fix the TOML or run `sharksleuth init --force`.")
    summary = {
        "ok": all(c["status"] != "fail" for c in checks),
        "pass": sum(1 for c in checks if c["status"] == "pass"),
        "warn": sum(1 for c in checks if c["status"] == "warn"),
        "fail": sum(1 for c in checks if c["status"] == "fail"),
        "checks": checks,
        "tool_version": __version__,
    }
    return summary


def format_doctor(report: dict[str, Any]) -> str:
    lines = [f"SharkSleuth doctor (v{report.get('tool_version')})", "=" * 44]
    icons = {"pass": "PASS", "warn": "WARN", "fail": "FAIL"}
    for c in report["checks"]:
        lines.append(f"[{icons.get(c['status'], c['status'])}] {c['name']}: {c['detail']}")
        if c.get("fix"):
            lines.append(f"       fix: {c['fix']}")
    lines.append("-" * 44)
    lines.append(f"Result: {report['pass']} pass, {report['warn']} warn, {report['fail']} fail — "
                 + ("ready for deterministic analysis." if report["ok"] else "fix FAIL items before analyzing."))
    return "\n".join(lines)
