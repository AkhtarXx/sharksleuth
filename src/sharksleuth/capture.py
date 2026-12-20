"""Bounded capture broker: local dumpcap and key-only SSH remote streaming.

Live capture is explicit, bounded, and never exposed to the LLM tool surface.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any

from .util import PolicyError, SharkSleuthError, now_iso, sanitized_subprocess_env, sha256_file
from .wireshark import ToolPaths, capinfos_metadata

MAX_DURATION_S = 3600
MAX_PACKETS = 5_000_000
MAX_RING_FILES = 50
MAX_RING_SIZE_MB = 1024


def _validate_iface(iface: str) -> str:
    s = (iface or "").strip()
    if not s or len(s) > 160 or "\n" in s or "\r" in s or "\x00" in s:
        raise SharkSleuthError("Invalid interface name")
    if re.search(r"[;|&`$<>\"']", s):
        raise SharkSleuthError("Interface name contains shell-unsafe characters")
    return s


def _validate_bpf(bpf: str | None) -> str:
    s = (bpf or "").strip()
    if len(s) > 500 or "\n" in s or "\r" in s or "\x00" in s:
        raise SharkSleuthError("Capture filter must be a single line under 500 characters")
    if re.search(r"[;|&`$<>\"']", s):
        raise SharkSleuthError("Capture filter contains shell-unsafe characters; use plain BPF syntax (e.g. tcp port 443 and host 10.0.0.5)")
    if s:
        # Lightweight structural BPF check (full libpcap compilation requires an interface).
        if s.count("(") != s.count(")"):
            raise SharkSleuthError("Capture filter has unbalanced parentheses")
        if re.match(r"^(?:and|or|&&|\|\|)\b", s) or re.search(r"(?:\b(?:and|or)|\&\&|\|\|)\s*$", s):
            raise SharkSleuthError("Capture filter starts or ends with a boolean operator")
        if re.search(r"\b(?:port|host|net|proto)\s*(?:$|\b(?:and|or)\b)", s):
            raise SharkSleuthError("Capture filter is missing a value after a BPF keyword (port/host/net/proto)")
        if re.search(r"\b(?:por|hots)\b", s, re.I):
            raise SharkSleuthError("Capture filter contains an unknown BPF keyword (did you mean 'port' or 'host'?)")
    return s


def _dq(value: Any) -> str:
    """Display quoting that works in cmd.exe, PowerShell, and POSIX shells (double quotes)."""
    return '"' + str(value).replace('"', '\\"') + '"'


def _validate_remote(remote: str | None) -> str | None:
    if not remote:
        return None
    s = remote.strip()
    # User must not start with '-' (prevents ssh option injection such as -oProxyCommand=...).
    if not re.match(r"^[A-Za-z0-9_][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9._:-]*$", s):
        raise SharkSleuthError("Remote must be user@host (key-only SSH; user/host cannot start with '-', no spaces or shell characters)")
    return s


def build_capture_plan(*, interface: str, out: str | Path, duration_s: int = 30,
                       max_packets: int | None = None, bpf_filter: str | None = None,
                       ring_files: int | None = None, ring_size_mb: int | None = None,
                       snaplen: int | None = None, remote: str | None = None,
                       tools: ToolPaths | None = None) -> dict[str, Any]:
    iface = _validate_iface(interface)
    bpf = _validate_bpf(bpf_filter)
    host = _validate_remote(remote)
    if duration_s is None or not (1 <= int(duration_s) <= MAX_DURATION_S):
        raise SharkSleuthError(f"duration_s must be between 1 and {MAX_DURATION_S} seconds")
    if max_packets is not None and not (1 <= int(max_packets) <= MAX_PACKETS):
        raise SharkSleuthError(f"max_packets must be between 1 and {MAX_PACKETS}")
    if ring_files is not None and not (1 <= int(ring_files) <= MAX_RING_FILES):
        raise SharkSleuthError(f"ring_files must be between 1 and {MAX_RING_FILES}")
    if ring_size_mb is not None and not (1 <= int(ring_size_mb) <= MAX_RING_SIZE_MB):
        raise SharkSleuthError(f"ring_size_mb must be between 1 and {MAX_RING_SIZE_MB}")
    if (ring_files is None) != (ring_size_mb is None):
        raise SharkSleuthError("Ring buffer requires both ring_files and ring_size_mb")
    if ring_files and host:
        raise SharkSleuthError("Remote ring buffer is not supported in this release; use a bounded remote stream or run dumpcap locally on the sensor.")
    if snaplen is not None and not (64 <= int(snaplen) <= 262144):
        raise SharkSleuthError("snaplen must be between 64 and 262144 bytes")
    out_path = Path(out).expanduser().resolve()
    if out_path.exists():
        raise PolicyError(f"Output already exists: {out_path} (choose a new path; SharkSleuth never overwrites captures)")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    dumpcap_args = ["-i", iface]
    effective_bpf = bpf
    if host:
        effective_bpf = (f"({bpf}) and not tcp port 22") if bpf else "not tcp port 22"
    if effective_bpf:
        dumpcap_args += ["-f", effective_bpf]
    dumpcap_args += ["-q", "-a", f"duration:{int(duration_s)}"]
    if max_packets is not None:
        dumpcap_args += ["-c", str(int(max_packets))]
    if ring_files:
        dumpcap_args += ["-b", f"filesize:{int(ring_size_mb) * 1024}", "-b", f"files:{int(ring_files)}"]
    if snaplen is not None:
        dumpcap_args += ["-s", str(int(snaplen))]
    if host:
        dumpcap_args += ["-w", "-"]
        remote_cmd = "dumpcap " + " ".join(shlex.quote(a) for a in dumpcap_args)
        argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", host, remote_cmd]
        display = f"ssh {host} {_dq(remote_cmd)} > {_dq(str(out_path))}"
    else:
        if not tools or not tools.dumpcap:
            raise SharkSleuthError("dumpcap was not found; install Wireshark or pass --tshark /path/to/tshark")
        dumpcap_args += ["-w", str(out_path)]
        argv = [tools.dumpcap, *dumpcap_args]
        display = " ".join(_dq(a) if (not a or any(ch in a for ch in ' \t"&|<>^')) else a for a in argv)
    return {"interface": iface, "filter": bpf, "effective_filter": effective_bpf, "duration_s": int(duration_s),
            "max_packets": int(max_packets) if max_packets else None,
            "ring_files": int(ring_files) if ring_files else None,
            "ring_size_mb": int(ring_size_mb) if ring_size_mb else None,
            "snaplen": int(snaplen) if snaplen else None, "remote": host,
            "out": str(out_path), "argv": argv, "display_command": display,
            "limits": {"max_duration_s": MAX_DURATION_S, "max_packets": MAX_PACKETS,
                       "max_ring_files": MAX_RING_FILES, "max_ring_size_mb": MAX_RING_SIZE_MB},
            "requires_yes": True}


def execute_capture(plan: dict[str, Any], *, yes: bool = False, tools: ToolPaths | None = None) -> dict[str, Any]:
    if not yes:
        return {"executed": False, "requires_approval": True, "plan": plan,
                "message": "Capture plan prepared. Re-run with --yes to execute this bounded capture."}
    out = Path(plan["out"])
    start = time.monotonic()
    if plan.get("remote"):
        err_path = out.with_suffix(out.suffix + ".stderr.log")
        with open(out, "wb") as fout, open(err_path, "wb") as ferr:
            try:
                proc = subprocess.run(plan["argv"], stdin=subprocess.DEVNULL, stdout=fout, stderr=ferr,
                                      timeout=plan["duration_s"] + 45, shell=False, check=False,
                                      env=sanitized_subprocess_env())
                code = proc.returncode
            except subprocess.TimeoutExpired:
                code = 124
        stderr = err_path.read_text(encoding="utf-8", errors="replace")[:1000] if err_path.exists() else ""
    else:
        try:
            res = subprocess.run(plan["argv"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 timeout=plan["duration_s"] + 45, shell=False, check=False,
                                 env=sanitized_subprocess_env())
            code = res.returncode
            stderr = (res.stderr or b"").decode("utf-8", errors="replace")[:1000]
        except subprocess.TimeoutExpired as exc:
            code = 124
            raw_err = exc.stderr or b""
            stderr = (raw_err.decode("utf-8", errors="replace") if isinstance(raw_err, bytes) else str(raw_err))[:1000]
            if not stderr:
                stderr = "dumpcap timed out and was terminated"
    duration = time.monotonic() - start
    # Only return files produced by this capture: the exact output and dumpcap's
    # ring naming pattern; never unrelated prefix collisions or the stderr log.
    err_name = out.with_suffix(out.suffix + ".stderr.log").name
    candidates: list[Path] = []
    if out.exists():
        candidates.append(out)
    if plan.get("ring_files"):
        ring_re = re.compile(r"^" + re.escape(out.stem) + r"_\d{5}_\d{14}" + re.escape(out.suffix) + r"$")
        candidates.extend(p for p in out.parent.iterdir() if p.is_file() and ring_re.match(p.name))
    files = sorted({p.resolve() for p in candidates if p.is_file() and p.name != err_name and p.stat().st_size > 0})
    meta: dict[str, Any] = {}
    if files and tools and tools.capinfos:
        try:
            meta = capinfos_metadata(tools, files[0])
        except Exception:  # noqa: BLE001
            meta = {}
    return {"executed": True, "exit_code": code, "duration_s": round(duration, 2), "stderr": stderr,
            "files": [{"path": str(p), "size_bytes": p.stat().st_size, "sha256": sha256_file(p)} for p in files],
            "capture_metadata": meta, "plan": plan, "completed_at": now_iso()}
