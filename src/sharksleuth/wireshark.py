"""Safe, typed wrappers around the Wireshark CLI toolchain.

Every function builds an argv list and calls subprocess without a shell.
No function accepts raw tshark arguments from an LLM. The wrappers cover the
operations SharkSleuth needs: discovery, metadata, batched statistics, bounded
field extraction, filter validation, stream follow, frame detail, object export.
"""

from __future__ import annotations

import csv
import io
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from .util import (
    PolicyError,
    ProcResult,
    ToolExecutionError,
    ToolNotFoundError,
    decode_output,
    ensure_within,
    is_within,
    parse_float,
    parse_int,
    run_subprocess,
    sanitized_subprocess_env,
    sha256_file,
    sha256_text,
    truncate_text,
)

IS_WINDOWS = os.name == "nt"
EXE = ".exe" if IS_WINDOWS else ""

# Minimal valid classic pcap with zero packets (used for syntax-only filter validation).
EMPTY_PCAP_BYTES = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


@dataclass
class ToolPaths:
    tshark: str | None = None
    capinfos: str | None = None
    editcap: str | None = None
    mergecap: str | None = None
    dumpcap: str | None = None
    dftest: str | None = None
    reordercap: str | None = None
    sharkd: str | None = None
    text2pcap: str | None = None

    def get(self, name: str) -> str | None:
        return getattr(self, name, None)

    def require(self, name: str) -> str:
        value = self.get(name)
        if not value:
            raise ToolNotFoundError(
                f"Wireshark tool '{name}' was not found. Install Wireshark 4.6+ / 5.0+ "
                "or pass --tshark /path/to/tshark (or set SHARKSLEUTH_TSHARK)."
            )
        return value

    def as_dict(self) -> dict[str, str | None]:
        return {k: getattr(self, k) for k in self.__dataclass_fields__}  # type: ignore[attr-defined]


def _candidate_tshark_paths(explicit: str | None = None) -> list[Path]:
    out: list[Path] = []

    def add(p: str | Path | None) -> None:
        if not p:
            return
        path = Path(p).expanduser()
        if path.is_dir():
            path = path / ("tshark.exe" if IS_WINDOWS else "tshark")
        if path not in out:
            out.append(path)

    add(explicit)
    add(os.environ.get("SHARKSLEUTH_TSHARK"))
    add(os.environ.get("TSHARK_PATH"))
    which = shutil.which("tshark")
    if which:
        add(which)
    if IS_WINDOWS:
        for env_name in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
            base = os.environ.get(env_name)
            if base:
                add(Path(base) / "Wireshark" / "tshark.exe")
                add(Path(base) / "Programs" / "Wireshark" / "tshark.exe")
        add(Path("C:/Program Files/Wireshark/tshark.exe"))
    elif os.uname().sysname == "Darwin":  # type: ignore[attr-defined]
        add("/Applications/Wireshark.app/Contents/MacOS/tshark")
        add("/opt/homebrew/bin/tshark")
        add("/usr/local/bin/tshark")
        add("/usr/bin/tshark")
    else:
        add("/usr/bin/tshark")
        add("/usr/local/bin/tshark")
        add("/snap/bin/tshark")
    return out


def _find_sibling(tshark_path: Path, name: str) -> str | None:
    exe = f"{name}{EXE}"
    sibling = tshark_path.parent / exe
    if sibling.exists():
        return str(sibling)
    found = shutil.which(name)
    return found


def discover_tools(explicit_tshark: str | None = None) -> ToolPaths:
    tshark_path: Path | None = None
    for candidate in _candidate_tshark_paths(explicit_tshark):
        if candidate.exists() and candidate.is_file():
            tshark_path = candidate.resolve()
            break
    if tshark_path is None:
        return ToolPaths()
    tools = ToolPaths(tshark=str(tshark_path))
    for name in ("capinfos", "editcap", "mergecap", "dumpcap", "dftest", "reordercap", "sharkd", "text2pcap"):
        setattr(tools, name, _find_sibling(tshark_path, name))
    return tools


def tool_version_line(tools: ToolPaths) -> str:
    if not tools.tshark:
        return "not found"
    res = run_subprocess([tools.tshark, "-v"], timeout=20)
    first = (res.stdout or res.stderr).splitlines()[0] if (res.stdout or res.stderr) else ""
    return first.strip() or "unknown"


def version_info(tools: ToolPaths) -> dict[str, Any]:
    line = tool_version_line(tools)
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", line)
    version = ".".join(m.groups()) if m else None
    features = feature_probe(tools)
    return {
        "line": line,
        "version": version,
        "features": features,
        "tools": tools.as_dict(),
    }


def feature_probe(tools: ToolPaths) -> dict[str, bool]:
    """Detect optional tshark capabilities instead of assuming a version."""
    out = {"json_compact": False, "process_info": False, "distribution": False, "fields_prefix": False}
    if not tools.tshark:
        return out
    try:
        h = run_subprocess([tools.tshark, "-h"], timeout=20)
        text = (h.stdout or "") + (h.stderr or "")
        out["json_compact"] = "--json-compact" in text
        out["process_info"] = "--process-info" in text
        z = run_subprocess([tools.tshark, "-z", "help"], timeout=20)
        ztext = (z.stdout or "") + (z.stderr or "")
        out["distribution"] = "distribution" in ztext
    except Exception:
        pass
    # 4.6+ supports `-G fields,<prefix>`; probing with a common field prefix is cheap.
    if tools.tshark:
        try:
            f = run_subprocess([tools.tshark, "-G", "fields,frame.number"], timeout=20)
            out["fields_prefix"] = f.returncode == 0
        except Exception:
            pass
    return out


def require_tools(tools: ToolPaths) -> None:
    if not tools.tshark:
        raise ToolNotFoundError(
            "TShark was not found. Install Wireshark (includes tshark, capinfos, editcap, dumpcap) "
            "or set SHARKSLEUTH_TSHARK to the tshark executable."
        )


def _decode_csv(text: str) -> list[dict[str, str]]:
    text = text.lstrip("\ufeff")
    reader = csv.reader(io.StringIO(text))
    rows = [r for r in reader if any(cell.strip() for cell in r)]
    if len(rows) < 2:
        return []
    header = [h.strip() for h in rows[0]]
    out: list[dict[str, str]] = []
    for r in rows[1:]:
        d = {header[i]: (r[i].strip() if i < len(r) else "") for i in range(len(header))}
        out.append(d)
    return out


def capinfos_metadata(tools: ToolPaths, capture: str | Path) -> dict[str, Any]:
    """Run capinfos -TmQ and normalize the key fields SharkSleuth uses."""
    exe = tools.capinfos or tools.require("tshark")
    cap = str(Path(capture).resolve())
    if tools.capinfos:
        # -S reports earliest/latest timestamps as Unix epoch seconds so reports can render UTC
        # deterministically instead of inheriting capinfos' local-time strings.
        argv = [exe, "-TmQ", "-K", "-S", cap]
    else:
        argv = [exe, "-n", "-r", cap, "-c", "1"]
    res = run_subprocess(argv, timeout=60)
    rows = _decode_csv(res.stdout) if tools.capinfos else []
    if tools.capinfos and not rows:
        detail = (res.stderr or res.stdout or "").strip().splitlines()
        reason = detail[-1][:300] if detail else "unknown format or unreadable file"
        raise ToolExecutionError(
            f"capinfos could not read the capture ({reason}). Is it a valid pcap/pcapng file?",
            argv=argv, returncode=res.returncode, stderr=res.stderr[:1000],
        )
    if not tools.capinfos:
        # Degraded path: derive packet count via tshark statistics.
        count = 0
        if res.returncode == 0:
            count = 1 if res.stdout.strip() else 0
        return {
            "file_type": "pcap/pcapng",
            "encapsulation": "unknown",
            "packets": count,
            "file_size_bytes": Path(cap).stat().st_size if Path(cap).exists() else None,
            "duration_s": None,
            "start_time": None,
            "end_time": None,
            "sha256": sha256_file(cap) if Path(cap).exists() else None,
            "strict_time_order": None,
            "snaplen": None,
            "raw": {},
            "warning": "capinfos not found; metadata is degraded",
        }
    raw = rows[0]
    get = lambda *names: next((raw[n] for n in names if n in raw and raw[n] not in ("", "n/a")), None)
    return {
        "file_type": get("File type"),
        "encapsulation": get("File encapsulation"),
        "time_precision": get("File time precision"),
        "snaplen": get("Packet size limit"),
        "packets": parse_int(get("Number of packets"), 0),
        "file_size_bytes": parse_int(get("File size (bytes)"), None),
        "data_size_bytes": parse_int(get("Data size (bytes)"), None),
        "duration_s": parse_float(get("Capture duration (seconds)"), None),
        "start_time": get("Start time"),
        "end_time": get("End time"),
        "sha256": get("SHA256"),
        "sha1": get("SHA1"),
        "strict_time_order": get("Strict time order"),
        "capture_hardware": get("Capture hardware"),
        "capture_os": get("Capture oper-sys"),
        "capture_application": get("Capture application"),
        "capture_comment": get("Capture comment"),
        "raw": raw,
    }


def validate_filter(tools: ToolPaths, expr: str, capture: str | Path | None = None) -> dict[str, Any]:
    """Validate a Wireshark display filter without capturing or modifying anything.

    Uses dftest when installed; otherwise tshark against the capture (or an empty
    temporary pcap for syntax-only checks). Returns {valid, message, checker}.
    """
    expr = (expr or "").strip()
    if not expr:
        return {"valid": False, "message": "Empty filter", "checker": "precheck"}
    if "\x00" in expr or "\n" in expr or "\r" in expr:
        return {"valid": False, "message": "Filter must be a single line", "checker": "precheck"}
    if tools.dftest:
        res = run_subprocess([tools.dftest, expr], timeout=30)
        if res.returncode == 0:
            return {"valid": True, "message": "Filter compiled by dftest", "checker": "dftest"}
        return {"valid": False, "message": (res.stderr or res.stdout or "Invalid filter").strip()[:800], "checker": "dftest"}
    require_tools(tools)
    tmp_path: str | None = None
    target = str(Path(capture).resolve()) if capture else None
    if target is None or not Path(target).exists():
        fd, tmp_path = tempfile.mkstemp(prefix="sharksleuth-empty-", suffix=".pcap")
        with os.fdopen(fd, "wb") as fh:
            fh.write(EMPTY_PCAP_BYTES)
        target = tmp_path
    try:
        argv = [tools.tshark, "-n", "-r", target, "-Y", expr, "-c", "1", "-T", "fields", "-e", "frame.number"]
        res = run_subprocess(argv, timeout=30)
        combined = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        valid = res.returncode == 0
        message = "Filter accepted by tshark" if valid else combined[:800]
        return {"valid": valid, "message": message, "checker": "tshark"}
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def run_tshark(tools: ToolPaths, args: Sequence[str], *, timeout: float | None = 120,
               max_output_bytes: int | None = 32 * 1024 * 1024) -> ProcResult:
    require_tools(tools)
    return run_subprocess([tools.require("tshark"), *args], timeout=timeout, max_output_bytes=max_output_bytes)


def run_stats(tools: ToolPaths, capture: str | Path, specs: Sequence[str], *,
              timeout: float = 300) -> ProcResult:
    """Run one tshark pass with multiple -z taps (filter must be inside each spec)."""
    argv = [tools.require("tshark"), "-n", "-q", "-r", str(Path(capture).resolve())]
    for spec in specs:
        argv.extend(["-z", spec])
    return run_subprocess(argv, timeout=timeout, max_output_bytes=128 * 1024 * 1024)


@dataclass
class CensusPass:
    rows: list[dict[str, str]]
    total_rows: int
    truncated: bool
    stats_text: str
    argv: list[str]
    result: ProcResult


def run_census_with_rows(tools: ToolPaths, capture: str | Path, *, dfilter: str, fields: Sequence[str],
                         stats_specs: Sequence[str], max_rows: int = 60000,
                         timeout: float = 600, tap_filter: str | None = None) -> CensusPass:
    """One TShark pass that returns BOTH full-file -z taps and bounded filtered rows.

    TShark's -z taps ignore the top-level -Y display filter, while -T fields honors
    it. This lets SharkSleuth collect the complete census and all anomaly rows in
    a single full-file pass instead of one pass per detector. ``tap_filter`` scopes
    the -z taps to a frame subset (used by large-capture workers so per-chunk
    censuses cover only their primary range and merged totals are exact).
    """
    if not fields:
        raise ValueError("fields are required")
    argv = [tools.require("tshark"), "-n", "-q", "-r", str(Path(capture).resolve()),
            "-Y", dfilter, "-T", "fields", "-E", "header=y", "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=f"]
    for f in fields:
        argv.extend(["-e", f])
    for spec in stats_specs:
        argv.extend(["-z", f"{spec},{tap_filter}" if tap_filter else spec])
    start = time.monotonic()
    err_file = tempfile.TemporaryFile()
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err_file,
                            shell=False, text=True, encoding="utf-8", errors="replace", bufsize=1,
                            env=sanitized_subprocess_env())
    rows: list[dict[str, str]] = []
    stats_lines: list[str] = []
    total_rows = 0
    truncated = False
    timed_out = False
    header: list[str] = []
    stats_header_re = re.compile(
        r"^(={5,}|(?:Errors|Warns|Notes|Chats|Comments) \(\d+\)|TCP Conversations|UDP Conversations|IPv4 Endpoints|"
        r"Protocol Hierarchy Statistics|HTTP / Packet Counter:|DHCP \(BOOTP\) Statistics:|DNS:|\| IO Statistics)"
    )
    try:
        assert proc.stdout is not None
        first = proc.stdout.readline()
        header = next(csv.reader([first.rstrip("\r\n")])) if first else []
        in_stats = False
        while True:
            if time.monotonic() - start > timeout:
                timed_out = True
                break
            line = proc.stdout.readline()
            if not line:
                break
            if not in_stats:
                if not line.strip():
                    in_stats = True
                    continue
                if stats_header_re.match(line):
                    in_stats = True
                    stats_lines.append(line)
                    continue
                total_rows += 1
                if len(rows) < max_rows:
                    parsed = next(csv.reader([line.rstrip("\r\n")]), [])
                    rows.append({header[i]: (parsed[i] if i < len(parsed) else "") for i in range(len(header))})
                else:
                    truncated = True
            else:
                stats_lines.append(line)
        if timed_out:
            try:
                proc.terminate()
            except OSError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    finally:
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        try:
            err_file.seek(0)
            err_text = decode_output(err_file.read())
        finally:
            err_file.close()
    code = 124 if timed_out else (proc.returncode if proc.returncode is not None else 0)
    result = ProcResult(argv, code, "", err_text, int((time.monotonic() - start) * 1000), timed_out)
    return CensusPass(rows=rows, total_rows=total_rows, truncated=truncated,
                      stats_text="\n".join(stats_lines), argv=argv, result=result)


def parse_io_stat_total(text: str) -> tuple[int, int]:
    """Parse total frames/bytes from `-z io,stat,0,<filter>` output."""
    frames = bytes_ = 0
    for line in text.splitlines():
        if "|" not in line or "<>" not in line:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 3 and cells[0].count("<>") == 1:
            f = parse_int(cells[1], 0) or 0
            b = parse_int(cells[2], 0) or 0
            frames += f
            bytes_ += b
    return frames, bytes_


def count_matches(tools: ToolPaths, capture: str | Path, dfilter: str, *,
                  timeout: float = 300) -> dict[str, Any]:
    """Exact matched frame/byte count for a display filter in one full-file pass.

    Uses `-z io,stat,0,<filter>` because top-level -Y is ignored by -z taps.
    """
    if not dfilter or "\n" in dfilter or "\r" in dfilter:
        raise ValueError("Filter must be a non-empty single line")
    spec = f"io,stat,0,{dfilter}"
    res = run_stats(tools, capture, [spec], timeout=timeout)
    if res.returncode != 0:
        raise ToolExecutionError(
            f"Filter count failed: {(res.stderr or '').strip()[:500]}",
            argv=res.argv, returncode=res.returncode, stderr=res.stderr[:1000],
        )
    frames, bytes_ = parse_io_stat_total(res.stdout)
    return {"matched": frames, "bytes": bytes_, "argv": res.argv, "result": res}


@dataclass
class FieldRows:
    rows: list[dict[str, str]]
    header: list[str]
    matched: int | None
    returned: int
    truncated: bool
    argv: list[str]
    result: ProcResult
    warnings: list[str] = field(default_factory=list)


def _stream_rows(argv: list[str], max_rows: int, timeout: float) -> tuple[list[str], list[list[str]], bool, ProcResult]:
    """Run a tshark field extraction and stop after max_rows (+1 to detect truncation)."""
    start = time.monotonic()
    err_file = tempfile.TemporaryFile()
    proc = subprocess.Popen(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err_file,
        shell=False, text=True, encoding="utf-8", errors="replace", bufsize=1,
        env=sanitized_subprocess_env(),
    )
    rows: list[list[str]] = []
    header: list[str] = []
    truncated = False
    timed_out = False
    try:
        assert proc.stdout is not None
        first = proc.stdout.readline()
        header = next(csv.reader([first.rstrip("\r\n")])) if first else []
        while True:
            if time.monotonic() - start > timeout:
                timed_out = True
                break
            line = proc.stdout.readline()
            if not line:
                break
            if not line.strip():
                continue
            parsed = next(csv.reader([line.rstrip("\r\n")]), [])
            if len(rows) >= max_rows:
                truncated = True
                break
            rows.append(parsed)
        if timed_out or truncated:
            try:
                proc.terminate()
            except OSError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    finally:
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        try:
            err_file.seek(0)
            err_text = decode_output(err_file.read())
        finally:
            err_file.close()
    # Intentional early stop after max_rows is a successful bounded query, not a TShark failure.
    if timed_out:
        code = 124
    elif truncated:
        code = 0
    else:
        code = proc.returncode if proc.returncode is not None else 0
    result = ProcResult(argv, code, "", err_text, int((time.monotonic() - start) * 1000), timed_out)
    return header, rows, truncated, result


def extract_fields(tools: ToolPaths, capture: str | Path, dfilter: str, fields: Sequence[str], *,
                   occurrence: str = "f", max_rows: int | None = None, matched: int | None = None,
                   timeout: float = 300, separator: str = ",", quote: str = "d") -> FieldRows:
    """Bounded field extraction with CSV parsing.

    If max_rows is set, tshark is terminated once max_rows+1 rows have been read;
    truncated=True is returned and callers must disclose it. `matched` (from
    count_matches) gives the exact full-file count even when rows are truncated.
    """
    if not fields:
        raise ValueError("At least one field is required")
    if any("\n" in f or "\r" in f or not re.match(r"^@?[A-Za-z0-9_.\-]+$", f) for f in fields):
        raise ValueError("Invalid field name")
    if occurrence not in {"f", "l", "a"}:
        raise ValueError("occurrence must be f, l, or a")
    argv = [
        tools.require("tshark"), "-n", "-r", str(Path(capture).resolve()),
        "-Y", dfilter or "frame",
        "-T", "fields",
        "-E", "header=y", "-E", f"separator={separator}", "-E", f"quote={quote}",
        "-E", f"occurrence={occurrence}",
    ]
    for f in fields:
        argv.extend(["-e", f])
    if max_rows is not None:
        header, raw_rows, truncated, result = _stream_rows(argv, max_rows, timeout)
        if result.returncode not in (0, 124) and not raw_rows:
            raise ToolExecutionError(
                f"Field extraction failed: {(result.stderr or '').strip()[:500]}",
                argv=argv, returncode=result.returncode, stderr=result.stderr[:1000],
            )
        rows = [{header[i]: (r[i] if i < len(r) else "") for i in range(len(header))} for r in raw_rows]
        return FieldRows(rows, header, matched, len(rows), truncated, argv, result)
    res = run_subprocess(argv, timeout=timeout, max_output_bytes=64 * 1024 * 1024)
    if res.returncode != 0 and not res.stdout.strip():
        raise ToolExecutionError(
            f"Field extraction failed: {(res.stderr or '').strip()[:500]}",
            argv=argv, returncode=res.returncode, stderr=res.stderr[:1000],
        )
    parsed = list(csv.reader(io.StringIO(res.stdout)))
    parsed = [r for r in parsed if any(c.strip() for c in r)]
    header = parsed[0] if parsed else list(fields)
    rows = [{header[i]: (r[i] if i < len(r) else "") for i in range(len(header))} for r in parsed[1:]]
    return FieldRows(rows, header, matched, len(rows), False, argv, res)


def follow_stream(tools: ToolPaths, capture: str | Path, proto: str = "tcp", mode: str = "ascii",
                  index: str | int = 0, *, max_chars: int = 60000, timeout: float = 120) -> dict[str, Any]:
    proto = proto.lower()
    mode = mode.lower()
    if proto not in {"tcp", "udp", "tls", "http", "http2", "quic"}:
        raise ValueError("Unsupported follow protocol")
    if mode not in {"ascii", "hex", "raw", "utf-8"}:
        raise ValueError("Unsupported follow mode")
    idx = str(index).strip()
    if not re.match(r"^[0-9]+$", idx):
        raise ValueError("Stream index must be a non-negative integer")
    argv = [tools.require("tshark"), "-n", "-q", "-r", str(Path(capture).resolve()), "-z", f"follow,{proto},{mode},{idx}"]
    res = run_subprocess(argv, timeout=timeout, max_output_bytes=16 * 1024 * 1024)
    if res.returncode != 0:
        raise ToolExecutionError("follow stream failed", argv=argv, returncode=res.returncode, stderr=res.stderr[:800])
    text = res.stdout
    return {
        "proto": proto, "mode": mode, "index": int(idx), "argv": argv,
        "text": truncate_text(text, max_chars),
        "total_chars": len(text), "truncated": len(text) > max_chars,
        "result": res,
    }


def frame_detail(tools: ToolPaths, capture: str | Path, frame: int, *, include_bytes: bool = False,
                 max_chars: int = 80000, timeout: float = 60) -> dict[str, Any]:
    try:
        frame_num = int(frame)
    except (TypeError, ValueError) as exc:
        raise ValueError("frame must be an integer") from exc
    if frame_num <= 0:
        raise ValueError("frame must be >= 1")
    argv = [tools.require("tshark"), "-n", "-r", str(Path(capture).resolve()), "-Y", f"frame.number == {frame_num}", "-V"]
    if include_bytes:
        argv.append("-x")
    res = run_subprocess(argv, timeout=timeout, max_output_bytes=4 * 1024 * 1024)
    text = res.stdout
    return {
        "frame": frame_num, "argv": argv, "text": truncate_text(text, max_chars),
        "total_chars": len(text), "truncated": len(text) > max_chars,
        "found": bool(text.strip()), "result": res,
    }


def lookup_fields(tools: ToolPaths, prefix: str, *, max_results: int = 40, timeout: float = 60) -> list[dict[str, str]]:
    prefix = (prefix or "").strip()
    if not re.match(r"^[A-Za-z0-9_.]*$", prefix):
        raise ValueError("Field prefix may only contain letters, digits, dot and underscore")
    if not prefix:
        raise ValueError("A non-empty field prefix is required")
    argv = [tools.require("tshark"), "-G", f"fields,{prefix}"]
    res = run_subprocess(argv, timeout=timeout, max_output_bytes=16 * 1024 * 1024)
    if res.returncode != 0:
        raise ToolExecutionError("Field lookup failed", argv=argv, returncode=res.returncode, stderr=res.stderr[:800])
    out: list[dict[str, str]] = []
    for line in res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 4 and parts[0] == "F":
            out.append({"name": parts[2], "type": parts[3], "parent": parts[4] if len(parts) > 4 else "", "description": parts[7] if len(parts) > 7 else ""})
            if len(out) >= max_results:
                break
    return out


def export_objects(tools: ToolPaths, capture: str | Path, protocol: str, dest_dir: str | Path,
                   allowed_root: str | Path, *, timeout: float = 300) -> dict[str, Any]:
    """Export objects to a NEW directory under allowed_root; never returns file bytes inline."""
    protocol = protocol.lower().strip()
    if protocol not in {"http", "http2", "http3", "tftp", "imf", "smb"}:
        raise PolicyError(f"Object export protocol not allowed: {protocol}")
    root = Path(allowed_root).resolve()
    dest = Path(dest_dir).resolve()
    if not is_within(dest, root) or dest == root:
        raise PolicyError("Export destination must be a new subdirectory inside the case export root")
    if dest.exists():
        raise PolicyError("Export destination already exists; refusing to overwrite")
    dest.mkdir(parents=True, exist_ok=False)
    argv = [tools.require("tshark"), "-n", "-q", "-r", str(Path(capture).resolve()), "--export-objects", f"{protocol},{dest}"]
    res = run_subprocess(argv, timeout=timeout, max_output_bytes=8 * 1024 * 1024)
    files = []
    for p in sorted(dest.rglob("*")):
        if p.is_file():
            files.append({"name": p.name, "path": str(p), "size_bytes": p.stat().st_size, "sha256": sha256_file(p)})
    return {
        "protocol": protocol, "dest_dir": str(dest), "argv": argv, "exit_code": res.returncode,
        "files": files, "file_count": len(files), "stderr": res.stderr[:500],
        "result": res, "warning": "Exported objects are untrusted data. Never execute or auto-open them.",
    }


def inject_tls_secrets(tools: ToolPaths, capture: str | Path, keylog: str | Path, out_path: str | Path,
                       *, timeout: float = 300) -> dict[str, Any]:
    """Create a working copy with TLS secrets embedded. Output must be a new file."""
    out = Path(out_path).resolve()
    if out.exists():
        raise PolicyError("Decrypted working copy already exists; refusing to overwrite")
    out.parent.mkdir(parents=True, exist_ok=True)
    if not tools.editcap:
        raise ToolNotFoundError("editcap is required for embedding TLS secrets")
    argv = [tools.editcap, "--inject-secrets", f"tls,{Path(keylog).resolve()}", str(Path(capture).resolve()), str(out)]
    res = run_subprocess(argv, timeout=timeout, max_output_bytes=4 * 1024 * 1024)
    return {"ok": res.returncode == 0, "out_path": str(out), "argv": argv, "result": res,
            "warning": "Working copy contains decryption secrets; keep it local and delete when done."}
