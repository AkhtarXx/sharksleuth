"""One-pass, full-file capture census using batched tshark -z taps.

All statistics are produced by TShark over every frame in the capture. The
parsers here only interpret TShark's stable text tables; they never decide
root cause. Target-sized row queries happen later in detectors/tools.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..case import Case
from ..util import ToolExecutionError, parse_float, parse_int, sanitize_rows
from ..wireshark import run_census_with_rows, run_stats

CENSUS_SPECS = [
    "io,phs",
    "expert",
    "conv,tcp",
    "conv,udp",
    "endpoints,ip",
    "io,stat,1",
    "dns,tree",
    "dhcp,stat",
    "http,tree",
]

# One broad, selective filter that captures every anomaly class SharkSleuth's
# deterministic detectors need. Combined with -z taps (which ignore -Y), this
# yields full-file statistics and all evidence rows in a single full-file pass.
ANOMALY_FILTER = (
    "(tcp.analysis.flags && !tcp.analysis.window_update) || tcp.flags.reset == 1 || "
    "(dns.flags.response == 1 && dns.flags.rcode != 0) || dns.time > 0.5 || dns.retransmission || "
    "(dns.flags.response == 0 && len(dns.qry.name) > 40) || "
    "tls.alert_message.desc && tls.alert_message.desc != 0 && tls.alert_message.desc != 90 || "
    "tls.handshake.type == 1 || dhcp || "
    "arp.duplicate-address-detected || arp.duplicate-address-frame || "
    "http.response.code >= 400 || http.time > 1.0 || http.authorization"
)
ANOMALY_FIELDS = [
    "frame.number", "frame.time_epoch", "frame.time_relative", "ip.src", "ip.dst",
    "tcp.srcport", "tcp.dstport", "tcp.stream",
    "tcp.analysis.retransmission", "tcp.analysis.fast_retransmission", "tcp.analysis.spurious_retransmission",
    "tcp.analysis.duplicate_ack", "tcp.analysis.zero_window", "tcp.analysis.window_full",
    "tcp.analysis.lost_segment", "tcp.analysis.out_of_order", "tcp.flags.reset", "_ws.expert.message",
    "dns.flags.response", "dns.flags.rcode", "dns.qry.name", "dns.time", "dns.retransmission", "dns.id",
    "tls.handshake.type", "tls.handshake.extensions_server_name", "tls.alert_message.level", "tls.alert_message.desc",
    "dhcp.id", "dhcp.option.dhcp", "dhcp.hw.mac_addr", "dhcp.ip.your", "dhcp.option.dhcp_server_id",
    "dhcp.option.requested_ip_address",
    "arp.src.hw_mac", "arp.src.proto_ipv4", "arp.dst.proto_ipv4", "arp.duplicate-address-frame",
    "http.request.method", "http.host", "http.request.uri", "http.response.code", "http.time", "http.request_in",
]
MAX_COMBINED_ROWS = 60000

_SIZE_UNITS = {"": 1, "b": 1, "byte": 1, "bytes": 1, "kb": 1024, "kib": 1024, "mb": 1024**2,
               "mib": 1024**2, "gb": 1024**3, "gib": 1024**3, "tb": 1024**4}


def parse_size(num: str | int | float, unit: str = "") -> int:
    try:
        n = float(str(num).replace(",", ""))
    except (TypeError, ValueError):
        return 0
    return int(n * _SIZE_UNITS.get(unit.strip().lower(), 1))


def _split_addr_port(endpoint: str) -> tuple[str, int | None]:
    endpoint = endpoint.strip()
    m = re.match(r"^\[(.+)\]:(\d+)$", endpoint)
    if m:
        return m.group(1), int(m.group(2))
    m = re.match(r"^(.+):(\d+)$", endpoint)
    if m:
        return m.group(1), int(m.group(2))
    return endpoint, None


_SECTION_HEADERS = re.compile(
    r"^(HTTP / Packet Counter:|DHCP \(BOOTP\) Statistics:|DNS:|IPv4 Endpoints|UDP Conversations|"
    r"TCP Conversations|Protocol Hierarchy Statistics|Errors \(|Warns \(|Notes \(|Chats \(|Comments \(|"
    r"\| IO Statistics)"
)


def _section(text: str, title: str) -> str:
    """Extract one tap table from batched tshark -z output (headers can arrive in any order)."""
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.strip().startswith(title):
            start = i + 1
            break
    if start is None:
        return ""
    out: list[str] = []
    for line in lines[start:]:
        s = line.strip()
        if re.match(r"^={10,}\s*$", s):
            # A banner immediately after the section title (e.g. Protocol Hierarchy) is part of it.
            if not out:
                continue
            break
        if out and _SECTION_HEADERS.match(s):
            break
        out.append(line)
    return "\n".join(out)


def _parse_protocol_hierarchy(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for line in text.splitlines():
        m = re.match(r"^(\s*)(\S+)\s+frames:\s*(\d+)\s+bytes:\s*(\d+)(?:\s+bytes/s:\s*[\d.]+)?\s*$", line)
        if not m:
            continue
        indent, proto, frames, bytes_ = m.groups()
        out.append({
            "protocol": proto,
            "frames": int(frames),
            "bytes": int(bytes_),
            "depth": len(indent.replace("\t", "  ")) // 2,
        })
    total = next((p["frames"] for p in out if p["protocol"] == "frame" and p["frames"] > 0), 0)
    if total:
        for p in out:
            p["percent"] = round(100.0 * p["frames"] / total, 2)
    else:
        for p in out:
            p["percent"] = 0.0
    return out


def _parse_expert(text: str) -> dict[str, Any]:
    counts = {"error": 0, "warn": 0, "note": 0, "chat": 0, "comment": 0}
    items: list[dict[str, Any]] = []
    severity_map = {"Errors": "error", "Warns": "warn", "Notes": "note", "Chats": "chat", "Comments": "comment"}
    current: str | None = None
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"^(Errors|Warns|Notes|Chats|Comments)\s*\((\d+)\)", s)
        if m:
            current = severity_map[m.group(1)]
            counts[current] = int(m.group(2))
            continue
        if current is None or not s or s.startswith("Frequency") or set(s) <= {"=", "-"}:
            continue
        if "Frequency" in s and "Summary" in s:
            continue
        parts = re.split(r"\s{2,}", s)
        if len(parts) >= 4 and parts[0].isdigit():
            try:
                freq = int(parts[0])
            except ValueError:
                continue
            items.append({
                "severity": current, "frequency": freq, "group": parts[1],
                "protocol": parts[2], "summary": "  ".join(parts[3:]),
            })
        elif current and not s.startswith("="):
            # Section ended when another tap header appears.
            if re.match(r"^(HTTP / Packet Counter:|DHCP \(BOOTP\) Statistics:|DNS:|IPv4 Endpoints|UDP Conversations|TCP Conversations|Protocol Hierarchy Statistics)", s):
                current = None
    items.sort(key=lambda x: (-x["frequency"], x["severity"], x["summary"]))
    return {"counts": counts, "items": items[:50]}


def _parse_conversations(text: str, kind: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    # Example row:
    # 10.0.0.10:50000  <-> 10.0.0.20:80   17 17 kB   13 819 bytes   30 18 kB   0.000000000  1.2620
    row_re = re.compile(
        r"^(\S+)\s+<->\s+(\S+)\s+(\d+)\s+(.+?)\s+(\d+)\s+(.+?)\s+(\d+)\s+(.+?)\s+([\d.]+)\s+([\d.]+)\s*$"
    )
    for line in text.splitlines():
        s = line.strip()
        m = row_re.match(s)
        if not m:
            continue
        a, b, fab, bab, fba, bba, ftot, btot, start, dur = m.groups()
        ip_a, port_a = _split_addr_port(a)
        ip_b, port_b = _split_addr_port(b)
        out.append({
            "kind": kind,
            "endpoint_a": a, "endpoint_b": b,
            "ip_a": ip_a, "port_a": port_a, "ip_b": ip_b, "port_b": port_b,
            "frames_ab": int(fab), "bytes_ab": parse_size(bab.split()[0], " ".join(bab.split()[1:])),
            "frames_ba": int(fba), "bytes_ba": parse_size(bba.split()[0], " ".join(bba.split()[1:])),
            "frames": int(ftot), "bytes": parse_size(btot.split()[0], " ".join(btot.split()[1:])),
            "start": parse_float(start, 0.0), "duration": parse_float(dur, 0.0),
        })
    out.sort(key=lambda c: (-c["bytes"], -c["frames"]))
    return out


def _parse_endpoints(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    # Example: 10.0.0.10   43  19 kB   22  1469 bytes   21  18 kB
    row_re = re.compile(r"^(\S+)\s+(\d+)\s+(.+?)\s+(\d+)\s+(.+?)\s+(\d+)\s+(.+?)\s*$")
    for line in text.splitlines():
        s = line.strip()
        m = row_re.match(s)
        if not m:
            continue
        ip, pkts, b, txp, txb, rxp, rxb = m.groups()
        if not re.match(r"^[0-9a-fA-F:.]+$", ip):
            continue
        out.append({
            "ip": ip, "packets": int(pkts),
            "bytes": parse_size(b.split()[0], " ".join(b.split()[1:])),
            "tx_packets": int(txp), "tx_bytes": parse_size(txb.split()[0], " ".join(txb.split()[1:])),
            "rx_packets": int(rxp), "rx_bytes": parse_size(rxb.split()[0], " ".join(rxb.split()[1:])),
        })
    out.sort(key=lambda e: (-e["bytes"], -e["packets"]))
    return out


def _parse_io_stats(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    row_re = re.compile(r"\|\s*([\d.]+)\s*<>\s*([\w.]+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|")
    for line in text.splitlines():
        m = row_re.search(line)
        if not m:
            continue
        start, end, frames, bytes_ = m.groups()
        out.append({"start": start, "end": end, "frames": int(frames), "bytes": int(bytes_)})
    return out


def _parse_dns(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "total_packets": 0, "queries": 0, "responses": 0, "rcodes": {}, "retransmissions": 0,
        "request_response": {"count": 0, "avg_ms": None, "min_ms": None, "max_ms": None},
    }
    rcode_names = ["No error", "Format error", "Server failure", "No such name", "Not implemented",
                   "Refused", "YXDomain", "YXRRSet", "NXRRSet", "NotAuth", "NotZone"]
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"^Total Packets\s+(\d+)", s)
        if m:
            out["total_packets"] = int(m.group(1)); continue
        m = re.match(r"^Query\s+(\d+)", s)
        if m:
            out["queries"] = int(m.group(1)); continue
        m = re.match(r"^Response\s+(\d+)", s)
        if m:
            out["responses"] = int(m.group(1)); continue
        m = re.match(r"^request-response time \(msec\)\s+(\d+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)", s)
        if m:
            out["request_response"] = {"count": int(m.group(1)), "avg_ms": float(m.group(2)),
                                       "min_ms": float(m.group(3)), "max_ms": float(m.group(4))}
            continue
        m = re.match(r"^no\. of retransmissions\s+(\d+)", s)
        if m:
            out["retransmissions"] = int(m.group(1)); continue
        for name in rcode_names:
            m = re.match(r"^" + re.escape(name) + r"\s+(\d+)\s+", s)
            if m:
                out["rcodes"][name] = int(m.group(1))
                break
    return out


def _parse_dhcp(text: str) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z][A-Za-z ]*?)\s*\|\s*(\d+)\s*\|", line.strip())
        if not m:
            continue
        name, count = m.group(1).strip(), int(m.group(2))
        if name.lower() in {"dhcp message type", "dhcp statistics"}:
            continue
        counts[name] = count
    return {"counts": counts, "total": sum(counts.values())}


def _parse_http(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {"total_packets": 0, "requests": 0, "responses": 0, "methods": {}, "status_classes": {}}
    subsection: str | None = None
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("HTTP / Packet Counter") or set(s) <= {"-", "="}:
            continue
        m = re.match(r"^(Total HTTP Packets|Other HTTP Packets|HTTP Request Packets|HTTP Response Packets)\s+(\d+)", s)
        if m:
            label, n = m.group(1), int(m.group(2))
            if label == "Total HTTP Packets":
                out["total_packets"] = n; subsection = None
            elif label == "HTTP Request Packets":
                out["requests"] = n; subsection = "req"
            elif label == "HTTP Response Packets":
                out["responses"] = n; subsection = "resp"
            else:
                subsection = None
            continue
        m = re.match(r"^([A-Za-z0-9?]+(?::\s*[A-Za-z ]+)?)\s+(\d+)\s+", s)
        if not m:
            continue
        label, n = m.group(1).strip(), int(m.group(2))
        if subsection == "req" and re.match(r"^[A-Z]+$", label):
            out["methods"][label] = n
        elif subsection == "resp" and re.match(r"^[1-5]xx:", label):
            out["status_classes"][label] = n
    return out


def parse_combined_stats(text: str) -> dict[str, Any]:
    """Parse the output of run_stats(CENSUS_SPECS)."""
    return {
        "protocol_hierarchy": _parse_protocol_hierarchy(_section(text, "Protocol Hierarchy Statistics")),
        "expert": _parse_expert(text),
        "tcp_conversations": _parse_conversations(_section(text, "TCP Conversations"), "tcp"),
        "udp_conversations": _parse_conversations(_section(text, "UDP Conversations"), "udp"),
        "ip_endpoints": _parse_endpoints(_section(text, "IPv4 Endpoints")),
        "io": _parse_io_stats(text),
        "dns": _parse_dns(_section(text, "DNS:")),
        "dhcp": _parse_dhcp(_section(text, "DHCP (BOOTP) Statistics:")),
        "http": _parse_http(_section(text, "HTTP / Packet Counter:")),
    }


def run_census(case: Case, *, timeout: float = 600, with_rows: bool = True,
               max_combined_rows: int = MAX_COMBINED_ROWS,
               tap_filter: str | None = None) -> dict[str, Any]:
    """Run one batched pass: census taps + selective anomaly rows.

    ``tap_filter`` optionally scopes the -z taps to a frame subset (large-capture
    workers use their primary frame range so merged census totals do not double-count
    overlap frames). Anomaly rows are still collected from the whole chunk.

    Returns parsed census plus private keys ``_anomaly_rows``, ``_anomaly_query_id``,
    ``_anomaly_truncated`` and ``_anomaly_total``. Callers pop the private keys before
    persisting/serializing the census.
    """
    cap = case.working_capture()
    specs = [f"{spec},{tap_filter}" if tap_filter else spec for spec in CENSUS_SPECS]
    if not with_rows:
        res = run_stats(case.tools, cap, specs, timeout=timeout)
        if res.returncode != 0:
            case.log_proc("tshark -z census", res.argv, res, summary="Census failed", error=res.stderr[:500])
            raise ToolExecutionError("Capture census failed. The file may be corrupt, truncated, or not a supported capture format.",
                                     argv=res.argv, returncode=res.returncode, stderr=res.stderr[:1500])
        parsed = parse_combined_stats(res.stdout)
        case.write_artifact("census-stats.txt", res.stdout)
        case.add_artifact_json("census.json", parsed)
        rec = case.log_proc("tshark -z census", res.argv, res, summary="Full-file census (no evidence rows)")
        case.update_manifest(census_query_id=rec.id)
        return parsed
    cp = run_census_with_rows(case.tools, cap, dfilter=ANOMALY_FILTER, fields=ANOMALY_FIELDS,
                              stats_specs=CENSUS_SPECS, max_rows=max_combined_rows, timeout=timeout,
                              tap_filter=tap_filter)
    res = cp.result
    if res.returncode != 0:
        case.log_proc("tshark census+evidence", res.argv, res, summary="Census failed", error=res.stderr[:500])
        raise ToolExecutionError(
            "Capture census failed. The file may be corrupt, truncated, or not a supported capture format.",
            argv=res.argv, returncode=res.returncode, stderr=res.stderr[:1500],
        )
    parsed = parse_combined_stats(cp.stats_text)
    case.write_artifact("census-stats.txt", cp.stats_text)
    counts = parsed["expert"]["counts"]
    summary = (
        f"Full-file census + anomaly rows: {len(parsed['protocol_hierarchy'])} protocol rows, "
        f"{len(parsed['tcp_conversations'])} TCP and {len(parsed['udp_conversations'])} UDP conversations, "
        f"expert errors={counts.get('error', 0)} warns={counts.get('warn', 0)} notes={counts.get('note', 0)}; "
        f"anomaly rows {len(cp.rows)}/{cp.total_rows}" + (" (truncated)" if cp.truncated else "")
    )
    safe_rows = sanitize_rows(cp.rows)
    rec = case.log_query(
        "tshark census+evidence", cp.argv, exit_code=res.returncode, duration_ms=res.duration_ms, stdout=cp.stats_text,
        summary=summary, matched=cp.total_rows, returned=len(cp.rows), truncated=cp.truncated, rows=safe_rows,
        actor="engine", row_cap=max_combined_rows,
        error=(res.stderr[:500] if res.returncode != 0 else None),
    )
    case.update_manifest(census_query_id=rec.id, anomaly_rows=len(cp.rows), anomaly_rows_truncated=cp.truncated)
    case.add_artifact_json("census.json", parsed)
    case.add_artifact_json("anomaly-meta.json", {"query_id": rec.id, "returned": len(cp.rows), "total": cp.total_rows,
                                                 "truncated": cp.truncated, "filter": ANOMALY_FILTER, "fields": ANOMALY_FIELDS,
                                                 "redact_values": True})
    parsed["_anomaly_rows"] = safe_rows
    parsed["_anomaly_query_id"] = rec.id
    parsed["_anomaly_truncated"] = cp.truncated
    parsed["_anomaly_total"] = cp.total_rows
    return parsed


def top_protocols(census: dict[str, Any], limit: int = 8) -> list[dict[str, Any]]:
    rows = [p for p in census.get("protocol_hierarchy", []) if p.get("protocol") != "frame"]
    return sorted(rows, key=lambda p: -p.get("frames", 0))[:limit]
