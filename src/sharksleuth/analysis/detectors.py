"""Deterministic detectors: turn census + bounded targeted queries into findings.

Design rules:
- Counts that claim full-file coverage come from the batched census or exact
  io,stat,0 counts. Row-level evidence is bounded and marked truncated.
- Findings state what was observed, distinguish observation from inference,
  list limitations, and always cite frame numbers + query IDs.
- No finding is marked verified here; the evidence validator does that.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any

from ..case import Case
from ..models import normalize_finding
from ..util import ToolExecutionError, human_bytes, human_duration, parse_float, parse_int, sanitize_rows
from ..wireshark import count_matches, extract_fields, validate_filter

# Common TLS alert descriptions (RFC 8446 / IANA).
TLS_ALERTS = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
    40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
    44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
    47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied", 50: "decode_error",
    51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security",
    80: "internal_error", 86: "inappropriate_fallback", 90: "user_canceled",
    109: "missing_extension", 112: "unrecognized_name", 113: "bad_certificate_status_response",
    115: "unknown_psk_identity", 116: "certificate_required", 120: "no_application_protocol",
}
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
              6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE"}
DHCP_TYPES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}


def _truthy(value: Any) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes"}


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _float(value: Any, default: float | None = None) -> float | None:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return default


def _stream(value: Any) -> int | None:
    v = _int(value, -1)
    return v if v >= 0 else None


def _ep(row: dict[str, Any], side: str = "src") -> str:
    ip = row.get(f"ip.{side}", "") or ""
    port = row.get(f"tcp.{side}port", "") or ""
    return f"{ip}:{port}" if port else ip


def _bounded_query(case: Case, dfilter: str, fields: list[str], *, max_rows: int = 200,
                   timeout: float = 300, actor: str = "engine", row_cap: int = 500) -> dict[str, Any]:
    """Run a bounded field query, log it, and get exact matched count only if truncated.

    Filters passed here are engine-authored constants or validated tool inputs;
    agent-supplied arbitrary filters are validated in query_packets/validate_filter.
    """
    fr = extract_fields(case.tools, case.working_capture(), dfilter, fields, max_rows=max_rows, timeout=timeout)
    timed_out = bool(fr.result.timed_out)
    matched: int | None = None if timed_out else fr.returned
    if fr.truncated and not timed_out:
        try:
            matched = count_matches(case.tools, case.working_capture(), dfilter, timeout=timeout)["matched"]
        except ToolExecutionError:
            matched = None
    summary = f"{dfilter} → {fr.returned} row(s)" + (" (truncated)" if fr.truncated else "") + (" (TIMEOUT)" if timed_out else "")
    err = "Query timed out" if timed_out else (fr.result.stderr[:500] if fr.result.returncode != 0 else None)
    # Redact credential patterns from row values before they reach the ledger or the model.
    safe_rows = sanitize_rows(fr.rows)
    rec = case.log_query(
        "tshark -T fields", fr.argv, exit_code=fr.result.returncode, duration_ms=fr.result.duration_ms,
        stdout="", summary=summary, matched=matched, returned=fr.returned, truncated=bool(fr.truncated or timed_out),
        rows=safe_rows, actor=actor, error=err, row_cap=max(int(row_cap), int(max_rows)),
        meta={"filter": dfilter, "fields": fields, "max_rows": max_rows, "redact_values": True},
    )
    return {"rows": safe_rows, "returned": fr.returned, "truncated": bool(fr.truncated or timed_out),
            "timed_out": timed_out, "matched": matched,
            "query_id": rec.id, "argv": fr.argv, "exit_code": fr.result.returncode}


def _expert_freq(census: dict[str, Any], patterns: list[str]) -> int:
    total = 0
    for item in census.get("expert", {}).get("items", []):
        summary = item.get("summary", "")
        if any(re.search(p, summary, re.I) for p in patterns):
            total += int(item.get("frequency", 0))
    return total


def _frames(rows: list[dict[str, Any]], key: str = "frame.number", limit: int = 8) -> list[int]:
    out: list[int] = []
    for r in rows:
        n = _int(r.get(key), 0)
        if n > 0 and n not in out:
            out.append(n)
        if len(out) >= limit:
            break
    return out


def _streams(rows: list[dict[str, Any]], limit: int = 8) -> list[int]:
    out: list[int] = []
    for r in rows:
        s = _stream(r.get("tcp.stream"))
        if s is not None and s not in out:
            out.append(s)
        if len(out) >= limit:
            break
    return out


def _in_primary(row: dict[str, Any], primary: tuple[int, int] | None) -> bool:
    """True when a row's frame is inside this chunk's primary (non-overlap) range."""
    if primary is None:
        return True
    n = _int(row.get("frame.number"), -1)
    return primary[0] <= n <= primary[1]


def _primary_rows(rows: list[dict[str, Any]], primary: tuple[int, int] | None) -> list[dict[str, Any]]:
    if primary is None:
        return list(rows)
    return [r for r in rows if _in_primary(r, primary)]


def _ip(row: dict[str, Any], side: str) -> str:
    return str(row.get(f"ip.{side}", "") or "")


def _opposite_direction(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return bool(_ip(a, "src") and _ip(a, "dst") and _ip(a, "src") == _ip(b, "dst") and _ip(a, "dst") == _ip(b, "src"))


class DetectorResult:
    def __init__(self, primary: tuple[int, int] | None = None) -> None:
        self.findings: list[dict[str, Any]] = []
        self.coverage: list[dict[str, Any]] = []
        self.ruled_out: list[dict[str, Any]] = []
        self.observations: dict[str, Any] = {}
        self.primary = primary

    def add_finding(self, **kwargs: Any) -> dict[str, Any]:
        raw = dict(kwargs)
        merge_key = raw.pop("merge_key", None)
        raw.setdefault("status", "confirmed")
        raw.setdefault("confidence", 0.75)
        raw["verified"] = False
        norm = normalize_finding(raw, index=len(self.findings) + 1)
        norm["id"] = f"F-{len(self.findings) + 1:03d}"
        if merge_key:
            norm["_merge_key"] = str(merge_key)
        if norm.get("category") == "capture" and not norm.get("frames") and not norm.get("query_ids"):
            norm["_engine_structural"] = True
        self.findings.append(norm)
        return norm

    def add_coverage(self, check: str, scope: str, status: str, result: str, gap: str = "") -> None:
        self.coverage.append({"check": check, "scope": scope, "status": status, "result": result, "gap": gap})


def _one_sided_tcp(census: dict[str, Any]) -> list[dict[str, Any]]:
    """TCP conversations with >=3 frames seen in only one direction (likely asymmetric tap/SPAN)."""
    out: list[dict[str, Any]] = []
    for c in census.get("tcp_conversations", []):
        try:
            ab = int(c.get("frames_ab") or 0)
            ba = int(c.get("frames_ba") or 0)
            total = int(c.get("frames") or (ab + ba))
        except (TypeError, ValueError):
            continue
        if total >= 3 and ((ab == 0) != (ba == 0)):
            out.append(c)
    return out


def _capture_integrity_detectors(case: Case, census: dict[str, Any], res: DetectorResult) -> None:
    """Preflight: flag asymmetric TCP capture and small snaplen before blaming TCP labels."""
    meta = case.capture_meta
    convs = census.get("tcp_conversations", [])
    one_sided = _one_sided_tcp(census)
    ratio = (len(one_sided) / len(convs)) if convs else 0.0
    snaplen: int | None = None
    try:
        raw_snap = meta.get("snaplen")
        if raw_snap is not None and str(raw_snap).strip() != "":
            snaplen = int(str(raw_snap).strip())
    except (TypeError, ValueError):
        snaplen = None
    small_snaplen = bool(snaplen is not None and 0 < snaplen < 256)
    res.add_coverage(
        "Capture integrity preflight",
        "Capture metadata + TCP conversations",
        "partial" if (one_sided or small_snaplen) else "complete",
        f"TCP conversations: {len(convs)}; one-sided (>=3 frames, no reverse): {len(one_sided)}; snaplen: {snaplen if snaplen is not None else 'not recorded'}",
        ("Asymmetric capture or truncated payloads can create false retransmission/zero-window labels; verify the SPAN/tap/VLAN and snaplen before blaming the network." if (one_sided or small_snaplen) else ""),
    )
    if one_sided:
        examples = [f"{c.get('endpoint_a')} -> {c.get('endpoint_b')} ({c.get('frames_ab')} vs {c.get('frames_ba')} frames)"
                    for c in one_sided[:5]]
        severity = "high" if (len(one_sided) >= 3 and ratio >= 0.25) else "medium"
        res.add_finding(
            title=f"Asymmetric TCP capture: {len(one_sided)} flow(s) observed in only one direction",
            severity=severity, category="capture", status="likely", confidence=0.8,
            explanation=(
                f"{len(one_sided)} of {len(convs)} TCP conversation(s) ({ratio * 100:.0f}%) contain at least 3 frames in one direction "
                "and zero frames in the reverse direction. TCP requires bidirectional traffic (ACKs), so this usually means an asymmetric "
                "capture point (one-way SPAN/tap, VLAN/ECMP hashing, capture filter, or offload), not one-way TCP. Retransmission, "
                "duplicate-ACK, and zero-window labels from such flows may be capture artifacts. Examples: " + "; ".join(examples)
            ),
            frames=[], fields={"one_sided_tcp_flows": len(one_sided), "total_tcp_conversations": len(convs),
                               "one_sided_ratio": round(ratio, 3), "examples": examples},
            evidence=["census TCP conversations (frames in each direction)"], query_ids=[],
            merge_key="capture.asymmetric_tcp",
            limitations=["A few one-sided flows can be normal (half-open/attack traffic); interpret with the capture topology."],
            recommendation="Capture both directions at a symmetric point (SPAN with both TX/RX, network tap, or host capture) before trusting TCP loss/retransmission conclusions.",
        )
    if small_snaplen and snaplen is not None:
        res.add_finding(
            title=f"Small capture snaplen ({snaplen} bytes): payloads may be truncated",
            severity="medium", category="capture", status="confirmed", confidence=0.9,
            explanation=(
                f"capinfos reports a packet size limit (snaplen) of {snaplen} bytes. Frames larger than this were captured truncated, so "
                "application payload, HTTP bodies, TLS handshake details, and some protocol fields may be incomplete."
            ),
            frames=[], fields={"snaplen": snaplen}, evidence=["capinfos metadata"], query_ids=[],
            merge_key="capture.small_snaplen",
            limitations=["Header-only captures (snaplen 64-128) are sometimes intentional; payload findings will be incomplete."],
            recommendation="Re-capture with a larger snaplen (e.g. 0/262144) if application payload or TLS details are needed.",
        )


def _tcp_detectors(case: Case, census: dict[str, Any], res: DetectorResult, max_rows: int, timeout: float,
                   pf_rows: list[dict[str, Any]] | None = None, pf_qid: str | None = None, pf_trunc: bool = False) -> None:
    primary = res.primary
    one_sided_n = len(_one_sided_tcp(census))
    asym_note = (f" Capture asymmetry: {one_sided_n} TCP flow(s) are one-sided; retransmission/zero-window labels may be capture artifacts."
                 if one_sided_n else "")
    flt = "(tcp.analysis.flags && !tcp.analysis.window_update) || tcp.flags.reset == 1"
    fields = [
        "frame.number", "frame.time_epoch", "frame.time_relative", "ip.src", "ip.dst",
        "tcp.srcport", "tcp.dstport", "tcp.stream", "tcp.analysis.retransmission",
        "tcp.analysis.fast_retransmission", "tcp.analysis.spurious_retransmission",
        "tcp.analysis.duplicate_ack", "tcp.analysis.zero_window", "tcp.analysis.window_full",
        "tcp.analysis.lost_segment", "tcp.analysis.out_of_order", "tcp.flags.reset",
        "_ws.expert.message",
    ]
    if pf_rows is not None and pf_qid:
        flag_keys = ("tcp.analysis.retransmission", "tcp.analysis.fast_retransmission", "tcp.analysis.spurious_retransmission",
                     "tcp.analysis.duplicate_ack", "tcp.analysis.zero_window", "tcp.analysis.window_full",
                     "tcp.analysis.lost_segment", "tcp.analysis.out_of_order")
        rows = [r for r in pf_rows if any(_truthy(r.get(k)) for k in flag_keys) or _truthy(r.get("tcp.flags.reset"))]
        truncated, qid, matched = pf_trunc, pf_qid, len(rows)
    else:
        try:
            q = _bounded_query(case, flt, fields, max_rows=max_rows, timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            res.add_coverage("TCP flags", "All frames", "failed", "TCP analysis query failed", str(exc)[:300])
            return
        rows = q["rows"]
        truncated = q["truncated"]
        qid = q["query_id"]
        matched = q["matched"] if q["matched"] is not None else len(rows)
    # Event rows are anchored in this chunk's primary range; overlap rows remain available
    # as context (e.g. retransmissions just after a zero-window advertisement).
    event_rows = _primary_rows(rows, primary)
    if truncated:
        count_note = f"first {len(rows)} of {matched} flagged rows"
        res.add_coverage("TCP flags (zero window / retransmissions / resets)", "All frames (counts); bounded evidence rows",
                         "partial", f"{matched} flagged frames; evidence limited to {len(rows)} rows", count_note)
    else:
        res.add_coverage("TCP flags (zero window / retransmissions / resets)", "All frames", "complete",
                         f"{len(event_rows)} flagged frames / resets")

    zero_rows = [r for r in event_rows if _truthy(r.get("tcp.analysis.zero_window"))]
    retrans_rows = [r for r in event_rows if _truthy(r.get("tcp.analysis.retransmission")) or _truthy(r.get("tcp.analysis.fast_retransmission"))]
    retrans_context = [r for r in rows if _truthy(r.get("tcp.analysis.retransmission")) or _truthy(r.get("tcp.analysis.fast_retransmission"))]
    dup_rows = [r for r in event_rows if _truthy(r.get("tcp.analysis.duplicate_ack"))]
    rst_rows = [r for r in event_rows if _truthy(r.get("tcp.flags.reset"))]
    lost_rows = [r for r in event_rows if _truthy(r.get("tcp.analysis.lost_segment"))]
    lost_frames = _frames(lost_rows, limit=6)
    lost_note = (f" {len(lost_rows)} frame(s) flagged 'Previous segment not captured' "
                 f"(frame {', '.join(str(n) for n in lost_frames)}): this is a capture gap and can make "
                 "Wireshark label retransmissions that are capture artifacts." if lost_rows else "")
    res.add_coverage(
        "TCP capture gaps (previous segment not captured)", "All frames",
        "complete" if not truncated else "partial",
        f"{len(lost_rows)} frame(s) flagged 'Previous segment not captured'" if lost_rows
        else "No 'Previous segment not captured' frames flagged",
        "Capture gaps can produce retransmission/duplicate-ACK labels that are not network loss; inspect the cited frames." if lost_rows else "",
    )
    # Full-file counts from expert summary when rows were truncated.
    zero_count = len(zero_rows) if not truncated else max(len(zero_rows), _expert_freq(census, [r"Zero Window segment"]))
    retrans_count = len(retrans_rows) if not truncated else max(len(retrans_rows), _expert_freq(census, [r"suspected\) retransmission", r"suspected\) fast retransmission"]))
    rst_count = len(rst_rows) if not truncated else max(len(rst_rows), _expert_freq(census, [r"Connection reset \(RST\)", r"RST.*reset"]))
    dup_count = len(dup_rows) if not truncated else _expert_freq(census, [r"Duplicate ACK"])

    # Direction-aware same-stream zero-window + retransmission correlation: the receiver
    # advertising zero window must be the destination of the following retransmissions.
    zero_by_stream: dict[int, list[dict[str, Any]]] = defaultdict(list)
    retrans_by_stream: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for r in zero_rows:
        s = _stream(r.get("tcp.stream"))
        if s is not None:
            zero_by_stream[s].append(r)
    for r in retrans_context:
        s = _stream(r.get("tcp.stream"))
        if s is not None:
            retrans_by_stream[s].append(r)
    # Zero-window lifecycle (single-pass only; stream IDs are chunk-local in large mode):
    # find the frame that reopens the window so reports can state the stall duration.
    zero_release: dict[int, dict[str, Any]] = {}
    lifecycle_qids: list[str] = []
    if zero_rows and primary is None:
        for s in list(zero_by_stream)[:4]:
            try:
                ql = _bounded_query(
                    case, f"(tcp.stream == {s}) && (tcp.analysis.zero_window || tcp.analysis.window_update)",
                    ["frame.number", "frame.time_epoch", "tcp.stream", "ip.src", "tcp.srcport", "tcp.window_size_value",
                     "tcp.analysis.zero_window", "tcp.analysis.window_update"],
                    max_rows=min(max(max_rows * 4, 200), 800), timeout=timeout,
                )
            except Exception:  # noqa: BLE001
                continue
            if ql.get("query_id"):
                lifecycle_qids.append(ql["query_id"])
            lrows = sorted(ql.get("rows", []), key=lambda r: _int(r.get("frame.number"), 0))
            for z in sorted(zero_by_stream[s], key=lambda r: _int(r.get("frame.number"), 0)):
                zf = _int(z.get("frame.number"), 0)
                zt = _float(z.get("frame.time_epoch"))
                for r in lrows:
                    rf = _int(r.get("frame.number"), 0)
                    if rf <= zf or r.get("ip.src") != z.get("ip.src") or str(r.get("tcp.srcport")) != str(z.get("tcp.srcport")):
                        continue
                    if _truthy(r.get("tcp.analysis.zero_window")) or _int(r.get("tcp.window_size_value"), 0) <= 0:
                        continue
                    rt = _float(r.get("frame.time_epoch"))
                    if rt is not None and zt is not None:
                        zero_release[s] = {"stream": s, "first_zero_frame": zf, "release_frame": rf,
                                           "duration_s": round(max(0.0, rt - zt), 3)}
                    break
                if s in zero_release:
                    break
    zero_release_list = [zero_release[s] for s in sorted(zero_release)]
    zero_release_note = ""
    if zero_release_list:
        zero_release_note = " Window lifecycle: " + "; ".join(
            f"stream {z['stream']} zero window opened at frame {z['first_zero_frame']} and reopened at frame "
            f"{z['release_frame']} ({z['duration_s']:.3f} s later)"
            for z in zero_release_list
        ) + "."
    linked_streams: list[tuple[int, list[dict[str, Any]], list[dict[str, Any]]]] = []
    for s, zrows in zero_by_stream.items():
        used_z: list[dict[str, Any]] = []
        after_any: list[dict[str, Any]] = []
        for z in sorted(zrows, key=lambda r: _int(r.get("frame.number"), 0)):
            after = [r for r in retrans_by_stream.get(s, [])
                     if _int(r.get("frame.number"), 0) > _int(z.get("frame.number"), 0) and _opposite_direction(z, r)]
            if after:
                used_z.append(z)
                after_any.extend(after)
        if after_any:
            linked_streams.append((s, used_z, after_any))
    if linked_streams:
        frames: list[int] = []
        streams: list[int] = []
        details = []
        for s, zrows, after in linked_streams[:4]:
            streams.append(s)
            frames.extend(_frames(zrows, limit=3))
            frames.extend(_frames(after, limit=3))
            z0 = zrows[0]
            details.append(f"stream {s}: {z0.get('ip.src')}:{z0.get('tcp.srcport')} advertised zero window to "
                           f"{z0.get('ip.dst')}:{z0.get('tcp.dstport')} at frame {z0.get('frame.number')}; "
                           f"{len(after)} opposite-direction retransmission frame(s) follow")
        frames = list(dict.fromkeys(frames))[:8]
        res.add_finding(
            title="TCP zero-window with following retransmissions (likely receiver backpressure)",
            severity="high", category="tcp", status="likely", confidence=0.8,
            explanation=("A receiver advertised a TCP zero window and the peer retransmitted data afterwards. "
                         "This pattern is consistent with receiver-side backpressure (application not reading / full receive buffer), "
                         "not necessarily packet loss in the network. Confirm with receiver host metrics and the capture point. "
                         + "; ".join(details) + "." + zero_release_note),
            frames=frames, streams=streams,
            fields={"zero_window_frames": zero_count, "retransmission_frames": retrans_count,
                    "duplicate_ack_frames": dup_count, "linked_streams": streams,
                    "zero_window_release": zero_release_list},
            evidence=[f"{qid}: zero-window and opposite-direction retransmission rows on the same TCP stream(s)"]
                     + ([f"{lifecycle_qids[0]}: zero-window / window-update lifecycle rows"] if lifecycle_qids else []),
            query_ids=[qid] + lifecycle_qids, merge_key="tcp.zero_window_linked",
            limitations=["TCP analysis flags are Wireshark inferences dependent on capture point and completeness.",
                         "A zero window can be benign (e.g., a slow consumer); host-side metrics are needed for root cause."],
            recommendation="Capture on the receiver host and check application/CPU/disk while reproducing; compare with a healthy flow.",
        )
    elif set(zero_by_stream) & set(retrans_by_stream):
        overlap = sorted(set(zero_by_stream) & set(retrans_by_stream))
        zrows = [r for s in overlap for r in zero_by_stream[s]]
        rrows = [r for s in overlap for r in retrans_by_stream[s]]
        first_zero = min(_int(r.get("frame.number"), 10**12) for r in zrows)
        before = [r for r in rrows if _int(r.get("frame.number"), 0) < first_zero]
        after = [r for r in rrows if _int(r.get("frame.number"), 0) > first_zero]
        ordering = ("retransmissions precede the first zero-window advertisement" if before and not after else
                    "retransmissions and zero-window occur in both orders" if before and after else
                    "zero-window and retransmissions co-occur")
        res.add_finding(
            title="TCP flows show both retransmissions and zero-window (ordering does not prove backpressure)",
            severity="high", category="tcp", status="likely", confidence=0.72,
            explanation=("The same TCP flow(s) contain Wireshark-flagged retransmissions and receiver zero-window advertisements, "
                         f"but the retransmissions are not opposite-direction events following a zero-window advertisement. Ordering: {ordering}. "
                         "This capture alone cannot attribute the stall to a single cause: loss recovery and receiver backpressure can both be present. "
                         "Decompose the timeline and confirm with host metrics and a second capture point." + zero_release_note + lost_note + asym_note),
            frames=_frames(zrows, limit=3) + _frames(rrows, limit=3), streams=overlap[:8],
            fields={"zero_window_frames": zero_count, "retransmission_frames": retrans_count, "linked_streams": overlap[:8],
                    "zero_window_release": zero_release_list},
            evidence=[f"{qid}: same-stream zero-window and retransmission rows"]
                     + ([f"{lifecycle_qids[0]}: zero-window / window-update lifecycle rows"] if lifecycle_qids else []),
            query_ids=[qid] + lifecycle_qids,
            merge_key="tcp.zero_window_overlap",
            limitations=["TCP analysis flags are capture-point dependent; ordering alone does not prove causality."],
            recommendation="Inspect the stream timeline (zero-window, probes, retransmissions, RTT) and capture at the receiver for application/CPU evidence.",
        )
    elif zero_rows or zero_count:
        first = zero_rows[0] if zero_rows else {}
        res.add_finding(
            title=f"TCP zero-window advertised by receiver ({zero_count} frame(s))",
            severity="medium" if zero_count < 3 else "high", category="tcp", status="confirmed", confidence=0.75,
            explanation=("A TCP receiver advertised a zero receive window, telling the sender to pause. "
                         "This is often receiver application backpressure but can be normal for slow consumers. "
                         f"Example: {first.get('ip.src')}:{first.get('tcp.srcport')} → {first.get('ip.dst')}:{first.get('tcp.dstport')} "
                         f"at frame {first.get('frame.number')} on stream {first.get('tcp.stream')}." + zero_release_note),
            frames=_frames(zero_rows), streams=_streams(zero_rows),
            fields={"zero_window_frames": zero_count, "zero_window_release": zero_release_list},
            evidence=[f"{qid}: zero-window rows"]
                     + ([f"{lifecycle_qids[0]}: zero-window / window-update lifecycle rows"] if lifecycle_qids else []),
            query_ids=[qid] + lifecycle_qids, merge_key="tcp.zero_window",
            limitations=["Capture-point dependent; host metrics needed to explain why the receiver paused."],
            recommendation="Check receiver application/socket buffers and CPU during the stall; compare a healthy stream.",
        )
    if retrans_rows or retrans_count:
        top_streams = Counter(_stream(r.get("tcp.stream")) for r in retrans_rows if _stream(r.get("tcp.stream")) is not None)
        res.add_finding(
            title=f"TCP retransmissions observed ({retrans_count} frame(s))",
            severity="medium", category="tcp", status="confirmed", confidence=0.7,
            explanation=("Wireshark flagged retransmissions. Retransmissions can reflect real loss, spurious retransmissions, "
                         "delayed ACKs, or capture-point artifacts; they are not by themselves proof of network loss. "
                         "Inspect the cited frames and any co-occurring zero-window or SACK behavior." + lost_note + asym_note),
            frames=_frames(retrans_rows), streams=_streams(retrans_rows),
            fields={"retransmission_frames": retrans_count, "fast_retransmission_frames": sum(1 for r in retrans_rows if _truthy(r.get("tcp.analysis.fast_retransmission"))),
                    "duplicate_ack_frames": dup_count, "lost_segment_frames": len(lost_rows),
                    "lost_segment_sample_frames": lost_frames,
                    "top_streams": [{"stream": s, "sample_frames": c} for s, c in top_streams.most_common(5)]},
            evidence=[f"{qid}: retransmission rows"], query_ids=[qid], merge_key="tcp.retransmissions",
            limitations=["Counts beyond the sampled rows come from Wireshark expert summary and are approximate per class." if truncated else "",
                         "Retransmission labels depend on capture location; check the other side of the path."
                         + (" 'Previous segment not captured' frames indicate a capture gap; confirm before attributing loss to the network." if lost_rows else "")],
            recommendation="Compare sender-side and receiver-side captures; check zero window, SACK, RTT, and capture drops before blaming the network.",
        )
    if rst_rows or rst_count:
        # Separate resets that are simply the closing RST of a short SYN-only probe
        # (port scan / closed port) from other resets so the RST finding is not scan noise.
        excluded: list[dict[str, Any]] = []
        kept_rst = list(rst_rows)
        probe_qid: str | None = None
        rst_streams = _streams(rst_rows, 20)
        if rst_streams:
            stream_cond = " || ".join(f"tcp.stream == {s}" for s in rst_streams)
            probe_flt = f"({stream_cond}) && (tcp.flags.syn == 1 || tcp.len > 0 || tcp.flags.reset == 1)"
            try:
                qp = _bounded_query(case, probe_flt,
                                    ["frame.number", "tcp.stream", "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.reset", "tcp.len"],
                                    max_rows=min(max(max_rows * 3, 200), 600), timeout=timeout)
                probe_qid = qp["query_id"]
                by_stream: dict[int, list[dict[str, Any]]] = defaultdict(list)
                for r in qp["rows"]:
                    s = _stream(r.get("tcp.stream"))
                    if s is not None:
                        by_stream[s].append(r)
                probe_streams = set()
                for s, srows in by_stream.items():
                    has_syn_only = any(_truthy(r.get("tcp.flags.syn")) and not _truthy(r.get("tcp.flags.ack")) for r in srows)
                    has_data = any(_int(r.get("tcp.len"), 0) > 0 for r in srows)
                    if has_syn_only and not has_data:
                        probe_streams.add(s)
                excluded = [r for r in rst_rows if _stream(r.get("tcp.stream")) in probe_streams]
                kept_rst = [r for r in rst_rows if r not in excluded]
            except Exception:  # noqa: BLE001
                pass
        if kept_rst or (rst_count and not rst_rows):
            res.add_finding(
                title=f"TCP resets (RST) observed ({len(kept_rst) if not truncated else max(len(kept_rst), rst_count - len(excluded))} frame(s))",
                severity="medium", category="tcp", status="confirmed", confidence=0.75,
                explanation=("TCP RST packets were observed outside short-lived SYN-only probe flows. Resets can be normal connection refusals "
                             "or teardowns, idle timeouts, application aborts, or middlebox/load-balancer behavior; the sender and preceding frames determine the meaning."
                             + (f" {len(excluded)} additional RST frame(s) were responses within SYN-only probe flows and are excluded here." if excluded else "")),
                frames=_frames(kept_rst), streams=_streams(kept_rst),
                fields={"rst_frames": len(kept_rst) if not truncated else max(len(kept_rst), rst_count - len(excluded)),
                        "excluded_syn_probe_resets": len(excluded)},
                evidence=[f"{qid}: RST rows" + (f"; {probe_qid}: SYN-only probe context" if probe_qid else "")],
                query_ids=[qid] + ([probe_qid] if probe_qid else []), merge_key="tcp.resets",
                limitations=["RST source addresses can be spoofed by middleboxes; capture both sides when possible."],
                recommendation="Inspect the cited frames and check whether the service was listening, an idle timeout fired, or a proxy reset the flow.",
            )
        elif excluded:
            res.ruled_out.append({
                "title": "TCP resets limited to short-lived SYN-only probe flows",
                "reason": f"{len(excluded)} RST frame(s) are part of SYN-only probe conversations (port scan or closed-port refusal), not a separate reset anomaly.",
                "frames": _frames(excluded), "query_ids": [qid] + ([probe_qid] if probe_qid else []),
            })
    res.add_coverage("TCP connection failures / unanswered SYNs", "Not analyzed as a dedicated detector", "not_run",
                     "Not classified beyond SYN fan-out and scan-reset correlation",
                     "Unanswered SYNs and refused connections outside fan-out patterns are not reported as a separate finding; inspect SYN/RST rows with query_packets.")


def _dns_detectors(case: Case, census: dict[str, Any], res: DetectorResult, max_rows: int, timeout: float,
                   pf_rows: list[dict[str, Any]] | None = None, pf_qid: str | None = None, pf_trunc: bool = False) -> None:
    dns = census.get("dns", {})
    total = int(dns.get("total_packets", 0))
    if total <= 0:
        res.add_coverage("DNS analysis", "All frames", "not_applicable", "No DNS packets observed")
        return
    flt = ("(dns.flags.response == 1 && dns.flags.rcode != 0) || dns.time > 0.5 || dns.retransmission || "
           "(dns.flags.response == 0 && len(dns.qry.name) > 40)")
    fields = ["frame.number", "frame.time_epoch", "frame.time_relative", "ip.src", "ip.dst",
              "dns.flags.response", "dns.flags.rcode", "dns.qry.name", "dns.time", "dns.retransmission", "dns.id"]
    if pf_rows is not None and pf_qid:
        rows = [r for r in pf_rows if r.get("dns.id") or r.get("dns.qry.name") or r.get("dns.time") or _truthy(r.get("dns.retransmission"))]
        qid, truncated = pf_qid, pf_trunc
        q = {"matched": len(rows)}
    else:
        try:
            q = _bounded_query(case, flt, fields, max_rows=max_rows, timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            res.add_coverage("DNS analysis", "All frames", "failed", "DNS anomaly query failed", str(exc)[:300])
            return
        rows, qid, truncated = q["rows"], q["query_id"], q["truncated"]
    rr = dns.get("request_response", {})
    primary = res.primary
    event_rows = _primary_rows(rows, primary)
    err_rows = [r for r in event_rows if _truthy(r.get("dns.flags.response")) and _int(r.get("dns.flags.rcode"), 0) != 0]
    retrans_rows = [r for r in event_rows if _truthy(r.get("dns.retransmission"))]
    # Retransmission context can live in the overlap head/tail (e.g. retransmission at the last
    # frame of chunk 0, response at the first frame of chunk 1). Use all chunk rows to recognise
    # retry-delayed responses so chunk 1 does not misclassify them as slow resolver responses.
    all_retrans_rows = [r for r in rows if _truthy(r.get("dns.retransmission"))]
    retrans_ids = {r.get("dns.id") for r in all_retrans_rows if r.get("dns.id")}
    retrans_first_frame = {r.get("dns.id"): _int(r.get("frame.number"), 10**12) for r in all_retrans_rows if r.get("dns.id")}
    slow_all = [r for r in rows if (parse_float(r.get("dns.time"), 0.0) or 0.0) > 0.5]
    # A response to a retransmitted query measures the retry timer, not resolver latency.
    retry_delayed_rows = [r for r in slow_all if _truthy(r.get("dns.flags.response")) and r.get("dns.id") in retrans_ids
                          and _int(r.get("frame.number"), 0) > retrans_first_frame.get(r.get("dns.id"), 10**12)]
    retry_frames = {id(r) for r in retry_delayed_rows}
    slow_rows = [r for r in event_rows if (parse_float(r.get("dns.time"), 0.0) or 0.0) > 0.5 and id(r) not in retry_frames]
    long_rows = [r for r in event_rows if not _truthy(r.get("dns.flags.response")) and len(r.get("dns.qry.name", "") or "") > 40]
    retrans_count = len(retrans_rows) if not truncated else max(len(retrans_rows), int(dns.get("retransmissions", 0) or 0))
    res.add_coverage("DNS analysis", "All frames (census) + bounded anomaly rows",
                     "partial" if truncated else "complete",
                     f"{total} DNS packets; {dns.get('queries', 0)} queries / {dns.get('responses', 0)} responses; "
                     f"retransmissions={retrans_count}; max response {rr.get('max_ms')} ms",
                     f"Anomaly rows truncated to {len(rows)} of {q['matched']} matches. DoH/DoT is not visible as DNS." if truncated else
                     "DoH/DoT (encrypted DNS) is not visible as DNS.")
    res.add_coverage("DNS unanswered queries / timeouts", "Not analyzed as a dedicated detector", "not_run",
                     "Unmatched queries are not classified beyond retransmission evidence",
                     "Queries that never received a response are not reliably distinguished from capture gaps in this release; compare query/response counts and inspect client-side traffic for specific names.")

    if err_rows:
        rcode_counts = Counter(_int(r.get("dns.flags.rcode"), 0) for r in err_rows)
        names = [r.get("dns.qry.name") for r in err_rows if r.get("dns.qry.name")]
        rcode_total = sum(rcode_counts.values())
        res.add_finding(
            title=f"DNS error responses observed ({len(err_rows)} sampled; {rcode_total} rcode packets in sample)",
            severity="medium", category="dns", status="confirmed", confidence=0.85,
            explanation=("DNS responses with non-zero rcodes were observed. NXDOMAIN means the name does not exist (or a search suffix is wrong); "
                         "SERVFAIL points to resolver/upstream/DNSSEC trouble; REFUSED points to policy/ACL. "
                         "Top names: " + ", ".join(names[:6]) + ("…" if len(names) > 6 else "")),
            frames=_frames(err_rows), fields={"rcode_counts": {DNS_RCODES.get(k, str(k)): v for k, v in rcode_counts.items()},
                                              "sample_names": names[:10], "error_rows": len(err_rows)},
            evidence=[f"{qid}: DNS error response rows"], query_ids=[qid], merge_key="dns.errors",
            limitations=["A missing response in this capture can also be a capture gap; DNS over HTTPS/TLS is not visible here."],
            recommendation="Confirm the resolver answer and search domains; check resolver logs for SERVFAIL/REFUSED.",
        )
    if slow_rows:
        times = [parse_float(r.get("dns.time"), 0.0) or 0.0 for r in slow_rows]
        res.add_finding(
            title=f"Slow DNS responses > 0.5 s ({len(slow_rows)} sampled)",
            severity="medium", category="dns", status="confirmed", confidence=0.8,
            explanation=(f"DNS response times above 0.5 s were observed (sample max {max(times):.3f} s; example frame(s): "
                         f"{', '.join(str(n) for n in _frames(slow_rows, limit=5))}). "
                         "Responses to retransmitted queries are excluded here because their dns.time includes the retry timer. "
                         "If the delay aligns with the user-visible symptom, DNS resolution is a contributing component."),
            frames=_frames(slow_rows),
            fields={"sample_max_s": round(max(times), 3), "slow_rows": len(slow_rows), "names": [r.get("dns.qry.name") for r in slow_rows[:8]]},
            evidence=[f"{qid}: slow DNS rows"], query_ids=[qid], merge_key="dns.slow",
            limitations=["`dns.time` is computed from matched request/response pairs; cache hits produce no DNS packets."],
            recommendation="Compare against the resolver's own timing and test an alternate resolver; check for retries.",
        )
    if retrans_rows:
        count = retrans_count
        extra = ""
        if retry_delayed_rows:
            extra = (" Responses to retransmitted queries arrived after the retry: "
                     + ", ".join(f"frame {r.get('frame.number')} ({r.get('dns.time')} s from original query)" for r in retry_delayed_rows[:4])
                     + ". These are excluded from the slow-resolver finding because the delay includes the retry timer.")
        res.add_finding(
            title=f"DNS query retransmissions observed ({count})",
            severity="low", category="dns", status="confirmed", confidence=0.8,
            explanation=("DNS queries were retransmitted, indicating the client did not receive a timely response (or the response was lost)." + extra),
            frames=_frames(retrans_rows + retry_delayed_rows),
            fields={"retransmissions": count, "names": [r.get("dns.qry.name") for r in retrans_rows[:8]],
                    "retry_delayed_responses": [{"frame": r.get("frame.number"), "name": r.get("dns.qry.name"), "dns_time_s": r.get("dns.time")} for r in retry_delayed_rows[:8]]},
            evidence=[f"{qid}: DNS retransmission rows"], query_ids=[qid], merge_key="dns.retrans",
            limitations=["Can reflect resolver/path loss or a capture that missed the response."],
            recommendation="Capture at the resolver to split client-side from upstream delay/loss.",
        )
    if long_rows:
        names = [r.get("dns.qry.name", "") for r in long_rows if r.get("dns.qry.name")]
        bases = Counter(".".join(n.split(".")[-2:]) for n in names)
        res.add_finding(
            title=f"Unusually long DNS query names observed ({len(long_rows)} sampled)",
            severity="low", category="security", status="unresolved", confidence=0.45,
            explanation=("DNS queries longer than 40 characters were observed. Long names are often legitimate (CDNs, DKIM, telemetry) "
                         "but are also a weak indicator worth correlating with query volume and entropy for DNS tunneling. "
                         "Top base domains: " + ", ".join(f"{b} ({c})" for b, c in bases.most_common(5))),
            frames=_frames(long_rows),
            fields={"sample_names": names[:10], "base_domains": dict(bases.most_common(8)), "long_rows": len(long_rows)},
            evidence=[f"{qid}: long DNS query rows"], query_ids=[qid], merge_key="dns.long",
            limitations=["Not proof of tunneling; needs baseline/volume analysis and resolver logs."],
            recommendation="Check query volume per domain/client and whether the domain is expected in your environment.",
        )
    if not (err_rows or slow_rows or retrans_rows or long_rows):
        res.ruled_out.append({"title": "No DNS error/slow/retransmission/long-name anomalies in sampled rows",
                              "reason": "Full-file census shows no retransmissions; targeted query returned no anomaly rows.",
                              "frames": [], "query_ids": [qid]})


def _tls_detectors(case: Case, census: dict[str, Any], res: DetectorResult, max_rows: int, timeout: float,
                   pf_rows: list[dict[str, Any]] | None = None, pf_qid: str | None = None, pf_trunc: bool = False) -> None:
    tls_frames = sum(int(p.get("frames", 0)) for p in census.get("protocol_hierarchy", []) if p.get("protocol") == "tls")
    quic_frames = sum(int(p.get("frames", 0)) for p in census.get("protocol_hierarchy", []) if p.get("protocol") == "quic")
    decrypted = bool((case.manifest.get("decryption") or {}).get("enabled"))
    if tls_frames <= 0:
        if quic_frames:
            res.add_coverage("TLS analysis", "All frames", "partial", f"No TCP TLS; {quic_frames} QUIC frames present",
                             "QUIC/HTTP3 payload is not inspected by the TLS detectors in this release.")
        else:
            res.add_coverage("TLS analysis", "All frames", "not_applicable", "No TLS frames observed")
        return
    benign_alerts = {0, 90}  # close_notify / user_canceled are routine teardown alerts
    primary = res.primary
    if pf_rows is not None and pf_qid:
        hello_rows = [r for r in pf_rows if _int(r.get("tls.handshake.type"), -1) == 1]
        all_alert_rows = [r for r in pf_rows if r.get("tls.alert_message.desc") not in (None, "")
                          and _int(r.get("tls.alert_message.desc"), -1) not in benign_alerts]
        aqid = hqid = pf_qid
        a_trunc = h_trunc = pf_trunc
        alert_rows = _primary_rows(all_alert_rows, primary)
        alert_total = len(alert_rows) if not pf_trunc else len(all_alert_rows)
        hello_total = len(_primary_rows(hello_rows, primary)) if not pf_trunc else len(hello_rows)
    else:
        # Alerts and ClientHellos are queried separately: many ClientHellos must never hide rare alerts.
        alert_filter = "tls.alert_message.desc && tls.alert_message.desc != 0 && tls.alert_message.desc != 90"
        try:
            qa = _bounded_query(case, alert_filter,
                                ["frame.number", "frame.time_epoch", "frame.time_relative", "ip.src", "ip.dst",
                                 "tcp.stream", "tls.alert_message.level", "tls.alert_message.desc"],
                                max_rows=max_rows, timeout=timeout)
            qh = _bounded_query(case, "tls.handshake.type == 1",
                                ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.stream",
                                 "tls.handshake.extensions_server_name"],
                                max_rows=max_rows, timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            res.add_coverage("TLS analysis", "All frames", "failed", "TLS visibility query failed", str(exc)[:300])
            return
        all_alert_rows, aqid, a_trunc = qa["rows"], qa["query_id"], qa["truncated"]
        hello_rows, hqid, h_trunc = qh["rows"], qh["query_id"], qh["truncated"]
        alert_rows = _primary_rows(all_alert_rows, primary)
        alert_total = len(alert_rows) if not a_trunc else (qa["matched"] if qa["matched"] is not None else len(all_alert_rows))
        hello_total = qh["matched"] if qh["matched"] is not None else len(hello_rows)
    hello_by_stream: dict[int, dict[str, Any]] = {}
    for r in hello_rows:
        s = _stream(r.get("tcp.stream"))
        if s is not None and s not in hello_by_stream:
            hello_by_stream[s] = r
    snis = sorted({r.get("tls.handshake.extensions_server_name") for r in hello_rows if r.get("tls.handshake.extensions_server_name")})
    res.observations["tls"] = {"frames": tls_frames, "client_hellos_total": hello_total, "client_hellos_sampled": len(hello_rows),
                               "snis": snis[:30], "alerts_total": alert_total, "alerts_sampled": len(alert_rows),
                               "decryption_enabled": decrypted}

    if alert_rows:
        desc_counts: Counter[int] = Counter(_int(r.get("tls.alert_message.desc"), -1) for r in alert_rows)
        alert_details: list[dict[str, Any]] = []
        for r in alert_rows[:20]:
            s = _stream(r.get("tcp.stream"))
            hello = hello_by_stream.get(s) if s is not None else None
            sni = (hello or {}).get("tls.handshake.extensions_server_name", "") or ""
            direction = "unknown"
            if hello:
                direction = "client_to_server" if _ip(r, "src") == _ip(hello, "src") else "server_to_client"
            alert_details.append({
                "frame": r.get("frame.number"), "desc": _int(r.get("tls.alert_message.desc"), -1),
                "alert": TLS_ALERTS.get(_int(r.get("tls.alert_message.desc"), -1), "unknown"),
                "level": r.get("tls.alert_message.level", ""), "stream": s, "sni": sni, "direction": direction,
                "src": _ep(r, "src"), "dst": _ep(r, "dst"),
            })
        labels = []
        for code, n in desc_counts.most_common():
            labels.append(f"{TLS_ALERTS.get(code, f'code {code}')} ({n})")
        joined = []
        for d in alert_details[:6]:
            joined.append(f"{d['alert']} (desc {d['desc']}) {d['direction']}"
                          + (f" SNI={d['sni']}" if d["sni"] else " SNI=unknown")
                          + f" frame {d['frame']}")
        res.add_finding(
            title=f"TLS alerts observed ({alert_total} total; {', '.join(labels[:4])})",
            severity="high" if any(c in {40, 42, 46, 48, 70, 112, 116} for c in desc_counts) else "medium",
            category="tls", status="confirmed", confidence=0.85, streams=_streams(alert_rows),
            explanation=("Non-benign TLS alert records were observed (routine close_notify/user_canceled alerts are excluded). "
                         + ", ".join(f"{TLS_ALERTS.get(c, 'code ' + str(c))} (desc {c}) x{n}" for c, n in desc_counts.most_common(5)) +
                         ". Alerts such as handshake_failure, unknown_ca, or bad_certificate usually point to a version/cipher/trust-chain/hostname issue; "
                         "the alert sender, SNI, and stage matter. Observed: " + "; ".join(joined) +
                         ". TLS 1.3 encrypts many alerts, so absence of alerts is not proof of health."),
            frames=_frames(alert_rows),
            fields={"alert_counts": {TLS_ALERTS.get(c, str(c)): n for c, n in desc_counts.items()},
                    "alerts_total": alert_total, "snis_sampled": snis[:10], "alert_details": alert_details},
            evidence=[f"{aqid}: TLS alert rows (separate query, never hidden by ClientHello sampling)"
                      + (f"; {hqid}: ClientHello SNI context" if hqid != aqid else "")],
            query_ids=[aqid] + ([hqid] if hqid != aqid else []), merge_key="tls.alerts",
            limitations=["`handshake_failure` does not name the exact parameter; compare with a known-good ClientHello to the same server.",
                         "Encrypted TLS 1.3 alerts may not be visible."] + (["Alert evidence rows were truncated; counts beyond the sample may exist."] if a_trunc else []),
            recommendation="Inspect the cited frames (alert sender, SNI, offered/selected version/cipher) and compare with a known-good connection.",
        )
    # Coverage / gaps for TLS.
    tls_partial = bool(a_trunc or h_trunc)
    if decrypted:
        dec_info = case.manifest.get("decryption") or {}
        dec_verified = bool(dec_info.get("decryption_verified"))
        plaintext_n = int(dec_info.get("plaintext_frames") or 0)
        matched_n = int(dec_info.get("matched_client_randoms") or 0)
        # Never claim decryption coverage from unrelated cleartext HTTP elsewhere in the capture:
        # require a verified keylog match AND decoded TLS plaintext stored by prepare_decrypted/assess_decryption.
        tls_ok = dec_verified and plaintext_n > 0
        if tls_ok:
            res.add_coverage("TLS analysis", "All frames (census) + separate alert and ClientHello queries",
                             "complete" if not tls_partial else "partial",
                             f"{tls_frames} TLS frames; {hello_total} ClientHello(s) ({len(hello_rows)} sampled); {alert_total} non-benign alert(s) ({len(alert_rows)} sampled); "
                             f"decryption verified (matched randoms={matched_n}, decoded plaintext frames={plaintext_n})",
                             "Some TLS flows may remain undecrypted; verify with the TLS readiness check.")
        else:
            res.add_coverage("TLS analysis", "All frames (census) + separate alert and ClientHello queries", "partial",
                             f"{tls_frames} TLS frames; {hello_total} ClientHello(s) ({len(hello_rows)} sampled); {alert_total} non-benign alert(s) ({len(alert_rows)} sampled); "
                             f"decryption working copy enabled but NOT verified (matched randoms={matched_n}, decoded plaintext frames={plaintext_n})",
                             "Decryption could not be verified (keylog did not match sampled ClientHellos or no plaintext TLS HTTP was decoded). "
                             "Unrelated cleartext HTTP is not counted as decrypted TLS; run `sharksleuth tls check --keylog` for details.")
    else:
        res.add_coverage("TLS analysis", "All frames (census) + separate alert and ClientHello queries", "partial",
                         f"{tls_frames} TLS frames; {hello_total} ClientHello(s) ({len(hello_rows)} sampled); {alert_total} non-benign alert(s) ({len(alert_rows)} sampled); SNIs sample: {', '.join(snis[:5]) or '(none)'}",
                         "TLS payload is encrypted and was not decrypted. No plaintext HTTP/DNS conclusions are drawn for encrypted flows. Use --keylog to decrypt.")


def _dhcp_arp_detectors(case: Case, census: dict[str, Any], res: DetectorResult, max_rows: int, timeout: float,
                        pf_rows: list[dict[str, Any]] | None = None, pf_qid: str | None = None, pf_trunc: bool = False) -> None:
    dhcp = census.get("dhcp", {})
    total_dhcp = int(dhcp.get("total", 0) or 0)
    primary = res.primary
    if total_dhcp > 0:
        fields = ["frame.number", "frame.time_epoch", "frame.time_relative", "ip.src", "ip.dst",
                  "dhcp.id", "dhcp.option.dhcp", "dhcp.hw.mac_addr", "dhcp.ip.your", "dhcp.option.dhcp_server_id",
                  "dhcp.option.requested_ip_address"]
        if pf_rows is not None and pf_qid:
            rows = [r for r in pf_rows if r.get("dhcp.id") or r.get("dhcp.option.dhcp")]
            qid, truncated, q = pf_qid, pf_trunc, {"matched": len(rows)}
        else:
            try:
                q = _bounded_query(case, "dhcp", fields, max_rows=min(max_rows * 10, 2000), timeout=timeout)
            except Exception as exc:  # noqa: BLE001
                res.add_coverage("DHCP/ARP analysis", "All frames", "failed", "DHCP query failed", str(exc)[:300])
                q = None
            if q:
                rows, qid, truncated = q["rows"], q["query_id"], q["truncated"]
        if q:
            if "rows" not in locals():
                rows = []
            # All rows (including overlap context) are used to reconstruct a transaction;
            # findings are anchored to the primary range so adjacent chunks do not duplicate.
            by_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for r in rows:
                by_id[r.get("dhcp.id") or "unknown"].append(r)
            nak_tx, incomplete = [], defaultdict(list)
            for txid, txrows in by_id.items():
                types = {_int(r.get("dhcp.option.dhcp"), -1) for r in txrows}
                if 6 in types:
                    nak_anchor = any(_in_primary(r, primary) for r in txrows if _int(r.get("dhcp.option.dhcp"), -1) == 6)
                    if nak_anchor:
                        nak_tx.append((txid, txrows))
                elif 1 in types and not (types & {2, 5, 6}):
                    first = min(txrows, key=lambda r: _int(r.get("frame.number"), 0))
                    if _in_primary(first, primary):
                        incomplete["Discover without Offer/ACK"].append((txid, txrows))
                elif 2 in types and not (types & {3, 5, 6}):
                    first = min(txrows, key=lambda r: _int(r.get("frame.number"), 0))
                    if _in_primary(first, primary):
                        incomplete["Offer without Request/ACK"].append((txid, txrows))
                elif 3 in types and not (types & {5, 6}):
                    first = min(txrows, key=lambda r: _int(r.get("frame.number"), 0))
                    if _in_primary(first, primary):
                        incomplete["Request without ACK/NAK"].append((txid, txrows))
            if nak_tx:
                frames: list[int] = []
                macs, servers, offered_ips, requested_ips, nak_frames = set(), set(), set(), set(), []
                for txid, txrows in nak_tx[:8]:
                    naks = [r for r in txrows if _int(r.get("dhcp.option.dhcp"), -1) == 6]
                    # Cite the NAK frame(s) first, then context frames (Discover/Offer/Request).
                    frames.extend(_frames(naks, limit=2))
                    nak_frames.extend(_frames(naks, limit=2))
                    frames.extend(_frames(txrows, limit=4))
                    for r in txrows:
                        msg = _int(r.get("dhcp.option.dhcp"), -1)
                        if r.get("dhcp.hw.mac_addr"):
                            macs.add(r["dhcp.hw.mac_addr"])
                        if r.get("dhcp.option.dhcp_server_id"):
                            servers.add(r["dhcp.option.dhcp_server_id"])
                        unspecified = {"", "0.0.0.0", "::", "::0"}
                        if msg == 2 and r.get("dhcp.ip.your") not in unspecified:
                            offered_ips.add(r["dhcp.ip.your"])
                        if r.get("dhcp.option.requested_ip_address") not in unspecified:
                            requested_ips.add(r["dhcp.option.requested_ip_address"])
                        if msg == 3 and r.get("dhcp.ip.your") not in unspecified:
                            requested_ips.add(r["dhcp.ip.your"])
                res.add_finding(
                    title=f"DHCP NAK observed ({len(nak_tx)} transaction(s){' in sample' if truncated else ''})",
                    severity="high", category="dhcp", status="confirmed", confidence=0.9,
                    explanation=("A DHCP server refused a client's requested address with a NAK. The client normally restarts discovery. "
                                 f"Client MAC(s): {', '.join(sorted(macs)) or 'unknown'}; server(s): {', '.join(sorted(servers)) or 'unknown'}; "
                                 f"offered IP(s): {', '.join(sorted(offered_ips)) or 'unknown'}; requested IP(s): {', '.join(sorted(requested_ips)) or 'unknown'}; "
                                 f"NAK frame(s): {', '.join(str(n) for n in nak_frames) or 'see cited rows'}. "
                                 "Common causes: client moved subnets, address already in use, scope/policy mismatch."),
                    frames=list(dict.fromkeys(frames))[:8],
                    fields={"nak_transactions": len(nak_tx), "client_macs": sorted(macs), "server_ids": sorted(servers),
                            "offered_ips": sorted(offered_ips), "requested_ips": sorted(requested_ips),
                            "nak_frames": sorted(set(nak_frames))},
                    evidence=[f"{qid}: DHCP rows; message type 6 (NAK) with transaction context"], query_ids=[qid],
                    merge_key="dhcp.nak",
                    limitations=["Capture point may miss relayed/unicast messages; check server scope logs."],
                    recommendation="Check the DHCP scope/lease state for the requested address and whether the client is on the expected VLAN/subnet.",
                )
            for stage, txs in incomplete.items():
                if not txs:
                    continue
                frames = []
                macs = set()
                for txid, txrows in txs[:8]:
                    frames.extend(_frames(txrows, limit=4))
                    for r in txrows:
                        if r.get("dhcp.hw.mac_addr"):
                            macs.add(r["dhcp.hw.mac_addr"])
                res.add_finding(
                    title=f"Incomplete DHCP transaction: {stage} ({len(txs)}{' in sample' if truncated else ''})",
                    severity="medium", category="dhcp", status="likely", confidence=0.65,
                    explanation=(f"DHCP transaction(s) did not contain the expected later messages ({stage}). "
                                 "If the capture point can see both client and server, this indicates a relay/server/scope issue or client behavior; "
                                 "if not, the missing messages may simply not cross the capture point."),
                    frames=list(dict.fromkeys(frames))[:8],
                    fields={"transactions": len(txs), "client_macs": sorted(macs), "stage": stage},
                    evidence=[f"{qid}: DHCP rows grouped by dhcp.id"], query_ids=[qid],
                    merge_key=f"dhcp.incomplete:{stage}",
                    limitations=["A capture on only the client side may miss relayed/unicast replies; start capture before boot/renew."],
                    recommendation="Capture on the client access port or mirror, and check relay (giaddr), VLAN, and DHCP scope/server logs.",
                )
            res.add_coverage("DHCP/ARP analysis", "All frames (census) + DHCP rows", "partial" if truncated else "complete",
                             f"{total_dhcp} DHCP packets; {len(by_id)} transaction(s) in sample; "
                             f"NAK={dhcp.get('counts', {}).get('NAK', 0)} ACK={dhcp.get('counts', {}).get('ACK', 0)}",
                             f"DHCP rows truncated to {len(rows)} of {q['matched']} packets; transaction analysis is sample-based." if truncated else "")
    else:
        res.add_coverage("DHCP analysis", "All frames", "not_applicable", "No DHCP packets observed")

    # ARP duplicate-address conflict: only query when expert summary indicates it.
    arp_dup_expert = _expert_freq(census, [r"Duplicate IP address", r"Duplicate address", r"ARP.*duplicate"])
    if arp_dup_expert > 0:
        fields = ["frame.number", "frame.time_epoch", "ip.src", "arp.src.hw_mac", "arp.src.proto_ipv4",
                  "arp.dst.proto_ipv4", "arp.duplicate-address-frame", "_ws.expert.message"]
        try:
            if pf_rows is not None and pf_qid:
                dup_rows = [r for r in pf_rows if r.get("arp.src.hw_mac") or r.get("arp.src.proto_ipv4")]
                qid, q = pf_qid, {"truncated": pf_trunc}
            else:
                q = _bounded_query(case, "arp.duplicate-address-detected || arp.duplicate-address-frame", fields,
                                   max_rows=max_rows, timeout=timeout)
                dup_rows, qid = q["rows"], q["query_id"]
            # Anchor duplicate detections in the primary range (large-capture overlap safety).
            anchored_dups = _primary_rows(dup_rows, primary)
            ips = sorted({r.get("arp.src.proto_ipv4") for r in anchored_dups if r.get("arp.src.proto_ipv4")})
            if anchored_dups:
                # Cite the duplicate frame(s) AND the earlier conflicting claim frame(s) referenced by
                # Wireshark's arp.duplicate-address-frame field (plus the other MACs' claim frames).
                conflict_frames: set[int] = set()
                for r in anchored_dups:
                    n = _int(r.get("frame.number"), 0)
                    if n > 0:
                        conflict_frames.add(n)
                    earlier = _int(r.get("arp.duplicate-address-frame"), 0)
                    if earlier > 0:
                        conflict_frames.add(earlier)
                claim_rows: list[dict[str, Any]] = []
                claim_qid: str | None = None
                if conflict_frames:
                    try:
                        frame_cond = " || ".join(f"frame.number == {n}" for n in sorted(conflict_frames)[:30])
                        qc = _bounded_query(case, f"arp && ({frame_cond})",
                                            ["frame.number", "frame.time_epoch", "arp.opcode", "arp.src.hw_mac",
                                             "arp.src.proto_ipv4", "arp.dst.proto_ipv4", "arp.duplicate-address-frame",
                                             "_ws.expert.message"],
                                            max_rows=min(max(max_rows, 100), 400), timeout=timeout)
                        claim_rows, claim_qid = qc["rows"], qc["query_id"]
                    except Exception:  # noqa: BLE001
                        claim_rows = []
                combined = list(anchored_dups)
                seen_f = {_int(r.get("frame.number"), -1) for r in combined}
                for r in claim_rows:
                    n = _int(r.get("frame.number"), -1)
                    if n not in seen_f:
                        combined.append(r)
                        seen_f.add(n)
                combined.sort(key=lambda r: _int(r.get("frame.number"), 0))
                macs = sorted({r.get("arp.src.hw_mac") for r in combined if r.get("arp.src.hw_mac")})
                frames = _frames(combined, limit=12)
                res.add_finding(
                    title=f"ARP duplicate IP address conflict observed ({len(frames)} claim frame(s){' in sample' if q['truncated'] else ''})",
                    severity="high", category="arp", status="confirmed", confidence=0.85,
                    explanation=("Wireshark detected multiple MAC addresses claiming the same IPv4 address via ARP. "
                                 "This can cause intermittent connectivity. Legitimate VRRP/HSRP/carrier-grade NAT setups can also share virtual IPs; "
                                 f"affected IP(s): {', '.join(ips[:5]) or 'see frames'}; claiming MAC(s): {', '.join(macs[:5]) or 'see frames'}; "
                                 f"claim frame(s): {', '.join(str(n) for n in frames[:8])}."),
                    frames=frames,
                    fields={"duplicate_ips": ips[:10], "macs": macs[:10], "expert_frequency": arp_dup_expert,
                            "claim_frames": frames[:12]},
                    evidence=[f"{qid}: ARP duplicate-address rows"
                              + (f"; {claim_qid}: conflicting ARP claim frames (duplicate + referenced earlier claim)" if claim_qid else "")],
                    query_ids=[qid] + ([claim_qid] if claim_qid else []), merge_key="arp.duplicate",
                    limitations=["Confirm whether the duplicate is an IP conflict, a rogue DHCP/ARP sender, or an expected VRRP/HSRP virtual address."],
                    recommendation="Trace the switch port for each MAC and check for static IP conflicts or first-hop redundancy configuration.",
                )
                res.add_coverage("ARP duplicate-address analysis", "All frames (expert) + conflicting ARP claim rows",
                                 "partial" if q["truncated"] else "complete",
                                 f"{len(frames)} conflicting claim frame(s) across {len(ips)} IP(s) and {len(macs)} MAC(s)", "")
            else:
                res.add_coverage("ARP duplicate-address analysis", "All frames (expert) + bounded ARP rows",
                                 "partial" if q["truncated"] else "complete", "No duplicate-address frame anchored in this scope", "")
        except Exception as exc:  # noqa: BLE001
            res.add_coverage("ARP duplicate-address analysis", "All frames", "failed", "ARP duplicate query failed", str(exc)[:300])
    else:
        res.add_coverage("ARP duplicate-address analysis", "All frames (expert summary)", "complete",
                         "No ARP duplicate-address expert warnings observed")


def _http_detectors(case: Case, census: dict[str, Any], res: DetectorResult, max_rows: int, timeout: float,
                    pf_rows: list[dict[str, Any]] | None = None, pf_qid: str | None = None, pf_trunc: bool = False) -> None:
    http = census.get("http", {})
    total = int(http.get("total_packets", 0) or 0)
    if total <= 0:
        res.add_coverage("HTTP analysis", "All frames", "not_applicable",
                         "No plaintext/decrypted HTTP/1.x packets observed",
                         "HTTP over TLS is not visible unless decrypted with a keylog; HTTP/2 and HTTP/3 use separate dissectors.")
        return
    primary = res.primary
    flt = "(http.response.code >= 400) || (http.time > 1.0) || http.authorization"
    fields = ["frame.number", "frame.time_epoch", "frame.time_relative", "ip.src", "ip.dst", "tcp.stream",
              "http.request.method", "http.host", "http.request.uri", "http.response.code", "http.time"]
    if pf_rows is not None and pf_qid:
        rows = [r for r in pf_rows if r.get("http.request.method") or r.get("http.host") or r.get("http.request.uri")
                or r.get("http.response.code") or r.get("http.time")]
        qid, truncated = pf_qid, pf_trunc
    else:
        try:
            q = _bounded_query(case, flt, fields, max_rows=max_rows, timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            res.add_coverage("HTTP analysis", "All frames", "failed", "HTTP anomaly query failed", str(exc)[:300])
            return
        rows, qid, truncated = q["rows"], q["query_id"], q["truncated"]
    event_rows = _primary_rows(rows, primary)
    err_rows = [r for r in event_rows if _int(r.get("http.response.code"), 0) >= 400]
    slow_rows = [r for r in event_rows if (parse_float(r.get("http.time"), 0.0) or 0.0) > 1.0]
    auth_rows = [r for r in event_rows if r.get("http.request.method") and not r.get("http.response.code") and not r.get("http.time")]
    if err_rows:
        codes = Counter(_int(r.get("http.response.code"), 0) for r in err_rows)
        res.add_finding(
            title=f"HTTP error responses observed ({len(err_rows)} sampled)",
            severity="medium", category="http", status="confirmed", confidence=0.85,
            explanation="HTTP 4xx/5xx responses were observed. 4xx usually indicates a request/auth/resource issue; 5xx indicates a server/application failure. "
                        "Codes: " + ", ".join(f"{k} x{v}" for k, v in codes.most_common(8)),
            frames=_frames(err_rows),
            fields={"status_codes": {str(k): v for k, v in codes.items()}, "error_rows": len(err_rows),
                    "hosts": sorted({r.get("http.host") for r in err_rows if r.get("http.host")})[:8]},
            evidence=[f"{qid}: HTTP error rows"], query_ids=[qid], merge_key="http.errors",
            limitations=["HTTP/1.x only; encrypted HTTP/2/3 not inspected unless decrypted."],
            recommendation="Inspect the cited requests/responses and correlate with server/application logs.",
        )
    if slow_rows:
        times = [parse_float(r.get("http.time"), 0.0) or 0.0 for r in slow_rows]
        # Link slow responses to request/first-response timing and TCP stalls on the same stream.
        slow_streams = sorted({_stream(r.get("tcp.stream")) for r in slow_rows if _stream(r.get("tcp.stream")) is not None})[:10]
        req_frames = sorted({_int(r.get("http.request_in"), 0) for r in slow_rows if _int(r.get("http.request_in"), 0) > 0})
        activity_rows: list[dict[str, Any]] = []
        activity_qid: str | None = None
        if slow_streams or req_frames:
            conds: list[str] = [f"frame.number == {n}" for n in req_frames[:10]]
            for s in slow_streams:
                conds.append(f"(tcp.stream == {s} && (tcp.len > 0 || tcp.analysis.zero_window || "
                             "tcp.analysis.retransmission || tcp.analysis.fast_retransmission))")
            act_flt = " || ".join(f"({c})" for c in conds)
            act_fields = ["frame.number", "frame.time_epoch", "frame.time_relative", "ip.src", "ip.dst",
                          "tcp.stream", "tcp.len", "tcp.analysis.zero_window",
                          "tcp.analysis.retransmission", "tcp.analysis.fast_retransmission"]
            try:
                qa = _bounded_query(case, act_flt, act_fields, max_rows=min(max(max_rows * 3, 300), 600), timeout=timeout)
                activity_rows, activity_qid = qa["rows"], qa["query_id"]
            except Exception:  # noqa: BLE001
                activity_rows, activity_qid = [], None
        samples: list[dict[str, Any]] = []
        extra_frames: list[int] = []
        notes: list[str] = []
        for r in slow_rows[:8]:
            req_n = _int(r.get("http.request_in"), 0)
            resp_n = _int(r.get("frame.number"), 0)
            s = _stream(r.get("tcp.stream"))
            sample: dict[str, Any] = {"final_response_frame": resp_n, "stream": s}
            if s is not None:
                sample["stream"] = s
            if req_n:
                sample["request_frame"] = req_n
                extra_frames.append(req_n)
            req_row = next((a for a in activity_rows if _int(a.get("frame.number"), 0) == req_n), None) if req_n else None
            resp_epoch = parse_float(r.get("frame.time_epoch"), 0.0) or 0.0
            if req_row:
                req_epoch = parse_float(req_row.get("frame.time_epoch"), 0.0) or 0.0
                if resp_epoch > req_epoch > 0:
                    sample["total_s"] = round(resp_epoch - req_epoch, 3)
                first_resp = None
                if s is not None:
                    cands = [a for a in activity_rows
                             if _stream(a.get("tcp.stream")) == s and req_n < _int(a.get("frame.number"), 0) < resp_n
                             and _ip(a, "src") == _ip(req_row, "dst") and _ip(a, "dst") == _ip(req_row, "src")
                             and _int(a.get("tcp.len"), 0) > 0]
                    if cands:
                        first_resp = min(cands, key=lambda a: _int(a.get("frame.number"), 0))
                if first_resp:
                    fr_epoch = parse_float(first_resp.get("frame.time_epoch"), 0.0) or 0.0
                    if fr_epoch > req_epoch:
                        sample["ttfb_s"] = round(fr_epoch - req_epoch, 3)
                    sample["first_response_frame"] = _int(first_resp.get("frame.number"), 0)
                    extra_frames.append(sample["first_response_frame"])
                stalls = [a for a in activity_rows
                          if s is not None and _stream(a.get("tcp.stream")) == s
                          and req_n < _int(a.get("frame.number"), 0) < resp_n
                          and (_truthy(a.get("tcp.analysis.zero_window")) or _truthy(a.get("tcp.analysis.retransmission"))
                               or _truthy(a.get("tcp.analysis.fast_retransmission")))]
                z_ev = [a for a in stalls if _truthy(a.get("tcp.analysis.zero_window"))]
                r_ev = [a for a in stalls if _truthy(a.get("tcp.analysis.retransmission")) or _truthy(a.get("tcp.analysis.fast_retransmission"))]
                sample["zero_window_events"] = len(z_ev)
                sample["retransmission_events"] = len(r_ev)
                extra_frames.extend(_frames(z_ev, limit=2))
                extra_frames.extend(_frames(r_ev, limit=2))
                desc = f"stream {s}: request frame {req_n}"
                if sample.get("first_response_frame"):
                    desc += f", first response data frame {sample['first_response_frame']}"
                if sample.get("ttfb_s") is not None:
                    desc += f" (TTFB {sample['ttfb_s']} s)"
                desc += f", final reassembled response frame {resp_n}"
                if sample.get("total_s") is not None:
                    desc += f" (total {sample['total_s']} s)"
                desc += f"; between request and final response: {len(z_ev)} zero-window and {len(r_ev)} retransmission event(s)"
                notes.append(desc)
            samples.append(sample)
        slow_frames = list(dict.fromkeys(_frames(slow_rows) + extra_frames))[:12]
        expl = (f"HTTP responses with http.time > 1 s were observed (sample max {max(times):.3f} s). "
                "With TCP reassembly enabled, http.time runs to the last reassembled response segment and includes transfer time and loss/window stalls — it is not pure server think time. ")
        if notes:
            expl += "Timing/stall linkage: " + "; ".join(notes) + ". "
        else:
            expl += "TTFB/stall linkage could not be derived from the bounded activity rows for these streams. "
        expl += "Inspect the cited frames before blaming the server."
        res.add_finding(
            title=f"HTTP response time > 1 s ({len(slow_rows)} sampled)",
            severity="medium", category="http", status="confirmed", confidence=0.7,
            explanation=expl,
            frames=slow_frames, streams=slow_streams[:8],
            fields={"sample_max_s": round(max(times), 3), "slow_rows": len(slow_rows), "samples": samples,
                    "hosts": sorted({r.get("http.host") for r in slow_rows if r.get("http.host")})[:8]},
            evidence=[f"{qid}: slow HTTP rows"
                      + (f"; {activity_qid}: request/first-response and TCP stall activity rows" if activity_qid else "")],
            query_ids=[qid] + ([activity_qid] if activity_qid else []), merge_key="http.slow",
            limitations=["http.time is not TTFB when responses are large or reassembled; TTFB is derived from the first server-to-client data frame after the request.",
                         "Stall linkage is correlational; host metrics are needed for root cause."],
            recommendation="Break down DNS/connect/TLS/wait/transfer time on the cited stream; check TCP zero-window/retransmissions.",
        )
    if auth_rows:
        res.add_finding(
            title=f"HTTP Authorization header observed in cleartext ({len(auth_rows)} request(s){' in sample' if truncated else ''})",
            severity="high", category="security", status="confirmed", confidence=0.85,
            explanation=("HTTP requests carrying an Authorization header were observed over plaintext HTTP. "
                         "Credentials transmitted this way can be captured by anyone on the path. The credential value is intentionally not extracted or logged."),
            frames=_frames(auth_rows),
            fields={"auth_requests": len(auth_rows),
                    "hosts": sorted({r.get("http.host") for r in auth_rows if r.get("http.host")})[:10],
                    "uris": [r.get("http.request.uri") for r in auth_rows[:8]]},
            evidence=[f"{qid}: rows matching http.authorization (values not returned)"], query_ids=[qid],
            merge_key="http.auth",
            limitations=["The header value is intentionally omitted; this detector only reports presence and location."],
            recommendation="Move the service to HTTPS and rotate any credentials that were transmitted in cleartext.",
        )
    res.add_coverage("HTTP analysis", "All frames (census) + bounded HTTP rows", "partial" if truncated else "complete",
                     f"{total} HTTP packets; requests={http.get('requests', 0)} responses={http.get('responses', 0)}; "
                     f"sample anomalies={len(rows)}; slow responses with TTFB/stall linkage={sum(1 for s in (slow_rows and samples or []) if 'ttfb_s' in s)}",
                     "Encrypted HTTP/2/3 is not covered unless decrypted; http.time includes reassembled transfer time.")


def _emit_syn_fanout(case: Case, res: DetectorResult, primary: tuple[int, int] | None,
                     first_by_port: dict[int, dict[str, Any]], qid: str, short_conv_count: int,
                     seen_pairs: set[tuple[str, str]]) -> bool:
    """Emit one SYN fan-out finding if enough destination ports and the first probe is owned here."""
    dports = set(first_by_port)
    if len(dports) < 6:
        return False
    rws = sorted(first_by_port.values(), key=lambda r: _int(r.get("frame.number"), 0))
    actual_src = str(rws[0].get("ip.src", ""))
    actual_dst = str(rws[0].get("ip.dst", ""))
    # Anchor fan-out to the chunk that owns the first SYN probe (prevents overlap duplicates).
    if not _in_primary(rws[0], primary):
        return False
    if (actual_src, actual_dst) in seen_pairs:
        return False
    seen_pairs.add((actual_src, actual_dst))
    res.add_finding(
        title=f"Possible TCP SYN fan-out / port scan: {actual_src} → {actual_dst} ({len(dports)} destination ports)",
        severity="medium", category="security", status="unresolved", confidence=0.55,
        explanation=("Short-lived TCP conversations from one source to many destination ports on the same host were observed, "
                     "and SYN-only probes were confirmed in the cited frames. This can be a port scan, service discovery, or a monitoring tool; "
                     "confirm whether it is expected. Destination ports: " + ", ".join(str(p) for p in sorted(dports)[:20])),
        frames=_frames(rws),
        fields={"source": actual_src, "destination": actual_dst, "destination_ports": sorted(dports),
                "sample_short_conversations": short_conv_count, "probe_count": len(rws)},
        evidence=[f"{qid}: earliest SYN-only probe per destination port between {actual_src} and {actual_dst}"],
        query_ids=[qid],
        merge_key=f"syn.fanout:{actual_src}->{actual_dst}",
        limitations=["Heuristic based on short conversations + SYN packets; legitimate scanners/inventory tools exist. Not proof of malicious intent."],
        recommendation="Identify the owner of the source host and verify whether this scan was authorized/expected.",
    )
    return True


def _first_probe_by_port(rows: list[dict[str, Any]], allowed_ports: set[int] | None = None) -> dict[int, dict[str, Any]]:
    first_by_port: dict[int, dict[str, Any]] = {}
    for r in rows:
        dp = _int(r.get("tcp.dstport"), -1)
        if dp <= 0 or (allowed_ports is not None and dp not in allowed_ports):
            continue
        if dp not in first_by_port or _int(r.get("frame.number"), 10**12) < _int(first_by_port[dp].get("frame.number"), 10**12):
            first_by_port[dp] = r
    return first_by_port


_RTP_CLOCK_HZ = {0: 8000, 3: 8000, 4: 8000, 8: 8000, 9: 8000, 18: 8000}
_RTP_PT_NAMES = {0: "PCMU", 3: "GSM", 4: "G723", 8: "PCMA", 9: "G722", 18: "G729", 101: "telephone-event"}


def _voip_detectors(case: Case, census: dict[str, Any], res: DetectorResult, max_rows: int, timeout: float) -> None:
    """Deterministic SIP failure/retransmission + RTP per-SSRC gap/jitter/one-way checks.

    Runs only when the census contains SIP/SDP/RTP/RTCP so non-VoIP captures pay no extra query.
    """
    protocols = {str(p.get("protocol", "")).lower() for p in census.get("protocol_hierarchy", [])}
    voip_protos = protocols & {"sip", "sdp", "rtp", "rtcp", "srtp", "srtcp"}
    if not voip_protos:
        res.add_coverage("VoIP / SIP / RTP", "All frames", "not_applicable", "No SIP/SDP/RTP/RTCP frames observed")
        return

    # ---- SIP signaling ----
    sip_rows: list[dict[str, Any]] = []
    sip_qid = ""
    sip_trunc = False
    if "sip" in protocols or "sdp" in protocols:
        try:
            q = _bounded_query(case, "sip",
                               ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "sip.Method", "sip.Status-Code",
                                "sip.CSeq.method", "sip.Call-ID", "sip.resend"],
                               max_rows=min(max(max_rows * 5, 500), 2000), timeout=timeout)
            sip_rows, sip_qid, sip_trunc = q["rows"], q["query_id"], bool(q.get("truncated"))
        except Exception as exc:  # noqa: BLE001
            res.add_coverage("VoIP / SIP signaling", "All frames", "failed", "SIP query failed", str(exc)[:200])
    failures: list[dict[str, Any]] = []
    auth_challenges: list[dict[str, Any]] = []
    retrans: list[dict[str, Any]] = []
    for r in sip_rows:
        try:
            code = int(str(r.get("sip.Status-Code") or "0").strip() or 0)
        except ValueError:
            code = 0
        if code >= 400:
            if code in (401, 407):
                auth_challenges.append(r)
            else:
                failures.append(r)
        if _truthy(r.get("sip.resend")):
            retrans.append(r)
    res.add_coverage(
        "VoIP / SIP signaling", "All frames", "partial" if sip_trunc else "complete",
        f"SIP rows: {len(sip_rows)}; failure responses: {len(failures)}; auth challenges (401/407): {len(auth_challenges)}; retransmissions: {len(retrans)}",
        "SIP row cap reached; later signaling rows were not inspected." if sip_trunc else "",
    )
    if failures:
        codes: dict[str, int] = {}
        for r in failures:
            c = str(r.get("sip.Status-Code") or "?")
            codes[c] = codes.get(c, 0) + 1
        call_ids = list(dict.fromkeys(str(r.get("sip.Call-ID")) for r in failures if r.get("sip.Call-ID")))[:5]
        has_server_error = any(str(c).startswith(("5", "6")) for c in codes)
        res.add_finding(
            title=f"SIP failure responses observed ({len(failures)} response(s))",
            severity="high" if (has_server_error and len(failures) >= 2) else "medium",
            category="voip", status="confirmed", confidence=0.8,
            explanation=(
                f"{len(failures)} final SIP failure response(s) (status >= 400, excluding 401/407 auth challenges) were observed: "
                + ", ".join(f"{k} x{v}" for k, v in sorted(codes.items()))
                + ". A SIP failure code narrows where call setup failed (auth, routing, timeout, overload, no answer), but the capture alone "
                "does not prove whether the PBX, carrier, endpoint, or network is at fault. Auth challenges (401/407) are normal first steps "
                "when followed by a successful retry; this finding does not flag them by themselves."
                + (f" Call-ID sample: {', '.join(call_ids[:3])}." if call_ids else "")
            ),
            frames=_frames(failures, limit=8), streams=[], fields={"sip_failure_responses": len(failures), "status_codes": codes,
                                                                     "call_ids_sample": call_ids},
            evidence=[f"{sip_qid}: SIP response rows (status >= 400, excluding 401/407)"], query_ids=[sip_qid],
            merge_key="voip.sip_failures",
            limitations=["SIP over TLS/SRTP is invisible without decryption; absence of SIP failures is not proof of healthy calls.",
                         "Capture point matters: a single vantage point may see only one side of a carrier/PBX exchange."],
            recommendation="Inspect the cited SIP responses (CSeq/Call-ID), compare with the PBX/carrier CDR, and check routing/auth/timeouts.",
        )
    if retrans:
        res.add_finding(
            title=f"SIP retransmissions observed ({len(retrans)} frame(s))",
            severity="low", category="voip", status="confirmed", confidence=0.7,
            explanation=("Wireshark flagged SIP retransmissions. SIP over UDP retransmits on loss or slow responses; retransmissions can also "
                         "be normal timer behavior or a capture-point artifact. TCP/TLS SIP does not retransmit at the SIP layer."),
            frames=_frames(retrans, limit=8), streams=[], fields={"sip_retransmissions": len(retrans)},
            evidence=[f"{sip_qid}: sip.resend rows"], query_ids=[sip_qid], merge_key="voip.sip_retrans",
            limitations=["Retransmission is not proof of packet loss; check response times and the reverse direction."],
            recommendation="Check whether responses were delayed or dropped, and compare captures at both endpoints.",
        )

    # ---- RTP media ----
    rtp_rows: list[dict[str, Any]] = []
    rtp_qid = ""
    rtp_trunc = False
    if "rtp" in protocols or "srtp" in protocols:
        try:
            qr = _bounded_query(case, "rtp",
                                ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "rtp.ssrc", "rtp.seq",
                                 "rtp.timestamp", "rtp.p_type"],
                                max_rows=min(max(max_rows * 25, 2000), 10000), timeout=timeout)
            rtp_rows, rtp_qid, rtp_trunc = qr["rows"], qr["query_id"], bool(qr.get("truncated"))
        except Exception as exc:  # noqa: BLE001
            res.add_coverage("VoIP / RTP media", "All frames", "failed", "RTP query failed", str(exc)[:200])
    if not rtp_rows and "rtp" not in protocols and "srtp" not in protocols:
        res.add_coverage("VoIP / RTP media", "All frames", "not_applicable", "No RTP frames observed")
        return
    by_ssrc: dict[str, list[dict[str, Any]]] = defaultdict(list)
    directions: set[str] = set()
    pts: dict[str, int] = {}
    for r in rtp_rows:
        ssrc = str(r.get("rtp.ssrc") or "unknown")
        by_ssrc[ssrc].append(r)
        directions.add(f"{r.get('ip.src')}->{r.get('ip.dst')}")
        pt = str(r.get("rtp.p_type") or "?")
        pts[pt] = pts.get(pt, 0) + 1
    ssrc_summaries: list[dict[str, Any]] = []
    for ssrc, rows in sorted(by_ssrc.items()):
        rows = sorted(rows, key=lambda r: _int(r.get("frame.number"), 0))
        seen: set[int] = set()
        missing = 0
        duplicates = 0
        reordered = 0
        prev_seq: int | None = None
        prev_ts: int | None = None
        prev_t: float | None = None
        jitter = 0.0
        gap_frames: list[int] = []
        for r in rows:
            try:
                seq = int(str(r.get("rtp.seq") or "").strip()) & 0xFFFF
            except ValueError:
                continue
            try:
                ts = int(str(r.get("rtp.timestamp") or "").strip()) & 0xFFFFFFFF
            except ValueError:
                ts = 0
            t = _float(r.get("frame.time_epoch"))
            if seq in seen:
                duplicates += 1
            seen.add(seq)
            if prev_seq is not None:
                delta = (seq - prev_seq) & 0xFFFF
                if 1 < delta < 1000:
                    missing += delta - 1
                    gap_frames.append(_int(r.get("frame.number"), 0))
                elif delta == 0:
                    pass  # duplicate already counted
                elif delta > 60000:
                    reordered += 1
            pt_val = _int(r.get("rtp.p_type"), -1)
            clock = _RTP_CLOCK_HZ.get(pt_val)
            if clock and prev_ts is not None and prev_t is not None and t is not None and prev_t <= t:
                ts_delta = (ts - prev_ts) & 0xFFFFFFFF
                if 0 < ts_delta < 2**31:
                    d = (t - prev_t) - (ts_delta / clock)
                    jitter += (abs(d) - jitter) / 16.0
            prev_seq, prev_ts, prev_t = seq, ts, t
        observed = len(seen)
        total = len(rows)
        summary = {"ssrc": ssrc, "observed": observed, "rows": total, "missing": missing, "duplicates": duplicates,
                   "reordered": reordered, "jitter_ms": round(jitter * 1000.0, 2), "src": rows[0].get("ip.src") if rows else None,
                   "dst": rows[0].get("ip.dst") if rows else None,
                   "payload_types": sorted({str(r.get("rtp.p_type")) for r in rows if r.get("rtp.p_type")})}
        ssrc_summaries.append(summary)
        if missing or duplicates:
            loss_ratio = missing / max(1, observed + missing)
            res.add_finding(
                title=f"RTP stream gaps/duplicates on SSRC {ssrc}: {missing} missing seq, {duplicates} duplicate(s), {summary['jitter_ms']:.1f} ms jitter",
                severity="medium" if (missing >= 10 or loss_ratio >= 0.05 or duplicates >= 10) else "low",
                category="voip", status="confirmed", confidence=0.75,
                explanation=(
                    f"RTP SSRC {ssrc} ({summary['src']} -> {summary['dst']}) shows {missing} missing sequence number(s) within the observed "
                    f"range ({observed} unique of {total} row(s)), {duplicates} duplicate(s), and estimated jitter {summary['jitter_ms']:.1f} ms "
                    f"(payload types: {', '.join(summary['payload_types']) or 'unknown'}). Sequence gaps indicate packets not present in this capture; "
                    "that can be network loss, late/out-of-order arrival, a mid-stream capture start, or a one-sided tap. Jitter is an RFC 3550-style "
                    "estimate from arrival times and RTP timestamps for known 8 kHz codecs only."
                ),
                frames=list(dict.fromkeys((gap_frames[:4] or _frames(rows, limit=4)) + _frames(rows, limit=2)))[:8],
                streams=[], fields={"ssrc": ssrc, "rtp_observed": observed, "rtp_missing": missing, "rtp_duplicates": duplicates,
                                    "rtp_reordered": reordered, "jitter_ms": summary["jitter_ms"], "loss_ratio": round(loss_ratio, 4),
                                    "payload_types": summary["payload_types"], "src": summary["src"], "dst": summary["dst"]},
                evidence=[f"{rtp_qid}: RTP rows for SSRC {ssrc}"], query_ids=[rtp_qid],
                merge_key=f"voip.rtp:{ssrc}",
                limitations=["Gaps are counted only within the observed sequence range; capture start/end loss is unknown.",
                             "One-sided capture can look like loss/jitter; verify the capture point.",
                             "Jitter is computed only for known 8 kHz payload types; RTCP-reported loss/jitter is not evaluated."],
                recommendation="Compare captures at both endpoints, check RTP/RTCP stats (`tshark -z rtp,streams`), and confirm codec/tap symmetry.",
            )
    if len(directions) == 1 and len(rtp_rows) >= 5:
        res.add_finding(
            title="RTP media observed in one direction only (possible one-way audio or one-sided capture)",
            severity="low", category="voip", status="likely", confidence=0.6,
            explanation=(
                f"All {len(rtp_rows)} RTP rows flow in a single direction ({', '.join(sorted(directions))}). This is consistent with one-way audio, "
                "hold/sendonly/VAD, a one-sided tap/SPAN, or a capture started after one side stopped sending. It is not proof of one-way audio "
                "without bidirectional signaling/SDP and a symmetric capture point."
            ),
            frames=_frames(rtp_rows, limit=8), streams=[], fields={"rtp_rows": len(rtp_rows), "rtp_directions": sorted(directions)},
            evidence=[f"{rtp_qid}: RTP rows (single direction)"], query_ids=[rtp_qid], merge_key="voip.rtp_one_way",
            limitations=["Hold/VAD/one-sided capture can produce the same pattern.", "No MOS or audio-quality claim is made."],
            recommendation="Capture at a symmetric point and check SDP direction (`sendrecv`/`sendonly`), hold signaling, and both endpoints' RTP/RTCP.",
        )
    res.add_coverage(
        "VoIP / RTP media", "All frames", "partial" if rtp_trunc else "complete",
        f"RTP rows: {len(rtp_rows)}; SSRCs: {len(by_ssrc)}; directions: {len(directions)}; payload types: {', '.join(f'{k}x{v}' for k, v in sorted(pts.items())) or 'none'}",
        "RTP row cap reached; per-SSRC stats cover only the first rows." if rtp_trunc else "",
    )
    res.observations["voip"] = {"sip_rows": len(sip_rows), "sip_failures": len(failures), "sip_auth_challenges": len(auth_challenges),
                                "sip_retransmissions": len(retrans), "rtp_rows": len(rtp_rows), "rtp_ssrcs": ssrc_summaries,
                                "rtp_directions": sorted(directions), "rtp_payload_types": pts}


def _syn_fanout_detector(case: Case, census: dict[str, Any], res: DetectorResult, max_rows: int, timeout: float) -> None:
    """Detect possible port fan-out from SYN-only probes (short-conversation census + targeted rows)."""
    convs = census.get("tcp_conversations", [])
    short_convs = [c for c in convs if int(c.get("frames", 0)) <= 6]
    primary = res.primary
    found_any = False
    seen_pairs: set[tuple[str, str]] = set()

    if primary is not None:
        # Large-capture chunks: census taps are scoped to the primary range, so a scan
        # straddling a boundary could show <6 ports per chunk. Use one bounded SYN-only
        # query over the whole chunk (primary + overlap) and anchor findings to the
        # primary owner of the first probe. Scale the row cap with chunk size so dense
        # SYN traffic does not silently push later scans past the cap.
        chunk_packets = max(1, primary[1] - primary[0] + 1)
        syn_cap = max(5000, min(50000, chunk_packets // 4))
        errors: list[str] = []
        rows: list[dict[str, Any]] = []
        qid = ""
        truncated = False
        try:
            q = _bounded_query(case, "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.flags.reset == 0",
                               ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport", "tcp.stream"],
                               max_rows=syn_cap, timeout=timeout, row_cap=syn_cap)
            rows, qid, truncated = q["rows"], q["query_id"], bool(q.get("truncated"))
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc)[:200])
        groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for r in rows:
            groups[(str(r.get("ip.src", "")), str(r.get("ip.dst", "")))].append(r)
        candidates: list[tuple[int, dict[int, dict[str, Any]]]] = []
        for (src, dst), grows in groups.items():
            if not src or not dst or src == dst:
                continue
            fb = _first_probe_by_port(grows)
            if len(fb) >= 6:
                candidates.append((len(fb), fb))
        candidates.sort(key=lambda x: -x[0])
        for _, fb in candidates[:8]:
            if _emit_syn_fanout(case, res, primary, fb, qid, len(short_convs), seen_pairs):
                found_any = True
        partial: list[str] = []
        if errors:
            partial.append("SYN-only query failed: " + "; ".join(errors[:2]))
        if truncated:
            partial.append(f"SYN-only probe rows exceeded the {syn_cap:,}-row cap; later probes may be omitted")
        if len(candidates) > 8:
            partial.append(f"only the top 8 of {len(candidates)} candidate fan-out pairs were evaluated")
        status = "failed" if errors else ("partial" if partial else "complete")
        res.add_coverage("SYN fan-out / scan heuristic", "Whole chunk (primary + overlap) SYN-only rows; anchored to primary range", status,
                         f"{len(candidates)} candidate fan-out pair(s); " + ("SYN fan-out finding emitted" if found_any else "none confirmed")
                         + (f"; {len(errors)} query failure(s)" if errors else ""),
                         " ".join(partial))
        return

    # Single-pass: census is whole-capture, so candidate short conversations can be used directly.
    pairs: dict[tuple[str, str], set[int]] = defaultdict(set)
    for c in short_convs:
        ip_a, ip_b = c.get("ip_a"), c.get("ip_b")
        port_a, port_b = c.get("port_a"), c.get("port_b")
        if not (ip_a and ip_b and port_a is not None and port_b is not None) or ip_a == ip_b:
            continue
        key = tuple(sorted((ip_a, ip_b)))
        pairs[key].add(int(port_b))
        pairs[key].add(int(port_a))
    suspicious = [(a, b, ports) for (a, b), ports in pairs.items() if len(ports) >= 6]
    suspicious.sort(key=lambda x: -len(x[2]))
    errors = []
    truncated_any = False
    queried = 0
    for ip_a, ip_b, ports in suspicious[:4]:
        flt = f"ip.addr == {ip_a} && ip.addr == {ip_b} && tcp.flags.syn == 1 && tcp.flags.ack == 0"
        try:
            q = _bounded_query(case, flt, ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport", "tcp.stream"],
                               max_rows=min(max_rows, 200), timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{ip_a}<->{ip_b}: {str(exc)[:160]}")
            continue
        queried += 1
        if q.get("truncated"):
            truncated_any = True
        by_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in q["rows"]:
            if _int(r.get("tcp.dstport"), -1) in ports:
                by_src[str(r.get("ip.src", ""))].append(r)
        for src_rows_all in by_src.values():
            fb = _first_probe_by_port(src_rows_all, ports)
            if _emit_syn_fanout(case, res, None, fb, q["query_id"], len(short_convs), seen_pairs):
                found_any = True
    partial_reasons: list[str] = []
    if errors:
        partial_reasons.append(f"{len(errors)} candidate SYN query(ies) failed: " + "; ".join(errors[:3]))
    if len(suspicious) > 4:
        partial_reasons.append(f"only the top 4 of {len(suspicious)} candidate fan-out pairs were queried")
    if truncated_any:
        partial_reasons.append("SYN probe rows were truncated for at least one candidate pair")
    status = "failed" if errors and queried == 0 and suspicious else ("partial" if partial_reasons else "complete")
    res.add_coverage("SYN fan-out / scan heuristic", "All TCP conversations (census) + targeted SYN rows", status,
                     f"{len(suspicious)} candidate fan-out pair(s); {queried} queried; "
                     + ("SYN fan-out finding emitted" if found_any else "none confirmed")
                     + (f"; {len(errors)} query failure(s)" if errors else ""),
                     " ".join(partial_reasons))


def run_detectors(case: Case, census: dict[str, Any], *, max_rows: int = 200, timeout: float = 300,
                  prefetched: dict[str, Any] | None = None,
                  primary_range: tuple[int, int] | None = None) -> dict[str, Any]:
    """Run deterministic detectors and return findings, coverage, ruled_out, observations.

    When ``prefetched`` is provided (from the combined census+evidence pass), the
    TCP/DNS/TLS/DHCP/ARP/HTTP detectors consume those rows instead of running
    separate full-file queries. SYN fan-out still runs one targeted query only
    when the full-file conversation census shows a candidate.

    ``primary_range`` is an inclusive local frame range used by parallel large-capture
    chunks: rows inside the range are events owned by this chunk, while rows outside
    it are overlap context only (so boundary-straddling flows are detected once).
    """
    res = DetectorResult(primary=primary_range)
    pf_rows = prefetched.get("rows") if prefetched else None
    pf_qid = prefetched.get("query_id") if prefetched else None
    pf_trunc = bool(prefetched.get("truncated")) if prefetched else False
    if pf_trunc:
        # Per-class fallback: never let one capped combined pass hide rare classes.
        # Each detector runs its own bounded anomaly query instead of using the truncated prefix.
        res.add_coverage(
            "Combined anomaly-row cap", "All frames for census; combined anomaly rows exceeded 60,000", "partial",
            f"Combined anomaly rows exceeded the cap (first {len(pf_rows or [])} rows); per-class fallback queries were run for TCP/DNS/TLS/DHCP/ARP/HTTP.",
            "Combined-pass evidence was not used for detectors; per-class queries are individually bounded and disclose their own truncation. Very high-volume anomaly classes may still be sampled.",
        )
        pf_rows = None
        pf_qid = None
        pf_trunc = False
    meta = case.capture_meta
    packets = meta.get("packets") or 0
    top = [p for p in census.get("protocol_hierarchy", []) if p.get("protocol") != "frame"][:5]
    top_str = ", ".join(f"{p['protocol']} {p.get('percent', 0)}%" for p in top)
    res.add_coverage("Capture manifest", "Whole capture", "complete",
                     f"{packets} frames, {human_duration(meta.get('duration_s'))}, {human_bytes(meta.get('size_bytes'))}; "
                     f"sha256 {str(meta.get('sha256', ''))[:12]}…; strict time order={meta.get('strict_time_order')}")
    if not packets:
        res.add_finding(title="Capture contains no packets", severity="high", category="capture", status="confirmed",
                        confidence=0.99, explanation="capinfos reports zero packets; there is nothing to analyze.",
                        frames=[], fields={"packets": 0}, evidence=["capinfos metadata"], query_ids=[],
                        merge_key="capture.empty",
                        limitations=["An empty file may indicate a failed capture or wrong file."],
                        recommendation="Re-capture and verify the interface/permissions with `sharksleuth doctor`.")
    if str(meta.get("strict_time_order")).lower() == "false":
        res.add_finding(title="Capture frames are not in strict chronological order", severity="low", category="capture",
                        status="confirmed", confidence=0.9,
                        explanation="capinfos reports strict time order = False. Out-of-order capture timestamps can distort latency/delta analysis.",
                        frames=[], fields={"strict_time_order": False}, evidence=["capinfos metadata"], query_ids=[],
                        merge_key="capture.time_order",
                        limitations=[], recommendation="Use `reordercap` on a copy before timing-sensitive analysis.")
    res.add_coverage("Protocol hierarchy", "All frames", "complete", top_str or "no protocol rows")
    ec = census.get("expert", {}).get("counts", {})
    res.add_coverage("Expert info", "All frames", "complete",
                     f"errors={ec.get('error', 0)}, warns={ec.get('warn', 0)}, notes={ec.get('note', 0)}, chats={ec.get('chat', 0)}",
                     "Expert flags are Wireshark heuristics, not verdicts; presence is not proof and absence is not health.")
    res.add_coverage("TCP conversations", "All frames", "complete", f"{len(census.get('tcp_conversations', []))} TCP conversations")
    udp_n = len(census.get("udp_conversations", []))
    res.add_coverage("UDP conversations", "All frames", "complete" if udp_n else "not_applicable",
                     f"{udp_n} UDP conversations" if udp_n else "No UDP conversations observed")
    res.add_coverage("IP endpoints", "All frames", "complete", f"{len(census.get('ip_endpoints', []))} IPv4 endpoints")
    io = census.get("io", [])
    peak = max(io, key=lambda r: r.get("frames", 0)) if io else None
    res.add_coverage("I/O time series", "All frames", "complete",
                     f"{len(io)} interval(s); peak {peak['frames']} frames at {peak['start']}–{peak['end']}s" if peak else "No intervals")

    _capture_integrity_detectors(case, census, res)
    _tcp_detectors(case, census, res, max_rows, timeout, pf_rows, pf_qid, pf_trunc)
    _dns_detectors(case, census, res, max_rows, timeout, pf_rows, pf_qid, pf_trunc)
    _tls_detectors(case, census, res, max_rows, timeout, pf_rows, pf_qid, pf_trunc)
    _dhcp_arp_detectors(case, census, res, max_rows, timeout, pf_rows, pf_qid, pf_trunc)
    _http_detectors(case, census, res, max_rows, timeout, pf_rows, pf_qid, pf_trunc)
    _voip_detectors(case, census, res, max_rows, timeout)
    _syn_fanout_detector(case, census, res, max_rows, timeout)

    return {"findings": res.findings, "coverage": res.coverage, "ruled_out": res.ruled_out, "observations": res.observations}
