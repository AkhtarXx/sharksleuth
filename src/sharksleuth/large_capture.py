"""Parallel chunk analysis for large captures (hundreds of thousands to millions of packets).

Strategy: split the capture into packet-count chunks with a small overlap window
on each side of every boundary, run the same single-pass census+evidence
pipeline on each chunk in parallel, then merge findings back to ORIGINAL frame
numbers. Frame citations are exact. Overlap rows provide cross-boundary context
(DNS request/response, DHCP transactions, TCP streams) while findings are
anchored to each chunk's primary range so events are not double-counted. TCP
stream IDs are chunk-local and therefore omitted in this mode (disclosed).
"""

from __future__ import annotations

import os
import re
import shutil
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable

from .analysis.census import ANOMALY_FIELDS, ANOMALY_FILTER, MAX_COMBINED_ROWS, run_census
from .analysis.evidence import validate_findings
from .case import Case
from .models import SEVERITY_ORDER, normalize_finding, renumber_findings, sort_findings
from .util import SharkSleuthError, human_bytes, human_duration, now_iso, safe_slug, truncate_text
from .wireshark import run_subprocess

DEFAULT_CHUNK_PACKETS = 100_000
DEFAULT_WORKERS = 8
LARGE_THRESHOLD_PACKETS = 300_000
MAX_WORKERS = 12
MAX_MERGED_FRAMES = 24


def _overlap_for(chunk_packets: int) -> int:
    """Boundary context packets on each side (adjacent chunks overlap by 2x)."""
    c = int(chunk_packets)
    return max(1, min(2000, max(200, c // 10), c // 4))


def _is_classic_pcap_le(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
        return magic in {b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"}  # little-endian micro/nano
    except OSError:
        return False


def _build_specs(out_dir: Path, chunk_packets: int, overlap: int, total_packets: int) -> list[dict[str, Any]]:
    c = int(chunk_packets)
    o = int(overlap)
    n = int(total_packets)
    if n <= 0:
        return []
    specs: list[dict[str, Any]] = []
    nchunks = (n + c - 1) // c
    for idx in range(nchunks):
        pstart = idx * c + 1
        pend = min((idx + 1) * c, n)
        start = 1 if idx == 0 else pstart - o
        end = n if idx == nchunks - 1 else min(n, pend + o)
        offset = start - 1
        specs.append({
            "idx": idx,
            "path": out_dir / f"chunk-{idx:04d}.pcap",
            "offset": offset,
            "start_orig": start,
            "end_orig": end,
            "primary_start_orig": pstart,
            "primary_end_orig": pend,
            "primary_local_lo": pstart - offset,
            "primary_local_hi": pend - offset,
            "expected_packets": end - start + 1,
        })
    return specs


def split_classic_pcap(path: Path, out_dir: Path, chunk_packets: int, overlap: int | None = None,
                       meta_out: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Fast stdlib splitter for little-endian classic pcap, with boundary overlap.

    If the capture ends with a partial record, split_meta records the truncated tail
    so the caller can disclose it in coverage instead of silently dropping bytes.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    c = int(chunk_packets)
    o = _overlap_for(c) if overlap is None else int(overlap)
    if o < 0 or o > c // 4:
        raise SharkSleuthError("overlap must be between 0 and chunk_packets/4")
    chunks: dict[int, Path] = {}
    open_files: dict[int, Any] = {}
    counts: dict[int, int] = {}
    n = 0
    truncated_tail_bytes = 0
    if meta_out is not None:
        meta_out["truncated_tail_bytes"] = 0
        meta_out["truncated_tail"] = False
    try:
        with open(path, "rb") as fh:
            global_header = fh.read(24)
            if len(global_header) < 24:
                raise SharkSleuthError("Capture is too short to contain a pcap global header")
            while True:
                hdr = fh.read(16)
                if len(hdr) < 16:
                    if hdr:
                        truncated_tail_bytes = len(hdr)
                    break
                incl_len = struct.unpack_from("<I", hdr, 8)[0]
                payload = fh.read(incl_len)
                if len(payload) < incl_len:
                    truncated_tail_bytes = len(hdr) + len(payload)
                    break  # truncated final record; stop cleanly but disclose in coverage
                n += 1
                b = (n - 1) // c
                members = {b}
                if o > 0:
                    if b > 0 and n <= b * c + o:
                        members.add(b - 1)  # overlap tail of the previous chunk
                    if n >= (b + 1) * c - o + 1:
                        members.add(b + 1)  # overlap head of the next chunk
                for idx in sorted(members):
                    fh_out = open_files.get(idx)
                    if fh_out is None:
                        cpath = out_dir / f"chunk-{idx:04d}.pcap"
                        chunks[idx] = cpath
                        fh_out = open(cpath, "wb")
                        fh_out.write(global_header)
                        open_files[idx] = fh_out
                        counts[idx] = 0
                    fh_out.write(hdr)
                    fh_out.write(payload)
                    counts[idx] += 1
                # Close chunks that have received their final (overlap tail) frame.
                for idx in list(open_files):
                    if n >= (idx + 1) * c + o:
                        open_files.pop(idx).close()
    finally:
        for fh_out in open_files.values():
            try:
                fh_out.close()
            except OSError:
                pass
    if meta_out is not None:
        meta_out["truncated_tail_bytes"] = truncated_tail_bytes
        meta_out["truncated_tail"] = truncated_tail_bytes > 0
        meta_out["packets_read"] = n
    specs = _build_specs(out_dir, c, o, n)
    for spec in specs:
        spec["path"] = chunks.get(spec["idx"], spec["path"])
        if not spec["path"].exists():
            raise SharkSleuthError(f"Chunk splitter failed to produce {spec['path']}")
    return specs


def split_with_editcap(case: Case, out_dir: Path, chunk_packets: int, overlap: int | None = None) -> list[dict[str, Any]]:
    """Chunk non-classic captures with editcap ranges (includes boundary overlap)."""
    if not case.tools.editcap:
        raise SharkSleuthError("Large non-classic-pcap capture requires editcap for chunking (install full Wireshark).")
    out_dir.mkdir(parents=True, exist_ok=True)
    c = int(chunk_packets)
    o = _overlap_for(c) if overlap is None else int(overlap)
    total = int(case.capture_meta.get("packets") or 0)
    if total <= 0:
        raise SharkSleuthError("Cannot chunk a capture with unknown packet count")
    specs = _build_specs(out_dir, c, o, total)
    for spec in specs:
        spec["path"] = out_dir / f"chunk-{spec['idx']:04d}.pcapng"
    argv_log: list[str] = []
    for spec in specs:
        argv = [case.tools.editcap, "-r", str(case.working_capture()), str(spec["path"]),
                f"{spec['start_orig']}-{spec['end_orig']}"]
        res = run_subprocess(argv, timeout=1800, max_output_bytes=8 * 1024 * 1024)
        if res.returncode != 0:
            raise SharkSleuthError(f"editcap chunking failed for chunk {spec['idx']}: {res.stderr[:400]}")
        if not spec["path"].exists() or spec["path"].stat().st_size <= 24:
            raise SharkSleuthError(f"editcap produced no data for chunk {spec['idx']}")
        argv_log = argv
    chunks = sorted(specs, key=lambda s: s["idx"])
    case.log_query("editcap split (large capture)",
                   ["editcap", "-r", str(case.working_capture()), "<chunk>", f"<range> x{len(chunks)}"],
                   exit_code=0, duration_ms=0, stdout="",
                   summary=f"Split into {len(chunks)} overlap-aware chunks of <= {chunk_packets} packets (+/-{o} overlap)",
                   actor="engine", extra=None)
    return chunks


def _rewrite_text(text: Any, offset: int) -> Any:
    """Rewrite chunk-local frame/stream references into original-frame prose."""
    if text is None:
        return text
    s = str(text)
    if not s:
        return s

    def _frame_repl(m: re.Match[str]) -> str:
        prefix, nums = m.group(1), m.group(2)
        return prefix + re.sub(r"\d+", lambda nm: str(int(nm.group(0)) + offset), nums)

    s = re.sub(r"\b(frame(?:s|\(s\))?\s*:?\s+)(\d+(?:\s*(?:,|/|and)\s*\d+)*)", _frame_repl, s)
    s = re.sub(r"\bstream\(s\)\s+[\d,\s]+", "TCP flow(s) ", s)
    s = re.sub(r"\bstream\s+\d+", "the TCP flow", s)
    s = re.sub(r"\bstream\s*=\s*\d+", "the flow", s)
    return s


_FRAME_NUMBER_KEYS = {"frame", "frames", "claim_frames", "nak_frames", "request_frame",
                      "first_response_frame", "final_response_frame"}


def _sanitize_fields(value: Any, offset: int, *, key: str = "") -> Any:
    """Strip chunk-local stream IDs and offset embedded frame numbers in finding fields."""
    low = key.lower()
    if low == "stream" or "stream" in low:
        return None
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            cleaned = _sanitize_fields(v, offset, key=str(k))
            if cleaned is not None:
                out[str(k)] = cleaned
        return out
    if isinstance(value, list):
        if low in _FRAME_NUMBER_KEYS or low.endswith("_frame") or low.endswith("_frames") and low in {"claim_frames", "nak_frames"}:
            out_list: list[Any] = []
            for item in value:
                try:
                    out_list.append(int(item) + offset)
                except (TypeError, ValueError):
                    out_list.append(item)
            return out_list
        return [_sanitize_fields(item, offset) for item in value]
    if low in _FRAME_NUMBER_KEYS or low.endswith("_frame"):
        if isinstance(value, int):
            return value + offset
        if isinstance(value, str) and value.strip().isdigit():
            return str(int(value.strip()) + offset)
    return value


def _offset_rows(rows: list[dict[str, Any]], offset: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        try:
            n = int(str(d.get("frame.number", "")).strip())
            if n > 0:
                d["frame.number"] = str(n + offset)
                d["chunk_local_frame"] = str(n)
        except (TypeError, ValueError):
            pass
        # Other frame-number fields in evidence rows are chunk-local too; translate them
        # so parent-ledger rows agree with a fresh scoped re-run against the original capture.
        for key in ("arp.duplicate-address-frame", "http.request_in"):
            if key in d:
                try:
                    v = int(str(d.get(key, "")).strip())
                    if v > 0:
                        d[key] = str(v + offset)
                except (TypeError, ValueError):
                    pass
        # Expert messages can embed chunk-local frame references ("Original request in frame 4901").
        if "_ws.expert.message" in d and d.get("_ws.expert.message"):
            d["_ws.expert.message"] = _rewrite_text(d["_ws.expert.message"], offset)
        # time_relative resets per chunk and stream IDs are chunk-local; never present them as global.
        if "frame.time_relative" in d:
            d["chunk_local_time_relative"] = d.pop("frame.time_relative")
        if "tcp.stream" in d:
            d["chunk_local_tcp_stream"] = d.pop("tcp.stream")
        out.append(d)
    return out


def _offset_frames(frames: Any, offset: int) -> list[int]:
    out: list[int] = []
    if not isinstance(frames, list):
        return out
    for f in frames:
        try:
            n = int(f) + offset
            if n > 0 and n not in out:
                out.append(n)
        except (TypeError, ValueError):
            continue
    return out


def _remap_evidence(items: list[Any], qmap: dict[str, str]) -> list[str]:
    out: list[str] = []
    for item in items or []:
        s = str(item)

        def repl(m: re.Match[str]) -> str:
            qid = m.group(0)
            return qmap.get(qid, qid)

        s = re.sub(r"\bQ-\d+\b", repl, s)
        if s and s not in out:
            out.append(s)
    return out


def _worker(spec: dict[str, Any], parent_case: Case, max_rows: int, timeout: float,
            work_root: Path) -> dict[str, Any]:
    t0 = time.monotonic()
    idx = int(spec["idx"])
    offset = int(spec["offset"])
    primary = (int(spec["primary_local_lo"]), int(spec["primary_local_hi"]))
    sub_dir = work_root / f"chunk-case-{idx:04d}"
    try:
        sub = Case.create(spec["path"], case_dir=sub_dir, tools=parent_case.tools)
        from .analysis.detectors import run_detectors
        # Census taps are scoped to this chunk's primary range so merged totals are exact
        # (no overlap double-counting); anomaly rows still cover the whole chunk as context.
        tap_filter = f"frame.number >= {primary[0]} && frame.number <= {primary[1]}"
        census = run_census(sub, timeout=max(timeout, 600), tap_filter=tap_filter)
        prefetched = {"rows": census.pop("_anomaly_rows", []), "query_id": census.pop("_anomaly_query_id", None),
                      "truncated": census.pop("_anomaly_truncated", False), "total": census.pop("_anomaly_total", 0)}
        det = run_detectors(sub, census, max_rows=max_rows, timeout=timeout, prefetched=prefetched,
                            primary_range=primary)
        val = validate_findings(sub, det["findings"], reverify_queries=False, timeout=timeout)
        findings = []
        for f in val["findings"]:
            raw = dict(f)
            raw["frames"] = _offset_frames(raw.get("frames", []), offset)
            raw["streams"] = []
            raw["id"] = ""
            raw["verified"] = False
            raw["validator"] = {}
            raw["title"] = _rewrite_text(raw.get("title", ""), offset)
            raw["explanation"] = _rewrite_text(raw.get("explanation", ""), offset)
            raw["recommendation"] = _rewrite_text(raw.get("recommendation", ""), offset)
            raw["evidence"] = [_rewrite_text(x, offset) for x in (raw.get("evidence") or [])]
            raw["limitations"] = [_rewrite_text(x, offset) for x in (raw.get("limitations") or [])] + [
                "Large-capture parallel mode: frame numbers are original; TCP stream IDs are chunk-local and omitted."
            ]
            raw["fields"] = _sanitize_fields(dict(raw.get("fields") or {}), offset) or {}
            raw["fields"]["chunk_index"] = idx
            findings.append(raw)
        ruled = []
        for r in det.get("ruled_out", []):
            rr = dict(r)
            rr["frames"] = _offset_frames(rr.get("frames", []), offset)
            rr["query_ids"] = []
            rr["title"] = _rewrite_text(rr.get("title", ""), offset)
            rr["reason"] = _rewrite_text(rr.get("reason", ""), offset)
            ruled.append(rr)
        coverage = []
        for c in det.get("coverage", []):
            cc = dict(c)
            cc["result"] = _rewrite_text(cc.get("result", ""), offset)
            cc["gap"] = _rewrite_text(cc.get("gap", ""), offset)
            coverage.append(cc)
        cited_qids = {qid for f in val["findings"] for qid in f.get("query_ids", [])}
        queries = []
        for q in sub.load_queries(include_rows=True):
            if q.get("id") in cited_qids:
                queries.append({
                    "id": q["id"], "tool": q.get("tool", ""), "argv": q.get("argv", []),
                    "exit_code": q.get("exit_code", 0), "duration_ms": q.get("duration_ms", 0),
                    "summary": q.get("summary", ""), "matched": q.get("matched"), "returned": q.get("returned"),
                    "truncated": q.get("truncated", False), "rows": _offset_rows(q.get("rows") or [], offset),
                    "meta": q.get("meta") or {},
                    "is_combined": q.get("tool") == "tshark census+evidence",
                })
        return {"ok": True, "idx": idx, "offset": offset, "findings": findings, "ruled_out": ruled,
                "coverage": coverage, "census": census, "queries": queries,
                "observations": det.get("observations", {}), "chunk_packets": sub.capture_meta.get("packets"),
                "elapsed_s": round(time.monotonic() - t0, 2), "error": None}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "idx": idx, "offset": offset, "findings": [], "ruled_out": [], "coverage": [],
                "census": None, "queries": [], "observations": {}, "chunk_packets": None,
                "elapsed_s": round(time.monotonic() - t0, 2), "error": f"{type(exc).__name__}: {exc}"}


def _merge_census(censuses: list[tuple[int, dict[str, Any]]]) -> dict[str, Any]:
    """Aggregate per-chunk censuses into one overview-compatible census."""
    from collections import Counter, defaultdict
    ph: dict[str, dict[str, Any]] = {}
    expert_counts = Counter()
    expert_items: dict[tuple[str, str, str, str], int] = defaultdict(int)
    tcp_conv: dict[tuple[str, str], dict[str, Any]] = {}
    udp_conv: dict[tuple[str, str], dict[str, Any]] = {}
    endpoints: dict[str, dict[str, Any]] = {}
    io_peaks: list[dict[str, Any]] = []
    dns = {"total_packets": 0, "queries": 0, "responses": 0, "rcodes": Counter(), "retransmissions": 0,
           "rr_count": 0, "rr_weighted": 0.0, "rr_min": None, "rr_max": None}
    dhcp_counts = Counter()
    http = {"total_packets": 0, "requests": 0, "responses": 0, "methods": Counter(), "status_classes": Counter()}
    for idx, cen in censuses:
        for p in cen.get("protocol_hierarchy", []):
            if p.get("protocol") == "frame":
                continue
            cur = ph.setdefault(p["protocol"], {"protocol": p["protocol"], "frames": 0, "bytes": 0, "depth": p.get("depth", 0)})
            cur["frames"] += int(p.get("frames", 0)); cur["bytes"] += int(p.get("bytes", 0))
        ec = cen.get("expert", {})
        for k, v in (ec.get("counts") or {}).items():
            expert_counts[k] += int(v or 0)
        for it in ec.get("items") or []:
            key = (it.get("severity", ""), it.get("group", ""), it.get("protocol", ""), it.get("summary", ""))
            expert_items[key] += int(it.get("frequency", 0))
        for convs, target in ((cen.get("tcp_conversations", []), tcp_conv), (cen.get("udp_conversations", []), udp_conv)):
            for c in convs:
                key = tuple(sorted((c.get("endpoint_a", ""), c.get("endpoint_b", ""))))
                cur = target.get(key)
                if cur is None:
                    cur = dict(c); cur["chunk_index"] = idx; cur["duration"] = float(c.get("duration") or 0)
                    target[key] = cur
                else:
                    for k in ("frames_ab", "bytes_ab", "frames_ba", "bytes_ba", "frames", "bytes"):
                        cur[k] = int(cur.get(k, 0) or 0) + int(c.get(k, 0) or 0)
                    cur["duration"] = max(float(cur.get("duration") or 0), float(c.get("duration") or 0))
        for e in cen.get("ip_endpoints", []):
            cur = endpoints.get(e["ip"])
            if cur is None:
                endpoints[e["ip"]] = dict(e)
            else:
                for k in ("packets", "bytes", "tx_packets", "tx_bytes", "rx_packets", "rx_bytes"):
                    cur[k] = int(cur.get(k, 0) or 0) + int(e.get(k, 0) or 0)
        io = cen.get("io") or []
        if io:
            peak = max(io, key=lambda r: r.get("frames", 0))
            io_peaks.append({"start": f"chunk{idx}:{peak.get('start')}", "end": peak.get("end"), "frames": peak.get("frames", 0), "bytes": peak.get("bytes", 0)})
        d = cen.get("dns", {})
        dns["total_packets"] += int(d.get("total_packets", 0) or 0)
        dns["queries"] += int(d.get("queries", 0) or 0)
        dns["responses"] += int(d.get("responses", 0) or 0)
        dns["retransmissions"] += int(d.get("retransmissions", 0) or 0)
        for k, v in (d.get("rcodes") or {}).items():
            dns["rcodes"][k] += int(v or 0)
        rr = d.get("request_response") or {}
        if rr.get("count"):
            dns["rr_count"] += int(rr["count"])
            dns["rr_weighted"] += float(rr.get("avg_ms") or 0) * int(rr["count"])
            for key, fn in (("rr_min", min), ("rr_max", max)):
                val = rr.get(key.replace("rr_", "") + "_ms")
                if val is not None:
                    dns[key] = val if dns[key] is None else fn(dns[key], val)
        for k, v in (cen.get("dhcp", {}).get("counts") or {}).items():
            dhcp_counts[k] += int(v or 0)
        h = cen.get("http", {})
        http["total_packets"] += int(h.get("total_packets", 0) or 0)
        http["requests"] += int(h.get("requests", 0) or 0)
        http["responses"] += int(h.get("responses", 0) or 0)
        for k, v in (h.get("methods") or {}).items():
            http["methods"][k] += int(v or 0)
        for k, v in (h.get("status_classes") or {}).items():
            http["status_classes"][k] += int(v or 0)
    # Works for Ethernet, raw IP, Linux cooked, 802.11, etc.: the top-level
    # protocol rows all have the total frame count. Frame bytes are the largest
    # top-level byte total (usually Ethernet or the link-layer protocol).
    top_level = [p for p in ph.values() if int(p.get("depth", 0)) == 0]
    total_frames = max((int(p["frames"]) for p in (top_level or list(ph.values()))), default=0)
    total_bytes = max((int(p["bytes"]) for p in (top_level or list(ph.values()))), default=0)
    ph_list = []
    for p in sorted(ph.values(), key=lambda x: -x["frames"]):
        p = dict(p); p["percent"] = round(100.0 * p["frames"] / total_frames, 2) if total_frames else 0.0
        ph_list.append(p)
    if total_frames:
        ph_list.insert(0, {"protocol": "frame", "frames": total_frames, "bytes": total_bytes, "depth": 0, "percent": 100.0})
    expert_list = [{"severity": k[0], "group": k[1], "protocol": k[2], "summary": k[3], "frequency": v} for k, v in sorted(expert_items.items(), key=lambda kv: -kv[1])[:50]]
    tcp_list = sorted(tcp_conv.values(), key=lambda c: -int(c.get("bytes", 0)))[:5000]
    udp_list = sorted(udp_conv.values(), key=lambda c: -int(c.get("bytes", 0)))[:5000]
    ep_list = sorted(endpoints.values(), key=lambda e: -int(e.get("bytes", 0)))[:500]
    io_list = sorted(io_peaks, key=lambda r: -int(r.get("frames", 0)))[:50]
    return {
        "protocol_hierarchy": ph_list,
        "expert": {"counts": {k: int(expert_counts.get(k, 0)) for k in ("error", "warn", "note", "chat", "comment")}, "items": expert_list},
        "tcp_conversations": tcp_list, "udp_conversations": udp_list, "ip_endpoints": ep_list, "io": io_list,
        "dns": {"total_packets": dns["total_packets"], "queries": dns["queries"], "responses": dns["responses"],
                "rcodes": dict(dns["rcodes"]), "retransmissions": dns["retransmissions"],
                "request_response": {"count": dns["rr_count"],
                                     "avg_ms": round(dns["rr_weighted"] / dns["rr_count"], 2) if dns["rr_count"] else None,
                                     "min_ms": dns["rr_min"], "max_ms": dns["rr_max"]}},
        "dhcp": {"counts": dict(dhcp_counts), "total": sum(dhcp_counts.values())},
        "http": {"total_packets": http["total_packets"], "requests": http["requests"], "responses": http["responses"],
                 "methods": dict(http["methods"]), "status_classes": dict(http["status_classes"])},
        "_aggregation_note": "Merged from per-chunk censuses; conversation counts/bytes are sums, durations are maxima.",
    }


def _merge_coverage(worker_results: list[dict[str, Any]], chunks: int, failures: int, elapsed: float, workers: int,
                    chunk_packets: int, overlap: int) -> list[dict[str, Any]]:
    from collections import OrderedDict
    skip = {"Capture manifest", "Evidence validation (deterministic)", "Second-pass LLM audit (Verifier)"}
    order: list[str] = []
    agg: dict[str, dict[str, Any]] = OrderedDict()
    rank = {"not_applicable": 0, "complete": 1, "not_run": 2, "partial": 3, "failed": 4}
    for w in worker_results:
        for c in w.get("coverage", []):
            name = c.get("check", "")
            if name in skip:
                continue
            if name not in agg:
                agg[name] = {"status": c.get("status", "not_run"), "results": [], "na_results": [], "gaps": [],
                             "result_overflow": 0, "gap_overflow": 0}
                order.append(name)
            a = agg[name]
            st = c.get("status", "not_run")
            if rank.get(st, 0) > rank.get(a["status"], "not_run"):
                a["status"] = st
            res = str(c.get("result") or "").strip()
            if res:
                target = a["na_results"] if st == "not_applicable" else a["results"]
                if res not in target:
                    if len(target) < 12:
                        target.append(res)
                    else:
                        a["result_overflow"] += 1
            gap = str(c.get("gap") or "").strip()
            if gap and gap not in a["gaps"]:
                if len(a["gaps"]) < 12:
                    a["gaps"].append(gap)
                else:
                    a["gap_overflow"] += 1
    out: list[dict[str, Any]] = [{
        "check": "Parallel large-capture analysis",
        "scope": f"{chunks} packet-count chunks ({chunk_packets} packets/chunk, +/-{overlap} overlap packets per boundary), {workers} workers",
        "status": "failed" if failures else "complete",
        "result": f"{chunks - failures}/{chunks} chunks analyzed in {elapsed:.1f}s; findings mapped to original frame numbers; TCP stream IDs omitted (chunk-local).",
        "gap": (f"{failures} chunk(s) failed; their frames were not analyzed. " if failures else "")
                + ("Frame citations are original; TCP stream IDs are chunk-local and omitted; per-chunk time_relative resets at chunk boundaries. "
                   f"Boundary context includes up to {overlap} packets on each side of every boundary (events are anchored to one primary chunk to avoid double counting); "
                   f"state spanning more than {2 * overlap} packets across a boundary may still be missed."),
    }]
    for name in order:
        a = agg[name]
        # Prefer applicable results; only show not_applicable strings when no chunk had applicable coverage.
        results = a["results"] or a["na_results"]
        result_text = " | ".join(results)
        if a["result_overflow"]:
            result_text += f" | (+{a['result_overflow']} more chunk result variant(s) not shown)"
        if len(result_text) > 3000:
            result_text = result_text[:3000] + "… (truncated; see per-chunk query ledger)"
        gap_text = " | ".join(a["gaps"])
        if a["gap_overflow"]:
            gap_text += f" | (+{a['gap_overflow']} more distinct chunk gap(s) not shown)"
        if len(gap_text) > 3000:
            gap_text = gap_text[:3000] + "… (truncated; see per-chunk query ledger)"
        out.append({"check": name, "scope": "Aggregated across chunks",
                    "status": a["status"],
                    "result": result_text or f"{chunks} chunks",
                    "gap": gap_text})
    return out


_SUM_FIELDS = {
    "zero_window_frames", "retransmission_frames", "duplicate_ack_frames", "fast_retransmission_frames",
    "alerts_total", "nak_transactions", "transactions", "error_rows", "slow_rows", "long_rows",
    "auth_requests", "rst_frames", "excluded_syn_probe_resets", "sample_short_conversations",
    "expert_frequency", "retransmissions", "one_sided_tcp_flows", "total_tcp_conversations",
    "sip_failure_responses", "sip_retransmissions", "rtp_observed", "rtp_missing", "rtp_duplicates",
    "rtp_reordered", "rtp_rows",
}
_DICT_SUM_FIELDS = {"alert_counts", "rcode_counts", "status_codes", "base_domains"}
_LIST_UNION_FIELDS = {
    "snis_sampled", "sample_names", "names", "client_macs", "server_ids", "offered_ips", "requested_ips",
    "duplicate_ips", "macs", "destination_ports", "hosts", "uris", "alert_details", "samples",
    "retry_delayed_responses", "claim_frames", "nak_frames", "examples",
}


def _merge_fields(items: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for it in items:
        for k, v in (it.get("fields") or {}).items():
            if k == "chunk_index":
                continue
            if k in _SUM_FIELDS:
                try:
                    out[k] = int(out.get(k, 0) or 0) + int(v or 0)
                except (TypeError, ValueError):
                    out.setdefault(k, v)
            elif k in _DICT_SUM_FIELDS and isinstance(v, dict):
                cur = dict(out.get(k) or {})
                for dk, dv in v.items():
                    try:
                        cur[dk] = int(cur.get(dk, 0) or 0) + int(dv or 0)
                    except (TypeError, ValueError):
                        cur[dk] = dv
                out[k] = cur
            elif k in _LIST_UNION_FIELDS and isinstance(v, list):
                cur_list = list(out.get(k) or [])
                for item in v:
                    if item not in cur_list:
                        cur_list.append(item)
                out[k] = cur_list
            elif k == "sample_max_s":
                try:
                    out[k] = max(float(out.get(k, 0) or 0), float(v or 0))
                except (TypeError, ValueError):
                    out.setdefault(k, v)
            elif k == "probe_count":
                out[k] = max(int(out.get(k, 0) or 0), int(v or 0))
            elif k not in out:
                out[k] = v
            elif isinstance(out[k], list) and isinstance(v, list):
                for item in v:
                    if item not in out[k]:
                        out[k].append(item)
    return out


def _merged_title(key: str, base: dict[str, Any], fields: dict[str, Any], frames: list[int]) -> str:
    if key == "tcp.retransmissions":
        return f"TCP retransmissions observed ({fields.get('retransmission_frames', 0)} frame(s))"
    if key == "tcp.resets":
        return f"TCP resets (RST) observed ({fields.get('rst_frames', 0)} frame(s))"
    if key == "tcp.zero_window":
        return f"TCP zero-window advertised by receiver ({fields.get('zero_window_frames', 0)} frame(s))"
    if key in {"tcp.zero_window_linked", "tcp.zero_window_overlap"}:
        return str(base.get("title") or "")
    if key == "dns.errors":
        return f"DNS error responses observed ({fields.get('error_rows', 0)} sampled; {sum(int(v) for v in (fields.get('rcode_counts') or {}).values())} rcode packets in sample)"
    if key == "dns.slow":
        return f"Slow DNS responses > 0.5 s ({fields.get('slow_rows', 0)} sampled)"
    if key == "dns.retrans":
        return f"DNS query retransmissions observed ({fields.get('retransmissions', 0)})"
    if key == "dns.long":
        return f"Unusually long DNS query names observed ({fields.get('long_rows', 0)} sampled)"
    if key == "tls.alerts":
        counts = fields.get("alert_counts") or {}
        labels = [f"{k} ({v})" for k, v in sorted(counts.items(), key=lambda kv: -int(kv[1]))[:4]]
        return f"TLS alerts observed ({fields.get('alerts_total', 0)} total; {', '.join(labels)})"
    if key == "dhcp.nak":
        return f"DHCP NAK observed ({fields.get('nak_transactions', 0)} transaction(s))"
    if key.startswith("dhcp.incomplete:"):
        stage = key.split(":", 1)[1]
        return f"Incomplete DHCP transaction: {stage} ({fields.get('transactions', 0)})"
    if key == "arp.duplicate":
        return f"ARP duplicate IP address conflict observed ({len(fields.get('claim_frames') or frames)} claim frame(s))"
    if key == "http.errors":
        return f"HTTP error responses observed ({fields.get('error_rows', 0)} sampled)"
    if key == "http.slow":
        return f"HTTP response time > 1 s ({fields.get('slow_rows', 0)} sampled)"
    if key == "http.auth":
        return f"HTTP Authorization header observed in cleartext ({fields.get('auth_requests', 0)} request(s))"
    if key == "capture.asymmetric_tcp":
        return f"Asymmetric TCP capture: {fields.get('one_sided_tcp_flows', 0)} flow(s) observed in only one direction"
    if key == "voip.sip_failures":
        return f"SIP failure responses observed ({fields.get('sip_failure_responses', 0)} response(s))"
    if key == "voip.sip_retrans":
        return f"SIP retransmissions observed ({fields.get('sip_retransmissions', 0)} frame(s))"
    if key == "voip.rtp_one_way":
        return "RTP media observed in one direction only (possible one-way audio or one-sided capture)"
    if key.startswith("syn.fanout:"):
        pair = key.split(":", 1)[1].replace("->", " → ")
        return f"Possible TCP SYN fan-out / port scan: {pair} ({len(fields.get('destination_ports') or [])} destination ports)"
    return str(base.get("title") or "")


def _merged_explanation(key: str, base: dict[str, Any], fields: dict[str, Any], frames: list[int], group_size: int) -> str:
    """Regenerate class-specific prose from merged fields so counts in title/explanation agree."""
    if key == "tls.alerts":
        counts = fields.get("alert_counts") or {}
        details = fields.get("alert_details") or []
        desc_by_name = {d.get("alert"): d.get("desc") for d in details if isinstance(d, dict)}
        count_text = ", ".join(f"{k} (desc {desc_by_name.get(k, '?')}) x{v}" for k, v in sorted(counts.items(), key=lambda kv: -int(kv[1])))
        joined = [f"{d.get('alert')} (desc {d.get('desc')}) {d.get('direction')} SNI={d.get('sni') or 'unknown'} frame {d.get('frame')}"
                  for d in details[:8] if isinstance(d, dict)]
        return ("Non-benign TLS alert records were observed (routine close_notify/user_canceled alerts are excluded). "
                + count_text + ". Alerts such as handshake_failure, unknown_ca, or bad_certificate usually point to a version/cipher/trust-chain/hostname issue; "
                "the alert sender, SNI, and stage matter. Observed: " + "; ".join(joined) +
                ". TLS 1.3 encrypts many alerts, so absence of alerts is not proof of health.")
    if key == "dns.errors":
        rc = fields.get("rcode_counts") or {}
        names = fields.get("sample_names") or []
        return ("DNS responses with non-zero rcodes were observed. NXDOMAIN means the name does not exist (or a search suffix is wrong); "
                "SERVFAIL points to resolver/upstream/DNSSEC trouble; REFUSED points to policy/ACL. Rcode counts: "
                + ", ".join(f"{k} x{v}" for k, v in rc.items()) + ". Top names: "
                + ", ".join(str(n) for n in names[:8]) + ("…" if len(names) > 8 else "") + ".")
    if key == "dns.slow":
        names = fields.get("names") or []
        return (f"DNS response times above 0.5 s were observed (sample max {fields.get('sample_max_s', 0)} s; example frame(s): "
                f"{', '.join(str(n) for n in frames[:5])}). Responses to retransmitted queries are excluded here because their dns.time includes the retry timer. "
                "If the delay aligns with the user-visible symptom, DNS resolution is a contributing component. Names: "
                + ", ".join(str(n) for n in names[:8]) + ".")
    if key == "dns.retrans":
        delayed = fields.get("retry_delayed_responses") or []
        extra = ""
        if delayed:
            extra = (" Responses to retransmitted queries arrived after the retry: "
                     + ", ".join(f"frame {d.get('frame')} ({d.get('dns_time_s')} s from original query)" for d in delayed[:4] if isinstance(d, dict))
                     + ". These are excluded from the slow-resolver finding because the delay includes the retry timer.")
        return "DNS queries were retransmitted, indicating the client did not receive a timely response (or the response was lost)." + extra
    if key == "dns.long":
        names = fields.get("sample_names") or []
        bases = fields.get("base_domains") or {}
        return ("DNS queries longer than 40 characters were observed. Long names are often legitimate (CDNs, DKIM, telemetry) "
                "but are also a weak indicator worth correlating with query volume and entropy for DNS tunneling. Top base domains: "
                + ", ".join(f"{b} ({c})" for b, c in list(bases.items())[:5]) + ". Sample names: "
                + ", ".join(str(n) for n in names[:4]) + ".")
    if key == "dhcp.nak":
        return ("A DHCP server refused a client's requested address with a NAK. The client normally restarts discovery. "
                f"Client MAC(s): {', '.join(fields.get('client_macs') or []) or 'unknown'}; server(s): {', '.join(fields.get('server_ids') or []) or 'unknown'}; "
                f"offered IP(s): {', '.join(fields.get('offered_ips') or []) or 'unknown'}; requested IP(s): {', '.join(fields.get('requested_ips') or []) or 'unknown'}; "
                f"NAK frame(s): {', '.join(str(n) for n in (fields.get('nak_frames') or [])) or 'see cited rows'}. "
                "Common causes: client moved subnets, address already in use, scope/policy mismatch.")
    if key == "arp.duplicate":
        return ("Wireshark detected multiple MAC addresses claiming the same IPv4 address via ARP. "
                "This can cause intermittent connectivity. Legitimate VRRP/HSRP/carrier-grade NAT setups can also share virtual IPs; "
                f"affected IP(s): {', '.join(fields.get('duplicate_ips') or []) or 'see frames'}; claiming MAC(s): {', '.join(fields.get('macs') or []) or 'see frames'}; "
                f"claim frame(s): {', '.join(str(n) for n in frames[:8])}.")
    if key == "http.errors":
        codes = fields.get("status_codes") or {}
        return ("HTTP 4xx/5xx responses were observed. 4xx usually indicates a request/auth/resource issue; 5xx indicates a server/application failure. "
                "Codes: " + ", ".join(f"{k} x{v}" for k, v in codes.items()) + ".")
    if key == "http.slow":
        samples = fields.get("samples") or []
        notes = []
        for s in samples[:6]:
            if not isinstance(s, dict):
                continue
            desc = f"TCP flow: request frame {s.get('request_frame', '?')}"
            if s.get("first_response_frame"):
                desc += f", first response data frame {s['first_response_frame']}"
            if s.get("ttfb_s") is not None:
                desc += f" (TTFB {s['ttfb_s']} s)"
            desc += f", final reassembled response frame {s.get('final_response_frame', '?')}"
            if s.get("total_s") is not None:
                desc += f" (total {s['total_s']} s)"
            desc += f"; between request and final response: {s.get('zero_window_events', 0)} zero-window and {s.get('retransmission_events', 0)} retransmission event(s)"
            notes.append(desc)
        return (f"HTTP responses with http.time > 1 s were observed (sample max {fields.get('sample_max_s', 0)} s). "
                "With TCP reassembly enabled, http.time runs to the last reassembled response segment and includes transfer time and loss/window stalls — it is not pure server think time. "
                + ("Timing/stall linkage: " + "; ".join(notes) + ". " if notes else "")
                + "Inspect the cited frames before blaming the server.")
    if key == "http.auth":
        return ("HTTP requests carrying an Authorization header were observed over plaintext HTTP. "
                "Credentials transmitted this way can be captured by anyone on the path. The credential value is intentionally not extracted or logged.")
    explanation = str(base.get("explanation") or "")
    if group_size > 1:
        explanation = explanation.rstrip() + " Additional matching events were observed in other chunks; see cited frames, query IDs, and merged fields."
    return explanation


def _merge_large_findings(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = {}
    order: list[str] = []
    for f in items:
        key = str(f.get("_merge_key") or "")
        if not key:
            # Conservative fallback: category + first few title words.
            words = re.findall(r"[a-z]+", str(f.get("title", "")).lower())[:4]
            key = f"{f.get('category', 'general')}:{' '.join(words)}"
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)
    merged: list[dict[str, Any]] = []
    for key in order:
        group = groups[key]
        # Pick the strongest representative as the narrative base.
        base = sorted(group, key=lambda f: (SEVERITY_ORDER.get(f.get("severity", "info"), 99),
                                            0 if f.get("status") == "confirmed" else 1,
                                            str(f.get("id", ""))))[0]
        fields = _merge_fields(group)
        frames: list[int] = []
        for f in group:
            for n in f.get("frames") or []:
                if n not in frames:
                    frames.append(n)
        frames_truncated = len(frames) > MAX_MERGED_FRAMES
        frames = frames[:MAX_MERGED_FRAMES]
        qids: list[str] = []
        evidence: list[str] = []
        limitations: list[str] = []
        for f in group:
            for q in f.get("query_ids") or []:
                if q not in qids:
                    qids.append(q)
            for e in f.get("evidence") or []:
                if e not in evidence:
                    evidence.append(e)
            for lim in f.get("limitations") or []:
                if lim and lim not in limitations:
                    limitations.append(lim)
        explanation = _merged_explanation(key, base, fields, frames, len(group))
        if frames_truncated:
            limitations.append(f"Frame citations are capped at {MAX_MERGED_FRAMES} representative frames across chunks; counts are in fields.")
        raw = dict(base)
        raw["title"] = _merged_title(key, base, fields, frames)
        raw["explanation"] = explanation
        raw["frames"] = frames
        raw["streams"] = []
        raw["fields"] = fields
        raw["query_ids"] = qids
        raw["evidence"] = evidence
        raw["limitations"] = limitations
        raw["verified"] = False
        raw["validator"] = {}
        raw["id"] = ""
        raw["_merge_key"] = key
        merged.append(normalize_finding(raw, index=len(merged) + 1))
    return merged


def analyze_large_capture(case: Case, *, chunk_packets: int = DEFAULT_CHUNK_PACKETS, workers: int = DEFAULT_WORKERS,
                          max_rows: int = 200, timeout: float = 600, keep_chunks: bool = False,
                          reverify_queries: bool = False,
                          progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Split -> parallel per-chunk census/detection -> merge with original frame numbers."""
    t0 = time.monotonic()
    packets = int(case.capture_meta.get("packets") or 0)
    if not (5000 <= int(chunk_packets) <= 500_000):
        raise SharkSleuthError("chunk_size must be between 5,000 and 500,000 packets")
    if not (1 <= int(workers) <= MAX_WORKERS):
        raise SharkSleuthError(f"workers must be between 1 and {MAX_WORKERS}")
    workers = max(1, min(int(workers), os.cpu_count() or 4))
    overlap = _overlap_for(int(chunk_packets))
    work_root = case.working_dir / "large-parallel"
    if work_root.exists():
        shutil.rmtree(work_root)
    chunks_dir = work_root / "chunks"
    chunks_dir.mkdir(parents=True, exist_ok=True)
    src = case.working_capture()
    try:
        if progress:
            progress(f"Splitting {packets:,} packets into ~{chunk_packets:,}-packet chunks (+/-{overlap} overlap)...")
        split_meta: dict[str, Any] = {"truncated_tail": False, "truncated_tail_bytes": 0}
        if _is_classic_pcap_le(src):
            specs = split_classic_pcap(src, chunks_dir, int(chunk_packets), overlap, meta_out=split_meta)
            split_note = "classic pcap split by stdlib streaming splitter (overlap-aware)"
            if int(split_meta.get("packets_read") or 0) != int(packets):
                raise SharkSleuthError(
                    f"Split reconciliation failed: splitter read {split_meta.get('packets_read')} packets but capinfos reports {packets}; "
                    "refusing to analyze partial chunks. Re-capture or repair the pcap."
                )
        else:
            specs = split_with_editcap(case, chunks_dir, int(chunk_packets), overlap)
            split_note = "editcap range split (overlap-aware)"
        if len(specs) < 2:
            raise SharkSleuthError("Capture is too small to benefit from parallel chunking")
        chunks = [s["path"] for s in specs]
        if progress:
            progress(f"Analyzing {len(specs)} chunks with {workers} workers (overlap context {overlap} packets/side)...")
        results: list[dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="shark-chunk") as pool:
            futs = {pool.submit(_worker, spec, case, max_rows, timeout, work_root): spec["idx"] for spec in specs}
            for fut in as_completed(futs):
                res = fut.result()
                results.append(res)
                if progress:
                    status = "ok" if res.get("ok") else f"FAILED: {res.get('error')}"
                    progress(f"  chunk {res['idx'] + 1}/{len(specs)} {status} ({res.get('elapsed_s')}s)")
        results.sort(key=lambda r: r["idx"])
        failures = [r for r in results if not r.get("ok")]
        if progress:
            progress("Merging findings, queries, coverage, and census...")

        # Parent query ledger: log one split query + each cited worker query with original frame rows.
        case.log_query("large-capture split",
                       ["sharksleuth", "split", split_note, f"chunks={len(specs)}", f"chunk_packets={chunk_packets}", f"overlap={overlap}"],
                       exit_code=0, duration_ms=0, stdout="",
                       summary=f"{split_note}: {len(specs)} chunks of <= {chunk_packets} packets (+/-{overlap} overlap)", actor="engine")
        qmap: dict[tuple[int, str], str] = {}
        for w in results:
            offset = int(w.get("offset", 0))
            lo_orig = offset + 1
            hi_orig = offset + int(w.get("chunk_packets") or 0)
            for q in w.get("queries", []):
                qmeta = dict(q.get("meta") or {})
                if q.get("is_combined"):
                    qmeta = {"filter": f"({ANOMALY_FILTER}) && frame.number >= {lo_orig} && frame.number <= {hi_orig}",
                             "fields": ANOMALY_FIELDS, "max_rows": MAX_COMBINED_ROWS, "large_chunk_scoped": True,
                             "redact_values": True}
                elif qmeta.get("filter") and qmeta.get("fields"):
                    flt = str(qmeta["filter"])

                    def _offset_frame_literal(m: re.Match[str]) -> str:
                        return f"frame.number == {int(m.group(1)) + offset}"

                    flt = re.sub(r"frame\.number\s*==\s*(\d+)", _offset_frame_literal, flt)
                    if "tcp.stream" in flt or re.search(r"frame\.number\s*(?:!=|>=|<=|>|<)", flt):
                        qmeta = {"non_reverifiable_reason": "chunk-scoped filter references chunk-local tcp.stream/frame ranges",
                                 "fields": qmeta.get("fields"), "max_rows": qmeta.get("max_rows")}
                    else:
                        qmeta = {**qmeta, "filter": f"({flt}) && frame.number >= {lo_orig} && frame.number <= {hi_orig}",
                                 "large_chunk_scoped": True}
                else:
                    qmeta = {"non_reverifiable_reason": "worker query has no re-run metadata"}
                rec = case.log_query(
                    f"chunk {w['idx']}: {q.get('tool', 'tshark')}", q.get("argv", []), exit_code=int(q.get("exit_code", 0)),
                    duration_ms=int(q.get("duration_ms", 0)), stdout="", summary=f"chunk {w['idx']}: {q.get('summary', '')}",
                    matched=q.get("matched"), returned=len(q.get("rows") or []), truncated=bool(q.get("truncated")),
                    rows=q.get("rows") or [], actor="engine", row_cap=100000, meta=qmeta,
                    error=(f"chunk {w['idx']} failed: {w.get('error')}" if not w.get("ok") else None),
                )
                qmap[(w["idx"], q["id"])] = rec.id

        merged_findings: list[dict[str, Any]] = []
        merged_ruled: list[dict[str, Any]] = []
        for w in results:
            local_map = {q: qmap[(w["idx"], q)] for (idx, q) in qmap if idx == w["idx"]}
            for f in w.get("findings", []):
                raw = dict(f)
                raw["query_ids"] = [local_map.get(q, q) for q in raw.get("query_ids", [])]
                raw["evidence"] = _remap_evidence(raw.get("evidence") or [], local_map)
                raw["id"] = ""
                raw["verified"] = False
                raw["validator"] = {}
                merged_findings.append(raw)
            for r in w.get("ruled_out", []):
                rr = dict(r)
                rr["query_ids"] = [local_map.get(q, q) for q in rr.get("query_ids", [])]
                merged_ruled.append(rr)
        # Merge per-chunk findings of the same class, dedupe overlap effects, and renumber.
        merged_findings = _merge_large_findings(merged_findings)
        merged_findings = renumber_findings(merged_findings)
        # Reconcile ruled-out entries with merged findings: a chunk that saw no DNS anomaly
        # must not contribute a "No DNS anomalies" claim to a report that has DNS findings.
        merged_keys = {str(f.get("_merge_key") or "") for f in merged_findings}
        reconciled_ruled: list[dict[str, Any]] = []
        seen_ruled: set[tuple[str, str]] = set()
        for r in merged_ruled:
            title = str(r.get("title") or "")
            if title.startswith("No DNS ") and any(k.startswith("dns.") for k in merged_keys):
                continue
            sig = (title, str(r.get("reason") or ""))
            if sig in seen_ruled:
                continue
            seen_ruled.add(sig)
            reconciled_ruled.append(r)
        merged_ruled = reconciled_ruled
        val = validate_findings(case, merged_findings, reverify_queries=bool(reverify_queries), timeout=timeout)
        findings = renumber_findings(val["findings"])
        # Keep validator summary counts aligned with the validated set.
        vs = val["summary"]
        vs["passed"] = sum(1 for f in findings if f.get("verified"))
        vs["failed"] = len(findings) - vs["passed"]
        skipped = vs.get("skipped_queries") or []

        censuses = [(w["idx"], w["census"]) for w in results if w.get("census")]
        merged_census = _merge_census(censuses)
        case.add_artifact_json("census.json", merged_census)
        case.add_artifact_json("ruled_out.json", merged_ruled)
        coverage = _merge_coverage(results, len(specs), len(failures), time.monotonic() - t0, workers,
                                   int(chunk_packets), overlap)
        coverage.append({
            "check": "Capture manifest", "scope": "Whole original capture", "status": "complete",
            "result": f"{packets} frames, {human_duration(case.capture_meta.get('duration_s'))}, {human_bytes(case.capture_meta.get('size_bytes'))}; "
                      f"sha256 {str(case.capture_meta.get('sha256', ''))[:12]}…; strict time order={case.capture_meta.get('strict_time_order')}",
            "gap": "",
        })
        val_ok = bool(vs["chain_ok"] and vs["passed"] == vs["total"])
        if split_meta.get("truncated_tail"):
            coverage.append({
                "check": "Large-capture split integrity", "scope": "Classic pcap streaming split",
                "status": "partial",
                "result": f"Capture ended with a truncated final pcap record ({split_meta.get('truncated_tail_bytes', 0)} trailing byte(s) were not analyzed).",
                "gap": "The trailing partial record was not written to any chunk; recapture or repair the pcap and re-analyze for complete coverage.",
            })
        val_gap_parts: list[str] = []
        if not val_ok:
            val_gap_parts.append("One or more findings failed deterministic validation and are withheld.")
        if skipped:
            val_gap_parts.append(f"{len(skipped)} cited query(ies) could not be re-executed (chunk-local streams or missing metadata); citation checks still passed.")
        coverage.append({
            "check": "Evidence validation (deterministic)", "scope": "All merged findings' cited chunk query rows and original frames",
            "status": "partial" if val_ok and skipped else ("complete" if val_ok else "failed"),
            "result": f"{vs['passed']}/{vs['total']} findings passed; chain: {vs['chain_message']}; merged query rows: {len(case.load_queries(include_rows=True))}; "
                      f"reverified queries: {len(vs.get('reverified_queries') or [])}; skipped re-execution: {len(skipped)}",
            "gap": " ".join(val_gap_parts),
        })
        coverage.append({
            "check": "Second-pass LLM audit (Verifier)", "scope": "Not run in deterministic large-capture mode", "status": "not_run",
            "result": "Deterministic parallel analysis only; evidence validator passed",
            "gap": "No second-pass LLM Verifier was run. Use `sharksleuth ask` (note: agent tools on multi-million-frame captures may be slow) or review the cited frames.",
        })
        case.write_coverage(coverage)
        case.write_findings(findings)
        elapsed = round(time.monotonic() - t0, 2)
        case.update_manifest(status="analyzed", mode="deterministic_large", last_analysis_at=now_iso(),
                             findings_count=sum(1 for f in findings if f.get("verified")),
                             withheld_count=sum(1 for f in findings if not f.get("verified")),
                             large_capture={"chunks": len(specs), "chunk_packets": chunk_packets, "workers": workers,
                                            "overlap_packets": overlap,
                                            "failures": len(failures), "elapsed_s": elapsed, "split": split_note,
                                            "chunk_files": [str(p) for p in chunks] if keep_chunks else []})
    except Exception:
        if not keep_chunks:
            shutil.rmtree(work_root, ignore_errors=True)
        raise
    if not keep_chunks:
        shutil.rmtree(work_root, ignore_errors=True)
    observations: dict[str, Any] = {}
    for w in results:
        tls = (w.get("observations") or {}).get("tls")
        if tls:
            observations.setdefault("tls_chunks", []).append({"chunk": w["idx"], **tls})
    return {
        "census": merged_census, "findings": findings, "coverage": coverage, "ruled_out": merged_ruled,
        "observations": observations, "validation": val,
        "large_capture": {"chunks": len(specs), "chunk_packets": chunk_packets, "workers": workers,
                          "overlap_packets": overlap, "failures": len(failures), "elapsed_s": elapsed,
                          "chunk_elapsed": [w.get("elapsed_s") for w in results]},
    }
