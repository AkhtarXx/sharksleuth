"""TLS readiness check: handshake presence, keylog Client Random matching, decryption result."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any

from .analysis.census import _parse_protocol_hierarchy
from .analysis.detectors import TLS_ALERTS, _bounded_query
from .case import Case
from .util import SharkSleuthError, redact_argv, run_subprocess
from .wireshark import run_stats

_KEYLOG_LABELS = {
    "CLIENT_RANDOM", "CLIENT_EARLY_TRAFFIC_SECRET", "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0",
    "EXPORTER_SECRET", "EARLY_EXPORTER_SECRET", "RSA", "CLIENT_TRAFFIC_SECRET",
}
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _valid_keylog_line(parts: list[str]) -> bool:
    if len(parts) < 3:
        return False
    label, random_hex, secret_hex = parts[0], parts[1], parts[2]
    if label not in _KEYLOG_LABELS:
        return False
    if not _HEX_RE.match(random_hex) or not _HEX_RE.match(secret_hex):
        return False
    if label == "RSA":
        return len(random_hex) >= 16 and len(random_hex) % 2 == 0 and len(secret_hex) >= 16 and len(secret_hex) % 2 == 0
    return len(random_hex) == 64 and len(secret_hex) >= 32 and len(secret_hex) % 2 == 0


def _parse_keylog(path: str | Path) -> dict[str, Any]:
    labels: Counter[str] = Counter()
    randoms: set[str] = set()
    entries = 0
    invalid = 0
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split()
            if not _valid_keylog_line(parts):
                invalid += 1
                continue
            label, client_random = parts[0], parts[1].lower()
            entries += 1
            labels[label] += 1
            if len(client_random) == 64:
                randoms.add(client_random)
    return {"entries": entries, "labels": dict(labels), "randoms": randoms, "invalid_lines": invalid}


def validate_keylog_file(path: str | Path) -> dict[str, Any]:
    """Validate a TLS keylog up front; raises SharkSleuthError with a clean message."""
    p = Path(path).expanduser()
    if not p.exists():
        raise SharkSleuthError(f"TLS keylog not found: {p}")
    if not p.is_file():
        raise SharkSleuthError(f"TLS keylog is not a file: {p}")
    try:
        size = p.stat().st_size
    except OSError as exc:
        raise SharkSleuthError(f"Could not read TLS keylog {p}: {exc}") from exc
    if size == 0:
        raise SharkSleuthError(f"TLS keylog is empty: {p}")
    if size > 250 * 1024 * 1024:
        raise SharkSleuthError(f"TLS keylog is unreasonably large ({size} bytes): {p}")
    try:
        kl = _parse_keylog(p)
    except OSError as exc:
        raise SharkSleuthError(f"Could not read TLS keylog {p}: {exc}") from exc
    if kl["entries"] == 0:
        raise SharkSleuthError(
            f"TLS keylog has no valid SSLKEYLOGFILE entries: {p}. Expected lines like "
            "'CLIENT_RANDOM <64-hex-client-random> <64-hex-secret>'."
        )
    return kl


def assess_decryption(case: Case, keylog: str | Path, *, timeout: float = 300) -> dict[str, Any]:
    """Verify that a decrypted working copy actually matches the keylog and decodes TLS plaintext.

    Called after editcap injects secrets into the working copy. The result is stored in the
    case manifest so TLS coverage and tls_check readiness are backed by keylog match +
    decoded plaintext, not by unrelated cleartext HTTP elsewhere in the capture.
    """
    kl = validate_keylog_file(keylog)
    q = _bounded_query(case, "tls.handshake.type == 1",
                       ["frame.number", "tls.handshake.random"], max_rows=5000, timeout=timeout, actor="engine")
    randoms = {str(r.get("tls.handshake.random", "")).lower() for r in q["rows"]
               if re.fullmatch(r"[0-9a-fA-F]{64}", str(r.get("tls.handshake.random", "") or ""))}
    matched = len(randoms & kl["randoms"])
    cap = case.working_capture()
    # Require the TLS layer on the same frame so unrelated cleartext HTTP in the capture is never
    # counted as TLS-decrypted plaintext.
    plain_fields = "tls && (http.request || http2.headers.method || http3.headers.method)"
    argv = [case.tools.require("tshark"), "-n", "-r", str(cap), "-Y", plain_fields, "-T", "fields", "-e", "frame.number"]
    dres = run_subprocess(argv, timeout=timeout, max_output_bytes=8 * 1024 * 1024)
    plaintext = sum(1 for line in dres.stdout.splitlines() if line.strip())
    case.log_query("tshark TLS decryption verification", redact_argv(argv), exit_code=dres.returncode,
                   duration_ms=dres.duration_ms, stdout=dres.stdout,
                   summary=f"decryption verification: matched randoms={matched}/{len(randoms)} sampled; plaintext frames={plaintext}",
                   returned=plaintext, actor="engine",
                   error=(dres.stderr[:300] if dres.returncode != 0 else None))
    verified = bool(matched > 0 and plaintext > 0)
    if verified:
        note = f"Keylog matched {matched} sampled ClientHello random(s) and {plaintext} plaintext HTTP frame(s) decoded."
    elif matched == 0:
        note = "No sampled ClientHello random matched the keylog; decryption is not verified."
    elif plaintext == 0:
        note = "Keylog matched ClientHello(s) but no plaintext HTTP frames decoded; decryption is not verified."
    else:
        note = "Decryption could not be verified."
    return {"keylog_entries": kl["entries"], "matched_client_randoms": matched,
            "sampled_client_randoms": len(randoms), "plaintext_frames": plaintext,
            "decryption_verified": verified, "verification_note": note}


def check_tls_readiness(case: Case, *, keylog: str | Path | None = None, max_rows: int = 2000,
                        timeout: float = 300) -> dict[str, Any]:
    # Validate keylog before touching the capture or writing queries.
    kl = validate_keylog_file(keylog) if keylog else None
    cap = case.working_capture()
    res = run_stats(case.tools, cap, ["io,phs"], timeout=timeout)
    if res.returncode != 0:
        raise SharkSleuthError(f"TShark protocol hierarchy failed: {res.stderr[:400]}")
    case.log_proc("tshark -z io,phs (tls check)", res.argv, res, summary="TLS readiness: protocol hierarchy")
    phs = _parse_protocol_hierarchy(res.stdout)
    tls_frames = sum(p["frames"] for p in phs if p["protocol"] == "tls")
    quic_frames = sum(p["frames"] for p in phs if p["protocol"] == "quic")
    if tls_frames <= 0:
        return {"status": "no_tls" if quic_frames == 0 else "quic_only", "tls_frames": 0, "quic_frames": quic_frames,
                "client_hellos": 0, "hellos_truncated": False, "snis": [], "alerts": [], "keylog": None,
                "plaintext_frames": 0,
                "reasons": ["No TCP TLS frames observed." if quic_frames == 0 else "Only QUIC frames observed; QUIC decryption is not handled by this check."],
                "query_ids": []}
    fields = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.stream",
              "tls.handshake.extensions_server_name", "tls.handshake.random"]
    q = _bounded_query(case, "tls.handshake.type == 1", fields, max_rows=max_rows, timeout=timeout, actor="engine")
    rows = q["rows"]
    qids = [q["query_id"]]
    snis = sorted({r.get("tls.handshake.extensions_server_name") for r in rows if r.get("tls.handshake.extensions_server_name")})
    randoms_in_capture = {str(r.get("tls.handshake.random", "")).lower() for r in rows if re.fullmatch(r"[0-9a-fA-F]{64}", r.get("tls.handshake.random", "") or "")}
    hello_by_stream: dict[str, dict[str, Any]] = {}
    for r in rows:
        s = str(r.get("tcp.stream", "") or "")
        if s and s not in hello_by_stream:
            hello_by_stream[s] = r
    # Surface visible non-benign TLS alerts, joined to ClientHello SNI/direction.
    qa = _bounded_query(case, "tls.alert_message.desc && tls.alert_message.desc != 0 && tls.alert_message.desc != 90",
                        ["frame.number", "frame.time_epoch", "frame.time_relative", "ip.src", "ip.dst",
                         "tcp.srcport", "tcp.dstport", "tcp.stream", "tls.alert_message.level", "tls.alert_message.desc"],
                        max_rows=min(max_rows, 500), timeout=timeout, actor="engine")
    qids.append(qa["query_id"])
    alerts: list[dict[str, Any]] = []
    for r in qa["rows"]:
        s = str(r.get("tcp.stream", "") or "")
        hello = hello_by_stream.get(s)
        code = int(str(r.get("tls.alert_message.desc") or "-1").strip() or -1)
        direction = "unknown"
        if hello:
            direction = "client_to_server" if r.get("ip.src") == hello.get("ip.src") else "server_to_client"
        alerts.append({
            "frame": r.get("frame.number"), "stream": s or None,
            "desc": code, "alert_name": TLS_ALERTS.get(code, f"code {code}"),
            "level": r.get("tls.alert_message.level", ""), "sni": (hello or {}).get("tls.handshake.extensions_server_name", "") or "",
            "direction": direction, "src": f"{r.get('ip.src', '')}:{r.get('tcp.srcport', '')}".rstrip(":"),
            "dst": f"{r.get('ip.dst', '')}:{r.get('tcp.dstport', '')}".rstrip(":"),
        })
    reasons: list[str] = []
    if not rows:
        reasons.append("No ClientHello observed: capture may start mid-session or the handshake was not captured.")
    if alerts:
        counts = Counter(a["alert_name"] for a in alerts)
        reasons.append("Visible non-benign TLS alerts: " + ", ".join(f"{k} x{v}" for k, v in counts.most_common(5))
                       + " (joined to SNI/direction in `alerts`).")
    keylog_info: dict[str, Any] | None = None
    plaintext_frames = 0
    matched_randoms = 0
    if kl is not None:
        matched_randoms = len(randoms_in_capture & kl["randoms"])
        keylog_info = {"entries": kl["entries"], "labels": kl["labels"], "matched_client_randoms": matched_randoms,
                       "capture_client_randoms_sampled": len(randoms_in_capture), "invalid_lines": kl["invalid_lines"]}
        if kl["invalid_lines"]:
            reasons.append(f"Ignored {kl['invalid_lines']} malformed keylog line(s); expected SSLKEYLOGFILE label/random/secret hex triples.")
        if matched_randoms == 0:
            reasons.append("No Client Random in the sampled ClientHellos matches the keylog (keys may be from another session/time, or the handshake is missing).")
        # Test decryption in one pass; never log the keylog path. Require the TLS layer on the
        # same frame so unrelated cleartext HTTP is never counted as decrypted TLS.
        plain_fields = "tls && (http.request || http2.headers.method || http3.headers.method)"
        argv = [case.tools.require("tshark"), "-n", "-r", str(cap), "-o", f"tls.keylog_file:{Path(keylog).expanduser().resolve()}",
                "-Y", plain_fields, "-T", "fields", "-e", "frame.number"]
        dres = run_subprocess(argv, timeout=timeout, max_output_bytes=8 * 1024 * 1024)
        plaintext_frames = sum(1 for line in dres.stdout.splitlines() if line.strip())
        keylog_abs = str(Path(keylog).expanduser().resolve())
        safe_err = dres.stderr[:300].replace(keylog_abs, "<KEYLOG>").replace(Path(keylog).name, "<KEYLOG>")
        rec = case.log_query("tshark TLS decryption probe", redact_argv(argv), exit_code=dres.returncode, duration_ms=dres.duration_ms,
                             stdout=dres.stdout, summary=f"TLS-decrypted plaintext HTTP frames with keylog: {plaintext_frames}",
                             returned=plaintext_frames, actor="engine",
                             error=(safe_err if dres.returncode != 0 else None))
        qids.append(rec.id)
        if plaintext_frames > 0 and matched_randoms > 0:
            status = "decryptable"
            reasons = ["Matching Client Random(s) found and TLS-decrypted plaintext HTTP/2/3 frames decoded."]
        elif rows and kl["entries"] > 0 and matched_randoms > 0:
            status = "keys_match_but_no_http"
            reasons.append("Keylog matches ClientHello(s) but no TLS-decrypted plaintext HTTP/1.x/2/3 frames were decoded; traffic may be another protocol, HTTP/3/QUIC, or incomplete.")
        elif plaintext_frames > 0 and matched_randoms == 0:
            status = "not_decryptable"
            reasons.append("Cleartext HTTP is present in the capture, but no sampled ClientHello random matched the keylog; TLS decryption is not verified.")
        else:
            status = "not_decryptable"
    else:
        status = "keylog_required" if rows else "handshake_missing"
    return {"status": status, "tls_frames": tls_frames, "quic_frames": quic_frames,
            "client_hellos": len(rows), "hellos_truncated": q["truncated"], "hellos_matched": q["matched"],
            "snis": snis[:50], "alerts": alerts[:100], "alerts_truncated": qa["truncated"],
            "keylog": keylog_info, "plaintext_frames": plaintext_frames,
            "reasons": reasons or ["ClientHello(s) observed; no keylog supplied, so encrypted payload cannot be decrypted."],
            "query_ids": qids}
