"""Natural-language -> validated Wireshark display filter (rule-based + optional LLM).

Rule-based patterns cover the most common network-engineering requests with
zero cloud dependency. If a provider is supplied, the LLM's JSON is still
validated and tested against the capture before being returned.

Rules are intentionally conservative: when a request names a specific scope
(host, stream, threshold, status code, suffix) the emitted filter must honour it,
or the request fails with a clear error instead of returning a broader filter
that silently looks successful.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .util import SharkSleuthError, truncate_text
from .wireshark import count_matches, validate_filter

_DISPLAY_WARNING = (
    "This is a Wireshark DISPLAY filter (-Y), not a capture/BPF filter (-f). "
    "A valid filter with zero matches is not proof that traffic never happened."
)

_EXAMPLES = [
    ("DNS NXDOMAIN for example.com", "DNS errors for one domain"),
    ("DNS queries to .ru domains", "DNS queries for a TLD/suffix"),
    ("find DNS responses slower than 2 seconds", "threshold honoured"),
    ("show HTTP 500s", "plural status codes"),
    ("HTTP 4xx or 5xx", "status classes"),
    ("show packets from 10.1.2.3 to 10.1.2.4", "directional host pair"),
    ("packets between 10.0.0.10 and 10.0.0.20", "bidirectional host pair"),
    ("all retransmissions for stream 0", "stream-scoped TCP flags"),
    ("TCP zero window", "TCP analysis flag"),
    ("TLS handshake failures", "TLS alert code"),
    ("show me the TLS problem", "non-benign TLS alerts"),
    ("DHCP NAK packets", "DHCP message type"),
    ("ARP conflicts", "ARP duplicate-address expert flag"),
    ("show SYN scan attempts from 10.0.0.99", "SYN-only probes from a host"),
    ("show long DNS TXT queries", "long DNS names / TXT"),
    ("why is this slow", "common slow-app indicators"),
    ("tcp.port == 443", "raw display filter passed through after validation"),
]


def _extract_domain(text: str) -> str | None:
    # Explicit suffix/wildcard first: "*.ru", ".ru", "*.example.com".
    m = re.search(r"(?:^|\s)(?:\*\.|\.)([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}|[a-z]{2,})\b", text, re.I)
    if m:
        suffix = m.group(1).lower()
        if suffix not in {"e.g", "i.e"}:
            return "." + suffix
    m = re.search(r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b", text, re.I)
    if not m:
        return None
    dom = m.group(1)
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", dom) or dom.lower() in {"e.g", "i.e"}:
        return None
    return dom


def _extract_ips(text: str) -> list[str]:
    out: list[str] = []
    for ip in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text):
        if ip not in out:
            out.append(ip)
    return out


def _extract_port(text: str) -> int | None:
    m = re.search(r"\b(?:(?:tcp|udp)\.)?(?:dst|dest(?:ination)?|src|source)?\s*port\s+(\d{1,5})\b", text, re.I)
    if m and 0 < int(m.group(1)) <= 65535:
        return int(m.group(1))
    return None


def _extract_stream(text: str) -> int | None:
    m = re.search(r"\b(?:tcp\.)?stream\s*(?:==|=|number\s*)?(\d+)\b", text, re.I)
    if m:
        return int(m.group(1))
    return None


def _extract_threshold(low: str, default: float) -> float:
    m = re.search(
        r"(?:slower than|over|above|more than|greater than|exceeds|>)\s*(\d+(?:\.\d+)?)\s*"
        r"(ms|msec|millisecond(?:s)?|s|sec(?:ond)?s?)?\b",
        low,
    )
    if not m:
        return default
    try:
        val = float(m.group(1))
    except ValueError:
        return default
    unit = (m.group(2) or "s").lower()
    if unit.startswith(("ms", "msec", "milli")):
        val /= 1000.0
    if val <= 0 or val > 3600:
        return default
    return val


def _num(value: float) -> str:
    return f"{value:g}"


def _domain_contains(field: str, dom: str) -> str:
    return f'{field} contains "{dom}"'


def rule_based_filter(text: str) -> dict[str, Any]:
    """Return {filter, explanation, clauses, warnings} for common requests."""
    t = text.strip()
    low = t.lower()
    clauses: list[str] = []
    notes: list[str] = []
    warnings: list[str] = [_DISPLAY_WARNING]
    dom = _extract_domain(t)
    ips = _extract_ips(t)
    ip = ips[0] if ips else None
    port = _extract_port(t)
    stream = _extract_stream(t)

    # Remove IPs and port numbers before scanning for HTTP status codes ("10.100.0.5" is not HTTP 100).
    low_no_addr = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", " ", low)
    low_no_addr = re.sub(r"\bport\s+\d{1,5}\b", " ", low_no_addr)

    # ---- DNS ----
    if "nxdomain" in low or ("dns" in low and "no such name" in low) or ("dns" in low and "rcode" in low and "3" in low):
        clauses += ["dns.flags.response == 1", "dns.flags.rcode == 3"]
        notes.append("rcode 3 = NXDOMAIN; responses only (the query itself has rcode 0).")
        if dom:
            clauses.append(_domain_contains("dns.qry.name", dom))
    elif "servfail" in low or ("dns" in low and "server failure" in low):
        clauses += ["dns.flags.response == 1", "dns.flags.rcode == 2"]
        if dom:
            clauses.append(_domain_contains("dns.qry.name", dom))
    elif "refused" in low and "dns" in low:
        clauses += ["dns.flags.response == 1", "dns.flags.rcode == 5"]
    elif "dns" in low and any(x in low for x in ("problem", "error", "errors", "issue", "issues", "fail", "failed", "failure")):
        clauses += ["dns.flags.response == 1", "dns.flags.rcode != 0"]
        notes.append("Shows DNS responses with a non-zero rcode (NXDOMAIN/SERVFAIL/REFUSED and others).")
        if dom:
            clauses.append(_domain_contains("dns.qry.name", dom))
    elif "dns" in low and any(x in low for x in ("slow", "latency", "slow response", "slow lookup")):
        thr = _extract_threshold(low, 0.5)
        clauses.append(f"dns.time > {_num(thr)}")
        notes.append(f"dns.time > {_num(thr)} s; dns.time is available on responses matched to a request; adjust the threshold as needed.")
        if dom:
            clauses.append(_domain_contains("dns.qry.name", dom))
    elif "dns" in low and ("timeout" in low or "timed out" in low or "time out" in low):
        thr = _extract_threshold(low, 2.0)
        clauses.append(f"dns.time > {_num(thr)}")
        notes.append(f"Approximate: shows DNS responses slower than {_num(thr)} s. A true timeout has no response; also check retransmitted queries separately.")
        if dom:
            clauses.append(_domain_contains("dns.qry.name", dom))
    elif "dns" in low and any(x in low for x in ("tunnel", "tunneling", "tunnelling", "exfil")):
        clauses.append("len(dns.qry.name) > 40")
        notes.append("Long DNS names (>40 characters) are a tunnel/exfil heuristic, not proof; pair with query volume and entropy analysis.")
        if "txt" in low:
            clauses.append("dns.qry.type == 16")
            notes.append("dns.qry.type == 16 = TXT queries.")
        if dom:
            clauses.append(_domain_contains("dns.qry.name", dom))
    elif "dns" in low and ("long" in low) and any(x in low for x in ("name", "query", "queries", "domain")):
        clauses.append("len(dns.qry.name) > 40")
        notes.append("Long DNS names (>40 characters); adjust the length threshold as needed.")
        if "txt" in low:
            clauses.append("dns.qry.type == 16")
        if dom:
            clauses.append(_domain_contains("dns.qry.name", dom))
    elif "dns" in low and ("query" in low or "queries" in low or "request" in low):
        clauses.append("dns.flags.response == 0")
        if dom:
            clauses.append(_domain_contains("dns.qry.name", dom))
    elif "dns" in low and ("response" in low or "reply" in low or "answer" in low):
        clauses.append("dns.flags.response == 1")
        if dom:
            clauses.append(_domain_contains("dns.qry.name", dom))
    elif "dns" in low:
        clauses.append("dns")
        if dom:
            clauses.append(_domain_contains("dns.qry.name", dom))

    # ---- DHCP ----
    if "dhcp" in low:
        type_map = [("discover", 1), ("offer", 2), ("request", 3), ("decline", 4), ("ack", 5), ("nak", 6), ("release", 7), ("inform", 8)]
        chosen = [v for k, v in type_map if re.search(rf"\b{k}\b", low)]
        if chosen:
            clauses.append("(" + " || ".join(f"dhcp.option.dhcp == {v}" for v in chosen) + ")")
        elif any(x in low for x in ("problem", "error", "issue", "fail")):
            clauses.append("(dhcp.option.dhcp == 6 || dhcp.option.dhcp == 4)")
            notes.append("Shows DHCP NAK (6) and Decline (4); incomplete DORA exchanges need multi-frame analysis (`sharksleuth analyze`).")
        else:
            clauses.append("dhcp")

    # ---- ARP ----
    if "arp" in low and ("duplicate" in low or "conflict" in low or "spoof" in low):
        clauses.append("(arp.duplicate-address-detected || arp.duplicate-address-frame)")
    elif "arp" in low:
        clauses.append("arp")

    # ---- TLS / SSL / HTTPS ----
    if "tls" in low or "ssl" in low or "https" in low:
        if "unknown ca" in low or "unknown_ca" in low or "unknown certificate authority" in low:
            clauses.append("tls.alert_message.desc == 48")
            notes.append("Alert 48 = unknown_ca (server certificate chain not trusted by the client). TLS 1.3 encrypts many alerts; absence of visible alerts is not proof of health.")
        elif ("handshake" in low and "fail" in low) or "handshake_failure" in low:
            clauses.append("tls.alert_message.desc == 40")
            notes.append("Alert 40 = handshake_failure (no common version/cipher or policy rejection); it does not name the exact parameter. TLS 1.3 encrypts many alerts.")
        elif any(x in low for x in ("problem", "problems", "issue", "issues", "error", "errors", "alert", "failure", "failed")):
            clauses.append("(tls.alert_message.desc && tls.alert_message.desc != 0 && tls.alert_message.desc != 90)")
            notes.append("Shows non-benign TLS alerts (excludes routine close_notify=0 and user_canceled=90). TLS 1.3 encrypts many alerts; absence of visible alerts is not proof of health.")
        elif "client hello" in low or "clienthello" in low or "sni" in low or "server name" in low or "handshake" in low:
            clauses.append("tls.handshake.type == 1")
            if dom:
                clauses.append(_domain_contains("tls.handshake.extensions_server_name", dom))
        elif "decrypt" in low or "plaintext" in low:
            clauses.append("http.request || http2.headers.method || http3.headers.method")
            notes.append("This filter only shows plaintext after decryption. Supply a keylog with `--keylog` on analyze/tls check.")
        else:
            clauses.append("tls")
            if dom:
                clauses.append(_domain_contains("tls.handshake.extensions_server_name", dom))

    # ---- HTTP ----
    if "http" in low or "web" in low:
        numeric_codes = [int(m) for m in re.findall(r"\b([1-5]\d\d)s?\b", low_no_addr) if 100 <= int(m) <= 599]
        if numeric_codes:
            uniq = list(dict.fromkeys(numeric_codes))
            clauses.append("(" + " || ".join(f"http.response.code == {c}" for c in uniq) + ")" if len(uniq) > 1
                           else f"http.response.code == {uniq[0]}")
            notes.append("Exact HTTP status code match: " + ", ".join(str(c) for c in uniq) + ".")
        elif any(x in low for x in ("3xx", "4xx", "5xx")):
            ranges: list[str] = []
            if "3xx" in low:
                ranges.append("http.response.code >= 300 && http.response.code < 400")
            if "4xx" in low:
                ranges.append("http.response.code >= 400 && http.response.code < 500")
            if "5xx" in low:
                ranges.append("http.response.code >= 500 && http.response.code < 600")
            clauses.append(ranges[0] if len(ranges) == 1 else "(" + " || ".join(f"({r})" for r in ranges) + ")")
        elif any(x in low for x in ("error", "errors", "failed", "failure", "bad status", "problem", "problems", "issue", "issues")):
            clauses.append("http.response.code >= 400")
            notes.append("HTTP error responses (status >= 400).")
        elif "slow" in low or "latency" in low or "took long" in low:
            thr = _extract_threshold(low, 1.0)
            clauses.append(f"http.time > {_num(thr)}")
            notes.append(f"http.time > {_num(thr)} s with TCP reassembly is measured to the last reassembled response segment, not pure server think time.")
        else:
            if "request" in low:
                clauses.append("http.request")
            elif "response" in low:
                clauses.append("http.response")
            if any(x in low for x in ("post", "put", "delete", "patch")):
                for meth in ("POST", "PUT", "DELETE", "PATCH"):
                    if re.search(rf"\b{meth.lower()}\b", low):
                        clauses.append(f'http.request.method == "{meth}"')
            elif re.search(r"\bget\b", low):
                clauses.append('http.request.method == "GET"')
            if dom:
                clauses.append(f'http.host contains "{dom}"')
            if not any(c.startswith("http") for c in clauses):
                clauses.append("http")

    # ---- TCP flags / analysis ----
    tcp_handshake = ("handshake" in low and "tcp" in low and not ("tls" in low or "ssl" in low or "https" in low))
    if "zero window" in low or "zerowindow" in low or "zero-window" in low:
        clauses.append("tcp.analysis.zero_window")
    if "retrans" in low:
        clauses.append("(tcp.analysis.retransmission || tcp.analysis.fast_retransmission)")
    if "duplicate ack" in low or "dup ack" in low:
        clauses.append("tcp.analysis.duplicate_ack")
    if "reset" in low or re.search(r"\brst\b", low):
        clauses.append("tcp.flags.reset == 1")
    if ("syn" in low and ("scan" in low or "only" in low or "attempt" in low)) or "port scan" in low:
        clauses.append("tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.flags.reset == 0")
        notes.append("SYN-only probes (SYN set, ACK/RST clear). A scan heuristic needs multiple destination ports from one source; use `sharksleuth analyze` for fan-out detection.")
    elif "unanswered syn" in low or ("syn" in low and ("unanswered" in low or "no response" in low)):
        clauses.append("tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.analysis.retransmission")
        notes.append("Retransmitted SYN-only packets approximate unanswered connection attempts; check the cited frames.")
    elif any(x in low for x in ("failed connection", "connection failure", "connection refused", "connection failures")):
        clauses.append("(tcp.flags.reset == 1 || (tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.analysis.retransmission))")
        notes.append("Shows resets and retransmitted SYN-only attempts; a refused connection is usually a SYN followed by RST, while a silent drop shows SYN retransmissions.")
    elif tcp_handshake:
        if any(x in low for x in ("fail", "problem", "issue", "error")):
            clauses.append("(tcp.flags.syn == 1 && tcp.flags.ack == 0) || tcp.flags.reset == 1")
            notes.append("TCP handshake problems are not a single flag: this shows connection attempts (SYN) and resets (RST); look for a SYN with no SYN-ACK or an immediate RST.")
        else:
            clauses.append("tcp.flags.syn == 1")
            notes.append("SYN flag set (includes SYN and SYN-ACK); use `&& tcp.flags.ack == 0` for connection attempts only.")
    elif "syn" in low:
        clauses.append("tcp.flags.syn == 1")
        notes.append("SYN flag set (includes SYN and SYN-ACK); add `&& tcp.flags.ack == 0` for connection attempts only.")
    if "out of order" in low or "out-of-order" in low:
        clauses.append("tcp.analysis.out_of_order")
    if "lost segment" in low or "previous segment" in low:
        clauses.append("tcp.analysis.lost_segment")

    if "icmp" in low or "ping" in low:
        clauses.append("icmp")
    if re.search(r"\budp\b", low) and not any("udp." in c or c.startswith("udp") for c in clauses):
        clauses.append("udp")
    if re.search(r"\btcp\b", low) and not any("tcp." in c or c.startswith("tcp") for c in clauses):
        clauses.append("tcp")

    # ---- generic slow request (no protocol named) ----
    if "slow" in low and not clauses:
        thr = _extract_threshold(low, 0.5)
        http_thr = _extract_threshold(low, 1.0)
        clauses.append(
            f"(http.time > {_num(http_thr)} || dns.time > {_num(thr)} || tcp.analysis.zero_window || "
            "tcp.analysis.retransmission || tcp.analysis.fast_retransmission)"
        )
        notes.append("Shows common slow-application indicators (slow HTTP/DNS, zero window, retransmissions). Run `sharksleuth analyze` for ranked, frame-cited findings.")

    # ---- address / port / direction ----
    if len(ips) >= 2:
        a, b = ips[0], ips[1]
        if "between" in low:
            clauses.append(f"ip.addr == {a} && ip.addr == {b}")
            notes.append("Both hosts must appear (either direction).")
        elif re.search(r"\bfrom\s+" + re.escape(a) + r"\b.*\bto\s+" + re.escape(b) + r"\b", low):
            clauses.append(f"ip.src == {a} && ip.dst == {b}")
            notes.append(f"Directional: {a} → {b}.")
        elif re.search(r"\bfrom\s+" + re.escape(b) + r"\b.*\bto\s+" + re.escape(a) + r"\b", low):
            clauses.append(f"ip.src == {b} && ip.dst == {a}")
            notes.append(f"Directional: {b} → {a}.")
        else:
            clauses.append(f"ip.addr == {a} && ip.addr == {b}")
            notes.append("Both hosts must appear (either direction).")
    elif ip:
        if re.search(r"\bfrom\s+" + re.escape(ip), low):
            clauses.append(f"ip.src == {ip}")
        elif re.search(r"\bto\s+" + re.escape(ip), low):
            clauses.append(f"ip.dst == {ip}")
        else:
            clauses.append(f"ip.addr == {ip}")
    if port:
        if re.search(r"\bsource\s+port\b|\bsrc\s+port\b", low):
            clauses.append(f"tcp.srcport == {port}")
        elif re.search(r"\bdest(?:ination)?\s+port\b|\bdst\s+port\b", low):
            clauses.append(f"tcp.dstport == {port}")
        else:
            clauses.append(f"(tcp.port == {port} || udp.port == {port})")
    if stream is not None and not ("dns" in low and "tcp" not in low):
        clauses.append(f"tcp.stream == {stream}")

    if "beacon" in low:
        notes.append("Beaconing is a timing pattern; this filter only narrows the host/port. Use `sharksleuth analyze` or `ask` to test periodicity.")

    # Deduplicate, drop generic protocol clauses already implied by a specific one.
    out: list[str] = []
    for c in clauses:
        if c not in out:
            out.append(c)
    specific = any(
        any(tok in c for tok in ("dns.", "http.", "tls.", "dhcp.", "arp.", "tcp.", "icmp", "len("))
        for c in out
    )
    if specific:
        out = [c for c in out if c not in {"dns", "http", "tls", "dhcp", "arp"}]
    # Drop redundant generic alert clause when a specific TLS alert code is already present.
    if any(c.startswith("tls.alert_message.desc ==") for c in out):
        out = [c for c in out if c != "(tls.alert_message.desc && tls.alert_message.desc != 0 && tls.alert_message.desc != 90)"]
    # Drop generic http.request/http.response if a method/code clause is already present.
    if any(c.startswith("http.response.code") for c in out):
        out = [c for c in out if c not in {"http.request", "http.response"}]
    if any(c.startswith("http.request.method") for c in out):
        out = [c for c in out if c != "http.request"]
    if not out:
        examples = "; ".join(f'"{ex}"' for ex, _ in _EXAMPLES[:8])
        raise SharkSleuthError(
            "Could not map that description to a filter with the offline rule set. "
            "Try mentioning a protocol (dns/http/tls/tcp/dhcp/arp), an IP, a port, a stream number, a status code, "
            f"or a known pattern (nxdomain, zero window, retransmission, TLS alert, SYN scan). Examples: {examples}. "
            "You can also paste a raw display filter (validated), or configure an LLM profile."
        )
    flt = " && ".join(out)
    explanation = "Display filter built from: " + "; ".join(notes or ["matching protocol/field conditions"]).strip()
    return {"filter": flt, "explanation": explanation, "clauses": out, "warnings": warnings}


def llm_filter(description: str, provider: Any, *, capture: str | None = None) -> dict[str, Any]:
    system = (
        "You write Wireshark DISPLAY filters (not BPF capture filters). Return ONLY JSON: "
        '{"filter":"...","explanation":"..."}. Use exact field names; never invent fields. '
        "Remember: ip.addr matches either direction; http is plaintext HTTP/1.x only; HTTPS is tls unless decrypted; "
        "DNS errors are dns.flags.response == 1 && dns.flags.rcode != 0; zero window is tcp.analysis.zero_window. "
        "Honour every scope in the request (hosts, stream number, status code, time threshold, TLD); never drop a constraint."
    )
    resp = provider.chat([{"role": "user", "content": f"Capture: {capture or 'unknown'}\nRequest: {description}"}],
                         tools=None, system=system)
    text = (resp.text or "").strip()
    text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.I)
    text = re.sub(r"\s*```$", "", text)
    try:
        obj = json.loads(text)
        if not isinstance(obj, dict) or not isinstance(obj.get("filter"), str):
            raise ValueError("missing filter")
    except Exception as exc:  # noqa: BLE001
        raise SharkSleuthError(f"LLM did not return valid filter JSON: {truncate_text(text, 200)}") from exc
    return {"filter": obj["filter"].strip(), "explanation": str(obj.get("explanation") or "").strip(), "clauses": [],
            "warnings": [_DISPLAY_WARNING]}


def _looks_like_display_filter(text: str) -> bool:
    s = text.strip()
    if re.search(r"(==|!=|>=|<=|&&|\|\||\bcontains\b|\bmatches\b|\bicmp\b|\bip\.addr\b|\btcp\.|\budp\.|\bdns\.|\bhttp\.|\btls\.)", s, re.I):
        # Natural-language requests that merely mention a protocol word still go through the rules;
        # only operator/field syntax counts as a pasted display filter.
        return bool(re.search(r"(==|!=|>=|<=|&&|\|\||\bcontains\b|\bmatches\b)", s)) or bool(
            re.match(r"^[a-z_][a-z0-9_.]*\.[a-z0-9_.]+(\s*)$", s, re.I)
        )
    return False


def build_and_validate_filter(description: str, *, tools: Any, capture: str | None = None,
                              provider: Any | None = None) -> dict[str, Any]:
    """Generate a filter (LLM if provider given, else rules), validate it, and optionally test match count."""
    source = "rules"
    result: dict[str, Any] | None = None
    if provider is not None:
        try:
            result = llm_filter(description, provider, capture=capture)
            source = "llm"
            val = validate_filter(tools, result["filter"], capture)
            if not val["valid"]:
                result = None  # fall back to rules
        except Exception:  # noqa: BLE001
            result = None
    if result is None and _looks_like_display_filter(description):
        val = validate_filter(tools, description.strip(), capture)
        if not val["valid"]:
            raise SharkSleuthError(f"That looks like a Wireshark display filter, but TShark rejected it: {val.get('message', 'invalid syntax')}")
        result = {
            "filter": description.strip(),
            "explanation": "Provided as a Wireshark display filter; syntax validated.",
            "clauses": [],
            "warnings": [_DISPLAY_WARNING],
        }
        source = "provided"
    if result is None:
        result = rule_based_filter(description)
        source = "rules"
    val = validate_filter(tools, result["filter"], capture)
    result["source"] = source
    result["validation"] = val
    result["valid"] = val["valid"]
    if val["valid"] and capture:
        try:
            count = count_matches(tools, capture, result["filter"])
            result["matched"] = count["matched"]
            result["matched_bytes"] = count["bytes"]
            if count["matched"] == 0:
                result["warnings"].append("No matching frames in this capture. That can mean none exist, the wrong capture, encrypted/non-standard ports, or a scope mismatch — not proof of absence.")
        except Exception as exc:  # noqa: BLE001
            result["warnings"].append(f"Could not test match count: {truncate_text(str(exc), 160)}")
    def _dq(value: str) -> str:
        return '"' + str(value).replace('"', '\\"') + '"'

    if capture:
        result["tshark_command"] = f"tshark -n -r {_dq(capture)} -Y {_dq(result['filter'])}"
    result["wireshark_command"] = (f"wireshark -r {_dq(capture)} -Y {_dq(result['filter'])}" if capture
                                   else f"wireshark -Y {_dq(result['filter'])}")
    return result
