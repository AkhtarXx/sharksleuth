#!/usr/bin/env python3
"""Generate a deterministic, large, synthetic "enterprise" packet capture.

The generator writes a classic PCAP (little-endian, microsecond timestamps,
Ethernet linktype 1) using a streaming writer.  Python 3.11 standard library
only; no Scapy, no third-party packages.

Network model
-------------
* 120 client hosts: 10.20.0.2 - 10.20.0.121 (MAC 02:20:00:0a:14:<last>).
  The five hosts used for injected storylines (10.20.0.22, .31, .41, .52 and
  .99) are excluded from ordinary background traffic so their anomaly flows
  are unambiguous.
* 25 servers in 10.30.0.0/24: 10.30.0.10-.20, .40-.49 and .80-.83
  (MAC 02:30:00:00:00:<last>).  The DNS server is 10.30.0.53 (also MAC
  02:30:00:00:00:35).  The gateway is 10.20.0.1 (real MAC 00:1b:21:3c:4d:5e).
* Background packet budget targets:
    - 70% TCP application flows: HTTP/80, HTTPS/443, SSH/22, PostgreSQL/5432
      (many short flows plus six long-lived HTTP/HTTPS/DB flows).
    - 12% DNS over UDP/53 (normal NOERROR A-record query/response pairs).
    -  8% QUIC-like UDP/443 datagrams.  Payloads are opaque, framed with a
      QUIC-short-header-like first byte; TShark therefore treats them as UDP
      data on port 443 rather than emitting undecryptable-QUIC expert noise.
    -  5% ICMP echo request/reply.
    -  3% ARP request/reply.
    -  2% DHCP (renew/DORA) and NTP/123 ("DHCP/other").
  A deficit-based scheduler keeps the realised background mix close to these
  targets.  TCP handshakes, data segments, pure ACKs, FINs and sequence/ACK
  numbers are consistent; IPv4, TCP, UDP and ICMP checksums are valid.
  Payloads are deliberately small (0-200 bytes) so 1.2M packets stay roughly
  in the 150-300 MB range.

Injected anomalies (fixed block sizes, deterministic frame indices)
-------------------------------------------------------------------
Frame numbers are 1-based PCAP frame numbers.  Block start frames are derived
from the fractions below (so the slow-app block begins at 55% of --packets)
and adjusted if needed to avoid overlap.  Every anomaly frame is recorded in
the manifest's ``injected_frames`` list and the manifest's
``expected_findings`` contains the key frame numbers, streams and identifiers.

A) slow_app (starts at ~55%):
   HTTP/1.1 from 10.20.0.22:50000 to 10.30.0.80:80, responding with 1440 bytes
   in eight 180-byte segments.  Segment 3 is missing before the capture point;
   segments 4-6 arrive out of order and three duplicate ACKs trigger a server
   fast retransmission.  The client then advertises a zero receive window
   (window=0), the server sends three 1-byte zero-window probes at the next
   unsent sequence number, the client answers each with window=0, then sends a
   window update and the final two response segments complete the transfer.
   Port 80 (not 443) is used so the payload is plaintext, but because response
   segment 3 is missing TShark's HTTP dissector does not attach http.time to
   this flow (it remains TCP-visible); the slow HTTP/TTFB detector is exercised
   by the slow_http fixture and the boundary-straddling HTTP test instead.
   TShark reports duplicate ACKs, fast retransmission/retransmission,
   TCP Zero Window, ZeroWindowProbe, ZeroWindowProbeAck and Window Update.
B) DNS:
   - dns_errors: two NXDOMAIN and two SERVFAIL responses.
   - dns_slow: one query with a 1.2 s response delay.
   - dns_retrans: one query retransmitted 1.0 s later, then answered.
   - dns_tunnel: one query for a 206-character name under tunnel.example (TXT).
C) DHCP:
   - dhcp_dora: one complete Discover/Offer/Request/ACK lease.
   - dhcp_nak: Discover/Offer/Request/NAK (client requests 10.30.0.250).
D) TLS (TCP/443):
   - tls_api_fatal40: SNI api.example.test, server ServerHello then fatal alert
     handshake_failure (40).
   - tls_reset_fatal48: SNI reset.example.test, ServerHello then client fatal
     alert unknown_ca (48).
   - tls_api_fatal40_b: SNI api.example.test, server fatal alert 40 directly.
   (Three fatal alerts, two distinct SNI names.)
E) Security:
   - syn_scan: 10.20.0.99 SYN-scans 10.30.0.20 ports 22, 23, 53, 80, 443,
     8080, 8081, 8082; each probe is answered with RST-ACK, never SYN-ACK.
   - arp_conflict: real gateway MAC and rogue MAC 02:de:ad:be:ef:01 both claim
     10.20.0.1 via ARP; TShark flags duplicate IP address use.
F) dns_tunnel is item F above.

No packet payload contains anomaly labels or manifest text; expected answers
live only in the manifest JSON.

Usage
-----
    python scripts/generate_large_pcap.py --out big.pcap \
        --packets 1200000 --seed 42 --manifest manifest.json

Defaults: --packets 1200000, --seed 42.  If --manifest is omitted it defaults
to ``<out-stem>.manifest.json`` beside the PCAP.  The minimum supported
--packets value is 512 (enough room for every anomaly block, six long-lived
flows and their clean shutdown).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import struct
import sys
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

# ---------------------------------------------------------------------------
# Constants and address helpers
# ---------------------------------------------------------------------------

BASE_EPOCH = 1768471200  # 2026-01-15 10:00:00 UTC
BASE_EPOCH_US = BASE_EPOCH * 1_000_000
PCAP_GLOBAL_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
PCAP_SNAPLEN = 65535
MIN_PACKETS = 512
DEFAULT_PACKETS = 1_200_000
DEFAULT_SEED = 42

ETH_BROADCAST = b"\xff\xff\xff\xff\xff\xff"
ZERO_MAC = b"\x00\x00\x00\x00\x00\x00"
ZERO_IP = b"\x00\x00\x00\x00"
BROADCAST_IP = b"\xff\xff\xff\xff"
GATEWAY_MAC = bytes.fromhex("001b213c4d5e")
ROGUE_MAC = bytes.fromhex("02deadbeef01")

MASK32 = 0xFFFFFFFF

# TCP flags
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10

# TCP options (lengths are multiples of 4)
# Full: MSS 1460, SACK permitted, NOP, Window Scale=7, NOP, NOP (12 bytes).
SYN_OPTIONS_FULL = b"\x02\x04\x05\xb4\x04\x02\x01\x03\x03\x07\x01\x01"
# Basic: MSS 1460 + SACK permitted + two NOPs (8 bytes, no window scaling).
SYN_OPTIONS_BASIC = b"\x02\x04\x05\xb4\x04\x02\x01\x01"

# Host numbering
CLIENT_LASTS = tuple(range(2, 122))  # 120 clients: 10.20.0.2 .. 10.20.0.121
RESERVED_CLIENT_LASTS = frozenset({22, 31, 41, 52, 99})
NORMAL_CLIENT_LASTS = tuple(x for x in CLIENT_LASTS if x not in RESERVED_CLIENT_LASTS)
SERVER_LASTS = tuple([*range(10, 20), 20, *range(40, 50), 80, 81, 82, 83])  # 25
DNS_LAST = 53
GATEWAY_LAST = 1

CLIENT_IP_BY_LAST = [bytes((10, 20, 0, i)) for i in range(256)]
SERVER_IP_BY_LAST = [bytes((10, 30, 0, i)) for i in range(256)]
CLIENT_MAC_BY_LAST = [bytes((0x02, 0x20, 0x00, 0x0A, 0x14, i)) for i in range(256)]
SERVER_MAC_BY_LAST = [bytes((0x02, 0x30, 0x00, 0x00, 0x00, i)) for i in range(256)]
DNS_IP = SERVER_IP_BY_LAST[DNS_LAST]
DNS_MAC = SERVER_MAC_BY_LAST[DNS_LAST]
GATEWAY_IP = CLIENT_IP_BY_LAST[GATEWAY_LAST]

# ---------------------------------------------------------------------------
# Checksums and packet construction
# ---------------------------------------------------------------------------


def inet_checksum(data: bytes | bytearray) -> int:
    """Return the RFC 1071 Internet checksum as a host integer.

    The 16-bit words are summed in native endianness (faster on x86) and the
    folded result is byte-swapped on little-endian hosts so that packing with
    ``struct.pack('!H', result)`` yields the correct network-order bytes.
    """
    if len(data) & 1:
        data = bytes(data) + b"\x00"
    total = sum(memoryview(data).cast("H"))
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    total = (~total) & 0xFFFF
    if sys.byteorder == "little":
        total = ((total & 0x00FF) << 8) | (total >> 8)
    return total


def _ipv4_header(
    src_ip: bytes,
    dst_ip: bytes,
    proto: int,
    payload_len: int,
    ttl: int,
    ip_id: int,
) -> bytes:
    total_len = 20 + payload_len
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ip_id & 0xFFFF,
        0x4000,  # Don't Fragment
        ttl,
        proto,
        0,
        src_ip,
        dst_ip,
    )
    csum = inet_checksum(hdr)
    return hdr[:10] + struct.pack("!H", csum) + hdr[12:]


def build_tcp_frame(
    src_ip: bytes,
    dst_ip: bytes,
    src_mac: bytes,
    dst_mac: bytes,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    window: int,
    payload: bytes = b"",
    options: bytes = b"",
    ttl: int = 64,
    ip_id: int = 0,
) -> bytes:
    """Build an Ethernet/IPv4/TCP frame with valid IPv4 and TCP checksums."""
    tcp_hlen = 20 + len(options)
    data_offset = (tcp_hlen >> 2) << 4
    tcp_hdr = struct.pack(
        "!HHLLBBHHH",
        sport,
        dport,
        seq & MASK32,
        ack & MASK32,
        data_offset,
        flags,
        window & 0xFFFF,
        0,
        0,
    )
    seg = tcp_hdr + options + payload
    pseudo = src_ip + dst_ip + b"\x00\x06" + struct.pack("!H", len(seg))
    tcp_csum = inet_checksum(pseudo + seg)
    seg = seg[:16] + struct.pack("!H", tcp_csum) + seg[18:]
    ip_hdr = _ipv4_header(src_ip, dst_ip, 6, len(seg), ttl, ip_id)
    frame = dst_mac + src_mac + b"\x08\x00" + ip_hdr + seg
    if len(frame) < 60:
        frame += b"\x00" * (60 - len(frame))
    return frame


def build_udp_frame(
    src_ip: bytes,
    dst_ip: bytes,
    src_mac: bytes,
    dst_mac: bytes,
    sport: int,
    dport: int,
    payload: bytes,
    ttl: int = 64,
    ip_id: int = 0,
) -> bytes:
    """Build an Ethernet/IPv4/UDP frame with valid IPv4 and UDP checksums."""
    udp_len = 8 + len(payload)
    pseudo = src_ip + dst_ip + b"\x00\x11" + struct.pack("!H", udp_len)
    udp_hdr_zero = struct.pack("!HHHH", sport, dport, udp_len, 0)
    csum = inet_checksum(pseudo + udp_hdr_zero + payload)
    if csum == 0:
        csum = 0xFFFF  # UDP zero checksum means "no checksum"; transmit all ones
    udp_seg = struct.pack("!HHHH", sport, dport, udp_len, csum) + payload
    ip_hdr = _ipv4_header(src_ip, dst_ip, 17, udp_len, ttl, ip_id)
    frame = dst_mac + src_mac + b"\x08\x00" + ip_hdr + udp_seg
    if len(frame) < 60:
        frame += b"\x00" * (60 - len(frame))
    return frame


def build_icmp_frame(
    src_ip: bytes,
    dst_ip: bytes,
    src_mac: bytes,
    dst_mac: bytes,
    icmp_type: int,
    code: int,
    rest_of_header: bytes,
    payload: bytes,
    ttl: int = 64,
    ip_id: int = 0,
) -> bytes:
    """Build an Ethernet/IPv4/ICMP frame (echo request/reply)."""
    msg = struct.pack("!BBH", icmp_type, code, 0) + rest_of_header + payload
    csum = inet_checksum(msg)
    msg = msg[:2] + struct.pack("!H", csum) + msg[4:]
    ip_hdr = _ipv4_header(src_ip, dst_ip, 1, len(msg), ttl, ip_id)
    frame = dst_mac + src_mac + b"\x08\x00" + ip_hdr + msg
    if len(frame) < 60:
        frame += b"\x00" * (60 - len(frame))
    return frame


def build_arp_frame(
    eth_dst: bytes,
    eth_src: bytes,
    oper: int,
    sha: bytes,
    spa: bytes,
    tha: bytes,
    tpa: bytes,
) -> bytes:
    """Build a padded Ethernet/ARP frame (request oper=1, reply oper=2)."""
    arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, oper, sha, spa, tha, tpa)
    frame = eth_dst + eth_src + b"\x08\x06" + arp
    if len(frame) < 60:
        frame += b"\x00" * (60 - len(frame))
    return frame


class TcpFlow:
    """Small helper that tracks next sequence numbers for one TCP connection.

    ``client()``/``server()`` auto-allocate the next local sequence number,
    default the ACK number to the peer's next sequence number, and advance the
    local sequence number by payload length plus SYN/FIN.  Passing an explicit
    ``seq`` leaves the tracked next sequence number untouched, which is what
    retransmissions, zero-window probes and duplicate ACKs need.
    """

    __slots__ = (
        "c_ip",
        "s_ip",
        "c_mac",
        "s_mac",
        "c_port",
        "s_port",
        "c_seq",
        "s_seq",
        "c_win",
        "s_win",
        "c_ipid",
        "s_ipid",
        "c_ttl",
        "s_ttl",
    )

    def __init__(
        self,
        c_last: int,
        s_last: int,
        c_port: int,
        s_port: int,
        c_isn: int,
        s_isn: int,
        c_ipid: int = 0,
        s_ipid: int = 0,
        c_win: int = 64240,
        s_win: int = 65535,
        c_ttl: int = 64,
        s_ttl: int = 64,
    ) -> None:
        self.c_ip = CLIENT_IP_BY_LAST[c_last]
        self.s_ip = SERVER_IP_BY_LAST[s_last]
        self.c_mac = CLIENT_MAC_BY_LAST[c_last]
        self.s_mac = SERVER_MAC_BY_LAST[s_last]
        self.c_port = c_port
        self.s_port = s_port
        self.c_seq = c_isn & MASK32
        self.s_seq = s_isn & MASK32
        self.c_win = c_win
        self.s_win = s_win
        self.c_ipid = c_ipid & 0xFFFF
        self.s_ipid = s_ipid & 0xFFFF
        self.c_ttl = c_ttl
        self.s_ttl = s_ttl

    def _send(
        self,
        from_client: bool,
        flags: int,
        payload: bytes = b"",
        seq: int | None = None,
        ack: int | None = None,
        window: int | None = None,
        options: bytes = b"",
    ) -> bytes:
        if from_client:
            if seq is None:
                seq = self.c_seq
                self.c_seq = (
                    self.c_seq
                    + len(payload)
                    + (1 if flags & SYN else 0)
                    + (1 if flags & FIN else 0)
                ) & MASK32
            if ack is None:
                ack = self.s_seq if flags & ACK else 0
            if window is None:
                window = self.c_win
            ipid = self.c_ipid
            self.c_ipid = (ipid + 1) & 0xFFFF
            return build_tcp_frame(
                self.c_ip,
                self.s_ip,
                self.c_mac,
                self.s_mac,
                self.c_port,
                self.s_port,
                seq,
                ack,
                flags,
                window,
                payload,
                options,
                self.c_ttl,
                ipid,
            )

        if seq is None:
            seq = self.s_seq
            self.s_seq = (
                self.s_seq
                + len(payload)
                + (1 if flags & SYN else 0)
                + (1 if flags & FIN else 0)
            ) & MASK32
        if ack is None:
            ack = self.c_seq if flags & ACK else 0
        if window is None:
            window = self.s_win
        ipid = self.s_ipid
        self.s_ipid = (ipid + 1) & 0xFFFF
        return build_tcp_frame(
            self.s_ip,
            self.c_ip,
            self.s_mac,
            self.c_mac,
            self.s_port,
            self.c_port,
            seq,
            ack,
            flags,
            window,
            payload,
            options,
            self.s_ttl,
            ipid,
        )

    def client(
        self,
        flags: int,
        payload: bytes = b"",
        seq: int | None = None,
        ack: int | None = None,
        window: int | None = None,
        options: bytes = b"",
    ) -> bytes:
        return self._send(True, flags, payload, seq, ack, window, options)

    def server(
        self,
        flags: int,
        payload: bytes = b"",
        seq: int | None = None,
        ack: int | None = None,
        window: int | None = None,
        options: bytes = b"",
    ) -> bytes:
        return self._send(False, flags, payload, seq, ack, window, options)


# ---------------------------------------------------------------------------
# Application payload builders
# ---------------------------------------------------------------------------

HTTP_HOSTS = (
    "portal.example.test",
    "intranet.example.test",
    "orders.example.test",
    "cdn.example.test",
    "login.example.test",
)
HTTP_RESOURCES = ("orders", "users", "reports", "invoices", "sessions", "alerts")
NORMAL_SNI = (
    "portal.example.test",
    "cdn.example.test",
    "login.example.test",
    "intranet.example.test",
    "mail.example.test",
    "telemetry.example.test",
    "orders.example.test",
    "payments.example.test",
)
NORMAL_DNS_NAMES = (
    "api.corp.example.test",
    "cdn.corp.example.test",
    "login.corp.example.test",
    "db.corp.example.test",
    "mail.corp.example.test",
    "intranet.corp.example.test",
    "telemetry.corp.example.test",
    "orders.corp.example.test",
    "payments.corp.example.test",
    "auth.corp.example.test",
)


def http_request_payload(rng: random.Random, host: str, req_no: int) -> bytes:
    resource = rng.choice(HTTP_RESOURCES)
    suffix = f"?page={rng.randint(1, 9)}" if rng.random() < 0.30 else ""
    path = f"/api/v1/{resource}/{req_no}{suffix}"
    return (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: CorpMonitor/2.4\r\n"
        "Accept: application/json\r\n"
        "Connection: keep-alive\r\n"
        "\r\n"
    ).encode("ascii")


def http_response_payload(rng: random.Random, req_no: int) -> bytes:
    n_items = rng.randint(1, 3)
    items = ",".join(f'"sku-{rng.randint(1000, 9999)}"' for _ in range(n_items))
    body = f'{{"status":"ok","id":{req_no},"items":[{items}]}}'.encode("ascii")
    header = (
        "HTTP/1.1 200 OK\r\n"
        "Server: nginx/1.25.3\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: keep-alive\r\n"
        "\r\n"
    ).encode("ascii")
    return header + body


def build_slow_http_response(total_len: int = 1440) -> bytes:
    """Build an HTTP response of exactly ``total_len`` bytes (8 x 180)."""
    header = (
        "HTTP/1.1 200 OK\r\n"
        "Server: nginx/1.25.3\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {total_len}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    body_len = total_len - len(header)
    prefix = b'{"status":"ok","report":"hourly","rows":['
    unit = b'{"id":1,"value":42},'
    tail = b"]}"
    fill_len = body_len - len(prefix) - len(tail)
    body = prefix + (unit * (fill_len // len(unit) + 1))[:fill_len] + tail
    result = header + body
    assert len(result) == total_len
    return result


# --- TLS records -----------------------------------------------------------


def tls_record(content_type: int, payload: bytes, version: bytes = b"\x03\x03") -> bytes:
    return bytes((content_type,)) + version + struct.pack("!H", len(payload)) + payload


def tls_handshake(msg_type: int, body: bytes) -> bytes:
    return bytes((msg_type,)) + len(body).to_bytes(3, "big") + body


def tls_client_hello(sni: str, rng: random.Random) -> bytes:
    host = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(host)) + host
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0, len(sni_list)) + sni_list
    alpn_protos = b"\x02h2\x08http/1.1"
    alpn_data = struct.pack("!H", len(alpn_protos)) + alpn_protos
    ext_alpn = struct.pack("!HH", 16, len(alpn_data)) + alpn_data
    extensions = ext_sni + ext_alpn
    body = (
        b"\x03\x03"
        + rng.randbytes(32)
        + b"\x00"  # session id length 0
        + struct.pack("!H", 4)
        + b"\xc0\x2f\x00\x9c"  # ECDHE_RSA_AES_128_GCM_SHA256, RSA_AES_128_GCM_SHA256
        + b"\x01\x00"  # compression methods: null
        + struct.pack("!H", len(extensions))
        + extensions
    )
    return tls_record(22, tls_handshake(1, body), version=b"\x03\x01")


def tls_server_hello(rng: random.Random) -> bytes:
    body = (
        b"\x03\x03"
        + rng.randbytes(32)
        + b"\x00"  # session id length 0
        + b"\x00\x9c"  # selected cipher: TLS_RSA_WITH_AES_128_GCM_SHA256
        + b"\x00"  # compression null
        + b"\x00\x00"  # no extensions
    )
    return tls_record(22, tls_handshake(2, body))


def tls_server_hello_done() -> bytes:
    return tls_record(22, tls_handshake(14, b""))


def tls_client_key_exchange(rng: random.Random) -> bytes:
    # RSA-encrypted premaster secret: uint16 length + 128 opaque bytes
    body = struct.pack("!H", 128) + rng.randbytes(128)
    return tls_record(22, tls_handshake(16, body))


TLS_CCS = b"\x14\x03\x03\x00\x01\x01"  # ChangeCipherSpec


def tls_encrypted_handshake(rng: random.Random) -> bytes:
    return tls_record(20, rng.randbytes(40))


def tls_application_data(rng: random.Random, n: int) -> bytes:
    return tls_record(23, rng.randbytes(n))


def tls_encrypted_alert(rng: random.Random) -> bytes:
    return tls_record(21, rng.randbytes(24))


def tls_fatal_alert(description: int) -> bytes:
    return tls_record(21, bytes((2, description)))


# --- PostgreSQL v3 messages ------------------------------------------------


def pg_msg(tag: bytes, payload: bytes) -> bytes:
    return tag + struct.pack("!I", 4 + len(payload)) + payload


def pg_startup_payload() -> bytes:
    params = (
        b"user\x00appuser\x00"
        b"database\x00orders\x00"
        b"application_name\x00corpapp\x00\x00"
    )
    return struct.pack("!II", 8 + len(params), 196608) + params


def pg_auth_response_payload(rng: random.Random) -> bytes:
    return (
        pg_msg(b"R", struct.pack("!I", 0))  # AuthenticationOk
        + pg_msg(b"S", b"server_version\x0016.3\x00")
        + pg_msg(b"S", b"client_encoding\x00UTF8\x00")
        + pg_msg(b"K", struct.pack("!II", rng.randint(1000, 60000), rng.getrandbits(32)))
        + pg_msg(b"Z", b"I")  # ReadyForQuery
    )


def pg_query_payload(req_no: int) -> bytes:
    sql = f"SELECT id, status FROM orders WHERE id = {req_no};"
    return pg_msg(b"Q", sql.encode("ascii") + b"\x00")


def pg_query_response_payload(req_no: int) -> bytes:
    def field(name: bytes, oid: int, size: int) -> bytes:
        return (
            name
            + b"\x00"
            + struct.pack("!IhIhih", 0, 0, oid, size, -1, 0)
        )

    row_desc = struct.pack("!H", 2) + field(b"id", 23, 4) + field(b"status", 25, -1)
    id_bytes = str(req_no).encode("ascii")
    status = (b"shipped", b"pending", b"packed", b"delivered")[req_no % 4]
    data_row = (
        struct.pack("!H", 2)
        + struct.pack("!I", len(id_bytes))
        + id_bytes
        + struct.pack("!I", len(status))
        + status
    )
    return (
        pg_msg(b"T", row_desc)
        + pg_msg(b"D", data_row)
        + pg_msg(b"C", b"SELECT 1\x00")
        + pg_msg(b"Z", b"I")
    )


def pg_terminate_payload() -> bytes:
    return pg_msg(b"X", b"")


# --- SSH binary packets ----------------------------------------------------


def ssh_string(data: bytes) -> bytes:
    return struct.pack("!I", len(data)) + data


def ssh_binary_packet(payload: bytes, rng: random.Random) -> bytes:
    base = 4 + 1 + len(payload)
    pad = 8 - (base % 8)
    if pad < 4:
        pad += 8
    packet_len = 1 + len(payload) + pad
    return struct.pack("!IB", packet_len, pad) + payload + rng.randbytes(pad)


def ssh_kexinit_payload(rng: random.Random) -> bytes:
    name_lists = (
        b"curve25519-sha256",
        b"ssh-ed25519",
        b"aes128-ctr",
        b"aes128-ctr",
        b"hmac-sha2-256",
        b"hmac-sha2-256",
        b"none",
        b"none",
        b"",
        b"",
    )
    return (
        bytes((20,))
        + rng.randbytes(16)  # cookie
        + b"".join(ssh_string(x) for x in name_lists)
        + b"\x00"  # first_kex_packet_follows
        + b"\x00\x00\x00\x00"  # reserved
    )


def ssh_kexdh_init_payload(rng: random.Random) -> bytes:
    return bytes((30,)) + ssh_string(rng.randbytes(32))


def ssh_kexdh_reply_payload(rng: random.Random) -> bytes:
    host_key_blob = ssh_string(b"ssh-ed25519") + ssh_string(rng.randbytes(32))
    signature_blob = ssh_string(b"ssh-ed25519") + ssh_string(rng.randbytes(64))
    return (
        bytes((31,))
        + ssh_string(host_key_blob)
        + ssh_string(rng.randbytes(32))
        + ssh_string(signature_blob)
    )


SSH_SERVER_BANNER = b"SSH-2.0-OpenSSH_9.6\r\n"
SSH_CLIENT_BANNER = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"


# --- DNS -------------------------------------------------------------------


def encode_dns_name(name: str) -> bytes:
    out = bytearray()
    for label in name.split("."):
        raw = label.encode("ascii")
        if not raw or len(raw) > 63:
            raise ValueError(f"invalid DNS label length in {name!r}")
        out.append(len(raw))
        out += raw
    out.append(0)
    if len(out) > 255:
        raise ValueError(f"DNS name too long ({len(name)} chars): {name!r}")
    return bytes(out)


def build_dns_message(
    txid: int,
    flags: int,
    qname: str,
    qtype: int = 1,
    qclass: int = 1,
    answers: Iterable[tuple[bytes, int, int, int, bytes]] | None = None,
) -> bytes:
    """Minimal DNS message.  ``answers`` items are (name_wire, type, class, ttl, rdata)."""
    answer_list = list(answers) if answers else []
    qname_wire = encode_dns_name(qname)
    header = struct.pack(
        "!HHHHHH", txid & 0xFFFF, flags, 1, len(answer_list), 0, 0
    )
    body = qname_wire + struct.pack("!HH", qtype, qclass)
    for name_wire, atype, aclass, ttl, rdata in answer_list:
        body += name_wire + struct.pack("!HHIH", atype, aclass, ttl, len(rdata)) + rdata
    return header + body


TUNNEL_LABEL_1 = ("a7f3c9e1" * 8)[:63]
TUNNEL_LABEL_2 = ("5d2b8e4f" * 8)[:63]
TUNNEL_LABEL_3 = ("c1a9" * 16)[:63]
TUNNEL_QNAME = f"{TUNNEL_LABEL_1}.{TUNNEL_LABEL_2}.{TUNNEL_LABEL_3}.tunnel.example"
assert len(TUNNEL_QNAME) == 206


# --- DHCP ------------------------------------------------------------------


def dhcp_option(code: int, value: bytes) -> bytes:
    return bytes((code, len(value))) + value


def build_dhcp_payload(
    op: int,
    xid: int,
    flags: int,
    ciaddr: bytes,
    yiaddr: bytes,
    siaddr: bytes,
    giaddr: bytes,
    chaddr: bytes,
    options: bytes,
) -> bytes:
    fixed = struct.pack(
        "!BBBBIHH4s4s4s4s",
        op,
        1,  # Ethernet
        6,  # hardware address length
        0,  # hops
        xid & MASK32,
        0,  # secs
        flags,
        ciaddr,
        yiaddr,
        siaddr,
        giaddr,
    )
    fixed += chaddr.ljust(16, b"\x00") + b"\x00" * 64 + b"\x00" * 128
    assert len(fixed) == 236
    body = fixed + b"\x63\x82\x53\x63" + options + b"\xff"
    if len(body) & 3:
        body += b"\x00" * (4 - (len(body) & 3))
    return body


DHCP_SUBNET_MASK = b"\xff\xff\xff\x00"
DHCP_ROUTER = GATEWAY_IP
DHCP_DNS = DNS_IP
DHCP_SERVER_ID = DNS_IP
DHCP_LEASE = 86400
DHCP_T1 = 43200
DHCP_T2 = 75600
DHCP_PRL = bytes((1, 3, 6, 15, 51, 58, 59))


def _dhcp_lease_options(msg_type: int, extra: bytes = b"") -> bytes:
    return (
        dhcp_option(53, bytes((msg_type,)))
        + dhcp_option(54, DHCP_SERVER_ID)
        + dhcp_option(51, struct.pack("!I", DHCP_LEASE))
        + dhcp_option(1, DHCP_SUBNET_MASK)
        + dhcp_option(3, DHCP_ROUTER)
        + dhcp_option(6, DHCP_DNS)
        + dhcp_option(58, struct.pack("!I", DHCP_T1))
        + dhcp_option(59, struct.pack("!I", DHCP_T2))
        + extra
    )


def build_dhcp_discover_payload(
    client_mac: bytes, xid: int, requested_ip: bytes | None = None
) -> bytes:
    opts = (
        dhcp_option(53, b"\x01")
        + dhcp_option(61, b"\x01" + client_mac)
        + (dhcp_option(50, requested_ip) if requested_ip is not None else b"")
        + dhcp_option(55, DHCP_PRL)
        + dhcp_option(57, struct.pack("!H", 1500))
    )
    return build_dhcp_payload(
        1, xid, 0x8000, ZERO_IP, ZERO_IP, ZERO_IP, ZERO_IP, client_mac, opts
    )


def build_dhcp_offer_payload(
    client_mac: bytes, xid: int, offered_ip: bytes, server_ip: bytes = DHCP_SERVER_ID
) -> bytes:
    opts = _dhcp_lease_options(2)
    return build_dhcp_payload(
        2, xid, 0x8000, ZERO_IP, offered_ip, server_ip, ZERO_IP, client_mac, opts
    )


def build_dhcp_request_payload(
    client_mac: bytes,
    xid: int,
    requested_ip: bytes,
    server_ip: bytes = DHCP_SERVER_ID,
    ciaddr: bytes = ZERO_IP,
    broadcast: bool = True,
) -> bytes:
    opts = (
        dhcp_option(53, b"\x03")
        + dhcp_option(61, b"\x01" + client_mac)
        + dhcp_option(50, requested_ip)
        + dhcp_option(54, server_ip)
        + dhcp_option(55, DHCP_PRL)
    )
    flags = 0x8000 if broadcast else 0
    return build_dhcp_payload(
        1, xid, flags, ciaddr, ZERO_IP, ZERO_IP, ZERO_IP, client_mac, opts
    )


def build_dhcp_ack_payload(
    client_mac: bytes,
    xid: int,
    assigned_ip: bytes,
    ciaddr: bytes = ZERO_IP,
    server_ip: bytes = DHCP_SERVER_ID,
    broadcast: bool = True,
) -> bytes:
    opts = _dhcp_lease_options(5)
    flags = 0x8000 if broadcast else 0
    return build_dhcp_payload(
        2, xid, flags, ciaddr, assigned_ip, server_ip, ZERO_IP, client_mac, opts
    )


def build_dhcp_nak_payload(
    client_mac: bytes,
    xid: int,
    server_ip: bytes = DHCP_SERVER_ID,
    message: bytes = b"requested address not on subnet",
) -> bytes:
    opts = (
        dhcp_option(53, b"\x06")
        + dhcp_option(54, server_ip)
        + dhcp_option(56, message)
    )
    return build_dhcp_payload(
        2, xid, 0x8000, ZERO_IP, ZERO_IP, ZERO_IP, ZERO_IP, client_mac, opts
    )


# --- NTP -------------------------------------------------------------------


def build_ntp_payloads(rng: random.Random) -> tuple[bytes, bytes]:
    """Return (client request, server response) 48-byte NTPv4 payloads."""
    # NTP timestamp: 32-bit seconds since 1900 + 32-bit fraction.  Use a fixed
    # era offset derived from BASE_EPOCH (1900->1970 is 2208988800 seconds).
    ntp_base_sec = BASE_EPOCH + 2208988800 + 86400
    t1 = ((ntp_base_sec & MASK32) << 32) | rng.getrandbits(32)
    delta_frac = rng.randint(200_000, 1_500_000)
    t2 = (t1 + delta_frac) & 0xFFFFFFFFFFFFFFFF
    t3 = (t2 + rng.randint(100_000, 900_000)) & 0xFFFFFFFFFFFFFFFF
    t_ref = (t1 - (64 << 32)) & 0xFFFFFFFFFFFFFFFF
    client = struct.pack(
        "!BBBbII4sQQQQ",
        0x23,  # LI=0, VN=4, Mode=3 (client)
        0,
        6,
        -6,
        0,
        0,
        b"\x00\x00\x00\x00",
        0,
        0,
        0,
        t1,
    )
    server = struct.pack(
        "!BBBbII4sQQQQ",
        0x24,  # LI=0, VN=4, Mode=4 (server)
        2,
        6,
        -6,
        0x00010000,
        0x00020000,
        b"LOCL",
        t_ref,
        t1,
        t2,
        t3,
    )
    return client, server


# ---------------------------------------------------------------------------
# Anomaly blocks
# ---------------------------------------------------------------------------


class Block:
    """A contiguous pre-built anomaly packet sequence."""

    __slots__ = ("name", "frames", "rel_us", "roles", "start_frame")

    def __init__(self, name: str) -> None:
        self.name = name
        self.frames: list[bytes] = []
        self.rel_us: list[int] = []
        self.roles: list[str] = []
        self.start_frame = 0  # 1-based, filled by layout_blocks()

    def add(self, rel_us: int, frame: bytes, role: str) -> None:
        if self.rel_us and rel_us < self.rel_us[-1]:
            raise ValueError(f"non-monotonic timestamp in anomaly block {self.name}")
        self.frames.append(frame)
        self.rel_us.append(rel_us)
        self.roles.append(role)

    def __len__(self) -> int:
        return len(self.frames)


BLOCK_FRACTIONS = {
    "dhcp_dora": 0.08,
    "dns_errors": 0.18,
    "tls_api_fatal40": 0.27,
    "arp_conflict": 0.31,
    "dns_slow": 0.36,
    "syn_scan": 0.42,
    "dns_retrans": 0.47,
    "slow_app": 0.55,
    "tls_reset_fatal48": 0.64,
    "dhcp_nak": 0.72,
    "tls_api_fatal40_b": 0.80,
    "dns_tunnel": 0.88,
}
ANOMALY_GAP_FRAMES = 3


def build_dhcp_dora_block(rng: random.Random) -> Block:
    blk = Block("dhcp_dora")
    c_last = 151  # onboarding host 10.20.0.151, outside the 120 steady clients
    cmac = CLIENT_MAC_BY_LAST[c_last]
    xid = 0x5A17C0DE
    offered = CLIENT_IP_BY_LAST[c_last]
    sid = DNS_IP
    smac = DNS_MAC
    ipid = 0x4100

    discover = build_dhcp_discover_payload(cmac, xid, requested_ip=offered)
    offer = build_dhcp_offer_payload(cmac, xid, offered, sid)
    request = build_dhcp_request_payload(cmac, xid, offered, sid, ZERO_IP, True)
    ack = build_dhcp_ack_payload(cmac, xid, offered, ZERO_IP, sid, True)

    blk.add(
        0,
        build_udp_frame(ZERO_IP, BROADCAST_IP, cmac, ETH_BROADCAST, 68, 67, discover, 64, ipid),
        "dhcp_discover",
    )
    blk.add(
        1500,
        build_udp_frame(sid, BROADCAST_IP, smac, cmac, 67, 68, offer, 64, ipid + 1),
        "dhcp_offer",
    )
    blk.add(
        2700,
        build_udp_frame(ZERO_IP, BROADCAST_IP, cmac, ETH_BROADCAST, 68, 67, request, 64, ipid + 2),
        "dhcp_request",
    )
    blk.add(
        4300,
        build_udp_frame(sid, BROADCAST_IP, smac, cmac, 67, 68, ack, 64, ipid + 3),
        "dhcp_ack",
    )
    return blk


def build_dhcp_nak_block(rng: random.Random) -> Block:
    blk = Block("dhcp_nak")
    c_last = 177
    cmac = CLIENT_MAC_BY_LAST[c_last]
    xid = 0x6B22D00D
    offered = CLIENT_IP_BY_LAST[152]
    bad_requested = SERVER_IP_BY_LAST[250]  # 10.30.0.250, outside the client subnet
    sid = DNS_IP
    smac = DNS_MAC
    ipid = 0x4200

    discover = build_dhcp_discover_payload(cmac, xid, requested_ip=bad_requested)
    offer = build_dhcp_offer_payload(cmac, xid, offered, sid)
    request = build_dhcp_request_payload(cmac, xid, bad_requested, sid, ZERO_IP, True)
    nak = build_dhcp_nak_payload(cmac, xid, sid)

    blk.add(
        0,
        build_udp_frame(ZERO_IP, BROADCAST_IP, cmac, ETH_BROADCAST, 68, 67, discover, 64, ipid),
        "dhcp_discover",
    )
    blk.add(
        1600,
        build_udp_frame(sid, BROADCAST_IP, smac, cmac, 67, 68, offer, 64, ipid + 1),
        "dhcp_offer",
    )
    blk.add(
        2900,
        build_udp_frame(ZERO_IP, BROADCAST_IP, cmac, ETH_BROADCAST, 68, 67, request, 64, ipid + 2),
        "dhcp_request",
    )
    blk.add(
        4600,
        build_udp_frame(sid, BROADCAST_IP, smac, cmac, 67, 68, nak, 64, ipid + 3),
        "dhcp_nak",
    )
    return blk


def _dns_anomaly_pair(
    blk: Block,
    *,
    client_last: int,
    sport: int,
    txid: int,
    qname: str,
    resp_flags: int,
    answer_ip: bytes | None,
    t_query: int,
    t_response: int,
    query_role: str,
    response_role: str,
    ipid: int,
) -> None:
    c_ip = CLIENT_IP_BY_LAST[client_last]
    c_mac = CLIENT_MAC_BY_LAST[client_last]
    query = build_dns_message(txid, 0x0100, qname, 1, 1, None)
    answers = [(b"\xc0\x0c", 1, 1, 60, answer_ip)] if answer_ip is not None else None
    response = build_dns_message(txid, resp_flags, qname, 1, 1, answers)
    blk.add(
        t_query,
        build_udp_frame(c_ip, DNS_IP, c_mac, DNS_MAC, sport, 53, query, 64, ipid),
        query_role,
    )
    blk.add(
        t_response,
        build_udp_frame(DNS_IP, c_ip, DNS_MAC, c_mac, 53, sport, response, 64, ipid + 1),
        response_role,
    )


def build_dns_errors_block(rng: random.Random) -> Block:
    blk = Block("dns_errors")
    _dns_anomaly_pair(
        blk,
        client_last=17,
        sport=54001,
        txid=0x1A2B,
        qname="missing-a.corp.example.test",
        resp_flags=0x8183,  # NXDOMAIN
        answer_ip=None,
        t_query=0,
        t_response=24_000,
        query_role="dns_nxdomain_query",
        response_role="dns_nxdomain_response",
        ipid=0x4300,
    )
    _dns_anomaly_pair(
        blk,
        client_last=23,
        sport=54002,
        txid=0x1A2C,
        qname="old-crm.corp.example.test",
        resp_flags=0x8183,  # NXDOMAIN
        answer_ip=None,
        t_query=48_000,
        t_response=82_000,
        query_role="dns_nxdomain_query",
        response_role="dns_nxdomain_response",
        ipid=0x4302,
    )
    _dns_anomaly_pair(
        blk,
        client_last=37,
        sport=54003,
        txid=0x2B3C,
        qname="vpn.corp.example.test",
        resp_flags=0x8182,  # SERVFAIL
        answer_ip=None,
        t_query=112_000,
        t_response=158_000,
        query_role="dns_servfail_query",
        response_role="dns_servfail_response",
        ipid=0x4304,
    )
    _dns_anomaly_pair(
        blk,
        client_last=44,
        sport=54004,
        txid=0x2B3D,
        qname="payments.example.test",
        resp_flags=0x8182,  # SERVFAIL
        answer_ip=None,
        t_query=196_000,
        t_response=235_000,
        query_role="dns_servfail_query",
        response_role="dns_servfail_response",
        ipid=0x4306,
    )
    return blk


def build_dns_slow_block(rng: random.Random) -> Block:
    blk = Block("dns_slow")
    _dns_anomaly_pair(
        blk,
        client_last=28,
        sport=54010,
        txid=0x3C4D,
        qname="slow-report.corp.example.test",
        resp_flags=0x8180,
        answer_ip=SERVER_IP_BY_LAST[80],
        t_query=0,
        t_response=1_200_000,
        query_role="dns_slow_query",
        response_role="dns_slow_response",
        ipid=0x4400,
    )
    return blk


def build_dns_retrans_block(rng: random.Random) -> Block:
    blk = Block("dns_retrans")
    c_last = 34
    sport = 54011
    txid = 0x4D5E
    qname = "retry.corp.example.test"
    c_ip = CLIENT_IP_BY_LAST[c_last]
    c_mac = CLIENT_MAC_BY_LAST[c_last]
    query = build_dns_message(txid, 0x0100, qname, 1, 1, None)
    response = build_dns_message(
        txid, 0x8180, qname, 1, 1, [(b"\xc0\x0c", 1, 1, 60, SERVER_IP_BY_LAST[81])]
    )
    blk.add(
        0,
        build_udp_frame(c_ip, DNS_IP, c_mac, DNS_MAC, sport, 53, query, 64, 0x4500),
        "dns_retrans_query",
    )
    blk.add(
        1_000_000,
        build_udp_frame(c_ip, DNS_IP, c_mac, DNS_MAC, sport, 53, query, 64, 0x4501),
        "dns_retrans_retransmission",
    )
    blk.add(
        1_015_000,
        build_udp_frame(DNS_IP, c_ip, DNS_MAC, c_mac, 53, sport, response, 64, 0x4502),
        "dns_retrans_response",
    )
    return blk


def build_dns_tunnel_block(rng: random.Random) -> Block:
    blk = Block("dns_tunnel")
    c_last = 61
    c_ip = CLIENT_IP_BY_LAST[c_last]
    c_mac = CLIENT_MAC_BY_LAST[c_last]
    query = build_dns_message(0x5E6F, 0x0100, TUNNEL_QNAME, 16, 1, None)  # TXT
    blk.add(
        0,
        build_udp_frame(c_ip, DNS_IP, c_mac, DNS_MAC, 54012, 53, query, 64, 0x4600),
        "dns_tunnel_query",
    )
    return blk


def _tls_anomaly_flow(
    blk: Block,
    *,
    c_last: int,
    s_last: int,
    c_port: int,
    sni: str,
    alert_desc: int,
    alert_from_client: bool,
    send_server_hello: bool,
    c_isn: int,
    s_isn: int,
    rng: random.Random,
) -> None:
    flow = TcpFlow(
        c_last,
        s_last,
        c_port,
        443,
        c_isn,
        s_isn,
        c_ipid=0x4700 + c_port,
        s_ipid=0x4800 + c_port,
    )
    t = 0
    blk.add(t, flow.client(SYN, options=SYN_OPTIONS_BASIC), "syn")
    t += 420
    blk.add(t, flow.server(SYN | ACK, options=SYN_OPTIONS_BASIC), "synack")
    t += 220
    blk.add(t, flow.client(ACK), "ack_handshake")
    t += 650
    blk.add(t, flow.client(PSH | ACK, tls_client_hello(sni, rng)), "client_hello")
    t += 350
    if send_server_hello:
        blk.add(t, flow.server(ACK), "server_ack_hello")
        t += 850
        blk.add(t, flow.server(PSH | ACK, tls_server_hello(rng)), "server_hello")
        t += 1900
        if alert_from_client:
            blk.add(t, flow.client(PSH | ACK, tls_fatal_alert(alert_desc)), "fatal_alert")
            t += 320
            blk.add(t, flow.server(ACK), "peer_ack_alert")
            t += 380
            blk.add(t, flow.client(FIN | ACK), "client_fin")
            t += 250
            blk.add(t, flow.server(ACK), "server_ack_fin")
            t += 250
            blk.add(t, flow.server(FIN | ACK), "server_fin")
            t += 250
            blk.add(t, flow.client(ACK), "client_ack_fin")
        else:
            blk.add(t, flow.server(PSH | ACK, tls_fatal_alert(alert_desc)), "fatal_alert")
            t += 320
            blk.add(t, flow.client(ACK), "peer_ack_alert")
            t += 380
            blk.add(t, flow.server(FIN | ACK), "server_fin")
            t += 250
            blk.add(t, flow.client(ACK), "client_ack_fin")
            t += 250
            blk.add(t, flow.client(FIN | ACK), "client_fin")
            t += 250
            blk.add(t, flow.server(ACK), "server_ack_fin")
    else:
        # Server rejects the ClientHello immediately with a fatal alert.
        t += 1050
        blk.add(t, flow.server(PSH | ACK, tls_fatal_alert(alert_desc)), "fatal_alert")
        t += 320
        blk.add(t, flow.client(ACK), "peer_ack_alert")
        t += 380
        blk.add(t, flow.server(FIN | ACK), "server_fin")
        t += 250
        blk.add(t, flow.client(ACK), "client_ack_fin")
        t += 250
        blk.add(t, flow.client(FIN | ACK), "client_fin")
        t += 250
        blk.add(t, flow.server(ACK), "server_ack_fin")


def build_tls_api_fatal40_block(rng: random.Random) -> Block:
    blk = Block("tls_api_fatal40")
    _tls_anomaly_flow(
        blk,
        c_last=31,
        s_last=80,
        c_port=52001,
        sni="api.example.test",
        alert_desc=40,
        alert_from_client=False,
        send_server_hello=True,
        c_isn=0x31000000,
        s_isn=0x80310000,
        rng=rng,
    )
    return blk


def build_tls_reset_fatal48_block(rng: random.Random) -> Block:
    blk = Block("tls_reset_fatal48")
    _tls_anomaly_flow(
        blk,
        c_last=41,
        s_last=81,
        c_port=52002,
        sni="reset.example.test",
        alert_desc=48,
        alert_from_client=True,
        send_server_hello=True,
        c_isn=0x41000000,
        s_isn=0x81410000,
        rng=rng,
    )
    return blk


def build_tls_api_fatal40_b_block(rng: random.Random) -> Block:
    blk = Block("tls_api_fatal40_b")
    _tls_anomaly_flow(
        blk,
        c_last=52,
        s_last=82,
        c_port=52003,
        sni="api.example.test",
        alert_desc=40,
        alert_from_client=False,
        send_server_hello=False,
        c_isn=0x52000000,
        s_isn=0x82520000,
        rng=rng,
    )
    return blk


SCAN_PORTS = (22, 23, 53, 80, 443, 8080, 8081, 8082)


def build_syn_scan_block(rng: random.Random) -> Block:
    blk = Block("syn_scan")
    scanner_last = 99
    target_last = 20
    c_ip = CLIENT_IP_BY_LAST[scanner_last]
    s_ip = SERVER_IP_BY_LAST[target_last]
    c_mac = CLIENT_MAC_BY_LAST[scanner_last]
    s_mac = SERVER_MAC_BY_LAST[target_last]
    t = 0
    for i, port in enumerate(SCAN_PORTS):
        sport = 51100 + i
        seq = (0x51000000 + i * 0x01010101) & MASK32
        t += 0 if i == 0 else rng.randint(12_000, 26_000)
        syn = build_tcp_frame(
            c_ip,
            s_ip,
            c_mac,
            s_mac,
            sport,
            port,
            seq,
            0,
            SYN,
            64240,
            b"",
            SYN_OPTIONS_BASIC,
            64,
            0x6100 + i,
        )
        blk.add(t, syn, "scan_syn")
        t += rng.randint(450, 1300)
        rst = build_tcp_frame(
            s_ip,
            c_ip,
            s_mac,
            c_mac,
            port,
            sport,
            0,
            (seq + 1) & MASK32,
            RST | ACK,
            0,
            b"",
            b"",
            64,
            0x6200 + i,
        )
        blk.add(t, rst, "scan_rst")
    return blk


def build_arp_conflict_block(rng: random.Random) -> Block:
    blk = Block("arp_conflict")
    c_last = 10
    c_ip = CLIENT_IP_BY_LAST[c_last]
    c_mac = CLIENT_MAC_BY_LAST[c_last]

    # 1. Client asks who has the gateway IP.
    blk.add(
        0,
        build_arp_frame(ETH_BROADCAST, c_mac, 1, c_mac, c_ip, ZERO_MAC, GATEWAY_IP),
        "arp_request",
    )
    # 2. Legitimate gateway answers.
    blk.add(
        1200,
        build_arp_frame(c_mac, GATEWAY_MAC, 2, GATEWAY_MAC, GATEWAY_IP, c_mac, c_ip),
        "arp_real_gateway_reply",
    )
    # 3. Rogue MAC answers for the same gateway IP.
    blk.add(
        5200,
        build_arp_frame(c_mac, ROGUE_MAC, 2, ROGUE_MAC, GATEWAY_IP, c_mac, c_ip),
        "arp_rogue_reply",
    )
    # 4. Rogue also sends a gratuitous ARP reply for 10.20.0.1.
    blk.add(
        13_000,
        build_arp_frame(ETH_BROADCAST, ROGUE_MAC, 2, ROGUE_MAC, GATEWAY_IP, ZERO_MAC, GATEWAY_IP),
        "arp_rogue_gratuitous",
    )
    # 5-6. Another client asks, and the real gateway answers again.
    other_last = 14
    other_ip = CLIENT_IP_BY_LAST[other_last]
    other_mac = CLIENT_MAC_BY_LAST[other_last]
    blk.add(
        21_000,
        build_arp_frame(ETH_BROADCAST, other_mac, 1, other_mac, other_ip, ZERO_MAC, GATEWAY_IP),
        "arp_followup_request",
    )
    blk.add(
        22_300,
        build_arp_frame(other_mac, GATEWAY_MAC, 2, GATEWAY_MAC, GATEWAY_IP, other_mac, other_ip),
        "arp_real_gateway_reaffirm",
    )
    return blk


def build_slow_app_block(rng: random.Random) -> Block:
    """HTTP transfer with packet loss/fast retransmit followed by a zero-window stall.

    Response segment 3 of 8 is missing before the capture point.  Segments 4-6
    arrive out of order and elicit three duplicate ACKs, so the server fast
    retransmits segment 3.  The client then acknowledges all 1080 received bytes
    while advertising window=0 (its application stopped reading).  The server
    sends three 1-byte zero-window probes at the next unsent sequence number;
    each is answered with an ACK carrying window=0.  A window update resumes
    the transfer and the final two response segments complete the 1440-byte
    HTTP body.
    """
    blk = Block("slow_app")
    flow = TcpFlow(
        22,
        80,
        50000,
        80,
        c_isn=0x2A500000,
        s_isn=0x6F800000,
        c_ipid=0x5100,
        s_ipid=0x5200,
        c_win=64240,
        s_win=65535,
        c_ttl=64,
        s_ttl=64,
    )
    t = 0
    blk.add(t, flow.client(SYN, options=SYN_OPTIONS_BASIC), "syn")
    t += 420
    blk.add(t, flow.server(SYN | ACK, options=SYN_OPTIONS_BASIC), "synack")
    t += 260
    blk.add(t, flow.client(ACK), "ack_handshake")
    t += 760
    req = (
        b"GET /api/v1/report?range=1h HTTP/1.1\r\n"
        b"Host: portal.example.test\r\n"
        b"User-Agent: CorpMonitor/2.4\r\n"
        b"Accept: application/json\r\n"
        b"Connection: close\r\n"
        b"\r\n"
    )
    blk.add(t, flow.client(PSH | ACK, req), "http_request")
    t += 310
    blk.add(t, flow.server(ACK), "server_ack_request")

    response = build_slow_http_response(1440)
    segs = [response[i * 180 : (i + 1) * 180] for i in range(8)]
    s_base = flow.s_seq  # server next seq before any response data

    # Segments 1-2 are acknowledged normally.
    t = 6500
    blk.add(t, flow.server(PSH | ACK, segs[0]), "http_response_seg1")
    t += 380
    blk.add(t, flow.client(ACK, ack=(s_base + 180) & MASK32), "ack_seg1")
    t += 700
    blk.add(t, flow.server(PSH | ACK, segs[1]), "http_response_seg2")
    t += 380
    blk.add(t, flow.client(ACK, ack=(s_base + 360) & MASK32), "ack_seg2")

    # Segment 3 (seq s_base+360) is lost before the capture point.  Segments
    # 4-6 arrive out of order and are held by the receiver.
    t += 720
    blk.add(
        t,
        flow.server(PSH | ACK, segs[3], seq=(s_base + 540) & MASK32),
        "http_response_seg4_out_of_order",
    )
    t += 260
    blk.add(
        t,
        flow.server(PSH | ACK, segs[4], seq=(s_base + 720) & MASK32),
        "http_response_seg5_out_of_order",
    )
    t += 260
    blk.add(
        t,
        flow.server(PSH | ACK, segs[5], seq=(s_base + 900) & MASK32),
        "http_response_seg6_out_of_order",
    )

    # Three duplicate ACKs (same ACK, non-zero window) trigger fast retransmit.
    ack2 = (s_base + 360) & MASK32
    t += 420
    blk.add(t, flow.client(ACK, ack=ack2), "duplicate_ack")
    t += 320
    blk.add(t, flow.client(ACK, ack=ack2), "duplicate_ack")
    t += 320
    blk.add(t, flow.client(ACK, ack=ack2), "duplicate_ack")
    t += 1200
    blk.add(
        t,
        flow.server(PSH | ACK, segs[2], seq=ack2),
        "fast_retransmit",
    )

    # Contiguous bytes through segment 6 are now present.  The client's
    # application has stopped reading, so the cumulative ACK advertises 0.
    ack6 = (s_base + 1080) & MASK32
    t += 520
    blk.add(t, flow.client(ACK, ack=ack6, window=0), "zero_window")

    # Persist-timer probes: one new byte at the next unsent sequence number
    # (start of segment 7), answered by ACKs that keep advertising window 0.
    probe_seq = ack6
    for probe_t in (350_000, 950_000, 1_850_000):
        blk.add(
            probe_t,
            flow.server(PSH | ACK, segs[6][:1], seq=probe_seq),
            "zero_window_probe",
        )
        blk.add(
            probe_t + 520,
            flow.client(ACK, ack=ack6, window=0),
            "zero_window_probe_ack",
        )

    # Application resumes reading and advertises a full window again.
    t = 3_050_000
    blk.add(t, flow.client(ACK, ack=ack6, window=64240), "window_update")
    t += 2300
    blk.add(
        t,
        flow.server(PSH | ACK, segs[6], seq=(s_base + 1080) & MASK32),
        "http_response_seg7",
    )
    t += 380
    blk.add(
        t,
        flow.server(PSH | ACK, segs[7], seq=(s_base + 1260) & MASK32),
        "http_response_seg8",
    )
    flow.s_seq = (s_base + 1440) & MASK32

    t += 400
    blk.add(t, flow.client(ACK, ack=(s_base + 1260) & MASK32), "ack_seg7")
    t += 360
    blk.add(t, flow.client(ACK, ack=(s_base + 1440) & MASK32), "ack_seg8_complete")

    # Clean teardown.
    t += 520
    blk.add(t, flow.server(FIN | ACK), "server_fin")
    t += 300
    blk.add(t, flow.client(ACK), "client_ack_fin")
    t += 300
    blk.add(t, flow.client(FIN | ACK), "client_fin")
    t += 300
    blk.add(t, flow.server(ACK), "server_ack_fin")
    return blk


def build_anomaly_blocks(seed: int) -> list[Block]:
    rng = random.Random((seed & MASK32) ^ 0xA11CE5EED)
    return [
        build_dhcp_dora_block(rng),
        build_dns_errors_block(rng),
        build_tls_api_fatal40_block(rng),
        build_arp_conflict_block(rng),
        build_dns_slow_block(rng),
        build_syn_scan_block(rng),
        build_dns_retrans_block(rng),
        build_slow_app_block(rng),
        build_tls_reset_fatal48_block(rng),
        build_dhcp_nak_block(rng),
        build_tls_api_fatal40_b_block(rng),
        build_dns_tunnel_block(rng),
    ]


def layout_blocks(blocks: list[Block], total_packets: int) -> list[Block]:
    """Assign deterministic 1-based start frames, avoiding overlap."""
    ordered = sorted(blocks, key=lambda b: BLOCK_FRACTIONS[b.name])
    cursor = 1
    for blk in ordered:
        desired = int(total_packets * BLOCK_FRACTIONS[blk.name]) + 1
        blk.start_frame = max(desired, cursor)
        cursor = blk.start_frame + len(blk) + ANOMALY_GAP_FRAMES

    last_end = ordered[-1].start_frame + len(ordered[-1]) - 1
    if last_end > total_packets:
        # Shift backwards from the end while preserving gaps, then re-pack
        # forward from frame 1 if necessary.
        for i in range(len(ordered) - 1, -1, -1):
            latest_end = total_packets if i == len(ordered) - 1 else ordered[i + 1].start_frame - ANOMALY_GAP_FRAMES - 1
            max_start = latest_end - len(ordered[i]) + 1
            if ordered[i].start_frame > max_start:
                ordered[i].start_frame = max_start
        prev_end = 0
        for blk in ordered:
            if blk.start_frame < prev_end + ANOMALY_GAP_FRAMES + 1:
                blk.start_frame = prev_end + ANOMALY_GAP_FRAMES + 1
            prev_end = blk.start_frame + len(blk) - 1
        if prev_end > total_packets:
            raise ValueError(
                f"--packets {total_packets} is too small for the {sum(len(b) for b in ordered)} "
                "anomaly packets and their spacing"
            )

    for left, right in zip(ordered, ordered[1:]):
        if left.start_frame + len(left) - 1 + ANOMALY_GAP_FRAMES > right.start_frame:
            raise AssertionError("anomaly blocks overlap after layout")
    return ordered


# ---------------------------------------------------------------------------
# Long-lived flows and background traffic
# ---------------------------------------------------------------------------

CLASS_ORDER = ("tcp", "dns", "quic", "icmp", "arp", "other")
CLASS_TARGET = {
    "tcp": 0.70,
    "dns": 0.12,
    "quic": 0.08,
    "icmp": 0.05,
    "arp": 0.03,
    "other": 0.02,
}

# kind, client_last, server_last, server_port, client_port, interval, start_at, host
LONG_FLOW_SPECS = (
    ("http", 5, 10, 80, 50101, 320, 12, "intranet.example.test"),
    ("db", 8, 40, 5432, 50102, 420, 44, ""),
    ("https", 12, 41, 443, 50103, 380, 58, "portal.example.test"),
    ("http", 18, 11, 80, 50104, 510, 72, "orders.example.test"),
    ("db", 25, 49, 5432, 50105, 450, 88, ""),
    ("http", 33, 13, 80, 50106, 600, 104, "cdn.example.test"),
)


class LongLivedFlow:
    """A persistent HTTP, PostgreSQL or HTTPS connection interleaved with short flows."""

    __slots__ = (
        "kind",
        "client_last",
        "server_last",
        "server_port",
        "client_port",
        "interval",
        "next_due",
        "host",
        "started",
        "req_no",
        "flow",
    )

    def __init__(
        self,
        kind: str,
        client_last: int,
        server_last: int,
        server_port: int,
        client_port: int,
        interval: int,
        start_at: int,
        host: str,
        rng: random.Random,
    ) -> None:
        self.kind = kind
        self.client_last = client_last
        self.server_last = server_last
        self.server_port = server_port
        self.client_port = client_port
        self.interval = interval
        self.next_due = start_at
        self.host = host
        self.started = False
        self.req_no = 0
        self.flow = TcpFlow(
            client_last,
            server_last,
            client_port,
            server_port,
            c_isn=rng.getrandbits(32),
            s_isn=rng.getrandbits(32),
            c_ipid=rng.getrandbits(16),
            s_ipid=rng.getrandbits(16),
        )

    def _next_req(self) -> int:
        self.req_no += 1
        return self.req_no

    def build_event(self, rng: random.Random) -> list[tuple[int, bytes]]:
        out: list[tuple[int, bytes]] = []
        t = 0

        def add(dt: int, frame: bytes) -> None:
            nonlocal t
            t += dt
            out.append((t, frame))

        f = self.flow
        if not self.started:
            self.started = True
            add(0, f.client(SYN, options=SYN_OPTIONS_FULL))
            add(rng.randint(260, 520), f.server(SYN | ACK, options=SYN_OPTIONS_FULL))
            add(rng.randint(140, 300), f.client(ACK))
            if self.kind == "http":
                req_no = self._next_req()
                add(rng.randint(500, 1200), f.client(PSH | ACK, http_request_payload(rng, self.host, req_no)))
                add(rng.randint(180, 360), f.server(ACK))
                add(rng.randint(1800, 6000), f.server(PSH | ACK, http_response_payload(rng, req_no)))
                add(rng.randint(220, 480), f.client(ACK))
            elif self.kind == "db":
                req_no = self._next_req()
                add(rng.randint(500, 1200), f.client(PSH | ACK, pg_startup_payload()))
                add(rng.randint(1800, 4200), f.server(PSH | ACK, pg_auth_response_payload(rng)))
                add(rng.randint(350, 700), f.client(PSH | ACK, pg_query_payload(req_no)))
                add(rng.randint(1800, 4200), f.server(PSH | ACK, pg_query_response_payload(req_no)))
            else:  # https: complete a minimal TLS 1.2 handshake, then app data
                ch = tls_client_hello(self.host, rng)
                sh = tls_server_hello(rng) + tls_server_hello_done()
                cke = tls_client_key_exchange(rng) + TLS_CCS + tls_encrypted_handshake(rng)
                sfin = TLS_CCS + tls_encrypted_handshake(rng)
                add(rng.randint(500, 1200), f.client(PSH | ACK, ch))
                add(rng.randint(350, 700), f.server(PSH | ACK, sh))
                add(rng.randint(450, 900), f.client(PSH | ACK, cke))
                add(rng.randint(450, 900), f.server(PSH | ACK, sfin))
                add(rng.randint(500, 1000), f.client(PSH | ACK, tls_application_data(rng, rng.randint(55, 95))))
                add(rng.randint(1700, 3800), f.server(PSH | ACK, tls_application_data(rng, rng.randint(65, 105))))
            return out

        if self.kind == "http":
            req_no = self._next_req()
            add(0, f.client(PSH | ACK, http_request_payload(rng, self.host, req_no)))
            add(rng.randint(180, 360), f.server(ACK))
            add(rng.randint(1700, 6200), f.server(PSH | ACK, http_response_payload(rng, req_no)))
            add(rng.randint(220, 480), f.client(ACK))
        elif self.kind == "db":
            req_no = self._next_req()
            add(0, f.client(PSH | ACK, pg_query_payload(req_no)))
            add(rng.randint(180, 360), f.server(ACK))
            add(rng.randint(1600, 4500), f.server(PSH | ACK, pg_query_response_payload(req_no)))
            add(rng.randint(220, 480), f.client(ACK))
        else:  # https application data records
            add(0, f.client(PSH | ACK, tls_application_data(rng, rng.randint(50, 90))))
            add(rng.randint(180, 360), f.server(ACK))
            add(rng.randint(1700, 5200), f.server(PSH | ACK, tls_application_data(rng, rng.randint(60, 100))))
            add(rng.randint(220, 480), f.client(ACK))
        return out


class NormalTraffic:
    """Streaming generator for the background packet budget.

    ``next_packet()`` returns ``(delta_us, frame_bytes)``.  The normal budget is
    consumed exactly: short flows and long-lived events are generated until the
    remaining packet count equals the closure reserve, then each long-lived flow
    emits a clean four-packet FIN/ACK teardown.  If the remaining count is not
    representable by a normal flow, one-packet ICMP echo requests fill the gap.
    """

    def __init__(self, budget: int, seed: int) -> None:
        self.budget = budget
        self.remaining = budget
        self.generated = 0
        self.rng = random.Random((seed & MASK32) ^ 0x5A17BEEF)
        self.fifo: deque[tuple[int, bytes]] = deque()
        self.class_packets = {cls: 0 for cls in CLASS_ORDER}
        self.class_units = {cls: 0 for cls in CLASS_ORDER}
        self.tcp_port_counter = [0] * 256
        self.udp_port_counter = [0] * 256
        self.icmp_seq = 1
        self.long_flows = [
            LongLivedFlow(*spec, rng=self.rng) for spec in LONG_FLOW_SPECS
        ]
        self.closure_reserve = 4 * len(self.long_flows)
        self.long_event_margin = 96
        if budget <= self.closure_reserve + 280:
            raise ValueError(
                f"normal traffic budget {budget} is too small; increase --packets"
            )

    # -- queue helpers ------------------------------------------------------

    def _enqueue_unit(self, unit: list[tuple[int, bytes]], cls: str) -> None:
        if not unit:
            raise ValueError("empty traffic unit")
        first_t, first_frame = unit[0]
        prev_t = first_t
        dt = self.rng.randint(140, 620) + first_t
        self.fifo.append((dt, first_frame))
        for t, frame in unit[1:]:
            self.fifo.append((t - prev_t, frame))
            prev_t = t
        n = len(unit)
        self.generated += n
        self.class_packets[cls] += n
        self.class_units[cls] += 1

    def next_packet(self) -> tuple[int, bytes]:
        if self.remaining <= 0:
            raise StopIteration
        if not self.fifo:
            self._fill_fifo()
        dt, frame = self.fifo.popleft()
        self.remaining -= 1
        return dt, frame

    def _fill_fifo(self) -> None:
        reserve = self.closure_reserve
        if self.remaining < reserve:
            raise AssertionError("normal traffic budget underflow")
        if self.remaining == reserve:
            self._enqueue_closures()
            return
        avail = self.remaining - reserve

        # Long-lived periodic events are interleaved only while enough budget
        # remains to close every persistent flow cleanly at the end.
        if self.remaining > reserve + self.long_event_margin:
            lf = self._pick_due_long_flow()
            if lf is not None:
                unit = lf.build_event(self.rng)
                if len(unit) <= avail:
                    self._enqueue_unit(unit, "tcp")
                    jitter = self.rng.randint(-40, 40)
                    lf.next_due = self.generated + max(40, lf.interval + jitter)
                    return

        if avail < 32:
            self._enqueue_unit(self._build_icmp_unit(partial=True), "icmp")
            return

        cls = self._choose_class()
        unit = self._build_short_unit(cls)
        if len(unit) > avail:
            unit = self._build_icmp_unit(partial=True)
            cls = "icmp"
        self._enqueue_unit(unit, cls)

    def _pick_due_long_flow(self) -> LongLivedFlow | None:
        due: LongLivedFlow | None = None
        for lf in self.long_flows:
            if lf.next_due <= self.generated:
                if due is None or lf.next_due < due.next_due:
                    due = lf
        return due

    def _enqueue_closures(self) -> None:
        for lf in self.long_flows:
            if not lf.started:
                raise AssertionError(f"long-lived flow {lf.kind} never started")
            f = lf.flow
            unit = [
                (0, f.server(FIN | ACK)),
                (300, f.client(ACK)),
                (650, f.client(FIN | ACK)),
                (950, f.server(ACK)),
            ]
            self._enqueue_unit(unit, "tcp")

    def _choose_class(self) -> str:
        total = self.generated  # FIFO is empty here, so generated == emitted
        best_cls = CLASS_ORDER[0]
        best_deficit = -1.0e18
        for cls in CLASS_ORDER:
            deficit = CLASS_TARGET[cls] * total - self.class_packets[cls]
            if deficit > best_deficit:
                best_deficit = deficit
                best_cls = cls
        return best_cls

    # -- short flow builders ------------------------------------------------

    def _new_tcp_flow(self, server_last: int, server_port: int) -> TcpFlow:
        rng = self.rng
        c_last = rng.choice(NORMAL_CLIENT_LASTS)
        idx = self.tcp_port_counter[c_last]
        self.tcp_port_counter[c_last] = idx + 1
        c_port = 41000 + (idx % 8000)
        return TcpFlow(
            c_last,
            server_last,
            c_port,
            server_port,
            c_isn=rng.getrandbits(32),
            s_isn=rng.getrandbits(32),
            c_ipid=rng.getrandbits(16),
            s_ipid=rng.getrandbits(16),
        )

    def _build_short_unit(self, cls: str) -> list[tuple[int, bytes]]:
        if cls == "tcp":
            r = self.rng.random()
            if r < 0.45:
                return self._build_http_unit()
            if r < 0.75:
                return self._build_https_unit()
            if r < 0.90:
                return self._build_ssh_unit()
            return self._build_db_unit()
        if cls == "dns":
            return self._build_dns_unit()
        if cls == "quic":
            return self._build_quic_unit()
        if cls == "icmp":
            return self._build_icmp_unit(partial=False)
        if cls == "arp":
            return self._build_arp_unit()
        return self._build_other_unit()

    def _build_http_unit(self) -> list[tuple[int, bytes]]:
        rng = self.rng
        flow = self._new_tcp_flow(rng.choice(SERVER_LASTS), 80)
        out: list[tuple[int, bytes]] = []
        t = 0

        def add(dt: int, frame: bytes) -> None:
            nonlocal t
            t += dt
            out.append((t, frame))

        add(0, flow.client(SYN, options=SYN_OPTIONS_FULL))
        add(rng.randint(260, 560), flow.server(SYN | ACK, options=SYN_OPTIONS_FULL))
        add(rng.randint(140, 300), flow.client(ACK))
        nreq = 1 if rng.random() < 0.72 else 2
        host = rng.choice(HTTP_HOSTS)
        for i in range(nreq):
            req_no = rng.randint(1, 99999)
            add(
                rng.randint(450, 1400) if i == 0 else rng.randint(350, 900),
                flow.client(PSH | ACK, http_request_payload(rng, host, req_no)),
            )
            add(rng.randint(180, 420), flow.server(ACK))
            add(rng.randint(1700, 6200), flow.server(PSH | ACK, http_response_payload(rng, req_no)))
            add(rng.randint(220, 520), flow.client(ACK))
        add(rng.randint(250, 600), flow.client(FIN | ACK))
        add(rng.randint(180, 350), flow.server(ACK))
        add(rng.randint(180, 350), flow.server(FIN | ACK))
        add(rng.randint(180, 350), flow.client(ACK))
        return out

    def _build_https_unit(self) -> list[tuple[int, bytes]]:
        rng = self.rng
        flow = self._new_tcp_flow(rng.choice(SERVER_LASTS), 443)
        out: list[tuple[int, bytes]] = []
        t = 0

        def add(dt: int, frame: bytes) -> None:
            nonlocal t
            t += dt
            out.append((t, frame))

        add(0, flow.client(SYN, options=SYN_OPTIONS_FULL))
        add(rng.randint(260, 560), flow.server(SYN | ACK, options=SYN_OPTIONS_FULL))
        add(rng.randint(140, 300), flow.client(ACK))
        sni = rng.choice(NORMAL_SNI)
        add(rng.randint(420, 950), flow.client(PSH | ACK, tls_client_hello(sni, rng)))
        add(
            rng.randint(320, 700),
            flow.server(PSH | ACK, tls_server_hello(rng) + tls_server_hello_done()),
        )
        add(
            rng.randint(420, 820),
            flow.client(PSH | ACK, tls_client_key_exchange(rng) + TLS_CCS + tls_encrypted_handshake(rng)),
        )
        add(
            rng.randint(420, 820),
            flow.server(PSH | ACK, TLS_CCS + tls_encrypted_handshake(rng)),
        )
        add(
            rng.randint(450, 950),
            flow.client(PSH | ACK, tls_application_data(rng, rng.randint(65, 115))),
        )
        add(
            rng.randint(380, 900),
            flow.server(PSH | ACK, tls_application_data(rng, rng.randint(75, 125))),
        )
        add(rng.randint(280, 600), flow.client(PSH | FIN | ACK, tls_encrypted_alert(rng)))
        add(rng.randint(180, 360), flow.server(ACK))
        add(rng.randint(180, 360), flow.server(PSH | FIN | ACK, tls_encrypted_alert(rng)))
        add(rng.randint(180, 360), flow.client(ACK))
        return out

    def _build_ssh_unit(self) -> list[tuple[int, bytes]]:
        rng = self.rng
        flow = self._new_tcp_flow(rng.choice(SERVER_LASTS), 22)
        out: list[tuple[int, bytes]] = []
        t = 0

        def add(dt: int, frame: bytes) -> None:
            nonlocal t
            t += dt
            out.append((t, frame))

        add(0, flow.client(SYN, options=SYN_OPTIONS_FULL))
        add(rng.randint(260, 560), flow.server(SYN | ACK, options=SYN_OPTIONS_FULL))
        add(rng.randint(140, 300), flow.client(ACK))
        add(rng.randint(380, 900), flow.server(PSH | ACK, SSH_SERVER_BANNER))
        add(rng.randint(200, 500), flow.client(PSH | ACK, SSH_CLIENT_BANNER))
        add(rng.randint(350, 800), flow.client(PSH | ACK, ssh_binary_packet(ssh_kexinit_payload(rng), rng)))
        add(rng.randint(380, 900), flow.server(PSH | ACK, ssh_binary_packet(ssh_kexinit_payload(rng), rng)))
        add(rng.randint(350, 800), flow.client(PSH | ACK, ssh_binary_packet(ssh_kexdh_init_payload(rng), rng)))
        add(rng.randint(450, 950), flow.server(PSH | ACK, ssh_binary_packet(ssh_kexdh_reply_payload(rng), rng)))
        add(rng.randint(320, 700), flow.client(PSH | ACK, ssh_binary_packet(b"\x15", rng)))
        add(rng.randint(300, 700), flow.server(PSH | ACK, ssh_binary_packet(b"\x15", rng)))
        # Four post-NEWKEYS encrypted packets (service request/accept, auth).
        for idx in range(4):
            from_client = idx % 2 == 0
            # Keep the framed packet at 40-48 bytes; TShark 5.0 flags 32-byte
            # post-NEWKEYS packets as malformed.
            payload = rng.randbytes(rng.randint(24, 36))
            frame = ssh_binary_packet(payload, rng)
            add(
                rng.randint(350, 900),
                flow.client(PSH | ACK, frame) if from_client else flow.server(PSH | ACK, frame),
            )
        add(rng.randint(280, 620), flow.client(FIN | ACK))
        add(rng.randint(180, 360), flow.server(ACK))
        add(rng.randint(180, 360), flow.server(FIN | ACK))
        add(rng.randint(180, 360), flow.client(ACK))
        return out

    def _build_db_unit(self) -> list[tuple[int, bytes]]:
        rng = self.rng
        flow = self._new_tcp_flow(rng.choice(SERVER_LASTS), 5432)
        out: list[tuple[int, bytes]] = []
        t = 0

        def add(dt: int, frame: bytes) -> None:
            nonlocal t
            t += dt
            out.append((t, frame))

        add(0, flow.client(SYN, options=SYN_OPTIONS_FULL))
        add(rng.randint(260, 560), flow.server(SYN | ACK, options=SYN_OPTIONS_FULL))
        add(rng.randint(140, 300), flow.client(ACK))
        req_no = rng.randint(1, 99999)
        add(rng.randint(450, 1100), flow.client(PSH | ACK, pg_startup_payload()))
        add(rng.randint(1500, 3600), flow.server(PSH | ACK, pg_auth_response_payload(rng)))
        add(rng.randint(300, 700), flow.client(PSH | ACK, pg_query_payload(req_no)))
        add(rng.randint(1500, 3800), flow.server(PSH | ACK, pg_query_response_payload(req_no)))
        if rng.random() < 0.25:
            req_no2 = rng.randint(1, 99999)
            add(rng.randint(300, 800), flow.client(PSH | ACK, pg_query_payload(req_no2)))
            add(rng.randint(1500, 3800), flow.server(PSH | ACK, pg_query_response_payload(req_no2)))
        add(rng.randint(260, 650), flow.client(PSH | FIN | ACK, pg_terminate_payload()))
        add(rng.randint(180, 360), flow.server(ACK))
        add(rng.randint(180, 360), flow.server(FIN | ACK))
        add(rng.randint(180, 360), flow.client(ACK))
        return out

    def _build_dns_unit(self) -> list[tuple[int, bytes]]:
        rng = self.rng
        c_last = rng.choice(NORMAL_CLIENT_LASTS)
        c_ip = CLIENT_IP_BY_LAST[c_last]
        c_mac = CLIENT_MAC_BY_LAST[c_last]
        sport = rng.randint(30000, 49999)
        txid = rng.getrandbits(16)
        qname = rng.choice(NORMAL_DNS_NAMES)
        answer_ip = SERVER_IP_BY_LAST[rng.choice(SERVER_LASTS)]
        query = build_dns_message(txid, 0x0100, qname, 1, 1, None)
        response = build_dns_message(
            txid, 0x8180, qname, 1, 1, [(b"\xc0\x0c", 1, 1, 60, answer_ip)]
        )
        q_frame = build_udp_frame(
            c_ip, DNS_IP, c_mac, DNS_MAC, sport, 53, query, 64, rng.getrandbits(16)
        )
        r_frame = build_udp_frame(
            DNS_IP, c_ip, DNS_MAC, c_mac, 53, sport, response, 64, rng.getrandbits(16)
        )
        return [(0, q_frame), (rng.randint(1800, 7500), r_frame)]

    def _build_quic_unit(self) -> list[tuple[int, bytes]]:
        rng = self.rng
        c_last = rng.choice(NORMAL_CLIENT_LASTS)
        s_last = rng.choice(SERVER_LASTS)
        idx = self.udp_port_counter[c_last]
        self.udp_port_counter[c_last] = idx + 1
        sport = 44000 + (idx % 5000)
        c_ip = CLIENT_IP_BY_LAST[c_last]
        s_ip = SERVER_IP_BY_LAST[s_last]
        c_mac = CLIENT_MAC_BY_LAST[c_last]
        s_mac = SERVER_MAC_BY_LAST[s_last]
        out: list[tuple[int, bytes]] = []
        t = 0
        for i in range(4):
            from_client = i % 2 == 0
            payload = bytes((0x43 if from_client else 0x63,)) + rng.randbytes(8 + rng.randint(100, 170))
            if from_client:
                frame = build_udp_frame(
                    c_ip, s_ip, c_mac, s_mac, sport, 443, payload, 64, rng.getrandbits(16)
                )
            else:
                frame = build_udp_frame(
                    s_ip, c_ip, s_mac, c_mac, 443, sport, payload, 64, rng.getrandbits(16)
                )
            t += 0 if i == 0 else rng.randint(700, 3800)
            out.append((t, frame))
        return out

    def _build_icmp_unit(self, partial: bool = False) -> list[tuple[int, bytes]]:
        rng = self.rng
        c_last = rng.choice(NORMAL_CLIENT_LASTS)
        s_last = rng.choice(SERVER_LASTS)
        ident = 0x1000 + c_last
        seq = self.icmp_seq
        self.icmp_seq = (self.icmp_seq + 1) & 0xFFFF
        payload = (
            b"net-probe-"
            + struct.pack("!II", seq, 0x5A17)
            + rng.randbytes(rng.randint(24, 64))
        )
        rest = struct.pack("!HH", ident, seq)
        req = build_icmp_frame(
            CLIENT_IP_BY_LAST[c_last],
            SERVER_IP_BY_LAST[s_last],
            CLIENT_MAC_BY_LAST[c_last],
            SERVER_MAC_BY_LAST[s_last],
            8,
            0,
            rest,
            payload,
            64,
            rng.getrandbits(16),
        )
        if partial:
            return [(0, req)]
        rep = build_icmp_frame(
            SERVER_IP_BY_LAST[s_last],
            CLIENT_IP_BY_LAST[c_last],
            SERVER_MAC_BY_LAST[s_last],
            CLIENT_MAC_BY_LAST[c_last],
            0,
            0,
            rest,
            payload,
            64,
            rng.getrandbits(16),
        )
        return [(0, req), (rng.randint(700, 3200), rep)]

    def _build_arp_unit(self) -> list[tuple[int, bytes]]:
        rng = self.rng
        c_last = rng.choice(NORMAL_CLIENT_LASTS)
        c_ip = CLIENT_IP_BY_LAST[c_last]
        c_mac = CLIENT_MAC_BY_LAST[c_last]
        if rng.random() < 0.80:
            target_ip = GATEWAY_IP
            target_mac = GATEWAY_MAC
        else:
            t_last = rng.choice(NORMAL_CLIENT_LASTS)
            target_ip = CLIENT_IP_BY_LAST[t_last]
            target_mac = CLIENT_MAC_BY_LAST[t_last]
        request = build_arp_frame(ETH_BROADCAST, c_mac, 1, c_mac, c_ip, ZERO_MAC, target_ip)
        reply = build_arp_frame(c_mac, target_mac, 2, target_mac, target_ip, c_mac, c_ip)
        return [(0, request), (rng.randint(280, 1100), reply)]

    def _build_other_unit(self) -> list[tuple[int, bytes]]:
        rng = self.rng
        r = rng.random()
        if r < 0.45:
            return self._build_dhcp_renew_unit()
        if r < 0.72:
            return self._build_dhcp_dora_unit()
        return self._build_ntp_unit()

    def _build_dhcp_renew_unit(self) -> list[tuple[int, bytes]]:
        rng = self.rng
        c_last = rng.choice(NORMAL_CLIENT_LASTS)
        c_ip = CLIENT_IP_BY_LAST[c_last]
        c_mac = CLIENT_MAC_BY_LAST[c_last]
        xid = rng.getrandbits(32)
        req = build_dhcp_request_payload(
            c_mac, xid, c_ip, DNS_IP, ciaddr=c_ip, broadcast=False
        )
        ack = build_dhcp_ack_payload(
            c_mac, xid, c_ip, ciaddr=c_ip, server_ip=DNS_IP, broadcast=False
        )
        req_frame = build_udp_frame(
            c_ip, DNS_IP, c_mac, GATEWAY_MAC, 68, 67, req, 64, rng.getrandbits(16)
        )
        ack_frame = build_udp_frame(
            DNS_IP, c_ip, DNS_MAC, GATEWAY_MAC, 67, 68, ack, 64, rng.getrandbits(16)
        )
        return [(0, req_frame), (rng.randint(1600, 4600), ack_frame)]

    def _build_dhcp_dora_unit(self) -> list[tuple[int, bytes]]:
        rng = self.rng
        c_last = rng.choice(NORMAL_CLIENT_LASTS)
        c_ip = CLIENT_IP_BY_LAST[c_last]
        c_mac = CLIENT_MAC_BY_LAST[c_last]
        xid = rng.getrandbits(32)
        discover = build_dhcp_discover_payload(c_mac, xid, requested_ip=None)
        offer = build_dhcp_offer_payload(c_mac, xid, c_ip, DNS_IP)
        request = build_dhcp_request_payload(c_mac, xid, c_ip, DNS_IP, ZERO_IP, True)
        ack = build_dhcp_ack_payload(c_mac, xid, c_ip, ZERO_IP, DNS_IP, True)
        f_discover = build_udp_frame(
            ZERO_IP, BROADCAST_IP, c_mac, ETH_BROADCAST, 68, 67, discover, 64, rng.getrandbits(16)
        )
        f_offer = build_udp_frame(
            DNS_IP, BROADCAST_IP, DNS_MAC, c_mac, 67, 68, offer, 64, rng.getrandbits(16)
        )
        f_request = build_udp_frame(
            ZERO_IP, BROADCAST_IP, c_mac, ETH_BROADCAST, 68, 67, request, 64, rng.getrandbits(16)
        )
        f_ack = build_udp_frame(
            DNS_IP, BROADCAST_IP, DNS_MAC, c_mac, 67, 68, ack, 64, rng.getrandbits(16)
        )
        t = 0
        out = [(0, f_discover)]
        t += rng.randint(1200, 2200)
        out.append((t, f_offer))
        t += rng.randint(900, 1800)
        out.append((t, f_request))
        t += rng.randint(1400, 2400)
        out.append((t, f_ack))
        return out

    def _build_ntp_unit(self) -> list[tuple[int, bytes]]:
        rng = self.rng
        c_last = rng.choice(NORMAL_CLIENT_LASTS)
        s_last = rng.choice(SERVER_LASTS)
        sport = rng.randint(30000, 49999)
        client_ntp, server_ntp = build_ntp_payloads(rng)
        req = build_udp_frame(
            CLIENT_IP_BY_LAST[c_last],
            SERVER_IP_BY_LAST[s_last],
            CLIENT_MAC_BY_LAST[c_last],
            SERVER_MAC_BY_LAST[s_last],
            sport,
            123,
            client_ntp,
            64,
            rng.getrandbits(16),
        )
        rep = build_udp_frame(
            SERVER_IP_BY_LAST[s_last],
            CLIENT_IP_BY_LAST[c_last],
            SERVER_MAC_BY_LAST[s_last],
            CLIENT_MAC_BY_LAST[c_last],
            123,
            sport,
            server_ntp,
            64,
            rng.getrandbits(16),
        )
        return [(0, req), (rng.randint(1700, 5200), rep)]


# ---------------------------------------------------------------------------
# Streaming PCAP writer
# ---------------------------------------------------------------------------


class PcapWriter:
    """Buffered classic-PCAP writer that also computes size and SHA-256."""

    __slots__ = ("path", "fh", "buf", "size_bytes", "sha256", "count", "first_ts_us", "last_ts_us")

    def __init__(self, path: Path) -> None:
        self.path = path
        self.fh = open(path, "wb", buffering=1024 * 1024)
        self.buf = bytearray()
        self.sha256 = hashlib.sha256()
        self.size_bytes = 0
        self.count = 0
        self.first_ts_us: int | None = None
        self.last_ts_us: int | None = None
        self._raw_write(PCAP_GLOBAL_HEADER)

    def _raw_write(self, data: bytes | bytearray) -> None:
        raw = bytes(data)
        self.fh.write(raw)
        self.sha256.update(raw)
        self.size_bytes += len(raw)

    def write(self, ts_us: int, frame: bytes) -> None:
        sec, usec = divmod(ts_us, 1_000_000)
        n = len(frame)
        self.buf += struct.pack("<IIII", sec, usec, n, n)
        self.buf += frame
        self.count += 1
        if self.first_ts_us is None:
            self.first_ts_us = ts_us
        self.last_ts_us = ts_us
        if len(self.buf) >= (1 << 20):
            self.flush()

    def flush(self) -> None:
        if self.buf:
            self._raw_write(self.buf)
            self.buf.clear()

    def close(self) -> None:
        self.flush()
        self.fh.close()

    def abort(self) -> None:
        try:
            self.fh.close()
        finally:
            try:
                self.path.unlink()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Manifest construction
# ---------------------------------------------------------------------------


def _frame_index(blk: Block, role: str) -> int:
    for i, r in enumerate(blk.roles):
        if r == role:
            return blk.start_frame + i
    raise KeyError(f"role {role!r} not found in block {blk.name}")


def _frame_indices(blk: Block, *roles: str) -> list[int]:
    role_set = set(roles)
    return [blk.start_frame + i for i, r in enumerate(blk.roles) if r in role_set]


def build_manifest(
    *,
    out_path: Path,
    packets: int,
    seed: int,
    writer: PcapWriter,
    blocks: list[Block],
    normal: NormalTraffic,
    elapsed_seconds: float,
) -> dict:
    by_name = {b.name: b for b in blocks}
    generated_at = (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )
    duration_s = (
        (writer.last_ts_us - writer.first_ts_us) / 1_000_000
        if writer.first_ts_us is not None and writer.last_ts_us is not None
        else 0.0
    )

    # ---- A) slow-app zero-window -----------------------------------------
    b = by_name["slow_app"]

    def _rel_seconds(blk: Block, role: str) -> float:
        idx = _frame_index(blk, role) - blk.start_frame
        return round(blk.rel_us[idx] / 1_000_000, 6)

    def _rel_seconds_list(blk: Block, *roles: str) -> list[float]:
        role_set = set(roles)
        return [
            round(rel / 1_000_000, 6)
            for rel, r in zip(blk.rel_us, blk.roles)
            if r in role_set
        ]

    zw_frame = _frame_index(b, "zero_window")
    wu_frame = _frame_index(b, "window_update")
    zw_duration_s = round(
        (b.rel_us[wu_frame - b.start_frame] - b.rel_us[zw_frame - b.start_frame])
        / 1_000_000,
        6,
    )
    probes = _frame_indices(b, "zero_window_probe")
    probe_acks = _frame_indices(b, "zero_window_probe_ack")
    # TShark flags every window=0 ACK (initial zero-window ACK and probe ACKs)
    # with tcp.analysis.zero_window, so record all of them.
    zero_window_frames = _frame_indices(b, "zero_window", "zero_window_probe_ack")
    fast_retx_frame = _frame_index(b, "fast_retransmit")
    slow_finding = {
        "id": "A_slow_app_zero_window",
        "type": "tcp_zero_window_slow_app",
        "description": (
            "HTTP/1.1 transfer from 10.20.0.22:50000 to 10.30.0.80:80: response "
            "segment 3 of 8 is missing, segments 4-6 arrive out of order and three "
            "duplicate ACKs trigger a fast retransmission; the client then advertises "
            "a zero receive window, the server sends three 1-byte zero-window probes, "
            "the client answers each probe with window=0 (all flagged TCP ZeroWindow), "
            "then a window update resumes the transfer and the 1440-byte response completes."
        ),
        "frames": {
            "start": b.start_frame,
            "end": b.start_frame + len(b) - 1,
            "handshake": _frame_indices(b, "syn", "synack", "ack_handshake"),
            "http_request": _frame_index(b, "http_request"),
            "initial_response_segments": _frame_indices(
                b, "http_response_seg1", "http_response_seg2"
            ),
            "out_of_order_segments": _frame_indices(
                b,
                "http_response_seg4_out_of_order",
                "http_response_seg5_out_of_order",
                "http_response_seg6_out_of_order",
            ),
            "duplicate_acks": _frame_indices(b, "duplicate_ack"),
            "retransmissions": [fast_retx_frame],
            "fast_retransmission": fast_retx_frame,
            "zero_window": zero_window_frames,
            "zero_window_initial": zw_frame,
            "zero_window_count": len(zero_window_frames),
            "zero_window_probes": probes,
            "zero_window_probe_acks": probe_acks,
            "window_update": wu_frame,
            "resumed_data": _frame_indices(
                b, "http_response_seg7", "http_response_seg8"
            ),
            "response_complete_ack": _frame_index(b, "ack_seg8_complete"),
            "teardown": _frame_indices(
                b, "server_fin", "client_ack_fin", "client_fin", "server_ack_fin"
            ),
        },
        "streams": [
            {
                "protocol": "TCP/HTTP",
                "client": "10.20.0.22:50000",
                "server": "10.30.0.80:80",
                "key": "10.20.0.22:50000 -> 10.30.0.80:80",
            }
        ],
        "identifiers": {
            "client_ip": "10.20.0.22",
            "client_port": 50000,
            "server_ip": "10.30.0.80",
            "server_port": 80,
            "http_host": "portal.example.test",
            "http_uri": "/api/v1/report?range=1h",
            "response_content_length": 1440,
            "response_segment_payload_bytes": 180,
            "lost_segment": "response segment 3 of 8 (relative seq offset 360)",
            "zero_window_duration_seconds": zw_duration_s,
            "duplicate_ack_times_relative_seconds": _rel_seconds_list(b, "duplicate_ack"),
            "fast_retransmit_time_relative_seconds": _rel_seconds(b, "fast_retransmit"),
            "probe_times_relative_seconds": _rel_seconds_list(b, "zero_window_probe"),
            "window_update_relative_seconds": _rel_seconds(b, "window_update"),
        },
    }

    # ---- B) DNS -----------------------------------------------------------
    be = by_name["dns_errors"]
    bs = by_name["dns_slow"]
    br = by_name["dns_retrans"]
    bt = by_name["dns_tunnel"]
    dns_nxdomain = {
        "id": "B1_dns_nxdomain",
        "type": "dns_nxdomain",
        "description": "Two DNS queries receive NXDOMAIN (rcode 3) responses from 10.30.0.53.",
        "frames": {
            "queries": _frame_indices(be, "dns_nxdomain_query"),
            "responses": _frame_indices(be, "dns_nxdomain_response"),
        },
        "streams": [],
        "identifiers": {
            "queries": [
                {"txid": "0x1a2b", "qname": "missing-a.corp.example.test", "client": "10.20.0.17:54001"},
                {"txid": "0x1a2c", "qname": "old-crm.corp.example.test", "client": "10.20.0.23:54002"},
            ],
            "rcode": 3,
            "server": "10.30.0.53:53",
        },
    }
    dns_servfail = {
        "id": "B2_dns_servfail",
        "type": "dns_servfail",
        "description": "Two DNS queries receive SERVFAIL (rcode 2) responses from 10.30.0.53.",
        "frames": {
            "queries": _frame_indices(be, "dns_servfail_query"),
            "responses": _frame_indices(be, "dns_servfail_response"),
        },
        "streams": [],
        "identifiers": {
            "queries": [
                {"txid": "0x2b3c", "qname": "vpn.corp.example.test", "client": "10.20.0.37:54003"},
                {"txid": "0x2b3d", "qname": "payments.example.test", "client": "10.20.0.44:54004"},
            ],
            "rcode": 2,
            "server": "10.30.0.53:53",
        },
    }
    dns_slow = {
        "id": "B3_dns_slow_response",
        "type": "dns_slow_response",
        "description": "One DNS query for slow-report.corp.example.test takes 1.2 s to receive its A-record response.",
        "frames": {
            "query": _frame_index(bs, "dns_slow_query"),
            "response": _frame_index(bs, "dns_slow_response"),
        },
        "streams": [],
        "identifiers": {
            "txid": "0x3c4d",
            "qname": "slow-report.corp.example.test",
            "client": "10.20.0.28:54010",
            "server": "10.30.0.53:53",
            "delay_seconds": 1.2,
            "answer": "10.30.0.80",
        },
    }
    dns_retrans = {
        "id": "B4_dns_retransmitted_query",
        "type": "dns_retransmitted_query",
        "description": "One DNS query for retry.corp.example.test is retransmitted after 1.0 s with the same txid/port, then answered 15 ms later.",
        "frames": {
            "original_query": _frame_index(br, "dns_retrans_query"),
            "retransmitted_query": _frame_index(br, "dns_retrans_retransmission"),
            "response": _frame_index(br, "dns_retrans_response"),
        },
        "streams": [],
        "identifiers": {
            "txid": "0x4d5e",
            "qname": "retry.corp.example.test",
            "client": "10.20.0.34:54011",
            "server": "10.30.0.53:53",
            "retransmit_interval_seconds": 1.0,
            "response_delay_from_original_seconds": 1.015,
            "answer": "10.30.0.81",
        },
    }
    dns_tunnel = {
        "id": "F_dns_long_tunnel_query",
        "type": "dns_long_tunnel_query",
        "description": (
            "One DNS TXT query for a 206-character, three-label name under tunnel.example, "
            "consistent with DNS-tunneling/exfiltration payload encoding."
        ),
        "frames": {"query": _frame_index(bt, "dns_tunnel_query")},
        "streams": [],
        "identifiers": {
            "txid": "0x5e6f",
            "qname": TUNNEL_QNAME,
            "qname_length": len(TUNNEL_QNAME),
            "qtype": "TXT",
            "qtype_value": 16,
            "client": "10.20.0.61:54012",
            "server": "10.30.0.53:53",
        },
    }

    # ---- C) DHCP ----------------------------------------------------------
    bd = by_name["dhcp_dora"]
    bn = by_name["dhcp_nak"]
    dhcp_dora = {
        "id": "C1_dhcp_dora_success",
        "type": "dhcp_dora_success",
        "description": "Complete DHCP Discover/Offer/Request/ACK lease for 10.20.0.151 from server 10.30.0.53.",
        "frames": {
            "discover": _frame_index(bd, "dhcp_discover"),
            "offer": _frame_index(bd, "dhcp_offer"),
            "request": _frame_index(bd, "dhcp_request"),
            "ack": _frame_index(bd, "dhcp_ack"),
        },
        "streams": [],
        "identifiers": {
            "xid": "0x5a17c0de",
            "client_mac": "02:20:00:0a:14:97",
            "offered_ip": "10.20.0.151",
            "server_ip": "10.30.0.53",
            "lease_seconds": 86400,
        },
    }
    dhcp_nak = {
        "id": "C2_dhcp_nak",
        "type": "dhcp_nak",
        "description": (
            "DHCP Discover/Offer/Request/NAK: client 02:20:00:0a:14:b1 requests "
            "10.30.0.250 (outside 10.20.0.0/24) and server 10.30.0.53 returns NAK."
        ),
        "frames": {
            "discover": _frame_index(bn, "dhcp_discover"),
            "offer": _frame_index(bn, "dhcp_offer"),
            "request": _frame_index(bn, "dhcp_request"),
            "nak": _frame_index(bn, "dhcp_nak"),
        },
        "streams": [],
        "identifiers": {
            "xid": "0x6b22d00d",
            "client_mac": "02:20:00:0a:14:b1",
            "offered_ip": "10.20.0.152",
            "requested_ip": "10.30.0.250",
            "server_ip": "10.30.0.53",
            "nak_message": "requested address not on subnet",
        },
    }

    # ---- D) TLS -----------------------------------------------------------
    tls_specs = [
        ("tls_api_fatal40", "api.example.test", 40, "handshake_failure", "server", "10.20.0.31:52001", "10.30.0.80:443", 0x31000000, 0x80310000),
        ("tls_reset_fatal48", "reset.example.test", 48, "unknown_ca", "client", "10.20.0.41:52002", "10.30.0.81:443", 0x41000000, 0x81410000),
        ("tls_api_fatal40_b", "api.example.test", 40, "handshake_failure", "server", "10.20.0.52:52003", "10.30.0.82:443", 0x52000000, 0x82520000),
    ]
    tls_sni_frames: list[int] = []
    tls_alert_frames: list[int] = []
    tls_sni_details: list[dict] = []
    tls_alerts: list[dict] = []
    tls_streams: list[dict] = []
    for name, sni, desc, desc_name, sender, client, server, _ci, _si in tls_specs:
        tb = by_name[name]
        ch_frame = _frame_index(tb, "client_hello")
        alert_frame = _frame_index(tb, "fatal_alert")
        tls_sni_frames.append(ch_frame)
        tls_alert_frames.append(alert_frame)
        tls_sni_details.append(
            {"frame": ch_frame, "sni": sni, "client": client, "server": server}
        )
        tls_alerts.append(
            {
                "frame": alert_frame,
                "level": 2,
                "level_name": "fatal",
                "description": desc,
                "description_name": desc_name,
                "sender": sender,
                "sni": sni,
                "client": client,
                "server": server,
            }
        )
        tls_streams.append(
            {
                "protocol": "TCP/TLS",
                "client": client,
                "server": server,
                "sni": sni,
                "fatal_alert_description": desc,
                "fatal_alert_frame": alert_frame,
            }
        )
    tls_sni = {
        "id": "D1_tls_client_hello_sni",
        "type": "tls_client_hello_sni",
        "description": "Three TLS ClientHello messages carry SNI api.example.test (twice) and reset.example.test (once).",
        "frames": tls_sni_frames,
        "streams": tls_streams,
        "identifiers": {
            "sni_names": ["api.example.test", "reset.example.test"],
            "client_hellos": tls_sni_details,
        },
    }
    tls_alerts_finding = {
        "id": "D2_tls_fatal_alerts",
        "type": "tls_fatal_alert",
        "description": "Three fatal TLS alerts: handshake_failure (40) from server, unknown_ca (48) from client, handshake_failure (40) from server.",
        "frames": tls_alert_frames,
        "streams": tls_streams,
        "identifiers": {
            "alert_count": len(tls_alerts),
            "descriptions": [40, 48, 40],
            "description_names": ["handshake_failure", "unknown_ca", "handshake_failure"],
            "alerts": tls_alerts,
        },
    }

    # ---- E) Security ------------------------------------------------------
    bscan = by_name["syn_scan"]
    syn_frames = _frame_indices(bscan, "scan_syn")
    rst_frames = _frame_indices(bscan, "scan_rst")
    scan_streams = [
        {
            "protocol": "TCP",
            "client": f"10.20.0.99:{51100 + i}",
            "server": f"10.30.0.20:{port}",
            "state": "SYN only, RST-ACK response, no handshake",
        }
        for i, port in enumerate(SCAN_PORTS)
    ]
    syn_scan = {
        "id": "E1_syn_port_scan",
        "type": "syn_port_scan",
        "description": (
            "10.20.0.99 sends SYN probes to 10.30.0.20 on ports 22, 23, 53, 80, 443, "
            "8080, 8081, 8082; every probe receives RST-ACK and no SYN-ACK/handshake."
        ),
        "frames": {"syn": syn_frames, "rst_ack": rst_frames},
        "streams": scan_streams,
        "identifiers": {
            "scanner_ip": "10.20.0.99",
            "target_ip": "10.30.0.20",
            "target_ports": list(SCAN_PORTS),
            "syn_count": len(syn_frames),
            "rst_ack_count": len(rst_frames),
            "handshake_count": 0,
        },
    }
    ba = by_name["arp_conflict"]
    arp_finding = {
        "id": "E2_arp_duplicate_ip",
        "type": "arp_duplicate_ip",
        "description": (
            "Two different MAC addresses claim 10.20.0.1: the real gateway "
            "00:1b:21:3c:4d:5e and rogue 02:de:ad:be:ef:01. TShark flags the rogue "
            "ARP reply and gratuitous reply with 'Duplicate IP address configured "
            "(10.20.0.1)' (arp.duplicate-address-detected)."
        ),
        "frames": {
            "arp_request": _frame_index(ba, "arp_request"),
            "real_gateway_reply": _frame_index(ba, "arp_real_gateway_reply"),
            "rogue_reply": _frame_index(ba, "arp_rogue_reply"),
            "rogue_gratuitous": _frame_index(ba, "arp_rogue_gratuitous"),
            "followup_request": _frame_index(ba, "arp_followup_request"),
            "real_gateway_reaffirm": _frame_index(ba, "arp_real_gateway_reaffirm"),
            "tshark_duplicate_detected": _frame_indices(
                ba, "arp_rogue_reply", "arp_rogue_gratuitous"
            ),
            "conflicting_claims": _frame_indices(
                ba, "arp_real_gateway_reply", "arp_rogue_reply",
                "arp_rogue_gratuitous", "arp_real_gateway_reaffirm",
            ),
        },
        "streams": [],
        "identifiers": {
            "ip": "10.20.0.1",
            "real_mac": "00:1b:21:3c:4d:5e",
            "rogue_mac": "02:de:ad:be:ef:01",
            "earlier_use_frame": _frame_index(ba, "arp_real_gateway_reply"),
            "real_mac_frames": _frame_indices(ba, "arp_real_gateway_reply", "arp_real_gateway_reaffirm"),
            "rogue_mac_frames": _frame_indices(ba, "arp_rogue_reply", "arp_rogue_gratuitous"),
        },
    }

    expected_findings = [
        slow_finding,
        dns_nxdomain,
        dns_servfail,
        dns_slow,
        dns_retrans,
        dns_tunnel,
        dhcp_dora,
        dhcp_nak,
        tls_sni,
        tls_alerts_finding,
        syn_scan,
        arp_finding,
    ]

    injected_frames: list[dict] = []
    for blk in blocks:
        for i, role in enumerate(blk.roles):
            injected_frames.append(
                {
                    "frame": blk.start_frame + i,
                    "block": blk.name,
                    "role": role,
                    "rel_time_us": blk.rel_us[i],
                }
            )
    injected_frames.sort(key=lambda item: item["frame"])

    # Actual traffic mix (normal background + anomaly frames).
    actual_counts = {cls: normal.class_packets[cls] for cls in CLASS_ORDER}
    actual_counts["injected_anomaly"] = sum(len(b) for b in blocks)

    return {
        "schema_version": 1,
        "generated_at": generated_at,
        "packets": packets,
        "seed": seed,
        "file": str(out_path.resolve()),
        "size_bytes": writer.size_bytes,
        "sha256": writer.sha256.hexdigest(),
        "elapsed_seconds": round(elapsed_seconds, 3),
        "pcap": {
            "format": "classic pcap",
            "byte_order": "little-endian",
            "linktype": 1,
            "linktype_name": "LINKTYPE_ETHERNET",
            "snaplen": PCAP_SNAPLEN,
            "timestamp_base_epoch": BASE_EPOCH,
            "timestamp_base_iso": "2026-01-15T10:00:00Z",
            "first_timestamp_us": writer.first_ts_us,
            "last_timestamp_us": writer.last_ts_us,
            "duration_seconds": round(duration_s, 6),
        },
        "network_model": {
            "client_subnet": "10.20.0.0/24",
            "client_hosts": "10.20.0.2-10.20.0.121 (120 hosts)",
            "reserved_storyline_clients": ["10.20.0.22", "10.20.0.31", "10.20.0.41", "10.20.0.52", "10.20.0.99"],
            "gateway": "10.20.0.1",
            "gateway_mac": "00:1b:21:3c:4d:5e",
            "rogue_mac": "02:de:ad:be:ef:01",
            "servers": "10.30.0.10-20, 10.30.0.40-49, 10.30.0.80-83 (25 servers)",
            "dns_server": "10.30.0.53",
            "background_target_mix": {
                "tcp": 0.70, "dns": 0.12, "quic_udp443": 0.08,
                "icmp": 0.05, "arp": 0.03, "dhcp_other": 0.02,
            },
            "background_actual_packets": actual_counts,
            "background_actual_units": dict(normal.class_units),
            "long_lived_flows": [
                {
                    "protocol": lf.kind,
                    "client": f"10.20.0.{lf.client_last}:{lf.client_port}",
                    "server": f"10.30.0.{lf.server_last}:{lf.server_port}",
                    "event_interval_background_packets": lf.interval,
                }
                for lf in normal.long_flows
            ],
            "notes": [
                "QUIC-like UDP/443 payloads are opaque; TShark dissects them as UDP data on port 443.",
                "TCP SYN packets in background flows negotiate window scaling (shift 7); slow-app and TLS anomaly flows do not use window scaling.",
                "DHCP DORA/NAK clients 10.20.0.151, 10.20.0.152 and 10.20.0.177 are onboarding/test MACs outside the 120 steady clients.",
            ],
        },
        "anomaly_blocks": [
            {
                "name": blk.name,
                "start_frame": blk.start_frame,
                "end_frame": blk.start_frame + len(blk) - 1,
                "packets": len(blk),
                "start_fraction": round((blk.start_frame - 1) / packets, 6),
                "duration_seconds": round(blk.rel_us[-1] / 1_000_000, 6),
            }
            for blk in blocks
        ],
        "expected_findings": expected_findings,
        "injected_frames": injected_frames,
    }


# ---------------------------------------------------------------------------
# Generation driver and CLI
# ---------------------------------------------------------------------------


def generate_capture(
    *,
    out_path: Path,
    manifest_path: Path,
    packets: int,
    seed: int,
) -> dict:
    if packets < MIN_PACKETS:
        raise ValueError(f"--packets must be >= {MIN_PACKETS} (got {packets})")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)

    blocks = build_anomaly_blocks(seed)
    blocks = layout_blocks(blocks, packets)
    anomaly_packets = sum(len(b) for b in blocks)
    normal_budget = packets - anomaly_packets
    normal = NormalTraffic(normal_budget, seed)

    block_list = blocks
    next_block_idx = 0
    next_block_start = block_list[0].start_frame if block_list else packets + 1

    writer = PcapWriter(out_path)
    clock_us = BASE_EPOCH_US
    frame_no = 0
    start_time = time.perf_counter()
    try:
        write = writer.write
        while frame_no < packets:
            if frame_no + 1 == next_block_start:
                blk = block_list[next_block_idx]
                clock_us += 250  # small inter-block gap
                base = clock_us
                for rel_us, frame in zip(blk.rel_us, blk.frames):
                    write(base + rel_us, frame)
                    frame_no += 1
                clock_us = base + blk.rel_us[-1]
                next_block_idx += 1
                if next_block_idx < len(block_list):
                    next_block_start = block_list[next_block_idx].start_frame
                else:
                    next_block_start = packets + 1
            else:
                dt, frame = normal.next_packet()
                clock_us += dt
                write(clock_us, frame)
                frame_no += 1
        writer.close()
    except BaseException:
        writer.abort()
        raise
    elapsed = time.perf_counter() - start_time

    if writer.count != packets or frame_no != packets:
        raise AssertionError(
            f"packet count mismatch: writer={writer.count}, loop={frame_no}, requested={packets}"
        )
    if normal.remaining != 0:
        raise AssertionError(f"normal traffic left {normal.remaining} packets ungenerated")

    manifest = build_manifest(
        out_path=out_path,
        packets=packets,
        seed=seed,
        writer=writer,
        blocks=blocks,
        normal=normal,
        elapsed_seconds=elapsed,
    )
    tmp_manifest = manifest_path.with_name(manifest_path.name + ".tmp")
    with open(tmp_manifest, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(manifest, fh, indent=2)
        fh.write("\n")
    tmp_manifest.replace(manifest_path)
    return manifest


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Generate a deterministic large synthetic enterprise PCAP "
            "(classic pcap, little-endian, Ethernet) and its anomaly manifest."
        )
    )
    parser.add_argument("--out", required=True, help="Output PCAP file path.")
    parser.add_argument(
        "--packets",
        type=int,
        default=DEFAULT_PACKETS,
        help=f"Exact total number of packets (default: {DEFAULT_PACKETS}; minimum: {MIN_PACKETS}).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic random seed (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--manifest",
        default=None,
        help="Manifest JSON output path (default: <out-stem>.manifest.json beside --out).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    out_path = Path(args.out)
    manifest_path = (
        Path(args.manifest)
        if args.manifest
        else out_path.with_name(out_path.stem + ".manifest.json")
    )
    try:
        manifest = generate_capture(
            out_path=out_path,
            manifest_path=manifest_path,
            packets=args.packets,
            seed=args.seed,
        )
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    mib = manifest["size_bytes"] / (1024 * 1024)
    elapsed = manifest["elapsed_seconds"]
    rate = manifest["packets"] / elapsed if elapsed > 0 else 0.0
    print(f"wrote {manifest['packets']:,} packets ({mib:.2f} MiB) to {out_path}")
    print(f"manifest: {manifest_path}")
    print(f"seed={args.seed} sha256={manifest['sha256']}")
    print(f"elapsed={elapsed:.3f}s ({rate:,.0f} packets/s)")
    print("anomaly blocks:")
    for blk in manifest["anomaly_blocks"]:
        print(
            f"  {blk['name']:<20} frames {blk['start_frame']:>9,}-{blk['end_frame']:<9,} "
            f"({blk['packets']:>2} pkts, {blk['start_fraction'] * 100:5.2f}% start)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
