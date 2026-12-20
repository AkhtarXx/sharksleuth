"""Deterministic synthetic PCAP fixtures for SharkSleuth (stdlib only).

Every fixture is a classic libpcap file (little-endian magic ``0xa1b2c3d4``,
version 2.4, Ethernet linktype 1) built from hand-rolled Ethernet / IPv4 /
TCP / UDP / ICMP / ARP / DNS / DHCP / HTTP / TLS bytes.  No Scapy and no
network access are required; the only dependency is the Python 3.11 standard
library.  All timestamps are fixed offsets from ``BASE_TIMESTAMP``
(``1700000000.0`` = 2023-11-14 22:13:20 UTC), so byte-for-byte output is
reproducible.

Low-level builders
------------------
* Checksums: :func:`ones_complement_checksum`, :func:`ipv4_header_checksum`,
  :func:`transport_checksum`, :func:`tcp_checksum`, :func:`udp_checksum`.
* Frames: :func:`ethernet_frame`, :func:`ipv4_packet`, :func:`tcp_segment`,
  :func:`udp_datagram`, :func:`icmp_echo`, :func:`arp_payload` and the
  keyword-only convenience wrappers :func:`eth_ipv4_tcp`,
  :func:`eth_ipv4_udp`, :func:`eth_ipv4_icmp`, :func:`eth_arp`.
* Protocols: :func:`build_dns_query`, :func:`build_dns_response`,
  :func:`http_request`, :func:`http_response`, :func:`build_dhcp_packet`
  (plus ``dhcp_option*`` helpers), :func:`tls_record`,
  :func:`build_client_hello`, :func:`build_server_hello`,
  :func:`build_tls_alert`.
* Capture output: :class:`Packet` and :func:`write_pcap`.

Fixtures
--------
Each ``make_*_capture(path)`` writes one PCAP and returns a metadata dict
(``name``, ``path``, ``frames``, ``start_time``, ``end_time``, ``duration_s``
and an ``expected`` block with verified display filters and frame counts).
:func:`make_all` builds every fixture into an output directory.

* :func:`make_slow_http_capture` -- impaired TCP download (duplicate ACKs,
  fast retransmission, zero window, zero-window probes, window update) plus
  a healthy HTTP flow for comparison.
* :func:`make_dhcp_capture` -- DORA for ``aa:bb:cc:dd:ee:ff`` followed by
  Discover/Offer/Request/NAK for a second client.
* :func:`make_dns_capture` -- NOERROR, NXDOMAIN, SERVFAIL, a ~1.2 s slow
  response and a retransmitted query.
* :func:`make_tls_capture` -- three TLS flows: healthy ClientHello/ServerHello
  (SNI ``api.example.test``), fatal alert 40 (SNI ``reset.example.test``) and
  fatal alert 48 (SNI ``internal.example.test``).
* :func:`make_security_capture` -- SYN scan, long DNS tunnel-style query,
  duplicate-IP ARP conflict and a plaintext HTTP POST with Basic auth.
* :func:`make_arp_conflict_capture` -- two ARP replies claiming 10.0.0.1 from
  different MAC addresses.

Usage
-----
::

    python tests/capture_factory.py          # writes tests/fixtures/*.pcap
    from tests.capture_factory import make_all
    metas = make_all("tests/fixtures")

VERIFIED OUTPUTS (TShark 5.0.1)
-------------------------------
All fixtures were regenerated with ``python tests/capture_factory.py`` and
checked with TShark 5.0.1 (v5.0.1-0-ga9589dc5ca5d).  Unless noted, running with
``-o tcp.check_checksum:TRUE -o udp.check_checksum:TRUE -o ip.check_checksum:TRUE``
produced no bad-checksum expert items, and IPv4/TCP/UDP checksums shown by
``-V`` were ``[correct]``.

``slow_http.pcap`` -- 51 frames, 1.197 s, 2 TCP streams
  * ``-q -z expert``: Warns (4) = 1x "Previous segment(s) not captured
    (common at capture start)" (frame 8, the gap left by the withheld segment
    2) + 3x "TCP Zero Window segment" (frames 21, 34, 36).  Notes (14) = 4x
    "Duplicate ACK (#1..#4)" (frames 9, 11, 13, 15), 1x "(suspected) fast
    retransmission" + 1x "(suspected) retransmission" (both frame 16), 2x
    "TCP Zero Window Probe" (frames 33, 35), 2x "ACK to a TCP Zero Window
    Probe" (frames 34, 36), 2x closing initiate/undergo.  Chats (9) = 2x SYN,
    2x SYN+ACK, 4x FIN, 1x "TCP window update" (frame 37).
  * ``tcp.stream == 1 && tcp.analysis.flags`` -> 0 frames (healthy flow).
  * ``http.request.method == "GET"`` -> frames 4, 25; ``http.response.code ==
    200`` -> frames 27 (Content-Length 26) and 46 (Content-Length 18020).
  * ``-q -z conv,tcp``: 10.0.0.10:50000 <-> 10.0.0.20:80 = 40 frames
    (1.197 s); 10.0.0.10:50001 <-> 10.0.0.20:80 = 11 frames (0.105 s).

``dhcp.pcap`` -- 8 frames, 0.527 s, 0 expert items
  * ``dhcp.option.dhcp == 1|2|3|5|6`` -> 2, 2, 2, 1, 1 frames; NAK = frame 8.
  * Frames 1-4: Discover/Offer/Request/ACK, xid 0x5a1b2c3d, aa:bb:cc:dd:ee:ff,
    10.0.0.50, lease 3600, hostname "shark-laptop".  Frames 5-8:
    Discover/Offer/Request/NAK, xid 0x6b2c3d4e, b8:27:eb:11:22:33, offer
    10.0.0.60, request 10.0.0.77, NAK message "requested address not
    available".
  * ``-q -z io,phs``: frame 8 / eth 8 / ip 8 / udp 8 / dhcp 8.

``dns.pcap`` -- 11 frames, 3.012 s
  * ``-q -z expert``: Warns (1) = "DNS query retransmission. Original request
    in frame 9" (frame 10).
  * Frames 1/2: 0x1001 www.example.test -> NOERROR A 93.184.216.34 (dns.time
    0.012).  Frames 3/4: 0x1002 missing.example.test -> NXDOMAIN rcode 3
    (dns.time 0.014).  Frames 5/6: 0x1003 broken.example.test -> SERVFAIL
    rcode 2 (dns.time 0.012).  Frames 7/8: 0x1004 slow.example.test ->
    NOERROR A 203.0.113.42 (dns.time 1.200).  Frames 9/10/11: 0x1005
    retry.example.test, retransmission after 1.0 s (frame 10,
    dns.retransmit_request_in == 9), response A 198.51.100.77 (dns.time
    1.012).
  * ``dns.flags.rcode == 3`` -> frame 4; ``dns.flags.rcode == 2`` -> frame 6;
    ``dns.time >= 1.2`` -> frame 8; ``dns.retransmission`` -> frame 10.

``tls.pcap`` -- 39 frames, 1.126 s, 3 TCP streams (13 frames each)
  * ``tls.handshake.type == 1`` -> frames 4, 17, 30 with SNI api.example.test,
    reset.example.test, internal.example.test.
  * ``tls.handshake.type == 2`` -> frames 6, 19, 32 (TLS 1.3, cipher 0x1301).
  * ``tls.alert_message`` -> frames 21 (stream 1, level 2, desc 40) and 34
    (stream 2, level 2, desc 48); stream 0 has none.  ``tls.app_data`` ->
    frame 8 (96 bytes, stream 0).
  * ``-q -z expert``: no warnings; Notes (6) = 3x closing initiate/undergo;
    Chats (18) include 6x the informational TLS 1.3 "legacy_version field
    MUST be ignored" message.

``security.pcap`` -- 27 frames, 1.005 s, 7 TCP streams (0-5 scan, 6 HTTP)
  * ``-q -z expert``: Warns (5) = 4x "Connection reset (RST)" (frames 3, 5,
    10, 11) + 1x "Duplicate IP address configured (10.0.0.1)" (frame 16).
    Notes (2) = closing initiate/undergo.
  * SYN scan: SYNs at frames 1, 2, 4, 6, 7, 9 (ports 22, 23, 53, 80, 443,
    8080); RST,ACK from 10.0.0.20 at frames 3, 5, 11 (ports 22, 23, 8080);
    SYN,ACK at frame 8 (port 80); scanner RST,ACK at frame 10.  No scan
    stream carries a non-SYN/non-RST ACK.
  * DNS: frame 12 query 0x7a01 for a 191-character name under tunnel.example
    (dns.qry.name.len == 191); frame 13 NXDOMAIN.
  * ARP: frame 16 flagged (arp.duplicate-address-frame == 15).
  * HTTP: stream 6 = frames 17-27; frame 20 POST /admin/login with
    http.authorization "Basic YWRtaW46c3VwZXJzZWNyZXQ=" and http.authbasic
    "admin:supersecret"; frame 22 = 200 OK.

``arp_conflict.pcap`` -- 3 frames, 0.500 s
  * ``-q -z expert``: Warns (1) = "Duplicate IP address configured (10.0.0.1)"
    (frame 3); ``arp.duplicate-address-detected`` -> frame 3;
    ``arp.duplicate-address-frame == 2`` -> frame 3.

Builder smoke checks: an ICMP echo request/reply pair built with
:func:`icmp_echo` + :func:`eth_ipv4_icmp` dissects as ICMP type 8/0 with
checksum status "Good"; :func:`write_pcap` accepts ``Packet`` and tuple inputs
and ``sort=True``; two :func:`make_all` runs produced byte-identical files.
"""

from __future__ import annotations

import base64
import hashlib
import itertools
import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Mapping, Sequence

__all__ = [
    # constants
    "BASE_TIMESTAMP",
    "ETHERTYPE_IPV4",
    "ETHERTYPE_ARP",
    "IPPROTO_ICMP",
    "IPPROTO_TCP",
    "IPPROTO_UDP",
    "TCP_FIN",
    "TCP_SYN",
    "TCP_RST",
    "TCP_PSH",
    "TCP_ACK",
    "TCP_URG",
    "TLS_CONTENT_HANDSHAKE",
    "TLS_CONTENT_ALERT",
    "TLS_CONTENT_APPLICATION_DATA",
    "TLS_ALERT_LEVEL_FATAL",
    "TLS_ALERT_HANDSHAKE_FAILURE",
    "TLS_ALERT_UNKNOWN_CA",
    # data model / output
    "Packet",
    "write_pcap",
    # low-level helpers
    "mac_bytes",
    "ip_bytes",
    "ones_complement_checksum",
    "ipv4_header_checksum",
    "transport_checksum",
    "tcp_checksum",
    "udp_checksum",
    "ethernet_frame",
    "ipv4_packet",
    "tcp_option_mss",
    "tcp_option_sack_permitted",
    "tcp_option_sack",
    "tcp_segment",
    "udp_datagram",
    "icmp_echo",
    "arp_payload",
    "eth_ipv4_tcp",
    "eth_ipv4_udp",
    "eth_ipv4_icmp",
    "eth_arp",
    # protocol builders
    "dns_encode_name",
    "build_dns_query",
    "build_dns_response",
    "http_request",
    "http_response",
    "dhcp_option",
    "dhcp_option_u8",
    "dhcp_option_u32",
    "dhcp_option_ip",
    "dhcp_option_str",
    "build_dhcp_packet",
    "tls_record",
    "build_client_hello",
    "build_server_hello",
    "build_tls_alert",
    # fixtures
    "make_slow_http_capture",
    "make_dhcp_capture",
    "make_dns_capture",
    "make_tls_capture",
    "make_security_capture",
    "make_arp_conflict_capture",
    "make_all",
]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806

IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17

IPV4_FLAG_DF = 0x4000

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20

ARP_REQUEST = 1
ARP_REPLY = 2

DNS_TYPE_A = 1
DNS_CLASS_IN = 1
DNS_RCODE_NOERROR = 0
DNS_RCODE_SERVFAIL = 2
DNS_RCODE_NXDOMAIN = 3

DHCP_CLIENT_PORT = 68
DHCP_SERVER_PORT = 67
DHCP_MSG_DISCOVER = 1
DHCP_MSG_OFFER = 2
DHCP_MSG_REQUEST = 3
DHCP_MSG_ACK = 5
DHCP_MSG_NAK = 6

DHCP_OPT_SUBNET_MASK = 1
DHCP_OPT_ROUTER = 3
DHCP_OPT_DNS = 6
DHCP_OPT_HOSTNAME = 12
DHCP_OPT_REQUESTED_IP = 50
DHCP_OPT_LEASE_TIME = 51
DHCP_OPT_MESSAGE_TYPE = 53
DHCP_OPT_SERVER_ID = 54
DHCP_OPT_PARAM_LIST = 55
DHCP_OPT_MESSAGE = 56
DHCP_OPT_CLIENT_ID = 61
DHCP_OPT_END = 255

TLS_CONTENT_CHANGE_CIPHER_SPEC = 20
TLS_CONTENT_ALERT = 21
TLS_CONTENT_HANDSHAKE = 22
TLS_CONTENT_APPLICATION_DATA = 23

TLS_VERSION_1_0 = 0x0301
TLS_VERSION_1_2 = 0x0303
TLS_VERSION_1_3 = 0x0304

TLS_HS_CLIENT_HELLO = 1
TLS_HS_SERVER_HELLO = 2

TLS_ALERT_LEVEL_WARNING = 1
TLS_ALERT_LEVEL_FATAL = 2
TLS_ALERT_CLOSE_NOTIFY = 0
TLS_ALERT_HANDSHAKE_FAILURE = 40
TLS_ALERT_UNKNOWN_CA = 48

#: Fixed capture epoch: 2023-11-14 22:13:20 UTC.
BASE_TIMESTAMP = 1_700_000_000.0

PCAP_MAGIC = 0xA1B2C3D4
PCAP_SNAPLEN = 262_144
LINKTYPE_ETHERNET = 1

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
ZERO_MAC = "00:00:00:00:00:00"
BROADCAST_IP = "255.255.255.255"
UNSPECIFIED_IP = "0.0.0.0"

#: Deterministic host inventory used by the fixtures.
GATEWAY_IP = "10.0.0.1"
GATEWAY_MAC = "00:11:22:33:44:01"
CLIENT_IP = "10.0.0.10"
CLIENT_MAC = "02:00:00:00:00:0a"
TLS_CLIENT2_IP = "10.0.0.11"
TLS_CLIENT2_MAC = "02:00:00:00:00:0b"
TLS_CLIENT3_IP = "10.0.0.12"
TLS_CLIENT3_MAC = "02:00:00:00:00:0c"
WEB_SERVER_IP = "10.0.0.20"
WEB_SERVER_MAC = "02:00:00:00:00:14"
TLS_SERVER_IP = "10.0.0.30"
TLS_SERVER_MAC = "02:00:00:00:00:1e"
DNS_SERVER_IP = "10.0.0.53"
DNS_SERVER_MAC = "02:00:00:00:00:35"
SCANNER_IP = "10.0.0.99"
SCANNER_MAC = "02:00:00:00:00:63"
DHCP_CLIENT1_MAC = "aa:bb:cc:dd:ee:ff"
DHCP_CLIENT1_IP = "10.0.0.50"
DHCP_CLIENT2_MAC = "b8:27:eb:11:22:33"
DHCP_CLIENT2_IP = "10.0.0.60"
ROGUE_ARP_MAC = "02:de:ad:be:ef:01"


# ---------------------------------------------------------------------------
# Capture model and PCAP writer
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Packet:
    """One captured Ethernet frame.

    Attributes:
        timestamp: Absolute Unix epoch time in seconds (float).
        data: Link-layer frame bytes (starting with the Ethernet header).
        note: Optional human-readable description of the frame.
    """

    timestamp: float
    data: bytes
    note: str = ""


def _packet_parts(packet: "Packet | tuple") -> tuple[float, bytes]:
    """Normalise a ``Packet``, ``(ts, bytes)`` or ``(ts, bytes, note)`` item."""
    if isinstance(packet, Packet):
        return packet.timestamp, packet.data
    if isinstance(packet, (tuple, list)) and len(packet) in (2, 3):
        return float(packet[0]), bytes(packet[1])
    raise TypeError(
        "packets must be Packet, (timestamp, bytes) or (timestamp, bytes, note); "
        f"got {type(packet).__name__}"
    )


def write_pcap(
    path: str | Path,
    packets: Iterable[Packet | tuple[float, bytes] | tuple[float, bytes, str]],
    *,
    sort: bool = False,
) -> Path:
    """Write a classic little-endian libpcap file with Ethernet linktype 1.

    Args:
        path: Destination ``.pcap`` path (parent directories are created).
        packets: Iterable of :class:`Packet` objects or ``(timestamp, bytes)``
            / ``(timestamp, bytes, note)`` tuples.  Timestamps are absolute
            Unix epoch seconds with microsecond resolution.
        sort: When ``True`` the packets are materialised and stably sorted by
            timestamp before writing.  When ``False`` (default) packets are
            streamed to disk in iteration order, so arbitrarily large
            iterables do not need to fit in memory.

    Returns:
        The destination path as a :class:`pathlib.Path`.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    source: Iterable = packets
    if sort:
        source = sorted(
            packets,
            key=lambda p: p.timestamp if isinstance(p, Packet) else float(p[0]),
        )

    with path.open("wb") as fh:
        fh.write(
            struct.pack(
                "<IHHiIII",
                PCAP_MAGIC,
                2,
                4,
                0,
                0,
                PCAP_SNAPLEN,
                LINKTYPE_ETHERNET,
            )
        )
        for item in source:
            timestamp, data = _packet_parts(item)
            micros = int(round(timestamp * 1_000_000))
            if micros < 0:
                raise ValueError("pcap timestamps must not be negative")
            ts_sec, ts_usec = divmod(micros, 1_000_000)
            if ts_sec > 0xFFFFFFFF:
                raise ValueError("pcap timestamp does not fit in 32 bits")
            fh.write(struct.pack("<IIII", ts_sec, ts_usec, len(data), len(data)))
            fh.write(data)
    return path


def _ts(offset: float) -> float:
    """Return ``BASE_TIMESTAMP + offset`` rounded to whole microseconds."""
    return round(BASE_TIMESTAMP + offset, 6)


# ---------------------------------------------------------------------------
# Address and checksum helpers
# ---------------------------------------------------------------------------


def mac_bytes(mac: str) -> bytes:
    """Convert ``"aa:bb:cc:dd:ee:ff"`` into 6 raw bytes."""
    parts = mac.split(":")
    if len(parts) != 6:
        raise ValueError(f"invalid MAC address: {mac!r}")
    return bytes(int(part, 16) for part in parts)


def ip_bytes(ip: str) -> bytes:
    """Convert a dotted-quad IPv4 address into 4 raw bytes."""
    return socket.inet_aton(ip)


def ones_complement_checksum(data: bytes) -> int:
    """Compute the RFC 1071 ones'-complement checksum of ``data``.

    The input is padded with a zero byte when its length is odd.  The result
    is the checksum value to place in the header field (i.e. the complement
    of the folded 16-bit one's-complement sum).
    """
    if len(data) % 2:
        data = data + b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_header_checksum(header: bytes) -> int:
    """Return the IPv4 header checksum for a header whose checksum field is 0."""
    return ones_complement_checksum(header)


def transport_checksum(
    src_ip: str, dst_ip: str, protocol: int, segment: bytes
) -> int:
    """Return the TCP/UDP checksum using the IPv4 pseudo-header.

    ``segment`` must include the full TCP/UDP header (with its checksum field
    zeroed) and payload.  The pseudo-header is ``src(4) | dst(4) | 0 | proto |
    length(2)``.
    """
    pseudo = (
        ip_bytes(src_ip)
        + ip_bytes(dst_ip)
        + struct.pack("!BBH", 0, protocol & 0xFF, len(segment))
    )
    return ones_complement_checksum(pseudo + segment)


def tcp_checksum(src_ip: str, dst_ip: str, tcp_segment_bytes: bytes) -> int:
    """Return the TCP checksum for a segment whose checksum field is zero."""
    return transport_checksum(src_ip, dst_ip, IPPROTO_TCP, tcp_segment_bytes)


def udp_checksum(src_ip: str, dst_ip: str, udp_datagram_bytes: bytes) -> int:
    """Return the UDP checksum for a datagram whose checksum field is zero.

    A computed value of zero is transmitted as ``0xFFFF`` (RFC 768).
    """
    value = transport_checksum(src_ip, dst_ip, IPPROTO_UDP, udp_datagram_bytes)
    return 0xFFFF if value == 0 else value


# ---------------------------------------------------------------------------
# Ethernet / IPv4 / TCP / UDP / ICMP / ARP builders
# ---------------------------------------------------------------------------


def ethernet_frame(
    dst_mac: str, src_mac: str, ethertype: int, payload: bytes
) -> bytes:
    """Build an Ethernet II frame (without FCS or padding)."""
    return (
        mac_bytes(dst_mac)
        + mac_bytes(src_mac)
        + struct.pack("!H", ethertype & 0xFFFF)
        + payload
    )


def ipv4_packet(
    src_ip: str,
    dst_ip: str,
    protocol: int,
    payload: bytes,
    *,
    identification: int = 0,
    flags_fragment: int = IPV4_FLAG_DF,
    ttl: int = 64,
    dscp: int = 0,
    options: bytes = b"",
) -> bytes:
    """Build an IPv4 packet with a correct header checksum.

    Args:
        src_ip / dst_ip: Dotted-quad addresses.
        protocol: IP protocol number (1 ICMP, 6 TCP, 17 UDP).
        payload: Upper-layer payload.
        identification: 16-bit IP identification value.
        flags_fragment: Flags + fragment offset field (default DF = 0x4000).
        ttl: Time to live.
        dscp: 8-bit DSCP/ECN field.
        options: Optional IPv4 options (length must be a multiple of 4).
    """
    if len(options) % 4:
        raise ValueError("IPv4 options length must be a multiple of 4")
    ihl = 5 + len(options) // 4
    if ihl > 15:
        raise ValueError("IPv4 header too long")
    total_length = ihl * 4 + len(payload)
    if total_length > 0xFFFF:
        raise ValueError("IPv4 payload too large")
    header = (
        struct.pack(
            "!BBHHHBBH",
            (4 << 4) | ihl,
            dscp & 0xFF,
            total_length,
            identification & 0xFFFF,
            flags_fragment & 0xFFFF,
            ttl & 0xFF,
            protocol & 0xFF,
            0,
        )
        + ip_bytes(src_ip)
        + ip_bytes(dst_ip)
        + options
    )
    checksum = ipv4_header_checksum(header)
    header = header[:10] + struct.pack("!H", checksum) + header[12:]
    return header + payload


def tcp_option_mss(mss: int = 1460) -> bytes:
    """Return a TCP Maximum Segment Size option (kind 2, length 4)."""
    return struct.pack("!BBH", 2, 4, mss & 0xFFFF)


def tcp_option_sack_permitted() -> bytes:
    """Return a TCP SACK-Permitted option (kind 4, length 2)."""
    return b"\x04\x02"


def tcp_option_sack(left_edge: int, right_edge: int, *, pad: bool = True) -> bytes:
    """Return a TCP SACK option with one block (kind 5, length 10).

    With ``pad=True`` (default) two leading NOPs are included so the option
    is 12 bytes long and keeps the TCP header 32-bit aligned.
    """
    block = struct.pack(
        "!BBII",
        5,
        10,
        left_edge & 0xFFFFFFFF,
        right_edge & 0xFFFFFFFF,
    )
    return b"\x01\x01" + block if pad else block


def _syn_options(mss: int = 1460) -> bytes:
    """Return the fixture SYN/SYN-ACK option set: MSS + NOP,NOP + SACK-Permitted."""
    return tcp_option_mss(mss) + b"\x01\x01" + tcp_option_sack_permitted()


def tcp_segment(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    window: int,
    payload: bytes = b"",
    *,
    options: bytes = b"",
    urgent_pointer: int = 0,
) -> bytes:
    """Build a TCP segment with a correct pseudo-header checksum.

    ``flags`` uses the low six bits of the TCP flags byte (``TCP_FIN`` ...
    ``TCP_URG``).  ``options`` length must be a multiple of 4 bytes.
    """
    if len(options) % 4:
        raise ValueError("TCP options length must be a multiple of 4")
    data_offset = 5 + len(options) // 4
    if data_offset > 15:
        raise ValueError("TCP header too long")
    header = struct.pack(
        "!HHIIBBHHH",
        sport & 0xFFFF,
        dport & 0xFFFF,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        data_offset << 4,
        flags & 0xFF,
        window & 0xFFFF,
        0,
        urgent_pointer & 0xFFFF,
    )
    segment = header + options + payload
    checksum = tcp_checksum(src_ip, dst_ip, segment)
    return segment[:16] + struct.pack("!H", checksum) + segment[18:]


def udp_datagram(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes = b"",
) -> bytes:
    """Build a UDP datagram with a correct pseudo-header checksum."""
    length = 8 + len(payload)
    if length > 0xFFFF:
        raise ValueError("UDP payload too large")
    datagram = struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF, length, 0) + payload
    checksum = udp_checksum(src_ip, dst_ip, datagram)
    return datagram[:6] + struct.pack("!H", checksum) + datagram[8:]


def icmp_echo(
    identifier: int,
    sequence: int,
    payload: bytes = b"",
    *,
    reply: bool = False,
) -> bytes:
    """Build an ICMP Echo Request (type 8) or Echo Reply (type 0)."""
    icmp_type = 0 if reply else 8
    message = (
        struct.pack("!BBHHH", icmp_type, 0, 0, identifier & 0xFFFF, sequence & 0xFFFF)
        + payload
    )
    checksum = ones_complement_checksum(message)
    return message[:2] + struct.pack("!H", checksum) + message[4:]


def arp_payload(
    operation: int,
    sender_mac: str,
    sender_ip: str,
    target_mac: str,
    target_ip: str,
) -> bytes:
    """Build an ARP payload for Ethernet/IPv4 (operation 1 = request, 2 = reply)."""
    return (
        struct.pack("!HHBBH", 1, ETHERTYPE_IPV4, 6, 4, operation & 0xFFFF)
        + mac_bytes(sender_mac)
        + ip_bytes(sender_ip)
        + mac_bytes(target_mac)
        + ip_bytes(target_ip)
    )


def eth_ipv4_tcp(
    *,
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    window: int,
    payload: bytes = b"",
    options: bytes = b"",
    identification: int = 0,
    ttl: int = 64,
) -> bytes:
    """Build a complete Ethernet/IPv4/TCP frame."""
    segment = tcp_segment(
        src_ip,
        dst_ip,
        sport,
        dport,
        seq,
        ack,
        flags,
        window,
        payload,
        options=options,
    )
    packet = ipv4_packet(
        src_ip,
        dst_ip,
        IPPROTO_TCP,
        segment,
        identification=identification,
        ttl=ttl,
    )
    return ethernet_frame(dst_mac, src_mac, ETHERTYPE_IPV4, packet)


def eth_ipv4_udp(
    *,
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes = b"",
    identification: int = 0,
    ttl: int = 64,
) -> bytes:
    """Build a complete Ethernet/IPv4/UDP frame."""
    datagram = udp_datagram(src_ip, dst_ip, sport, dport, payload)
    packet = ipv4_packet(
        src_ip,
        dst_ip,
        IPPROTO_UDP,
        datagram,
        identification=identification,
        ttl=ttl,
    )
    return ethernet_frame(dst_mac, src_mac, ETHERTYPE_IPV4, packet)


def eth_ipv4_icmp(
    *,
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    icmp_payload: bytes,
    identification: int = 0,
    ttl: int = 64,
) -> bytes:
    """Build a complete Ethernet/IPv4/ICMP frame from a prebuilt ICMP message."""
    packet = ipv4_packet(
        src_ip,
        dst_ip,
        IPPROTO_ICMP,
        icmp_payload,
        identification=identification,
        ttl=ttl,
    )
    return ethernet_frame(dst_mac, src_mac, ETHERTYPE_IPV4, packet)


def eth_arp(
    *,
    src_mac: str,
    dst_mac: str,
    operation: int,
    sender_mac: str,
    sender_ip: str,
    target_mac: str,
    target_ip: str,
) -> bytes:
    """Build a complete Ethernet/ARP frame."""
    payload = arp_payload(operation, sender_mac, sender_ip, target_mac, target_ip)
    return ethernet_frame(dst_mac, src_mac, ETHERTYPE_ARP, payload)


# ---------------------------------------------------------------------------
# DNS builders
# ---------------------------------------------------------------------------


def dns_encode_name(name: str) -> bytes:
    """Encode a dotted domain name into DNS label wire format."""
    out = bytearray()
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not 1 <= len(raw) <= 63:
            raise ValueError(f"DNS label must be 1..63 bytes: {label!r}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    if len(out) > 255:
        raise ValueError("DNS name exceeds 255 wire bytes")
    return bytes(out)


def build_dns_query(
    txid: int,
    qname: str,
    qtype: int = DNS_TYPE_A,
    qclass: int = DNS_CLASS_IN,
    *,
    rd: bool = True,
) -> bytes:
    """Build a minimal recursive DNS query (one question, no EDNS)."""
    flags = 0x0100 if rd else 0x0000
    header = struct.pack("!HHHHHH", txid & 0xFFFF, flags, 1, 0, 0, 0)
    return header + dns_encode_name(qname) + struct.pack("!HH", qtype, qclass)


def build_dns_response(
    txid: int,
    qname: str,
    *,
    rcode: int = DNS_RCODE_NOERROR,
    answers: Sequence[tuple[str, int]] = (),
    qtype: int = DNS_TYPE_A,
    qclass: int = DNS_CLASS_IN,
    rd: bool = True,
    ra: bool = True,
    aa: bool = False,
    tc: bool = False,
) -> bytes:
    """Build a minimal DNS response echoing the question.

    Args:
        txid: Transaction ID copied from the query.
        qname: Question name copied from the query.
        rcode: Response code (0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN).
        answers: Sequence of ``(ipv4_address, ttl)`` A records.  Only valid
            for ``qtype == DNS_TYPE_A``.
        qtype / qclass: Question type and class.
        rd / ra / aa / tc: Header flag bits.
    """
    if answers and qtype != DNS_TYPE_A:
        raise ValueError("answers are only supported for A records")
    flags = 0x8000  # QR
    if aa:
        flags |= 0x0400
    if tc:
        flags |= 0x0200
    if rd:
        flags |= 0x0100
    if ra:
        flags |= 0x0080
    flags |= rcode & 0x000F
    header = struct.pack(
        "!HHHHHH", txid & 0xFFFF, flags, 1, len(answers), 0, 0
    )
    question = dns_encode_name(qname) + struct.pack("!HH", qtype, qclass)
    answer_bytes = bytearray()
    for ip, ttl in answers:
        answer_bytes += b"\xc0\x0c"  # pointer to the question name at offset 12
        answer_bytes += struct.pack("!HHIH", DNS_TYPE_A, DNS_CLASS_IN, ttl & 0xFFFFFFFF, 4)
        answer_bytes += ip_bytes(ip)
    return header + question + bytes(answer_bytes)


# ---------------------------------------------------------------------------
# HTTP payload builders
# ---------------------------------------------------------------------------


def _header_items(
    headers: Mapping[str, object] | Iterable[tuple[str, object]] | None,
) -> list[tuple[str, object]]:
    if headers is None:
        return []
    if isinstance(headers, Mapping):
        return list(headers.items())
    return list(headers)


def http_request(
    method: str,
    path: str,
    host: str,
    *,
    headers: Mapping[str, object] | Iterable[tuple[str, object]] | None = None,
    body: bytes = b"",
    version: str = "HTTP/1.1",
) -> bytes:
    """Build an HTTP/1.x request payload (``Host`` first, CRLF line endings).

    ``Content-Length`` is appended automatically when ``body`` is non-empty
    and no ``Content-Length`` header was supplied.
    """
    items = _header_items(headers)
    has_length = any(str(k).lower() == "content-length" for k, _ in items)
    lines = [f"{method} {path} {version}", f"Host: {host}"]
    lines += [f"{name}: {value}" for name, value in items]
    if body and not has_length:
        lines.append(f"Content-Length: {len(body)}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    return head + body


def http_response(
    status: int,
    reason: str,
    *,
    headers: Mapping[str, object] | Iterable[tuple[str, object]] | None = None,
    body: bytes = b"",
    version: str = "HTTP/1.1",
) -> bytes:
    """Build an HTTP/1.x response payload (CRLF line endings).

    ``Content-Length`` is appended automatically when ``body`` is non-empty
    and no ``Content-Length`` header was supplied.
    """
    items = _header_items(headers)
    has_length = any(str(k).lower() == "content-length" for k, _ in items)
    lines = [f"{version} {status} {reason}"]
    lines += [f"{name}: {value}" for name, value in items]
    if body and not has_length:
        lines.append(f"Content-Length: {len(body)}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    return head + body


# ---------------------------------------------------------------------------
# DHCP builders
# ---------------------------------------------------------------------------


def dhcp_option(code: int, data: bytes) -> bytes:
    """Encode a single DHCP option TLV (``code``, ``len``, ``data``)."""
    if not 1 <= len(data) <= 255:
        raise ValueError("DHCP option data must be 1..255 bytes")
    return struct.pack("!BB", code & 0xFF, len(data)) + data


def dhcp_option_u8(code: int, value: int) -> bytes:
    """Encode a one-byte DHCP option."""
    return dhcp_option(code, struct.pack("!B", value & 0xFF))


def dhcp_option_u32(code: int, value: int) -> bytes:
    """Encode a four-byte big-endian DHCP option (lease time, etc.)."""
    return dhcp_option(code, struct.pack("!I", value & 0xFFFFFFFF))


def dhcp_option_ip(code: int, ip: str) -> bytes:
    """Encode a four-byte IPv4 DHCP option."""
    return dhcp_option(code, ip_bytes(ip))


def dhcp_option_str(code: int, text: str) -> bytes:
    """Encode a DHCP option carrying an ASCII string (hostname, message)."""
    return dhcp_option(code, text.encode("ascii"))


def build_dhcp_packet(
    op: int,
    xid: int,
    chaddr: str,
    *,
    message_type: int,
    yiaddr: str = UNSPECIFIED_IP,
    ciaddr: str = UNSPECIFIED_IP,
    siaddr: str = GATEWAY_IP,
    giaddr: str = UNSPECIFIED_IP,
    flags: int = 0x8000,
    secs: int = 0,
    options: Sequence[bytes] = (),
) -> bytes:
    """Build a BOOTP/DHCP message payload for UDP ports 67/68.

    Args:
        op: 1 = BOOTREQUEST (client), 2 = BOOTREPLY (server).
        xid: 32-bit transaction ID.
        chaddr: Client hardware address (6-byte Ethernet MAC).
        message_type: DHCP message type placed in option 53 (1 Discover,
            2 Offer, 3 Request, 5 ACK, 6 NAK, ...).
        yiaddr: "Your" (offered/assigned) client IP address.
        ciaddr / siaddr / giaddr: Standard BOOTP address fields.
        flags: BOOTP flags (0x8000 = broadcast).
        secs: Seconds since client began acquisition.
        options: Additional encoded options (use ``dhcp_option*`` helpers);
            option 53 and the end option (255) are added automatically.
    """
    if len(chaddr.split(":")) != 6:
        raise ValueError("chaddr must be an Ethernet MAC address")
    header = struct.pack(
        "!BBBBIHH",
        op & 0xFF,
        1,  # htype: Ethernet
        6,  # hlen
        0,  # hops
        xid & 0xFFFFFFFF,
        secs & 0xFFFF,
        flags & 0xFFFF,
    )
    header += ip_bytes(ciaddr) + ip_bytes(yiaddr) + ip_bytes(siaddr) + ip_bytes(giaddr)
    header += mac_bytes(chaddr) + b"\x00" * 10  # chaddr (16 bytes)
    header += b"\x00" * 64  # sname
    header += b"\x00" * 128  # file
    magic = b"\x63\x82\x53\x63"
    body = dhcp_option_u8(DHCP_OPT_MESSAGE_TYPE, message_type)
    for option in options:
        body += option
    body += bytes([DHCP_OPT_END])
    return header + magic + body


# ---------------------------------------------------------------------------
# TLS builders
# ---------------------------------------------------------------------------


def tls_record(
    content_type: int, payload: bytes, version: int = TLS_VERSION_1_2
) -> bytes:
    """Wrap ``payload`` in a TLS record (type, version, 16-bit length)."""
    if len(payload) > 0xFFFF:
        raise ValueError("TLS record payload too large")
    return struct.pack("!BHH", content_type & 0xFF, version & 0xFFFF, len(payload)) + payload


def _tls_handshake(hs_type: int, body: bytes) -> bytes:
    """Wrap a handshake body in a 4-byte TLS Handshake header."""
    if len(body) > 0xFFFFFF:
        raise ValueError("TLS handshake message too large")
    return struct.pack("!B", hs_type & 0xFF) + len(body).to_bytes(3, "big") + body


def _tls_extension(ext_type: int, data: bytes) -> bytes:
    """Encode a TLS extension (type, length, data)."""
    return struct.pack("!HH", ext_type & 0xFFFF, len(data)) + data


def _tls_session_id(sni: str) -> bytes:
    """Deterministic 32-byte legacy session ID shared by Client/ServerHello."""
    return hashlib.sha256(b"sharksleuth-session:" + sni.encode("ascii")).digest()


def build_client_hello(
    sni: str,
    *,
    alpn: Sequence[str] = ("http/1.1",),
    tls13: bool = True,
) -> bytes:
    """Build a TLS ClientHello record advertising ``sni`` (SNI extension 0).

    The message includes deterministic random/session-ID/key-share bytes,
    TLS 1.3 + 1.2 cipher suites, SNI, supported groups, EC point formats,
    signature algorithms, ALPN and (when ``tls13`` is true) supported
    versions, PSK key exchange modes and an x25519 key share.  The record
    layer version is 0x0301 as commonly sent for ClientHello.
    """
    host = sni.encode("ascii")
    if not 1 <= len(host) <= 255:
        raise ValueError("SNI must be 1..255 ASCII bytes")
    random_bytes = hashlib.sha256(b"sharksleuth-client-random:" + host).digest()
    session_id = _tls_session_id(sni)
    cipher_suites = (
        0x1301,
        0x1302,
        0x1303,
        0xC02B,
        0xC02F,
        0xC030,
        0xCCA8,
        0xCCA9,
        0xC013,
        0xC014,
        0x009C,
        0x009D,
        0x002F,
        0x0035,
    )

    body = bytearray()
    body += struct.pack("!H", TLS_VERSION_1_2)
    body += random_bytes
    body += struct.pack("!B", len(session_id)) + session_id
    body += struct.pack("!H", len(cipher_suites) * 2)
    body += b"".join(struct.pack("!H", cs) for cs in cipher_suites)
    body += b"\x01\x00"  # compression methods: null only

    extensions = bytearray()
    # server_name (SNI): ServerNameList -> NameType(0) + HostName
    sni_entry = struct.pack("!BH", 0, len(host)) + host
    extensions += _tls_extension(0x0000, struct.pack("!H", len(sni_entry)) + sni_entry)
    # supported_groups: x25519, secp256r1, secp384r1
    groups = (0x001D, 0x0017, 0x0018)
    extensions += _tls_extension(
        0x000A,
        struct.pack("!H", len(groups) * 2)
        + b"".join(struct.pack("!H", g) for g in groups),
    )
    # ec_point_formats: uncompressed
    extensions += _tls_extension(0x000B, b"\x01\x00")
    # signature_algorithms
    sig_algs = (0x0403, 0x0804, 0x0401, 0x0805, 0x0503)
    extensions += _tls_extension(
        0x000D,
        struct.pack("!H", len(sig_algs) * 2)
        + b"".join(struct.pack("!H", s) for s in sig_algs),
    )
    if alpn:
        proto_list = b"".join(
            struct.pack("!B", len(p.encode("ascii"))) + p.encode("ascii") for p in alpn
        )
        extensions += _tls_extension(0x0010, struct.pack("!H", len(proto_list)) + proto_list)
    if tls13:
        # supported_versions: TLS 1.3, TLS 1.2
        extensions += _tls_extension(
            0x002B, b"\x04" + struct.pack("!HH", TLS_VERSION_1_3, TLS_VERSION_1_2)
        )
        # psk_key_exchange_modes: psk_dhe_ke
        extensions += _tls_extension(0x002D, b"\x01\x01")
        # key_share: x25519
        key = hashlib.sha256(b"sharksleuth-client-keyshare:" + host).digest()
        share_entry = struct.pack("!HH", 0x001D, len(key)) + key
        extensions += _tls_extension(0x0033, struct.pack("!H", len(share_entry)) + share_entry)

    body += struct.pack("!H", len(extensions)) + extensions
    return tls_record(
        TLS_CONTENT_HANDSHAKE,
        _tls_handshake(TLS_HS_CLIENT_HELLO, bytes(body)),
        version=TLS_VERSION_1_0,
    )


def build_server_hello(
    sni: str, *, cipher_suite: int = 0x1301, tls13: bool = True
) -> bytes:
    """Build a minimal TLS ServerHello record for ``sni``.

    With ``tls13=True`` (default) the ServerHello selects TLS 1.3 via the
    ``supported_versions`` extension and echoes the ClientHello legacy
    session ID and an x25519 ``key_share``.  With ``tls13=False`` the
    ServerHello selects ``cipher_suite`` at TLS 1.2 with no extensions.
    """
    host = sni.encode("ascii")
    random_bytes = hashlib.sha256(b"sharksleuth-server-random:" + host).digest()
    session_id = _tls_session_id(sni)

    body = bytearray()
    body += struct.pack("!H", TLS_VERSION_1_2)
    body += random_bytes
    body += struct.pack("!B", len(session_id)) + session_id
    body += struct.pack("!HB", cipher_suite & 0xFFFF, 0)  # cipher suite + null compression
    if tls13:
        extensions = bytearray()
        extensions += _tls_extension(0x002B, struct.pack("!H", TLS_VERSION_1_3))
        key = hashlib.sha256(b"sharksleuth-server-keyshare:" + host).digest()
        extensions += _tls_extension(
            0x0033, struct.pack("!HH", 0x001D, len(key)) + key
        )
        body += struct.pack("!H", len(extensions)) + extensions
    return tls_record(
        TLS_CONTENT_HANDSHAKE,
        _tls_handshake(TLS_HS_SERVER_HELLO, bytes(body)),
        version=TLS_VERSION_1_2,
    )


def build_tls_alert(
    level: int, description: int, *, version: int = TLS_VERSION_1_2
) -> bytes:
    """Build a TLS Alert record (2-byte payload: level, description)."""
    return tls_record(
        TLS_CONTENT_ALERT, struct.pack("!BB", level & 0xFF, description & 0xFF), version
    )


# ---------------------------------------------------------------------------
# Metadata helpers
# ---------------------------------------------------------------------------


def _build_meta(
    name: str, path: Path, packets: Sequence[Packet], expected: dict
) -> dict:
    """Assemble the metadata dict returned by every fixture builder."""
    timestamps = [p.timestamp for p in packets]
    start = min(timestamps)
    end = max(timestamps)
    return {
        "name": name,
        "path": str(path.resolve()),
        "frames": len(packets),
        "start_time": start,
        "end_time": end,
        "duration_s": round(end - start, 6),
        "expected": expected,
    }


# ---------------------------------------------------------------------------
# Fixture 1: slow HTTP / impaired TCP flow + healthy comparison flow
# ---------------------------------------------------------------------------


def _slow_http_body(total_len: int) -> bytes:
    """Deterministic JSON report body padded with trailing spaces to ``total_len``."""
    rows = [
        '{"id":%d,"metric":"latency_ms","value":%d}' % (i, (i * 37) % 997)
        for i in range(1, 41)
    ]
    core = (
        '{"report":"monthly","rows":[' + ",".join(rows) + '],"status":"complete"}'
    ).encode("ascii")
    if len(core) > total_len:
        raise ValueError("total_len is too small for the report body")
    return core + b" " * (total_len - len(core))


def make_slow_http_capture(path: str | Path) -> dict:
    """Build a capture contrasting a stalled TCP download with a healthy one.

    Impaired flow (``tcp.stream == 0``): 10.0.0.10:50000 -> 10.0.0.20:80
      * 3-way handshake, HTTP GET ``/api/v1/report``, server ACK.
      * Server sends a 200 OK JSON response (18,020-byte body, 13 segments of
        1460 bytes except the last).  Segment 2 is withheld; segments 3-6
        arrive out of order and provoke four duplicate ACKs, then segment 2 is
        fast-retransmitted.
      * The client shrinks its receive window to 2000 and then to 0; the
        server sends two 1-byte zero-window probes (each answered with a
        zero-window ACK); the client then re-opens the window with a window
        update and the remaining segments complete the response.
      * Server FIN, client FIN/ACK close the connection.

    Healthy flow (``tcp.stream == 1``): 10.0.0.10:50001 -> 10.0.0.20:80
      * Handshake, HTTP GET ``/health``, single-segment 200 OK JSON response,
        clean FIN exchange.  It runs during the impaired flow's zero-window
        wait and produces no TCP expert warnings.

    Args:
        path: Destination ``.pcap`` path.

    Returns:
        Metadata dict (see module docstring).
    """
    path = Path(path)
    pkts: list[Packet] = []

    def add(offset: float, frame: bytes, note: str) -> None:
        pkts.append(Packet(_ts(offset), frame, note))

    # MSS + NOP,NOP + SACK-Permitted (8 bytes), as sent by modern stacks.
    syn_options = _syn_options()

    # ------------------------------------------------------------------
    # Flow A: impaired download, client 10.0.0.10:50000 -> server :80
    # ------------------------------------------------------------------
    a_sport = 50000
    a_c_isn = 1000
    a_s_isn = 5000
    c_next = a_c_isn + 1  # 1001
    s_next = a_s_isn + 1  # 5001

    def a_c2s(offset: float, seq: int, ack: int, flags: int, window: int,
              payload: bytes = b"", note: str = "", options: bytes = b"") -> None:
        add(
            offset,
            eth_ipv4_tcp(
                src_mac=CLIENT_MAC, dst_mac=WEB_SERVER_MAC,
                src_ip=CLIENT_IP, dst_ip=WEB_SERVER_IP,
                sport=a_sport, dport=80, seq=seq, ack=ack, flags=flags,
                window=window, payload=payload, options=options,
            ),
            f"flow A: {note}",
        )

    def a_s2c(offset: float, seq: int, ack: int, flags: int, window: int,
              payload: bytes = b"", note: str = "", options: bytes = b"") -> None:
        add(
            offset,
            eth_ipv4_tcp(
                src_mac=WEB_SERVER_MAC, dst_mac=CLIENT_MAC,
                src_ip=WEB_SERVER_IP, dst_ip=CLIENT_IP,
                sport=80, dport=a_sport, seq=seq, ack=ack, flags=flags,
                window=window, payload=payload, options=options,
            ),
            f"flow A: {note}",
        )

    def a_client_ack(offset: float, ack: int, window: int, note: str,
                     options: bytes = b"") -> None:
        a_c2s(offset, c_next, ack, TCP_ACK, window, note=note, options=options)

    # Handshake
    a_c2s(0.000, a_c_isn, 0, TCP_SYN, 64240, note="SYN", options=syn_options)
    a_s2c(0.020, a_s_isn, c_next, TCP_SYN | TCP_ACK, 65535, note="SYN-ACK",
          options=syn_options)
    a_c2s(0.021, c_next, s_next, TCP_ACK, 64240, note="ACK completing handshake")

    # HTTP request
    get_req = http_request(
        "GET",
        "/api/v1/report",
        "app.example.test",
        headers=[
            ("User-Agent", "SharkProbe/1.0"),
            ("Accept", "application/json"),
            ("Connection", "close"),
        ],
    )
    a_c2s(0.022, c_next, s_next, TCP_PSH | TCP_ACK, 64240, payload=get_req,
          note="HTTP GET /api/v1/report")
    c_next += len(get_req)
    a_s2c(0.042, s_next, c_next, TCP_ACK, 65535, note="ACK of HTTP GET")

    # HTTP response split into 1460-byte segments
    body = _slow_http_body(18_020)
    resp_head = http_response(
        200,
        "OK",
        headers=[
            ("Server", "nginx/1.24.0"),
            ("Date", "Tue, 14 Nov 2023 22:13:20 GMT"),
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
            ("Connection", "close"),
        ],
        body=b"",
    )
    stream = resp_head + body
    seg_size = 1460
    segments = [stream[i:i + seg_size] for i in range(0, len(stream), seg_size)]
    if len(segments) != 13:  # pragma: no cover - guards the scenario layout
        raise AssertionError(f"expected 13 response segments, got {len(segments)}")

    def seg_seq(index0: int) -> int:
        return s_next + index0 * seg_size

    def a_segment(offset: float, index0: int, flags: int, note: str) -> None:
        a_s2c(offset, seg_seq(index0), c_next, flags, 65535,
              payload=segments[index0], note=note)

    # Segment 1 arrives; segment 2 is "lost"; segments 3-6 create dup ACKs.
    a_segment(0.043, 0, TCP_PSH | TCP_ACK, "data seg 1 (seq 5001, 1460 B)")
    ack_after_seg1 = seg_seq(1)
    a_client_ack(0.063, ack_after_seg1, 64240, "ACK seg 1")
    a_segment(0.064, 2, TCP_ACK, "data seg 3 (out of order, seq 7921)")
    a_client_ack(0.065, ack_after_seg1, 64240, "duplicate ACK 1",
                 options=tcp_option_sack(seg_seq(2), seg_seq(3)))
    a_segment(0.066, 3, TCP_ACK, "data seg 4 (out of order, seq 9381)")
    a_client_ack(0.067, ack_after_seg1, 64240, "duplicate ACK 2",
                 options=tcp_option_sack(seg_seq(2), seg_seq(4)))
    a_segment(0.068, 4, TCP_ACK, "data seg 5 (out of order, seq 10841)")
    a_client_ack(0.069, ack_after_seg1, 64240, "duplicate ACK 3",
                 options=tcp_option_sack(seg_seq(2), seg_seq(5)))
    a_segment(0.070, 5, TCP_ACK, "data seg 6 (out of order, seq 12301)")
    a_client_ack(0.071, ack_after_seg1, 64240, "duplicate ACK 4",
                 options=tcp_option_sack(seg_seq(2), seg_seq(6)))
    # Fast retransmission of the withheld segment 2.
    a_segment(0.0725, 1, TCP_ACK, "fast retransmission of data seg 2 (seq 6461)")

    ack_after_seg6 = seg_seq(6)
    a_client_ack(0.092, ack_after_seg6, 64240, "cumulative ACK after recovery")
    a_segment(0.093, 6, TCP_ACK, "data seg 7 (seq 13761)")
    a_segment(0.094, 7, TCP_ACK, "data seg 8 (seq 15221)")
    ack_after_seg7 = seg_seq(7)
    ack_after_seg8 = seg_seq(8)
    a_client_ack(0.113, ack_after_seg7, 2000, "ACK seg 7, receive window shrinks to 2000")
    a_client_ack(0.114, ack_after_seg8, 0, "ACK seg 8, zero window advertised")

    # Zero-window probes (1 byte at the left edge) and zero-window ACKs.
    probe_byte = segments[8][:1]
    a_s2c(0.300, ack_after_seg8, c_next, TCP_ACK, 65535, payload=probe_byte,
          note="zero-window probe 1 (1 B)")
    a_client_ack(0.320, ack_after_seg8, 0, "zero-window probe ACK 1")
    a_s2c(0.800, ack_after_seg8, c_next, TCP_ACK, 65535, payload=probe_byte,
          note="zero-window probe 2 (1 B)")
    a_client_ack(0.820, ack_after_seg8, 0, "zero-window probe ACK 2")

    # Window update re-opens the receive window; the rest of the body flows.
    a_client_ack(1.050, ack_after_seg8, 64240, "window update (window reopened to 64240)")
    s_end = s_next + len(stream)  # first byte after the complete response stream
    remaining_offsets = [1.051, 1.072, 1.093, 1.114, 1.135]
    for n, index0 in enumerate(range(8, 13)):
        flags = TCP_PSH | TCP_ACK if index0 == 12 else TCP_ACK
        label = f"data seg {index0 + 1}" + (" (final, PSH)" if index0 == 12 else "")
        a_segment(remaining_offsets[n], index0, flags, label)
        ack_offset = round(remaining_offsets[n] + 0.020, 4)
        # Segments 9-12 are 1460 bytes; the final segment is shorter.
        ack_value = s_end if index0 == len(segments) - 1 else seg_seq(index0 + 1)
        a_client_ack(ack_offset, ack_value, 64240, f"ACK seg {index0 + 1}")

    fin_offset = round(remaining_offsets[-1] + 0.021, 4)  # 1.156
    a_s2c(fin_offset, s_end, c_next, TCP_FIN | TCP_ACK, 65535, note="FIN,ACK (server close)")
    a_client_ack(round(fin_offset + 0.020, 4), s_end + 1, 64240, "ACK of server FIN")
    a_c2s(round(fin_offset + 0.021, 4), c_next, s_end + 1, TCP_FIN | TCP_ACK, 64240,
          note="FIN,ACK (client close)")
    a_s2c(round(fin_offset + 0.041, 4), s_end + 1, c_next + 1, TCP_ACK, 65535,
          note="ACK of client FIN")

    # ------------------------------------------------------------------
    # Flow B: healthy download, client 10.0.0.10:50001 -> server :80
    # ------------------------------------------------------------------
    b_sport = 50001
    b_c_isn = 2000
    b_s_isn = 8000
    b_c_next = b_c_isn + 1  # 2001
    b_s_next = b_s_isn + 1  # 8001

    def b_c2s(offset: float, seq: int, ack: int, flags: int, window: int,
              payload: bytes = b"", note: str = "", options: bytes = b"") -> None:
        add(
            offset,
            eth_ipv4_tcp(
                src_mac=CLIENT_MAC, dst_mac=WEB_SERVER_MAC,
                src_ip=CLIENT_IP, dst_ip=WEB_SERVER_IP,
                sport=b_sport, dport=80, seq=seq, ack=ack, flags=flags,
                window=window, payload=payload, options=options,
            ),
            f"flow B: {note}",
        )

    def b_s2c(offset: float, seq: int, ack: int, flags: int, window: int,
              payload: bytes = b"", note: str = "", options: bytes = b"") -> None:
        add(
            offset,
            eth_ipv4_tcp(
                src_mac=WEB_SERVER_MAC, dst_mac=CLIENT_MAC,
                src_ip=WEB_SERVER_IP, dst_ip=CLIENT_IP,
                sport=80, dport=b_sport, seq=seq, ack=ack, flags=flags,
                window=window, payload=payload, options=options,
            ),
            f"flow B: {note}",
        )

    b_c2s(0.150, b_c_isn, 0, TCP_SYN, 64240, note="SYN", options=syn_options)
    b_s2c(0.170, b_s_isn, b_c_next, TCP_SYN | TCP_ACK, 65535, note="SYN-ACK",
          options=syn_options)
    b_c2s(0.171, b_c_next, b_s_next, TCP_ACK, 64240, note="ACK completing handshake")
    b_get = http_request(
        "GET",
        "/health",
        "app.example.test",
        headers=[
            ("User-Agent", "SharkProbe/1.0"),
            ("Accept", "*/*"),
            ("Connection", "close"),
        ],
    )
    b_c2s(0.172, b_c_next, b_s_next, TCP_PSH | TCP_ACK, 64240, payload=b_get,
          note="HTTP GET /health")
    b_c_next += len(b_get)
    b_s2c(0.192, b_s_next, b_c_next, TCP_ACK, 65535, note="ACK of HTTP GET")
    b_resp = http_response(
        200,
        "OK",
        headers=[
            ("Server", "nginx/1.24.0"),
            ("Content-Type", "application/json"),
            ("Connection", "close"),
        ],
        body=b'{"status":"ok","uptime":1}',
    )
    b_s2c(0.193, b_s_next, b_c_next, TCP_PSH | TCP_ACK, 65535, payload=b_resp,
          note="HTTP 200 OK /health (single segment)")
    b_s_end = b_s_next + len(b_resp)
    b_c2s(0.213, b_c_next, b_s_end, TCP_ACK, 64240, note="ACK of HTTP response")
    b_s2c(0.214, b_s_end, b_c_next, TCP_FIN | TCP_ACK, 65535, note="FIN,ACK (server close)")
    b_c2s(0.234, b_c_next, b_s_end + 1, TCP_ACK, 64240, note="ACK of server FIN")
    b_c2s(0.235, b_c_next, b_s_end + 1, TCP_FIN | TCP_ACK, 64240, note="FIN,ACK (client close)")
    b_s2c(0.255, b_s_end + 1, b_c_next + 1, TCP_ACK, 65535, note="ACK of client FIN")

    write_pcap(path, pkts, sort=True)

    expected = {
        "tcp_streams": 2,
        "http_requests": 2,
        "http_responses": 2,
        "impaired_stream": 0,
        "healthy_stream": 1,
        "response_body_bytes": len(body),
        "response_segments": len(segments),
        "duplicate_acks": 4,
        "zero_window_probes": 2,
        "expert_frames": {
            "tcp.analysis.zero_window": [21, 34, 36],
            "tcp.analysis.duplicate_ack": [9, 11, 13, 15],
            "tcp.analysis.fast_retransmission": [16],
            "tcp.analysis.retransmission": [16],
            "tcp.analysis.zero_window_probe": [33, 35],
            "tcp.analysis.zero_window_probe_ack": [34, 36],
            "tcp.analysis.window_update": [37],
            "tcp.analysis.lost_segment": [8],
        },
        # Display filter -> matching frame count (verified with TShark 5.0.1).
        "checks": {
            "tcp.stream == 0 && tcp.analysis.zero_window": 3,
            "tcp.stream == 0 && tcp.analysis.duplicate_ack": 4,
            "tcp.stream == 0 && tcp.analysis.fast_retransmission": 1,
            "tcp.stream == 0 && tcp.analysis.retransmission": 1,
            "tcp.stream == 0 && tcp.analysis.zero_window_probe": 2,
            "tcp.stream == 0 && tcp.analysis.zero_window_probe_ack": 2,
            "tcp.stream == 0 && tcp.analysis.window_update": 1,
            "tcp.stream == 0 && tcp.analysis.lost_segment": 1,
            "tcp.stream == 1 && tcp.analysis.flags": 0,
            'http.request.method == "GET"': 2,
            "http.response.code == 200": 2,
            "tcp.stream == 0 && tcp.len > 1 && ip.src == 10.0.0.20": 13,
            "tcp.stream == 1 && ip.src == 10.0.0.20 && tcp.len > 1": 1,
        },
    }
    return _build_meta("slow_http", path, pkts, expected)


# ---------------------------------------------------------------------------
# Fixture 2: DHCP DORA + DHCP NAK
# ---------------------------------------------------------------------------


def make_dhcp_capture(path: str | Path) -> dict:
    """Build a capture with a full DHCP DORA and a second transaction ending in NAK.

    Transaction 1 (xid 0x5A1B2C3D, client ``aa:bb:cc:dd:ee:ff`` / hostname
    ``shark-laptop``): Discover -> Offer (10.0.0.50) -> Request -> ACK
    (lease 3600 s, server 10.0.0.1, mask 255.255.255.0, router 10.0.0.1,
    DNS 10.0.0.53).  All four messages use UDP 68 -> 67 / 67 -> 68 over
    Ethernet broadcast with the 0x8000 broadcast flag.

    Transaction 2 (xid 0x6B2C3D4E, client ``b8:27:eb:11:22:33`` / hostname
    ``meeting-room-tv``): Discover -> Offer (10.0.0.60) -> Request asking for
    a stale address 10.0.0.77 -> NAK (option 53 = 6, server ID 10.0.0.1,
    message "requested address not available").

    Args:
        path: Destination ``.pcap`` path.

    Returns:
        Metadata dict (see module docstring).
    """
    path = Path(path)
    pkts: list[Packet] = []
    ip_ids = itertools.count(0x1000)

    def add(offset: float, frame: bytes, note: str) -> None:
        pkts.append(Packet(_ts(offset), frame, note))

    def client_frame(client_mac: str, payload: bytes) -> bytes:
        return eth_ipv4_udp(
            src_mac=client_mac, dst_mac=BROADCAST_MAC,
            src_ip=UNSPECIFIED_IP, dst_ip=BROADCAST_IP,
            sport=DHCP_CLIENT_PORT, dport=DHCP_SERVER_PORT,
            payload=payload, identification=next(ip_ids),
        )

    def server_frame(client_mac: str, payload: bytes) -> bytes:
        return eth_ipv4_udp(
            src_mac=GATEWAY_MAC, dst_mac=BROADCAST_MAC,
            src_ip=GATEWAY_IP, dst_ip=BROADCAST_IP,
            sport=DHCP_SERVER_PORT, dport=DHCP_CLIENT_PORT,
            payload=payload, identification=next(ip_ids),
        )

    param_list = bytes([1, 3, 6, 15, 28, 51])
    lease_seconds = 3600

    def server_options() -> list[bytes]:
        return [
            dhcp_option_ip(DHCP_OPT_SERVER_ID, GATEWAY_IP),
            dhcp_option_u32(DHCP_OPT_LEASE_TIME, lease_seconds),
            dhcp_option_ip(DHCP_OPT_SUBNET_MASK, "255.255.255.0"),
            dhcp_option_ip(DHCP_OPT_ROUTER, GATEWAY_IP),
            dhcp_option_ip(DHCP_OPT_DNS, DNS_SERVER_IP),
        ]

    # ---- Transaction 1: DORA for aa:bb:cc:dd:ee:ff -> 10.0.0.50 ----------
    xid1 = 0x5A1B2C3D
    mac1 = DHCP_CLIENT1_MAC
    host1 = "shark-laptop"
    client_id1 = dhcp_option(DHCP_OPT_CLIENT_ID, b"\x01" + mac_bytes(mac1))

    discover1 = build_dhcp_packet(
        1, xid1, mac1, message_type=DHCP_MSG_DISCOVER,
        options=[
            dhcp_option_str(DHCP_OPT_HOSTNAME, host1),
            dhcp_option(DHCP_OPT_PARAM_LIST, param_list),
            client_id1,
        ],
    )
    offer1 = build_dhcp_packet(
        2, xid1, mac1, message_type=DHCP_MSG_OFFER, yiaddr=DHCP_CLIENT1_IP,
        options=server_options(),
    )
    request1 = build_dhcp_packet(
        1, xid1, mac1, message_type=DHCP_MSG_REQUEST,
        options=[
            dhcp_option_ip(DHCP_OPT_REQUESTED_IP, DHCP_CLIENT1_IP),
            dhcp_option_ip(DHCP_OPT_SERVER_ID, GATEWAY_IP),
            dhcp_option_str(DHCP_OPT_HOSTNAME, host1),
            dhcp_option(DHCP_OPT_PARAM_LIST, param_list),
            client_id1,
        ],
    )
    ack1 = build_dhcp_packet(
        2, xid1, mac1, message_type=DHCP_MSG_ACK, yiaddr=DHCP_CLIENT1_IP,
        options=server_options(),
    )

    add(0.000, client_frame(mac1, discover1), "DHCP Discover (xid 5a1b2c3d, aa:bb:cc:dd:ee:ff)")
    add(0.012, server_frame(mac1, offer1), "DHCP Offer 10.0.0.50 (xid 5a1b2c3d)")
    add(0.015, client_frame(mac1, request1), "DHCP Request 10.0.0.50 (xid 5a1b2c3d)")
    add(0.027, server_frame(mac1, ack1), "DHCP ACK 10.0.0.50 (xid 5a1b2c3d)")

    # ---- Transaction 2: Discover/Offer/Request/NAK -------------------------
    xid2 = 0x6B2C3D4E
    mac2 = DHCP_CLIENT2_MAC
    host2 = "meeting-room-tv"
    client_id2 = dhcp_option(DHCP_OPT_CLIENT_ID, b"\x01" + mac_bytes(mac2))
    stale_requested_ip = "10.0.0.77"

    discover2 = build_dhcp_packet(
        1, xid2, mac2, message_type=DHCP_MSG_DISCOVER,
        options=[
            dhcp_option_str(DHCP_OPT_HOSTNAME, host2),
            dhcp_option(DHCP_OPT_PARAM_LIST, param_list),
            client_id2,
        ],
    )
    offer2 = build_dhcp_packet(
        2, xid2, mac2, message_type=DHCP_MSG_OFFER, yiaddr=DHCP_CLIENT2_IP,
        options=server_options(),
    )
    request2 = build_dhcp_packet(
        1, xid2, mac2, message_type=DHCP_MSG_REQUEST,
        options=[
            dhcp_option_ip(DHCP_OPT_REQUESTED_IP, stale_requested_ip),
            dhcp_option_ip(DHCP_OPT_SERVER_ID, GATEWAY_IP),
            dhcp_option_str(DHCP_OPT_HOSTNAME, host2),
            dhcp_option(DHCP_OPT_PARAM_LIST, param_list),
            client_id2,
        ],
    )
    nak2 = build_dhcp_packet(
        2, xid2, mac2, message_type=DHCP_MSG_NAK, yiaddr=UNSPECIFIED_IP,
        options=[
            dhcp_option_ip(DHCP_OPT_SERVER_ID, GATEWAY_IP),
            dhcp_option_str(DHCP_OPT_MESSAGE, "requested address not available"),
        ],
    )

    add(0.500, client_frame(mac2, discover2), "DHCP Discover (xid 6b2c3d4e, b8:27:eb:11:22:33)")
    add(0.512, server_frame(mac2, offer2), "DHCP Offer 10.0.0.60 (xid 6b2c3d4e)")
    add(0.515, client_frame(mac2, request2), "DHCP Request 10.0.0.77 (stale address, xid 6b2c3d4e)")
    add(0.527, server_frame(mac2, nak2), "DHCP NAK (xid 6b2c3d4e)")

    write_pcap(path, pkts, sort=True)

    expected = {
        "dhcp_messages": {
            "discover": 2, "offer": 2, "request": 2, "ack": 1, "nak": 1,
        },
        "transactions": [
            {
                "xid": xid1, "client_mac": mac1, "hostname": host1,
                "offered_ip": DHCP_CLIENT1_IP, "assigned_ip": DHCP_CLIENT1_IP,
                "result": "ACK", "lease_seconds": lease_seconds,
            },
            {
                "xid": xid2, "client_mac": mac2, "hostname": host2,
                "offered_ip": DHCP_CLIENT2_IP, "requested_ip": stale_requested_ip,
                "result": "NAK",
            },
        ],
        "options_verified": [53, 54, 50, 51, 12],
        # Display filter -> matching frame count (verified with TShark 5.0.1).
        "checks": {
            "dhcp.option.dhcp == 1": 2,
            "dhcp.option.dhcp == 2": 2,
            "dhcp.option.dhcp == 3": 2,
            "dhcp.option.dhcp == 5": 1,
            "dhcp.option.dhcp == 6": 1,
            "dhcp.id == 0x5a1b2c3d": 4,
            "dhcp.id == 0x6b2c3d4e": 4,
            "dhcp.option.dhcp_server_id == 10.0.0.1": 6,
            "dhcp.option.requested_ip_address": 2,
            "dhcp.option.ip_address_lease_time == 3600": 3,
            'dhcp.option.hostname == "shark-laptop"': 2,
            'dhcp.option.hostname == "meeting-room-tv"': 2,
            'dhcp.option.message == "requested address not available"': 1,
        },
    }
    return _build_meta("dhcp", path, pkts, expected)


# ---------------------------------------------------------------------------
# Fixture 3: DNS behaviours
# ---------------------------------------------------------------------------


def make_dns_capture(path: str | Path) -> dict:
    """Build a DNS capture covering success, failures, latency and retransmission.

    Client 10.0.0.10 -> server 10.0.0.53:53 (UDP), five transactions:

    ======  ======  =====  ===========================  ===========================
    #       txid    port   qname                        outcome / timing
    ======  ======  =====  ===========================  ===========================
    1       0x1001  53001  www.example.test             NOERROR A 93.184.216.34 (12 ms)
    2       0x1002  53002  missing.example.test         NXDOMAIN rcode 3 (14 ms)
    3       0x1003  53003  broken.example.test          SERVFAIL rcode 2 (12 ms)
    4       0x1004  53004  slow.example.test            NOERROR A 203.0.113.42 (~1.2 s)
    5       0x1005  53005  retry.example.test           query resent after 1.0 s,
                                                         response 12 ms after retry
    ======  ======  =====  ===========================  ===========================

    Args:
        path: Destination ``.pcap`` path.

    Returns:
        Metadata dict (see module docstring).
    """
    path = Path(path)
    pkts: list[Packet] = []
    ip_ids = itertools.count(0x2000)

    def add(offset: float, frame: bytes, note: str) -> None:
        pkts.append(Packet(_ts(offset), frame, note))

    def send_query(offset: float, txid: int, qname: str, sport: int, note: str) -> None:
        payload = build_dns_query(txid, qname)
        frame = eth_ipv4_udp(
            src_mac=CLIENT_MAC, dst_mac=DNS_SERVER_MAC,
            src_ip=CLIENT_IP, dst_ip=DNS_SERVER_IP,
            sport=sport, dport=53, payload=payload, identification=next(ip_ids),
        )
        add(offset, frame, note)

    def send_response(
        offset: float, txid: int, qname: str, sport: int, *,
        rcode: int = DNS_RCODE_NOERROR,
        answers: Sequence[tuple[str, int]] = (),
        note: str,
    ) -> None:
        payload = build_dns_response(txid, qname, rcode=rcode, answers=answers)
        frame = eth_ipv4_udp(
            src_mac=DNS_SERVER_MAC, dst_mac=CLIENT_MAC,
            src_ip=DNS_SERVER_IP, dst_ip=CLIENT_IP,
            sport=53, dport=sport, payload=payload, identification=next(ip_ids),
        )
        add(offset, frame, note)

    # 1. Normal query/response.
    send_query(0.000, 0x1001, "www.example.test", 53001,
               "DNS query www.example.test (txid 0x1001)")
    send_response(0.012, 0x1001, "www.example.test", 53001,
                  answers=[("93.184.216.34", 300)],
                  note="DNS response A 93.184.216.34 (txid 0x1001)")

    # 2. NXDOMAIN.
    send_query(0.200, 0x1002, "missing.example.test", 53002,
               "DNS query missing.example.test (txid 0x1002)")
    send_response(0.214, 0x1002, "missing.example.test", 53002,
                  rcode=DNS_RCODE_NXDOMAIN,
                  note="DNS NXDOMAIN rcode 3 (txid 0x1002)")

    # 3. SERVFAIL.
    send_query(0.400, 0x1003, "broken.example.test", 53003,
               "DNS query broken.example.test (txid 0x1003)")
    send_response(0.412, 0x1003, "broken.example.test", 53003,
                  rcode=DNS_RCODE_SERVFAIL,
                  note="DNS SERVFAIL rcode 2 (txid 0x1003)")

    # 4. Slow response (~1.2 s).
    send_query(0.600, 0x1004, "slow.example.test", 53004,
               "DNS query slow.example.test (txid 0x1004)")
    send_response(1.800, 0x1004, "slow.example.test", 53004,
                  answers=[("203.0.113.42", 60)],
                  note="DNS response A 203.0.113.42 after 1.2 s (txid 0x1004)")

    # 5. Retransmitted query (1.0 s timeout, same port and txid).
    send_query(2.000, 0x1005, "retry.example.test", 53005,
               "DNS query retry.example.test (txid 0x1005)")
    send_query(3.000, 0x1005, "retry.example.test", 53005,
               "DNS retransmitted query retry.example.test (txid 0x1005)")
    send_response(3.012, 0x1005, "retry.example.test", 53005,
                  answers=[("198.51.100.77", 120)],
                  note="DNS response A 198.51.100.77 (txid 0x1005)")

    write_pcap(path, pkts, sort=True)

    expected = {
        "queries": 6,
        "unique_queries": 5,
        "responses": 5,
        "rcodes": {"noerror": 3, "servfail": 1, "nxdomain": 1},
        "slow_response_s": 1.2,
        "retransmit_delay_s": 1.0,
        "transactions": [
            {"txid": 0x1001, "qname": "www.example.test", "rcode": 0, "rtt_s": 0.012},
            {"txid": 0x1002, "qname": "missing.example.test", "rcode": 3, "rtt_s": 0.014},
            {"txid": 0x1003, "qname": "broken.example.test", "rcode": 2, "rtt_s": 0.012},
            {"txid": 0x1004, "qname": "slow.example.test", "rcode": 0, "rtt_s": 1.2},
            {"txid": 0x1005, "qname": "retry.example.test", "rcode": 0, "rtt_s": 0.012,
             "retransmitted_after_s": 1.0},
        ],
        "retransmitted_query_frame": 10,
        "original_query_frame": 9,
        "slow_response_frame": 8,
        # Display filter -> matching frame count (verified with TShark 5.0.1).
        "checks": {
            "dns.flags.response == 0": 6,
            "dns.flags.response == 1": 5,
            "dns.flags.rcode == 3": 1,
            "dns.flags.rcode == 2": 1,
            "dns.flags.rcode == 0 && dns.flags.response == 1": 3,
            "dns.time >= 1.2": 1,
            "dns.retransmission": 1,
            "dns.retransmit_request_in == 9": 1,
            "dns.a == 93.184.216.34": 1,
            'dns.qry.name == "www.example.test"': 2,
        },
    }
    return _build_meta("dns", path, pkts, expected)


# ---------------------------------------------------------------------------
# Fixture 4: TLS ClientHello / ServerHello / fatal alerts
# ---------------------------------------------------------------------------


def _tls_flow(
    *,
    t0: float,
    c_ip: str,
    c_mac: str,
    c_port: int,
    c_isn: int,
    s_isn: int,
    sni: str,
    outcome: str,
) -> list[Packet]:
    """Build one 13-frame TLS-over-TCP flow starting at ``t0``.

    ``outcome`` is ``"normal"`` (ServerHello + 96 bytes of Application Data),
    ``"alert40"`` (ServerHello + fatal handshake_failure alert) or
    ``"alert48"`` (ServerHello + fatal unknown_ca alert).
    """
    packets: list[Packet] = []

    def add(offset: float, frame: bytes, note: str) -> None:
        packets.append(Packet(_ts(t0 + offset), frame, note))

    syn_options = _syn_options()
    c_next = c_isn + 1
    s_next = s_isn + 1

    def c2s(offset: float, seq: int, ack: int, flags: int, payload: bytes = b"",
            note: str = "", options: bytes = b"") -> None:
        add(
            offset,
            eth_ipv4_tcp(
                src_mac=c_mac, dst_mac=TLS_SERVER_MAC,
                src_ip=c_ip, dst_ip=TLS_SERVER_IP,
                sport=c_port, dport=443, seq=seq, ack=ack, flags=flags,
                window=64240, payload=payload, options=options,
            ),
            f"{sni}: {note}",
        )

    def s2c(offset: float, seq: int, ack: int, flags: int, payload: bytes = b"",
            note: str = "", options: bytes = b"") -> None:
        add(
            offset,
            eth_ipv4_tcp(
                src_mac=TLS_SERVER_MAC, dst_mac=c_mac,
                src_ip=TLS_SERVER_IP, dst_ip=c_ip,
                sport=443, dport=c_port, seq=seq, ack=ack, flags=flags,
                window=65535, payload=payload, options=options,
            ),
            f"{sni}: {note}",
        )

    # TCP handshake.
    c2s(0.000, c_isn, 0, TCP_SYN, note="SYN", options=syn_options)
    s2c(0.020, s_isn, c_next, TCP_SYN | TCP_ACK, note="SYN-ACK", options=syn_options)
    c2s(0.021, c_next, s_next, TCP_ACK, note="ACK completing handshake")

    # ClientHello.
    client_hello = build_client_hello(sni)
    c2s(0.022, c_next, s_next, TCP_PSH | TCP_ACK, payload=client_hello,
        note="TLS ClientHello")
    c_next += len(client_hello)
    s2c(0.042, s_next, c_next, TCP_ACK, note="ACK of ClientHello")

    # ServerHello.
    server_hello = build_server_hello(sni)
    s2c(0.043, s_next, c_next, TCP_PSH | TCP_ACK, payload=server_hello,
        note="TLS ServerHello (TLS 1.3, TLS_AES_128_GCM_SHA256)")
    s_next += len(server_hello)
    c2s(0.063, c_next, s_next, TCP_ACK, note="ACK of ServerHello")

    # Outcome-specific server flight.
    if outcome == "normal":
        app_data = tls_record(
            TLS_CONTENT_APPLICATION_DATA,
            hashlib.shake_256(b"sharksleuth-app-data:" + sni.encode("ascii")).digest(96),
        )
        s2c(0.064, s_next, c_next, TCP_PSH | TCP_ACK, payload=app_data,
            note="TLS Application Data (96 B, encrypted)")
        s_next += len(app_data)
        c2s(0.084, c_next, s_next, TCP_ACK, note="ACK of Application Data")
    elif outcome in ("alert40", "alert48"):
        description = (
            TLS_ALERT_HANDSHAKE_FAILURE if outcome == "alert40" else TLS_ALERT_UNKNOWN_CA
        )
        alert = build_tls_alert(TLS_ALERT_LEVEL_FATAL, description)
        s2c(0.064, s_next, c_next, TCP_PSH | TCP_ACK, payload=alert,
            note=f"TLS fatal alert level 2, description {description}")
        s_next += len(alert)
        c2s(0.084, c_next, s_next, TCP_ACK, note="ACK of fatal alert")
    else:
        raise ValueError(f"unknown TLS outcome: {outcome!r}")

    # TCP close: server FIN consumes one sequence number, then client FIN.
    s2c(0.085, s_next, c_next, TCP_FIN | TCP_ACK, note="FIN,ACK (server close)")
    s_next += 1
    c2s(0.105, c_next, s_next, TCP_ACK, note="ACK of server FIN")
    c2s(0.106, c_next, s_next, TCP_FIN | TCP_ACK, note="FIN,ACK (client close)")
    c_next += 1
    s2c(0.126, s_next, c_next, TCP_ACK, note="ACK of client FIN")
    return packets


def make_tls_capture(path: str | Path) -> dict:
    """Build a capture with three TLS flows: one healthy and two fatal alerts.

    ``tcp.stream == 0`` (10.0.0.10:51000 -> 10.0.0.30:443, SNI
    ``api.example.test``): ClientHello, TLS 1.3 ServerHello, 96 bytes of
    encrypted Application Data, clean TCP close -- no TLS alert.

    ``tcp.stream == 1`` (10.0.0.11:51001 -> 10.0.0.30:443, SNI
    ``reset.example.test``): ClientHello, ServerHello, then a server TLS
    fatal alert (level 2, description 40 = handshake_failure).

    ``tcp.stream == 2`` (10.0.0.12:51002 -> 10.0.0.30:443, SNI
    ``internal.example.test``): ClientHello, ServerHello, then a server TLS
    fatal alert (level 2, description 48 = unknown_ca).

    Args:
        path: Destination ``.pcap`` path.

    Returns:
        Metadata dict (see module docstring).
    """
    path = Path(path)
    flows = [
        dict(t0=0.000, c_ip=CLIENT_IP, c_mac=CLIENT_MAC, c_port=51000,
             c_isn=3000, s_isn=9000, sni="api.example.test", outcome="normal"),
        dict(t0=0.500, c_ip=TLS_CLIENT2_IP, c_mac=TLS_CLIENT2_MAC, c_port=51001,
             c_isn=4000, s_isn=10000, sni="reset.example.test", outcome="alert40"),
        dict(t0=1.000, c_ip=TLS_CLIENT3_IP, c_mac=TLS_CLIENT3_MAC, c_port=51002,
             c_isn=5000, s_isn=11000, sni="internal.example.test", outcome="alert48"),
    ]
    pkts: list[Packet] = []
    for flow in flows:
        pkts.extend(_tls_flow(**flow))
    pkts.sort(key=lambda p: p.timestamp)
    write_pcap(path, pkts)

    expected = {
        "tls_streams": 3,
        "flows": [
            {"stream": 0, "sni": "api.example.test", "alert": None,
             "client_hello_frame": 4, "server_hello_frame": 6},
            {"stream": 1, "sni": "reset.example.test",
             "alert": {"level": 2, "description": 40}, "client_hello_frame": 17,
             "server_hello_frame": 19, "alert_frame": 21},
            {"stream": 2, "sni": "internal.example.test",
             "alert": {"level": 2, "description": 48}, "client_hello_frame": 30,
             "server_hello_frame": 32, "alert_frame": 34},
        ],
        "application_data_frame": 8,
        # Display filter -> matching frame count (verified with TShark 5.0.1).
        "checks": {
            "tls.handshake.type == 1": 3,
            "tls.handshake.type == 2": 3,
            'tls.handshake.extensions_server_name == "api.example.test"': 1,
            'tls.handshake.extensions_server_name == "reset.example.test"': 1,
            'tls.handshake.extensions_server_name == "internal.example.test"': 1,
            "tls.alert_message": 2,
            "tls.alert_message.level == 2": 2,
            "tls.alert_message.desc == 40": 1,
            "tls.alert_message.desc == 48": 1,
            "tcp.stream == 0 && tls.alert_message": 0,
            "tls.app_data": 1,
        },
    }
    return _build_meta("tls", path, pkts, expected)


# ---------------------------------------------------------------------------
# Fixture 5: security events (SYN scan, DNS tunnel query, ARP conflict, Basic auth)
# ---------------------------------------------------------------------------


def _tunnel_query_name() -> str:
    """Return a deterministic 191-character DNS name ending in ``tunnel.example``."""
    labels = [
        hashlib.sha256(b"sharksleuth-exfil-chunk-1").hexdigest()[:63],
        hashlib.sha256(b"sharksleuth-exfil-chunk-2").hexdigest()[:63],
        hashlib.sha256(b"sharksleuth-exfil-chunk-3").hexdigest()[:48],
        "tunnel",
        "example",
    ]
    return ".".join(labels)


def make_security_capture(path: str | Path) -> dict:
    """Build a multi-event security capture from suspicious host 10.0.0.99.

    Frames are ordered by time and contain four independent events:

    1. SYN scan (t = 0.000-0.006): 10.0.0.99 sends SYNs to 10.0.0.20 on ports
       22, 23, 53, 80, 443 and 8080.  Closed ports 22, 23 and 8080 answer with
       RST,ACK; port 80 answers SYN,ACK and is torn down by the scanner with
       RST,ACK (no handshake completes); ports 53 and 443 are filtered (no
       reply).
    2. Long DNS query (t = 0.500 / 0.512): 10.0.0.99 asks 10.0.0.53 for a
       191-character name made of three hex labels under ``tunnel.example``
       (txid 0x7A01); the server answers NXDOMAIN.
    3. ARP duplicate-IP conflict (t = 0.700-0.750): 10.0.0.10 asks who has
       10.0.0.1; the gateway 00:11:22:33:44:01 answers, then rogue MAC
       02:de:ad:be:ef:01 sends a gratuitous reply claiming 10.0.0.1.
    4. Plaintext HTTP POST with Basic auth (t = 0.900-1.005):
       10.0.0.99:52000 -> 10.0.0.20:80, ``POST /admin/login`` with
       ``Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQ=`` (admin:supersecret)
       and form body ``user=admin&pass=supersecret``; the server replies
       200 OK with a short HTML page and closes the connection.

    Args:
        path: Destination ``.pcap`` path.

    Returns:
        Metadata dict (see module docstring).
    """
    path = Path(path)
    pkts: list[Packet] = []
    ip_ids = itertools.count(0x3000)

    def add(offset: float, frame: bytes, note: str) -> None:
        pkts.append(Packet(_ts(offset), frame, note))

    syn_options = _syn_options()

    # ---- 1. SYN scan ------------------------------------------------------
    scan_ports = (22, 23, 53, 80, 443, 8080)
    closed_ports = {22, 23, 8080}
    open_port = 80
    filtered_ports = {53, 443}
    for i, port in enumerate(scan_ports):
        t = round(i * 0.001, 4)
        sport = 41000 + i
        seq = 7000 + i * 1000
        add(
            t,
            eth_ipv4_tcp(
                src_mac=SCANNER_MAC, dst_mac=WEB_SERVER_MAC,
                src_ip=SCANNER_IP, dst_ip=WEB_SERVER_IP,
                sport=sport, dport=port, seq=seq, ack=0,
                flags=TCP_SYN, window=64240, options=syn_options,
                identification=next(ip_ids),
            ),
            f"SYN scan: 10.0.0.99:{sport} -> 10.0.0.20:{port} SYN",
        )
        if port in closed_ports:
            add(
                round(t + 0.002, 4),
                eth_ipv4_tcp(
                    src_mac=WEB_SERVER_MAC, dst_mac=SCANNER_MAC,
                    src_ip=WEB_SERVER_IP, dst_ip=SCANNER_IP,
                    sport=port, dport=sport, seq=0, ack=seq + 1,
                    flags=TCP_RST | TCP_ACK, window=0,
                    identification=next(ip_ids),
                ),
                f"SYN scan: RST,ACK from closed port {port}",
            )
        elif port == open_port:
            s_isn = 0x50000000 + i * 1000
            add(
                round(t + 0.002, 4),
                eth_ipv4_tcp(
                    src_mac=WEB_SERVER_MAC, dst_mac=SCANNER_MAC,
                    src_ip=WEB_SERVER_IP, dst_ip=SCANNER_IP,
                    sport=port, dport=sport, seq=s_isn, ack=seq + 1,
                    flags=TCP_SYN | TCP_ACK, window=65535, options=syn_options,
                    identification=next(ip_ids),
                ),
                "SYN scan: SYN,ACK from open port 80",
            )
            add(
                round(t + 0.003, 4),
                eth_ipv4_tcp(
                    src_mac=SCANNER_MAC, dst_mac=WEB_SERVER_MAC,
                    src_ip=SCANNER_IP, dst_ip=WEB_SERVER_IP,
                    sport=sport, dport=port, seq=seq + 1, ack=s_isn + 1,
                    flags=TCP_RST | TCP_ACK, window=0,
                    identification=next(ip_ids),
                ),
                "SYN scan: scanner sends RST,ACK to tear down open port 80",
            )
        elif port in filtered_ports:
            pass  # filtered: no response
        else:  # pragma: no cover - defensive
            raise AssertionError(f"unclassified scan port {port}")

    # ---- 2. Long suspicious DNS query under tunnel.example ----------------
    tunnel_qname = _tunnel_query_name()
    tunnel_txid = 0x7A01
    tunnel_sport = 53010
    add(
        0.500,
        eth_ipv4_udp(
            src_mac=SCANNER_MAC, dst_mac=DNS_SERVER_MAC,
            src_ip=SCANNER_IP, dst_ip=DNS_SERVER_IP,
            sport=tunnel_sport, dport=53,
            payload=build_dns_query(tunnel_txid, tunnel_qname),
            identification=next(ip_ids),
        ),
        f"DNS query for {len(tunnel_qname)}-char name under tunnel.example (txid 0x7a01)",
    )
    add(
        0.512,
        eth_ipv4_udp(
            src_mac=DNS_SERVER_MAC, dst_mac=SCANNER_MAC,
            src_ip=DNS_SERVER_IP, dst_ip=SCANNER_IP,
            sport=53, dport=tunnel_sport,
            payload=build_dns_response(tunnel_txid, tunnel_qname, rcode=DNS_RCODE_NXDOMAIN),
            identification=next(ip_ids),
        ),
        "DNS NXDOMAIN response for tunnel.example query (txid 0x7a01)",
    )

    # ---- 3. ARP duplicate-IP conflict for 10.0.0.1 ------------------------
    add(
        0.700,
        eth_arp(
            src_mac=CLIENT_MAC, dst_mac=BROADCAST_MAC, operation=ARP_REQUEST,
            sender_mac=CLIENT_MAC, sender_ip=CLIENT_IP,
            target_mac=ZERO_MAC, target_ip=GATEWAY_IP,
        ),
        "ARP request: who has 10.0.0.1? tell 10.0.0.10",
    )
    add(
        0.702,
        eth_arp(
            src_mac=GATEWAY_MAC, dst_mac=CLIENT_MAC, operation=ARP_REPLY,
            sender_mac=GATEWAY_MAC, sender_ip=GATEWAY_IP,
            target_mac=CLIENT_MAC, target_ip=CLIENT_IP,
        ),
        "ARP reply: 10.0.0.1 is-at 00:11:22:33:44:01 (legitimate gateway)",
    )
    add(
        0.750,
        eth_arp(
            src_mac=ROGUE_ARP_MAC, dst_mac=BROADCAST_MAC, operation=ARP_REPLY,
            sender_mac=ROGUE_ARP_MAC, sender_ip=GATEWAY_IP,
            target_mac=BROADCAST_MAC, target_ip=GATEWAY_IP,
        ),
        "ARP reply: 10.0.0.1 is-at 02:de:ad:be:ef:01 (rogue duplicate IP claim)",
    )

    # ---- 4. Plaintext HTTP POST with Basic authorization -------------------
    h_sport = 52000
    h_c_isn = 6000
    h_s_isn = 12000
    h_c_next = h_c_isn + 1  # 6001
    h_s_next = h_s_isn + 1  # 12001

    def h_c2s(offset: float, seq: int, ack: int, flags: int, window: int,
              payload: bytes = b"", note: str = "", options: bytes = b"") -> None:
        add(
            offset,
            eth_ipv4_tcp(
                src_mac=SCANNER_MAC, dst_mac=WEB_SERVER_MAC,
                src_ip=SCANNER_IP, dst_ip=WEB_SERVER_IP,
                sport=h_sport, dport=80, seq=seq, ack=ack, flags=flags,
                window=window, payload=payload, options=options,
                identification=next(ip_ids),
            ),
            f"HTTP POST flow: {note}",
        )

    def h_s2c(offset: float, seq: int, ack: int, flags: int, window: int,
              payload: bytes = b"", note: str = "", options: bytes = b"") -> None:
        add(
            offset,
            eth_ipv4_tcp(
                src_mac=WEB_SERVER_MAC, dst_mac=SCANNER_MAC,
                src_ip=WEB_SERVER_IP, dst_ip=SCANNER_IP,
                sport=80, dport=h_sport, seq=seq, ack=ack, flags=flags,
                window=window, payload=payload, options=options,
                identification=next(ip_ids),
            ),
            f"HTTP POST flow: {note}",
        )

    auth_token = base64.b64encode(b"admin:supersecret").decode("ascii")
    post_body = b"user=admin&pass=supersecret"
    post_payload = http_request(
        "POST",
        "/admin/login",
        "portal.example.test",
        headers=[
            ("User-Agent", "curl/8.4.0"),
            ("Authorization", f"Basic {auth_token}"),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Content-Length", str(len(post_body))),
            ("Connection", "close"),
        ],
        body=post_body,
    )
    ok_payload = http_response(
        200,
        "OK",
        headers=[
            ("Server", "nginx/1.24.0"),
            ("Content-Type", "text/html; charset=utf-8"),
            ("Connection", "close"),
        ],
        body=b"<html><body>Welcome, admin</body></html>",
    )

    h_c2s(0.900, h_c_isn, 0, TCP_SYN, 64240, note="SYN", options=syn_options)
    h_s2c(0.920, h_s_isn, h_c_next, TCP_SYN | TCP_ACK, 65535, note="SYN-ACK",
          options=syn_options)
    h_c2s(0.921, h_c_next, h_s_next, TCP_ACK, 64240, note="ACK completing handshake")
    h_c2s(0.922, h_c_next, h_s_next, TCP_PSH | TCP_ACK, 64240, payload=post_payload,
          note="POST /admin/login with Authorization: Basic ...")
    h_c_next += len(post_payload)
    h_s2c(0.942, h_s_next, h_c_next, TCP_ACK, 65535, note="ACK of HTTP POST")
    h_s2c(0.943, h_s_next, h_c_next, TCP_PSH | TCP_ACK, 65535, payload=ok_payload,
          note="HTTP 200 OK login response")
    h_s_next += len(ok_payload)
    h_c2s(0.963, h_c_next, h_s_next, TCP_ACK, 64240, note="ACK of HTTP response")
    h_s2c(0.964, h_s_next, h_c_next, TCP_FIN | TCP_ACK, 65535, note="FIN,ACK (server close)")
    h_c2s(0.984, h_c_next, h_s_next + 1, TCP_ACK, 64240, note="ACK of server FIN")
    h_c2s(0.985, h_c_next, h_s_next + 1, TCP_FIN | TCP_ACK, 64240, note="FIN,ACK (client close)")
    h_s2c(1.005, h_s_next + 1, h_c_next + 1, TCP_ACK, 65535, note="ACK of client FIN")

    write_pcap(path, pkts, sort=True)

    expected = {
        "events": ["syn_scan", "dns_tunnel_query", "arp_duplicate_ip", "http_basic_auth"],
        "syn_scan": {
            "scanner": SCANNER_IP,
            "target": WEB_SERVER_IP,
            "ports": list(scan_ports),
            "closed_ports_rst_ack": sorted(closed_ports),
            "open_port_syn_ack": open_port,
            "filtered_ports": sorted(filtered_ports),
            "completed_handshakes": 0,
        },
        "dns_tunnel_query": {
            "txid": tunnel_txid,
            "qname": tunnel_qname,
            "qname_length": len(tunnel_qname),
            "rcode": DNS_RCODE_NXDOMAIN,
        },
        "arp_conflict": {
            "ip": GATEWAY_IP,
            "legitimate_mac": GATEWAY_MAC,
            "rogue_mac": ROGUE_ARP_MAC,
        },
        "http_basic_auth": {
            "method": "POST",
            "uri": "/admin/login",
            "host": "portal.example.test",
            "username": "admin",
            "password": "supersecret",
            "auth_header": f"Basic {auth_token}",
            "tcp_stream": 6,
        },
        "key_frames": {
            "scan_syn": {22: 1, 23: 2, 53: 4, 80: 6, 443: 7, 8080: 9},
            "scan_closed_rst_ack": {22: 3, 23: 5, 8080: 11},
            "scan_open_syn_ack": 8,
            "scan_teardown_rst_ack": 10,
            "dns_query": 12,
            "dns_nxdomain_response": 13,
            "arp_request": 14,
            "arp_legit_reply": 15,
            "arp_rogue_reply": 16,
            "http_post": 20,
            "http_200_ok": 22,
        },
        "expert_frames": {
            "tcp.flags.reset == 1": [3, 5, 10, 11],
            "arp.duplicate-address-detected": [16],
        },
        # Display filter -> matching frame count (verified with TShark 5.0.1).
        "checks": {
            "ip.src == 10.0.0.99 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && "
            "tcp.dstport in {22,23,53,80,443,8080} && tcp.srcport >= 41000 && "
            "tcp.srcport <= 41005": 6,
            "ip.src == 10.0.0.20 && tcp.flags.reset == 1 && tcp.flags.ack == 1 && "
            "tcp.dstport in {41000,41001,41002,41003,41004,41005}": 3,
            "ip.src == 10.0.0.20 && tcp.flags.syn == 1 && tcp.flags.ack == 1 && "
            "tcp.dstport in {41000,41001,41002,41003,41004,41005}": 1,
            "ip.src == 10.0.0.99 && tcp.flags.reset == 1 && tcp.flags.ack == 1": 1,
            "ip.src == 10.0.0.99 && tcp.dstport in {22,23,53,443,8080} && "
            "tcp.flags.ack == 1 && tcp.flags.syn == 0 && tcp.flags.reset == 0": 0,
            "tcp.stream == 3 && tcp.flags.ack == 1 && tcp.flags.syn == 0 && "
            "tcp.flags.reset == 0": 0,
            'dns.flags.response == 0 && dns.qry.name contains "tunnel.example"': 1,
            'dns.flags.response == 1 && dns.flags.rcode == 3 && '
            'dns.qry.name contains "tunnel.example"': 1,
            "dns.qry.name.len >= 190 && dns.flags.response == 0": 1,
            "arp.duplicate-address-detected": 1,
            "arp.duplicate-address-frame == 15": 1,
            'http.request.method == "POST"': 1,
            'http.authbasic == "admin:supersecret"': 1,
            'http.authorization contains "Basic"': 1,
            "http.response.code == 200": 1,
            "tcp.stream == 6": 11,
        },
    }
    return _build_meta("security", path, pkts, expected)


# ---------------------------------------------------------------------------
# Fixture 6: ARP duplicate-IP conflict
# ---------------------------------------------------------------------------


def make_arp_conflict_capture(path: str | Path) -> dict:
    """Build a minimal ARP duplicate-IP capture (two MACs claiming 10.0.0.1).

    Frame 1 (t = 0.000): 10.0.0.10 broadcasts "who has 10.0.0.1? tell
    10.0.0.10".  Frame 2 (t = 0.002): the legitimate gateway
    00:11:22:33:44:01 answers "10.0.0.1 is-at 00:11:22:33:44:01".  Frame 3
    (t = 0.500): rogue MAC 02:de:ad:be:ef:01 broadcasts a gratuitous ARP reply
    claiming 10.0.0.1, which Wireshark flags with the duplicate-address expert
    warning.

    Args:
        path: Destination ``.pcap`` path.

    Returns:
        Metadata dict (see module docstring).
    """
    path = Path(path)
    pkts = [
        Packet(
            _ts(0.000),
            eth_arp(
                src_mac=CLIENT_MAC, dst_mac=BROADCAST_MAC, operation=ARP_REQUEST,
                sender_mac=CLIENT_MAC, sender_ip=CLIENT_IP,
                target_mac=ZERO_MAC, target_ip=GATEWAY_IP,
            ),
            "ARP request: who has 10.0.0.1? tell 10.0.0.10",
        ),
        Packet(
            _ts(0.002),
            eth_arp(
                src_mac=GATEWAY_MAC, dst_mac=CLIENT_MAC, operation=ARP_REPLY,
                sender_mac=GATEWAY_MAC, sender_ip=GATEWAY_IP,
                target_mac=CLIENT_MAC, target_ip=CLIENT_IP,
            ),
            "ARP reply: 10.0.0.1 is-at 00:11:22:33:44:01 (legitimate gateway)",
        ),
        Packet(
            _ts(0.500),
            eth_arp(
                src_mac=ROGUE_ARP_MAC, dst_mac=BROADCAST_MAC, operation=ARP_REPLY,
                sender_mac=ROGUE_ARP_MAC, sender_ip=GATEWAY_IP,
                target_mac=BROADCAST_MAC, target_ip=GATEWAY_IP,
            ),
            "ARP reply: 10.0.0.1 is-at 02:de:ad:be:ef:01 (rogue duplicate IP claim)",
        ),
    ]
    write_pcap(path, pkts, sort=True)

    expected = {
        "duplicate_ip": GATEWAY_IP,
        "macs": [GATEWAY_MAC, ROGUE_ARP_MAC],
        "flagged_frame": 3,
        "original_frame": 2,
        "expert_message": "Duplicate IP address configured (10.0.0.1)",
        # Display filter -> matching frame count (verified with TShark 5.0.1).
        "checks": {
            "arp": 3,
            "arp.opcode == 2": 2,
            "arp.duplicate-address-detected": 1,
            "arp.duplicate-address-frame == 2": 1,
            "arp.src.proto_ipv4 == 10.0.0.1": 2,
        },
    }
    return _build_meta("arp_conflict", path, pkts, expected)


# ---------------------------------------------------------------------------
# Build everything
# ---------------------------------------------------------------------------

#: Fixture registry: name -> (default filename, builder function).
FIXTURES: dict[str, tuple[str, object]] = {
    "slow_http": ("slow_http.pcap", make_slow_http_capture),
    "dhcp": ("dhcp.pcap", make_dhcp_capture),
    "dns": ("dns.pcap", make_dns_capture),
    "tls": ("tls.pcap", make_tls_capture),
    "security": ("security.pcap", make_security_capture),
    "arp_conflict": ("arp_conflict.pcap", make_arp_conflict_capture),
}


def make_all(outdir: str | Path) -> dict[str, dict]:
    """Write every fixture PCAP into ``outdir`` and return ``name -> metadata``.

    Args:
        outdir: Output directory (created if missing).

    Returns:
        Dictionary keyed by fixture name (``slow_http``, ``dhcp``, ``dns``,
        ``tls``, ``security``, ``arp_conflict``); each value is the metadata
        dict returned by the corresponding fixture builder.
    """
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    results: dict[str, dict] = {}
    for name, (filename, builder) in FIXTURES.items():
        results[name] = builder(outdir / filename)  # type: ignore[operator]
    return results


if __name__ == "__main__":
    fixtures_dir = Path(__file__).resolve().parent / "fixtures"
    results = make_all(fixtures_dir)
    for fixture_name, meta in results.items():
        print(
            f"{fixture_name}: {meta['path']} "
            f"({meta['frames']} frames, {meta['duration_s']:.3f}s)"
        )
