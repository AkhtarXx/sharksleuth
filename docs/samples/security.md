# SharkSleuth Investigation Report

**Case:** `security` · **Generated:** 2026-12-20 06:36:16 UTC · **Mode:** deterministic · **Provider:** not recorded · **Verifier:** not run

## Contents

- [Executive summary](#executive-summary)
- [Capture facts](#capture-facts)
- [Findings](#findings)
- [Ruled out](#ruled-out)
- [Coverage & evidence ledger](#coverage--evidence-ledger)
- [Next steps](#next-steps)
- [Open cited frames (Wireshark / TShark)](#open-cited-frames-wireshark--tshark)
- [Appendix: Queries](#appendix-queries)
- [Limitations](#limitations)
- [How to read this report](#how-to-read-this-report)

## Executive summary

Deterministic analysis produced 5 finding(s) with validator-verified citations: ARP duplicate IP address conflict observed (2 claim frame(s)) (high); HTTP Authorization header observed in cleartext (1 request(s)) (high); DNS error responses observed (1 sampled; 1 rcode packets in sample) (medium); Possible TCP SYN fan-out / port scan: 10.0.0.99 → 10.0.0.20 (6 destination ports) (medium). Review the cited frames and coverage gaps before acting.

**Verifier:** not run · **Checked findings:** 5

> **Verifier notes:** Deterministic engine only; evidence validator passed; second-pass LLM Verifier was not run.

## Capture facts

| Fact | Value |
|---|---|
| File | `security.pcap` (`.\examples\security.pcap`) |
| SHA-256 | `c51ed91611b908a820d2ee515ad66c8ae710a145f67dc0e766a994a0c3a3b860` |
| Size | 2.68 KiB (2,747 bytes) |
| Packets | 27 |
| Duration | 1.00 s |
| First packet (UTC) | 2023-11-14 22:13:20 UTC |
| Last packet (UTC) | 2023-11-14 22:13:21.005 UTC |
| Format | `pcap` |
| Snaplen | 262,144 |
| Interfaces | ether |
| Link type | not recorded |
| Drops | not recorded |

## Findings

**5 findings** · 2 high · 2 medium · 1 low

### 1. [HIGH] ARP duplicate IP address conflict observed (2 claim frame(s)) (`F-001`)

| Severity | Status | Category | Confidence | Frames | Streams | Queries |
|---|---|---|---|---|---|---|
| `HIGH` | confirmed | `arp` | 85% | `frame 15`, `frame 16` | — | `Q-001`, `Q-003` |

**Explanation**

Wireshark detected multiple MAC addresses claiming the same IPv4 address via ARP. This can cause intermittent connectivity. Legitimate VRRP/HSRP/carrier-grade NAT setups can also share virtual IPs; affected IP(s): 10.0.0.1; claiming MAC(s): 00:11:22:33:44:01, 02:de:ad:be:ef:01; claim frame(s): 15, 16.

**Fields**

| Field | Value |
|---|---|
| `duplicate_ips` | `["10.0.0.1"]` |
| `macs` | `["00:11:22:33:44:01", "02:de:ad:be:ef:01"]` |
| `expert_frequency` | `1` |
| `claim_frames` | `[15, 16]` |

**Evidence**

- frame 15 | hw_mac=00:11:22:33:44:01 | proto_ipv4=10.0.0.1
- frame 16 | message=Duplicate IP address configured (10.0.0.1) | hw_mac=02:de:ad:be:ef:01 | proto_ipv4=10.0.0.1 | duplicate-address-frame=15
- Q-001: ARP duplicate-address rows; Q-003: conflicting ARP claim frames (duplicate + referenced earlier claim)

**Recommendation**

Trace the switch port for each MAC and check for static IP conflicts or first-hop redundancy configuration.

**Limitations**

- Confirm whether the duplicate is an IP conflict, a rogue DHCP/ARP sender, or an expected VRRP/HSRP virtual address.

### 2. [HIGH] HTTP Authorization header observed in cleartext (1 request(s)) (`F-002`)

| Severity | Status | Category | Confidence | Frames | Streams | Queries |
|---|---|---|---|---|---|---|
| `HIGH` | confirmed | `security` | 85% | `frame 20` | — | `Q-001` |

**Explanation**

HTTP requests carrying an Authorization header were observed over plaintext HTTP. Credentials transmitted this way can be captured by anyone on the path. The credential value is intentionally not extracted or logged.

**Fields**

| Field | Value |
|---|---|
| `auth_requests` | `1` |
| `hosts` | `["portal.example.test"]` |
| `uris` | `["/admin/login"]` |

**Evidence**

- frame 20 | 10.0.0.99:52000 -> 10.0.0.20:80 | stream 6 | method=POST | host=portal.example.test
- Q-001: rows matching http.authorization (values not returned)

**Recommendation**

Move the service to HTTPS and rotate any credentials that were transmitted in cleartext.

**Limitations**

- The header value is intentionally omitted; this detector only reports presence and location.

### 3. [MEDIUM] DNS error responses observed (1 sampled; 1 rcode packets in sample) (`F-003`)

| Severity | Status | Category | Confidence | Frames | Streams | Queries |
|---|---|---|---|---|---|---|
| `MEDIUM` | confirmed | `dns` | 85% | `frame 13` | — | `Q-001` |

**Explanation**

DNS responses with non-zero rcodes were observed. NXDOMAIN means the name does not exist (or a search suffix is wrong); SERVFAIL points to resolver/upstream/DNSSEC trouble; REFUSED points to policy/ACL. Top names: 161dbcf6672e6aec358d6e0343f7f0beb3d3d57832330066cb58d0b5777fea6.2cf2435a1c112adb76c2782ad8ec7d87e396e73bac383a615e89c22906b4490.ffc22750170c2d86178350e97d90a3e6fefeef7871b1e37b.tunnel.example

**Fields**

| Field | Value |
|---|---|
| `rcode_counts` | `{"NXDOMAIN": 1}` |
| `sample_names` | `["161dbcf6672e6aec358d6e0343f7f0beb3d3d57832330066cb58d0b5777fea6.2cf2435a1c112adb76c2782ad8ec7d87e396e73bac383a615e89c22906b4490.ffc22750170c2d86178350e97d90a3e6fefeef7871b1e37b.tunnel.example"]` |
| `error_rows` | `1` |

**Evidence**

- frame 13 | 10.0.0.53 -> 10.0.0.99 | name=161dbcf6672e6aec358d6e0343f7f0beb3d3d57832330066cb58d0b5777fea6.2cf2435a1c112adb76c2782ad8ec7d87e396e73bac383a615e89c22906b4490.ffc22750170c2d86178350e97d90a3e6fefeef7871b1e37b.tunnel.example | rcode=3 | time=0.012000000
- Q-001: DNS error response rows

**Recommendation**

Confirm the resolver answer and search domains; check resolver logs for SERVFAIL/REFUSED.

**Limitations**

- A missing response in this capture can also be a capture gap; DNS over HTTPS/TLS is not visible here.

### 4. [MEDIUM] Possible TCP SYN fan-out / port scan: 10.0.0.99 → 10.0.0.20 (6 destination ports) (`F-004`)

| Severity | Status | Category | Confidence | Frames | Streams | Queries |
|---|---|---|---|---|---|---|
| `MEDIUM` | unresolved | `security` | 55% | `frame 1`, `frame 2`, `frame 4`, `frame 6`, `frame 7`, `frame 9` | — | `Q-004` |

**Explanation**

Short-lived TCP conversations from one source to many destination ports on the same host were observed, and SYN-only probes were confirmed in the cited frames. This can be a port scan, service discovery, or a monitoring tool; confirm whether it is expected. Destination ports: 22, 23, 53, 80, 443, 8080

**Fields**

| Field | Value |
|---|---|
| `source` | `10.0.0.99` |
| `destination` | `10.0.0.20` |
| `destination_ports` | `[22, 23, 53, 80, 443, 8080]` |
| `sample_short_conversations` | `6` |
| `probe_count` | `6` |

**Evidence**

- frame 1 | 10.0.0.99 -> 10.0.0.20:22 | stream 0
- frame 2 | 10.0.0.99 -> 10.0.0.20:23 | stream 1
- frame 4 | 10.0.0.99 -> 10.0.0.20:53 | stream 2
- frame 6 | 10.0.0.99 -> 10.0.0.20:80 | stream 3
- frame 7 | 10.0.0.99 -> 10.0.0.20:443 | stream 4
- frame 9 | 10.0.0.99 -> 10.0.0.20:8080 | stream 5
- Q-004: earliest SYN-only probe per destination port between 10.0.0.99 and 10.0.0.20

**Recommendation**

Identify the owner of the source host and verify whether this scan was authorized/expected.

**Limitations**

- Heuristic based on short conversations + SYN packets; legitimate scanners/inventory tools exist. Not proof of malicious intent.

### 5. [LOW] Unusually long DNS query names observed (1 sampled) (`F-005`)

| Severity | Status | Category | Confidence | Frames | Streams | Queries |
|---|---|---|---|---|---|---|
| `LOW` | unresolved | `security` | 45% | `frame 12` | — | `Q-001` |

**Explanation**

DNS queries longer than 40 characters were observed. Long names are often legitimate (CDNs, DKIM, telemetry) but are also a weak indicator worth correlating with query volume and entropy for DNS tunneling. Top base domains: tunnel.example (1)

**Fields**

| Field | Value |
|---|---|
| `sample_names` | `["161dbcf6672e6aec358d6e0343f7f0beb3d3d57832330066cb58d0b5777fea6.2cf2435a1c112adb76c2782ad8ec7d87e396e73bac383a615e89c22906b4490.ffc22750170c2d86178350e97d90a3e6fefeef7871b1e37b.tunnel.example"]` |
| `base_domains` | `{"tunnel.example": 1}` |
| `long_rows` | `1` |

**Evidence**

- frame 12 | 10.0.0.99 -> 10.0.0.53 | name=161dbcf6672e6aec358d6e0343f7f0beb3d3d57832330066cb58d0b5777fea6.2cf2435a1c112adb76c2782ad8ec7d87e396e73bac383a615e89c22906b4490.ffc22750170c2d86178350e97d90a3e6fefeef7871b1e37b.tunnel.example
- Q-001: long DNS query rows

**Recommendation**

Check query volume per domain/client and whether the domain is expected in your environment.

**Limitations**

- Not proof of tunneling; needs baseline/volume analysis and resolver logs.

## Ruled out

### 1. TCP resets limited to short-lived SYN-only probe flows

**Reason**

4 RST frame(s) are part of SYN-only probe conversations (port scan or closed-port refusal), not a separate reset anomaly.

- **Frames:** `frame 3`, `frame 5`, `frame 10`, `frame 11`
- **Queries:** `Q-001`, `Q-002`

## Coverage & evidence ledger

**21 checks recorded** · 15 complete · 0 partial · 3 not applicable · 3 not run · **3 gaps flagged (3 not run)**

| Check | Scope | Status | Result | Gap |
|---|---|---|---|---|
| Capture manifest | Whole capture | `complete` | 27 frames, 1.00 s, 2.7 KB; sha256 c51ed91611b9…; strict time order=True | — |
| Protocol hierarchy | All frames | `complete` | eth 100.0%, ip 88.89%, tcp 81.48%, http 7.41%, urlencoded-form 3.7% | — |
| Expert info | All frames | `complete` | errors=0, warns=5, notes=2, chats=15 | Expert flags are Wireshark heuristics, not verdicts; presence is not proof and absence is not health. |
| TCP conversations | All frames | `complete` | 7 TCP conversations | — |
| UDP conversations | All frames | `complete` | 1 UDP conversations | — |
| IP endpoints | All frames | `complete` | 3 IPv4 endpoints | — |
| I/O time series | All frames | `complete` | 2 interval(s); peak 26 frames at 0–1s | — |
| Capture integrity preflight | Capture metadata + TCP conversations | `complete` | TCP conversations: 7; one-sided (>=3 frames, no reverse): 0; snaplen: 262144 | — |
| TCP flags (zero window / retransmissions / resets) | All frames | `complete` | 4 flagged frames / resets | — |
| TCP capture gaps (previous segment not captured) | All frames | `complete` | No 'Previous segment not captured' frames flagged | — |
| TCP connection failures / unanswered SYNs | Not analyzed as a dedicated detector | `not run` | Not classified beyond SYN fan-out and scan-reset correlation | Unanswered SYNs and refused connections outside fan-out patterns are not reported as a separate finding; inspect SYN/RST rows with query_packets. |
| DNS analysis | All frames (census) + bounded anomaly rows | `complete` | 2 DNS packets; 1 queries / 1 responses; retransmissions=0; max response 12.0 ms | DoH/DoT (encrypted DNS) is not visible as DNS. |
| DNS unanswered queries / timeouts | Not analyzed as a dedicated detector | `not run` | Unmatched queries are not classified beyond retransmission evidence | Queries that never received a response are not reliably distinguished from capture gaps in this release; compare query/response counts and inspect client-side traffic for specific names. |
| TLS analysis | All frames | `not applicable` | No TLS frames observed | — |
| DHCP analysis | All frames | `not applicable` | No DHCP packets observed | — |
| ARP duplicate-address analysis | All frames (expert) + conflicting ARP claim rows | `complete` | 2 conflicting claim frame(s) across 1 IP(s) and 2 MAC(s) | — |
| HTTP analysis | All frames (census) + bounded HTTP rows | `complete` | 2 HTTP packets; requests=1 responses=1; sample anomalies=1; slow responses with TTFB/stall linkage=0 | Encrypted HTTP/2/3 is not covered unless decrypted; http.time includes reassembled transfer time. |
| VoIP / SIP / RTP | All frames | `not applicable` | No SIP/SDP/RTP/RTCP frames observed | — |
| SYN fan-out / scan heuristic | All TCP conversations (census) + targeted SYN rows | `complete` | 1 candidate fan-out pair(s); 1 queried; SYN fan-out finding emitted | — |
| Evidence validation (deterministic) | All deterministic findings' cited queries and frame citations | `complete` | 5/5 findings passed; chain: Query chain intact (4 records); reverified queries: 0; skipped re-execution: 0 | — |
| Second-pass LLM audit (Verifier) | Not run in deterministic mode | `not run` | Deterministic engine only; evidence validator passed | No second-pass LLM Verifier was run. Use `sharksleuth ask` with a configured provider for adversarial review. |

## Next steps

1. Trace the switch port for each MAC and check for static IP conflicts or first-hop redundancy configuration.
2. Move the service to HTTPS and rotate any credentials that were transmitted in cleartext.
3. Confirm the resolver answer and search domains; check resolver logs for SERVFAIL/REFUSED.
4. Identify the owner of the source host and verify whether this scan was authorized/expected.
5. Check query volume per domain/client and whether the domain is expected in your environment.

## Open cited frames (Wireshark / TShark)

```bash
wireshark -r ".\examples\security.pcap"
wireshark -r ".\examples\security.pcap" -Y "frame.number == 15 || frame.number == 16" # F-001
tshark -n -r ".\examples\security.pcap" -Y "frame.number == 15 || frame.number == 16" -T fields -e frame.number -e frame.time_epoch -e _ws.col.protocol -e _ws.col.info # F-001
wireshark -r ".\examples\security.pcap" -Y "frame.number == 20" # F-002
tshark -n -r ".\examples\security.pcap" -Y "frame.number == 20" -T fields -e frame.number -e frame.time_epoch -e _ws.col.protocol -e _ws.col.info # F-002
wireshark -r ".\examples\security.pcap" -Y "frame.number == 13" # F-003
tshark -n -r ".\examples\security.pcap" -Y "frame.number == 13" -T fields -e frame.number -e frame.time_epoch -e _ws.col.protocol -e _ws.col.info # F-003
wireshark -r ".\examples\security.pcap" -Y "frame.number == 1 || frame.number == 2 || frame.number == 4 || frame.number == 6 || frame.number == 7 || frame.number == 9" # F-004
tshark -n -r ".\examples\security.pcap" -Y "frame.number == 1 || frame.number == 2 || frame.number == 4 || frame.number == 6 || frame.number == 7 || frame.number == 9" -T fields -e frame.number -e frame.time_epoch -e _ws.col.protocol -e _ws.col.info # F-004
wireshark -r ".\examples\security.pcap" -Y "frame.number == 12" # F-005
tshark -n -r ".\examples\security.pcap" -Y "frame.number == 12" -T fields -e frame.number -e frame.time_epoch -e _ws.col.protocol -e _ws.col.info # F-005
```

_If `wireshark` is not on PATH, open the capture in Wireshark and paste the `-Y` filter into the display-filter bar; the `tshark` commands do not need the GUI._

## Appendix: Queries

| ID | Tool | Command (argv) | Exit | Duration | Summary |
|---|---|---|---|---|---|
| `Q-001` | `tshark census+evidence` | `C:\WiresharkPortable64\App\Wireshark\tshark.exe -n -q -r .\examples\security.pcap -Y "(tcp.analysis.flags && !tcp.analysis.window_update) \|\| tc…` _(truncated)_ | `0` | 2,422 ms | Full-file census + anomaly rows: 10 protocol rows, 7 TCP and 1 UDP conversations, expert errors=0 warns=5 notes=2; anomaly rows 8/8 |
| `Q-002` | `tshark -T fields` | `C:\WiresharkPortable64\App\Wireshark\tshark.exe -n -r .\examples\security.pcap -Y "(tcp.stream == 0 \|\| tcp.stream == 1 \|\| tcp.stream == 3 \|\| tc…` _(truncated)_ | `0` | 2,234 ms | (tcp.stream == 0 \|\| tcp.stream == 1 \|\| tcp.stream == 3 \|\| tcp.stream == 5) && (tcp.flags.syn == 1 \|\| tcp.len > 0 \|\| tcp.flags.reset == 1) → 9 row(s) |
| `Q-003` | `tshark -T fields` | `C:\WiresharkPortable64\App\Wireshark\tshark.exe -n -r .\examples\security.pcap -Y "arp && (frame.number == 15 \|\| frame.number == 16)" -T fields…` _(truncated)_ | `0` | 609 ms | arp && (frame.number == 15 \|\| frame.number == 16) → 2 row(s) |
| `Q-004` | `tshark -T fields` | `C:\WiresharkPortable64\App\Wireshark\tshark.exe -n -r .\examples\security.pcap -Y "ip.addr == 10.0.0.20 && ip.addr == 10.0.0.99 && tcp.flags.sy…` _(truncated)_ | `0` | 641 ms | ip.addr == 10.0.0.20 && ip.addr == 10.0.0.99 && tcp.flags.syn == 1 && tcp.flags.ack == 0 → 7 row(s) |

## Limitations

- TCP connection failures / unanswered SYNs: Unanswered SYNs and refused connections outside fan-out patterns are not reported as a separate finding; inspect SYN/RST rows with query_packets.
- DNS unanswered queries / timeouts: Queries that never received a response are not reliably distinguished from capture gaps in this release; compare query/response counts and inspect client-side traffic for specific names.
- Second-pass LLM audit (Verifier): No second-pass LLM Verifier was run. Use `sharksleuth ask` with a configured provider for adversarial review.

## How to read this report

- **Coverage ledger** — records what was checked, over which scope, and where gaps remain. A complete row means the check ran over its stated scope; partial and not-run rows are disclosed gaps. A clean ledger is not proof that every possible issue was examined.
- **Confidence** — is the strength of the evidence behind a finding (a percentage or label as recorded). It is not the same as severity, which reflects impact if the finding is true.
- **Status** — is the assessment state recorded for a finding: confirmed, likely, unresolved, or ruled out.
- **No silent misses** — every required check either appears in the coverage ledger or is recorded as a gap, and findings cite frames, streams, fields, and query IDs so claims can be traced back to the capture.
- **Verifier** — is an independent check of the cited evidence; its status, checked findings, and notes are shown near the top of this report.

---

*Generated by SharkSleuth v0.2.0*
