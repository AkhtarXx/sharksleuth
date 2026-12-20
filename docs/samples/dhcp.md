# SharkSleuth Investigation Report

**Case:** `dhcp` · **Generated:** 2026-12-20 06:35:57 UTC · **Mode:** deterministic · **Provider:** not recorded · **Verifier:** not run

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

Deterministic analysis produced 1 finding(s) with validator-verified citations: DHCP NAK observed (1 transaction(s)) (high). Review the cited frames and coverage gaps before acting.

**Verifier:** not run · **Checked findings:** 1

> **Verifier notes:** Deterministic engine only; evidence validator passed; second-pass LLM Verifier was not run.

## Capture facts

| Fact | Value |
|---|---|
| File | `dhcp.pcap` (`.\examples\dhcp.pcap`) |
| SHA-256 | `6075186048af43c4330e0052fb3ccdbc46d65ea5e755f4047153d2810babe8c7` |
| Size | 2.66 KiB (2,723 bytes) |
| Packets | 8 |
| Duration | 527.0 ms |
| First packet (UTC) | 2023-11-14 22:13:20 UTC |
| Last packet (UTC) | 2023-11-14 22:13:20.527 UTC |
| Format | `pcap` |
| Snaplen | 262,144 |
| Interfaces | ether |
| Link type | not recorded |
| Drops | not recorded |

## Findings

**1 finding** · 1 high

### 1. [HIGH] DHCP NAK observed (1 transaction(s)) (`F-001`)

| Severity | Status | Category | Confidence | Frames | Streams | Queries |
|---|---|---|---|---|---|---|
| `HIGH` | confirmed | `dhcp` | 90% | `frame 5`, `frame 6`, `frame 7`, `frame 8` | — | `Q-001` |

**Explanation**

A DHCP server refused a client's requested address with a NAK. The client normally restarts discovery. Client MAC(s): b8:27:eb:11:22:33; server(s): 10.0.0.1; offered IP(s): 10.0.0.60; requested IP(s): 10.0.0.77; NAK frame(s): 8. Common causes: client moved subnets, address already in use, scope/policy mismatch.

**Fields**

| Field | Value |
|---|---|
| `nak_transactions` | `1` |
| `client_macs` | `["b8:27:eb:11:22:33"]` |
| `server_ids` | `["10.0.0.1"]` |
| `offered_ips` | `["10.0.0.60"]` |
| `requested_ips` | `["10.0.0.77"]` |
| `nak_frames` | `[8]` |

**Evidence**

- frame 8 | 10.0.0.1 -> 255.255.255.255 | dhcp=6 | mac_addr=b8:27:eb:11:22:33 | your=0.0.0.0
- frame 5 | 0.0.0.0 -> 255.255.255.255 | dhcp=1 | mac_addr=b8:27:eb:11:22:33 | your=0.0.0.0
- frame 6 | 10.0.0.1 -> 255.255.255.255 | dhcp=2 | mac_addr=b8:27:eb:11:22:33 | your=10.0.0.60
- frame 7 | 0.0.0.0 -> 255.255.255.255 | dhcp=3 | mac_addr=b8:27:eb:11:22:33 | your=0.0.0.0 | requested_ip_address=10.0.0.77
- Q-001: DHCP rows; message type 6 (NAK) with transaction context

**Recommendation**

Check the DHCP scope/lease state for the requested address and whether the client is on the expected VLAN/subnet.

**Limitations**

- Capture point may miss relayed/unicast messages; check server scope logs.

## Ruled out

_No ruled-out hypotheses were recorded._

## Coverage & evidence ledger

**20 checks recorded** · 14 complete · 0 partial · 4 not applicable · 2 not run · **2 gaps flagged (2 not run)**

| Check | Scope | Status | Result | Gap |
|---|---|---|---|---|
| Capture manifest | Whole capture | `complete` | 8 frames, 527 ms, 2.7 KB; sha256 6075186048af…; strict time order=True | — |
| Protocol hierarchy | All frames | `complete` | eth 100.0%, ip 100.0%, udp 100.0%, dhcp 100.0% | — |
| Expert info | All frames | `complete` | errors=0, warns=0, notes=0, chats=0 | Expert flags are Wireshark heuristics, not verdicts; presence is not proof and absence is not health. |
| TCP conversations | All frames | `complete` | 0 TCP conversations | — |
| UDP conversations | All frames | `complete` | 2 UDP conversations | — |
| IP endpoints | All frames | `complete` | 3 IPv4 endpoints | — |
| I/O time series | All frames | `complete` | 1 interval(s); peak 8 frames at 0.000–0.527s | — |
| Capture integrity preflight | Capture metadata + TCP conversations | `complete` | TCP conversations: 0; one-sided (>=3 frames, no reverse): 0; snaplen: 262144 | — |
| TCP flags (zero window / retransmissions / resets) | All frames | `complete` | 0 flagged frames / resets | — |
| TCP capture gaps (previous segment not captured) | All frames | `complete` | No 'Previous segment not captured' frames flagged | — |
| TCP connection failures / unanswered SYNs | Not analyzed as a dedicated detector | `not run` | Not classified beyond SYN fan-out and scan-reset correlation | Unanswered SYNs and refused connections outside fan-out patterns are not reported as a separate finding; inspect SYN/RST rows with query_packets. |
| DNS analysis | All frames | `not applicable` | No DNS packets observed | — |
| TLS analysis | All frames | `not applicable` | No TLS frames observed | — |
| DHCP/ARP analysis | All frames (census) + DHCP rows | `complete` | 8 DHCP packets; 2 transaction(s) in sample; NAK=1 ACK=1 | — |
| ARP duplicate-address analysis | All frames (expert summary) | `complete` | No ARP duplicate-address expert warnings observed | — |
| HTTP analysis | All frames | `not applicable` | No plaintext/decrypted HTTP/1.x packets observed | HTTP over TLS is not visible unless decrypted with a keylog; HTTP/2 and HTTP/3 use separate dissectors. |
| VoIP / SIP / RTP | All frames | `not applicable` | No SIP/SDP/RTP/RTCP frames observed | — |
| SYN fan-out / scan heuristic | All TCP conversations (census) + targeted SYN rows | `complete` | 0 candidate fan-out pair(s); 0 queried; none confirmed | — |
| Evidence validation (deterministic) | All deterministic findings' cited queries and frame citations | `complete` | 1/1 findings passed; chain: Query chain intact (1 records); reverified queries: 0; skipped re-execution: 0 | — |
| Second-pass LLM audit (Verifier) | Not run in deterministic mode | `not run` | Deterministic engine only; evidence validator passed | No second-pass LLM Verifier was run. Use `sharksleuth ask` with a configured provider for adversarial review. |

## Next steps

1. Check the DHCP scope/lease state for the requested address and whether the client is on the expected VLAN/subnet.

## Open cited frames (Wireshark / TShark)

```bash
wireshark -r ".\examples\dhcp.pcap"
wireshark -r ".\examples\dhcp.pcap" -Y "frame.number == 8 || frame.number == 5 || frame.number == 6 || frame.number == 7" # F-001
tshark -n -r ".\examples\dhcp.pcap" -Y "frame.number == 8 || frame.number == 5 || frame.number == 6 || frame.number == 7" -T fields -e frame.number -e frame.time_epoch -e _ws.col.protocol -e _ws.col.info # F-001
```

_If `wireshark` is not on PATH, open the capture in Wireshark and paste the `-Y` filter into the display-filter bar; the `tshark` commands do not need the GUI._

## Appendix: Queries

| ID | Tool | Command (argv) | Exit | Duration | Summary |
|---|---|---|---|---|---|
| `Q-001` | `tshark census+evidence` | `C:\WiresharkPortable64\App\Wireshark\tshark.exe -n -q -r .\examples\dhcp.pcap -Y "(tcp.analysis.flags && !tcp.analysis.window_update) \|\| tcp.fl…` _(truncated)_ | `0` | 2,047 ms | Full-file census + anomaly rows: 5 protocol rows, 0 TCP and 2 UDP conversations, expert errors=0 warns=0 notes=0; anomaly rows 8/8 |

## Limitations

- TCP connection failures / unanswered SYNs: Unanswered SYNs and refused connections outside fan-out patterns are not reported as a separate finding; inspect SYN/RST rows with query_packets.
- Second-pass LLM audit (Verifier): No second-pass LLM Verifier was run. Use `sharksleuth ask` with a configured provider for adversarial review.

## How to read this report

- **Coverage ledger** — records what was checked, over which scope, and where gaps remain. A complete row means the check ran over its stated scope; partial and not-run rows are disclosed gaps. A clean ledger is not proof that every possible issue was examined.
- **Confidence** — is the strength of the evidence behind a finding (a percentage or label as recorded). It is not the same as severity, which reflects impact if the finding is true.
- **Status** — is the assessment state recorded for a finding: confirmed, likely, unresolved, or ruled out.
- **No silent misses** — every required check either appears in the coverage ledger or is recorded as a gap, and findings cite frames, streams, fields, and query IDs so claims can be traced back to the capture.
- **Verifier** — is an independent check of the cited evidence; its status, checked findings, and notes are shown near the top of this report.

---

*Generated by SharkSleuth v0.2.0*
