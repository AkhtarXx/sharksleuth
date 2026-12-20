# SharkSleuth Investigation Report

**Case:** `slow_http` · **Generated:** 2026-12-20 06:35:49 UTC · **Mode:** deterministic · **Provider:** not recorded · **Verifier:** not run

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

Deterministic analysis produced 3 finding(s) with validator-verified citations: TCP flows show both retransmissions and zero-window (ordering does not prove backpressure) (high); TCP retransmissions observed (1 frame(s)) (medium); HTTP response time > 1 s (1 sampled) (medium). Review the cited frames and coverage gaps before acting.

**Verifier:** not run · **Checked findings:** 3

> **Verifier notes:** Deterministic engine only; evidence validator passed; second-pass LLM Verifier was not run.

## Capture facts

| Fact | Value |
|---|---|
| File | `slow_http.pcap` (`.\examples\slow_http.pcap`) |
| SHA-256 | `4c9655c26f7e4a75c1e542a55416194cd0242d3f331029ac6046474b83a40503` |
| Size | 21.70 KiB (22,222 bytes) |
| Packets | 51 |
| Duration | 1.20 s |
| First packet (UTC) | 2023-11-14 22:13:20 UTC |
| Last packet (UTC) | 2023-11-14 22:13:21.197 UTC |
| Format | `pcap` |
| Snaplen | 262,144 |
| Interfaces | ether |
| Link type | not recorded |
| Drops | not recorded |

## Findings

**3 findings** · 1 high · 2 medium

### 1. [HIGH] TCP flows show both retransmissions and zero-window (ordering does not prove backpressure) (`F-001`)

| Severity | Status | Category | Confidence | Frames | Streams | Queries |
|---|---|---|---|---|---|---|
| `HIGH` | likely | `tcp` | 72% | `frame 16`, `frame 21`, `frame 34`, `frame 36` | `stream 0` | `Q-001`, `Q-002` |

**Explanation**

The same TCP flow(s) contain Wireshark-flagged retransmissions and receiver zero-window advertisements, but the retransmissions are not opposite-direction events following a zero-window advertisement. Ordering: retransmissions precede the first zero-window advertisement. This capture alone cannot attribute the stall to a single cause: loss recovery and receiver backpressure can both be present. Decompose the timeline and confirm with host metrics and a second capture point. Window lifecycle: stream 0 zero window opened at frame 21 and reopened at frame 37 (0.936 s later). 1 frame(s) flagged 'Previous segment not captured' (frame 8): this is a capture gap and can make Wireshark label retransmissions that are capture artifacts.

**Fields**

| Field | Value |
|---|---|
| `zero_window_frames` | `3` |
| `retransmission_frames` | `1` |
| `linked_streams` | `[0]` |
| `zero_window_release` | `[{"stream": 0, "first_zero_frame": 21, "release_frame": 37, "duration_s": 0.936}]` |

**Evidence**

- frame 21 | 10.0.0.10:50000 -> 10.0.0.20:80 | stream 0 | message=TCP Zero Window segment | zero_window=1
- frame 34 | 10.0.0.10:50000 -> 10.0.0.20:80 | stream 0 | message=TCP Zero Window segment | zero_window=1
- frame 36 | 10.0.0.10:50000 -> 10.0.0.20:80 | stream 0 | message=TCP Zero Window segment | zero_window=1
- frame 16 | 10.0.0.20:80 -> 10.0.0.10:50000 | stream 0 | message=This frame is a (suspected) fast retransmission | retransmission=1 | fast_retransmission=1
- Q-001: same-stream zero-window and retransmission rows
- Q-002: zero-window / window-update lifecycle rows

**Recommendation**

Inspect the stream timeline (zero-window, probes, retransmissions, RTT) and capture at the receiver for application/CPU evidence.

**Limitations**

- TCP analysis flags are capture-point dependent; ordering alone does not prove causality.

### 2. [MEDIUM] TCP retransmissions observed (1 frame(s)) (`F-002`)

| Severity | Status | Category | Confidence | Frames | Streams | Queries |
|---|---|---|---|---|---|---|
| `MEDIUM` | confirmed | `tcp` | 70% | `frame 16` | `stream 0` | `Q-001` |

**Explanation**

Wireshark flagged retransmissions. Retransmissions can reflect real loss, spurious retransmissions, delayed ACKs, or capture-point artifacts; they are not by themselves proof of network loss. Inspect the cited frames and any co-occurring zero-window or SACK behavior. 1 frame(s) flagged 'Previous segment not captured' (frame 8): this is a capture gap and can make Wireshark label retransmissions that are capture artifacts.

**Fields**

| Field | Value |
|---|---|
| `retransmission_frames` | `1` |
| `fast_retransmission_frames` | `1` |
| `duplicate_ack_frames` | `4` |
| `lost_segment_frames` | `1` |
| `lost_segment_sample_frames` | `[8]` |
| `top_streams` | `[{"stream": 0, "sample_frames": 1}]` |

**Evidence**

- frame 16 | 10.0.0.20:80 -> 10.0.0.10:50000 | stream 0 | message=This frame is a (suspected) fast retransmission | retransmission=1 | fast_retransmission=1
- Q-001: retransmission rows

**Recommendation**

Compare sender-side and receiver-side captures; check zero window, SACK, RTT, and capture drops before blaming the network.

**Limitations**

- Retransmission labels depend on capture location; check the other side of the path. 'Previous segment not captured' frames indicate a capture gap; confirm before attributing loss to the network.

### 3. [MEDIUM] HTTP response time > 1 s (1 sampled) (`F-003`)

| Severity | Status | Category | Confidence | Frames | Streams | Queries |
|---|---|---|---|---|---|---|
| `MEDIUM` | confirmed | `http` | 70% | `frame 4`, `frame 6`, `frame 16`, `frame 21`, `frame 34`, `frame 46` | `stream 0` | `Q-001`, `Q-003` |

**Explanation**

HTTP responses with http.time > 1 s were observed (sample max 1.113 s). With TCP reassembly enabled, http.time runs to the last reassembled response segment and includes transfer time and loss/window stalls — it is not pure server think time. Timing/stall linkage: stream 0: request frame 4, first response data frame 6 (TTFB 0.021 s), final reassembled response frame 46 (total 1.113 s); between request and final response: 3 zero-window and 1 retransmission event(s). Inspect the cited frames before blaming the server.

**Fields**

| Field | Value |
|---|---|
| `sample_max_s` | `1.113` |
| `slow_rows` | `1` |
| `samples` | `[{"final_response_frame": 46, "stream": 0, "request_frame": 4, "total_s": 1.113, "ttfb_s": 0.021, "first_response_frame": 6, "zero_window_events": 3, "retransmission_events": 1}]` |
| `hosts` | `[]` |

**Evidence**

- frame 46 | 10.0.0.20:80 -> 10.0.0.10:50000 | stream 0 | code=200 | time=1.113000000
- frame 4 | 10.0.0.10 -> 10.0.0.20 | stream 0
- frame 6 | 10.0.0.20 -> 10.0.0.10 | stream 0
- frame 21 | 10.0.0.10:50000 -> 10.0.0.20:80 | stream 0 | message=TCP Zero Window segment | zero_window=1
- frame 34 | 10.0.0.10:50000 -> 10.0.0.20:80 | stream 0 | message=TCP Zero Window segment | zero_window=1
- frame 16 | 10.0.0.20:80 -> 10.0.0.10:50000 | stream 0 | message=This frame is a (suspected) fast retransmission | retransmission=1 | fast_retransmission=1
- Q-001: slow HTTP rows; Q-003: request/first-response and TCP stall activity rows

**Recommendation**

Break down DNS/connect/TLS/wait/transfer time on the cited stream; check TCP zero-window/retransmissions.

**Limitations**

- http.time is not TTFB when responses are large or reassembled; TTFB is derived from the first server-to-client data frame after the request.
- Stall linkage is correlational; host metrics are needed for root cause.

## Ruled out

_No ruled-out hypotheses were recorded._

## Coverage & evidence ledger

**20 checks recorded** · 13 complete · 0 partial · 5 not applicable · 2 not run · **2 gaps flagged (2 not run)**

| Check | Scope | Status | Result | Gap |
|---|---|---|---|---|
| Capture manifest | Whole capture | `complete` | 51 frames, 1.20 s, 21.7 KB; sha256 4c9655c26f7e…; strict time order=True | — |
| Protocol hierarchy | All frames | `complete` | eth 100.0%, ip 100.0%, tcp 100.0%, http 7.84%, json 3.92% | — |
| Expert info | All frames | `complete` | errors=0, warns=4, notes=14, chats=9 | Expert flags are Wireshark heuristics, not verdicts; presence is not proof and absence is not health. |
| TCP conversations | All frames | `complete` | 2 TCP conversations | — |
| UDP conversations | All frames | `not applicable` | No UDP conversations observed | — |
| IP endpoints | All frames | `complete` | 2 IPv4 endpoints | — |
| I/O time series | All frames | `complete` | 2 interval(s); peak 36 frames at 0–1s | — |
| Capture integrity preflight | Capture metadata + TCP conversations | `complete` | TCP conversations: 2; one-sided (>=3 frames, no reverse): 0; snaplen: 262144 | — |
| TCP flags (zero window / retransmissions / resets) | All frames | `complete` | 9 flagged frames / resets | — |
| TCP capture gaps (previous segment not captured) | All frames | `complete` | 1 frame(s) flagged 'Previous segment not captured' | Capture gaps can produce retransmission/duplicate-ACK labels that are not network loss; inspect the cited frames. |
| TCP connection failures / unanswered SYNs | Not analyzed as a dedicated detector | `not run` | Not classified beyond SYN fan-out and scan-reset correlation | Unanswered SYNs and refused connections outside fan-out patterns are not reported as a separate finding; inspect SYN/RST rows with query_packets. |
| DNS analysis | All frames | `not applicable` | No DNS packets observed | — |
| TLS analysis | All frames | `not applicable` | No TLS frames observed | — |
| DHCP analysis | All frames | `not applicable` | No DHCP packets observed | — |
| ARP duplicate-address analysis | All frames (expert summary) | `complete` | No ARP duplicate-address expert warnings observed | — |
| HTTP analysis | All frames (census) + bounded HTTP rows | `complete` | 4 HTTP packets; requests=2 responses=2; sample anomalies=1; slow responses with TTFB/stall linkage=1 | Encrypted HTTP/2/3 is not covered unless decrypted; http.time includes reassembled transfer time. |
| VoIP / SIP / RTP | All frames | `not applicable` | No SIP/SDP/RTP/RTCP frames observed | — |
| SYN fan-out / scan heuristic | All TCP conversations (census) + targeted SYN rows | `complete` | 0 candidate fan-out pair(s); 0 queried; none confirmed | — |
| Evidence validation (deterministic) | All deterministic findings' cited queries and frame citations | `complete` | 3/3 findings passed; chain: Query chain intact (3 records); reverified queries: 0; skipped re-execution: 0 | — |
| Second-pass LLM audit (Verifier) | Not run in deterministic mode | `not run` | Deterministic engine only; evidence validator passed | No second-pass LLM Verifier was run. Use `sharksleuth ask` with a configured provider for adversarial review. |

## Next steps

1. Inspect the stream timeline (zero-window, probes, retransmissions, RTT) and capture at the receiver for application/CPU evidence.
2. Compare sender-side and receiver-side captures; check zero window, SACK, RTT, and capture drops before blaming the network.
3. Break down DNS/connect/TLS/wait/transfer time on the cited stream; check TCP zero-window/retransmissions.

## Open cited frames (Wireshark / TShark)

```bash
wireshark -r ".\examples\slow_http.pcap"
wireshark -r ".\examples\slow_http.pcap" -Y "frame.number == 21 || frame.number == 34 || frame.number == 36 || frame.number == 16" # F-001
tshark -n -r ".\examples\slow_http.pcap" -Y "frame.number == 21 || frame.number == 34 || frame.number == 36 || frame.number == 16" -T fields -e frame.number -e frame.time_epoch -e _ws.col.protocol -e _ws.col.info # F-001
wireshark -r ".\examples\slow_http.pcap" -Y "frame.number == 16" # F-002
tshark -n -r ".\examples\slow_http.pcap" -Y "frame.number == 16" -T fields -e frame.number -e frame.time_epoch -e _ws.col.protocol -e _ws.col.info # F-002
wireshark -r ".\examples\slow_http.pcap" -Y "frame.number == 46 || frame.number == 4 || frame.number == 6 || frame.number == 21 || frame.number == 34 || frame.number == 16" # F-003
tshark -n -r ".\examples\slow_http.pcap" -Y "frame.number == 46 || frame.number == 4 || frame.number == 6 || frame.number == 21 || frame.number == 34 || frame.number == 16" -T fields -e frame.number -e frame.time_epoch -e _ws.col.protocol -e _ws.col.info # F-003
```

_If `wireshark` is not on PATH, open the capture in Wireshark and paste the `-Y` filter into the display-filter bar; the `tshark` commands do not need the GUI._

## Appendix: Queries

| ID | Tool | Command (argv) | Exit | Duration | Summary |
|---|---|---|---|---|---|
| `Q-001` | `tshark census+evidence` | `C:\WiresharkPortable64\App\Wireshark\tshark.exe -n -q -r .\examples\slow_http.pcap -Y "(tcp.analysis.flags && !tcp.analysis.window_update) \|\| t…` _(truncated)_ | `0` | 1,077 ms | Full-file census + anomaly rows: 6 protocol rows, 2 TCP and 0 UDP conversations, expert errors=0 warns=4 notes=14; anomaly rows 12/12 |
| `Q-002` | `tshark -T fields` | `C:\WiresharkPortable64\App\Wireshark\tshark.exe -n -r .\examples\slow_http.pcap -Y "(tcp.stream == 0) && (tcp.analysis.zero_window \|\| tcp.analy…` _(truncated)_ | `0` | 905 ms | (tcp.stream == 0) && (tcp.analysis.zero_window \|\| tcp.analysis.window_update) → 4 row(s) |
| `Q-003` | `tshark -T fields` | `C:\WiresharkPortable64\App\Wireshark\tshark.exe -n -r .\examples\slow_http.pcap -Y "(frame.number == 4) \|\| ((tcp.stream == 0 && (tcp.len > 0 \|\|…` _(truncated)_ | `0` | 594 ms | (frame.number == 4) \|\| ((tcp.stream == 0 && (tcp.len > 0 \|\| tcp.analysis.zero_window \|\| tcp.analysis.retransmission \|\| tcp.analysis.fast_retransmission))) → 19 row(s) |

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
