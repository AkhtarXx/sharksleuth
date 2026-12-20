# SharkSleuth Investigation Report

**Case:** `tls` · **Generated:** 2026-12-20 06:36:03 UTC · **Mode:** deterministic · **Provider:** not recorded · **Verifier:** not run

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

Deterministic analysis produced 1 finding(s) with validator-verified citations: TLS alerts observed (2 total; handshake_failure (1), unknown_ca (1)) (high). Review the cited frames and coverage gaps before acting.

**Verifier:** not run · **Checked findings:** 1

> **Verifier notes:** Deterministic engine only; evidence validator passed; second-pass LLM Verifier was not run.

## Capture facts

| Fact | Value |
|---|---|
| File | `tls.pcap` (`.\examples\tls.pcap`) |
| SHA-256 | `ddf85036fdaa3d65066e0658fffeb27314a6883873968c1b5369b0acba487a5d` |
| Size | 3.93 KiB (4,028 bytes) |
| Packets | 39 |
| Duration | 1.13 s |
| First packet (UTC) | 2023-11-14 22:13:20 UTC |
| Last packet (UTC) | 2023-11-14 22:13:21.126 UTC |
| Format | `pcap` |
| Snaplen | 262,144 |
| Interfaces | ether |
| Link type | not recorded |
| Drops | not recorded |

## Findings

**1 finding** · 1 high

### 1. [HIGH] TLS alerts observed (2 total; handshake_failure (1), unknown_ca (1)) (`F-001`)

| Severity | Status | Category | Confidence | Frames | Streams | Queries |
|---|---|---|---|---|---|---|
| `HIGH` | confirmed | `tls` | 85% | `frame 21`, `frame 34` | `stream 1`, `stream 2` | `Q-001` |

**Explanation**

Non-benign TLS alert records were observed (routine close_notify/user_canceled alerts are excluded). handshake_failure (desc 40) x1, unknown_ca (desc 48) x1. Alerts such as handshake_failure, unknown_ca, or bad_certificate usually point to a version/cipher/trust-chain/hostname issue; the alert sender, SNI, and stage matter. Observed: handshake_failure (desc 40) server_to_client SNI=reset.example.test frame 21; unknown_ca (desc 48) server_to_client SNI=internal.example.test frame 34. TLS 1.3 encrypts many alerts, so absence of alerts is not proof of health.

**Fields**

| Field | Value |
|---|---|
| `alert_counts` | `{"handshake_failure": 1, "unknown_ca": 1}` |
| `alerts_total` | `2` |
| `snis_sampled` | `["api.example.test", "internal.example.test", "reset.example.test"]` |
| `alert_details` | `[{"frame": "21", "desc": 40, "alert": "handshake_failure", "level": "2", "stream": 1, "sni": "reset.example.test", "direction": "server_to_client", "src": "10.0.0.30:443", "dst": "10.0.0.11:51001"}, {"frame": "34", "desc": 48, "alert": "unknown_ca", "level": "2", "stream": 2, "sni": "internal.example.test", "direction": "server_to_client", "src": "10.0.0.30:443", "dst": "10.0.0.12:51002"}]` |

**Evidence**

- frame 21 | 10.0.0.30:443 -> 10.0.0.11:51001 | stream 1 | desc=handshake_failure
- frame 34 | 10.0.0.30:443 -> 10.0.0.12:51002 | stream 2 | desc=unknown_ca
- Q-001: TLS alert rows (separate query, never hidden by ClientHello sampling)

**Recommendation**

Inspect the cited frames (alert sender, SNI, offered/selected version/cipher) and compare with a known-good connection.

**Limitations**

- `handshake_failure` does not name the exact parameter; compare with a known-good ClientHello to the same server.
- Encrypted TLS 1.3 alerts may not be visible.

## Ruled out

_No ruled-out hypotheses were recorded._

## Coverage & evidence ledger

**20 checks recorded** · 12 complete · 1 partial · 5 not applicable · 2 not run · **3 gaps flagged (1 partial · 2 not run)**

| Check | Scope | Status | Result | Gap |
|---|---|---|---|---|
| Capture manifest | Whole capture | `complete` | 39 frames, 1.13 s, 3.9 KB; sha256 ddf85036fdaa…; strict time order=True | — |
| Protocol hierarchy | All frames | `complete` | eth 100.0%, ip 100.0%, tcp 100.0%, tls 23.08% | — |
| Expert info | All frames | `complete` | errors=0, warns=0, notes=6, chats=18 | Expert flags are Wireshark heuristics, not verdicts; presence is not proof and absence is not health. |
| TCP conversations | All frames | `complete` | 3 TCP conversations | — |
| UDP conversations | All frames | `not applicable` | No UDP conversations observed | — |
| IP endpoints | All frames | `complete` | 4 IPv4 endpoints | — |
| I/O time series | All frames | `complete` | 2 interval(s); peak 26 frames at 0–1s | — |
| Capture integrity preflight | Capture metadata + TCP conversations | `complete` | TCP conversations: 3; one-sided (>=3 frames, no reverse): 0; snaplen: 262144 | — |
| TCP flags (zero window / retransmissions / resets) | All frames | `complete` | 0 flagged frames / resets | — |
| TCP capture gaps (previous segment not captured) | All frames | `complete` | No 'Previous segment not captured' frames flagged | — |
| TCP connection failures / unanswered SYNs | Not analyzed as a dedicated detector | `not run` | Not classified beyond SYN fan-out and scan-reset correlation | Unanswered SYNs and refused connections outside fan-out patterns are not reported as a separate finding; inspect SYN/RST rows with query_packets. |
| DNS analysis | All frames | `not applicable` | No DNS packets observed | — |
| TLS analysis | All frames (census) + separate alert and ClientHello queries | `partial` | 9 TLS frames; 3 ClientHello(s) (3 sampled); 2 non-benign alert(s) (2 sampled); SNIs sample: api.example.test, internal.example.test, reset.example.test | TLS payload is encrypted and was not decrypted. No plaintext HTTP/DNS conclusions are drawn for encrypted flows. Use --keylog to decrypt. |
| DHCP analysis | All frames | `not applicable` | No DHCP packets observed | — |
| ARP duplicate-address analysis | All frames (expert summary) | `complete` | No ARP duplicate-address expert warnings observed | — |
| HTTP analysis | All frames | `not applicable` | No plaintext/decrypted HTTP/1.x packets observed | HTTP over TLS is not visible unless decrypted with a keylog; HTTP/2 and HTTP/3 use separate dissectors. |
| VoIP / SIP / RTP | All frames | `not applicable` | No SIP/SDP/RTP/RTCP frames observed | — |
| SYN fan-out / scan heuristic | All TCP conversations (census) + targeted SYN rows | `complete` | 0 candidate fan-out pair(s); 0 queried; none confirmed | — |
| Evidence validation (deterministic) | All deterministic findings' cited queries and frame citations | `complete` | 1/1 findings passed; chain: Query chain intact (1 records); reverified queries: 0; skipped re-execution: 0 | — |
| Second-pass LLM audit (Verifier) | Not run in deterministic mode | `not run` | Deterministic engine only; evidence validator passed | No second-pass LLM Verifier was run. Use `sharksleuth ask` with a configured provider for adversarial review. |

## Next steps

1. Inspect the cited frames (alert sender, SNI, offered/selected version/cipher) and compare with a known-good connection.

## Open cited frames (Wireshark / TShark)

```bash
wireshark -r ".\examples\tls.pcap"
wireshark -r ".\examples\tls.pcap" -Y "frame.number == 21 || frame.number == 34" # F-001
tshark -n -r ".\examples\tls.pcap" -Y "frame.number == 21 || frame.number == 34" -T fields -e frame.number -e frame.time_epoch -e _ws.col.protocol -e _ws.col.info # F-001
```

_If `wireshark` is not on PATH, open the capture in Wireshark and paste the `-Y` filter into the display-filter bar; the `tshark` commands do not need the GUI._

## Appendix: Queries

| ID | Tool | Command (argv) | Exit | Duration | Summary |
|---|---|---|---|---|---|
| `Q-001` | `tshark census+evidence` | `C:\WiresharkPortable64\App\Wireshark\tshark.exe -n -q -r .\examples\tls.pcap -Y "(tcp.analysis.flags && !tcp.analysis.window_update) \|\| tcp.fla…` _(truncated)_ | `0` | 1,187 ms | Full-file census + anomaly rows: 5 protocol rows, 3 TCP and 0 UDP conversations, expert errors=0 warns=0 notes=6; anomaly rows 5/5 |

## Limitations

- TCP connection failures / unanswered SYNs: Unanswered SYNs and refused connections outside fan-out patterns are not reported as a separate finding; inspect SYN/RST rows with query_packets.
- TLS analysis: TLS payload is encrypted and was not decrypted. No plaintext HTTP/DNS conclusions are drawn for encrypted flows. Use --keylog to decrypt.
- Second-pass LLM audit (Verifier): No second-pass LLM Verifier was run. Use `sharksleuth ask` with a configured provider for adversarial review.

## How to read this report

- **Coverage ledger** — records what was checked, over which scope, and where gaps remain. A complete row means the check ran over its stated scope; partial and not-run rows are disclosed gaps. A clean ledger is not proof that every possible issue was examined.
- **Confidence** — is the strength of the evidence behind a finding (a percentage or label as recorded). It is not the same as severity, which reflects impact if the finding is true.
- **Status** — is the assessment state recorded for a finding: confirmed, likely, unresolved, or ruled out.
- **No silent misses** — every required check either appears in the coverage ledger or is recorded as a gap, and findings cite frames, streams, fields, and query IDs so claims can be traced back to the capture.
- **Verifier** — is an independent check of the cited evidence; its status, checked findings, and notes are shown near the top of this report.

---

*Generated by SharkSleuth v0.2.0*
