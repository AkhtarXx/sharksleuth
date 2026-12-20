# Practitioner Reality Check — December 2026

**Disclosure:** all "practitioner" reviewers are independent **AI reviewer agents** (persona simulations), not human engineers; the reproductions and defects they reported were real and verified.

**Method:** Five independent practitioner-persona agents were given the built tool, the README/docs, and a temp workspace, and asked to actually install/run it on the four example captures plus generated 10k–320k captures. They were told to be harsh, fact-based, and to report whether they would use SharkSleuth in daily work, why, and why not. A sixth agent ran a fresh Reddit pain-point study (13,520 archived posts, 93 new threads coded). Full Reddit evidence is in `research/raw/05-reddit-refresh-2026-12.md`.

These are independent reviewer *agents*, not external human auditors. The value is in the reproduced commands, outputs, and defects.

---

## 1. Verdicts

| Persona | Daily-use verdict | Score | One-line reason |
|---|---|---|---|
| Senior enterprise network engineer (12 yrs) | **Conditional** | 6/10 | Frame-exact deterministic triage and TLS readiness are real; `filter` silently wrong; "agentic" unproven without keys; 5 GB extrapolation poor. |
| SOC / incident-response security engineer (8 yrs) | **Conditional** | 5/10 | Good triage/evidence UX, but found a credential leak in a form field, no artifact anchors, and no SOC detections (beaconing, IOC, exfil, lateral movement). |
| Junior NOC engineer (2 yrs) | **Conditional** | 6/10 | `analyze` reports are readable and educational; `filter` dropped the second IP; TLS check gives no keylog next steps; silent waits on small captures. |
| Independent consultant / architect (15 yrs) | **Conditional** | 5/10 | Evidence pack saves billable hours; not client-deliverable as-is (timezone mismatch, missing capture-gap flag, truncated commands, no scope/branding), single capture only. |
| Cloud / network SRE (7 yrs) | **Conditional** | 6.5/10 | Real deterministic engine and genuine MCP server; inconsistent `--json` errors, silent offline fallback, no `--fail-on` gate, `tls check` exits 0 with fatal alerts. |

**Average: ~5.7/10. All five said "conditional".** None said "no, never"; none said "yes, unconditionally". The strongest repeated positives were the deterministic engine, frame-exact citations across parallel chunks, coverage/limitations honesty, TLS alert→SNI attribution, credential redaction in reports/streams, and the MCP allowlist/tool boundaries.

---

## 2. What they reproduced (before fixes)

### 2.1 Offline `filter` returned valid-but-wrong filters (all five personas)
- `filter "show HTTP 500s"` → `http` (matched all HTTP, no warning); only `"HTTP 500"` worked.
- `filter "find DNS responses slower than 2 seconds"` → `dns.time > 0.5` (threshold ignored).
- `filter "all retransmissions for stream 0"` → stream constraint dropped.
- `filter "show packets from 10.1.2.3 to 10.1.2.4"` → `ip.src == 10.1.2.3` (destination dropped).
- `filter "show DNS queries to .ru domains"` → `dns.flags.response == 0` (suffix dropped).
- `filter "show me the TCP handshake failures"` → `tcp`; `"show me the TLS problem"` → `tls`.
- `filter "tcp.port == 443"` (raw display filter) → `tcp`.
- `"BGP flaps"`, `"show failed SMB logins"` → error (acceptable), but `"why is this slow"` → error.

### 2.2 Security / integrity (SOC persona)
- **Confirmed credential leak:** MCP `query_packets(fields=["urlencoded-form.key","urlencoded-form.value"])` returned `supersecret` and persisted it in `queries.jsonl`. `frame_inspect` redacted it; `query_packets` did not.
- **Case artifacts not tamper-evident:** editing a finding title in `findings.json` to a false exfiltration claim, or editing `coverage.json` statuses, still passed `verify` (exit 0) and appeared in `report`. Only `queries.jsonl` was anchored.
- **Verifier echo-prose bypass:** an echoed `{"verdict":"passed","per_finding":[...]}` followed by prose "Actually I reject this finding" was accepted as a pass.
- Ledger edits/truncation/missing anchor already failed closed.

### 2.3 Report accuracy / client-readiness (consultant + junior)
- `First packet` showed local time (`03:13:20`) while the header used UTC (`Generated ... UTC`); epoch was `1700000000` = `2023-11-14 22:13:20 UTC`.
- `slow_http.pcap` frame 8 is flagged `Previous segment not captured`; the report never mentioned this capture gap, so retransmission findings hedged without naming the likely artifact.
- No zero-window release frame/duration (window reopened at frame 37, 0.936 s after first zero at frame 21).
- `tls check` stopped at `keylog_required` with no next steps and no `SSLKEYLOGFILE` explanation in README/USER_GUIDE.
- Bottom line is auto-generated jargon ("validator-verified citations… ordering does not prove backpressure").
- Appendix commands truncated in display; Wireshark commands assume `wireshark` on PATH; report has no client/scope/branding fields.

### 2.4 CI / automation (SRE)
- `--json` errors were plain stderr with empty stdout (`analyze nope.pcap --json`, `verify --case-dir no_such --json`, `tls check nope.pcap --json`, invalid `capture --dry-run --json`).
- `SHARKSLEUTH_PROFILE=openai_typo` silently ran offline deterministic mode with exit 0.
- No `--fail-on` findings gate; `analyze` exits 0 with high findings; `tls check` exits 0 (`keylog_required`) despite two visible fatal alerts.
- `--resume` on a finished case re-runs the full census and appends records.
- `--chunk-size 5000 --workers 4` on a 20k capture silently ignored (threshold 300k).
- `capture` without `--yes` printed a plan and exited 0.
- `skills show --json` rejected.
- 20k capture: 41.4 s (~480 pkt/s) vs README 3,400–3,800 pkt/s claim (fixed overhead dominates small captures).
- `--case-dir` omitted writes `./sharksleuth-cases` in cwd (expected default, but easy to forget).
- MCP `open_capture` runs full triage synchronously (6–11 s for 51 packets, no progress notifications).

### 2.5 Scope / domain gaps (all)
- Single capture only; two pcaps → argparse error (no labeled multi-capture / vantage correlation).
- No BGP/OSPF/EIGRP/VRRP/STP, VoIP/RTP/SIP, 802.11, QUIC decryption, ICMP unreachable, unanswered-SYN finding, Decode As, SOC detections.
- `ask` offline ignores the question intent (returns generic deterministic findings); "agentic" core untested without API keys.
- Large-capture mode is 142 MiB synthetic, not a real 5 GB enterprise trace; 3,000 pkt/s observed at 320k means 5 GB would be hours, not minutes.
- Throughput 320k: 106 s on loaded machine; 20k: 25–41 s.

---

## 3. Fixes applied in response

### Security / integrity
- **Form-field blocking:** `urlencoded-form`, `urlencoded-form.key`, `urlencoded-form.value`, `mime_multipart.*` (preamble/boundary/content-disposition) added to the sensitive-field blocklist. Regression test in `tests/test_hardening.py`.
- **Artifact anchors:** `manifest.json` now stores `artifact_anchors.findings_sha256` and `coverage_sha256`. `verify` fails closed (exit 1, JSON summary) before validating if either file was edited; `report` fails closed (exit 2) unless `--allow-modified` is passed (the report then discloses "Artifact integrity check failed"). Clean verify/report pass.
- **Verifier echo-prose:** `extract_json_object(expected_keys=...)` now requires the unique schema-matching object to be the final non-whitespace content. Echoed pass object + "Actually I reject this" fails closed. Two matching objects still fail closed.

### Filters
- Rewrote the offline rule set to preserve scope:
  - plural status codes (`HTTP 500s` → `http.response.code == 500`), status classes, error/problem phrasing;
  - numeric thresholds (`DNS slower than 2 seconds` → `dns.time > 2`; `500 ms` → `0.5`; HTTP thresholds);
  - `tcp.stream == N`; two-IP directional (`from A to B`) and bidirectional (`between A and B`); single-IP from/to;
  - TLD/suffix matching (`DNS queries to .ru` → `dns.qry.name contains ".ru"`);
  - DNS problems (`rcode != 0`), timeouts (approximate `dns.time > 2` with caveat), tunnel/long names (`len(dns.qry.name) > 40`, TXT), DHCP problems (NAK/Decline), TCP handshake problems (SYN/RST), `TLS problem` → non-benign alerts, generic `why is this slow` → slow indicators;
  - raw display filters passed through after TShark validation (`source: provided`); unmappable requests fail closed with examples; `filter --examples`.
- `tcp.port == 443`, `show HTTP 500s`, `DNS slower than 2s`, stream scope, and two-IP scope are covered by `tests/test_practitioner_fixes.py`.

### CLI / CI
- Uniform `--json` error envelope on all handled errors: stdout `{"ok": false, "error": "...", "exit_code": 2}` (plus stderr message); argparse errors now use the same path.
- `analyze`/`ask`: `--fail-on {none,low,medium,high,critical}` exits **3** when a verified finding meets/exceeds the threshold and includes `gate` in JSON.
- `tls check --fail-on-alerts` exits **3** when visible non-benign alerts exist; default exit behavior unchanged.
- `--require-llm` on `ask`: fails instead of falling back to offline; unknown `SHARKSLEUTH_PROFILE` / `default_profile` now fails closed; profile resolved before case creation so no orphan case dir.
- `report --allow-modified`; `skills ... --json`; `capture` without `--yes` (and not `--dry-run`) exits 2; multiple captures on `analyze` give a clear single-capture error with a `mergecap` hint; explicit `--chunk-size/--workers` below 300k packets prints a warning.
- Progress line printed immediately for non-JSON `analyze`/`ask`; `verify` skipped-query wording clarified.

### Report / UX
- `capinfos -S` supplies epoch timestamps; reports render `First packet (UTC)` / `Last packet (UTC)` with an explicit `UTC` suffix.
- `TCP capture gaps (previous segment not captured)` coverage row; capture-gap frames cited in retransmission/zero-window explanations and `fields.lost_segment_frames`.
- Single-pass zero-window lifecycle query finds the reopening frame and duration (slow_http: frame 21 → frame 37, 0.936 s); included in explanation/fields/evidence.
- TLS next steps printed and returned in JSON (`SSLKEYLOGFILE` guidance, `--keylog` command, QUIC/handshake-missing branches).
- Report notes how to use the filters if `wireshark` is not on PATH.
- README/USER_GUIDE updated with PowerShell examples, keylog how-to, throughput caveats, new flags, and known limits.

**Tests:** 11 new regression tests in `tests/test_practitioner_fixes.py`; 90 collected total.

---

## 4. What is still not solved (honest backlog)

1. **Single capture only** — no multi-capture/vantage correlation, clock-skew handling, or cross-file TLS keylog matching. All personas flagged this for real escalations.
2. **Session-aware parallel splitting** — current packet-count chunks + bounded overlap are directionally right but not lossless for TCP state; the Reddit refresh's sharpest objection is "split by session, not size" (plus silent splitter loss in existing tools).
3. **Protocol/domain coverage** — no BGP/OSPF/EIGRP/VRRP/STP, VoIP/SIP/RTP, 802.11, QUIC decryption, ICMP unreachable, unanswered-SYN finding, Decode As, or SOC detections (beaconing, IOC/threat intel, DNS-tunnel scoring, exfil, lateral movement, JA3/JA4).
4. **Scale evidence** — 1.2M packets / 142 MiB synthetic is verified; no 5 GB real-enterprise benchmark. 3,400–3,800 pkt/s on large captures implies hours for 5 GB. 20k captures take ~25–41 s due to fixed TShark passes.
5. **Always-on / intermittent capture** — no `watch`/ring-buffer daemon or cross-segment timeline; live capture untested without Npcap; remote capture is key-only SSH one-shot.
6. **Client-deliverable report mode** — no branding/engagement/scope fields, no timeline chart, auto bottom line still technical; appendix argv display is truncated.
7. **MCP parity/ops** — no server-side Verifier in host mode, no keylog/decrypt tool, no typed Decode As, no progress notifications, stdio only, 2 GB capture cap; host-mode chat prose remains unverified by the server.
8. **Artifact/ledger threat model** — anchors and hash chain are unkeyed; a local administrator who rewrites manifest+ledger+artifacts is not stopped. `verify` still appends validator records to the ledger.
9. **`--resume` on a completed case** re-runs analysis; no idempotent no-op.
10. **External validation** — no third-party human audit or public benchmark yet; reviews are independent agents.

---

## 5. Reddit refresh: what practitioners discuss now (Dec 2026)

Full evidence: `research/raw/05-reddit-refresh-2026-12.md` (Arctic Shift archive; Reddit direct access returned 403). Key shifts since the 2026-12-18 baseline:

- **AI trust backlash:** "AI tool graveyard" thread (563 tools found, 254 lived one day); "vibe coded slop" reactions; a hosted AI analyzer publicly caught inventing a 16.5% retransmission rate and 14,310 dup ACKs. Trusted shape is explicit: deterministic parsing + AI on top, local, frame evidence.
- **Direct competitor:** Lossight (r/mcp, 2026-12-14) — paid offline pcap analyzer + local stdio MCP, 13 read-only tools, explained findings with frames/filters, default redaction, capture compare, indexed find. SharkSleuth's differentiators must be its evidence ledger/Verifier, deterministic reports, large-capture parallel mode, and open-source/no-paywall.
- **Large captures:** 2.5 GB / 1.9M packets took 6–7 h + OOM; objection shifted to "split by session, not size"; silent splitter packet loss reported. Our bounded overlap and truncation disclosure are good but not a full answer.
- **TCP overclaiming:** competitor false-positive complaint; capture artifacts (one-sided taps, STP/MAC flaps, PMTUD stalls) remain a top pain. Our capture-gap disclosure directly addresses this.
- **VoIP/SIP/RTP** is the biggest unaddressed domain (12 threads, intensity 5), especially cloud VoIP over TLS where Wireshark shows "literally nothing".
- **Intermittent capture / always one step behind** unchanged; ring-buffer `watch` service is a clear gap.
- **Privacy is a precondition:** "sample report before upload" was an explicit ask; local-first proof and public evidence pack matter.
- **Filters are fading as a standalone pain** (6 threads vs 16 in the baseline) because NL filter helpers commoditized; the residue is "I don't know what to look for", which favors diagnosis-first tools.
- **Bulk/compare/stats:** 100-capture bulk split, two-capture compare, throughput CSV, optional index; **modern TLS:** QUIC Initial, PQ/session-ticket indicators, Decode As.
- **Learning mode** and **doctor expansion** (Npcap/libwireshark/enterprise Npcap bans) are lower-monetization opportunities.

### Ranked product gaps from the Reddit refresh
1. Lossless session-aware parallel mode + packet-count reconciliation + publish benchmarks.
2. TCP overclaim prevention + capture-integrity preflight (one-sided flow, snaplen, missing handshake/ACK, timestamps, SACK-aware classes).
3. VoIP/SIP/RTP deterministic pack (including cloud VoIP-over-TLS readiness).
4. Public evidence pack (sample reports, false-positive regression suite, "challenge this finding", threat model, release cadence).
5. Always-on `watch` service (ring buffer + auto-analyze rotated segments + cross-segment timeline).
6. Batch / compare / stats (`batch <dir>`, filtered pcap export, two-capture compare).
7. Modern TLS (QUIC Initial, PQ/session-ticket indicators, Decode As).
8. MCP parity (analyze_capture, progress, token/size caps, deterministic validation always).
9. Process attribution (ptcpdump/Stratoshark/ss/netstat ingest, capture vantage labels).
10. Learning mode (`teach`, `lab generate`) and doctor expansion.

---

## 6. Bottom line

SharkSleuth is **useful and trustworthy for single-capture deterministic triage and evidence-backed reporting**, and the practitioner round made it materially safer and more accurate. It is **not yet a daily driver for every engineer**: the remaining blockers are multi-capture correlation, session-aware lossless splitting at real multi-GB scale, domain packs (VoIP/routing/wireless/SOC), client-ready reporting, and proving the agentic mode with real LLM runs. The fastest path to "yes, daily" is: session-aware parallel mode → multi-capture cases → VoIP/routing packs → public evidence pack/benchmark → always-on watch.
