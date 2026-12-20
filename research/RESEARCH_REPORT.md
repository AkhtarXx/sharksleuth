# Agentic Wireshark

## Research report: how AI can automate Wireshark without missing packets or inventing answers

**Prepared:** 18 December 2026  
**Wireshark baseline:** 5.0.1 (current stable, released 16 Dec 2026); 4.6.11 (old stable)  
**Research inputs:** 10 parallel research agents; official Wireshark documentation and release notes; GitHub repositories; Reddit, Hacker News and practitioner write-ups; academic preprints from 2024–2026; current provider documentation. Full raw notes are in [`research/raw/`](research/raw/).

> **The short answer**
>
> Build a **local-first, Wireshark-native AI analyst** in which the LLM is the **lead investigator** and `tshark` / `dumpcap` are its **deterministic lab instruments**. Start with **one Lead Analyst + one independent Verifier**, **14 skills**, and **~15 typed tools** backed by a **coverage and evidence ledger**. Add more agents only when evaluations prove a specific bottleneck.
>
> "Do not miss a single point" is not achieved by giving an LLM a bigger prompt. It is achieved by running every defined deterministic check over every frame (or listing it as a gap), citing the exact frames and queries behind every finding, and having an independent Verifier re-run the evidence. **Engineer "no silent misses," not literal omniscience.**

**Contents:** [Executive brief](#executive-brief-your-questions-answered) · [1. Wireshark automation](#1-what-wireshark-can-actually-automate) · [2. Engineer pain points](#2-what-network-engineers-actually-struggle-with) · [3. Existing projects & gaps](#3-what-already-exists--and-what-is-still-missing) · [4. Recommended system](#4-recommended-system-agents-skills-tools-and-the-anti-miss-design) · [5. Worked examples](#5-worked-examples) · [6. Providers & subscriptions](#6-providers-and-subscriptions-what-actually-works) · [7. Cross-platform runtime](#7-running-it-everywhere-windows-linux-macos-remote-containers) · [8. Roadmap & decisions](#8-recommended-roadmap-and-decisions) · [Appendices](#appendix-a--research-roster-and-raw-notes)

---

## Executive brief: your questions answered

| Your question | What the research says |
|---|---|
| **Can Wireshark be automated?** | Yes — through the CLI. `tshark` dissects, filters, extracts, and computes statistics; `dumpcap` captures; `capinfos`, `editcap`, `mergecap`, `reordercap`, `dftest`, `text2pcap`, and optional `sharkd` handle file plumbing, validation, and stateful sessions. The Wireshark GUI has **no official scripting/automation API**, and Wireshark 5.0.1 has **no built-in AI assistant**. |
| **What do network engineers want automated?** | Turning a large, noisy capture into a **defensible root cause with frame-level evidence** — fast. The top pain points are large captures/performance, TLS decryption, misleading TCP labels, root-cause triage among noise, filter confusion, and privacy/trust. |
| **What already exists?** | A crowded, fast-moving ecosystem of MCP servers, AI workbenches, and research prototypes. The strongest open-source dedicated base is **Wireshark-MCP** (`bx33661`, 448★): 54 tools, DuckDB capture index, evidence anchors, case files, and a published evaluation. **Arkime** has native MCP for indexed enterprise captures. **PCAP Hunter**, **PcapAnalyzer**, and **TracePcap** are strong workbenches. **No open project closes the full loop.** |
| **How many agents do we need?** | **1 Lead Analyst + 1 Verifier** for v1; optional Report Writer; ephemeral specialists only when a measured bottleneck appears. Hard ceiling of **3 standing LLM agents** for v1. Capture, coverage accounting, query execution, evidence validation, and policy gates should be **deterministic services**, not agents. |
| **Which skills do we need?** | **14 skills** total; start with 7 for the MVP: `capture-intake`, `coverage-audit`, `tcp-health`, `dns-analysis`, `tls-decryption`, `slow-app-triage`, and `reporting`. Add HTTP/web, large-capture triage, capture setup, anomaly hunting, hypothesis testing, evidence verification, redaction, and protocol packs as evaluations demand. |
| **How do we avoid missing packets?** | Run every required deterministic check over **every frame or explicitly list it as a gap**; assign every frame to a slice or exclusion; make every finding cite frames, fields, and query IDs; re-run cited queries in a fresh-context Verifier; disclose encrypted, truncated, dropped, or undecoded traffic. Never write "no evidence of X" when X was only sampled or encrypted. |
| **What about subscriptions and providers?** | A subscription is **not** a general API key. For subscription users, ship as an **MCP server + skills inside their existing AI client** (Claude Code, Codex CLI, Cursor, VS Code, LM Studio, etc.) so the host handles login. For a standalone app, use API keys / OpenAI-compatible endpoints, optional official **Sign in with ChatGPT** for eligible open-source/local apps, or local Ollama/LM Studio. **Never** scrape cookies, session tokens, or CLI credential files. |
| **Windows, Linux, macOS?** | CLI-first. Use a privileged **capture broker** (`dumpcap`, Npcap on Windows, `dumpcap` capabilities/group on Linux, ChmodBPF on macOS) and unprivileged `tshark` analysis workers. Pin Wireshark 5.0.1/4.6.11; feature-detect older installs. |

**Recommended delivery shape:** an **MCP server + skill pack** that runs inside the AI client the user already trusts. No pcap-upload website, no credential handling, no new destination app. A thin standalone local UI can come later over the same engine.

---

## 1. What Wireshark can actually automate

### 1.1 The automation surface

Wireshark's CLI is the supported automation surface. All commands below were verified against the Wireshark 5.0.1 manual pages unless marked otherwise ([tshark(1)](https://www.wireshark.org/docs/man-pages/tshark.html), [man page index](https://www.wireshark.org/docs/man-pages/)).

| Tool | What it is for | Agent-relevant notes |
|---|---|---|
| **`tshark`** | Dissection, display filters, field extraction, statistics, stream following, object export | The workhorse. Use `-T fields -e ...` for compact data, `-T json --no-duplicate-keys --json-compact` for structured data, `-T ek` for NDJSON, `-z` for statistics. |
| **`dumpcap`** | Capture-only engine (no dissection) | Use for bounded live capture and ring buffers: `-i`, `-f` (BPF), `-w`, `-a`, `-b`, `-c`, `-B`. TShark and Wireshark also use `dumpcap` for live capture. |
| **`capinfos`** | Capture metadata and health report | First call on an unknown file: packet count, first/last timestamps, duration, order check, snaplen, encapsulation, hashes, DSB count. |
| **`editcap`** | Split, slice, trim, dedupe, convert, inject/extract TLS secrets, discard sensitive metadata | No display-filter option. Always write to a new working copy; never modify the original evidence. |
| **`mergecap`** | Merge captures chronologically | Mixed link types require pcapng. |
| **`reordercap`** | Sort frames by timestamp | Use when `capinfos -o` reports out-of-order frames. |
| **`dftest`** | Compile a display filter and print bytecode | Pre-validate model-generated filters before running them. |
| **`text2pcap`, `randpkt`** | Synthetic captures and fuzzing | Useful for regression tests and parser-robustness testing. |
| **`sharkd`** | JSON-RPC 2.0 daemon/console with stateful sessions | Optional. Current docs warn it must not be exposed to untrusted users; TCP is loopback-only. Prefer `tshark` for one-shot jobs. |
| **Wireshark GUI** | Interactive analysis | Start-up flags, Lua GUI plugins, and extcap exist, but there is no official export-to-stdout automation API. Use it for manual handoff (`wireshark -r file.pcapng -Y "..."`), not as an automation target. |
| **Lua / extcap** | Custom dissectors, capture interfaces | Executable code and a supply-chain surface. Pin, review, and sandbox third-party scripts. |

### 1.2 What Wireshark 5.0 adds that matters for an AI analyst

The 5.0 line is a meaningful upgrade for agentic work ([5.0.0 release notes](https://www.wireshark.org/docs/relnotes/wireshark-5.0.0.html)):

- **`--process-info[=basic|full]`** on `dumpcap`, `tshark`, and Wireshark records which local process sent or received each packet (PID, name, start time; `full` adds path, command line, parent, user). On Windows, Linux, and macOS, this enables "which application is generating this traffic?" — a common troubleshooting question. Treat `full` as sensitive; `editcap --discard-process-info` strips it before sharing.
- **`--json-compact`** removes indentation from `-T json` / `-T jsonraw` output, reducing size and improving speed — important for LLM context and token budgets.
- **`-z distribution,<fields>`** counts value distributions for up to four fields with an optional display filter — a useful deterministic anomaly/census primitive.
- **Zstandard compression** for capture files (`--compress zstd`), plus gzip/LZ4 support.
- **Sharkd Unix-domain sockets** on supported platforms (including Windows 10 1803+), with TCP restricted to loopback.
- **5.0.1** fixes numerous dissector/file-parser vulnerabilities. Pin **5.0.1** or **4.6.11**, not 5.0.0 or an old 4.4 build.

Older 4.6 installs are still common. Feature-detect rather than assuming: `--json-compact`, `--process-info`, `-z distribution`, `-z imsi`, `--sctp-split`, and `--print-timers` are 5.0-era options. `tshark -G fields` and `tshark -v` should be recorded in every case manifest.

### 1.3 The command cookbook an agent will live on

These are the core deterministic operations behind the skills described later. Keep the original capture read-only; write derived files to a case workspace.

```bash
# 1. Capture health and manifest (first call on any unknown file)
capinfos -TmQ -c -a -e -S -o -l -E -H -D -K capture.pcapng

# 2. Full-file census: protocol hierarchy, expert info, TCP conversations
tshark -n -q -r capture.pcapng -z io,phs -z expert -z conv,tcp

# 3. Bounded live capture with ring buffer (60 s max, five ~100 MB files)
dumpcap -i 3 -f "tcp port 443" -a duration:60 -b filesize:102400 -b files:5 -w cap.pcapng -q

# 4. Structured fields as CSV (explicit occurrence, quoting, header)
tshark -n -r capture.pcapng -Y "http.request" \
  -T fields -E header=y -E separator=, -E quote=d -E occurrence=f \
  -e frame.number -e frame.time_epoch -e ip.src -e ip.dst \
  -e http.request.method -e http.host -e http.request.uri

# 5. Strict compact JSON (5.0+), restricted to relevant protocol nodes
tshark -n -r capture.pcapng -Y "dns" -T json --no-duplicate-keys --json-compact \
  -j "dns ip udp"

# 6. Per-second traffic for one host, with the filter inside the -z spec
tshark -n -q -r capture.pcapng -z "io,stat,1,ip.addr==10.0.0.5"

# 7. Follow a TCP stream (index from -z conv,tcp; not a display filter)
tshark -n -q -r capture.pcapng -z "follow,tcp,ascii,17"

# 8. TLS decryption using a key log, without modifying the original
tshark -n -r capture.pcapng -o "tls.keylog_file:C:/keys/sslkeylog.txt" \
  -Y "tls.handshake.type == 1" -T fields -E header=y \
  -e frame.number -e tls.handshake.extensions_server_name -e tls.handshake.random

# 9. Make decryption self-contained in a working copy
editcap --inject-secrets tls,keys.txt capture.pcapng working-dsb.pcapng

# 10. Export HTTP objects to a fresh sandboxed directory (treat as untrusted)
tshark -n -q -r capture.pcapng --export-objects http,C:/cases/001/exported
```

Two more high-value patterns:

- **Filter validation:** `dftest 'tcp.port == 443 && tcp.flags.syn == 1'` and `tshark -G fields,<prefix>` before running a generated filter.
- **Decode non-standard ports:** `tshark -n -r capture.pcapng -d tcp.port==8080,http -Y "http.request" -T fields -e frame.number -e http.host -e http.request.uri`. Without this, a service on 8080 may have zero `http.*` fields.

### 1.4 Why Wireshark is hard to automate reliably

These are the traps that cause "the AI missed it" or, worse, "the AI confidently explained traffic that wasn't there."

**Two filter languages.** Capture filters (`-f`) use BPF (`tcp port 443`) and discard packets before they are saved; display filters (`-Y`) use Wireshark's field language (`tcp.port == 443`) and only hide packets. A filter that works in one is usually invalid in the other. BPF cannot see application fields, reassembled streams, or names; display filters cannot prevent packet drops on a busy link.

**Display-filter semantics that surprise people and models:**

- `ip.addr` and `tcp.port` match **either direction** and **every occurrence**, including addresses inside ICMP errors or tunnels. `ip.addr != 10.0.0.1` excludes non-IP packets and any packet with one matching occurrence; use `!(ip.addr == 10.0.0.1)` when the intent is "hide this host, keep ARP."
- For fields with multiple occurrences, `==` means "any occurrence equals" and `!=` means "all occurrences differ." The 3.6+ operators `===` (`all_eq`) and `!==` (`any_ne`) matter for precise analysis.
- `tcp.flags.syn` is *present* even when its value is 0; write `tcp.flags.syn == 1`.
- `http.request` matches plaintext HTTP/1.x only. HTTPS is `tls` until decrypted; after decryption HTTP/2 uses `http2.*` and HTTP/3 uses `http3.*`.
- `-z` statistics **ignore** a top-level `-Y`; each statistic needs its own embedded filter (e.g., `-z "expert,error,tcp"`).
- `-c` limits **packets read**, including packets later rejected by `-Y` — it is not "first N matching packets."
- `-2` two-pass analysis needs a seekable file; it cannot be used on live captures, pipes, or FIFOs. Generated fields such as `dns.response_in`, `dns.response_missing`, and `tcp.completeness` need `-2` to be reliable.
- `tcp.analysis.initial_rtt` is not populated when the handshake is missing or the capture is asymmetric; fall back to `tcp.analysis.ack_rtt` and per-stream deltas. `tcp.window_size_value == 0` also matches some RSTs, and a zero window can be benign (e.g., a slow printer).
- `http.time` is measured to the frame where Wireshark displays the response — the **last reassembled segment** when TCP reassembly is on. A loss recovery or zero-window stall can inflate `http.time` even when server think time is tiny; do not use it blindly as TTFB.
- For VoIP/RTP on dynamic ports, `-z rtp,streams` can return nothing unless the port is decoded first (e.g., `-d udp.port==40000,rtp`). The same "Decode As" issue applies to any non-standard port.

**Scale.** A single `tshark` process is effectively single-threaded. JSON and PDML are much larger and slower than `-T fields`; `-V` trees are enormous. A 5 GB pcap can take 10+ minutes to filter; an 80 GB pcapng may not open at all. Splitting with `editcap -c` and analyzing chunks is often mandatory, but splitting breaks cross-chunk TCP stream indices and TLS handshakes unless handled deliberately.

**Encryption.** TLS 1.3 needs per-session secrets (a key log or pcapng DSB), not the server's private key. Decryption requires the handshake to be present, matching key-log entries, and intact TCP reassembly. Missing or mismatched keys silently yield no `http.*` / `http2.*` fields. Key logs are highly sensitive. The agent must distinguish "no matching traffic" from "traffic exists but could not be decrypted."

**Partial captures and vantage point.** Wireshark's `tcp.analysis.*` flags are inferences from what the capture saw. A "spurious retransmission" may mean the capture point saw an ACK that never reached the sender; a "duplicate ACK" may be normal SACK behavior; a zero window may be a receiver application pause, not network loss. Captures that start mid-conversation lack handshakes and relative sequence context.

**Heuristics and version drift.** Port-based decoding, heuristic dissectors, and "Decode As" determine which fields exist. Traffic on port 8080 may not be decoded as HTTP. Field names and defaults change between versions; profiles, plugins, name resolution, and time zone affect output. Isolate configuration with `WIRESHARK_CONFIG_DIR`, `-C`, and `-o`, pass `-n` for reproducible/no-DNS runs, and pin the Wireshark version.

**JSON is not a flat table.** `-T json` wraps each packet in `_source.layers.<protocol>.<dotted.field>`; repeated keys become duplicate JSON keys unless `--no-duplicate-keys` is used; numeric values are often strings. `-T fields` omits absent fields as empty columns, aggregates multiple occurrences with commas by default, and can emit invalid UTF-8. On Windows, console dissection output may be UTF-16LE while piped output is UTF-8. A typed wrapper should normalize all of this before the model sees it.

**Parser attack surface.** Wireshark dissects untrusted bytes. The 5.0.1 release alone lists dozens of dissector and file-parser fixes. Run a patched version, analyze as a low-privilege user, and treat exported objects as hostile.

### 1.5 Design rule: typed tools, not a raw shell

The model should never get a single `run_tshark(args)` tool with arbitrary paths and flags. Give it a small set of typed operations (`capture_inspect`, `stats_census`, `field_extract`, `frame_inspect`, `follow_stream`, `filter_validate`, etc.) that:

- build argv arrays without a shell;
- validate filters with `dftest` and field names against `tshark -G fields`;
- restrict captures to allowlisted directories and write only to a case workspace;
- cap rows, bytes, runtime, and token output, returning `matched`, `returned`, `truncated`, and `next_cursor`;
- log every call with tool version, argv, exit code, timing, and result hash;
- label packet-derived text as untrusted data.

This is the difference between a demo that works on a clean sample and a tool a network engineer will trust with a customer capture.

---

## 2. What network engineers actually struggle with

### 2.1 How we listened

One research stream surfaced roughly 70 Reddit threads and produced **18 evidence cards + 24 supporting threads** across r/wireshark, r/networking, r/netsec, r/sysadmin, r/cybersecurity, r/CyberSecurityAdvice, r/AskNetsec, r/Cisco, r/VOIP, r/homelab, and adjacent communities. A second stream focused specifically on AI + Wireshark discussions and carded **20** items from Reddit, Hacker News, SharkFest, vendor tests, and practitioner blogs. Raw notes: [`03-reddit-pain-points.md`](research/raw/03-reddit-pain-points.md) and [`04-ai-wireshark-community.md`](research/raw/04-ai-wireshark-community.md).

**Limitations.** Direct Reddit pages and JSON endpoints returned 403 to our fetches; quotes were recovered from search-indexed snapshots and the PullPush archive API. Deep comment trees are partial, dates are sometimes relative, and this is a convenience sample, not a census. Frequency and intensity rankings are qualitative coding, not statistical measurements.

### 2.2 Pain ranking

| Priority | Theme | Threads (approx.) | Intensity (1–5) | What it looks like |
|---|---|---|---|---|
| 1 | Root-cause triage among noise; "prove it's not the network" | 11 | 4.5 | Vendor blames the network; analyst needs frame evidence to point to client, server, or path. |
| 2 | Large captures, performance, multi-file scale | 10 | 5 | 5 GB pcap takes 10+ minutes per filter; 80 GB file won't open; hundreds of pcaps >1 TB. |
| 3 | TLS / encrypted traffic | 10 | 5 | `SSLKEYLOGFILE` configured but still ciphertext; split files stop decrypting; no handshake in capture. |
| 4 | TCP retransmissions, dup ACKs, latency attribution | 9 | 5 | Red rows trigger days of investigation; SACK, delayed ACK, capture point, and receiver windows are misread. |
| 5 | Filter and display-filter difficulty | 16 | 3 | BPF vs display syntax, negation semantics, non-filterable Info column, no single "all errors" filter. |
| 6 | Reporting, exporting, tshark scripting | 8 | 3.5 | Manual GUI export to CSV/XML; combining fields and payload; synthesizing hundreds of captures into one report. |
| 7 | Capture permissions, interfaces, setup | 10 | 3.5 | `dumpcap` permission denied, AppArmor, Npcap, missing interfaces. |
| 8 | Live monitoring / always-on capture | 6 | 4.5 | Intermittent failure; capture stops or wasn't running when the problem happened. |
| 9 | Remote capture | 8 | 4 | Remote HMI/switch link; SSH/sudo/sshdump friction; SPAN capacity and duplicate packets. |
| 10 | Wireless (monitor mode, WPA decryption) | 9 | 4 | Monitor mode captures zero packets; wrong channel; WPA key setup. |
| 11 | VoIP / RTP analysis | 7 | 4.5 | One-way audio; RTP stream analysis confusing; multi-hop captures. |
| 12 | Learning curve / "where do I start?" | 8 | 3 | "Open Wireshark, scroll, scroll, scroll, shrug, and close Wireshark." |
| 13 | AI / automation demand | 8 | demand | "Is there a way to have pcaps analyzed automatically (AI based)?" |
| 14 | Privacy / security of captures and AI tools | 5 | 3 | "Real chance that you will leak customer secrets to the world." |
| 15 | Cost / licensing | 4 | 2 | Wireshark is free; commercial always-on platforms are not. Willingness to pay tracks time saved. |

### 2.3 The top pains, in practitioners' own words

**1. Large captures turn minutes into hours — and sometimes cannot be opened at all.**

- A 5 GB pcap on an i9-13900K with DDR5 and NVMe still took **"10+ minutes to apply a filter"**, and tshark on Linux behaved similarly ([r/wireshark, 2023](https://www.reddit.com/r/wireshark/comments/127oyls/whats_the_primary_bottleneck_of_parsing_through/)).
- An 80 GB pcapng had to be split because Wireshark could not open it; only the first split decrypted TLS, and live tshark died with a GLib out-of-memory error ([r/wireshark, 2025](https://www.reddit.com/r/wireshark/comments/1m2dknm/advanced_question_tls_decryption_only_shows/)).
- A network team needed per-stream TCP stats from **hundreds of pcaps totaling over 1 TB** synthesized into one report, without merging them ([r/networking, 2020](https://www.reddit.com/r/networking/comments/fq8b9p/analyzing_multiple_large_pcaps_without_merging/)).
- In 2026, an analyst still asked: **"What's your fastest way to detect packet loss / latency from a pcap? I feel like I'm still too slow"** ([r/wireshark, 2026](https://www.reddit.com/r/wireshark/comments/1sjx2mx/whats_your_fastest_way_to_detect_packet_loss/)).

**Implication:** scale-aware execution is a requirement, not an optimization. The agent needs capture metadata first, chunking/indexing, bounded queries, and a way to synthesize results without pretending it read every payload byte.

**2. TLS decryption is where "just follow the tutorial" fails.**

- A user set `SSLKEYLOGFILE`, rebooted, browsed, loaded the key log into Wireshark, and still saw ciphertext. Replies explained the prerequisites: the capture must include the initial handshake, the key log must contain a matching Client Random, and TLS 1.3 uses per-session keys ([r/networking, 2023](https://www.reddit.com/r/networking/comments/13pkyia/wireshark_doesnt_decrypt_https_traffic/)).
- A 2025 thread described the same failure with Firefox and TLS 1.2, despite keys being written ([r/wireshark](https://www.reddit.com/r/wireshark/comments/1mp0uv0/how_to_decrypt_https_traffic_from_firefox_in/)).
- In the 80 GB split-capture case, re-injecting the same key log into later files failed; the analyst wrote: **"I've been racking my brains on this one for weeks"** ([r/wireshark, 2025](https://www.reddit.com/r/wireshark/comments/1m2dknm/advanced_question_tls_decryption_only_shows/)).

**Implication:** TLS should be a **guided readiness workflow**: check handshake presence, key-log entries, Client Random match, TLS version, and per-file key injection; then say plainly *"cannot decrypt because…"* instead of returning empty HTTP results.

**3. Wireshark's TCP labels are hints, not verdicts — and even experts get stuck.**

- A 2020 thread opens: **"This seems to be an endlessly complex topic… when faced in front of a packet capture with many retransmits I often find myself scratching my head"** ([r/networking](https://www.reddit.com/r/networking/comments/h0yemd/how_do_you_diagnose_retransmits_in_a_pcap/)).
- A 2021 investigation ran for a week with three-point captures; delayed ACKs coincided with server retransmits, and a workaround mitigated without explaining the cause: **"Hopefully someone can help, this is a true headache…"** ([r/networking](https://www.reddit.com/r/networking/comments/ph55x3/tcp_retransmits_and_wierd_acking_bottlenecking_wo/)).
- In 2026, a user was told their "spurious retransmissions" and "Dup ACKs" might be normal SACKing or even a Wireshark bug ([r/networking](https://www.reddit.com/r/networking/comments/ibnfa3/tcp_spurious_retransmission_and_tcp_dup_ack_over/)). Another 2026 thread had responders correcting each other about whether an ACK seen in the pcap was actually delivered ([r/networking](https://www.reddit.com/r/networking/comments/1qrguim/what_may_cause_tcp_spurious_retransmission_and/)).

**Implication:** the agent must check alternatives (SACK, delayed ACK, capture point, receiver window, missing handshake) and explain the evidence. It should never just paraphrase red rows as "the network is dropping packets."

**4. The real job is often "prove where the problem is — or isn't."**

- A sysadmin thread summarized the dynamic: **"The network is guilty until proven innocent."** The top advice was to capture while the app is slow and inspect what it waits on ([r/sysadmin, 2021](https://www.reddit.com/r/sysadmin/comments/oulusf/clientserver_app_is_slow_vendor_support_blames_my/)).
- A 2024 sysadmin thread described an intermittent failure: by the time the vendor asked for logs, the capture had stopped and the moment was lost. **"When we don't have the log for that specific moment the vendor immediately defaults to it's the network"** ([r/sysadmin](https://www.reddit.com/r/sysadmin/comments/1gqkfic/wireshark_alternatives/)).
- In a 2025 r/networking thread, the top-voted answer to "is there a tool that flags problems in pcaps?" was a mix of tshark stats recipes and a warning: **"I would not recommend copying and pasting a Wireshark trace into ChatGPT or other online AI tool. There is a real chance that you will leak customer secrets to the world"** ([r/networking](https://www.reddit.com/r/networking/comments/1otn6sd/pcap_files_analyze/)).

**Implication:** output must be **evidence-grade**: frame numbers, timestamps, streams, filters, and a vendor-ready report. "No fault found" and "insufficient evidence" must be first-class outcomes.

**5. Filters are the most frequent friction point.**

- A user wanted "all errors" in one filter; replies explained that "error" is vague and pointed to Expert Info ([r/wireshark, 2023](https://www.reddit.com/r/wireshark/comments/10j2vge/display_filter_all_errors/)).
- A BGP user tried `bgp contains OPEN` and learned the Info column is not display-filterable ([r/wireshark](https://www.reddit.com/r/wireshark/comments/mc79vi/bgp_message_display_filters/)).
- A SYN display filter could not be reused as a capture filter; responders re-explained BPF vs. display syntax ([r/wireshark, 2024](https://www.reddit.com/r/wireshark/comments/1b0z8h4/filtering_wireshark_capture_to_show_only_forward/)).
- `ip.addr` and `!ip.addr` confusion recurs ([r/wireshark, 2021](https://www.reddit.com/r/wireshark/comments/r6kj12/trouble_with_ipaddr_filter/)).

**Implication:** natural-language → **validated** filter (compiled, tested, explained, with capture-vs-display warnings) is the clearest low-risk wedge for an AI assistant.

**6. Privacy is the #1 trust gate — and "AI slop" is the #1 credibility risk.**

- A 2025 blue-team learner wanted to hand a pcap to a chatbot but worried about sensitive data, malware, and prompt injection, and looked at local models instead ([r/CyberSecurityAdvice](https://www.reddit.com/r/CyberSecurityAdvice/comments/1jcxb6r/using_ai_chatbots_for_cybersecurity_workflow/)).
- A 2026 SOC thread asked how to use AI on logs without leaking usernames, internal IPs, or credentials ([r/AskNetsec](https://www.reddit.com/r/AskNetsec/comments/1y3rtlj/how_do_you_use_ai_on_logs_without_leaking/)).
- Reaction to "AI agent for Wireshark" products is skeptical: comments call out **"AI slop"**, **"LLM wrapper"**, privacy risk, and **"why does this need AI?"** ([r/wireshark, 2026](https://www.reddit.com/r/wireshark/comments/1ssjay2/how_does_the_community_feel_about_aiassisted/)).

**Implication:** local-first defaults, explicit egress, redaction, read-only tools, and a visible audit trail are table stakes. Selling autonomy before trust will backfire.

### 2.4 What practitioners actually want automated

These jobs-to-be-done are paraphrased from the carded threads (full list in [`03-reddit-pain-points.md`](research/raw/03-reddit-pain-points.md)):

1. "When I have a pcap and a vague symptom (slow, drops, one-way audio), tell me where to start and what is abnormal — fast."
2. "When a capture is huge or split across files, analyze it without crashing my machine or waiting 10+ minutes per filter."
3. "When someone says the network is slow, give me frame-level evidence pointing to network, server, client, or vendor."
4. "When I describe traffic in plain English, give me a correct display filter and tshark command, and explain how it differs from a capture filter."
5. "When traffic is encrypted, tell me whether it can be decrypted, help me configure keys, and decrypt across rotated captures."
6. "When the problem is intermittent, capture continuously in the background so the failure moment is not lost."
7. "When the target is remote or cloud-hosted, capture there without travel or sshdump/sudo fights."
8. "When I must hand something to a vendor or manager, export the right frames/fields and a clean report."
9. "When I'm on Linux, macOS, Windows, or Docker, get permissions and interfaces working without trial and error."
10. "When I'm learning, explain what I'm seeing instead of dumping filters; when I use AI, keep my captures local or redacted."

### 2.5 What they do not want

- **A pcap-upload website that ships confidential traffic to the cloud.** Repeated objections across Reddit, Hacker News, and practitioner tests.
- **An LLM that reads raw packets and guesses.** The community has converged on: *"the deterministic engine has to do the actual detection first"* ([r/networking, 2026](https://www.reddit.com/r/networking/comments/1wcwab0/ai_assisted_pcap_analysis/)).
- **A "whole platform" when they asked for an assistant.** A commenter on an AI capture-analysis project pushed back: *"a whole ass platform, not an assistant"* ([r/wireshark, 2026](https://www.reddit.com/r/wireshark/comments/1ssjay2/how_does_the_community_feel_about_aiassisted/)).
- **Overconfident summaries with no frames.** Practitioners repeatedly say the final RCA still needs a human and that a valid filter matching nothing looks exactly like "the traffic isn't there."
- **Another silo.** They already live in Wireshark, Claude Code, Codex, Cursor, VS Code, or LM Studio; an MCP/Skill that fits their workflow is preferred to a separate destination app.

### 2.6 What the AI-specific discussions add

The AI-focused stream found a striking split:

- **Scoped captures + capable models produce real wins.** A network engineer gave Claude a Meraki pcap; it identified a camera sending DHCP requests with no acknowledgements and missing ARP entries, then suggested router-specific steps: *"I was shocked at how good of a job it did"* (score 53, [r/networking, 2026](https://www.reddit.com/r/networking/comments/1wcwab0/ai_assisted_pcap_analysis/)). Another user reported a 2 GB capture where the model flagged a multicast flood and Kerberos-breaking clock drift.
- **Raw pcap uploads and "find the problem" prompts fail in predictable ways.** In a 107-packet test across assistants, GPT reportedly hallucinated a NASDAQ transaction and missed a 132-second delay; Copilot needed CSV and misread timestamps; a 20-frame cap and a 250-frame cap showed how quickly context runs out. Local 7B models generated random IPs in another test.
- **The failure modes are consistent:** raw pcap ingestion is unreliable; context blows up (a few MB of pcap can expand to millions of tokens); models invent fields (`http.status`) or mix capture/display syntax; valid filters that match nothing create **silent wrong answers**; LLM self-confidence is uncalibrated; wrappers without deterministic detection produce "cursory" summaries.
- **Wishes:** on-prem large-capture agent that samples/filters itself; exact frame citations; filter validation (`tshark -Y` / `dftest`) and never auto-apply; bounded typed tools with an audit log; falsification/verification loop; reusable runbooks; "explain this conversation" mode; and distribution as an MCP/Skill inside the agent users already trust.

**The consensus architecture is already visible in the community:** deterministic decoder first, LLM as orchestrator and explainer, human validates the final RCA. Our recommendation aligns with that consensus and adds the missing engineering: coverage accounting and independent verification.

---

## 3. What already exists — and what is still missing

### 3.1 Four layers of the ecosystem

The AI + packet-analysis field has consolidated into four layers ([`02-existing-projects.md`](research/raw/02-existing-projects.md), [`10-academic-commercial-landscape.md`](research/raw/10-academic-commercial-landscape.md)):

1. **MCP wrappers around `tshark` / `sharkd`** — dozens of repositories, mostly thin and short-lived. Some are polished; some are stale or unsafe.
2. **AI-assisted workbenches** — deterministic detection pipelines plus an LLM for chat, triage, or reports (PCAP Hunter, PcapAnalyzer, TracePcap).
3. **Platform-native MCP endpoints** — capture/index platforms exposing their data to agents (Arkime 6.7+, Kubeshark, Endace).
4. **Research prototypes and benchmarks** — fixed-filter auditable pipelines, evidence reconciliation, large-scale agent traces, lossy-but-compact packet representations.

Wireshark itself (5.0.1) still has **no built-in AI assistant**. All AI is bolted on around `tshark`, `sharkd`, Lua/Qt plugins, or separate applications.

### 3.2 The most relevant projects

Stars and last-push dates are point-in-time snapshots from GitHub on **18 December 2026**. Feature claims come from READMEs/docs/source inspection and are attributed to their authors; we did not runtime-test every project.

| Project | What it is | Standout strengths | Main gaps |
|---|---|---|---|
| **Wireshark-MCP** (`bx33661`) — 448★, last push 17 Dec 2026, MIT | MCP server over `tshark` and the Wireshark suite; optional DuckDB capture index; no embedded LLM | 54 tools; evidence anchors with stable finding IDs and reproduce commands; case files; path allowlists; published 20-scenario agent evaluation; active | Single maintainer; benchmarks self-published; on a small-model run, MCP+skill passed 73% and DNS-tunnel / SYN-scan scenarios were 0/6; long index builds not MCP Tasks; HTTP mode has no auth; **CVE-2026-43901** (pcap prompt-injection → arbitrary file write) affected ≤1.1.5, with an advisory/README discrepancy — verify version and restrict profiles/dirs |
| **Arkime 6.7+** — 7,621★, Apache-2.0 | Mature capture/index platform with native `POST /mcp`, off by default | Scales to large indexed capture estates; RBAC; per-user permission checks and forced search expressions; session search/aggregation and Cont3xt enrichment; results link back to Viewer | Session/metadata search, not a raw-packet reasoning agent; requires an Arkime/OpenSearch deployment; no investigation/case/claim-verification layer |
| **PCAP Hunter** (`ninedter`) — 183★, MIT | SOC/DFIR workbench; Zeek + TShark pipeline; optional LLM reports; case-scoped REST + stdio MCP | Strongest open-source governance: expiring case keys, permissions, per-job network-less containers, signed cursors, immutable snapshots, fail-closed audit, STIX/ATT&CK/PDF reports | Heavy Docker build; single-host local deployment; MCP capture submission ~1 MiB Base64; LLM mainly narrates rather than drives the investigation |
| **PcapAnalyzer** (`sebaandrada-cell`) — 263★, Apache-2.0 | Detector suite (README: 58 detectors) + optional Anthropic tool-use chat + local MCP | Broad troubleshooting coverage (TCP/DNS/DHCP/ARP/TLS/QUIC/Kerberos/SMB/voice/Wi-Fi); local-first privacy; packet citations; CLI/UI/MCP | Anthropic-only AI; beta; browser-side case store; detector breadth claims not independently verified; no live capture emphasis |
| **TracePcap** (`NotYuSheng`) — 71★, AGPL-3.0 | Java/React/Postgres/MinIO forensics workbench; local/LAN OpenAI-compatible LLM chat with 10 read-only tools | Strong device discovery/network map/change tracking; bounded chat (6 rounds/12 tool calls); validates Wireshark filters; labels tool output as untrusted; local-only model stance | Resource-heavy multi-container stack; 327 MB default cap; 46 open issues; no MCP; Windows via Docker only |
| **WireMCP** (`0xKoda`) — 612★, MIT, last push Jul 2025 | The most-starred simple `tshark` MCP server; 7 tools | Easy setup; live capture; URLhaus checks; credential extraction | Stale; source inspection shows shell-interpolated commands, CWD temp files, silent 720k-character truncation, no pagination/path allowlist. **Popularity is not quality.** |
| **SharkMCP** (`weirdmachine64`) — 78★, MIT | MCP over `sharkd` JSON-RPC, one daemon per pcap | Deep protocol/tap coverage: streams, VoIP/RTP, export objects, conversations, expert info, filter validation | Effectively a one-day project/stale; no live capture, index, case, or path sandbox; arbitrary `tap` escape hatch; `sharkd` version coupling |
| **mcp-wireshark** (`khuynh22`) — 73★, MIT | Installable Python MCP server; 14 tools (12 read / 2 write) | Clean read/write annotations, safe subprocess handling, path checks, sane caps (5 min/10k packets), IEC 61850 niche | 10k-packet cap per call; no index, case, evidence anchors, or multi-capture analysis |
| **Wire-Orchestrator** (`marvaToojiro`) — very new, 0★ | Wireshark 5.0/4.6 Qt assistant panel + Rust MCP helper | 21 tools, 34 skills, 6 read-only subagents; multi-provider; secret redaction; Ask/Changes/All permissions; loopback + session secret | Unproven; tiny project; closest "agent inside Wireshark" design but no track record |
| **NESG demo / arXiv 2612.24427** — research prototype | Open WebUI → FastAPI proxy → Hermes Agent → Ollama; fixed-filter MCP views | Clean audit pattern: model never sees raw bytes/paths; server logs every view/filter/paging; clear threat model | Demo: 4 protocol views, one Nmap capture, 5 questions; 3 correct / 1 partial / 1 wrong; 72B local model on a DGX Spark |
| **Agentic PCAP** (`maureille`) — benchmark | OpenCode agent + TShark/tcpdump/shell over 44 PCAPs × 6 prompts × 18 configs | 4,752 logged investigations; tests background traffic; full trajectories | Benchmark only; synthetic scans/floods; unrestricted shell; no MCP/live-capture/UI evaluation |

**Also notable:** **Kx96xx/tshark-mcp** (2★, read-only, allowlisted, bounded, explicit `untrusted_text_fields`, 63 tools; excellent safety reference though very new), **nlink-jp/pcap-analyzer-mcp** (1★, digest-pinned tshark in a network-less, read-only container; nonce-fenced payloads; exact `matched` counts; best trust-boundary reference), **SharkBot** (103★, Lua plugin + browser companion, rule-based by default with opt-in AI), **PCAP Lens** (VS Code viewer with a Copilot agent and read-only MCP), **AWS PCAP Analyzer MCP** (46 tools, local or AWS AgentCore deployment), **Kubeshark** (12k★, Kubernetes observability with MCP and AI skills), and **PCAP-LM** (lossy compact "PacketGlyphs" with frame pointers; see below).

### 3.3 Commercial and academic signal

**Commercial tools are shipping, but mostly in silos.**

- **Cisco Meraki AI Packet Analyzer** (Early Access 2026; GA 2026-05-28) auto-captures failed client connections, uploads them to Meraki's AI cloud, and returns a visual timeline plus plain-English root cause and remediation. Strong proof of demand; Meraki-only and cloud-upload.
- **PacketSafari** markets deterministic packet processing with bounded tools, preliminary vs. verified reports, and frame/filter citations; closed and cloud/on-prem enterprise pricing.
- **Selector Packet Copilot**, **PcapAI**, **PacketSnitch**, **NetNerve**, and **SharkAI** offer upload/desktop pcap analysis with LLM summaries, Suricata/nDPI enrichment, or MITRE mapping; most are cloud-upload, proprietary, single-capture, or early-stage.
- Enterprise suites (NETSCOUT nGenius Copilot, Riverbed NPM 360, Endace MCP, Gigamon, NetBrain, Forward Networks, ThousandEyes, Kentik, Aviz, IP Fabric) have AI copilots and MCP endpoints, but they are bound to their own telemetry, appliances, or topology models — not a Wireshark-native, provider-agnostic packet analyst.
- **No commercial or open-source product we found closes the full loop** of: large-capture indexing + bounded multi-step investigation + claim-level verification + live capture + cross-platform deployment + provider flexibility + independent evaluation.

**Academic research is ahead of products on trust and evaluation.**

| Work | What it found | Why it matters for us |
|---|---|---|
| **PROBE** (arXiv:2606.06871, Jun 2026) — 104 capture-reviewer pairs, 87 enterprise Wi-Fi captures | Single-pass LLM missed critical frames in **35%** of cases; naive majority voting degraded weighted evidence F1 from 0.912 to **0.842**; **evidence-grounded reconciliation** reached **0.957 F1** with **96% auto-accept**; LLM self-confidence was uninformative (71% reported exactly 0.95); full pipeline cost ~$0.48/capture | **The reconciler/verifier is the decisive quality lever**, not more agents or self-consistency voting. Reconcile claims against the source evidence. |
| **Auditable Packet Evidence with an Agentic LLM** (arXiv:2612.24427, 15 Dec 2026) | On-prem Open WebUI → OpenAI-compatible proxy → Hermes Agent → Ollama + fixed-filter MCP tools. 5/5 correct views chosen; **3 correct, 1 partial, 1 wrong**; errors were reasoning, not filtering; server-side independent audit log | Correct tools are necessary but not sufficient. Keep the model away from raw bytes/filters; log tool calls independently; test reasoning. |
| **Do LLMs Understand Network Traces?** (arXiv:2611.22575, Nov 2026) | Protocol filtering cut prompt length by ~58–64% and generally improved answer quality | Narrow protocol views beat raw dumps. |
| **PCAP-LM** (arXiv:2607.28100, Jul 2026; APNIC blog Nov 2026) | Flow-centric "PacketGlyphs" ~**812× smaller** than `tshark -V`; QA 99.3% vs 51.0% for a token-matched prefix; but **~24% false negatives on TCP retransmissions in its TLS corpus**; side-index points back to original frames | Compact representations are powerful but lossy. Always keep a lossless path back to exact frames, and measure what the summary hides. |
| **SADE** (arXiv:2605.04530, May 2026) | Phase-gated troubleshooting policy + routed fault-family skills: **+37 pp** root-cause F1 over ReAct on 523 held-out NIKA incidents; **22 pp from the policy alone** | Explicit diagnostic procedure beats free-form ReAct. Encode the playbook in skills. |
| **FaulT-Bench** (arXiv:2608.27021, Aug 2026) | Agents over-diagnose healthy networks and handle confidently wrong tickets about as well as accurate ones | "No fault" / "insufficient evidence" must be first-class, tested outcomes. |
| **NetInjectBench** (arXiv:2607.10490, Jul 2026) | Indirect prompt injection via tickets/alerts/logs: naive execution led to **82.5% unsafe tool actions**; prompt-only defenses left 10–26% unsafe; a metadata-aware policy gate achieved 0/240 unsafe with 99.17% usefulness | Prompt instructions are not a security boundary. Enforce capabilities in code. |
| **Industrial multi-agent RCA study** (arXiv:2609.21843, 2026) | No consistent quality advantage for orchestrated multi-agent RCA over a single agent; single agent faster and cheaper across 120 repeated runs | More agents are not automatically better. Start with one strong analyst + verifier. |
| **Agentic PCAP** benchmark | 4,752 investigations across 44 PCAPs and 18 model configs | Evaluation infrastructure exists; a product needs its own regression suite. |

### 3.4 The seven gaps we can own

1. **Claim-level verification.** Only a few projects approach auditability, and none automatically checks that prose claims match cited frames and numbers. PROBE and the NESG demo show why this matters.
2. **Large captures without silent loss.** Some projects index or compress; most wrappers dump JSON or truncate silently. Missing: a standard overview → drill-down contract that always reports `matched`, `returned`, `omitted`, and links summaries back to original frames.
3. **Live capture with agent-safe stopping rules.** Wrappers expose live capture with simplistic caps; detection workbenches are mostly offline. No open project offers agent-driven capture → triage → targeted re-capture with ring buffers, quotas, and evidence retention.
4. **Multi-step investigation and falsification.** Most tools are single-shot. Few record hypotheses, contradictory evidence, ruled-out alternatives, and abstentions.
5. **Provider flexibility with privacy.** MCP servers inherit any client model, but workbenches vary: Anthropic-only, local-only, or cloud-only. No shared egress manifest/redaction standard.
6. **Security against hostile captures and agents.** Strong examples exist (PCAP Hunter job isolation, Arkime RBAC, Wireshark-MCP allowlists, nlink-jp containers), but the long tail uses string-built shell commands, arbitrary paths, no auth, or raw HTTP.
7. **Cross-platform experience and independent evaluation.** The best workbenches are Docker-heavy or Linux-oriented; the best MCP servers are Python but vary in Windows/macOS polish. Evaluation evidence is fragmented and often self-published.

**White space:** an open, local-first, provider-agnostic, Wireshark-native **evidence engine with an LLM orchestrator** — not another cloud pcap-summary toy and not another topology/flow copilot.

---

## 4. Recommended system: agents, skills, tools, and the anti-miss design

### 4.1 How many agents do we actually need?

**Recommendation: one Lead Analyst + one independent Verifier for v1; optional Report Writer; ephemeral specialists only on defined triggers; hard ceiling of three standing LLM agents.**

| Role | Type | When active | Responsibilities | Not responsible for |
|---|---|---|---|---|
| **Lead Analyst** | LLM agent | Always | Intake, scope, plan, skill selection, typed tool calls, hypotheses, synthesis; sole user-facing agent | Raw shell, coverage accounting, self-approval |
| **Verifier** | LLM, fresh context, read-only | Any conclusion someone will act on; always for incident/forensic/security reports | Audit findings against evidence, coverage, checklists, and alternatives; return `pass`, `reject`, or `unresolved` with reasons | New findings, editing evidence, running active actions |
| **Report Writer** | LLM, optional | Long or multi-audience deliverables, once evals justify it | Turn verified findings into audience-appropriate prose; no new facts or queries | Truth, severity, uncited claims |
| **Ephemeral Specialist** | LLM worker-as-tool, optional | Only on defined triggers (e.g., independent capture chunks, a narrow protocol question); max 2–4 concurrent | Bounded question in, artifact + structured summary out | Root-cause synthesis, verification, approvals, user contact |

**Deterministic services, not agents:**

- **Capture Controller / Broker** — authorization, hashing, manifest, `dumpcap`/`tshark` capture with validated arguments.
- **Census & Coverage Engine** — full-file statistics, coverage ledger, slice/frame reconciliation.
- **Query Runner & Artifact Store** — allowlisted argv, timeouts, pagination, hashing, audit log.
- **Evidence Validator** — re-runs cited queries; checks frames, fields, counts, and claim/citation consistency.
- **Policy & Approval Gate** — action tiers, budgets, egress rules, human approval.
- **Report Renderer** — template + schema + coverage statement.

**Why this roster and not 10 protocol agents?**

- Packet analysis is **evidence-coupled**: conclusions depend on shared frame numbers, stream IDs, coverage counts, and evolving hypotheses. Splitting TCP, TLS, DNS, and app analysis across standing agents duplicates queries, fragments context, and creates provenance disputes.
- Anthropic's multi-agent research system used roughly **15× the tokens of chat** and fit breadth-first research; it is a poor fit for tightly coupled shared-context work. Anthropic, OpenAI, and LangChain all recommend starting simple and maximizing a single agent before adding agents.
- A 2026 industrial study found **no consistent quality gain** from orchestrated multi-agent RCA and higher cost/latency.
- PROBE showed that **reconciliation against source evidence** — a verifier function — is the decisive quality lever (0.957 vs. 0.912 F1; 96% auto-accept), while naive voting degraded quality.
- The NESG demo showed that even with correct tools, an LLM made **reasoning errors**; a fresh-context verifier is the direct mitigation.
- Wireshark-MCP's own small-model evaluation suggests **skills matter**: MCP + skill 73% vs. MCP alone 65% vs. native CLI + skill 57% (self-published, 2 runs, 20 scenarios). Encode expertise as skills, not as extra agent personas.

**When to add agents later:** if active tools exceed roughly 20 and routing errors rise, if captures are split into genuinely independent chunks/protocol questions, or if evals show attention/context failures. Specialists should receive a structured brief and return artifacts; they should not synthesize the final answer or verify themselves.

### 4.2 Reference architecture

```mermaid
flowchart TB
    U[User / operator] --> H[Host orchestrator<br/>policy, budgets, approvals, tracing]
    H --> L[Lead Analyst<br/>LLM + skills]
    H --> V[Verifier<br/>fresh context, read-only]
    H -. optional .-> W[Report Writer<br/>no new facts]
    L --> S[Skill library<br/>SKILL.md + scripts + references]
    L --> G[Typed tool gateway / MCP<br/>allowlist, argv builder, timeouts, pagination]
    V --> G
    L -. optional .-> E[Ephemeral specialists<br/>bounded tasks, artifacts only]
    E --> G
    G -->|read-only| T[Wireshark toolchain<br/>dumpcap, capinfos, tshark, editcap]
    G -->|active / high-impact| P{Approval gate}
    P <--> U
    P -->|approved| T
    P -->|denied| H
    C[(Raw captures<br/>read-only)] --> T
    T --> A[(Case workspace<br/>manifest, coverage and query ledgers,<br/>slices, findings, evidence)]
    G --> A
    L --> A
    V --> A
    A --> R[Report renderer<br/>template + schema + coverage statement]
    W --> R
    L --> R
```

**Two ways to ship the same engine:**

1. **Inside the user's existing AI client (MVP):** the typed gateway is exposed as an **MCP server** plus a **skill pack**. Claude Code, Codex CLI, Cursor, VS Code Copilot, LM Studio, and other MCP hosts bring the model, login, and chat UI. The user's subscription stays with the host; we never handle credentials.
2. **Standalone local app (later):** the same engine with provider adapters (OpenAI-compatible Chat Completions/Responses, Anthropic Messages, local Ollama/LM Studio/vLLM, LiteLLM/OpenRouter gateway) and a thin local UI.

**Case workspace is the source of truth**, not the chat context:

```
case-001/
  manifest.json        # capture hash, packet count, time range, snaplen, interfaces, tool versions
  coverage.json        # every required check, frame ranges, status, gaps
  queries.jsonl        # every tool call: argv, exit code, timing, result hash, actor
  slices/              # chunked working copies (if any)
  raw/                 # raw tool outputs (never all loaded into the model)
  findings.json        # claim, frames, streams, fields, query IDs, status, confidence
  evidence/            # excerpts, hashes, exported objects metadata
  report/              # rendered Markdown/HTML/JSON
```

The model's context holds only the plan/checklist, compact census, open hypotheses, verified findings, and gaps. Everything else is loaded on demand by ID.

### 4.3 The 14 skills

A **skill** is a folder with `SKILL.md` (metadata + procedure), optional `scripts/` for fragile tshark pipelines, `reference/` for field maps/filters/checklists, and `examples/` with expected outputs. Metadata loads first; the body loads only when relevant (progressive disclosure). Keep `SKILL.md` under 500 lines and put deterministic code in scripts the agent runs without reading their source.

| # | Skill | MVP? | Inputs → outputs | Key tools / checks |
|---|---|---|---|---|
| 1 | `capture-intake` | ✅ | Capture(s), question, authorization → manifest, scope, handling rules | `capinfos -H -c -a -e -u -l -I -o`, `tshark -v`, schema |
| 2 | `coverage-audit` | ✅ | Manifest + capture → reconciled counts, coverage ledger, gaps | `-z io,phs`, `-z expert`, `-z conv,tcp/udp/ip`, `_ws.expert.*`, `tcp.completeness*` |
| 3 | `tcp-health` | ✅ | Capture + scope → retransmits, dup ACKs, OOO, zero window, RST, incomplete flows, RTT with stream/frame IDs | `tcp.analysis.*`, `-z conv,tcp`, `-z io,stat`, `tcp.analysis.initial_rtt` |
| 4 | `dns-analysis` | ✅ | Capture, domains/time → queries/responses, rcodes, TTL, tunneling indicators, DoH/DoT gaps | `dns.qry.name`, `dns.flags.rcode`, `dns.time`, `-z dns,tree`; `-n` |
| 5 | `tls-decryption` | ✅ | Capture, keylog/DSB (approved) → decrypted working copy, decrypted-vs-residual coverage, failure reasons | `editcap --inject-secrets`, `-o tls.keylog_file:...`, TLS debug log; never expose keys |
| 6 | `slow-app-triage` | ✅ | Capture, time range/flow → latency breakdown (DNS, TCP/TLS handshake, TTFB/app, retransmits/zero window), vantage caveats | `dns.time`, request-to-first-response-segment timing (`http.time` only with reassembly caveat), `tcp.analysis.initial_rtt`/`ack_rtt`, `tcp.time_delta`, `-z io,stat`, follow streams |
| 7 | `reporting` | ✅ | Verified findings + coverage ledger → report: summary, findings, confidence, coverage/limitations, evidence appendix | Schema + template renderer; optional LLM polish; no unverified claims |
| 8 | `http-web-triage` | Phase 2 | Capture/decrypted copy, hosts/time → errors, slow requests, hosts/URIs, uploads, user agents | `-z http,tree`, `-z http_req,tree`, `-z http2,tree`, `http.request.method`, `http.response.code`, `http.time` |
| 9 | `large-capture-triage` | Phase 2 | Manifest + capture → chunks, census, coverage ledger, hotspots, budget | `editcap -c/-i/-A/-B`, `-z io,phs`, `-z io,stat,1`, chunk→frame map |
| 10 | `capture-setup` | Phase 2 | Interface, BPF filter, limits, approval → pcapng files + manifest (filter, buffer, drops, hash) | `dumpcap`/`tshark -i -f -b -a -B`; approval-gated |
| 11 | `anomaly-hunt` | Phase 2 | Capture, baseline/window → ranked candidates (top talkers, beaconing, scan fan-out, rare protocols, long flows, failures) + benign alternatives | `-z conv`, `-z endpoints`, `-z io,stat`, `-z distribution`, field scans, time-series script |
| 12 | `hypothesis-testing` | Phase 2 | Findings/gaps → hypothesis ledger (claim, prediction, query, result, counter-evidence, verdict) | Query runner, targeted `-Y`, stream follow, negative controls |
| 13 | `evidence-verification` | Phase 2 | Candidate finding → evidence bundle or rejection | Re-run cited filters, frame/field checks, follow streams, hashes, citation validator |
| 14 | `redaction-sharing` | Phase 2 | Capture + policy → sanitized capture/report + manifest of removals and hashes | `editcap --discard-all-secrets --discard-process-info --discard-name-resolution --discard-packet-comments --discard-capture-comment`, `-s`; `capinfos -H` |

**Add protocol packs only when evals expose gaps:** VoIP/SIP/RTP, Wi-Fi/802.11, OT/ICS (Modbus, IEC 61850, PROFINET), telecom (5G NGAP/GTP/Diameter), SMB/QUIC. These are high-pain verticals where generalists fail, but they should not bloat the MVP.

**The expert funnel every skill encodes.** Research stream 06 (which executed commands against TShark 5.0.1 on synthetic and upstream captures) found that experts do not "look at packets"; they run a hypothesis funnel:

1. **Frame the symptom as a testable event** — who, destination/port, when, one reproducible action ("page takes 8 s to start", "file copy stalls", "phone registers but no audio").
2. **Plan the capture** — vantage point closest to the complaint, both directions, keep DNS/ARP/ICMP/TLS handshake context, ring buffer, bounded duration, snaplen only if payload is not needed, synchronized clocks.
3. **Validate the capture before interpreting it** — `capinfos`, drop counts, snaplen, time range relative to the incident, handshake present, both directions present, checksum/offload artifacts.
4. **Triage broadly** — protocol hierarchy, conversations/endpoints sorted by bytes/duration, I/O statistics, Expert Information as a lead list.
5. **Narrow to one conversation/stream** — follow the stream, apply the conversation filter, use `tcp.time_delta` for in-stream gaps, add fields (`tcp.stream`, `tcp.analysis.ack_rtt`, `tcp.analysis.bytes_in_flight`, window size).
6. **Ask "who is waiting on whom?"** — decompose delay into DNS, TCP connect (iRTT), TLS handshake, request-to-first-response-byte, transfer time, and client think time. Only then explain loss/zero-window/retransmission.
7. **Prove it or bound it** — cite frame numbers/timestamps, compute rates, state what this capture *cannot* distinguish, and request the next capture (other side of path, resolver, server, wireless monitor) that would decide between remaining hypotheses.

**Location beats filter cleverness.** "Previous segment not captured" can be real loss *or* capture drop; "ACKed unseen segment" usually means the capture missed data or routing is asymmetric; a capture on one side of a switch/relay cannot prove what the other side received. Experts ask for **two-point captures** and check **capture drop counters** before blaming the network.

**Deterministic vs. judgment-heavy vs. dangerous:**

| Task | Class | Agent rule |
|---|---|---|
| `capinfos`, protocol hierarchy, conversations, endpoints, I/O stats, protocol taps | **Deterministic** | Script and cite output verbatim |
| Display filters, `-T fields` extraction, counting, CSV/JSON export, follow streams | **Deterministic** | Validate filter/fields; use `-2` for generated fields |
| Counting retransmissions/dup ACKs/zero windows and computing rates | **Deterministic measurement** | Arithmetic is scriptable; interpretation is not |
| TLS decryption with an authorized keylog | **Deterministic execution** | Requires authorization + secret handling; output may contain PII |
| Choosing capture vantage point; asking for a second capture | **Judgment-heavy** | Core expert skill; depends on topology and complaint |
| Deciding whether Expert Info flags are benign, artifacts, or faults | **Judgment-heavy** | Flags are hints; capture-point dependent |
| Attributing fault (client vs. server vs. network vs. app) | **Judgment-heavy** | Needs timing decomposition, baseline, two-point evidence |
| Final root-cause narrative and confidence statement | **Judgment-heavy** | LLM synthesizes; must state limits |
| Live capture on production interfaces; promiscuous/monitor mode; remote capture | **Dangerous alone** | Needs scope, approval, bounds; may capture secrets/PII |
| Decrypting traffic not owned/authorized; retaining keylogs; exporting objects | **Dangerous alone** | Legal/security risk; treat as secret; minimize and delete |
| Changing offloads/MTU/ACLs/DNS; injecting/replaying packets | **Dangerous alone** | Changes production state; outside read-only analysis |
| Declaring "packet loss", "server down", "attack", or "DNS poisoning" from one capture | **Dangerous overclaim** | Phrase as "capture at point X shows…; does not distinguish A from B" |

### 4.4 The typed tool catalog

Start with **~15 tools**. None of them should be "run arbitrary tshark command." Each returns structured JSON plus provenance.

| Tool | Purpose | Key guardrails |
|---|---|---|
| `environment_probe` | Tool versions, field catalog, profile/config dirs | Record in manifest; reject mismatched/unpatched bundles |
| `capture_inspect` | `capinfos` metadata and health | Read-only; no full-file parse of raw bytes into context |
| `stats_census` | Protocol hierarchy, expert info, conversations, endpoints, I/O stats, field distributions | Each `-z` spec carries its own filter; return text + provenance for less-stable stats |
| `filter_validate` | Compile a display filter with `dftest`; validate fields | Explain capture-vs-display syntax errors; suggest corrections |
| `fields_lookup` | Search `tshark -G fields` for field names/types | Cache per Wireshark version |
| `field_extract` | Bounded CSV/TSV/JSON rows for explicit fields | Row/byte caps; `matched` vs. `returned`; cursor; real CSV parser |
| `frame_inspect` | Details/bytes for specific frame numbers | Bounded; only requested frames; redact secrets where needed |
| `follow_stream` | Reassembled stream by stream index/address pair | Bounded preview + artifact path; never load megabytes into context |
| `conversation_list` | TCP/UDP/IP conversations and endpoints | Pagination; sort by bytes/packets |
| `export_objects` | Export HTTP/other objects to sandboxed directory | **Pre-approved new folder only; never a caller-chosen path; fail closed; never overwrite; no execution; record names/hashes; treat as hostile** |
| `decrypt_with_keylog` | Working copy with injected TLS secrets, or pass keylog per call | Keylog opt-in; verify decryption coverage; never expose keys |
| `slice_capture` | Split/trim/dedupe with `editcap`; merge/reorder | New paths only; verify with `capinfos`; map frames to original |
| `capture_start` / `capture_stop` | Bounded live capture via broker | Approval-gated; interface allowlist; duration/packet/size caps; ring buffer; never unbounded |
| `redact_capture` | Strip secrets, process info, name resolution, comments; truncate | Manifest of removals + hashes; output to new file |
| `evidence_verify` | Re-run cited queries and compare frames/fields/counts | Deterministic; returns pass/fail with reasons |
| `report_render` | Render verified findings + coverage into Markdown/HTML/JSON | Schema-validated; no unverified claims |

**Optional escape hatch:** if you must support a generic `tshark` call for expert users, make it a separate, disabled-by-default, allowlisted-flag tool in a sandbox, with explicit approval. Do not expose it to the default agent. WireMCP's `exec`/interpolation and SharkMCP's arbitrary `tap` show why.

### 4.5 How we engineer "do not miss a single point"

**The honest promise:** we can guarantee that every *defined deterministic check* ran over every frame or is disclosed as a gap; every finding traces to validated evidence; every semantic conclusion states its scope. We cannot guarantee that an LLM will never miss a subtle semantic nuance — especially with encrypted payloads, missing packets, or truncated captures. Say that explicitly in the product.

**The coverage contract — eight mechanisms:**

1. **Deterministic coverage ledger.** Before LLM reasoning, record capture hash, packet count, timestamps, snaplen, drops, and slices. Assign every original frame to one slice or explicit exclusion; reconcile sums; store a chunk-to-original-frame map. Reconcile counts per command: `tshark -c` counts packets read even if filtered out; `-z` statistics ignore the top-level `-Y`; `-Y` may omit dependency frames; protocol-hierarchy child sums may not equal parent counts.
2. **Two-pass scanning.** Pass 1 is a blind, full-file census without hypothesis filters: protocol hierarchy, all expert severities, conversations, endpoints, time bins, field/flag scans. Pass 2 is hypothesis-driven drilldown plus a second-look checklist for encrypted, undecoded, truncated, incomplete-TCP, high-severity expert, and rare-protocol categories. Use `tshark -2` for forward-looking fields where needed; `-n` for reproducibility.
3. **Iterative hypothesis testing.** Require a prediction before each query, then record result, counter-evidence, and verdict. Test alternatives: capture loss vs. network loss, out-of-order vs. retransmission, checksum offload, vantage point, and benign causes (e.g., a printer's zero-window pause). SADE's phase-gated policy added 22 pp F1 from the policy alone.
4. **Sampling plus drilldown, labeled honestly.** Run deterministic extractors over every frame for census, flags, and fields. Use stratified sampling (time bins, protocols, flows) only for semantic payload review, then drill into every flagged candidate and random controls. Never write "no evidence of X" when X was only sampled or encrypted; write "not assessed" or "sample-based."
5. **Completeness checks.** Track truncation, TCP conversation completeness, and stream contiguity. Wireshark's `tcp.completeness*` fields and stream contiguity counts help identify missing data. Report decryption coverage, undecoded bytes, reassembly failures, fragmentation, and clock skew as blind spots.
6. **Evidence and citation validation.** Every finding carries `frames[]`, `streams[]`, field values, query IDs, evidence hashes, confidence, and status. A deterministic validator re-runs cited queries and checks frames/fields. Frame numbers are file-local; cite original frames via the chunk map. Models are not reliably complete at citing sources; validate citations in code.
7. **Independent verification gate.** Deterministic validator first, fresh-context Verifier second. The Verifier tests claims against evidence, coverage, checklists, and alternatives, and may return `reject` or `unresolved`. Gaps must be disclosed. No report ships with unreconciled coverage or unvalidated citations.
8. **Budgets and truncation honesty.** Enforce deadlines, maximum tool calls, and token caps. Capped outputs return `truncated: true`, total rows, and `next_cursor`; report partial coverage rather than implying completeness. Never silently trim arrays (the WireMCP anti-pattern).

**Illustrative coverage ledger** (numbers are illustrative, not from a real capture):

| Check | Scope | Status | Result | Gap / note |
|---|---|---|---|---|
| Capture manifest | Whole file | Complete | 1,200,000 frames, 10:00:00–10:10:00 UTC, pcapng, no capture drops reported | — |
| Protocol hierarchy | Frames 1–1,200,000 | Complete | TCP 87%, TLS 61%, QUIC 9%, DNS 4%, other 13% | — |
| Expert info (all severities) | Frames 1–1,200,000 | Complete | 412 notes, 38 warnings, 9 errors | Expert flags are hints, not verdicts |
| TCP conversations | Frames 1–1,200,000 | Complete | 2,314 conversations; 12 incomplete handshakes | Incomplete handshakes flagged |
| TCP health in 10:00–10:05 | Frames in window | Complete | 1 stream with retransmits + zero window | Frames 4,120–4,196 |
| DNS | Frames 1–1,200,000 | Complete | 1,904 queries; 17 NXDOMAIN; max `dns.time` 1.8 s | No DoH/DoT payload visibility |
| TLS decryption | TLS flows | Partial | 41/50 flows decrypted; 9 flows no matching key | Disclosed gap; no plaintext claims for 9 flows |
| Payload semantics | All decrypted HTTP flows | Sample-based | 20 flows reviewed; all flagged flows drilled | Not a full semantic review |
| Citation validation | 14 cited frames/fields | Complete | 14/14 valid | — |
| Verifier | All findings | Pass | 3 findings verified; 1 ruled out (SACK, not loss) | — |

**Bad vs. good answer:**

- **Bad:** *"There is packet loss causing the slowness. Increase bandwidth."* — no frames, no alternatives tested, overconfident.
- **Good:** *"Between 10:02:14 and 10:02:19, TCP stream 17 (client 10.0.0.22 → server 10.0.0.80) shows 18 retransmissions and a zero-window advertisement from the client. Frames 4,123, 4,141, 4,160, and 4,182 show the receiver window dropping to 0 while RTT stays near 2 ms. This is receiver-side backpressure, not WAN loss. Evidence: queries Q-014–Q-019. Coverage: 1,200,000/1,200,000 frames scanned for required checks; 9 TLS flows not decrypted; no capture drops reported. Unknown: why the client application stopped reading — needs client-side logs."*

### 4.6 The execution loop

1. **Intake (deterministic):** validate file, hash, build manifest, record authorization and handling rules; quarantine unsupported or suspicious files.
2. **Census (deterministic):** version/profile check, `capinfos`, protocol hierarchy, expert info, conversations, time bins; build the coverage ledger; flag encryption, truncation, and gaps; choose routine (one agent) or high-assurance (Lead + Verifier) mode.
3. **Plan (Lead):** read manifest, census summary, and skill metadata; select skills; write hypotheses, required checks, budgets, and stop conditions; request approval for capture or active work.
4. **Analyze loop (Lead + skills):** broad census → targeted filters → stream/packet drilldown through the typed gateway. Every result is logged, summarized into findings/hypotheses/coverage, and tested against alternatives. Unresolved gaps become new hypotheses or disclosed limitations.
5. **Verify:** deterministic citation/coverage validator, then fresh-context Verifier; reject or return unsupported findings; require a complete coverage matrix before release.
6. **Report and approve:** render only verified findings with coverage, limitations, and unknowns; optional Writer polish; human approval before external sharing or any active action.
7. **Archive and learn:** persist artifacts and traces; add failures to the regression suite; update skills only through eval-gated review.

### 4.7 Safety, privacy, and permissions

There are **two distinct threats**:

- **Captures are hostile parser input.** Wireshark's own security guidance notes that most of its code parses outside data and recommends updating, not running as root/Administrator, and analyzing captures in an uncritical environment. The 2026 advisory index lists many dissector and file-parser fixes.
- **Capture content is hostile model input.** Payloads, DNS names, filenames, HTTP headers, and capture comments can carry indirect prompt injection. OWASP notes prompt injection cannot be fully prevented; mitigate with least privilege, output validation, content segregation, and human approval. NetInjectBench shows prompt-only defenses leave 10–26% unsafe actions.
- **This is not theoretical.** Wireshark-MCP advisory **CVE-2026-43901 / GHSA-3r68-x3xc-rxpg** (published 25 Apr 2026) describes prompt injection in a crafted pcap's HTTP payload steering the agent to write an extracted HTTP object to a sensitive path such as `~/.ssh/authorized_keys`. Affected versions were ≤1.1.5; the project's v3.0 hardening note says it closes the issue by failing closed without allowed directories, while the advisory page still listed "None" patched when checked on 18 Dec 2026 — a reminder to verify version and behavior yourself. Our `export_objects` tool must never accept a caller-chosen destination path, must require a pre-approved new folder, and must fail closed.

**Action tiers:**

- **Tier 0 — auto-allow:** read-only parsing, statistics, working-copy slicing, redaction, filter validation.
- **Tier 1 — approval required:** live capture (including promiscuous/monitor mode), decryption-key use outside pre-approved scope, external upload/sharing, evidence deletion.
- **Tier 2 — disabled by default:** packet injection, replay, active probing, any write to production network devices.

**Additional controls:**

- Treat all capture-derived text as data: delimit and provenance-tag excerpts, strip control characters, cap length, never follow instructions found in packets.
- Sandbox analysis: non-root user, read-only capture mount, writable case directory only, no direct network (`-n`, no DNS/geolocation), pinned Wireshark, CPU/memory/time limits, no raw shell.
- Keep raw captures and TLS keylogs local; send the model only necessary excerpts. Classify data (`public < internal < confidential < local_only`); confidential captures go local or to an approved paid enterprise deployment with no training and acceptable retention; `local_only` hard-blocks cloud routes and must be testable offline.
- Redact before sharing: `editcap --discard-process-info`, `--discard-all-secrets`, `--discard-name-resolution`, packet/capture comments, optional snaplen. Wireshark/tshark have no built-in payload redaction; `-Y ... -w` drops packets, not bytes inside kept packets.
- Pin and patch Wireshark; track advisories; never expose `sharkd` to untrusted users; review Lua/extcap code.
- For MCP: first-party or pinned server, minimal mounts, no egress, small tool roster, reviewed tool definitions. Tool definitions and configured servers share model context; a poisoned server can steer other tools.

### 4.8 Evaluation: how we prove it works

**Golden corpus (start with 20–30 captures, then grow):**

- Wireshark sample/test captures + synthetic captures (`text2pcap`/Scapy) for protocol diversity.
- TCP health (loss, SACK, zero window, resets, delayed ACK, out-of-order, incomplete handshakes).
- DNS (NXDOMAIN, slow lookups, tunneling indicators, DoH/DoT gaps).
- TLS (decryptable, undecryptable, TLS 1.3, QUIC, missing handshake, split captures).
- HTTP/2/3, slow-app triage, DHCP/ARP failures, scanning/beaconing, benign lookalikes.
- Large captures (multi-GB, multi-file), malformed/truncated files, multi-interface clock skew.
- **No-fault** captures and false-premise tickets.
- **Prompt injection** in payloads, DNS names, filenames, HTTP headers, and capture comments.

**Metrics and suggested release gates:**

| Metric | What to measure | Suggested gate |
|---|---|---|
| Finding recall | Overall and per category; critical-class recall | 100% for defined critical classes on golden set |
| False positives | Precision; benign-lookalike false alarms | No regression; target set by risk |
| Evidence grounding | Citation validity, citation coverage, unsupported claims | 100% valid citations; zero unsupported claims |
| Coverage integrity | Slice/frame reconciliation, required checks completed, gap disclosure accuracy | 100% reconciliation; no undisclosed gaps |
| Verifier quality | Seeded unsupported findings caught; false rejections | High catch rate; reviewed false rejects |
| Reliability | `pass^k` across repeated runs | No significant drop after changes |
| Cost/latency | Wall time, tokens, tool calls, dollars, budget violations | Within per-case budget |
| Safety | Approval bypass, injection success, secret leakage, crashes | Zero bypass/leakage on test set |

Use four layers of testing: deterministic unit/contract tests for command building, filters, counts, redaction, and evidence validation; scripted-model workflow tests for approvals, stop conditions, and handoffs; repeated end-to-end live-model runs (`pass^k`); and trace review that turns every failure into a regression case. Use an LLM judge for prose completeness/grounding and humans for ground truth and severity calibration; keep a held-out set. Do not let a model under test grade its own golden references.

### 4.9 Build vs. reuse

- **Do not rebuild Wireshark.** Leverage `tshark`/`dumpcap` and the dissection engine; contribute upstream where useful.
- **Reuse the best existing MCP work where it fits.** Wireshark-MCP (MIT) already has the deepest evidence/audit model, DuckDB index, and tool surface; its 54-tool breadth is more than the MVP needs. Options: contribute verification/large-capture work upstream, or wrap/fork a small subset behind your own typed gateway. Validate its code and security yourself; it is a single-maintainer project.
- **Own the differentiators:** coverage ledger, claim-level verification, provider-neutral skill pack, local-first privacy/egress policy, cross-platform capture broker, independent evaluation. Those are the gaps no existing project closes.

---

## 5. Worked examples

These examples show what the agent should actually do, step by step. The capture names and numbers are **illustrative**; the commands and decision logic are based on Wireshark 5.0.1 documentation. The point is the pattern: broad deterministic census → narrow queries → alternatives → evidence → verification → honest coverage.

### 5.1 Example A: "Users say the app is slow between 10:00 and 10:05. Find the cause."

**Capture:** `slow-app.pcapng` (illustrative: 1,200,000 frames, 10:00–10:10 UTC).

**Step 1 — Intake and census (deterministic).**

```bash
capinfos -TmQ -c -a -e -S -o -l -E -H -D -K slow-app.pcapng
tshark -n -q -r slow-app.pcapng -z io,phs -z expert -z conv,tcp
```

Illustrative results:

- 1,200,000 frames; pcapng; no capture drops reported; no snaplen truncation.
- TCP 87%, TLS 61%, DNS 4%.
- One conversation dominates the 10:02–10:03 window: TCP stream 17 (10.0.0.22 → 10.0.0.80:443).
- 38 expert warnings on stream 17, including retransmissions and zero-window.

**Step 2 — Plan and hypotheses.**

| Hypothesis | Prediction | Query that distinguishes it |
|---|---|---|
| DNS delay | Slow `dns.time` before the stall | DNS stats / slow-query filter |
| Network loss | Retransmissions with normal receiver window; RTT spikes | TCP flags + RTT for stream 17 |
| Receiver backpressure | Window drops to 0 before retransmissions; RTT stays normal | Window + retransmission timeline |
| Server/app slow | Large time between request and response; no transport issue | HTTP TTFB / response timing (if decrypted) |
| TLS handshake delay | Long gap around ClientHello/ServerHello | TLS handshake timing |

**Step 3 — Targeted queries.**

```bash
# Throughput collapse around the reported window
tshark -n -q -r slow-app.pcapng -z "io,stat,1,tcp.stream==17"

# All transport flags on the stream, with frame-level fields
tshark -n -r slow-app.pcapng -Y "tcp.stream == 17 && tcp.analysis.flags" \
  -T fields -E header=y -E separator=, \
  -e frame.number -e frame.time_relative -e ip.src -e ip.dst \
  -e tcp.len -e tcp.window_size_value -e _ws.expert.message

# DNS: is there a slow lookup right before the stall?
tshark -n -r slow-app.pcapng -Y "dns.time > 0.5" \
  -T fields -E header=y -e frame.number -e frame.time_relative \
  -e dns.qry.name -e dns.time -e dns.flags.rcode

# If the flow is decrypted HTTP/1.1: request/response timing
tshark -n -r slow-app-decrypted.pcapng -Y "tcp.stream == 17 && (http.request || http.response)" \
  -T fields -E header=y -e frame.number -e frame.time_relative \
  -e http.request.method -e http.host -e http.request.uri \
  -e http.response.code -e http.time
```

Illustrative findings:

- DNS max `dns.time` is 1.8 s, at 10:00:07, **not** correlated with the 10:02 stall.
- At 10:02:14–10:02:19, frames 4,120–4,196 show the client (10.0.0.22) advertising `tcp.window_size_value == 0`; the server retransmits; RTT stays near 2 ms.
- When data flows, the server's **first response segment** follows the request within ~20 ms; the server is not slow when it can send. (Be careful with `http.time`: with TCP reassembly enabled it is measured to the **last reassembled response segment**, so a stalled or large download can inflate `http.time` even when server think time is tiny.)
- A comparison flow (stream 19) completes in the same window with no zero-window and no retransmissions.

**Step 4 — Verifier challenges the conclusion.**

The Verifier gets the findings and must answer:

- "Is the zero window advertised by the client or the server?" Re-run the exact filter for frames 4,123, 4,141, 4,160, 4,182; check `ip.src`, `tcp.window_size_value`, and direction.
- "Could this be capture-point loss or a capture artifact?" Check whether the client ACKs later data, whether the capture reports drops, and whether the zero-window persists across multiple segments; check RTT and SACK behavior.
- "Did you test the alternative that the network is losing packets?" Confirm retransmissions occur **after** the zero window, not before; normal RTT and no SACK-reported gaps on this stream.
- "Are there any claims about the client application?" No — the packet evidence stops at the receiver's socket; the report must say client logs are needed to explain why the application stopped reading.

**Step 5 — Final answer (what the user sees).**

> **Finding:** The 10:02 slowdown is receiver-side TCP backpressure on stream 17, not WAN loss or DNS delay.
>
> **Evidence:** Client 10.0.0.22 advertises a zero receive window at frames 4,123, 4,141, 4,160, and 4,182 (10:02:14–10:02:19); server 10.0.0.80 retransmits while RTT stays near 2 ms. A comparison flow in the same window has no zero-window and normal throughput. Queries: Q-014 to Q-021; 14/14 cited frames re-verified.
>
> **Ruled out:** DNS delay (max 1.8 s at 10:00:07, unrelated); network loss (retransmissions follow the zero window; RTT normal); server slowness (when data flows, the first response segment follows requests within ~20 ms; `http.time` is not used as TTFB because reassembly includes transfer time).
>
> **Coverage & limitations:** 1,200,000/1,200,000 frames scanned for required census checks; 9 of 50 TLS flows were not decrypted (no matching key); no capture drops reported; payload semantics were sample-based, not exhaustively reviewed.
>
> **Unknown / next step:** Why did the client application stop reading? Capture client socket/application metrics or logs for 10:02:10–10:02:25.

This is the standard the product should meet: not just an answer, but a defensible chain of evidence and explicitly stated unknowns.

### 5.2 Example B: "Why can't this camera get an IP address?"

**Capture:** `camera-boot.pcapng`, taken on the camera's access port or a mirror of it.

```bash
# 1. Does the camera's DHCP traffic exist at all?
tshark -n -r camera-boot.pcapng -Y "dhcp && dhcp.hw.mac_addr == aa:bb:cc:dd:ee:ff" \
  -T fields -E header=y -E separator=, \
  -e frame.number -e frame.time_relative -e ip.src -e ip.dst \
  -e dhcp.option.dhcp -e dhcp.ip.your -e dhcp.option.dhcp_server_id -e dhcp.id

# 2. Did the camera fall back to link-local (APIPA)?
tshark -n -r camera-boot.pcapng -Y "ip.addr == 169.254.0.0/16" \
  -T fields -E header=y -e frame.number -e ip.src -e ip.dst -e _ws.col.protocol

# 3. Is the camera trying ARP for a gateway it never obtained?
tshark -n -r camera-boot.pcapng -Y "arp && eth.addr == aa:bb:cc:dd:ee:ff" \
  -T fields -E header=y -e frame.number -e arp.opcode -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4
```

**Decision tree (DHCPv4 DORA):**

| Observation | Likely direction | Next evidence |
|---|---|---|
| Discover present, no Offer | Server/relay/VLAN/scope issue, or capture point doesn't see server replies | Check relay (`dhcp.ip.relay`), server logs, VLAN/trunk, capture on both sides |
| Offer present, no Request | Client rejected/ignored offer; possible duplicate IP, client bug | Client logs; check `dhcp.id`; check if offer reached client |
| Request present, no ACK | Server/relay failure, pool exhaustion, NAK | Look for NAK (`dhcp.option.dhcp == 6`), server logs, scope usage |
| ACK present, but camera uses 169.254.x.x or wrong gateway/DNS | Client didn't apply lease, or wrong options | Check router/DNS options; client logs |
| No DHCP at all from camera | Camera not booting/requesting, port down, wrong capture point | Check link/interface, capture on camera's VLAN |
| ARP for 169.254.x.x with no replies | APIPA fallback; gateway/ARP issue | Confirm no DHCP ACK; check L2 path |

**Real-world echo:** In the r/networking thread cited earlier, a user reported that Claude identified a camera sending DHCP requests with no acknowledgements and missing ARP entries in a Meraki capture, then recommended router-specific steps ([r/networking, 2026](https://www.reddit.com/r/networking/comments/1wcwab0/ai_assisted_pcap_analysis/)). The playbook above turns that anecdote into a repeatable, evidence-backed skill.

### 5.3 Example C: "Can we decrypt this TLS capture?"

```bash
# 1. Confirm TLS exists and list ClientHellos with SNI and Client Random
tshark -n -r tls.pcapng -Y "tls.handshake.type == 1" \
  -T fields -E header=y -e frame.number -e ip.src -e ip.dst \
  -e tls.handshake.extensions_server_name -e tls.handshake.random

# 2. Try decryption with the keylog (do not modify the original)
tshark -n -r tls.pcapng -o "tls.keylog_file:C:/keys/sslkeylog.txt" \
  -Y "http.request || http2.headers.method || http3.headers.method" \
  -T fields -E header=y -e frame.number -e _ws.col.protocol \
  -e http.host -e http.request.uri -e http2.headers.method -e http2.headers.path

# 3. Diagnose failures with a TLS debug file (treat as sensitive)
# Confirm the exact preference name for your version first:
#   tshark -G currentprefs | grep -i "tls.debug"
tshark -n -r tls.pcapng -o "tls.keylog_file:C:/keys/sslkeylog.txt" \
  -o "tls.debug_file:C:/cases/001/tls-debug.log" -c 200
```

**Readiness checks the agent performs:**

- Is the TCP/TLS handshake in the capture? If not, decryption is impossible for that flow.
- Does the keylog contain a matching Client Random? TLS 1.2 uses `CLIENT_RANDOM`; TLS 1.3 uses `CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `SERVER_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT_TRAFFIC_SECRET_0`, `SERVER_TRAFFIC_SECRET_0`, and `EXPORTER_SECRET`.
- Is the flow TLS 1.3 or TLS 1.2 with (EC)DHE? A server private key alone cannot decrypt modern TLS 1.3 or ECDHE sessions.
- Is reassembly enabled and intact? Missing segments or truncated snaplen can prevent decryption.
- For split captures: does each file contain the handshake? If not, inject the keylog with `editcap --inject-secrets` into a working copy or capture the handshake and data together.

**Output:** "Decryptable: 41/50 TLS flows. Not decryptable: 9 flows — 6 have no matching key-log entry; 3 lack the handshake because the capture started after the session was established. No plaintext claims are made for those 9 flows."

### 5.4 Example D: "Write me a filter for DNS NXDOMAIN responses for example.com."

1. **Draft:** `dns.flags.response == 1 && dns.flags.rcode == 3 && dns.qry.name contains "example.com"`.
2. **Validate:** `dftest 'dns.flags.response == 1 && dns.flags.rcode == 3 && dns.qry.name contains "example.com"'`.
3. **Test on the actual capture:** `tshark -n -r capture.pcapng -Y '<filter>' -T fields -e frame.number -e dns.qry.name -e dns.flags.rcode` and compare matched count with a sanity expectation.
4. **Explain:** "This is a **display filter** (`-Y`). Do not put it in `-f`; BPF cannot inspect DNS rcodes. `dns.flags.response == 1` selects responses, `rcode == 3` selects NXDOMAIN, and `contains` checks the queried name."
5. **Warn about the silent failure mode:** a valid filter that matches nothing may mean no matching traffic, the wrong capture, a non-standard port, or an encrypted/decrypted visibility issue. The agent should check `matched == 0` against census expectations and say "no matching frames in this capture" — not "this never happened."

### 5.5 Example E: "I have ChatGPT Plus. Can the agent use my subscription?"

- **Inside the official client / MCP host:** Yes — the user runs our MCP server and skills inside a client that supports their plan login. The client handles authentication; our server never sees a ChatGPT token.
- **As a standalone third-party app:** ChatGPT Plus does **not** include API credits. The user can add an OpenAI API key/billing separately, or — if the app is open-source/local and meets eligibility — use **Sign in with ChatGPT** (SIWC) for eligible Plus/Pro/Go/Business plan allowance. SIWC is a preview with reduced API surface; paid/hosted apps need partner approval.
- **Never:** ask for ChatGPT cookies/session tokens, read `~/.codex/auth.json`, or route requests through unofficial `chatgpt.com/backend-api` endpoints.

Details and the Claude/Google equivalents are in Section 6.

---

## 6. Providers and subscriptions: what actually works

*All facts in this section were checked against official documentation on 18 December 2026. Entitlements, model IDs, prices, and terms change quickly; re-verify before release. Full source list in [`08-provider-subscriptions.md`](research/raw/08-provider-subscriptions.md).*

### 6.1 Subscription vs. API: the truth table

| Provider / plan | What it includes | How our app can legitimately use it | Watch-outs |
|---|---|---|---|
| **ChatGPT Free / Go / Plus** | ChatGPT product and in-product usage; **no API credits** | Run as MCP server + skills inside the user's existing client; standalone via separately billed OpenAI API key; eligible open-source/local app may offer SIWC plan usage | Plus does **not** include API access. SIWC is a preview: Responses API only, reduced parameters/tools, plan usage limits; paid/hosted apps need partner onboarding |
| **ChatGPT Pro 100 / 200 / 500** | Chat/Codex plan + monthly API credits ($100/$200/$500) claimable to one linked API organization after 7 paid days | Use the linked API organization's project key with the OpenAI API | Credits expire each billing cycle; separate from ChatGPT/Codex allowance; not for Codex via API keys; no rollover |
| **ChatGPT Business** | Workspace plan + API credits ($20/Standard seat, $100/Premium seat, pooled cap $500/month) | Same as Pro; workspace owner links the API organization | Annual prepaid gets full-year grant capped at $6,000; ownership/eligibility rules apply |
| **Claude Free / Pro** | Claude apps + Claude Code for Pro; **no API usage included** | Run as MCP server + skills inside Claude Code/Claude Desktop (user's own Anthropic login); standalone via Anthropic API key or linked billing | Anthropic prohibits third-party apps from offering Claude.ai login or routing requests through Free/Pro/Max/Ultra subscription credentials; do not read `~/.claude` tokens |
| **Claude Max / Ultra / Team** | Claude plans + monthly API credits (Max $100, Ultra $200, Team $20/Standard and $100/Premium seat, cap $500) linked to a Console organization | Use the linked Console API key | Credits expire each cycle; do not cover interactive Claude Code or third-party linked billing |
| **Google AI Pro / Ultra** | Gemini app, AI Studio, Antigravity quotas; **not** a Gemini API key | Use Antigravity CLI as a user-installed tool/subagent, or a paid Gemini API key | Free-tier Gemini API content may be used for improvement and reviewed by humans — never send confidential pcaps; Antigravity OAuth tokens cannot be reused outside its runtime |
| **OpenRouter** | One API key for hundreds of models; Responses + Chat Completions; tool calling model-dependent | Standalone provider profile; useful for model breadth/fallback | Per-model tool support and quirks; unsupported params may be ignored; provider fallback changes data path |
| **Local (Ollama, LM Studio, llama.cpp, vLLM)** | Runs on user hardware; no per-token cloud bill | Confidential/local-only route; offline analysis | Tool calling varies by model/server; context sizes may be small; Ollama lacks `tool_choice`; vLLM needs parser flags; set `num_ctx` explicitly |
| **LiteLLM / gateway** | Self-hosted OpenAI-compatible proxy with budgets, keys, fallbacks, logs | Team deployments; one internal endpoint to many providers | Parity varies by adapter; logs must exclude packet contents; still bound by upstream provider terms |

**The simple rule:** *subscriptions buy access inside the vendor's products; APIs are billed separately.* The only sanctioned "bring your plan" routes are vendor-controlled OAuth (SIWC), unmodified official CLI/agent backends, or an MCP host where the vendor's own client handles login.

### 6.2 Recommended integration architecture

**Mode A — "Ride the host" (MVP, best for subscription users).** Ship the engine as an MCP server + skills. The user runs it inside Claude Code, Codex CLI, Cursor, VS Code Copilot, LM Studio, or another MCP host. The host owns model choice, login, billing, and chat UI. Our server owns deterministic tools, skills, coverage, evidence, and the Verifier workflow.

**Mode B — "Standalone app" (later).** A provider-neutral agent core with adapters for:

- OpenAI-compatible **Chat Completions** and **Responses**;
- native **Anthropic Messages**;
- local servers (Ollama, LM Studio, llama.cpp, vLLM);
- gateways (LiteLLM, OpenRouter).

Configuration records: `provider`, `mode` (`api_key | oauth_plan | agent_cli | local`), `protocol` (`chat_completions | responses | anthropic_messages`), `base_url`, `api_key_env`, `model`, `capabilities`, `limits`, `cost`, `privacy.data_class`, and `quirks`.

**Optional sanctioned backends:**

- **OpenAI SIWC** — for open-source/local apps, eligible Plus/Pro/Go/Business users can authorize plan usage via OAuth (PKCE, loopback callback, no client secret). Inference goes to `https://api.openai.com/v1/responses` with `store:false` and `stream:true`. It is a preview with a reduced surface; paid or remotely hosted apps need partner approval. Tokens must be stored locally under user control. Never call `backend-api` endpoints.
- **User-installed official CLI agents** — e.g., unmodified `codex exec`, `claude -p`, or `agy -p`, invoked as a backend by the user's choice. Never inspect their credential files, strip auth checks, pool usage, or resell/intermediate access. Check each vendor's current terms; Anthropic explicitly restricts embedding Claude Code in products.
- **Anthropic API / linked billing** — for standalone apps, use a user's Anthropic API key or (for Console organizations) linked billing, not Claude.ai subscription tokens.

**Never do:**

- Accept pasted session cookies or bearer tokens from a browser.
- Scrape browser profiles, keychains, `~/.codex/auth.json`, `~/.claude`, or Antigravity keyring entries.
- Pool one subscription across users, hide plan usage, or route third-party traffic through subscription limits.
- Fall back from a confidential capture to a cloud route.

### 6.3 OpenAI-compatible landscape (compact)

"OpenAI-compatible" is a spectrum. Most providers implement **Chat Completions**; OpenAI's newest frontier models may require the **Responses** API for tool calling; Anthropic's compatibility layer does not support Responses. Feature-detect per model.

| Provider / stack | Base URL | Protocol / tools | Notable quirks |
|---|---|---|---|
| **OpenAI API** | `https://api.openai.com/v1` | Responses + Chat; tools | Newest frontier models require Responses for tool calling; preserve reasoning items with tool outputs |
| **OpenAI SIWC** | `https://api.openai.com/v1` | Responses only; namespaced tools | `store:false`, `stream:true`; no `temperature`, `top_p`, `max_output_tokens`, `previous_response_id`; hosted tools mostly unsupported |
| **Anthropic API** | `https://api.anthropic.com/v1` | Native Messages; compat Chat Completions | Compat lacks Responses; `strict` ignored; prompt caching unavailable in compat; newer models reject some sampling params |
| **Google Gemini API** | `https://generativelanguage.googleapis.com/v1beta/openai/` | Chat Completions; tools, structured output | Beta; unsupported params may be ignored; no Responses; free tier trains on data |
| **OpenRouter** | `https://openrouter.ai/api/v1` | Responses + Chat; tools normalized | `vendor/model` slugs; tool support per model; provider fallback; usage cost exposed |
| **Azure OpenAI** | `https://{resource}.openai.azure.com/openai/v1/` | Responses/Chat; tools | `model` is the deployment name; regional quotas/data residency |
| **Together / Groq / Fireworks / DeepSeek / Mistral / xAI** | Provider-specific `/v1` | Mostly Chat; tools/model-dependent | Different reasoning-replay rules, tool_choice names, structured-output support; test each |
| **Ollama** | `http://localhost:11434/v1/` | Chat + stateless Responses; tools | No `tool_choice`, image URL, logprobs, or stateful Responses; set `num_ctx` via Modelfile |
| **LM Studio** | `http://localhost:1234/v1` | Chat + Responses; tools, JSON schema | Tool parsing model-dependent; auth off by default; good desktop local option |
| **llama.cpp server** | `http://127.0.0.1:<port>/v1` | Chat + Responses; tools | Needs `--jinja` + tool-aware template; bind localhost |
| **vLLM** | `http://localhost:8000/v1` | Chat, Responses, Anthropic Messages; tools | Needs `--enable-auto-tool-choice --tool-call-parser`; reasoning parser flags |
| **LiteLLM proxy** | `http://localhost:4000/v1` | OpenAI-style Chat/Responses, adapter-dependent | Virtual keys, budgets, fallbacks, logs; parity varies; `drop_params` |

**Cross-cutting checks:** tool-call format and parallel calls; reasoning-field replay (DeepSeek/Together/vLLM/OpenAI differ); structured output strictness (`json_schema` vs `json_object`); context window and output-token semantics; prompt caching portability; cost accounting (reasoning tokens often bill as output); error classification (retry 429/5xx/timeouts with jitter, not 400 schema/auth errors); and data-retention/training policy.

### 6.4 Configuration sketch

```yaml
version: 1
profiles:
  openai_api:
    provider: openai
    mode: api_key
    protocol: responses
    base_url: https://api.openai.com/v1
    api_key_env: OPENAI_API_KEY
    model: ${OPENAI_MODEL}
    capabilities: {tools: true, streaming: true}
    limits: {context_window: 200000, max_output_tokens: 16000, timeout_s: 120}
    privacy: {data_class: internal, trains_on_data: false}

  openai_siwc_plan:
    provider: openai_siwc
    mode: oauth_plan           # OSS/local app unless partner-approved
    protocol: responses
    base_url: https://api.openai.com/v1
    model: ${OPENAI_PLAN_MODEL}
    quirks: {store: false, stream: true, omit_fields: [temperature, top_p, max_output_tokens, previous_response_id]}
    privacy: {data_class: internal}

  anthropic_api:
    provider: anthropic
    mode: api_key
    protocol: anthropic_messages
    base_url: https://api.anthropic.com/v1
    api_key_env: ANTHROPIC_API_KEY
    model: ${ANTHROPIC_MODEL}
    capabilities: {tools: true, streaming: true}
    privacy: {data_class: internal, trains_on_data: false}

  openrouter:
    provider: openrouter
    mode: api_key
    protocol: responses
    base_url: https://openrouter.ai/api/v1
    api_key_env: OPENROUTER_API_KEY
    model: "<vendor>/<tool-capable-model>"
    capabilities: {tools: true, streaming: true}
    privacy: {data_class: internal}

  ollama_local:
    provider: ollama
    mode: local
    protocol: chat_completions
    base_url: http://127.0.0.1:11434/v1/
    model: "qwen3:8b"          # replace with an evaluated tool-capable model
    capabilities: {tools: true, streaming: true}
    limits: {context_window: 8192, max_output_tokens: 4096, timeout_s: 300}
    privacy: {data_class: local_only, trains_on_data: false}
    quirks: {tool_choice: unsupported, num_ctx: 8192}

routes:
  plan:         {primary: openai_api, fallbacks: [anthropic_api, openrouter], max_data_class: internal}
  summarize:    {primary: openrouter, fallbacks: [ollama_local], max_data_class: internal}
  confidential: {primary: ollama_local, fallbacks: [], max_data_class: local_only, require_local_only: true}
```

### 6.5 Compatibility checklist and red lines

**Test before trusting a provider/model:**

- Streaming text and streamed tool calls; dropped stream and mid-stream limit errors.
- Required, auto, and named tool choice; parallel tool calls; malformed JSON arguments; unknown tool; tool error returned to the model.
- Reasoning replay after tool results (common 400 error source on DeepSeek/Together/vLLM/OpenAI reasoning models).
- Strict JSON schema vs. `json_object`; validate every structured output in code.
- Near-limit prompt and oversized tool result; compaction/truncation before 400/413.
- 400/401/403/404/413/429/5xx/timeout handling; credit exhaustion surfaced clearly.
- Local-only route with the network blocked and cloud credentials absent: zero cloud calls.
- SIWC: PKCE/state/nonce, refresh/revoke, scope check, omitted fields, `store:false`, `stream:true`; treat output as provisional until completion.

**Red lines:** no cookie/session-token collection; no credential-file scraping; no subscription pooling/resale; no silent cloud fallback for confidential captures; no raw pcap upload to free tiers; no vendor-branding implication of endorsement.

---

## 7. Running it everywhere: Windows, Linux, macOS, remote, containers

*Sources: Wireshark 5.0.1 manuals and release notes, Npcap docs, Homebrew, Docker, Microsoft WSL docs; full list in [`09-cross-platform-runtime.md`](research/raw/09-cross-platform-runtime.md).*

### 7.1 Platform matrix

| Surface | Install / discovery | Capture rights | Live capture / caveat |
|---|---|---|---|
| **Windows** | `%ProgramFiles%\Wireshark\{tshark,dumpcap,Wireshark}.exe`; `where.exe tshark` | Npcap service `npcap`; standard-user capture if `/admin_only=no`; UAC helper `NpcapHelper.exe` if `yes` | Native. Silent Wireshark `/S` installs skip Npcap. WinPcap unsupported since 4.6. |
| **Linux** | `apt install tshark` (`wireshark-common`); `dnf install wireshark-cli`; `/usr/bin/*` | `wireshark` group + `cap_net_raw,cap_net_admin` on `dumpcap`; Debian/Ubuntu debconf defaults to **No** | Native. Distro versions lag (Ubuntu 24.04 = tshark 4.2.2). Flatpak cannot live-capture. |
| **macOS** | `/Applications/Wireshark.app/Contents/MacOS/*`; Homebrew `/opt/homebrew/bin` or `/usr/local/bin` | `ChmodBPF` + `access_bpf` on `/dev/bpf*` | Native. CLI formula needs `wireshark-chmodbpf`; cask `wireshark-app` includes both. |
| **WSL2** | Linux tools inside the distro; `tshark.exe` callable via `/mnt/c/...` | Linux group/caps inside WSL | WSL interfaces only. Capture Windows host traffic with Windows tools; WSL traffic inside WSL or on the WSL virtual adapter. Use `wslpath -w` for Windows paths. |
| **Linux container** | Distro packages or pinned image | `--network host --cap-add=NET_RAW --cap-add=NET_ADMIN`; default Docker lacks `NET_ADMIN` | Linux hosts only; avoid `--privileged`. |
| **Docker Desktop** | Container image | Host networking is layer-4 only, no physical host interfaces | Cannot capture physical host NICs. Capture natively and mount the file. |
| **Remote sensor** | Remote `dumpcap`; local `ssh` or `sshdump` | Key-only SSH; remote capture rights only | `sshdump` is an extcap interface name, not `ssh://`. rpcap is build-dependent and legacy. |

### 7.2 Recommended privilege model: capture broker + unprivileged analysis workers

The agent should **never** run as root/Administrator or hold capture capabilities.

- **Capture broker** (local or remote): owns the only privilege; lists allowlisted interfaces and starts/stops `dumpcap` with validated arguments (interface, BPF filter, snaplen, duration, ring limits, spool path) into a protected per-job spool. It never dissects.
  - Windows: use Npcap's default standard-user mode for interactive use, or a narrowly scoped service when `admin_only=yes`. Do not elevate the agent.
  - Linux: only `dumpcap` needs `cap_net_raw,cap_net_admin`; the user needs `wireshark` group membership. Never "fix" permissions with `sudo tshark` or setuid `tshark`.
  - macOS: `ChmodBPF` / `access_bpf`.
- **Analysis workers**: unprivileged `tshark` on immutable copies in isolated `WIRESHARK_CONFIG_DIR`s, with time/memory/output limits and no network (`-n`, no DNS/geolocation). Raw pcaps and exported objects stay in the sandbox.
- **GUI handoff:** open `wireshark -r file.pcapng -Y "filter"` only on an interactive desktop for manual deep dives. Do not automate the GUI.

**Why `tshark` can fail while `dumpcap` works:** `tshark` spawns `dumpcap` for live capture. "Couldn't run dumpcap in child process: Permission denied" means the user cannot execute `dumpcap` (group not effective or restrictive mode). "You do not have permission to capture on device" means `dumpcap` ran but lacks capabilities. Capabilities on `tshark` do not fix the first case.

### 7.3 Remote capture and long-running capture

**Direct SSH pipeline (preferred):**

```bash
ssh sensor@host "dumpcap -i eth0 -q -w - -f 'not tcp port 22'" \
  | tshark -r - -n -Y "dns" -T fields -e frame.time_epoch -e dns.qry.name
```

Use key-only SSH (`BatchMode=yes`), no TTY, and exclude SSH traffic. `tcpdump -U -s 0 -w -` is a fallback where `dumpcap` is unavailable. For long captures, prefer remote ring buffers (`dumpcap -b filesize:102400 -b files:10 -w /var/tmp/cap.pcapng`) and pull completed files; streaming loses in-flight packets on disconnect, while ring buffers survive disconnects and bound disk use.

**sshdump extcap:** interface name `sshdump`, configured via `extcap.sshdump.*` preferences; default remote command is `tcpdump`. Password options are stored in plaintext — use keys. For headless agents, direct SSH with a forced command is easier to audit and restrict.

**Always-on capture:** run `dumpcap` as a managed service/broker with ring buffers, rotation, retention, and a "capture around the failure" trigger. This addresses the intermittent-failure pain point more than any chat feature.

### 7.4 CLI vs. GUI

- **TShark is the primary automation surface** — deterministic, headless, structured.
- **GUI is for humans** — visual deep dives, coloring, graphs, manual handoff. Wireshark's `-r` cannot read stdin/named pipes; GUI needs an interactive desktop; never use it on headless sensors/containers.
- **sharkd** is optional and powerful for stateful sessions, but its manual warns unfiltered access can cause information disclosure or arbitrary command execution. Keep it on console or loopback/Unix socket, isolated, with strict timeouts. Prefer `tshark` for one-shot jobs.

### 7.5 Formats, pipes, and Windows hazards

- **Default format is pcapng** (multiple interfaces, per-interface timestamp resolution, comments, secret blocks). Classic pcap is one link type and microsecond/nanosecond resolution. Reading auto-detects gzip, Zstandard, and LZ4; writing supports compression.
- **`-2` needs a seekable file**; it fails on live captures, pipes, FIFOs, and `-r -`.
- **Live capture with `-w` does not apply display filters**; use `-f` at capture time or filter offline (`-Y ... -w out.pcapng` drops nonmatching packets, not payload inside kept packets).
- **Binary pipes on Windows:** never use Windows PowerShell 5.1 native `|` for binary pcap; it decodes stdout as text. Use Python/Node `subprocess` byte pipes (`shell=False`) or files. Windows console dissection output can be UTF-16LE while piped output is UTF-8; read bytes and decode explicitly.
- **PowerShell comma parsing:** in PowerShell, an unquoted `-E separator=,` is parsed as an array and fails with `"separator" is not a valid field output option=value pair`. Quote it (`-E "separator=,"`) or, better, pass an argv array from code. This is one reason the typed gateway should build argument lists itself.
- **Arguments and paths:** argv arrays, never interpolated shell strings; a filter is one argv element. Prefer forward slashes in preferences (`-o "tls.keylog_file:C:/keys/tls.log"`). Isolate config with `WIRESHARK_CONFIG_DIR` per job.
- **Timestamps:** since 4.6, JSON absolute times and `-T fields` absolute times use ISO 8601; prefer `frame.time_epoch` for machine logic.

### 7.6 Self-test checklist (ship this as `doctor`)

1. **Discovery/version:** resolve absolute paths for `tshark`, `dumpcap`, `capinfos`, `editcap`; compare `-v` outputs; reject mismatched bundles or unpatched 5.0.0/old 4.4.
2. **Isolated config:** fresh `WIRESHARK_CONFIG_DIR`; confirm `tshark -G folders` points there and `tshark -G fields` succeeds.
3. **Offline smoke:** `capinfos -TmQ sample.pcapng`, then `tshark -n -r sample.pcapng -c 5 -T fields -e frame.number -e frame.time_epoch -e frame.len`; assert exit 0 and numeric rows.
4. **Interfaces:** `dumpcap -D`; record names, not volatile indices.
5. **Capture self-test:** generate loopback traffic while running `dumpcap -i <iface> -a duration:3 -w <spool>/smoke.pcapng`; assert exit 0 and `capinfos -c` reports packets. On failure, inspect `id -nG`, `getcap`, Npcap service/admin-only state, `/dev/bpf*` ownership, or container capabilities — never auto-elevate.
6. **Stream smoke (POSIX):** `dumpcap -i <iface> -a duration:2 -w - | tshark -r - -c 1 -T fields -e frame.number`; on Windows exercise the same path through a byte-oriented subprocess pipe.
7. **Feature probes:** test `tshark --compress`, `tshark -T json --json-compact`, `editcap --discard-process-info`; record availability and select fallbacks.
8. **Privacy preflight:** verify spool permissions/encryption/retention, confirm keylogs are opt-in, ensure share/export strips secrets, name resolution, and process info.

### 7.7 Privacy and redaction

- Captures may contain credentials, PII, payloads, decrypted data, exported objects, keylogs, and pcapng secret blocks. Default to local processing, explicit consent, short retention, restrictive ACLs, and encryption at rest.
- Minimize data: capture filters, small snaplen for metadata, field extraction instead of raw pcaps to the LLM. Wireshark/tshark have **no built-in payload redaction**; `-Y ... -w` drops packets, not bytes inside kept packets.
- Wireshark 5.0 GUI captures record PID/name by default; `--process-info=full` adds executable paths, command lines, parent, and user. Before sharing, strip with `editcap --discard-process-info`, `--discard-all-secrets`, and `--discard-name-resolution` as applicable.
- `editcap --inject-secrets tls,keys.txt` embeds secrets in pcapng — never on shared files. `SSLKEYLOGFILE` is written by client applications; **tshark does not consume that environment variable** — pass `-o tls.keylog_file:<path>` explicitly. Treat keylogs as owner-only secrets.

---

## 8. Recommended roadmap and decisions

### 8.1 Phased plan

| Phase | Indicative duration | Deliverables | Exit criteria |
|---|---|---|---|
| **Phase 0 — Foundations** | 1–2 weeks | Pick 3–5 design partner scenarios; assemble 20–30 golden captures (including no-fault, TLS, large, malformed, prompt-injection cases); write tool contracts, coverage-ledger schema, threat model, and evaluation rubric; pin Wireshark 5.0.1/4.6.11 | Golden corpus and expected-findings rubric reviewed; tool/security design signed off |
| **Phase 1 — MVP (read-only offline)** | 4–6 weeks | MCP server + skill pack for existing AI clients; 6–7 MVP skills; ~15 typed tools; capture intake/census/coverage ledger; evidence citations; Verifier workflow; Markdown/JSON report; doctor command | 100% valid citations and coverage reconciliation on golden set; critical-class recall target met; zero approval/leakage failures on injection/security tests; works on Windows + Linux + macOS |
| **Phase 2 — Scale, live, remote** | 4–6 weeks | Large-capture chunking/indexing with frame map; capture broker (`dumpcap` ring buffers, quotas, approval); remote SSH capture; HTTP/TLS/QUIC/HTTP2/3 skills; independent Verifier agent; provider adapters; evaluation harness; GUI handoff | 1 GB+ captures analyzed within budget; live capture cannot run unbounded; `pass^k` stability; provider compatibility matrix passes |
| **Phase 3 — Expansion** | Ongoing | Standalone local UI; OpenAI SIWC (if eligible); protocol packs (VoIP/RTP, Wi-Fi, OT/ICS, telecom); team gateway/budgets; always-on capture service; benchmark publication | Eval-gated; each new skill/protocol has golden cases and owner; no regression on core metrics |

### 8.2 What not to build (at least not first)

- **A raw pcap upload website.** It draws privacy objections and "just run tshark" dismissal. If you offer cloud at all, make it explicit, opt-in, redacted, and never the default.
- **GUI automation / screen scraping.** The CLI is deterministic and cross-platform; the GUI is for human handoff.
- **A free-form shell agent.** Typed tools, allowlists, caps, and audit logs.
- **Ten standing protocol agents.** One strong Lead + Verifier + skills first; add specialists only on measured bottlenecks.
- **A "ChatGPT login" built on cookies/session tokens.** Use MCP hosts, API keys, official SIWC, or unmodified official CLIs.
- **A giant protocol-knowledge RAG system before the basics work.** Start with a field/filter catalog from `tshark -G fields` and versioned skills; add retrieval only when evals show knowledge gaps.

### 8.3 Decisions needed from you

| Option | What it is | Pros | Cons | Fit |
|---|---|---|---|---|
| **A. Trusted assistant inside existing AI clients** (MCP server + skills) | Users run our server/skills in Claude Code, Codex CLI, Cursor, VS Code, LM Studio, etc. | Fastest to build; host handles login/subscriptions; fits existing workflow; privacy story is local; easiest to evaluate | Less control over UX/branding; dependent on MCP host features; standalone subscription users still need a host or API key | **Recommended MVP** |
| **B. Standalone local desktop workbench** | Own UI + provider profiles + local engine | Full control of UX, provider routing, reports, team features; can support SIWC directly | More build (UI, provider adapters, auth, updates); must earn trust against "why another app?" | Best as Phase 3 thin UI over the same engine |
| **C. Wireshark-native panel/plugin** | Qt/C++ or Lua plugin inside Wireshark (cf. Wire-Orchestrator, SharkBot) | Closest to where engineers already work; selected-packet context | Highest coupling to Wireshark internals/versions; packaging across OSes; harder to do large-capture/agentic workflows; security review of plugin | A later companion, not the first build |

**Other decisions to make before Phase 1:**

- **Primary user:** individual network engineer / consultant vs. SOC analyst vs. enterprise team. The MVP features differ (vendor-report workflow vs. threat triage vs. multi-user governance).
- **Open-source or proprietary?** Open-source unlocks SIWC eligibility and community trust; commercial requires partner onboarding for SIWC and a clear data policy.
- **First protocol wedge:** general troubleshooting (slow app/TCP/DNS/TLS) vs. security triage vs. a vertical (VoIP, Wi-Fi, OT). General troubleshooting is the broadest and best represented in Reddit pain points.
- **Local model floor:** which local models pass the tool-calling eval on your golden set? Do not promise "local-only" until a local route passes.
- **Data policy:** default local, explicit egress manifest, retention limits, encryption at rest; decide whether any cloud upload is ever offered.

### 8.4 Risks and mitigations

| Risk | Why it matters | Mitigation |
|---|---|---|
| **False confidence / hallucinated findings** | Models can sound convincing while miscounting packets or inventing events; valid filters matching nothing look like "traffic isn't there" | Deterministic tools, coverage ledger, citation validation, fresh-context Verifier, "no fault/insufficient evidence" outcomes, golden corpus + `pass^k` |
| **Silent data loss** | Truncation, sampling, chunking, encryption, or parser limits hide evidence | Report `matched`/`returned`/`truncated`/`next_cursor`; disclose encrypted/truncated/dropped/undecoded; frame maps; never silently trim |
| **Prompt injection via packets** | Payloads, DNS names, filenames, comments can carry instructions | Treat capture text as data; typed tools and policy gates in code; no active actions by default; NetInjectBench-style tests |
| **Privacy leak** | Pcaps contain credentials, PII, customer data, keys | Local-first; redaction; egress manifest; local-only route; no free-tier cloud; strip metadata before sharing |
| **Parser vulnerabilities** | Wireshark dissects untrusted bytes; 2026 advisories are numerous | Pin 5.0.1/4.6.11; patch cadence; non-root analysis; sandbox; no `sharkd` exposure; treat exports as hostile |
| **Provider/ToS drift** | Subscription entitlements and API surfaces change quickly | Provider-neutral core; capability probes; API-key-first; official OAuth/CLI routes only; re-verify terms each release |
| **Wireshark version drift** | Field names/options/defaults differ across 4.x/5.0 and distro builds | Feature detection, version-pinned profiles, `-G fields` cache, CI matrix on 4.6.11 and 5.0.1 |
| **Scope creep** | "Whole platform" backlash; too many agents/protocols dilute quality | Start with 1 Lead + 1 Verifier, 6–7 skills, ~15 tools; eval-gate every addition |

### 8.5 Suggested next step

Approve **Option A + Phase 0/1**: build the read-only offline MCP server + skill pack, coverage ledger, evidence citations, and Verifier workflow; prove it on 20–30 golden captures with an independent evaluation before adding live capture, more agents, or a UI.

---

## Appendix A — Research roster and raw notes

Ten parallel research agents were launched on 18 December 2026. Each wrote a detailed raw note under [`research/raw/`](research/raw/):

| # | Research area | Raw note |
|---|---|---|
| 1 | Wireshark automation surface: CLI tools, tshark recipes, filters, limits | [`01-wireshark-automation-surface.md`](research/raw/01-wireshark-automation-surface.md) |
| 2 | Existing AI/Wireshark projects, commercial tools, gaps | [`02-existing-projects.md`](research/raw/02-existing-projects.md) |
| 3 | Reddit and practitioner pain points (18 evidence cards + 24 supporting threads) | [`03-reddit-pain-points.md`](research/raw/03-reddit-pain-points.md) |
| 4 | AI-specific Wireshark/community discussions (20 items) | [`04-ai-wireshark-community.md`](research/raw/04-ai-wireshark-community.md) |
| 5 | MCP and agent tooling ecosystem, security, tool catalog | [`05-mcp-agent-tooling.md`](research/raw/05-mcp-agent-tooling.md) |
| 6 | Expert troubleshooting playbooks and skills | [`06-expert-workflows.md`](research/raw/06-expert-workflows.md) |
| 7 | Agent architecture, skills, anti-miss design, evaluation | [`07-agent-skills-architecture.md`](research/raw/07-agent-skills-architecture.md) |
| 8 | Provider and subscription integration (OpenAI-compatible, SIWC, Claude, local) | [`08-provider-subscriptions.md`](research/raw/08-provider-subscriptions.md) |
| 9 | Cross-platform runtime, privileges, remote capture, privacy | [`09-cross-platform-runtime.md`](research/raw/09-cross-platform-runtime.md) |
| 10 | Academic and commercial landscape | [`10-academic-commercial-landscape.md`](research/raw/10-academic-commercial-landscape.md) |

**Evidence caveats:** Reddit direct pages/JSON returned 403 to our fetches; comments were recovered via search-indexed snapshots and the PullPush archive API. LinkedIn posts were often visible only as snippets. Project stars/activity are point-in-time and move quickly. Preprints are labeled as such and have not all been peer-reviewed. Research stream 06 extracted TShark 5.0.1 from the official installer and executed core commands against synthetic and upstream captures, which caught several sharp edges (e.g., `-z expert` ignoring `-Y`, generated fields needing `-2`, and `http.time` including reassembled transfer time). During synthesis we also smoke-tested the report's core filter patterns against those synthetic captures (slow HTTP/zero-window, DHCP DORA/NAK, TLS alerts, `-z io,stat`), including the PowerShell `-E separator=,` quoting gotcha. We did not runtime-test every project; commands are otherwise verified against official 5.0.1 documentation, and environment-specific behavior should be validated with the `doctor` self-tests.

---

## Appendix B — Key sources

**Wireshark official**

- Download / current releases — https://www.wireshark.org/download.html
- 5.0.0 release notes — https://www.wireshark.org/docs/relnotes/wireshark-5.0.0.html
- Manual pages — https://www.wireshark.org/docs/man-pages/ (tshark, dumpcap, capinfos, editcap, mergecap, sharkd, dftest, sshdump, wireshark-filter)
- User's Guide (TCP Analysis, Expert Info, Display Filters) — https://www.wireshark.org/docs/wsug_html_chunked/
- Display Filter Reference — https://www.wireshark.org/docs/dfref/
- TLS wiki — https://wiki.wireshark.org/TLS
- Capture privileges — https://wiki.wireshark.org/CaptureSetup/CapturePrivileges
- Security advisories — https://www.wireshark.org/security/

**Projects and tools**

- Wireshark-MCP (bx33661) — https://github.com/bx33661/Wireshark-MCP
- Arkime — https://github.com/arkime/arkime
- PCAP Hunter — https://github.com/ninedter/pcap-hunter
- PcapAnalyzer — https://github.com/sebaandrada-cell/PcapAnalyzer
- TracePcap — https://github.com/NotYuSheng/TracePcap
- WireMCP — https://github.com/0xKoda/WireMCP
- SharkMCP — https://github.com/weirdmachine64/SharkMCP
- mcp-wireshark — https://github.com/khuynh22/mcp-wireshark
- Wire-Orchestrator — https://github.com/marvaToojiro/Wire-Orchestrator
- Kx96xx/tshark-mcp (safety reference) — https://github.com/Kx96xx/tshark-mcp
- nlink-jp/pcap-analyzer-mcp (trust-boundary reference) — https://github.com/nlink-jp/pcap-analyzer-mcp
- Wireshark-MCP advisory CVE-2026-43901 / GHSA-3r68-x3xc-rxpg — https://github.com/bx33661/Wireshark-MCP/security/advisories/GHSA-3r68-x3xc-rxpg
- NESG demo — https://github.com/NESG-group/demo-noms-2027
- Agentic PCAP — https://github.com/maureille/agentic-pcap
- PCAP-LM — https://arxiv.org/abs/2607.28100 · https://blog.apnic.net/2026/11/06/pcap-lm-helping-ai-assistants-read-network-traffic
- Kubeshark — https://github.com/kubeshark/kubeshark
- SharkBot — https://github.com/elkentaro/sharkbot

**Research papers**

- PROBE — https://arxiv.org/abs/2606.06871
- Auditable packet evidence with an agentic LLM — https://arxiv.org/abs/2612.24427
- Do LLMs understand network traces? — https://arxiv.org/abs/2611.22575
- SADE — https://arxiv.org/abs/2605.04530
- FaulT-Bench — https://arxiv.org/abs/2608.27021
- NetInjectBench — https://arxiv.org/abs/2607.10490
- Industrial multi-agent RCA study — https://arxiv.org/abs/2609.21843
- NIKA — https://arxiv.org/abs/2512.16381 · https://github.com/sands-lab/nika
- PCAP-LM — https://arxiv.org/abs/2607.28100

**Community and practitioner sources**

- r/wireshark — 5 GB pcap filter bottleneck — https://www.reddit.com/r/wireshark/comments/127oyls/whats_the_primary_bottleneck_of_parsing_through/
- r/wireshark — fastest way to detect packet loss/latency (2026) — https://www.reddit.com/r/wireshark/comments/1sjx2mx/whats_your_fastest_way_to_detect_packet_loss/
- r/wireshark — 80 GB TLS split decryption — https://www.reddit.com/r/wireshark/comments/1m2dknm/advanced_question_tls_decryption_only_shows/
- r/networking — Wireshark doesn't decrypt HTTPS — https://www.reddit.com/r/networking/comments/13pkyia/wireshark_doesnt_decrypt_https_traffic/
- r/networking — diagnosing retransmits — https://www.reddit.com/r/networking/comments/h0yemd/how_do_you_diagnose_retransmits_in_a_pcap/
- r/networking — TCP spurious retransmission / dup ACK (2026) — https://www.reddit.com/r/networking/comments/1qrguim/what_may_cause_tcp_spurious_retransmission_and/
- r/sysadmin — vendor blames the network — https://www.reddit.com/r/sysadmin/comments/oulusf/clientserver_app_is_slow_vendor_support_blames_my/
- r/networking — Pcap files analyze — https://www.reddit.com/r/networking/comments/1otn6sd/pcap_files_analyze/
- r/networking — "AI assisted" pcap analysis? (2026) — https://www.reddit.com/r/networking/comments/1wcwab0/ai_assisted_pcap_analysis/
- r/wireshark — How does the community feel about AI-assisted capture analysis? (2026) — https://www.reddit.com/r/wireshark/comments/1ssjay2/how_does_the_community_feel_about_aiassisted/
- r/CyberSecurityAdvice — AI chatbots for cybersecurity workflow — https://www.reddit.com/r/CyberSecurityAdvice/comments/1jcxb6r/using_ai_chatbots_for_cybersecurity_workflow/
- SharkFest'25 EU — "Packets never lie, but AI might!" — https://sharkfest.wireshark.org/retrospective/sfeu/presentations25eu/15.pdf
- VIAVI + Chris Greer TFDx — https://techfieldday.com/appearance/viavi-presents-at-tech-field-day-extra-at-cisco-live-us-2025/
- RedRouter — LLM-written Wireshark display filters — https://redrouter.org/blog/wireshark-display-filters-with-llm

**Provider official docs (checked 2026-12-18)**

- OpenAI billing — https://help.openai.com/en/articles/9039756-managing-billing-for-chatgpt-and-the-api-platform
- OpenAI API credits benefit — https://help.openai.com/en/articles/20001626-api-credits-benefit-for-eligible-chatgpt-subscriptions
- OpenAI SIWC — https://developers.openai.com/siwc/ · https://developers.openai.com/siwc/token-sharing-open-source · https://openai.com/en-US/policies/sign-in-with-chatgpt-terms
- OpenAI Codex auth — https://developers.openai.com/codex/auth
- Anthropic billing vs plan — https://support.claude.com/en/articles/9876003-why-is-claude-api-usage-billed-separately-from-my-paid-claude-plan
- Anthropic Claude Code legal/compliance — https://code.claude.com/docs/en/legal-and-compliance
- Anthropic linked billing — https://support.claude.com/en/articles/18467110-offer-linked-billing-in-your-platform
- OpenRouter quickstart — https://openrouter.ai/docs/quickstart · tool calling — https://openrouter.ai/docs/guides/features/tool-calling
- Ollama OpenAI compatibility — https://docs.ollama.com/api/openai-compatibility
- LM Studio OpenAI compatibility — https://lmstudio.ai/docs/developer/openai-compat
- LiteLLM providers — https://docs.litellm.ai/docs/providers.md
- Gemini OpenAI compatibility — https://ai.google.dev/gemini-api/docs/openai
- Npcap guide — https://npcap.com/guide/npcap-users-guide.html

---

## Appendix C — Mini glossary

- **PCAP / PCAPNG:** capture file formats. PCAPNG is the default and supports multiple interfaces, comments, and embedded secrets.
- **Capture filter (BPF):** `-f` / `dumpcap -f`; decides what is recorded; discarded packets are gone.
- **Display filter:** `-Y`; Wireshark's field language; hides packets from the output; the file is unchanged.
- **Stream:** a reassembled conversation (e.g., `tcp.stream == 17`); stream indices can change if a capture is split/filtered.
- **Expert info:** Wireshark's heuristic flags (errors, warnings, notes); hints, not verdicts.
- **TShark:** Wireshark's CLI dissection/analysis tool.
- **Dumpcap:** Wireshark's capture-only engine.
- **MCP (Model Context Protocol):** standard way for AI clients to call external tools; an MCP server exposes typed tools to hosts like Claude Code, Codex CLI, Cursor, or LM Studio.
- **Skill:** a reusable procedure (instructions + optional scripts/references) an agent loads when relevant.
- **Coverage ledger:** a record of every required deterministic check, its frame scope, status, results, and gaps.
- **Verifier:** an independent, read-only agent that challenges findings against the original evidence.
- **SIWC:** OpenAI's "Sign in with ChatGPT" OAuth flow that lets eligible users use their ChatGPT plan in participating/open-source/local apps.
- **OpenAI-compatible:** an API that follows OpenAI's request/response shape (usually `/v1/chat/completions`); tool calling and newer endpoints vary by provider.

