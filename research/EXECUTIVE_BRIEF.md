# Agentic Wireshark â€” Executive Brief

**Date:** 18 December 2026 Â· **Baseline:** Wireshark 5.0.1 (current stable)  
**Research inputs:** 10 parallel research agents, 10 raw notes, official Wireshark docs, GitHub, Reddit/community threads, 2024â€“2026 papers, current provider docs  
**Full report:** [`RESEARCH_REPORT.md`](RESEARCH_REPORT.md) Â· **Raw research:** [`raw/`](raw/)

---

## The one-sentence answer

Build a **local-first, Wireshark-native AI analyst** in which the LLM acts as a **lead investigator** and `tshark`/`dumpcap` act as its **deterministic lab instruments** â€” start with **one Lead Analyst + one independent Verifier**, **14 skills**, and **~15 typed tools** backed by a coverage and evidence ledger.

More agents do **not** fix missed packets. Full-file deterministic checks, coverage accounting, exact frame citations, and independent verification do.

---

## What the research found

| Question | Short answer |
|---|---|
| **Can Wireshark be automated?** | Yes â€” through the CLI (`tshark`, `dumpcap`, `capinfos`, `editcap`, `mergecap`, `sharkd`). The GUI has no official automation API, and Wireshark 5.0.1 has no built-in AI assistant. |
| **What do engineers actually want?** | A large, noisy capture turned into a **defensible root cause with frame evidence** â€” fast. Top pain points: large captures/performance, TLS decryption, misleading TCP labels, root-cause triage, filter confusion, and privacy/trust. |
| **What already exists?** | A fast-growing ecosystem of MCP servers and AI workbenches. The strongest open-source base is **Wireshark-MCP (bx33661)** â€” 54 tools, DuckDB index, evidence anchors, cases, author-published evaluation (73% with skill on a small model). Use a patched version and restricted profile/dirs (CVE-2026-43901 showed pcap prompt injection â†’ arbitrary file write in older versions). **Arkime** has native MCP for indexed enterprise captures. **PCAP Hunter**, **PcapAnalyzer**, and **TracePcap** are strong workbenches. |
| **What is missing?** | No open project closes the full loop: large-capture index **+** bounded multi-step investigation **+** claim-level verification **+** live capture **+** cross-platform deployment **+** provider flexibility **+** independent evaluation. |
| **How many agents?** | **1 Lead Analyst + 1 Verifier** (fresh context, read-only) for v1. Optional Report Writer and ephemeral specialists only when evaluations prove a bottleneck. Hard ceiling of **3 standing LLM agents** for v1. Capture, coverage accounting, query execution, and evidence validation should be deterministic services, not agents. |
| **Which skills?** | **14 skills**; start with 7 for the MVP: `capture-intake`, `coverage-audit`, `tcp-health`, `dns-analysis`, `tls-decryption`, `slow-app-triage`, and `reporting`. Later add HTTP/web, large-capture triage, capture setup, anomaly hunting, hypothesis testing, evidence verification, redaction, and protocol packs. |
| **How do we avoid missing a single point?** | Engineer **"no silent misses"**: every required deterministic check runs over every frame or is listed as a gap; every finding cites frame numbers, field values, and query IDs; a fresh-context Verifier re-runs the evidence; encrypted, truncated, dropped, or undecoded traffic is disclosed. Do not promise literal omniscience. |
| **What about subscriptions?** | A subscription is **not** a general API key. For subscription users, ship as an **MCP server + skills inside their existing AI client** (Claude Code, Codex CLI, Cursor, LM Studio, etc.) so the host app handles login. For a standalone app, use API keys / OpenAI-compatible endpoints, optional official **Sign in with ChatGPT** for eligible open-source/local apps, or local Ollama/LM Studio. **Never** scrape cookies or session tokens. |
| **Windows, Linux, macOS?** | CLI-first. Run a privileged **capture broker** (`dumpcap`, Npcap/NpcapHelper, Linux `dumpcap` caps, macOS ChmodBPF) and unprivileged `tshark` analysis workers. Pin Wireshark 5.0.1/4.6.11 and feature-detect older installs. |

---

## Why this design? Three pieces of evidence

1. **More agents are not the answer.** A 2026 industrial study found no consistent quality advantage for orchestrated multi-agent RCA over a single agent, and higher cost/latency. Anthropicâ€™s multi-agent research system used roughly 15Ã— the tokens of chat for breadth-first work â€” a poor fit for tightly coupled packet evidence.
2. **Verification is the quality lever.** In the PROBE study of 104 Wi-Fi capture reviews, a single-pass LLM missed critical frames in 35% of cases; naive majority voting made things worse (weighted F1 0.912 â†’ 0.842); **evidence-grounded reconciliation** lifted it to **0.957** with a **96% auto-accept rate**.
3. **Correct tools still need a verifier.** In a December 2026 on-prem agentic pipeline, the model chose the correct protocol views 5/5 times, but answered only 3 correctly, 1 partly, and 1 incorrectly. The errors were **reasoning errors**, not filter errors.

---

## What the product should look like

```
User question
   â”‚
   â–¼
Host orchestrator (policy, budgets, approvals, trace)
   â”‚
   â”œâ”€â”€â–º Lead Analyst (LLM + skills) â”€â”€â–º typed tool gateway â”€â”€â–º tshark / dumpcap / capinfos / editcap
   â”‚                                      â”‚
   â”‚                                      â””â”€â”€â–º case workspace: manifest, coverage ledger, queries, findings, evidence
   â”‚
   â””â”€â”€â–º Verifier (fresh context, read-only) â”€â”€â–º re-runs cited queries; pass / reject / unresolved
```

**MVP delivery mode:** an **MCP server + skill pack** that runs inside AI clients the user already has. No new destination web app, no pcap uploads, no credential handling.

**Standalone app later:** a thin local UI over the same engine, with provider profiles (OpenAI-compatible, Anthropic, OpenRouter, Ollama, LM Studio, vLLM, LiteLLM).

---

## A good answer vs. a bad answer

**Bad:** â€œThe network is losing packets and causing slowness. Increase bandwidth.â€

**Good:** â€œBetween 10:02:14 and 10:02:19, TCP stream 17 (client 10.0.0.22 â†’ server 10.0.0.80) shows 18 retransmissions and a zero-window advertisement from the client. Frames 4,123, 4,141, 4,160, and 4,182 show the receiver window dropping to 0 while the network RTT stays near 2 ms. This is **receiver-side backpressure**, not WAN loss. Evidence: queries Q-014â€“Q-019. Coverage: 1,200,000/1,200,000 frames scanned for the required checks; 9 TLS flows were not decrypted (no keylog); no capture drops reported. Unknown: why the client application stopped reading â€” needs client-side logs.â€

---

## Recommended next step

Approve a **Phase 1 MVP**: read-only offline PCAP analysis, delivered as an MCP server + skill pack, with the coverage ledger, evidence citations, and Verifier gate built in from day one. Defer live capture, multi-agent specialists, and the standalone UI until the evaluation harness proves they are needed.

**Three direction options are laid out at the end of the full report:**

- **A. Trusted assistant inside existing AI clients** (MCP server + skills) â€” recommended.
- **B. Standalone local desktop workbench** â€” more control, more build.
- **C. Wireshark-native panel/plugin** â€” closest to the GUI, highest coupling.

---

## Key sources

- Wireshark 5.0.1 docs & release notes â€” https://www.wireshark.org/docs/ Â· https://www.wireshark.org/docs/relnotes/wireshark-5.0.0.html
- Wireshark-MCP â€” https://github.com/bx33661/Wireshark-MCP
- PROBE (arXiv:2606.06871) â€” https://arxiv.org/abs/2606.06871
- Auditable packet evidence agent (arXiv:2612.24427) â€” https://arxiv.org/abs/2612.24427
- Reddit pain points â€” https://www.reddit.com/r/wireshark/comments/1sjx2mx/ Â· https://www.reddit.com/r/networking/comments/1wcwab0/ai_assisted_pcap_analysis/
- OpenAI SIWC â€” https://developers.openai.com/siwc/ Â· Anthropic Claude Code legal â€” https://code.claude.com/docs/en/legal-and-compliance
- Full source list in [`RESEARCH_REPORT.md`](RESEARCH_REPORT.md).

