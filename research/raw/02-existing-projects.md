# 02 — Existing AI/Agentic Projects for Wireshark and Packet Capture Analysis

**Research agent #2 · Evidence checked 2026-12-18.** Scope: open-source, commercial, and prototype LLM/agent tools for Wireshark, tshark, sharkd, PCAP/PCAPNG analysis, and adjacent capture platforms. GitHub stats are 2026-12-18 snapshots. **Verified** = repo/docs/paper read directly; README claims are attributed, not runtime-tested here. Strengths/gaps and verdicts are our assessment.

## 1. Executive summary

Four layers: **MCP wrappers around tshark/sharkd** (many, mostly thin/short-lived), **AI-assisted workbenches** (deterministic pipeline + LLM), **platform-native MCP endpoints**, and **research prototypes/benchmarks**. Wireshark has no built-in AI assistant; AI is added via tshark, sharkd, plugins, or separate apps.

Best dedicated open-source MCP: **bx33661/Wireshark-MCP** (448★) — 54 tools, DuckDB index, evidence anchors, reproducible commands, case files, allowlists, eval. Best platform integration: **Arkime 6.7+** (7,621★) — role-gated, permission-aware `POST /mcp` for session search, aggregation, Cont3xt. Best workbenches: **PCAP Hunter** (183★; Zeek+TShark, governed MCP/REST, isolated jobs), **PcapAnalyzer** (263★; 58-detector suite, optional Anthropic chat, local MCP), **TracePcap** (71★; forensics/device discovery, bounded local tool chat).

Most-starred **WireMCP** (612★) is stale since July 2025; source inspection shows shell-interpolated commands and silent truncation. Research leads on trust: NESG (arXiv 2612.24427) pairs fixed-filter MCP views with independent logs; **Agentic PCAP** logs 4,752 investigations across 44 captures and 18 model configs.

**Bottom line:** open source covers most pieces, but no project closes the loop: large-capture indexing + bounded multi-step investigation + claim-level verification + live capture + cross-platform + provider flexibility + independent evaluation. Commercial tools (PacketSafari, Selector, PcapAI, Meraki) lead on verification/ops but are closed, cloud-dependent, or vertical-specific.

## 2. Comparison table (10 most relevant projects)

| Project|Type / AI role|Stars/forks; last push|License; platform|Key strength → key gap |
|---|---|---|---|---|
| **Wireshark-MCP** (bx33661)|tshark/suite MCP; DuckDB index; no LLM|448/53; 2026-12-17|MIT; Python, Win/macOS/Linux|Evidence anchors, index, cases → one maintainer, 73% self-eval, HTTP unauthenticated, loopback-only |
| **Arkime** (native MCP)|Capture/index platform; `POST /mcp`; no LLM|7,621/1,189; 2026-12-18|Apache-2.0; Linux server|Large sessions, RBAC, Cont3xt → query layer, not raw-packet agent |
| **PCAP Hunter** (ninedter)|Zeek/TShark workbench; LLM reports; governed MCP/REST|183/38; 2026-12-14|MIT; Docker (Linux/macOS/WSL2)|Isolation, audit, reports → heavy build, local-only, no remote MCP |
| **PcapAnalyzer** (sebaandrada-cell)|Detector suite + Anthropic chat; local MCP|263/8; 2026-12-16|Apache-2.0; Python/Docker|Broad diagnostics, privacy → Anthropic-only AI, beta, browser cases |
| **TracePcap** (NotYuSheng)|Spring/React/Postgres/MinIO; local LLM with 10 tools|71/7; 2026-12-18|AGPL-3.0; Docker|Forensics/maps, bounded chat → heavy, 327 MB cap, 46 issues, no MCP |
| **WireMCP** (0xKoda)|Node MCP over tshark; 7 tools; no LLM|612/67; 2025-07-09|MIT; Node.js|Most visible, live capture → stale, shell interpolation, silent truncation |
| **SharkMCP** (weirdmachine64)|MCP over sharkd JSON-RPC|78/2; 2026-04-28|MIT; Python + sharkd|Deep tap coverage → stale, no live/index/case/sandbox |
| **mcp-wireshark** (khuynh22)|Python MCP; 14 tools (12 read/2 write)|73/8; 2026-12-11|MIT; Python, PyPI|Safe defaults, IEC 61850 → 10k-packet cap, no index/case/evidence |
| **NESG demo-noms-2027**|Open WebUI → proxy → Hermes Agent → Ollama; fixed-filter MCP|0/0; paper 2026-12-15|Apache-2.0; Linux+NVIDIA|Independent audit log, no raw bytes to model → 4 views, 5-question demo |
| **Agentic PCAP** (maureille)|Benchmark; OpenCode agent + TShark/tcpdump/shell|3/0; 2026-08-03|MIT code / CC BY 4.0 data; Python|4,752 investigations → benchmark only, synthetic, limited attacks |

## 3. Detailed project cards

### 1. Wireshark-MCP (bx33661) — reference open-source MCP
**Verified:** 448★/53 forks; last push 2026-12-17; MIT; Python; 54 tools (`full`). Wraps tshark/suite binaries; DuckDB index; case files; findings with stable IDs, evidence anchors, reproduce commands, ATT&CK hints; allowed-dir writes, read/write annotations, 8k result ceiling; CVE-2026-43901 fixed in v3.0.
**Strengths/gaps:** deepest evidence model; docs show 408× at 1 GB and 10 GB succeeding where four tshark-path questions hit limits. One maintainer; self-published eval: Haiku 5.5 scored 87/120 (73%) with skill, 78/120 without, 68/120 CLI; DNS-tunnel/SYN-scan 0/6. HTTP/SSE is loopback-only, unauthenticated; long jobs not MCP Tasks.
**Verdict:** MCP tool layer (no LLM); best open-source base.

### 2. Arkime 6.7+ native MCP — enterprise capture platform with MCP
**Verified:** 7,621★/1,189 forks; last push 2026-12-18; Apache-2.0; stable v6.9.3 (2026-12-10). `POST /mcp` (since 6.7.0) is off by default; requires `mcpUser` plus service role; reuses web-API permissions/forced search expressions. Settings: `mcpAllowedIps`, `mcpMaxQueryDays=7`, `mcpMaxResultBytes`; exposes session search, aggregations, Cont3xt results with Viewer links.
**Strengths/gaps:** mature large-scale capture, RBAC, enrichment. MCP is a session-index/query surface, not a raw-packet agent; needs Arkime/OpenSearch; no case/verification layer.
**Verdict:** platform-native MCP, no embedded LLM.

### 3. PCAP Hunter (ninedter) — SOC/DFIR workbench with governed agent access
**Verified:** 183★/38 forks; last push 2026-12-14; MIT; Python; 7 open issues; Docker. Zeek+TShark pipeline, 2 GiB/file default, offline egress policy, optional OSINT + local/cloud LLM reports (LM Studio default; Anthropic/OpenAI subscription bridge), STIX/ATT&CK/PDF. Agent access: case-scoped expiring keys, local stdio MCP (no remote MCP), network-less per-job containers, immutable snapshots, fail-closed audit, review-only drafts.
**Strengths/gaps:** strongest open-source governance/isolation; analysis works without LLM. Heavy build; local single-operator UI; MCP capture upload ~1 MiB (REST 100 MiB); LLM mostly narrates.
**Verdict:** AI-assisted workbench + governed agent data plane.

### 4. PcapAnalyzer (sebaandrada-cell) — troubleshooting detectors + optional AI investigation
**Verified:** 263★/8 forks; last push 2026-12-16; Apache-2.0; Python/FastAPI + web UI; created 2026-10-21; beta. README claims 58 detectors (GitHub description says 27) across TCP/DNS/DHCP/TLS/VPN/802.1X/Kerberos/SMB/voice/Wi-Fi/security; TLS keylog decryption, two-capture comparison. Optional Anthropic-only AI chat cites packets with follow-ups; demo mode simulates AI. Local MCP: 8 read-only tools, `--root` allowlist, payloads hidden unless `--allow-content`, 200 MB cap, 8-capture cache.
**Strengths/gaps:** broad diagnostics, local privacy, MCP+CLI+UI. Anthropic lock-in; beta; browser IndexedDB cases; no live-capture emphasis; claims unverified.
**Verdict:** detector suite + optional tool-using AI/MCP.

### 5. TracePcap (NotYuSheng) — forensics workbench with bounded local-LLM chat
**Verified:** 71★/7 forks; 46 open issues; last push 2026-12-18; AGPL-3.0; Java/Spring Boot + React + PostgreSQL + MinIO; Docker. Bundles tshark, nDPI 6, Suricata; 327 MB default cap; recommends 8 GB RAM. Local/LAN OpenAI-compatible LLM only; chat has 10 read-only capture-fixed tools, up to 6 rounds/12 calls, tool trace, filter validation, prompt-injection warning. Device maps, change monitor, roles/audit.
**Strengths/gaps:** best open-source forensics/device discovery + bounded tool chat; local-only models. Heavy stack, 46 issues, AGPL, no MCP, no cloud LLM.
**Verdict:** AI-assisted workbench with real tool use, not MCP.

### 6. WireMCP (0xKoda) — most-starred, stale and unsafe by default
**Verified:** 612★/67 forks; 21 open issues; last push 2025-07-09; MIT; Node.js; 9 commits; one 663-line `index.js`; 7 tools: live capture, stats, conversations, URLhaus checks, `analyze_pcap`, credential extraction.
**Strengths/gaps:** most visible; live capture, credential extraction. Stale ~17 months; source uses `exec` with interpolated interface/path (shell-injection risk), writes `temp_capture.pcap` in CWD, silently trims to 720k chars, no filter/pagination/coverage/allowlist/auth.
**Verdict:** demo-grade MCP wrapper; harden before production.

### 7. SharkMCP (weirdmachine64) — sharkd-based protocol depth
**Verified:** 78★/2 forks; last push 2026-04-28; MIT; Python 3.10+; 5 commits. MCP over sharkd JSON-RPC, one subprocess per PCAP, cached expensive scans. ~30 tools: packet list/detail/fields, filter/field validation, hierarchy, I/O graphs, follow stream (TCP/UDP/TLS/HTTP/2/QUIC/SIP/WebSocket), conversations, expert info, VoIP/RTP, export objects, raw `tap`.
**Strengths/gaps:** deepest sharkd/tap coverage; session isolation. Stale one-day project; no live capture, index, case, or path sandbox; raw `tap` escape hatch.
**Verdict:** capable MCP tool layer; useful feature mine.

### 8. mcp-wireshark (khuynh22) — polished, bounded MCP
**Verified:** 73★/8 forks; 0 open issues; last push 2026-12-11; MIT; Python 3.10+; PyPI. 14 tools (12 read/2 write) with `readOnlyHint`: read/filter/summarize, streams, expert info, protocol stats, IEC 61850 GOOSE/SV/MMS triage, live capture, JSON export. Live capture capped 5 min/10k packets; paths validated; filters checked for shell metacharacters; no `shell=True`.
**Strengths/gaps:** clean install, safe defaults, read/write separation, industrial-protocol niche. 10k-packet cap; no index/case/evidence anchors/multi-capture.
**Verdict:** polished MCP wrapper for small/medium captures.

### 9. NESG demo-noms-2027 / arXiv 2612.24427 — auditable fixed-filter agent
**Verified:** 0★; Apache-2.0; Python; 21 commits; arXiv 2612.24427 (2026-12-15, NOMS 2027 demo). Open WebUI → FastAPI proxy (stages attachment, scope prompt) → Hermes Agent → Ollama (demo pulls Qwen 2.5 72B); MCP tools apply four fixed filters (`pcap_tcp/udp/arp/ip`); a skill selects views; model sees `pcap_ref`, never raw bytes/paths; backend logs `PCAP_VIEW_APPLIED` independently. Five Nmap questions: views 5/5; 3 correct, 1 partial, 1 wrong (handshake packet miscounts despite right evidence).
**Strengths/gaps:** strong auditable architecture. Demo only; 4 views; one capture type; Linux+NVIDIA; eval scripts/sensor excluded.
**Verdict:** constrained agentic pipeline, not a product.

### 10. Agentic PCAP benchmark (maureille) — evaluation infrastructure
**Verified:** 3★; last push 2026-08-03; MIT code + CC BY 4.0 data; Python. 44 PCAPs (30 min: 11 attack + 11 benign × low/high background), 11 attack classes, 6 prompts, 18 model/reasoning configs, 4,752 investigations. OpenCode agent with TShark/tcpdump/shell; only PCAP path + generic attack descriptions; full trajectories/dashboard.
**Strengths/gaps:** largest open trace corpus for tool-using PCAP agents; tests background traffic. Benchmark only; synthetic; limited attack families; unrestricted shell unsafe outside isolation.
**Verdict:** evaluation harness for new agents.

## 4. Also considered (verified, but secondary or adjacent)

- **In-editor/in-Wireshark plugins:** **Wire-Orchestrator** (0★, GPL-2.0; Wireshark 5.0/4.6 Qt panel + Rust MCP helper; 21 tools, 34 skills, 6 subagents; cloud/local models; redaction, permissions/undo, loopback + session secret; closest "agent inside Wireshark," unproven); **PCAP Lens** (0★ GitHub, MIT, 773 commits; VS Code Wireshark-like viewer, tshark index for millions of packets, 33 triage checks, Copilot agent + read-only MCP, pseudonymization); **SharkBot** (103★, no license, last push 2026-04-22; Lua plugin + browser companion; selected-packet explanation/filters; rule-based default, AI opt-in).
- **AWS PCAP Analyzer MCP** (15★, MIT-0, updated 2026-12-10): 46 tools, live capture, TCP/TLS/QUIC/BGP/DNS/PQC; local stdio or AgentCore Gateway + Lambda + S3 + Cognito; strong cloud blueprint, no index/case/evidence.
- **Other MCP wrappers:** `jayimu/Wireshark_mcp` (76★, MIT, SSE, Chinese, last push 2026-02-04); `nlink-jp/pcap-analyzer-mcp` (1★, MIT, Go, 12 tools; rootless Podman, network-none, digest-pinned tshark, read-only capture, SHA-256, matched/returned counts, prompt-injection framing, defanged objects — strong security design, tiny adoption).
- **Commercial:** **PacketSafari** (preliminary + independent verification + final; frames/filters/streams/fields; up to 1 GB; SaaS/dedicated/on-prem; enterprise pricing, free evaluation); **Selector Packet Copilot** (online chat-with-PCAP; MCP/agent-native v3 advertised; retention/pricing unverified); **PcapAI** (open-source Rust MCP client 1★, 2 tools; uploads to S3 `us-west-2`; 20 MB guest/100 MB paid; remote MCP `pcapai.com/mcp`; not offline); **Cisco Meraki AI PCAP Analyzer** (GA 2026-05-28; MR Advanced + Proactive PCAP; uploads to AI cloud; frame highlights + plain-English RCA; wireless-specific).
- **Adjacent:** **Kubeshark** (12,181★, Apache-2.0; K8s eBPF L4/L7, TLS decryption, MCP + AI skills, `mcp:use` capability, redaction; not PCAP/Wireshark).
- **Non-AI foundations:** NetworkMiner (v3.2, 2026-10-07; free + $1,300 Pro; artifact/credential extraction), Zeek (8,376★), BruteShark (3,438★; 2023), CapAnalysis (89★; old), Termshark (10.1k★ TUI), PCAPdroid (5.5k★ Android capture/decryption).
- **Research:** **PCAP-LM** (Orange/APNIC, arXiv 2607.28100, Nov 2026): PacketGlyphs, ~800× fewer tokens than tshark text; 99.3% vs 51% on 10 forensic questions over 30 captures vs length-truncated baseline; lossy (no payloads/sequence numbers/exact timings; missed retransmissions in ~25% of affected proxied captures; only encrypted downloads tested), side-index to frames. **NetGPT** (37★, arXiv 2304.09513) is traffic pretraining, not a Wireshark agent.
- **Checked, no relevant project:** "Sharktopus" (unrelated GitHub hits), "Wireshark Copilot" (no notable exact-name project; closest are SharkBot, SharkAI, Wire-Orchestrator, PCAP Lens). "packet-whisperer" = Local Packet Whisperer (153★, MIT; Ollama+PyShark local chat; pktai TUI successor 30★). Official release notes show no built-in AI assistant.

## 5. Gap analysis

**What works:** deterministic decoding (tshark/sharkd/Zeek/Suricata/nDPI), artifact/credential extraction, report generation, large-capture indexing (Wireshark-MCP DuckDB, Arkime, PCAP Lens), safe packaging (PCAP Hunter job isolation, Arkime RBAC, nlink-jp containers), and UX inside existing tools (VS Code, Wireshark panels, MCP clients).

**Recurring gaps:**

1. **Claim-level verification.** Auditability is approached only by Wireshark-MCP (evidence anchors + reproduce commands), PCAP Hunter (snapshot/evidence IDs), NESG (independent tool log), TracePcap (tool trace/filter checks), and commercial PacketSafari (independent verification). Most wrappers return raw tshark text; none checks prose claims against cited frames. Wireshark-MCP's 73% eval (DNS tunnel/SYN scan 0/6) and NESG's miscounted handshake packets show why.
2. **Large captures without silent loss.** Wireshark-MCP and PCAP Lens index; Arkime pre-indexes sessions; PCAP-LM compresses lossily. Most wrappers dump JSON or truncate silently (WireMCP at 720k chars). Missing: a standard overview→drill-down contract reporting matched/returned/omitted and linking summaries to frames; PCAP-LM's side-index is untested beyond encrypted downloads.
3. **Live capture with agent-safe stopping rules.** Live capture exists, but caps are simplistic (5 s default, 5 min/10k packets, 1 h/100 MiB) and detection workbenches are mostly offline. No open project offers agent-driven capture → triage → targeted re-capture with ring buffers, quotas, and evidence retention.
4. **Multi-step investigation and falsification.** Case files (Wireshark-MCP) and TracePcap's 6-round chat exist, but most tools are single-shot. None systematically records hypotheses, contradictory evidence, ruled-out alternatives, and abstentions; Agentic PCAP evaluates classification with unrestricted shell.
5. **Provider flexibility vs. privacy.** MCP servers inherit any client model, but workbenches vary: PcapAnalyzer is Anthropic-only, TracePcap local/LAN-only, PCAP Hunter mixes local/subscription/cloud, SharkBot multi-provider. No shared egress-manifest/redaction standard; commercial tools often upload to vendor cloud.
6. **Security against hostile captures/agents.** Strong examples exist (PCAP Hunter network-less containers + fail-closed audit; Wireshark-MCP allowlists + CVE fix; Arkime permissions; nlink-jp container; Wire-Orchestrator redaction), but many wrappers use string-built shell commands, arbitrary paths, no auth, or raw HTTP. Prompt injection via packet text is acknowledged by few (TracePcap, PCAP Hunter, nlink-jp, Wire-Orchestrator, NESG).
7. **Cross-platform and independent evaluation.** Windows support is uneven (PCAP Hunter Docker/WSL2; TracePcap multi-container; nlink-jp Podman; NESG Linux+NVIDIA). Evidence is fragmented: Wireshark-MCP (20 scenarios × 3 paths × 2 runs, one small model), Agentic PCAP (4,752 synthetic runs), NESG (5 questions), PCAP-LM (30 captures). No independent cross-tool/multi-model benchmark covers real incidents, large files, live capture, citation precision/recall, coverage honesty, cost, latency, and prompt-injection resistance.

## 6. Opportunities

1. **Build on Wireshark-MCP's evidence contract, not another thin wrapper.** Add a model-agnostic verifier that re-executes cited filters/frames, checks numeric claims, flags overclaims, and logs an audit trail; contribute live/streaming and MCP Tasks upstream.
2. **Hybrid overview + lossless drill-down.** Combine a lossy global view (PCAP-LM-style glyphs or deterministic summary) with a DuckDB/Parquet index and frame-level side-index; make coverage/omission reporting first-class.
3. **Investigation memory and falsification.** Case files storing hypotheses, evidence for/against, ruled-out alternatives, capture gaps, and verdicts; export a replayable audit report. Addresses NESG reasoning failures and "falsification" requests.
4. **Safe-by-construction execution.** Default to read-only, allowlisted, containerized tshark/sharkd; per-tool permissions; untrusted-content fencing; live-capture quotas/stop conditions; explicit egress/redaction policy for hosted models.
5. **Provider-flexible, in-workflow UX.** Local-first MCP/Skill/CLI layer for Claude Code/Codex/Cursor/VS Code plus optional Wireshark panel; multi-provider routing with transparent data boundaries, not a destination app.
6. **Public evaluation harness.** Combine Agentic PCAP, Wireshark-MCP's 20 scenarios, PCAP-LM's questions, and real incident captures into an independent benchmark measuring citation precision/recall, coverage calibration, filter validity, cost/latency, and prompt-injection resistance across models.
7. **Vertical protocol packs.** Telecom (5G NGAP/GTP/Diameter), IEC 61850, OT/Modbus, VoIP/RTP, and Wi-Fi are high-value wedges where generalists fail.

## 7. Sources

- Wireshark-MCP: https://github.com/bx33661/Wireshark-MCP · https://github.com/bx33661/Wireshark-MCP/blob/main/ROADMAP.md · https://github.com/bx33661/Wireshark-MCP/blob/main/docs/architecture.md · https://github.com/bx33661/Wireshark-MCP/blob/main/docs/findings-and-cases.md · https://github.com/bx33661/Wireshark-MCP/blob/main/docs/capture-index.md · https://github.com/bx33661/Wireshark-MCP/blob/main/docs/agent-evaluation-results.md · https://github.com/bx33661/Wireshark-MCP/blob/main/SECURITY.md
- Arkime: https://github.com/arkime/arkime · https://arkime.com/settings · https://github.com/arkime/arkime/releases · https://github.com/arkime/arkime/blob/main/release/config.ini.sample · https://arkime.com/roles
- PCAP Hunter: https://github.com/ninedter/pcap-hunter · https://github.com/ninedter/pcap-hunter/blob/main/docs/AGENT_USAGE.md · https://github.com/ninedter/pcap-hunter/blob/main/docs/AGENTIC_RELEASE_PLAN.md
- PcapAnalyzer: https://github.com/sebaandrada-cell/PcapAnalyzer · https://github.com/sebaandrada-cell/PcapAnalyzer/blob/main/docs/mcp.md
- TracePcap: https://github.com/NotYuSheng/TracePcap · https://notyusheng.github.io/TracePcap/features/capture-chat.html
- WireMCP: https://github.com/0xKoda/WireMCP · https://github.com/0xKoda/WireMCP/blob/main/index.js
- SharkMCP: https://github.com/weirdmachine64/SharkMCP
- mcp-wireshark: https://github.com/khuynh22/mcp-wireshark
- NESG demo / paper: https://github.com/NESG-group/demo-noms-2027 · https://arxiv.org/abs/2612.24427
- Agentic PCAP: https://github.com/maureille/agentic-pcap · https://huggingface.co/datasets/maureille/agentic-pcap · https://agentic-pcap.aureille.org/
- Wire-Orchestrator: https://github.com/marvaToojiro/Wire-Orchestrator
- PCAP Lens: https://github.com/DenPaz/pcap-lens
- SharkBot: https://github.com/elkentaro/sharkbot
- SharkAI: https://github.com/raven-dev-io/sharkai
- Local Packet Whisperer / pktai: https://github.com/kspviswa/local-packet-whisperer · https://github.com/kspviswa/pktai
- AWS PCAP Analyzer MCP: https://github.com/aws-samples/sample-pcap-analyzer-mcp
- Other MCP wrappers: https://github.com/jayimu/Wireshark_mcp · https://github.com/nlink-jp/pcap-analyzer-mcp
- Commercial: https://packetsafari.com/agent/ · https://packetsafari.com/pricing/ · https://selector.ai/network-llm-copilot · https://pcapai.com/docs/mcp · https://github.com/pcap-ai/mcp-server · https://community.meraki.com/t5/Feature-Announcements/Introducing-AI-Packet-Analyzer-The-Industry-s-First-AI-Driven/ba-p/291080 · https://documentation.meraki.com/Platform_Management/Dashboard_Administration/Troubleshooting_and_Support/Troubleshooting/AI_PCAP_Analyzer
- Kubeshark: https://github.com/kubeshark/kubeshark · https://docs.kubeshark.com/en/mcp
- Non-AI tools: https://www.netresec.com/?page=NetworkMiner · https://github.com/zeek/zeek · https://github.com/odedshimon/BruteShark · https://github.com/xplico/CapAnalysis · https://github.com/gcla/termshark · https://github.com/emanuele-f/PCAPdroid
- Research: https://blog.apnic.net/2026/11/06/pcap-lm-helping-ai-assistants-read-network-traffic · https://arxiv.org/abs/2607.28100 · https://github.com/ict-net/NetGPT · https://arxiv.org/abs/2304.09513
- Wireshark release notes: https://www.wireshark.org/docs/relnotes/
