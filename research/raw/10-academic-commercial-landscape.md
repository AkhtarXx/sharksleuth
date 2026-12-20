# 10 — Academic & Commercial Landscape: LLM/Agentic Packet-Capture Analysis

*Research date: 2026-12-18. Scope: papers, benchmarks/datasets, commercial products, lessons, and white space for an open, provider-agnostic, Wireshark-native agent. Titles, authors, venues and URLs were checked against the arXiv API, vendor sites and search indexes; preprints are labeled as such.*

## Executive summary

- **Four clusters since 2024:** packet/trace QA and evidence-grounded diagnosis (PROBE, PCAP-LM, trace-QA study, Wireshark-MCP pipeline); emulated troubleshooting agents/benchmarks (NIKA, SADE, FaulT-Bench, NetConfArena, NetAgentBench); network-ops RCA (RCA Copilot, TeleLogs, TeleCom-Bench); traffic foundation models/classification (NetGPT, NetBench, ETooL, MERLOT). Only the first is packet-first.
- **Constraining the LLM beats scaling it.** Deterministic normalization, protocol-aware filtering, predefined display filters behind MCP tools, evidence reconciliation, explicit diagnostic policy and symbolic solvers beat free-form prompting. SADE gains +37 pp root-cause F1 (22 pp from policy alone); PROBE reaches 0.957 evidence F1 versus 0.912 single-pass.
- **Recurring failures:** fabricated protocol events, missed critical frames (35%), overconfident self-scores (71% at 0.95), over-diagnosis with no fault, context overflow from raw `tshark -V`, prompt injection (82.5% unsafe actions naive), multi-turn instability.
- **Commercial 2025–2026 is suite-centric.** Wireshark has **no built-in AI assistant** as of 5.0.1 (2026-12-16). Meraki shipped an AI Packet Analyzer (Early Access, Feb 2026); NETSCOUT, Riverbed, Endace, Gigamon, NetBrain, Forward Networks, ThousandEyes, LiveAction/BlueCat, Kentik and Aviz now market AI copilots bound to their own telemetry or models. PCAP-AI startups and community Wireshark MCP servers are cloud-upload, single-capture or fragmented.
- **White space:** an open, local-first, provider-agnostic, Wireshark-native agent treating `tshark`/`sharkd` as deterministic evidence tools, with frame-cited answers, deterministic reliability scoring, explicit "no fault / insufficient evidence" outcomes, and an open evaluation harness.

## 1. Academic research table

| Work (authors, venue/year) | Focus | Key finding | Link |
|---|---|---|---|
| **PROBE** — Henry, Pradhan, Popovic (arXiv:2606.06871, 2026) | 802.11 capture diagnosis, 87 enterprise Wi-Fi captures | Single-pass LLM: evidence F1 0.871→0.912 but misses critical frames in 35%; naive voting 0.842; evidence-grounded reconciliation 0.957 F1, 96% auto-accept; LLM confidence uninformative (71% say 0.95) | arXiv:2606.06871 |
| **Diagnosis as Percolation on an Evidence Graph** — Henry, Pradhan, Choukir (arXiv:2611.19584, 2026) | Evidence graphs for multi-LLM 802.11 diagnosis | Reconciliation lifts F1 0.912→0.964 mainly by dropping isolated citations; connectivity is not a valid confidence measure | arXiv:2611.19584 |
| **From Natural-Language Questions to Auditable Packet Evidence with an Agentic LLM** — de la Vega-Soriano et al. (arXiv:2612.24427, 2026; NOMS 2027 demo under review) | On-prem LLM + MCP tools with predefined protocol filters; independent audit log; no raw-byte access | Five questions on one Nmap capture: 5/5 right views, 3 correct / 1 partial / 1 wrong; errors in reasoning, not filtering | arXiv:2612.24427 |
| **Do LLMs Understand Network Traces?** — Gosálvez-White et al. (arXiv:2611.22575, 2026; NOMS 2027 submission) | QA over CICIDS2017 benign traffic: raw dumps vs protocol-filtered views | Filtering cuts prompt size and improves accuracy; LLM judge validated against humans | arXiv:2611.22575 |
| **PCAP-LM** — Marjou, Tamic, Jaffeux-Cheniout (arXiv:2607.28100, 2026) | Flow-centric LLM-native text encoding (PacketGlyphs, PMI-BPE, `@REFS` index) for TLS bulk traffic | 812× smaller than `tshark -V`; QA 99.3% vs 51.0% for token-matched `tshark -V`; 24% false negatives on TCP retransmissions; one corpus | arXiv:2607.28100 |
| **NIKA** — Wang et al. (arXiv:2512.16381, 2025; v2 2026) | Benchmark + evaluation framework for agents on emulated-network troubleshooting | Open harness (`sands-lab/nika`); earlier playground proposal at ACM SIGCOMM NGNO 2025 (arXiv:2507.01997) | arXiv:2512.16381 |
| **SADE** — Tseng et al. (arXiv:2605.04530, 2026) | Phase-gated Cisco-style troubleshooting policy + fault-family skills | +37 pp root-cause F1 over ReAct+GPT-5 on 523 held-out NIKA incidents; 22 pp from policy alone with the same Claude Sonnet backend | arXiv:2605.04530 |
| **FaulT-Bench** — Tseng et al. (arXiv:2608.27021, 2026) | 200 scenarios with false fault reports, wrong attribution, wrong claims; five reporter personas | Agents saturate on accurate tickets but over-diagnose healthy networks; confident wrong tickets handled as well as accurate ones; vague tickets hurt most | arXiv:2608.27021 |
| **NetConfArena / NetAgentBench** — Liu et al. (arXiv:2608.23179); Twabi et al. (arXiv:2604.09678), 2026 | Closed-loop and multi-turn network configuration benchmarks | Failures include spec adherence and planning (480 instances, 3,840 trajectories); expert tasks trigger "exploration meltdown" and "coherence collapse" | arXiv:2608.23179; arXiv:2604.09678 |
| **NetInjectBench** — Shayoni et al. (arXiv:2607.10490, 2026) | Indirect prompt injection via tickets/alerts/logs in NetOps agents | Naive execution: 82.5% unsafe tool actions; prompt-only defenses 10–26% unsafe; metadata-aware policy gate 0/240 unsafe, 99.17% usefulness | arXiv:2607.10490 |
| **TeleCom-Bench** — Xiao et al. (KDD 2026; arXiv:2605.18025) | 12 sets, 22,678 samples; knowledge + six workflow tasks | "Execution wall": ~90% on intent/entity tasks, ~30% on procedural execution (solution generation) | arXiv:2605.18025 |
| **NetGPT** — Meng et al. (arXiv:2304.09513, 2023) | Generative pretrained transformer for traffic understanding/generation (not an agent) | Multi-pattern traffic modeling beats task-specific baselines; distinct from Chen et al.'s NetGPT architecture (arXiv:2307.06148) | arXiv:2304.09513 |
| **LLM traffic classification** — Antari et al. (arXiv:2503.02141, 2025); ETooL (IEEE TIFS 2025; arXiv:2505.20866); MERLOT (arXiv:2411.13004, 2024) | Zero/few-shot GPT-4o/Gemini; instruction-tuned LLM; distilled LLM mixture-of-experts | Zero/few-shot LLMs trail XGBoost/Transformer (97.56%/98.95%); fine-tuning/distillation closes the gap under distribution shift | arXiv:2503.02141; arXiv:2505.20866; arXiv:2411.13004 |
| **RCA Copilot / TeleLogs** — Shan et al. (IEEE ICC 2025; arXiv:2507.03224); Sana et al. (arXiv:2507.21974, 2025) | Statistical tests + LLM reasoning + retrieval for RCA; curated 5G RCA dataset with SFT+RL | LLM explanations/actions atop telemetry; open reasoning LLMs need domain adaptation | arXiv:2507.03224; arXiv:2507.21974 |

## 2. Datasets and benchmarks

| Name | What it is | Use and limitation |
|---|---|---|
| **NIKA** (`github.com/sands-lab/nika`) | Emulated-network incidents, agent tool interface, harness | Best current troubleshooting-agent benchmark; CLI/config-centric, not a labeled PCAP-QA corpus |
| **FaulT-Bench** (arXiv:2608.27021) | 200 scenarios incl. false-premise tickets and reporter personas | Tests abstention/"no fault"; not PCAP-first |
| **TeleCom-Bench / TeleLogs** (arXiv:2605.18025; arXiv:2507.21974) | Telecom workflow tasks; 5G RCA problems | Domain and procedural evaluation; no frame-level evidence |
| **NetConfArena / NetAgentBench / AIOps2025+RCA100** (arXiv:2608.23179; arXiv:2604.09678; arXiv:2606.29193) | Config-agent and microservice failure-diagnosis benchmarks (AIOps2025/RCA100: 500+ labeled cases) | Adjacent; useful for harness/scoring design, not packet evidence |
| **NetBench** (arXiv:2403.10319) | 7 public datasets, 20 classification/generation tasks for foundation models | Classification/generation, not interactive QA |
| **CIC-IDS2017 / CSE-CIC-IDS2018** (UNB CIC) | Flow CSVs plus PCAPs of benign and attack traffic | Used in the trace-QA study; flow-level labels, no QA/evidence labels |
| **MAWI Traffic Archive** (`mawi.wide.ad.jp/mawi`) | Real backbone traces (WIDE Project) | Scale/robustness testing; unlabeled, privacy-sensitive |
| **Wireshark SampleCaptures** (`wiki.wireshark.org/SampleCaptures`) | Protocol-diverse small captures | Smoke tests for dissectors/filters; no ground-truth QA |
| **Private corpora** | PROBE's 87 Wi-Fi captures; PCAP-LM's 30-file 5G/4G TLS 1.3 set | Show what is possible; not open |

**Gap:** no public, frame-labeled, multi-protocol packet-QA/diagnosis benchmark with "no-fault" and false-premise cases, filter-correctness checks and prompt-injection tests.

## 3. Commercial landscape

| Vendor / product | Verified AI capability (as of 2026-12-18) | Relevance / gap |
|---|---|---|
| **Wireshark** (Wireshark Foundation) | 5.0.0/5.0.1 (Dec 2026): no built-in AI assistant or LLM integration; release news mentions AI only regarding AI-assisted vulnerability reports. Surfaces: `tshark`, `sharkd` JSON API, Lua, extcap; SharkFest'26 US has an "NGNE with AI" talk | Open substrate; no official MCP server or agent |
| **Cisco Meraki — AI Packet Analyzer** (Proactive PCAP, Early Access, 2026-02-09) | Auto-captures failed client connections, uploads to AI cloud, multimodal RLHF model, visual timeline, plain-English RCA and remediation (e.g., EAPOL timeout) | Closest shipped PCAP-QA agent; Meraki-only, cloud upload, one use case |
| **Cisco ThousandEyes — Views Explanations** | Cisco AI Assistant explains synthetic-test telemetry and RCA context | Telemetry explanation, not raw packet analysis |
| **NETSCOUT — nGenius Copilot** (GA 2026-09-29) | Natural-language Q&A over Smart Data/nGeniusONE with explanations and visualizations; Omnis Streamer exposes a built-in MCP server | Bound to NETSCOUT instrumentation; evidence-based positioning |
| **Riverbed — NPM 360** (2026-09-16) | Riverbed IQ (causal/predictive/generative/agentic AI) + Q chat over AppResponse packets, NetProfiler flows and NPM+ endpoint data; agents can watch devices and propose remediation | Broad suite; packets are one source, not a Wireshark-native copilot |
| **Endace** | Full packet capture "engineered for Agentic AI": full evidence, focused agent access via MCP, human verification; 2026 Cisco Live APJC demo with on-prem LLM + MCP | Recorder/evidence layer; analysis comes from partners/agents |
| **Gigamon — Gigamon AI / Insights** | Agentic AI application over Deep Observability Pipeline telemetry | Visibility-pipeline-centric; not a desktop PCAP analyst |
| **LiveAction (BlueCat) — LiveAssist** | AI dashboard, natural-language interface to LiveNX, agentic RCA; LiveWire packet forensics and Omnipeek in portfolio | Flow/telemetry-first; packet tools are not the AI surface |
| **NetBrain — Agent Team / AI Copilot** (Agentic NetOps, 2026) | Deep Diagnosis, Assessment, Change, Companion agents; live context incl. captures; bidirectional MCP; human approval; model flexibility | Topology/device-centric enterprise platform; strong agent-governance UX |
| **Forward Networks — Forward AI** (2026-01-29) | Agentic system grounded in a mathematical network digital twin; MCP; verification layer for other agents | Config/topology/path verification, not packet evidence |
| **Kentik (Infoblox) — Kentik AI / AI Advisor** | Query Assistant, Journeys troubleshooting, AI Advisor over flow/BGP/SNMP/cloud telemetry | Flow/telemetry analysis; no PCAP evidence |
| **Aviz Networks — Network Copilot 2.0** | Vendor-agnostic NetOps copilot; bring-your-own-LLM, on-prem/air-gapped, connectors, Agent SDK, RBAC | Closest match on openness/BYO-LLM; telemetry/controller-centric, not PCAP |
| **PCAP-AI startups:** NetNerve, PcapAI, PacketSnitch, PacketSafari, SharkAI, llm-shark, Red Hound | Upload/desktop PCAP analysis with LLM summaries, Suricata signatures, MITRE mapping, reports; SharkAI is an open-source Wireshark plugin | Mostly cloud upload, proprietary, single-capture, early; confirms demand and trust/audit gaps |

## 4. Lessons from research

**What works**

- **Deterministic evidence tools + LLM orchestration:** validated display filters, frame-level normalization, independent tool logs and lossless drill-down keep answers checkable.
- **Protocol-aware representation beats raw dumps:** PCAP-LM (99.3% vs 51.0%) and HYVE (50–90% token cuts) show representation matters more than model choice—but lossy views hide events (24% false negatives on retransmissions), so keep a path back to frames.
- **Evidence reconciliation and deterministic reliability scoring:** PROBE reaches 0.957 F1 with 96% auto-accept; dropping unsupported citations helps more than extra reasoning.
- **Explicit diagnostic policy:** SADE's evidence-before-hypothesis workflow adds 37 pp, 22 pp from policy alone.
- **Grounding:** hybrid RAG over derived traffic artifacts (arXiv:2510.13925), fine-tuned small models for solution plans, statistical tests + LLM (RCA Copilot), and symbolic solvers (TypoNet) beat pure LLM reasoning.
- **Evaluation:** structured outputs, per-field assertion matching, and LLM-as-judge validated against humans—without golden references produced by the model under test.

**Failure modes**

- Hallucinated protocol events and missed frames (35% in PROBE; truncated captures worst).
- Uncalibrated confidence (71% at 0.95); never gate on LLM self-assessment.
- Naive ensembles amplify conservative "no issue" verdicts (PROBE: 0.842).
- Over-diagnosis on healthy networks and false-premise tickets (FaulT-Bench); vague tickets hurt more than confidently wrong ones.
- Context overflow: `tshark -V` far exceeds context; naive truncation halves QA accuracy (51.0%).
- Prompt injection: 82.5% unsafe actions naive; prompt-only defenses leave 10–26% unsafe; execution-time authorization boundaries are needed.
- Multi-turn instability/"coherence collapse" (NetAgentBench), planning and spec-adherence failures (NetConfArena), an "execution wall" on procedural tasks (~30% in TeleCom-Bench).
- Multi-agent is not automatically better: no consistent quality gain and higher cost/latency than a single agent (PROFES 2026).
- LLMs as traffic classifiers underperform specialized models unless fine-tuned or distilled.

**Open problems:** no open frame-level packet-QA benchmark; evidence-attribution metrics and calibrated abstention; safe filter generation/validation; scaling to multi-GB and live captures; cross-protocol generalization (most studies cover one protocol); local deployment and PII handling.

## 5. White space for an open, provider-agnostic, Wireshark-native agent

1. **Open, Wireshark-backed tool layer.** A versioned MCP/tool server over `tshark`, `sharkd` and display-filter validation—read-only by default, no raw-byte access unless granted, independent audit log. Community servers (WireMCP ~612★, Wireshark-MCP ~448★) are fragmented; no official Wireshark server exists.
2. **Evidence-first answers.** Every claim maps to frame numbers and fields extracted deterministically; the LLM plans and explains but does not assert unevidenced protocol events. Use deterministic reliability scoring (tool-verified assertions, cross-run stability, evidence coverage), not model self-confidence.
3. **First-class "no fault / insufficient evidence"** and false-premise handling, tested on healthy captures and misleading tickets—directly addressing FaulT-Bench's over-diagnosis finding.
4. **Representation layer with lossless drill-down:** protocol-aware summaries/field views that fit token budgets plus `@REFS`-style pointers back to frames; evaluate on heterogeneous captures, not one TLS corpus.
5. **Provider-agnostic, local-first deployment:** bring-your-own LLM (local or API), capture data stays on the analyst's machine, air-gap friendly. Commercial PCAP AI mostly requires cloud upload or vendor instrumentation; Aviz and Endace show BYO-LLM/on-prem demand, but not for packet-level analysis.
6. **Open evaluation harness:** public packet-QA/diagnosis benchmark built from Wireshark SampleCaptures, MAWI, CIC-IDS benign/attack subsets and synthetic lab captures, with human-verified frame-level ground truth, no-fault cases, filter-correctness tests, prompt-injection tests and cost/latency reporting.
7. **Disciplined single agent before multi-agent:** encode a phase-gated troubleshooting policy (symptom → evidence → hypothesis → verification) as skills; add specialists only where measured gains justify cost.

**Positioning:** the unclaimed intersection is a trustworthy, open, local, Wireshark-native packet analyst—an auditable evidence engine with an LLM orchestrator, not another topology/flow copilot or a cloud PCAP-summary toy. It complements enterprise suites by owning the packet-level "why" with frame-cited proof.

## 6. Sources

**Academic (arXiv):** 2606.06871, 2611.19584, 2612.24427, 2611.22575, 2607.28100, 2510.13925, 2604.05400, 2512.16381, 2507.01997, 2605.04530, 2608.27021, 2608.23179, 2604.09678, 2607.10490, 2607.22947, 2605.18025, 2304.09513, 2307.06148, 2503.02141, 2505.20866, 2411.13004, 2507.03224, 2507.21974, 2609.21843, 2606.29193, 2403.10319 (all at `https://arxiv.org/abs/<id>`). ETooL DOI: 10.1109/TIFS.2025.3574971.

**Datasets:** `https://github.com/sands-lab/nika`; `https://www.unb.ca/cic/datasets/ids-2017.html`; `https://www.unb.ca/cic/datasets/ids-2018.html`; `https://mawi.wide.ad.jp/mawi/`; `https://wiki.wireshark.org/SampleCaptures`; `https://github.com/WM-JayLab/NetBench`.

**Wireshark:** `https://www.wireshark.org/news/`; `https://www.wireshark.org/blog/`; `https://www.wireshark.org/docs/relnotes/wireshark-5.0.1.html`; `https://conference.wireshark.org/sf26us/talk/CPNTMA/`.

**Commercial:** `https://community.cisco.com/t5/cloud-networking-feature-announcements/introducing-ai-packet-analyzer-the-industry-s-first-ai-driven/ba-p/5504664`; `https://documentation.meraki.com/Platform_Management/Dashboard_Administration/Troubleshooting_and_Support/Troubleshooting/AI_PCAP_Analyzer`; `https://www.thousandeyes.com/blog/thousandeyes-views-explanations`; `https://www.netscout.com/blog/introducing-ngenius-copilot-enterprise`; `https://www.networkworld.com/article/4222770/riverbed-bolsters-network-performance-monitoring-with-agentic-ai.html`; `https://www.endace.com/learn/packet-capture-engineered-for-agentic-ai`; `https://blog.endace.com/2026/12/01/clapjc26-local-ai-packet-analysis/`; `https://blog.gigamon.com/2026/11/18/from-network-visibility-to-deep-observability-a-vision-for-whats-next/`; `https://www.gigamon.com/solutions/gigamon-ai.html`; `https://www.liveaction.com/livenx-liveassist/`; `https://www.netbrain.com/features/ai-agents/`; `https://www.forwardnetworks.com/blog/2026/01/29/introducing-forward-ai/`; `https://www.kentik.com/blog/reinventing-network-monitoring-and-observability-with-kentik-ai/`; `https://aviznetworks.com/products/network-copilot`; `https://www.netnerve.online/`; `https://pcapai.com/`; `https://packetsnitch.com/ai-pcap-analysis/`; `https://github.com/raven-dev-io/sharkai`; `https://github.com/0xKoda/WireMCP`; `https://github.com/bx33661/Wireshark-MCP`.
