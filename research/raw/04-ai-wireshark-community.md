# 04 — AI + Wireshark: Practitioner Community Signals

**Thread #4:** practitioner discussion of AI/LLMs/agents with Wireshark and packet analysis. **Compiled:** 2026-12-18. **Venues:** Reddit, Hacker News, Stack Exchange, Ask Wireshark, Wireshark lists, LinkedIn, blogs, SharkFest/Tech Field Day. **Grades:** A = full thread/artifact; B = partial (snippet, abstract, truncated); C = single anecdote or vendor claim.

## 1. Executive summary

- **Sentiment splits by experience.** Practitioners who feed scoped captures to capable models report wins: missed DHCP/ARP gaps, VLAN misconfig, Kerberos clock drift, faster protocol reverse-engineering. Reaction to "AI agent for Wireshark" *products* is skeptical: "AI slop", "LLM wrapper", privacy risk, "why does this need AI?"
- **Consensus architecture:** deterministic decoder first (tshark/Wireshark/Zeek/Suricata), LLM as orchestrator/explainer, human validates the RCA. *"The deterministic engine has to do the actual detection first."*
- **Adoption is DIY agentic CLI, not a Wireshark feature:** Claude Code/Codex/Ollama + `wireshark-mcp`/`mcpcap`, or pcap→JSON/CSV into sanctioned chat. No built-in Wireshark AI; MCP servers proliferate.
- **Failures recur:** unreliable raw-pcap upload; token blow-up and silent truncation; hallucinated fields, frames and delays; silent wrong answers; "cursory" wrapper products; guardrails blocking legitimate work.
- **Privacy is the #1 trust gate**, then source availability and auditability. "Don't paste a Wireshark trace into ChatGPT" recurs across Reddit, LinkedIn and HN; the workaround is sanitize/redact or on-prem.
- **Wishes:** an on-prem, large-capture agent that samples/filters itself, cites exact frames, validates filters against tshark, supports falsification, saves runbooks, explains flows like a senior analyst, and plugs into existing agents (MCP/Skill).

## 2. Evidence table (20 discussion items)

| # | Community · date | Thread | Tried → outcome | Concerns | Grade |
|---|---|---|---|---|---|
| 1 | r/networking · 2025-11-10 | [Pcap files analyze](https://www.reddit.com/r/networking/comments/1otn6sd/pcap_files_analyze/) | Claude Code + pcap→JSON "little buddy"; tshark stats | Upload leaks customer secrets; skill erosion | A |
| 2 | r/networking · 2026-09-10 | ["AI assisted" pcap analysis?](https://www.reddit.com/r/networking/comments/1wcwab0/ai_assisted_pcap_analysis/) | Claude found DHCP-without-ACK/ARP gap; local Gemma + tshark MCP; Ollama + mcpcap | GB pcaps; on-prem need; "final rca always needs a human" | A |
| 3 | r/wireshark · 2025-06-14 | [SharkMCP – a tshark MCP server](https://www.reddit.com/r/wireshark/comments/1lawkul/sharkmcp_a_tshark_mcp_server/) | tshark MCP tool; reusable filters "so the LLM doesn't mess up too much" | Local? cheap? "How do I incorporate falsification?" | A |
| 4 | r/wireshark · 2026-04-22 | [How does the community feel about AI-assisted capture analysis?](https://www.reddit.com/r/wireshark/comments/1ssjay2/how_does_the_community_feel_about_aiassisted/) | Copilot-CLI app spots retransmissions; reviewers cite inconsistency | Deterministic layer + LLM orchestrator; CSV/context-slicing hurdles | A |
| 5 | r/cybersecurity · 2025-05-17 | [Would you pay for an AI Agent that works with Wireshark?](https://www.reddit.com/r/cybersecurity/comments/1kotzuq/idea_feedback_would_you_pay_for_an_ai_agent_that/) | Anomaly detection + plain-English summaries | "Definitely written by AI"; benign-traffic false alerts; NDR already does it | A |
| 6 | r/cybersecurity → r/threatintel · 2025-06 → 2026-04 | [NetNerve launch](https://www.reddit.com/r/cybersecurity/comments/1lnau9s/built_netnerve_ai_tool_that_turns_pcap_analysis) → [rebuilt tool](https://www.reddit.com/r/threatintel/comments/1sxtmgv/built_a_pcap_triage_tool_that_gives_you_an_ai) | "Very basic / cursory… chunking it to an LLM"; rebuild adds deterministic checks | "Is the source code available?"; false negatives | A |
| 7 | r/fortinet · 2025-11-04 | [Anyone using AI w/ Fortinet products…?](https://www.reddit.com/r/fortinet/comments/1oonhgm/anyone_using_ai_w_fortinet_products_beyond_just/) | Copilot found ADVPN route-reflector error; Power Automate reports | "I never upload logs to any AI engine"; stale answers | A |
| 8 | r/wireshark · 2024-12-15 | [Capture Files AI?](https://www.reddit.com/r/wireshark/comments/1hf3z5t/capture_files_ai/) | Wanted a NotebookLM-like capture service | "Classic machine learning task… less of an LLM task" | A |
| 9 | r/wireshark · 2026-03-20 | [Generating pcap labs… using AI](https://www.reddit.com/r/wireshark/comments/1rz58id/generating_pcap_labs_for_wireshark_using_ai_has/) | ChatGPT wrote Scapy/Python pcaps that passed Wireshark | "Black box approach is not the right idea" | A |
| 10 | r/Pentesting · 2026-06-16 | [AI models for pentesting (guardrails)](https://www.reddit.com/r/Pentesting/comments/1u7dayd/looking_for_ai_modelsframeworks_for_pentesting/) | Commercial models refuse "in-depth packet analysis"; users move to Qwen/DeepSeek/GLM | Guardrails block legitimate work; hardware cost | A |
| 11 | Hacker News · 2026-01-22 | [Why does SSH send 100 packets per keystroke?](https://news.ycombinator.com/item?id=46723990) | Claude Code on tcpdump capture; others say "just look in Wireshark" | Encrypted SSH shows "nothing useful"; "reliance on LLMs is unfortunate" | A |
| 12 | Hacker News · 2026-04-24 | [Audio interface has SSH enabled by default](https://news.ycombinator.com/item?id=47894747) | Wireshark pcap + packet numbers → Claude Code for USB HID; KNX panels | "Minor risk of hallucinations" | A |
| 13 | Hacker News · 2025-06-14 | [Show HN: SharkMCP](https://news.ycombinator.com/item?id=44273535) | tshark MCP wrapper; SSLKEYLOG decryption | "Fills a real gap"; low engagement | A |
| 14 | Hacker News · 2026-11-21 | [Show HN: PcapAnalyzer](https://news.ycombinator.com/item?id=50594132) | Local app + optional LLM; commenters prefer doctor scripts, pcapsql, MCP/Skill | Redaction; Claude-generated lookalikes; "throw it the pcap… find the problem" | A |
| 15 | Hacker News · Nov 2026 | [Show HN: Mcpsnoop (side thread)](https://news.ycombinator.com/item?id=48777144) | "What's missing now is an MCP for Wireshark" | "You can just get your agent to run tshark :)"; wrappers give "typed output" | A |
| 16 | Hacker News · 2026-12-13 | [Show HN: TracePcap](https://news.ycombinator.com/item?id=50871796) | tshark + nDPI + Suricata + local LLM, offline | 3 comments; local-vs-frontier question unanswered | A |
| 17 | TFDx / YouTube · 2025-06 → 10 | [VIAVI + Chris Greer](https://techfieldday.com/appearance/viavi-presents-at-tech-field-day-extra-at-cisco-live-us-2025/), [write-up](https://runningoffatthemouth.com/?p=1816), [video](https://www.youtube.com/watch?v=D_Yqkkm2RMs) | 107-packet pcap with 132 s delay → Claude, GPT, Copilot, Gemini | GPT "hallucinated a NASDAQ transaction"; Copilot 20-frame cap; sanitize | A |
| 18 | SharkFest'25 EU · Nov 2025 | ["Packets never lie, but AI might!"](https://sharkfest.wireshark.org/retrospective/sfeu/presentations25eu/15.pdf) | 8 assistants × 3 pcaps | Claude "could not upload"; "not there yet"; third-party sharing | A |
| 19 | LinkedIn / CellStream / Tesrex · 2025-08→11 | [Cioara post](https://www.linkedin.com/posts/jeremy-cioara-4860573_export-a-wireshark-capture-to-csvdrop-activity-7364668425945677824-7nQd), [CellStream](https://www.cellstream.com/2025/08/26/can-chatgpt-5-analyze-pcaps), [Tesrex](https://tesrex.com/article/microsoft-co-pilot-network-analysis-with-wireshark/) | CSV → ChatGPT 5 works (39 s); pcapng bailed on ARP; Copilot misread timestamps | "Privacy concerns exposing a customer packet capture"; "Resume Generating Event" | B |
| 20 | LinkedIn Pulse · 2025-02-24 | [Hofstetter, "Packets meet AI"](https://www.linkedin.com/pulse/packets-meet-aritificial-intelligence-walter-hofstetter-gf4je) | JSON pcap → local 7B models vs GPT-4o/o3-mini | Local models "generating random IPs"; cloud "reasonable" | B |

**Also checked:** [RedRouter](https://redrouter.org/blog/wireshark-display-filters-with-llm) (2026-12-01, A); [jishuzhan](https://jishuzhan.net/article/1895028896617730050) (2025-02-27, A, Chinese); [Adam Loboda](https://www.linkedin.com/posts/adam-loboda-7332833_how-to-use-ai-for-ip-network-traffic-analysis-activity-7367890820311453697-DXg4) (2025-08-31, B, `tshark -s 100` → Ollama `gpt-oss:20b`); [DevelopersIO](https://dev.classmethod.jp/articles/claude-code-packet-capture-analysis/) (2026-07-16, B).
**Vendor context (not neutral):** Meraki AI Packet Analyzer (2026-02-09) "uploads them to the AI cloud"; PacketCopilot on Wireshark-users 2026-11-02 (1 reply; 0 on wireshark-dev); PacketSafari: "Wireshark has no built-in AI assistant"; SharkFest'26 adds guardrails, on-device triage, and Gerald Combs' "AI Found Holes In Our Cheese".

## 3. What worked

- **Scoped captures + frontier model.** Claude on a Meraki pcap surfaced DHCP requests with no ACKs and missing ARP entries; another 2 GB capture "flagged a weird multicast flood I'd completely missed" and "noticed three devices had clock drift bad enough to mess with kerberos auth" (r/networking, 2026-09).
- **Agentic CLI over local tshark:** *"You don't need to upload the full file, just put it in a directory and point whatever local harness at it."* DevelopersIO used Claude Code to root-cause an ALB 502 across two captures.
- **Local model + MCP:** *"I use a local llm (Gemma/llama) with the wireshark-mcp on my laptop. It works well, but I always verify and validate what it tells me"* (48 upvotes).
- **Narrow helper tasks:** tshark command lines, filter drafts, regex, explaining one stream, CSV/JSON summaries, pcap + log correlation, synthetic lab pcaps, protocol reverse-engineering (USB HID, Bluetooth, KNX).
- **"Explain this conversation," not "find the problem"** — the most consistent positive pattern in VIAVI/SharkFest tests and r/wireshark feedback.

## 4. Recurring failure modes

1. **Raw pcap ingestion is unreliable.** Claude Sonnet 4/4.5 "could not upload the file" (SharkFest'25 EU); ChatGPT bailed on ARP captures (CellStream); Copilot needed JSON and misread timestamps (Tesrex).
2. **Context and token blow-up.** 100–200 packets is a practical chat ceiling (VIAVI); limits: Copilot 20 frames, PacketSafari 250, Selector 5 MB. APNIC's PCAP-LM (Nov 2026) notes a few MB can expand to ~20M tokens; truncation silently removes evidence.
3. **Hallucinated facts and references.** GPT "hallucinated a NASDAQ transaction" and missed a 132-second delay; local 7B models generated random IPs; LLM-written filters invent fields (`http.status`), mix capture/display syntax, or carry curly quotes.
4. **Silent wrong answers.** *"The worse case is a filter that is valid and matches nothing, which looks exactly like 'the traffic isn't there'"* (RedRouter). Models "sound convincing" yet miss the exact break point; wrappers return "cursory" summaries and false negatives.
5. **Wrapper without detection.** NetNerve v1 was "just an llm wrapper with no real analysis underneath"; HN flagged near-identical, Claude-generated lookalike sites.
6. **Small local models underperform on structured packet text.** Only Gemma/Mistral caught fragments; cloud GPT-4o/o3-mini were "reasonable" (Hofstetter).
7. **Prompt and format fragility.** CSV vs JSON vs pcapng changes quality; SharkMCP added reusable configs "so the LLM doesn't mess up too much."
8. **Policy and guardrails.** Commercial models block legitimate pentest packet analysis; some orgs forbid uploading logs.
9. **Privacy and over-trust.** "Real chance that you will leak customer secrets to the world"; "RGE (Resume Generating Event)"; "final rca always needs a human"; LLMs as "a shortcut to learning."

## 5. Must-have trust features

- **Deterministic decode is ground truth;** the LLM never parses raw bytes. tshark/Wireshark (or Zeek/Suricata) decodes, computes, times; the model plans, correlates, explains.
- **Evidence-bound answers:** frame numbers, field=value, exact filter and tool call, clickable links to Wireshark frames.
- **Filter validation, never auto-apply:** parse with `tshark -Y`/`dftest`, confirm expected frame count on a known capture, analyst applies.
- **Bounded, typed tools:** no raw shell (`run_tshark`), read-only profiles, directory allowlists, packet/time caps, masked credentials, independent audit log.
- **Local/on-prem models and explicit egress:** a "what leaves this machine" list; redaction of IPs, MACs, payloads; no automatic cloud upload.
- **Verification/falsification loop:** challenge the first plausible answer, compare failed vs successful flows, state capture gaps, allow "I don't know."
- **Reproducibility and openness:** saved filters, "doctor scripts," reports, source-available code (*"otherwise all of your security and safety guarantees are worthless"*).

## 6. Wishes and desired workflows

- *"An agent that can do its own sampling and searches"* over large pcaps, on-prem: *"uploading GBs is not something we want to do… something… pointing out strange things while can possibly run on-prem would be nice"* (r/networking OP).
- A **"senior analyst buddy"** while the human stays in Wireshark; teaching mode for juniors.
- **Falsification by design:** *"How do I incorporate falsification in such a workflow? i.e., hardening the conclusions… by attempting to disprove it?"* (r/wireshark newcomer).
- **Cross-source correlation:** pcap + logs, multi-capture timelines, client↔ALB↔EC2.
- **Inside the trusted agent:** *"Consider evaluating an MCP or a Skill file, the UX is like a plugin in the user's existing trusted LLM software, instead of downloading a separate tool"* (HN).
- **Filter/CLI copilot** and **"explain this conversation"** as the near-term wedge (Eric Stewart; Chris Greer).
- **Synthetic labs** and **vertical depth:** telecom signaling (LLM-Shark, mcpcap SIP), IEC 61850 GOOSE/SV, industrial protocols.

## 7. Implications and opportunities

1. **Sell trust, not autonomy.** Evidence citations, validated filters, audit logs, read-only profiles and human sign-off are table stakes; autonomous-RCA claims trigger backlash.
2. **Local-first hybrid architecture.** Deterministic detectors (or fast ML triage) handle volume; the LLM sees condensed, flagged flows, with an egress manifest and redaction.
3. **Be an MCP/Skill/CLI layer, not a destination web app.** Users live in Claude Code, Codex, Cursor, LM Studio and Ollama; upload portals draw privacy objections and "just run tshark" dismissal.
4. **Own the filter and triage loop first.** NL → validated display filter (parse + match-count checks), tshark/regex help, and "explain this flow" are low-risk entry points.
5. **Close the context gap transparently.** Summaries before raw dumps, show what was omitted, cite frames so users return to Wireshark.
6. **Turn lessons into reusable assets.** Doctor scripts, saved filters, runbooks and regression captures address skill erosion; synthetic labs address training demand.
7. **Avoid documented anti-patterns:** raw-pcap upload marketing, auto cloud upload, wrapper-only "threat intel," overconfident answers, ignoring policy constraints.

## 8. Evidence strength and inaccessible sources

- **Strong (A):** Reddit threads via the PullPush archive API (text, scores, timestamps) across six subreddits; HN via Algolia API; SharkFest slides; Tech Field Day summaries; CellStream, RedRouter, jishuzhan, PacketSafari.
- **Partial (B):** LinkedIn posts/comments (Cioara, Loboda, Hofstetter) only via search snippets — direct access is behind an auth wall, so the 142-comment Cioara thread could not be read in full. HN scores are not exposed; some archive quotes were truncated at 500 characters.
- **Not accessible/absent:** Reddit pages and `.json` returned HTTP 403. Ask Wireshark is a static read-only archive; its search endpoints were not fetchable and web-index searches surfaced no ChatGPT/LLM threads. Stack Exchange API searches across Stack Overflow, Super User, Security, Network Engineering and Server Fault (8 query variants each) returned **no** relevant AI+Wireshark threads — absence, not proof. YouTube comments and the Wireshark-users follow-up body were not retrieved.

## 9. Additional sources

- [APNIC PCAP-LM](https://blog.apnic.net/2026/11/06/pcap-lm-helping-ai-assistants-read-network-traffic); [arXiv 2612.24427](https://arxiv.org/html/2612.24427v1); [Meraki](https://community.meraki.com/t5/Feature-Announcements/Introducing-AI-Packet-Analyzer-The-Industry-s-First-AI-Driven/ba-p/291080); [Endace](https://blog.endace.com/2026/12/01/clapjc26-local-ai-packet-analysis); [PacketCopilot thread](https://lists.wireshark.org/archives/wireshark-users/202611/threads.html); [PacketSafari](https://www.packetsafari.com/blog/2026/08/14/can-chatgpt-analyze-pcap-files)
